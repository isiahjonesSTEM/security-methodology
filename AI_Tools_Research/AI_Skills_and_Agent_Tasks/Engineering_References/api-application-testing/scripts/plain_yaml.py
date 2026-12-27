"""Reads the part of YAML that API descriptions, containers, clusters and pipelines use. What it does not know is refused, never guessed.

Known: maps, lists, plain and quoted text, block text (| and >), flow lists and maps, comments, several documents. Refused: anchors, aliases, tags, tabs.
"""
import json
import re


class NotRead(Exception):
    """Something in the file that this reader does not know."""


PLAIN = {"true": True, "false": False, "null": None, "~": None, "": None}


def scalar(t, n=0):
    t = t.strip()
    if t[:1] in ("&", "*", "!"):
        raise NotRead(f"line {n}: anchors, aliases and tags")
    if t[:1] == '"':
        try:
            return json.loads(re.sub(r"\\x([0-9a-fA-F]{2})", r"\\u00\1", t).replace("\\ ", " "))
        except ValueError:
            raise NotRead(f"line {n}: {t[:30]}") from None
    if t[:1] == "'":
        if len(t) < 2 or t[-1] != "'":
            raise NotRead(f"line {n}: text over several lines")
        return t[1:-1].replace("''", "'")
    if t.lower() in PLAIN:
        return PLAIN[t.lower()]
    if re.fullmatch(r"[-+]?\d+", t) and not re.fullmatch(r"0\d+", t):
        return int(t)
    if re.fullmatch(r"[-+]?\d+\.\d+", t) and t.count(".") == 1:
        return float(t)
    return t


def flow(t, n):
    """[a, b] and {a: b}, also inside each other."""
    i = 0

    def value():
        nonlocal i
        while i < len(t) and t[i] == " ":
            i += 1
        if i >= len(t):
            raise NotRead(f"line {n}: a bracket that does not end here")
        if t[i] in "[{":
            shut, many = "]" if t[i] == "[" else "}", t[i] == "["
            out = [] if many else {}
            i += 1
            while True:
                while i < len(t) and t[i] in " ,":
                    i += 1
                if i >= len(t):
                    raise NotRead(f"line {n}: a bracket that does not end here")
                if t[i] == shut:
                    i += 1
                    return out
                if many:
                    out.append(value())
                else:
                    k = word(":,}")
                    if i < len(t) and t[i] == ":":
                        i += 1
                        out[str(k)] = value()
                    else:
                        out[str(k)] = None
        return word(",]}")

    def word(stop):
        nonlocal i
        a = i
        if t[i] in "\"'":
            q = t[i]
            i += 1
            while i < len(t) and t[i] != q:
                i += 2 if t[i] == "\\" and q == '"' else 1
            i += 1
            return scalar(t[a:i], n)
        while i < len(t) and t[i] not in stop:
            i += 1
        return scalar(t[a:i], n)
    got = value()
    if t[i:].strip():
        raise NotRead(f"line {n}: {t[i:][:30]}")
    return got


def bare(line):
    """The line without its comment."""
    q = None
    for i, c in enumerate(line):
        if q:
            q = None if c == q else q
        elif c in "\"'" and (i == 0 or line[i - 1] in " [{,:-"):
            q = c
        elif c == "#" and (i == 0 or line[i - 1] == " "):
            return line[:i].rstrip()
    return line.rstrip()


KEY = re.compile(r"""("(?:[^"\\]|\\.)*"|'[^']*'|[^\s\-\[\]{}#&*!|>'"%@`][^#]*?|-[^\s#][^#]*?):(?:\s+(.*))?$""")


def load_all(text):
    docs, now = [], []
    for n, line in enumerate(text.splitlines(), 1):
        if re.match(r"(---|\.\.\.)(\s|$)", line):
            docs.append(now)
            now = []
        elif not line.startswith("%"):
            now.append((n, line))
    return [d for d in (one(x) for x in [*docs, now]) if d is not None]


def one(raw):
    rows, i = raw, 0
    depth = lambda s: len(s) - len(s.lstrip(" "))

    def skip():
        nonlocal i
        while i < len(rows) and not bare(rows[i][1]).strip():
            i += 1
        if i < len(rows) and "\t" in rows[i][1][:depth(rows[i][1]) + 1]:
            raise NotRead(f"line {rows[i][0]}: a tab")
        return i < len(rows)

    def block(style, above):
        nonlocal i
        out, d = [], None
        while i < len(rows):
            s = rows[i][1]
            if s.strip() and depth(s) <= above:
                break
            d = depth(s) if d is None and s.strip() else d
            out.append(s[d or 0:].rstrip())
            i += 1
        while out and not out[-1]:
            out.pop()
        return ("\n" if style == "|" else " ").join(out)

    def after(rest, n, d):
        """The value behind a key or a dash."""
        nonlocal i
        rest = (rest or "").strip()
        if re.fullmatch(r"[|>][-+\d]*", rest):
            return block(rest[0], d)
        if rest[:1] in ("[", "{"):
            while True:
                try:
                    return flow(rest, n)
                except NotRead:
                    if "does not end" not in str(_why(rest, n)) or i >= len(rows):
                        raise
                    rest += " " + bare(rows[i][1]).strip()
                    i += 1
        if rest[:1] in ("'", '"'):                    # quoted text over several lines
            closed = lambda t: re.fullmatch(r'"(?:[^"\\]|\\.)*"' if t[0] == '"' else r"'(?:[^']|'')*'", t)
            while not closed(rest) and i < len(rows):
                more = rows[i][1].strip()
                rest = rest[:-1] + more if rest[0] == '"' and rest.endswith("\\") else rest + " " + more
                i += 1
        if rest:
            got = scalar(rest, n)
            while isinstance(got, str) and rest[0] not in "\"'" and i < len(rows) and rows[i][1].strip() and depth(rows[i][1]) > d and not KEY.match(bare(rows[i][1]).strip()):
                got += " " + bare(rows[i][1]).strip()      # plain text that goes on in the next line
                i += 1
            return got
        if skip():
            s = bare(rows[i][1])
            if depth(s) > d or depth(s) == d and s.strip().startswith("- ") and not in_list[-1:] == [d]:
                return node(depth(s))
        return None

    in_list = []

    def node(d):
        nonlocal i
        if not skip():
            return None
        n, s = rows[i][0], bare(rows[i][1])
        if s.strip() == "-" or s.strip().startswith("- "):
            out = []
            in_list.append(d)
            while skip() and depth(rows[i][1]) == d and re.match(r"-(\s|$)", bare(rows[i][1]).strip()):
                n, s = rows[i][0], bare(rows[i][1])
                rest = s[d + 1:]
                inner = d + 1 + depth(rest) if rest.strip() else d + 1
                if rest.strip() and KEY.match(rest.strip()) and rest.strip()[0] not in "[{":
                    rows[i] = (n, " " * inner + rest.strip())
                    out.append(node(inner))
                elif rest.strip().startswith("- "):
                    rows[i] = (n, " " * inner + rest.strip())
                    out.append(node(inner))
                else:
                    i += 1
                    out.append(after(rest, n, d))
            in_list.pop()
            return out
        m = KEY.match(s.strip())
        if not m:
            if s.strip()[0] in "[{":
                i += 1
                return after(s.strip(), n, d - 1)
            i += 1
            return scalar(s, n)
        out = {}
        while skip() and depth(rows[i][1]) == d:
            n, s = rows[i][0], bare(rows[i][1]).strip()
            m = KEY.match(s)
            if not m:
                if re.match(r"-(\s|$)", s):
                    break
                raise NotRead(f"line {n}: {s[:40]}")
            i += 1
            k = scalar(m[1], n)
            k = str(k).lower() if isinstance(k, bool) else str(k)
            in_list.append(None)
            out[k] = after(m[2], n, d)
            in_list.pop()
        if skip() and depth(rows[i][1]) > d:
            raise NotRead(f"line {rows[i][0]}: it stands deeper than expected")
        return out

    def _why(rest, n):
        try:
            flow(rest, n)
        except NotRead as exc:
            return exc
        return ""
    if not skip():
        return None
    got = node(depth(rows[i][1]))
    if skip():
        raise NotRead(f"line {rows[i][0]}: {rows[i][1].strip()[:40]}")
    return got
