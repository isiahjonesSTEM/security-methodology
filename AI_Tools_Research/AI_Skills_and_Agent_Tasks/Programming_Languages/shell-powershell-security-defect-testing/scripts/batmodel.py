"""Reads batch files (.bat and .cmd) without running them, from MS-DOS to Windows 11.

parse(path, source) gives a Unit with a tree of commands. Python standard library only.
"""
import re

from shmodel import N


class Unit:
    def __init__(self, path, source):
        self.path, self.source, self.kind, self.lang, self.dialect, self.base = path, source, "script", "batch", "batch", 0
        self.lines = source.split("\n")
        self.problems, self.comments, self.labels, self.funcs, self.body = [], {}, {}, {}, N("Block", 1, stmts=[])


VAR = re.compile(r"%%~?[a-zA-Z$:]*?([A-Za-z#])(?![A-Za-z%])|%~[a-zA-Z$:]*?(\d)|%(\d|\*)|%([^%\s:=&|<>\"]+(?: [^%\s:=&|<>\"]+)*(?:\(x86\))?)(:[^%\n]*)?%|!([^!\s:=&|<>\"]+)(:[^!\n]*)?!")


class Ref:
    """One use of a value: kind is arg (%1), loop (%%a), env (%x%) or late (!x!). q says whether it stands in quotes."""
    def __init__(self, kind, name, mod, at, end, q, text):
        self.kind, self.name, self.low, self.mod, self.at, self.end, self.q, self.text = kind, name, name.lower(), mod or "", at, end, q, text


def refs(text):
    out, q, last = [], False, 0
    for m in VAR.finditer(text):
        if text[max(0, m.start() - 1):m.start()] == "%" and m[0].startswith("%") and not m[1]:
            continue
        for c in text[last:m.start()]:
            q ^= c == '"'
        last = m.end()
        kind = "loop" if m[1] else "arg" if m[2] or m[3] else "env" if m[4] else "late"
        out.append(Ref(kind, m[1] or m[2] or m[3] or m[4] or m[6], m[5] or m[7] or ("~" if m[2] or m[1] and "~" in m[0] else ""), m.start(), m.end(), q, m[0]))
    return out


class Parser:
    def __init__(self, unit):
        self.u, self.rows, self.at = unit, [], 0
        rows = unit.source.split("\n")
        i = 0
        while i < len(rows):
            n, text = i + 1, rows[i].rstrip("\r")
            while re.search(r"(?<!\^)(?:\^\^)*\^$", text) and i + 1 < len(rows) and not re.match(r"\s*(?:@?\s*rem\b|::)", text, re.I):
                i += 1
                text = text[:-1] + " " + rows[i].rstrip("\r").lstrip()
            self.rows.append((n, text, i + 1))
            i += 1

    def text(self):
        return self.rows[self.at][1] if self.at < len(self.rows) else None

    def block(self, inside=False, rest=None):
        """Commands up to the end of the file or the closing bracket. Returns (Block, rest of the line behind the bracket)."""
        b = N("Block", self.rows[self.at][0] if self.at < len(self.rows) else 1, stmts=[])
        while self.at < len(self.rows):
            line, text, last = self.rows[self.at]
            if rest is None:
                rest = text
            rest = rest.lstrip(" \t;,=@") if not rest.lstrip().startswith("::") else rest.lstrip()
            if not rest:
                self.at += 1
                rest = None
                continue
            if inside and rest.startswith(")"):
                b.end = line
                return b, rest[1:]
            m = re.match(r":(?!:)\s*([^\s:&|<>+]+)", rest)
            if m:
                lab = N("Label", line, name=m[1])
                b.stmts.append(lab)
                self.u.labels.setdefault(m[1].lower(), lab)
                self.at += 1
                rest = None
                continue
            m = re.match(r"(?i)(?:rem(?=\s|$|[/.])|::)(.*)", rest)
            if m:
                self.u.comments[line] = m[1]
                self.at += 1
                rest = None
                continue
            node, rest = self.chain(rest, inside)
            if node is not None:
                b.stmts.append(node)
            if rest is None or not rest.strip():
                rest = None
                self.at += 1
        if inside:
            self.u.problems.append(f"line {b.line}: a bracket without its end")
        b.end = len(self.rows)
        return b, None

    def chain(self, rest, inside):
        """a & b && c || d. Returns (node, rest or None)."""
        line = self.rows[self.at][0]
        left, rest = self.pipe(rest, inside)
        while rest:
            r = rest.lstrip()
            m = re.match(r"&&|\|\||&", r)
            if not m:
                break
            r = r[m.end():]
            if m[0] == "&" and not r.strip():
                rest = r
                break
            right, rest = self.pipe(r, inside)
            if right is None:
                break
            left = N("AndOr", line, op=m[0], l=left, r=right) if m[0] != "&" else N("Block", line, stmts=[left, right])
        return left, rest

    def pipe(self, rest, inside):
        line = self.rows[self.at][0]
        first, rest = self.command(rest, inside)
        cmds = [first]
        while rest and re.match(r"\s*\|(?!\|)", rest):
            nxt, rest = self.command(rest.lstrip()[1:], inside)
            cmds.append(nxt)
        cmds = [c for c in cmds if c is not None]
        return (cmds[0] if len(cmds) == 1 else N("Pipe", line, cmds=cmds) if cmds else None), rest

    def cut(self, text, inside):
        """Where a plain command ends."""
        q, i, deep = False, 0, 0
        while i < len(text):
            c = text[i]
            if c == "^" and not q:
                i += 2
                continue
            if c == '"':
                q = not q
            elif not q:
                if c in "&|":
                    if c == "&" and i and text[i - 1] in "<>":
                        i += 1
                        continue
                    return i
                if c == ")" and inside:
                    return i
            i += 1
        return len(text)

    def command(self, rest, inside):
        line = self.rows[self.at][0]
        rest = rest.lstrip(" \t;,=@")
        if not rest:
            return None, None
        if rest.startswith("("):
            b, rest = self.block(True, rest[1:])
            rest, redirs = self.redirects(rest or "", line)
            return N("Group", line, body=b, redirs=redirs), rest
        m = re.match(r"(?i)if\b\s*((?:/i\s+)?)(not\s+)?((?:/i\s+)?)", rest)
        if m and not re.match(r"(?i)if\s*=", rest):
            return self.if_(rest[m.end():], bool(m[2]), bool(m[1] or m[3]), inside, line)
        m = re.match(r"(?i)for\b\s*((?:/[dlrf]\s*)?)", rest)
        if m:
            got = self.for_(rest[m.end():], m[1].strip().lower(), inside, line)
            if got:
                return got
        k = self.cut(rest, inside)
        body, rest = rest[:k], rest[k:]
        n = N("Cmd", line, text=body.strip(), name="", tail="", redirs=[])
        n.end = self.rows[self.at][2]
        n.tail_all = body
        clean, n.redirs = self.strip_redirs(body, line)
        m = re.match(r'\s*("(?:[^"]*)"|[^\s"/;,=()<>|&]+(?:\\[^\s"/;,=()<>|&]*)*)(.*)', clean, re.S)
        if m:
            n.name, n.tail = m[1].strip('"'), m[2].strip()
            n.quoted = m[1].startswith('"')
        n.low = re.sub(r"(?i)\.(exe|com|bat|cmd)$", "", n.name.replace("/", "\\").rsplit("\\", 1)[-1]).lower() if n.name else ""
        if n.low.startswith("echo") and re.match(r"echo[.:,(\[+\]]", n.low):
            n.tail, n.low = n.low[5:] + " " + n.tail, "echo"
        return n, rest

    def redirects(self, rest, line):
        out = []
        while True:
            m = re.match(r'\s*(\d?)(>>|>|<)\s*(&\d|"[^"]*"|[^\s&|)]+)', rest)
            if not m:
                return rest, out
            out.append(N("Redir", line, fd=m[1], op=m[2], to=m[3]))
            rest = rest[m.end():]

    def strip_redirs(self, body, line):
        out, q, i, keep = [], False, 0, []
        while i < len(body):
            c = body[i]
            if c == "^" and not q:
                keep.append(body[i + 1:i + 2])
                i += 2
                continue
            if c == '"':
                q = not q
            if not q and c in "<>":
                m = re.compile(r'(>>|>|<)\s*(&\d|"[^"]*"|(?:%[^%\n]+%|[^\s&|<>])+)?').match(body, i)
                fd = ""
                if keep and keep[-1].isdigit() and (len(keep) == 1 or keep[-2] in " \t"):
                    fd = keep.pop()
                out.append(N("Redir", line, fd=fd, op=m[1], to=m[2] or ""))
                i = m.end()
                continue
            keep.append(c)
            i += 1
        return "".join(keep), out

    def if_(self, rest, neg, fold, inside, line):
        for pat, kind in ((r"(?i)errorlevel\s+(\S+)\s*", "errorlevel"), (r'(?i)exist\s+("[^"]*"|[^\s]+)\s*', "exist"), (r"(?i)defined\s+(\S+)\s*", "defined"), (r"(?i)cmdextversion\s+(\S+)\s*", "ext")):
            m = re.match(pat, rest)
            if m:
                cond = N("Cond", line, kind=kind, a=m[1], b="", op="")
                break
        else:
            m = re.match(r'\s*((?:"[^"]*"|%[^%\n]*%|![^!\n]*!|[^\s"=])+)\s*(==|\s(?:equ|neq|lss|leq|gtr|geq)\s)\s*((?:"[^"]*"|%[^%\n]*%|![^!\n]*!|[^\s"(])+|)\s*', rest, re.I)
            if not m:
                self.u.problems.append(f"line {line}: the condition of if is not understood")
                return N("Unread", line), None
            cond = N("Cond", line, kind="compare", a=m[1], b=m[3], op=m[2].strip().lower())
        cond.neg, cond.fold, cond.raw = neg, fold, m[0].strip()
        body, rest = self.chain_or_group(rest[m.end():], inside)
        other = None
        m = re.match(r"(?i)\s*else\b", rest or "")
        if m:
            other, rest = self.chain_or_group(rest[m.end():], inside)
        return N("If", line, cond=cond, body=body, other=other), rest

    def chain_or_group(self, rest, inside):
        r = rest.lstrip()
        if r.startswith("("):
            node, rest = self.command(r, inside)
            return node, rest
        return self.chain(rest, inside)

    def for_(self, rest, how, inside, line):
        opts = ""
        m = re.match(r'\s*("[^"]*"|\'[^\']*\')\s*(?=%%)', rest)
        if m and how == "/f":
            opts, rest = m[1], rest[m.end():]
        root = ""
        m = re.match(r'\s*((?:"[^"]*"|[^\s%]|%(?!%)[^%]*%|%~\w*\d)+)\s+(?=%%)', rest)
        if m and how in ("/r", "/d"):
            root, rest = m[1], rest[m.end():]
        elif m and how == "/f":
            opts, rest = m[1], rest[m.end():]
        m = re.match(r"(?i)\s*%%?(\S)\s+in\s*\(", rest)
        if not m:
            return None
        var, rest = m[1], rest[m.end():]
        parts = []
        while True:
            q, deep, i = "", 0, 0
            while i < len(rest):
                c = rest[i]
                if q:
                    q = "" if c == q else q
                elif c in "\"'`" and (c == '"' or how == "/f"):
                    q = c
                elif c == "(":
                    deep += 1
                elif c == ")":
                    if not deep:
                        break
                    deep -= 1
                i += 1
            else:
                parts.append(rest)
                self.at += 1
                if self.at >= len(self.rows):
                    self.u.problems.append(f"line {line}: for without the end of its list")
                    return N("Unread", line), None
                rest = self.rows[self.at][1]
                continue
            parts.append(rest[:i])
            rest = rest[i + 1:]
            break
        m = re.match(r"(?i)\s*do\b", rest)
        if not m:
            self.u.problems.append(f"line {line}: do expected behind for ... in (...)")
            return N("Unread", line), None
        items = " ".join(p.strip() for p in parts).strip()
        body, rest = self.chain_or_group(rest[m.end():], inside)
        n = N("For", line, how=how, opts=opts, root=root, var=var, items=items, body=body, inner=None)
        m = re.match(r"(['`])(.*)\1$", items, re.S)
        if how == "/f" and m and (m[1] == "'") != ("usebackq" in opts.lower()):
            sub = Unit(self.u.path, re.sub(r"\^([|&<>()])", r"\1", m[2]))
            p = Parser(sub)
            n.inner = p.block()[0]
            for x in n.inner.walk():
                x.line = x.end = line
        return n, rest


def link(unit):
    stack = [(unit.body, None)]
    while stack:
        n, up = stack.pop()
        n.up, n.home = up, None
        for x in n.children():
            stack.append((x, n))
    # a label with call to it is the closest a batch file has to a function
    home = None
    for s in unit.body.stmts:
        if s.k == "Label":
            home = s
            unit.funcs[s.name.lower()] = s
        for x in s.walk():
            x.home = home


def parse(path, source, line=1):
    unit = Unit(path, source)
    unit.body = Parser(unit).block()[0]
    if line != 1:
        for x in unit.body.walk():
            x.line += line - 1
            x.end += line - 1
    link(unit)
    return unit
