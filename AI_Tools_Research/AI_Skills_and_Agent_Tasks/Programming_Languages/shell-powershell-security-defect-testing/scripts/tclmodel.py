"""Reads Tcl and Expect without running them.

parse(path, source) gives a Unit with a tree of commands. Python standard library only.
"""
import bisect
import re

from shmodel import N, Bad


class Unit:
    def __init__(self, path, source):
        self.path, self.source, self.kind, self.lang, self.base = path, source, "script", "tcl", 0
        self.dialect = "expect" if re.search(r"^#!.*\bexpect", source[:200]) or path.lower().endswith((".exp", ".expect")) or re.search(r"(?m)^\s*(package require Expect|spawn\s|expect\s*[\"{-])", source) else "tcl"
        self.lines = source.split("\n")
        self.problems, self.comments, self.funcs, self.body = [], {}, {}, N("Block", 1, stmts=[])


# which words of a command are scripts, and which are calculations: positions, -1 = last word
BODIES = {"while": (1,), "for": (0, 2, 3), "foreach": (-1,), "proc": (2,), "catch": (0,), "time": (0,), "foreach_in_collection": (-1,), "lmap": (-1,), "dict": (), "namespace": (-1,), "after": (-1,), "uplevel": (-1,), "exp_while": (-1,), "oo::define": (-1,), "constructor": (-1,), "destructor": (-1,), "method": (-1,)}
EXPRS = {"while": (0,), "for": (1,), "expr": None, "if": None}


class Parser:
    def __init__(self, unit, source, line, shift=0):
        self.u, self.s, self.i, self.n, self.first, self.shift = unit, source, 0, len(source), line, shift
        self.marks = [0] + [m.end() for m in re.finditer("\n", source)]
        self.deep = 0

    def ln(self, i=None):
        return self.first + bisect.bisect_right(self.marks, self.i if i is None else i) - 1

    def block(self, close=""):
        b = N("Block", self.ln(), stmts=[])
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r\n;":
                self.i += 1
                continue
            if c == "\\" and self.s[self.i + 1:self.i + 2] in ("\n", "\r"):
                self.i += 2
                continue
            if c == close and close:
                break
            if c == "#":
                j = self.i
                while j < self.n:
                    k = self.s.find("\n", j)
                    if k < 0:
                        j = self.n
                        break
                    if self.s[k - 1] != "\\":
                        j = k
                        break
                    j = k + 1
                self.u.comments[self.ln()] = self.s[self.i + 1:j]
                self.i = j
                continue
            cmd = self.command(close)
            if cmd is not None:
                b.stmts.append(cmd)
        b.end = self.ln(max(self.i - 1, 0))
        return b

    def command(self, close):
        begin, line, words = self.i, self.ln(), []
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t":
                self.i += 1
                continue
            if c == "\\" and re.compile(r"\\\r?\n").match(self.s, self.i):
                self.i = re.compile(r"\\\r?\n[ \t]*").match(self.s, self.i).end()
                continue
            if c in "\r\n;":
                break
            if c == close and close:
                break
            words.append(self.word(close))
        if not words:
            return None
        n = N("Cmd", line, words=words, name=words[0].value if words[0].value is not None else "", bodies=[])
        n.pos, n.stop, n.end = self.shift + begin, self.shift + self.i, self.ln(max(self.i - 1, begin))
        self.scripts(n)
        return n

    def word(self, close):
        begin, line, c = self.i, self.ln(), self.s[self.i]
        grow = self.s.startswith("{*}", self.i) and self.s[self.i + 3:self.i + 4] not in ("", " ", "\t", "\n", ";")
        if grow:
            self.i += 3
            c = self.s[self.i]
        w = N("Word", line, parts=[], brace=False, q=False, grow=grow, value=None, raw="")
        if c == "{":
            j = self.brace(self.i)
            w.brace, w.value = True, self.s[self.i + 1:j - 1]
            w.inner = self.i + 1
            self.i = j
            if self.i < self.n and self.s[self.i] not in " \t\r\n;" and self.s[self.i] != close and not self.s.startswith("\\\n", self.i):
                self.rest(w, close)
                w.value = None
        elif c == '"':
            w.q = True
            self.i += 1
            self.pieces(w, '"')
            if self.i >= self.n:
                raise Bad(f"line {line}: a double quote without its end")
            self.i += 1
            w.value = "".join(p.text for p in w.parts) if all(p.k == "lit" for p in w.parts) else None
        else:
            self.rest(w, close)
            w.value = "".join(p.text for p in w.parts) if all(p.k == "lit" for p in w.parts) else None
        w.raw = self.s[begin:self.i]
        w.pos, w.stop, w.end = self.shift + begin, self.shift + self.i, self.ln(max(self.i - 1, begin))
        return w

    def rest(self, w, close):
        begin = self.i
        self.pieces(w, close or "\0", True)
        if self.i == begin:
            self.i += 1

    def brace(self, i):
        deep, line = 0, self.ln(i)
        while i < self.n:
            c = self.s[i]
            if c == "\\":
                i += 2
                continue
            deep += (c == "{") - (c == "}")
            i += 1
            if not deep:
                return i
        raise Bad(f"line {line}: a curly bracket without its end")

    def pieces(self, w, stop, bare=False):
        text = []

        def flush():
            if text:
                w.parts.append(N("lit", self.ln(), text="".join(text)))
                text.clear()
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\":
                if bare and re.compile(r"\\\r?\n").match(self.s, self.i):
                    break
                text.append({"n": "\n", "r": "\r", "t": "\t"}.get(self.s[self.i + 1:self.i + 2], self.s[self.i + 1:self.i + 2]))
                self.i += 2
                continue
            if c == stop or bare and c in " \t\r\n;":
                break
            if c == "$":
                m = re.compile(r"\$(?:\{([^}]*)\}|((?:::)?\w+(?:::\w+)*)(\()?)").match(self.s, self.i)
                if m:
                    flush()
                    line = self.ln()
                    self.i = m.end()
                    v = N("var", line, name=m[1] or m[2], index=None)
                    if m[3]:
                        sub = N("Word", line, parts=[], brace=False, q=False, grow=False, value=None, raw="")
                        self.pieces(sub, ")")
                        v.index = sub
                        self.i += 1
                    w.parts.append(v)
                    continue
            if c == "[":
                flush()
                line = self.ln()
                self.i += 1
                self.deep += 1
                if self.deep > 60:
                    raise Bad(f"line {line}: nested too deep")
                b = self.block("]")
                self.deep -= 1
                if self.i >= self.n:
                    raise Bad(f"line {line}: a square bracket without its end")
                self.i += 1
                w.parts.append(N("cmd", line, body=b))
                continue
            text.append(c)
            self.i += 1
        flush()

    def sub(self, w):
        """The script inside of { } as a Block."""
        if not w.brace or w.value is None:
            return None
        p = Parser(self.u, w.value, self.ln(w.pos - self.shift), w.pos + 1)
        p.deep = self.deep + 1
        if p.deep > 60:
            return None
        return p.block()

    def expr(self, w):
        """The variables and commands of a calculation in { }."""
        if not w.brace or w.value is None:
            return
        p = Parser(self.u, w.value, self.ln(w.pos - self.shift), w.pos + 1)
        p.deep = self.deep + 1
        inner = N("Word", w.line, parts=[], brace=False, q=True, grow=False, value=None, raw=w.value)
        p.pieces(inner, "\0")
        w.calc = inner

    def scripts(self, n):
        ws, name = n.words[1:], n.name.lstrip(":")
        look = []
        if name == "if":
            i = 0
            while i < len(ws):
                v = ws[i].value
                if v in ("then", "else"):
                    i += 1
                    continue
                if v == "elseif" or i == 0:
                    i += v == "elseif"
                    if i < len(ws):
                        self.expr(ws[i])
                    i += 1
                    if i < len(ws) and ws[i].value == "then":
                        i += 1
                look += ws[i:i + 1]
                i += 1
        elif name in ("switch", "expect", "expect_before", "expect_after", "expect_user", "expect_background", "interact", "try", "exp_continue"):
            if name == "switch":
                k = 0
                while k < len(ws) and (ws[k].value or "").startswith("-") and ws[k].value != "--":
                    k += 1
                k += k < len(ws) and ws[k].value == "--"
                ws = ws[k + 1:]
            if name == "try":
                look += [w for w in ws if w.brace and ("\n" in w.value or " " in w.value.strip())]
            elif len(ws) == 1 and ws[0].brace and (name == "switch" or re.search(r"[{]|\n", ws[0].value)):
                p = Parser(self.u, ws[0].value, self.ln(ws[0].pos - self.shift), ws[0].pos + 1)
                p.deep = self.deep + 1
                n.pairs = []
                items = []
                while p.i < p.n:
                    c = p.s[p.i]
                    if c in " \t\r\n;" or c == "\\" and p.s[p.i + 1:p.i + 2] in ("\r", "\n"):
                        p.i += 1
                        continue
                    if c == "#" and name != "switch":
                        j = p.s.find("\n", p.i)
                        p.i = p.n if j < 0 else j
                        continue
                    items.append(p.word(""))
                self.pairs(n, items, name)
            else:
                n.pairs = []
                self.pairs(n, ws, name)
            for w, b in getattr(n, "pairs", []):
                if b is not None:
                    n.bodies.append(b)
        elif name in BODIES:
            for k in BODIES[name]:
                if -len(ws) <= k < len(ws):
                    look.append(ws[k])
            if name == "namespace" and (not ws or ws[0].value != "eval"):
                look = []
        elif name in ("oo::class", "snit::type", "itcl::class", "test") and ws:
            look.append(ws[-1])
        for w in look:
            b = self.sub(w) if w is not None else None
            if b is not None:
                n.bodies.append(b)
        for k in EXPRS.get(name) or ():
            if k < len(ws):
                self.expr(ws[k])
        if name == "expr":
            for w in ws:
                self.expr(w)
        if name == "proc" and len(ws) == 3:
            n.k, n.fname, n.params = "Proc", ws[0].value or "", ws[1].value or ""
            n.body = n.bodies[0] if n.bodies else None

    def pairs(self, n, items, name):
        i, flags = 0, []
        while i < len(items):
            v = items[i].value
            if name != "switch" and v and v.startswith("-") and not items[i].brace and not items[i].q:
                flags.append(v)
                i += 1
                if v in ("-i", "-timeout") and i < len(items):
                    i += 1
                if v == "--":
                    pass
                continue
            pat = items[i]
            pat.flags, flags = flags, []
            body = items[i + 1] if i + 1 < len(items) else None
            n.pairs.append((pat, self.sub(body) if body is not None and body.brace else None))
            i += 2


def link(unit):
    stack = [(unit.body, None, None)]
    while stack:
        n, up, home = stack.pop()
        n.up, n.home = up, home
        if n.k == "Proc":
            unit.funcs.setdefault(n.fname, n)
            home = n
        for x in n.children():
            stack.append((x, n, home))


def parse(path, source, line=1):
    unit = Unit(path, source)
    begin, at = 0, line
    if re.match(r"#!.*\bsh\b", source) and re.search(r"(?m)^\s*exec\s+(?:\S*/)?(?:tclsh|wish|expect)", source[:600]):
        pass
    while True:                             # a part that cannot be read costs its line and not the whole file
        p = Parser(unit, source[begin:], at, begin)
        try:
            b = p.block()
            unit.body.stmts += b.stmts
            break
        except (Bad, IndexError, RecursionError) as exc:
            unit.problems.append(str(exc) if isinstance(exc, Bad) else f"line {p.ln()}: not understood")
            if len(unit.problems) > 20:
                break
            m = re.match(r"line (\d+)", unit.problems[-1])
            bad = int(m[1]) if m else p.ln()
            skip = source[begin:].split("\n")
            step = max(1, bad - at + 1)
            if step >= len(skip):
                break
            begin += sum(len(x) + 1 for x in skip[:step])
            at += step
    unit.body.end = len(unit.lines)
    link(unit)
    return unit
