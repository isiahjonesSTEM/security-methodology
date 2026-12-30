"""Reads the grammar of Go, from Go 1.0 to Go 1.28, into a tree. Nothing is compiled or run.

A file that cannot be read completely keeps every declaration that can be read, and says where the rest begins.
"""
import re

KEYWORDS = {"break", "case", "chan", "const", "continue", "default", "defer", "else", "fallthrough", "for", "func", "go", "goto", "if", "import", "interface", "map", "package", "range", "return", "select", "struct", "switch", "type", "var"}
TOKEN = re.compile(r"""
  (?P<ws>[ \t\r]+) | (?P<nl>\n) | (?P<com>//[^\n]*|/\*.*?\*/)
| (?P<num>0[xX][0-9a-fA-F_]*(?:\.[0-9a-fA-F_]*)?(?:[pP][+-]?[0-9_]+)?i?|0[bB][01_]+i?|0[oO][0-7_]+i?|(?:[0-9][0-9_]*(?:\.[0-9_]*)?|\.[0-9][0-9_]*)(?:[eE][+-]?[0-9_]+)?i?)
| (?P<raw>`[^`]*`) | (?P<str>"(?:[^"\\\n]|\\.)*") | (?P<chr>'(?:[^'\\\n]|\\.[0-9a-fA-F]*)*')
| (?P<name>[^\W\d]\w*)
| (?P<op><<=|>>=|&\^=|\.\.\.|&&|\|\||<-|\+\+|--|==|!=|<=|>=|:=|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<|>>|&\^|[-+*/%&|^<>=!()\[\]{},;.:~])
""", re.X | re.S)
ENDS = {")", "]", "}", "++", "--"}              # a line that ends with one of these, a name or a value ends the statement
ENDWORDS = {"break", "continue", "fallthrough", "return"}
BINARY = {"||": 1, "&&": 2, "==": 3, "!=": 3, "<": 3, "<=": 3, ">": 3, ">=": 3, "+": 4, "-": 4, "|": 4, "^": 4, "*": 5, "/": 5, "%": 5, "<<": 5, ">>": 5, "&": 5, "&^": 5}
ASSIGN = {"=", ":=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", "&^="}


class N:
    """One node: k says what it is, line where it begins, and the rest depends on k. gotypes.py adds what it knows."""
    t = c = to = var = path = member = owner = hides = conv = recv = None
    callee, is_type, written, dyn = "", False, False, False

    def __init__(self, k, line, **kw):
        self.k, self.line = k, line
        self.__dict__.update(kw)

    def __repr__(self):
        return f"{self.k}({show(self) if self.k in SHOWN else self.line})"


class Problem(ValueError):
    pass


class Tok:
    __slots__ = ("k", "v", "line", "col", "end")

    def __init__(self, k, v, line, col, end):
        self.k, self.v, self.line, self.col, self.end = k, v, line, col, end

    def __repr__(self):
        return f"{self.v!r}:{self.line}"


def tokens(source):
    """The tokens with the semicolons that Go adds at the end of a line, and the comments."""
    out, comments, line, start, at, last = [], [], 1, 0, 0, None
    size = len(source)
    match = TOKEN.match

    def newline(pos):
        if last is not None and (last.k in ("name", "num", "str", "chr", "raw") or last.v in ENDS or last.k == "word" and last.v in ENDWORDS):
            out.append(Tok("op", ";", line, pos - start, pos))
            return True
        return False
    while at < size:
        m = match(source, at)
        if m is None:
            if source[at] in "\ufeff\x00\x0c\x0b":
                at += 1
                continue
            raise Problem(f"line {line}: cannot read {source[at:at + 12]!r}")
        kind, text, at = m.lastgroup, m.group(), m.end()
        if kind == "ws":
            continue
        if kind == "nl":
            if newline(at):
                last = None
            line += 1
            start = at
            continue
        if kind == "com":
            comments.append((line, text))
            n = text.count("\n")
            if n and newline(at):
                last = None
            if n:
                line += n
                start = m.start() + text.rindex("\n") + 1
            continue
        if kind == "name" and text in KEYWORDS:
            kind = "word"
        t = Tok(kind, text, line, m.start() - start, at)
        out.append(t)
        last = t
        if kind == "raw" and "\n" in text:
            line += text.count("\n")
            start = m.start() + text.rindex("\n") + 1
    newline(size)
    out.append(Tok("eof", "", line, 0, size))
    return out, comments


class Parser:
    def __init__(self, toks):
        self.t, self.i, self.level = toks, 0, 0         # level < 0: { begins a block, not a value

    @property
    def cur(self):
        return self.t[self.i]

    def at(self, *vs):
        t = self.t[self.i]
        return t.v in vs and t.k in ("op", "word")

    def take(self, v=None):
        t = self.t[self.i]
        if v is not None and not (t.v == v and t.k in ("op", "word")):
            raise Problem(f"line {t.line}: {v!r} expected, found {t.v or 'the end'!r}")
        self.i += 1
        return t

    def skip(self, v):
        if self.at(v):
            self.i += 1
            return True
        return False

    def name(self):
        t = self.t[self.i]
        if t.k != "name":
            raise Problem(f"line {t.line}: name expected, found {t.v or 'the end'!r}")
        self.i += 1
        return t.v

    def semi(self):
        if not self.at(")", "}"):
            if self.cur.k == "eof":
                return
            self.take(";")

    # ---- types

    def type_(self):
        t = self.try_type()
        if t is None:
            raise Problem(f"line {self.cur.line}: type expected, found {self.cur.v or 'the end'!r}")
        return t

    def try_type(self):
        t = self.cur
        if t.k == "name":
            self.i += 1
            x = N("Name", t.line, name=t.v)
            if self.at("."):
                self.i += 1
                x = N("Sel", t.line, x=x, name=self.name())
            if self.at("["):                            # List[int]
                here = self.i
                try:
                    self.i += 1
                    args = [self.type_()]
                    while self.skip(","):
                        if self.at("]"):
                            break
                        args.append(self.type_())
                    self.take("]")
                    x = N("Index", t.line, x=x, idx=args)
                except Problem:
                    self.i = here
            return x
        v = t.v
        if t.k not in ("op", "word"):
            return None
        if v == "*":
            self.i += 1
            return N("Star", t.line, x=self.type_())
        if v == "(":
            self.i += 1
            x = self.type_()
            self.take(")")
            return x
        if v == "[":
            self.i += 1
            if self.skip("]"):
                return N("ArrayT", t.line, n=None, elem=self.type_())
            if self.at("..."):
                self.i += 1
                n = N("Name", t.line, name="...")
            else:
                old, self.level = self.level, self.level + 1 if self.level >= 0 else 1
                n = self.expr()
                self.level = old
            self.take("]")
            return N("ArrayT", t.line, n=n, elem=self.type_())
        if v == "map":
            self.i += 1
            self.take("[")
            k = self.type_()
            self.take("]")
            return N("MapT", t.line, key=k, elem=self.type_())
        if v == "chan":
            self.i += 1
            way = "both"
            if self.at("<-"):
                self.i += 1
                way = "send"
            return N("ChanT", t.line, way=way, elem=self.type_())
        if v == "<-":
            self.i += 1
            self.take("chan")
            return N("ChanT", t.line, way="recv", elem=self.type_())
        if v == "func":
            self.i += 1
            return self.signature(t.line)
        if v == "struct":
            return self.struct()
        if v == "interface":
            return self.interface()
        return None

    def struct(self):
        line = self.take("struct").line
        self.take("{")
        fields = []
        while not self.at("}"):
            at, tag = self.cur.line, None
            if self.at("*", "("):                       # embedded pointer
                t = self.type_()
                names, embedded = [], True
            else:
                here = self.i
                names, embedded = [self.name()], False
                while self.skip(","):
                    names.append(self.name())
                if len(names) == 1 and (self.at(";", "}", ".") or self.cur.k in ("str", "raw")):
                    self.i = here
                    t, names, embedded = self.type_(), [], True
                elif len(names) == 1 and self.at("["):  # name [3]int, or an embedded List[int]
                    mark = self.i
                    try:
                        t = self.type_()
                    except Problem:
                        t = None
                    if t is None or not (self.at(";", "}") or self.cur.k in ("str", "raw")):
                        self.i = here
                        t, names, embedded = self.type_(), [], True
                    del mark
                else:
                    t = self.type_()
            if self.cur.k in ("str", "raw"):
                tag = text_of(self.take().v)
            fields.append(N("Field", at, names=names or [base_name(t)], type=t, tag=tag, embedded=embedded))
            self.semi()
        self.take("}")
        return N("StructT", line, fields=fields)

    def interface(self):
        line = self.take("interface").line
        self.take("{")
        methods, embeds = [], []
        while not self.at("}"):
            at = self.cur.line
            if self.cur.k == "name" and self.t[self.i + 1].v == "(" and self.t[self.i + 1].k == "op":
                n = self.name()
                methods.append(N("Method", at, name=n, type=self.signature(at)))
            else:
                embeds.append(self.union())
            self.semi()
        self.take("}")
        return N("IfaceT", line, methods=methods, embeds=embeds)

    def union(self):
        line, parts = self.cur.line, []
        while True:
            self.skip("~")
            parts.append(self.type_())
            if not self.skip("|"):
                break
        return parts[0] if len(parts) == 1 else N("UnionT", line, parts=parts)

    def signature(self, line):
        params = self.params()
        results = []
        if self.at("("):
            results = self.params()
        else:
            t = self.try_type()
            if t is not None:
                results = [N("Param", t.line, name=None, type=t, dots=False)]
        return N("FuncT", line, params=params, results=results)

    def params(self):
        """(a, b int, c ...string) or (int, string). Names count only when at least one entry has both."""
        self.take("(")
        rows = []
        while not self.at(")"):
            line = self.cur.line
            if self.skip("..."):
                rows.append((line, None, self.type_(), True))
            else:
                first = self.type_()
                if self.at(",", ")"):
                    rows.append((line, None, first, False))
                else:
                    dots = self.skip("...")
                    rows.append((line, first.name if first.k == "Name" else "?", self.type_(), dots))
            if not self.skip(","):
                break
        self.take(")")
        if not any(n for _, n, _, _ in rows):
            return [N("Param", ln, name=None, type=t, dots=d) for ln, _, t, d in rows]
        out, t, dots = [], None, False
        for ln, n, ty, d in reversed(rows):
            if n is None:
                n, ty, d = getattr(ty, "name", "?"), t, dots
            t, dots = ty, d
            out.append(N("Param", ln, name=n, type=ty, dots=d))
        return out[::-1]

    def type_params(self):
        """[T any, K comparable] after the name of a function or type."""
        self.take("[")
        out = []
        while not self.at("]"):
            names = [self.name()]
            while self.skip(","):
                names.append(self.name())
            c = self.union()
            out += [N("TParam", self.cur.line, name=n, type=c) for n in names]
            if not self.skip(","):
                break
        self.take("]")
        return out

    # ---- expressions

    def expr(self, prec=1):
        x = self.unary()
        while True:
            t = self.cur
            p = BINARY.get(t.v, 0) if t.k == "op" else 0
            if p < prec:
                return x
            self.i += 1
            x = N("Binary", x.line, op=t.v, l=x, r=self.expr(p + 1), at=t.line)

    def unary(self):
        t = self.cur
        if t.k == "op":
            if t.v in ("+", "-", "!", "^", "&", "~"):
                self.i += 1
                return N("Unary", t.line, op=t.v, x=self.unary())
            if t.v == "*":
                self.i += 1
                return N("Star", t.line, x=self.unary())
            if t.v == "<-":
                if self.t[self.i + 1].v == "chan" and self.t[self.i + 1].k == "word":
                    return self.primary()
                self.i += 1
                return N("Recv", t.line, x=self.unary())
        return self.primary()

    def operand(self):
        t = self.cur
        if t.k == "name":
            self.i += 1
            return N("Name", t.line, name=t.v)
        if t.k in ("num", "str", "raw", "chr"):
            self.i += 1
            return N("Lit", t.line, kind={"raw": "str"}.get(t.k, t.k), text=t.v, raw=t.k == "raw")
        if t.v == "(":
            self.i += 1
            old, self.level = self.level, max(self.level, 0) + 1
            x = self.expr_or_type()
            self.level = old
            self.take(")")
            return N("Paren", t.line, x=x) if x.k in ("Binary", "Unary", "Star", "Recv", "FuncT", "FuncLit", "CompositeLit") else x
        if t.v == "func":
            self.i += 1
            sig = self.signature(t.line)
            if self.at("{"):
                old, self.level = self.level, 0
                body = self.block()
                self.level = old
                return N("FuncLit", t.line, type=sig, body=body, end=self.t[self.i - 1].line)
            return sig
        x = self.try_type()
        if x is None:
            raise Problem(f"line {t.line}: value expected, found {t.v or 'the end'!r}")
        return x

    def expr_or_type(self):
        if self.at("[", "map", "chan", "struct", "interface") or self.at("*"):
            return self.expr()
        return self.expr()

    def primary(self):
        x = self.operand()
        while True:
            t = self.cur
            if t.k != "op":
                return x
            v = t.v
            if v == ".":
                self.i += 1
                if self.skip("("):
                    if self.skip("type"):
                        ty = None
                    else:
                        ty = self.type_()
                    self.take(")")
                    x = N("Assert", x.line, x=x, type=ty)
                else:
                    line = self.cur.line
                    x = N("Sel", x.line, x=x, name=self.name(), at=line)
            elif v == "[":
                x = self.index(x)
            elif v == "(":
                self.i += 1
                old, self.level = self.level, max(self.level, 0) + 1
                args, spread = [], False
                while not self.at(")"):
                    args.append(self.expr_or_type())
                    if self.skip("..."):
                        spread = True
                    if not self.skip(","):
                        break
                end = self.take(")").line
                self.level = old
                x = N("Call", x.line, fn=x, args=args, spread=spread, at=t.line, end=end)
            elif v == "{":
                if literal_type(x) and (self.level >= 0 or x.k in ("ArrayT", "MapT", "StructT")):
                    x = self.composite(x)
                else:
                    return x
            else:
                return x

    def index(self, x):
        line = self.take("[").line
        old, self.level = self.level, max(self.level, 0) + 1
        parts, colons = [None], 0
        if not self.at(":"):
            parts[0] = self.expr_or_type()
        if self.at(","):
            while self.skip(","):
                if self.at("]"):
                    break
                parts.append(self.expr_or_type())
            self.level = old
            self.take("]")
            return N("Index", x.line, x=x, idx=parts, at=line)
        while self.at(":"):
            self.i += 1
            colons += 1
            parts.append(None if self.at(":", "]") else self.expr())
        self.level = old
        self.take("]")
        if colons:
            return N("Slice", x.line, x=x, lo=parts[0], hi=parts[1], max=parts[2] if colons > 1 else None, at=line)
        return N("Index", x.line, x=x, idx=parts, at=line)

    def composite(self, t):
        line = self.take("{").line
        old, self.level = self.level, 0
        items = []
        while not self.at("}"):
            v = self.element()
            k = None
            if self.skip(":"):
                k, v = v, self.element()
            items.append((k, v))
            if not self.skip(","):
                break
        self.level = old
        end = self.take("}").line
        return N("CompositeLit", t.line if t is not None else line, type=t, items=items, end=end)

    def element(self):
        return self.composite(None) if self.at("{") else self.expr()

    # ---- statements

    def block(self):
        line = self.take("{").line
        body = self.stmts()
        end = self.take("}").line
        return N("Block", line, body=body, end=end)

    def stmts(self):
        out = []
        while not self.at("}", "case", "default") and self.cur.k != "eof":
            if self.skip(";"):
                continue
            first = self.cur
            out.append(self.stmt())
            out[-1].begin = first.end - len(first.v)
            if not self.at("}", "case", "default"):
                self.semi()
        return out

    def simple(self, ranges=False):
        t = self.cur
        if ranges and self.at("range"):
            self.i += 1
            return N("RangeHead", t.line, lhs=[], define=False, x=self.expr())
        lhs = [self.expr()]
        while self.skip(","):
            lhs.append(self.expr())
        t2 = self.cur
        if t2.k == "op":
            if t2.v in ASSIGN:
                self.i += 1
                if ranges and self.at("range"):
                    self.i += 1
                    return N("RangeHead", t.line, lhs=lhs, define=t2.v == ":=", x=self.expr())
                rhs = [self.expr()]
                while self.skip(","):
                    rhs.append(self.expr())
                return N("Assign", t.line, lhs=lhs, op=t2.v, rhs=rhs)
            if len(lhs) == 1:
                if t2.v in ("++", "--"):
                    self.i += 1
                    return N("IncDec", t.line, x=lhs[0], op=t2.v)
                if t2.v == "<-":
                    self.i += 1
                    return N("Send", t.line, ch=lhs[0], x=self.expr())
        if len(lhs) > 1:
            raise Problem(f"line {t.line}: list of values without an assignment")
        return N("ExprS", t.line, x=lhs[0])

    def stmt(self):
        t = self.cur
        if t.k == "word":
            v = t.v
            if v in ("var", "const", "type"):
                return N("DeclS", t.line, decls=self.gen_decl())
            if v == "return":
                self.i += 1
                out = []
                if not self.at(";", "}"):
                    out.append(self.expr())
                    while self.skip(","):
                        out.append(self.expr())
                return N("Return", t.line, values=out)
            if v == "if":
                return self.if_()
            if v == "for":
                return self.for_()
            if v == "switch":
                return self.switch()
            if v == "select":
                return self.select()
            if v in ("go", "defer"):
                self.i += 1
                return N("Go" if v == "go" else "Defer", t.line, call=self.expr())
            if v in ("break", "continue", "goto", "fallthrough"):
                self.i += 1
                label = self.name() if v != "fallthrough" and self.cur.k == "name" else None
                return N("Branch", t.line, how=v, label=label)
        if self.at("{"):
            return self.block()
        if t.k == "name" and self.t[self.i + 1].v == ":" and self.t[self.i + 1].k == "op":
            self.i += 2
            if self.at("}"):
                return N("Labeled", t.line, label=t.v, stmt=N("Block", t.line, body=[], end=t.line))
            while self.at(";"):
                self.i += 1
            return N("Labeled", t.line, label=t.v, stmt=self.stmt() if not self.at("}", "case", "default") else N("Block", t.line, body=[], end=t.line))
        return self.simple()

    def header(self, ranges=False):
        """The part between if, for or switch and the brace: up to three pieces."""
        old, self.level = self.level, -1
        parts, semis = [None], 0
        if not self.at("{", ";"):
            parts[0] = self.simple(ranges)
        while self.at(";"):
            self.i += 1
            semis += 1
            parts.append(None if self.at("{", ";") else self.simple())
        self.level = old
        return parts, semis

    def if_(self):
        line = self.take("if").line
        parts, semis = self.header()
        init, cond = (parts[0], parts[1]) if semis else (None, parts[0])
        if cond is None or cond.k != "ExprS":
            raise Problem(f"line {line}: condition expected")
        then, els = self.block(), None
        if self.skip("else"):
            els = self.if_() if self.at("if") else self.block()
        return N("If", line, init=init, cond=cond.x, then=then, els=els)

    def for_(self):
        line = self.take("for").line
        parts, semis = self.header(ranges=True)
        body_line = self.cur.line
        if not semis and parts[0] is not None and parts[0].k == "RangeHead":
            h = parts[0]
            body = self.block()
            return N("Range", line, lhs=h.lhs, define=h.define, x=h.x, body=body)
        parts += [None] * (3 - len(parts))
        if not semis:
            parts = [None, parts[0], None]
        cond = parts[1].x if parts[1] is not None and parts[1].k == "ExprS" else None
        del body_line
        return N("For", line, init=parts[0], cond=cond, post=parts[2], body=self.block())

    def switch(self):
        line = self.take("switch").line
        parts, semis = self.header()
        init, tag = (parts[0], parts[1]) if semis else (None, parts[0])
        bind, x = None, None
        if tag is not None:
            if tag.k == "Assign" and tag.op == ":=" and tag.rhs[0].k == "Assert" and tag.rhs[0].type is None:
                bind, x = tag.lhs[0].name, tag.rhs[0].x
            elif tag.k == "ExprS" and tag.x.k == "Assert" and tag.x.type is None:
                x = tag.x.x
        types = x is not None
        self.take("{")
        cases = []
        while not self.at("}"):
            at = self.cur.line
            if self.skip("default"):
                vals = None
            else:
                self.take("case")
                vals = [self.expr_or_type()]
                while self.skip(","):
                    vals.append(self.expr_or_type())
            self.take(":")
            body = self.stmts()
            cases.append(N("Case", at, values=vals, body=N("Block", at, body=body, end=self.t[self.i - 1].line)))
        end = self.take("}").line
        if types:
            return N("TypeSwitch", line, init=init, bind=bind, x=x, cases=cases, end=end)
        return N("Switch", line, init=init, tag=tag.x if tag is not None and tag.k == "ExprS" else None, cases=cases, end=end)

    def select(self):
        line = self.take("select").line
        self.take("{")
        cases = []
        while not self.at("}"):
            at = self.cur.line
            if self.skip("default"):
                comm = None
            else:
                self.take("case")
                comm = self.simple()
            self.take(":")
            body = self.stmts()
            cases.append(N("Comm", at, comm=comm, body=N("Block", at, body=body, end=self.t[self.i - 1].line)))
        end = self.take("}").line
        return N("Select", line, cases=cases, end=end)

    # ---- declarations

    def group(self, one):
        if self.skip("("):
            out, n = [], 0
            while not self.at(")"):
                out += one(n)
                n += 1
                self.semi()
            self.take(")")
            return out
        return one(0)

    def gen_decl(self):
        kind = self.take().v
        if kind == "type":
            return self.group(lambda n: [self.type_spec()])
        before = [None, []]

        def one(n):
            line = self.cur.line
            names = [self.name()]
            while self.skip(","):
                names.append(self.name())
            t = None if self.at("=", ";", ")") else self.type_()
            vals = []
            if self.skip("="):
                vals = [self.expr()]
                while self.skip(","):
                    vals.append(self.expr())
            again = False
            if kind == "const":
                if vals:
                    before[:] = [t, vals]
                else:                                   # the same as the line above, with the next iota
                    t, vals, again = before[0], before[1], True
            return [N("Const" if kind == "const" else "Var", line, names=names, type=t, values=vals, iota=n, again=again)]
        return self.group(one)

    def type_spec(self):
        line, name = self.cur.line, self.name()
        tparams = []
        if self.at("["):                                # type A[T any] ..., or type A [4]int
            here = self.i
            try:
                tparams = self.type_params()
                if self.at(";") or not tparams:
                    raise Problem("array")
            except Problem:
                self.i, tparams = here, []
        alias = self.skip("=")
        return N("TypeDecl", line, name=name, tparams=tparams, alias=alias, type=self.type_(), end=self.t[self.i - 1].line)

    def func_decl(self):
        line = self.take("func").line
        recv = None
        if self.at("("):
            r = self.params()
            recv = r[0] if r else None
        name = self.name()
        tparams = self.type_params() if self.at("[") else []
        sig = self.signature(line)
        body = self.block() if self.at("{") else None
        return N("FuncDecl", line, name=name, recv=recv, tparams=tparams, type=sig, body=body, end=self.t[self.i - 1].line)


SHOWN = {"Name", "Lit", "Sel", "Index", "Slice", "Assert", "Call", "Star", "Unary", "Binary", "Recv", "Paren", "ArrayT", "MapT", "ChanT", "FuncT", "StructT", "IfaceT", "CompositeLit", "FuncLit", "UnionT"}


def literal_type(x):
    if x.k in ("Name", "ArrayT", "MapT", "StructT"):
        return True
    if x.k == "Sel":
        return x.x.k == "Name"
    return x.k == "Index" and x.x.k in ("Name", "Sel") and literal_type(x.x)


def base_name(t):
    while t.k in ("Star", "Index"):
        t = t.x
    return t.name if t.k in ("Name", "Sel") else "?"


SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"'}


def text_of(lit):
    """The text of a string or character as the program sees it."""
    if lit[0] == "`":
        return lit[1:-1].replace("\r", "")
    s = lit[1:-1]
    if "\\" not in s:
        return s

    def one(m):
        c = m[1]
        if c[0] in "xuU":
            n = int(c[1:], 16)
            return chr(n) if n < 0x110000 else "\ufffd"
        if c[0] in "01234567":
            return chr(int(c, 8))
        return SIMPLE.get(c, c)
    return re.sub(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{3}|.)", one, s)


def show(x):
    """An expression or type as short text."""
    if x is None:
        return ""
    k = x.k
    if k == "Name":
        return x.name
    if k == "Lit":
        return x.text if len(x.text) < 60 else x.text[:57] + "..."
    if k == "Sel":
        return f"{show(x.x)}.{x.name}"
    if k == "Index":
        return f"{show(x.x)}[{', '.join(map(show, x.idx))}]"
    if k == "Slice":
        return f"{show(x.x)}[{show(x.lo)}:{show(x.hi)}" + (f":{show(x.max)}]" if x.max is not None else "]")
    if k == "Assert":
        return f"{show(x.x)}.({show(x.type) if x.type is not None else 'type'})"
    if k == "Call":
        return f"{show(x.fn)}({', '.join(map(show, x.args))}{'...' if x.spread else ''})"
    if k == "Star":
        return "*" + show(x.x)
    if k == "Unary":
        return x.op + show(x.x)
    if k == "Recv":
        return "<-" + show(x.x)
    if k == "Paren":
        return f"({show(x.x)})"
    if k == "Binary":
        return f"{show(x.l)} {x.op} {show(x.r)}"
    if k == "ArrayT":
        return f"[{show(x.n)}]{show(x.elem)}"
    if k == "MapT":
        return f"map[{show(x.key)}]{show(x.elem)}"
    if k == "ChanT":
        return {"both": "chan ", "send": "chan<- ", "recv": "<-chan "}[x.way] + show(x.elem)
    if k == "FuncT":
        r = [show(p.type) for p in x.results]
        return "func(" + ", ".join(("..." if p.dots else "") + show(p.type) for p in x.params) + ")" + (" " + (r[0] if len(r) == 1 else f"({', '.join(r)})") if r else "")
    if k == "StructT":
        return "struct{...}" if x.fields else "struct{}"
    if k == "IfaceT":
        return "interface{...}" if x.methods or x.embeds else "interface{}"
    if k == "CompositeLit":
        return show(x.type) + ("{...}" if x.items else "{}")
    if k == "FuncLit":
        return "func(...){...}"
    if k == "UnionT":
        return " | ".join(map(show, x.parts))
    return k


ADDED = frozenset(("up", "home", "var", "t", "to", "func", "member", "recv", "conv", "outs", "vars", "new", "types", "hides", "targs", "owner"))   # what the checks add to the tree


def kids(x):
    """The nodes directly below a node, in the order of the source."""
    for name, v in x.__dict__.items():
        if name in ADDED:
            continue
        if isinstance(v, N):
            yield v
        elif isinstance(v, list):
            for y in v:
                if isinstance(y, N):
                    yield y
                elif isinstance(y, tuple):
                    for z in y:
                        if isinstance(z, N):
                            yield z


def walk(x, into=True):
    """The node and everything below it. into=False stays out of functions inside of functions."""
    stack = [x]
    while stack:
        n = stack.pop()
        yield n
        if not into and n.k == "FuncLit" and n is not x:
            continue
        stack.extend(reversed(list(kids(n))))


class Func:
    """A function, a method, or a function inside of another one."""
    recv_var, ftype, locals, params, results = None, None, (), (), ()

    def __init__(self, unit, node, name, recv=None, outer=None):
        self.unit, self.node, self.name, self.recv, self.outer = unit, node, name, recv, outer
        self.type, self.body, self.line, self.end = node.type, node.body, node.line, node.end
        self.recv_type = base_name(recv.type) if recv is not None else None
        self.tparams = {p.name: p.type for p in getattr(node, "tparams", [])}
        if recv is not None:
            t = recv.type.x if recv.type.k == "Star" else recv.type
            if t.k == "Index":
                self.tparams.update({show(i): None for i in t.idx})
        if outer is not None:
            self.tparams = outer.tparams
        self.scope = name if self.recv_type is None else f"{self.recv_type}.{name}"
        self.inner = []

    def __repr__(self):
        return self.scope


class Unit:
    """One file: its package, imports, declarations and functions."""
    def __init__(self, path, source):
        self.path, self.source, self.lines, self.problems = path, source, source.split("\n"), []
        self.package, self.imports, self.decls, self.funcs, self.types, self.comments = "", {}, [], [], {}, []
        self.import_lines = {}
        self.vars, self.consts = [], []
        self.is_test = path.endswith("_test.go")
        self.build = ""


def parse(path, source):
    u = Unit(path, source)
    toks, u.comments = tokens(source)
    p = Parser(toks)
    while p.skip(";"):
        pass
    first = p.take("package")
    u.package = p.name()
    u.build = " ".join(c for n, c in u.comments if n <= first.line and re.match(r"//\s*(go:build|\+build)", c))
    p.semi()
    while p.cur.k != "eof":
        if p.skip(";"):
            continue
        start = p.i
        try:
            t = p.cur
            if p.at("import"):
                p.i += 1

                def one(n):
                    line, alias = p.cur.line, None
                    if p.cur.k == "name" or p.at("."):
                        alias = p.take().v
                    if p.cur.k not in ("str", "raw"):
                        raise Problem(f"line {line}: name of a package expected")
                    return [(line, alias, text_of(p.take().v))]
                for line, alias, what in p.group(one):
                    u.import_lines[what] = line
                    name = alias or re.sub(r"^go-|-go$|\.go$", "", re.sub(r"/v\d+$|\.v\d+$", "", what).rsplit("/", 1)[-1])
                    u.imports["." + what if alias in ("_", ".") else name] = what
            elif p.at("var", "const", "type"):
                for d in p.gen_decl():
                    u.decls.append(d)
                    if d.k == "TypeDecl":
                        u.types[d.name] = d
                    else:
                        (u.consts if d.k == "Const" else u.vars).append(d)
            elif p.at("func"):
                p.level = 0
                f = p.func_decl()
                u.decls.append(f)
                u.funcs.append(Func(u, f, f.name, f.recv))
            else:
                raise Problem(f"line {t.line}: declaration expected, found {t.v!r}")
            if p.cur.k != "eof":
                p.take(";")
        except Problem as exc:
            u.problems.append(str(exc))
            if len(u.problems) > 20:
                break
            p.i, p.level = max(p.i, start + 1), 0       # go on at the next declaration in the first column
            while p.cur.k != "eof" and not (p.cur.col == 0 and p.cur.v in ("func", "type", "var", "const", "import") and p.cur.k == "word"):
                p.i += 1
    for f in list(u.funcs):
        nest(u, f, f.body)
    for d in u.vars:
        for v in d.values:
            nest(u, None, v, d.names[0])
    return u


def nest(u, outer, x, name=None):
    """Functions inside of a function get a scope of their own: serve.func1, serve.func2."""
    if x is None:
        return
    count = 0
    stack = [x]
    while stack:
        n = stack.pop()
        if n.k == "FuncLit":
            count += 1
            f = Func(u, n, f"{outer.scope if outer else name}.func{count}", None, outer)
            f.scope = f.name
            n.func = f
            u.funcs.append(f)
            if outer is not None:
                outer.inner.append(f)
            nest(u, f, n.body)
            continue
        stack.extend(reversed(list(kids(n))))


if __name__ == "__main__":
    import sys
    for a in sys.argv[1:]:
        with open(a, encoding="utf-8", errors="replace") as fh:
            v = parse(a, fh.read())
        print(a, v.package, len(v.funcs), "functions", v.problems[:3])
