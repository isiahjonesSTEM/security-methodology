"""Reads Java source without compiling it: every version from 1.0 to today, and the parts of a file that are still valid when others are not.

parse(path, source) gives a Unit with its types, fields, methods and a tree for each body. Python standard library only.
"""
import re

KEYWORDS = set("""abstract assert boolean break byte case catch char class const continue default do double else enum extends final finally float for goto if implements import
instanceof int interface long native new package private protected public return short static strictfp super switch synchronized this throw throws transient try void volatile while true false null""".split())
PRIMITIVE = {"boolean", "byte", "char", "short", "int", "long", "float", "double", "void"}
MODIFIERS = {"public", "private", "protected", "static", "final", "abstract", "native", "synchronized", "transient", "volatile", "strictfp", "default", "sealed", "non-sealed"}
TOKEN = re.compile(r'''
 (?P<ws>[ \t\f\r\n\x1a]+)
|(?P<comment>//[^\n]*|/\*.*?\*/)
|(?P<text>"""[ \t\f]*\r?\n(?:\\.|(?!""").)*""")
|(?P<string>"(?:[^"\\\n]|\\.)*")
|(?P<char>'(?:[^'\\\n]|\\u+[0-9a-fA-F]{4}|\\[0-7]{1,3}|\\.)[^'\n]?')
|(?P<num>0[xX][0-9a-fA-F_]*(?:\.[0-9a-fA-F_]*)?(?:[pP][+-]?[0-9_]+)?[lLfFdD]?|0[bB][01_]+[lL]?|(?:[0-9][0-9_]*)?\.[0-9][0-9_]*(?:[eE][+-]?[0-9_]+)?[fFdD]?|[0-9][0-9_]*\.?(?:[eE][+-]?[0-9_]+)?[fFdDlL]?)
|(?P<id>[^\W\d][\w$]*|\$[\w$]*)
|(?P<op>>>>=|<<=|>>=|\.\.\.|->|::|\+\+|--|&&|\|\||==|!=|<=|>=|\+=|-=|\*=|/=|&=|\|=|\^=|%=|<<|[-+*/%&|^!~<>=?:;,.(){}\[\]@])
|(?P<bad>.)
''', re.X | re.S)
ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>="}
LEVEL = {"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7, "instanceof": 7, "<<": 8, ">>": 8, ">>>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10}
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "s": " ", "0": "\0", '"': '"', "'": "'", "\\": "\\"}


class Bad(Exception):
    """This is not where the grammar expected to be."""


class Tok:
    __slots__ = ("kind", "text", "line", "pos", "end")

    def __init__(self, kind, text, line, pos, end):
        self.kind, self.text, self.line, self.pos, self.end = kind, text, line, pos, end


class N:
    """One node of the tree: k is its kind, the rest depends on the kind."""
    def __init__(self, k, line, end=0, **kw):
        self.k, self.line, self.end = k, line, end or line
        self.__dict__.update(kw)

    def __repr__(self):
        return f"<{self.k}:{self.line}>"

    def children(self):
        for name, v in self.__dict__.items():
            if name in ("up", "home", "type", "types", "cls", "annos", "calc", "given"):
                continue
            if isinstance(v, N):
                yield v
            elif isinstance(v, list):
                for x in v:
                    if isinstance(x, N):
                        yield x

    def walk(self, into_classes=True, into_lambdas=True):
        stack = [self]
        while stack:
            n = stack.pop()
            yield n
            if n.k == "New" and n.body and into_classes:
                for m in n.body.methods:
                    if m.body:
                        stack.append(m.body)
                stack.extend(f.init for f in n.body.fields if f.init is not None)
                stack.extend(n.body.inits)
            if n.k == "Lambda" and not into_lambdas and n is not self:
                continue
            if n.k == "LocalType":
                if into_classes:
                    stack.extend(m.body for m in n.decl.methods if m.body)
                continue
            stack.extend(reversed(list(n.children())))


class T:
    """A type as written: name, type arguments and array dimensions."""
    __slots__ = ("name", "args", "dims", "annos", "wild")

    def __init__(self, name, args=(), dims=0, annos=(), wild=""):
        self.name, self.args, self.dims, self.annos, self.wild = name, list(args), dims, list(annos), wild

    @property
    def short(self):
        return self.name.rsplit(".", 1)[-1]

    def __str__(self):
        return self.name + ("<" + ", ".join(map(str, self.args)) + ">" if self.args else "") + "[]" * self.dims


class Anno:
    __slots__ = ("name", "args", "line")

    def __init__(self, name, args, line):
        self.name, self.args, self.line = name, args, line

    @property
    def short(self):
        return self.name.rsplit(".", 1)[-1]


class Var:
    """A field, parameter or local variable."""
    def __init__(self, name, type_, line, mods=(), annos=(), init=None, varargs=False):
        self.name, self.type, self.line, self.mods, self.annos, self.init, self.varargs = name, type_, line, set(mods), list(annos), init, varargs
        self.end = line


class Method:
    def __init__(self, name, line, mods, annos):
        self.name, self.line, self.mods, self.annos = name, line, set(mods), list(annos)
        self.ret, self.params, self.throws, self.body, self.end, self.cls, self.default = None, [], [], None, line, None, None

    @property
    def scope(self):
        return f"{self.cls.path}.{self.name}" if self.cls else self.name


class Type:
    def __init__(self, kind, name, line, mods, annos):
        self.kind, self.name, self.line, self.mods, self.annos = kind, name, line, set(mods), list(annos)
        self.extends, self.implements, self.permits, self.typarams, self.fields, self.methods, self.inits, self.types, self.constants, self.components = [], [], [], [], [], [], [], [], [], []
        self.end, self.outer, self.unit, self.local, self.doc = line, None, None, False, ""

    @property
    def path(self):
        return f"{self.outer.path}.{self.name}" if self.outer else self.name

    @property
    def full(self):
        return (self.unit.package + "." if self.unit and self.unit.package else "") + self.path

    def field(self, name):
        return next((f for f in self.fields if f.name == name), None)

    def supers(self):
        return self.extends + self.implements


def lex(source):
    out, comments, line, pos, n = [], [], 1, 0, len(source)
    match = TOKEN.match
    while pos < n:
        m = match(source, pos)
        kind, text = m.lastgroup, m[0]
        if kind == "comment":
            comments.append((line, text))
        elif kind != "ws":
            out.append(Tok(kind, text, line, pos, m.end()))
        line += text.count("\n")
        pos = m.end()
    out.append(Tok("end", "", line, n, n))
    return out, comments


def unescape(text):
    return re.sub(r"\\u+([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)) if int(m[1], 16) not in (10, 13, 34, 92) else m[0], text) if "\\u" in text else text


def value_of(tok):
    """The value of a literal token."""
    t = tok.text
    if tok.kind in ("string", "char", "text"):
        if tok.kind == "text":
            rows = t[3:-3].split("\n", 1)[1].split("\n")
            deep = min((len(r) - len(r.lstrip()) for r in rows[:-1] + ([rows[-1]] if rows[-1].strip() else [rows[-1] + "x"] if rows[-1] else []) if r.strip()), default=0)
            t = "\n".join(r[deep:].rstrip() for r in rows)
        else:
            t = t[1:-1]
        return re.sub(r"\\(u+[0-9a-fA-F]{4}|[0-7]{1,3}|\r?\n|.)", lambda m: chr(int(m[1].lstrip("u"), 16)) if m[1][0] == "u" else chr(int(m[1], 8)) if m[1][0] in "01234567" else "" if m[1][-1] == "\n" else ESCAPES.get(m[1], m[1]), t, flags=re.S)
    t = t.replace("_", "")
    low = t.lower()
    try:
        if low.startswith("0x") and "p" not in low:
            v = int(low.rstrip("l"), 16)
            return v - (1 << 32) if not low.endswith("l") and v >= 1 << 31 and v < 1 << 32 else v - (1 << 64) if v >= 1 << 63 else v
        if low.startswith("0b"):
            return int(low.rstrip("l"), 2)
        if low.startswith("0x"):
            return float.fromhex(low.rstrip("fd"))
        if re.fullmatch(r"0[0-7]+l?", low):
            return int(low.rstrip("l"), 8)
        if re.fullmatch(r"\d+l?", low):
            return int(low.rstrip("l"))
        return float(low.rstrip("fd"))
    except ValueError:
        return None


class Unit:
    def __init__(self, path, source):
        self.path, self.source, self.lines = path, source, source.split("\n")
        self.package, self.imports, self.types, self.all_types, self.problems, self.module, self.comments = "", [], [], [], [], None, []

    @property
    def methods(self):
        return [m for t in self.all_types for m in t.methods]


class Parser:
    def __init__(self, unit):
        self.u = unit
        self.toks, unit.comments = lex(unescape(unit.source))
        self.i = self.in_label = self.in_switch = 0
        self.cls = None

    # small steps
    @property
    def t(self):
        return self.toks[self.i]

    def at(self, *texts):
        t = self.toks[self.i]
        return t.text in texts and t.kind not in ("string", "char", "text")

    def peek(self, k=1):
        return self.toks[min(self.i + k, len(self.toks) - 1)]

    def take(self, text=None):
        t = self.toks[self.i]
        if text is not None and (t.text != text or t.kind in ("string", "char", "text")):
            raise Bad(f"line {t.line}: expected {text}, found {t.text!r}")
        if t.kind == "end":
            raise Bad(f"line {t.line}: the file ends too early")
        self.i += 1
        return t

    def maybe(self, text):
        if self.at(text):
            self.i += 1
            return True
        return False

    def ident(self):
        t = self.t
        if t.kind != "id" or t.text in KEYWORDS:
            raise Bad(f"line {t.line}: expected a name, found {t.text!r}")
        self.i += 1
        return t.text

    def last(self):
        return self.toks[self.i - 1].line

    def skip_to(self, close):
        """After an opening bracket: go behind the matching one."""
        pair = {")": "(", "}": "{", "]": "["}[close]
        depth = 1
        while depth and self.t.kind != "end":
            if self.at(pair):
                depth += 1
            elif self.at(close):
                depth -= 1
            self.i += 1

    # types
    def annotations(self):
        out = []
        while self.at("@") and self.peek().text != "interface":
            line = self.take().line
            name, args = self.qualified(), {}
            if self.maybe("("):
                while not self.at(")"):
                    if self.t.kind == "id" and self.peek().text == "=" and self.t.text not in KEYWORDS:
                        key = self.ident()
                        self.take("=")
                        args[key] = self.element()
                    else:
                        args["value"] = self.element()
                    if not self.maybe(","):
                        break
                self.take(")")
            out.append(Anno(name, args, line))
        return out

    def element(self):
        if self.at("{"):
            line = self.take().line
            items = []
            while not self.at("}"):
                items.append(self.element())
                if not self.maybe(","):
                    break
            self.take("}")
            return N("ArrayInit", line, self.last(), items=items)
        if self.at("@"):
            line = self.t.line
            return N("Annotation", line, self.last(), items=[], value=self.annotations()[0])
        return self.ternary()

    def qualified(self):
        out = [self.ident()]
        while self.at(".") and self.peek().kind == "id" and self.peek().text not in KEYWORDS:
            self.i += 1
            out.append(self.ident())
        return ".".join(out)

    def type_args(self):
        """After <. A >> that closes two lists is read as two."""
        out = []
        if self.maybe(">"):
            return out
        while True:
            annos = self.annotations()
            if self.maybe("?"):
                wild = "?"
                if self.at("extends", "super"):
                    wild = self.take().text
                    x = self.type()
                    out.append(T(x.name, x.args, x.dims, annos, wild))
                else:
                    out.append(T("?", (), 0, annos, wild))
            else:
                out.append(self.type())
            while self.maybe("&"):
                self.type()
            if self.maybe(","):
                continue
            self.close_angle()
            return out

    def close_angle(self):
        t = self.t
        if t.text in (">>=", ">=") and t.kind == "op":
            self.toks[self.i] = Tok("op", t.text[1:], t.line, t.pos + 1, t.end)
            return
        self.take(">")

    def type(self, dims=True):
        annos = self.annotations()
        t = self.t
        if t.text in PRIMITIVE:
            self.i += 1
            out = T(t.text, (), 0, annos)
        else:
            name, args = [self.ident()], []
            if self.maybe("<"):
                args = self.type_args()
            while self.at(".") and (self.peek().kind == "id" and self.peek().text not in KEYWORDS or self.peek().text == "@"):
                self.i += 1
                self.annotations()
                name.append(self.ident())
                if self.maybe("<"):
                    args = self.type_args()
            out = T(".".join(name), args, 0, annos)
        if dims:
            out.dims = self.dims()
        return out

    def dims(self):
        n = 0
        while True:
            if self.at("@"):
                keep = self.i
                self.annotations()
                if not self.at("["):
                    self.i = keep
                    return n
            if self.at("[") and self.peek().text == "]":
                self.i += 2
                n += 1
            else:
                return n

    def guess(self, step):
        """Try to read something. Go back when it does not fit."""
        keep, tok = self.i, None
        saved = {}
        try:
            for k in range(self.i, min(self.i + 40, len(self.toks))):
                saved[k] = self.toks[k]
            return step()
        except Bad:
            self.i = keep
            for k, tok in saved.items():
                self.toks[k] = tok
            return None

    # declarations
    def parse(self):
        u = self.u
        annos = self.guess(self.annotations) or []
        if self.at("package"):
            self.take()
            u.package = self.qualified()
            self.maybe(";")
        elif annos:
            self.i = 0
        while self.t.kind != "end":
            if self.maybe(";"):
                continue
            if self.at("import"):
                line = self.take().line
                static = self.maybe("static")
                if self.t.text == "module" and self.peek().kind == "id" and self.peek().text not in KEYWORDS:
                    self.take()
                    u.imports.append((self.qualified(), False, True, line))
                    self.maybe(";")
                    continue
                name, star = self.qualified(), False
                if self.at(".") and self.peek().text == "*":
                    self.i += 2
                    star = True
                u.imports.append((name, static, star, line))
                self.maybe(";")
                continue
            if self.t.text in ("module", "open") and self.peek().kind == "id" and u.path.endswith("module-info.java"):
                u.module = self.module()
                continue
            start = self.i
            try:
                mods, annos = self.mods()
                if self.is_type():
                    u.types.append(self.type_decl(mods, annos, None))
                else:                       # Java 25: methods and fields without a class around them
                    box = next((x for x in u.types if x.kind == "implicit"), None)
                    if box is None:
                        box = Type("implicit", re.sub(r".*/|\.java$", "", u.path), self.t.line, (), ())
                        box.unit = u
                        u.types.append(box)
                        u.all_types.append(box)
                    keep, self.cls = self.cls, box
                    self.member(box, mods, annos)
                    self.cls = keep
                    box.end = self.last()
            except (Bad, RecursionError) as exc:
                u.problems.append(str(exc))
                self.recover(start)
        return u

    def recover(self, start):
        """Go on after something that could not be read."""
        self.i = max(self.i, start + 1)
        while self.t.kind != "end":
            if self.at("}", ";"):
                self.i += 1
                return
            if self.at("{"):
                self.i += 1
                self.skip_to("}")
                return
            self.i += 1

    def module(self):
        line = self.t.line
        open_ = self.maybe("open")
        self.take()
        name, rows = self.qualified(), []
        self.take("{")
        while not self.at("}") and self.t.kind != "end":
            words, at = [], self.t.line
            while not self.at(";", "}") and self.t.kind != "end":
                words.append(self.take().text)
            self.maybe(";")
            rows.append((at, " ".join(words).replace(" . ", ".")))
        self.maybe("}")
        return {"name": name, "open": open_, "line": line, "rows": rows}

    def mods(self):
        mods, annos = [], []
        while True:
            t = self.t
            if t.text == "@" and self.peek().text != "interface":
                annos += self.annotations()
            elif t.text == "non" and self.peek().text == "-" and self.peek(2).text == "sealed":
                self.i += 3
                mods.append("non-sealed")
            elif t.text == "sealed" and self.peek().text in ("class", "interface", "abstract", "public", "static", "strictfp", "private", "protected"):
                self.i += 1
                mods.append("sealed")
            elif t.text in MODIFIERS and t.text != "sealed" and t.kind == "id":
                if t.text == "default" and self.peek().text in (":", "->"):
                    return mods, annos
                self.i += 1
                mods.append(t.text)
            else:
                return mods, annos

    def is_type(self):
        t, n = self.t, self.peek()
        return t.text in ("class", "interface", "enum") and (t.text != "enum" or n.kind == "id" and self.peek(2).text in ("{", "implements")) or t.text == "@" and n.text == "interface" or t.text == "record" and n.kind == "id" and n.text not in KEYWORDS and self.peek(2).text in ("(", "<")

    def type_decl(self, mods, annos, outer):
        line = self.t.line
        kind = self.take().text
        if kind == "@":
            self.take()
            kind = "annotation"
        c = Type(kind, self.ident(), annos[0].line if annos else line, mods, annos)
        c.unit, c.outer = self.u, outer
        self.u.all_types.append(c)
        if self.maybe("<"):
            c.typarams = self.type_params()
        if kind == "record":
            self.take("(")
            c.components = self.params()
            for p in c.components:
                f = Var(p.name, p.type, p.line, {"private", "final", "record"}, p.annos)
                c.fields.append(f)
        while self.at("extends", "implements", "permits"):
            into = {"extends": c.extends, "implements": c.implements, "permits": c.permits}[self.take().text]
            into.append(self.type())
            while self.maybe(","):
                into.append(self.type())
        self.class_body(c)
        return c

    def type_params(self):
        out = []
        while not self.at(">"):
            self.annotations()
            name = self.ident()
            bound = None
            if self.maybe("extends"):
                bound = self.type()
                while self.maybe("&"):
                    self.type()
            out.append((name, bound))
            if not self.maybe(","):
                break
        self.close_angle()
        return out

    def class_body(self, c):
        keep, self.cls = self.cls, c
        self.take("{")
        if c.kind == "enum":
            while not self.at(";", "}"):
                annos = self.annotations()
                line = self.t.line
                name, args, body = self.ident(), [], None
                if self.maybe("("):
                    args = self.args()
                if self.at("{"):
                    body = self.anonymous(line, c.name)
                c.constants.append(N("Constant", line, self.last(), name=name, args=args, body=body))
                f = Var(name, T(c.name), line, {"public", "static", "final", "enum"}, annos)
                c.fields.append(f)
                if not self.maybe(","):
                    break
            self.maybe(";")
        while not self.at("}"):
            if self.t.kind == "end":
                raise Bad(f"line {self.t.line}: class {c.name} does not end")
            if self.maybe(";"):
                continue
            start = self.i
            try:
                if self.at("{") or self.at("static") and self.peek().text == "{":
                    static = self.maybe("static")
                    b = self.block()
                    b.static = static
                    c.inits.append(b)
                    continue
                mods, annos = self.mods()
                if self.is_type():
                    c.types.append(self.type_decl(mods, annos, c))
                else:
                    self.member(c, mods, annos)
            except (Bad, RecursionError) as exc:
                self.u.problems.append(str(exc))
                self.cls = c
                self.member_recover(start)
        c.end = self.take("}").line
        self.cls = keep

    def member_recover(self, start):
        self.i = start
        while self.t.kind != "end":
            if self.maybe(";"):
                return
            if self.at("}"):
                return
            if self.at("{"):
                self.i += 1
                self.skip_to("}")
                return
            if self.at("("):
                self.i += 1
                self.skip_to(")")
                continue
            self.i += 1

    def member(self, c, mods, annos):
        line = annos[0].line if annos else self.t.line
        typarams = self.type_params() if self.maybe("<") else []
        more = self.annotations()
        annos = annos + more
        here = self.t.line
        if self.t.text == c.name and self.peek().text in ("(", "{") and c.kind != "implicit":        # constructor, or the short one of a record
            m = Method("<init>", here, mods, annos)
            self.i += 1
            if self.maybe("("):
                m.params = self.params()
            else:
                m.params = list(c.components)
                m.mods.add("compact")
            m.ret = None
        else:
            typ = self.type()
            name_line = self.t.line
            name = self.ident()
            if not self.at("("):
                self.fields(c, mods, annos, typ, name, name_line)
                return
            m = Method(name, name_line, mods, annos)
            self.take("(")
            m.params, m.ret = self.params(), typ
            m.ret.dims += self.dims()
        m.typarams, m.cls = typarams, c
        m.start = line
        if self.maybe("throws"):
            m.throws.append(self.type())
            while self.maybe(","):
                m.throws.append(self.type())
        if self.maybe("default"):
            m.default = self.element()
        if self.at("{"):
            m.body = self.block()
        else:
            self.maybe(";")
        m.end = self.last()
        c.methods.append(m)

    def fields(self, c, mods, annos, typ, name, line):
        while True:
            dims = self.dims()
            f = Var(name, T(typ.name, typ.args, typ.dims + dims, typ.annos), line, mods, annos)
            if c.kind in ("interface", "annotation"):
                f.mods |= {"public", "static", "final"}
            c.fields.append(f)
            if self.maybe("="):
                f.init = self.initializer()
            f.end = self.last()
            if self.maybe(","):
                line = self.t.line
                name = self.ident()
                continue
            self.take(";")
            return

    def params(self):
        """After the opening bracket."""
        out = []
        while not self.at(")"):
            mods, annos = self.mods()
            typ = self.type()
            self.annotations()
            varargs = self.maybe("...")
            if self.at("this"):
                self.take()
            else:
                line = self.t.line
                name = self.ident()
                while self.at("."):          # Outer.this as receiver
                    self.i += 2
                typ.dims += self.dims() + varargs
                out.append(Var(name, typ, line, mods, annos, None, varargs))
            if not self.maybe(","):
                break
        self.take(")")
        return out

    def initializer(self):
        if self.at("{"):
            line = self.take().line
            items = []
            while not self.at("}"):
                items.append(self.initializer())
                if not self.maybe(","):
                    break
            self.take("}")
            return N("ArrayInit", line, self.last(), items=items)
        return self.expr()

    # statements
    def block(self):
        line = self.take("{").line
        out = N("Block", line, stmts=[])
        while not self.at("}"):
            if self.t.kind == "end":
                raise Bad(f"line {self.t.line}: a block does not end")
            start = self.i
            try:
                s = self.statement()
                if s is not None:
                    out.stmts.append(s)
            except Bad as exc:
                self.u.problems.append(str(exc))
                self.statement_recover(start)
        out.end = self.take("}").line
        return out

    def statement_recover(self, start):
        self.i = start
        while self.t.kind != "end":
            if self.maybe(";"):
                return
            if self.at("}"):
                return
            if self.at("{", "("):
                close = "}" if self.at("{") else ")"
                self.i += 1
                self.skip_to(close)
                if close == "}":
                    return
                continue
            self.i += 1

    def is_local(self):
        """Does a local variable declaration start here?"""
        def step():
            self.type()
            self.ident()
            if not self.at("=", ";", ",", ":", "[", ")"):
                raise Bad("not a declaration")
            return True
        keep, saved = self.i, {k: self.toks[k] for k in range(self.i, min(self.i + 60, len(self.toks)))}
        ok = False
        try:
            ok = step()
        except Bad:
            pass
        self.i = keep
        for k, tok in saved.items():
            self.toks[k] = tok
        return ok

    def local(self, mods=(), annos=()):
        line, typ, out = self.t.line, self.type(), []
        while True:
            at = self.t.line
            name = self.ident()
            v = Var(name, T(typ.name, typ.args, typ.dims + self.dims(), typ.annos), at, mods, annos)
            if self.maybe("="):
                v.init = self.initializer()
            v.end = self.last()
            out.append(v)
            if not self.maybe(","):
                break
        return N("Local", line, self.last(), vars=out, inits=[v.init for v in out if v.init is not None])

    def statement(self):
        t = self.t
        line, word = t.line, t.text if t.kind in ("id", "op") else ""
        if word == "{":
            return self.block()
        if word == ";":
            self.take()
            return N("Empty", line)
        if word in ("if", "while", "for", "do", "switch", "try", "return", "throw", "break", "continue", "synchronized", "assert"):
            return getattr(self, "s_" + word)(line)
        if word == "yield" and (self.peek().text not in ("=", ".", "(", "++", "--", "[") or self.peek().text == "(" and self.in_switch):
            self.take()
            e = self.expr()
            self.take(";")
            return N("Yield", line, self.last(), value=e)
        if t.kind == "id" and word not in KEYWORDS and self.peek().text == ":" and self.peek(2).text != ":":
            self.i += 2
            return N("Labeled", line, label=word, body=self.statement(), end=self.last())
        if word in ("else", "case", "catch", "finally") or word == "default" and self.peek().text in (":", "->"):
            raise Bad(f"line {line}: {word} without a start")
        if word in MODIFIERS and word not in ("synchronized",) or word == "@" or self.is_type() or word == "sealed":
            keep = self.i
            mods, annos = self.mods()
            if self.is_type():
                c = self.type_decl(mods, annos, self.cls)
                c.local = True
                return N("LocalType", line, c.end, decl=c)
            if mods or annos:
                s = self.local(mods, annos)
                self.take(";")
                s.end = self.last()
                return s
            self.i = keep
        if t.kind == "id" and (word in PRIMITIVE or word not in KEYWORDS) and self.is_local():
            s = self.local()
            self.take(";")
            s.end = self.last()
            return s
        e = self.expr()
        self.take(";")
        return N("Expr", line, self.last(), e=e)

    def paren(self):
        self.take("(")
        e = self.expr()
        self.take(")")
        return e

    def s_if(self, line):
        self.take()
        cond = self.paren()
        then = self.statement()
        other = self.statement() if self.maybe("else") else None
        return N("If", line, self.last(), cond=cond, then=then, other=other)

    def s_while(self, line):
        self.take()
        return N("While", line, cond=self.paren(), body=self.statement(), end=self.last())

    def s_do(self, line):
        self.take()
        body = self.statement()
        self.take("while")
        cond = self.paren()
        self.maybe(";")
        return N("Do", line, self.last(), body=body, cond=cond)

    def s_for(self, line):
        self.take()
        self.take("(")
        keep = self.i
        mods, annos = self.mods()
        each = self.guess(self.each_head)
        if each:
            var, source = each
            var.mods |= set(mods)
            self.take(")")
            return N("ForEach", line, var=var, source=source, body=self.statement(), end=self.last())
        self.i = keep
        init, cond, upd = [], None, []
        if not self.at(";"):
            mods, annos = self.mods()
            if mods or self.is_local():
                init.append(self.local(mods, annos))
            else:
                init.append(N("Expr", self.t.line, e=self.expr()))
                while self.maybe(","):
                    init.append(N("Expr", self.t.line, e=self.expr()))
        self.take(";")
        if not self.at(";"):
            cond = self.expr()
        self.take(";")
        while not self.at(")"):
            upd.append(N("Expr", self.t.line, e=self.expr()))
            if not self.maybe(","):
                break
        self.take(")")
        return N("For", line, init=init, cond=cond, upd=upd, body=self.statement(), end=self.last())

    def each_head(self):
        typ = self.type()
        line, name = self.t.line, self.ident()
        self.take(":")
        return Var(name, typ, line), self.expr()

    def s_switch(self, line):
        node = self.switch()
        if self.at(".", "+", "-", "*", "==", "!="):      # a switch expression used as a statement start
            e = self.binary(0, self.postfix(node))
            self.take(";")
            return N("Expr", line, self.last(), e=e)
        node.k = "Switch"
        return node

    def switch(self):
        line = self.take("switch").line
        sel, cases = self.paren(), []
        self.take("{")
        self.in_switch += 1
        while not self.at("}"):
            at, labels, guard, default = self.t.line, [], None, False
            if self.maybe("default"):
                default = True
            else:
                self.take("case")
                while True:
                    if self.maybe("default"):
                        default = True
                    else:
                        labels.append(self.pattern_or_value())
                    if not self.maybe(","):
                        break
                if self.t.text == "when":
                    self.take()
                    guard = self.label()
            arrow = self.maybe("->")
            if not arrow:
                self.take(":")
            body = []
            if arrow:
                if self.at("{"):
                    body.append(self.block())
                elif self.at("throw"):
                    body.append(self.statement())
                else:
                    e = self.expr()
                    self.take(";")
                    body.append(N("Yield", e.line, self.last(), value=e, implied=True))
            else:
                while not self.at("case", "default", "}"):
                    s = self.statement()
                    if s is not None:
                        body.append(s)
            cases.append(N("Case", at, self.last(), labels=labels, guard=guard, stmts=body, arrow=arrow, default=default))
        end = self.take("}").line
        self.in_switch -= 1
        return N("SwitchExpr", line, end, sel=sel, cases=cases)

    def pattern_or_value(self):
        p = self.guess(self.pattern)
        if p is not None:
            return p
        return self.label()

    def label(self):
        """A value or condition before ->, which is no lambda here."""
        self.in_label += 1
        try:
            return self.ternary()
        finally:
            self.in_label -= 1

    def pattern(self):
        self.mods()
        line, typ = self.t.line, self.type()
        if self.maybe("("):
            parts = []
            while not self.at(")"):
                parts.append(self.pattern())
                if not self.maybe(","):
                    break
            self.take(")")
            if self.at("."):
                raise Bad("a call, not a pattern")
            return N("Pattern", line, type=typ, name=None, parts=parts)
        return N("Pattern", line, type=typ, name=self.ident(), parts=[])

    def s_try(self, line):
        self.take()
        res, catches, fin = [], [], None
        if self.maybe("("):
            while not self.at(")"):
                mods, annos = self.mods()
                if mods or self.is_local():
                    res.append(self.local(mods, annos))
                else:
                    e = self.expr()
                    res.append(N("Expr", e.line, e=e))
                if not self.maybe(";"):
                    break
            self.take(")")
        body = self.block()
        while self.at("catch"):
            at = self.take().line
            self.take("(")
            self.mods()
            types = [self.type()]
            while self.maybe("|"):
                types.append(self.type())
            name = self.ident()
            self.take(")")
            b = self.block()
            catches.append(N("Catch", at, b.end, types=types, name=name, body=b))
        if self.maybe("finally"):
            fin = self.block()
        return N("Try", line, self.last(), res=res, body=body, catches=catches, fin=fin)

    def s_return(self, line):
        self.take()
        e = None if self.at(";") else self.expr()
        self.take(";")
        return N("Return", line, self.last(), value=e)

    def s_throw(self, line):
        self.take()
        e = self.expr()
        self.take(";")
        return N("Throw", line, self.last(), value=e)

    def s_break(self, line):
        word = self.take().text
        label = None if self.at(";") else self.ident()
        self.take(";")
        return N(word.capitalize(), line, label=label)
    s_continue = s_break

    def s_synchronized(self, line):
        self.take()
        lock = self.paren()
        return N("Sync", line, lock=lock, body=self.block(), end=self.last())

    def s_assert(self, line):
        self.take()
        cond = self.expr()
        note = self.expr() if self.maybe(":") else None
        self.take(";")
        return N("Assert", line, self.last(), cond=cond, note=note)

    # expressions
    def expr(self):
        left = self.ternary()
        t = self.t
        if t.kind == "op":
            op = t.text
            if op == ">" and self.peek().text in (">=", ">") and self.peek().pos == t.end:
                op = None               # shifts are built in binary()
            if op in ASSIGN:
                self.take()
                right = self.initializer() if self.at("{") else self.expr()
                return N("Assign", left.line, self.last(), op=op, left=left, right=right)
            if t.text == ">":           # >>= and >>>= come as > >= and > > >=
                run = self.angles()
                if run in (">>=", ">>>="):
                    self.i += 2 if run == ">>=" else 3
                    return N("Assign", left.line, op=run, left=left, right=self.expr(), end=self.last())
        return left

    def angles(self):
        out, k, end = "", self.i, None
        while k < len(self.toks) and self.toks[k].text in (">", ">=", ">>=") and (end is None or self.toks[k].pos == end):
            out += self.toks[k].text
            end = self.toks[k].end
            k += 1
        return out

    def is_lambda(self):
        if self.in_label:
            return False
        if self.t.kind == "id" and self.t.text not in KEYWORDS and self.peek().text == "->":
            return True
        if not self.at("("):
            return False
        depth, k = 0, self.i
        while k < len(self.toks):
            x = self.toks[k].text if self.toks[k].kind == "op" else ""
            depth += (x == "(") - (x == ")")
            k += 1
            if not depth:
                break
        return k < len(self.toks) and self.toks[k].text == "->" and self.toks[k].kind == "op"

    def lambda_(self):
        line, params = self.t.line, []
        if self.maybe("("):
            def typed():
                return self.params()
            got = self.guess(typed)
            if got is None:
                got = []
                while not self.at(")"):
                    at = self.t.line
                    got.append(Var(self.ident(), T("var"), at))
                    if not self.maybe(","):
                        break
                self.take(")")
            params = got
        else:
            params = [Var(self.ident(), T("var"), line)]
        self.take("->")
        body = self.block() if self.at("{") else self.expr()
        return N("Lambda", line, self.last(), params=params, body=body)

    def ternary(self):
        if self.is_lambda():
            return self.lambda_()
        cond = self.binary(0)
        if cond.k == "Lambda":
            return cond
        if self.maybe("?"):
            then = self.expr()
            self.take(":")
            other = self.lambda_() if self.is_lambda() else self.ternary()
            return N("Cond", cond.line, self.last(), cond=cond, then=then, other=other)
        return cond

    def operator(self):
        t = self.t
        if t.kind == "id":
            return ("instanceof", 1) if t.text == "instanceof" else (None, 0)
        if t.kind != "op":
            return None, 0
        if t.text == ">":
            run = self.angles()
            if run in (">>", ">>>"):
                return run, len(run)
            if run.endswith("="):
                return (">=", 1) if run == ">=" else (None, 0)
            return ">", 1
        return (t.text, 1) if t.text in LEVEL else (None, 0)

    def binary(self, low, left=None):
        left = left or self.unary()
        while True:
            op, size = self.operator()
            if op is None or LEVEL[op] <= low:
                return left
            line = self.t.line
            self.i += size
            if op == "instanceof":
                p = self.guess(self.pattern)
                if p is None:
                    self.mods()
                    p = N("Pattern", line, type=self.type(), name=None, parts=[])
                left = N("InstanceOf", left.line, self.last(), e=left, pattern=p)
                continue
            right = self.lambda_() if self.is_lambda() else self.binary(LEVEL[op])
            left = N("Binary", left.line, self.last(), op=op, left=left, right=right, at=line)

    def unary(self):
        t = self.t
        if t.kind == "op":
            if t.text in ("+", "-", "!", "~", "++", "--"):
                self.take()
                e = self.unary()
                if t.text == "-" and e.k == "Lit" and isinstance(e.value, (int, float)) and not isinstance(e.value, bool):
                    return N("Lit", t.line, value=-e.value, type=e.type, text="-" + e.text)
                return N("Unary", t.line, self.last(), op=t.text, e=e, post=False)
            if t.text == "(":
                c = self.guess(self.cast)
                if c is not None:
                    return c
        return self.postfix(self.primary())

    def cast(self):
        line = self.take("(").line
        typ = self.type()
        while self.maybe("&"):
            self.type()
        self.take(")")
        if typ.name in PRIMITIVE and not typ.dims:
            return N("Cast", line, type=typ, e=self.unary(), end=self.last())
        n = self.t
        if n.kind in ("string", "char", "text", "num") or n.kind == "id" and n.text not in ("instanceof",) or n.text in ("(", "!", "~"):
            e = self.lambda_() if self.is_lambda() else self.unary()
            return N("Cast", line, self.last(), type=typ, e=e)
        raise Bad("not a cast")

    def args(self):
        out, keep = [], self.in_label
        self.in_label = 0
        while not self.at(")"):
            out.append(self.expr())
            if not self.maybe(","):
                break
        self.take(")")
        self.in_label = keep
        return out

    def primary(self):
        t = self.t
        line = t.line
        if t.kind in ("string", "text"):
            self.take()
            return N("Lit", line, line + t.text.count("\n"), value=value_of(t), type="String", text=t.text)
        if t.kind == "char":
            self.take()
            return N("Lit", line, value=value_of(t), type="char", text=t.text)
        if t.kind == "num":
            self.take()
            low = t.text.lower()
            hexa = low.startswith("0x")
            typ = "long" if low.endswith("l") else "float" if low.endswith("f") and not hexa else "double" if not hexa and re.search(r"[.ed]", low) and not low.startswith("0b") or "p" in low else "int"
            return N("Lit", line, value=value_of(t), type=typ, text=t.text)
        w = t.text
        if w == "(":
            self.take()
            e = self.expr()
            self.take(")")
            e.paren = True
            return e
        if t.kind != "id" and w != "@":
            raise Bad(f"line {line}: did not expect {w!r}")
        if w in ("true", "false", "null"):
            self.take()
            return N("Lit", line, value={"true": True, "false": False}.get(w), type="null" if w == "null" else "boolean", text=w)
        if w in ("this", "super"):
            self.take()
            if self.at("("):
                self.take()
                return N("Call", line, target=None, name=w, args=self.args(), end=self.last(), targs=[])
            return N("This" if w == "this" else "Super", line)
        if w == "new":
            return self.new(None)
        if w == "switch":
            return self.switch()
        if w in PRIMITIVE:
            typ = self.type()
            if self.maybe("::"):
                self.take("new")
                return N("Ref", line, target=None, type=typ, name="new")
            self.take(".")
            self.take("class")
            return N("ClassLit", line, type=typ)
        if w in KEYWORDS:
            raise Bad(f"line {line}: did not expect {w}")
        # a generic or array type before :: or .class
        if self.peek().text in ("<", "[", "."):
            r = self.guess(self.type_ref)
            if r is not None:
                return r
        self.take()
        if self.at("("):
            self.take()
            return N("Call", line, target=None, name=w, args=self.args(), end=self.last(), targs=[])
        return N("Name", line, name=w)

    def type_ref(self):
        line, typ = self.t.line, self.type()
        if not typ.args and not typ.dims:
            raise Bad("a plain name")
        if self.maybe("::"):
            name = self.take().text
            return N("Ref", line, target=None, type=typ, name=name)
        self.take(".")
        self.take("class")
        return N("ClassLit", line, type=typ)

    def anonymous(self, line, name):
        c = Type("anonymous", f"{name}$anon", line, (), ())
        c.unit, c.outer, c.local, c.extends = self.u, self.cls, True, [T(name)]
        self.u.all_types.append(c)
        self.class_body(c)
        return c

    def new(self, outer):
        line = self.take("new").line
        self.annotations()
        if self.maybe("<"):
            self.type_args()
        typ = self.type(dims=False)
        self.annotations()
        if self.at("["):
            dims, n = [], 0
            while self.at("["):
                self.take()
                if not self.at("]"):
                    dims.append(self.expr())
                self.take("]")
                n += 1
                self.annotations()
            init = self.initializer() if self.at("{") else None
            typ.dims = n
            return N("NewArray", line, self.last(), type=typ, sizes=dims, init=init)
        self.take("(")
        args, body = self.args(), None
        if self.at("{"):
            body = self.anonymous(line, typ.name)
        return N("New", line, self.last(), type=typ, args=args, body=body, outer=outer)

    def postfix(self, e):
        while True:
            t = self.t
            if t.kind != "op":
                return e
            if t.text == ".":
                self.take()
                if self.at("new"):
                    e = self.new(e)
                    continue
                targs = []
                if self.maybe("<"):
                    targs = self.type_args()
                n = self.take()
                if n.text == "class":
                    e = N("ClassLit", e.line, type=T(dotted(e) or "?"))
                elif n.text == "this":
                    e = N("This", e.line, of=dotted(e))
                elif n.text == "super":
                    if self.at("("):
                        self.take()
                        e = N("Call", n.line, target=e, name="super", args=self.args(), end=self.last(), targs=[])
                    else:
                        e = N("Super", e.line, of=dotted(e))
                elif n.kind != "id":
                    raise Bad(f"line {n.line}: did not expect {n.text!r} after a dot")
                elif self.at("("):
                    self.take()
                    e = N("Call", n.line, target=e, name=n.text, args=self.args(), end=self.last(), targs=targs)
                else:
                    e = N("Field", n.line, target=e, name=n.text)
            elif t.text == "[":
                self.take()
                i = self.expr()
                self.take("]")
                e = N("Index", e.line, self.last(), a=e, i=i)
            elif t.text in ("++", "--"):
                self.take()
                e = N("Unary", t.line, op=t.text, e=e, post=True)
            elif t.text == "::":
                self.take()
                if self.maybe("<"):
                    self.type_args()
                e = N("Ref", t.line, target=e, type=None, name=self.take().text)
            else:
                return e


def dotted(e):
    """a.b.c as text, or None when it is something else."""
    if e is None:
        return None
    if e.k == "Name":
        return e.name
    if e.k == "Field":
        left = dotted(e.target)
        return f"{left}.{e.name}" if left else None
    if e.k == "This":
        return "this"
    if e.k == "Super":
        return "super"
    return None


def show(e, limit=80):
    """An expression as short text."""
    if e is None:
        return ""
    k = e.k
    if k == "Lit":
        out = e.text
    elif k in ("Name", "Field"):
        out = dotted(e) or f"{show(e.target, limit)}.{e.name}"
    elif k == "Call":
        out = (show(e.target, limit) + "." if e.target is not None else "") + e.name + "(" + ", ".join(show(a, 30) for a in e.args) + ")"
    elif k == "New":
        out = f"new {e.type}(" + ", ".join(show(a, 30) for a in e.args) + ")"
    elif k == "Binary":
        out = f"{show(e.left, 40)} {e.op} {show(e.right, 40)}"
    elif k == "Unary":
        out = show(e.e, 40) + e.op if e.post else e.op + show(e.e, 40)
    elif k == "Index":
        out = f"{show(e.a, 40)}[{show(e.i, 30)}]"
    elif k == "Cast":
        out = f"({e.type}) {show(e.e, 40)}"
    elif k in ("This", "Super"):
        out = k.lower()
    elif k == "NewArray":
        out = f"new {e.type.name}[" + ", ".join(show(a, 30) for a in e.sizes) + "]"
    elif k == "ClassLit":
        out = f"{e.type}.class"
    else:
        out = k.lower()
    return out if len(out) <= limit else out[:limit - 3] + "..."


def parse(path, source):
    u = Unit(path, source)
    Parser(u).parse()
    return u
