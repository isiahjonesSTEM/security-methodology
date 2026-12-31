"""Reads the grammar of Kotlin, from 1.0 to 2.5, and of Kotlin scripts, into a tree. Nothing is compiled or run.

A file that cannot be read completely keeps every declaration that can be read, and says where the rest begins.
"""
import bisect
import re

HARD = {"as", "break", "class", "continue", "do", "else", "false", "for", "fun", "if", "in", "interface", "is", "null", "object", "package", "return", "super", "this", "throw", "true", "try", "typealias", "val", "var", "when", "while"}
MODIFIERS = {"public", "private", "protected", "internal", "abstract", "final", "open", "sealed", "override", "enum", "annotation", "inner", "data", "value", "inline", "noinline", "crossinline", "reified", "external", "tailrec",
             "operator", "infix", "suspend", "const", "lateinit", "vararg", "companion", "expect", "actual", "header", "impl"}
TOKEN = re.compile(r"""
  (?P<ws>[ \t\r\f]+) | (?P<nl>\n+) | (?P<com>//[^\n]*) | (?P<block>/\*) | (?P<quote>\$*""\"|\$*")
| (?P<num>0[xX][0-9a-fA-F_]+[uU]?L?|0[bB][01_]+[uU]?L?|(?:[0-9][0-9_]*)?\.[0-9][0-9_]*(?:[eE][+-]?[0-9_]+)?[fF]?|[0-9][0-9_]*[eE][+-]?[0-9_]+[fF]?|[0-9][0-9_]*(?:[fF]|[uU]?L?))
| (?P<chr>'(?:[^'\\\n]|\\u[0-9a-fA-F]{0,4}|\\.)*')
| (?P<tick>`[^`\n]+`) | (?P<name>[^\W\d]\w*)
| (?P<op>!in\b|!is\b|===|!==|\.\.<|\.\.\.|as\?|&&|\|\||==|!=|<=|>=|\+=|-=|\*=|/=|%=|\+\+|--|\.\.|\?\.|\?:(?!:)|::|->|=>|!!|;;|[-+*/%<>=!()\[\]{},;.:?@&|$^~\#\\])
""", re.X)
ESCAPE = {"t": "\t", "b": "\b", "n": "\n", "r": "\r", "'": "'", '"': '"', "\\": "\\", "$": "$"}
ASSIGN = {"=", "+=", "-=", "*=", "/=", "%="}
ACROSS = {".", "?.", ":", "as", "as?", "?:", "&&", "||"}                # these may begin a line and still belong to the line before
LEVELS = [("||",), ("&&",), ("==", "!=", "===", "!=="), ("<", ">", "<=", ">="), ("in", "!in", "is", "!is"), ("?:",), ("infix",), ("..", "..<"), ("+", "-"), ("*", "/", "%")]


class N:
    """One node: k says what it is, line where it begins, and the rest depends on k. kttypes.py adds what it knows."""
    t = var = to = up = home = cls = recv = None
    callee, cast, label = "", None, ""
    copies = names_ = None
    guess = False

    def __init__(self, k, line, **kw):
        self.k, self.line = k, line
        self.__dict__.update(kw)

    def __repr__(self):
        return f"{self.k}({show(self)})"


class Problem(ValueError):
    pass


class Tok:
    __slots__ = ("k", "v", "pos", "end", "nl", "parts")

    def __init__(self, k, v, pos, end, nl, parts=None):
        self.k, self.v, self.pos, self.end, self.nl, self.parts = k, v, pos, end, nl, parts

    def __repr__(self):
        return repr(self.v)


class Lexer:
    def __init__(self, source):
        self.s, self.comments, self.lines = source, [], [0]
        find = source.find
        at = find("\n")
        while at >= 0:
            self.lines.append(at + 1)
            at = find("\n", at + 1)

    def line(self, pos):
        return bisect.bisect_right(self.lines, pos)

    def run(self, at=0, inner=False):
        """The tokens from here to the end, or to the } that closes a template."""
        s, out, deep, nl, size, match = self.s, [], 0, False, len(self.s), TOKEN.match
        while at < size:
            m = match(s, at)
            if m is None:
                if s[at] in "\ufeff\x00\x0b\x1a\u200b\xa0":
                    at += 1
                    continue
                if s[at] == '"' or s[at] == "'":
                    raise Problem(f"line {self.line(at)}: text without an end")
                raise Problem(f"line {self.line(at)}: cannot read {s[at:at + 12]!r}")
            kind, begin = m.lastgroup, at
            at = m.end()
            if kind == "ws":
                continue
            if kind == "nl":
                nl = True
                continue
            if kind == "com":
                self.comments.append((self.line(begin), m.group()))
                continue
            if kind == "block":
                level, k = 1, at
                while level:
                    a, b = s.find("*/", k), s.find("/*", k)
                    if a < 0:
                        k = size
                        break
                    if 0 <= b < a:
                        level, k = level + 1, b + 2
                    else:
                        level, k = level - 1, a + 2
                text = s[begin:k]
                self.comments.append((self.line(begin), text))
                nl, at = nl or "\n" in text, k
                continue
            text = m.group()
            if kind == "quote":
                parts, at = self.text(begin, text)
                out.append(Tok("str", s[begin:at], begin, at, nl, parts))
            elif kind == "tick":
                out.append(Tok("name", text[1:-1], begin, at, nl, True))
            elif kind == "name":
                if text == "as" and s[at:at + 1] == "?" and s[at + 1:at + 2] not in (".", ":"):
                    text, at = "as?", at + 1
                out.append(Tok("word" if text in HARD or text == "as?" else "name", text, begin, at, nl))
            elif kind == "op":
                if inner:
                    if text == "{":
                        deep += 1
                    elif text == "}":
                        if not deep:
                            out.append(Tok("eof", "", begin, begin, nl))
                            return out, at
                        deep -= 1
                if text in ("!in", "!is"):
                    out.append(Tok("word", text, begin, at, nl))
                else:
                    out.append(Tok("op", text, begin, at, nl))
            else:
                out.append(Tok(kind, text, begin, at, nl))
            nl = False
        if inner:
            raise Problem(f"line {self.line(at)}: text without an end")
        out.append(Tok("eof", "", size, size, True))
        return out, at

    def text(self, begin, mark):
        """The parts of a text: ("t", characters) and ("e", tokens)."""
        s, need = self.s, max(1, mark.count("$"))
        raw = mark.endswith('""' + '"')
        at, parts, buf, size = begin + len(mark), [], [], len(s)

        def close():
            if buf:
                parts.append(("t", "".join(buf)))
                buf.clear()
        while True:
            if at >= size:
                raise Problem(f"line {self.line(begin)}: text without an end")
            c = s[at]
            if raw:
                if c == '"' and s.startswith('"""', at):
                    n = at
                    while n < size and s[n] == '"':
                        n += 1
                    buf.append('"' * (n - at - 3))
                    close()
                    return parts, n
            else:
                if c == '"':
                    close()
                    return parts, at + 1
                if c == "\n":
                    raise Problem(f"line {self.line(at)}: text without an end")
                if c == "\\":
                    e = s[at + 1:at + 2]
                    if e == "u":
                        code = s[at + 2:at + 6]
                        try:
                            buf.append(chr(int(code, 16)))
                        except ValueError:
                            buf.append(code)
                        at += 6
                    else:
                        buf.append(ESCAPE.get(e, e))
                        at += 2
                    continue
            if c == "$":
                n = at
                while n < size and s[n] == "$":
                    n += 1
                if n - at >= need:
                    after = s[n:n + 1]
                    if after == "{":
                        buf.append("$" * (n - at - need))
                        close()
                        toks, at = self.run(n + 1, True)
                        parts.append(("e", toks))
                        continue
                    if after.isalpha() or after == "_" or after == "`":
                        m = re.compile(r"`[^`\n]+`|\w+").match(s, n)
                        if m:
                            buf.append("$" * (n - at - need))
                            close()
                            name, at = m.group().strip("`"), m.end()
                            parts.append(("e", [Tok("word" if name == "this" else "name", name, n, at, False), Tok("eof", "", at, at, False)]))
                            continue
                buf.append(s[at:n])
                at = n
                continue
            k = at + 1
            while k < size and s[k] not in '"$\\\n':
                k += 1
            buf.append(s[at:k])
            at = k


class Parser:
    def __init__(self, lexer, toks):
        self.lx, self.t, self.i, self.tight = lexer, toks, 0, [False]        # tight: inside of ( or [, where a new line means nothing
        self.quiet = 0

    # ---- tokens
    @property
    def cur(self):
        return self.t[self.i]

    def line(self, t=None):
        return self.lx.line((t or self.t[self.i]).pos)

    def last_line(self):
        t = self.t[self.i - 1] if self.i else self.t[0]
        return self.lx.line(max(t.pos, t.end - 1))

    def at(self, *vs):
        t = self.t[self.i]
        return t.v in vs and t.k in ("op", "word")

    def soft(self, *vs):
        t = self.t[self.i]
        return t.k == "name" and t.v in vs and not t.parts

    def peek(self, n=1):
        return self.t[min(self.i + n, len(self.t) - 1)]

    def fail(self, what):
        t = self.cur
        raise Problem(f"line {self.line(t)}: {what} expected, found {t.v[:30] or 'the end'!r}")

    def take(self, v=None):
        t = self.t[self.i]
        if v is not None and not (t.v == v and t.k in ("op", "word")):
            if v == ">" and t.v == ">=":
                self.t[self.i] = Tok("op", "=", t.pos + 1, t.end, False)
                return Tok("op", ">", t.pos, t.pos + 1, t.nl)
            self.fail(repr(v))
        self.i += 1
        return t

    def skip(self, v):
        if self.at(v):
            self.i += 1
            return True
        return False

    def ident(self):
        t = self.t[self.i]
        if t.k != "name":
            self.fail("name")
        self.i += 1
        return t.v

    def broken(self):
        """A new line stands before this token, and it counts."""
        return self.t[self.i].nl and not self.tight[-1]

    def node(self, k, t, **kw):
        n = N(k, self.lx.line(t.pos), **kw)
        n.pos = t.pos
        return n

    def done(self, n):
        n.stop = self.t[self.i - 1].end
        n.end = self.lx.line(max(n.stop - 1, 0))
        return n

    def attempt(self, what):
        """Try to read it. Go back and give None when that is not possible."""
        i, tight, keep = self.i, list(self.tight), None
        t = self.t[i:i + 1]
        try:
            return what()
        except Problem:
            self.i, self.tight = i, tight
            self.t[i:i + 1] = t
            return keep

    # ---- annotations and modifiers
    def annotation(self, loose=False):
        t = self.take("@")
        a = self.node("Anno", t, name="", args=[], target="")
        if self.cur.k == "name" and self.peek().v == ":" and self.cur.v in ("file", "field", "get", "set", "param", "property", "receiver", "setparam", "delegate", "all"):
            a.target = self.ident()
            self.take(":")
        if self.at("["):
            self.take()
            out = []
            while not self.at("]"):
                out.append(self.anno_body(self.node("Anno", self.cur, name="", args=[], target=a.target)))
                self.skip(",")
            self.take("]")
            return out
        return [self.anno_body(a, loose)]

    def anno_body(self, a, loose=False):
        name = self.ident()
        while self.at(".") and self.peek().k == "name":
            self.take()
            name += "." + self.ident()
        a.name = name
        if self.at("<"):
            self.type_args()
        t = self.cur
        if self.at("(") and not t.nl and (loose or t.pos == self.t[self.i - 1].end):
            a.args = self.arguments()
        return self.done(a)

    def annotations(self):
        out = []
        while self.at("@"):
            out += self.annotation()
        return out

    def modifiers(self):
        """(annotations, modifiers) before a declaration."""
        annos, mods = [], []
        while True:
            if self.at("@"):
                annos += self.annotation(not self.in_params)
                continue
            t = self.cur
            if t.k == "name" and t.v == "context" and self.peek().v == "(" and not t.parts and self.is_context():
                self.take()
                self.take("(")
                self.tight.append(True)
                while not self.at(")"):
                    if self.cur.k == "name" and self.peek().v == ":":
                        name = self.ident()
                        self.take(":")
                        mods.append(("context", name, self.type_()))
                    else:
                        mods.append(("context", "", self.type_()))
                    if not self.skip(","):
                        break
                self.tight.pop()
                self.take(")")
                continue
            if t.k == "name" and t.v in MODIFIERS and not t.parts:
                n = self.peek()
                if n.v == "@" and n.pos == t.end:
                    break
                if n.k == "name" and not (n.nl and t.v not in MODIFIERS) or n.k == "word" and n.v in ("class", "interface", "object", "fun", "val", "var", "typealias") or n.v == "@" or t.v == "companion" and n.v == "{":
                    if n.k == "name" and n.v not in MODIFIERS and n.v not in ("constructor", "init", "get", "set", "context", "entry") and not self.in_params:
                        break
                    self.take()
                    mods.append(t.v)
                    continue
            break
        return annos, mods
    in_params = script = False

    def is_context(self):
        k, deep = self.i + 1, 0
        while self.t[k].k != "eof":
            v = self.t[k].v if self.t[k].k == "op" else ""
            deep += (v == "(") - (v == ")")
            k += 1
            if not deep:
                break
        n = self.t[k]
        return n.v in ("fun", "val", "var", "class", "interface", "object", "@") and n.k in ("word", "op") or n.k == "name" and n.v in MODIFIERS

    # ---- types
    def type_(self):
        t = self.cur
        annos = self.annotations()
        if self.soft("context") and self.peek().v == "(":
            self.take()
            self.take("(")
            while not self.at(")"):
                if self.cur.k == "name" and self.peek().v == ":":
                    self.i += 2
                self.type_()
                self.skip(",")
            self.take(")")
        suspend = False
        if self.soft("suspend") and (self.peek().v in ("(", "@") or self.peek().k == "name"):
            self.take()
            suspend = True
        x = self.one_type(suspend)
        if annos:
            x.annos = annos
        while self.at("&"):
            self.take()
            x = self.node("TBoth", t, l=x, r=self.one_type(False), null=False)
        x.stop = self.t[self.i - 1].end
        return x

    def one_type(self, suspend):
        t = self.cur
        if self.at("("):
            x = self.fun_type(suspend, None)
        elif t.k == "name":
            x = self.user_type()
            self.nullable(x)
            if self.at(".") and self.peek().v == "(" or self.at("?.") and self.peek().v == "(":
                if self.take().v == "?.":
                    x.null = True
                return self.fun_type(suspend, x)
            return x
        elif self.at("*"):
            self.take()
            return self.node("TStar", t, null=False)
        else:
            self.fail("type")
        self.nullable(x)
        if x.k != "TFun" and self.at(".") and self.peek().v == "(":
            self.take()
            return self.fun_type(suspend, x)
        return x

    def nullable(self, x):
        while self.at("?") and not (self.cur.nl and not self.tight[-1]):
            self.take()
            x.null = True
        if self.at("!!") and self.t[self.i - 1].end == self.cur.pos:
            self.take()

    def user_type(self):
        t = self.cur
        name, args = self.ident(), []
        while True:
            if self.at("<") and not self.broken():
                args = self.type_args()
            if self.at(".") and self.peek().k == "name":
                self.take()
                name += "." + self.ident()
                args = []
                continue
            break
        return self.node("TName", t, name=name, args=args, null=False)

    def type_args(self):
        self.take("<")
        self.tight.append(True)
        out = []
        while not self.at(">", ">="):
            way = ""
            self.annotations()
            if self.at("in") or self.soft("out") and self.peek().v not in (",", ">", ".", "<", "?"):
                way = self.take().v
            x = self.type_()
            x.way = way
            out.append(x)
            if not self.skip(","):
                break
        self.tight.pop()
        self.take(">")
        return out

    def fun_type(self, suspend, recv):
        """(A, name: B) -> C, or a type in brackets."""
        t = self.take("(")
        self.tight.append(True)
        params = []
        while not self.at(")"):
            self.annotations()
            while self.soft("vararg", "noinline", "crossinline"):
                self.take()
            name = ""
            if self.cur.k == "name" and self.peek().v == ":":
                name = self.ident()
                self.take(":")
            x = self.type_()
            params.append((name, x))
            if not self.skip(","):
                break
        self.tight.pop()
        self.take(")")
        if not self.at("->"):
            if len(params) == 1 and recv is None:
                x = params[0][1]
                self.nullable(x)
                if self.at(".") and self.peek().v == "(":
                    self.take()
                    return self.fun_type(suspend, x)
                return x
            self.fail("'->'")
        self.take("->")
        ret = self.type_()
        return self.node("TFun", t, recv=recv, params=[p for _, p in params], names=[n for n, _ in params], ret=ret, suspend=suspend, null=False)

    def type_params(self):
        out = []
        if self.at("<"):
            self.take()
            self.tight.append(True)
            while not self.at(">", ">="):
                self.modifiers()
                while self.at("in") or self.soft("out", "reified") and self.peek().k == "name":
                    self.take()
                name, bound = self.ident(), None
                if self.skip(":"):
                    bound = self.type_()
                out.append((name, bound))
                if not self.skip(","):
                    break
            self.tight.pop()
            self.take(">")
        return out

    def where(self, tparams):
        if self.soft("where"):
            self.take()
            while True:
                self.annotations()
                name = self.ident()
                self.take(":")
                bound = self.type_()
                for k, (n, b) in enumerate(tparams):
                    if n == name and b is None:
                        tparams[k] = (n, bound)
                if not self.skip(","):
                    break

    # ---- declarations
    def is_declaration(self):
        """Do modifiers and a declaration begin here?"""
        k = self.i
        t = self.t
        seen = 0
        while True:
            x = t[k]
            if x.v == "@" and x.k == "op":
                k = self.after_annotation(k)
                seen += 1
                continue
            if x.k == "name" and x.v == "context" and t[k + 1].v == "(" and not x.parts:
                i, self.i = self.i, k
                ok = self.is_context()
                self.i = i
                if not ok:
                    return False
                deep, k = 1, k + 2
                while deep and t[k].k != "eof":
                    v = t[k].v if t[k].k == "op" else ""
                    deep += (v == "(") - (v == ")")
                    k += 1
                continue
            if x.k == "name" and x.v in MODIFIERS and not x.parts:
                if t[k + 1].v == "@" and t[k + 1].pos == x.end:
                    return False
                k += 1
                seen += 1
                continue
            break
        if x.k != "word":
            return False
        n = t[k + 1]
        if x.v in ("val", "var", "class", "interface", "typealias"):
            return True
        if x.v == "object":
            return n.k == "name" or k > self.i and "companion" in [y.v for y in t[self.i:k]]
        if x.v == "fun":
            if n.k == "name" and n.v != "interface" or n.v in ("interface", "<", "@"):
                return n.v != "(" and not (n.k == "name" and self.anonymous_receiver(k + 1))
            return n.v == "(" and self.paren_receiver(k + 1)
        return False

    def anonymous_receiver(self, k):
        """fun Int.(x: Int) = ... is a value, not a declaration."""
        t = self.t
        while t[k].k == "name":
            k += 1
            if t[k].v == "<":
                deep = 0
                while t[k].k != "eof":
                    deep += (t[k].v == "<") - (t[k].v == ">")
                    k += 1
                    if not deep:
                        break
            if t[k].v == "?":
                k += 1
            if t[k].v in (".", "?."):
                k += 1
                if t[k].v == "(":
                    return True
                continue
            return False
        return False

    def paren_receiver(self, k):
        t, deep = self.t, 0
        while t[k].k != "eof":
            v = t[k].v if t[k].k == "op" else ""
            deep += (v == "(") - (v == ")")
            k += 1
            if not deep:
                break
        if t[k].v == "?":
            k += 1
        return t[k].v in (".", "?.") and t[k + 1].k == "name"

    def after_annotation(self, k):
        t = self.t
        k += 1
        if t[k].v == "[":
            while t[k].k != "eof" and t[k].v != "]":
                k += 1
            return k + 1
        if t[k + 1].v == ":" and t[k].k == "name" and t[k + 1].pos == t[k].end:
            k += 2
            if t[k].v == "[":
                while t[k].k != "eof" and t[k].v != "]":
                    k += 1
                return k + 1
        k += 1
        while t[k].v == "." and t[k + 1].k == "name":
            k += 2
        if t[k].v == "<":
            deep = 0
            while t[k].k != "eof":
                deep += (t[k].v == "<") - (t[k].v == ">")
                k += 1
                if not deep:
                    break
        if t[k].v == "(" and t[k].k == "op" and not t[k].nl:
            deep = 0
            while t[k].k != "eof":
                v = t[k].v if t[k].k == "op" else ""
                deep += (v == "(") - (v == ")")
                k += 1
                if not deep:
                    break
        return k

    def declaration(self, member=False):
        t = self.cur
        annos, mods = self.modifiers()
        d, at = None, self.line()
        if self.at("{") and "companion" in mods:
            d = self.node("Class", t, name="Companion", kind="companion", tparams=[], params=None, supers=[], body=self.members(), block=True)
        elif self.at("class", "interface") or self.at("fun") and self.peek().v == "interface":
            d = self.class_(t, mods)
        elif self.at("object"):
            d = self.object_(t, mods)
        elif self.at("fun"):
            d = self.fun(t)
        elif self.at("val", "var"):
            d = self.prop(t, member)
        elif self.at("typealias"):
            self.take()
            name = self.ident()
            tp = self.type_params()
            self.take("=")
            d = self.node("Alias", t, name=name, tparams=tp, type=self.type_())
        elif member and self.soft("constructor"):
            d = self.ctor(t)
        elif member and self.soft("init") and self.peek().v == "{":
            self.take()
            d = self.node("Init", t, body=self.block())
        else:
            self.fail("declaration")
        d.at = at
        d.annos, d.mods = annos, [m for m in mods if isinstance(m, str)]
        d.context = [m[1:] for m in mods if not isinstance(m, str)]
        return self.done(d)

    def class_(self, t, mods):
        if self.skip("fun"):
            mods.append("fun")
        kind = self.take().v
        if kind == "class":
            kind = "enum" if "enum" in mods else "annotation" if "annotation" in mods else "class"
        c = self.node("Class", t, name=self.ident(), kind=kind, params=None, supers=[], body=[])
        c.tparams = self.type_params()
        i = self.i
        _, cm = self.modifiers()
        if self.soft("constructor"):
            self.take()
            c.ctor_mods = [m for m in cm if isinstance(m, str)]
        elif self.i != i:
            self.i = i
        if self.at("(") and (not self.cur.nl or self.t[self.i - 1].v == "constructor" or kind != "interface"):
            c.params = self.params(True)
        if self.skip(":"):
            c.supers = self.supers()
        self.where(c.tparams)
        if self.at("{"):
            c.body = self.members(kind == "enum")
        return c

    def supers(self):
        out = []
        while True:
            t = self.cur
            self.annotations()
            x = self.type_()
            s = self.node("Super", t, type=x, args=None, by=None)
            if self.at("("):
                s.args = self.arguments()
            if self.soft("by"):
                self.take()
                s.by = self.expr(no_block=True)
            out.append(self.done(s))
            if not self.skip(","):
                return out

    def object_(self, t, mods):
        self.take("object")
        name = "Companion" if "companion" in mods else ""
        if self.cur.k == "name" and not (name and self.cur.nl):
            name = self.ident()
        c = self.node("Class", t, name=name, kind="companion" if "companion" in mods else "object", tparams=[], params=None, supers=[], body=[])
        if self.skip(":"):
            c.supers = self.supers()
        if self.at("{") and not (self.cur.nl and self.quiet):
            c.body = self.members()
        return c

    def members(self, enum=False):
        self.take("{")
        self.tight.append(False)
        out = []
        if enum:
            while not self.at("}", ";", ";;"):
                if self.at("@") or self.cur.k == "name" and self.peek().v in (",", "(", "{", "}", ";", ";;") or self.cur.k == "name" and self.peek().nl:
                    t = self.cur
                    annos = self.annotations()
                    e = self.node("Entry", t, name=self.ident(), args=[], body=[])
                    e.annos = annos
                    if self.at("("):
                        e.args = self.arguments()
                    if self.at("{"):
                        e.body = self.members()
                    out.append(self.done(e))
                    if not self.skip(","):
                        break
                else:
                    break
            self.skip(";")
        while not self.at("}"):
            if self.skip(";") or self.skip(";;"):
                continue
            if self.cur.k == "eof":
                self.fail("'}'")
            out.append(self.declaration(True))
        self.tight.pop()
        self.take("}")
        return out

    def params(self, of_class=False):
        self.take("(")
        self.tight.append(True)
        keep, self.in_params = self.in_params, True
        out = []
        while not self.at(")"):
            t = self.cur
            annos, mods = self.modifiers()
            kind = ""
            if self.at("val", "var"):
                kind = self.take().v
            p = self.node("Param", t, name=self.ident(), kind=kind, type=None, default=None, mods=[m for m in mods if isinstance(m, str)], annos=annos)
            if self.skip(":"):
                p.type = self.type_()
            if self.skip("="):
                self.in_params = False
                p.default = self.expr()
                self.in_params = True
            out.append(self.done(p))
            if not self.skip(","):
                break
        self.in_params = keep
        self.tight.pop()
        self.take(")")
        return out

    def receiver_and_name(self):
        """a.b.C<T>?.name gives (type, name)."""
        self.annotations()
        if self.at("("):
            x = self.one_type(False)
            if self.at("?"):
                self.take()
                x.null = True
            if self.at("?."):
                x.null = True
                self.take()
            else:
                self.take(".")
            return x, self.ident()
        t, parts, args = self.cur, [], []
        while True:
            name = self.ident()
            if self.at("<") and not parts == [] or self.at("<"):
                i = self.i
                got = self.attempt(self.type_args)
                if got is not None and self.at(".", "?.", "?", "!!"):
                    args = got
                    parts.append(name)
                    null = False
                    while self.skip("?"):
                        null = True
                    v = self.take().v
                    if v == "?.":
                        null = True
                    if null:
                        return self.node("TName", t, name=".".join(parts), args=args, null=True), self.ident()
                    continue
                self.i = i
            if self.at("."):
                self.take()
                parts.append(name)
                args = []
                continue
            if self.at("?.") or self.at("?") and self.peek().v == ".":
                if self.take().v == "?":
                    self.take()
                parts.append(name)
                return self.node("TName", t, name=".".join(parts), args=[], null=True), self.ident()
            break
        if not parts:
            return None, name
        return self.node("TName", t, name=".".join(parts), args=args, null=False), name

    def fun(self, t):
        self.take("fun")
        tp = self.type_params()
        recv, name = self.receiver_and_name()
        f = self.node("Fun", t, name=name, recv_type=recv, tparams=tp + self.type_params(), ret=None, body=None, short=False)
        f.params = self.params()
        self.fun_rest(f)
        return f

    def fun_rest(self, f):
        if self.skip(":"):
            f.ret = self.type_()
        self.where(f.tparams)
        if self.at("{"):
            f.body = self.block()
        elif self.skip("="):
            f.short = True
            x = self.expr()
            b = N("Block", x.line, body=[N("Return", x.line, x=x, label="", made=True)])
            b.body[0].pos = b.pos = x.pos
            b.body[0].stop = b.stop = self.t[self.i - 1].end
            b.end = self.last_line()
            f.body = b

    def ctor(self, t):
        self.take()
        c = self.node("Ctor", t, params=self.params(), to_class=None, body=None, dargs=[])
        if self.skip(":"):
            c.to_class = self.take().v
            c.dargs = self.arguments()
        if self.at("{"):
            c.body = self.block()
        return c

    def names(self, close=")"):
        """The names of val (a, b) = ..., also (val a, val b), (x = name) and [a, b]."""
        self.take()
        self.tight.append(True)
        out = []
        while not self.at(close):
            t = self.cur
            self.annotations()
            kind = self.take().v if self.at("val", "var") else ""
            v = self.node("Name1", t, name=self.ident(), type=None, of="", kind=kind)
            if self.skip(":"):
                v.type = self.type_()
            if self.skip("="):
                v.of = self.ident()
            out.append(self.done(v))
            if not self.skip(","):
                break
        self.tight.pop()
        self.take(close)
        return out

    def prop(self, t, member):
        kind = self.take().v
        p = self.node("Prop", t, kind=kind, name="", names=None, recv_type=None, type=None, init=None, by=None, getter=None, setter=None, field=None)
        p.tparams = self.type_params()
        if self.at("(") and not self.paren_receiver(self.i):
            p.names = self.names()
        elif self.at("["):
            p.names = self.names("]")
        else:
            p.recv_type, p.name = self.receiver_and_name()
        if self.skip(":"):
            p.type = self.type_()
        self.where(p.tparams)
        if self.at("="):
            self.take()
            p.init = self.expr()
        elif self.soft("by"):
            self.take()
            p.by = self.expr()
        while True:
            i = self.i
            if self.skip(";") and not (member or self.quiet == 0):
                self.i = i
                break
            a = self.cur
            annos, mods = self.modifiers()
            if self.soft("get", "set") and (self.peek().v == "(" or self.peek().nl or self.peek().v in ("}", ";") or mods) and (member or len(self.tight) == 1 and not self.script or self.peek().v == "(" and self.accessor()):
                which = self.ident()
                g = self.node("Fun", a, name=which, recv_type=p.recv_type, tparams=[], params=[], ret=None, body=None, short=False)
                g.annos, g.mods, g.context = annos, [m for m in mods if isinstance(m, str)], []
                if self.at("("):
                    g.params = self.params()
                    self.fun_rest(g)
                self.done(g)
                if which == "get":
                    p.getter = g
                else:
                    p.setter = g
                continue
            if self.soft("field") and self.peek().v in ("=", ":") and member:
                self.take()
                p.field_type = self.type_() if self.skip(":") else None
                p.field = self.expr() if self.skip("=") else None
                continue
            self.i = i
            break
        return p

    def accessor(self):
        """get() = ... or get() { ... } behind a property outside of a class."""
        k = self.i + 2
        if self.cur.v == "get" and self.t[k].v != ")" or self.t[k].k not in ("name", "op") or self.t[k].k == "name" and self.t[k + 1].v not in (")", ":"):
            return False
        while self.t[k].k != "eof" and self.t[k].v != ")":
            k += 1
        return self.t[k + 1].v in ("=", "{", ":") and self.t[k + 1].k == "op"

    # ---- statements
    def block(self):
        t = self.take("{")
        self.tight.append(False)
        body = self.statements()
        self.tight.pop()
        self.take("}")
        return self.done(self.node("Block", t, body=body))

    def statements(self):
        out = []
        while not self.at("}") and self.cur.k != "eof":
            if self.skip(";") or self.skip(";;"):
                continue
            out.append(self.statement())
            if not (self.at("}", ";", ";;") or self.cur.k == "eof" or self.cur.nl):
                self.fail("end of the line")
        return out

    def statement(self):
        t = self.cur
        if self.is_declaration():
            return self.declaration()
        if (self.at("(") or self.at("[")) and self.peek().v in ("val", "var") and self.peek().k == "word":
            names = self.names(")" if t.v == "(" else "]")
            self.take("=")
            p = self.node("Prop", t, kind=names[0].kind if names else "val", name="", names=names, recv_type=None, type=None, init=self.expr(), by=None, getter=None, setter=None, field=None, tparams=[], annos=[], mods=[], context=[])
            return self.done(p)
        annos = []
        while self.at("@"):
            annos += self.annotation()
        if t.k == "name" and self.peek().v == "@" and self.peek().pos == t.end and self.cur is t:
            self.take()
            self.take()
            s = self.statement()
            s.label = t.v
            return s
        if self.at("for"):
            s = self.for_(t)
        elif self.at("while"):
            self.take()
            s = self.node("While", t, cond=self.paren(), body=None)
            s.body = self.body()
        elif self.at("do"):
            self.take()
            s = self.node("Do", t, body=N("Block", self.line(t), body=[]) if self.at("while") else self.body(), cond=None)
            self.take("while")
            s.cond = self.paren()
        else:
            x = self.expr()
            if self.cur.v in ASSIGN and self.cur.k == "op" and not self.broken():
                op = self.take().v
                s = self.node("Assign", t, op=op, l=x, r=self.expr())
            else:
                s = x
                s.pos = min(s.pos, t.pos)
        if annos:
            s.marks = annos
        return self.done(s)

    def paren(self):
        self.take("(")
        self.tight.append(True)
        x = self.expr()
        self.tight.pop()
        self.take(")")
        return x

    def body(self):
        """The body of a loop or branch: a block, or one statement, or nothing."""
        t = self.cur
        if self.at("{"):
            return self.block()
        if self.at(";"):
            return self.node("Block", t, body=[], end=self.line(t), stop=t.pos)
        self.tight.append(False)
        s = self.statement()
        self.tight.pop()
        b = self.node("Block", t, body=[s], bare=True)
        return self.done(b)

    def for_(self, t):
        self.take("for")
        self.take("(")
        self.tight.append(True)
        self.annotations()
        if self.at("val", "var"):
            self.take()
        v = self.cur
        if self.at("("):
            names = self.names()
        elif self.at("["):
            names = self.names("]")
        else:
            n = self.node("Name1", v, name=self.ident(), type=None, of="", kind="")
            if self.skip(":"):
                n.type = self.type_()
            names = None
            one = self.done(n)
        self.take("in")
        x = self.expr()
        self.tight.pop()
        self.take(")")
        f = self.node("For", t, names=names if names is not None else [one], split=names is not None, x=x, body=None)
        f.body = self.body()
        return f

    # ---- expressions
    no_block = False

    def expr(self, no_block=False):
        if no_block:                    # in "class A : B by x {" the { begins the class
            keep, self.no_block = self.no_block, True
            try:
                return self.binary(0)
            finally:
                self.no_block = keep
        keep, self.no_block = self.no_block, False
        try:
            return self.binary(0)
        finally:
            self.no_block = keep

    def binary(self, level):
        if level == len(LEVELS):
            return self.cast_()
        t = self.cur
        x = self.binary(level + 1)
        ops = LEVELS[level]
        while True:
            c = self.cur
            if c.nl and not self.tight[-1] and c.v not in ACROSS:
                return x
            if ops[0] == "infix":
                if c.k != "name":
                    return x
                if c.v in ("by", "where") and self.no_block:
                    return x
                self.take()
                x = self.node("Infix", t, name=c.v, l=x, r=self.binary(level + 1))
                x.at = self.lx.line(c.pos)
            elif c.k not in ("op", "word") or c.v not in ops:
                return x
            elif c.v in ("is", "!is"):
                self.take()
                x = self.node("Is", t, x=x, type=self.type_(), neg=c.v == "!is")
            else:
                self.take()
                x = self.node("Binary", t, op=c.v, l=x, r=self.binary(level + 1))
                x.at = self.lx.line(c.pos)
            self.done(x)

    def cast_(self):
        t = self.cur
        x = self.prefix()
        while self.at("as", "as?"):
            v = self.take().v
            x = self.done(self.node("As", t, x=x, type=self.type_(), safe=v == "as?"))
        return x

    def prefix(self):
        t = self.cur
        if t.k == "op":
            if t.v in ("-", "+", "!", "++", "--"):
                self.take()
                return self.done(self.node("Unary", t, op=t.v, x=self.prefix()))
            if t.v == "!!":
                self.take()
                x = self.prefix()
                return self.done(self.node("Unary", t, op="!", x=self.done(self.node("Unary", t, op="!", x=x))))
            if t.v == "@":
                self.annotations()
                return self.prefix()
        if t.k == "name" and self.peek().v == "@" and self.peek().pos == t.end:
            self.take()
            self.take()
            x = self.statement() if self.at("for", "while", "do") else self.prefix()
            x.label = t.v
            return x
        return self.postfix()

    def postfix(self):
        t = self.cur
        x = self.atom()
        while True:
            c = self.cur
            if c.k == "eof" or c.nl and not self.tight[-1] and c.v not in ACROSS:
                break
            if c.k == "name" and self.peek().v == "@" and self.peek().pos == c.end and self.peek(2).v == "{" and not self.no_block:
                x = self.done(self.call(t, x, []))
                continue
            if c.k != "op":
                break
            v = c.v
            if v == "@" and not self.no_block:
                i = self.i
                if self.attempt(self.annotations) is not None and self.at("{"):
                    x = self.done(self.call(t, x, []))
                    continue
                self.i = i
                break
            if v in (".", "?."):
                self.take()
                if self.at("(") or self.at("{"):
                    f = self.atom()
                    x = self.node("Sel", t, x=x, name="", safe=v == "?.", fn=f)
                else:
                    n = self.cur
                    if n.k == "word" and n.v == "class":
                        self.take()
                    elif n.k == "name":
                        self.take()
                    else:
                        self.fail("name")
                    x = self.node("Sel", t, x=x, name=n.v, safe=v == "?.")
                    x.at = self.lx.line(n.pos)
            elif v == "::":
                self.take()
                n = self.take()
                if n.k not in ("name", "word"):
                    self.fail("name")
                x = self.node("Ref", t, x=x, name=n.v)
            elif v == "?" and self.peek().v in ("::", ".", "?"):
                self.take()
                continue
            elif v == "(":
                x = self.call(t, x, [])
            elif v == "{":
                if self.no_block:
                    break
                x = self.call(t, x, [])
            elif v == "[":
                self.take()
                self.tight.append(True)
                idx = []
                while not self.at("]"):
                    idx.append(self.expr())
                    if not self.skip(","):
                        break
                self.tight.pop()
                self.take("]")
                x = self.node("Index", t, x=x, idx=idx)
            elif v in ("++", "--"):
                self.take()
                x = self.node("Post", t, op=v, x=x)
            elif v == "!!":
                self.take()
                x = self.node("Sure", t, x=x)
            elif v == "<" and x.k in ("Name", "Sel"):
                got = self.attempt(self.call_types)
                if got is None:
                    break
                if self.at("(") and not self.broken() or self.at("{") and not self.broken():
                    x = self.call(t, x, got)
                else:
                    x.targs = got
            else:
                break
            self.done(x)
        return x

    def call_types(self):
        got = self.type_args()
        n = self.cur
        if n.k in ("num", "str", "chr") or n.k == "name" and not self.broken() or n.k == "word" and n.v in ("this", "super", "null", "true", "false", "if", "when", "try", "object", "fun") or n.k == "op" and n.v in ("+", "-", "!", "++", "--", "<", ">", "@"):
            raise Problem("not types")
        return got

    def call(self, t, fn, targs):
        c = self.node("Call", t, fn=fn, targs=targs, args=[])
        c.at = getattr(fn, "at", c.line)
        if self.at("("):
            c.args = self.arguments()
        while not self.no_block:
            i = self.i
            if self.at("@"):
                got = self.attempt(self.annotations)
                if got is None or not self.at("{"):
                    self.i = i
                    break
            label = ""
            if self.cur.k == "name" and self.peek().v == "@" and self.peek().pos == self.cur.end and self.peek(2).v == "{":
                label = self.cur.v
                self.i += 2
            if not self.at("{"):
                self.i = i
                break
            f = self.lambda_()
            f.label = label
            a = N("Arg", f.line, name="", x=f, spread=False, behind=True)
            a.pos, a.stop = f.pos, f.stop
            c.args.append(a)
        return c

    def arguments(self):
        self.take("(")
        self.tight.append(True)
        out = []
        while not self.at(")"):
            t = self.cur
            a = self.node("Arg", t, name="", x=None, spread=False, behind=False)
            self.annotations() if self.at("@") else None
            if self.cur.k == "name" and self.peek().v == "=" and self.peek().k == "op":
                a.name = self.ident()
                self.take()
            if self.skip("*"):
                a.spread = True
            a.x = self.expr()
            out.append(self.done(a))
            if not self.skip(","):
                break
        self.tight.pop()
        self.take(")")
        return out

    def lambda_(self):
        t = self.take("{")
        self.tight.append(False)
        params, arrow = [], False
        if self.has_arrow():
            arrow = True
            while not self.at("->"):
                p = self.cur
                self.annotations()
                if self.at("(") or self.at("["):
                    v = self.node("Param", p, name="", names=self.names(")" if self.at("(") else "]"), type=None, default=None, kind="", mods=[], annos=[])
                else:
                    v = self.node("Param", p, name=self.ident(), names=None, type=None, default=None, kind="", mods=[], annos=[])
                if self.skip(":"):
                    v.type = self.type_()
                params.append(self.done(v))
                if not self.skip(","):
                    break
            self.take("->")
        b = self.node("Block", self.cur, body=self.statements())
        self.tight.pop()
        self.take("}")
        self.done(b)
        return self.done(self.node("Lambda", t, params=params, arrow=arrow, body=b))

    def has_arrow(self):
        """{ a, b -> begins with names."""
        k, t, deep = self.i, self.t, 0
        if t[k].v == "->":
            return True
        while t[k].k != "eof":
            v = t[k].v if t[k].k in ("op", "word") else ""
            if v in ("(", "<", "["):
                deep += 1
            elif v in (")", ">", "]"):
                deep -= 1
                if deep < 0:
                    return False
            elif v == "->":
                if not deep:
                    return True
            elif v in ("{", "}", ";", "=", "==", "&&", "||", "+", "-", "!!", "?:", "if", "when", "val", "var", "return", "for", "while", "try", "throw", "is", "as", "in", "!") and not (v in ("val", "var", "=", "in") and deep):
                return False
            elif t[k].k in ("str", "num", "chr"):
                return False
            elif v in (".", "?.") and not deep and not self.typed(k):
                return False
            k += 1
        return False

    def typed(self, k):
        """The dot stands in a type: { a: b.C -> ..."""
        while k > self.i:
            k -= 1
            if self.t[k].v == ":":
                return True
            if self.t[k].v in (",", ")"):
                return False
        return False

    def atom(self):
        t = self.cur
        if t.k == "name":
            if t.v == "suspend" and self.peek().v == "{" and not self.peek().nl:
                self.take()
                x = self.lambda_()
                x.suspend = True
                return x
            if t.v == "suspend" and self.peek().v == "fun":
                self.take()
                x = self.atom()
                x.suspend = True
                return x
            self.take()
            return self.done(self.node("Name", t, name=t.v))
        if t.k == "num":
            self.take()
            return self.done(self.node("Lit", t, kind="num", text=t.v, value=number(t.v)))
        if t.k == "chr":
            self.take()
            return self.done(self.node("Lit", t, kind="chr", text=t.v, value=unchar(t.v)))
        if t.k == "str":
            self.take()
            parts = []
            for kind, v in t.parts:
                if kind == "t":
                    parts.append(N("Lit", self.lx.line(t.pos), kind="str", text=v, value=v))
                    parts[-1].pos = parts[-1].stop = t.pos
                else:
                    p = Parser(self.lx, v)
                    body = p.statements() if len(v) > 1 else []
                    if p.cur.k != "eof":
                        p.fail("end of the value")
                    parts.append(body[0] if len(body) == 1 else N("Block", self.lx.line(v[0].pos), body=body, pos=v[0].pos, stop=v[-1].end))
            if not parts or len(parts) == 1 and parts[0].k == "Lit" and parts[0].kind == "str" and t.parts and t.parts[0][0] == "t":
                x = self.node("Lit", t, kind="str", text=t.v, value=parts[0].value if parts else "")
            else:
                x = self.node("Str", t, parts=parts, text=t.v)
            x.raw = '"""' in t.v[:12]
            return self.done(x)
        if t.k == "op":
            if t.v == "(":
                x = self.paren()
                return self.done(self.node("Paren", t, x=x))
            if t.v == "{":
                return self.lambda_()
            if t.v == "[":
                self.take()
                self.tight.append(True)
                items = []
                while not self.at("]"):
                    if self.skip("*"):
                        pass
                    items.append(self.expr())
                    if not self.skip(","):
                        break
                self.tight.pop()
                self.take("]")
                return self.done(self.node("List", t, items=items))
            if t.v == "::":
                self.take()
                n = self.take()
                return self.done(self.node("Ref", t, x=None, name=n.v))
            self.fail("value")
        if t.k != "word":
            self.fail("value")
        v = t.v
        if v in ("true", "false", "null"):
            self.take()
            return self.done(self.node("Lit", t, kind="null" if v == "null" else "bool", text=v, value={"true": True, "false": False, "null": None}[v]))
        if v == "this":
            self.take()
            return self.done(self.node("This", t, label=self.label()))
        if v == "super":
            self.take()
            if self.at("<"):
                self.type_args()
            return self.done(self.node("Super1", t, label=self.label()))
        if v == "if":
            return self.if_(t)
        if v == "when":
            return self.when(t)
        if v == "try":
            return self.try_(t)
        if v == "return":
            self.take()
            lab = self.label()
            x = None
            if not self.ends():
                x = self.expr()
            return self.done(self.node("Return", t, x=x, label=lab))
        if v == "throw":
            self.take()
            return self.done(self.node("Throw", t, x=self.expr()))
        if v in ("break", "continue"):
            self.take()
            return self.done(self.node("Branch", t, how=v, label=self.label()))
        if v == "object":
            self.take()
            c = self.node("Object", t, name="", kind="object", supers=[], body=[], tparams=[], params=None, annos=[], mods=[], context=[])
            if self.skip(":"):
                c.supers = self.supers()
            if self.at("{"):
                c.body = self.members()
            return self.done(c)
        if v == "fun":
            self.take()
            recv = None
            if not self.at("("):
                recv = self.user_type()
                self.nullable(recv)
                self.take(".")
            f = self.node("FunLit", t, name="", recv_type=recv, tparams=[], params=self.params(), ret=None, body=None, short=False)
            self.fun_rest(f)
            return self.done(f)
        self.fail("value")

    def label(self):
        if self.at("@") and self.cur.pos == self.t[self.i - 1].end and self.peek().k == "name":
            self.take()
            return self.ident()
        return ""

    def ends(self):
        c = self.cur
        return c.k == "eof" or c.k == "op" and c.v in ("}", ")", "]", ",", ";", ";;", "?:", "->", ":") or c.nl and not self.tight[-1] or c.k == "word" and c.v == "else"

    def if_(self, t):
        self.take("if")
        cond = self.paren()
        x = self.node("If", t, cond=cond, then=None, els=None)
        if self.at("else"):
            x.then = self.node("Block", t, body=[], stop=self.cur.pos, end=self.line())
        elif self.at(";") and self.peek().v == "else":
            self.take()
            x.then = self.node("Block", t, body=[], stop=self.cur.pos, end=self.line())
        else:
            x.then = self.branch()
        i = self.i
        self.skip(";")
        if self.at("else") and self.peek().v != "->":
            self.take()
            x.els = self.branch()
        else:
            self.i = i
        return self.done(x)

    def branch(self):
        """The part behind if, else or -> as a block."""
        if self.at("{"):
            self.i += 1
            arrow = self.has_arrow()
            self.i -= 1
            if not arrow:
                return self.block()
        t = self.cur
        if self.at(";", ")", "}", ","):
            return self.node("Block", t, body=[], stop=t.pos, end=self.line(t))
        s = self.statement()
        return self.done(self.node("Block", t, body=[s], bare=True))

    def when(self, t):
        self.take("when")
        x = self.node("When", t, subject=None, var_=None, cases=[])
        if self.at("("):
            self.take()
            self.tight.append(True)
            self.annotations()
            if self.at("val"):
                p = self.cur
                self.take()
                n = self.node("Name1", p, name=self.ident(), type=None, of="", kind="val")
                if self.skip(":"):
                    n.type = self.type_()
                self.take("=")
                x.var_ = self.done(n)
            x.subject = self.expr()
            self.tight.pop()
            self.take(")")
        self.take("{")
        self.tight.append(False)
        while not self.at("}"):
            if self.skip(";"):
                continue
            c = self.node("Case", self.cur, conds=None, guard=None, body=None)
            if self.at("else"):
                self.take()
                if self.at("if"):
                    self.take()
                    c.guard = self.expr()
            else:
                c.conds = []
                while not self.at("->"):
                    k = self.cur
                    if self.at("in", "!in"):
                        self.take()
                        c.conds.append(self.done(self.node("InTest", k, neg=k.v == "!in", x=self.expr())))
                    elif self.at("is", "!is"):
                        self.take()
                        c.conds.append(self.done(self.node("IsTest", k, neg=k.v == "!is", type=self.type_())))
                    else:
                        self.tight.append(True)     # nothing but -> or a comma can come after it, so a line may begin with ==
                        c.conds.append(self.expr())
                        self.tight.pop()
                    if not self.skip(","):
                        break
                if self.at("if"):
                    self.take()
                    c.guard = self.expr()
            self.take("->")
            c.body = self.branch()
            x.cases.append(self.done(c))
        self.tight.pop()
        self.take("}")
        return self.done(x)

    def try_(self, t):
        self.take("try")
        x = self.node("Try", t, body=self.block(), catches=[], fin=None)
        while self.soft("catch") and self.peek().v == "(":
            c = self.cur
            self.take()
            self.take("(")
            self.tight.append(True)
            self.annotations()
            name = self.ident()
            self.take(":")
            typ = self.type_()
            self.skip(",")
            self.tight.pop()
            self.take(")")
            x.catches.append(self.done(self.node("Catch", c, name=name, type=typ, body=self.block())))
        if self.soft("finally") and self.peek().v == "{":
            self.take()
            x.fin = self.block()
        return self.done(x)


def number(text):
    s = text.replace("_", "")
    low = s.lower()
    try:
        if low.startswith("0x"):
            return int(low.rstrip("ul"), 16)
        if low.startswith("0b"):
            return int(low.rstrip("ul"), 2)
        if re.fullmatch(r"[0-9]+(u?l?|u)", low):
            return int(low.rstrip("ul"))
        return float(low.rstrip("f"))
    except ValueError:
        return None


def unchar(text):
    s = text[1:-1]
    if s.startswith("\\u"):
        try:
            return chr(int(s[2:], 16))
        except ValueError:
            return ""
    if s.startswith("\\"):
        return ESCAPE.get(s[1:], s[1:])
    return s


def type_text(x):
    if x is None:
        return ""
    q = "?" if x.null else ""
    if x.k == "TName":
        return x.name + (f"<{', '.join(map(type_text, x.args))}>" if x.args else "") + q
    if x.k == "TFun":
        s = ("suspend " if x.suspend else "") + (type_text(x.recv) + "." if x.recv is not None else "") + f"({', '.join(map(type_text, x.params))}) -> {type_text(x.ret)}"
        return f"({s})?" if q else s
    if x.k == "TBoth":
        return f"{type_text(x.l)} & {type_text(x.r)}"
    return "*"


def show(x, limit=80):
    """An expression or type as short text."""
    if x is None:
        return ""
    k = x.k
    if k in ("TName", "TFun", "TBoth", "TStar"):
        return type_text(x)
    if k == "Name":
        return x.name
    if k in ("Lit", "Str"):
        s = x.text if k == "Str" or x.kind != "str" or x.text[:1] in '"$' else repr(x.text)
        return s if len(s) < 60 else s[:57] + "..."
    if k == "Sel":
        return f"{show(x.x)}{'?.' if x.safe else '.'}{x.name or show(x.fn)}"
    if k == "Call":
        inner = [("" if not a.name else a.name + " = ") + ("*" if a.spread else "") + show(a.x) for a in x.args if not a.behind]
        tail = " { ... }" if any(a.behind for a in x.args) else ""
        return f"{show(x.fn)}" + (f"({', '.join(inner)})" if inner or not tail else "") + tail
    if k == "Index":
        return f"{show(x.x)}[{', '.join(map(show, x.idx))}]"
    if k == "Sure":
        return show(x.x) + "!!"
    if k == "Post":
        return show(x.x) + x.op
    if k == "Unary":
        return x.op + show(x.x)
    if k == "Paren":
        return f"({show(x.x)})"
    if k == "Binary":
        return f"{show(x.l)} {x.op} {show(x.r)}"
    if k == "Infix":
        return f"{show(x.l)} {x.name} {show(x.r)}"
    if k == "Assign":
        return f"{show(x.l)} {x.op} {show(x.r)}"
    if k == "Is":
        return f"{show(x.x)} {'!is' if x.neg else 'is'} {type_text(x.type)}"
    if k == "As":
        return f"{show(x.x)} {'as?' if x.safe else 'as'} {type_text(x.type)}"
    if k == "Ref":
        return f"{show(x.x)}::{x.name}"
    if k == "This":
        return "this" + ("@" + x.label if x.label else "")
    if k == "Super1":
        return "super"
    if k in ("Lambda", "FunLit"):
        return "{ ... }"
    if k == "Return":
        return "return " + show(x.x)
    if k == "Throw":
        return "throw " + show(x.x)
    if k == "If":
        return f"if ({show(x.cond)}) ..."
    if k == "When":
        return f"when ({show(x.subject)}) ..."
    if k == "Object":
        return "object : " + ", ".join(type_text(s.type) for s in x.supers)
    if k == "List":
        return f"[{', '.join(map(show, x.items))}]"
    if k == "InTest":
        return ("!in " if x.neg else "in ") + show(x.x)
    if k == "IsTest":
        return ("!is " if x.neg else "is ") + type_text(x.type)
    if k in ("Prop", "Fun", "Class", "Param", "Name1"):
        return x.name
    return k.lower()


ADDED = frozenset(("up", "home", "var", "t", "to", "func", "recv", "vars", "cls", "owner", "info", "cast", "outer", "of_lambda", "made_type", "flow", "copies", "made", "places", "tab", "was"))      # what the checks add to the tree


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


INNER = ("Lambda", "FunLit", "Fun", "Class", "Object")


def walk(x, into=True):
    """The node and everything below it, in the order of the source. into=False stays out of functions and classes inside of functions."""
    stack = [x]
    while stack:
        n = stack.pop()
        yield n
        if not into and n.k in INNER and n is not x:
            continue
        stack.extend(reversed(list(kids(n))))


class Func:
    """A function, constructor, init block, getter, or lambda."""

    def __init__(self, unit, node, name, cls=None, outer=None, kind="fun"):
        self.unit, self.node, self.name, self.cls, self.outer, self.kind = unit, node, name, cls, outer, kind
        self.body, self.line, self.end = node.body, node.line, getattr(node, "end", node.line)
        self.params = getattr(node, "params", None) or []
        self.mods, self.annos = getattr(node, "mods", None) or [], getattr(node, "annos", None) or []
        self.recv_type = getattr(node, "recv_type", None)
        self.suspend = "suspend" in self.mods or getattr(node, "suspend", False)
        self.inner, self.vars, self.recv_var = [], [], None
        place = cls.path if cls is not None else ""
        if outer is not None:
            self.scope = f"{outer.scope}.{name}"
        else:
            self.scope = (place + "." if place else "") + (type_text(self.recv_type).split("<")[0].rstrip("?") + "." if self.recv_type is not None else "") + name

    def __repr__(self):
        return self.scope

    def anno(self, *names):
        return any(a.name.rsplit(".", 1)[-1] in names for a in self.annos)


class Cls:
    """A class, interface, object or enum."""

    def __init__(self, unit, node, name, outer=None, func=None):
        self.unit, self.node, self.name, self.outer, self.func = unit, node, name, outer, func
        self.kind, self.mods, self.annos = node.kind, node.mods, node.annos
        self.path = (outer.path + "." if outer is not None else "") + name
        self.full = (unit.package + "." if unit.package else "") + self.path
        self.line, self.end = node.line, getattr(node, "end", node.line)
        self.funcs, self.props, self.classes, self.entries = [], {}, [], []
        self.tparams = [n for n, _ in node.tparams] if hasattr(node, "tparams") else []
        self.supers = []                # filled by kttypes

    def __repr__(self):
        return self.full

    def anno(self, *names):
        return any(a.name.rsplit(".", 1)[-1] in names for a in self.annos)

    def super_names(self):
        return [type_text(s.type).split("<")[0].rsplit(".", 1)[-1] for s in self.node.supers]


class Unit:
    """One file: its package, imports, declarations, classes and functions."""

    def __init__(self, path, source):
        self.path, self.source, self.lines, self.problems = path, source, source.split("\n"), []
        self.package, self.imports, self.stars, self.import_lines = "", {}, [], {}
        self.decls, self.funcs, self.classes, self.props, self.aliases, self.comments, self.annos = [], [], [], [], {}, [], []
        self.script = path.endswith(".kts")
        self.main = None                # the statements of a script

    def text(self, a, b=None):
        return "\n".join(self.lines[a - 1:b or a])


def parse(path, source):
    """The Unit of a file."""
    source = source.replace("\r\n", "\n").replace("\r", "\n")
    u = Unit(path, source)
    if source.startswith("#!"):
        source = "//" + source[2:]
    lx = Lexer(source)
    try:
        toks, _ = lx.run()
    except Problem as e:
        u.problems.append(str(e))
        toks = partly(lx, source)
    u.comments = lx.comments
    p = Parser(lx, toks)
    p.script = u.script
    header(p, u)
    script = []
    while p.cur.k != "eof":
        if p.skip(";") or p.skip(";;"):
            continue
        start = p.i
        p.tight, p.in_params, p.no_block = [False], False, False
        try:
            if u.script:
                s = p.statement()
                if s.k in ("Fun", "Class", "Alias"):
                    u.decls.append(s)
                script.append(s)
            else:
                u.decls.append(p.declaration())
        except Problem as e:
            u.problems.append(str(e))
            if len(u.problems) > 20:
                break
            p.i = max(p.i, start + 1)
            while p.cur.k != "eof" and not (p.cur.pos in first(lx) and (p.cur.k == "word" and p.cur.v in ("fun", "val", "var", "class", "interface", "object", "typealias") or p.cur.k == "name" and p.cur.v in MODIFIERS or p.cur.v == "@")):
                p.i += 1
    if u.script:
        b = N("Block", 1, body=script, pos=0, stop=len(source), end=len(u.lines))
        m = N("Fun", 1, name="script", recv_type=None, tparams=[], params=[], ret=None, body=b, short=False, mods=[], annos=[], context=[], end=len(u.lines), pos=0, stop=len(source))
        u.main = Func(u, m, "script", kind="script")
        u.funcs.append(u.main)
        nest(u, u.main, b, None)
        u.decls = [d for d in u.decls if d.k == "Alias"]
    for d in u.decls:
        declare(u, d, None)
    return u


def first(lx):
    got = getattr(lx, "first", None)
    if got is None:
        got = lx.first = set(lx.lines)
    return got


def partly(lx, source):
    """The tokens up to the place that cannot be read."""
    lx.comments.clear()
    out, _ = [], None
    at = 0
    for m in re.finditer(r"(?m)^(?=[@a-z])", source):
        if m.start() == at:
            continue
        try:
            part = Lexer(source[:m.start()])
            toks, _ = part.run()
            out, lx.comments, at = toks, part.comments, m.start()
        except Problem:
            break
    return out or [Tok("eof", "", 0, 0, True)]


def header(p, u):
    while p.at("@") and p.peek().v == "file":
        got = p.attempt(p.annotation)
        if got is None:
            break
        u.annos += got
    try:
        if p.at("package"):
            p.take()
            name = p.ident()
            while p.skip("."):
                name += "." + p.take().v
            u.package = name
        while p.skip(";"):
            pass
        while p.soft("import"):
            t = p.take()
            name, star = p.take().v, False
            while p.skip("."):
                if p.skip("*"):
                    star = True
                    break
                name += "." + p.take().v
            line = p.line(t)
            if star:
                u.stars.append(name)
                u.import_lines[name + ".*"] = line
            else:
                short = name.rsplit(".", 1)[-1]
                if p.at("as"):
                    p.take()
                    short = p.ident()
                u.imports[short] = name
                u.import_lines[name] = line
            while p.skip(";"):
                pass
    except Problem as e:
        u.problems.append(str(e))


def declare(u, d, c):
    """Register a declaration and everything inside of it. c is the class around it."""
    if d.k == "Alias":
        u.aliases[(c.path + "." if c else "") + d.name] = d
    elif d.k in ("Class", "Object"):
        classes(u, d, c, None)
    elif d.k == "Fun":
        f = Func(u, d, d.name, c)
        d.func = f
        u.funcs.append(f)
        if c is not None:
            c.funcs.append(f)
        defaults(u, f, d)
        nest(u, f, d.body, c)
    elif d.k == "Prop":
        prop(u, d, c)
    elif d.k in ("Init", "Ctor"):
        f = Func(u, d, "init" if d.k == "Init" else "constructor", c, kind="init" if d.k == "Init" else "ctor")
        d.func = f
        u.funcs.append(f)
        c.funcs.append(f)
        if d.k == "Ctor":
            defaults(u, f, d)
            for a in d.dargs:
                nest(u, f, a, c)
        if d.body is not None:
            nest(u, f, d.body, c)


def defaults(u, f, d):
    for p in d.params:
        if p.default is not None:
            nest(u, f, p.default, f.cls)


def prop(u, d, c):
    d.cls = c
    if c is not None:
        for n in ([d.name] if d.names is None else [x.name for x in d.names]):
            c.props[(type_text(d.recv_type) + "." if d.recv_type is not None else "") + n] = d
    else:
        u.props.append(d)
    f = Func(u, N("Fun", d.line, name=d.name, body=N("Block", d.line, body=[]), params=[], end=d.end, mods=d.mods, annos=d.annos), d.name or "properties", c, kind="prop")
    d.func = f
    for x in (d.init, d.by, d.field):
        if x is not None:
            nest(u, f, x, c)
            f.node.body.body.append(x)
    u.funcs.append(f)
    for g in (d.getter, d.setter):
        if g is not None and g.body is not None:
            h = Func(u, g, f"{d.name}.{g.name}", c, kind="get" if g.name == "get" else "set")
            h.prop = d
            g.func = h
            u.funcs.append(h)
            nest(u, h, g.body, c)


def classes(u, d, outer, func):
    c = Cls(u, d, d.name or f"object@{d.line}", outer, func)
    d.info = c
    u.classes.append(c)
    if outer is not None and func is None:
        outer.classes.append(c)
    given = Func(u, N("Fun", d.line, name="", body=N("Block", d.line, body=[]), params=d.params or [], end=d.line, mods=[], annos=[]), "constructor", c, kind="primary")
    c.primary = given
    extra = [p.default for p in d.params or [] if p.default is not None] + [a.x for s in d.supers for a in s.args or []] + [s.by for s in d.supers if s.by is not None]
    for x in extra:
        nest(u, given, x, c)
        given.node.body.body.append(x)
    u.funcs.append(given)
    for m in d.body:
        if m.k == "Entry":
            c.entries.append(m)
            for a in m.args:
                nest(u, given, a.x, c)
                given.node.body.body.append(a.x)
            if m.body:
                o = N("Object", m.line, name=m.name, kind="object", supers=[], body=m.body, tparams=[], params=None, annos=[], mods=[], context=[], end=m.end, pos=m.pos, stop=m.stop)
                m.entry = None
                classes(u, o, c, None)
        else:
            declare(u, m, c)
    return c


def nest(u, outer, x, c):
    """Functions and classes inside of a function."""
    if x is None:
        return
    stack = [x]
    while stack:
        n = stack.pop()
        if n.k in ("Lambda", "FunLit", "Fun"):
            outer.count = getattr(outer, "count", 0) + 1
            f = Func(u, n, n.name if n.k == "Fun" else f"lambda{outer.count}", c, outer, "local" if n.k == "Fun" else "lambda")
            n.func = f
            u.funcs.append(f)
            outer.inner.append(f)
            for p in n.params:
                if p.default is not None:
                    nest(u, f, p.default, c)
            nest(u, f, n.body, c)
            continue
        if n.k in ("Class", "Object"):
            k = classes(u, n, c, outer)
            k.func = outer
            continue
        if n.k == "Prop" and (n.getter is not None or n.setter is not None):
            for g in (n.getter, n.setter):
                if g is not None and g.body is not None:
                    h = Func(u, g, f"{n.name}.{g.name}", c, outer, "get" if g.name == "get" else "set")
                    h.prop = n
                    g.func = h
                    u.funcs.append(h)
                    nest(u, h, g.body, c)
            stack.extend(reversed([y for y in (n.init, n.by) if y is not None]))
            continue
        stack.extend(reversed(list(kids(n))))


if __name__ == "__main__":
    import sys
    sys.setrecursionlimit(20000)
    for a in sys.argv[1:]:
        with open(a, encoding="utf-8", errors="replace") as fh:
            v = parse(a, fh.read())
        print(a, v.package, len(v.classes), "classes", len(v.funcs), "functions", v.problems[:3])
