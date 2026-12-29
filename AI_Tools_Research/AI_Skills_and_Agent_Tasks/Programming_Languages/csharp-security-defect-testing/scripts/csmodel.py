"""Reads C# source without compiling it: every version from 1.0 to today, and the parts of a file that are still valid when others are not.

parse(path, source) gives a Unit with its types, fields, properties, methods and a tree for each body. Python standard library only.
"""
import re

KEYWORDS = set("""abstract as base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if
implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly ref return sbyte sealed short sizeof stackalloc static string struct switch
this throw true try typeof uint ulong unchecked unsafe ushort using virtual void volatile while""".split())
PRIMITIVE = {"bool", "byte", "sbyte", "char", "short", "ushort", "int", "uint", "long", "ulong", "nint", "nuint", "float", "double", "decimal", "void"}
BUILTIN = PRIMITIVE - {"nint", "nuint"} | {"string", "object"}
MODIFIERS = {"public", "private", "protected", "internal", "static", "readonly", "sealed", "abstract", "virtual", "override", "extern", "unsafe", "volatile", "new", "const", "async", "partial", "required", "file", "ref", "fixed", "implicit", "explicit", "closed", "scoped"}
NAMES = {"Boolean": "bool", "Byte": "byte", "SByte": "sbyte", "Char": "char", "Int16": "short", "UInt16": "ushort", "Int32": "int", "UInt32": "uint", "Int64": "long", "UInt64": "ulong", "Single": "float", "Double": "double", "Decimal": "decimal",
         "String": "string", "Object": "object", "Void": "void"}
TOKEN = re.compile(r'''
 (?P<ws>[ \t\f\v\r\n\x1a\x85\xa0\u2028\u2029\ufeff]+)
|(?P<comment>//[^\n]*|/\*.*?\*/|/\*.*)
|(?P<raw>"""+)
|(?P<verb>@"(?:[^"]|"")*"(?:u8)?)
|(?P<string>"(?:[^"\\\n]|\\.)*"(?:u8)?)
|(?P<inter>\$+"|\$@"|@\$")
|(?P<char>'(?:[^'\\\n]|\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}|\\x[0-9a-fA-F]{1,4}|\\.)[^'\n]?')
|(?P<num>0[xX][0-9a-fA-F_]+[uUlL]*|0[bB][01_]+[uUlL]*|(?:[0-9][0-9_]*)?\.[0-9][0-9_]*(?:[eE][+-]?[0-9_]+)?[fFdDmM]?|[0-9][0-9_]*(?:[eE][+-]?[0-9_]+)?(?:[fFdDmM]|[uUlL]+)?)
|(?P<id>@?[^\W\d][\w]*)
|(?P<op><<=|\?\?=|\.\.|->|=>|::|\+\+|--|&&|\|\||==|!=|<=|>=|\+=|-=|\*=|/=|&=|\|=|\^=|%=|<<|\?\?|[-+*/%&|^!~<>=?:;,.(){}\[\]])
|(?P<bad>.)
''', re.X | re.S)
ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>=", "??="}
LEVEL = {"??": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "<": 8, ">": 8, "<=": 8, ">=": 8, "is": 8, "as": 8, "<<": 9, ">>": 9, ">>>": 9, "+": 10, "-": 10, "*": 11, "/": 11, "%": 11, "switch": 12, "with": 12, "..": 13}
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "a": "\a", "v": "\v", "0": "\0", "e": "\x1b", '"': '"', "'": "'", "\\": "\\"}
TEXTS = ("string", "char", "inter")
QUERY = {"where", "select", "orderby", "group", "let", "join", "from"}


class Bad(Exception):
    """This is not where the grammar expected to be."""


class Tok:
    __slots__ = ("kind", "text", "line", "pos", "end", "value")

    def __init__(self, kind, text, line, pos, end, value=None):
        self.kind, self.text, self.line, self.pos, self.end, self.value = kind, text, line, pos, end, value


class N:
    """One node of the tree: k is its kind, the rest depends on the kind."""
    def __init__(self, k, line, end=0, **kw):
        self.k, self.line, self.end = k, line, end or line
        self.__dict__.update(kw)

    def __repr__(self):
        return f"<{self.k}:{self.line}>"

    def children(self):
        for name, v in self.__dict__.items():
            if name in ("up", "home", "type", "types", "cls", "annos", "calc", "given", "v", "goes", "field"):
                continue
            if isinstance(v, N):
                yield v
            elif isinstance(v, list):
                for x in v:
                    if isinstance(x, N):
                        yield x

    def walk(self, into_classes=True, into_lambdas=True):
        """This node and all below it. into_classes also covers functions inside of the method."""
        stack = [self]
        while stack:
            n = stack.pop()
            yield n
            if n.k == "Lambda" and not into_lambdas and n is not self:
                continue
            if n.k == "LocalFunc":
                if into_classes and n.decl.body is not None:
                    stack.append(n.decl.body)
                continue
            stack.extend(reversed(list(n.children())))


class T:
    """A type as written: name, type arguments, array dimensions, ? and *."""
    __slots__ = ("name", "args", "dims", "opt", "ptr", "ref")

    def __init__(self, name, args=(), dims=0, opt=False, ptr=0, ref=""):
        self.name, self.args, self.dims, self.opt, self.ptr, self.ref = NAMES.get(name[7:] if name.startswith("System.") else name, name), list(args), dims, opt, ptr, ref

    @property
    def short(self):
        return self.name.rsplit(".", 1)[-1].rsplit("::", 1)[-1]

    def __str__(self):
        return self.name + ("<" + ", ".join(map(str, self.args)) + ">" if self.args else "") + ("?" if self.opt else "") + "*" * self.ptr + "[]" * self.dims


class Anno:
    """An attribute."""
    __slots__ = ("name", "args", "line", "target")

    def __init__(self, name, args, line, target=""):
        self.name, self.args, self.line, self.target = name, args, line, target

    @property
    def short(self):
        s = self.name.rsplit(".", 1)[-1]
        return s[:-9] if s.endswith("Attribute") and len(s) > 9 else s


class Var:
    """A field, automatic property, event, parameter or local variable."""
    def __init__(self, name, type_, line, mods=(), annos=(), init=None, varargs=False, what="field"):
        self.name, self.type, self.line, self.mods, self.annos, self.init, self.varargs, self.what = name, type_, line, set(mods), list(annos), init, varargs, what
        self.auto = self.half = False
        self.end, self.access = line, {}


class Method:
    def __init__(self, name, line, mods, annos):
        self.name, self.line, self.mods, self.annos = name, line, set(mods), list(annos)
        self.ret, self.params, self.body, self.end, self.cls, self.prop, self.typarams, self.chain, self.where, self.outer, self.explicit = None, [], None, line, None, None, [], None, [], None, None
        self.short_body = False

    @property
    def scope(self):
        return f"{self.outer.scope}.{self.name}" if self.outer else f"{self.cls.path}.{self.name}" if self.cls else self.name


class Type:
    def __init__(self, kind, name, line, mods, annos):
        self.kind, self.name, self.line, self.mods, self.annos = kind, name, line, set(mods), list(annos)
        self.extends, self.typarams, self.fields, self.methods, self.inits, self.types, self.constants, self.components, self.where, self.base_args = [], [], [], [], [], [], [], [], [], []
        self.end, self.outer, self.unit, self.package = line, None, None, ""

    @property
    def path(self):
        return f"{self.outer.path}.{self.name}" if self.outer else self.name

    @property
    def full(self):
        return (self.package + "." if self.package else "") + self.path

    def field(self, name):
        return next((f for f in self.fields if f.name == name), None)

    def prop(self, name, what="get"):
        return next((m for m in self.methods if m.prop == name and m.name == f"{what}_{name}"), None)

    def supers(self):
        return self.extends


HASH = re.compile(r"\s*#\s*(if|elif|else|endif|define|undef|pragma|nullable|region|endregion|line|error|warning|!|r|load|:)(?![A-Za-z0-9_])(.*)")
NEVER = re.compile(r"\s*(false|0|NEVER|never|NOT_USED|UNUSED|OLD|TODO)\s*(//.*)?$")


def directives(source, other=False):
    """The source with the branches of #if that are not read blanked out. The first branch is read, and with other=True the second.

    Gives (source, whether there is a second branch, the lines of the second branches, the directives)."""
    if "#" not in source:
        return source, False, set(), []
    lines, rows, text = source.split("\n"), {}, set()
    if '@"' in source or '"""' in source or '@$"' in source:   # in a text over several lines, # is no directive
        pos, line, n = 0, 1, len(source)
        while pos < n:
            m = TOKEN.match(source, pos)
            kind, end = m.lastgroup, m.end()
            if kind == "raw":
                end = source.find(m[0], end)
                end = n if end < 0 else end + len(m[0])
            elif kind == "inter":
                end = interpolated(source, pos, line)[0]
            more = source.count("\n", pos, end)
            if more and kind in ("raw", "inter", "verb", "comment"):
                text.update(range(line + 1, line + more + 1))
            line, pos = line + more, end
    for n, line in enumerate(lines, 1):
        m = HASH.match(line) if n not in text else None
        if m:
            rows[n] = (m[1], m[2].strip())
    group, opened, branch_of, count = 0, [], {}, {}
    for n in sorted(rows):                                  # which branch of which #if begins here
        word, rest = rows[n]
        if word == "if":
            group += 1
            opened.append(group)
            count[group] = []
        if word in ("if", "elif", "else") and opened:
            count[opened[-1]].append(not (word != "else" and NEVER.match(rest)))
            branch_of[n] = (opened[-1], len(count[opened[-1]]) - 1)
        elif word == "endif" and opened:
            opened.pop()
    chosen, second = {}, set()
    for g, built in count.items():
        good = [i for i, b in enumerate(built) if b]
        chosen[g] = good[1] if other and len(good) > 1 else good[0] if good else None
        if len(good) > 1:
            second.add(g)
    out, stack, alt = [], [], set()
    for n, line in enumerate(lines, 1):
        if n in rows:
            word = rows[n][0]
            if word in ("elif", "else") and stack:
                stack.pop()
            if n in branch_of:
                stack.append(branch_of[n])
            elif word == "endif" and stack:
                stack.pop()
            out.append("")
            continue
        live = all(chosen[g] == i for g, i in stack)
        if live and other and any(g in second for g, _ in stack):
            alt.add(n)
        out.append(line if live else "")
    return "\n".join(out), bool(second), alt, [(n, *rows[n]) for n in sorted(rows)]


def lex(source, first=1):
    out, comments, line, pos, n = [], [], first, 0, len(source)
    match = TOKEN.match
    while pos < n:
        m = match(source, pos)
        kind, text, end, value = m.lastgroup, m[0], m.end(), None
        if kind == "comment":
            comments.append((line, text))
        elif kind == "raw":
            end = source.find(text, end)
            end = n if end < 0 else end + len(text)
            while end < n and source[end] == '"':
                end += 1
            text, value = source[pos:end], raw_text(source[pos + len(text):end - len(text)])
            end += 2 if source.startswith("u8", end) else 0
            out.append(Tok("string", text, line, pos, end, value))
        elif kind == "inter":
            end, value = interpolated(source, pos, line)
            text = source[pos:end]
            out.append(Tok("inter", text, line, pos, end, value))
        elif kind != "ws":
            if kind == "verb":
                kind, value = "string", (text[2:-3] if text.endswith("u8") else text[2:-1]).replace('""', '"')
            elif kind == "string":
                value = unescape(text[1:-3] if text.endswith("u8") else text[1:-1])
            elif kind == "char":
                value = unescape(text[1:-1])
            elif kind == "num":
                value = number(text)
            elif kind == "id" and text[0] == "@":
                kind = "name"                               # @class is a name, and never a keyword
                text = text[1:]
            out.append(Tok("id" if kind == "name" else kind, text, line, pos, end, value if kind != "name" else "@"))
        line += source.count("\n", pos, end)
        pos = end
    out.append(Tok("end", "", line, n, n))
    return out, comments


def raw_text(body):
    if "\n" not in body:
        return body
    rows = body.split("\n")[1:]
    deep = len(rows[-1]) if rows and not rows[-1].strip() else 0
    return "\n".join(r[deep:] for r in rows[:-1])


def interpolated(source, pos, line):
    """An interpolated text. Gives its end and its parts: text, or (code, line, format)."""
    m = re.compile(r'(\$+)("""+)|\$@"|@\$"|\$"').match(source, pos)
    raw, verb = bool(m[2]), "@" in m[0]
    holes = len(m[1]) if raw else 1
    i, n, parts, cur = m.end(), len(source), [], ""
    quote = m[2] if raw else '"'
    while i < n:
        c = source[i]
        if source.startswith(quote, i) and (raw or not verb or source[i:i + 2] != '""'):
            i += len(quote)
            while raw and i < n and source[i] == '"':
                i += 1
            break
        if verb and not raw and source[i:i + 2] == '""':
            cur += '"'
            i += 2
            continue
        if c == "\n" and not raw and not verb:
            break
        if c == "\\" and not raw and not verb:
            cur += unescape(source[i:i + 2])
            i += 2
            continue
        if c == "{":
            run = len(re.match(r"\{+", source[i:i + 12])[0])
            if not raw and run >= 2:
                cur += "{"
                i += 2
                continue
            if raw and run < holes:
                cur += "{" * run
                i += run
                continue
            cur += "{" * (run - holes if raw else 0)
            i += run if raw else 1
            if cur:
                parts.append(cur)
                cur = ""
            start, end, fmt = i, hole(source, i), ""
            code = source[start:end]
            at = split_format(code)
            if at is not None:
                code, fmt = code[:at], code[at + 1:]
            parts.append((code, line + source.count("\n", pos, start), fmt))
            i = end + (holes if raw else 1)
            continue
        if c == "}" and source[i:i + 2] == "}}" and not raw:
            i += 1
        cur += c
        i += 1
    if cur:
        parts.append(cur)
    return i, parts


def hole(source, i):
    """The end of the code in { }."""
    depth, n = 0, len(source)
    while i < n:
        m = TOKEN.match(source, i)
        kind, text = m.lastgroup, m[0]
        if kind == "inter":
            i = interpolated(source, i, 1)[0]
            continue
        if kind == "raw":
            j = source.find(text, m.end())
            i = n if j < 0 else j + len(text)
            continue
        if kind == "op":
            if text in "([{":
                depth += 1
            elif text in ")]" or text == "}" and depth:
                depth -= 1
            elif text == "}":
                return i
        i = m.end()
    return n


def split_format(code):
    """Where the format after : begins."""
    depth = quest = i = 0
    while i < len(code):
        m = TOKEN.match(code, i)
        kind, text = m.lastgroup, m[0]
        if kind == "inter":
            i = interpolated(code, i, 1)[0]
            continue
        if kind == "op":
            depth += text in ("(", "[", "{")
            depth -= text in (")", "]", "}")
            if text == "?" and not depth:
                quest += 1
            if text == ":" and not depth:
                if not quest:
                    return i
                quest -= 1
        i = m.end()
    return None


def unescape(t):
    if "\\" not in t:
        return t
    return re.sub(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{1,4}|.)", lambda m: chr(min(int(m[1][1:], 16), 0x10FFFF)) if m[1][0] in "uUx" and len(m[1]) > 1 else ESCAPES.get(m[1], m[1]), t, flags=re.S)


def number(t):
    t = t.replace("_", "").lower()
    try:
        if t[:2] in ("0x", "0b"):
            return int(t.rstrip("ul"), 0)
        if re.fullmatch(r"\d+[ul]*", t):
            return int(t.rstrip("ul"))
        return float(t.rstrip("fdm"))
    except ValueError:
        return None


class Unit:
    def __init__(self, path, source):
        self.path, self.source, self.lines = path, source, source.split("\n")
        self.package, self.imports, self.types, self.all_types, self.problems, self.comments, self.annos, self.directives, self.main = "", [], [], [], [], [], [], [], None
        self.alternate = False

    @property
    def methods(self):
        return [m for t in self.all_types for m in t.methods]


class Parser:
    def __init__(self, unit, toks=None):
        self.u = unit
        if toks is None:
            toks, unit.comments = lex(unit.read)
        self.toks = toks
        self.i = self.no_brace = self.no_lambda = self.in_query = 0
        self.cls, self.space, self.fn = None, "", None

    # small steps
    @property
    def t(self):
        return self.toks[self.i]

    def at(self, *texts):
        t = self.toks[self.i]
        return t.text in texts and t.kind not in TEXTS and t.value != "@"

    def word(self, *texts):
        """A word that is only sometimes a keyword."""
        t = self.toks[self.i]
        return t.kind == "id" and t.text in texts and t.value != "@"

    def peek(self, k=1):
        return self.toks[min(self.i + k, len(self.toks) - 1)]

    def take(self, text=None):
        t = self.toks[self.i]
        if text is not None and (t.text != text or t.kind in TEXTS):
            raise Bad(f"line {t.line}: expected {text}, found {t.text[:30]!r}")
        if t.kind == "end":
            raise Bad(f"line {t.line}: the file ends too early")
        self.i += 1
        return t

    def maybe(self, text):
        if self.at(text):
            self.i += 1
            return True
        return False

    @staticmethod
    def is_name(t):
        return t.kind == "id" and (t.text not in KEYWORDS or t.value == "@")

    def ident(self):
        t = self.t
        if not self.is_name(t):
            raise Bad(f"line {t.line}: expected a name, found {t.text[:30]!r}")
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

    def guess(self, step):
        """Try to read something. Go back when it does not fit."""
        keep, saved = self.i, self.toks[self.i:self.i + 60]
        problems = len(self.u.problems)
        try:
            return step()
        except Bad:
            self.i = keep
            self.toks[keep:keep + len(saved)] = saved
            del self.u.problems[problems:]
            return None

    # attributes and types
    def annotations(self, out_of=None):
        out = []
        while self.at("["):
            if out_of == "expr":
                return out
            line = self.take().line
            target = ""
            if self.t.kind == "id" and self.peek().text == ":" and self.peek(2).text != ":":
                target = self.take().text
                self.take(":")
            while not self.at("]"):
                name, args = self.qualified(), {}
                if self.at("<"):
                    self.take()
                    self.type_args()
                if self.maybe("("):
                    k = 0
                    while not self.at(")"):
                        if self.t.kind == "id" and self.peek().text in ("=", ":"):
                            key = self.take().text
                            self.take()
                            args[key] = self.expr()
                        else:
                            args[k] = self.expr()
                            k += 1
                        if not self.maybe(","):
                            break
                    self.take(")")
                out.append(Anno(name, args, line, target))
                if not self.maybe(","):
                    break
            self.take("]")
        return out

    def qualified(self):
        out = self.ident()
        if self.at("::"):
            self.take()
            out = self.ident()
        while self.at(".") and self.is_name(self.peek()):
            self.i += 1
            out += "." + self.ident()
        return out

    def type_args(self):
        """After <. A >> that closes two lists is read as two, because > is always a token of its own."""
        out = []
        if self.maybe(">"):
            return out
        while True:
            if self.at(",", ">"):
                out.append(T("?"))                          # typeof(List<>)
            else:
                while self.word("in", "out") or self.at("in", "out"):
                    self.i += 1
                self.annotations()
                out.append(self.type())
            if self.maybe(","):
                continue
            self.close_angle()
            return out

    def close_angle(self):
        t = self.t
        if t.text == ">=" and t.kind == "op":
            self.toks[self.i] = Tok("op", "=", t.line, t.pos + 1, t.end)
            return
        self.take(">")

    def type(self, dims=True, opt=True):
        ref = ""
        if self.at("ref", "readonly") or self.word("scoped") and self.is_name(self.peek()) or self.word("scoped") and self.peek().text == "ref":
            while self.at("ref", "readonly") or self.word("scoped"):
                ref = (ref + " " + self.take().text).strip()
        t = self.t
        if t.kind == "op" and t.text == "(":                 # a tuple
            self.take()
            parts = []
            while True:
                parts.append(self.type())
                if self.is_name(self.t):
                    self.take()
                if not self.maybe(","):
                    break
            self.take(")")
            if len(parts) < 2:
                raise Bad(f"line {t.line}: not a tuple type")
            out = T("ValueTuple", parts)
        elif t.text in BUILTIN and t.value != "@":
            self.i += 1
            out = T(t.text)
        elif t.text == "delegate" and self.peek().text == "*":  # a pointer to a function
            self.i += 2
            while not self.at("<"):
                self.take()
            self.take()
            out = T("delegate*", self.type_args())
        else:
            name, args = [self.ident()], []
            if self.at("::"):
                self.take()
                name = [self.ident()]
            if self.at("<"):
                self.take()
                args = self.type_args()
            while self.at(".") and self.is_name(self.peek()):
                self.i += 1
                name.append(self.ident())
                if self.at("<"):
                    self.take()
                    args = self.type_args()
            out = T(".".join(name), args)
        out.ref = ref
        while True:
            if self.at("?") and (self.peek().text == "[" and self.peek(2).text in ("]", ",") and self.peek(3).text != ":" or opt and self.toks[self.i - 1].text != "?" and not self.at_question()):
                self.i += 1
                out.opt = True
            elif self.at("*") and dims:
                self.i += 1
                out.ptr += 1
            elif dims and self.at("[") and self.peek().text in ("]", ","):
                k = 1
                while self.peek(k).text == ",":
                    k += 1
                if self.peek(k).text != "]":
                    return out
                self.i += k + 1
                out.dims += 1
            else:
                return out

    def at_question(self):
        """Is this ? the start of a condition, and not the end of a type?"""
        n = self.peek()
        if n.kind in ("num", "string", "char", "inter"):
            return True
        if n.text == "this" and self.peek(2).text == "[":
            return False                                     # an index property
        return n.kind == "op" and n.text not in (")", ">", ",", "[", "]", ";", "=", "{", "}", "&&", "||", ":", ".", "=>", "*", "(", ">=") or n.text in ("true", "false", "null", "new", "typeof", "default", "this", "base", "throw")

    # declarations
    def parse(self):
        u = self.u
        while self.t.kind != "end":
            start = self.i
            try:
                self.top(start)
            except (Bad, RecursionError) as exc:
                u.problems.append(str(exc) or type(exc).__name__)
                self.recover(start)
        if u.main is not None:
            u.main.end = self.last()
            u.main.body.end = u.main.end
        return u

    def top(self, start):
        """One thing outside of a type: an import, a namespace, a type, or a statement of a program without a class."""
        u = self.u
        if self.maybe(";"):
            return
        if self.at("extern") and self.peek().text == "alias":
            self.i += 3
            self.maybe(";")
            return
        if self.at("using") or self.word("global") and self.peek().text == "using":
            if not (self.peek().text == "(" or self.peek().text in ("var",) or self.peek(1).kind == "id" and self.peek(2).kind == "id" and self.peek(1).text not in ("static", "unsafe", "using") and self.peek(2).text not in ("static",)):
                self.using()
                return
        if self.at("namespace"):
            self.take()
            keep, name = self.space, self.qualified()
            self.space = f"{keep}.{name}" if keep else name
            u.package = u.package or self.space
            if self.maybe(";"):
                return                                       # for the rest of the file
            self.take("{")
            while not self.at("}"):
                if self.t.kind == "end":
                    raise Bad(f"line {self.t.line}: namespace {name} does not end")
                here = self.i
                try:
                    self.top(here)
                except (Bad, RecursionError) as exc:
                    u.problems.append(str(exc) or type(exc).__name__)
                    self.recover(here)
            self.take("}")
            self.space = keep
            return
        if self.at("}"):
            raise Bad(f"line {self.t.line}: a closing bracket too many")
        if self.at("[") and self.peek(2).text == ":" and self.peek().text in ("assembly", "module"):
            u.annos += self.annotations()
            return
        annos = self.annotations()
        mods = self.mods()
        if self.is_type():
            u.types.append(self.type_decl(mods, annos, None))
            return
        self.i = start                                       # a program without a class
        if u.main is None:
            c = Type("class", "Program", self.t.line, {"implicit"}, ())
            c.unit, c.package = u, ""
            u.types.append(c)
            u.all_types.append(c)
            m = Method("<main>", self.t.line, {"static"}, ())
            m.cls, m.params, m.body = c, [Var("args", T("string", (), 1), self.t.line, what="param")], N("Block", self.t.line, stmts=[])
            m.start = m.line
            c.methods.append(m)
            u.main = m
        self.cls, self.fn = u.main.cls, u.main
        s = self.statement()
        if s is not None:
            u.main.body.stmts.append(s)
        u.main.cls.end = u.main.end = self.last()
        self.cls = self.fn = None

    def using(self):
        line = self.t.line
        everywhere = self.word("global") and bool(self.take())
        self.take("using")
        static = self.maybe("static")
        self.maybe("unsafe")
        if self.is_name(self.t) and self.peek().text == "=":
            alias = self.ident()
            self.take("=")
            t = self.type()
            self.u.imports.append((str(t.name), "alias", alias, line, everywhere))
        else:
            t = self.type()
            self.u.imports.append((t.name, "static" if static else "", "", line, everywhere))
        self.take(";")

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

    def mods(self):
        mods = []
        while True:
            t, n = self.t, self.peek()
            if t.kind != "id" or t.text not in MODIFIERS or t.value == "@":
                return mods
            if t.text in ("async", "partial", "required", "file", "closed", "scoped") and not (n.kind == "id" or n.text in ("(",) and t.text == "async" and False or n.text == "["):
                return mods
            if t.text == "ref" and n.text not in ("struct", "partial", "readonly") or t.text == "fixed" and n.text == "(":
                return mods
            if t.text == "ref" and n.text == "readonly" and self.peek(2).text not in ("struct", "partial"):
                return mods
            if t.text in ("implicit", "explicit") and n.text != "operator":
                return mods
            self.i += 1
            mods.append(t.text)

    def is_type(self):
        t, n = self.t, self.peek()
        if t.kind != "id" or t.value == "@":
            return False
        return t.text in ("class", "struct", "interface", "enum") or t.text == "delegate" and n.text not in ("{",) and not (n.text == "*") or t.text in ("record", "union") and (n.text in ("class", "struct") or self.is_name(n) and self.peek(2).text in ("(", "<", "{", ":", ";", "where")) \
            or t.text == "extension" and self.cls is not None and n.text in ("(", "<")

    def type_decl(self, mods, annos, outer):
        line = self.t.line
        kind = self.take().text
        if kind == "delegate":
            ret = self.type()
            c = Type("delegate", self.ident(), line, mods, annos)
            c.unit, c.outer, c.package = self.u, outer, self.space
            if self.maybe("<"):
                c.typarams = self.type_params()
            self.take("(")
            c.components = self.params()
            c.ret = ret
            c.where = self.constraints()
            self.take(";")
            self.u.all_types.append(c)
            return c
        if kind == "record" and self.at("class", "struct"):
            kind = "record struct" if self.take().text == "struct" else "record"
        name = "<extension>" if kind == "extension" else self.ident()
        c = Type(kind, name, annos[0].line if annos else line, mods, annos)
        c.unit, c.outer, c.package = self.u, outer, self.space
        self.u.all_types.append(c)
        if self.maybe("<"):
            c.typarams = self.type_params()
        if self.maybe("("):                                  # the constructor in the head of the type
            c.components = self.params()
            for p in c.components:
                if kind.startswith("record"):
                    f = Var(p.name, p.type, p.line, {"public"} | ({"readonly"} if kind == "record" else set()), p.annos, what="prop")
                    c.fields.append(f)
        if self.maybe(":"):
            while True:
                c.extends.append(self.type())
                if self.maybe("("):
                    c.base_args = self.args()
                if not self.maybe(","):
                    break
        c.where = self.constraints()
        if self.maybe(";"):
            c.end = self.last()
            return c
        self.class_body(c)
        self.maybe(";")
        return c

    def constraints(self):
        out = []
        while self.word("where"):
            self.take()
            name = self.ident()
            self.take(":")
            while True:
                if self.at("class", "struct", "new", "default") or self.word("allows"):
                    w = self.take().text
                    if self.at("?"):
                        self.take()
                    if w == "new":
                        self.take("(")
                        self.take(")")
                    if w == "allows":
                        self.take()
                        self.take()
                    out.append((name, w))
                else:
                    out.append((name, str(self.type())))
                if not self.maybe(","):
                    break
        return out

    def type_params(self):
        out = []
        while not self.at(">"):
            self.annotations()
            while self.at("in", "out"):
                self.take()
            out.append(self.ident())
            if not self.maybe(","):
                break
        self.close_angle()
        return out

    def class_body(self, c):
        keep, self.cls = self.cls, c
        self.take("{")
        if c.kind == "enum":
            value = -1
            while not self.at("}"):
                annos = self.annotations()
                line = self.t.line
                f = Var(self.ident(), T(c.name), line, {"public", "static", "const", "enum"}, annos)
                if self.maybe("="):
                    f.init = self.expr()
                    value = f.init.value if f.init.k == "Lit" else None
                else:
                    value = value + 1 if isinstance(value, int) else None
                f.number = value
                c.fields.append(f)
                if not self.maybe(","):
                    break
        while not self.at("}"):
            if self.t.kind == "end":
                raise Bad(f"line {self.t.line}: type {c.name} does not end")
            if self.maybe(";"):
                continue
            start = self.i
            try:
                annos = self.annotations()
                mods = self.mods()
                if self.is_type():
                    c.types.append(self.type_decl(mods, annos, c))
                else:
                    self.member(c, mods, annos)
            except (Bad, RecursionError) as exc:
                self.u.problems.append(str(exc) or type(exc).__name__)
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

    def method(self, name, line, mods, annos, c):
        m = Method(name, line, mods, annos)
        m.cls, m.start = c, annos[0].line if annos else line
        return m

    def member(self, c, mods, annos):
        line = self.t.line
        if self.at("~"):                                     # finalizer
            self.take()
            self.ident()
            m = self.method("<finalize>", line, mods, annos, c)
            self.take("(")
            self.take(")")
            self.body(m)
            c.methods.append(m)
            return
        if self.at("implicit", "explicit"):
            mods.append(self.take().text)
        if self.at("operator"):                              # implicit operator X(Y y)
            self.take()
            self.maybe("checked")
            typ = self.type()
            m = self.method("op_" + ("Implicit" if "implicit" in mods else "Explicit"), line, mods, annos, c)
            m.ret = typ
            self.take("(")
            m.params = self.params()
            self.body(m)
            c.methods.append(m)
            return
        if self.is_name(self.t) and self.t.text == c.name and self.peek().text == "(":           # constructor
            self.take()
            m = self.method("<init>" if "static" not in mods else "<static>", line, mods, annos, c)
            self.take("(")
            m.params = self.params()
            if self.maybe(":"):
                word = self.take().text
                self.take("(")
                m.chain = N("Chain", line, name=word, args=self.args())
            self.body(m)
            c.methods.append(m)
            return
        event = self.at("event") and bool(self.take())
        typ = self.type()
        name_line = self.t.line
        explicit = None
        if self.at("operator"):
            self.take()
            self.maybe("checked")
            op = self.take().text
            while self.at(">", "=") and not self.at("("):
                op += self.take().text
            m = self.method("op_" + op, name_line, mods, annos, c)
            m.ret = typ
            self.take("(")
            m.params = self.params()
            self.body(m)
            c.methods.append(m)
            return
        name = "this" if self.at("this") and self.take() else self.ident()
        while self.at(".", "<", "::"):                       # IThing.Name, or IThing<T>.Name
            keep = self.i
            if self.at("<"):
                self.take()
                if self.guess(lambda: self.type_args()) is None or not self.at("."):
                    self.i = keep
                    break
            explicit = name
            self.take()
            name = "this" if self.at("this") and self.take() else self.ident()
        if self.at("(", "<") and not event:
            m = self.method(name, name_line, mods, annos, c)
            m.explicit = explicit
            if self.maybe("<"):
                m.typarams = self.type_params()
            self.take("(")
            m.params, m.ret = self.params(), typ
            m.where = self.constraints()
            self.body(m)
            c.methods.append(m)
            return
        params = []
        if name == "this" and self.maybe("["):
            params = self.params("]")
            name = "Item"
        if self.at("{", "=>"):
            self.property(c, mods, annos, typ, name, name_line, params, event, explicit)
            return
        while True:
            f = Var(name, typ, name_line, mods, annos, what="event" if event else "field")
            if "fixed" in mods and self.maybe("["):
                f.size = self.expr()
                self.take("]")
                f.type = T(typ.name, typ.args, typ.dims + 1)
            if c.kind == "interface" and event:
                f.mods.add("abstract")
            c.fields.append(f)
            if self.maybe("="):
                f.init = self.initializer()
            f.end = self.last()
            if self.maybe(","):
                name_line = self.t.line
                name = self.ident()
                continue
            self.take(";")
            return

    def property(self, c, mods, annos, typ, name, line, params, event, explicit):
        f = Var(name, typ, line, mods, annos, what="event" if event else "prop")
        f.index = bool(params)
        f.explicit = explicit
        made = []

        def accessor(word, more, start, notes=()):
            m = self.method(f"{word}_{name}", start, set(mods) | set(more), notes, c)
            m.explicit = explicit
            m.prop, m.ret = name, typ if word == "get" else T("void")
            m.params = params + ([] if word == "get" else [Var("value", typ, start, what="param")])
            m.owner = f
            made.append(m)
            return m
        if self.at("=>"):
            m = accessor("get", (), line)
            self.body(m)
            f.access["get"] = set()
        else:
            self.take("{")
            while not self.at("}"):
                notes, more, start = self.annotations(), self.mods(), self.t.line
                word = self.take().text
                if word not in ("get", "set", "init", "add", "remove"):
                    raise Bad(f"line {start}: expected get or set, found {word!r}")
                f.access[word] = set(more)
                if self.maybe(";"):
                    continue
                self.body(accessor("set" if word == "init" else word, more, start, notes))
            self.take("}")
            if self.maybe("="):
                f.init = self.initializer()
                self.take(";")
        f.end = self.last()
        for m in made:
            m.cls = c
        c.methods += made
        f.auto = not made and "abstract" not in mods and c.kind != "interface"
        f.half = bool(made) and len(made) < len(f.access)     # one accessor written, one automatic
        c.fields.append(f)

    def body(self, m):
        """The body of a method: a block, => and an expression, or nothing."""
        keep, self.fn = self.fn, m
        if self.at("{"):
            m.body = self.block()
        elif self.at("=>"):
            t = self.take()
            line = self.t.line
            m.short_body, m.arrow = True, (t.pos, self.t.pos)
            e = self.throw_or_expr()
            m.body = N("Block", line, self.last(), stmts=[N("Return", e.line, self.last(), value=e, implied=True, pos=self.toks[self.i - 1].end) if m.ret is not None and m.ret.name != "void" or m.name.startswith(("get_", "op_")) else N("Expr", e.line, self.last(), e=e, implied=True)])
            m.arrow += (self.t.pos,)
            self.take(";")
        else:
            self.take(";")
        m.end = self.last()
        self.fn = keep

    def params(self, close=")"):
        """After the opening bracket."""
        out = []
        while not self.at(close):
            annos, mods = self.annotations(), []
            while self.at("ref", "out", "in", "params", "this", "readonly") or self.word("scoped") and self.peek().text != ",":
                mods.append(self.take().text)
            if self.word("__arglist"):
                self.take()
            else:
                typ = self.type()
                line = self.t.line
                p = Var(self.ident() if not self.at(")", ",") else "", typ, line, mods, annos, None, "params" in mods, "param")
                if self.maybe("="):
                    p.init = self.expr()
                out.append(p)
            if not self.maybe(","):
                break
        self.take(close)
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
        t = self.take("{")
        out = N("Block", t.line, stmts=[], open=t.end)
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
            if self.word("var") and self.peek().text == "(" or self.word("await"):
                raise Bad("not a declaration")
            self.type()
            if not self.is_name(self.t) or self.word("is", "as", "switch", "with", "and", "or") and self.peek().text not in ("=", ";", ","):
                raise Bad("not a declaration")
            self.take()
            if not self.at("=", ";", ",", ")", "in") and not self.at("(", "<", "["):
                raise Bad("not a declaration")
            return "function" if self.at("(", "<") else True
        keep, saved = self.i, self.toks[self.i:self.i + 80]
        ok = False
        try:
            ok = step()
        except Bad:
            pass
        self.i = keep
        self.toks[keep:keep + len(saved)] = saved
        return ok

    def local(self, mods=()):
        line, typ, out = self.t.line, self.type(), []
        while True:
            at = self.t.line
            v = Var(self.ident(), typ, at, mods, (), what="local")
            if self.maybe("["):                              # fixed-size
                self.skip_to("]")
            if self.maybe("="):
                v.init = self.initializer()
            v.end = self.last()
            out.append(v)
            if not self.maybe(","):
                break
        return N("Local", line, self.last(), vars=out, inits=[v.init for v in out if v.init is not None], using=False)

    def statement(self):
        pos = self.t.pos
        s = self.statement_()
        if s is not None:
            s.pos = pos
        return s

    def statement_(self):
        t = self.t
        line, word = t.line, t.text if t.kind in ("id", "op") and t.value != "@" else ""
        if word == "{":
            return self.block()
        if word == ";":
            self.take()
            return N("Empty", line)
        n = self.peek()
        if word in ("if", "while", "for", "foreach", "do", "switch", "try", "return", "throw", "break", "continue", "lock", "goto", "fixed", "using"):
            return getattr(self, "s_" + word)(line)
        if word in ("unsafe", "checked", "unchecked") and n.text == "{":
            self.take()
            b = self.block()
            b.mode = word
            return b
        if word == "yield" and n.text in ("return", "break"):
            self.take()
            if self.take().text == "break":
                self.take(";")
                return N("YieldBreak", line)
            e = self.expr()
            self.take(";")
            return N("YieldReturn", line, self.last(), value=e)
        if word == "await" and n.text in ("using", "foreach"):
            self.take()
            s = getattr(self, "s_" + n.text)(line)
            s.awaits = True
            return s
        if t.kind == "id" and self.is_name(t) and n.text == ":" and n.kind == "op":
            self.i += 2
            return N("Labeled", line, label=word, body=self.statement(), end=self.last())
        if word in ("else", "case", "catch", "finally") or word == "default" and n.text == ":":
            raise Bad(f"line {line}: {word} without a start")
        if word == "[" or word in ("const", "static", "async", "unsafe", "extern", "readonly", "scoped"):
            keep = self.i
            annos = self.guess(self.annotations) or []
            mods = self.mods()
            if self.at("const"):
                mods.append(self.take().text)
            kind = self.is_local() if annos or mods else False
            if kind == "function":
                return self.local_function(mods, annos)
            if kind and mods:
                s = self.local(mods)
                self.take(";")
                s.end = self.last()
                return s
            self.i = keep
        if t.kind == "id" and (word in BUILTIN or self.is_name(t) or word == "ref") or word == "(" or word == "delegate" and n.text == "*":
            kind = self.is_local()
            if kind == "function":
                return self.local_function((), ())
            if kind:
                s = self.local()
                self.take(";")
                s.end = self.last()
                return s
        if self.word("record") or self.at("class", "struct", "enum", "interface"):
            if self.is_type():
                self.u.types.append(self.type_decl((), (), None))
                return None
        e = self.expr()
        self.take(";")
        return N("Expr", line, self.last(), e=e)

    def local_function(self, mods, annos):
        line = self.t.line
        typ = self.type()
        m = self.method(self.ident(), line, mods, annos, self.cls)
        m.outer = self.fn
        if self.maybe("<"):
            m.typarams = self.type_params()
        self.take("(")
        m.params, m.ret = self.params(), typ
        m.where = self.constraints()
        self.body(m)
        if self.cls is not None:
            self.cls.methods.append(m)
        return N("LocalFunc", line, m.end, decl=m)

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
        init, cond, upd = [], None, []
        if not self.at(";"):
            if self.is_local():
                init.append(self.local())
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

    def s_foreach(self, line):
        self.take()
        self.take("(")
        at = self.t.line

        def simple():
            typ = self.type()
            v = Var(self.ident(), typ, at, what="local")
            if not self.at("in"):
                raise Bad("a tuple")
            return v
        var, parts = self.guess(simple), []
        if var is None:
            e = self.unary()
            var = Var("", T("var"), at, what="local")
            parts = [x for x in e.walk() if x.k in ("Decl", "Name")]
        self.take("in")
        source = self.expr()
        self.take(")")
        return N("ForEach", line, var=var, source=source, body=self.statement(), end=self.last(), names=[Var(x.name, getattr(x, "type", None) or T("var"), at, what="local") for x in parts if x.name], awaits=False)

    def s_switch(self, line):
        self.take()
        sel, cases = self.paren(), []
        self.take("{")
        while not self.at("}"):
            at, labels, guard, default = self.t.line, [], None, False
            while self.at("case") or self.at("default"):
                if self.maybe("default"):
                    default = True
                else:
                    self.take()
                    labels.append(self.pattern(3))
                    if self.word("when"):
                        self.take()
                        guard = self.expr()
                self.take(":")
            if not labels and not default:
                raise Bad(f"line {at}: expected case")
            body = []
            while not self.at("case", "}") and not (self.at("default") and self.peek().text == ":"):
                s = self.statement()
                if s is not None:
                    body.append(s)
            cases.append(N("Case", at, self.last(), labels=labels, guard=guard, stmts=body, arrow=False, default=default))
        end = self.take("}").line
        return N("Switch", line, end, sel=sel, cases=cases)

    def s_try(self, line):
        self.take()
        body, catches, fin = self.block(), [], None
        while self.at("catch"):
            at = self.take().line
            typ, name, when = None, None, None
            if self.maybe("("):
                typ = self.type()
                name = self.ident() if not self.at(")") else None
                self.take(")")
            if self.word("when"):
                self.take()
                when = self.paren()
            b = self.block()
            catches.append(N("Catch", at, b.end, types=[typ or T("Exception")], bare=typ is None, name=name, when=when, body=b))
        if self.maybe("finally"):
            fin = self.block()
        return N("Try", line, self.last(), res=[], body=body, catches=catches, fin=fin)

    def s_using(self, line):
        self.take()
        if not self.at("("):
            s = self.local()
            self.take(";")
            s.using, s.line = True, line
            return s
        self.take("(")
        if self.is_local():
            res = self.local()
            res.using = True
        else:
            e = self.expr()
            res = N("Expr", e.line, e=e)
        self.take(")")
        return N("Using", line, res=res, body=self.statement(), end=self.last(), awaits=False)

    def s_fixed(self, line):
        self.take()
        self.take("(")
        res = self.local()
        self.take(")")
        return N("Fixed", line, res=res, body=self.statement(), end=self.last())

    def s_lock(self, line):
        self.take()
        lock = self.paren()
        return N("Sync", line, lock=lock, body=self.statement(), end=self.last())

    def s_return(self, line):
        self.take()
        e = None if self.at(";") else self.expr()
        self.take(";")
        return N("Return", line, self.last(), value=e)

    def s_throw(self, line):
        self.take()
        e = None if self.at(";") else self.expr()
        self.take(";")
        return N("Throw", line, self.last(), value=e)

    def s_break(self, line):
        word = self.take().text
        self.take(";")
        return N(word.capitalize(), line)
    s_continue = s_break

    def s_goto(self, line):
        self.take()
        word = "default" if self.maybe("default") else "case" if self.maybe("case") else None
        label = self.expr() if word == "case" else None if word else self.ident()
        self.take(";")
        return N("Goto", line, label=label, to=word)

    # expressions
    def throw_or_expr(self):
        if self.at("throw"):
            line = self.take().line
            return N("ThrowExpr", line, value=self.expr(), end=self.last())
        return self.expr()

    def expr(self):
        if self.at("throw"):
            return self.throw_or_expr()
        if self.at("ref") and self.peek().text != "struct":
            self.take()
        left = self.ternary()
        t = self.t
        if t.kind == "op":
            op = t.text
            if op == ">" and self.angles() in (">>=", ">>>="):
                op = self.angles()
                self.i += len(op) - 1 if op == ">>=" else 3
                if op == ">>=":
                    self.i = self.i
                return N("Assign", left.line, op=op, left=left, right=self.expr(), end=self.last())
            if op in ASSIGN:
                self.take()
                right = self.initializer() if self.at("{") else self.throw_or_expr()
                return N("Assign", left.line, self.last(), op=op, left=left, right=right)
        return left

    def angles(self):
        out, k, end = "", self.i, None
        while k < len(self.toks) and self.toks[k].text in (">", ">=") and (end is None or self.toks[k].pos == end):
            out += self.toks[k].text
            end = self.toks[k].end
            k += 1
        return out

    def is_lambda(self):
        if self.no_lambda:
            return False
        k = self.i
        while self.toks[k].kind == "id" and self.toks[k].text in ("async", "static") and self.toks[k + 1].text not in ("=>", ".", ",", ")"):
            k += 1
        t = self.toks[k]
        if self.is_name(t) and self.toks[k + 1].text == "=>":
            return True
        if t.kind == "id" and (self.is_name(t) or t.text in BUILTIN):        # a return type before the bracket
            if t.text not in BUILTIN and self.toks[k + 1].text not in ("<", ".", "?", "[", "("):
                return False
            keep, saved = self.i, self.toks[k:k + 40]
            self.i = k
            try:
                self.type()
                j = self.i
            except Bad:
                j = k
            self.i = keep
            self.toks[k:k + len(saved)] = saved
            if j == k or self.toks[j].text != "(" or self.toks[j - 1].text == "?" and t.text not in BUILTIN or j == k + 1 and t.text not in BUILTIN and self.toks[j].pos == self.toks[k].end:
                return False                                 # a call, not a type
            k = j
        elif t.text != "(" or t.kind != "op":
            return False
        depth = 0
        while k < len(self.toks) - 1:
            x = self.toks[k].text if self.toks[k].kind == "op" else ""
            depth += (x == "(") - (x == ")")
            k += 1
            if not depth:
                break
        return self.toks[k].text == "=>" and self.toks[k].kind == "op"

    def lambda_(self):
        line, params, mods = self.t.line, [], set()
        while self.word("async") and self.peek().text != "=>" or self.at("static"):
            mods.add(self.take().text)
        if self.is_name(self.t) and self.peek().text == "=>":
            params = [Var(self.ident(), T("var"), line, what="param")]
        else:
            if not self.at("("):
                self.type()
            self.take("(")
            got = self.guess(self.params)
            if got is None or any(not p.name for p in got):
                if got is None:
                    got = []
                    while not self.at(")"):
                        at = self.t.line
                        got.append(Var(self.ident(), T("var"), at, what="param"))
                        if self.maybe("="):
                            self.expr()
                        if not self.maybe(","):
                            break
                    self.take(")")
                else:                                        # (a, b) => was read as two types
                    got = [p if p.name else Var(p.type.name, T("var"), p.line, what="param") for p in got]
            params = got
        self.take("=>")
        keep, self.no_brace = self.no_brace, 0
        body = self.block() if self.at("{") else self.throw_or_expr()
        self.no_brace = keep
        return N("Lambda", line, self.last(), params=params, body=body, mods=mods)

    def ternary(self):
        if self.is_lambda():
            return self.lambda_()
        if self.word("from") and self.is_query():
            return self.query()
        cond = self.binary(0)
        if cond.k == "Lambda":
            return cond
        if self.at("?") and not self.at("?."):
            self.take()
            then = self.throw_or_expr()
            self.take(":")
            other = self.throw_or_expr()
            return N("Cond", cond.line, self.last(), cond=cond, then=then, other=other)
        return cond

    def is_query(self):
        n = self.peek()
        return self.is_name(n) and (self.peek(2).text == "in" or self.is_name(self.peek(2)) and self.peek(3).text == "in") or n.text in BUILTIN and self.peek(3).text == "in" or self.is_name(n) and self.peek(2).text in ("<", ".") and any(self.peek(k).text == "in" for k in range(3, 12))

    def query(self):
        line, rows = self.t.line, []
        self.in_query += 1
        while self.word(*QUERY) or self.word("into"):
            at, word = self.t.line, self.take().text
            if word in ("from", "join"):
                typ = T("var")
                if self.peek().text != "in":
                    typ = self.type()
                name = self.ident()
                self.take("in")
                row = N("Clause", at, word=word, name=name, type=typ, e=self.expr())
                if word == "join":
                    self.take_word("on")
                    row.left = self.expr()
                    self.take_word("equals")
                    row.right = self.expr()
                    row.into = self.ident() if self.word("into") and self.take() else None
            elif word == "let":
                name = self.ident()
                self.take("=")
                row = N("Clause", at, word=word, name=name, e=self.expr())
            elif word == "into":
                row = N("Clause", at, word=word, name=self.ident(), e=None)
            elif word == "orderby":
                items = []
                while True:
                    items.append(self.expr())
                    if self.word("ascending", "descending"):
                        self.take()
                    if not self.maybe(","):
                        break
                row = N("Clause", at, word=word, name=None, e=items[0], more=items[1:])
            elif word == "group":
                e = self.expr()
                self.take_word("by")
                row = N("Clause", at, word=word, name=None, e=e, by=self.expr())
            else:
                row = N("Clause", at, word=word, name=None, e=self.expr())
            rows.append(row)
            if word in ("select", "group") and not self.word("into"):
                break
        self.in_query -= 1
        return N("Query", line, self.last(), clauses=rows)

    def take_word(self, text):
        if not self.word(text):
            raise Bad(f"line {self.t.line}: expected {text}, found {self.t.text[:30]!r}")
        self.take()

    def operator(self):
        t = self.t
        if t.kind == "id":
            if t.value == "@":
                return None, 0
            if t.text in ("is", "as"):
                return t.text, 1
            if t.text == "switch" and self.peek().text == "{" or t.text == "with" and self.peek().text == "{":
                return t.text, 1
            return None, 0
        if t.kind != "op":
            return None, 0
        if t.text == ">":
            run = self.angles()
            if run in (">>", ">>>"):
                return run, len(run)
            if run.endswith("="):
                return (None, 0)
            return ">", 1
        return (t.text, 1) if t.text in LEVEL else (None, 0)

    def binary(self, low, left=None):
        left = left or self.unary()
        while True:
            op, size = self.operator()
            if op is None or LEVEL[op] <= low and not (op == "??" and low == 0):
                return left
            line = self.t.line
            self.i += size
            if op == "is":
                left = N("InstanceOf", left.line, self.last(), e=left, pattern=self.pattern(), at=line)
                continue
            if op == "as":
                left = N("As", left.line, self.last(), type=self.type_after_as(), e=left)
                continue
            if op == "switch":
                left = self.switch_expr(left)
                continue
            if op == "with":
                left = N("With", left.line, e=left, init=self.object_init(), end=self.last())
                continue
            if op == "??":
                right = self.throw_or_expr() if self.at("throw") else self.lambda_() if self.is_lambda() else self.binary(LEVEL[op] - 1)     # from right to left
            elif op == "..":
                right = self.binary(LEVEL[op]) if not self.at("]", ")", ",", ";") else None
            else:
                right = self.lambda_() if self.is_lambda() else self.binary(LEVEL[op])
            left = N("Binary", left.line, self.last(), op=op, left=left, right=right, at=line)

    def type_after_as(self):
        t = self.type(opt=False)
        if self.at("?") and self.peek().text in (")", ";", ",", "]", "}", "??", "==", "!=", "&&", "||"):
            self.take()
            t.opt = True
        return t

    # patterns
    def pattern(self, low=8):
        left = self.pattern_and(low)
        while self.word("or"):
            self.take()
            left = N("Pattern", left.line, how="or", parts=[left, self.pattern_and(low)], type=None, name=None)
        return left

    def pattern_and(self, low):
        left = self.pattern_one(low)
        while self.word("and"):
            self.take()
            left = N("Pattern", left.line, how="and", parts=[left, self.pattern_one(low)], type=None, name=None)
        return left

    def pattern_one(self, low=8):
        t = self.t
        line = t.line
        if self.word("not"):
            self.take()
            return N("Pattern", line, how="not", parts=[self.pattern_one(low)], type=None, name=None)
        if self.at("<", ">", "<=", ">=", "==", "!="):
            op = self.take().text
            return N("Pattern", line, how="compare", op=op, value=self.binary(8), parts=[], type=None, name=None)
        if self.at("["):
            self.take()
            parts = []
            while not self.at("]"):
                if self.maybe(".."):
                    if not self.at(",", "]"):
                        parts.append(self.pattern())
                else:
                    parts.append(self.pattern())
                if not self.maybe(","):
                    break
            self.take("]")
            return N("Pattern", line, how="list", parts=parts, type=None, name=self.designation())
        if self.word("var"):
            self.take()
            if self.maybe("("):
                parts = []
                while not self.at(")"):
                    parts.append(N("Pattern", line, how="var", type=T("var"), name=self.ident(), parts=[]))
                    self.maybe(",")
                self.take(")")
                return N("Pattern", line, how="tuple", parts=parts, type=None, name=None)
            return N("Pattern", line, how="var", type=T("var"), name=self.ident(), parts=[])
        if self.at("(", "{"):
            p = self.guess(lambda: self.recursive(line, None))
            if p is not None:
                return p
        if self.word("_") and self.peek().text in (")", ",", "=>", ":", "]", "}", "when", "and", "or"):
            self.take()
            return N("Pattern", line, how="any", parts=[], type=None, name=None)

        def typed():
            typ = self.type(opt=False)
            if self.at("?") and self.peek().text in (")", "&&", "||", ";"):
                self.take()
            if self.at("(", "{") and not self.no_brace:
                return self.recursive(line, typ)
            name = self.designation()
            if name is None and not (typ.name in BUILTIN or typ.args or typ.dims or typ.ptr):
                raise Bad("a constant or a type")
            if name is None and self.at(".", "("):
                raise Bad("a value")
            return N("Pattern", line, how="type", type=typ, name=name, parts=[])
        p = self.guess(typed)
        if p is not None:
            return p
        e = self.binary(low)
        if e.k in ("Name", "Field") and dotted(e):          # a constant, or a type
            return N("Pattern", line, how="name", value=e, type=T(dotted(e)), name=None, parts=[])
        return N("Pattern", line, how="value", value=e, type=None, name=None, parts=[])

    def designation(self):
        if self.is_name(self.t) and not self.word("and", "or", "when", "not", "is", "as", "switch", "with") and not (self.in_query and self.word(*QUERY)):
            return self.ident()
        return None

    def recursive(self, line, typ):
        parts, props = [], []
        if self.maybe("("):
            while not self.at(")"):
                if self.is_name(self.t) and self.peek().text == ":":
                    self.i += 2
                parts.append(self.pattern())
                if not self.maybe(","):
                    break
            self.take(")")
            if len(parts) == 1 and typ is None and not self.at("{"):
                if self.t.kind in ("num", "string", "char") or self.t.kind == "id" and not self.word("and", "or", "when", "is", "as", "switch", *QUERY) or self.at("(", "-", "|", "+", "."):
                    raise Bad("a cast, not a pattern")
                return parts[0]                              # just brackets
        if self.maybe("{"):
            while not self.at("}"):
                name = self.qualified()
                self.take(":")
                p = self.pattern()
                props.append((name, p))
                parts.append(p)
                if not self.maybe(","):
                    break
            self.take("}")
            return N("Pattern", line, how="object", parts=parts, props=[a for a, _ in props], type=typ, name=self.designation())
        return N("Pattern", line, how="tuple", parts=parts, type=typ, name=self.designation())

    def switch_expr(self, sel):
        self.take("{")
        cases = []
        while not self.at("}"):
            at, guard = self.t.line, None
            self.no_lambda += 1
            p = self.pattern(3)
            if self.word("when"):
                self.take()
                guard = self.binary(0)
            self.no_lambda -= 1
            self.take("=>")
            e = self.throw_or_expr()
            cases.append(N("Case", at, self.last(), labels=[] if p.how == "any" else [p], guard=guard, stmts=[N("Yield", e.line, value=e, implied=True)], arrow=True, default=p.how == "any" and guard is None))
            if not self.maybe(","):
                break
        self.take("}")
        return N("SwitchExpr", sel.line, self.last(), sel=sel, cases=cases)

    # smaller parts
    def unary(self):
        t = self.t
        line = t.line
        if t.kind == "op":
            if t.text in ("+", "-", "!", "~", "++", "--", "*", "&"):
                self.take()
                e = self.unary()
                if t.text == "-" and e.k == "Lit" and isinstance(e.value, (int, float)) and not isinstance(e.value, bool):
                    return N("Lit", line, value=-e.value, type=e.type, text="-" + e.text)
                if t.text == "*":
                    return N("Pointed", line, self.last(), e=e)
                if t.text == "&":
                    return N("AddressOf", line, self.last(), e=e)
                return N("Unary", line, self.last(), op=t.text, e=e, post=False)
            if t.text == "^":
                self.take()
                return N("FromEnd", line, e=self.unary())
            if t.text == "..":
                self.take()
                right = self.binary(13) if not self.at("]", ")", ",") else None
                return N("Binary", line, op="..", left=None, right=right, at=line)
            if t.text == "(":
                c = self.guess(self.cast)
                if c is not None:
                    return c
        if self.word("await") and self.peek().text not in (")", ";", ",", "=", ".", "=>", "==") and not (self.peek().text == "(" and self.fn is not None and "async" not in self.fn.mods and not self.in_async()):
            self.take()
            return N("Await", line, e=self.unary(), end=self.last())
        return self.postfix(self.primary())

    def in_async(self):
        return True

    def cast(self):
        line = self.take("(").line
        typ = self.type()
        self.take(")")
        if typ.name in BUILTIN and not self.at(")", ";", ",", ".", "=>", "]", "}", "?", ":", "==", "!=", "&&", "||"):
            return N("Cast", line, type=typ, e=self.unary(), end=self.last())
        n = self.t
        if n.kind in ("string", "char", "num", "inter") or n.kind == "id" and (self.is_name(n) and (n.text not in ("and", "or", "when", "with") or self.peek().text in (")", "]", ",", ";", ".")) or n.text in ("this", "base", "new", "typeof", "default", "null", "true", "false", "sizeof", "checked", "unchecked", "delegate", "stackalloc") or n.text in BUILTIN) \
                or n.text in ("(", "!", "~") or n.text == "[" and not typ.dims and typ.args or n.text in ("-", "&", "*") and (typ.ptr or typ.opt or typ.dims):
            e = self.lambda_() if self.is_lambda() else self.unary()
            return N("Cast", line, self.last(), type=typ, e=e)
        raise Bad("not a cast")

    def args(self, close=")"):
        out, keep = [], (self.no_brace, self.no_lambda, self.in_query)
        self.no_brace = self.no_lambda = self.in_query = 0
        while not self.at(close):
            name = None
            if self.t.kind == "id" and self.is_name(self.t) and self.peek().text == ":" and self.peek().kind == "op":
                name = self.ident()
                self.take()
            t = self.t
            if self.at("ref", "out", "in"):
                self.take()
                e = None
                if t.text == "out":
                    def declared():
                        typ = self.type()
                        n = self.ident()
                        if not self.at(",", ")"):
                            raise Bad("not a declaration")
                        return N("Decl", t.line, type=typ, name=n)
                    e = self.guess(declared)
                e = e or self.expr()
                a = N("RefArg", t.line, self.last(), mode=t.text, e=e)
            else:
                a = self.throw_or_expr()
            if name:
                a.argname = name
            out.append(a)
            if not self.maybe(","):
                break
        self.take(close)
        self.no_brace, self.no_lambda, self.in_query = keep
        return out

    def object_init(self):
        """{ A = 1, [2] = 3, B = { ... } } or { x, y, { k, v } }"""
        line = self.take("{").line
        items, named = [], False
        while not self.at("}"):
            at = self.t.line
            def key_():
                self.take("[")
                got = self.args("]")
                self.take("=")
                return got
            key = self.guess(key_) if self.at("[") else None
            if key is not None:
                items.append(N("Assign", at, op="=", left=N("Key", at, args=key), right=self.object_init() if self.at("{") else self.expr(), end=self.last()))
                named = True
            elif self.is_name(self.t) and self.peek().text == "=":
                name = self.ident()
                self.take("=")
                items.append(N("Assign", at, op="=", left=N("Name", at, name=name), right=self.object_init() if self.at("{") else self.expr(), end=self.last(), member=True))
                named = True
            elif self.at("{"):
                items.append(self.object_init())
            else:
                items.append(self.expr())
            if not self.maybe(","):
                break
        self.take("}")
        return N("Init", line, self.last(), items=items, named=named)

    def primary(self):
        t = self.t
        line = t.line
        if t.kind == "string":
            self.take()
            return N("Lit", line, line + t.text.count("\n"), value=t.value, type="string", text=t.text)
        if t.kind == "char":
            self.take()
            return N("Lit", line, value=t.value, type="char", text=t.text)
        if t.kind == "inter":
            self.take()
            return self.inter(t)
        if t.kind == "num":
            self.take()
            low = t.text.lower()
            hexa = low[:2] in ("0x", "0b")
            typ = "decimal" if low.endswith("m") else "float" if low.endswith("f") and not hexa else "double" if not hexa and re.search(r"[.ed]", low) else "ulong" if re.search(r"ul|lu", low) else "long" if low.endswith("l") else "uint" if low.endswith("u") else "int"
            if typ == "int" and isinstance(t.value, int) and t.value > 2147483647:
                typ = "uint" if t.value <= 4294967295 else "long" if t.value < 1 << 63 else "ulong"
            return N("Lit", line, value=t.value, type=typ, text=t.text)
        w = t.text
        if w == "(":
            self.take()
            items = []
            while True:
                name = None
                if self.is_name(self.t) and self.peek().text == ":":
                    name = self.ident()
                    self.take()
                keep = self.i
                d = self.guess(self.decl)
                if d is not None and (d.type is not None and d.type.ptr or not items and self.at(")")):
                    d, self.i = None, keep                   # (a * b) is a product, no pointer named b
                e = d or self.expr()
                if name:
                    e.argname = name
                items.append(e)
                if not self.maybe(","):
                    break
            self.take(")")
            if len(items) > 1:
                return N("Tuple", line, self.last(), items=items)
            items[0].paren = True
            return items[0]
        if w == "[" and t.kind == "op":                      # a collection expression
            self.take()
            items = []
            while not self.at("]"):
                if self.maybe(".."):
                    items.append(N("Spread", self.t.line, e=self.expr()))
                elif self.word("with") and self.peek().text == "(":
                    self.i += 2
                    self.args()
                else:
                    items.append(self.expr())
                if not self.maybe(","):
                    break
            self.take("]")
            return N("ArrayInit", line, self.last(), items=items, fresh=True)
        if t.kind != "id":
            raise Bad(f"line {line}: did not expect {w[:30]!r}")
        if t.value != "@":
            if w in ("true", "false", "null"):
                self.take()
                return N("Lit", line, value={"true": True, "false": False}.get(w), type="null" if w == "null" else "bool", text=w)
            if w in ("this", "base"):
                self.take()
                return N("This" if w == "this" else "Super", line)
            if w == "new":
                return self.new()
            if w in ("typeof", "sizeof"):
                self.take()
                self.take("(")
                typ = self.type()
                self.take(")")
                return N("ClassLit" if w == "typeof" else "SizeOf", line, type=typ)
            if w == "default":
                self.take()
                typ = None
                if self.maybe("("):
                    typ = self.type()
                    self.take(")")
                return N("Default", line, type=typ)
            if w in ("checked", "unchecked"):
                self.take()
                return N("Checked", line, mode=w, e=self.paren(), end=self.last())
            if w == "stackalloc":
                self.take()
                typ = self.type(dims=False) if not self.at("[") else T("var")
                self.take("[")
                size = self.expr() if not self.at("]") else None
                self.take("]")
                init = self.initializer() if self.at("{") else None
                return N("StackAlloc", line, self.last(), type=typ, size=size, init=init)
            if w == "delegate":
                return self.delegate(set())
            if w in ("async", "static") and self.peek().text == "delegate":
                mods = {self.take().text}
                return self.delegate(mods)
            if w == "nameof" and self.peek().text == "(":
                self.i += 2
                keep, depth, name = self.i, 1, ""
                while depth and self.t.kind != "end":
                    depth += self.at("(") - self.at(")")
                    if self.t.kind == "id":
                        name = self.t.text
                    self.take()
                return N("Lit", line, value=name, type="string", text=f"nameof({name})", nameof=self.toks[keep].text)
            if w in BUILTIN:
                self.take()
                if not self.at("."):
                    raise Bad(f"line {line}: did not expect {w}")
                return N("Name", line, name=w)
            if w in KEYWORDS:
                raise Bad(f"line {line}: did not expect {w}")
            if w == "global" and self.peek().text == "::":
                self.i += 2
                t = self.t
                w = t.text
        # a name, perhaps with type arguments
        self.take()
        if self.at("::"):
            self.take()
            w = self.ident()
        targs = []
        if self.at("<"):
            targs = self.generic() or []
        if targs:
            if self.at("("):
                self.take()
                return N("Call", line, target=None, name=w, args=self.args(), end=self.last(), targs=targs)
            return N("Name", line, name=w, targs=targs)
        if self.at("(") and t.kind == "id":
            self.take()
            return N("Call", line, target=None, name=w, args=self.args(), end=self.last(), targs=[])
        return N("Name", line, name=w)

    def decl(self):
        """int x or var (a, b) inside of a tuple."""
        line = self.t.line
        if not (self.t.kind == "id" and (self.t.text in BUILTIN or self.is_name(self.t))):
            raise Bad("not a declaration")
        typ = self.type()
        name = self.ident()
        if not self.at(",", ")") or name in ("is", "as", "switch", "with", "and", "or"):
            raise Bad("not a declaration")
        return N("Decl", line, type=typ, name=name)

    def generic(self):
        """Type arguments, when what follows shows that < is no comparison."""
        def step():
            self.take("<")
            out = self.type_args()
            if not (self.t.kind == "op" and self.t.text in ("(", ")", "]", "}", ":", ";", ",", ".", "?", "==", "!=", "|", "^", "&&", "||", "&", "[", "=>", "??", "{", "=", ">") or self.t.kind == "end" or self.word("is", "as")):
                raise Bad("a comparison")
            return out
        return self.guess(step)

    def inter(self, t):
        parts = []
        for p in t.value:
            if isinstance(p, str):
                parts.append(N("Lit", t.line, value=p, type="string", text='"' + p + '"', piece=True))
                continue
            code, line, fmt = p
            toks, _ = lex(code, line)
            sub = Parser(self.u, toks)
            sub.cls, sub.fn, sub.space = self.cls, self.fn, self.space
            try:
                e = sub.expr()
                if sub.at(","):                              # the width
                    sub.take()
                    e.width = sub.expr()
                if sub.t.kind != "end":
                    raise Bad(f"line {line}: text with a value could not be read")
                e.format = fmt
                parts.append(e)
            except Bad as exc:
                self.u.problems.append(str(exc))
        return N("Interp", t.line, t.line + t.text.count("\n"), parts=parts, text=t.text)

    def delegate(self, mods):
        line = self.take("delegate").line
        params = self.params() if self.maybe("(") else []
        return N("Lambda", line, params=params, body=self.block(), mods=mods, end=self.last(), old=True)

    def new(self):
        line = self.take("new").line
        if self.at("{"):                                     # an object without a class
            init = self.anonymous()
            return N("New", line, self.last(), type=T("<anonymous>"), args=[], init=init)
        if self.at("("):                                     # new() with the type of the target
            def tuples():
                typ = self.type()
                if not typ.dims:
                    raise Bad("not an array")
                return N("NewArray", line, type=typ, sizes=[], init=self.initializer(), end=self.last())

            def sized():
                typ = self.type(dims=False)
                self.take("[")
                return N("NewArray", line, type=T(typ.name, typ.args, 1), sizes=self.args("]"), init=self.initializer() if self.at("{") else None, end=self.last())
            e = self.guess(tuples) or self.guess(sized)
            if e is not None:
                return e
            self.take()
            args = self.args()
            init = self.object_init() if self.at("{") and not self.no_brace else None
            return N("New", line, self.last(), type=T("?"), args=args, init=init)
        if self.at("["):                                     # new[] { ... }
            self.take()
            while self.maybe(","):
                pass
            self.take("]")
            return N("NewArray", line, type=T("?", (), 1), sizes=[], init=self.initializer(), end=self.last())
        typ = self.type(dims=False)
        if self.at("["):
            self.take()
            sizes, dims = [], 1
            if not self.at("]", ","):
                sizes = self.args("]")
            else:
                while self.maybe(","):
                    pass
                self.take("]")
            while self.at("[") and self.peek().text in ("]", ","):
                self.take()
                while self.maybe(","):
                    pass
                self.take("]")
                dims += 1
            init = self.initializer() if self.at("{") else None
            return N("NewArray", line, self.last(), type=T(typ.name, typ.args, dims), sizes=sizes, init=init)
        if typ.dims:
            return N("NewArray", line, type=typ, sizes=[], init=self.initializer(), end=self.last())
        args = self.args() if self.maybe("(") else []
        init = self.object_init() if self.at("{") and not self.no_brace else None
        return N("New", line, self.last(), type=typ, args=args, init=init)

    def anonymous(self):
        line = self.take("{").line
        items = []
        while not self.at("}"):
            at = self.t.line
            if self.is_name(self.t) and self.peek().text == "=":
                name = self.ident()
                self.take()
                items.append(N("Assign", at, op="=", left=N("Name", at, name=name), right=self.expr(), end=self.last(), member=True))
            else:
                items.append(self.expr())
            if not self.maybe(","):
                break
        self.take("}")
        return N("Init", line, self.last(), items=items, named=True)

    def postfix(self, e):
        while True:
            t = self.t
            if t.kind != "op":
                return e
            if t.text == "." or t.text == "?" and self.peek().text == "." and self.peek(2).kind == "id" or t.text == "->":
                maybe = t.text == "?"
                self.i += 2 if maybe else 1
                line = self.t.line
                if self.t.kind != "id":
                    raise Bad(f"line {line}: expected a name after the dot, found {self.t.text[:30]!r}")
                name = self.take().text
                targs = self.generic() or [] if self.at("<") else []
                if self.at("("):
                    self.take()
                    e = N("Call", line, target=e, name=name, args=self.args(), end=self.last(), targs=targs, maybe=maybe, first=getattr(e, "first", e.line))
                else:
                    e = N("Field", line, target=e, name=name, targs=targs, maybe=maybe, arrow=t.text == "->")
            elif t.text == "[" or t.text == "?" and self.peek().text == "[" and self.peek().pos == t.end and not self.is_cond_list():
                maybe = t.text == "?"
                self.i += 2 if maybe else 1
                a = self.args("]")
                e = N("Index", t.line, a=e, i=a[0] if a else None, more=a[1:], maybe=maybe, end=self.last())
            elif t.text == "(":                              # the result is called
                self.take()
                e = N("Call", t.line, target=e, name="Invoke", args=self.args(), end=self.last(), targs=[], maybe=False, direct=True)
            elif t.text in ("++", "--"):
                self.take()
                e = N("Unary", t.line, op=t.text, e=e, post=True)
            elif t.text == "!" and self.peek().kind == "op" or t.text == "!" and (self.peek().text in (".", ")", ";", ",", "[", "]", "}", "?", ":", "==", "!=", "&&", "||", "??", "=>", "(", "+", "=", "-", "*", "/") or self.peek().kind in ("end",) or self.peek().text in ("is", "as", "in", "switch", "with")):
                self.take()
                e.bang = True
            else:
                return e

    def is_cond_list(self):
        """a ?[1] : [2] and not a?[1]"""
        depth, k = 0, self.i + 1
        while k < len(self.toks) - 1:
            x = self.toks[k].text if self.toks[k].kind == "op" else ""
            depth += (x in ("[", "(", "{")) - (x in ("]", ")", "}"))
            k += 1
            if not depth:
                break
        return self.toks[k].text == ":" and self.toks[k].kind == "op"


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
        return "base"
    if e.k in ("RefArg",):
        return dotted(e.e)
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
        out = (show(e.target, limit) + ("?." if getattr(e, "maybe", False) else ".") if e.target is not None else "") + e.name + ("<" + ", ".join(map(str, e.targs)) + ">" if e.targs else "") + "(" + ", ".join(show(a, 30) for a in e.args) + ")"
    elif k == "New":
        out = f"new {e.type if e.type.name != '?' else ''}(" + ", ".join(show(a, 30) for a in e.args) + ")"
    elif k == "Binary":
        out = f"{show(e.left, 40)} {e.op} {show(e.right, 40)}"
    elif k == "Unary":
        out = show(e.e, 40) + e.op if e.post else e.op + show(e.e, 40)
    elif k == "Index":
        out = f"{show(e.a, 40)}[{show(e.i, 30)}]"
    elif k == "Cast":
        out = f"({e.type}) {show(e.e, 40)}"
    elif k == "As":
        out = f"{show(e.e, 40)} as {e.type}"
    elif k == "Await":
        out = f"await {show(e.e, 60)}"
    elif k == "RefArg":
        out = f"{e.mode} {show(e.e, 40)}"
    elif k == "Decl":
        out = f"{e.type} {e.name}"
    elif k == "Interp":
        out = e.text
    elif k == "InstanceOf":
        out = f"{show(e.e, 40)} is ..."
    elif k in ("This", "Super"):
        out = {"This": "this", "Super": "base"}[k]
    elif k == "NewArray":
        out = f"new {e.type.name}[" + ", ".join(show(a, 30) for a in e.sizes) + "]"
    elif k == "ClassLit":
        out = f"typeof({e.type})"
    elif k == "Assign":
        out = f"{show(e.left, 40)} {e.op} {show(e.right, 40)}"
    elif k == "Lambda":
        out = "(" + ", ".join(p.name for p in e.params) + ") => ..."
    else:
        out = k.lower()
    return out if len(out) <= limit else out[:limit - 3] + "..."


def parse(path, source, other=False):
    u = Unit(path, source)
    u.read, u.alternate, u.alt_lines, u.directives = directives(source, other)
    Parser(u).parse()
    return u
