"""Read C++ source without a compiler: tokens, directives, namespaces, classes, functions, lambdas, variables, calls and conditions.

Works on any dialect (before 1998 to C++23 and the C++26 draft, Microsoft, GNU, embedded) and on code whose headers are missing,
because it reads structure and does not need every type. Qualified names, template arguments and operator names become one
token, so that std::vector<int> x reads like int x. It never runs the code. Standard library only.
"""
import re

TOKEN = re.compile(r'''(?P<ws>[ \t\f\v\r]+|\\\r?\n)|(?P<nl>\n)|(?P<lc>//(?:\\\r?\n|[^\n])*)|(?P<bc>/\*.*?(?:\*/|\Z))
|(?P<raw>(?:u8|[LuU])?R"(?P<mark>[^()\\\s]{0,16})\(.*?\)(?P=mark)")|(?P<str>(?:u8|[LuU])?"(?:\\.|[^"\\\n])*"?)|(?P<chr>(?:u8|[LuU])?'(?:\\.|[^'\\\n])*'?)
|(?P<num>\.?\d(?:[eEpP][+-]|[\w.]|'(?=[0-9a-fA-F]))*)|(?P<id>[A-Za-z_$@][\w$]*)
|(?P<op>\.\.\.|<=>|->\*|::|<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|.)''', re.X | re.S)
KEYWORDS = {"if", "else", "for", "while", "do", "switch", "case", "default", "return", "goto", "break", "continue", "sizeof", "typedef",
            "_Alignof", "alignof", "_Generic", "_Static_assert", "static_assert", "__attribute__", "__declspec", "asm", "__asm__", "__asm", "typeof", "__typeof__", "defined", "new", "delete", "throw", "try", "catch", "using", "namespace", "template", "operator", "co_await", "co_yield", "co_return", "requires",
            "noexcept", "decltype", "typeid", "and", "or", "not", "__try", "__except", "__finally", "public", "private", "protected", "friend", "concept", "export", "import", "module"}
QUALIFIERS = {"const", "volatile", "restrict", "__restrict", "register", "static", "extern", "auto", "inline", "__inline", "__inline__", "_Atomic", "_Noreturn",
              "thread_local", "_Thread_local", "__thread", "constexpr", "__iomem", "__user", "__packed", "__init", "__exit", "far", "near", "huge", "code", "xdata", "idata", "constinit", "consteval", "mutable", "virtual", "explicit", "typename", "class", "__stdcall", "__cdecl", "WINAPI", "CALLBACK", "STDMETHODCALLTYPE", "Q_INVOKABLE", "Q_SLOT", "Q_SIGNAL", "afx_msg", "__forceinline", "__host__", "__device__", "__global__"} - {"auto"}
TYPES = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool", "bool", "struct", "union", "enum", "size_t", "ssize_t", "FILE", "wchar_t",
         "BYTE", "WORD", "DWORD", "BOOL", "u8", "u16", "u32", "u64", "auto", "char8_t", "char16_t", "char32_t", "__int64", "s8", "s16", "s32", "s64"}
RELATIONAL = {"<", ">", "<=", ">="}


if hasattr(re, "_MAXCACHE"):
    re._MAXCACHE = 50000            # many patterns carry a variable name; compiling them again takes half of the time


class Tok:
    __slots__ = ("kind", "text", "line", "col", "branch", "mark")

    def __init__(self, kind, text, line, col=0, mark=""):
        self.kind, self.text, self.line, self.col, self.branch, self.mark = kind, text, line, col, (), mark    # mark: template head and attributes in front of it

    def __repr__(self):
        return self.text


class Var:
    __slots__ = ("name", "type", "ptr", "array", "init", "line", "pos", "param", "ref", "how", "access", "end")

    def __init__(self, name, type_, ptr, array, init, line, pos, param=False, ref="", how=""):
        self.name, self.type, self.ptr, self.array, self.init, self.line, self.pos, self.param, self.ref, self.how = name, type_, ptr, array, init, line, pos, param, ref, how
        self.access, self.end = "", pos         # how: = ( { or : for a range-based for

    @property
    def const(self):
        return "const" in self.type.split() or bool(re.match(r"const\b", self.type))

    @property
    def base(self):
        """The type without const, static and the like, and without std::"""
        return " ".join(w for w in re.sub(r"\bstd::(__\w+::)?", "", self.type).split() if w not in QUALIFIERS and w not in ("struct", "enum", "union"))

    @property
    def words(self):
        return self.type.split()

    @property
    def unsigned(self):
        t = self.type
        return not self.ptr and bool(re.search(r"\bunsigned\b|\bsize_t\b|\bu?int(8|16|32|64|ptr)_t\b|\bu(8|16|32|64)\b|\b(BYTE|WORD|DWORD|UINT\w*)\b", t)) and not re.search(r"\bint(8|16|32|64|ptr)_t\b", t)

    @property
    def bits(self):
        t = self.type
        if self.ptr or self.array:
            return 0
        m = re.search(r"\b(?:u?int|u|s|uint)(8|16|32|64)(?:_t)?\b", t)
        if m:
            return int(m[1])
        return 8 if re.search(r"\b(char|BYTE)\b", t) else 16 if re.search(r"\b(short|WORD)\b", t) else 32 if re.search(r"\b(int|unsigned|signed|DWORD)\b", t) and "long" not in t else 0


class Call:
    __slots__ = ("name", "args", "pos", "end", "line", "alone", "void_cast", "obj")

    def __init__(self, name, args, pos, end, line, alone, void_cast):
        self.name, self.args, self.pos, self.end, self.line, self.alone, self.void_cast = name, args, pos, end, line, alone, void_cast
        self.obj = ""           # what the member function is called on

    @property
    def member(self):
        return self.name[2:] if self.name.startswith("->") else self.name if self.obj and "::" not in self.name else ""


def text(tokens):
    """Source text of some tokens, with the spaces C needs and no others."""
    out = ""
    for t in tokens:
        if out and (out[-1].isalnum() or out[-1] == "_") and (t.text[0].isalnum() or t.text[0] == "_"):
            out += " "
        out += t.text
    return out


def ids(tokens):
    """Variable names in an expression. Struct members, types and function names are left out."""
    out = []
    for i, t in enumerate(tokens):
        if t.kind == "id" and t.text not in KEYWORDS and t.text not in TYPES and not (i and tokens[i - 1].text in (".", "->")) and \
                not (i + 1 < len(tokens) and tokens[i + 1].text == "("):
            out.append(t.text)
    return out


def split(tokens, by=","):
    out, depth, cur = [], 0, []
    for t in tokens:
        if t.text in "([{" and t.kind == "op":
            depth += 1
        elif t.text in ")]}" and t.kind == "op":
            depth -= 1
        if t.text == by and depth == 0 and t.kind == "op":
            out.append(cur)
            cur = []
        else:
            cur.append(t)
    return out + [cur] if cur or out else []


def pairs(tokens):
    """Index of the bracket that closes each opening one."""
    out, stack = {}, []
    for i, t in enumerate(tokens):
        if t.kind != "op":
            continue
        if t.text in ("(", "[", "{"):
            stack.append((t.text, i))
        elif t.text in (")", "]", "}"):
            want = {")": "(", "]": "[", "}": "{"}[t.text]
            while stack and stack[-1][0] != want:
                stack.pop()
            if stack:
                out[stack.pop()[1]] = i
    return out


class Toks(list):
    """The tokens of a function. Looking a little past the end gives an empty token, so a check never stops there."""
    def __getitem__(self, i):
        if i.__class__ is int and i >= len(self):
            if i > len(self) + 64:
                raise IndexError(i)
            return Tok("", "end", self[-1].line if self else 0)
        return list.__getitem__(self, i)


class Func:
    def __init__(self, name, line, end_line, head, params, body, kr, unit, cls=None, tail="", inits=(), mark=""):
        self.name, self.line, self.end_line, self.head, self.params, self.t, self.kr, self.unit = name, line, end_line, head, params, Toks(body), kr, unit
        self.cls, self.short = cls, name.rsplit("::", 1)[-1]
        self.tail, self.inits, self.mark = tail, list(inits), mark        # const noexcept override -> type, constructor list, template head
        self.words = {x.text for x in head}
        self.static = "static" in self.words and not cls
        self.match = pairs(body)
        self.vars = {p.name: p for p in params}
        self.calls, self.conds, self.twice, self.lambdas, self.every = [], [], set(), [], list(params)
        self._read()

    @property
    def ret(self):
        m = re.search(r"-> ?(.+)$", self.tail)
        return m[1] if m else text([x for x in self.head if x.text not in QUALIFIERS - {"const"} and x.kind != "str"])

    @property
    def ctor(self):
        return bool(self.cls) and self.short == re.sub(r"<.*", "", self.cls).rsplit("::", 1)[-1]

    @property
    def dtor(self):
        return self.short.startswith("~")

    @property
    def noexcept(self):
        return bool(re.search(r"\bnoexcept\b(?!\s*\(\s*false)|\bthrow\s*\(\s*\)|\w*(NOEXCEPT|NOTHROW)\b", self.tail))

    def depth_of(self, i):
        """Start of the innermost block around token i."""
        best = -1
        for a, b in self.match.items():
            if a < i < b and self.t[a].text == "{" and a > best:
                best = a
        return best

    # ---------- structure
    def starts(self, i):
        """Does a statement start at token i?"""
        if i == 0:
            return True
        p = self.t[i - 1]
        if p.kind == "op" and p.text in ("{", "}", ";", ":") or p.text in ("else", "do"):
            return True
        return p.text == ")" and (i - 1) in self.heads

    def _read(self):
        t, m = self.t, self.match
        self.heads = {}     # closing bracket of if/for/while/switch -> keyword position
        for i, x in enumerate(t):
            if x.kind == "id" and x.text in ("if", "while", "for", "switch") and i + 1 < len(t) and t[i + 1].text == "(" and i + 1 in m:
                self.conds.append((i, i + 2, m[i + 1], x.text))
                self.heads[m[i + 1]] = i
        i = 0
        while i < len(t):
            if self.starts(i) or i > 1 and t[i - 1].text == "(" and t[i - 2].text in ("for", "if", "while", "switch", "catch"):
                got = declaration(t, i, m, loop=bool(i and t[i - 1].text == "("))
                if got:
                    for v in got[0]:
                        self.every.append(v)
                        if v.name in self.vars:
                            self.twice.add(v.name)      # two variables with one name: sizes are not followed
                        self.vars.setdefault(v.name, v)
            i += 1
        made = {v.pos for v in self.every if v.how in ("(", "{") and v.pos >= 0}
        for i, x in enumerate(t):
            if x.kind == "id" and i not in made and x.text not in KEYWORDS and x.text not in TYPES and i + 1 < len(t) and t[i + 1].text == "(" and i + 1 in m:
                end, before = m[i + 1], i
                void = i >= 3 and [y.text for y in t[i - 3:i]] == ["(", "void", ")"]
                before = i - 3 if void else i
                member = i and t[i - 1].text in (".", "->")
                alias = self.unit.macros.get(x.text) if self.unit is not None and not member else None
                word = alias[2] if alias and alias[1] is None and re.fullmatch(r"[A-Za-z_]\w*", alias[2]) else x.text       # #define POPEN popen
                name = word if not member or re.match(r"(Get|Release|Find|New|Set|Call|Py)[A-Z]", x.text) and re.search(r"(?i)env$|^\)$", t[i - 2].text) else "->" + x.text
                alone = not member and self.starts(before) and end + 1 < len(t) and t[end + 1].text == ";"
                c = Call(name, split(t[i + 2:end]), i, end, x.line, alone, void)
                if member:
                    c.obj = text(t[self.chain(i):i - 1])
                    c.alone = self.starts(self.chain(i)) and end + 1 < len(t) and t[end + 1].text == ";"
                self.calls.append(c)
        self.lambdas = lambdas(t, m)

    def chain(self, i):
        """First token of a.b()->c when i is c."""
        j = i
        while j > 1 and self.t[j - 1].text in (".", "->"):
            j -= 2
            while j > 0 and self.t[j].text in (")", "]"):
                j = next((a for a, b in self.match.items() if b == j), j)
                if self.t[j].text == "(" and j > 0 and self.t[j - 1].kind == "id" and self.t[j - 1].text not in KEYWORDS or self.t[j].text == "[" and j > 0:
                    j -= 1
                else:
                    break
        return j

    def statement(self, i):
        """First and last token of the statement around token i."""
        a = b = i
        if not hasattr(self, "back"):
            self.back = {b: a for a, b in self.match.items() if self.t[a].text == "{"}
            self.inner = {x.body for x in self.lambdas} | {a for a in self.back.values() if a and (self.t[a - 1].text in ("=", ",", "(", "return", "{", ">", "]") or self.t[a - 1].kind == "id" and self.t[a - 1].text not in KEYWORDS)}
        while a > 0:
            q = self.t[a - 1]
            if q.kind == "op" and q.text in (";", "{", "}"):
                if q.text == "}" and self.t[a].kind == "op" and self.t[a].text in (")", ",", ".", "->", "(", "]", "==", "!=", "+", "-", "?", ":", "|", "&&", "||", "}") and self.back.get(a - 1) in self.inner:
                    a = self.back[a - 1]
                    continue
                break
            a -= 1
        while b < len(self.t) - 1 and self.t[b].text != ";":
            if self.t[b].text == "{":
                if b not in self.inner or b not in self.match or b < i:
                    break
                b = self.match[b]
            b += 1
        return a, b

    def assigned(self, call):
        """The variable a call's result goes into, or None."""
        i = call.pos - 1
        while i > 1 and self.t[i].text in (".", "->"):      # step over p->q-> and (*env)->
            i -= 1
            if self.t[i].text == ")":
                i = next((a for a, b in self.match.items() if b == i), 1)
            i -= 1
        while i > 1 and self.t[i].text == ")":      # skip a cast
            depth, j = 1, i - 1
            while j > 0 and depth:
                depth += {")": 1, "(": -1}.get(self.t[j].text, 0)
                j -= 1
            i = j
        if i > 0 and self.t[i].text == "=":
            j = i - 1
            if self.t[j].text == "]":
                while j > 0 and self.t[j].text != "[":
                    j -= 1
                j -= 1
            return self.t[j].text if self.t[j].kind == "id" else None
        return None

    def target(self, call):
        """The full left side a call's result goes into, such as p->name."""
        a, _ = self.statement(call.pos)
        part = self.t[a:call.pos]
        for k in range(len(part) - 1, -1, -1):
            if part[k].text == "=" and part[k].kind == "op":
                left = part[:k]
                while left and (left[0].text in TYPES or left[0].text in QUALIFIERS or left[0].text in ("*", "if", "(", "while")):
                    left = left[1:]
                return text(left[-1:] if len(left) > 1 and all(x.kind == "id" or x.text == "*" for x in left) else left)
        return None

    def assignments(self, name=None):
        """(name, position, right side) for each plain assignment and initializer."""
        t = self.t
        for i, x in enumerate(t):
            if x.text == "=" and x.kind == "op" and i and t[i - 1].kind == "id":
                if i > 1 and t[i - 2].text in (".", "->") or name and t[i - 1].text != name or i > 1 and t[i - 2].text == "*" and (i == 2 or t[i - 3].text in (";", "{", "}", ")", "(", ",") or t[i - 3].text == "else"):
                    continue
                j, depth = i + 1, 0
                while j < len(t) and not (depth == 0 and t[j].text in (";", ",", ")")):
                    depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(t[j].text, 0) if t[j].kind == "op" else 0
                    j += 1
                yield t[i - 1].text, i - 1, t[i + 1:j]

    # ---------- questions the checks ask
    def bare(self, a, b):
        """A condition without the arguments of the calls in it: in read(fd, &n, 4) != 4, n itself is not compared."""
        out, i, t = [], a, self.t
        while i < b:
            if t[i].text == "sizeof":
                out.append(t[i])
                i = self.match[i + 1] + 1 if i + 1 in self.match else i + 2
                continue
            out.append(t[i])
            if t[i].kind == "id" and t[i].text not in KEYWORDS and i + 1 < b and t[i + 1].text == "(" and i + 1 in self.match and not re.search(r"(?i)overflow|valid|check|in_range|ntoh|to_?host|to_?cpu|be\d|le\d|bswap|abs$", t[i].text) and not t[i].text.isupper():
                i = self.match[i + 1]
                continue
            i += 1
        return out

    def limited(self, name, pos, upper=True):
        """Is the variable compared with a limit, masked or clamped before this position?"""
        t = self.t
        for k, a, b, word in self.conds:
            part = self.bare(a, b) if a < pos else []
            if any(x.text == name and not (j and part[j - 1].text in (".", "->")) for j, x in enumerate(part)):
                if any("overflow" in x.text.lower() for x in part):
                    return True
                if any(x.text in RELATIONAL for x in part):
                    if not upper or any(self.stops(d, k, b, pos, name) for d in near(part, name)):
                        return True
                for j, x in enumerate(part):
                    if x.text in ("==", "!=") and part[j - 1].text not in ("0", "NULL", "-") and text(part[j + 1:j + 3]) not in ("0", "NULL", "-1", "0)") \
                            and name in [y.text for y in part[max(0, j - 4):j + 5]] and part[min(j + 1, len(part) - 1)].text not in ("0", "NULL"):
                        return True
        for who, at, right in self.assignments(name):
            if at < pos and any(re.fullmatch(r"(?i)(min\w*|clamp\w*|\w*_min|MIN_T|min_t|limit\w*|umin)", x.text) or x.text == "%" and x.kind == "op" for x in right):
                return True
            if at < pos and any(x.text == "&" and k and right[k - 1].kind in ("id", "num") or x.text == "&" and k and right[k - 1].text in (")", "]") for k, x in enumerate(right)):
                return True
            if at < pos and any(x.text == "?" for x in right) and any(x.text in RELATIONAL for x in right):
                return True
        for j in range(min(pos, len(t) - 1)):
            if t[j].text == name and j + 1 < len(t) and t[j + 1].text in ("%=", "&="):
                return True
        return self.beside(pos, lambda part: any(x.text == name and not (j and part[j - 1].text in (".", "->")) for j, x in enumerate(part)))

    def opened(self):
        """Closing bracket -> its opening one."""
        if not getattr(self, "_opened", None):
            self._opened = {b: a for a, b in self.match.items()}
        return self._opened

    def beside(self, pos, want):
        """Does the same expression keep large values away: n < 8 ? t[n] : 0, n >= 8 ? 0 : t[n], n < 8 && t[n], n >= 8 || t[n]?"""
        t, j, colons, back = self.t, pos - 1, 0, self.opened()
        while j >= 0 and pos - j < 200:
            x = t[j].text
            if t[j].kind == "op":
                if x in ")]}" and j in back:
                    j = back[j] - 1
                    continue
                if x in (";", "{", "}"):
                    return False
                if x == ":":
                    colons += 1
                if x in ("?", "&&", "||"):
                    a = j - 1
                    while a >= 0 and not (t[a].kind == "op" and (t[a].text in (";", "{", "}", "(", "[", ",", "=", "?", ":") or x != "?" and t[a].text in ("&&", "||")) or t[a].text == "return"):
                        a = back[a] - 1 if t[a].text in ")]" and a in back else a - 1
                    part = t[a + 1:j]
                    for k, y in enumerate(part):
                        if y.kind == "op" and y.text in RELATIONAL:
                            left, right = want(part[:k]), want(part[k + 1:])
                            small = left and y.text in ("<", "<=") or right and y.text in (">", ">=")
                            if (left or right) and (small if x == "&&" or x == "?" and not colons else not small):
                                return True
                if x == "?":
                    colons = max(0, colons - 1)
            j -= 1
        return False

    def after(self, close):
        """First and last token of what a condition guards."""
        i = close + 1
        if i < len(self.t) and self.t[i].text == "{" and i in self.match:
            return i, self.match[i]
        j = i
        while j < len(self.t) and self.t[j].text != ";":
            j = self.match.get(j, j) + 1 if self.t[j].text in "([{" else j + 1
        return i, j

    def stops(self, way, start, close, pos, name):
        """Does this comparison keep large values away from the position?"""
        a, b = self.after(close)
        inside = a <= pos <= b
        if way == "under":          # if (n < limit) { use }
            if inside or start < pos <= close:
                return True
            k = b + 1               # if (n < limit) { ... } else return;
            return k < len(self.t) and self.t[k].text == "else" and pos > k and any(x.text in ("return", "goto", "break", "continue", "exit", "abort") for x in self.t[k:k + 25])
        if inside:                  # if (n > limit) { use }
            return False
        body = self.t[a:b + 1]      # if (n > limit) return;  or  n = limit;
        return any(x.text in ("return", "goto", "break", "continue", "exit", "abort", "_exit", "longjmp", "panic", "throw") for x in body) or any(x.text == name and i + 1 < len(body) and body[i + 1].text == "=" for i, x in enumerate(body)) or \
            b + 1 < len(self.t) and self.t[b + 1].text == "else" or start < pos <= close or any(x.kind == "id" and re.search(r"(?i)err|fail|drop|reject|invalid|assert", x.text) for x in body)

    def limited_text(self, tokens, pos):
        """Is this whole expression, such as p->len, compared with something before this position?"""
        s = text(tokens)
        return len(tokens) > 1 and (any(a < pos and s in text(self.t[a:b]) and any(x.text in RELATIONAL or x.text in ("==", "!=") for x in self.t[a:b]) for _, a, b, _ in self.conds) or
                                    self.beside(pos, lambda part: s in text(part)))

    def tested(self, name, pos, end=None):
        """Is the variable looked at in any condition after pos?"""
        t, end = self.t, end or len(self.t)
        for k, a, b, word in self.conds:
            if pos <= b and a < end and any(x.text == name for x in t[a:b]):
                return a
        for j in range(pos, min(end, len(t))):
            if t[j].text == name and (t[j + 1].text in ("?", "&&", "||", "==", "!=") if j + 1 < len(t) else False):
                return j
            if t[j].kind == "id" and re.search(r"(?i)assert|check|expect|require|BUG_ON|Py_XDECREF", t[j].text) and j + 2 < len(t) and name in [x.text for x in t[j:self.match.get(j + 1, j)]]:
                return j
            if t[j].text == "return" and j + 2 < len(t) and t[j + 1].text == name and t[j + 2].text == ";":
                return j
        return None


def near(part, name):
    """Which way each comparison limits the name: 'under' for name < x, 'over' for name > x."""
    for piece in re.split(r"&&|\|\||\?", " ".join(x.text for x in part)):
        words = piece.split()
        at = next((i for i, w in enumerate(words) if w in RELATIONAL), None)
        if at is None or name not in words:
            continue
        left, less = name in words[:at], words[at][0] == "<"
        other = [w for w in (words[at + 1:] if left else words[:at]) if w not in "()-"]
        if not other or other in (["0"], ["1"], ["NULL"]) and left == less:
            continue
        yield "under" if left == less else "over"


TAIL = {"const", "volatile", "noexcept", "override", "final", "try", "sealed", "abstract"}
TEMPLATES = {"vector", "map", "set", "list", "deque", "array", "pair", "tuple", "unique_ptr", "shared_ptr", "weak_ptr", "function", "optional", "variant", "unordered_map", "unordered_set", "multimap", "multiset", "queue", "stack", "priority_queue", "span", "basic_string",
             "basic_string_view", "atomic", "future", "promise", "lock_guard", "unique_lock", "scoped_lock", "shared_lock", "make_unique", "make_shared", "make_pair", "get", "get_if", "any_cast", "holds_alternative", "numeric_limits", "forward", "bit_cast", "expected", "initializer_list", "auto_ptr",
             "lexical_cast", "qobject_cast", "static_pointer_cast", "dynamic_pointer_cast"}
PLAIN = set("""memcpy memmove memset memcmp memchr strcpy strncpy strcat strncat strcmp strncmp strlen strchr strrchr strstr strtok strerror printf fprintf sprintf snprintf vsnprintf scanf fscanf sscanf fopen fclose fread fwrite fgets fputs
fgetc fputc getc putc getchar puts fseek ftell rewind fflush remove rename tmpfile tmpnam malloc calloc realloc free exit abort atexit getenv system atoi atol atoll atof strtol strtoul strtoll strtoull strtod strtof rand srand qsort bsearch
time clock localtime gmtime ctime asctime mktime strftime isalpha isdigit isalnum isspace isupper islower isprint ispunct isxdigit toupper tolower signal raise setlocale size_t ssize_t ptrdiff_t int8_t int16_t int32_t int64_t uint8_t uint16_t
uint32_t uint64_t intptr_t uintptr_t FILE wcscpy wcscat wcslen mbstowcs wcstombs setjmp longjmp va_list isnan isinf isfinite wchar_t""".split())


class Lambda:
    __slots__ = ("start", "end", "body", "captures", "params", "line", "mutable")

    def __init__(self, start, end, body, captures, params, line, mutable):
        self.start, self.end, self.body, self.captures, self.params, self.line, self.mutable = start, end, body, captures, params, line, mutable


def lambdas(t, m):
    """[captures](parameters) mutable -> type { body }"""
    out = []
    for i, x in enumerate(t):
        if x.text != "[" or x.kind != "op" or i not in m or i and (t[i - 1].kind in ("id", "str") and t[i - 1].text not in KEYWORDS or t[i - 1].text in (")", "]")):
            continue
        j, params, words = m[i] + 1, [], []
        if j < len(t) and t[j].text == "(" and j in m:
            params, j = split(t[j + 1:m[j]]), m[j] + 1
        while j < len(t) and (t[j].kind == "id" or t[j].text in ("->", "*", "&")) and len(words) < 14:
            words.append(t[j].text)
            j += 1
        if j < len(t) and t[j].text == "{" and j in m and (params or m[i] + 1 == j or words or t[m[i] + 1].text == "("):
            out.append(Lambda(i, m[j], j, [text(c) for c in split(t[i + 1:m[i]])], params, x.line, "mutable" in words))
    return out


NOT_TYPES = KEYWORDS | {"this", "nullptr", "true", "false", "NULL", "case"}


def declaration(t, i, m, param=False, loop=False):
    """Variables declared by the statement that starts at token i, or None."""
    j, words = i, []
    while j < len(t) and t[j].kind == "id" and (t[j].text not in NOT_TYPES or t[j].text.startswith("decltype(")):
        words.append(t[j].text)
        j += 1
        if len(words) > (words[-1] not in ("struct", "union", "enum")) and (words[-1] in ("struct", "union", "enum") or words[-2] in ("struct", "union", "enum")) and j < len(t) and t[j].text == "{" and j in m:
            j = m[j] + 1
        if j < len(t) and t[j].text == "(" and words[-1] in ("alignas", "_Alignas", "typeof", "__typeof__"):
            j = m.get(j, j) + 1
    if not words or words[0] in ("typedef",):
        return None
    if words[-1] == "auto" and j < len(t) and (t[j].text == "[" or t[j].text in ("&", "&&") and j + 1 < len(t) and t[j + 1].text == "["):      # auto [a, b] = pair
        k = j + (t[j].text != "[")
        if k in m and m[k] + 1 < len(t) and t[m[k] + 1].text in ("=", ":", "{", "("):
            e = m[k] + 2
            while e < len(t) and t[e].text not in (";", ")"):
                e = m.get(e, e) + 1
            return [Var(x.text, " ".join(words), 0, [], t[m[k] + 2:e], x.line, k + n + 1, ref=t[j].text if k > j else "", how=t[m[k] + 1].text) for n, x in enumerate(t[k + 1:m[k]]) if x.kind == "id"], e
        return None
    stars, ref = 0, ""
    while j < len(t) and (t[j].text in ("*", "&", "&&", "...") or (stars or ref) and t[j].text in QUALIFIERS):
        stars += t[j].text == "*"
        ref = t[j].text if t[j].text in ("&", "&&") else ref
        j += 1
    marked = stars or ref
    pointer = not marked and j + 1 < len(t) and t[j].text == "(" and t[j + 1].text == "*" and j in m and (m[j] + 1 < len(t) and t[m[j] + 1].text in ("(", "["))
    base = words if marked or pointer else words[:-1]
    if not base or all(w in QUALIFIERS for w in base) and not marked:
        return None
    if ref and not param and j + 1 < len(t) and t[j + 1].text not in ("=", ";", ",", "{", "(", ":", ")"):
        return None
    if not marked and not pointer:
        j -= 1
    out, first = [], True
    while j < len(t):
        ptr = stars if first else 0
        while not first and j < len(t) and (t[j].text in ("*", "&") or t[j].text in QUALIFIERS):
            ptr += t[j].text == "*"
            j += 1
        first = False
        if j < len(t) and t[j].text == "(" and j + 1 < len(t) and t[j + 1].text in ("*", "&") and j in m:     # pointer to function or array
            names = [x for x in t[j:m[j]] if x.kind == "id"]
            if not names:
                return None
            name, at, j = names[0].text, j, m[j] + 1
            if j < len(t) and t[j].text == "(" and j in m:
                j = m[j] + 1
            out.append(Var(name, " ".join(base) + " (*)()", 1, [], [], t[at].line, at))
        else:
            if j >= len(t) or t[j].kind != "id" or t[j].text in NOT_TYPES or "::" in t[j].text or "<" in t[j].text:
                return None
            name, at = t[j].text, j
            j += 1
            dims = []
            while j < len(t) and t[j].text == "[" and j in m:
                dims.append(t[j + 1:m[j]])
                j = m[j] + 1
            out.append(Var(name, " ".join(base), ptr, dims, [], t[at].line, at, ref=ref))
        v = out[-1]
        if j + 1 < len(t) and t[j].text == ":" and (loop or t[j + 1].kind == "num"):
            if loop:
                e = j + 1
                while e < len(t) and t[e].text != ")":
                    e = m.get(e, e) + 1
                v.init, v.how, v.end = t[j + 1:e], ":", e
                return out, e
            j += 2                              # bit field
        if j < len(t) and t[j].text in ("(", "{") and j in m and not param:
            v.init, v.how, j = t[j + 1:m[j]], t[j].text, m[j] + 1
        elif j < len(t) and t[j].text == "=":
            k, depth = j + 1, 0
            while k < len(t) and not (depth == 0 and t[k].text in (",", ";")):
                if t[k].kind == "op":
                    depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(t[k].text, 0)
                if depth < 0:
                    break
                k += 1
            v.init, v.how = t[j + 1:k], "="
            j = k
        v.end = j
        if j < len(t) and t[j].text == ",":
            j += 1
            continue
        if j >= len(t) or t[j].text == ";" or (param or loop) and t[j].text == ")":
            return out, j
        return None
    return (out, j) if param else None


class Method:
    """A member function as its class declares it."""
    def __init__(self, name, line, access, words, params, tail, func=None, mark=""):
        self.name, self.line, self.access, self.words, self.params, self.tail, self.func, self.mark = name, line, access, set(words), params, tail, func, mark
        self.ret = " ".join(w for w in words if w not in QUALIFIERS - {"const"})
        self.pure = bool(re.search(r"=\s*0\s*$", tail))
        self.deleted, self.defaulted = bool(re.search(r"=\s*delete", tail)), bool(re.search(r"=\s*default", tail))
        self.override = bool(re.search(r"\b(override|final)\b", tail))
        self.virtual = "virtual" in self.words or self.override or self.pure
        self.const = bool(re.match(r"\s*(volatile )?const\b", tail))
        self.noexcept = bool(re.search(r"\bnoexcept\b|throw\s*\(\s*\)|\w*(NOEXCEPT|NOTHROW)\b", tail))


class Class:
    def __init__(self, name, kind, line, end_line, bases, mark, unit, final=False):
        self.name, self.kind, self.line, self.end_line, self.bases, self.mark, self.unit, self.final = name, kind, line, end_line, bases, mark, unit, final
        self.members, self.methods, self.friends, self.usings = [], [], [], []
        self.short = re.sub(r"<.*", "", name).rsplit("::", 1)[-1]

    def has(self, what):
        """The special member function: ctor, dtor, copy, copy=, move, move="""
        out = []
        for x in self.methods:
            p = x.params[0] if len(x.params) >= 1 else None
            same = p is not None and re.search(rf"(^|\W){re.escape(self.short)}(<|\W|$)", p.type)
            if what == "dtor" and x.name.startswith("~") or what == "ctor" and x.name == self.short and not (same and p.ref) or \
                    what == "copy" and x.name == self.short and same and p.ref == "&" or what == "move" and x.name == self.short and same and p.ref == "&&" or \
                    what == "copy=" and x.name == "operator=" and same and p.ref != "&&" or what == "move=" and x.name == "operator=" and same and p.ref == "&&":
                out.append(x)
        return out

    def method(self, name):
        return next((x for x in self.methods if x.name == name), None)

    def member(self, name):
        return next((x for x in self.members if x.name == name), None)


class Unit:
    """One source file."""
    def __init__(self, path, raw):
        self.asked = {}
        self.path = path
        self.source = raw
        self.lines = raw.split("\n")
        self.tokens, self.directives, self.comments, self.macros = [], [], {}, {}
        self.left_out = []      # conditional branches that could not be read together
        self._lex()
        self.functions, self.globals, self.types, self.structs = [], {}, {}, {}
        self.classes, self.enums, self.usings, self.declared, self.unnamed, self.externs = [], {}, [], [], [], []
        self.tokens = self._merge(self.tokens)
        self._scope(self.tokens, pairs(self.tokens), 0, len(self.tokens), None, "")
        for c in self.classes:
            if not c.methods and c.members:
                self.structs[c.short] = ([x for v in c.members for x in [Tok("id", w, v.line) for w in v.type.split()] + [Tok("op", "*", v.line)] * v.ptr + [Tok("id", v.name, v.line)] + [y for d in v.array for y in [Tok("op", "[", v.line)] + d + [Tok("op", "]", v.line)]] + [Tok("op", ";", v.line)]], c.kind == "union")

    def has(self, pattern, flags=0):
        """re.search in the whole file, remembered, because many checks ask the same for every function."""
        key = (pattern, int(flags))
        if key not in self.asked:
            self.asked[key] = re.search(pattern, self.source, flags)
        return self.asked[key]

    def _lex(self):
        line, start, fresh, pos, src = 1, 0, True, 0, self.source
        stream = []
        while pos < len(src):
            m = TOKEN.match(src, pos)
            kind, s = m.lastgroup, m.group()
            if kind == "op" and s == "#" and fresh:
                end, parts = pos, ""
                while True:     # the whole logical line, with comments removed
                    m2 = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|\\\r?\n|\n|.', re.S).match(src, end)
                    if not m2:
                        break
                    piece = m2.group()
                    if piece == "\n":
                        break
                    if piece.startswith(("/*", "//")):
                        self.comments[line + src.count("\n", pos, end)] = piece
                        parts += " "
                    else:
                        parts += " " if piece.startswith("\\") and piece.endswith("\n") else piece
                    end = m2.end()
                word = re.match(r"#\s*(\w*)\s*(.*)", parts.strip(), re.S)
                name, rest = (word[1], word[2].strip()) if word else ("", "")
                self.directives.append((line, name, rest))
                stream.append(Tok("pp", name, line, 0) if name in ("if", "ifdef", "ifndef", "elif", "else", "endif", "elifdef", "elifndef") else None)
                if stream[-1] is not None:
                    stream[-1].kind = "pp:" + rest
                else:
                    stream.pop()
                if name == "define":
                    d = re.match(r"(\w+)(\(([^)]*)\))?\s*(.*)", rest, re.S)
                    if d:
                        self.macros[d[1]] = (line, None if d[2] is None else [x.strip() for x in d[3].split(",") if x.strip()], d[4].strip())
                line += src.count("\n", pos, end)
                pos = end
                fresh = False
                continue
            if kind == "nl":
                line += 1
                start, fresh = m.end(), True
            elif kind in ("lc", "bc"):
                self.comments[line] = self.comments.get(line, "") + s
                line += s.count("\n")
            elif kind == "ws":
                line += s.count("\n")
            else:
                stream.append(Tok("str" if kind == "raw" else kind, s, line, pos - start))
                line += s.count("\n")
                fresh = False
            pos = m.end()
        self.tokens = self._branches(stream)

    def _branches(self, stream):
        """Read all branches of #if, except where they open different brackets: then only the first."""
        def walk(i, stop):
            out = []
            while i < len(stream):
                x = stream[i]
                if not x.kind.startswith("pp"):
                    out.append(x)
                    i += 1
                    continue
                if x.text in ("if", "ifdef", "ifndef"):
                    branches, conds = [], [x]
                    part, i = walk(i + 1, True)
                    branches.append(part)
                    while i < len(stream) and stream[i].text != "endif":
                        conds.append(stream[i])
                        part, i = walk(i + 1, True)
                        branches.append(part)
                    i += 1
                    if x.kind[3:].strip() == "0" and x.text == "if":
                        self.left_out.append((x.line, "#if 0"))
                        branches = branches[1:]
                    elif re.match(r"pp:\s*(defined\s*\(?\s*)?__cplusplus\s*\)?$", x.kind):
                        branches = branches[1:] if x.text == "ifndef" else branches[:1]
                    delta = [sum({"{": 1, "}": -1}.get(t.text, 0) for t in b if t.kind == "op") for b in branches]
                    if any(delta) and len(branches) > 1:
                        for c in conds[1:]:
                            self.left_out.append((c.line, "alternative branch with its own brackets"))
                        branches = branches[:1]
                    for n, b in enumerate(branches):
                        if len(branches) > 1:
                            for y in b:
                                y.branch += ((x.line, n),)
                        out.extend(b)
                    continue
                if stop:
                    return out, i
                i += 1
            return out, i
        return walk(0, False)[0]

    def _merge(self, t):
        """std::vector<int>, operator==, ~Pump and decltype(x) become one token. Template heads and attributes move into the mark of the next token."""
        out, i, mark, n = [], 0, "", len(t)

        def put(kind, word, like):
            nonlocal mark
            y = Tok(kind, word, like.line, like.col, mark)
            y.branch, mark = like.branch, ""
            out.append(y)

        def group(k):
            """Index after the bracket that closes the one at k."""
            depth, stop = 0, {"(": ")", "[": "]", "{": "}"}[t[k].text]
            first = t[k].text
            while k < n:
                depth += (t[k].text == first) - (t[k].text == stop)
                k += 1
                if not depth:
                    break
            return k

        def angle(k, head=False):
            """Index after the > that closes the < at k, or None when it is a comparison."""
            depth, start = 0, k
            while k < n and k - start < (600 if head else 160):
                w = t[k].text
                if t[k].kind == "op":
                    if w == "<":
                        depth += 1
                    elif w in (">", ">>"):
                        depth -= len(w)
                        if depth <= 0:
                            if depth < 0:           # split >> between two levels
                                return None if head else -(k + 1)
                            return k + 1
                    elif w in ("(", "["):
                        k = group(k)
                        continue
                    elif w == "{" and head:
                        k = group(k)
                        continue
                    elif w in (";", "{", "}", ")", "]", "||", "?", ".", "->", "++", "--", "!") and not (head and w in ("||", "!", "?")) or w in ("=", "==", "+", "-", "/", "%", "<=", ">=", "!=", "|") and not head and not (k > start and t[k - 1].kind in ("num", "id") and (t[k - 1].text.isupper() or t[k - 1].kind == "num" or t[k - 1].text == "sizeof")):
                        return None
                    elif w == "&&" and not head and not (k + 1 < n and t[k + 1].text in (",", ">", ">>", ")", "...")):
                        return None
                elif t[k].kind == "str" and not head:
                    return None
                k += 1
            return None
        while i < n:
            x = t[i]
            w = x.text
            if x.kind == "op" and w == "[" and i + 1 < n and t[i + 1].text == "[" and t[i + 1].col == x.col + 1 and (not out or out[-1].text not in ("=", "(", ",", "return") or t[i + 2].text != "&"):
                k = group(i)
                if t[k - 2].text == "]":
                    mark += " [[" + text(t[i + 2:k - 2]) + "]]"
                    i = k
                    continue
            if x.kind == "id" and w in ("__attribute__", "__declspec") and i + 1 < n and t[i + 1].text == "(":
                k = group(i + 1)
                mark += " " + text(t[i:k])
                i = k
                continue
            if x.kind == "id" and w == "template" and i + 1 < n and t[i + 1].text == "<":
                k = angle(i + 1, True)
                if k and k > 0:
                    mark += " template" + text(t[i + 1:k])
                    i = k
                    if i < n and t[i].text == "requires":
                        k = i + 1
                        while k < n:
                            if t[k].text == "(":
                                k = group(k)
                            elif t[k].kind == "id":
                                k += 1
                                while k < n and t[k].text in ("::", "<"):
                                    k = (abs(angle(k) or k + 1)) if t[k].text == "<" else k + 2
                            if k < n and t[k].text in ("&&", "||"):
                                k += 1
                                continue
                            break
                        mark += " " + text(t[i:k])
                        i = k
                    continue
            if x.kind == "id" and w in ("noexcept", "decltype", "explicit", "alignas", "throw") and i + 1 < n and t[i + 1].text == "(" and (w != "throw" or out and out[-1].text in (")", "const")):
                k = group(i + 1)
                put("id", text(t[i:k]), x)
                i = k
                continue
            if x.kind == "op" and w == "~" and i + 2 < n and t[i + 1].kind == "id" and t[i + 2].text == "(" and (not out or out[-1].text in (";", "}", "{", ":", "virtual", ".", "->", "inline", "constexpr") or out[-1].mark):
                put("id", "~" + t[i + 1].text, x)
                i += 2
                continue
            if x.kind == "id" and (w not in KEYWORDS or w == "operator") or w == "::" and i + 1 < n and t[i + 1].kind == "id":
                k, name = i, ""
                if w == "::":
                    k += 1
                    name = "" if t[k].text not in KEYWORDS else "::"
                while k < n:
                    if t[k].text == "operator":
                        e = k + 1
                        if t[e].text in ("(", "["):
                            sign, e = ("()", e + 2) if t[e].text == "(" else ("[]", e + 2)
                        elif t[e].text in ("new", "delete"):
                            sign, e = " " + t[e].text, e + 1
                            if e + 1 < n and t[e].text == "[":
                                sign, e = sign + "[]", e + 2
                        elif t[e].kind == "op":
                            sign, e = t[e].text, e + 1
                        else:
                            sign = ""
                            while e < n and t[e].text != "(":
                                sign, e = sign + " " + t[e].text, e + 1
                        name, k = name + "operator" + sign, e
                        break
                    name, k = name + t[k].text, k + 1
                    if k < n and t[k].text == "<" and t[k].kind == "op":
                        e = angle(k)
                        if e:
                            half, e = e < 0, abs(e)
                            nxt = t[e] if e < n else None
                            known = "::" in name or name[:1].isupper() or name.endswith("_cast") or name in TEMPLATES or name in self.templates or all(y.kind == "num" or y.text in TYPES or y.text in "<>,*&" or y.text in ("const", ">>", "unsigned") for y in t[k:e]) or nxt is not None and nxt.text == "::" and e + 1 < n and t[e + 1].kind == "id" and all(y.kind == "id" or y.text in ("<", ">", ",", "*", "&", "::", ">>") for y in t[k:e]) or nxt is not None and nxt.text == "(" and any(y.text == "::" for y in t[k:e]) and all(y.kind == "id" or y.text in ("<", ">", ",", "*", "&", "::", ">>") for y in t[k:e])
                            if known and nxt is not None and (nxt.kind == "id" or nxt.text in ("(", "{", ")", ",", "&", "&&", "*", "::", ">", ">>", ";", "...", "[", "=", ":", "}")) or half:
                                if half:
                                    # A<B<C>> : give the inner one its > and leave the other
                                    inner = text(t[k:e - 1]) + ">"
                                    t[e - 1] = Tok("op", ">", t[e - 1].line, t[e - 1].col + 1)
                                    name, k = name + inner, e - 1
                                else:
                                    name, k = name + self._args(t[k:e]), e
                    if k + 1 < n and t[k].text == "::" and (t[k + 1].kind == "id" or t[k + 1].text == "~"):
                        name += "::"
                        k += 1
                        if t[k].text == "~":
                            name, k = name + "~", k + 1
                        elif t[k].text == "template":
                            k += 1
                        continue
                    break
                if name.startswith("std::") and name[5:] in PLAIN and not (name == "std::remove" and k + 1 < len(t) and t[k].text == "(" and not (t[k + 1].kind == "str" or t[k + 2].text in (")", ".") and "begin" not in t[min(k + 3, len(t) - 1)].text)):
                    name = name[5:]
                put("id", name, x)
                i = k
                continue
            put(x.kind, w, x)
            i += 1
        return out

    @staticmethod
    def _args(tokens):
        return re.sub(r"\s*([<>,])\s*", r"\1", text(tokens).replace(">>", "> >")).replace("> >", ">>")

    @property
    def templates(self):
        if not hasattr(self, "_templates"):
            self._templates = set(re.findall(r"template\s*<[^;{]*?>\s*(?:[\w:&*\s]*?\b)?(?:class|struct|concept|using|auto|void|bool|\w+)\s+(\w+)\s*(?=[({=:;])", self.source))
        return self._templates

    def _scope(self, t, m, i, end, cls, space):
        """Read the declarations between two positions: a file, a namespace or a class."""
        begin, access = i, "" if cls is None else "private" if cls.kind == "class" else "public"
        while i < end:
            x = t[i]
            if x.kind != "op":
                if i == begin and x.text in ("public", "private", "protected", "signals", "Q_SIGNALS", "slots") and i + 1 < end:
                    k = i + 1
                    while k < end and t[k].text in ("slots", "Q_SLOTS"):
                        k += 1
                    if t[k].text == ":":
                        access = x.text if x.text in ("public", "private", "protected") else "signals"
                        i = begin = k + 1
                        continue
                if i == begin and i + 1 < end and re.fullmatch(r"[A-Z][A-Z0-9_]+", x.text):        # Q_OBJECT, DECLARE_DYNCREATE(CPump)
                    k = m[i + 1] + 1 if t[i + 1].text == "(" and i + 1 in m else i + 1
                    if k < end and t[k].line > t[k - 1].line and t[k].text not in ("{", ":", ";", "=", "::"):
                        i = begin = k
                        continue
                i += 1
                continue
            if x.text in ("(", "[") and i in m:
                i = m[i] + 1
                continue
            if x.text == "{" and i in m:
                words = [y.text for y in t[begin:i]]
                if "namespace" in words[:2] or words[:1] == ["extern"] and i - begin == 2 and t[i - 1].kind == "str":
                    inner = (space + "::" + words[-1]).strip(":") if words[-1] != "namespace" and words[0] != "extern" else space
                    if words[-1] == "namespace":
                        self.unnamed.append((x.line, t[m[i]].line))
                    if words[0] == "extern":
                        self.externs.append((x.line, t[m[i]].line))
                    self._scope(t, m, i + 1, m[i], None, inner)
                    i = begin = m[i] + 1
                    continue
                kind = next((k for k in range(begin, i) if t[k].text in ("class", "struct", "union", "enum") and t[k].kind == "id"), None)
                paren = next((k for k in range(begin, i) if t[k].text in ("(", "=") and t[k].kind == "op"), None)
                if kind is not None and paren is None:
                    after = self._class(t, m, begin, kind, i, cls, space, access)
                    k = after
                    while k < end and t[k].text != ";":
                        k = m.get(k, k) + 1
                    if words[0] == "typedef" and k > after and t[k - 1].kind == "id":
                        self.types[t[k - 1].text] = words[kind - begin + 1] if len(words) > kind - begin + 1 else ""
                        if self.classes and self.classes[-1].short == "":
                            self.classes[-1].name = self.classes[-1].short = t[k - 1].text
                    i = begin = min(k, end) + 1
                    continue
                f, after = self._function(t, m, begin, i, end, cls, space, access)
                if f:
                    i = begin = after
                    continue
                i = m[i] + 1
                continue
            if x.text == ";":
                if i > begin:
                    self._plain(t, m, begin, i, cls, space, access)
                i += 1
                begin = i
                continue
            i += 1

    def _class(self, t, m, begin, kind, brace, outer, space, access):
        word = t[kind].text
        k, names = kind + 1, []
        while k < brace and t[k].text != ":":
            if t[k].kind == "id" and t[k].text not in ("final", "class", "struct", "sealed", "abstract", "alignas") and not t[k].text.startswith("alignas("):
                names.append(t[k].text)
            k = m.get(k, k) + 1
        name = names[-1] if names else ""
        full = f"{outer.name}::{name}" if outer is not None and "::" not in name else name
        if word == "enum":
            rows = [(p[0].text, text(p[2:]) if len(p) > 2 else "") for p in split(t[brace + 1:m[brace]]) if p]
            self.enums[name] = (t[kind].line, rows, text(t[k + 1:brace]) if k < brace else "", t[kind + 1].text in ("class", "struct"))
            return m[brace] + 1
        bases = []
        for part in split(t[k + 1:brace]) if k < brace else []:
            w = [y.text for y in part if y.kind == "id"]
            if w:
                bases.append((next((y for y in w if y in ("public", "protected", "private")), "private" if word == "class" else "public"), "virtual" in w, w[-1]))
        c = Class(full, word, t[kind].line, t[m[brace]].line, bases, t[begin].mark, self, any(y.text == "final" for y in t[kind:k]))
        c.space, c.outer = space, outer
        self.classes.append(c)
        self._scope(t, m, brace + 1, m[brace], c, space)
        return m[brace] + 1

    def _head(self, t, m, begin, stop):
        """(name position, open, close) of a function head, or None"""
        k = begin
        while k < stop:
            x = t[k]
            if x.kind == "op" and x.text == "=":
                return None
            if x.text == "(" and k in m and m[k] < stop + 1:
                if k > begin and t[k - 1].kind == "id" and (t[k - 1].text not in KEYWORDS or "operator" in t[k - 1].text) and not (t[k - 1].text in ("alignas",)):
                    after = m[k] + 1
                    if after < stop and t[after].text == "(" and t[k - 1].text.isupper():       # MACRO(x) name(...)
                        k = after
                        continue
                    if after < stop and t[after].kind == "id" and t[after].text not in TAIL and not t[after].text.startswith(("noexcept", "throw")) and any(y.text == "(" for y in t[after:stop]) and (t[k - 1].text.isupper() or "__" in t[k - 1].text):
                        k = after
                        continue
                    return k - 1, k, m[k]
                k = m[k] + 1
                continue
            k += 1
        return None

    def _params(self, t, a, b):
        out = []
        for part in split(t[a + 1:b]):
            if part and text(part) not in ("void", "...", "this"):
                part = part[1:] if part[0].text == "this" else part
                got = declaration(part, 0, pairs(part), param=True)
                if got and got[0]:
                    v = got[0][0]
                    if v.array:
                        v.ptr, v.array = v.ptr + 1, []
                else:
                    cut = next((n for n, y in enumerate(part) if y.text == "="), len(part))
                    v = Var(f"arg{len(out) + 1}", text([y for y in part[:cut] if y.text not in ("*", "&", "&&")]), sum(y.text == "*" for y in part[:cut]), [], part[cut + 1:], part[0].line, 0, ref=next((y.text for y in part[:cut] if y.text in ("&", "&&")), ""))
                v.param, v.pos = True, -1
                out.append(v)
        return out

    def _function(self, t, m, begin, brace, end, cls, space, access):
        """A function definition whose body, or constructor list, begins at or before this brace."""
        head = self._head(t, m, begin, brace)
        if not head:
            return None, brace
        at, a, b = head
        k, inits = b + 1, []
        while k < end and t[k].text not in (":", "{", ";") :
            if t[k].text == "=":
                return None, brace
            k = m.get(k, k) + 1
        tail = text(t[b + 1:k])
        if k < end and t[k].text == ":" :           # constructor list
            k += 1
            while k < end:
                name = k
                while k < end and t[k].text not in ("(", "{"):
                    k += 1
                if k >= end or k not in m or k == name:
                    return None, brace
                inits.append((text(t[name:k]), t[k + 1:m[k]], t[name].line))
                k = m[k] + 1
                if k < end and t[k].text == "...":
                    k += 1
                if k < end and t[k].text == ",":
                    k += 1
                    continue
                break
        if k >= end or t[k].text != "{" or k not in m:
            return None, brace
        body_end = m[k]
        name = t[at].text
        params = self._params(t, a, b)
        owner = cls.name if cls is not None else name.rsplit("::", 1)[0] if "::" in name else None
        full = f"{cls.short}::{name}" if cls is not None else name
        words = [y for y in t[begin:at]]
        body, i, last = [], k + 1, k + 1
        while i < body_end:                 # a class inside the function is read as a class of its own
            if t[i].text in ("struct", "union") and t[i + 1].text == "{" and i + 1 in m and t[i].kind == "id":        # struct { ... } rows[]
                body += t[last:i] + [Tok("id", "Unnamed", t[i].line)]
                i = last = m[i + 1] + 1
                continue
            if t[i].kind == "id" and t[i].text in ("struct", "class") and t[i - 1].text in ("{", "}", ";") and t[i + 1].kind == "id":
                j = i + 1
                while j < body_end and t[j].text not in ("{", ";", "(", "="):
                    j += 1
                if t[j].text == "{" and j in m and t[m[j] + 1].text == ";":
                    self._class(t, m, i, i, j, None, space, "")
                    body += t[last:i]
                    i = last = m[j] + 2
                    continue
            i += 1
        body += t[last:body_end]
        if name.isupper() and at == begin and cls is None:        # TEST_F(Suite, Case) { ... }
            params = []
        f = Func(full, t[at].line, t[body_end].line, words, params, body, False, self, owner, tail, inits, " ".join(y.mark for y in t[begin:at + 1] if y.mark))
        f.space, f.access, f.inline = space, access, cls is not None
        self.functions.append(f)
        if cls is not None:
            cls.methods.append(Method(name, t[at].line, access, [y.text for y in words], params, tail, f, f.mark))
        while body_end + 1 < end and t[body_end + 1].text == "catch":           # function-try-block
            c = body_end + 2
            body_end = m.get(m.get(c, c) + 1, body_end + 1)
            f.handlers = getattr(f, "handlers", []) + [t[m.get(c, c) + 2:body_end]]
        return f, body_end + 1

    def _plain(self, t, m, begin, stop, cls, space, access):
        """A declaration that ends with a semicolon."""
        first = t[begin].text
        if first in ("struct", "class", "union", "enum") and stop - begin <= 4 and all(y.kind == "id" for y in t[begin + 1:stop]) and stop - begin - sum(y.text in ("class", "struct") or y.text.isupper() or y.text.endswith(("_API", "_EXPORT")) for y in t[begin + 1:stop]) == 2:
            return                          # only says that the type exists
        if first in ("using", "typedef"):
            line = text(t[begin:stop])
            (cls.usings if cls is not None else self.usings).append((t[begin].line, line))
            got = re.match(r"using (\w+)=(.+)", line)
            if got:
                self.types[got[1]] = got[2][:200]
            elif first == "typedef" and t[stop - 1].kind == "id":
                self.types[t[stop - 1].text] = text(t[begin + 1:stop - 1])[:200]
            return
        if first == "friend":
            if cls is not None:
                cls.friends.append((t[begin].line, text(t[begin + 1:stop])))
            return
        if first in ("static_assert", "template", "extern") and first != "extern" or first == "extern" and stop - begin == 2:
            return
        head = self._head(t, m, begin, stop)
        got = declaration(t, begin, m)
        if head and head[1] - begin >= 1:
            at, a, b = head
            inner, tail = t[a + 1:b], text(t[b + 1:stop])
            words = [y.text for y in t[begin:at]]
            value = inner and all(y.kind in ("num", "str", "chr") or y.kind == "op" and y.text in ("-", ",", "+", "*", "&") for y in inner[:2]) and inner[0].kind != "id"
            if not value and (cls is not None or words or "::" in t[at].text) and not (got and cls is None and inner and declaration(inner, 0, pairs(inner), param=True) is None and not all(y.kind == "id" or y.text in (",", "&", "*", "&&", "...") for y in inner)):
                row = Method(t[at].text, t[at].line, access, words, self._params(t, a, b), tail, None, " ".join(y.mark for y in t[begin:at + 1] if y.mark))
                if cls is not None:
                    cls.methods.append(row)
                else:
                    self.declared.append(row)
                return
        for v in got[0] if got else []:
            v.access = access
            if cls is not None:
                cls.members.append(v)
            else:
                self.globals[v.name] = v

    def expand(self, tokens):
        """The same tokens with simple macros replaced by what they stand for."""
        out = []
        for x in tokens:
            d = self.macros.get(x.text) if x.kind == "id" else None
            if d and d[1] is None and d[2] and len(d[2]) < 200:
                for m in TOKEN.finditer(d[2]):
                    if m.lastgroup not in ("ws", "nl", "lc", "bc"):
                        out.append(Tok(m.lastgroup, m.group(), x.line, x.col))
            else:
                out.append(x)
        return out
