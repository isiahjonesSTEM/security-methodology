"""Read C source without a compiler: tokens, directives, functions, variables, calls and conditions.

Works on any dialect (K&R to C23, embedded, kernel) and on code whose headers are missing, because it reads
structure and does not need every type. It never runs the code. Standard library only.
"""
import re

TOKEN = re.compile(r'''(?P<ws>[ \t\f\v\r]+|\\\r?\n)|(?P<nl>\n)|(?P<lc>//(?:\\\r?\n|[^\n])*)|(?P<bc>/\*.*?(?:\*/|\Z))
|(?P<str>(?:u8|[LuU])?"(?:\\.|[^"\\\n])*"?)|(?P<chr>(?:u8|[LuU])?'(?:\\.|[^'\\\n])*'?)
|(?P<num>\.?\d(?:[eEpP][+-]|[\w.]|'(?=[0-9a-fA-F]))*)|(?P<id>[A-Za-z_$@][\w$]*)
|(?P<op>\.\.\.|<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|.)''', re.X | re.S)
KEYWORDS = {"if", "else", "for", "while", "do", "switch", "case", "default", "return", "goto", "break", "continue", "sizeof", "typedef",
            "_Alignof", "alignof", "_Generic", "_Static_assert", "static_assert", "__attribute__", "__declspec", "asm", "__asm__", "__asm", "typeof", "__typeof__", "defined"}
QUALIFIERS = {"const", "volatile", "restrict", "__restrict", "register", "static", "extern", "auto", "inline", "__inline", "__inline__", "_Atomic", "_Noreturn",
              "thread_local", "_Thread_local", "__thread", "constexpr", "__iomem", "__user", "__packed", "__init", "__exit", "far", "near", "huge", "code", "xdata", "idata"}
TYPES = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool", "bool", "struct", "union", "enum", "size_t", "ssize_t", "FILE", "wchar_t",
         "BYTE", "WORD", "DWORD", "BOOL", "u8", "u16", "u32", "u64", "s8", "s16", "s32", "s64"}
RELATIONAL = {"<", ">", "<=", ">="}


class Tok:
    __slots__ = ("kind", "text", "line", "col", "branch")

    def __init__(self, kind, text, line, col=0):
        self.kind, self.text, self.line, self.col, self.branch = kind, text, line, col, ()

    def __repr__(self):
        return self.text


class Var:
    __slots__ = ("name", "type", "ptr", "array", "init", "line", "pos", "param")

    def __init__(self, name, type_, ptr, array, init, line, pos, param=False):
        self.name, self.type, self.ptr, self.array, self.init, self.line, self.pos, self.param = name, type_, ptr, array, init, line, pos, param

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
    __slots__ = ("name", "args", "pos", "end", "line", "alone", "void_cast")

    def __init__(self, name, args, pos, end, line, alone, void_cast):
        self.name, self.args, self.pos, self.end, self.line, self.alone, self.void_cast = name, args, pos, end, line, alone, void_cast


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


class Func:
    def __init__(self, name, line, end_line, head, params, body, kr, unit):
        self.name, self.line, self.end_line, self.head, self.params, self.t, self.kr, self.unit = name, line, end_line, head, params, body, kr, unit
        self.static = any(x.text == "static" for x in head)
        self.match = pairs(body)
        self.vars = {p.name: p for p in params}
        self.calls, self.conds, self.twice = [], [], set()
        self._read()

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
            if self.starts(i) or i > 1 and t[i - 1].text == "(" and t[i - 2].text == "for":
                got = declaration(t, i, m)
                if got:
                    for v in got[0]:
                        if v.name in self.vars:
                            self.twice.add(v.name)      # two variables with one name: sizes are not followed
                        self.vars.setdefault(v.name, v)
            i += 1
        for i, x in enumerate(t):
            if x.kind == "id" and x.text not in KEYWORDS and x.text not in TYPES and i + 1 < len(t) and t[i + 1].text == "(" and i + 1 in m:
                end, before = m[i + 1], i
                void = i >= 3 and [y.text for y in t[i - 3:i]] == ["(", "void", ")"]
                before = i - 3 if void else i
                member = i and t[i - 1].text in (".", "->")
                alias = self.unit.macros.get(x.text) if self.unit is not None and not member else None
                word = alias[2] if alias and alias[1] is None and re.fullmatch(r"[A-Za-z_]\w*", alias[2]) else x.text       # #define POPEN popen
                name = word if not member or re.match(r"(Get|Release|Find|New|Set|Call|Py)[A-Z]", x.text) else "->" + x.text
                alone = not member and self.starts(before) and end + 1 < len(t) and t[end + 1].text == ";"
                self.calls.append(Call(name, split(t[i + 2:end]), i, end, x.line, alone, void))

    def statement(self, i):
        """First and last token of the statement around token i."""
        a = b = i
        while a > 0 and not (self.t[a - 1].kind == "op" and self.t[a - 1].text in (";", "{", "}")):
            a -= 1
        while b < len(self.t) - 1 and self.t[b].text not in (";", "{"):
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
        return len(tokens) > 1 and any(a < pos and s in text(self.t[a:b]) and any(x.text in RELATIONAL or x.text in ("==", "!=") for x in self.t[a:b]) for _, a, b, _ in self.conds)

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


def declaration(t, i, m, param=False):
    """Variables declared by the statement that starts at token i, or None."""
    j, words = i, []
    while j < len(t) and t[j].kind == "id" and t[j].text not in KEYWORDS:
        words.append(t[j].text)
        j += 1
        if words[-1] in ("struct", "union", "enum") and j < len(t) and t[j].text == "{" and j in m:
            j = m[j] + 1
        elif len(words) > 1 and words[-2] in ("struct", "union", "enum") and j < len(t) and t[j].text == "{" and j in m:
            j = m[j] + 1
        if j < len(t) and t[j].text == "(" and words[-1] in ("__attribute__", "_Alignas", "alignas", "_Atomic", "typeof"):
            j = m.get(j, j) + 1
    if not words or words[0] in ("typedef",):
        return None
    stars = 0
    while j < len(t) and (t[j].text == "*" or stars and t[j].text in QUALIFIERS):
        stars += t[j].text == "*"
        j += 1
    pointer = not stars and j + 1 < len(t) and t[j].text == "(" and t[j + 1].text == "*" and j in m and (m[j] + 1 < len(t) and t[m[j] + 1].text in ("(", "["))
    base = words if stars or pointer else words[:-1]
    if not base or all(w in QUALIFIERS for w in base) and not stars:
        return None
    if not stars and not pointer:
        j -= 1
    out, first = [], True
    while j < len(t):
        ptr = stars if first else 0
        while not first and j < len(t) and (t[j].text == "*" or t[j].text in QUALIFIERS):
            ptr += t[j].text == "*"
            j += 1
        first = False
        if j < len(t) and t[j].text == "(" and j + 1 < len(t) and t[j + 1].text == "*" and j in m:     # pointer to function or array
            names = [x for x in t[j:m[j]] if x.kind == "id"]
            if not names:
                return None
            name, at, j = names[0].text, j, m[j] + 1
            if j < len(t) and t[j].text == "(" and j in m:
                j = m[j] + 1
            out.append(Var(name, " ".join(base) + " (*)()", 1, [], [], t[at].line, at))
        else:
            if j >= len(t) or t[j].kind != "id" or t[j].text in KEYWORDS:
                return None
            name, at = t[j].text, j
            j += 1
            dims = []
            while j < len(t) and t[j].text == "[" and j in m:
                dims.append(t[j + 1:m[j]])
                j = m[j] + 1
            while j < len(t) and t[j].text in ("__attribute__", "__packed") and j + 1 in m:
                j = m[j + 1] + 1
            out.append(Var(name, " ".join(base), ptr, dims, [], t[at].line, at))
        if j < len(t) and t[j].text == ":" and j + 1 < len(t):       # bit field
            j += 2
        if j < len(t) and t[j].text == "=":
            k, depth = j + 1, 0
            while k < len(t) and not (depth == 0 and t[k].text in (",", ";")):
                if t[k].kind == "op":
                    depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(t[k].text, 0)
                if depth < 0:
                    break
                k += 1
            out[-1].init = t[j + 1:k]
            j = k
        if j < len(t) and t[j].text == ",":
            j += 1
            continue
        if j >= len(t) or t[j].text == ";" or param and t[j].text == ")":
            return out, j
        return None
    return (out, j) if param else None


class Unit:
    """One source file."""
    def __init__(self, path, raw):
        self.path = path
        self.source = raw
        self.lines = raw.split("\n")
        self.tokens, self.directives, self.comments, self.macros = [], [], {}, {}
        self.left_out = []      # conditional branches that could not be read together
        self._lex()
        self.functions, self.globals, self.types, self.structs = [], {}, {}, {}
        self._structure()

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
                stream.append(Tok(kind, s, line, pos - start))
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
                    elif "__cplusplus" in x.kind and x.text in ("ifdef", "if"):
                        branches = branches[1:]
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

    def _structure(self):
        t = self.tokens
        m = pairs(t)
        i, begin = 0, 0
        while i < len(t):
            x = t[i]
            if x.text == "extern" and i + 2 < len(t) and t[i + 1].kind == "str" and t[i + 2].text == "{":
                i += 3
                begin = i
                continue
            if x.text == ";" and x.kind == "op" and self._old_style(t, begin, i, m):
                i += 1
                continue
            if x.text in (";", "}") and x.kind == "op":
                if x.text == ";" and i > begin:
                    self._global(t, begin, m)
                i += 1
                begin = i
                continue
            if x.text == "{" and i in m:
                if t[begin].text in ("struct", "union", "typedef", "static", "extern", "const") and i and (t[i - 1].text in ("struct", "union") or i > 1 and t[i - 2].text in ("struct", "union")):
                    after = m[i] + 1
                    for w in ([t[i - 1].text] if t[i - 1].text not in ("struct", "union") else []) + ([t[after].text] if t[begin].text == "typedef" and after < len(t) and t[after].kind == "id" else []):
                        self.structs[w] = (t[i + 1:m[i]], "union" in (t[i - 1].text, t[i - 2].text))
                f = self._function(t, begin, i, m)
                if f:
                    self.functions.append(f)
                    i = m[i] + 1
                    begin = i
                    continue
                i = m[i] + 1        # struct, enum or initializer
                continue
            if x.text == "{":
                i += 1
                continue
            i = m[i] + 1 if x.text in ("(", "[") and i in m else i + 1

    def _old_style(self, t, begin, i, m):
        """Is this semicolon inside the parameter list of a K&R definition: f(a, b) int a; char *b; { ... }"""
        k = next((k for k in range(begin + 1, i) if t[k].text == "(" and t[k - 1].kind == "id"), None)
        if k is None or k not in m or m[k] + 1 >= i or t[m[k] + 1].kind != "id" or t[m[k] + 1].text in ("__attribute__", "__asm__", "asm") or t[begin].text == "typedef":
            return False
        if any(x.kind != "id" and x.text != "," for x in t[k + 1:m[k]]):
            return False
        j = m[k] + 1
        while j < len(t) and t[j].text != "{":
            got = declaration(t, j, m)
            if not got:
                return False
            j = got[1] + 1
        return j < len(t)

    def _global(self, t, i, m):
        got = declaration(t, i, m)
        for v in got[0] if got else []:
            if not (v.pos + 1 < len(t) and t[v.pos + 1].text == "("):
                self.globals[v.name] = v
        if t[i].text == "typedef":
            j = i
            while j < len(t) and t[j].text != ";":
                j = m[j] + 1 if t[j].text == "{" and j in m else j + 1
            if j < len(t) and t[j - 1].kind == "id":
                self.types[t[j - 1].text] = text([x for x in t[i + 1:j - 1] if x.text not in "{}"])[:200]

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

    def _function(self, t, begin, brace, m):
        k = begin
        head = None
        while k < brace:
            if t[k].text == "(" and k in m and k > begin and t[k - 1].kind == "id" and t[k - 1].text not in KEYWORDS and m[k] < brace:
                after = m[k] + 1
                tail = t[after:brace]
                plain = [x for x in tail if x.kind == "id"]
                if not tail or all(x.kind == "id" or x.text in "(),\"" or x.kind in ("str", "num") for x in tail) and not any(x.text in ("=",) for x in tail) \
                        and all(x.text.startswith("__") or x.text.isupper() or x.text in ("noexcept",) for x in plain[:1]):
                    head = (k, m[k], False)
                    break
                if tail and tail[-1].text == ";" and tail[0].kind == "id" and not any(x.text == "=" for x in tail):
                    head = (k, m[k], True)      # K&R definition
                    break
                k = m[k] + 1
                continue
            if t[k].text == "=":
                return None
            k += 1
        if not head:
            return None
        a, b, kr = head
        name = t[a - 1].text
        params = []
        if kr:
            j = b + 1
            while j < brace:
                got = declaration(t, j, m)
                if not got:
                    break
                params += got[0]
                j = got[1] + 1
        else:
            for part in split(t[a + 1:b]):
                if part and text(part) not in ("void", "..."):
                    got = declaration(part, 0, pairs(part), param=True)
                    if got and got[0]:
                        v = got[0][0]
                        if v.array:
                            v.ptr, v.array = v.ptr + 1, []
                        params.append(v)
                    else:
                        params.append(Var(f"arg{len(params) + 1}", text(part), sum(x.text == "*" for x in part), [], [], part[0].line, 0))
        for p in params:
            p.param, p.pos = True, -1
        return Func(name, t[a - 1].line, t[m[brace]].line, t[begin:a - 1], params, t[brace + 1:m[brace]], kr, self)
