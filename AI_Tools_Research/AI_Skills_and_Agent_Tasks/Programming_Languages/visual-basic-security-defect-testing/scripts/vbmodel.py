"""Reads Visual Basic source without compiling it: Visual Basic 1 to 6, VBA, VBScript, Visual Basic .NET, and the Basic dialects of plant products.

parse(path, source, dialect) gives a Unit with its declarations, procedures and a tree for each body. Python standard library only.
"""
import re

SUFFIX = {"%": "Integer", "&": "Long", "!": "Single", "#": "Double", "@": "Currency", "$": "String"}
NUMSUF = {"s": "Short", "i": "Integer", "l": "Long", "d": "Decimal", "f": "Single", "r": "Double", "us": "UShort", "ui": "UInteger", "ul": "ULong"}
SMART = {"\u201c": '"', "\u201d": '"', "\u2018": "'", "\u2019": "'"}
LEVEL = {"imp": 1, "eqv": 2, "xor": 3, "or": 4, "orelse": 4, "and": 5, "andalso": 5, "=": 7, "<>": 7, "<": 7, ">": 7, "<=": 7, ">=": 7, "like": 7, "is": 7, "isnot": 7,
         "<<": 8, ">>": 8, "&": 9, "+": 10, "-": 10, "mod": 11, "\\": 12, "*": 13, "/": 13, "^": 15}
MODS = {"public", "private", "friend", "protected", "static", "shared", "global", "dim", "const", "withevents", "readonly", "writeonly", "overrides", "overridable", "notoverridable", "mustoverride", "overloads", "shadows",
        "default", "partial", "mustinherit", "notinheritable", "async", "iterator", "narrowing", "widening", "custom"}
CASTS = {"cbool", "cbyte", "ccur", "cdate", "cdbl", "cdec", "cint", "clng", "clnglng", "clngptr", "csng", "cstr", "cvar", "cvdate", "cvErr".lower(), "cchar", "cobj", "csbyte", "cshort", "cuint", "culng", "cushort"}
ASSIGN = {"=", "+=", "-=", "*=", "/=", "\\=", "&=", "^=", "<<=", ">>="}
CLAUSE = {"where", "select", "order", "group", "join", "let", "skip", "take", "distinct", "aggregate", "from", "into"}
AMBIGUOUS = {"line", "name", "width", "error", "get", "put", "input", "write", "print", "seek", "lock", "unlock", "open", "close", "stop", "mid", "midb", "erase", "yield", "event", "lset", "rset", "continue", "throw", "try", "using"}
WORDS_NOT_NAMES = {"then", "else", "elseif", "end", "loop", "next", "wend", "to", "and", "or", "xor", "eqv", "imp", "mod", "like", "is", "isnot", "andalso", "orelse", "goto", "case", "until"}
MARKS = {"#": "date"}


class Bad(Exception):
    """This is not where the grammar expected to be."""


class Tok:
    __slots__ = ("kind", "text", "low", "line", "value", "space", "pos", "end")

    def __init__(self, kind, text, line, value=None, space=False, pos=0, end=0):
        self.kind, self.text, self.low, self.line, self.value, self.space, self.pos, self.end = kind, text, text.lower(), line, value, space, pos, end

    def __repr__(self):
        return f"{self.kind}:{self.text}@{self.line}"


class N:
    """One node of the tree: k is its kind, the rest depends on the kind."""
    def __init__(self, k, line, **kw):
        self.k, self.line, self.end = k, line, line
        self.__dict__.update(kw)
        if "name" in kw:
            self.low = kw["name"].lower()

    def __repr__(self):
        return f"<{self.k}:{self.line}>"

    def children(self):
        for name, v in self.__dict__.items():
            if name in ("up", "home", "v", "type", "mode", "to", "of"):
                continue
            if isinstance(v, N):
                yield v
            elif isinstance(v, (list, tuple)):
                for x in v:
                    if isinstance(x, N):
                        yield x

    def walk(self):
        stack = [self]
        while stack:
            n = stack.pop()
            yield n
            stack.extend(reversed(list(n.children())))


class Var:
    """A variable, field, constant, parameter or property without code."""
    def __init__(self, name, type_, line, mods=(), init=None, dims=None, new=False, what="local", fixed=0, given=True):
        self.name, self.low, self.type, self.line, self.mods, self.init, self.dims, self.new, self.what, self.fixed, self.given = name, name.lower(), type_, line, set(mods), init, dims, new, what, fixed, given
        self.optional = self.varargs = self.byval = self.byref = False
        self.args = []
        self.annos = []

    @property
    def tlow(self):
        return (self.type or "variant").lower()


class Proc:
    def __init__(self, kind, name, line, mods=()):
        self.kind, self.name, self.low, self.line, self.mods = kind, name, name.lower(), line, set(mods)
        self.params, self.ret, self.body, self.end, self.owner, self.annos, self.handles, self.implements, self.labels = [], None, None, line, None, [], [], [], {}
        self.typarams = []

    @property
    def scope(self):
        return f"{self.owner.path}.{self.name}" if self.owner is not None and self.owner.name else self.name

    @property
    def public(self):
        return not self.mods & {"private", "protected", "friend"}


class Declare:
    """A function of a DLL."""
    def __init__(self, name, lib, alias, params, ret, line, mods, ptrsafe):
        self.name, self.low, self.lib, self.alias, self.params, self.ret, self.line, self.mods, self.ptrsafe = name, name.lower(), lib, alias, params, ret, line, set(mods), ptrsafe


class Type:
    """A module, class, form, structure, enumeration or script."""
    def __init__(self, kind, name, line, mods=()):
        self.kind, self.name, self.low, self.line, self.mods = kind, name, (name or "").lower(), line, set(mods)
        self.fields, self.procs, self.types, self.declares, self.events, self.inherits, self.implements, self.annos, self.controls = [], [], [], [], [], [], [], [], {}
        self.outer, self.unit, self.end = None, None, line

    @property
    def path(self):
        return f"{self.outer.path}.{self.name}" if self.outer is not None and self.outer.name else self.name

    def field(self, low):
        return next((f for f in self.fields if f.low == low), None)

    def proc(self, low):
        return next((p for p in self.procs if p.low == low), None)


class Unit:
    def __init__(self, path, source, dialect):
        self.path, self.source, self.dialect = path, source, dialect
        self.lines = source.split("\n")
        self.options, self.imports, self.problems, self.attrs, self.consts = {}, [], [], {}, {}
        self.top = Type("module", re.sub(r"\.[^.]*$", "", path.rsplit("/", 1)[-1]), 1)
        self.top.unit = self
        self.comments = {}
        self.alternate = self.other = False
        self.read_lines = set()     # without the branches of #If that are not read
        self.page = ""
        self.star = path.lower().endswith(".xba") and not re.search(r"(?im)^\s*option\s+vbasupport\s+1", source)      # LibreOffice Basic by its own rules
        self.header = 0             # lines of the form or class header, which are no code
        self.controls = {}          # name -> (class, properties)
        self.starts = set()         # lines where a statement begins that a mark can stand before

    @property
    def types(self):
        out, todo = [], [self.top]
        while todo:
            t = todo.pop(0)
            out.append(t)
            todo += t.types
        return out

    @property
    def procs(self):
        return [p for t in self.types for p in t.procs]

    @property
    def net(self):
        return self.dialect == "vbnet"


ID = re.compile(r"[^\W\d]\w*")
OLDID = re.compile(r"(?:[^\W\d]|[^\x00-\xa0\u3000\ufeff])(?:\w|[^\x00-\xa0\u3000\ufeff])*")      # names from an old code page look strange here, and are names
AFTER = r"(?:(?:then|or|and|xor|eqv|imp|to|step|else|elseif|is|mod|as|like|goto|andalso|orelse)\b|_\s*$)"       # words behind a number or name that end with a sign for the type
NUM = re.compile(r"&[hH][0-9a-fA-F_]+|&[oO]?[0-7_]+|&[bB][01_]+|(?:\d[\d_]*)?\.\d[\d_]*(?:[eEdD][+-]?\d+)?|\d[\d_]*(?:\.(?!\w)|\.(?=[eE]\d))?(?:[eEdD][+-]?\d+)?")
DATE = re.compile(r"#\s*(\d[^#\n]*?|[A-Za-z]{3,9}[ -/]\d[^#\n]*?)\s*#")
OPS = re.compile(r"<<=|>>=|:=|<>|><|<=|=<|>=|=>|\+=|-=|\*=|/=|\\=|&=|\^=|<<|>>|[-+*/\\^&=<>(){}\[\],.;!?@#:|%$~]")
DIRECTIVE = re.compile(r"^\s*#\s*(if|elseif|else|end\s*if|const|region|end\s+region|externalsource|end\s+externalsource|disable|enable)\b(.*)", re.I)


def lex(unit):
    """All tokens of the source, with end-of-line as a token, and lines joined where the language joins them."""
    net, vbs = unit.dialect == "vbnet", unit.dialect == "vbs"
    toks, lines = [], unit.lines
    n = unit.header
    depth, stack = 0, []           # stack of #if: [this branch is read, some branch was read]
    carry = False                   # the line before ended with _
    in_comment = False

    def add(kind, text, line, value=None, space=False, pos=0, end=0):
        toks.append(Tok(kind, text, line, value, space, pos, end))
    while n < len(lines):
        line, raw = n + 1, lines[n]
        n += 1
        s = raw
        d = DIRECTIVE.match(s) if not carry else None
        if d and not vbs:
            word = re.sub(r"\s+", " ", d[1].lower())
            if word == "if":
                yes = condition(re.sub(r"(?i)\bthen\b.*", "", d[2]), unit) != (unit.other and has_else(lines, n))
                stack.append([yes, yes])
            elif word == "elseif" and stack:
                yes = not stack[-1][1] and condition(re.sub(r"(?i)\bthen\b.*", "", d[2]), unit)
                stack[-1] = [yes, stack[-1][1] or yes]
                unit.alternate = True
            elif word == "else" and stack:
                stack[-1] = [not stack[-1][1], True]
                unit.alternate = True
            elif word == "end if" or word == "endif":
                if stack:
                    stack.pop()
            elif word == "const":
                m = re.match(r"\s*(\w+)\s*=\s*(.+)", d[2])
                if m:
                    unit.consts[m[1].lower()] = m[2].strip()
            continue
        if any(not x[0] for x in stack):
            continue
        unit.read_lines.add(line)
        if in_comment:
            unit.comments[line] = s
            in_comment = bool(re.search(r"(^|\s)_\s*$", s)) and not net
            continue
        i, end, first = 0, len(s), not carry
        carry, joined = False, False
        if any(c in s for c in SMART) and net:
            s = "".join(SMART.get(c, c) for c in s)
        while i < end:
            c = s[i]
            if c in " \t\f\v\xa0\ufeff\x1a\u3000":
                i += 1
                continue
            space = i == 0 or s[i - 1] in " \t\xa0\u3000"
            if c == "'":
                unit.comments[line] = s[i + 1:]
                in_comment = not net and bool(re.search(r"\s_\s*$", s))
                break
            if c == "_" and re.match(r"_\s*('.*)?$", s[i:]) and (space or net or not s[i - 1].isalnum()):
                carry = True
                break
            if c == "$" and net and s[i + 1:i + 2] == '"':
                j, parts, line2 = interpolated(s, i, line, unit)
                tries = 0
                while j > len(s) and n < len(lines) and tries < 40:          # an expression in it that goes over several lines
                    s, n, tries = s + " " + lines[n].strip(), n + 1, tries + 1
                    end = len(s)
                    j, parts, line2 = interpolated(s, i, line, unit)
                add("inter", s[i:j], line, parts, space, i, j)
                i = j
                continue
            if c == '"':
                j, more = i + 1, []
                while True:
                    k = s.find('"', j)
                    if k < 0:
                        if net and n < len(lines) and not vbs and '"' in "\n".join(lines[n:n + 400]) and unit.options.get("multiline", True):   # a text over several lines
                            more.append(s[j:])
                            s = lines[n]
                            n += 1
                            j, end = 0, len(s)
                            more.append("\n")
                            continue
                        more.append(s[j:])
                        k = end
                        break
                    if s[k + 1:k + 2] == '"':
                        more.append(s[j:k + 1])
                        j = k + 2
                        continue
                    more.append(s[j:k])
                    break
                text = "".join(more)
                j = min(k + 1, end)
                if net and s[j:j + 1] in ("c", "C") and not re.match(r"\w", s[j + 1:j + 2] or " "):
                    add("char", text, line, text, space, i, j + 1)
                    j += 1
                else:
                    add("str", text, line, text, space, i, j)
                i = j
                continue
            if c == "#":
                m = DATE.match(s, i)
                if m and (not toks or toks[-1].kind in ("op", "nl") and toks[-1].text not in (")",) or toks[-1].low in ("and", "or", "to", "case", "return", "is", "xor", "then")):
                    add("date", m[0], line, m[1], space, i, m.end())
                    i = m.end()
                    continue
            if c == "[":
                m = re.match(r"\[([^\]\n]+)\]", s[i:])
                if m and (not net or ID.fullmatch(m[1])):
                    add("id", m[1], line, "quoted", space, i, i + m.end())
                    i += m.end()
                    continue
            if c.isdigit() or c == "&" and re.match(r"&[hHoObB][0-9a-fA-F]", s[i:]) and not (toks and toks[-1].kind in ("id", "str", "num") and not space and toks[-1].line == line and toks[-1].low not in ("and", "or")) or c == "." and s[i + 1:i + 2].isdigit() and not (toks and toks[-1].kind == "id" and not space) and not (toks and toks[-1].text == ")" and not space):
                m = NUM.match(s, i)
                if m:
                    j = m.end()
                    value, typ = number(m[0], unit.dialect)
                    if s[j:j + 1] in SUFFIX and not net or net and s[j:j + 1] in "%&!#@" and s[j:j + 1]:
                        if not (s[j] == "&" and (vbs and not m[0].startswith("&") or re.match(r"&\s*[\"\w(]", s[j:]) and not re.match(r"&\s+" + AFTER, s[j:], re.I))) and not (s[j] in "!#" and vbs):
                            typ = SUFFIX[s[j]]
                            j += 1
                            if typ == "Long" and m[0][0] == "&":
                                value = signed(m[0], 64 if net else 32)
                    elif net:
                        w = re.match(r"(?i)(us|ui|ul|s|i|l|d|f|r)(?!\w)", s[j:])
                        if w:
                            typ = NUMSUF[w[1].lower()]
                            j += w.end()
                            if m[0][0] == "&":
                                value = signed(m[0], {"Short": 16, "Integer": 32}.get(typ, 64), typ.startswith("U"))
                    if not vbs and not net and re.match(r"\^\s*($|[),:'=<>+*/-]|" + AFTER + ")", s[j:], re.I):      # 0^ is a LongLong
                        typ = "LongLong"
                        j += 1
                    add("num", s[i:j], line, (value, typ), space, i, j)
                    i = j
                    continue
            m = (ID if net else OLDID).match(s, i)
            if m:
                w, j = m[0], m.end()
                if w.lower() == "rem" and (not toks or toks[-1].kind == "nl"):
                    unit.comments[line] = s[j:]
                    in_comment = not net and bool(re.search(r"\s_\s*$", s))
                    break
                value = None
                if s[j:j + 1] in SUFFIX and s[j:j + 1] and not vbs:
                    x = s[j]
                    if x in "$%@" or x == "!" and not re.match(r"!(\w|\[)", s[j:]) or x == "#" and not re.match(r"#\s*\d", s[j:]) or x == "&" and re.match(r"&\s*(=|,|\)|:|'|$|<|>|\.\.|" + AFTER + ")", s[j:], re.I):
                        value = SUFFIX[x]
                        j += 1
                add("id", w, line, value, space, i, j)
                i = j
                continue
            if c == "<" and net and re.match(r"<(\?xml|!--|!\[CDATA|[A-Za-z_][\w.:-]*[\s>/])", s[i:]) and toks and (toks[-1].kind == "op" and toks[-1].text in ("=", "(", ",", "{", "&") or toks[-1].low in ("return", "then")):
                got = xml_end(lines, n - 1, i, toks[-1].text)
                if got:
                    add("xml", "<xml>", line, None, space, i, i + 1)
                    while n - 1 < got[0]:
                        s = lines[n]
                        n += 1
                        end = len(s)
                    i = got[1]
                    continue
            m = OPS.match(s, i)
            if m:
                w, j = m[0], m.end()
                w = {"><": "<>", "=<": "<=", "=>": ">="}.get(w, w)
                if w == ":" :
                    add("nl", ":", line, None, space, i, j)
                    i = j
                    continue
                if not net and len(w) == 2 and w in ASSIGN and w != "=" and w not in ("<=", ">="):          # a=-1 is not a -= 1, and x&=y does not exist
                    w, j = w[0], i + 1
                if not net and w in ("<<", ">>"):
                    w, j = w[0], i + 1
                add("op", w, line, None, space, i, j)
                depth += w in "({" and len(w) == 1
                depth -= w in ")}" and len(w) == 1
                i = j
                continue
            add("op", c, line, None, space, i, i + 1)
            i += 1
        if carry or in_comment and carry:
            continue
        if net and toks and toks[-1].line == line or net and depth > 0 and toks:       # lines that go on by themselves
            t = toks[-1]
            if t.kind == "op" and (t.text in ("(", "{", ",", "+", "-", "*", "/", "\\", "^", "&", "<=", "<>", ">=", "+=", "-=", "&=", "*=", "=", ".", ":=") or t.text in ("<",) and False) and not (t.text == "=" and False):
                carry = True
                continue
            if t.kind == "id" and t.value != "quoted" and t.low in ("and", "or", "andalso", "orelse", "xor", "mod", "like", "isnot", "in", "from") and len(toks) > 1 and toks[-2].text != ".":
                carry = True
                continue
            k = n
            while k < len(lines) and not lines[k].strip():
                k += 1
            nxt = lines[k].strip() if k < len(lines) else ""
            if nxt[:1] in (")", "}") and depth > 0 or re.match(r"(?i)(where|select\s+(?!case)|order\s+by|group\s+\w+|join|let|take|skip|distinct|into)\b", nxt) and is_query(toks):
                carry = True
                continue
            if t.low in ("with", "from") and nxt.startswith("{"):
                carry = True
                continue
            if t.text in (")", "}") and nxt.startswith("{") and depth == 0 and any(x.low == "new" for x in toks[-12:]):
                carry = True
                continue
        depth = max(depth, 0) if net and depth > 0 and toks and toks[-1].text in ("(", ",", "{") else 0
        if not toks or toks[-1].kind != "nl" or toks[-1].text == ":":
            add("nl", "\n", line, None, False, end, end)
        joined, first = first, joined
    add("nl", "\n", len(lines), None, False)
    add("eof", "", len(lines), None, False)
    return toks


def has_else(lines, n):
    """Does the #If that begins before line n have another branch?"""
    deep = 0
    for s in lines[n:]:
        d = DIRECTIVE.match(s)
        if d:
            w = re.sub(r"\s+", "", d[1].lower())
            if w == "if":
                deep += 1
            elif w == "endif":
                if not deep:
                    return False
                deep -= 1
            elif w in ("else", "elseif") and not deep:
                return True
    return False


def xml_end(lines, row, col, before):
    """Where the XML that begins here ends: (row, column behind it)."""
    text = lines[row][col:] + "\n" + "\n".join(lines[row + 1:row + 4000])
    deep, pos = 0, 0
    tags = re.compile(r"(?s)<!--.*?-->|<!\[CDATA\[.*?\]\]>|<\?.*?\?>|<%.*?%>|<(/?)([A-Za-z_][\w.:-]*|(?=%))((?:\"[^\"]*\"|'[^']*'|<%.*?%>|[^<>\"'])*?)(/?)>|<//?>")
    first = True
    while True:
        m = tags.search(text, pos)
        if not m:
            return None
        if first and m.start():
            return None
        x = m[0]
        if x.startswith(("<!", "<?", "<%")):
            pos = m.end()
            if x.startswith("<%"):                  # code in the XML, which can hold XML with code again
                inside, pos = 0, m.start()
                for y in re.compile(r"<%|%>").finditer(text, pos):
                    inside += 1 if y[0] == "<%" else -1
                    pos = y.end()
                    if not inside:
                        break
            if x.startswith("<?"):
                first = False
                w = re.compile(r"\s*").match(text, pos)
                pos = w.end()
            continue
        if first and before in ("(", ",") and not m[4] and not re.search(r"</" + re.escape(m[2] or ""), text[pos:]):
            return None                             # an attribute of a parameter
        first = False
        deep += -1 if x.startswith("</") else 0 if m[4] else 1
        pos = m.end()
        if deep <= 0:
            down = text[:pos].count("\n")
            return row + down, pos - text.rfind("\n", 0, pos) - 1 if down else col + pos


def is_query(toks):
    """Does the statement that is being read hold a From ... In query?"""
    k, seen = len(toks) - 1, 0
    while k >= 0 and toks[k].kind != "nl":
        if toks[k].low in ("from", "aggregate") and seen:
            return any(t.low == "in" for t in toks[k:])
        seen += 1
        k -= 1
    return False


def signed(text, bits, unsigned=False):
    base = {"h": 16, "o": 8, "b": 2}.get(text[1:2].lower(), 8)
    v = int(re.sub(r"[_]", "", text[2:] if text[1:2].lower() in "hob" else text[1:]) or "0", base)
    return v - (1 << bits) if not unsigned and v >= 1 << (bits - 1) and v < 1 << bits else v


def number(text, dialect):
    """(value, type) of a number as written. &HFFFF is -1 before .NET."""
    if text[0] == "&":
        old = dialect != "vbnet"
        v = signed(text, 16) if old and signed(text, 64) < 0x10000 else signed(text, 32)
        return v, "Integer" if -0x8000 <= v < 0x8000 or not old else "Long"
    t = text.replace("_", "").lower().replace("d", "e")
    if re.search(r"[.e]", t):
        try:
            return float(t if not t.endswith(".") else t + "0"), "Double"
        except ValueError:
            return 0.0, "Double"
    v = int(t)
    if dialect == "vbnet":
        return v, "Integer" if v < 1 << 31 else "Long"
    return v, "Integer" if v < 32768 else "Long" if v < 1 << 31 else "Double"


def interpolated(s, i, line, unit):
    """The parts of $"...": texts and expressions."""
    j, parts, text = i + 2, [], ""
    while j < len(s):
        c = s[j]
        if c == '"':
            if s[j + 1:j + 2] == '"':
                text += '"'
                j += 2
                continue
            j += 1
            break
        if c in "{}" and s[j + 1:j + 2] == c:
            text += c
            j += 2
            continue
        if c == "{":
            k, deep, quoted = j + 1, 0, False
            while k < len(s):
                x = s[k]
                quoted ^= x == '"'
                if not quoted:
                    if x in "([{":
                        deep += 1
                    elif x in ")]}" and deep:
                        deep -= 1
                    elif x == "}":
                        break
                k += 1
            inner = s[j + 1:k]
            w = re.match(r"((?:[^:,()\"]|\([^()]*(?:\([^()]*\))*[^()]*\)|\"[^\"]*\")*)([,:].*)?$", inner)
            parts.append(text)
            text = ""
            parts.append((w[1] if w else inner, (w[2] or "") if w else "", line))
            j = k + 1
            continue
        text += c
        j += 1
    parts.append(text)
    return j, parts, line


def condition(text, unit):
    """Is this branch of #If read? The branch for the common, current computer: 64 bit, VBA 7, Windows, no debug build."""
    known = {"vba7": True, "win64": True, "win32": True, "win16": False, "mac": False, "vba6": True, "debug": False, "trace": False, "true": True, "false": False, "twinbasic": False}
    for k, v in unit.consts.items():
        known.setdefault(k, v.strip().lower() not in ("0", "false", '""', "nothing"))
    t = text.strip().lower()
    t = re.sub(r"<>\s*(0|false)\b", "", t)
    t = re.sub(r"\b(\w+)\s*=\s*(0|false)\b", r"not \1", t)
    t = re.sub(r"=\s*(-?1|true)\b", "", t)
    if re.search(r"[^\w\s()]", t):
        return not re.search(r"\bnot\b", t)

    def word(m):
        w = m[0]
        if w in ("and", "or", "not"):
            return w
        if w in ("andalso", "orelse"):
            return w[:-4]
        return str(bool(int(w)) if w.isdigit() else known.get(w, False))
    t = re.sub(r"\w+", word, t)
    try:
        return bool(eval(t, {"__builtins__": {}}, {}))       # only True, False, and, or, not and brackets are left
    except (SyntaxError, TypeError, NameError):
        return True


class Parser:
    def __init__(self, unit, toks):
        self.u, self.toks, self.i, self.net, self.withs, self.proc = unit, toks, 0, unit.net, [], None
        self.vbs = unit.dialect == "vbs"
        self.script = None

    # tokens
    @property
    def t(self):
        return self.toks[self.i]

    def peek(self, k=1):
        return self.toks[min(self.i + k, len(self.toks) - 1)]

    def at(self, *texts):
        t = self.t
        return t.kind == "op" and t.text in texts

    def word(self, *lows):
        t = self.t
        return t.kind == "id" and t.low in lows and t.value != "quoted"

    def words(self, *lows):
        return all(self.peek(k).kind == "id" and self.peek(k).low == w for k, w in enumerate(lows))

    def take(self, text=None):
        t = self.t
        if text is not None and t.low != text:
            raise Bad(f"line {t.line}: {text} expected, {t.text!r} found")
        self.i += 1
        return t

    def maybe(self, text):
        if self.t.low == text and self.t.kind in ("op", "id"):
            self.i += 1
            return True
        return False

    def ident(self):
        if self.t.kind != "id":
            raise Bad(f"line {self.t.line}: a name expected, {self.t.text!r} found")
        return self.take()

    def eol(self):
        return self.t.kind in ("nl", "eof")

    def skip_line(self):
        while self.t.kind != "eof" and not (self.t.kind == "nl" and self.t.text == "\n"):
            self.i += 1

    def end_statement(self):
        if self.t.kind == "nl":
            self.i += 1
        elif self.t.kind != "eof" and not self.word("else") and not self.vbs:
            raise Bad(f"line {self.t.line}: end of the statement expected, {self.t.text!r} found")

    def blank(self):
        while self.t.kind == "nl":
            self.i += 1

    def trouble(self, exc):
        self.u.problems.append(str(exc))
        self.skip_line()

    # declarations
    def parse(self):
        top = self.u.top
        self.members(top, ())
        if self.script is not None:
            self.script.end = len(self.u.lines)
        return self.u

    def members(self, c, close):
        """Everything in a file or class until the words of close."""
        while True:
            self.blank()
            if self.t.kind == "eof":
                return
            if close and self.words(*close):
                c.end = self.t.line
                self.i += len(close)
                self.skip_line()
                return
            at = self.i
            try:
                self.member(c)
            except (Bad, IndexError, RecursionError) as exc:
                self.trouble(exc)
                if self.i == at:
                    self.i += 1

    def attributes(self):
        """<Attr(args)> before a declaration."""
        out = []
        while self.at("<") and self.net:
            line, deep, start = self.t.line, 0, self.i
            while self.t.kind != "eof":
                if self.at("<"):
                    deep += 1
                elif self.at(">"):
                    deep -= 1
                elif self.at("<>"):
                    pass
                self.i += 1
                if deep == 0:
                    break
                if self.i - start > 400:
                    raise Bad(f"line {line}: attribute without an end")
            words = self.toks[start + 1:self.i - 1]
            out.append((" ".join(('"' + w.text + '"') if w.kind == "str" else w.text for w in words), line))
            while self.t.kind == "nl" and self.peek().kind != "eof":
                self.i += 1
        return out

    def member(self, c):
        annos = self.attributes()
        if self.t.kind in ("nl", "eof"):
            return
        start, mods = self.t.line, []
        if self.word("attribute") and not self.net:
            self.take()
            name = self.ident().low
            while self.maybe("."):
                name += "." + self.ident().low
            if self.maybe("="):
                self.u.attrs[name] = self.t.value if self.t.kind == "str" else self.t.text
            self.skip_line()
            return
        if self.word("option"):
            self.take()
            what = self.take().low
            rest = []
            while not self.eol():
                rest.append(self.take().low)
            self.u.options[what] = " ".join(rest) or "on"
            return
        if self.word("imports"):
            self.take()
            a = self.i
            while not self.eol() or self.t.text == ":" and self.toks[a].text == "<":       # Imports <xmlns:a="...">
                self.i += 1
            self.u.imports.append("".join(t.text for t in self.toks[a:self.i]))
            return
        if self.word("implements", "inherits") and self.peek().kind == "id":
            what = self.take().low
            names = [self.type_name()]
            while self.maybe(","):
                names.append(self.type_name())
            (c.implements if what == "implements" else c.inherits).extend(names)
            return
        save = self.i
        while self.modifier():
            if self.t.low == "static" and self.vbs:
                break
            mods.append(self.take().low)
        t = self.t
        low = t.low if t.kind == "id" else ""
        if low in ("sub", "function", "property", "operator") and not (low == "property" and self.peek().kind == "op"):
            self.procedure(c, mods, annos, start)
            return
        if low == "declare":
            self.declare(c, mods, start)
            return
        if low == "event" and self.peek().kind == "id":
            self.take()
            name = self.ident().text
            if self.at("("):
                self.params()
            if self.maybe("as"):
                self.type_name()
            if self.maybe("implements"):
                self.skip_line()
            c.events.append(name.lower())
            if "custom" in mods:
                self.until_end("event")
            return
        if low == "delegate" and self.net:
            self.skip_line()
            return
        if low == "namespace" and self.net:
            self.take()
            name = "".join(x.text for x in self.rest())
            n = Type("namespace", "", start)
            n.outer, n.unit, n.space = c, self.u, name
            c.types.append(n)
            self.members(n, ("end", "namespace"))
            return
        if low in ("class", "module", "structure", "interface") and self.peek().kind == "id" and (self.net or low == "class"):
            self.take()
            k = Type(low, self.ident().text, start, mods)
            k.annos, k.outer, k.unit = annos, c, self.u
            if self.at("("):                        # (Of T)
                self.skip_brackets()
            c.types.append(k)
            if low == "interface":
                self.interface(k)
            else:
                self.members(k, ("end", low))
            return
        if low == "enum" and self.peek().kind == "id":
            self.take()
            k = Type("enum", self.ident().text, start, mods)
            k.outer, k.unit = c, self.u
            if self.maybe("as"):
                self.type_name()
            c.types.append(k)
            self.blank()
            while not self.words("end", "enum") and self.t.kind != "eof":
                self.attributes()
                if self.t.kind != "id":
                    raise Bad(f"line {self.t.line}: member of an Enum expected")
                f = self.ident()
                init = self.expr() if self.maybe("=") else None
                k.fields.append(Var(f.text, k.name, f.line, ("const",), init, what="enum"))
                self.blank()
            self.i += 2
            return
        if low == "type" and self.peek().kind == "id" and not self.net:
            self.take()
            k = Type("structure", self.ident().text, start, mods)
            k.outer, k.unit = c, self.u
            c.types.append(k)
            self.blank()
            while not self.words("end", "type") and self.t.kind != "eof":
                k.fields += self.variables("field", ())
                self.blank()
            self.i += 2
            return
        if re.match(r"def(bool|byte|int|lng|lnglng|lngptr|cur|sng|dbl|dec|date|str|obj|var)$", low) and not self.net and not self.vbs:
            self.u.options[low] = "".join(x.text for x in self.rest())
            return
        if mods and (self.t.kind == "id") and not (self.vbs and mods == ["dim"] and self.script is not None and c is self.u.top and False):
            if not (self.vbs or self.u.dialect == "asp") or c is not self.u.top:
                c.fields += self.variables("field", mods)
                return
            c.fields += self.variables("field", mods)
            return
        self.i = save
        if low == "event" or self.t.kind == "op" and self.at("<"):
            raise Bad(f"line {self.t.line}: {self.t.text!r} does not belong here")
        if c is self.u.top and not self.net or c is self.u.top and self.u.options.get("page"):       # code outside of a procedure: a script
            if self.script is None:
                self.script = Proc("script", "<script>", self.t.line)
                self.script.owner = c
                self.script.body = N("Block", self.t.line, stmts=[])
                c.procs.append(self.script)
            self.proc = self.script
            s = self.statement()
            if s is not None:
                self.script.body.stmts.extend(s if isinstance(s, list) else [s])
            self.proc = None
            return
        raise Bad(f"line {self.t.line}: {self.t.text!r} does not belong here")

    def rest(self):
        a = self.i
        while not self.eol():
            self.i += 1
        return self.toks[a:self.i]

    def until_end(self, word):
        while self.t.kind != "eof" and not self.words("end", word):
            self.i += 1
        self.i += 2

    def interface(self, k):
        while self.t.kind != "eof" and not self.words("end", "interface"):
            self.blank()
            if self.words("end", "interface"):
                break
            a = self.i
            while self.t.kind == "id" and self.t.low in MODS:
                self.i += 1
            if self.word("sub", "function", "property"):
                p = Proc(self.take().low, self.ident().text if self.t.kind == "id" else "?", self.t.line)
                p.owner = k
                if self.at("("):
                    if self.peek().low == "of":
                        self.skip_brackets()
                    if self.at("("):
                        p.params = self.params()
                if self.maybe("as"):
                    p.ret = self.type_name()
                k.procs.append(p)
            self.skip_line()
            if self.i == a:
                self.i += 1
        self.i += 2

    def skip_brackets(self):
        deep = 0
        while self.t.kind != "eof":
            if self.at("(", "{"):
                deep += 1
            elif self.at(")", "}"):
                deep -= 1
            self.i += 1
            if deep == 0:
                return

    def type_name(self):
        """The name of a type, with (Of ...), array brackets and ?"""
        if self.at("("):                            # a tuple
            a = self.i
            self.skip_brackets()
            return "(" + " ".join(t.text for t in self.toks[a + 1:self.i - 1]) + ")"
        name = self.ident().text
        while self.at(".", "!") and self.peek().kind == "id":
            self.take()
            name += "." + self.take().text
        if self.at("(") and self.peek().low == "of":
            a = self.i
            self.skip_brackets()
            name += "(" + " ".join(t.text for t in self.toks[a + 1:self.i - 1]) + ")"
            while self.at(".") and self.peek().kind == "id":
                self.take()
                name += "." + self.take().text
        if self.at("?"):
            self.take()
            name += "?"
        while self.at("(") and self.net and self.peek().text in (")", ","):
            a = self.i
            self.skip_brackets()
            name += "(" + "," * (self.i - a - 2) + ")"
        return re.sub(r"^(System|VBA|Microsoft\.VisualBasic)\.(?=\w+$)", "", name) if name.count(".") == 1 else name

    def params(self):
        out = []
        self.take("(")
        while not self.at(")"):
            self.attributes()
            line, mods = self.t.line, set()
            while self.word("byval", "byref", "optional", "paramarray") and self.peek().kind in ("id",):
                mods.add(self.take().low)
            t = self.ident()
            v = Var(t.text, t.value if t.value in SUFFIX.values() else None, line, what="param")
            v.optional, v.varargs, v.byval, v.byref = "optional" in mods, "paramarray" in mods, "byval" in mods, "byref" in mods
            if self.at("?"):
                self.take()
            if self.at("("):
                self.skip_brackets()
                v.dims = []
            v.given = v.type is not None
            if self.maybe("as"):
                v.given = True
                self.maybe("new")
                v.type = self.type_name()
                if self.at("*"):
                    self.take()
                    self.expr()
                if self.at("("):
                    self.skip_brackets()
                    v.dims = []
                if v.type.endswith(")") and "(" in v.type and re.search(r"\(,*\)$", v.type):
                    v.dims, v.type = [], re.sub(r"(\(,*\))+$", "", v.type)
            if self.maybe("="):
                v.init = self.expr()
            out.append(v)
            if not self.maybe(","):
                break
        self.take(")")
        return out

    def declare(self, c, mods, start):
        self.take()
        safe = self.maybe("ptrsafe")
        for w in ("ansi", "unicode", "auto"):
            if self.maybe(w):
                mods = [*mods, w]
        kind = self.take().low
        name, lib, alias = self.ident(), "", None
        if self.maybe("cdecl"):
            pass
        self.take("lib")
        lib = self.take().text
        if self.maybe("alias"):
            alias = self.take().text
        params = self.params() if self.at("(") else []
        ret = self.type_name() if self.maybe("as") else name.value if kind == "function" else None
        c.declares.append(Declare(name.text, lib, alias, params, ret, start, mods, safe))
        self.skip_line()

    def variables(self, what, mods):
        """a As Type = value, b(10), c$ ..."""
        out = []
        while True:
            self.attributes()
            if self.word("withevents"):
                self.take()
                mods = [*mods, "withevents"]
            t = self.ident()
            v = Var(t.text, t.value if t.value in SUFFIX.values() else None, t.line, mods, what=what)
            v.given = v.type is not None
            if self.at("?"):
                self.take()
            if self.at("("):
                self.take()
                v.dims = []
                while self.at(","):                 # a(,) has two dimensions and no size yet
                    self.take()
                while not self.at(")"):
                    a = self.expr()
                    if self.maybe("to"):
                        v.dims.append((a, self.expr()))
                    else:
                        v.dims.append((None, a))
                    if not self.maybe(","):
                        break
                while self.at(","):
                    self.take()
                self.take(")")
            if self.maybe("as"):
                v.given = True
                if self.maybe("new"):
                    v.new = True
                    line = self.t.line
                    v.type = self.type_name_new()
                    args = []
                    if self.at("("):
                        args = self.arguments()
                    v.args = args
                    v.init = self.new_rest(N("New", line, tname=v.type, args=args, init=None))
                else:
                    v.type = self.type_name()
                    if re.search(r"\(,*\)$", v.type):
                        v.dims, v.type = v.dims or [], re.sub(r"(\(,*\))+$", "", v.type)
                    if self.at("*"):
                        self.take()
                        x = self.expr()
                        v.fixed = x.value if x.k == "Lit" else 1
            if self.maybe("="):
                v.init = self.expr()
            if self.word("implements"):
                while not self.eol():
                    self.i += 1
            out.append(v)
            if not self.maybe(","):
                break
        if what == "field" and not self.eol():
            raise Bad(f"line {self.t.line}: {self.t.text!r} after a declaration")
        return out

    def procedure(self, c, mods, annos, start):
        kind = self.take().low
        if kind == "property" and self.word("get", "let", "set") and self.peek().kind == "id":
            kind += " " + self.take().low
        if kind == "operator":
            self.take()
            name = Tok("id", "Operator", start)
        else:
            name = self.ident()
        p = Proc(kind, name.text, start, mods)
        p.owner, p.annos = c, annos
        c.procs.append(p)
        if self.word("lib"):                        # Sub X Lib "a.dll": declared without the word Declare
            self.skip_line()
            return
        if self.at("(") and self.peek().low == "of":
            self.skip_brackets()
        if self.at("("):
            p.params = self.params()
        p.ret = name.value if name.value in SUFFIX.values() else None
        if self.maybe("as"):
            fresh = self.maybe("new")
            self.attributes()
            p.ret = self.type_name_new() if fresh else self.type_name()
            if fresh:
                p.auto_new = True
                p.init = self.new_rest(N("New", start, tname=p.ret, args=self.arguments() if self.at("(") else [], init=None))
            elif self.at("("):
                self.skip_brackets()
                p.ret += "()"
        if self.maybe("="):                         # automatic property with a value
            p.init = self.expr()
        while self.word("handles", "implements"):
            what = self.take().low
            out = []
            while True:
                x = self.ident().text
                while self.at(".", "("):
                    if self.at("("):
                        self.skip_brackets()
                        continue
                    self.take()
                    x += "." + self.ident().text
                out.append(x)
                if not self.maybe(","):
                    break
            setattr(p, what, out)
        if "mustoverride" in mods:
            p.body = None
            return
        if self.net and kind == "property":
            self.net_property(c, p, mods)
            return
        self.end_statement()
        word = kind.split()[0]
        old, self.proc = self.proc, p
        p.body = self.block(lambda: self.words("end", word))
        self.proc = old
        p.end = self.t.line
        if self.words("end", word):
            self.i += 2
        elif self.t.kind == "eof":
            self.u.problems.append(f"line {start}: no End {word.capitalize()} for {p.name}")

    def net_property(self, c, p, mods):
        """Property with Get and Set, or an automatic one."""
        k = self.i
        while self.toks[k].kind == "nl":
            k += 1
        while self.toks[k].kind == "id" and self.toks[k].low in ("private", "protected", "friend", "public"):
            k += 1
        while self.toks[k].text == "<" and self.toks[k].kind == "op":        # <Attribute()> before Get
            deep = 0
            while self.toks[k].kind != "eof":
                deep += (self.toks[k].text == "<") - (self.toks[k].text == ">")
                k += 1
                if not deep:
                    break
            while self.toks[k].kind == "nl":
                k += 1
        if not (self.toks[k].low in ("get", "set") and self.toks[k + 1].text in ("\n", "(", ":")):
            v = Var(p.name, p.ret, p.line, mods, getattr(p, "init", None), what="property")
            c.procs.remove(p)
            c.fields.append(v)
            return
        c.procs.remove(p)
        self.blank()
        while not self.words("end", "property") and self.t.kind != "eof":
            line, more = self.t.line, []
            self.attributes()
            while self.word("private", "protected", "friend", "public"):
                more.append(self.take().low)
            what = self.take().low
            if what not in ("get", "set"):
                raise Bad(f"line {line}: Get or Set expected in the property {p.name}")
            q = Proc("property " + what, p.name, line, [*mods, *more])
            q.owner, q.params, q.ret, q.annos, q.implements = c, list(p.params), p.ret, p.annos, p.implements
            if self.at("("):
                q.params = q.params + self.params()
            elif what == "set":
                q.params = q.params + [Var("value", p.ret, line, what="param")]
            c.procs.append(q)
            self.end_statement()
            old, self.proc = self.proc, q
            q.body = self.block(lambda: self.words("end", what))
            self.proc = old
            q.end = self.t.line
            self.i += 2
            self.blank()
        self.i += 2

    # statements
    def block(self, closes):
        line, out = self.t.line, []
        while True:
            while self.t.kind == "nl":
                self.i += 1
            if self.t.kind == "eof" or closes():
                break
            if self.word("end") and self.peek().kind == "id" and self.peek().low in ("sub", "function", "property", "class", "module"):
                break                               # something inside was not closed: go up
            if self.proc is not None and self.proc.kind != "script" and not self.net and (self.word("private", "public", "friend") and self.peek().low in ("sub", "function", "property", "declare") or self.word("sub", "function") and self.peek().kind == "id"):
                break
            at = self.i
            try:
                s = self.statement()
                if s is not None:
                    out.extend(s if isinstance(s, list) else [s])
            except (Bad, IndexError) as exc:
                out.append(N("Unread", self.t.line))
                self.trouble(exc)
                if self.i == at:
                    self.i += 1
        b = N("Block", line, stmts=out)
        b.end = self.t.line
        return b

    def statement(self):
        t = self.t
        first = self.i == 0 or self.toks[self.i - 1].kind == "nl"
        begin = self.i == 0 or self.toks[self.i - 1].kind == "nl" and self.toks[self.i - 1].text == "\n"
        if t.kind == "num" and begin:               # a line number is a label
            self.take()
            self.maybe_colon()
            if self.t.kind not in ("nl", "eof"):
                self.u.starts.add(self.t.line)
            return self.label(str(t.value[0]) if t.value else t.text, t.line)
        if t.kind == "id" and begin and self.peek().kind == "nl" and self.peek().text == ":" and t.value is None and t.low not in ("else", "end", "stop", "return", "loop", "next", "wend", "beep", "doevents", "close", "reset", "cls", "randomize", "exit", "resume", "do") and not (self.net and t.low in ("try", "finally")):
            nxt = self.peek(2)
            if not self.net or nxt.kind == "nl" or True:
                self.i += 2
                if self.t.kind not in ("nl", "eof") and self.t.line == t.line:
                    self.u.starts.add(t.line)
                return self.label(t.text, t.line)
        if begin and not self.net and self.word("attribute") and self.peek().kind == "id" and self.peek(2).text in (".", "="):      # an exported module describes a procedure inside of it
            self.skip_line()
            return None
        if begin and first:
            self.u.starts.add(t.line)
        s = self.statement_()
        if isinstance(s, N):
            s.end = max(s.end, self.toks[max(self.i - 1, 0)].line)
        if self.t.kind == "nl":
            pass
        elif self.t.kind != "eof" and not self.word("else") and not self.at(")", "}", ","):
            raise Bad(f"line {self.t.line}: {self.t.text!r} is not understood here")
        return s

    def modifier(self):
        """Is this word a modifier, and not a variable that has its name?"""
        t, nxt = self.t, self.peek()
        return t.kind == "id" and t.low in MODS and t.value != "quoted" and not (t.low in ("default", "custom", "static", "global", "partial", "async", "iterator", "narrowing", "widening", "readonly", "writeonly", "shadows") and (nxt.kind == "op" and nxt.text in ("=", ".", "(", ",") or nxt.low == "as" and nxt.kind == "id"))

    def maybe_colon(self):
        if self.t.kind == "nl" and self.t.text == ":":
            self.i += 1

    def label(self, name, line):
        n = N("Label", line, name=name)
        if self.proc is not None:
            self.proc.labels[name.lower()] = n
        return n

    def statement_(self):
        t = self.t
        line = t.line
        if t.kind == "id" and t.value != "quoted":
            f = getattr(self, "s_" + t.low, None) if self.net or t.low not in ("try", "using", "synclock", "throw", "addhandler", "removehandler", "yield", "continue") else None
            if f is not None and not (t.low in AMBIGUOUS and self.peek().kind == "op" and (self.peek().text in ("=", "+=", "-=", "&=", "*=") or self.peek().text == "." and not self.peek().space)):
                if not (self.peek().text == "(" and self.peek().kind == "op" and t.low in ("line", "name", "width", "error", "get", "put", "input", "write", "print", "seek", "lock", "unlock", "open", "close", "reset", "stop", "event", "select", "mid", "midb", "lset", "rset", "erase", "yield", "kill", "try", "using", "call0", "type", "property")) or t.low in ("mid", "midb", "erase"):
                    at = self.i
                    got = f(line)
                    if got is not False:
                        return got
                    self.i = at
            if t.low in ("dim", "static", "const", "private", "public") and self.peek().kind == "id":
                mods = []
                while self.modifier():
                    mods.append(self.take().low)
                return N("Dim", line, vars=self.variables("local", mods), mods=mods)
        if t.kind == "op" and t.text == "<" and self.net:
            self.attributes()
            return self.statement_()
        return self.call_or_assign(line)

    def call_or_assign(self, line):
        at = self.i
        e = self.primary()
        if self.t.kind == "op" and self.t.text in ASSIGN and not self.at("<=", ">="):
            op = self.take().text
            r = self.expr()
            if self.at(";"):
                self.skip_line()
            return N("Assign", line, left=e, right=r, op=op, set=False)
        if not self.eol() and not self.word("else") and not self.at(")", "}") and not (self.net and self.at(",")):
            self.i = at
            e = self.primary(tight=True)
            args = self.bare_args()
            if e.k == "Name":
                e = N("Call", line, target=None, name=e.name, args=args)
            elif e.k == "Field":
                e = N("Call", line, target=e.target, name=e.name, args=args)
            else:
                e = N("Index", line, a=e, args=args)
        elif e.k in ("Name", "Field"):
            e = N("Call", line, target=getattr(e, "target", None), name=e.name, args=[], bare=True, suffix=getattr(e, "suffix", None))
        elif e.k == "Call" and len(e.args) == 1:
            k, deep = self.i - 1, 0                 # Foo (x): the bracket belongs to the value
            while k > at:
                deep += self.toks[k].text == ")" and self.toks[k].kind == "op"
                deep -= self.toks[k].text == "(" and self.toks[k].kind == "op"
                if deep == 0:
                    e.spaced = self.toks[k].space
                    break
                k -= 1
        return N("Expr", line, e=e)

    def bare_args(self):
        out = []
        while not self.eol() and not self.word("else"):
            if self.at(",", ";"):
                self.take()
                if self.at(",") or self.eol():
                    out.append(N("Missing", self.t.line))
                continue
            if self.word("spc", "tab") and self.peek().text == "(":
                out.append(self.expr())
                continue
            out.append(self.argument())
            if self.at("-") and self.peek().text == "(":        # Line (x1, y1)-(x2, y2)
                self.take()
                continue
            if not self.at(",", ";") and not self.eol() and not self.word("else"):
                if self.u.dialect != "vbnet" and self.t.kind in ("str", "id", "num"):       # Print "a" b
                    continue
                raise Bad(f"line {self.t.line}: {self.t.text!r} is not understood here")
        return out

    def argument(self):
        line = self.t.line
        if self.at(",") or self.at(")"):
            return N("Missing", line)
        if self.t.kind == "id" and self.peek().text == ":=":
            name = self.take().text
            self.take()
            return N("Arg", line, name=name, e=self.expr())
        if self.t.kind == "id" and self.peek().kind == "nl" and self.peek().text == ":" and self.peek(2).text == "=" and self.peek(2).kind == "op":
            name = self.take().text
            self.i += 2
            return N("Arg", line, name=name, e=self.expr())
        if self.word("byval", "byref") and (self.peek().kind in ("id", "num", "str") or self.peek().text in (".", "(")):
            how = self.take().low
            e = self.expr()
            return N("How", line, how=how, e=e)
        if self.at("#") and self.peek().kind in ("num", "id"):
            self.take()
            return self.expr()
        e = self.expr()
        if self.word("to"):
            self.take()
            return N("Range", line, a=e, b=self.expr())
        return e

    def arguments(self):
        self.take("(")
        out = []
        if self.at(")"):
            self.take()
            return out
        while True:
            out.append(self.argument())
            if self.maybe(","):
                if self.at(")"):
                    out.append(N("Missing", self.t.line))
                    break
                continue
            break
        k = self.i
        while self.net and self.toks[k].kind == "nl" and self.toks[k].text == "\n":       # End Function, and the bracket on the next line
            k += 1
        if self.toks[k].text == ")":
            self.i = k
        self.take(")")
        return out

    # one method for each word that begins a statement
    def s_if(self, line):
        self.take()
        cond = self.expr()
        self.maybe("then")
        if self.t.kind == "nl" and self.t.text == "\n":
            then = self.block(lambda: self.word("else", "elseif", "endif") or self.words("end", "if"))
            return self.if_rest(N("If", line, cond=cond, then=then, other=None, single=False))
        then = self.single_line()
        n = N("If", line, cond=cond, then=then, other=None, single=True)
        if self.word("else"):
            self.take()
            self.maybe_colon()
            n.other = self.single_line()
        elif self.word("elseif"):
            n.other = N("Block", self.t.line, stmts=[self.s_if(self.t.line)])
        if self.words("end", "if"):
            self.i += 2
        return n

    def single_line(self):
        out, line = [], self.t.line
        if self.t.kind == "num" and self.peek().kind in ("nl",) or self.t.kind == "num" and self.peek().low == "else":
            out.append(N("Goto", line, name=str(self.take().value[0])))
        while not (self.t.kind == "nl" and self.t.text == "\n") and self.t.kind != "eof" and not self.word("else", "elseif") and not self.words("end", "if"):
            if self.t.kind == "nl":
                self.i += 1
                continue
            s = self.statement_()
            out.extend(s if isinstance(s, list) else [s] if s is not None else [])
            if self.t.kind == "nl" and self.t.text == ":":
                self.i += 1
            elif self.net and self.at(",", ")", "}"):           # Sub() If a Then b(), the next argument
                break
            elif not (self.t.kind == "nl" or self.word("else", "elseif", "end") or self.t.kind == "eof"):
                raise Bad(f"line {self.t.line}: {self.t.text!r} is not understood here")
        return N("Block", line, stmts=out)

    def if_rest(self, n):
        line = self.t.line
        if self.word("elseif") or self.word("else") and self.peek().low == "if" and self.peek().line == line:
            if self.take().low == "else":
                self.take()
            cond = self.expr()
            self.maybe("then")
            then = self.block(lambda: self.word("else", "elseif", "endif") or self.words("end", "if"))
            m = self.if_rest(N("If", line, cond=cond, then=then, other=None, single=False, chained=True))
            n.other = N("Block", line, stmts=[m])
            n.other.end = m.end
        elif self.word("else"):
            self.take()
            n.other = self.block(lambda: self.words("end", "if") or self.word("endif"))
            self.close_if(line)
        else:
            self.close_if(line)
        n.end = self.toks[self.i - 1].line
        return n

    def close_if(self, line):
        if self.word("endif"):
            self.i += 1
        elif self.words("end", "if"):
            self.i += 2
        else:
            self.u.problems.append(f"line {line}: no End If")

    def s_select(self, line):
        self.take()
        self.maybe("case")
        sel = self.expr()
        cases = []
        self.blank()
        while self.word("case"):
            at = self.t.line
            self.take()
            tests, other = [], False
            if self.word("else"):
                self.take()
                other = True
            else:
                while True:
                    if self.word("is") or self.at("<", ">", "<=", ">=", "<>", "="):
                        self.maybe("is")
                        op = self.take().text
                        tests.append(N("Is", at, op=op, e=self.expr()))
                    else:
                        a = self.expr()
                        if self.maybe("to"):
                            tests.append(N("Range", at, a=a, b=self.expr()))
                        else:
                            tests.append(a)
                    if not self.maybe(","):
                        break
            body = self.block(lambda: self.word("case") or self.words("end", "select"))
            cases.append(N("Case", at, tests=tests, body=body, other=other))
        if self.words("end", "select"):
            self.i += 2
        else:
            raise Bad(f"line {self.t.line}: Case or End Select expected")
        n = N("Select", line, sel=sel, cases=cases)
        n.end = self.toks[self.i - 1].line
        return n

    def s_for(self, line):
        self.take()
        if self.word("each"):
            self.take()
            var = self.loop_var()
            self.take("in")
            coll = self.expr()
            body = self.block(lambda: self.word("next"))
            self.close_next()
            return N("ForEach", line, var=var[0], vtype=var[1], coll=coll, body=body)
        var = self.loop_var()
        self.take("=")
        start = self.expr()
        self.take("to")
        stop = self.expr()
        step = self.expr() if self.maybe("step") else None
        body = self.block(lambda: self.word("next"))
        self.close_next()
        return N("For", line, var=var[0], vtype=var[1], start=start, stop=stop, step=step, body=body)

    def loop_var(self):
        e = self.primary()
        typ = None
        if self.maybe("as"):
            typ = self.type_name()
        return e, typ

    def close_next(self):
        """Next, Next i, or Next j, i, which closes two loops."""
        if not self.word("next"):
            raise Bad(f"line {self.t.line}: Next expected")
        if self.peek().kind == "id" and self.peek().low != "else":
            k = self.i + 1
            while self.toks[k].kind == "id" or self.toks[k].text in (".", "(", ")") and self.toks[k].kind == "op":
                k += 1
            if self.toks[k].text == "," and self.toks[k].kind == "op":      # the rest closes the loop outside
                n = self.toks[self.i]
                self.toks[k] = Tok("id", "next", n.line)
                self.toks.insert(k, Tok("nl", ":", n.line))
                self.i = k
                return
            self.i = k
            return
        self.take()

    def s_do(self, line):
        self.take()
        cond, until, post = None, False, False
        if self.word("while", "until"):
            until = self.take().low == "until"
            cond = self.expr()
        body = self.block(lambda: self.word("loop"))
        self.take("loop")
        if self.word("while", "until"):
            until, post = self.take().low == "until", True
            cond = self.expr()
        return N("Do", line, cond=cond, until=until, post=post, body=body)

    def s_while(self, line):
        self.take()
        cond = self.expr()
        body = self.block(lambda: self.word("wend") or self.words("end", "while"))
        self.i += 1 if self.word("wend") else 2
        return N("Do", line, cond=cond, until=False, post=False, body=body)

    def s_with(self, line):
        self.take()
        e = self.expr()
        self.withs.append(e)
        try:
            body = self.block(lambda: self.words("end", "with"))
        finally:
            self.withs.pop()
        self.take("end")
        self.take("with")
        return N("With", line, e=e, body=body)

    def s_on(self, line):
        self.take()
        if self.words("error", "resume", "next"):
            self.i += 3
            return N("OnError", line, what="next", name="")
        if self.words("error", "goto"):
            self.i += 2
            if self.at("-"):
                self.take()
                self.take()
                return N("OnError", line, what="clear", name="")
            t = self.take()
            name = str(t.value[0]) if t.kind == "num" else t.text
            return N("OnError", line, what="none" if name == "0" else "goto", name=name)
        if self.words("local", "error"):
            self.i += 1
            self.toks[self.i - 1] = Tok("id", "on", line)
            self.i -= 1
            return self.s_on(line)
        e = self.expr()                             # On x GoTo a, b, c
        what = self.take().low
        names = []
        while not self.eol():
            t = self.take()
            if t.kind in ("id", "num"):
                names.append(str(t.value[0]) if t.kind == "num" else t.text)
        return N("OnGoto", line, e=e, what=what, names=names)

    def s_resume(self, line):
        self.take()
        if self.eol():
            return N("Resume", line, what="same", name="")
        t = self.take()
        return N("Resume", line, what="next" if t.low == "next" else "label", name=str(t.value[0]) if t.kind == "num" else t.text)

    def s_goto(self, line):
        self.take()
        t = self.take()
        return N("Goto", line, name=str(t.value[0]) if t.kind == "num" else t.text)

    def s_gosub(self, line):
        self.take()
        t = self.take()
        return N("GoSub", line, name=str(t.value[0]) if t.kind == "num" else t.text)

    def s_return(self, line):
        if self.peek().text == "=" and not self.net:
            return False                            # a variable with this name in VBScript
        self.take()
        return N("Return", line, value=None if self.eol() or self.word("else") else self.expr())

    def s_exit(self, line):
        self.take()
        return N("Exit", line, what=self.take().low)

    def s_continue(self, line):
        if self.peek().low not in ("for", "do", "while") or not self.net:
            return False
        self.take()
        return N("Continue", line, what=self.take().low)

    def s_end(self, line):
        self.take()
        if not self.eol() and not self.word("else"):
            raise Bad(f"line {line}: End {self.t.text} closes nothing here")
        return N("End", line)

    def s_stop(self, line):
        if self.peek().kind not in ("nl", "eof") and self.peek().low != "else":
            return False
        self.take()
        return N("Stop", line)

    def s_set(self, line):
        self.take()
        left = self.primary()
        self.take("=")
        return N("Assign", line, left=left, right=self.expr(), op="=", set=True)

    def s_let(self, line):
        self.take()
        left = self.primary()
        self.take("=")
        return N("Assign", line, left=left, right=self.expr(), op="=", set=False)

    def s_lset(self, line):
        self.take()
        left = self.primary()
        self.take("=")
        return N("Assign", line, left=left, right=self.expr(), op="lset", set=False)

    s_rset = s_lset

    def s_mid(self, line):
        """Mid(a, 2, 1) = "x" writes into a text."""
        name = self.take()
        if not self.at("("):
            return False
        args = self.arguments()
        if not self.at("="):
            return False
        self.take()
        return N("Assign", line, left=args[0], right=N("Call", line, target=None, name=name.text, args=args + [self.expr()]), op="mid", set=False)

    s_midb = s_mid

    def s_call(self, line):
        self.take()
        e = self.primary()
        if e.k in ("Name", "Field"):
            e = N("Call", line, target=getattr(e, "target", None), name=e.name, args=[], bare=True)
        return N("Expr", line, e=e)

    def s_redim(self, line):
        self.take()
        keep = self.maybe("preserve")
        items = []
        while True:
            e = self.primary()
            typ = None
            if self.maybe("as"):
                typ = self.type_name()
            items.append(N("Size", line, e=e, tname=typ))
            if not self.maybe(","):
                break
        return N("ReDim", line, keep=keep, items=items)

    def s_erase(self, line):
        self.take()
        items = [self.expr()]
        while self.maybe(","):
            items.append(self.expr())
        return N("Erase", line, items=items)

    def s_raiseevent(self, line):
        self.take()
        name = self.ident().text
        return N("RaiseEvent", line, name=name, args=self.arguments() if self.at("(") else [])

    def s_error(self, line):
        self.take()
        return N("Expr", line, e=N("Call", line, target=None, name="Error", args=[self.expr()]))

    # files the old way
    def file(self, line, op, **kw):
        return N("File", line, name=op, **kw)

    def s_open(self, line):
        self.take()
        path = self.expr()
        if not self.word("for", "access", "as", "lock", "shared"):
            return False
        mode, access, lock = "random", "", ""
        if self.maybe("for"):
            mode = self.take().low
        if self.maybe("access"):
            while self.word("read", "write"):
                access += self.take().low + " "
        if self.word("shared", "lock"):
            while self.word("shared", "lock", "read", "write"):
                lock += self.take().low + " "
        self.take("as")
        if self.at("#"):
            self.take()
        num = self.expr()
        size = None
        if self.maybe("len"):
            self.take("=")
            size = self.expr()
        return self.file(line, "open", path=path, open=mode, access=access.strip(), lock=lock.strip(), num=num, size=size)

    def s_close(self, line):
        self.take()
        nums = []
        while not self.eol() and not self.word("else"):
            if self.at("#", ","):
                self.take()
                continue
            nums.append(self.expr())
        return self.file(line, "close", nums=nums)

    def s_print(self, line):
        self.take()
        if not self.at("#"):
            return False
        self.take()
        num = self.expr()
        self.maybe(",")
        return self.file(line, "print", num=num, args=self.bare_args())

    def s_write(self, line):
        self.take()
        if not self.at("#"):
            return False
        self.take()
        num = self.expr()
        self.maybe(",")
        return self.file(line, "write", num=num, args=self.bare_args())

    def s_input(self, line):
        self.take()
        if not self.at("#"):
            return False
        self.take()
        num = self.expr()
        self.maybe(",")
        return self.file(line, "input", num=num, args=self.bare_args())

    def s_line(self, line):
        self.take()
        if self.word("input"):
            self.take()
            self.maybe("#")
            num = self.expr()
            self.take(",")
            return self.file(line, "line input", num=num, args=[self.expr()])
        return False

    def s_get(self, line):
        name = self.take().low
        if self.at("#") or self.t.kind in ("num", "id") and self.peek().text == ",":
            self.maybe("#")
            num = self.expr()
            args = []
            while self.maybe(","):
                args.append(N("Missing", line) if self.at(",") else self.expr())
            return self.file(line, name, num=num, args=args)
        return False

    s_put = s_get

    def s_seek(self, line):
        self.take()
        self.maybe("#")
        num = self.expr()
        self.maybe(",")
        return self.file(line, "seek", num=num, args=self.bare_args())

    def s_lock(self, line):
        name = self.take().low
        if not self.at("#"):
            return False
        self.take()
        num = self.expr()
        self.maybe(",")
        return self.file(line, name, num=num, args=self.bare_args())

    s_unlock = s_lock

    def s_width(self, line):
        self.take()
        if not self.at("#"):
            return False
        self.skip_line()
        return self.file(line, "width", num=None, args=[])

    def s_name(self, line):
        self.take()
        a = self.expr()
        if not self.word("as"):
            return False
        self.take()
        return N("Expr", line, e=N("Call", line, target=None, name="Name", args=[a, self.expr()]))

    # .NET
    def s_try(self, line):
        self.take()
        body = self.block(lambda: self.word("catch", "finally") or self.words("end", "try"))
        catches, fin = [], None
        while self.word("catch"):
            at = self.take().line
            name, typ, when = None, None, None
            if self.t.kind == "id" and not self.word("when"):
                name = self.ident().text
                if self.maybe("as"):
                    typ = self.type_name()
            if self.maybe("when"):
                when = self.expr()
            catches.append(N("Catch", at, var=name, type=typ, when=when, body=self.block(lambda: self.word("catch", "finally") or self.words("end", "try"))))
        if self.word("finally"):
            self.take()
            fin = self.block(lambda: self.words("end", "try"))
        self.take("end")
        self.take("try")
        return N("Try", line, body=body, catches=catches, fin=fin)

    def s_throw(self, line):
        self.take()
        return N("Throw", line, e=None if self.eol() or self.word("else") else self.expr())

    def s_using(self, line):
        self.take()
        res = []
        if self.t.kind == "id" and (self.peek().low == "as" or self.peek().text == "=" and self.peek().kind == "op"):
            res = self.variables("local", ("using",))
            e = None
        else:
            e = self.expr()
        body = self.block(lambda: self.words("end", "using"))
        self.i += 2
        return N("Using", line, vars=res, e=e, body=body)

    def s_synclock(self, line):
        self.take()
        e = self.expr()
        body = self.block(lambda: self.words("end", "synclock"))
        self.i += 2
        return N("SyncLock", line, e=e, body=body)

    def s_addhandler(self, line):
        what = self.take().low
        e = self.expr()
        self.take(",")
        return N("Handler", line, what=what, e=e, to_=self.expr())

    s_removehandler = s_addhandler

    def s_yield(self, line):
        self.take()
        return N("Return", line, value=self.expr(), yields=True)

    # expressions
    def expr(self, low=0):
        left = self.unary()
        while True:
            t = self.t
            op = t.low if t.kind == "op" or t.kind == "id" and t.value != "quoted" else None
            lv = LEVEL.get(op)
            if lv is None or lv <= low or t.kind == "nl":
                return left
            if op == "&" and t.kind != "op":
                return left
            self.i += 1
            while self.t.kind == "nl" and self.net and self.t.text == "\n":
                self.i += 1
            if op in ("is", "isnot") and self.word("nothing") is False and False:
                pass
            right = self.expr(lv if op != "^" else lv)
            left = N("Bin", t.line, op=op, l=left, r=right)

    def unary(self):
        t = self.t
        if t.kind == "op" and t.text in ("-", "+"):
            self.take()
            e = self.expr(14)
            if e.k == "Lit" and isinstance(e.value, (int, float)) and not isinstance(e.value, bool) and t.text == "-":
                return N("Lit", t.line, value=-e.value, type=e.type)
            return N("Un", t.line, op=t.text, e=e)
        if self.word("not"):
            self.take()
            return N("Un", t.line, op="not", e=self.expr(6))
        if self.word("await") and self.net and self.peek().kind in ("id",):
            self.take()
            return N("Await", t.line, e=self.unary())
        if self.word("addressof"):
            self.take()
            return N("AddressOf", t.line, e=self.primary())
        if self.word("typeof") and self.peek().kind in ("id", "op"):
            self.take()
            e = self.primary()
            no = self.t.low == "isnot"
            self.take()
            return N("TypeOf", t.line, e=e, tname=self.type_name(), no=no)
        return self.primary()

    def primary(self, tight=False):
        t = self.t
        line = t.line
        if t.kind == "num":
            self.take()
            e = N("Lit", line, value=t.value[0], type=t.value[1], text=t.text)
        elif t.kind in ("str", "char"):
            self.take()
            e = N("Lit", line, value=t.value, type="String" if t.kind == "str" else "Char")
        elif t.kind == "date":
            self.take()
            e = N("Lit", line, value=t.value, type="Date")
        elif t.kind == "inter":
            self.take()
            parts = []
            for p in t.value:
                if isinstance(p, tuple):
                    sub = Unit(self.u.path, p[0], self.u.dialect)
                    x = Parser(sub, lex(sub))
                    x.withs = self.withs
                    try:
                        parts.append(x.expr())
                    except (Bad, IndexError):
                        parts.append(N("Missing", line))
                    for n in parts[-1].walk():
                        n.line = n.end = line
                else:
                    parts.append(N("Lit", line, value=p, type="String"))
            e = N("Interp", line, parts=parts)
        elif t.kind == "op" and t.text == "(":
            self.take()
            e = self.expr()
            if self.at(",", ":="):
                items = [e]
                while self.maybe(",") or self.maybe(":="):
                    items.append(self.expr())
                e = N("Tuple", line, items=items)
            self.take(")")
            e.paren = True
        elif t.kind == "op" and t.text in (".", "!") and (self.withs or not self.net):
            if self.peek().kind != "id" and self.peek().text not in ("<", "@"):
                raise Bad(f"line {line}: a name expected after {t.text}")
            e = N("WithRef", line, of=self.withs[-1] if self.withs else None)
        elif t.kind == "op" and t.text == "{":
            e = self.braces()
        elif t.kind == "xml":
            self.take()
            e = N("Xml", line)
        elif t.kind == "op" and t.text == "#" and self.peek().kind in ("num", "id"):
            self.take()
            return self.expr()
        elif t.kind == "id":
            e = self.word_expr()
        elif t.kind == "op" and t.text == "?" and self.net:
            self.take()
            e = N("WithRef", line, of=None)
        else:
            raise Bad(f"line {line}: an expression expected, {t.text!r} found")
        return self.postfix(e, tight)

    def word_expr(self):
        t = self.t
        low, line = t.low, t.line
        if t.value != "quoted":
            if low in ("true", "false"):
                self.take()
                return N("Lit", line, value=low == "true", type="Boolean")
            if low in ("nothing", "null", "empty") and not (self.net and low != "nothing"):
                self.take()
                return N("Lit", line, value=None, type=low)
            if low == "new" and self.peek().kind in ("id", "op") and self.peek().text not in ("=", ","):
                return self.new()
            if low in ("function", "sub") and self.net and self.peek().text == "(":
                return self.lambda_()
            if low in ("async", "iterator") and self.net and self.peek().low in ("function", "sub"):
                self.take()
                x = self.lambda_()
                x.async_ = True
                return x
            if low in ("ctype", "directcast", "trycast") and self.peek().text == "(" and self.net:
                self.take()
                self.take()
                e = self.expr()
                self.take(",")
                typ = self.type_name()
                self.take(")")
                return N("Cast", line, how=low, e=e, tname=typ)
            if low == "gettype" and self.peek().text == "(" and self.net:
                self.take()
                self.take()
                typ = self.type_name()
                while self.at("("):
                    self.skip_brackets()
                self.take(")")
                return N("GetType", line, tname=typ)
            if low in ("from", "aggregate") and self.net and self.peek().kind == "id" and (self.peek(2).low in ("in", "as") and self.peek(2).kind == "id"):
                return self.query()
            if low in WORDS_NOT_NAMES and not (low in ("next", "step", "until", "to", "end", "case") and self.peek().text in (".",)):
                raise Bad(f"line {line}: {t.text} is not understood here")
        self.take()
        e = N("Name", line, name=t.text)
        if t.value in SUFFIX.values():
            e.suffix = t.value
        return e

    def postfix(self, e, tight=False):
        while True:
            t = self.t
            if t.kind != "op":
                return e
            if t.text == "?" and self.net and self.peek().text in (".", "(", "!") and not self.peek().space:
                self.take()
                e.maybe = True
                continue
            if t.text in (".", "!"):
                if t.space and tight and e.k != "WithRef":
                    return e
                if t.space and not self.net and e.k != "WithRef" and self.toks[self.i - 1].line == t.line:
                    return e
                nxt = self.peek()
                if self.net and nxt.text in ("<", "@", "."):               # x.<tag>, x.@name, x...<tag>
                    self.take()
                    while self.at(".", "<", "@"):
                        self.take()
                    name = self.ident().text if self.t.kind == "id" else ""
                    while self.at(":", "-") or self.t.kind == "id" and self.toks[self.i - 1].text in (":", "-"):
                        name += self.take().text
                    self.maybe(">")
                    e = N("Field", t.line, target=e, name=name, xml=True)
                    continue
                if nxt.kind != "id":
                    raise Bad(f"line {t.line}: a name expected after {t.text}")
                self.take()
                x = self.take()
                e = N("Field", t.line, target=e, name=x.text, bang=t.text == "!")
                if e.target.k == "WithRef" and e.target.of is None and self.withs:
                    e.target.of = self.withs[-1]
                if x.value in SUFFIX.values():
                    e.suffix = x.value
                continue
            if t.text == "(":
                if tight and t.space:
                    return e
                if self.net and self.peek().low == "of" and self.peek().kind == "id":
                    a = self.i
                    self.skip_brackets()
                    e.targs = " ".join(x.text for x in self.toks[a + 2:self.i - 1])
                    if not self.at("("):
                        continue
                args = self.arguments()
                if e.k == "Name":
                    n = N("Call", e.line, target=None, name=e.name, args=args, suffix=getattr(e, "suffix", None))
                elif e.k == "Field" and not getattr(e, "xml", False):
                    n = N("Call", e.line, target=e.target, name=e.name, args=args, bang=e.bang)
                else:
                    n = N("Index", e.line, a=e, args=args)
                if getattr(e, "targs", None):
                    n.targs = e.targs
                if getattr(e, "maybe", False):
                    n.maybe = True
                e = n
                continue
            return e

    def new(self):
        line = self.take().line
        if self.word("with"):
            return self.new_rest(N("New", line, tname="", args=[], init=None))
        name = self.type_name_new()
        args = self.arguments() if self.at("(") else []
        n = N("New", line, tname=name, args=args, init=None)
        if self.at("(") and self.net:
            self.skip_brackets()
            n.tname += "()"
        return self.new_rest(n)

    def type_name_new(self):
        name = self.ident().text
        while self.at(".") and self.peek().kind == "id":
            self.take()
            name += "." + self.take().text
        if self.at("(") and self.peek().low == "of":
            a = self.i
            self.skip_brackets()
            name += "(" + " ".join(t.text for t in self.toks[a + 1:self.i - 1]) + ")"
            while self.at(".") and self.peek().kind == "id":
                self.take()
                name += "." + self.take().text
        return name

    def new_rest(self, n):
        if self.at("{"):
            n.init = self.braces()
            n.array = True
        elif self.word("from") and self.peek().text == "{":
            self.take()
            n.init = self.braces()
        elif self.word("with") and self.peek().text == "{":
            self.take()
            self.withs.append(n)                    # .A = .B reads another member of the new object
            n.init = self.braces(named=True)
            self.withs.pop()
        return n

    def braces(self, named=False):
        line = self.take("{").line
        items = []
        while not self.at("}"):
            while self.t.kind == "nl":
                self.i += 1
            if self.at("}"):
                break
            if named and (self.at(".") or self.word("key")):
                self.maybe("key")
                at = self.take(".").line
                name = self.ident().text
                self.take("=")
                items.append(N("Member", at, name=name, e=self.expr()))
            else:
                items.append(self.expr())
            while self.t.kind == "nl":
                self.i += 1
            if not self.maybe(","):
                break
        while self.t.kind == "nl":
            self.i += 1
        self.take("}")
        return N("Array", line, items=items)

    def lambda_(self):
        t = self.take()
        p = Proc("lambda " + t.low, "<lambda>", t.line)
        p.params = self.params()
        if self.maybe("as"):
            p.ret = self.type_name()
        if self.t.kind == "nl" and self.t.text == "\n":
            old, self.proc = self.proc, p
            body = self.block(lambda: self.words("end", t.low))
            self.proc = old
            self.take("end")
            self.take(t.low)
        elif t.low == "sub":
            s = self.statement_()
            body = N("Block", t.line, stmts=s if isinstance(s, list) else [s] if s is not None else [])
        else:
            body = self.expr()
        return N("Lambda", t.line, params=p.params, body=body, what=t.low)

    def query(self):
        line, parts, names = self.t.line, [], []
        while self.t.kind == "id" and self.t.low in CLAUSE:
            w = self.take().low
            if w in ("from", "join", "aggregate"):
                while True:
                    names.append(self.ident().text)
                    if self.maybe("as"):
                        self.type_name()
                    self.take("in")
                    parts.append(self.expr())
                    if not self.maybe(","):
                        break
                if self.maybe("on"):
                    parts.append(self.expr())
                    while self.word("equals"):
                        self.take()
                        parts.append(self.expr())
                continue
            if w == "distinct":
                continue
            if w in ("order", "group"):
                self.maybe("by")
                if self.word("join"):
                    continue
            if w in ("skip", "take"):
                self.maybe("while")
            while not self.eol():
                if self.t.kind == "id" and self.peek().text == "=" and self.peek().kind == "op":
                    names.append(self.take().text)
                    self.take()
                parts.append(self.expr())
                self.maybe("ascending") or self.maybe("descending")
                if self.maybe("by") or self.maybe(","):
                    continue
                break
        return N("Query", line, parts=parts, names=names)


def dotted(e):
    """a.b.c as a text, or an empty one."""
    if e is None:
        return ""
    if e.k == "Name":
        return e.name
    if e.k == "Field":
        x = dotted(e.target)
        return f"{x}.{e.name}" if x else e.name
    if e.k == "WithRef":
        return dotted(e.of)
    if e.k == "Call" and not e.args:
        x = dotted(e.target)
        return f"{x}.{e.name}" if x else e.name
    return ""


def show(e, limit=90):
    """Source-like text of an expression."""
    def go(x):
        if x is None:
            return ""
        k = x.k
        if k == "Lit":
            return '"' + str(x.value).replace('"', '""') + '"' if x.type in ("String", "Char") else f"#{x.value}#" if x.type == "Date" else x.type.capitalize() if x.value is None else str(x.value)
        if k == "Name":
            return x.name
        if k == "WithRef":
            return go(x.of) if x.of is not None else ""
        if k == "Field":
            return go(x.target) + ("!" if getattr(x, "bang", False) else ".") + x.name
        if k == "Call":
            return (go(x.target) + "." if x.target is not None else "") + x.name + ("(" + ", ".join(go(a) for a in x.args) + ")" if x.args or not getattr(x, "bare", False) else "")
        if k == "Index":
            return go(x.a) + "(" + ", ".join(go(a) for a in x.args) + ")"
        if k == "Bin":
            s = f"{go(x.l)} {x.op.capitalize() if x.op.isalpha() else x.op} {go(x.r)}"
            return f"({s})" if getattr(x, "paren", False) else s
        if k == "Un":
            return ("Not " if x.op == "not" else x.op) + go(x.e)
        if k == "New":
            return "New " + x.tname + ("(" + ", ".join(go(a) for a in x.args) + ")" if x.args else "")
        if k == "Arg":
            return f"{x.name}:={go(x.e)}"
        if k in ("How", "Await", "AddressOf"):
            return {"How": "", "Await": "Await ", "AddressOf": "AddressOf "}[k] + go(x.e)
        if k == "Cast":
            return f"{x.how}({go(x.e)}, {x.tname})"
        if k == "TypeOf":
            return f"TypeOf {go(x.e)} Is {x.tname}"
        if k == "Range":
            return f"{go(x.a)} To {go(x.b)}"
        if k == "Interp":
            return "$\"" + "".join(p.value if p.k == "Lit" and p.type == "String" else "{" + go(p) + "}" for p in x.parts) + '"'
        if k == "Array":
            return "{" + ", ".join(go(a) for a in x.items) + "}"
        return "..." if k != "Missing" else ""
    s = go(e)
    return s if len(s) <= limit else s[:limit - 3] + "..."


def parse(path, source, dialect, other=False):
    from vbfiles import header          # what stands before the code in a form, class or page
    unit = Unit(path, source, dialect)
    unit.other = other
    header(unit)
    p = Parser(unit, lex(unit))
    p.parse()
    return unit
