"""One function as text with positions, and what the types of its variables mean. The C++ checks ask their questions here."""
import functools
import re

from cmodel import text

LIST = r"(?:vector|deque|list|forward_list|map|multimap|set|multiset|unordered_map|unordered_set|unordered_multimap|unordered_multiset|flat_map|flat_set|array|queue|stack|priority_queue|QVector|QList|QMap|QHash|QStringList|CArray|CMap|CList|small_vector|static_vector)"
IS = {"container": re.compile(rf"\b{LIST}\b(<|$)"), "grows": re.compile(r"\b(vector|deque|basic_string|string|wstring|QVector|QList|CArray|small_vector|QByteArray)\b"), "map": re.compile(r"\b(map|unordered_map|multimap|flat_map|QMap|QHash|CMap)\b"),
      "string": re.compile(r"(^|[ :])(string|wstring|u8string|u16string|u32string|basic_string<.*|QString|CString[AW]?|AnsiString|wxString)$"), "view": re.compile(r"\b(string_view|wstring_view|basic_string_view|span|mdspan|QStringView|StringRef|ArrayRef|StringPiece)\b"),
      "smart": re.compile(r"\b(unique_ptr|shared_ptr|auto_ptr|scoped_ptr|intrusive_ptr|QSharedPointer|QScopedPointer)\b"), "unique": re.compile(r"\bunique_ptr\b"), "shared": re.compile(r"\bshared_ptr\b"), "weak": re.compile(r"\bweak_ptr\b"), "function": re.compile(r"\b(std::|boost::|^)function<|move_only_function<"),
      "optional": re.compile(r"\b(optional|expected)<"), "variant": re.compile(r"\bvariant<"), "mutex": re.compile(r"\b(mutex|recursive_mutex|shared_mutex|timed_mutex|QMutex|CCriticalSection|CMutex)$"), "lock": re.compile(r"\b(lock_guard|unique_lock|scoped_lock|shared_lock|QMutexLocker|CSingleLock)\b"),
      "atomic": re.compile(r"\b(atomic|atomic_flag|atomic_\w+)\b"), "thread": re.compile(r"\b(std|boost)::thread$|^thread$"), "instream": re.compile(r"\b(ifstream|istream|fstream|wifstream|istringstream|stringstream)$"), "outstream": re.compile(r"\b(ofstream|fstream|wofstream)$"),
      "float": re.compile(r"\b(float|double)\b"), "com": re.compile(r"^I[A-Z]\w+$"), "comsmart": re.compile(r"\b(CComPtr|CComQIPtr|ComPtr|com_ptr|_com_ptr_t)\b")}
BY_VALUE = re.compile(r"^(std::)?(to_string|to_wstring|format|vformat|string|wstring|ostringstream|filesystem::path)\b|^(fmt::format|QString|CString|std::vector<.*)")
ID = r"[A-Za-z_]\w*"


@functools.lru_cache(maxsize=None)
def plain(name):
    """Pump::setValve, ->setValve and set_valve read the same."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", re.sub(r"<.*", "", name.replace("->", "")).rsplit("::", 1)[-1])


class View:
    def __init__(self, f, u, project):
        self.f, self.u, self.project, self.t = f, u, project, f.t
        at, parts, n = [], [" "], 1
        for x in f.t:
            at.append(n)
            word = x.text.replace(" ", "\1")
            parts.append(word + " ")
            n += len(word) + 1
        self.s, self.at = "".join(parts), at
        self.index = {a: i for i, a in enumerate(at)}
        self.cls = project.classes.get(short(f.cls)) if f.cls else None
        self.known = {}

    def find(self, pattern, start=0, end=None):
        """(token position, match) for each place. Tokens are separated by one space; begin the pattern at a token."""
        a = self.at[start] if start < len(self.at) else len(self.s)
        b = self.at[end] if end is not None and end < len(self.at) else len(self.s)
        for m in re.compile(r"(?<= )" + pattern).finditer(self.s, a, b):
            i = self.index.get(m.start())
            if i is not None:
                yield i, m

    def has(self, pattern, start=0, end=None):
        return next(self.find(pattern, start, end), None) is not None

    def tok(self, m, group):
        """Token position where a group of the match begins."""
        return self.index.get(m.start(group), 0)

    def line(self, i):
        return self.t[min(i, len(self.t) - 1)].line if self.t else self.f.line

    # ---------- variables and types
    def var(self, name):
        v = self.f.vars.get(name)
        if v is None and self.f.cls:
            v = self.project.field(self.f.cls, name)
        return v or self.u.globals.get(name)

    def row(self, v):
        """The source line of a variable. A member may be declared in another file."""
        home = self.u
        if v.name not in self.f.vars and self.f.cls:
            c = next((c for c in ([self.cls] if self.cls is not None else []) + (self.project.ancestors(self.cls) if self.cls is not None else []) if c.member(v.name) is v), None)
            home = c.unit if c is not None else home
        return home.lines[v.line - 1] if 0 < v.line <= len(home.lines) else ""

    def local(self, name):
        v = self.f.vars.get(name)
        return v if v is not None and not v.param and "static" not in v.type.split() and "extern" not in v.type else None

    def type(self, name):
        """The type of a variable as text, with * for pointers. auto is worked out from the first value."""
        if name in self.known:
            return self.known[name]
        self.known[name] = ""
        v = self.var(name)
        if v is None:
            return ""
        word = v.base
        if word in ("auto", "const auto", "") and v.init:
            word = self.of(v.init, v.how) or word
        self.known[name] = word + (" *" if v.ptr else "")
        return self.known[name]

    def of(self, tokens, how="="):
        """Type of an expression, as far as its text shows it."""
        s = text(tokens)
        for pat, kind in ((r"^(?:std::)?make_unique<(.+?)>\(", "std::unique_ptr<{}>"), (r"^(?:std::)?make_shared<(.+?)>\(", "std::shared_ptr<{}>"), (r"^(?:static|dynamic|reinterpret|const)_cast<(.+)>\(", "{}")):
            m = re.match(pat, s)
            if m:
                return kind.format(m[1]).replace("*", " *")
        m = re.match(r"^new (?:\(.*?\))?([\w:<>, ]+)", s)
        if m:
            return m[1] + " *"
        m = re.match(r"^(\w+)(?:\.|->)(?:c?r?begin|c?r?end|find|lower_bound|upper_bound|erase|insert)\(", s)
        if m and how != ":":
            return "iterator of " + m[1]
        m = re.match(r"^(?:std::(?:ranges::)?)?(?:find|find_if|lower_bound|upper_bound|max_element|min_element|remove|remove_if|unique|search|partition)\((\w+)", s)
        if m:
            return "iterator of " + m[1]
        m = re.match(r"^(?:std::move\()?(\w+)\)?$", s)
        if m and not m[1].isdigit():
            return self.type(m[1])
        m = re.match(r"^([\w:<>,]+)[({]", s)
        if m:
            g = self.project.look(m[1], self.u)
            if g is not None:
                return g.ret
            if m[1][:1].isupper() or m[1].startswith(("std::", "Q")):
                return m[1]
        m = re.match(r"^(\w+)\.(str|substr)\(", s)
        if m:
            return "std::string"
        if re.match(r'^(u8|L|u|U)?"', s):
            return "const char *"
        return ""

    def isa(self, name, kind):
        w = self.type(name)
        return bool(IS[kind].search(w.replace(" *", ""))) and not (w.endswith("*") and kind not in ("com",)) or kind == "com" and bool(IS[kind].search(w.replace(" *", "")))

    def temporary(self, tokens):
        """Does this expression make a new object that dies at the end of the statement?"""
        s = text(tokens)
        m = re.match(r"^([\w:<>,]+)\(", s)
        if m:
            if BY_VALUE.search(m[1]):
                return True
            g = self.project.look(m[1], self.u)
            if g is not None:
                return not re.search(r"[&*]\s*$", g.ret) and not re.match(r"(void|bool|int|unsigned|char|double|float|size_t|auto)\b", g.ret)
            told = self.project.told(m[1])
            if told:
                return not re.search(r"[&*]\s*$", told) and not re.match(r"(static |inline |extern |constexpr )*(void|bool|int|unsigned|char|double|float|size_t|auto)\b", told)
            return short(m[1]) in self.project.classes
        return False

    # ---------- order of things
    def block(self, i):
        """End of the innermost block around a position."""
        a = self.f.depth_of(i)
        return self.f.match[a] if a >= 0 else len(self.t)

    def words_before(self, i, n=6):
        return " ".join(x.text for x in self.t[max(0, i - n):i])

    def assigned(self, name, a, b):
        """Does the variable get a new value between two positions?"""
        return next((i for i, m in self.find(rf"{re.escape(name)} = ", a, b) if not (i and self.t[i - 1].text in (".", "->"))), None)

    def uses(self, name, a, b=None):
        """Positions where the variable itself is named."""
        return [i for i in range(a, min(b if b is not None else len(self.t), len(self.t))) if self.t[i].kind == "id" and self.t[i].text == name and not (i and self.t[i - 1].text in (".", "->", "::"))]

    def tested(self, name, a=0, b=None):
        """Is it looked at in a condition, or with a check of its own, between two positions?"""
        b = len(self.t) if b is None else b
        n = re.escape(name)
        for _, x, y, _ in self.f.conds:
            if a <= y and x < b and any(self.t[i].text == name and not (i and self.t[i - 1].text in (".", "->")) for i in range(x, min(y, b))):
                return True
        return self.has(rf"{n} (\?|&&|\|\||==|!=) ", a, b) or self.has(rf"(&&|\|\||!) {n} ", a, b) or self.has(rf"\w*(?i:assert|check|expect|ensure|require|verify)\w* \( !? ?{n} ", a, b)

    def exclusive(self, i, j):
        """Are two positions in different branches, so that only one of them runs?"""
        for k, a, b, word in self.f.conds:
            if word != "if":
                continue
            x, y = self.f.after(b)
            if x <= i <= y and j > y and y + 1 < len(self.t) and self.t[y + 1].text == "else":
                e = y + 2
                z = self.f.match.get(e) if self.t[min(e, len(self.t) - 1)].text == "{" else None
                if z is None:
                    z = e
                    while z < len(self.t) and self.t[z].text != ";":
                        z = self.f.match.get(z, z) + 1
                    if e < len(self.t) and self.t[e].text == "if":
                        z = len(self.t) if j < len(self.t) else z
                if e <= j <= z:
                    return True
            if x <= i <= y and j > y and re.search(r" (return|break|continue|throw|goto|co_return) ", " " + " ".join(q.text for q in self.t[i:y + 1]) + " "):
                return True
        if any(q.text in ("case", "default") for q in self.t[i:j]) and any(w == "switch" and self.f.after(b)[0] <= i and j <= self.f.after(b)[1] for _, a, b, w in self.f.conds):
            return True
        return False

    def loops(self, i):
        """Loops around a position: (keyword position, open, close, start of body, end of body, word)"""
        return [(k, a, b, *self.f.after(b), w) for k, a, b, w in self.f.conds if w in ("for", "while") and self.f.after(b)[0] <= i <= self.f.after(b)[1]]

    def lambda_at(self, i):
        return next((x for x in reversed(self.f.lambdas) if x.start <= i <= x.end), None)

    def in_try(self, i):
        return any(self.t[k].text in ("try", "__try") and k + 1 in self.f.match and k < i < self.f.match[k + 1] for k in range(len(self.t))) or "try" in self.f.tail

    def outside(self, tokens):
        return self.project.why(self.f, tokens)

    def alias(self, i, n=2):
        return self.t[i + n] if i + n < len(self.t) else None

    def captures(self, lam, name=None):
        """How a lambda holds outside things: by reference, this, or a copy of this."""
        c = lam.captures
        refs = "&" in c or any(re.match(r"&\w", x) for x in c)
        this = "this" in c or ("=" in c or "&" in c) and self.f.cls and any(x.kind == "id" and self.project.field(self.f.cls, x.text) and x.text not in self.f.vars for x in self.t[lam.body:lam.end])
        return refs, bool(this)


@functools.lru_cache(maxsize=None)
def short(name):
    return re.sub(r"<.*", "", name or "").rsplit("::", 1)[-1]
