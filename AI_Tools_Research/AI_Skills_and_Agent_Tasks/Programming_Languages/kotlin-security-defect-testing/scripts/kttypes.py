"""Knows what each name and value in Kotlin code is: its type, whether it can be null, and which function a call reaches.

Works like the first half of a compiler, but goes on when a library is missing: what is not known stays unknown (None).
Kotlin, Java, Android and libraries that are common in plants, on phones and on the web come from libs.txt.
"""
import os
import re

from ktmodel import N, kids, show, type_text

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = ("kotlin", "kotlin.collections", "kotlin.text", "kotlin.ranges", "kotlin.io", "kotlin.sequences", "kotlin.comparisons", "kotlin.annotation", "kotlin.jvm", "java.lang")
JAVA_AS = {"java.lang.Object": "kotlin.Any", "java.lang.String": "kotlin.String", "java.lang.CharSequence": "kotlin.CharSequence", "java.lang.Integer": "kotlin.Int", "java.lang.Long": "kotlin.Long", "java.lang.Boolean": "kotlin.Boolean",
           "java.lang.Double": "kotlin.Double", "java.lang.Float": "kotlin.Float", "java.lang.Throwable": "kotlin.Throwable", "java.util.List": "kotlin.collections.MutableList", "java.util.Map": "kotlin.collections.MutableMap",
           "java.util.Set": "kotlin.collections.MutableSet", "java.util.Collection": "kotlin.collections.MutableCollection", "java.lang.Iterable": "kotlin.collections.MutableIterable", "java.lang.Comparable": "kotlin.Comparable"}
INT = {"kotlin.Int": 32, "kotlin.Long": 64, "kotlin.Short": 16, "kotlin.Byte": 8, "kotlin.UInt": 32, "kotlin.ULong": 64, "kotlin.UShort": 16, "kotlin.UByte": 8}
FLOAT = {"kotlin.Double", "kotlin.Float"}
RANK = {"kotlin.Byte": 1, "kotlin.Short": 1, "kotlin.Int": 1, "kotlin.Long": 2, "kotlin.Float": 3, "kotlin.Double": 4}
OPERATOR = {"+": "plus", "-": "minus", "*": "times", "/": "div", "%": "rem", "..": "rangeTo", "..<": "rangeUntil", "in": "contains", "!in": "contains", "+=": "plusAssign", "-=": "minusAssign", "*=": "timesAssign", "/=": "divAssign", "%=": "remAssign"}
ARRAYS = {f"kotlin.{n}Array": f"kotlin.{n}" for n in ("Byte", "Short", "Int", "Long", "Float", "Double", "Boolean", "Char", "UByte", "UShort", "UInt", "ULong")}


class T:
    """A type. name is the full name, "fun" for functions and "#X" for a type parameter. null: "" never, "?" possible, "!" from Java and unknown."""
    __slots__ = ("name", "args", "null", "recv", "params", "ret", "suspend")

    def __init__(self, name, args=(), null="", recv=None, params=(), ret=None, suspend=False):
        self.name, self.args, self.null, self.recv, self.params, self.ret, self.suspend = name, tuple(args), null, recv, tuple(params), ret, suspend

    def __str__(self):
        if self.name == "fun":
            s = ("suspend " if self.suspend else "") + (f"{self.recv}." if self.recv else "") + f"({', '.join(map(str, self.params))}) -> {self.ret}"
            return f"({s}){self.null}" if self.null else s
        return self.name.lstrip("#") + (f"<{', '.join(map(str, self.args))}>" if self.args else "") + self.null

    __repr__ = __str__

    @property
    def short(self):
        return self.name.rsplit(".", 1)[-1]

    def but(self, null):
        if self.null == null:
            return self
        return T(self.name, self.args, null, self.recv, self.params, self.ret, self.suspend)


def t_(n, *args):
    return T("kotlin." + n, args)


UNIT, NOTHING, ANY, STRING, INTT, LONG, DOUBLE, FLOATT, BOOL, CHAR = (t_(n) for n in ("Unit", "Nothing", "Any", "String", "Int", "Long", "Double", "Float", "Boolean", "Char"))
NULL = T("kotlin.Nothing", (), "?")
TOKEN = re.compile(r"\s*(suspend |vararg |->|[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*|[<>(),.?!*:=]|\S)")


class Member:
    """A function, property or constructor of a library."""
    __slots__ = ("kind", "name", "tparams", "recv", "params", "ret", "suspend", "inline", "infix", "mut", "owner", "java", "static", "const", "path", "abstract")
    # params: (name, type, vararg, has a default value)

    def __repr__(self):
        return self.path


class LibClass:
    def __init__(self, name, head, lines, java):
        self.name, self.head, self.lines, self.java = name, head, lines, java
        self.kind, self.tparams, self.supers, self.members, self.ctors, self.entries, self.sealed = "", [], [], None, [], [], []


class Library:
    """libs.txt: read once, and each class only when it is asked for."""
    _one = None

    def __new__(cls):
        if cls._one is None:
            cls._one = super().__new__(cls)
            cls._one.load()
        return cls._one

    def load(self):
        self.classes, self.packs, self.shorts, self.types, self.companions = {}, {}, {}, {}, {}
        with open(os.path.join(HERE, "libs.txt"), encoding="utf-8") as fh:
            text = fh.read()
        for block in re.split(r"\n(?=[CJP])", text):
            head, _, body = block.partition("\n")
            lines = [s[1:] for s in body.split("\n") if s]
            if head[0] == "P":
                self.packs.setdefault(head[2:], []).extend(lines)
                continue
            java, star = head[0] == "J", head[1] == "*"
            head = head[3:] if star else head[2:]
            name = re.match(r"[^\s<]+", head).group()
            self.classes[name] = LibClass(name, head, lines, java)
            if " | companion" in head:
                self.companions[name.rpartition(".")[0]] = name
            if star:
                self.shorts[name.rsplit(".", 1)[-1]] = name
        self.tops, self.exts, self.aliases = {}, {}, {}       # (package, name) -> [Member]; name -> [Member with receiver]
        for p, lines in self.packs.items():
            for s in lines:
                if s[0] == "t":
                    m = re.match(r"t (\w+)(?:<(.*?)>)?=(.*)$", s)
                    self.aliases[p + "." + m.group(1)] = ((m.group(2) or "").split(",") if m.group(2) else [], m.group(3))
                    continue
                m = self.member(s, p, None)
                (self.exts if m.recv is not None else self.tops).setdefault(m.name, []).append(m)

    # ---- types
    def type(self, text, tparams=()):
        key = (text, tuple(tparams))
        got = self.types.get(key)
        if got is None:
            toks = TOKEN.findall(text)
            toks.append("")
            got, at = self.read(toks, 0, tparams)
            self.types[key] = got
        return got

    def read(self, k, i, tp):
        suspend = False
        if k[i] == "suspend ":
            suspend, i = True, i + 1
        if k[i] == "(":
            t, i = self.function(k, i, tp, None, suspend)
            if t is None:               # a type in brackets
                t, i = self.read(k, i, tp)
                i += 1
            return self.nulls(t, k, i)
        if k[i] == "*":
            return T("kotlin.Any", (), "?"), i + 1
        name, i, args = k[i], i + 1, []
        if k[i] == "<":
            i += 1
            while k[i] not in (">", ""):
                a, i = self.read(k, i, tp)
                args.append(a)
                if k[i] == ",":
                    i += 1
            i += 1
        if name in tp or "." not in name and name not in self.shorts:
            t = T("#" + name)
        else:
            full = self.shorts.get(name, name)
            t = self.alias(full, args) or T(full, args)
        t, i = self.nulls(t, k, i)
        if k[i] == "." and k[i + 1] == "(":
            return self.function(k, i + 1, tp, t, suspend)
        return t, i

    def alias(self, full, args):
        got = self.aliases.get(full) if hasattr(self, "aliases") else None
        if got is None:
            return None
        names, text = got
        t = self.type(text, tuple(names))
        return subst(t, {"#" + n: a for n, a in zip(names, args)}) if args else t

    @staticmethod
    def nulls(t, k, i):
        if k[i] in ("?", "!") and t is not None:
            t = t.but(k[i])
            i += 1
        return t, i

    def function(self, k, i, tp, recv, suspend):
        j, params = i + 1, []
        while k[j] != ")":
            a, j = self.read(k, j, tp)
            params.append(a)
            if k[j] == ",":
                j += 1
            if k[j] == "":
                break
        j += 1
        if k[j] != "->":
            return None, i + 1
        ret, j = self.read(k, j + 1, tp)
        return T("fun", (), "", recv, params, ret, suspend), j

    # ---- members
    LINE = re.compile(r"(\w) ((?:suspend |inline |infix |var |val )*)(?:<((?:[^<>]|<(?:[^<>]|<[^<>]*>)*>)*)> )?(.*)$")

    def member(self, s, place, cls):
        kind, flags, tps, rest = self.LINE.match(s).groups()
        m = Member()
        m.kind, m.suspend, m.inline, m.infix, m.mut, m.owner, m.const, m.recv, m.params = kind, "suspend " in flags, "inline " in flags, "infix " in flags, "var " in flags or kind == "d", cls, None, None, ()
        m.java = cls is not None and cls.java
        m.static, m.abstract = kind in "sk", kind == "a"
        m.tparams = [x.split(":")[0].strip() for x in split(tps)] if tps else []
        tp = tuple(m.tparams) + (tuple(cls.tparams) if cls is not None else ())
        if kind == "k":
            head, _, ret = rest.partition(":")
            ret, _, value = ret.partition("=")
            m.name, m.ret = head, self.type(ret, tp)
            m.const = int(value) if re.fullmatch(r"-?\d+", value or "") else None
            m.path = f"{place}.{head}"
            return m
        params, ret = None, rest
        at = -1
        if kind not in "vd":
            deep = 0                    # the last pair of brackets in front of the result
            for i, c in enumerate(rest):
                if c == "(" and not deep and re.search(r"[\w$]$", rest[:i]) or kind == "n" and i == 0:
                    at = i
                    break
                deep += (c in "<(") - (c == ")" or c == ">" and rest[i - 1] != "-")
        if at >= 0:
            deep = 0
            for i in range(at, len(rest)):
                c = rest[i]
                deep += (c in "<(") - (c == ")" or c == ">" and rest[i - 1] != "-")
                if not deep:
                    break
            head, params, ret = rest[:at], rest[at + 1:i], rest[i + 2:]
        else:
            deep = 0
            for i, c in enumerate(rest):
                if c == ":" and not deep:
                    break
                deep += (c in "<(") - (c == ")" or c == ">" and rest[i - 1] != "-")
            head, ret = rest[:i], rest[i + 1:]
        r = re.match(r"(.*[>?)\w])\.([\w$]+)$", head)
        if r and kind in "fv":
            m.recv, head = self.type(r.group(1), tp), r.group(2)
        m.name = head
        if params is not None:
            out = []
            for p in split(params):
                name = ""
                if not (cls is not None and cls.java):
                    name, _, p = p.partition(":")
                has = p.endswith("=")
                p = p[:-1] if has else p
                va = p.startswith("vararg ")
                out.append((name, self.type(p[7:] if va else p, tp), va, has))
            m.params = tuple(out)
        m.ret = self.type(ret, tp) if ret else None
        m.path = f"{place}.{head or 'new'}"
        return m

    def companion(self, name):
        """The companion of a class of a library."""
        return self.cls(self.companions[name]) if name in self.companions else None

    def cls(self, name):
        c = self.classes.get(name)
        if c is None:
            return None
        if c.members is None:
            c.members = {}
            head = c.head
            left, kind, sup = (head.split(" | ") + ["", ""])[:3]
            g = re.match(r"[^\s<]+<(.*)>$", left.strip())
            c.tparams = [x.split(":")[0].strip() for x in split(g.group(1))] if g else []
            c.kind = kind.strip()
            tp = tuple(c.tparams)
            c.supers = [self.type(s, tp) for s in splitc(sup.strip(), ";")]
            for s in c.lines:
                if s[0] == "e":
                    c.entries = s[2:].split(",")
                    continue
                if s[0] == "z":
                    c.sealed = s[2:].split(",")
                    continue
                m = self.member(s, name, c)
                if m.kind == "n":
                    c.ctors.append(m)
                else:
                    c.members.setdefault(m.name, []).append(m)
        return c


def split(s):
    return splitc(s, ",")


def splitc(s, mark):
    if not s:
        return []
    out, deep, b = [], 0, 0
    for i, c in enumerate(s):
        if c in "<(":
            deep += 1
        elif c == ")" or c == ">" and s[i - 1] != "-":
            deep -= 1
        elif c == mark and not deep:
            out.append(s[b:i])
            b = i + 1
    out.append(s[b:])
    return [x for x in out if x]


def subst(t, m):
    """Put the known type arguments in."""
    if t is None or not m:
        return t
    if t.name[0] == "#":
        got = m.get(t.name)
        if got is None:
            return t
        if t.null == "?" or t.null == "!" and not got.null:
            return got.but(t.null)
        return got
    if t.name == "fun":
        return T("fun", (), t.null, subst(t.recv, m), [subst(p, m) for p in t.params], subst(t.ret, m), t.suspend)
    if t.args:
        return T(t.name, [subst(a, m) for a in t.args], t.null)
    return t


def open_(t):
    """Does the type still hold a parameter that nobody knows?"""
    if t is None:
        return True
    if t.name[0] == "#":
        return True
    if t.name == "fun":
        return any(open_(p) for p in t.params) or open_(t.ret)
    return any(open_(a) for a in t.args)


def close(t):
    """The same with None for what is not known."""
    if t is None or t.name[0] == "#":
        return None
    if t.name == "fun":
        return T("fun", (), t.null, close(t.recv), [close(p) for p in t.params], close(t.ret), t.suspend)
    if t.args:
        return T(t.name, [close(a) for a in t.args], t.null)
    return t


class Var:
    """A variable, parameter or property."""

    def __init__(self, name, kind, t=None, node=None, unit=None, func=None, cls=None, mut=False, init=None):
        self.name, self.kind, self.t, self.node, self.unit, self.func, self.cls, self.mut, self.init = name, kind, t, node, unit, func, cls, mut, init
        self.line = node.line if node is not None else 0
        self.reads, self.writes, self.captured, self.lateinit, self.by, self.param = [], [], False, False, None, None
        self.const, self.asked = None, False

    def __repr__(self):
        return f"{self.name}: {self.t}"


class Here:
    """An implicit receiver: this of a class, of an extension function, or of a lambda."""

    def __init__(self, t, label="", static=False, cls=None):
        self.t, self.label, self.static, self.cls = t, label, static, cls


class Project:
    """All files of one program."""

    def __init__(self, units):
        self.units, self.lib = units, Library()
        self.classes, self.funcs, self.exts, self.props, self.extprops, self.aliases, self.subs = {}, {}, {}, {}, {}, {}, {}
        self.by_short, self.used = {}, {}
        for u in units:
            pre = u.package + "." if u.package else ""
            for c in u.classes:
                if c.func is None:
                    self.classes.setdefault(c.full, c)
                    self.by_short.setdefault(c.name, []).append(c)
            for name, a in u.aliases.items():
                self.aliases[pre + name] = (a, u)
            for f in u.funcs:
                if f.kind != "fun" or f.outer is not None:
                    continue
                if f.recv_type is not None:
                    self.exts.setdefault(f.name, []).append(f)
                elif f.cls is None:
                    self.funcs.setdefault(pre + f.name, []).append(f)
        for u in units:
            pre = u.package + "." if u.package else ""
            for d in u.props:
                self.own(d, u, None, pre)
            for c in u.classes:
                self.fill(c)
        for c in [c for u in units for c in u.classes]:
            for s in c.supers:
                self.subs.setdefault(s.name, []).append(c)

    def own(self, d, u, c, pre=""):
        """The variables of a property."""
        if hasattr(d, "vars"):
            return
        d.vars = {}
        one = [(d.name, d.type)] if d.names is None else [(x.name, x.type) for x in d.names]
        for name, typ in one:
            v = Var(name, "prop", None, d, u, getattr(d, "func", None), c, d.kind == "var", d.init if d.names is None else None)
            v.lateinit, v.by, v.typ = "lateinit" in d.mods, d.by, typ
            d.vars[name] = v
            if c is None:
                if d.recv_type is not None:
                    self.extprops.setdefault(name, []).append(v)
                else:
                    self.props.setdefault(pre + name, []).append(v)
            elif d.recv_type is not None:
                self.extprops.setdefault(name, []).append(v)

    def fill(self, c):
        """Members and parents of a class of the project."""
        if hasattr(c, "members"):
            return
        c.members, c.supers = {}, []
        for d in c.props.values():
            self.own(d, c.unit, c)
            if d.recv_type is None:
                c.members.update(d.vars)
        for p in c.node.params or []:
            v = Var(p.name, "prop" if p.kind else "param", None, p, c.unit, c.primary, c, p.kind == "var")
            v.param, v.typ = p, p.type
            p.var = v
            if p.kind:
                c.members.setdefault(p.name, v)
        c.funs = {}
        for f in c.funcs:
            if f.kind == "fun" and f.recv_type is None:
                c.funs.setdefault(f.name, []).append(f)
        c.nested = {x.name: x for x in c.classes}
        c.companion = next((x for x in c.classes if x.kind == "companion"), None)
        for s in c.node.supers:
            t = self.type_of(s.type, c.unit, c)
            if t is not None:
                c.supers.append(t)
            s.t = t
        if c.kind == "enum":
            c.supers.append(T("kotlin.Enum", [T(c.full)]))
        elif c.kind == "annotation":
            c.supers.append(T("kotlin.Annotation"))

    # ---- names of types
    def type_of(self, x, u, c=None, tparams=()):
        """The type that a type in the source means."""
        if x is None:
            return None
        if x.k == "TFun":
            return T("fun", (), "?" if x.null else "", self.type_of(x.recv, u, c, tparams), [self.type_of(p, u, c, tparams) for p in x.params], self.type_of(x.ret, u, c, tparams), x.suspend)
        if x.k == "TStar":
            return T("kotlin.Any", (), "?")
        if x.k == "TBoth":
            t = self.type_of(x.l, u, c, tparams)
            return t.but("") if t is not None else None
        q = "?" if x.null else ""
        if x.name in tparams or "." not in x.name and self.is_tparam(x.name, c):
            return T("#" + x.name, (), q)
        if x.name == "dynamic":
            return None
        full = self.resolve(x.name, u, c)
        if full is None:
            return None
        args = [self.type_of(a, u, c, tparams) for a in x.args]
        if full in self.aliases:
            a, au = self.aliases[full]
            if getattr(a, "busy", False):
                return None
            a.busy = True
            names = [n for n, _ in a.tparams]
            t = self.type_of(a.type, au, None, tuple(names))
            a.busy = False
            if t is not None and args:
                t = subst(t, {"#" + n: b for n, b in zip(names, args) if b is not None})
            return t.but("?") if t is not None and q else t
        got = self.lib.alias(full, args)
        if got is not None:
            return got.but("?") if q else got
        return T(JAVA_AS.get(full, full), args, q)

    @staticmethod
    def is_tparam(name, c):
        while c is not None:
            if name in c.tparams:
                return True
            c = c.outer
        return False

    def known(self, full):
        return full in self.classes or full in self.lib.classes or full in self.aliases or full in self.lib.aliases

    def resolve(self, name, u, c=None):
        """The full name of a class as it is written in this file."""
        cache = u.__dict__.setdefault("resolved", {})
        key = (name, c)
        if key not in cache:
            cache[key] = None
            cache[key] = self._resolve(name, u, c)
        return cache[key]

    def _resolve(self, name, u, c):
        head, _, rest = name.partition(".")
        k = c
        while k is not None:                                    # inside of the class and its parents
            got = self.nested(k, head, set())
            if got is not None:
                return got + ("." + rest if rest else "")
            if k.name == head and k.func is not None:
                return k.full + ("." + rest if rest else "")
            k = k.outer
        if head in u.imports:
            full = u.imports[head] + ("." + rest if rest else "")
            return full
        pre = u.package + "." if u.package else ""
        if self.known(pre + head):
            return pre + name
        for f in getattr(u, "local_classes", {}).get(head, ()):
            return f.full + ("." + rest if rest else "")
        for s in u.stars:
            if self.known(s + "." + head):
                return s + "." + name
        for s in DEFAULT:
            if self.known(s + "." + head):
                return JAVA_AS.get(s + "." + head, s + "." + head) + ("." + rest if rest else "")
        if rest and self.known(name) or rest and name[0].islower() and re.search(r"\.[A-Z]", name):
            return name
        if head[:1].isupper() and len(u.stars) == 1 and not rest:
            return u.stars[0] + "." + head
        return None

    def nested(self, c, name, seen):
        if c.full in seen:
            return None
        seen.add(c.full)
        for x in c.classes:
            if x.name == name:
                return x.full
            if x.kind == "companion" or x.block if hasattr(x, "block") else x.kind == "companion":
                for y in x.classes:
                    if y.name == name:
                        return y.full
        for s in getattr(c, "supers", ()) or [T(n) for n in filter(None, (self.resolve(type_text(s.type).split("<")[0].rstrip("?"), c.unit, c.outer) for s in c.node.supers))]:
            if s.name in self.classes:
                got = self.nested(self.classes[s.name], name, seen)
                if got is not None:
                    return got
            else:
                for q in self.chain(s):
                    if q.name + "." + name in self.lib.classes:
                        return q.name + "." + name
        return None

    # ---- parents
    def supers(self, t):
        """The direct parents of a type, with its arguments put in."""
        c = self.classes.get(t.name)
        if c is not None:
            self.fill(c)
            names, sup = c.tparams, c.supers
        else:
            c = self.lib.cls(t.name)
            if c is None:
                return []
            names, sup = c.tparams, c.supers
        if t.args and names:
            m = {"#" + n: a for n, a in zip(names, t.args) if a is not None}
            return [subst(s, m) for s in sup]
        return sup

    def chain(self, t):
        """The type and all its parents, near ones first."""
        out, seen, todo = [], set(), [t]
        while todo:
            x = todo.pop(0)
            if x is None or x.name in seen:
                continue
            seen.add(x.name)
            out.append(x)
            todo += self.supers(x)
        if "kotlin.Any" not in seen:
            out.append(T("kotlin.Any"))
        return out

    def parents(self, name):
        cache = self.__dict__.setdefault("_parents", {})
        if name not in cache:
            cache[name] = frozenset(x.name for x in self.chain(T(name)))
        return cache[name]

    def is_a(self, t, *names):
        if t is None:
            return False
        p = self.parents(t.name)
        return any(n in p for n in names)

    def as_a(self, t, name):
        """The type seen as this parent: ArrayList<X> as Iterable gives Iterable<X>."""
        for x in self.chain(t):
            if x.name == name:
                return x
        return None

    def complete(self, t):
        """Everything above this type is known."""
        for x in self.chain(t):
            if x.name not in self.classes and x.name not in self.lib.classes and x.name != "kotlin.Any":
                return False
        return True

    def bodies(self, f):
        """The function, or what replaces it in classes below."""
        if f.cls is None:
            return [f]
        out, todo, seen = [], [f.cls], set()
        while todo:
            c = todo.pop()
            if c.full in seen:
                continue
            seen.add(c.full)
            out += [g for g in c.funs.get(f.name, ()) if g.body is not None and len(g.params) == len(f.params)] if hasattr(c, "funs") else []
            todo += self.subs.get(c.full, ())
        return out or [f]


class Checker:
    """Goes through one file and writes what it finds at the nodes: t, var, to, callee."""

    def __init__(self, project, unit):
        self.p, self.u, self.lib = project, unit, project.lib
        self.scopes, self.func, self.cls, self.narrow = [], None, None, [{}]
        self.imported = {}

    def run(self):
        for f in self.u.funcs:
            if f.outer is None and (f.cls is None or f.cls.func is None) and not getattr(f, "state", 0):
                self.function(f)

    # ---- functions
    def open_class(self, c):
        """The scopes inside of a class: the classes around it, its companions, and itself."""
        out = []
        chain = []
        k = c
        while k is not None:
            chain.append(k)
            k = k.outer
        inner = True
        for k in chain:
            self.p.fill(k)
            here = Here(T(k.full, [T("#" + n) for n in k.tparams]), k.name, not inner, k)
            row = [here]
            if k.companion is not None:
                row.insert(0, Here(T(k.companion.full), "Companion", False, k.companion))
            for s in self.p.chain(here.t)[1:]:
                b = self.p.classes.get(s.name)
                if b is not None and getattr(b, "companion", None) is not None:
                    row.insert(0, Here(T(b.companion.full), "Companion", False, b.companion))
            out = row + out
            inner = inner and ("inner" in k.mods or k.node.k == "Object" or k.func is not None)
        return out

    def function(self, f, scopes=None):
        """One function with everything inside of it."""
        if getattr(f, "state", 0):
            return
        f.state = 1
        keep = self.scopes, self.func, self.cls, self.narrow
        self.func, self.cls = f, f.cls
        self.scopes = list(scopes) if scopes is not None else (self.open_class(f.cls) if f.cls is not None else [])
        if scopes is None:
            self.narrow = [{}]
        if f.kind in ("prop", "init", "primary") and f.cls is not None and f.cls.node.params:
            self.scopes.append({p.name: p.var for p in f.cls.node.params})
            for p in f.cls.node.params:
                self.declare_type(p.var)
        node = f.node
        tp = self.tparams_of(f)
        f.tnames = tp
        if f.recv_type is not None:
            t = self.type(f.recv_type)
            f.recv_t = t
            f.here = Here(t, f.name)
            self.scopes.append(f.here)
        for name, x in getattr(node, "context", ()) or ():
            t = self.type(x)
            self.scopes.append({name: Var(name, "param", t, node, self.u, f)} if name else Here(t))
        table = {}
        if f.kind != "primary":
            for p in f.params:
                v = Var(p.name, "param", self.type(p.type), p, self.u, f)
                v.param = p
                if "vararg" in p.mods and v.t is not None:
                    v.t = array_of(v.t)
                if f.kind == "set" and v.t is None and getattr(f, "prop", None) is not None:
                    v.t = self.prop_type(f.prop)
                p.var = v
                f.vars.append(v)
                table[p.name] = v
        if f.kind in ("get", "set") and getattr(f, "prop", None) is not None:
            v = Var("field", "field", self.prop_type(f.prop), f.prop, self.u, f, mut=True)
            v.of = next(iter(f.prop.vars.values()), None) if hasattr(f.prop, "vars") else None
            table["field"] = v
        self.scopes.append(table)
        if f.kind == "ctor":
            f.ret_t = T(f.cls.full)
            for a in node.dargs:
                self.ex(a.x)
        else:
            f.ret_t = self.type(getattr(node, "ret", None))
        if getattr(node, "ret", None) is None and f.kind in ("fun", "local") and not node.short:
            f.ret_t = UNIT
        for p in f.params:
            if p.default is not None:
                self.ex(p.default, getattr(p.var, "t", None))
        if f.kind == "prop":
            self.property(f)
        elif f.kind == "primary":
            c = f.cls
            for s in c.node.supers:
                if s.args:
                    self.args_of(s, s.t)
                if s.by is not None:
                    self.ex(s.by, s.t)
            for e in c.entries:
                for a in e.args:
                    self.ex(a.x)
        elif f.body is not None:
            t = self.block(f.body, f.ret_t if node.k != "Fun" or node.short else None, short=getattr(node, "short", False))
            if getattr(node, "short", False) and f.ret_t is None:
                f.ret_t = t
        f.state = 2
        self.scopes, self.func, self.cls, self.narrow = keep

    def tparams_of(self, f):
        out = [n for n, _ in getattr(f.node, "tparams", ())]
        g = f.outer
        while g is not None:
            out += [n for n, _ in getattr(g.node, "tparams", ())]
            g = g.outer
        c = f.cls
        while c is not None:
            out += c.tparams
            c = c.outer
        return tuple(out)

    def type(self, x):
        f = self.func
        return self.p.type_of(x, self.u, self.cls, getattr(f, "tnames", ()) if f is not None else ()) if x is not None else None

    def property(self, f):
        """The value of a property gives its type."""
        d = next((d for d in ([*f.cls.props.values()] if f.cls is not None else self.u.props) if getattr(d, "func", None) is f), None)
        if d is None:
            return
        f.prop = d
        self.p.own(d, self.u, f.cls, self.u.package + "." if self.u.package else "")
        if d.recv_type is not None:
            self.scopes.append(Here(self.type(d.recv_type)))
        want = self.type(d.type)
        for v in d.vars.values():
            if d.names is None:
                v.t = v.t or want
        if d.by is not None:
            got = self.delegate(d.by, want)
            for v in d.vars.values():
                v.t = v.t or got
        if d.init is not None:
            got = self.ex(d.init, want)
            if d.names is None:
                v = d.vars[d.name]
                v.t = v.t or got
            else:
                self.spread(d.names, got, d.vars)
        if d.getter is not None and d.init is None and d.names is None and d.vars[d.name].t is None:
            v = d.vars[d.name]
            g = getattr(d.getter, "func", None)
            if d.getter.ret is not None:
                v.t = self.type(d.getter.ret)
            elif g is not None and d.getter.short:
                self.on_demand(g)
                v.t = getattr(g, "ret_t", None)
        if d.field is not None:
            self.ex(d.field)

    def delegate(self, x, want):
        """The type behind by: lazy { ... }, remember { mutableStateOf(...) }, Delegates.observable(...)."""
        if want is not None and x.k == "Call" and show(x.fn).rsplit(".", 1)[-1] == "lazy":
            want = T("kotlin.Lazy", [want])
        t = self.ex(x, want)
        if t is None:
            return None
        s = self.p.as_a(t, "kotlin.Lazy") or self.p.as_a(t, "kotlin.properties.ReadOnlyProperty") or self.p.as_a(t, "kotlin.properties.ReadWriteProperty") or self.p.as_a(t, "androidx.compose.runtime.State")
        if s is not None and s.args:
            return s.args[-1]
        got = self.find_member(t, "getValue", True) or self.extension(t, "getValue")
        if got:
            return self.result(got[0], t, [])
        return None

    def spread(self, names, t, table):
        """val (a, b) = x"""
        for i, n in enumerate(names):
            v = table.get(n.name)
            if v is None or n.name == "_":
                continue
            if n.type is not None:
                v.t = self.type(n.type)
            elif t is not None:
                v.t = self.part(t, i, n.of or (n.name if n.kind else ""))

    def part(self, t, i, name=""):
        c = self.p.classes.get(t.name)
        if c is not None and c.node.params and len(c.node.params) > i:
            q = next((q for q in c.node.params if q.name == name), c.node.params[i]) if name else c.node.params[i]
            m = {"#" + n: a for n, a in zip(c.tparams, t.args) if a is not None}
            return subst(self.p.type_of(q.type, c.unit, c), m)
        if t.name in ("kotlin.Pair", "kotlin.Triple") and i < len(t.args):
            return t.args[i]
        s = self.p.as_a(t, "kotlin.collections.Map.Entry")
        if s is not None and len(s.args) > i:
            return s.args[i]
        s = self.p.as_a(t, "kotlin.collections.Iterable")
        if s is not None and s.args and self.p.is_a(t, "kotlin.collections.List"):
            return s.args[0]
        if t.name == "kotlin.Array" and t.args:
            return t.args[0]
        got = self.find_member(t, f"component{i + 1}", True)
        return self.result(got[0], t, []) if got else None

    def on_demand(self, f):
        """Look at a function of the project before its turn, because its result is needed."""
        if getattr(f, "state", 0) or f.outer is not None or f.cls is not None and f.cls.func is not None:
            return
        depth = self.p.__dict__.setdefault("depth", 0)
        if depth > 40:
            return
        self.p.depth += 1
        ck = Checker(self.p, f.unit)
        ck.function(f)
        self.p.depth -= 1

    def declare_type(self, v):
        """The type of a property or parameter, found out when somebody asks."""
        if v.t is None and not v.asked:
            v.asked = True
            typ = getattr(v, "typ", None)
            if typ is not None:
                if v.param is not None:
                    v.t = self.p.type_of(typ, v.unit, v.cls)
                    if "vararg" in v.param.mods and v.t is not None:
                        v.t = array_of(v.t)
                else:
                    v.t = self.p.type_of(typ, v.unit, v.cls, tuple(n for n, _ in getattr(v.node, "tparams", ())))
            elif v.func is not None and v.kind == "prop":
                self.on_demand(v.func)
        return v.t

    def prop_type(self, d):
        if not hasattr(d, "vars"):
            return self.type(d.type)
        v = next(iter(d.vars.values()), None)
        return self.declare_type(v) if v is not None else None

    # ---- statements
    def block(self, b, want=None, short=False, value=False):
        """The type of the last statement, or Nothing when the block never reaches its end."""
        if b is None:
            return None
        self.scopes.append({})
        self.narrow.append(dict(self.narrow[-1]))
        t, ended = UNIT, False
        n = len(b.body)
        for s in b.body:
            if s.k in ("Fun", "Class"):         # they can be used before their line
                self.local(s, True)
        for i, s in enumerate(b.body):
            last = i == n - 1
            t = self.st(s, want if last and (value or short) else None, value and last)
            ended = ended or t is not None and t.name == "kotlin.Nothing" and not t.null
        self.narrow.pop()
        self.scopes.pop()
        if short and b.body:
            t = b.body[-1].x.t
        b.ends = ended
        return NOTHING if ended and not short else t

    def local(self, s, first=False):
        if first:
            if s.k == "Fun":
                f = s.func
                v = Var(s.name, "localfun", None, s, self.u, self.func)
                v.to = f
                if s.recv_type is None:
                    self.scopes[-1][s.name] = v
            else:
                c = s.info
                c.full = f"{self.func.unit.package}.{self.func.scope}.{c.path}"
                self.u.__dict__.setdefault("local_classes", {}).setdefault(c.name, []).append(c)
                self.p.classes[c.full] = c
                self.p.fill(c)
                for x in c.supers:
                    if c not in self.p.subs.setdefault(x.name, []):
                        self.p.subs[x.name].append(c)
            return UNIT
        if s.k == "Fun":
            self.function(s.func, self.scopes)
        else:
            self.inside(s.info)
        return UNIT

    def inside(self, c):
        """The members of a class that stands inside of a function."""
        self.p.fill(c)
        for x in c.supers:
            if c not in self.p.subs.setdefault(x.name, []):
                self.p.subs[x.name].append(c)
        base = list(self.scopes)
        for f in [f for f in self.u.funcs if f.cls is c and f.outer is None]:
            self.function(f, base + self.open_class_flat(c))
        for k in c.classes:
            self.inside(k)

    def open_class_flat(self, c):
        row = [Here(T(c.full, [T("#" + n) for n in c.tparams]), c.name, False, c)]
        if c.companion is not None:
            row.insert(0, Here(T(c.companion.full), "Companion", False, c.companion))
        return row

    def st(self, s, want=None, value=False):
        k = s.k
        if k == "Prop":
            return self.local_prop(s)
        if k in ("Fun", "Class"):
            return self.local(s)
        if k == "Alias":
            return UNIT
        if k == "Assign":
            return self.assign(s)
        if k == "For":
            t = self.ex(s.x)
            it = self.element(t)
            self.scopes.append({})
            for i, n in enumerate(s.names):
                v = Var(n.name, "local", self.type(n.type) or (self.part(it, i, n.of) if s.split and it is not None else it), n, self.u, self.func)
                v.loop = s
                n.var = v
                self.func.vars.append(v)
                self.scopes[-1][n.name] = v
            self.loop_writes(s)
            self.block(s.body)
            self.scopes.pop()
            s.t = UNIT
            return UNIT
        if k == "While":
            self.loop_writes(s)
            self.ex(s.cond)
            self.narrow.append({**self.narrow[-1], **self.learn(s.cond, True)})
            self.block(s.body)
            self.narrow.pop()
            s.t = NOTHING if s.cond.k == "Lit" and s.cond.value is True and not leaves(s) else UNIT
            if s.t is UNIT:
                self.narrow[-1].update(self.learn(s.cond, False) if not leaves(s) else {})
            return s.t
        if k == "Do":
            self.loop_writes(s)
            self.scopes.append({})
            for x in s.body.body:
                self.st(x)
            self.ex(s.cond)
            self.scopes.pop()
            s.t = UNIT
            return UNIT
        return self.ex(s, want, value)

    def loop_writes(self, s):
        """What the loop changes is not certain any more at its beginning."""
        got = self.narrow[-1]
        if got:
            stack = [s]
            names = set()
            while stack:
                n = stack.pop()
                if n.k == "Assign":
                    names.add(show(n.l))
                stack.extend(kids(n))
            for key in [k for k in got if k[1].split(".")[-1] in names or k[1] in names]:
                del got[key]

    def local_prop(self, d):
        want = self.type(d.type)
        d.vars = {}
        if d.names is None:
            v = Var(d.name, "local", want, d, self.u, self.func, None, d.kind == "var", d.init)
            v.lateinit, v.by = "lateinit" in d.mods, d.by
            d.vars[d.name] = v
        else:
            for n in d.names:
                v = Var(n.name, "local", None, n, self.u, self.func, None, d.kind == "var")
                n.var = v
                d.vars[n.name] = v
                v.of = d
        if d.by is not None:
            t = self.delegate(d.by, want)
            for v in d.vars.values():
                v.t = v.t or t
        t = None
        if d.init is not None:
            t = self.ex(d.init, want)
            if d.names is None:
                v = d.vars[d.name]
                if v.t is None:
                    v.t = t
                elif t is not None and not t.null and v.t.null:
                    self.narrow[-1][(id(v), d.name)] = v.t.but("")
            else:
                self.spread(d.names, t, d.vars)
        for v in d.vars.values():
            self.func.vars.append(v)
        self.scopes[-1].update(d.vars)
        for g in (d.getter, d.setter):
            if g is not None and getattr(g, "func", None) is not None:
                self.function(g.func, self.scopes)
        d.t = UNIT
        return NOTHING if t is NOTHING else UNIT

    def assign(self, s):
        l = s.l
        t = self.ex(l, None, write=s)
        lt = l.t
        r = self.ex(s.r, declared(l) or lt)
        v = var_of(l)
        if v is not None:
            v.writes.append(s)
        if s.op != "=" and lt is not None and lt.name not in RANK:
            got = self.find_member(lt, OPERATOR[s.op], True) or self.extension(lt, OPERATOR[s.op]) or self.find_member(lt, OPERATOR[s.op[0]], True) or self.extension(lt, OPERATOR[s.op[0]])
            if got:
                s.to, s.callee = got[0], path_of(got[0])
        if s.op == "=":
            key = key_of(l)
            for k in [k for k in self.narrow[-1] if key is not None and k[0] == key[0] and k[1].startswith(key[1] + ".")]:
                del self.narrow[-1][k]
            if key is not None:
                self.narrow[-1].pop(key, None)
                d = declared(l)
                if d is not None and d.null and r is not None and not r.null and stable(l):
                    self.narrow[-1][key] = d.but("")
        s.t = UNIT
        return NOTHING if r is NOTHING else (t and UNIT)

    # ---- expressions
    def ex(self, x, want=None, value=False, write=None):
        if x is None:
            return None
        fn = getattr(self, "x_" + x.k, None)
        if fn is None:
            for y in kids(x):
                self.ex(y)
            return None
        t = fn(x, want, write) if x.k in ("Name", "Sel", "Index") else fn(x, want)
        x.t = t
        return t

    def x_Lit(self, x, want):
        if x.kind == "null":
            return NULL
        if x.kind == "bool":
            return BOOL
        if x.kind == "chr":
            return CHAR
        if x.kind == "str":
            return STRING
        low = x.text.lower()
        if isinstance(x.value, float) or not low.startswith(("0x", "0b")) and (low.endswith("f") or "." in low or re.search(r"\de", low)):
            return FLOATT if low.endswith("f") else DOUBLE
        if low.endswith("ul"):
            return T("kotlin.ULong")
        if low.endswith("l"):
            return LONG
        if low.endswith("u"):
            return T("kotlin.UInt")
        if want is not None and want.name in INT:
            return want.but("")
        return INTT if x.value is None or -2 ** 31 <= x.value < 2 ** 32 and not (x.value >= 2 ** 31) else LONG

    def x_Str(self, x, want):
        for p in x.parts:
            self.ex(p)
        return STRING

    def x_Paren(self, x, want):
        return self.ex(x.x, want)

    def x_List(self, x, want):
        ts = [self.ex(i) for i in x.items]
        return T("kotlin.collections.List", [ts[0] if ts else None])

    def x_This(self, x, want):
        for s in reversed(self.scopes):
            if isinstance(s, Here) and not (s.cls is not None and s.cls.kind == "companion" and s.label == "Companion" and self.cls is not s.cls) and (not x.label or s.label == x.label) and not s.static:
                x.recv = s
                return self.narrowed(x, s.t)
        return None

    def x_Super1(self, x, want):
        c = self.cls
        if c is not None:
            self.p.fill(c)
            return next((s for s in c.supers if s.name not in ("kotlin.Enum",)), None)
        return None

    def narrowed(self, x, t):
        key = key_of(x)
        got = self.narrow[-1].get(key) if key is not None else None
        if got is None:
            return t
        if t is not None and got.name == t.name and not got.args and t.args:
            return t.but(got.null)
        return got

    def x_Name(self, x, want, write=None):
        n = x.name
        for s in reversed(self.scopes):
            if isinstance(s, dict):
                v = s.get(n)
                if v is not None:
                    return self.use(x, v, write)
                continue
            if s.t is None:
                continue
            got = self.member_value(s.t, n, s.static)
            if got is not None:
                x.recv = s
                return self.use(x, got, write, s.t)
        got = self.top_value(n)
        if got is not None:
            return self.use(x, got, write)
        for s in reversed(self.scopes):         # a property written for one of the types around
            if isinstance(s, Here) and s.t is not None and not s.static:
                e = self.extension(s.t, n, False)
                if e:
                    x.recv = s
                    return self.use(x, e[0], write, s.t)
        t = self.class_value(x, n)
        if t is None and n in self.u.imports:
            x.callee = self.u.imports[n]
        return t

    def class_value(self, x, name):
        """The name of a class used as a value: an object, a companion, or only the front part of a longer name."""
        full = self.p.resolve(name, self.u, self.cls)
        if full is None:
            return None
        x.names = full                  # a class, not a value
        c = self.p.classes.get(full)
        if full in self.p.aliases:
            t = self.p.type_of(N("TName", x.line, name=name, args=[], null=False), self.u, self.cls)
            if t is not None:
                full = x.names = t.name
                c = self.p.classes.get(full)
        if c is not None:
            if c.kind == "object":
                x.callee = full
                return T(full)
            if c.companion is not None:
                return T(c.companion.full)
            return None
        k = self.lib.cls(full)
        if k is not None and k.kind.startswith("object"):
            x.callee = full
            return T(full)
        b = self.lib.companion(full)
        return T(b.name) if b is not None else None

    def use(self, x, v, write, owner=None):
        if isinstance(v, Member):
            x.to, x.callee = v, v.path
            t = self.result(v, owner, []) if owner is not None else v.ret
            return self.narrowed(x, t)
        if isinstance(v, T):                    # a class member that is only known by its type
            return self.narrowed(x, v)
        x.var = v
        if v.kind == "prop" and v.t is None:
            self.declare_type(v)
        if v.func is not self.func and v.kind in ("local", "param"):
            v.captured = True
        if write is None or write.op != "=":
            v.reads.append(x)
        t = v.t
        if v.kind == "prop" and owner is not None and t is not None and v.cls is not None and v.cls.tparams:
            o = self.p.as_a(owner, v.cls.full)
            if o is not None and o.args:
                t = subst(t, {"#" + n: a for n, a in zip(v.cls.tparams, o.args) if a is not None})
        if write is not None and write.op == "=":
            return t
        return self.narrowed(x, t)

    def member_value(self, t, name, static=False):
        """A property of a type: of the project, of a library, or a getter of Java."""
        for s in self.p.chain(t):
            c = self.p.classes.get(s.name)
            if c is not None:
                self.p.fill(c)
                v = c.members.get(name)
                if v is not None and not static:
                    return v
                e = next((e for e in c.entries if e.name == name), None)
                if e is not None:
                    return T(c.full)
                if c.kind == "enum" and name == "entries":
                    return T("kotlin.enums.EnumEntries", [T(c.full)])
                continue
            k = self.lib.cls(s.name)
            if k is None:
                continue
            got = k.members.get(name)
            if got:
                for m in got:
                    if m.kind in "vdk":
                        return m
            if k.java and name[:1].islower() or name.startswith("is"):
                cap = name[0].upper() + name[1:]
                for g in ("get" + cap, name if name.startswith("is") else None):
                    for m in k.members.get(g, ()) if g else ():
                        if not m.params and m.kind != "s":
                            return m
        return None

    def static_value(self, full, name):
        """Class.name: a constant, an enum entry, an object, a member of the companion."""
        c = self.p.classes.get(full)
        if c is not None:
            self.p.fill(c)
            if any(e.name == name for e in c.entries):
                return T(c.full)
            if c.kind == "object":
                return self.member_value(T(full), name)
            if c.companion is not None:
                got = self.member_value(T(c.companion.full), name)
                if got is not None:
                    return got
            if c.kind == "enum" and name == "entries":
                return T("kotlin.enums.EnumEntries", [T(full)])
            return None
        for s in [T(full)] if self.lib.cls(full) is None else self.p.chain(T(full)):
            k = self.lib.cls(s.name)
            if k is None:
                continue
            if name in k.entries:
                return T(full)
            for m in k.members.get(name, ()):
                if m.kind in "k" or k.kind.startswith("object") and m.kind == "v":
                    return m
            comp = self.lib.companion(s.name)
            if comp is not None:
                for m in comp.members.get(name, ()):
                    if m.kind == "v":
                        return m
            if k.kind == "enum" and name == "entries":
                return T("kotlin.enums.EnumEntries", [T(full)])
        return None

    def top_value(self, name):
        """A property outside of classes that this file can see."""
        full = self.u.imports.get(name)
        if full is not None:
            got = self.p.props.get(full)
            if got:
                return got[0]
            pack, _, short = full.rpartition(".")
            for m in self.lib.tops.get(short, ()):
                if m.kind == "v" and m.path == full:
                    return m
            got = self.static_value(pack, short) if self.p.known(pack) else None
            if got is not None:
                return got
        pre = self.u.package + "." if self.u.package else ""
        got = self.p.props.get(pre + name)
        if got:
            return next((v for v in got if v.unit is self.u), got[0])
        for s in self.u.stars:
            got = self.p.props.get(s + "." + name)
            if got:
                return got[0]
            if self.p.known(s):
                v = self.static_value(s, name)
                if v is not None:
                    return v
        for m in self.lib.tops.get(name, ()):
            if m.kind == "v" and m.path.rpartition(".")[0] in (*DEFAULT, *self.u.stars):
                return m
        return None

    def x_Sel(self, x, want, write=None):
        if x.name == "":
            self.ex(x.x)
            return self.ex(x.fn)
        base = x.x
        t = self.ex(base)
        names = getattr(base, "names", None)
        if names is not None:                   # Class.x
            got = self.static_value(names, x.name)
            if got is None and names + "." + x.name in self.p.classes or names + "." + x.name in self.lib.classes:
                x.names = names + "." + x.name
                c = self.p.classes.get(x.names)
                k = self.lib.cls(x.names)
                if c is not None and c.kind == "object" or k is not None and k.kind.startswith("object"):
                    x.callee = x.names
                    return T(x.names)
                return None
            if got is not None:
                return self.use(x, got, write, T(names))
            if t is None:
                x.callee = names + "." + x.name
                if not self.p.known(names):
                    x.names = None if not x.name[:1].isupper() else names + "." + x.name
                return None
        if t is None and base.k in ("Name", "Sel") and base.var is None and base.recv is None and names is None:   # a package written out
            full = show(x)
            if self.p.known(full):
                x.names = full
                c = self.p.classes.get(full)
                if c is not None and c.kind == "object":
                    return T(full)
                return None
        if t is None:
            x.callee = "?." + x.name
            return None
        got = self.member_value(t, x.name)
        if got is None:
            e = self.extension(t, x.name, False)
            got = e[0] if e else None
        if got is None:
            x.callee = f"{t.name}.{x.name}"
            return None
        r = self.use(x, got, write, t)
        if x.safe and t.null == "?" and r is not None:
            r = r.but("?") if not (r.null == "" and key_of(x) in self.narrow[-1]) else r
        return r

    def x_Ref(self, x, want):
        t = self.ex(x.x) if x.x is not None else None
        if x.name == "class":
            c = getattr(x.x, "names", None)
            return T("kotlin.reflect.KClass", [T(c) if c else t])
        x.of = getattr(x.x, "names", None) or (t.name if t is not None else "")
        got = None
        if x.of:
            got = self.find_member(T(x.of) if t is None else t, x.name, True) or self.static_call(x.of, x.name) or self.extension(T(x.of) if t is None else t, x.name)
            if not got:
                v = self.member_value(T(x.of) if t is None else t, x.name)
                if isinstance(v, Var):
                    x.var = v
                    v.reads.append(x)
                    return T("fun", (), "", None, [T(x.of)] if t is None else [], self.declare_type(v))
        else:
            got = self.visible(x.name)
            if not got:
                full = self.p.resolve(x.name, self.u, self.cls)
                if full is not None:
                    x.callee = full + ".new"
                    return T("fun", (), "", None, want.params if want is not None and want.name == "fun" else [], T(full))
        if got:
            x.to, x.callee = got[0], path_of(got[0])
            f = got[0]
            if hasattr(f, "scope"):
                self.p.used.setdefault(f, []).append(x)
                self.on_demand(f)
                ps = [self.p.type_of(p.type, f.unit, f.cls, self.tparams_of(f)) for p in f.params]
                r = getattr(f, "ret_t", None)
            else:
                ps, r = [p[1] for p in f.params], f.ret
            if x.of and t is None:
                ps = [T(x.of)] + ps
            return T("fun", (), "", None, ps, r)
        return None

    def x_Is(self, x, want):
        self.ex(x.x)
        x.type.t = self.type(x.type)
        return BOOL

    def x_As(self, x, want):
        self.ex(x.x)
        t = self.type(x.type)
        x.type.t = t
        key = key_of(x.x)
        if key is not None and not x.safe and t is not None:
            self.narrow[-1][key] = t
        return t.but("?") if t is not None and x.safe else t

    def x_Unary(self, x, want):
        t = self.ex(x.x, want if x.op in "+-" else None)
        if x.op == "!":
            return BOOL
        if x.op in ("++", "--"):
            self.wrote(x)
            return t
        if t is not None and t.name not in RANK:
            got = self.find_member(t, "unaryMinus" if x.op == "-" else "unaryPlus", True) or self.extension(t, "unaryMinus" if x.op == "-" else "unaryPlus")
            return self.result(got[0], t, []) if got else None
        return INTT if t is not None and t.name in ("kotlin.Byte", "kotlin.Short") and x.x.k != "Lit" else t

    def wrote(self, x):
        v = var_of(x.x)
        if v is not None:
            v.writes.append(x)

    def x_Post(self, x, want):
        t = self.ex(x.x)
        self.wrote(x)
        return t

    def x_Sure(self, x, want):
        t = self.ex(x.x)
        x.was = t
        if t is None:
            return None
        key = key_of(x.x)
        if key is not None and stable(x.x):
            self.narrow[-1][key] = t.but("")
        return t.but("")

    def x_Binary(self, x, want):
        op = x.op
        if op in ("&&", "||"):
            self.ex(x.l)
            self.narrow.append({**self.narrow[-1], **self.learn(x.l, op == "&&")})
            self.ex(x.r)
            self.narrow.pop()
            return BOOL
        if op == "?:":
            a = self.ex(x.l, want.but("?") if want is not None else None)
            b = self.ex(x.r, want or (a.but("") if a is not None else None))
            if b is not None and b.name == "kotlin.Nothing" and not b.null:
                key = key_of(x.l)
                if key is not None and a is not None and stable(x.l):
                    self.narrow[-1][key] = a.but("")
                for kk, vv in self.after_elvis(x.l).items():
                    self.narrow[-1][kk] = vv
                return a.but("") if a is not None else None
            return join(self.p, a.but("") if a is not None else None, b)
        l = self.ex(x.l, want if op in "+-*/%" and want is not None and want.name in RANK else None)
        if op in ("in", "!in") or op in ("==", "!=", "===", "!==", "<", ">", "<=", ">="):
            r = self.ex(x.r, l if x.r.k == "Lit" else None)
            if op in ("in", "!in") and r is not None:
                got = self.find_member(r, "contains", True) or self.extension(r, "contains")
                if got:
                    x.to, x.callee = got[0], path_of(got[0])
                    self.note(got[0], x)
            if x.l.k == "Lit" and x.l.kind == "num" and r is not None and r.name in INT:
                x.l.t = r.but("")
            return BOOL
        r = self.ex(x.r, want if want is not None and want.name in RANK else None)
        if l is None:
            return None
        if op in ("..", "..<"):
            if l.name in ("kotlin.Int", "kotlin.Short", "kotlin.Byte"):
                return T("kotlin.ranges.LongRange" if r is not None and r.name == "kotlin.Long" else "kotlin.ranges.IntRange")
            if l.name == "kotlin.Long":
                return T("kotlin.ranges.LongRange")
            if l.name == "kotlin.Char":
                return T("kotlin.ranges.CharRange")
            return T("kotlin.ranges.ClosedRange", [l])
        if l.name == "kotlin.String" and op == "+":
            return STRING
        if l.name in RANK and r is not None and r.name in RANK:
            return max((l, r, INTT), key=lambda t: RANK[t.name]).but("")
        got = self.pick(self.find_member(l, OPERATOR[op], True) or self.extension(l, OPERATOR[op]), [(None, r)], l)
        if got is not None:
            x.to, x.callee = got, path_of(got)
            self.note(got, x)
            return close(self.result(got, l, [("", r)]))
        if l.name in INT and r is not None:
            return l
        return None

    def after_elvis(self, x):
        """a?.b ?: return makes a certain too."""
        out = {}
        while x.k in ("Sel", "Call", "Paren"):
            if x.k == "Sel" and x.safe:
                key = key_of(x.x)
                if key is not None and x.x.t is not None and stable(x.x):
                    out[key] = x.x.t.but("")
            x = x.fn if x.k == "Call" else x.x
        return out

    def x_Infix(self, x, want):
        l = self.ex(x.l)
        r = self.ex(x.r)
        if l is not None and l.name in INT and x.name in ("shl", "shr", "ushr", "and", "or", "xor"):
            x.callee = f"{l.name}.{x.name}"
            return l
        if x.name == "to" and l is not None and not self.find_member(l, "to", True):
            x.callee = "kotlin.to"
            return T("kotlin.Pair", [l, r])
        got = self.find_member(l, x.name, True) or self.extension(l, x.name) if l is not None else []
        if not got:
            for s in reversed(self.scopes):
                if isinstance(s, Here) and s.t is not None and not s.static:
                    c = self.p.classes.get(s.t.name)
                    mine = [f for f in c.funcs if f.name == x.name and f.recv_type is not None] if c is not None else []
                    if mine:
                        got = mine
                        break
        f = self.pick(got, [(None, r)], l)
        if f is None:
            x.callee = "?." + x.name
            return None
        x.to, x.callee = f, path_of(f)
        self.note(f, x)
        return close(self.result(f, l, [("", r)]))

    def x_Index(self, x, want, write=None):
        t = self.ex(x.x)
        its = [self.ex(i) for i in x.idx]
        if t is None:
            return None
        key = key_of(x)
        name = "set" if write is not None and write.op == "=" else "get"
        if name == "set":
            s = self.p.as_a(t, "kotlin.collections.MutableMap")
            x.callee = f"{t.name}.set"
            if s is not None and len(s.args) > 1:
                return s.args[1]
            got = self.find_member(t, "set", True) or self.extension(t, "set")
            if got:
                f = got[0]
                x.to, x.callee = f, path_of(f)
                self.note(f, x)
        if t.name in ARRAYS:
            x.callee = x.callee or f"{t.name}.get"
            return T(ARRAYS[t.name])
        if t.name == "kotlin.Array":
            x.callee = x.callee or "kotlin.Array.get"
            return t.args[0] if t.args else None
        s = self.p.as_a(t, "kotlin.collections.Map")
        if s is not None:
            x.callee = x.callee or "kotlin.collections.Map.get"
            r = s.args[1] if len(s.args) > 1 else None
            return r.but("?") if r is not None and name == "get" and not (key in self.narrow[-1]) else r
        got = self.find_member(t, "get", True) or self.extension(t, "get")
        f = self.pick(got, [(None, i) for i in its], t)
        if f is None:
            x.callee = x.callee or f"{t.name}.{name}"
            return None
        if name == "get":
            x.to, x.callee = f, path_of(f)
            self.note(f, x)
        return close(self.result(f, t, [("", i) for i in its]))

    def x_If(self, x, want):
        self.ex(x.cond)
        base = dict(self.narrow[-1])
        self.narrow.append({**base, **self.learn(x.cond, True)})
        a = self.block(x.then, want, value=True)
        na = self.narrow.pop()
        self.narrow.append({**base, **self.learn(x.cond, False)})
        b = self.block(x.els, want, value=True) if x.els is not None else UNIT
        nb = self.narrow.pop()
        self.meet(base, [(na, x.then)] + [(nb, x.els)], x)
        ea, eb = x.then.ends, x.els is not None and x.els.ends
        if ea and eb:
            return NOTHING
        if x.els is None:
            return UNIT
        return b if ea else a if eb else join(self.p, a, b)

    def meet(self, base, ways, x):
        """What is still certain behind the branches."""
        open_ways = [w for w, b in ways if b is None or not getattr(b, "ends", False)]
        now = self.narrow[-1]
        now.clear()
        changed = {show(n.l) for _, b in ways if b is not None for n in below(b) if n.k == "Assign"}
        if len(open_ways) == 1:
            now.update({k: v for k, v in open_ways[0].items() if not (k[1] in changed and k not in open_ways[0])})
        elif open_ways:
            first = open_ways[0]
            now.update({k: v for k, v in first.items() if all(k in w and w[k].name == v.name and w[k].null == v.null for w in open_ways[1:]) and k[1] not in changed})
        else:
            now.update(base)

    def x_When(self, x, want):
        st = self.ex(x.subject) if x.subject is not None else None
        self.scopes.append({})
        subject = x.subject
        if x.var_ is not None:
            v = Var(x.var_.name, "local", self.type(x.var_.type) or st, x.var_, self.u, self.func, init=x.subject)
            x.var_.var = v
            self.func.vars.append(v)
            self.scopes[-1][v.name] = v
        base = dict(self.narrow[-1])
        now = dict(base)
        ts, ways = [], []
        for c in x.cases:
            yes, no = {}, {}
            for i, q in enumerate(c.conds or ()):
                if q.k == "InTest":
                    self.ex(q.x)
                elif q.k == "IsTest":
                    q.type.t = self.type(q.type)
                    keys = [key_of(subject)] if subject is not None else []
                    if x.var_ is not None:
                        keys = [(id(x.var_.var), x.var_.name)] + ([key_of(subject)] if subject is not None else [])
                    for key in keys:
                        if key is None:
                            continue
                        if q.type.t is not None:
                            if not q.neg and len(c.conds) == 1:
                                yes[key] = q.type.t
                            elif q.neg:
                                no[key] = q.type.t
                        if not q.neg and len(c.conds) > 1 and st is not None:
                            yes[key] = st.but("")
                else:
                    self.narrow.append(dict(now))
                    self.ex(q, st if q.k == "Lit" else None)
                    if subject is None and len(c.conds) == 1:
                        yes, no = self.learn(q, True), self.learn(q, False)
                    elif q.k == "Lit" and q.kind == "null" and len(c.conds) == 1 and st is not None:
                        for key in [key_of(subject)] + ([(id(x.var_.var), x.var_.name)] if x.var_ is not None else []):
                            if key is not None:
                                no[key] = st.but("")
                    self.narrow.pop()
            self.narrow.append({**now, **yes})
            if c.guard is not None:
                self.ex(c.guard)
                self.narrow[-1].update(self.learn(c.guard, True))
                no = {}
            t = self.block(c.body, want, value=True)
            ways.append((self.narrow.pop(), c.body))
            if not c.body.ends:
                ts.append(t)
            now.update(no)
        full = any(c.conds is None and c.guard is None for c in x.cases)
        x.full = full
        self.scopes.pop()
        self.meet(base, ways + ([] if full else [(now, None)]), x)
        if full and not ts:
            return NOTHING
        out = ts[0] if ts else UNIT
        for t in ts[1:]:
            out = join(self.p, out, t)
        return out

    def x_Try(self, x, want):
        base = dict(self.narrow[-1])
        t = self.block(x.body, want, value=True)
        ends = [x.body.ends]
        for c in x.catches:
            c.type.t = self.type(c.type)
            v = Var(c.name, "catch", c.type.t, c, self.u, self.func)
            c.var = v
            self.func.vars.append(v)
            self.scopes.append({c.name: v})
            self.narrow[-1].clear()
            self.narrow[-1].update(base)
            b = self.block(c.body, want, value=True)
            self.scopes.pop()
            ends.append(c.body.ends)
            if not c.body.ends:
                t = b if x.body.ends and t is NOTHING else join(self.p, t, b)
        if x.fin is not None:
            self.block(x.fin)
        if x.catches and not all(ends[1:]):
            self.narrow[-1].clear()
            self.narrow[-1].update(base)
        return NOTHING if all(ends) else t

    def x_Throw(self, x, want):
        self.ex(x.x)
        return NOTHING

    def x_Return(self, x, want):
        if x.x is not None:
            f = self.func
            if not getattr(x, "made", False):
                while f is not None and f.kind == "lambda" and f.node.k == "Lambda" and not (x.label and (x.label == f.node.label or x.label == getattr(f, "called", ""))):
                    f = f.outer
            t = self.ex(x.x, getattr(f, "ret_t", None) if f is not None else want)
            if f is not None and f.node.k == "Lambda":
                f.__dict__.setdefault("outs", []).append(t)
            if getattr(x, "made", False):
                return NOTHING
        return NOTHING

    def x_Branch(self, x, want):
        return NOTHING

    def x_Block(self, x, want):
        return self.block(x, want, value=True)

    def x_Object(self, x, want):
        c = x.info
        self.scopes.append({})
        c.full = f"{self.u.package}.{self.func.scope if self.func else ''}.object@{c.line}"
        self.p.classes[c.full] = c
        self.inside(c)
        self.scopes.pop()
        return T(c.full)

    def x_FunLit(self, x, want):
        f = x.func
        for p, w in zip(f.params, want.params if want is not None and want.name == "fun" else ()):
            if p.type is None and w is not None:
                p.given = w
        f.recv_type = x.recv_type
        self.function(f, self.scopes)
        ps = [p.var.t if p.var is not None else None for p in f.params]
        return T("fun", (), "", getattr(f, "recv_t", None), ps, f.ret_t)

    def x_Lambda(self, x, want):
        """{ a, b -> ... } with what the called function expects."""
        f = x.func
        if want is not None and want.name != "fun":
            want = self.sam(want)
        keep = self.func
        self.func = f
        f.state = 1
        f.tnames = self.tparams_of(f)
        f.want = want
        if want is not None and want.suspend:
            f.suspend = True
        if want is not None and want.recv is not None:
            f.recv_t = want.recv
            f.here = Here(close(want.recv) if open_(want.recv) else want.recv, x.label or getattr(f, "called", ""))
            self.scopes.append(f.here)
        table, ps = {}, list(want.params) if want is not None else []
        for i, p in enumerate(x.params):
            w = ps[i] if i < len(ps) else None
            t = self.type(p.type) if p.type is not None else close(w)
            if p.names is not None:
                for j, n in enumerate(p.names):
                    v = Var(n.name, "local", self.type(n.type) or (self.part(t, j, n.of) if t is not None else None), n, self.u, f)
                    n.var = v
                    v.of = p
                    f.vars.append(v)
                    table[n.name] = v
                continue
            v = Var(p.name, "param", t, p, self.u, f)
            v.param = p
            p.var = v
            f.vars.append(v)
            table[p.name] = v
        if not x.arrow and (want is None or len(ps) == 1):
            v = Var("it", "param", close(ps[0]) if ps else None, x, self.u, f)
            f.it = v
            table["it"] = v
        self.scopes.append(table)
        self.narrow.append(dict(self.narrow[-1]))
        r = want.ret if want is not None else None
        t = self.block(x.body, None if r is None or open_(r) else r, value=True)
        self.narrow.pop()
        self.scopes.pop()
        if want is not None and want.recv is not None:
            self.scopes.pop()
        for o in getattr(f, "outs", ()):
            t = join(self.p, t, o) if not (t is NOTHING) else o
        f.ret_t = t
        f.state = 2
        self.func = keep
        return T("fun", (), "", want.recv if want is not None else None, [v.t for v in table.values()] if x.params else ps, t, f.suspend)

    def sam(self, t):
        """The function type of an interface with one function: Runnable, View.OnClickListener."""
        if t.name == "fun":
            return t
        c = self.p.classes.get(t.name)
        if c is not None:
            if c.kind == "interface":
                fs = [f for f in c.funcs if f.kind == "fun" and f.body is None]
                if len(fs) == 1:
                    f = fs[0]
                    return T("fun", (), "", None, [self.p.type_of(p.type, f.unit, c) for p in f.params], self.p.type_of(f.node.ret, f.unit, c) or UNIT, f.suspend)
            return None
        k = self.lib.cls(t.name)
        if k is None or not (k.kind == "sam" or k.kind.startswith("interface")):
            return None
        for s in self.p.chain(t):
            k = self.lib.cls(s.name)
            if k is None:
                return None
            ab = [m for ms in k.members.values() for m in ms if m.abstract]
            if len(ab) >= 1 and (k.kind == "sam" or "fun" in k.kind.split() or len(ab) == 1):
                m = ab[0]
                tab = {"#" + n: a for n, a in zip(k.tparams, s.args) if a is not None}
                return T("fun", (), "", None, [subst(p[1], tab) for p in m.params], subst(m.ret, tab), m.suspend)
        return None

    # ---- calls
    def visible(self, name, x=None):
        """Functions outside of classes that this file can see by this name."""
        key = name
        if key in self.imported:
            return self.imported[key]
        out = []
        full = self.u.imports.get(name)
        pre = self.u.package + "." if self.u.package else ""
        if full is not None:
            out += self.p.funcs.get(full, ())
            pack, _, short = full.rpartition(".")
            out += [m for m in self.lib.tops.get(short, ()) if m.kind != "v" and m.path == full]
            if not out and self.p.known(pack):
                out += self.static_call(pack, short)
        if not out:
            out += self.p.funcs.get(pre + name, ())
        if not out:
            for s in self.u.stars:
                out += self.p.funcs.get(s + "." + name, ())
        if not out:
            stars = (*DEFAULT, *self.u.stars)
            out += [m for m in self.lib.tops.get(name, ()) if m.kind != "v" and m.path.rpartition(".")[0] in stars]
        self.imported[key] = out
        return out

    def find_member(self, t, name, call):
        """Functions with this name in a type and its parents."""
        if t is None:
            return []
        out = []
        for s in self.p.chain(t):
            c = self.p.classes.get(s.name)
            if c is not None:
                self.p.fill(c)
                out += c.funs.get(name, ())
                continue
            k = self.lib.cls(s.name)
            if k is not None:
                got = [m for m in k.members.get(name, ()) if m.kind in "fam"]
                if out and any(not isinstance(o, Member) for o in out) and got:
                    continue
                out += got
        return out

    def extension(self, t, name, call=True):
        """Functions or properties written for this type somewhere else."""
        if t is None:
            return []
        out = []
        stars, full, pre = self.u.stars, self.u.imports.get(name), self.u.package
        if call:
            for f in self.p.exts.get(name, ()):
                if f.cls is not None and not any(isinstance(s, Here) and s.t is not None and self.p.is_a(s.t, f.cls.full) for s in self.scopes):
                    if full != f.cls.full + "." + name:
                        continue
                elif f.cls is None and not (f.unit.package == pre or full == (f.unit.package + "." if f.unit.package else "") + name or f.unit.package in stars):
                    continue
                r = self.p.type_of(f.recv_type, f.unit, f.cls, tuple(n for n, _ in f.node.tparams))
                if r is None or self.fits(t, r):
                    out.append(f)
        else:
            for v in self.p.extprops.get(name, ()):
                if v.cls is None and not (v.unit.package == pre or full == (v.unit.package + "." if v.unit.package else "") + name or v.unit.package in stars):
                    continue
                r = self.p.type_of(v.node.recv_type, v.unit, v.cls, tuple(n for n, _ in v.node.tparams))
                if r is None or self.fits(t, r):
                    out.append(v)
        if out:
            return out
        for m in self.lib.exts.get(name, ()):
            if (m.kind == "v") == call:
                continue
            pack = m.path.rpartition(".")[0]
            if full != m.path and pack not in DEFAULT and pack not in stars:
                continue
            if self.fits(t, m.recv):
                out.append(m)
        if len(out) > 1:                        # the one for the nearest type first
            order = [s.name for s in self.p.chain(t)]
            out.sort(key=lambda m: order.index(m.recv.name) if m.recv.name in order else 99)
            near = out[0].recv.name
            out = [m for m in out if m.recv.name == near]
        return out

    def fits(self, t, want):
        """Can a value of type t stand where want is asked for?"""
        if want is None or t is None or want.name[0] == "#" or t.name[0] == "#":
            return True
        if want.name == "fun" or t.name == "fun":
            return want.name == t.name or want.name == "kotlin.Any" or t.name == "fun" and (self.sam(want) is not None or want.name.startswith("kotlin.reflect"))
        if t.name == "kotlin.Nothing" or want.name == "kotlin.Any":
            return True
        if want.name == "kotlin.Array" and t.name in ARRAYS:
            return True
        if self.p.is_a(t, want.name):
            if want.name in ("kotlin.collections.Iterable", "kotlin.collections.List", "kotlin.collections.Collection", "kotlin.Array") and want.args and t.args:
                a, b = t.args[0], want.args[0]
                if a is not None and b is not None and b.name[0] != "#" and b.name in RANK and a.name != b.name:
                    return False
            return True
        return not self.p.complete(t) and t.name not in RANK and t.name != "kotlin.String"

    def pick(self, got, args, recv=None, x=None):
        """The best of several functions with the same name. args: (name, type or None)."""
        if not got:
            return None
        if len(got) == 1:
            return got[0]
        best, top = None, -10 ** 6
        for f in got:
            ps = self.params(f)
            score = 0
            n = len(args)
            va = any(p[2] for p in ps)
            need = sum(1 for p in ps if not p[2] and not p[3])
            if n > len(ps) and not va:
                score -= 100 * (n - len(ps))
            if n < need:
                score -= 60 * (need - n)
            for i, a in enumerate(args):
                name, t = a[0], a[1]
                q = None
                if name:
                    q = next((p for p in ps if p[0] == name), None)
                    if q is None and any(p[0] for p in ps):
                        score -= 50
                elif len(a) > 2 and a[2]:               # { ... } behind the brackets
                    q = ps[-1] if ps else None
                    if q is not None and q[1] is not None and not (q[1].name == "fun" or q[1].name[0] == "#" or self.sam(q[1])):
                        score -= 80
                    elif q is not None and q[1] is not None and q[1].name == "fun" and len(a) > 3 and a[3] is not None and a[3] != len(q[1].params):
                        score -= 20
                    elif q is not None and q[1] is not None and q[1].name != "fun" and q[1].name[0] != "#":
                        w = self.sam(q[1])
                        score += 4 if len(a) <= 3 or a[3] is None or a[3] == len(w.params) else -20
                elif i < len(ps):
                    q = ps[i]
                elif va:
                    q = next(p for p in ps if p[2])
                if q is not None and q[1] is not None and t is not None:
                    if t.name == q[1].name:
                        score += 3
                    elif not self.fits(t, q[1]):
                        score -= 40
                    elif q[1].name == "kotlin.Any" or q[1].name[0] == "#":
                        score += 0
                    else:
                        score += 1
            if hasattr(f, "scope") and f.cls is not None and best is not None and score == top:
                continue
            if score > top:
                best, top = f, score
        return best

    def params(self, f):
        """(name, type, vararg, has a default value) for each parameter."""
        if isinstance(f, Member):
            return f.params
        got = getattr(f, "ptypes", None)
        if got is None:
            tp = self.tparams_of(f)
            got = f.ptypes = tuple((p.name, self.p.type_of(p.type, f.unit, f.cls, tp), "vararg" in p.mods, p.default is not None or "vararg" in p.mods) for p in f.params)
        return got

    def static_call(self, full, name):
        """Class.name(...): static functions of Java, functions of the companion or of an object."""
        out = []
        c = self.p.classes.get(full)
        if c is not None:
            self.p.fill(c)
            if c.kind == "object":
                return self.find_member(T(full), name, True)
            if c.companion is not None:
                out += self.find_member(T(c.companion.full), name, True)
            if c.kind == "enum" and name in ("valueOf", "values"):
                m = Member()
                m.kind, m.name, m.tparams, m.recv, m.suspend, m.inline, m.infix, m.mut, m.owner, m.java, m.static, m.const, m.abstract = "s", name, [], None, False, False, False, False, None, False, True, None, False
                m.params = (("value", STRING, False, False),) if name == "valueOf" else ()
                m.ret = T(full) if name == "valueOf" else T("kotlin.Array", [T(full)])
                m.path = "enum." + name
                out.append(m)
            return out
        for s in self.p.chain(T(full)):
            k = self.lib.cls(s.name)
            if k is None:
                continue
            out += [m for m in k.members.get(name, ()) if m.static or k.kind.startswith("object")]
            b = self.lib.companion(s.name)
            if b is not None:
                for q in self.p.chain(T(b.name)):
                    q = self.lib.cls(q.name)
                    if q is not None:
                        out += [m for m in q.members.get(name, ()) if m.kind in "fam"]
            if out:
                break
        return out

    def ctors(self, full):
        """The ways to make an object of a class."""
        c = self.p.classes.get(full)
        if c is not None:
            self.p.fill(c)
            out = [f for f in c.funcs if f.kind == "ctor"]
            if c.node.params is not None or not out:
                f = c.primary
                if not hasattr(f, "ptypes"):
                    f.ptypes = tuple((p.name, self.p.type_of(p.type, c.unit, c), "vararg" in p.mods, p.default is not None or "vararg" in p.mods) for p in c.node.params or ())
                out.append(f)
            return out
        k = self.lib.cls(full)
        return list(k.ctors) if k is not None else []

    def x_Call(self, x, want):
        fn = x.fn
        while fn.k == "Paren":
            fn = fn.x
        for a in x.targs:
            a.t = self.type(a)
        given = []                              # what the arguments are; functions wait until the called function is known
        for a in x.args:
            if a.x.k in ("Lambda", "FunLit", "Ref"):
                given.append((a.name, None, a.behind, len(a.x.params) if a.x.k == "Lambda" and a.x.arrow else None))
            else:
                given.append((a.name, self.ex(a.x), False, None))
        recv, got, made, fv, safe = None, [], "", None, False
        if fn.k == "Name":
            recv, got, made, fv = self.by_name(fn, given)
        elif fn.k == "Sel" and fn.name:
            t = self.ex(fn.x)
            safe = fn.safe and t is not None and t.null == "?"
            names = getattr(fn.x, "names", None)
            if names is not None:
                got = self.static_call(names, fn.name)
                if not got:
                    inner = names + "." + fn.name
                    if self.p.known(inner) or not self.p.known(names) and fn.name[:1].isupper():
                        made = inner
                    elif t is not None:
                        got = self.find_member(t, fn.name, True) or self.extension(t, fn.name)
                        recv = t
                    elif self.p.classes.get(names) is not None and self.p.classes[names].companion is None:
                        got = self.extension(T(names), fn.name)
                    if not got and not made:
                        got = self.extension(T(names + ".Companion"), fn.name)
                        recv = None
                    if not got and not made:
                        x.callee = f"{names}.{fn.name}"
                else:
                    recv = t if t is not None else None
            elif t is None and fn.x.var is None and fn.x.recv is None and fn.x.k in ("Name", "Sel"):
                full = show(fn)
                if self.p.known(full):
                    made = full
                elif full in self.p.funcs:
                    got = self.p.funcs[full]
                else:
                    pack, _, short = full.rpartition(".")
                    got = [m for m in self.lib.tops.get(short, ()) if m.path == full]
            else:
                recv = t
                if t is not None:
                    got = self.find_member(t, fn.name, True)
                    sc = self.good(got, given)
                    if not sc:
                        ext = self.extension(t, fn.name)
                        got = ext or got
                    c = self.p.classes.get(t.name)
                    if not got and c is not None and "data" in c.mods and fn.name == "copy":
                        self.finish(x, None, given, {}, None)
                        x.callee, x.copies = c.full + ".copy", c
                        return t.but("?") if safe else t.but("")
                    if not got:
                        v = self.member_value(t, fn.name)
                        if v is not None and not isinstance(v, T):
                            vt = self.use(fn, v, None, t)
                            if vt is not None and vt.name == "fun":
                                fv = vt
                            elif vt is not None:
                                got, recv = self.find_member(vt, "invoke", True) or self.extension(vt, "invoke"), vt
                if t is None and fn.name not in self.p.exts:
                    got = [m for m in self.lib.exts.get(fn.name, ()) if m.kind != "v" and m.path.rpartition(".")[0] in DEFAULT and m.recv.name in ("#T", "kotlin.collections.Iterable", "kotlin.collections.Collection", "kotlin.collections.List")]
                    if got:
                        x.guess = True
        elif fn.k == "Super1":
            pass
        else:
            t = self.ex(fn)
            if t is not None and t.name == "fun":
                fv = t
            elif t is not None:
                got, recv = self.find_member(t, "invoke", True), t
        if made:
            t = None
            if made in self.p.aliases or made in self.lib.aliases:
                t = self.p.type_of(N("TName", x.line, name=show(fn), args=[], null=False), self.u, self.cls)
                if t is not None:
                    made = t.name
            x.made, x.callee = made, made + ".new"
            got = self.ctors(made)
            f = self.pick(got, given)
            x.to = f
            c = self.p.classes.get(made)
            k = self.lib.cls(made) if c is None else None
            tps = c.tparams if c is not None else k.tparams if k is not None else []
            tab = {}
            if x.targs:
                tab = {"#" + n: a.t for n, a in zip(tps, x.targs) if a.t is not None}
            elif want is not None and want.name == made and want.args:
                tab = {"#" + n: a for n, a in zip(tps, want.args) if a is not None and not open_(a)}
            one = T(made, [tab.get("#" + n) for n in tps])
            fv = T("fun", (), "", None, [one], one) if f is None and len(x.args) == 1 and x.args[0].x.k in ("Lambda", "FunLit", "Ref") and self.sam(one) is not None else None      # Runnable { ... }
            self.finish(x, f, given, tab, None, fv)
            if f is not None:
                self.note(f, x)
            return T(made, [tab.get("#" + n) for n in tps]) if tps else T(made)
        if fv is not None:
            x.callee = "invoke"
            fn.t = fv
            self.finish(x, None, given, {}, None, fv)
            r = close(fv.ret)
            return r.but("?") if r is not None and fn.k == "Sel" and fn.safe else r
        f = self.pick(got, given, recv, x)
        if f is None:
            self.finish(x, None, given, {}, None)
            if not x.callee:
                x.callee = self.guess(fn, recv)
            return None
        x.to, x.callee = f, path_of(f)
        self.note(f, x)
        tab = self.tables(f, recv)
        if x.copies is not None:
            tab = {}
        if x.targs:
            names = [n for n, _ in f.node.tparams] if not isinstance(f, Member) else f.tparams
            tab.update({"#" + n: a.t for n, a in zip(names, x.targs) if a.t is not None})
        self.finish(x, f, given, tab, want)
        x.tab = tab
        if isinstance(f, Member):
            r = f.ret
            if f.name in ("fromJson", "readValue", "convertValue", "decodeFromString", "getObject") and r is not None and open_(r):
                for a in x.args:
                    if a.x.t is not None and a.x.t.name in ("java.lang.Class", "kotlin.reflect.KClass") and a.x.t.args and a.x.t.args[0] is not None:
                        tab.setdefault(r.name, a.x.t.args[0])
        else:
            self.on_demand(f)
            r = getattr(f, "ret_t", None)
            if r is None and getattr(f.node, "ret", None) is not None:
                r = self.p.type_of(f.node.ret, f.unit, f.cls, self.tparams_of(f))
        if r is not None and open_(r) and want is not None and r.name[0] == "#" and r.name not in tab:
            tab[r.name] = want.but("") if not r.null else want
        r = close(subst(r, tab))
        if r is not None and r.name == "kotlin.Nothing" and r.null == "" and isinstance(f, Member) and f.ret is not None and f.ret.name[0] == "#":
            return NOTHING
        return r.but("?") if r is not None and safe and r is not NOTHING else r

    def guess(self, fn, recv):
        """A name for a function that is not known."""
        if fn.k == "Name":
            return self.u.imports.get(fn.name) or "?." + fn.name
        if fn.k == "Sel":
            if recv is not None:
                return f"{recv.name}.{fn.name}"
            if fn.x.callee and not fn.x.callee.startswith("?"):
                return f"{fn.x.callee}.{fn.name}"
            return "?." + fn.name
        return "?"

    def note(self, f, x):
        if hasattr(f, "scope"):
            self.p.used.setdefault(f, []).append(x)

    def good(self, got, given):
        """One of them takes this many values."""
        n = len(given)
        for f in got:
            ps = self.params(f)
            if n <= len(ps) or any(p[2] for p in ps):
                if n >= sum(1 for p in ps if not p[2] and not p[3]):
                    return True
        return False

    def by_name(self, fn, given):
        """name(...): (receiver, functions, class to make, type of a function value)"""
        n = fn.name
        for s in reversed(self.scopes):
            if isinstance(s, dict):
                v = s.get(n)
                if v is not None:
                    if v.kind == "localfun":
                        fn.var = v
                        self.function(v.to, self.scopes) if not getattr(v.to, "state", 0) else None
                        return None, [v.to], "", None
                    t = self.ex(fn)
                    if t is not None and t.name == "fun":
                        return None, [], "", t
                    if t is not None:
                        got = self.find_member(t, "invoke", True) or self.extension(t, "invoke")
                        if got:
                            return t, got, "", None
                continue
            if s.t is None:
                continue
            got = self.find_member(s.t, n, True) if not s.static else []
            if not got and s.cls is not None and s.static and s.cls.kind == "object":
                got = self.find_member(s.t, n, True)
            if got:
                fn.recv = s
                return s.t, got, "", None
            v = self.member_value(s.t, n, s.static)
            if v is not None and not isinstance(v, T):
                t = self.use(fn, v, None, s.t)
                fn.recv = s
                fn.t = t
                if t is not None and t.name == "fun":
                    return s.t, [], "", t
                if t is not None:
                    got = self.find_member(t, "invoke", True) or self.extension(t, "invoke")
                    if got:
                        return t, got, "", None
            if not s.static:
                got = self.extension(s.t, n)
                if got:
                    fn.recv = s
                    return s.t, got, "", None
        full = self.p.resolve(n, self.u, self.cls)
        got = self.visible(n)
        if full is not None and self.p.known(full) and not (got and not n[:1].isupper()):
            c = self.p.classes.get(full)
            if not (got and (c is None and self.lib.cls(full) is not None and self.lib.cls(full).kind in ("interface",) or c is not None and c.kind in ("interface", "object"))):
                fn.names = full
                if c is not None and c.kind in ("interface", "object") or c is not None and c.companion is not None and not self.good(self.ctors(full), given):
                    t = T(full if c.kind == "object" else c.companion.full) if c.kind == "object" or c.companion is not None else None
                    if t is not None:
                        inv = self.find_member(t, "invoke", True)
                        if inv:
                            return t, inv, "", None
                return None, [], full, None
        if got:
            return None, got, "", None
        v = self.top_value(n)
        if v is not None and not isinstance(v, T):
            t = self.use(fn, v, None)
            fn.t = t
            if t is not None and t.name == "fun":
                return None, [], "", t
            if t is not None:
                return t, self.find_member(t, "invoke", True) or self.extension(t, "invoke"), "", None
        if full is not None and n[:1].isupper():
            fn.names = full
            return None, [], full, None
        return None, [], "", None

    def tables(self, f, recv):
        """Type parameters that the receiver settles."""
        tab = {}
        if recv is None:
            return tab
        if isinstance(f, Member):
            if f.recv is not None:
                self.unify(f.recv, recv, tab)
            elif f.owner is not None and f.owner.tparams:
                o = self.p.as_a(recv, f.owner.name)
                if o is not None:
                    tab.update({"#" + n: a for n, a in zip(f.owner.tparams, o.args) if a is not None})
        elif f.recv_type is not None:
            self.unify(self.p.type_of(f.recv_type, f.unit, f.cls, tuple(n for n, _ in f.node.tparams)), recv, tab)
        elif f.cls is not None and f.cls.tparams:
            o = self.p.as_a(recv, f.cls.full)
            if o is not None:
                tab.update({"#" + n: a for n, a in zip(f.cls.tparams, o.args) if a is not None})
        return tab

    def unify(self, want, got, tab):
        """Learn type parameters from a value."""
        if want is None or got is None:
            return
        if want.name[0] == "#":
            if got is NULL or got.name[0] == "#" and got.name == want.name:
                return
            have = tab.get(want.name)
            g = got.but("") if want.null == "?" else got
            if have is None:
                tab[want.name] = g
            elif have.name != g.name:
                tab[want.name] = join(self.p, have, g) or have
            elif g.null and not have.null:
                tab[want.name] = have.but(g.null)
            return
        if want.name == "fun":
            if got.name == "fun":
                for a, b in zip(want.params, got.params):
                    self.unify(a, b, tab)
                self.unify(want.ret, got.ret, tab)
            return
        if not want.args:
            return
        if want.name == "kotlin.Array" and got.name in ARRAYS:
            self.unify(want.args[0], T(ARRAYS[got.name]), tab)
            return
        s = self.p.as_a(got, want.name) if got.name != "fun" else None
        if s is not None:
            for a, b in zip(want.args, s.args):
                self.unify(a, b, tab)

    def finish(self, x, f, given, tab, want, fv=None):
        """Join arguments and parameters, and look into the functions given as { ... } with what is expected there."""
        ps = self.params(f) if f is not None else tuple(("", t, False, False) for t in fv.params) if fv is not None else None
        places = []
        if ps is not None:
            free = 0
            for i, a in enumerate(x.args):
                q = None
                if a.name:
                    q = next((j for j, p in enumerate(ps) if p[0] == a.name), None)
                elif a.behind:
                    q = len(ps) - 1 if ps else None
                elif free < len(ps):
                    q = free
                    if not ps[free][2]:
                        free += 1
                elif ps and ps[-1][2]:
                    q = len(ps) - 1
                places.append(q)
        else:
            places = [None] * len(x.args)
        x.places = places
        for a, g, q in zip(x.args, given, places):
            if q is not None and g[1] is not None and ps[q][1] is not None:
                w = ps[q][1]
                self.unify(w, self.element(g[1]) if a.spread else g[1], tab)
                if a.x.k == "Lit" and a.x.kind == "num" and w.name in RANK and a.x.t is not None and a.x.t.name in INT and w.name in INT:
                    a.x.t = w.but("")
        if want is not None and f is not None and x.k == "Call":
            r = f.ret if isinstance(f, Member) else None
            if r is not None and open_(r) and r.args and want.args:
                extra = {}
                self.unify(r, want, extra)
                for k, v in extra.items():
                    if k not in tab and not open_(v):
                        tab[k] = v
        name = getattr(x.fn, "name", "") if x.k == "Call" else ""
        for a, g, q in zip(x.args, given, places):
            if g[1] is None and a.x.k in ("Lambda", "FunLit", "Ref"):
                w = ps[q][1] if q is not None else None
                if a.x.k == "Lambda":
                    a.x.func.called = name
                    a.x.func.taker = x
                if w is not None and w.name != "fun" and w.name[0] != "#":
                    s = self.sam(subst(w, tab))
                    ww = s
                else:
                    ww = subst(w, tab) if w is not None and w.name == "fun" else None
                t = self.ex(a.x, ww)
                if w is not None and w.name == "fun" and t is not None:
                    self.unify(w.ret, t.ret, tab)
                elif w is not None and w.name[0] == "#" and t is not None:
                    tab.setdefault(w.name, t)

    def args_of(self, s, t):
        """The arguments behind the name of a parent class."""
        given = []
        for a in s.args:
            given.append((a.name, None if a.x.k in ("Lambda", "FunLit", "Ref") else self.ex(a.x), a.behind, None))
        f = self.pick(self.ctors(t.name), given) if t is not None else None
        self.finish(s, f, given, {}, None)
        s.to = f

    def result(self, f, recv, args):
        """The type of what a function or property gives back."""
        tab = self.tables(f, recv) if recv is not None and not isinstance(f, Var) else {}
        if isinstance(f, Member):
            for p, a in zip(f.params, args):
                self.unify(p[1], a[1], tab)
            return subst(f.ret, tab)
        if isinstance(f, Var):
            return self.declare_type(f)
        self.on_demand(f)
        for p, a in zip(self.params(f), args):
            self.unify(p[1], a[1], tab)
        return subst(getattr(f, "ret_t", None), tab)

    def element(self, t):
        """What a loop over this value gives."""
        if t is None:
            return None
        if t.name in ARRAYS:
            return T(ARRAYS[t.name])
        if t.name == "kotlin.Array":
            return t.args[0] if t.args else None
        if t.name in ("kotlin.ranges.IntRange", "kotlin.ranges.IntProgression"):
            return INTT
        if t.name in ("kotlin.ranges.LongRange", "kotlin.ranges.LongProgression"):
            return LONG
        if t.name in ("kotlin.String", "kotlin.CharSequence", "kotlin.ranges.CharRange"):
            return CHAR
        for n in ("kotlin.collections.Iterable", "kotlin.sequences.Sequence", "kotlin.collections.Iterator", "kotlinx.coroutines.channels.ReceiveChannel"):
            s = self.p.as_a(t, n)
            if s is not None:
                return s.args[0] if s.args else None
        s = self.p.as_a(t, "kotlin.collections.Map")
        if s is not None:
            return T("kotlin.collections.Map.Entry", s.args)
        return None

    # ---- what a condition says about types
    def learn(self, c, truth):
        """x is T, x != null: the names with their nearer types."""
        while c.k == "Paren":
            c = c.x
        if c.k == "Unary" and c.op == "!":
            return self.learn(c.x, not truth)
        if c.k == "Binary" and c.op in ("&&", "||"):
            if (c.op == "&&") == truth:
                return {**self.learn(c.l, truth), **self.learn(c.r, truth)}
            return {}
        if c.k == "Is":
            if c.neg != truth and c.type.t is not None:
                out = {}
                key = key_of(c.x)
                if key is not None:
                    out[key] = c.type.t
                out.update(self.after_elvis(c.x))
                return out
            return {}
        if c.k == "Binary" and c.op in ("==", "!=", "===", "!=="):
            for a, b in ((c.l, c.r), (c.r, c.l)):
                if b.k == "Lit" and b.kind == "null":
                    if (c.op[0] == "!") == truth and a.t is not None:
                        out = {}
                        key = key_of(a)
                        if key is not None and stable(a):
                            out[key] = a.t.but("")
                        out.update(self.after_elvis(a))
                        return out
                    return {}
                if (c.op[0] == "=") == truth and b.t is not None and not b.t.null and a.t is not None and a.t.null == "?":
                    out = self.after_elvis(a)
                    key = key_of(a)
                    if key is not None and stable(a):
                        out[key] = a.t.but("")
                    return out
            return {}
        if c.k == "Call" and c.callee in ("kotlin.text.isNullOrEmpty", "kotlin.text.isNullOrBlank", "kotlin.collections.isNullOrEmpty", "android.text.TextUtils.isEmpty") and not truth:
            a = c.fn.x if c.fn.k == "Sel" and c.callee.startswith("kotlin") else c.args[0].x if c.args else None
            key = key_of(a) if a is not None else None
            if key is not None and a.t is not None and stable(a):
                return {key: a.t.but("")}
        return {}


def below(x):
    stack = [x]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(kids(n))


def leaves(s):
    """The loop has a break or a return out of it."""
    stack, deep = [(s.body, 0)], 0
    while stack:
        n, deep = stack.pop()
        if n.k == "Branch" and n.how == "break" and (not deep or n.label):
            return True
        if n.k in ("Lambda", "Fun", "Object"):
            continue
        d = deep + (n.k in ("For", "While", "Do"))
        stack.extend((y, d) for y in kids(n))
    return False


def array_of(t):
    for a, e in ARRAYS.items():
        if t.name == e and not t.null:
            return T(a)
    return T("kotlin.Array", [t])


def path_of(f):
    return f.path if isinstance(f, Member) else f.scope if f.kind != "primary" else f.cls.full + ".new"


def key_of(x):
    """A name for a value that can be asked twice: x, this.x, a.b.c."""
    while x.k in ("Paren", "Sure"):
        x = x.x
    if x.k == "Name":
        if x.var is not None:
            return id(x.var), x.name
        if x.recv is not None:
            return id(x.recv.t.name) if False else 0, "this." + x.name
        return None
    if x.k == "This":
        return 1, "this" + x.label
    if x.k == "Sel" and x.name:
        a = key_of(x.x)
        return (a[0], a[1] + "." + x.name) if a is not None else None
    if x.k == "As":
        return key_of(x.x)
    return None


def var_of(x):
    while x.k == "Paren":
        x = x.x
    return x.var if x.k in ("Name", "Sel") else None


def stable(x):
    """Kotlin believes a check of this value: a local variable that no function changes, or a val."""
    while x.k in ("Paren", "Sure"):
        x = x.x
    if x.k == "Name" or x.k == "Sel":
        v = x.var
        if x.k == "Sel" and not stable(x.x):
            return False
        if v is None:
            return x.k != "Sel" or x.to is None or not x.to.mut
        if v.kind == "prop":
            d = v.node
            return not v.mut and v.by is None and not (d.k == "Prop" and d.getter is not None)
        return True
    return x.k == "This"


def declared(l):
    """The type that was written for a variable, before any check."""
    v = var_of(l)
    return v.t if v is not None else l.t


def join(p, a, b):
    """The type of a value that is one or the other."""
    if a is None or b is None:
        return None
    if a.name == "kotlin.Nothing":
        return b if not a.null else b.but("?")
    if b.name == "kotlin.Nothing":
        return a if not b.null else a.but("?")
    q = "?" if "?" in (a.null, b.null) else "!" if "!" in (a.null, b.null) else ""
    if a.name == b.name:
        if len(a.args) == len(b.args) and a.args:
            args = [x if y is None else y if x is None else join(p, x, y) if x.name == y.name else None for x, y in zip(a.args, b.args)]
            return T(a.name, args, q)
        return a.but(q) if a.name != "fun" or a.ret is not None else b.but(q)
    if a.name == "fun" or b.name == "fun" or a.name[0] == "#" or b.name[0] == "#":
        return None
    if p.is_a(b, a.name):
        return a.but(q)
    if p.is_a(a, b.name):
        return b.but(q)
    ups = p.parents(b.name)
    for s in p.chain(a)[1:]:
        if s.name in ups and s.name not in ("kotlin.Any", "kotlin.Comparable", "java.io.Serializable", "kotlin.Enum"):
            return s.but(q)
    return T("kotlin.Any", (), q) if a.name in RANK or b.name in RANK or a.name == "kotlin.String" else None


def base(t):
    return t.name if t is not None else ""
