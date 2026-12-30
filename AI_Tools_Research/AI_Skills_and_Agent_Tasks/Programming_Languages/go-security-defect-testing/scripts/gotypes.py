"""Knows what each name and value in Go code is: its type, its constant value, and which function a call reaches.

Works like the first half of a compiler, but goes on when a library is missing: what is not known stays unknown (None).
The standard library comes from std.txt, libraries that are common in plants and on the web from libs.txt.
"""
import os
import re

import gomodel
from gomodel import N, base_name, show, text_of

HERE = os.path.dirname(os.path.abspath(__file__))
INT = {"int": 64, "int8": 8, "int16": 16, "int32": 32, "int64": 64, "uint": 64, "uint8": 8, "uint16": 16, "uint32": 32, "uint64": 64, "uintptr": 64}
FLOAT = {"float32", "float64"}
BASIC = set(INT) | FLOAT | {"bool", "string", "complex64", "complex128", "error", "any", "comparable", "byte", "rune"}
ALIAS = {"byte": "uint8", "rune": "int32"}
BUILTIN = {"append", "cap", "clear", "close", "complex", "copy", "delete", "imag", "len", "make", "max", "min", "new", "panic", "print", "println", "real", "recover"}


class T:
    """A type. k: basic, named, ptr, slice, array, map, chan, func, struct, iface, tuple, param, nil, const (untyped)."""
    __slots__ = ("k", "name", "pkg", "elem", "key", "params", "results", "dots", "node", "args", "way", "n")

    def __init__(self, k, name="", pkg="", elem=None, key=None, params=(), results=(), dots=False, node=None, args=(), way="both", n=None):
        self.k, self.name, self.pkg, self.elem, self.key, self.params, self.results = k, name, pkg, elem, key, tuple(params), tuple(results)
        self.dots, self.node, self.args, self.way, self.n = dots, node, tuple(args), way, n

    def __str__(self):
        k = self.k
        if k in ("basic", "param"):
            return self.name
        if k == "const":
            return "const " + self.name
        if k == "named":
            return (self.pkg + "." if self.pkg else "") + self.name
        if k == "ptr":
            return "*" + str(self.elem)
        if k == "slice":
            return "[]" + str(self.elem)
        if k == "array":
            return f"[{self.n if self.n is not None else '?'}]{self.elem}"
        if k == "map":
            return f"map[{self.key}]{self.elem}"
        if k == "chan":
            return "chan " + str(self.elem)
        if k == "func":
            return "func"
        if k == "tuple":
            return "(" + ", ".join(map(str, self.results)) + ")"
        return k


def same(a, b):
    return a is b or a is not None and b is not None and str(a) == str(b)


B = {n: T("basic", n) for n in BASIC if n not in ALIAS}
B["byte"], B["rune"] = B["uint8"], B["int32"]
ERROR, ANY, STRING, BOOL, INTT = B["error"], B["any"], B["string"], B["bool"], B["int"]
NIL = T("nil")
C_INT, C_FLOAT, C_RUNE, C_STR, C_BOOL = (T("const", n) for n in ("int", "float", "rune", "string", "bool"))
BYTES = T("slice", elem=B["uint8"])
CONTEXT = T("named", "Context", "context")
CANCEL = T("func")


class Var:
    """A name in the program: local variable, parameter, result, package variable, constant, function, type or package."""
    __slots__ = ("name", "kind", "t", "line", "node", "func", "unit", "c", "pkg", "uses", "sets", "init", "taken", "inner", "to", "depth")

    def __init__(self, name, kind, t=None, line=0, node=None, func=None, unit=None, c=None, pkg=None, init=None, to=None):
        self.name, self.kind, self.t, self.line, self.node, self.func, self.unit, self.c, self.pkg, self.init, self.to = name, kind, t, line, node, func, unit, c, pkg, init, to
        self.uses, self.sets, self.taken, self.inner = [], [], False, set()     # where it is read, written, its address taken, functions inside that use it

    def __repr__(self):
        return f"{self.kind} {self.name}"


class Library:
    """The types of packages outside of the project."""
    def __init__(self):
        self.raw, self.ready, self.since, self.old, self.short, self.known = {}, {}, {}, {}, {}, {}
        for name in ("std.txt", "libs.txt"):
            path = os.path.join(HERE, name)
            if not os.path.exists(path):
                continue
            pkg = None
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    line = line.rstrip("\n")
                    if not line or line[0] == "#":
                        continue
                    if line.startswith("= "):
                        pkg = line[2:].strip()
                        self.raw[pkg] = []
                        self.known[pkg] = name == "std.txt"
                        self.short.setdefault(pkg.rsplit("/", 1)[-1], []).append(pkg)
                    elif line.startswith("- "):
                        self.old.setdefault(pkg, set()).add(line[2:])
                    else:
                        self.raw[pkg].append(line)
        self.std = {p for p, v in self.known.items() if v}

    @staticmethod
    def plain(path):
        """github.com/a/b/v3 and github.com/a/b are the same library here."""
        return re.sub(r"/v\d+(?=/|$)|\.v\d+$", "", path)

    def package(self, path):
        p = path if path in self.raw else self.plain(path)
        if p not in self.raw:
            return None
        if p not in self.ready:
            self.ready[p] = pack = {"funcs": {}, "types": {}, "methods": {}, "vars": {}, "fields": {}, "since": {}}
            for line in self.raw[p]:
                self.line(p, pack, line)
        return self.ready[p]

    def line(self, pkg, pack, line):
        v = 0
        m = re.search(r" ~(\d+)$", line)
        if m:
            v, line = int(m[1]), line[:m.start()]
        what, _, rest = line.partition(" ")
        if what == "const":
            m = re.match(r"(\w+) ?([\w.*/]*)(?: = (.*))?$", rest)
            name, t, c = m[1], m[2], m[3]
            pack["vars"][name] = (t, number(c) if c is not None else None)
            pack["since"].setdefault(name, v)
        elif what == "var":
            name, _, t = rest.partition(" ")
            pack["vars"][name] = (t, None)
            pack["since"].setdefault(name, v)
        elif what == "func":
            m = re.match(r"(\w+)", rest)
            pack["funcs"][m[1]] = rest[m.end():]
            pack["since"].setdefault(m[1], v)
        elif what == "method":
            m = re.match(r"\((\*?)(\w+)(?:\[[^\]]*\])?\) (\w+)", rest)
            pack["methods"].setdefault(m[2], {})[m[3]] = rest[m.end():]
            pack["since"].setdefault(m[2] + "." + m[3], v)
        elif what == "type":
            m = re.match(r"(\w+)(\[[^=]*?\])? ?(=)? ?(.*)$", rest)
            name, body = m[1], m[4]
            head, _, more = body.partition(", ")
            if head in ("struct", "interface") and more:
                if more.startswith("embedded "):
                    t = more[9:]
                    pack["fields"].setdefault(name, {})[base_name_text(t)] = (t, True)
                elif head == "struct":
                    f, _, t = more.partition(" ")
                    pack["fields"].setdefault(name, {})[f] = (t, False)
                    pack["since"].setdefault(name + "." + f, v)
                elif "(" in more:
                    f = re.match(r"\w+", more)[0]
                    pack["methods"].setdefault(name, {})[f] = more[len(f):]
                    pack["since"].setdefault(name + "." + f, v)
            else:
                pack["types"].setdefault(name, body)
                pack["since"].setdefault(name, v)

    def resolve(self, pkg, short):
        """The package that a short name means in the list of another package."""
        found = self.short.get(short)
        if not found:
            return short
        if len(found) > 1:
            home = pkg.split("/")[0]
            for f in found:
                if f.split("/")[0] == home:
                    return f
            return min(found, key=lambda f: (not self.known[f], len(f)))
        return found[0]


def base_name_text(t):
    return re.sub(r"\[.*", "", t.lstrip("*")).rsplit(".", 1)[-1]


def number(text):
    try:
        return int(text)
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return text[1:-1] if len(text) > 1 and text[0] == '"' else None


class Package:
    def __init__(self, folder, name, path):
        self.folder, self.name, self.path, self.units = folder, name, path, []
        self.scope, self.methods, self.types = {}, {}, {}

    def __repr__(self):
        return self.path


class Project:
    """Every file, joined into packages, with a scope for each package."""
    LIB = None

    def __init__(self, units, modules=None):
        if Project.LIB is None:
            Project.LIB = Library()
        self.lib, self.units, self.cache, self.packages = Project.LIB, units, {}, {}
        self.modules = modules or {}                    # folder of a go.mod -> (name of the module, version in its go line)
        self.settings, self.facts = {}, {}
        for u in units:
            folder = os.path.dirname(u.path)
            ext = u.is_test and u.package.endswith("_test")
            key = (folder, u.package) if ext or u.package == "main" else (folder, "")
            if key not in self.packages:
                self.packages[key] = Package(folder, u.package, self.import_path(folder) + ("_test" if ext else ""))
            u.pkg = self.packages[key]
            u.pkg.units.append(u)
        self.by_path = {}
        for p in self.packages.values():
            self.by_path.setdefault(p.path, p)
        for p in self.packages.values():
            self.collect(p)
        self.funcs = [f for u in units for f in u.funcs]
        for u in units:
            u.go = self.version(u.path)
        for p in self.packages.values():
            for u in p.units:
                Checker(self, u).run()

    def import_path(self, folder):
        at = folder
        while True:
            if at in self.modules:
                rest = folder[len(at):].strip("/")
                return self.modules[at][0] + ("/" + rest if rest else "")
            if not at:
                return folder or "."
            at = os.path.dirname(at)

    def version(self, path):
        """The minor version of Go in the go line that counts for this file, or None."""
        at = os.path.dirname(path)
        while True:
            if at in self.modules:
                return self.modules[at][1]
            if not at:
                return None
            at = os.path.dirname(at)

    def collect(self, p):
        for u in p.units:
            for name, d in u.types.items():
                p.types[name] = (d, u)
                p.scope[name] = Var(name, "type", T("named", name, p.path), d.line, d, unit=u, pkg=p)
            for d in u.vars + u.consts:
                for i, n in enumerate(d.names):
                    v = Var(n, "const" if d.k == "Const" else "global", None, d.line, d, unit=u, pkg=p, init=d.values[i] if i < len(d.values) else None)
                    if n != "_":
                        p.scope[n] = v
            for f in u.funcs:
                if f.node.k != "FuncDecl":
                    continue
                if f.recv is None:
                    if f.name not in ("init", "_"):
                        p.scope[f.name] = Var(f.name, "func", None, f.line, f.node, unit=u, pkg=p, to=f)
                else:
                    p.methods.setdefault(f.recv_type, {})[f.name] = f

    # ---- types from their text or tree

    def type_of(self, x, u, tparams=(), pkg=None):
        """The type that a type expression means in this file."""
        if x is None:
            return None
        k = x.k
        if k == "Name":
            n = x.name
            if n in tparams:
                return T("param", n)
            if pkg is not None:                         # inside of the list of a library
                pack = self.lib.package(pkg)
                if pack and n in pack["types"]:
                    return T("named", n, pkg)
                return B.get(n) or T("named", n, pkg)
            v = u.pkg.scope.get(n) if u is not None else None
            if v is not None and v.kind == "type":
                d = v.node
                if d.alias:
                    return self.type_of(d.type, v.unit, {p.name for p in d.tparams}) or v.t
                return v.t
            if n in B:
                return B[n]
            if u is not None:
                for name, path in u.imports.items():
                    if name.startswith(".") and self.has_type(path, n):
                        return T("named", n, self.lib.plain(path))
            return None
        if k == "Sel" and x.x.k == "Name":
            if pkg is not None:
                return self.known(self.lib.resolve(pkg, x.x.name), x.name)
            path = self.imported(u, x.x.name)
            return self.known(path, x.name) if path else None
        if k == "Paren":
            return self.type_of(x.x, u, tparams, pkg)
        if k == "Star":
            return T("ptr", elem=self.type_of(x.x, u, tparams, pkg))
        if k == "ArrayT":
            e = self.type_of(x.elem, u, tparams, pkg)
            return T("slice", elem=e) if x.n is None else T("array", elem=e, n=self.size(x.n, u))
        if k == "MapT":
            return T("map", key=self.type_of(x.key, u, tparams, pkg), elem=self.type_of(x.elem, u, tparams, pkg))
        if k == "ChanT":
            return T("chan", elem=self.type_of(x.elem, u, tparams, pkg), way=x.way)
        if k == "FuncT":
            ps = [self.type_of(p.type, u, tparams, pkg) for p in x.params]
            return T("func", params=ps, results=[self.type_of(p.type, u, tparams, pkg) for p in x.results], dots=bool(x.params and x.params[-1].dots))
        if k == "StructT":
            return T("struct", node=(x, u, tparams))
        if k == "IfaceT":
            return ANY if not x.methods and not x.embeds else T("iface", node=(x, u, tparams))
        if k == "Index":
            t = self.type_of(x.x, u, tparams, pkg)
            return T("named", t.name, t.pkg, args=[self.type_of(i, u, tparams, pkg) for i in x.idx]) if t is not None and t.k == "named" else t
        return None

    def size(self, x, u):
        if x.k == "Lit":
            return literal(x)[1]
        if x.k == "Name" and u is not None and x.name in u.pkg.scope:
            return self.const_of(u.pkg.scope[x.name])
        return None

    def const_of(self, v):
        """The value of a constant of the package."""
        if v.kind == "const" and v.c is None and v.init is not None and not getattr(v.node, "busy", False):
            v.node.busy = True
            c = Checker(self, v.unit)
            c.iota = v.node.iota
            t = c.ex(v.init)
            v.c = c.value(v.init)
            v.t = self.type_of(v.node.type, v.unit) if v.node.type is not None else t
            v.node.busy = False
        return v.c

    def known(self, path, name):
        p = self.by_path.get(path)
        if p is not None:
            v = p.scope.get(name)
            if v is not None and v.kind == "type" and v.node.alias:
                return self.type_of(v.node.type, v.unit) or v.t
        return T("named", name, path if p is not None or path in self.lib.raw else self.lib.plain(path))

    def has_type(self, path, name):
        p = self.by_path.get(path)
        if p is not None:
            return name in p.types
        pack = self.lib.package(path)
        return pack is not None and name in pack["types"]

    def imported(self, u, name):
        path = u.imports.get(name)
        if path is None:                                # the package can have another name than its folder
            for n, p in u.imports.items():
                q = self.by_path.get(p)
                if q is not None and q.name == name and not n.startswith("."):
                    return p
        return path

    def under(self, t, depth=0):
        """What a named type is made of."""
        while t is not None and t.k == "named" and depth < 12:
            depth += 1
            p = self.by_path.get(t.pkg)
            if p is not None and t.name in p.types:
                d, u = p.types[t.name]
                names = [q.name for q in d.tparams]
                n = self.type_of(d.type, u, names)
                if t.args and n is not None:
                    n = subst(n, dict(zip(names, t.args)))
                t = n
                continue
            pack = self.lib.package(t.pkg)
            if pack is None or t.name not in pack["types"]:
                return None
            body = pack["types"][t.name]
            if body.startswith("struct"):
                return T("struct", t.name, t.pkg, node="lib")
            if body.startswith("interface"):
                return T("iface", t.name, t.pkg, node="lib")
            t = self.lib_type(body, t.pkg)
        return t

    def lib_type(self, text, pkg):
        key = (text, pkg)
        if key not in self.cache:
            self.cache[key] = None
            try:
                toks, _ = gomodel.tokens(text.strip().replace("$", "T_"))
                x = gomodel.Parser(toks).try_type()
                self.cache[key] = self.type_of(x, None, (), pkg)
            except gomodel.Problem:
                pass
        return self.cache[key]

    def lib_func(self, sig, pkg):
        """Text such as (string) (*File, error)."""
        if sig.startswith("["):
            depth = 0
            for i, c in enumerate(sig):
                depth += (c == "[") - (c == "]")
                if not depth:
                    sig = sig[i + 1:]
                    break
        return self.lib_type("func" + sig, pkg)

    def fields(self, t):
        """name -> (type, embedded, node) of a struct, without what is inside of embedded ones."""
        s = self.under(t)
        if s is None or s.k != "struct":
            return {}
        if s.node == "lib":
            return {n: (self.lib_type(x, s.pkg), e, None) for n, (x, e) in (self.lib.package(s.pkg)["fields"].get(s.name) or {}).items()}
        x, u, tp = s.node
        out = {}
        for f in x.fields:
            ty = self.type_of(f.type, u, tp)
            if t is not None and t.k == "named" and t.args and ty is not None:
                p = self.by_path.get(t.pkg)
                ty = subst(ty, dict(zip([q.name for q in p.types[t.name][0].tparams], t.args))) if p and t.name in p.types else ty
            for n in f.names:
                out[n] = (ty, f.embedded, f)
        return out

    def member(self, t, name, depth=0):
        """('field', type, node) or ('method', function or type, name of the type that has it)."""
        if t is None or depth > 6:
            return None
        if t.k == "ptr":
            t = t.elem
            if t is None:
                return None
        if t.k == "named":
            p = self.by_path.get(t.pkg)
            if p is not None:
                m = p.methods.get(t.name, {}).get(name)
                if m is not None:
                    return "method", m, str(t)
            else:
                pack = self.lib.package(t.pkg)
                sig = pack["methods"].get(t.name, {}).get(name) if pack else None
                if sig is not None:
                    return "method", self.lib_func(sig, self.lib.plain(t.pkg) if t.pkg not in self.lib.raw else t.pkg), f"{t.pkg}.{t.name}"
        elif t is ERROR or t.k == "basic" and t.name == "error":
            return ("method", T("func", results=[STRING]), "error") if name == "Error" else None
        s = self.under(t)
        if s is None:
            return None
        if s.k == "iface" and s.node != "lib" and s.node is not None:
            x, u, tp = s.node
            for m in x.methods:
                if m.name == name:
                    return "method", self.type_of(m.type, u, tp), str(t)
            for e in x.embeds:
                got = self.member(self.type_of(e, u, tp), name, depth + 1) if e.k != "UnionT" else None
                if got:
                    return got
            return None
        fs = self.fields(t)
        if name in fs:
            return "field", fs[name][0], fs[name][2]
        for n, (ty, embedded, _) in fs.items():
            if embedded:
                got = self.member(ty, name, depth + 1)
                if got:
                    return got
        return None

    def methods_of(self, t):
        """Names of the methods of a type of this project, with those of embedded ones."""
        out, seen = {}, set()

        def add(t, depth=0):
            if t is None or depth > 5:
                return
            t = t.elem if t.k == "ptr" else t
            if t is None or t.k != "named" or str(t) in seen:
                return
            seen.add(str(t))
            p = self.by_path.get(t.pkg)
            for n, m in (p.methods.get(t.name, {}) if p else {}).items():
                out.setdefault(n, m)
            for ty, embedded, _ in self.fields(t).values():
                if embedded:
                    add(ty, depth + 1)
        add(t)
        return out

    def behind(self, t, name):
        """Methods of this project that a call through this interface of the project can reach. Empty when there are too many to follow."""
        u = self.under(t) if t is not None and t.k == "named" else t
        if u is None or u.k != "iface" or not isinstance(u.node, tuple):
            return []
        key = ("behind", str(t), name)
        if key not in self.cache:
            want = set()

            def add(v, depth=0):
                node, unit, tparams = v.node
                want.update(m.name for m in node.methods)
                for e in node.embeds if depth < 4 else ():
                    v = self.type_of(e, unit, tparams) if e.k != "UnionT" else None
                    v = self.under(v) if v is not None and v.k == "named" else v
                    if v is not None and v.k == "iface" and isinstance(v.node, tuple):
                        add(v, depth + 1)
            add(u)
            out = []
            for p in self.packages.values():
                for own in p.methods:
                    ms = self.methods_of(T("named", own, p.path))
                    f = ms.get(name)
                    if f is not None and want <= set(ms) and f.body is not None and not f.unit.is_test and not re.search(r"(?i)mock|fake|stub", own + f.unit.path) and f not in out:
                        out.append(f)
            self.cache[key] = out if len(out) <= 4 else []
        return self.cache[key]

    def bodies(self, iface_method):
        """Functions of this project that a call through an interface can reach."""
        key = ("bodies", iface_method)
        if key not in self.cache:
            self.cache[key] = [ms[iface_method] for p in self.packages.values() for ms in p.methods.values() if iface_method in ms and not ms[iface_method].unit.is_test]
        return self.cache[key]


def subst(t, m):
    if t is None or not m:
        return t
    if t.k == "param":
        return m.get(t.name) or t
    if t.k in ("ptr", "slice", "array", "chan"):
        return T(t.k, elem=subst(t.elem, m), way=t.way, n=t.n)
    if t.k == "map":
        return T("map", key=subst(t.key, m), elem=subst(t.elem, m))
    if t.k == "func":
        return T("func", params=[subst(x, m) for x in t.params], results=[subst(x, m) for x in t.results], dots=t.dots)
    if t.k == "named" and t.args:
        return T("named", t.name, t.pkg, args=[subst(x, m) for x in t.args])
    return t


def unify(p, a, m):
    """Finds what the parameters of a generic function stand for."""
    if p is None or a is None:
        return
    if p.k == "param" or p.k == "named" and re.match(r"T_\d+$", p.name):
        m.setdefault(p.name, default(a))
    elif p.k == a.k and p.k in ("ptr", "slice", "array", "chan"):
        unify(p.elem, a.elem, m)
    elif p.k == a.k == "map":
        unify(p.key, a.key, m)
        unify(p.elem, a.elem, m)
    elif p.k == a.k == "func":
        for x, y in [*zip(p.params, a.params), *zip(p.results, a.results)]:
            unify(x, y, m)
    elif p.k == a.k == "named":
        for x, y in zip(p.args, a.args):
            unify(x, y, m)


def default(t):
    if t is not None and t.k == "const":
        return {"int": INTT, "float": B["float64"], "rune": B["int32"], "string": STRING, "bool": BOOL}[t.name]
    return t


def literal(x):
    """(type, value) of a literal."""
    s = x.text
    if x.kind == "str":
        return C_STR, text_of(s)
    if x.kind == "chr":
        c = text_of(s)
        return C_RUNE, ord(c) if len(c) == 1 else None
    s = s.replace("_", "")
    if s[-1] == "i":
        return B["complex128"], None
    try:
        if re.match(r"0[xX].*[.pP]", s):
            return C_FLOAT, float.fromhex(s)
        if re.match(r"0[xXbBoO]", s):
            return C_INT, int(s, 0)
        if re.match(r"\d+$", s):
            return C_INT, int(s, 8) if len(s) > 1 and s[0] == "0" else int(s)
        return C_FLOAT, float(s)
    except (ValueError, OverflowError):
        return (C_INT if s.isdigit() else C_FLOAT), None


def fold(op, a, b, whole):
    try:
        if op in ("==", "!=", "<", "<=", ">", ">="):
            return {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
        if op == "+":
            return a + b
        if isinstance(a, str) or isinstance(b, str):
            return None
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        if op == "/":
            if whole:
                return abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            return a / b
        if op == "%":
            return abs(a) % abs(b) * (1 if a >= 0 else -1)
        if op == "<<":
            return a << b if b < 4096 else None
        if op == ">>":
            return a >> b
        if op == "&":
            return a & b
        if op == "|":
            return a | b
        if op == "^":
            return a ^ b
        if op == "&^":
            return a & ~b
        if op == "&&":
            return a and b
        if op == "||":
            return a or b
    except (TypeError, ZeroDivisionError, OverflowError, ValueError):
        pass
    return None


class Checker:
    """Goes through one file. Each expression gets .t (type), .c (constant value) and, for calls, .callee and .to."""

    def __init__(self, project, unit):
        self.p, self.u, self.scopes, self.func, self.iota = project, unit, [], None, None
        self.tparams = {}

    def run(self):
        for d in self.u.decls:
            if d.k in ("Const", "Var"):
                self.iota = getattr(d, "iota", None) if d.k == "Const" else None
                t = self.p.type_of(d.type, self.u) if d.type is not None else None
                got = [self.ex(v, t) for v in d.values] if not getattr(d, "again", False) else []
                multi = len(d.values) == 1 and len(d.names) > 1
                for i, n in enumerate(d.names):
                    v = self.u.pkg.scope.get(n)
                    if v is None or v.node is not d:
                        continue
                    if v.kind == "const":
                        self.p.const_of(v)
                    elif t is not None:
                        v.t = t
                    elif multi:
                        v.t = part(got[0], i) if got else None
                    elif i < len(got):
                        v.t = default(got[i])
                self.iota = None
            elif d.k == "TypeDecl":
                self.type_nodes(d.type)
        for f in self.u.funcs:
            if f.node.k == "FuncDecl":
                self.function(f)

    def type_nodes(self, x):
        for n in gomodel.walk(x) if x is not None else ():
            n.is_type = True

    # ---- names

    def push(self):
        self.scopes.append({})

    def pop(self):
        self.scopes.pop()

    def declare(self, name, kind, t, line, node=None, c=None, init=None):
        v = Var(name, kind, t, line, node, self.func, self.u, c, init=init)
        if name != "_" and self.scopes:
            self.scopes[-1][name] = v
        if self.func is not None:
            self.func.locals.append(v)
        return v

    def find(self, name):
        for s in reversed(self.scopes):
            if name in s:
                return s[name]
        v = self.u.pkg.scope.get(name)
        if v is not None:
            if v.kind == "const":
                self.p.const_of(v)
            elif v.kind == "global" and v.t is None and v.node.type is not None:
                v.t = self.p.type_of(v.node.type, v.unit)
            elif v.kind == "global" and v.t is None and v.init is not None and not getattr(v.node, "busy", False):
                v.node.busy = True
                v.t = default(Checker(self.p, v.unit).ex(v.init))
                v.node.busy = False
            return v
        path = self.p.imported(self.u, name)
        if path is not None:
            return Var(name, "pkg", unit=self.u, to=path)
        return None

    def outer_of(self, name):
        """The variable of the same name that a new one hides."""
        for s in reversed(self.scopes[:-1]):
            if name in s:
                return s[name]
        return None

    # ---- functions and statements

    def function(self, f):
        before = self.func, self.tparams
        self.func = f
        f.locals, f.params, f.results = [], [], []
        self.tparams = f.tparams
        self.push()
        if f.recv is not None:
            f.recv_var = self.declare(f.recv.name or "_", "recv", self.ty(f.recv.type), f.line, f.recv)
        for p in f.type.params:
            t = self.ty(p.type)
            f.params.append(self.declare(p.name or "_", "param", T("slice", elem=t) if p.dots else t, p.line, p))
        for p in f.type.results:
            t = self.ty(p.type)
            f.results.append(self.declare(p.name, "result", t, p.line, p) if p.name else Var("", "result", t, p.line, p, f))
        if f.body is not None:
            for s in f.body.body:
                self.st(s)
        self.pop()
        self.func, self.tparams = before

    def ty(self, x):
        """The type of a type expression here, where a function can have types of its own."""
        if x is None:
            return None
        self.type_nodes(x)
        for n in gomodel.walk(x):
            if n.k == "Name" and n.name not in B:
                for s in reversed(self.scopes):
                    if n.name in s and s[n.name].kind == "type":
                        return self.local_type(x)
        return self.p.type_of(x, self.u, self.tparams)

    def local_type(self, x):
        if x.k == "Name":
            for s in reversed(self.scopes):
                if x.name in s and s[x.name].kind == "type":
                    return s[x.name].t
            return self.p.type_of(x, self.u, self.tparams)
        if x.k == "Star":
            return T("ptr", elem=self.local_type(x.x))
        if x.k == "ArrayT":
            return T("slice" if x.n is None else "array", elem=self.local_type(x.elem))
        if x.k == "MapT":
            return T("map", key=self.local_type(x.key), elem=self.local_type(x.elem))
        if x.k == "ChanT":
            return T("chan", elem=self.local_type(x.elem), way=x.way)
        return self.p.type_of(x, self.u, self.tparams)

    def block(self, b):
        self.push()
        for s in b.body:
            self.st(s)
        self.pop()

    def st(self, s):
        if s is None:
            return
        k = s.k
        if k == "ExprS":
            self.ex(s.x)
        elif k == "Assign":
            self.assign(s)
        elif k == "IncDec":
            self.ex(s.x)
            self.wrote(s.x, s)
        elif k == "Send":
            self.ex(s.ch)
            self.ex(s.x)
        elif k in ("Go", "Defer"):
            self.ex(s.call)
        elif k == "Return":
            want = self.func.results if self.func else []
            for i, v in enumerate(s.values):
                self.ex(v, want[i].t if i < len(want) and len(want) == len(s.values) else None)
        elif k == "Block":
            self.block(s)
        elif k == "If":
            self.push()
            self.st(s.init)
            self.ex(s.cond)
            self.block(s.then)
            self.st(s.els)
            self.pop()
        elif k == "For":
            self.push()
            self.st(s.init)
            if s.cond is not None:
                self.ex(s.cond)
            self.st(s.post)
            self.block(s.body)
            self.pop()
        elif k == "Range":
            self.push()
            t = self.ex(s.x)
            kt, vt = self.ranged(t)
            s.vars = []
            for i, x in enumerate(s.lhs):
                if s.define and x.k == "Name":
                    v = self.declare(x.name, "local", kt if i == 0 else vt, x.line, s)
                    x.var, x.t = v, v.t
                    s.vars.append(v)
                else:
                    self.ex(x)
                    self.wrote(x, s)
            self.block(s.body)
            self.pop()
        elif k == "Switch":
            self.push()
            self.st(s.init)
            t = self.ex(s.tag) if s.tag is not None else None
            for c in s.cases:
                for v in c.values or ():
                    self.ex(v, t)
                self.block(c.body)
            self.pop()
        elif k == "TypeSwitch":
            self.push()
            self.st(s.init)
            t = self.ex(s.x)
            for c in s.cases:
                types = [NIL if v.k == "Name" and v.name == "nil" else self.ty(v) for v in c.values or ()]
                c.types = types
                self.push()
                if s.bind:
                    c.var = self.declare(s.bind, "local", types[0] if len(types) == 1 and types[0] is not NIL else t, c.line, s)
                for x in c.body.body:
                    self.st(x)
                self.pop()
            self.pop()
        elif k == "Select":
            for c in s.cases:
                self.push()
                self.st(c.comm)
                for x in c.body.body:
                    self.st(x)
                self.pop()
        elif k == "Labeled":
            self.st(s.stmt)
        elif k == "DeclS":
            for d in s.decls:
                if d.k == "TypeDecl":
                    self.type_nodes(d.type)
                    t = T("named", d.name, "", node=d)
                    v = self.declare(d.name, "type", None, d.line, d)
                    under = self.p.type_of(d.type, self.u, self.tparams)
                    v.t = under if under is not None else t
                    continue
                self.iota = d.iota
                t = self.ty(d.type)
                got = [self.ex(v, t) for v in d.values]
                self.iota = None
                d.vars = []
                for i, n in enumerate(d.names):
                    vt = t if t is not None else part(got[0], i) if len(got) == 1 and len(d.names) > 1 else got[i] if i < len(got) else None
                    c = self.value(d.values[i]) if d.k == "Const" and i < len(d.values) else None
                    v = self.declare(n, "const" if d.k == "Const" else "local", vt if d.k == "Const" else default(vt), d.line, d, c, d.values[i] if i < len(d.values) else None)
                    v.sets.append(d)
                    d.vars.append(v)

    def ranged(self, t):
        t = default(t)
        x = self.p.under(t) if t is not None and t.k == "named" else t
        if x is None:
            return None, None
        if x.k == "ptr":
            x = self.p.under(x.elem) if x.elem is not None and x.elem.k == "named" else x.elem
            if x is None:
                return None, None
        if x.k in ("slice", "array"):
            return INTT, x.elem
        if x.k == "map":
            return x.key, x.elem
        if x.k == "chan":
            return x.elem, None
        if x is STRING or x.k == "basic" and x.name == "string":
            return INTT, B["int32"]
        if x.k == "basic" and x.name in INT:
            return x, None
        if x.k == "func" and x.params and x.params[0] is not None and x.params[0].k == "func":
            ps = x.params[0].params
            return (ps[0] if ps else None), (ps[1] if len(ps) > 1 else None)
        return None, None

    def assign(self, s):
        want = []
        if s.op != ":=":
            for x in s.lhs:
                self.ex(x)
                want.append(getattr(x, "t", None))
        got = [self.ex(v, want[i] if i < len(want) and len(s.lhs) == len(s.rhs) else None) for i, v in enumerate(s.rhs)]
        if len(s.rhs) == 1 and len(s.lhs) > 1:
            types = self.parts(s.rhs[0], got[0], len(s.lhs))
        else:
            types = got + [None] * (len(s.lhs) - len(got))
        for i, x in enumerate(s.lhs):               # what an unknown library gives back, by the name that everybody uses for it
            if x.k == "Name" and types[i] is None:
                types[i] = ERROR if re.match(r"(err|\w*Err)\d*$", x.name) else CONTEXT if x.name == "ctx" else CANCEL if re.match(r"(?i)cancel(func)?$", x.name) else None
        s.new = []
        for i, x in enumerate(s.lhs):
            if s.op == ":=" and x.k == "Name":
                old = self.scopes[-1].get(x.name) if self.scopes else None
                if x.name == "_":
                    x.var, x.t = None, None
                elif old is not None:
                    x.var, x.t = old, old.t
                    old.sets.append(s)
                else:
                    hides = self.outer_of(x.name)
                    v = self.declare(x.name, "local", default(types[i]), x.line, s, init=s.rhs[i] if len(s.lhs) == len(s.rhs) else None)
                    v.sets.append(s)
                    x.var, x.t, x.hides = v, v.t, hides
                    s.new.append(v)
            else:
                self.wrote(x, s)

    def parts(self, x, t, n):
        """The types of a, b := f() or v, ok := m[k]."""
        if x.k in ("Index", "Assert", "Recv") and n == 2:
            return [t, BOOL]
        return [part(t, i) for i in range(n)]

    def wrote(self, x, s):
        while x.k == "Paren":
            x = x.x
        if x.k == "Name":
            v = getattr(x, "var", None)
            if v is not None:
                v.sets.append(s)
                if v.uses and v.uses[-1] is x and getattr(s, "op", "=") == "=":
                    v.uses.pop()
        else:
            x.written = True

    # ---- expressions

    def value(self, x):
        return getattr(x, "c", None)

    def ex(self, x, want=None):
        t = getattr(self, "x_" + x.k, self.x_other)(x, want)
        x.t = t
        return t

    def x_other(self, x, want):
        return self.ty(x)

    def x_Name(self, x, want):
        n = x.name
        v = self.find(n)
        x.var = v
        if v is None:
            if n in ("true", "false"):
                x.c = n == "true"
                return C_BOOL
            if n == "nil":
                return want if want is not None else NIL
            if n == "iota":
                x.c = self.iota
                return C_INT
            if n in B or n in self.tparams:
                x.is_type = True
                return None
            return None
        if v.kind == "pkg":
            return None
        if v.kind == "const":
            x.c = v.c
            return v.t
        if v.kind == "func":
            return self.func_type(v.to)
        if v.kind == "type":
            x.is_type = True
            return None
        v.uses.append(x)
        if v.func is not self.func and v.func is not None and self.func is not None:
            v.inner.add(self.func)
        return v.t

    def func_type(self, f):
        t = getattr(f, "ftype", None)
        if t is None:
            t = f.ftype = self.p.type_of(f.type, f.unit, f.tparams) or T("func")
        return t

    def x_Lit(self, x, want):
        t, x.c = literal(x)
        return t

    def x_Paren(self, x, want):
        t = self.ex(x.x, want)
        x.c = self.value(x.x)
        x.is_type = getattr(x.x, "is_type", False)
        return t

    def x_Sel(self, x, want):
        if x.x.k == "Name":
            v = self.find(x.x.name)
            if v is not None and v.kind == "pkg":
                x.x.var, x.x.t = v, None
                x.path = v.to
                return self.of_package(x, v.to, x.name)
        t = self.ex(x.x)
        if getattr(x.x, "is_type", False):              # T.Method as a function
            t = self.ty(x.x)
        m = self.p.member(t, x.name)
        x.member = m
        if m is None:
            return None
        if m[0] == "field":
            return m[1]
        x.owner = m[2]
        if isinstance(m[1], gomodel.Func):
            x.to = m[1]
            ft = self.func_type(m[1])
            base = t.elem if t is not None and t.k == "ptr" else t
            if base is not None and base.k == "named" and base.args and m[1].recv is not None:
                r = m[1].recv.type.x if m[1].recv.type.k == "Star" else m[1].recv.type
                if r.k == "Index":
                    return subst(ft, dict(zip(map(show, r.idx), base.args)))
            return ft
        return m[1]

    def of_package(self, x, path, name):
        p = self.p.by_path.get(path)
        if p is not None:
            v = p.scope.get(name)
            x.var = v
            if v is None:
                return None
            if v.kind == "func":
                x.to = v.to
                return self.func_type(v.to)
            if v.kind == "type":
                x.is_type = True
                return None
            if v.kind == "const":
                x.c = self.p.const_of(v)
            elif v.t is None and v.node.type is not None:
                v.t = self.p.type_of(v.node.type, v.unit)
            elif v.t is None and v.init is not None and not getattr(v.node, "busy", False):
                v.node.busy = True
                v.t = default(Checker(self.p, v.unit).ex(v.init))
                v.node.busy = False
            v.uses.append(x)
            return v.t
        pack = self.p.lib.package(path)
        if pack is None:
            return None
        lib = path if path in self.p.lib.raw else self.p.lib.plain(path)
        if name in pack["funcs"]:
            return self.p.lib_func(pack["funcs"][name], lib)
        if name in pack["vars"]:
            t, x.c = pack["vars"][name]
            return {"int": C_INT, "float": C_FLOAT, "char": C_RUNE, "string": C_STR, "bool": C_BOOL}.get(t) or self.p.lib_type(t, lib) if t else None
        if name in pack["types"]:
            x.is_type = True
        elif path == "machine" and re.match(r"(GPIO|GP|LED|BUTTON|P[A-Z]|[AD])\d*[_\w]*$", name):
            return T("named", "Pin", "machine")         # the names of the pins differ from board to board
        return None

    def x_Index(self, x, want):
        t = self.ex(x.x)
        if getattr(x.x, "is_type", False):
            x.is_type = True
            for i in x.idx:
                self.ty(i)
            return None
        if t is not None and t.k == "func":             # Map[int, string](...)
            x.targs = [self.ty(i) for i in x.idx]
            x.to = getattr(x.x, "to", None) or getattr(getattr(x.x, "var", None), "to", None)
            f = x.to
            if isinstance(f, gomodel.Func):
                return subst(t, dict(zip(f.tparams, x.targs)))
            return t
        for i in x.idx:
            self.ex(i)
        s = self.p.under(t) if t is not None and t.k == "named" else t
        if s is not None and s.k == "ptr":
            s = self.p.under(s.elem) if s.elem is not None and s.elem.k == "named" else s.elem
        if s is None:
            return None
        if s.k in ("slice", "array", "map"):
            return s.elem
        if s.k in ("basic", "const") and s.name == "string":
            return B["uint8"]
        return None

    def x_Slice(self, x, want):
        t = self.ex(x.x)
        for i in (x.lo, x.hi, x.max):
            if i is not None:
                self.ex(i)
        s = self.p.under(t) if t is not None and t.k == "named" else t
        if s is not None and s.k == "ptr":
            s = s.elem
        if s is not None and s.k == "array":
            return T("slice", elem=s.elem)
        return default(t)

    def x_Assert(self, x, want):
        self.ex(x.x)
        return self.ty(x.type) if x.type is not None else None

    def x_Star(self, x, want):
        t = self.ex(x.x)
        if getattr(x.x, "is_type", False):
            x.is_type = True
            return None
        s = self.p.under(t) if t is not None and t.k == "named" else t
        return s.elem if s is not None and s.k == "ptr" else None

    def x_Recv(self, x, want):
        t = self.ex(x.x)
        s = self.p.under(t) if t is not None and t.k == "named" else t
        return s.elem if s is not None and s.k == "chan" else None

    def x_Unary(self, x, want):
        t = self.ex(x.x, want if x.op != "&" else want.elem if want is not None and want.k == "ptr" else None)
        c = self.value(x.x)
        if x.op == "&":
            y = x.x
            while y.k in ("Paren", "Sel", "Index"):
                y = y.x
            v = getattr(y, "var", None) if y.k == "Name" else None
            if v is not None:
                v.taken = True
            return T("ptr", elem=default(t))
        if c is not None:
            try:
                x.c = {"-": lambda: -c, "+": lambda: c, "!": lambda: not c, "^": lambda: ~c}[x.op]()
                if x.op == "^" and t is not None and t.k == "basic" and t.name.startswith("u"):
                    x.c &= (1 << INT[t.name]) - 1
            except (TypeError, KeyError):
                x.c = None
        return t if x.op != "!" else (t or BOOL)

    def x_Binary(self, x, want):
        shift = x.op in ("<<", ">>")
        test = x.op in ("==", "!=", "<", "<=", ">", ">=")
        a = self.ex(x.l, want if not test and x.op not in ("&&", "||") else None)
        b = self.ex(x.r, a if test and a is not None else None)
        if test and a is NIL:
            x.l.t = a = b
        ca, cb = self.value(x.l), self.value(x.r)
        if ca is not None and cb is not None:
            whole = all(q is None or default(q).k == "named" or default(q).name in INT for q in (a, b)) and isinstance(ca, int) and isinstance(cb, int)
            x.c = fold(x.op, ca, cb, whole)
        if test or x.op in ("&&", "||"):
            return BOOL if x.c is None else C_BOOL
        if shift:
            return a
        if a is not None and a.k == "const" and b is not None and (b.k != "const" or (b.name, a.name) in (("float", "int"), ("float", "rune"), ("rune", "int"))):
            return b
        return a if a is not None else b if b is not None and b.k != "const" else None

    def x_CompositeLit(self, x, want):
        t = self.ty(x.type) if x.type is not None else want
        if x.type is None and t is not None and t.k == "ptr":
            t = t.elem
        s = self.p.under(t) if t is not None and t.k == "named" else t
        fs = self.p.fields(t) if s is not None and s.k == "struct" else {}
        names = list(fs)
        if s is not None and s.k == "array" and x.type is not None and x.type.k == "ArrayT" and x.type.n is not None and x.type.n.k == "Name" and x.type.n.name == "...":
            t = s = T("array", elem=s.elem, n=len(x.items))
        for i, (key, v) in enumerate(x.items):
            if s is not None and s.k in ("slice", "array"):
                if key is not None:
                    self.ex(key)
                self.ex(v, s.elem)
            elif s is not None and s.k == "map":
                if key is not None:
                    self.ex(key, s.key)
                self.ex(v, s.elem)
            elif s is not None and s.k == "struct":
                n = key.name if key is not None and key.k == "Name" else names[i] if key is None and i < len(names) else None
                self.ex(v, fs[n][0] if n in fs else None)
            else:
                if key is not None and not (key.k == "Name" and s is None):
                    self.ex(key)
                self.ex(v)
        return t

    def x_FuncLit(self, x, want):
        f = x.func
        f.outer = f.outer or self.func
        self.type_nodes(x.type)
        self.function(f)
        t = T("func", params=[v.t for v in f.params], results=[v.t for v in f.results])
        f.ftype = t
        return t

    def x_Call(self, x, want):
        fn = x.fn
        while fn.k == "Paren":
            fn = fn.x
        x.callee, x.to, x.recv, x.conv, x.dyn = "", None, None, None, False
        if fn.k == "Name" and self.find(fn.name) is None and fn.name in BUILTIN:
            x.callee = fn.name
            return self.builtin(x, fn.name, want)
        ft = self.ex(fn)
        if getattr(fn, "is_type", False) or fn.k in ("ArrayT", "MapT", "ChanT", "FuncT", "IfaceT", "StructT") or fn.k == "Star" and getattr(fn.x, "is_type", False):
            x.conv = t = self.ty(fn) if fn.k != "Star" else T("ptr", elem=self.ty(fn.x))
            for a in x.args:
                self.ex(a, t)
            if len(x.args) == 1:
                c = self.value(x.args[0])
                u = self.p.under(t) if t is not None and t.k == "named" else t
                if c is not None and u is not None and u.k == "basic":
                    if u.name in INT and isinstance(c, (int, float)) and not isinstance(c, bool):
                        x.c = int(c)
                    elif u.name in FLOAT and isinstance(c, (int, float)):
                        x.c = float(c)
                    elif u.name == "string" and isinstance(c, str):
                        x.c = c
            x.callee = "conversion"
            return t
        if fn.k == "Sel" and getattr(fn, "path", None) == "unsafe":
            got = [self.ex(a) for a in x.args]
            if fn.name == "Pointer":
                x.callee, x.conv = "conversion", T("named", "Pointer", "unsafe")
                return x.conv
            x.callee = "unsafe." + fn.name
            e = got[0].elem if got and got[0] is not None and got[0].k in ("ptr", "slice") else None
            return {"Slice": T("slice", elem=e), "String": STRING, "Add": T("named", "Pointer", "unsafe"), "SliceData": T("ptr", elem=e), "StringData": T("ptr", elem=T("basic", "uint8"))}.get(fn.name, T("basic", "uintptr"))
        base = fn.x if fn.k == "Index" and fn.x.k in ("Name", "Sel") else fn
        to = getattr(fn, "to", None) or getattr(base, "to", None)
        if base.k == "Name":
            v = getattr(base, "var", None)
            if v is not None and v.kind == "func":
                to = v.to
            elif v is not None and v.kind in ("local", "param", "global", "result", "recv"):
                x.dyn = True
                w = only_value(v)
                if w is not None and w.k == "FuncLit":
                    to = w.func
        elif base.k == "FuncLit":
            to = base.func
        if isinstance(to, gomodel.Func):
            x.to = to
        if base.k == "Sel":
            path = getattr(base, "path", None)
            if path is not None:
                x.callee = self.p.lib.plain(path) + "." + base.name if path not in self.p.lib.raw else path + "." + base.name
                if x.to is None and getattr(base, "var", None) is not None and base.var.kind == "global":
                    x.dyn = True
            else:
                x.recv = base.x
                m = getattr(base, "member", None)
                if m is not None and m[0] == "method":
                    x.callee = f"{m[2]}.{base.name}"
                elif m is not None:
                    x.dyn = True
                    x.callee = "." + base.name
                else:
                    x.callee = "." + base.name
        elif base.k == "Name" and to is not None and getattr(to, "node", None) is not None and to.node.k == "FuncDecl":
            x.callee = f"{to.unit.pkg.path}.{to.name}"
        s = self.p.under(ft) if ft is not None and ft.k == "named" else ft
        ps = s.params if s is not None and s.k == "func" else ()
        got = []
        for i, a in enumerate(x.args):
            p = ps[i] if i < len(ps) and not (s.dots and i >= len(ps) - 1) else ps[-1] if ps and s.dots else None
            got.append(self.ex(a, p if a.k in ("FuncLit", "CompositeLit", "Unary", "Name") else None))
        if s is None or s.k != "func":
            return None
        rs = s.results
        if any(generic(r) for r in rs):
            m = {}
            for p, a in zip(ps, got):
                unify(p, a, m)
            rs = [subst(r, m) if r is None or r.k != "named" or not re.match(r"T_\d+$", r.name) else m.get(r.name) for r in rs]
        if len(rs) == 1:
            return rs[0]
        return T("tuple", results=rs)

    def builtin(self, x, n, want):
        args = x.args
        if n in ("make", "new"):
            t = self.ty(args[0]) if args else None
            for a in args[1:]:
                self.ex(a)
            if args:
                args[0].is_type = True
                if n == "new" and t is None:            # new(42), since Go 1.26
                    t = default(self.ex(args[0]))
            return T("ptr", elem=t) if n == "new" else t
        got = [self.ex(a) for a in args]
        if n in ("len", "cap", "copy"):
            if n == "len" and args and isinstance(self.value(args[0]), str):
                x.c = len(self.value(args[0]).encode("utf-8", "replace"))
            elif n in ("len", "cap") and got and got[0] is not None:
                s = self.p.under(got[0]) if got[0].k == "named" else got[0]
                if s is not None and s.k == "array" and isinstance(s.n, int):
                    x.c = s.n
            return INTT
        if n == "append":
            return got[0] if got and got[0] is not NIL else want
        if n in ("min", "max"):
            cs = [self.value(a) for a in args]
            if cs and None not in cs:
                x.c = min(cs) if n == "min" else max(cs)
            return next((g for g in got if g is not None and g.k != "const"), got[0] if got else None)
        if n == "recover":
            return ANY
        return None


def generic(t, depth=0):
    if t is None or depth > 6:
        return False
    if t.k == "param" or t.k == "named" and re.match(r"T_\d+$", t.name):
        return True
    return any(generic(y, depth + 1) for y in (t.elem, t.key, *t.params, *t.results, *t.args))


def part(t, i):
    if t is not None and t.k == "tuple":
        return t.results[i] if i < len(t.results) else None
    return t if i == 0 else None


def only_value(v):
    """What a variable holds when it is written exactly once."""
    if v.kind == "global":
        return v.init if not v.sets else None
    return v.init if len(v.sets) == 1 and not v.taken else None


def modules(base, skip=()):
    """Folder -> (module, minor version) for every go.mod below base."""
    out = {}
    for b, dirs, fs in os.walk(base):
        dirs[:] = [d for d in dirs if d not in skip]
        if "go.mod" in fs:
            with open(os.path.join(b, "go.mod"), encoding="utf-8", errors="replace") as fh:
                s = fh.read()
            m = re.search(r"(?m)^\s*module\s+\"?([^\s\"]+)", s)
            g = re.search(r"(?m)^\s*go\s+1\.(\d+)", s)
            rel = os.path.relpath(b, base).replace(os.sep, "/")
            out["" if rel == "." else rel] = (m[1] if m else rel, int(g[1]) if g else None)
    return out


__all__ = ["Project", "T", "N", "Var", "modules", "same"]
