"""Follows values through the code: outside data, constants, null, checked limits, objects, lists and dictionaries, across calls, fields, properties and classes.

It runs each method step by step on what is known about the values. Branches that cannot run are left out, both sides of an
open question are followed and joined, and a call into the project's own code is followed with the values it gets.
Nothing of the code under test is executed.
"""
import re

import csapi
from csmodel import BUILTIN, PRIMITIVE, N, T, dotted, show

NO = object()                   # "not a constant"
RANGE = {"sbyte": (-128, 127), "byte": (0, 255), "short": (-32768, 32767), "ushort": (0, 65535), "char": (0, 65535), "int": (-2**31, 2**31 - 1), "uint": (0, 2**32 - 1), "long": (-2**63, 2**63 - 1), "ulong": (0, 2**64 - 1),
         "nint": (-2**63, 2**63 - 1), "nuint": (0, 2**64 - 1)}
INTS = set(RANGE)
SMALL = {"byte", "sbyte", "short", "ushort", "char"}
SYSTEM = re.compile(r"(?i)(PATH|PATHEXT|TE?MP|TMPDIR|HOME(DRIVE|PATH)?|USERPROFILE|COMSPEC|SystemRoot|SystemDrive|windir|Program(Files\\S*|Data|W6432)|(LOCAL)?APPDATA|ALLUSERSPROFILE|PUBLIC|COMPUTERNAME|HOSTNAME|USER(NAME|DOMAIN)?|LOGNAME|SHELL|LANG|OS|PROCESSOR_\\S+|NUMBER_OF_PROCESSORS|(DOTNET|ASPNETCORE|COMPlus|XDG|NUGET|VS|MSBUILD)\\S*)$")
COUNTS = {"Read", "ReadAsync", "ReadBlock", "ReadAtLeast", "ReadAtLeastAsync", "Receive", "ReceiveAsync", "ReceiveFrom", "EndRead", "EndReceive", "Send", "SendAsync", "SendTo", "GetBytes", "GetChars"}      # give back how much was done
NUMBERS = INTS | {"float", "double", "decimal", "Half", "BigInteger", "Int128", "UInt128"}
EMPTY = frozenset()
CALLS = 9                       # how deep calls are followed
WORK = 12000                    # steps for one starting point


def typ(text):
    """A type from text such as List<string> or byte[]."""
    dims = text.count("[]")
    text = text.replace("[]", "").rstrip("?")
    m = re.match(r"([\w.$]+)(?:<(.*)>)?$", text)
    if not m:
        return T(text, (), dims)
    args, depth, cur = [], 0, ""
    for c in m[2] or "":
        depth += (c == "<") - (c == ">")
        if c == "," and not depth:
            args.append(typ(cur.strip()))
            cur = ""
        else:
            cur += c
    if cur.strip():
        args.append(typ(cur.strip()))
    return T(m[1], args, dims)


CACHE = {}


def known_type(text):
    if text not in CACHE:
        CACHE[text] = typ(text)
    return CACHE[text]


class Val:
    """What is known about one value."""
    __slots__ = ("taint", "const", "null", "t", "lo", "hi", "nz", "obj", "clean", "why", "own")

    def __init__(self, t=None, taint=EMPTY, const=NO, null="", lo=False, hi=False, nz=False, obj=None, clean=EMPTY, why=None, own=None):
        self.t, self.taint, self.const, self.null, self.lo, self.hi, self.nz, self.obj, self.clean, self.why, self.own = t, taint, const, null, lo, hi, nz, obj, clean, why, own

    def but(self, **kw):
        v = Val(self.t, self.taint, self.const, self.null, self.lo, self.hi, self.nz, self.obj, self.clean, self.why, self.own)
        for k, x in kw.items():
            setattr(v, k, x)
        return v

    @property
    def short(self):
        return self.t.short + "[]" * self.t.dims if self.t is not None else ""

    def key(self):
        try:
            hash(self.const)
            c = self.const
        except TypeError:
            c = NO
        return (tuple(sorted(self.taint)), type(c).__name__, c if c is not NO else None, self.null, self.lo, self.hi, self.nz, tuple(sorted(self.clean)), str(self.t))


UNKNOWN = Val()


def join(a, b):
    if a is b or b is None:
        return a
    if a is None:
        return b
    same = a.const is b.const or a.const is not NO and b.const is not NO and type(a.const) is type(b.const) and a.const == b.const
    null = a.null if a.null == b.null else "maybe" if "yes" in (a.null, b.null) or "maybe" in (a.null, b.null) else ""
    if not a.taint and not b.taint:
        clean = a.clean & b.clean
    else:
        clean = a.clean & b.clean if a.taint and b.taint else a.clean if a.taint else b.clean
    lo = (a.lo or not a.taint) and (b.lo or not b.taint) and (a.lo or b.lo)
    hi = (a.hi or not a.taint) and (b.hi or not b.taint) and (a.hi or b.hi)
    t = a.t if a.t is not None and (b.t is None or a.null == "yes" or str(a.t) == str(b.t) or b.null != "yes") else b.t
    return Val(t, a.taint | b.taint, a.const if same else NO, null, lo, hi, a.nz and b.nz, a.obj if a.obj == b.obj or b.obj is None else b.obj if a.obj is None else None, clean, a.why or b.why, a.own or b.own)


GETTER = re.compile(r"(Get|Peek|Find|Is|Has|Try)([A-Z]\w*)?$")
CHANGES = re.compile(r"(Set|Put|Add|Clear|Remove|Reset|Next|Read|Load|Parse|Update|Init|Move|Push|Pop|Enqueue|Dequeue)")


class Env:
    """The variables of one method, and the objects that all methods share."""
    __slots__ = ("vars", "heap", "dead")

    def __init__(self, vars_=None, heap=None, dead=False):
        self.vars, self.heap, self.dead = vars_ if vars_ is not None else {}, heap if heap is not None else {}, dead

    def copy(self):
        return Env(dict(self.vars), dict(self.heap), self.dead)

    def take(self, other):
        self.vars, self.heap, self.dead = other.vars, other.heap, other.dead


def merge(a, b):
    if a.dead:
        return b
    if b.dead:
        return a
    out = Env(dict(a.vars), dict(a.heap))
    if a.vars is not b.vars:
        mine = out.vars
        for k in [k for k in mine if k[0] == "#" and k not in b.vars]:
            del mine[k]
        for k, y in b.vars.items():
            x = mine.get(k)
            if x is None:
                if k[0] != "#":                     # known on one way only is not known
                    mine[k] = y
            elif x is not y and y is not None:
                mine[k] = join(x, y)
    if a.heap is not b.heap:
        mine = out.heap
        for k, y in b.heap.items():
            x = mine.get(k)
            if x is y or y is None:
                continue
            if x is None:
                mine[k] = y
            elif isinstance(x, tuple):
                if len(x) == len(y):
                    mine[k] = tuple((p[0] if p[0] == q[0] else None, join(p[1], q[1])) for p, q in zip(x, y))
                else:
                    mine[k] = tuple((None, v) for _, v in x + y)[:40]
            else:
                mine[k] = join(x, y)
    return out


class Project:
    """All files together: which class a name means, who extends whom, and the parts of a partial class."""

    def __init__(self, units):
        self.units = units
        self.props, self.guarded, self.settings = {}, False, {}      # settings of the project, and whether one place checks every request
        self.types, self.by_name, self.children, self.extra = {}, {}, {}, {}
        for u in units:
            for c in u.all_types:
                first = self.types.setdefault(c.full + "`" * bool(c.typarams), c)
                c.parts = first.parts if first is not c and "partial" in c.mods | first.mods else [c]
                if first is not c and c.parts is first.parts:
                    first.parts.append(c)
                    continue
                self.by_name.setdefault(c.name, []).append(c)
        for u in units:
            for c in u.all_types:
                for s in c.supers():
                    self.children.setdefault(s.short, []).append(c)
                for m in c.methods:
                    if m.params and "this" in m.params[0].mods or c.kind == "extension":
                        self.extra.setdefault(m.name, []).append(m)
        self.cache, self.assigned = {}, {}
        for u in units:
            for c in u.all_types:
                for m in c.methods:
                    if m.body is not None:
                        for n in m.body.walk(into_classes=False):
                            x = n.left if n.k == "Assign" and n.left.k in ("Name", "Field") else n.e if n.k == "Unary" and n.op in ("++", "--") and n.e.k in ("Name", "Field") or n.k == "RefArg" and n.mode != "in" and n.e.k in ("Name", "Field") or n.k == "AddressOf" and n.e.k in ("Name", "Field") else None
                            if x is not None and not getattr(n, "member", False):
                                self.assigned.setdefault(x.name, []).append((c, m))
                            elif x is not None:              # new X { Name = value } sets it, too
                                self.assigned.setdefault(x.name, []).append((None, m))
        self.field_taint = {}

    def full(self, name, unit):
        """The full name of a class as this file means it. For classes of libraries, the name without the namespace."""
        c = self.look(name, unit)
        if c is not None:
            return c.full
        for full, how, alias, _, _ in unit.imports:
            if how == "alias" and alias == name:
                return T(full).name
        return name

    def look(self, name, unit):
        """A class of this project."""
        if not name or name in BUILTIN:
            return None
        key = (unit.path, name)
        if key not in self.cache:
            self.cache[key] = self._look(name, unit)
        return self.cache[key]

    def _look(self, name, unit):
        if name in self.types:
            return self.types[name]
        short = name.rsplit(".", 1)[-1]
        found = self.by_name.get(short) or (self.by_name.get(short + "Attribute") if "." not in name else None)
        if not found:
            for full, how, alias, _, _ in unit.imports:
                if how == "alias" and alias == name and full != name:
                    return self.look(full, unit)
            return None
        if "." in name:
            fits = [c for c in found if c.full.endswith("." + name) or c.full == name]
            return fits[0] if fits else None
        here = [c for c in found if any(p.unit is unit for p in c.parts)]
        if here:
            return next((c for c in here if c.outer is None), here[0])
        spaces = {c.package for c in unit.all_types} | {unit.package}
        near = [c for c in found if c.outer is None and any(s == c.package or s.startswith(c.package + ".") for s in spaces)]
        if near:
            return max(near, key=lambda c: len(c.package))
        used = {full for full, how, _, _, _ in unit.imports if not how}
        for c in found:
            if c.package in used:
                return c
        return found[0] if len(found) == 1 and f"{short}.x" not in csapi.LIKE and short not in KNOWN else None

    def ancestors(self, c, seen=None):
        """All that this class extends, with the names of those outside of the project."""
        seen = seen if seen is not None else []
        for part in c.parts:
            for s in part.supers():
                p = self.look(s.name, part.unit)
                name = p.full if p else s.name
                if name not in seen:
                    seen.append(name)
                    if p and p is not c:
                        self.ancestors(p, seen)
        return seen

    def is_a(self, c, *shorts):
        return c is not None and any(x.rsplit(".", 1)[-1] in shorts for x in self.ancestors(c))

    def above(self, c):
        """The classes of this project that this class extends."""
        return [p for part in c.parts for p in (self.look(s.name, part.unit) for s in part.supers()) if p is not None and p is not c]

    def field(self, c, name):
        """(class, field or property) also from the classes above and around."""
        k, seen = c, set()
        while k is not None:
            stack = [k]
            while stack:
                x = stack.pop()
                if id(x) in seen:
                    continue
                seen.add(id(x))
                for part in x.parts:
                    f = part.field(name)
                    if f:
                        return part, f
                stack += self.above(x)
            k = k.outer
        return None, None

    def getter(self, c, name, what="get"):
        """The code of a property."""
        k, seen = c, set()
        stack = [k]
        while stack:
            x = stack.pop()
            if id(x) in seen:
                continue
            seen.add(id(x))
            for part in x.parts:
                m = part.prop(name, what)
                if m:
                    return m
            stack += self.above(x)
        return None

    def method(self, c, name, args, above=True):
        """The method that a call means, by name, number and types of arguments."""
        k, seen = c, set()
        while k is not None:
            stack = [k]
            while stack:
                x = stack.pop(0)
                if id(x) in seen:
                    continue
                seen.add(id(x))
                fits = [m for part in x.parts for m in part.methods if m.name == name and self.count(m, args)]
                if len(fits) > 1:
                    fits.sort(key=lambda m: -sum(self.suits(p.type, a, m.cls.unit) for p, a in zip(m.params, args)) - (len(m.params) == len(args)))
                if fits:
                    return fits[0]
                if name == "<init>":
                    return None
                stack += self.above(x)
            k = k.outer if above else None
        return None

    @staticmethod
    def count(m, args):
        need = sum(p.init is None and not p.varargs for p in m.params)
        return need <= len(args) <= len(m.params) or bool(m.params) and m.params[-1].varargs and len(args) >= need

    def extension(self, name, recv, args, unit):
        """An extension method of this project that fits the object."""
        out = []
        for m in self.extra.get(name, ()):
            if m.cls.kind == "extension":
                continue
            if self.count(m, [recv] + args):
                s = self.suits(m.params[0].type, recv, m.cls.unit) if recv.t is not None else 0
                if s >= 0:
                    out.append((s, m))
        return max(out, key=lambda x: x[0])[1] if out else None

    def suits(self, t, a, unit):
        """How well does this value fit a parameter of this type?"""
        want, have = t.short + "[]" * t.dims, a.short
        if want == have:
            return 4
        if a.null == "yes" or not have or have == "object":
            return 0 if t.name not in PRIMITIVE or t.opt else -1
        if want == "object" or len(want) <= 2 or want.startswith("T") and want[1:2].isupper():
            return 1
        if have in PRIMITIVE and want in PRIMITIVE:
            order = ["byte", "short", "int", "long", "float", "double", "decimal"]
            return 2 if have in order and want in order and order.index(have) < order.index(want) else -3
        if (have in PRIMITIVE) != (want in PRIMITIVE):
            return -3
        k = self.look(have, unit) if a.t is not None and not a.t.dims else None
        if k is not None:
            return 2 if want == k.name or self.is_a(k, want) else -1
        up = have
        for _ in range(6):
            up = csapi.LIKE.get(up)
            if up is None:
                break
            if up == want or csapi.LIKE.get(want) == up:
                return 3
        if have.endswith("[]") != want.endswith("[]"):
            return 1 if want in ("IEnumerable", "IList", "ICollection", "IReadOnlyList", "ReadOnlySpan", "Span", "ReadOnlyMemory", "Memory") else -2
        return 2 if want in ("IEnumerable", "IComparable", "IDisposable") else -1

    def bodies(self, m):
        """The methods with code that a call of m can reach."""
        if m.body is not None and "abstract" not in m.mods:
            return [m]
        out, queue, seen = [], [m.cls.name], set()
        while queue:
            for c in self.children.get(queue.pop(), ()):
                if id(c) in seen:
                    continue
                seen.add(id(c))
                queue.append(c.name)
                out += [x for part in c.parts for x in part.methods if x.name == m.name and len(x.params) == len(m.params) and x.body is not None]
        return out[:5]

    def replaced(self, m):
        """Does a class below give this method a body of its own?"""
        if not m.mods & {"virtual", "abstract", "override"} and m.cls.kind != "interface":
            return False
        got = self.cache.get(("replaced", id(m)))
        if got is None:
            queue, seen, got = [m.cls.name], set(), False
            while queue and not got:
                for c in self.children.get(queue.pop(), ()):
                    if id(c) not in seen:
                        seen.add(id(c))
                        queue.append(c.name)
                        got = got or any(x.name == m.name and len(x.params) == len(m.params) for part in c.parts for x in part.methods)
            self.cache["replaced", id(m)] = got
        return got

    def constant_field(self, c, f):
        """Is this field never given another value? Then its first value counts everywhere."""
        if f.mods & {"readonly", "const"}:
            return True
        if f.what == "prop":
            return f.auto and set(f.access) == {"get"}
        if "public" in f.mods or "protected" in f.mods or "internal" in f.mods:
            return "static" in f.mods and f.type.name in PRIMITIVE and f.init is not None and not self.assigned.get(f.name)
        return not any(x is None or x in c.parts or x.outer in c.parts or x is c.outer for x, _ in self.assigned.get(f.name, ()))


ENTRY, ENTRY_NAME, PACKER = re.compile(r"(Entry|Header|FileInfo)(Base)?$"), re.compile(r"_?((Local|Full|Entry)?(File)?(Name|Path)|Key)(String)?$", re.I), re.compile(r"(?i)zip|\btar\b|tar[A-Z.]|rar|archive|compress|\blzh\b|\bcab")
KNOWN = {k.split(".")[0] for t in (csapi.RETURNS, csapi.SOURCES, csapi.CLEAN) for k in t} | set(csapi.LIKE) | set(csapi.LIKE.values())


class Engine:
    """Runs methods on values. on_call, on_new and the others are called for each place with what is known there."""

    def __init__(self, project, listen):
        self.p, self.listen = project, listen
        self.stack, self.steps, self.count, self.summaries, self.busy, self.starting = [], 0, 0, {}, set(), set()
        self.own = True             # the method is run for itself, and not for a caller
        self.u = self.c = self.m = None
        self.called = set()
        self.loops, self.yields = [], []

    # types
    def full(self, name):
        return self.p.full(name, self.u)

    def class_of(self, v):
        """The class name of a value."""
        return self.full(v.t.name) if v.t is not None and not v.t.dims else "Array" if v.t is not None else ""

    def ret_type(self, short, name):
        k = short
        for _ in range(6):
            r = csapi.RETURNS.get(f"{k}.{name}")
            if r:
                return known_type(r)
            if k not in csapi.LIKE:
                break
            k = csapi.LIKE[k]
        return None

    @staticmethod
    def lookup(table, short, name):
        k = short
        for _ in range(6):
            r = table.get(f"{k}.{name}") if isinstance(table, dict) else (f"{k}.{name}" in table or None)
            if r:
                return r
            if k not in csapi.LIKE:
                return None
            k = csapi.LIKE[k]
        return None

    # starting points
    def entry(self, m):
        """Run one method for itself, with arguments that nothing is known about."""
        self.stack, self.steps, self.own = [], 0, True
        self.u, self.c, self.m = m.cls.unit, m.cls, m
        self.use_fields = id(m) not in self.called      # with a caller in the project, the values come from there
        env = Env()
        web = self.is_web(m)
        for p in list(m.params) + (list(m.cls.components) if not m.mods & {"static"} else []):
            if p.name:
                env.vars[p.name] = self.param(p, m, web)
        x = m.outer
        while x is not None:                             # what a function inside can see of the method around it
            for p in x.params:
                env.vars.setdefault(p.name, Val(p.type, own="param"))
            for n in x.body.walk(into_classes=False) if x.body is not None else ():
                if n.k == "Local":
                    for v in n.vars:
                        env.vars.setdefault(v.name, Val(v.type if v.type.name != "var" else None))
            x = x.outer
        env.vars["this"] = Val(T(m.cls.name), obj=("this", m.cls.full)) if "static" not in m.mods else UNKNOWN
        self.block(m.body, env, [])

    def is_web(self, m):
        """Does the outside world call this method?"""
        got = getattr(m, "web", None)
        if got is not None:
            return got
        names = {a.short for a in m.annos}
        c, web = m.cls, ""
        if names & {"NonAction"}:
            web = ""
        elif names & csapi.WEB_METHODS:
            web = "web request"
        elif "public" in m.mods and not m.mods & {"static", "abstract"} and m.name[:1] != "<" and not m.prop:
            if self.p.is_a(c, *csapi.WEB_CLASSES) or any(a.short == "ApiController" for x in c.parts for a in x.annos):
                web = "web request"
            elif any(s in x and any(a.short == "OperationContract" for k in self.p.by_name.get(x, ()) for q in k.methods if q.name == m.name for a in q.annos) for s in ("",) for x in [t.short for part in c.parts for t in part.supers()]):
                web = "web request"
            elif len(m.params) >= 2 and m.params[-1].type.short == "ServerCallContext":
                web = "network"
        if not web and m.name in csapi.MESSAGE_METHODS and m.params:
            web = "message"
        m.web = web
        return web

    def param(self, p, m, web):
        names = {a.short for a in p.annos}
        t = p.type.short + "[]" * p.type.dims
        maybe = "maybe" if p.init is not None and p.init.k == "Lit" and p.init.type == "null" else ""
        if names & {"FromServices", "Inject"}:
            return Val(p.type)
        if names & csapi.WEB_ANNOTATIONS:
            return Val(p.type, frozenset([f"web request ({p.name})"]), null=maybe)
        if web == "web request" and t not in csapi.NOT_WEB_TYPES and not (t[:1] == "I" and t[1:2].isupper() and t not in ("IFormFile", "IList", "IEnumerable", "IDictionary", "IFormCollection")):
            clean = EMPTY
            c = self.p.look(p.type.name, self.u)
            if c is not None and c.kind == "enum" or p.type.name in ("bool", "Guid", "DateTime", "TimeSpan"):
                clean = frozenset(["num", "checked"])
            return Val(p.type, frozenset([f"web request ({p.name})"]), clean=clean, null=maybe)
        if web and web != "web request" and (t in csapi.MESSAGE_TYPES or web == "network" and t not in csapi.NOT_WEB_TYPES):
            return Val(p.type, frozenset([f"{web} ({p.name})"]))
        if p.type.short in ("NetworkStream", "SslStream", "NegotiateStream", "PipeStream", "NamedPipeServerStream", "NamedPipeClientStream"):
            return Val(p.type, frozenset([f"network ({p.name})"]), own="param", null=maybe)
        if m.name in ("Main", "<main>") and "static" in m.mods and p.type.dims:
            return Val(p.type, frozenset(["command line"]))
        return Val(p.type, own="param", null=maybe)

    def init_value(self, c, f, env=None):
        """The value a field has when nothing else is known."""
        if f.mods & {"enum"} and getattr(f, "number", None) is not None:
            return Val(T(c.name), const=f.number)
        if f.init is not None and self.p.constant_field(c, f) and (f.init.k not in ("Call", "New") or f.mods & {"readonly", "const"} and f.type.name == "string"):
            keep = self.u, self.c
            self.u, self.c = c.unit, c
            quiet, self.listen = self.listen, None
            own = Env()
            if id(f) in self.starting or len(self.stack) >= 40:                       # Color Color = Color.Red;
                v = UNKNOWN
            else:
                self.starting.add(id(f))
                v = self.ev(f.init, own, f.type)
                self.starting.discard(id(f))
            if env is not None and v.obj is not None:
                for key in ("len", "#items"):
                    if (v.obj, key) in own.heap:
                        env.heap[(v.obj, key)] = own.heap[(v.obj, key)]
            self.listen = quiet
            self.u, self.c = keep
            v = v.but(t=f.type) if f.type else v
            if f.mods & {"readonly", "const"} or v.const is not NO:
                return v if v.null != "yes" or f.mods & {"readonly", "const"} else Val(f.type)
        more = self.p.field_taint.get((c.full, f.name)) if self.use_fields else None
        if any(a.short in csapi.WEB_ANNOTATIONS for a in f.annos):
            return Val(f.type, frozenset([f"web request ({f.name})"]))
        return Val(f.type, more[0], clean=more[1], own="field") if more else Val(f.type, own="field")

    def static_import(self, name, what):
        for full, how, _, _, _ in self.u.imports:
            if how == "static":
                k = self.p.look(full, self.u)
                if k is not None and (k.field(name) if what == "field" else any(m.name == name for m in k.methods)):
                    return k
        return None

    def read_field(self, target, name, node, env):
        """The value of target.name. target None means a bare name."""
        if target is None:
            c, f = self.p.field(self.c, name)
            if f is None:
                k = self.static_import(name, "field")
                if k is None:
                    return None
                c, f = k, k.field(name)
            owner = env.vars.get("this", UNKNOWN).obj
        else:
            c = target if not isinstance(target, Val) else None
            owner = None
            if isinstance(target, Val):
                if name in ("Length", "Count") and (target.obj, "len") in env.heap:
                    return env.heap[(target.obj, "len")]
                if name in ("Length", "LongLength") and target.short.endswith("[]"):
                    return Val(T("int"), lo=True, hi=True, own="length")
                owner = target.obj
                c = self.p.look(target.t.name, self.u) if target.t is not None and not target.t.dims else None
                if c is None:
                    return self.library_property(target, name, node, env)
            c, f = self.p.field(c, name)
            if f is None:
                return UNKNOWN if not isinstance(target, Val) or not target.taint else Val(taint=target.taint, clean=target.clean)
        key = ("static", c.full, name) if f.mods & {"static", "const"} else (owner, name)
        node.field = (c, f)
        if owner is not None or f.mods & {"static", "const"}:
            v = env.heap.get(key)
            if v is not None:
                return v
        if f.what == "prop" and not f.auto:
            m = self.p.getter(self.p.look(target.t.name, self.u) or c if isinstance(target, Val) and target.t is not None else c, name)
            if m is not None and m is not self.m and not getattr(f, "index", False):
                self.called.add(id(m)) if self.own else None
                recv = target if isinstance(target, Val) else env.vars.get("this", UNKNOWN)
                v = self.follow(m, [], recv, env)
                return v.but(t=v.t if v.t is not None else f.type, const=NO if self.p.replaced(m) else v.const, null="" if self.p.replaced(m) else v.null, why=getattr(node, "line", 0))
        v = self.init_value(c, f, env)
        if isinstance(target, Val) and target.taint and not v.taint and f.what == "prop":
            v = v.but(taint=target.taint, clean=target.clean | (frozenset(["num"]) if f.type.name in NUMBERS | {"bool", "Guid", "DateTime"} else EMPTY))      # part of an object that came from outside
        if owner is not None and v.obj is None and f.type.name not in PRIMITIVE:
            v = v.but(obj=("field", owner, name))
        if f.type.name == "string" and not v.taint and v.const is NO and ENTRY.search(c.name) and ENTRY_NAME.match(name) and PACKER.search(c.full + self.u.path):      # a library that unpacks: the names come from the archive
            v = v.but(taint=frozenset([f"archive (line {getattr(node, 'line', 0)})"]))
        return v

    def library_property(self, target, name, node, env):
        """A property of an object of a library."""
        short = target.short
        node.short = short
        deep = self.deep(target, env) if name in ("Text", "Value", "Result") else target
        if name == "Value" and target.t is not None and (target.t.opt or short == "Nullable"):
            return target.but(t=target.t.args[0] if target.t.args else T(target.t.name), null="no")
        if name == "Result" and short in ("Task", "ValueTask"):
            return self.unwrap(target)
        if name == "Count" and (target.obj, "#items") in env.heap or name in ("Length", "Count"):
            return Val(T("int"), lo=True, hi=True, own="length")
        src = self.lookup(csapi.SOURCES, short, name)
        t = self.ret_type(short, name)
        null = "maybe" if self.lookup(csapi.MAYBE_NULL, short, name) else ""
        if src:
            here = src if src in csapi.QUIET else f"{src} (line {node.line})"
            return Val(t, frozenset([here]) | (target.taint if src not in csapi.QUIET else EMPTY), null=null, why=node.line)
        if name in csapi.FLAT and (t is None or t.name in ("int", "bool", "long")):
            return Val(t or T("int" if name in ("Length", "Count") else "bool"), hi=True, lo=True, own=name)
        clean = deep.clean
        if t is not None and (t.name in NUMBERS or t.name in ("bool", "char")) and not t.dims:
            clean = frozenset(clean) | {"num"}
        if t is None and target.t is not None and target.t.args and name in ("Value", "Key", "Current", "Item1", "Item2"):
            t = target.t.args[0 if name in ("Key", "Item1") else -1]
        return Val(t, deep.taint, clean=clean if deep.taint else EMPTY, null=null, why=node.line)

    @staticmethod
    def unwrap(v):
        """The result of a task."""
        t = v.t.args[0] if v.t is not None and v.t.short in ("Task", "ValueTask", "ConfiguredTaskAwaitable", "IAsyncOperation") and v.t.args else None if v.t is not None and v.t.short in ("Task", "ValueTask") else v.t
        task = v.t is not None and v.t.short in ("Task", "ValueTask", "ConfiguredTaskAwaitable")
        return v.but(t=t, obj=None if task else v.obj, null="" if task and v.null == "no" else v.null)     # the task is there; that says nothing about its result

    def write_field(self, target, name, v, env, node):
        if target is None:
            c, f = self.p.field(self.c, name)
            owner = env.vars.get("this", UNKNOWN).obj
        else:
            c = self.p.look(target.t.name, self.u) if isinstance(target, Val) and target.t is not None else target if not isinstance(target, Val) else None
            owner = target.obj if isinstance(target, Val) else None
            c, f = self.p.field(c, name) if c is not None else (None, None)
        if f is None:
            if isinstance(target, Val) and target.obj is not None:
                env.heap[(target.obj, "." + name)] = v       # a property of an object of a library, for the checks
            return
        node.field = (c, f)
        if f.what == "prop" and not f.auto:
            m = self.p.getter(c, name, "set")
            if m is not None and m is not self.m and not getattr(f, "index", False):
                self.called.add(id(m)) if self.own else None
                self.follow(m, [v], target if isinstance(target, Val) else env.vars.get("this", UNKNOWN), env)
                return
        v = v.but(t=f.type if v.t is None or f.type.name in PRIMITIVE or v.t.short == "null" else v.t)
        if "static" in f.mods:
            env.heap[("static", c.full, name)] = v
        elif owner is not None:
            env.heap[(owner, name)] = v
        if v.taint and self.own:
            old = self.p.field_taint.get((c.full, name), (EMPTY, None))
            taint = old[0] | {x if "through a field" in x else x + ", through a field" for x in v.taint if x not in csapi.QUIET}
            if taint:
                self.found_fields = self.found_fields or taint != old[0]
                self.p.field_taint[(c.full, name)] = (taint, v.clean if old[1] is None else old[1] & v.clean)

    found_fields = False
    use_fields = True           # may this method see what other methods left in the fields?

    # statements: each changes env in place; returns nothing
    def block(self, b, env, out):
        for s in b.stmts if b.k == "Block" else [b]:
            if env.dead:
                return
            self.stmt(s, env, out)

    def stmt(self, s, env, out):
        self.steps += 1
        if self.steps > WORK:
            return
        k = s.k
        if self.own and self.listen is not None:
            s.reached = True
        if k == "Local":
            self.local(s, env)
        elif k == "Expr":
            self.ev(s.e, env)
        elif k == "Block":
            self.block(s, env, out)
        elif k == "If":
            self.if_(s, env, out)
        elif k == "Return":
            v = self.ev(s.value, env, self.m.ret if self.m is not None else None) if s.value is not None else UNKNOWN
            if s.value is not None:
                if self.m is not None and "async" in self.m.mods and self.m.ret is not None:
                    v = v.but(t=self.m.ret.args[0]) if self.m.ret.args and v.t is None else v
                out.append((v, env.heap))
                if self.listen:
                    self.listen("return", self, s, dict(value=v, env=env))
            else:
                out.append((UNKNOWN, env.heap))
            env.dead = True
        elif k == "Throw":
            if s.value is not None:
                self.ev(s.value, env)
            env.dead = True
        elif k in ("While", "Do", "For", "ForEach"):
            self.loop(s, env, out)
        elif k == "Try":
            self.try_(s, env, out)
        elif k == "Switch":
            self.switch(s, env, out)
        elif k == "Sync":
            self.ev(s.lock, env)
            self.stmt(s.body, env, out)
        elif k in ("Using", "Fixed"):
            self.stmt(s.res, env, out)
            self.stmt(s.body, env, out)
        elif k == "Labeled":
            before = env.copy()
            self.stmt(s.body, env, out)
            if env.dead:
                env.take(before)
        elif k in ("Break", "Continue"):
            if self.loops:
                self.loops[-1].append(env.copy())
            env.dead = True
        elif k == "Goto":
            if self.loops:
                self.loops[-1].append(env.copy())
            env.dead = True
        elif k == "Yield":
            v = self.ev(s.value, env)
            if self.yields:
                self.yields[-1].append((v, env.copy()))
            env.dead = True
        elif k == "YieldReturn":
            out.append((Val(self.m.ret if self.m is not None else None, self.ev(s.value, env).taint), env.heap))
        elif k == "YieldBreak":
            env.dead = True

    def local(self, s, env):
        for v in s.vars:
            val = self.ev(v.init, env, v.type) if v.init is not None else None
            if val is None:
                env.vars[v.name] = Val(v.type, const=NO)
            else:
                t = v.type if v.type.short != "var" else val.t
                keep = val.t if val.t is not None and v.type.short in WIDE or val.obj is not None and val.t is not None and self.p.look(val.t.name, self.u) is not None else t
                val = self.fit(val, t)
                if keep is not t and t is not None and t.name not in PRIMITIVE:
                    val = val.but(t=keep)
                env.vars[v.name] = val
            if self.listen:
                self.listen("store", self, s, dict(name=v.name, value=env.vars[v.name], type=v.type, env=env, var=v))

    def if_(self, s, env, out):
        c = self.ev(s.cond, env)
        if self.listen:
            self.listen("branch", self, s, dict(value=c, env=env))
        if self.own:                                         # always the same, however this place is reached
            s.ways = getattr(s, "ways", frozenset()) | {c.const if c.const is True or c.const is False else None}
        if c.const is True or c.const is False:
            branch = s.then if c.const else s.other
            self.refine(s.cond, c.const, env)
            if branch is not None:
                self.stmt(branch, env, out)
            return
        other = env.copy()
        self.refine(s.cond, True, env)
        self.refine(s.cond, False, other)
        self.stmt(s.then, env, out)
        if s.other is not None:
            self.stmt(s.other, other, out)
        env.take(merge(env, other))

    def forget(self, body, env):
        """Before a loop: variables that it changes have no fixed value any more."""
        for n in body.walk(into_classes=False):
            t = n.left if n.k == "Assign" else n.e if n.k == "Unary" and n.op in ("++", "--") or n.k == "RefArg" else None
            if t is None:
                continue
            if t.k == "Name" and t.name in env.vars:
                v = env.vars[t.name]
                env.vars[t.name] = v.but(const=NO, nz=False, hi=v.hi and not n.k == "Unary", null="maybe" if v.null == "yes" else v.null)
            elif t.k in ("Name", "Field"):
                for key in [k for k in env.heap if k[-1] == t.name]:
                    if not isinstance(env.heap[key], tuple):
                        env.heap[key] = env.heap[key].but(const=NO, nz=False)

    def loop(self, s, env, out):
        if s.k == "For":
            for x in s.init:
                self.stmt(x, env, out)
        if s.k == "ForEach":
            src = self.ev(s.source, env)
            self.deref(s.source, src, s, env, "foreach")
        cond = getattr(s, "cond", None)
        if s.k in ("While", "For") and cond is not None:
            first = self.quiet(cond, env)
            if first.const is False:
                s.never = True
                self.ev(cond, env)
                return
        before = env.copy()
        self.forget(s, env)
        if s.k == "ForEach":
            item = self.element(src, env)
            if s.var.name:
                env.vars[s.var.name] = item.but(t=s.var.type if s.var.type.short != "var" else item.t)
                if s.source.k == "Field" and s.source.name == "Keys":
                    env.vars[f"#has {show(s.source.target)}.{s.var.name}"] = Val()
            for x in s.names:
                env.vars[x.name] = Val(x.type if x.type.short != "var" else None, item.taint, clean=item.clean)
        endless = cond is None and s.k == "For" or cond is not None and self.quiet(cond, env).const is True
        breaks = []
        for turn in range(2):
            self.loops.append(breaks)
            if s.k != "Do" and cond is not None:
                c = self.ev(cond, env)
                if self.listen:
                    self.listen("loop", self, s, dict(value=c, env=env))
                exit_ = env.copy()
                self.refine(cond, True, env)
            else:
                exit_ = None
            self.stmt(s.body, env, out)
            self.loops.pop()
            for x in breaks:
                env.take(merge(env, x))
            if s.k == "For":
                for x in s.upd:
                    if not env.dead:
                        self.stmt(x, env, out)
            if s.k == "Do" and not env.dead:
                self.ev(cond, env)
                if self.listen and turn == 0:
                    self.listen("loop", self, s, dict(value=self.quiet(cond, env), env=env))
            if exit_ is not None:
                env.take(merge(env, exit_))
            if env.dead:
                break
        if endless:
            if not breaks:
                env.dead = True
                return
            end = breaks[0]
            for x in breaks[1:]:
                end = merge(end, x)
            env.take(end)
            return
        if s.k != "Do" or env.dead:
            env.take(merge(env, before) if not env.dead else before)
        if cond is not None:
            self.refine(cond, False, env)

    def try_(self, s, env, out):
        start = env.copy()
        self.block(s.body, env, out)
        after = env.copy()
        after.dead = False
        merged = merge(start, after)
        ends = [env.copy()]
        for c in s.catches:
            e = merged.copy()
            if c.name:
                e.vars[c.name] = Val(c.types[0], null="no", own="caught")
            if c.when is not None:
                self.ev(c.when, e)
            self.block(c.body, e, out)
            ends.append(e)
        env.take(ends[0])
        for e in ends[1:]:
            env.take(merge(env, e))
        if s.fin is not None:
            if env.dead:
                x = merged.copy()
                self.block(s.fin, x, out)
                env.heap = x.heap
            else:
                self.block(s.fin, env, out)

    def switch(self, s, env, out):
        v = self.ev(s.sel, env)
        self.loops.append([])
        ends, start, hit = [], env.copy(), None
        simple = [(c, l) for c in s.cases for l in c.labels]
        if v.const is not NO and all(l.how in ("value", "name") for _, l in simple):
            values = [(c, self.quiet(l.value, env).const) for c, l in simple]
            hit = next((c for c, x in values if x is not NO and x == v.const and c.guard is None), None)
            if hit is None and all(x is not NO for _, x in values):
                hit = next((c for c in s.cases if c.default), "none")
        if hit == "none":
            self.loops.pop()
            return
        for c in s.cases:
            if hit is not None and c is not hit:
                continue
            going = start.copy()
            for l in c.labels:
                self.bind(l, v, going)
                if l.how in ("value", "name") and len(c.labels) == 1 and s.sel.k in ("Name", "Field"):
                    x = self.quiet(l.value, going)
                    if x.const is not NO:
                        self.set_known(s.sel, going, const=x.const, taint=EMPTY)
            if c.guard is not None:
                self.ev(c.guard, going)
                self.refine(c.guard, True, going)
            for x in c.stmts:
                if going.dead:
                    break
                self.stmt(x, going, out)
            ends.append(going)
        ends += self.loops.pop()
        if hit is None and not any(c.default for c in s.cases) and s.k == "Switch":
            ends.append(start)
        res = Env(dead=True)
        for e in ends:
            res = merge(res, e)
        env.take(res)

    # conditions
    def refine(self, c, truth, env):
        """What is known about the variables after this condition was true or false."""
        k = c.k
        if k == "Unary" and c.op == "!":
            self.refine(c.e, not truth, env)
        elif k == "Binary" and c.op in ("&&", "||"):
            if truth == (c.op == "&&"):
                self.refine(c.left, truth, env)
                self.refine(c.right, truth, env)
        elif k == "Binary" and c.op in ("==", "!=", "<", ">", "<=", ">="):
            self.compare(c.left, c.op, c.right, truth, env)
            self.compare(c.right, {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(c.op, c.op), c.left, truth, env)
        elif k == "InstanceOf":
            p, turn = c.pattern, truth
            while p.how == "not":
                p, turn = p.parts[0], not turn
            null = p.how == "value" and p.value.k == "Lit" and p.value.type == "null"
            if turn and not null:
                v = self.quiet(c.e, env)
                self.bind(p, v, env)
                if p.how != "var":
                    self.set_known(c.e, env, null="no")
                self.limits(p, c.e, env)
            elif null:
                self.set_known(c.e, env, null="yes" if turn else "no")
            elif not turn and p.how == "or":
                for x in p.parts:
                    if x.how == "value" and x.value.k == "Lit" and x.value.type == "null":
                        self.set_known(c.e, env, null="no")
                    elif x.how == "compare":
                        self.compare(c.e, x.op, x.value, False, env)
        elif k == "Call":
            self.refine_call(c, truth, env)
        elif k == "Field" and c.name == "HasValue":
            self.set_known(c.target, env, null="no" if truth else "yes")
        elif k in ("Name", "Field"):
            self.set_known(c, env, const=truth)
        elif k == "Await":
            self.refine(c.e, truth, env)

    def limits(self, p, e, env):
        """x is > 3 and < 9"""
        if p.how == "compare":
            self.compare(e, p.op, p.value, True, env)
        elif p.how == "and":
            for x in p.parts:
                self.limits(x, e, env)
        elif p.how in ("value", "name"):
            self.compare(e, "==", p.value, True, env)
        elif p.how == "or" and all(x.how in ("value", "name") for x in p.parts):
            self.set_known(e, env, taint=EMPTY)

    def refine_call(self, c, truth, env):
        t, a, n = c.target, [x.e if x.k == "RefArg" else x for x in c.args], c.name
        cls = dotted(t) if t is not None else ""
        if truth:                                            # TryGetValue(key, out var x) answered true: x is there
            for x in c.args:
                if x.k == "RefArg" and x.mode == "out":
                    self.set_known(x.e, env, null="no")
        if truth and n == "Equals" and a:
            pairs = [(t, a[0]), (a[0], t)] if cls not in ("string", "String", "object") else [(a[0], a[1]), (a[1], a[0])] if len(a) > 1 else []
            for x, y in pairs:
                v = self.quiet(y, env)
                if v.const is not NO:
                    self.set_known(x, env, taint=EMPTY)
                if v.null != "yes" and x is t:
                    self.set_known(x, env, null="no")
        elif n in ("IsNullOrEmpty", "IsNullOrWhiteSpace") and a:
            if not truth:
                self.set_known(a[0], env, null="no")
        elif truth and n in ("ContainsKey", "TryGetValue") and t is not None and a:
            env.vars[f"#has {show(t)}.{show(a[0])}"] = Val()
            if not self.quiet(t, env).taint:
                self.set_known(a[0], env, taint=EMPTY)
        elif truth and n == "Contains" and len(a) >= 1 and t is not None:
            v = self.quiet(t, env)
            if v.short != "string" and not v.taint:
                self.set_known(a[0], env, taint=EMPTY)
        elif truth and n == "Exists" and t is not None and cls in ("Array",) and a:
            pass
        elif truth and n == "IsMatch" and a:
            if cls.endswith("Regex") and len(a) > 1:
                x, pat = a[0], self.quiet(a[1], env)
            else:
                x, pat = a[0], self.quiet(t, env) if t is not None else UNKNOWN
            if not isinstance(pat.const, str) or self.narrow(pat.const):
                self.set_known(x, env, taint=EMPTY)
        elif truth and n == "IsLocalUrl" and a:
            self.set_known(a[0], env, clean=self.quiet(a[0], env).clean | {"redirect"})
        elif truth and n == "IsDefined" and len(a) > 1:
            self.set_known(a[1], env, taint=EMPTY)
        elif truth and n == "StartsWith" and t is not None and a:
            v = self.quiet(t, env)
            self.set_known(t, env, null="no")
            if "canon" in v.clean or t.k == "Call" and t.name in ("GetFullPath", "Normalize") or t.k == "Field" and t.name == "FullName":
                self.set_known(t, env, clean=v.clean | {"path"})
                if t.k == "Field":
                    self.set_known(t.target, env, clean=self.quiet(t.target, env).clean | {"path"})
            else:
                self.set_known(t, env, clean=v.clean | {"redirect", "prefix"})
        elif n in ("IsNaN", "IsInfinity", "IsFinite") and a and truth == (n == "IsFinite"):
            self.set_known(a[0], env, clean=self.quiet(a[0], env).clean | {"finite"})
        elif truth and n == "Any" and t is not None and not a:
            self.set_known(t, env, clean=self.quiet(t, env).clean | {"filled"})
        elif truth and re.search(r"(?i)valid|safe|allow|whitelist|permitted|inrange", n) and a:
            for x in a:
                self.set_known(x, env, clean=self.quiet(x, env).clean | {"checked"}, lo=True, hi=True)

    @staticmethod
    def narrow(pattern):
        """Does this pattern let only harmless characters pass?"""
        return not re.search(r"(?<!\\)\.[*+{]|\\S|\\W|\[\^|\\D|\(\?s\)", pattern) and pattern[:1] in ("^", "\\") and pattern[-1:] in ("$", "z", "Z")

    def deep(self, v, env):
        """The value together with what is inside: elements of a list or array, and the text of a builder."""
        if v.obj is None or v.taint:
            return v
        taint, clean = EMPTY, None
        for key in ("#items", "#text"):
            got = env.heap.get((v.obj, key))
            for x in [y for _, y in got] if isinstance(got, tuple) else [got] if got is not None else []:
                if x.taint:
                    taint = taint | x.taint
                    clean = x.clean if clean is None else clean & x.clean
        return v.but(taint=taint, clean=clean) if taint else v

    def set_known(self, e, env, **kw):
        if kw.get("hi") and "own" not in kw and isinstance(self.quiet(e, env).own, tuple):
            kw["own"] = None                             # the comparison sets the limit now
        while e is not None and e.k in ("Cast", "Assign", "RefArg", "Checked"):
            e = e.left if e.k == "Assign" else e.e
        if e is None:
            return
        if e.k == "Decl":
            e = N("Name", e.line, name=e.name)
        if e.k == "Name" and e.name in env.vars:
            env.vars[e.name] = env.vars[e.name].but(**kw)
        elif e.k in ("Name", "Field"):
            if getattr(e, "maybe", False) and kw.get("null") == "no" and e.target is not None:
                self.set_known(e.target, env, null="no")
            v = self.quiet(e, env)
            key = None
            if getattr(e, "field", None):
                c, f = e.field
                owner = env.vars.get("this", UNKNOWN).obj if e.k == "Name" or e.target.k == "This" else self.quiet(e.target, env).obj if dotted(e.target) and dotted(e.target).split(".")[0] in env.vars else None
                key = ("static", c.full, f.name) if "static" in f.mods else (owner, f.name) if owner is not None else None
            elif e.k == "Field" and dotted(e):
                env.vars["#call " + show(e)] = v.but(**kw)
            if key:
                env.heap[key] = v.but(**kw)
        elif e.k == "Call" and e.target is not None and e.name in ("Trim", "ToLower", "ToUpper", "ToLowerInvariant", "ToUpperInvariant", "ToString"):
            kw.pop("const", None)
            self.set_known(e.target, env, **kw)
        elif e.k == "Call" and getattr(e, "maybe", False) and kw.get("null") == "no":
            self.set_known(e.target, env, null="no")
        elif e.k == "Call" and GETTER.match(e.name) and all(a.k in ("Lit", "Name") for a in e.args) and (e.target is None or dotted(e.target)) or e.k == "Index" and dotted(e.a):
            env.vars["#call " + show(e)] = self.quiet(e, env).but(**kw)     # asked again, it gives the same answer

    def compare(self, x, op, y, truth, env):
        if not truth:
            op = {"==": "!=", "!=": "==", "<": ">=", ">": "<=", "<=": ">", ">=": "<"}[op]
        while x.k in ("Cast", "Checked"):
            x = x.e
        v = self.quiet(y, env)
        if y.k == "Lit" and y.type == "null":
            if op == "!=" and x.k == "Name" and x.name in env.vars and env.vars[x.name].null == "yes":
                env.dead = True                              # it is null here for sure, so this way is never taken
                return
            self.set_known(x, env, **({"null": "yes"} if op == "==" else {"null": "no"}))
            return
        if getattr(x, "maybe", False) and (op in ("<", ">", "<=", ">=") or op == "==" and v.null != "yes" and v.const is not None):
            self.set_known(x, env, null="no")                # x?.Length > 3 is false when x is null
        if x.k == "Call" and x.name == "Abs" and x.args:
            if op in ("<", "<="):
                self.set_known(x.args[0], env, lo=True, hi=True)
            elif op in (">", ">="):
                self.set_known(x.args[0], env, nz=True)
            return
        if x.k == "Call" and x.name in ("IndexOf", "Count") or x.k == "Lit" or x.k == "Field" and x.name in ("Length", "Count"):
            return
        if x.k not in ("Name", "Field", "Assign", "Index"):
            if x.k == "Binary" and x.op in "+-*":            # a check of the calculation itself
                for part in (x.left, x.right):
                    self.set_known(part, env, **({"hi": True} if op in ("<", "<=") else {"lo": True} if op in (">", ">=") else {}))
            return
        if op == "==":
            if v.const is not NO:
                self.set_known(x, env, const=v.const, taint=EMPTY, **({"null": "no"} if v.const is not None else {}))
        elif op == "!=":
            if v.const == 0 and v.const is not False:
                self.set_known(x, env, nz=True)
        elif v.taint and not v.hi and op in ("<", "<="):
            pass                                             # a limit that comes from outside itself is no limit
        elif op in ("<", "<="):
            zero = v.const is not NO and isinstance(v.const, (int, float)) and (v.const < 0 or v.const == 0 and op == "<")
            self.set_known(x, env, hi=True, **({"nz": True} if zero else {}))
        elif op in (">", ">="):
            zero = v.const is not NO and isinstance(v.const, (int, float)) and (v.const > 0 or v.const == 0 and op == ">")
            self.set_known(x, env, lo=True, **({"nz": True} if zero else {}))

    def bind(self, p, v, env):
        if p.name:
            env.vars[p.name] = v.but(t=p.type if p.type is not None and p.type.short != "var" else v.t, null="no" if p.how != "var" else v.null)
        for i, x in enumerate(p.parts):
            if p.how in ("and", "or", "not"):
                self.bind(x, v, env)
            else:
                t = x.type if x.type is not None and x.type.short != "var" else None
                got = env.heap.get((v.obj, p.props[i])) if p.how == "object" and v.obj is not None and i < len(getattr(p, "props", ())) else None
                self.bind(x, got or Val(t, v.taint, clean=v.clean), env)

    # expressions
    def quiet(self, e, env):
        keep, self.listen = self.listen, None
        own, self.own = self.own, False
        try:
            return self.ev(e, Env(dict(env.vars), dict(env.heap)))
        finally:
            self.listen, self.own = keep, own

    def fit(self, v, t):
        """The value after it was stored in a variable of this type."""
        if t is None:
            return v
        if not t.dims and t.name in INTS and v.const is not NO and isinstance(v.const, (int, float)) and not isinstance(v.const, bool):
            return v.but(t=t, const=wrap(v.const, t.name))
        if t.name in ("float", "double", "decimal") and isinstance(v.const, int) and not isinstance(v.const, bool) and not t.dims:
            return v.but(t=t, const=float(v.const))
        return v.but(t=t)

    def element(self, v, env):
        """One element of an array or collection."""
        t = None
        if v.t is not None:
            if v.t.dims:
                t = T(v.t.name, v.t.args, v.t.dims - 1)
            elif v.t.args:
                t = v.t.args[-1] if v.t.short not in ("Dictionary", "IDictionary", "ConcurrentDictionary", "SortedDictionary", "IReadOnlyDictionary", "IGrouping") else T("KeyValuePair", v.t.args)
            elif v.t.name == "string":
                t = T("char")
            elif v.t.short == "DataRowCollection":
                t = T("DataRow")
        got = env.heap.get((v.obj, "#items")) if v.obj else None
        if got:
            x = None
            for _, e in got:
                x = join(x, e) if x is not None else e
            fresh = isinstance(v.obj, tuple) and v.obj[0] in ("new", "array")
            return x.but(t=x.t or t, taint=x.taint | v.taint, const=x.const if len(got) == 1 else NO, null=x.null if fresh and len(got) == 1 or x.null == "no" else "")
        return Val(t, v.taint, clean=v.clean, lo=v.lo, hi=v.hi)

    def ev(self, e, env, want=None):
        if e is None:
            return UNKNOWN
        self.steps += 1
        if self.steps > WORK * 3:
            return UNKNOWN
        f = getattr(self, "e_" + e.k, None)
        if f is None:
            for x in e.children():
                self.ev(x, env)
            return UNKNOWN
        v = f(e, env, want) if e.k in ("ArrayInit", "New", "Default", "Cond", "NewArray", "StackAlloc", "SwitchExpr") else f(e, env)
        if self.own and self.listen is not None:
            e.v = v
        if getattr(e, "bang", False) and v.null:
            return v.but(null="no")                          # x! says that it is not null
        return v

    def e_Lit(self, e, env):
        if e.type == "null":
            return Val(None, null="yes", why=e.line)
        return Val(T(e.type), const=e.value, null="no" if e.type == "string" else "")

    def e_Default(self, e, env, want=None):
        t = e.type or want
        if t is not None and not t.dims and not t.opt and (t.name in PRIMITIVE):
            return Val(t, const=False if t.name == "bool" else "\0" if t.name == "char" else 0)
        return Val(t, null="yes" if t is not None and (t.name in ("string", "object") or t.opt or t.dims) else "", why=e.line)

    def e_Interp(self, e, env):
        taint, clean, text = EMPTY, None, ""
        for p in e.parts:
            v = self.ev(p, env)
            if v.taint:
                c = v.clean | ({"num"} if is_num(v) else EMPTY)
                clean = c if clean is None else clean & c
                taint = taint | v.taint
            text = NO if text is NO or v.const is NO or getattr(p, "format", "") else text + as_text(v)
        if self.listen:
            self.listen("interp", self, e, dict(env=env, taint=taint))
        first = e.parts[0] if e.parts else None
        lead = first is not None and not getattr(first, "piece", False)
        clean = (clean or EMPTY) - (EMPTY if lead and len(e.parts) == 1 else {"canon", "redirect", "prefix"} | ({"path"} if sum(bool(getattr(p, "v", None) is not None and p.v.taint) for p in e.parts) > 1 else EMPTY))
        return Val(T("string"), taint, text if text is not NO and len(text) < 4000 else NO, "no", clean=clean, own=("concat", e))

    def e_Name(self, e, env):
        v = env.vars.get(e.name)
        if v is None:
            v = env.vars.get("#call " + e.name) if any(k[:5] == "#call" for k in env.vars) else None
        if v is None:
            v = self.read_field(None, e.name, e, env)
        if v is None:                                        # a property that comes from a class of a library, such as Request
            up = next((a for a in self.p.ancestors(self.c) if self.p.look(a, self.u) is None), "") if self.c is not None else ""
            if e.name in ("Request", "Response", "Session", "Server", "Context", "HttpContext", "User", "Application", "Cache", "RouteData", "ModelState", "Url", "QueryString") and (up or e.name[0].isupper()):
                t = {"Request": "HttpRequest", "Response": "HttpResponse", "Session": "Session", "Context": "HttpContext", "HttpContext": "HttpContext", "User": "ClaimsPrincipal", "Server": "HttpServerUtility", "Url": "UrlHelper"}.get(e.name, e.name)
                v = Val(T(t), null="no")
        if v is None:
            return UNKNOWN
        if self.listen:
            self.listen("read", self, e, dict(value=v, env=env))
        return v

    def e_This(self, e, env):
        return env.vars.get("this", UNKNOWN).but(null="no")

    def e_Super(self, e, env):
        return env.vars.get("this", UNKNOWN)

    def type_name(self, e, env):
        """When this expression names a class: its name."""
        d = dotted(e)
        if not d:
            return None
        head = d.split(".")[0]
        if head in env.vars or head in ("this", "base") or self.p.field(self.c, head)[1] is not None and not (e.k == "Name" and self.p.look(head, self.u) is not None and self.p.field(self.c, head)[1].type.short == head):
            return None
        if head in BUILTIN:
            return d if e.k == "Name" else None
        if e.k == "Name":
            if d in ("Request", "Response", "Session", "Server", "Context", "HttpContext", "User", "Url", "RouteData") and self.p.look(d, self.u) is None and not (d in ("HttpContext", "Context") and "static" in getattr(self.m, "mods", ())):
                return None
            return T(d).name if d[:1].isupper() or self.p.look(d, self.u) else None
        last = d.rsplit(".", 1)[-1]
        k = self.p.look(dotted(e.target), self.u)
        if k is not None:
            return d if k.field(last) is None and any(t.name == last for part in k.parts for t in part.types) else None
        if self.p.look(d, self.u) is not None:
            return d
        up = dotted(e.target)
        return last if last[:1].isupper() and (re.match(r"(System|Microsoft|Windows|Opc|Newtonsoft|Org|Siemens|Beckhoff|TwinCAT|Oracle|MySql|Npgsql|MQTTnet)\b", d) and (up in SPACES or up.split(".")[-1] not in KNOWN)) and (up in SPACES or last in KNOWN or last.endswith(("Exception", "Formatter", "Encoder", "Serializer", "Manager"))) else None

    def e_Field(self, e, env):
        known = env.vars.get("#call " + show(e)) if any(k[:5] == "#call" for k in env.vars) else None
        cls = self.type_name(e.target, env)
        if cls:
            c = self.p.look(cls, self.u)
            short = c.name if c else T(self.full(cls)).short
            e.static = f"{short}.{e.name}"
            if short in RANGE and e.name in ("MaxValue", "MinValue") and not c:
                return Val(T(short), const=RANGE[short][e.name == "MaxValue"])
            if short in ("float", "double") and e.name in ("MaxValue", "MinValue") and not c:
                return Val(T(short), const=(3.4028234663852886e38 if short == "float" else 1.7976931348623157e308) * (1 if e.name == "MaxValue" else -1))
            if c:
                return self.read_field(c, e.name, e, env) if known is None else known
            if e.static == "string.Empty":
                return Val(T("string"), const="", null="no")
            if self.listen:
                self.listen("static", self, e, dict(short=short, name=e.name, env=env))
            v = self.library_property(Val(T(short)), e.name, e, env)
            v = v if v.t is not None or v.taint else Val(T(short) if e.name[:1].isupper() else None, null="no")
            return (known or v).but(own=e.static)
        t = self.ev(e.target, env)
        self.deref(e.target, t, e, env, "field")
        if self.listen:
            self.listen("get", self, e, dict(recv=t, short=t.short, name=e.name, env=env))
        if known is not None:
            return known
        v = self.read_field(t, e.name, e, env) or UNKNOWN
        if getattr(e, "maybe", False) and t.null != "no" and v.null != "yes":
            v = v.but(null="maybe" if t.null in ("yes", "maybe") else v.null, why=v.why or e.line)
        return v

    def deref(self, x, v, node, env, how):
        if getattr(node, "maybe", False) or v.t is not None and v.t.opt and how == "field" and node.name in ("HasValue", "Value"):
            return
        if self.listen and not getattr(x, "bang", False):
            self.listen("deref", self, node, dict(target=x, value=v, env=env, how=how))
        if v.null in ("yes", "maybe") and x is not None and x.k in ("Name", "Field"):
            self.set_known(x, env, null="no")            # it would have stopped here

    def e_Index(self, e, env):
        a, i = self.ev(e.a, env), self.ev(e.i, env)
        for x in e.more:
            self.ev(x, env)
        self.deref(e.a, a, e, env, "index")
        if e.i is not None and (e.i.k == "FromEnd" or e.i.k == "Binary" and e.i.op == ".."):
            return a.but(const=NO, null="no", obj=None) if e.i.k == "Binary" else self.element(a, env)
        if self.listen:
            self.listen("index", self, e, dict(array=a, index=i, env=env))
        known = env.vars.get("#call " + show(e))
        if known is not None:
            return known
        items = env.heap.get((a.obj, "#items")) if a.obj else None
        if items and isinstance(i.const, (int, str)):
            for k, v in items:
                if k == i.const and type(k) is type(i.const):
                    return v
        c = self.p.look(a.t.name, self.u) if a.t is not None and not a.t.dims else None
        if c is not None:
            m = self.p.getter(c, "Item")
            if m is not None:
                return self.follow(m, [i], a, env)
        if a.t is not None and not a.t.dims and not a.t.args or a.t is not None and a.t.short in ("IConfiguration",):
            v = self.library_property(a, "Item", e, env)
            if a.short in ("NameValueCollection", "HttpCookieCollection", "HttpSessionState", "HttpSessionStateBase", "FormCollection", "ConnectionStringSettingsCollection", "Hashtable", "ViewDataDictionary", "StateBag", "KeyValueConfigurationCollection") and v.null != "no":
                v = v.but(null="maybe", why=e.line, taint=v.taint or a.taint)      # no entry gives null, no exception
            if v.taint or v.null or v.t is not None:
                return v if v.taint - a.taint or not a.taint else v.but(taint=a.taint, clean=a.clean)
        v = self.element(a, env)
        return v if a.t is None or not a.t.args or v.t is None or v.t.short != "KeyValuePair" else v.but(t=a.t.args[-1])

    def e_Cast(self, e, env):
        v = self.ev(e.e, env)
        if self.listen:
            self.listen("cast", self, e, dict(value=v, env=env))
        if e.type.name in INTS and not e.type.dims and v.const is not NO and isinstance(v.const, (int, float)) and not isinstance(v.const, bool):
            return v.but(t=e.type, const=wrap(v.const, e.type.name))
        if isinstance(v.const, str) and len(v.const) == 1 and v.short == "char" and e.type.name in INTS:
            return v.but(t=e.type, const=wrap(ord(v.const), e.type.name))
        if v.obj is not None and v.t is not None and self.p.look(v.t.name, self.u) and self.p.look(e.type.name, self.u):
            return v
        return v.but(t=e.type, clean=v.clean | ({"num"} if e.type.name in NUMBERS and not e.type.dims else EMPTY))

    def e_As(self, e, env):
        v = self.ev(e.e, env)
        fits = v.t is not None and v.t.short == e.type.short
        return v.but(t=e.type if not (v.obj is not None and v.t is not None and self.p.look(v.t.name, self.u)) else v.t, null=v.null if fits else "as", why=e.line)

    def e_InstanceOf(self, e, env):
        self.ev(e.e, env)
        for p in e.pattern.walk():
            if p.k == "Pattern" and getattr(p, "value", None) is not None and p.how in ("value", "compare"):
                self.ev(p.value, env)
            if p.k == "Pattern" and p.name and p.name not in env.vars:
                env.vars[p.name] = Val(p.type if p.type is not None and p.type.short != "var" else None)
        return Val(T("bool"))

    def e_ClassLit(self, e, env):
        return Val(T("Type", [e.type]), null="no")

    def e_SizeOf(self, e, env):
        n = {"byte": 1, "sbyte": 1, "bool": 1, "short": 2, "ushort": 2, "char": 2, "int": 4, "uint": 4, "float": 4, "long": 8, "ulong": 8, "double": 8, "decimal": 16}.get(e.type.name)
        return Val(T("int"), const=n if n else NO)

    def e_Await(self, e, env):
        v = self.ev(e.e, env)
        return self.unwrap(v)

    def e_Checked(self, e, env):
        keep, self.safe = getattr(self, "safe", False), e.mode == "checked"
        v = self.ev(e.e, env)
        self.safe = keep
        return v

    safe = False

    def e_ThrowExpr(self, e, env):
        self.ev(e.value, env)
        return Val(None, null="no", own="throw")

    def e_RefArg(self, e, env):
        if e.mode == "out":
            if e.e.k == "Decl":
                env.vars[e.e.name] = Val(e.e.type if e.e.type.short != "var" else None)
            return Val(e.e.type if e.e.k == "Decl" else self.quiet(e.e, env).t, own="out")
        return self.ev(e.e, env)

    def e_Decl(self, e, env):
        env.vars[e.name] = v = Val(e.type if e.type.short != "var" else None)
        return v

    def e_Tuple(self, e, env):
        items = [self.ev(x, env) for x in e.items]
        self.count += 1
        obj = ("array", self.count, e.line)
        for i, (n, v) in enumerate(zip(e.items, items)):
            env.heap[(obj, f"Item{i + 1}")] = v
            name = getattr(n, "argname", None) or (n.name if n.k in ("Name", "Field") else None)
            if name:
                env.heap[(obj, name)] = v
        taint = frozenset().union(*(v.taint for v in items)) if items else EMPTY
        return Val(T("ValueTuple", [v.t or T("object") for v in items]), taint, null="no", obj=obj)

    def e_With(self, e, env):
        v = self.ev(e.e, env)
        self.fill(e.init, v, env)
        return v

    def e_Pointed(self, e, env):
        v = self.ev(e.e, env)
        return Val(T(v.t.name) if v.t is not None and v.t.ptr else None, v.taint, clean=v.clean)

    def e_AddressOf(self, e, env):
        return Val(None, self.ev(e.e, env).taint)

    def e_StackAlloc(self, e, env, want=None):
        size = self.ev(e.size, env) if e.size is not None else UNKNOWN
        if self.listen:
            self.listen("size", self, e, dict(sizes=[size], env=env))
        self.count += 1
        obj = ("array", self.count, e.line)
        env.heap[(obj, "len")] = size.but(t=T("int"))
        return Val(T(e.type.name, (), 1), null="no", obj=obj)

    def e_Query(self, e, env):
        inner, v = env.copy(), UNKNOWN
        first = UNKNOWN
        for i, c in enumerate(e.clauses):
            if c.e is not None:
                v = self.ev(c.e, inner)
            if c.word in ("from", "join"):
                src = v
                if not i:
                    first = src
                inner.vars[c.name] = self.element(src, inner).but(own="query")
                if c.word == "join":
                    self.ev(c.left, inner)
                    self.ev(c.right, inner)
                    if c.into:
                        inner.vars[c.into] = Val(T("IEnumerable"))
            elif c.word == "let":
                inner.vars[c.name] = v
            elif c.word == "into":
                inner.vars[c.name] = Val()
            elif c.word == "where":
                self.refine(c.e, True, inner)
            for x in getattr(c, "more", []):
                self.ev(x, inner)
            if getattr(c, "by", None) is not None:
                self.ev(c.by, inner)
        t = T("IQueryable" if first.short in ("IQueryable", "DbSet", "Table") else "IEnumerable", [v.t] if v.t is not None else [])
        return Val(t, v.taint | first.taint, null="no", clean=v.clean if v.taint else first.clean)

    def e_Lambda(self, e, env):
        inner = env.copy()
        for p in e.params:
            inner.vars[p.name] = e.given.get(p.name, Val(p.type if p.type.short != "var" else None, own="lambda")) if getattr(e, "given", None) else Val(p.type if p.type.short != "var" else None, own="lambda")
        if e.body.k == "Block":
            out, loops, self.loops, m = [], self.loops, [], self.m
            if self.m is not None and "async" in self.m.mods:
                pass
            self.block(e.body, inner, out)
            self.loops, self.m = loops, m
            ret = None
            for v, _ in out:
                ret = join(ret, v) if ret is not None else v
        else:
            ret = self.ev(e.body, inner)
        for k, v in inner.heap.items():
            if k not in env.heap:
                env.heap[k] = v
        return Val(T("lambda"), null="no", own=("lambda", ret))

    def e_Cond(self, e, env, want=None):
        c = self.ev(e.cond, env)
        if c.const is True or c.const is False:
            self.refine(e.cond, c.const, env)
            return self.ev(e.then if c.const else e.other, env, want)
        a, b = env.copy(), env.copy()
        self.refine(e.cond, True, a)
        self.refine(e.cond, False, b)
        x, y = self.ev(e.then, a, want), self.ev(e.other, b, want)
        env.take(merge(a, b))
        if e.then.k == "ThrowExpr" or e.other.k == "ThrowExpr":
            env.take(b if e.then.k == "ThrowExpr" else a)
            return y if e.then.k == "ThrowExpr" else x
        return join(x, y)

    def e_SwitchExpr(self, e, env, want=None):
        self.yields.append([])
        self.switch(e, env, [])
        got = self.yields.pop()
        v = None
        for x, end in got:
            if x.own == "throw":
                continue
            v = join(v, x) if v is not None else x
            env.take(merge(env, end))
        env.dead = env.dead and v is None and bool(got)
        return v or UNKNOWN

    def e_NewArray(self, e, env, want=None):
        sizes = [self.ev(x, env) for x in e.sizes]
        if self.listen:
            self.listen("size", self, e, dict(sizes=sizes, env=env))
        t = e.type if e.type.name != "?" else want
        if e.init is not None:
            v = self.e_ArrayInit(e.init, env, t)
            if t is None or t.short == "var":
                inner = [x.v.t for x in e.init.items if getattr(x, "v", None) is not None and x.v.t is not None]
                v = v.but(t=T(inner[0].name, inner[0].args, inner[0].dims + 1) if inner else None)
            return v
        self.count += 1
        obj = ("array", self.count, e.line)
        if sizes:
            env.heap[(obj, "len")] = sizes[0].but(t=T("int"), lo=True) if len(sizes) == 1 else Val(T("int"), lo=True, hi=True)
        return Val(T(t.name, t.args, t.dims), null="no", obj=obj)

    def e_ArrayInit(self, e, env, want=None):
        inner = T(want.name, want.args, want.dims - 1) if want is not None and want.dims else want.args[0] if want is not None and len(want.args) == 1 else None
        items = [self.ev(x.e if x.k == "Spread" else x, env, inner) for x in e.items]
        self.count += 1
        obj = ("array", self.count, e.line)
        env.heap[(obj, "#items")] = tuple((i, v) for i, v in enumerate(items[:60]))
        if not any(x.k == "Spread" for x in e.items) and (want is None or want.dims):
            env.heap[(obj, "len")] = Val(T("int"), const=len(items))
        taint = frozenset().union(*(v.taint for v in items)) if items else EMPTY
        return Val(want, taint, null="no", obj=obj, clean=frozenset.intersection(*(frozenset(v.clean) for v in items if v.taint)) if taint else EMPTY)

    def e_Unary(self, e, env):
        v = self.ev(e.e, env)
        if e.op in ("++", "--"):
            if self.listen:
                self.listen("step", self, e, dict(value=v, env=env))
            new = v.but(const=wrap(v.const + (1 if e.op == "++" else -1), v.short) if isinstance(v.const, (int, float)) and not isinstance(v.const, bool) else NO, nz=False)
            self.assign(e.e, new, env, e)
            return v if e.post else new
        if e.op == "!":
            return Val(T("bool"), const=not v.const if isinstance(v.const, bool) else NO)
        c = v.const
        if c is not NO and isinstance(c, (int, float)) and not isinstance(c, bool):
            c = -c if e.op == "-" else ~c if e.op == "~" and isinstance(c, int) else c
            return v.but(const=wrap(c, v.short))
        return v.but(lo=v.hi if e.op == "-" else v.lo, hi=v.lo if e.op == "-" else v.hi, const=NO)

    def e_Binary(self, e, env):
        op = e.op
        if op in ("&&", "||"):
            a = self.ev(e.left, env)
            if a.const is (op == "||"):
                return Val(T("bool"), const=a.const)
            inner = env.copy()
            self.refine(e.left, op == "&&", inner)
            b = self.ev(e.right, inner)
            env.take(merge(env, inner))
            if isinstance(a.const, bool):
                return Val(T("bool"), const=b.const if isinstance(b.const, bool) else NO)
            return Val(T("bool"), const=b.const if b.const is (op == "||") else NO)
        if op == "??":
            a = self.ev(e.left, env)
            inner = env.copy()
            b = self.ev(e.right, inner)
            if b.own == "throw":
                self.set_known(e.left, env, null="no")
                return a.but(null="no", t=T(a.t.name, a.t.args, a.t.dims) if a.t is not None else None)
            env.take(merge(env, inner))
            if a.null == "yes":
                return b
            v = join(a.but(null="no", t=T(a.t.name, a.t.args, a.t.dims) if a.t is not None else None), b)
            return v.but(null=b.null, const=a.const if a.const is not NO and a.const is not None else NO)
        if op == "..":
            return Val(T("Range"), (self.ev(e.left, env).taint if e.left is not None else EMPTY) | (self.ev(e.right, env).taint if e.right is not None else EMPTY))
        a, b = self.ev(e.left, env), self.ev(e.right, env)
        if self.listen:
            self.listen("binary", self, e, dict(left=a, right=b, env=env))
        if op in ("==", "!=", "<", ">", "<=", ">="):
            c = NO
            x, y = a.const, b.const
            if x is not NO and y is not NO and not isinstance(x, (N,)) and x is not None and y is not None:
                try:
                    x, y = num(x, a.short), num(y, b.short)
                    c = {"==": x == y, "!=": x != y, "<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op]
                except TypeError:
                    c = NO
            elif op in ("==", "!=") and (a.null == "yes" and b.null in ("yes", "no") or b.null == "yes" and a.null == "no"):
                c = (a.null == b.null) == (op == "==")
            return Val(T("bool"), const=c)
        text = op == "+" and ("string" in (a.short, b.short) or isinstance(a.const, str) and a.short != "char" or isinstance(b.const, str) and b.short != "char")
        taint = a.taint | b.taint
        clean = a.clean & b.clean if a.taint and b.taint else a.clean if a.taint else b.clean
        if a.taint and is_num(a) and text:
            clean = b.clean if b.taint else frozenset(["num"])
        if text:
            c = NO
            if a.const is not NO and b.const is not NO:
                c = as_text(a) + as_text(b)
                if len(c) > 4000:
                    c = NO
            if a.taint and b.taint and is_num(b) and not is_num(a):
                clean = a.clean
            return Val(T("string"), taint, c, "no", clean=clean - {"canon", "redirect", "prefix"} - ({"path"} if a.taint and b.taint else EMPTY), own=("concat", e))
        t = wider(a, b, op)
        c = NO
        if a.const is not NO and b.const is not NO:
            c = compute(op, num(a.const, a.short), num(b.const, b.short), t)
        elif op == "%" and isinstance(b.const, int) or op == "&" and (isinstance(b.const, int) and b.const >= 0 or isinstance(a.const, int) and a.const >= 0):
            top = b.const if op == "%" else next((x.const for x in (b, a) if isinstance(x.const, int)), 0) + 1
            return Val(T(t), taint, NO, lo=op == "&" or a.lo or a.short in UNSIGNED, hi=True, clean=clean | {"num"}, own=("upto", abs(top)))
        lo, hi = a.lo and (b.lo or not b.taint), a.hi and (b.hi or not b.taint)
        top = [abs(v.const) if isinstance(v.const, int) else max(map(abs, RANGE[v.short])) if v.short in SMALL else 65535 if v.own == "small" else 1 << 40 for v in (a, b)]
        if op in "+-&|^" and sum(top) < 1 << 31 or op == "*" and top[0] * top[1] < 1 << 31:      # it fits into an int, and maybe not into the small type again
            up = any(v.taint and not v.hi for v in (a, b))
            down = any(v.taint and not v.lo and v.short not in UNSIGNED for v in (a, b)) if op != "-" else bool(a.taint and not a.lo or b.taint and not b.hi)
            what = "" if op in "&|^" else "NUM-02" if op == "-" and down or op == "*" and down and not up else "NUM-01" if op != "-" and up else ""
            return Val(T(t), taint, c, lo=True, hi=True, clean=clean | {"num"}, own="small" if op in "&|^" else ("wide", what, e) if taint else None)
        if op == ">>>" or op == ">>" and a.short in UNSIGNED or op == "/" and isinstance(b.const, (int, float)) and abs(b.const) > 1:
            lo = hi = True
        own = next((v.own for v, w in ((a, b), (b, a)) if isinstance(v.own, tuple) and v.own[0] == "upto" and w.const is not NO), None) if op in "+-" else None
        return Val(T(t) if t else None, taint, c, lo=lo and op != "-", hi=hi, clean=clean, own=own)

    def assign(self, target, v, env, node):
        while target.k in ("Cast", "Checked"):
            target = target.e
        if target.k in ("Name", "Field") and dotted(target):
            self.forget_calls(dotted(target).split(".")[0], env)
        if target.k in ("Decl",):
            env.vars[target.name] = self.fit(v, target.type if target.type.short != "var" else v.t)
        elif target.k in ("Tuple", "Call") and (target.k == "Tuple" or target.name == "var"):
            for i, x in enumerate(target.items if target.k == "Tuple" else target.args):
                got = env.heap.get((v.obj, f"Item{i + 1}")) if v.obj else None
                got = got or Val(v.t.args[i] if v.t is not None and len(v.t.args) > i else None, v.taint, clean=v.clean)
                if target.k == "Call" and x.k == "Name":
                    env.vars[x.name] = got
                else:
                    self.assign(x, got, env, node)
        elif target.k == "Name":
            if target.name == "_" and "_" not in env.vars:
                return
            if target.name in env.vars:
                old = env.vars[target.name]
                t = old.t
                if v.obj is not None and v.t is not None and t is not None and v.t.name not in PRIMITIVE and self.p.look(v.t.name, self.u) or t is not None and t.short in WIDE:
                    t = v.t or t
                env.vars[target.name] = self.fit(v, t) if t is not None else v
                if self.listen:
                    self.listen("store", self, node, dict(name=target.name, value=env.vars[target.name], type=t, env=env, var=None))
            else:
                self.write_field(None, target.name, v, env, target)
                if self.listen:
                    f = getattr(target, "field", None)
                    self.listen("store", self, node, dict(name=target.name, value=v, type=f[1].type if f else v.t, env=env, var=None, field=f))
        elif target.k == "Field":
            cls = self.type_name(target.target, env)
            recv, short = UNKNOWN, cls or ""
            if cls:
                c = self.p.look(cls, self.u)
                if c:
                    self.write_field(c, target.name, v, env, target)
            else:
                recv = self.ev(target.target, env)
                self.deref(target.target, recv, target, env, "field")
                short = recv.short
                self.write_field(recv if target.target.k != "This" else env.vars.get("this", UNKNOWN), target.name, v, env, target)
            if self.listen:
                f = getattr(target, "field", None)
                self.listen("store", self, node, dict(name=target.name, value=v, type=f[1].type if f else v.t, env=env, var=None, field=f))
                self.listen("put", self, node, dict(short=short.rsplit(".", 1)[-1], name=target.name, value=v, recv=recv, env=env, right=getattr(node, "right", None), project=self.p.look(short, self.u) is not None))
        elif target.k == "Index":
            a, i = self.ev(target.a, env), self.ev(target.i, env)
            self.deref(target.a, a, target, env, "index")
            if self.listen:
                self.listen("index", self, target, dict(array=a, index=i, env=env, write=v))
                self.listen("put", self, node, dict(short=a.short, name="Item", value=v, recv=a, env=env, right=getattr(node, "right", None), key=i, project=False))
            if a.obj:
                old = env.heap.get((a.obj, "#items"), ())
                key = i.const if isinstance(i.const, (int, str)) else None
                if key is not None:
                    env.heap[(a.obj, "#items")] = tuple(x for x in old if x[0] != key)[:60] + ((key, v),)
                else:
                    env.heap[(a.obj, "#items")] = (old + ((None, v),))[-60:]
            elif v.taint:
                self.set_known(target.a, env, taint=a.taint | v.taint, clean=v.clean)

    @staticmethod
    def forget_calls(root, env):
        for k in [k for k in env.vars if k[:6] == "#call " and (not root or re.search(rf"\b{re.escape(root)}\b", k[6:]) or "." not in k[6:].split("(")[0])]:
            del env.vars[k]

    def e_Assign(self, e, env):
        if e.op == "=":
            want = env.vars[e.left.name].t if e.left.k == "Name" and e.left.name in env.vars else None
            if want is None and e.left.k in ("Name", "Field"):
                f = self.p.field(self.c, e.left.name)[1] if self.c is not None and (e.left.k == "Name" or e.left.target.k == "This") else None
                want = f.type if f is not None else None
            v = self.ev(e.right, env, want)
        elif e.op == "??=":
            old = self.ev(e.left, env)
            v = join(old.but(null="no"), self.ev(e.right, env)).but(null="no")
        elif e.op in ("+=", "-=") and self.is_event(e, env):
            self.ev(e.right, env)
            return UNKNOWN
        else:
            op = e.op[:-1]
            node = getattr(e, "calc", None)
            if node is None:
                node = e.calc = N("Binary", e.line, op=op, left=e.left, right=e.right, at=e.line, compound=True)
            v = self.ev(node, env)
        if self.listen and e.op != "=":
            self.listen("compound", self, e, dict(value=v, env=env))
        self.assign(e.left, v, env, e)
        return v

    def is_event(self, e, env):
        """a.Changed += handler"""
        r = e.right
        if r.k == "Lambda" or r.k == "New" and r.type.short.endswith(("Handler", "Callback", "EventArgs")):
            if r.k == "Lambda":
                self.message(e, r)
            return True
        name = e.left.name if e.left.k in ("Name", "Field") else ""
        f = self.p.field(self.c, name)[1] if name and self.c is not None and name not in env.vars else None
        if f is not None:
            return f.what == "event"
        return r.k in ("Name", "Field") and (self.p.method(self.c, r.name, [UNKNOWN, UNKNOWN]) is not None or self.p.method(self.c, r.name, [UNKNOWN]) is not None) and r.name not in env.vars and self.p.field(self.c, r.name)[1] is None

    @staticmethod
    def message(e, r):
        """A function that is called with what came from outside."""
        name = e.left.name if e.left.k in ("Name", "Field") else ""
        if re.search(r"(?i)message|received|packet", name) and r.params:
            p = r.params[-1]
            r.given = {p.name: Val(p.type if p.type.short != "var" else None, frozenset([f"message ({p.name})"]))}

    # calls
    def fill(self, init, v, env):
        """{ A = 1, B = 2 } or { x, y } after new."""
        if init is None:
            return
        for x in init.items:
            if x.k == "Assign" and x.left.k == "Name":
                c = self.p.look(v.t.name, self.u) if v.t is not None else None
                f = self.p.field(c, x.left.name)[1] if c is not None else None
                if x.right.k == "Init":
                    inner = self.read_field(v, x.left.name, x.left, env) or UNKNOWN
                    self.fill(x.right, inner, env)
                    continue
                value = self.ev(x.right, env, f.type if f is not None else None)
                self.write_field(v, x.left.name, value, env, x.left)
                if self.listen:
                    self.listen("put", self, x, dict(short=v.short, name=x.left.name, value=value, recv=v, env=env, right=x.right, project=c is not None))
            elif x.k == "Assign":                            # [key] = value
                k, value = self.ev(x.left.args[0], env) if x.left.args else UNKNOWN, self.ev(x.right, env) if x.right.k != "Init" else UNKNOWN
                if v.obj:
                    env.heap[(v.obj, "#items")] = env.heap.get((v.obj, "#items"), ()) + ((k.const if isinstance(k.const, (int, str)) else None, value),)
                if self.listen:
                    self.listen("put", self, x, dict(short=v.short, name="Item", value=value, recv=v, env=env, right=x.right, key=k, project=False))
            else:
                parts = [self.ev(y, env) for y in x.items] if x.k == "Init" else [self.ev(x, env)]
                if v.obj:
                    old = env.heap.get((v.obj, "#items"), ())
                    key = parts[0].const if len(parts) > 1 and isinstance(parts[0].const, (int, str)) else len(old) if len(parts) == 1 else None
                    env.heap[(v.obj, "#items")] = (old + ((key, parts[-1]),))[:60]

    def e_New(self, e, env, want=None):
        args = [self.ev(a, env) for a in e.args]
        self.count += 1
        obj = ("new", self.count, e.line)
        typ_ = want if e.type.name == "?" and want is not None else e.type
        full = self.full(typ_.name)
        short = full.rsplit(".", 1)[-1]
        e.full, e.short = full, short
        taint = frozenset().union(*(a.taint for a in args)) if args else EMPTY
        v = Val(T(typ_.name if typ_.name != "?" else "", typ_.args), null="no", obj=obj)
        c = self.p.look(typ_.name, self.u)
        if self.listen:
            self.listen("new", self, e, dict(full=full, short=short, args=args, env=env, cls=c, value=v))
        if c is not None:
            for k in self.lineage(c):
                for part in k.parts:
                    for f in part.fields:
                        if not f.mods & {"static", "const"} and f.init is not None and (f.what != "prop" or f.auto):
                            env.heap[(obj, f.name)] = self.init_value(part, f, None) if f.init.k not in ("New", "NewArray", "ArrayInit") else Val(f.type, null="no", obj=("field", obj, f.name))
            m = self.p.method(c, "<init>", args, above=False)
            for p, a in zip(c.components, args):
                if c.kind.startswith("record"):
                    env.heap[(obj, p.name)] = a.but(t=p.type)
            if m is not None and m.body is not None:
                self.chain(m, args, v, env)
                self.follow(m, args, v, env)
            self.fill(e.init, v, env)
            return v
        if short in ("string", "StringBuilder", "StringReader"):
            a = args[0] if args else Val(T("string"), const="")
            val = a.but(t=T("string"), null="no", const=a.const if isinstance(a.const, str) else NO) if short == "string" or args and a.short not in ("int",) else Val(T("string"), const="", null="no")
            if short == "string":
                return val.but(obj=None)
            env.heap[(obj, "#text")] = val
            return v.but(taint=val.taint, clean=val.clean)
        if short in csapi.NEW_SOURCES and csapi.NEW_SOURCES[short]:
            kind = csapi.NEW_SOURCES[short]
            clean = frozenset().union(*(a.clean for a in args)) if args else EMPTY
            return v.but(taint=frozenset([f"{kind} (line {e.line})"]) if not taint else taint, clean=EMPTY if not taint else clean)
        if args and args[0].obj is not None and short.endswith(("Stream", "Writer")):
            env.heap[(obj, "#into")] = Val(obj=args[0].obj)
        if not taint and args and args[0].short in ("NetworkStream", "SslStream", "NegotiateStream", "PipeStream", "NamedPipeServerStream", "NamedPipeClientStream") and (short in csapi.WRAPS or short.endswith(("Reader", "Stream"))):
            taint = frozenset([f"network (line {e.line})"])
            v = v.but(taint=taint)
        elif short == "StreamReader" and args and args[0].short in ("string",):
            v = v.but(taint=frozenset([f"file (line {e.line})"]))
        elif taint and (short in csapi.WRAPS or short.endswith(("Stream", "Reader", "Exception", "Args", "Message", "Result"))):
            dirty = [a for a in args if a.taint]
            c0 = frozenset.intersection(*(frozenset(a.clean) for a in dirty)) if dirty else EMPTY
            v = v.but(taint=taint, clean=c0)
        if short in ("List", "Dictionary", "HashSet", "Queue", "Stack", "ArrayList", "Hashtable", "LinkedList", "SortedDictionary", "SortedList", "ConcurrentDictionary", "ConcurrentQueue", "ConcurrentBag", "Collection", "ObservableCollection", "SortedSet", "NameValueCollection", "StringCollection"):
            if args and args[0].obj and (args[0].obj, "#items") in env.heap:
                env.heap[(obj, "#items")] = env.heap[(args[0].obj, "#items")]
            else:
                env.heap[(obj, "#items")] = ()
        self.fill(e.init, v, env)
        return v

    def chain(self, m, args, v, env):
        """: this(...) and : base(...)"""
        if m.chain is None:
            return
        keep = self.u, self.c, self.m, self.own
        inner = Env({p.name: a for p, a in zip(m.params, args)}, env.heap)
        inner.vars["this"] = v
        self.u, self.c, self.m, self.own = m.cls.unit, m.cls, m, False
        got = [self.ev(a, inner) for a in m.chain.args]
        c = m.cls if m.chain.name == "this" else next(iter(self.p.above(m.cls)), None)
        to = self.p.method(c, "<init>", got, above=False) if c is not None else None
        if to is not None and to is not m and to.body is not None and to not in self.stack:
            self.follow(to, got, v, inner)
        self.u, self.c, self.m, self.own = keep
        env.heap = inner.heap

    def lineage(self, c):
        out, k, seen = [], c, set()
        while k is not None and id(k) not in seen:
            seen.add(id(k))
            out.append(k)
            k = next((p for p in self.p.above(k) if p.kind != "interface"), None)
        return reversed(out)

    def e_Call(self, e, env):
        name, target, recv, cls, static, m, ext = e.name, e.target, UNKNOWN, None, False, None, False
        if target is None:
            recv = env.vars.get("this", UNKNOWN)
            args = self.arguments(e, env)
            if name in env.vars:                             # a delegate in a variable
                f = env.vars[name]
                name, recv, cls = "Invoke", f, f.short
            else:
                m = self.p.method(self.c, name, args)
                if m is None:
                    k = self.static_import(name, "method")
                    if k is not None:
                        m = self.p.method(k, name, args, above=False)
                    else:
                        for full, how, _, _, _ in self.u.imports:
                            if how == "static" and any(f"{t}.{name}" in x for x in (csapi.RETURNS, csapi.SOURCES) for t in (T(full).short,)):
                                cls, static = T(full).short, True
                if m is None and cls is None and self.c is not None:       # inherited from a class of a library
                    k = self.c
                    while k is not None and not cls:
                        cls = next((a for a in self.p.ancestors(k) if self.p.look(a, self.u) is None), "")
                        k = k.outer
        else:
            tn = self.type_name(target, env)
            if tn:
                k = self.p.look(tn, self.u)
                cls, static = k.full if k else self.full(tn), True
                args = self.arguments(e, env)
                m = self.p.method(k, name, args, above=False) if k else None
            else:
                recv = self.ev(target, env)
                args = self.arguments(e, env, recv)
                k = None
                if target.k == "Super":
                    k = next(iter(self.p.above(self.c)), None) if self.c is not None else None
                    cls = k.full if k else next(iter(self.p.ancestors(self.c)), "") if self.c is not None else ""
                elif recv.t is not None:
                    k = self.p.look(recv.t.name, self.u) if not recv.t.dims else None
                    cls = k.full if k else self.class_of(recv)
                m = self.p.method(k, name, args, above=False) if k else None
                if m is None:
                    x = self.p.extension(name, recv, args, self.u)
                    if x is not None:
                        m, ext = x, True
                if not ext:
                    self.deref(target, recv, e, env, "call")
        short = (cls or (m.cls.full if m is not None else "")).rsplit(".", 1)[-1]
        if static and self.p.look(cls, self.u) is None:
            short = T(short).short
        if any(k[:5] == "#call" for k in env.vars):
            known = env.vars.get("#call " + show(e))
            if known is not None:
                e.full, e.short, e.is_static = cls or "", short, static
                return known
            if CHANGES.match(name):
                self.forget_calls(dotted(target) if target is not None else "", env)
        full = cls or (m.cls.full if m is not None else "")
        info = dict(full=full, short=short, name=name, recv=recv, args=args, env=env, method=m, static=static)
        e.full, e.short, e.is_static = full, short, static
        if m is not None:
            e.goes = m
            if self.own and m is not self.m:
                self.called.add(id(m))
        if self.listen:
            self.listen("call", self, e, info)
        if m is not None:
            v = self.enter(m, ([recv] if ext else []) + args, UNKNOWN if ext else recv, env, e)
            if v is not None:
                if v.null in ("yes", "maybe"):
                    sure = isinstance(recv.obj, tuple) and recv.obj[0] == "new"
                    v = v.but(null="" if self.p.replaced(m) and not sure else v.null, why=e.line)
                elif v.const is not NO and (target is None or target.k != "Super") and not static and not (isinstance(recv.obj, tuple) and recv.obj[0] == "new") and self.p.replaced(m):
                    v = v.but(const=NO)                      # a class below may answer something else
                info["result"] = v
                if self.listen:
                    self.listen("result", self, e, info)
                return v
            for a in e.args:
                if a.k == "RefArg" and a.mode != "in":
                    self.assign(a.e, Val(a.e.type if a.e.k == "Decl" and a.e.type.short != "var" else None), env, a)
        v = self.library(e, short, name, recv, args, env, static)
        if name in ("GetBytes", "GetChars") and len(args) > 1 and v.t is not None and v.t.dims and (len(args) > 3 or args[1].t is not None and (args[1].t.dims or args[1].t.short in ("Span", "Memory"))):
            v = Val(T("int"), lo=True, hi=True)              # writes into a buffer, and gives back how much
        if name in COUNTS and v.taint and v.t is not None and (v.t.name in ("int", "long") or v.t.short in ("Task", "ValueTask") and v.t.args and v.t.args[0].name == "int"):
            v = v.but(taint=EMPTY)
        if getattr(e, "maybe", False) and v.null != "yes" and recv.null in ("yes", "maybe"):
            v = v.but(null="maybe", why=e.line)
        info["result"] = v
        if self.listen:
            self.listen("result", self, e, info)
        return v

    def arguments(self, e, env, recv=None):
        out = []
        for a in e.args:
            if a.k == "Lambda":
                if not getattr(a, "fixed_given", False):
                    a.given = getattr(a, "given", None) or {}
                    if recv is not None and (recv.taint or recv.t is not None and recv.t.args or recv.t is not None and recv.t.dims):
                        item = self.element(recv, env)
                        a.given = {p.name: item.but(t=p.type if p.type.short != "var" else item.t, own="lambda") for p in a.params[:1]}
                    if e.name in ("MapGet", "MapPost", "MapPut", "MapDelete", "MapPatch", "MapMethods") or e.name == "On" and len(e.args) > 1:
                        a.given = {p.name: Val(p.type if p.type.short != "var" else None, frozenset([f"web request ({p.name})"])) for p in a.params if p.type.short not in csapi.NOT_WEB_TYPES and not (p.type.short[:1] == "I" and p.type.short[1:2].isupper())}
            out.append(self.ev(a, env))
        return out

    def enter(self, m, args, recv, env, e=None):
        """The result of a call into the project's own code. None when there is no code to follow."""
        c = self.p.look(recv.t.name, self.u) if recv.obj is not None and recv.t is not None and not recv.t.dims else None
        if c is not None and not m.mods & {"static", "private"} and m.outer is None:
            m = self.p.method(c, m.name, args, above=False) or m
        todo = self.p.bodies(m)
        if not todo:
            return None
        out = None
        for x in todo:
            v = self.follow(x, args, recv, env, e)
            out = join(out, v) if out is not None else v
        if m.ret is not None and m.ret.short in ("Task", "ValueTask") and "async" in m.mods:
            out = out.but(t=m.ret)
        return out

    def interesting(self, m, args, recv, env):
        """Data from outside is followed as deep as CALLS says; constants, null and state only a few calls deep."""
        if any(a.taint for a in args) or recv.taint:
            return True
        if len(self.stack) >= 3:
            return False
        if any(a.const is not NO or a.null == "yes" or a.obj is not None and a.obj[0] != "field" for a in args):
            return True
        if recv.obj is not None and recv.obj[0] == "new" or m.cls is self.c and env.heap:
            return True
        return bool(env.heap) and any(k[0] == "static" for k in env.heap)

    def follow(self, m, args, recv, env, e=None):
        """Run the code of a method with these values."""
        if m.body is None or len(self.stack) >= CALLS or m in self.stack or self.steps > WORK or not self.interesting(m, args, recv, env):
            self.lose(m, e, env)
            return self.summary(m)
        keep = self.u, self.c, self.m, self.own, self.loops, self.yields
        self.stack.append(m)
        inner = Env({}, env.heap)
        if m.outer is not None:                              # a function inside sees the variables around it
            inner.vars = dict(env.vars)
        named = {getattr(a, "argname", None): v for a, v in zip(e.args if e is not None else (), args[len(args) - len(e.args):] if e is not None else ())}
        for i, p in enumerate(m.params):
            if p.varargs and (len(args) != len(m.params) or not args[i].short.endswith("[]")):
                rest = args[i:]
                self.count += 1
                obj = ("array", self.count, m.line)
                inner.heap[(obj, "#items")] = tuple(enumerate(rest))
                inner.vars[p.name] = Val(p.type, frozenset().union(*(a.taint for a in rest)) if rest else EMPTY, null="no", obj=obj)
                break
            if p.name in named or i < len(args):
                a = named.get(p.name) or args[i]
                k = self.p.look(a.t.name, keep[0]) if a.t is not None and a.obj is not None and not a.t.dims else None
                inner.vars[p.name] = a if k is not None and k.name != p.type.short else self.fit(a, p.type)
            elif p.init is not None:
                inner.vars[p.name] = self.quiet(p.init, Env()).but(t=p.type)
        if "static" not in m.mods:
            inner.vars["this"] = recv if recv.obj is not None else recv.but(obj=("this", m.cls.full), t=T(m.cls.name))
        self.u, self.c, self.m, self.own, self.loops, self.yields = m.cls.unit, m.cls, m, False, [], []
        out = []
        self.block(m.body, inner, out)
        self.u, self.c, self.m, self.own, self.loops, self.yields = keep
        self.stack.pop()
        if e is not None:
            shift = len(args) - len(e.args)
            for i, p in enumerate(m.params):                 # out and ref bring values back
                j = i - shift
                if p.mods & {"out", "ref"} and 0 <= j < len(e.args) and e.args[j].k == "RefArg":
                    self.assign(e.args[j].e, inner.vars.get(p.name, UNKNOWN).but(null=inner.vars.get(p.name, UNKNOWN).null if not inner.dead else ""), env, e)
        heaps = [h for _, h in out] + ([inner.heap] if not inner.dead else [])
        if heaps:
            h = Env({}, heaps[0])
            for x in heaps[1:]:
                h = merge(h, Env({}, x)) if x is not h.heap else h
            env.heap = h.heap
        ret = None
        for v, _ in out:
            if v.own != "throw":
                ret = join(ret, v) if ret is not None else v
        ret = ret or UNKNOWN
        if m.ret is not None and (ret.t is None or m.ret.name in PRIMITIVE):
            ret = ret.but(t=m.ret)
        return ret

    def lose(self, m, e, env):
        """out and ref of a method that was not followed: nothing is known."""
        if e is not None:
            for a in e.args:
                if a.k == "RefArg" and a.mode != "in":
                    self.assign(a.e, Val(a.e.type if a.e.k == "Decl" and a.e.type.short != "var" else None), env, a)

    def summary(self, m):
        """What a method gives back when nothing is known about its arguments."""
        if id(m) in self.summaries:
            return self.summaries[id(m)]
        if id(m) in self.busy or len(self.busy) > 25 or m.body is None:
            return Val(m.ret)
        self.busy.add(id(m))
        keep = self.u, self.c, self.m, self.own, self.listen, self.stack, self.steps, self.loops, self.yields
        self.u, self.c, self.m, self.own, self.listen, self.stack, self.steps, self.loops, self.yields = m.cls.unit, m.cls, m, False, None, [m], 0, [], []
        env = Env({p.name: Val(p.type, own="param") for p in m.params})
        env.vars["this"] = Val(T(m.cls.name), obj=("this", m.cls.full))
        out = []
        self.block(m.body, env, out)
        self.u, self.c, self.m, self.own, self.listen, self.stack, self.steps, self.loops, self.yields = keep
        ret = None
        for v, _ in out:
            v = v.but(obj=None)
            if v.own != "throw":
                ret = join(ret, v) if ret is not None else v
        ret = (ret or UNKNOWN)
        if m.ret is not None and (ret.t is None or m.ret.name in PRIMITIVE):
            ret = ret.but(t=m.ret)
        self.busy.discard(id(m))
        self.summaries[id(m)] = ret
        return ret

    def library(self, e, short, name, recv, args, env, static):
        """The result of a call into a library."""
        t = self.ret_type(short, name) or (self.ret_type("Enumerable", name) if not static and name in LINQ else None)
        if short not in ("List", "Dictionary") and env.heap:
            args = [self.deep(a, env) for a in args]
        for a, n in zip(args, e.args):
            if isinstance(a.obj, tuple) and a.obj[0] == "new" and a.t is not None and self.p.look(a.t.name, self.u) is not None:
                for k in [k for k, v in env.heap.items() if k[0] == a.obj and isinstance(v, Val) and v.null == "yes"]:
                    env.heap[k] = env.heap[k].but(null="")       # the library may have set it
                if not static or short not in ("Console",):
                    for k in [k for k, v in env.heap.items() if k[0] == a.obj and isinstance(v, Val) and v.const is not NO and not str(k[1]).startswith("#")]:
                        env.heap[k] = env.heap[k].but(const=NO)
        taint, clean = recv.taint, recv.clean
        for a in args:
            if a.taint:
                clean = clean & a.clean if taint else a.clean
                taint = taint | a.taint
        # text objects and collections change in place
        if short == "StringBuilder":
            return self.builder(e, name, recv, args, env)
        got = self.collection(e, name, recv, args, env, short) if not static else None
        if got is not None:
            return got
        if name.startswith("Write") and args and recv.obj is not None and short.endswith(("Stream", "Writer")):
            x = recv.obj
            for _ in range(4):
                if args[0].taint:
                    env.heap[(x, "#items")] = env.heap.get((x, "#items"), ()) + ((None, args[0]),)
                nxt = env.heap.get((x, "#into"))
                if nxt is None:
                    break
                x = nxt.obj
            return Val(T("Task") if name.endswith("Async") else None)
        if name in ("ToArray", "ToString", "GetBuffer", "GetStringBuilder") and recv.obj is not None and not recv.taint:
            got = self.deep(recv, env)
            if got.taint:
                return Val(t or T("byte[]"), got.taint, null="no", clean=got.clean)
        self.outs(e, short, name, recv, args, env, taint, clean, static)
        if name in ("ConfigureAwait", "AsTask", "AsEnumerable", "AsReadOnly", "ToList", "ToArray", "Clone", "AsSpan", "AsMemory", "AsQueryable", "GetAwaiter", "ToImmutableList", "ToImmutableArray", "ToHashSet") and recv.t is not None:
            if name == "ToArray" and recv.t.args:
                return recv.but(t=T(recv.t.args[-1].name, recv.t.args[-1].args, recv.t.args[-1].dims + 1), null="no")
            return recv.but(null="no", t=T("List", recv.t.args or [T(recv.t.name, recv.t.args, recv.t.dims - 1)] if recv.t.dims else recv.t.args) if name == "ToList" and (recv.t.args or recv.t.dims) else recv.t)
        if name == "GetResult" and recv.t is not None and recv.t.short in ("Task", "ValueTask"):
            return self.unwrap(recv)
        if name == "Run" and short == "Task" or name in ("StartNew",) and short == "TaskFactory":
            own = args[0].own if args else None
            v = own[1] if isinstance(own, tuple) and own[0] == "lambda" and own[1] is not None else UNKNOWN
            return Val(T("Task", [v.t] if v.t is not None else []), v.taint, clean=v.clean, null="no")
        src = self.lookup(csapi.SOURCES, short, name)
        if src == "random":
            lim = next((a.const for a in reversed(args) if isinstance(a.const, int)), None)
            if args and lim is not None:
                return Val(t, own=("upto", lim, "random"), lo=len(args) == 1 or isinstance(args[0].const, int) and args[0].const >= 0, hi=True)
            if args:
                return Val(t, lo=True, hi=True)
        if src:
            if src == "environment" and args and isinstance(args[0].const, str) and SYSTEM.match(args[0].const):
                src = "setting"                              # set by the system or by the installation
            here = src if src in csapi.QUIET else f"{src} (line {e.line})"
            null = "maybe" if self.lookup(csapi.MAYBE_NULL, short, name) and not (name == "GetValue" and len(args) > (2 if short == "Registry" else 1)) else ""
            if t is None and e.targs:
                t = e.targs[0]
            return Val(t, frozenset([here]) | (recv.taint if src not in csapi.QUIET else EMPTY), null=null, why=e.line, clean=frozenset(["num"]) if t is not None and t.name in NUMBERS and not t.dims else EMPTY)
        const = self.fold(short, name, recv, args)
        if const is not NO:
            return Val(t or (T("string") if isinstance(const, str) else T("bool") if isinstance(const, bool) else None), EMPTY, const, "no")
        if name in ("Substring", "Split", "Remove"):
            clean = clean - {"prefix", "redirect", "path"}
        tags = self.lookup(csapi.CLEAN, short, name) or (csapi.CLEAN.get("HttpUtility." + name) if name in ("HtmlEncode", "UrlEncode", "HtmlAttributeEncode") else None)
        if name == "Replace" and args and (short == "string" or short == "Regex"):
            pat = args[0].const if short == "string" else next((a.const for a in args[1:] if isinstance(a.const, str)), None) if static else recv.const
            if isinstance(pat, str) and (short == "string" and len(pat) <= 6 or short == "Regex"):
                tags = {k for k, bad in (("crlf", "\n\r"), ("html", "<&"), ("sql", "'"), ("ldap", "*()"), ("xml", "<&")) if any(x in pat for x in bad) and short == "string" or k == "crlf" and re.search(r"\\[rnR]", pat) or short == "Regex" and "[^" in pat}
                if short == "Regex" and "[^" in pat and not re.search(r"\[\^[^\]]*[./\\]", pat):
                    tags.add("path")
                clean = clean | recv.clean
        if name == "GetFullPath" and taint:
            clean = clean | {"canon"}
        if name in ("Combine", "Join") and short == "Path":
            clean = frozenset.intersection(*(frozenset(a.clean) for a in args if a.taint)) if any(a.taint for a in args) else EMPTY
        if tags:
            clean = frozenset(clean) | frozenset(tags)
        if t is not None and (t.name in NUMBERS or t.name in ("bool", "char", "DateTime", "TimeSpan", "Guid", "IPAddress")) and not t.dims:
            clean = frozenset(clean) | {"num"}
        if name in csapi.FLAT and (t is None or t.name in ("int", "bool", "long", "byte") or t.short == "Type" and short not in ("Type", "Assembly")):
            return Val(t or T("bool"), lo=name in ("Count", "GetHashCode"), hi=True, own=name)
        if short == "Math" and args:
            const_ = any(not a.taint for a in args)
            if name == "Abs":
                return Val(args[0].t, taint, lo=True, hi=args[0].hi, own="abs", clean=clean)
            if name in ("Min", "Max", "Clamp"):
                return Val(T(wider(args[0], args[1], "+")) if len(args) > 1 else args[0].t, taint, hi=name != "Max" and const_ or all(a.hi for a in args), lo=name != "Min" and const_ or all(a.lo for a in args), clean=clean)
            return Val(t or args[0].t, taint, lo=args[0].lo, hi=args[0].hi, own=name, clean=clean)
        null = "maybe" if self.lookup(csapi.MAYBE_NULL, short, name) or not static and name in ("FirstOrDefault", "SingleOrDefault", "LastOrDefault", "FirstOrDefaultAsync", "SingleOrDefaultAsync") else ""
        if null and name.startswith("Get") and short in ("Type", "TypeInfo", "Assembly") and args and isinstance(args[0].const, str):
            null = ""                                        # a fixed name in the own program
        if null and name in ("GetValue",) and len(args) > (2 if short == "Registry" else 1):
            null = ""
        if null and name.endswith("OrDefault") and recv.t is not None and recv.t.args and recv.t.args[-1].name in PRIMITIVE:
            null = ""
        keep = KEEPS.match(name) or short in ("string", "Convert", "Encoding", "Path", "Regex", "BitConverter", "Array", "Buffer", "Marshal") or short in INTS
        if not keep and not tags:
            taint = EMPTY
        if short in ("DbCommand", "HashAlgorithm", "SymmetricAlgorithm", "ICryptoTransform", "RSA", "Process") or csapi.LIKE.get(short) in ("DbCommand", "HashAlgorithm", "SymmetricAlgorithm") or name in ("CreateCommand", "CreateConnection", "GetHashCode", "GetType") and short not in ("Type", "Assembly"):
            taint = EMPTY
        if t is None and e.targs and name in ("Deserialize", "DeserializeObject", "Get", "GetValue", "ReadFromJsonAsync", "ToObject", "GetRequiredService", "GetService", "Cast", "OfType", "GetCustomAttribute", "Field"):
            t = e.targs[0] if name not in ("Cast", "OfType") else T("IEnumerable", e.targs)
        if t is None and recv.t is not None and recv.t.args and name in ("First", "FirstOrDefault", "Last", "LastOrDefault", "Single", "SingleOrDefault", "ElementAt", "Find", "Peek", "Dequeue", "Pop", "Take0", "Max0", "Min0"):
            t = recv.t.args[-1]
        if t is None and recv.t is not None and name in ("Where", "OrderBy", "OrderByDescending", "ThenBy", "Skip", "Take", "Distinct", "Reverse", "Concat", "Union", "Except", "Intersect", "AsNoTracking", "Include", "FindAll", "GetRange", "TakeWhile", "SkipWhile"):
            t = T("IQueryable" if recv.t.short in ("IQueryable", "DbSet", "Table") else "IEnumerable", recv.t.args or ([T(recv.t.name, recv.t.args, recv.t.dims - 1)] if recv.t.dims else []))
        if t is None and name in ("Select", "SelectMany") and args and isinstance(args[0].own, tuple) and args[0].own[0] == "lambda" and args[0].own[1] is not None:
            t = T("IQueryable" if recv.t is not None and recv.t.short in ("IQueryable", "DbSet") else "IEnumerable", [args[0].own[1].t] if args[0].own[1].t is not None else [])
        return Val(t, taint, null=null, clean=clean if taint else EMPTY, why=e.line if null else None)

    def outs(self, e, short, name, recv, args, env, taint, clean, static):
        """Values that a library writes into its arguments: TryParse(text, out n), Read(buffer, 0, n), TryGetValue(key, out v)."""
        src = {"Receive": "network", "ReceiveFrom": "network", "ReceiveAsync": "network"}.get(name) if short in ("Socket", "ClientWebSocket", "WebSocket", "UdpClient") else {"Read": "network", "ReadAsync": "network", "ReadExactly": "network", "ReadAtLeast": "network"}.get(name) if short in ("NetworkStream", "SslStream", "NamedPipeServerStream", "NamedPipeClientStream", "PipeStream") else "serial line" if short == "SerialPort" and name == "Read" else "plant value" if name in ("DBRead", "ReadArea", "ReadMultiVars") else None
        for a, v in zip(e.args, args):
            x = a.e if a.k == "RefArg" else a
            if a.k == "RefArg" and a.mode != "in":
                t = x.type if x.k == "Decl" and x.type.short != "var" else v.t
                if name == "TryParse" or name == "TryParseExact":
                    t = t or T(T(short).name)
                    got = Val(t, args[0].taint, clean=args[0].clean | {"num"}) if short not in ("Enum",) else Val(t, args[0].taint, clean=frozenset(["enum"]))
                elif name in ("TryGetValue", "TryDequeue", "TryPop", "TryPeek", "TryTake", "TryRemove"):
                    el = self.element(recv, env)
                    got = el.but(t=t or (recv.t.args[-1] if recv.t is not None and recv.t.args else None), null="maybe" if name == "TryGetValue" else "", why=e.line, const=NO)
                elif src:
                    got = Val(t, frozenset([f"{src} (line {e.line})"]))
                else:
                    got = Val(t, taint, clean=clean) if taint and name.startswith(("Try", "Read", "Get", "Decode")) else Val(t)
                if x.k == "Decl":
                    env.vars[x.name] = got
                else:
                    self.assign(x, got, env, a)
            elif (src or name in ("Read", "ReadAsync", "ReadExactly", "ReadBlock", "ReadExactlyAsync") and recv.taint) and (v.short.endswith("[]") or v.short in ("Memory", "Span", "ArraySegment")) and x.k in ("Name", "Field", "Call", "New"):
                here = frozenset([f"{src} (line {e.line})"]) if src else recv.taint
                while x.k in ("Call", "New") and (x.k == "New" and x.args or x.k == "Call" and x.target is not None):
                    x = x.target if x.k == "Call" else x.args[0]
                self.set_known(x, env, taint=v.taint | here, clean=EMPTY)
        if name in ("Copy", "BlockCopy", "ConstrainedCopy") and short in ("Array", "Buffer", "Marshal") and len(args) >= 3:
            i = 1 if short == "Array" and len(args) == 3 else 2
            if args[0].taint and i < len(args):
                self.set_known(e.args[i], env, taint=args[i].taint | args[0].taint, clean=args[0].clean)
        elif name in ("CopyTo", "CopyToAsync") and args and recv.taint:
            self.set_known(e.args[0], env, taint=args[0].taint | recv.taint, clean=recv.clean)

    @staticmethod
    def fold(short, name, recv, args):
        """Calls on constants that can be worked out."""
        s, a = recv.const, [x.const for x in args]
        if name == "GetBytes" and short == "Encoding" or name == "GetBytes" and a and isinstance(a[0], str):
            return a[0] if a and isinstance(a[0], str) else NO           # the text itself stands for its bytes
        if any(x is NO for x in a) and not (name == "Parse" and a and a[0] is not NO):
            return NO
        try:
            if isinstance(s, str) and short in ("string", ""):
                f = {"ToCharArray": lambda: s, "Trim": s.strip, "TrimStart": s.lstrip, "TrimEnd": s.rstrip, "ToLower": s.lower, "ToUpper": s.upper, "ToLowerInvariant": s.lower, "ToUpperInvariant": s.upper, "ToString": lambda: s,
                     "Substring": lambda: s[a[0]:a[0] + a[1] if len(a) > 1 else None], "Equals": lambda: s == a[0], "StartsWith": lambda: s.startswith(a[0]), "EndsWith": lambda: s.endswith(a[0]), "Contains": lambda: a[0] in s,
                     "IndexOf": lambda: s.find(a[0]) if isinstance(a[0], str) else -1, "Replace": lambda: s.replace(a[0], a[1])}.get(name)
                if f:
                    return f()
            if short in INTS and name == "Parse":
                return int(a[0])
            if short == "Convert" and name in ("ToInt32", "ToInt64", "ToInt16") and len(a) == 1 and isinstance(a[0], (int, str)):
                return int(a[0])
            if short == "string" and name in ("Concat",) and all(isinstance(x, str) for x in a):
                return "".join(a)
            if short == "string" and name == "IsNullOrEmpty" and isinstance(a[0], str):
                return not a[0]
            if short == "bool" and name == "Parse":
                return str(a[0]).lower() == "true"
            if short == "Math" and name in ("Sqrt", "Pow", "Floor", "Ceiling"):
                return {"Sqrt": lambda: a[0] ** 0.5, "Pow": lambda: float(a[0] ** a[1]), "Floor": lambda: float(a[0] // 1), "Ceiling": lambda: float(-(-a[0] // 1))}[name]()
            if short == "Math" and name in ("Min", "Max", "Abs"):
                return {"Min": min, "Max": max, "Abs": abs}[name](*a)
            if name == "ToString" and s is not NO and s is not None and not a and not isinstance(s, float):
                return as_text(recv)
        except (TypeError, ValueError, IndexError, AttributeError, KeyError, OverflowError):
            pass
        return NO

    def builder(self, e, name, recv, args, env):
        key = (recv.obj, "#text")
        text = env.heap.get(key) if recv.obj else None
        text = text if text is not None else Val(T("string"), recv.taint, clean=recv.clean)
        if name in ("Append", "AppendLine", "AppendFormat", "AppendJoin", "Insert", "Replace", "Remove", "Clear"):
            v = text
            if name in ("Append", "AppendLine") and args:
                a = args[0]
                c = NO
                if text.const is not NO and a.const is not NO and len(args) == 1:
                    c = str(text.const) + as_text(a) + ("\n" if name == "AppendLine" else "")
                    c = c if len(c) < 4000 else NO
                n = a.taint and is_num(a)
                v = Val(T("string"), text.taint | a.taint, c, "no", clean=(text.clean & a.clean if text.taint and a.taint and not n else text.clean if text.taint else a.clean | ({"num"} if n else EMPTY)))
            elif name == "Clear":
                v = Val(T("string"), const="", null="no")
            else:
                more = [a for a in args if a.taint]
                dirty = frozenset().union(*(a.taint for a in more)) if more else EMPTY
                clean = frozenset.intersection(*(frozenset(a.clean) | ({"num"} if is_num(a) else EMPTY) for a in more)) if more else EMPTY
                v = text.but(const=NO, taint=text.taint | dirty, clean=text.clean & clean if text.taint and more else clean if more else text.clean)
            if recv.obj:
                env.heap[key] = v
            else:
                x = e.target
                while x is not None and x.k == "Call" and x.name.startswith("Append"):
                    x = x.target
                if x is not None and v.taint:
                    self.set_known(x, env, taint=v.taint, clean=v.clean)
            return recv.but(taint=v.taint, clean=v.clean, null="no")
        if name == "ToString":
            return text.but(t=T("string"), null="no", const=text.const if not args else NO)
        return Val(self.ret_type("StringBuilder", name), text.taint, clean=text.clean)

    def collection(self, e, name, recv, args, env, short):
        """Lists, dictionaries, queues. None when it is something else."""
        key = (recv.obj, "#items")
        items = env.heap.get(key) if recv.obj else None
        kind = short
        for _ in range(4):
            if kind in ("List", "Dictionary") or kind not in csapi.LIKE:
                break
            kind = csapi.LIKE[kind]
        is_map = kind == "Dictionary"
        if items is None and kind not in ("List", "Dictionary"):
            return None
        el = recv.t.args[-1] if recv.t is not None and recv.t.args else None
        if name in ("Add", "TryAdd", "Enqueue", "Push", "Insert", "AddRange", "AddLast", "AddFirst", "Append0", "AddOrUpdate", "TryEnqueue") and args:
            v = args[-1]
            if name == "AddRange":
                v = self.element(v, env)
            k = args[0].const if is_map and isinstance(args[0].const, (int, str)) else None if is_map or name in ("Insert", "AddRange", "AddFirst") else len(items) if items is not None else None
            if items is not None:
                env.heap[key] = (tuple(x for x in items if not is_map or k is None or x[0] != k) + ((k, v),))[-60:]
            elif v.taint and e.target is not None:
                self.set_known(e.target, env, taint=recv.taint | v.taint, clean=v.clean if not recv.taint else recv.clean & v.clean)
            return Val(T("bool") if name.startswith("Try") or short == "HashSet" else None)
        if name == "Clear" and items is not None:
            env.heap[key] = ()
            return UNKNOWN
        if name in ("Remove", "RemoveAt", "RemoveAll", "RemoveRange") and items is not None:
            if is_map and isinstance(args[0].const, (int, str)) if args else False:
                env.heap[key] = tuple(x for x in items if x[0] != args[0].const)
            elif items:
                env.heap[key] = tuple((None, x) for _, x in items)
            return Val(T("bool") if name == "Remove" else None)
        if name in ("Dequeue", "Pop", "Peek", "First", "Last", "Single", "ElementAt", "TryPeek0", "GetValueOrDefault", "FirstOrDefault", "Find") and (items or recv.t is not None and recv.t.args):
            v = self.element(recv, env)
            null = "maybe" if name in ("FirstOrDefault", "Find", "GetValueOrDefault") and (v.t is None or v.t.name not in PRIMITIVE) and not (name == "GetValueOrDefault" and len(args) > 1) else v.null
            return v.but(null=null, why=e.line, t=v.t if not is_map or name != "GetValueOrDefault" else el)
        if name in ("ForEach",):
            return UNKNOWN
        return None


WIDE = {"object", "IEnumerable", "ICollection", "IList", "IDisposable", "Stream", "TextReader", "IDbConnection", "IDbCommand", "DbConnection", "DbCommand", "HashAlgorithm", "SymmetricAlgorithm", "dynamic", "IFormatter"}
UNSIGNED = {"byte", "ushort", "uint", "ulong", "char", "nuint"}
SPACES = {"System", "System.IO", "System.Text", "System.Net", "System.Data", "System.Web", "System.Linq", "System.Xml", "System.Threading", "System.Diagnostics", "System.Reflection", "System.Security", "System.Runtime"}
LINQ = {"Any", "All", "Count", "Contains", "SequenceEqual"}
KEEPS = re.compile(r"(Get|To|As|Read|Next|Decode|Encode|Parse|Format|Value|Sub|Trim|Concat|Join|Split|Group|Resolve|With|Copy|Escape|Unescape|Peek|Element|First|Last|Single|Select|Where|OrderBy|ThenBy|Take|Skip|Distinct|Cast|OfType|Aggregate|Find|Insert|Replace|Remove|Pad|Load|Deserialize|Content|Text|Combine|Append|Convert|Create|Download|Receive|Slice|Unprotect|Reverse|Zip|Union|Except|Max|Min|Sum|Average|Result|Wait|Clone|Normalize|Html|Raw|Match|Transform|Decrypt|Expand|Open|Map|Item|Dequeue|Pop|From)")


def wrap(v, t):
    """The number as this type stores it."""
    if t in ("float", "double", "decimal") and v is not NO:
        return float(v)
    if v is NO or t not in RANGE:
        return v
    if isinstance(v, str):
        return v if t == "char" else ord(v) if len(v) == 1 else NO
    lo, hi = RANGE[t]
    if isinstance(v, float):
        if v != v or abs(v) == float("inf"):
            return NO
        v = int(v)
    if t == "char":
        return chr(v & 0xFFFF)
    return (v - lo) % (hi - lo + 1) + lo


def num(v, t):
    return ord(v) if t == "char" and isinstance(v, str) and len(v) == 1 else v


def is_num(v):
    return v.t is not None and not v.t.dims and v.t.name in NUMBERS | {"bool", "Guid", "DateTime", "TimeSpan", "DateTimeOffset"} or "num" in v.clean


def as_text(v):
    c = v.const
    return "True" if c is True else "False" if c is False else "" if c is None else str(c)


def wider(a, b, op):
    x, y = a.short, b.short
    if op in ("<<", ">>", ">>>"):
        return x if x in ("long", "ulong", "uint") else "int"
    for t in ("decimal", "double", "float", "BigInteger", "ulong", "long", "nint"):
        if t in (x, y):
            return t
    if "uint" in (x, y):
        return "uint" if {x, y} <= {"uint", "ushort", "byte", "char"} or a.const is not NO or b.const is not NO else "long"
    if x == "bool":
        return "bool"
    if x in ("DateTime", "DateTimeOffset") and op == "-":
        return "TimeSpan" if y == x else x
    return "int" if x in INTS and y in INTS else x if x in ("DateTime", "TimeSpan", "DateTimeOffset", "Vector2") else "int" if x in INTS or y in INTS else ""


def compute(op, x, y, t):
    try:
        if isinstance(x, str) or isinstance(y, str):
            return NO
        if isinstance(x, bool) and isinstance(y, bool):
            return {"&": x and y, "|": x or y, "^": x != y}.get(op, NO)
        if op == "/":
            if t in ("double", "float", "decimal"):
                return x / y if y else NO
            return int(abs(x) // abs(y) * (1 if (x < 0) == (y < 0) else -1)) if y else NO
        if op == "%":
            return x - y * int(x / y) if y else NO
        bits = 63 if t in ("long", "ulong") else 31
        r = {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "&": lambda: x & y, "|": lambda: x | y, "^": lambda: x ^ y, "<<": lambda: x << (y & bits), ">>": lambda: x >> (y & bits), ">>>": lambda: (x & (2 * 2**bits - 1)) >> (y & bits)}[op]()
        return wrap(r, t)
    except (TypeError, ValueError, OverflowError, KeyError):
        return NO


def says(v):
    """Where outside data came from, in words."""
    return ", ".join(sorted({re.sub(r"\brandom\b", "random number", x) for x in v.taint}))[:160]
