"""Follows values through the code: outside data, constants, null, checked limits, objects, lists and maps, across calls, fields and classes.

It runs each method step by step on what is known about the values. Branches that cannot run are left out, both sides of an
open question are followed and joined, and a call into the project's own code is followed with the values it gets.
Nothing of the code under test is executed.
"""
import re

import japi
from jmodel import PRIMITIVE, N, T, dotted, show

NO = object()                   # "not a constant"
INTS = {"byte": 7, "short": 15, "int": 31, "long": 63, "char": 16, "Integer": 31, "Long": 63, "Short": 15, "Byte": 7}
NUMBERS = set(INTS) | {"float", "double", "Float", "Double"}
WRAP = {"Integer": "int", "Long": "long", "Short": "short", "Byte": "byte", "Character": "char", "Boolean": "boolean", "Float": "float", "Double": "double"}
UNWRAP = {v: k for k, v in WRAP.items()}
EMPTY = frozenset()
CALLS = 9                       # how deep calls are followed
WORK = 12000                    # steps for one starting point


def typ(text):
    """A type from text such as List<String> or byte[]."""
    dims = text.count("[]")
    text = text.replace("[]", "")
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
        return self.t.short if self.t is not None and not self.t.dims else str(self.t.short + "[]" * self.t.dims) if self.t is not None else ""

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


GETTER = re.compile(r"get([A-Z]\w*)?$")
CHANGES = re.compile(r"(set|put|add|clear|remove|reset|next|read|load|parse|update|init|move)")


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
    """All files together: which class a name means, and who extends whom."""

    def __init__(self, units):
        self.units = units
        self.props, self.guarded = {}, False         # settings of the project, and whether one place checks every request
        self.types, self.by_name, self.children = {}, {}, {}
        for u in units:
            for c in u.all_types:
                self.types.setdefault(c.full, c)
                self.by_name.setdefault(c.name, []).append(c)
                for s in c.supers():
                    self.children.setdefault(s.short, []).append(c)
        self.cache, self.assigned = {}, {}
        for u in units:
            for c in u.all_types:
                for m in c.methods:
                    if m.body is not None:
                        for n in m.body.walk():
                            if n.k == "Assign" and n.left.k in ("Name", "Field") or n.k == "Unary" and n.op in ("++", "--") and n.e.k in ("Name", "Field"):
                                self.assigned.setdefault((n.left if n.k == "Assign" else n.e).name, []).append((c, m))
        self.field_taint = {}

    def full(self, name, unit):
        """The full name of a class as this file means it."""
        key = (unit.path, name)
        if key not in self.cache:
            self.cache[key] = self._full(name, unit)
        return self.cache[key]

    def _full(self, name, unit):
        if name.startswith("jakarta."):
            return "javax." + name[8:]
        if name in self.types:
            return name
        head, _, rest = name.partition(".")
        for full, static, star, _ in unit.imports:
            if not star and not static and full.rsplit(".", 1)[-1] == head:
                full = "javax." + full[8:] if full.startswith("jakarta.") else full
                return full + ("." + rest if rest else "")
        c = self.look(name, unit)
        if c is not None:
            return c.full
        if head in japi.LANG and not rest:
            return "java.lang." + head
        packages = japi.WHERE.get(head, ())
        for full, static, star, _ in unit.imports:
            if star and not static:
                full = "javax." + full[8:] if full.startswith("jakarta.") else full
                if full in packages:
                    return f"{full}.{name}"
        if "." in name and name[0].islower():
            return name
        if packages and not any(star and not static for _, static, star, _ in unit.imports):
            return f"{packages[0]}.{name}"              # a piece of code without its imports
        return f"{packages[0]}.{name}" if len(packages) == 1 else name

    def look(self, name, unit):
        """A class of this project."""
        if name in self.types:
            return self.types[name]
        short = name.rsplit(".", 1)[-1]
        found = self.by_name.get(short)
        if not found:
            return None
        here = [c for c in found if c.unit is unit]
        if here:
            return here[0]
        for full, static, star, _ in unit.imports:
            if not star and full.endswith("." + short):
                return self.types.get(full)
        near = [c for c in found if c.unit.package == unit.package]
        if near:
            return near[0]
        stars = {full for full, static, star, _ in unit.imports if star}
        for c in found:
            if c.unit.package in stars:
                return c
        return found[0] if len(found) == 1 and not japi.WHERE.get(short) and "." not in name else None

    def ancestors(self, c, seen=None):
        """This class and all that it extends, with the names of those outside of the project."""
        seen = seen if seen is not None else []
        for s in c.supers():
            p = self.look(s.name, c.unit)
            name = p.full if p else self.full(s.name, c.unit)
            if name not in seen:
                seen.append(name)
                if p and p is not c:
                    self.ancestors(p, seen)
        return seen

    def is_a(self, c, *shorts):
        return c is not None and any(x.rsplit(".", 1)[-1] in shorts for x in self.ancestors(c))

    def field(self, c, name):
        """(class, field) also from the classes above and around."""
        k, seen = c, set()
        while k is not None:
            stack = [k]
            while stack:
                x = stack.pop()
                if id(x) in seen:
                    continue
                seen.add(id(x))
                f = x.field(name)
                if f:
                    return x, f
                stack += [p for p in (self.look(s.name, x.unit) for s in x.supers()) if p]
            k = k.outer
        return None, None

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
                fits = [m for m in x.methods if m.name == name and (len(m.params) == len(args) or m.params and m.params[-1].varargs and len(args) >= len(m.params) - 1)]
                if len(fits) > 1:
                    fits.sort(key=lambda m: -sum(self.suits(p.type, a, x.unit) for p, a in zip(m.params, args)))
                if fits:
                    return fits[0]
                if name == "<init>":
                    return None
                stack += [p for p in (self.look(s.name, x.unit) for s in x.supers()) if p]
            k = k.outer if above else None
        return None

    def suits(self, t, a, unit):
        """How well does this value fit a parameter of this type?"""
        want, have = t.short + "[]" * t.dims, a.short
        if want == have:
            return 4
        if a.null == "yes" or not have or have == "Object":
            return 0 if t.name not in PRIMITIVE else -1
        if want == "Object" or len(want) == 1:
            return 1
        if (have in PRIMITIVE) != (want in PRIMITIVE):
            return 2 if WRAP.get(have, have) == WRAP.get(want, want) else -3
        if have in PRIMITIVE:
            order = ["byte", "short", "int", "long", "float", "double"]
            return 2 if have in order and want in order and order.index(have) < order.index(want) else -3
        k = self.look(have, unit) if a.t is not None and not a.t.dims else None
        if k is not None:
            return 2 if want == k.name or self.is_a(k, want) else -1
        up = have
        for _ in range(6):
            up = japi.LIKE.get(up)
            if up is None:
                break
            if up == want:
                return 3
        if have.endswith("[]") != want.endswith("[]"):
            return -2
        return 2 if have.endswith(want) or want == "Iterable" and have in ("List", "Set", "Collection", "ArrayList") or {want, have} <= {"CharSequence", "String", "Comparable"} else -1

    def bodies(self, m, short=None):
        """The methods with code that a call of m can reach."""
        if m.body is not None and not (m.cls.kind == "interface" and "default" not in m.mods and "static" not in m.mods and "private" not in m.mods):
            if "abstract" not in m.mods:
                return [m]
        out, queue, seen = [], [m.cls.name], set()
        while queue:
            for c in self.children.get(queue.pop(), ()):
                if id(c) in seen:
                    continue
                seen.add(id(c))
                queue.append(c.name)
                out += [x for x in c.methods if x.name == m.name and len(x.params) == len(m.params) and x.body is not None]
        return out[:5]

    def replaced(self, m):
        """Does a class below give this method a body of its own?"""
        got = self.cache.get(("replaced", id(m)))
        if got is None:
            queue, seen, got = [m.cls.name], set(), False
            while queue and not got:
                for c in self.children.get(queue.pop(), ()):
                    if id(c) not in seen:
                        seen.add(id(c))
                        queue.append(c.name)
                        got = got or any(x.name == m.name and len(x.params) == len(m.params) for x in c.methods)
            self.cache["replaced", id(m)] = got
        return got

    def constant_field(self, c, f):
        """Is this field never given another value? Then its first value counts everywhere."""
        if "final" in f.mods:
            return True
        if "private" in f.mods:
            return not any(x.unit is c.unit for x, _ in self.assigned.get(f.name, ()))
        return "static" in f.mods and f.type.name in PRIMITIVE and f.init is not None and not self.assigned.get(f.name)


class Engine:
    """Runs methods on values. on_call, on_new and the others are called for each place with what is known there."""

    def __init__(self, project, listen):
        self.p, self.listen = project, listen
        self.stack, self.steps, self.count, self.summaries, self.busy = [], 0, 0, {}, set()
        self.own = True             # the method is run for itself, and not for a caller
        self.u = self.c = self.m = None
        self.called = set()

    # types
    def full(self, name):
        return self.p.full(name, self.u)

    def class_of(self, v):
        """The full class name of a value."""
        return self.full(v.t.name) if v.t is not None and not v.t.dims and v.t.name not in PRIMITIVE else ""

    def ret_type(self, short, name):
        k = short
        for _ in range(6):
            r = japi.RETURNS.get(f"{k}.{name}")
            if r:
                return known_type(r)
            if k not in japi.LIKE:
                break
            k = japi.LIKE[k]
        return None

    @staticmethod
    def lookup(table, short, name):
        k = short
        for _ in range(6):
            r = table.get(f"{k}.{name}") if isinstance(table, dict) else (f"{k}.{name}" in table or None)
            if r:
                return r
            if k not in japi.LIKE:
                return None
            k = japi.LIKE[k]
        return None

    # starting points
    def entry(self, m):
        """Run one method for itself, with arguments that nothing is known about."""
        self.stack, self.steps, self.own = [], 0, True
        self.u, self.c, self.m = m.cls.unit, m.cls, m
        self.use_fields = id(m) not in self.called      # with a caller in the project, the values come from there
        env = Env()
        web = {a.short for a in m.annos} & japi.WEB_METHODS or m.name in ("onMessage", "messageArrived", "channelRead", "channelRead0", "onReceive") and m.params
        for p in m.params:
            env.vars[p.name] = self.param(p, m, web)
        this = Val(T(m.cls.name), obj=("this", m.cls.full)) if "static" not in m.mods else UNKNOWN
        env.vars["this"] = this
        out = []
        if m.cls.kind == "record" and "compact" in m.mods:
            for p in m.params:
                env.vars[p.name] = Val(p.type)
        self.block(m.body, env, out)

    def param(self, p, m, web):
        names = {a.short for a in p.annos}
        if names & japi.WEB_ANNOTATIONS:
            return Val(p.type, frozenset([f"web request ({p.name})"]), null="maybe" if any(a.short == "RequestParam" and "required" in a.args for a in p.annos) else "")
        if web and p.type.short in ("String", "byte[]", "ConsumerRecord", "MqttMessage", "TextMessage", "Message", "Object", "ByteBuf", "JsonNode", "Map") and not names & {"AuthenticationPrincipal", "Session"}:
            return Val(p.type, frozenset([f"message or request ({p.name})"]))
        if m.name == "main" and "static" in m.mods and p.type.dims:
            return Val(p.type, frozenset(["command line"]))
        return Val(p.type, own="param")

    def init_value(self, c, f, env=None):
        """The value a field has when nothing else is known."""
        if self.p.constant_field(c, f) and f.init is not None and f.init.k not in ("Call", "New") or f.init is not None and "final" in f.mods and f.init.k == "New" and f.type.short in ("String",):
            keep = self.u, self.c
            self.u, self.c = c.unit, c
            quiet, self.listen = self.listen, None
            own = Env()
            v = self.ev(f.init, own) if len(self.stack) < 40 else UNKNOWN
            if env is not None and v.obj is not None and (v.obj, "len") in own.heap:
                env.heap[(v.obj, "len")] = own.heap[(v.obj, "len")]
            self.listen = quiet
            self.u, self.c = keep
            v = v.but(t=f.type) if f.type else v
            if "final" in f.mods or v.const is not NO:
                return v if v.null != "yes" or "final" in f.mods else Val(f.type)
        more = self.p.field_taint.get((c.full, f.name)) if self.use_fields else None
        return Val(f.type, more[0], clean=more[1], own="field") if more else Val(f.type, own="field")

    def read_field(self, target, name, node, env):
        """The value of target.name. target None means a bare name."""
        if target is None:
            c, f = self.p.field(self.c, name)
            if f is None:
                for full, static, star, _ in self.u.imports:
                    if static and (star or full.endswith("." + name)):
                        k = self.p.types.get(full if star else full.rsplit(".", 1)[0])
                        if k is not None and k.field(name):
                            c, f = k, k.field(name)
                            break
                if f is None:
                    return None
            owner = env.vars.get("this", UNKNOWN).obj
        else:
            c = target if not isinstance(target, Val) else None
            owner = None
            if isinstance(target, Val):
                if target.short.endswith("[]") and name == "length":
                    n = env.heap.get((target.obj, "len")) if target.obj else None
                    return n if n is not None else Val(T("int"), lo=True, own="length")
                owner = target.obj
                c = self.p.look(target.t.name, self.u) if target.t is not None else None
                if c is None:
                    return Val(taint=target.taint, clean=target.clean)
            c, f = self.p.field(c, name)
            if f is None:
                return UNKNOWN
        key = ("static", c.full, name) if "static" in f.mods else (owner, name)
        node.field = (c, f)
        if owner is not None or "static" in f.mods:
            v = env.heap.get(key)
            if v is not None:
                return v
        v = self.init_value(c, f, env)
        if owner is not None and v.obj is None and f.type.name not in PRIMITIVE:
            v = v.but(obj=("field", owner, name))
        return v

    def write_field(self, target, name, v, env, node):
        if target is None:
            c, f = self.p.field(self.c, name)
            owner = env.vars.get("this", UNKNOWN).obj
        else:
            c = self.p.look(target.t.name, self.u) if isinstance(target, Val) and target.t is not None else target if not isinstance(target, Val) else None
            owner = target.obj if isinstance(target, Val) else None
            c, f = self.p.field(c, name) if c is not None else (None, None)
        if f is None:
            return
        node.field = (c, f)
        v = v.but(t=f.type if v.t is None or f.type.name in PRIMITIVE or v.t.short == "null" else v.t)
        if "static" in f.mods:
            env.heap[("static", c.full, name)] = v
        elif owner is not None:
            env.heap[(owner, name)] = v
        if v.taint and self.own:
            old = self.p.field_taint.get((c.full, name), (EMPTY, None))
            taint = old[0] | {x if "through a field" in x else x + ", through a field" for x in v.taint if x not in japi.QUIET}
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
            for v in s.vars:
                val = self.ev(v.init, env, v.type) if v.init is not None else None
                if val is None:
                    env.vars[v.name] = Val(v.type, const=NO)
                else:
                    t = v.type if v.type.short != "var" else val.t
                    keep = val.t if val.t is not None and v.type.short in ("Object", "Collection", "Iterable", "Reader", "InputStream", "Socket", "Connection") or val.obj is not None and val.t is not None and self.p.look(val.t.name, self.u) is not None else t
                    val = self.fit(val, t)
                    if keep is not t and t is not None and t.name not in PRIMITIVE:
                        val = val.but(t=keep)
                    env.vars[v.name] = val
                if self.listen:
                    self.listen("store", self, s, dict(name=v.name, value=env.vars[v.name], type=v.type, env=env, var=v))
        elif k == "Expr":
            self.ev(s.e, env)
        elif k == "Block":
            self.block(s, env, out)
        elif k == "If":
            self.if_(s, env, out)
        elif k == "Return":
            v = self.ev(s.value, env) if s.value is not None else UNKNOWN
            if s.value is not None:
                out.append((v, env.heap))
                if self.listen:
                    self.listen("return", self, s, dict(value=v, env=env))
            else:
                out.append((UNKNOWN, env.heap))
            env.dead = True
        elif k == "Throw":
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
            self.block(s.body, env, out)
        elif k == "Labeled":
            before = env.copy()
            self.stmt(s.body, env, out)
            if env.dead:
                env.take(before)
        elif k in ("Break", "Continue"):
            if self.loops:
                self.loops[-1].append(env.copy())
            env.dead = True
        elif k == "Yield":
            v = self.ev(s.value, env)
            if self.yields:
                self.yields[-1].append((v, env.copy()))
            env.dead = True
        elif k == "Assert":
            self.ev(s.cond, env)
        elif k == "LocalType":
            pass

    loops = []
    yields = []

    def if_(self, s, env, out):
        c = self.ev(s.cond, env)
        if self.listen:
            self.listen("branch", self, s, dict(value=c, env=env))
        if c.const is True or c.const is False:
            s.fixed = c.const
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
            t = n.left if n.k == "Assign" else n.e if n.k == "Unary" and n.op in ("++", "--") else None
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
            env.vars[s.var.name] = item.but(t=s.var.type if s.var.type.short != "var" else item.t)
            if s.source.k == "Call" and s.source.name == "keySet" and s.source.target is not None:
                env.vars[f"#has {show(s.source.target)}.{s.var.name}"] = Val()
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
        for r in s.res:
            self.stmt(r, env, out)
        start = env.copy()
        self.block(s.body, env, out)
        after = env.copy()
        after.dead = False
        merged = merge(start, after)
        ends = [env.copy()]
        for c in s.catches:
            e = merged.copy()
            e.vars[c.name] = Val(c.types[0], null="no", own="caught")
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
        ends, start = [], env.copy()
        hit = None
        if v.const is not NO:
            for c in s.cases:
                for l in c.labels:
                    x = self.quiet(l, env) if l.k != "Pattern" else UNKNOWN
                    if x.const is not NO and x.const == v.const:
                        hit = c
            if hit is None and all(self.quiet(l, env).const is not NO for c in s.cases for l in c.labels if l.k != "Pattern"):
                hit = next((c for c in s.cases if c.default), "none")
        if hit == "none":
            self.loops.pop()
            return
        going = Env(dead=True)
        begun = hit is None
        for c in s.cases:
            if hit is not None and c is hit:
                begun = True
                going = start.copy()
            elif hit is None:
                e = start.copy()
                for l in c.labels:
                    if l.k == "Pattern":
                        self.bind(l, v, e)
                    elif s.sel.k == "Name" and s.sel.name in e.vars and len(c.labels) == 1:
                        x = self.quiet(l, e)
                        if x.const is not NO:
                            old = e.vars[s.sel.name]
                            e.vars[s.sel.name] = old.but(const=x.const, taint=EMPTY)
                if c.guard is not None:
                    self.ev(c.guard, e)
                going = merge(going, e) if not c.arrow else e
            if not begun:
                continue
            for x in c.stmts:
                if going.dead:
                    break
                if x.k == "Yield" and getattr(x, "implied", False) and s.k == "Switch":
                    self.ev(x.value, going)
                else:
                    self.stmt(x, going, out)
            if c.arrow:
                ends.append(going)
                going = Env(dead=True)
                if hit is not None:
                    break
            elif hit is not None and going.dead:
                break
        ends += [going] + self.loops.pop()
        if hit is None and not any(c.default for c in s.cases):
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
            elif truth is False:                 # not (a && b): if the first part only guards against null, the second one was false
                pass
        elif k == "Binary" and c.op in ("==", "!=", "<", ">", "<=", ">="):
            self.compare(c.left, c.op, c.right, truth, env)
            self.compare(c.right, {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(c.op, c.op), c.left, truth, env)
        elif k == "InstanceOf" and truth:
            v = self.quiet(c.e, env)
            self.bind(c.pattern, v, env)
            self.set_known(c.e, env, null="no")
        elif k == "Call":
            t, a = c.target, c.args
            if truth and t is not None and c.name in ("equals", "equalsIgnoreCase", "contentEquals") and len(a) == 1:
                for x, y in ((t, a[0]), (a[0], t)):
                    v = self.quiet(y, env)
                    if v.const is not NO:
                        self.set_known(x, env, const=v.const if c.name == "equals" else NO, taint=EMPTY)
                    self.set_known(x, env, null="no")
            elif c.name == "containsKey" and truth and len(a) == 1 and t is not None:
                env.vars[f"#has {show(t)}.{show(a[0])}"] = Val()
                v = self.quiet(t, env)
                if not v.taint:
                    self.set_known(a[0], env, taint=EMPTY)
            elif truth and c.name in ("contains", "containsKey", "containsValue") and len(a) == 1 and t is not None:
                v = self.quiet(t, env)
                if v.short not in ("String", "StringBuilder", "StringBuffer") and not v.taint:
                    self.set_known(a[0], env, taint=EMPTY)
            elif truth and c.name == "matches" and a:
                x = a[0] if self.quiet(t, env).short == "Pattern" or dotted(t) in ("Pattern", "java.util.regex.Pattern") and len(a) == 1 else a[1] if len(a) == 2 else t
                pat = self.quiet(a[0], env)
                if isinstance(pat.const, str) and self.narrow(pat.const):
                    self.set_known(x, env, taint=EMPTY)
            elif truth and c.name in ("matches", "matches()") and not a and t is not None and t.k == "Call" and t.name == "matcher" and t.args:
                pat = self.quiet(t.target, env)
                if not isinstance(pat.const, str) or self.narrow(pat.const):
                    self.set_known(t.args[0], env, taint=EMPTY)
            elif c.name in ("isEmpty", "isBlank", "isPresent", "isNaN", "isFinite", "isInfinite", "startsWith", "hasNext") and t is not None:
                tag = {"isPresent": "present" if truth else None, "isEmpty": None if truth else "present", "isNaN": None if truth else "finite", "isInfinite": None if truth else "finite", "isFinite": "finite" if truth else None, "startsWith": "path" if truth and len(a) == 1 else None}.get(c.name)
                x = a[0] if c.name in ("isNaN", "isFinite", "isInfinite") and a else t
                if tag:
                    v = self.quiet(x, env)
                    if tag == "path":
                        if v.short in ("Path", "File") or x.k in ("Call",) and x.name in ("getCanonicalPath", "toRealPath", "normalize", "toString") or "canon" in v.clean:
                            self.set_known(x, env, clean=v.clean | {"path"})
                            if x.k == "Call" and x.target is not None:
                                self.set_known(x.target, env, clean=self.quiet(x.target, env).clean | {"path"})
                        else:
                            self.set_known(x, env, clean=v.clean | {"redirect", "prefix"})
                    else:
                        self.set_known(x, env, clean=v.clean | {tag})
            elif truth and c.name in ("isNotEmpty", "isNotBlank", "hasText", "hasLength", "nonNull") and a:
                self.set_known(a[0], env, null="no")
            elif not truth and c.name in ("isEmpty", "isBlank", "isNullOrEmpty", "isNull") and a:
                self.set_known(a[0], env, null="no")
            elif truth and re.search(r"(?i)valid|safe|allow|whitelist|permitted", c.name) and a:
                for x in a:
                    self.set_known(x, env, clean=self.quiet(x, env).clean | {"checked"}, lo=True, hi=True)
        elif k in ("Name", "Field"):
            self.set_known(c, env, const=truth)

    @staticmethod
    def narrow(pattern):
        """Does this pattern let only harmless characters pass?"""
        return not re.search(r"(?<!\\)\.[*+{]|\\S|\\W|\[\^|\\D|\(\?s\)", pattern)

    def deep(self, v, env):
        """The value together with what is inside: elements of a list, map or array, and the text of a builder."""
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
        while e.k in ("Cast",) or e.k == "Assign":
            e = e.e if e.k == "Cast" else e.left
        if e.k == "Name" and e.name in env.vars:
            env.vars[e.name] = env.vars[e.name].but(**kw)
        elif e.k in ("Name", "Field"):
            v = self.quiet(e, env)
            key = None
            if getattr(e, "field", None):
                c, f = e.field
                owner = env.vars.get("this", UNKNOWN).obj if e.k == "Name" or e.target.k == "This" else self.quiet(e.target, env).obj if dotted(e.target) in env.vars else None
                key = ("static", c.full, f.name) if "static" in f.mods else (owner, f.name) if owner is not None else None
            if key:
                env.heap[key] = v.but(**kw)
        elif e.k == "Call" and e.target is not None and e.name in ("trim", "toLowerCase", "toUpperCase", "strip", "abs", "getCanonicalPath", "toString"):
            if e.name == "trim" or e.name == "strip":
                kw.pop("const", None)
            self.set_known(e.target, env, **kw)
        elif e.k == "Call" and GETTER.match(e.name) and all(a.k in ("Lit", "Name") for a in e.args) and (e.target is None or dotted(e.target)):
            env.vars["#call " + show(e)] = self.quiet(e, env).but(**kw)     # asked again, it gives the same answer

    def compare(self, x, op, y, truth, env):
        if not truth:
            op = {"==": "!=", "!=": "==", "<": ">=", ">": "<=", "<=": ">", ">=": "<"}[op]
        while x.k == "Cast":
            x = x.e
        v = self.quiet(y, env)
        if y.k == "Lit" and y.type == "null":
            if op == "!=" and x.k == "Name" and x.name in env.vars and env.vars[x.name].null == "yes":
                env.dead = True                              # it is null here for sure, so this way is never taken
                return
            self.set_known(x, env, **({"null": "yes"} if op == "==" else {"null": "no"}))
            if x.k == "Assign":
                self.set_known(x.left, env, null="yes" if op == "==" else "no")
            return
        if x.k == "Call" and x.name == "abs" and x.args:
            if op in ("<", "<="):
                self.set_known(x.args[0], env, lo=True, hi=True)
            elif op in (">", ">="):
                self.set_known(x.args[0], env, nz=True)
            return
        if x.k == "Call" and x.name in ("indexOf", "length", "size") or x.k == "Lit":
            return
        if x.k not in ("Name", "Field", "Assign"):
            if x.k == "Binary" and x.op in "+-*":            # a check of the calculation itself
                for part in (x.left, x.right):
                    self.set_known(part, env, **({"hi": True} if op in ("<", "<=") else {"lo": True} if op in (">", ">=") else {}))
            return
        if op == "==":
            if v.const is not NO:
                self.set_known(x, env, const=v.const, taint=EMPTY)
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
            env.vars[p.name] = v.but(t=p.type if p.type.short != "var" else v.t, null="no")
        for x in p.parts:
            self.bind(x, Val(x.type, v.taint, clean=v.clean), env)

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
        if not t.dims and t.name in ("byte", "short", "int", "long", "char") and v.const is not NO and isinstance(v.const, (int, float)) and not isinstance(v.const, bool):
            return v.but(t=t, const=wrap(v.const, t.name))
        if t.name in ("float", "double") and isinstance(v.const, int) and not isinstance(v.const, bool) and not t.dims:
            return v.but(t=t, const=float(v.const))
        return v.but(t=t)

    def element(self, v, env):
        """One element of an array or collection."""
        t = None
        if v.t is not None:
            if v.t.dims:
                t = T(v.t.name, v.t.args, v.t.dims - 1)
            elif v.t.args:
                t = v.t.args[-1]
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
        v = f(e, env) if e.k != "ArrayInit" else self.e_ArrayInit(e, env, want)
        if self.own and self.listen is not None:
            e.v = v
        return v

    def e_Lit(self, e, env):
        if e.type == "null":
            return Val(None, null="yes", why=e.line)
        return Val(T(e.type), const=e.value, null="no" if e.type == "String" else "")

    def e_Name(self, e, env):
        v = env.vars.get(e.name)
        if v is None:
            v = self.read_field(None, e.name, e, env)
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
        if head in env.vars or head in ("this", "super") or self.p.field(self.c, head)[1] is not None:
            return None
        if e.k == "Name":
            return d if d[:1].isupper() or self.p.look(d, self.u) else None
        last = d.rsplit(".", 1)[-1]
        k = self.p.look(dotted(e.target), self.u)
        if k is not None and k.field(last):
            return None
        return d if last[:1].isupper() and (head[:1].islower() or self.type_name(e.target, env)) and not last.isupper() or d in self.p.types else None

    def e_Field(self, e, env):
        cls = self.type_name(e.target, env)
        if cls:
            c = self.p.look(cls, self.u)
            full = c.full if c else self.full(cls)
            e.static = f"{full.rsplit('.', 1)[-1]}.{e.name}"
            limits = {"Integer.MAX_VALUE": 2**31 - 1, "Integer.MIN_VALUE": -2**31, "Long.MAX_VALUE": 2**63 - 1, "Long.MIN_VALUE": -2**63, "Short.MAX_VALUE": 32767, "Short.MIN_VALUE": -32768, "Byte.MAX_VALUE": 127, "Byte.MIN_VALUE": -128, "Character.MAX_VALUE": 65535, "Boolean.TRUE": True, "Boolean.FALSE": False}
            if e.static in limits and not c:
                w = e.static.split(".")[0]
                return Val(T(WRAP[w]), const=limits[e.static])
            if c:
                return self.read_field(c, e.name, e, env)
            if e.static in ("System.out", "System.err"):
                return Val(T("PrintStream"), null="no", own=e.static)
            if e.static == "System.in":
                return Val(T("InputStream"), frozenset([f"keyboard (line {e.line})"]), null="no")
            return Val(T(cls) if e.name.isupper() else None, null="no", own=e.static)
        t = self.ev(e.target, env)
        self.deref(e.target, t, e, env, "field")
        v = self.read_field(t, e.name, e, env) or UNKNOWN
        return v

    def deref(self, x, v, node, env, how):
        if self.listen:
            self.listen("deref", self, node, dict(target=x, value=v, env=env, how=how))
        if v.null in ("yes", "maybe") and x is not None and x.k in ("Name", "Field"):
            self.set_known(x, env, null="no")            # it would have stopped here

    def e_Index(self, e, env):
        a, i = self.ev(e.a, env), self.ev(e.i, env)
        self.deref(e.a, a, e, env, "index")
        if self.listen:
            self.listen("index", self, e, dict(array=a, index=i, env=env))
        items = env.heap.get((a.obj, "#items")) if a.obj else None
        if items and isinstance(i.const, int):
            for k, v in items:
                if k == i.const:
                    return v
        return self.element(a, env)

    def e_Cast(self, e, env):
        v = self.ev(e.e, env)
        if self.listen:
            self.listen("cast", self, e, dict(value=v, env=env))
        if e.type.name in ("int", "long", "short", "byte", "char") and not e.type.dims and v.const is not NO and isinstance(v.const, (int, float)) and not isinstance(v.const, bool):
            return v.but(t=e.type, const=wrap(v.const, e.type.name))
        if isinstance(v.own, tuple) and len(v.own) == 3 and e.type.name in INTS and v.own[1] >= 2 << INTS[e.type.name]:
            return Val(e.type, frozenset(["random"]))           # every value of the small type
        if v.obj is not None and v.t is not None and self.p.look(v.t.name, self.u) and self.p.look(e.type.name, self.u):
            return v
        return v.but(t=e.type)

    def e_InstanceOf(self, e, env):
        self.ev(e.e, env)
        return Val(T("boolean"))

    def e_ClassLit(self, e, env):
        return Val(T("Class", [e.type]), null="no")

    def e_Lambda(self, e, env):
        inner = env.copy()
        for p in e.params:
            inner.vars[p.name] = e.given.get(p.name, Val(p.type if p.type.short != "var" else None, own="lambda")) if getattr(e, "given", None) else Val(p.type if p.type.short != "var" else None, own="lambda")
        if e.body.k == "Block":
            out, loops, self.loops = [], self.loops, []
            self.block(e.body, inner, out)
            self.loops = loops
            ret = None
            for v, _ in out:
                ret = join(ret, v) if ret is not None else v
        else:
            ret = self.ev(e.body, inner)
        for k, v in inner.heap.items():
            if k not in env.heap:
                env.heap[k] = v
        return Val(T("lambda"), null="no", own=("lambda", ret))

    def e_Ref(self, e, env):
        if e.target is not None and not self.type_name(e.target, env):
            self.ev(e.target, env)
        return Val(T("lambda"), null="no")

    def e_Cond(self, e, env):
        c = self.ev(e.cond, env)
        if c.const is True or c.const is False:
            self.refine(e.cond, c.const, env)
            return self.ev(e.then if c.const else e.other, env)
        a, b = env.copy(), env.copy()
        self.refine(e.cond, True, a)
        self.refine(e.cond, False, b)
        x, y = self.ev(e.then, a), self.ev(e.other, b)
        env.take(merge(a, b))
        return join(x, y)

    def e_SwitchExpr(self, e, env):
        self.yields.append([])
        self.switch(e, env, [])
        got = self.yields.pop()
        v = None
        for x, end in got:
            v = join(v, x) if v is not None else x
            env.take(merge(env, end))
        return v or UNKNOWN

    def e_Annotation(self, e, env):
        return UNKNOWN

    def e_Empty(self, e, env):
        return UNKNOWN

    def e_NewArray(self, e, env):
        sizes = [self.ev(x, env) for x in e.sizes]
        if self.listen:
            self.listen("size", self, e, dict(sizes=sizes, env=env))
        if e.init is not None:
            return self.e_ArrayInit(e.init, env, e.type)
        self.count += 1
        obj = ("array", self.count, e.line)
        if sizes:
            env.heap[(obj, "len")] = sizes[0].but(t=T("int"))
        return Val(e.type, null="no", obj=obj)

    def e_ArrayInit(self, e, env, want=None):
        inner = T(want.name, want.args, want.dims - 1) if want is not None and want.dims else None
        items = [self.ev(x, env, inner) for x in e.items]
        self.count += 1
        obj = ("array", self.count, e.line)
        env.heap[(obj, "#items")] = tuple((i, v) for i, v in enumerate(items[:60]))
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
            return Val(T("boolean"), const=not v.const if isinstance(v.const, bool) else NO)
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
                return Val(T("boolean"), const=a.const)
            inner = env.copy()
            self.refine(e.left, op == "&&", inner)
            b = self.ev(e.right, inner)
            env.take(merge(env, inner))
            if isinstance(a.const, bool):
                return Val(T("boolean"), const=b.const if isinstance(b.const, bool) else NO)
            return Val(T("boolean"), const=b.const if b.const is (op == "||") else NO)
        a, b = self.ev(e.left, env), self.ev(e.right, env)
        if self.listen:
            self.listen("binary", self, e, dict(left=a, right=b, env=env))
        if op in ("==", "!=", "<", ">", "<=", ">="):
            c = NO
            x, y = a.const, b.const
            if x is not NO and y is not NO and not isinstance(x, (N,)) and x is not None and y is not None:
                if isinstance(x, str) and isinstance(y, str) and op in ("==", "!=") and (a.short == "String" or b.short == "String"):
                    c = NO if x != y or True else NO
                else:
                    try:
                        x, y = num(x, a.short), num(y, b.short)
                        c = {"==": x == y, "!=": x != y, "<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op]
                    except TypeError:
                        c = NO
            elif op in ("==", "!=") and (a.null == "yes" and b.null in ("yes", "no") or b.null == "yes" and a.null == "no"):
                c = (a.null == b.null) == (op == "==")
            return Val(T("boolean"), const=c)
        text = op == "+" and ("String" in (a.short, b.short) or isinstance(a.const, str) and a.short != "char" or isinstance(b.const, str) and b.short != "char")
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
            return Val(T("String"), taint, c, "no", clean=clean - {"path", "canon", "redirect", "prefix"} if op == "+" else clean, own=("concat", e))
        t = wider(a, b, op)
        c = NO
        if a.const is not NO and b.const is not NO:
            c = compute(op, num(a.const, a.short), num(b.const, b.short), t)
        elif op == "%" and isinstance(b.const, int) or op == "&" and (isinstance(b.const, int) and b.const >= 0 or isinstance(a.const, int) and a.const >= 0):
            top = b.const if op == "%" else next((x.const for x in (b, a) if isinstance(x.const, int)), 0) + 1
            return Val(T(t), taint, NO, lo=op == "&" or a.lo, hi=True, clean=clean | {"num"}, own=("upto", abs(top)))
        lo, hi = a.lo and (b.lo or not b.taint), a.hi and (b.hi or not b.taint)
        if op == ">>>" or op == "/" and isinstance(b.const, (int, float)) and abs(b.const) > 1:
            lo = hi = True
        own = next((v.own for v, w in ((a, b), (b, a)) if isinstance(v.own, tuple) and v.own[0] == "upto" and w.const is not NO), None) if op in "+-" else None
        return Val(T(t), taint, c, lo=lo and op != "-", hi=hi, clean=clean, own=own)

    def assign(self, target, v, env, node):
        while target.k == "Cast":
            target = target.e
        if target.k in ("Name", "Field") and dotted(target):
            self.forget_calls(dotted(target).split(".")[0], env)
        if target.k == "Name":
            if target.name in env.vars:
                old = env.vars[target.name]
                t = old.t
                if v.obj is not None and v.t is not None and t is not None and v.t.name not in PRIMITIVE and self.p.look(v.t.name, self.u):
                    t = v.t
                env.vars[target.name] = self.fit(v, t) if t is not None else v
                if self.listen:
                    self.listen("store", self, node, dict(name=target.name, value=env.vars[target.name], type=t, env=env, var=None))
            else:
                self.write_field(None, target.name, v, env, target)
                if self.listen:
                    self.listen("store", self, node, dict(name=target.name, value=v, type=v.t, env=env, var=None, field=getattr(target, "field", None)))
        elif target.k == "Field":
            cls = self.type_name(target.target, env)
            if cls:
                c = self.p.look(cls, self.u)
                if c:
                    self.write_field(c, target.name, v, env, target)
            else:
                t = self.ev(target.target, env)
                self.write_field(t if target.target.k != "This" else env.vars.get("this", UNKNOWN), target.name, v, env, target)
            if self.listen:
                self.listen("store", self, node, dict(name=target.name, value=v, type=v.t, env=env, var=None, field=getattr(target, "field", None)))
        elif target.k == "Index":
            a, i = self.ev(target.a, env), self.ev(target.i, env)
            if self.listen:
                self.listen("index", self, target, dict(array=a, index=i, env=env, write=v))
            if a.obj:
                old = env.heap.get((a.obj, "#items"), ())
                if isinstance(i.const, int):
                    env.heap[(a.obj, "#items")] = tuple(x for x in old if x[0] != i.const)[:60] + ((i.const, v),)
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
            v = self.ev(e.right, env, want)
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

    # calls
    def e_New(self, e, env):
        args = [self.ev(a, env) for a in e.args]
        self.count += 1
        obj = ("new", self.count, e.line)
        full = self.full(e.type.name)
        short = full.rsplit(".", 1)[-1]
        e.full = full
        taint = frozenset().union(*(a.taint for a in args)) if args else EMPTY
        v = Val(e.type, null="no", obj=obj)
        c = self.p.look(e.type.name, self.u)
        if self.listen:
            self.listen("new", self, e, dict(full=full, short=short, args=args, env=env, cls=c))
        if e.body is not None:
            return v
        if c is not None:
            for k in self.lineage(c):
                for f in k.fields:
                    if "static" not in f.mods and f.init is not None:
                        env.heap[(obj, f.name)] = self.init_value(k, f, None) if f.init.k not in ("New", "NewArray", "ArrayInit") else Val(f.type, null="no", obj=("field", obj, f.name))
            m = self.p.method(c, "<init>", args, above=False)
            if m is not None and m.body is not None:
                if c.kind == "record" and "compact" in m.mods:
                    self.record(c, obj, args, env)
                self.follow(m, args, v, env)
            elif c.kind == "record":
                self.record(c, obj, args, env)
            return v
        if short in ("String", "StringBuilder", "StringBuffer", "StringReader", "StringTokenizer"):
            a = args[0] if args else Val(T("String"), const="")
            if short == "String" or args and a.short not in ("int",):
                val = a.but(t=T("String"), null="no", const=a.const if isinstance(a.const, str) else NO, own=("new String",) if short == "String" else None)
            else:
                val = Val(T("String"), const="", null="no")
            if short == "String":
                return val.but(obj=None)
            env.heap[(obj, "#text")] = val
            return v.but(taint=val.taint, clean=val.clean)
        if short in japi.NEW_SOURCES and japi.NEW_SOURCES[short]:
            kind = japi.NEW_SOURCES[short]
            clean = frozenset().union(*(a.clean for a in args)) if args else EMPTY
            return v.but(taint=frozenset([f"{kind} (line {e.line})"]) if not taint else taint, clean=EMPTY if not taint else clean)
        wraps = {"InputStreamReader", "BufferedReader", "BufferedInputStream", "DataInputStream", "Scanner", "ObjectInputStream", "ByteArrayInputStream", "LineNumberReader", "PushbackInputStream", "ZipInputStream", "GZIPInputStream", "JarInputStream", "SequenceInputStream", "InflaterInputStream", "CipherInputStream", "DigestInputStream", "InputSource", "StreamSource", "SAXSource"}
        text = {"File", "URL", "URI", "JSONObject", "JSONArray", "Integer", "Long", "Double", "BigDecimal", "BigInteger", "Date", "ArrayList", "HashMap", "HashSet", "LinkedList", "TreeMap", "InetSocketAddress", "HttpGet", "HttpPost", "Cookie", "SearchControls", "CompositeName", "LdapName", "PBEKeySpec", "SecretKeySpec", "IvParameterSpec", "NodeId", "ProcessBuilder", "TextMessage", "Vector", "Stack", "Uri", "FileOutputStream", "DatagramPacket", "RowMapper", "BasicDBObject", "Document"}
        if args and args[0].obj is not None and short.endswith(("Stream", "Writer")):
            env.heap[(obj, "#into")] = Val(obj=args[0].obj)
        if taint and (short in wraps or short in text):
            clean = [a.clean for a in args if a.taint]
            c0 = frozenset.intersection(*map(frozenset, clean)) if clean else EMPTY
            if short == "File" and len(args) == 2 and not args[1].taint and args[0].taint:
                c0 = args[0].clean
            v = v.but(taint=taint, clean=c0)
        elif taint and not c:
            v = v.but(taint=taint, clean=frozenset.intersection(*(frozenset(a.clean) for a in args if a.taint)))
        if short in ("ArrayList", "LinkedList", "Vector", "HashSet", "LinkedHashSet", "TreeSet", "Stack", "ArrayDeque", "HashMap", "LinkedHashMap", "TreeMap", "Hashtable", "ConcurrentHashMap", "PriorityQueue", "CopyOnWriteArrayList", "Properties"):
            if args and args[0].obj and (args[0].obj, "#items") in env.heap:
                env.heap[(obj, "#items")] = env.heap[(args[0].obj, "#items")]
            else:
                env.heap[(obj, "#items")] = ()
        if short in ("Integer", "Long", "Short", "Byte", "Boolean", "Double", "Float") and args:
            v = args[0].but(t=e.type, null="no", obj=obj) if args[0].short != "String" else Val(e.type, args[0].taint, null="no", obj=obj, clean=args[0].clean | {"num"})
        if short == "File" and args and all(isinstance(a.const, str) for a in args):
            v = v.but(const="/".join(a.const for a in args))
        return v

    def record(self, c, obj, args, env):
        for p, a in zip(c.components, args):
            env.heap[(obj, p.name)] = a.but(t=p.type)

    def lineage(self, c):
        out, k, seen = [], c, set()
        while k is not None and id(k) not in seen:
            seen.add(id(k))
            out.append(k)
            k = self.p.look(k.extends[0].name, k.unit) if k.extends and k.kind != "interface" else None
        return reversed(out)

    def e_Call(self, e, env):
        name, target, recv, cls, static = e.name, e.target, UNKNOWN, None, False
        if target is None:
            if name in ("this", "super"):
                args = [self.ev(a, env) for a in e.args]
                c = self.c if name == "this" else self.p.look(self.c.extends[0].name, self.u) if self.c.extends else None
                m = self.p.method(c, "<init>", args, above=False) if c else None
                if m is not None and m.body is not None and m is not self.m:
                    self.follow(m, args, env.vars.get("this", UNKNOWN), env)
                return UNKNOWN
            recv = env.vars.get("this", UNKNOWN)
            args = self.arguments(e, env)
            m = self.p.method(self.c, name, args)
            if m is None:
                for full, st, star, _ in self.u.imports:
                    if st and (star or full.endswith("." + name)):
                        full = full if star else full.rsplit(".", 1)[0]
                        k = self.p.types.get(full)
                        if k is not None:
                            m = self.p.method(k, name, args, above=False)
                        if m is None:
                            cls, static = full, True
                        break
            if m is None and cls is None:                   # inherited from a class of a library
                cls = next((a for a in self.p.ancestors(self.c)), "")
                k = self.c
                while not cls and k.outer is not None:
                    k = k.outer
                    cls = next((a for a in self.p.ancestors(k)), "")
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
                    k = self.p.look(self.c.extends[0].name, self.u) if self.c.extends else None
                    cls = k.full if k else self.full(self.c.extends[0].name) if self.c.extends else ""
                elif recv.t is not None:
                    k = self.p.look(recv.t.name, self.u) if not recv.t.dims else None
                    cls = k.full if k else self.class_of(recv)
                m = self.p.method(k, name, args, above=False) if k else None
                self.deref(target, recv, e, env, "call")
        if any(k[:5] == "#call" for k in env.vars):
            known = env.vars.get("#call " + show(e))
            if known is not None:
                e.full = cls or (m.cls.full if m is not None else "")
                e.short, e.is_static = e.full.rsplit(".", 1)[-1], static
                return known
            if CHANGES.match(name):
                self.forget_calls(dotted(target) if target is not None else "", env)
        full = cls or (m.cls.full if m is not None else "")
        short = full.rsplit(".", 1)[-1]
        info = dict(full=full, short=short, name=name, recv=recv, args=args, env=env, method=m, static=static)
        e.full, e.short, e.is_static = full, short, static
        if m is not None:
            e.goes = m
            if self.own and m is not self.m:
                self.called.add(id(m))
        if self.listen:
            self.listen("call", self, e, info)
        if m is not None:
            v = self.enter(m, args, recv, env)
            if v is not None:
                if v.null in ("yes", "maybe"):
                    open_ = (target is None or target.k != "Super") and not static and not m.mods & {"private", "static", "final"} and self.p.replaced(m)
                    sure = isinstance(recv.obj, tuple) and recv.obj[0] == "new"
                    v = v.but(null="" if open_ and not sure else v.null, why=e.line)
                elif v.const is not NO and (target is None or target.k != "Super") and not static and not m.mods & {"private", "static", "final"} and not (isinstance(recv.obj, tuple) and recv.obj[0] == "new") and self.p.replaced(m):
                    v = v.but(const=NO)                      # a class below may answer something else
                info["result"] = v
                if self.listen:
                    self.listen("result", self, e, info)
                return v
        v = self.library(e, short, name, recv, args, env)
        info["result"] = v
        if self.listen:
            self.listen("result", self, e, info)
        return v

    def arguments(self, e, env, recv=None):
        out = []
        for a in e.args:
            if a.k == "Lambda":
                a.given = {}
                if recv is not None and recv.taint:
                    item = self.element(recv, env)
                    a.given = {p.name: item.but(t=p.type if p.type.short != "var" else item.t) for p in a.params}
            out.append(self.ev(a, env))
        return out

    def enter(self, m, args, recv, env):
        """The result of a call into the project's own code. None when there is no code to follow."""
        c = self.p.look(recv.t.name, self.u) if recv.obj is not None and recv.t is not None and not recv.t.dims else None
        if c is not None and "static" not in m.mods and "private" not in m.mods:
            m = self.p.method(c, m.name, args, above=False) or m
        todo = self.p.bodies(m)
        if not todo:
            return None
        out = None
        for x in todo:
            v = self.follow(x, args, recv, env)
            out = join(out, v) if out is not None else v
        return out

    def interesting(self, m, args, recv, env):
        if any(a.taint or a.const is not NO or a.null == "yes" or a.obj is not None and a.obj[0] != "field" for a in args):
            return True
        if recv.obj is not None and recv.obj[0] == "new" or m.cls is self.c and env.heap:
            return True
        return bool(env.heap) and any(k[0] == "static" for k in env.heap)

    def follow(self, m, args, recv, env):
        """Run the code of a method with these values."""
        if len(self.stack) >= CALLS or m in self.stack or self.steps > WORK or not self.interesting(m, args, recv, env):
            return self.summary(m)
        keep = self.u, self.c, self.m, self.own, self.loops, self.yields
        self.stack.append(m)
        inner = Env({}, env.heap)
        for i, p in enumerate(m.params):
            if p.varargs and (len(args) != len(m.params) or not args[i].short.endswith("[]")):
                rest = args[i:]
                self.count += 1
                obj = ("array", self.count, m.line)
                inner.heap[(obj, "#items")] = tuple(enumerate(rest))
                inner.vars[p.name] = Val(p.type, frozenset().union(*(a.taint for a in rest)) if rest else EMPTY, null="no", obj=obj)
                break
            if i < len(args):
                a = args[i]
                k = self.p.look(a.t.name, keep[0]) if a.t is not None and a.obj is not None and not a.t.dims else None
                inner.vars[p.name] = a if k is not None and k.name != p.type.short else self.fit(a, p.type)
        if "static" not in m.mods:
            inner.vars["this"] = recv if recv.obj is not None else recv.but(obj=("this", m.cls.full), t=T(m.cls.name))
        self.u, self.c, self.m, self.own, self.loops, self.yields = m.cls.unit, m.cls, m, False, [], []
        out = []
        self.block(m.body, inner, out)
        self.u, self.c, self.m, self.own, self.loops, self.yields = keep
        self.stack.pop()
        heaps = [h for _, h in out] + ([inner.heap] if not inner.dead else [])
        if heaps:
            h = Env({}, heaps[0])
            for x in heaps[1:]:
                h = merge(h, Env({}, x)) if x is not h.heap else h
            env.heap = h.heap
        ret = None
        for v, _ in out:
            ret = join(ret, v) if ret is not None else v
        ret = ret or UNKNOWN
        if m.ret is not None and (ret.t is None or m.ret.name in PRIMITIVE):
            ret = ret.but(t=m.ret)
        return ret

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
            ret = join(ret, v) if ret is not None else v
        ret = (ret or UNKNOWN)
        if m.ret is not None and (ret.t is None or m.ret.name in PRIMITIVE):
            ret = ret.but(t=m.ret)
        self.busy.discard(id(m))
        self.summaries[id(m)] = ret
        return ret

    def library(self, e, short, name, recv, args, env):
        """The result of a call into a library."""
        t = self.ret_type(short, name)
        taint = recv.taint
        clean = recv.clean
        for a in args:
            if isinstance(a.obj, tuple) and a.obj[0] == "new" and a.t is not None and self.p.look(a.t.name, self.u) is not None:
                for k in [k for k, v in env.heap.items() if k[0] == a.obj and isinstance(v, Val) and v.null == "yes"]:
                    env.heap[k] = env.heap[k].but(null="")       # the library may have set it
        if short not in ("List", "Map", "Set") and env.heap:
            args = [self.deep(a, env) for a in args]
        for a in args:
            if a.taint:
                clean = clean & a.clean if taint else a.clean
                taint = taint | a.taint
        if name.startswith("write") and args and recv.obj is not None and short.endswith(("Stream", "Writer", "Output")):
            x = recv.obj
            for _ in range(4):
                if args[0].taint:
                    env.heap[(x, "#items")] = env.heap.get((x, "#items"), ()) + ((None, args[0]),)
                nxt = env.heap.get((x, "#into"))
                if nxt is None:
                    break
                x = nxt.obj
        elif name in ("toByteArray", "toString", "toCharArray", "getBuffer", "writeTo") and recv.obj is not None and not recv.taint:
            got = self.deep(recv, env)
            if got.taint:
                return Val(t or T("byte[]"), got.taint, null="no", clean=got.clean)
        # text objects and collections change in place
        if short in ("StringBuilder", "StringBuffer"):
            return self.builder(e, name, recv, args, env)
        if recv.obj is not None and (recv.obj, "#items") in env.heap or recv.t is not None and self.lookup({"List.x": 1, "Map.x": 1, "Collection.x": 1}, short, "x"):
            got = self.collection(e, name, recv, args, env, short)
            if got is not None:
                return got
        if name == "getClass":
            return Val(T("Class"), null="no")
        if short == "Objects" and name in ("requireNonNull", "requireNonNullElse") and args:
            self.set_known(e.args[0], env, null="no")
            return args[0].but(null="no")
        src = self.lookup(japi.SOURCES, short, name)
        if src == "random" and args:
            if len(args) == 1 and isinstance(args[0].const, int):
                return Val(t, own=("upto", args[0].const, "random"), lo=True, hi=True)
            src = None
        if src is None and short == "InputStream" and name in ("read", "readAllBytes", "readNBytes") and not recv.taint:
            src = None
        if name == "getProperty" and short == "System" and args and isinstance(args[0].const, str) and re.match(r"(os|java|line|path|user)\.|file\.(separator|encoding)", args[0].const):
            return Val(T("String"), null="no")               # always there, and set by Java itself
        if src:
            here = src if src in japi.QUIET else f"{src} (line {e.line})"
            v = Val(t, frozenset([here]) | (recv.taint if src not in japi.QUIET else EMPTY), null="maybe" if self.lookup(japi.MAYBE_NULL, short, name) and (name not in ("getProperty",) or len(args) < 2) else "", why=e.line)
            if src == "network" and name == "receive" and args:
                self.set_known(e.args[0], env, taint=frozenset([here]), clean=EMPTY)
            return v
        if name in ("read", "readFully", "readLine", "receive", "readBytes") and recv.taint and args and args[0].short.endswith("[]"):
            self.set_known(e.args[0], env, taint=args[0].taint | recv.taint, clean=EMPTY)
            if name == "read":
                return Val(T("int"), lo=False, hi=True, own="count")
        if name == "arraycopy" and len(args) == 5 and args[0].taint:
            self.set_known(e.args[2], env, taint=args[2].taint | args[0].taint, clean=args[0].clean)
        if name == "get" and len(e.args) == 1 and e.target is not None and f"#has {show(e.target)}.{show(e.args[0])}" in env.vars:
            return Val(t or (recv.t.args[-1] if recv.t is not None and recv.t.args else None), recv.taint, null="no", clean=recv.clean)
        const = self.fold(short, name, recv, args)
        if const is not NO:
            return Val(t or (T("String") if isinstance(const, str) else T("boolean") if isinstance(const, bool) else None), EMPTY, const, "no")
        if name in ("substring", "split", "replaceFirst"):
            clean = clean - {"prefix", "redirect", "path"}
        tags = self.lookup(japi.CLEAN, short, name)
        if tags is None and (name in ("encodeForHTML", "htmlEscape", "escapeHtml", "escapeHtml4", "forHtml", "encodeForLDAP", "encodeForXPath", "encodeForOS", "encodeForSQL", "encodeForURL")):
            tags = {"encodeForLDAP": {"ldap"}, "encodeForXPath": {"xpath"}, "encodeForOS": {"cmd"}, "encodeForSQL": {"sql"}, "encodeForURL": {"url", "html"}}.get(name, {"html", "xml"})
        if name in ("replace", "replaceAll") and short == "String" and args and isinstance(args[0].const, str):
            pat = args[0].const
            chars = pat if name == "replace" else re.sub(r"^\(?\[|\][+*]?\)?$|\\(?=\W)|\|", "", pat)
            tags = {k for k, bad in (("crlf", "\n\r"), ("html", "<&"), ("sql", "'"), ("path", "./\\"), ("ldap", "*()"), ("xml", "<&")) if len(chars) <= 6 and any(x in chars for x in bad) or k == "crlf" and re.search(r"\\[rnR]", pat) or "[^" in pat}
            clean = clean | recv.clean
        if name in ("getCanonicalPath", "getCanonicalFile", "toRealPath", "normalize") and taint:
            clean = clean | {"canon"}
        if tags:
            clean = frozenset(clean) | frozenset(tags)
        if t is not None and (t.name in NUMBERS or t.name == "boolean" or t.name == "char") and not t.dims:
            clean = frozenset(clean) | {"num"}
        if name in japi.FLAT and (t is None or t.name in ("int", "boolean", "long")):
            return Val(t or T("boolean" if name not in ("length", "size", "hashCode", "indexOf", "lastIndexOf", "compareTo") else "int"), lo=name in ("length", "size"), hi=True, own=name)
        if short == "Math" and name in ("min", "max", "floorMod", "clamp", "abs"):
            v = Val(T(wider(args[0], args[1], "+")) if len(args) > 1 else args[0].t if args else None, taint)
            const_ = any(not a.taint for a in args)
            if name == "abs":
                return Val(args[0].t if args else None, taint, lo=True, hi=args[0].hi if args else False, own="abs")
            return v.but(hi=name != "max" and const_ or all(a.hi for a in args), lo=name in ("max", "clamp", "floorMod") and const_ or all(a.lo for a in args))
        if short == "Math" and args:
            return Val(t or args[0].t, taint, lo=args[0].lo, hi=args[0].hi, own=name)
        null = "maybe" if self.lookup(japi.MAYBE_NULL, short, name) and (name != "getProperty" or len(args) < 2) and name != "getString" else ""
        keep = name.startswith(("get", "to", "as", "read", "next", "decode", "encode", "parse", "format", "value", "sub", "trim", "strip", "concat", "join", "split", "group", "resolve", "with", "copy", "escape", "unescape", "body", "content", "text", "peek", "element", "first", "last", "map", "filter", "collect", "replace", "lower", "upper", "intern", "repeat", "of", "from", "create", "build", "append", "normalize", "lines", "stream", "iterator", "of", "load", "invoke", "apply", "clean", "wrap", "matcher", "compile", "translate", "convert", "process", "name", "path", "values", "entry", "key", "remove", "poll", "take", "pop", "chars", "bytes", "open", "eval", "find", "execute", "query", "reverse", "or"))
        if not keep and not tags and short not in ("String", "Integer", "Long", "Double", "Base64", "Arrays", "Collections", "URLDecoder", "Character", "Paths", "Files", "Path", "StringUtils", "IOUtils", "Objects", "Optional"):
            taint = EMPTY
        if short in ("Runtime", "Statement", "PreparedStatement", "MessageDigest", "Mac", "Signature", "SecretKeyFactory", "Cipher") or name in ("getSession", "getWriter", "getOutputStream", "getServletContext", "getRequestDispatcher", "getConnection", "getLogger", "getBytes") and name != "getBytes":
            if short not in ("Statement", "PreparedStatement") or name not in ("executeQuery",):
                taint = EMPTY
            else:
                taint = EMPTY
        if t is None and name in ("get", "next", "nextElement", "getValue", "getKey", "orElse", "orElseThrow", "element", "elementAt", "firstElement", "poll", "peek", "take", "remove", "pop") and recv.t is not None and recv.t.args:
            t = recv.t.args[-1 if name != "getKey" else 0]
            if t.short == "Entry" and t.args and name in ("next",):
                pass
        if t is not None and t.short == "Object" and recv.t is not None and recv.t.args:
            t = recv.t.args[0]
        if name in ("stream", "filter", "sorted", "iterator", "keySet", "values", "entrySet", "subList", "limit", "distinct", "elements", "keys", "peek", "skip", "parallelStream", "parallel") and recv.t is not None and recv.t.args and t is not None and not t.args:
            t = T(t.name, [recv.t.args[0] if name in ("keySet", "keys") else recv.t.args[-1]] if name != "entrySet" else [T("Entry", recv.t.args)])
        return Val(t, taint, null=null, clean=clean if taint else EMPTY, why=e.line if null else None, lo=recv.lo if name.endswith("Value") else False, hi=recv.hi if name.endswith("Value") else False)

    @staticmethod
    def fold(short, name, recv, args):
        """Calls on constants that can be worked out."""
        s, a = recv.const, [x.const for x in args]
        if name == "getBytes" and isinstance(s, str):
            return s
        if any(x is NO for x in a):
            return NO
        try:
            if isinstance(s, str) and short in ("String", ""):
                if name == "charAt":
                    return s[a[0]]
                if name in ("getBytes", "toCharArray"):
                    return s                              # the text itself stands for its bytes
                if name in ("length", "isEmpty", "trim", "toLowerCase", "toUpperCase", "toString", "intern", "strip", "isBlank"):
                    return {"length": lambda: len(s), "isEmpty": lambda: not s, "trim": s.strip, "strip": s.strip, "toLowerCase": s.lower, "toUpperCase": s.upper, "isBlank": lambda: not s.strip()}.get(name, lambda: s)()
                if name == "substring":
                    return s[a[0]:a[1] if len(a) > 1 else None]
                if name in ("equals", "startsWith", "endsWith", "contains", "indexOf", "concat", "replace", "equalsIgnoreCase"):
                    return {"equals": lambda: s == a[0], "startsWith": lambda: s.startswith(a[0]), "endsWith": lambda: s.endswith(a[0]), "contains": lambda: a[0] in s, "indexOf": lambda: s.find(a[0]) if isinstance(a[0], str) else -1, "concat": lambda: s + a[0], "replace": lambda: s.replace(a[0], a[1]), "equalsIgnoreCase": lambda: s.lower() == a[0].lower()}[name]()
            if short == "Integer" and name in ("parseInt", "valueOf") and len(a) == 1:
                return int(a[0])
            if short == "String" and name == "valueOf" and len(a) == 1:
                return as_text(args[0])
            if short == "Boolean" and name in ("parseBoolean", "valueOf"):
                return a[0] is True or str(a[0]).lower() == "true"
            if short == "Math" and name in ("sqrt", "pow", "floor", "ceil"):
                return {"sqrt": lambda: a[0] ** 0.5, "pow": lambda: float(a[0] ** a[1]), "floor": lambda: float(a[0] // 1), "ceil": lambda: float(-(-a[0] // 1))}[name]()
            if short == "Math" and name in ("min", "max", "abs"):
                return {"min": min, "max": max, "abs": abs}[name](*a)
            if name in ("intValue", "longValue", "booleanValue") and s is not NO:
                return s
        except (TypeError, ValueError, IndexError, AttributeError, KeyError):
            pass
        return NO

    def builder(self, e, name, recv, args, env):
        key = (recv.obj, "#text")
        text = env.heap.get(key) if recv.obj else None
        text = text if text is not None else Val(T("String"), recv.taint, clean=recv.clean)
        if name in ("append", "insert", "replace", "reverse", "delete", "deleteCharAt", "setLength", "setCharAt", "appendCodePoint"):
            v = text
            if name == "append" and args:
                a = args[0]
                c = NO
                if text.const is not NO and a.const is not NO and len(args) == 1:
                    c = str(text.const) + as_text(a)
                    c = c if len(c) < 4000 else NO
                n = a.taint and is_num(a)
                v = Val(T("String"), text.taint | a.taint, c, "no", clean=(text.clean & a.clean if text.taint and a.taint and not n else text.clean if text.taint else a.clean | ({"num"} if n else EMPTY)))
            elif name == "reverse":
                v = text.but(const=text.const[::-1] if isinstance(text.const, str) else NO)
            elif name == "setLength":
                v = Val(T("String"), const="", null="no") if args and args[0].const == 0 else text.but(const=NO)
            else:
                more = frozenset().union(*(a.taint for a in args)) if args else EMPTY
                v = text.but(const=NO, taint=text.taint | more, clean=text.clean if not more else EMPTY)
            if recv.obj:
                env.heap[key] = v
            else:
                x = e.target
                while x is not None and x.k == "Call" and x.name == "append":
                    x = x.target
                if x is not None:
                    self.set_known(x, env, taint=v.taint, clean=v.clean)
            return Val(recv.t or T("StringBuilder"), v.taint, null="no", obj=recv.obj, clean=v.clean)
        if name in ("toString", "substring", "subSequence"):
            return text.but(t=T("String"), null="no", const=text.const if name == "toString" else NO, own=("built", e) if text.taint else None)
        if name == "length":
            return Val(T("int"), const=len(text.const) if isinstance(text.const, str) else NO, lo=True, hi=True)
        if name == "charAt":
            return Val(T("char"), text.taint, clean=text.clean | {"num"})
        return Val(self.ret_type("StringBuilder", name))

    def collection(self, e, name, recv, args, env, short):
        key = (recv.obj, "#items")
        items = env.heap.get(key) if recv.obj else None
        is_map = self.lookup({"Map.x": 1}, short, "x") is not None
        el = recv.t.args[-1] if recv.t is not None and recv.t.args else None
        adds = {"add", "addLast", "addFirst", "addElement", "offer", "push", "put", "putIfAbsent", "set", "setProperty", "addAll", "putAll", "insertElementAt", "offerFirst", "offerLast", "setElementAt", "replace"}
        if name in adds and args:
            v = args[-1]
            if name in ("addAll", "putAll"):
                more = env.heap.get((args[0].obj, "#items"), ()) if args[0].obj else ()
                new = (items or ()) + tuple((None if not is_map else k, x) for k, x in more)
                if not more and v.taint:
                    new = (items or ()) + ((None, Val(None, v.taint, clean=v.clean)),)
            elif is_map:
                k = args[0].const if args[0].const is not NO else None
                new = tuple(x for x in items or () if k is None or x[0] != k) + ((k, v),)
                if args[0].taint and not v.taint:
                    new = new[:-1] + ((k, v),)
            else:
                n = len(items or ())
                plain = all(x[0] == i for i, x in enumerate(items or ()))
                if name in ("set", "setElementAt") and isinstance(args[0 if name == "set" else 1].const, int) and plain:
                    i = args[0 if name == "set" else 1].const
                    v = args[1] if name == "set" else args[0]
                    new = tuple((j, v if j == i else x) for j, (_, x) in enumerate(items or ()))
                elif name in ("add", "insertElementAt") and len(args) == 2 and plain and isinstance(args[0 if name == "add" else 1].const, int):
                    i, v = (args[0].const, args[1]) if name == "add" else (args[1].const, args[0])
                    row = [x for _, x in items or ()]
                    row.insert(i, v)
                    new = tuple(enumerate(row))
                elif name in ("addFirst", "offerFirst", "push") and short != "Stack" or name == "add" and len(args) == 2 and args[0].const == 0:
                    new = ((0, v),) + tuple((k + 1 if isinstance(k, int) else None, x) for k, x in items or ())
                else:
                    new = (items or ()) + ((n if plain and (len(args) == 1) else None, v),)
            if items is not None:
                env.heap[key] = new[-60:]
            elif v.taint:
                self.set_known(e.target, env, taint=recv.taint | v.taint, clean=v.clean if not recv.taint else recv.clean & v.clean)
            return Val(T("boolean") if not is_map else el, null="")
        if name == "clear" and items is not None:
            env.heap[key] = ()
            return UNKNOWN
        if items is None:
            if name == "get" and e.target is not None and len(e.args) == 1 and f"#has {show(e.target)}.{show(e.args[0])}" in env.vars:
                return Val(el, recv.taint, null="no", clean=recv.clean)
            if name in ("get", "getProperty", "getOrDefault", "remove") and is_map:
                return None if name in ("getProperty",) and short == "Properties" else Val(el, recv.taint, null="maybe" if name == "get" else "", clean=recv.clean, why=e.line)
            return None
        if name == "getProperty" and not items:
            return None
        plain = all(x[0] == i for i, x in enumerate(items))
        if name == "remove" and args:
            i = args[0].const
            gone = None
            if is_map:
                gone = next((x for k, x in items if k == i and i is not NO), None)
                env.heap[key] = tuple(x for x in items if x[0] != i)
            elif isinstance(i, int) and args[0].short in ("int", "short", "byte") and plain and 0 <= i < len(items):
                gone = items[i][1]
                env.heap[key] = tuple((j, x) for j, (_, x) in enumerate(items[:i] + items[i + 1:]))
            return gone if gone is not None else Val(el)
        if name in ("get", "getProperty", "elementAt", "getOrDefault") and args:
            i = args[0].const
            if i is not NO and i is not None:
                got = [x for k, x in items if k == i]
                if got:
                    return got[-1]
                if is_map and all(k is not None for k, _ in items) and not recv.taint:
                    return args[1] if name == "getOrDefault" and len(args) > 1 else Val(el, null="yes" if items else "maybe", why=e.line) if name == "get" else Val(el, null="maybe", why=e.line)
            v = self.element(recv, env)
            return v.but(t=v.t or el, null="maybe" if is_map and name == "get" and not items else v.null)
        if name in ("getFirst", "element", "peek", "peekFirst", "poll", "pop", "firstElement", "getLast", "lastElement", "peekLast", "pollFirst", "take", "removeFirst", "removeLast") and items:
            last = name in ("getLast", "lastElement", "peekLast", "removeLast") or short == "Stack" and name in ("peek", "pop")
            v = items[-1 if last else 0][1] if plain else self.element(recv, env)
            if name in ("poll", "pop", "pollFirst", "take", "removeFirst", "removeLast"):
                env.heap[key] = items[:-1] if last else tuple((j, x) for j, (_, x) in enumerate(items[1:]))
            return v
        if name == "size":
            return Val(T("int"), const=NO, lo=True, hi=True, own="size")
        if name in ("toArray", "values", "stream", "iterator", "subList", "elements", "listIterator", "parallelStream", "entrySet", "keySet"):
            v = self.element(recv, env) if items else Val(el)
            t = self.ret_type(short, name) or T("Iterator")
            return Val(T(t.name, [T("Entry", recv.t.args if recv.t is not None else [])] if name == "entrySet" else [el] if el is not None else [], 1 if name == "toArray" else 0), v.taint, clean=v.clean, null="no")
        return None


def wrap(v, t):
    """The number as this type stores it."""
    t = WRAP.get(t, t)
    if t in ("float", "double") or v is NO:
        return float(v) if t in ("float", "double") and v is not NO else v
    if t not in INTS:
        return v
    if isinstance(v, str):
        return v if t == "char" else ord(v) if len(v) == 1 else NO
    if isinstance(v, float):
        if v != v:
            return 0
        big = (1 << INTS[t]) - 1 if t != "char" else 65535
        v = int(max(min(v, big), -big - 1)) if abs(v) != float("inf") else big if v > 0 else -big - 1
    if t == "char":
        return chr(v & 0xFFFF)
    bits = INTS[t] + 1
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


def num(v, t):
    return ord(v) if t == "char" and isinstance(v, str) and len(v) == 1 else v


def is_num(v):
    return v.t is not None and not v.t.dims and (v.t.name in NUMBERS or v.t.short in ("BigDecimal", "BigInteger", "boolean", "Boolean", "UUID")) or "num" in v.clean


def as_text(v):
    c = v.const
    return "true" if c is True else "false" if c is False else "null" if c is None else str(c)


def wider(a, b, op):
    x, y = WRAP.get(a.short, a.short), WRAP.get(b.short, b.short)
    if op in ("<<", ">>", ">>>"):
        return "long" if x == "long" else "int"
    for t in ("double", "float", "long"):
        if t in (x, y):
            return t
    if x == "boolean":
        return "boolean"
    return "int" if x in INTS and y in INTS else x if x in ("BigDecimal", "BigInteger") else "int" if x in INTS or y in INTS else ""


def compute(op, x, y, t):
    try:
        if isinstance(x, str) or isinstance(y, str):
            return NO
        if isinstance(x, bool) and isinstance(y, bool):
            return {"&": x and y, "|": x or y, "^": x != y}.get(op, NO)
        if op == "/":
            if t in ("double", "float"):
                return x / y if y else NO
            return int(abs(x) // abs(y) * (1 if (x < 0) == (y < 0) else -1)) if y else NO
        if op == "%":
            return x - y * int(x / y) if y else NO
        r = {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "&": lambda: x & y, "|": lambda: x | y, "^": lambda: x ^ y, "<<": lambda: x << (y & (63 if t == "long" else 31)), ">>": lambda: x >> (y & (63 if t == "long" else 31)), ">>>": lambda: (x & (0xFFFFFFFFFFFFFFFF if t == "long" else 0xFFFFFFFF)) >> (y & (63 if t == "long" else 31))}[op]()
        return wrap(r, t)
    except (TypeError, ValueError, OverflowError, KeyError):
        return NO


def says(v):
    """Where outside data came from, in words."""
    return ", ".join(sorted({re.sub(r"\brandom\b", "random number", x) for x in v.taint}))[:160]


def describe(e):
    return show(e, 60)
