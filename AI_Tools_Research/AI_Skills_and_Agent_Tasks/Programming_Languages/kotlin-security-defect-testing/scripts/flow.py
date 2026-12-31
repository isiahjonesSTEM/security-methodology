"""Follows values through the code: outside data, checked limits, null, across calls, { ... }, coroutines, properties and files.

Each function is run step by step on what is known about its values. Both sides of an open question are followed and joined,
and a call into the project's own code is followed with the values it gets. Nothing of the code under test is executed.
"""
import re

from ktapi import (BUFFER, CHECKS, CLEANS, FAR, HASHES, ITERATE, KEEP, MAYBE, NEVER, PARAMS, PASS, PICKS, SCOPE, SOURCE_ANNO, SOURCE_CALL, SOURCE_PROP, escaper, refusing, validator)
from ktlook import fixed_text, is_null, name_of, plain, tname, value
from ktmodel import Func, show, walk
from kttypes import ARRAYS, FLOAT, INT, NOTHING, Var

EMPTY = frozenset()
ALL = frozenset({"all"})
DEEP = 7                        # how deep calls are followed
WORK = 60000                    # steps for one starting point
MANY = 10 ** 9


class Val:
    """What is known about one value."""
    __slots__ = ("taint", "clean", "lo", "hi", "null", "why", "size", "nz", "src", "hops")

    def __init__(self, taint=EMPTY, clean=EMPTY, lo=False, hi=False, null="", why="", size=0, nz=False, src="", hops=0):
        self.taint, self.clean, self.lo, self.hi, self.null, self.why, self.size, self.nz, self.src, self.hops = taint, clean, lo, hi, null, why, size, nz, src, hops

    def but(self, **kw):
        v = Val(self.taint, self.clean, self.lo, self.hi, self.null, self.why, self.size, self.nz, self.src, self.hops)
        for k, x in kw.items():
            setattr(v, k, x)
        return v

    def key(self):
        return self.taint, self.clean, self.lo, self.hi, self.null, min(self.size, 9), self.nz

    def bad(self, kind, labels=FAR):
        """Outside data that is not made harmless for this kind of place."""
        return bool(self.taint & labels) and "all" not in self.clean and kind not in self.clean


CLEAN = Val()


def join(a, b):
    if a is b or b is None:
        return a
    if a is None:
        return b
    if bool(a.taint) == bool(b.taint):
        clean, lo, hi = a.clean & b.clean, a.lo and b.lo, a.hi and b.hi
    else:
        x = a if a.taint else b
        clean, lo, hi = x.clean, x.lo, x.hi
    null = a.null if a.null == b.null else "maybe" if "yes" in (a.null, b.null) or "maybe" in (a.null, b.null) else ""
    return Val(a.taint | b.taint, clean, lo, hi, null, a.why or b.why, min(a.size, b.size), a.nz and b.nz, a.src or b.src, min((x.hops for x in (a, b) if x.taint), default=0))


class Env:
    __slots__ = ("v", "dead")

    def __init__(self, v=None, dead=False):
        self.v, self.dead = v if v is not None else {}, dead

    def copy(self):
        return Env(dict(self.v), self.dead)

    def take(self, o):
        self.v, self.dead = o.v, o.dead


def merge(a, b):
    if a is None or a.dead:
        return b if b is not None else a
    if b is None or b.dead:
        return a
    out = {}
    for k in a.v.keys() | b.v.keys():
        x, y = a.v.get(k), b.v.get(k)
        out[k] = join(x, y) if x is not None and y is not None else x or y
    return Env(out)


def place(x):
    """The place that an expression names: (variable, name, name), or None."""
    x = plain(x)
    while x is not None and x.k == "Sure":
        x = plain(x.x)
    if x is None:
        return None
    if x.k == "Name":
        if x.var is not None:
            return (x.var,)
        if x.recv is not None:
            return (x.recv, x.name)
        return None
    if x.k == "This":
        return (x.recv,) if x.recv is not None else None
    if x.k == "Sel" and x.name:
        if x.x.k in ("This", "Super1") and x.var is not None:
            return (x.var,)
        if getattr(x.x, "names", None) is not None:
            return (x.var,) if x.var is not None else None
        k = place(x.x)
        return k + (x.name,) if k is not None and len(k) < 5 else None
    if x.k == "As":
        return place(x.x)
    return None


class Engine:
    def __init__(self, project, listen):
        self.p, self.listen = project, listen
        self.proved = None
        self.fields, self.memo, self.stack, self.steps = {}, {}, [], 0
        self.changed = False
        self.func = None

    # ---- starting points

    def run(self, funcs):
        for f in funcs:
            if f.body is None or f.outer is not None:
                continue
            self.steps, self.stack = 0, []
            self.enter(f, None, Env(), start=True)

    def start_value(self, f, i, p):
        """What a parameter holds when somebody outside of the program calls the function."""
        v = p.var
        for a in p.annos:
            lab = SOURCE_ANNO.get(a.name.rsplit(".", 1)[-1])
            if lab:
                return Val(frozenset({lab}), src=p.name)
        if "override" in f.mods:
            row = PARAMS.get(f.name)
            if row and f.name in ("query", "openFile", "insert", "delete", "update", "call") and not (f.cls is not None and any("Provider" in k for k in f.cls.super_names())):
                row = None
            if row and i in row:
                return Val(frozenset({row[i]}), src=p.name)
        if f.anno("JavascriptInterface"):
            return Val(frozenset({"page"}), src=p.name)
        if f.anno("KafkaListener", "RabbitListener", "JmsListener", "MqttListener", "StreamListener", "SqsListener"):
            return Val(frozenset({"msg"}), src=p.name)
        if v is not None and v.t is not None and f.anno("GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping", "Get", "Post", "Put", "Delete", "MessageMapping") and not v.t.name.startswith(("org.springframework", "java.security", "jakarta", "javax", "kotlin.coroutines")):
            return Val(frozenset({"web"}), src=p.name)
        return CLEAN

    def enter(self, f, args, env, start=False, this=None):
        """Runs a function; gives back the value it returns."""
        if f.body is None or len(self.stack) > DEEP or f in self.stack or self.steps > WORK:
            return Val(joined(args)) if args else None
        before = self.func
        self.stack.append(f)
        self.func = f
        e = env.copy()
        e.dead = False
        i = -1
        for i, q in enumerate(f.params):
            a = args[i] if args is not None and i < len(args) else None
            if q.k == "Param" and getattr(q, "names", None) is not None:
                for n in q.names:
                    e.v[(n.var,)] = (a or CLEAN).but(size=0, null="")
                continue
            v = q.var
            if v is None:
                continue
            e.v[(v,)] = a if a is not None else self.start_value(f, i, q) if args is None and f.kind != "primary" else CLEAN
        it = getattr(f, "it", None)
        if it is not None:
            e.v[(it,)] = args[0] if args else CLEAN
        h = getattr(f, "here", None)
        if h is not None:
            e.v[(h,)] = this or CLEAN
        outs, frames = [], []
        v = self.block(f.body, e, outs, frames)
        self.stack.pop()
        self.func = before
        got = None
        for o in outs:
            got = join(got, o)
        if not e.dead and f.kind == "lambda" and f.node.k == "Lambda":
            got = join(got, v)
        if f.kind == "prop" and getattr(f, "prop", None) is not None and v is not None:
            for w in getattr(f.prop, "vars", {}).values():
                if v.taint and f.prop.init is not None:
                    self.widen(w, v)
                if f.prop.names is None and f.prop.init is not None:
                    self.listen.stored(self, f.prop, w, v, e)
        if f.kind == "lambda":
            for k in list(env.v):               # what the { ... } changed around it
                if k in e.v:
                    env.v[k] = join(env.v[k], e.v[k]) if not e.dead else env.v[k]
        return got

    def follow(self, f, args, env, this):
        """The result of a call of the project's own code, remembered for the same kind of values."""
        closure = f.outer is not None
        k = (f, tuple(a.key() for a in args), this.key() if this is not None else None) if not closure else None
        if k is not None and k in self.memo:
            return self.memo[k]
        if k is not None:
            self.memo[k] = None
        got = self.enter(f, args, env if closure else Env(), this=this)
        if k is not None:
            self.memo[k] = got
        return got

    # ---- statements

    def block(self, b, env, outs, frames):
        """The value of the last statement."""
        v = CLEAN
        for s in b.body:
            if env.dead:
                break
            v = self.st(s, env, outs, frames)
        return v if v is not None else CLEAN

    def st(self, s, env, outs, frames):
        self.steps += 1
        if self.steps > WORK:
            env.dead = True
            return CLEAN
        k = s.k
        if k == "Prop":
            self.prop(s, env, outs, frames)
        elif k == "Assign":
            self.assign(s, env, outs, frames)
        elif k in ("For", "While", "Do"):
            self.loop(s, env, outs, frames)
        elif k in ("Fun", "Class", "Alias"):
            return CLEAN
        else:
            keep = self.outs, self.frames
            self.outs, self.frames = outs, frames
            v = self.ev(s, env)
            self.outs, self.frames = keep
            if s.t is NOTHING:
                env.dead = True
            return v
        return CLEAN
    outs, frames = [], []

    def prop(self, s, env, outs, frames):
        keep = self.outs, self.frames
        self.outs, self.frames = outs, frames
        v = self.ev(s.init, env) if s.init is not None else self.ev(s.by, env) if s.by is not None else CLEAN
        self.outs, self.frames = keep
        if s.init is not None and s.init.t is NOTHING:
            env.dead = True
            return
        for name, w in getattr(s, "vars", {}).items():
            x = v if s.names is None else v.but(size=0, null="", lo=False, hi=False)
            if s.init is None and s.by is None and w.t is not None and not w.lateinit:
                continue
            env.v[(w,)] = x
            self.listen.stored(self, s, w, x, env)

    def loop(self, s, env, outs, frames):
        frame = [s.label or "", None, None]
        keep = self.outs, self.frames
        self.outs, self.frames = outs, frames
        if s.k == "For":
            v = self.ev(s.x, env)
            self.deref(s, s.x, v, env)
            limited = self.range_limit(s.x, env)
            for n in s.names:
                w = Val(EMPTY, lo=True, hi=True) if limited == "own" else v.but(size=0, null="", lo=limited == "own", hi=False)
                if limited == "far" and isinstance(value(plain(s.x).l), int) and value(plain(s.x).l) >= 0 and getattr(plain(s.x), "name", "") != "downTo":
                    w = w.but(lo=True)
                if limited is None and v.taint:
                    w = v.but(size=0, null="", lo=False, hi=False)
                env.v[(n.var,)] = w
        for turn in range(2):
            e = env.copy()
            if s.k == "While":
                self.ev(s.cond, e)
                self.refine(s.cond, True, e)
            self.block(s.body, e, outs, [*frames, frame])
            e = merge(e, frame[2]) if frame[2] is not None else e
            if e is not None and not e.dead:
                if s.k == "Do":
                    self.ev(s.cond, e)
                env.take(merge(env.copy(), e))
            if not any(v.taint for v in env.v.values()) and turn == 0:
                break
        after = env.copy()
        if s.k in ("While", "Do"):
            self.refine(s.cond, False, after)
            if s.cond.k == "Lit" and s.cond.value is True:
                after.dead = True
        after = merge(after, frame[1])
        env.take(after)
        self.outs, self.frames = keep

    def range_limit(self, x, env):
        """for (i in 0 until size): i is inside of the list. "own": both ends are ours, "far": an end comes from outside, None: not a range."""
        x = plain(x)
        if x.k in ("Binary", "Infix") and (x.k == "Infix" and x.name in ("until", "downTo", "step") or x.k == "Binary" and x.op in ("..", "..<")):
            a, b = self.ev(x.l, env), self.ev(x.r, env)
            return "far" if a.taint and not a.hi or b.taint and not b.hi else "own"
        if x.k == "Sel" and x.name in ("indices",):
            return "own"
        return None

    def assign(self, s, env, outs, frames):
        keep = self.outs, self.frames
        self.outs, self.frames = outs, frames
        v = self.ev(s.r, env)
        if s.op != "=":
            old = self.ev(s.l, env)
            v = self.arith(s, s.op[0], old, v, s.l, s.r)
        elif s.l.k == "Sel" and s.l.name:
            w = self.ev(s.l.x, env)
            self.deref(s.l, s.l.x, w, env)
        self.outs, self.frames = keep
        if s.r.t is NOTHING:
            env.dead = True
            return
        self.put(s.l, v, env, s)

    def put(self, x, v, env, node=None):
        x = plain(x)
        self.listen.written(self, x, v, env, node)
        if x.k == "Index":
            w = self.ev(x.x, env)
            its = [self.ev(i, env) for i in x.idx]
            self.listen.index(self, x, w, its, env)
            k = place(x.x)
            if k is not None and v.taint:
                old = env.v.get(k, CLEAN)
                self.store(k, join(old, v.but(size=0, null="", lo=False, hi=False)).but(null=old.null, size=old.size, why=old.why), env)
            return
        k = place(x)
        if k is None:
            return
        for old in [q for q in env.v if len(q) > len(k) and q[:len(k)] == k]:
            del env.v[old]
        self.store(k, v, env)
        if len(k) > 1 and v.taint and x.k == "Sel" and x.var is not None:
            self.widen(x.var, v)

    def store(self, k, v, env):
        env.v[k] = v
        if len(k) == 1 and isinstance(k[0], Var) and k[0].kind == "prop" and v.taint:
            self.widen(k[0], v)

    def widen(self, k, v):
        old = self.fields.get(k)
        v = v.but(hops=v.hops + 1)                  # one more object between the value and the place where it came in
        new = v.but(null="") if old is None else join(old, v)
        if old is None or old.key() != new.key():
            self.fields[k] = new
            self.changed = True

    # ---- what a condition says

    def refine(self, c, truth, env):
        c = plain(c)
        k = c.k
        if k == "Unary" and c.op == "!":
            return self.refine(c.x, not truth, env)
        if k == "Binary":
            if c.op == "&&" and truth or c.op == "||" and not truth:
                self.refine(c.l, truth, env)
                self.refine(c.r, truth, env)
                return None
            if c.op in ("&&", "||"):                    # one of the two: only what both say is certain
                a, b = env.copy(), env.copy()
                self.refine(c.l, truth, a)
                self.refine(c.l, not truth, b)
                self.refine(c.r, truth, b)
                env.take(merge(a, b))
                return None
            if c.op in ("in", "!in"):
                if (c.op == "in") == truth:
                    self.within(c.l, c.r, env)
                return None
            self.compare(c, truth, env)
        elif k == "Is":
            if c.neg != truth:
                self.known_null(place(c.x), False, env)
        elif k == "Call":
            n, name = name_of(c), c.callee
            r = c.fn.x if c.fn.k == "Sel" else None
            if n in ("isNullOrEmpty", "isNullOrBlank") and not truth and r is not None:
                self.known_null(place(r), False, env)
                self.longer(r, 1, env)
            elif n in ("isEmpty", "none") and not truth and r is not None and not c.args or n in ("isNotEmpty", "isNotBlank", "any", "hasNext") and truth and r is not None:
                self.longer(r, 1, env)
            elif n == "isBlank" and not truth and r is not None:
                self.longer(r, 1, env)
            elif n in ("startsWith", "endsWith") and truth and r is not None and c.args:
                t = value(c.args[0].x)
                self.longer(r, len(t) if isinstance(t, str) else 1, env)
                inner = plain(r)
                while inner.k in ("Sel", "Call"):       # file.canonicalPath.startsWith(folder)
                    if inner.k == "Sel" and inner.name in ("canonicalPath", "canonicalFile") or inner.k == "Call" and name_of(inner) in ("normalize", "toRealPath", "getCanonicalPath"):
                        q = inner.x if inner.k == "Sel" else inner.fn.x
                        self.cleaned(q, "path", env)
                        self.cleaned(r, "path", env)
                    if inner.k == "Call" and inner.fn.k != "Sel":
                        break
                    inner = plain(inner.x if inner.k == "Sel" else inner.fn.x)
                src = plain(r)
                if src.k == "Sel" and src.name in ("path", "absolutePath"):
                    src = plain(src.x)
                if src.k == "Name" and src.var is not None and src.var.init is not None and re.search(r"(?i)canonical|normaliz|realPath", show(src.var.init)):
                    self.cleaned(r, "path", env)
                    self.cleaned(src, "path", env)
                    for y in walk(src.var.init):
                        if y.k == "Name" and y.var is not None:
                            self.cleaned(y, "path", env)
                if isinstance(t, str) and t.startswith("/") and not t.startswith("//"):
                    self.cleaned(r, "redirect", env)
            elif name in CHECKS and truth:
                i, what = CHECKS[name]
                self.cleaned(r if i is None else c.args[i].x if i < len(c.args) else None, what, env)
            elif n in ("contains", "containsKey") and truth and c.args and r is not None:       # if (x in list), if (list.contains(x))
                self.cleaned(c.args[0].x, "all", env)
            elif n in ("matches", "containsMatchIn") and c.args and truth:
                self.cleaned(c.args[0].x if tname(r) == "kotlin.text.Regex" else r, "all", env)
            elif isinstance(c.to, Func) and c.args and validator(c.to.name):
                good = not refusing(c.to.name)
                if good == truth:
                    for a in c.args:
                        self.cleaned(a.x, "all", env)
                    if r is not None and c.to.recv_type is not None:
                        self.cleaned(r, "all", env)
            elif validator(n) and c.to is None and c.args and not refusing(n) == truth:
                for a in c.args:
                    self.cleaned(a.x, "all", env)
        elif k == "Name" and c.var is not None and c.var.init is not None and not c.var.mut and c.var.kind == "local":        # val ok = x in list; if (ok)
            i = plain(c.var.init)
            if i.k in ("Binary", "Call", "Is", "Unary"):
                self.refine(i, truth, env)
        return None

    def within(self, x, r, env):
        r = plain(r)
        w = self.quick_all(r, env)
        if r.k == "Binary" and r.op in ("..", "..<") or r.k == "Infix" and r.name == "until" or tname(r).startswith("kotlin.ranges"):
            if not w.taint or w.hi:
                self.limit(x, env)
            return
        if not w.taint:
            self.cleaned(x, "all", env)

    def limit(self, x, env, lo=True, hi=True):
        x = plain(x)
        while x.k == "Call" and name_of(x) in ("toInt", "toLong", "toDouble", "toFloat", "abs") and x.fn.k == "Sel":
            x = plain(x.fn.x)
        k = place(x)
        if k is None:
            return
        v = env.v.get(k) or self.read(x, env)
        env.v[k] = v.but(lo=v.lo or lo, hi=v.hi or hi)

    def cleaned(self, x, what, env):
        k = place(x)
        if k is None:
            x = plain(x)
            if x is not None and x.k == "Call" and x.fn.k == "Sel" and name_of(x) in ("lowercase", "uppercase", "trim", "toLowerCase", "toUpperCase", "toString"):
                self.cleaned(x.fn.x, what, env)
            return
        v = env.v.get(k) or self.read(x, env)
        w = set(what.split())
        env.v[k] = v.but(clean=v.clean | w, **({"lo": True, "hi": True} if "all" in w else {}))

    def longer(self, x, n, env):
        k = place(x)
        if k is not None:
            v = env.v.get(k) or self.read(x, env)
            if v.size < n:
                env.v[k] = v.but(size=n)

    def known_null(self, k, is_null_, env):
        if k is None:
            return
        v = env.v.get(k, CLEAN)
        env.v[k] = v.but(null="yes" if is_null_ else "no", why="checked above" if is_null_ else "")

    def compare(self, c, truth, env):
        op = c.op
        if op not in ("==", "!=", "<", "<=", ">", ">=", "===", "!=="):
            return
        op = op[:2] if op in ("===", "!==") else op
        if not truth:
            op = {"==": "!=", "!=": "==", "<": ">=", "<=": ">", ">": "<=", ">=": "<"}[op]
        l, r = plain(c.l), plain(c.r)
        for x, y, o in ((l, r, op), (r, l, {"<": ">", "<=": ">=", ">": "<", ">=": "<="}.get(op, op))):
            if is_null(y):
                k = place(x)
                if o in ("==", "!="):
                    self.known_null(k, o == "==", env)
                    z = x
                    while o == "!=" and z.k in ("Sel", "Call"):        # a?.b != null
                        if z.k == "Sel" and z.safe:
                            self.known_null(place(z.x), False, env)
                        z = plain(z.fn if z.k == "Call" else z.x)
                continue
            n = value(y)
            sized = x.x if x.k == "Sel" and x.name in ("size", "length", "lastIndex") else x.fn.x if x.k == "Call" and x.fn.k == "Sel" and name_of(x) in ("count", "remaining", "size", "length") and not x.args else None
            if sized is not None:
                k = place(sized)
                if k is not None:
                    if o in (">", ">=", "=="):
                        self.longer(sized, (n + (o == ">") + (x.k == "Sel" and x.name == "lastIndex")) if isinstance(n, int) else MANY, env)
                    if o == "!=" and n == 0:
                        self.longer(sized, 1, env)
                    if o in ("<", "<=", "=="):
                        v = env.v.get(k) or self.read(sized, env)
                        env.v[k] = v.but(hi=True, clean=v.clean | {"size"})
                    if o in (">", ">="):                # if (size >= n + 3)
                        for z in walk(y):
                            q = place(z) if z.k in ("Name", "Sel") else None
                            if q is not None and q in env.v and env.v[q].taint:
                                env.v[q] = env.v[q].but(hi=True)
                continue
            while x.k == "Call" and name_of(x) in ("toInt", "toLong", "toDouble", "toFloat", "abs") and x.fn.k == "Sel":
                x = plain(x.fn.x)
            k = place(x)
            if k is None:
                todo = [x] if x.k == "Binary" and o in ("<", "<=") else []
                while todo:                             # offset + n <= size
                    z = plain(todo.pop())
                    if z.k == "Binary" and z.op in ("+", "-", "*"):
                        todo += [z.l, z.r]
                    q = place(z)
                    if q is not None and q in env.v:
                        env.v[q] = env.v[q].but(hi=True)
                continue
            v = env.v.get(k)
            if v is None:
                v = self.read(x, env)
            if o == "==":
                known = n is not None or y.k in ("Name", "Sel") and (y.var is None or not y.var.mut) and not self.quick(y, env).taint
                v = v.but(clean=v.clean | ALL, lo=True, hi=True, nz=v.nz or bool(n), null="no", size=max(v.size, len(n)) if isinstance(n, str) else v.size) if known else v.but(lo=True, hi=True)
            elif o == "!=":
                if n == 0 or n == "":
                    v = v.but(nz=True, size=max(v.size, 1) if n == "" else v.size)
            elif o in ("<", "<="):
                w = self.quick_all(y, env)
                if not (w.taint and not w.hi) or n is not None:
                    v = v.but(hi=True)
            else:
                v = v.but(lo=True, nz=v.nz or isinstance(n, (int, float)) and (n > 0 or n == 0 and o == ">"))
            env.v[k] = v

    def quick(self, x, env):
        k = place(x)
        return env.v.get(k, CLEAN) if k is not None else CLEAN

    def peek(self, x, env):
        """The value of an expression, without telling anybody and without changing what is known."""
        v = self.quick(x, env)
        if v.taint or x is None:
            return v
        old, self.listen = self.listen, QUIET
        try:
            return self.ev(x, env.copy())
        finally:
            self.listen = old

    def quick_all(self, x, env):
        out = CLEAN
        for y in walk(x):
            if y.k in ("Name", "Sel"):
                v = self.quick(y, env)
                if v.taint:
                    out = join(out, v) if out.taint else v
        return out

    # ---- values

    def ev(self, x, env):
        if x is None:
            return CLEAN
        self.steps += 1
        m = getattr(self, "e_" + x.k, None)
        if m is None:
            return CLEAN
        v = m(x, env)
        return v if v is not None else CLEAN

    def read(self, x, env):
        """The value of a place. What the class itself checks when an object is made needs no second check."""
        v = self.look_up(x, env)
        if v.taint and "all" not in v.clean:
            y = plain(x)
            if y.k in ("Name", "Sel") and y.var is not None and y.var in self.tested():
                return v.but(clean=v.clean | ALL, lo=True, hi=True)
        return v

    def tested(self):
        """Properties named in require, check or if ... throw of an init { }."""
        if self.proved is None:
            self.proved = set()
            for c in self.p.classes.values():
                for g in c.funcs:
                    if g.kind != "init" or g.body is None:
                        continue
                    for y in walk(g.body):
                        cond = y.args[0].x if y.k == "Call" and name_of(y) in ("require", "check") and y.args else y.cond if y.k == "If" and any(z.k == "Throw" for z in walk(y.then)) else None
                        if cond is not None:
                            self.proved |= {z.var for z in walk(cond) if z.k in ("Name", "Sel") and z.var is not None}
        return self.proved

    def look_up(self, x, env):
        """From this function, from other ones, or from the kind of property."""
        k = place(x)
        if k is not None and k in env.v:
            return env.v[k]
        x = plain(x)
        if x.k in ("Name", "Sel"):
            lab = SOURCE_PROP.get(x.callee) or SOURCE_CALL.get(x.callee)
            if lab is None and x.k == "Name" and x.name == "intent" and x.recv is not None and x.callee.endswith("intent"):
                lab = "app"
            if lab:
                return Val(frozenset({lab}), src=show(x))
            if x.var is not None:
                if x.var.kind == "prop":
                    f = self.fields.get(x.var)
                    if f is not None:
                        return f
                if x.k == "Name":
                    if x.var.kind == "prop" and x.recv is not None:
                        v = env.v.get((x.recv,))
                        if v is not None and v.taint:
                            return part_of(v)
                    return Val(size=self.known_size(x.var)) if x.var.kind == "prop" else CLEAN
            if x.k == "Name":
                if x.recv is not None and x.name in ("size", "length", "lastIndex", "indices", "count"):
                    return Val(lo=True, hi=True)
                if x.recv is not None:                  # a property of this of a { ... }
                    v = env.v.get((x.recv,))
                    if v is not None and v.taint:
                        return part_of(v)
                    lab = SOURCE_PROP.get(x.callee)
                m = MAYBE.get(x.callee)
                return Val(null="maybe", why=m) if m else CLEAN
            v = self.ev(x.x, env)
            m = MAYBE.get(x.callee)
            got = part_of(v) if x.callee != "java.io.File.getName" else part_of(v).but(clean=v.clean | {"path"})
            got = got if v.taint and x.name not in ("size", "length", "indices", "lastIndex", "javaClass", "ordinal") else Val(hi=True, lo=True) if x.name in ("size", "length", "ordinal") else CLEAN
            if m:
                got = got.but(null="maybe", why=m)
            return got
        if x.k == "This":
            return env.v.get((x.recv,), CLEAN) if x.recv is not None else CLEAN
        return CLEAN

    @staticmethod
    def known_size(v):
        """val key = ByteArray(16): the length is known."""
        i = plain(v.init) if v.init is not None and not v.mut else None
        if i is not None and i.k == "Call" and i.callee.startswith("kotlin.") and i.callee.endswith("Array.new") and i.args:
            n = value(i.args[0].x)
            return n if isinstance(n, int) else 0
        return 0

    def e_Name(self, x, env):
        return self.read(x, env)

    def e_This(self, x, env):
        return self.read(x, env)

    def e_Lit(self, x, env):
        if x.kind == "null":
            return Val(null="yes", why="null")
        return Val(size=len(x.value), nz=True) if x.kind == "str" and isinstance(x.value, str) else CLEAN

    def e_Str(self, x, env):
        out, vs = None, []
        for p in x.parts:
            if p.k == "Lit" and p.kind == "str" and p.text[:1] != '"':
                continue
            v = self.ev(p, env)
            vs.append((p, v))
            if v.taint:
                out = join(out, v) if out is not None else v
        self.listen.template(self, x, vs, env)
        return out.but(null="", size=0, lo=False, hi=False, clean=out.clean | known_start(x)) if out is not None else CLEAN

    def e_Paren(self, x, env):
        return self.ev(x.x, env)

    def e_Sel(self, x, env):
        if x.name == "":
            self.ev(x.x, env)
            return self.ev(x.fn, env)
        if getattr(x.x, "names", None) is None:
            k = place(x)
            v = env.v.get(place(x.x)) if place(x.x) is not None else None
            v = v if v is not None else self.ev(x.x, env)
            if not x.safe:
                self.deref(x, x.x, v, env)
            if k is not None and k in env.v:
                return env.v[k]
        got = self.read(x, env)
        if x.safe and x.x.t is not None and x.x.t.null and got.null == "":
            got = got.but(null="")
        return got

    def deref(self, node, x, v, env):
        """x is used as something that is there."""
        if v.null in ("yes", "maybe") and x.t is not None and x.t.null in ("!", ""):
            self.listen.null(self, node, x, v, env)

    def e_Sure(self, x, env):
        v = self.ev(x.x, env)
        self.listen.sure(self, x, v, env)
        k = place(x.x)
        if k is not None and k in env.v:
            env.v[k] = env.v[k].but(null="no")
        return v.but(null="no")

    def e_Unary(self, x, env):
        v = self.ev(x.x, env)
        if x.op in ("++", "--"):
            return self.step(x, v, env)
        if x.op == "+":
            self.listen.plus(self, x, v, env)
        return v.but(lo=v.hi, hi=v.lo) if x.op == "-" else v if x.op == "+" else CLEAN

    def e_Post(self, x, env):
        return self.step(x, self.ev(x.x, env), env)

    def step(self, x, v, env):
        self.put(x.x, v.but(hi=False) if x.op == "++" else v.but(lo=False), env, x)
        return v

    def e_Is(self, x, env):
        self.ev(x.x, env)
        return CLEAN

    def e_As(self, x, env):
        v = self.ev(x.x, env)
        self.listen.cast(self, x, v, env)
        return v.but(null="maybe", why="another type") if x.safe else v if x.type.k == "TName" and x.type.null else v.but(null="no")

    def e_List(self, x, env):
        for i in x.items:
            self.ev(i, env)
        return CLEAN

    def e_Object(self, x, env):
        return CLEAN

    def e_Lambda(self, x, env):
        if x.func not in self.stack and len(self.stack) < DEEP:
            self.enter(x.func, None, env)
        return CLEAN

    e_FunLit = e_Lambda

    def e_Ref(self, x, env):
        if x.x is not None and getattr(x.x, "names", None) is None:
            self.ev(x.x, env)
        return CLEAN

    def e_Block(self, x, env):
        return self.block(x, env, self.outs, self.frames)

    def e_Return(self, x, env):
        v = self.ev(x.x, env) if x.x is not None else CLEAN
        self.outs.append(v)
        self.listen.returned(self, x, v, env)
        env.dead = True
        return CLEAN

    def e_Throw(self, x, env):
        self.ev(x.x, env)
        env.dead = True
        return CLEAN

    def e_Branch(self, x, env):
        for fr in reversed(self.frames):
            if not x.label or fr[0] == x.label:
                i = 1 if x.how == "break" else 2
                fr[i] = merge(fr[i], env.copy())
                break
        env.dead = True
        return CLEAN

    def e_If(self, x, env):
        self.ev(x.cond, env)
        a, b = env.copy(), env.copy()
        self.refine(x.cond, True, a)
        self.refine(x.cond, False, b)
        c = plain(x.cond)
        if c.k == "Lit" and c.kind == "bool":
            (b if c.value else a).dead = True
        va = vb = None
        if not a.dead:
            va = self.block(x.then, a, self.outs, self.frames)
        if x.els is not None and not b.dead:
            vb = self.block(x.els, b, self.outs, self.frames)
        live = [v for v, e in ((va, a), (vb, b)) if v is not None and not e.dead]
        if a.dead and b.dead:
            env.dead = True
            return CLEAN
        env.take(merge(a, b))
        out = CLEAN if not live else live[0]
        for v in live[1:]:
            out = join(out, v)
        return out if x.els is not None else CLEAN

    def e_When(self, x, env):
        v = self.ev(x.subject, env) if x.subject is not None else CLEAN
        if x.var_ is not None:
            env.v[(x.var_.var,)] = v
        if x.subject is not None:
            self.listen.switched(self, x, v, env)
        subjects = ([x.subject] if x.subject is not None else [])
        rest, done, out, full = env.copy(), None, None, False
        for c in x.cases:
            e = rest.copy()
            if c.conds is None:
                full = full or c.guard is None
            else:
                for q in c.conds:
                    if q.k == "InTest":
                        self.ev(q.x, e)
                        for s in subjects:
                            self.within(s, q.x, e if not q.neg else rest)
                        if x.var_ is not None:
                            self.within_var(x.var_.var, q.x, e if not q.neg else rest)
                    elif q.k == "IsTest":
                        for s in subjects:
                            if not q.neg:
                                self.known_null(place(s), False, e)
                    else:
                        self.ev(q, e)
                        if x.subject is None:
                            if len(c.conds) == 1:
                                self.refine(q, True, e)
                                self.refine(q, False, rest)
                        else:
                            const = value(q) is not None or q.k in ("Sel", "Name") and (q.var is None or not q.var.mut)
                            for s in subjects:
                                sized = s.x if s.k == "Sel" and s.name in ("size", "length") else None
                                n = value(q)
                                if sized is not None and isinstance(n, int):
                                    self.longer(sized, n, e)
                                k = place(s)
                                if is_null(q):
                                    self.known_null(k, True, e)
                                    self.known_null(k, False, rest)
                                elif k is not None and const:
                                    w = e.v.get(k) or self.read(s, e)
                                    e.v[k] = w.but(clean=ALL, lo=True, hi=True, nz=True, null="no")
            if c.guard is not None:
                self.ev(c.guard, e)
                self.refine(c.guard, True, e)
            w = self.block(c.body, e, self.outs, self.frames)
            if not e.dead:
                done = merge(done, e)
                out = join(out, w) if out is not None else w
        if not full and not (x.t is not None and x.t.name != "kotlin.Unit"):
            done = merge(done, rest)
        if done is None:
            env.dead = True
            return CLEAN
        env.take(done)
        return out or CLEAN

    def within_var(self, var, r, env):
        w = self.quick_all(r, env)
        if not w.taint or w.hi:
            v = env.v.get((var,), CLEAN)
            env.v[(var,)] = v.but(lo=True, hi=True)

    def e_Try(self, x, env):
        start = env.copy()
        v = self.block(x.body, env, self.outs, self.frames)
        out, done = (v, env.copy()) if not env.dead else (None, None)
        mid = merge(start.copy(), env.copy()) if not env.dead else start.copy()
        for c in x.catches:
            e = mid.copy()
            e.dead = False
            e.v[(c.var,)] = CLEAN
            w = self.block(c.body, e, self.outs, self.frames)
            if not e.dead:
                done = merge(done, e)
                out = join(out, w) if out is not None else w
        if done is None:
            env.dead = True
            if x.fin is not None:
                self.block(x.fin, start, self.outs, self.frames)
            return CLEAN
        env.take(done)
        if x.fin is not None:
            self.block(x.fin, env, self.outs, self.frames)
        return out or CLEAN

    def e_Index(self, x, env):
        v = self.ev(x.x, env)
        its = [self.ev(i, env) for i in x.idx]
        self.deref(x, x.x, v, env)
        lab = SOURCE_CALL.get(x.callee)
        if lab:
            return Val(frozenset({lab}), src=show(x), null="maybe" if x.t is not None and x.t.null else "", why="value that the sender can leave out")
        t = tname(x.x)
        if t.startswith("kotlin.collections") and self.p.is_a(x.x.t, "kotlin.collections.Map") or self.p.is_a(x.x.t, "kotlin.collections.Map"):
            out = v.but(size=0, null="maybe", lo=False, hi=False, nz=False, why="entry of a map" + (", the key comes from outside" if its and its[0].bad("x") else ""))
            return out if v.taint else Val(null="maybe", why=out.why)
        if t in ARRAYS or t == "kotlin.Array" or t in ("kotlin.String", "kotlin.CharSequence") or self.p.is_a(x.x.t, "kotlin.collections.List"):
            self.listen.index(self, x, v, its, env)
        if isinstance(x.to, Func):
            return self.own_call(x, x.to, v, its, env)
        r = v if v.taint else CLEAN
        return r.but(size=0, null="", lo=t == "kotlin.ByteArray", hi=t == "kotlin.ByteArray", nz=False)

    def e_Infix(self, x, env):
        a, b = self.ev(x.l, env), self.ev(x.r, env)
        if isinstance(x.to, Func):
            return self.own_call(x, x.to, a, [b], env)
        if x.name in ("shl", "shr", "ushr", "and", "or", "xor") and tname(x.l) in INT:
            self.listen.calculated(self, x, x.name, a, b, x.l, x.r)
            if not (a.taint or b.taint):
                return CLEAN
            v = join(a, b).but(null="", size=0, nz=False)
            if x.name == "and" and (value(x.l) is not None or value(x.r) is not None):
                return v.but(lo=True, hi=True)
            if x.name in ("shl",):
                return v.but(lo=False, hi=(value(x.r) or 99) <= 24 and a.hi)
            return v
        v = join(a, b) if a.taint or b.taint else CLEAN
        return v.but(null="", size=0) if v.taint else CLEAN

    def e_Binary(self, x, env):
        op = x.op
        if op == "?:":
            a = self.ev(x.l, env)
            e = env.copy()
            b = self.ev(x.r, e)
            gone = x.r.t is NOTHING or e.dead
            self.listen.elvis(self, x, a, b, gone, env)
            if gone:
                k = place(x.l)
                self.known_null(k, False, env)
                y = plain(x.l)
                while y.k in ("Sel", "Call"):
                    if y.k == "Sel" and y.safe:
                        self.known_null(place(y.x), False, env)
                    y = plain(y.fn if y.k == "Call" else y.x)
                return a.but(null="no")
            env.take(merge(env.copy(), e))
            return join(a.but(null="no"), b)
        a = self.ev(x.l, env)
        if op in ("&&", "||"):                          # the second half runs only when the first one lets it
            e = env.copy()
            self.refine(x.l, op == "&&", e)
            self.ev(x.r, e)
            return CLEAN
        b = self.ev(x.r, env)
        if op in ("==", "!=", "<", "<=", ">", ">=", "===", "!==", "in", "!in"):
            self.listen.compared(self, x, a, b, env)
            return CLEAN
        if isinstance(x.to, Func):
            return self.own_call(x, x.to, a, [b], env)
        return self.arith(x, op, a, b, x.l, x.r)

    def arith(self, node, op, a, b, l, r):
        self.listen.calculated(self, node, op, a, b, l, r)
        if not (a.taint or b.taint):
            return CLEAN
        v = join(a, b).but(null="", size=0, nz=False)
        t = tname(l)
        if t in ("kotlin.String", "") or t not in INT and t not in FLOAT:
            return v.but(clean=v.clean | known_start(node)) if op == "+" and not a.taint else v
        if op == "%":
            return v.but(hi=True, lo=a.lo)
        if op == "-":
            return v.but(lo=False if b.taint and not b.hi else a.lo, hi=a.hi or not a.taint)
        if op in ("+", "*", "/"):
            return v.but(lo=(a.lo or not a.taint) and (b.lo or not b.taint), hi=(a.hi or not a.taint) and (b.hi or not b.taint))
        return v.but(lo=False, hi=False)

    # ---- calls

    def e_Call(self, x, env):
        fn = plain(x.fn)
        recv = None
        if fn.k == "Sel" and fn.name:
            if getattr(fn.x, "names", None) is None:
                recv = self.ev(fn.x, env)
                if not fn.safe:
                    if not (x.callee.startswith(("kotlin.", "kotlinx.")) and x.to is not None and getattr(getattr(x.to, "recv", None), "null", "") == "?"):
                        self.deref(fn, fn.x, recv, env)
        elif fn.k == "Name" and fn.recv is not None:
            recv = env.v.get((fn.recv,))
        elif fn.k not in ("Name",):
            recv = self.ev(fn, env)
        name = x.callee
        n = fn.name if fn.k in ("Name", "Sel") else ""
        # { ... } that is run at once
        fs = [a.x for a in x.args if a.x.k in ("Lambda", "FunLit")]
        args = []
        for a in x.args:
            args.append(CLEAN if a.x.k in ("Lambda", "FunLit") else self.ev(a.x, env))
        self.listen.called(self, x, name, recv or CLEAN, args, env)
        if isinstance(x.to, Func):
            for f in fs:
                self.run_lambda(f, [], env, None)
            if x.to.kind in ("primary", "ctor"):
                return self.make(x, args, env)
            return self.own_call(x, x.to, recv, args, env)
        if x.copies is not None:
            for a, v in zip(x.args, args):
                if v.taint and a.name in x.copies.members:
                    self.widen(x.copies.members[a.name], v)
            return recv or CLEAN
        if getattr(x, "made", None) in self.p.classes:
            return self.make(x, args, env)
        if n in ("require", "check", "assert") and name.startswith("kotlin.") and x.args:
            self.refine(x.args[0].x, True, env)
        if n in ("requireNotNull", "checkNotNull") and x.args:
            self.known_null(place(x.args[0].x), False, env)
            return args[0].but(null="no")
        if fs:
            got = self.with_lambda(x, n, name, recv, args, fs, env)
            if got is not None:
                return got
        return self.library(x, name, n, recv or CLEAN, args, env)

    def run_lambda(self, f, args, env, this):
        if f.func in self.stack:
            return CLEAN
        return self.enter(f.func, args, env, this=this) or CLEAN

    def with_lambda(self, x, n, name, recv, args, fs, env):
        """let, forEach, launch and all others that run what they get."""
        f, r = fs[-1], recv or CLEAN
        kind = SCOPE.get(n) if name.startswith("kotlin") or x.guess or x.to is None else None
        if kind:
            if n == "with":
                r = args[0] if args else CLEAN
            if kind[0] == "it":
                v = self.run_lambda(f, [r.but(null="no")], env, None)
            else:
                v = self.run_lambda(f, [], env, r.but(null="no"))
            if n in ("takeIf", "takeUnless"):
                body = f.body.body
                if len(body) == 1:
                    e = env.copy()
                    it = getattr(f.func, "it", None) or (f.params[0].var if f.params else None)
                    if it is not None:
                        e.v[(it,)] = r
                        self.refine(body[0], n == "takeIf", e)
                        r = e.v[(it,)]
                return r.but(null="maybe", why="takeIf")
            safe = x.fn.k == "Sel" and x.fn.safe
            out = r if kind[1] == "self" else v
            return out.but(null="maybe", why=r.why or "?.") if safe and r.null == "maybe" and kind[1] == "self" else out
        if n in ITERATE:
            item = r.but(size=0, null="", lo=False, hi=False) if r.taint else CLEAN
            if n in ("repeat",):
                item = Val(lo=True, hi=not (args and args[0].taint and not args[0].hi))
            ps = f.params
            if n in ("forEachIndexed", "mapIndexed", "filterIndexed") and len(ps) > 1:
                given = [Val(lo=True, hi=True), item]
            elif n in ("fold",):
                given = [args[0] if args else CLEAN, item]
            else:
                given = [item] * max(1, len(ps))
            v = self.run_lambda(f, given, env, None)
            how = ITERATE[n]
            if how == "self":
                w = r
                body = f.body.body
                it = getattr(f.func, "it", None) or (ps[0].var if ps else None)
                if r.taint and body and it is not None and n in ("filter", "filterNot", "first", "firstOrNull", "find", "takeWhile", "last", "single", "singleOrNull", "lastOrNull"):
                    e = env.copy()
                    e.v[(it,)] = r
                    self.refine(body[-1], n != "filterNot", e)
                    w = r.but(clean=e.v[(it,)].clean)
                if n in ("firstOrNull", "find", "lastOrNull", "singleOrNull", "maxByOrNull", "minByOrNull"):
                    return w.but(null="maybe", why=f"{n} finds nothing", size=0)
                return w.but(null="", size=0)
            if how == "value":
                return v.but(null="", size=r.size)
            return CLEAN
        taint = joined([*args, r])
        item = Val(taint, r.clean if r.taint else EMPTY, src=r.src) if taint and not NEVER.match(name) else CLEAN
        lab = PICKS.get(n)
        given = [Val(frozenset({lab}), src=f"{n} {{ ... }}")] * max(1, len(f.params)) if lab else [item] * max(1, len(f.params))
        for g in fs[:-1]:
            self.run_lambda(g, [item] * max(1, len(g.params)), env, None)
        this = item if r.taint else None
        v = self.run_lambda(f, given, env, this)
        if n in KEEP:
            return v
        return self.library(x, name, n, r, args, env) if name else CLEAN

    def make(self, x, args, env):
        """A new object of the project: its properties get the values."""
        c = x.to.cls if x.to is not None else self.p.classes.get(x.made)
        f = x.to
        out = None
        if f is not None:
            ps = f.params
            for a, v, q in zip(x.args, args, x.places or [None] * len(args)):
                if v.taint and q is not None and q < len(ps):
                    p = ps[q]
                    if p.kind and p.var is not None:
                        self.widen(p.var, v)
                    out = join(out, v) if out is not None else v
            if f.kind == "ctor":
                self.follow(f, self.ordered(x, ps, args), env, None)
            elif c is not None:
                for g in c.funcs:
                    if g.kind == "init":
                        for p, v in zip(ps, self.ordered(x, ps, args)):
                            if p.var is not None and v.taint:
                                self.widen(p.var, v)
        return out.but(null="no", size=0, clean=out.clean) if out is not None else Val(null="no")

    @staticmethod
    def ordered(x, ps, args):
        """The values in the order of the parameters."""
        out = [None] * len(ps)
        for v, q in zip(args, getattr(x, "places", None) or range(len(args))):
            if q is not None and q < len(out):
                out[q] = join(out[q], v) if out[q] is not None else v
        return [v or CLEAN for v in out]

    def own_call(self, x, f, recv, args, env):
        ps = f.params
        vals = self.ordered(x, ps, args) if x.k == "Call" else (args + [CLEAN] * len(ps))[:len(ps)]
        got = None
        fs = self.p.bodies(f) if f.body is None or f.cls is not None and ("abstract" in f.mods or "open" in f.mods or f.cls.kind == "interface") else [f]
        if self.steps < WORK:
            for g in fs[:4]:
                got = join(got, self.follow(g, vals, env, recv if g.recv_type is not None else None)) if got is not None else self.follow(g, vals, env, recv if g.recv_type is not None else None)
        if got is None:
            t = joined(vals) | (recv.taint if recv is not None else EMPTY) if len(self.stack) > DEEP or f.body is None else EMPTY
            got = Val(t)
        if validator(f.name) or escaper(f.name):
            got = got.but(clean=ALL)
        return got

    def fill(self, node, v, env, ours=False):
        """The place gets this value. ours=True: a buffer of our own, whose length nobody outside decides."""
        k = place(node)
        if k is None:
            return
        old = env.v.get(k, CLEAN)
        if not old.size and isinstance(k[0], Var) and len(k) == 1:
            old = old.but(size=self.known_size(k[0]))
        self.store(k, Val(v.taint | old.taint, v.clean if not old.taint else v.clean & old.clean, size=old.size or (MANY if ours else 0), null="no", src=v.src or old.src), env)

    def library(self, x, name, n, recv, args, env):
        lab = SOURCE_CALL.get(name)
        if lab == "file" and recv.taint:                # the text of a stream of the network, not of a file
            lab = None
        maybe = MAYBE.get(name)
        if name == "java.lang.System.getProperty" and (len(args) > 1 or re.match(r'"(os\.(name|arch|version)|user\.(name|home|dir)|java\.(version|vendor|home|io\.tmpdir|vm\.\w+|specification\.\w+|class\.path)|file\.separator|path\.separator|line\.separator)"$', show(x.args[0].x) if x.args else "")):
            maybe = None                            # it has a second value, or every Java sets it
        if maybe is None and x.t is not None and x.t.null == "?" and x.to is not None and not isinstance(x.to, Func):
            maybe = f"{n} can give null"
        null = {"null": "maybe", "why": maybe} if maybe else {}
        if lab:
            return Val(frozenset({lab}), src=show(x), **null)
        buf = BUFFER.get(name)
        if buf and x.args:
            i, lab = buf
            if i < len(x.args):
                v = recv if lab is None else Val(frozenset({lab}), src=show(x))
                if v.taint:
                    self.fill(x.args[i].x, v, env, True)
                return Val(lo=False, hi=True)
        if n in ("coerceIn", "coerceAtMost", "coerceAtLeast", "min", "max", "clamp", "minOf", "maxOf"):
            vs = [recv, *args] if x.fn.k == "Sel" and getattr(x.fn.x, "names", None) is None else args
            v = joined_val(vs)
            free = [a for a in vs if not a.taint or a.hi]
            up = n in ("coerceIn", "coerceAtMost", "min", "minOf", "clamp") and free
            low = n in ("coerceIn", "coerceAtLeast", "max", "maxOf", "clamp") and free
            return v.but(hi=v.hi or bool(up), lo=v.lo or bool(low), null="") if v.taint else CLEAN
        t = joined(args) | recv.taint
        size = 0
        if name in ("kotlin.collections.listOf", "kotlin.collections.mutableListOf", "kotlin.collections.arrayListOf", "kotlin.arrayOf", "kotlin.byteArrayOf", "kotlin.intArrayOf"):
            size = len(args)
        if name.endswith("Array.new") and x.args and isinstance(value(x.args[0].x), int):
            size = value(x.args[0].x)
        if not t:
            if n in ("split", "lines", "groupValues"):
                size = 1
            return Val(size=size, **null) if size or null else CLEAN
        if NEVER.match(name) or HASHES.search(name):
            return Val(**null) if null else CLEAN
        if n in ("add", "put", "append", "addAll", "putAll", "write", "set", "plusAssign", "setProperty", "putExtra", "putString", "header", "addHeader") and x.fn.k == "Sel" and joined(args):
            k = place(x.fn.x)
            v = joined_val(args)
            if k is not None:
                old = env.v.get(k, CLEAN)
                self.store(k, join(old, v.but(size=0, null="", lo=False, hi=False)).but(null=old.null, size=old.size, why=old.why), env)
        if not recv.taint and not PASS.match(name) and not PASS.match(n):
            return Val(**null) if null else CLEAN       # what is found with a name from outside is not the name itself
        dirty = [a for a in [*args, recv] if a.taint]
        clean = dirty[0].clean
        for a in dirty[1:]:
            clean &= a.clean
        clean |= frozenset(CLEANS.get(name, CLEANS.get(n, "") if n in CLEANS else "").split())
        v = Val(t, src=next((a.src for a in dirty if a.src), ""))
        if n in ("replace", "replaceAll", "removePrefix") and x.args and isinstance(value(x.args[0].x), str) or n == "replace" and x.args and "Regex" in show(x.args[0].x):
            c = value(x.args[0].x) if isinstance(value(x.args[0].x), str) else show(x.args[0].x)
            if re.search(r"\n|\r|\\r|\\n|\\s|\\p\{C", c):
                clean |= {"crlf", "log"}
            if ".." in c or c in ("/", "\\") or "/" in c:
                clean |= {"path"}
            if re.search(r"\[\^[\w\\\-. ]+\]", c):
                clean |= ALL
            if c == "'" or c == '"':
                clean |= {"csv"}
        sized = {}
        if n in ("toInt", "toLong", "toDouble", "toFloat", "toShort", "toByte", "toIntOrNull", "toLongOrNull", "toDoubleOrNull", "toFloatOrNull", "toBigDecimal", "parseInt", "parseDouble", "parseLong", "nextInt", "nextDouble", "getInt", "getDouble", "getIntExtra"):
            rt = tname(x.fn.x) if x.fn.k == "Sel" else ""
            if rt in INT or rt in FLOAT:
                sized = {"lo": recv.lo, "hi": recv.hi}
                clean |= recv.clean
            else:
                clean |= {"number"}
        if n in ("getOrNull", "firstOrNull", "lastOrNull", "find", "getOrDefault", "singleOrNull", "matchEntire", "substringBefore", "substringAfter"):
            clean |= {"index"}
        out = v.but(clean=frozenset(clean), **sized, **null)
        if n in ("split", "lines", "splitToSequence", "chunked"):
            out = out.but(size=1, src="split " + out.src)
        elif n in ("readByte", "toUByte"):
            out = out.but(lo=True, hi=True)
        elif size:
            out = out.but(size=size)
        elif n in ("toByteArray", "encodeToByteArray", "toList", "toMutableList", "copyOf", "trim", "toString", "reversedArray", "toMap", "lowercase", "uppercase", "clone", "sorted") and recv.size:
            out = out.but(size=recv.size if n not in ("trim",) else 0)
        elif n in ("take", "copyOfRange", "sliceArray", "drop", "readNBytes"):
            c = value(x.args[-1].x) if x.args else None
            first = value(x.args[0].x) if len(x.args) > 1 else 0
            if n in ("copyOfRange", "readNBytes") and isinstance(c, int) and isinstance(first, int):
                out = out.but(size=c - first if n == "copyOfRange" else 0)
            elif n == "drop" and isinstance(c, int):
                out = out.but(size=max(0, recv.size - c))
        return out


def part_of(v):
    """A property or an entry of a value from outside."""
    return v.but(null="", size=0, lo=False, hi=False, nz=False)


def joined(vals):
    out = EMPTY
    for v in vals or ():
        if v is not None:
            out |= v.taint
    return out


def joined_val(vals):
    out = None
    for v in vals:
        if v.taint:
            out = join(out, v) if out is not None else v
    return out or CLEAN


def known_start(x):
    """https://host/$x cannot name another host, /page/$x cannot lead to another one."""
    t = fixed_text(x)
    if re.match(r"(?i)(https?|wss?|file|content)://[^/\0]+[/?]", t):
        return frozenset({"host", "scheme", "redirect"})
    if re.match(r"/[^/\0]", t):
        return frozenset({"redirect"})
    return EMPTY


class Quiet:
    """Listens to nothing."""

    def __getattr__(self, name):
        return self.no

    @staticmethod
    def no(*_a):
        return None


QUIET = Quiet()
