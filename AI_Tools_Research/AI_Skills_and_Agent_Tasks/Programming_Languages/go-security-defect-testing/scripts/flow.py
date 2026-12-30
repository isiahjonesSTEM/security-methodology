"""Follows values through the code: outside data, checked limits, nil and errors, across calls, closures, goroutines, fields and packages.

Each function is run step by step on what is known about its values. Both sides of an open question are followed and joined,
and a call into the project's own code is followed with the values it gets. Nothing of the code under test is executed.
"""
import re

from goapi import CHECKS, CLEANS, DECODE, FAR, HASHES, NEVER, PASS, READERS, REFUSES, SERIAL, SOURCE_CALL, SOURCE_FIELD
from gomodel import Func, kids, show, walk
from gotypes import FLOAT, INT, NIL

EMPTY = frozenset()
ALL = frozenset({"all"})
DEEP = 7                        # how deep calls are followed
WORK = 60000                    # steps for one starting point
MANY = 10 ** 9
SAYS = re.compile(r"(?i)^(fmt|log|slog|logger|errors)\.|\.(print|info|warn|error|debug|trace|fatal|log)\w*$")
FETCH = re.compile(r"(Get|Find|Lookup|Load|Open|Create|Exec|Query|Do|Save|List|Search|Fetch|Count|Stat|Dial|Connect|Delete|Insert|Update|Read|New|Select|Put|Post|Run|Start)([A-Z]|$)")
MARKS = {"strconv.Atoi": "parsed:64:", "strings.Split": "split ", "strings.SplitN": "split ", "strings.Fields": "maybe-empty Fields ", "path/filepath.Glob": "maybe-empty Glob ", "bytes.Split": "split ", "bytes.Fields": "maybe-empty Fields "}


class Val:
    """What is known about one value."""
    __slots__ = ("taint", "clean", "lo", "hi", "nil", "err", "why", "size", "nz", "src")

    def __init__(self, taint=EMPTY, clean=EMPTY, lo=False, hi=False, nil="", err=None, why="", size=0, nz=False, src=""):
        self.taint, self.clean, self.lo, self.hi, self.nil, self.err, self.why, self.size, self.nz, self.src = taint, clean, lo, hi, nil, err, why, size, nz, src

    def but(self, **kw):
        v = Val(self.taint, self.clean, self.lo, self.hi, self.nil, self.err, self.why, self.size, self.nz, self.src)
        for k, x in kw.items():
            setattr(v, k, x)
        return v

    def key(self):
        return self.taint, self.clean, self.lo, self.hi, self.nil, min(self.size, 9), self.nz

    def bad(self, kind, labels=FAR):
        """Outside data that is not made harmless for this kind of place."""
        return bool(self.taint & labels) and "all" not in self.clean and kind not in self.clean


CLEAN = Val()


def join(a, b):
    if a is b or b is None:
        return a
    if a is None:
        return b
    if a.taint and b.taint:
        clean, lo, hi = a.clean & b.clean, a.lo and b.lo, a.hi and b.hi
    elif a.taint:
        clean, lo, hi = a.clean, a.lo, a.hi
    elif b.taint:
        clean, lo, hi = b.clean, b.lo, b.hi
    else:
        clean, lo, hi = a.clean & b.clean, a.lo and b.lo, a.hi and b.hi
    nil = a.nil if a.nil == b.nil else "maybe" if "yes" in (a.nil, b.nil) or "maybe" in (a.nil, b.nil) else ""
    return Val(a.taint | b.taint, clean, lo, hi, nil, a.err if a.err is b.err else None, a.why or b.why, min(a.size, b.size), a.nz and b.nz, a.src or b.src)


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


def strip(x):
    while x is not None and x.k == "Paren":
        x = x.x
    return x


def key_of(x):
    """The place that an expression names: (variable, field, field), or None."""
    x = strip(x)
    if x is None:
        return None
    if x.k == "Name":
        return (x.var,) if x.var is not None and x.var.kind in ("local", "param", "result", "recv", "global") else None
    if x.k == "Sel":
        if x.path is not None:
            return (x.var,) if x.var is not None and x.var.kind == "global" else None
        k = key_of(x.x)
        return k + (x.name,) if k is not None and len(k) < 5 else None
    if x.k == "Star" or x.k == "Unary" and x.op == "&":
        return key_of(x.x)
    return None


def basic(t, p):
    """The name of the basic type behind a type, or ''."""
    if t is None:
        return ""
    if t.k == "named":
        t = p.under(t)
    return t.name if t is not None and t.k in ("basic", "const") else ""


class Engine:
    def __init__(self, project, listen):
        self.p, self.listen = project, listen
        self.fields, self.globals, self.memo, self.stack, self.steps = {}, {}, {}, [], 0
        self.changed = False
        self.func = None

    # ---- starting points

    def run(self, funcs):
        for f in funcs:
            if f.body is None or f.outer is not None:
                continue
            self.steps, self.stack = 0, []
            self.enter(f, None, Env(), start=True)

    def enter(self, f, args, env, start=False):
        """Runs a function; gives back the values it returns."""
        if f.body is None or len(self.stack) > DEEP or f in self.stack or self.steps > WORK:
            return [CLEAN.but(taint=joined(args))] * max(1, len(f.results)) if args else None
        before = self.func
        self.stack.append(f)
        self.func = f
        e = env.copy()
        e.dead = False
        for q, v in list(e.v.items()):                  # a function inside runs later, when the names around it have their values
            if v.nil == "yes" and v.why == "declared without a value":
                e.v[q] = v.but(nil="")
        for i, v in enumerate(f.params):
            a = args[i] if args is not None and i < len(args) else None
            e.v[(v,)] = a if a is not None else CLEAN
        if f.recv_var is not None and args is None:
            e.v[(f.recv_var,)] = CLEAN
        outs, frames = [], []
        self.block(f.body, e, outs, frames)
        if not e.dead and f.results and f.results[0].name:
            outs.append([e.v.get((r,), CLEAN) for r in f.results])
        self.stack.pop()
        self.func = before
        got = None
        for o in outs:
            got = o if got is None else [join(x, y) for x, y in zip(got, o)]
        return got

    def follow(self, f, args, env):
        """The result of a call of the project's own code, remembered for the same kind of values."""
        if f.unit.is_test and (self.func is None or not self.func.unit.is_test):
            return None
        closure = f.outer is not None or f.node.k == "FuncLit"
        k = (f, tuple(a.key() for a in args)) if not closure else None
        if k is not None and k in self.memo:
            return self.memo[k]
        if k is not None:
            self.memo[k] = None
        got = self.enter(f, args, env if closure else Env())
        if k is not None:
            self.memo[k] = got
        return got

    # ---- statements

    def block(self, b, env, outs, frames):
        for s in b.body:
            if env.dead and s.k != "Labeled":
                continue
            env.dead = False
            self.st(s, env, outs, frames)

    def st(self, s, env, outs, frames, label=None):
        self.steps += 1
        if self.steps > WORK:
            env.dead = True
            return
        k = s.k
        if k == "ExprS":
            self.ev(s.x, env)
            if ends(s.x):
                env.dead = True
        elif k == "Assign":
            self.assign(s, env)
        elif k == "IncDec":
            v = self.ev(s.x, env)
            self.put(s.x, v.but(hi=False) if s.op == "++" else v.but(lo=False), env)
        elif k == "DeclS":
            for d in s.decls:
                if d.k != "Var":
                    continue
                vs = getattr(d, "vars", ())
                if len(d.values) == 1 and len(vs) > 1:
                    got = self.many(d.values[0], env, len(vs))
                else:
                    got = [self.ev(x, env) for x in d.values]
                for i, v in enumerate(vs):
                    env.v[(v,)] = got[i] if i < len(got) else Val(nil="yes" if (nilable(v.t, self.p) or is_map(v.t, self.p)) and not (v.inner and (v.taken or v.sets)) else "", why="declared without a value")
        elif k == "Return":
            f = self.func
            if len(s.values) == 1 and len(f.results) > 1:
                outs.append(self.many(s.values[0], env, len(f.results)))
            elif s.values:
                outs.append([self.ev(x, env) for x in s.values])
            elif f.results and f.results[0].name:
                outs.append([env.v.get((r,), CLEAN) for r in f.results])
            self.listen.returned(self, s, env)
            env.dead = True
        elif k == "If":
            self.st_if(s, env, outs, frames)
        elif k == "Block":
            self.block(s, env, outs, frames)
        elif k in ("For", "Range"):
            self.loop(s, env, outs, frames, label)
        elif k == "Switch":
            self.switch(s, env, outs, frames, label)
        elif k == "TypeSwitch":
            if s.init is not None:
                self.st(s.init, env, outs, frames)
            v = self.ev(s.x, env)
            done, frame = None, [label, "break", None]
            for c in s.cases:
                e = env.copy()
                if s.bind and getattr(c, "var", None) is not None:
                    e.v[(c.var,)] = v.but(nil="yes" if c.values and len(c.values) == 1 and c.types[0] is NIL else "no")
                self.block(c.body, e, outs, [*frames, frame])
                done = merge(done, e) if not e.dead else done
            if not any(c.values is None for c in s.cases):
                done = merge(done, env)
            done = merge(done, frame[2])
            env.take(done) if done is not None else setattr(env, "dead", True)
        elif k == "Select":
            done, frame = None, [label, "break", None]
            for c in s.cases:
                e = env.copy()
                if c.comm is not None:
                    self.st(c.comm, e, outs, frames)
                self.block(c.body, e, outs, [*frames, frame])
                done = merge(done, e) if not e.dead else done
            done = merge(done, frame[2])
            env.take(done) if done is not None else setattr(env, "dead", True)
        elif k in ("Go", "Defer"):
            c = strip(s.call)
            if c.k == "Call":
                fn = strip(c.fn)
                if fn.k == "FuncLit":
                    args = [self.ev(a, env) for a in c.args]
                    self.enter(fn.func, args, env)
                else:
                    self.ev(c, env.copy())
        elif k == "Send":
            self.ev(s.ch, env)
            v = self.ev(s.x, env)
            c = key_of(s.ch)
            if c is not None and v.taint:
                self.put(s.ch, join(env.v.get(c, CLEAN), v.but(size=0)), env)
        elif k == "Labeled":
            env.dead = False
            self.st(s.stmt, env, outs, frames, s.label)
        elif k == "Branch":
            if s.how in ("break", "continue"):
                for fr in reversed(frames):
                    if s.label is None and (s.how == "break" or fr[1] == "loop") or s.label is not None and fr[0] == s.label:
                        i = 2 if s.how == "break" else 3
                        while len(fr) <= i:
                            fr.append(None)
                        fr[i] = merge(fr[i], env.copy())
                        break
            env.dead = True

    def st_if(self, s, env, outs, frames):
        if s.init is not None:
            self.st(s.init, env, outs, frames)
        self.ev(s.cond, env)
        a, b = env.copy(), env.copy()
        self.refine(s.cond, True, a)
        self.refine(s.cond, False, b)
        if s.cond.c is True:
            b.dead = True
        elif s.cond.c is False:
            a.dead = True
        if not a.dead:
            self.block(s.then, a, outs, frames)
        if s.els is not None and not b.dead:
            self.st(s.els, b, outs, frames)
        if a.dead and b.dead:
            env.dead = True
        else:
            env.take(merge(a, b))

    def loop(self, s, env, outs, frames, label):
        frame = [label, "loop", None, None]
        if s.k == "For":
            if s.init is not None:
                self.st(s.init, env, outs, frames)
        else:
            v = self.ev(s.x, env)
            env = self.range_vars(s, v, env)
        for turn in range(2):
            e = env.copy()
            if s.k == "For" and s.cond is not None:
                self.ev(s.cond, e)
                self.refine(s.cond, True, e)
            self.block(s.body, e, outs, [*frames, frame])
            e = merge(e, frame[3]) if frame[3] is not None else e
            if e is not None and not e.dead:
                if s.k == "For" and s.post is not None:
                    self.st(s.post, e, outs, frames)
                env.take(merge(env.copy(), e))
            if not any(v.taint for v in env.v.values()) and turn == 0:
                break
        after = env.copy()
        if s.k == "For":
            if s.cond is not None:
                self.refine(s.cond, False, after)
            else:
                after.dead = True
        after = merge(after, frame[2])
        env.take(after)

    def range_vars(self, s, v, env):
        x = strip(s.x)
        t = self.p.under(x.t) if x.t is not None and x.t.k == "named" else x.t
        kind = t.k if t is not None else ""
        for i, y in enumerate(s.lhs):
            if kind == "map" and i == 0 or kind == "chan" or kind == "func":
                w = v.but(size=0, nil="", lo=False, hi=False)
            elif i == 0:
                w = Val(lo=True, hi=True)               # an index below the length
            else:
                w = v.but(size=0, nil="", lo=False, hi=False)
            self.put(y, w, env)
        return env

    def switch(self, s, env, outs, frames, label):
        if s.init is not None:
            self.st(s.init, env, outs, frames)
        if s.tag is not None:
            self.listen.switched(self, s, self.ev(s.tag, env), env)
        rest, done, frame, through, taken = env.copy(), None, [label, "break", None], None, []
        for c in s.cases:
            if c.values is None:
                continue
            e = rest.copy()
            for x in c.values:
                self.ev(x, e)
            if s.tag is None:
                if len(c.values) == 1:
                    self.refine(c.values[0], True, e)
                    self.refine(c.values[0], False, rest)
            elif strip(s.tag).k == "Call" and strip(s.tag).callee == "len" and strip(s.tag).args:
                ns = [x.c for x in c.values if isinstance(x.c, int)]
                if len(ns) == len(c.values):
                    self.longer(strip(s.tag).args[0], min(ns), e)
                    taken += ns
            else:
                k = key_of(s.tag)
                if k is not None and all(x.c is not None for x in c.values) and k in e.v:
                    e.v[k] = e.v[k].but(clean=ALL, lo=True, hi=True, nz=True)
                if len(c.values) == 1 and k is not None and c.values[0].k == "Name" and c.values[0].name == "nil":
                    self.known_nil(k, True, e)
                    self.known_nil(k, False, rest)
            if through is not None:
                e = merge(e, through)
            self.block(c.body, e, outs, [*frames, frame])
            through = e.copy() if c.body.body and c.body.body[-1].k == "Branch" and c.body.body[-1].how == "fallthrough" else None
            if through is not None:
                through.dead = False
            done = merge(done, e) if not e.dead else done
        d = next((c for c in s.cases if c.values is None), None)
        if taken:                                       # case 0 and case 1 are gone, so there are at least two
            n = 0
            while n in taken:
                n += 1
            self.longer(strip(s.tag).args[0], n, rest)
        if d is not None:
            self.block(d.body, rest, outs, [*frames, frame])
        done = merge(done, rest) if not rest.dead else done
        done = merge(done, frame[2])
        env.take(done) if done is not None else setattr(env, "dead", True)

    def assign(self, s, env):
        if len(s.rhs) == 1 and len(s.lhs) > 1:
            got = self.many(s.rhs[0], env, len(s.lhs))
        else:
            got = [self.ev(x, env) for x in s.rhs]
        if s.op not in ("=", ":="):
            old = self.ev(s.lhs[0], env)
            got = [self.arith(s, s.op[:-1], old, got[0], s.lhs[0], s.rhs[0])]
        self.guard(s, got, env)
        for x, v in zip(s.lhs, got):
            self.put(x, v, env)
        for x, y in zip(s.lhs, s.rhs):                  # err = sendErr: a check of err is a check of both
            x, y = strip(x), strip(y)
            if len(s.lhs) == len(s.rhs) and x.k == y.k == "Name" and str(y.t) == "error" and x.var is not None:
                for q, v in list(env.v.items()):
                    if v.err is y.var:
                        env.v[q] = v.but(err=x.var)

    def guard(self, s, got, env):
        """a, err := f(): until err is checked, a may be nil or empty."""
        if len(s.lhs) < 2 or len(s.rhs) != 1:
            return
        last = strip(s.lhs[-1])
        r = strip(s.rhs[0])
        if last.k != "Name" or last.var is None or r.k not in ("Call", "Index", "Assert", "Recv"):
            return
        t = last.t
        if t is not None and str(t) in ("bool", "const bool") and len(s.lhs) == 2:
            for i, x in enumerate(s.lhs[:1]):
                if nilable(getattr(x, "t", None), self.p):
                    got[i] = got[i].but(nil="maybe", err=last.var, why=got[i].why or show(r.fn if r.k == "Call" else r))
            return
        if t is None or str(t) != "error":
            return
        empty = isinstance(r.to, Func) and gives_nil(r.to)
        for k in [k for k, v in env.v.items() if v.err is last.var]:     # an older error is gone now
            env.v[k] = env.v[k].but(err=None)
        for i, x in enumerate(s.lhs[:-1]):
            if nilable(getattr(x, "t", None), self.p):
                got[i] = got[i].but(nil="maybe", err=last.var, why="nilnil" if empty else show(r.fn if r.k == "Call" else r))

    def put(self, x, v, env):
        x = strip(x)
        if x is None:
            return
        self.listen.stored(self, x, v, env)
        k = key_of(x)
        if x.k == "Index":
            self.ev(x.x, env)
            for i in x.idx:
                self.ev(i, env)
            k = key_of(x.x)
            if k is not None and v.taint:
                old = env.v.get(k, CLEAN)
                self.store(x.x, k, join(old, v.but(size=0, nil="", lo=False, hi=False)).but(nil=old.nil, size=old.size, why=old.why), env)
            return
        if k is not None:
            for old in [q for q in env.v if len(q) > len(k) and q[:len(k)] == k]:
                del env.v[old]
            self.store(x, k, v, env)

    def store(self, x, k, v, env):
        env.v[k] = v
        if len(k) > 1 and v.taint:
            own = strip(x)
            own = own.x if own.k == "Sel" else own
            t = own.t.elem if own.t is not None and own.t.k == "ptr" else own.t
            if t is not None and t.k == "named":
                self.widen(self.fields, (str(t), k[-1]), v)
        elif len(k) == 1 and k[0].kind == "global" and v.taint:
            self.widen(self.globals, k[0], v)

    def widen(self, table, k, v):
        old = table.get(k)
        new = v.but(err=None, nil="") if old is None else join(old, v)
        if old is None or old.key() != new.key():
            table[k] = new
            self.changed = True

    # ---- what a condition says

    def refine(self, c, truth, env):
        c = strip(c)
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
            self.compare(c, truth, env)
        elif k == "Call":
            name = c.callee
            if name in CHECKS and truth:
                i, what = CHECKS[name]
                self.cleaned(c.args[i] if i < len(c.args) else None, what, env)
            elif name in REFUSES and not truth:
                i, what = REFUSES[name]
                self.cleaned(c.args[i] if i < len(c.args) else None, what, env)
            elif name in REFUSES and truth and name == "strings.HasPrefix" and len(c.args) == 2 and isinstance(c.args[1].c, str) and c.args[1].c.startswith(("http", "/")):
                self.cleaned(c.args[0], "option", env)
            elif name in ("strings.HasPrefix", "strings.HasSuffix", "bytes.HasPrefix", "bytes.HasSuffix") and truth and len(c.args) == 2:
                self.longer(c.args[0], len(c.args[1].c) if isinstance(c.args[1].c, str) else MANY, env)
            elif name in ("errors.Is", "errors.As", "os.IsNotExist", "os.IsExist") and truth and c.args:
                e = strip(c.args[0])
                if e.k == "Name" and e.var is not None:
                    self.failed(e.var, True, env)
            elif isinstance(c.to, Func) and c.args and truth is not None and validator(c.to.name):
                for a in c.args:
                    good = not refusing(c.to.name)
                    if good == truth:
                        self.cleaned(a, "all", env)
        elif k == "Name" and c.var is not None:         # v, ok := m[k]; if ok
            for q, v in list(env.v.items()):
                if v.err is c.var:
                    env.v[q] = v.but(nil="no" if truth else "yes", err=None, why="not found")
            s = c.var.sets[0] if len(c.var.sets) == 1 and c.var.sets[0].k == "Assign" else None
            if s is not None and truth and len(s.rhs) == 1:
                r = strip(s.rhs[0])
                if r.k == "Index" and len(s.lhs) == 2:  # the key is one of the list
                    self.cleaned(r.idx[0], "all", env)
                elif len(s.lhs) == 1 and r.k in ("Call", "Binary") and not any(n.k == "Name" and n.var is c.var for n in walk(r)):     # not: ok = ok || found
                    self.refine(r, True, env)
        elif k == "Index" and truth and c.x.t is not None:
            t = self.p.under(c.x.t) if c.x.t.k == "named" else c.x.t
            if t is not None and t.k == "map":          # if allowed[name]
                self.cleaned(c.idx[0], "all", env)
        return None

    def cleaned(self, x, what, env):
        k = key_of(x)
        if k is None:
            x = strip(x)
            if x is not None and x.k == "Call" and x.args and (x.callee.startswith(("strings.To", "strings.Trim", "path.Clean", "path/filepath.Clean")) or x.callee == "conversion"):
                self.cleaned(x.args[0], what, env)
            return
        v = env.v.get(k) or self.read(x, env)
        w = set(what.split())
        env.v[k] = v.but(clean=v.clean | w, **({"lo": True, "hi": True} if "all" in w else {}))

    def longer(self, x, n, env):
        k = key_of(x)
        if k is not None:
            v = env.v.get(k) or self.read(x, env)
            if v.size < n:
                env.v[k] = v.but(size=n)

    def known_nil(self, k, is_nil, env):
        v = env.v.get(k, CLEAN)
        size = MANY if not is_nil and v.src.startswith("maybe-empty") else v.size
        env.v[k] = v.but(nil="yes" if is_nil else "no", err=None, why="checked above" if is_nil else "", size=size)

    def failed(self, var, bad, env):
        """err != nil is known: the values that came with it are there, or not."""
        for q, v in list(env.v.items()):
            if v.err is var:
                env.v[q] = v.but(nil="yes" if bad else "maybe" if v.why == "nilnil" else "no", err=None, why=v.why)
        env.v[(var,)] = env.v.get((var,), CLEAN).but(nil="no" if bad else "yes")

    def compare(self, c, truth, env):
        op = c.op
        if op not in ("==", "!=", "<", "<=", ">", ">="):
            return
        if not truth:
            op = {"==": "!=", "!=": "==", "<": ">=", "<=": ">", ">": "<=", ">=": "<"}[op]
        l, r = strip(c.l), strip(c.r)
        for x, y, o in ((l, r, op), (r, l, {"<": ">", "<=": ">=", ">": "<", ">=": "<="}.get(op, op))):
            if y.k == "Name" and y.name == "nil" and y.var is None:
                k = key_of(x)
                if k is not None and o in ("==", "!="):
                    if x.k == "Name" and x.t is not None and str(x.t) == "error":
                        self.failed(x.var, o == "!=", env)
                    else:
                        self.known_nil(k, o == "==", env)
                continue
            if x.k == "Call" and x.callee in ("len", "cap") and x.args:
                n = y.c if isinstance(y.c, int) else None
                k = key_of(x.args[0])
                if k is not None:
                    if o in (">", ">=", "=="):
                        self.longer(x.args[0], (n + (o == ">")) if n is not None else MANY, env)
                    if o == "!=" and n is not None and n == (env.v.get(k) or CLEAN).size:
                        self.longer(x.args[0], n + 1, env)
                    if o in ("<", "<=", "=="):
                        v = env.v.get(k) or self.read(x.args[0], env)
                        env.v[k] = v.but(hi=True)
                continue
            if x.k == "Call" and x.callee == "conversion" and x.args and not isinstance(x.c, (int, float)):
                x = strip(x.args[0])
            k = key_of(x)
            if k is None:
                todo = [x] if x.k == "Binary" and o in ("<", "<=") else []
                while todo:                             # offset + int(n) <= len(b)
                    z = strip(todo.pop())
                    while z.k == "Call" and z.callee == "conversion" and z.args:
                        z = strip(z.args[0])
                    if z.k == "Binary" and z.op in ("+", "-", "*"):
                        todo += [z.l, z.r]
                    q = key_of(z)
                    if q is not None and q in env.v:
                        env.v[q] = env.v[q].but(hi=True)
                continue
            v = env.v.get(k)
            if v is None:
                v = self.read(x, env)
            if o == "==":
                if y.c is not None:
                    v = v.but(clean=v.clean | ALL, lo=True, hi=True, nz=v.nz or bool(y.c), size=max(v.size, len(y.c)) if isinstance(y.c, str) else v.size)
                else:
                    v = v.but(lo=True, hi=True)
            elif o == "!=":
                if y.c == 0 or y.c == "":
                    v = v.but(nz=True, size=max(v.size, 1) if y.c == "" else v.size)
            elif o in ("<", "<="):
                w = self.quick(y, env)
                if not (w.taint and not w.hi) or y.c is not None:
                    v = v.but(hi=True)
            else:
                v = v.but(lo=True, nz=v.nz or isinstance(y.c, (int, float)) and (y.c > 0 or y.c == 0 and o == ">"))
            env.v[k] = v

    def quick(self, x, env):
        k = key_of(x)
        return env.v.get(k, CLEAN) if k is not None else CLEAN

    # ---- values

    def many(self, x, env, n):
        x = strip(x)
        v = self.ev(x, env)
        got = getattr(x, "outs", None) if x.k == "Call" else None
        if got and len(got) == n:
            return list(got)
        if x.k == "Index" and n == 2:                   # v, ok := m[k]
            return [v.but(nil="maybe" if nilable(x.t, self.p) else "", why=v.why if v.why.startswith("entry") else "entry of a map"), CLEAN]
        if x.k == "Assert" and n == 2:
            return [v.but(nil="maybe" if nilable(x.t, self.p) else "", why="type assertion"), CLEAN]
        return [v] * (n - 1) + [CLEAN] if n > 1 else [v]

    def ev(self, x, env):
        if x is None:
            return CLEAN
        self.steps += 1
        m = getattr(self, "e_" + x.k, None)
        if m is None or x.is_type:
            return CLEAN
        return m(x, env)

    def read(self, x, env):
        """The value of a place, from this function, from other ones, or from the kind of field."""
        k = key_of(x)
        if k is not None and k in env.v:
            return env.v[k]
        x = strip(x)
        if x.k == "Sel":
            if x.path is not None:
                lab = SOURCE_FIELD.get((x.path, x.name))
                if lab:
                    return Val(frozenset({lab}), src=show(x))
                if x.var is not None and x.var.kind == "global":
                    return self.globals.get(x.var, CLEAN)
                return CLEAN
            t = x.x.t.elem if x.x.t is not None and x.x.t.k == "ptr" else x.x.t
            if t is not None and t.k == "named":
                lab = SOURCE_FIELD.get((str(t), x.name))
                if lab and not (lab == "web" and self.func is not None and x.x.k == "Name" and x.x.var is not None and x.x.var.kind == "local" and own_request(x.x.var)):
                    return Val(frozenset({lab}), src=show(x))
                f = self.fields.get((str(t), x.name))
                if f is not None:
                    return f
            if k is not None:
                for i in range(len(k) - 1, 0, -1):      # a field of a value that came from outside as a whole
                    v = env.v.get(k[:i])
                    if v is not None:
                        gap = "decoded" in v.clean and x.t is not None and x.t.k == "ptr"
                        return v.but(nil="maybe" if gap else "", why="field that the sender can leave out" if gap else v.why, err=None, size=0, lo=False, hi=False, nz=False) if v.taint else CLEAN
            v = self.ev(x.x, env)
            return v.but(nil="", err=None, size=0, lo=False, hi=False, nz=False) if v.taint else CLEAN
        if x.k == "Name" and x.var is not None and x.var.kind == "global":
            return self.globals.get(x.var, CLEAN)
        return CLEAN

    def e_Name(self, x, env):
        if x.name == "nil" and x.var is None:
            return Val(nil="yes", why="nil")
        return self.read(x, env)

    def e_Lit(self, x, env):
        return CLEAN

    def e_Paren(self, x, env):
        return self.ev(x.x, env)

    def e_Sel(self, x, env):
        if x.path is None:
            v = self.ev(x.x, env)
            self.deref(x, x.x, v, env)
        return self.read(x, env)

    def deref(self, node, x, v, env):
        """x is used as something that is there."""
        t = x.t
        if v.nil in ("yes", "maybe") and t is not None:
            u = self.p.under(t) if t.k == "named" else t
            if t.k == "ptr" and (node.k != "Sel" or node.member is None or node.member[0] == "field") or u is not None and u.k == "iface" and node.k == "Sel" or u is not None and u.k == "func":
                self.listen.nil(self, node, x, v, env)

    def e_Star(self, x, env):
        v = self.ev(x.x, env)
        self.deref(x, x.x, v, env)
        return v.but(nil="", err=None)

    def e_Unary(self, x, env):
        v = self.ev(x.x, env)
        if x.op == "&":
            return v.but(nil="no")
        return v.but(lo=v.hi, hi=v.lo) if x.op == "-" else v if x.op == "+" else v.but(lo=False, hi=False)

    def e_Recv(self, x, env):
        v = self.ev(x.x, env)
        return v.but(nil="", err=None, size=0)

    def e_Assert(self, x, env):
        v = self.ev(x.x, env)
        self.listen.asserted(self, x, v, env)
        return v.but(nil="", err=None)

    def e_FuncLit(self, x, env):
        if x.func not in self.stack and len(self.stack) < DEEP:
            self.enter(x.func, None, env)
        return Val(nil="no")

    def e_CompositeLit(self, x, env):
        t, taint, clean, src = x.t, EMPTY, None, ""
        s = self.p.under(t) if t is not None and t.k == "named" else t
        struct = s is not None and s.k == "struct"
        for key, v in x.items:
            if key is not None and not struct:
                self.ev(key, env)
            w = self.ev(v, env)
            if w.taint:
                if struct and t is not None and t.k == "named" and key is not None and key.k == "Name":
                    self.widen(self.fields, (str(t), key.name), w)
                    continue
                taint |= w.taint
                clean = w.clean if clean is None else clean & w.clean
                src = src or w.src
        self.listen.literal(self, x, env)
        return Val(taint, clean or EMPTY, nil="no", size=len(x.items), src=src)

    def e_Index(self, x, env):
        v = self.ev(x.x, env)
        t = self.p.under(x.x.t) if x.x.t is not None and x.x.t.k == "named" else x.x.t
        i = self.ev(x.idx[0], env) if x.idx else CLEAN
        if t is not None and t.k in ("slice", "array", "ptr") or basic(x.x.t, self.p) == "string":
            self.listen.index(self, x, v, i, env)
            return v.but(size=0, nil="", err=None, lo=False, hi=False, nz=False)
        if t is not None and t.k == "map":
            return v.but(size=0, nil="maybe" if nilable(t.elem, self.p) and not x.written else "", err=None, lo=False, hi=False, why="entry of a map" + (f", the key comes from outside, in {self.func.scope}" if i.bad("x") else ""))
        return v.but(size=0, nil="", err=None)

    def e_Slice(self, x, env):
        v = self.ev(x.x, env)
        bounds = [self.ev(i, env) if i is not None else None for i in (x.lo, x.hi, x.max)]
        self.listen.cut(self, x, v, bounds, env)
        lo = x.lo.c if x.lo is not None else 0
        hi = x.hi.c if x.hi is not None else None
        size = max(0, hi - (lo or 0)) if isinstance(hi, int) and isinstance(lo or 0, int) else max(0, v.size - lo) if x.hi is None and isinstance(lo, int) and v.size < MANY else v.size if x.hi is None and v.size == MANY else 0
        return v.but(size=size, nil="", err=None, hi=v.hi or x.hi is not None)

    def e_Binary(self, x, env):
        a = self.ev(x.l, env)
        if x.op in ("&&", "||"):                        # the second half runs only when the first one lets it
            e = env.copy()
            self.refine(x.l, x.op == "&&", e)
            self.ev(x.r, e)
            return CLEAN
        b = self.ev(x.r, env)
        if x.op in ("==", "!=", "<", "<=", ">", ">="):
            self.listen.compared(self, x, a, b, env)
            return CLEAN
        return self.arith(x, x.op, a, b, x.l, x.r)

    def arith(self, node, op, a, b, l, r):
        self.listen.calculated(self, node, op, a, b, l, r)
        taint = a.taint | b.taint
        if not taint:
            return CLEAN
        v = join(a, b).but(nil="", err=None, size=0, nz=False)
        if op == "%":
            return v.but(hi=True, lo=a.lo)
        if op == "&" and (isinstance(l.c, int) or isinstance(r.c, int)):
            return v.but(lo=True, hi=True)
        if op == ">>":
            return v.but(hi=a.hi, lo=a.lo)
        if op in ("+", "-", "*", "/"):
            text = basic(getattr(node, "t", None), self.p) == "string"
            if text:
                return v
            if op == "-":
                return v.but(lo=False if b.taint and not b.hi else a.lo, hi=a.hi or not a.taint)
            return v.but(lo=(a.lo or not a.taint) and (b.lo or not b.taint), hi=(a.hi or not a.taint) and (b.hi or not b.taint))
        return v.but(lo=False, hi=False)

    # ---- calls

    def e_Call(self, x, env):
        name = x.callee
        x.outs = None
        if name == "conversion":
            v = self.ev(x.args[0], env) if x.args else CLEAN
            self.listen.converted(self, x, v, env)
            return v
        recv = self.ev(x.recv, env) if x.recv is not None else CLEAN
        if x.recv is not None:
            self.deref(strip(x.fn), x.recv, recv, env)
        elif x.dyn and strip(x.fn).k in ("Name", "Sel"):
            fv = self.ev(x.fn, env)
            self.deref(strip(x.fn), strip(x.fn), fv, env)
        args = [self.ev(a, env) for a in x.args]
        for a in x.args:                                # who gets &x can give it a value; who gets err can look at it
            y = strip(a)
            if y.k == "Unary" and y.op == "&" and key_of(y) in env.v:
                q = env.v[key_of(y)]
                if q.nil:
                    env.v[key_of(y)] = q.but(nil="", err=None)
            elif y.k == "Name" and y.var is not None and str(y.t) == "error" and not SAYS.search(show(x.fn)):
                for q, v in list(env.v.items()):
                    if v.err is y.var:
                        env.v[q] = v.but(nil="", err=None)
        self.listen.called(self, x, name, recv, args, env)
        if isinstance(x.to, Func):
            return self.own_call(x, x.to, recv, args, env)
        if x.recv is not None and joined(args) and x.fn.k == "Sel":         # through an interface: every method of this project that can stand behind it
            ways = self.p.behind(x.recv.t, x.fn.name)
            if ways:
                got, all_ = None, None
                for f in ways:
                    one = self.own_call(x, f, recv, args, env)
                    got, all_ = join(one, got), [join(a, b) for a, b in zip(x.outs, all_)] if all_ else list(x.outs)
                x.outs = all_
                return got
        return self.library(x, name, recv, args, env)

    def own_call(self, x, f, recv, args, env):
        ps = f.params
        if f.type.params and f.type.params[-1].dots and not x.spread and len(args) >= len(ps):
            args = args[:len(ps) - 1] + [Val(joined(args[len(ps) - 1:]), size=len(args) - len(ps) + 1)] if ps else args
        e = env
        if f.recv_var is not None and recv.taint:
            pass
        if self.steps < WORK:
            got = self.follow(f, args, e)
        else:
            got = None
        if got is None:
            t = joined(args) | recv.taint if len(self.stack) > DEEP or f.body is None else EMPTY
            got = [Val(t)] * max(1, len(f.results))
        x.outs = got
        clean = CLEANS.get(f.name)
        del clean
        if validator(f.name) or escaper(f.name):
            got = x.outs = [v.but(clean=ALL) for v in got]
        for a, node in zip(args, x.args):               # a function that fills what it gets
            y = strip(node)
            if y.k == "Unary" and y.op == "&" or y.t is not None and y.t.k == "ptr":
                pass
        return got[0] if got else CLEAN

    def fill(self, node, v, env, ours=False):
        """The place gets this value. ours=True: a buffer of our own, whose length nobody outside decides."""
        k = key_of(node)
        if k is None:
            y = strip(node)
            if y is not None and y.k == "Slice":
                self.fill(y.x, v, env, ours)
            return
        old = env.v.get(k, CLEAN)
        for q in [q for q in env.v if len(q) > len(k) and q[:len(k)] == k]:
            del env.v[q]
        w = Val(v.taint | old.taint, v.clean if not old.taint else v.clean & old.clean, size=old.size or (MANY if ours else 0), nil="no" if old.nil != "yes" else "yes", src=v.src or old.src, why=old.why)
        self.store(node, k, w, env)

    def library(self, x, name, recv, args, env):
        p = self.p
        n = len(x.t.results) if x.t is not None and x.t.k == "tuple" else 1
        lab = SOURCE_CALL.get(name)
        if lab:
            v = Val(frozenset({lab}), src=show(x))
            x.outs = [v] * max(1, n - 1) + [CLEAN] * (n > 1)
            return v
        rt = x.recv.t if x.recv is not None else None
        rt = rt.elem if rt is not None and rt.k == "ptr" else rt
        own = str(rt) if rt is not None else ""
        last = name.rsplit(".", 1)[-1]
        if own in READERS and last in ("Read", "ReadFrom", "ReadFromUDP", "ReadMsgUDP", "ReadFromUDPAddrPort", "ReadFromIP") and x.args:
            self.fill(x.args[0], Val(frozenset({"net"}), src=show(x)), env, True)
            return Val(lo=True, hi=True)
        if own in SERIAL and last == "Read" and x.args:
            self.fill(x.args[0], Val(frozenset({"device"}), src=show(x)), env, True)
            return Val(lo=True, hi=True)
        if last == "Read" and len(x.args) == 1 and recv.taint:
            self.fill(x.args[0], recv, env, True)
            return Val(lo=True, hi=True)
        if name in ("io.ReadFull", "io.ReadAtLeast") and len(args) > 1:
            v = args[0] if args[0].taint else self.stream(x.args[0], env)
            self.fill(x.args[1], v, env, True)
            return CLEAN
        if name in DECODE:
            frm, to = DECODE[name]
            v = Val(frozenset({frm}), src=show(x)) if isinstance(frm, str) else recv if frm is None else args[frm] if frm < len(args) else CLEAN
            if v.taint:
                for a in x.args[to:] if "can" in last else x.args[to:to + 1]:
                    self.fill(a, v.but(clean=v.clean - {"path", "html", "url"} | {"decoded"}), env)
            return CLEAN
        if name in ("append", "min", "max", "copy", "len", "cap", "make", "new", "delete", "close", "clear", "panic", "print", "println", "recover", "complex", "real", "imag"):
            return self.builtin(x, name, args, env)
        t = joined(args) | recv.taint
        if name in ("bufio.NewReader", "bufio.NewScanner", "encoding/json.NewDecoder", "encoding/xml.NewDecoder", "encoding/gob.NewDecoder", "gopkg.in/yaml.NewDecoder", "io.LimitReader", "io.ReadAll", "io/ioutil.ReadAll", "io.TeeReader", "io.MultiReader", "bufio.NewReaderSize", "compress/gzip.NewReader", "compress/zlib.NewReader", "io.NopCloser", "net/textproto.NewReader", "bufio.NewReadWriter", "archive/tar.NewReader", "net/http.MaxBytesReader") and args:
            i = 1 if name == "net/http.MaxBytesReader" else 0
            v = args[i] if i < len(args) and args[i].taint else self.stream(x.args[i], env) if i < len(x.args) else CLEAN
            if name in ("io.LimitReader", "net/http.MaxBytesReader") and v.taint:
                v = v.but(clean=v.clean | {"size"})
            x.outs = [v.but(nil="no", err=None, size=0)] + [CLEAN] * (n - 1)
            return x.outs[0]
        mark = MARKS.get(name) or ("maybe-empty " + last if last in ("FindStringSubmatch", "FindSubmatch", "FindStringSubmatchIndex", "FindSubmatchIndex", "FindStringIndex", "FindIndex") else "")
        if name in ("strconv.ParseInt", "strconv.ParseUint"):
            mark = f"parsed:{x.args[2].c or 64}:" if len(x.args) > 2 and isinstance(x.args[2].c, int) else "parsed:64:"
        if not t:
            v = Val(nil="no" if last.startswith("New") else "", src=mark, size=1 if mark == "split " else 0)
            if n > 1:
                x.outs = [v] + [CLEAN] * (n - 1)
            return v
        if NEVER.match(name) or HASHES.search(name):
            return CLEAN
        if not recv.taint and not PASS.match(name) and FETCH.match(last):
            x.outs = [CLEAN] * n                        # what is found with a name from outside is not the name itself
            return CLEAN
        v = Val(t, src=next((a.src for a in [*args, recv] if a.src), ""))
        dirty = [a for a in [*args, recv] if a.taint]
        clean = dirty[0].clean
        for a in dirty[1:]:
            clean &= a.clean
        clean |= frozenset(CLEANS.get(name, "").split())
        if name == "path/filepath.Join" or name == "path.Join":
            clean = clean if all("path" in a.clean or "all" in a.clean for a in dirty) else clean - {"path"}
        if name in ("path/filepath.Clean", "path.Clean") and x.args:
            y = strip(x.args[0])
            if y.k == "Binary" and y.op == "+" and isinstance(strip(y.l).c, str) and strip(y.l).c.startswith("/") or y.k == "Call" and y.callee.endswith(".Join") and y.args and isinstance(strip(y.args[0]).c, str) and strip(y.args[0]).c == "/":
                clean |= {"path"}                       # Clean("/" + p) cannot leave the root
        if name in ("strings.ReplaceAll", "strings.Replace") and len(x.args) > 1 and isinstance(x.args[1].c, str):
            c = x.args[1].c
            clean |= {"crlf", "log"} if c in ("\n", "\r") else {"path"} if c in ("/", "..") else set()
        if name == "fmt.Sprintf" and x.args and isinstance(x.args[0].c, str) and "%q" in x.args[0].c and "%s" not in x.args[0].c and "%v" not in x.args[0].c:
            clean |= {"crlf", "log"}
        sized = {}
        if last in ("Uint8", "Uint16", "Uint32", "Uint64", "Atoi", "ParseInt", "ParseUint", "ParseFloat", "ParseBool"):
            sized = {"lo": False, "hi": False}
        elif last in ("Intn", "Min", "ReadByte"):
            sized = {"lo": True, "hi": True}
        v = v.but(clean=frozenset(clean), **sized)
        if name == "strings.Split" or name == "strings.SplitN" and x.args:
            v = v.but(size=1)
        if last in ("Find", "FindString") or name in ("strings.Cut",):
            v = v.but(size=0)
        if mark:
            v = v.but(src=mark + v.src)
        x.outs = [v.but(nil="", err=None)] + [CLEAN if i == n - 1 else v.but(nil="", err=None) for i in range(1, n)]
        del p
        return x.outs[0]

    def stream(self, node, env):
        """What comes out of a reader that is itself not outside data, but leads there."""
        y = strip(node)
        t = y.t.elem if y.t is not None and y.t.k == "ptr" else y.t
        if t is not None and str(t) in READERS:
            return Val(frozenset({"net"}), src=show(y))
        if t is not None and str(t) in SERIAL:
            return Val(frozenset({"device"}), src=show(y))
        if t is not None and str(t) == "os.File":
            return Val(frozenset({"stdin" if show(y) == "os.Stdin" else "file"}), src=show(y))
        return self.read(y, env) if y.k in ("Name", "Sel") else CLEAN

    def builtin(self, x, name, args, env):
        if name == "append" and args:
            v = args[0]
            for a in args[1:]:
                if a.taint:
                    v = Val(v.taint | a.taint, a.clean & v.clean if v.taint else a.clean, src=v.src or a.src)
            return v.but(size=v.size + len(args) - 1 if v.size < MANY else MANY, nil="no", err=None)
        if name in ("min", "max"):
            v = args[0]
            for a in args[1:]:
                v = join(v, a)
            safe = any(not a.taint or (a.hi if name == "min" else a.lo) for a in args)
            return v.but(hi=v.hi or safe) if name == "min" else v.but(lo=v.lo or safe)
        if name == "copy" and len(args) == 2 and args[1].taint:
            self.fill(x.args[0], args[1], env, True)
            return Val(lo=True, hi=True)
        if name == "make":
            self.listen.made(self, x, args, env)
            n = x.args[1].c if len(x.args) > 1 else 0
            k = key_of(x.args[1]) if len(x.args) > 1 else None
            return Val(nil="no", size=n if isinstance(n, int) else MANY if k is None else MANY)
        if name == "new":
            return Val(nil="no")
        return Val(lo=True, hi=True)


def joined(vals):
    out = EMPTY
    for v in vals or ():
        if v is not None and "all" not in v.clean:
            out |= v.taint
    return out


def nilable(t, p):
    if t is None:
        return False
    if t.k in ("ptr", "func"):
        return True
    if t.k == "named":
        u = p.under(t)
        return u is not None and u.k in ("iface", "func") or u is None and False
    return t.k == "iface"


def is_map(t, p):
    t = p.under(t) if t is not None and t.k == "named" else t
    return t is not None and t.k == "map"


def gives_nil(f):
    """The function has a return nil, nil: no result and no error."""
    got = getattr(f, "nilnil", None)
    if got is None:
        rs = f.type.results
        got = False
        if f.body is not None and len(rs) == 2 and rs[0].type.k == "Star" and show(rs[1].type) == "error":
            stack = [f.body]
            while stack and not got:
                n = stack.pop()
                if n.k == "FuncLit":
                    continue
                if n.k == "Return" and len(n.values) == 2 and all(strip(v).k == "Name" and strip(v).name == "nil" for v in n.values):
                    got = True
                stack.extend(kids(n))
        f.nilnil = got
    return got


def own_request(v):
    """The request was made here, to be sent, and did not come in."""
    s = v.sets[0] if v.sets else None
    r = strip(s.rhs[0]) if s is not None and s.k == "Assign" and s.rhs else None
    return r is not None and (r.k == "Call" and r.callee.startswith("net/http.NewRequest") or r.k == "CompositeLit" or r.k == "Unary" and r.op == "&")


def validator(name):
    n = name.lower()
    return n.startswith(("valid", "isvalid", "is_valid", "check", "verify", "sanit", "isallowed", "allowed", "issafe", "inrange", "clamp", "limit")) or n.endswith(("valid", "allowed", "sanitize", "safe"))


def refusing(name):
    n = name.lower()
    return n.startswith(("isinvalid", "invalid", "isbad", "isunsafe", "contains"))


def escaper(name):
    n = name.lower()
    return n.startswith(("escape", "sanitize", "quote", "clean", "clamp"))


def ends(x):
    """A call after which nothing of this function runs."""
    x = strip(x)
    return x.k == "Call" and (x.callee in ("panic", "os.Exit", "log.Fatal", "log.Fatalf", "log.Fatalln", "log.Panic", "log.Panicf", "runtime.Goexit", "log.Panicln", "syscall.Exit") or x.callee.endswith((".Fatal", ".Fatalf", ".Fatalln", ".FailNow", ".Skip", ".Skipf", ".SkipNow", ".Panicf")))


class Quiet:
    """A listener that hears nothing; the checks replace what they need."""
    def returned(self, *_a):
        pass
    switched = stored = nil = asserted = literal = index = cut = compared = calculated = converted = called = made = returned
