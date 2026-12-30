"""Small helpers to look around in the tree of a function."""
import re

from gomodel import ADDED, N, kids, show, walk
from gotypes import INT

def link(unit):
    """Give every node its parent and its function."""
    if getattr(unit, "linked", False):
        return
    unit.linked = True

    def down(node, home, up=None):
        stack = [(node, up, home)]
        while stack:
            n, parent, h = stack.pop()
            n.up, n.home = parent, h
            if n.k == "FuncLit":
                h = getattr(n, "func", h)
            for name, v in list(n.__dict__.items()):
                if name in ADDED:
                    continue
                if isinstance(v, N):
                    stack.append((v, n, h))
                elif isinstance(v, list):
                    for x in v:
                        if isinstance(x, N):
                            stack.append((x, n, h))
                        elif isinstance(x, tuple):
                            for y in x:
                                if isinstance(y, N):
                                    stack.append((y, n, h))
    for f in unit.funcs:
        if f.node.k == "FuncDecl":
            down(f.node, f)
    for d in unit.decls:
        if d.k != "FuncDecl":
            down(d, None)


def below(x, into=True):
    """The node and everything below it, in the order of the source."""
    stack = [x]
    while stack:
        n = stack.pop()
        yield n
        if n.k == "FuncLit" and not into and n is not x:
            continue
        stack.extend(reversed(list(kids(n))))


def nodes(f, *kinds):
    """All nodes of these kinds in a function, not those of functions inside of it."""
    got = getattr(f, "by_kind", None)
    if got is None:
        got = f.by_kind = {}
        if f.body is not None:
            for n in below(f.body, into=False):
                got.setdefault(n.k, []).append(n)
    if len(kinds) == 1:
        return got.get(kinds[0], [])
    return sorted((n for k in kinds for n in got.get(k, ())), key=lambda n: n.line)


def everything(f, *kinds):
    """The same, with functions inside."""
    out = list(nodes(f, *kinds))
    for g in f.inner:
        out += everything(g, *kinds)
    return out


def calls(f, *names):
    return [n for n in nodes(f, "Call") if n.callee in names] if names else nodes(f, "Call")


def ups(n):
    n = getattr(n, "up", None)
    while n is not None:
        yield n
        n = getattr(n, "up", None)


def inside(n, *kinds, stop=("FuncLit",)):
    """The nearest node of these kinds around n, in the same function."""
    for u in ups(n):
        if u.k in kinds:
            return u
        if u.k in stop:
            return None
    return None


def statement(n):
    """The statement that n belongs to, and the list it stands in."""
    while n is not None:
        u = getattr(n, "up", None)
        if u is None:
            return n, []
        if u.k == "Block" and n in u.body:
            return n, u.body
        n = u
    return None, []


def after(n):
    """The statements that follow in the same block."""
    s, body = statement(n)
    return body[body.index(s) + 1:] if s in body else []


def plain(x):
    while x is not None and x.k == "Paren":
        x = x.x
    return x


def is_nil(x):
    x = plain(x)
    return x is not None and x.k == "Name" and x.name == "nil" and x.var is None


def tname(t):
    """The name of a type without the pointer."""
    t = t.elem if t is not None and t.k == "ptr" else t
    return str(t) if t is not None and t.k == "named" else ""


def is_error(t):
    return t is not None and str(t) == "error"


def nil_test(c):
    """(expression, is it asked for nil) of x == nil or x != nil."""
    c = plain(c)
    if c is not None and c.k == "Binary" and c.op in ("==", "!="):
        if is_nil(c.r):
            return plain(c.l), c.op == "=="
        if is_nil(c.l):
            return plain(c.r), c.op == "=="
    return None, None


def error_test(c):
    """The error variable of err != nil (True) or err == nil (False)."""
    x, isnil = nil_test(c)
    if x is not None and x.k == "Name" and is_error(x.t):
        return x.var, not isnil
    return None, None


def names_in(x, into=True):
    return {n.var for n in below(x, into) if n.k == "Name" and n.var is not None}


def uses(x, var, into=True):
    return any(n.k == "Name" and n.var is var for n in below(x, into))


def ends_way(b):
    """The block never goes on behind itself."""
    if b is None or not b.body:
        return False
    s = b.body[-1]
    if s.k in ("Return",) or s.k == "Branch":
        return True
    if s.k == "ExprS":
        x = plain(s.x)
        return x.k == "Call" and (x.callee in ("panic", "os.Exit", "runtime.Goexit") or x.callee.rsplit(".", 1)[-1] in ("Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "FailNow", "Fatalw"))
    if s.k == "If":
        return s.els is not None and ends_way(s.then) and (ends_way(s.els) if s.els.k == "Block" else ends_way(N("Block", s.line, body=[s.els])))
    if s.k == "Block":
        return ends_way(s)
    if s.k == "For":
        return s.cond is None and not any(n.k == "Branch" and n.how == "break" for n in below(s.body, False))
    return False


class Ways:
    """Is something done on every way out of a function? done(node) says whether a statement does it."""

    def __init__(self, done, skip=None, owner=None):
        self.done, self.skip, self.owner, self.open = done, skip, owner, []
        self.left, self.loops, self.switches = [], 0, 0             # break and continue that leave the loop around the first statement

    def over(self, n):
        return any(self.done(x) for x in below(n))

    def run(self, stmts, state):
        """state: True = done. Gives back the set of states with which the end is reached."""
        states = {state}
        for s in stmts:
            if not states:
                break
            states = {y for x in states for y in self.st(s, x)}
        return states

    def st(self, s, state):
        if state and s.k not in ("Return", "Branch"):
            if s.k in ("If", "For", "Range", "Switch", "TypeSwitch", "Select", "Block", "Labeled"):
                pass
            else:
                return {True}
        k = s.k
        if k == "Defer":
            return {state or self.over(s)}
        if k == "Return":
            if not state and not self.over(s) and not (self.owner and self.owner(s)):
                self.open.append(s.line)
            return set()
        if k == "Branch":
            if not state and not s.label and not self.loops and (s.how == "continue" or s.how == "break" and not self.switches):
                self.left.append((s.line, s.how))
            return set() if s.how != "fallthrough" else {state}
        if k == "If":
            if self.skip is not None:
                way = self.skip(s)
                if way == "then":
                    return {state} | (self.run([s.els], state) if s.els is not None else set())
                if way == "els":
                    return self.run(s.then.body, state) or {state}
            st = state or s.init is not None and self.over(s.init) or self.over(s.cond)
            a = self.run(s.then.body, st)
            b = self.run([s.els] if s.els is not None and s.els.k == "If" else s.els.body, st) if s.els is not None else {st}
            return a | b
        if k == "Block":
            return self.run(s.body, state)
        if k == "Labeled":
            return self.st(s.stmt, state)
        if k in ("For", "Range"):
            self.loops += 1
            got = self.run(s.body.body, state)
            self.loops -= 1
            if k == "For" and s.cond is None and not any(n.k == "Branch" and n.how in ("break", "goto") for n in below(s.body, False)):
                return set()
            return {state} | got | ({True} if any(self.over(x) for x in s.body.body) and not state else set())
        if k in ("Switch", "TypeSwitch", "Select"):
            out, full = set(), k == "Select"
            for c in s.cases:
                full = full or getattr(c, "values", 0) is None
                st = state or k == "Select" and c.comm is not None and self.over(c.comm)
                self.switches += 1
                got = self.run(c.body.body, st)
                self.switches -= 1
                if not got and any(n.k == "Branch" and n.how == "break" for n in below(c.body, False)):
                    got = {st}
                out |= got
            return out if full else out | {state}
        if k == "ExprS":
            x = plain(s.x)
            if x.k == "Call" and (x.callee in ("panic", "os.Exit", "runtime.Goexit") or x.callee.rsplit(".", 1)[-1] in ("Fatal", "Fatalf", "Fatalln", "Fatalw", "FailNow")):
                return set()
        return {state or self.over(s)}


def is_test(path):
    return path.endswith("_test.go") or re.search(r"(^|/)(tests?|testdata|testdb|testutils?|testing|testhelpers?|testlib|integration_?tests?|mocks?|fakes?|e2e)/|(^|/)(mock_[^/]*|[^/]*_mock|[^/]*\.mock)\.go$", path) is not None


def is_generated(u):
    return any(re.match(r"// Code generated .* DO NOT EDIT\.?$|// Generated code,? do not edit|// This (file|code) (is|was) (automatically |auto-?)?generated", c, re.I) for _, c in u.comments[:40]) or u.path.endswith((".pb.go", ".pb.gw.go"))


def is_example(path):
    return re.search(r"(^|/)(_?examples?|samples?|demos?|tutorials?)/", path) is not None


def in_main(f):
    """main itself, or a function written inside of it."""
    while f.outer is not None:
        f = f.outer
    return f.unit.package == "main" and f.name == "main" and f.recv is None


def outermost(f):
    while f.outer is not None:
        f = f.outer
    return f


def text(f):
    """The source of a function."""
    return "\n".join(f.unit.lines[f.line - 1:f.end])


def basic_name(t, project):
    if t is None:
        return ""
    if t.k == "named":
        t = project.under(t)
    return t.name if t is not None and t.k in ("basic", "const") else ""


def bits(t, project):
    n = basic_name(t, project)
    return INT.get(n, 0), n.startswith("u")


def handler(f):
    """The function answers requests of a web server."""
    for v in f.params:
        n = tname(v.t)
        if n in ("net/http.Request", "github.com/gin-gonic/gin.Context", "github.com/labstack/echo.Context", "github.com/gofiber/fiber.Ctx", "github.com/valyala/fasthttp.RequestCtx"):
            return True
    return False


def serves(f):
    """The function, or one around it, answers requests."""
    while f is not None:
        if handler(f):
            return True
        f = f.outer
    return False


def deferred(f):
    """The function is run by defer."""
    up = getattr(f.node, "up", None)
    return up is not None and up.k == "Call" and up.up is not None and up.up.k == "Defer" and plain(up.fn) is f.node


def started(f):
    """The function is run as a goroutine."""
    up = getattr(f.node, "up", None)
    return up is not None and up.k == "Call" and getattr(up, "up", None) is not None and up.up.k == "Go" and plain(up.fn) is f.node


__all__ = ["N", "show", "walk"]
