"""Small helpers to look around in the tree of a procedure."""
import re

from vbflow import NO, NUMERIC, QUIET
from vbmodel import N, dotted, show          # noqa: F401  (used by the checks)

SKIP = {"up", "home", "v", "now", "goes", "arr", "declare", "of", "value0", "argv", "to"}


def link(unit):
    """Give every node its parent and its procedure."""
    if getattr(unit, "linked", False):
        return
    unit.linked = True

    def down(top, p):
        stack = [(top, None)]
        while stack:
            n, up = stack.pop()
            n.up, n.home = up, p
            for name, v in list(n.__dict__.items()):
                if name in SKIP:
                    continue
                for x in v if isinstance(v, (list, tuple)) else (v,):
                    if isinstance(x, N):
                        stack.append((x, n))
                    elif hasattr(x, "init") and hasattr(x, "dims") and isinstance(x.init, N):
                        stack.append((x.init, n))
    for p in unit.procs:
        if p.body is not None:
            down(p.body, p)


def nodes(p, *kinds):
    """All nodes of these kinds in a procedure, in the order of the lines."""
    got = getattr(p, "by_kind", None)
    if got is None:
        got = p.by_kind = {}
        stack = [p.body] if p.body is not None else []
        while stack:
            n = stack.pop()
            got.setdefault(n.k, []).append(n)
            for name, v in n.__dict__.items():
                if name in SKIP:
                    continue
                for x in v if isinstance(v, (list, tuple)) else (v,):
                    if isinstance(x, N):
                        stack.append(x)
                    elif hasattr(x, "init") and hasattr(x, "dims") and isinstance(x.init, N):
                        stack.append(x.init)
        for v in got.values():
            v.sort(key=lambda n: n.line)
    out = [n for k in kinds for n in got.get(k, ())]
    return sorted(out, key=lambda n: n.line) if len(kinds) > 1 else out


def calls(p, *lows):
    return [n for n in nodes(p, "Call") if n.low in lows] if lows else nodes(p, "Call")


def members(p, *lows):
    """x.name with or without arguments."""
    return [n for n in nodes(p, "Call", "Field") if n.low in lows and n.target is not None]


def news(p, *types):
    """New X, As New X and CreateObject("X"), with the type in lower case."""
    from vbflow import base_type
    out = []
    for n in nodes(p, "New"):
        t = base_type(n.tname)
        if not types or t in types:
            out.append((n, t))
    for n in nodes(p, "Call"):
        if n.low == "createobject" and n.args:
            c = const(n.args[0])
            if isinstance(c, str) and (not types or base_type(c) in types):
                out.append((n, base_type(c)))
    return out


def ups(n):
    n = getattr(n, "up", None)
    while n is not None:
        yield n
        n = getattr(n, "up", None)


def inside(n, *kinds):
    return next((x for x in ups(n) if x.k in kinds), None)


def statement(n):
    """The statement that this expression belongs to."""
    x = n
    for u in ups(n):
        if u.k in ("Block", "Lambda"):
            return x
        x = u
    return x


def val(e):
    return getattr(e, "v", None)


def kind(e):
    """The type of an expression in lower case."""
    v = val(e)
    return v.t if v is not None else ""


def const(e):
    if e is None:
        return None
    if e.k == "Lit":
        return e.value
    if e.k == "Arg":
        return const(e.e)
    v = val(e)
    return v.const if v is not None and v.const is not NO else None


def pat(e):
    """The text of an expression with \\0 where it is not known."""
    if e is None:
        return ""
    if e.k == "Lit":
        return str(e.value) if e.value is not None else ""
    v = val(e)
    return v.pat if v is not None and v.pat is not None else v.const if v is not None and isinstance(v.const, str) else "\0"


def outside(e, text=True):
    """Where the outside text in this expression comes from."""
    v = val(e)
    if v is None or text and (v.t in NUMERIC or v.t in ("boolean", "date")):
        return frozenset()
    return v.taint - QUIET


def unknown(e):
    """Does the expression hold something that is not fixed in the code?"""
    if e is None or e.k == "Lit":
        return False
    v = val(e)
    return v is None or v.const is NO


def modes(n):
    s = statement(n) if n.k not in ("Block",) else n
    return getattr(s, "modes", frozenset())


def silent(n):
    """Is On Error Resume Next on here?"""
    return "next" in modes(n)


def handled(n):
    """Does an error at this place reach a handler of this procedure, or a Catch?"""
    return bool(modes(n) - {"none", "next"}) or any(u.k == "Try" and u.catches and in_part(n, u.body) for u in ups(n))


def in_part(n, part):
    return any(u is part for u in ups(n))


def reached(n):
    return getattr(statement(n), "reached", True) is not False


def after(p, n, kinds=None):
    """The statements of the same block that follow this one."""
    s = statement(n)
    b = s.up
    if b is None or b.k != "Block":
        return []
    k = next((i for i, x in enumerate(b.stmts) if x is s), len(b.stmts))
    return b.stmts[k + 1:]


def text_of(p):
    """The code of a procedure without comments."""
    got = getattr(p, "text_", None)
    if got is None:
        got = p.text_ = "\n".join(bare(p.owner.unit)[max(0, p.line - 1):p.end])
    return got


def bare(u):
    """The lines of a file without comments."""
    got = getattr(u, "bare", None)
    if got is None:
        got = u.bare = []
        for n, s in enumerate(u.lines, 1):
            c = u.comments.get(n)
            if c is not None:
                i = s.rfind(c) if c else len(s)
                s = s[:max(0, i)].rstrip().rstrip("'")
                if re.match(r"(?i)\s*rem\s*$", s):
                    s = ""
            got.append(s)
    return got


def whole(u):
    got = getattr(u, "whole_", None)
    if got is None:
        got = u.whole_ = "\n".join(bare(u))
    return got


def stmts(p):
    """Every statement, also in blocks inside."""
    return [s for b in nodes(p, "Block") for s in b.stmts]


def leaves(b):
    """Does this block always leave the procedure or loop?"""
    if b is None:
        return False
    for s in b.stmts:
        if s.k in ("Exit", "Return", "Throw", "Goto", "End", "Resume", "Continue"):
            return True
        if s.k == "Expr" and s.e.k == "Call" and (s.e.low == "raise" and dotted(s.e.target).lower() == "err" or s.e.low in ("quit",) and dotted(s.e.target).lower() == "wscript" or s.e.low == "end" and dotted(s.e.target).lower() == "response"):
            return True
        if s.k == "If" and s.other is not None and leaves(s.then) and leaves(s.other):
            return True
    return False


def same(a, b):
    return a is not None and b is not None and key(a) == key(b)


def key(x):
    """The shape of a piece of code, so that two pieces can be compared."""
    if isinstance(x, N):
        return (x.k,) + tuple((n, key(v)) for n, v in sorted(x.__dict__.items()) if n not in SKIP and n not in ("k", "line", "end", "name", "modes", "reached", "met", "bare", "paren", "text", "over", "value1", "into", "seen", "handler", "suffix", "single", "chained"))
    if isinstance(x, (list, tuple)):
        return tuple(key(v) for v in x)
    if hasattr(x, "init") and hasattr(x, "low"):
        return ("var", x.low, str(x.type), key(x.init))
    return str(x).lower() if not isinstance(x, str) else x


def is_test(path):
    """Is this file a test of the project, and not part of the product?"""
    return bool(re.search(r"(?i)(^|/)(tests?|unittests?|specs?|testing)/|(^|/)(test_|tests?\.)[^/]*$|(_|\.)(tests?|specs?)\.\w+$", path))


def words(name):
    """setPumpSpeed_2 -> set, pump, speed, 2"""
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", name or "")]
