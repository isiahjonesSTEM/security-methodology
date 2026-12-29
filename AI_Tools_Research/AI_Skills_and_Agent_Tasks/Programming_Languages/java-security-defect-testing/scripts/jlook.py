"""Small helpers to look around in the tree of a method."""
import re

from japi import QUIET                    # noqa: F401
from jmodel import N, show     # noqa: F401  (used by the checks)

SKIP = ("up", "cls", "type", "types", "annos", "home", "v", "goes", "field", "calc", "given")


def link(unit):
    """Give every node its parent, its method and its class."""
    if getattr(unit, "linked", False):
        return
    unit.linked = True

    def down(node, up, m, c):
        stack = [(node, up)]
        while stack:
            n, parent = stack.pop()
            n.up, n.home, n.cls = parent, m, c
            for name, v in list(n.__dict__.items()):
                if name in SKIP:
                    continue
                for x in v if isinstance(v, list) else (v,):
                    if isinstance(x, N):
                        stack.append((x, n))
    for c in unit.all_types:
        for m in c.methods:
            if m.body is not None:
                down(m.body, None, m, c)
        for f in c.fields:
            if f.init is not None:
                down(f.init, None, None, c)
        for b in c.inits:
            down(b, None, None, c)


def nodes(m, *kinds):
    """All nodes of these kinds in a method, not those of classes inside."""
    got = getattr(m, "by_kind", None)
    if got is None:
        got = m.by_kind = {}
        if m.body is not None:
            for n in m.body.walk(into_classes=False):
                got.setdefault(n.k, []).append(n)
    out = [n for k in kinds for n in got.get(k, ())]
    return sorted(out, key=lambda n: n.line) if len(kinds) > 1 else out


def calls(m, *names):
    return [n for n in nodes(m, "Call") if n.name in names] if names else nodes(m, "Call")


def news(m, *shorts):
    return [n for n in nodes(m, "New") if not shorts or n.type.short in shorts]


def ups(n):
    n = getattr(n, "up", None)
    while n is not None:
        yield n
        n = getattr(n, "up", None)


def inside(n, *kinds):
    return next((x for x in ups(n) if x.k in kinds), None)


def short(e):
    """The class of the object a call goes to, or of an expression."""
    if e is None:
        return ""
    if e.k == "Call":
        return getattr(e, "short", "") or ""
    return ""


def kind(e):
    """The type of the value of an expression, as a short name."""
    v = getattr(e, "v", None)
    if v is not None and v.t is not None:
        return v.t.short + "[]" * v.t.dims
    if e is not None and e.k == "Lit":
        return e.type
    if e is not None and e.k == "New":
        return e.type.short
    return ""


def const(e):
    """The constant value of an expression, or None."""
    if e is None:
        return None
    if e.k == "Lit":
        return e.value
    v = getattr(e, "v", None)
    from flow import NO
    return v.const if v is not None and v.const is not NO else None


def is_null(e):
    return e is not None and e.k == "Lit" and e.type == "null"


def taint(e):
    v = getattr(e, "v", None)
    return v.taint - QUIET if v is not None else frozenset()


def text_of(unit, a, b):
    return "\n".join(unit.lines[max(0, a - 1):b])


def body_text(m):
    """The code of a method, without the comments."""
    got = getattr(m, "text_", None)
    if got is None:
        got = m.text_ = "\n".join(code_of(m.cls.unit).split("\n")[max(0, m.line - 1):m.end])
    return got


def class_text(c):
    """The code of a class, without the comments."""
    got = getattr(c, "text_", None)
    if got is None:
        got = c.text_ = "\n".join(code_of(c.unit).split("\n")[max(0, c.line - 1):c.end])
    return got


def code_of(unit):
    """The source without comments, with lines kept."""
    got = getattr(unit, "bare", None)
    if got is None:
        def blank(x):
            return x[0] if x[0][0] in "\"'" else re.sub(r"[^\n]", " ", x[0])
        got = unit.bare = re.sub(r'"""(?:\\.|[^\\])*?"""|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)+\'|//[^\n]*|/\*.*?\*/', blank, unit.source, flags=re.S)
    return got


def annos(x):
    return {a.short: a for a in x.annos}


def stmts(s):
    """The statements in this one, a block or a single statement."""
    return [] if s is None else s.stmts if s.k == "Block" else [s]


def leaves(s):
    """Does this statement always leave the method, loop or case?"""
    if s is None:
        return False
    if s.k in ("Return", "Throw", "Break", "Continue", "Yield"):
        return True
    if s.k == "Block":
        return any(leaves(x) for x in s.stmts)
    if s.k == "If":
        return s.other is not None and leaves(s.then) and leaves(s.other)
    if s.k == "Expr" and s.e.k == "Call" and s.e.name in ("exit", "halt") and show(s.e.target) in ("System", "Runtime.getRuntime()"):
        return True
    if s.k == "Try":
        return s.fin is not None and leaves(s.fin) or leaves(s.body) and all(leaves(c.body) for c in s.catches)
    if s.k in ("Sync",):
        return leaves(s.body)
    return False


def same(a, b):
    return a is not None and b is not None and a.k == b.k and key(a) == key(b)


def is_test(path):
    """Is this file a test of the project, and not part of the product?"""
    return bool(re.search(r"(^|/)(src/(test|it|androidTest|jmh|testFixtures)|itests?|tests?)/|(^|/)[\w-]+[.-]i?tests?/|(Test|Tests|TestCase|IT|ITCase)\.java$|(^|/)Test[A-Z]\w*\.java$", path))


def returned(e):
    x = e
    for up in ups(e):
        if up.k == "Return":
            return x.k == "Call" and x.target is None or x is e or up.value is e
        if up.k in ("Expr", "Local", "Block"):
            return False
        x = up
    return False


def key(x):
    """The shape of a piece of code, so that two pieces can be compared."""
    if isinstance(x, N):
        return (x.k,) + tuple((n, key(v)) for n, v in sorted(x.__dict__.items()) if n not in ("up", "cls", "annos", "home", "v", "goes", "field", "calc", "given", "k", "line", "end", "at", "full", "short", "is_static", "reached", "fixed", "never", "paren", "compound", "changed", "text"))
    if isinstance(x, (list, tuple)):
        return tuple(key(v) for v in x)
    if hasattr(x, "name") and hasattr(x, "init"):
        return ("var", str(x.type), x.name, key(x.init))
    return str(x)
