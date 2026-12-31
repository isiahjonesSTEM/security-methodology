"""Small helpers to look around in the tree of a function."""
import re

from ktmodel import ADDED, N, kids, show, type_text, walk
from kttypes import INT, NOTHING, key_of, stable, var_of

LOOPS = ("For", "While", "Do")


def link(unit):
    """Give every node its parent and its function."""
    if getattr(unit, "linked", False):
        return
    unit.linked = True

    def down(node, home, cls, up=None):
        stack = [(node, up, home, cls)]
        while stack:
            n, parent, h, c = stack.pop()
            n.up, n.home, n.cls = parent, h, c
            if n.k in ("Lambda", "FunLit", "Fun", "Init", "Ctor") and getattr(n, "func", None) is not None:
                h = n.func
            elif n.k in ("Class", "Object"):
                c = n.info
                h = c.primary
            elif n.k == "Prop" and getattr(n, "func", None) is not None:
                h = n.func
            for name, v in list(n.__dict__.items()):
                if name in ADDED:
                    continue
                if isinstance(v, N):
                    stack.append((v, n, h, c))
                elif isinstance(v, list):
                    for x in v:
                        if isinstance(x, N):
                            stack.append((x, n, h, c))
                        elif isinstance(x, tuple):
                            for y in x:
                                if isinstance(y, N):
                                    stack.append((y, n, h, c))
    for d in unit.decls:
        down(d, getattr(d, "func", None), None)
    if unit.main is not None:
        down(unit.main.body, unit.main, None, unit.main.node)
        unit.main.node.up = None


def below(x, into=True):
    """The node and everything below it, in the order of the source."""
    return walk(x, into)


def nodes(f, *kinds):
    """All nodes of these kinds in a function, not those of functions inside of it."""
    got = getattr(f, "by_kind", None)
    if got is None:
        got = f.by_kind = {}
        if f.body is not None:
            for n in walk(f.body, into=False):
                if n.k in ("Fun", "Class") and n is not f.node:
                    got.setdefault("inner" + n.k, []).append(n)
                got.setdefault(n.k, []).append(n)
    if len(kinds) == 1:
        return got.get(kinds[0], [])
    return sorted((n for k in kinds for n in got.get(k, ())), key=lambda n: getattr(n, "pos", 0))


def everything(f, *kinds):
    """The same, with functions inside, but not those of other classes."""
    got = getattr(f, "all_kind", None)
    if got is None:
        got = f.all_kind = {}
        stack = [f]
        while stack:
            g = stack.pop()
            nodes(g, "Call")
            for k, v in g.by_kind.items():
                got.setdefault(k, []).extend(v)
            stack.extend(g.inner)
    if len(kinds) == 1:
        return got.get(kinds[0], [])
    return sorted((n for k in kinds for n in got.get(k, ())), key=lambda n: getattr(n, "pos", 0))


def calls(f, *names):
    return [n for n in nodes(f, "Call") if n.callee in names] if names else nodes(f, "Call")


def name_of(c):
    """The last part of the name of a called function."""
    fn = c.fn if c.k == "Call" else c
    while fn.k == "Paren":
        fn = fn.x
    return fn.name if fn.k in ("Name", "Sel", "Ref") else ""


def recv_of(c):
    """What a function is called on: a in a.b(), or None."""
    fn = c.fn
    return fn.x if fn.k == "Sel" else None


def tname(x):
    """The full name of the type of an expression, or ''."""
    t = x.t if x is not None else None
    return t.name if t is not None else ""


def rtype(c):
    """The full name of the type on which a function is called, also when it is this."""
    r = recv_of(c)
    if r is not None:
        return tname(r) or getattr(r, "names", None) or ""
    s = c.fn.recv
    return s.t.name if s is not None and getattr(s, "t", None) is not None else ""


def arg(c, i, name=""):
    """The value given for the parameter i (or with this name)."""
    if name:
        for a in c.args:
            if a.name == name:
                return a.x
    ps = getattr(c, "places", None)
    if ps:
        for a, q in zip(c.args, ps):
            if q == i and not (a.name and name and a.name != name):
                return a.x
        if any(q is not None for q in ps):
            return None
    free = [a for a in c.args if not a.name]
    return free[i].x if i < len(free) else None


def lambdas(c):
    return [a.x for a in c.args if a.x is not None and a.x.k in ("Lambda", "FunLit")]


def ups(n):
    n = getattr(n, "up", None)
    while n is not None:
        yield n
        n = getattr(n, "up", None)


def inside(n, *kinds, stop=("Lambda", "FunLit", "Fun", "Class", "Object")):
    """The nearest node of these kinds around n, in the same function."""
    for u in ups(n):
        if u.k in kinds:
            return u
        if u.k in stop:
            return None
    return None


def chain_up(f):
    """The function and all functions around it."""
    while f is not None:
        yield f
        f = f.outer


def taker(f):
    """The call that a { ... } is given to."""
    return getattr(f, "taker", None) if f.kind == "lambda" else None


def around(n, *names):
    """The call with one of these names, in whose { ... } n stands. Goes through all functions around."""
    f = n.home if not hasattr(n, "scope") else n
    while f is not None:
        c = taker(f)
        if c is not None and name_of(c) in names:
            return c
        f = f.outer
    return None


def in_loop(n):
    """n is run again and again: a loop, or forEach, repeat, map."""
    for u in ups(n):
        if u.k in LOOPS and n is not getattr(u, "x", None):
            return u
        if u.k in ("Lambda", "FunLit"):
            c = getattr(u.func, "taker", None)
            if c is not None and name_of(c) in ("forEach", "forEachIndexed", "repeat", "map", "onEach", "mapNotNull", "flatMap", "collect", "mapIndexed", "filter", "filterNot", "any", "all", "none", "find", "firstOrNull", "sumOf"):
                return c
            if c is not None and name_of(c) in ("let", "run", "also", "apply", "with", "use", "runCatching"):
                continue
            return None
        if u.k in ("Fun", "Class", "Object"):
            return None
    return None


def statement(n):
    """The statement that n belongs to, and the list it stands in."""
    while n is not None:
        u = getattr(n, "up", None)
        if u is None:
            return n, []
        if u.k == "Block" and any(s is n for s in u.body):
            return n, u.body
        n = u
    return None, []


def after(n):
    """The statements that follow in the same block."""
    s, body = statement(n)
    for i, x in enumerate(body):
        if x is s:
            return body[i + 1:]
    return []


def before(n):
    s, body = statement(n)
    for i, x in enumerate(body):
        if x is s:
            return body[:i]
    return []


def plain(x):
    while x is not None and x.k == "Paren":
        x = x.x
    return x


def is_null(x):
    x = plain(x)
    return x is not None and x.k == "Lit" and x.kind == "null"


def null_test(c):
    """(expression, is it asked for null) of x == null or x != null."""
    c = plain(c)
    if c is not None and c.k == "Binary" and c.op in ("==", "!=", "===", "!=="):
        if is_null(c.r):
            return plain(c.l), c.op[0] == "="
        if is_null(c.l):
            return plain(c.r), c.op[0] == "="
    return None, None


def unused(x):
    """The value of this expression is thrown away: it stands alone as a statement."""
    u = getattr(x, "up", None)
    if u is None:
        return False
    if u.k == "Sel" and u.up is not None and u.up.k == "Call" and u.up.fn is u:
        return False
    if u.k != "Block":
        return u.k == "Paren" and unused(u)
    if u.body and u.body[-1] is not x:
        return True
    w = u.up
    if w is None:
        return True
    if w.k in ("Fun", "Ctor", "Init"):
        return not getattr(w, "short", False)
    if w.k in LOOPS:
        return True
    if w.k in ("If", "Case", "Try", "Catch"):
        if w.k == "If" and w.els is None:
            return unused(w) or w.up is not None and w.up.k == "Block"
        if w.k == "Try" and u is w.fin:
            return True
        return unused(w.up if w.k in ("Case", "Catch") else w)
    if w.k == "Lambda":
        t = getattr(w.func, "want", None)
        return t is not None and t.ret is not None and t.ret.name == "kotlin.Unit"
    return False


def names_in(x, into=True):
    return {n.var for n in walk(x, into) if n.k in ("Name", "Sel") and n.var is not None}


def uses(x, var, into=True):
    return any(n.k in ("Name", "Sel") and n.var is var for n in walk(x, into))


def ends_way(b):
    """The block never goes on behind itself."""
    return b is not None and bool(getattr(b, "ends", False))


def value(x):
    """The constant value of an expression, or None."""
    x = plain(x)
    if x is None:
        return None
    if x.k == "Lit":
        return x.value
    if x.k == "Unary" and x.op in "+-":
        v = value(x.x)
        return (-v if x.op == "-" else v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    if x.k in ("Name", "Sel"):
        if x.var is not None and not x.var.mut and x.var.init is not None and x.var.by is None and x.var.kind in ("prop", "local"):
            if x.var.asked == "const":
                return None
            keep, x.var.asked = x.var.asked, "const"
            v = value(x.var.init)
            x.var.asked = keep
            return v
        return getattr(x.to, "const", None) if x.to is not None and x.var is None else None
    if x.k == "Binary" and x.op in ("+", "-", "*", "/", "%"):
        a, b = value(x.l), value(x.r)
        if isinstance(a, bool) or isinstance(b, bool) or a is None or b is None:
            return None
        try:
            if isinstance(a, str):
                return a + str(b) if x.op == "+" else None
            if isinstance(b, str):
                return None
            whole = isinstance(a, int) and isinstance(b, int)
            return {"+": a + b, "-": a - b, "*": a * b}[x.op] if x.op in "+-*" else (int(a / b) if whole else a / b) if x.op == "/" else a - int(a / b) * b
        except (ZeroDivisionError, OverflowError):
            return None
    if x.k == "Str" and all(p.k == "Lit" and p.kind == "str" or value(p) is not None for p in x.parts):
        return "".join(str(value(p)) for p in x.parts)
    if x.k == "Infix" and x.name in ("shl", "or", "and"):
        a, b = value(x.l), value(x.r)
        if isinstance(a, int) and isinstance(b, int) and not (x.name == "shl" and b > 64):
            return a << b if x.name == "shl" else a | b if x.name == "or" else a & b
    if x.k == "Call" and name_of(x) in ("toLong", "toInt", "toDouble", "toFloat", "trimIndent", "trimMargin", "toString") and x.fn.k == "Sel":
        return value(x.fn.x)
    return None


def text_parts(x):
    """The constant pieces of a text that is put together, and the values between them."""
    x = plain(x)
    if x is None:
        return [], []
    if x.k == "Lit":
        return ([x.value] if x.kind == "str" else [x.text]), []
    if x.k == "Str":
        fixed, free = [], []
        for p in x.parts:
            if p.k == "Lit" and p.kind == "str" and p.text[:1] != '"':
                fixed.append(p.value)
            else:
                v = value(p)
                if isinstance(v, str):
                    fixed.append(v)
                else:
                    fixed.append("\0")
                    free.append(p)
        return fixed, free
    if x.k == "Binary" and x.op == "+":
        a, b = text_parts(x.l), text_parts(x.r)
        return a[0] + b[0], a[1] + b[1]
    if x.k == "Call" and name_of(x) in ("trimIndent", "trimMargin", "format", "trim") and x.fn.k == "Sel":
        a = text_parts(x.fn.x)
        return a[0], a[1] + ([y.x for y in x.args] if name_of(x) == "format" else [])
    v = value(x)
    if isinstance(v, str):
        return [v], []
    if x.k == "Name" and x.var is not None and x.var.kind == "local" and x.var.init is not None and len(x.var.writes) == 0:
        y = plain(x.var.init)
        if y.k in ("Str", "Binary", "Call") and y.k != x.k:
            return text_parts(y)
    return ["\0"], [x]


def fixed_text(x):
    return "".join(text_parts(x)[0])


def bits(t):
    return INT.get(t.name, 0) if t is not None else 0


def text(f):
    """The source of a function."""
    return f.unit.text(f.line, f.end)


def outermost(f):
    while f.outer is not None:
        f = f.outer
    return f


def is_test(path):
    return re.search(r"(^|/)(\w*[tT]est(s|Fixtures|ing|Debug|Release|Utils?)?|androidTest\w*|mocks?|fakes?|e2e)/|(^|/)\w*(Test|Tests|Spec|IT|TestCase)\.kts?$|(^|/)(Fake|Mock)[A-Z]\w*\.kt$", path) is not None


def is_generated(u):
    return any(re.search(r"(?i)generated by|auto-?generated|do not (edit|modify)", c) for ln, c in u.comments[:12] if ln < 25) or "/generated/" in "/" + u.path or any(a.name.endswith("Generated") for a in u.annos)


def is_example(path):
    return re.search(r"(^|/)(examples?|samples?|demos?|tutorials?|playground|sandbox)/", path) is not None


def is_android(u):
    """The file belongs to an app for Android."""
    return any(i.startswith(("android.", "androidx.", "com.google.android", "com.google.firebase")) for i in list(u.imports.values()) + u.stars)


def composable(f):
    """The function, or one around it, draws a screen of Compose."""
    while f is not None:
        if f.anno("Composable"):
            return f
        c = taker(f)
        if c is not None and name_of(c) in ("LaunchedEffect", "DisposableEffect", "SideEffect", "remember", "rememberSaveable", "derivedStateOf", "launch", "async", "produceState", "snapshotFlow") or c is not None and f.name.startswith("lambda") and handler_name(f):
            return None
        f = f.outer
    return None


def handler_name(f):
    """onClick = { ... }: the name under which a { ... } is given."""
    n = f.node
    u = getattr(n, "up", None)
    if u is not None and u.k == "Arg":
        if u.name:
            return u.name if re.match(r"on[A-Z]", u.name) else ""
        c = taker(f)
        if c is not None:
            i = c.args.index(u) if u in c.args else -1
            q = c.places[i] if getattr(c, "places", None) and i >= 0 else None
            if q is not None and c.to is not None:
                ps = c.to.params
                if q < len(ps):
                    p = ps[q]
                    nm = p[0] if isinstance(p, tuple) else p.name
                    if re.match(r"on[A-Z]", nm or ""):
                        return nm
            if re.match(r"(setOn\w+Listener|doOn\w+|doAfter\w+|setPositiveButton|setNegativeButton|setNeutralButton)$", name_of(c)):
                return name_of(c)
    if u is not None and u.k in ("Prop",) and re.match(r"on[A-Z]", u.name or ""):
        return u.name
    return ""


def overrides(f):
    return "override" in f.mods


def kinds_of(c, project):
    """The names of all parents of a class, short and full."""
    got = getattr(c, "parent_names", None)
    if got is None:
        full = set(project.parents(c.full)) | {type_text(s.type).split("<")[0] for s in c.node.supers}
        got = c.parent_names = full | {n.rsplit(".", 1)[-1] for n in full}
    return got


ACTIVITY = {"Activity", "AppCompatActivity", "ComponentActivity", "FragmentActivity"}
SCREEN = ACTIVITY | {"Fragment", "DialogFragment", "BottomSheetDialogFragment", "PreferenceFragmentCompat"}


def sure_end(x):
    return x is not None and x.t is NOTHING


__all__ = ["N", "show", "walk", "kids", "key_of", "var_of", "stable", "type_text"]
