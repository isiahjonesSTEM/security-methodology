"""Checks on the language itself: null, numbers, time, text, equality, collections, streams, classes and exceptions."""
import re

import japi
from flow import INTS, WRAP
from jlook import annos, body_text, calls, const, inside, is_null, kind, leaves, link, news, nodes, returned, same, short, stmts, taint, ups
from jmodel import PRIMITIVE, dotted, show

WRAPPERS = set(WRAP)
MAPS = {"HashMap", "TreeMap", "Map", "LinkedHashMap", "Hashtable", "ConcurrentHashMap", "ConcurrentMap", "WeakHashMap", "EnumMap", "SortedMap", "NavigableMap", "Properties"}
LISTS = {"List", "ArrayList", "LinkedList", "Set", "HashSet", "TreeSet", "LinkedHashSet", "Collection", "Vector", "Queue", "Deque", "ArrayDeque", "Stack", "PriorityQueue"}
PLAIN = {"HashMap", "ArrayList", "LinkedList", "HashSet", "TreeMap", "TreeSet", "LinkedHashMap", "LinkedHashSet", "ArrayDeque", "PriorityQueue", "StringBuilder", "WeakHashMap", "BitSet"}


def run(r, u, project):
    link(u)
    for c in u.all_types:
        klass(r, u, c, project)
        for m in c.methods:
            if m.body is not None:
                for part in (null, numbers, time, text, equality, collections, streams, objects, errors):
                    part(r, u, c, m, project)


def hit(r, rule, node, m, note="", names=(), once=None):
    r.hit("JAVA-" + rule, node if isinstance(node, int) else getattr(node, "at", None) or node.line, m, note, names, once=once)


def null(r, u, c, m, project):
    for e in nodes(m, "Binary"):
        if e.op not in ("&&", "||"):
            continue
        a, b = e.left, e.right
        if a.k == "Binary" and a.op in ("==", "!=") and (is_null(a.right) or is_null(a.left)):
            x = a.left if is_null(a.right) else a.right
            bad = a.op == "!=" and e.op == "||" or a.op == "==" and e.op == "&&"
            if bad and dotted(x) and any(n.k in ("Call", "Field") and n.target is not None and dotted(n.target) == dotted(x) for n in b.walk()):
                hit(r, "NUL-05", e, m, show(e), [dotted(x)])
    for s in nodes(m, "If"):
        for n in s.cond.walk():
            if n.k == "Binary" and n.op in ("&", "|") and any(x.k == "Binary" and x.op in ("==", "!=") and is_null(x.right) for x in (n.left, n.right)):
                hit(r, "NUL-05", n, m, f"{show(n)}: both sides always run", [dotted(n.left.left) if n.left.k == "Binary" else ""])
    # used first, checked later, without a new value in between
    checked = [n for n in nodes(m, "Binary") if n.op in ("==", "!=") and (is_null(n.right) or is_null(n.left))]
    for n in checked:
        x = n.left if is_null(n.right) else n.right
        name = dotted(x)
        if not name or x.k not in ("Name", "Field"):
            continue
        block = next((b for b in ups(n) if b.k == "Block"), None)
        if block is None:
            continue
        for st in block.stmts:
            if st.line >= n.line or any(y is n for y in st.walk()):
                break
            if assigned(st, name):
                continue
            use = next((y for y in st.walk(into_classes=False, into_lambdas=False) if y.k == "Call" and y.target is not None and dotted(y.target) == name and not guarded(y, name)), None)
            if use is not None and not any(assigned(z, name) for z in block.stmts if st.line < z.line < n.line) and st.k in ("Expr", "Local", "Return") and (getattr(x, "v", None) is None or x.v.null != "no" or True):
                hit(r, "NUL-04", n, m, f"{name} is used at line {use.line} before this check", [name])
                break
    # checked in one place, used without a check in the next
    for s in nodes(m, "If"):
        x = s.cond
        if x.k != "Binary" or x.op not in ("==", "!=") or not (is_null(x.right) or is_null(x.left)) or s.up is None or s.up.k != "Block":
            continue
        name = dotted(x.left if is_null(x.right) else x.right)
        if not name or x.op == "==" and (leaves(s.then) or assigned(s.then, name)) or x.op == "!=" and s.other is not None and (leaves(s.other) or assigned(s.other, name)):
            continue
        if x.op == "==" and any(n.k == "Call" and (n.target is None or n.target.k == "This" or (dotted(n.target) or "?").split(".")[0] == name.split(".")[0]) for n in s.then.walk()):
            continue                          # a method of its own may have set it
        for st in s.up.stmts[next(i for i, y in enumerate(s.up.stmts) if y is s) + 1:]:
            use = next((y for y in st.walk(into_classes=False, into_lambdas=False) if y.k == "Call" and y.target is not None and dotted(y.target) == name and not guarded(y, name) and not late_guard(y, name, m)), None)
            if use is not None:
                hit(r, "NUL-03", use, m, f"{name} was compared with null at line {s.line}", [name])
                break
            if assigned(st, name) or leaves(st):
                break
    for e in calls(m, "get", "getAsInt", "getAsDouble", "getAsLong"):
        if short(e).startswith("Optional") and not e.args and e.target is not None:
            name = dotted(e.target)
            src = body_text(m)
            if not (name and re.search(rf"\b{re.escape(name)}\s*\.\s*(isPresent|isEmpty|orElse|ifPresent)\s*\(", src)) and not (getattr(e.target, "v", None) and "present" in e.target.v.clean):
                hit(r, "NUL-06", e, m, show(e), [name or ""])
    if m.ret is not None:
        for s in nodes(m, "Return"):
            if inside(s, "Lambda"):
                continue
            if is_null(s.value) or s.value is not None and s.value.k == "Cond" and (is_null(s.value.then) or is_null(s.value.other)):
                if m.ret.short.startswith("Optional") and not m.ret.dims:
                    hit(r, "NUL-07", s, m, f"{m.name} returns null")
                elif m.ret.dims or m.ret.short in LISTS | MAPS | {"Iterable", "Iterator", "Stream"}:
                    if m.ret.name != "byte" or True:
                        hit(r, "NUL-09", s, m, f"{m.name} returns null")
    for s in nodes(m, "Local"):
        for v in s.vars:
            if v.init is not None and v.type.name in PRIMITIVE and not v.type.dims and maybe_box(v.init):
                hit(r, "NUL-08", v.line, m, f"{show(v.init)} can be null", [v.name])
    for s in nodes(m, "Assign"):
        if s.op == "=" and kind(s.left) in PRIMITIVE and maybe_box(s.right):
            hit(r, "NUL-08", s, m, f"{show(s.right)} can be null", [dotted(s.left) or ""])
    if m.ret is not None and m.ret.name in PRIMITIVE and not m.ret.dims:
        for s in nodes(m, "Return"):
            if s.value is not None and maybe_box(s.value) and not inside(s, "Lambda"):
                hit(r, "NUL-08", s, m, f"{show(s.value)} can be null")
    for e in nodes(m, "Binary"):
        if e.op in ("-", "*", "/", "%", "<", ">", "<=", ">=", "&", "|", "^", "<<", ">>", ">>>"):
            x = next((x for x in (e.left, e.right) if maybe_box(x)), None)
            if x is not None:
                hit(r, "NUL-08", e, m, f"{show(x)} can be null")
    for e in calls(m, "equals", "equalsIgnoreCase", "compareTo"):
        if len(e.args) == 1 and e.args[0].k == "Lit" and e.args[0].type == "String" and e.target is not None:
            v = getattr(e.target, "v", None)
            if v is not None and (v.null == "maybe" or e.target.k == "Call" and v.null == "maybe"):
                hit(r, "NUL-10", e, m, show(e), [dotted(e.target) or ""])


def guarded(node, name):
    """Is this use behind a check of its own?"""
    for x in ups(node):
        cond = x.cond if x.k in ("If", "Cond", "While") else x.left if x.k == "Binary" and x.op in ("&&", "||") else None
        if cond is not None and not any(y is node for y in cond.walk()) and any(y.k == "Binary" and y.op in ("==", "!=") and name in (dotted(y.left), dotted(y.right)) for y in cond.walk()):
            return True
    return False


def late_guard(node, name, m):
    """Is there a check that ends the method, or a catch for it, between the first check and this use?"""
    return any(t.k == "Try" and any("NullPointerException" in {x.short for x in k.types} for k in t.catches) for t in ups(node)) or any(s.line < node.line and s.cond.k == "Binary" and s.cond.op == "==" and name in (dotted(s.cond.left), dotted(s.cond.right)) and leaves(s.then) for s in nodes(m, "If"))


def assigned(node, name):
    for n in node.walk(into_classes=False):
        if n.k == "Assign" and dotted(n.left) == name or n.k == "Local" and any(v.name == name for v in n.vars) or n.k == "ForEach" and n.var.name == name:
            return True
    return False


def maybe_box(e):
    """A lookup that gives a wrapper object, or null."""
    v = getattr(e, "v", None)
    if v is not None and v.null == "no":
        return False                                     # looked at before
    return e.k == "Call" and e.name in ("get", "remove", "getInteger", "getLong", "getProperty") and e.target is not None and short(e) in MAPS and kind(e) in WRAPPERS or e.k == "Call" and e.name == "getInteger" and show(e.target) == "Integer"


def numbers(r, u, c, m, project):
    for s in nodes(m, "Local"):
        for v in s.vars:
            widen(r, m, v.type, v.init, v.line, v.name)
            lossy(r, m, v.type, v.init, v.line, v.name)
    for s in nodes(m, "Return"):
        if m.ret is not None and s.value is not None and not inside(s, "Lambda"):
            widen(r, m, m.ret, s.value, s.line, "")
    for s in nodes(m, "Assign"):
        v = getattr(s.left, "v", None)
        t = v.t if v is not None else None
        name = dotted(s.left)
        if t is None and s.left.k == "Name":
            t = next((x.type for l in nodes(m, "Local") for x in l.vars if x.name == s.left.name), None) or next((p.type for p in m.params if p.name == s.left.name), None) or next((f.type for f in c.fields if f.name == s.left.name), None)
        if t is not None and s.op == "=":
            widen(r, m, t, s.right, s.line, name)
            lossy(r, m, t, s.right, s.line, name)
        if t is not None and s.op in ("+=", "-=", "*=", "<<=") and t.name in ("byte", "short", "char", "int", "long") and not t.dims:
            k = kind(s.right)
            if t.name in ("byte", "short", "char") and k in ("int", "long", "short", "double", "float") and const(s.right) is None or t.name in ("int", "long") and k in ("double", "float") or t.name == "int" and k == "long":
                hit(r, "NUM-17", s, m, f"{show(s.left)} is {t.name}, the other side is {k}", [name or ""])
    for e in nodes(m, "Binary"):
        a, b = kind(e.left), kind(e.right)
        if e.op in ("==", "!=") and ("double" in (a, b) or "float" in (a, b)) and not is_null(e.right) and not is_null(e.left):
            sides = show(e.left), show(e.right)
            if any(x in ("Double.NaN", "Float.NaN") for x in sides):
                hit(r, "NUM-08", e, m, show(e))
            elif not (const(e.right) in (0, 0.0) or const(e.left) in (0, 0.0)) and sides[0] != sides[1]:
                hit(r, "NUM-07", e, m, show(e), [dotted(e.left) or ""])
        elif e.op in ("==", "!=", "<", ">", "<=", ">=") and any(show(x) in ("Double.NaN", "Float.NaN") for x in (e.left, e.right)):
            hit(r, "NUM-08", e, m, show(e))
        if e.op in ("<<", ">>", ">>>"):
            n = const(e.right)
            size = 64 if a in ("long", "Long") else 32
            if isinstance(n, int) and (n < 0 or n >= size):
                hit(r, "NUM-12", e, m, f"{show(e)}: a {size} bit value", [dotted(e.left) or ""])
            elif a in ("byte", "Byte") and e.op == "<<" and not masked(e.left) and not narrowed(e) and not (e.up is not None and e.up.k == "Binary" and e.up.op == "&"):
                hit(r, "NUM-14", e, m, show(e), [dotted(e.left) or ""])
        if e.op in ("|", "+") and not narrowed(e) and any(x in ("byte", "Byte") for x in (a, b)) and not masked(e.left if a in ("byte", "Byte") else e.right) and any(y.k == "Binary" and y.op == "<<" for y in (e.left, e.right)):
            hit(r, "NUM-14", e, m, show(e), [dotted(e.left) or "", dotted(e.right) or ""])
        if e.op == "/" and const(e.right) == 2 and e.left.k == "Binary" and e.left.op == "+" and kind(e.left) in ("int", "long") and const(e.left.left) is None and const(e.left.right) is None:
            hit(r, "NUM-18", e, m, show(e), [dotted(e.left.left) or "", dotted(e.left.right) or ""])
        bare = lambda x, *ops: x.k == "Binary" and x.op in ops and not getattr(x, "paren", False)
        if e.op in ("<<", ">>", ">>>") and (bare(e.right, "+", "-") or bare(e.left, "+", "-")):
            hit(r, "NUM-22", e, m, f"{show(e)}: + is done before {e.op}", [dotted(e.left) or ""])
        elif e.op in ("&", "|", "^") and any(bare(x, "==", "!=") and kind(x.left) == "boolean" for x in (e.left, e.right)):
            hit(r, "NUM-22", e, m, f"{show(e)}: the comparison is done before {e.op}")
    for e in calls(m, "abs"):
        if show(e.target) == "Math" and e.args and e.args[0].k in ("Call", "Name") and not (e.up is not None and e.up.k == "Binary" and e.up.op in ("<", ">", "<=", ">=")):
            x = e.args[0]
            if x.k == "Name":
                x = next((v.init for l in nodes(m, "Local") for v in l.vars if v.name == x.name and v.init is not None), x)
            if x.k == "Call" and (x.name == "hashCode" or x.name in ("nextInt", "nextLong") and not x.args):
                hit(r, "NUM-11", e, m, show(e))
    for n in nodes(m, "Lit"):
        if n.type in ("int", "long") and re.fullmatch(r"-?0[0-7]+[lL]?", n.text) and n.text.strip("-0lL") and not re.search(r"(?i)perm|mode|chmod|umask", u.lines[n.line - 1]):
            hit(r, "NUM-13", n, m, f"{n.text} is {n.value}")
    for e in nodes(m, "Index"):
        if kind(e.i) == "byte" and not masked(e.i):
            hit(r, "NUM-14", e, m, show(e), [dotted(e.i) or ""])
    for s in nodes(m, "Local", "Assign"):
        pairs = [(v.type.name, v.init, v.line) for v in s.vars if not v.type.dims] if s.k == "Local" else [(kind(s.left), s.right, s.line)]
        for t, x, line in pairs:
            if t in ("int", "long", "short") and x is not None and kind(x) == "byte" and x.k in ("Index", "Call") and (x.k == "Index" or x.name in ("get", "readByte")):
                hit(r, "NUM-14", line, m, show(x))
    for s in nodes(m, "For"):
        for i in s.init:
            if i.k == "Local" and i.vars[0].type.name in ("float", "double"):
                hit(r, "NUM-15", s, m, f"{i.vars[0].name} is {i.vars[0].type.name}", [i.vars[0].name])
    for e in calls(m, "parseDouble", "parseFloat", "valueOf"):
        if short(e) in ("Double", "Float") and e.args and taint(e.args[0]):
            src = body_text(m)
            if not re.search(r"isNaN|isFinite|isInfinite", src):
                hit(r, "NUM-09", e, m, show(e))
    for e in calls(m, "divide"):
        if short(e) == "BigDecimal" and len(e.args) == 1:
            hit(r, "NUM-20", e, m, show(e), [dotted(e.target) or ""])
    for s in nodes(m, "Expr"):
        e = s.e
        if e.k == "Call" and short(e) in ("BigDecimal", "BigInteger") and e.name in ("add", "subtract", "multiply", "divide", "negate", "setScale", "abs", "pow", "mod", "remainder", "max", "min") and not getattr(e, "is_static", False):
            hit(r, "NUM-21", s, m, show(e), [dotted(e.target) or ""])


def narrowed(e):
    """Does the result go into 16 bits or fewer, where the sign bits above do no harm?"""
    for up in ups(e):
        if up.k == "Cast":
            return up.type.name in ("short", "byte", "char")
        if up.k != "Binary":
            return up.k == "Return" and up.home is not None and up.home.ret is not None and up.home.ret.name in ("short", "byte", "char")
    return False


def masked(e):
    return e.k == "Binary" and e.op == "&" or e.k == "Call"


def widen(r, m, t, e, line, name):
    """int calculation into a long, whole division into a double."""
    if t is None or e is None or t.dims:
        return
    x = e
    while x is not None and x.k == "Cast" and False:
        x = x.e
    if t.name in ("long", "Long") and x.k == "Binary" and x.op in ("*", "+", "<<") and kind(x) == "int":
        big = [n for n in x.walk() if n.k == "Binary" and n.op in ("*", "<<")]
        if big and const(x) is None and not all(getattr(n, "v", None) is not None and n.v.hi and n.v.lo and not n.v.taint and False for n in big):
            time = re.search(r"(?i)1000|3600|86400|60\b", show(x, 200)) and re.search(r"(?i)milli|time|day|hour|minute|second|interval|age|expir", (name or "") + show(x, 200))
            hit(r, "TIM-07" if time else "NUM-03", line, m, show(x), [name or ""])
    if t.name in ("double", "float", "Double") and x.k == "Binary" and x.op == "/" and kind(x.left) in INTS and kind(x.right) in INTS:
        hit(r, "NUM-06", line, m, show(x), [name or ""])
    if t.name in ("double", "float") and x.k == "Binary" and x.op in ("*", "+", "-"):
        for y in (x.left, x.right):
            if y.k == "Binary" and y.op == "/" and kind(y.left) in ("int", "long") and kind(y.right) in ("int", "long") and getattr(y, "paren", False):
                hit(r, "NUM-06", line, m, show(y), [name or ""])


def lossy(r, m, t, e, line, name):
    if t is None or e is None or t.dims:
        return
    x = e.e if e.k == "Cast" and e.type.name in ("float", "double") else e
    k = kind(x)
    if t.name == "float" and k in ("int", "long") and const(x) is None or t.name == "double" and k == "long" and const(x) is None and re.search(r"(?i)id|serial|number|count|total|time|stamp|nano", (name or "") + show(x)):
        hit(r, "NUM-16", line, m, f"{show(x)} is {k}", [name or ""])


def time(r, u, c, m, project):
    src = body_text(m)
    clocks = {}
    for s in nodes(m, "Local", "Assign"):
        for name, x in [(v.name, v.init) for v in s.vars] if s.k == "Local" else [(dotted(s.left), s.right)]:
            if x is not None and name:
                for n in x.walk():
                    if n.k == "Call" and n.name in ("currentTimeMillis", "nanoTime") and show(n.target) == "System":
                        clocks[name] = n.name
                    elif n.k == "New" and n.type.short == "Date" and not n.args:
                        clocks[name] = "currentTimeMillis"
    for e in nodes(m, "Binary"):
        side = lambda x: "nanoTime" if x.k == "Call" and x.name == "nanoTime" else "currentTimeMillis" if x.k == "Call" and x.name == "currentTimeMillis" else clocks.get(dotted(x))
        a, b = side(e.left), side(e.right)
        if e.op in ("<", ">", "<=", ">=") and "nanoTime" in (a, b) and (a == b or a and b or (e.left.k == "Call" or e.right.k == "Call")):
            hit(r, "TIM-03", e, m, show(e))
        elif e.op == "-" and a == b == "currentTimeMillis" or e.op in ("<", ">", "<=", ">=") and a == b == "currentTimeMillis":
            hit(r, "TIM-02", e, m, show(e))
    for e in news(m, "SimpleDateFormat") + calls(m, "ofPattern"):
        pat = next((x.value for x in e.args if x.k == "Lit" and x.type == "String"), None)
        if not pat:
            continue
        bare = re.sub(r"'[^']*'", "", pat)
        wrong = []
        if "YY" in bare and "w" not in bare:
            wrong.append("YYYY is the year of the week")
        if "DD" in bare and "M" in bare:
            wrong.append("DD is the day of the year")
        if re.search(r"h", bare) and "a" not in bare:
            wrong.append("hh counts to 12")
        if re.search(r"(HH|hh|kk).?MM|yyyy.?mm", bare):
            wrong.append("MM is the month, mm the minute")
        if wrong:
            hit(r, "TIM-04", e, m, f"{pat}: " + ", ".join(wrong))
    for e in calls(m, "now", "parse"):
        if short(e) in ("LocalDateTime",) and e.name == "now" and not e.args and re.search(r"(?i)expire|expiry|schedule|valid|deadline|isBefore|isAfter|between|token|utc|remote|store|save|send", src):
            hit(r, "TIM-05", e, m, show(e))
    for e in news(m, "Date", "GregorianCalendar"):
        if len(e.args) >= 3 and e.args[1].k == "Lit" and isinstance(e.args[1].value, int):
            hit(r, "TIM-06", e, m, f"{show(e)}: {e.args[1].value} is month {e.args[1].value + 1}")
    for e in calls(m, "set"):
        if short(e) in ("Calendar", "GregorianCalendar") and (len(e.args) >= 3 and e.args[1].k == "Lit" or len(e.args) == 2 and show(e.args[0]) == "Calendar.MONTH" and e.args[1].k == "Lit"):
            hit(r, "TIM-06", e, m, show(e))


def text(r, u, c, m, project):
    src = body_text(m)
    for e in calls(m, "getBytes"):
        if not e.args and short(e) in ("String", ""):
            hit(r, "TXT-01", e, m, show(e), [dotted(e.target) or ""], once=(c.full, "bytes"))
    for e in news(m, "String", "InputStreamReader", "OutputStreamWriter", "FileReader", "FileWriter"):
        k = [kind(a) for a in e.args]
        if e.type.short == "String" and len(e.args) in (1, 3) and k[0] == "byte[]" or e.type.short in ("InputStreamReader", "OutputStreamWriter") and len(e.args) == 1 or e.type.short in ("FileReader", "FileWriter") and (len(e.args) == 1 or len(e.args) == 2 and k[1] == "boolean"):
            hit(r, "TXT-01", e, m, show(e), once=(c.full, "text"))
    for e in calls(m, "toLowerCase", "toUpperCase"):
        if not e.args and e.target is not None and short(e) in ("String", ""):
            up = e.up
            name = next((v.name for l in nodes(m, "Local") for v in l.vars if v.init is e), None)
            if up is not None and up.k == "Call" and up.name in ("equals", "startsWith", "endsWith", "contains", "matches", "indexOf", "containsKey", "get") or name and re.search(rf"\b{name}\s*\.\s*(equals|startsWith|endsWith|contains|matches)\s*\(|(equals|contains|containsKey|get)\s*\(\s*{name}\s*\)", src) or inside(e, "SwitchExpr", "Switch") is not None and any(e is x for x in [getattr(inside(e, "SwitchExpr", "Switch"), "sel", None)]):
                hit(r, "TXT-02", e, m, show(e), [dotted(e.target) or ""])
    # checked, then changed
    checks = {}
    for e in calls(m, "contains", "matches", "startsWith", "indexOf", "equals", "endsWith"):
        name = dotted(e.target) if e.target is not None else None
        if name and inside(e, "If") is not None:
            checks.setdefault(name, e.line)
    for e in calls(m, "normalize", "decode", "unescapeHtml", "unescapeHtml4", "unescapeXml", "replace", "replaceAll", "translate"):
        arg = e.args[0] if e.args and e.name not in ("replace", "replaceAll") else e.target
        name = dotted(arg) if arg is not None else None
        if name in checks and checks[name] < e.line and (e.name not in ("replace", "replaceAll") or e.args and const(e.args[-1]) == ""):
            if e.name != "decode" or short(e) in ("URLDecoder", "Normalizer", "Html", "UriUtils"):
                if e.name != "normalize" or short(e) == "Normalizer":
                    hit(r, "TXT-03", e, m, f"{name} was checked at line {checks[name]}, and changes here", [name])
    formats(r, m)
    for e in calls(m, "compile", "matches", "replaceAll", "split", "replaceFirst"):
        if short(e) not in ("Pattern", "String"):
            continue
        pat = const(e.args[0]) if e.args else None
        if not isinstance(pat, str):
            continue
        if nested(pat):
            hit(r, "TXT-06", e, m, pat[:80])
        if pat == "." and e.name == "replaceAll" and len(e.args) == 2 and len(str(const(e.args[1]) or "ab")) == 1:
            continue                              # a mask: every character is meant
        if short(e) == "String" and e.name in ("replaceAll", "split", "replaceFirst") and (pat in (".", "|", "||", "*", "+", "?", "$", "^", "(", ")", "[", "{", "\\") or re.fullmatch(r"\$\{?\w*\}?", pat) or pat.startswith(("*", "+", "?")) or re.fullmatch(r"\w+\.\w{2,4}", pat) and e.name != "split"):
            hit(r, "TXT-09", e, m, pat)
    for e in calls(m, "replaceAll", "replaceFirst"):
        if len(e.args) == 2 and short(e) in ("String", "Matcher") and taint(e.args[1]) and not any(x.k == "Call" and x.name == "quoteReplacement" for x in e.args[1].walk()):
            hit(r, "TXT-09", e, m, "a $ in the new text is read as a group", [dotted(e.args[1]) or ""])
    for e in calls(m, "find", "lookingAt"):
        if short(e) == "Matcher" and any(x.k in ("If",) and any(y is e for y in x.cond.walk()) for x in ups(e)):
            s = next(x for x in ups(e) if x.k == "If")
            pat = pattern_of(e, m, c)
            neg = e.up is not None and e.up.k == "Unary" and e.up.op == "!"
            if (neg and leaves(s.then) or re.search(r"(?i)valid|check|allow|accept|is[A-Z]\w*", m.name)) and not (isinstance(pat, str) and (pat.startswith(("^", "\\A")) and pat.endswith(("$", "\\z", "\\Z")))) and not any(z.k == "Call" and z.name == "group" for z in s.then.walk()):
                hit(r, "TXT-08", e, m, f"pattern {pat}" if pat else show(e))
    for e in calls(m, "find"):
        if short(e) == "Matcher" and e.up is not None and e.up.k == "Return" and re.search(r"(?i)^(is|check|valid|allow|accept)", m.name):
            pat = pattern_of(e, m, c)
            if not (isinstance(pat, str) and pat.startswith("^") and pat.endswith("$")):
                hit(r, "TXT-08", e, m, f"pattern {pat}" if pat else show(e))
    for loop in nodes(m, "For", "While", "ForEach", "Do"):
        for n in loop.body.walk(into_classes=False):
            if n.k == "Assign" and kind(n.left) == "String" and (n.op == "+=" or n.op == "=" and n.right.k == "Binary" and n.right.op == "+" and dotted(n.right.left if n.right.left.k != "Binary" else n.right.left.left) == dotted(n.left)):
                hit(r, "TXT-10", n, m, show(n.left), [dotted(n.left) or ""])
    for e in nodes(m, "Binary"):
        x, k = e.left, const(e.right)
        if x.k == "Call" and x.name in ("indexOf", "lastIndexOf") and (e.op == ">" and k == 0 or e.op == "<=" and k == 0) and short(x) in ("String", "List", "StringBuilder", "ArrayList"):
            hit(r, "TXT-11", e, m, show(e))
    for s in nodes(m, "Expr"):
        e = s.e
        if e.k == "Call" and short(e) == "String" and not getattr(e, "is_static", False) and e.name in ("trim", "replace", "replaceAll", "toLowerCase", "toUpperCase", "substring", "concat", "strip", "replaceFirst", "repeat"):
            hit(r, "TXT-12", s, m, show(e), [dotted(e.target) or ""])
    for e in calls(m, "substring"):
        if short(e) == "String" and len(e.args) == 2 and const(e.args[0]) == 0 and isinstance(const(e.args[1]), int) and const(e.args[1]) >= 10 and re.search(r"(?i)name|title|comment|message|description|text|label", show(e.target)):
            hit(r, "TXT-13", e, m, show(e), [dotted(e.target) or ""])


def pattern_of(e, m, c):
    """The pattern behind matcher.find()."""
    x = e.target
    name = dotted(x)
    if x is not None and x.k == "Name":
        x = next((v.init for l in nodes(m, "Local") for v in l.vars if v.name == name and v.init is not None), x)
    if x is not None and x.k == "Call" and x.name == "matcher":
        p = x.target
        if p.k == "Name":
            f = c.field(p.name)
            p = f.init if f and f.init is not None else next((v.init for l in nodes(m, "Local") for v in l.vars if v.name == p.name and v.init is not None), p)
        if p is not None and p.k == "Call" and p.name == "compile" and p.args and p.args[0].k == "Lit":
            return p.args[0].value
    return None


def nested(pat):
    """Repetition of something that repeats itself, or of choices that overlap."""
    p = re.sub(r"\\.", "x", pat)
    p = re.sub(r"\[[^\]]*\]", "c", p)
    return bool(re.search(r"\((?:\?:)?[^()]*[+*][^()]*\)[+*]|\((?:\?:)?[^()]*[+*]\)\{\d*,\}|\((?:\?:)?(\w+)\|\1[^)]*\)[+*]|\.\*.*\.\*.*\.\*.*\.\*", p)) and not re.search(r"\([^()]*[+*][^()]*[^\w()+*?.|c][^()]*\)[+*]|\([^\w()+*?.|c][^()]*[+*]\)[+*]", p)


def formats(r, m):
    for e in calls(m, "format", "printf", "formatted"):
        k = short(e)
        if k not in ("String", "PrintStream", "PrintWriter", "Formatter", "Console"):
            continue
        args, fmt = list(e.args), None
        if e.name == "formatted":
            fmt = const(e.target)
        else:
            if args and kind(args[0]) == "Locale" or args and show(args[0]).startswith("Locale"):
                args.pop(0)
            fmt = const(args.pop(0)) if args else None
        if not isinstance(fmt, str) or len(args) == 1 and (kind(args[0]).endswith("[]")):
            continue
        spec = re.findall(r"%(\d+\$)?[-#+ 0,(<]*\d*(?:\.\d+)?([a-zA-Z%])", fmt)
        want = [x for n, x in spec if x not in "%n" and not n and "<" not in x]
        numbered = [int(n[:-1]) for n, x in spec if n]
        if len(want) > len(args) or numbered and max(numbered) > len(args):
            hit(r, "TXT-05", e, m, f"{len(want)} places, {len(args)} values")
        elif not numbered and len(want) < len(args):
            hit(r, "TXT-05", e, m, f"{len(want)} places, {len(args)} values")
        elif not numbered:
            for x, a in zip(want, args):
                t = kind(a)
                if x == "d" and t in ("double", "float", "String", "Double", "Float", "boolean", "BigDecimal") or x in "fe" and t in ("int", "long", "String", "Integer", "Long", "boolean", "short"):
                    hit(r, "TXT-05", e, m, f"%{x} with {t} {show(a)}")


def equality(r, u, c, m, project):
    for e in nodes(m, "Binary"):
        if e.op not in ("==", "!=") or is_null(e.left) or is_null(e.right):
            continue
        a, b = kind(e.left), kind(e.right)
        if a == "String" and b in ("String", "Object", "") or b == "String" and a in ("Object", ""):
            if not (m.name == "equals" and "this" in (show(e.left), show(e.right))):
                hit(r, "EQL-01", e, m, show(e), [dotted(e.left) or "", dotted(e.right) or ""])
        elif a in WRAPPERS - {"Boolean"} and b in WRAPPERS - {"Boolean"}:
            hit(r, "EQL-02", e, m, show(e), [dotted(e.left) or "", dotted(e.right) or ""])
        elif a.endswith("[]") and b.endswith("[]") and dotted(e.left) != dotted(e.right) and m.name != "equals":
            hit(r, "EQL-06", e, m, show(e), [dotted(e.left) or ""])
        if same(e.left, e.right) and e.left.k in ("Name", "Field") and a not in ("double", "float"):
            hit(r, "EQL-10", e, m, show(e))
    for e in calls(m, "equals"):
        if len(e.args) != 1 or e.target is None:
            continue
        x, y = e.target, e.args[0]
        a, b = kind(x), kind(y)
        if a.endswith("[]"):
            hit(r, "EQL-06", e, m, show(e), [dotted(x) or ""])
        elif same(x, y) and x.k in ("Name", "Field"):
            hit(r, "EQL-10", e, m, show(e))
        elif a and b and WRAP.get(a, a) != WRAP.get(b, b) and final(a) and final(b):
            hit(r, "EQL-05", e, m, f"{show(e)}: {a} and {b}", [dotted(x) or ""])
        if x.k == "Call" and x.name in ("getName", "getSimpleName", "getCanonicalName") and x.target is not None and (kind(x.target) == "Class" or x.target.k == "Call" and x.target.name == "getClass"):
            hit(r, "EQL-09", e, m, show(e))
        elif y.k == "Call" and y.name in ("getName", "getSimpleName") and y.target is not None and y.target.k == "Call" and y.target.name == "getClass":
            hit(r, "EQL-09", e, m, show(e))
    if m.name in ("compareTo", "compare") and m.ret is not None and m.ret.name == "int":
        values = [s.value for s in nodes(m, "Return") if s.value is not None]
        for v in values:
            if v.k == "Binary" and v.op == "-" and kind(v) in ("int", "") and kind(v.left) in ("int", "") and not (const(v.left) is not None):
                hit(r, "EQL-07", v, m, show(v), [dotted(v.left) or ""])
            elif v.k == "Cast" and v.e.k == "Binary" and v.e.op == "-":
                hit(r, "EQL-07", v, m, show(v))
        got = {const(x) for v in values for x in ([v.then, v.other] if v.k == "Cond" else [v])}
        if values and None not in got and (0 not in got or not (min(got) < 0 < max(got))) and all(isinstance(x, int) for x in got):
            hit(r, "EQL-11", m.line, m, "returns only " + ", ".join(map(str, sorted(got))))
    for n in nodes(m, "Lambda"):
        if len(n.params) == 2 and n.body.k == "Binary" and n.body.op == "-" and n.up is not None and n.up.k in ("Call", "New") and (getattr(n.up, "name", "") in ("sort", "sorted", "compare", "max", "min") or n.up.k == "New"):
            hit(r, "EQL-07", n, m, show(n.body))


FINAL = {"String", "Integer", "Long", "Double", "Float", "Short", "Byte", "Character", "Boolean", "int", "long", "double", "float", "short", "byte", "char", "boolean", "StringBuilder", "StringBuffer", "UUID", "BigDecimal", "BigInteger", "LocalDate", "Instant"}


def final(t):
    return t in FINAL


def collections(r, u, c, m, project):
    for loop in nodes(m, "For", "While", "Do"):
        if loop.cond is None:
            continue
        for n in loop.cond.walk():
            if n.k == "Binary" and n.op == "<=" and (n.right.k == "Field" and n.right.name == "length" or n.right.k == "Call" and n.right.name in ("length", "size") and not n.right.args):
                box, i = dotted(n.right.target), dotted(n.left)
                start = next((const(v.init) for x in getattr(loop, "init", []) if x.k == "Local" for v in x.vars if v.name == i), 0)
                used = any(x.k == "Index" and dotted(x.a) == box and dotted(x.i) == i or x.k == "Call" and x.name in ("get", "charAt", "elementAt") and dotted(x.target) == box and x.args and dotted(x.args[0]) == i for x in loop.body.walk())
                if box and used and start != 1 or box and used:
                    hit(r, "COL-02", n, m, show(n), [i or "", box])
        if loop.k == "While":
            its = {dotted(n.target) for n in loop.cond.walk() if n.k == "Call" and n.name in ("hasNext", "hasMoreElements", "hasMoreTokens") and n.target is not None}
            for it in its - {None}:
                nexts = [n for n in loop.body.walk(into_classes=False) if n.k == "Call" and n.name in ("next", "nextElement", "nextToken") and dotted(n.target) == it]
                again = [n for n in loop.body.walk(into_classes=False) if n.k == "Call" and n.name in ("hasNext", "hasMoreElements", "hasMoreTokens") and dotted(n.target) == it]
                ways = [inside(n, "If", "Case", "Cond") for n in nexts]
                if len(nexts) > 1 and not again and (len(set(map(id, ways))) == 1 or None in ways and len([w for w in ways if w is None]) > 1):
                    hit(r, "COL-13", nexts[1], m, f"{it}.{nexts[1].name}() is called {len(nexts)} times in one round", [it])
    for loop in nodes(m, "ForEach"):
        box = dotted(loop.source) if loop.source.k in ("Name", "Field") else dotted(loop.source.target) if loop.source.k == "Call" and loop.source.name in ("keySet", "values", "entrySet") else None
        if box:
            for n in loop.body.walk(into_classes=False):
                if n.k == "Call" and n.name in ("remove", "add", "put", "clear", "removeAll", "addAll", "removeIf") and dotted(n.target) == box:
                    block = next((b for b in ups(n) if b.k == "Block"), None)
                    after = [s for s in block.stmts if s.line >= n.line] if block else []
                    if not any(s.k in ("Break", "Return", "Throw") for s in after):
                        hit(r, "COL-03", n, m, f"{box}.{n.name}() inside its own loop", [box])
    for e in calls(m, "remove", "contains", "containsKey", "get", "indexOf", "containsValue"):
        t = getattr(e.target, "v", None).t if e.target is not None and getattr(e.target, "v", None) is not None else None
        if t is None or not t.args or not e.args or t.dims:
            continue
        el = t.args[0].short if e.name != "containsValue" else t.args[-1].short
        k = kind(e.args[0])
        box = {v: x for x, v in WRAP.items()}.get(k, k)
        if t.short in LISTS and e.name in ("contains", "indexOf") or t.short in MAPS and e.name in ("get", "containsKey", "remove", "containsValue") or t.short in ("Set", "HashSet", "TreeSet") and e.name == "remove":
            if final(el) and final(box) and el != box and k:
                hit(r, "COL-04", e, m, f"{t} is asked for {k} {show(e.args[0])}", [dotted(e.target) or ""])
        if t.short in LISTS and e.name == "remove" and el in ("Integer", "Long", "Short") and k in ("int", "short") and re.search(r"(?i)id|value|key|number|code", show(e.args[0])):
            hit(r, "COL-04", e, m, f"{show(e)} removes the element at this place, not this value", [dotted(e.target) or ""])
    fields = {f.name: f for f in c.fields}
    if ("public" in m.mods or "protected" in m.mods) and c.kind != "record":
        for s in nodes(m, "Return"):
            f = fields.get((dotted(s.value) or "").replace("this.", "")) if s.value is not None and s.value.k in ("Name", "Field") else None
            if f and "private" in f.mods and (f.type.dims or f.type.short in LISTS | MAPS | {"Date", "Calendar"}) and "static" not in m.mods and "enum" not in f.mods:
                if f.init is None or f.init.k != "Call" or f.init.name not in ("of", "unmodifiableList", "unmodifiableMap", "unmodifiableSet", "copyOf"):
                    hit(r, "COL-07", s, m, f"{f.name} is given out itself", [f.name], once=(c.full, "out"))
        for s in nodes(m, "Assign"):
            name = (dotted(s.left) or "").replace("this.", "")
            f = fields.get(name)
            if f and "private" in f.mods and s.right.k == "Name" and any(p.name == s.right.name for p in m.params) and (f.type.dims or f.type.short in ("Date", "Calendar")):
                hit(r, "COL-07", s, m, f"{name} keeps the caller's own object", [name])
    fixed = {}
    for s in nodes(m, "Local", "Assign"):
        for name, x in [(v.name, v.init) for v in s.vars] if s.k == "Local" else [(dotted(s.left), s.right)]:
            if x is not None and x.k == "Call" and (x.name == "asList" and show(x.target).endswith("Arrays") or x.name in ("of", "copyOf") and show(x.target) in ("List", "Set", "Map") or x.name in ("emptyList", "emptyMap", "unmodifiableList", "unmodifiableMap", "unmodifiableSet", "singletonList") or x.name == "toList" and not x.args and short(x) == "Stream"):
                fixed[name] = x
            elif name in fixed:
                fixed.pop(name)
    for e in calls(m, "add", "remove", "put", "clear", "addAll", "removeIf", "removeAll"):
        name = dotted(e.target) if e.target is not None else None
        if name in fixed and fixed[name].line < e.line:
            hit(r, "COL-10", e, m, f"{name} comes from {show(fixed[name])}", [name])
    for e in calls(m, "asList"):
        if len(e.args) == 1 and kind(e.args[0]) in ("int[]", "long[]", "double[]", "byte[]", "char[]", "float[]", "short[]", "boolean[]"):
            hit(r, "COL-11", e, m, f"{show(e)}: a list with one element, the array", [dotted(e.args[0]) or ""])


def streams(r, u, c, m, project):
    made = {}
    for s in nodes(m, "Local"):
        for v in s.vars:
            if v.init is not None and (v.type.short in ("Stream", "IntStream", "LongStream", "DoubleStream") or v.type.short == "var" and kind(v.init) == "Stream"):
                made[v.name] = v
    for name, v in made.items():
        uses = [e for e in calls(m) if e.target is not None and dotted(e.target) == name and e.line >= v.line and e.name not in ("close", "onClose")]
        again = [a for a in nodes(m, "Assign") if dotted(a.left) == name]
        if len(uses) > 1 and not again and not (inside(uses[0], "If") is not None and inside(uses[0], "If") is inside(uses[1], "If") and False):
            hit(r, "STM-01", uses[1], m, f"{name} was used up at line {uses[0].line}", [name])
    OPEN = ("lines", "list", "walk", "find", "newDirectoryStream")
    for e in calls(m, *OPEN):
        if show(e.target) in ("Files", "java.nio.file.Files") and not in_try_res(e) and not returned(e):
            hit(r, "STM-04", e, m, show(e))
    LAZY = {"filter", "map", "peek", "sorted", "distinct", "flatMap", "limit", "skip", "mapToInt", "mapToObj", "boxed", "parallel", "takeWhile", "dropWhile"}
    for s in nodes(m, "Expr"):
        e = s.e
        if e.k == "Call" and e.name in LAZY and chain_root(e) in ("stream", "parallelStream", "of", "lines"):
            hit(r, "STM-03", s, m, f"ends with {e.name}()")
    for e in calls(m):
        names = chain(e)
        if e.name in ("forEach", "map", "filter", "peek", "forEachOrdered") and e.args and e.args[0].k == "Lambda" and ("parallelStream" in names or "parallel" in names):
            for n in e.args[0].walk():
                own = {p.name for p in e.args[0].params} | {v.name for l in e.args[0].walk() if l.k == "Local" for v in l.vars}
                if n.k == "Call" and n.name in ("add", "put", "append", "remove") and n.target is not None and dotted(n.target) and dotted(n.target) not in own and kind(n.target) in PLAIN | {"List", "Map", "Set", "StringBuilder"} or n.k == "Assign" and n.left.k == "Field" or n.k == "Assign" and n.left.k in ("Index",):
                    hit(r, "STM-02", n, m, show(n.target if n.k == "Call" else n.left))
                    break
        if e.name == "toMap" and len(e.args) == 2 and short(e) in ("Collectors", ""):
            hit(r, "STM-05", e, m, show(e))
        if e.name in ("iterate", "generate") and short(e) in ("Stream", "IntStream", "LongStream", "DoubleStream") and not (e.name == "iterate" and len(e.args) == 3):
            top = e
            while top.up is not None and top.up.k == "Call" and top.up.target is top:
                top = top.up
            if not set(chain(top)) & {"limit", "takeWhile", "findFirst", "findAny", "anyMatch", "iterator"} and top.name not in ("generate", "iterate"):
                hit(r, "STM-06", e, m, show(top))
        if e.name in ("forEach", "map", "filter") and e.args and e.args[0].k == "Lambda":
            root = e
            while root.target is not None and root.target.k == "Call":
                root = root.target
            box = dotted(root.target)
            if box and kind(root.target) in LISTS | MAPS | {"ArrayList"}:
                n = next((x for x in e.args[0].walk() if x.k == "Call" and x.name in ("add", "remove", "put", "clear") and dotted(x.target) == box), None)
                if n is not None:
                    hit(r, "STM-07", n, m, f"{box} changes while it is read", [box])
        if e.name in ("peek", "map") and e.args and e.args[0].k == "Lambda" and short(e) in ("Stream", "IntStream") and e.up is not None and e.up.k == "Call" and e.up.name in ("count", "findFirst", "anyMatch", "findAny"):
            if any(x.k == "Call" and x.name in ("add", "put", "save", "write", "send", "set", "update", "setValue") or x.k == "Assign" for x in e.args[0].walk()):
                hit(r, "STM-08", e, m, f"{e.name}() before {e.up.name}()")


def chain(e):
    out = []
    while e is not None and e.k == "Call":
        out.append(e.name)
        e = e.target
    return out


def chain_root(e):
    return chain(e)[-1]


def in_try_res(e):
    t = inside(e, "Try")
    while t is not None:
        if any(any(x is e for x in s.walk()) for s in t.res):
            return True
        t = inside(t, "Try")
    return False


def klass(r, u, c, project):
    names = {}
    for m in c.methods:
        names.setdefault(m.name, []).append(m)
    eq = next((m for m in names.get("equals", ()) if len(m.params) == 1), None)
    hc = next((m for m in names.get("hashCode", ()) if not m.params), None)
    whole = eq is not None and eq.params[0].type.short == "Object"
    if c.kind in ("class", "enum") and not c.local:
        if whole and hc is None and "abstract" not in eq.mods:
            hit(r, "EQL-03", eq.line, eq, "equals() without hashCode()")
        elif hc is not None and eq is None and not any(project.look(s.name, u) for s in c.extends):
            hit(r, "EQL-03", hc.line, hc, "hashCode() without equals()")
    for m in names.get("equals", ()):
        if len(m.params) == 1 and m.params[0].type.short != "Object" and m.params[0].type.name not in PRIMITIVE and "static" not in m.mods and not any(x.params and x.params[0].type.short == "Object" for x in names["equals"]):
            hit(r, "EQL-04", m.line, m, f"equals({m.params[0].type})")
    if whole and eq.body is not None:
        p = eq.params[0].name
        src = body_text(eq)
        if re.search(rf"\(\s*[\w.<>?]+\s*\)\s*{p}\b", src) and not re.search(rf"\b{p}\s+instanceof\b|getClass\(\)|{p}\s*==\s*null|null\s*==\s*{p}", src):
            hit(r, "EQL-12", eq.line, eq, f"{p} is cast without a check")
    if hc is not None and hc.body is not None:
        used = {n.name for n in hc.body.walk() if n.k in ("Name", "Field")}
        for f in c.fields:
            if f.name in used and not f.mods & {"final", "static"} and any(x.name == "set" + f.name[:1].upper() + f.name[1:] for x in c.methods) and re.search(r"(Set|Map)\s*<\s*" + re.escape(c.name) + r"\b", "\n".join(v.source for v in project.units if v is u or c.name in v.source)):
                hit(r, "EQL-08", hc.line, hc, f"{f.name} has a setter, and objects are kept in a set or map", [f.name])
    # constructors
    for m in names.get("<init>", ()):
        if m.body is None or "final" in c.mods or c.kind != "class":
            continue
        for e in m.body.walk(into_classes=False, into_lambdas=False):
            if e.k == "Call" and (e.target is None or e.target.k == "This") and e.name not in ("this", "super"):
                x = next((y for y in names.get(e.name, ()) if len(y.params) == len(e.args)), None)
                if x is not None and not x.mods & {"private", "final", "static"} and (project.children.get(c.name) or "abstract" in x.mods or "public" in c.mods and x.mods & {"protected", "public"} and "abstract" in c.mods):
                    hit(r, "CLS-02", e, m, f"{e.name}() can be replaced", [e.name])
            if e.k == "Call" and e.name in ("start", "addListener", "register", "subscribe", "addObserver", "submit", "execute", "schedule", "setListener", "addActionListener", "addPropertyChangeListener") and (any(a.k == "This" or a.k == "Ref" and a.target is not None and a.target.k == "This" for a in e.args) or e.name == "start" and e.target is not None and e.target.k == "New" and any(a.k == "This" for a in e.target.args) or e.name == "start" and e.target is None):
                hit(r, "CLS-03", e, m, show(e))
        throws = [n for n in m.body.walk(into_classes=False) if n.k == "Throw"]
        if throws and "public" in c.mods | m.mods and re.search(r"(?i)permission|secur|auth|licen|access|credential", body_text(m)) and "private" not in m.mods:
            hit(r, "CLS-16", throws[0], m, "the class can be extended")
    cl = next((m for m in names.get("clone", ()) if not m.params and m.body is not None), None)
    if cl is not None:
        src = body_text(cl)
        if "super.clone" not in src and "final" not in c.mods:
            hit(r, "CLS-04", cl.line, cl)
        else:
            deep = [f for f in c.fields if (f.type.dims or f.type.short in LISTS | MAPS | {"Date"} | PLAIN) and "static" not in f.mods and not re.search(rf"\b{f.name}\b", src)]
            if deep:
                hit(r, "CLS-05", cl.line, cl, ", ".join(f.name for f in deep[:4]) + " is shared", [f.name for f in deep])
    fin = next((m for m in names.get("finalize", ()) if not m.params and m.body is not None), None)
    if fin is not None:
        if "super.finalize" not in body_text(fin):
            hit(r, "CLS-06", fin.line, fin)
        hit(r, "CLS-07", fin.line, fin)
    for f in c.fields:
        if {"public", "static"} <= f.mods and "final" not in f.mods and c.kind in ("class", "enum"):
            r.hit("JAVA-CLS-08", f.line, None, f"{c.name}.{f.name}", [f.name])
        if {"public", "static", "final"} <= f.mods and "enum" not in f.mods and (f.type.dims and not (f.init is not None and f.init.k in ("NewArray", "ArrayInit") and not (getattr(f.init, "items", None) or getattr(getattr(f.init, "init", None), "items", None) or [const(x) for x in getattr(f.init, "sizes", [])] not in ([0], []))) or f.init is not None and f.init.k == "New" and f.type.short in LISTS | MAPS | {"Date", "GregorianCalendar", "StringBuilder", "StringBuffer", "BitSet", "Properties"}):
            r.hit("JAVA-COL-09", f.line, None, f"{c.name}.{f.name}", [f.name])
    # static fields that read others that are set later
    seen = set()
    later = {f.name: f for f in c.fields if "static" in f.mods}
    for f in c.fields:
        if "static" not in f.mods:
            continue
        if f.init is not None and "enum" not in f.mods and f.init.k not in ("Lambda", "Ref"):
            for n in f.init.walk(into_classes=False, into_lambdas=False):
                if n.k == "Name" and n.name in later and n.name not in seen and n.name != f.name:
                    g = later[n.name]
                    if not ("final" in g.mods and g.init is not None and g.init.k == "Lit"):
                        r.hit("JAVA-CLS-09", f.line, None, f"{f.name} needs {n.name}, which is set later", [f.name, n.name])
                elif n.k == "New" and n.type.short == c.name:
                    k = next((x for x in c.methods if x.name == "<init>" and len(x.params) == len(n.args) and x.body is not None), None)
                    if k is not None:
                        used = [x.name for x in k.body.walk() if x.k == "Name" and x.name in later and x.name not in seen and x.name != f.name]
                        used = [x for x in used if not ("final" in later[x].mods and later[x].init is not None and later[x].init.k == "Lit")]
                        if used:
                            r.hit("JAVA-CLS-09", f.line, None, f"the constructor needs {used[0]}, which is set later", [f.name, used[0]])
        seen.add(f.name)
    one = [f for f in c.fields if "static" in f.mods and f.type.short == c.name and "private" in f.mods | {"private" if "final" in f.mods else ""}]
    if one and any(m.name == "<init>" and "private" in m.mods for m in c.methods) and c.kind == "class" and any("static" in m.mods and m.ret is not None and m.ret.short == c.name for m in c.methods):
        if "Serializable" in {s.short for s in c.implements} and "readResolve" not in names or "Cloneable" in {s.short for s in c.implements} and "clone" not in names:
            r.hit("JAVA-CLS-15", c.line, None, c.name, [c.name])
    statics = {f.name for f in c.fields if "static" in f.mods and not f.mods & {"final", "volatile"} and "enum" not in f.mods}
    for m in c.methods:
        if m.body is None or "static" in m.mods or not statics:
            continue
        local = {p.name for p in m.params} | {v.name for l in nodes(m, "Local") for v in l.vars}
        for n in nodes(m, "Assign", "Unary"):
            t = n.left if n.k == "Assign" else n.e if n.op in ("++", "--") else None
            name = t.name if t is not None and t.k in ("Name", "Field") else None
            if name in statics and name not in local and not inside(n, "Sync") and "synchronized" not in m.mods and (t.k == "Name" or dotted(t.target) in (c.name, "this")):
                hit(r, "CLS-13", n, m, f"{c.name}.{name}", [name])
                break


def objects(r, u, c, m, project):
    src = body_text(m)
    local = {p.name for p in m.params} | {v.name for l in nodes(m, "Local") for v in l.vars}
    fields = {f.name for f in c.fields}
    for e in nodes(m, "Cast"):
        if e.type.name in PRIMITIVE and not e.type.dims or e.type.short in ("T", "E", "K", "V", "T[]", "R", "Object"):
            continue
        x = e.e
        k = kind(x)
        name = dotted(x)
        got = x.k == "Call" and x.name in ("getAttribute", "get", "readObject", "getSource", "next", "getObject", "lookup", "getParent", "take", "poll", "pop", "remove") or x.k == "Name" and any(p.name == x.name for p in m.params)
        if got and k in ("Object", "") and e.type.short not in ("String",) or got and k == "Object":
            if name and re.search(rf"\b{re.escape(name)}\s+instanceof\b|isInstance\s*\(\s*{re.escape(name)}|\b{re.escape(name)}\.getClass\(\)", src) or m.name in ("equals", "compareTo", "compare") or x.k == "Call" and x.name in ("getSource", "getParent", "readObject", "lookup"):
                continue
            if x.k == "Call" and x.name == "getAttribute" and not re.search(r"Http|Servlet|Session|Request|PageContext|Model", short(x)):
                continue
            if x.k == "Name" or x.k == "Call" and k == "Object":
                hit(r, "CLS-01", e, m, show(e), [name or ""], once=(c.full, "cast"))
    for e in calls(m, "finalize"):
        if e.target is None or e.target.k != "Super":
            hit(r, "CLS-06", e, m, "finalize() is called directly")
    for s in nodes(m, "Assign"):
        if s.op == "=" and same(s.left, s.right) and s.left.k in ("Name", "Field"):
            hit(r, "CLS-10", s, m, f"{show(s.left)} is set to itself", [dotted(s.left) or ""])
        elif s.op == "=" and s.left.k == "Field" and s.left.target.k == "This" and s.right.k == "Name" and s.left.name == s.right.name and s.right.name not in local and s.right.name in fields:
            hit(r, "CLS-10", s, m, f"{show(s.left)} is set to itself", [s.left.name])
    for l in nodes(m, "Local"):
        for v in l.vars:
            f = c.field(v.name)
            if f is not None and str(f.type) == str(v.type) and "final" not in f.mods and v.init is not None:
                reads = [n for n in m.body.walk() if n.k == "Name" and n.name == v.name and not (n.up is not None and n.up.k == "Assign" and n.up.left is n and n.up.op == "=")]
                own = any(n.k == "Field" and n.target.k == "This" and n.name == v.name for n in m.body.walk())
                if not reads and not own and any(re.search(rf"\b{v.name}\b", body_text(x)) for x in c.methods if x is not m and x.body is not None):
                    hit(r, "CLS-10", v.line, m, f"{v.name} is new here and never read; the field with this name keeps its old value", [v.name])
    for s in nodes(m, "Switch", "SwitchExpr"):
        cases = s.cases
        for a, b in zip(cases, cases[1:]):
            if a.arrow or not a.stmts or any(leaves(x) for x in a.stmts):
                continue
            gap = "\n".join(u.lines[a.line - 1:b.line])
            if not re.search(r"(?i)//.*(fall|through|no break)|/\*.*fall", gap) and not a.stmts[-1].k == "Switch":
                hit(r, "CLS-11", b, m, f"the case at line {a.line} has no break")
        if s.k == "Switch" and not any(x.default for x in cases) and cases and not any(x.arrow and l.k == "Pattern" for x in cases for l in x.labels):
            k = kind(s.sel)
            hit(r, "CLS-12", s, m, f"switch on {show(s.sel)}", [dotted(s.sel) or ""])
    for e in calls(m, "ordinal"):
        up = e.up
        while up is not None and up.k in ("Binary", "Cast"):
            up = up.up
        if up is not None and (up.k == "Call" and re.match(r"(?i)(set|put|write|send|store|save|append|add|print|format|bind|encode)", up.name) or up.k == "Return" or up.k == "Assign" and up.left.k in ("Field", "Index")):
            hit(r, "CLS-14", e, m, show(e))


MUST_CHECK = {"File": {"delete", "mkdir", "mkdirs", "renameTo", "createNewFile", "setReadable", "setWritable", "setExecutable", "setLastModified", "setReadOnly"}, "Lock": {"tryLock"}, "ReentrantLock": {"tryLock"}, "CountDownLatch": {"await"}, "Semaphore": {"tryAcquire"}, "ExecutorService": {"awaitTermination"}, "BlockingQueue": {"offer"}, "LinkedBlockingQueue": {"offer"}, "ArrayBlockingQueue": {"offer"},
              "Process": {"waitFor"}, "Signature": {"verify"}, "SharedPreferences.Editor": {"commit"}, "Editor": {"commit"}, "InputStream": {"skip"}, "RecordStore": set()}


def errors(r, u, c, m, project):
    for t in nodes(m, "Try"):
        for k in t.catches:
            names = {x.short for x in k.types}
            body = k.body.stmts
            line = "\n".join(u.lines[k.line - 1:k.body.end])
            empty = not body
            uses = any(n.k == "Name" and n.name == k.name for n in k.body.walk())
            throws = any(n.k == "Throw" for n in k.body.walk())
            if names & {"InterruptedException"} or names & {"Exception", "Throwable"} and any(n.k == "Call" and n.name in ("sleep", "wait", "join", "take", "await") for n in t.body.walk(into_classes=False, into_lambdas=False)) and "InterruptedException" not in {x.short for z in t.catches for x in z.types}:
                if not throws and not any(n.k == "Call" and n.name == "interrupt" for n in k.body.walk()) and not (leaves(k.body) and any(n.k in ("Return", "Break") for n in k.body.walk())):
                    hit(r, "EXC-07", k, m, "/".join(sorted(names)), [k.name])
            if empty and names != {"InterruptedException"} and not (k.name in ("ignored", "ignore", "expected", "_")):
                hit(r, "EXC-01", k, m, "/".join(sorted(names)), [k.name])
            elif body and len(body) == 1 and body[0].k in ("Empty", "Continue") or len(body) == 1 and body[0].k == "Return" and is_null(body[0].value) and not uses:
                hit(r, "EXC-01", k, m, "/".join(sorted(names)) + ": nobody hears of it", [k.name])
            if names & {"Exception", "Throwable", "RuntimeException"} and not throws:
                hit(r, "EXC-02", k, m, "/".join(sorted(names)), [k.name], once=(c.full, "catch all"))
            if "NullPointerException" in names:
                hit(r, "EXC-04", k, m, "", [k.name])
            if names & {"OutOfMemoryError", "StackOverflowError", "Error", "VirtualMachineError", "LinkageError", "ThreadDeath"} and not throws and not any(n.k == "Call" and n.name in ("exit", "halt") for n in k.body.walk()):
                hit(r, "EXC-08", k, m, "/".join(sorted(names)), [k.name])
            for n in k.body.walk(into_classes=False):
                if n.k == "Throw" and n.value is not None and n.value.k == "New" and not any(x.k == "Name" and x.name == k.name for a in n.value.args for x in a.walk()) and not re.search(rf"initCause\(\s*{k.name}|addSuppressed", line):
                    hit(r, "EXC-06", n, m, f"{k.name} is lost", [k.name])
            if names & {"SecurityException", "AccessControlException", "GeneralSecurityException", "SignatureException", "CertificateException", "AuthenticationException", "AccessDeniedException", "InvalidKeyException", "BadPaddingException", "AEADBadTagException", "JWTVerificationException", "JwtException", "LoginException", "AuthorizationException"} and not throws and not leaves(k.body) and not any(n.k == "Assign" for n in k.body.walk()):
                hit(r, "EXC-16", k, m, "/".join(sorted(names)), [k.name])
        if t.fin is not None:
            for n in t.fin.walk(into_classes=False, into_lambdas=False):
                if n.k == "Return" or n.k in ("Break", "Continue") and not any(x.k in ("For", "While", "Do", "ForEach", "Switch") and x.line > t.fin.line for x in ups(n)) or n.k == "Throw" and not inside_try(n, t.fin):
                    hit(r, "EXC-05", n, m, f"{n.k.lower()} in finally")
    broad = {t.short for t in m.throws} & {"Exception", "Throwable"}
    if broad and not (m.name == "main" and "static" in m.mods) and "Override" not in annos(m) and "Test" not in annos(m) and m.name not in ("call", "close", "finalize"):
        hit(r, "EXC-03", m.line, m, f"throws {broad.pop()}", once=(c.full, "throws"))
    for n in nodes(m, "Throw"):
        if n.value is not None and n.value.k == "New" and n.value.type.short in ("Exception", "Throwable", "RuntimeException", "Error"):
            hit(r, "EXC-03", n, m, show(n.value), once=(c.full, "throw"))
    for s in nodes(m, "Expr"):
        e = s.e
        if e.k == "New" and (e.type.short.endswith(("Exception", "Error"))) and not e.type.short.startswith("On"):
            hit(r, "EXC-15", s, m, show(e))
        if e.k == "Call":
            k = short(e)
            want = MUST_CHECK.get(k) or MUST_CHECK.get(japi.LIKE.get(k, ""), set())
            if e.name in want and not (e.name in ("await",) and not e.args or e.name == "waitFor" and not e.args and False):
                hit(r, "EXC-09" if k != "Signature" else "CRY-12", s, m, show(e), [dotted(e.target) or ""], once=(m.scope, e.name) if k != "Signature" else None)
    for s in nodes(m, "If"):
        x = s.cond.e if s.cond.k == "Unary" and s.cond.op == "!" else s.cond
        if x.k == "Call" and x.name in MUST_CHECK.get(short(x), ()) and s.other is None and not [y for y in stmts(s.then) if y.k != "Empty"]:
            hit(r, "EXC-09", s, m, f"{show(x)} is asked, and nothing follows", [dotted(x.target) or ""])
    for e in nodes(m, "Binary"):
        x, k = e.left, const(e.right)
        if x.k == "Call":
            if x.name in ("indexOf", "lastIndexOf") and e.op in ("==", "!=") and k == 0 and short(x) in ("String", "StringBuilder", "List"):
                hit(r, "EXC-10", e, m, f"{show(e)}: not found is -1")
            elif x.name == "read" and e.op in ("==", "!=", ">") and k == 0 and x.args and short(x) in ("InputStream", "FileInputStream", "BufferedInputStream", "Reader", "BufferedReader") and e.op != ">":
                hit(r, "EXC-10", e, m, f"{show(e)}: the end is -1")
            elif x.name in ("compareTo", "compare", "compareToIgnoreCase") and k in (1, -1) and e.op in ("==", "!="):
                hit(r, "EXC-10", e, m, f"{show(e)}: any positive or negative number is possible")
            elif x.name == "executeUpdate" and e.op in ("==", "<") and k == -1:
                hit(r, "EXC-10", e, m, f"{show(e)}: nothing changed is 0")
    for s in nodes(m, "Assert"):
        t = show(s.cond, 200)
        if any(n.k == "Assign" or n.k == "Call" and re.match(r"(remove|add|put|delete|next|close|set)", n.name) for n in s.cond.walk()) or re.search(r"(?i)auth|role|permission|admin|login|token|allowed", t) or any(taint(n) for n in s.cond.walk() if n.k in ("Name", "Call")) or "public" in m.mods and any(n.k == "Name" and any(p.name == n.name for p in m.params) for n in s.cond.walk()):
            hit(r, "EXC-11", s, m, t[:80])
        elif const(s.cond) is False:
            hit(r, "EXC-11", s, m, "with assertions off, the normal case, this does nothing")
    for e in calls(m, "exit", "halt"):
        if show(e.target) in ("System", "Runtime.getRuntime()", "runtime") and not (m.name == "main" and "static" in m.mods):
            hit(r, "EXC-12", e, m, show(e))
    if m.name not in ("<init>", "<clinit>") and "static" not in m.mods:
        tops = m.body.stmts
        fields = {f.name for f in c.fields if not f.mods & {"static", "final"}}
        sets = [(i, (dotted(s.e.left) or "").replace("this.", "")) for i, s in enumerate(tops) if s.k == "Expr" and s.e.k == "Assign" and (dotted(s.e.left) or "").replace("this.", "") in fields]
        for (i, a), (j, b) in zip(sets, sets[1:]):
            mid = [s for s in tops[i + 1:j] if s.k == "If" and s.other is None and stmts(s.then) and stmts(s.then)[0].k == "Throw"]
            if a != b and mid:
                hit(r, "EXC-13", mid[0], m, f"{a} is already changed, {b} is not", [a, b])
                break
    for e in calls(m, "submit", "schedule", "supplyAsync", "runAsync"):
        if e.up is not None and e.up.k == "Expr" and e.args and short(e) in ("ExecutorService", "ScheduledExecutorService", "CompletableFuture", "ThreadPoolExecutor"):
            a = e.args[0]
            if a.k == "Lambda" and not any(n.k == "Try" for n in a.walk()):
                hit(r, "EXC-14", e, m, show(e))
            elif a.k in ("Ref", "Name", "New") and not (a.k == "New" and a.body is not None and "catch" in "\n".join(u.lines[a.line - 1:a.end])):
                hit(r, "EXC-14", e, m, show(e))


def inside_try(n, stop):
    for x in ups(n):
        if x is stop:
            return False
        if x.k == "Try" and x.catches:
            return True
    return False
