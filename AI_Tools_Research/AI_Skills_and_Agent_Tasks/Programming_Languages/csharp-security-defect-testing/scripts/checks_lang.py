"""Checks on the language itself: null, numbers, time, text, equality, collections, LINQ, classes, events and exceptions."""
import re

from cslook import annos, assigned, body_text, broken_off, calls, caught, code_of, const, home, inside, is_null, kind, leaves, link, news, nodes, same, taint, ups, uses
from csmodel import T, PRIMITIVE, dotted, show
from flow import INTS

LISTS = {"List", "IList", "IEnumerable", "ICollection", "IReadOnlyList", "IReadOnlyCollection", "HashSet", "Dictionary", "IDictionary", "Queue", "Stack", "ArrayList", "Collection", "ObservableCollection", "IReadOnlyDictionary", "SortedDictionary"}
MAPS = {"Dictionary", "IDictionary", "SortedDictionary", "IReadOnlyDictionary", "SortedList"}
FLOATS = {"float", "double"}
LOCAL_NOW = re.compile(r"\bDateTime\.(Now|Today)\b|DateTimeOffset\.Now\b")
ORDINAL = re.compile(r"StringComparison\.|StringComparer\.|CultureInfo\.InvariantCulture|Ordinal")


def run(r, u, project):
    link(u)
    for c in u.all_types:
        klass(r, u, c, project)
        for m in c.methods:
            if m.body is not None:
                for part in (null, numbers, time, text, equality, collections, linq, objects, errors):
                    part(r, u, c, m, project)


def hit(r, rule, node, m, note="", names=(), once=None):
    r.hit("CS-" + rule, node if isinstance(node, int) else getattr(node, "at", None) or node.line, m, note, names, once=once)


def null(r, u, c, m, project):
    for e in nodes(m, "Binary"):
        if e.op not in ("&&", "||"):
            continue
        a, b = e.left, e.right
        x, bad = None, False
        if a.k == "Binary" and a.op in ("==", "!=") and (is_null(a.right) or is_null(a.left)):
            x = a.left if is_null(a.right) else a.right
            bad = a.op == "!=" and e.op == "||" or a.op == "==" and e.op == "&&"
        if bad and dotted(x) and any(n.k in ("Call", "Field", "Index") and dotted(n.a if n.k == "Index" else n.target) == dotted(x) and not getattr(n, "maybe", False) for n in b.walk()):
            hit(r, "NUL-05", e, m, show(e), [dotted(x)])
    for s in nodes(m, "If", "While"):
        for n in s.cond.walk():
            if n.k == "Binary" and n.op in ("&", "|") and any(x.k == "Binary" and x.op in ("==", "!=") and is_null(x.right) for x in (n.left, n.right)):
                hit(r, "NUL-05", n, m, f"{show(n)}: both sides always run")
    # used first, checked later, without a new value in between
    for n in nodes(m, "Binary"):
        if n.op not in ("==", "!=") or not (is_null(n.right) or is_null(n.left)):
            continue
        x = n.left if is_null(n.right) else n.right
        name = dotted(x)
        if not name or x.k not in ("Name", "Field"):
            continue
        block = next((b for b in ups(n) if b.k == "Block"), None)
        for st in block.stmts if block is not None else ():
            if st.line >= n.line or any(y is n for y in st.walk()):
                break
            if assigned(st, name):
                continue
            use = next((y for y in st.walk(into_lambdas=False) if y.k in ("Call", "Field") and y.target is not None and dotted(y.target) == name and not getattr(y, "maybe", False) and not guarded(y, name)), None)
            if use is not None and st.k in ("Expr", "Local", "Return") and not any(assigned(z, name) for z in block.stmts if st.line <= z.line < n.line):
                hit(r, "NUL-04", n, m, f"{name} is used at line {use.line} before this check", [name])
                break
    # checked in one place, used without a check in the next
    for s in nodes(m, "If"):
        x = s.cond
        while x.k == "Binary" and x.op == "&&" and s.other is None:      # p != null && more
            x = x.left if x.left.k == "Binary" and (x.left.op == "&&" or is_null(x.left.right) and x.left.op == "!=") else x.right
        if x.k != "Binary" or x.op not in ("==", "!=") or not (is_null(x.right) or is_null(x.left)) or s.up is None or s.up.k != "Block":
            continue
        name = dotted(x.left if is_null(x.right) else x.right)
        if not name or x.op == "==" and (leaves(s.then) or assigned(s.then, name) or calls_out(s.then, name)) or x.op == "!=" and s.other is not None and (leaves(s.other) or assigned(s.other, name)):
            continue
        for st in s.up.stmts[next(i for i, y in enumerate(s.up.stmts) if y is s) + 1:]:
            use = next((y for y in st.walk(into_lambdas=False) if y.k in ("Call", "Field") and y.target is not None and dotted(y.target) == name and not getattr(y, "maybe", False) and not getattr(y.target, "bang", False) and not guarded(y, name)), None)
            if use is not None and not caught(use, "NullReferenceException"):
                hit(r, "NUL-03", use, m, f"{name} was compared with null at line {s.line}", [name])
                break
            if assigned(st, name) or leaves(st) or st.k == "If" and leaves(st.then) and name in show(st.cond):
                break
    if m.ret is not None and m.outer is None:
        for s in nodes(m, "Return"):
            if inside(s, "Lambda") or not is_null(s.value) and not (s.value is not None and s.value.k == "Cond" and (is_null(s.value.then) or is_null(s.value.other))):
                continue
            t = m.ret.args[0] if m.ret.short in ("Task", "ValueTask") and m.ret.args else m.ret
            if (t.dims or t.short in LISTS) and not t.opt:
                hit(r, "NUL-09", s, m, f"{m.name} returns null")
    for n in m.body.walk(into_classes=False):               # the result of ?. where null is not allowed
        x = n.e if n.k == "Await" else n.source if n.k == "ForEach" else n.lock if n.k == "Sync" else None
        if x is not None and broken_off(x):
            hit(r, "NUL-10", n, m, f"{n.k.lower().replace('sync', 'lock')} {show(x)}")
    # warnings that were silenced
    for n in m.body.walk(into_classes=False):
        if getattr(n, "bang", False) and n.k != "Lit" and (taint(n) or getattr(n, "v", None) is not None and n.v.null in ("yes", "maybe", "as") or n.k == "Call" and n.name.endswith("OrDefault")) and not (n.k == "Call" and re.match(r"Get(Method|Property|Field|Constructor|GetMethod|SetMethod|Type|Event|ElementType)$", n.name)):
            hit(r, "NUL-11", n, m, f"{show(n)}!", once=("bang", c.full))
    # events
    for e in nodes(m, "Call"):
        name = e.name if e.target is None else e.target.name if e.name == "Invoke" and e.target is not None and e.target.k in ("Name", "Field") and not getattr(e, "maybe", False) else None
        f = project.field(c, name)[1] if name and "." not in name else None
        if f is not None and f.what == "event" and f.init is None and (e.target is None or dotted(e.target) in (name, "this." + name)):
            if not guarded(e, name) and not any(s.k == "If" and re.search(rf"\b{name}\b", show(s.cond)) for s in ups(e)) and not re.search(rf"if\s*\([^)]*\b{name}\s*==\s*null", body_text(m)):
                hit(r, "NUL-12", e, m, name, [name])


def calls_out(s, name):
    """Can a method of the class have set it?"""
    return "." not in name and any(n.k == "Call" and (n.target is None or n.target.k == "This") for n in s.walk()) and any(True for _ in s.walk()) and name[:1] in "_mABCDEFGHIJKLMNOPQRSTUVWXYZ"


def guarded(node, name):
    """Is this use behind a check of its own?"""
    low = node
    for x in ups(node):
        cond = x.cond if x.k in ("If", "Cond", "While", "For") else x.left if x.k == "Binary" and x.op in ("&&", "||") else None
        if cond is not None and not any(y is node for y in cond.walk()) and name in {dotted(y) for y in cond.walk() if y.k in ("Name", "Field")} | {dotted(getattr(y, "target", None)) for y in cond.walk() if y.k in ("Call", "Field")}:
            return True
        if x.k == "Block":
            for s in x.stmts:
                if s is low:
                    break
                if s.k == "If" and leaves(s.then) and name in {dotted(y) for y in s.cond.walk() if y.k in ("Name", "Field")}:
                    return True
        low = x
    return False


def numbers(r, u, c, m, project):
    for e in nodes(m, "Binary"):
        a, b = e.left, e.right
        if e.op in ("==", "!=") and (kind(a) in FLOATS or kind(b) in FLOATS):
            x, y = const(a), const(b)
            if "NaN" in show(a).split(".") or "NaN" in show(b).split("."):
                hit(r, "NUM-08", e, m, show(e))
            elif not (x == 0 or y == 0 or a.k == "Lit" and float(a.value or 0).is_integer() or b.k == "Lit" and float(b.value or 0).is_integer()) and not same(a, b) and not re.search(r"Infinity|M(ax|in)Value", show(e)):
                hit(r, "NUM-07", e, m, show(e))
        elif e.op in ("<", ">", "<=", ">=") and "NaN" in show(e).replace(".", " ").split():
            hit(r, "NUM-08", e, m, show(e))
        if e.op in ("<<", ">>", ">>>") and isinstance(const(b), int):
            size = 64 if kind(a) in ("long", "ulong") else 32 if kind(a) in INTS else 0
            if size and const(b) >= size:
                hit(r, "NUM-13", e, m, f"{show(e)}: {kind(a)} has {size} bits")
        if e.op in ("&&", "||", "&", "|", "+", "-", "<<", ">>", "??", "==", "!="):
            mixed = next((x for x in (a, b) if x.k == "Binary" and not getattr(x, "paren", False) and ((e.op == "||" and x.op == "&&" and False) or e.op in ("<<", ">>") and x.op in "+-" or e.op in ("&", "|") and x.op in ("==", "!=") and kind(x) and False)), None)
            if e.op == "??" and b.k == "Binary" and b.op in ("+", "-", "*") and not getattr(b, "paren", False) or e.op in ("+", "-") and False:
                mixed = b
            if mixed is not None:
                hit(r, "NUM-14", e, m, show(e))
        if e.op == "+" and kind(e) == "string" and b.k == "Cond" and not getattr(b, "paren", False) and False:
            hit(r, "NUM-14", e, m, show(e))
    for e in nodes(m, "Cond"):
        x = e.cond
        if x.k == "Binary" and x.op in ("+", "-") and not getattr(x, "paren", False):
            hit(r, "NUM-14", e, m, show(x) + " ? ...")
        if x.k == "Binary" and x.op in ("==", "!=", ">", "<") and x.left.k == "Binary" and x.left.op == "+" and kind(x.left) == "string" and not getattr(x.left, "paren", False):
            hit(r, "NUM-14", e, m, show(x) + " ? ...")
    for s in nodes(m, "Assign"):
        if s.op == "=" and s.right.k == "Unary" and s.right.op in ("++", "--") and s.right.post and same(s.left, s.right.e):
            hit(r, "NUM-15", s, m, show(s), [dotted(s.left) or ""])
    for e in calls(m, "Round", "ToInt32", "ToInt16", "ToInt64"):
        cls = getattr(e, "short", "")
        if cls == "Convert" and e.args and kind(e.args[0]) in FLOATS | {"decimal"} and e.name.startswith("ToInt") and const(e.args[0]) is None and not (e.args[0].k == "Call" and e.args[0].name in ("Round", "Floor", "Ceiling", "Truncate")):
            hit(r, "NUM-11", e, m, show(e))
        elif cls == "Math" and e.name == "Round" and not re.search(r"MidpointRounding|\d+\s*,\s*[A-Z]", show(e)) and "MidpointRounding" not in " ".join(show(a) for a in e.args) and re.search(r"(?i)price|invoice|amount|total|bill|energy|kwh|volume|dose|recipe|batch|quantity|weight", show(e) + m.name + " ".join(show(x.left) if x.k == "Assign" else "" for x in list(ups(e))[:2])):
            hit(r, "NUM-11", e, m, show(e))
    for s in nodes(m, "Cast"):
        if s.type.name == "float" and not s.type.dims and kind(s.e) in ("int", "long", "uint", "ulong", "decimal") and const(s.e) is None and re.search(r"(?i)total|count|counter|energy|serial|ticks|time|id\b|kwh|volume|position", show(s.e)):
            hit(r, "NUM-12", s, m, show(s))
        if s.type.name in ("byte", "uint", "ushort", "ulong") and kind(s.e) in ("sbyte", "short", "int", "long") and isinstance(const(s.e), int) and const(s.e) < 0 and not inside(s, "Checked"):
            hit(r, "NUM-16", s, m, show(s))
        if s.type.name in ("int", "uint", "long", "short") and kind(s.e) == "sbyte" and const(s.e) is None:
            hit(r, "NUM-16", s, m, f"{show(s)}: values above 127 come out negative")
    for n in [n for n in m.body.walk(into_classes=False) if getattr(n, "mode", None) == "unchecked"]:
        inner = [x for x in n.walk() if x.k == "Binary" and x.op in ("+", "-", "*") and kind(x) in INTS]
        if any(taint(x) for x in inner) and "GetHashCode" not in m.name and not re.search(r"(?i)hash|crc|checksum|random", m.name):
            hit(r, "NUM-18", n, m, show(next(x for x in inner if taint(x))))
    for e in calls(m, "TryParse", "TryParseExact"):
        if e.up is not None and e.up.k == "Expr" and len(e.args) > 1:
            x = e.args[-1]
            name = dotted(x.e) if x.k == "RefArg" and x.e.k != "Decl" else x.e.name if x.k == "RefArg" else ""
            if name and name != "_" and len(re.findall(rf"\b{re.escape(name)}\b", "\n".join(body_text(m).split("\n")[e.line - m.line:]))) > 1:
                hit(r, "NUM-19", e, m, show(e), [name])
    for s in nodes(m, "For"):
        for i in s.init:
            if i.k == "Local" and i.vars and i.vars[0].type.name in FLOATS | {"decimal"} and i.vars[0].type.name != "decimal":
                hit(r, "NUM-20", s, m, f"{i.vars[0].name} is {i.vars[0].type}", [i.vars[0].name])
    # a number from text that goes into a limit, setpoint or money
    for s in nodes(m, "Local", "Assign"):
        x = s.vars[0].init if s.k == "Local" and s.vars else s.right if s.k == "Assign" else None
        name = s.vars[0].name if s.k == "Local" and s.vars else dotted(s.left) if s.k == "Assign" else ""
        if x is not None and x.k == "Call" and x.name in ("Parse", "ToDouble", "ToSingle") and getattr(x, "short", "") in ("double", "float", "Convert") and name and x.args and const(x.args[0]) is None:
            src = body_text(m)
            if re.search(r"(?i)limit|set_?point|max|min|threshold|target|sp\b|price|amount|dose|speed|pressure|temperature|level", name + show(x.args[0])) and not re.search(rf"Is(Finite|NaN)\s*\(\s*{re.escape(name)}|\b{re.escape(name)}\s*(>=?|<=?)\s*[\w.]+\s*&&\s*{re.escape(name)}\s*(>=?|<=?)|Clamp\s*\(\s*{re.escape(name)}|\b{re.escape(name)} is\b", src):
                hit(r, "NUM-09", s, m, show(x), [name])


def is_time(e):
    return kind(e) in ("DateTime", "DateTimeOffset") or re.search(r"\bDateTime\.(Now|UtcNow)", show(e, 200)) is not None


def zone(e, m, depth=0):
    """'utc', 'local' or ''"""
    s = show(e, 200)
    if re.search(r"UtcNow|ToUniversalTime|Utc$", s):
        return "utc"
    if re.search(r"DateTime\.(Now|Today)|ToLocalTime", s):
        return "local"
    name = dotted(e)
    if name and depth < 2:
        if re.search(r"(?i)utc", name):
            return "utc"
        got = {zone(x, m, depth + 1) for s2 in nodes(m, "Local", "Assign") for x in ([v.init for v in s2.vars if v.name == name] if s2.k == "Local" else [s2.right] if dotted(s2.left) == name else []) if x is not None}
        got.discard("")
        if len(got) == 1:
            return got.pop()
    return ""


def time(r, u, c, m, project):
    src = body_text(m)
    for e in nodes(m, "Binary"):
        if e.op in ("-", "<", ">", "<=", ">=", "==", "!=") and is_time(e.left) and (is_time(e.right) or kind(e.right) in ("DateTime", "DateTimeOffset")):
            za, zb = zone(e.left, m), zone(e.right, m)
            if za and zb and za != zb:
                hit(r, "TIM-06", e, m, f"{show(e)}: {za} and {zb}")
                continue
            now = [x for x in (e.left, e.right) if re.search(r"DateTime(Offset)?\.(Now|UtcNow)", show(x, 200))]
            if not now or any(re.search(r"(?i)birth|expir|valid|date(?!time)|cert|license|schedul|shift|midnight|today|history|file|created|modified|age\b", show(x, 200)) for x in (e.left, e.right)):
                continue
            wait = inside(e, "While", "Do") is not None or re.search(r"(?i)timeout|timespan|elapsed|wait|deadline|watchdog|heartbeat|retry", show(e.up, 200) + show(e, 200) + m.name + " ".join(show(x) for x in list(ups(e))[:3] if x.k in ("Binary", "Field")))
            if e.op == "-" and inside(e, "While", "Do") is None and not (e.up is not None and any(x.k == "Binary" and x.op in ("<", ">", "<=", ">=") for x in list(ups(e))[:3])):
                hit(r, "TIM-01", e, m, show(e))
            elif wait or e.op == "-":
                hit(r, "TIM-02", e, m, show(e))
    for e in nodes(m, "Binary"):
        if e.op in ("<", ">", "<=", ">=") and re.search(r"Environment\.TickCount\b(?!64)", show(e, 200)) and not any(x.k == "Binary" and x.op == "-" for x in e.walk()):
            hit(r, "TIM-03", e, m, show(e))
    for e in calls(m, "Parse", "ToDateTime", "TryParse", "ParseExact", "TryParseExact"):
        k = getattr(e, "short", "")
        if (k in ("DateTime", "DateTimeOffset", "DateOnly") or e.name == "ToDateTime" and k == "Convert" and kind(e.args[0] if e.args else None) == "string") and not re.search(r"CultureInfo|Invariant|provider|culture|format", " ".join(show(a, 200) for a in e.args)) and not (e.args and isinstance(const(e.args[0]), str)):
            if e.name in ("ParseExact", "TryParseExact"):
                continue
            hit(r, "TIM-04", e, m, show(e))
    for e in calls(m, "ToString", "ToShortDateString", "ToLongDateString", "ToShortTimeString", "ToLongTimeString"):
        if kind(e.target) in ("DateTime", "DateTimeOffset") and to_data(e, m, src):
            f = const(e.args[0]) if e.args else None
            if len(e.args) < 2 and not (isinstance(f, str) and f in ("o", "O", "s", "u", "r", "R")) and not (isinstance(f, str) and re.fullmatch(r"[yMdHmsfF_\-T'Z.]+", f)) and not (e.args and re.search(r"Culture", show(e.args[0]))):
                hit(r, "TIM-05", e, m, show(e))
    for e in nodes(m, "Field"):
        if e.name in ("Seconds", "Milliseconds", "Minutes", "Hours") and kind(e.target) == "TimeSpan" and (any(x.k == "Binary" and x.op in ("<", ">", "<=", ">=", "*") for x in list(ups(e))[:2]) or e.up is not None and e.up.k in ("Return", "Assign") or e.up is not None and e.up.k == "Call" and e.up.name in ("Sleep", "Delay")):
            hit(r, "TIM-07", e, m, show(e))
    for s in nodes(m, "Expr"):
        if s.e.k == "Call" and s.e.name.startswith(("Add", "Subtract", "To")) and kind(s.e.target) in ("DateTime", "DateTimeOffset", "TimeSpan"):
            hit(r, "TIM-08", s, m, show(s.e), [dotted(s.e.target) or ""])
    for e in news(m, "DateTime", "DateOnly"):
        parts = [show(a, 200) for a in e.args[:3]]
        if len(parts) == 3 and re.search(r"\.Year\s*[+-]", parts[0]) and re.search(r"\.Month", parts[1]) or len(parts) == 3 and re.search(r"\.Month\s*[+-]", parts[1]):
            hit(r, "TIM-09", e, m, show(e))
    for x in m.body.walk(into_classes=False):
        f = None
        if x.k == "Call" and x.name in ("ToString", "ParseExact", "TryParseExact"):
            f = next((const(a) for a in x.args if isinstance(const(a), str) and re.search(r"[yMdHhms]{2}", const(a))), None)
            if x.name == "ToString" and kind(x.target) not in ("DateTime", "DateTimeOffset", "TimeOnly", ""):
                f = None
        elif getattr(x, "format", "") and kind(x) in ("DateTime", "DateTimeOffset"):
            f = x.format
        if isinstance(f, str) and re.search(r"y|d", f) or isinstance(f, str) and re.search(r"m", f) and re.search(r"[yMdHhms:]{4}", f):
            if re.search(r"(?<![h\\])hh?(?!h)", f) and "t" not in f.replace("\\t", "") or re.search(r"yy+\W?mm\W?dd|dd\W?mm\W?yy", f) or re.search(r"[Hh]{1,2}\W?MM(\W?ss)", f):
                hit(r, "TIM-10", x, m, f)


def to_data(e, m, src):
    """Does this text go into a file, database, message or file name, and not to a screen?"""
    for x in list(ups(e))[:6]:
        if x.k == "Call" and re.search(r"^(Write|Append|Send|Publish|Execute|Add(WithValue)?$|Insert|Combine|Post|Put|Set)", x.name) and not re.search(r"(?i)console|label|text\b|screen", show(x.target, 200) if x.target is not None else ""):
            return True
        if x.k == "Assign" and re.search(r"(?i)sql|query|path|file|csv|json|xml|line|payload|message|CommandText|url|key", show(x.left)):
            return True
        if x.k == "Local":
            return any(re.search(r"(?i)sql|query|path|file|csv|json|xml|line|payload|message|url|key|row", v.name) for v in x.vars)
        if x.k == "New" and re.search(r"Parameter$|StringContent", x.type.short):
            return True
    return False


SECURITY = re.compile(r"(?i)path|url|uri|host|file|role|user|login|admin|token|allow|origin|scheme|extension|domain|folder|dir")


def text(r, u, c, m, project):
    src = body_text(m)
    for e in nodes(m, "Binary", "Call"):
        parts = (e.left, e.right) if e.k == "Binary" and e.op in ("==", "!=") else (e.target, e.args[0]) if e.k == "Call" and e.name in ("Equals", "Contains", "StartsWith") and e.args and e.target is not None else ()
        for x in parts:
            if x is not None and x.k == "Call" and x.name in ("ToUpper", "ToLower") and not x.args:
                hit(r, "TXT-01", e, m, show(e))
                break
    for e in calls(m, "ToString", "Parse", "ToDouble", "ToSingle", "ToDecimal", "TryParse"):
        k = getattr(e, "short", "")
        if e.name == "ToString":
            bad = kind(e.target) in FLOATS | {"decimal"} and not any(re.search(r"Culture|provider|NumberFormat", show(a, 200)) for a in e.args) and to_data(e, m, src)
        else:
            bad = (k in FLOATS | {"decimal"} or k == "Convert" and kind(e.args[0] if e.args else None) == "string") and not any(re.search(r"(?i)Culture|provider|NumberFormat|Number\w*Info", show(a, 200)) for a in e.args) and not (e.args and isinstance(const(e.args[0]), str))
        if bad:
            hit(r, "TXT-02", e, m, show(e))
    for e in nodes(m, "Interp"):
        if any(kind(p) in FLOATS | {"decimal"} for p in e.parts) and to_data(e, m, src) and not re.search(r"Invariant", src):
            hit(r, "TXT-02", e, m, show(e))
    for s in nodes(m, "Expr"):
        if s.e.k == "Call" and s.e.name in ("Replace", "Trim", "TrimStart", "TrimEnd", "ToUpper", "ToLower", "Substring", "Insert", "Remove", "PadLeft", "PadRight", "ToUpperInvariant", "ToLowerInvariant", "Concat", "Normalize") and kind(s.e.target) == "string":
            hit(r, "TXT-03", s, m, show(s.e), [dotted(s.e.target) or ""])
    for e in calls(m, "Format", "AppendFormat", "WriteLine", "Write", "LogInformation", "LogWarning", "LogError", "LogDebug", "LogCritical", "LogTrace", "InfoFormat", "ErrorFormat"):
        args = e.args[1:] if e.args and re.search(r"Culture|provider|^ex$|exception", show(e.args[0])) else e.args
        f = const(args[0]) if args else None
        if not isinstance(f, str) or "{" not in f or len(args) == 2 and (kind(args[1]).endswith("[]") or args[1].k in ("NewArray", "ArrayInit")) or args and args[0].k == "Interp":
            continue
        if e.name.startswith("Log"):
            n = len(re.findall(r"(?<!\{)\{[^{}]+\}", f.replace("{{", "").replace("}}", "")))
            if n and n != len(args) - 1 and len(args) > 1 or n and len(args) == 1:
                hit(r, "TXT-05", e, m, f"{n} places and {len(args) - 1} values")
        elif len(args) > 1 or e.name in ("Format", "AppendFormat"):
            places = [int(x) for x in re.findall(r"(?<!\{)(?:\{\{)*\{(\d+)", f)]
            if places and max(places) >= len(args) - 1:
                hit(r, "TXT-05", e, m, f"{{{max(places)}}} and {len(args) - 1} values")
    pattern_checks(r, u, c, m, src)
    for e in calls(m, "GetBytes", "GetString"):
        t = show(e.target, 200) if e.target is not None else ""
        if re.search(r"Encoding\.(ASCII|Default|UTF7)$", t) and (e.name == "GetString" or e.args and const(e.args[0]) is None) and not re.search(r"(?i)base64|hex|modbus|ascii", m.name + c.name):
            hit(r, "TXT-10", e, m, show(e))
    for e in nodes(m, "Assign"):
        if e.op == "+=" and kind(e.left) == "string" and e.left.k in ("Name", "Field"):
            loop = inside(e, "For", "ForEach", "While", "Do")
            if loop is not None and inside(e, "Lambda") is None and not any(n.k == "Local" and any(v.name == dotted(e.left) for v in n.vars) for n in loop.body.walk()) and not any(n.k == "Assign" and n.op == "=" and dotted(n.left) == dotted(e.left) for n in loop.body.walk()):
                hit(r, "TXT-13", e, m, show(e), [dotted(e.left) or ""], once=("+=", m.name, dotted(e.left)))
    for e in calls(m, "StartsWith", "EndsWith", "IndexOf", "Compare", "LastIndexOf"):
        t = e.target
        args = e.args[:2] if e.name == "Compare" else e.args[:1] + ([t] if t is not None else [])
        if (getattr(e, "short", "") == "string" or kind(t) == "string") and e.args and kind(e.args[0]) != "char" and not any(ORDINAL.search(show(a, 200)) for a in e.args) and (e.name != "IndexOf" or len(e.args) == 1):
            if "StringComparison" not in show(e, 400) and any(SECURITY.search(show(a, 200)) for a in args) and any(x.k in ("If", "Cond", "Return", "While") or x.k == "Binary" and x.op in ("&&", "||", "==", ">", "<", ">=", "!=") or x.k == "Unary" for x in list(ups(e))[:4]):
                hit(r, "TXT-14", e, m, show(e))
    for e in calls(m, "IndexOf", "LastIndexOf"):
        if kind(e.target) != "string" and getattr(e, "short", "") != "string":
            continue
        up = e.up
        while up is not None and up.k == "Binary" and up.op in ("+", "-"):
            up = up.up
        if up is not None and (up.k == "Call" and up.name in ("Substring", "Remove", "Insert") or up.k == "Index"):
            if not (e.up.k == "Binary" and e.up.op == "+" and const(e.up.right) == 1 and False):
                hit(r, "TXT-12", e, m, show(up))
        elif up is not None and up.k == "Local":
            for v in up.vars:
                if v.init is not None and any(x is e for x in v.init.walk()) and re.search(rf"(Substring|Remove|Insert)\([^;]*\b{re.escape(v.name)}\b|\[[^\]]*\b{re.escape(v.name)}\b", src) and not re.search(rf"\b{re.escape(v.name)}\s*(<|>|==|!=|>=|<=)|(<|>|==|!=|>=|<=)\s*{re.escape(v.name)}\b", src):
                    hit(r, "TXT-12", e, m, f"{v.name} can be -1", [v.name])
    # changed after the check
    ss = [s for b in nodes(m, "Block") for s in b.stmts] if nodes(m, "If") else []
    for i, s in enumerate(ss):
        if s.k == "If" and leaves(s.then):
            for x in s.cond.walk():
                if x.k == "Call" and x.name in ("Contains", "StartsWith", "IsMatch", "Equals", "IndexOf") and SECURITY.search(show(x, 200)):
                    name = dotted(x.args[0]) if x.name == "IsMatch" and x.args else dotted(x.target)
                    late = next((y for z in ss[i + 1:i + 6] for y in z.walk() if y.k == "Assign" and dotted(y.left) == name and y.right.k == "Call" and y.right.name in ("Trim", "Normalize", "UrlDecode", "HtmlDecode", "UnescapeDataString", "Replace", "GetFullPath0")), None) if name else None
                    if late is not None:
                        hit(r, "TXT-15", late, m, f"{name} was checked at line {x.line}", [name])
                        break


REPEAT = re.compile(r"\((?:\?:|\?<\w+>)?[^()]*[*+]\)?[^()]*\)[*+]|\((?:\?:)?(?:[^()|]*\|)+[^()]*\)[*+]|\\s\*\\s\*|\.\*\.\*|(\\[wds]|\[[^\]]+\])[+*]\1[+*]")


def pattern_checks(r, u, c, m, src):
    for e in [x for x in nodes(m, "Call") if getattr(x, "short", "") == "Regex" or kind(x.target) == "Regex"] + news(m, "Regex"):
        static = e.k == "Call" and getattr(e, "is_static", False)
        i = 0 if e.k == "New" else 1
        if e.k == "Call" and not static:
            pat, whole = getattr(getattr(e.target, "v", None), "const", None), show(e.target, 200)
            pat = pat if isinstance(pat, str) else None
        else:
            if len(e.args) <= i:
                continue
            pat, whole = const(e.args[i]), " ".join(show(a, 200) for a in e.args)
        if not isinstance(pat, str):
            continue
        timed = re.search(r"NonBacktracking|TimeSpan|Timeout", whole) or "REGEX_DEFAULT_MATCH_TIMEOUT" in code_of(u)
        if REPEAT.search(pat) and not timed and evil(pat) and (e.k == "New" or static):
            hit(r, "TXT-06", e, m, pat[:80])
        if e.k == "Call" and e.name == "IsMatch" and checks(e, m):
            if not (pat.startswith(("^", "\\A", "(?i)^", "\\G")) and pat.endswith(("$", "\\z", "\\Z"))):
                if not re.search(r"^\[\^|^\\W|^[^\w\\\[(^]", pat) and re.search(r"[+*{]|\\d", pat) and not negative(e):
                    hit(r, "TXT-08", e, m, pat[:80])
            elif pat.endswith("$") and (SECURITY.search(m.name + c.name + show(e, 200)) or re.search(r"(?i)valid|allow|safe", m.name)) and not negative(e):
                hit(r, "TXT-09", e, m, pat[:80])


def evil(pat):
    """Can the inner and the outer repeat take the same characters?"""
    if re.search(r"\((?:\?:)?(?:\\.|\[[^\]]*\]|[^\\()])*(?:\\[wdsWDS]|\.|\[[^\]]*\]|\w)[*+](?:(?:\\.|\[[^\]]*\]|[^\\()])[?*])*\)[*+]", pat):
        return True
    if re.search(r"\((?:\?:)?[^()]*(\\[wdsWDS]|\.|\[[^\]]*\]|\w)[*+][^()\\\w,;:/@-]*\)[*+]", pat):
        return True
    g = re.search(r"\((?:\?:)?([^()]*)\)[*+]", pat)
    if g and "|" in g[1]:
        parts = g[1].split("|")
        return len({p[:1] for p in parts}) < len(parts) or "\\w" in parts and len(parts) > 1 or "." in parts
    return bool(re.search(r"\.\*\.\*|(\\[wds]|\[[^\]]+\])[+*]\1[+*]", pat))


def negative(e):
    """if (Regex.IsMatch(bad characters)) refuse"""
    s = inside(e, "If")
    return s is not None and any(x is e for x in s.cond.walk()) and leaves(s.then) and not any(x.k == "Unary" and x.op == "!" for x in ups(e) if x is not s and any(y is x for y in s.cond.walk()))


def checks(e, m):
    """Is the answer used to let something pass?"""
    return any(x.k in ("If", "Return", "Cond") or x.k == "Unary" and x.op == "!" for x in list(ups(e))[:3]) and (re.search(r"(?i)valid|check|safe|allow|accept|verify|is[A-Z]", m.name) or bool(taint(e.args[0]) if e.args else ()))


def equality(r, u, c, m, project):
    for e in nodes(m, "Binary"):
        if e.op not in ("==", "!="):
            continue
        a, b = e.left, e.right
        ka, kb = kind(a), kind(b)
        if same(a, b) and a.k in ("Name", "Field") and ka not in FLOATS:
            hit(r, "EQL-07", e, m, show(e))
        elif is_null(a) or is_null(b):
            continue
        elif any(x.k == "Cast" and x.type.name == "object" and kind(x.e) not in PRIMITIVE for x in (a, b)):
            continue                                         # compares the place on purpose
        elif ka == "object" and (kb == "object" or kb == "string") or kb == "object" and ka == "string":
            rule = "EQL-06" if any(x.k == "Cast" and x.type.name == "object" and kind(x.e) in PRIMITIVE for x in (a, b)) else "EQL-01"
            if a.k not in ("This",) and b.k not in ("This",) and not re.search(r"(?i)sender|lock|DBNull", show(e)):
                hit(r, rule, e, m, show(e))
        elif ka.endswith("[]") and kb.endswith("[]") or ka in ("List", "Dictionary", "HashSet") and kb == ka:
            hit(r, "EQL-08", e, m, show(e))
        elif ka == kb == "string" or isinstance(const(b), str) and ka in ("string", ""):
            x = next((x for x in (a, b) if x.k == "Call" and x.name in ("GetExtension",) or x.k == "Field" and x.name in ("Host", "MachineName", "Extension") or x.k in ("Name", "Field") and re.search(r"(?i)(file_?name|host_?name|extension)$", x.name) and const(x) is None), None)
            if x is not None:
                hit(r, "EQL-10", e, m, show(e))
    for e in calls(m, "Equals", "ReferenceEquals"):
        ks = [kind(x) for x in ([e.target] if e.target is not None and not getattr(e, "is_static", False) else []) + e.args[:2]]
        if e.name == "ReferenceEquals" and any(k in PRIMITIVE for k in ks) and "Interlocked" not in show(e, 300):
            hit(r, "EQL-06", e, m, show(e))
        elif e.name == "Equals" and len(ks) == 2 and all(k.endswith("[]") for k in ks):
            hit(r, "EQL-08", e, m, show(e))
    for e in nodes(m, "Binary", "Call"):
        sides = (e.left, e.right) if e.k == "Binary" and e.op in ("==", "!=") else (e.target, *e.args[:1]) if e.k == "Call" and e.name == "Equals" and e.target is not None else ()
        x = next((x for x in sides if x is not None and x.k == "Field" and x.name in ("Name", "FullName") and x.target.k == "Call" and x.target.name == "GetType" or x is not None and x.k == "Call" and x.name == "ToString" and x.target is not None and x.target.k == "Call" and x.target.name == "GetType"), None)
        if x is not None:
            hit(r, "EQL-09", e, m, show(e))
    if m.name in ("Compare", "CompareTo") and m.ret is not None and m.ret.name == "int":
        for s in nodes(m, "Return"):
            x = next((x for x in ((s.value.then, s.value.other) if s.value is not None and s.value.k == "Cond" else (s.value,)) if x is not None and x.k == "Binary" and x.op == "-" and kind(x.left) in ("int", "") and const(x.right) is None), None)
            if x is not None:
                hit(r, "EQL-05", s, m, show(x))
    for l in nodes(m, "Lambda"):
        if len(l.params) == 2 and l.body.k == "Binary" and l.body.op == "-" and kind(l.body.left) == "int" and l.up is not None and l.up.k == "Call" and l.up.name in ("Sort", "Create"):
            hit(r, "EQL-05", l, m, show(l.body))


def collections(r, u, c, m, project):
    src = body_text(m)
    for s in nodes(m, "While", "Do"):
        x = s.cond
        if x is not None and x.k == "Binary" and x.op == "<=" and dotted(x.left) and x.right.k == "Field" and x.right.name in ("Length", "Count") and any(n.k == "Index" and dotted(n.a) == dotted(x.right.target) and dotted(n.i) == dotted(x.left) for n in s.body.walk()):
            hit(r, "COL-02", s, m, show(x), [dotted(x.left)])
    for s in nodes(m, "For"):
        x = s.cond
        if x is None or x.k != "Binary" or not s.init or s.init[0].k != "Local":
            continue
        name = s.init[0].vars[0].name
        if x.op == "<=" and dotted(x.left) == name and x.right.k == "Field" and x.right.name in ("Length", "Count"):
            of = dotted(x.right.target)
            if any(n.k == "Index" and dotted(n.a) == of and dotted(n.i) == name for n in s.body.walk()):
                hit(r, "COL-02", s, m, show(x), [name])
        elif x.op == "<" and dotted(x.left) == name and x.right.k == "Binary" and x.right.op == "-" and const(x.right.right) == 1 and x.right.left.k == "Field" and x.right.left.name in ("Length", "Count"):
            of = dotted(x.right.left.target)
            if any(n.k == "Index" and dotted(n.a) == of for n in s.body.walk()) and not re.search(rf"\[\s*{name}\s*\+\s*1\s*\]|{name}\s*\+\s*1", "\n".join(u.lines[s.line - 1:s.end])):
                hit(r, "COL-02", s, m, show(x), [name])
    for s in nodes(m, "ForEach"):
        of = dotted(s.source)
        if s.source.k == "Field" and s.source.name in ("Keys", "Values"):
            of = dotted(s.source.target)
        if not of:
            continue
        for n in s.body.walk(into_lambdas=False):
            if n.k == "Call" and dotted(n.target) == of and n.name in ("Add", "Remove", "Clear", "Insert", "RemoveAt", "Enqueue", "Push", "RemoveAll") and "Concurrent" not in kind(s.source) and "Concurrent" not in kind(n.target):
                after = next((x for x in ups(n) if x.k == "Block"), None)
                if after is not None and any(y.k in ("Break", "Return", "Throw") for y in after.stmts if y.line >= n.line):
                    continue
                hit(r, "COL-03", n, m, show(n), [of])
                break
    for e in nodes(m, "Index"):
        k = kind(e.a)
        if k in MAPS and not (e.up is not None and e.up.k == "Assign" and e.up.left is e) and e.i is not None:
            name, key = show(e.a), show(e.i)
            v = getattr(e, "v", None)
            if isinstance(const(e.i), (str, int)) and v is not None and v.t is not None and False:
                continue
            if re.search(rf"\b{re.escape(name)}\.(ContainsKey|TryGetValue|TryAdd)\(|{re.escape(name)}\[{re.escape(key)}\]\s*=[^=]|{re.escape(name)}\.Add\(\s*{re.escape(key)}\b|(?:in|=)\s*{re.escape(name)}\.Keys|in\s+{re.escape(name)}\b", src) or caught(e, "KeyNotFoundException", "Exception"):
                continue
            if any(x.k == "ForEach" and x.source.k == "Field" and x.source.name == "Keys" for x in ups(e)):
                continue
            f = project.field(c, name)[1] if "." not in name else None
            if f is not None and f.init is not None and isinstance(const(e.i), (str, int)) and getattr(f.init, "init", None) is not None:
                continue
            hit(r, "COL-04", e, m, show(e), [name], once=("dict", c.full, name))
    for e in calls(m, "Add"):
        if kind(e.target) in MAPS and len(e.args) == 2 and const(e.args[0]) is None:
            name = show(e.target)
            loop = inside(e, "ForEach", "For", "While")
            if not re.search(rf"\b{re.escape(name)}\.(ContainsKey|Remove|Clear|TryGetValue|TryAdd)\(|\b{re.escape(name)}\s*=\s*new", src) and not caught(e, "ArgumentException", "Exception") and (loop is None and project.field(c, dotted(e.target) or "?")[1] is not None or loop is not None and taint(e.args[0])):
                hit(r, "COL-05", e, m, show(e), [name])
    for e in calls(m, "First", "Last", "Single", "Dequeue", "Pop", "Max", "Min", "Average", "Aggregate", "Peek"):
        if e.target is None or getattr(e, "is_static", False) or getattr(e, "short", "") == "Math" or e.name == "Aggregate" and len(e.args) > 1 or e.name == "Single" and e.args and False:
            continue
        name = show(e.target)
        if caught(e, "InvalidOperationException", "Exception") or getattr(getattr(e.target, "v", None), "clean", None) and "filled" in e.target.v.clean:
            continue
        root = (dotted(e.target) or name).split(".")[0]
        if e.name in ("Dequeue", "Pop", "Peek") and not (kind(e.target) in ("Queue", "Stack", "PriorityQueue")):
            continue
        items = known_size(e.target, m)
        if items or re.search(rf"\b{re.escape(root)}\b[^;\n]*\.(Count|Any|Length|TryPeek|TryDequeue|TryPop)\b", src) or any(getattr(a, "k", "") == "Lambda" for a in e.args) and e.name in ("Max", "Min") and False:
            continue
        if e.target.k == "Call" and e.target.name in ("Split", "GetValues") or e.name in ("Peek",) and False:
            continue
        hit(r, "COL-06", e, m, show(e), [name])
    for e in calls(m, "BlockCopy"):
        if len(e.args) == 5 and kind(e.args[0]).endswith("[]") and kind(e.args[0]) not in ("byte[]", "sbyte[]", "bool[]") and not re.search(r"sizeof|\*|ByteLength|<<", show(e.args[4], 200)):
            hit(r, "COL-07", e, m, show(e))
    if "public" in m.mods and m.outer is None and (m.name.startswith("Get") or m.prop and m.name.startswith("get_")):
        for s in nodes(m, "Return"):
            name = dotted(s.value) if s.value is not None else None
            f = project.field(c, (name or "").replace("this.", ""))[1] if name else None
            if f is not None and name not in {p.name for p in m.params} and f.what == "field" and "private" in f.mods | ({"private"} if not f.mods & {"public", "internal", "protected"} else set()) and "const" not in f.mods and m.ret is not None and (m.ret.dims or m.ret.short in ("List", "Dictionary", "HashSet", "IList", "ArrayList")) and (f.type.dims or f.type.short in ("List", "Dictionary", "HashSet", "ArrayList")) and re.search(r"(?i)key|secret|limit|password|setpoint|recipe|user|role|config|table|buffer|frame|token|hash|salt|iv\b|tag|alarm|interlock|level|value|reading|sample|histor|map$|list$", name + m.name):
                hit(r, "COL-09", s, m, f"{name} is handed out", [name])


def known_size(e, m):
    v = getattr(e, "v", None)
    return e.k in ("ArrayInit", "NewArray") or v is not None and isinstance(v.obj, tuple) and v.obj[0] == "array" and False


def linq(r, u, c, m, project):
    src = body_text(m)
    for s in nodes(m, "Local"):
        for v in s.vars:
            x = v.init
            lazy = x is not None and (x.k == "Query" or x.k == "Call" and x.name in ("Where", "Select", "OrderBy", "OrderByDescending", "SelectMany", "GroupBy") and x.target is not None and not getattr(x, "goes", None))
            if not lazy:
                continue
            slow = re.search(r"(?i)db\b|context|_ctx|repository|dbset|ReadLines|Enumerate(Files|Directories)|Device|Session|Client|Read\w*\(", "\n".join(u.lines[s.line - 1:s.end])) or x.k == "Call" and "IQueryable" in (kind(x.target), kind(x))
            block = s.up
            rest = block.stmts[next((i for i, y in enumerate(block.stmts) if y is s), 0) + 1:] if block is not None and block.k == "Block" else []
            n = sum(1 for z in rest for y in z.walk() if y.k == "Name" and y.name == v.name and (y.up is not None and (y.up.k == "ForEach" and y.up.source is y or y.up.k == "Call" and y.up.target is y and y.up.name in ("Count", "Any", "ToList", "First", "FirstOrDefault", "Sum", "Max", "Min", "ToArray", "Average", "Last", "Single"))))
            if n > 1 and slow and not any(assigned(z, v.name) for z in rest):
                hit(r, "LNQ-01", s, m, f"{v.name} is run {n} times", [v.name])
    for s in nodes(m, "Return"):
        x = s.value
        if x is not None and (x.k == "Query" or x.k == "Call" and x.name in ("Where", "Select", "OrderBy", "SelectMany", "OrderByDescending") and x.target is not None and not getattr(x, "goes", None)) and inside(s, "Lambda") is None:
            up = inside(s, "Using", "Sync")
            decl = next((y for b in ups(s) if b.k == "Block" for y in b.stmts if y.k == "Local" and y.using and y.line < s.line), None)
            res = up.res.vars[0].name if up is not None and up.k == "Using" and up.res.k == "Local" else decl.vars[0].name if decl is not None else ""
            if up is not None and up.k == "Sync" or res and re.search(rf"\b{re.escape(res)}\b", "\n".join(u.lines[s.line - 1:s.end])):
                hit(r, "LNQ-02", s, m, show(x))
    for e in nodes(m, "Binary"):
        if e.op in (">", "!=", "==", "<", ">=") and e.left.k == "Call" and e.left.name == "Count" and getattr(e.left, "goes", None) is None and e.left.target is not None and (const(e.right) == 0 or const(e.right) == 1 and e.op in (">=", "<")):
            hit(r, "LNQ-03", e, m, show(e))
    for s in nodes(m, "Expr"):
        if s.e.k == "Call" and s.e.name in ("Where", "Select", "OrderBy", "OrderByDescending", "Distinct", "Concat", "Union", "Except", "Skip", "Take", "Append", "Prepend", "ThenBy") and s.e.target is not None and getattr(s.e, "goes", None) is None and kind(s.e.target) not in ("StringBuilder", "HashSet", "Task") and (kind(s.e.target) in LISTS | {"IQueryable", "DbSet"} or kind(s.e.target).endswith("[]") or any(a.k == "Lambda" for a in s.e.args)):
            hit(r, "LNQ-04", s, m, show(s.e))
    for e in calls(m, "Skip", "Take"):
        chain, x = [], e
        while x is not None and x.k == "Call":
            chain.append(x.name)
            x = x.target
        root = dotted(x) if x is not None else ""
        if e.name == "Take" and "Skip" in chain and not any(n.startswith(("OrderBy", "FromSql")) for n in chain) and re.search(r"(?i)db|context|_ctx|repo|queryable", (root or "") + kind(x)) and "OrderBy" not in src:
            hit(r, "LNQ-05", e, m, show(e))
    for e in calls(m, "OrderBy", "OrderByDescending"):
        if e.target is not None and e.target.k == "Call" and e.target.name in ("OrderBy", "OrderByDescending"):
            hit(r, "LNQ-06", e, m, show(e))
    for e in calls(m, "Select", "Where", "Any", "All"):
        for a in e.args:
            if a.k == "Lambda" and e.target is not None and getattr(e, "goes", None) is None:
                own = {p.name for p in a.params} | {v.name for n in a.body.walk() if n.k == "Local" for v in n.vars}
                n = next((n for n in a.body.walk() if (n.k == "Assign" and n.op != "=" or n.k == "Unary" and n.op in ("++", "--")) and (dotted(n.left if n.k == "Assign" else n.e) or "").split(".")[0] not in own | {""} and not getattr(n, "member", False)), None)
                if n is not None:
                    hit(r, "LNQ-07", n, m, show(n))


def objects(r, u, c, m, project):
    src = body_text(m)
    if m.name == "<init>" and "sealed" not in c.mods and c.kind == "class":
        for e in nodes(m, "Call"):
            g = getattr(e, "goes", None)
            if (e.target is None or e.target.k == "This") and g is not None and g.mods & {"virtual", "abstract"} and inside(e, "Lambda") is None:
                hit(r, "CLS-01", e, m, show(e))
    for s in nodes(m, "Assign"):
        if s.op == "=" and same(s.left, s.right) and s.left.k in ("Name", "Field") and not getattr(s, "member", False):
            hit(r, "CLS-06", s, m, show(s), [dotted(s.left) or ""])
        x = s.left
        if x.k == "Field" and (x.target.k == "Index" and kind(x.target.a) in ("List", "Dictionary", "IList") or x.target.k == "Call"):
            t = project.look(kind(x.target), u)
            if t is not None and t.kind in ("struct", "record struct"):
                hit(r, "CLS-02", s, m, show(s))
    for s in nodes(m, "ForEach"):
        t = project.look(s.var.type.name if s.var.type.name != "var" else kind(s.source) and "", u)
        if t is not None and t.kind in ("struct",) and any(n.k == "Call" and dotted(n.target) == s.var.name and re.match(r"Set|Add|Reset|Update|Increment|Clear", n.name) for n in s.body.walk()):
            hit(r, "CLS-02", s, m, f"{s.var.name} is a copy", [s.var.name])
    for e in nodes(m, "Cast"):
        t = e.type
        if t.name in PRIMITIVE | {"string"} and kind(e.e) != "object" or t.dims or is_null(e.e) or t.short in ("Func", "Action", "Array"):
            continue
        k = kind(e.e)
        if k == "object" and m.name != "Equals" or project.look(t.name, u) is not None and project.look(k, u) is not None and project.is_a(project.look(t.name, u), project.look(k, u).name):
            who = dotted(e.e)
            if e.e.k == "Call" and (e.e.name in ("Clone", "MemberwiseClone", "Invoke", "CreateInstance", "Deserialize", "GetValue", "PtrToStructure", "ExecuteScalar", "ChangeType", "Parse", "FindResource", "FindName", "GetService", "Field")) or who and re.search(r"(?i)^(sender|e\.|state$|args$|arg$|param)", who) and False:
                continue
            if who and re.search(rf"\b{re.escape(who)}\s+(is|as)\b|\b{re.escape(who)}\.GetType\(\)|case\s+{re.escape(t.short)}\b", src) or caught(e, "InvalidCastException", "Exception") or who and who.split(".")[0] in ("sender",) or not who and e.e.k not in ("Index", "Field"):
                continue
            if who and re.match(r"(?i)state|obj|arg|parameter|value|o$|data|message", who.split(".")[-1]) and "private" in m.mods | ({"private"} if not m.mods & {"public", "protected", "internal"} else set()):
                continue                                     # a callback of its own
            hit(r, "CLS-03", e, m, show(e), [who or ""])
    if m.prop and m.name.startswith(("get_", "set_")) and not m.explicit:
        for n in m.body.walk(into_lambdas=False):
            own = n.k == "Name" and n.name == m.prop and m.prop != "Item" or n.k == "Field" and n.target.k == "This" and n.name == m.prop
            if own and not (n.up is not None and (n.up.k in ("Field", "Call") and n.up.target is n and n.k == "Name" and project.look(n.name, u) is not None or n.up.k == "Assign" and getattr(n.up, "member", False))):
                write = n.up is not None and n.up.k == "Assign" and n.up.left is n
                if write == m.name.startswith("set_") and m.prop not in {p.name for p in m.params} and not (project.look(m.prop, u) is not None and not write and n.up is not None and n.up.k == "Field"):
                    hit(r, "CLS-04", n, m, m.prop, [m.prop])
                    break
    for s in nodes(m, "Switch", "SwitchExpr"):
        t = project.look(kind(s.sel), u)
        if t is not None and t.kind == "enum" and not any(k.default for k in s.cases) and len(s.cases) > 1:
            if s.k == "Switch" and (any(x.k == "Return" for k in s.cases for x in k.stmts) and s.up is not None and s.up.k == "Block" and s.up.stmts and s.up.stmts[-1] is not s):
                continue
            hit(r, "CLS-07", s, m, f"switch over {t.name}")
    for s in nodes(m, "Switch", "SwitchExpr"):
        seen = []
        for k in s.cases:
            for l in k.labels:
                if l.how in ("value", "name") and l.value is not None and l.value.k in ("Name", "Field") and project.look(dotted(l.value) or "?", u) is not None:
                    l.how, l.type = "type", T(dotted(l.value))       # case Drive: names a class
                if l.how == "type" and any(str(l.type) == x or project.look(l.type.name, u) is not None and project.is_a(project.look(l.type.name, u), x) for x in seen):
                    hit(r, "CLS-13", k, m, f"{l.type} was handled above")
            if k.guard is None and k.labels and all(l.how == "type" for l in k.labels):
                seen += [str(l.type) for l in k.labels if l.how == "type"]
    for e in nodes(m, "With"):
        t = project.look(kind(e.e), u)
        if t is not None and e.init is not None:
            shared = [f.name for p in t.parts for f in p.fields if (f.type.dims or f.type.short in ("List", "Dictionary", "HashSet")) and not f.mods & {"static", "const"} and not any(x.k == "Assign" and x.left.k == "Name" and x.left.name == f.name for x in e.init.items)]
            if shared:
                hit(r, "CLS-15", e, m, f"both share {shared[0]}", shared[:1])
    closed = {}
    for b in nodes(m, "Block"):
        for s in b.stmts:
            for name, at in list(closed.items()):
                if b is at[1] and s.line > at[0]:
                    if assigned(s, name):
                        del closed[name]
                        continue
                    x = next((n for n in s.walk() if n.k in ("Call",) and dotted(n.target) == name and n.name not in ("Dispose", "Close", "ToString", "IsDisposed", "Text", "Name", "ExitCode")), None)
                    if x is not None:
                        hit(r, "CLS-16", x, m, f"{name} was closed at line {at[0]}", [name])
                        del closed[name]
            if s.k == "Expr" and s.e.k == "Call" and s.e.name == "Dispose" and not s.e.args and s.e.target is not None and s.e.target.k == "Name":
                closed[s.e.target.name] = (s.line, b)
    # events and lambdas
    for s in nodes(m, "Assign"):
        if s.op == "-=" and s.right.k == "Lambda":
            hit(r, "DLG-02", s, m, show(s))
        if s.op == "+=" and s.right.k in ("Lambda", "Name", "Field", "New") and s.left.k == "Field" and s.left.target.k != "This":
            who = s.left.target
            name = dotted(who) or ""
            if name[:1].isupper() and project.field(c, name)[1] is None and s.right.k != "Lambda" and "static" not in m.mods and name not in {p.name for p in m.params} | {v.name for n in nodes(m, "Local") for v in n.vars} and who.k in ("Name", "Field") and not re.search(rf"\b{re.escape(s.left.name)}\s*-=", home(c)) and (project.look(name, u) is not None or name.split(".")[0] in ("SystemEvents", "AppDomain", "Application", "Console", "TaskScheduler", "NetworkChange")):
                hit(r, "RES-07", s, m, f"{show(s.left)} is static, and keeps this {c.name} for ever", [s.left.name])
                continue
            long_lived = re.search(r"(?i)^(static|app|application|system|global|service|.*manager|.*hub|.*bus|.*engine|.*broker|.*server|.*session|.*plc|.*client|.*connection|.*runtime|.*provider)$", name.split(".")[-1].lstrip("_")) or bool(name[:1].isupper() and name not in {p.name for p in m.params} and project.field(c, name)[1] is None and getattr(who, "static", None))
            short_lived = project.is_a(c, "Form", "UserControl", "Window", "Page", "Control", "ComponentBase", "BindableBase", "ViewModelBase", "ObservableObject", "UIElement") or re.search(r"(View|ViewModel|Form|Dialog|Window|Control|Page|Screen|Panel)$", c.name)
            if long_lived and short_lived and not re.search(rf"\b{re.escape(s.left.name)}\s*-=", home(c)):
                hit(r, "DLG-01", s, m, show(s), [s.left.name])
    for s in nodes(m, "For"):
        names = {v.name for i in s.init if i.k == "Local" for v in i.vars}
        for l in [n for n in s.body.walk() if n.k == "Lambda"]:
            x = next((n for n in names if uses(l.body, n)), None)
            if x and l.up is not None and (l.up.k in ("New", "Local", "Assign") or l.up.k == "Call" and l.up.name in ("Run", "StartNew", "Add", "QueueUserWorkItem", "Enqueue", "BeginInvoke", "Post", "Start")):
                hit(r, "DLG-04", l, m, f"{x} is shared by all rounds", [x])
    for e in nodes(m, "Call"):
        name = e.name if e.target is None else e.target.name if e.name == "Invoke" and e.target.k in ("Name", "Field") else None
        f = project.field(c, name)[1] if name and (e.target is None or dotted(e.target) in (name, "this." + (name or ""))) else None
        if f is None or f.what != "event":
            continue
        if inside(e, "Sync") is not None:
            hit(r, "DLG-05", e, m, name, [name])
        s = inside(e, "If")
        if s is not None and e.target is None and any(n.k == "Binary" and n.op == "!=" and dotted(n.left) in (name, "this." + name) and is_null(n.right) for n in s.cond.walk()):
            hit(r, "DLG-06", e, m, name, [name])
        if re.search(r"(?i)alarm|trip|shutdown|stop|emergency|fault|interlock", name) and not caught(e, "Exception") and "GetInvocationList" not in src:
            hit(r, "DLG-03", e, m, name, [name], once=("listeners", name))


def errors(r, u, c, m, project):
    for t in nodes(m, "Try"):
        for k in t.catches:
            shorts = {x.short for x in k.types}
            body = [s for s in k.body.stmts if s.k != "Empty"]
            wide = shorts & {"Exception", "SystemException"}
            tells = any(n.k in ("Throw", "ThrowExpr") or n.k == "Call" and re.search(r"(?i)log|write|report|trace|show|fail|error|warn|record|notify|alarm|add|set|handle|print|raise|publish", n.name) for n in k.body.walk())
            only = body and all(s.k in ("Return", "Continue", "Break") for s in body)
            comment = any(k.line <= n <= k.body.end and len(x) > 12 for n, x in u.comments)
            if not body and not comment and not shorts & {"OperationCanceledException", "TaskCanceledException", "ThreadAbortException", "ObjectDisposedException"}:
                hit(r, "EXC-01", k, m, ", ".join(sorted(shorts)))
            elif wide and k.when is None and not tells and not comment and not only and body:
                hit(r, "EXC-02", k, m, ", ".join(sorted(shorts)), once=("wide", c.full))
            for s in [n for n in k.body.walk() if n.k == "Throw"]:
                if s.value is not None and k.name and dotted(s.value) == k.name:
                    hit(r, "EXC-03", s, m, show(s.value), [k.name])
                elif s.value is not None and s.value.k == "New" and s.value.type.short.endswith("Exception") and s.value.args is not None and not any(uses(a, k.name or "?") for a in s.value.args) and not any(uses(x, k.name or "?") for x in (s.value.init,) if x is not None) and inside(s, "Lambda") is None and not shorts & {"KeyNotFoundException", "FormatException", "ArgumentException"} and s.value.type.short != "AggregateException" and not any(x.k in ("Name", "Field") and re.search(r"(?i)error|failure|exception|inner|fault|reason|cause|release$", x.name) for a in s.value.args for x in a.walk()):
                    hit(r, "EXC-05", s, m, show(s.value))
            if shorts & {"StackOverflowException", "AccessViolationException", "OutOfMemoryException", "ExecutionEngineException"} and not any(n.k == "Call" and n.name in ("FailFast",) for n in k.body.walk()):
                hit(r, "EXC-12", k, m, ", ".join(sorted(shorts)))
            guard = re.search(r"(?i)auth|login|valid|verify|check|allow|permit|access|sign|role|cert|safe|interlock|can[A-Z]|is[A-Z]", m.name)
            for s in [n for n in k.body.walk() if n.k in ("Return", "Assign")] if not any(n.k == "Throw" for n in k.body.walk()) else ():
                x = s.value if s.k == "Return" else s.right
                if x is None:
                    continue
                if const(x) is True and x.k == "Lit" and (s.k == "Return" and guard or s.k == "Assign" and re.search(r"(?i)auth|valid|allowed|ok|safe|permit|trust|verified", show(s.left))):
                    hit(r, "EXC-06", s, m, show(x))
                elif s.k == "Return" and m.ret is not None and m.ret.name in ("double", "float", "int", "short", "ushort", "decimal", "long") and (x.k == "Lit" and const(x) in (0, 0.0) or x.k in ("Name", "Field") and re.search(r"(?i)last|old|prev|cache|default", show(x))) and re.search(r"(?i)read|get|measure|poll|fetch|value|level|temp|press|flow|speed|tag", m.name) and not re.search(r"(?i)quality|valid|stale|isbad|status", "\n".join(u.lines[k.line - 1:k.end])):
                    hit(r, "EXC-07", s, m, f"{m.name} answers {show(x)} after an error")
        if t.fin is not None:
            x = next((n for n in t.fin.walk(into_lambdas=False) if n.k in ("Return", "Throw") or n.k in ("Break", "Continue") and inside(n, "For", "ForEach", "While", "Do", "Switch") is not None and not any(y is inside(n, "For", "ForEach", "While", "Do", "Switch") for y in t.fin.walk())), None)
            if x is not None and not any(y.k == "Try" for y in ups(x) if y is not t and any(z is y for z in t.fin.walk())):
                hit(r, "EXC-04", x, m, "in finally")
    for s in nodes(m, "Throw", "ThrowExpr"):
        if s.value is not None and s.value.k == "New" and s.value.type.short in ("Exception", "SystemException", "ApplicationException", "NullReferenceException", "IndexOutOfRangeException"):
            hit(r, "EXC-09", s, m, show(s.value), once="kind")
        if s.value is not None and (m.name == "<finalize>" or m.name == "Dispose" and "Disposed" not in show(s.value) or m.name.startswith("op_") and m.name in ("op_==", "op_!=", "op_Implicit") or m.name in ("GetHashCode", "ToString") and s.value.k == "New") and inside(s, "Lambda") is None:
            if m.name in ("Equals",):
                continue
            hit(r, "EXC-11", s, m, f"in {m.name}") if not (m.name == "ToString" and m.params) else None
    for e in calls(m, "Exit", "FailFast", "ExitThread"):
        t = show(e.target) if e.target is not None else ""
        if t.split(".")[-1] in ("Environment", "Application") and m.name not in ("Main", "<main>") and not re.search(r"(?i)exit|quit|close|program|main|shutdown|menu", m.name + c.name):
            hit(r, "EXC-10", e, m, show(e))
    # half changed
    for b in nodes(m, "Block"):
        ss = b.stmts
        for i, s in enumerate(ss[:-1]):
            if s.k == "Expr" and s.e.k == "Assign" and s.e.op == "=" and s.e.right.k == "Lit" and s.e.right.type == "bool" and const(s.e.right) is True and re.search(r"(?i)busy|running|open|locked|active|started|connected|inprogress|loading", show(s.e.left)) and project.field(c, (dotted(s.e.left) or "").replace("this.", ""))[1] is not None:
                name = dotted(s.e.left)
                j = next((j for j in range(i + 1, len(ss)) if ss[j].k == "Expr" and ss[j].e.k == "Assign" and dotted(ss[j].e.left) == name and const(ss[j].e.right) is False), None)
                if j is not None and any(n.k in ("Call", "Await") for x in ss[i + 1:j] for n in x.walk()) and not caught(s, "Exception"):
                    hit(r, "EXC-08", s, m, f"{name} stays true when line {ss[i + 1].line} throws", [name])


def klass(r, u, c, project):
    whole = home(c)
    names = {m.name: m for p in c.parts for m in p.methods}
    eq = next((m for p in c.parts for m in p.methods if m.name == "Equals" and "override" in m.mods), None)
    ha = next((m for p in c.parts for m in p.methods if m.name == "GetHashCode" and "override" in m.mods), None)
    first = c.parts[0] is c
    if first and c.kind in ("class", "struct") and bool(eq) != bool(ha):
        hit(r, "EQL-02", (eq or ha), None if (eq or ha).cls is c else None, f"{c.name} has only {(eq or ha).name}")
    if ha is not None and ha.cls is c and ha.body is not None:
        for n in ha.body.walk():
            if n.k in ("Name", "Field"):
                f = project.field(c, n.name)[1] if n.k == "Name" else None
                if f is not None and not f.mods & {"readonly", "const", "static"} and f.type.name in PRIMITIVE | {"string"} and (f.what == "field" and any(m2.name not in ("<init>",) for _, m2 in project.assigned.get(f.name, ())) or f.what == "prop" and f.auto and "set" in f.access and not f.access["set"] & {"private"} and "init" not in f.access):
                    hit(r, "EQL-03", n, ha, f"{f.name} can change", [f.name])
                    break
    if eq is not None and eq.cls is c and eq.body is not None and eq.params:
        p = eq.params[0].name
        x = next((n for n in eq.body.walk() if n.k == "Cast" and dotted(n.e) == p), None)
        if x is not None and not re.search(rf"\b{p}\s+(is|as)\b|\b{p}\s*(\?\.|==\s*null)|GetType|ReferenceEquals\(null", body_text(eq)):
            hit(r, "EQL-04", x, eq, show(x), [p])
    if c.kind == "struct" and "readonly" not in c.mods and first:
        f = next((f for p in c.parts for f in p.fields if "public" in f.mods and not f.mods & {"readonly", "const", "static"} and (f.what == "field")), None)
        change = next((m for p in c.parts for m in p.methods if m.body is not None and not m.mods & {"static"} and m.name not in ("<init>",) and not m.prop and any(n.k == "Assign" and project.field(c, dotted(n.left) or "?")[1] is not None and (dotted(n.left) not in {v.name for x in m.body.walk() if x.k == "Local" for v in x.vars}) for n in m.body.walk())), None)
        if change is not None and not any(a.short == "StructLayout" for a in c.annos):
            hit(r, "CLS-02", change, None, f"{c.name}.{change.name} changes the struct")
        del f
    for m in c.methods:
        if "new" in m.mods and m.outer is None and m.name[:1] != "<" and not m.prop:
            up = next((p for a in project.above(c) for p in [project.method(a, m.name, [None] * len(m.params), above=False) if False else next((x for q in a.parts for x in q.methods if x.name == m.name and len(x.params) == len(m.params)), None)] if p), None)
            if up is not None and up.mods & {"public", "protected", "internal"}:
                hit(r, "CLS-05", m, None, f"{m.name} hides the one of {up.cls.name}")
        elif m.outer is None and m.name[:1] not in "<o~" and not m.mods & {"override", "new", "static", "abstract"} and not m.explicit and not m.prop:
            up = next((x for a in project.above(c) if a.kind != "interface" for q in a.parts for x in q.methods if x.name == m.name and len(x.params) == len(m.params) and all(str(p.type) == str(y.type) for p, y in zip(x.params, m.params))), None)
            if up is not None and up.mods & {"public", "protected", "internal"} and not up.mods & {"static", "private"}:
                hit(r, "CLS-05", m, None, f"{m.name} hides the one of {up.cls.name}")
    if c.kind == "enum" and c.fields:
        nums = [f.number for f in c.fields if isinstance(getattr(f, "number", None), int)]
        flags = "Flags" in annos(c)
        set_ = [f for f in c.fields if f.init is not None]
        if flags and len(nums) == len(c.fields) and len(nums) > 3 and nums == list(range(nums[0], nums[0] + len(nums))):
            hit(r, "CLS-09", c.fields[3], None, f"{c.name}: 0, 1, 2, 3 cannot be combined")
        elif not flags and len(set_) == len(c.fields) >= 4 and all(isinstance(n, int) and n and n & (n - 1) == 0 for n in nums if n) and len([n for n in nums if n]) >= 4 and max(nums) >= 8 and any(re.search(rf"\b{c.name}\.\w+\s*\|\s*{c.name}\.\w+", code_of(x)) for x in project.units):
            hit(r, "CLS-09", c.line, None, f"{c.name} is combined, and has no [Flags]")
    statics = [f for f in c.fields if "static" in f.mods and "const" not in f.mods and "enum" not in f.mods]
    for f in statics:
        if "public" in f.mods and "readonly" not in f.mods and f.what == "field" and not (f.type.name not in PRIMITIVE | {"string"} and re.search(r"Property$|Event$", f.type.short)) and "ThreadStatic" not in annos(f):
            hit(r, "CLS-10", f.line, None, f.name, [f.name])
        elif "public" in f.mods and f.what == "field" and (f.type.dims or f.type.short in ("List", "Dictionary", "HashSet")):
            hit(r, "CLS-10", f.line, None, f"{f.name}: the content can be changed", [f.name])
        if f.init is not None and f.init.k not in ("Lambda",):
            for n in f.init.walk(into_lambdas=False):
                if n.k == "Name":
                    g = next((x for x in c.fields if x.name == n.name and x is not f), None)
                    if g is not None and "static" in g.mods and "const" not in g.mods and g.line > f.line and g.init is not None and not (g.init.k == "Lit" and False):
                        hit(r, "CLS-11", f.line, None, f"{f.name} needs {g.name}, which is set at line {g.line}", [f.name, g.name])
                        break
        if f.init is not None and any(n.k == "Call" and re.search(r"^(Parse|ReadAll\w*|Open\w*|Connect|Load|GetSection|Get|FromBase64String)$", n.name) and (getattr(n, "short", "") in ("File", "int", "double", "bool", "Convert", "Assembly", "XDocument", "TimeSpan", "Guid", "decimal") or "File." in show(n, 200) or re.search(r"\b(int|double|bool|decimal|TimeSpan|Convert|XDocument)\.", show(n, 200))) and not all(const(a) is not None and a.k == "Lit" for a in n.args if getattr(n, "short", "") not in ("File", "XDocument")) and not (n.args and isinstance(const(n.args[0]), str)) or n.k == "Call" and re.search(r"^File\.(ReadAll|Open)|^XDocument\.Load", show(n, 200)) for n in f.init.walk(into_lambdas=False)):
            hit(r, "CLS-12", f.line, None, f.name, [f.name])
        if f.type.short in ("List", "Dictionary", "HashSet", "ConcurrentDictionary", "ArrayList", "Hashtable", "Queue", "ConcurrentBag") and "private" in f.mods | ({"private"} if not f.mods & {"public", "internal", "protected"} else set()):
            n = re.escape(f.name)
            if re.search(rf"\b{n}(\.(Add|TryAdd|Enqueue|AddOrUpdate|GetOrAdd)\(|\[[^\]]+\]\s*=[^=])", whole) and not re.search(rf"\b{n}(\.(Remove\w*|TryRemove|Clear|Dequeue|TryDequeue|TryTake|Trim\w*)\(|\s*=\s*new|\.Count\s*[>)])", whole.split("\n", max(0, f.line - c.line) + 1)[-1]):
                hit(r, "COL-11", f.line, None, f.name, [f.name])
    if "<static>" in names and names["<static>"].cls is c and names["<static>"].body is not None:
        m = names["<static>"]
        x = next((n for n in m.body.walk() if n.k == "Throw" or n.k == "Call" and re.search(r"^(ReadAll\w*|Open\w*|Connect|Load|LoadLibrary)$", n.name)), None)
        if x is not None and not caught(x, "Exception"):
            hit(r, "CLS-12", x, m, show(x) if x.k == "Call" else "throw")
    if "public" in c.mods and c.kind in ("class", "struct"):
        for f in c.fields:
            if "const" in f.mods and "public" in f.mods and re.search(r"(^|_|(?<=[a-z]))(Version|Limit|Max|Min|Timeout|Port|Setpoint|Url|Default|Password)(?=[A-Z_\d]|$)|(^|_)(VERSION|LIMIT|MAX|MIN|TIMEOUT|PORT|URL|DEFAULT)(_|$)", f.name) and not re.search(r"(?i)^p_|err", f.name) and f.type.name in PRIMITIVE | {"string"}:
                hit(r, "CLS-14", f.line, None, f.name, [f.name], once=("const", c.full))
