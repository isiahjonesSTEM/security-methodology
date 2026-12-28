"""Behavior of the device and quality of the code, where C++ needs its own look. They read names as well as code, so a
result is a question to test, not a verdict."""
import re

from checks_safety import IS_TEST, OUTPUT, WATCHDOG, unit_of
from cmodel import ids, text
from cpp_work import entries
from view import ID, IS, plain, short

LIMIT = re.compile(r"(?i)(^|_)(limit|limits|max|min|setpoint|set_point|trip|threshold|interlock|output|valve|speed|enable[d]?|mode|safe\w*|permissive)(_|$|\d)")
SAFETY = re.compile(r"(?i)(safety|interlock|estop|e_stop|emergency|trip|guard_?lock|sil_|burner|brake|failsafe|fail_safe|protective|shutdown)")
WAKE = re.compile(r"(?i)^on_?(re)?connect(ed)?$|^(re)?connect(ed)?$|^(re)?start(up)?$|^init(ialize)?$|^setup$|^on_?(boot|power_?on|restart|recover\w*)$|^resume$|^reset$")


def run(r, u, project, views):
    test = bool(IS_TEST.search(u.path))
    for x in views:
        behavior(r, u, x, project)
        if not test:
            swaps(r, u, x, project)
            branches(r, u, x, project)
    for c in u.classes:
        guards(r, u, c, project)
        if not test:
            deep = len(project.ancestors(c))
            own = [m for m in c.methods if m.name != c.short and not m.name.startswith(("~", "operator"))]
            if deep >= 5:
                r.hit("CPP-QLT-02", c.line, None, f"{deep} classes above {c.short}")
            elif len(own) > 50 or len(c.members) > 40:
                r.hit("CPP-QLT-02", c.line, None, f"{c.short} has {len(own)} functions and {len(c.members)} members")
    if not test:
        copies(r, u, project)
    if u.has(r"\b(std::)?(unordered_)?map<"):
        parsers(r, u, project)


def behavior(r, u, x, project):
    f, t, s = x.f, x.t, x.s
    outs = [c for c in f.calls if OUTPUT.search(plain(c.name))]
    held = lambda word: word in ("0", "0.0", "0.0f", "false", "true", "1") or re.fullmatch(r"-?\d+(\.\d+)?f?", word)
    if WAKE.search(plain(f.short)) or f.ctor:
        for c in outs:
            said = [text(a) for a in c.args]
            if said and held(said[-1]) and said[-1] not in ("0", "0.0", "0.0f", "false") and not re.search(r"(?i)last_?known|restored?|saved|confirm|operator|readback|safe", s):
                r.hit("CPP-SAF-10", c.line, f, f"{c.name.replace('->', '')}({', '.join(said)[:40]}) when the {'object is made' if f.ctor else 'connection or program starts'}")
                break
        else:
            i = next(((i, m) for i, m in x.find(rf"({ID}) = (?:\w+ )?(\w+ \( \)|\{{ \}}|[\w:]+ \{{ \}}) ;") if LIMIT.search(plain(m[1])) and re.search(r"(?i)limits|setpoints|config|params|settings", m[1]) and not f.ctor), None)
            if i:
                r.hit("CPP-SAF-10", x.line(i[0]), f, f"{i[1][1]} goes back to the values of a new object", [i[1][1]])
    for v in f.vars.values():
        if IS["optional"].search(x.type(v.name)):
            hit = next((c for c in outs if any(re.search(rf"\b{v.name}\.value_or\((0|0\.0|0\.0f|false)?", text(a)) for a in c.args)), None)
            if hit is not None:
                r.hit("CPP-SAF-03", hit.line, f, f"{v.name} is empty when the reading failed, and a made-up value goes to the output", [v.name])
    for v in f.every:
        if v.pos >= 0 and v.init and re.search(r"(std::)?(stod|stof|strtod|from_chars|toDouble|nan|sqrt|log|acos|asin)\(", text(v.init)) and re.search(r"\b(double|float|auto)\b", v.type) and not re.search(r"isfinite|isnan|qIsFinite|qIsNaN|_finite", s):
            hit = next((c for c in outs if c.pos > v.end and any(v.name in ids(a) for a in c.args)), None)
            if hit is not None:
                r.hit("CPP-SAF-03", hit.line, f, f"{v.name} can be NaN, and every comparison with NaN is false", [v.name])
    for lam in f.lambdas:
        c = next((c for c in reversed(f.calls) if c.pos < lam.start < c.end), None)
        feed = next((d for d in f.calls if lam.body < d.pos < lam.end and WATCHDOG.search(plain(d.name))), None)
        if feed is not None and (c is not None and re.search(r"(?i)timer|schedule|every|async_wait|singleShot|connect", c.name) or any(v.pos >= 0 and v.pos < lam.start <= v.end and IS["thread"].search(v.base) for v in f.every)):
            r.hit("CPP-SAF-07", feed.line, f, "it is fed by a timer or its own thread, also when the control loop hangs")
    if f.short in entries(project) and [d for d in f.calls if WATCHDOG.search(plain(d.name))] and not outs and len(f.calls) <= 3:
        d = next(d for d in f.calls if WATCHDOG.search(plain(d.name)))
        r.hit("CPP-SAF-07", d.line, f, "this thread does nothing else, so it goes on when the control loop hangs")
    if not SAFETY.search(f.name + " " + u.path):
        for c in f.calls:
            if c.name in ("memcpy", "memset", "std::memcpy") and c.args and SAFETY.search(plain(text(c.args[0]))):
                r.hit("CPP-SAF-11", c.line, f, f"{text(c.args[0])[:40]} is written from outside the safety part", ids(c.args[0])[:2])
        for i, m in x.find(rf"({ID}) (?:\.|->) ({ID}) = (?!=)"):
            v = x.var(m[1])
            home = project.classes.get(short(v.base)) if v is not None else None
            if home is not None and SAFETY.search(home.short) and home.unit.path != u.path:
                r.hit("CPP-SAF-11", x.line(i), f, f"{home.short}::{m[2]} is changed from outside the safety part", [m[1], m[2]])
    for c in f.calls:
        if c.name in ("assert", "Q_ASSERT", "ASSERT", "BOOST_ASSERT", "contract_assert", "_ASSERTE", "Expects") and c.args and (SAFETY.search(" ".join(plain(n) for n in ids(c.args[0]))) or any(LIMIT.search(plain(n)) for n in ids(c.args[0])) and outs):
            if c.name != "Expects":
                r.hit("CPP-SAF-13", c.line, f, f"{text(c.args[0])[:60]} is not checked with NDEBUG", ids(c.args[0])[:3])
    # units that the type system could hold
    for c in f.calls:
        g = project.look(c.name, u)
        if g is None or len(g.params) != len(c.args):
            continue
        for p, a in zip(g.params, c.args):
            a_name = a[-1].text if len(a) == 1 and a[0].kind == "id" else ""
            one, two = unit_of(p.name) if p.name else None, unit_of(a_name) if a_name else None
            if one and two and one[0] == two[0] and one[1] != two[1]:
                r.hit("CPP-NUM-12", c.line, f, f"{a_name} goes into {p.name}", [a_name])
    for i, m in x.find(rf"({ID}) \. count \( \)"):
        v = x.var(m[1])
        if v is None:
            continue
        a, b = f.statement(i)
        left = re.match(rf"^(?:[\w:<>]+ )?({ID}) =", " ".join(q.text for q in t[a:i]) + " ")
        unit = unit_of(left[1]) if left else None
        kind = re.search(r"(nanoseconds|microseconds|milliseconds|seconds|minutes|hours)", x.type(m[1]))
        same = {"nanoseconds": "ns", "microseconds": "micros", "milliseconds": "millis", "seconds": "s", "minutes": "min", "hours": "hours"}
        if unit and kind and unit[0] == "time" and same[kind[1]][:2] != unit[1][:2] and not (kind[1] == "seconds" and unit[1] in ("s", "sec")) and not re.search(r"\* |/ ", " ".join(q.text for q in t[i:b])):
            r.hit("CPP-NUM-12", x.line(i), f, f"{m[1]} counts {kind[1]}, and {left[1]} says something else", [m[1], left[1]])


def swaps(r, u, x, project):
    """setLimits(high, low) where the function says setLimits(low, high)."""
    f = x.f
    for c in f.calls:
        g = project.look(c.name, u)
        if g is None or g is f or len(c.args) < 2 or len(g.params) < len(c.args):
            continue
        told = [a[0].text if len(a) == 1 and a[0].kind == "id" else (a[-1].text if len(a) == 3 and a[1].text in (".", "->") else "") for a in c.args]
        said = [re.sub(r"_+$|^_+|^(m_|p_|in_)", "", p.name).lower() for p in g.params]
        told = [re.sub(r"_+$|^_+|^(m_|p_|in_)", "", n).lower() for n in told]
        for i in range(len(told)):
            for k in range(i + 1, len(told)):
                if told[i] and told[k] and told[i] != told[k] and told[i] == said[k] and told[k] == said[i] and re.sub(r"\bconst\b", "", g.params[i].type).strip() == re.sub(r"\bconst\b", "", g.params[k].type).strip():
                    r.hit("CPP-QLT-10", c.line, f, f"{g.name} takes {g.params[i].name}, {g.params[k].name}", [told[i], told[k]])


def branches(r, u, x, project):
    """switch over an enum class, or std::visit and holds_alternative over a variant, that misses a value."""
    f, t = x.f, x.t
    for k, a, b, word in f.conds:
        if word != "switch":
            continue
        start, end = f.after(b)
        inside = [i for i in range(start, end) if t[i].text == "case"]
        names = {short(t[i + 1].text) for i in inside if t[i + 1].kind == "id"}
        home = next((e for i in inside if t[i + 1].kind == "id" and "::" in t[i + 1].text for e in [project.enums.get(short(t[i + 1].text.rsplit("::", 1)[0]))] if e), None)
        if home is None or any(t[i].text == "default" for i in range(start, end)):
            continue
        rows = [n[0] if isinstance(n, tuple) else n for n in home[1]]
        gone = [n for n in rows if n not in names and not re.search(r"(?i)^(count|max|num|_?end|size|k?(num|max|last)\w*)$|_(count|max|last)$", n)]
        if gone and names <= set(rows):
            r.hit("CPP-QLT-08", t[k].line, f, f"{', '.join(gone[:4])} has no case, and there is no default")


def guards(r, u, c, project):
    """A class that keeps people safe must be complete from the start, and there must be one of it."""
    if not SAFETY.search(c.short) or re.search(r"(?i)test|mock|config|event|message|status|state$|result|error|exception|code$|type$|info|data$|params", c.short) or c.kind != "class" or not c.methods:
        return
    pure = all(m.pure for m in c.methods if m.virtual) and any(m.pure for m in c.methods)
    if pure:
        return
    late = next((m for m in c.methods if re.search(r"^(init|initialize|setup|begin|configure|setLimits?|set_limits?)$", m.name)), None)
    blocked = any(re.search(r"(?i)noncopyable", b[2]) for b in c.bases) or c.has("copy")
    if late is not None and any(not m.params for m in c.has("ctor")) or late is not None and not c.has("ctor"):
        r.hit("CPP-SAF-12", c.line, None, f"{c.short} can be used before {late.name}() was called")
    elif not blocked and c.members and any(OUTPUT.search(plain(m.name)) or re.search(r"(?i)trip|arm|reset|release|check|evaluate", m.name) for m in c.methods) and not any(v.ref or IS["unique"].search(v.type) or IS["mutex"].search(v.type) or IS["atomic"].search(v.type) for v in c.members):
        r.hit("CPP-SAF-12", c.line, None, f"{c.short} can be copied, and the copy trips on its own")


def copies(r, u, project):
    """The same code twice, with one line corrected in only one of them."""
    if not hasattr(project, "bodies_"):
        project.bodies_ = {}
        for w in project.units:
            if IS_TEST.search(w.path):
                continue
            for f in w.functions:
                rows, line, now = [], None, []
                for q in f.t:
                    if q.line != line and now:
                        rows.append((line, " ".join(now)))
                        now = []
                    line = q.line
                    now.append(q.text)
                if now:
                    rows.append((line, " ".join(now)))
                rows = [(n, s) for n, s in rows if s not in ("{", "}", "};", ") ;", "else", "} else {")]
                if len(rows) >= 8 and sum(len(s) for _, s in rows) > 250:
                    project.bodies_[id(f)] = (w, f, rows, set(s for _, s in rows))
    mine = [z for z in project.bodies_.values() if z[0] is u]
    for w, f, rows, words in mine:
        for w2, g, rows2, words2 in project.bodies_.values():
            if g is f or abs(len(rows) - len(rows2)) > 3:
                continue
            both = len(words & words2)
            if both < 0.8 * max(len(words), len(words2)):
                continue
            extra = [s for _, s in rows2 if s not in words] or []
            less = [(n, s) for n, s in rows if s not in words2]
            fix = [s for s in extra if re.search(r"^if \(|limit|clamp|nullptr|size \( \)|lock|empty|check", s)]
            fix2 = [s for _, s in less if re.search(r"^if \(|limit|clamp|nullptr|size \( \)|lock|empty|check", s)]
            if 0 < len(extra) + len(less) <= 4 and fix and not fix2:
                r.hit("CPP-QLT-06", f.line, f, f"{g.name} in {w2.path}, line {g.line}, is the same and also has: {fix[0][:60]}")
                break


def parsers(r, u, project):
    """Duplicate names in a message: the first wins here, the last wins there."""
    for f in u.functions:
        s = " ".join(q.text for q in f.t)
        if re.search(r"(?i)parse|decode|header|query|cookie|param", f.short):
            m = re.search(rf"\b({ID}) \[ ([^;]{{1,80}}?) \] = |\b({ID}) \. (insert|emplace) \( ", s)
            if m:
                n = m[1] or m[3]
                v = f.vars.get(n) or project.field(f.cls, n) or u.globals.get(n)
                if v is not None and re.search(r"\bmap<", v.type) and "multimap" not in v.type and not re.search(rf"\b{n} \. (count|contains|find) \(|\. second|duplicate|try_emplace", s) and (project.taint[id(f)] or any(re.search(r"string|view|char|stream", p.type) for p in f.params)):
                    i = next((i for i, q in enumerate(f.t) if q.text == n and f.t[min(i + 1, len(f.t) - 1)].text in ("[", ".") and f.t[i].line and i >= 0 and (f.t[i + 1].text == "[" or f.t[i + 2].text in ("insert", "emplace"))), 0)
                    r.hit("CPP-SER-07", f.t[i].line, f, f"a name that comes twice {'replaces the first one' if m[1] else 'is dropped'} without a word, and another program may choose the other", [n])
