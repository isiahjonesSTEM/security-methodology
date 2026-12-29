#!/usr/bin/env python3
"""Checks of the language itself: values, comparison, lists, objects, functions, modules, binary data and TypeScript."""
import re

import jsmodel
from jslook import callback, dotted, ends, fixed, inside, is_example, own, strip, targets, text, value, walk

ARRAY_CB = {"map", "filter", "find", "findIndex", "findLast", "some", "every", "reduce", "reduceRight", "sort", "flatMap", "toSorted"}
PURE = {"concat", "slice", "filter", "trim", "toUpperCase", "toLowerCase", "padStart", "padEnd", "substring", "substr", "toSorted", "toReversed", "toSpliced", "replaceAll", "trimStart", "trimEnd", "normalize", "toFixed", "with"}
KNOWN = set("undefined NaN Infinity eval arguments window document self global globalThis console process module exports require __dirname __filename Buffer name status location top parent event onmessage onload onerror onunload onbeforeunload onresize onscroll onhashchange onpopstate length closed history navigator screen origin".split())
STANDARD = set("Promise Object Array String Number Boolean Date JSON Math Map Set WeakMap Error Symbol RegExp Function parseInt parseFloat isNaN isFinite process Buffer require module exports undefined NaN Infinity eval arguments Proxy Reflect setTimeout setInterval clearTimeout".split())
TYPES = {"undefined", "object", "boolean", "number", "bigint", "string", "symbol", "function", "unknown", "date"}
NUMBERISH = re.compile(r"(ids|numbers|nums|values|temps|temperatures|times|timestamps|ports|levels|readings|counts|prices|sizes|scores|ages|amounts|lengths|limits|samples|pressures|speeds)$", re.I)
ZERO = re.compile(r"(delay|timeout|limit|offset|index|count|retries|value|setpoint|min|max|temperature|temp|level|quantity|amount|speed|pressure|position|rate|threshold|deadband|gain|score|page|skip|priority|volume|percent|ratio|step)s?$", re.I)
FLAG = re.compile(r"(ENABLE|DISABLE|USE_|ALLOW|DEBUG|INSECURE|SKIP|SECURE|SSL|TLS|VERIFY|^IS_|HAS_|DRY|FORCE|SIMUL|READONLY|READ_ONLY|TEST_MODE|VERBOSE|STRICT|enabled|disabled|dryRun|force|readOnly)", 0)


def run(r, u, project):
    look = u.look

    def hit(rule, n, note="", names=(), once=None):
        r.hit(rule, getattr(n, "at", None) or n.line, n.fn, note, names, n.end_line if n.end_line - n.line < 12 else None, once=once)
    for n in walk(u.tree):
        f = VISIT.get(n.k)
        if f is not None:
            f(n, hit, u, look, project)
    for b in look.binds:
        names_(b, hit, u, look, project)
    scopes(hit, u, look, project)
    comments(r, u)
    if u.first == 1:
        files(r, u, project)


def fn_text(n, u):
    f = n.fn
    return u.text[f.start:f.end] if f is not None else u.text


def ident(n):
    n = strip(n)
    return n.name if n.k == "Id" else n.prop if n.k == "Mem" and not n.computed else ""


def same(a, b, u):
    x, y = (" ".join(re.sub(r"(?m)(^|\s)//.*$|/\*[\s\S]*?\*/", " ", u.text_of(n)).split()) for n in (a, b))
    return x == y


def null_test(e, u):
    """(text of what is looked at, True when the test says it is there)."""
    e = strip(e)
    if e.k == "Un" and e.op == "!":
        x = strip(e.e)
        if x.k in ("Id", "Mem"):
            return u.text_of(x), False
        return None
    if e.k in ("Id", "Mem"):
        return u.text_of(e), True
    if e.k == "Bin" and e.op in ("===", "==", "!==", "!="):
        a, b = strip(e.a), strip(e.b)
        if a.k == "Null" or a.k == "Id" and a.name == "undefined":
            a, b = b, a
        if (b.k == "Null" or b.k == "Id" and b.name == "undefined") and a.k in ("Id", "Mem"):
            return u.text_of(a), e.op in ("!==", "!=")
        if a.k == "Un" and a.op == "typeof" and text(b) == "undefined":
            return u.text_of(a.e), e.op in ("!==", "!=")
    return None


def uses(e, name, u):
    """A member of name is used in e without ?."""
    for m in walk(e, "Mem"):
        if not m.opt and u.text_of(m.obj) == name:
            return m
    return None


# ---------------------------------------------------------------- operators
def v_Log(n, hit, u, look, project):
    if n.op in ("&&", "||"):
        t = null_test(n.a, u)
        if t is not None and (n.op == "||") == t[1] and strip(n.a).k == "Bin" or t is not None and n.op == "&&" and not t[1]:
            m = uses(n.b, t[0], u)
            if m is not None and not (strip(n.b).k == "Asg"):
                hit("JS-NUL-04", m, f"{t[0][:60]} is missing when this part runs", [t[0][:40]])
        a, b = strip(n.a), strip(n.b)
        if n.op == "||" and a.k == b.k == "Bin" and a.op == b.op and a.op in ("!==", "!=") and same(a.a, b.a, u) and fixed(a.b) is not None and fixed(b.b) is not None and fixed(a.b) != fixed(b.b):
            hit("JS-EQL-03", n, "this is always true: it differs from one of the two; && is meant")
        if n.op == "&&" and a.k == b.k == "Bin" and a.op == b.op and a.op in ("===", "==") and same(a.a, b.a, u) and fixed(a.b) is not None and fixed(b.b) is not None and fixed(a.b) != fixed(b.b):
            hit("JS-EQL-03", n, "this is always false: it cannot be both; || is meant")
        if same(a, b, u) and a.k not in ("Call", "New", "Await", "Upd"):
            hit("JS-EQL-08", n)
    if n.op == "||":
        d = strip(n.b)
        c = fixed(d)
        name = ident(n.a)
        up = n.up
        while up is not None and up.k in ("As", "NonNull"):
            up = up.up
        if not (up is not None and up.k in ("If", "Log", "Un", "While", "Cond") and getattr(up, "test", n) is n):
            if c is True and name:
                hit("JS-NUL-05", n, "false can never be set", [name])
            elif type(c) in (int, float) and c != 0 and ZERO.search(name):
                hit("JS-NUL-05", n, f"0 becomes {c}", [name])
            elif strip(n.a).k == "Id" and name and type(c) in (int, float) and c != 0 and n.up is not None and n.up.k == "Asg" and ident(n.up.left) == name and ZERO.search(name):
                hit("JS-NUL-05", n, f"0 becomes {c}", [name])


def opt_chain(e):
    e = e if e.k != "NonNull" else e.e
    while e.k in ("Mem", "Call"):
        if e.opt:
            return True
        e = e.obj if e.k == "Mem" else e.f
    return False


def v_Mem(n, hit, u, look, project):
    if getattr(n.obj, "paren", False) and opt_chain(n.obj) and not n.opt:
        hit("JS-NUL-06", n)
    if n.computed:
        k = strip(n.prop)
        if k.k == "Mem" and k.prop == "length" and same(k.obj, n.obj, u):
            hit("JS-ARR-06", n, "the last one is at length - 1")
        if k.k == "Str" and n.up is not None and u.kind == "ts":
            c = project.class_of(n.obj)
            if c is not None and c.k == "Class" and c is not look.klass(n) and any(m.key == k.v and "private" in m.mods for m in c.members):
                hit("JS-TSC-10", n, f"{k.v} is private")
    elif n.obj.k == "As" and n.obj.type in ("any",) and u.kind == "ts":
        for c in walk(u.tree, "Class"):
            if any(m.key == n.prop and "private" in m.mods for m in c.members):
                hit("JS-TSC-10", n, f"{n.prop} is private")
                break
    cn = look.cname(n)
    if cn == "arguments.callee" or n.prop == "callee" and dotted(n.obj) == "arguments":
        pass


def v_Bin(n, hit, u, look, project):
    if n.op in ("===", "==", "!==") and type(text(n.b)) is str and re.search(r"\b(err|error|e|ex)\.message$", u.text_of(n.a)):
        hit("JS-ERR-05", n)
    op, a, b = n.op, strip(n.a), strip(n.b)
    text_ = lambda x: u.text_of(x)
    if op in ("===", "!==", "==", "!="):
        for x in (a, b):
            if x.k == "Id" and x.name == "NaN" and x.bind is None or dotted(x) == "Number.NaN":
                hit("JS-NUM-04", n)
                return
        for x, y in ((a, b), (b, a)):
            if x.k == "Un" and x.op == "typeof" and y.k == "Str" and y.v not in TYPES:
                hit("JS-EQL-04", n, f"typeof never gives '{y.v}'")
            if x.k in ("Arr", "Obj", "Fn", "Re", "Class"):
                hit("JS-EQL-02", n)
                return
            if x.k == "Num" and type(x.v) is float and x.v != int(x.v) and y.k not in ("Str", "Num"):
                hit("JS-NUM-07", n)
                return
            if x.k == "Bin" and x.op in "+-*/" and any(type(z.v) is float and z.v != int(z.v) for z in walk(x, "Num")) and y.k in ("Num", "Id", "Mem", "Bin"):
                hit("JS-NUM-07", n)
                return
            if x.k == "Call" and x.f.k == "Mem" and x.f.prop == "toFixed" and y.k == "Num":
                hit("JS-NUM-11", n, "toFixed gives text")
            if x.k == "Call" and x.f.k == "Mem" and x.f.prop in ("toLowerCase", "toUpperCase") and type(text(y)) is str:
                t = text(y)
                if t != (t.lower() if x.f.prop == "toLowerCase" else t.upper()):
                    hit("JS-TXT-09", n, f"never the same as '{t[:40]}'")
        d = [is_date(x, look) for x in (a, b)]
        if all(d):
            hit("JS-TIM-08", n)
            return
        if op in ("==", "!=") and not any(x.k == "Null" or x.k == "Id" and x.name == "undefined" or x.k == "Un" and x.op == "typeof" for x in (a, b)):
            weak = next((x for x in (a, b) if x.k == "Bool" or x.k == "Num" and x.v == 0 or x.k == "Str" and x.v in ("", "0")), None)
            if weak is not None:
                hit("JS-EQL-01", n, f"compared with {text_(weak)}")
            elif not (a.k in ("Num", "Str") and b.k in ("Num", "Str")):
                hit("JS-EQL-01", n, once="loose")
    if op in ("===", "!==", "==", "!=", "<", ">", "<=", ">=", "-") and same(a, b, u) and a.k not in ("Call", "New", "Await", "Upd", "Num", "Str"):
        hit("JS-EQL-08", n, "use Number.isNaN to look for NaN" if op == "!==" and a.k in ("Id", "Mem") else "")
    if op in ("<", ">", "<=", ">=", "+", "-"):
        for x, y in ((a, b), (b, a)):
            if x.k == "Call" and x.f.k == "Mem" and x.f.prop == "toFixed" and y.k == "Num" and op != "-":
                hit("JS-NUM-11", n, "toFixed gives text")
    if op in ("<", ">", "<=", ">=", "!==", "===", "==", "!="):
        for x, y, z in ((a, b, op), (b, a, {"<": ">", ">": "<"}.get(op, op))):
            if x.k == "Call" and x.f.k == "Mem" and x.f.prop in ("indexOf", "search", "findIndex", "lastIndexOf") and fixed(y) == 0 and z == ">":
                hit("JS-ARR-09", n, "a match at the very start gives 0")
    if op == "+":
        for x, y in ((a, b), (b, a)):
            if y.k == "Num" and (x.k == "Mem" and x.prop == "value" and re.search(r"target|input|getElementById|querySelector|El\b|field|\$", text_(x.obj), re.I) or look.cname(x) in ("prompt()", "localStorage.getItem()", "sessionStorage.getItem()") or re.fullmatch(r"process\.env\.\w+", look.cname(x) or "") and not (n.up is not None and n.up.k in ("Tpl",))):
                hit("JS-NUM-02", n, "this value is text")
                break
        if any(x.k == "Call" and x.f.k == "Mem" and x.f.prop == "getMonth" for x in (a, b)) and any(x.k in ("Str", "Tpl") or x.k == "Bin" and x.op == "+" and any(True for _ in walk(x, "Str")) for x in (a, b)):
            hit("JS-TIM-01", n, "getMonth counts from 0")
        if any(opt_chain(x) for x in (a, b)) and any(x.k == "Num" for x in (a, b)):
            hit("JS-NUL-06", n, "undefined in a calculation gives NaN")
        for x, y in ((a, b), (b, a)):
            if x.k == "Bin" and x.op == "<<" and not getattr(x, "paren", False):
                pass
    if op in ("-", "*", "/", "%") and any(opt_chain(x) for x in (a, b)):
        hit("JS-NUL-06", n, "undefined in a calculation gives NaN")
    if op == "<<":
        if b.k == "Bin" and b.op == "+" and not getattr(n.b, "paren", False):
            hit("JS-BIN-08", n, "+ is calculated before <<")
        elif fixed(b) == 24 and not unsigned(n):
            hit("JS-BIN-08", n, "the result is negative when the first byte is above 127")
        elif type(fixed(b)) is int and fixed(b) >= 31:
            hit("JS-NUM-09", n, "only 32 bits are kept")
    if op in ("|", ">>", ">>>") and fixed(b) == 0 or op in ("|", ">>"):
        c = look.cname(a)
        if op == "|" and fixed(b) == 0 and (re.search(r"^(Date\.now|performance\.now)\(\)$|getTime\(\)$", c) or re.search(r"(serial|timestamp|total|bytes|epoch|millis|counter)$", ident(a), re.I) or a.k == "Bin" and re.search(r"Date\.now\(\)|getTime\(\)", text_(a))):
            hit("JS-NUM-09", n, "above 2147483647 the number changes")
    if op in ("in", "instanceof") and n.a.k == "Un" and n.a.op == "!" and not getattr(n.a, "paren", False):
        hit("JS-EQL-06", n)
    if op in ("+", "-", "*", "/", "<", ">", "===", "=="):
        big = [x.k == "Num" and x.text.endswith("n") and not x.text.lower().startswith("0x") or look.cname(x) in ("BigInt()",) or bool(re.search(r"readBig\w+\(\)$|process\.hrtime\.bigint\(\)$", look.cname(x) or "")) for x in (a, b)]
        num = [x.k == "Num" and not x.text.endswith("n") for x in (a, b)]
        if op in "+-*/" and (big[0] and num[1] or big[1] and num[0]) or op == "===" and (big[0] and num[1] or big[1] and num[0]):
            hit("JS-NUM-13", n, "this throws a TypeError" if op in "+-*/" else "never the same")
    if op == "-" or op in ("<", ">", "<=", ">="):
        clock(n, hit, u, look)


def clock(n, hit, u, look):
    """Date.now() - start > limit"""
    if n.op == "-":
        return
    for x in (strip(n.a), strip(n.b)):
        if x.k == "Bin" and x.op == "-" and re.fullmatch(r"(Date\.now|Date\(\)\.getTime|Date\(\)\.valueOf)\(\)|Date\(\)", look.cname(x.a) or ""):
            y = strip(x.b)
            back = value(y)
            if y.k in ("Id", "Mem") and (back is not None and re.fullmatch(r"(Date\.now|Date\(\)\.getTime)\(\)|Date\(\)", look.cname(back) or "") or re.search(r"start|begin|last|since|prev|sent|time", ident(y), re.I)):
                hit("JS-TIM-03", n, names=[ident(y)])
                return


def unsigned(n):
    p = n.up
    while p is not None and p.k in ("Bin", "As"):
        if p.k == "Bin" and p.op == ">>>":
            return True
        if p.k == "Bin" and p.op not in ("|", "+", "^", "&"):
            return False
        p = p.up
    return False


def is_date(x, look):
    v = value(x)
    return v is not None and v.k == "New" and look.cname(v.f) == "Date"


def v_Un(n, hit, u, look, project):
    e = strip(n.e)
    if n.op == "!":
        if e.k in ("Arr", "Obj", "Fn", "Re", "New"):
            hit("JS-EQL-03", n, "this is never empty or false")
        elif e.k == "Call" and e.f.k == "Mem" and e.f.prop in ("indexOf", "search", "findIndex"):
            hit("JS-ARR-09", n)
        truth(e, n, hit, u, look, project)
    elif n.op == "delete" and e.k == "Mem" and e.computed:
        k = strip(e.prop)
        o = value(e.obj)
        if k.k == "Num" or ident(k) in ("i", "j", "idx", "index", "pos") or o is not None and o.k == "Arr":
            if not (o is not None and o.k == "Obj"):
                hit("JS-ARR-12", n)
    elif n.op == "+" and e.k == "Mem" and e.prop == "value":
        empty(n, e, hit, u)
    elif n.op == "+" and look.cname(e) == "prompt()":
        empty(n, e, hit, u)
    elif n.op == "~" and e.k == "Un" and e.op == "~" and (re.search(r"(Date\.now|getTime)\(\)", u.text_of(e)) or re.search(r"(serial|timestamp|total|bytes|epoch|counter)$", ident(e.e), re.I)):
        hit("JS-NUM-09", n, "above 2147483647 the number changes")


def empty(n, e, hit, u):
    """An empty field becomes 0."""
    if re.search(r"target|input|getElementById|querySelector|El\b|field|\$|setpoint|control|prompt", u.text_of(e), re.I):
        whole = fn_text(n, u)
        if not re.search(r"(===?|!==?)\s*(''|\"\")|\.trim\(\)|valueAsNumber|\.length\b|!\s*\w+(\.\w+)*\.value\b|validity", whole):
            hit("JS-NUM-18", n, "an empty field becomes 0")


def truth(e, n, hit, u, look, project):
    """What is wrong with this value as a condition."""
    e = strip(e)
    if e.k == "Call" and not e.opt:
        c = look.cname(e.f)
        last = c.rsplit(".", 1)[-1]
        if last in ("filter", "map", "split", "concat", "querySelectorAll", "getElementsByClassName", "getElementsByTagName", "keys", "entries") and e.f.k == "Mem" and (last != "keys" or c == "Object.keys"):
            hit("JS-EQL-03", n, "a list is always true, also an empty one")
    v = value(e)
    if e.k == "Id" and v is not None and v.k in ("Arr", "Obj") and e.bind is not None and e.bind.kind == "const":
        hit("JS-EQL-03", n, "a list or object is always true, also an empty one")
    c = look.cname(e)
    m = re.fullmatch(r"process\.env\.(\w+)", c) or re.fullmatch(r"http\.req\.query\.(\w+)", c)
    if m and FLAG.search(m[1]):
        hit("JS-EQL-10", n, f"{m[1]}=false is also true", [m[1]])


def cond(test, n, hit, u, look, project):
    e = strip(test)
    if e.k == "Asg" and e.op == "=" and not getattr(e, "paren", False) and n.k in ("If", "Cond"):
        hit("JS-QLT-05", n if n.k != "If" else e)
    elif e.k == "Asg" and e.op == "=" and n.k in ("If", "Cond") and strip(e.right).k in ("Num", "Str", "Bool", "Null"):
        hit("JS-QLT-05", e)
    if e.k in ("Arr", "Obj", "Fn") or n.k in ("If", "Cond") and e.k in ("Str", "Num", "Bool") and not (e.k == "Bool" and False):
        hit("JS-EQL-03", n, "the answer is fixed")
    if e.k == "Call" and e.f.k == "Mem" and e.f.prop in ("indexOf", "search", "findIndex") and e.args:
        hit("JS-ARR-09", e, "0 is the first place and counts as false, -1 counts as true")
    truth(e, n, hit, u, look, project)
    if e.k == "Log":
        for x in (e.a, e.b):
            x = strip(x)
            if x.k == "Call" and x.f.k == "Mem" and x.f.prop in ("indexOf", "search", "findIndex") and x.args:
                hit("JS-ARR-09", x, "0 is the first place and counts as false, -1 counts as true")
            truth(x, n, hit, u, look, project)


def v_If(n, hit, u, look, project):
    cond(n.test, n, hit, u, look, project)
    if n.then.k == "Empty":
        hit("JS-QLT-07", n, "the semicolon ends the if; what follows always runs")
    if n.other is not None and n.other.k not in ("If",) and same(n.then, n.other, u) and n.then.k == "Block" and n.then.body:
        hit("JS-QLT-08", n, "both branches are the same")
    seen, x = [" ".join(u.text_of(n.test).split())], n.other
    if n.up is not None and n.up.k == "If" and n.up.other is n:
        return
    while x is not None and x.k == "If":
        t = " ".join(u.text_of(x.test).split())
        if t in seen:
            hit("JS-QLT-08", x, "this condition was already asked")
        seen.append(t)
        x = x.other
    checked_then_used(n, hit, u)


def checked_then_used(n, hit, u):
    """if (x) { ... }  and then x.y all the same"""
    if n.other is not None or n.up is None or n.up.k not in ("Block", "Program", "Fn") or ends(n.then):
        return
    t = null_test(n.test, u)
    if t is None or not t[1] or strip(n.test).k not in ("Id", "Bin"):
        return
    name = t[0]
    if not re.fullmatch(r"[\w$]+", name):
        return
    if any(ident(a.left) == name and a.left.k == "Id" for a in walk(n.then, "Asg")):
        return
    items = n.up.body if n.up.k != "Fn" else []
    for s in items[items.index(n) + 1:] if n in items else ():
        if any(d.id.k == "Id" and d.id.name == name for d in walk(s, "Dtor")) or any(a.left.k == "Id" and a.left.name == name for a in walk(s, "Asg")):
            return
        if s.k in ("If", "Switch", "Try", "While", "For", "ForOf", "ForIn", "Fn", "Class"):
            if s.k == "If" and re.search(rf"\b{re.escape(name)}\b", u.text_of(s.test)):
                if ends(s.then):
                    return
                continue
            if s.k in ("Fn", "Class"):
                continue
        for m in walk(s, "Mem", into=False):
            if not m.opt and m.obj.k == "Id" and m.obj.name == name and not guarded(m, s, name, u):
                hit("JS-NUL-03", m, f"line {n.line} says that {name} can be missing", [name])
                return


def guarded(m, top, name, u):
    x, p = m, m.up
    while p is not None and x is not top:
        if p.k in ("Log", "Cond", "If") and x is not getattr(p, "a" if p.k == "Log" else "test", None) and re.search(rf"\b{re.escape(name)}\b", u.text_of(p.a if p.k == "Log" else p.test)):
            return True
        if p.k == "Try":
            return True
        x, p = p, p.up
    return False


def v_Cond(n, hit, u, look, project):
    cond(n.test, n, hit, u, look, project)
    if same(n.a, n.b, u):
        hit("JS-QLT-08", n, "both answers are the same")


def v_While(n, hit, u, look, project):
    cond(n.test, n, hit, u, look, project)
    t = strip(n.test)
    body = n.body
    waits = any(True for _ in walk(body, "Await", "Yield", into=False))
    if n.k == "While" and body.k == "Empty" or body.k == "Block" and not body.body:
        if t.k != "Asg" and not any(True for _ in walk(t, "Call", "Upd", "Asg")):
            hit("JS-RES-05", n, "nothing can change the condition while the loop runs")
            return
    if re.search(r"Date\.now\(\)|new Date\(\)|performance\.now\(\)", u.text_of(t)) and not waits and t.k == "Bin":
        hit("JS-RES-05", n, "the loop only waits, and nothing else can run")
        return
    names = {i.name for i in walk(t, "Id")}
    if t.k in ("Id", "Un", "Bin", "Log") and names and not waits and not any(True for _ in walk(t, "Call", "Upd", "Asg")) and not any(m.k == "Mem" for m in walk(t, "Mem")):
        changed = {x.name for a in walk(body, "Asg") for x, _, _ in targets(a.left) if x.k == "Id"} | {strip(a.e).name for a in walk(body, "Upd") if strip(a.e).k == "Id"}
        if not names & changed and not any(True for _ in walk(body, "Break", "Ret", "Throw", "Cont")) and not any(d.id.k == "Id" and d.id.name in names for d in walk(body, "Dtor")) and not any(callback(x) for c in walk(body, "Call") for x in c.args):
            hit("JS-QLT-09", n, f"nothing in the loop changes {', '.join(sorted(names)[:3])}")


def v_For(n, hit, u, look, project):
    if n.k == "For":
        if n.body.k == "Empty" and n.step is not None and n.end_line == n.line:
            nxt = after(n)
            if nxt is not None and nxt.k == "Block":
                hit("JS-QLT-07", n, "the semicolon ends the loop; the block after it runs once")
        step = strip(n.step) if n.step is not None else None
        t = strip(n.test) if n.test is not None else None
        if step is not None and any(type(x.v) is float and x.v != int(x.v) for x in walk(step, "Num")):
            hit("JS-NUM-12", n)
        if t is not None and t.k == "Bin":
            a, b = strip(t.a), strip(t.b)
            if t.op == "<=" and b.k == "Mem" and b.prop == "length" and a.k == "Id":
                arr = u.text_of(b.obj)
                if any(m.computed and u.text_of(m.obj) == arr and strip(m.prop).k == "Id" and strip(m.prop).name == a.name for m in walk(n.body, "Mem")):
                    hit("JS-ARR-06", n, "<= goes one too far", [arr[:30]])
            down = step is not None and (step.k == "Upd" and step.op == "--" or step.k == "Asg" and step.op == "-=")
            up = step is not None and (step.k == "Upd" and step.op == "++" or step.k == "Asg" and step.op == "+=")
            if a.k == "Id" and step is not None and step.k == "Upd" and ident(step.e) == a.name and (down and t.op in ("<", "<=") or up and t.op in (">", ">=")):
                hit("JS-QLT-09", n, "the counter runs away from the limit")
            if up and b.k == "Mem" and b.prop == "length":
                shrink(n, u.text_of(b.obj), a.name if a.k == "Id" else "", hit, u)
        if n.test is None and n.init is None and n.step is None:
            pass
    else:
        v = value(n.right)
        name = u.text_of(n.right)
        if n.k == "ForIn" and (v is not None and v.k == "Arr" or v is not None and v.k == "New" and look.cname(v.f) == "Array" or v is not None and v.k == "Call" and v.f.k == "Mem" and v.f.prop in ("split", "map", "filter", "slice", "sort", "concat")):
            hit("JS-ARR-04", n)
        elif n.k == "ForIn" and v is not None and v.k not in ("Obj",) and re.fullmatch(r"[\w$.]+", name) and re.search(rf"\b{re.escape(name)}\.(length|push|splice)\b", u.text):
            hit("JS-ARR-04", n)
        if n.k == "ForOf":
            shrink(n, name, "", hit, u)


def shrink(n, arr, i, hit, u):
    for c in walk(n.body, "Call", into=False):
        if c.f.k == "Mem" and c.f.prop in ("splice", "shift", "pop", "unshift") and u.text_of(c.f.obj) == arr:
            back = inside(c, "Block")
            if ends(back) if back is not None else False:
                continue
            if i and re.search(rf"\b{re.escape(i)}\s*(--|-=)|--\s*{re.escape(i)}\b", u.text_of(n.body)):
                continue
            hit("JS-ARR-05", c, names=[arr[:30]])
            return


def after(n):
    p = n.up
    items = getattr(p, "body", None)
    if isinstance(items, list) and n in items:
        i = items.index(n) + 1
        return items[i] if i < len(items) else None
    return None


# ---------------------------------------------------------------- literals
def v_Num(n, hit, u, look, project):
    t = n.text
    if re.fullmatch(r"0\d+", t):
        hit("JS-NUM-10", n, f"{t} is {n.v}")
    elif type(n.v) is int and n.v > 2 ** 53 and not t.endswith("n") and "e" not in t.lower() and int(float(n.v)) != n.v:
        hit("JS-NUM-01", n, f"it becomes {int(float(n.v))}")


def v_Str(n, hit, u, look, project):
    if re.search(r"(?<!\\)(\\\\)*\\([1-7]|0\d)", getattr(n, "raw", "")):
        hit("JS-NUM-10", n, "octal number in a text")


def v_Re(n, hit, u, look, project):
    if re.search(r"[a-z0-9-](?<!\\)\.(com|org|net|io|local|internal|example|gov|edu|js|json|exe|html?|php)\b", n.v, re.I) and not re.search(r"\\\.(com|org|net|io|local|internal|example|gov|edu)", n.v):
        hit("JS-TXT-05", n)


def v_Obj(n, hit, u, look, project):
    if n.up is not None and n.up.k == "Asg" and n.up.left is n:
        return
    seen = {}
    for p in n.props:
        if p.k == "Prop" and isinstance(p.key, str) and p.kind not in ("get", "set"):
            if p.key in seen and p.key != "__proto__":
                hit("JS-OBJ-07", p, f"{p.key} is also in line {seen[p.key]}", [p.key])
            seen.setdefault(p.key, p.line)
        if p.k == "Prop" and p.value is not None and p.value.k == "Fn" and p.value.arrow and any(True for _ in arrow_this(p.value)) and n.up is not None and len(n.props) > 1:
            home = p.fn
            while home is not None and home.arrow:
                home = home.fn
            if home is None and look.klass(p) is None:
                hit("JS-OBJ-05", p, "this is not the object here")


def arrow_this(f):
    for x in walk(f, "This"):
        p = x.fn
        while p is not None and p.arrow and p is not f:
            p = p.fn
        if p is f:
            yield x


# ---------------------------------------------------------------- calls
def v_Call(n, hit, u, look, project):
    cn = look.cname(n.f)
    f = n.f
    name = f.prop if f.k == "Mem" and not f.computed else f.name if f.k == "Id" else ""
    a = strip(n.args[0]) if n.args else None
    free = f.k == "Id" and f.bind is None
    if name in ARRAY_CB and f.k == "Mem" and a is not None:
        cb = callback(a)
        if cb is not None and a.k == "Fn" and cb.body is not None and cb.body.k == "Block" and cb.body.body and not cb.gen and name != "map":
            if not any(r.e is not None for r in own(cb, "Ret")) and not any(True for _ in own(cb, "Throw")):
                hit("JS-NUL-09", a, f"{name} gets undefined every time")
        elif cb is not None and a.k == "Fn" and name == "map" and cb.body.k == "Block" and cb.body.body and not any(r.e is not None for r in own(cb, "Ret")) and not (n.up is not None and n.up.k == "Expr") and not any(True for _ in own(cb, "Throw")):
            hit("JS-NUL-09", a, "map gets undefined every time")
        if a.k == "Fn" and a.asyn:
            up = n.up
            safe = up is not None and (up.k == "Call" and re.search(r"Promise\.(all|allSettled|any|race)$|pMap|\.push$", look.cname(up.f) or "") or up.k in ("Ret", "Dtor", "Spread", "Fn", "Arr", "Asg", "Mem", "Prop"))
            if name in ("filter", "some", "every", "find", "findIndex", "sort", "reduce") and name != "reduce" or name == "map" and not safe:
                hit("JS-ARR-10", n, "a promise counts as true" if name in ("filter", "some", "every", "find", "findIndex") else "")
        if name in ("sort", "toSorted"):
            order(a, n, hit, u)
        if name == "map" and a.k == "Id" and a.name == "parseInt":
            hit("JS-NUM-06", n, "the second argument of map becomes the number system")
    if name == "forEach" and a is not None and a.k == "Fn" and a.asyn:
        hit("JS-ARR-10", n)
    if name == "forEach" and a is not None and a.k == "Fn" and f.k == "Mem":
        shrink_cb(a, u.text_of(f.obj), hit, u)
    if name in ("sort", "toSorted") and f.k == "Mem" and not n.args:
        v = value(f.obj)
        nums = v is not None and v.k == "Arr" and v.items and all(x is not None and type(fixed(x)) in (int, float) for x in v.items) or v is not None and v.k == "Call" and v.args and (ident(v.args[0]) in ("Number", "parseFloat", "parseInt"))
        o = strip(f.obj)
        if o.k == "Arr" and len(o.items) == 1 and o.items[0] is not None and o.items[0].k == "Spread":
            o = strip(o.items[0].e)                      # [...readings].sort()
        if nums or NUMBERISH.search(ident(o)) or strip(f.obj).k == "Call" and strip(f.obj).args and ident(strip(f.obj).args[0]) in ("Number", "parseFloat"):
            hit("JS-ARR-01", n)
    if name in ("sort", "reverse") and f.k == "Mem" and f.obj.k == "Id" and f.obj.bind is not None and f.obj.bind.kind == "param" and not f.obj.bind.key and not f.obj.bind.writes and n.up is not None and n.up.k != "Expr":
        hit("JS-ARR-03", n, names=[f.obj.name])
    if name == "fill" and a is not None and a.k in ("Arr", "Obj", "New") and f.k == "Mem":
        hit("JS-ARR-07", n)
    if name in ("map", "forEach") and f.k == "Mem" and strip(f.obj).k in ("Call", "New") and look.cname(strip(f.obj).f) == "Array" and len(strip(f.obj).args) == 1:
        hit("JS-ARR-11", n, "empty places are left out, so nothing runs")
    if n.up is not None and n.up.k == "Expr" and f.k == "Mem" and (name in PURE and (name != "normalize" or n.args or re.search(r"text|str|name|path", u.text_of(f.obj), re.I)) or name == "replace" and len(n.args) == 2) and not re.search(r"(router|history|location|navigate|navigation|\$|jQuery|with|nav|state|store|gsap|scene|page|app|editor|layer|view|table|chain|query|builder|db|ctx|knex)\b", u.text_of(f.obj), re.I) and look.cname(f.obj).split(".")[0] not in ("fs", "fs-extra", "lodash"):
        if not (name in ("filter", "concat", "slice", "with") and not n.args and name != "slice"):
            hit("JS-ARR-08", n, f"{name} gives a new value")
    if name in ("split",) and text(a) == "" and f.k == "Mem" if a is not None else False:
        hit("JS-TXT-11", n)
    if name == "replace" and f.k == "Mem" and a is not None and a.k == "Str" and len(n.args) == 2 and re.fullmatch(r"[<>'\"/\\;&|`$\n\r]|\.\./?|\.\.\\\\|--|&lt;|<script>|</script>|<!--|javascript:|\s", a.v) and strip(n.args[1]).k in ("Str", "Tpl"):
        hit("JS-TXT-07", n, f"only the first {a.v!r}")
    if free and name in ("escape", "unescape"):
        hit("JS-TXT-12", n)
    if free and name in ("encodeURIComponent", "encodeURI") and a is not None and a.k == "Call" and ident(a.f) in ("encodeURIComponent", "encodeURI"):
        hit("JS-TXT-12", n, "encoded twice")
    if free and name in ("isNaN", "isFinite"):
        hit("JS-NUM-16", n, once=name)
    if name in ("isNaN", "isFinite") and cn in ("window.isNaN", "global.isNaN"):
        hit("JS-NUM-16", n, once=name)
    if cn in ("parseInt", "Number.parseInt") and len(n.args) == 1 and a.k != "Num":
        hit("JS-NUM-06", n, "0x10 is read as 16", once="radix")
    if cn == "Number" and a is not None and (a.k == "Mem" and a.prop == "value" or look.cname(a) == "prompt()"):
        empty(n, a, hit, u)
    if cn in ("Number", "Number.parseInt", "parseInt") and a is not None and re.search(r"readBig\w+\(\)$|BigInt\(\)$", look.cname(a) or ""):
        hit("JS-NUM-13", n, "above 2^53 the last digits change")
    if cn in ("Math.max", "Math.min") and len(n.args) == 1 and n.args[0].k == "Spread":
        t = fn_text(n, u)
        arr = u.text_of(n.args[0].e)
        root = re.match(r"[\w$.]+", arr)
        if not (root and re.search(rf"{re.escape(root[0])}\.length|!\s*{re.escape(root[0])}\b", t)) and "length" not in t:
            hit("JS-NUM-14", n)
    if cn == "String.fromCharCode" and any(x.k == "Spread" for x in n.args) or cn == "String.fromCharCode.apply" and len(n.args) == 2:
        hit("JS-ARR-13", n, "a long buffer ends the stack")
    if cn in ("setTimeout", "setInterval") and len(n.args) > 1:
        d = fixed(n.args[1])
        if type(d) in (int, float) and d > 2147483647:
            hit("JS-TIM-04", n, f"{int(d)} ms")
    if name in ("getYear",) and f.k == "Mem" and not n.args:
        hit("JS-TIM-07", n)
    if name == "getDay" and f.k == "Mem":
        p = n.up
        while p is not None and p.k in ("Bin", "Call", "Mem", "Tpl", "Cond"):
            q = p
            p = p.up
            if re.search(r"getFullYear|getMonth", u.text_of(q)):
                hit("JS-TIM-07", n, "getDay is the day of the week")
                break
    if cn == "JSON.parse" and a is not None and a.k == "Call" and look.cname(a.f) == "JSON.stringify":
        hit("JS-OBJ-11", n)
    if cn == "Date.parse" or cn == "Date" and False:
        zone(n, a, hit, u)
    if name in ("setMonth",) and a is not None and fixed(a) == 12:
        hit("JS-TIM-01", n)
    if name == "setTime" and re.search(r"24\s*\*\s*(60\s*\*\s*60|3600)|86400000|864e5", u.text_of(n)) or name == "setTime" and False:
        hit("JS-TIM-05", n)
    if cn in ("Buffer.allocUnsafe", "Buffer.allocUnsafeSlow") and not (a is not None and fixed(a) == 0) and not (n.up is not None and n.up.k == "Mem" and n.up.prop == "fill"):
        nm = n.up.id.name if n.up is not None and n.up.k == "Dtor" and n.up.id.k == "Id" else None
        if not (nm and re.search(rf"\b{re.escape(nm)}\.fill\(|\.copy\(\s*{re.escape(nm)}\b", fn_text(n, u))):
            hit("JS-BIN-01", n)
    if cn == "Buffer" and n.k == "Call" and a is not None:
        hit("JS-BIN-01", n, "Buffer() gives memory that was not cleared when the value is a number")
    if re.fullmatch(r"get(Uint|Int|Float|BigInt|BigUint)(16|32|64)", name) and len(n.args) == 1 or re.fullmatch(r"set(Uint|Int|Float|BigInt|BigUint)(16|32|64)", name) and len(n.args) == 2:
        if f.k == "Mem" and re.search(r"DataView|view|dv", look.cname(f.obj) + u.text_of(f.obj), re.I):
            hit("JS-BIN-04", n, "without a third or second argument it is big endian", once=f"dv{n.fn.start if n.fn else 0}")
    if name in ("includes", "startsWith", "indexOf", "endsWith") and f.k == "Mem" and a is not None and type(text(a)) is str:
        t = text(a)
        who = u.text_of(f.obj)
        if re.search(r"origin|host|url|referr?er|href|domain", who, re.I) and re.search(r"^(https?://)?[\w-]+(\.[\w-]+)+(:\d+)?$", t) and not re.search(r"\.(js|css|html?|json|png|svg|ts|php)$", t):
            if name in ("includes", "indexOf") or name == "startsWith" or name == "endsWith" and not t.startswith("."):
                if not (name == "indexOf" and re.search(r"(allow|white|list|origins|hosts|domains)", who, re.I)) and not re.search(r"(allowed|white|list|origins|hosts|domains)\w*$", who, re.I):
                    hit("JS-TXT-15", n, f"'{t[:60]}' also fits another address")
    if name == "test" and f.k == "Mem" and f.obj.k == "Id" and f.obj.bind is not None:
        b = f.obj.bind
        if isinstance(b.init, jsmodel.N) and strip(b.init).k == "Re" and re.search(r"[gy]", strip(b.init).flags) and (b.scope.home().node is not (n.fn or u.tree) or inside(n, "For", "While", "ForOf", "ForIn")) and "lastIndex" not in u.text:
            hit("JS-TXT-06", n, names=[b.name])
    if cn in ("Object.defineProperty",) and a is not None and re.fullmatch(r"(Array|String|Object|Number|Date|Function|Promise|RegExp|Map|Set|Boolean)\.prototype", dotted(a) or ""):
        hit("JS-OBJ-06", n)
    g = project.goes(n)
    if g is not None and g.k == "Fn" and g.body is not None and not any(x.k == "Spread" for x in n.args) and not re.search(r"\barguments\b", project.look_of(g).unit.text[g.start:g.end]):
        need = 0
        for i, p in enumerate(g.params):
            if p.init is None and not p.opt and not p.rest and not (p.type and re.search(r"\bundefined\b|\bvoid\b|^any$", p.type)) and not (p.id.k == "Id" and p.id.name == "this"):
                need = i + 1
        shift = 1 if g.params and g.params[0].id.k == "Id" and g.params[0].id.name == "this" else 0
        if len(n.args) < need - shift and not getattr(n, "tagged", False):
            p = g.params[len(n.args) + shift]
            t = project.look_of(g).unit
            body = t.text[g.body.start:g.body.end]
            if p.id.k == "ObjP":
                hit("JS-NUL-07", n, f"{g.label} takes its argument apart, and there is none")
            elif p.id.k == "Id":
                nm = re.escape(p.id.name)
                if re.search(rf"\b{nm}\b", body) and not re.search(rf"(!|typeof\s+|\(|&&\s*|\|\|\s*|if\s*\(\s*){nm}\s*(\)|&&|\|\||\?|===?|!==?)|\b{nm}\s*(\|\||\?\?|&&|\?[^.]|\?\.|===?|!==?|\?\?=|\|\|=)|typeof\s+{nm}|=\s*{nm}\s*;?\s*$", body) and u.kind == "js" and re.search(rf"\b{nm}\s*(\.|\[|\(|[-*/%+])|[-*/%+]\s*{nm}\b", body):
                    hit("JS-CLS-05", n, f"{p.id.name} is missing", [g.label])
    c = project.fn_of(n.f) if f.k in ("Id",) else None
    if c is not None and c.k == "Class":
        hit("JS-CLS-07", n, "a class needs new")
    elif c is not None and c.k == "Fn" and c.name and c.name[0].isupper() and not c.arrow and any(True for x in own(c, "Asg") if x.left.k == "Mem" and x.left.obj.k == "This") and not re.search(r"instanceof", project.look_of(c).unit.text[c.start:c.end]):
        hit("JS-CLS-07", n, "without new, this is something else")
    for i, x in enumerate(n.args):
        x = strip(x)
        if x.k == "Mem" and not x.computed and x.obj.k == "This":
            klass = look.klass(x)
            m = next((m for m in klass.members if m.key == x.prop and m.kind == "method"), None) if klass is not None else None
            if m is not None and not m.value.arrow and any(True for _ in walk(m.value, "This")) and not re.search(rf"\.{re.escape(x.prop)}\s*=\s*this\.{re.escape(x.prop)}\.bind\(|autobind|bindAll", u.text) and not (len(n.args) > i + 1 and n.args[i + 1].k == "This"):
                hit("JS-OBJ-04", n, f"this.{x.prop} is called without its object", [x.prop])
        elif x.k == "Mem" and x.obj.k == "Id" and cn in ("setTimeout", "setInterval", "process.nextTick", "setImmediate") and i == 0:
            m = project.member_fn(x.obj, x.prop) if not x.computed else None
            if m is not None and m.k == "Fn" and not m.arrow and any(True for _ in walk(m, "This")):
                hit("JS-OBJ-04", n, f"{x.prop} is called without its object", [x.prop])
    if name in ("Buffer.alloc", "alloc") and cn == "Buffer.alloc" and a is not None and a.k == "Mem" and a.prop == "length" and n.up is not None and n.up.k == "Dtor":
        s, buf = u.text_of(a.obj), n.up.id.name if n.up.id.k == "Id" else ""
        if buf and re.search(rf"\b{re.escape(buf)}\.write\(\s*{re.escape(s)}\b", fn_text(n, u)):
            hit("JS-TXT-11", n, "length counts characters, not bytes")


def shrink_cb(f, arr, hit, u):
    for c in walk(f, "Call"):
        if c.f.k == "Mem" and c.f.prop in ("splice", "shift", "pop") and u.text_of(c.f.obj) == arr:
            hit("JS-ARR-05", c, names=[arr[:30]])
            return


def order(cb, n, hit, u):
    cb = callback(cb)
    if cb is None or cb.body is None:
        return
    outs = [cb.body] if cb.body.k != "Block" else [r.e for r in own(cb, "Ret") if r.e is not None]
    for e in outs:
        e = strip(e)
        if len(outs) == 1 and e.k == "Bin" and e.op in ("<", ">", "<=", ">="):
            hit("JS-ARR-02", n, "true and false are only 1 and 0")
            return
        if len(outs) == 1 and e.k == "Cond" and strip(e.test).k == "Bin" and strip(e.test).op in ("<", ">", "<=", ">=") and {fixed(e.a), fixed(e.b)} in ({1, 0}, {-1, 0}):
            hit("JS-ARR-02", n, "the answer is 0 one way and not 0 the other way")
            return
        if "Math.random()" in u.text_of(e):
            hit("JS-ARR-02", n, "the answer changes from call to call")
            return


def zone(n, a, hit, u):
    if a is None:
        return
    t = text(a)
    if t is not None:
        if re.search(r"^\d{4}-\d\d-\d\d[ T]\d\d:\d\d(:\d\d(\.\d+)?)?$", t):
            hit("JS-TIM-02", n, "time of the computer it runs on")
        elif re.search(r"^\d{4}-\d\d-\d\d$", t):
            hit("JS-TIM-02", n, "this form is read as UTC, others as local time")
        elif re.search(r"^\d{1,2}[/.]\d{1,2}[/.]\d{2,4}", t):
            hit("JS-TIM-02", n, "day and month depend on the engine")
    elif a.k == "Tpl" and len(a.items) >= 2 and re.fullmatch(r"[ T]", a.texts[1]) and not re.search(r"Z|[+-]\d\d", a.texts[-1]):
        hit("JS-TIM-02", n, "time of the computer it runs on")
    elif a.k == "Tpl" and len(a.items) == 1 and re.search(r"^[ T]\d\d:\d\d(:\d\d)?$", a.texts[-1]):
        hit("JS-TIM-02", n, "time of the computer it runs on")
    elif a.k == "Bin" and a.op == "+" and strip(a.b).k == "Str" and re.search(r"^[ T]\d\d:\d\d(:\d\d)?$", strip(a.b).v):
        hit("JS-TIM-02", n, "time of the computer it runs on")
    elif a.k == "Bin" and a.op == "+" and strip(a.a).k == "Bin" and text(strip(a.a).b) in (" ", "T"):
        hit("JS-TIM-02", n, "time of the computer it runs on")


def v_New(n, hit, u, look, project):
    cn = look.cname(n.f)
    a = strip(n.args[0]) if n.args else None
    if cn == "Date":
        if len(n.args) == 1:
            zone(n, a, hit, u)
            if a.k == "Bin" and a.op in "+-" and re.search(r"(24\s*\*\s*(60\s*\*\s*60|3600)|86400000|864e5)", u.text_of(a)) and re.search(r"\.getTime\(\)|\.valueOf\(\)|^\s*\+?\s*[a-z]\w*(Date|Day|date|day)\b", u.text_of(a)):
                hit("JS-TIM-05", n)
        elif len(n.args) >= 2:
            m = strip(n.args[1])
            if fixed(m) == 12:
                hit("JS-TIM-01", n, "12 is January of the next year")
            elif m.k == "Mem" and m.computed and fixed(m.prop) in (0, 1) or m.k == "Call" and look.cname(m.f) in ("Number", "parseInt") and m.args and strip(m.args[0]).k == "Mem" and strip(m.args[0]).computed:
                hit("JS-TIM-01", n, "the month of the text counts from 1")
            elif m.k == "Id" and re.fullmatch(r"month|mm|mon", m.name, re.I) and m.bind is not None and m.bind.kind in ("const", "let", "var") and not re.search(rf"\b{m.name}\s*-\s*1|{m.name}\s*-=\s*1|{m.name}--", fn_text(n, u)) and m.bind.key is not None:
                hit("JS-TIM-01", n, "the month of the text counts from 1")
    elif cn == "Array" and len(n.args) == 1 and a.k != "Num" and a.k != "Spread" and not (n.up is not None and n.up.k == "Mem"):
        if not re.search(r"count|len|size|num|max|total|\bn\b|\*|\+|Math\.", u.text_of(a), re.I):
            hit("JS-ARR-11", n, "one number makes empty places, not a list with it")
    elif cn == "Buffer":
        hit("JS-BIN-01", n, "new Buffer(number) gives memory that was not cleared")
    elif cn in ("Uint8Array", "DataView", "Uint16Array", "Int16Array", "Float32Array", "Uint32Array", "Int32Array") and len(n.args) == 1 and a.k == "Mem" and a.prop == "buffer" and not a.computed and re.search(r"Buffer|buf|data|chunk|payload|msg|packet", look.cname(a.obj) + u.text_of(a.obj)) and not re.search(r"ArrayBuffer|Array\(\)$", look.cname(a.obj)):
        hit("JS-BIN-07", n, "buffer.buffer is the shared memory of many buffers; byteOffset and length are missing")
    elif cn in ("Uint8Array", "Uint8ClampedArray", "Int8Array") and a is not None and a.k == "Arr":
        top = 127 if cn == "Int8Array" else 255
        if cn != "Uint8ClampedArray" and any(x is not None and type(fixed(x)) in (int, float) and (fixed(x) > top or fixed(x) < -128 or fixed(x) < 0 and top == 255) for x in a.items):
            hit("JS-BIN-06", n)
    for x in (n.f,):
        if getattr(x, "paren", False) and opt_chain(x):
            hit("JS-NUL-06", n)


def v_Spread(n, hit, u, look, project):
    if opt_chain(strip(n.e)) and n.up is not None and n.up.k in ("Call", "Arr", "New"):
        hit("JS-NUL-06", n, "a missing list cannot be spread")


# ---------------------------------------------------------------- writes
def v_Asg(n, hit, u, look, project):
    typed(n, hit, look)
    l = n.left
    r = strip(n.right)
    if l.k == "Mem":
        d = dotted(l) or ""
        m = re.match(r"(Array|String|Object|Number|Date|Function|Promise|RegExp|Map|Set|Boolean|Element|Node|HTMLElement)\.prototype\.\w+$", d)
        if m:
            hit("JS-OBJ-06", n)
        elif re.search(r"\.prototype\.\w+$", d) and r.k == "Fn" and r.arrow and any(True for _ in arrow_this(r)):
            hit("JS-OBJ-05", n, "this is not the object here")
        if l.computed and l.obj.k == "Id" and l.obj.name == "arguments":
            hit("JS-CLS-10", n)
        o = l.obj
        if o.k == "Mem" and strip(o.obj).k == "Id" and strip(o.obj).bind is not None:             # copy.a.b = x
            b = strip(o.obj).bind
            i = strip(b.init) if b.init is not None and isinstance(b.init, jsmodel.N) and not b.key else None
            shallow = i is not None and (i.k == "Obj" and i.props and i.props[0].k == "Spread" and not any(p.k == "Prop" and p.key == o.prop for p in i.props) or i.k == "Call" and look.cname(i.f) in ("Object.assign", "lodash.clone") and (look.cname(i.f) != "Object.assign" or strip(i.args[0]).k == "Obj") or i.k == "Call" and i.f.k == "Mem" and i.f.prop == "slice" and not i.args or i.k == "Arr" and len(i.items) == 1 and i.items[0] is not None and i.items[0].k == "Spread")
            if shallow and not re.search(rf"\b{re.escape(b.name)}\.{re.escape(o.prop) if not o.computed else '~'}\s*=[^=]", u.text[b.node.start:n.start]):
                hit("JS-OBJ-01", n, "the original changes as well", [b.name])
        if o.k == "Id" and o.bind is not None and o.bind.kind == "param":
            b = o.bind
            p = b.param[0].params[b.param[1]]
            d0 = strip(p.init) if p.init is not None else None
            if d0 is not None and d0.k == "Id" and d0.bind is not None and value(d0) is not None and value(d0).k in ("Obj", "Arr") and not b.key:
                hit("JS-OBJ-09", n, f"it changes {d0.name}, the default of every other call", [d0.name])
    if n.op == "=" and l.k == "Id" and l.name in ("undefined", "NaN", "Infinity"):
        hit("JS-CLS-08", n)
    if n.op == "+=" and strip(n.right).k == "Num" and l.k == "Id" and l.bind is not None and l.bind.init is not None and isinstance(l.bind.init, jsmodel.N) and strip(l.bind.init).k == "Mem" and strip(l.bind.init).prop == "value":
        hit("JS-NUM-02", n, "this value is text")
    if n.up is not None and n.up.k == "Expr" and l.k in ("Id", "Mem") and same(l, n.right, u) and n.op == "=":
        hit("JS-EQL-08", n, "a value is given to itself")


def typed(n, hit, look):
    """bytes[0] = 300, and a change through a view of the same memory."""
    l = strip(n.left)
    if l.k != "Mem" or not l.computed or n.op != "=":
        return
    v = value(l.obj)
    if v is not None and v.k == "New":
        top = {"Uint8Array": (0, 255), "Int8Array": (-128, 127), "Uint16Array": (0, 65535), "Int16Array": (-32768, 32767)}.get(look.cname(v.f))
        x = fixed(n.right)
        if top and type(x) in (int, float) and not top[0] <= x <= top[1]:
            hit("JS-BIN-06", n, f"{x} does not fit")
    elif v is not None and v.k == "Call" and v.f.k == "Mem" and (v.f.prop == "subarray" or v.f.prop == "slice" and re.search(r"Buffer|buf$|chunk|packet|frame", look.cname(v.f.obj) or "")) and strip(v.f.obj).k in ("Id", "Mem"):
        hit("JS-BIN-07", n, "the original changes as well")


def v_Upd(n, hit, u, look, project):
    e = n.e
    if e.k == "Mem" and e.computed and e.obj.k == "Id" and e.obj.bind is not None:
        i = e.obj.bind.init
        i = strip(i) if isinstance(i, jsmodel.N) else None
        if i is not None and (i.k == "Obj" and not i.props or i.k == "Call" and look.cname(i.f) == "Object.create"):
            nm = re.escape(e.obj.name)
            if not re.search(rf"\b{nm}\[[^\]]+\]\s*(=[^=]|\|\|=|\?\?=)|in\s+{nm}\b|{nm}\.hasOwn|hasOwn\(\s*{nm}|if\s*\(\s*!?\s*{nm}\[", fn_text(n, u)):
                hit("JS-NUM-17", n, "the first time nothing is stored there", [e.obj.name])


# ---------------------------------------------------------------- functions and classes
def v_Fn(n, hit, u, look, project):
    if n.body is None:
        return
    lines = n.end_line - n.line + 1
    own_nodes = list(own(n))
    branches = 1 + sum(1 for x in own_nodes if x.k in ("If", "For", "ForIn", "ForOf", "While", "Do", "Cond") or x.k == "Case" and x.test is not None or x.k == "Log" and x.op in ("&&", "||", "??") or x.k == "Try" and x.handler is not None)
    if branches > 30 and u.host is None:
        hit("JS-QLT-01", n, f"{branches} paths", [n.label])
    if lines > 200 and u.host is None and not (n.fn is None and n.up.k == "Call"):
        hit("JS-QLT-02", n, f"{lines} lines", [n.label])
    if n.body.k == "Block":
        returns(n, own_nodes, hit, u, project)
    if n.arrow:
        home = n.fn
        while home is not None and home.arrow:
            home = home.fn
        if home is None:
            for x in own_nodes:
                if x.k == "Id" and x.name == "arguments" and x.bind is None:
                    hit("JS-CLS-10", x, "an arrow function has no arguments of its own")
                    break
    if u.kind == "ts" and n.rtype and re.search(r"\bis\s+\w+", n.rtype):
        guard(n, hit, u)
    m = n.method
    if m is not None and getattr(m, "kind", "") == "constructor":
        c = look.klass(n)
        if c is not None and c.base is not None:
            sup = next((x for x in own_nodes if x.k == "Call" and x.f.k == "Super"), None)
            first = next((x for x in own_nodes if x.k == "This"), None)
            if sup is None and not any(x.k in ("Ret", "Throw") for x in own_nodes):
                hit("JS-CLS-06", n, "super() is missing")
            elif first is not None and sup is not None and first.start < sup.start and not (inside(first, "Call") is sup):
                hit("JS-CLS-06", first, "this does not exist before super()")
    if m is not None and m.k == "Member" and n.body.k == "Block" and len(n.body.body) == 1 and n.body.body[0].k == "Ret" and n.body.body[0].e is not None:
        e = strip(n.body.body[0].e)
        if e.k == "Mem" and e.obj.k == "This" and not e.computed:
            c = look.klass(n)
            field = next((x for x in c.members if x.kind == "field" and isinstance(x.key, str) and x.key == e.prop), None)
            hidden = e.prop.startswith(("_", "#")) or field is not None and "private" in field.mods
            vals = look.fields.get(c, {}).get(e.prop.lstrip("#"), ())
            if hidden and any(strip(v).k == "Arr" or look.cname(v) in ("Map()", "Set()") for v in vals) and not (field is not None and field.type and "Readonly" in field.type) and not (n.rtype and re.search(r"[Rr]eadonly", n.rtype)):
                hit("JS-OBJ-10", n, f"the caller gets {e.prop} itself", [e.prop])


def returns(n, nodes, hit, u, project):
    rets = [x for x in nodes if x.k == "Ret"]
    full = [x for x in rets if x.e is not None and not (strip(x.e).k == "Id" and strip(x.e).name == "undefined") and not (strip(x.e).k == "Un" and strip(x.e).op == "void")]
    for i, s in enumerate(n.body.body[:-1]):
        pass
    if not full or n.gen or n.method is not None and n.method.kind in ("constructor", "set"):
        return
    if all(strip(x.e).k in ("Call", "Await") for x in full):
        return
    open_ = not ends(n.body)
    bare = [x for x in rets if x.e is None]
    if (open_ or bare) and strong_use(n, project, u):
        x = bare[0] if bare else n
        hit("JS-NUL-08", x, f"line {full[0].line} gives a value, this path does not", [n.label])


def strong_use(n, project, u):
    """Somebody calls this function and uses what it gives back."""
    used = getattr(project, "used_results", None)
    if used is None:
        used = project.used_results = set()
        for v in project.units:
            for c in walk(v.tree, "Call"):
                p = c.up
                while p is not None and p.k in ("Await", "As", "NonNull"):
                    p = p.up
                if p is not None and p.k in ("Dtor", "Mem", "Bin", "Asg", "Tpl", "Spread") or p is not None and p.k == "Call" and c in p.args:
                    g = project.goes(c)
                    if g is not None:
                        used.add(id(g))
    if u.kind == "ts" and n.rtype and re.search(r"undefined|void|any|unknown|null", n.rtype):
        return False
    return id(n) in used


def guard(n, hit, u):
    t = re.search(r"\bis\s+(\w+)", n.rtype)[1]
    fields = None
    for x in u.tree.body:
        d = x.decl if x.k == "Export" and x.decl is not None else x
        if d.k in ("Iface", "Alias") and d.name == t:
            m = re.search(r"\{(.*)\}", d.type, re.S)
            if m:
                fields = [f for f in re.findall(r"(?:^|[;,{])\s*(?:readonly\s+)?([\w$]+)\s*:", m[1])]
    body = u.text[n.body.start:n.body.end]
    if fields:
        lost = [f for f in fields if not re.search(rf"\b{re.escape(f)}\b", body)]
        if lost and not re.search(r"\b(safeParse|validate|schema|every)\b", body):
            hit("JS-TSC-05", n, f"not checked: {', '.join(lost[:5])}", [n.label])
    elif re.fullmatch(r"\s*(\{\s*return\s+)?(true|!!\w+|typeof \w+ === ['\"]object['\"])\s*;?\s*\}?\s*", body):
        hit("JS-TSC-05", n, "nothing of the type is checked", [n.label])


def v_Class(n, hit, u, look, project):
    pass


# ---------------------------------------------------------------- statements
def v_Block(n, hit, u, look, project):
    items = n.body
    for i, s in enumerate(items[:-1]):
        nxt = items[i + 1]
        if ends(s) and nxt.k not in ("Fn", "Empty", "Class", "Iface", "Alias") and not (nxt.k == "Var" and nxt.kind == "var" and all(d.init is None for d in nxt.decls)) and not (nxt.k == "Break" and s.k in ("Ret", "Throw")):
            if s.k == "Ret" and s.e is None and nxt.line == s.line + 1 and nxt.k in ("Expr", "Block"):
                hit("JS-QLT-07", s, "return ends at the line break")
            else:
                hit("JS-QLT-03", nxt, f"line {s.end_line} always leaves")
            break


def v_Expr(n, hit, u, look, project):
    e = strip(n.e)
    if e.k == "Bin" and e.op in ("==", "===", "!=", "!==", "<", ">", "<=", ">="):
        hit("JS-QLT-10", n, "= is meant?" if e.op in ("==", "===") else "")
    elif e.k in ("Id", "Num", "Bin") and u.host != "node-red" and not (e.k == "Id" and n.up is not None and n.up.k == "Program" and len(n.up.body) == 1):
        hit("JS-QLT-10", n)
    elif e.k == "Mem" and u.kind == "js" and not re.search(r"\.offset(Width|Height)|getBounding|\.should\b|expect", u.text_of(e)):
        hit("JS-QLT-10", n)


def v_Switch(n, hit, u, look, project):
    cases = n.cases
    for i, c in enumerate(cases[:-1]):
        if c.body and not ends(c) and not any(b.k == "Break" for s in c.body for b in ([s] if s.k == "Break" else walk(s, "Break", into=False))) and not any(b.k in ("Ret", "Cont") for s in c.body for b in ([s] if s.k in ("Ret", "Cont") else ())):
            gap = u.raw[c.body[-1].start:cases[i + 1].start]
            if not re.search(r"falls?[\s-]*(through|thru)|no[\s-]*break|\$FALL", gap, re.I) and not ends(c.body[-1]):
                hit("JS-QLT-06", cases[i + 1], f"line {c.line} runs on into this case")
    e = strip(n.e)
    cn = look.cname(e)
    kinds = {type(fixed(c.test)) for c in cases if c.test is not None}
    if kinds and kinds <= {int, float} and (re.search(r"^process\.(env\.\w+|argv\.\w+)$|^http\.req\.(query|params)\.|\.getItem\(\)$|^prompt\(\)$", cn) or e.k == "Mem" and e.prop == "value" and re.search(r"target|input|getElementById", u.text_of(e))):
        hit("JS-EQL-09", n, "the value is text, the cases are numbers")
    if kinds == {str} and look.cname(e) in ("Number()", "parseInt()", "parseFloat()"):
        hit("JS-EQL-09", n, "the value is a number, the cases are text")
    if u.kind == "ts" and not any(c.test is None for c in cases) and e.k == "Id" and e.bind is not None:
        t = None
        if e.bind.kind == "param" and not e.bind.key:
            t = e.bind.param[0].params[e.bind.param[1]].type
        elif e.bind.node.up is not None and e.bind.node.up.k == "Dtor":
            t = e.bind.node.up.type
        lost = missing_cases(t, cases, u)
        if lost:
            hit("JS-TSC-06", n, f"missing: {', '.join(lost[:6])}")


def missing_cases(t, cases, u):
    if not t:
        return []
    names = {u.text_of(c.test) for c in cases}
    for x in u.tree.body:
        d = x.decl if x.k == "Export" and x.decl is not None else x
        if d.k == "Alias" and d.name == t.strip():
            t = d.type
        elif d.k == "Enum" and d.name == t.strip():
            return [f"{d.name}.{k}" for k, _ in d.members if f"{d.name}.{k}" not in names]
    parts = [p.strip() for p in t.split("|") if p.strip()]
    if len(parts) > 1 and all(re.fullmatch(r"(['\"]).*\1|-?\d+", p) for p in parts):
        have = {fixed(c.test) for c in cases}
        return [p for p in parts if (p.strip("'\"") if p[0] in "'\"" else int(p)) not in have]
    return []


def v_As(n, hit, u, look, project):
    if n.type != "const" and n.e.k == "As" and n.e.type in ("unknown", "any") and n.type not in ("any", "unknown", "object", "Record<string, unknown>"):
        hit("JS-TSC-04", n, f"as {n.type[:60]}")
    for x in u.tree.body:
        d = x.decl if x.k == "Export" and x.decl is not None else x
        if d.k == "Enum" and d.name == n.type and strip(n.e).k not in ("Num", "Str") and not all(v is not None and type(fixed(v)) is str for _, v in d.members):
            hit("JS-TSC-07", n, f"{n.type} accepts every number", [n.type])


def v_Var(n, hit, u, look, project):
    pass


# ---------------------------------------------------------------- names
def names_(b, hit, u, look, project):
    if b.kind == "const" and b.writes and any(w[2] != "each" and w[0].k in ("Asg", "Upd") for w in b.writes) or b.kind in ("import",) and any(w[0].k in ("Asg", "Upd") for w in b.writes) or b.kind in ("class",) and any(w[0].k == "Asg" for w in b.writes):
        w = next(w for w in b.writes if w[0].k in ("Asg", "Upd"))
        hit("JS-CLS-09", w[0], f"{b.name} cannot be changed" if b.kind != "class" else "", [b.name])
    elif b.kind == "function" and b.node.k == "Fn" and b.node.decl and any(w[0].k == "Asg" for w in b.writes) and u.kind != "d":
        hit("JS-CLS-09", next(w[0] for w in b.writes if w[0].k == "Asg"), f"{b.name} is a function", [b.name])
    if b.name in STANDARD and not (b.name in ("module", "exports", "require", "process", "Buffer") and b.scope is not look.top) and b.kind in ("param", "let", "const", "var", "function", "class") and not (b.name in ("module", "exports", "require", "process", "Buffer", "arguments") and (b.kind == "param" or b.init is not None and isinstance(b.init, jsmodel.N) and "require" in (u.text_of(b.init) if b.init.start >= 0 else ""))) and not (b.init is not None and isinstance(b.init, jsmodel.N) and (look.cname(b.init) or "").endswith(b.name)):
        hit("JS-CLS-08", b.node, f"{b.name} is something else from here on", [b.name])
    if b.kind == "function" and b.node.k == "Fn" and not b.node.decl:
        return                                           # the name of a function expression is for the stack
    if not b.reads and not b.exported and not (is_example(u.path) and b.kind != "import") and b.name not in ("React", "_", "h", "jsx") and not b.name.startswith("_") and u.host is None:
        if b.kind in ("let", "const", "var", "import", "function", "class") and not (b.kind in ("var", "function", "let", "const", "class") and b.scope is look.top and not module_like(u)) and not getattr(b.node, "declared", False):
            if b.key and "..." in str(b.key) or b.key and b.kind != "import" and any(x.key and b.init is x.init and "..." in x.key for x in b.scope.names.values()):
                return                                       # taken out of the rest on purpose
            whole = re.findall(rf"(?<![\w$.]){re.escape(b.name)}(?![\w$])", u.text)
            if len(whole) <= 1 + (1 if b.writes and not b.init else 0) * len(b.writes) or b.kind != "import" and u.kind == "js" and len(whole) <= 1 + len(b.writes):
                at = b.node
                hit("JS-QLT-04", at, f"{b.name} is never used", [b.name], once=f"unused import {at.line}" if b.kind == "import" else None)
    if b.kind in ("let", "const", "class"):
        home = b.scope.home().node
        for x in b.reads:
            if x.start < b.node.start and x.k == "Id" and not inside(x, "Class", stop=()) and x.fn is (home if home.k == "Fn" else None) and not (b.node.up is not None and x.up is b.node.up):
                hit("JS-NUL-10", x, f"{b.name} begins in line {b.node.line}", [b.name])
                break
    elif b.kind == "var" and b.init is not None and isinstance(b.init, jsmodel.N) and b.scope.home().node.k in ("Fn", "Program") and not b.writes and not b.key:
        d = b.node.up
        st = d.up if d is not None else None
        if st is not None and st.up is not None and st.up.k in ("Program", "Block", "Fn"):
            for x in b.reads:
                if x.k == "Id" and x.end < b.node.start and x.fn is st.fn and not inside(x, "For", "While", "ForOf", "ForIn", "Do") and not (x.up is not None and x.up.k == "Un" and x.up.op == "typeof") and not (x.up is not None and x.up.k == "Log" and x.up.a is x):
                    hit("JS-NUL-10", x, f"{b.name} gets its value in line {b.node.line}", [b.name])
                    break
    if b.kind == "import" and not b.reads == [] and type(b.init) is not tuple and u.kind != "d":
        other = project.find(u, b.key[0])
        if other is not None and b.init is None and b.key[1] not in ("*", "default") and not other.problems and other.look.exports and not any(x.k == "Export" and any(q == "*" for _, q in x.names) for x in other.tree.body) and project.exported(other, b.key[1]) is None and not re.search(rf"\b(type|interface|enum|namespace|class|declare)\s+\w*\s*\b{re.escape(b.key[1])}\b|\b{re.escape(b.key[1])}\b", exported_text(other)):
            hit("JS-CLS-11", b.node, f"{other.path} has no {b.key[1]}", [b.key[1]])


def exported_text(u):
    t = getattr(u, "exported_text", None)
    if t is None:
        t = u.exported_text = " ".join(u.text_of(x, 4000) for x in u.tree.body if x.k == "Export") + " ".join(u.text_of(a.left) for a in walk(u.tree, "Asg") if "exports" in u.text_of(a.left, 40)) + " ".join(u.text_of(a) for a in walk(u.tree, "Call") if "exports" in u.text_of(a, 80))
    return t


def module_like(u):
    got = getattr(u, "module_", None)
    if got is None:
        got = u.module_ = any(x.k in ("Import", "Export") for x in u.tree.body) or bool(re.search(r"\brequire\s*\(|\bmodule\.exports\b", u.text))
    return got


def scopes(hit, u, look, project):
    strict = any(x.k in ("Import", "Export") for x in u.tree.body)
    if u.host != "node-red":
        done = set()
        for n, how in look.unknown:
            if how == "write" and n.name not in KNOWN and n.name not in done and n.up is not None and not n.name.isupper() and not re.search(rf"(var|global|globals?)\s[^\n]*\b{re.escape(n.name)}\b", u.text[:600]):
                done.add(n.name)
                hit("JS-CLS-01", n, "a ReferenceError in a module" if strict else "every file shares it", [n.name])
    for loop in walk(u.tree, "For", "ForOf", "ForIn", "While"):
        first = getattr(loop, "init", None) or getattr(loop, "left", None)
        names = set()
        if first is not None and first.k == "Var" and first.kind == "var":
            names |= {d.id.name for d in first.decls if d.id.k == "Id"}
        names |= {d.id.name for v in walk(loop.body, "Var", into=False) if v.kind == "var" for d in v.decls if d.id.k == "Id"}
        if not names:
            continue
        for f in walk(loop.body, "Fn"):
            if f.fn is not loop.fn:
                continue
            used = next((x for x in walk(f, "Id") if x.name in names and getattr(x, "bind", None) is not None and x.bind.scope.home().node is not f and x.bind.kind == "var"), None)
            p = f.up
            later = p is not None and (p.k == "Call" and f in p.args and (look.cname(p.f).rsplit(".", 1)[-1] not in ("map", "filter", "forEach", "find", "some", "every", "reduce", "sort", "replace", "findIndex", "from") and p.f is not f) or p.k in ("Asg", "Prop", "Arr", "Dtor"))
            if used is not None and later:
                hit("JS-CLS-02", used, f"{used.name} is the same variable in every round", [used.name])
                break


# ---------------------------------------------------------------- comments and whole files
BAD_NOTE = re.compile(r"(?://|/\*|\*|#|<!--)\s*(?:@\w+\s+)?(TODO|FIXME|HACK|XXX|BUG)\b(.*)", re.I)
SERIOUS = re.compile(r"secur|auth|password|token|valid|saniti|escape|inject|vulnerab|unsafe|insecure|encrypt|cert|tls|ssl|error|crash|leak|race|timeout|limit|check|safety|interlock|alarm|trip|emergency|permission|rights|overflow|remove before|temporary|disable|bypass", re.I)


def comments(r, u):
    for i, line in enumerate(u.lines, 1):
        if "//" not in line and "/*" not in line and "*" not in line and "<!--" not in line:
            continue
        m = BAD_NOTE.search(line)
        if m and SERIOUS.search(m[2]):
            r.hit("JS-QLT-13", i, None, m[2].strip()[:100])
        if re.search(r"@ts-(ignore|nocheck|expect-error)", line) and re.search(r"(//|/\*)\s*@ts-", line):
            r.hit("JS-TSC-02", i, None, re.search(r"@ts-[\w-]+", line)[0])
        m = re.search(r"/[/*]\s*(eslint-disable(-next-line|-line)?|tslint:disable(:next-line)?|biome-ignore|jshint ignore:start)\b\s*([^*]*)", line)
        if m:
            what = m[4].strip()
            if m[1] in ("eslint-disable", "jshint ignore:start", "tslint:disable") and not what or "--" not in what and re.search(r"security|no-eval|no-implied-eval|no-unsanitized|no-danger", what) or m[1] in ("eslint-disable", "tslint:disable") and not re.search(r"--\s*\w", what) and i < 12 and not what:
                r.hit("JS-QLT-11", i, None, (m[1] + " " + what)[:100])


def files(r, u, project):
    lines = u.source.count("\n") + 1
    if lines > 1500 and u.host is None:
        r.hit("JS-QLT-02", 1, None, f"{lines} lines in the file")
    if u.kind == "ts" and not u.path.endswith(".d.ts"):
        for f in u.functions:
            if u.look.exports and f.fn is None and project_border(f, u):
                for p in f.params:
                    if p.type and re.fullmatch(r"any(\[\])?|Record<string, any>", p.type):
                        r.hit("JS-TSC-02", p.line, f, f"{u.text_of(p)[:60]}", once="any")
    circles(r, u, project)
    copies(r, u, project)


def project_border(f, u):
    return any(v is f or getattr(v, "node", None) is f or getattr(v, "init", None) is f for v in u.look.exports.values())


def circles(r, u, project):
    """Modules that load each other while they start."""
    graph = getattr(project, "graph", None)
    if graph is None:
        graph = project.graph = {}
        for v in project.units:
            out = {}
            for n in v.tree.body:
                if n.k == "Import" and not n.type_only and n.source and (n.names or not re.search(r"\btype\b", v.text_of(n))):
                    used = [b for b in v.look.top.names.values() if b.kind == "import" and b.node is n and b.reads]
                    o = project.find(v, n.source)
                    if o is not None and (used or not n.names):
                        out.setdefault(o.path, n.line)
                elif n.k == "Export" and n.source:
                    o = project.find(v, n.source)
                    if o is not None:
                        out.setdefault(o.path, n.line)
            for c in walk(v.tree, "Call", into=False):
                if c.f.k == "Id" and c.f.name == "require" and c.args and c.args[0].k == "Str":
                    o = project.find(v, c.args[0].v)
                    if o is not None:
                        out.setdefault(o.path, c.line)
            graph[v.path] = out
        project.circles = set()
    for to, line in graph.get(u.path, {}).items():
        if to == u.path:
            continue
        back = way(graph, to, u.path)
        if back:
            key = frozenset(back + [u.path])
            if key in project.circles:
                continue
            project.circles.add(key)
            r.hit("JS-CLS-04", line, None, " -> ".join([u.path] + back)[:300])


def way(graph, a, b, limit=6):
    queue, seen = [[a]], {a}
    while queue:
        p = queue.pop(0)
        if p[-1] == b:
            return p
        if len(p) > limit:
            continue
        for x in graph.get(p[-1], ()):
            if x not in seen:
                seen.add(x)
                queue.append(p + [x])
    return None


def copies(r, u, project):
    """The same block of twelve lines or more in several places."""
    index = getattr(project, "blocks", None)
    if index is None:
        index = project.blocks = {}
        for v in project.units:
            if v.host is None and not is_example(v.path) and not v.path.endswith(".d.ts"):
                for f in v.functions:
                    if f.body is not None and f.end_line - f.line >= 11:
                        key = re.sub(r"\s+", " ", v.text[f.body.start:f.body.end])
                        index.setdefault(key, []).append((v.file, f.line, f))
    for f in u.functions:
        if f.body is not None and f.end_line - f.line >= 11:
            got = index.get(re.sub(r"\s+", " ", u.text[f.body.start:f.body.end]), ())
            if len(got) > 1 and (u.file, f.line) == got[0][:2]:
                r.hit("JS-QLT-12", f.line, f, "also in " + ", ".join(f"{a}:{b}" for a, b, _ in got[1:4]), [f.label])


VISIT = {k[2:]: v for k, v in list(globals().items()) if k.startswith("v_")}
VISIT["Do"] = v_While
VISIT["ForOf"] = VISIT["ForIn"] = v_For
