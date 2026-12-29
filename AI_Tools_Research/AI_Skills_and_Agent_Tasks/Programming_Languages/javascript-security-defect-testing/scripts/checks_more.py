#!/usr/bin/env python3
"""Checks that look at the shape of an outside value: its kind, its size, its end, and what is done before it is believed."""
import re

from jslook import callback, caught, dotted, ends, own, strip, text, value, walk

TEXT_ONLY = {"trim", "split", "toLowerCase", "toUpperCase", "replace", "replaceAll", "padStart", "padEnd", "substring", "substr", "charAt", "charCodeAt", "match", "localeCompare", "normalize", "trimStart", "trimEnd"}
LOOK = {"includes", "indexOf", "lastIndexOf"}
READ = re.compile(r"^(read(U?Int|Float|Double|BigU?Int)\w*|getU?int\w*|getFloat\w*|getBig\w*)$", re.I)
NATIVE = re.compile(r"^(ffi(-napi)?\.Library\(\)\.\w+|koffi\.load\(\)\.func\(\)|bindings\(\)\.\w+|node-gyp-build\(\)\.\w+|require\(\)\.\w+|.*\.node\.\w+|WebAssembly\.(Instance\(\)|instantiate\(\)(\.instance)?|instantiateStreaming\(\)(\.instance)?)\.exports\.\w+)$|\.instance\.exports\.\w+$|\bwasm\.exports\.\w+$|\bexports\.wasm_\w+$")
LIBRARY = re.compile(r"^(ffi(-napi)?\.(Library|DynamicLibrary)|koffi\.load|process\.dlopen|bindings|node-gyp-build|Deno\.dlopen|bun:ffi\.dlopen)$")
SHAPE = re.compile(r"typeof|schema|validat|safeParse|\bzod\b|\bajv\b|\bjoi\b|Array\.isArray|Number\.is(Finite|Integer|SafeInteger)|instanceof|hasOwn|assert|isObject|isValid|check\w*\(|superstruct|io-ts|yup", re.I)


def whole(n, u, up=True):
    """Text of the function around n, or of the file."""
    f = n.fn
    while up and f is not None and f.fn is not None and f.up is not None and f.up.k in ("Call", "New", "Prop"):
        f = f.fn
    return bare(u.text[f.start:f.end]) if f is not None else u.text


def bare(t):
    """Without comments."""
    return re.sub(r"(?m)(^|[\s;{}(,])//.*$|/\*[\s\S]*?\*/", r"\1 ", t)


def after(n, u):
    f = n.fn
    return bare(u.text[n.end:f.end if f is not None else len(u.text)])


def given(n):
    """The name that the result of n gets."""
    x = n
    while x.up is not None and x.up.k in ("As", "NonNull", "Await", "Log") and x.up.k != "Fn":
        x = x.up
    if x.up is not None and x.up.k == "Dtor" and strip(x.up.id).k == "Id":
        return strip(x.up.id).name
    if x.up is not None and x.up.k == "Asg" and x.up.right is x:
        return dotted(x.up.left)
    return None


class More:
    """Part of FlowChecks. self.hit, self.app and self.engine come from there."""

    def more_call(self, n, cn, last, args, base):
        u = self.engine.u
        a = args[0] if args else None
        if n.k == "Imp":
            return
        f = strip(n.f)
        if a is not None and cn in ("Number", "parseFloat", "Number.parseFloat", "parseInt", "Number.parseInt"):
            self.number(n, cn, a)
        if a is not None and cn in ("Date.parse",):
            self.date(n, a)
        if f.k == "Mem" and base.out and "web" in base.t and base.ty is None and "shape" not in base.ok and "string" not in base.ok and a_field(u.look.cname(f.obj), base):
            t = whole(n, u)
            nm = re.escape(u.text_of(f.obj).strip())
            if not re.search(rf"typeof\s+{nm}\s*[!=]==?|String\(\s*{nm}\s*\)|Array\.isArray\(\s*{nm}|\bis(String|Text)\(\s*{nm}", t) and not re.search(r"validationResult|celebrate|schema", t):
                if re.search(rf"{nm}\.(map|filter|forEach|some|every|reduce|push|join|sort)\(", t):
                    pass
                elif last in LOOK or last in ("startsWith", "endsWith"):
                    self.hit("JS-EQL-05", n, base, "a list also has this function, and passes" if last in LOOK else "a list does not have this function")
                elif last in TEXT_ONLY and not caught(n):
                    self.hit("JS-PAR-07", n, base, f"a list has no {last}()")
        if last in ("replace", "replaceAll") and len(args) > 1 and f.k == "Mem" and args[1].out and self.app(args[1]) and args[1].ty not in ("function", "number") and strip(n.args[1]).k != "Fn" and not ({"id", "digits", "in", "checked"} & args[1].ok):
            self.hit("JS-TXT-13", n, args[1])
        if READ.match(last) and f.k == "Mem" and base.out and base.t & {"net", "bus", "web", "answer"} and not caught(n):
            self.short(n, f.obj, base)
        if cn in ("Promise.all", "Promise.allSettled") and n.args:
            x = strip(n.args[0])
            if x.k == "Call" and x.f.k == "Mem" and x.f.prop in ("map", "flatMap"):
                v = self.engine.quiet(x.f.obj, self.env_())
                if v.out and self.app(v) and "len" not in v.ok and not re.search(rf"{re.escape(u.text_of(x.f.obj).strip())}\.length\s*[<>]|p-?[lL]imit|pLimit|limit\(", whole(n, u)):
                    self.hit("JS-PRM-11", n, v)
        if last in ("indexOf", "includes", "find", "findIndex", "filter", "some", "lastIndexOf") and f.k == "Mem" and base.out and self.app(base) and base.ty != "string" and "len" not in base.ok:
            o = u.text_of(f.obj).strip()
            x = n.up
            while x is not None:
                if x.k == "Fn" and x.up is not None and x.up.k == "Call" and x.up.f.k == "Mem" and u.text_of(x.up.f.obj).strip() == o and x.up is not n or x.k == "ForOf" and u.text_of(x.right).strip() == o or x.k == "For" and x.test is not None and f"{o}.length" in u.text_of(x.test):
                    if not re.search(rf"{re.escape(o)}\.length\s*[<>]=?\s*\d|slice\(0", whole(n, u)):
                        self.hit("JS-RES-03", n, base, "for every element the whole list is walked again")
                    break
                x = x.up if x.k != "Fn" or x.up is not None and x.up.k == "Call" else None
        if cn == "JSON.parse" and a is not None and a.out and a.t & {"web", "net", "bus", "page"} and caught(n):
            nm = given(n)
            t = after(n, u)
            if nm and re.search(rf"\b{re.escape(nm)}\.\w|\(\s*{re.escape(nm)}\s*[,)]", t) and not SHAPE.search(t):
                self.hit("JS-PAR-02", n, a)
        if NATIVE.search(cn) and args:
            v = next((v for v in args if v.out and self.app(v) and not (v.high and v.low) and "len" not in v.ok), None)
            if v is not None:
                self.hit("JS-NAT-02", n, v)
        if LIBRARY.match(cn) and args:
            v = args[1] if cn == "process.dlopen" and len(args) > 1 else a
            if v is not None and v.may("path") and "in" not in v.ok:
                self.hit("JS-NAT-03", n, v)
        if cn == "require" and a is not None and a.may("path") and re.search(r"\.node[`'\"]\s*\)?$", u.text_of(n.args[0]) + ")"):
            self.hit("JS-NAT-03", n, a)

    def env_(self):
        return type(self).last

    def number(self, n, cn, a):
        u = self.engine.u
        if not a.out or not self.app(a) or a.ty == "number" or {"digits", "in", "checked", "shape"} & a.ok:
            return
        nm, t = given(n), whole(n, u)
        if n.up is not None and n.up.k == "Log" and n.up.op == "||" and n.up.a is n:
            return                                        # parseInt(x) || 10 has an answer for NaN
        if n.up is not None and n.up.k == "Call" and re.search(r"isNaN|isFinite|isInteger|isSafeInteger", u.text_of(n.up.f)):
            return
        who = re.escape(nm) if nm else None
        good = who and re.search(rf"(isNaN|isFinite|isInteger|isSafeInteger)\(\s*{who}\s*\)|!\(\s*{who}\s*[<>]|!\s*{who}\b|{who}\s*\|\||{who}\s*!==?\s*{who}|clamp\(", t)
        within = who and re.search(rf"if\s*\(\s*{who}\s*[<>]=?[^)|]*&&[^)|]*{who}\s*[<>][^)|]*\)", t)
        if not good and not within:
            if nm or n.up is not None and n.up.k in ("Bin", "Call", "Prop", "Asg", "Ret"):
                self.hit("JS-NUM-03", n, a)
        elif cn.endswith(("parseInt", "parseFloat")) and not re.search(r"\.test\(|\.match\(\s*/\^|String\(\s*" + (who or "~") + r"\s*\)\s*[!=]==", t):
            self.hit("JS-NUM-05", n, a)

    def date(self, n, a):
        u = self.engine.u
        if a.out and self.app(a) and a.ty != "number" and "shape" not in a.ok:
            nm, t = given(n), whole(n, u)
            if not re.search(r"isNaN|isFinite|isValid|Invalid Date|instanceof Date|Number\.is", t) and not (nm and re.search(rf"!\(?\s*{re.escape(nm)}\s*[<>]", t)):
                self.hit("JS-TIM-06", n, a)

    def more_new(self, n, cn, args):
        if cn == "Date" and len(args) == 1:
            self.date(n, args[0])

    def short(self, n, obj, base):
        u = self.engine.u
        o, t = u.text_of(strip(obj)).strip(), whole(n, u)
        if re.search(r"^[\w$.]+$", o) and not re.search(rf"\b{re.escape(o)}\.(length|byteLength)\b", t) and "len" not in base.ok:
            self.hit("JS-BIN-02", n, base, "the length is never looked at", once=("short", n.fn.line if n.fn else 0))

    def more_member(self, n, base, key):
        if n.computed and base.ty == "buffer" and base.out and base.t & {"net", "bus"} and key.c is not None and type(key.c) is int and key.c > 0:
            self.short(n, n.obj, base)
        if n.computed and key.out and self.app(key) and key.ty not in ("number", "boolean") and not ({"in", "own", "key", "checked", "shape", "digits"} & key.ok):
            o = strip(n.obj)
            v = value(o) if o.k == "Id" else None
            if v is not None and v.k == "Obj" and o.bind is not None and o.bind.kind == "const" and prop(v, "__proto__") is None and (n.up is None or not (n.up.k == "Asg" and n.up.left is n) and not (n.up.k == "Call" and n.up.f is n)):
                t = whole(n, self.engine.u)
                if not re.search(r"hasOwn|Object\.keys\(", t):
                    self.hit("JS-OBJ-02", n, key, f"{o.name} also answers to constructor and toString")

    def more_bin(self, n, a, b):
        if n.op == "in" and a.out and self.app(a) and a.ty != "number" and b.ty == "object" and not ({"in", "own", "key"} & a.ok) and not re.search(r"hasOwn", whole(n, self.engine.u)):
            self.hit("JS-OBJ-02", n, a)

    def more_write(self, n, target, base, key):
        if target.computed and key.ty in ("object", "array", "date") and base.ty not in ("array", "buffer") and strip(target.prop).k == "Id":
            self.hit("JS-OBJ-08", n, None, f"{strip(target.prop).name} is an object")
        if not target.computed and target.prop in ("innerHTML", "outerHTML"):
            return

    def more_text(self, n, v):
        """Text put together for another program: JSON, XML or an address."""
        parts = n.texts if n.k == "Tpl" else None
        if parts is None:
            left = strip(n.a)
            while left.k == "Bin":
                left = strip(left.a)
            head = text(left) if left.k == "Str" else None
            if head is None or n.up is not None and n.up.k == "Bin" and n.up.op == "+":
                return
            mid = " ".join(text(x) for x in walk(n, "Str"))
            parts = [head, mid]
        if not self.app(v) or v.ty not in ("string", None):
            return
        head = parts[0]
        if re.match(r"\s*[\[{]\s*\"\w+\"\s*:", head) and "json" not in v.ok:
            self.hit("JS-INJ-08", n, v, "a quote in the value changes the JSON")
        elif re.match(r"\s*(<\?xml|<(soap|soapenv|s|env|env11|ns\d?|cmd|request|msg|message|command|write|tag)\b[:>\s])", head, re.I) and "html" not in v.ok:
            self.hit("JS-INJ-08", n, v, "< and & in the value change the XML")
        elif re.match(r"(https?|wss?|opc\.tcp)://[^/]+/", head) and re.search(r"[?&]\w+=$", next((p for p in reversed(parts[:-1]) if p), head)) and "url" not in v.ok and not self.engine.u.text_of(n).count("encodeURIComponent"):
            self.hit("JS-INJ-08", n, v, "& in the value adds fields to the address")

    def more_unary(self, n, v):
        if n.op == "+" and v.out and self.app(v) and v.ty != "number":
            self.number(n, "Number", v)


def a_field(cn, base):
    """One field of the query or body, which can also be a list."""
    return re.search(r"\.(query|body)\.\w+$", cn or "") is not None or re.search(r"\.(query|body)\.", base.why or "") is not None


def prop(o, name):
    return next((p.value for p in o.props if p.k == "Prop" and p.key == name), None)


# ---------------------------------------------------------------- without values
def run(r, u, project):
    look = u.look

    def hit(rule, n, note="", names=(), once=None):
        r.hit(rule, getattr(n, "at", None) or n.line, n.fn, note, names, None, once=once)
    browser = getattr(u, "browser", False)
    for n in walk(u.tree, "Call", "Log", "Str", "If", "Cond", "Fn"):
        if n.k == "Call":
            pattern_check(n, hit, u, look)
            table(n, hit, u, look)
            webhook(n, hit, u, look)
        elif n.k == "Log":
            kind_of(n, hit, u, look)
            if n.op == "||" and strip(n.a).k == "Mem" and look.cname(strip(n.a).obj) in ("window", "document", "self") and not strip(n.a).computed and browser is not False and re.search(r"\b(document|window)\.", u.text):
                outer(n, hit, u)
        elif n.k == "Str":
            if isinstance(n.v, str) and re.match(r"(https?|wss?)://(?!localhost|127\.|www\.w3\.org)[\w-]+\.", n.v) and re.search(r"\bWebCC\.|\bself\.onInit\s*=\s*function", u.text) and re.search(r"fetch\(|XMLHttpRequest|WebSocket|\.src\s*=|import\(|EventSource|\$\.(ajax|get)", u.text):
                hit("JS-HMI-08", n, n.v[:80], once="hmi08")
        elif n.k in ("If", "Cond"):
            page_only(n.test, n, hit, u, look)
        elif n.k == "Fn":
            refused(n, hit, u, look)


def judged(n, u):
    """The answer of a pattern decides whether a value is good."""
    up = n.up
    while up is not None and up.k in ("Log", "As"):
        up = up.up
    if up is not None and up.k == "Un" and up.op == "!":
        x = up.up
        while x is not None and x.k in ("Log",):
            x = x.up
        if x is not None and x.k == "If" and ends(x.then):
            return True
        return x is not None and x.k in ("Ret",) and False
    f = n.fn
    name = (f.name or f.label or "") if f is not None else ""
    direct = up is not None and (up.k == "Ret" or up.k == "Fn" and up.arrow and up.body is not None and up.body.k != "Block")
    return bool(direct and re.search(r"^(is|valid|check|verify|allow|assert|ok)|valid|allowed", name, re.I))


def pattern_check(n, hit, u, look):
    f = strip(n.f)
    if f.k != "Mem" or f.prop not in ("test", "match", "exec") or not n.args:
        return
    rx = strip(f.obj) if f.prop != "match" else strip(n.args[0])
    v = value(rx)
    if v is None or v.k != "Re" or not judged(n, u):
        return
    p = v.v
    if "m" in v.flags and p.startswith("^") and p.endswith("$"):
        hit("JS-TXT-04", n, "with the m flag every line counts alone")
    elif not (p.startswith(("^", "(?:^", "(^")) and re.search(r"(?<!\\)\$\)?$", p)) and re.search(r"\\d|\\w|\[[^\]^][^\]]*\]", p) and re.search(r"[+*}]", p) and not re.search(r"^\\b|\\b$|^\[\^", p):
        hit("JS-TXT-03", n, "the end is open" if p.startswith("^") else "the start is open" if p.endswith("$") else "both ends are open")


def kind_of(n, hit, u, look):
    """typeof x === 'object' && x.y"""
    if n.op != "&&":
        return
    a = strip(n.a)
    while a.k == "Log" and a.op == "&&":
        a = strip(a.b)
    if a.k != "Bin" or a.op not in ("===", "=="):
        return
    t, w = strip(a.a), text(strip(a.b))
    if t.k == "Un" and t.op == "typeof" and w == "object":
        x = u.text_of(t.e).strip()
        if any(u.text_of(m.obj).strip() == x and not m.opt for m in walk(n.b, "Mem")) and not re.search(rf"{re.escape(x)}\s*!==?\s*null|!!?\s*{re.escape(x)}\b(?!\.)|(?:\(|&&|return|=>|=|\?|:|,)\s*{re.escape(x)}\s*&&|null\s*!==?\s*{re.escape(x)}", whole(n, u, False)):
            hit("JS-EQL-07", n, f"{x} can be null here", [x])


def table(n, hit, u, look):
    """A line of a table for a spreadsheet."""
    f = strip(n.f)
    if f.k == "Mem" and f.prop == "join" and n.args and text(strip(n.args[0])) in (",", ";", "\t", '","', '";"'):
        t = whole(n, u)
        name = n.fn.label or "" if n.fn is not None else ""
        if (re.search(r"csv|spreadsheet|excel", t, re.I) or re.search(r"csv", name, re.I)) and not re.search(r"\[[^\]]*=[^\]]*[+@][^\]]*\]|startsWith\(\s*['\"]=|csv-stringify|escape_formulas|escapeFormulae|sanitiz", u.text):
            hit("JS-INJ-06", n, once=("csv", n.fn.line if n.fn is not None else 0))


def webhook(n, hit, u, look):
    f = strip(n.f)
    cn = look.cname(n.f)
    if f.k == "Mem" and f.prop == "post" and len(n.args) > 1 and re.search(r"(^|/)[\w-]*(web-?hook|hooks?|callback|ipn|notify)s?(/|$)", str(text(strip(n.args[0])) or ""), re.I):
        h = callback(n.args[-1])
        if h is not None and re.search(r"\breq(uest)?\b|\bctx\b", u.text[h.start:h.end]) and not re.search(r"hmac|verif|constructEvent|signature|timingSafeEqual|authenti", u.text[n.start:n.end], re.I) and not re.search(r"\.use\([^\n]*(verif|signature|hmac)", u.text, re.I):
            hit("JS-CRY-08", n, "who sent it is not checked")
    if re.search(r"createHmac\(\)\.update$", cn or "") and n.args and re.match(r"JSON\.stringify\(\s*(req|request|ctx\.request)\.body", u.text_of(n.args[0])):
        hit("JS-CRY-08", n, "the bytes that were received are not the ones that are checked")


def outer(n, hit, u):
    a = strip(n.a)
    nm = given(n)
    if nm is None or nm.split(".")[-1] == a.prop:
        return
    if re.search(rf"(src|href)\s*=\s*{re.escape(nm)}\b|(fetch|import|getScript|importScripts)\(\s*{re.escape(nm)}\b|\$\.(get|ajax|getScript)\(\s*{re.escape(nm)}\b|eval\(\s*{re.escape(nm)}", u.text):
        hit("JS-DOM-08", n, f"an element with the id {a.prop} answers as well", [a.prop])


RIGHT = re.compile(r"(localStorage|sessionStorage)\.getItem\(\s*['\"]\w*(role|admin|permission|right|operator|canwrite|level)\w*['\"]\s*\)", re.I)


def page_only(test, n, hit, u, look):
    """The page asks its own memory whether the user may do something."""
    t = u.text_of(test)
    if not RIGHT.search(t):
        x = next((i for i in walk(test, "Id") if getattr(i, "bind", None) is not None and hasattr(i.bind.init, "k") and RIGHT.search(u.text_of(i.bind.init))), None)
        if x is None:
            return
    hit("JS-BRW-11", n, "the user can change this value")


def refused(f, hit, u, look):
    """A login that says no and tells nobody."""
    if f.body is None or f.body.k != "Block":
        return
    t = bare(u.text[f.start:f.end])
    if re.search(r"passw(or)?d|pin\b", t, re.I) and re.search(r"compare(Sync)?\(|verify\(|timingSafeEqual|=== ?\w*[pP]assw|[pP]assword(Hash)?\)? ?[!=]==", t) and re.search(r"\b(401|403)\b", t):
        if not re.search(r"\blog(ger)?\b|audit|\.warn\(|\.info\(|console\.|record|emit\(|track|report", t, re.I):
            no = next((c for c in own(f, "Call") if re.search(r"\b(401|403)\b", u.text_of(c)) and c.f.k == "Mem"), None)
            if no is not None:
                hit("JS-LOG-04", no, "nobody sees that somebody tries passwords", once="log04")


