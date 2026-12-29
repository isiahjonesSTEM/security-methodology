#!/usr/bin/env python3
"""Checks of what happens over time: promises, events, streams, errors, open resources and a blocked program."""
import re

import jsmodel
from jslook import callback, caught, dotted, ends, fixed, inside, own, prop, strip, text, value, walk

PROMISES = re.compile(r"^(fs\.promises\.\w+|fetch|axios(\.\w+)?|got(\.\w+)?|node-fetch|undici\.(fetch|request)|timers\.promises\.\w+|stream\.promises\.\w+|Promise\.(all|allSettled|race|any|reject)|execa(\.\w+)?|dns\.promises\.\w+|mongoose\.connect|mongodb\.MongoClient\(\)\.connect|argon2\.\w+|bcrypt(js)?\.(hash|compare)|jose\.\w+|electron\.app\.whenReady|puppeteer\.launch|playwright\.\w+\.launch|superagent\.\w+|ky(\.\w+)?|events\.once|fs-extra\.\w+|modbus-serial\(\)\.(read|write)\w+|node-opcua\.OPCUAClient\.create\(\)\.\w+|Bun\.write|Deno\.(writeTextFile|readTextFile|remove|mkdir))$")
SYNC = re.compile(r"\.?(readFileSync|writeFileSync|appendFileSync|execSync|execFileSync|spawnSync|pbkdf2Sync|scryptSync|hashSync|compareSync|gzipSync|gunzipSync|deflateSync|inflateSync|brotliCompressSync|readdirSync|copyFileSync|rmSync|generateKeyPairSync|statSync|mkdirSync|unlinkSync|readSync|writeSync|genSaltSync)$")
EMITS = re.compile(r"^(net\.(connect|createConnection|createServer|Socket)|tls\.(connect|createServer)|http\.(request|get|createServer)|https\.(request|get|createServer)|http2\.connect|dgram\.createSocket|child_process\.(spawn|fork)|fs\.(createReadStream|createWriteStream)|mqtt\.connect|ws|WebSocket|ws\.WebSocket|ws\.WebSocketServer|ws\.Server|redis\.createClient|ioredis|serialport|serialport\.SerialPort|events|events\.EventEmitter|zlib\.create\w+|amqplib\.connect|nodes7|pg\.Pool|pg\.Client|modbus-stream\.\w+|jsmodbus\.\w+\.\w+)(\(\))?$")
ANSWERS = re.compile(r"^(http\.next|\?(next|callback|cb|done|reject)|http\.res(\.(status|code|type|set|header)\(\))*\.(send|json|end|render|redirect|sendStatus|sendFile))$")
NODEFN = re.compile(r"^(fs|child_process|dns|crypto|zlib|http|https|net|redis|mongodb|mysql2?|pg|sqlite3|request|serialport|nodes7|modbus-serial)\b")
CHECKNAME = re.compile(r"(verif|valid|auth|allow|permi|check|signature|is_?admin|authori[sz]|can[A-Z]|has(Role|Right|Access))", re.I)
STOPS = {"start": "stop", "enable": "disable", "disable": "enable", "pause": "resume", "suspend": "resume", "begin": "end", "attach": "detach", "mount": "unmount", "freeze": "unfreeze", "openValve": "closeValve", "turnOn": "turnOff", "on": "off", "open": "close", "arm": "disarm", "inhibit": "release", "block": "unblock", "startBatch": "endBatch"}
LOCKS = {"lock": ("unlock", "release"), "acquire": ("release", "unlock"), "take": ("release", "give")}


def is_async(c, project, look):
    """This call gives a promise."""
    if c.k == "New":
        return look.cname(c.f) == "Promise"
    if c.k != "Call":
        return False
    g = project.goes(c)
    if g is not None and g.k == "Fn":
        return g.asyn and not g.gen or bool(g.rtype and g.rtype.startswith("Promise<"))
    cn = look.cname(c.f)
    if PROMISES.match(cn):
        return not (c.args and callback(c.args[-1]) is not None and c.args[-1].k == "Fn" and cn.startswith("axios") is False and "promises" not in cn)
    f = c.f
    if f.k == "Mem" and f.prop in ("then", "finally", "catch"):
        return is_async(strip(f.obj), project, look) or f.prop == "then"
    return False


def role_of(f):
    """What kind of handler this function is, looking outwards."""
    out = set()
    while f is not None:
        for b in getattr(f, "pbinds", ()):
            if b.role:
                out.add(b.role)
        f = f.fn
    return out


def handler(n):
    return any(re.match(r"http\.req|msg\.(web|net|mqtt|ws|tool|serial|event|ipc)|koa\.ctx|io\.socket", x) for x in role_of(n.fn))


def run(r, u, project):
    look = u.look

    def hit(rule, n, note="", names=(), once=None):
        r.hit(rule, getattr(n, "at", None) or n.line, n.fn, note, names, n.end_line if n.end_line - n.line < 12 else None, once=once)
    for n in walk(u.tree):
        f = VISIT.get(n.k)
        if f is not None:
            f(n, hit, u, look, project)
    for b in look.binds:
        emitter(b, hit, u, look, project)
    caches(hit, u, look)


def ftext(n, u):
    return u.text[n.fn.start:n.fn.end] if n.fn is not None else u.text


# ---------------------------------------------------------------- promises
def chain_calls(c):
    while c.k == "Call" and c.f.k == "Mem":
        yield c.f.prop if not c.f.computed else "", c
        c = strip(c.f.obj)
        if c.k != "Call":
            break


def v_Expr(n, hit, u, look, project):
    e = strip(n.e)
    if e.k == "Un" and e.op == "void":
        return
    if e.k in ("Call", "New") and is_async(e, project, look):
        steps = list(chain_calls(e)) if e.k == "Call" else []
        if not any(name == "catch" or name == "then" and len(c.args) > 1 for name, c in steps):
            if e.k == "New" and e.args and strip(e.args[0]).k == "Fn" and not any(ident(x.f) == "reject" for x in walk(e, "Call")):
                return
            g = project.goes(e) if e.k == "Call" else None
            if g is not None and g.body is not None and g.body.k == "Block" and covered(g.body):
                return
            if u.host == "node-red" and n.up is not None and n.up.up is not None and n.up.up.up is not None and n.up.up.up.k == "Program":
                return
            hit("JS-PRM-01", n, "", [ident(e.f)])
    if e.k == "Call" and e.f.k == "Mem" and e.f.prop == "pipe" and not e.f.computed and e.args:
        base = strip(e.f.obj)
        srcs = u.text_of(e.f.obj)
        root = re.match(r"[\w$.]+", srcs)
        has = root and re.search(rf"\b{re.escape(root[0])}\s*\.(on|once)\(\s*['\"]error|(pipeline|finished)\([^)]*\b{re.escape(root[0])}\b", u.text)
        if not has and ".on('error'" not in srcs and '.on("error"' not in srcs and not re.search(r"gulp|\bsrc\(|observable|rxjs|\$", srcs) and base.k != "This":
            hit("JS-EVT-04", n, names=[ident(e.f.obj)])


def covered(b):
    """Everything that can fail in this block is inside a try with a catch."""
    return all(s.k == "Try" and s.handler is not None or not any(True for _ in walk(s, "Await", "Call", "Throw", into=False)) for s in b.body)


def ident(n):
    n = strip(n)
    return n.name if n.k == "Id" else n.prop if n.k == "Mem" and not n.computed else ""


def v_Call(n, hit, u, look, project):
    cn = look.cname(n.f)
    f = n.f
    name = f.prop if f.k == "Mem" and not f.computed else f.name if f.k == "Id" else ""
    if is_async(n, project, look):
        value_used(n, hit, u, look, project)
    fns = [strip(a) for a in n.args if strip(a).k == "Fn"]
    if name in ("on", "once", "addListener", "addEventListener", "setInterval", "setTimeout", "setImmediate", "subscribe") or f.k == "Mem" and name in ("get", "post", "put", "delete", "patch", "use", "all") and "express" in cn:
        for a in fns:
            if a.asyn and a.body is not None and any(True for _ in walk(a.body, "Await", into=False)) and not (a.body.k == "Block" and covered(a.body)):
                if "express" in cn:
                    if project.info.major("express", 4) >= 5 or "express-async-errors" in u.text or not any(b.role == "http.req" for b in a.pbinds):
                        continue
                    if not any(not caught(x) for x in walk(a.body, "Await", into=False)):
                        continue
                elif not any(not caught(x) for x in walk(a.body, "Await", into=False)) or a.body.k != "Block" and strip(a.body).k == "Await" and re.search(r"\.catch\(", u.text_of(a.body)):
                    continue
                hit("JS-PRM-03", a, f"{name} does not look at the promise")
    if name == "setInterval" or cn == "setInterval":
        for a in fns:
            if a.asyn and any(True for _ in walk(a.body, "Await", into=False)) and not re.search(r"(busy|running|inProgress|isPolling|locked|pending|active|working)", u.text_of(a), re.I):
                hit("JS-EVT-07", n)
        if handler(n) and not re.search(r"clearInterval", ftext(n, u)):
            hit("JS-EVT-02", n, "a new timer for every request or message")
    if name in ("on", "addListener", "addEventListener") and f.k == "Mem" and handler(n):
        o = strip(f.obj)
        b = getattr(o, "bind", None) if o.k == "Id" else None
        if (b is not None and b.scope is look.top and b.kind in ("const", "let", "var", "import") or look.cname(o) in ("process", "window", "document")) and not re.search(r"removeListener|\.off\(|removeEventListener|once:\s*true|signal", ftext(n, u)):
            hit("JS-EVT-02", n, f"a new listener on {u.text_of(o, 40)} for every request or message", [ident(o)])
    if cn == "Promise.all" and n.args:
        together(n, hit, u, look, project)
    if name == "then" and f.k == "Mem":
        a = strip(n.args[0]) if n.args else None
        nxt = n.up is not None and n.up.k == "Mem" and n.up.prop in ("then",) and n.up.up is not None and n.up.up.k == "Call"
        if a is not None and a.k == "Fn" and a.body is not None and a.body.k == "Block" and nxt and not any(x.e is not None for x in own(a, "Ret")):
            for s in a.body.body:
                e = strip(s.e) if s.k == "Expr" else None
                if e is not None and e.k == "Call" and is_async(e, project, look):
                    hit("JS-PRM-12", s, "the next then does not wait for it")
    if name == "catch" and f.k == "Mem" and n.args and strip(n.args[0]).k == "Fn":
        a = strip(n.args[0])
        if a.body.k == "Block" and not a.body.body and not re.search(r"//|/\*", u.raw[a.start:a.end]) or a.body.k in ("Null", "Id") and ident(a.body) == "undefined":
            hit("JS-PRM-09", n)
    if name in ("nextTick", "queueMicrotask") or name == "then" and re.search(r"^Promise\.resolve\(\)$", look.cname(f.obj) if f.k == "Mem" else ""):
        a = strip(n.args[0]) if n.args else None
        me = n.fn
        if a is not None and me is not None and (a.k == "Id" and callback(a) is me or a.k == "Fn" and any(project.goes(c) is me for c in walk(a, "Call"))):
            hit("JS-EVT-09", n, names=[me.label])
    if cn in ("process.exit",):
        leave(n, hit, u, look, project)
    if cn == "process.on" and n.args and text(n.args[0]) in ("uncaughtException", "unhandledRejection"):
        g = callback(n.args[1]) if len(n.args) > 1 else None
        if g is not None and not re.search(r"process\.(exit|exitCode|kill|abort)|shutdown|terminate|\bexit\(|die\(|throw\b", u.text_of(g)):
            hit("JS-ERR-02", n)
    if SYNC.search(cn) and handler(n) and not re.search(r"Gpio|onoff|rpio|pigpio", cn):
        hit("JS-RES-02", n, cn.rsplit(".", 1)[-1])
    if cn == "fetch" or cn in ("node-fetch", "cross-fetch", "undici.fetch"):
        status(n, hit, u, look)
    if re.search(r"(Pool\(\)|createPool\(\)|\?pool)\.(connect|getConnection)$", cn) and n.up is not None:
        d = n.up if n.up.k == "Dtor" else n.up.up if n.up.k == "Await" and n.up.up is not None and n.up.up.k == "Dtor" else None
        if d is not None and d.id.k == "Id":
            released(n, d.id.name, r"release|end|destroy", "JS-RES-07", hit, u)
    if cn in ("fs.openSync", "fs.promises.open", "fs.opendirSync", "fs.promises.opendir"):
        d = n.up if n.up is not None and n.up.k == "Dtor" else n.up.up if n.up is not None and n.up.k == "Await" and n.up.up is not None and n.up.up.k == "Dtor" else None
        if d is not None and d.id.k == "Id" and not (d.up is not None and d.up.k == "Var" and "using" in d.up.kind):
            released(n, d.id.name, r"closeSync|close", "JS-RES-01", hit, u)
    if re.search(r"^(net\.(connect|createConnection)|mysql2?\.createConnection|mongodb\.MongoClient|tls\.connect|pg\.Client)$", cn) and handler(n):
        d = n.up if n.up is not None and n.up.k == "Dtor" else n.up.up if n.up is not None and n.up.k == "Await" and n.up.up is not None and n.up.up.k == "Dtor" else None
        if d is not None and d.id.k == "Id":
            released(n, d.id.name, r"end|destroy|close", "JS-RES-01", hit, u)
    if name in LOCKS or name in STOPS and STOPS[name]:
        pair(n, name, hit, u, look, project)
    if name == "once" and cn == "events.once" and n.up is not None and n.up.k == "Await" and len(n.args) < 3:
        hit("JS-PRM-05", n, "the event may never come")
    if cn == "Atomics.wait" and len(n.args) < 4:
        hit("JS-PRM-05", n)
    if cn in ("reject", "?reject") or name == "reject" and cn == "Promise.reject":
        if n.args and strip(n.args[0]).k in ("Str", "Num", "Tpl", "Obj"):
            hit("JS-ERR-03", n, "no stack")
    if name in ("write",) and f.k == "Mem" and n.up is not None and n.up.k == "Expr" and inside(n, "For", "ForOf", "While", "ForIn"):
        if re.search(r"createWriteStream\(\)|net\.Socket\(\)|createConnection\(\)|http\.res", look.cname(f.obj)) and "drain" not in ftext(n, u) and "setTimeout" not in ftext(n, u):
            hit("JS-EVT-03", n, names=[ident(f.obj)])
    if name in ("includes", "match", "indexOf", "startsWith", "test") and re.search(r"\b(err|error|e|ex)\.message$", u.text_of(f.obj) if f.k == "Mem" and name != "test" else u.text_of(n.args[0]) if n.args else "") and (inside(n, "If", "Cond", "Log") is not None):
        hit("JS-ERR-05", n)
    if name in ("get", "set") and False:
        pass


def value_used(n, hit, u, look, project):
    p, x = n.up, n
    while p is not None and p.k in ("As", "NonNull"):
        p, x = p.up, p
    if p is None:
        return
    if n.f.k == "Mem" and n.f.prop in ("then", "catch", "finally"):
        return
    bad = p.k in ("If", "While", "Cond") and p.test is x or p.k == "Un" and p.op == "!" or p.k == "Bin" and p.op not in ("in", "instanceof") or p.k == "Tpl" or p.k == "Mem" and p.obj is x and not p.computed and p.prop not in ("then", "catch", "finally", "timeout", "json", "text", "arrayBuffer", "blob", "kill", "on", "stdout", "stderr", "stdin", "pipe", "abort", "cancel", "exitCode", "body", "buffer") or p.k == "Log" and p.op in ("&&", "||") and p.a is x
    if not bad:
        return
    g = project.goes(n)
    if g is None and p.k == "Mem":
        return
    nm = ident(n.f)
    if CHECKNAME.search(nm) and p.k in ("If", "Un", "Cond", "Log", "While"):
        hit("JS-ACC-13", n, f"{nm} gives a promise", [nm])
    else:
        hit("JS-PRM-02", n, f"{nm} gives a promise", [nm])


def together(n, hit, u, look, project):
    a = value(n.args[0])
    if a is not None and a.k == "Arr" and len(a.items) > 1:
        acts = [x for x in a.items if x is not None and strip(x).k == "Call" and re.match(r"(write|start|open|close|set|send|update|delete|remove|save|insert|create|stop|switch|move|transfer|publish)", ident(strip(x).f), re.I)]
        if len(acts) > 1:
            hit("JS-PRM-10", n)


def v_New(n, hit, u, look, project):
    if look.cname(n.f) != "Promise" or not n.args:
        return
    f = strip(n.args[0])
    if f.k != "Fn":
        return
    if f.asyn:
        hit("JS-PRM-08", n)
        return
    names = [p.id.name for p in f.params if p.id.k == "Id"]
    body = u.text_of(f.body)
    used = [x for x in names if re.search(rf"\b{re.escape(x)}\b", body)]
    if names and not used or not names and f.body.k == "Block" and f.body.body:
        hit("JS-PRM-07", n, "resolve is never called")
    elif names and f.body.k == "Block":
        for s in own(f, "If"):
            t = s.then
            if s.other is None and ends(t) and not re.search("|".join(rf"\b{re.escape(x)}\b" for x in names), u.text_of(t)) and s.up is f.body and not any(True for _ in walk(t, "Throw")):
                hit("JS-PRM-07", s, "this path ends without resolve or reject")
        last = f.body.body[-1] if f.body.body else None
        if len(f.body.body) == 1 and last.k == "If" and last.other is None and not re.search(r"\bset(Timeout|Interval)\b", body):
            hit("JS-PRM-07", n, "nothing happens when the condition is false")
        inner = [x for x in own(f, "Expr") if strip(x.e).k == "Call"]
        waits = [x for x in inner if strip(x.e).f.k == "Mem" and strip(x.e).f.prop in ("once", "on", "addEventListener")]
        if waits and len(waits) == len(inner) and n.up is not None and n.up.k == "Await" and not re.search(r"setTimeout|AbortSignal|signal|reject|timeout", body):
            hit("JS-PRM-05", n, "the event may never come")


def v_Await(n, hit, u, look, project):
    pass


def v_Ret(n, hit, u, look, project):
    if n.e is None or n.fn is None:
        return
    if n.fn.asyn:
        e = strip(n.e)
        if e.k == "Call" and is_async(e, project, look) and not any(name == "catch" for name, _ in chain_calls(e)) and caught(n):
            hit("JS-PRM-06", n, names=[ident(e.f)])


def v_Try(n, hit, u, look, project):
    h = n.handler
    if h is not None:
        empty = not h.body
        comment = re.search(r"//\s*\S|/\*\s*\S", u.raw[h.start:h.end]) is not None
        if empty and not comment:
            hit("JS-PRM-09", n if n.line == h.line else h, "empty catch")
        name = n.param.name if n.param is not None and n.param.k == "Id" else None
        for t in walk(h, "Throw", into=False):
            e = strip(t.e)
            if e.k in ("New", "Call") and name and not re.search(rf"\b{re.escape(name)}\b", u.text_of(t)) and not any(re.search(rf"\b{re.escape(name)}\b", u.text_of(a)) for c in walk(h, "Call") for a in c.args) or e.k in ("New", "Call") and name is None and re.search(r"Error$", look.cname(e.f)):
                hit("JS-ERR-07", t)
        yes = [x for x in walk(h, "Ret", into=False) if x.e is not None and fixed(x.e) is True] + [x for x in walk(h, "Expr", into=False) if strip(x.e).k == "Call" and look.cname(strip(x.e).f) == "http.next" and not strip(x.e).args]
        fn = n.fn
        if yes and (fn is not None and CHECKNAME.search(fn.label) or re.search(r"\b(verify|authenticate|authorize|checkPermission|validateToken)\w*\(", u.text_of(n.body))):
            hit("JS-ERR-06", yes[0])
        cbs = {ident(strip(x.e).f) for x in walk(n.body, "Expr", into=False) if strip(x.e).k == "Call" and ident(strip(x.e).f) in ("cb", "callback", "done", "next")}
        for x in walk(h, "Call", into=False):
            if ident(x.f) in cbs:
                hit("JS-PRM-13", x, "when the callback itself throws, it is called again")
                break
        again(n, h, hit, u, look, project)
    if n.final is not None:
        for x in walk(n.final, "Ret", "Throw", "Break", "Cont", into=False):
            if x.k in ("Break", "Cont") and inside(x, "For", "While", "ForOf", "ForIn", "Switch", "Do") is not None and inside(x, "For", "While", "ForOf", "ForIn", "Switch", "Do").start > n.final.start:
                continue
            hit("JS-ERR-04", x)
            break


def again(n, h, hit, u, look, project):
    """Try once more without an end or a pause."""
    me = n.fn
    body = u.text[h.start:h.end]
    if re.search(r"setTimeout|sleep|delay|wait|backoff|attempt|retr(y|ies)\s*[<>+-]|count|tries|max", body, re.I):
        return
    for c in walk(h, "Call", into=False):
        if me is not None and project.goes(c) is me:
            whole = u.text_of(me)
            if not re.search(r"attempt|retries|tries|count|max|depth", whole, re.I):
                hit("JS-PRM-15", c, names=[me.label])
                return
    loop = inside(n, "While", "For")
    if loop is not None and (loop.k == "While" and fixed(loop.test) in (True, 1) or loop.k == "For" and loop.test is None) and any(True for _ in walk(n.body, "Await", into=False)) and not any(True for _ in walk(h, "Break", "Ret", "Throw")) and not re.search(r"setTimeout|sleep|delay|wait\(", u.text_of(loop.body)):
        hit("JS-PRM-15", n, "no pause between the tries")


def v_Throw(n, hit, u, look, project):
    e = strip(n.e)
    if e.k in ("Str", "Num", "Tpl", "Obj", "Bin", "Null", "Bool"):
        hit("JS-ERR-03", n, "no stack")
    f = n.fn
    if f is None or caught(n):
        return
    p = f.up
    if p is not None and p.k == "Call" and f in p.args and not f.asyn:
        cn = look.cname(p.f)
        last = cn.rsplit(".", 1)[-1]
        if last in ("on", "once", "setTimeout", "setInterval", "setImmediate", "nextTick", "addListener") or NODEFN.match(cn) and "Sync" not in cn and "promises" not in cn and "createServer" not in cn and f is p.args[-1] and (f.params and f.params[0].id.k == "Id" and re.match(r"e(rr|rror)?$", f.params[0].id.name)):
            hit("JS-ERR-01", n, f"thrown inside a callback of {last}; nobody can catch it")


def v_Fn(n, hit, u, look, project):
    if n.body is None:
        return
    p = n.up
    if n.params and n.params[0].id.k == "Id" and re.fullmatch(r"(err|error|e|er)", n.params[0].id.name) and len(n.params) > 1 and p is not None and p.k == "Call" and n in p.args and n.body.k == "Block":
        b = n.pbinds[0]
        if not b.reads and not re.search(r"arguments", u.text_of(n.body)):
            hit("JS-PRM-14", n, names=[b.name])
    if n.body.k == "Block":
        for block in [n.body] + [x for x in own(n, "Block") if x is not n.body]:
            falls(block, hit, u, look)
        if n.asyn:
            races(n, hit, u, look)
        flags(n, hit, u, look)
    data_handler(n, hit, u, look)
    me = n
    for c in walk(n.body, "Call", into=False) if n.body is not None else ():
        if project.goes(c) is me and n.params and not n.asyn:
            if n.body.k == "Block" and not any(x.k in ("If", "Cond", "Log", "Switch", "ForOf", "ForIn", "For", "While") for x in own(n)) and not any(x.k == "Call" and ident(x.f) in ("map", "forEach", "filter", "reduce", "some", "every") for x in own(n, "Call")):
                hit("JS-RES-06", c, "nothing ends it", [n.label])
            break


def falls(block, hit, u, look):
    items = block.body
    for i, s in enumerate(items[:-1]):
        if s.k != "If" or s.other is not None or ends(s.then):
            continue
        body = s.then.body if s.then.k == "Block" else [s.then]
        if not body or body[-1].k != "Expr":
            continue
        e = strip(body[-1].e)
        if e.k != "Call":
            continue
        cn = look.cname(e.f)
        if not ANSWERS.match(cn) and ident(e.f) not in ("next", "callback", "cb", "done", "reject"):
            continue
        if ident(e.f) == "next" and not e.args and cn != "http.next":
            continue
        rest = [x for y in items[i + 1:] for x in walk(y, "Call", into=False)]
        kind = "http.res" if cn.startswith("http.res") or cn == "http.next" else ident(e.f)
        if any(look.cname(x.f).startswith("http.res") and ANSWERS.match(look.cname(x.f)) or ident(x.f) == ident(e.f) or ident(e.f) == "reject" and ident(x.f) == "resolve" for x in rest) and kind:
            hit("JS-PRM-16", body[-1], "both parts run", [ident(e.f)])


def races(n, hit, u, look):
    waits = [x for x in own(n, "Await", "ForOf")]
    if not waits:
        return
    lock = re.search(r"\b(mutex|lock|semaphore|queue|runExclusive|transaction|acquire|serialize)\b", u.text_of(n), re.I)
    if lock:
        return
    for a in own(n, "Asg"):
        l = strip(a.left)
        shared = l.k == "Mem" and l.obj.k == "This" and not l.computed or l.k == "Id" and l.bind is not None and l.bind.scope.home().node is not n and l.bind.kind in ("let", "var")
        if not shared:
            continue
        name = u.text_of(l)
        if a.op != "=" and any(True for _ in walk(a.right, "Await", into=False)):
            hit("JS-PRM-04", a, f"{name} is read before the wait", [ident(l)])
            continue
        if a.op == "=" and (any(u.text_of(x) == name for x in walk(a.right, l.k)) and any(True for _ in walk(a.right, "Await", into=False))):
            hit("JS-PRM-04", a, f"{name} is read before the wait", [ident(l)])
            continue
        if a.op == "=":                                         # const v = X; await ...; X = v + 1
            for x in walk(a.right, "Id"):
                b = getattr(x, "bind", None)
                if b is not None and isinstance(b.init, jsmodel.N) and u.text_of(strip(b.init)) == name and any(b.node.end < w.start < a.start for w in waits):
                    hit("JS-PRM-04", a, f"{name} may have changed since line {b.node.line}", [ident(l)])
                    break
            t = next((s for s in own(n, "If") if s.start < a.start and re.fullmatch(rf"!?\s*{re.escape(name)}", u.text_of(s.test)) and any(s.end <= w.start and w.end < a.start or s.start < w.start and w.end < a.start for w in waits)), None)
            if t is not None and fixed(a.right) is True:
                hit("JS-PRM-04", a, f"{name} was looked at in line {t.line}; another run can come in between", [ident(l)])


def flags(n, hit, u, look):
    """busy = true ... busy = false, and an error in between."""
    on = {}
    for a in own(n, "Asg"):
        l = strip(a.left)
        if a.op != "=" or l.k not in ("Mem", "Id") or l.k == "Id" and (l.bind is None or l.bind.scope.home().node is n):
            continue
        name = u.text_of(l)
        if not re.search(r"(busy|lock(ed)?|running|inProgress|in_progress|isPolling|pending|working|active|processing|syncing)$", ident(l), re.I):
            continue
        v = fixed(a.right)
        if v is True:
            on[name] = a
        elif v is False and name in on:
            start = on.pop(name)
            risky = [x for x in own(n, "Await", "Call") if start.end < x.start < a.start]
            final = a
            while final is not None and not (final.up is not None and final.up.k == "Try" and final.up.final is final):
                final = final.up
            if risky and final is None and not caught_all(start, a, n):
                hit("JS-RES-08", a, f"{name} stays true when an error comes", [ident(l)])


def caught_all(a, b, n):
    return any(t.handler is not None and a.end < t.start and t.end < b.start for t in own(n, "Try"))


def pair(n, name, hit, u, look, project):
    f = n.f
    if f.k != "Mem" or n.fn is None:
        return
    obj = u.text_of(f.obj)
    if name in ("enable", "disable") and re.search(r"form|control|button|input|field|editor|menu|check|select|\.get\(|toggle|option", obj, re.I):
        return                                               # parts of a page
    other = LOCKS.get(name) or (STOPS[name],)
    body = n.fn
    ends_ = [c for c in own(body, "Call") if c.f.k == "Mem" and c.f.prop in other and u.text_of(c.f.obj) == obj and c.start > n.end]
    if not ends_:
        return
    for c in ends_:
        x = c
        while x is not None and x is not body:
            if x.up is not None and x.up.k == "Try" and x.up.final is x:
                return
            x = x.up
    risky = [x for x in own(body, "Await", "Call") if n.end < x.start < ends_[0].start and x is not ends_[0]]
    if not risky or caught_all(n, ends_[0], body):
        return
    hit("JS-RES-08" if name in LOCKS else "JS-ERR-08", ends_[0], f"not reached when something fails after line {n.line}", [ident(f.obj)])


def released(n, name, how, rule, hit, u):
    t = ftext(n, u)
    nm = re.escape(name)
    give = [m for m in re.finditer(rf"\b{nm}\s*\??\.\s*({how})\s*\(|\b({how})\(\s*{nm}\b", t)]
    if not give:
        if not re.search(rf"return\s+[^;]*\b{nm}\b|=\s*{nm}\s*;|\(\s*[^()]*\b{nm}\b[^()]*\)\s*;?\s*\}}?\s*$|this\.\w+\s*=\s*{nm}", t):
            hit(rule, n, f"{name} is never given back", [name])
        return
    last = give[-1].start()
    if "finally" in t and re.search(r"finally\s*\{[^}]*" + nm, t, re.S):
        return
    if n.fn is not None and re.search(r"\bawait\b|\breturn\b|\bthrow\b|\(", t[n.end - n.fn.start:last]):
        hit(rule, n, f"{name} is not given back when something fails in between", [name])


def leave(n, hit, u, look, project):
    s = inside(n, "Expr") or n
    b = s.up
    items = getattr(b, "body", None)
    if not isinstance(items, list) or s not in items:
        return
    for x in items[max(0, items.index(s) - 3):items.index(s)]:
        e = strip(x.e) if x.k == "Expr" else None
        if e is None or e.k != "Call":
            continue
        cn = look.cname(e.f)
        if re.search(r"(process\.stdout\.write|\.(end|write|writeFile|appendFile|send|publish|flush|info|warn|error|fatal)|writeRegister\w*|writeCoil\w*)$", cn) and not re.match(r"console\.", cn) and "Sync" not in cn or is_async(e, project, look):
            hit("JS-EVT-08", n, f"line {x.line} may not be finished")
            return


def status(n, hit, u, look):
    t = ftext(n, u)
    if re.search(r"\.ok\b|\.status\b|statusText|\bok\b\s*[,}]", t):
        return
    if re.search(r"\.(json|text|blob|arrayBuffer)\(\)", t):
        hit("JS-ERR-09", n)


# ---------------------------------------------------------------- events
def emitter(b, hit, u, look, project):
    """A name that holds something that can emit an error."""
    n = b.init
    if not isinstance(n, jsmodel.N) or b.key:
        n = next((w[1] for w in b.writes if isinstance(w[1], jsmodel.N) and w[1].k in ("Call", "New")), None)
    n = strip(n) if isinstance(n, jsmodel.N) else None
    if n is None or n.k not in ("Call", "New"):
        return
    cn = look.cname(n.f)
    if not EMITS.match(cn) or cn in ("events", "events.EventEmitter", "http.createServer", "https.createServer", "zlib.createGzip"):
        return
    nm = re.escape(b.name)
    home = b.scope.home().node
    t = u.text[home.start:home.end] if home.k == "Fn" else u.text
    if re.search(rf"\b{nm}\s*(\??\.\w+\([^;]*?\)\s*)*\.\s*(on|once|addListener)\(\s*['\"]error|\bpipeline\([^)]*\b{nm}\b|\bfinished\(\s*{nm}|\b{nm}\.onerror\b|once\(\s*{nm}|\.on\(\s*['\"]error['\"]", t) and (re.search(rf"\b{nm}\b[\s\S]{{0,2500}}?\.\s*(on|once)\(\s*['\"]error|pipeline\([^)]*\b{nm}\b|finished\(\s*{nm}|{nm}\.onerror", t)):
        return
    if b.exported or re.search(rf"return\s+{nm}\b", t) or re.search(rf"\b(for|\.forEach)[^;]*(error)[^;]*{nm}", t):
        return
    if re.search(rf"\bfor\s*(await)?\s*\([^)]*\bof\s+{nm}\b", t):
        return
    hit("JS-EVT-01", n, f"{b.name} has no error listener", [b.name])


def data_handler(n, hit, u, look):
    b = next((b for b in getattr(n, "pbinds", ()) if b.role in ("msg.net", "msg.serial", "http.req.body", "msg.answer")), None) or next((b for b in getattr(n, "pbinds", ()) if b.param[1] == 0 and not b.key), None)
    if b is None or n.body is None or not re.match(r"on\('data'\)|data|on\('message'\)", n.label) and not (n.up is not None and n.up.k == "Call"):
        return
    p = n.up
    if p is None or p.k != "Call" or not p.args or text(p.args[0]) != "data":
        return
    t = u.text_of(n.body)
    nm = re.escape(b.name)
    grows = re.search(rf"\+=\s*{nm}|\+=\s*[`'\"]?\$?\{{?{nm}|\.push\(\s*{nm}|Buffer\.concat\(|concat\(\s*{nm}", t)
    if grows:
        if not re.search(r"\.(length|byteLength|size)\b[^;\n]{0,60}[<>]|[<>]=?\s*(MAX|max|LIMIT|limit)|destroy\(|size\s*\+=", t):
            hit("JS-EVT-06", n, names=[b.name])
        if re.search(rf"\+=\s*{nm}\b|\+=\s*{nm}\.toString\(\s*\)", t):
            o = re.escape(u.text_of(p.f.obj)) if p.f.k == "Mem" else "~"
            if not re.search(rf"{o}\.setEncoding|setEncoding\(", u.text):
                a = next((x for x in walk(n.body, "Asg") if x.op == "+="), n)
                hit("JS-BIN-05", a, "a character that is cut between two parts is lost", [b.name])
    elif b.role in ("msg.net", "msg.serial") and not re.search(r"parser|readline|delimiter", u.text_of(p.f), re.I):
        if re.search(rf"JSON\.parse\(\s*{nm}|{nm}\.(toString\([^)]*\)(\.trim\(\))?\s*(===?|\.split|\.startsWith)|read(U?Int|Float|Double|Big)|slice|subarray)|{nm}\[\d", t) and not re.search(r"\b(buffer|pending|rest|remaining|acc\w*|buf)\s*=", t):
            hit("JS-EVT-05", n, "one event is not one message", [b.name])


def caches(hit, u, look):
    """Lists and maps of the module that only grow."""
    for b in look.top.names.values():
        if b.kind not in ("const", "let", "var") or not isinstance(b.init, jsmodel.N) or b.key:
            continue
        i = strip(b.init)
        kind = "map" if i.k == "New" and look.cname(i.f) in ("Map", "Set") else "obj" if i.k == "Obj" and not i.props else "arr" if i.k == "Arr" and not i.items else None
        if kind is None:
            continue
        nm = re.escape(b.name)
        if re.search(rf"\b{nm}\.(delete|clear|splice|shift|pop)\(|delete\s+{nm}\[|\b{nm}\.length\s*=|\b{nm}\s*=\s*[^=]|\b{nm}\.(size|length)\s*[<>]|keys\(\s*{nm}\s*\)\.length\s*[<>]", u.text[b.node.end + 12:]):
            continue
        for x in b.reads:
            p = x.up
            if p is None or not handler(x):
                continue
            c = p.up
            grows = kind == "map" and p.k == "Mem" and p.prop in ("set", "add") and c is not None and c.k == "Call" or kind == "arr" and p.k == "Mem" and p.prop in ("push", "unshift") or kind == "obj" and p.k == "Mem" and p.computed and p.obj is x and c is not None and c.k == "Asg" and c.left is p
            if grows:
                hit("JS-RES-04", x, f"{b.name} is never made smaller", [b.name])
                break


VISIT = {k[2:]: v for k, v in list(globals().items()) if k.startswith("v_")}
del dotted, prop
