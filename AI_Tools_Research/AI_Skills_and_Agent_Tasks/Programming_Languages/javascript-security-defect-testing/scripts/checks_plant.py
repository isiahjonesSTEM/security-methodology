#!/usr/bin/env python3
"""Checks for equipment: Node-RED, web HMI and SCADA pages, industrial and IoT protocols, control behavior and functional
safety, and small engines inside devices. Every one of them needs the eyes of a person who knows the equipment."""
import re

from checks_flow import DEV_LIB, WRITE_DEV, browser
from checks_run import ftext, ident
from jslook import begins, callback, dotted, fixed, inside, own, prop, strip, text, value, walk

SAFETYWORD = re.compile(r"(^|[^a-z])(safety|sis|esd|e_?stop|estop|emergency|interlock|bypass|inhibit|override|force|forced|jumper|defeat|sil\d?|shutdown|trip(_?reset)?|fail_?safe|psd|bms_?burner|burner|flame|lightcurtain|light_?curtain|two_?hand|mute|muting|f_?cpu|f_?db)([^a-z]|$)|(Safety|EStop|Emergency|Interlock|Bypass|Inhibit|Override|ForceOn|ForceOff|TripReset|Shutdown|Esd|FailSafe)", re.I)
SAFENOT = re.compile(r"type.?safe|thread.?safe|safe(ly)?(Parse|Get|Set|Json)|css|!important|style|content-?security|bypassSecurity|memory", re.I)
PLANT = re.compile(r"\b(plc|scada|hmi|modbus|opc-?ua|nodes7|bacnet|valve|pump|motor|heater|boiler|breaker|relay|setpoint|actuator|conveyor|burner|compressor|turbine|tank|onoff|serialport|digitalWrite|HMIRuntime|johnny-five|gpio)\b", re.I)
ONWORD = re.compile(r"^(on|start|open|run|enable|energi[sz]e|heat|true|1|high)$", re.I)
CONFIRMS = re.compile(r"confirm\(|confirmation|confirmDialog|Dialog|modal|prompt\(|areYouSure|askOperator|select.?before.?operate|twoStep|armed|useConfirm|MessageBox", re.I)
SMALL = re.compile(r"\b(Shelly\.(call|addEventHandler|addStatusHandler)|MQTT\.(publish|subscribe)\(|digitalWrite\(|analogWrite\(|setWatch\(|E\.(on|getTemperature)|NRF\.|pinMode\(|print\(|HTTPServer\.registerEndpoint)")


def run(r, u, project):
    look = u.look

    def hit(rule, n, note="", names=(), once=None):
        r.hit(rule, getattr(n, "at", None) or n.line, n.fn, note, names, n.end_line if n.end_line - n.line < 12 else None, once=once)
    if u.host == "node-red":
        red(hit, u, look)
    plant = PLANT.search(u.text) is not None
    unified = re.search(r"\bHMIRuntime\b|\bTags\s*\(|\bWebCC\b", u.text) is not None
    for n in walk(u.tree, "Call"):
        calls(n, hit, u, look, project, plant)
    for n in walk(u.tree, "New"):
        news(n, hit, u, look)
    for n in walk(u.tree, "Prop"):
        options(n, hit, u, look)
    if plant or unified or u.host == "node-red":
        for n in walk(u.tree, "Asg"):
            writes(n, hit, u, look)
        for n in walk(u.tree, "Bin", "Un"):
            limits(n, hit, u, look)
        for f in u.functions:
            control(f, hit, u, look)
    if unified:
        winccu(hit, u, look)
    if browser(u) or re.search(r"\.(vue|svelte|html?)$", u.file):
        page(hit, u, look, plant)
    if SMALL.search(u.text) and not re.search(r"\brequire\(\s*['\"](node:)?(fs|http|express|net|child_process)", u.text):
        small(hit, u, look)
    if plant and u.first == 1 and u.host is None:
        program(hit, u, look, project)


# ---------------------------------------------------------------- Node-RED
def red(hit, u, look):
    t = u.source
    root = u.functions[0] if u.functions else None
    node = u.node
    outs = node.get("outputs", 1)
    name = node.get("name") or node.get("id", "")
    if root is None:
        return
    # msg is changed after it was sent, or sent several times
    sends = [c for c in walk(root, "Call") if (dotted(c.f) or "") == "node.send" and c.args]
    for c in sends:
        x = strip(c.args[0])
        same = [ident(y) for y in x.items if y is not None and strip(y).k == "Id"] if x.k == "Arr" else [ident(x)] if x.k == "Id" else []
        if len(same) != len(set(same)):
            hit("JS-RED-08", c, "the same message goes to several outputs", same[:1])
            continue
        for nm in same:
            later = [a for a in walk(root, "Asg") if a.start > c.end and re.match(rf"{re.escape(nm)}\.", u.text_of(a.left))] if nm else []
            loop = inside(c, "For", "ForOf", "While", "ForIn")
            in_loop = loop is not None and any(re.match(rf"{re.escape(nm)}\.", u.text_of(a.left)) for a in walk(loop, "Asg")) and not any(d.id.k == "Id" and d.id.name == nm for d in walk(loop, "Dtor"))
            if later or in_loop:
                hit("JS-RED-08", c, f"{nm} is changed after it was sent", [nm])
                break
    ret = [r for r in own(root, "Ret") if r.e is not None and strip(r.e).k == "Arr"]
    for r in ret:
        names = [ident(y) for y in strip(r.e).items if y is not None and strip(y).k == "Id"]
        if len(names) != len(set(names)):
            hit("JS-RED-08", r, "the same message goes to several outputs", names[:1])
    # context read, then written
    for c in walk(root, "Call"):
        d = dotted(c.f) or ""
        m = re.match(r"(flow|global|context)\.set$", d)
        if m and c.args and text(c.args[0]) is not None and m[1] != "context":
            key = re.escape(text(c.args[0]))
            if re.search(rf"{m[1]}\.get\(\s*['\"]{key}['\"]", t) and re.search(r"await|setTimeout|node\.send|\.then\(", t):
                hit("JS-RED-09", c, text(c.args[0]), [text(c.args[0])])
        if m and m[1] == "context":
            pass
    asyncs = re.search(r"await |\.then\(|setTimeout\(|JSON\.parse\(|throw |\.on\(", t)
    if asyncs and not re.search(r"node\.(error|done|warn)\(|\bdone\(|catch", t):
        hit("JS-RED-10", root, name, [name])
    if node.get("part", "func") == "func" and not node.get("timeout") and re.search(r"while\s*\(|for\s*\(\s*;;", t) and re.search(r"while\s*\((?!.*(--|\+\+|<|>))", t):
        hit("JS-RED-14", root, name, [name])
    if outs == 0:
        pass


# ---------------------------------------------------------------- calls to equipment
def where(n, u, look):
    return look.cname(n.f)


def device_write(n, look):
    cn = look.cname(n.f)
    return WRITE_DEV.search(cn) is not None and DEV_LIB.search(cn) is not None


def words_of(n, u):
    p, out = n, [u.text_of(n, 300)]
    while p.up is not None and p.up.k not in ("Block", "Program", "Class"):
        p = p.up
    out.append(u.text_of(p, 300))
    return " ".join(out)


def calls(n, hit, u, look, project, plant):
    cn = look.cname(n.f)
    name = n.f.prop if n.f.k == "Mem" and not n.f.computed else n.f.name if n.f.k == "Id" else ""
    a = strip(n.args[0]) if n.args else None
    if device_write(n, look):
        t = words_of(n, u)
        if SAFETYWORD.search(t) and not SAFENOT.search(t):
            m = SAFETYWORD.search(t)
            hit("JS-SAF-04", n, (m[0].strip(" ._-'\"(") or "safety")[:40])
        f = ftext(n, u) if n.fn is not None else ""
        if re.search(r"openai|anthropic|\.chat\.completions|generateText|ollama|langchain|\bllm\b|completion", f, re.I) and not re.search(r"approv|confirm", f, re.I):
            hit("JS-SAF-10", n)
        if n.fn is None and u.host is None or n.fn is not None and n.fn.label in ("main", "init", "start", "setup", "onStart", "bootstrap", "startup") and n.fn.fn is None:
            v = [fixed(x) for x in n.args]
            if any(x is True or x == 1 for x in v) or re.search(r"start|reset|open|on\b|enable", t, re.I):
                hit("JS-SAF-08", n, "runs when the program starts")
        if inside(n, "Expr") is not None and re.search(r"(start|open|on|run|stop|close|off)\b", t, re.I) and n.fn is not None and re.search(r"\b(start|open|close|stop|switch|turn)\w*\b", n.fn.label, re.I):
            g = u.text_of(n.fn)
            if not re.search(r"read\w*\(|feedback|status|verify|waitFor|confirm|ack", g, re.I):
                hit("JS-SAF-07", n, f"{n.fn.label} never looks if the equipment follows", [n.fn.label])
        if re.search(r"modbus", u.text, re.I) and re.search(r"write(Register|Coil|FC)", name):
            nums = [fixed(x) for x in n.args]
            if type(nums[0]) is int and nums[0] > 65535 or len(nums) > 1 and type(nums[1]) in (int, float) and (nums[1] < 0 or nums[1] > 65535):
                hit("JS-PRT-05", n)
    if re.search(r"^(readHoldingRegisters|readInputRegisters|readCoils|readDiscreteInputs)$", name) and len(n.args) > 1:
        c = fixed(n.args[1])
        if type(c) is int and (c > 125 and "Reg" in name or c > 2000 or c < 1):
            hit("JS-PRT-05", n, f"count {c}")
        at = fixed(a)
        if type(at) is int and at >= 40000 and "modbus" in u.text.lower():
            hit("JS-PRT-05", n, f"{at} looks like a register number; the address starts at 0")
        elif any(re.search(r"http\.req\.|red\.msg|msg\.(web|mqtt)", look.cname(x) or "") for x in n.args[:2]):
            hit("JS-PRT-05", n, "address or count comes from outside")
    if re.search(r"^read(HoldingRegisters|InputRegisters|Coils|AllItems|Variable\w*|Tag\w*|Symbol|Property)$", name) and re.search(r"modbus|nodes7|opc|ads|bacnet|ethernet|\?(client|plc|conn|device|session)|this\.", cn, re.I):
        cb = callback(n.args[-1]) if n.args and strip(n.args[-1]).k == "Fn" else None
        if cb is not None and cb.pbinds and len(cb.params) > 1:
            t = u.text_of(cb.body)
            first = ident(cb.params[0].id)
            if first and not re.search(rf"\b{re.escape(first)}\b", t):
                hit("JS-PRT-07", n, f"{first} is not looked at", [first])
        elif re.search(r"readVariableValue|readVariable$|session.*\.read$", name) or re.search(r"opcua", cn, re.I):
            f = ftext(n, u)
            if re.search(r"\.value\.value|\.value\b", f) and not re.search(r"statusCode|StatusCode|sourceTimestamp", f):
                hit("JS-PRT-07", n, "statusCode is not looked at")
    if re.search(r"^Promise\.all$", cn) and a is not None and re.search(r"(read|write)(Holding|Input|Coil|Register|FC\d)", u.text_of(a)) and re.search(r"serial|RTU|rtu", u.text):
        hit("JS-PRT-08", n, "one line can only carry one request at a time")
    if re.search(r"mqtt\.connect(Async)?$", cn) and n.args:
        t = u.text_of(n)
        o = next((value(x) for x in n.args if value(x) is not None and value(x).k == "Obj"), None)
        s = begins(a)
        plain = re.match(r"(mqtt|tcp|ws)://", s) or o is not None and fixed(prop(o, "protocol")) in ("mqtt", "tcp", "ws")
        whole = o is None or not any(p.k == "Spread" for p in o.props)
        if plain or whole and "username" not in t and "cert" not in t and "password" not in t and (o is not None or len(n.args) == 1):
            if not re.search(r"localhost|127\.0\.0\.1", s) or "username" not in t:
                hit("JS-PRT-03", n, "no TLS" if plain else "no account")
    if name == "on" and a is not None and text(a) == "message" and re.search(r"mqtt|\?client|\?mq", cn):
        g = callback(n.args[1]) if len(n.args) > 1 else None
        if g is not None and g.body is not None:
            t = u.text_of(g.body)
            acts = WRITE_DEV.search(t) or re.search(r"\.(write\w*|setTag\w*|exec|emit|publish)\s*\(", t)
            if acts and not re.search(r"\btopic\b.*(===|==|includes|match|startsWith)|switch\s*\(\s*topic|typeof|\.retain|schema|parse\(.*\)\.success|validate|isFinite|JSON\.parse[\s\S]*\bif\b", t):
                hit("JS-PRT-04", n)
            elif acts and re.search(r"cmd|command|set|write", t, re.I) and not re.search(r"timestamp|\bts\b|nonce|seq|expires|\bage\b|\btime\b|retain", t):
                hit("JS-PRT-12", n, "nothing says when the command was given")
    if re.search(r"^setInterval$|^setTimeout$", cn) and plant and a is not None:
        g = callback(a)
        if g is not None and g.body is not None:
            t = u.text_of(g.body)
            if re.search(r"\b(pid|integral|derivative|kp|ki|kd)\b", t, re.I) or WRITE_DEV.search(t) and re.search(r"error\s*=|setpoint\s*-|-\s*setpoint|[<>]\s*(setpoint|limit|target)", t, re.I):
                hit("JS-SAF-05", n, "a control loop")
    if re.search(r"\.(on|once)$", cn) and a is not None and text(a) in ("close", "disconnect", "end", "offline", "error") and plant and len(n.args) > 1:
        g = callback(n.args[1])
        if g is not None and re.search(r"\b(connect|connectTCP|open|initiateConnection|reconnect)\w*\s*\(", u.text_of(g)) and not re.search(r"setTimeout|delay|backoff|sleep|retry", u.text_of(g), re.I):
            hit("JS-PRT-10", n, "tries again at once, without a pause")
    if re.search(r"(connectTCP|connectRTU\w*|initiateConnection|\.connect)$", cn) and re.search(r"modbus|nodes7|s7|opc", cn + " " + u.text[:400], re.I) and plant and u.host is None:
        if not re.search(r"reconnect|on\(\s*['\"](close|disconnect|end|error)|retry|setTimeout|connectionStrategy", u.text, re.I):
            hit("JS-PRT-10", n, "nothing connects again", once="reconnect")
    for x in n.args:
        s = text(x) if strip(x).k == "Str" else None
        if s in ("public", "private") and re.search(r"snmp|createSession", cn + u.text_of(n), re.I) and "snmp" in u.text.lower():
            hit("JS-PRT-11", n, f"community '{s}'")
    if re.search(r"(createServer|ServerTCP|ServerSerial|OPCUAServer|Server)$", cn) and False:
        pass


def news(n, hit, u, look):
    cn = look.cname(n.f)
    if re.search(r"modbus-serial\.Server(TCP|Serial)$|jsmodbus\.server\.\w+$|ModbusServer|modbus.*\.Server$", cn):
        t = u.text
        if re.search(r"setRegister|setCoil|postWrite", t) and re.search(r"write\w*\(|\.write\b", t) and not re.search(r"allow|whitelist|remoteAddress|permit", t, re.I):
            hit("JS-PRT-09", n)
    if re.search(r"(^|\.)OPCUAServer$", cn):
        t = u.text_of(n)
        if re.search(r"allowAnonymous\s*:\s*true", t):
            pass


def options(n, hit, u, look):
    if not isinstance(n.key, str) or n.value is None:
        return
    k, v, c = n.key, n.value, fixed(n.value)
    t = u.text_of(v)
    if k in ("securityMode", "securityModes") and re.search(r"MessageSecurityMode\.None|['\"]None['\"]", t) or k in ("securityPolicy", "securityPolicies") and re.search(r"SecurityPolicy\.None|#None|['\"]None['\"]", t) or k == "allowAnonymous" and c is True:
        hit("JS-PRT-01", n, f"{k}: {t[:40]}")
    elif k in ("automaticallyAcceptUnknownCertificate", "acceptUntrusted", "autoAcceptUntrustedCertificates") and c is True:
        hit("JS-PRT-02", n)
    elif k in ("community",) and c in ("public", "private"):
        hit("JS-PRT-11", n, f"community '{c}'")
    elif k in ("password", "pass", "pwd") and type(c) is str and re.fullmatch(r"admin|password|1234|12345|123456|root|default|guest|public|private|0000|1111|user|operator|wago|siemens|abb", c, re.I) and re.search(r"modbus|mqtt|opc|plc|snmp|s7|device|gateway|bacnet|scada", u.text, re.I):
        hit("JS-PRT-11", n, "a well-known value")


def writes(n, hit, u, look):
    """Direct writes: Tags('x').Value = , register[1] ="""
    l = n.left
    if l.k != "Mem":
        return
    t = u.text_of(n, 300)
    if re.search(r"Tags\s*\(|\.(Value|value)$", u.text_of(l)) and re.search(r"Tags\s*\(|tag\b|HMIRuntime", u.text_of(l), re.I) and SAFETYWORD.search(u.text_of(l)) and not SAFENOT.search(t):
        hit("JS-SAF-04", n, SAFETYWORD.search(u.text_of(l))[0].strip(" ._-'\"(")[:40])


def limits(n, hit, u, look):
    """NaN and comparison: !(x > max) lets NaN pass."""
    if n.k == "Un" and n.op == "!" and strip(n.e).k == "Bin" and strip(n.e).op in ("<", ">", "<=", ">=") and getattr(n.e, "paren", False):
        t = u.text_of(n.e)
        if re.search(r"max|min|limit|high|low|alarm|trip|threshold|setpoint", t, re.I) and not re.search(r"isFinite|isNaN", ftext(n, u)):
            hit("JS-SAF-06", n, "NaN passes this check")
    elif n.k == "Bin" and n.op in ("<", ">", "<=", ">="):
        a, b = strip(n.a), strip(n.b)
        s = inside(n, "If")
        if s is not None and s.test.start <= n.start < s.test.end:
            na, nb = ident(a), ident(b)
            if re.search(r"(max|high|hi|upper)(_?limit|_?alarm)?$", nb, re.I) and n.op in ("<", "<=") and re.search(r"alarm|trip|shutdown|stop\w*\(", u.text_of(s.then), re.I) and s.other is None and re.search(r"temp|pressure|level|speed|value|flow|current|pv", na, re.I) or re.search(r"(min|low|lo|lower)(_?limit|_?alarm)?$", nb, re.I) and n.op in (">", ">=") and re.search(r"alarm|trip|shutdown|stop\w*\(", u.text_of(s.then), re.I) and s.other is None and re.search(r"temp|pressure|level|speed|value|flow|current|pv", na, re.I):
                hit("JS-SAF-06", n, f"the alarm comes when {na} is {'below the high' if n.op.startswith('<') else 'above the low'} limit", [na])


def control(f, hit, u, look):
    if f.body is None:
        return
    t = u.text_of(f.body)
    on = None
    for c in own(f, "Call"):
        if not device_write(c, look):
            continue
        vals = [fixed(x) for x in c.args]
        label = u.text_of(c, 200)
        if on is None and (any(v is True for v in vals) or vals and vals[-1] == 1 or re.search(r"\b(HIGH|ON|START|OPEN)\b", label)):
            on = c
        elif on is not None and (any(v is False for v in vals) or vals and vals[-1] == 0 or re.search(r"\b(LOW|OFF|STOP|CLOSE)\b", label)):
            same = u.text_of(on.f) == u.text_of(c.f) and (not on.args or not c.args or u.text_of(on.args[0]) == u.text_of(c.args[0]) or len(c.args) == 1)
            if not same:
                continue
            x, safe = c, False
            while x is not None and x is not f:
                if x.up is not None and x.up.k == "Try" and x.up.final is x:
                    safe = True
                x = x.up
            between = [y for y in own(f, "Await", "Call", "Throw") if on.end < y.start < c.start and y is not c and not (y.k == "Await" and strip(y.e) is c)]
            if between and not safe:
                hit("JS-SAF-01", on, f"switched off in line {c.line}, which is not reached when something fails", [ident(c.f)])
            on = None
    # a bad value becomes 0 or the last one
    for n in own(f, "Log"):
        if n.op in ("||", "??") and fixed(n.b) in (0,) and re.search(r"temp|pressure|level|speed|flow|value|reading|pv|current|voltage|position|sensor", ident(n.a), re.I) and (WRITE_DEV.search(t) or re.search(r"alarm|trip|setpoint|control|limit", t, re.I)):
            hit("JS-SAF-02", n, f"a missing {ident(n.a)} becomes 0", [ident(n.a)])
            break
    for n in own(f, "Try"):
        if n.handler is not None:
            h = u.text[n.handler.start:n.handler.end]
            if re.search(r"return\s+(this\.)?(last|prev|old|cached)\w*|=\s*(this\.)?(last|prev|old)\w*|return\s+0\b", h) and re.search(r"read|sensor|temp|level|pressure|value", u.text_of(n.body) + f.label, re.I) and not re.search(r"quality|bad|stale|alarm|valid", h, re.I):
                hit("JS-SAF-02", n, "after an error the old value goes on as if it was new")
    # high and low half of a value
    m = re.search(r"\b(\w+)(\.data)?\[(\d|i|\w+ \+ 1)\]\s*(<<\s*16|\*\s*65536)\s*(\||\+)", t)
    if m and re.search(r"modbus|register|regs|holding", t + u.text[:600], re.I) and not re.search(r"swap|wordOrder|byteOrder|endian|readFloatBE|readInt32BE|readUInt32BE", t + u.text, re.I):
        n = next((x for x in own(f, "Bin") if x.op in ("<<", "*") and re.search(r"<<\s*16|\*\s*65536", u.text_of(x))), f)
        hit("JS-PRT-06", n, "nothing says which word comes first")
    elif re.search(r"(temp|power|current|flow|torque|position|offset)\w*\s*=\s*\w+(\.\w+)*\.data\[\d+\]\s*(/|\*)", t, re.I) and not re.search(r"readInt16|>\s*(32767|0x7fff)|<<\s*16\s*>>\s*16|Int16Array|signed", t, re.I):
        n = next((x for x in own(f, "Bin") if x.op in ("/", "*") and ".data[" in u.text_of(x)), f)
        hit("JS-PRT-06", n, "a value below zero arrives as a number above 32767")
    # limits that everybody can change
    if any(re.match(r"http\.req|msg\.(web|mqtt|ws)", b.role or "") for b in getattr(f, "pbinds", ())):
        for a in own(f, "Asg"):
            nm = u.text_of(a.left)
            if re.search(r"(alarm|trip|limit|delay|threshold|interlock|deadband|high|low|max|min)\w*$", nm, re.I) and re.search(r"\b(limits?|alarms?|config|settings|setpoints?|trip\w*|thresholds?)\b", nm, re.I) and re.search(r"req\.|body|payload|data|msg|params|query", u.text_of(a.right)):
                if not re.search(r"audit|log\w*\(|history|record", t, re.I):
                    hit("JS-SAF-09", a, names=[ident(a.left)])
                    break


# ---------------------------------------------------------------- pages for operators
def page(hit, u, look, plant):
    for n in walk(u.tree, "Call"):
        cn = look.cname(n.f)
        name = n.f.prop if n.f.k == "Mem" and not n.f.computed else n.f.name if n.f.k == "Id" else ""
        t = u.text_of(n, 400)
        sends = re.search(r"^(fetch|axios(\.(post|put|patch))?|\$\.(post|ajax)|jQuery\.(post|ajax))$", cn) and (re.search(r"method\s*:\s*['\"](POST|PUT|PATCH)", t) or re.search(r"(post|put|patch)$", cn)) or re.search(r"(WebSocket\(\)|\?(ws|socket)|io\(\)|socket\.io.*)\.(send|emit)$", cn) or re.search(r"(setTagValue|writeTag\w*|putTagValue|setTag|SetTagValue|writeValue)$", name)
        if not sends:
            continue
        if re.search(r"cmd\s*:\s*['\"](get|read|list|subscribe|ping)", t):
            continue
        about = t + " " + (n.fn.label if n.fn is not None else "")
        if not (re.search(r"\b(tag|setpoint|valve|pump|motor|start|stop|open|close|reset|command|cmd|relay|breaker|write|control|mode)s?\b", about, re.I) or re.search(r"(setTag|writeTag|setpoint|startPump|openValve|command|/tags?/|/write|/control)", about, re.I)):
            continue
        whole = ftext(n, u)
        outer = whole
        f = n.fn
        while f is not None and f.fn is not None:
            f = f.fn
        if f is not None:
            outer = u.text_of(f)
        if re.search(r"start|stop|open|close|reset|on\b|off\b|trip|command|cmd|toggle|enable", about, re.I) and not CONFIRMS.search(whole) and not CONFIRMS.search(outer):
            hit("JS-HMI-02", n, once=f"c{n.fn.start if n.fn else 0}")
        m = re.search(r"(\w+)\.value\b|valueAsNumber", whole)
        if m and re.search(r"setpoint|value|limit|speed|temp|level|pressure", about, re.I) and not re.search(r"isFinite|isNaN|[<>]=?\s*[\w.]*(max|min|limit|\d)|clamp|validity|checkValidity|Math\.(min|max)", whole, re.I):
            hit("JS-HMI-03", n, "no range is asked before it is sent")
        if n.fn is not None and re.search(r"oninput|onchange|slider|input\b|change", n.fn.label + ident(n.fn.up.f) if n.fn.up is not None and n.fn.up.k == "Call" else n.fn.label, re.I) and not re.search(r"await|\.then\(|seq|debounce|throttle|queue|abort", outer, re.I):
            hit("JS-HMI-09", n)
    if not (plant or re.search(r"\b(tags?|setpoint|alarm)\b", u.text, re.I)):
        return
    for f in u.functions:
        if f.body is None or f.fn is not None and f.fn.body is not None and False:
            continue
        t = u.text_of(f.body)
        if f.up is not None and f.up.k in ("Asg", "Call") and re.search(r"onmessage|message|update|subscribe|onclose|on\(", f.label + u.text_of(f.up, 60)):
            if re.search(r"onclose|on\('close'|on\('disconnect'", f.label + u.text_of(f.up, 60)):
                if re.search(r"send\(|emit\(|resend|flush|pending|queue", t) and not re.search(r"clear|confirm|discard", t, re.I):
                    hit("JS-HMI-05", f, "commands that were waiting are sent again")
                continue
            m = next((a for a in own(f, "Asg") if re.search(r"\.(textContent|innerText|innerHTML|value)$", u.text_of(a.left)) and re.search(r"\b(value|val|v|pv)\b", u.text_of(a.right))), None)
            if m is not None and re.search(r"tag|value|temp|level|pressure|flow|speed", t, re.I):
                if not re.search(r"quality|status|good|bad|stale|timestamp|\bts\b|age|\.q\b", t, re.I):
                    hit("JS-HMI-04", m)
                for x in own(f, "Asg"):
                    if x.left.k == "Mem" and x.left.prop == "innerHTML" and strip(x.right).k in ("Mem", "Id", "Tpl", "Bin") and not re.search(r"escape|saniti|purify", u.text_of(x.right), re.I):
                        hit("JS-HMI-06", x)
    if re.search(r"new\s+WebSocket\(|new\s+EventSource\(|\bio\(", u.text) and not re.search(r"onclose|on\(\s*['\"](close|disconnect)|addEventListener\(\s*['\"](close|error)|onerror", u.text):
        n = next((x for x in walk(u.tree, "New", "Call") if re.match(r"WebSocket|EventSource|io$|socket\.io-client", look.cname(x.f))), None)
        if n is not None:
            hit("JS-HMI-05", n, "a lost connection is not shown")
    for n in walk(u.tree, "New", "Call"):
        cn = look.cname(n.f)
        if cn in ("Function", "eval") and n.args and text(n.args[-1]) is None and re.search(r"expr|formula|script|animation|binding|tag|widget", u.text_of(n), re.I):
            hit("JS-HMI-07", n)
    m = [x for x in walk(u.tree, "Bin") if x.op in ("*", "/") and strip(x.b).k == "Num" and strip(x.b).v in (10, 100, 1000) and re.search(r"temp|pressure|level|flow|value|pv|setpoint|speed", u.text_of(x.a), re.I)]
    div = [x for x in m if x.op == "/"]
    mul = [x for x in m if x.op == "*"]
    if len({(strip(x.b).v, ident(x.a)) for x in div}) < len([(strip(x.b).v, ident(x.a)) for x in div]) and re.search(r"function\s+(scale|toEng|convert)|const\s+(scale|toEng|convert)", u.text) and False:
        pass
    if div and mul and {strip(x.b).v for x in div} != {strip(x.b).v for x in mul} and {ident(x.a) for x in div} & {ident(x.a) for x in mul}:
        hit("JS-HMI-10", mul[0], f"divided by {strip(div[0].b).v} in line {div[0].line}, multiplied by {strip(mul[0].b).v} here")


def winccu(hit, u, look):
    t = u.text
    for n in walk(u.tree, "Call"):
        cn = look.cname(n.f)
        s = u.text_of(n.f)
        if re.search(r"Tags\s*\([^)]*\)\.Read$", s) or re.search(r"Tags\s*\([^)]*\)\.Write$", s):
            f = ftext(n, u)
            if not re.search(r"QualityCode|LastError|ErrorDescription", f):
                hit("JS-HMI-11", n, once=f"q{n.fn.start if n.fn else 0}")
        if re.search(r"Tags\s*\([^)]*\)\.Read$", s) and inside(n, "For", "ForOf", "While", "ForIn") is not None:
            hit("JS-HMI-12", n, "one request for every tag")
        if cn.endswith("Timers.SetInterval") or cn == "setInterval" and re.search(r"Tags\s*\(", t):
            d = fixed(n.args[-1]) if n.args else None
            if type(d) in (int, float) and d < 500 and re.search(r"Tags\s*\(|TagSet", u.text_of(n) + " " + (u.text_of(callback(n.args[0])) if callback(n.args[0]) is not None else "")):
                hit("JS-HMI-12", n, f"every {int(d)} ms")
        if re.search(r"(Acknowledge|Shelve|Disable|Suppress|Reset)$", cn) and re.search(r"Alarm", cn + s):
            hit("JS-HMI-13", n)
        if re.search(r"HMIRuntime\.(Database|FileSystem|UI)\.\w+$", cn) and False:
            pass


# ---------------------------------------------------------------- small engines
def small(hit, u, look):
    es5 = re.search(r"\b(Shelly|MQTT)\.", u.text) is not None or "duktape" in u.text.lower() or "mjs" in u.path.lower() and False
    for n in walk(u.tree):
        if n.k == "Call":
            cn = look.cname(n.f)
            if re.search(r"^(Shelly\.call)$", cn) and n.args and re.search(r"HTTP\.(GET|POST)", text(n.args[0]) or "") and re.search(r"['\"]http://", u.text_of(n)):
                pass
            if re.search(r"Shelly\.addEventHandler$|HTTPServer\.registerEndpoint$", cn) and re.search(r"Switch\.Set|Cover\.|Light\.Set|Script\.(PutCode|Eval)|digitalWrite", u.text) and "registerEndpoint" in cn:
                if not re.search(r"auth|token|key|password", u.text, re.I):
                    hit("JS-EMB-01", n, "everybody in the network can call this address")
            if cn == "setWatch" and False:
                pass
            if re.search(r"(^|\.)(eval|load)$", cn) and re.search(r"http://", u.text) or re.search(r"Script\.PutCode|Shelly\.Update|OTA|firmware", u.text_of(n)) and "http://" in u.text_of(n):
                hit("JS-EMB-06", n)
            if cn == "digitalWrite" and len(n.args) > 1 and fixed(n.args[1]) in (1, True) and n.fn is not None or cn == "Shelly.call" and n.args and text(n.args[0]) == "Switch.Set" and re.search(r"on\s*:\s*true", u.text_of(n)):
                if not re.search(r"toggle_after|digitalWrite\([^,]+,\s*(0|false)\)|on\s*:\s*false|digitalPulse", u.text):
                    hit("JS-EMB-04", n, "nothing switches it off again")
            if cn in ("setInterval", "Timer.set") and inside(n, "Fn", stop=()) is not None and n.fn is not None and not re.search(r"clearInterval|Timer\.clear", u.text) and n.fn.up is not None and n.fn.up.k == "Call":
                hit("JS-EMB-02", n, "a new timer every time")
        if es5 and (n.k == "Fn" and (n.asyn or n.gen) or n.k in ("Class", "Await") or n.k == "New" and look.cname(n.f) in ("Map", "Set", "Promise", "WeakMap")):
            hit("JS-EMB-03", n, {"Fn": "async or generator function", "Class": "class", "Await": "await", "New": "new " + look.cname(n.f) if n.k == "New" else ""}[n.k], once="es5")


def program(hit, u, look, project):
    writes_ = [n for n in walk(u.tree, "Call") if device_write(n, look)]
    if writes_:
        every = "\n".join(v.text for v in project.units if v.host is None)
        if not re.search(r"SIGTERM|SIGINT|beforeExit|onApplicationShutdown|closeWithGrace|node-graceful", every) and not getattr(project, "stops_told", False):
            project.stops_told = True
            hit("JS-EVT-10", writes_[0], "outputs stay as they are when the program is stopped")
    if writes_ and re.search(r"\.(post|put|get|all)\(\s*['\"]/", u.text):
        for n in walk(u.tree, "Call"):
            if n.f.k == "Mem" and n.f.prop in ("post", "put", "get", "all", "patch") and len(n.args) > 1 and re.match(r"/", text(n.args[0]) or ""):
                g = callback(n.args[-1])
                if g is not None and any(device_write(c, look) for c in walk(g, "Call")):
                    s = " ".join(u.text_of(x) for x in n.args[1:])
                    if not re.search(r"role|permission|authori[sz]e|can\(|isOperator|requireRole|hasRight|req\.user\.\w*(role|right|group)", s, re.I):
                        hit("JS-HMI-01", n, f"{n.f.prop.upper()} {text(n.args[0])}", [text(n.args[0])])
