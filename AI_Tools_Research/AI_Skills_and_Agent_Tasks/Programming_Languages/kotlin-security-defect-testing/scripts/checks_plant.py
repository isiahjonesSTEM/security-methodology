"""Checks of plants: SCADA, operator apps, gateways, protocols and functional safety."""
import re

from checks_lang import hit, logs
from ktapi import BYPASS, EQUIPMENT, READ_NAME, SAFETYWORD, SENSOR, SETPOINT, WRITES, writes_plant
from ktlook import (after, arg, around, below, before, everything, fixed_text, in_loop, inside, is_example, is_test, lambdas, name_of, nodes, outermost, plain, recv_of, statement, taker, text, tname, unused, ups, uses, value)
from ktmodel import show, type_text
from sinks import AI_LIB
from kttypes import FLOAT, INT

PLANT = re.compile(r"(?i)modbus|bacnet|opcua|opc\.ua|milo|plc4x|s7|knx|iec60870|iec61850|ocpp|dlms|scada|inductiveautomation|mqtt|profinet|ethernetip|j2mod|usbserial|jSerialComm|BluetoothGatt")
PORTS = {502: "Modbus", 102: "S7", 44818: "EtherNet/IP", 47808: "BACnet/IP", 20000: "DNP3", 2404: "IEC 60870-5-104", 3671: "KNX", 789: "Red Lion", 1911: "Niagara Fox", 5094: "HART-IP"}


def run(r, u, p):
    if is_test(u.path):
        return
    for f in u.funcs:
        if f.body is None:
            continue
        commands(r, f, p)
        values(r, f, p)
        protocols(r, f, p)
        safety(r, f, p)
    platform(r, u, p)


def own_words(c):
    return " ".join([show(c.fn), *[show(a.x) for a in c.args]])


# ---- commands

def commands(r, f, p):
    cs = [c for c in nodes(f, "Call") if writes_plant(c, name_of(c))]
    for c in cs:
        n = name_of(c)
        t = c.t
        if unused(c) and t is not None and (t.name.endswith(("StatusCode", "Status", "WriteResult", "Result")) and t.name.startswith(("org.eclipse.milo", "kotlin.Result")) or t.name.startswith("kotlin.collections") and t.args and t.args[0] is not None and t.args[0].name.endswith("StatusCode") or t.name == "kotlin.Boolean" and re.search(r"(?i)^(write|send|set)", n) and c.callee.startswith(("android.bluetooth", "com.fazecast")) or t.name.startswith("java.util.concurrent.CompletableFuture") or t.name == "kotlin.Boolean" and hasattr(c.to, "scope") and re.match(r"(?i)(write|send|set|command|publish)", n)):
            hit(r, "SCD-03", c, f, f"{show(c.fn)} says whether it worked")
        for a in c.args:
            for x in below(a.x):
                if x.k == "Index" and plain(x.idx[0]).k == "Name" and re.search(r"(?i)position|index|row|pos|which", plain(x.idx[0]).name) and re.search(r"(?i)\.(id|address|unit)\b|^\w+\[", show(a.x)):
                    hit(r, "SCD-07", c, f, f"{show(x)} is another one when the list changes")
                    break
            y = plain(a.x)
            if y.k == "Unary" and y.op == "!" and plain(y.x).k in ("Name", "Sel") and re.search(r"(?i)running|open|on$|active|state|enabled|closed|started", plain(y.x).name):
                hit(r, "SCD-08", c, f, f"{show(y)} depends on what this screen knows")
        lo = in_loop(c)
        if lo is not None and lo.k in ("For", "Call"):
            who = plain(lo.x) if lo.k == "For" else plain(recv_of(lo)) if recv_of(lo) is not None else None
            if who is not None and re.search(r"(?i)(^|\.)(ids|units|devices|pumps|valves|drives|plants|all\w*|controllers|stations|chargers|machines|zones|breakers)\b", show(who)):
                hit(r, "SCD-06", c, f, show(who))
    if f.kind == "fun" and re.match(r"(?i)(stop|start|open|close|reset)_?all", f.name) and cs and not nodes(f, "For"):
        hit(r, "SCD-06", cs[0], f, f.name)
    for q in f.params if f.kind == "fun" else ():
        t = q.var.t.name if q.var is not None and q.var.t is not None else ""
        if t in FLOAT and re.fullmatch(r"(?i)temp(erature)?|pressure|flow|level|speed|setpoint|weight|length|volume|energy|power", q.name) and "private" not in f.mods and cs and not re.search(r"(?i)celsius|fahrenheit|kelvin|°|\bbar\b|psi|kpa|mbar|rpm|percent|litre|liter|kwh|unit|l/min|m3|hz\b", f.unit.source[max(0, f.node.pos - 300):f.node.stop]):
            hit(r, "SCD-09", f.node, f, f"{q.name}: {t.rsplit('.', 1)[-1]}", [q.name])
            break


# ---- values

def reads_plant(c):
    n = name_of(c)
    return WRITES.get(c.callee) is None and (re.match(r"(com\.ghgande|com\.digitalpetri|org\.eclipse\.milo|com\.fazecast|org\.apache\.plc4x)\S*\.(read|get)\w+$", c.callee) is not None or READ_NAME.match(n) is not None and hasattr(c.to, "scope") and PLANT.search(c.home.unit.source) is not None)


def values(r, f, p):
    src = f.unit.source
    for t in nodes(f, "Try"):
        rd = [c for c in below(t.body) if c.k == "Call" and reads_plant(c)]
        if not rd:
            continue
        for k in t.catches:
            if not k.body.body:
                continue
            last = plain(k.body.body[-1])
            got = plain(last.x) if last.k == "Return" and last.x is not None else last
            if got.k == "Name" and got.var is not None and got.var.kind == "prop" and any(w.k == "Assign" and any(z is w for z in below(t.body)) for w in got.var.writes) and not re.search(r"(?i)stale|quality|timestamp|age|bad|old\b", src[t.pos:t.stop]):
                hit(r, "SCD-05", got, f, f"{got.name} is the value from before", [got.name])
    for x in nodes(f, "Sel"):
        if x.name == "value" and tname(x.x) == "org.eclipse.milo.opcua.stack.core.types.builtin.DataValue" and x.up is not None:
            if not re.search(r"(?i)statusCode|isGood|quality|sourceTime|getStatusCode", text(outermost(f))):
                hit(r, "SCD-04", x, f, "statusCode is missing", once=("SCD-04", f.scope))


# ---- protocols

ADDRESS = re.compile(r"^(4|3)\d{4}$")


def protocols(r, f, p):
    src = f.unit.source
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        nums = [value(a.x) for a in c.args]
        if name in ("java.net.Socket.new", "java.net.InetSocketAddress.new") or re.search(r"(ModbusTCPMaster|ModbusTcpMaster|TCPMasterConnection)\.new$", name) or n in ("connect",) and name.startswith(("java.net", "?")):
            port = next((v for v in nums if v in PORTS), None)
            app = p.settings.get("android") or re.search(r"android\.|androidx\.", src)
            if port is not None and (app or re.search(r"\.Socket\.new$", name)) and not re.search(r"(?i)gateway|driver|server", f.unit.path):
                hit(r, "PRT-01", c, f, f"{PORTS[port]} on port {port}")
            host = next((v for v in nums if isinstance(v, str) and re.fullmatch(r"(10|172|192)(\.\d{1,3}){3}", v)), None)
            if host is not None and not is_example(f.unit.path):
                hit(r, "SCD-11", c, f, host)
        elif re.search(r"Mqtt(Async)?Client\.new$", name) and c.args:
            t = fixed_text(c.args[0].x)
            if t.startswith(("tcp://", "mqtt://", "ws://")) and not re.search(r"localhost|127\.0\.0\.1", t):
                hit(r, "PRT-02", c, f, t[:60].replace("\0", "..."))
        elif n in ("serverPort", "serverHost") and name.startswith("com.hivemq") and value(c.args[0].x if c.args else None) == 1883 and "sslWithDefaultConfig" not in src and "sslConfig" not in src:
            hit(r, "PRT-02", c, f, "port 1883 without TLS")
        elif n == "publish" and len(nums) >= 4 and nums[3] is True or n in ("setRetained", "retain") and nums[:1] == [True] and re.search(r"(?i)mqtt", src):
            if re.search(r"(?i)cmd|command|/set\b|control|setpoint|valve|pump|start|stop", show(c) + around_line(f, c)):
                hit(r, "PRT-03", c, f, show(c)[:70])
        elif n in ("setAcceptAllCertificates", "acceptAll", "InsecureCertificateValidator", "InsecureValidator") or re.search(r"(Insecure(Certificate|Server|Client)\w*Validator|AnonymousProvider)", show(c)) and "Anonymous" not in show(c) and re.search(r"milo|opcua", src):
            hit(r, "PRT-04", c, f, show(c)[:70])
        elif name in ("kotlin.fromBits", "java.lang.Float.intBitsToFloat", "java.nio.ByteBuffer.getFloat", "java.nio.ByteBuffer.getInt", "kotlin.Float.Companion.fromBits") or n == "fromBits":
            t = text(outermost(f)) + (f.unit.text(f.cls.line, f.cls.line + 6) if f.cls is not None else "")
            if re.search(r"(?i)regist", show(c) + f.name) and not re.search(r"(?i)word_?(order|swap)|byte_?order|endian|swapped|big_?first|high_?word_?first|swap", t):
                hit(r, "PRT-07", c, f, "which half comes first?")
        elif name in ("kotlinx.coroutines.delay", "java.lang.Thread.sleep") and c.args and isinstance(nums[0], int) and nums[0] < 100:
            lo = inside(c, "While", "Do", "For")
            if lo is not None and any(q.k == "Call" and reads_plant(q) for q in below(lo.body)):
                hit(r, "PRT-10", c, f, f"every {nums[0]} ms")
    for x in nodes(f, "Sel"):
        if x.name == "None" and re.search(r"SecurityPolicy|MessageSecurityMode", show(x.x)) and not (x.up is not None and x.up.k == "Binary"):
            hit(r, "PRT-04", x, f, show(x))
    for s in nodes(f, "Assign"):
        if s.l.k in ("Name", "Sel") and s.l.name in ("isRetained", "retained") and value(s.r) is True:
            t = around_line(f, s)
            if re.search(r"(?i)cmd|command|/set\b|control|setpoint|valve|pump", t):
                hit(r, "PRT-03", s, f, "a command that the broker keeps")
    for x in nodes(f, "Binary"):
        if x.op in ("-", "+") and isinstance(value(x.r), int) and value(x.r) in (40000, 40001, 30000, 30001, 400000, 400001, 300000, 300001) and re.search(r"(?i)modbus|register", src):
            hit(r, "PRT-08", x, f, f"{show(x)}: 40001 is register 0")
    split_reads(r, f, p)
    checksums(r, f, p)


def around_line(f, n):
    return "\n".join(f.unit.lines[max(0, n.line - 3):n.line + 2])


def split_reads(r, f, p):
    """High and low word read one after the other."""
    got = []
    for c in nodes(f, "Call"):
        if reads_plant(c) and len(c.args) >= 2:
            nums = [value(a.x) for a in c.args]
            got.append((c, [show(a.x) for a in c.args], nums))
    for (a, sa, na), (b, sb, nb) in zip(got, got[1:]):
        if name_of(a) == name_of(b) and len(na) == len(nb):
            diff = [i for i, (x, y) in enumerate(zip(na, nb)) if x != y]
            if len(diff) == 1 and isinstance(na[diff[0]], int) and isinstance(nb[diff[0]], int) and abs(nb[diff[0]] - na[diff[0]]) in (1, 2) and re.search(r"(?i)\b(high|low|hi|lo|msw|lsw|upper|lower)|shl|65536", text(f)):
                hit(r, "PRT-09", b, f, "the value can change between the two")
                return


CRC = re.compile(r"(?i)^(crc|checksum|lrc|fcs|bcc)(_?(received|low|high|value|field))?$")


def checksums(r, f, p):
    for d in nodes(f, "Prop"):
        if d.name and CRC.match(d.name) and hasattr(d, "vars") and d.names is None and d.init is not None and any(q.k in ("Index", "Call") for q in below(d.init)) and not any(q.k == "Call" and re.search(r"(?i)crc|checksum|calc|update|compute", name_of(q)) for q in below(d.init)):
            v = d.vars[d.name]
            cmp = any(any(u.k == "Binary" and u.op in ("==", "!=") for u in ups(x)) for x in v.reads)
            if not cmp and not any(x.up is not None and x.up.k == "Arg" and not logs(x.up.up) for x in v.reads):
                hit(r, "PRT-06", d, f, f"{d.name} is read and not compared", [d.name])
    if re.search(r"(?i)frame|response|pdu|reply", f.name + " " + " ".join(q.name for q in f.params)) or any(d.name and re.search(r"(?i)^(frame|response|pdu|reply|adu)$", d.name) for d in nodes(f, "Prop")):
        for x in nodes(f, "Index"):
            y = plain(x.x)
            if y.k == "Name" and re.search(r"(?i)^(frame|response|pdu|reply|adu)$", y.name) and value(x.idx[0]) in (8, 9) and tname(y) == "kotlin.ByteArray" and PLANT.search(f.unit.source):
                t = text(outermost(f))
                if not re.search(r"0x80|exception|\[7\]\s*(\.toInt\(\)\s*)?(and|[!=<>]=?|==)|functionCode|error", t):
                    hit(r, "PRT-11", x, f, f"{show(x)}: byte 7 can say that it is an error")
                    break
            elif y.k == "Name" and re.search(r"(?i)^(frame|response|pdu|reply|adu)$", y.name) and value(x.idx[0]) == 7 and tname(y) == "kotlin.ByteArray" and PLANT.search(f.unit.source):
                u = x
                while u.up is not None and u.up.k in ("Sel", "Call", "Paren"):
                    u = u.up
                if u.up is not None and u.up.k in ("Return",):
                    hit(r, "PRT-11", x, f, f"{show(x)} is the function code; above 0x7F it is an error")
                    break


# ---- safety

PAIRS = [("open", "close"), ("forward", "reverse"), ("up", "down"), ("left", "right"), ("raise", "lower"), ("fill", "drain"), ("heat", "cool"), ("start", "stop"), ("charge", "discharge")]


def safety(r, f, p):
    cs = nodes(f, "Call")
    own = f.name or ""
    for c in cs:
        n = name_of(c)
        w = writes_plant(c, n)
        words = own_words(c)
        if logs(c):
            continue
        if w and (BYPASS.search(words) or BYPASS.search(outermost(f).name) or SAFETYWORD.search(words) and not re.search(r"(?i)read|status|state$", n)):
            hit(r, "SAF-01", c, f, words[:80] if BYPASS.search(words) or SAFETYWORD.search(words) else f"in {outermost(f).name}")
        elif not w and re.match(r"(?i)(set|write|disable|enable|clear|reset|send|force|activate|toggle)?_?(bypass|override|defeat|force)_?(interlock|safety|trip|limit|alarm|permissive|output|valve|esd|sis)\w*$|(?i:(disable|bypass|skip|defeat|override)(Safety|Interlock|Trip|Permissive|Sis|Esd)\w*)$", n) and hasattr(c.to, "scope"):
            hit(r, "SAF-01", c, f, words[:80])
    if f.kind in ("fun", "lambda") and (re.search(r"(?i)interlock|trip|over(pressure|temp|speed)|protect|safety|limit_?check", outermost(f).name)):
        for i in nodes(f, "If", "When"):
            c = i.cond if i.k == "If" else i.subject
            if c is not None and re.search(r"[<>]", show(c)) and SENSOR.search(show(c)):
                w = next((q for q in below(i) if q.k == "Call" and writes_plant(q, name_of(q))), None)
                if w is not None:
                    hit(r, "SAF-02", w, w.home if hasattr(w, "home") else f, f"{show(c)} decides here, not in the controller")
                    break
    both_ways(r, f, cs)
    left_on(r, f, p)
    if f.kind == "fun" and "override" not in f.mods and re.search(r"(?i)^(emergency_?stop|e_?stop|shutdown_?(plant|now)|panic_?stop|trip(_?now)?|stop_?emergency)$", own):
        slow = next((q for q in everything(f, "Call") if name_of(q) in ("delay", "enqueue", "launch", "postDelayed", "sleep", "withContext") or name_of(q) == "get" and "http" in q.callee), None)
        hit(r, "SAF-05", slow if slow is not None else f.node, slow.home if slow is not None else f, "depends on this program and the network")
    if f.kind == "fun" and re.match(r"(?i)(clear|ack\w*|acknowledge|dismiss|suppress|hide|shelve|delete|silence|mute)_?(all_?)?(the_?)?alarms?$", own) and "override" not in f.mods:
        t = text(f)
        if not re.search(r"(?i)user|operator|person|reason|log|audit|who|by\b|comment|notification|android", t):
            act = next((q for q in cs if not logs(q)), None)
            hit(r, "SAF-07", act if act is not None else f.node, f, "no person, time or reason")
    if f.kind in ("fun", "lambda") and AI_LIB.search(f.unit.source):
        w = next((c for c in cs if writes_plant(c, name_of(c)) and not logs(c)), None)
        top = outermost(f)
        tool = top.anno("Tool", "LLMDescription", "McpTool", "P") or any(name_of(u) in ("addTool", "tool") for u in ups(f.node) if u.k == "Call") if w is not None else False
        asks = re.search(r"(?i)\.(generateContent(Stream)?|chatCompletion\w*|completions|chat|call|execute|infer|run|runForMultipleInputsOutputs|predict|generate\w*|sendMessage|messages|process)\s*\(", text(top))
        if w is not None and (tool or asks and top is f) and not re.search(r"(?i)confirm|approv|operator|coerceIn|coerceAtMost|\bin\s+[\w.]+\.\.|limit|released_?by", text(top)):
            hit(r, "SAF-11", w, f, "an AI can call this" if tool else "the answer goes straight to the plant")
    if f.kind in ("init",) or f.name in ("onCreate", "onStart", "onResume", "onViewCreated", "onBoot") and "override" in f.mods:
        for c in cs:
            if writes_plant(c, name_of(c)) and not in_handler(c) and (recv_of(c) is not None or EQUIPMENT.search(name_of(c))):
                hit(r, "SAF-08", c, f, f"in {f.name if f.kind != 'init' else 'init'}")
                break
    for c in cs:
        if writes_plant(c, name_of(c)) and re.search(r"(?i)\b(max|min|high|low|alarm|upper|lower)?_?limit\b|threshold", own_words(c)) and re.search(r"(?i)limit|threshold", outermost(f).name) and re.search(r"(?i)raise|set|change|update|write|increase", outermost(f).name) and not re.search(r"(?i)role|permission|supervisor|approve|second_?person|authoriz", text(outermost(f))):
            hit(r, "SAF-10", c, f, outermost(f).name)
            break
    state_unknown(r, f, cs)


def in_handler(c):
    return any(u.k in ("Lambda", "FunLit") for u in ups(c))


def direction(c):
    """(what is moved, which way, on?)"""
    words = own_words(c)
    on = value(plain(c.args[-1].x)) if c.args else None
    for a, b in PAIRS:
        for w, o in ((a, b), (b, a)):
            m = re.search(rf"(?i)(?<![a-z]){w}(?=[A-Z_ ]|\b)|{w.capitalize()}(?=[A-Z_ (]|\b)|\b{w.upper()}(?=_|\b)", words)
            if m:
                rest = (words[:m.start()] + words[m.end():]).lower()
                return re.sub(r"\W|true|false|_", "", rest), w, o, on
    return None


def both_ways(r, f, cs):
    seen = {}
    for c in cs:
        if not writes_plant(c, name_of(c)):
            continue
        d = direction(c)
        if d is None:
            continue
        rest, w, o, on = d
        if on is False:
            seen.pop((rest, w), None)
            continue
        q = seen.get((rest, o))
        if q is not None and statement(q)[1] is statement(c)[1] and statement(c)[1]:
            mid = [x for x in statement(c)[1] if q.line < x.line < c.line]
            if not any(z.k == "Call" and re.search(r"(?i)delay|sleep|wait|await", name_of(z)) for x in mid for z in below(x)) and on is True:
                hit(r, "SAF-03", c, f, f"{w} right after {o}")
                return
        seen[(rest, w)] = c


def left_on(r, f, p):
    """An output is on, and the way of the exception does not say what becomes of it."""
    if f.kind != "fun":
        return
    for t in nodes(f, "Try"):
        on = [c for s in before(t) for c in below(s, False) if c.k == "Call" and writes_plant(c, name_of(c)) and (value(plain(c.args[-1].x)) is True if c.args else re.match(r"(?i)(start|open|run|turn_?on)", name_of(c)))]
        if not on:
            continue
        for k in t.catches:
            if not any(c.k == "Call" and writes_plant(c, name_of(c)) or c.k == "Call" and re.search(r"(?i)safe|stop|off|close", name_of(c)) for c in below(k.body)) and not (t.fin is not None and any(c.k == "Call" and (writes_plant(c, name_of(c)) or re.search(r"(?i)safe|stop|off|close", name_of(c))) for c in below(t.fin))):
                hit(r, "SAF-04", k, f, f"{show(on[0])} stays as it is")
                return


def state_unknown(r, f, cs):
    """Starts something that people may be working on."""
    if f.kind != "fun" or not re.match(r"(?i)(remote_?start|start_?remote|auto_?start)", f.name):
        return
    if cs and not re.search(r"(?i)local|maintenance|lock_?out|mode|permissive|state|status|is_?ready", text(f)):
        w = next((c for c in cs if writes_plant(c, name_of(c))), None)
        if w is not None:
            hit(r, "SAF-09", w, f, "nobody asks for local mode or maintenance")


# ---- platforms

def platform(r, u, p):
    if not any(i.startswith(("com.inductiveautomation", "javax.baja", "com.tridium")) for i in list(u.imports.values()) + u.stars):
        return
    for f in u.funcs:
        if f.body is None:
            continue
        for c in nodes(f, "Call"):
            if name_of(c) == "newRoute":
                s = statement(c)[0]
                whole = u.source[s.pos:s.stop] if s is not None else ""
                if not re.search(r"(?i)restrict|accessControl|requirePermission|requiredPermission|auth|requirePerspective", whole) and any(q.k == "Call" and (writes_plant(q, name_of(q)) or re.search(r"(?i)^(write|set|delete|execute|run|save)", name_of(q))) for q in below(s)):
                    hit(r, "SCD-10", c, f, "restrict(...) is missing")


__all__ = ["EQUIPMENT", "INT", "SETPOINT", "after", "arg", "around", "lambdas", "taker", "type_text", "uses"]
