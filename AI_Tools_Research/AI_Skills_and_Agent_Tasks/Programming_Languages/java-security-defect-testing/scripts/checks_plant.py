"""Checks for programs that watch, steer or protect equipment: SCADA modules, protocols, control and safety, gateways, Android apps and operator screens."""
import re

import plant
from checks_flow import GUARDS
from checks_run import in_finally, in_thread, inside_catch, is_slow, supers
from checks_sec import in_web, origin, secret_name
from jlook import annos, body_text, calls, const, inside, is_null, kind, link, news, nodes, short, stmts, taint, ups
from jmodel import dotted, show

LOGS = re.compile(r"(?i)\blog\w*\s*\.|logger|audit|record\w*\(|publishEvent|journal|historian")


def run(r, u, project):
    link(u)
    heads = " ".join(i[0] for i in u.imports) + " " + (u.package or "")
    about = bool(plant.SCADA.search(heads) or plant.PROTOCOL.search(heads)) or bool(plant.EQUIPMENT.search(u.path + " " + " ".join(c.name for c in u.all_types)) or plant.SAFETY.search(" ".join(c.name for c in u.all_types)))
    for c in u.all_types:
        c.heads = heads
        klass(r, u, c, project, heads)
        for m in c.methods:
            if m.body is None:
                continue
            scada(r, u, c, m, project, heads)
            protocols(r, u, c, m, project, heads)
            control(r, u, c, m, project, heads, about)
            units(r, u, c, m, project)
            if "osgi" in heads or "microedition" in heads or "javacard" in heads or "realtime" in heads or "pi4j" in heads or "kura" in heads:
                embedded(r, u, c, m, project, heads)
            if "android" in heads or "android" in u.source[:4000]:
                android(r, u, c, m, project)
            if re.search(r"javax\.swing|javafx|java\.awt|org\.eclipse\.swt|android\.widget|android\.app", heads):
                screens(r, u, c, m, project)


def hit(r, rule, node, m, note="", names=(), once=None):
    r.hit("JAVA-" + rule, node if isinstance(node, int) else getattr(node, "at", None) or node.line, m, note, names, once=once)


def writes(m, heads):
    """Calls in this method that change something on a device."""
    got = getattr(m, "writes_", None)
    if got is None:
        got = [e for e in nodes(m, "Call") if plant.is_write(e.name, short(e), show(e.target, 60) if e.target is not None else "", heads)] + [e for e in nodes(m, "New") if plant.is_write("", e.type.short, "", heads, new=True)]
        got += [e for e in nodes(m, "Call") if e not in got and equipment_call(e)]
        m.writes_ = sorted(got, key=lambda e: e.line)
    return got


def equipment_call(e):
    """pump.start(), heaterRelay.on(), setValveOpen(true) and the like."""
    t = (dotted(e.target) or show(e.target, 40)) if e.target is not None else ""
    if e.target is not None and e.target.k == "New":
        return False
    if short(e) in ("Thread", "Timer", "String", "StringBuilder", "List", "Map", "Logger", "Pattern") or re.search(r"(?i)stream|reader|writer|socket|service|executor|task|dialog|frame|panel|builder|logger|repository|button", t + short(e)):
        return False
    if t and plant.EQUIPMENT.search(t) and (plant.ON.match(e.name) or plant.OFF.match(e.name) or re.match(r"set(State|Value|Output|Speed|Position|Power|Enabled|Level|On|Off)?$", e.name)) and not (e.name in ("close",) and re.search(r"(?i)output$", t)):
        return True
    return bool(re.match(r"(?i)^(set|write|command|switch|turn|open|close|start|stop|move|drive)", e.name)) and bool(plant.EQUIPMENT.search(e.name)) and not e.name.startswith(("setOutputStream", "setOutputProperty", "openOutput", "writeOutput")) and not re.search(r"(?i)output(stream|format|property|file|dir|path|writer|encoding|type|stage)|label|text|color|visible|name|listener|config", e.name)


def handler(u, c, m, project):
    """Which door does a call from outside use to get here: web, message, intent, script or None."""
    if in_web(u, c, m, project) and not annos(m).keys() & {"Scheduled", "Async", "EventListener"}:
        return "web"
    if plant.MESSAGE.match(m.name) or annos(m).keys() & {"KafkaListener", "JmsListener", "RabbitListener", "Incoming", "MqttListener", "ServiceActivator", "MessageMapping"}:
        return "message"
    if m.name in ("onReceive", "onHandleIntent", "onNewIntent") or m.name in ("onCreate", "onStartCommand", "onStart") and re.search(r"getIntent\(\)|intent\.get|intent\.getData", body_text(m)):
        return "intent"
    if "ScriptFunction" in annos(m):
        return "script"
    return None


def scada(r, u, c, m, project, heads):
    src = body_text(m)
    ign, nia = bool(plant.IGNITION.search(heads)), bool(plant.NIAGARA.search(heads))
    if not (ign or nia or plant.SCADA.search(heads)):
        return
    s = supers(project, u, c)
    if ("ScriptFunction" in annos(m) or re.search(r"RPC|Rpc", c.name + " ".join(s))) and "public" in m.mods and m.name != "<init>" and (writes(m, heads) or re.match(r"(?i)(write|set|delete|run|execute|start|stop|save|load|import|restart|update|send|command|add|remove)", m.name)):
        if not GUARDS.search(src) and not re.search(r"getSecurityLevel|SecurityLevelConfig|isDesignerScope|hasProjectPermission|ClientReqSession|getUser\(", src):
            hit(r, "SCD-01", m.line, m, f"{m.name}() of {c.name}")
    for e in calls(m, "mount"):
        t = show(e, 4000)
        if "newRoute" in t and not re.search(r"restrict\(|accessControl\(|requirePermission|requireSecurityLevel|requireAuth|hasPermission", t):
            path = next((n.value for n in e.walk() if n.k == "Lit" and n.type == "String"), "")
            hit(r, "SCD-02", e, m, f"route {path}")
    if nia and s & {"BWebServlet", "BServletView", "BIWebServlet"} and re.match(r"do(Get|Post|Put|Delete)$|^service$", m.name) and not re.search(r"getUser\(|getPermissions|checkRead|checkWrite|checkInvoke|hasAdmin|hasOperator", src):
        hit(r, "SCD-02", m.line, m, f"{c.name}.{m.name}() asks for no permission")
    if nia:
        for e in calls(m, "set", "invoke", "add", "remove", "setSlot"):
            if len(e.args) >= 3 and is_null(e.args[-1]) and (in_web(u, c, m, project) or "WebOp" in " ".join(p.type.short for p in m.params)):
                hit(r, "SCD-01", e, m, "null as Context: the rights of the user are not checked")
    for s_ in nodes(m, "Expr"):
        e = s_.e
        if e.k == "Call" and re.match(r"^(write|read)(Async|Blocking|Synchronously|s)?$|^writeTags?$", e.name) and re.search(r"(?i)tag|opc|provider", show(e.target, 80) + short(e)):
            hit(r, "SCD-05", s_, m, show(e))
    if re.search(r"QualifiedValue|BStatusNumeric|BStatusValue|BStatusBoolean", u.source):
        for e in calls(m, "getValue", "getNumeric", "getBoolean"):
            t = kind(e.target) if e.target is not None else ""
            if t in ("QualifiedValue", "BasicQualifiedValue", "BStatusNumeric", "BStatusBoolean", "BStatusValue", "BStatusEnum") and not re.search(r"getQuality\(|isGood\(|getStatus\(|isValid\(|isNull\(|isNotGood", src):
                hit(r, "SCD-05", e, m, "quality or status is not looked at", [dotted(e.target) or ""])
                break
    if re.match(r"(tagChanged|onTagChange\w*|changed|valueChanged|doExecute|execute|onChange|handleTagChange|poll|started|atSteadyState)$", m.name):
        for n in nodes(m, "Call"):
            if is_slow(n):
                hit(r, "SCD-06", n, m, f"{show(n)} in {m.name}()")
                break
    if re.search(r"\bstartup$|^started$|^setup$|^activate$|^install$", m.name):
        for word, back in (("subscribe\\w*", "unsubscribe"), ("add\\w*Listener", "remove\\w*Listener"), ("schedule\\w*", "cancel|shutdown|unschedule|unRegister")):
            e = next((x for x in calls(m) if re.match(rf"^({word})$", x.name)), None)
            if e is not None:
                stop = [x for x in c.methods if x.name in ("shutdown", "stopped", "stop", "deactivate", "uninstall", "dispose") and x.body is not None]
                if not any(re.search(rf"\b\w*({back})", body_text(x)) for x in stop) and not re.search(rf"\.({back})\w*\s*\(", u.source):
                    hit(r, "SCD-09", e, m, f"{show(e)} is never undone")
    for e in calls(m, "readObject", "decodeDocument", "fromXML", "deserialize", "decode"):
        if e.name in ("readObject", "decodeDocument", "fromXML") or e.name == "deserialize" and re.search(r"(?i)xml|serial", show(e.target)):
            if not re.search(r"(?i)signature|verify|setObjectInputFilter|allowTypes|digest", src):
                hit(r, "SCD-10", e, m, show(e))
    for e in calls(m, "setAutoLogin", "setTrial", "setAutoLogonEnabled", "setDemoMode"):
        if e.args and const(e.args[0]) is True:
            hit(r, "SCD-08", e, m, show(e))


def protocols(r, u, c, m, project, heads):
    src = body_text(m)
    if not plant.PROTOCOL.search(heads):
        return
    # OPC UA
    for n in nodes(m, "Name", "Field"):
        t = dotted(n) or ""
        if t in ("SecurityPolicy.None", "SecurityPolicy.NONE", "MessageSecurityMode.None", "SecurityMode.NONE") and not (inside(n, "If") is not None and any(x is n for x in inside(n, "If").cond.walk())) and not (n.up is not None and n.up.k == "Binary"):
            hit(r, "PRT-01", n, m, t)
    for e in news(m, "AnonymousProvider", "AnonymousIdentityValidator", "InsecureCertificateValidator", "AnonymousIdentity") + calls(m, "ACCEPT_ALL"):
        hit(r, "PRT-01", e, m, show(e))
    for e in news(m, "UsernameIdentityValidator"):
        if e.args and const(e.args[0]) is True:
            hit(r, "PRT-01", e, m, "anonymous users are let in too")
    for e in calls(m, "setCertificateValidator"):
        if e.args and (is_null(e.args[0]) or e.args[0].k == "Lambda" or "Insecure" in show(e.args[0])):
            hit(r, "PRT-01", e, m, "every certificate is accepted")
    # brokers
    for e in news(m, "MqttClient", "MqttAsyncClient", "ActiveMQConnectionFactory", "ConnectionFactory", "Jedis", "KafkaProducer", "KafkaConsumer"):
        k = e.type.short
        t = " ".join(str(const(a) or show(a, 60)) for a in e.args)
        near = u.source
        if k.startswith("Mqtt"):
            miss = [w for w, ok in (("TLS", not re.search(r"^(\"?)(tcp|ws|mqtt)://", t) if re.search(r"://", t) else re.search(r"ssl://|mqtts://|wss://|setSocketFactory", near)), ("login", re.search(r"setUserName|setPassword|setSocketFactory|setSSLProperties", near))) if not ok]
        elif k in ("KafkaProducer", "KafkaConsumer"):
            miss = [] if re.search(r"security\.protocol|SECURITY_PROTOCOL", near) and not re.search(r"\"PLAINTEXT\"", near) else ["TLS", "login"]
        elif k == "ConnectionFactory":
            miss = [w for w, ok in (("TLS", re.search(r"useSslProtocol|amqps://", near)), ("login", re.search(r"setUsername|setUri|setPassword", near))) if not ok] if "rabbitmq" in heads else []
        else:
            miss = [w for w, ok in (("TLS", re.search(r"ssl://|rediss://|, true", t + near)), ("login", re.search(r"setPassword|\.auth\(|setUserName", near) or len(e.args) > 2)) if not ok]
        if miss:
            hit(r, "PRT-02", e, m, "without " + " and ".join(miss))
    door = handler(u, c, m, project)
    # answers of devices
    for e in calls(m, "send", "execute", "getResponse", "sendRequest", "processRequest"):
        if plant.MODBUS.search(heads + short(e)) and re.search(r"(?i)modbus|master|transaction|trans\b", show(e.target, 60) + short(e)) and not re.search(r"isException|ExceptionResponse|getExceptionCode|getExceptionMessage|ModbusSlaveException|isError", src):
            if e.name != "execute" or "getResponse" not in src:
                hit(r, "PRT-04", e, m, show(e))
    for s in nodes(m, "Expr"):
        e = s.e
        if e.k == "Call" and re.match(r"^(ReadArea|WriteArea|DBRead|DBWrite|ConnectTo|MBRead|MBWrite|ABRead|EBRead|PlcStop|PlcHotStart|PlcColdStart|operate|directOperate|writeValue|writeValues|writeRequest)$", e.name) and (e.name[0].isupper() or re.search(r"(?i)opc|client|dnp|association", show(e.target, 60) + heads)):
            hit(r, "PRT-04", s, m, f"the result of {show(e)} is not looked at")
    # numbers out of a request
    if door or re.search(r"(?i)slave|server|handler|decode|parse", c.name + m.name):
        for l in nodes(m, "Local", "Assign"):
            for name, x, line in [(v.name, v.init, v.line) for v in l.vars] if l.k == "Local" else [(dotted(l.left), l.right, l.line)]:
                if name and x is not None and re.search(r"(?i)(quantity|count|num(ber)?_?(of_?)?(reg|coil|point)\w*|start_?addr\w*|address|offset|len(gth)?)$", name) and any(n.k == "Call" and re.match(r"^(read(Unsigned)?(Short|Int|Byte)|get(Unsigned)?(Short|Int)|getReference|getWordCount|getBitCount)$", n.name) for n in x.walk()):
                    word = re.escape(name.split(".")[-1])
                    if re.search(rf"new\s+\w+\s*\[[^\]]*\b{word}\b|\[[^\]]*\b{word}\b[^\]]*\]|for\s*\([^)]*\b{word}\b|(get|read|skip|copy|slice|range)\w*\s*\([^)]*\b{word}\b", src) and not re.search(rf"\b{word}\s*(<|>|<=|>=|==)|(<|>|<=|>=)\s*{word}\b(?!\s*;\s*\w+\+\+)|check\w*\([^)]*\b{word}\b|valid\w*\([^)]*\b{word}\b", re.sub(r"for\s*\([^)]*\)", "", src)):
                        hit(r, "PRT-05", line, m, f"{name} is used as it came", [name])
    # two registers in one value
    for e in nodes(m, "Binary"):
        if e.op in ("|", "+") and any(x.k == "Binary" and x.op == "<<" and const(x.right) == 16 for x in (e.left, e.right)):
            hi, lo = (e.left, e.right) if e.left.k == "Binary" and e.left.op == "<<" else (e.right, e.left)
            i = [const(n.i) if n.k == "Index" else const(n.args[0]) if n.args else None for part in (hi, lo) for n in part.walk() if n.k == "Index" or n.k == "Call" and re.match(r"getRegister(Value)?$|getShort$|get$", n.name)]
            if len(i) == 2 and all(isinstance(x, int) for x in i):
                bare = lo.k in ("Index", "Call") and not (lo.k == "Binary") and kind(lo) in ("short", "Short", "")
                if i[0] > i[1] or bare:
                    hit(r, "PRT-06", e, m, ("low word first" if i[0] > i[1] else "") + ("; " if i[0] > i[1] and bare else "") + ("the second word can be negative; & 0xFFFF is missing" if bare else ""))
    # messages that steer
    if door == "message":
        w = writes(m, heads)
        if w:
            if not re.search(r"(?i)valid|check|range|limit|min|max|clamp|allowed|in(Range|Bounds)|<|>", src):
                hit(r, "PRT-07", w[0], m, show(w[0]) if w[0].k == "Call" else w[0].type.short)
            if not re.search(r"(?i)timestamp|sequence|nonce|counter|seq\b|expir|\bage\b|issued|messageId|getId\(", src):
                hit(r, "PRT-08", w[0], m, "neither time nor number of the message is looked at")
    for s in nodes(m, "While", "Do", "For"):
        reads = [n for n in s.body.walk(into_classes=False) if n.k == "Call" and n.name in ("read", "readFully", "receive", "readLine", "readBytes", "take", "poll", "accept", "readUnsignedByte", "readShort")]
        work = [n for n in s.body.walk(into_classes=False) if n.k == "Call" and re.match(r"(?i)(parse|decode|handle|process|dispatch|unmarshal|readValue|fromJson)", n.name)]
        if reads and work and (m.name in ("run", "call", "loop", "listen") or in_thread(project, u, c)[0] & {m.name}) and not any(t.k == "Try" and t.catches and any(x is work[0] for x in t.body.walk()) for t in s.body.walk(into_classes=False)):
            hit(r, "PRT-09", work[0], m, f"an exception in {show(work[0])} ends the loop")


OPPOSITE = [("open", "close"), ("forward", "reverse"), ("up", "down"), ("heat", "cool"), ("fill", "drain"), ("raise", "lower"), ("left", "right"), ("start", "stop"), ("inlet", "outlet"), ("charge", "discharge"), ("extend", "retract"), ("vent", "pressurize")]


def state(e):
    """on, off or None for a call that switches something."""
    if plant.ON.match(e.name) or e.name in ("setState", "setValue", "setOutput", "writeCoil", "writeSingleCoil", "setOn", "setEnabled", "write", "set") and e.args and (const(e.args[-1]) in (True, 1) or show(e.args[-1]) in ("PinState.HIGH", "DigitalState.HIGH")):
        return "on"
    if plant.OFF.match(e.name) or e.name in ("setState", "setValue", "setOutput", "writeCoil", "writeSingleCoil", "setOn", "setEnabled", "write", "set") and e.args and (const(e.args[-1]) in (False, 0) or show(e.args[-1]) in ("PinState.LOW", "DigitalState.LOW")):
        return "off"
    return None


def key_of(e):
    """The output a call switches: its object, and the address when it has one."""
    return (show(e.target, 80) if e.target is not None else "") + "|" + ",".join(show(a, 40) for a in e.args[:-1])


def control(r, u, c, m, project, heads, about):
    src = body_text(m)
    w = writes(m, heads)
    door = handler(u, c, m, project)
    # stays on after an exception
    for a in w:
        if a.k == "Call" and state(a) == "on" and inside(a, "Lambda") is None:
            off = [b for b in w if b.k == "Call" and b.line > a.line and state(b) == "off" and key_of(a) == key_of(b)]
            if off and not any(in_finally(b) or inside_catch(b) for b in off) and any(n.k in ("Call", "New") and a.line < n.line < off[0].line for n in nodes(m, "Call", "New")):
                hit(r, "SAF-01", a, m, f"{show(a)}, switched off at line {off[0].line} only when nothing goes wrong", [dotted(a.target) or ""])
                break
    # decided by a measured value
    for s in nodes(m, "If", "While"):
        out = [e for e in w if any(x is e for x in (s.then if s.k == "If" else s.body).walk()) or s.k == "If" and s.other is not None and any(x is e for x in s.other.walk())]
        if not out:
            continue
        for n in s.cond.walk():
            if n.k == "Binary" and n.op in ("<", ">", "<=", ">="):
                side = next((x for x in (n.left, n.right) if const(x) is None and plant.SENSOR.search(dotted(x) or show(x, 60)) and (kind(x) in ("double", "float", "int", "long", "Double", "Float", ""))), None)
                if side is None:
                    continue
                if kind(side) in ("double", "float", "Double", "Float", "") and not re.search(r"(?i)isNaN|isFinite|isInfinite|quality|isGood|isValid|valid|plausib|inRange|stale|timestamp|status", src):
                    hit(r, "SAF-03", s, m, f"{show(side)} decides about {show(out[0]) if out[0].k == 'Call' else out[0].type.short}", [dotted(side) or ""])
                if s.k == "If" and s.other is not None and len(out) >= 2 and s.cond is n:
                    a = next((e for e in out if any(x is e for x in s.then.walk())), None)
                    b = next((e for e in out if any(x is e for x in s.other.walk())), None)
                    if a is not None and b is not None and a.k == b.k == "Call" and key_of(a) == key_of(b) and {state(a), state(b)} == {"on", "off"} and not re.search(r"(?i)hyst|dead_?band|min_?(on|off)|debounce|last_?(switch|change)|on_?delay|off_?delay|elapsed", u.source):
                        hit(r, "SAF-11", s, m, f"{show(a.target)} switches at the same value in both directions", [dotted(a.target) or ""])
                break
    # old values
    for t in nodes(m, "Try"):
        for k in t.catches:
            if {x.short for x in k.types} & {"IOException", "Exception", "TimeoutException", "ModbusException", "ModbusTransportException", "SocketTimeoutException", "UaException", "MqttException", "InterruptedException", "ExecutionException", "BACnetException", "SerialPortException"}:
                old = next((n for n in k.body.walk() if n.k in ("Return", "Assign") and re.search(r"(?i)\b(this\.)?(last|cached|previous|old|prev)[A-Z_]?\w*", show(n.value if n.k == "Return" else n.right, 80) if (n.value if n.k == "Return" else n.right) is not None else "")), None)
                if old is not None and (plant.SENSOR.search(m.name + src) or about) and not re.search(r"(?i)age|stale|timestamp|quality|maxOld|since", src):
                    hit(r, "SAF-04", old, m, f"after {k.types[0].short} the old value is used, however old it is")
    # watchdog
    for e in calls(m, "feed", "kick", "reset", "refresh", "pet", "stroke", "keepAlive", "heartbeat", "trigger"):
        if re.search(r"(?i)watchdog|wdt|wdog", show(e.target, 60) + short(e)):
            lam = inside(e, "Lambda")
            alone = lam is not None and len(stmts(lam.body) if lam.body.k == "Block" else [1]) == 1 and lam.up is not None and lam.up.k in ("Call", "New")
            if not alone and m.name == "run" and not any(n.k == "Call" and n is not e and n.name not in ("sleep", "isInterrupted", "currentThread", "interrupt") for n in nodes(m, "Call")):
                alone = True
            if alone:
                hit(r, "SAF-05", e, m, f"{show(e)} runs whether the control works or not", [dotted(e.target) or ""])
    # bypass
    for s in nodes(m, "If", "While", "Cond"):
        for n in s.cond.walk():
            nm = dotted(n) if n.k in ("Name", "Field") else n.name if n.k == "Call" and not n.args else None
            if nm and plant.BYPASS.search(nm.split(".")[-1]) and (about or w or plant.SAFETY.search(nm)) and not nm.split(".")[-1].isupper() and not re.search(r"(?i)cache|proxy|layout|serializ|theme|locale|method", nm):
                hit(r, "SAF-06", s, m, nm.split(".")[-1], [nm], once=(m.scope, nm))
                break
    # the control cycle
    for s in nodes(m, "While", "Do", "For"):
        out = [e for e in w if any(x is e for x in s.body.walk())]
        nap = next((n for n in s.body.walk(into_classes=False) if n.k == "Call" and n.name == "sleep" and show(n.target).startswith(("Thread", "TimeUnit"))), None)
        if out and nap is not None and s.k != "For":
            hit(r, "SAF-07", nap, m, f"the cycle of {show(out[0]) if out[0].k == 'Call' else out[0].type.short} is this pause plus everything else")
    for e in calls(m, "gc"):
        if show(e.target) in ("System", "Runtime.getRuntime()") and (about or w):
            hit(r, "SAF-07", e, m, show(e))
    for e in calls(m, "scheduleWithFixedDelay"):
        if about and re.search(r"(?i)control|regulat|pid|cycle|scan", show(e, 300) + m.name + c.name):
            hit(r, "SAF-07", e, m, "with a fixed delay the cycle gets longer with each round")
    # two that must never be on together
    on = [e for e in w if e.k == "Call" and state(e) == "on" and inside(e, "Lambda") is None]
    for i, a in enumerate(on):
        for b in on[i + 1:]:
            na, nb = (dotted(a.target) or show(a.target) if a.target is not None else a.name), (dotted(b.target) or show(b.target) if b.target is not None else b.name)
            ha, hb = plant.words_of(na), plant.words_of(nb)
            pair = next(((x, y) for x, y in OPPOSITE if x in ha and y in hb or y in ha and x in hb), None)
            if pair and set(ha) - set(pair) == set(hb) - set(pair) and inside(a, "If", "Case") is inside(b, "If", "Case") and not any(e.k == "Call" and state(e) == "off" and key_of(e) == key_of(a) and a.line < e.line <= b.line for e in w):
                hit(r, "SAF-10", b, m, f"{na} is still on from line {a.line}", [na, nb])
    # settings
    for e in calls(m, "getProperty", "getOrDefault", "getInteger", "getInt", "getDouble", "getLong", "getBoolean", "getFloat", "orElse", "get"):
        if len(e.args) == (1 if e.name == "orElse" else 2) and const(e.args[-1]) is not None and const(e.args[-1]) != "":
            nm = str(const(e.args[0])) if e.name != "orElse" and isinstance(const(e.args[0]), str) else show(e.target, 60)
            if (plant.SAFETY.search(nm) or re.search(r"(?i)limit|max|min|setpoint|threshold|timeout|trip|interlock|enable|deadband", nm) and (plant.EQUIPMENT.search(nm) or plant.SENSOR.search(nm))) and short(e) not in ("List", "Request"):
                hit(r, "SAF-12", e, m, f"{nm} falls back to {const(e.args[-1])!r}")
    for t in nodes(m, "Try"):
        for k in t.catches:
            for n in k.body.walk():
                if n.k == "Assign" and const(n.right) is not None and not is_null(n.right) and re.search(r"(?i)limit|max|min|setpoint|threshold|trip|interlock|enable", dotted(n.left) or "") and (about or plant.SENSOR.search(dotted(n.left)) or plant.EQUIPMENT.search(dotted(n.left))):
                    hit(r, "SAF-12", n, m, f"{dotted(n.left)} becomes {const(n.right)!r} when the setting cannot be read", [dotted(n.left)])
    # who sends it, and who writes it down
    if door and w and not project.guarded:
        if not GUARDS.search(src) and not annos(m).keys() & {"PreAuthorize", "Secured", "RolesAllowed"} and not annos(c).keys() & {"PreAuthorize", "Secured", "RolesAllowed"} and door != "message":
            hit(r, "AND-07" if door == "intent" else "SAF-13", w[0], m, f"{show(w[0]) if w[0].k == 'Call' else w[0].type.short} from a {door}{' request' if door == 'web' else ''}")
    screen = m.name in ("actionPerformed", "onClick", "handle") or any(x.k == "Lambda" and x.up is not None and x.up.k == "Call" and re.match(r"(setOnAction|addActionListener|setOnClickListener)", x.up.name) for e in w for x in ups(e))
    if w and (door or screen or plant.BYPASS.search(m.name)) and not LOGS.search(src):
        hit(r, "SAF-14", w[0], m, f"{show(w[0]) if w[0].k == 'Call' else w[0].type.short} leaves no record")


def units(r, u, c, m, project):
    def differ(a, b):
        x, y = plant.unit_of(a), plant.unit_of(b)
        return x and y and x[0] == y[0] and x[1] != y[1] and (x[2], y[2])

    for s in nodes(m, "Local", "Assign", "Binary"):
        if s.k == "Local":
            pairs = [(v.name, v.init, v.line) for v in s.vars if v.init is not None]
        elif s.k == "Assign":
            pairs = [(dotted(s.left), s.right, s.line)]
        else:
            pairs = [(dotted(s.left) or (s.left.name if s.left.k == "Call" else None), s.right, s.line)] if s.op in ("+", "-", "<", ">", "<=", ">=", "==") else []
        for a, x, line in pairs:
            b = dotted(x) if x.k in ("Name", "Field") else x.name if x.k == "Call" and not x.args else None
            d = a and b and differ(a, b)
            if d:
                hit(r, "SAF-08", line, m, f"{a.split('.')[-1]} is in {d[0]}, {b.split('.')[-1]} in {d[1]}", [a, b])
    for e in nodes(m, "Call", "New"):
        g = getattr(e, "goes", None)
        if g is None and e.k == "New":
            k = project.look(e.type.name, u)
            g = next((x for x in k.methods if x.name == "<init>" and len(x.params) == len(e.args)), None) if k is not None else None
        if g is not None and len(g.params) == len(e.args):
            for p, a in zip(g.params, e.args):
                b = dotted(a) if a.k in ("Name", "Field") else a.name if a.k == "Call" and not a.args else None
                d = b and differ(p.name, b)
                if d:
                    hit(r, "SAF-08", e, m, f"{g.name if g.name != '<init>' else g.cls.name} takes {p.name}, and gets {b.split('.')[-1]}", [b])
        if e.k == "Call" and e.name == "sleep" and show(e.target) == "Thread" and e.args and e.args[0].k in ("Name", "Field"):
            x = plant.unit_of(dotted(e.args[0]) or "")
            if x and x[0] == "time" and x[1] != sorted(plant.ALIKE[0])[0]:
                hit(r, "SAF-08", e, m, f"sleep() takes milliseconds, and gets {dotted(e.args[0])}", [dotted(e.args[0])])


def embedded(r, u, c, m, project, heads):
    src = body_text(m)
    s = supers(project, u, c)
    for e in calls(m, "registerServlet", "registerResources", "registerFilter"):
        if short(e) == "HttpService" and e.args and is_null(e.args[-1]):
            hit(r, "EMB-02", e, m, "no HttpContext, so nobody asks for a login")
    for e in calls(m, "installBundle", "update"):
        if e.name == "installBundle" or short(e) == "Bundle":
            t = " ".join(str(const(a) or "") for a in e.args)
            if not re.search(r"(?i)signature|verify|checksum|digest|SignedContent|sha", src):
                hit(r, "EMB-04", e, m, show(e) + (" over http" if "http://" in t else ""))
    if s & {"BundleActivator"} and m.name == "start" or "Activate" in annos(m):
        e = next((x for x in calls(m) if re.match(r"(registerService|addServiceListener|addBundleListener|schedule\w*|start|submit|open|subscribe|addListener)$", x.name)), None)
        stop = next((x for x in c.methods if x.name == "stop" or "Deactivate" in annos(x)), None)
        auto = e is not None and e.name in ("registerService", "addServiceListener", "addBundleListener")
        if e is not None and not auto and (stop is None or stop.body is None or not calls(stop)):
            hit(r, "EMB-03", e, m, f"{show(e)} is never undone")
    for e in calls(m, "getService"):
        if short(e) == "BundleContext" or "ontext" in show(e.target):
            name = next((dotted(a.left) for a in nodes(m, "Assign") if any(x is e for x in a.right.walk())), None)
            f = c.field((name or "").split(".")[-1])
            if f is not None and not re.search(r"ServiceTracker|ungetService|ServiceListener", u.source):
                hit(r, "EMB-05", e, m, f"{f.name} is kept, and nobody hears when the service goes", [f.name])
    # Java ME
    for e in calls(m, "openRecordStore", "addRecord", "setRecord", "open", "registerConnection"):
        k = short(e) or show(e.target)
        if k == "RecordStore" and e.name == "openRecordStore" and "AUTHMODE_ANY" in show(e, 200):
            hit(r, "EMB-06", e, m, "every other program may read it")
        elif k == "RecordStore" and e.name in ("addRecord", "setRecord") and re.search(r"(?i)passw|key|token|pin|secret", show(e, 200) + src) and not re.search(r"(?i)cipher|encrypt", src):
            hit(r, "EMB-06", e, m, "kept without encryption")
        elif k == "Connector" and e.args and re.match(r"(?i)(comm|sms|http|socket|datagram|btspp):", str(const(e.args[0]) or "")) and not re.match(r"(?i)btspp:.*(encrypt|authenticate)=true", str(const(e.args[0]))):
            hit(r, "EMB-06", e, m, str(const(e.args[0]))[:40])
        elif k == "PushRegistry" and len(e.args) == 3 and const(e.args[2]) in ("*", None):
            hit(r, "EMB-06", e, m, "every sender can start the program")
    # Java Card
    if "javacard" in heads:
        for e in calls(m, "arrayCompare", "arrayFill"):
            if e.name == "arrayCompare" and re.search(r"(?i)pin|passw|code|secret", show(e, 200)):
                hit(r, "EMB-07", e, m, "compared by hand; the tries are not counted before the check")
        for e in calls(m, "check"):
            if short(e) in ("OwnerPIN", "PIN") and e.up is not None and e.up.k == "Expr":
                hit(r, "EMB-07", e, m, "the result of check() is not used")
        for e in calls(m, "update", "resetAndUnblock"):
            if short(e) == "OwnerPIN" and not re.search(r"isValidated\s*\(", src) and m.name not in ("<init>", "install"):
                hit(r, "EMB-07", e, m, f"{show(e)} without isValidated()")
        if m.name not in ("<init>", "install", "register") and (s & {"Applet"} or any(p.type.short == "APDU" for p in m.params)):
            for e in nodes(m, "New", "NewArray") + calls(m, "makeTransientByteArray", "makeTransientShortArray", "buildKey"):
                hit(r, "EMB-08", e, m, show(e))
                break
    # real-time Java
    if "javax.realtime" in heads and s & {"NoHeapRealtimeThread", "RealtimeThread", "AsyncEventHandler"} and m.name in ("run", "handleAsyncEvent"):
        x = next((n for n in nodes(m, "New", "NewArray")), None) or next(iter(nodes(m, "Sync")), None)
        if x is not None and "enter" not in src:
            hit(r, "EMB-09", x, m, "makes objects on the heap in the cycle" if x.k != "Sync" else "waits for a lock that an ordinary thread can hold")
        for st in nodes(m, "Expr"):
            if st.e.k == "Call" and st.e.name == "waitForNextPeriod":
                hit(r, "EMB-09", st, m, "a missed deadline is not noticed")
    if handler(u, c, m, project):
        for e in writes(m, heads):
            if e.k == "Call" and re.search(r"(?i)gpio|pin|serial|i2c|spi|pwm", show(e.target, 60) + short(e)) and not GUARDS.search(src):
                hit(r, "EMB-10", e, m, show(e))
                break


def android(r, u, c, m, project):
    src = body_text(m)
    for e in calls(m, "sendBroadcast", "sendOrderedBroadcast", "sendStickyBroadcast", "startService", "startActivity"):
        if not e.args:
            continue
        x = origin(e.args[0], m, c)
        name = dotted(e.args[0]) or ""
        implicit = x is not None and x.k == "New" and x.type.short == "Intent" and (len(x.args) == 0 or kind(x.args[0]) == "String") and not re.search(rf"\b{re.escape(name)}\s*\.\s*(setPackage|setClass|setComponent|setClassName)\s*\(" if name else r"$^", src)
        if implicit and (e.name.startswith("send") and (len(e.args) == 1 or is_null(e.args[1])) or e.name == "startService") and ("putExtra" in src or e.name != "startActivity"):
            hit(r, "AND-02", e, m, "every app can receive it", [name])
    for e in calls(m, "setJavaScriptEnabled", "addJavascriptInterface", "setAllowFileAccessFromFileURLs", "setAllowUniversalAccessFromFileURLs", "setAllowFileAccess", "loadUrl", "loadDataWithBaseURL", "setMixedContentMode"):
        t = show(e, 200)
        if e.name.startswith("set") and e.args and const(e.args[0]) is True or e.name == "addJavascriptInterface" or e.name == "loadUrl" and taint(e.args[0]) or "MIXED_CONTENT_ALWAYS_ALLOW" in t:
            hit(r, "AND-03", e, m, t)
    for n in nodes(m, "Name", "Field"):
        if n.name in ("MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE"):
            hit(r, "AND-04", n, m, n.name)
    for e in calls(m, "putString", "putStringSet"):
        k = str(const(e.args[0]) or show(e.args[0])) if e.args else ""
        if (secret_name(k) or len(e.args) > 1 and secret_name(dotted(e.args[1]) or "")) and "EncryptedSharedPreferences" not in u.source and not re.search(r"(?i)encrypt|cipher|keystore", src):
            hit(r, "AND-08", e, m, k)
    for e in calls(m, "getExternalStorageDirectory", "getExternalFilesDir", "getExternalCacheDir"):
        if re.search(r"(?i)passw|token|secret|credential|private_?key", src):
            hit(r, "AND-08", e, m, "on storage other apps can read")
    for e in calls(m, "getActivity", "getBroadcast", "getService", "getForegroundService"):
        if show(e.target) == "PendingIntent" and not re.search(r"FLAG_IMMUTABLE", show(e, 400)):
            hit(r, "AND-09", e, m, show(e))
    if re.search(r"getIntent\(\)\s*\.\s*getData|intent\.getData\(\)|getDataString\(\)", src) and "ACTION_VIEW" in u.source + "ACTION_VIEW":
        act = next((e for e in nodes(m, "Call") if re.match(r"(?i)^(delete|remove|send|pay|transfer|execute|open|start|stop|set|write|unlock|reset|approve)\w*", e.name) and e.name not in ("setContentView", "startActivity", "setText", "openRawResource", "setTitle", "setSupportActionBar", "setOnClickListener") and any(taint(a) for a in e.args)), None)
        if act is not None and not re.search(r"AlertDialog|showDialog|confirm|BiometricPrompt", src):
            hit(r, "AND-10", act, m, show(act))


SHOWS = re.compile(r"^(setText|setValue|setEnabled|setVisible|setIcon|setForeground|setBackground|addRow|removeRow|setModel|append|revalidate|repaint|setSelected|setTitle|add|setValueAt|setString|setMaximum|setItems|setDisable|setImage|setStyle)$")
WIDGET = re.compile(r"^(J[A-Z]\w+|DefaultTableModel|DefaultListModel|Label|Button|TextField|TextArea|TableView|ListView|ProgressBar|Slider|CheckBox|Text|ImageView|LineChart|TextView|EditText)$")


def field_type(e, m, c):
    n = dotted(e) if e is not None else None
    if not n:
        return ""
    f = c.field(n.split(".")[-1])
    if f is None and c.outer is not None:
        f = c.outer.field(n.split(".")[-1])
    return f.type.short if f is not None else kind(e)


def screens(r, u, c, m, project):
    src = body_text(m)
    names, blocks = in_thread(project, u, c)
    swing = "javax.swing" in u.source
    fx = "javafx" in u.source
    if swing or fx:
        places = [m.body] if m.name in names and "SwingWorker" not in supers(project, u, c) or m.name == "doInBackground" else []
        places += [b for b in blocks if b.home is m and not (b.up is not None and b.up.k == "Call" and b.up.name in ("invokeLater", "runLater", "invokeAndWait"))]
        for p in places:
            for n in p.walk(into_classes=False):
                if n.k == "Call" and SHOWS.match(n.name) and WIDGET.match(field_type(n.target, m, c)) and not any(x.k == "Call" and x.name in ("invokeLater", "runLater", "invokeAndWait") for x in ups(n)) and not (n.name == "append" and False) and n.name != "repaint":
                    hit(r, "GUI-01", n, m, f"{show(n)} in a thread of its own", [dotted(n.target) or ""])
                    break
    on_screen = [m.body] if m.name in ("actionPerformed", "onClick", "mouseClicked", "stateChanged", "itemStateChanged", "valueChanged", "handle") else []
    on_screen += [x.body for x in nodes(m, "Lambda") if x.up is not None and x.up.k == "Call" and re.match(r"(addActionListener|setOnAction|setOnClickListener|addChangeListener|addItemListener|setOnMouseClicked|invokeLater|runLater)$", x.up.name)]
    for b in on_screen:
        n = next((x for x in b.walk(into_classes=False) if x.k == "Call" and (is_slow(x) or x.name in ("openStream", "openConnection", "readRegisters", "readInputRegisters", "executeBatch")) and not any(y.k == "Lambda" and y.up is not None and y.up.k in ("Call", "New") and (getattr(y.up, "name", "") in ("submit", "execute", "runAsync", "supplyAsync") or y.up.k == "New") for y in ups(x) if y.line >= b.line)), None)
        if n is not None and not re.search(r"SwingWorker|AsyncTask", show(b, 10) + src if b is m.body else ""):
            hit(r, "GUI-02", n, m, show(n))
    for l in nodes(m, "Local"):
        for v in l.vars:
            if v.type.short in ("JTextField", "TextField", "EditText") and re.search(r"(?i)passw|pwd|\bpin\b|kennwort", v.name):
                hit(r, "GUI-03", v.line, m, f"{v.name} is a {v.type.short}", [v.name])
    for e in calls(m, "setText", "setToolTipText", "loadContent", "showMessageDialog", "loadData", "setTitle") + news(m, "JLabel", "JToolTip"):
        for a in e.args:
            t = taint(a)
            if t and kind(a) in ("String", "") and not (getattr(a, "v", None) is not None and a.v.clean & {"html", "num", "checked"}):
                k = e.type.short if e.k == "New" else field_type(e.target, m, c) or short(e)
                html = "<html>" in src or k in ("JEditorPane", "JTextPane", "WebEngine", "WebView") or e.k == "Call" and e.name in ("loadContent", "setToolTipText", "loadData")
                if k in ("JLabel", "JButton", "JToolTip", "JEditorPane", "JTextPane", "WebEngine", "WebView", "JOptionPane", "JCheckBox") or html:
                    if "html.disable" not in u.source:
                        hit(r, "GUI-04", e, m, show(e), [dotted(a) or ""])
                break
    if swing or fx or "android.widget" in u.source:
        for t in nodes(m, "Try"):
            shows = [n for n in t.body.walk() if n.k == "Call" and SHOWS.match(n.name) and WIDGET.match(field_type(n.target, m, c))]
            acts = writes(m, getattr(c, "heads", ""))
            acts = [e for e in acts if any(x is e for x in t.body.walk())]
            for k in t.catches:
                if (shows and any(n.k == "Call" and re.match(r"(read|get|query|receive|fetch|poll)", n.name) and n not in shows for n in t.body.walk()) or acts) and not any(n.k == "Throw" or n.k == "Call" and (SHOWS.match(n.name) or re.search(r"(?i)show|dialog|alert|notify|toast|status|message(?!$)|invokeLater|runLater", n.name)) for n in k.body.walk()):
                    hit(r, "GUI-05", k, m, "the operator does not hear that it failed" if acts else "the old value stays on the screen")
                    break


def klass(r, u, c, project, heads):
    for f in c.fields:
        if f.type.short in ("JTextField", "TextField", "EditText") and re.search(r"(?i)passw|pwd|(?<![a-z])pin(?![a-z])|kennwort", f.name):
            r.hit("JAVA-GUI-03", f.line, None, f"{f.name} is a {f.type.short}", [f.name])
    ms = [m for m in c.methods if m.body is not None]
    starts = [m for m in ms if m.name in ("main", "run", "start", "loop", "control", "execute")]
    on = [(m, e) for m in ms for e in writes(m, heads) if e.k == "Call" and state(e) == "on"]
    if on and starts and any(m.name in ("main", "run") for m in starts) and not re.search(r"addShutdownHook|PreDestroy|setShutdownOptions|DisposableBean|contextDestroyed|safeState|SafeState|failSafe|fail_safe|shutdown\s*\(|stopped\s*\(", u.source) and not any(state(e) == "off" and in_finally(e) for m in ms for e in writes(m, heads) if e.k == "Call"):
        m, e = on[0]
        hit(r, "SAF-09", e, m, f"nothing switches {show(e.target) if e.target is not None else e.name} off when the program ends", [dotted(e.target) or "" if e.target is not None else ""])


def flow_call(self, eng, e, d):
    """Values from outside that end at equipment. Called by the engine for each call, with what is known about the values."""
    name, args = d.get("name") or "", d["args"]
    if not args or not any(a.taint for a in args) and name not in ("make", "resolve"):
        return
    u = eng.u
    heads = getattr(u, "heads_", None)
    if heads is None:
        heads = u.heads_ = " ".join(i[0] for i in u.imports) + " " + (u.package or "")
    target = show(e.target, 60) if e.k == "Call" and e.target is not None else ""
    outside = lambda a: any(w in t for t in a.taint for w in ("web", "message", "network", "intent", "serial", "file", "keyboard", "command", "database", "script"))
    open_ = lambda a: outside(a) and not (a.hi and a.lo) and "checked" not in a.clean and a.short not in ("boolean", "Boolean")
    new = e.k == "New"
    if not plant.is_write(name, d["short"], target, heads, new=new) and not (e.k == "Call" and equipment_call(e)):
        if plant.SCADA.search(heads) and any(outside(a) for a in args) and (name in ("runCode", "compileFunction", "runFunction", "evaluate", "eval", "parseExpression", "createExpression") or name == "make" and target in ("BOrd", "BFormat") or name in ("compile",) and "cript" in target):
            i = next(i for i, a in enumerate(args) if outside(a))
            self.hit(eng, "SCD-07", e, show(e), [dotted(e.args[i]) or ""], args[i])
        return
    numbers = {"int", "long", "double", "float", "short", "byte", "Double", "Integer", "Float", "Long", "Object", "Number", "String", ""}
    bad = [i for i, a in enumerate(args) if open_(a) and a.short in numbers]
    if not bad:
        return
    i = bad[-1]
    names = [dotted(e.args[i]) or ""]
    what = show(e) if e.k == "Call" else e.type.short
    if len(args) > 1 and bad[0] < len(args) - 1:
        self.hit(eng, "PRT-03", e, f"{what}: the address comes from outside", [dotted(e.args[bad[0]]) or ""], args[bad[0]])
        if bad[-1] == bad[0]:
            return
    self.hit(eng, "SCD-04" if plant.SCADA.search(heads) else "SAF-02", e, what, names, args[i])
