"""Checks for plants: SCADA and HMI code, industrial and IoT protocols, control behavior, operator screens, and small devices."""
import re

from cslook import annos, body_text, calls, code_of, const, home, inside, is_null, kind, news, nodes, ups
from csmodel import PRIMITIVE, dotted, show
from flow import INTS

PLANT = re.compile(r"Opc\.Ua|OpcLabs|OPCAutomation|OpcRcw|Opc\.Da|TitaniumAS|S7\.Net|Sharp7|Snap7|S7netplus|NModbus|EasyModbus|FluentModbus|Modbus|TwinCAT|libplctag|EthernetIP|EEIP|Sres\.Net|MQTTnet|uPLibrary|M2Mqtt|BACnet|System\.IO\.BACnet|KNX|Knx\.|Lextm\.SharpSnmpLib|SnmpSharpNet|IEC61850|Dnp3|"
                   r"Siemens\.(Engineering|Simatic)|FTOptix|UAManagedCore|RockwellSoftware|RSLinx|ArchestrA|Wonderware|aaGr|OSIsoft|AFSDK|COPA-?DATA|zenOn|Citect|Intouch|iFix|Iconics|Eplc|Iec61131|System\.Iec61131|HslCommunication|MelsecNet|Omron|FinsNet|Fanuc|Focas|System\.Device\.Gpio|nanoFramework|SerialPort|CoDeSys|Beckhoff|PlcTag|InfluxDB|Historian", re.I)
WRITE = re.compile(r"^(Write\w*|DBWrite|MBWrite|EBWrite|ABWrite|WriteArea|WriteMultiVars|Set(Tag|Point|Value|Output|Bool\w*|Real|Int|Float\w*|Int\w*|Coil|Register|PLC\w*)\w*|Force\w*|Send(Command|Setpoint)\w*|PlcHotStart|PlcColdStart|PlcStop|CallMethod\w*|Publish\w*|TriggerAction)$")
READ = re.compile(r"^(Read(Async|Value\w*|Node\w*|Tag\w*|Item\w*|Any\w*|Symbol\w*|Var\w*|\w*Registers?\w*|Coils?\w*|Inputs?\w*|Bytes?|Class|Struct|MultiVars|Real|Int|Float|Bool|Area)?|DBRead|MBRead|EBRead|ABRead|ReadArea|Get(Tag|Value|Real|Int|Float|Bool)\w*)$")
EQUIP = re.compile(r"(?i)\b(plc|s7|client|master|modbus|ads|tag|opc|session|device|controller|drive|bus|rtu|valve|pump|motor|relay|station|gateway|mqtt|broker|point|node|gpio)\w*")
SAFETY = re.compile(r"(?i)(sis\b|safety_?(plc|system|controller|relay|instrumented)|safetyplc|\bf_?cpu|esd\b|trip_?(limit|set|point|bypass)|bypass|override_?(trip|interlock)|force_?(trip|safety)|interlock_?(bypass|off|disable|override)|inhibit_?trip|safety_?(limit|bypass|override|disable))")
MOVES = re.compile(r"(?i)(start|stop|open|close|run|reset|trip|jog|enable|disable|dump|drain|move|raise|lower|shutdown|setpoint|speed|valve|pump|motor|heater|breaker)")


def plant_code(u):
    """Does this file talk to a plant?"""
    if getattr(u, "plant", None) is None:
        u.plant = bool(PLANT.search("\n".join(u.source.split("\n")[:80])) or PLANT.search(" ".join(x[0] for x in u.imports))) or bool(re.search(r"\b(S7Client|Plc|IModbusMaster|ModbusMaster|ModbusClient|TcAdsClient|AdsClient|MqttClient|IMqttClient|OpcClient|GpioController|SerialPort)\b", code_of(u)))
    return u.plant


def run(r, u, project):
    plant = plant_code(u)
    for c in u.all_types:
        c.plant = plant or bool(re.search(r"(?i)plc|scada|modbus|setpoint|\bopc|actuator|interlock|turbine|boiler|reactor", home(c)[:20000]))
        klass(r, u, c, project)
        for m in c.methods:
            if m.body is not None:
                src = body_text(m)
                if c.plant:
                    scada(r, u, c, m, project, src)
                    protocols(r, u, c, m, project, src)
                    control(r, u, c, m, project, src)
                units(r, u, c, m)
                screens(r, u, c, m, project, src)
                embedded(r, u, c, m, project, src)


def hit(r, rule, node, m, note="", names=(), once=None):
    r.hit("CS-" + rule, node if isinstance(node, int) else getattr(node, "at", None) or node.line, m, note, names, once=once)


def equipment(e, what=WRITE):
    """Does this call go to a controller, device or tag?"""
    if e.k != "Call" or not what.match(e.name) or e.target is None:
        return False
    t, k = show(e.target, 200), kind(e.target)
    if re.search(r"(?i)stream|console|file|writer|reader|log|trace|debug|builder|marshal|bitconverter|response|request|xml|json|registry|buffer|encoding|document|volatile|dictionary|list|cache|configuration", k + " " + t) and not re.search(r"(?i)plc|modbus|s7|opc|tag|ads", t):
        return False
    return bool(EQUIP.search(t) or re.search(r"(?i)plc|modbus|s7client|ads|session|tag|opc|mqtt|gpio|client", k))


def writes(m):
    got = getattr(m, "plant_writes", None)
    if got is None:
        got = m.plant_writes = [e for e in nodes(m, "Call") if equipment(e)] + [s for s in nodes(m, "Assign") if s.op == "=" and s.left.k == "Field" and re.search(r"(?i)tag|plc|variable|node", show(s.left.target)) and s.left.name in ("Value", "RemoteValue")]
    return got


def handler(m):
    """Is this called by a person or from outside?"""
    return getattr(m, "web", "") == "web request" or len(m.params) == 2 and m.params[1].type.short.endswith("EventArgs") or any(a.short in ("RelayCommand", "ExportMethod") for a in m.annos) or re.search(r"(_Click|_Pressed|Command|OnClick)$", m.name)


def scada(r, u, c, m, project, src):
    ws = writes(m)
    who = r"(?i)IsInRole|HasClaim|Authorize|permission|HasRight|CheckAccess|CanWrite|CurrentUser|Session\.User|AccessLevel|UserLevel|operatorRight|IsAllowed|Unauthorized|Forbid"
    record = r"(?i)audit|journal|event_?log|record\w*\(|history|log\w*\.|_log|Logger|operator_?log|LogChange|changelog|trace"
    if ws and handler(m) and m.outer is None:
        have = {a.short for a in m.annos} | {a.short for p in c.parts for a in p.annos}
        if not re.search(who, src) and not any(re.search(r"(?i)authori[sz]e|permission|role", a) for a in have) and not project.guarded:
            hit(r, "SCD-01", ws[0], m, show(ws[0]))
        if not re.search(record, src):
            hit(r, "SCD-04", ws[0], m, show(ws[0]), once=("no record", m.name))
        if re.search(r"(?i)auto_?login|shared_?(user|login)|\b\w*(log_?(in|on)|user(_?name)?)\w*\s*(=|\()\s*\"(operator|guest|user|admin)\"", src):
            hit(r, "ACC-14", ws[0], m, "a shared login")
    # quality and age of a value
    for e in nodes(m, "Call"):
        if equipment(e, READ) and re.search(r"(?i)opc|session|node|tag|datavalue", show(e.target, 200) + kind(e.target)) and not re.search(r"(?i)StatusCode|Quality|IsGood|IsBad|SourceTimestamp|GetStatus|IsNotBad", src):
            used = [x for x in ups(e) if x.k in ("Binary", "If", "Return", "Call", "Local", "Assign", "Field", "Cast")]
            if used and re.search(r"Opc\.Ua|OpcLabs|Opc\.Da|FTOptix|libplctag|ArchestrA|OSIsoft", u.source):
                hit(r, "SCD-03" if "libplctag" not in u.source else "PRT-10", e, m, show(e), once=("quality", m.name))
    for n in nodes(m, "Assign", "Call"):
        text = show(n, 300)
        if n.k == "Assign" and const(n.right) in (False, 0) and re.search(r"(?i)alarm\w*(\.|_)?(enabled|active|visible)|alarmsenabled|horn", show(n.left)) or n.k == "Call" and re.match(r"(?i)(disable|suppress|shelve|inhibit|mute|hide)\w*alarm|acknowledge(all)?(alarms?)?$|ackall", n.name):
            if not re.search(r"(?i)reason|expires|until|operator|user\b", src + " ".join(p.name for p in m.params)):
                hit(r, "SCD-06", n, m, text[:80])
    for e in nodes(m, "Call"):
        if e.name in ("TryAdd", "TryWrite", "TryEnqueue", "Dequeue", "TryDequeue", "Clear") and re.search(r"(?i)alarm|event", show(e.target)):
            up = e.up
            if up is not None and up.k == "Expr" and e.name in ("TryAdd", "TryWrite", "TryEnqueue") or e.name in ("Dequeue", "TryDequeue", "Clear") and inside(e, "If", "While") is not None and re.search(r"(?i)count\s*[>=]+", show(inside(e, "If", "While").cond, 200)) and not re.search(r"(?i)send|publish|write|store|save|log|report", src):
                hit(r, "SCD-05", e, m, show(e))
    for e in nodes(m, "Field"):
        if e.name == "Now" and show(e.target).split(".")[-1] == "DateTime" and re.search(r"(?i)histor|archive|insert|store|sample|logvalue|record|influx|timescale|trend", m.name + c.name + " ".join(show(x, 100) for x in list(ups(e))[:4] if x.k in ("Call", "Assign", "New"))) and not re.search(r"(?i)file ?name|label|display", " ".join(show(x, 100) for x in list(ups(e))[:3] if x.k in ("Call", "Assign"))):
            hit(r, "SCD-07", e, m, show(e))
    if re.search(r"Siemens\.Engineering|TiaPortal|RockwellSoftware|LogixProject|EnvDTE.*TwinCAT|ITcSysManager|_zenOn", u.source) and not re.search(r"(?i)confirm|MessageBox|approve|dialog|AskUser|ReadLine|prompt", src):
        for e in nodes(m, "Call"):
            if re.match(r"^(Download\w*|Load|GoOnline|ActivateConfiguration|StartRestartTwinCAT|Import|SetTagValue\w*|ChangeController\w*|Save|Compile0)$", e.name) and re.search(r"(?i)download|online|activate|restart|change|import|settag", e.name):
                hit(r, "SCD-08", e, m, show(e), once=("engineering", m.name))
    for e in nodes(m, "Call", "New"):
        if e.k == "Call" and re.match(r"(RunScript|ExecuteScript|LoadScript|ExecuteMacro|RunMacro|EvaluateAsync|RunAsync)$", e.name) and any(re.search(r"File\.ReadAll|\.txt\"|\.csx|\.vbs|\.js\"|path|share", show(a, 200)) for a in e.args):
            hit(r, "SCD-09", e, m, show(e))
    for e in nodes(m, "Call"):
        if e.name in ("Enqueue", "Add") and re.search(r"(?i)command|write|setpoint|pending", show(e.target)) and re.search(r"(?i)!\s*\w*\.?(is)?connected|offline|disconnected", " ".join(show(x.cond, 200) for x in ups(e) if x.k == "If")) and not re.search(r"(?i)expire|timestamp|age|UtcNow|maxage|valid", home(c)):
            hit(r, "SCD-10", e, m, show(e))


def protocols(r, u, c, m, project, src):
    for n in nodes(m, "Field"):
        s = show(n)
        if s.endswith("MessageSecurityMode.None") and not (n.up is not None and (n.up.k == "Binary" and n.up.op in ("==", "!=", "??") or n.up.k in ("InstanceOf", "Pattern"))):
            hit(r, "PRT-01", n, m, s)
        elif s.endswith("SecurityPolicies.None") and not (n.up is not None and (n.up.k == "Binary" and n.up.op in ("==", "!=", "??") or n.up.k == "Call" and n.up.name in ("Equals", "Compare", "Contains", "IsNullOrEmpty") or n.up.k in ("InstanceOf", "Pattern"))):
            hit(r, "PRT-01", n, m, s)
        elif re.search(r"SecurityPolicies\.(Basic128Rsa15|Basic256)$", s) and not (n.up is not None and n.up.k == "Binary" and n.up.op in ("==", "!=")):
            hit(r, "PRT-03", n, m, s)
        elif s.endswith("UserTokenType.Anonymous") and not (n.up is not None and n.up.k == "Binary"):
            hit(r, "PRT-01", n, m, s)
    for e in news(m, "UserIdentity", "AnonymousIdentityToken"):
        if (e.type.short == "AnonymousIdentityToken" or not e.args) and "Opc.Ua" in u.source and not (e.up is not None and e.up.k == "Binary" and e.up.op == "??"):
            hit(r, "PRT-01", e, m, "anonymous login")
    for s in nodes(m, "Assign"):
        name = s.left.name if s.left.k in ("Name", "Field") else ""
        if name in ("AutoAcceptUntrustedCertificates",) and const(s.right) is True:
            hit(r, "PRT-02", s, m, show(s))
        elif name == "Accept" and const(s.right) is True and re.search(r"(?i)certificate", m.name + " ".join(str(p.type) for p in m.params) + show(inside(s, "Lambda"), 200) + "\n".join(u.lines[max(0, s.line - 4):s.line])) and inside(s, "If") is None:
            hit(r, "PRT-02", s, m, show(s))
    for e in nodes(m, "Call"):
        if e.name in ("Write", "WriteAsync", "Call") and re.search(r"(?i)session", show(e.target) + kind(e.target)) and "Opc.Ua" in u.source and not re.search(r"(?i)StatusCode|results|IsBad|IsGood|ValidateResponse", re.sub(r"out\s+\w+\s*(\w+)", "", src)):
            hit(r, "PRT-04", e, m, show(e))
        if equipment(e) and re.search(r"(?i)S7|Sharp7|Snap7|Modbus|TwinCAT|\bAds|libplctag|HslCommunication|Fins|Melsec|EthernetIP", " ".join(x[0] for x in u.imports) + kind(e.target)) and not re.search(r"(?i)Opc|Session", kind(e.target)):
            hit(r, "PRT-05", e, m, show(e), once=("no login", c.full))
        if e.name.startswith(("ReadHoldingRegisters", "ReadInputRegisters", "ReadCoils", "WriteSingleRegister", "WriteMultipleRegisters", "WriteSingleCoil", "ReadInputs")):
            a = next((a for a in e.args if isinstance(const(a), int) and (40001 <= const(a) <= 49999 or 30001 <= const(a) <= 39999)), None)
            if a is not None:
                hit(r, "PRT-06", e, m, f"{show(e)}: {const(a)} is the number in the manual, and the protocol counts from 0")
        if e.name in ("Subscribe", "SubscribeAsync", "WithTopic", "WithTopicFilter") and any(const(x) in ("#", "+/#", "/#") for a in e.args for x in a.walk() if x.k == "Lit"):
            hit(r, "PRT-08", e, m, show(e))
        if e.name == "WithTcpServer" and not re.search(r"With(Tls|TlsOptions)\(|UseTls\s*=\s*true", src):
            hit(r, "PRT-07", e, m, "without TLS")
        elif e.name == "WithTcpServer" and not re.search(r"WithCredentials|WithClientCertificates|ClientCertificates", src):
            hit(r, "PRT-07", e, m, "without a login")
    for e in news(m, "MqttClient"):
        if not re.search(r"(?i)true|ssl|tls|cert", " ".join(show(a, 200) for a in e.args)) and re.search(r"M2Mqtt|uPLibrary", u.source):
            hit(r, "PRT-07", e, m, show(e))
    for s in nodes(m, "Expr"):
        e = s.e
        if e.k == "Call" and (re.search(r"S7Client|Sharp7|Snap7", kind(e.target) + " ".join(x[0] for x in u.imports)) and re.match(r"(DB|MB|EB|AB|CT|TM)(Read|Write)|ReadArea|WriteArea|ConnectTo|ReadMultiVars|WriteMultiVars|Plc(Stop|HotStart|ColdStart)", e.name) or re.search(r"(?i)libplctag", " ".join(x[0] for x in u.imports)) and re.match(r"plc_tag_(read|write|create|set_\w+)$|^(Read|Write|Initialize)(Async)?$", e.name) or re.match(r"(cnc|pmc)_[a-z]+", e.name)):
            hit(r, "PRT-10", s, m, show(e))
    for s in nodes(m, "While", "Do", "For"):
        text = "\n".join(u.lines[s.line - 1:s.end])
        if re.search(r"\.(Connect\w*|Open|Reconnect\w*|ConnectTo)\(", text) and re.search(r"catch|IsConnected|Connected", text) and not re.search(r"(?i)Sleep|Delay|Wait|backoff", text):
            hit(r, "PRT-11", s, m, "no pause between two tries")
    for e in news(m, "OPCServer", "OPCServerClass") + [e for e in calls(m, "GetTypeFromProgID", "Connect", "ConnectServer") if re.search(r"(?i)opc", show(e, 300) + " ".join(x[0] for x in u.imports))]:
        if e.k == "Call" and (e.name == "GetTypeFromProgID" and len(e.args) >= 2 or e.name == "Connect" and len(e.args) >= 2 and re.search(r"OPCAutomation|Opc\.Da", u.source)) and not (isinstance(const(e.args[1]), str) and const(e.args[1]) in ("", "localhost", "127.0.0.1", ".")):
            hit(r, "PRT-13", e, m, show(e))
    for n in nodes(m, "Lit"):
        if n.type == "string" and n.value in ("public", "private") and re.search(r"(?i)snmp|community", u.source) and any(x.k in ("New", "Call", "Local", "Assign") for x in list(ups(n))[:3]):
            hit(r, "PRT-14", n, m, f"community {n.value}")
        elif n.type == "string" and re.fullmatch(r"(admin|wago|user|root|operator|plcadmin|Administrator)", n.value or "") and n.up is not None and n.up.k in ("Call", "New") and re.search(r"(?i)login|credential|password|connect", show(n.up, 200)) and len([a for a in n.up.args if a.k == "Lit" and a.type == "string" and a.value]) >= 2:
            hit(r, "PRT-14", n, m, "login from the manual", once=("login", n.line))


def result_checked(name, src):
    return re.search(rf"\b{re.escape(name)}\b\s*(==|!=|<|>)|if\s*\(\s*!?{re.escape(name)}\b", src)


def control(r, u, c, m, project, src):
    ws = writes(m)
    for e in ws:
        text = show(e, 300)
        lits = " ".join(str(x.value) for x in e.walk() if x.k == "Lit" and x.type == "string")
        if SAFETY.search(text + " " + lits) or SAFETY.search(" ".join(show(x.target) for x in (e,) if x.k == "Call" and x.target is not None)):
            hit(r, "SAF-01", e, m, text[:100])
    for s in nodes(m, "If"):
        inner = [e for e in ws if any(y is e for y in s.then.walk())]
        if inner and re.search(r"(?i)(emergency|e_?stop|estop|high_?high|low_?low|trip|overpressure|over_?temp|flame|interlock|permissive)", show(s.cond, 300)) and (re.search(r"(?i)stop|close|off|shut|false|0\b|trip|start|open", " ".join(show(e, 200) for e in inner))):
            hit(r, "SAF-02", s, m, show(s.cond))
    # a loop that drives an output
    drives = [e for e in ws if e.k != "Call" or not re.match(r"Publish|TriggerAction", e.name) and not re.search(r"(?i)response|reply|slave|server|transport|frame|answer", show(e, 200))]
    loops = [s for s in nodes(m, "While", "For", "Do") if any(any(y is e for y in s.walk()) for e in drives)]
    if loops and not re.search(r"(?i)finally|safe_?state|failsafe|watchdog|StopAll|AllOff", src) and m.outer is None and not (len(ws) == 1 and re.search(r"(?i)heartbeat|watchdog|alive", show(ws[0]))):
        hit(r, "SAF-03", loops[0], m, "nothing sets the output when this ends")
    for e in ws:
        if re.search(r"(?i)heart_?beat|watch_?dog|alive|life_?bit", show(e, 300) + " ".join(str(x.value) for x in e.walk() if x.k == "Lit")):
            t = getattr(c, "threaded", {}).get(m.name) or (getattr(inside(e, "Lambda"), "runs", "") if inside(e, "Lambda") is not None else "")
            if t in ("Timer", "Elapsed", "TimerCallback", "ElapsedEventHandler") and not re.search(r"(?i)last_?(cycle|run|scan)|healthy|cycle_?count|counter|is_?running", src):
                hit(r, "SAF-04", e, m, show(e))
    if m.name in ("<init>", "OnStart", "Start", "Main", "<main>", "Init", "Initialize", "StartAsync", "Form_Load", "OnLoaded") or m.name.endswith("_Load"):
        for e in ws:
            if e.k == "Call" and any(a.k == "Lit" or const(a) is not None for a in e.args[-1:]) and not any(equipment(x, READ) and x.line < e.line for x in nodes(m, "Call")) and not re.search(r"(?i)heartbeat|watchdog", show(e, 200)):
                hit(r, "SAF-05", e, m, show(e))
                break
    if len(ws) >= 3 and not nodes(m, "Try") and m.outer is None:
        block = [e for e in ws if e.k == "Call" and e.up is not None and (e.up.k == "Expr" or e.up.k == "Await" and e.up.up is not None and e.up.up.k == "Expr")]
        if len(block) >= 3 and len({id(inside(e, "Block")) for e in block[:3]}) == 1:
            hit(r, "SAF-06", block[1], m, f"{len(block)} commands, and nobody looks whether each one worked")
    for e in nodes(m, "Binary"):
        if e.op in ("==", "!=") and any(k in ("double", "float") for k in (kind(e.left), kind(e.right))) and const(e.right) != 0 and re.search(r"(?i)limit|set_?point|trip|threshold|alarm|high|low(?!er)", show(e)) and "%" not in show(e) and not is_null(e.right):
            hit(r, "SAF-07", e, m, show(e))
        elif e.op in (">", "<", ">=", "<=") and e.right.k in ("Name", "Field") and re.search(r"(?i)(^|\.|_)(max|high|hi|upper)\w*$|high_?limit", show(e.right)) and e.op in ("<", "<=") and inside(e, "If") is not None and re.search(r"(?i)press|temp|level|speed|flow|value|volt|current|rpm|position|weight|vibr|torque|conc", show(e.left)) and re.search(r"(?i)alarm|trip|stop|shut", show(inside(e, "If").then.stmts[0] if inside(e, "If").then.k == "Block" and inside(e, "If").then.stmts else inside(e, "If").then, 10) + "\n".join(u.lines[inside(e, "If").then.line - 1:inside(e, "If").then.end])) and not any(x.k == "Unary" and x.op == "!" for x in ups(e)) and inside(e, "If").other is None:
            hit(r, "SAF-07", e, m, f"{show(e)}: the wrong side of the limit")
    if ws and (re.search(r"(?i)pid|control_?loop|regulat|compute_?output|cycle", m.name + c.name) or re.search(r"(?i)\bkp\b|\bki\b|integral", src)) and (re.search(r"(Thread\.Sleep|Task\.Delay|Timer)", home(c))):
        hit(r, "SAF-08", ws[0], m, "a control loop in .NET", once=("loop", c.name))
    for s in nodes(m, "If"):
        if re.search(r"(?i)\b(simulat\w*|test_?mode|override\w*|is_?sim\w*|dry_?run|maintenance_?mode)\b", show(s.cond, 200)) and any(any(y is e for y in s.walk()) for e in ws) and not re.search(r"(?i)banner|label|display|show|warn|log|alarm|expires|until", src):
            hit(r, "SAF-10", s, m, show(s.cond))
    if ws and re.search(r"(?i)(status|label|lbl|message|result|state)\w*(\.Text)?\s*=\s*\$?\"[^\"]*(started|stopped|opened|closed|done|running|complete)", src) and not re.search(r"(?i)feedback|confirm|await\s+Wait|IsRunning|Read\w*\(|status\w*\(", src):
        n = next((n for n in nodes(m, "Assign") if re.search(r"(?i)status|label|lbl|message|result|state", show(n.left)) and any(x.k in ("Lit", "Interp") and re.search(r"(?i)started|stopped|opened|closed|done|running|complete", show(x)) for x in n.right.walk())), None)
        if n is not None:
            hit(r, "SAF-11", n, m, show(n))
    if ws and re.search(r"(?i)openai|chatclient|semantickernel|\bllm\b|completion|\bkernel\.Invoke|mlcontext|PredictionEngine|onnx|inference|\.Predict\(", home(c) + " ".join(x[0] for x in u.imports)):
        ai = re.search(r"(?i)completion|\.Predict\(|InvokePrompt|GetResponse|CompleteChat|\.Run\(|answer|prediction", src)
        if ai and not re.search(r"(?i)confirm|approve|Clamp|MessageBox|operator|Math\.Min", src):
            hit(r, "SAF-12", ws[0], m, show(ws[0]))


UNIT = {"bar": "pressure", "psi": "pressure", "kpa": "pressure", "pa": "pressure", "mbar": "pressure", "celsius": "temperature", "fahrenheit": "temperature", "kelvin": "temperature", "degc": "temperature", "degf": "temperature", "seconds": "time", "sec": "time", "ms": "time", "millis": "time", "milliseconds": "time", "minutes": "time",
        "rpm": "speed", "hz": "speed", "liters": "volume", "litres": "volume", "gallons": "volume", "gal": "volume", "m3": "volume", "kw": "power", "mw": "power", "hp": "power", "meters": "length", "feet": "length", "mm": "length", "inch": "length", "inches": "length"}


def unit_of(e):
    """The unit in the name of a value."""
    name = (dotted(e) or (e.name if e.k == "Call" and not e.name.startswith("From") else "") or "").split(".")[-1]
    w = [x.lower() for x in re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])", name)]
    got = UNIT.get(w[-1]) if w else None
    return (w[-1], got) if got and len(w) > 1 else (None, None)


def units(r, u, c, m):
    for e in nodes(m, "Binary"):
        if e.op in ("+", "-", "<", ">", "<=", ">=", "==", "!="):
            (a, x), (b, y) = unit_of(e.left), unit_of(e.right)
            if a and b and x == y and a != b and {a, b} not in ({"sec", "seconds"}, {"ms", "millis"}, {"ms", "milliseconds"}, {"millis", "milliseconds"}, {"celsius", "degc"}, {"fahrenheit", "degf"}, {"inch", "inches"}, {"gal", "gallons"}):
                hit(r, "SAF-09", e, m, f"{show(e)}: {a} and {b}")
    for s in nodes(m, "Assign", "Local"):
        rows = [(s.left, s.right)] if s.k == "Assign" and s.op == "=" else []
        for left, right in rows:
            (a, x), (b, y) = unit_of(left), unit_of(right)
            if a and b and x == y and a != b and right.k in ("Name", "Field"):
                hit(r, "SAF-09", s, m, f"{show(s)}: {b} into {a}")
    for e in nodes(m, "Call"):
        g = getattr(e, "goes", None)
        if g is None:
            if e.name in ("Sleep", "Delay") and e.args and unit_of(e.args[0])[0] in ("seconds", "sec", "minutes"):
                hit(r, "SAF-09", e, m, f"{show(e)}: milliseconds are expected")
            continue
        for a, p in zip(e.args, g.params):
            (x, k), w = unit_of(a), [y.lower() for y in re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])", p.name)]
            if x and w and UNIT.get(w[-1]) == k and w[-1] != x and len(w) > 1 and {x, w[-1]} not in ({"sec", "seconds"}, {"ms", "millis"}, {"ms", "milliseconds"}):
                hit(r, "SAF-09", e, m, f"{show(a)} into {p.name}")


def is_screen(c, project, u):
    return project.is_a(c, "Form", "UserControl", "Window", "Page", "XtraForm", "MetroWindow", "ContentPage", "Control") and "System.Web" not in u.source or bool(re.search(r"(?i)(ViewModel|Form\d*|Window|Screen|View|Panel)$", c.name)) and re.search(r"System\.Windows|INotifyPropertyChanged|ObservableObject|Avalonia|Maui", u.source) is not None


def screens(r, u, c, m, project, src):
    if not is_screen(c, project, u):
        return
    ws = writes(m) if getattr(c, "plant", False) else []
    click = len(m.params) == 2 and m.params[1].type.short.endswith("EventArgs") and re.search(r"(?i)(_Click|_Tick|_Load|_Pressed|_Changed|_Shown|OnClick)$", m.name) or any(a.short in ("RelayCommand", "Command") for a in m.annos)
    background = getattr(c, "threaded", {}).get(m.name)
    if click and not background:
        slow = next((n for n in m.body.walk(into_lambdas=False) if n.k == "Call" and (n.name in ("Sleep",) and show(n.target).endswith("Thread") or re.match(r"(Read\w*|Connect|ConnectTo|ExecuteReader|ExecuteNonQuery|ExecuteScalar|DBRead|DBWrite|GetResponse|DownloadString|Receive|Write\w*|Open|WaitForExit|Join)$", n.name) and not n.name.endswith("Async") and (equipment(n) or equipment(n, READ) or re.search(r"(?i)Client|Command|Connection|Process|Thread|Port|Socket|Stream|Master", kind(n.target)) and "MemoryStream" not in kind(n.target)))
                     and not any(x.k == "Await" for x in list(ups(n))[:1])), None)
        if slow is not None:
            hit(r, "GUI-01", slow, m, show(slow))
    controls = {f.name for p in c.parts for f in p.fields if re.search(r"(Box|Label|Button|Grid|View|Bar|Chart|Panel|List|Picture\w*|StatusStrip|TextBlock|Control)$", f.type.short)}
    for n in nodes(m, "Assign", "Call"):
        where = n.left if n.k == "Assign" else n.target
        root = (dotted(where) or "").replace("this.", "").split(".")[0] if where is not None else ""
        lam = inside(n, "Lambda")
        runs = getattr(lam, "runs", "") if lam is not None else background
        if root in controls and (n.k == "Assign" and where.k == "Field" or n.k == "Call" and n.name in ("AppendText", "Add", "Clear", "Refresh", "Update", "AddRange")) and runs and runs not in ("BeginInvoke", "Invoke", "Completed", "RunWorkerCompleted") and not re.search(r"InvokeRequired|Dispatcher|\.(Begin)?Invoke\(|SynchronizationContext|MainThread|IProgress", src):
            hit(r, "GUI-02", n, m, f"{show(where)} from {runs}", [root])
            break
    for e in calls(m, "Invoke"):
        t = show(e.target) if e.target is not None else ""
        if (t in ("", "this") or t.endswith(("Dispatcher",)) or t.split(".")[0] in controls) and (background or inside(e, "Lambda") is not None and getattr(inside(e, "Lambda"), "runs", "")) and re.search(r"\.(Join|Wait)\(", home(c)):
            hit(r, "GUI-03", e, m, show(e))
    shows = next((n for n in nodes(m, "Assign") if n.left.k in ("Field", "Name") and (n.left.name in ("Text", "Content", "Value") or re.search(r"(?i)pressure|temp|level|value|speed", n.left.name)) and any(equipment(x, READ) for x in n.right.walk() if x.k == "Call")), None)
    if shows is not None:
        t = next((x for x in ups(shows) if x.k == "Try"), None)
        silent = t is not None and all(not k.body.stmts or not re.search(r"(?i)text|color|status|stale|bad|\?\?\?|---|visible|quality|IsConnected", "\n".join(u.lines[k.body.line - 1:k.body.end])) for k in t.catches) if t is not None else False
        if t is not None and silent or t is None and not re.search(r"(?i)stale|quality|connected|timestamp|bad", src):
            hit(r, "GUI-04", shows, m, show(shows))
    if click and ws and not re.search(r"_(Tick|Load|Shown)$", m.name):
        if "async" in m.mods and any(n.k == "Await" for n in m.body.walk()) and not re.search(r"\.(Enabled|IsEnabled)\s*=\s*false|_?(is)?(busy|running|pending)", src, re.I):
            hit(r, "GUI-05", ws[0], m, m.name)
        if MOVES.search(m.name + show(ws[0], 300)) and not re.search(r"(?i)MessageBox|confirm|dialog|\bask", src):
            hit(r, "GUI-07", ws[0], m, show(ws[0]))
    for n in nodes(m, "Assign"):
        if n.left.k in ("Field", "Name") and n.left.name in ("UseSystemPasswordChar",) and const(n.right) is False or n.left.k == "Field" and n.left.name == "PasswordChar" and const(n.right) in ("\0", "") :
            if not re.search(r"(?i)show|reveal|toggle|eye", m.name + src[:200]):
                hit(r, "GUI-06", n, m, show(n))
        if n.left.k == "Field" and n.left.name in ("ObjectForScripting",):
            hit(r, "GUI-09", n, m, show(n))
        if n.left.k == "Field" and n.left.name in ("BackColor", "Background", "Fill", "ForeColor", "Foreground") and re.search(r"(Color|Brushes|Colors)\.(Red|Green|Yellow|Lime|LimeGreen|DarkGreen)", "\n".join(u.lines[n.line - 1:n.end])) and not re.search(r"\.(Text|Content|ToolTip|Image|Symbol)\s*=", src):
            hit(r, "GUI-10", n, m, show(n), once=("color", m.name))
    for e in calls(m, "AddHostObjectToScript"):
        hit(r, "GUI-09", e, m, show(e))


def embedded(r, u, c, m, project, src):
    device = re.search(r"nanoFramework|Microsoft\.SPOT|System\.Device\.Gpio|Meadow|GHIElectronics|Windows\.Devices\.Gpio", u.source)
    cyclic = any(a.short in ("Execution", "Program", "FunctionBlock", "Function") for a in m.annos) and re.search(r"Iec61131|eCLR|PlcNext", u.source, re.I) is not None
    if cyclic:
        for n in m.body.walk():
            if n.k == "New" and (n.type.name not in PRIMITIVE and project.look(n.type.name, u) is None or project.look(n.type.name, u) is not None and project.look(n.type.name, u).kind == "class") or n.k == "NewArray" or n.k == "Interp" or n.k == "Binary" and n.op == "+" and kind(n) == "string":
                hit(r, "EMB-01", n, m, show(n))
                break
        for e in nodes(m, "Call"):
            if re.match(r"(Sleep|Wait\w*|Join|Open|Connect|Read\w*|Write\w*|Send|Receive|Delay)$", e.name) and re.search(r"(?i)Thread|File|Socket|Client|Stream|Task|Event", show(e.target) + kind(e.target)):
                hit(r, "EMB-02", e, m, show(e))
                break
    if device:
        for s in nodes(m, "While"):
            text = "\n".join(u.lines[s.line - 1:s.end])
            if s.cond.k == "Lit" and const(s.cond) is True and not re.search(r"Sleep|Wait|Delay|Join", text):
                hit(r, "EMB-03", s, m, "no pause")
            for n in s.body.walk():
                if n.k == "NewArray" and n.sizes and (const(n.sizes[0]) or 0) >= 256 or n.k == "New" and n.type.short in ("StringBuilder", "ArrayList", "MemoryStream"):
                    hit(r, "EMB-01", n, m, show(n))
                    break
        for e in calls(m, "OpenPin"):
            if re.search(r"PinMode\.Output", show(e, 200)) and len(e.args) < 3 and not re.search(r"\.Write\([^;]*Low", src):
                hit(r, "EMB-04", e, m, f"{show(e)}: no level at the start")
        for e in nodes(m, "Call"):
            if e.name in ("ConnectDhcp", "Connect", "ScanAndConnectDhcp", "ConnectToNetwork") and len(e.args) >= 2 and isinstance(const(e.args[1]), str) and const(e.args[1]) and re.search(r"(?i)wi-?fi|network", show(e.target) + u.source[:1500]):
                hit(r, "EMB-05", e, m, "Wi-Fi password in the code")


def klass(r, u, c, project):
    if c.parts[0] is not c:
        return
    whole = home(c)
    # one connection for several threads
    threaded = getattr(c, "threaded", {})
    for p in c.parts:
        for f in p.fields:
            if re.search(r"^(S7Client|Plc|IModbusMaster|ModbusMaster|ModbusClient|ModbusIpMaster|SerialPort|TcAdsClient|TcpClient|ModbusTcpClient)$", f.type.short) and threaded:
                users = {m.name for q in c.parts for m in q.methods if m.body is not None and any(n.k == "Call" and dotted(n.target) in (f.name, "this." + f.name) and re.match(r"Read|Write|Send|DB|MB|Query", n.name) for n in nodes(m, "Call"))}
                if users & set(threaded) and users - set(threaded) and not re.search(r"\block\s*\(|SemaphoreSlim|Monitor\.", whole):
                    hit(r, "PRT-12", f.line, None, f"{f.name} is used by {', '.join(sorted(users)[:3])}", [f.name])
    if is_screen(c, project, u):
        rights = r"(?i)IsInRole|IsAdmin|HasRight|HasPermission|CanWrite|AccessLevel|UserLevel|\.Role\b|Permission"
        for m in (m for p in c.parts for m in p.methods if m.body is not None and p.unit is u):
            for s in nodes(m, "Assign"):
                if s.left.k == "Field" and s.left.name in ("Enabled", "Visible", "IsEnabled", "Visibility") and re.search(rights, show(s.right, 300)):
                    button = (dotted(s.left.target) or "").replace("this.", "")
                    f = next((q for p in c.parts for q in p.methods if q.body is not None and button and re.match(rf"(On)?{re.escape(button)}_?(Click|Pressed|Clicked)$", q.name, re.I)), None)
                    if f is not None and not re.search(rights, body_text(f)):
                        hit(r, "ACC-03", s, m, f"{button} is only hidden or gray; {f.name} does not ask who it is", [button])
    if u.main is not None or any(m.name == "Main" for m in c.methods):
        m = next((m for m in c.methods if m.name in ("Main", "<main>") and m.body is not None), None)
        if m is not None and re.search(r"Application\.Run\(", body_text(m)) and not re.search(r"UnhandledException|ThreadException|DispatcherUnhandledException", "\n".join(code_of(x) for x in project.units if "xception" in x.source)):
            e = next((e for e in calls(m, "Run")), m)
            hit(r, "GUI-08", e, m, "no handler for errors that nobody caught")
    for m in c.methods:
        if m.body is not None and re.search(r"(DispatcherUnhandledException|ThreadException|UnhandledException)", m.name + " ".join(p.type.short for p in m.params)):
            if re.search(r"\.Handled\s*=\s*true", body_text(m)) and not re.search(r"(?i)log|write|show|report|record", body_text(m)):
                hit(r, "GUI-08", m, m, "errors are hidden")
    if ("Nullable" in annos(c)) and False:
        return


# with the values
def flow_call(self, eng, e, d):
    """Values from outside that go to equipment, or that come from a message without a check."""
    name, args = d["name"], d["args"]
    if name == "new" or e.k != "Call" or not plant_code(eng.u):
        return
    if equipment(e) and args:
        for a, x in zip(args, e.args):
            if a.taint and a.t is not None and (a.t.name in INTS | {"double", "float", "decimal", "object"} or a.t.name in ("",)) and not (a.lo and a.hi) and "checked" not in a.clean and any(w in t for t in a.taint for w in ("web", "message", "network", "operator", "file", "database", "serial", "keyboard", "command", "clipboard")):
                self.hit(eng, "PRT-09" if any("message" in t for t in a.taint) else "SCD-02", e, show(e), [dotted(x) or ""], a)
                return


def flow_put(self, eng, node, d):
    v = d["value"]
    if d["name"] in ("Value", "RemoteValue") and re.search(r"(?i)tag|variable|plc", d["short"] + show(getattr(node, "left", None))) and v.taint and v.t is not None and v.t.name in INTS | {"double", "float", "decimal"} and not (v.lo and v.hi) and "checked" not in v.clean and plant_code(eng.u):
        self.hit(eng, "SCD-02", node, show(node), (), v)


def flow_get(self, eng, node, d):
    return
