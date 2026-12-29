"""Checks for plants: scripts of HMI and SCADA products, industrial protocols, control behavior and safety, and forms."""
import re

from checks_lang import can_fail, compared_order, hit, is_event, loops, name_of, top
from look import after, calls, const, handled, kind, leaves, nodes, outside, pat, silent, statement, stmts, text_of, ups, val, whole, words
from vbflow import BASE, CELL, FILE, HAND, NET_, NUMERIC, TAG, WEB
from vbmodel import dotted, show

PLANT = re.compile(r"(?i)\bhmiruntime\b|\bsmarttags\b|\bscreenitems\b|\bgtagdb\b|\btaggroup\b|\bactivedisplay\b|\bfix32\.|\bwritevalue\b|\breadvalue\b|\bpointset\b|\bpointget\b|\btagwrite\b|\btagread\b|\b(open|close|toggle)digitalpoint\b|\brampvalue\b|\bopcserver\b|\bopcgroups?\b|\bopcitems?\b|opcautomation|\bddepoke\b|\bdderequest\b|\bddeinitiate\b|\blinkpoke\b|\blinkmode\b|modbus|"
                   r"\bs7(client|plc|netplus|\.net)\b|snap7|sharp7|libnodave|easymodbus|nmodbus|libplctag|ethernetipforclx|dfforslc|advancedhmi|advanceddrivers|twincat|\badsclient\b|\btcads|rslinx|\bmxcomponent\b|actutltype|omron|\bfins\b|\bmelsec|\bplc\w*\s*\.|\bcimplicity\b|\bplantscada\b|\bcitect\b|geo ?scada|\bmscomm\d?\b.*\b(output|input)\b")
WRITE = {"writesingleregister", "writemultipleregisters", "writesinglecoil", "writemultiplecoils", "writeregister", "writecoil", "presetsingleregister", "forcesinglecoil", "dbwrite", "writevalue", "pointset", "tagwrite", "ddepoke", "linkpoke", "syncwrite", "asyncwrite", "writearea", "writeany", "opendigitalpoint",
         "closedigitalpoint", "toggledigitalpoint", "turnon", "turnoff", "rampvalue", "setdevice", "writedeviceblock", "writedevicerandom", "settag", "setvalue", "setbit", "resetbit", "invertbit", "writetag", "plcwrite", "writeplc", "settagvalue", "writebit", "writeword", "writereal", "writebool", "setdiscrete", "opcwrite", "writeoutput"}
READ = {"readholdingregisters", "readinputregisters", "readcoils", "readdiscreteinputs", "dbread", "readvalue", "pointget", "tagread", "dderequest", "syncread", "readarea", "readany", "getdevice", "readdeviceblock", "readtag", "readplc", "plcread", "gettag", "gettagvalue", "readreal", "readword", "readbit"}
SAFETY = re.compile(r"(?i)(\bsis\b|safety|\bf[_-]?cpu|\besd\b|trip_?(limit|set|point|bypass|level)|bypass|override_?(trip|interlock)|\bforce|interlock_?(bypass|off|disable|override)|inhibit_?trip|emergency|e_?stop|light_?curtain|relief|burner_?(lockout|trip)|sil\d)")
MOVES = re.compile(r"(?i)(start|stop|open|close|run|reset|trip|jog|enable|disable|dump|drain|move|raise|lower|shut|valve|pump|motor|heater|breaker|fire|release)")
OPPOSITE = [("open", "close"), ("start", "stop"), ("up", "down"), ("forward", "reverse"), ("fwd", "rev"), ("left", "right"), ("fill", "drain"), ("heat", "cool"), ("on", "off"), ("auf", "zu"), ("raise", "lower")]
UNITS = [{"bar": "bar", "mbar": "mbar", "psi": "psi", "kpa": "kpa", "mpa": "mpa"}, {"celsius": "c", "degc": "c", "fahrenheit": "f", "degf": "f", "kelvin": "k"}, {"mm": "mm", "cm": "cm", "inch": "in", "inches": "in", "feet": "ft", "ft": "ft", "meter": "m", "meters": "m"},
         {"liter": "l", "liters": "l", "gallon": "gal", "gallons": "gal", "gpm": "gpm", "lpm": "lpm"}, {"rpm": "rpm", "hz": "hz"}, {"kg": "kg", "lb": "lb", "lbs": "lb", "ton": "t"}, {"ms": "ms", "sec": "s", "seconds": "s", "minutes": "min"}]


def plant_code(u):
    if getattr(u, "plant", None) is None:
        u.plant = bool(PLANT.search(whole(u))) or any(re.match(r"(?i)opcda|opcautomation|rslinx|opcrcw", d.lib) for t in u.types for d in t.declares)
    return u.plant


def run(r, u, project):
    plant = plant_code(u)
    first = True
    for t in u.types:
        forms(r, u, t)
        for p in t.procs:
            if p.body is None:
                continue
            if plant:
                p.sent = written(p)
                scada(r, u, t, p, project, first)
                protocols(r, u, t, p, project, first)
                control(r, u, t, p, project)
                first = False
            units(r, u, t, p)
            screens(r, u, t, p, project)
    if plant:
        literals(r, u)


def tag_name(e):
    """The name of the tag or point that an expression stands for."""
    for n in e.walk():
        if n.k == "Lit" and n.type == "String" and re.search(r"\w{2,}", n.value):
            return n.value
    return show(e, 200)


def written(p):
    """(node, name of the tag, expression with the value) for everything that goes to a controller or tag."""
    out = []
    for e in nodes(p, "Call"):
        t, tk, tn = e.target, kind(e.target) if e.target is not None else "", show(e.target, 200).lower() if e.target is not None else ""
        if e.up is not None and e.up.k == "Assign" and e.up.left is e or not e.args and e.low not in ("write", "turnon", "turnoff"):
            continue
        if e.low in WRITE and not re.search(r"(?i)stream|console|file|registry|settings|propertyinfo|fieldinfo|getproperty|getfield", tn + tk):
            numeric = [a for a in e.args if a.k != "Missing"]
            name = tag_name(numeric[0]) if numeric else tn
            if e.low == "linkpoke":
                name = tn
            out.append((e, name if e.low != "writevalue" or len(numeric) < 2 else tag_name(numeric[1]), numeric[-1] if e.low != "writevalue" and numeric else numeric[0] if numeric else None))
        elif e.low == "write" and t is not None and (tk == "tag" or re.search(r"(?i)\btags\(|opcitem|\bitem\b|plc|modbus|\btag\w*$|clx|slc|\bs7|\bads", tn)) and not re.search(r"(?i)stream|response|file|\bfs|log|console|http|port", tn + tk):
            value = e.args[-1] if len(e.args) > 1 and tk != "tag" else e.args[0] if e.args else None
            if value is None or not e.args:
                low = name_of(t)
                value = next((s.right for s in reversed(nodes(p, "Assign")) if s.line <= e.line and name_of(s.left) == low + ".value"), None)
            made = next((s.right for s in nodes(p, "Assign") if s.left.k == "Name" and name_of(s.left) == name_of(t)), None)
            out.append((e, tag_name(e.args[0]) if len(e.args) > 1 and e.args[0].k == "Lit" and isinstance(e.args[0].value, str) else tag_name(made) if made is not None else tag_name(t), value))
        elif e.low == "executecommand" and e.args and re.match(r"(?i)\s*(set|=|download|toggle|pulse)\b", pat(e.args[0])):
            out.append((e, pat(e.args[0]).replace("\0", "?"), e.args[0]))
        elif e.low == "control" and t is not None and "findobject" in tn:
            out.append((e, tag_name(t), e.args[0]))
    for s in nodes(p, "Assign"):
        x = s.left
        if x.k == "Call" and x.low == "smarttags" or x.k == "Field" and x.low == "value" and (kind(x.target) == "tag" and False or re.search(r"(?i)gettag\(|gtagdb|taggroup|ogroup\.item|opcitem", show(x.target, 200))) or re.match(r"(?i)fix32\.", show(x)):
            out.append((s, tag_name(x), s.right))
        elif x.k == "Field" and x.low == "output" and re.search(r"(?i)comm", show(x.target)):
            out.append((s, show(x), s.right))
    return out


def reads(p):
    out = [e for e in nodes(p, "Call") if (e.low in READ or e.low == "smarttags" or e.low == "read" and (kind(e.target) == "tag" or re.search(r"(?i)tags\(|opcitem|plc|modbus|clx|slc", show(e.target, 200)))) and not (e.up is not None and e.up.k == "Assign" and e.up.left is e)]
    return out + [n for n in nodes(p, "Field") if n.low == "value" and re.search(r"(?i)gettag\(|gtagdb|taggroup|opcitem|\btags\(", show(n.target, 200)) and not (n.up is not None and n.up.k == "Assign" and n.up.left is n)]


def cyclic(p):
    return p.low in ("action",) or bool(re.search(r"_(timer|tick|calculate)$|valuechanged$|^on(cyclic|timer|change|trigger)", p.low)) or any(re.search(r"(?i)\.(tick|elapsed)$", h) for h in p.handles)


def scada(r, u, t, p, project, first):
    text, ws = text_of(p), p.sent
    event = is_event(p) or bool(re.match(r"on(click|press|release|lbutton|mouse|pressed)", p.low))
    human = event and not cyclic(p)
    asks = re.search(r"(?i)\bmsgbox\b|confirm|showpopup|\bquestion", text)
    rights = re.search(r"(?i)permission|authori[sz]|userlevel|accesslevel|hasright|checkright|checkaccess|isallowed|getuser|currentuser|loggedon|operatorright|securitylevel|checkarea", text)
    record = re.search(r"(?i)\blog\w*\b|audit|journal|trace|operatormessage|insert\s+into|logdiagnostics|alarmlog|createmsg|record\w*\(", text)
    if ws and human:
        if not rights:
            hit(r, "SCD-01", ws[0][0], p, ws[0][1])
        if not record:
            hit(r, "SCD-05", ws[0][0], p, ws[0][1])
        risky = [w for w in ws if MOVES.search(w[1]) or MOVES.search(p.name.split("_")[0])]
        if risky and not asks:
            hit(r, "SCD-06", risky[0][0], p, risky[0][1])
    for n, tag, v in ws:
        if v is not None and val(v) is not None:
            src = val(v).taint & {HAND, FILE, BASE, CELL, NET_, WEB}
            names = {name_of(x) for x in v.walk() if x.k in ("Name", "Field")} - {""}
            if src and not val(v).flags & {"upper"} and not any(compared_order(p, x) for x in names):
                hit(r, "SCD-02", n, p, f"{tag} gets {show(v)}")
            if FILE in src and re.search(r"(?i)recipe|rezept|param|\.csv|\.ini", text + u.path) and not re.search(r"(?i)version|product|checksum|\bcrc|\bname\s*(=|<>)|ubound|count", text):
                hit(r, "SCD-18", n, p, tag, once=("recipe", p.low))
    checked = re.search(r"(?i)lasterror|\berr\b|errors?\s*\(|quality|\.read\b|isconnected|\bresult\b|errorcode|geterror", text)
    returns = [w for w in ws if w[0].k == "Call" and (w[0].up is not None and w[0].up.k == "Expr") and w[0].low not in ("setbit", "resetbit", "invertbit", "syncwrite", "asyncwrite")]
    if returns and not checked and not handled(returns[0][0]) and not silent(returns[0][0]):
        hit(r, "SCD-03", returns[0][0], p, returns[0][1])
    got = reads(p)
    if got and not re.search(r"(?i)quality|lasterror|timestamp|\bgood\b|\bstate\b|isconnected", text):
        used = [e for e in got if any(b.k == "Bin" and b.op in ("<", ">", "<=", ">=", "+", "-", "*", "/") for b in ups(e))]
        low = {name_of(s.left): s for s in nodes(p, "Assign") if any(x in got for x in s.right.walk())}
        for b in nodes(p, "Bin"):
            if b.op in ("<", ">", "<=", ">="):
                used += [low[name_of(x)] for x in (b.l, b.r) if name_of(x) in low]
        if used and not silent(used[0]):
            hit(r, "SCD-04", used[0], p, show(got[0]))
    for e in got:
        s = statement(e)
        if silent(e) and not re.search(r"(?i)\berr\b(\.number)?", text.split("\n", 1)[-1].replace("On Error", "")):
            screen = s.k == "Assign" and s.left.k == "Field" and s.left.low in ("text", "caption", "value", "outputvalue")
            hit(r, "SCD-13" if screen else "SCD-12", e, p, show(e), once=("silent", p.low))
    if event or cyclic(p):
        for e in calls(p, "sleep"):
            hit(r, "SCD-07", e, p, show(e))
        for lp in nodes(p, "Do"):
            if lp.cond is not None and re.search(r"(?i)\btimer\b|\bnow\b", show(lp.cond)):
                hit(r, "SCD-07", lp, p, show(lp.cond))
        for e in calls(p, "run"):
            if len(e.args) > 2 and const(e.args[2]) is True:
                hit(r, "SCD-07", e, p, show(e))
    for e in calls(p, "acknowledgeallalarms", "ackall", "alarmack", "alarmackall", "acknowledgeanalarm", "disablealarm", "alarmdisable", "suppressalarm", "alarmdelete"):
        hit(r, "SCD-08", e, p, show(e))
    for n, tag, v in ws:
        if re.search(r"(?i)alarm\w*(disable|inhibit|suppress|shelv|off|mask|hide|ack)|(disable|inhibit|suppress|mask|ack)\w*alarm", tag):
            hit(r, "SCD-08", n, p, tag)
    if len(ws) >= 3 and not event_only(ws):
        base = [re.sub(r"[._\\/ ]?\w+$", "", w[1]).lower() for w in ws]
        group = max(set(base), key=base.count)
        if base.count(group) >= 3 and group and not re.search(r"(?i)trigger|new|valid|handshake|load|ready|done|start|transfer|commit", ws[-1][1]):
            hit(r, "SCD-09", ws[0][0], p, f"{len(ws)} tags of {group}")
    if cyclic(p):
        for e in calls(p, "createobject", "open"):
            if e.low == "createobject" and e.args and re.search(r"(?i)adodb\.connection|excel\.application|filesystemobject", pat(e.args[0])):
                hit(r, "SCD-10", e, p, show(e))
                break
    for e in calls(p, "executeglobal", "execute", "addcode"):
        if e.args and e.target is None and val(e.args[0]) is not None and FILE in val(e.args[0]).taint:
            hit(r, "SCD-14", e, p, show(e))
    for s in nodes(p, "If"):
        if re.search(r"(?i)connect|online|state|linkup", show(s.cond)):
            for n in s.walk():
                if n.k == "Call" and n.low in ("add", "enqueue") and re.search(r"(?i)queue|pending|buffer|command|later|wait", show(n.target)):
                    hit(r, "SCD-15", n, p, show(n))
    for s in nodes(p, "Assign"):
        if s.left.k in ("Name", "Field") and re.search(r"(?i)simulat|testmode|demomode|skiplogin|bypasslogin|servicemode", s.left.name) and const(s.right) in (True, 1, -1) and not re.search(r"(?i)chk|opt", show(s.right)):
            hit(r, "SCD-16", s, p, show(s.left))
    if first:
        for f in t.fields:
            if re.search(r"(?i)simulat|testmode|demomode|skiplogin|bypasslogin", f.name) and f.init is not None and f.init.k == "Lit" and f.init.value in (True, 1, -1):
                hit(r, "SCD-16", f.line, None, f.name)
    for e in nodes(p, "Call"):
        if e.low in ("stopruntime", "deactivateruntime") or e.low == "stop" and name_of(e.target) == "hmiruntime" or e.low in ("shell", "run") and e.args and re.search(r"(?i)\b(explorer|iexplore|msedge|taskmgr)(\.exe)?\b", pat(e.args[0])):
            hit(r, "SCD-17", e, p, show(e))
    for f in nodes(p, "File"):
        if f.name == "open" and f.open == "output" and re.search(r"(?i)batch|report|\blog|journal|audit|record|protocol", pat(f.path) + p.name) and not re.search(r"(?i)now|date|format", show(f.path, 300)):
            hit(r, "SCD-19", f, p, pat(f.path).replace("\0", "...")[:80])


def event_only(ws):
    return len({w[1] for w in ws}) < 3


def literals(r, u):
    """The same tag written out in many places."""
    seen = {}
    for p in u.procs:
        for e in nodes(p, "Call"):
            if e.low in WRITE | READ | {"smarttags", "tags", "item", "gettag"} and e.args and isinstance(const(e.args[0]), str) and e.args[0].k == "Lit" and not (e.low == "item" and re.search(r"(?i)read|\brow|\brs|\bdr|\bdt|field|record|table|session", show(e.target))):
                seen.setdefault(const(e.args[0]).lower(), []).append((e, p))
    for name, rows in seen.items():
        if len(rows) >= 5:
            hit(r, "SCD-11", rows[0][0], rows[0][1], f"{name} is written out {len(rows)} times", once="names")


def protocols(r, u, t, p, project, first):
    text, every = text_of(p), whole(u)
    office = u.dialect in ("vba", "vb6") or u.net
    for e in nodes(p, "Call"):
        opens = e.low == "ddeinitiate" or e.low == "connect" and re.search(r"(?i)opc|modbus|plc|s7|\bmb", show(e.target) + kind(e.target)) or e.low in ("tcpclient",) and False
        if opens and office:
            hit(r, "PRT-01", e, p, show(e), once="insecure")
        if e.low == "coinitializesecurity" and len(e.args) >= 6 and (const(e.args[4]) in (0, 1) or const(e.args[5]) in (0, 1)):
            hit(r, "PRT-02", e, p, show(e))
        ip = next((a for a in e.args if isinstance(const(a), str) and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", const(a)) and const(a) != "127.0.0.1"), None)
        if ip is not None and e.low in ("connect", "connectto", "open", "new", "setremotehost"):
            hit(r, "PRT-09", e, p, const(ip))
        if e.low in ("readholdingregisters", "readinputregisters", "writesingleregister", "writemultipleregisters", "readcoils", "writesinglecoil", "readdiscreteinputs"):
            nums = [const(a) for a in e.args]
            if any(isinstance(n, int) and not isinstance(n, bool) and (40001 <= n <= 49999 or 400001 <= n <= 465535 or 30001 <= n <= 39999) for n in nums):
                hit(r, "PRT-06", e, p, show(e))
            if e.low.startswith("read") and e.args:
                q = e.args[-1]
                v = val(q)
                if isinstance(const(q), int) and const(q) > (125 if "register" in e.low else 2000) or outside(q, False) and v is not None and not v.flags & {"upper"} and not any(compared_order(p, name_of(x)) for x in q.walk() if x.k == "Name"):
                    hit(r, "PRT-08", e, p, show(e))
        if e.low in ("syncwrite", "syncread", "asyncwrite", "asyncread") and len(e.args) >= 3:
            err = next((a for a in e.args if a.k == "Name" and re.search(r"(?i)err", a.name)), None)
            if err is None or not any(n.low == err.low and n.line > e.line for n in nodes(p, "Name", "Call")):
                hit(r, "PRT-12", e, p, show(e))
        if e.low == "syncread" and e.args and (const(e.args[0]) == 1 or re.search(r"(?i)opccache", show(e.args[0]))) and any(b.op in ("<", ">", "<=", ">=") for b in nodes(p, "Bin")):
            hit(r, "PRT-13", e, p, show(e))
        if e.low in ("shell", "run") and e.args and re.search(r"(?i)\bftp(\.exe)?\s+.*-s:|\btelnet(\.exe)?\s|plink.*-pw", pat(e.args[0])):
            hit(r, "PRT-11", e, p)
        if e.low == "senddata" and e.args and re.search(r"(?i)^(user|pass|login)\s+\w+", pat(e.args[0])):
            hit(r, "PRT-11", e, p)
        if e.low == "connect" and loops(e) and re.search(r"(?i)opc|modbus|plc|s7|\bmb", show(e.target) + kind(e.target)):
            hit(r, "PRT-10", e, p, show(e))
    for lp in nodes(p, "Do"):
        c = show(lp.cond, 300) if lp.cond is not None else ""
        if re.search(r"(?i)inbuffercount|bytestoread|dataavailable|\bavailable\b|bytesreceived|\.state\b|\bconnected\b|received|answered", c) and not re.search(r"(?i)timer|now|tick|timeout|count\w*\s*[<>]|tries|elapsed|stopwatch", re.sub(r"(?i)inbuffercount", "", "\n".join(u.lines[lp.line - 1:lp.end]))):
            hit(r, "PRT-04", lp, p, c)
    parse = re.search(r"(?i)parse|decode|response|answer|telegram|frame|receive|dataarrival|oncomm", p.name)
    pieces = [b for b in nodes(p, "Bin") if b.op == "*" and const(b.r) in (256, 65536) and b.l.k in ("Call", "Index")]
    if parse and pieces and not re.search(r"(?i)crc|checksum|\blrc\b|ubound|\blenb?\(|length|function_?code|station", text):
        hit(r, "PRT-03", pieces[0], p)
    if not u.net:
        for b in pieces:
            if const(b.r) == 256 and b.r.k == "Lit" and b.r.type == "Integer" and (kind(b.l) == "byte" or getattr(getattr(b.l, "arr", None), "t", "") == "byte"):
                hit(r, "PRT-05", b, p, show(b))
    for s in nodes(p, "Assign"):
        left = show(s.left).lower()
        if re.search(r"\.linkmode$", left) and const(s.right) not in (0, None) or re.search(r"\.linkmode$", left) and re.search(r"(?i)automatic|manual|notify", show(s.right)):
            hit(r, "PRT-01", s, p, left, once="insecure")
        if re.search(r"\.(remotehost|ipaddress|host|rslinxnode|processoripaddress)$", left) and isinstance(const(s.right), str) and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", const(s.right)):
            hit(r, "PRT-09", s, p, const(s.right))
        if re.search(r"\.portopen$", left) and const(s.right) is True:
            if not re.search(r"(?i)portopen\s*=\s*false", every):
                hit(r, "PRT-10", s, p, left)
    if first:
        ports = [(q, s) for q in u.procs if q.body is not None for s in nodes(q, "Assign") if re.search(r"(?i)comm\w*\.output$", show(s.left))]
        users = {q.low for q, _ in ports}
        if len(users) > 1 and not re.search(r"(?i)busy|queue|inuse|locked|waiting", every):
            q, s = ports[-1]
            hit(r, "PRT-07", s, q, "also used in " + ", ".join(sorted(users - {q.low})))


def control(r, u, t, p, project):
    text, ws = text_of(p), p.sent
    auto = p.low in ("workbook_open", "auto_open", "form_load", "userform_initialize", "worksheet_change", "worksheet_calculate", "document_open", "class_initialize", "onopen", "autoexec", "workbook_sheetchange", "form_initialize", "onloaded") or any(re.search(r"(?i)\b(mybase|me)\.load$", h) for h in p.handles)
    asks = re.search(r"(?i)\bmsgbox\b|confirm|\bquestion", text)
    for n, tag, v in ws:
        if SAFETY.search(tag) and not re.search(r"(?i)(status|state|display|log)$", tag):
            hit(r, "SAF-01", n, p, tag)
        if silent(n):
            hit(r, "SAF-04", n, p, tag)
        if auto:
            hit(r, "SAF-13", n, p, tag, once=("auto", p.low))
        if v is not None and val(v) is not None and val(v).taint & {CELL, NET_, WEB} and not asks:
            hit(r, "SAF-10", n, p, f"{tag} gets {show(v)}")
        if v is not None and v.k == "Name" and cyclic(p) and re.search(r"(?i)setpoint|^sp|speed|mode|limit|position", v.name):
            f = t.field(v.low)
            if f is not None and f.init is None and "const" not in f.mods and not any(q.low.endswith(("_load", "_initialize", "_open")) and q.body is not None and any(name_of(s.left) == v.low for s in nodes(q, "Assign")) for q in t.procs):
                hit(r, "SAF-11", n, p, f"{v.name} is 0 after the start", [v.name])
    on = {}
    for n, tag, v in ws:
        c = const(v) if v is not None else None
        if c in (True, 1, -1) and c is not False:
            on[tag.lower()] = (n, tag)
        elif c in (False, 0) and tag.lower() in on:
            a, name = on.pop(tag.lower())
            between = [s for s in stmts(p) if a.line < s.line < n.line and (can_fail(s) or s.k == "Do") and not any(w[0] is x for w in ws for x in s.walk())]
            if between and not handled(a) and not silent(a):
                hit(r, "SAF-03", a, p, f"{name} is switched off only in line {n.line}")
    pairs = {}
    for n, tag, v in ws:
        c = const(v) if v is not None else None
        if c in (True, 1, -1) and c is not False:
            pairs[tag.lower()] = n
    for a, n in pairs.items():
        for x, y in OPPOSITE:
            if x in words(a.replace(".", "_")) or a.endswith(x):
                b = re.sub(rf"{x}$", y, a) if a.endswith(x) else None
                if b in pairs and statement(pairs[b]).up is statement(n).up and not any(w[1].lower() in (a, b) and const(w[2]) in (0, False) and not const(w[2]) is None for w in ws if w[2] is not None):
                    hit(r, "SAF-07", max(n, pairs[b], key=lambda z: z.line), p, f"{a} and {b}")
    for s in nodes(p, "If"):
        c = s.cond
        if c.k == "Bin" and c.op in ("<", ">", "<=", ">=") and any(val(x) is not None and TAG in val(x).taint or any(y in reads(p) for y in x.walk()) for x in (c.l, c.r)):
            acts = [w for w in ws if any(x is w[0] for x in s.then.walk()) and re.search(r"(?i)trip|shut|stop|close|esd|off\b|interlock", w[1])]
            if acts and cyclic(p):
                hit(r, "SAF-02", s, p, f"{show(c)}: {acts[0][1]}")
        if c.k == "Bin" and c.op in ("<", ">") and s.other is not None and len(s.other.stmts) == 1 and s.other.stmts[0].k == "If" and s.other.stmts[0].other is None:
            d = s.other.stmts[0].cond
            if d.k == "Bin" and d.op in ("<", ">") and d.op != c.op and show(d.l) == show(c.l) and show(d.r) == show(c.r) and (ws or re.search(r"(?i)alarm|safe|stop", text)):
                hit(r, "SAF-06", s, p, f"{show(c.l)} = {show(c.r)} does nothing")
    for e in nodes(p, "Call"):
        lost = e.low == "nz" and e.args and (len(e.args) < 2 or const(e.args[1]) == 0) or e.low == "val" and e.args and any(x in reads(p) for x in e.args[0].walk()) or e.low == "iif" and len(e.args) == 3 and re.search(r"(?i)isnull|isempty|quality", show(e.args[0])) and const(e.args[1]) == 0
        if lost:
            s = statement(e)
            low = name_of(s.left) if s.k == "Assign" else ""
            if any(b.k == "Bin" and b.op in ("<", ">", "<=", ">=") for b in ups(e)) or low and compared_order(p, low):
                hit(r, "SAF-05", e, p, show(e))
    if cyclic(p) and len(stmts(p)) <= 3:
        for n, tag, v in ws:
            if re.search(r"(?i)heart_?beat|watch_?dog|alive|life_?(bit|sign)", tag):
                hit(r, "SAF-09", n, p, tag)


def unit_of(name):
    got = {}
    for w in words(name):
        for k, g in enumerate(UNITS):
            if w in g:
                got[k] = g[w]
    return got


def units(r, u, t, p):
    """pressureBar = pressurePsi"""
    rows = [(s, show(s.left, 200), s.right) for s in nodes(p, "Assign") if s.op == "="] + [(n, tag, v) for n, tag, v in getattr(p, "sent", ()) if v is not None and n.k == "Call"]
    for n, left, right in rows:
        a = unit_of(re.split(r"[.(\"]", left)[-1] if n.k == "Assign" and not re.search(r"\"", left) else left)
        if not a or right.k not in ("Name", "Field"):
            continue
        b = unit_of(right.name)
        for k in a.keys() & b.keys():
            if a[k] != b[k]:
                hit(r, "SAF-08", n, p, f"{left} gets {show(right)}")


# forms and dialogs
def forms(r, u, t):
    if t is not u.top or not u.controls:
        return
    events = {w for x in t.fields if "withevents" in x.mods for w in (x.low,)}
    for name, (cls, props, line, _) in u.controls.items():
        c = cls.lower()
        if "textbox" in c and re.search(r"(?i)pass|pwd|kennwort|\bpin", name) and not props.get("passwordchar"):
            hit(r, "GUI-05", line, None, name)
        if "commandbutton" in c and re.match(r"-1|true", props.get("default", ""), re.I) and re.search(r"(?i)start|stop|delete|reset|open|close|shut|trip|erase|clear", name + " " + props.get("caption", "")) and not re.search(r"(?i)cancel|abort|help", name + props.get("caption", "")):
            hit(r, "GUI-10", line, None, name)
    for p in t.procs if u.dialect != "vba" or getattr(u, "book", None) else ():           # a form of Office keeps its controls in the .frx file
        m = re.match(r"(\w+)_(click|change|dblclick|timer|keypress|keydown|gotfocus|lostfocus|validate|dataarrival|oncomm|mousedown|connectionrequest)$", p.low)
        if m and p.kind == "sub" and m[1] not in u.controls and m[1] not in events and m[1] not in ("form", "userform", "mdiform", "usercontrol", "class", "worksheet", "workbook", "userdocument", "propertypage", t.low) and not re.match(r"mnu|menu", m[1]):
            hit(r, "GUI-06", p.line, p, f"there is no {p.name.rsplit('_', 1)[0]} on the form")
    closing = any(re.search(r"_(queryunload|queryclose|unload|closing|terminate)$", p.low) for p in t.procs)
    if not closing:
        for p in t.procs:
            if p.body is None or not is_event(p):
                continue
            away = next((e for e in calls(p, "unload", "close", "hide") if e.low == "unload" and e.args and name_of(e.args[0]) == "me" or e.low in ("close",) and name_of(e.target) == "me"), None)
            work = [s for s in stmts(p) if away is not None and s.line < away.line and (s.k in ("File",) or s.k == "Assign" and not re.search(r"(?i)visible|enabled", show(s.left)) or s.k == "Expr" and s.e.k == "Call" and s.e.low not in ("msgbox", "unload", "hide"))]
            if work:
                hit(r, "GUI-07", away, p, f"line {work[0].line} is left out")


def screens(r, u, t, p, project):
    text, event = text_of(p), is_event(p)
    timer = re.search(r"_(timer|tick)$", p.low) or any(re.search(r"(?i)\.(tick|elapsed)$", h) for h in p.handles)
    if event and not timer and t.kind in ("form", "document") or event and u.net and "form" in " ".join(t.inherits).lower() and "async" not in p.mods and not timer:
        for lp in nodes(p, "For", "Do"):
            big = lp.k == "For" and (isinstance(const(lp.stop), int) and const(lp.stop) >= 20000) or lp.k == "Do" and lp.cond is not None and re.search(r"(?i)\beof\b", show(lp.cond)) and re.search(r"(?i)execute|openrecordset|line input", text)
            if big and not loops(lp) and not any(n.k in ("Call", "Name") and n.low == "doevents" for n in lp.body.walk()):
                hit(r, "GUI-01", lp, p)
    boxes = {}
    if event:
        for n in nodes(p, "Field"):
            if n.low == "text" and re.match(r"(?i)(me\.)?(txt|tb|text)\w*$", dotted(n.target)) and not (n.up is not None and n.up.k == "Assign" and n.up.left is n) and not (n.up is not None and n.up.k == "Field" and n.up.low == "length"):
                boxes.setdefault(name_of(n.target).replace("me.", ""), n)
        for low, n in boxes.items():
            rx = re.escape(low)
            goes = any(x.k == "Call" and x.low in ("execute", "write", "open", "savesetting", "print") for x in ups(n)) or statement(n).k in ("File",) or statement(n).k == "Assign" and not re.search(r"(?i)\.(text|caption)$", show(statement(n).left))
            if goes and not re.search(rf"(?i)\b(if|elseif|select\s+case|len|trim|isnumeric|isdate|tryparse|isnullorempty)\b[^\n]*\b{rx}\b", text) and not re.search(rf"(?i)\b{low}_(validate|validating|exit)\b", whole(u)):
                hit(r, "GUI-02", n, p, low)
    for s in nodes(p, "Assign") + nodes(p, "Dim"):
        rows = [(name_of(s.left), s.right)] if s.k == "Assign" else [(v.low, v.init) for v in s.vars if v.init is not None]
        for low, e in rows:
            if e.k == "Call" and (e.low in ("getopenfilename", "getsaveasfilename") or e.low == "inputbox" and name_of(e.target) == "application") and low and not re.search(rf"(?i)\b(if|elseif|select\s+case|vartype|typename|varname)\b[^\n]*\b{re.escape(low)}\b", text):
                hit(r, "GUI-03", s, p, show(e))
    for s in nodes(p, "Expr"):
        if s.e.k == "Call" and s.e.low == "showdialog" and re.search(r"(?i)open|save|file|dialog", show(s.e.target)) and re.search(r"(?i)\.filename\b", text):
            hit(r, "GUI-03", s, p, show(s.e))
    for e in calls(p, "msgbox", "show"):
        if e.low == "show" and "messagebox" not in name_of(e.target) or e.low == "msgbox" and e.target is not None or not e.args:
            continue
        a = " ".join(show(x) for x in e.args[1:])
        if re.search(r"(?i)vbyesno|yesno", a) and not re.search(r"(?i)defaultbutton2|button2", a) and re.search(r"(?i)delete|remove|start|stop|open|clos|reset|shut|erase|overwrite|trip|drain", pat(e.args[0])):
            hit(r, "GUI-04", e, p, pat(e.args[0]).replace("\0", "...")[:80])
        if (timer or loops(e) and not any(lv for lv in [leaves_after(e, p)] if lv)) and not re.search(r"(?i)yesno|okcancel|retry", a):
            hit(r, "GUI-09", e, p, pat(e.args[0]).replace("\0", "...")[:80])
    for e in calls(p, "inputbox"):
        if e.args and re.search(r"(?i)password|kennwort|\bpin\b", pat(e.args[0])):
            hit(r, "GUI-05", e, p, "InputBox shows what is typed")
    colors = [s for s in nodes(p, "Assign") if s.left.k == "Field" and s.left.low in ("backcolor", "fillcolor", "forecolor", "backcolour") and re.search(r"(?i)vbred|vbgreen|color\.(red|green|lime|yellow)|vbyellow|rgb\(", show(s.right)) and any(x.k in ("If", "Select") for x in ups(s))]
    if len(colors) >= 2 and not re.search(r"(?i)\.(caption|text|tooltiptext)\s*=|\bvisible\s*=", text):
        hit(r, "GUI-08", colors[0], p, show(colors[0].left))


def leaves_after(e, p):
    """Does the loop end right after this message?"""
    s = statement(e)
    return s.up is not None and leaves(s.up) or any(x.k in ("Exit", "Return", "End") for x in after(p, e))


assert NUMERIC and top
