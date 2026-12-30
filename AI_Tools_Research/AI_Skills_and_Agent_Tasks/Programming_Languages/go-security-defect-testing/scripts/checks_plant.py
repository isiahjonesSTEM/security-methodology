"""Checks for plants: SCADA services, industrial and IoT protocols, control behavior, safety, and small devices with TinyGo."""
import re

from goapi import CONTROL, FAR, PLANTWORD, SAFETYWORD, SECRETWORD, WRITES
from golook import (after, basic_name, below, calls, everything, handler, serves, in_main, inside, is_error, is_example, is_test, nodes, outermost, plain, statement, text, tname, uses)
from gomodel import Func, show
from gotypes import FLOAT, INT

PLANT = re.compile(r"(?i)modbus|gopcua|opcua|gos7|\bs7\b|snap7|bacnet|gologix|plc4go|ethernet-?ip|iecp5|iec-?104|iec61850|dnp3|\bfins\b|knx|ethercat|profinet|gosnmp|paho|mochi-mqtt|nats\.go|sparkplug|go-?serial|bug\.st/serial|/can\b|socketcan|go-rpio|gpiocdev|periph\.io|gobot|\"machine\"|embd|edgex|lorawan|hart")
MORE = re.compile(r"(?i)(gologix|bacnet|plc4go|iecp5|dnp3|ethernet-?ip|knx|fins|ethercat|gobot|periph|opcua|gos7|modbus|/s7)[\w./-]*\.(Write\w*|SingleCommand|DoubleCommand|SetpointCmd\w*|SingleCmd|DoubleCmd|StepCmd|SetValue|Operate|SendCommand|DigitalWrite|PwmWrite|ServoWrite|Out|WriteProperty\w*)$")
NOLOGIN = re.compile(r"(?i)modbus|gos7|bacnet|gologix|plc4go|iecp5|dnp3|ethernet-?ip|fins|/s7")
ANSWER = re.compile(r"(?i)resp|reply|server|slave|frame|header|buffer|encode|marshal|parse|simulat|mock|register(s)?map")
READ = re.compile(r"(?i)(modbus|gos7|opcua|bacnet|gologix|/s7|snmp)[\w./-]*\.(Read\w*|AGRead\w*|Get|GetNext|GetBulk|Value|Attributes?)$")
WHO = re.compile(r"(?i)auth|session|claims|principal|permission|\brole|token|isadmin|hasright|allowed|canwrite|unauthorized|forbidden|\bacl\b|casbin|\bjwt\b|whoami|operator_?id|signature|hmac")
RECORD = re.compile(r"(?i)audit|journal|\blog(ger)?\w*\.|slog|zap|zerolog|logrus|klog|history|record\w*\(|event_?log|\.(Info|Warn|Error|Debug|Print|Notice)(f|w|ln)?\(|\bl\.\w+\(")


def plant_code(u):
    """Does this file talk to equipment?"""
    got = getattr(u, "plant", None)
    if got is None:
        got = u.plant = PLANT.search("\n".join(u.imports.values() if isinstance(u.imports, dict) else u.imports)) is not None
    return got


def is_write(c):
    n = c.callee
    return n in WRITES or bool(MORE.search(n)) and not isinstance(c.to, Func)


def value_at(c):
    return WRITES.get(c.callee, len(c.args) - 1)


def plant_writes(f):
    """The writes to equipment in a function, also those one call further down in the project."""
    got = getattr(f, "plant_out", None)
    if got is None:
        f.plant_out = got = []
        got += [(c, c) for c in nodes(f, "Call") if is_write(c)]
    return got


def reaches(f, depth=0, seen=None):
    """The first call in f that ends in a write to equipment."""
    seen = seen if seen is not None else set()
    if f in seen or f.body is None or depth > 4:
        return None
    seen.add(f)
    for c in everything(f, "Call"):
        if is_write(c):
            return c, c
        if isinstance(c.to, Func) and c.to.outer is None:
            got = reaches(c.to, depth + 1, seen)
            if got:
                return c, got[1]
    return None


def shown(c):
    return show(c)[:100]


# ---- called by the flow engine

def stored(fl, e, x, v, env):
    del fl, e, x, v, env


def called(fl, e, x, name, recv, args, env):
    if not is_write(x):
        return
    at = value_at(x)
    if at is None or at >= len(x.args):
        return
    v, node = args[at], x.args[at]
    if v.taint & FAR - {"device"} and "all" not in v.clean:
        t = basic_name(node.t, fl.p)
        chain = "\n".join(text(f) for f in e.stack)
        if t != "bool" and not ((v.lo or t.startswith("u")) and v.hi) and not re.search(r"(?i)validate|check(range|limit|value)|clamp|in_?range|within|limits?\b|bounds", chain):
            fl.hit("SCD-02", x, e, shown(x), v)
        y = plain(node)
        while y.k == "Call" and y.callee == "conversion" and y.args:
            y = plain(y.args[0])
        if y.k == "Sel" and y.t is not None and y.t.k == "basic" and (basic_name(y.t, fl.p) in INT or basic_name(y.t, fl.p) in FLOAT or t == "bool") and "decoded" in v.clean:
            fl.hit("JSN-01", x, e, f"{show(y)} is 0 or false when nobody sent it", v)
        if v.taint & {"web", "net", "msg"} and not WHO.search(chain) and not fl.p.settings.get("guarded"):
            fl.hit("SCD-01", x, e, shown(x), v)


# ---- read in the source

def run(r, u, p):
    if is_test(u.path):
        return
    plant = plant_code(u)
    tiny = any(m == "machine" for m in (u.imports.values() if isinstance(u.imports, dict) else u.imports))
    for f in u.funcs:
        if f.body is None:
            continue
        units(r, f, p)
        if plant or plant_writes(f) or f.outer is None and handler(f):
            scada(r, u, f, p)
        if plant or plant_writes(f):
            protocols(r, u, f, p)
            control(r, u, f, p)
        elif PLANTWORD.search(f.name) or PLANTWORD.search(u.package):
            limits(r, f, p)
        if tiny:
            small_device(r, u, f, p)
    if tiny:
        whole = "\n".join(q.source for q in u.pkg.units if not q.is_test)
        main = next((f for f in u.funcs if f.name == "main" and u.package == "main"), None)
        if main is not None and any(n.cond is None for n in nodes(main, "For")) and "Watchdog" not in whole and not is_example(u.path):
            r.hit("GO-TNY-03", main.line, main, "no machine.Watchdog in this program")


def scada(r, u, f, p):
    src = text(f)
    if f.outer is None and handler(f):
        got = reaches(f)
        if got:
            first, last = got
            whole = src + (text(first.to) if isinstance(first.to, Func) else "")
            if not WHO.search(whole) and not p.settings.get("guarded") and not routed_behind(f, p):
                r.hit("GO-SCD-01", first.line, f, f"{shown(first)} writes with {show(last.fn)}")
            if not RECORD.search(whole):
                r.hit("GO-SCD-04", first.line, f, shown(first))
            d = next((c for c in nodes(f, "Call") if c.callee == "encoding/json.Decoder.Decode"), None)
            if d is not None and "DisallowUnknownFields" not in whole:
                r.hit("GO-JSN-04", d.line, f, shown(d))
    for c in nodes(f, "Call"):
        n, name = c.callee, c.fn.name if c.fn.k in ("Sel", "Name") else ""
        if n.endswith("gopcua/opcua.Node.Value") or n.endswith("gopcua/opcua.Client.Read"):
            if not re.search(r"(?i)\.Status\b|StatusOK|StatusGood|quality|StatusBad", src) and not re.search(r"(?i)\.Status\b", "\n".join(text(g) for g in {f, outermost(f)})):
                r.hit("GO-SCD-03" if n.endswith(".Value") else "GO-PRT-02", c.line, f, shown(c))
        if CONTROL.search(n) and not re.search(r"(?i)confirm|approv|prompt|yes/no|Scan(ln|f)?\(", "\n".join(text(g) for g in {f, outermost(f)})):
            r.hit("GO-SCD-09", c.line, f, shown(c))
        if re.match(r"(?i)(disable|suppress|shelve|inhibit|mute|hide)\w*alarm|ack(nowledge)?(all)?alarms?$", name) and not serves(f) and not re.search(r"(?i)reason|expires|until|operator|\buser", src):
            r.hit("GO-SCD-06", c.line, f, shown(c))
        if n == "time.Now" and local_time(c, src, f, u):
            r.hit("GO-SCD-08", c.line, f, "time.Now() without a zone")
    for s in nodes(f, "Assign"):
        for x, y in zip(s.lhs, s.rhs):
            if re.search(r"(?i)alarms?_?(on|enabled|active|visible)$|horn$", show(x)) and y.c is False and not re.search(r"(?i)reason|expires|until|operator|\buser", src) and not re.search(r"(?i)^(new|init|reset|clear)", f.name):
                r.hit("GO-SCD-06", s.line, f, f"{show(x)} = false")
        if s.k == "Assign" and any(re.search(r"(?i)(command|write|setpoint|cmd)s?_?(queue|buffer|pending)|pending_?(command|write|cmd)s?", show(x)) or re.search(r"(?i)(pending|queue|waiting|backlog)$", show(x)) and re.search(r"(?i)command|write|send|set", f.name) for x in s.lhs) and s.rhs and plain(s.rhs[0]).k == "Call" and plain(s.rhs[0]).callee == "append":
            near = inside(s, "If")
            if near is not None and re.search(r"(?i)!\s*(\w+\.)*(is_?)?(connected|up|online|ready|alive)\b|offline|disconnected|err != nil", show(near.cond)) and not re.search(r"(?i)expire|timestamp|\bage\b|time\.Now|valid|ttl", src):
                r.hit("GO-SCD-07", s.line, f, show(plain(s.rhs[0]))[:80])
    lost(r, f)
    for s in nodes(f, "Range"):
        what = show(s.x)
        if not re.search(r"(?i)devices?|plcs?|stations?|controllers?|meters?|slaves?|rtus?|targets?|hosts?|nodes", what):
            continue
        body = [n for n in below(s.body, False)]
        if any(n.k == "Go" for n in body):
            continue
        slow = next((n for n in body if n.k == "Call" and (READ.search(n.callee) or n.callee in ("net.Dial", "net.DialTimeout") or isinstance(n.to, Func) and any(READ.search(c.callee) or c.callee in ("net.Dial", "net.DialTimeout") for c in everything(n.to, "Call")))), None)
        if slow is not None and not started_apart(f, p) and not re.search(r"(?i)server|simul|fake|mock|stub", f.recv_type or ""):
            r.hit("GO-SCD-10", slow.line, f, f"{shown(slow)} for each of {what}, one after the other")


def routed_behind(f, p):
    """The route of this handler is wrapped by something that checks a login."""
    table = p.cache.get("wrapped")
    if table is None:
        table = p.cache["wrapped"] = set()
        for u in p.units:
            for m in re.finditer(r"(?i)\b\w*(auth|login|protect|secure|require|permission|admin)\w*\([^\n]*?\b(\w+)\)", u.source):
                table.add(m[2])
    return f.name in table


def started_apart(f, p):
    del p
    return outermost(f) is not f


def local_time(c, src, f, u):
    if re.search(r"UTC\(\)|\.In\(|Unix|RFC3339", src):
        return False
    up = getattr(c, "up", None)
    if up is None or up.k != "Sel" or up.name != "Format":
        return False
    call = up.up
    lay = call.args[0].c if call is not None and call.k == "Call" and call.args else None
    return isinstance(lay, str) and re.search(r"15|03", lay) is not None and not re.search(r"MST|Z07|-07", lay) and re.search(r"(?i)histor|archive|insert|store|sample|record|influx|timescale|trend|measure|publish|telemetry|csv", f.name + u.package + " ".join(show(x) for x in (getattr(statement(c)[0], "lhs", None) or [])) + show(call.up)[:200] if call.up is not None else f.name) is not None


def lost(r, f):
    """An alarm, event or command is thrown away when the channel or store is full."""
    for s in nodes(f, "Select"):
        send = next((c for c in s.cases if c.comm is not None and c.comm.k == "Send"), None)
        other = next((c for c in s.cases if c.comm is None), None)
        if send is not None and other is not None and re.search(r"(?i)alarm|event|sample|reading|telemetry|measure|record|history", show(send.comm.ch) + show(send.comm.x)):
            t = "\n".join(f.unit.lines[other.line - 1:max(other.line, getattr(other.body, "end", other.line))])
            if not re.search(r"(?i)drop|lost|count|\+\+|inc\(|log|warn|err|metric|print|full", t):
                r.hit("GO-SCD-05", s.line, f, f"{show(send.comm)} is given up without a word")


MQTT_NEW = "github.com/eclipse/paho.mqtt.golang.NewClientOptions"


def protocols(r, u, f, p):
    src = text(f)
    no_login = None
    for c in nodes(f, "Call"):
        n = c.callee
        last = n.rsplit(".", 1)[-1]
        if n.startswith("github.com/gopcua/opcua."):
            a = [x.c for x in c.args if isinstance(x.c, str)]
            if last in ("SecurityModeString", "SecurityMode", "SecurityPolicy") and (any(x in ("None", "") for x in a if last != "SecurityPolicy" or x == "None") or any("MessageSecurityModeNone" in show(x) or "SecurityPolicyURINone" in show(x) for x in c.args)):
                r.hit("GO-PRT-01", c.line, f, shown(c))
            elif last == "AuthAnonymous":
                r.hit("GO-PRT-01", c.line, f, shown(c))
            elif last == "NewClient" and len(c.args) == 1:
                r.hit("GO-PRT-01", c.line, f, f"{shown(c)} without security and login")
            elif last == "Write" and not re.search(r"(?i)\.Results|StatusOK|StatusGood|StatusBad", src):
                r.hit("GO-PRT-02", c.line, f, shown(c))
        if is_write(c) and NOLOGIN.search(n) and no_login is None and not re.search(r"(?i)(buffer|encoder|serializer|(?<!Client)writer)\.\w+$", n):
            no_login = c
            r.hit("GO-PRT-03", c.line, f, shown(c), once="PRT-03")
        if re.search(r"(?i)modbus", n) and re.match(r"(Read|Write)", last) and c.args and isinstance(c.args[0].c, int) and (40001 <= c.args[0].c <= 49999 or 30001 <= c.args[0].c <= 39999 or 400001 <= c.args[0].c <= 465536):
            r.hit("GO-PRT-04", c.line, f, f"{shown(c)}: {c.args[0].c} is the number in the manual, and the protocol counts from 0")
        if last in ("AddBroker", "SetBroker") or n.startswith("github.com/nats-io/nats.go.Connect"):
            a = next((x.c for x in c.args if isinstance(x.c, str)), None)
            if a and re.match(r"(tcp|mqtt|ws|nats)://", a) and not re.search(r"localhost|127\.0\.0\.1|\[?::1", a) and not is_example(u.path):
                r.hit("GO-PRT-05", c.line, f, a)
        if last in ("Subscribe", "SubscribeMultiple", "SubscribeSync", "QueueSubscribe") and re.search(r"mqtt|nats", n):
            a = next((x.c for x in c.args if isinstance(x.c, str)), None)
            if a in ("#", "+/#", "/#", ">", "*") or a and re.search(r"(?i)(cmd|command|set|write|control)", a) and re.search(r"[#+>*]", a):
                r.hit("GO-PRT-06", c.line, f, a)
        if re.search(r"gosnmp", n) is not None and False:
            pass
        if last in ("SetRetained", "SetWriteTimeout") and False:
            pass
        if n == "github.com/eclipse/paho.mqtt.golang.Client.Publish" and len(c.args) == 4 and c.args[2].c is True and isinstance(c.args[0].c, str) and re.search(r"(?i)cmd|command|/set|write|control", c.args[0].c):
            r.hit("GO-SCD-07", c.line, f, f"{shown(c)}: the broker keeps this command")
        if n in ("go.bug.st/serial.Open",) and not re.search(r"SetReadTimeout", "\n".join(q.source for q in u.pkg.units)):
            r.hit("GO-PRT-11", c.line, f, shown(c))
    if any(c.callee == MQTT_NEW for c in nodes(f, "Call")):
        c = next(c for c in nodes(f, "Call") if c.callee == MQTT_NEW)
        if not is_example(u.path):
            if not re.search(r"Set(TLSConfig|Username|CredentialsProvider|Password)", src):
                r.hit("GO-PRT-05", c.line, f, "neither a login nor TLS is set")
            if not re.search(r"Set(Binary)?Will", src) and re.search(r"(?i)gateway|device|bridge|edge|agent|driver", u.path + u.source):
                r.hit("GO-PRT-13", c.line, f, "")
    for b in nodes(f, "Binary"):
        c = plain(b.l)
        if b.op == "&&" and c.k == "Call" and c.callee.endswith(".Token.WaitTimeout") and re.search(r"\.Error\(\)\s*!=\s*nil", show(b.r)):
            r.hit("GO-PRT-08", b.line, f, f"{shown(c)} && Error() != nil: when the time is over, it counts as done")
    for s in nodes(f, "ExprS"):
        c = plain(s.x)
        if c.k != "Call":
            continue
        if re.match(r"github\.com/eclipse/paho\.mqtt\.golang\.Client\.(Publish|Subscribe|Connect|Unsubscribe)$", c.callee):
            r.hit("GO-PRT-08", s.line, f, shown(c))
        elif c.callee.endswith(".Token.Wait") or c.callee.endswith(".Token.WaitTimeout"):
            what = show(plain(c.recv)) if c.recv is not None else ""
            if what and not re.search(re.escape(what) + r"\.Error\(\)", src):
                r.hit("GO-PRT-08", s.line, f, f"{shown(c)}, and nobody asks {what[:40]}.Error()")
    for x in nodes(f, "CompositeLit"):
        t = tname(x.t)
        fields = {k.name: v for k, v in x.items if k is not None and k.k == "Name"}
        if t == "github.com/tarm/serial.Config" and "ReadTimeout" not in fields and not re.search(r"\.ReadTimeout\s*=", src):
            r.hit("GO-PRT-11", x.line, f, "ReadTimeout is not set")
        if t == "github.com/gosnmp/gosnmp.GoSNMP" and isinstance(getattr(fields.get("Community"), "c", None), str) and fields["Community"].c in ("public", "private"):
            r.hit("GO-PRT-10", fields["Community"].line, f, f"community {fields['Community'].c}")
    for s in nodes(f, "Assign"):
        for x, y in zip(s.lhs, s.rhs):
            x = plain(x)
            if x.k == "Sel" and x.name == "Community" and y.c in ("public", "private"):
                r.hit("GO-PRT-10", s.line, f, f"community {y.c}")
    shared(r, u, f)
    late(r, u, f, src)


def shared(r, u, f):
    """One client is used from several goroutines without a lock."""
    if f.outer is not None or not re.search(r"\bgo\b", text(f)):
        return
    used = {}
    for g in f.inner:
        up = getattr(g.node, "up", None)
        if up is None or up.k != "Call" or getattr(up, "up", None) is None or up.up.k != "Go":
            continue
        loop = inside(up.up, "For", "Range")
        for c in everything(g, "Call"):
            if c.recv is not None and re.search(r"(?i)modbus\.(Client|ModbusClient)|gos7\.Client|gosnmp\.GoSNMP", c.callee):
                x = plain(c.recv)
                if x.k == "Name" and x.var is not None and x.var.func is f and not re.search(r"\.Lock\(\)", text(g)):
                    used.setdefault(x.var, []).append((g, c, loop is not None and x.var.line < loop.line))
    for v, rows in used.items():
        if len({id(g) for g, _, _ in rows}) > 1 or any(many for _, _, many in rows):
            r.hit("GO-PRT-09", rows[0][1].line, f, f"{v.name}: {shown(rows[0][1])}")


def late(r, u, f, src):
    """A request and its answer over a connection of our own, without comparing the number of the answer."""
    if re.search(r"(?i)transaction_?id|\btid\b|invoke_?id|sequence|unit_?id|slave_?id|function_?code|\bseq\b|match|ResetInputBuffer|Flush|drain", src):
        return
    w = next((c for c in nodes(f, "Call") if re.match(r"(net\.\w*Conn|go\.bug\.st/serial\.Port|github\.com/tarm/serial\.Port)\.Write$", c.callee)), None)
    q = next((c for c in nodes(f, "Call") if w is not None and c.line > w.line and re.match(r"(net\.\w*Conn|go\.bug\.st/serial\.Port|github\.com/tarm/serial\.Port)\.Read$|io\.ReadFull$", c.callee)), None)
    if w is not None and q is not None and plant_code(u) and re.search(r"(?i)send|request|query|transact|exchange|poll", f.name):
        r.hit("GO-PRT-12", q.line, f, shown(q))


# ---- control and safety

NOT_OURS = re.compile(r"(?i)force_?(quit|close|update|color|reload|refresh|push|new|delete|write_?file|https?|tls|sync|remove|ipv\d)|override_?(config|default|setting|env|name|url|path|file|value|host|label|tag)|bypass_?(cache|proxy|auth|ssl)|panic_?safe|thread_?safe|safe_?mode|trip_?(per|count|id|time|distance|meter)")


def control(r, u, f, p):
    src = text(f)
    ws = [c for c, _ in plant_writes(f)]
    drives = [c for c in ws if not ANSWER.search(f.name)]
    for c in ws:
        words = show(c)[:300] + " " + " ".join(str(n.c) for n in below(c, False) if n.k == "Lit" and isinstance(n.c, str)) + " " + " ".join(n.name for n in below(c, False) if n.k == "Name" and n.var is not None and n.var.kind in ("const", "global"))
        m = SAFETYWORD.search(words) or SAFETYWORD.search(f.name)
        if m and not NOT_OURS.search(words):
            r.hit("GO-SAF-01", c.line, f, f"{shown(c)} ({m[0].strip()})")
    for s in nodes(f, "If"):
        inner = [c for c in drives if any(x is c for x in below(s.then))]
        if inner and re.search(r"(?i)(emergency|e_?stop|estop|high_?high|low_?low|\btrip|over_?press|over_?temp|flame|interlock|permissive)", show(s.cond)):
            r.hit("GO-SAF-02", s.line, f, f"{show(s.cond)[:80]}, then {shown(inner[0])}")
    loop = next((s for s in nodes(f, "For") if s.cond is None and any(any(x is c for x in below(s.body)) for c in drives)), None)
    beat = [c for c in drives if re.search(r"(?i)heart_?beat|watch_?dog|alive|life_?bit", show(c) + f.name)]
    if loop is not None and len(beat) < len(drives):
        whole = text(outermost(f))
        if not re.search(r"(?i)safe_?state|fail_?safe|watchdog|all_?off|shut_?down|defer\s+\w*[^\n]*(off|stop|close|low|zero|safe|reset)", whole):
            r.hit("GO-SAF-03", loop.line, f, "nothing sets the output when this ends")
    for c in beat:
        g = f.node if f.outer is not None else None
        up = getattr(g, "up", None)
        alone = up is not None and up.k == "Call" and getattr(up, "up", None) is not None and up.up.k == "Go"
        if alone and re.search(r"time\.(NewTicker|Tick|Sleep)|\.C\b", src) and not re.search(r"(?i)last_?(cycle|run|scan|ok)|healthy|cycle_?count|counter|progress|atomic", src):
            r.hit("GO-SAF-04", c.line, f, shown(c))
    if (f.name in ("main", "init", "Start", "Initialize", "Init", "New", "Run", "Setup", "setup") or re.match(r"New[A-Z]", f.name)) and f.outer is None:
        for c in drives:
            at = value_at(c)
            if at is not None and at < len(c.args) and (c.args[at].c is not None or plain(c.args[at]).k == "CompositeLit") and not any(READ.search(x.callee) and x.line < c.line for x in nodes(f, "Call")) and not beat and inside(c, "For") is None and not re.search(r"^machine\.", c.callee):
                r.hit("GO-SAF-05", c.line, f, shown(c))
                break
    several(r, f, drives)
    limits(r, f, p)
    if drives and (re.search(r"(?i)\bpid\b|control_?loop|regulat|compute_?output", f.name + show(f.recv.type) if f.recv is not None else f.name) or re.search(r"\b(kp|ki|kd|Kp|Ki|Kd|integral)\b", src)) and re.search(r"time\.(Sleep|NewTicker|Tick|After)", "\n".join(q.source for q in u.pkg.units if not q.is_test)):
        r.hit("GO-SAF-08", drives[0].line, f, "a control loop in Go", once="SAF-08")
    for s in nodes(f, "If"):
        if re.search(r"(?i)\b\w*(simulat|test_?mode|override|dry_?run|maintenance_?mode|bypass)\w*\b", show(s.cond)) and any(any(x is c for x in below(s)) for c in drives) and not RECORD.search(src):
            r.hit("GO-SAF-10", s.line, f, show(s.cond)[:80])
    if drives and serves(f):
        done = next((c for c in nodes(f, "Call") if c.line > drives[-1].line and any(isinstance(n.c, str) and re.search(r"(?i)\b(started|stopped|opened|closed|is running|is open|is closed|reached)\b", n.c) for n in below(c, False) if n.k == "Lit")), None)
        if done is not None and not re.search(r"(?i)feedback|confirm|read(holding|coil|discrete|input|register)|wait_?for|is_?running|position", src):
            r.hit("GO-SAF-11", done.line, f, shown(done))
    if drives and re.search(r"(?i)createchatcompletion|\.predict\(|\.infer(ence)?\(|completions\.|messages\.new|generatecontent\(|\.run\(.*tensor", src):
        if not re.search(r"(?i)confirm|approv|clamp|operator|math\.(Min|Max)\(|\bmin\(|\bmax\(|limit", src):
            r.hit("GO-SAF-12", drives[0].line, f, shown(drives[0]))


def several(r, f, drives):
    """Three or more commands in one block, and nobody asks whether each one worked."""
    rows = {}
    for c in drives:
        s, body = statement(c)
        if s is not None and s.k == "ExprS" and plain(s.x) is c and c.t is not None and (is_error(c.t) or c.t.k == "tuple" and any(is_error(t) for t in c.t.results)) and not re.search(r"(rpio|machine|gpiocdev)", c.callee):
            rows.setdefault(id(body), []).append(c)
        elif s is not None and s.k == "Assign" and plain(s.rhs[0]) is c and all(plain(x).k == "Name" and plain(x).name == "_" for x in s.lhs):
            rows.setdefault(id(body), []).append(c)
    for got in rows.values():
        if len(got) >= 2:
            r.hit("GO-SAF-06", got[1].line, f, f"{len(got)} commands, and nobody looks whether each one worked")


UPPER, LOWER = re.compile(r"(?i)(^|\.|_)(max|high|hi|upper)\w*$|(high|max|upper)_?(limit|level|alarm|trip|set_?point)?$"), re.compile(r"(?i)(^|\.|_)(min|low|lo|lower)\w*$|(low|min|lower)_?(limit|level|alarm|trip)?$")
MEASURE = re.compile(r"(?i)press|temp|level|speed|flow|value|volt|current|rpm|position|weight|vibr|torque|conc")


def limits(r, f, p):
    for s in nodes(f, "If"):
        b = plain(s.cond)
        if b.k != "Binary" or b.op not in ("<", "<=", ">", ">=") or s.els is not None:
            continue
        if plain(b.r).k not in ("Name", "Sel") or not MEASURE.search(show(b.l)) or MEASURE.search(show(b.l)) and re.search(r"(?i)\blen\(|index|count|version|time|depth|retr(y|ies)|attempt|recurs|batch", show(b)):
            continue
        body = "\n".join(f.unit.lines[s.then.line - 1:s.then.end])
        if not re.search(r"(?i)alarm|\btrip|stop|shut", body):
            continue
        right = show(b.r)
        if b.op in ("<", "<=") and UPPER.search(right) and not LOWER.search(right) or b.op in (">", ">=") and LOWER.search(right) and not UPPER.search(right):
            r.hit("GO-SAF-07", s.line, f, f"{show(b)}: the wrong side of the limit")
    for b in nodes(f, "Binary"):
        if b.op == "==" and basic_name(b.l.t, p) in FLOAT and basic_name(b.r.t, p) in FLOAT and re.search(r"(?i)limit|set_?point|\btrip|threshold|alarm", show(b)) and b.r.c is None and b.l.c is None:
            r.hit("GO-SAF-07", b.line, f, f"{show(b)} without a tolerance")


UNIT = {"bar": "pressure", "psi": "pressure", "kpa": "pressure", "pa": "pressure", "mbar": "pressure", "celsius": "temperature", "fahrenheit": "temperature", "kelvin": "temperature", "degc": "temperature", "degf": "temperature", "seconds": "time", "sec": "time", "secs": "time", "ms": "time", "millis": "time",
        "milliseconds": "time", "minutes": "time", "rpm": "speed", "hz": "speed", "liters": "volume", "litres": "volume", "gallons": "volume", "gal": "volume", "m3": "volume", "kw": "power", "mw": "power", "hp": "power", "meters": "length", "feet": "length", "mm": "length", "inch": "length", "inches": "length"}
SAME = [{"sec", "seconds", "secs"}, {"ms", "millis", "milliseconds"}, {"celsius", "degc"}, {"fahrenheit", "degf"}, {"inch", "inches"}, {"gal", "gallons"}, {"liters", "litres"}]


def unit_of(x):
    """The unit in the name of a value."""
    x = plain(x)
    name = x.name if x.k in ("Name", "Sel") else show(plain(x.fn)).split(".")[-1] if x.k == "Call" and x.callee != "conversion" else unit_text(x)
    if name is None or re.search(r"(?i)(to|per|from|as|into)[A-Z_]?\w*$", name) and re.search(r"To|Per|From|_to_|_per_|_from_", name):
        return None, None
    w = [q.lower() for q in re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])", name)]
    got = UNIT.get(w[-1]) if w else None
    return (w[-1], got) if got and len(w) > 1 else (None, None)


def unit_text(x):
    if x.k == "Call" and x.args and plain(x.args[0]).k in ("Name", "Sel"):
        return plain(x.args[0]).name
    return None


def differ(a, b):
    (x, k), (y, m) = unit_of(a), unit_of(b)
    return (x, y) if x and y and k == m and x != y and not any({x, y} <= s for s in SAME) else None


def units(r, f, p):
    if is_test(f.unit.path):
        return
    for b in nodes(f, "Binary"):
        if b.op in ("+", "-", "<", ">", "<=", ">=", "==", "!="):
            d = differ(b.l, b.r)
            if d and str(b.l.t) != "time.Duration":
                r.hit("GO-SAF-09", b.line, f, f"{show(b)}: {d[0]} and {d[1]}")
    for s in nodes(f, "Assign"):
        for x, y in zip(s.lhs, s.rhs):
            if plain(y).k in ("Name", "Sel") or plain(y).k == "Call" and plain(y).callee == "conversion":
                d = differ(x, y)
                if d and str(getattr(x, "t", "")) != "time.Duration":
                    r.hit("GO-SAF-09", s.line, f, f"{show(x)} = {show(y)}: {d[1]} into {d[0]}")
    for x in nodes(f, "CompositeLit"):
        for k, v in x.items:
            if k is not None and k.k == "Name" and plain(v).k in ("Name", "Sel"):
                d = differ(k, v)
                if d:
                    r.hit("GO-SAF-09", v.line, f, f"{k.name}: {show(v)}: {d[1]} into {d[0]}")
    for c in nodes(f, "Call"):
        if isinstance(c.to, Func):
            for a, v in zip(c.args, c.to.params):
                w = [q.lower() for q in re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])", v.name or "")]
                (x, k) = unit_of(a)
                if x and len(w) > 1 and UNIT.get(w[-1]) == k and w[-1] != x and not any({x, w[-1]} <= s for s in SAME):
                    r.hit("GO-SAF-09", c.line, f, f"{show(a)} into {v.name}")
    del p


# ---- TinyGo

def small_device(r, u, f, p):
    irq = False
    up = getattr(f.node, "up", None)
    if up is not None and up.k == "Call" and up.callee in ("machine.Pin.SetInterrupt", "runtime/interrupt.New"):
        irq = True
    elif f.outer is None:
        table = u.pkg.__dict__.setdefault("irqs", None)
        if table is None:
            table = u.pkg.irqs = {plain(a).name for q in u.pkg.units for g in q.funcs if g.body is not None for c in nodes(g, "Call") if c.callee in ("machine.Pin.SetInterrupt", "runtime/interrupt.New") for a in c.args if plain(a).k == "Name"}
        irq = f.name in table
    if irq:
        for n in nodes(f, "Call", "Send", "Recv", "Go", "CompositeLit"):
            bad = n.k in ("Send", "Go") or n.k == "Recv" or n.k == "Call" and (n.callee.startswith(("fmt.", "time.Sleep", "log.", "sync.")) or n.callee in ("println", "print", "append", "make", "new") or re.search(r"machine\.\w*(I2C|SPI|UART)\w*\.", n.callee))
            if bad and not (n.k == "Send" and inside(n, "Select") is not None):
                r.hit("GO-TNY-02", n.line, f, show(n)[:80])
                break
        for s in nodes(f, "Assign", "IncDec"):
            for x in s.lhs if s.k == "Assign" else [s.x]:
                x = plain(x)
                if x.k == "Name" and x.var is not None and (x.var.kind == "global" or x.var.func is not f and x.var.kind == "local") and not re.search(r"volatile|atomic", str(x.t)):
                    others = [g for q in u.pkg.units for g in q.funcs if g is not f and g.body is not None and any(uses(b, x.var) for b in g.body.body)]
                    if others and not any("interrupt.Disable" in text(g) for g in others):
                        r.hit("GO-TNY-01", s.line, f, x.name)
    pins = {}
    for c in nodes(f, "Call"):
        if c.callee == "machine.Pin.Configure" and c.args and any(n.k in ("Sel", "Name") and n.name == "PinOutput" for n in below(c.args[0])) and c.recv is not None:
            what = show(c.recv)
            s, body = statement(c)
            rest = "\n".join(u.lines[c.line - 1:c.line + 4])
            if not re.search(re.escape(what) + r"\.(Low|High|Set)\(", "\n".join(u.lines[max(0, c.line - 4):c.line + 4]) + rest) and PLANTWORD.search(what) and what not in pins:
                pins[what] = 1
                r.hit("GO-TNY-05", c.line, f, what)
            del s, body
        if c.callee == "recover":
            r.hit("GO-TNY-06", c.line, f, "recover")
        if c.callee.startswith("machine.Watchdog") and c.callee.endswith(".Update"):
            o = f if f.outer is not None else None
            q = getattr(o.node, "up", None) if o is not None else None
            if q is not None and q.k == "Call" and getattr(q, "up", None) is not None and q.up.k == "Go":
                r.hit("GO-TNY-03", c.line, f, "fed by a goroutine of its own")
    for s in nodes(f, "Assign", "Var"):
        pass
    if f.outer is None and f is next((g for g in u.funcs if g.outer is None), None):
        for d in u.vars + u.consts:
            for n, v in zip(d.names, d.values):
                if isinstance(v.c, str) and v.c and re.search(r"(?i)^(wifi_?)?(ssid|pass(word|phrase)?|psk|key|secret)$", n) and SECRETWORD.search(n) and len(v.c) > 3:
                    r.hit("GO-TNY-04", v.line, None, n)


__all__ = ["run", "stored", "called", "INT", "after", "calls", "in_main", "is_error"]
