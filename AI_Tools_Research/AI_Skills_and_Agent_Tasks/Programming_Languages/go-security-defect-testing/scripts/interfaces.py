#!/usr/bin/env python3
"""List every place outside data enters or leaves a Go project, and what checks are visible there.

  python3 interfaces.py TARGET [--out interfaces.json]

Covers routes of web servers and frameworks, gRPC, WebSocket, brokers, raw network, serial lines and buses, controllers, pins and interrupts,
files, archives, databases, stored data, started programs, scripts and plugins, C code, command lines, signals, scheduled work, and the ICS,
OT and IoT protocols the code speaks. "Checks" are what the source shows. Only a test shows what really happens.
Exit codes: 0 = done, 2 = error.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks_sec       # noqa: E402
import goapi            # noqa: E402
import golook           # noqa: E402
import gotypes          # noqa: E402
import scan             # noqa: E402
from golook import nodes, tname     # noqa: E402

LABEL = {"web": "web address", "net": "network", "msg": "message", "device": "plant value", "stdin": "keyboard", "args": "command line", "env": "environment", "file": "file or archive", "db": "database"}
CALLS = [(k, re.compile(v)) for k, v in (
    ("network server", r"^net\.Listen\w*$|^net/http\.(Server\.)?(ListenAndServe\w*|Serve(TLS)?)$|^crypto/tls\.Listen$|^google\.golang\.org/grpc\.Server\.Serve$|\.(gin\.Engine|fiber\.App|echo\.Echo)\.(Run\w*|Listen\w*|Start\w*)$|^github\.com/tbrandon/mbserver\.\w+$|mochi-mqtt/server\.Server\.Serve$"),
    ("network client", r"^net\.(Dial\w*|Dialer\.Dial\w*)$|^crypto/tls\.Dial\w*$|^net/http\.(Get|Post|PostForm|Head|Client\.(Do|Get|Post|PostForm|Head))$|^google\.golang\.org/grpc\.(Dial\w*|NewClient)$|^golang\.org/x/crypto/ssh\.Dial$|^net/smtp\.(SendMail|Dial)$|websocket\.(Dial|Dialer\.Dial\w*)$|^github\.com/pkg/sftp\.NewClient$"),
    ("network", r"^(net\.\w*Conn|crypto/tls\.Conn)\.Read\w*$"),
    ("web address", r"websocket\.(Upgrader\.Upgrade|Accept)$"),
    ("message", r"\.(Subscribe|QueueSubscribe|SubscribeMultiple|AddRoute|Consume|ConsumePartition|ReadMessage)$"),
    ("message sent", r"^github\.com/eclipse/paho[\w./-]*\.Client\.Publish$|^github\.com/nats-io/nats\.go\.Conn\.(Publish|Request)\w*$|^github\.com/rabbitmq/amqp091-go\.Channel\.Publish\w*$|sarama\.\w+\.SendMessages?$|kafka[-.]go\.Writer\.WriteMessages$"),
    ("serial or bus", r"serial\.(Open|OpenPort|Port\.Read)$|can(bus)?\.New\w*|^machine\.(UART|I2C|SPI|CAN)\w*\.\w+$|^golang\.org/x/exp/io/(i2c|spi)\.\w+$|^periph\.io/\S+(i2creg|spireg)\.Open$"),
    ("interrupt", r"^machine\.Pin\.SetInterrupt$|^runtime/interrupt\.New$"),
    ("pin", r"^machine\.Pin\.(Configure|High|Low|Set|Get)$|go-rpio\.\w+|gpiocdev\.(RequestLines?|NewChip)$"),
    ("database", r"^database/sql\.(Open|OpenDB)$|gorm\.Open$|pgx(pool)?\.(Connect\w*|New\w*)$|sqlx\.(Open|Connect\w*|MustConnect)$|mongo\.(Connect|NewClient)$|influxdb\S*\.NewClient\w*$|redis\S*\.NewClient$|bbolt\.Open$"),
    ("directory service", r"^github\.com/go-ldap/ldap\.\w*Dial\w*$"),
    ("started program", r"^os/exec\.Command\w*$|^os\.StartProcess$|^syscall\.(Exec|ForkExec|StartProcess)$"),
    ("loaded code", r"^plugin\.Open$|^syscall\.(LoadLibrary|LoadDLL|NewLazyDLL|MustLoadDLL)$|windows\.(LoadLibrary\w*|LoadDLL|NewLazyDLL|NewLazySystemDLL)$|purego\.Dlopen$"),
    ("script or expression", r"goja\.\w*Run\w*$|otto\.\w*Run$|yaegi/interp\.\w*Eval\w*$|gopher-lua\.\w*Do(String|File)$|expr\.(Eval|Compile)$|govaluate\.New\w+$|starlark\.ExecFile\w*$|tengo\S*\.NewScript$|wazero\.Runtime\.Instantiate\w*$|cel-go/cel\.\w+$"),
    ("stored data", r"^encoding/(gob|json|xml|asn1|csv|binary)\.(?!New)[\w.]*(Unmarshal|Decode|Read|ReadAll)\w*$|^gopkg\.in/yaml\.\w*(Unmarshal|Decode)\w*$|^google\.golang\.org/protobuf/proto\.Unmarshal$|toml\.\w*(Unmarshal|Decode)\w*$|msgpack\S*\.Unmarshal$|cbor\S*\.Unmarshal$"),
    ("file or archive", r"^os\.(Open|OpenFile|Create|CreateTemp|WriteFile|ReadFile|Rename|Remove|RemoveAll)$|^io/ioutil\.(ReadFile|WriteFile|TempFile)$|^archive/(zip\.(OpenReader|NewReader|NewWriter)|tar\.(NewReader|NewWriter))$|fsnotify\.NewWatcher$|excelize\S*\.Open\w*$"),
    ("signal", r"^os/signal\.(Notify|NotifyContext)$"),
    ("timer", r"^time\.(NewTicker|Tick|AfterFunc)$|cron\S*\.Cron\.Add\w+$|gocron\S*\.\w+$"),
    ("log", r"^log/syslog\.\w+$"),
    ("shared memory", r"^(syscall|golang\.org/x/sys/unix)\.Mmap$"))]
PROTOCOLS = {"modbus-tcp": (502, r"modbus|mbserver"), "modbus-rtu": (0, r"NewRTUClientHandler|NewASCIIClientHandler|rtu://"), "ethernet-ip-cip": (44818, r"ethernet-?ip|gologix|libplctag|\bcip\b|loki-os/go-ethernet-ip"), "s7comm": (0, r"gos7|snap7|\bs7comm"), "dnp3": (20000, r"dnp3"),
             "iec-60870-5-104": (2404, r"iec-?104|iec60870|cs104"), "iec-61850-mms": (0, r"iec-?61850"), "bacnet": (47808, r"bacnet"), "opc-ua": (4840, r"opcua|opc-ua"), "opc-classic": (135, r"/opcda?\b|konimarti/opc"),
             "mqtt": (1883, r"mqtt|sparkplug"), "coap-lwm2m": (5683, r"go-coap|lwm2m|\bcoap"), "canopen": (0, r"canopen"), "can-j1939": (0, r"brutella/can|/can(bus)?-go|j1939|socketcan"), "zigbee": (0, r"zigbee|zcl"), "bluetooth-gatt": (0, r"/ble\b|/gatt\b|tinygo\.org/x/bluetooth"), "knx": (3671, r"/knx"), "lorawan": (0, r"lorawan|chirpstack"),
             "dlms-cosem": (4059, r"dlms|cosem|gurux"), "beckhoff-ads": (48898, r"goads|beckhoff|\bads-go"), "omron-fins": (9600, r"gofins|\bfins"), "mitsubishi-slmp": (5007, r"melsec|slmp|mcprotocol|go-mcprotocol"), "dds": (7400, r"\bdds\b"), "hart": (5094, r"hart-?ip|/hart\b"), "m-bus": (0, r"gombus|/mbus|m-bus"),
             "grpc": (50051, r"google\.golang\.org/grpc|connectrpc"), "amqp": (5672, r"amqp|servicebus"), "kafka": (9092, r"kafka|sarama|franz-go"), "nats": (4222, r"nats-io"), "websocket": (0, r"websocket"), "http": (0, r"^net/http$|gin-gonic|labstack/echo|gofiber|fasthttp|go-chi|gorilla/mux"), "ldap": (389, r"go-ldap"), "ssh": (0, r"crypto/ssh|pkg/sftp"),
             "ftp-tftp": (69, r"jlaffaye/ftp|pin/tftp|goftp"), "telnet": (0, r"telnet"), "snmp": (161, r"gosnmp|snmp"), "syslog": (514, r"log/syslog|go-syslog"), "ntp": (123, r"beevik/ntp"), "dns": (0, r"miekg/dns"), "tls-dtls": (0, r"^crypto/tls$|pion/dtls")}
CHECKED = {"network server", "network client", "network", "web address", "message", "remote call", "serial or bus", "plant value", "write to the plant"}


def read(root):
    """Project with every name and call resolved, as the scan sees it."""
    base, units, problems = scan.read_project(os.path.abspath(root))
    project = gotypes.Project(units, gotypes.modules(base, scan.SKIP_DIRS))
    scan.settings(units, project)
    for u in units:
        golook.link(u)
    return project, units


def door(f, routes):
    """[(kind, through)] when something outside calls this function directly."""
    out = []
    for c, _ in routes.get(f, ())[:4]:
        path = next((a.c for a in c.args if isinstance(getattr(a, "c", None), str)), "")
        out.append(("web address", f"{c.fn.name if c.fn.k in ('Sel', 'Name') else 'route'} {path}".strip()))
    if not out and golook.handler(f):
        out.append(("web address", f.name if f.outer is None else "handler"))
    if out:
        return out
    ts = [tname(v.t) for v in f.params]
    if any(t in ("github.com/eclipse/paho.mqtt.golang.Message", "github.com/nats-io/nats.go.Msg", "github.com/rabbitmq/amqp091-go.Delivery", "github.com/eclipse/paho.golang/paho.PublishReceived") for t in ts):
        out.append(("message", f"{f.name}({', '.join(t.rsplit('.', 1)[-1] for t in ts if t)})"))
    elif f.recv is not None and f.name[:1].isupper() and len(ts) == 2 and ts[0].endswith("context.Context") and re.search(r"Request$", ts[1]) and len(f.results) == 2 and re.search(r"google\.golang\.org/grpc", " ".join(f.unit.imports.values()) + " " + ts[1]) or any(t.endswith("ServerStream") for t in ts):
        out.append(("remote call", f"gRPC {f.name}"))
    elif any(t in goapi.READERS for t in ts):
        out.append(("network", f"{next(t for t in ts if t in goapi.READERS).rsplit('/', 1)[-1]} given to {f.name or 'a function'}"))
    elif any(t in goapi.SERIAL for t in ts):
        out.append(("serial or bus", f"serial port given to {f.name or 'a function'}"))
    elif any(t == "runtime/interrupt.Interrupt" for t in ts):
        out.append(("interrupt", f.name))
    elif any(c.startswith(f"//export {f.name}") for n, c in f.unit.comments if f.line - 8 <= n < f.line) and f.recv is None:
        out.append(("called from C", f"//export {f.name}"))
    elif any(c.startswith("//go:wasmexport") for n, c in f.unit.comments if f.line - 4 <= n < f.line):
        out.append(("called from WebAssembly", f"//go:wasmexport {f.name}"))
    elif any(re.search(r"\.(ConnMetadata|NewChannel)$", t) for t in ts):
        out.append(("remote call", f"SSH {f.name or 'callback'}"))
    return out


def survey(root, ready=None):
    project, units = ready or read(root)
    rows, protocols = [], {}
    routes = checks_sec.routes(project)
    for u in units:
        if golook.is_test(u.path):
            continue
        for f in u.funcs:
            for kind, through in door(f, routes):
                rows.append(row(u, f, kind, f.line, through, project))
            if f.body is None:
                rows.append(row(u, f, "assembly", f.line, f.name, project))
                continue
            for c in nodes(f, "Call"):
                name = c.callee
                k = "write to the plant" if name in goapi.WRITES or goapi.CONTROL.search(name) else next((k for k, look in CALLS if look.search(name)), None) or LABEL.get(goapi.SOURCE_CALL.get(name))
                if k is None and name.startswith("C.") and name not in ("C.CString", "C.free", "C.GoString", "C.CBytes", "C.GoBytes", "C.malloc", "C.GoStringN"):
                    k = "calls into C"
                if k:
                    rows.append(row(u, f, k, c.line, name.rsplit("/", 1)[-1], project))
            for s in nodes(f, "Sel"):
                key = ("os", s.name) if getattr(s, "path", None) == "os" else (tname(getattr(s.x, "t", None)), s.name)
                k = LABEL.get(goapi.SOURCE_FIELD.get(key))
                if k and not (k == "web address" and golook.serves(f)):
                    rows.append(row(u, f, k, s.line, f"{key[0].rsplit('/', 1)[-1]}.{s.name}", project))
        words = "\n".join(u.imports.values())
        code = "\n".join(u.lines)
        for name, (port, look) in PROTOCOLS.items():
            if re.search(look, words, re.I | re.M) or name == "modbus-rtu" and re.search(look, code) or port and re.search(rf"(?i:port)\w*\W{{0,24}}\b{port}\b|:{port}\"", code):
                protocols.setdefault(name, []).append(u.path)
    seen, out = set(), []
    for r in rows:
        key = (r["file"], r["function"], r["kind"], r["through"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    foreign = [{"file": r["file"], "line": r["line"], "function": r["function"], "called_from": r["kind"].replace("called from ", "")} for r in out if r["kind"].startswith("called from")]
    foreign += [{"file": r["file"], "line": r["line"], "function": r["function"], "calls_into": "C through cgo" if r["kind"] == "calls into C" else "assembly"} for r in out if r["kind"] in ("calls into C", "assembly")]
    return {"interfaces": out, "protocols": {k: v[:10] for k, v in sorted(protocols.items())}, "other_languages": foreign}


def row(u, f, kind, line, through, project):
    code, checks = "\n".join(u.lines), {}
    if kind in CHECKED:
        mine = golook.text(f)
        if kind not in ("network server", "network client"):
            checks["length or range compared"] = bool(re.search(r"\blen\([^)]*\)\s*[<>=!]|[<>]=?\s*(len\(|\d|[A-Za-z_.]*(?i:max|min|limit|high|low)\w*)|\b(min|max)\(|(?i:valid(ate)?|in_?range|clamp)\w*\(", mine))
        if kind not in ("web address", "message"):
            checks["time limit in this file"] = bool(re.search(r"(?i)time_?out|Set(Read|Write)?Deadline|WithDeadline", code))
        checks["login or right in this file"] = bool(project.settings.get("guarded")) and kind == "web address" or bool(re.search(r"(?i)auth|login|jwt|session|passw|credential|hmac|permission|\brole|SetUsername|token", code))
        if kind in ("network server", "network client", "network", "remote call", "message"):
            checks["encryption in this file"] = bool(re.search(r"(?i)tls|https:|wss:|ssl://|mqtts:|crypto/ssh|SignAndEncrypt", code))
    return {"file": u.path, "line": line, "function": f.scope, "kind": kind, "through": through, "checks": checks}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        r = survey(a.target)
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    for x in r["interfaces"]:
        no = [k for k, v in x["checks"].items() if not v]
        print(f"{x['kind']:<23} {x['file']}:{x['line']} {x['function']}  via {x['through']}" + (f"  NOT SEEN: {', '.join(no)}" if no else ""))
    for k, v in r["protocols"].items():
        print(f"protocol {k}: {', '.join(v[:4])}")
    for x in r["other_languages"]:
        print(f"{'called from ' + x['called_from'] if 'called_from' in x else 'calls into ' + x['calls_into']}: {x['file']}:{x['line']} {x['function']}")
    print(f"{len(r['interfaces'])} interfaces, {len(r['protocols'])} protocols, {len(r['other_languages'])} links to other languages. None were run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
