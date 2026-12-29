#!/usr/bin/env python3
"""List every place outside data enters or leaves a JavaScript or TypeScript project, and what checks are visible there.

  python3 interfaces.py TARGET [--out interfaces.json]

Covers web addresses, WebSocket and MQTT messages, network, serial and bus, pages, browser extensions, Electron channels,
phone apps, cloud functions, Node-RED nodes, tools of AI agents, files, databases, started programs, native code, scheduled
work, and the ICS, OT and IoT protocols the code speaks. "Checks" are what the source shows. Only a test shows what really happens.
Exit codes: 0 = done, 2 = error.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import flow             # noqa: E402
import project as beside_source     # noqa: E402
import scan             # noqa: E402
from jslook import is_test, text, walk     # noqa: E402

# what a parameter holds -> what calls the function
ROLES = [(r"http\.req|koa\.ctx|hono\.c$|hapi", "web address"), (r"msg\.(web|ws)|io\.socket|ws\.(socket|event)", "WebSocket message"), (r"msg\.(mqtt|topic)", "MQTT message"), (r"msg\.net", "network"), (r"msg\.serial|dev\.data", "serial or bus"), (r"msg\.tool", "tool of an AI agent"), (r"msg\.ipc|ipc\.event", "Electron channel"),
         (r"msg\.ext|ext\.sender", "browser extension"), (r"msg\.event|cloud\.", "cloud function"), (r"red\.msg", "Node-RED node"), (r"dom\.message", "message of another window"), (r"dom\.(event|input)", "input of the page"), (r"msg\.answer", "answer of another server"), (r"load\.args", "web address")]
CALLS = [(r"^(http2?|https)\.create(Secure)?Server$|\.listen$|^(Deno|Bun)\.serve$|^net\.createServer$|^tls\.createServer$|^dgram\.createSocket$|WebSocketServer$|^ws\.Server$|^socket\.io\.Server$|^aedes|^modbus-serial\.Server\w+$|OPCUAServer$", "network server"),
         (r"^(fetch|node-fetch|axios(\.\w+)?|got(\.\w+)?|request(\.\w+)?|superagent\.\w+|undici\.\w+|needle(\.\w+)?|https?\.(get|request)|http2\.connect|ky(\.\w+)?)$|^net\.(connect|createConnection)$|^tls\.connect$|^WebSocket$|^EventSource$|^XMLHttpRequest$|^mqtt\.connect$|socket\.io-client", "network client"),
         (r"^child_process\.\w+$|^(execa|shelljs|cross-spawn|zx)(\.\w+)?$", "started program"), (r"^(eval|Function|vm\.\w+|vm2(\.\w+)?|importScripts)$", "script or expression"), (r"^process\.dlopen$|^(ffi-napi|ffi|koffi|bindings|node-gyp-build|ref-napi)(\.\w+)?$|^WebAssembly\.\w+$", "native code"),
         (r"^(fs|fs\.promises|fs-extra|graceful-fs|Deno|Bun)\.(read|write|append|create|open|unlink|rm|copy|rename)\w*$|^(adm-zip|unzipper|tar|extract-zip|yauzl)(\.\w+)*$|^multer(\.\w+)?$", "file or archive"), (r"^(serialport(\.\w+)?|SerialPort|onoff\.Gpio|pigpio\.\w+|rpio\.\w+|i2c-bus\.\w+|spi-device\.\w+|socketcan\.\w+|node-hid\.\w+|usb\.\w+|johnny-five\.\w+)$", "serial or bus"),
         (r"^(pg|mysql2?|mariadb|mssql|sqlite3?|better-sqlite3|mongodb|mongoose|sequelize|knex|redis|ioredis|typeorm|@prisma/client|influx|@influxdata/[\w-]+|cassandra-driver|oracledb|neo4j-driver|@elastic/elasticsearch|nedb|level|lowdb)(\.\w+)*$", "database"),
         (r"^(node-serialize|serialize-to-js|v8)\.(un|de)serialize$|^(js-yaml|yaml)\.(load|parse)$", "stored object"), (r"^(setInterval|node-cron\.schedule|cron\.\w+|node-schedule\.\w+|bree|agenda)$", "timer"), (r"localStorage\.|sessionStorage\.|^document\.cookie|indexedDB\.open|caches\.open", "store of the browser"), (r"Linking\.(addEventListener|getInitialURL)$", "deep link of an app"),
         (r"electron\.(ipcRenderer\.\w+|shell\.\w+)$|contextBridge\.\w+$", "Electron channel"), (r"(openai|anthropic|ollama|langchain|@google/genai|cohere|mistral)", "AI model"), (r"^(Tags|HMIRuntime\.\w+|WebCC\.\w+)", "operator screen")]
CALLS = [(re.compile(a), b) for a, b in CALLS]
PROTOCOLS = {"modbus-tcp": (502, r"modbus-serial|jsmodbus|modbus-stream|node-red-contrib-modbus|\bmodbus"), "modbus-rtu": (0, r"connectRTU|modbus.*(rtu|serial)|ModbusRTU"), "ethernet-ip-cip": (44818, r"ethernet-ip|\bcip\b"), "s7comm": (102, r"nodes7|node-snap7|\bs7comm"), "dnp3": (20000, r"\bdnp3"),
             "iec-60870-5-104": (2404, r"iec-?60870|iec-?104"), "iec-61850-mms": (0, r"iec-?61850"), "bacnet": (47808, r"bacnet|bacstack"), "opc-ua": (4840, r"node-opcua|opcua"), "mqtt": (1883, r"\bmqtt|aedes|mosca|sparkplug"), "coap-lwm2m": (5683, r"['\"]coap|lwm2m"), "canopen": (0, r"canopen"), "can-j1939": (0, r"socketcan|j1939|can-socket"),
             "zigbee": (0, r"zigbee|zcl-packet"), "z-wave": (0, r"zwave|openzwave"), "bluetooth-gatt": (0, r"\bnoble\b|\bbleno\b|navigator\.bluetooth|ble-plx|webbluetooth"), "knx": (3671, r"['\"]knx|knxultimate|knx\.js"), "m-bus": (0, r"m-?bus|mbus"), "dlms-cosem": (4059, r"dlms|cosem|gurux"), "beckhoff-ads": (48898, r"ads-client|node-ads|beckhoff"), "omron-fins": (9600, r"omron-fins|\bfins\b"),
             "mitsubishi-slmp": (5007, r"mcprotocol|slmp|melsec"), "snmp": (161, r"net-snmp|snmp-native|\bsnmp"), "amqp": (5672, r"amqplib|rhea|\bamqp"), "kafka": (9092, r"kafkajs|node-rdkafka"), "nats": (4222, r"['\"]nats"), "grpc": (50051, r"@grpc/|grpc-web"), "websocket": (0, r"\bWebSocket|['\"]ws['\"]|socket\.io"), "webrtc": (0, r"RTCPeerConnection|simple-peer|wrtc"), "lorawan": (1700, r"lora-packet|lorawan"),
             "http": (0, r"\bfetch\(|['\"](node:)?https?['\"]|express|fastify|['\"]koa|@nestjs|axios|XMLHttpRequest"), "ldap": (389, r"ldapjs|ldapts|activedirectory"), "tls-dtls": (0, r"['\"](node:)?tls['\"]|https:|wss:|mqtts:|rejectUnauthorized"), "ntp-ptp-irig": (123, r"ntp-client|\bsntp|ntp-time"), "matter": (5540, r"matter\.js|@project-chip")}
OUTSIDE = {"web address", "WebSocket message", "MQTT message", "network", "serial or bus", "tool of an AI agent", "Electron channel", "browser extension", "cloud function", "Node-RED node", "message of another window", "input of the page", "network server", "deep link of an app", "command line", "operator screen"}
CHECKED = {"web address", "WebSocket message", "MQTT message", "network", "network server", "network client", "serial or bus", "tool of an AI agent", "Electron channel", "browser extension", "cloud function", "message of another window", "Node-RED node"}


def read(root):
    """Project with roles and calls resolved, as the scan sees it."""
    base, units, problems, flows, _ = scan.read_project(os.path.abspath(root))
    info = beside_source.Settings(base if os.path.isdir(root) else None)
    for u in units:
        u.yaml4, u.info, u.strict = True, info, False
    project = flow.Project(units)
    project.library, project.info, project.flows = info.is_library(units), info, flows
    scan.follow(project, {u.path: scan.Report(u.file, u) for u in units}, problems, False)
    return project, units


def door(f, u):
    """(kind, through) when something outside calls this function directly."""
    if u.host == "node-red" and f.fn is None:
        return "Node-RED node", f"function node {u.node.get('name') or u.node.get('id')}"
    for b in getattr(f, "pbinds", ()):
        for rx, kind in ROLES:
            if b.role and re.match(rx, b.role):
                up = f.up
                through = f.label
                if up is not None and up.k == "Call":
                    first = text(up.args[0]) if up.args else None
                    through = f"{u.look.cname(up.f).rsplit('.', 1)[-1]}({first!r})" if first else u.look.cname(up.f)
                return kind, through
    if getattr(f, "action", False):
        return "web address", f"server action {f.label}"
    return None


def survey(root, ready=None):
    project, units = ready or read(root)
    rows, protocols = [], {}
    for u in units:
        if is_test(u.path):
            continue
        for f in u.functions:
            got = door(f, u)
            if got:
                rows.append(row(u, f, got[0], f.line, got[1]))
        for n in walk(u.tree, "Call", "New"):
            cn = u.look.cname(n.f)
            for rx, kind in CALLS:
                if cn and rx.search(cn):
                    rows.append(row(u, n.fn, kind, n.line, cn))
                    break
        if re.search(r"\bprocess\.argv\b|Deno\.args|Bun\.argv", u.text):
            line = next(i for i, s in enumerate(u.text.split("\n"), 1) if re.search(r"process\.argv|Deno\.args|Bun\.argv", s))
            rows.append(row(u, None, "command line", line, "process.argv"))
        if re.search(r"\bprocess\.env\b", u.text):
            line = next(i for i, s in enumerate(u.text.split("\n"), 1) if "process.env" in s)
            rows.append(row(u, None, "environment", line, "process.env"))
        words = "\n".join(n.source for n in walk(u.tree, "Import") if n.source) + "\n" + u.path + "\n" + u.text
        for name, (port, look) in PROTOCOLS.items():
            if re.search(look, words, re.I if name not in ("websocket", "http") else 0) or port and re.search(rf"(?i:port)\w*\W{{0,24}}\b{port}\b|connect\(\s*{port}\b", u.text):
                protocols.setdefault(name, []).append(u.file)
    for rel, (nodes, source) in getattr(project, "flows", {}).items():          # the other nodes of a Node-RED flow
        for n in nodes:
            t = n.get("type", "") if isinstance(n, dict) else ""
            kind = "web address" if t == "http in" else "MQTT message" if t == "mqtt in" else "network" if t in ("tcp in", "udp in", "websocket in") else "started program" if t == "exec" else "serial or bus" if re.search(r"modbus|s7|opcua|serial|gpio|bacnet|ads|plc", t, re.I) else None
            if kind:
                at = source.find(f'"{n.get("id")}"')
                rows.append({"file": rel, "line": source.count("\n", 0, max(at, 0)) + 1, "function": n.get("name") or t, "kind": kind, "through": f"node {t}", "checks": {}})
    seen, out = set(), []
    for r in rows:
        key = (r["file"], r["function"], r["kind"], r["through"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    foreign = [{"file": r["file"], "line": r["line"], "function": r["function"], "calls_into": "WebAssembly" if "WebAssembly" in r["through"] else "C or C++"} for r in out if r["kind"] == "native code"]
    foreign += [{"file": r["file"], "line": r["line"], "function": r["function"], "calls_into": "SQL"} for r in out if r["kind"] == "database"][:20]
    return {"interfaces": out, "protocols": {k: sorted(set(v))[:10] for k, v in sorted(protocols.items())}, "other_languages": foreign}


def row(u, f, kind, line, through):
    checks = {}
    if kind in CHECKED:
        mine = u.text[f.start:f.end] if f is not None else u.text
        code = u.text
        if kind not in ("network server", "network client"):
            checks["length, range or shape compared"] = bool(re.search(r"[<>]=?\s*[\w.]+|Math\.(min|max)|\.length\b.{0,20}[<>=]|typeof\s|schema|\.(parse|safeParse|validate)\(|\.test\(|Number\.is|\.has\(|instanceof", mine))
        if kind in ("network", "network client", "serial or bus"):
            checks["time limit in this file"] = bool(re.search(r"(?i)time_?out|AbortSignal|signal", code))
        if kind in ("web address", "WebSocket message", "tool of an AI agent", "Electron channel", "browser extension", "message of another window", "cloud function"):
            checks["login, right or sender in this file"] = bool(re.search(r"(?i)auth|session|token|passport|jwt|permission|role\b|\.origin\b|senderFrame|sender\.(id|url)|guard|hmac|signature", code))
        if kind in ("network server", "network client", "network", "MQTT message"):
            checks["encryption in this file"] = bool(re.search(r"https:|wss:|mqtts:|\btls\b|createSecureServer|https\.|rejectUnauthorized", code))
    return {"file": u.file, "line": line, "function": f.scope if f is not None and hasattr(f, "scope") else "<file>", "kind": kind, "through": through, "checks": checks}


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
        print(f"{x['kind']:<26} {x['file']}:{x['line']} {x['function']}  via {x['through']}" + (f"  NOT SEEN: {', '.join(no)}" if no else ""))
    for k, v in r["protocols"].items():
        print(f"protocol {k}: {', '.join(v[:4])}")
    for x in r["other_languages"]:
        print(f"calls into {x['calls_into']}: {x['file']}:{x['line']} {x['function']}")
    print(f"{len(r['interfaces'])} interfaces, {len(r['protocols'])} protocols, {len(r['other_languages'])} links to other languages. None were run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
