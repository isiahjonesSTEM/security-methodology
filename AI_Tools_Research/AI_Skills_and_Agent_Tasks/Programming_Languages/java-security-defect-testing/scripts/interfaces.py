#!/usr/bin/env python3
"""List every place outside data enters or leaves a Java project, and what checks are visible there.

  python3 interfaces.py TARGET [--out interfaces.json]

Covers web addresses, messages, network, RMI and JMX, serial and bus, files, databases, stored objects, scripts, started
programs, Android components, native code, OSGi services, SCADA and gateway functions, scheduled work, and the ICS, OT and
IoT protocols the code speaks. "Checks" are what the source shows. Only a test shows what really happens.
Exit codes: 0 = done, 2 = error.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import flow             # noqa: E402
import japi             # noqa: E402
import plant            # noqa: E402
import scan             # noqa: E402
from jlook import body_text, link, nodes     # noqa: E402

WEB = {"RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "GET", "POST", "PUT", "DELETE", "PATCH", "QueryMapping", "MutationMapping", "WebMethod"}
LISTENER = {"OnMessage", "KafkaListener", "RabbitListener", "JmsListener", "MessageMapping", "SubscribeMapping", "Incoming", "SqsListener", "MqttListener", "ServiceActivator"}
TIMER = {"Scheduled", "Schedule", "Timeout"}
KINDS = {"network server": {"ServerSocket", "SSLServerSocket", "ServerSocketChannel", "AsynchronousServerSocketChannel", "HttpServer", "HttpsServer", "ServerBootstrap", "DatagramSocket", "MulticastSocket", "DatagramChannel"},
         "network client": {"Socket", "SSLSocket", "SocketChannel", "URL", "HttpClient", "HttpGet", "HttpPost", "RestTemplate", "OkHttpClient", "Bootstrap", "TCPMasterConnection"},
         "stored object": {"ObjectInputStream", "XMLDecoder", "XStream", "Kryo", "HessianInput", "Hessian2Input", "Yaml"}, "serial or bus": {"SerialPort", "SpiDevice", "I2CDevice", "GpioFactory"}, "file or archive": {"FileInputStream", "FileReader", "RandomAccessFile", "ZipFile", "JarFile", "ZipInputStream", "FileOutputStream", "FileWriter"},
         "started program": {"ProcessBuilder"}, "script or expression": {"ScriptEngineManager", "GroovyShell", "PythonInterpreter", "SpelExpressionParser"}, "loaded code": {"URLClassLoader"}, "remote call": {"UnicastRemoteObject"}, "naming service": {"InitialContext", "InitialDirContext", "InitialLdapContext"}}
CALLS = {("Runtime", "exec"): "started program", ("LocateRegistry", "createRegistry"): "remote call", ("Naming", "bind"): "remote call", ("Naming", "rebind"): "remote call", ("Registry", "rebind"): "remote call", ("Registry", "bind"): "remote call", ("JMXConnectorServerFactory", "newJMXConnectorServer"): "management (JMX)",
         ("MBeanServer", "registerMBean"): "management (JMX)", ("DriverManager", "getConnection"): "database", ("DataSource", "getConnection"): "database", ("System", "loadLibrary"): "native code", ("System", "load"): "native code", ("Native", "load"): "native code", ("Native", "loadLibrary"): "native code", ("ServiceLoader", "load"): "loaded code",
         ("Files", "readAllBytes"): "file or archive", ("Files", "readString"): "file or archive", ("Files", "newInputStream"): "file or archive", ("Files", "newBufferedReader"): "file or archive", ("Files", "write"): "file or archive", ("System", "getenv"): "environment", ("SerialPort", "getCommPort"): "serial or bus", ("URL", "openConnection"): "network client", ("URL", "openStream"): "network client",
         ("HttpServer", "create"): "network server", ("HttpsServer", "create"): "network server", ("HttpClient", "newHttpClient"): "network client", ("HttpClient", "newBuilder"): "network client", ("BundleContext", "registerService"): "OSGi service", ("HttpService", "registerServlet"): "web address", ("ServletContext", "addServlet"): "web address"}
BASES = {"HttpServlet": "web address", "BWebServlet": "web address", "Activity": "Android component", "Service": "Android component", "BroadcastReceiver": "Android component", "ContentProvider": "Android component", "MIDlet": "Java ME program", "Applet": "applet or smart card", "JApplet": "applet or smart card", "Remote": "remote call",
         "AbstractGatewayModuleHook": "SCADA module", "BComponent": "building automation component", "UnicastRemoteObject": "remote call", "BundleActivator": "OSGi service"}
DOORS = {"doGet", "doPost", "doPut", "doDelete", "service", "onReceive", "onStartCommand", "onBind", "onCreate", "query", "insert", "update", "delete", "call", "openFile", "process", "startApp", "init", "startup", "setup", "start", "onStart"}
PROTOCOLS = {"modbus-tcp": (502, r"modbus.*(tcp|udp)|ModbusTcp|TCPMaster|TCPSlave"), "modbus-rtu": (0, r"modbus.*(serial|rtu)|SerialConnection.*modbus"), "ethernet-ip-cip": (44818, r"etherip|ethernetip|\bcip\."), "s7comm": (0, r"Moka7|s7connector|snap7|\bS7Client"), "dnp3": (20000, r"dnp3"),
             "iec-60870-5-104": (2404, r"j60870|iec60870|iec104"), "iec-61850-mms": (0, r"iec61850|openiec61850|beanit"), "bacnet": (47808, r"bacnet"), "opc-ua": (4840, r"opcua|eclipse\.milo|opcfoundation|prosysopc"), "opc-classic": (135, r"openscada\.opc|opcda|j-?interop|jinterop"),
             "mqtt": (1883, r"mqtt|sparkplug"), "coap-lwm2m": (5683, r"californium|\bcoap|leshan"), "canopen": (0, r"canopen"), "can-j1939": (0, r"socketcan|j1939"), "zigbee": (0, r"zigbee|zsmartsystems"), "bluetooth-gatt": (0, r"BluetoothGatt|\bgatt|tinyb|bluez"), "knx": (3671, r"calimero|\bknx"), "fox-obix": (1911, r"javax\.baja|\bobix"),
             "dlms-cosem": (4059, r"dlms|cosem|gurux"), "beckhoff-ads": (48898, r"\bads\.|twincat"), "omron-fins": (9600, r"\bfins"), "mitsubishi-slmp": (5007, r"slmp|melsec|mcprotocol"), "dds": (7400, r"\bdds\.|fastdds|opensplice|connextdds"), "grpc": (50051, r"io\.grpc"), "amqp": (5672, r"rabbitmq|\bamqp|qpid"),
             "kafka": (9092, r"apache\.kafka"), "jms": (61616, r"(javax|jakarta)\.jms|activemq"), "websocket": (0, r"websocket"), "http": (0, r"servlet|java\.net\.http|httpserver|RestController|jax-?rs|ws\.rs|okhttp|apache\.http|HttpURLConnection"), "ldap": (389, r"naming\.ldap|naming\.directory|unboundid"), "java-rmi": (1099, r"java\.rmi"), "snmp": (161, r"snmp4j"), "tls-dtls": (0, r"javax\.net\.ssl")}
CHECKED = {"network server", "network client", "network", "web address", "message", "remote call", "management (JMX)", "serial or bus", "SCADA function"}


def read(root):
    """Project with every call resolved, as the scan sees it."""
    base, units, problems = scan.read_project(os.path.abspath(root))
    project = flow.Project(units)
    if os.path.isdir(root):
        scan.settings(os.path.abspath(root), project)
    scan.follow(project, {u.path: scan.Report(u.path, u) for u in units}, problems)
    for u in units:
        link(u)
    return project, units


def door(m, project):
    """(kind, through) when something outside calls this method directly."""
    names = {a.short: a for a in m.annos}
    hit = names.keys() & WEB
    if hit:
        a = names[sorted(hit)[0]]
        path = re.search(r'"([^"]*)"', scan_text(m, a))
        return "web address", f"@{a.short}" + (f" {path[1]}" if path else "")
    if names.keys() & LISTENER:
        return "message", "@" + sorted(names.keys() & LISTENER)[0]
    if names.keys() & TIMER:
        return "timer", "@" + sorted(names.keys() & TIMER)[0]
    if "ScriptFunction" in names or "KeywordArgs" in names:
        return "SCADA function", "@ScriptFunction"
    if "JavascriptInterface" in names:
        return "web page in an app", "@JavascriptInterface"
    if "native" in m.mods:
        return "native code", "native method"
    if m.name == "main" and "static" in m.mods and m.params:
        return "command line", "main"
    if plant.MESSAGE.match(m.name) and m.params:
        return "message", f"{m.name}({m.params[0].type.short})"
    above = {x.rsplit(".", 1)[-1] for x in project.ancestors(m.cls)} | {t.short for t in m.cls.extends + m.cls.implements}
    for b in sorted(above & BASES.keys()):
        if m.name in DOORS or BASES[b] == "remote call" and "public" in m.mods and m.name != "<init>":
            return BASES[b], f"{b}.{m.name}"
    if "Component" in {a.short for a in m.cls.annos} and names.keys() & {"Activate", "Reference"}:
        return "OSGi service", "@" + sorted(names.keys() & {"Activate", "Reference"})[0]
    return None


def scan_text(m, a):
    return "\n".join(m.cls.unit.lines[a.line - 1:a.line + 2])


def survey(root, ready=None):
    project, units = ready or read(root)
    rows, protocols = [], {}
    for u in units:
        if scan.is_test(u.path):
            continue
        for c in u.all_types:
            for m in c.methods:
                got = door(m, project)
                if got:
                    rows.append(row(u, m, got[0], m.line, got[1], project))
                if m.body is None:
                    continue
                for e in nodes(m, "Call"):
                    short = getattr(e, "short", "") or ""
                    k = CALLS.get((short, e.name))
                    if k is None:
                        s = flow.Engine.lookup(japi.SOURCES, short, e.name)
                        k = {"network": "network", "serial or bus": "serial or bus", "database": None, "file": "file or archive", "archive": None, "keyboard": "keyboard"}.get(s)
                    if k:
                        rows.append(row(u, m, k, e.line, f"{short}.{e.name}", project))
                for e in nodes(m, "New"):
                    for k, names in KINDS.items():
                        if e.type.short in names:
                            rows.append(row(u, m, k, e.line, f"new {e.type.short}", project))
        words = u.path + "\n" + "\n".join(i[0] for i in u.imports) + "\n" + " ".join(c.name for c in u.all_types)
        code = "\n".join(u.lines)
        for name, (port, look) in PROTOCOLS.items():
            if re.search(look, words, re.I) or port and re.search(rf"(?i:port)\w*\W{{0,24}}\b{port}\b|InetSocketAddress\([^)]*\b{port}\b|Socket\([^)]*\b{port}\b", code):
                protocols.setdefault(name, []).append(u.path)
    seen, out = set(), []
    for r in rows:
        key = (r["file"], r["function"], r["kind"], r["through"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    foreign = [{"file": r["file"], "line": r["line"], "function": r["function"], "called_from": {"SCADA function": "scripts of the SCADA system", "web page in an app": "JavaScript in the web page"}[r["kind"]]} for r in out if r["kind"] in ("SCADA function", "web page in an app")]
    foreign += [{"file": r["file"], "line": r["line"], "function": r["function"], "calls_into": "C or C++ through JNI"} for r in out if r["through"] == "native method"]
    return {"interfaces": out, "protocols": {k: v[:10] for k, v in sorted(protocols.items())}, "other_languages": foreign}


def row(u, m, kind, line, through, project):
    code, checks = "\n".join(u.lines), {}
    if kind in CHECKED:
        mine = body_text(m) if m.body is not None else ""
        names = "|".join(re.escape(p.name) for p in m.params) or "$^"
        if kind not in ("network server", "network client", "management (JMX)"):
            checks["length or range compared"] = bool(re.search(r"[<>]=?\s*[\w.]+|\bMath\.(min|max|clamp)|checkIndex|\.length\b.{0,20}[<>=]", mine)) or bool({a.short for p in m.params for a in p.annos} & {"Valid", "Validated", "Size", "Min", "Max", "Pattern"}) or bool(re.search(rf"\b({names})\b.*\bmatches\(", mine))
        if kind not in ("web address", "message", "SCADA function"):
            checks["time limit in this file"] = bool(re.search(r"(?i)setSoTimeout|time_?out|configureBlocking\(\s*false", code))
        checks["login or right in this file"] = project.guarded and kind == "web address" or bool(re.search(r"(?i)isUserInRole|hasRole|hasPermission|hasAuthority|@PreAuthorize|@Secured|@RolesAllowed|checkPermission|checkCallingPermission|getUserPrincipal|SecurityContext|login|password|hmac|\bMac\b|Signature", code))
        if kind in ("network server", "network client", "network", "remote call", "management (JMX)"):
            checks["encryption in this file"] = bool(re.search(r"SSL|https:|\bTLS|SslContext|ssl://|wss:", code))
    return {"file": u.path, "line": line, "function": m.scope, "kind": kind, "through": through, "checks": checks}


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
        print(f"{x['kind']:<31} {x['file']}:{x['line']} {x['function']}  via {x['through']}" + (f"  NOT SEEN: {', '.join(no)}" if no else ""))
    for k, v in r["protocols"].items():
        print(f"protocol {k}: {', '.join(v[:4])}")
    for x in r["other_languages"]:
        print(f"{'called from ' + x['called_from'] if 'called_from' in x else 'calls into ' + x['calls_into']}: {x['file']}:{x['line']} {x['function']}")
    print(f"{len(r['interfaces'])} interfaces, {len(r['protocols'])} protocols, {len(r['other_languages'])} links to other languages. None were run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
