#!/usr/bin/env python3
"""List every place outside data enters or leaves a C# project, and what checks are visible there.

  python3 interfaces.py TARGET [--out interfaces.json]

Covers web addresses, Web Forms, WCF, gRPC and SignalR, messages, network, pipes and shared memory, serial and bus, files,
databases, stored objects, scripts, started programs, native code, COM, loaded code, operator screens, services, scheduled
work, and the ICS, OT and IoT protocols the code speaks. "Checks" are what the source shows. Only a test shows what really happens.
Exit codes: 0 = done, 2 = error.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import csapi            # noqa: E402
import flow             # noqa: E402
import scan             # noqa: E402
from cslook import annos, body_text, kind as kind_of, link, nodes     # noqa: E402

TIMER = re.compile(r"^(ExecuteAsync|StartAsync|Execute)$")
KINDS = {"network server": {"TcpListener", "HttpListener", "ServiceHost", "WebServiceHost", "UdpClient", "HttpServer", "HttpSelfHostServer", "TcpServerChannel", "TcpChannel", "HttpChannel"},
         "network client": {"TcpClient", "HttpClient", "WebClient", "HttpRequestMessage", "RestClient", "ClientWebSocket", "SmtpClient", "FtpClient", "SftpClient", "SshClient", "HubConnectionBuilder", "ChannelFactory"}, "network": {"Socket", "SslStream", "NetworkStream", "Ping"},
         "stored object": {"BinaryFormatter", "SoapFormatter", "NetDataContractSerializer", "LosFormatter", "ObjectStateFormatter", "DataContractSerializer", "XmlSerializer", "JavaScriptSerializer", "XmlDictionaryReader", "ResXResourceReader", "ResourceReader"},
         "serial or bus": {"SerialPort", "SpiConnectionSettings", "I2cConnectionSettings", "GpioController"}, "pipe or shared memory": {"NamedPipeServerStream", "NamedPipeClientStream", "AnonymousPipeServerStream", "EventWaitHandle", "IpcChannel", "IpcServerChannel"},
         "file or archive": {"FileStream", "StreamReader", "StreamWriter", "BinaryReader", "ZipArchive", "FileSystemWatcher", "FileInfo"}, "started program": {"ProcessStartInfo"}, "script or expression": {"CSharpCodeProvider", "VBCodeProvider", "V8ScriptEngine", "Jint.Engine", "DataTable0", "XslCompiledTransform", "PowerShell"},
         "loaded code": {"AssemblyLoadContext", "AssemblyDependencyResolver", "DirectoryCatalog"}, "database": {"SqlConnection", "OleDbConnection", "OdbcConnection", "OracleConnection", "MySqlConnection", "NpgsqlConnection", "SqliteConnection", "SQLiteConnection", "SqlCeConnection"}, "directory service": {"DirectoryEntry", "DirectorySearcher", "LdapConnection", "PrincipalContext"},
         "message": {"MqttFactory", "MqttClientFactory", "MqttClient", "MessageQueue", "ServiceBusClient", "ConnectionFactory"}}
CALLS = {("Process", "Start"): "started program", ("Assembly", "Load"): "loaded code", ("Assembly", "LoadFrom"): "loaded code", ("Assembly", "LoadFile"): "loaded code", ("Assembly", "UnsafeLoadFrom"): "loaded code", ("AssemblyLoadContext", "LoadFromAssemblyPath"): "loaded code", ("Activator", "CreateInstanceFrom"): "loaded code",
         ("NativeLibrary", "Load"): "native code", ("Marshal", "GetDelegateForFunctionPointer"): "native code", ("Type", "GetTypeFromProgID"): "COM", ("Type", "GetTypeFromCLSID"): "COM", ("Marshal", "GetActiveObject"): "COM", ("PowerShell", "Create"): "script or expression", ("CSharpScript", "EvaluateAsync"): "script or expression", ("CSharpScript", "RunAsync"): "script or expression",
         ("MemoryMappedFile", "CreateOrOpen"): "pipe or shared memory", ("MemoryMappedFile", "CreateNew"): "pipe or shared memory", ("MemoryMappedFile", "OpenExisting"): "pipe or shared memory", ("RemotingConfiguration", "RegisterWellKnownServiceType"): "remote call", ("Activator", "GetObject"): "remote call",
         ("WebRequest", "Create"): "network client", ("GrpcChannel", "ForAddress"): "network client", ("File", "WriteAllText"): "file or archive", ("File", "WriteAllBytes"): "file or archive", ("File", "AppendAllText"): "file or archive", ("ZipFile", "ExtractToDirectory"): "file or archive", ("ZipFile", "OpenRead"): "file or archive", ("BinaryFormatter", "Deserialize"): "stored object",
         ("JsonConvert", "DeserializeObject"): "stored object", ("JsonSerializer", "Deserialize"): "stored object", ("Registry", "SetValue"): "registry"}
FROM = {"web request": "web address", "network": "network", "serial line": "serial or bus", "plant value": "plant value", "command line": "command line", "file": "file or archive", "keyboard": "keyboard", "environment": "environment", "registry": "registry", "operator input": "operator input", "clipboard": "clipboard"}
MAPS = re.compile(r"^Map(Get|Post|Put|Delete|Patch|Methods|Hub|GrpcService|Controllers|Razor\w*|Blazor\w*|Fallback\w*|WebSocket\w*|HealthChecks)$")
PROTOCOLS = {"modbus-tcp": (502, r"modbus"), "modbus-rtu": (0, r"modbus\w*(serial|rtu)|SerialModbus"), "ethernet-ip-cip": (44818, r"libplctag|ethernetip|EEIP|Sres\.Net|\bcip\b"), "s7comm": (0, r"sharp7|snap7|S7\.Net|s7netplus|\bS7Client"), "dnp3": (20000, r"dnp3"),
             "iec-60870-5-104": (2404, r"lib60870|iec60870|iec104"), "iec-61850-mms": (0, r"iec61850"), "bacnet": (47808, r"bacnet"), "opc-ua": (4840, r"Opc\.Ua|opcfoundation|OpcLabs|Opc\.UaFx"), "opc-classic": (135, r"OPCAutomation|OpcRcw|Opc\.Da|TitaniumAS|OpcCom"),
             "mqtt": (1883, r"mqtt|sparkplug"), "coap-lwm2m": (5683, r"\bcoap|lwm2m"), "canopen": (0, r"canopen"), "can-j1939": (0, r"Peak\.Can|canlib|j1939|vxlapi|Ixxat"), "zigbee": (0, r"zigbee"), "bluetooth-gatt": (0, r"BluetoothLE|\bgatt|InTheHand\.Bluetooth"), "knx": (3671, r"\bknx"),
             "dlms-cosem": (4059, r"gurux|dlms|cosem"), "beckhoff-ads": (48898, r"TwinCAT|\bTcAds|Beckhoff"), "omron-fins": (9600, r"omron|\bfins"), "mitsubishi-slmp": (5007, r"melsec|slmp|mcprotocol"), "dds": (7400, r"\bdds\b|rtiomg|opensplice|fastdds"), "grpc": (50051, r"\bgrpc"), "amqp": (5672, r"rabbitmq|\bamqp|ServiceBus"),
             "kafka": (9092, r"confluent\.kafka"), "websocket": (0, r"websocket|signalr"), "http": (0, r"AspNetCore|System\.Web|HttpListener|HttpClient|System\.Net\.Http|HttpWebRequest"), "ldap": (389, r"DirectoryServices|ldap"), "wcf": (808, r"System\.ServiceModel|CoreWCF"), "net-remoting": (0, r"Runtime\.Remoting"),
             "snmp": (161, r"snmp"), "tls-dtls": (0, r"Net\.Security|Security\.Authentication|DotNetty\.Handlers\.Tls")}
CHECKED = {"network server", "network client", "network", "web address", "message", "remote call", "serial or bus", "plant value", "script of a screen", "pipe or shared memory"}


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
    names = set(annos(m))
    c = m.cls
    if names & {"DllImport", "LibraryImport"}:
        return "native code", "[DllImport]"
    if "UnmanagedCallersOnly" in names:
        return "called from native code", "[UnmanagedCallersOnly]"
    if "ExportMethod" in names:
        return "script of a screen", "[ExportMethod]"
    if "JSInvokable" in names:
        return "web page in an app", "[JSInvokable]"
    if "OperationContract" in names or any("OperationContract" in annos(q) and q.name == m.name for t in c.supers() for x in project.by_name.get(t.short, ()) if x.kind == "interface" for q in x.methods):
        return "remote call", f"WCF {m.name}"
    if "WebMethod" in names:
        return "web address", "[WebMethod]"
    web = getattr(m, "web", "") or ""
    if project.is_a(c, "Hub", "PersistentConnection", "WebSocketBehavior") and web:
        return "web address", f"SignalR {m.name}"
    if web == "web request":
        hit = sorted(names & csapi.WEB_METHODS)
        path = next((re.search(r'"([^"]*)"', "\n".join(c.unit.lines[a.line - 1:a.line])) for a in m.annos if a.short in hit), None)
        return "web address", (f"[{hit[0]}]" if hit else m.name) + (f" {path[1]}" if path else "")
    if web == "message" or m.name in csapi.MESSAGE_METHODS and m.params:
        return "message", f"{m.name}({m.params[0].type.short})" if m.params else m.name
    if web:
        return web if web in CHECKED else "network", m.name
    if project.is_a(c, "MarshalByRefObject") and "public" in m.mods and m.name[:1] != "<" and not m.prop and not project.is_a(c, "Form", "Control", "UserControl", "Component", "ServiceBase"):
        return "remote call", f".NET Remoting {m.name}"
    if m.name == "Main" and "static" in m.mods and m.params:
        return "command line", "Main"
    if project.is_a(c, "ServiceBase") and m.name in ("OnStart", "OnCustomCommand", "OnStop"):
        return "Windows service", m.name
    if project.is_a(c, "BackgroundService", "IHostedService", "IJob") and TIMER.match(m.name):
        return "timer", f"{c.name}.{m.name}"
    if m.name in ("ProcessRequest", "InvokeAsync", "Invoke") and any(re.search(r"HttpContext", p.type.short) for p in m.params):
        return "web address", m.name
    if m.name == "WndProc":
        return "window message", "WndProc"
    if "ComVisible" in annos(c) and "public" in m.mods and m.name[:1] != "<" and not m.prop:
        return "COM", f"[ComVisible] {c.name}"
    return None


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
                    short = kind_of(e.target) if e.target is not None else ""
                    k = CALLS.get((short, e.name)) or ("web address" if MAPS.match(e.name) and e.args and short not in ("Mapper", "IMapper") else None) or FROM.get(flow.Engine.lookup(csapi.SOURCES, short, e.name))
                    if k:
                        rows.append(row(u, m, k, e.line, f"{short}.{e.name}".strip("."), project))
                for e in nodes(m, "Field"):
                    k = FROM.get(flow.Engine.lookup(csapi.SOURCES, kind_of(e.target), e.name)) if e.target is not None else None
                    if k:
                        rows.append(row(u, m, k, e.line, f"{kind_of(e.target)}.{e.name}", project))
                for e in nodes(m, "New"):
                    for k, names in KINDS.items():
                        if e.type is not None and e.type.short in names:
                            rows.append(row(u, m, k, e.line, f"new {e.type.short}", project))
            for f in c.fields:
                if f.init is not None and f.init.k == "New" and c.methods:
                    name = f.type.short
                    for k, names in KINDS.items():
                        if name in names:
                            rows.append({"file": u.path, "line": f.line, "function": f"{c.full}.<field>", "kind": k, "through": f"new {name}", "checks": {}})
        words = u.path + "\n" + "\n".join(str(i[0]) for i in u.imports) + "\n" + " ".join(c.name for c in u.all_types)
        code = "\n".join(u.lines)
        for name, (port, look) in PROTOCOLS.items():
            if re.search(look, words, re.I) or port and re.search(rf"(?i:port)\w*\W{{0,24}}\b{port}\b|IPEndPoint\([^)]*\b{port}\b|Connect(?:Async)?\([^)]*\b{port}\b|TcpClient\([^)]*\b{port}\b|:{port}\b", code):
                protocols.setdefault(name, []).append(u.path)
    seen, out = set(), []
    for r in rows:
        key = (r["file"], r["function"], r["kind"], r["through"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    where = {"script of a screen": "scripts and events of the HMI", "web page in an app": "JavaScript in the web page", "COM": "any COM client", "called from native code": "C or C++"}
    foreign = [{"file": r["file"], "line": r["line"], "function": r["function"], "called_from": where[r["kind"]]} for r in out if r["kind"] in where and not r["through"].startswith("Type.")]
    foreign += [{"file": r["file"], "line": r["line"], "function": r["function"], "calls_into": "C or C++ through DllImport"} for r in out if r["through"] == "[DllImport]"]
    return {"interfaces": out, "protocols": {k: v[:10] for k, v in sorted(protocols.items())}, "other_languages": foreign}


def row(u, m, kind, line, through, project):
    code, checks = "\n".join(u.lines), {}
    if kind in CHECKED:
        mine = body_text(m) if m.body is not None else ""
        names = "|".join(re.escape(p.name) for p in m.params) or "$^"
        if kind not in ("network server", "network client"):
            checks["length or range compared"] = bool(re.search(r"[<>]=?\s*[\w.]+|\bMath\.(Min|Max|Clamp)|\.Length\b.{0,20}[<>=]|ModelState\.IsValid|TryValidate", mine)) or bool({a.short for p in m.params for a in p.annos} & {"Range", "StringLength", "MaxLength", "Required", "RegularExpression"}) or bool(re.search(rf"\b({names})\b.*\bIsMatch\(", mine))
        if kind not in ("web address", "message", "script of a screen"):
            checks["time limit in this file"] = bool(re.search(r"(?i)time_?out|CancellationTokenSource|CancelAfter", code))
        checks["login or right in this file"] = getattr(project, "guarded", False) and kind == "web address" or bool(re.search(r"(?i)\[Authorize|IsInRole|RequireAuthorization|AuthorizeAsync|IsAuthenticated|PrincipalPermission|HasClaim|ClaimsPrincipal|UserIdentity|Credentials|login|password|hmac|\bSignature", code))
        if kind in ("network server", "network client", "network", "remote call"):
            checks["encryption in this file"] = bool(re.search(r"Ssl|https:|\bTls|wss:|UseHttps|SecurityMode\.(Transport|Message|SignAndEncrypt)", code))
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
