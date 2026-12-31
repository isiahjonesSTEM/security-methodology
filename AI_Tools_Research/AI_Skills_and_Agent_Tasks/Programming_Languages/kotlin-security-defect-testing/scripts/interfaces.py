#!/usr/bin/env python3
"""List every place outside data enters or leaves a Kotlin project, and what checks are visible there.

  python3 interfaces.py TARGET [--out interfaces.json]

Covers web addresses of servers, the open parts of Android apps (screens, services, receivers, providers, links, web pages,
notifications, widgets), Bluetooth, NFC, USB and serial, barcodes, brokers and push, raw network, files, archives, databases,
settings, stored data, started programs, scripts, native code, Swift, JavaScript and Java, command lines, scheduled work,
writes to a plant, and the ICS, OT and IoT protocols the code speaks. "Checks" are what the source shows. Only a test shows
what really happens. Exit codes: 0 = done, 2 = error.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks_sec       # noqa: E402
import ktapi            # noqa: E402
import ktlook           # noqa: E402
import kttypes          # noqa: E402
import scan             # noqa: E402
from ktlook import name_of, nodes, tname     # noqa: E402

LABEL = {"web": "web address", "net": "network", "msg": "message", "device": "device value", "udp": "network", "app": "another app", "user": "typed by a person", "stdin": "keyboard", "args": "command line", "env": "environment", "file": "file or archive", "zip": "file or archive", "db": "database"}
CALLS = [(k, re.compile(v)) for k, v in (
    ("network server", r"^io\.ktor\.server\.engine\.embeddedServer$|^java\.net\.(ServerSocket|DatagramSocket|MulticastSocket)(\.<init>|\.accept)?$|^javax\.net\.ssl\.SSLServerSocketFactory\.|TcpSocketBuilder\.bind$|UDPSocketBuilder\.bind$|^com\.sun\.net\.httpserver\.HttpServer\.create$|^fi\.iki\.elonen\.NanoHTTPD|^io\.netty\.bootstrap\.ServerBootstrap\.bind$|^org\.springframework\.boot\.runApplication$|openGattServer$|listenUsing\w*Rfcomm\w*$"),
    ("network client", r"^java\.net\.(Socket|URL\.openConnection|URL\.openStream)$|^java\.net\.(Socket\.<init>|URL\.<init>)|^okhttp3\.OkHttpClient\.newCall$|^io\.ktor\.client\.HttpClient$|^io\.ktor\.client\.request\.\w+$|^retrofit2\.Retrofit\.create$|TcpSocketBuilder\.connect$|^java\.net\.http\.HttpClient\.|^org\.springframework\.web\.(client|reactive)\.\S*(create|build|getForObject|exchange)$"),
    ("message", r"(\.(subscribe|subscribeWith|basicConsume))$"),
    ("message sent", r"(IMqttClient|MqttClient|MqttAsyncClient|KafkaProducer|KafkaTemplate|RabbitTemplate|rabbitmq\.client\.Channel|Mqtt[35]\w*Client)\.(publish|publishWith|send|convertAndSend|basicPublish)$"),
    ("Bluetooth", r"^android\.bluetooth\.\S*(connectGatt|startScan|createRfcommSocketToServiceRecord|createInsecureRfcommSocketToServiceRecord|setCharacteristicNotification|createBond)$|^com\.juul\.kable\."),
    ("NFC", r"^android\.nfc\.\S*(enableForegroundDispatch|enableReaderMode|transceive|writeNdefMessage|getNdefMessage|connect)$"),
    ("serial or bus", r"^com\.(fazecast\.jSerialComm|hoho\.android\.usbserial)\.\S+|^android\.hardware\.usb\.\S*(openDevice|bulkTransfer|controlTransfer|claimInterface)$|^com\.pi4j\.|^java\.nio\.\S*mapped$"),
    ("camera, microphone or place", r"^android\.(hardware\.Camera|media\.(MediaRecorder|AudioRecord)|location\.LocationManager)\S*|^androidx\.camera\.\S*bindToLifecycle$|FusedLocationProviderClient\.\w+$|BarcodeScanner\.process$"),
    ("database", r"^java\.sql\.DriverManager\.getConnection$|^org\.jetbrains\.exposed\.\S*Database\S*connect$|^androidx\.room\.Room\.\w+|^android\.\S*(openOrCreateDatabase|openDatabase|getWritableDatabase|getReadableDatabase)$|^com\.zaxxer\.hikari\.HikariDataSource"),
    ("settings on the phone", r"getSharedPreferences$|getDefaultSharedPreferences$|preferencesDataStore$|EncryptedSharedPreferences\.create$|PreferenceManager\."),
    ("clipboard", r"ClipboardManager\.(setPrimaryClip|getPrimaryClip|setText|getText)$"),
    ("web page in the app", r"^android\.webkit\.WebView\.(loadUrl|loadData|loadDataWithBaseURL|evaluateJavascript|addJavascriptInterface|postWebMessage)$"),
    ("another app", r"\.(startActivity|startActivityForResult|sendBroadcast|sendOrderedBroadcast|bindService|startService|startForegroundService|registerReceiver)$|ContentResolver\.(query|insert|update|delete|openInputStream|openOutputStream|call)$|ActivityResultLauncher\.launch$"),
    ("started program", r"^java\.lang\.Runtime\.exec$|^java\.lang\.ProcessBuilder(\.<init>|\.start)?$|^org\.zeroturnaround\.exec|^platform\.posix\.(system|popen|execv\w*|posix_spawn)$"),
    ("loaded code", r"(DexClassLoader|PathClassLoader|URLClassLoader|InMemoryDexClassLoader)(\.<init>)?$|^java\.lang\.System\.(load|loadLibrary)$|^java\.lang\.Class\.forName$"),
    ("script or expression", r"ScriptEngine\.eval$|BasicJvmScriptingHost\S*\.eval$|SpelExpressionParser\S*parse\w+$|^groovy\.lang\.GroovyShell"),
    ("stored data", r"^java\.io\.ObjectInputStream(\.<init>|\.readObject)?$|^com\.thoughtworks\.xstream|^org\.yaml\.snakeyaml\.Yaml\.load\w*$|^com\.esotericsoftware\.kryo"),
    ("file or archive", r"^kotlin\.io\.(\w+\.)?(writeText|writeBytes|appendText|copyTo|deleteRecursively|outputStream|printWriter|bufferedWriter)$|^java\.nio\.file\.Files\.(write\w*|copy|move|delete\w*|create\w+|newOutputStream)$|^java\.util\.(zip|jar)\.\w+(\.<init>)?$|^java\.io\.File(Output|Input)Stream(\.<init>)?$|^okio\.FileSystem\."),
    ("timer", r"WorkManager\.enqueue\w*$|AlarmManager\.set\w*$|JobScheduler\.schedule$|^java\.util\.Timer\.\w+|ScheduledExecutorService\.schedule\w*$|^kotlin\.concurrent\.(timer|fixedRateTimer)$|Handler\.postDelayed$"),
    ("log", r"^android\.util\.Log\.\w+$"))]
QUIET = {"log", "environment"}
ANNOTATED = {"RequestMapping": "web address", "GetMapping": "web address", "PostMapping": "web address", "PutMapping": "web address", "DeleteMapping": "web address", "PatchMapping": "web address", "GET": "web address", "POST": "web address", "PUT": "web address", "DELETE": "web address", "PATCH": "web address", "QueryMapping": "web address", "MutationMapping": "web address",
             "MessageMapping": "message", "KafkaListener": "message", "RabbitListener": "message", "JmsListener": "message", "SqsListener": "message", "MqttListener": "message", "Incoming": "message", "EventListener": "event inside the program", "Scheduled": "timer", "JavascriptInterface": "web page in the app", "JsExport": "called from JavaScript", "WasmExport": "called from WebAssembly",
             "CName": "called from C or Swift", "ObjCName": "called from C or Swift", "ShellMethod": "command line", "Command": "command line"}
DOORS = {"onReceive": "another app", "onNewIntent": "another app", "onStartCommand": "another app", "onBind": "another app", "onHandleIntent": "another app", "onHandleWork": "another app", "query": "another app", "insert": "another app", "update": "another app", "delete": "another app", "call": "another app", "openFile": "another app", "onActivityResult": "another app",
         "onMessageReceived": "message", "messageArrived": "message", "onMessage": "message", "doWork": "timer", "onStartJob": "timer", "onCharacteristicChanged": "Bluetooth", "onCharacteristicRead": "Bluetooth", "onCharacteristicWriteRequest": "Bluetooth", "onDescriptorWriteRequest": "Bluetooth", "onScanResult": "Bluetooth", "processCommandApdu": "NFC", "onTagDiscovered": "NFC",
         "onNewData": "serial or bus", "serialEvent": "serial or bus", "onAccessibilityEvent": "screens of other apps", "onNotificationPosted": "notifications of other apps", "onUpdate": "widget", "shouldOverrideUrlLoading": "web page in the app", "channelRead0": "network", "channelRead": "network", "doGet": "web address", "doPost": "web address"}
PARENTS = re.compile(r"(Activity|Service|Receiver|Provider|Worker|Fragment|Callback|Listener|Handler|Servlet|WebViewClient|WebSocketListener|TileService|NanoHTTPD|Module)$")
SCREENS = {"Activity", "AppCompatActivity", "ComponentActivity", "FragmentActivity"}
PROTOCOLS = {"modbus-tcp": (502, r"modbus"), "modbus-rtu": (0, r"ModbusSerial|modbus\.serial|ModbusRtu"), "ethernet-ip-cip": (44818, r"ethernet_?ip|\bcip\b|etherip"), "s7comm": (0, r"moka7|snap7|s7connector|\bs7\b"), "dnp3": (20000, r"dnp3"), "iec-60870-5-104": (2404, r"j60870|iec60870|iec104"), "iec-61850-mms": (0, r"iec61850"),
             "bacnet": (47808, r"bacnet"), "opc-ua": (4840, r"opcua|eclipse\.milo"), "opc-classic": (135, r"opcda|jinterop"), "mqtt": (1883, r"mqtt|sparkplug"), "coap-lwm2m": (5683, r"californium|\bcoap|leshan"), "canopen": (0, r"canopen"), "can-j1939": (0, r"j1939|socketcan|\bobd"), "zigbee": (0, r"zigbee"), "thread-matter": (0, r"\bmatter\b|chip\.devicecontroller|threadnetwork"),
             "bluetooth-gatt": (0, r"android\.bluetooth|juul\.kable|nordicsemi|rxandroidble|bluetoothgatt"), "nfc": (0, r"android\.nfc"), "knx": (3671, r"calimero|\bknx"), "fox-obix": (1911, r"javax\.baja|com\.tridium"), "dlms-cosem": (4059, r"dlms|cosem|gurux"), "beckhoff-ads": (48898, r"\bads\b|twincat"), "omron-fins": (9600, r"\bfins"), "mitsubishi-slmp": (5007, r"slmp|melsec"),
             "ocpp": (0, r"ocpp|chargetime"), "hart": (5094, r"hart_?ip|\bhart\b"), "iec-62056-21": (0, r"j62056"), "plc4x": (0, r"apache\.plc4x"), "dds": (7400, r"\bdds\b|fastdds"), "grpc": (50051, r"io\.grpc"), "amqp": (5672, r"rabbitmq|\bamqp"), "kafka": (9092, r"apache\.kafka|springframework\.kafka"), "websocket": (0, r"websocket"),
             "http": (0, r"io\.ktor|okhttp3|retrofit2|java\.net\.http|HttpURLConnection|springframework\.web|servlet"), "ldap": (389, r"naming\.ldap|naming\.directory|unboundid"), "ssh": (0, r"jsch|sshj|apache\.sshd"), "ftp-tftp": (69, r"net\.ftp|net\.tftp"), "snmp": (161, r"snmp4j"), "syslog": (514, r"syslog"), "ntp": (123, r"net\.ntp|truetime|sntp"), "tls-dtls": (0, r"javax\.net\.ssl")}
CHECKED = {"network server", "network client", "network", "web address", "message", "another app", "web page in the app", "Bluetooth", "NFC", "serial or bus", "device value", "write to the plant"}


def read(root):
    """Project with every name and call resolved, as the scan sees it."""
    base, units, problems = scan.read_project(os.path.abspath(root))
    project = kttypes.Project(units)
    project.base = base
    scan.settings(units, project)
    for u in units:
        try:
            kttypes.Checker(project, u).run()
        except (IndexError, KeyError, AttributeError, TypeError, ValueError, StopIteration, RecursionError) as exc:
            problems.append({"file": u.path, "reason": f"types not found out: {type(exc).__name__}: {exc}"})
        ktlook.link(u)
    return project, units


def door(f, project):
    """(kind, through) when something outside calls this function directly."""
    c = ktlook.taker(f)
    if c is not None and c.callee.startswith("io.ktor.server") and name_of(c) in checks_sec.ROUTES:
        path = ktlook.arg(c, 0, "path")
        path = ktlook.fixed_text(path) if path is not None else None
        return "web address", f"{name_of(c)} {path or ''}".strip()
    hit = next((a for a in f.annos if a.name.rsplit(".", 1)[-1] in ANNOTATED), None)
    if hit is not None:
        n = hit.name.rsplit(".", 1)[-1]
        words = f.unit.text(hit.line, hit.line + 1)
        if f.cls is not None and f.cls.kind == "interface" and n in ("GET", "POST", "PUT", "DELETE", "PATCH"):
            return None                             # Retrofit: the program asks, it does not answer
        path = re.search(rf'{n}\([^")]*"([^"]*)"', words)
        return ANNOTATED[n], f"@{n}" + (f" {path[1]}" if path else "")
    if f.kind != "fun":
        return None
    if f.name == "main" and f.cls is None and f.recv_type is None:
        return "command line", "main"
    if "external" in f.mods:
        return "calls into C", "external fun"
    if f.cls is None:
        return None
    above = ktlook.kinds_of(f.cls, project) if "override" in f.mods else ()
    if f.name in DOORS and any(PARENTS.search(x) for x in above):
        return DOORS[f.name], f"{next(x for x in sorted(above, key=len) if PARENTS.search(x)).rsplit('.', 1)[-1]}.{f.name}"
    if f.name == "onCreate" and SCREENS & {x.rsplit(".", 1)[-1] for x in above}:
        return "another app", "Activity.onCreate"
    return None


def survey(root, ready=None):
    project, units = ready or read(root)
    rows, protocols = [], {}
    for u in units:
        if ktlook.is_test(u.path) or u.script and u.path.endswith(".gradle.kts"):
            continue
        for f in u.funcs:
            got = door(f, project)
            if got:
                rows.append(row(u, f, got[0], f.line, got[1], project))
            if f.body is None:
                continue
            for c in nodes(f, "Call"):
                name = c.callee or ""
                short = name.rsplit(".", 1)[0].rsplit(".", 1)[-1] + "." + name_of(c) if "." in name else name_of(c)
                k = "write to the plant" if ktapi.writes_plant(c, name_of(c)) else next((k for k, look in CALLS if look.search(name)), None) or LABEL.get(ktapi.SOURCE_CALL.get(name))
                if k is None and f.unit.source.find("cinterop") >= 0 and re.match(r"platform\.(posix|\w+)\.", name):
                    k = "calls into C"
                if k and k not in QUIET:
                    rows.append(row(u, f, k, c.line, short, project))
            for s in nodes(f, "Sel"):
                key = f"{tname(s.x)}.{s.name}"
                k = LABEL.get(ktapi.SOURCE_PROP.get(key))
                if k and k not in QUIET and not (k == "web address" and got):
                    rows.append(row(u, f, k, s.line, f"{tname(s.x).rsplit('.', 1)[-1]}.{s.name}", project))
        words = u.path + "\n" + "\n".join(list(u.imports.values()) + u.stars)
        code = "\n".join(u.lines)
        for name, (port, look) in PROTOCOLS.items():
            if re.search(look, words, re.I) or port and re.search(rf"(?i:port)\w*\W{{0,24}}\b{port}\b|Socket\([^)]*\b{port}\b|:{port}\"", code):
                protocols.setdefault(name, []).append(u.path)
    seen, out = set(), []
    for r in rows:
        key = (r["file"], r["function"], r["kind"], r["through"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    foreign = [{"file": r["file"], "line": r["line"], "function": r["function"], "called_from": r["kind"].replace("called from ", "") if r["kind"].startswith("called from") else "JavaScript in the web page"} for r in out if r["kind"].startswith("called from") or r["through"] == "@JavascriptInterface"]
    foreign += [{"file": r["file"], "line": r["line"], "function": r["function"], "calls_into": "C or C++ through JNI" if r["through"] == "external fun" else "C through cinterop"} for r in out if r["kind"] == "calls into C"]
    return {"interfaces": out, "protocols": {k: v[:10] for k, v in sorted(protocols.items())}, "other_languages": foreign}


def row(u, f, kind, line, through, project):
    code, checks = "\n".join(u.lines), {}
    if kind in CHECKED:
        mine = ktlook.text(f)
        if kind not in ("network server", "network client"):
            checks["length or range compared"] = bool(re.search(r"[<>]=?\s*[\w.]+|\b(coerceIn|coerceAtMost|coerceAtLeast|require|check|matches|toIntOrNull|minOf|maxOf)\b|\bin\s+[\w.]+\.\.|(?i:valid(ate)?|in_?range)\w*\(|@(Valid|Size|Min|Max|Pattern)\b", mine))
        if kind not in ("web address", "message", "another app", "web page in the app"):
            checks["time limit in this file"] = bool(re.search(r"(?i)time_?out|soTimeout|postDelayed|withTimeout", code))
        if kind == "another app":
            checks["caller checked in this file"] = bool(re.search(r"checkCalling\w*Permission|enforceCalling\w*|callingPackage|getCallingUid|RECEIVER_NOT_EXPORTED|signature|setPackage|setClass|component\s*=", code))
        else:
            checks["login or right in this file"] = bool(project.settings.get("guarded")) and kind == "web address" or bool(re.search(r"(?i)auth|login|jwt|session|passw|credential|hmac|permission|\brole|token|createBond|BIOMETRIC", code))
        if kind in ("network server", "network client", "network", "message", "Bluetooth"):
            checks["encryption in this file"] = bool(re.search(r"(?i)tls|ssl|https:|wss:|mqtts:|PERMISSION_\w*ENCRYPTED|Cipher|createBond", code))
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
        print(f"{x['kind']:<24} {x['file']}:{x['line']} {x['function']}  via {x['through']}" + (f"  NOT SEEN: {', '.join(no)}" if no else ""))
    for k, v in r["protocols"].items():
        print(f"protocol {k}: {', '.join(v[:4])}")
    for x in r["other_languages"]:
        print(f"{'called from ' + x['called_from'] if 'called_from' in x else 'calls into ' + x['calls_into']}: {x['file']}:{x['line']} {x['function']}")
    print(f"{len(r['interfaces'])} interfaces, {len(r['protocols'])} protocols, {len(r['other_languages'])} links to other languages. None were run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
