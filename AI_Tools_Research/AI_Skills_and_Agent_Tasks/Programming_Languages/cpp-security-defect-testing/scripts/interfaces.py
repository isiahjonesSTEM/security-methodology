#!/usr/bin/env python3
"""List every place outside data enters or leaves a C++ project, and what checks are visible there.

  python3 interfaces.py TARGET [--out interfaces.json]

Covers the command line, environment, files, network, serial, shared memory, signals, interrupts, device control
calls, libraries offered to other languages, and the ICS, OT and IoT protocols the code speaks. "Checks" are what the
source shows. Only a test shows what really happens. Exit codes: 0 = done, 2 = error.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import flow             # noqa: E402
import scan             # noqa: E402
from cmodel import ids, text    # noqa: E402

KINDS = {"network": {"recv", "recvfrom", "recvmsg", "accept", "SSL_read", "mbedtls_ssl_read", "wolfSSL_read", "lwip_recv", "netconn_recv", "WSARecv", "pbuf_copy_partial", "->read_some", "->async_read_some", "->receive", "->async_receive", "->receive_from", "->receiveBytes", "->readAll", "->readDatagram", "->Receive", "asio::read", "boost::asio::read", "asio::async_read", "boost::asio::async_read"}, "network server": {"listen", "->listen", "->async_accept", "->Listen", "->BuildAndStart"}, "network client": {"connect", "SSL_connect", "curl_easy_perform", "getaddrinfo", "->connectToHost", "->async_connect", "->Connect"},
         "command line": {"getopt", "getopt_long"}, "environment": {"getenv", "secure_getenv"}, "file or device": {"fread", "fgets", "fgetc", "getc", "read", "pread", "mmap", "fscanf", "f_read"}, "keyboard or pipe": {"scanf", "gets", "getchar", "std::getline"},
         "serial or bus": {"tcsetattr", "HAL_UART_Receive", "HAL_UART_Receive_IT", "HAL_UART_Receive_DMA", "HAL_SPI_Receive", "HAL_I2C_Master_Receive", "HAL_CAN_GetRxMessage", "ReadFile", "libusb_bulk_transfer", "libusb_control_transfer", "uart_read_bytes"},
         "shared memory or message queue": {"shmat", "shm_open", "mq_receive", "msgrcv", "MapViewOfFile", "OpenFileMappingA"}, "device control": {"copy_from_user", "get_user", "strncpy_from_user", "ioctl"}, "started program": {"popen", "system", "execve", "execl", "execlp", "execv", "execvp", "posix_spawn", "CreateProcessA"},
         "loaded library": {"dlopen", "LoadLibraryA", "LoadLibraryExA"}, "database": {"sqlite3_open", "mysql_real_connect", "PQconnectdb", "SQLConnect"}, "stored object or message": {"->ParseFromArray", "->ParseFromString", "->ParseFromIstream", "->parse", "nlohmann::json::parse", "json::parse", "->ReadObject", "YAML::Load", "YAML::LoadFile"}, "component of another process (COM)": {"CoCreateInstance", "CoCreateInstanceEx", "CoRegisterClassObject"}, "message subscription": {"create_subscription", "->create_subscription", "->subscribe", "->Subscribe"}}
PROTOCOLS = {"modbus-tcp": (502, r"modbus.*tcp|\bmbap\b"), "modbus-rtu": (0, r"modbus.*rtu"), "ethernet-ip-cip": (44818, r"enip|ethernet_?ip|\bcip_"), "s7comm": (0, r"s7comm|snap7|\biso_?tsap"), "dnp3": (20000, r"dnp3"), "iec-60870-5-104": (2404, r"iec_?60870|iec_?104|cs104"),
             "iec-61850-mms": (0, r"iec_?61850|libiec61850|\bmms_"), "iec-61850-goose-sv": (0, r"\bgoose"), "bacnet": (47808, r"bacnet"), "opc-ua": (4840, r"open62541|\bUA_[A-Z]|opcua"), "mqtt": (1883, r"mqtt|mosquitto"), "coap-lwm2m": (5683, r"\bcoap"), "profinet": (34964, r"profinet|pnio"),
             "ethercat": (0, r"ethercat|\bec_slave"), "canopen": (0, r"canopen"), "can-j1939": (0, r"j1939|\bAF_CAN\b|HAL_CAN_"), "hart": (5094, r"\bhart_"), "zigbee": (0, r"zigbee|\bzcl_"), "lorawan": (0, r"lorawan|LoRaMac"), "bluetooth-gatt": (0, r"\bgatt|bt_gatt|esp_ble"), "tls-dtls": (0, r"\bSSL_CTX_|mbedtls_ssl_|wolfSSL_"),
             "ntp-ptp-irig": (123, r"\bs?ntp_|\bptp"), "omron-fins": (9600, r"\bfins"), "mitsubishi-slmp": (5007, r"slmp|melsec"), "beckhoff-ads": (48898, r"\bams_?net|\bads_"), "knx": (3671, r"\bknx"), "fox-obix": (1911, r"niagara|\bobix"), "dlms-cosem": (4059, r"dlms|cosem"),
             "opc-classic": (135, r"opcda|\bIOPC[A-Z]|opc_ae|opchda"), "dds": (7400, r"rclcpp|\bdds::|fastdds|fastrtps|ndds"), "grpc": (50051, r"grpcpp|\bgrpc::"), "amqp": (5672, r"\bamqp|proton/"), "websocket": (0, r"websocket"), "http": (0, r"httplib|boost/beast|cpprest|QNetworkAccess|crow\.h|drogon")}


def survey(root):
    base, units, _ = scan.read_project(os.path.abspath(root))
    project = flow.Project(units)
    rows, protocols, foreign = [], {}, []
    for u in units:
        for f in u.functions:
            if f.name in ("main", "wmain") and f.params:
                rows.append(row(u, f, "command line", f.line, "argv", project))
            for v in f.every:
                if v.pos >= 0 and v.init and re.search(r"(^|::)(w?ifstream|w?fstream|QFile|CFile)$", v.type):
                    rows.append(row(u, f, "file or device", v.line, v.base, project))
            for c in f.calls:
                plain_name = re.sub(r"<.*", "", c.name)
                for kind, names in KINDS.items():
                    if plain_name in names and not (kind == "file or device" and c.name == "read" and re.search("sock", text(c.args[0] if c.args else []))):
                        rows.append(row(u, f, kind, c.line, c.name, project))
            if f.name in project.interrupts:
                rows.append(row(u, f, "interrupt", f.line, f.name, project))
            if f.name in project.signals:
                rows.append(row(u, f, "signal", f.line, f.name, project))
            for p, why in project.taint[id(f)].items():
                if why.endswith("(assumed from its name)"):
                    rows.append(row(u, f, "message handler", f.line, f"{f.name}({p})", project))
                    break
            language = "Java or Android (JNI)" if f.name.startswith("Java_") else "Python" if any("PyObject" in p.type for p in f.params) else "WebAssembly" if any(x.text == "EMSCRIPTEN_KEEPALIVE" for x in f.head) else \
                "any language that loads the library" if any(x.text in ("__declspec", "DLL_EXPORT", "API_EXPORT", "EXPORT") for x in f.head) else "Node.js" if any("napi_env" in p.type for p in f.params) else None
            if language is None and not f.cls and not f.static and any(a < f.line < b for a, b in u.externs):
                language = "any language that loads the library"
            if language is None and re.search(r"STDMETHODIMP|STDMETHODCALLTYPE", f.ret + " " + " ".join(x.text for x in f.head)):
                language = "any program through COM"
            if language:
                foreign.append({"file": u.path, "line": f.line, "function": f.name, "called_from": language})
        for i, line in enumerate(u.lines, 1):
            m = re.match(r"\s*(PYBIND11_MODULE|NB_MODULE|BOOST_PYTHON_MODULE|NODE_API_MODULE|EMSCRIPTEN_BINDINGS|Q_INVOKABLE)\b\W*([\w ]*)", line)
            if m:
                foreign.append({"file": u.path, "line": i, "function": m[2].strip() or m[1], "called_from": {"Q": "QML or a web page (Qt)", "N": "Python" if m[1] == "NB_MODULE" else "Node.js", "E": "WebAssembly"}.get(m[1][0], "Python")})
        plain = u.source
        for name, (port, words) in PROTOCOLS.items():
            m = re.search(words, u.path + "\n" + "\n".join(d[2] for d in u.directives if d[1] == "include") + "\n" + " ".join(f.name for f in u.functions) + " " + " ".join({c.name for f in u.functions for c in f.calls}), re.I)
            n = re.search(rf"(?:port|PORT|htons\()\D{{0,24}}\b{port}\b", plain) if port else None
            if m or n:
                protocols.setdefault(name, []).append(u.path)
    seen, out = set(), []
    for r in rows:
        key = (r["file"], r["function"], r["kind"], r["through"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    return {"interfaces": out, "protocols": {k: v[:10] for k, v in sorted(protocols.items())}, "called_from_other_languages": foreign}


def row(u, f, kind, line, through, project):
    source = u.source
    incoming = kind in ("network", "message handler", "serial or bus", "file or device", "device control", "shared memory or message queue")
    checks = {}
    if incoming:
        values = [n for n in project.taint[id(f)]]
        checks["length or range compared"] = any(any(x.text in ("<", ">", "<=", ">=") for x in f.t[a:b]) and (set(ids(f.t[a:b])) & (set(values) | project.length_of.get(id(f), set()))) for _, a, b, _ in f.conds)
    if kind in ("network", "network server", "network client", "serial or bus"):
        checks["time limit in this file"] = bool(re.search(r"SO_RCVTIMEO|\bselect\b|\bpoll\b|epoll|VTIME|O_NONBLOCK|[tT]ime_?[oO]ut|TIMEOUT", source))
        checks["login or signature in this file"] = bool(re.search(r"auth|passw|login|hmac|signature|verify|certificate", source, re.I))
        checks["encryption in this file"] = bool(re.search(r"SSL_|mbedtls_ssl|wolfSSL|gnutls|dtls", source, re.I))
    return {"file": u.path, "line": line, "function": f.name, "kind": kind, "through": through, "checks": checks}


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
    for x in r["called_from_other_languages"]:
        print(f"called from {x['called_from']}: {x['file']}:{x['line']} {x['function']}")
    print(f"{len(r['interfaces'])} interfaces, {len(r['protocols'])} protocols, {len(r['called_from_other_languages'])} functions called from other languages. None were run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
