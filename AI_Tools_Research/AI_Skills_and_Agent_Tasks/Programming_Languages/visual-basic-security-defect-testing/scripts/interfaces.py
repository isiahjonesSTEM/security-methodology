#!/usr/bin/env python3
"""List every place outside data enters or leaves a Visual Basic project, and what checks are visible there.

  python3 interfaces.py TARGET [--out interfaces.json]

Covers typed input, cells, tags, web pages and web addresses, network, serial and bus, files, databases, mail, registry, started
programs, scripts, Windows calls, COM and ActiveX, macros that start by themselves, timers, services, and the ICS, OT and IoT
protocols the code speaks. "Checks" are what the source shows. Only a test shows what really happens.
Exit codes: 0 = done, 2 = error.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan             # noqa: E402
import vbfiles          # noqa: E402
import vbflow           # noqa: E402
from look import const, is_test, link, nodes, text_of, val     # noqa: E402
from vbmodel import dotted          # noqa: E402

NAMES = {"shell": "started program", "shellexecute": "started program", "createprocess": "started program", "inputbox": "keyboard", "command": "command line", "arguments": "command line", "getcommandlineargs": "command line", "environ": "environment", "getenvironmentvariable": "environment",
         "regread": "registry", "regwrite": "registry", "regdelete": "registry", "getsetting": "registry", "savesetting": "registry", "opentextfile": "file", "createtextfile": "file", "readalltext": "file", "readallbytes": "file", "readalllines": "file", "writealltext": "file", "writeallbytes": "file", "appendalltext": "file", "filecopy": "file", "copyfile": "file", "kill": "file", "deletefile": "file",
         "execute": "script or expression", "executeglobal": "script or expression", "eval": "script or expression", "smarttags": "plant value", "hmiruntime": "plant value", "getobject": "COM", "getdata": "network", "getfirst": "serial or bus", "readexisting": "serial or bus", "senddata": "network",
         "createmessage": "mail", "clipboard": "clipboard", "application.run": "script or expression", "loadlibrary": "loaded code", "loadfrom": "loaded code", "loadfile": "loaded code", "sendkeys": "another window", "appactivate": "another window", "ontime": "timer", "webservice": "network client", "followhyperlink": "network client"}
OBJECTS = [(r"^(adodb|adox|dao|rdo|oracleinprocserver|adomd)\b", "database"), (r"^(msxml2|microsoft\.xmlhttp|winhttp|msxml3|inetctls|internetexplorer)", "network client"), (r"^(outlook|cdo|cdonts|jmail|persits|lotus|notes)\b", "mail"), (r"^(wscript\.shell|shell\.application|wbemscripting)", "started program"), (r"^(scripting\.filesystemobject|adodb\.stream)", "file"),
           (r"^(mscommlib|mscomm|netcomm)", "serial or bus"), (r"^(mswinsock|winsock)", "network"), (r"^(msscriptcontrol|vbscript\.regexp0)", "script or expression"), (r"^(opc\.?automation|opcserver|rslinx|rsi\.|kepware|matrikon|iconics|wonderware|intouch|aa|ifix|fixmmi|proficy|wincc|ccagent|movicon|citect|proface)", "plant value"), (r"^(msmq|mqtt|mosquitto)", "message"), (r"^(excel|word|powerpoint|access|visio|msproject|autocad)\.application", "COM")]
NET = {"network server": {"tcplistener", "httplistener", "servicehost", "udpclient", "webservicehost", "tcpchannel", "httpchannel"}, "network client": {"tcpclient", "httpclient", "webclient", "smtpclient", "clientwebsocket", "httpwebrequest"}, "network": {"socket", "sslstream", "ping", "networkstream"}, "serial or bus": {"serialport"},
       "stored object": {"binaryformatter", "soapformatter", "netdatacontractserializer", "losformatter", "objectstateformatter", "javascriptserializer", "xmlserializer", "datacontractserializer"}, "pipe or shared memory": {"namedpipeserverstream", "namedpipeclientstream"}, "file": {"filestream", "streamreader", "streamwriter", "ziparchive", "filesystemwatcher"},
       "started program": {"processstartinfo"}, "database": {"sqlconnection", "oledbconnection", "odbcconnection", "oracleconnection", "mysqlconnection", "npgsqlconnection", "sqliteconnection"}, "directory service": {"directoryentry", "directorysearcher"}, "message": {"messagequeue"}}
EVENTS = [(r"_(dataarrival|connectionrequest)$", "network"), (r"_(oncomm|datareceived)$", "serial or bus"), (r"_(ontimer|timer|tick|elapsed)$", "timer"), (r"_(datachange|asyncreadcomplete|valuechange)$|^on(click|change)?_?tag", "plant value"), (r"^(auto_?open|auto_?exec|auto_?close|workbook_(open|activate|beforeclose|beforesave)|document_(open|new|close)|application_(startup|newmail\w*|itemsend))$", "macro that starts by itself"),
          (r"^worksheet_(change|calculate|followhyperlink|selectionchange|beforedoubleclick)$|^workbook_sheet", "cell"), (r"_(oledragdrop|dragdrop)$", "file"), (r"_statechange$|_navigatecomplete2?$|_beforenavigate2?$", "web page in an app")]
FROM = {vbflow.WEB: "web address", vbflow.NET_: "network", vbflow.TAG: "plant value", vbflow.ARGS: "command line", vbflow.FILE: "file", vbflow.HAND: "operator input", vbflow.ENV_: "environment", vbflow.REG: "registry", vbflow.CELL: "cell", vbflow.BASE: "database"}
PROTOCOLS = {"modbus-tcp": (502, r"modbus|mbmaster|wsmbt|wsmbs"), "modbus-rtu": (0, r"modbus\w*(serial|rtu)|mbmasterrtu|\bcrc16\b|&HA001"), "ethernet-ip-cip": (44818, r"libplctag|ethernetip|advancedhmi|\bcip\b|rslinx"), "s7comm": (0, r"sharp7|snap7|libnodave|prodave|s7\.net|s7netplus|\bs7client"), "dnp3": (20000, r"dnp3"), "iec-60870-5-104": (2404, r"lib60870|iec60870|iec104"), "iec-61850-mms": (0, r"iec61850"),
             "bacnet": (47808, r"bacnet"), "opc-ua": (4840, r"opc\.?ua|uaclient"), "opc-classic": (135, r"opcautomation|opcserver|opcgroup|opc\.automation|matrikon|opcitem"), "mqtt": (1883, r"mqtt|mosquitto"), "canopen": (0, r"canopen"), "can-j1939": (0, r"pcanbasic|canlib|vxlapi|j1939|canopenport"), "knx": (3671, r"\bknx|falcon"), "dlms-cosem": (4059, r"gurux|dlms|cosem"), "beckhoff-ads": (48898, r"twincat|tcads|adsocx|beckhoff"), "omron-fins": (9600, r"omron|\bfins|cxserver"),
             "mitsubishi-slmp": (5007, r"actutltype|actprogtype|melsec|slmp|mxcomponent"), "hostlink": (0, r"hostlink|@00r[dr]"), "df1": (0, r"\bdf1\b|df1comm"), "dde": (0, r"ddeinitiate|linkmode|linktopic|linkexecute"), "http": (0, r"xmlhttp|winhttp|httpclient|system\.net\.http|webclient|response\.write"), "ldap": (389, r"ldap://|directoryservices|adsi"), "smtp": (25, r"cdo\.message|cdosys|smtpclient"), "ftp": (21, r"ftpputfile|ftpgetfile|ftpwebrequest|\bftp://"), "telnet": (23, r"\btelnet\b"), "snmp": (161, r"snmp"), "wmi": (0, r"winmgmts"), "gpib-visa": (0, r"\bvisa32|viopen|gpib|ilwrt|visacomlib")}
CHECKED = {"network server", "network client", "network", "web address", "message", "serial or bus", "plant value", "operator input", "keyboard", "cell", "file", "command line"}


def read(root):
    """Project with every value followed, as the scan sees it."""
    found = vbfiles.read(os.path.abspath(root))[1]
    project = vbflow.Project(found.units)
    scan.follow(project, found.problems)
    for u in found.units:
        link(u)
    return project, found.units


def door(u, p):
    """(kind, through) when something outside calls this procedure directly."""
    for look, kind in EVENTS:
        if re.search(look, p.low):
            return kind, p.name
    notes = " ".join(str(getattr(a, "low", a)) for a in p.annos).lower()
    if "webmethod" in notes or "operationcontract" in notes or re.search(r"\bhttp(get|post|put|delete)\b", notes):
        return "web address", p.name
    if u.page in ("asp", "page", "inline"):
        return ("web address", u.path) if p.kind == "script" or re.search(r"(?i)page_load|_click$", p.name) else None
    if p.low == "main" and p.params and u.net:
        return "command line", "Main"
    if u.net and p.low in ("onstart", "oncustomcommand") and "overrides" in p.mods:
        return "Windows service", p.name
    if u.net and "comvisible" in " ".join(str(getattr(a, "low", a)) for a in getattr(p.owner, "annos", ())).lower() and p.public:
        return "COM", f"ComVisible {p.name}"
    if u.dialect == "vba" and p.kind == "function" and p.public and p.params and getattr(u, "book", "") and u.top.kind == "module":
        return "cell", f"={p.name}() in a formula"
    return None


def row(u, p, kind, line, through):
    checks = {}
    if kind in CHECKED:
        mine, code = text_of(p), "\n".join(u.lines)
        checks["length, range or type compared"] = bool(re.search(r"(?i)[<>]=?\s*[\w.(]+|\bIsNumeric\(|\bIsDate\(|TryParse|\bSelect\s+Case\b|\bLen\(.{0,40}[<>=]|\.Test\(|IsMatch\(|\bLike\b", mine))
        if kind in ("network server", "network client", "network", "serial or bus"):
            checks["time limit in this file"] = bool(re.search(r"(?i)time_?out|SetTimeouts|CancelAfter|DateDiff|\bTimer\b", code))
            checks["encryption in this file"] = bool(re.search(r"(?i)https:|\bssl|\btls|SecurityMode\.(Transport|Message)", code))
        if kind in ("web address", "network", "network server", "plant value"):
            checks["login or right in this file"] = bool(re.search(r"(?i)session\(|isinrole|isauthenticated|<Authorize|userlevel|checkuser|haspermission|getuser|accesslevel|login|UserName", code))
    return {"file": u.path, "line": line, "function": p.scope, "kind": kind, "through": through, "checks": checks}


def survey(root, ready=None):
    project, units = ready or read(root)
    rows, protocols, foreign = [], {}, []
    for u in units:
        if is_test(u.path):
            continue
        for t in u.types:
            for d in t.declares:
                rows.append({"file": u.path, "line": d.line, "function": f"{t.path}.{d.name}" if t.name else d.name, "kind": "Windows or native code", "through": f"Declare {d.name} Lib {d.lib}", "checks": {}})
                if not re.match(r"(?i)\"?(kernel32|user32|gdi32|advapi32|shell32|ole32|oleaut32|comdlg32|winmm|ws2_32|wsock32|wininet|version|psapi|ntdll|comctl32|winspool\.drv|urlmon|crypt32|netapi32|mpr|iphlpapi|msvbvm60|shlwapi|secur32|bcrypt)\b", d.lib or ""):
                    foreign.append({"file": u.path, "line": d.line, "function": d.name, "calls_into": f"native code in {d.lib}"})
        for low, (kind, _, line, *_) in u.controls.items():
            for look, what in OBJECTS:
                if re.search(look, kind.lower()):
                    rows.append({"file": u.path, "line": line, "function": f"{u.top.name}.<form>", "kind": what, "through": f"control {kind}", "checks": {}})
                    break
        for p in u.procs:
            got = door(u, p)
            if got:
                rows.append(row(u, p, got[0], p.line, got[1]))
            if p.body is None:
                continue
            for e in nodes(p, "Call", "Name", "Field"):
                full = dotted(e).lower() or getattr(e, "low", "")
                low = getattr(e, "low", "")
                kind = NAMES.get(full) or (NAMES.get(low) if getattr(e, "target", None) is None or low not in ("command", "execute", "eval", "arguments", "clipboard") else "command line" if full.startswith("wscript.arguments") else None)
                if low == "start" and full.endswith("process.start"):
                    kind = "started program"
                if low in ("run", "exec") and val(getattr(e, "target", None)) is not None and re.search(r"wscript\.shell|wshshell", val(e.target).t):
                    kind = "started program"
                if kind == "script or expression" and u.dialect != "vbs" and full != "application.run":
                    kind = None
                if low in ("createobject",) and e.args:
                    name = const(e.args[0])
                    if isinstance(name, str) and name.lower() in ("scripting.dictionary", "vbscript.regexp", "system.collections.arraylist"):
                        continue
                    kind = next((k for look, k in OBJECTS if isinstance(name, str) and re.search(look, name.lower())), "COM")
                    low = f"CreateObject {name}" if isinstance(name, str) else "CreateObject"
                if kind and not (kind == "command line" and getattr(e, "goes", None)):
                    rows.append(row(u, p, kind, e.line, low if " " in low else dotted(e) or e.name))
                    continue
                v = val(e)
                own = v.taint - (val(e.target).taint if getattr(e, "target", None) is not None and val(e.target) is not None else frozenset()) if v is not None and e.k in ("Call", "Field") else frozenset()
                for a in getattr(e, "args", ()):
                    x = val(getattr(a, "e", a))
                    own -= x.taint if x is not None else frozenset()
                if getattr(e, "goes", None) is None:
                    for s in own:
                        if s in FROM:
                            rows.append(row(u, p, FROM[s], e.line, (dotted(e) or getattr(e, "name", "")).split("(")[0][:60]))
            for e in nodes(p, "New"):
                name = str(getattr(e, "type", "") or "").lower()
                kind = next((k for k, names in NET.items() if name.rsplit(".", 1)[-1] in names), None) if u.net else next((k for look, k in OBJECTS if re.search(look, name)), None)
                if kind:
                    rows.append(row(u, p, kind, e.line, f"New {e.type}"))
            for f in nodes(p, "File"):
                if getattr(f, "what", "") == "open":
                    rows.append(row(u, p, "file", f.line, "Open"))
        words = u.path + "\n" + u.source
        for name, (port, look) in PROTOCOLS.items():
            if re.search(look, words, re.I) or port and re.search(rf"(?i:port)\w*\W{{0,24}}\b{port}\b|(?i:connect)\w*\W[^\n]*,\s*{port}\b|:{port}\b", words):
                protocols.setdefault(name, [])
                if u.path not in protocols[name]:
                    protocols[name].append(u.path)
    seen, out = set(), []
    for r in rows:
        key = (r["file"], r["function"], r["kind"], r["through"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    where = {"COM": "any COM client", "cell": "a formula in a sheet"}
    foreign += [{"file": r["file"], "line": r["line"], "function": r["function"], "called_from": where[r["kind"]]} for r in out if r["kind"] in where and (r["through"].startswith(("ComVisible", "=")))]
    return {"interfaces": out, "protocols": {k: v[:10] for k, v in sorted(protocols.items())}, "other_languages": foreign}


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
        print(f"{x['kind']:<28} {x['file']}:{x['line']} {x['function']}  via {x['through']}" + (f"  NOT SEEN: {', '.join(no)}" if no else ""))
    for k, v in r["protocols"].items():
        print(f"protocol {k}: {', '.join(v[:4])}")
    for x in r["other_languages"]:
        print(f"{'called from ' + x['called_from'] if 'called_from' in x else 'calls into ' + x['calls_into']}: {x['file']}:{x['line']} {x['function']}")
    print(f"{len(r['interfaces'])} interfaces, {len(r['protocols'])} protocols, {len(r['other_languages'])} links to other languages. None were run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
