#!/usr/bin/env python3
"""List all that reads or writes the database, what goes in and out, and what checks are visible there.

  python3 interfaces.py TARGET [--engine "..."] [--facts facts.json] [--out interfaces.json]

Covers programs, web pages, reports, HMI and gateway projects, ETL packages, scripts, files that are imported or exported, links to other servers,
replication, jobs, queues, mail, web addresses, AI tools, and the controllers behind them. It also shows for each table who writes and who reads it.
"Checks" are what the text shows. Only a test shows what really happens. Exit codes: 0 = done, 2 = error.
"""
import argparse
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan                 # noqa: E402
from checks_logic import target      # noqa: E402
from checks_plant import AI, PLANT   # noqa: E402
from project import CONTROL, Context, bare, sources   # noqa: E402

WRITES = ("INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE", "UPSERT", "TRUNCATE", "BULK", "COPY", "LOAD")
PROTOCOLS = {"opc-ua": r"opc[-_ .]?ua|opcua|asyncua|UaExpert|open62541", "opc-classic": r"opc\.?da|OpenOPC|OPC\.Automation|opc[-_ ]hda", "modbus-tcp": r"modbus", "s7comm": r"snap7|s7comm|sharp7", "ethernet-ip": r"pycomm3|pylogix|libplctag|ethernet/?ip", "mqtt": r"mqtt|paho|sparkplug", "bacnet": r"bacnet|bac0", "dnp3": r"dnp3", "iec-104": r"iec.?60870|iec.?104", "tds": r"sqlcmd|pymssql|pyodbc|SqlConnection|jdbc:sqlserver|freetds",
             "postgresql": r"psycopg|asyncpg|npgsql|jdbc:postgresql|\bpsql\b", "mysql": r"pymysql|mysql\.connector|MySqlConnection|jdbc:mysql|\bmysqldump\b", "oracle-net": r"oracledb|cx_Oracle|OracleConnection|jdbc:oracle|sqlplus", "http": r"requests\.|http\.client|HttpClient|UTL_HTTP|net\.http_|axios|fetch\("}
KINDS = (("AI tool", AI), ("web page or service", r"(?i)@app\.(?:route|get|post)|flask|django|fastapi|express\(|\[Http(?:Get|Post)|@RestController|\$_(?:GET|POST)"), ("bridge to controllers", PLANT))
OUT = (("link to another server", r"\bOPENQUERY\b|\bOPENROWSET\b|DATABASE LINK|SP_ADDLINKEDSERVER|^CREATE SERVER|\bDBLINK\w* \(|FEDERATED|@\w+ "), ("file in", r"^BULK INSERT|\bCOPY \S+ .*FROM|^LOAD DATA|EXTERNAL TABLE|\bUTL_FILE\b"), ("file out", r"\bCOPY .* TO\b|INTO OUTFILE|^UNLOAD"), ("mail", r"SP_SEND_DBMAIL|UTL_SMTP|UTL_MAIL"), ("web address", r"UTL_HTTP|NET\.HTTP_|SP_OACREATE|SP_INVOKE_EXTERNAL_REST"),
       ("queue", r"\bRECEIVE\b|SEND ON CONVERSATION|DBMS_AQ\.|^NOTIFY|^LISTEN|PG_NOTIFY"), ("copy to another database", r"PUBLICATION|SUBSCRIPTION|SP_ADDARTICLE|SP_CDC_ENABLE|CHANGE (?:MASTER|REPLICATION)"), ("job", r"SP_ADD_JOB\b|DBMS_SCHEDULER\.CREATE_JOB|DBMS_JOB\.|CRON\.SCHEDULE|^CREATE (?:DEFINER .* )?EVENT|ADD_\w+_POLICY"), ("web interface on the database", r"ORDS\.|CREATE ENDPOINT|WEB_ANON|\bTO ANON\b"), ("backup", r"^BACKUP\b"))


def survey(root, engine=None, facts=None, context=None):
    c = context or Context(root, engine, facts)
    rows, matrix = [], collections.defaultdict(lambda: {"written_by": set(), "read_by": set()})
    protocols = collections.defaultdict(set)
    for u, s, m, lang in c.every():
        who = f"{u.path}" + (f":{m.name.lower()}" if m else "")
        to = bare(target(s)) if s.kind in WRITES[:6] else bare(s.n.split()[2]) if s.kind in ("BULK", "TRUNCATE") and len(s.n.split()) > 2 else bare(s.n.split()[1].split("(")[0]) if s.kind == "COPY" and len(s.n.split()) > 1 else ""
        if to and not to.startswith(("#", "@", "(")):
            matrix[to]["written_by"].add(who)
        for t, _ in sources(s.n):
            if t != to and not t.startswith(("#", "@")) and s.kind not in ("CREATE", "ALTER", "DROP", "GRANT", "REVOKE", "DENY"):
                matrix[t]["read_by"].add(who)
        for kind, p in OUT:
            if g := re.search(p, s.n):
                if kind == "link to another server" and g[0].startswith("@"):
                    continue
                rows.append({"file": u.path, "line": s.line_at(g.start()), "scope": m.name if m else "<file>", "kind": kind, "tables": sorted({t for t, _ in sources(s.n)})[:8], "checks": {}})
    for t in c.triggers:
        for s in t["module"].statements:
            to = bare(target(s))
            if to and to != t["table"]:
                matrix[to]["written_by"].add(f"trigger {t['name'].lower()} on {t['table'].lower()}")
    groups = collections.defaultdict(list)
    for u, lang, call, how in c.host:
        groups[u.path].append((u, lang, how))
    for path, text in c.files.items():
        for name, p in PROTOCOLS.items():
            if re.search(p, text, re.I) and not any(u.path == path for u in c.sql):
                protocols[name].add(path)
        if path not in groups:
            continue
        lang = groups[path][0][1]
        kind = next((k for k, p in KINDS if re.search(p, text)), None) or {"report": "report", "etl": "ETL package", "tool": "HMI or gateway project", "sh": "script", "bat": "script", "ps": "script", "settings": "settings"}.get(lang, "program")
        st = [s for u, _, _ in groups[path] for s in u.statements]
        w = sorted({bare(target(s)) for s in st if s.kind in WRITES[:6] and target(s)})
        checks = {"values are bound, not joined": not any("\x01" in u.source for u, _, _ in groups[path]), "encryption with a checked certificate": bool(re.search(r"(?i)sslmode=[\"']?verify-|encrypt\s*=\s*(?:true|yes|strict|mandatory)|ssl_ca|sslrootcert|REQUIRE_SSL|verify_identity", text)) and not re.search(r"(?i)trust ?server ?certificate\s*=\s*(?:true|yes)", text),
                  "time limit": bool(re.search(r"(?i)time_?out", text))}
        if w:
            checks["looks whether the row was written"] = bool(re.search(r"(?i)rowcount|commit|affected|ExecuteNonQuery\(\)\s*(?:[!=<>]|;?\s*if)", text))
        if kind == "bridge to controllers":
            checks["looks at quality and range"] = bool(re.search(r"(?i)quality|status_?code|isfinite|\bmin\b.*\bmax\b|valid", text))
            checks["keeps values while the database is away"] = bool(re.search(r"(?i)buffer|queue|spool|store_and_forward", text))
        rows.append({"file": path, "line": groups[path][0][0].first, "scope": "<file>", "kind": kind, "tables": sorted({t for s in st for t, _ in sources(s.n)} | set(w))[:20], "writes": w, "checks": checks})
    if c.facts:
        for topic, name, value, extra in c.facts.get("rows", []):
            if topic in ("session", "link"):
                rows.append({"file": c.facts.get("file", "database-facts"), "line": 0, "scope": "<server>", "kind": "seen connected" if topic == "session" else "link to another server", "tables": [], "checks": {}, "name": f"{name} {value} {extra}".strip()})
    seen, out = set(), []
    for r in rows:
        key = (r["file"], r["kind"], r["scope"], tuple(r["tables"]), r.get("name"))
        if key not in seen:
            seen.add(key)
            out.append(r)
    tables = {t: {"control": bool(re.fullmatch(CONTROL, t)), "known": t in c.tables or t in c.views, **{k: sorted(v) for k, v in x.items()}} for t, x in sorted(matrix.items()) if t not in ("DUAL", "INSERTED", "DELETED", "SELECT")}
    return {"interfaces": out, "protocols": {k: sorted(v)[:10] for k, v in sorted(protocols.items())}, "tables": tables}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--engine")
    ap.add_argument("--facts")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        r = survey(a.target, a.engine, scan.load(a.facts))
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    for x in r["interfaces"]:
        no = [k for k, v in x["checks"].items() if not v]
        print(f"{x['kind']:<30} {x.get('name') or x['file'] + ':' + str(x['line'])}  {', '.join(x['tables'][:5]).lower()}" + (f"  NOT SEEN: {', '.join(no)}" if no else ""))
    for t, x in r["tables"].items():
        if x["control"] or len(x["written_by"]) > 1:
            print(f"table {t.lower()}{' (goes to control)' if x['control'] else ''}: written by {', '.join(x['written_by'][:5]) or 'nobody here'}; read by {', '.join(x['read_by'][:5]) or 'nobody here'}")
    for k, v in r["protocols"].items():
        print(f"protocol {k}: {', '.join(v[:4])}")
    print(f"{len(r['interfaces'])} interfaces, {len(r['tables'])} tables with readers or writers, {len(r['protocols'])} protocols. Nothing was run. Ask a person what else is connected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
