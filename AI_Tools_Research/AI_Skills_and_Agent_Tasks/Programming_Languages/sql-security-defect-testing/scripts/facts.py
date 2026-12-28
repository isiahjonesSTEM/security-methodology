#!/usr/bin/env python3
"""Facts from a server that a person looked up, for scan.py, connect.py and backlog.py. This tool connects to no database.

  python3 facts.py query --engine "SQL Server"                      which file does the person run, and how?
  python3 facts.py read facts.txt [--engine "SQL Server 2012"] [--answers answers.json] --out facts.json
  python3 facts.py refresh-dates                                    get the support dates of endoflife.date (sends only names of products)

The text has lines of the form topic|name|value|extra; see references/facts.md. Exit codes: 0 = done, 1 = lines were not understood, 2 = error
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import legacy               # noqa: E402
import scan as scanner      # noqa: E402
import sqlmodel as M        # noqa: E402

FILES = {"postgres": "postgresql.sql", "timeseries": "postgresql.sql", "mysql": "mysql.sql", "tsql": "sqlserver.sql", "oracle": "oracle.sql", "firebird": "firebird.sql", "sqlite": "sqlite.sql", "db2": "db2.sql", "sybase": "sybase-ase.sql"}
HERE = os.path.dirname(os.path.abspath(__file__))
TOPICS = {"server", "edition", "setting", "account", "database", "level", "object", "index", "size", "link", "session", "trigger", "rule", "job", "backup"}
ANSWERS = ("restore_test", "interfaces", "owner", "zone", "safety", "backup_place", "who_changes", "maker_allows")


def query(engine):
    d = M.dialect_named(engine)[0]
    if d not in FILES:
        print(f"There is no query file for {engine}. Write lines of the form topic|name|value|extra by hand; see references/facts.md")
        return 1
    path = os.path.normpath(os.path.join(HERE, "..", "assets", "server-facts", FILES[d]))
    with open(path, encoding="utf-8") as fh:
        head = [x[2:].strip() for x in fh.read().split("\n")[:8] if x.startswith("--")]
    print(path + "\n" + "\n".join(head))
    return 0


def read(path, engine="", answers=None):
    """(facts, lines that were not understood)"""
    server, rows, lost = {}, [], []
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        text = fh.read()
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip().strip('"')
        if re.fullmatch(r"[a-z]\w+", line):                    # a setting of MySQL without a value
            continue
        if not line or re.match(r"[-=\s+]+$|SET\b|BEGIN$|COMMIT$|\(\d+ rows?|\d+ record|CONSTANT|CONCATENATION|\s*1$", line):
            continue
        p = [x.strip() for x in line.split("|")]
        if len(p) == 1 and "\t" in line:                # SHOW VARIABLES of MySQL
            p = ["setting", *[x.strip() for x in line.split("\t")][:2]]
        p = (p + ["", "", ""])[:4]
        if p[0].lower() not in TOPICS or not p[1]:
            lost.append((n, line[:80]))
            continue
        if re.search(r"(?i)\b(?:password|pwd)\s*=\s*(?!empty|default|ok|old)\S+|\b0x[0-9a-f]{32,}", line):
            raise ValueError(f"line {n} seems to hold a password or a hash. Take it out, and run it again")
        if p[0].lower() == "server":
            server[p[1].lower()] = p[2]
        else:
            rows.append([p[0].lower(), *p[1:]])
    if engine:
        d, v = M.dialect_named(engine)
        server.setdefault("engine", engine)
        if v:
            server.setdefault("version", v)
    if not server.get("engine"):
        raise ValueError("which database is it? Give --engine")
    given = {}
    if answers:
        given = {k: v for k, v in scanner.load(answers).items() if k in ANSWERS}
    return {"file": os.path.basename(path), "server": server, "rows": rows, "answers": given}, lost


def refresh():
    dates = legacy.load_dates()
    for key, name in dates["endoflife"].items():
        with urllib.request.urlopen(f"https://endoflife.date/api/{name}.json", timeout=30) as r:
            for c in json.load(r):
                end = c.get("eol")
                cycle = re.sub(r"-sp\d+$", "", str(c["cycle"])).replace("-r2", " R2")
                if key in dates and isinstance(end, (str, bool)) and "SP" not in cycle:
                    dates[key].setdefault(cycle, "")
                    if isinstance(end, str) and (key != "oracle" or not dates[key][cycle]):
                        dates[key][cycle] = max(end, dates[key][cycle]) if dates[key][cycle][:1].isdigit() else end
        print(f"{key}: read")
    dates["as_of"] = dt.date.today().isoformat()
    with open(legacy.DATES, "w", encoding="utf-8") as fh:
        json.dump(dates, fh, indent=1)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("query", "read", "refresh-dates"))
    ap.add_argument("file", nargs="?")
    ap.add_argument("--engine", default="")
    ap.add_argument("--answers", help="what only a person knows (JSON); see assets/answers-template.json")
    ap.add_argument("--out")
    a = scanner.parse(ap)
    try:
        if a.action == "query":
            return query(a.engine)
        if a.action == "refresh-dates":
            return refresh()
        if not a.file or not a.out:
            ap.error("read needs a file and --out")
        facts, lost = read(a.file, a.engine, a.answers)
        facts["attribution"] = scanner.trail("facts of a server read", f"{len(facts['rows'])} facts", facts["file"])
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(facts, fh, indent=1)
        print(f"{facts['server'].get('engine')} {facts['server'].get('version', '(version not given)')}: {len(facts['rows'])} facts written to {a.out}")
        for n, x in lost[:20]:
            print(f"NOT UNDERSTOOD line {n}: {x}")
        return 1 if lost else 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
