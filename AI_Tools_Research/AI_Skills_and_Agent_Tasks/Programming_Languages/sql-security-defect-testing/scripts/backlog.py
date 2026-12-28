#!/usr/bin/env python3
"""What helps on the version that is in use, also when it is old and has to stay. Never only "upgrade".

  python3 backlog.py TARGET --engine "SQL Server 2008 R2" [--to "SQL Server 2022"] [--facts facts.json] [--results results.json] --out DIR

For every open finding: what to do now on this version, what protects around it, the way out, and who decides.
With --to: what of this code was removed or acts differently on the way to the newer version. Writes backlog.md and backlog.json.
Exit codes: 0 = done, 2 = error.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import legacy               # noqa: E402
import scan as scanner      # noqa: E402
import sqlmodel as M        # noqa: E402
from project import Context     # noqa: E402
from rules import REPAIR    # noqa: E402

COMPARE = ("Results of the same query over a month of real data", "Order of rows wherever the program needs one", "Rounding, empty text and NULL, dates and time zones", "Error numbers that the program looks for", "Time of the longest queries, and plans", "Logins, links, jobs, drivers and backup", "Every interface, from the source to the table and back")


def features_for(rule, dialect, version):
    """The repair of this check may use something that the version does not have. Say what to use there."""
    text, out = REPAIR[rule].upper(), []
    words = {"SP_EXECUTESQL": None, "TRY_CONVERT": "TRY_CONVERT, TRY_CAST and TRY_PARSE", "THROW": "THROW", "TEMPORAL": "Temporal tables", "STRICT": "STRICT tables", "MERGE": "MERGE", "ROW LEVEL": "Row rules", "ROW RULE": "Row rules", "ON CONFLICT": "MERGE for upsert", "SEQUENCE": "Sequence objects", "CHECK": "CHECK rules that work", "DBMS_ASSERT": "DBMS_ASSERT", "USING": "EXECUTE with USING", "SECURITY_INVOKER": "View with the rights of the caller",
             "CONCURRENTLY": "Index without a lock", "TRY ": "TRY and CATCH", "CATCH": "TRY and CATCH", "DATETIME2": "DATETIME2, DATE, TIME and DATETIMEOFFSET", "ENCRYPTION": "Encrypted backup", "ROLE": "Roles", "FORMAT": "Names in FORMAT with %I"}
    key = legacy.key_of(dialect, version, None)
    for w, name in words.items():
        if w in text and name:
            f = next((x for x in legacy.FEATURES if x[0] == name), None)
            if f and key in f[2] and legacy.older(dialect, version, f[2][key]):
                out.append(f"{f[0]} came with {f[2][key]}. Here: {f[3]}")
    return list(dict.fromkeys(out))


def build(root, engine, to=None, facts=None, results=None):
    dates = legacy.load_dates()
    dialect, version = M.dialect_named(engine)
    if not dialect or not version:
        raise ValueError('--engine needs the database and its version, such as "PostgreSQL 9.6"')
    found = scanner.scan(root, engine=engine, facts=facts)
    tested = {r["finding"]["fingerprint"]: r["result"] for r in (results or {}).get("results", [])}
    rows = []
    for f in found["findings"]:
        if f["status"] != "open" or not f["rule"].startswith("SQL-"):
            continue
        a = legacy.advice(f, dialect, version, dates)
        a["now"] = REPAIR[f["rule"]]
        special = features_for(f["rule"], dialect, version)
        rows.append({"finding": f, "result": tested.get(f["fingerprint"], "not tested yet"), **a, "on_this_version": special})
    way = []
    if to:
        d2, v2 = M.dialect_named(to)
        c = Context(root, engine, facts)
        for u, s, m, lang in c.every():
            for p, d, gone, other in legacy.REMOVED:
                if d == d2 and (g := p.search(s.n)) and (not re.match(r"\d", gone) or not legacy.older(d2, v2, re.match(r"[\d.]+", gone)[0])):
                    way.append({"file": u.path, "line": s.line_at(min(g.start(), len(s.n) - 1)), "what": g[0].strip(), "gone_in": gone, "instead": other})
    key, line, end = legacy.line_of(dialect, version, dates)
    return {"engine": engine, "release": f"{key} {line}".strip(), "supported_until": end or "still supported", "dates_as_of": dates["as_of"], "to": to, "rows": rows, "on_the_way": way, "compare": list(COMPARE) if to else []}


def page(b):
    out = [f"# Backlog for {b['engine']}", "", f"Release line {b['release']}. Security support: **{b['supported_until']}** (dates as of {b['dates_as_of']}; confirm with the maker).", "",
           "An old version is not a reason to do nothing, and an upgrade is not the only answer. Each line says what helps now, what protects around it, and who decides.", ""]
    for x in b["rows"]:
        f = x["finding"]
        out += [f"## {f['title']}", "", f"`{f['file']}:{f['line']}`, {f['cwe']}, ID `{f['fingerprint']}`, {x['result'].replace('_', ' ')}. {f.get('note', '')}", "", f"- **Now, on this version:** {x['now']}"]
        out += [f"- **Not on this version:** {y}" for y in x["on_this_version"]]
        if x["around"]:
            out.append(f"- **Around it:** {x['around']}")
        if x["way_out"]:
            out.append(f"- **Way out:** {x['way_out']}")
        out += [f"- **Decides:** {x['who_decides']}", ""]
    if b["to"]:
        out += [f"## On the way to {b['to']}", ""]
        out += [f"- `{y['file']}:{y['line']}` {y['what']}: gone in {y['gone_in']}. Instead: {y['instead']}" for y in b["on_the_way"]] or ["Nothing of the known list was found in this code. The release notes of the maker have more."]
        out += ["", "Compare both versions beside each other:", ""] + [f"- {y}" for y in b["compare"]]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--engine", required=True)
    ap.add_argument("--to")
    ap.add_argument("--facts")
    ap.add_argument("--results")
    ap.add_argument("--out", required=True)
    a = scanner.parse(ap)
    try:
        b = build(a.target, a.engine, a.to, scanner.load(a.facts), scanner.load(a.results))
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    b["attribution"] = scanner.trail("backlog for the version in use written", f"{len(b['rows'])} findings, {b['engine']}", os.path.basename(os.path.abspath(a.target)))
    scanner.exposure.keep_private(a.out) if scanner.exposure else os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "backlog.json"), "w", encoding="utf-8") as fh:
        json.dump(b, fh, indent=2)
    with open(os.path.join(a.out, "backlog.md"), "w", encoding="utf-8") as fh:
        fh.write(page(b) + scanner.trail_text(b["attribution"]))
    print(f"{b['engine']}: support {b['supported_until']}. {len(b['rows'])} findings" + (f", {len(b['on_the_way'])} places to change on the way to {a.to}" if a.to else "") + f": {os.path.join(a.out, 'backlog.md')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
