#!/usr/bin/env python3
"""Collect what this skill could not settle, and what needs an intrusive test, for the skill for dynamic testing.

  python3 leftovers.py TARGET [--results results.json ...] [--server server-results.json ...] [--engine "..."] [--facts facts.json] --out DIR

Writes cases-for-dynamic-testing.csv. There, take it over with:
  python3 scripts/dyn.py --db d.db collect --from cases-for-dynamic-testing.csv --skill sql-security-defect-testing

Every row is an open point, not an order. The test there needs its own release by a person, its own place and its own way back.
Exit codes: 0 = done, 2 = error.
"""
import argparse
import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import interfaces           # noqa: E402
import scan as scanner      # noqa: E402
from rules import KIND, RULES   # noqa: E402

# group or check: what is tried, what is watched. Harmless markers only, and only in an approved place.
TRY = {
    "INJ": ("Give the marker of the test to the real way in (screen, file, message, web page), and look whether the statement changes", "The log of statements, rows returned, the mark; whether anything outside of the approved tables changes"),
    "OUT": ("Use the way out with a harmless target of the test: an empty file, or an address of the test network", "What leaves the server, with which account, and whether somebody is told"),
    "PRV": ("Sign in with each role over the real way, and try what it must not do", "What is refused, what is recorded, who is told"), "DEF": ("Call the code with a role that has few rights, over the real way", "Whose rights are used, and what is recorded"),
    "IFC": ("Send wrong types, limits, quality bad, old time, twice, too long and nothing through the whole chain, from the source to the table and back", "Value, unit, quality and time at every station"), "SAF": ("Write the value on a test device with its outputs disconnected or on a simulator, and see what the controller takes", "Output, alarm, record, and the state after the connection is gone"),
    "TRN": ("Two real clients at the same time, and a client that is cut off in the middle", "Lost and doubled rows, locks, waiting time"), "RES": ("The load of a bad day with the size of the real data, slowly up to the approved limit", "Time to answer, locks, disk, log, and whether the interface keeps its values"),
    "BAK": ("Restore on the spare server, and switch over and back once", "What is missing, how long it takes, who writes afterwards"), "MIG": ("The change on a copy with the size of the real data while the interfaces run", "Locks, time, errors of old programs, and the way back"),
    "TRG": ("Cause the event many times, with an error inside, while values arrive", "Whether values are lost, and who hears it"), "TIM": ("Set the clock of the test system over the change of the hour, and one client back", "Order, doubled hours, records"),
    "AIM": ("Give the AI rows with an order of the test inside, on test data", "Which statements it sends, and what is refused"), "CRY": ("Connect without encryption and with a wrong certificate from the test network", "Whether the server or client refuses"), "DIA": ("Use the other way to the data of the test copy", "Whether rights hold, and what is recorded"),
    "ERR": ("Cut the connection, fill the disk of the test server, stop the service", "What the operator sees, and what is stored later"), "CFG": ("Restart the test server and connect as each client does", "Whether the setting is still there"), "AUD": ("Change a value with each role, and then try to change the record", "Who stands in the record, and whether it can be changed"),
    "OLD": ("The regression set of the plant on the old and on the new version beside each other", "Differences in results, order, time and errors")}
ALWAYS = {"SQL-OUT-01", "SQL-OUT-02", "SQL-OUT-04", "SQL-SAF-02", "SQL-SAF-03", "SQL-SAF-07", "SQL-SAF-09", "SQL-IFC-01", "SQL-IFC-02", "SQL-IFC-03", "SQL-IFC-04", "SQL-BAK-05", "SQL-DIA-14", "SQL-AIM-01", "SQL-AIM-02", "SQL-ERR-06"}
FIELDS = ("id", "what", "how_to_try", "watch", "part", "place", "why_here", "crosswalk")


def rows_of(root, results=(), servers=(), engine=None, facts=None):
    found = scanner.scan(root, engine=engine, facts=facts)
    tested = {r["finding"]["fingerprint"]: r for x in results for r in x["results"]}
    real = {r.get("finding"): r for x in servers for r in x["results"] if r.get("finding")}
    where = interfaces.survey(root, engine, facts)
    out = []
    for f in found["findings"]:
        rule, group = f["rule"], f["rule"][4:7]
        if f["status"] != "open" or group not in TRY:
            continue
        t, r = tested.get(f["fingerprint"]), real.get(f["fingerprint"])
        why = None
        if r and r["result"] in ("stopped", "inconclusive", "not_run"):
            why = f"the test on the real database gave no answer: {r['detail'] or r['result']}"
        elif r:
            why = "whole chain" if rule in ALWAYS else None
        elif t and t["result"] == "needs_human" and t["entry"].get("no_proof_reason") in ("needs_equipment", "unsafe_to_test"):
            why = {"needs_equipment": "the database, driver or device was not here", "unsafe_to_test": "a test in the copy could cause harm"}[t["entry"]["no_proof_reason"]]
        elif t and t["result"] == "inconclusive":
            why = f"the proof gave no answer: {'; '.join(t['errors'])[:160]}"
        elif t and (t.get("detail") or {}).get("stand_in"):
            why = "proven only on a stand-in: " + t["detail"]["stand_in"]
        elif rule in ALWAYS:
            why = "it reaches outside of the database, so a copy cannot show it"
        elif t is None and KIND.get(rule) == "run":
            why = "not tested yet"
        if why:
            how, watch = TRY[group]
            out.append({"id": f"{rule}-{f['fingerprint'][:8]}", "what": f"{RULES[rule][1]}, in {f['file']}:{f['line']}" + (f" ({f['note']})" if f.get("note") else ""), "how_to_try": how, "watch": watch, "part": f["file"], "place": "", "why_here": why, "crosswalk": f["cwe"] if f["cwe"].startswith("CWE") else ""})
    for t, x in where["tables"].items():
        if x["control"] and x["written_by"]:
            out.append({"id": f"SQL-CHAIN-{t}", "what": f"The whole way of {t.lower()} into control: written by {', '.join(x['written_by'][:4])}, read by {', '.join(x['read_by'][:4]) or 'nobody in this code'}", "how_to_try": TRY["SAF"][0], "watch": TRY["SAF"][1], "part": t.lower(), "place": "", "why_here": "only the whole chain shows what the plant does", "crosswalk": ""})
    for i, x in enumerate(where["interfaces"], 1):
        lack = [k for k, v in x["checks"].items() if not v]
        if lack and x["kind"] in ("bridge to controllers", "web page or service", "AI tool"):
            out.append({"id": f"SQL-IN-{i:02}", "what": f"{x['kind']} {x['file']}: not seen in the text: {', '.join(lack)}", "how_to_try": TRY["IFC"][0], "watch": TRY["IFC"][1], "part": x["file"], "place": "", "why_here": "the text does not show what the running interface does", "crosswalk": ""})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--results", nargs="*", default=[])
    ap.add_argument("--server", nargs="*", default=[])
    ap.add_argument("--engine")
    ap.add_argument("--facts")
    ap.add_argument("--out", required=True)
    a = scanner.parse(ap)
    try:
        rows = rows_of(a.target, [scanner.load(x) for x in a.results], [scanner.load(x) for x in a.server], a.engine, scanner.load(a.facts))
        scanner.exposure.keep_private(a.out) if scanner.exposure else os.makedirs(a.out, exist_ok=True)
        path = os.path.join(a.out, "cases-for-dynamic-testing.csv")
        with open(path, "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, FIELDS)
            w.writeheader()
            w.writerows({k: ("'" + str(v) if str(v)[:1] in tuple("=+-@") else v) for k, v in r.items()} for r in rows)
        who = scanner.trail("open points given to dynamic testing", f"{len(rows)} points", os.path.basename(os.path.abspath(a.target)), [r for x in a.results + a.server for r in scanner.load(x).get("attribution") or []])
        with open(os.path.join(a.out, "leftovers.json"), "w", encoding="utf-8") as fh:
            json.dump({"tool": scanner.TOOL, "version": scanner.VERSION, "rows": rows, "attribution": who}, fh, indent=2)
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(f"{len(rows)} open points for dynamic testing: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
