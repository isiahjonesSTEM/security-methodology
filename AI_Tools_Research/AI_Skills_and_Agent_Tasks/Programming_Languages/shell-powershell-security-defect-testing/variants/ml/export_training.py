#!/usr/bin/env python3
"""Turn your own tested findings into training data, so an ML model learns from proven results.

  python3 export_training.py --results work/results/results.json --code work/code --out training.jsonl

One record per tested function: the code, and whether a test confirmed a defect. Untested and inconclusive
findings are left out, because their labels are not known. The code is yours, so treat the file as
confidential. Secrets are replaced before writing, but only those the scanner found.
"""
import argparse
import json
import os

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--results", required=True)
ap.add_argument("--code", required=True)
ap.add_argument("--out", required=True)
a = ap.parse_args()
with open(a.results, encoding="utf-8") as fh:
    results = json.load(fh)["results"]
secret = {(r["finding"]["file"], n) for r in results if r["finding"]["rule"] in ("SH-SEC-01", "SH-SEC-02", "SH-SEC-07", "SH-NET-10", "SH-PSR-02", "SH-PSR-04", "SH-BAT-16", "SH-TCL-07", "SH-SCD-19", "SH-BLD-04", "EXP-01", "EXP-02")
          for n in range(r["finding"]["line"], r["finding"]["end_line"] + 1)}
LANGUAGE = {".ps1": "powershell", ".psm1": "powershell", ".bat": "batch", ".cmd": "batch", ".tcl": "tcl", ".exp": "tcl"}
rows = {}
for r in results:
    f = r["finding"]
    if r["result"] not in ("confirmed", "not_reproduced"):
        continue
    with open(os.path.join(a.code, f["file"]), encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    first, last = f["scope_lines"] or (f["line"], f["end_line"])
    row = rows.setdefault((f["file"], first), {"id": f"{f['file']}:{f['scope']}", "language": LANGUAGE.get(os.path.splitext(f["file"])[1].lower(), "shell"), "checks": [], "rejected_checks": [],
        "code": "\n".join("<line with a secret removed>" if (f["file"], n) in secret else lines[n - 1] for n in range(first, last + 1))})
    row["checks" if r["result"] == "confirmed" else "rejected_checks"].append(f["rule"])
with open(a.out, "w", encoding="utf-8") as fh:
    for row in rows.values():
        fh.write(json.dumps(dict(row, defect=bool(row["checks"]))) + "\n")
print(f"{len(rows)} functions or scripts, {sum(bool(r['checks']) for r in rows.values())} with a proven defect")
