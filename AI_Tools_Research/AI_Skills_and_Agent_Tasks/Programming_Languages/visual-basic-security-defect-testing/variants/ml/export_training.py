#!/usr/bin/env python3
"""Turn your own tested findings into training data, so an ML model learns from proven results.

  python3 export_training.py --results work/results/results.json --code work/code --out training.jsonl

One record per tested procedure: the code, and whether a test confirmed a defect. It takes modules, classes, forms,
scripts, web pages, Visual Basic .NET code, and macros inside of Office files. Untested and inconclusive findings are
left out, because their labels are not known. Findings in cells, project files and programs are left out too, because
they are not code; the printed line says how many. The code is yours, so treat the file as confidential. Secrets are
replaced before writing, but only those the scanner found.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts"))
import vbfiles      # noqa: E402

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--results", required=True)
ap.add_argument("--code", required=True)
ap.add_argument("--out", required=True)
a = ap.parse_args()
with open(a.results, encoding="utf-8") as fh:
    results = json.load(fh)["results"]
secret = {(r["finding"]["file"], n) for r in results if r["finding"]["rule"] in ("VB-SEC-01", "VB-SEC-02", "VB-SEC-03", "VB-CRY-02", "VB-ACC-01", "VB-WSH-04", "VB-OFF-20", "VB-XLS-15", "VB-BIN-03", "EXP-01", "EXP-02")
          for n in range(r["finding"]["line"], r["finding"]["end_line"] + 1)}
LANGUAGE = {"vb6": "visual basic 6", "vba": "vba", "vbs": "vbscript", "vbnet": "visual basic .net"}
units = {}
for u in vbfiles.read(a.code)[1].units:
    units.setdefault(u.path, u)
rows, other = {}, 0
for r in results:
    f = r["finding"]
    if r["result"] not in ("confirmed", "not_reproduced"):
        continue
    u = units.get(f["file"])
    if u is None:
        other += 1
        continue
    lines = u.lines
    first, last = f["scope_lines"] or (f["line"], f["end_line"])
    row = rows.setdefault((f["file"], first), {"id": f"{f['file']}:{f['scope']}", "language": LANGUAGE.get(u.dialect, u.dialect), "checks": [], "rejected_checks": [],
        "code": "\n".join("<line with a secret removed>" if (f["file"], n) in secret else lines[n - 1] for n in range(max(first, 1), min(last, len(lines)) + 1))})
    row["checks" if r["result"] == "confirmed" else "rejected_checks"].append(f["rule"])
with open(a.out, "w", encoding="utf-8") as fh:
    for row in rows.values():
        fh.write(json.dumps(dict(row, defect=bool(row["checks"]))) + "\n")
print(f"{len(rows)} procedures, {sum(bool(r['checks']) for r in rows.values())} with a proven defect" + (f"; {other} tested findings are not in code and were left out" if other else ""))
