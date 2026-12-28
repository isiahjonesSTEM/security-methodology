#!/usr/bin/env python3
"""Turn your own tested findings into training data, so an ML model learns from proven results.

  python3 export_training.py --results work/results/results.json --code work/code --out training.jsonl

One record per tested statement or procedure: the code, and whether a test confirmed a defect. Untested and inconclusive findings, and
results from a stand-in, are left out, because their labels are not known. The code is yours, so treat the file as confidential.
Secrets are replaced before writing, but only those the scanner found.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts"))
import prove        # noqa: E402
import scan         # noqa: E402

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--results", required=True)
ap.add_argument("--code", required=True)
ap.add_argument("--out", required=True)
a = ap.parse_args()
with open(a.results, encoding="utf-8") as fh:
    data = json.load(fh)
results = data["results"]
secret = {(r["finding"]["file"], r["finding"]["line"]) for r in results if r["finding"]["rule"] in scan.SECRETS}
rows = {}
for r in results:
    f = r["finding"]
    if r["result"] not in ("confirmed", "not_reproduced") or (r.get("detail") or {}).get("stand_in"):
        continue
    t = prove.target_of(f, a.code, data.get("engine"))
    if not t:
        continue
    code = "\n".join("<line with a secret removed>" if (f["file"], t["line"] + i) in secret else x for i, x in enumerate(t["text"].replace("\x01", "{").replace("\x02", "}").split("\n")))
    row = rows.setdefault((f["file"], t["line"]), {"id": f"{f['file']}:{t['line']}", "language": "sql", "database": t["dialect"], "checks": [], "rejected_checks": [], "code": code})
    row["checks" if r["result"] == "confirmed" else "rejected_checks"].append(f["rule"])
with open(a.out, "w", encoding="utf-8") as fh:
    for row in rows.values():
        fh.write(json.dumps(dict(row, defect=bool(row["checks"]))) + "\n")
print(f"{len(rows)} statements and procedures, {sum(bool(r['checks']) for r in rows.values())} with a proven defect")
