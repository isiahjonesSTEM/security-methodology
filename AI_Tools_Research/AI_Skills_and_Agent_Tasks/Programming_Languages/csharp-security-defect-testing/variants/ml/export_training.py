#!/usr/bin/env python3
"""Turn your own tested findings into training data, so an ML model learns from proven results.

  python3 export_training.py --results work/results/results.json --code work/code --out training.jsonl

One record per tested method: the code, and whether a test confirmed a defect. Untested and inconclusive
findings are left out, because their labels are not known. The code is yours, so treat the file as
confidential. It takes every kind of file that the scanner reads. Findings in settings, packages and compiled files are not
code; they are counted and left out. Secrets are replaced before writing, but only those the scanner found.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts"))
import scan         # noqa: E402

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--results", required=True)
ap.add_argument("--code", required=True)
ap.add_argument("--out", required=True)
a = ap.parse_args()


def lines_of(path):
    """The lines of a file as the scanner counts them, also with letters of an old code page."""
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16", "replace")
    else:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("cp1252", "replace")
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


with open(a.results, encoding="utf-8") as fh:
    results = json.load(fh)["results"]
secret = {(r["finding"]["file"], n) for r in results if r["finding"]["rule"] in scan.HIDE | {"CS-FRM-08"}
          for n in range(r["finding"]["line"], r["finding"]["end_line"] + 1)}
code = {os.path.relpath(p, a.code).replace(os.sep, "/"): p for p in scan.source_files(a.code)}
rows, other = {}, 0
for r in results:
    f = r["finding"]
    if r["result"] not in ("confirmed", "not_reproduced"):
        continue
    if f["file"] not in code:
        other += 1
        continue
    lines = lines_of(code[f["file"]])
    first, last = f["scope_lines"] or (f["line"], f["end_line"])
    row = rows.setdefault((f["file"], first), {"id": f"{f['file']}:{f['scope']}", "language": "csharp", "checks": [], "rejected_checks": [],
        "code": "\n".join("<line with a secret removed>" if (f["file"], n) in secret else lines[n - 1] for n in range(max(first, 1), min(last, len(lines)) + 1))})
    row["checks" if r["result"] == "confirmed" else "rejected_checks"].append(f["rule"])
with open(a.out, "w", encoding="utf-8") as fh:
    for row in rows.values():
        fh.write(json.dumps(dict(row, defect=bool(row["checks"]))) + "\n")
print(f"{len(rows)} methods, {sum(bool(r['checks']) for r in rows.values())} with a proven defect" + (f"; {other} tested findings are not in code and were left out" if other else ""))
