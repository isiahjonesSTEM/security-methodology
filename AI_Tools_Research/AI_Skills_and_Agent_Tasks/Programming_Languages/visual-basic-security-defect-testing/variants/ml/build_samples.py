#!/usr/bin/env python3
"""Build samples.jsonl, one labeled procedure per line, from the labeled samples in evals/samples."""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "..", "evals", "samples")
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import vbfiles      # noqa: E402

rows = []
for u in vbfiles.read(SAMPLES)[1].units:
    if "/" in u.path:
        continue
    name, lines = u.path, u.lines
    for m in u.procs:
        if m.body is None or m.kind == "script":
            continue
        part = lines[m.line - 1:m.end]
        labels = sorted({r for x in part for found in re.findall(r"EXPECT (.*)", x) for r in re.findall(r"VB-[A-Z]{3}-\d\d", found)})
        code = "\n".join(re.sub(r"\s*('|<!--)? ?EXPECT(-NEXT)? .*", "", x) for x in part)      # no label in the input
        rows.append({"id": f"{name}:{m.scope}:{m.line}", "language": {"vb6": "visual basic 6", "vba": "vba", "vbs": "vbscript", "vbnet": "visual basic .net"}.get(u.dialect, u.dialect), "code": code, "defect": bool(labels), "checks": labels})
with open(os.path.join(HERE, "samples.jsonl"), "w", encoding="utf-8") as fh:
    for r in rows:
        fh.write(json.dumps(r) + "\n")
print(f"{len(rows)} procedures, {sum(r['defect'] for r in rows)} with a defect")
