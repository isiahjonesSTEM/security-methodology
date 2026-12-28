#!/usr/bin/env python3
"""Build samples.jsonl, one labeled function per line, from the labeled samples in evals/samples."""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "..", "evals", "samples")
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import cmodel       # noqa: E402

rows = []
for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith((".cpp", ".mm", ".hpp"))):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as fh:
        text = fh.read()
    lines = text.splitlines()
    for f in cmodel.Unit(name, text).functions:
        part = lines[f.line - 1:f.end_line]
        labels = sorted({r for x in part for m in re.findall(r"(?:/\*|//) EXPECT (.*)", x) for r in re.findall(r"C(?:PP)?-[A-Z]{3}-\d\d", m)})
        code = "\n".join(re.sub(r"\s*(?:/\*|//) (?:EXPECT|KNOWN MISS) .*", "", x) for x in part)      # no label in the input
        rows.append({"id": f"{name}:{f.name}:{f.line}", "language": "cpp", "code": code, "defect": bool(labels), "checks": labels})
with open(os.path.join(HERE, "samples.jsonl"), "w", encoding="utf-8") as fh:
    for r in rows:
        fh.write(json.dumps(r) + "\n")
print(f"{len(rows)} functions, {sum(r['defect'] for r in rows)} with a defect")
