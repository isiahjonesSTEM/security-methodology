#!/usr/bin/env python3
"""Build samples.jsonl, one labeled method per line, from the labeled samples in evals/samples."""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "..", "evals", "samples")
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import jmodel       # noqa: E402

rows = []
for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith(".java")):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as fh:
        text = fh.read()
    lines = text.splitlines()
    for m in jmodel.parse(name, text).methods:
        if m.body is None:
            continue
        part = lines[m.line - 1:m.end]
        labels = sorted({r for x in part for found in re.findall(r"// EXPECT (.*)", x) for r in re.findall(r"JAVA-[A-Z]{3}-\d\d", found)})
        code = "\n".join(re.sub(r"\s*// EXPECT .*", "", x) for x in part)      # no label in the input
        rows.append({"id": f"{name}:{m.scope}:{m.line}", "language": "java", "code": code, "defect": bool(labels), "checks": labels})
with open(os.path.join(HERE, "samples.jsonl"), "w", encoding="utf-8") as fh:
    for r in rows:
        fh.write(json.dumps(r) + "\n")
print(f"{len(rows)} methods, {sum(r['defect'] for r in rows)} with a defect")
