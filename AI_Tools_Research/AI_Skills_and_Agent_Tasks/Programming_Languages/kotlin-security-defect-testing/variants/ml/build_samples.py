#!/usr/bin/env python3
"""Build samples.jsonl, one labeled function per line, from the labeled samples in evals/samples."""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "..", "evals", "samples")
sys.path[:0] = [os.path.join(HERE, "..", "..", "scripts"), os.path.join(HERE, "..", "..", "evals")]
import ktmodel      # noqa: E402
import labels       # noqa: E402

rows = []
for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith(".kt")):
    path = os.path.join(SAMPLES, name)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    known, lines = labels.labels(path), re.sub(labels.LABEL.pattern, "", text).split("\n")       # no label in the input
    for f in ktmodel.parse(name, text).funcs:
        if f.body is None or f.outer is not None:
            continue
        checks = sorted({r for n, r in known if f.line <= n <= f.end})
        if f.kind != "fun" and not checks:       # the head of a class, or one property
            continue
        rows.append({"id": f"{name}:{f.scope}:{f.line}", "language": "kotlin", "code": "\n".join(lines[f.line - 1:f.end]), "defect": bool(checks), "checks": checks})
with open(os.path.join(HERE, "samples.jsonl"), "w", encoding="utf-8") as fh:
    for r in rows:
        fh.write(json.dumps(r) + "\n")
print(f"{len(rows)} functions, {sum(r['defect'] for r in rows)} with a defect")
