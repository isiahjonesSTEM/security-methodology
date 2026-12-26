#!/usr/bin/env python3
"""Build samples.jsonl, one labeled function per line, from the labeled samples in evals/samples."""
import ast
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "..", "evals", "samples")

rows = []
for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith(".py")):
    text = open(os.path.join(SAMPLES, name), encoding="utf-8").read()
    lines = text.splitlines()
    try:
        body = ast.parse(text).body
    except SyntaxError:     # the Python 2 sample
        continue
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            part = lines[node.lineno - 1:node.end_lineno]
            labels = sorted({r for x in part for r in re.findall(r"PY-[A-Z]+-\d+", x.partition("#")[2])})
            code = "\n".join(re.sub(r"\s*# (EXPECT|KNOWN MISS).*", "", x) for x in part)   # no label in the input
            rows.append({"id": f"{name}:{node.name}", "language": "python", "code": code,
                         "defect": bool(labels), "checks": labels,
                         "scanner_misses_it": any("KNOWN MISS" in x for x in part)})
with open(os.path.join(HERE, "samples.jsonl"), "w", encoding="utf-8") as fh:
    for r in rows:
        fh.write(json.dumps(r) + "\n")
print(f"{len(rows)} functions, {sum(r['defect'] for r in rows)} with a defect")
