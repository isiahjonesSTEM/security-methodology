#!/usr/bin/env python3
"""Build samples.jsonl, one labeled statement or procedure per line, from the labeled samples in evals/samples."""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "..", "evals", "samples")
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import sqlmodel as M        # noqa: E402

rows = []
for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith(".sql")):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as fh:
        text = fh.read()
    lines, at = text.split("\n"), {}
    for n, line in enumerate(lines, 1):
        m = re.search(r"EXPECT-AT (\d+) (.*)", line)
        for r in re.findall(r"SQL-[A-Z]{3}-\d\d", m[2] if m else line.split("EXPECT")[1] if "EXPECT" in line else ""):
            at.setdefault(int(m[1]) if m else n, set()).add(r)
    u = M.Unit(name, text)
    parts = sorted([(s.line, s.end_line, s.kind.lower()) for s in u.statements] + [(m.line, m.end_line, m.name.lower()) for m in u.modules])
    for first, last, what in parts:
        labels = sorted({r for n in range(first, last + 1) for r in at.get(n, ())} - {"SQL-OLD-01"})
        code = "\n".join(re.sub(r"\s*(?:--|//|#)\s*EXPECT.*", "", x) for x in lines[first - 1:last])        # no label in the input
        if len(code.split()) > 3:
            rows.append({"id": f"{name}:{first}:{what}", "language": "sql", "database": f"{u.dialect} {u.version}".strip(), "code": code, "defect": bool(labels), "checks": labels})
with open(os.path.join(HERE, "samples.jsonl"), "w", encoding="utf-8") as fh:
    for r in rows:
        fh.write(json.dumps(r, ensure_ascii=False) + "\n")
print(f"{len(rows)} statements and procedures, {sum(r['defect'] for r in rows)} with a defect")
