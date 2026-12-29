#!/usr/bin/env python3
"""Build samples.jsonl, one labeled function per line, from the labeled samples in evals/samples."""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "..", "evals", "samples")
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import jsmodel      # noqa: E402

sys.setrecursionlimit(20000)
rows = []
for base, dirs, files in os.walk(SAMPLES):
    dirs.sort()
    for name in sorted(files):
        if not name.endswith((".js", ".ts", ".jsx", ".tsx", ".mjs")):
            continue
        rel = os.path.relpath(os.path.join(base, name), SAMPLES).replace(os.sep, "/")
        with open(os.path.join(base, name), encoding="utf-8") as fh:
            text = fh.read()
        lines, seen = text.split("\n"), set()
        for f in jsmodel.Unit(rel, text).functions:
            if f.fn is not None or (f.line, f.end_line) in seen or f.end_line == f.line and len(lines[f.line - 1]) < 30:
                continue                                                  # inner functions come with the one around them
            seen.add((f.line, f.end_line))
            labels, code = set(), []
            for n in range(f.line, f.end_line + 1):
                x = lines[n - 1]
                m = re.search(r"\s*(//|/\*|\{/\*|<!--) ?EXPECT(-NEXT)? (JS-.*)", x)
                before = re.search(r"EXPECT-NEXT (JS-.*)", lines[n - 2]) if n == f.line and n > 1 else None
                for part in (m[3] if m else "", before[1] if before else ""):
                    labels |= set(re.findall(r"JS-[A-Z]{3}-\d\d", part))
                if not (m and m[2]):
                    code.append(x[:m.start()] if m else x)                # no label in the input
            rows.append({"id": f"{rel}:{f.scope}:{f.line}", "language": "typescript" if name.endswith((".ts", ".tsx")) else "javascript", "code": "\n".join(code), "defect": bool(labels), "checks": sorted(labels)})
with open(os.path.join(HERE, "samples.jsonl"), "w", encoding="utf-8") as fh:
    for r in rows:
        fh.write(json.dumps(r) + "\n")
print(f"{len(rows)} functions, {sum(r['defect'] for r in rows)} with a defect")
