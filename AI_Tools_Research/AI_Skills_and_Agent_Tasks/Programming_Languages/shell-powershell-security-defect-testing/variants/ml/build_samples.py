#!/usr/bin/env python3
"""Build samples.jsonl, one labeled part of a script per line, from the labeled samples in evals/samples."""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "..", "evals", "samples")
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import look         # noqa: E402
import shfiles      # noqa: E402

LANGUAGE = {"unix": "shell", "powershell": "powershell", "batch": "batch", "tcl": "tcl"}


def labels(lines, first, last):
    """The checks that belong to these lines."""
    out = set()
    for n in range(max(first - 1, 1), last + 1):
        m = re.search(r"EXPECT(-NEXT)? (SH-.*)", lines[n - 1]) if n <= len(lines) else None
        if m and "first line" not in lines[n - 1] and first <= n + bool(m[1]) <= last:
            out |= set(re.findall(r"SH-[A-Z]{3}-\d\d", m[2]))
    return sorted(out)


def clean(lines):
    """The code without the labels."""
    return "\n".join(re.sub(r"\s*(#|rem|::|<!--)?\s*EXPECT(-NEXT)? .*", "", x, flags=re.I) for x in lines if not re.search(r"(?i)planted defects|never run\.|correct code|must not be reported", x))


rows = []
for u in shfiles.read(SAMPLES)[1].units:
    if "/" in u.path or u.lang not in LANGUAGE or u.body is None or u.facts.get("origin") != "file":
        continue
    taken = set()
    for f in u.funcs.values():
        m = look.scope(u, f)
        if m is None or m.end - m.start < 1:
            continue
        taken |= set(range(m.start, m.end + 1))
        found = labels(u.lines, m.start, m.end)
        rows.append({"id": f"{u.path}:{m.scope}:{m.start}", "language": LANGUAGE[u.lang], "code": clean(u.lines[m.start - 1:m.end]), "defect": bool(found), "checks": found})
    rest = [n for n in range(1, len(u.lines) + 1) if n not in taken]
    for k in range(0, len(rest), 25):                       # what stands outside of functions, in pieces
        part = rest[k:k + 25]
        found = sorted({r for n in part for r in labels(u.lines, n, n)})
        text = clean([u.lines[n - 1] for n in part])
        if text.strip():
            rows.append({"id": f"{u.path}:<file>:{part[0]}", "language": LANGUAGE[u.lang], "code": text, "defect": bool(found), "checks": found})
with open(os.path.join(HERE, "samples.jsonl"), "w", encoding="utf-8") as fh:
    for r in rows:
        fh.write(json.dumps(r) + "\n")
print(f"{len(rows)} parts, {sum(r['defect'] for r in rows)} with a defect")
