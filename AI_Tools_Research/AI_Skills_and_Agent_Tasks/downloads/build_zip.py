#!/usr/bin/env python3
"""Build the catalog zip and its checksum. The same files always give the same zip."""
import hashlib
import os
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NAME = "AI_Skills_and_Agent_Tasks_v1.0.0"
with zipfile.ZipFile(os.path.join(HERE, NAME + ".zip"), "w", zipfile.ZIP_DEFLATED) as z:
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for f in sorted(files):
            path = os.path.join(folder, f)
            if f.endswith((".zip", ".sha256")):
                continue
            info = zipfile.ZipInfo(os.path.join("AI_Skills_and_Agent_Tasks", os.path.relpath(path, ROOT)).replace(os.sep, "/"), (2026, 1, 1, 0, 0, 0))
            info.compress_type, info.external_attr = zipfile.ZIP_DEFLATED, 0o644 << 16
            with open(path, "rb") as fh:
                z.writestr(info, fh.read())
with open(os.path.join(HERE, NAME + ".zip"), "rb") as fh:
    digest = hashlib.sha256(fh.read()).hexdigest()
with open(os.path.join(HERE, NAME + ".sha256"), "w") as fh:
    fh.write(f"{digest}  {NAME}.zip\n")
print(digest)
