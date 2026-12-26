#!/usr/bin/env python3
"""Walk every installed dependency of a Python environment, down to its native and Java code.

  python3 deps.py --python PATH_TO_TARGET_PYTHON [--project FOLDER] [--osv] [--out deps.json]

Lists each package, who needs it, where it came from, which languages its compiled files were built
from, and which files run at startup. With --project it also checks how versions are pinned. With --osv
it sends package names and versions, nothing else, to https://api.osv.dev for known vulnerabilities.
Packages are read, never imported or installed. Exit codes: 0 = done, 1 = something needs attention, 2 = error.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request

LISTER = r"""
import importlib.metadata as m, json, os, sys
out = []
for d in m.distributions():
    files = [str(d.locate_file(f)) for f in (d.files or [])]
    out.append({"name": d.metadata["Name"], "version": d.version, "requires": d.requires or [],
                "files": files, "direct_url": d.read_text("direct_url.json"),
                "installer": (d.read_text("INSTALLER") or "").strip(), "has_file_list": d.files is not None})
print(json.dumps({"python": sys.version.split()[0], "packages": out, "path": sys.path}))
"""
BINARY = (".so", ".pyd", ".dll", ".dylib", ".jar", ".wasm", ".exe", ".node")
MARKS = [("Rust", (b"/rustc/", b"core::panicking", b"rust_eh_personality")), ("Go", (b"Go build ID", b"runtime.goexit")),
         ("Cython", (b"__pyx_",)), ("Fortran", (b"_gfortran_", b"libgfortran")),
         ("C++", (b"_ZNSt", b"GLIBCXX", b"libc++", b"MSVCP"))]


def norm(name):
    return re.sub(r"[-_.]+", "-", name or "").lower()


def is_binary(path):
    return path.lower().endswith(BINARY) or re.search(r"\.so(\.\d+)+$", path) is not None


def languages(path):
    if path.endswith(".jar"):
        return ["Java"]
    if path.endswith(".wasm"):
        return ["WebAssembly"]
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return []
    found = [name for name, marks in MARKS if any(k in data for k in marks)]
    return found or (["C"] if b"PyInit_" in data or b".text" in data or data[:4] == b"\x7fELF" else ["assembly or unknown"])


def osv(packages):
    query = {"queries": [{"package": {"name": p["name"], "ecosystem": "PyPI"}, "version": p["version"]} for p in packages]}
    req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=json.dumps(query).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        results = json.load(r)["results"]
    for p, r in zip(packages, results):
        p["known_vulnerabilities"] = sorted(v["id"] for v in r.get("vulns", []))


def pins(folder):
    notes = []
    for base, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in (".git", ".venv", "venv", "node_modules", "site-packages")]
        for name in files:
            if not re.match(r"(requirements|constraints).*\.(txt|in)$", name):
                continue
            path = os.path.join(base, name)
            text = open(path, encoding="utf-8", errors="replace").read().replace("\\\n", " ")
            for n, line in enumerate(text.splitlines(), 1):
                line = line.split(" #")[0].strip()
                where = f"{os.path.relpath(path, folder)}:{n}"
                if line.startswith(("--extra-index-url", "--find-links", "--trusted-host")):
                    notes.append(f"{where}: {line.split()[0]} lets another source answer for any package name")
                elif line and not line.startswith(("#", "-")):
                    if "git+" in line or "://" in line:
                        notes.append(f"{where}: installed from an address, not the package index")
                    elif "==" not in line and name.endswith(".txt"):
                        notes.append(f"{where}: version not pinned: {line[:60]}")
                    elif "--hash" not in line and name.endswith(".txt"):
                        notes.append(f"{where}: pinned without a hash: {line[:60]}")
    return notes


def collect(python):
    p = subprocess.run([python, "-c", LISTER], capture_output=True, text=True, timeout=300)
    if p.returncode:
        raise RuntimeError(p.stderr[-400:])
    raw = json.loads(p.stdout)
    names = {norm(d["name"]): d for d in raw["packages"]}
    out = []
    for key, d in sorted(names.items()):
        need = []
        for r in d["requires"]:
            if "extra ==" not in r:
                other = norm(re.match(r"[A-Za-z0-9._-]+", r).group())
                need.append(other)
        native = {}
        for f in d["files"]:
            if is_binary(f):
                for lang in languages(f):
                    native.setdefault(lang, []).append(os.path.basename(f))
        origin = json.loads(d["direct_url"])["url"] if d["direct_url"] else "package index"
        out.append({"name": key, "version": d["version"], "needs": sorted(set(need)),
                    "missing": sorted({n for n in need if n not in names}), "origin": origin,
                    "languages": {k: sorted(v) for k, v in sorted(native.items())},
                    "startup_files": [os.path.basename(f) for f in d["files"] if f.endswith(".pth")],
                    "files_unknown": not d["has_file_list"]})
    for p in out:
        p["needed_by"] = sorted(q["name"] for q in out if p["name"] in q["needs"])
    return {"python": raw["python"], "packages": out}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--project")
    ap.add_argument("--osv", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        r = collect(a.python)
        if a.osv:
            osv(r["packages"])
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    r["vulnerabilities_checked"] = a.osv
    r["pinning"] = pins(a.project) if a.project else []
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    print(f"Python {r['python']}: {len(r['packages'])} packages")
    alert = bool(r["pinning"])
    for p in r["packages"]:
        notes = [f"{k}: {len(v)} file{'s' if len(v) > 1 else ''}" for k, v in p["languages"].items()]
        notes += [f"runs at startup: {', '.join(p['startup_files'])}"] if p["startup_files"] else []
        notes += [f"from {p['origin']}"] if p["origin"] != "package index" else []
        notes += [f"KNOWN VULNERABILITIES {', '.join(p['known_vulnerabilities'])}"] if p.get("known_vulnerabilities") else []
        alert = alert or bool(p.get("known_vulnerabilities"))
        if notes:
            print(f"  {p['name']} {p['version']}  {'; '.join(notes)}  (needed by {', '.join(p['needed_by']) or 'nothing installed'})")
    for n in r["pinning"]:
        print(f"  {n}")
    if not a.osv:
        print("Known vulnerabilities NOT checked. Add --osv to check.")
    return 1 if alert else 0


if __name__ == "__main__":
    sys.exit(main())
