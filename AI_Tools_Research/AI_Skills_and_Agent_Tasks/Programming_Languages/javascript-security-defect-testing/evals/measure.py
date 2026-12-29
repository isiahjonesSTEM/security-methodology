#!/usr/bin/env python3
"""Measure the scanner on a public list of real weaknesses that was not written for this skill.

  python3 evals/measure.py list FOLDER                              the packages and versions that are needed
  python3 evals/measure.py run FOLDER PACKAGES [--kind redos] [--out results.json]

FOLDER    a copy of SecBench.js, https://github.com/cristianstaicu/SecBench.js: 600 known weaknesses in packages of npm, each
          with the place of the mistake.
PACKAGES  one folder per version, called name@version (/ in a name becomes __), with the unpacked file that
          `npm pack name@version` downloads. Never install these packages, because some of them harm on installation.

A weakness counts as found when a check for that kind reports the package, and as found at the right place when it reports
the named file. The version with the fix is read too, where there is one. Nothing is run.
"""
import argparse
import collections
import concurrent.futures
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import scan             # noqa: E402

KINDS = {"prototype-pollution": ("JS-PRO",), "redos": ("JS-TXT-01", "JS-TXT-02"), "command-injection": ("JS-CMD-01", "JS-CMD-02", "JS-CMD-04", "JS-MCP-01", "JS-COD-01"),
         "path-traversal": ("JS-FIL-01", "JS-FIL-02", "JS-FIL-03", "JS-FIL-05", "JS-FIL-09"), "code-injection": ("JS-COD", "JS-PAR-03", "JS-CMD-01")}


def entries(folder):
    """[{kind, name, version, fixed, place}] from the package.json of each case."""
    out = []
    for base, dirs, files in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules"))
        kind = next((k for k in KINDS if k in base.replace(os.sep, "/").split("/")), None)
        if kind is None or "package.json" not in files or os.path.basename(base) == kind:
            continue
        with open(os.path.join(base, "package.json"), encoding="utf-8") as fh:
            j = json.load(fh)
        name, _, version = os.path.basename(base).rpartition("_")
        deps = {k: str(v).lstrip("^~=") for k, v in (j.get("dependencies") or {}).items()}
        plain = lambda k: k.lstrip("@").replace("/", "-")
        names = [k for k in deps if plain(k) == plain(name)] or [k for k in deps if k.endswith("/" + name)] or [k for k, v in deps.items() if v == version] or [name]
        out.append({"kind": kind, "name": names[0], "version": version, "fixed": "" if "n/a" in str(j.get("fixedVersion", "n/a")) else j["fixedVersion"].lstrip("^~="), "place": j.get("sink") or ""})
    return out


def one(job):
    row, packages = job
    sys.setrecursionlimit(20000)
    got = {}
    for which in ("version", "fixed"):
        path = os.path.join(packages, f"{row['name'].replace('/', '__')}@{row[which]}")
        if row[which] and os.path.isdir(path):
            got[which] = [(f["file"], f["line"], f["rule"]) for f in scan.scan(path)["findings"] if f["rule"].startswith(KINDS[row["kind"]])]
    return row, got


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("list", "run"))
    ap.add_argument("folder")
    ap.add_argument("packages", nargs="?")
    ap.add_argument("--kind", choices=sorted(KINDS))
    ap.add_argument("--out")
    a = ap.parse_args()
    rows = [r for r in entries(a.folder) if a.kind in (None, r["kind"])]
    if a.action == "list":
        for x in sorted({f"{r['name']}@{r[k]}" for r in rows for k in ("version", "fixed") if r[k]}):
            print(x)
        return 0
    if not a.packages:
        ap.error("run needs the folder with the packages")
    table, missed = collections.defaultdict(collections.Counter), []
    with concurrent.futures.ProcessPoolExecutor() as pool:
        for row, got in pool.map(one, [(r, a.packages) for r in rows]):
            if "version" not in got:
                continue
            hit = bool(got["version"])
            place = re.match(r"(.*?):(\d+)", row["place"])
            there = bool(place) and any(os.path.basename(f) == os.path.basename(place[1].strip()) for f, _, _ in got["version"])
            missed += [] if hit else [f"{row['kind']}: {row['name']}@{row['version']} {row['place']}"]
            for c in (table[row["kind"]], table["All"]):
                c["cases"] += 1
                c["found"] += hit
                c["named file"] += there
                c["fixed versions"] += "fixed" in got
                c["still reported"] += bool(got.get("fixed"))
    heads = ["cases", "found", "named file", "fixed versions", "still reported"]
    print(f"{'kind':<24}" + "".join(f"{h:>16}" for h in heads))
    for k, c in sorted(table.items(), key=lambda x: (x[0] == "All", x[0])):
        print(f"{k:<24}" + "".join(f"{c[h]:>16}" for h in heads))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"table": table, "missed": missed}, fh, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
