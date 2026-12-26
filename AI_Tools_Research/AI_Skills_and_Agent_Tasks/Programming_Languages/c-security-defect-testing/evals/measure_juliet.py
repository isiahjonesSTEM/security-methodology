#!/usr/bin/env python3
"""Measure the scanner on NIST's Juliet C test suite, which was not written for this skill.

  python3 evals/measure_juliet.py FOLDER [--forms 01,12,41,51] [--out results.json]

FOLDER is the unpacked "Juliet C/C++ 1.3" download from https://samate.nist.gov/SARD/test-suites/112. Nothing is compiled.
Every case has one deliberate defect and corrected versions of the same code. A case counts as found when a check
for that weakness reports the defective code, and as a false alarm when the same check reports the corrected code.
C files only. The two digits in a file name are its form: 01 is straight code, the others hide the defect behind
conditions, loops, function calls, pointers or several files.
"""
import argparse
import collections
import glob
import json
import multiprocessing
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import checks_code      # noqa: E402
import checks_system    # noqa: E402
import cmodel           # noqa: E402
import flow             # noqa: E402
import legacy           # noqa: E402
import scan             # noqa: E402

M = lambda *n: {f"C-MEM-{x:02d}" for x in n}
WRITE = M(1, 2, 3, 4, 5, 6, 7, 9, 17, 19, 20, 21, 25, 28, 31) | {"C-NET-06"}
EXPECT = {"CWE121": WRITE, "CWE122": WRITE, "CWE124": M(20, 31, 6), "CWE126": M(6, 20, 26, 35), "CWE127": M(6, 20, 35), "CWE134": {"C-FMT-01", "C-FMT-02"}, "CWE78": {"C-CMD-01", "C-CMD-02", "C-CMD-03"},
          "CWE190": {"C-INT-14", "C-INT-13"}, "CWE191": {"C-INT-14", "C-INT-10"}, "CWE194": {"C-INT-02"}, "CWE195": {"C-INT-02"}, "CWE197": {"C-INT-04"}, "CWE252": {"C-ERR-01"}, "CWE253": {"C-ERR-07"},
          "CWE369": {"C-INT-07"}, "CWE377": {"C-FIL-02"}, "CWE400": {"C-RES-04"}, "CWE401": M(34, 29, 15), "CWE415": M(13), "CWE416": M(12), "CWE457": M(23, 32), "CWE467": M(9, 19), "CWE476": M(33),
          "CWE590": M(14), "CWE606": {"C-RES-04"}, "CWE690": M(16), "CWE761": M(14), "CWE789": {"C-RES-03", "C-MEM-18"}}


def one(job):
    base, paths, support = job
    units = [cmodel.Unit(os.path.basename(p), open(p, errors="replace").read()) for p in support + paths]
    project, bad, good = flow.Project(units), set(), set()
    for u in units[len(support):]:
        r = scan.Report(u.path, u)
        checks_code.run(r, u, project)
        checks_system.run(r, u, project)
        legacy.source(r, u, project)
        r.settle()
        for f in u.functions:
            hits = {i["rule"] for i in r.items if i["scope"] == f.name}
            if "good" in f.name:
                good |= hits
            elif re.search("bad", f.name, re.I):
                bad |= hits
    return sorted(bad), sorted(good)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--forms", help="only these forms, such as 01,41")
    ap.add_argument("--out")
    a = ap.parse_args()
    root = next((d for d, sub, _ in os.walk(a.folder) if "testcases" in sub), None)
    if not root:
        sys.exit("no testcases folder found")
    support = [p for n in ("std_testcase.h", "io.c") for p in [os.path.join(root, "testcasesupport", n)] if os.path.exists(p)]
    groups = collections.defaultdict(list)
    for p in glob.glob(os.path.join(root, "testcases", "**", "*.c"), recursive=True):
        m = re.match(r"((CWE\d+)_.*_(\d\d))[a-e]?\.c$", os.path.basename(p))
        if m and m[2] in EXPECT and (not a.forms or m[3] in a.forms.split(",")):
            groups[(m[2], m[3], m[1])].append(p)
    keys = sorted(groups)
    with multiprocessing.Pool() as pool:
        results = pool.map(one, [(k[2], sorted(groups[k]), support) for k in keys], chunksize=20)
    rows, forms = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    for (cwe, form, _), (bad, good) in zip(keys, results):
        for c in (rows[cwe], forms["01, straight code" if form == "01" else "02 to 18, conditions and loops" if form < "19" else "21 and up, functions, pointers and files"], rows["All"]):
            c["cases"] += 1
            c["found"] += bool(EXPECT[cwe] & set(bad))
            c["false"] += bool(EXPECT[cwe] & set(good))
            c["clean"] += bool(EXPECT[cwe] & (set(bad) - set(good)))
    for title, table in (("By weakness", rows), ("By form", forms)):
        print(f"\n{title:<42}{'cases':>8}{'found':>8}{'only the defect':>17}{'false alarm':>13}")
        for k, c in table.items():
            print(f"{k:<42}{c['cases']:>8}{c['found']:>8}{c['clean']:>17}{c['false']:>13}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"by_weakness": rows, "by_form": forms}, fh, indent=1)


if __name__ == "__main__":
    main()
