#!/usr/bin/env python3
"""Measure the scanner on the C++ files of NIST's Juliet test suite, which was not written for this skill.

  python3 evals/measure_juliet.py FOLDER [--forms 01,12,41,51] [--out results.json]

FOLDER is the unpacked "Juliet C/C++ 1.3" download from https://samate.nist.gov/SARD/test-suites/112. Nothing is compiled.
Every case has one deliberate defect and corrected versions of the same code. A case counts as found when a check
for that weakness reports the defective code, and as a false alarm when the same check reports the corrected code.
C++ files only (the C files are for the C skill). The two digits in a file name are its form: 01 is straight code, the others hide the defect behind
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
import cmodel           # noqa: E402
import cpp_project      # noqa: E402
import flow             # noqa: E402
import rules            # noqa: E402
import scan             # noqa: E402

M = lambda *n: {rules.name(f"C-MEM-{x:02d}") for x in n}
C = lambda *n: {f"CPP-{x}" for x in n}
WRITE = M(1, 2, 3, 4, 5, 6, 7, 9, 17, 19, 20, 21, 25, 28, 31) | C("NET-06", "ITR-05", "ITR-07", "OWN-19", "STR-03", "SER-02")
EXPECT = {"CWE121": WRITE, "CWE122": WRITE, "CWE124": M(20, 31, 6) | C("ITR-05"), "CWE126": M(6, 20, 26, 35) | C("ITR-05"), "CWE127": M(6, 20, 35) | C("ITR-05"), "CWE134": {"C-FMT-01", "C-FMT-02"}, "CWE78": C("CMD-01", "CMD-02"), "CWE426": C("CMD-02", "CMD-01"), "CWE427": C("CMD-02") | {"C-PRV-04"},
          "CWE190": C("NUM-03"), "CWE191": C("NUM-03", "NUM-02"), "CWE194": C("NUM-02"), "CWE195": C("NUM-02"), "CWE197": C("NUM-01"), "CWE23": C("IOS-04"), "CWE36": C("IOS-04"), "CWE259": C("SEC-01"), "CWE321": C("CRY-04"),
          "CWE369": C("NUM-05"), "CWE390": C("EXC-04"), "CWE400": C("SER-02"), "CWE401": M(34, 29, 15) | C("OWN-07", "OWN-08"), "CWE404": M(34, 29, 15) | C("OWN-07") | {"C-RES-01"}, "CWE415": M(13) | C("OWN-04", "CLS-03"), "CWE416": M(12) | C("OWN-03", "LIF-11", "CLS-03"),
          "CWE457": M(23, 32) | C("UND-06"), "CWE476": M(33), "CWE562": C("LIF-01"), "CWE590": M(14) | C("OWN-01", "OWN-02"), "CWE606": C("SER-02"), "CWE617": C("EXC-13"), "CWE690": M(16) | C("OWN-17", "OWN-18"), "CWE761": M(14), "CWE762": C("OWN-01", "OWN-02"),
          "CWE773": {"C-RES-01"}, "CWE775": {"C-RES-01"}, "CWE789": C("SER-02", "OWN-16", "NUM-03") | {"C-MEM-18"}, "CWE672": C("ITR-01", "ITR-02", "OWN-03"), "CWE758": C("UND-05", "UND-06") | M(23, 32), "CWE843": C("POL-04", "POL-02", "POL-15")}


def one(job):
    base, paths, support = job
    units = [cmodel.Unit(os.path.basename(p), open(p, errors="replace").read()) for p in support + paths]
    project, bad, good, stopped = flow.Project(units), set(), set(), []
    cpp_project.before(project, "")
    for u in units[len(support):]:
        r = scan.check(u, project, stopped)
        for f in u.functions:
            hits = {i["rule"] for i in r.items if i["scope"] == f.name or i["scope"] == "<file>" and f.line <= i["line"] <= f.end_line}
            own = f.name if "::" in f.name else f.short
            if "good" in own:
                good |= hits
            elif re.search("bad", own, re.I):
                bad |= hits
        for c in u.classes:
            hits = {i["rule"] for i in r.items if i["scope"] == "<file>" and c.line <= i["line"] <= c.end_line}
            (good if "good" in c.name.lower() else bad if "bad" in c.name.lower() else set()).update(hits)
    return sorted(bad), sorted(good), stopped


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--forms", help="only these forms, such as 01,41")
    ap.add_argument("--out")
    a = ap.parse_args()
    root = next((d for d, sub, _ in os.walk(a.folder) if "testcases" in sub), None)
    if not root:
        sys.exit("no testcases folder found")
    support = [p for n in ("std_testcase.h",) for p in [os.path.join(root, "testcasesupport", n)] if os.path.exists(p)]
    groups = collections.defaultdict(list)
    for p in glob.glob(os.path.join(root, "testcases", "**", "*.*"), recursive=True):
        m = re.match(r"((CWE\d+)_.*_(\d\d))(?:[a-e]|_bad|_good\w*|_base)?\.(?:cpp|h)$", os.path.basename(p))
        if m and m[2] in EXPECT and (not a.forms or m[3] in a.forms.split(",")):
            groups[(m[2], m[3], m[1])].append(p)
    keys = sorted(k for k in groups if any(p.endswith(".cpp") for p in groups[k]))
    with multiprocessing.Pool() as pool:
        results = pool.map(one, [(k[2], sorted(groups[k]), support) for k in keys], chunksize=20)
    rows, forms = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    for (cwe, form, _), (bad, good, stopped) in zip(keys, results):
        for c in (rows[cwe], forms["01, straight code" if form == "01" else "02 to 18, conditions and loops" if form < "19" else "21 and up, functions, pointers, classes and files"], rows["All"]):
            c["cases"] += 1
            c["found"] += bool(EXPECT[cwe] & set(bad))
            c["false"] += bool(EXPECT[cwe] & set(good))
            c["clean"] += bool(EXPECT[cwe] & (set(bad) - set(good)))
    for x in [x for _, _, st in results for x in st][:5]:
        print("STOPPED", x)
    for title, table in (("By weakness", rows), ("By form", forms)):
        print(f"\n{title:<42}{'cases':>8}{'found':>8}{'only the defect':>17}{'false alarm':>13}")
        for k, c in table.items():
            print(f"{k:<42}{c['cases']:>8}{c['found']:>8}{c['clean']:>17}{c['false']:>13}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"by_weakness": rows, "by_form": forms}, fh, indent=1)


if __name__ == "__main__":
    main()
