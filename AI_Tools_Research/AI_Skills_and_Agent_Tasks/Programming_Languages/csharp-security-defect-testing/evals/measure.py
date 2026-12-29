#!/usr/bin/env python3
"""Measure the scanner on a public test set for C# that was not written for this skill.

  python3 evals/measure.py FOLDER [--step 1] [--out results.json]

FOLDER is the unpacked "Juliet C# 1.3" of NIST, https://samate.nist.gov/SARD/test-suites/110. Every case has one deliberate
defect and corrected versions of the same code. A case counts as found when a check for that weakness reports the defective
code, and as a false alarm when the same check reports the corrected code.

Nothing is compiled or run. --step 10 takes every tenth case.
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
import flow             # noqa: E402
import csmodel          # noqa: E402
import scan             # noqa: E402

JULIET = {k: v.split() for k, v in {"CWE15": "INJ-04 SQL-01 CMD-04", "CWE23": "FIL-01 FIL-04", "CWE36": "FIL-01 FIL-04", "CWE78": "CMD-01 CMD-02 CMD-04", "CWE80": "WEB-01", "CWE81": "WEB-01 WEB-09", "CWE83": "WEB-01", "CWE89": "SQL-01 SQL-02 SQL-04", "CWE90": "INJ-01", "CWE94": "RFL-", "CWE113": "INJ-02", "CWE114": "NAT- RFL-", "CWE117": "INJ-03", "CWE129": "COL-01 COL-08", "CWE134": "TXT-04", "CWE190": "NUM-01", "CWE191": "NUM-02 NUM-01", "CWE193": "COL-02 COL-01", "CWE197": "NUM-04", "CWE209": "LOG-02 WEB-09", "CWE226": "SEC-04 SEC-", "CWE248": "EXC-", "CWE252": "COL-12 NET-04 RES- EXC-", "CWE256": "SEC-01 SEC-02", "CWE259": "SEC-01", "CWE261": "CRY-13 CRY-01", "CWE284": "NAT-09 FIL-07 WIN-03", "CWE313": "SEC- FIL-", "CWE314": "SEC-", "CWE315": "SEC-03", "CWE319": "NET-02 SEC-03", "CWE321": "CRY-04", "CWE325": "CRY-", "CWE327": "CRY-01", "CWE328": "CRY-02 CRY-07", "CWE329": "CRY-05", "CWE336": "CRY-15", "CWE338": "CRY-06", "CWE350": "NET-08", "CWE366": "CON-", "CWE369": "NUM-05", "CWE378": "FIL-07 FIL-06", "CWE379": "FIL-06", "CWE390": "EXC-01", "CWE395": "EXC-12", "CWE396": "EXC-02", "CWE397": "EXC-09", "CWE398": "QLT- NUM- CLS-", "CWE400": "PAR-05 ASY-05 CON- QLT-12 NUM-18 COL-08 PAR- FIL-03", "CWE404": "RES-", "CWE426": "CMD-03", "CWE427": "CMD-04 CMD-03 NAT-", "CWE459": "RES- FIL-06", "CWE470": "RFL-01", "CWE476": "NUL-", "CWE477": "OLD-", "CWE478": "CLS-07", "CWE481": "QLT-10", "CWE482": "QLT-", "CWE483": "QLT-11", "CWE486": "EQL-09", "CWE253": "COL-12", "CWE506": "LOG-03", "CWE510": "LOG-03 ACC-02 NET-", "CWE511": "LOG-03", "CWE523": "NET-02 SEC-03", "CWE526": "LOG-", "CWE532": "LOG-01", "CWE535": "LOG-01", "CWE539": "ACC-05 WEB-07 SEC-03", "CWE546": "QLT-07", "CWE549": "GUI-06", "CWE561": "QLT-03", "CWE563": "QLT-04", "CWE566": "SQL-05", "CWE570": "QLT-09", "CWE571": "QLT-09", "CWE582": "CLS-10 COL-", "CWE598": "SEC-03", "CWE601": "WEB-02", "CWE605": "NET-", "CWE606": "QLT-12 PAR-", "CWE609": "CON-09", "CWE613": "ACC-05", "CWE614": "WEB-07", "CWE615": "QLT-07 SEC-", "CWE617": "LOG-05", "CWE643": "XML-04", "CWE667": "CON-", "CWE674": "QLT-13", "CWE681": "NUM-04 NUM-06 NUM-12 NUM-16", "CWE690": "NUL-", "CWE759": "CRY-07 CRY-02", "CWE760": "CRY-08", "CWE764": "CON-", "CWE765": "CON-", "CWE772": "RES-", "CWE775": "RES-", "CWE789": "COL-08", "CWE832": "CON-", "CWE833": "CON-03", "CWE835": "QLT-12"}.items()}


def case_of(path):
    name = os.path.basename(path)[:-3]
    return re.sub(r"_(bad|good\w*|base)$", "", re.sub(r"(_\d+)([a-e]|_(bad|good\w*|base))$", r"\1", name))


def batch(job):
    base, files, support = job
    units = [csmodel.parse(os.path.relpath(p, base), open(p, encoding="utf-8", errors="replace").read()) for p in files + support]
    project, stopped, reports = flow.Project(units), [], {u.path: scan.Report(u.path, u) for u in units}
    scan.follow(project, reports, stopped)
    bad, good = collections.defaultdict(set), collections.defaultdict(set)
    for u in units[:len(files)]:
        for part in scan.PARTS:
            part(reports[u.path], u, project)
        reports[u.path].settle()
        case = case_of(u.path)
        want = JULIET.get(case.split("_")[0], [])
        for f in reports[u.path].items:
            if any(f["rule"][3:].startswith(x) for x in want):
                scope = os.path.basename(u.path) if f["scope"] == "<file>" else f["scope"]
                last = scope.split(".")[-1].lower()
                if "bad" in last or "_bad" in scope.lower():
                    bad[case].add(f["rule"])
                elif "good" in last or "_good" in scope:
                    good[case].add(f["rule"])
    return {k: sorted(v) for k, v in bad.items()}, {k: sorted(v) for k, v in good.items()}, [f"{x['file']}: {x['reason']}" for x in stopped]


def juliet(folder, step, only=""):
    root = next((d for d, sub, _ in os.walk(folder) if "testcases" in sub), None)
    if not root:
        sys.exit("no testcases folder found")
    support = glob.glob(os.path.join(root, "testcasesupport", "*.cs"))
    cases, helpers = collections.defaultdict(list), collections.defaultdict(list)
    for p in sorted(glob.glob(os.path.join(root, "testcases", "**", "CWE*.cs"), recursive=True)):
        if p.endswith("_Helper.cs"):
            helpers[os.path.dirname(p)].append(p)
        else:
            cases[case_of(p)].append(p)
    keys = sorted(k for k in cases if not only or k.split("_")[0] == only)[::step]
    jobs = []
    for i in range(0, len(keys), 25):
        files = [p for k in keys[i:i + 25] for p in cases[k]]
        jobs.append((root, files + [h for d in sorted({os.path.dirname(p) for p in files}) for h in helpers[d]], support))
    bad, good, stopped = {}, {}, []
    with multiprocessing.Pool() as pool:
        for b, g, s in pool.imap_unordered(batch, jobs):
            bad.update(b)
            good.update(g)
            stopped += s
    rows, forms = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    for k in keys:
        n = re.search(r"_(\d\d)$", k)
        form = "other" if not n else "01, straight code" if n[1] == "01" else "02 to 19, conditions and loops" if n[1] < "20" else "21 and up, methods, classes and files"
        for c in (rows[k.split("__")[0].split("_")[0]], forms[form], rows["All"]):
            c["cases"] = c.get("cases", 0) + 1
            c["found"] = c.get("found", 0) + (k in bad)
            c["false"] = c.get("false", 0) + (k in good)
    for x in stopped[:5]:
        print("STOPPED", x)
    return {"by_weakness": rows, "by_form": forms, "missed": [k for k in keys if k not in bad], "false": {k: good[k] for k in keys if k in good}}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--step", type=int, default=1)
    ap.add_argument("--only", default="", help="one weakness, such as CWE89")
    ap.add_argument("--out")
    a = ap.parse_args()
    got = juliet(a.folder, a.step, a.only)
    for title in ("by_weakness", "by_form"):
        print(f"\n{title.replace('_', ' '):<46}" + "".join(f"{h:>13}" for h in ("cases", "found", "false")))
        for k, c in sorted(got[title].items(), key=lambda x: (x[0].startswith("All"), int(re.sub(r"\D", "", x[0]) or 0) if x[0].startswith("CWE") else 0, x[0])):
            print(f"{k:<46}" + "".join(f"{c.get(h, 0):>13}" for h in ("cases", "found", "false")))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(got, fh, indent=1)


if __name__ == "__main__":
    main()
