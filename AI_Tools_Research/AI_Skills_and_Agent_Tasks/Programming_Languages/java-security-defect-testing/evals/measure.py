#!/usr/bin/env python3
"""Measure the scanner on two public test sets for Java that were not written for this skill.

  python3 evals/measure.py juliet FOLDER [--step 1] [--out results.json]
  python3 evals/measure.py owasp FOLDER [--out results.json]

juliet: the unpacked "Juliet Java 1.3" of NIST, https://samate.nist.gov/SARD/test-suites/111. Every case has one deliberate
        defect and corrected versions of the same code. A case counts as found when a check for that weakness reports the
        defective code, and as a false alarm when the same check reports the corrected code.
owasp:  a copy of the OWASP Benchmark for Java 1.2, https://github.com/OWASP-Benchmark/BenchmarkJava. 2,740 small web pages,
        about half of them safe, with a list of right answers.

Nothing is compiled or run. --step 10 takes every tenth case.
"""
import argparse
import collections
import csv
import glob
import json
import multiprocessing
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import flow             # noqa: E402
import jmodel           # noqa: E402
import scan             # noqa: E402

JULIET = {k: v.split() for k, v in {"CWE15": "CMD-06 INJ-04", "CWE23": "FIL-01", "CWE36": "FIL-01", "CWE78": "CMD-01 CMD-02", "CWE80": "WEB-01", "CWE81": "WEB-10", "CWE83": "WEB-01", "CWE89": "SQL-01 SQL-02 SQL-03 SQL-04", "CWE90": "INJ-01", "CWE111": "NAT-01", "CWE113": "WEB-02", "CWE114": "NAT-02", "CWE129": "COL-01 COL-08", "CWE134": "TXT-04", "CWE190": "NUM-01", "CWE191": "NUM-02", "CWE193": "COL-02 COL-01", "CWE197": "NUM-04", "CWE209": "LOG-01 LOG-03", "CWE226": "CRY-14", "CWE248": "EXC-03 EXC-08", "CWE252": "EXC-09 RES-05", "CWE253": "EXC-10", "CWE256": "SEC-02 SEC-01", "CWE259": "SEC-01", "CWE315": "SEC-03", "CWE319": "NET-05", "CWE321": "CRY-04", "CWE325": "CRY-15", "CWE327": "CRY-01", "CWE328": "CRY-02", "CWE329": "CRY-06", "CWE336": "CRY-11", "CWE338": "CRY-03", "CWE369": "NUM-05", "CWE378": "RES-04", "CWE379": "RES-03", "CWE382": "EXC-12", "CWE383": "CON-25", "CWE390": "EXC-01 EXC-09", "CWE395": "EXC-04", "CWE396": "EXC-02", "CWE397": "EXC-03", "CWE398": "QLT-12 QLT-07 QLT-10", "CWE400": "QLT-14 QLT-15 RES-07 FIL-03", "CWE404": "RES- CON-06 SQL-08", "CWE459": "RES-02", "CWE470": "RFL-01", "CWE476": "NUL-01 NUL-02 NUL-03 NUL-04 NUL-05", "CWE477": "OLD-", "CWE478": "CLS-12", "CWE481": "QLT-06", "CWE482": "QLT-06", "CWE483": "QLT-07", "CWE484": "CLS-11", "CWE486": "EQL-09", "CWE491": "CLS-04", "CWE499": "SER-04", "CWE500": "CLS-08", "CWE506": "LOG-08", "CWE510": "LOG-08 ACC-02 ACC-06 NET-06", "CWE511": "LOG-08", "CWE523": "NET-05 TLS-05", "CWE526": "LOG-02", "CWE533": "LOG- SEC-04", "CWE534": "LOG- SEC-04", "CWE535": "LOG- SEC-04", "CWE539": "WEB-06 SEC-03", "CWE546": "LOG-07", "CWE549": "GUI-03", "CWE561": "QLT-03", "CWE563": "QLT-04", "CWE566": "SQL-05", "CWE568": "CLS-06", "CWE570": "QLT-05", "CWE571": "QLT-05", "CWE572": "CON-01", "CWE579": "SER-07", "CWE580": "CLS-04", "CWE581": "EQL-03", "CWE582": "COL-09", "CWE584": "EXC-05", "CWE585": "CON-19", "CWE586": "CLS-06", "CWE597": "EQL-01", "CWE598": "WEB-14", "CWE600": "WEB-13", "CWE601": "WEB-03", "CWE605": "NET-07", "CWE606": "QLT-14", "CWE607": "COL-09", "CWE609": "CON-02", "CWE613": "ACC-04", "CWE614": "WEB-06", "CWE615": "LOG-05", "CWE617": "EXC-11", "CWE643": "XML-05", "CWE667": "CON-", "CWE674": "QLT-09", "CWE681": "NUM-04 NUM-06 NUM-16", "CWE690": "NUL-02 NUL-01 NUL-10 NUL-05", "CWE698": "WEB-12", "CWE759": "CRY-09", "CWE760": "CRY-10", "CWE764": "CON-14", "CWE765": "CON-14", "CWE772": "RES-01 SQL-08", "CWE775": "RES-01", "CWE789": "COL-08", "CWE832": "CON-14", "CWE833": "CON-05", "CWE835": "QLT-08"}.items()}
OWASP = {"cmdi": "CMD-01 CMD-02 CMD-06", "sqli": "SQL-01 SQL-02 SQL-03 SQL-04", "ldapi": "INJ-01", "pathtraver": "FIL-01", "xss": "WEB-01", "xpathi": "XML-05", "trustbound": "WEB-09", "crypto": "CRY-01 CRY-05", "hash": "CRY-02", "weakrand": "CRY-03", "securecookie": "WEB-06"}
# System.getProperty("user.home") is the outside input of these cases. The skill takes the properties that Java sets itself as known.
PROPERTY = re.compile(r"_Property_|__Property")


def case_of(path):
    name = os.path.basename(path)[:-5]
    return re.sub(r"_(bad|good\w*|base)$", "", re.sub(r"(_\d+)([a-e]|_(bad|good\w*|base))$", r"\1", name))


def batch(job):
    base, files, support = job
    units = [jmodel.parse(os.path.relpath(p, base), open(p, encoding="utf-8", errors="replace").read()) for p in files + support]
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
            if any(f["rule"][5:].startswith(x) for x in want):
                scope = os.path.basename(u.path) if f["scope"] == "<file>" else f["scope"]
                last = scope.split(".")[-1].lower()
                if "bad" in last or "_bad" in scope.lower():
                    bad[case].add(f["rule"])
                elif "good" in last or "_good" in scope:
                    good[case].add(f["rule"])
    return {k: sorted(v) for k, v in bad.items()}, {k: sorted(v) for k, v in good.items()}, [f"{x['file']}: {x['reason']}" for x in stopped]


def juliet(folder, step):
    root = next((d for d, sub, _ in os.walk(folder) if "testcases" in sub), None)
    if not root:
        sys.exit("no testcases folder found")
    support = glob.glob(os.path.join(root, "testcasesupport", "*.java"))
    cases, helpers = collections.defaultdict(list), collections.defaultdict(list)
    for p in sorted(glob.glob(os.path.join(root, "testcases", "**", "CWE*.java"), recursive=True)):
        if p.endswith("_Helper.java"):
            helpers[os.path.dirname(p)].append(p)
        else:
            cases[case_of(p)].append(p)
    keys = sorted(cases)[::step]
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
        for c in (rows[k.split("__")[0].split("_")[0]], forms[form], rows["All"], rows["All, without cases that begin with user.home"] if not PROPERTY.search(k) else {}):
            c["cases"] = c.get("cases", 0) + 1
            c["found"] = c.get("found", 0) + (k in bad)
            c["false"] = c.get("false", 0) + (k in good)
    for x in stopped[:5]:
        print("STOPPED", x)
    return {"by_weakness": rows, "by_form": forms}


def owasp(folder):
    got = collections.defaultdict(set)
    for f in scan.scan(os.path.join(folder, "src", "main"))["findings"]:
        got[os.path.basename(f["file"])[:-5]].add(f["rule"][5:])
    rows = collections.defaultdict(collections.Counter)
    with open(glob.glob(os.path.join(folder, "expectedresults-*.csv"))[0], encoding="utf-8") as fh:
        for row in list(csv.reader(fh))[1:]:
            hit = any(x.startswith(p) for x in got[row[0]] for p in OWASP[row[1]].split())
            for c in (rows[row[1]], rows["All"]):
                c["cases"] += 1
                c["with defect"] += row[2] == "true"
                c["found"] += hit and row[2] == "true"
                c["false"] += hit and row[2] != "true"
    return {"by_kind": rows}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("suite", choices=("juliet", "owasp"))
    ap.add_argument("folder")
    ap.add_argument("--step", type=int, default=1)
    ap.add_argument("--out")
    a = ap.parse_args()
    got = juliet(a.folder, a.step) if a.suite == "juliet" else owasp(a.folder)
    for title, table in got.items():
        heads = ["cases", "with defect", "found", "false"] if a.suite == "owasp" else ["cases", "found", "false"]
        print(f"\n{title.replace('_', ' '):<46}" + "".join(f"{h:>13}" for h in heads))
        for k, c in sorted(table.items(), key=lambda x: (x[0].startswith("All"), int(re.sub(r"\D", "", x[0]) or 0) if x[0].startswith("CWE") else 0, x[0])):
            print(f"{k:<46}" + "".join(f"{c.get(h, 0):>13}" for h in heads))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(got, fh, indent=1)


if __name__ == "__main__":
    main()
