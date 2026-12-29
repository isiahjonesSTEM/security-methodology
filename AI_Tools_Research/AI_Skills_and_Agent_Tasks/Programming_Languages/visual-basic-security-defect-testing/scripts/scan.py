#!/usr/bin/env python3
"""Find candidate defects in Visual Basic of every kind, scripts, Office files, projects and compiled files. Every check is in references/checks.md.

A result here is a candidate, not a confirmed defect. prove.py confirms or rejects it.

  python3 scan.py PATH [--out findings.json] [--analyze] [--sarif FILE ...] [--dispositions FILE]

Reads the source without compiling or running it. Macros are taken out of Office files without Office, and nothing in them is started.
--analyze also runs the Visual Basic .NET compiler with all warnings on the .vb files that compile here; no build step of the project runs.
--sarif takes results of other analyzers. Python 3.9 or later, standard library only.

Exit codes: 0 = every file read and nothing open, 1 = open candidates, 2 = nothing open but something was not read
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.setrecursionlimit(20000)
import checks_lang      # noqa: E402
import checks_sys       # noqa: E402
import checks_plant     # noqa: E402
import checks_office    # noqa: E402
import checks_net       # noqa: E402
import legacy           # noqa: E402
import project as beside_source  # noqa: E402
import reports as others      # noqa: E402
import rules            # noqa: E402
import vbfiles          # noqa: E402
import vbflow           # noqa: E402
from look import is_test, link  # noqa: E402

RULES = dict(rules.RULES)
sys.path.append(os.path.join(HERE, "..", "..", "..", "Workflow_and_Traceability", "exposure-guard"))
sys.path.append(os.path.join(HERE, "..", "..", "..", "Workflow_and_Traceability", "attribution"))
try:
    import attribution  # noqa: E402    who, what, when, where, how and why
except ImportError:
    attribution = None
try:
    import exposure     # noqa: E402
    RULES.update({k: v[:2] for k, v in exposure.RULES.items()})
except ImportError:     # the skill was downloaded without the rest of the catalog
    exposure = None

VERSION = "1.0.0"
TOOL = "visual-basic-security-defect-testing"
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".vs", ".idea", "obj"}
OTHER = {".cs": ("C#", "defect-testing:dotnet"), ".fs": ("F#", None), ".ps1": ("PowerShell", "defect-testing:shell"), ".bat": ("Batch", "defect-testing:shell"), ".cmd": ("Batch", "defect-testing:shell")}
BESIDE = {".cs", ".fs"}
HIDE = {"VB-SEC-01", "VB-SEC-02", "VB-SEC-03", "VB-ACC-01", "VB-CRY-02", "VB-WSH-04", "VB-OFF-20", "VB-NET-09", "VB-PRT-11", "VB-XLS-15", "VB-BIN-03", "EXP-01", "EXP-02"}


def fingerprint(items):
    """Stable when lines move; changes when the file, function, rule or flagged code changes."""
    seen = {}
    for f in items:
        key = "|".join([f["rule"], f["file"], f["scope"], " ".join(f.get("key", f["code"]).split())])
        n = seen[key] = seen.get(key, 0) + 1
        f["fingerprint"] = hashlib.sha256(f"{key}|{n}".encode()).hexdigest()[:16]
        f.pop("key", None)


def load_dispositions(path):
    if not path or not os.path.exists(path):
        return {}
    out = {}
    with open(path, encoding="utf-8") as fh:
        rows = json.load(fh)["dispositions"]
    for d in rows:
        missing = [k for k in ("fingerprint", "decision", "reason", "approved_by", "approved_on", "expires") if not str(d.get(k, "")).strip()]
        if missing:
            raise ValueError(f"disposition {d.get('fingerprint', '?')} is missing {', '.join(missing)}")
        if d["decision"] not in ("accepted_risk", "false_positive"):
            raise ValueError(f"disposition {d['fingerprint']}: unknown decision {d['decision']!r}")
        dt.date.fromisoformat(d["expires"])
        out[d["fingerprint"]] = d
    return out


# When two checks see the same line, the exact one stays: check -> checks that say it better.
LESS = {"VB-VAL-08": ("VB-VAL-03",), "VB-NUM-04": ("VB-NUM-03",), "VB-NUM-02": ("VB-NUM-01",), "VB-SQL-02": ("VB-SQL-01", "VB-SQL-03", "VB-SQL-04"), "VB-ERR-01": ("VB-ERR-02",), "VB-CMD-05": ("VB-CMD-01", "VB-CMD-02"), "VB-VAL-10": ("VB-QLT-06",), "VB-CMD-06": ("VB-SCD-14",), "VB-GUI-02": ("VB-NUM-09", "VB-NUM-10", "VB-SQL-01", "VB-SQL-02", "VB-SQL-04", "VB-SCD-02"), "VB-TIM-01": ("VB-SCD-07",), "VB-TIM-04": ("VB-PRT-04",), "VB-TIM-11": ("VB-SCD-07",), "VB-ERR-02": ("VB-SAF-04",)}


class Report:
    """Collects findings for one file."""
    def __init__(self, rel, unit):
        self.rel, self.unit, self.items, self.seen = rel, unit, [], {}

    def hit(self, rule, line, method=None, note="", names=(), end_line=None, outside=False, once=None):
        first = self.seen.get((rule, once)) if once is not None else None
        if first is not None:                       # the same thing again elsewhere in this file: one finding with all places
            if line != first["line"] and line not in first["also"]:
                first["also"].append(line)
            return
        old = self.seen.get((rule, line))
        if old is not None:
            if note and note not in old["note"] and len(old["note"]) < 200 and not outside:
                old["note"] += "; " + note
            return
        code = self.unit.lines[line - 1].strip() if 0 < line <= len(self.unit.lines) else ""
        shown = re.sub(r'"[^"]*"', '"<hidden>"', code) if rule in HIDE else code
        note = re.sub(r'"[^"]*"', '"<hidden>"', note) if rule in HIDE else note
        f = {"rule": rule, "cwe": RULES[rule][0], "title": RULES[rule][1], "file": self.rel, "line": line, "end_line": end_line or line, "scope": method.scope if method is not None else "<file>",
             "scope_lines": [getattr(method, "start", method.line), method.end] if method is not None else None, "code": shown[:300], "key": code if rule in HIDE else shown, "note": note[:400], "only_when": [],
             "names": sorted({n for n in names if n})[:8], "outside": outside, "also": []}
        self.seen[(rule, line)] = f
        if once is not None:
            self.seen[(rule, once)] = f
        self.items.append(f)

    def settle(self):
        """Keep one check per mistake."""
        where = {}
        for f in self.items:
            if f["also"]:
                f["note"] = (f["note"] + "; " if f["note"] else "") + "also in line " + ", ".join(map(str, sorted(f["also"])[:12])) + (f" and {len(f['also']) - 12} more" if len(f["also"]) > 12 else "")
            where.setdefault(f["line"], set()).add(f["rule"])
        self.items = [f for f in self.items if not any(better in where[f["line"]] for better in LESS.get(f["rule"], ()))]


def follow(project, problems):
    """Run every procedure on what is known about its values."""
    engine = vbflow.Engine(project).run()
    for path, scope, why in engine.trouble:
        problems.append({"file": path, "reason": f"values not followed in {scope}: {why}"})
        if os.environ.get("SCAN_DEBUG"):
            raise ValueError(f"{path} {scope}: {why}")


PARTS = [checks_lang.run, checks_sys.run, checks_plant.run, checks_office.run, checks_net.run, legacy.run]


class quiet_errors:
    """A part that fails is written down, and the rest goes on."""

    def __init__(self, problems, what):
        self.problems, self.what = problems, what

    def __enter__(self):
        return self

    def __exit__(self, kind, exc, trace):
        if kind and issubclass(kind, (ValueError, KeyError, IndexError, AttributeError, TypeError, OSError, re.error)) and not os.environ.get("SCAN_DEBUG"):
            self.problems.append({"file": self.what, "reason": f"checks stopped: {kind.__name__}: {exc}"})
            return True
        return False


def ready(f, base, cwe=None):
    """A finding outside the methods, with the same fields as all others."""
    r = RULES[f["rule"]]
    return {"rule": f["rule"], "cwe": cwe or r[0], "title": r[1], "file": f["file"], "line": f["line"], "end_line": f["line"], "scope": "<file>", "scope_lines": None, "code": f["code"], "key": f["code"] + "|" + f["note"], "note": f["note"], "only_when": [], "names": f["names"], "outside": False}


def read(units, problems, tests):
    """The findings of each file, in the same order as the files."""
    project = vbflow.Project(units)
    reports = [Report(u.path, u) for u in units]
    follow(project, problems)
    for u in units:
        link(u)
    for r, u in zip(reports, units):
        for part in PARTS:
            try:
                part(r, u, project)
            except (IndexError, KeyError, AttributeError, TypeError, ValueError, StopIteration, RecursionError, re.error) as exc:
                problems.append({"file": u.path, "reason": f"checks of {part.__module__} stopped: {type(exc).__name__}: {exc}"})
                if os.environ.get("SCAN_DEBUG"):
                    raise
        r.settle()
    return [r.items for r in reports], project


def others_here(root, base, problems):
    """Files of other languages, which other skills read."""
    if not os.path.isdir(root):
        return
    found = {}
    for path in vbfiles.files(root):
        ext = os.path.splitext(path)[1].lower()
        if ext in OTHER:
            found.setdefault(ext, []).append(os.path.relpath(path, base).replace(os.sep, "/"))
    for ext, fs in found.items():
        what, needs = OTHER[ext]
        problems.append({"file": fs[0] + (f" and {len(fs) - 1} more" if len(fs) > 1 else ""), "reason": f"{what} source; " + (f"needs {needs}" if needs else "no skill reads it yet")})


def scan(root, dispositions=None, today=None, analyze=None, sarif=(), tests=False):
    day = (today or dt.date.today()).isoformat()
    root = os.path.abspath(root)
    base, here = vbfiles.read(root)
    units, problems = here.units, here.problems
    others_here(root, base, problems)
    findings = []
    aside = [] if tests or not os.path.isdir(root) else sorted({u.path for u in units if is_test(u.path)})
    rows, project = read(units, problems, tests)
    if any(u.alternate for u in units):             # the other branch of #If, which another build uses
        second = [vbfiles.again(u) if u.alternate else u for u in units]
        for k, more in enumerate(read(second, [], tests)[0]):
            if units[k].alternate:
                have = {(f["rule"], f["line"]) for f in rows[k]}
                rows[k] += [dict(f, note=(f["note"] + "; " if f["note"] else "") + "in the other branch of #If") for f in more if f["line"] in second[k].read_lines - units[k].read_lines and (f["rule"], f["line"]) not in have]
    kept = {}
    for u, items in zip(units, rows):
        if u.path in aside:                        # a test may break rules on purpose; a real key in it is still a real key
            items = [f for f in items if f["rule"] == "VB-SEC-01" and checks_sys.KEYLIKE.search("\n".join(u.lines[f["line"] - 1:f["line"] + 1]))]
        if re.search(r"(?i)\.designer\.vb$", u.path) or "<auto-generated" in "\n".join(u.lines[:8]):       # a tool writes this file again, so a person cannot repair it there
            items = [f for f in items if f["rule"].startswith(("VB-SEC", "VB-NET", "VB-PRT", "VB-DOT-10"))]
        kept.setdefault(u.path, []).extend(items)
    for items in kept.values():
        items.sort(key=lambda f: (f["line"], f["rule"]))
        for f in items:
            f.pop("also", None)
        fingerprint(items)
        findings.extend(items)
    beside, used = [], []
    with quiet_errors(problems, "workbooks, projects and compiled files"):
        beside += [ready(f, base) for f in beside_source.run(root, base, here, project, today)]
    if analyze or sarif:
        said = [x for p in sarif for x in others.sarif(base, p)]
        if analyze:
            net = [u.path for u in units if u.net and u.path.lower().endswith(".vb") and (tests or not is_test(u.path))]
            got = others.lint(base, net, [os.path.join(b, n) for b, _, fs in os.walk(base) for n in fs if n.lower().endswith(".dll")])
            if got is not None:
                got, count = got
                used.append(f"Visual Basic .NET compiler on {count} of {len(net)} files")
                said += got
        at = {}
        for f in findings:
            if not f["rule"].startswith(("VB-QLT", "VB-OLD")):
                at.setdefault((f["file"], f["line"]), f)
        for rel, line, note, cwe in dict.fromkeys(said):
            if (rel, line) in at:                      # an analyzer that agrees is added to the finding that is already there
                same = at[rel, line]
                same["also"] = sorted(set(same.get("also", []) + [note]))
            elif tests or not is_test(rel):
                code = next((u.lines[line - 1].strip() for u in units if u.path == rel and 0 < line <= len(u.lines)), "")
                beside.append(ready({"rule": "VB-ANA-01", "file": rel, "line": line, "code": code, "note": note, "names": []}, base, cwe))
    if exposure and os.path.isdir(root):
        beside += exposure.findings(base)
    fingerprint(beside)
    findings.extend(beside)
    for f in findings:
        d = (dispositions or {}).get(f["fingerprint"])
        f["status"] = "open" if not d else d["decision"] if d["expires"] >= day else "open"
        if d:
            f["disposition"] = dict(d, expired=d["expires"] < day)
    return {"tool": f"{TOOL}/scan.py", "version": VERSION, "exposure_checked": bool(exposure), "analyzers": used, "files_scanned": len(units),
            "functions": sum(len(u.procs) for u in units), "tests_left_out": aside, "not_scanned": problems, "findings": findings}


def parse(ap):
    """The arguments, with who, where and why."""
    return attribution.parse(ap) if attribution else ap.parse_args()


def trail(what, about, where, earlier=(), evidence=""):
    """What came before, and this step. Empty when the skill was downloaded without the rest of the catalog."""
    return attribution.stamp(what, about, where, earlier=earlier, evidence=evidence) if attribution else []


def trail_text(rows):
    return "\n" + attribution.section(rows) if attribution and rows else ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path")
    ap.add_argument("--out", help="write the full JSON result to this file")
    ap.add_argument("--dispositions", help="human-approved exceptions (JSON)")
    ap.add_argument("--analyze", action="store_true", help="also run the Visual Basic .NET compiler with all warnings")
    ap.add_argument("--sarif", action="append", default=[], help="result file of another analyzer")
    ap.add_argument("--tests", action="store_true", help="also report what is found in the test code of the project")
    a = parse(ap)
    if not os.path.exists(a.path):
        ap.error(f"no such path: {a.path}")
    try:
        result = scan(a.path, load_dispositions(a.dispositions), analyze=a.analyze, sarif=a.sarif, tests=a.tests)
    except (ValueError, KeyError, OSError) as exc:
        print(f"Disposition file rejected: {exc}", file=sys.stderr)
        return 2
    result["attribution"] = trail("code scanned", f"{len(result['findings'])} candidates", os.path.basename(os.path.abspath(a.path)))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
    for f in result["findings"]:
        print(f"{f['status']:<15} {f['rule']} {f['cwe']} {f['fingerprint']} {f['file']}:{f['line']} in {f['scope']}" + (f"  ({f['note']})" if f.get("note") else ""))
    for n in result["not_scanned"]:
        print(f"NOT SCANNED     {n['file']}: {n['reason']}")
    if result["tests_left_out"]:
        print(f"TEST CODE       {len(result['tests_left_out'])} files were read, and only real keys in them are reported. --tests reports everything.")
    if not result["exposure_checked"]:
        print("NOT CHECKED     public exposure: the exposure-guard folder is missing. Download the whole catalog folder.")
    if a.analyze and not result["analyzers"]:
        print("NOT CHECKED     Visual Basic .NET compiler: no .NET SDK was found, or there is no .vb file")
    if a.out and exposure and exposure.git(os.path.dirname(os.path.abspath(a.out)), "ls-files", "--error-unmatch", os.path.abspath(a.out)):
        print(f"WARNING         {a.out} is tracked by git. Findings must not be committed.")
    still = [f for f in result["findings"] if f["status"] == "open"]
    print(f"{result['files_scanned']} files and {result['functions']} procedures read, {len(result['not_scanned'])} files not fully read, "
          f"{len(still)} open candidates, {len(result['findings']) - len(still)} with a human disposition")
    return 1 if still else 2 if result["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
