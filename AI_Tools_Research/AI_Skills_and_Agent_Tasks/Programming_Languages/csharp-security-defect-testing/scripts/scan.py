#!/usr/bin/env python3
"""Find candidate defects in C# source, .NET projects, settings, pages and compiled files. Every check is in references/checks.md.

A result here is a candidate, not a confirmed defect. prove.py confirms or rejects it.

  python3 scan.py PATH [--out findings.json] [--facts facts.json] [--analyze] [--sarif FILE ...] [--dispositions FILE]

Reads the source without compiling or running it, so it works on old versions and on code whose libraries are missing.
--analyze also runs the C# compiler with the .NET analyzers on the files that compile here; no build step of the project runs.
--sarif takes results of other analyzers, such as SonarAnalyzer, CodeQL or Semgrep. Python 3.9 or later, standard library only.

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
import checks_flow      # noqa: E402
from cslook import is_test  # noqa: E402
import checks_lang      # noqa: E402
import checks_run       # noqa: E402
import checks_sec       # noqa: E402
import checks_plant     # noqa: E402
import legacy           # noqa: E402
import project as beside_source  # noqa: E402
import reports as others      # noqa: E402
import deps             # noqa: E402
import flow             # noqa: E402
import csmodel          # noqa: E402
import rules            # noqa: E402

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
TOOL = "csharp-security-defect-testing"
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".vs", ".idea", "obj"}
OTHER = {".vb": ("Visual Basic", "defect-testing:vba"), ".bas": ("Visual Basic", "defect-testing:vba"), ".frm": ("Visual Basic 6", "defect-testing:vba"), ".fs": ("F#", None), ".xoml": ("Workflow", None)}
HIDE = {"CS-SEC-01", "CS-SEC-02", "CS-CRY-04", "CS-ACC-02", "CS-EMB-05", "EXP-01", "EXP-02"}


def fingerprint(items):
    """Stable when lines move; changes when the file, function, rule or flagged code changes."""
    seen = {}
    for f in items:
        key = "|".join([f["rule"], f["file"], f["scope"], " ".join(f.get("key", f["code"]).split())])
        n = seen[key] = seen.get(key, 0) + 1
        f["fingerprint"] = hashlib.sha256(f"{key}|{n}".encode()).hexdigest()[:16]
        f.pop("key", None)


def source_files(root):
    if os.path.isfile(root):
        yield root
        return
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name.lower().endswith((".cs", ".csx", ".cake", ".cshtml.cs")):
                yield os.path.join(base, name)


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
LESS = {"CS-NUL-01": ("CS-NUL-05", "CS-NUL-06"), "CS-NUL-02": ("CS-NUL-10", "CS-NUL-08", "CS-NUL-03", "CS-NUL-06"), "CS-NUM-04": ("CS-NUM-01", "CS-NUM-02"), "CS-FIL-04": ("CS-FIL-01", "CS-FIL-02", "CS-FIL-09"), "CS-CON-18": ("CS-CMD-05",), "CS-COL-06": ("CS-SQL-08",), "CS-SER-02": ("CS-SER-01",), "CS-NUM-17": ("CS-PAR-01",), "CS-QLT-04": ("CS-COL-12", "CS-NET-04")}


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


def read_project(root):
    """Every source file as a Unit, with the files that could not be read or were read only in part."""
    base = root if os.path.isdir(root) else os.path.dirname(root)
    units, problems = [], []
    for path in source_files(root):
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
            if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
                raw = raw.decode("utf-16").encode()
            if b"\0" in raw[:4096]:
                problems.append({"file": rel, "reason": "binary content"})
                continue
            try:
                source = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                source = raw.decode("cp1252", "replace")
            unit = csmodel.parse(rel, source.replace("\r\n", "\n").replace("\r", "\n"))
            units.append(unit)
            if unit.problems:
                problems.append({"file": rel, "reason": f"read in part: {unit.problems[0]}" + (f" and {len(unit.problems) - 1} more" if len(unit.problems) > 1 else "")})
        except (OSError, ValueError, RecursionError, IndexError) as exc:
            problems.append({"file": rel, "reason": f"{type(exc).__name__}: {exc}"})
    if os.path.isdir(root):
        others = {}
        for b, dirs, fs in os.walk(root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for n in sorted(fs):
                ext = os.path.splitext(n)[1].lower()
                if ext in OTHER:
                    others.setdefault(ext, []).append(os.path.relpath(os.path.join(b, n), base).replace(os.sep, "/"))
        for ext, fs in others.items():
            what, needs = OTHER[ext]
            problems.append({"file": fs[0] + (f" and {len(fs) - 1} more" if len(fs) > 1 else ""), "reason": f"{what} source; " + (f"needs {needs}. Its settings, packages and compiled files are checked here" if needs else "no skill for it yet, a person decides")})
    return base, units, problems


def settings(base, project):
    """The .NET versions that the project is built for, and whether one place in it checks the rights of every request."""
    target = []
    for b, dirs, fs in os.walk(base):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in sorted(fs):
            p, low = os.path.join(b, n), n.lower()
            if low.endswith((".csproj", ".vbproj", ".props")) or low in ("web.config", "app.config"):
                if os.path.getsize(p) > 1_000_000:
                    continue
                text = deps.text_of(p)
                target += beside_source.targets(text)
                if low == "web.config" and re.search(r"<authorization>\s*<deny\s+users=\"\?\"", text):
                    project.guarded = True
    project.settings["frameworks"] = sorted(set(target))
    project.guarded = project.guarded or any(re.search(r"FallbackPolicy\s*=|RequireAuthenticatedUser\(\)[\s\S]{0,200}Filters\.Add|Filters\.Add\([^)]*Authorize(Filter|Attribute)|MapControllers\(\)\s*\.RequireAuthorization|AuthorizeFolder\(\s*\"/\"|new\s+AuthorizeAttribute\(\)\s*\)", u.source) for u in project.units)


def follow(project, reports, problems, tests=True):
    """Run every method on what is known about its values. A second round knows which fields hold outside data."""
    listen = checks_flow.FlowChecks(reports)
    engine = flow.Engine(project, listen)
    for turn in range(2):
        engine.found_fields = False
        engine.summaries = {}
        for u in project.units:
            if not tests and is_test(u.path):
                continue                            # what a test passes on purpose says nothing about the product
            for c in u.all_types:
                engine.u, engine.c, engine.m, engine.own, engine.stack, engine.steps = u, c, None, True, [], 0
                for f in c.fields:
                    if f.init is not None and f.init.k != "ArrayInit":
                        guarded(engine, u, problems, lambda: engine.ev(f.init, flow.Env({"this": flow.Val(csmodel.T(c.name), obj=("this", c.full))}), f.type))
                for b in c.inits:
                    engine.steps = 0
                    guarded(engine, u, problems, lambda: engine.block(b, flow.Env({"this": flow.Val(csmodel.T(c.name), obj=("this", c.full))}), []))
            for m in u.methods:
                if m.body is not None:
                    guarded(engine, u, problems, lambda: engine.entry(m), m)
        if not engine.found_fields:
            break
    return engine


def guarded(engine, u, problems, step, m=None):
    try:
        step()
    except (IndexError, KeyError, AttributeError, TypeError, ValueError, StopIteration, RecursionError, re.error) as exc:
        problems.append({"file": u.path, "reason": f"values not followed in {m.scope if m else 'a field'}: {type(exc).__name__}: {exc}"})
        if os.environ.get("SCAN_DEBUG"):
            raise


PARTS = [checks_lang.run, checks_run.run, checks_sec.run, checks_plant.run, legacy.run]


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


def read(root, units, problems, tests):
    """The findings of each file, in the same order as the files."""
    project = flow.Project(units)
    if os.path.isdir(root):
        settings(root, project)
    reports = {u.path: Report(u.path, u) for u in units}
    follow(project, reports, problems, tests)
    for u in units:
        for part in PARTS:
            try:
                part(reports[u.path], u, project)
            except (IndexError, KeyError, AttributeError, TypeError, ValueError, StopIteration, RecursionError, re.error) as exc:
                problems.append({"file": u.path, "reason": f"checks of {part.__module__} stopped: {type(exc).__name__}: {exc}"})
                if os.environ.get("SCAN_DEBUG"):
                    raise
        reports[u.path].settle()
    return [reports[u.path].items for u in units]


def scan(root, dispositions=None, today=None, facts=None, analyze=None, sarif=(), tests=False):
    day = (today or dt.date.today()).isoformat()
    root = os.path.abspath(root)
    base, units, problems = read_project(root)
    findings = []
    aside = [] if tests else [u.path for u in units if is_test(u.path)]
    rows = read(root, units, problems, tests)
    if any(u.alternate for u in units):             # the other branch of #if, which another build uses
        second = [csmodel.parse(u.path, u.source, other=True) if u.alternate else u for u in units]
        for u, more in zip(second, read(root, second, [], tests)):
            if u.alternate:
                at = units.index(next(x for x in units if x.path == u.path))
                have = {(f["rule"], f["line"]) for f in rows[at]}
                rows[at] += [dict(f, note=(f["note"] + "; " if f["note"] else "") + "in the other branch of #if") for f in more if f["line"] in u.alt_lines and (f["rule"], f["line"]) not in have]
    for u, items in zip(units, rows):
        if u.path in aside:                        # a test may break rules on purpose; a real key in it is still a real key
            items = [f for f in items if f["rule"] == "CS-SEC-01" and checks_sec.KEYLIKE.search("\n".join(u.lines[f["line"] - 1:f["line"] + 1]))]
        items = sorted(items, key=lambda f: (f["line"], f["rule"]))
        for f in items:
            f.pop("also", None)
        fingerprint(items)
        findings.extend(items)
    beside, used = [], []
    if os.path.isdir(root) or root.lower().endswith(beside_source.assemblies.BINARY + (".nupkg", ".config", ".csproj")):
        with quiet_errors(problems, "build files and settings"):
            beside += [ready(f, base) for f in beside_source.run(base, units, facts, today)]
    if analyze or sarif:
        said = [x for p in sarif for x in others.sarif(base, p)]
        if analyze:
            used_by = [os.path.join(b, n) for b, _, fs in os.walk(base) for n in fs if n.lower().endswith(".dll")]
            got = others.lint(base, [u.path for u in units if tests or not is_test(u.path)], used_by)
            if got is not None:
                got, count = got
                used.append(f"C# compiler and .NET analyzers on {count} of {len(units)} files")
                said += got
        at = {}
        for f in findings:
            if not f["rule"].startswith(("CS-QLT", "CS-OLD")):
                at.setdefault((f["file"], f["line"]), f)
        for rel, line, note, cwe in dict.fromkeys(said):
            if (rel, line) in at:                      # an analyzer that agrees is added to the finding that is already there
                same = at[rel, line]
                same["also"] = sorted(set(same.get("also", []) + [note]))
            elif tests or not is_test(rel):
                code = next((u.lines[line - 1].strip() for u in units if u.path == rel and 0 < line <= len(u.lines)), "")
                beside.append(ready({"rule": "CS-ANA-01", "file": rel, "line": line, "code": code, "note": note, "names": []}, base, cwe))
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
            "functions": sum(len(u.methods) for u in units), "tests_left_out": aside, "not_scanned": problems, "findings": findings}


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
    ap.add_argument("--facts", help="library facts from deps.py")
    ap.add_argument("--analyze", action="store_true", help="also run the C# compiler with the .NET analyzers")
    ap.add_argument("--sarif", action="append", default=[], help="result file of another analyzer")
    ap.add_argument("--tests", action="store_true", help="also report what is found in the test code of the project")
    a = parse(ap)
    if not os.path.exists(a.path):
        ap.error(f"no such path: {a.path}")
    try:
        facts = None
        if a.facts:
            with open(a.facts, encoding="utf-8") as fh:
                facts = json.load(fh)
        result = scan(a.path, load_dispositions(a.dispositions), facts=facts, analyze=a.analyze, sarif=a.sarif, tests=a.tests)
    except (ValueError, KeyError, OSError) as exc:
        print(f"Disposition or facts file rejected: {exc}", file=sys.stderr)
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
        print("NOT CHECKED     compiler and .NET analyzers: no .NET SDK was found")
    if a.out and exposure and exposure.git(os.path.dirname(os.path.abspath(a.out)), "ls-files", "--error-unmatch", os.path.abspath(a.out)):
        print(f"WARNING         {a.out} is tracked by git. Findings must not be committed.")
    still = [f for f in result["findings"] if f["status"] == "open"]
    print(f"{result['files_scanned']} files and {result['functions']} methods read, {len(result['not_scanned'])} files not fully read, "
          f"{len(still)} open candidates, {len(result['findings']) - len(still)} with a human disposition")
    return 1 if still else 2 if result["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
