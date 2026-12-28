#!/usr/bin/env python3
"""Find candidate defects in C++ source, builds and compiled files. Every check is in references/checks.md.

A result here is a candidate, not a confirmed defect. prove.py confirms or rejects it.

  python3 scan.py PATH [--out findings.json] [--facts facts.json] [--analyze] [--sarif FILE ...] [--logs FILE ...] [--dispositions FILE]

Reads the source without compiling or running it, so it works on old dialects, embedded code and code whose
headers are missing. --analyze also runs gcc, clang and clang-tidy on the files that compile here. --sarif takes results of
other analyzers, and --logs takes reports of sanitizers and Valgrind from your own tests.
Python 3.9 or later, standard library only.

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
import builds           # noqa: E402
import checks_code      # noqa: E402
import checks_platforms # noqa: E402
import checks_safety    # noqa: E402
import checks_system    # noqa: E402
import cmodel           # noqa: E402
import flow             # noqa: E402
import cpp_control      # noqa: E402
import cpp_objects      # noqa: E402
import cpp_platforms    # noqa: E402
import cpp_project      # noqa: E402
import cpp_types        # noqa: E402
import cpp_work         # noqa: E402
import legacy           # noqa: E402
import reports          # noqa: E402
import rules            # noqa: E402
import view             # noqa: E402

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
TOOL = "cpp-security-defect-testing"
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "CMakeFiles", ".tox"}
SOURCE = (".cpp", ".cc", ".cxx", ".c++", ".cp", ".hpp", ".hh", ".hxx", ".h++", ".h", ".inl", ".ipp", ".tpp", ".txx", ".tcc", ".inc", ".cppm", ".ixx", ".mpp", ".mm", ".cu", ".cuh", ".ino", ".sycl", ".pgc")
PLAIN_C = (".c",)
HIDE = {"CPP-SEC-01", "CPP-SEC-02", "CPP-CRY-04", "EXP-01", "EXP-02"}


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
            if name.lower().endswith(SOURCE) or name.endswith(".C"):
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


# A C detector that would be wrong for a C++ construct: rule -> a test that says so.
NOT_HERE = {"C-MEM-12": lambda r, line, f, note, names: any(re.match(rf"\s*[\w:<>]+\s*\*+\s*{re.escape(n)}\s*(;|=)", r.unit.lines[line - 1]) for n in names),
            "C-LOG-10": lambda r, line, f, note, names: re.match(r"\s*[A-Z][A-Z0-9_]+\s*\(", r.unit.lines[line - 1]) is not None,
            "C-OLD-09": lambda r, line, f, note, names: "srand" in r.unit.lines[line - 1],
            "C-RES-02": lambda r, line, f, note, names: f is not None and (sum(1 for g in r.unit.functions if g.short == f.short) > 1 or not any(c.line == line and len(c.args) == len(f.params) for c in f.calls)) or f is not None and re.search(rf"(::|\.|->)\s*{re.escape(re.sub(r'<.*', '', f.short))}\s*[(<]", r.unit.lines[line - 1]) is not None,
            "C-MEM-11": lambda r, line, f, note, names: f is not None and "*" not in f.ret and "&" not in f.ret,
            "C-SEC-01": lambda r, line, f, note, names: bool(re.search(r"(?i)unknown|invalid|error|bad_", r.unit.lines[line - 1])),
            "C-EMB-02": lambda r, line, f, note, names: bool(re.search(r"compare_exchange|test_and_set|\.exchange\(|\.load\(|try_lock", r.unit.lines[line - 1])),
            "C-MEM-20": lambda r, line, f, note, names: any(re.search(rf"\bnew\s+[\w:<>, ]+\[\s*{re.escape(n)}\b", r.unit.lines[line - 1]) for n in names),
            "C-MEM-32": lambda r, line, f, note, names: any(f is not None and (v := f.vars.get(n)) is not None and (v.how or v.ref or "auto" in v.type) for n in names),
            "C-INT-11": lambda r, line, f, note, names: "reinterpret_cast" in r.unit.lines[line - 1],
            "C-QLT-03": lambda r, line, f, note, names: f is not None and bool(f.cls or f.mark),
            "C-LOG-08": lambda r, line, f, note, names: f is not None and any(v is not None and re.search(r"string", v.type) for v in f.vars.values())}
# When two checks see the same line, the exact one stays: check -> checks that say it better.
LESS = {"CPP-LIF-01": ("CPP-LIF-02",), "CPP-LIF-04": ("CPP-COR-01",), "CPP-POL-04": ("CPP-SER-03", "CPP-EMB-05", "CPP-POL-02"), "CPP-NUM-11": ("CPP-SER-03",), "CPP-ITR-05": ("CPP-POL-15",), "CPP-LAM-04": ("CPP-LAM-01", "CPP-LAM-02", "CPP-LAM-03"), "CPP-LAM-02": ("CPP-NET-05", "CPP-QTF-01", "CPP-LIF-12"),
        "CPP-OWN-07": ("CPP-OWN-15", "CPP-EXC-15"), "CPP-QLT-03": ("CPP-ITR-12",), "CPP-POL-09": ("CPP-POL-10",), "CPP-POL-06": ("CPP-POL-12",), "CPP-CLS-02": ("CPP-CLS-01",), "CPP-NUM-06": ("CPP-SAF-03",), "CPP-EXC-10": ("CPP-SER-04", "CPP-CRY-06", "CPP-NET-03", "CPP-CMD-01"), "CPP-EMB-08": ("CPP-SAF-07",),
        "CPP-OLD-04": ("CPP-OLD-02",), "CPP-CON-10": ("CPP-OLD-04",), "CPP-CON-14": ("CPP-CON-03",), "CPP-OWN-16": ("CPP-SER-02",), "CPP-EMB-10": ("CPP-SAF-01",), "C-RES-02": ("CPP-SER-06",), "CPP-EXC-13": ("CPP-SAF-13",), "C-ERR-02": ("CPP-STR-02",), "C-MEM-16": ("CPP-OWN-18",), "CPP-UND-04": ("CPP-MOV-06",), "CPP-IOS-04": ("CPP-IOS-10",)}


class Report:
    """Collects findings for one file."""
    def __init__(self, rel, unit):
        self.rel, self.unit, self.items, self.seen, self.fits = rel, unit, [], set(), set()

    def hit(self, rule, line, func=None, note="", names=(), end_line=None, column=0):
        was, rule = rule, rules.name(rule)
        if rule is None or was in NOT_HERE and NOT_HERE[was](self, line, func, note, names):
            return
        if (rule, line, column if was == "C-ERR-01" else 0) in self.seen:
            return
        self.seen.add((rule, line, column if was == "C-ERR-01" else 0))
        code = self.unit.lines[line - 1].strip() if self.unit and 0 < line <= len(self.unit.lines) else ""
        shown = re.sub(r'"[^"]*"', '"<hidden>"', code) if rule in HIDE else code
        if was == "C-CRY-05":
            shown = re.sub(r"\{.*", "{ <hidden> };", code)
        self.items.append({"rule": rule, "cwe": RULES[rule][0], "title": RULES[rule][1], "file": self.rel, "line": line, "end_line": end_line or line, "column": column,
                           "scope": func.name if func else "<file>", "scope_lines": [func.line, func.end_line] if func else None, "code": shown[:300],
                           "key": code if rule in HIDE else shown, "note": note, "only_when": [], "names": sorted(set(names))[:8]})

    def settle(self):
        """Keep one check per mistake, and drop copies whose fixed sizes show that they fit."""
        exact = {f["line"] for f in self.items if f["rule"] in ("C-MEM-06", "C-MEM-07", "C-MEM-21", "C-MEM-28")}
        where = {}
        for f in self.items:
            where.setdefault(f["line"], set()).add(f["rule"])
        self.items = [f for f in self.items if not any(better in where[f["line"]] for better in LESS.get(f["rule"], ()))]
        self.items = [f for f in self.items if not (f["rule"] in ("C-MEM-31", "C-MEM-35") and f["line"] in exact) and not (f["rule"] == "C-MEM-02" and f["line"] in self.fits)]


def read_project(root):
    """Every source file as a Unit, with the files that could not be read or were read only in part."""
    base = root if os.path.isdir(root) else os.path.dirname(root)
    units, problems = [], []
    for path in source_files(root):
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
            if b"\0" in raw[:4096]:
                raw = raw.decode("utf-16").encode() if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else None
            if raw is None:
                problems.append({"file": rel, "reason": "binary content"})
                continue
            if rel.lower().endswith((".inc", ".pgc")) and re.search(rb"\{\$|\(\*|<\?php|^\s*(begin|unit \w+;|\.include|include )", raw[:4000], re.M | re.I):
                continue            # Pascal, PHP, assembler or make, not C++
            unit = cmodel.Unit(rel, raw.decode("utf-8", "replace").replace("\r\n", "\n"))
            units.append(unit)
            rough = len(re.findall(r"^\{", unit.source, re.M)) - len(re.findall(r"^\s*(?:namespace|class|struct|union|enum|extern)\b[^;{}()]*\n\{", unit.source, re.M))
            off = sum(1 for _, why in unit.left_out if why == "#if 0")
            if rough - len(unit.functions) > 2 + off * 3:
                problems.append({"file": rel, "reason": f"read in part: about {rough} functions, {len(unit.functions)} understood"})
        except (OSError, ValueError, RecursionError, IndexError) as exc:
            problems.append({"file": rel, "reason": f"{type(exc).__name__}: {exc}"})
    plain_c = [os.path.relpath(os.path.join(b, n), base).replace(os.sep, "/") for b, d, fs in os.walk(root) if not set(b.split(os.sep)) & SKIP_DIRS for n in sorted(fs) if n.endswith(PLAIN_C)] if os.path.isdir(root) else []
    if plain_c:
        problems.append({"file": plain_c[0] + (f" and {len(plain_c) - 1} more" if len(plain_c) > 1 else ""), "reason": "C code; needs defect-testing:c"})
    return base, units, problems


def check(u, project, problems):
    """All checks on one file."""
    r = Report(u.path, u)
    views = []

    def step(part, *more):
        """One part of the checks. When it fails on unusual code, the other parts go on, and the result says so."""
        try:
            part(r, u, project, *more)
        except (IndexError, KeyError, AttributeError, TypeError, ValueError, StopIteration, RecursionError, re.error) as exc:
            problems.append({"file": u.path, "reason": f"checks of {part.__module__} stopped: {type(exc).__name__}: {exc}"})
            if os.environ.get("SCAN_DEBUG"):
                raise
    for part in (checks_code.run, checks_system.run, checks_safety.run, checks_platforms.run, legacy.source):
        step(part)
    views = [view.View(f, u, project) for f in u.functions]
    for part in (cpp_objects.run, cpp_types.run, cpp_work.run, cpp_platforms.run, cpp_control.run, cpp_project.source):
        step(part, views)
    r.settle()
    return r


def scan(root, dispositions=None, today=None, facts=None, analyze=None, sarif=(), logs=()):
    day = (today or dt.date.today()).isoformat()
    root = os.path.abspath(root)
    base, units, problems = read_project(root)
    project = flow.Project(units)
    cpp_project.before(project, root)
    findings = []
    for u in units:
        r = check(u, project, problems)
        items = sorted(r.items, key=lambda f: (f["line"], f["rule"]))
        fingerprint(items)
        findings.extend(items)
    if os.path.isdir(root):
        items = builds.project(base, units, analyze) + checks_platforms.project(base, units) + legacy.project(base, units, facts, today) + cpp_project.project(base, units, project, facts)
        items = joined(f for f in (renamed(x) for x in items) if f)
        have = {(f["file"], f["line"]) for f in findings if not f["rule"].startswith(("CPP-QLT", "C-QLT", "CPP-OLD"))}
        extra = items + reports.read(base, sarif, logs)
        items = [f for f in extra if not (f["rule"] == "CPP-ANA-01" and (f["file"], f["line"]) in have)]
        for f in extra:                             # an analyzer that agrees is added to the finding that is already there
            if f["rule"] == "CPP-ANA-01" and (f["file"], f["line"]) in have:
                same = next(x for x in findings if (x["file"], x["line"]) == (f["file"], f["line"]) and not x["rule"].startswith(("CPP-QLT", "C-QLT", "CPP-OLD")))
                same["also"] = sorted(set(same.get("also", []) + [f["note"]]))
        if exposure:
            items += exposure.findings(base)
        fingerprint(items)
        findings.extend(items)
    for f in findings:
        d = (dispositions or {}).get(f["fingerprint"])
        f["status"] = "open" if not d else d["decision"] if d["expires"] >= day else "open"
        if d:
            f["disposition"] = dict(d, expired=d["expires"] < day)
    return {"tool": f"{TOOL}/scan.py", "version": VERSION, "exposure_checked": bool(exposure), "analyzers": builds.used(analyze), "files_scanned": len(units),
            "functions": sum(len(u.functions) for u in units), "not_scanned": problems, "findings": findings}


def joined(items):
    """One finding for one check, file and line. The notes are put together."""
    out = {}
    for f in items:
        key = (f["rule"], f["file"], f["line"], "" if f["rule"].startswith("CPP-BLD") else f["code"] + f["note"])
        if key in out and f["note"] != out[key]["note"]:
            out[key] = dict(out[key], note=out[key]["note"] + "; " + f["note"], key=out[key].get("key", "") + f.get("key", ""))
        out.setdefault(key, f)
    return list(out.values())


def renamed(f):
    """A project finding of the C detectors under its name here, once for each file and rule and line."""
    new = rules.name(f["rule"])
    if new is None or not new.startswith("EXP") and new not in RULES:
        return None
    if f["rule"] == "C-OLD-10" and "downloaded by CMake" in f["code"]:
        new = "CPP-BLD-07"
    return f if new == f["rule"] else dict(f, rule=new, cwe=RULES[new][0], title=RULES[new][1])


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
    ap.add_argument("--analyze", action="store_true", help="also run the gcc and clang analyzers")
    ap.add_argument("--sarif", action="append", default=[], help="result file of another analyzer")
    ap.add_argument("--logs", action="append", default=[], help="report of a sanitizer or Valgrind from your own tests")
    a = parse(ap)
    if not os.path.exists(a.path):
        ap.error(f"no such path: {a.path}")
    try:
        facts = None
        if a.facts:
            with open(a.facts, encoding="utf-8") as fh:
                facts = json.load(fh)
        result = scan(a.path, load_dispositions(a.dispositions), facts=facts, analyze=a.analyze, sarif=a.sarif, logs=a.logs)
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
    if not result["exposure_checked"]:
        print("NOT CHECKED     public exposure: the exposure-guard folder is missing. Download the whole catalog folder.")
    if a.analyze and not result["analyzers"]:
        print("NOT CHECKED     compiler analyzers: gcc or clang was not found")
    if a.out and exposure and exposure.git(os.path.dirname(os.path.abspath(a.out)), "ls-files", "--error-unmatch", os.path.abspath(a.out)):
        print(f"WARNING         {a.out} is tracked by git. Findings must not be committed.")
    still = [f for f in result["findings"] if f["status"] == "open"]
    print(f"{result['files_scanned']} files and {result['functions']} functions read, {len(result['not_scanned'])} files not fully read, "
          f"{len(still)} open candidates, {len(result['findings']) - len(still)} with a human disposition")
    return 1 if still else 2 if result["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
