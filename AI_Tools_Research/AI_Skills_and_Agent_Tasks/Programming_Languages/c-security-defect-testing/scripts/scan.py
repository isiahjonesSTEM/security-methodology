#!/usr/bin/env python3
"""Find candidate defects in C source, builds and compiled files. Every check is in references/checks.md.

A result here is a candidate, not a confirmed defect. prove.py confirms or rejects it.

  python3 scan.py PATH [--out findings.json] [--facts facts.json] [--analyze] [--dispositions FILE]

Reads the source without compiling or running it, so it works on old dialects, embedded code and code whose
headers are missing. --analyze also runs gcc and clang analyzers on the files that compile here.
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
import legacy           # noqa: E402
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
TOOL = "c-security-defect-testing"
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "CMakeFiles", ".tox"}
SOURCE = (".c", ".h", ".inc", ".pgc", ".ino")
HIDE = {"C-SEC-01", "C-SEC-02", "C-CRY-05", "EXP-01", "EXP-02"}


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
            if name.lower().endswith(SOURCE):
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


class Report:
    """Collects findings for one file."""
    def __init__(self, rel, unit):
        self.rel, self.unit, self.items, self.seen, self.fits = rel, unit, [], set(), set()

    def hit(self, rule, line, func=None, note="", names=(), end_line=None, column=0):
        if (rule, line, column if rule in ("C-ERR-01",) else 0) in self.seen:
            return
        self.seen.add((rule, line, column if rule in ("C-ERR-01",) else 0))
        code = self.unit.lines[line - 1].strip() if self.unit and 0 < line <= len(self.unit.lines) else ""
        shown = re.sub(r'"[^"]*"', '"<hidden>"', code) if rule in HIDE else code
        if rule == "C-CRY-05":
            shown = re.sub(r"\{.*", "{ <hidden> };", code)
        self.items.append({"rule": rule, "cwe": RULES[rule][0], "title": RULES[rule][1], "file": self.rel, "line": line, "end_line": end_line or line, "column": column,
                           "scope": func.name if func else "<file>", "scope_lines": [func.line, func.end_line] if func else None, "code": shown[:300],
                           "key": code if rule in HIDE else shown, "note": note, "only_when": [], "names": sorted(set(names))[:8]})

    def settle(self):
        """Keep one check per mistake, and drop copies whose fixed sizes show that they fit."""
        exact = {f["line"] for f in self.items if f["rule"] in ("C-MEM-06", "C-MEM-07", "C-MEM-21", "C-MEM-28")}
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
            unit = cmodel.Unit(rel, raw.decode("utf-8", "replace").replace("\r\n", "\n"))
            if not rel.endswith(".c") and re.search(r"^\s*(class\s+\w+[^;=()]*\{|template\s*<|namespace\s+\w*\s*\{|virtual\s+\w|(public|private|protected)\s*:)", re.sub(r"/\*.*?\*/|//[^\n]*", "", unit.source, flags=re.S), re.M):
                problems.append({"file": rel, "reason": "C++ code; needs defect-testing:cpp"})
                continue
            units.append(unit)
            rough = len(re.findall(r"^\{", unit.source, re.M))
            off = sum(1 for _, why in unit.left_out if why == "#if 0")
            if rough - len(unit.functions) > 2 + off * 3:
                problems.append({"file": rel, "reason": f"read in part: about {rough} functions, {len(unit.functions)} understood"})
        except (OSError, ValueError, RecursionError, IndexError) as exc:
            problems.append({"file": rel, "reason": f"{type(exc).__name__}: {exc}"})
    return base, units, problems


def scan(root, dispositions=None, today=None, facts=None, analyze=None):
    day = (today or dt.date.today()).isoformat()
    root = os.path.abspath(root)
    base, units, problems = read_project(root)
    project = flow.Project(units)
    findings = []
    for u in units:
        r = Report(u.path, u)
        checks_code.run(r, u, project)
        checks_system.run(r, u, project)
        checks_safety.run(r, u, project)
        checks_platforms.run(r, u, project)
        legacy.source(r, u, project)
        r.settle()
        items = sorted(r.items, key=lambda f: (f["line"], f["rule"]))
        fingerprint(items)
        findings.extend(items)
    if os.path.isdir(root):
        items = builds.project(base, units, analyze) + checks_platforms.project(base, units) + legacy.project(base, units, facts, today)
        have = {(f["file"], f["line"]) for f in findings if f["rule"][:5] in ("C-MEM", "C-RES", "C-ERR", "C-FMT", "C-INT")}
        items = [f for f in items if not (f["rule"].startswith("C-ANA") and (f["file"], f["line"]) in have)]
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
    a = parse(ap)
    if not os.path.exists(a.path):
        ap.error(f"no such path: {a.path}")
    try:
        facts = None
        if a.facts:
            with open(a.facts, encoding="utf-8") as fh:
                facts = json.load(fh)
        result = scan(a.path, load_dispositions(a.dispositions), facts=facts, analyze=a.analyze)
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
