#!/usr/bin/env python3
"""Find candidate defects in shell scripts, PowerShell, batch files, Tcl and Expect, and in the files that start them. Every check is in references/checks.md.

A result here is a candidate, not a confirmed defect. prove.py confirms or rejects it.

  python3 scan.py PATH [--out findings.json] [--analyze] [--sarif FILE ...] [--dispositions FILE]

Reads the source without running it. Scripts inside of cron files, systemd units, Dockerfiles, Makefiles, pipelines, scheduled tasks and other scripts are read, too.
--analyze also runs ShellCheck and PSScriptAnalyzer when they are on this computer; both only read.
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
import checks_around     # noqa: E402
import checks_bat       # noqa: E402
import checks_plant     # noqa: E402
import checks_ps        # noqa: E402
import checks_sh        # noqa: E402
import checks_tcl       # noqa: E402
import look             # noqa: E402
import reports as others      # noqa: E402
import rules            # noqa: E402
import shfiles          # noqa: E402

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
TOOL = "shell-powershell-security-defect-testing"
OTHER = {".awk": ("awk", None), ".sed": ("sed", None), ".vbs": ("VBScript", "defect-testing:vba"), ".py": ("Python", "defect-testing:python")}
HIDE = {"SH-SEC-01", "SH-SEC-02", "SH-NET-10", "SH-PSR-02", "SH-PSR-04", "SH-BAT-16", "SH-TCL-07", "SH-SCD-19", "SH-BLD-04", "SH-SEC-07", "EXP-01", "EXP-02"}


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
LESS = {"SH-VAL-01": ("SH-DEL-03", "SH-VAL-07"), "SH-VAL-02": ("SH-DEL-03",), "SH-CMD-02": ("SH-CMD-01",), "SH-PSC-02": ("SH-PSC-01", "SH-PSC-06"), "SH-PRV-07": ("SH-PRV-04",), "SH-CMD-05": ("SH-DEL-02",), "SH-DEL-03": ("SH-DEL-01",), "SH-NET-05": ("SH-NET-01",), "SH-ERR-12": ("SH-ERR-03",), "SH-BAT-09": ("SH-BAT-02", "SH-BAT-01"), "SH-SVC-09": ("SH-SVC-07",), "SH-PSV-02": ("SH-PSV-01",),
        "SH-SCD-05": ("SH-SAF-01",), "SH-SCD-01": ("SH-SAF-01", "SH-SAF-02", "SH-SAF-03"), "SH-SAF-07": ("SH-SAF-01", "SH-SAF-02", "SH-SAF-03"), "SH-SCD-20": ("SH-NET-02",), "SH-OLD-03": ("SH-TCL-09",), "SH-PSE-12": ("SH-PSE-03",), "SH-ERR-06": ("SH-ERR-09",), "SH-DEL-04": ("SH-DEL-01", "SH-DEL-07")}


def hidden(code):
    """A line without the secrets in it: texts, and what stands behind a sign of assignment or an option."""
    code = re.sub(r"\"[^\"]*\"|'[^']*'", '"<hidden>"', code)
    code = re.sub(r"(?i)([\w-]*(?:pass|pwd|secret|token|key|cred|psk)\w*\s*[=:]\s*)[^\s\"<]+", r"\1<hidden>", code)
    code = re.sub(r"(\s-{1,2}(?:p|P|u|a|w|k|A|X|c|pass|user|password|passphrase)[= ]?)(?!\"<hidden>)[^\s\"-]\S*", r"\1<hidden>", code)
    code = re.sub(r"://[^/\s@]+@", "://<hidden>@", code)
    return re.sub(r"(?i)(send\s+(?:--\s+)?|/(?:rp|p|user:\S+)\s+)[^\s\"<]+", r"\1<hidden>", code)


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
        shown = hidden(code) if rule in HIDE else code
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


PARTS = [checks_sh.run, checks_ps.run, checks_bat.run, checks_tcl.run, checks_around.run, checks_plant.run]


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


class Names:
    def __init__(self, told, path):
        self.told, self.path = told, path

    def __contains__(self, w):
        return bool(self.told.get(w, set()) - {self.path})


class Project:
    """All files together: who starts whom, and with which rights."""
    def __init__(self, units):
        self.units = units
        self.started = {}
        self.ps_names = {m.lower() for u in units if u.lang == "powershell" for m in re.findall(r"\$(?:global:|script:)?(\w+)\s*=", u.source)}
        self.told = None
        self.bat_names = {m.lower() for u in units if u.lang == "batch" for m in re.findall(r'(?im)\bset\s+(?:/[ap]\s+)?"?([\w.-]+)\s*=', u.source)}
        for u in units:
            for c in u.calls:
                for w in [c.full] + [look.pat(a) for a in c.args[:3]]:
                    n = re.split(r"[/\\]", w)[-1] if isinstance(w, str) else ""
                    if re.search(r"(?i)\.(sh|ps1|bat|cmd|tcl|exp)$", n):
                        self.started.setdefault(n.lower(), []).append(u.path)

    def words(self, u):
        """Every name that stands in the other files of the project, in small letters for PowerShell."""
        if self.told is None:
            self.told = {}
            for k in self.units:
                for w in set(re.findall(r"[A-Za-z_][\w-]*", k.source if k.lang != "powershell" else k.source.lower())):
                    self.told.setdefault(w, set()).add(k.path)
        return Names(self.told, u.path)

    def by_name(self):
        """Does a shell script of the project call functions whose names are put together or read from a list?"""
        if not hasattr(self, "dynamic"):
            self.dynamic = any(u.lang == "unix" and re.search(r"(?m)^\s*\"?\$\{?\w+\}?_|^\s*\"?\w+_\$\{?\w+\}?(?:_\w+)?\"?(?:\s|$)", u.source) for u in self.units)
        return self.dynamic

    def others(self, u):
        """Names of variables that other shell scripts of the project set."""
        if not hasattr(self, "home"):
            self.home = {}
            for k in self.units:
                for n in getattr(k, "values", None) and k.lang == "unix" and k.values.sets or ():
                    self.home.setdefault(n, set()).add(k.path)
        return {n for n, where in self.home.items() if where - {u.path}}


def prepare(units, problems):
    for u in units:
        u.calls = []
        if u.body is None:
            continue
        with quiet_errors(problems, u.path):
            u.calls = look.calls_of(u)
            if u.lang == "unix":
                u.values = look.Values(u, u.calls)
            elif u.lang == "powershell":
                u.values = checks_ps.Values(u)
    return Project(units)


def read(units, problems):
    """The findings of each file, in the same order as the files."""
    project = prepare(units, problems)
    reports = [Report(u.path, u) for u in units]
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
    for path in shfiles.files(root):
        ext = os.path.splitext(path)[1].lower()
        if ext in OTHER:
            found.setdefault(ext, []).append(os.path.relpath(path, base).replace(os.sep, "/"))
    for ext, fs in found.items():
        what, needs = OTHER[ext]
        if ext in (".vbs", ".awk", ".sed"):
            problems.append({"file": fs[0] + (f" and {len(fs) - 1} more" if len(fs) > 1 else ""), "reason": f"{what} source; " + (f"needs {needs}" if needs else "read by hand")})


def scan(root, dispositions=None, today=None, analyze=None, sarif=(), tests=False):
    day = (today or dt.date.today()).isoformat()
    root = os.path.abspath(root)
    base, here = shfiles.read(root)
    units, problems = here.units, here.problems
    others_here(root, base, problems)
    findings = []
    aside = [] if tests or not os.path.isdir(root) else sorted({u.path for u in units if look.is_test(u.path)})
    rows, project = read(units, problems)
    kept = {}
    for u, items in zip(units, rows):
        if u.path in aside:                        # a test may break rules on purpose; a real key in it is still a real key
            items = [f for f in items if f["rule"] == "SH-SEC-01" and checks_sh.KEYLIKE.search("\n".join(u.lines[f["line"] - 1:f["line"] + 1]))]
        kept.setdefault(u.path, []).extend(items)
    for items in kept.values():
        seen = set()                               # a script inside of a script is read twice
        items[:] = [f for f in items if not ((f["rule"], f["line"]) in seen or seen.add((f["rule"], f["line"])))]
        items.sort(key=lambda f: (f["line"], f["rule"]))
        for f in items:
            f.pop("also", None)
        fingerprint(items)
        findings.extend(items)
    beside, used = [], []
    if analyze or sarif:
        said = [x for p in sarif for x in others.sarif(base, p)]
        if analyze:
            got, names = others.lint(base, [u for u in units if u.facts.get("origin") == "file" and (tests or not look.is_test(u.path))])
            used += names
            said += got
        at = {}
        for f in findings:
            if not f["rule"].startswith("SH-QLT"):
                at.setdefault((f["file"], f["line"]), f)
        for rel, line, note, cwe in dict.fromkeys(said):
            if (rel, line) in at:                      # an analyzer that agrees is added to the finding that is already there
                same = at[rel, line]
                same["also"] = sorted(set(same.get("also", []) + [note]))
            elif tests or not look.is_test(rel):
                code = next((u.lines[line - 1].strip() for u in units if u.path == rel and 0 < line <= len(u.lines)), "")
                beside.append(ready({"rule": "SH-ANA-01", "file": rel, "line": line, "code": code, "note": note, "names": []}, base, cwe))
    if exposure and os.path.isdir(root):
        beside += exposure.findings(base)
    fingerprint(beside)
    findings.extend(beside)
    for f in findings:
        d = (dispositions or {}).get(f["fingerprint"])
        f["status"] = "open" if not d else d["decision"] if d["expires"] >= day else "open"
        if d:
            f["disposition"] = dict(d, expired=d["expires"] < day)
    count = {}
    for u in units:
        if u.facts.get("origin") != "inner":
            count[u.path] = count.get(u.path, 0) + 1
    return {"tool": f"{TOOL}/scan.py", "version": VERSION, "exposure_checked": bool(exposure), "analyzers": used, "files_scanned": len(count),
            "functions": sum(len(u.funcs) for u in units), "commands": sum(len(u.calls) for u in units), "tests_left_out": aside, "not_scanned": problems, "findings": findings}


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
    ap.add_argument("--analyze", action="store_true", help="also run ShellCheck and PSScriptAnalyzer when they are here")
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
        print("NOT CHECKED     ShellCheck and PSScriptAnalyzer: neither was found, or there is no file for them")
    if a.out and exposure and exposure.git(os.path.dirname(os.path.abspath(a.out)), "ls-files", "--error-unmatch", os.path.abspath(a.out)):
        print(f"WARNING         {a.out} is tracked by git. Findings must not be committed.")
    still = [f for f in result["findings"] if f["status"] == "open"]
    print(f"{result['files_scanned']} files with {result['commands']} commands read, {len(result['not_scanned'])} files not fully read, "
          f"{len(still)} open candidates, {len(result['findings']) - len(still)} with a human disposition")
    return 1 if still else 2 if result["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
