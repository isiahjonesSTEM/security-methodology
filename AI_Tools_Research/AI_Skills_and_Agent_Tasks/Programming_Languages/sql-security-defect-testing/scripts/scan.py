#!/usr/bin/env python3
"""Find candidate defects in SQL, wherever it stands: scripts, procedures, triggers, changes, programs, reports, HMI and ETL files, settings and facts from a server.

A result here is a candidate, not a confirmed defect. prove.py confirms or rejects it. Every check is in references/checks.md.

  python3 scan.py PATH [--engine "SQL Server 2012"] [--facts facts.json] [--out findings.json] [--dispositions FILE]

Reads text only. It connects to nothing and runs nothing, so it works on every dialect, on old versions and on half a project.
Name the database and its version with --engine, in a first line such as -- database: Oracle 11g, or in sql-project.json as
{"database": "PostgreSQL 13"}. Without a version, the checks for old versions cannot say what is missing there.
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
import checks_build         # noqa: E402
import checks_facts         # noqa: E402
import checks_logic         # noqa: E402
import checks_plant         # noqa: E402
import checks_words         # noqa: E402
import extract              # noqa: E402
import legacy               # noqa: E402
import project              # noqa: E402
import rules                # noqa: E402

RULES = dict(rules.RULES)
sys.path.append(os.path.join(HERE, "..", "..", "..", "Workflow_and_Traceability", "exposure-guard"))
sys.path.append(os.path.join(HERE, "..", "..", "..", "Workflow_and_Traceability", "attribution"))
try:
    import attribution      # noqa: E402    who, what, when, where, how and why
except ImportError:
    attribution = None
try:
    import exposure         # noqa: E402
    RULES.update({k: v[:2] for k, v in exposure.RULES.items()})
except ImportError:         # the skill was downloaded without the rest of the catalog
    exposure = None

VERSION = "1.0.0"
TOOL = "sql-security-defect-testing"
SECRETS = {"SQL-SEC-01", "SQL-SEC-05", "SQL-SEC-06", "SQL-OUT-05", "SQL-EXT-06", "SQL-IFC-12", "SQL-DIA-04", "SQL-PRV-01", "SQL-CRY-01", "SQL-CRY-02", "SQL-OLD-05", "SQL-DIA-03", "SQL-DIA-07", "EXP-01", "EXP-02"}


def fingerprint(items):
    """Stable when lines move; changes when the file, procedure, rule or flagged code changes."""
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


def hide(code, known=True):
    """The line without the secret in it. What tools take on their command line is hidden everywhere."""
    if known or re.search(r"(?i)password|passwd|pwd|secret|identified", code):
        code = re.sub(r"(?i)(\bidentified\b.*?\bby\s+)('[^']*'|\"[^\"]*\")", r"\1<hidden>", code)
        code = re.sub(r"(?i)(password|passwd|pwd|secret|token|key|identified\s+by|passphrase)(\s*(?:=>|=|:|\s)\s*N?)(\"[^\"]*\"|'[^']*'|[^\s;,'\"<)]+)", lambda m: m[1] + m[2] + "<hidden>", code)
    code = re.sub(r"(//[^:/@\s]+:)[^@\s]+@", r"\1<hidden>@", code)
    code = re.sub(r"(\s-(?:P\s*|p(?=\S)|pas\w*\s+))\S+", r"\1<hidden>", code)
    return re.sub(r"(\bsqlplus\s+(?:-\w+\s+)*\w+/)[^\s@]+@", r"\1<hidden>@", code)


class Report:
    """Collects the findings of one file."""
    def __init__(self, path, text, all_sql, ai=False):
        self.path, self.lines, self.items, self.seen, self.levels, self.all_sql, self.ai = path, text.split("\n") if text is not None else [], [], set(), [], all_sql, ai

    def hit(self, rule, line, module=None, note="", names=()):
        if (rule, line) in self.seen:
            return
        self.seen.add((rule, line))
        code = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        shown = hide(code, rule in SECRETS)
        if rule in ("SQL-SEC-05", "SQL-OUT-05", "SQL-SEC-01", "SQL-SEC-06", "SQL-DIA-04"):
            shown = re.sub(r"N?'[^']*'", "'<hidden>'", shown)
        self.items.append({"rule": rule, "cwe": RULES[rule][0], "title": RULES[rule][1], "file": self.path, "line": line, "end_line": line, "column": 0, "scope": module.name if module else "<file>",
                           "scope_lines": [module.line, module.end_line] if module else None, "code": shown[:300], "key": shown if shown != code else code, "note": note, "only_when": [], "names": sorted({str(n) for n in names})[:8]})

    def drop(self, line, module, which):
        self.items = [f for f in self.items if not (f["line"] == line and f["rule"] in which)]
        self.seen -= {(w, line) for w in which}

    def settle(self):
        """One check for one mistake: the exact one stays."""
        at = {}
        for f in self.items:
            at.setdefault(f["line"], set()).add(f["rule"][4:])
        beats = {"SEC-01": {"OUT-05", "IFC-12", "EXT-06", "SEC-06", "DIA-04"}, "SEC-06": {"DIA-04"}, "PRV-05": {"PRV-01", "PRV-02"}, "PRV-02": {"PRV-10", "SAF-02", "IFC-07"}, "PRV-04": set(), "DEF-01": {"DIA-11"}, "INJ-02": {"INJ-10", "DIA-19", "EXT-01"}, "OUT-03": {"DIA-06"},
                 "TIM-01": {"TIM-02"}, "TIM-03": {"AUD-05"}, "RES-01": {"SAF-04"}, "SCH-04": {"DIA-10"}, "MIG-06": {"SCH-04"}, "RES-11": {"AUD-06", "SAF-08"}, "OLD-04": {"MIG-08_"}, "SAF-04": {"SAF-03", "LOG-07"}, "TRG-03": {"TRG-04", "SAF-08", "TRG-02"}, "NUL-06": set(), "SAF-02": set(), "LOG-06": set(), "PRV-03": {"PRV-01"}, "SCH-01": set(), "OLD-08": set(), "IFC-06": set(), "QLT-01": set(), "LOG-02": {"RES-10"}}
        self.items = [f for f in self.items if not (beats.get(f["rule"][4:], set()) & at[f["line"]])]


def scan(root, dispositions=None, today=None, engine=None, facts=None, context=None):
    now = today or dt.date.today()
    day = now.isoformat()
    c = context or project.Context(root, engine, facts)
    dates = legacy.load_dates()
    all_sql = " ; ".join(s.n for _, s, _, _ in c.every())
    reports = {}

    def report(path):
        if path not in reports:
            reports[path] = Report(path, c.files.get(path), all_sql, bool(re.search(checks_plant.AI, c.files.get(path, ""))))
        return reports[path]
    levels = []
    for u in c.sql:
        r = report(u.path)
        for step in (checks_build.run, checks_words.run, checks_logic.run, checks_plant.run):
            guard(step, c, u.path, r, u, c)
        guard(legacy.source, c, u.path, r, u, c, dates, day)
        levels += r.levels
    groups = {}
    for u, lang, call, how in c.host:
        r = report(u.path)
        groups.setdefault(u.path, (lang, []))[1].append((u, call, how))
        guard(checks_build.program, c, u.path, r, u, lang, call, how, c)
        guard(checks_words.run, c, u.path, r, u, c)
        guard(checks_logic.run, c, u.path, r, u, c, lang)
        guard(checks_plant.run, c, u.path, r, u, c, lang)
        guard(legacy.source, c, u.path, r, u, c, dates, day)
        levels += r.levels
        r.levels = []
        if lang == "report":
            for s in u.statements:
                if s.kind in ("SELECT", "WITH") and any(re.fullmatch(project.HISTORY, t) for t, _ in project.sources(s.n)) and not re.search(r"(?i)replica|ReadOnly|_copy|reporting", c.files.get(u.path, "")):
                    r.hit("SQL-RES-07", s.line, None, "a long report holds up the interface")
    for path, text in c.files.items():
        ext = os.path.splitext(path)[1].lower()
        name = os.path.basename(path).lower()
        lang = extract.LANG.get(ext) or ("sh" if name in ("crontab", "makefile") or name.startswith("dockerfile") else None)
        if lang:
            guard(checks_plant.program, c, path, report(path), path, text, lang, groups.get(path, (lang, []))[1], c)
        guard(checks_plant.shell, c, path, report(path), path, text, lang or "", c)

    def add(rule, path, line, note, module):
        report(path).hit("SQL-" + rule, line, module, note)
    checks_facts.run(add, c, now)
    legacy.level(add, levels, c)
    checks_plant.project(add, c)
    if c.whole:
        if c.engine[1] and not c.facts:
            key, line, end = legacy.line_of(c.engine[0], c.engine[1], dates)
            if (end == "ended" or end[:1].isdigit() and end < day) and c.sql and not any(f["rule"] == "SQL-OLD-01" for r in reports.values() for f in r.items):
                p = "sql-project.json" if os.path.exists(os.path.join(c.root, "sql-project.json")) else c.sql[0].path
                add("OLD-01", p, 1, f"{legacy.LABEL.get(key, key)} {line} has no security updates since {end}" if end[:1].isdigit() else f"{legacy.LABEL.get(key, key)} {line} has no security updates any more", None)
    findings = []
    for path in sorted(reports):
        r = reports[path]
        r.settle()
        items = sorted(r.items, key=lambda f: (f["line"], f["rule"]))
        fingerprint(items)
        findings += items
    if c.whole and exposure:
        items = exposure.findings(c.root)
        have = {(f["file"], f["line"]) for f in findings if f["rule"] in SECRETS}
        items = [f for f in items if not (f["rule"] in ("EXP-01", "EXP-02") and (f["file"], f["line"]) in have)]
        fingerprint(items)
        findings += items
    for f in findings:
        d = (dispositions or {}).get(f["fingerprint"])
        f["status"] = "open" if not d else d["decision"] if d["expires"] >= day else "open"
        if d:
            f["disposition"] = dict(d, expired=d["expires"] < day)
    kinds = {}
    for u in c.units():
        kinds[u.dialect] = kinds.get(u.dialect, 0) + 1
    return {"tool": f"{TOOL}/scan.py", "version": VERSION, "engine": " ".join(x for x in c.engine if x) or None, "exposure_checked": bool(exposure), "files_scanned": len(c.files), "sql_files": len(c.sql), "statements_in_programs": len(c.host),
            "procedures": sum(len(u.modules) for u in c.units()), "tables": len(c.tables), "dialects": kinds, "not_scanned": c.problems, "findings": findings}


def guard(step, c, path, *args):
    """A check that breaks on odd text is reported as not read. It never stops the others."""
    try:
        step(*args)
    except (IndexError, KeyError, ValueError, AttributeError, TypeError, StopIteration, RecursionError, re.error) as exc:
        if os.environ.get("SQL_SCAN_STRICT"):
            raise
        c.problems.append({"file": path, "reason": f"{step.__name__}: {type(exc).__name__}: {exc}"})


def parse(ap):
    """The arguments, with who, where and why."""
    return attribution.parse(ap) if attribution else ap.parse_args()


def trail(what, about, where, earlier=(), evidence=""):
    """What came before, and this step. Empty when the skill was downloaded without the rest of the catalog."""
    return attribution.stamp(what, about, where, earlier=earlier, evidence=evidence) if attribution else []


def trail_text(rows):
    return "\n" + attribution.section(rows) if attribution and rows else ""


def load(path):
    if not path:
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path")
    ap.add_argument("--engine", help='database and version in use, such as "SQL Server 2008 R2"')
    ap.add_argument("--facts", help="facts from the server, written by facts.py read")
    ap.add_argument("--out", help="write the full JSON result to this file")
    ap.add_argument("--dispositions", help="human-approved exceptions (JSON)")
    a = parse(ap)
    if not os.path.exists(a.path):
        ap.error(f"no such path: {a.path}")
    try:
        result = scan(a.path, load_dispositions(a.dispositions), engine=a.engine, facts=load(a.facts))
    except (ValueError, KeyError, OSError) as exc:
        print(f"Disposition or facts file rejected: {exc}", file=sys.stderr)
        return 2
    result["attribution"] = trail("SQL scanned", f"{len(result['findings'])} candidates", os.path.basename(os.path.abspath(a.path)))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
    for f in result["findings"]:
        print(f"{f['status']:<15} {f['rule']} {f['cwe']} {f['fingerprint']} {f['file']}:{f['line']} in {f['scope']}" + (f"  ({f['note']})" if f.get("note") else ""))
    for n in result["not_scanned"]:
        print(f"NOT SCANNED     {n['file']}: {n['reason']}")
    if not result["exposure_checked"]:
        print("NOT CHECKED     public exposure: the exposure-guard folder is missing. Download the whole catalog folder.")
    if not result["engine"] and result["sql_files"]:
        print("NOT CHECKED     old versions: say which database and version runs in the plant with --engine, because the checks for old versions need it.")
    if a.out and exposure and exposure.git(os.path.dirname(os.path.abspath(a.out)), "ls-files", "--error-unmatch", os.path.abspath(a.out)):
        print(f"WARNING         {a.out} is tracked by git. Findings must not be committed.")
    still = [f for f in result["findings"] if f["status"] == "open"]
    print(f"{result['files_scanned']} files, {result['procedures']} procedures and triggers, {result['tables']} tables and {result['statements_in_programs']} statements in programs read ({', '.join(f'{k} {v}' for k, v in sorted(result['dialects'].items()))}), "
          f"{len(result['not_scanned'])} files not fully read, {len(still)} open candidates, {len(result['findings']) - len(still)} with a human disposition")
    return 1 if still else 2 if result["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
