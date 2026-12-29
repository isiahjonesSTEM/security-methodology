#!/usr/bin/env python3
"""Find candidate defects in JavaScript and TypeScript source, pages, Node-RED flows, packages, builds and settings.
Every check is in references/checks.md.

A result here is a candidate, not a confirmed defect. prove.py confirms or rejects it.

  python3 scan.py PATH [--out findings.json] [--facts facts.json] [--analyze] [--sarif FILE ...] [--dispositions FILE]

Reads the source without running or installing it, so it works on old versions and on code whose packages are missing.
--analyze also runs the TypeScript compiler of the project as a checker, when there is one. --sarif takes results of other
analyzers, such as ESLint, Semgrep or CodeQL. Python 3.9 or later, standard library only.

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
import checks_app       # noqa: E402
import checks_flow      # noqa: E402
import checks_lang      # noqa: E402
import checks_more      # noqa: E402
import checks_plant     # noqa: E402
import checks_proto     # noqa: E402
import checks_run       # noqa: E402
import checks_sec       # noqa: E402
import deps             # noqa: E402
import flow             # noqa: E402
import jsmodel          # noqa: E402
import legacy           # noqa: E402
import project as beside_source  # noqa: E402
import reports as others      # noqa: E402
import rules            # noqa: E402
from jslook import is_test  # noqa: E402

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
TOOL = "javascript-security-defect-testing"
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "bower_components", "jspm_packages", "__pycache__", ".venv", "venv", ".idea", ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".yarn", ".pnpm-store"}
SOURCE = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".es", ".es6", ".jsm", ".gs", ".jse")
HOSTS = (".html", ".htm", ".xhtml", ".hta", ".vue", ".svelte", ".astro", ".ejs", ".hbs", ".handlebars", ".mustache", ".njk", ".asp", ".jsp", ".php", ".cshtml", ".wsf")
OTHER = {".coffee": ("CoffeeScript", None), ".litcoffee": ("CoffeeScript", None), ".ls": ("LiveScript", None), ".elm": ("Elm", None), ".dart": ("Dart", None), ".res": ("ReScript", None), ".wasm": ("WebAssembly", "defect-testing:c"), ".node": ("compiled C or C++", "defect-testing:c"),
         ".c": ("C", "defect-testing:c"), ".cc": ("C++", "defect-testing:cpp"), ".cpp": ("C++", "defect-testing:cpp"), ".cxx": ("C++", "defect-testing:cpp")}
HIDE = {"JS-SEC-01", "JS-SEC-02", "JS-SEC-03", "JS-SEC-04", "JS-CRY-04", "JS-ACC-02", "EXP-01", "EXP-02"}
LIMIT = 900_000                                             # a longer file is made by a tool, not by a person


def fingerprint(items):
    """Stable when lines move; changes when the file, function, rule or flagged code changes."""
    seen = {}
    for f in items:
        key = "|".join([f["rule"], f["file"], f["scope"], " ".join(f.get("key", f["code"]).split())])
        n = seen[key] = seen.get(key, 0) + 1
        f["fingerprint"] = hashlib.sha256(f"{key}|{n}".encode()).hexdigest()[:16]
        f.pop("key", None)


def is_flow(path):
    return re.search(r"(^|[/_-])flows?[^/]*\.json$", path, re.I) is not None


def source_files(root):
    if os.path.isfile(root):
        yield root
        return
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS or deps.own(base, d))
        for name in sorted(files):
            if name.lower().endswith(SOURCE + HOSTS) or is_flow(name):
                yield os.path.join(base, name)


def other_languages(root):
    """Code in another language that is built into the same program."""
    found = {}
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS or deps.own(base, d))
        for name in sorted(files):
            ext = os.path.splitext(name.lower())[1]
            if ext in OTHER:
                found.setdefault(OTHER[ext], []).append(os.path.relpath(os.path.join(base, name), root).replace(os.sep, "/"))
    return [{"file": fs[0] + (f" and {len(fs) - 1} more" if len(fs) > 1 else ""), "reason": f"{lang}; " + (f"needs {skill}" if skill else "no skill for it yet, a person decides")} for (lang, skill), fs in found.items()]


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
LESS = {"JS-NUL-01": ("JS-NUL-02", "JS-NUL-03", "JS-NUL-04", "JS-NUL-06", "JS-NUL-07", "JS-NUL-10", "JS-ARR-06"), "JS-NUL-02": ("JS-NUL-03",), "JS-FIL-01": ("JS-FIL-02", "JS-FIL-03", "JS-FIL-05", "JS-FIL-08", "JS-FIL-09", "JS-RED-07", "JS-MCP-01"), "JS-NET-01": ("JS-NET-02", "JS-NET-09", "JS-RED-07"),
        "JS-OBJ-02": ("JS-PRO-01", "JS-PRO-02", "JS-PRO-03", "JS-COD-05"), "JS-PRO-01": ("JS-PRO-03",), "JS-CMD-01": ("JS-MCP-01",), "JS-CMD-02": ("JS-MCP-01",), "JS-SQL-01": ("JS-SQL-04", "JS-SQL-05"), "JS-DOM-01": ("JS-HMI-06", "JS-EXT-03"), "JS-DOM-02": ("JS-RED-06", "JS-DOM-06", "JS-DOM-07"), "JS-EQL-01": ("JS-NUM-04", "JS-TIM-08", "JS-EQL-02"),
        "JS-SAF-03": ("JS-HMI-03", "JS-PRT-05"), "JS-NUM-15": ("JS-NUM-03",), "JS-SEC-01": ("JS-CRY-04", "JS-ACC-02", "JS-SEC-02", "JS-SEC-04", "JS-ACC-15", "JS-PRT-11"), "JS-PRM-01": ("JS-ARR-10", "JS-ACC-13", "JS-PRM-02", "JS-PRM-12"), "JS-NET-07": ("JS-ELE-05", "JS-EMB-06", "JS-PRT-03", "JS-COD-08", "JS-BRW-05"), "JS-LOG-05": ("JS-LOG-01",),
        "JS-TXT-03": ("JS-TXT-04",), "JS-TSC-02": ("JS-TSC-04",), "JS-OLD-02": ("JS-BIN-01", "JS-CRY-05", "JS-TXT-12"), "JS-QLT-10": ("JS-ARR-08", "JS-PRM-01", "JS-EQL-01"), "JS-EQL-03": ("JS-QLT-05",), "JS-HMI-02": ("JS-SAF-04",), "JS-SAF-10": (), "JS-HMI-01": ("JS-SAF-04",), "JS-CLS-03": ("JS-CLD-03",), "JS-PRM-04": ("JS-RED-09",), "JS-PRM-02": ("JS-ACC-13",)}


class Report:
    """Collects findings for one file."""
    def __init__(self, rel, unit):
        self.rel, self.unit, self.items, self.seen = rel, unit, [], {}

    def hit(self, rule, line, fn=None, note="", names=(), end_line=None, outside=False, once=None):
        inside = None
        if self.unit.host == "node-red":                 # the whole function stands in one line of the flow file
            inside = line - self.unit.first + 1
            note = f"{self.unit.node.get('name') or 'function'}, line {inside}" + (f": {note}" if note else "")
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
        blur = lambda t: re.sub(r"\"[^\"]*\"|'[^']*'|`[^`]*`", '"<hidden>"', t)
        shown = blur(code) if rule in HIDE else code
        note = blur(note) if rule in HIDE else note
        f = {"rule": rule, "cwe": RULES[rule][0], "title": RULES[rule][1], "file": self.rel, "line": line, "end_line": end_line or line, "scope": getattr(fn, "scope", None) or "<file>",
             "scope_lines": [fn.line, fn.end_line] if fn is not None and hasattr(fn, "scope") and fn.k == "Fn" else None, "code": shown[:300], "key": code if rule in HIDE else shown, "note": note[:400], "only_when": [],
             "names": sorted({n for n in names if n})[:8], "outside": outside, "also": []}
        self.seen[(rule, line)] = f
        if once is not None:
            self.seen[(rule, once)] = f
        if inside is not None:
            f["line"] = f["end_line"] = self.unit.first
        self.items.append(f)

    def settle(self):
        """Keep one check per mistake."""
        where = {}
        for f in self.items:
            if f["also"]:
                f["note"] = (f["note"] + "; " if f["note"] else "") + "also in line " + ", ".join(map(str, sorted(f["also"])[:12])) + (f" and {len(f['also']) - 12} more" if len(f["also"]) > 12 else "")
            where.setdefault(f["line"], set()).add(f["rule"])
        self.items = [f for f in self.items if not any(better in where[f["line"]] for better in LESS.get(f["rule"], ()))]


SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)


def pieces(rel, text):
    """Scripts inside other files: (first line, code, kind, host, extra)."""
    ext = os.path.splitext(rel)[1].lower()
    host = {".vue": "vue", ".svelte": "svelte", ".astro": "astro", ".asp": "asp", ".hta": "hta", ".wsf": "wsf"}.get(ext, "html")
    for m in SCRIPT.finditer(text):
        kind = re.search(r"\b(?:type|language|lang)\s*=\s*[\"']?([\w/.+-]+)", m[1], re.I)
        kind = kind[1].lower() if kind else ""
        if not m[2].strip() or kind and not re.search(r"javascript|module|ecmascript|jscript|babel|jsx|^ts$|typescript|^js$|tsx", kind):
            continue
        body = m[2]
        if re.search(r"<%|<\?(php|=)|\{%|\{\{", body):              # parts that a server fills in
            body = re.sub(r"<%[=-]?.*?%>|<\?.*?\?>|\{%.*?%\}|\{\{\{?.*?\}?\}\}", lambda x: "0" + "\n" * x[0].count("\n"), body, flags=re.S)
        yield text.count("\n", 0, m.start(2)) + 1, body, "ts" if re.search(r"ts|typescript", kind) else "js", host, {}
    if ext == ".astro":
        m = re.match(r"\s*---\n(.*?)\n---", text, re.S)
        if m:
            yield text.count("\n", 0, m.start(1)) + 1, m[1], "ts", host, {}


def flow_pieces(rel, text):
    """Function nodes of a Node-RED flow file. The line is the line of the node in the file."""
    try:
        nodes = json.loads(text)
    except ValueError:
        return None
    nodes = nodes.get("flows") if isinstance(nodes, dict) else nodes
    if not isinstance(nodes, list) or not any(isinstance(n, dict) and "type" in n and ("wires" in n or n.get("type") == "tab") for n in nodes):
        return None
    out = []
    for n in nodes:
        if isinstance(n, dict) and n.get("type") in ("function",):
            for part in ("func", "initialize", "finalize"):
                code = n.get(part)
                if isinstance(code, str) and code.strip():
                    at = text.find(json.dumps(code)[1:60])
                    out.append((text.count("\n", 0, max(at, 0)) + 1, code, n, part))
    return nodes, out


def read_project(root):
    """Every source file as a Unit, with the files that could not be read or were read only in part."""
    base = root if os.path.isdir(root) else os.path.dirname(root)
    units, problems, flows, made = [], [], {}, []
    paths = [(path, os.path.relpath(path, base).replace(os.sep, "/")) for path in source_files(root)]
    folders = {rel.rsplit("/", 1)[0] + "/" if "/" in rel else "" for _, rel in paths}
    for path, rel in paths:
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
            source = source.replace("\r\n", "\n").replace("\r", "\n")
            low = rel.lower()
            if low.endswith(".json"):
                got = flow_pieces(rel, source)
                if got is None:
                    continue
                flows[rel] = (got[0], source)
                for line, code, node, part in got[1]:
                    u = jsmodel.Unit(rel, "(async function (msg, RED, node, context, flow, global, env, util) {" + code + "\n})", line, "js", host="node-red", node=node, part=part)
                    add(units, u, problems, rel)
                continue
            if low.endswith(HOSTS):
                for line, code, kind, host, extra in pieces(rel, source):
                    if generated("inline.js", code):
                        made.append((rel, code))
                        continue
                    add(units, jsmodel.Unit(rel, code, line, kind, host=host), problems, rel)
                continue
            if generated(low, source) or built(rel, folders):
                made.append((rel, source))
                continue
            if low.endswith((".d.ts", ".d.mts", ".d.cts")):         # types only: nothing of it runs
                continue
            if low.endswith(".ts") and re.match(r"\s*(<\?xml|<!DOCTYPE TS)", source):      # a translation file of Qt, or a video
                continue
            add(units, jsmodel.Unit(rel, source), problems, rel)
        except (OSError, ValueError, RecursionError, IndexError) as exc:
            problems.append({"file": rel, "reason": f"{type(exc).__name__}: {exc}"})
    seen = {}
    for u in units:                                         # several scripts in one file get names of their own
        seen[u.path] = seen.get(u.path, 0) + 1
        u.file = u.path
        if seen[u.path] > 1:
            u.path = f"{u.path}#{seen[u.path]}"
    if os.path.isdir(root):
        problems += other_languages(base)
    return base, units, problems, flows, made


def built(rel, folders):
    """dist/x.js beside src/: the compiler or bundler wrote it from there."""
    m = re.match(r"(.*?/)?(dist|build|out|es|esm\d*|fesm\d*|umd|cjs|lib-esm|lib-cjs|browser)/", rel)
    return m is not None and any(f.startswith((m[1] or "") + "src/") for f in folders)


def generated(rel, source):
    """Bundled, minified or very long: a tool made it. It is looked at by project.py in another way."""
    if len(source) > LIMIT or ".min." in rel or "sourceMappingURL=" in source[-2000:] and "webpack" in source[:3000]:
        return True
    lines = source.count("\n") + 1
    return len(source) > 4000 and len(source) / lines > 500


def add(units, unit, problems, rel):
    units.append(unit)
    if unit.problems:
        problems.append({"file": rel, "reason": f"read in part: {unit.problems[0]}" + (f" and {len(unit.problems) - 1} more" if len(unit.problems) > 1 else "")})


def follow(project, reports, problems, tests=True):
    """Run every function on what is known about its values. A second round knows what other files give."""
    listen = checks_flow.FlowChecks(reports)
    engine = flow.Engine(project, listen)
    for turn in range(2):
        engine.found, engine.memo = False, {}
        for u in project.units:
            if not tests and is_test(u.path):
                continue                            # what a test passes on purpose says nothing about the product
            try:
                engine.run_unit(u)
            except (IndexError, KeyError, AttributeError, TypeError, ValueError, StopIteration, RecursionError, re.error) as exc:
                problems.append({"file": u.file, "reason": f"values not followed: {type(exc).__name__}: {exc}"})
                if os.environ.get("SCAN_DEBUG"):
                    raise
        if not engine.found and len(project.units) == 1:
            break
    return engine


PARTS = [checks_proto.run, checks_more.run, checks_lang.run, checks_run.run, checks_sec.run, checks_app.run, checks_plant.run, legacy.run]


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


def ready(f, cwe=None):
    """A finding outside the functions, with the same fields as all others."""
    r = RULES[f["rule"]]
    return {"rule": f["rule"], "cwe": cwe or r[0], "title": r[1], "file": f["file"], "line": f["line"], "end_line": f["line"], "scope": "<file>", "scope_lines": None, "code": f["code"][:300], "key": f["code"] + "|" + f["note"], "note": f["note"], "only_when": [], "names": f.get("names", []), "outside": False}


def scan(root, dispositions=None, today=None, facts=None, analyze=None, sarif=(), tests=False):
    day = (today or dt.date.today()).isoformat()
    root = os.path.abspath(root)
    base, units, problems, flows, made = read_project(root)
    info = beside_source.Settings(base if os.path.isdir(root) else None)
    for u in units:
        u.yaml4 = info.major("js-yaml", 4) >= 4
        u.info, u.strict = info, u.kind == "ts" and info.strict(u.path)
    project = flow.Project(units)
    project.library, project.info = info.is_library(units), info
    reports = {u.path: Report(u.file, u) for u in units}
    follow(project, reports, problems, tests)
    for u in units:
        for part in PARTS:
            try:
                part(reports[u.path], u, project)
            except (IndexError, KeyError, AttributeError, TypeError, ValueError, StopIteration, RecursionError, re.error) as exc:
                problems.append({"file": u.file, "reason": f"checks of {part.__module__} stopped: {type(exc).__name__}: {exc}"})
                if os.environ.get("SCAN_DEBUG"):
                    raise
    findings = []
    aside = [] if tests else sorted({u.file for u in units if is_test(u.path)})
    for u in units:
        r = reports[u.path]
        r.settle()
        if u.file in aside:                        # a test may break rules on purpose; a real key in it is still a real key
            r.items = [f for f in r.items if f["rule"] == "JS-SEC-01" and checks_sec.KEYLIKE.search("\n".join(u.lines[f["line"] - 1:f["line"] + 1]))]
        items = sorted(r.items, key=lambda f: (f["line"], f["rule"]))
        for f in items:
            f.pop("also", None)
        fingerprint(items)
        findings.extend(items)
    beside, used = [], []
    with quiet_errors(problems, "packages, builds and settings"):
        beside += [ready(f) for f in beside_source.run(base if os.path.isdir(root) else root, units, info, flows, made, facts, today)]
    if analyze or sarif:
        said = [x for p in sarif for x in others.sarif(base, p)]
        if analyze:
            got = others.compiler(base)
            if got is not None:
                used.append("tsc --noEmit")
                said += got
        at = {}
        for f in findings:
            if not f["rule"].startswith(("JS-QLT", "JS-OLD")):
                at.setdefault((f["file"], f["line"]), f)
        for rel, line, note, cwe in dict.fromkeys(said):
            if (rel, line) in at:                      # an analyzer that agrees is added to the finding that is already there
                same = at[rel, line]
                same["also"] = sorted(set(same.get("also", []) + [note]))
            elif tests or not is_test(rel):
                code = next((u.lines[line - 1].strip() for u in units if u.file == rel and 0 < line <= len(u.lines)), "")
                beside.append(ready({"rule": "JS-ANA-01", "file": rel, "line": line, "code": code, "note": note, "names": []}, cwe))
    if exposure and os.path.isdir(root):
        beside += exposure.findings(base)
    fingerprint(beside)
    findings.extend(beside)
    for f in findings:
        d = (dispositions or {}).get(f["fingerprint"])
        f["status"] = "open" if not d else d["decision"] if d["expires"] >= day else "open"
        if d:
            f["disposition"] = dict(d, expired=d["expires"] < day)
    return {"tool": f"{TOOL}/scan.py", "version": VERSION, "exposure_checked": bool(exposure), "analyzers": used, "files_scanned": len({u.file for u in units}) + len(set(flows) - {u.file for u in units}),
            "functions": sum(len(u.functions) for u in units), "tests_left_out": aside, "made_by_tools": [m[0] for m in made], "not_scanned": problems, "findings": findings}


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
    ap.add_argument("--facts", help="package facts from deps.py")
    ap.add_argument("--analyze", action="store_true", help="also run the TypeScript compiler of the project as a checker")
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
    if result["made_by_tools"]:
        print(f"MADE BY A TOOL  {len(result['made_by_tools'])} bundled or minified files: only old libraries, secrets and missing sources are looked for in them.")
    if result["tests_left_out"]:
        print(f"TEST CODE       {len(result['tests_left_out'])} files were read, and only real keys in them are reported. --tests reports everything.")
    if not result["exposure_checked"]:
        print("NOT CHECKED     public exposure: the exposure-guard folder is missing. Download the whole catalog folder.")
    if a.analyze and not result["analyzers"]:
        print("NOT CHECKED     compiler: no TypeScript compiler was found in the project or on this machine")
    if a.out and exposure and exposure.git(os.path.dirname(os.path.abspath(a.out)), "ls-files", "--error-unmatch", os.path.abspath(a.out)):
        print(f"WARNING         {a.out} is tracked by git. Findings must not be committed.")
    still = [f for f in result["findings"] if f["status"] == "open"]
    print(f"{result['files_scanned']} files and {result['functions']} functions read, {len(result['not_scanned'])} files not fully read, "
          f"{len(still)} open candidates, {len(result['findings']) - len(still)} with a human disposition")
    return 1 if still else 2 if result["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
