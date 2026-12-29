"""Results of other tools: SARIF files of analyzers, and errors of the TypeScript compiler. They are read as data.
Each one is a candidate like any other and still needs its own test."""
import json
import os
import re
import shutil
import subprocess

SKIP_RULES = re.compile(r"(?i)style|naming|format|indentation|import(order|s)|jsdoc|semi|quotes|spacing|whitespace|linelength")
# what only says that packages are not installed here
MISSING = {"TS2307", "TS7016", "TS2688", "TS2580", "TS2584", "TS2591", "TS2792", "TS6053", "TS2875", "TS7026", "TS2503", "TS5083", "TS18003"}
CODES = {"TS2531": "CWE-476", "TS2532": "CWE-476", "TS2533": "CWE-476", "TS18047": "CWE-476", "TS18048": "CWE-476", "TS18049": "CWE-476", "TS2454": "CWE-457", "TS7027": "CWE-561", "TS7029": "CWE-484", "TS7030": "CWE-394", "TS2801": "CWE-252", "TS2367": "CWE-570", "TS2554": "CWE-628"}


def place(base, name):
    """The path inside the project, or None when the file belongs to somebody else."""
    name = re.sub(r"^file://(localhost)?", "", name).replace("%20", " ")
    full = name if os.path.isabs(name) else os.path.join(base, name)
    if os.path.exists(full):
        rel = os.path.relpath(full, base).replace(os.sep, "/")
        return None if rel.startswith("..") else rel
    parts = name.replace("\\", "/").split("/")
    for k in range(len(parts)):
        rel = "/".join(parts[k:])
        if rel and os.path.exists(os.path.join(base, rel)):
            return rel
    return None


def sarif(base, path):
    """[(file, line, note, cwe)] of one SARIF file."""
    with open(path, encoding="utf-8-sig") as fh:
        doc = json.load(fh)
    out = []
    for run in doc.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tags = {x.get("id"): json.dumps(x.get("properties") or {})[:4000] + json.dumps(x.get("relationships", ""))[:2000] for x in driver.get("rules", [])}
        for x in run.get("results", []):
            rule = x.get("ruleId", "")
            if SKIP_RULES.search(rule) or x.get("suppressions") or x.get("kind") in ("pass", "notApplicable"):
                continue
            spot = (x.get("locations") or [{}])[0].get("physicalLocation", {})
            rel = place(base, spot.get("artifactLocation", {}).get("uri", ""))
            if rel is None:
                continue
            m = re.search(r"(?i)cwe[-/ ]*0*(\d+)", tags.get(rule, "") + rule)
            out.append((rel, spot.get("region", {}).get("startLine", 0), f"{driver.get('name', 'analyzer')} {rule}: {x.get('message', {}).get('text', '')[:160]}", f"CWE-{int(m[1])}" if m else None))
    return out


def compiler(base):
    """Errors of the TypeScript compiler of this machine (or of the variable TSC). It only checks: nothing is written, and the
    compiler that lies in the project itself is not started, because that would run code of the project."""
    tsc = os.environ.get("TSC") or shutil.which("tsc")
    if not tsc:
        return None
    out = []
    for b, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git")]
        if "tsconfig.json" not in files:
            continue
        cmd = [*([shutil.which("node") or "node"] if tsc.endswith(".js") else []), tsc, "--noEmit", "--pretty", "false", "--incremental", "false", "-p", os.path.join(b, "tsconfig.json")]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, errors="replace", cwd=b, env={k: v for k, v in os.environ.items() if k != "NODE_OPTIONS"})
        except (OSError, subprocess.TimeoutExpired):
            continue
        for m in re.finditer(r"^(.+?)\((\d+),\d+\): error (TS\d+): ([^\n]*)", p.stdout, re.M):
            rel = place(base, os.path.join(b, m[1]))
            if rel and m[3] not in MISSING:
                out.append((rel, int(m[2]), f"tsc {m[3]}: {m[4][:160]}", CODES.get(m[3], "CWE-704")))
    return out
