"""Results of other tools: SARIF files of analyzers, and warnings of the Java compiler. They are read as data.
Each one is a candidate like any other and still needs its own test."""
import json
import os
import re
import shutil
import subprocess
import tempfile

SKIP_RULES = re.compile(r"(?i)style|naming|format|indentation|import(order|s)|javadoc|whitespace|linelength")
LINT = {"unchecked": "CWE-704", "cast": "CWE-704", "fallthrough": "CWE-484", "divzero": "CWE-369", "finally": "CWE-584", "empty": "CWE-1071", "static": "CWE-1126", "serial": "CWE-1066", "try": "CWE-772", "synchronization": "CWE-662", "removal": "CWE-477", "deprecation": "CWE-477", "overloads": "CWE-628", "this-escape": "CWE-665", "lossy-conversions": "CWE-197", "strictfp": "CWE-1077", "restricted": "CWE-676"}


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


def compiler():
    return shutil.which("javac")


def lint(base, files, jars=()):
    """Warnings of javac with everything switched on. It only reads: no annotation processors run, and the classes go to a folder that is thrown away."""
    java = compiler()
    if not java or not files:
        return None
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        listing = os.path.join(tmp, "files")
        with open(listing, "w", encoding="utf-8") as fh:
            fh.write("\n".join('"' + os.path.join(base, f).replace("\\", "/") + '"' for f in files))
        cmd = [java, "-proc:none", "-Xlint:all", "-Xmaxwarns", "5000", "-Xmaxerrs", "5000", "-implicit:none", "-encoding", "UTF-8", "-d", tmp, "-cp", os.pathsep.join(jars) or tmp, "@" + listing]
        env = {k: v for k, v in os.environ.items() if k not in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "JDK_JAVAC_OPTIONS")}
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env, cwd=tmp, errors="replace")
        except (OSError, subprocess.TimeoutExpired):
            return None
    for m in re.finditer(r"^(.+?\.java):(\d+): warning: \[([\w-]+)\] ([^\n]*)", p.stdout + p.stderr, re.M):
        rel = place(base, m[1])
        if rel and m[3] in LINT:
            out.append((rel, int(m[2]), f"javac [{m[3]}]: {m[4][:160]}", LINT[m[3]]))
    return out
