"""Results of other tools: SARIF files of analyzers, and what go vet, staticcheck, gosec, errcheck and govulncheck say. They are read as data.
Each one is a candidate like any other and still needs its own test."""
import json
import os
import re
import tempfile
import urllib.parse

import gosdk

SKIP_RULES = re.compile(r"(?i)^(ST1\d\d\d|QF\d+|S1\d\d\d|G104|G115|SA1019|SA9003|U1000|compile|lll|gofmt|goimports|revive|stylecheck|godot|wsl|whitespace|misspell|typecheck)$")
CWE = {"SA1019": "CWE-477", "SA4006": "CWE-563", "SA5011": "CWE-476", "SA5000": "CWE-476", "SA5001": "CWE-476", "SA2000": "CWE-362", "SA2001": "CWE-667", "SA2002": "CWE-705", "SA2003": "CWE-667", "SA1015": "CWE-401", "SA1017": "CWE-755", "SA4010": "CWE-563", "SA4023": "CWE-697", "SA5002": "CWE-835", "SA5003": "CWE-772", "SA5004": "CWE-400", "SA5007": "CWE-674",
       "SA6002": "CWE-1050", "SA9004": "CWE-665", "copylocks": "CWE-662", "lostcancel": "CWE-772", "loopclosure": "CWE-362", "printf": "CWE-685", "structtag": "CWE-665", "unusedresult": "CWE-252", "nilness": "CWE-476", "shift": "CWE-1335", "unreachable": "CWE-561", "atomic": "CWE-362", "bools": "CWE-571", "unsafeptr": "CWE-587", "httpresponse": "CWE-476", "errorsas": "CWE-670",
       "stringintconv": "CWE-704", "unmarshal": "CWE-628", "waitgroup": "CWE-362", "defers": "CWE-682", "sigchanyzer": "CWE-755", "hostport": "CWE-1286", "tests": "CWE-1164", "assign": "CWE-1164", "cgocall": "CWE-119", "ifaceassert": "CWE-704", "appends": "CWE-252", "timeformat": "CWE-682", "errcheck": "CWE-252"}


def place(base, name):
    """The path inside the project, or None when the file belongs to somebody else."""
    name = urllib.parse.unquote(re.sub(r"^file:/*(?=[A-Za-z]:)|^file://(localhost)?", "", name))
    full = name if os.path.isabs(name) else os.path.join(base, name)
    if os.path.exists(full):
        rel = os.path.relpath(os.path.realpath(full), os.path.realpath(base)).replace(os.sep, "/")
        return None if rel.startswith("..") else rel
    rows = name.replace("\\", "/").split("/")
    for k in range(len(rows)):
        rel = "/".join(rows[k:])
        if rel and os.path.exists(os.path.join(base, rel)):
            return rel
    return None


def sarif(base, path):
    """[(file, line, note, cwe)] of one SARIF file, version 1 or 2."""
    with open(path, encoding="utf-8-sig") as fh:
        doc = json.load(fh)
    out = []
    for run in doc.get("runs", []):
        tool = run.get("tool", {})
        driver = tool.get("driver", tool)
        rules = driver.get("rules") or run.get("rules") or []
        rules = rules.values() if isinstance(rules, dict) else rules
        tags = {x.get("id"): json.dumps(x.get("properties") or {})[:4000] + json.dumps(x.get("relationships", ""))[:2000] for x in rules}
        for x in run.get("results") or []:
            rule = x.get("ruleId", "")
            if SKIP_RULES.search(rule) or x.get("suppressions") or x.get("suppressionStates") or x.get("kind") in ("pass", "notApplicable"):
                continue
            spot = (x.get("locations") or [{}])[0]
            spot = spot.get("physicalLocation") or spot.get("resultFile") or {}
            rel = place(base, (spot.get("artifactLocation") or spot).get("uri", ""))
            if rel is None:
                continue
            m = re.search(r"(?i)cwe[-/ ]*0*(\d+)", tags.get(rule, "") + rule)
            text = x.get("message", {})
            text = text.get("text", "") if isinstance(text, dict) else str(text)
            out.append((rel, spot.get("region", {}).get("startLine", 0), f"{driver.get('name', 'analyzer')} {rule}: {text[:160]}", f"CWE-{int(m[1])}" if m else CWE.get(rule)))
    return out


def objects(text):
    """The JSON objects that follow each other in a text."""
    d, i = json.JSONDecoder(), 0
    while True:
        i = text.find("{", i)
        if i < 0:
            return
        try:
            x, i = d.raw_decode(text, i)
            yield x
        except ValueError:
            i += 1


def lint(base, folders):
    """What the tools say about each module. They compile the code and read it; nothing of the project is started, and no C compiler runs.
    Returns ([(file, line, note, cwe)], names of the tools with what they covered)."""
    root = gosdk.newest()
    if root is None:
        return [], []
    out, names, done = [], [], {}

    def ran(what):
        done[what] = done.get(what, 0) + 1
    for folder in folders:
        at = os.path.join(base, folder)
        p = gosdk.call([gosdk.tool(root), "vet", "-json", "./..."], at, root)
        if p is not None and '"' in p.stdout + p.stderr or p is not None and p.returncode == 0:
            ran("go vet")
            for x in objects(p.stderr + "\n" + p.stdout):
                for pkg in x.values():
                    for name, rows in (pkg.items() if isinstance(pkg, dict) else ()):
                        for r in rows if isinstance(rows, list) else ():
                            m = re.match(r"(.+?):(\d+)", r.get("posn", ""))
                            rel = place(base, m[1]) if m else None
                            if rel and not SKIP_RULES.search(name):
                                out.append((rel, int(m[2]), f"go vet {name}: {r.get('message', '')[:160]}", CWE.get(name)))
        tool = gosdk.helper("staticcheck")
        p = gosdk.call([tool, "-f", "json", "./..."], at, root) if tool else None
        if p is not None and p.returncode in (0, 1):
            rows = list(objects(p.stdout))
            if not rows or any(x.get("code") != "compile" for x in rows):
                ran("staticcheck")
            for x in rows:
                rel = place(base, x.get("location", {}).get("file", ""))
                if rel and not SKIP_RULES.search(x.get("code", "")):
                    out.append((rel, x["location"]["line"], f"staticcheck {x['code']}: {x.get('message', '')[:160]}", CWE.get(x["code"])))
        tool = gosdk.helper("gosec")
        if tool:
            with tempfile.TemporaryDirectory() as tmp:
                log = os.path.join(tmp, "g.sarif")
                p = gosdk.call([tool, "-quiet", "-fmt=sarif", "-out=" + log, "./..."], at, root)
                if p is not None and os.path.exists(log):
                    ran("gosec")
                    for rel, n, t, c in sarif(at, log):
                        out.append((place(base, os.path.join(at, rel)) or rel, n, t, c))
        tool = gosdk.helper("errcheck")
        p = gosdk.call([tool, "./..."], at, root) if tool else None
        if p is not None and p.returncode in (0, 1):
            ran("errcheck")
            for m in re.finditer(r"(?m)^(.+?):(\d+):\d+:\s*(.*)$", p.stdout):
                rel = place(base, m[1] if os.path.isabs(m[1]) else os.path.join(at, m[1]))
                if rel and not re.search(r"defer |\.Close\(\)|fmt\.F?[Pp]rint", m[3]):
                    out.append((rel, int(m[2]), f"errcheck: {m[3][:160]}", "CWE-252"))
        tool = gosdk.helper("govulncheck")
        p = gosdk.call([tool, "-format", "json", "./..."], at, root) if tool else None
        if p is not None and p.returncode in (0, 3) and p.stdout.strip():
            ran("govulncheck")
            seen = set()
            for x in objects(p.stdout):
                f = x.get("finding")
                trace = (f or {}).get("trace") or []
                if not f or f.get("osv") in seen or not trace or not trace[0].get("function"):
                    continue                            # only what the program can really reach
                own = next((t for t in reversed(trace) if t.get("position", {}).get("filename")), None)
                rel = place(base, os.path.join(at, own["position"]["filename"])) if own else None
                if rel:
                    seen.add(f["osv"])
                    out.append((rel, own["position"].get("line", 0), f"govulncheck {f['osv']}: {trace[0].get('module')} {trace[0].get('version', '')} is reached at {trace[0].get('function')}" + (f"; fixed in {f['fixed_version']}" if f.get("fixed_version") else ""), "CWE-1395"))
    names = [f"{k} on {v} of {len(folders)} modules" for k, v in done.items()]
    return out, names


__all__ = ["sarif", "lint", "place"]
