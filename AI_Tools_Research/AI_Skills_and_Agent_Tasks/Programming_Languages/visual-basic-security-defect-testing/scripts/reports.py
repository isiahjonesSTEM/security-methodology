"""Results of other tools: SARIF files of analyzers, and what the Visual Basic .NET compiler says. They are read as data.
Each one is a candidate like any other and still needs its own test."""
import json
import os
import re
import subprocess
import tempfile
import urllib.parse

import sdk

SKIP_RULES = re.compile(r"(?i)^(IDE|SA|RCS|MA0(0|1)\d\d$)|style|naming|format|indentation|whitespace|spelling|^CA(1[0-2]\d\d|17\d\d|14\d\d|1303|15\d\d|18(02|05|11|12|22|24|34|41|48|49|50|52|59|60|61|62|63|65|66|67|68|69|70|72|73)|2007|2234)$|^BC(42(309|304|303|302|301|300|333|378)|40008)$")
CWE = {"BC42016": "CWE-704", "BC42017": "CWE-843", "BC42018": "CWE-704", "BC42019": "CWE-704", "BC42020": "CWE-704", "BC42021": "CWE-704", "BC42022": "CWE-704", "BC42024": "CWE-563", "BC42025": "CWE-710", "BC42030": "CWE-457", "BC42032": "CWE-595", "BC42036": "CWE-704", "BC42037": "CWE-570", "BC42038": "CWE-570", "BC42099": "CWE-563", "BC42104": "CWE-457",
       "BC42105": "CWE-394", "BC42106": "CWE-394", "BC42107": "CWE-394", "BC42108": "CWE-457", "BC42109": "CWE-457", "BC42322": "CWE-704", "BC42349": "CWE-617", "BC42353": "CWE-394", "BC42354": "CWE-394", "BC42355": "CWE-394", "BC42356": "CWE-1164", "BC42358": "CWE-662", "BC40000": "CWE-477", "BC40008": "CWE-477", "BC40056": "CWE-1164",
       "CA1001": "CWE-772", "CA2000": "CWE-772", "CA2213": "CWE-772", "CA2100": "CWE-89", "CA2200": "CWE-755", "CA1031": "CWE-396", "CA1062": "CWE-476", "CA2002": "CWE-662", "CA1305": "CWE-1339", "CA1307": "CWE-1339", "CA1310": "CWE-1339", "CA2022": "CWE-252", "CA1806": "CWE-252", "CA2201": "CWE-397", "CA1416": "CWE-758", "CA5350": "CWE-327", "CA5351": "CWE-327", "CA5394": "CWE-338", "CA3075": "CWE-611"}


def place(base, name):
    """The path inside the project, or None when the file belongs to somebody else."""
    name = urllib.parse.unquote(re.sub(r"^file:/*(?=[A-Za-z]:)|^file://(localhost)?", "", name))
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
        for x in run.get("results", []):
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


def lint(base, files, libraries=(), rounds=15):
    """What the Visual Basic compiler of the newest SDK says with all warnings and Option Strict as a warning. The code is compiled into a folder that is thrown away; nothing of
    the project runs. Files that need missing parts are left out. Returns (results, files used) or None."""
    found = sdk.compilers()
    if not found or not files:
        return None
    version, root, folder = found[0]
    refs = sdk.references(version.split(".")[0] + ".0", web=True)
    have = {os.path.basename(p).lower() for p in refs}
    runtime = next((p for p in refs if os.path.basename(p).lower() == "microsoft.visualbasic.core.dll"), None)
    if runtime is None:
        return None
    refs += [p for p in libraries if os.path.basename(p).lower() not in have and sdk.managed(p)]
    use = list(files)
    with tempfile.TemporaryDirectory() as tmp:
        for _ in range(rounds):
            opts = ["-nologo", "-nostdlib", "-sdkpath:" + os.path.dirname(refs[0]), "-vbruntime:" + runtime, "-target:library", "-out:" + os.path.join(tmp, "x.dll"), "-optionstrict:custom", "-warnaserror-", "-imports:Microsoft.VisualBasic,System,System.Collections,System.Collections.Generic,System.Diagnostics,System.Linq,System.Threading.Tasks"]
            with open(os.path.join(tmp, "o.rsp"), "w", encoding="utf-8") as fh:
                fh.write('-define:_MYTYPE=\\"Empty\\"\n' + "\n".join(f'"{x}"' for x in opts + ["-r:" + p for p in refs] + [os.path.join(base, f) for f in use]))
            try:
                p = subprocess.run([sdk.host(root), os.path.join(folder, "vbc.dll"), "-noconfig", "@" + os.path.join(tmp, "o.rsp")], capture_output=True, text=True, timeout=900, cwd=tmp, errors="replace", env=dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1"))
            except (OSError, subprocess.TimeoutExpired):
                return None
            bad = {place(base, m) for m in re.findall(r"^(.+?)\(\d+\) : error ", p.stdout, re.M)} & set(use)
            if not bad:
                got = []
                for name, line, rule, text in re.findall(r"^(.+?)\((\d+)\) : warning (BC\d+): ([^\n]*)", p.stdout, re.M) if p.returncode == 0 else ():
                    rel = place(base, name)
                    if rel and not SKIP_RULES.search(rule):
                        got.append((rel, int(line), f"Visual Basic compiler {rule}: {text[:160]}", CWE.get(rule)))
                return got, len(use)
            use = [f for f in use if f not in bad]
            if not use:
                break
    return [], 0
