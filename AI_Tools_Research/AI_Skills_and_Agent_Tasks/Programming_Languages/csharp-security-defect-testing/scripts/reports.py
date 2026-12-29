"""Results of other tools: SARIF files of analyzers, and what the C# compiler with the .NET analyzers says. They are read as data.
Each one is a candidate like any other and still needs its own test."""
import json
import os
import re
import subprocess
import tempfile
import urllib.parse

import sdk

SKIP_RULES = re.compile(r"(?i)^(IDE|SA|RCS|MA0(0|1)\d\d$)|style|naming|format|indentation|whitespace|spelling|^CA(1[0-2]\d\d|17\d\d|14\d\d|1303|1304x|15\d\d|18(02|05|11|12|22|24|34|41|48|49|50|52|59|60|61|62|63|65|66|67|68|69|70|72|73)|2007|2234)$|^CS(1591|1587|1570|1573|8019|0105|1701|1702|0436|2008)$")
CWE = {"CS0168": "CWE-563", "CS0219": "CWE-563", "CS0162": "CWE-561", "CS0420": "CWE-662", "CS0618": "CWE-477", "CS0612": "CWE-477", "CS0649": "CWE-457", "CS0652": "CWE-570", "CS0665": "CWE-481", "CS0675": "CWE-682", "CS0728": "CWE-772", "CS1717": "CWE-1164", "CS1718": "CWE-570", "CS1998": "CWE-1164", "CS4014": "CWE-662",
       "CS8600": "CWE-476", "CS8602": "CWE-476", "CS8603": "CWE-476", "CS8604": "CWE-476", "CS8618": "CWE-908", "CS8509": "CWE-478", "CS8629": "CWE-476", "CA1001": "CWE-772", "CA2000": "CWE-772", "CA2213": "CWE-772", "CA2100": "CWE-89", "CA2200": "CWE-755", "CA1031": "CWE-396", "CA1062": "CWE-476", "CA2002": "CWE-662", "CA2008": "CWE-662", "CA2012": "CWE-662",
       "CA1305": "CWE-1339", "CA1307": "CWE-1339", "CA1310": "CWE-1339", "CA2022": "CWE-252", "CA1806": "CWE-252", "CA2201": "CWE-397", "CA2219": "CWE-584", "CA2242": "CWE-682", "CA1416": "CWE-758", "CA2020": "CWE-190", "CA2021": "CWE-704", "CA2101": "CWE-838", "CA5359": "CWE-295", "CA5350": "CWE-327", "CA5351": "CWE-327", "CA5394": "CWE-338", "CA3075": "CWE-611"}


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
    """What the C# compiler and the .NET analyzers of the newest SDK say. The code is compiled into a folder that is thrown away; nothing of the project runs,
    neither its build steps nor its own analyzers and generators. Files that need missing parts are left out. Returns (results, files used) or None."""
    found = sdk.compilers()
    if not found or not files:
        return None
    version, root, csc = found[0]
    line = version.split(".")[0] + ".0"
    folder = os.path.join(root, "sdk", version, "Sdks", "Microsoft.NET.Sdk", "analyzers")
    config = os.path.join(folder, "build", "config", f"analysislevel_{version.split('.')[0]}_all.globalconfig")
    refs = sdk.references(line, web=True)
    have = {os.path.basename(p).lower() for p in refs}
    refs += [p for p in libraries if os.path.basename(p).lower() not in have and sdk.managed(p)]
    use = list(files)
    with tempfile.TemporaryDirectory() as tmp:
        for turn in range(rounds):
            log = os.path.join(tmp, "log.sarif")
            opts = ["/nologo", "/nostdlib+", "/unsafe+", "/nullable:enable", "/langversion:preview", "/target:library", "/warn:9999", "/out:" + os.path.join(tmp, "x.dll"), f"/errorlog:{log},version=2.1", "/define:NET;NETCOREAPP;TRACE;RELEASE;" + ";".join(f"NET{n}_0_OR_GREATER" for n in range(5, int(line.split(".")[0]) + 1))]
            opts += ["/analyzer:" + os.path.join(folder, n) for n in ("Microsoft.CodeAnalysis.NetAnalyzers.dll", "Microsoft.CodeAnalysis.CSharp.NetAnalyzers.dll")] + (["/analyzerconfig:" + config] if os.path.exists(config) else [])
            with open(os.path.join(tmp, "o.rsp"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(f'"{x}"' for x in opts + ["/r:" + p for p in refs] + [os.path.join(base, f) for f in use]))
            try:
                p = subprocess.run([sdk.host(root), csc, "/noconfig", "@" + os.path.join(tmp, "o.rsp")], capture_output=True, text=True, timeout=900, cwd=tmp, errors="replace", env=dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1"))
            except (OSError, subprocess.TimeoutExpired):
                return None
            bad = {place(base, m) for m in re.findall(r"^(.+?)\(\d+,\d+\): error ", p.stdout, re.M)} & set(use)
            if not bad:
                got = sarif(base, log) if p.returncode == 0 and os.path.exists(log) else []
                return [(f, n, re.sub(r"^.*?(?=C[SA]\d|SYSLIB)", "C# compiler ", t), c) for f, n, t, c in got], len(use)
            use = [f for f in use if f not in bad]
            if not use:
                break
    return [], 0
