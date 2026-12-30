"""Results of other tools: SARIF files of analyzers, and what ShellCheck and PSScriptAnalyzer say. They are read as data.
Each one is a candidate like any other and still needs its own test."""
import json
import os
import re
import shutil
import subprocess
import urllib.parse

import engines

SKIP_RULES = re.compile(r"(?i)style|naming|format|indentation|whitespace|spelling|^SC(1090|1091|2034|2148|2250|2292|2312|2154)$|^PS(AvoidUsingWriteHost|ProvideCommentHelp|UseSingularNouns|UseApprovedVerbs|AvoidTrailingWhitespace|UseCorrectCasing|ReviewUnusedParameter)$")
CWE = {"SC2086": "CWE-78", "SC2046": "CWE-88", "SC2068": "CWE-628", "SC2164": "CWE-390", "SC2115": "CWE-73", "SC2114": "CWE-732", "SC2155": "CWE-252", "SC2181": "CWE-394", "SC2015": "CWE-754", "SC2059": "CWE-134", "SC2064": "CWE-426", "SC2029": "CWE-78", "SC2094": "CWE-404", "SC2095": "CWE-20", "SC2162": "CWE-687", "SC2071": "CWE-480", "SC2077": "CWE-571",
       "PSAvoidUsingInvokeExpression": "CWE-95", "PSAvoidUsingPlainTextForPassword": "CWE-312", "PSAvoidUsingConvertToSecureStringWithPlainText": "CWE-798", "PSAvoidUsingEmptyCatchBlock": "CWE-390", "PSAvoidUsingUsernameAndPasswordParams": "CWE-312", "PSPossibleIncorrectComparisonWithNull": "CWE-697", "PSUseDeclaredVarsMoreThanAssignments": "CWE-563", "PSAvoidUsingComputerNameHardcoded": "CWE-1052", "PSAvoidUsingBrokenHashAlgorithms": "CWE-328", "PSUsePSCredentialType": "CWE-312"}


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


def lint(base, units, seconds=600):
    """What ShellCheck and PSScriptAnalyzer say about these files. Both read and run nothing. Returns ([(file, line, note, cwe)], names)."""
    out, names = [], []
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "/tmp"), "LC_ALL": "C.UTF-8", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", **({} if os.name == "nt" else {"DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"}), "POWERSHELL_TELEMETRY_OPTOUT": "1"}
    env.update({k: os.environ[k] for k in ("SYSTEMROOT", "TEMP", "TMP", "USERPROFILE", "PSModulePath", "PSANALYZER", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT") if k in os.environ})
    unix = sorted({u.path for u in units if u.lang == "unix" and u.dialect in ("sh", "bash", "ksh")})
    tool = shutil.which("shellcheck")
    if tool and unix:
        for i in range(0, len(unix), 80):
            try:
                p = subprocess.run([tool, "-f", "json", "--norc", "--", *unix[i:i + 80]], cwd=base, capture_output=True, text=True, errors="replace", timeout=seconds, env=env)
                rows = json.loads(p.stdout or "[]")
            except (OSError, ValueError, subprocess.TimeoutExpired):
                continue
            for x in rows:
                rule = f"SC{x['code']}"
                if x["level"] in ("error", "warning") and not SKIP_RULES.search(rule):
                    out.append((x["file"], x["line"], f"ShellCheck {rule}: {x['message'][:160]}", CWE.get(rule)))
        names.append(f"ShellCheck on {len(unix)} files")
    ps = sorted({u.path for u in units if u.lang == "powershell"})
    shell = engines.powershell()[1] if ps and engines.powershell() else None
    if shell:
        code = ("$ErrorActionPreference='Stop'; if ($env:PSANALYZER) { Import-Module $env:PSANALYZER } else { Import-Module PSScriptAnalyzer }; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
                "$r = foreach ($f in [Console]::In.ReadToEnd().Split([char]10)) { if ($f) { Invoke-ScriptAnalyzer -Path ([Management.Automation.WildcardPattern]::Escape($f)) -Severity Error,Warning -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ f=$f; l=$_.Line; r=$_.RuleName; m=$_.Message } } } };"
                "'BEGIN' ; ConvertTo-Json -Compress -InputObject @($r)")
        try:
            p = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", code], cwd=base, input="\n".join(ps), capture_output=True, text=True, errors="replace", timeout=seconds, env=env)
            rows = json.loads(p.stdout.split("BEGIN", 1)[1]) if "BEGIN" in p.stdout else None
        except (OSError, ValueError, subprocess.TimeoutExpired):
            rows = None
        if rows is not None:
            for x in rows:
                if not SKIP_RULES.search(x["r"]):
                    out.append((x["f"], x["l"] or 1, f"PSScriptAnalyzer {x['r']}: {x['m'][:160]}", CWE.get(x["r"])))
            names.append(f"PSScriptAnalyzer on {len(ps)} files")
    return out, names
