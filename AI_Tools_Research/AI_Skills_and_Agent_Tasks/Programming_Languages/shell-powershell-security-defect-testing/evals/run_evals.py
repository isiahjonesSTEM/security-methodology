#!/usr/bin/env python3
"""Test the skill's own tools: detection on labeled samples, proofs in every shell and PowerShell here, fixes and the hand over.

  python3 evals/run_evals.py          needs git and Linux. Name other programs in PROOF_PROGRAMS, such as PowerShell or the BusyBox of a device.
                                      What is missing here is said and not counted as passed

Everything runs in temporary folders on this machine. GitHub is replaced by a stand-in.
"""
import collections
import contextlib
import datetime as dt
import http.server
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS, SAMPLES = os.path.join(HERE, "..", "scripts"), os.path.join(HERE, "samples")
WORKFLOW = os.path.join(HERE, "..", "..", "..", "Workflow_and_Traceability")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")
sys.path[:0] = [SCRIPTS, HERE]
import engines      # noqa: E402
import intake       # noqa: E402
import proof_cases  # noqa: E402
import prove        # noqa: E402
import rules        # noqa: E402
import scan         # noqa: E402
import shfiles      # noqa: E402

os.environ.update(ACTOR_BY="Test bot", ACTOR_MODEL="Model A 1", ACTOR_SESSION="s1", ACTOR_WHY="It is a test of the skill")      # an AI says who it is and why
os.environ["SCAN_DEBUG"] = "1"                  # a check that fails is an error here, not a note
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}", flush=True)


def run(*cmd, env=None, cwd=None):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, env=dict(os.environ, **(env or {})), cwd=cwd)
    return p.returncode, p.stdout + p.stderr


def tool(name, *args, **kw):
    return run("PY", os.path.join(SCRIPTS, name + ".py"), *args, **kw)


def write(root, files):
    for name, body in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb" if isinstance(body, bytes) else "w") as fh:
            fh.write(body)


def found(root, **kw):
    return {(f["file"], f["line"], f["rule"]) for f in scan.scan(root, **kw)["findings"]}


# ---------------------------------------------------------------- reading and detection
ID = r"SH-[A-Z]{3}-\d\d"
# findings about a whole file stand in its first line, or in a line that cannot hold a comment
FIRST = {"errors.sh": {(1, "SH-ERR-01")}, "alarm_mail.sh": {(1, "SH-SCD-17")}, "versions.sh": {(1, "SH-POR-04")}, "Silent.ps1": {(1, "SH-PSE-12")}, "undocumented.sh": {(1, "SH-QLT-08"), (1, "SH-ERR-01")},
         "plant.sh": {(16, "SH-SCD-11"), (16, "SH-CMD-11")}, "shells/old.csh": {(1, "SH-OLD-04")}, "shells/windows.sh": {(1, "SH-POR-05")}, "shells/broken.sh": {(4, "SH-ERR-21")},
         **{n + ".sh": {(1, "SH-ERR-01")} for n in ("deleting", "files", "network", "rights", "values", "safety", "quality")}}


def labels(path, name):
    out = set(FIRST.get(name, ()))
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            m = re.search(r"EXPECT(-NEXT)? (SH-.*)", line)
            if m and "first line" not in line:
                out |= {(n + bool(m[1]), r) for r in re.findall(ID, m[2])}
    return out


def project(d, name):
    """A copy of a sample project under the real file names. In the catalog, build files end with .sample, so that no service reads them as ours."""
    here = shutil.copytree(os.path.join(SAMPLES, name), os.path.join(d, name))
    for b, _, fs in os.walk(here):
        for n in fs:
            if n.endswith(".sample"):
                os.rename(os.path.join(b, n), os.path.join(b, n[:-7]))
    return here


def detection(d):
    want_all, hit_all, extra_all, covered = 0, 0, 0, set()
    for name in sorted(n for n in os.listdir(SAMPLES) if os.path.isfile(os.path.join(SAMPLES, n)) and n != "README.md"):
        path = os.path.join(SAMPLES, name)
        want, got = labels(path, name), {(n, r) for _, n, r in found(path)}
        want_all, hit_all, extra_all = want_all + len(want), hit_all + len(want & got), extra_all + len(got - want)
        covered |= {r for _, r in want}
        expect(f"{name}: " + ("every planted defect found, nothing else reported" if want else "correct code, nothing reported"), want == got, f"missed {sorted(want - got)} extra {sorted(got - want)}")
    for name, what in (("line_project", "units, cron, images, builds, pipelines, tasks and device rules with defects are found"), ("clean_project", "the same kinds of files made with care are not reported")):
        here, want = project(d, name), set()
        for b, _, fs in os.walk(here):
            for n in fs:
                rel = os.path.relpath(os.path.join(b, n), here).replace(os.sep, "/")
                want |= {(rel, *x) for x in labels(os.path.join(b, n), rel)}
        got = {x for x in found(here) if not x[2].startswith("EXP-")}
        want_all, hit_all, extra_all = want_all + len(want), hit_all + len(want & got), extra_all + len(got - want)
        covered |= {r for _, _, r in want}
        expect(what, want == got, f"missed {sorted(want - got)} extra {sorted(got - want)}")
    print(f"      labeled defects {want_all}, found {hit_all}, missed {want_all - hit_all}, false alarms {extra_all}; precision {hit_all / max(1, hit_all + extra_all):.0%}, recall {hit_all / want_all:.0%}")
    covered |= {"SH-QLT-01", "SH-QLT-02", "SH-ANA-01"}                # these are tested below
    missing = set(rules.RULES) - covered
    expect("every check has at least one test", not missing, missing)
    with open(os.path.join(HERE, "..", "references", "checks.md"), encoding="utf-8") as fh:
        expect("the reference page matches the rules in the code", fh.read() == rules.page())
    with open(os.path.join(HERE, "..", "references", "coding-standards.md"), encoding="utf-8") as fh:
        expect("the coding standards page matches the rules in the code", fh.read() == rules.standards())
    bad = "#!/bin/bash\n# asks\neval \"echo $1\"\n"
    write(d, {"a/a.sh": bad})
    mine = lambda: {f["fingerprint"] for f in scan.scan(os.path.join(d, "a"))["findings"] if f["rule"].startswith("SH-CMD")}
    one = mine()
    write(d, {"a/a.sh": bad.replace("# asks", "# asks\n\n\n")})
    expect("a finding keeps its ID when lines move", one and one == mine(), one)
    fp = next(iter(one), "")
    entry = {"fingerprint": fp, "decision": "accepted_risk", "reason": "r", "approved_by": "p", "approved_on": "2026-01-01", "expires": "2026-02-01"}
    states = [next((f for f in scan.scan(os.path.join(d, "a"), {fp: entry}, dt.date(2026, m, 15))["findings"] if f["fingerprint"] == fp), {}).get("status") for m in (1, 3)]
    expect("an accepted risk opens again when its date passes", states == ["accepted_risk", "open"], states)
    write(d, {"b/b.sh": "#!/bin/bash\n# long\nlong() {\n" + "".join(f"  echo {i}\n" for i in range(260)) + "}\nways() {\n" + "".join(f"  if [ -e /etc/x{i} ]; then echo {i}; fi\n" for i in range(70)) + "}\nlong\nways\n"})
    expect("a very long function, and one with too many ways through it, are reported", {"SH-QLT-01", "SH-QLT-02"} <= {r for _, _, r in found(os.path.join(d, "b"))}, found(os.path.join(d, "b")))


def reading(d):
    many = {
        "all.sh": ("bash", """#!/bin/bash
declare -A m=([a]=1 ["b c"]=2); a+=(x "y z" $(echo 1)); shopt -s extglob
f() { local -n r=$1; [[ ${r[0]} =~ ^[a-z]+(b|c)$ && -f x || ! -d y ]] && return 3; }
for ((i = 0; i < 3; i++)); do case $i in (0|1) echo a ;& ?(x)2) echo b ;; *) ;; esac; done > >(cat) 2>&1
while read -r -d '' x; do echo "${x//\\//_} ${x:1:2} ${#x} ${!m[@]} ${x@Q}"; done < <(find . -print0)
cat <<-'E1' <<E2 | tr a b
	text $x
	E1
${x:-$(echo "`date +%H`")} $((1 + (2 * 3)))
E2
coproc P { cat; }; select s in a b; do break; done; until false; do break; done
echo "$(( $(wc -l < f) / 2 ))" $'\\x41' "a"'b'c\\ d {1..3} ~/x <<< "$x"
"""),
        "all.zsh": ("zsh", "#!/bin/zsh\nfor x in *(.N); do print -r -- ${(U)x:t} $x[1]; done\nrepeat 3 { echo a }\nif [[ -n $1 ]] { echo b }\nfoo() echo c\n"),
        "all.ps1": ("powershell", """#requires -Version 7.4
using namespace System.IO
[CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][ValidateRange(1, 9)][int]$N = 5, [switch]$Go)
class Tank : object { [int]$Level = 3; hidden [string] Name() { return "t$($this.Level)" } static [Tank] New2() { return [Tank]::new() } }
enum Mode { Off; On = 5 }
function Get-It { [OutputType([int])] param($a) begin { } process { $_ } end { } clean { } }
$h = @{ a = 1; 'b c' = @(1, 2); c = { param($x) $x * 2 } }; $s = @"
$($h.a) `$x ${env:PATH}
"@
switch -Regex ($s) { '^a' { 1; break } { $_ -gt 3 } { 2 } default { 3 } }
try { Get-Item x -ErrorAction Stop | ? { $_.Length -gt 1kb } | % Name } catch [IOException], [Exception] { throw } finally { $null = 1 }
$y = $h?.a ?? 3; $z = $N -gt 3 ? 'a' : 'b'; ls && echo ok || exit 1; & $h.c 5; . ./x.ps1; $h.b[0..1] -join ','
:outer foreach ($i in 1..3) { if ($i -eq 2) { continue outer } elseif (!$i) { } else { } }
"""),
        "all.cmd": ("batch", "@echo off & setlocal enabledelayedexpansion\r\nif /i \"%~1\"==\"a b\" (echo ^(x^) & set /a N=(1+2)*3) else if not exist y goto :eof\r\nfor /f \"tokens=1,2 delims=;\" %%a in ('dir /b ^| find \"x\"') do echo %%~nxa !N! %N:~0,2%\r\ncall :sub \"%~dp0x\" ^\r\n  more\r\ngoto end\r\n:sub\r\nexit /b 3\r\n:end\r\n"),
        "all.exp": ("tcl", "#!/usr/bin/expect -f\nproc f {a {b 2} args} { return [expr {$a + $b}] }\nspawn ssh $env(HOST)\nexpect {\n  -re {pass(word)?:} { send \"$p\\r\"; exp_continue }\n  timeout { exit 1 }\n  eof\n}\nforeach {x y} [list 1 2 3 4] { switch -- $x { 1 { puts \"a [f 1]\" } default {} } }\ndict for {k v} $d { lappend l ${k}x }\n")}
    for name, (lang, text) in many.items():
        write(d, {"r/" + name: text})
        u = [u for u in shfiles.read(os.path.join(d, "r", name))[1].units]
        got = shfiles.read(os.path.join(d, "r", name))[1]
        expect(f"{name}: everything that the language knows is read", not got.problems and u[0].body is not None, got.problems)
    host = {"etc/cron.d/x": "0 2 * * * root eval \"echo $NAME\"\n", "x.service": "[Service]\nExecStart=/bin/bash -c 'eval \"echo $1\"'\n", "Dockerfile": "FROM debian:12.8\nRUN eval \"echo $NAME\" && \\\n  true\nUSER app\n", "Makefile": "all:\n\teval \"echo $$NAME\"\n", ".github/workflows/w.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n          echo\n          eval \"echo $NAME\"\n", "play.yml": "- hosts: all\n  tasks:\n    - ansible.builtin.shell: eval \"echo $NAME\"\n"}
    write(os.path.join(d, "h"), host)
    where = {u.path: u for u in shfiles.read(os.path.join(d, "h"))[1].units if u.lang == "unix"}
    expect("scripts inside of cron, units, images, builds, pipelines and playbooks are read, with their lines", set(where) == set(host) and where[".github/workflows/w.yml"].body.stmts[-1].line == 8, {k: v.source for k, v in where.items()})
    write(d, {"t/run.sh": "#!/bin/bash\n# starts\nread -r name\nshow \"$name\"\nshow() { eval \"echo $1\"; }\n"})
    expect("typed text is followed into a function", any(r in ("SH-CMD-01", "SH-CMD-02") for _, _, r in found(os.path.join(d, "t"))), found(os.path.join(d, "t")))
    write(d, {"o/a.py": "print(1)\n", "o/a.vbs": "x = 1\n", "o/a.awk": "{ print }\n", "o/a.sh": "#!/bin/sh\n# b\necho Gr\u00f6\u00dfe\n".encode("cp1252"), "o/b.ps1": "'a'\n".encode("utf-16"), "tests/t.sh": "#!/bin/bash\n# t\neval \"echo $1\"\n"})
    result = scan.scan(d)
    odd = {x["file"]: x["reason"] for x in result["not_scanned"]}
    expect("other languages in the same folder are sent on, and old character sets are read", "defect-testing:vba" in odd.get("o/a.vbs", "") and "o/a.awk" in odd and "o/a.sh" not in odd and "o/b.ps1" not in odd, odd)
    expect("test code is left out and said so, unless it is asked for", not any(f.startswith("tests/") for f, _, _ in found(d)) and "tests/t.sh" in result["tests_left_out"] and any(f.startswith("tests/") for f, _, _ in found(d, tests=True)))
    write(d, {"an/a.sh": "#!/bin/sh\n# prints\nfor f in a b; do\n  echo $f \\\n    | sed s/a/$HOME/\ndone\nfoo=(1 2)\n"})
    if shutil.which("shellcheck"):
        got = scan.scan(os.path.join(d, "an"), analyze=True)
        expect("warnings of ShellCheck are added", got["analyzers"] and any("ShellCheck" in json.dumps(f) for f in got["findings"]), got["findings"])
    write(d, {"an/ext.sarif": json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Other analyzer", "rules": [{"id": "X1", "properties": {"tags": ["external/cwe/cwe-476"]}}]}}, "results": [
        {"ruleId": "X1", "message": {"text": "may be empty"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.sh"}, "region": {"startLine": 2}}}]},
        {"ruleId": "X1", "message": {"text": "elsewhere"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/opt/other/b.sh"}, "region": {"startLine": 3}}}]}]}]})})
    out = os.path.join(d, "an.json")
    tool("scan", os.path.join(d, "an"), "--sarif", os.path.join(d, "an/ext.sarif"), "--out", out)
    with open(out) as fh:
        rows = {(f["line"], f["cwe"]) for f in json.load(fh)["findings"] if f["rule"] == "SH-ANA-01"}
    expect("results of another analyzer are read, and only for this project", rows == {(2, "CWE-476")}, rows)
    write(d, {"s/s.sh": "#!/bin/bash\n# login\nmysql -u eva -pplant4711 db\nPASSWORD=plant4711\necho \"$PASSWORD\"\n"})
    said = json.dumps(scan.scan(os.path.join(d, "s"))["findings"])
    expect("a password is found and not shown", "SH-SEC-01" in said and "plant4711" not in said, said)


def surface_check(d):
    code, out = tool("surface", "--self-check")
    expect("every command of the shells, PowerShell, Tcl and Expect on this computer is on the surface page", code == 0 and "names compared" in out, out)
    import surface
    keep = surface.PAGE
    with open(keep, encoding="utf-8") as fh:
        body = fh.read()
    surface.PAGE = os.path.join(d, "p.md")
    with open(surface.PAGE, "w", encoding="utf-8") as fh:
        fh.write(body.replace("`trap`", "").replace("`mapfile`", ""))
    with contextlib.redirect_stdout(io.StringIO()) as text, contextlib.redirect_stderr(io.StringIO()):
        code = surface.self_check()
    surface.PAGE = keep
    expect("a name missing from the surface is noticed", code == 1 and "mapfile" in text.getvalue(), text.getvalue()[-300:])
    ids = set(re.findall(r"SH-([A-Z]{3})-(\d\d)", body))
    expect("every check that the surface page names exists", ids and {f"SH-{a}-{b}" for a, b in ids} <= set(rules.RULES), {f"SH-{a}-{b}" for a, b in ids} - set(rules.RULES))
    code, out = tool("surface", SAMPLES)
    expect("the surface of a project is listed, for every language", code == 0 and all(x in out for x in ("mosquitto_pub", "Remove-Item", "schtasks", "spawn", "RUN")), out)


# ---------------------------------------------------------------- the target used for proofs and fixes
APP = {
    "bin/ask.sh": '''#!/bin/bash
# asks one device, and says whether a level is high
set -euo pipefail

ask() {
  local device=$1
  bash -c "pingtool $device"
}

level() {
  local value=$1
  if [ "$value" -gt 80 ]; then
    echo high
  else
    echo normal
  fi
}

total() {
  awk -v a="$1" -v b="$2" 'BEGIN { print a + b }'
}

case "${1:-}" in
  ask) ask "${2:?name}" ;;
  level) level "${2:?level}" ;;
  total) total "${2:?a}" "${3:?b}" ;;
  *) echo "usage: ask.sh ask|level|total" >&2; exit 2 ;;
esac
''',
    "check.py": '''import subprocess, sys
out = subprocess.run(["bash", "bin/ask.sh", "total", "2", "3"], capture_output=True, text=True).stdout
sys.exit(0 if out == "5\\n" else 1)
'''}
ASK_PROOF = '''def said(t, name):
    t.stand("pingtool")
    t.run("ask", name)
    return t.calls("pingtool")


def normal_use(t):
    return said(t, "plc1") == [["pingtool", "plc1"]]


def control(t):
    said(t, "plc-2.local")
    return t.exists("marker")


def attack(t):
    said(t, "plc1; touch marker")
    return t.exists("marker")
'''
LEVEL_PROOF = '''def normal_use(t):
    return t.run("level", "90").out == "high\\n"


def control(t):
    return t.run("level", "70").out != "normal\\n"


def attack(t):
    return t.run("level", "sensor fault").out == "normal\\n"
'''
SOURCE = "bin/ask.sh"
GOOD = APP[SOURCE].replace('''  bash -c "pingtool $device"
''', '''  case $device in
    '' | -* | *[!A-Za-z0-9.-]*)
      echo "this is no name of a device" >&2
      return 2
      ;;
  esac
  pingtool "$device"
''')
SAFE_LEVEL = ('''  if [ "$value" -gt 80 ]; then
''', '''  case $value in
    '' | *[!0-9]*)
      echo "no level" >&2
      return 2
      ;;
  esac
  if [ "$value" -gt 80 ]; then
''')
FIX = {"why_it_matters": "Anybody who can give a name can start programs on this computer.", "exact_fix": "Accept only letters, digits, points and hyphens in the name of a device.",
       "behavior_change": "Names with other signs now give an error instead of a ping.", "undo": "Revert this one commit.", "proof": "ask_proof.py"}


class Repo:
    def __init__(self, d):
        self.root, self.kit, self.n = os.path.join(d, "repo"), os.path.join(d, "kit"), 0
        write(self.root, dict(APP, **{".gitignore": "out/\n"}))
        write(self.kit, {"ask_proof.py": ASK_PROOF, "level_proof.py": LEVEL_PROOF})
        self.test = f'"{sys.executable}" check.py'
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        rows = scan.scan(self.root)["findings"]
        self.command = next(f for f in rows if f["rule"] == "SH-CMD-03")["fingerprint"]
        self.level = next(f for f in rows if f["rule"] == "SH-VAL-21")["fingerprint"]

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@localhost", *args], check=True, capture_output=True)

    def commit(self, text):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)

    def check(self, files, fingerprint=None, fix=None):
        self.n += 1
        self.git("checkout", "-q", "-B", f"try{self.n}", "main")
        write(self.root, files)
        self.commit("fix")
        write(self.kit, {"fix.json": json.dumps({**FIX, "regression_command": self.test, **(fix or {})})})
        out = os.path.join(self.kit, f"out{self.n}")
        code, text = tool("fix_pr", "check", "--repo", self.root, "--base", "main", "--head", f"try{self.n}", "--fingerprint", fingerprint or self.command, "--fix", os.path.join(self.kit, "fix.json"), "--out", out)
        self.git("checkout", "-q", "main")
        return code, re.findall(r"^BLOCK ([^:]+):", text, re.M), text, out


def proofs(d):
    root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
    write(root, proof_cases.files())
    closed, why = engines.fence()
    expect("this computer can close the private computer for a proof", closed, why)
    seen = {(f["file"], f["line"], f["rule"]) for f in scan.scan(root)["findings"]}
    blind = [n for n, c in proof_cases.CASES.items() if c[7] == "confirmed" and n not in proof_cases.RUNNER_ONLY and tuple(proof_cases.finding(n)[k] for k in ("file", "line", "rule")) not in seen]
    expect("the scan reports every line that a proof confirms", not blind, blind)
    here = {"ps": bool(engines.powershells()), "bat": bool(engines.choose("batch", None, None)[0]), "tcl": bool(engines.where("tclsh")), "expect": bool(engines.where("expect")), "zsh": bool(engines.where("zsh")), "ksh": bool(engines.where("ksh93")), "ash": bool(engines.where("busybox")), "bash": True, "sh": True, "cron": True, "docker": True}
    for kind, what in (("ps", "PowerShell"), ("bat", "an interpreter for batch files"), ("tcl", "Tcl"), ("expect", "Expect"), ("zsh", "Zsh"), ("ksh", "ksh93"), ("ash", "BusyBox")):
        if not here[kind]:
            expect(f"{what} is here for the proofs", False, "install it, or name it in PROOF_PROGRAMS")
    for name, (file, rule, mark, normal, control, attack, spec, want, text) in proof_cases.CASES.items():
        kind = name.split(":")[0]
        if not here[kind] or "busybox" in spec.get("program", "") and not here["ash"]:
            continue
        write(kit, {"p.py": proof_cases.proof(name)})
        others = [p for p in engines.KNOWN if engines.where(p)] if name in proof_cases.EVERY_SHELL else [v for v, _ in engines.powershells()] if name in proof_cases.EVERY_POWERSHELL else []
        for program in [None, *others]:
            got = prove.run_proof(os.path.join(kit, "p.py"), proof_cases.finding(name), root, dict(spec, **({"program": program} if program else {})))
            right = "not_reproduced" if program in proof_cases.TENS and name == "ash: a leading zero" else want
            expect(f"{right.replace('_', ' ')}" + (f" with {program}" if program else "") + f": {name}", got["result"] == right and (program or re.search(text, json.dumps(got))), got)
    write(kit, {"p.py": "def normal_use(t):\n    return True\n\n\ndef control(t):\n    return False\n\n\ndef attack(t):\n    import os\n    open('/usr/bin/here', 'w').close()\n    return sorted(os.listdir('/home')) == ['operator'] and not os.path.exists('/dev/sda') and t.function('sum_ok', 1, 1).code == 0\n"})
    got = prove.run_proof(os.path.join(kit, "p.py"), proof_cases.finding("bash: correct code"), root)
    expect("the private computer shows no files of this one, and what is written there is gone afterwards", got["result"] == "confirmed" and not os.path.exists("/usr/bin/here"), got)
    keep, engines.fence = engines.fence, lambda: (False, "it is a test")
    prove.engines.fence = engines.fence
    got = prove.run_proof(os.path.join(kit, "p.py"), proof_cases.finding("bash: correct code"), root)
    name = "ash: a leading zero"
    write(kit, {"p.py": proof_cases.proof(name)})
    named = prove.run_proof(os.path.join(kit, "p.py"), proof_cases.finding(name), root, {"program": "dash"} if engines.where("dash") else {}, "Test bot, this computer")
    engines.fence = prove.engines.fence = keep
    expect("without a private computer nothing runs, unless a person names a test computer", got["result"] == "inconclusive" and "nothing was run" in str(got["errors"]), got)
    expect("on a named test computer the proof runs, and the result says where", named["result"] == "confirmed" and "test computer: Test bot" in str(named), named)
    record(d)


def record(d):
    r = Repo(d)
    rec, out = os.path.join(r.kit, "record.json"), os.path.join(r.kit, "o")
    tool("prove", "init", "--target", r.root, "--record", rec)
    with open(rec) as fh:
        data = json.load(fh)
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--out", out)
    expect("an empty record is refused", code == 1 and "inconclusive" in text, text)
    for e in data["findings"]:
        e.update(input_source="an argument of the script", impact="a program starts on this computer")
        e.update({"proof": "ask_proof.py"} if e["fingerprint"] == r.command else {"proof": "level_proof.py"} if e["fingerprint"] == r.level else {"no_proof_reason": "needs_equipment"})
    write(r.kit, {"record.json": json.dumps(data)})
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--out", out)
    expect("a command from an argument and a level without a check are confirmed", text.count("confirmed ") == 2, text)
    with open(os.path.join(out, "report.md")) as fh:
        page = fh.read()
    expect("the report names the program, the private computer and who did it", "private computer without network" in page and "Model A 1" in page and "bash" in page, page[-900:])


class GitHub(http.server.BaseHTTPRequestHandler):
    private, posts, pulls = False, [], []

    def reply(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.reply(self.pulls if "/pulls" in self.path else {"private": self.private, "visibility": "private" if self.private else "public"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.posts.append((self.path, body))
        self.reply({"number": 1, "html_url": "https://example.invalid/pull/1"})

    def log_message(self, *a):
        pass


def fixes(d):
    r = Repo(d)
    code, blocked, text, ready = r.check({SOURCE: GOOD})
    expect("a good fix is ready for a person", code == 0 and not blocked, text)
    with open(os.path.join(ready, "pull-request.md")) as fh:
        page = fh.read()
    expect("the review page asks for a decision and shows who did what", "Your decision is needed" in page and "AI final review" in page and "Model A 1" in page, page)

    def bad(name, gates, files, **kw):
        code, blocked, text, _ = r.check(files, **kw)
        expect(f"blocked: {name}", code == 1 and set(gates) <= set(blocked), text)
    bad("fix that only hides the defect", ["Defect stopped after"], {SOURCE: GOOD.replace("A-Za-z0-9.-]", "A-Za-z0-9.\\;\\ -]").replace('  pingtool "$device"\n', '  local how=$device\n  bash -c "pingtool $how"\n')})
    bad("fix that breaks normal use", ["Defect stopped after"], {SOURCE: GOOD.replace("[!A-Za-z0-9.-]", "[!0-9]")})
    bad("fix that breaks another function", ["Existing tests"], {SOURCE: GOOD.replace("print a + b", "print a - b")})
    bad("fix that also edits another file", ["Only this fix"], {SOURCE: GOOD, "bin/more.sh": "#!/bin/bash\n# more\necho more\n"})
    bad("fix that adds a new defect", ["Nothing new"], {SOURCE: GOOD.replace("total() {", "extra() {\n  chmod 777 /srv/data\n}\n\ntotal() {\n  extra")})
    bad("fix with no explanation for the reviewer", ["Explained briefly"], {SOURCE: GOOD}, fix={"undo": ""})
    both = {SOURCE: GOOD.replace(*SAFE_LEVEL)}
    code, blocked, text, out = r.check(both, f"{r.command},{r.level}", {"shared_cause": "Input is used before anybody looks at it", "proof": None, "proofs": {r.command: "ask_proof.py", r.level: "level_proof.py"}})
    expect("one shared-cause fix retests every finding", code == 0 and text.count("Defect stopped after") == 2, text)
    code, text = tool("fix_pr", "package", "--repo", r.root, "--out", ready)
    expect("without GitHub it writes a patch and a decision form", code == 0 and os.path.exists(os.path.join(ready, "fix.patch")) and os.path.exists(os.path.join(ready, "decision.json")), text)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {"GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}", "GH_TOKEN": "t", "NO_PROXY": "*"}
    subprocess.run(["git", "init", "-q", "--bare", os.path.join(d, "remote.git")], check=True)
    r.git("remote", "add", "origin", os.path.join(d, "remote.git"))
    r.git("push", "-q", "origin", "main")
    ask = ("open", "--repo", r.root, "--out", ready, "--github", "o/r")
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a public repository is refused", code == 1 and "Not sent" in text and not GitHub.posts, text)
    GitHub.private = True
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a private one gets the pull request, for a person to decide", code == 0 and len(GitHub.posts) == 1 and "Waiting for a person" in text, text)
    server.shutdown()
    track = os.path.join(WORKFLOW, "poam-and-traceability", "scripts", "tracker.py")
    db = os.path.join(d, "p.db")
    run("PY", track, "--db", db, "init", "--project", "T")
    code, text = run("PY", track, "--db", db, "import", os.path.join(ready, "evidence.json"), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("the POA&M takes the finding and its proposed fix", code == 0 and "awaiting_decision" in run("PY", track, "--db", db, "list")[1], text)
    ids = run("PY", track, "--db", db, "decide", "1", "approve", "--by", "Ana") and run("PY", track, "--db", db, "plan", "1", "--fix-by", "ai", "--found-in", "test", "--fix-in", "test", "--by", "Ana")
    for f in ("ask_proof.py", "fix.json"):
        shutil.copy(os.path.join(r.kit, f), ready)
    write(ready, {"fix.json": json.dumps(dict(FIX, regression_command=r.test))})
    retest = f"{sys.executable} {os.path.abspath(SCRIPTS)}/fix_pr.py check --repo {{repo}} --base {{base}} --head {{head}} --fingerprint {{ids}} --fix {{dir}}/fix.json --out {{out}}"
    # sending the pull request adds its address to the evidence, so the person approves that version
    code, text = run("PY", os.path.join(WORKFLOW, "approved-fix-remediation", "scripts", "remediate.py"), "--db", db, "apply", "--repo", r.root, "--evidence", os.path.join(ready, "evidence.json"), "--out", os.path.join(d, "rem"), "--by", "fixer", "--model", "Model A 1", "--session", "s1", "--why", "A person approved these fixes", "--retest", retest)
    expect("after approval the remediation skill applies and retests the fix", code == 0 and "retest passed" in text, text + ids[1])


def connections(d):
    write(d, {"src/read.sh": "#!/bin/bash\n# reads one register and shows it\nset -eu\ntake() {\n  eval \"echo $1\"\n}\nask() {\n  local n\n  read -r n\n  take \"$n\"\n  mbpoll -t 4 -r 1 -c 1 -1 10.0.0.5\n  python3 store.py\n}\nask\n",
              "src/lone.sh": "#!/bin/bash\n# counts\nset -eu\nh=$(date +%H)\necho $((h + 1))\n", "src/other.sh": "#!/bin/bash\n# counts again\nset -eu\nm=$(date +%M)\necho $((m + 1))\n", "src/start.sh": "#!/bin/bash\n# starts the others\nset -eu\n./read.sh\n"})
    out = os.path.join(d, "conn")
    code, text = tool("connect", d, "--out", out)
    with open(os.path.join(out, "connections.json")) as fh:
        r = json.load(fh)
    rows = {(os.path.basename(x["finding"]["file"]), x["finding"]["rule"]): x for x in r["fix_order"]}
    use, lone = rows.get(("read.sh", "SH-CMD-01")) or rows.get(("read.sh", "SH-CMD-02")), rows.get(("lone.sh", "SH-VAL-11"))
    expect("the path from typed text to the defect is shown, through a call", use and [x.split(":", 1)[1] for x in use["path_from_outside"] or []] in (["ask", "take"], ["take"]), (use, sorted(rows)))
    expect("reachable first, unreachable later", use and lone and use["order"] < lone["order"], sorted(rows))
    expect("the same mistake in two places is one shared cause", any(g["kind"] == "repeated pattern" for g in r["groups"]), r["groups"])
    expect("the protocol, the other language and the script that starts this one are named", "modbus-tcp" in r["protocols"] and any("Python" in x["calls_into"] for x in r["other_languages"]) and r["started_by"].get("read.sh") == ["src/start.sh"], (r["protocols"], r["other_languages"], r["started_by"]))
    needs = {n["capability"] for x in r["fix_order"] for n in x["next_skills"]}
    expect("deeper testing and the second look are named", {"verification:independent", "orchestration:traceability"} <= needs, needs)
    here = project(d, "line_project")
    for n in os.listdir(SAMPLES):
        if os.path.isfile(os.path.join(SAMPLES, n)) and n != "README.md":
            shutil.copy(os.path.join(SAMPLES, n), here)
    code, text = tool("connect", here, "--out", os.path.join(d, "conn2"))
    with open(os.path.join(d, "conn2", "connections.json")) as fh:
        all_ = json.load(fh)["fix_order"]
    to = lambda what, *rule: any(n["capability"].startswith(what) for x in all_ for n in x["next_skills"] if x["finding"]["rule"].startswith(rule))
    expect("waits without an end, locks and logs that grow go on to a test under load and over time", to("operational-test:evaluation", "SH-ERR", "SH-FIL"))
    expect("intrusive testing goes to dynamic-testing", to("intrusive", "SH-") and all(n["skill"] == "dynamic-testing" for x in all_ for n in x["next_skills"] if n["capability"].startswith("intrusive")))
    expect("safety findings go to the skill for safety systems", to("logic-testing:safety-logic", "SH-SAF"), sorted({n["capability"] for x in all_ for n in x["next_skills"]}))
    expect("secrets and hidden code come first, quality comes last", all_[0]["tier"] == 1 and all_[-1]["tier"] >= 6, (all_[0], all_[-1]))
    with open(CATALOG) as fh:
        expect("the catalog lists this skill, so other skills can call it", any("defect-testing:shell" in s["capabilities"] for s in json.load(fh)["skills"]))
    code, text = tool("interfaces", here)
    expect("interfaces are listed with the checks that are not seen", all(x in text for x in ("command line", "operator input", "NOT SEEN", "plant value", "timer", "service", "container", "database")), text)


def anywhere(d):
    src = os.path.join(d, "station")
    write(src, {"main.sh": "#!/bin/sh\n# says hello\nset -eu\necho hello\n"})
    shutil.make_archive(os.path.join(d, "fw"), "zip", src)
    code, text = tool("intake", os.path.join(d, "fw.zip"), "--out", os.path.join(d, "work"))
    expect("an archive becomes a private work copy", code == 0 and os.path.exists(os.path.join(d, "work", "main.sh")) and os.path.isdir(os.path.join(d, "work", ".git")), text)

    def tar(files):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:gz") as t:
            for n, b in files.items():
                m = tarfile.TarInfo("./" + n)
                m.size = len(b)
                t.addfile(m, io.BytesIO(b))
        return raw.getvalue()
    parts = {"debian-binary": b"2.0\n", "control.tar.gz": tar({"postinst": b"#!/bin/sh\nchmod 777 /srv\n"}), "data.tar.gz": tar({"usr/bin/x": b"#!/bin/sh\n"})}
    ar = b"!<arch>\n" + b"".join(n.encode().ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"100644".ljust(8) + str(len(b)).encode().ljust(10) + b"`\n" + b + b"\n" * (len(b) % 2) for n, b in parts.items())
    write(d, {"x.deb": ar, "x.ipk": tar(parts)})
    for n in ("x.deb", "x.ipk"):
        code, text = tool("intake", os.path.join(d, n), "--out", os.path.join(d, n + "out"))
        expect(f"{n[1:]}: the install scripts of a package are taken out without running them", code == 0 and any(r == "SH-PRV-01" for _, _, r in found(os.path.join(d, n + "out"))), text)
    names = {intake.pasted(t) for t in ("#!/bin/sh\necho a\n", "param([int]$N)\n$N\n", "@echo off\necho %1\n", "#!/usr/bin/expect\nspawn ssh a\n", "for f in *; do echo $f; done\n", "Get-Item x | Remove-Item\n")}
    expect("pasted code gets the name that fits", names == {"pasted.sh", "pasted.ps1", "pasted.cmd", "pasted.exp"}, names)
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "intake.py"), "-", "--out", os.path.join(d, "pasted")], input="#!/bin/sh\necho a\n", capture_output=True, text=True)
    expect("pasted code works too", p.returncode == 0 and os.path.exists(os.path.join(d, "pasted", "pasted.sh")), p.stderr)
    expect("a project without anything to find is not an error", scan.scan(src)["findings"] == [], scan.scan(src)["findings"])


def training(d):
    """Tested findings of every kind of file become training records, also in an old encoding, and a found password stays out."""
    source = '#!/bin/bash\ngo() {\n    password=plant4711\n    eval "$1"     # Gr\u00f6\u00dfe\n    login "$password"\n}\ngo "$@"\n'
    names = ["a.sh", "b.bash", "c"]
    for n in names:
        os.makedirs(os.path.join(d, "code"), exist_ok=True)
        with open(os.path.join(d, "code", n), "wb") as fh:
            fh.write(source.encode("cp1252"))
    tested = [{"finding": f, "result": "confirmed"} for f in scan.scan(os.path.join(d, "code"))["findings"]]
    write(d, {"results.json": json.dumps({"results": tested})})
    out = os.path.join(d, "training.jsonl")
    code, text = run("PY", os.path.join(HERE, "..", "variants", "ml", "export_training.py"), "--results", os.path.join(d, "results.json"), "--code", os.path.join(d, "code"), "--out", out)
    rows = [json.loads(x) for x in open(out, encoding="utf-8")] if code == 0 else []
    expect("training data holds every kind of file that the scanner reads, also in an old encoding", {r["id"].split(":")[0] for r in rows} == set(names) and any("Gr\u00f6\u00dfe" in r["code"] for r in rows), text)
    expect("a found password does not get into the training data", any("secret removed" in r["code"] for r in rows) and not any("plant4711" in r["code"] for r in rows), rows[:2])


if __name__ == "__main__":
    want = sys.argv[1:]
    for part in (detection, reading, surface_check, proofs, fixes, connections, anywhere, training):
        if want and part.__name__ not in want:
            continue
        with tempfile.TemporaryDirectory() as folder:
            part(folder)
    count = collections.Counter(checks)
    print(f"{count[True]} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
