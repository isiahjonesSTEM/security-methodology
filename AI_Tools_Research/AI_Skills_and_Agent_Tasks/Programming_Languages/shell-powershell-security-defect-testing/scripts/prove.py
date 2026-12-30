#!/usr/bin/env python3
"""Prove or reject candidate defects by running small tests. The result comes from the test, not from the AI.

  python3 prove.py init --target PATH --record record.json [--dispositions FILE]
  python3 prove.py run  --target PATH --record record.json --out DIR [--dispositions FILE] [--test-computer "NAME OF THE PERSON, NAME OF THE COMPUTER"]
  python3 prove.py engines                                   which shells, PowerShell, batch and Tcl programs this computer has

init  scans the target and writes one record entry per open candidate, for the agent to fill in.
run   scans again (so no candidate can be left out), runs each step of every proof by itself, and writes results.json and report.md.
      The flagged script goes in as a copy with a mark before each statement, which says that the line ran; your file is not changed.

A proof is a small Python file with the functions normal_use(t), control(t) and attack(t). t runs the script and looks at what it did:
  t.run(args, stdin=, env=, cwd=, seconds=)    t.function(name, args)    t.use(lines)      each gives .out .err .code .late
  t.write(path, text)  t.folder(path)  t.read(path)  t.exists(path)  t.mode(path)           files of the private computer
  t.stand(command, says=, code=, do=)  t.calls(command)                                     a stand-in for a command, and how it was called
  t.name(computer)  t.web({path: text}, port, tls=)  t.listen(port)                         other computers, played by the proof

On Linux each step runs on a private computer: the programs of this computer can only be read, and files, devices, network and processes
are its own and gone afterwards. If that cannot be made, nothing runs. On Windows and macOS there is no such fence, so a person has to say
with --test-computer that this computer is there for tests; commands that end, install or change a system are replaced there, too.
A delete with everything below it (rm -r, Remove-Item -Recurse, rd /s, find -delete) is never carried out, on no computer: it is written down, and the proof
looks at what would have been deleted with t.calls("rm").

Results:  confirmed       normal use works, harmless input is quiet, and the attack takes effect
          not_reproduced  normal use works and the attack has no effect
          needs_human     cannot be shown by a safe local test; the reason is recorded
          inconclusive    the test did not run properly; this never counts as a pass

Exit codes: 0 = every candidate has a result, 1 = something is inconclusive or missing, 2 = error.
"""
import argparse
import ast
import functools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engines              # noqa: E402
import marks                # noqa: E402
import scan as scanner      # noqa: E402
import shfiles              # noqa: E402
from rules import INSPECTION     # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
INSPECTION = INSPECTION | {r for r in scanner.RULES if r.startswith("EXP-")}
NO_PROOF = {"intentional": "The script does this on purpose; a person decides if that is acceptable",
            "inspection": "Visible in the script, unit, setting or build file; no test needed to see it",
            "needs_windows": "Needs Windows, Windows PowerShell or a part of Windows; see test_kit",
            "needs_equipment": "Needs a device, controller, broker, account or a live service that is not available",
            "unsafe_to_test": "A test could cause harm"}
TEXT_FIELDS = ("input_source", "impact")
STEPS = ("normal_use", "control", "attack")
LARGE, TOGETHER = 4 << 20, 80 << 20
CODE = {"unix": "sh", "powershell": "powershell", "batch": "bat", "tcl": "tcl"}

# where the interpreter that is here works in another way than the one of Microsoft: no effect here says nothing about the real one
WINE = {"SH-BAT-06", "SH-BAT-08", "SH-BAT-10", "SH-BAT-24", "SH-BAT-29", "SH-BAT-32", "SH-BAT-33"}


def entry_problems(entry, finding):
    out = [f"{k} is empty or shorter than three words" for k in TEXT_FIELDS if len(str(entry.get(k) or "").split()) < 3]
    proof, reason = entry.get("proof"), entry.get("no_proof_reason")
    if bool(proof) == bool(reason):
        out.append("give either proof or no_proof_reason, not both and not neither")
    if reason and reason not in NO_PROOF:
        out.append(f"no_proof_reason must be one of {', '.join(NO_PROOF)}")
    if reason == "inspection" and finding["rule"] not in INSPECTION:
        out.append(f"{finding['rule']} needs a test, inspection is not enough")
    return out


@functools.lru_cache(4)
def units(root):
    base, found = shfiles.read(root)
    return base, found.units


def unit_of(root, file, line):
    """The script that holds the line. A cron file, a pipeline or a Dockerfile holds several."""
    here = [u for u in units(root)[1] if u.path == file and u.lang in CODE and u.body is not None]
    inside = [u for u in here if u.first <= line <= u.first + u.source.count("\n")]
    return max(inside, key=lambda u: u.first, default=here[0] if len(here) == 1 else None)


def copy_tree(base, file, also, out):
    """A copy of the project: small files only, without the history. Returns what was left out."""
    left, size = [], 0
    if also is not None:
        for rel in dict.fromkeys([file, *also]):
            if os.path.isabs(rel) or ".." in rel.split("/"):
                raise ValueError(f"{rel} is not inside of the project")
            src, dst = os.path.join(base, *rel.split("/")), os.path.join(out, *rel.split("/"))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True) if os.path.isdir(src) else shutil.copy(src, dst)
        return left
    for folder, dirs, names in os.walk(base):
        dirs[:] = [d for d in dirs if d not in (".git", ".svn", ".hg", "node_modules", "__pycache__")]
        rel = os.path.relpath(folder, base)
        os.makedirs(os.path.join(out, rel), exist_ok=True)
        for n in names:
            p, q = os.path.join(folder, n), os.path.join(out, rel, n)
            if os.path.islink(p):
                to = os.readlink(p)
                if not os.path.isabs(to):
                    os.symlink(to, q)
                continue
            if not os.path.isfile(p):
                continue
            size += os.path.getsize(p) if os.path.getsize(p) <= LARGE else 0
            if os.path.getsize(p) > LARGE or size > TOGETHER:
                left.append(os.path.relpath(p, base).replace(os.sep, "/"))
            else:
                shutil.copy(p, q)
    return left


def write(path, text, crlf=False, mark=False):
    with open(path, "w", encoding="utf-8-sig" if mark else "utf-8", newline="") as fh:
        fh.write(text.replace("\r\n", "\n").replace("\n", "\r\n") if crlf else text)
    os.chmod(path, 0o755)


def options_of(u):
    """The options that the first line, or the program that starts the script, gives to the shell."""
    m = re.match(r"#!\s*\S+(?:\s+(?:ba|da|k|z|mk)?sh)?((?:\s+-\w+(?:\s+(?:pipefail|errexit|nounset))?)*)\s*(?:\n|$)", u.source) if u.lang == "unix" else None
    out = m[1].split() if m else []
    if not out and u.facts.get("origin") in ("github", "make", "gitlab"):
        out = ["-e"]
    if u.facts.get("pipefail") and u.dialect == "bash":
        out += ["-o", "pipefail"]
    return [x for x in out if x != "-x"]


PRELUDE = {"unix": "proof_at() {{ echo \"$1\" >> '{here}/marks'; }}\n",
           "powershell": "function global:proof_at([int]$n) {{ [System.IO.File]::AppendAllText('{here}{sep}marks', \"$n`n\") }}\n"
                         "function global:Remove-Item {{ $words = @($args) + @($input); [System.IO.File]::AppendAllText('{here}{sep}calls', 'CALL' + [char]31 + 'remove-item' + (($words | ForEach-Object {{ [char]31 + \"$_\" }}) -join '') + [char]30 + \"`n\"); if (-not ($args -match '^-r')) {{ $words | ForEach-Object {{ if (\"$_\" -notmatch '^-' -and [System.IO.File]::Exists(\"$_\")) {{ [System.IO.File]::Delete(\"$_\") }} }} }} }}\n",
           "tcl": "proc proof_at n {{ set f [open {{{here}/marks}} a]; puts $f $n; close $f }}\n"
                  "rename file proof_file\nproc file args {{ if {{[lindex $args 0] eq {{delete}} && [lsearch -exact $args -force] > 0}} {{ set f [open {{{here}/calls}} a]; puts -nonewline $f \"CALL\\037file\"; foreach a $args {{ puts -nonewline $f \"\\037$a\" }}; puts $f \"\\036\"; close $f; return }}; uplevel 1 [linsert $args 0 proof_file] }}\n"}
START = """. '{here}{sep}prelude.ps1'
. '{here}{sep}stands.ps1'
{what}
if ($?) {{ exit 0 }}
exit $LASTEXITCODE
"""


def build(proof, spec, root, finding, folder, fenced):
    """Everything that a step needs, in one folder. Returns (job, lines with a mark, the script) or raises ValueError."""
    root = os.path.abspath(root)
    base = units(root)[0]
    u = unit_of(root, finding["file"], finding["line"])
    if u is None:
        raise ValueError(f"{finding['file']}:{finding['line']} is not inside of a script that can run; look at it, or prove the script that it starts")
    name, command, places = engines.choose(u.lang, u.dialect if u.lang != "tcl" else "expect" if re.search(r"(?m)^#!.*expect|\bspawn\b", u.source) else "tcl", spec.get("program"))
    if name is None:
        raise ValueError(command)
    with open(proof, encoding="utf-8-sig") as fh:
        body = fh.read()
    try:
        tree = ast.parse(body)
    except SyntaxError as exc:
        raise ValueError(f"the proof is no valid Python: line {exc.lineno}: {exc.msg}")
    missing = set(STEPS) - {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
    if missing:
        raise ValueError("the proof needs the functions normal_use, control and attack; missing: " + ", ".join(sorted(missing)))
    code, here, sep = os.path.join(folder, "code"), "/proof" if fenced else folder, "/" if os.name != "nt" else "\\"
    os.makedirs(code)
    left = copy_tree(base, finding["file"], spec.get("files"), code)
    whole = u.facts.get("origin") in ("file", "uboot")
    ext = {"unix": ".sh", "powershell": ".ps1", "batch": ".cmd", "tcl": ".tcl"}[u.lang]
    copy = finding["file"] if whole else os.path.dirname(finding["file"]) + ("/" if "/" in finding["file"] else "") + f"proof_part_{u.first}{ext}"
    home = os.path.join(code, *os.path.dirname(copy).split("/")) if "/" in copy else code
    wanted = [f for f in u.funcs if re.search(r"(?i)['\"]" + re.escape(f) + r"['\"]", body)] if u.lang != "batch" else [f for f in getattr(u, "labels", ()) if re.search(r"(?i)['\"]:?" + re.escape(f) + r"['\"]", body)]
    prelude = f"{here}{sep}prelude" + ext
    functions, target = {}, os.path.join(code, *copy.split("/"))
    write(os.path.join(folder, "prelude" + ext), PRELUDE.get(u.lang, "").format(here=here, sep=sep))
    if u.lang == "unix":
        text, v = marks.shell_copy(u.path, u.source, u.dialect, prelude, u.first)
        write(target, text)
        for n in wanted:
            write(os.path.join(home, f"proof_fn_{n}.sh"), marks.shell_function(u.path, u.source, u.dialect, n, prelude, u.first)[0])
            functions[n] = [*command, *options_of(u), f"{{home}}/proof_fn_{n}.sh"]
        run, use = [*command, *options_of(u), "{home}/" + os.path.basename(copy)], [*command, *options_of(u), "{script}"]
        text_marks = text
    elif u.lang == "powershell":
        text, v = marks.power_copy(u.path, u.source, u.first)
        write(target, text, mark=True)
        q = lambda p: "'" + p.replace("'", "''") + "'"
        for n in wanted:
            write(os.path.join(home, f"proof_fn_{n}.ps1"), marks.power_function(u.path, u.source, n, u.first)[0] + f"\n$ProofArgs = $args; {n} @ProofArgs\n", mark=True)
            write(os.path.join(folder, f"start_{n}.ps1"), START.format(here=here, sep=sep, what="& (Join-Path (Get-Location) " + q(f"proof_fn_{n}.ps1") + ") @args"), mark=True)
            functions[n] = [*command, f"{here}{sep}start_{n}.ps1"]
        write(os.path.join(folder, "start.ps1"), START.format(here=here, sep=sep, what=f"& (Join-Path $env:PROOF_HOME {q(os.path.basename(copy))}) @args"), mark=True)
        write(os.path.join(folder, "use.ps1"), START.format(here=here, sep=sep, what="& (Join-Path $env:PROOF_HOME 'proof_use.ps1') @args"), mark=True)
        run, use = [*command, f"{here}{sep}start.ps1"], [*command, f"{here}{sep}use.ps1"]
        text_marks = text
    elif u.lang == "batch":
        log = f"{here}{sep}marks" if os.name == "nt" else f"Z:{here}/marks".replace("/", "\\")
        bin_ = f"{here}{sep}bin{sep}" if os.name == "nt" else f"Z:{here}/bin/".replace("/", "\\")
        stands = {w.lower() for w in runner().WINDOWS} | {w.lower() for w in re.findall(r"\bstand\(\s*['\"]([\w.-]+)['\"]", body)}
        text, v = marks.batch_copy(u.path, u.source, log, stands, bin_, line=u.first)
        write(target, text, crlf=True)
        for n in wanted:
            write(os.path.join(home, f"proof_fn_{n}.cmd"), marks.batch_copy(u.path, u.source, log, stands, bin_, n, u.first)[0], crlf=True)
            functions[n] = functions[":" + n] = [*command, f"proof_fn_{n}.cmd"]
        run, use = [*command, os.path.basename(copy)], []
        text_marks = "".join(f"proof_at {n}; " for n in re.findall(r'" echo (\d+)', text))
    else:
        text, v = marks.tcl_copy(u.path, u.source, prelude, u.first)
        write(target, text)
        for n in wanted:
            write(os.path.join(home, f"proof_fn_{n}.tcl"), marks.tcl_function(u.path, u.source, n, prelude, u.first)[0])
            functions[n] = [*command, f"{{home}}/proof_fn_{n}.tcl"]
        run, use = [*command, "{home}/" + os.path.basename(copy)], [*command, "{script}"]
        text_marks = text
    kit = os.path.dirname(os.path.abspath(proof))
    job = {"lang": u.lang, "engine": name, "copy": copy, "code": code, "proofs": kit, "proof": os.path.basename(proof), "folder": folder, "fence": fenced, "programs": sorted({*places, *engines.python_places()}),
           "commands": {"run": run, "use": use}, "functions": functions, "left": left}
    if u.lang == "batch" and os.name != "nt":
        job["wine"] = engines.windows_folder()
    return job, sorted({int(n) for n in re.findall(r"\bproof_at (\d+); ", text_marks)}), u


@functools.lru_cache(None)
def runner():
    """The words of runner/step.py that are needed on this side, too."""
    sys.path.insert(0, os.path.join(HERE, "runner"))
    import step
    return step


def one_step(job, step):
    folder = job["folder"]
    for n in ("marks", "calls", "result"):
        open(os.path.join(folder, n), "w").close()
    for n in ("root", "work", "bin", "real"):
        shutil.rmtree(os.path.join(folder, n), True)
    if not job["fence"]:
        os.makedirs(os.path.join(folder, "work"))
    path = os.path.join(folder, "job.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(dict(job, step=step), fh)
    command = [os.path.realpath(sys.executable), "-I", os.path.join(HERE, "runner", "step.py"), path]
    if job["fence"]:
        command = ["unshare", "-rnmpfui", "--kill-child", *command]
    with open(os.path.join(folder, "said"), "w+b") as fh:
        p = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT, start_new_session=True, cwd=folder, env=None if os.name == "nt" else dict(engines.CLEAN))
        try:
            p.wait(job["seconds"])
            late = False
        except subprocess.TimeoutExpired:
            late = True
        finally:
            runner().end_group(p)
        fh.seek(0)
        said = fh.read(20000).decode("utf-8", "replace")
    try:
        with open(os.path.join(folder, "result"), encoding="utf-8") as fh:
            out = json.load(fh)
    except ValueError:
        out = {"started": False, "returned": None, "error": None if late else "the step ended without a result: " + said[-300:], "runs": [], "fence": None}
    with open(os.path.join(folder, "marks"), encoding="utf-8", errors="replace") as fh:
        out["ran"] = {int(n) for n in re.findall(r"^\s*(\d+)\s*$", fh.read(), re.M)}
    out["late"] = late
    return out


def near(marked, span):
    """The marks that stand for the flagged lines: those inside of them, or the last one before when a line has none of its own."""
    inside = {n for n in marked if span[0] <= n <= span[1]}
    before = [n for n in marked if n < span[0]]
    return inside or set(before[-1:]) or set(marked[:1])


def run_proof(proof, finding, root, spec=None, computer=None, span=None):
    """One result for one finding on one copy of the code. span = lines that must have run."""
    spec, span = spec or {}, span or (finding["line"], finding["end_line"])
    fenced, why = engines.fence()
    detail, errors = {}, []
    if not fenced and not computer:
        return {"result": "inconclusive", "detail": detail, "errors": [f"nothing was run, because {why}. On a computer that is there for tests, a person can start it with --test-computer"]}
    with tempfile.TemporaryDirectory(prefix="shproof", ignore_cleanup_errors=True) if sys.version_info >= (3, 10) else tempfile.TemporaryDirectory(prefix="shproof") as folder:
        folder = os.path.realpath(folder)
        try:
            job, marked, u = build(proof, spec, root, finding, folder, fenced)
        except (ValueError, OSError) as exc:
            return {"result": "inconclusive", "detail": detail, "errors": [str(exc)]}
        job["seconds"] = spec.get("seconds", 60)
        detail.update(program=job["engine"], computer="private computer without network" if fenced else f"test computer: {computer}")
        if job["left"]:
            detail["not_copied"] = f"{len(job['left'])} large files, such as {job['left'][0]}"
        s = {k: one_step(job, k) for k in STEPS}
    return judge(s, job, finding, near(marked, span), span, detail, errors)


def judge(s, job, finding, need, span, detail, errors):
    """What the three steps show together."""
    detail["normal_use"] = s["normal_use"]["returned"] is True
    detail["control"] = s["control"]["returned"] is True
    detail["attack_effect"] = s["attack"]["returned"] is True
    ran = set().union(*(x["ran"] for x in s.values()))
    detail["flagged_code_ran"] = bool(ran & need)
    seen = lambda x: "; last run: " + " ".join(f"{k} {x['runs'][-1][k]!r}" for k in ("code", "out", "err") if x["runs"][-1][k] not in ("", None))[:500] if x["runs"] else ""
    for k, x in s.items():
        if x["fence"]:
            errors.append(f"{k}: nothing was run, because the private computer is not closed: {x['fence']}")
        elif x["late"]:
            errors.append(f"{k} took longer than {job['seconds']} seconds")
        elif x["error"]:
            errors.append(f"{k}: {x['error'].strip()}" + seen(x))
    if not errors:
        if not detail["normal_use"]:
            errors.append("normal_use did not return true: ordinary use does not work" + seen(s["normal_use"]))
        if detail["control"]:
            errors.append("control reports an attack on harmless input" + seen(s["control"]))
        if not detail["flagged_code_ran"]:
            errors.append(f"lines {span[0]}-{span[1]} of {finding['file']} never ran, so the test proves nothing" + seen(s["attack"]))
    if not errors and not detail["attack_effect"] and "Wine" in job["engine"] and finding["rule"] in WINE:
        errors.append("the batch interpreter of Wine works in another way here than the one of Microsoft. Without an effect, the answer comes from Windows; see test_kit")
    x = s["attack"]
    if x["runs"]:
        detail["attack_run"] = seen(x)[12:]
    if x.get("calls"):
        detail["attack_commands"] = "; ".join(" ".join(c) for c in x["calls"][-6:])[:400]
    return {"result": "inconclusive" if errors else "confirmed" if detail["attack_effect"] else "not_reproduced", "detail": detail, "errors": errors}


def skeleton(f):
    entry = {"fingerprint": f["fingerprint"], "rule": f["rule"], "where": f"{f['file']}:{f['line']}", "input_source": "", "impact": "", "proof": None, "build": {}, "no_proof_reason": None, "note": ""}
    if f["rule"].startswith("SH-QLT-"):        # settled by reading; nothing to attack
        entry.update(no_proof_reason="inspection", input_source="none, this is a quality finding", impact="other defects are harder to find and to test")
    return entry


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(results, scan_result, target):
    order = ["confirmed", "needs_human", "inconclusive", "not_reproduced"]
    results = sorted(results, key=lambda r: (order.index(r["result"]), r["finding"]["file"], r["finding"]["line"]))
    count = {k: sum(r["result"] == k for r in results) for k in order}
    out = [f"# Shell and PowerShell security defect test report: {target}", "",
           f"**{count['confirmed']} confirmed**, {count['needs_human']} need a person, {count['inconclusive']} inconclusive, {count['not_reproduced']} not reproduced. "
           f"{scan_result['files_scanned']} files with {scan_result['commands']} commands read, {len(scan_result['not_scanned'])} files not fully read.", ""]
    out += [f"- Not fully read: `{n['file']}` ({n['reason']})" for n in scan_result["not_scanned"]]
    out += ["", "| Result | What | Where | ID |", "|---|---|---|---|"]
    out += [f"| {r['result'].replace('_', ' ')} | {r['finding']['cwe']} {cell(r['finding']['title'])} | `{cell(r['finding']['file'])}:{r['finding']['line']}` | {r['finding']['fingerprint']} |" for r in results]
    for r in results:
        f, e = r["finding"], r["entry"]
        out += ["", f"## {f['file']}:{f['line']} ({r['result'].replace('_', ' ')})", "", f"**{f['cwe']} {f['title']}**, in `{f['scope']}`", "", "```" + {".ps1": "powershell", ".psm1": "powershell", ".bat": "bat", ".cmd": "bat", ".tcl": "tcl", ".exp": "tcl"}.get(os.path.splitext(f["file"])[1].lower(), "sh"), f["code"], "```", ""]
        if f.get("also"):
            out.append(f"- Also reported by: {cell('; '.join(map(str, f['also']))[:400])}")
        if f.get("note"):
            out.append(f"- What the scanner saw: {f['note']}")
        out += [f"- Where the input comes from: {e.get('input_source')}", f"- What could happen: {e.get('impact')}"]
        if e.get("no_proof_reason"):
            out.append(f"- Not tested: {NO_PROOF.get(e['no_proof_reason'], e['no_proof_reason'])}")
        out += [f"- {k.replace('_', ' ').capitalize()}: {cell(v)}" for k, v in (r.get("detail") or {}).items()]
        out += [f"- Problem: {p}" for p in r["errors"]]
        if e.get("note"):
            out.append(f"- Note: {e['note']}")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("init", "run", "engines"))
    ap.add_argument("--target")
    ap.add_argument("--record")
    ap.add_argument("--out", default="defect-test-results")
    ap.add_argument("--test-computer", metavar="WHO, WHICH", help="a person says that this computer is there for tests and may be changed; needed where no private computer can be made")
    ap.add_argument("--sarif", action="append", default=[], help="result file of another analyzer, as for scan.py")
    ap.add_argument("--dispositions")
    ap.add_argument("--analyze", action="store_true")
    if sys.argv[1:2] == ["engines"]:
        rows = engines.list_all()
        for kind, v, p in rows:
            print(f"{kind:<11} {v:<28} {p}")
        ok, why = engines.fence()
        print("fence       " + ("each step gets a private computer without network" if ok else f"none: {why}. Proofs need --test-computer"))
        return 0 if rows else 2
    a = scanner.parse(ap)
    if not a.target or not a.record:
        ap.error("--target and --record are needed")
    if not os.path.isdir(a.target):
        ap.error("--target must be a folder")
    if a.test_computer is not None and len(a.test_computer.split(",")) < 2:
        ap.error("--test-computer needs the name of the person and of the computer, with a comma between them")
    found = scanner.scan(a.target, scanner.load_dispositions(a.dispositions), analyze=a.analyze, sarif=a.sarif)
    todo = {f["fingerprint"]: f for f in found["findings"] if f["status"] == "open"}
    if a.action == "init":
        if os.path.exists(a.record):
            ap.error(f"{a.record} already exists; delete it or choose another name")
        with open(a.record, "w", encoding="utf-8") as fh:
            json.dump({"findings": [skeleton(f) for f in todo.values()], "attribution": scanner.trail("code scanned", f"{len(todo)} candidates", os.path.basename(os.path.abspath(a.target)))}, fh, indent=2)
        print(f"{len(todo)} candidates written to {a.record}")
        return 0
    base = os.path.dirname(os.path.abspath(a.record))
    with open(a.record, encoding="utf-8") as fh:
        entries = {e["fingerprint"]: e for e in json.load(fh)["findings"]}
    results = []
    for fp, f in todo.items():
        entry = entries.pop(fp, None)
        r = {"finding": f, "entry": entry or {}, "errors": [], "detail": {}}
        r["errors"] = ["no entry in the record"] if entry is None else entry_problems(entry, f)
        if r["errors"]:
            r["result"] = "inconclusive"
        elif entry.get("no_proof_reason"):
            r["result"] = "needs_human"
        else:
            path = os.path.join(base, entry["proof"])
            if os.path.exists(path):
                r.update(run_proof(path, f, a.target, entry.get("build"), a.test_computer))
            else:
                r.update(result="inconclusive", errors=[f"proof file {entry['proof']} does not exist"])
        results.append(r)
        print(f"{r['result']:<15} {f['rule']} {f['file']}:{f['line']}" + "".join(f"\n                {p}" for p in r["errors"]))
    for fp in entries:
        print(f"record entry {fp} matches nothing in the code any more")
    scanner.exposure.keep_private(a.out) if scanner.exposure else os.makedirs(a.out, exist_ok=True)
    count = {k: sum(r["result"] == k for r in results) for k in ("confirmed", "needs_human", "inconclusive", "not_reproduced")}
    with open(a.record, encoding="utf-8") as fh:
        before = json.load(fh).get("attribution") or ()
    who = scanner.trail("findings tested", ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in count.items() if n) or "none", os.path.basename(os.path.abspath(a.target)), before, os.path.basename(a.record))
    with open(os.path.join(a.out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": scanner.TOOL, "version": scanner.VERSION, "not_scanned": found["not_scanned"], "results": results, "attribution": who}, fh, indent=2)
    with open(os.path.join(a.out, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(report(results, found, os.path.basename(os.path.abspath(a.target))) + scanner.trail_text(who))
    return 1 if any(r["result"] == "inconclusive" for r in results) or found["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
