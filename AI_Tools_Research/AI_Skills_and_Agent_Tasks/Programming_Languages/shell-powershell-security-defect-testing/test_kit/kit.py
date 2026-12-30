#!/usr/bin/env python3
"""Test kit of the shell and PowerShell skill: what works on this computer, with its shells, PowerShell and system.

  python3 kit.py                          every step that this computer can do
  python3 kit.py --list                   the steps
  python3 kit.py shells                   one step
  python3 kit.py project --project FOLDER
  python3 kit.py windows-powershell --test-computer "Dana Lee, test PC 4"
  python3 kit.py github --answer github=pass --by "Dana Lee"

Nothing leaves this computer. The proof scripts are small, made for this test, and run in a temporary folder.
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts"), os.path.join(SKILL, "evals")]
from kit_runner import Manual, Skip, main, model_score, step     # noqa: E402

import engines          # noqa: E402
import proof_cases      # noqa: E402
import prove            # noqa: E402
import scan             # noqa: E402


def run(*cmd, cwd=None, seconds=3600):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, cwd=cwd, timeout=seconds, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def cases(a, names, programs=(None,)):
    """Run these proofs, each with its expected answer."""
    closed, why = engines.fence()
    if not closed and not a.test_computer:
        raise Skip(f"nothing was run, because {why}. On a computer that is there for tests, add --test-computer \"NAME, COMPUTER\"")
    good, said = True, []
    with tempfile.TemporaryDirectory() as d:
        root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
        for n, body in proof_cases.files().items():
            os.makedirs(os.path.dirname(os.path.join(root, n)), exist_ok=True)
            with open(os.path.join(root, n), "w", encoding="utf-8") as fh:
                fh.write(body)
        os.makedirs(kit)
        for name in names:
            spec, want = proof_cases.CASES[name][6:8]
            with open(os.path.join(kit, "p.py"), "w", encoding="utf-8") as fh:
                fh.write(proof_cases.proof(name))
            for program in programs:
                got = prove.run_proof(os.path.join(kit, "p.py"), proof_cases.finding(name), root, dict(spec, **({"program": program} if program else {})), a.test_computer)
                right = "not_reproduced" if program in proof_cases.TENS and name == "ash: a leading zero" else want
                good = good and got["result"] == right
                said.append(f"{name.split(': ', 1)[1]}: {got['result'].replace('_', ' ')} with {got['detail'].get('program', 'no program')}" + ("" if got["result"] == right else f", expected {right}. {'; '.join(got['errors'])}"))
    return good, "; ".join(said)


@step("reading", "the scanner finds the same defects here as on Linux")
def reading(a):
    import run_evals
    bad = []
    for name in sorted(n for n in os.listdir(run_evals.SAMPLES) if os.path.isfile(os.path.join(run_evals.SAMPLES, n)) and n != "README.md"):
        path = os.path.join(run_evals.SAMPLES, name)
        got = {(f["line"], f["rule"]) for f in scan.scan(path)["findings"]}
        bad += [f"{name}:{n} {r}" for n, r in sorted(run_evals.labels(path, name) ^ got)]
    return not bad, "; ".join(bad[:10])


@step("surface", "every command of the shells, PowerShell, Tcl and Expect on this computer is classified")
def surface(a):
    code, out = run("PY", os.path.join(SKILL, "scripts", "surface.py"), "--self-check")
    if code == 2:
        raise Skip("nothing was found to compare with: " + out)
    return code == 0, out


@step("fence", "a proof gets a private computer here, and nothing leaves it")
def fence(a):
    closed, why = engines.fence()
    if not closed:
        raise Skip(why)
    return cases(a, ["bash: nothing leaves the private computer", "bash: a value that falls into two names"])


@step("shells", "three proofs give the right result in every shell of this computer")
def shells(a):
    here = [p for p in engines.KNOWN if engines.where(p)] + [p for p in engines.extra() if not re.search(r"(?i)pwsh|powershell", p)]
    if not here:
        raise Skip("no shell was found: on Windows, use the steps for PowerShell and batch files")
    return cases(a, sorted(proof_cases.EVERY_SHELL), here)


@step("powershell", "proofs give the right result in every PowerShell 6 or 7 of this computer")
def powershell(a):
    here = [v for v, _ in engines.powershells() if int(v.split(".")[0]) >= 6]
    if not here:
        raise Skip("no PowerShell 6 or 7 was found. Name it in PROOF_PROGRAMS")
    return cases(a, sorted(proof_cases.EVERY_POWERSHELL), here)


@step("tcl", "proofs of Tcl and Expect run here")
def tcl(a):
    if not engines.where("tclsh") or not engines.where("expect"):
        raise Skip("tclsh or expect was not found")
    return cases(a, [n for n in proof_cases.CASES if n.startswith(("tcl:", "expect:"))])


@step("batch", "proofs of batch files run in Wine here")
def batch(a):
    if os.name == "nt" or not engines.wine():
        raise Skip("Wine was not found. On Windows, use the step windows-batch")
    return cases(a, [n for n in proof_cases.CASES if n.startswith("bat:")])


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    if not sys.platform.startswith("linux"):
        raise Skip("these tests need Linux. The other steps cover this system")
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"))
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("windows-powershell", "the same proofs give the same result in Windows PowerShell 5.1")
def windows_powershell(a):
    here = [v for v, _ in engines.powershells() if v.startswith("5.")]
    if not here:
        raise Manual("On a Windows test computer with Python 3.9 or later, run this step again with --test-computer. It uses the Windows PowerShell of that computer")
    return cases(a, [n for n in proof_cases.CASES if n.startswith("ps:")], here)


@step("windows-batch", "proofs of batch files give the same result in the cmd of Windows")
def windows_batch(a):
    if os.name != "nt":
        raise Manual("On a Windows test computer with Python 3.9 or later, run this step again with --test-computer. It uses the cmd of Windows there")
    return cases(a, [n for n in proof_cases.CASES if n.startswith("bat:")])


@step("endpoint", "an endpoint or task refuses what it must refuse")
def endpoint(a):
    raise Manual("On a Windows test computer or test domain, register the endpoint or task from the files of your project. Sign in as the user it is meant for. Try each command that must work, and each one that must be refused, such as another cmdlet, another path and Invoke-Expression. Answer pass when all are right")


@step("device", "the proofs run with the shell of your device")
def device(a):
    raise Manual("Name the BusyBox or shell file of your device, or a small start script for its emulator, in PROOF_PROGRAMS, and run the step shells. Without such a file, repeat one confirmed finding on a spare device with dynamic-testing, under a signed order. Never on a device in use")


@step("delete", "a delete with everything below is written down and not carried out")
def delete(a):
    raise Manual("On a Linux test computer that may be lost: make a folder with one script that deletes everything below a folder given as its argument. Write a proof whose attack gives no argument, returns whether t.calls(\"rm\") names a path at the top of the file system, and run prove.py. The result must be confirmed, the report must show the command, and nothing on the computer may be gone. Answer pass when all three are right")


@step("project", "the checks are right on real scripts of yours")
def project(a):
    if not a.project:
        raise Skip("give --project FOLDER with scripts of yours, and with the crontabs, units, tasks and pipelines that start them")
    found = scan.scan(a.project)
    rows = [f for f in found["findings"] if f["rule"].split("-")[1] in ("DEL", "CMD", "PRV", "ERR", "SVC", "SCD", "SAF", "PSC", "PSE", "PSR", "BAT")]
    shown = "; ".join(f"{f['rule']} {f['file']}:{f['line']}" for f in rows[:15])
    raise Manual(f"{len(rows)} findings, {len(found['not_scanned'])} files not fully read: {shown}. Read each one, and look for the same mistakes elsewhere in the scripts. Answer pass when they are right and nothing was missed; write down every other case, because it becomes a new sample")


@step("github", "a real pull request opens in a private repository")
def github(a):
    raise Manual("In a private test repository, follow steps 5 to 7 of SKILL.md with fix_pr.py open --send. Check the text, the reviewer and that nothing merged by itself")


@step("model", "your chat or multimodal model finds the labeled defects")
def model(a):
    return model_score(a, os.path.join(SKILL, "variants", "ml", "samples.jsonl"))


if __name__ == "__main__":
    sys.exit(main("shell-powershell-security-defect-testing", __doc__, (("--test-computer", "NAME, COMPUTER: a person says that this computer is there for tests and may be changed"), ("--project", "folder with your own scripts"), ("--answers", "answers of a model, one JSON object per line"))))
