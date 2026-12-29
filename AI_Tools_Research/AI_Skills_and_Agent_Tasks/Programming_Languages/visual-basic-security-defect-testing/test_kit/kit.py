#!/usr/bin/env python3
"""Test kit of the Visual Basic skill: what works on this computer, with this Office, Windows and .NET.

  python3 kit.py                          every step that this computer can do
  python3 kit.py --list                   the steps
  python3 kit.py vba                      one step
  python3 kit.py product --project FOLDER
  python3 kit.py github --answer github=pass --by "Dana Lee"

Nothing leaves this computer. The proof programs are small, made for this test, and run in a temporary folder.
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


def run(*cmd, cwd=None, seconds=1800):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, cwd=cwd, timeout=seconds, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def cases(a, *names):
    """Run these proofs, each with its expected answer."""
    good, said = True, []
    with tempfile.TemporaryDirectory() as d:
        root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
        for base, files in ((root, proof_cases.files()), (kit, proof_cases.STUBS)):
            for n, body in files.items():
                os.makedirs(os.path.dirname(os.path.join(base, n)), exist_ok=True)
                with open(os.path.join(base, n), "w", encoding="utf-8") as fh:
                    fh.write(body)
        for name in names:
            file, rule, mark, _, _, _, _, spec, want, text = proof_cases.CASES[name]
            u = next(u for u in engines.units(root) if u.path.endswith("/" + file))
            source = u.source if mark in u.source else "\n".join(u.lines)
            line = source[:source.index(mark)].count("\n") + 1
            p = next((p for p in u.procs if p.line <= line <= p.end), None)
            written, body = proof_cases.proof(name)
            with open(os.path.join(kit, written), "w", encoding="utf-8") as fh:
                fh.write(body)
            got = prove.run_proof(os.path.join(kit, written), {"rule": "VB-" + rule, "file": u.path, "line": line, "end_line": line, "scope_lines": [p.line, p.end] if p else None}, root, a.dotnet, spec=spec)
            ok = got["result"] == want and text in str(got)
            good = good and ok
            said.append(f"{name.split(': ', 1)[1]}: {got['result'].replace('_', ' ')} with {got['detail'].get('engine', 'no engine')}" + ("" if ok else f", expected {want}. {'; '.join(got['errors'])}"))
    return good, "; ".join(said)


@step("reading", "the scanner finds the same defects here as on Linux")
def reading(a):
    folder, bad = os.path.join(SKILL, "evals", "samples"), []
    for name in sorted(n for n in os.listdir(folder) if n.endswith((".bas", ".cls", ".frm", ".vb", ".vbs", ".asp", ".hta"))):
        path, want = os.path.join(folder, name), set()
        with open(path, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                m = re.search(r"EXPECT(-NEXT)? (VB-.*)", line)
                want |= {(n + bool(m[1]), r) for r in re.findall(r"VB-[A-Z]{3}-\d\d", m[2])} if m else set()
        got = {(f["line"], f["rule"]) for f in scan.scan(path)["findings"]}
        bad += [f"{name}:{n} {r}" for n, r in sorted(want ^ got)]
    return not bad, "; ".join(bad[:10])


@step("surface", "every word of the language and of the runtime library on this computer is classified")
def surface(a):
    code, out = run("PY", os.path.join(SKILL, "scripts", "surface.py"), "--self-check")
    if code == 2:
        raise Skip("no .NET SDK was found, so only the words of the reader were compared: " + out)
    return code == 0, out


@step("net", "proofs of Visual Basic .NET compile, run and catch a missing value, a hidden error, a deadlock and an early end here")
def net(a):
    if not prove.versions() or not prove.sdk.compilers():
        raise Skip("no .NET SDK was found")
    return cases(a, "net: a missing value that is used", "net: a fault that nobody hears", "net: two threads that wait for each other", "net: a word that ends the whole program", "net: correct code")


@step("vba", "proofs of VBA and Visual Basic 6 code run in LibreOffice here")
def vba(a):
    if not engines.version("office"):
        raise Skip("LibreOffice was not found")
    return cases(a, "vba: a number that does not fit", "vba: an object that is not there", "vba: text that becomes a command", "vba: a loop that never ends", "vba: a valve that stays open after an error", "vba: the corrected line")


@step("script", "proofs of VBScript and classic ASP run in the script host here")
def script(a):
    if not engines.version("script"):
        raise Skip("no script host was found: this step needs Windows with VBScript, or Wine")
    return cases(a, "vbs: a number that does not fit", "vbs: a fault that nobody hears", "vbs: text that becomes a command", "vbs: a script that ends too early", "asp: text that becomes part of the page", "vbs: correct code")


@step("guard", "a proof that would leave this computer is stopped")
def guard(a):
    if not prove.versions() or not prove.sdk.compilers():
        raise Skip("no .NET SDK was found")
    return cases(a, "net: a server on this machine may be used", "net: a connection that leaves this machine", "vba: a Windows call that the proof does not answer", *(["vbs: a part that the proof does not answer"] if engines.version("script") else []))


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    if os.name == "nt":
        raise Skip("these tests use shell commands of Linux and macOS. The other steps cover this system")
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"))
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("office", "the same proofs give the same result in Microsoft Office")
def real_office(a):
    """Writes modules that a person imports. The language of Microsoft calculates with Integer, rounds and compares in its own way."""
    folder = os.path.abspath(os.path.join(a.out if getattr(a, "out", None) else "kit-results", "office"))
    want = {}
    with tempfile.TemporaryDirectory() as d:
        for n, body in proof_cases.files().items():
            if n.startswith("vba/"):
                os.makedirs(os.path.dirname(os.path.join(d, n)), exist_ok=True)
                with open(os.path.join(d, n), "w", encoding="utf-8") as fh:
                    fh.write(body)
        for number, (name, normal) in enumerate((("vba: a calculation that this engine does differently", "Integer"), ("vba: an object that is not there", "Nothing"), ("vba: rounding to the even number", "Rounding"), ("vba: text that becomes a command", "Command")), 1):
            u = next(u for u in engines.units(d) if u.path == "vba/Pump.bas")
            line = u.source[:u.source.index(proof_cases.CASES[name][2])].count("\n") + 1
            here = os.path.join(folder, f"{number} {normal}")
            os.makedirs(here, exist_ok=True)
            for file, text in engines.for_import(d, u.path, line, proof_cases.proof(name)[1], []).items():
                with open(os.path.join(here, file), "wb") as fh:
                    fh.write(engines.windows_text(text))
            want[f"{number} {normal}"] = line
    raise Manual(f"In {folder} are {len(want)} folders. On a test computer with Office: open an empty workbook, press Alt+F11, import all files of one folder, and run ProofNormalUse, ProofControl and ProofAttack. "
                 "The files proof-NormalUse.txt and proof-Control.txt in the folder of temporary files must end with 'returned true' and 'returned false'. In proof-Attack.txt, folder 1 must end with error 6, folder 2 with error 91, and folders 3 and 4 with 'returned true'. Answer pass when all are right")


@step("vb6", "the same proof gives the same result in Visual Basic 6")
def vb6(a):
    raise Manual("On a test computer with Visual Basic 6, do the step `office` with an empty Standard EXE project instead of a workbook, and compare. Then compile one program of yours with all checks on, and read it with scan.py")


@step("windows-script", "proofs of VBScript give the same result in the script host of Microsoft")
def windows_script(a):
    if os.name != "nt" or not engines.version("script"):
        raise Manual("On a Windows test computer with VBScript and Python, run this step again. It uses the script host of Windows there")
    return cases(a, "vbs: a number that does not fit", "vbs: the part outside of procedures", "vbs: a fault that nobody hears", "vbs: text that becomes a command", "vbs: a script that ends too early", "asp: text that becomes a query", "vbs: correct code")


@step("product", "the checks are right on a real macro, screen project or script of yours")
def product(a):
    if not a.project:
        raise Skip("give --project FOLDER with a workbook, screen project, script or program of yours")
    found = scan.scan(a.project)
    rows = [f for f in found["findings"] if f["rule"].split("-")[1] in ("SCD", "PRT", "SAF", "OFF", "XLS", "GUI", "EVT", "ERR", "WEB", "WSH")]
    shown = "; ".join(f"{f['rule']} {f['file']}:{f['line']}" for f in rows[:15])
    raise Manual(f"{len(rows)} findings, {len(found['not_scanned'])} files not fully read: {shown}. Read each one, and look for the same mistakes elsewhere in the code. Answer pass when they are right and nothing was missed; write down every other case, because it becomes a new sample")


@step("access", "modules of an Access database are read after an export")
def access(a):
    raise Manual("On a test computer with Access, open a copy of a database and export its modules, forms and reports as text, for example with Application.SaveAsText from the Immediate window. Scan the folder with scan.py and compare the list of modules")


@step("hmi", "a proof that used stand-ins for tags gives the same result in the simulation of the real product")
def hmi(a):
    raise Manual("Pick one confirmed finding from WinCC, iFIX, FactoryTalk View, CIMPLICITY or your product. In its simulation or on a test system that controls nothing, never on a system in use, run normal use and control, and compare with the result here. Do not run the attack there without the approval your process asks for")


@step("github", "a real pull request opens in a private repository")
def github(a):
    raise Manual("In a private test repository, follow steps 5 to 7 of SKILL.md with fix_pr.py open --send. Check the text, the reviewer and that nothing merged by itself")


@step("model", "your chat or multimodal model finds the labeled defects")
def model(a):
    return model_score(a, os.path.join(SKILL, "variants", "ml", "samples.jsonl"))


if __name__ == "__main__":
    sys.exit(main("visual-basic-security-defect-testing", __doc__, (("--dotnet", "version for proofs of Visual Basic .NET, such as 8.0, 3.1 or framework"), ("--project", "folder with your own code"), ("--answers", "answers of a model, one JSON object per line"))))
