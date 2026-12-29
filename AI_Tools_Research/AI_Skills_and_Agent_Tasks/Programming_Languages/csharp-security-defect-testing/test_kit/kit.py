#!/usr/bin/env python3
"""Test kit of the C# and .NET skill: what works on this computer, with this .NET.

  python3 kit.py                          every step that this computer can do
  python3 kit.py --list                   the steps
  python3 kit.py proof --dotnet mono      one step, with another .NET version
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

import assemblies       # noqa: E402
import csmodel          # noqa: E402
import proof_cases      # noqa: E402
import prove            # noqa: E402
import scan             # noqa: E402
import sdk              # noqa: E402


def run(*cmd, cwd=None, seconds=1800):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, cwd=cwd, timeout=seconds, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def dotnet(a):
    version, found = prove.pick(a.dotnet)
    if found is None:
        raise Skip(f".NET {a.dotnet or ''} was not found. This computer has: {', '.join(n for n, _ in prove.versions()) or 'none'}")
    problem = prove.builder()[1]
    if problem:
        raise Skip(problem)
    return version


def cases(a, *names):
    """Run these proofs, each with its expected answer."""
    version = dotnet(a)
    good, said = True, []
    where = next(iter(proof_cases.files()))
    unit, lines = csmodel.parse(where, proof_cases.STATION), proof_cases.STATION.split("\n")
    with tempfile.TemporaryDirectory() as d:
        root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
        for base, files in ((root, proof_cases.files()), (kit, {"stubs/Line.cs": proof_cases.LINE})):
            for n, body in files.items():
                os.makedirs(os.path.dirname(os.path.join(base, n)), exist_ok=True)
                with open(os.path.join(base, n), "w", encoding="utf-8") as fh:
                    fh.write(body)
        for name in names:
            rule, mark, normal, control, attack, more, spec, want, text = proof_cases.CASES[name]
            line = next(n for n, x in enumerate(lines, 1) if mark in x)
            m = next(m for m in unit.methods if m.line <= line <= m.end)
            with open(os.path.join(kit, "Proof.cs"), "w", encoding="utf-8") as fh:
                fh.write(proof_cases.proof(normal, control, attack, more, spec.get("kind", "bool")))
            got = prove.run_proof(os.path.join(kit, "Proof.cs"), {"rule": "CS-" + rule, "file": where, "line": line, "end_line": line, "scope_lines": [m.line, m.end]}, root, version, spec=dict(spec, stubs=["stubs"]))
            ok = got["result"] == want and text in str(got)
            good = good and ok
            said.append(f"{name}: {got['result'].replace('_', ' ')} with {version}" + ("" if ok else f", expected {want}. {'; '.join(got['errors'])}"))
    return good, "; ".join(said)


@step("reading", "the scanner finds the same defects here as on Linux")
def reading(a):
    folder, bad = os.path.join(SKILL, "evals", "samples"), []
    for name in sorted(n for n in os.listdir(folder) if n.endswith(".cs")):
        path = os.path.join(folder, name)
        with open(path, encoding="utf-8") as fh:
            want = {(n, r) for n, line in enumerate(fh, 1) if "EXPECT" in line for r in re.findall(r"CS-[A-Z]{3}-\d\d", line.split("EXPECT")[1])}
        got = {(f["line"], f["rule"]) for f in scan.scan(path)["findings"]}
        bad += [f"{name}:{n} {r}" for n, r in sorted(want ^ got)]
    return not bad, "; ".join(bad[:10])


@step("types", "every public type of the .NET on this computer is classified")
def library(a):
    if not prove.versions():
        raise Skip("no .NET was found")
    code, out = run("PY", os.path.join(SKILL, "scripts", "surface.py"), "--self-check")
    return code == 0, out


@step("compiled", "a DLL made here is read correctly")
def compiled(a):
    dotnet(a)
    with tempfile.TemporaryDirectory() as d:
        source = os.path.join(d, "Go.cs")
        with open(source, "w", encoding="utf-8") as fh:
            fh.write("public class Go\n{\n    public static System.Diagnostics.Process Start(string s)\n    {\n        return System.Diagnostics.Process.Start(s);\n    }\n}\n")
        version, root, program = sdk.compilers()[0]
        name, found = prove.versions()[0]
        problem = prove.csc(root, program, ["/target:library", *["/r:" + p for p in prove.libraries(name, found, False)]], [source], os.path.join(d, "Go.dll"))
        if problem:
            return False, problem
        with open(os.path.join(d, "Go.dll"), "rb") as fh:
            x = assemblies.Assembly(fh.read())
        return "Go" in x.types and "System.Diagnostics.Process.Start" in x.members, f"{x.name}, compiled with {version}, uses {', '.join(sorted(m for m in x.members if 'Process' in m))}"


@step("proof", "proofs compile, run and catch a missing value, a wrong file and a cut off number here")
def proof(a):
    return cases(a, "a missing value that is used", "a file outside its folder", "a value that is cut off", "correct code")


@step("threads", "proofs catch a deadlock, a blocked screen, a lost update, an error in async void and a pattern that never ends here")
def threads(a):
    return cases(a, "two threads that wait for each other", "a wait that blocks the screen for ever", "an update that gets lost", "an error in async void that ends the program", "a pattern that never ends")


@step("guard", "a proof that would leave this computer is stopped")
def guard(a):
    if not prove.fence():
        return cases_without_fence(a)
    return cases(a, "a server on this machine may be used", "a connection that leaves this machine", "a datagram that leaves this machine", "a name that would be looked up on the network")


def cases_without_fence(a):
    """Without a closed network the test class must not hold datagrams or started programs, so these parts are taken out."""
    keep = proof_cases.STATION
    proof_cases.STATION = re.sub(r"        internal (?:Process Ping|void Datagram)\(.*?\n        }\n", lambda k: "\n" * k[0].count("\n"), keep, flags=re.S)
    try:
        good, said = cases(a, "a connection that leaves this machine", "a name that would be looked up on the network")
    finally:
        proof_cases.STATION = keep
    return good, said + ". Datagrams and started programs cannot be watched on this system; such a proof is refused"


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    if os.name == "nt":
        raise Skip("these tests use shell commands of Linux and macOS. The other steps cover this system")
    dotnet(a)
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"))
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("product", "the checks for your product or framework are right on a real project of yours")
def product(a):
    if not a.project:
        raise Skip("give --project FOLDER with a program, screen project or add-in of yours")
    found = [f for f in scan.scan(a.project)["findings"] if f["rule"].split("-")[1] in ("SCD", "PRT", "SAF", "EMB", "GUI", "WIN", "FRM", "WEB", "WFM", "ACC", "RMT", "ASY")]
    shown = "; ".join(f"{f['rule']} {f['file']}:{f['line']}" for f in found[:15])
    raise Manual(f"{len(found)} findings: {shown}. Read each one, and look for the same mistakes elsewhere in the code. Answer pass when they are right and nothing was missed; write down every other case, because it becomes a new sample")


@step("windows", "a proof gives the same result on .NET Framework, with real windows, services and COM")
def windows(a):
    if os.name == "nt" and sdk.framework():
        a.dotnet = "framework"
        good, said = cases(a, "a missing value that is used", "a value that is cut off", "a wait that blocks the screen for ever")
        if not good:
            return False, said
        raise Manual(said + ". Now pick one confirmed finding about a window, a service, the registry or COM, run normal use and control in the real program on this test computer, and compare")
    raise Manual("On a Windows test computer with Python, the .NET SDK and .NET Framework, run this step again. Then pick one confirmed finding about a window, a service, the registry or COM, run normal use and control in the real program, and compare with the result here")


@step("old-dotnet", "a proof gives the same result on the old .NET version of your product")
def old_dotnet(a):
    raise Manual("Pick one confirmed finding. On a test computer or panel with the old version, compile the class and the proof with its own compiler, call normal use and control from a small Main, and compare with the result here. Do not run the attack there without the approval your process asks for")


@step("hardware", "a proof that used stand-ins gives the same result with the real controller or device")
def hardware(a):
    raise Manual("Pick one confirmed finding whose proof used stand-in classes. On a test bench that controls nothing, never on equipment in use, run normal use and control, and compare with the result here. Do not run the attack there without the approval your process asks for")


@step("github", "a real pull request opens in a private repository")
def github(a):
    raise Manual("In a private test repository, follow steps 5 to 7 of SKILL.md with fix_pr.py open --send. Check the text, the reviewer and that nothing merged by itself")


@step("model", "your chat or multimodal model finds the labeled defects")
def model(a):
    return model_score(a, os.path.join(SKILL, "variants", "ml", "samples.jsonl"))


if __name__ == "__main__":
    sys.exit(main("csharp-security-defect-testing", __doc__, (("--dotnet", "version to use, such as 8.0, 3.1, mono or framework"), ("--project", "folder with your own code"), ("--answers", "answers of a model, one JSON object per line"))))
