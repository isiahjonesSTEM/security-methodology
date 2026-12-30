#!/usr/bin/env python3
"""Test kit of the Go skill: what works on this computer, with this Go.

  python3 kit.py                          every step that this computer can do
  python3 kit.py --list                   the steps
  python3 kit.py proof --go 1.20          one step, with another version of Go
  python3 kit.py proof --test-computer "Dana Lee, bench PC 4"      where no private computer can be made
  python3 kit.py product --project FOLDER
  python3 kit.py github --answer github=pass --by "Dana Lee"

Nothing leaves this computer. The proof programs are small, made for this test, and run in a temporary folder.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts"), os.path.join(SKILL, "evals")]
from kit_runner import Manual, Skip, main, model_score, step     # noqa: E402

import binaries         # noqa: E402
import gomodel          # noqa: E402
import gosdk            # noqa: E402
import labels           # noqa: E402
import proof_cases      # noqa: E402
import prove            # noqa: E402
import scan             # noqa: E402


def run(*cmd, cwd=None, seconds=3600, env=None):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, cwd=cwd, timeout=seconds, encoding="utf-8", errors="replace", env=env)
    return p.returncode, p.stdout + p.stderr


def version(a):
    have = prove.pick(a.go)
    if have is None:
        raise Skip(f"Go {a.go or ''} was not found. This computer has: {', '.join(r[0] for r in gosdk.roots()) or 'none'}. GO_VERSIONS can name a folder with more")
    return have


def cases(a, *names):
    """Run these proofs, each with its expected answer."""
    have = version(a)
    closed, why = prove.fence()
    if not closed and not a.test_computer:
        raise Skip(f"{why}. On a computer that is there for tests, give --test-computer \"YOUR NAME, NAME OF THE COMPUTER\"")
    good, said = True, []
    where, unit = "line/station.go", gomodel.parse("line/station.go", proof_cases.STATION)
    lines = proof_cases.STATION.split("\n")
    with tempfile.TemporaryDirectory() as d:
        root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
        for base, files in ((root, proof_cases.files()), (kit, {"bus/line.go": proof_cases.LINE})):
            for n, body in files.items():
                os.makedirs(os.path.dirname(os.path.join(base, n)), exist_ok=True)
                with open(os.path.join(base, n), "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(body)
        for name in names:
            rule, mark, normal, control, attack, more, spec, want, text = proof_cases.CASES[name]
            if not closed and name in proof_cases.LINUX:
                said.append(f"{name}: left out, because it needs the private computer")
                continue
            line = next(n for n, x in enumerate(lines, 1) if mark in x)
            f = next(f for f in unit.funcs if f.line <= line <= f.end)
            with open(os.path.join(kit, "proof.go"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(proof_cases.proof(normal, control, attack, more))
            got = prove.run_proof(os.path.join(kit, "proof.go"), {"rule": "GO-" + rule, "file": where, "line": line, "end_line": line, "scope_lines": [f.line, f.end]}, root, have[0], dict(spec, stubs={"vendor.example/bus": "bus"}), a.test_computer)
            ok = got["result"] == want and text in str(got)
            good = good and ok
            said.append(f"{name}: {got['result'].replace('_', ' ')} with Go {have[0]}" + ("" if ok else f", expected {want}. {'; '.join(got['errors'])}"))
    return good, "; ".join(said)


@step("reading", "the scanner finds the same defects here as on Linux")
def reading(a):
    folder, bad = os.path.join(SKILL, "evals", "samples"), []
    with tempfile.TemporaryDirectory() as d:
        for name in sorted(n for n in os.listdir(folder) if n.endswith(".go")):
            path = os.path.join(d, name[:-3], name)
            labels.without(os.path.join(folder, name), path)
            got = {(f["line"], f["rule"]) for f in scan.scan(path)["findings"]}
            bad += [f"{name}:{n} {r}" for n, r in sorted(labels.labels(os.path.join(folder, name)) ^ got)]
    return not bad, "; ".join(bad[:10])


@step("names", "every package, function and setting of the Go on this computer is classified")
def names(a):
    if not gosdk.roots():
        raise Skip("no Go was found")
    code, out = run("PY", os.path.join(SKILL, "scripts", "surface.py"), "--self-check")
    return code == 0, out


@step("compiled", "a program made here is read correctly")
def compiled(a):
    have = version(a)
    if have[1] < 18:
        raise Skip("programs say what is in them since Go 1.18; choose a newer one with --go")
    with tempfile.TemporaryDirectory() as d:
        for n, body in (("go.mod", "module kit.example/agent\n\ngo 1.18\n"), ("main.go", "package main\n\nfunc main() {}\n")):
            with open(os.path.join(d, n), "w", encoding="utf-8") as fh:
                fh.write(body)
        out = os.path.join(d, "agent.exe")
        p = gosdk.call([gosdk.tool(have), "build", "-o", out, "."], d, have, 900)
        if p is None or p.returncode:
            return False, p.stderr if p else "the compiler took too long"
        got = binaries.read(out)
    return bool(got) and got["path"] == "kit.example/agent" and got["go"].endswith(have[0]), f"made with {got and got['go']}, module {got and got['path']}"


@step("proof", "proofs compile, run and catch a missing map, a wrong file and a cut off number here")
def proof(a):
    return cases(a, "a map that was never made", "a file outside its folder", "a value that is cut off", "correct code")


@step("goroutines", "proofs catch a deadlock, a lost update, a goroutine that never ends and a panic that ends the program here")
def goroutines(a):
    return cases(a, "two goroutines that wait for each other", "an update that gets lost", "a goroutine that never ends", "a panic in a goroutine that ends the program", "a loop that misses its end")


@step("race", "the race detector works here")
def race(a):
    if not (shutil.which("gcc") or shutil.which("clang")):
        raise Skip("the race detector needs a C compiler")
    return cases(a, "a data race")


@step("fence", "a proof cannot leave the private computer here")
def fence(a):
    closed, why = prove.fence()
    if not closed:
        raise Skip(f"{why}. Proofs run here only when a person names a test computer")
    return cases(a, "a server on this machine may be used", "a connection that leaves this machine", "a name that nobody gave to this machine", "a name that the proof plays itself")


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    if os.name == "nt":
        raise Skip("these tests use commands of Linux and macOS. The other steps cover this system")
    version(a)
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"))
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("product", "the checks are right on a real project of yours")
def product(a):
    if not a.project:
        raise Skip("give --project FOLDER with a gateway, service or device program of yours")
    found = [f for f in scan.scan(a.project)["findings"] if f["rule"].split("-")[1] in ("SCD", "PRT", "SAF", "TNY", "WEB", "ACC", "NET", "CON", "GOR", "CHN", "SQL", "CMD", "FIL")]
    shown = "; ".join(f"{f['rule']} {f['file']}:{f['line']}" for f in found[:15])
    raise Manual(f"{len(found)} findings: {shown}. Read each one, and look for the same mistakes elsewhere in the code. Answer pass when they are right and nothing was missed; write down every other case, because it becomes a new sample")


@step("tinygo", "TinyGo builds the sample for a small board")
def tinygo(a):
    tool = shutil.which("tinygo")
    if not tool:
        raise Skip("TinyGo was not found")
    with tempfile.TemporaryDirectory() as d:
        labels.without(os.path.join(SKILL, "evals", "samples", "device.go"), os.path.join(d, "device.go"))
        with open(os.path.join(d, "main.go"), "w", encoding="utf-8") as fh:
            fh.write("package main\n\nfunc main() {}\n")
        with open(os.path.join(d, "device.go"), encoding="utf-8") as fh:
            body = fh.read()
        with open(os.path.join(d, "device.go"), "w", encoding="utf-8") as fh:
            fh.write(body.replace("package samples", "package main", 1))
        with open(os.path.join(d, "go.mod"), "w", encoding="utf-8") as fh:
            fh.write("module kit.example/device\n\ngo 1.21\n")
        code, out = run(tool, "build", "-target=arduino-nano33", "-o", os.path.join(d, "device.uf2"), ".", cwd=d)
    if code:
        return False, out[-900:]
    raise Manual("It was built, and not loaded. Now load a program of yours on a spare board that controls nothing, throw a panic, pull the power, and look at each pin and at the watchdog")


@step("system", "a proof gives the same result on Windows, macOS or FreeBSD")
def system(a):
    if sys.platform.startswith("linux"):
        raise Manual("On a test computer with the system you ship to, with Python and Go, run the kit with --test-computer \"YOUR NAME, NAME OF THE COMPUTER\". Then repeat one confirmed finding about a path, a file right or a service, and compare with the result here")
    good, said = cases(a, "a map that was never made", "a file outside its folder", "a goroutine that never ends", "a word that ends the whole program")
    if not good:
        return False, said
    raise Manual(said + ". Now repeat one confirmed finding about a path, a file right or a service of this system in the real program, and compare")


@step("target", "a proof gives the same result on the processor of your product")
def target(a):
    raise Manual("Pick one confirmed finding about a number, an atomic value or a race. Compile the proof for the processor of the product with GOOS and GOARCH, run normal use and control on a spare device that controls nothing or in an emulator, and compare with the result here. Do not run the attack there without the approval your process asks for")


@step("hardware", "a proof that used stand-ins gives the same result with the real device")
def hardware(a):
    raise Manual("Pick one confirmed finding whose proof played the device itself. On a test bench that controls nothing, never on equipment in use, run normal use and control, and compare with the result here. Do not run the attack there without the approval your process asks for")


@step("github", "a real pull request opens in a private repository")
def github(a):
    raise Manual("In a private test repository, follow steps 5 to 7 of SKILL.md with fix_pr.py open --send. Check the text, the reviewer and that nothing merged by itself")


@step("model", "your chat or multimodal model finds the labeled defects")
def model(a):
    return model_score(a, os.path.join(SKILL, "variants", "ml", "samples.jsonl"))


if __name__ == "__main__":
    sys.exit(main("go-security-defect-testing", __doc__, (("--go", "version of Go to use, such as 1.20"), ("--test-computer", "who says that this computer is there for tests, and which one it is"), ("--project", "folder with your own code"), ("--answers", "answers of a model, one JSON object per line"))))
