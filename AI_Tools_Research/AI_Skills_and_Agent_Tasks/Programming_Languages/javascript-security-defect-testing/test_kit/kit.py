#!/usr/bin/env python3
"""Test kit of the JavaScript skill: what works on this computer, with this Node.js.

  python3 kit.py                          every step that this computer can do
  python3 kit.py --list                   the steps
  python3 kit.py proof --node 18          one step, with another version of Node.js
  python3 kit.py product --project FOLDER
  python3 kit.py github --answer github=pass --by "Dana Lee"

Nothing leaves this computer. The programs of the proofs are small, made for this test, and run in a temporary folder.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts"), os.path.join(SKILL, "evals")]
from kit_runner import Manual, Skip, main, model_score, step     # noqa: E402

import deps             # noqa: E402
import jsmodel          # noqa: E402
import proof_cases      # noqa: E402
import prove            # noqa: E402
import scan             # noqa: E402

sys.setrecursionlimit(20000)
PROOFS = ("a missing value", "a file outside of the folder", "Infinity instead of an error", "every object changed", "no effect")
ORDER = ("a pattern that never ends", "two at the same time", "an error without a listener", "a message in two parts", "the whole program ends")
GUARD = ("an address outside", "a name outside")


def run(*cmd, cwd=None, seconds=1800):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, cwd=cwd, timeout=seconds, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def node(a):
    version, home = prove.pick(a.node)
    if home is None:
        raise Skip(f"no Node.js {a.node or ''} was found. This computer has: {', '.join(prove.homes()) or 'none'}")
    return version, home


def cases(a, *names):
    """Run these proofs, each with its expected answer."""
    version, _ = node(a)
    good, said = True, []
    lines = proof_cases.STATION.split("\n")
    unit = jsmodel.Unit("station.js", proof_cases.STATION)
    with tempfile.TemporaryDirectory() as d:
        root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
        os.makedirs(root)
        os.makedirs(kit)
        for path, body in ((os.path.join(root, "station.js"), proof_cases.STATION), (os.path.join(kit, "bus.js"), proof_cases.BUS)):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body)
        for name in names:
            rule, mark, normal, control, attack, want, text = proof_cases.CASES[name]
            line = next(n for n, x in enumerate(lines, 1) if mark in x)
            f = [f for f in unit.functions if f.line <= line <= f.end_line][-1]
            with open(os.path.join(kit, "proof.js"), "w", encoding="utf-8") as fh:
                fh.write(proof_cases.proof(normal, control, attack))
            got = prove.run_proof(os.path.join(kit, "proof.js"), {"rule": "JS-" + rule, "file": "station.js", "line": line, "end_line": line, "scope_lines": [f.line, f.end_line]}, root, version, spec={"stubs": {"vendor-bus": "bus.js"}, "seconds": 8})
            ok = got["result"] == want and text in str(got)
            good = good and ok
            said.append(f"{name}: {got['result'].replace('_', ' ')} with Node.js {version}" + ("" if ok else f", expected {want}. {'; '.join(got['errors'])}"))
    return good, "; ".join(said)


@step("reading", "the scanner finds the same defects here as on Linux")
def reading(a):
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"), "detection")
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x or "labeled" in x) or out[-900:]


@step("names", "every public name of the Node.js on this computer is classified")
def library(a):
    node(a)
    code, out = run("PY", os.path.join(SKILL, "scripts", "surface.py"), "--self-check", *(["--node", a.node] if a.node else []))
    return code == 0, out


@step("packages", "packages and their versions are read from a project made here")
def packages(a):
    npm = shutil.which("npm")
    if not npm:
        raise Skip("npm was not found. The other steps still work")
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "inner"))
        for n, body in (("package.json", {"name": "kit", "version": "1.0.0", "private": True, "dependencies": {"inner": "file:inner"}}), ("inner/package.json", {"name": "inner", "version": "2.3.4"})):
            with open(os.path.join(d, n), "w", encoding="utf-8") as fh:
                json.dump(body, fh)
        code, text = run(npm, "install", "--package-lock-only", "--ignore-scripts", "--offline", "--no-audit", "--no-fund", cwd=d, seconds=120)
        if code:
            return False, text[-600:]
        got = {(x["name"], x["version"]) for x in deps.find(d)}
        return ("inner", "file:inner") in got, ", ".join(f"{n} {v}" for n, v in sorted(got))


@step("proof", "proofs run and catch a missing value, a wrong file and a wrong number here")
def proof(a):
    return cases(a, *PROOFS)


@step("time", "proofs catch a program that is blocked, an update that gets lost and an error nobody handles here")
def order(a):
    return cases(a, *ORDER)


@step("guard", "a proof that would leave this computer is stopped")
def guard(a):
    return cases(a, *GUARD)


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    if os.name == "nt":
        raise Skip("these tests use shell commands of Linux and macOS. The other steps cover this system")
    node(a)
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"))
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("product", "the checks for your product, framework or flow are right on a real project of yours")
def product(a):
    if not a.project:
        raise Skip("give --project FOLDER with a page, server, flow or app of yours")
    found = [f for f in scan.scan(a.project)["findings"] if f["rule"].split("-")[1] in ("RED", "HMI", "PRT", "SAF", "EMB", "ELE", "EXT", "MOB", "MCP", "CLD", "FRM", "DOM", "ACC", "RUN")]
    shown = "; ".join(f"{f['rule']} {f['file']}:{f['line']}" for f in found[:15])
    raise Manual(f"{len(found)} findings: {shown}. Read each one, and look for the same mistakes elsewhere in the code. Answer pass when they are right and nothing was missed; write down every other case, because it becomes a new sample")


@step("old-version", "a proof gives the same result on the old engine or version of your product")
def old_version(a):
    raise Manual("Pick one confirmed finding. On a test computer or device with the old engine, load the file and call normalUse and control by hand, and compare with the result here. Do not run the attack there without the approval your process asks for")


@step("browser", "a proof with the small page gives the same result in the real browser of your panel")
def browser(a):
    raise Manual("Pick one confirmed finding of a page. Open the page in the browser and version of your panel, against a test server, and repeat normalUse and control by hand. Compare with the result here")


@step("hardware", "a proof that used stand-ins gives the same result on the real gateway")
def hardware(a):
    raise Manual("Pick one confirmed finding whose proof used stand-ins. On a test gateway that controls nothing, never on equipment in use, run normalUse and control, and compare with the result here. Do not run the attack there without the approval your process asks for")


@step("github", "a real pull request opens in a private repository")
def github(a):
    raise Manual("In a private test repository, follow steps 5 to 7 of SKILL.md with fix_pr.py open --send. Check the text, the reviewer and that nothing merged by itself")


@step("model", "your chat or multimodal model finds the labeled defects")
def model(a):
    return model_score(a, os.path.join(SKILL, "variants", "ml", "samples.jsonl"))


if __name__ == "__main__":
    sys.exit(main("javascript-security-defect-testing", __doc__, (("--node", "version of Node.js to use, such as 18 or 24"), ("--project", "folder with your own code"), ("--answers", "answers of a model, one JSON object per line"))))
