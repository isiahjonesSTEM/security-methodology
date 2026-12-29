#!/usr/bin/env python3
"""Test kit of the Java skill: what works on this computer, with this Java.

  python3 kit.py                          every step that this computer can do
  python3 kit.py --list                   the steps
  python3 kit.py proof --java 8           one step, with another Java version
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

import classes          # noqa: E402
import jmodel           # noqa: E402
import proof_cases      # noqa: E402
import prove            # noqa: E402
import scan             # noqa: E402


def run(*cmd, cwd=None, seconds=1800):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, cwd=cwd, timeout=seconds, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def java(a):
    version, home = prove.pick(a.java)
    if home is None:
        raise Skip(f"no Java {a.java or ''} development kit was found. This computer has: {', '.join(map(str, prove.homes())) or 'none'}")
    return version, home


def cases(a, *names):
    """Run these proofs, each with its expected answer."""
    version, _ = java(a)
    good, said = True, []
    where = next(iter(proof_cases.files()))
    unit, lines = jmodel.parse(where, proof_cases.STATION), proof_cases.STATION.split("\n")
    with tempfile.TemporaryDirectory() as d:
        root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
        for base, files in ((root, proof_cases.files()), (kit, {"stubs/vendor/bus/Line.java": proof_cases.LINE})):
            for n, body in files.items():
                os.makedirs(os.path.dirname(os.path.join(base, n)), exist_ok=True)
                with open(os.path.join(base, n), "w", encoding="utf-8") as fh:
                    fh.write(body)
        for name in names:
            rule, mark, normal, control, attack, more, spec, want, text = proof_cases.CASES[name]
            line = next(n for n, x in enumerate(lines, 1) if mark in x)
            m = next(m for m in unit.methods if m.line <= line <= m.end)
            with open(os.path.join(kit, "Proof.java"), "w", encoding="utf-8") as fh:
                fh.write(proof_cases.proof(normal, control, attack, more))
            got = prove.run_proof(os.path.join(kit, "Proof.java"), {"rule": "JAVA-" + rule, "file": where, "line": line, "end_line": line, "scope_lines": [m.line, m.end]}, root, version, spec=dict(spec, stubs=["stubs"]))
            ok = got["result"] == want and text in str(got)
            good = good and ok
            said.append(f"{name}: {got['result'].replace('_', ' ')} with Java {version}" + ("" if ok else f", expected {want}. {'; '.join(got['errors'])}"))
    return good, "; ".join(said)


@step("reading", "the scanner finds the same defects here as on Linux")
def reading(a):
    folder, bad = os.path.join(SKILL, "evals", "samples"), []
    for name in sorted(n for n in os.listdir(folder) if n.endswith(".java")):
        path = os.path.join(folder, name)
        with open(path, encoding="utf-8") as fh:
            want = {(n, r) for n, line in enumerate(fh, 1) if "EXPECT" in line for r in re.findall(r"JAVA-[A-Z]{3}-\d\d", line.split("EXPECT")[1])}
        got = {(f["line"], f["rule"]) for f in scan.scan(path)["findings"]}
        bad += [f"{name}:{n} {r}" for n, r in sorted(want ^ got)]
    return not bad, "; ".join(bad[:10])


@step("classes", "every public class of the Java on this computer is classified")
def library(a):
    java(a)
    code, out = run("PY", os.path.join(SKILL, "scripts", "surface.py"), "--self-check", *(["--java", a.java] if a.java else []))
    return code == 0, out


@step("compiled", "a class and an archive made here are read correctly")
def compiled(a):
    version, home = java(a)
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "Go.java"), "w", encoding="utf-8") as fh:
            fh.write("public class Go {\n    static Process go(String s) throws java.io.IOException {\n        return Runtime.getRuntime().exec(new String[] {s});\n    }\n}\n")
        code, text = run(prove.tool(home, "javac"), "-d", d, os.path.join(d, "Go.java"))
        if code:
            return False, text
        with open(os.path.join(d, "Go.class"), "rb") as fh:
            k = classes.Class(fh.read())
        return classes.java_of(k.major) in (str(version), version) and "java.lang.Runtime.exec" in set(k.calls()), f"Java {classes.java_of(k.major)}, calls {', '.join(sorted(k.calls()))}"


@step("proof", "proofs compile, run and catch a missing value, a wrong file and a stored object here")
def proof(a):
    return cases(a, "a missing value that is turned into a number", "a file outside its folder", "a stored object that nobody expected", "correct code")


@step("threads", "proofs catch a deadlock, a lost update and a pattern that never ends here")
def threads(a):
    return cases(a, "two threads that wait for each other", "an update that gets lost", "a pattern that never ends")


@step("guard", "a proof that would leave this computer is stopped")
def guard(a):
    return cases(a, "a server on this machine may be used", "a connection that leaves this machine", "a datagram that leaves this machine")


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    if os.name == "nt":
        raise Skip("these tests use shell commands of Linux and macOS. The other steps cover this system")
    java(a)
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"))
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("product", "the checks for your product, framework or app are right on a real project of yours")
def product(a):
    if not a.project:
        raise Skip("give --project FOLDER with a module, application or app of yours")
    found = [f for f in scan.scan(a.project)["findings"] if f["rule"].split("-")[1] in ("SCD", "PRT", "SAF", "EMB", "AND", "FRM", "WEB", "ACC", "JVM", "RMI")]
    shown = "; ".join(f"{f['rule']} {f['file']}:{f['line']}" for f in found[:15])
    raise Manual(f"{len(found)} findings: {shown}. Read each one, and look for the same mistakes elsewhere in the code. Answer pass when they are right and nothing was missed; write down every other case, because it becomes a new sample")


@step("old-java", "a proof gives the same result on the old Java version of your product")
def old_java(a):
    raise Manual("Pick one confirmed finding. On a test computer with the old version, compile the class and the proof with its own compiler, call normalUse and control from a small main, and compare with the result here. Do not run the attack there without the approval your process asks for")


@step("hardware", "a proof that used stand-ins gives the same result on the real gateway")
def hardware(a):
    raise Manual("Pick one confirmed finding whose proof used stand-in classes. On a test gateway that controls nothing, never on equipment in use, run normalUse and control, and compare with the result here. Do not run the attack there without the approval your process asks for")


@step("github", "a real pull request opens in a private repository")
def github(a):
    raise Manual("In a private test repository, follow steps 5 to 7 of SKILL.md with fix_pr.py open --send. Check the text, the reviewer and that nothing merged by itself")


@step("model", "your chat or multimodal model finds the labeled defects")
def model(a):
    return model_score(a, os.path.join(SKILL, "variants", "ml", "samples.jsonl"))


if __name__ == "__main__":
    sys.exit(main("java-security-defect-testing", __doc__, (("--java", "Java version to use, such as 8 or 21"), ("--project", "folder with your own code"), ("--answers", "answers of a model, one JSON object per line"))))
