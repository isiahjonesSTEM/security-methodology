#!/usr/bin/env python3
"""Test kit of the Kotlin skill: what works on this computer, with this Kotlin and Java.

  python3 kit.py                          every step that this computer can do
  python3 kit.py --list                   the steps
  python3 kit.py proof --kotlin 1.9       one step, with another version of Kotlin
  python3 kit.py product --project FOLDER
  python3 kit.py github --answer github=pass --by "Dana Lee"

Nothing leaves this computer. The proof programs are small, made for this test, and run in a temporary folder.
"""
import base64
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

import classes          # noqa: E402
import ktmodel          # noqa: E402
import ktsdk            # noqa: E402
import labels           # noqa: E402
import proof_cases      # noqa: E402
import prove            # noqa: E402
import scan             # noqa: E402


def run(*cmd, cwd=None, seconds=1800):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, cwd=cwd, timeout=seconds, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def kotlin(a):
    """(version of Kotlin, its folder, version of Java, its folder)"""
    version, sdk = ktsdk.pick(a.kotlin)
    if sdk is None:
        raise Skip(f"no compiler of Kotlin {a.kotlin or ''} was found. This computer has: {', '.join(ktsdk.releases()) or 'none'}. KOTLIN_VERSIONS can name a folder with more")
    number, home = ktsdk.java_for(version, a.java)
    if home is None:
        raise Skip(f"no Java development kit for Kotlin {version} was found. This computer has: {', '.join(map(str, ktsdk.javas())) or 'none'}")
    return version, sdk, number, home


def cases(a, *names):
    """Run these proofs, each with its expected answer."""
    version, _, number, _ = kotlin(a)
    good, said = True, []
    with tempfile.TemporaryDirectory() as d:
        root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
        for base, files in ((root, proof_cases.files()), (kit, proof_cases.STUBS)):
            for n, body in files.items():
                os.makedirs(os.path.dirname(os.path.join(base, n)), exist_ok=True)
                with open(os.path.join(base, n), "w", encoding="utf-8") as fh:
                    fh.write(body)
        for name in names:
            case = proof_cases.CASES[name]
            rule, mark, spec, want, text = case[0], case[1], *case[6:9]
            proof_text, where = proof_cases.text_of(case)
            source = proof_cases.files()[where]
            line = next(n for n, x in enumerate(source.split("\n"), 1) if mark in x)
            f = next(f for f in ktmodel.parse(where, source).funcs if f.kind == "fun" and f.line <= line <= f.end)
            with open(os.path.join(kit, "Proof.kt"), "w", encoding="utf-8") as fh:
                fh.write(proof_text)
            got = prove.run_proof(os.path.join(kit, "Proof.kt"), {"rule": "KT-" + rule, "file": where, "line": line, "end_line": line, "scope_lines": [f.line, f.end]}, root, version, a.java, spec=dict(spec, stubs=["stubs"]))
            ok = got["result"] == want and text in str(got)
            good = good and ok
            said.append(f"{name}: {got['result'].replace('_', ' ')} with Kotlin {version} on Java {number}" + ("" if ok else f", expected {want}. {'; '.join(got['errors'])}"))
    return good, "; ".join(said)


@step("reading", "the scanner finds the same defects here as on Linux")
def reading(a):
    folder, bad = os.path.join(SKILL, "evals", "samples"), []
    with tempfile.TemporaryDirectory() as d:
        for name in sorted(n for n in os.listdir(folder) if n.endswith(".kt")):
            path = os.path.join(d, name[:-3], name)
            labels.without(os.path.join(folder, name), path)
            got = {(f["line"], f["rule"]) for f in scan.scan(path)["findings"]}
            bad += [f"{name}:{n} {r}" for n, r in sorted(labels.labels(os.path.join(folder, name)) ^ got)]
        for name in ("panel", "gateway", "plain_project"):
            want = labels.project(os.path.join(folder, name), os.path.join(d, name))
            got = {(f["file"], f["line"], f["rule"]) for f in scan.scan(os.path.join(d, name))["findings"]}
            bad += [f"{name}/{p}:{n} {r}" for p, n, r in sorted(want ^ got)]
    return not bad, "; ".join(bad[:10])


@step("names", "every word and package of the Kotlin on this computer is classified")
def names(a):
    if not ktsdk.releases():
        raise Skip("no compiler of Kotlin was found")
    code, out = run("PY", os.path.join(SKILL, "scripts", "surface.py"), "--self-check")
    return code == 0, out


@step("compiled", "a class made here, and a finished app, are read correctly")
def compiled(a):
    version, sdk, _, home = kotlin(a)
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "Go.kt"), "w", encoding="utf-8") as fh:
            fh.write("package kit\n\nclass Go {\n    fun go(s: String): Process = Runtime.getRuntime().exec(arrayOf(s))\n}\n")
        p = ktsdk.compile(sdk, home, ["-cp", os.pathsep.join(ktsdk.standard(sdk)), "-d", os.path.join(d, "out"), os.path.join(d, "Go.kt")], d)
        if p is None or p.returncode:
            return False, p.stderr if p else "the compiler took too long"
        with open(os.path.join(d, "out", "kit", "Go.class"), "rb") as fh:
            k = classes.Class(fh.read())
        with open(os.path.join(SKILL, "evals", "samples", "compiled", "files.json"), encoding="utf-8") as fh:
            app = base64.b64decode(json.load(fh)["debug.apk"])
        os.makedirs(os.path.join(d, "app"))
        with open(os.path.join(d, "app", "debug.apk"), "wb") as fh:
            fh.write(app)
        found = {f["rule"] for f in scan.scan(os.path.join(d, "app"))["findings"]}
    return "java.lang.Runtime.exec" in set(k.calls()) and "KT-APK-01" in found, f"made with Kotlin {version}, calls {', '.join(sorted(k.calls())[:4])}; the app shows {', '.join(sorted(found))}"


@step("proof", "proofs compile, run and catch a missing value, a wrong file, a stored object and an inline function here")
def proof(a):
    return cases(a, "a missing value and !!", "a file outside its folder", "a stored object that nobody expected", "a failure inside an inline function", "code that uses other Kotlin and Java files", "correct code")


@step("threads", "proofs catch a deadlock, a lost update, a coroutine that cannot be stopped and a pattern that never ends here")
def threads(a):
    return cases(a, "two threads that wait for each other", "an update that gets lost", "a coroutine that cannot be stopped", "a pattern that never ends")


@step("guard", "a proof that would leave this computer is stopped")
def guard(a):
    return cases(a, "a server on this machine may be used", "a connection that leaves this machine", "a datagram that leaves this machine")


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    if os.name == "nt":
        raise Skip("these tests use shell commands of Linux and macOS. The other steps cover this system")
    kotlin(a)
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"), seconds=7200)
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("product", "the checks for your app, service or library are right on a real project of yours")
def product(a):
    if not a.project:
        raise Skip("give --project FOLDER with an app, service or module of yours")
    found = [f for f in scan.scan(a.project)["findings"] if f["rule"].split("-")[1] in ("SCD", "PRT", "SAF", "BLE", "AND", "WVW", "WEB", "ACC", "STO", "BGW", "SQL", "TLS")]
    shown = "; ".join(f"{f['rule']} {f['file']}:{f['line']}" for f in found[:15])
    raise Manual(f"{len(found)} findings: {shown}. Read each one, and look for the same mistakes elsewhere in the code. Answer pass when they are right and nothing was missed; write down every other case, because it becomes a new sample")


@step("android", "the open parts and the life of your app were tried on an emulator or a test phone")
def android(a):
    if not a.project:
        raise Skip("give --project FOLDER with the source or the finished APK of your app")
    if not shutil.which("adb"):
        raise Skip("adb of the Android SDK was not found. Install the SDK and accept its license yourself, on a test computer")
    found = [f for f in scan.scan(a.project)["findings"] if f["rule"].split("-")[1] in ("AND", "UIS", "BGW", "STO", "WVW", "APK")]
    shown = "; ".join(f"{f['rule']} {f['file']}:{f['line']} {f['note'][:60]}" for f in found[:15])
    raise Manual(f"Nothing was installed. {len(found)} findings need the phone: {shown}. On an emulator or a test phone that controls nothing: start each open part from the command line, turn the phone, press back, take the network away, and let Android end the app in the middle of a command. Then read storage, backup and log. Answer pass when each finding was tried and written down")


@step("apple", "the shared code was run on a Mac")
def apple(a):
    raise Manual("On a Mac, run the tests of the shared module for the simulator, call each function that Swift uses with wrong input, and see whether the app ends. Compare with the findings KT-NAT here")


@step("target", "a proof gives the same result with the compiler of your target")
def target(a):
    raise Manual("Pick one confirmed finding about a number, a thread or memory. After a person agreed, run it as a test of the project for its target, such as jsTest, wasmJsTest or linuxX64Test, and compare with the result here")


@step("hardware", "a proof that used stand-ins gives the same result with the real device")
def hardware(a):
    raise Manual("Pick one confirmed finding whose proof used stand-in classes. On a test phone and a spare device that controls nothing, never on equipment in use, run normal use and control, and compare with the result here. Do not run the attack there without the approval your process asks for")


@step("github", "a real pull request opens in a private repository")
def github(a):
    raise Manual("In a private test repository, follow steps 5 to 7 of SKILL.md with fix_pr.py open --send. Check the text, the reviewer and that nothing merged by itself")


@step("model", "your chat or multimodal model finds the labeled defects")
def model(a):
    return model_score(a, os.path.join(SKILL, "variants", "ml", "samples.jsonl"))


if __name__ == "__main__":
    sys.exit(main("kotlin-security-defect-testing", __doc__, (("--kotlin", "version of Kotlin to use, such as 1.9"), ("--java", "version of Java to use, such as 17"), ("--project", "folder with your own code"), ("--answers", "answers of a model, one JSON object per line"))))
