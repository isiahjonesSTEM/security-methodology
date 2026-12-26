#!/usr/bin/env python3
"""Test kit of the Python skill: what works on this computer, with this Python.

  python3 kit.py                          every step that this computer can do
  python3 kit.py --list                   the steps
  python3 kit.py platform-api --project FOLDER
  python3 kit.py github --answer github=pass --by "Dana Lee"

Run it once with each Python version and system you support. Nothing leaves this computer.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts")]
from kit_runner import Manual, Skip, main, model_score, step     # noqa: E402

def run(*cmd, cwd=None, seconds=900):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, cwd=cwd, timeout=seconds, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr

def own_tests():
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"))
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]

import re           # noqa: E402
import shutil       # noqa: E402
import tempfile     # noqa: E402

import scan         # noqa: E402

@step("reading", "the scanner finds the same defects here as on Linux")
def reading(a):
    folder, bad = os.path.join(SKILL, "evals", "samples"), []
    for name in sorted(n for n in os.listdir(folder) if n.endswith(".py") and n != "python2_tool.py"):
        path = os.path.join(folder, name)
        with open(path, encoding="utf-8") as fh:
            want = {(n, r) for n, line in enumerate(fh, 1) if "EXPECT" in line and "KNOWN MISS" not in line for r in re.findall(r"PY-[A-Z]+-\d+", line.partition("#")[2])}
        got = {(f["line"], f["rule"]) for f in scan.scan(path)["findings"] if f["rule"].startswith("PY-")}
        bad += [f"{name}:{n} {r}" for n, r in sorted(want ^ got)]
    return not bad, "; ".join(bad[:10])

@step("surface", "every module, builtin and syntax element of this Python is classified")
def surface(a):
    code, out = run("PY", os.path.join(SKILL, "scripts", "surface.py"), "--self-check")
    return code == 0, out

@step("tls", "the local TLS lab starts here with its good and bad certificates")
def tls(a):
    if not shutil.which("openssl"):
        raise Skip("needs openssl on the search path. Git for Windows contains one")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "adapter.py"), "w") as fh:
            fh.write("import urllib.request\n\n\ndef call_target(url):\n    urllib.request.urlopen(url, timeout=5).read()\n")
        code, out = run("PY", os.path.join(SKILL, "scripts", "tls_lab.py"), "--adapter", os.path.join(d, "adapter.py"), "--target-root", d)
    return code == 0, out

@step("differences", "the facts behind the platform checks are true on this system")
def differences(a):
    import stat
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "a")
        open(path, "w").close()
        os.chmod(path, 0o600)
        limits = stat.S_IMODE(os.stat(path).st_mode) == 0o600
    import locale
    text = locale.getpreferredencoding(False)
    windows = os.name == "nt"
    return limits != windows, f"chmod 600 {'works' if limits else 'has no such effect'}; text files open as {text}"

@step("own-tests", "the skill's own tests pass here")
def tests(a):
    for m in ("pytest", "requests"):
        if run("PY", "-c", f"import {m}")[0]:
            raise Skip(f"needs the {m} package")
    return own_tests()

@step("platform-api", "the platform, safety and access checks are right on a real project of yours")
def platform_api(a):
    if not a.project:
        raise Skip("give --project FOLDER with your own code")
    found = [f for f in scan.scan(a.project)["findings"] if f["rule"][3:6] in ("PLT", "SAF", "ACC")]
    shown = "; ".join(f"{f['rule']} {f['file']}:{f['line']}" for f in found[:15])
    raise Manual(f"{len(found)} findings: {shown}. Read each one, and look for the same mistakes elsewhere in the code. Answer pass when they are right and nothing was missed; write down every other case, because it becomes a new sample")

@step("other-host", "code comes in from your own git server")
def other_host(a):
    raise Manual("Run scripts/intake.py with an address on your server and --out work/code. Check that the files match and that no password was written anywhere")

@step("github", "a real pull request opens in a private repository")
def github(a):
    raise Manual("In a private test repository, follow steps 5 to 7 of SKILL.md with fix_pr.py open --send. Check the text, the reviewer and that nothing merged by itself")

@step("model", "your chat or multimodal model finds the labeled defects")
def model(a):
    return model_score(a, os.path.join(SKILL, "variants", "ml", "samples.jsonl"))

if __name__ == "__main__":
    sys.exit(main("python-security-defect-testing", __doc__, (("--project", "folder with your own code"), ("--answers", "answers of a model, one JSON object per line"))))
