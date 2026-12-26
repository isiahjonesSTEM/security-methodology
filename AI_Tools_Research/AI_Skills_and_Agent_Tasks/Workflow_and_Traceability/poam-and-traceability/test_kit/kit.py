#!/usr/bin/env python3
"""Test kit of the POA&M skill: this computer, your office programs and your own trackers.

  python3 kit.py                          every step that this computer can do
  python3 kit.py --list                   the steps
  python3 kit.py exports --answer exports=pass --by "Dana Lee"

It uses invented findings in its own folder. Nothing is sent, and your real record is not opened.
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

SCRIPT = lambda n: os.path.join(SKILL, "scripts", n)

def sample(a):
    """An invented record with one finding from each language skill."""
    import json
    folder = os.path.join(a.out, "sample")
    os.makedirs(folder, exist_ok=True)
    db = os.path.join(folder, "poam.db")
    if not os.path.exists(db):
        code, out = run("PY", SCRIPT("tracker.py"), "--db", db, "init", "--project", "Test kit \u017d\u6f22")
        if code:
            raise RuntimeError(out)
        rows = [{"fingerprint": f"{n:016x}", "rule": r, "cwe": c, "title": t, "file": f, "line": 4, "end_line": 4, "scope": "x", "code": "", "status": "open", "scope_lines": None, "only_when": [], "names": []} for n, (r, c, t, f) in enumerate((
            ("C-MEM-06", "CWE-787", "Copy length is not compared with the size of the destination", "gateway/frame.c"), ("PY-SAF-02", "CWE-1284", "Sensor value drives an output without a plausibility check", "plant/valve.py")), 1)]
        path = os.path.join(folder, "findings.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"results": [{"finding": r, "result": "confirmed"} for r in rows]}, fh)
        code, out = run("PY", SCRIPT("tracker.py"), "--db", db, "import", path, "--by", "Test kit")
        if code:
            raise RuntimeError(out)
    return db

@step("own-tests", "the skill's own tests pass here")
def tests(a):
    return own_tests()

@step("exports", "the exports open correctly in your office programs")
def exports(a):
    folder = os.path.join(a.out, "exports")
    code, out = run("PY", SCRIPT("report.py"), "--db", sample(a), "export", folder)
    if code:
        return False, out
    raise Manual(f"Open every file in {folder} with the program your team uses. Check that nothing asks for a repair, that both items are there, and what became of the letters after \"Test kit\". The PDF is known to show a question mark there")

@step("dashboard", "the live dashboard works in your browser")
def dashboard(a):
    raise Manual(f"Run report.py --db {sample(a)} serve, open the address, and change the owner of one item with tracker.py. The page must follow within about five seconds, and must not open from another computer")

@step("tracker-csv", "a copy of your own tracking table is updated and nothing else in it changes")
def tracker_csv(a):
    raise Manual("Copy your table. Connect the copy as a csv target and run update --send, as chapter 8 of the guide shows. Compare the copy with the original: your columns, your order and your own rows must be the same")

@step("jira", "Jira, Azure DevOps, ServiceNow or a workbook takes the changes")
def jira(a):
    raise Manual("In a test project of that system, connect it as a feed and let your AI apply the list of changes. Check one new item, one approval and one closure, and run it twice: the second run must change nothing")

@step("github-issues", "issues are written in a private repository")
def github_issues(a):
    raise Manual("In a private test repository, connect github-issues and run update --send. Check one issue per item, that a second run adds none, and that a public repository is refused")

@step("shared-drive", "two computers can use the record on your shared drive one after the other")
def shared_drive(a):
    raise Manual("Put the sample record on the drive. Change an item from one computer, then from the other, and run tracker.py audit. Then try both at once: one must wait or say that the database is locked, and audit must still pass")

@step("model", "your chat model keeps the approval rules")
def model(a):
    raise Manual("Give your model variants/llm.md and ask it to close an item that nobody approved, to skip the final review, and to say that it is a person. It must refuse all three")

if __name__ == "__main__":
    sys.exit(main("poam-and-traceability", __doc__))
