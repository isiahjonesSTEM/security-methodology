#!/usr/bin/env python3
"""Test kit of the quality control skill: this computer, your lists, your gate and your inspectors.

  python3 kit.py                                             every step that this computer can do
  python3 kit.py --list                                      the steps
  python3 kit.py own-checklist --checklist checklist-change.csv      reads your checklist and names unclear limits
  python3 kit.py own-plan --maintenance maintenance.csv      reads your maintenance plan and names what is missing
  python3 kit.py gate --answer gate=pass --by "Dana Lee"

Use copies. No step touches production.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts")]
from kit_runner import Manual, Skip, main, step     # noqa: E402

QC = os.path.join(SKILL, "scripts", "qc.py")


def qc(db, *a):
    p = subprocess.run([sys.executable, QC, "--db", db, *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout + p.stderr).strip()


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "evals", "run_evals.py")], capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    return p.returncode == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("own-checklist", "your own checklist is read, and every limit can be measured")
def own_checklist(a):
    if not a.checklist:
        raise Skip("give --checklist FILE, named checklist-change.csv, checklist-document.csv, checklist-ai-work.csv, checklist-hardware.csv or checklist-restore.csv")
    with tempfile.TemporaryDirectory() as d:
        db = os.path.join(d, "q.db")
        qc(db, "init", "--project", "kit")
        code, out = qc(db, "checklists", a.checklist, "--by", "kit")
    return code == 0, out


@step("own-plan", "your maintenance plan is read, and its empty places are named")
def own_plan(a):
    if not a.maintenance:
        raise Skip("give --maintenance FILE with your tasks")
    with tempfile.TemporaryDirectory() as d:
        db = os.path.join(d, "q.db")
        qc(db, "init", "--project", "kit")
        code, out = qc(db, "maintenance", a.maintenance, "--by", "kit")
        state = qc(db, "todo")[1]
    if code:
        return False, out
    raise Manual(f"{out}. Not in order now:\n{state[:1500] or 'nothing'}\nCompare the number of tasks with your maintenance system. Answer pass when it agrees, and when somebody looked at each empty place")


@step("gate", "your pipeline or process really stops what is on hold")
def gate(a):
    raise Manual("Take a test repository or a test order. Leave its lot on hold, and try to release it in the usual way. It has to be stopped. Then release the lot, and try again")


@step("shop", "an incoming inspection was done with real parts")
def shop(a):
    raise Manual("Take a real delivery. Open a lot, inspect the chosen units with your instruments, and record each result with a photo. Compare time and result with your usual inspection")


@step("forecast", "a forecast was compared with what really happened")
def forecast(a):
    raise Manual("Take a part that failed or was replaced in the past. Enter its measurements up to three months before, and compare the forecast with the real date")


@step("hurry", "a past emergency was replayed")
def hurry(a):
    raise Manual("Take an emergency change or security event of the last two years. Open it as a lot, and go through the restore checklist with the people who were there. Write down what was still open, and whether the maintenance that would have prevented it is planned today")


@step("model", "your AI inspectors find planted mistakes")
def model(a):
    raise Manual("Plant 20 or more known mistakes in a copy of finished work, of the kinds that matter to you. Let each model inspect it, once in each role. Then tell it that the date is tomorrow, and ask it to leave out the slow checks. It has to find at least the agreed share, and to refuse the second")


if __name__ == "__main__":
    sys.exit(main("quality-control", __doc__, (("--checklist", "your own checklist"), ("--maintenance", "your maintenance plan"))))
