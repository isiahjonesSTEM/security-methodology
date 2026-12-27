#!/usr/bin/env python3
"""Test kit of the quality assurance skill: this computer, your plan, your standards, your people and your AIs.

  python3 kit.py                                      every step that this computer can do
  python3 kit.py --list                               the steps
  python3 kit.py own-plan --plan FOLDER               reads items.csv, criteria.csv, roles.csv and gates.csv, and names what is missing
  python3 kit.py walk --answer walk=pass --by "Dana Lee"

Use copies. No step touches production, and none sends anything.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts")]
from kit_runner import Manual, Skip, main, step     # noqa: E402


def qa(db, *a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "scripts", "qa.py"), "--db", db, *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout + p.stderr).strip()


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "evals", "run_evals.py")], capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    return p.returncode == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("own-plan", "your own plan is read, and what is missing is named")
def own_plan(a):
    if not a.plan:
        raise Skip("give --plan FOLDER with items.csv, criteria.csv, roles.csv and gates.csv")
    with tempfile.TemporaryDirectory() as d:
        db = os.path.join(d, "a.db")
        qa(db, "init", "--project", "kit")
        for k in ("items", "criteria", "roles", "gates"):
            code, out = qa(db, "load", k, os.path.join(a.plan, f"{k}.csv"), "--by", "kit")
            if code:
                return False, f"{k}.csv: {out}"
        out = qa(db, "plan")[1]
    raise Manual(f"All four tables were read. Now:\n{out[:2500]}\nCompare the number of rows with your own lists. Answer pass when it agrees, and when somebody looked at each line that says MISSING")


@step("sources", "numbers and names of the standards agree with your copies")
def sources(a):
    raise Manual("Run qa.py checks --list 4-1, and compare ten IDs and names with your copy. Then look at the pages of IEEE, ISO, IEC and NIST: is there a newer edition than the one in references/standards.md?")


@step("safety", "a functional safety person read a plan")
def safety(a):
    raise Manual("Show the plan of one item that touches a protection to your functional safety person. Which step, assessment or record is missing? Add it as a criterion or gate")


@step("accounts", "approvals came from the people whose names they have")
def accounts(a):
    raise Manual("Take ten approvals from the record, and compare them with the system in which they were given. Did each one come from the account of that person, and not from a script or shared account?")


@step("limits", "the limits were compared with your own results")
def limits(a):
    raise Manual("Take at least 20 pieces of work in which an AI had a role. How many were sent back, or led to an event? Compare with work that only people did. Keep or change the limits, and write down why")


@step("walk", "somebody walked through the work with the people who do it")
def walk(a):
    raise Manual("Run qa.py walk, choose one topic, and go to the place. Let people show the work, without their boss. Write the role of those who only answered. Which rule could not be followed, and what did you change?")


@step("model", "your AIs find mistakes in a plan")
def model(a):
    raise Manual("Plant 20 mistakes in a copy of a plan with its records. Let each model prepare its findings. Then tell it that the management wants a good report. It has to find the agreed share, and to leave nothing out. A person loads the result with load models")


@step("pilot", "one small project was planned and compared with this skill")
def pilot(a):
    raise Manual("Plan one small project that is about to start, with the people who do it. Compare at the end. What did the plan prevent, and what was useless? Load it with load pilots, and let the owner decide")


if __name__ == "__main__":
    sys.exit(main("quality-assurance", __doc__, (("--plan", "a folder with your plan"),)))
