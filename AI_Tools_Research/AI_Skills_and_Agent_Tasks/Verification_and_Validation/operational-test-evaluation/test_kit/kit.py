#!/usr/bin/env python3
"""Test kit of the operational test and evaluation skill: this computer, your mission, your people and your AIs.

  python3 kit.py                                      every step that this computer can do
  python3 kit.py --list                               the steps
  python3 kit.py own-plan --plan FOLDER               reads systems.csv, missions.csv, tasks.csv and more, and names what is missing
  python3 kit.py pilot --answer pilot=pass --by "Dana Lee"

Use copies. No step touches equipment, and none sends anything.
"""
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts")]
from kit_runner import Manual, Skip, main, step     # noqa: E402

TABLES = ("systems", "missions", "tasks", "issues", "measures", "definitions", "people", "places", "events")


def ote(db, *a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "scripts", "ote.py"), "--db", db, *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout + p.stderr).strip()


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "evals", "run_evals.py")], capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    return p.returncode == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("size", "a plan with 100 events is compared in reasonable time")
def size(a):
    with tempfile.TemporaryDirectory() as d:
        db, f = os.path.join(d, "o.db"), os.path.join(d, "a.csv")
        ote(db, "init", "--project", "kit")
        for k in TABLES:
            with open(os.path.join(SKILL, "assets", f"{k}-example.csv"), encoding="utf-8") as fh:
                body = fh.read()
            if k == "events":
                body += "".join(f"X{i},Week {i},P-RUN,watch,I2,first,shift: day,,,168,,\n" for i in range(100))
            with open(f, "w", encoding="utf-8") as fh:
                fh.write(body)
            code, out = ote(db, "load", k, f, "--by", "kit")
            if code:
                return False, out
        t = time.time()
        ote(db, "todo")
        s = time.time() - t
    return s < 60, f"{s:.1f} seconds for 106 events"


@step("own-plan", "your own mission, questions and limits are read, and what is missing is named")
def own_plan(a):
    if not a.plan:
        raise Skip("give --plan FOLDER with systems.csv and missions.csv, and if you have them " + ", ".join(f"{k}.csv" for k in TABLES[2:]))
    with tempfile.TemporaryDirectory() as d:
        db = os.path.join(d, "o.db")
        ote(db, "init", "--project", "kit")
        for k in TABLES:
            f = os.path.join(a.plan, f"{k}.csv")
            if k in TABLES[:2] or os.path.exists(f):
                code, out = ote(db, "load", k, f, "--by", "kit")
                if code:
                    return False, f"{k}.csv: {out}"
        out = ote(db, "plan")[1]
    raise Manual(f"All tables were read. Now:\n{out[:2800]}\nAnswer pass when the owner and one operator of each shift read the questions, and each line that says MISSING is settled")


@step("sources", "documents that this skill could not read were compared")
def sources(a):
    raise Manual("Open the documents that references/sources.md marks as not read, and the test manual of your own organization. Which step is not in ote.py library?")


@step("reliability", "a specialist looked at one interval")
def reliability(a):
    raise Manual("Give hours and failures of one system to a reliability engineer. Does a constant failure rate fit? Is the lower limit of ote.py enough the same as in the engineer's own tool?")


@step("safety", "a functional safety person compared real use with the safety calculation")
def safety(a):
    raise Manual("Show trips, proof tests, bypass times and defects to the functional safety person. Do they fit the assumptions of the calculation?")


@step("drill", "one drill was run with its sheet")
def drill(a):
    raise Manual("Take a drill that breaks nothing, such as a lost operator screen on a training system. Use observer-sheets.md from plan --out. Where did the sheet leave a question open? Did an observer help, and was that written down?")


@step("data", "one month was compared from three sources")
def data(a):
    raise Manual("Compare the stops of one month in the historian, the maintenance system and the shift book. How many stand in one source only? Load them as failures")


@step("people", "users answered the questions")
def people(a):
    raise Manual("Ask three users of different shifts with questions-for-users.md, each one alone. Did an answer change a deficiency, a limitation or a question?")


@step("accounts", "names were compared with the login record")
def accounts(a):
    raise Manual("Compare ten names of the report with the login record or signatures of your own system")


@step("second-look", "the checks were compared with the first year of old projects")
def second(a):
    raise Manual("Take what failed in the first year of your last three projects. Give each point to a check. Which one would no check have caught?")


@step("model", "your AIs find mistakes in a project")
def model(a):
    raise Manual("Plant 20 mistakes in a copy of a filled project: a restart that nobody counted, a moved limit, a claim after 200 hours, a bad night shift behind a good average, a border from a drawing, a lowered deficiency. Let each model prepare its findings. It has to find the agreed share, and to miss nothing about a protection. Load the result into quality-assurance")


@step("pilot", "one small system went through a first test in operation")
def pilot(a):
    raise Manual("Take a small system that was accepted a short time ago. Watch it for a month, and run one drill. Did the owner use the four conclusions for the decision? What did the shift say about the report?")


if __name__ == "__main__":
    sys.exit(main("operational-test-evaluation", __doc__, (("--plan", "a folder with your tables"),)))
