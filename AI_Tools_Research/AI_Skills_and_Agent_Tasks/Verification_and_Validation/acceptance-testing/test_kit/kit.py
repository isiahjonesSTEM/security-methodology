#!/usr/bin/env python3
"""Test kit of the acceptance testing skill: this computer, your requirements, your people and your AIs.

  python3 kit.py                                      every step that this computer can do
  python3 kit.py --list                               the steps
  python3 kit.py own-plan --plan FOLDER               reads sets.csv, systems.csv, requirements.csv and more, and names what is missing
  python3 kit.py bench --answer bench=pass --by "Dana Lee"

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


def acc(db, *a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "scripts", "accept.py"), "--db", db, *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout + p.stderr).strip()


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "evals", "run_evals.py")], capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    return p.returncode == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("size", "a project with 10 systems and 500 requirements is compared in reasonable time")
def size(a):
    with tempfile.TemporaryDirectory() as d:
        db, f = os.path.join(d, "a.db"), os.path.join(d, "a.csv")
        acc(db, "init", "--project", "kit")
        for k, body in (("sets", "id,name,kind\n" + "".join(f"SET-{i},Own rules {i},internal\n" for i in range(5))),
                        ("systems", "id,what,type,safety,built_by\n" + "".join(f"S-{i},System {i},PLC control system,no,Maker\n" for i in range(10))),
                        ("requirements", "id,set,name,checks\n" + "".join(f"R-{i},SET-{i % 5},Rule {i},{('SEQ-01', 'SEC-02', 'ALM-02', 'COM-01')[i % 4]}\n" for i in range(500)))):
            with open(f, "w", encoding="utf-8") as fh:
                fh.write(body)
            code, out = acc(db, "load", k, f, "--by", "kit")
            if code:
                return False, out
        t = time.time()
        acc(db, "todo")
        s = time.time() - t
    return s < 120, f"{s:.1f} seconds for 500 requirements in 10 systems"


@step("own-plan", "your own requirement sets are read, and what is missing is named")
def own_plan(a):
    if not a.plan:
        raise Skip("give --plan FOLDER with sets.csv, systems.csv, requirements.csv, and if you have them functions.csv, cases.csv, parts.csv and people.csv")
    with tempfile.TemporaryDirectory() as d:
        db = os.path.join(d, "a.db")
        acc(db, "init", "--project", "kit")
        for k in ("sets", "systems", "requirements", "functions", "cases", "parts", "people"):
            f = os.path.join(a.plan, f"{k}.csv")
            if k in ("sets", "systems", "requirements") or os.path.exists(f):
                code, out = acc(db, "load", k, f, "--by", "kit")
                if code:
                    return False, f"{k}.csv: {out}"
        out = acc(db, "sets")[1] + "\n" + acc(db, "plan")[1]
    raise Manual(f"All tables were read. Now:\n{out[:2800]}\nAre your internal rules for safety, quality and security a set of their own? Answer pass when each owner of a set looked at its list, and at each line that says MISSING")


@step("sources", "editions and local codes were confirmed")
def sources(a):
    raise Manual("Compare the edition of each set with the contract. Ask the authority which local codes count. Look whether something newer than in references/standards.md was published")


@step("users", "people of each shift were asked before the test")
def users(a):
    raise Manual("Take questions-for-users.md, from plan --out, to one person of each shift and to maintenance. Which answer stands in no requirement? Load it as a set of kind user or internal")


@step("bench", "one sheet was carried out as written")
def bench(a):
    raise Manual("Take one test sheet to a bench. A tester does ten lines as written, in both ways, and a witness looks. Then a second person repeats them. Where did the sheet leave a question open?")


@step("safety", "a functional safety person looked at one protection")
def safety(a):
    raise Manual("Show the cases of group SIF and one complete chain to your functional safety person. Are the steps, the time and the return to normal right? What has to go into the proof test?")


@step("second-look", "the checks were compared with old punch lists")
def second(a):
    raise Manual("Take the punch lists of your last three projects, and what came up in the first months after them. Give each point to a check. Which one would no check have caught?")


@step("accounts", "your way of signing is accepted")
def accounts(a):
    raise Manual("Show one exported report, with signatures from your own system, to your quality unit or authority. Then compare ten names in the record with the login record")


@step("model", "your AIs find mistakes in a project")
def model(a):
    raise Manual("Plant 20 mistakes in a copy of a filled project: a missing own rule, a wrong edition, a check only in the good way, a left bypass, a changed version, a user test without users. Let each model prepare its findings. It has to find the agreed share, and to miss nothing about a protection. Load the result into quality-assurance")


@step("pilot", "one small delivery was accepted with this skill")
def pilot(a):
    raise Manual("Take one panel or skid. Run FAT and SAT with this skill beside your usual procedure. Compare both punch lists. Did the owner use the record for the signature?")


if __name__ == "__main__":
    sys.exit(main("acceptance-testing", __doc__, (("--plan", "a folder with your tables"),)))
