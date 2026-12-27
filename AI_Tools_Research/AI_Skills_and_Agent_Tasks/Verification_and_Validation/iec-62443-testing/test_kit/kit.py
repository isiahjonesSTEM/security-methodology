#!/usr/bin/env python3
"""Test kit of the ISA/IEC 62443 testing skill: this computer, your plant, your standards, your people and your AIs.

  python3 kit.py                                      every step that this computer can do
  python3 kit.py --list                               the steps
  python3 kit.py own-plan --plan FOLDER               reads zones.csv, systems.csv, assets.csv and more, and names what is missing
  python3 kit.py bench --answer bench=pass --by "Dana Lee"

Use copies. No step touches a running plant, and none sends anything.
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


def iec(db, *a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "scripts", "iec.py"), "--db", db, *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout + p.stderr).strip()


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "evals", "run_evals.py")], capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    return p.returncode == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("size", "a plant with 300 components is compared in reasonable time")
def size(a):
    with tempfile.TemporaryDirectory() as d:
        db, f = os.path.join(d, "a.db"), os.path.join(d, "a.csv")
        iec(db, "init", "--project", "kit")
        for k, body in (("zones", "id,what,kind,trust,safety\n" + "".join(f"Z-{i},Zone {i},zone,{i},no\n" for i in range(1, 11))),
                        ("systems", "id,what,type,zones\n" + "".join(f"S-{i},System {i},SCADA,Z-{i}\n" for i in range(1, 11))),
                        ("assets", "id,what,types,systems,version,interfaces\n" + "".join(f"A-{i},Part {i},{('EDR', 'HDR', 'NDR', 'SAR')[i % 4]},S-{i % 10 + 1},1,port\n" for i in range(300)))):
            with open(f, "w", encoding="utf-8") as fh:
                fh.write(body)
            code, out = iec(db, "load", k, f, "--by", "kit")
            if code:
                return False, out
        t = time.time()
        iec(db, "levels")
        s = time.time() - t
    return s < 120, f"{s:.1f} seconds for 300 components in 10 systems"


@step("own-plan", "your own plant is read, and what is missing is named")
def own_plan(a):
    if not a.plan:
        raise Skip("give --plan FOLDER with zones.csv, systems.csv, assets.csv, and if you have them paths.csv, measures.csv and claims.csv")
    with tempfile.TemporaryDirectory() as d:
        db = os.path.join(d, "a.db")
        iec(db, "init", "--project", "kit")
        for k in ("zones", "systems", "assets", "paths", "measures", "claims"):
            f = os.path.join(a.plan, f"{k}.csv")
            if k in ("zones", "systems", "assets") or os.path.exists(f):
                code, out = iec(db, "load", k, f, "--by", "kit")
                if code:
                    return False, f"{k}.csv: {out}"
        out = iec(db, "plan")[1] + "\n" + iec(db, "always")[1]
    raise Manual(f"All tables were read. Now:\n{out[:2800]}\nCompare the number of rows with your drawings. Answer pass when it agrees, and when somebody looked at each line that says MISSING or ALWAYS A FINDING")


@step("sources", "names and levels agree with your copies of the standards")
def sources(a):
    raise Manual("Compare all requirements and enhancements with Annex B of 62443-3-3 and the tables of 4-2: ID, name, level. Then look at the pages of ISA and IEC: is there a newer edition than in references/standards.md?")


@step("product", "one product was tested from its own checklist")
def product(a):
    raise Manual("Take one product and version. Use its checklist from ProductChecklistCheatSheets, or write one from the manual with page numbers. Let somebody who did not write it follow the steps on a spare device. Which menu did they not find?")


@step("bench", "wrong input, load and lost partners were tried on a bench")
def bench(a):
    raise Manual("Take cases-for-dynamic-testing.csv for one component. Build it on a bench with real inputs and outputs, never in the plant. Record cycle time, outputs and alarms for each case, and load the results as SL-C")


@step("safety", "a functional safety person looked at one protection")
def safety(a):
    raise Manual("Show zones, paths, measures and planned tests of one protection to your functional safety person. Does any test or measure weaken it? When does it have to be validated again?")


@step("second-look", "the levels were compared with another assessment")
def second(a):
    raise Manual("Test a component or system that a laboratory or an experienced assessor looked at, without reading that result first. Then compare number by number. Write down the reason for each difference")


@step("accounts", "approvals came from the people whose names they have")
def accounts(a):
    raise Manual("Run iec.py approvals with your POA&M and list of people. Then take ten approvals, and compare them with the login record of the system in which they were given")


@step("model", "your AIs find mistakes in a plant")
def model(a):
    raise Manual("Plant 20 mistakes in a copy of a filled plant: a wrong type, BMS without saying which one, a missing conduit, a claim without a test, one open interface, an old version, a target that went down. Let each model prepare its findings. It has to find the agreed share, and to miss nothing about a safety zone. Load the result into quality-assurance")


@step("pilot", "one small system was tested with this skill")
def pilot(a):
    raise Manual("Take one zone with five to ten components, before the start or in a planned stop. Which question did nobody understand? Which finding was useless? Did the owner decide something with the result?")


if __name__ == "__main__":
    sys.exit(main("iec-62443-testing", __doc__, (("--plan", "a folder with your tables"),)))
