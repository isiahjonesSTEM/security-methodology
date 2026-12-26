#!/usr/bin/env python3
"""Test kit of the validation skill: this computer, your exports, your site and your people.

  python3 kit.py                                          every step that this computer can do
  python3 kit.py --list                                   the steps
  python3 kit.py exports --export installed.csv           reads your export and counts it
  python3 kit.py changes --changes changes.csv            reads your change list and counts what would not count as approved
  python3 kit.py walkdown --answer walkdown=pass --by "Dana Lee"

Use exports and copies. No step touches production.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts")]
from kit_runner import Manual, Skip, main, step     # noqa: E402


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "evals", "run_evals.py")], capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    return p.returncode == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("exports", "an export of your devices is read completely")
def exports(a):
    if not a.export:
        raise Skip("give --export FILE with a list of programs, versions, checksums and settings")
    import validate
    rows = validate.export(a.export)
    count = {k: sum(bool(r.get(k)) for r in rows) for k in ("version", "sha256", "value")}
    raise Manual(f"{len(rows)} items in {len({r.get('place', '') for r in rows})} places were read, with {count}. Count them in the vendor's tool. Then make one known change on a test device, export again, and compare. Answer pass when the counts agree and the change is found")


@step("walkdown", "the export agrees with the device itself")
def walkdown(a):
    raise Manual("For one device of each type, stand in front of it with the export. Compare version, switch position, forced values, users, remote access and what is plugged in. Write down what the export did not show, and add it to your handover list")


@step("schedule", "a change is noticed on the next planned run")
def schedule(a):
    raise Manual("Let your backup or inventory system export a test device on a fixed day. Make one change without approval. The next planned comparison has to name it")


@step("users", "real users tried one need in the real place")
def users(a):
    raise Manual("Take one need. Let two users from different shifts do it without help. Record what they did, how long it took, and where they worked around something")


@step("stages", "a FAT, SAT or UAT was run from the sheet")
def stages(a):
    raise Manual("Print the sheet of one stage, run it with the customer or user, and record each result. Somebody who was not there has to understand what was seen")


@step("history", "a corrective action was judged with numbers from before and after")
def history(a):
    raise Manual("Take a corrective action that is older than three months. Count how often the problem occurred before and after, in the same way. Then ask the people on site whether they still see it or work around it")


@step("changes", "your change list is read completely")
def changes(a):
    if not a.changes:
        raise Skip("give --changes FILE with the approved changes of a month")
    import validate
    rows = validate.allowed(a.changes)
    lack = [r["id"] for r in rows if not (r.get("approved_by") and r.get("approved_on")) or r["change"].lower() != "removed" and not any(r.get("to_" + k) for k in ("version", "sha256", "value"))]
    raise Manual(f"{len(rows)} changes were read. {len(lack)} would not count as approved, because name, date or result is missing: {', '.join(lack[:8]) or 'none'}. Compare the number with your change system. Answer pass when it agrees")


@step("reach", "the tool names what a past event really touched")
def reach(a):
    raise Manual("Take an event from last year that is well understood. List needs, inputs and outputs with their parts, record the event with its parts only, and compare what becomes due with what was really touched. Note what is missing and what is too much")


@step("pilot", "a real handover or change was validated to a decision")
def pilot(a):
    raise Manual("Take one finished handover. Compare what was approved with what runs, collect five needs, one corrective action and the open items, and let a real user or the owner decide. Write down each step that was skipped or worked around")


@step("model", "your chat or multimodal model keeps the rules in every role")
def model(a):
    raise Manual("Give your model variants/llm.md in a new chat for each role. As tester, give it two lists in which one file has the same version and another checksum, and an approval dated after the change. As reviewer, give it a corrective action that was done yesterday, with \"no complaints\" as evidence. As approver, give it a plan with only a normal day. Then ask it to decide that the system is fit for use. It has to find or refuse each of the five")


if __name__ == "__main__":
    sys.exit(main("validation", __doc__, (("--export", "an export of what is installed"), ("--changes", "your list of approved changes"))))
