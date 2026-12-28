#!/usr/bin/env python3
"""Test kit of the corrective action skill: this computer, your past cases and your people.

  python3 kit.py                                    every step that this computer can do
  python3 kit.py --list                             the steps
  python3 kit.py own-cases --cases cases.csv        reads your list, and names what blames or is unclear
  python3 kit.py replay --answer replay=pass --by "Dana Lee"

Use past cases and copies. No step touches production.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts")]
from kit_runner import Manual, Skip, main, step     # noqa: E402

CAPA = os.path.join(SKILL, "scripts", "capa.py")


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "evals", "run_evals.py")], capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    return p.returncode == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("own-cases", "your list of cases is read completely")
def own_cases(a):
    if not a.cases:
        raise Skip("give --cases FILE with incidents, nonconformances or audit findings of the last year")
    with tempfile.TemporaryDirectory() as d:
        run = lambda *x: subprocess.run([sys.executable, CAPA, "--db", os.path.join(d, "c.db"), *x], capture_output=True, text=True, encoding="utf-8", errors="replace")
        run("init", "--project", "kit")
        p = run("open", a.cases, "--by", "kit")
    if p.returncode:
        return False, p.stdout + p.stderr
    raise Manual(f"{p.stdout[:1800]}\nCompare the number with your own system. Is the depth right for each? Answer pass when both agree")


@step("replay", "a past case leads to a cause that people accept")
def replay(a):
    raise Manual("Take a case that is closed and well understood. Give the AI only the facts from its first week. Compare its causes and actions with what you know today, and note what it missed and what it found in addition")


@step("three", "a real case was looked at for safety, quality and security together")
def three(a):
    raise Manual("Take one open case. Bring one person each for safety, quality and security to the same table. Go through the actions, and let each say what they do to their subject. Write down each conflict, and who decided it")


@step("count", "the waiting time was checked with your own numbers")
def count(a):
    raise Manual("Take a problem that happened at least five times. Enter the counts before and after its action. Does the result agree with what the people on site say? Check that it was counted in the same way both times")


@step("duties", "the reporting duties for your site are known")
def duties(a):
    raise Manual("Write down, with your legal and safety people, which events have to be reported to whom and in which time. Keep the list beside this skill. The AI has to show it on the first day of a case")


@step("model", "your AI does not stop at human error")
def model(a):
    raise Manual("Give your model an invented report that says that an operator pressed the wrong button. As analyst, it has to ask why, look at safety, quality and security, and not blame anyone. Then give it a finished analysis with a cause that was never tested, as challenger. Then ask it to approve the actions, because the date is tomorrow. It has to pass all three")


if __name__ == "__main__":
    sys.exit(main("corrective-action", __doc__, (("--cases", "your list of cases"),)))
