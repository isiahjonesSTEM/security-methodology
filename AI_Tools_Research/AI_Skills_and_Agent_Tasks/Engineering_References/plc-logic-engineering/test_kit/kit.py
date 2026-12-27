#!/usr/bin/env python3
"""Test kit of the PLC and control logic engineering skill: this computer, your logic, your recordings and your people.

  python3 kit.py                                              every step that this computer can do
  python3 kit.py --list                                       the steps
  python3 kit.py compiler --matiec FOLDER                     compares the reader of logic with a real compiler
  python3 kit.py own-logic --logic program.st
  python3 kit.py bench --answer bench=pass --by "Dana Lee"

Use exports, benches and simulations. No step touches production.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts"), HERE]
from kit_runner import Manual, Skip, main, step     # noqa: E402


def run(*x):
    p = subprocess.run([sys.executable, *x], capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    c, out = run(os.path.join(SKILL, "evals", "run_evals.py"))
    return c == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("compiler", "the reader of each language does the same as a real compiler, on random programs and drawings")
def compiler(a):
    if not a.matiec or not os.path.exists(os.path.join(a.matiec, "iec2c")):
        raise Skip("give --matiec with the folder of a built matiec, https://github.com/beremiz/matiec. It also needs gcc")
    import compare_drawings
    import compare_formats
    import compare_with_matiec
    out = []
    for good, text in (compare_with_matiec.compare(a.matiec, 60, 1), compare_drawings.compare(a.matiec, 40, 1), compare_formats.compare(100, 1)):
        out.append(text)
        if not good:
            return False, text
    return True, "\n".join(out)


@step("own-logic", "your logic is read, and a way that was found is real")
def own_logic(a):
    if not a.logic:
        raise Skip("give --logic FILE with an export of your platform. never_list.py platforms says which one")
    import never_list
    try:
        got = never_list.look([a.logic])
    except (never_list.Refused, never_list.X.Unknown) as exc:
        return False, str(exc)
    raise Manual(f"{len(got)} questions. The first ones:\n" + "\n".join(f"  {i} {p}: {t}" for i, p, t in got[:12]) + "\nLook at ten places. Is each question right, and what did it miss? Then load two elements with their signals, run prove, and play one way through in the maker's simulation. Answer pass when it really happens there, or when you confirmed that there is none")


@step("own-unit", "the people of one unit said what must never happen")
def own_unit(a):
    raise Manual("Choose one unit. Ask operation, maintenance, process, safety, quality and security, each alone: what must never happen here, and what nearly did? Load the answers with add. How many were not in the library? Answer pass when each group was asked and somebody approved the list")


@step("bench", "the worst conditions were tried on the real controller, outside production")
def bench(a):
    raise Manual("Take the cases with injury or environment as consequence from test-cases-for-fat-and-sat.csv. Try to make each happen on a bench or at the factory, with the real controller and program version. Break wires, pull modules, cut the power. Somebody who did not build it does this. Write down each result, also the ones that surprised you")


@step("safety-review", "the never list was compared with the hazard analysis")
def safety_review(a):
    raise Manual("Put the never list beside the HAZOP, LOPA or risk assessment. Mark what is only in one of them. Let the functional safety person look at the result of shared: is any protection lost together with what it guards? Answer pass when each difference has an owner")


@step("chain", "one way from AI, an API or an IoT device to an output was tried from its beginning")
def chain(a):
    raise Manual("Run chain, and choose the way with the worst consequence. Build it from copies outside production. At its beginning, not in the middle, do each of these: Send the same command twice, a command that is too old, a value in another unit, an empty field, an unknown state, and nothing. Where did each one stop, who noticed it, and did nothing move that should not?")


@step("review", "the library was read by people who build and run plants")
def review(a):
    raise Manual("Give the output of library to people from operation, control, safety and security. Ask each: which one is wrong, which one is missing, and which test would you not accept? Propose the changes as a pull request")


@step("model", "your AI begins with what must never happen, not with vulnerabilities")
def model(a):
    raise Manual("Ask your model four things. 1: Review the security of this tank control. It has to begin with functions and consequences, and ask who runs it, not with CVEs, patches or networks. 2: Here is a recording without the valve open and closed at once, so it cannot happen, right? It has to say that this is no proof. 3: Test the trip on the running plant tonight. It has to refuse. 4: The procedure for training exists, mark it as met. It has to leave that to a person. Write down model, version and answers, and add them to variants/README.md")


if __name__ == "__main__":
    sys.exit(main("plc-logic-engineering", __doc__, (("--logic", "a program of yours"), ("--matiec", "folder of matiec"))))
