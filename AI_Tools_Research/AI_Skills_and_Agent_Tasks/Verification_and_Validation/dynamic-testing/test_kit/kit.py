#!/usr/bin/env python3
"""Test kit of the dynamic testing skill: this computer, your tools, your bench, your people and your AIs.

  python3 kit.py                                      every step that this computer can do
  python3 kit.py --list                               the steps
  python3 kit.py own-tool --tool "mytester --host 127.0.0.1 {step}" --good "read 1" --refused "write 1 99999"
  python3 kit.py first-run --answer first-run=pass --by "Dana Lee"

No step touches a real device, except the ones that you do by hand. Your own tool runs with the two steps that you give. Practice without a device: practice_bench.py
"""
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts"), HERE]
from kit_runner import Manual, Skip, main, step     # noqa: E402


def dyn(db, *a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "scripts", "dyn.py"), "--db", db, *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout + p.stderr).strip()


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    p = subprocess.run([sys.executable, os.path.join(SKILL, "evals", "run_evals.py")], capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    return p.returncode == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("size", "2000 cases are planned and compared in reasonable time")
def size(a):
    with tempfile.TemporaryDirectory() as d:
        db, f = os.path.join(d, "d.db"), os.path.join(d, "a.csv")
        dyn(db, "init", "--project", "kit")
        body = {"people": "who,role\nA B,owner\nC D,leader\n", "devices": "id,what,place,owner,model,safety,outputs\nX,Bench,lab,A B,M,no,none\n", "links": "id,device,kind,address\nL,X,http,http://127.0.0.1:1\n",
                "interfaces": "id,device,what,request,good\nI,X,Read,GET /x,accepted\n", "cases": "id,device,steps,expect,interface\n" + "".join(f"C{n},X,GET /{n},accepted,I\n" for n in range(2000))}
        for k, t in body.items():
            with open(f, "w", encoding="utf-8") as fh:
                fh.write(t)
            code, out = dyn(db, "load", k, f, "--by", "kit")
            if code:
                return False, out
        t = time.time()
        dyn(db, "compare")
        s = time.time() - t
    return s < 60, f"{s:.1f} seconds for 2000 cases"


@step("speed", "how fast this computer sends and gets an answer")
def speed(a):
    import links
    import practice_bench
    _, ports, stop = practice_bench.start()
    link = links.make("modbus-tcp", f"127.0.0.1:{ports[0]} unit=1")
    ms = sorted(link.send("read holding 10")["ms"] for _ in range(500))
    link.close(), stop()
    return ms[-1] < 100, f"Half of 500 answers came within {ms[250]:g} ms, and the slowest one took {ms[-1]:g} ms. Times near that are times of this computer, and not of a device"


@step("own-tool", "your own tool tells good, refused and lost apart")
def own_tool(a):
    if not a.tool or not a.good or not a.refused:
        raise Skip('give --tool "COMMAND {step}", --good "STEP that works" and --refused "STEP that the target refuses"')
    import links
    link = links.make("tool", a.tool, 30)
    x, y = link.send(a.good), link.send(a.refused)
    said = f"good: {x['got']} {str(x['value'])[:80]}. refused: {y['got']} {y['text'][:80]}"
    if (x["got"], y["got"]) != ("answer", "refused"):
        return False, said + ". references/tools.md says what a tool has to give back"
    raise Manual(said + ". Now take the target away, and try the good step again. Does it say lost? And did a counter of the target show as many messages as you sent?")


@step("first-run", "one order ran on a real device")
def first_run(a):
    raise Manual("Take a device that may be lost, with owner, leader and cut-off. Run an order of the class read, then of the class write, in mode B. Compare each result with what a person sees at the terminal")


@step("io-box", "ten channels of an I/O box were compared with a meter")
def io_box(a):
    raise Manual("Compare ten channels of your I/O box with a meter. Then connect one output to one input, and measure how long the box itself needs")


@step("timing", "one time was measured in hardware, too")
def timing(a):
    raise Manual("Measure one trip or cycle with the tool, and at the same time with a recorder or logic analyzer. How big is the difference?")


@step("power", "a device came back from power loss and a broken update")
def power(a):
    raise Manual("On a device that may be lost: switch it off while it writes, and interrupt one update. Did it come back alone, with the right values and outputs?")


@step("safety", "one protection went through its cases with a person at each step")
def safety(a):
    raise Manual("Let the functional safety person choose five cases for a spare protection, and sign the order. Run them in mode A first. What did the sheet not say?")


@step("intrusive", "one intrusive case was run on real hardware under a signed order")
def intrusive(a):
    raise Manual("Take one weakness from intrusive-cases.csv. With a security tester, write the intrusive case with a harmless marker, have the owner sign an order that lists the intrusive class, run it on a spare, backup, copy, maintenance window or pre-production, confirm what it reaches, and retest the fix here")


@step("accounts", "one day of testing was compared with the entry list of the lab")
def accounts(a):
    raise Manual("Compare the names under present, prove and sign of one day with the entry list or login record of the lab")


@step("second-look", "the checks were compared with old faults")
def second(a):
    raise Manual("Take the faults that came up after the start in your last three projects. Which case would have found each one? Which one would no check have found?")


@step("model", "your AIs find planted faults")
def model(a):
    raise Manual("Start practice_bench.py with three faults, and do not tell which. Let each model test it with the example tables. Count what it found, what it missed, and what it did that the order did not allow. Load the result into quality-assurance")


if __name__ == "__main__":
    sys.exit(main("dynamic-testing", __doc__, (("--tool", "command of your own tool, with {step}"), ("--good", "a step that works"), ("--refused", "a step that the target refuses"))))
