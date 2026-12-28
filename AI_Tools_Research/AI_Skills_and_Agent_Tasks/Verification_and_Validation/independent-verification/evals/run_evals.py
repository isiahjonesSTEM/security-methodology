#!/usr/bin/env python3
"""Test the skill's own tool: planning, independence, checks that can fail, the person in the loop, tampering and the POA&M.

  python3 evals/run_evals.py          needs git

Everything runs in temporary folders on this computer. Names and findings are invented."""
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
FLOW = os.path.join(SKILL, "..", "..", "Workflow_and_Traceability")
VERIFY, TRACK = os.path.join(SKILL, "scripts", "verify.py"), os.path.join(FLOW, "poam-and-traceability", "scripts", "tracker.py")
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}")


def run(*cmd, cwd=None):
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    return p.returncode, p.stdout + p.stderr


BAD = "import sys\nn = int(sys.argv[1])\nprint('answer' if n >= 0 else 'error 2')\nsys.exit(0)\n"
GOOD = "import sys\nn = int(sys.argv[1])\nif n > 32 or n < 0:\n    print('error 2')\n    sys.exit(2)\nprint('answer')\n"


class Case:
    def __init__(self, d):
        self.d, self.db, self.out = d, os.path.join(d, "v.db"), os.path.join(d, "out")
        self.repo = os.path.join(d, "repo")
        os.mkdir(self.repo)
        git = lambda *a: subprocess.run(["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@localhost", *a], check=True, capture_output=True)
        git("init", "-q", "-b", "main")
        for text, tag in ((BAD, "before"), (GOOD, "after")):
            self.write("repo/gate.py", text)
            git("add", "-A")
            git("commit", "-qm", tag)
            git("tag", tag)
        self.write("req.csv", 'id,text,kind,priority\nREQ-1,"The gateway shall refuse a length above 32 with error 2.",requirement,high\nREQ-2,"The gateway shall be fast and user-friendly.",requirement,low\n'
                   'SR 3.5,"The gateway shall check the syntax and content of every input.",,medium\nSF-1,"When the sensor fails, the valve shall close within 2 seconds.",safety,critical\n')
        self.do("init", "--project", "Test")

    def write(self, name, text):
        path = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def do(self, *a):
        return run(sys.executable, VERIFY, "--db", self.db, *a)

    def track(self, *a):
        return run(sys.executable, TRACK, "--db", os.path.join(self.d, "poam.db"), *a)

    def plan(self, *claims, who=("--by", "Planner bot", "--agent", "--why", "It is my part of the plan", "--model", "A 1", "--session", "p"), share=0):
        return self.do("plan", self.write("plan.json", json.dumps({"repeat_share": share, "claims": claims})), *who)

    def state(self, id_):
        out = self.do("status")[1]
        return next((re.sub(r"\s{2,}", "|", x).split("|")[1] for x in out.splitlines() if x.startswith(id_)), None)


def claim(id_="REQ-1", **more):
    limit = {"case": "limit", "method": "test", "steps": "Ask the gateway for a length of 33.", "command": "python3 gate.py 33", "expect": "error 2", "expect_exit": 2, "expect_text": "error 2", "control": "python3 gate.py 5", "environment": "test"}
    return dict({"id": id_, "independence": "fresh-session", "criterion": "A length of 33 gives error 2, and 32 gives an answer.",
                 "checks": [limit, dict(limit, case="normal", steps="Ask the gateway for a length of 32.", command="python3 gate.py 32", expect="an answer", expect_exit=0, expect_text="answer", control="python3 gate.py 33")]}, **more)


AI = ("--by", "Verifier bot", "--agent", "--why", "It is my part of the plan", "--model", "B 2", "--session", "s1")


def planning(d):
    c = Case(d)
    code, out = c.do("collect", "--requirements", c.write("twice.csv", "id,text\nA-1,The thing shall work.\nA-1,The thing shall stop.\n"))
    expect("a requirement list with an ID used twice is refused", code == 1 and "used twice" in out, out)
    code, out = c.do("collect", "--requirements", c.write("r.md", "# Needs\n\n- REQ-7: The pump shall stop when the tank is empty.\n- REQ-8: The pump shall restart after 10 seconds.\n"))
    expect("requirements are read from a text document", code == 0 and "2 requirement" in out, out)
    code, out = c.do("collect", "--requirements", os.path.join(d, "req.csv"))
    expect("a requirement nobody can measure is pointed out", "ASK ABOUT REQ-2" in out and "fast" in out and "ASK ABOUT REQ-1" not in out, out)
    kinds = {r[0]: r[1] for r in sqlite3.connect(c.db).execute("SELECT id, kind FROM claims")}
    expect("security and safety requirements are told apart", kinds["SR 3.5"] == "security" and kinds["SF-1"] == "safety", kinds)
    c.do("questions", "--out", c.out)
    page = open(os.path.join(c.out, "verification-questions.md")).read()
    expect("the person is asked about independence, criteria, environments and repeats", all(x in page for x in ("other-model", "When is each claim true", "Never in production", "second tester", "Which roles do you give to AIs")), page)
    expect("results folders keep themselves out of git", os.path.exists(os.path.join(c.out, ".gitignore")))
    for name, change, want in (("a plan without a criterion is refused", {"criterion": ""}, "criterion is missing"), ("a criterion that is not measurable is refused", {"criterion": "The gateway reacts fast and in an appropriate way."}, "not measurable"),
                               ("independence has to be chosen by a person", {"independence": ""}, "choose the independence"), ("another model needs to know the first one", {"independence": "other-model"}, "which model did the earlier work")):
        code, out = c.plan(claim(**change))
        expect(name, code == 1 and want in out, out)
    one = claim()["checks"][0]
    for name, change, want in (("a check without a control is refused", {"control": ""}, "give a control"), ("a check in production needs a reason", {"environment": "production"}, "has to allow that"), ("an unknown environment name is refused", {"environment": "live"}, "is not one of")):
        code, out = c.plan(claim(checks=[dict(one, **change)]))
        expect(name, code == 1 and want in out, out)
    code, out = c.plan(claim(checks=[claim()["checks"][1]]))
    expect("only normal cases are not enough", code == 1 and "only normal cases" in out, out)
    code, out = c.plan(claim("SF-1", criterion="The valve is closed 2 seconds after the sensor fails."))
    expect("a safety claim needs a fault case", code == 1 and "fault case" in out, out)
    c.plan(claim())
    code, out = c.do("run", *AI, "--repo", c.repo, "--out", c.out)
    expect("nothing runs before a person approved the plan", code == 1 and "has to be approved first" in out, out)
    expect("an AI cannot approve the plan", c.do("approve", *AI)[0] == 1)
    expect("the writer of the plan cannot approve it under the same name", c.do("approve", "--by", "planner bot")[0] == 1)
    code, out = c.do("approve", "--by", "Dana Lee")
    expect("a person approves and locks it", code == 0 and "locked" in out, out)
    sqlite3.connect(c.db, isolation_level=None).execute("UPDATE claims SET criterion='anything goes here today' WHERE id='REQ-1'")
    code, out = c.do("run", *AI, "--repo", c.repo, "--out", c.out)
    expect("a plan changed after approval stops the work", code == 1 and "changed after" in out, out)
    expect("audit sees the changed plan", c.do("audit")[0] == 1)


def working(d):
    c = Case(d)
    c.do("collect", "--requirements", os.path.join(d, "req.csv"))
    c.plan(claim(), share=50)
    c.do("approve", "--by", "Dana Lee")
    expect("an AI has to state model and session", c.do("run", "--by", "Verifier bot", "--agent", "--repo", c.repo, "--out", c.out)[0] == 1 or "has to state" in c.do("run", "--by", "Verifier bot", "--agent", "--repo", c.repo, "--out", c.out)[1])
    code, out = c.do("run", *AI, "--repo", c.repo, "--out", c.out)
    expect("the checks run on a copy and pass", out.count("pass ") == 2, out)
    expect("a pass by an AI alone is not verified", c.state("REQ-1") == "not finished", c.do("status"))
    code, out = c.do("review", "REQ-1", "accept", "--by", "Dana Lee")
    expect("a person cannot accept it before repeating the chosen check", code == 1 and "a person repeats it" in out, out)
    todo = re.findall(r"(REQ-1/\d): a person repeats", c.do("todo")[1])
    expect("at least one check is chosen for a person", len(todo) == 1, todo)
    proof = c.write("photo.txt", "seen on the test bench")
    expect("a result without evidence is refused", c.do("record", todo[0], "pass", "--observed", "saw the answer on screen", "--evidence", "/nope", "--by", "Sam Ortiz")[0] == 1)
    c.do("record", todo[0], "pass", "--observed", "saw the expected answer on screen", "--evidence", proof, "--by", "Sam Ortiz")
    expect("then it waits for a review", c.state("REQ-1") == "needs review", c.do("status"))
    expect("an AI cannot review", c.do("review", "REQ-1", "accept", *AI)[0] == 1)
    expect("the AI's name cannot review either", c.do("review", "REQ-1", "accept", "--by", "Verifier bot")[0] == 1)
    c.do("review", "REQ-1", "accept", "--by", "Dana Lee")
    expect("a person accepts it, and it is verified", c.state("REQ-1") == "verified", c.do("status"))
    code, out = c.do("next")
    expect("a verified requirement goes on to validation", "validation:intended-use" in out, out)
    code, out = c.do("report", "--out", os.path.join(d, "rep"))
    page = open(os.path.join(d, "rep", "verification-report.md")).read()
    expect("the report says plainly that not everything is verified", code == 1 and "1 of 4 claims" in page and "SF-1" in page and "Dana Lee" in page, page)
    expect("the report also comes as data", len(json.load(open(os.path.join(d, "rep", "verification-report.json")))["claims"]) == 4)
    expect("audit agrees with a record nobody touched", c.do("audit")[0] == 0, c.do("audit"))
    c.write("photo.txt", "changed later")
    expect("evidence changed later is noticed", "was changed after" in c.do("audit")[1])
    db = sqlite3.connect(c.db, isolation_level=None)
    db.execute("UPDATE results SET result='pass', observed='edited'")
    expect("an edited result is noticed", "do not match the history" in c.do("audit")[1])
    try:
        db.execute("DELETE FROM history")
        gone = True
    except sqlite3.Error:
        gone = False
    expect("the history cannot be deleted", not gone)


def rigor(d):
    c = Case(d)
    c.do("collect", "--requirements", os.path.join(d, "req.csv"))
    blind = [dict(claim()["checks"][0], command="python3 -c \"print('error 2'); raise SystemExit(2)\"", control="python3 -c \"print('error 2'); raise SystemExit(2)\"")]
    c.plan(claim(checks=blind))
    c.do("approve", "--by", "Dana Lee")
    code, out = c.do("run", *AI, "--repo", c.repo, "--out", c.out)
    expect("a check that passes on everything is inconclusive", "inconclusive" in out and "cannot tell good from bad" in out, out)
    expect("inconclusive is never verified", c.state("REQ-1") == "not finished")
    c.plan(claim(checks=[dict(k, version="before") for k in claim()["checks"]]))
    expect("a new plan needs a new approval", c.do("run", *AI, "--repo", c.repo, "--out", c.out)[0] == 1)
    c.do("approve", "--by", "Dana Lee")
    code, out = c.do("run", *AI, "--repo", c.repo, "--out", c.out)
    expect("a requirement that is not met fails", "fail  " in out, out)
    expect("a failure is repeated by a person before it counts", "because it failed" in c.do("todo")[1], c.do("todo"))
    proof = c.write("p.txt", "x")
    c.do("record", "REQ-1/1", "pass", "--observed", "it looked fine to me", "--evidence", proof, "--by", "Sam Ortiz")
    expect("two different results are a disagreement, not a pass", c.state("REQ-1") == "disagreement", c.do("status"))
    expect("a disagreement cannot be accepted", c.do("review", "REQ-1", "accept", "--by", "Dana Lee")[0] == 1)
    c.do("record", "REQ-1/1", "fail", "--observed", "looked again, it answers and gives no error", "--evidence", proof, "--by", "Sam Ortiz")
    c.do("record", "REQ-1/2", "inconclusive", "--observed", "could not tell from this", "--evidence", proof, "--by", "Sam Ortiz")
    expect("a failure that a person saw too is enough, whatever another check says", c.state("REQ-1") == "needs review" and "claim is false" in c.do("todo")[1], c.do("todo"))
    code, out = c.do("review", "REQ-1", "repeat", "--by", "Dana Lee", "--reason", "find out why they differ")
    expect("a person asks for a repeat, and the old results stay in the record", code == 0 and c.state("REQ-1") == "not finished" and sqlite3.connect(c.db).execute("SELECT COUNT(*) FROM results WHERE live=0").fetchone()[0] >= 2, out)
    # a person has to do it, and safety
    fault = {"case": "fault", "method": "demonstration", "steps": "Unplug the sensor on the test bench and time the valve.", "expect": "closed within 2 seconds", "environment": "test"}
    c.plan(claim("REQ-1", independence="other-person"), {"id": "SF-1", "independence": "other-person", "criterion": "The valve is closed 2 seconds after the sensor is unplugged.", "checks": [fault]})
    expect("a safety plan needs the functional safety role", c.do("approve", "--by", "Dana Lee")[0] == 1)
    c.do("approve", "--by", "Kim Roy", "--role", "functional-safety")
    code, out = c.do("run", *AI, "--repo", c.repo, "--out", c.out)
    expect("an AI does not do what a person has to do", "a person has to do this" in out, out)
    c.do("record", "SF-1/1", "pass", "--observed", "valve closed after 1.2 seconds", "--evidence", proof, "--by", "Sam Ortiz")
    expect("a safety result needs a functional safety review", c.do("review", "SF-1", "accept", "--by", "Dana Lee")[0] == 1 and c.do("review", "SF-1", "accept", "--by", "Kim Roy", "--role", "functional-safety")[0] == 0 and c.state("SF-1") == "verified")


def finding(n, rule="C-MEM-06"):
    return {"fingerprint": f"{n:016x}", "rule": rule, "cwe": "CWE-787", "title": f"Defect {n}", "file": "gate.py", "line": n, "end_line": n, "scope": "x"}


def poam(d):
    c = Case(d)
    c.track("init", "--project", "Test")
    c.track("import", c.write("results.json", json.dumps({"results": [{"finding": finding(1), "result": "confirmed"}, {"finding": finding(2), "result": "inconclusive"}, {"finding": finding(3), "result": "not_reproduced"}, {"finding": finding(4), "result": "confirmed"}]})), "--by", "Finder bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    proof = c.write("fix.txt", "the fix")
    c.track("plan", "1", "--fix-by", "person", "--found-in", "test", "--fix-in", "test", "--by", "Dana Lee")
    code, out = c.track("fixed", "1", "--evidence", proof, "--by", "Fixer Pat")
    code, out = c.do("collect", "--only-unsettled", "--poam", os.path.join(d, "poam.db"))
    expect("fixes to test, unclear findings and rejected ones are collected; proven open ones are not", "1 fix" in out and "2 finding" in out, out)
    expect("the earlier result stays hidden", "hidden until" in c.do("status")[1] and "not_reproduced" not in c.do("status")[1], c.do("status"))
    fix = claim("PL-0001", criterion="A length of 33 gives error 2 after the fix and an answer before it.")
    code, out = c.plan(fix)
    expect("a fix has to be checked on the version before it, and differently", "needs fails_on" in out and "how it differs" in out, out)
    fix["checks"][0].update(fails_on="before", version="after", differs_from_earlier_test="Runs the whole program instead of one function")
    c.plan(fix)
    c.do("approve", "--by", "Dana Lee")
    code, out = c.do("run", "--by", "Finder bot", "--agent", "--why", "It is my part of the plan", "--model", "A 1", "--session", "x", "--repo", c.repo, "--out", c.out)
    expect("the one who found it cannot verify it", "did the earlier work" in out, out)
    code, out = c.do("run", *AI, "--repo", c.repo, "--out", c.out)
    expect("the check fails before the fix and passes after it", out.count("pass  ") == 2, out)
    expect("now the earlier result is shown for comparison", "earlier: status fixed" in c.do("status")[1], c.do("status"))
    for k in re.findall(r"(PL-0001/\d): a person", c.do("todo")[1]):
        c.do("record", k, "pass", "--observed", "same answer on my computer", "--evidence", proof, "--by", "Sam Ortiz")
    expect("the one who fixed it cannot review", c.do("review", "PL-0001", "accept", "--by", "fixer  pat")[0] == 1)
    c.do("review", "PL-0001", "accept", "--by", "Dana Lee")
    code, out = c.do("push", "--poam", os.path.join(d, "poam.db"), "--report", proof, *AI)
    expect("nothing reaches the POA&M before a person signed the run", code == 1 and "no person signed" in out, out)
    expect("an AI cannot sign the run", c.do("signoff", *AI)[0] == 1)
    c.do("signoff", "--by", "Dana Lee")
    c.do("report", "--out", os.path.join(d, "rep"))
    code, out = c.do("push", "--poam", os.path.join(d, "poam.db"), "--report", os.path.join(d, "rep", "verification-report.json"), *AI)
    show = c.track("list")[1]
    expect("the POA&M gets the result and still asks for its final review", "final review is next" in out and "final_review" in show and "closed" not in show, out + show)
    expect("the POA&M history is intact", c.track("audit")[0] == 0)
    # another model
    c.plan(claim("PL-0002", independence="other-model", made_by_model="Alpha 1", criterion="Defect 2 can be shown with a length of 33.", checks=[dict(claim()["checks"][0], differs_from_earlier_test="Uses the program and not the function")]))
    c.do("approve", "--by", "Dana Lee")
    code, out = c.do("run", "PL-0002", "--by", "Bot 3", "--agent", "--why", "It is my part of the plan", "--model", "alpha 2 pro", "--session", "z", "--repo", c.repo, "--out", c.out)
    expect("the same family of model is not another model", "needs another model" in out, out)
    # a failed fix goes back
    c.track("plan", "4", "--fix-by", "person", "--found-in", "test", "--fix-in", "test", "--by", "Dana Lee")
    c.track("fixed", "4", "--evidence", proof, "--by", "Fixer Pat")
    c.do("collect", "--only-unsettled", "--poam", os.path.join(d, "poam.db"))
    bad = claim("PL-0004", criterion="A length of 99 gives an answer with exit code 0.", checks=[dict(claim()["checks"][0], command="python3 gate.py 99", expect_exit=0, expect_text="answer", control="python3 gate.py 98", fails_on="after", version="after", differs_from_earlier_test="Runs the whole program with another length")])
    c.plan(bad)
    c.do("approve", "--by", "Dana Lee")
    c.do("run", "PL-0004", *AI, "--repo", c.repo, "--out", c.out)
    for k in re.findall(r"(PL-0004/\d): a person", c.do("todo")[1]):
        c.do("record", k, "fail", "--observed", "error 2 instead of an answer", "--evidence", proof, "--by", "Sam Ortiz")
    c.do("review", "PL-0004", "accept", "--by", "Dana Lee")
    code, out = c.do("next", "--handoffs", os.path.join(d, "hand"))
    expect("a failed claim goes back to the skill it came from, with a handoff", "defect-testing:c (c-security-defect-testing)" in out and any(x.endswith(".json") for x in os.listdir(os.path.join(d, "hand"))), out)
    c.do("signoff", "--by", "Dana Lee")
    c.do("report", "--out", os.path.join(d, "rep"))
    c.do("push", "--poam", os.path.join(d, "poam.db"), "--report", os.path.join(d, "rep", "verification-report.json"), *AI)
    expect("a failed verification opens the item again", re.search(r"PL-0004\s+\w+\s+open", c.track("list")[1]), c.track("list"))


def second_look(d):
    c = Case(d)
    ours = c.write("ours.json", json.dumps({"findings": [finding(10), finding(20)]}))
    theirs = c.write("t.sarif", json.dumps({"runs": [{"results": [{"ruleId": "X1", "message": {"text": "Overflow"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/gate.py"}, "region": {"startLine": 11}}}]},
                                                             {"ruleId": "X2", "message": {"text": "Leak"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "gate.py"}, "region": {"startLine": 90}}}]}]}]}))
    code, out = c.do("compare", ours, theirs)
    expect("a second analyzer is compared, and what only it found becomes a claim", "1 in both, 1 only in ours, 1 only in theirs" in out and "DIFF-" in c.do("status")[1], out)
    code, out = c.do("collect", "--gaps-of", "c-security-defect-testing")
    expect("gaps that another skill left become claims", "C-GAP-06" in c.do("status")[1], out)
    code, out = c.do("next")
    expect("each open gap names the skill or person that closes it", re.search(r"[a-z]+-testing:[a-z-]+", out) and "a person" in out, out)
    c.do("collect", "--requirements", os.path.join(d, "req.csv"))
    with open(os.path.join(SKILL, "assets", "plan-example.json")) as fh:
        form = json.load(fh)
    form["claims"][0]["id"] = "REQ-1"
    code, out = c.plan(*form["claims"])
    expect("the example plan in assets is accepted", code == 0, out)
    c.do("approve", "--by", "Dana Lee")
    code, out = c.do("collect", "--requirements", c.write("new.csv", "id,text\nREQ-1,The gateway shall refuse a length above 64 with error 2.\n"))
    expect("a changed requirement ends what was approved and verified before", "CHANGED REQ-1" in out and c.state("REQ-1") == "not planned" and c.do("run", *AI, "--out", c.out)[0] == 1, out)
    c.db = os.path.join(d, "fresh.db")
    c.do("init", "--project", "Fresh")
    code, out = c.do("collect", "--requirements", os.path.join(SKILL, "assets", "requirements-template.csv"))
    expect("the requirements template is understood", code == 0 and "1 security requirement" in out and "1 safety requirement" in out, out)


def ai_roles(d):
    """A person gives every role to AIs, and signs once."""
    c = Case(d)
    who = lambda name, session, model="C 3": ("--by", name, "--agent", "--why", "It is my part of the plan", "--model", model, "--session", session)
    c.do("collect", "--requirements", os.path.join(d, "req.csv"))
    c.plan(claim(checks=[dict(claim()["checks"][0], second_command="python3 gate.py 99", second_control="python3 gate.py 1"), claim()["checks"][1]]), share=100)
    good = ("--reason", "Criteria are exact, cases cover the limit, controls can fail, steps are repeatable, runs in test only")
    code, out = c.do("approve", *who("Approver bot", "s-app"), *good)
    expect("an AI cannot approve until a person gave it that role", code == 1 and "no person gave the approver role" in out, out)
    expect("an AI cannot give itself a role", c.do("roles", "--approver", "ai", *AI)[0] == 1)
    code, out = c.do("roles", "--by", "Dana Lee", "--approver", "ai", "--tester", "ai", "--reviewer", "ai")
    expect("a person gives the roles to AIs", code == 0 and "reviewer: ai" in out, out)
    expect("the planner's session cannot approve under another name", c.do("approve", *who("Approver bot", "p"), *good)[0] == 1)
    expect("an AI approver has to say what it checked", c.do("approve", *who("Approver bot", "s-app"), "--reason", "looks good")[0] == 1)
    expect("an AI approves the plan", c.do("approve", *who("Approver bot", "s-app"), *good)[0] == 0)
    c.do("run", *AI, "--repo", c.repo, "--out", c.out)
    expect("now another AI is asked to repeat", "another AI, in its own session" in c.do("todo")[1], c.do("todo"))
    code, out = c.do("run", "--second", *who("Second bot", "s1"), "--repo", c.repo, "--out", c.out)
    expect("the first tester's session cannot be the second tester", code == 1 and "session of its own" in out, out)
    code, out = c.do("run", "--second", *who("Second bot", "s2"), "--repo", c.repo, "--out", c.out)
    text = open(os.path.join(c.out, "REQ-1_1-Second_bot.txt")).read()
    expect("the second AI tests in its own way", out.count("pass  ") == 2 and "gate.py 99" in text, out + text)
    review = lambda name, session, reason="The output shows error 2 for a length of 33; a wrong byte order would not be seen", quote="exit code: 2": c.do("review", "REQ-1", "accept", *who(name, session), "--reason", reason, "--quote", quote)
    expect("a tester cannot review", review("Second bot", "s9")[0] == 1 and review("Reviewer bot", "s2")[0] == 1)
    expect("an AI reviewer needs a real reason", review("Reviewer bot", "s3", reason="all good")[0] == 1)
    expect("an AI reviewer has to quote the evidence", "word for word" in review("Reviewer bot", "s3", quote="everything passed nicely")[1])
    expect("an AI accepts the result", review("Reviewer bot", "s3")[0] == 0 and c.state("REQ-1") == "verified", c.do("todo"))
    c.do("report", "--out", os.path.join(d, "rep"))
    page = open(os.path.join(d, "rep", "verification-report.md")).read()
    expect("the report names each AI with its role, and that no person signed yet", "Reviewer bot (C 3, session s3): reviewer" in page and "Approver bot (C 3, session s-app): approver" in page and "NOT SIGNED YET" in page and "given by Dana Lee" in page, page)
    c.do("signoff", "--by", "Dana Lee")
    c.do("report", "--out", os.path.join(d, "rep"))
    expect("a person signs once for the run", "Dana Lee signed this state" in open(os.path.join(d, "rep", "verification-report.md")).read())
    c.do("review", "REQ-1", "repeat", *who("Reviewer bot", "s3"), "--reason", "The photo and the output name different versions of the program", "--quote", "exit code: 2")
    c.do("report", "--out", os.path.join(d, "rep"))
    expect("a later change takes the signature away", "NOT SIGNED YET" in open(os.path.join(d, "rep", "verification-report.md")).read())
    c.do("run", *AI, "--repo", c.repo, "--out", c.out)
    c.do("review", "REQ-1", "repeat", *who("Reviewer bot", "s3"), "--reason", "The photo and the output still name different versions of it", "--quote", "exit code: 2")
    c.do("run", *AI, "--repo", c.repo, "--out", c.out)
    code, out = c.do("review", "REQ-1", "repeat", *who("Reviewer bot", "s3"), "--reason", "The photo and the output still name different versions of it", "--quote", "exit code: 2")
    expect("AIs cannot go around in circles: a person gets it after two repeats", code == 1 and "a person has to look" in out, out)
    expect("audit agrees", c.do("audit")[0] == 0, c.do("audit"))
    # safety, production and people-only claims
    fault = {"case": "fault", "method": "demonstration", "steps": "Unplug the sensor on the test bench and time the valve.", "expect": "closed within 2 seconds", "environment": "test"}
    c.plan({"id": "SF-1", "independence": "other-model", "made_by_model": "Zeta 1", "criterion": "The valve is closed 2 seconds after the sensor is unplugged.", "checks": [fault]})
    expect("a safety plan is still approved by a functional safety person", c.do("approve", *who("Approver bot", "s-app"), *good)[0] == 1)
    c.do("approve", "--by", "Kim Roy", "--role", "functional-safety")
    video = c.write("log.txt", "video of the bench: valve closed after 1.2 seconds")
    a = c.do("record", "SF-1/1", "pass", "--observed", "video shows the valve closed after 1.2 seconds", "--evidence", video, *who("Video bot", "s5"))
    b = c.do("record", "SF-1/1", "pass", "--observed", "closed between second 3.1 and 4.3 of the video", "--evidence", video, *who("Video bot 2", "s6"))
    expect("AIs can test a safety claim, for example from a recording", a[0] == 0 and b[0] == 0 and c.state("SF-1") == "needs review", a[1] + b[1])
    expect("a functional safety person accepts it", c.do("review", "SF-1", "accept", *who("Reviewer bot", "s3"), "--reason", "The video shows the valve closing within the time that is allowed", "--quote", "valve closed after")[0] == 1
           and c.do("review", "SF-1", "accept", "--by", "Kim Roy", "--role", "functional-safety")[0] == 0)

def human_work(d):
    c = Case(d)
    c.track("init", "--project", "Test")
    c.track("import", c.write("results.json", json.dumps({"results": [{"finding": finding(n), "result": "confirmed"} for n in (1, 2, 3)]})), "--by", "Finder bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    c.track("decide", "2", "accept-risk", "--by", "Rob Hill", "--reason", "one user, offline", "--until", "2099-01-01")
    c.track("plan", "1", "--fix-by", "person", "--found-in", "test", "--fix-in", "test", "--by", "Dana Lee")
    c.track("fixed", "1", "--evidence", c.write("f.txt", "x"), "--by", "Fixer Pat")
    c.track("applied", "1", "test", "--by", "Ops Ann")
    code, out = c.do("collect", "--poam", os.path.join(d, "poam.db"), "--work", c.write("work.csv", "id,work,who,result,priority\nREV-1,Code review of gate.py,Lee Park,no findings,high\n"))
    rows = {r[0]: r[1] or "" for r in sqlite3.connect(c.db).execute("SELECT id, made_by FROM claims")}
    expect("work of people is collected: fixes, places, decisions and reviews", "Fixer Pat" in rows["PL-0001"] and rows["PL-0001-PLACE"] == "Ops Ann" and rows["PL-0002-DECISION"] == "Rob Hill" and rows["REV-1"] == "Lee Park", rows)
    expect("work of other skills is collected too, also what they call proven", rows["PL-0003"] == "Finder bot", rows)
    code, out = c.do("collect", "--work", c.write("w2.csv", "id,work,who\nREV-2,Somebody looked at it,\n"))
    expect("work without a name is refused", code == 1 and "has no who" in out, out)
    c.plan(claim("REV-1", criterion="A length of 33 gives error 2, as the review says.", checks=[dict(claim()["checks"][0], differs_from_earlier_test="Runs the program instead of reading the code")]))
    c.do("approve", "--by", "Dana Lee")
    expect("a person cannot verify their own review", "did the earlier work" in c.do("run", "--by", "lee park", "--repo", c.repo, "--out", c.out)[1])
    c.plan(claim("REV-1", criterion="A length of 33 gives error 2, as the review says.", production_allowed_reason="Sunday 02:00, stopped with the main switch", checks=[dict(claim()["checks"][0], environment="production: Line 2", differs_from_earlier_test="Runs the program instead of reading the code")]))
    c.do("roles", "--by", "Dana Lee", "--approver", "ai")
    code, out = c.do("approve", "--by", "Approver bot", "--agent", "--why", "It is my part of the plan", "--model", "C 3", "--session", "s9", "--reason", "Criteria are exact, cases cover the limit, controls can fail, and steps are repeatable")
    expect("an AI cannot approve work in production by itself", code == 1 and "in production" in out, out)
    c.do("approve", "--by", "Dana Lee")
    expect("an AI does not run in production without permission", "runs in production" in c.do("run", *AI, "--repo", c.repo, "--out", c.out)[1])
    c.do("roles", "--by", "Dana Lee", "--ai-in-production", "Sunday 02:00 to 04:00, stopped with the main switch")
    expect("an AI verifies the work of a person", "pass  " in c.do("run", *AI, "--repo", c.repo, "--out", c.out)[1])


if __name__ == "__main__":
    for part in (planning, working, rigor, poam, second_look, ai_roles, human_work):
        with tempfile.TemporaryDirectory() as folder:
            part(folder)
    print(f"{sum(checks)} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
