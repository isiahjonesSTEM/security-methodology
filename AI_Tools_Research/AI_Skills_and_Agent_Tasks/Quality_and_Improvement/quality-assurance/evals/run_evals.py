#!/usr/bin/env python3
"""Test the skill's own tool: the plan, effort, roles, measured AIs, what is always a finding, and the records of other skills.

  python3 evals/run_evals.py

Everything runs in temporary folders on this computer. Names, plants, models and results are invented."""
import csv
import datetime as dt
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.join(HERE, "..", "..", "..")
ASSETS = os.path.join(HERE, "..", "assets")
TOOL = {k: os.path.join(TOP, *p.split("/")) for k, p in {"qa": "Quality_and_Improvement/quality-assurance/scripts/qa.py", "qc": "Quality_and_Improvement/quality-control/scripts/qc.py", "capa": "Quality_and_Improvement/corrective-action/scripts/capa.py",
        "verify": "Verification_and_Validation/independent-verification/scripts/verify.py", "track": "Workflow_and_Traceability/poam-and-traceability/scripts/tracker.py"}.items()}
sys.path.insert(0, os.path.dirname(TOOL["qa"]))
import qa       # noqa: E402
D = lambda days: (dt.date.today() + dt.timedelta(days=days)).isoformat()
AI = ("--agent", "--why", "It is my part of the plan", "--model", "B 2", "--session", "s1")
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}")


ITEMS = "id,what,kind,consequence,owner,protection,parts,leads_to,last_look,works\n"
CRIT = "id,item,criterion,lens,how,evidence,never,source,priority\n"
ROLE = "id,who,role,for,team,deputy,until,account,skill,skill_until\n"
WORK = "id,item,what,made_by,version,made_with,made_on,tested_by,tested_with,tested_on,tested_version,place,result,approved_by,approved_on,released_by,released_with,released_on,evidence,gate,gate_evidence,open_point,owner,until,closed,because,instructions,sessions\n"
MODEL = "id,model,maker,work,planted,found,on,measured_by,evidence,critical_missed,instructions\n"
BASE = (ITEMS + f"HI,Dry-run stop,logic,injury,Dana Lee,yes,Ladder,,{D(-9)},\nMID,Gateway,code,equipment,Dana Lee,no,Python,,{D(-9)},QC-GW-*\nLOW,Report,document,data,Dana Lee,no,,,,\n",
        CRIT + "C-1,*,Every change is on the list with a number,safety;quality;security,Compare the lists,The list,,Contract,\nC-2,HI;MID,The output never moves without a command,safety,Try it on the bench,Log,yes,Risk assessment,\n",
        ROLE + "R-1,Dana Lee,owner;releaser,*,plant,Rob Hill,,person,Letter,\nR-2,Sam Ortiz,functional-safety;approver,*,safety,Ana Ruiz,,person,Certificate,\nR-3,Pat Maker,maker,*,controls,,,person,Course,\nR-4,Kim Novak,tester,*,test,,,person,Course,\nR-5,Ana Ruiz,process-owner,*,quality,Rob Hill,,person,Course,\nR-6,build-bot,maker,*,controls,,,script,,\nR-7,Lee Park,tester,*,controls,,,person,Course,\n",
        "id,what,for,evidence,released_by\nG-1,Before loading,*,A result for each criterion,Dana Lee\n")
GOOD = dict(item="MID", what="A change", made_by="Pat Maker", version="1.1", made_on=D(-3), tested_by="Kim Novak", tested_on=D(-2), tested_version="1.1", place="bench", result="pass", approved_by="Sam Ortiz", approved_on=D(-2), released_by="Dana Lee", released_on=D(-1), evidence="log 1.1", gate="G-1", gate_evidence="results 1.1", because="planned")


class Case:
    def __init__(self, d, plan=True, scope=()):
        self.d = tempfile.mkdtemp(dir=d)
        self.do("init", "--project", "Test plant", *(("--as",) + scope if scope else ()))
        self.proof = self.write("proof.txt", "signed")
        if plan:
            for k, t in zip(("items", "criteria", "roles", "gates"), BASE):
                self.load(k, t)
            self.approve()

    def approve(self, on=D(-8)):
        a = self.do("approve", "--by", "Dana Lee", "--on", on, "--evidence", self.proof)
        return a, self.do("approve", "--by", "Sam Ortiz", "--role", "functional-safety", "--on", on, "--evidence", self.proof)

    def write(self, name, text):
        path = os.path.join(self.d, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def run(self, tool, db, *a):
        p = subprocess.run([sys.executable, TOOL[tool], "--db", os.path.join(self.d, db), *map(str, a)], capture_output=True, text=True, encoding="utf-8", errors="replace")
        return p.returncode, p.stdout + p.stderr

    def do(self, *a):
        return self.run("qa", "a.db", *a)

    def load(self, kind, text, *who):
        return self.do("load", kind, self.write(f"{kind}.csv", text), *(who or ("--by", "Planner")))

    def work(self, id_="W", **k):
        x = dict(GOOD, id=id_, **k)
        head = WORK.strip().split(",")
        path = os.path.join(self.d, "w.csv")
        with open(path, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(head)
            w.writerow([x.get(h, "") for h in head])
        return self.do("load", "work", path, "--by", "Planner")

    def rules(self, about="W"):
        return {m[1] for m in re.finditer(rf"^(?:ALWAYS A FINDING|FOUND)  {re.escape(about)} (\S+) \[", self.do("compare")[1], re.M)}

    def decide(self, rule, by, until=D(60), reason="The spare tester is ill and the bench is booked", work="W", evidence=None):
        return self.do("decide", work, rule, "--reason", reason, "--evidence", evidence or self.proof, "--until", until, "--by", by)

    def measure(self, model="B 2", maker="Maker B", work="code", planted=20, found=19, on=D(-5), crit=0, inst="", id_=None):
        return self.load("models", MODEL + f"{id_ or model + work},{model},{maker},{work},{planted},{found},{on},Ana Ruiz,{self.proof},{crit},{inst}\n")


def library(d):
    lists = {x["id"]: x["items"] for x in qa.LIB["lists"]}
    expect("the lists are complete", {k: len(x) for k, x in lists.items()} == {"4-1": 47, "2-1": 11, "SSDF": 19, "QAP": 64}, {k: len(x) for k, x in lists.items()})
    expect("each check has an official name, a question, evidence and a way to look at it", all(c["name"] and c["ask"].endswith(("?", ".")) and c["look"] and c["how"] in qa.LIB["how"] for c in qa.CHECK.values()))
    expect("each check that is not only for people has a rule, and each rule exists", all(bool(c["rule"]) == (c["how"] != "person") and (not c["rule"] or c["rule"] in qa.RULES) for c in qa.CHECK.values()))
    expect("every check has a crosswalk with ID and official name", all(len(qa.crosswalk([i])) >= 4 and all(re.match(r"\S+( \d\S*)? \S", x["requirement"]) for x in qa.crosswalk([i])) for i in qa.CHECK))
    expect("our own conditions point to public requirements that exist", all(set(c["near"]) <= set(qa.CHECK) and c["near"] for c in lists["QAP"]))
    expect("public requirements are described in our own words", all(c["wants"] and c["wants"] != c["name"] for k in ("4-1", "2-1", "SSDF") for c in lists[k]))
    with open(os.path.join(TOP, "Engineering_References", "weakness-prevention", "assets", "crosswalk.json"), encoding="utf-8") as fh:
        names = json.load(fh)["names"]
    bad = [i for t in qa.LIB["topics"].values() for i, n in t["crosswalk"]["NIST SP 800-53 Rev. 5"].items() if names["NIST SP 800-53 Rev. 5"].get(i, n) != n] + [c["id"] for c in lists["4-1"] if names["ISA/IEC 62443-4-1"].get(c["id"]) != c["name"]]
    expect("IDs and names agree with the crosswalk of the reference skills", not bad, bad)
    code, out = Case(d, False).do("checks", "--list", "4-1", "--topic", "GATE")
    expect("checks can be listed by source and topic", code == 0 and "SM-12" in out and "QAP-31" not in out, out[:300])
    c = Case(d, False, ("owner",))
    expect("a project gets only the lists that fit", "found: 0\nopen: 75\n" in c.do("status")[1] and len(qa.CHECK) == 141, c.do("status")[1])
    expect("an owner of a plant gets 62443-2-1 and not 4-1", "is not one of the checks" in c.do("answer", "SM-1", "na", "--observed", "we do not make products", "--by", "X")[1])


def plan(d):
    c = Case(d, False)
    expect("a plan without items cannot be approved", c.do("approve", "--by", "Dana Lee")[0] == 1)
    out = c.load("items", BASE[0])[1]
    expect("the effort follows the worst that can happen", all(x in out for x in ("HI: high", "MID: medium", "LOW: low")), out)
    out = c.load("items", ITEMS + "Q,A box,device,data,Dana Lee,,,,,\n")[1]
    expect("what nobody knows about a protection counts as one", "Q: high effort. Nobody knows" in out, out)
    c.do("drop", "items", "Q", "--reason", "It is not used here", "--by", "Dana Lee")
    expect("unknown words are refused", all(c.load("items", ITEMS + f"Z,A thing,{k},{h},Dana Lee,no,,,,\n")[0] == 1 for k, h in (("thing", "data"), ("code", "bad"))))
    expect("unknown columns are refused", "unknown columns" in c.load("gates", "id,what,for,evidence,color\nG,x,*,y,red\n")[1])
    c.load("criteria", CRIT + "C-1,HI,The pump stops fast,safety,Look,Log,,,\n")
    out = c.do("plan")[1]
    for name, text in (("a vague criterion", "cannot be measured (fast)"), ("an item without a criterion", "MID: nobody wrote down"), ("a missing view", "HI: no criterion about quality, security"), ("that nobody said what must never happen", "HI: no criterion says what must never happen"),
                       ("a missing gate", "no gate"), ("a missing role", "nobody has the role functional-safety"), ("a missing source", "C-1: where does it come from"), ("lists without an owner", "Duties to report")):
        expect(f"the plan names {name}", text in out, out)
    c.load("criteria", CRIT + "C-1,HI,The pump stops nicely,safety,Look,Log,,,\n")
    expect("a criterion needs a number or an exact yes or no", "no number, and no exact yes or no" in c.do("plan")[1])
    for k, t in zip(("items", "criteria", "roles", "gates"), BASE):
        c.load(k, t)
    expect("an AI cannot approve", c.do("approve", "--by", "Bot", *AI)[0] == 1)
    expect("somebody without the role cannot approve", "does not hold the role owner" in c.do("approve", "--by", "Pat Maker")[1])
    expect("an earlier approval needs the signed plan", c.do("approve", "--by", "Dana Lee", "--on", D(-3))[0] == 1)
    one = c.do("approve", "--by", "Dana Lee")
    expect("high effort also needs functional safety", "Still needed" in one[1] and "NOT approved" in c.do("status")[1], one)
    expect("a deputy can act for the role", "approved and locked" in c.do("approve", "--by", "Ana Ruiz", "--role", "functional-safety")[1])
    expect("a complete plan passes", c.do("plan")[0] == 0, c.do("plan"))
    out = c.load("criteria", BASE[1].replace("number", "number and date"), "--by", "Bot", *AI)
    expect("an AI does not change an approved criterion", out[0] == 1 and "does not change what a person approved" in out[1], out)
    c.do("policy", "found=95", "--by", "Dana Lee")
    expect("a changed limit needs a new approval", "not approved" in c.do("plan")[1])
    expect("limits have to make sense", c.do("policy", "found=120", "--by", "Dana Lee")[0] == 1 and c.do("policy", "speed=1", "--by", "Dana Lee")[0] == 1)
    x = Case(d, False)
    for k, t in zip(("items", "criteria", "roles", "gates"), BASE):
        x.load(k, t.replace("R-2,Sam Ortiz,functional-safety;approver,*,safety,Ana Ruiz,,person", "R-2,Sam Ortiz,functional-safety;approver,*,safety,Ana Ruiz,,shared"))
    expect("a shared account cannot be the functional safety person", "only a person can be" in x.do("plan")[1])
    x.do("questions", "--out", os.path.join(x.d, "q"))
    with open(os.path.join(x.d, "q", "questions.md"), encoding="utf-8") as fh:
        text = fh.read()
    expect("the questions ask about nine qualities, and there is a table for everything", all(k in text for k in qa.QUALITIES) and len(qa.QUALITIES) == 9 and all(os.path.exists(os.path.join(x.d, "q", f"{k}.csv")) for k in qa.FIELDS))


def always(d):
    c = Case(d)
    c.work()
    expect("clean work has no finding", not c.rules(), c.do("compare"))
    for step in ("tested_by", "approved_by", "released_by"):
        c.work(**{step: "pat  MAKER"})
        expect(f"SELF: the maker is also {step.replace('_', ' ')}", "SELF" in c.rules())
    expect("only the owner can allow it", "does not hold the role owner" in c.decide("SELF", "Kim Novak")[1])
    expect("a decision needs evidence, a real reason and an end", c.decide("SELF", "Dana Lee", evidence="nothing")[0] == 1 and c.decide("SELF", "Dana Lee", reason="ok")[0] == 1 and c.decide("SELF", "Dana Lee", until=D(500))[0] == 1 and c.decide("SELF", "Dana Lee", until=D(-1))[0] == 1)
    expect("an AI cannot decide", c.do("decide", "W", "SELF", "--reason", "one two three four five", "--evidence", c.proof, "--until", D(9), "--by", "Dana Lee", *AI)[0] == 1)
    code, out = c.decide("SELF", "Dana Lee")
    expect("the owner can, and the finding stays visible", code == 0 and "DECIDED by Dana Lee" in c.do("always")[1] and c.do("always")[0] == 0, out)
    c.work(released_by="Pat Maker", what="Another change")
    expect("the decision ends when the work changes", c.do("always")[0] == 1 and "DECIDED" not in c.do("always")[1])
    c.work(item="HI", tested_by="Pat Maker")
    expect("where somebody can get hurt, nobody can allow it", "nobody can allow this" in c.decide("SELF", "Dana Lee")[1])

    c = Case(d)
    c.work()
    c.load("criteria", CRIT + "C-2,HI;MID,The output never moves without 2 commands,safety,Try it on the bench,Log,yes,Risk assessment,\n")
    expect("MOVED: a criterion changed after the result", "MOVED" in c.rules(), c.do("compare"))
    expect("only the person who approved the plan decides", "only the person who approved" in c.decide("MOVED", "Ana Ruiz")[1])
    c.approve(D(0))
    expect("a new approval ends it, and the work is tested again", c.rules() == {"again"}, c.do("compare"))
    c.work(tested_on=D(0), evidence="log 1.1 again", released_on=D(0))
    expect("after the new test it is clean", not c.rules(), c.do("compare"))
    c.do("drop", "criteria", "C-2", "--reason", "Nobody needs it now", "--by", "Dana Lee")
    expect("MOVED: taking a criterion out counts, too", "MOVED" in c.rules(), c.do("compare"))
    c = Case(d)
    c.load("criteria", CRIT + "C-2,HI;MID,The output never moves without 2 commands,safety,Try it,Log,yes,Risk,\n")
    c.approve()
    c.work()
    expect("a change before the result is no finding", not c.rules(), c.do("compare"))

    c = Case(d)
    c.work(tested_by="Review bot", tested_with="B 2", sessions="yes")
    expect("UNMEASURED: an AI without a result", "UNMEASURED" in c.rules())
    for name, k in (("too few planted mistakes", dict(planted=10, found=10)), ("too many missed", dict(found=17)), ("a critical one missed", dict(crit=1)), ("nobody says whether a critical one was missed", dict(crit="")), ("another kind of work", dict(work="document")), ("measured too long ago", dict(on=D(-200))), ("other instructions", dict(inst="skill 9"))):
        x = Case(d)
        x.measure(**k)
        x.work(tested_by="Review bot", tested_with="B 2", sessions="yes")
        expect(f"it stays when: {name}", "UNMEASURED" in x.rules(), x.do("may", "B 2", "code"))
    c.measure()
    expect("a good result ends it", not c.rules(), c.do("compare"))
    c.load("misses", f"id,model,work,what,on,critical\nX,B 2,code,A limit was missing,{D(-3)},yes\n")
    r = c.rules()
    expect("a critical miss in real work takes the role away at once", "UNMEASURED" in r and "miss" in c.rules("X"), c.do("compare"))
    c.measure(on=D(-2), id_="again")
    expect("until it is measured again", not c.rules(), c.do("compare"))
    c.work(tested_by="Review bot", tested_with="C 9", sessions="yes")
    expect("the process owner can decide for a while", c.decide("UNMEASURED", "Ana Ruiz")[0] == 0 and c.decide("UNMEASURED", "Dana Lee")[0] == 1)

    c = Case(d)
    c.work(gate_evidence="")
    expect("GATE: it went on without evidence and nobody wrote down what is open", "GATE" in c.rules())
    c.work(gate_evidence="", open_point="Restart test")
    expect("an open point without owner and date is not enough", {"GATE", "debt"} <= c.rules())
    c.work(gate_evidence="", open_point="Restart test", owner="Kim Novak", until=D(9))
    expect("with owner and date it is an open point, and no finding", not c.rules() and "went on with an open point" in c.do("compare")[1], c.do("compare"))
    c.work(gate_evidence="", open_point="Restart test", owner="Kim Novak", until=D(-1))
    expect("it is one again when the date is over", "debt" in c.rules())
    c.work(item="HI", gate_evidence="")
    expect("at a protection, the functional safety person decides", "functional-safety" in c.decide("GATE", "Dana Lee")[1] and c.decide("GATE", "Sam Ortiz")[0] == 0, c.decide("GATE", "Dana Lee"))
    c.work(released_by="", released_on="", gate_evidence="")
    expect("work that did not go on yet passed no gate", "GATE" not in c.rules())


def beside(d):
    c = Case(d)
    for name, rule, k in (("work before the criteria were approved", "nocrit", dict(made_on=D(-20))), ("a team that tests itself, at high effort", "LOWTEST", dict(item="HI", tested_by="Lee Park")), ("high effort without a person who tests", "LOWTEST", dict(item="HI", tested_with="B 2", sessions="yes")), ("something that nobody tested", "LOWTEST", dict(tested_by="", tested_on="")),
                          ("a tester whose team nobody knows, at high effort", "LOWTEST", dict(item="HI", tested_by="Guest")), ("an approver without the role", "role", dict(approved_by="Kim Novak")), ("a script that releases", "account", dict(released_by="build-bot")), ("a protection without the functional safety person", "fsrole", dict(item="HI", approved_by="Dana Lee")),
                          ("an AI that releases at medium effort", "aialone", dict(released_by="Bot", released_with="B 2", sessions="yes")), ("an AI that decides alone", "aialone", dict(item="HI", released_by="Bot", released_with="B 2", sessions="yes")), ("an AI without a session", "aitrace", dict(tested_with="B 2")), ("done without evidence", "noevidence", dict(evidence="")),
                          ("evidence of another version", "noevidence", dict(tested_version="1.0")), ("a result without a place", "incomplete", dict(place="")), ("an emergency change with an open point", "emergency", dict(because="failure", open_point="Two tests", owner="Kim Novak", until=D(9)))):
        c.work(**k)
        expect(f"found: {name}", rule in c.rules(), c.do("compare"))
    x = Case(d, False)
    for k, t in zip(("items", "criteria", "roles", "gates"), BASE):
        x.load(k, t)
    x.approve()
    x.measure(work="document")
    low = dict(item="LOW", released_by="Release bot", released_with="B 2", sessions="yes")
    x.work(**low)
    expect("found: an AI that releases small things without a role from a person", x.rules() == {"role"}, x.do("compare"))
    x.load("roles", BASE[2] + "R-8,Release bot,releaser,LOW,,Dana Lee,,ai,Measured,\n")
    x.approve()
    expect("with a role from a person and a measured result it may", not x.rules(), x.do("compare"))
    c.measure(), c.measure("D 1", "Maker B"), c.measure("E 1", "Maker E")
    c.work(made_with="D 1", tested_by="Bot", tested_with="B 2", sessions="yes")
    expect("found: an AI that checks an AI of the same maker", "family" in c.rules(), c.do("compare"))
    c.work(made_with="E 1", tested_by="Bot", tested_with="B 2", sessions="yes")
    expect("an AI of another maker counts as somebody else", not c.rules(), c.do("compare"))
    c.work(made_with="F 1", tested_by="Bot", tested_with="B 2", sessions="yes")
    expect("found: nobody knows who makes the other AI", "family" in c.rules())
    c.work(evidence=c.write("log.txt", "good"))
    c.write("log.txt", "better")
    expect("found: evidence that was changed later", "changed" in c.rules() and c.do("audit")[0] == 1, c.do("compare"))
    c = Case(d)
    c.load("items", ITEMS + f"SW,Small switch,device,downtime,Dana Lee,no,,HI,{D(-9)},\nOLD,Old part,device,downtime,Dana Lee,no,,,{D(-900)},\n")
    expect("found: a small part on the way to a protection", "reach" in c.rules("SW"))
    expect("found: effort that nobody looked at again", "review" in c.rules("OLD") and "review" not in c.rules("HI"))
    c.load("roles", ROLE + f"R-9,Old Boss,approver,*,plant,,{D(-1)},person,,\n")
    expect("found: a role that ended, and skill without proof", {"role", "skill"} <= c.rules("R-9"))
    head = "id,kind,what,owner,deputy,every_days,last,within,system\n"
    c.load("owners", head + f"O-1,duty,Tell the authority,,,,,,\nO-2,source,Findings,Ana,,,,,POA&M\nO-3,source,findings,Kim,,,,,A sheet\nO-4,interface,Gateway to PLC,,,,,,\nO-5,connections,The map,Ana,,30,{D(-40)},,\nO-6,process,This plan,Ana,,365,{D(-1)},,\n")
    expect("found: a duty without owner, time and deputy", c.do("compare")[1].count("O-1 owners:duty") == 3)
    expect("found: two sources for one record", "source" in c.rules("O-2"))
    expect("found: a line between two suppliers that belongs to nobody", {"interface", "owners:none"} <= c.rules("O-4"))
    expect("found: a list that nobody looked at in time", "overdue" in c.rules("O-5") and not c.rules("O-6"))
    c.load("goals", f"id,measure,better,goal,owner,value,on,action\nA,Closed in time,more,95,Ana,80,{D(0)},\nB,Rushed,less,10,Ana,5,{D(0)},\nC,Late,less,10,Ana,20,{D(0)},Tests moved to design\nE,Never seen,less,1,Ana,,,\n")
    expect("found: a missed goal without an action, and one that nobody measured", "goal" in c.rules("A") and not c.rules("B") and not c.rules("C") and "goal" in c.rules("E"))
    c.load("pilots", f"id,what,goal,until,result,decision,decided_by\nP1,AI reviews,90 percent,{D(-5)},,,\nP2,AI notes,90 percent,{D(-5)},92 percent,adopt,Ana Ruiz\nP3,AI tests,90 percent,{D(-5)},92 percent,adopt,Pat Maker\n")
    expect("found: a pilot that nobody decided, or the wrong person", "pilot" in c.rules("P1") and not c.rules("P2") and "pilot" in c.rules("P3"))
    c.work("X1", open_point="One test", owner="Kim Novak", until=D(9))
    expect("found: exceptions that nobody looks at", "exception" in c.rules("exceptions"))
    c.load("owners", head + f"O-7,exceptions,All of them,Ana,,90,{D(-2)},,\n")
    expect("until somebody does", "exception" not in c.rules("exceptions"))


def ask_ai(d):
    c = Case(d)
    expect("an AI does not record how good it is", c.load("models", MODEL + f"M,B 2,Maker B,code,20,20,{D(-1)},Ana Ruiz,{c.proof},0,\n", "--by", "Bot", *AI)[0] == 1)
    expect("a result needs its evidence file", "is not a file here" in c.load("models", MODEL + f"M,B 2,Maker B,code,20,20,{D(-1)},Ana Ruiz,nothing.pdf,0,\n")[1])
    expect("more found than planted is refused", c.measure(found=21)[0] == 1)
    expect("may: no, when it was never measured", c.do("may", "B 2", "code")[0] == 1)
    c.measure()
    expect("may: yes at medium effort, but it does not release", c.do("may", "B 2", "code", "--item", "MID")[0] == 0 and "A person releases" in c.do("may", "B 2", "code", "--item", "MID")[1])
    expect("may: no at high effort, although it is good", "a person decides each time" in c.do("may", "B 2", "code", "--item", "HI")[1] and c.do("may", "B 2", "code", "--item", "HI")[0] == 1)
    expect("may: no with other instructions", c.do("may", "B 2", "code", "--instructions", "skill 2")[0] == 1)


def walk(d):
    c = Case(d)
    c.work()
    out = c.do("walk", "--out", os.path.join(c.d, "o", "walk.md"))[1]
    with open(os.path.join(c.d, "o", "walk.md"), encoding="utf-8") as fh:
        text = fh.read()
    expect("the walk asks the people who do the work", "not the ones who wrote the rule" in text and "QAP-49" in text and "QAP-12" not in text, out)
    expect("a yes needs evidence", c.do("answer", "QAP-49", "yes", "--observed", "Two operators showed it at line 2", "--by", "Ana Ruiz")[0] == 1)
    expect("an answer says what was seen", c.do("answer", "QAP-49", "no", "--observed", "bad", "--by", "Ana Ruiz")[0] == 1)
    c.do("answer", "QAP-49", "yes", "--observed", "Two operators showed it at line 2", "--evidence", c.proof, "--by", "Bot", *AI)
    expect("an AI only prepares", "prepared: 1" in c.do("status")[1])
    expect("a person confirms it", c.do("confirm", "QAP-49", "--by", "Ana Ruiz")[0] == 0 and "met: 1" in c.do("status")[1])
    expect("an AI cannot confirm", c.do("confirm", "QAP-12", "--by", "Bot", *AI)[0] == 1)
    expect("what the records show is confirmed by a person", c.do("confirm", "QAP-12", "--by", "Ana Ruiz")[0] == 0 and "met: 2" in c.do("status")[1], c.do("confirm", "QAP-12", "--by", "Ana Ruiz"))
    expect("only people can answer some checks", "nothing to confirm" in c.do("confirm", "QAP-50", "--by", "Ana Ruiz")[1])
    c.work(tested_by="Pat Maker")
    s = c.do("answer", "QAP-12", "yes", "--observed", "Everything is fine with this one", "--evidence", c.proof, "--by", "Ana Ruiz")
    expect("nobody can say yes against the records", s[0] == 1 and "the records say something else" in s[1], s)
    expect("a confirmed check opens again when the records change", "met: 1" in c.do("status")[1])
    c.do("answer", "QAP-50", "no", "--observed", "Three people said that they do not report near misses", "--by", "Ana Ruiz")
    c.run("track", "p.db", "init", "--project", "Test plant")
    out = c.do("push", "--poam", os.path.join(c.d, "p.db"), "--by", "Ana Ruiz")[1]
    expect("a no and a finding go to the POA&M, with who did it", "QAP-50" in out and "W: Pat Maker made it and tested it" in out, out)
    rows = sqlite3.connect(os.path.join(c.d, "p.db")).execute("SELECT rule, severity, crosswalk, title FROM items").fetchall()
    expect("with the crosswalk", all("NIST SP 800-53" in r[2] for r in rows) and any("SVV-5 Independence of testers" in r[2] for r in rows), rows)
    n = len(rows)
    c.do("push", "--poam", os.path.join(c.d, "p.db"), "--by", "Ana Ruiz")
    expect("a second push adds nothing twice", sqlite3.connect(os.path.join(c.d, "p.db")).execute("SELECT COUNT(*) FROM items").fetchone()[0] == n)


def together(d):
    """With real records of the other skills."""
    c = Case(d)
    log = c.write("log.txt", "output")
    qc = lambda *a: c.run("qc", "q.db", *a)
    qc("init", "--project", "Test plant"), qc("checklists", "--by", "Planner"), qc("approve", "--by", "Dana Lee"), qc("roles", "--by", "Dana Lee", "--inspector", "ai", "--second", "ai")
    lots = "id,kind,what,units,made_by,approved_by,approved_on,where,parts,needed_by,because,safety,item\n" + f"QC-GW-1,change,A change of the gateway,1,Pat Maker,Sam Ortiz,{D(-9)},test,Python,,,,\nX-9,change,Something else,1,Pat Maker,Sam Ortiz,{D(-9)},test,Python,,,,\nSEED,document,A copy with mistakes,25,Pat Maker,,,,,,,,\n"
    out = qc("open", c.write("lots.csv", lots), "--by", "Planner")
    con = sqlite3.connect(os.path.join(c.d, "q.db"))
    lot = lambda i: json.loads(con.execute("SELECT data FROM docs WHERE kind='lot' AND id=?", (i,)).fetchone()[0])
    bot = ("--by", "Inspector bot", "--agent", "--why", "It is my part of the plan", "--model", "B 2", "--session", "q1")
    chk = lot("SEED")["checks"][0]
    seeds = "id,lot,unit,check,what\n" + "".join(f"S{u},SEED,{u},{chk['id']},A mistake\n" for u in range(1, 23))
    qc("plant", c.write("seeds.csv", seeds), "--by", "Dana Lee")
    row = lambda i, bad=(): "check,unit,result,observed,evidence\n" + "".join(f"{k['id']},{u},{'fail' if (k['id'], u) in bad else 'pass'},seen on the item,{log}\n" for k in lot(i)["checks"] for u in lot(i)["sample"])
    qc("results", "SEED", c.write("r.csv", row("SEED", {(chk["id"], str(u)) for u in range(1, 22)})), *bot)
    qc("results", "QC-GW-1", c.write("r2.csv", row("QC-GW-1")), *bot)
    qc("results", "QC-GW-1", c.write("r2.csv", row("QC-GW-1")), "--by", "Kim Novak")
    rel = qc("release", "QC-GW-1", "--by", "Dana Lee")
    qc("report", "--out", os.path.join(c.d, "qr"))
    path = os.path.join(c.d, "qr", "quality-report.json")
    with open(path, encoding="utf-8") as fh:
        det = json.load(fh)["planted_detail"]
    expect("quality control passes on how good an AI is, with critical misses", det == [{"model": "B 2", "work": "document", "planted": 22, "found": 21, "critical_missed": int(chk["class"] == "critical"), "last": det[0]["last"]}], det)
    out = c.do("collect", "--quality", path, "--by", "Planner")
    r = c.do("compare")[1]
    expect("lots become work, and an AI that was never measured for changes is found", "QC:QC-GW-1 UNMEASURED" in r and "only for document" in r, (out, rel, r))
    c.do("report", "--out", os.path.join(c.d, "ar"))
    with open(os.path.join(c.d, "ar", "assurance-report.md"), encoding="utf-8") as fh:
        text = fh.read()
    expect("the lot belongs to its item, and the others are named", "belong to no item of the plan" in text and "QC:X-9" in text.split("belong to no item")[1][:200] and "QC:QC-GW-1" not in text.split("belong to no item")[1][:200], text[:1500])
    expect("the report names people and AIs for every decision and action", all(n in text for n in ("Pat Maker", "Dana Lee (human)", "Kim Novak", "B 2")) and "## Traceability: who, what, when, where, how and why" in text)
    with open(os.path.join(c.d, "ar", "assurance-report.json"), encoding="utf-8") as fh:
        j = json.load(fh)
    expect("the JSON report is whole, and has every step", len(j["checks"]) == 141 and {"Dana Lee", "Sam Ortiz"} <= {x["who"] for x in j["attribution"]} and j["tool"] == "quality-assurance")
    expect("a second collection adds nothing", "Nothing new" in c.do("collect", "--quality", path, "--by", "Planner")[1] or "quality-control" not in c.do("collect", "--quality", path, "--by", "Planner")[1])

    sh = os.path.join(c.d, "share")
    c.load("owners", f"id,kind,what,owner,deputy,every_days,last,within,system\nO-1,connections,The map,Ana Ruiz,Rob Hill,90,{D(-5)},,\n")
    out = c.do("share", "--out", sh)
    expect("share writes what the others need", out[0] == 0 and "effort-for-all-skills.csv: 3" in out[1], out)
    c.run("verify", "v.db", "init", "--project", "Test plant")
    v = c.run("verify", "v.db", "collect", "--requirements", os.path.join(sh, "criteria-for-verification.csv"))
    expect("verification takes the criteria, and has no question about them", "2 safety" in v[1] and "ASK ABOUT" not in v[1], v)
    m = qc("maintenance", os.path.join(sh, "maintenance-for-quality-control.csv"), "--by", "Planner")
    expect("quality control takes the dates of the owners", m[0] == 0 and "1" in m[1], m)
    with open(os.path.join(sh, "limits-for-quality-control.txt"), encoding="utf-8") as fh:
        keys = re.search(r"policy (.*?) --by", fh.read())[1].split()
    expect("and the limits", qc("policy", *keys, "--by", "Dana Lee")[0] == 0)
    c.load("misses", f"id,model,work,what,on,critical\nX,B 2,code,A limit was missing,{D(-3)},yes\n")
    c.do("share", "--out", sh)
    c.run("capa", "c.db", "init", "--project", "Test plant")
    k = c.run("capa", "c.db", "open", os.path.join(sh, "cases-for-corrective-action.csv"), "--by", "Planner")
    expect("corrective action takes the cases", k[0] == 0 and "QA-X" in k[1], k)

    with open(os.path.join(c.d, "ca.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "corrective-action", "patterns": {"questions": {"rushed": ["CA-1", "CA-2", "CA-3"], "skipped": ["CA-1"]}, "categories": {}}}, fh)
    c.do("collect", "--corrective", os.path.join(c.d, "ca.json"), "--by", "Planner")
    expect("a cause behind three cases is a finding about the process", "pattern" in c.rules("CA-rushed") and "CA-skipped" not in c.do("compare")[1])
    im = lambda *a: c.do("improve", "CA-rushed", *a)
    expect("changing the process is for its owner", im("--change", "Tests get their own days in the schedule", "--until", D(30), "--by", "Pat Maker")[0] == 1)
    im("--change", "Tests get their own days in the schedule", "--until", D(30), "--by", "Ana Ruiz")
    expect("after a change it is quiet until the date", not c.rules("CA-rushed"))
    expect("somebody else says whether it holds", im("--held", "yes", "--observed", "No rushed release in 30 days", "--evidence", c.proof, "--by", "Ana Ruiz")[0] == 1 and im("--held", "no", "--observed", "Four of six releases were rushed", "--evidence", c.proof, "--by", "Dana Lee")[0] == 0)
    expect("and if not, it is a finding again", "pattern" in c.rules("CA-rushed"))
    hand = os.path.join(c.d, "hand")
    nx = c.do("next", "--handoffs", hand)[1]
    expect("next names the skill for each step", "verification:independent (independent-verification)" in nx and "defect-testing:python (python-security-defect-testing)" in nx and "a person takes it" in nx, nx)
    expect("handoff files are written, with who hands over", len(os.listdir(hand)) > 3 and all("handed_over" in open(os.path.join(hand, f), encoding="utf-8").read() for f in os.listdir(hand) if f.endswith(".json")))
    with open(os.path.join(TOP, "interdependencies.json"), encoding="utf-8") as fh:
        links = {k["needs"] for k in json.load(fh)["links"] if k["from"] == "quality-assurance:process"}
    expect("every skill it calls is on the map", set(qa.GOES.values()) | {"validation:intended-use", "functional-acceptance:test", "requirement-testing:iec-62443", "orchestration:traceability"} <= links, links)
    c2 = Case(d)
    qc2 = os.path.join(c.d, "hand2")
    os.makedirs(qc2)
    with open(os.path.join(qc2, "x.json"), "w", encoding="utf-8") as fh:
        json.dump({"needs": "quality-assurance:process", "reason": "Key people changed", "from_skill": "validation", "finding": {"fingerprint": "abcdef1234567890", "title": "Shift 3"}}, fh)
    c2.do("collect", "--handoffs", qc2, "--by", "Planner")
    expect("a handoff of another skill becomes a question about the process", "Key people changed (Shift 3)" in c2.do("compare")[1])
    expect("a report of another tool is refused", c2.do("collect", "--quality", os.path.join(c.d, "ca.json"), "--by", "Planner")[0] == 1)


def poam(d):
    c = Case(d)
    t = lambda *a: c.run("track", "p.db", *a)
    t("init", "--project", "Test plant")
    sys.path.insert(0, os.path.dirname(TOOL["track"]))
    import tracker
    x = tracker.Tracker(os.path.join(c.d, "p.db"))
    x.seen({"fingerprint": "f" * 16, "rule": "PY-1", "title": "A missing limit", "file": "a.py", "line": 3}, "Finder", "person", test_result="confirmed", suggested="high")
    a = [t("impact", "1", "--safety", "yes", "--reason", "It moves a pump", "--by", "Dana Lee"), t("decide", "1", "approve", "--reason", "Correct the limit now", "--by", "Dana Lee"), t("plan", "1", "--fix-by", "person", "--found-in", "test", "--fix-in", "test", "--by", "Dana Lee"),
         t("fixed", "1", "--evidence", c.proof, "--by", "Pat Maker"), t("verify", "1", "pass", "--evidence", c.proof, "--reason", "Three values were refused", "--by", "Bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")]
    out = c.do("collect", "--poam", os.path.join(c.d, "p.db"), "--by", "Planner")
    con = sqlite3.connect(os.path.join(c.d, "a.db"))
    w = [json.loads(r[0]) for r in con.execute("SELECT data FROM docs WHERE kind='work'")]
    expect("a fix on the POA&M becomes work, with maker, approver and tester", w and {s["step"] for s in w[0]["steps"]} == {"made", "approved", "tested"} and w[0]["level"] == "high", (a, out, w))
    expect("an AI that tested it without a named model is found", "its model is not named" in c.do("compare")[1])


def numbers(d):
    c = Case(d)
    head = "id,what,made_in,found_in,could_in,lens,item\n"
    expect("a mistake cannot be found before it was made", c.load("mistakes", head + "F,x,operate,build,,,\n")[0] == 1)
    c.load("mistakes", head + "".join(f"F{i},Limit missing,design,{'operate' if i < 5 else 'design'},design,,\n" for i in range(20)))
    out = c.do("measures")[1]
    expect("late findings are counted by where they could have been found", "20 mistakes, 5 of them found in operation" in out and "5 of 20 were found later than possible. Most could have been found in: design (5)" in out and "no trend" not in out, out)
    v = qa.Record(os.path.join(c.d, "a.db"))
    for i in range(24):
        v.put("work", f"QC:{i}", dict(id=f"QC:{i}", ref=str(i), item=None, what="x", kind="change", level="medium", steps=[{"step": "made", "who": "P", "model": None, "on": ""}, {"step": "tested", "who": "Q", "model": None, "on": D(-1)}, {"step": "approved", "who": "Sam Ortiz", "model": None, "on": ""}, {"step": "released", "who": "Dana Lee", "model": None, "on": D(0)}],
                                      version="", tested_version="", place="", result="pass", evidence="y", gate="g", gate_evidence="y", open_point="", owner="", until="", closed="", instructions="", because="planned", sessions=True, source="quality-control", seen=1, mark="", times={"days": i, "rushed": i < 2, "rounds": 1, "event": i < 2}), "T", "tool", "work collected")
    out = c.do("measures")[1]
    expect("the least time comes from releases that went well", "Least time that went well: 4 days" in out, out)
    expect("rushed and planned releases are compared, with a warning when there are few", "after 2 of 2 rushed and 0 of 22 planned" in out and "Too few to compare" in out, out)
    expect("a gate that never held anything is a question", "it never sent one back" in c.do("compare")[1])


def safe(d):
    c = Case(d)
    c.work()
    con = sqlite3.connect(os.path.join(c.d, "a.db"))
    con.execute("UPDATE docs SET data=replace(data, 'Kim Novak', 'Lee Park') WHERE kind='work'")
    con.commit()
    expect("a change behind the tool is found", c.do("audit")[0] == 1 and "does not match the history" in c.do("audit")[1])
    try:
        con.execute("DELETE FROM history")
        gone = True
    except sqlite3.Error:
        gone = False
    expect("the history cannot be deleted", not gone)
    expect("nothing goes to the POA&M from a damaged record", c.do("push", "--poam", "p.db", "--by", "X")[0] == 1)
    c = Case(d)
    c.work()
    expect("work stays in the record", "It stays in the record" in c.do("drop", "work", "W", "--reason", "It looks bad here", "--by", "Dana Lee")[1])
    expect("an AI names its model and session", c.do("load", "goals", "x.csv", "--by", "Bot", "--agent")[0] == 1)
    c.load("goals", "id,measure,better,goal,owner,value,on,action\nA,\"=1+1\",more,95,Ana,80,,\n")
    c.do("share", "--out", os.path.join(c.d, "s"))
    c.do("report", "--out", os.path.join(c.d, "r"))
    with open(os.path.join(c.d, "s", "criteria-for-verification.csv"), encoding="utf-8-sig") as fh:
        expect("a cell cannot become a formula", not any(x[:1] in "=+@" for r in csv.reader(fh) for x in r if x))
    expect("results keep themselves out of git", os.path.exists(os.path.join(c.d, "r", ".gitignore")))
    c.load("gates", BASE[3].replace("Before loading", "Before loading it"))
    expect("nothing is shared from a changed plan", "changed after it was approved" in c.do("share", "--out", os.path.join(c.d, "s"))[1])
    x = Case(d, False)
    for k in ("items", "criteria", "roles", "gates"):
        x.do("load", k, os.path.join(ASSETS, f"{k}-example.csv"), "--by", "Planner")
    x.do("approve", "--by", "Dana Lee", "--on", "2026-12-05", "--evidence", x.proof), x.do("approve", "--by", "Sam Ortiz", "--role", "functional-safety", "--on", "2026-12-05", "--evidence", x.proof)
    ok = all(x.do("load", k, os.path.join(ASSETS, f"{k}-example.csv"), "--by", "Planner")[0] == 0 for k in ("owners", "goals", "mistakes", "pilots", "work"))
    out = x.do("always")[1]
    expect("the examples show three of the four that are always a finding", ok and all(t in out for t in ("W-1 SELF", "W-2 UNMEASURED", "W-3 GATE")), out)


if __name__ == "__main__":
    for f in (library, plan, always, beside, ask_ai, walk, together, poam, numbers, safe):
        print(f"\n{f.__name__}")
        with tempfile.TemporaryDirectory() as tmp:
            f(tmp)
    print(f"\n{sum(checks)} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
