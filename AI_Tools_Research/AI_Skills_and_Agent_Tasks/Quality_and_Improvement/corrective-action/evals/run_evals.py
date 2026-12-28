#!/usr/bin/env python3
"""Test the skill's own tool: every kind of case, causes, challenge, actions, effect, recurrence and the exchange with other skills.

  python3 evals/run_evals.py

Everything runs in temporary folders on this computer. Names, plants and events are invented."""
import csv
import datetime as dt
import json
import math
import os
import random
import re
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.join(HERE, "..", "..", "..")
CAPA = os.path.join(HERE, "..", "scripts", "capa.py")
KIT = lambda n: os.path.join(HERE, "..", "assets", n)
QC = os.path.join(TOP, "Quality_and_Improvement", "quality-control", "scripts", "qc.py")
VALIDATE = os.path.join(TOP, "Verification_and_Validation", "validation", "scripts", "validate.py")
TRACK = os.path.join(TOP, "Workflow_and_Traceability", "poam-and-traceability", "scripts", "tracker.py")
sys.path.insert(0, os.path.dirname(CAPA))
import capa     # noqa: E402
D = lambda days: (dt.date.today() + dt.timedelta(days=days)).isoformat()
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}")


def ai(name, session, model="B 2"):
    return ("--by", name, "--agent", "--why", "It is my part of the plan", "--model", model, "--session", session)


ANA, DEVIL = ai("Analyst bot", "a1"), ai("Challenger bot", "c1", "C 3")
WHY = ("--reason", "Line 2 had the open rule for a year without the switched-off factor, and nothing happened; so both were needed")
HEAD = "id,kind,what,when,where,parts,lens,severity,count,period_days,worked_on,items\n"


class Case:
    def __init__(self, d):
        self.d, self.db = d, os.path.join(d, "c.db")
        self.do("init", "--project", "Test plant")
        self.do("roles", "--by", "Dana Lee", "--challenger", "ai", "--closer", "ai")
        self.log = self.write("log.txt", "what was seen on the system")

    def write(self, name, text):
        path = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def run(self, tool, db, *a):
        p = subprocess.run([sys.executable, tool, "--db", os.path.join(self.d, db), *a], capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def do(self, *a):
        return self.run(CAPA, "c.db", *a)

    def get(self, id_):
        row = sqlite3.connect(self.db).execute("SELECT data FROM docs WHERE kind='case' AND id=?", (id_,)).fetchone()
        return json.loads(row[0]) if row else None

    def open(self, *rows):
        return self.do("open", self.write("cases.csv", HEAD + "\n".join(rows) + "\n"), *ANA)

    def ask(self, id_, yes=(), safety="no", skip=()):
        for q in [*capa.QUESTIONS, *capa.LENS]:
            if q not in skip:
                ans = "yes" if q in yes or q in ("security", "quality") else safety if q == "safety" else "no"
                self.do("ask", id_, q, ans, "--observed", "read the log and asked both shifts", "--evidence", self.log, *ANA)

    def confirm(self, id_, out=()):
        for k in self.get(id_)["causes"]:
            self.do("test", id_, k, "ruled-out" if k in out else "confirmed", "--how", "repeated on the test system with and without it", "--observed", "the login works only with it", "--evidence", self.log, *ANA)


ALL = ("leftover", "change", "detect", "predict", "rushed", "skipped", "known", "prevent")


def analyzed(c, id_="CA-1", files=True):
    """The example from the templates, up to the challenge."""
    c.do("contain", id_, KIT("containment-template.csv"), *ANA)
    c.do("timeline", id_, KIT("timeline-template.csv"), *ANA)
    c.do("barriers", id_, KIT("barriers-template.csv"), *ANA)
    c.ask(id_, ALL)
    out = c.do("causes", id_, KIT("causes-template.csv"), "--gate", "all", *ANA)
    c.confirm(id_)
    return out


def kinds(d):
    c = Case(d)
    code, out = c.open(*[f"K-{k},{k},Something of this kind was seen here,{D(-3)},,,,,,,," for k in capa.KINDS])
    expect("every kind of trigger opens a case", code == 0 and all(c.get(f"K-{k}") for k in capa.KINDS), out)
    need = {"security": "security-incident security-gap change-violation data", "safety": "safety-incident safety-near-miss safety-gap personnel", "quality": "defect defect-trend escape failed-test maintenance audit supplier failure ai complaint overdue action-failed"}
    expect("safety, quality and security each have theirs", all(capa.KINDS[k][2] == lens for lens, ks in need.items() for k in ks.split()) and sum(len(x.split()) for x in need.values()) == len(capa.KINDS))
    expect("incidents, near misses and failed actions go deepest", all(c.get(f"K-{k}")["depth"] == "full" for k in ("security-incident", "safety-incident", "safety-near-miss", "action-failed")))
    expect("a single defect can be corrected simply", c.get("K-defect")["depth"] == "correct")
    c.open(f"D-1,defect,Wrong label on a part,{D(-1)},,,quality;safety,,,,,", f"D-2,defect,Wrong label again and again,{D(-1)},,,,,5,30,,", f"D-3,security-gap,An old library is in use,{D(-1)},,Safety logic,,critical,,,,")
    expect("more depth when it touches more, comes often, is critical or about safety", c.get("D-1")["depth"] == "full" and c.get("D-2")["depth"] == "cause" and c.get("D-3")["depth"] == "full", [c.get(x)["why_deep"] for x in ("D-1", "D-2", "D-3")])
    expect("an AI cannot make a case less deep", c.do("depth", "D-2", "correct", "--reason", "it is only a small label", *ANA)[0] == 1)
    expect("a person can, but not for safety without that role", c.do("depth", "D-2", "correct", "--reason", "the label is only on the packing", "--by", "Dana Lee")[0] == 0 and c.do("depth", "D-1", "correct", "--reason", "the label is only on the packing", "--by", "Dana Lee")[0] == 1)
    expect("a case does not name somebody to blame", c.open(f"X-1,failure,Operator error at the pump,{D(-1)},,,,,,,,")[0] == 1)
    expect("similar cases are found", "SIMILAR to A-1" in (c.open(f"A-1,failure,The report stops,{D(-9)},,Python,,,,,,")[1] + c.open(f"A-2,failure,The report stops again,{D(-1)},,Python,,,,,,")[1]))
    code, out = c.do("open", KIT("cases-template.csv"), *ANA)
    expect("the template works as it is", code == 0 and c.get("CA-03")["count"] == 6, out)


def analysis(d):
    c = Case(d)
    row = f"CA-1,security-incident,The gateway was changed from outside,{D(-20)},production: Line 1,Python;Modbus TCP,security,critical,1,,Pat Maker,"
    c.open(row)
    expect("todo asks the most important questions first", "ask leftover" in c.do("todo")[1].split("\n      ask ")[1] or "leftover" in c.do("todo")[1].split("not answered: ")[1][:20], c.do("todo")[1][:500])
    expect("every case is looked at for safety, quality and security", "not looked at for safety, quality, security" in c.do("todo")[1])
    expect("yes or no needs evidence", c.do("ask", "CA-1", "known", "no", "--observed", "nobody knew about it before", *ANA)[0] == 1)
    code, out = c.do("causes", "CA-1", KIT("causes-template.csv"), *ANA)
    expect("several causes need a word on how they work together", code == 1 and "all were needed or any" in out, out)
    head = "id,effect,cause,path,category,gate,answers\n"
    expect("a circle is refused", "circle" in c.do("causes", "CA-1", c.write("x.csv", head + "A,B,One thing leads to it,occur,design,,\nB,A,Another thing leads to it,occur,design,,\n"), *ANA)[1])
    c.ask("CA-1", ALL)
    c.do("timeline", "CA-1", KIT("timeline-template.csv"), *ANA), c.do("barriers", "CA-1", KIT("barriers-template.csv"), *ANA)
    c.do("causes", "CA-1", c.write("x.csv", head + "A,TOP,Operator error during the update of the gateway,occur,people,,\n"), *ANA)
    c.confirm("CA-1")
    out = c.do("todo")[1]
    expect("human error is not a root cause", "blames a person" in out, out)
    c.do("causes", "CA-1", c.write("x.csv", head + "A,TOP,Operator error during the update of the gateway,occur,people,,\nB,A,The update tool shows success although a step is missing,occur,design,,\nC,TOP,Lack of training,system,people,,\n"), "--gate", "all", *ANA)
    c.confirm("CA-1")
    out = c.do("todo")[1]
    expect("it may stand in the middle, with a cause behind it", "A blames" not in out, out)
    expect("a thin cause is not enough", "C is too thin" in out, out)
    expect("it asks why nobody noticed", "no root cause for why nobody noticed" in out, out)
    expect("a yes has to show up as a cause", "the answer to rushed is yes, but no confirmed cause names it" in out, out)
    analyzed(c)
    out = c.do("todo")[1]
    expect("the example is complete, and waits for its challenge", "nobody else challenged" in c.do("approve", "CA-1", "--by", "Dana Lee")[1] and "not tested" not in out, out)
    expect("the analyst cannot challenge", c.do("challenge", "CA-1", "stands", *WHY, *ANA)[0] == 1 and c.do("challenge", "CA-1", "stands", *WHY, *ai("Other", "a1"))[0] == 1)
    expect("somebody who worked on it cannot either", c.do("challenge", "CA-1", "stands", *WHY, "--by", "pat maker")[0] == 1)
    expect("a challenge needs a real attempt", c.do("challenge", "CA-1", "stands", "--reason", "looks good to me", *DEVIL)[0] == 1)
    expect("somebody new can", c.do("challenge", "CA-1", "stands", *WHY, *DEVIL)[0] == 0)
    c.do("ask", "CA-1", "known", "yes", "--observed", "found another ticket about it", "--evidence", c.log, *ANA)
    expect("a changed analysis needs a new challenge", c.get("CA-1")["challenge"] is None)
    t = c.do("tree", "CA-1")[1]
    expect("the tree shows roots and gates", t.count(":::root") == 5 and "|all needed|" in t and "flowchart BT" in t, t)


def logic(d):
    n = lambda e, g=None: {"effect": e, "gate": g, "state": "confirmed", "cause": "x", "path": "occur", "category": "design", "answers": []}
    x = {"gate": "any", "causes": {"A": n("TOP", "all"), "B": n("TOP"), "C": n("A"), "D": n("A", "any"), "E": n("D"), "F": n("D")}}
    expect("combinations are found as in a fault tree", capa.cut_sets(x) == [frozenset("B"), frozenset("CE"), frozenset("CF")], capa.cut_sets(x))
    x["causes"]["G"] = n("B", None)
    x["causes"]["B"]["gate"] = None
    expect("a deeper cause takes the place of the one above", frozenset("G") in capa.cut_sets(x))
    # against every combination, by brute force on random trees
    ok, r = True, random.Random(3)
    for _ in range(60):
        c = {}
        for i in range(r.randint(2, 8)):
            c[f"N{i}"] = n(r.choice(["TOP", *c]), None)
        for k in c.values():
            k["gate"] = r.choice(["all", "any"])
        y = {"gate": r.choice(["all", "any"]), "causes": c}
        leaf = [i for i in c if not capa.under(y, i)]

        def on(i, s):
            kids = capa.under(y, i)
            return i in s if not kids else (all if (y["gate"] if i == "TOP" else c[i]["gate"]) == "all" else any)(on(k, s) for k in kids)
        for m in range(2 ** len(leaf)):
            s = {l for j, l in enumerate(leaf) if m >> j & 1}
            ok &= on("TOP", s) == any(k <= s for k in capa.cut_sets(y))
    expect("they agree with every combination of 60 random trees", ok)
    p, say = capa.judged((6, 180), (0, 90))
    expect("the chance is exact", abs(p - (2 / 3) ** 6) < 1e-9 and say == "too early to tell", (p, say))
    expect("enough quiet time shows that it worked", capa.judged((6, 180), (0, 180))[1] == "worked")
    expect("less often is not gone", capa.judged((40, 180), (5, 180))[1] == "less often, but not gone")
    expect("as often as before means it came back", capa.judged((2, 180), (2, 90))[1] == "came back as often as before")
    days = capa.wait_days({"count": 6, "period": 180})
    expect("the waiting time is the first day on which the test can say that it worked", days == 117 and all(
        capa.judged((n, t), (0, capa.wait_days({"count": n, "period": t})))[1] == "worked" and capa.judged((n, t), (0, capa.wait_days({"count": n, "period": t}) - 1))[1] == "too early to tell" for n in (2, 3, 6, 15) for t in (30, 180, 365)), days)


def acting(d):
    c = Case(d)
    c.open(f"CA-1,security-incident,The gateway was changed from outside,{D(-20)},production: Line 1,Python;Modbus TCP,security,critical,1,,Pat Maker,")
    analyzed(c)
    c.do("challenge", "CA-1", "stands", *WHY, *DEVIL)
    rows = open(KIT("actions-template.csv")).read().splitlines()
    act = lambda keep, sub=lambda s: s: c.do("actions", "CA-1", c.write("a.csv", "\n".join([rows[0], *[sub(x) for x in rows[1:] if x[:2] in keep]]) + "\n"), *ANA)
    code, out = act(("A1", "A2", "A3", "A4", "A5"), lambda s: s.replace("same,same,better", ",same,better", 1))
    expect("an action has to say what it does to safety, quality and security", code == 1 and "safety, quality and security" in out, out)
    code, out = act(("A1", "A3"), lambda s: s.replace("same,same,better", "worse,same,better", 1))
    expect("an action that makes safety worse needs an answer to that", code == 1 and "makes safety worse" in out, out)
    act(("A3", "A4"))
    code, out = c.do("approve", "CA-1", "--by", "Dana Lee")
    expect("all needed: one broken cause breaks that combination", code == 1 and "enough for the problem" not in out and "why it happened" in out, out)
    act(("A3", "A4", "A5"), lambda s: s.replace(",R4,", ",R1;R4,"))
    expect("only checks and alarms are too weak", "Remove, replace or block" in c.do("approve", "CA-1", "--by", "Dana Lee")[1], c.do("approve", "CA-1", "--by", "Dana Lee"))
    expect("a person can say why nothing stronger is possible", c.do("approve", "CA-1", "--weak-because", "the gateway is replaced in March, until then the access stays off", "--by", "Dana Lee")[0] == 0)
    act(("A1", "A2", "A3", "A4", "A5"))
    expect("changed actions need a new approval", c.get("CA-1")["approved"] is None)
    expect("an AI cannot approve", c.do("approve", "CA-1", *DEVIL)[0] == 1)
    expect("nothing is done before the approval", "no person approved" in c.do("done", "CA-1", "A1", "--observed", "the rule closes by itself", "--evidence", c.log, "--by", "Net Lead")[1])
    code, out = c.do("approve", "CA-1", "--by", "Dana Lee")
    expect("the whole plan is approved", code == 0, out)
    for i in range(1, 6):
        c.do("done", "CA-1", f"A{i}", "--observed", "seen in place on the system", "--evidence", c.log, "--on", D(-1), "--by", "Net Lead")
    out = c.do("close", "CA-1", "--by", "Olga Berg")[1]
    expect("it is not closed before somebody looked elsewhere", "nobody looked for the same cause elsewhere" in out and "Python" in out, out)
    c.do("elsewhere", "CA-1", KIT("elsewhere-template.csv"), "--by", "Olga Berg")
    c.do("report", "--out", os.path.join(d, "r0"))
    line = next(x for x in open(os.path.join(d, "r0", "corrective-action-report.md")) if x.startswith("| A4:"))
    expect("the report puts better and worse under the right subject", "| better, same, better |" in line, line)
    expect("a place that was not looked at keeps it open", "not looked at yet: Other supplier connections" in c.do("close", "CA-1", "--by", "Olga Berg")[1], c.do("close", "CA-1", "--by", "Olga Berg"))
    c.do("elsewhere", "CA-1", c.write("e.csv", open(KIT("elsewhere-template.csv")).read().replace("not looked", "no")), "--by", "Olga Berg")
    c.do("elsewhere", "CA-1", c.write("e.csv", "place,same_cause,observed,looked_by,dealt_with\nLine 2,yes,Open there too,Olga Berg,Closed on the same day\nSuppliers,no,All closed,Olga Berg,\n"), "--by", "Olga Berg")
    out = c.do("close", "CA-1", "--by", "Olga Berg")[1]
    expect("nor before its effect is shown", "the effect is not shown yet" in out and D(89) in out, out)
    expect("days that have not passed do not count", "are not possible" in c.do("effect", "CA-1", "--before", "1/90", "--after", "0/90", "--evidence", c.log, "--by", "Olga Berg")[1])
    c.do("pass-on", "--out", os.path.join(d, "on"))
    c.run(VALIDATE, "u.db", "init", "--project", "Test")
    code, out = c.run(VALIDATE, "u.db", "collect", "--events", os.path.join(d, "on", "events-for-validation.csv"), "--actions", os.path.join(d, "on", "actions-for-validation.csv"))
    expect("validation takes over the event and the action, with their dates", code == 0 and "3 corrective action" in out and "NO CORRECTIVE ACTION" not in out, out)
    c.run(QC, "q.db", "init", "--project", "Test")
    code, out = c.run(QC, "q.db", "maintenance", os.path.join(d, "on", "maintenance-for-quality-control.csv"), "--by", "Dana Lee")
    expect("the new maintenance goes on the plan of quality control", code == 0 and "1 tasks" in out, out)
    new = list(csv.DictReader(open(os.path.join(d, "on", "checks-for-quality-control.csv"))))
    expect("so does the new check", len(new) == 1 and new[0]["checklist"] == "change" and new[0]["limit"], new)
    c.run(VALIDATE, "u.db", "report", "--out", os.path.join(d, "vr"))
    path = os.path.join(d, "vr", "validation-report.json")
    v = json.load(open(path))
    set_ = lambda s: (([x.update(state=s) for x in v["claims"] if x["id"].startswith("CA-1")]), json.dump(v, open(path, "w")))
    set_("validated")
    c.do("collect", "--validation", path, "--by", "Planner")
    expect("the one who did an action cannot close it", c.do("close", "CA-1", "--by", "Network lead")[0] == 1)
    expect("an AI does not close a full case", c.do("close", "CA-1", *DEVIL)[0] == 1)
    code, out = c.do("close", "CA-1", "--by", "Olga Berg")
    expect("with the result of validation, a person closes it", code == 0, out)
    set_("failed")
    out = c.do("collect", "--validation", path, "--by", "Planner")[1]
    x = c.get("CA-1")
    expect("when validation sees it fail, the case opens again from the start", x["state"] == "open" and x["round"] == 2 and not x["actions"] and all(n["state"] == "possible" for n in x["causes"].values()), out)
    c.do("report", "--out", os.path.join(d, "rep"))
    page = open(os.path.join(d, "rep", "corrective-action-report.md")).read()
    expect("the report keeps what was assumed before", "Came back" in page and "stayed open after the update" in page and "```mermaid" in page, page[:1500])
    expect("audit agrees", c.do("audit")[0] == 0, c.do("audit"))
    with open(c.log, "a") as fh:
        fh.write("x")
    expect("changed evidence is noticed", "log.txt is missing or was changed" in c.do("audit")[1])


def often(d):
    """Something that happens often, judged with numbers, and closed by an AI."""
    c = Case(d)
    c.open(f"F-1,failure,The report service stops,{D(-200)},production,Python,quality,medium,6,180,,")
    c.ask("F-1", ("predict",))
    head = "id,effect,cause,path,category,gate,answers\n"
    c.do("causes", "F-1", c.write("k.csv", head + "A,TOP,The service keeps every report in memory until it is full,occur,design,,\nB,TOP,No alarm watches the memory of the report service,escape,measurement,,predict\nC,TOP,New services go live without a plan for watching them,system,management,,\n"), "--gate", "any", *ANA)
    c.confirm("F-1")
    ah = "id,action,type,causes,owner,due,safety,quality,security,test,every_days,limit\n"
    c.do("actions", "F-1", c.write("a.csv", ah + f"X1,Write each report to disk at once,eliminate,A,Dev Lead,{D(5)},same,better,same,,,\n"), *ANA)
    out = c.do("approve", "F-1", "--by", "Dana Lee")[1]
    expect("any is enough: every single cause needs an action", "B is still enough" in out and "C is still enough" in out, out)
    c.do("actions", "F-1", c.write("a.csv", ah + f"X1,Write each report to disk at once,eliminate,A,Dev Lead,{D(5)},same,better,same,,,\nX2,Alarm when memory is above 80 percent,detect,B,Dev Lead,{D(5)},same,better,same,,,\nX3,Every new service has a watch plan before release,check,C,Quality Lead,{D(5)},same,better,same,,,1 plan for each service\n"), *ANA)
    expect("a simpler case needs no challenge", c.do("approve", "F-1", "--by", "Dana Lee")[0] == 0, c.do("todo"))
    for i in ("X1", "X2", "X3"):
        c.do("done", "F-1", i, "--observed", "seen in place on the system", "--evidence", c.log, "--on", D(-125), "--by", "Dev Lead")
    c.do("elsewhere", "F-1", c.write("e.csv", "place,same_cause,observed,looked_by,dealt_with\nOther services,no,All write at once,Olga Berg,\n"), "--by", "Olga Berg")
    eff = lambda n, who=("--by", "Olga Berg"): c.do("effect", "F-1", "--before", "6/180", "--after", n, "--evidence", c.log, *who)
    expect("the owner cannot judge the effect", eff("0/110", ("--by", "Dev Lead"))[0] == 1)
    expect("40 quiet days are too few here", "too early" in eff("0/40")[1] and "(117 days, from how often it happened)" in c.do("close", "F-1", "--by", "Olga Berg")[1], c.do("close", "F-1", "--by", "Olga Berg"))
    c2 = c.get("F-1")
    expect("110 are nearly enough, and the tool says so honestly", capa.judged((6, 180), (0, 110))[1] == "too early to tell")
    expect("enough of them are enough", "worked" in eff("0/120")[1])
    out = eff("4/110")[1]
    expect("as often as before opens it again", "came back" in out and c.get("F-1")["round"] == 2, out)
    for i in range(3):
        c.open(f"G-{i},failure,Another service stops number {i},{D(-9)},,,,,,,,")
        c.ask(f"G-{i}", ("rushed",))
    out = c.do("next")[1]
    expect("what keeps coming up goes to quality assurance", "quality-assurance:process" in out and "in a hurry before it? Yes in 3 cases" in out, out)


def others(d):
    c = Case(d)
    f = lambda n, r="C-MEM-06": {"fingerprint": f"{n:016x}", "rule": r, "title": f"Defect {n}", "file": "gate.c", "line": n, "cwe": "CWE-787"}
    t = lambda *a: c.run(TRACK, "poam.db", *a)
    t("init", "--project", "Test")
    t("import", c.write("r.json", json.dumps({"results": [{"finding": f(n), "result": "confirmed"} for n in (1, 2, 3)]})), "--by", "Finder bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    poam = os.path.join(d, "poam.db")
    sqlite3.connect(poam).execute("SELECT 1")
    t("impact", "1", "--security", "yes", "--safety", "yes", "--reason", "it can change the limit", "--by", "Dana Lee")
    t("assign", "1", "--due", D(-2), "--by", "Dana Lee")
    c.run(QC, "q.db", "init", "--project", "Test"), c.run(QC, "q.db", "checklists", "--by", "P"), c.run(QC, "q.db", "approve", "--by", "Dana Lee")
    c.run(QC, "q.db", "open", c.write("l.csv", f"id,kind,what,made_by,approved_by,approved_on,because,parts\nL-1,change,Patch after the attack,Pat,Rob,{D(-3)},security event,Python\n"), "--by", "P")
    c.run(QC, "q.db", "maintenance", c.write("m.csv", f"id,about,subject,phase,type,task,test,every_days,last_done,owner,class,parts\nMT-1,data,Backups,operate,preventive,Restore a backup,It starts,30,{D(-60)},Ann,critical,Python\n"), "--by", "P")
    c.run(QC, "q.db", "events", c.write("e.csv", f"id,what,when,lots,preventable\nE-1,The gateway stopped after the patch,{D(-1)},L-1,yes\n"), "--by", "P")
    c.run(QC, "q.db", "report", "--out", os.path.join(d, "qr"))
    c.run(VALIDATE, "u.db", "init", "--project", "Test")
    c.run(VALIDATE, "u.db", "collect", "--needs", c.write("n.csv", "id,need,user,situation\nN-1,Operators see the level,operator,night\n"), "--events", c.write("ev.csv", f"id,kind,what,when,affects\nEV-9,emergency-change,A setpoint was changed on site,{D(-1)} 10:00,N-1\n"))
    c.run(VALIDATE, "u.db", "report", "--out", os.path.join(d, "vr"))
    code, out = c.do("collect", "--quality", os.path.join(d, "qr", "quality-report.json"), "--validation", os.path.join(d, "vr", "validation-report.json"), "--poam", poam, "--by", "Planner")
    expect("events, late maintenance, violations, late items and repeated weaknesses become cases", code == 0 and [c.get(i) and c.get(i)["kind"] for i in ("CA-E-1", "CA-MT-1", "CA-EV-9", "CA-PL-0001-LATE", "CA-C-MEM-06")] == ["security-incident", "maintenance", "change-violation", "overdue", "defect-trend"], out)
    expect("what the POA&M says about safety comes along, and makes the case deeper", c.get("CA-PL-0001-LATE")["lens"] == ["safety", "security"] and c.get("CA-PL-0001-LATE")["depth"] == "full", c.get("CA-PL-0001-LATE"))
    c.do("ask", "CA-E-1", "quality", "yes", "--observed", "one shift report was lost", "--evidence", c.log, *ANA)
    expect("collecting again opens nothing twice", "nothing new" in c.do("collect", "--quality", os.path.join(d, "qr", "quality-report.json"), "--poam", poam, "--by", "Planner")[1])
    c.do("report", "--out", os.path.join(d, "cr"))
    code, out = c.do("push", "--poam", poam, "--report", os.path.join(d, "cr", "corrective-action-report.json"), *ANA)
    expect("each open case is an item on the POA&M", code == 0 and out.count(": new, CA-") == 5, out)
    expect("and carries what was seen for safety, quality and security", "one shift report was lost" in t("history")[1], t("history")[1][-600:])
    expect("the items it came from say so", "corrective action open" in t("history", "1")[1], t("history", "1"))
    out = c.do("next", "--handoffs", os.path.join(d, "h"))[1]
    expect("cases go to the skills of their parts", "CA-C-MEM-06  ->  defect-testing:c" in out and os.listdir(os.path.join(d, "h")), out)
    flow = json.load(open(os.path.join(TOP, "interdependencies.json"), encoding="utf-8"))
    linked = {x["needs"] for x in flow["links"] if x["from"] == "corrective-action:root-cause"}
    need = {"remediation:pull-request", "quality-control:change", "verification:independent", "validation:intended-use", "quality-assurance:process", "requirement-testing:iec-62443", "reference:cwe-cpe-cci", "logic-testing:safety-logic", "orchestration:traceability"}
    expect("every skill it calls is on the catalog's map", need <= linked, need - linked)


if __name__ == "__main__":
    for name in (kinds, analysis, logic, acting, often, others):
        print(f"== {name.__name__}")
        with tempfile.TemporaryDirectory() as d:
            name(d)
    print(f"{sum(checks)} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
