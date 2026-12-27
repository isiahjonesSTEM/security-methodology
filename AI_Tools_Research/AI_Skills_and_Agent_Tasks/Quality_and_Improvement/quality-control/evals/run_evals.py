#!/usr/bin/env python3
"""Test the skill's own tool: sampling, inspection, holds, debts, events, maintenance, control charts, planted mistakes and the POA&M.

  python3 evals/run_evals.py          needs git

Everything runs in temporary folders on this computer. Names, plants and findings are invented."""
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
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.join(HERE, "..", "..", "..")
QC = os.path.join(HERE, "..", "scripts", "qc.py")
VERIFY = os.path.join(TOP, "Verification_and_Validation", "independent-verification", "scripts", "verify.py")
VALIDATE = os.path.join(TOP, "Verification_and_Validation", "validation", "scripts", "validate.py")
TRACK = os.path.join(TOP, "Workflow_and_Traceability", "poam-and-traceability", "scripts", "tracker.py")
sys.path.insert(0, os.path.dirname(QC))
import qc       # noqa: E402
D = lambda days: (dt.date.today() + dt.timedelta(days=days)).isoformat()
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}")


def ai(name, session, model="B 2"):
    return ("--by", name, "--agent", "--why", "It is my part of the plan", "--model", model, "--session", session)


ONE, TWO, GATE = ai("Inspector bot", "s1"), ai("Second bot", "s2", "C 3"), ai("Release bot", "s3", "D 4")
HEAD = "id,kind,what,units,made_by,approved_by,approved_on,where,parts,needed_by,because,safety,item\n"


class Case:
    def __init__(self, d, roles=True):
        self.d, self.db = d, os.path.join(d, "q.db")
        self.do("init", "--project", "Test plant")
        self.do("checklists", "--by", "Planner")
        self.do("approve", "--by", "Dana Lee")
        if roles:
            self.do("roles", "--by", "Dana Lee", "--inspector", "ai", "--second", "ai", "--releaser", "ai")
        self.log = self.write("log.txt", "output of the test")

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
        return self.run(QC, "q.db", *a)

    def doc(self, kind, id_):
        row = sqlite3.connect(self.db).execute("SELECT data FROM docs WHERE kind=? AND id=?", (kind, id_)).fetchone()
        return json.loads(row[0]) if row else None

    def open(self, *rows):
        return self.do("open", self.write("lots.csv", HEAD + "\n".join(rows) + "\n"), "--by", "Planner")

    def inspect(self, lot, who=ONE, fails=(), skip=(), only=None):
        """All results of one inspector for the open checks. fails: {(check, unit)}"""
        x = self.doc("lot", lot)
        rows = [(c["id"], u, "fail" if (c["id"], u) in fails else "pass") for c in x["checks"] if c["id"] not in skip and (only is None or c["id"] in only) for u in x["sample"]]
        path = self.write(f"r-{lot}.csv", "check,unit,result,observed,evidence\n" + "".join(f"{c},{u},{r},seen on the item,{self.log}\n" for c, u, r in rows))
        return self.do("results", lot, path, *who)

    def both(self, lot, **k):
        self.inspect(lot, **k)
        return self.inspect(lot, who=TWO, **k)


GOOD = f"1,Pat Maker,Rob Hill,{D(-9)}"


def setup(d):
    c = Case(d, roles=False)
    db2 = Case(tempfile.mkdtemp(dir=d))
    fresh = lambda *a: db2.run(QC, "x.db", *a)
    fresh("init", "--project", "X")
    fresh("checklists", "--by", "Planner")
    expect("nothing starts before a person approved the checklists", "has to approve" in fresh("open", c.write("l.csv", HEAD + f"L-1,change,A change,{GOOD},,,,,,\n"), "--by", "Planner")[1])
    expect("an AI cannot approve them", fresh("approve", *ONE)[0] == 1)
    c.do("policy", "bad=5", "--by", "Dana Lee")
    expect("changed limits need a new approval", "changed after they were approved" in c.open(f"L-1,change,A change,{GOOD},,,,,,")[1])
    expect("limits that make no sense are refused", c.do("policy", "good=9", "bad=5", "--by", "Dana Lee")[0] == 1)
    head = "id,check,class,limit,how,evidence\n"
    expect("a limit that cannot be measured is refused", "cannot be measured" in c.do("checklists", c.write("checklist-own.csv", head + "X-1,Welds,major,appropriate quality,Look,Photo\n"), "--by", "Planner")[1])
    expect("your own checklist can be used", c.do("checklists", c.write("checklist-hardware.csv", head + "X-1,Welds have no crack,critical,0,Look with a lens,Photo\n"), "--by", "Planner")[0] == 0 and c.do("approve", "--by", "Dana Lee")[0] == 0)
    c.open(f"L-2,hardware,A frame,{GOOD},,,,,,")
    expect("and is what gets inspected", [x["id"] for x in c.doc("lot", "L-2")["checks"]] == ["X-1"], c.doc("lot", "L-2"))
    expect("every layer of the map has its checks", all(x["layer"] in qc.MAP["quality_control"]["by_layer"] for x in qc.STACK.values()))
    expect("every part can be named", all(qc.part(x["name"]) == k for k, x in qc.STACK.items()))


def sampling(d):
    ok = True
    for size in (8, 40, 100, 220, 1000):
        n, a = qc.sampling(size, 1, 10, 5, 10)
        bad, good = max(1, math.ceil(size * .1)), math.floor(size * .01)
        ok &= n == size or qc.accept_chance(size, bad, n, a) <= .1 and qc.accept_chance(size, good, n, a) >= .95
    expect("each sampling plan keeps both risks", ok)
    rnd, n, a = random.Random(1), *qc.sampling(220, 1, 10, 5, 10)
    got = sum(sum(x < 22 for x in rnd.sample(range(220), n)) <= a for _ in range(20000)) / 20000
    expect("the calculated risk agrees with 20,000 simulated lots", abs(got - qc.accept_chance(220, 22, n, a)) < .01, got)
    c = Case(d)
    c.open(f"H-1,hardware,Modules,200,Supplier,Rob Hill,{D(-9)},test,remote-io,,,,", f"H-2,hardware,Safety modules,30,Supplier,Rob Hill,{D(-9)},test,remote-io,,,yes,")
    one, two = c.doc("lot", "H-1"), c.doc("lot", "H-2")
    expect("a lot is sampled, and a safety lot is inspected completely", len(one["sample"]) < 60 and len(two["sample"]) == 30, (one["why"], two["why"]))
    expect("the sample is not simply the first units", one["sample"] != [str(i) for i in range(1, len(one["sample"]) + 1)])
    expect("checks of the touched part are added", {"ST-PER-1", "ST-PER-2"} <= {x["id"] for x in one["checks"]} and "Remote I/O" in str(one["checks"]))
    u = one["sample"]
    c.both("H-1", fails={("HW-03", x) for x in u[:one["major_limit"]]})
    expect("defects up to the limit do not hold it", "units have major" not in c.do("todo")[1].split("H-2")[0], c.do("todo")[1][:900])
    c.open(f"H-3,hardware,Modules,200,Other supplier,Rob Hill,{D(-9)},test,remote-io,,,,")
    s = c.doc("lot", "H-3")
    c.both("H-3", fails={("HW-03", x) for x in s["sample"][:s["major_limit"] + 1]})
    code, out = c.do("release", "H-3", *GATE)
    expect("one more than the limit does", code == 1 and "major defects" in out, out)
    c.do("reject", "H-3", "--reason", "Bent terminals on several units", *GATE)
    c.do("resubmit", "H-3", "--reason", "All terminals were replaced", "--by", "Dana Lee")
    expect("after a rejection every unit is inspected", len(c.doc("lot", "H-3")["sample"]) == 200)
    c.open(f"H-4,hardware,Modules,200,Other supplier,Rob Hill,{D(-9)},test,remote-io,,,,")
    expect("the next lot from there gets a larger sample", len(c.doc("lot", "H-4")["sample"]) > len(s["sample"]) and "tightened" in c.doc("lot", "H-4")["why"])


def release(d):
    c = Case(d)
    c.open(f"L-1,change,A change,{GOOD},test,Python,,,,", f"L-2,change,A production change,{GOOD},production,Python,{D(60)},,,", "L-3,change,Nobody approved it,1,Pat Maker,,,test,,,,,")
    expect("it is on hold from the start", c.do("release", "L-1", "--by", "Dana Lee")[0] == 1)
    expect("the maker cannot inspect", "made L-1" in c.do("record", "L-1", "CH-01", "1", "pass", "--observed", "approval was seen", "--evidence", c.log, "--by", "pat maker")[1])
    expect("a result needs evidence and what was seen", c.do("record", "L-1", "CH-01", "1", "pass", "--observed", "ok", "--evidence", c.log, *ONE)[0] == 1 and c.do("record", "L-1", "CH-01", "1", "pass", "--observed", "approval was seen", "--evidence", "nothing", *ONE)[0] == 1)
    expect("na needs its reason", c.do("record", "L-1", "CH-05", "1", "na", "--observed", "not needed", "--evidence", c.log, *ONE)[0] == 1)
    expect("critical production checks always need two", "need a second inspector" in c.inspect("L-2")[1])
    expect("the second inspector is another session", c.do("record", "L-2", "CH-01", "1", "pass", "--observed", "approval was seen", "--evidence", c.log, *ai("Other name", "s1"))[0] == 1)
    c.both("L-1")
    expect("the inspector cannot release", c.do("release", "L-1", *ONE)[0] == 1)
    code, out = c.do("release", "L-1", *GATE)
    expect("another AI releases what is clean", code == 0, out)
    c.inspect("L-2", who=TWO)
    expect("production is released by a person", "a person releases this" in c.do("release", "L-2", *GATE)[1] and c.do("release", "L-2", "--by", "Dana Lee")[0] == 0)
    c.both("L-3")
    expect("without an approval nothing is released, not even with a concession", "nobody approved it" in c.do("release", "L-3", "--by", "Dana Lee")[1] and c.do("release", "L-3", "--concession", "we need it now for the start", "--owner", "Ann Cole", "--until", D(9), "--by", "Dana Lee")[0] == 1)
    c.open(f"L-4,change,Two views,{GOOD},test,,,,,")
    c.inspect("L-4")
    c.inspect("L-4", who=TWO, fails={("CH-03", "1")})
    expect("two results that differ need a person", "a person settles it" in c.do("release", "L-4", *GATE)[1] and c.do("record", "L-4", "CH-03", "1", "pass", "--observed", "seen again with both", "--evidence", c.log, "--settle", *GATE)[0] == 1)
    c.do("record", "L-4", "CH-03", "1", "fail", "--observed", "the timeout is still 5 seconds", "--evidence", c.log, "--settle", "--by", "Dana Lee")
    expect("a critical defect holds it", "critical defects" in c.do("release", "L-4", "--by", "Dana Lee")[1])
    c.do("release", "L-4", "--concession", "the timeout only matters in the test plant", "--owner", "Ann Cole", "--until", D(9), "--by", "Dana Lee")
    expect("a person can give a concession, and it is a debt", c.doc("lot", "L-4")["state"] == "released" and c.doc("debt", "L-4-CONCESSION-1")["until"] == D(9))
    c.open("S-1,change,Safety limit," + GOOD + ",test,Safety logic,,,,")
    c.both("S-1")
    expect("safety is released by the functional safety person", c.do("release", "S-1", "--by", "Dana Lee")[0] == 1 and c.do("release", "S-1", "--by", "Kim Roy", "--role", "functional-safety")[0] == 0, c.do("todo"))
    expect("audit agrees", c.do("audit")[0] == 0, c.do("audit"))
    db = sqlite3.connect(c.db)
    x = c.doc("lot", "L-4")
    db.execute("UPDATE docs SET data=? WHERE id='L-4'", (json.dumps(dict(x, state="hold")),))
    db.commit()
    expect("a change behind the tool's back is noticed", "lot:L-4 does not match" in c.do("audit")[1])


def script(d):
    c = Case(d)
    repo = os.path.join(d, "repo")
    os.makedirs(repo)
    git = lambda *a: subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@localhost", *a], check=True, capture_output=True)
    git("init", "-q", "-b", "main")
    c.write("repo/app.py", "print(1)\n")
    git("add", "-A"), git("commit", "-qm", "a"), git("tag", "v1")
    c.write("repo/app.py", "print(2)\n# TODO finish\npassword = 'hunter2hunter2'\nBYPASS := TRUE\n")
    c.write("repo/other.py", "text = 'TBD'\n")
    git("add", "-A"), git("commit", "-qm", "b"), git("tag", "v2")
    c.open(f"L-1,change,A change,{GOOD},test,,,,,")
    code, out = c.do("facts", "L-1", "--repo", repo, "--base", "v1", "--head", "v2", "--scope", "app.py", "--out", os.path.join(d, "f"), *ONE)
    text = open(os.path.join(d, "f", "L-1-facts-1.txt")).read()
    expect("a script finds secrets, leftovers, unfinished text, missing tests and files outside the scope", all(f"fail  {x}" in out for x in ("CH-08", "CH-09", "CH-10", "CH-05", "CH-02")), out)
    expect("the secret itself is not copied", "hunter2" not in text + out, text)
    expect("the approval was before the work", "pass  CH-01" in out, out)
    c.open("L-2,change,Approved later,1,Pat Maker,Rob Hill," + D(0) + ",test,,,,,")
    env = dict(os.environ, GIT_AUTHOR_DATE=D(-3) + "T10:00:00", GIT_COMMITTER_DATE=D(-3) + "T10:00:00")
    c.write("repo/tests/test_app.py", "assert True\n")
    git("add", "-A")
    subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-qm", "c"], check=True, env=env)
    out = c.do("facts", "L-2", "--repo", repo, "--base", "v2", "--head", "HEAD", "--out", os.path.join(d, "f"), *ONE)[1]
    expect("an approval after the work began is found", "fail  CH-01" in out and "pass  CH-05" in out, out)
    expect("without a scope that check stays open", "CH-02" not in out, out)


def hurry(d):
    c = Case(d)
    code, out = c.open(f"L-1,change,Patch after the attack,{GOOD},production: Line 1,Python,{D(2)},security event,,", f"L-2,change,Needed tomorrow,{GOOD},test,,{D(1)},,,", f"L-3,change,Has time,{GOOD},test,,{D(40)},,,")
    ids = {x["id"] for x in c.doc("lot", "L-1")["checks"]}
    expect("after an event the restore checklist and the rushed checks are added", {"RS-01", "RS-10", "CH-20", "CH-21"} <= ids and "RUSHED" in out, ids)
    expect("too little time counts as rushed, enough does not", c.doc("lot", "L-2")["rushed"] and not c.doc("lot", "L-3")["rushed"])
    expect("a second look after it is planned at once", c.doc("debt", "L-1-AFTER")["until"] == D(14))
    c.both("L-2")
    expect("an AI does not release what was rushed", "a hurry or an event" in c.do("release", "L-2", *GATE)[1])
    skip = lambda *a, by=("--by", "Dana Lee"): c.do("skip", *a, "--reason", "no spare controller before Friday", "--instead", "an engineer stays on site", "--owner", "Ann Cole", *by)
    expect("an AI or the maker cannot drop a check", skip("L-1", "CH-13", "--until", D(5), by=ONE)[0] == 1 and skip("L-1", "CH-13", "--until", D(5), by=("--by", "Pat Maker"))[0] == 1)
    expect("a person can, with a date and a protection", skip("L-1", "CH-13", "--until", D(5))[0] == 0)
    c.both("L-1", skip=("CH-13",))
    code, out = c.do("release", "L-1", "--by", "Dana Lee")
    expect("then it is released, and the debt stays", code == 0 and not c.doc("debt", "L-1-CH-13")["paid"], out)
    # the date passes
    db = sqlite3.connect(c.db)
    v = qc.Record(c.db)
    v.put("debt", "L-1-CH-13", dict(c.doc("debt", "L-1-CH-13"), until=D(-1)), "test", "tool", "time passes")
    v.db.commit()
    c.open(f"L-4,change,Next change there,{GOOD},production: Line 1,,{D(40)},,,", f"L-5,change,Somewhere else,{GOOD},staging,Rust,{D(40)},,,")
    c.both("L-4"), c.both("L-5")
    expect("an overdue debt holds the next release in the same place", "overdue since" in c.do("release", "L-4", "--by", "Dana Lee")[1], c.do("release", "L-4", "--by", "Dana Lee"))
    expect("and not one somewhere else", c.do("release", "L-5", "--by", "Dana Lee")[0] == 0, c.do("todo"))
    expect("the maker cannot close it", c.do("pay", "L-1-CH-13", "--observed", "rollback worked in 4 minutes", "--evidence", c.log, "--by", "Pat Maker")[0] == 1)
    c.do("pay", "L-1-CH-13", "--observed", "rollback worked in 4 minutes", "--evidence", c.log, *ONE)
    expect("after the check is done, the next release is free", c.do("release", "L-4", "--by", "Dana Lee")[0] == 0, c.do("todo"))
    head = "id,what,when,lots,preventable,prevented_by,found_by\n"
    expect("prevention that is on no plan does not count", "is not on the maintenance plan" in c.do("events", c.write("e.csv", head + f"E-1,The gateway stopped,{D(-1)},L-1,yes,MT-99,\n"), "--by", "Dana Lee")[1])
    c.do("events", c.write("e.csv", head + f"E-1,The gateway stopped,{D(-1)},L-1,yes,,\n"), "--by", "Dana Lee")
    expect("an event asks what would have prevented and found it", c.doc("debt", "E-1-PREVENT") and c.doc("debt", "E-1-DETECT"))
    c.do("maintenance", c.write("m.csv", "id,about,subject,phase,type,task,test,every_days,owner,last_done\nMT-1,asset,Gateway,operate,preventive,Restart test,It starts,30,Ann Cole," + D(-1) + "\n"), "--by", "Dana Lee")
    c.do("events", c.write("e.csv", head + f"E-1,The gateway stopped,{D(-1)},L-1,yes,MT-1,RS-05\n"), "--by", "Dana Lee")
    expect("naming a planned task and a check closes both", c.doc("debt", "E-1-PREVENT")["paid"] and c.doc("debt", "E-1-DETECT")["paid"])
    c.do("report", "--out", os.path.join(d, "rep"))
    page = open(os.path.join(d, "rep", "quality-report.md")).read()
    expect("the report compares rushed releases with planned ones", "In a hurry or after an event | 1 | 1 (100%)" in page and "enough lots" in page, page[-3500:])
    expect("and lists what was left out, by whom and until when", "an engineer stays on site" in page and "closed on" in page)


def maintenance(d):
    c = Case(d)
    kit = os.path.join(HERE, "..", "assets", "maintenance-template.csv")
    code, out = c.do("maintenance", kit, "--by", "Dana Lee")
    expect("the template covers assets, people, data and operations", code == 0 and "25 tasks" in out, out)
    expect("it says for which phases nothing is planned", "people in design" in out, out)
    head = "id,about,subject,phase,type,task,test,every_days,low,high,lead_days,last_done,owner,class,parts,where\n"
    bad = lambda row: c.do("maintenance", c.write("b.csv", head + row + "\n"), "--by", "Dana Lee")[0] == 1
    expect("a task without interval, limit or owner is refused", bad("A,asset,X,operate,preventive,Look,Seen,,,,,,Ann,,,") and bad("A,asset,X,operate,predictive,Read,Seen,30,,,,,Ann,,,") and bad("A,asset,X,operate,preventive,Look,Seen,30,,,,,,,,"))
    x = Case(tempfile.mkdtemp(dir=d))
    x.do("maintenance", x.write("m.csv", head + f"M-1,data,Backups,operate,preventive,Restore a backup,It starts,30,,,,{D(-40)},Ann Cole,critical,Python,\nM-2,asset,UPS,operate,predictive,Measure minutes,Not below 30,30,30,,90,,Ann Cole,critical,ups-power,\nM-3,person,Shift,operate,preventive,Drill manual operation,Safe in 5 minutes,180,,,,{D(-10)},Ann Cole,major,,\n"), "--by", "Dana Lee")
    x.open(f"L-1,change,Report change,{GOOD},test,Python,{D(40)},,,", f"L-2,change,UPS change,{GOOD},test,ups-power,{D(40)},,,", f"L-3,change,Rust change,{GOOD},test,Rust,{D(40)},,,")
    for i in ("L-1", "L-2", "L-3"):
        x.both(i)
    expect("an overdue critical task holds a release that needs it", "maintenance M-1 (Backups) is overdue" in x.do("release", "L-1", "--by", "Dana Lee")[1], x.do("todo"))
    expect("and not one that does not", x.do("release", "L-3", "--by", "Dana Lee")[0] == 0)
    expect("without evidence it was not done", x.do("done", "M-1", "pass", "--observed", "the backup started", "--evidence", "none", "--by", "Ann Cole")[0] == 1)
    x.do("done", "M-1", "fail", "--observed", "the backup was empty", "--evidence", x.log, "--by", "Ann Cole")
    expect("a failed test holds it too, although it was on time", "is failed" in x.do("release", "L-1", "--by", "Dana Lee")[1])
    x.do("done", "M-1", "pass", "--observed", "restored and started in 9 minutes", "--evidence", x.log, "--by", "Ann Cole")
    expect("a passed test frees it", x.do("release", "L-1", "--by", "Dana Lee")[0] == 0, x.do("todo"))
    for days, value in ((-120, 60), (-90, 55), (-60, 50), (-30, 45)):
        x.do("measure", "M-2", str(value), "--on", D(days), "--evidence", x.log, "--by", "Ann Cole")
    out = x.do("measure", "M-2", "40", "--on", D(0), "--evidence", x.log, "--by", "Ann Cole")[1]
    when = dt.date.fromisoformat(re.search(r"about (\S+?),", out)[1])
    expect("a falling battery is forecast before it fails", "act now" in out and abs((when - dt.date.today()).days - 60) <= 2, out)
    expect("the forecast holds the release that depends on it", "is act now" in x.do("release", "L-2", "--by", "Dana Lee")[1])
    x.do("measure", "M-2", "28", "--evidence", x.log, "--by", "Ann Cole")
    expect("a value past its limit is a failure", "failed" in x.do("status")[1])
    out = x.do("next")[1]
    expect("a failed task goes to corrective action", "M-2  ->  corrective-action:root-cause" in out, out)


def numbers(d):
    lots = lambda bad: [(f"L{i}", 50, b, False) for i, b in enumerate(bad)]
    calm = [2, 3, 1, 2, 4, 2, 3, 2, 1, 3, 2, 2, 3, 1, 2, 4, 2, 1, 3, 2]
    expect("too few lots give no signal", "too few" in qc.signals(lots(calm[:9]), 20)[2][0])
    p, rows, say = qc.signals(lots(calm + [2, 3]), 20)
    expect("a calm process gives none either", say[0].startswith("no signal") and abs(p - sum(calm) / 1000) < 1e-9, say)
    expect("a jump is a signal", any("L20" in x and "above the limit" in x for x in qc.signals(lots(calm + [14]), 20)[2]))
    expect("nine in a row on one side are a signal", any("nine in a row above" in x for x in qc.signals(lots(calm + [4] * 9), 20)[2]))
    expect("six rising in a row are a signal", any("six in a row rising" in x for x in qc.signals(lots(calm + [1, 2, 3, 4, 5, 6]), 20)[2]))
    lo, hi = qc.wilson(18, 20)
    expect("the range for planted mistakes is right", abs(lo - .699) < .002 and abs(hi - .972) < .002, (lo, hi))
    c = Case(d)
    c.do("policy", "baseline=3", "planted=5", "--by", "Dana Lee"), c.do("approve", "--by", "Dana Lee")
    for i in range(4):
        c.open(f"D-{i},document,Report {i},20,Pat Maker {i},,,,,,,,")
        s = c.doc("lot", f"D-{i}")["sample"]
        c.both(f"D-{i}", fails={("DO-05", u) for u in s[:12]} if i == 3 else ())
    c.do("report", "--out", os.path.join(d, "rep"))
    svg = open(os.path.join(d, "rep", "chart-document.svg")).read()
    page = open(os.path.join(d, "rep", "quality-report.md")).read()
    expect("the report has a control chart with the signal", svg.count("<circle") == 4 and "#c0392b" in svg or "a defect where the first 3 lots had none" in page, page[-2500:])
    c.do("reject", "D-3", "--reason", "Many wrong numbers in it", "--by", "Dana Lee"), c.do("release", "D-1", "--by", "Dana Lee"), c.do("release", "D-0", "--by", "Dana Lee")
    expect("lots stay in the order in which they came, whatever happens to them", [x[0] for x in qc.series(qc.Record(c.db), "document")] == ["D-0", "D-1", "D-2", "D-3"])
    expect("and hands it to corrective action", "The process moved" in c.do("next")[1])
    # planted mistakes
    c.open("W-1,ai-work,Results of the reviewer,60,reviewer-1,,,,,,,,")
    seeds = "id,lot,unit,check,what\n" + "".join(f"S-{i},W-1,{i * 7},AI-0{i},A made-up source\n" for i in range(1, 7))
    expect("an AI cannot plant mistakes", c.do("plant", c.write("s.csv", seeds), *ONE)[0] == 1)
    c.do("plant", c.write("s.csv", seeds), "--by", "Dana Lee")
    expect("a planted unit is in the inspection, and nothing gives it away", all(str(i * 7) in c.doc("lot", "W-1")["sample"] for i in range(1, 7)) and "made-up" not in c.do("todo")[1])
    hit = {(f"AI-0{i}", str(i * 7)) for i in range(1, 4)}
    c.inspect("W-1", fails=hit)
    out = c.do("todo")[1]
    expect("an AI that misses too many cannot inspect alone", "need a second inspector" in out, out[:800])
    c.inspect("W-1", who=TWO, fails=hit)
    code, out = c.do("release", "W-1", *GATE)
    expect("nothing is released while planted mistakes are in it", "planted mistakes are still in it" in out and "critical defects" not in out, out)
    c.do("unplant", "W-1", "--by", "Dana Lee")
    expect("planted mistakes do not count as defects", c.do("release", "W-1", *GATE)[0] == 0, c.do("todo"))
    c.do("report", "--out", os.path.join(d, "rep"))
    page = open(os.path.join(d, "rep", "quality-report.md")).read()
    expect("the report shows what each AI found", "Inspector bot (B 2) | 6 | 3 (50%)" in page and "below the limit" in page, page)
    expect("it goes to quality assurance", "quality-assurance:process" in c.do("next")[1])


def others(d):
    """POA&M, verification, validation, handoffs."""
    c = Case(d)
    f = {"fingerprint": f"{1:016x}", "rule": "PY-INJ-01", "title": "Defect", "file": "report.py", "line": 1, "cwe": "CWE-78"}
    t = lambda *a: c.run(TRACK, "poam.db", *a)
    t("init", "--project", "Test")
    t("import", c.write("r.json", json.dumps({"results": [{"finding": f, "result": "confirmed"}]})), "--by", "Finder bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    t("plan", "1", "--fix-by", "person", "--found-in", "test", "--fix-in", "test", "--by", "Dana Lee")
    t("fixed", "1", "--evidence", c.log, "--by", "Fixer Pat")
    c.run(VERIFY, "v.db", "init", "--project", "Test")
    c.run(VERIFY, "v.db", "collect", "--requirements", c.write("q.csv", "id,text\nREQ-1,The gateway shall answer within 1 second.\n"))
    plan = {"repeat_share": 0, "claims": [{"id": "REQ-1", "independence": "fresh-session", "criterion": "The answer arrives within 1 second.", "checks": [{"case": "limit", "method": "inspection", "steps": "Read the log of the test run.", "expect": "under 1 second", "environment": "test"}]}]}
    c.run(VERIFY, "v.db", "plan", c.write("p.json", json.dumps(plan)), "--by", "Planner")
    c.run(VERIFY, "v.db", "approve", "--by", "Dana Lee")
    c.run(VERIFY, "v.db", "record", "REQ-1/1", "pass", "--observed", "0.4 seconds in the log", "--evidence", c.log, *ai("Tester bot", "t1"))
    c.run(VERIFY, "v.db", "report", "--out", os.path.join(d, "vr"))
    code, out = c.do("collect", "--poam", os.path.join(d, "poam.db"), "--verification", os.path.join(d, "vr", "verification-report.json"), "--by", "Planner")
    lot = c.doc("lot", "QC-PL-0001")
    expect("a fix on the POA&M becomes a lot, with its approval and its part", lot and lot["made_by"] == "Fixer Pat" and lot["approved_by"] == "Dana Lee" and lot["parts"] == ["defect-testing:python"], out)
    expect("so does the work of an AI in verification", "Tester bot in independent-verification" in out or any("QC-Tester-bot" in x for x in out.splitlines()), out)
    expect("collecting again adds nothing", "nothing new" in c.do("collect", "--poam", os.path.join(d, "poam.db"), "--by", "Planner")[1])
    c.both("QC-PL-0001", fails={("CH-04", "1")})
    out = c.do("next", "--handoffs", os.path.join(d, "hand"))[1]
    expect("a defect goes back to remediation, with a handoff file", "QC-PL-0001 CH-04  ->  remediation:pull-request (approved-fix-remediation)" in out and any(x.endswith(".json") for x in os.listdir(os.path.join(d, "hand"))), out)
    c.do("report", "--out", os.path.join(d, "rep"))
    code, out = c.do("push", "--poam", os.path.join(d, "poam.db"), "--report", os.path.join(d, "rep", "quality-report.json"), *ONE)
    expect("the defect becomes an item on the POA&M", "PL-0002: new" in out and "NOT MET" in out, out)
    c.do("reject", "QC-PL-0001", "--reason", "The test passes without the fix", "--by", "Dana Lee"), c.do("resubmit", "QC-PL-0001", "--reason", "The test was corrected", "--by", "Dana Lee")
    c.both("QC-PL-0001")
    c.do("release", "QC-PL-0001", "--by", "Dana Lee")
    c.do("pass-on", "--out", os.path.join(d, "on"))
    c.run(VALIDATE, "u.db", "init", "--project", "Test")
    code, out = c.run(VALIDATE, "u.db", "collect", "--needs", c.write("n.csv", "id,need,user,situation,parts\nN-1,The night report is printed,lead,night,Python\n"), "--events", os.path.join(d, "on", "events-for-validation.csv"))
    expect("a release is an event that validation can read", code == 0 and "for QC-QC-PL-0001" in out, out)
    out = c.do("next")[1]
    expect("and is handed to verification and validation", "QC-PL-0001  ->  verification:independent (independent-verification)" in out and "validation:intended-use (validation)" in out, out)
    flow = json.load(open(os.path.join(TOP, "interdependencies.json"), encoding="utf-8"))
    linked = {x["needs"] for x in flow["links"] if x["from"] == "quality-control:change"}
    expect("every skill it calls is on the catalog's map", {"remediation:pull-request", "corrective-action:root-cause", "verification:independent", "validation:intended-use", "quality-assurance:process", "orchestration:traceability"} <= linked, linked)
    big, start = Case(tempfile.mkdtemp(dir=d)), time.time()
    for i in range(8):
        big.open(f"B-{i},ai-work,Results {i},1000,Maker {i},,,,,,,,")
        big.inspect(f"B-{i}")
    took = time.time() - start
    expect("it stays fast with thousands of results", took < 40, f"{took:.0f} seconds")
    x = Case(tempfile.mkdtemp(dir=d))
    kit = lambda n: os.path.join(HERE, "..", "assets", n)
    ok = [x.do("open", kit("lots-template.csv"), "--by", "Planner"), x.do("maintenance", kit("maintenance-template.csv"), "--by", "Planner"), x.do("events", kit("events-template.csv"), "--by", "Planner")]
    expect("the templates work as they are", all(k[0] == 0 for k in ok), ok)
    x.do("plant", kit("seeds-template.csv"), "--by", "Dana Lee")
    expect("so does the one for planted mistakes", x.doc("seed", "SEED-1") is not None)


if __name__ == "__main__":
    for part in (setup, sampling, release, script, hurry, maintenance, numbers, others):
        print(f"== {part.__name__}")
        with tempfile.TemporaryDirectory() as d:
            part(d)
    print(f"{sum(checks)} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
