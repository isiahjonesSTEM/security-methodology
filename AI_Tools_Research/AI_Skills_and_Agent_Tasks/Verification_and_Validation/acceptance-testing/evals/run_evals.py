#!/usr/bin/env python3
"""Checks of the acceptance testing skill. Every plant, name and value here is invented. No internet is used, and nothing is connected.

  python3 run_evals.py
"""
import csv
import datetime as dt
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL, ROOT = os.path.join(HERE, ".."), os.path.join(HERE, "..", "..", "..")
TOOL = os.path.join(SKILL, "scripts", "accept.py")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import accept as A     # noqa: E402

ok = bad = 0
ME = ("--by", "Reader bot", "--agent", "--model", "Model A 1", "--session", "s1", "--why", "It is my part of the plan")
ANA, DANA, SAM, KIM, RAE = (("--by", n) for n in ("Ana Ruiz", "Dana Lee", "Sam Ortiz", "Kim Novak", "Rae Kim"))
day = lambda n: (dt.date.today() + dt.timedelta(days=n)).isoformat()


def expect(name, good, detail=""):
    global ok, bad
    if good:
        ok += 1
    else:
        bad += 1
        print(f"FAIL {name}\n     {str(detail)[-1500:]}")


def P(*a):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ACTOR_")}
    return subprocess.run([sys.executable, *map(str, a)], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)


class Plant:
    def __init__(self, d, fixed=True, approve=True):
        self.d, self.db = d, os.path.join(d, "a.db")
        self.ev = self.file("evidence.txt", "seen")
        self.good("init", "--project", "Example")
        for k in ("sets", "systems", "requirements", "functions", "cases", "people", "parts"):
            text = open(os.path.join(SKILL, "assets", f"{k}-example.csv"), encoding="utf-8").read()
            if fixed:
                text = text.replace("The narrative allows 90 percent, and the recipe 80", "").replace("2.0,2.1", "2.1,2.1").replace("4.1,4.1,3.9", "4.1,4.1,4.1").replace('031,URS,The feed stops at low level before the pump runs dry,quality;safety,tested,FAT;SAT,,,Stop within 5 s,,time to stop,,5', '031,URS,The feed stops at low level before the pump runs dry,quality;safety,tested,FAT;SAT,,,Stop within 2 s,,time to stop,,2')
            self.good("load", k, self.file(f"{k}.csv", text), *ANA)
        if approve:
            self.good("approve", *ANA)
            self.good("approve", *SAM, "--role", "functional-safety")

    def file(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        return p

    def run(self, *a):
        r = P(TOOL, "--db", self.db, *a)
        return r.returncode, (r.stdout + r.stderr).strip()

    def good(self, *a):
        c, o = self.run(*a)
        expect(f"works: {' '.join(map(str, a))[:90]}", c == 0, o)
        return o

    def no(self, name, *a, says=""):
        c, o = self.run(*a)
        expect(name, c == 1 and says in o, o)
        return o

    def world(self):
        return A.World(A.Record(self.db))

    def gate(self, name):
        for w, r in ((ANA, "owner"), (SAM, "functional-safety"), (KIM, "user")):
            c, o = self.run("gate", name, "--open", "--reason", "Everything was seen and is complete", "--evidence", self.ev, *w, "--role", r)
            if "is open" in o:
                return o
        return o

    def test(self, stage, case, res="pass", **k):
        x = dict({"observed": "Seen at the device, with alarm and record", "refused": "It was refused, with alarm and record", "place": {"FAT": "factory", "SAT": "installed", "UAT": "trial-run", "SIT": "installed"}[stage], "where": "Line 3", "signals": "simulated" if stage == "FAT" else "real", "evidence": self.ev, "witness": "Dana Lee", "by": "Rae Kim" if stage != "UAT" else "Kim Novak"}, **k)
        lim = self.world().limit(case)
        if lim and "value" not in x and res == "pass":
            x["value"] = "1.5"
        return self.run("test", stage, case, res, *(y for a, b in x.items() if b is not None for y in ("--" + a.replace("_", "-"), b)))

    def fill(self, stage, skip=(), only=None):
        w, rows = self.world(), []
        for c, k in w.cases.items():
            if stage in k["stages"] and c not in skip and (only is None or c in only) and w.state(c, stage)[0] not in A.GOOD:
                rows.append({"stage": stage, "case": c, "result": "pass", "observed": f"{c}: seen at the device, with alarm and record", "refused": "It was refused, with alarm and record", "value": "1.5" if w.limit(c) else "", "signals": "simulated" if stage == "FAT" else "real", "place": {"FAT": "factory", "SAT": "installed", "UAT": "trial-run", "SIT": "installed"}[stage], "where": "Line 3", "evidence": self.ev, "tested_by": "Rae Kim" if stage != "UAT" else "Kim Novak", "witness": "Dana Lee", "partner": "Example Packers", "fixed": "Terminal 14 was tightened" if w.runs.get(f"{stage}|{c}") else ""})
        f = os.path.join(self.d, f"{stage}.csv")
        with open(f, "w", encoding="utf-8", newline="") as fh:
            c = csv.DictWriter(fh, A.SHEET)
            c.writeheader()
            c.writerows(rows)
        return self.good("load", "results", f, *DANA)

    def ready(self, stage, version="1.0"):
        self.good("freeze", stage, "--version", version, "--evidence", self.ev, *DANA)
        o = self.gate(f"ready-{stage}")
        expect(f"the gate ready-{stage} opens", "is open" in o, o)


def library(_):
    B = A.LIB
    expect("70 checks, each with a way to try it, a stage and a group", len(A.CHECKS) == 70 and all(x["works"] and x["try"] and x["stages"] and x["group"] in A.GROUPS for x in A.CHECKS.values()))
    expect("each stage has checks for safety, quality and security", all({k for x in A.CHECKS.values() if s in x["stages"] for k in A.GROUPS[x["group"]]["lens"]} >= {"quality", "safety", "security"} for s in ("FAT", "SAT", "UAT")))
    expect("15 lifecycles, and one of them is for the user's own rules", len(A.LIFE) == 15 and "own" in A.LIFE and all(b in A.BASES for x in A.LIFE.values() for b in x["map"].values()))
    expect("the FRCS checklist has its 13 areas and 50 measures", len(A.READY["frcs-2016"]["requirements"]) == 50 and len({r["id"].split(".")[0] for r in A.READY["frcs-2016"]["requirements"]}) == 13)
    expect("the GMP points cover URS, DQ, IQ, OQ and PQ", {s for r in A.READY["gmp-security"]["requirements"] for s in r["stages"]} == {"URS", "DQ", "IQ", "OQ", "PQ"})
    expect("each ready requirement names checks that exist, or is done by hand", all(set(r["checks"]) <= set(A.CHECKS) and (r["checks"] or r["class"] == "by-hand") for s in A.READY.values() for r in s["requirements"]))
    expect("46 own conditions", len(A.OWN) == 46 and all(x["never"] and x["how"] in ("records", "person") and (x["how"] == "person" or x["rule"]) for x in A.OWN.values()))
    import re
    src = open(TOOL, encoding="utf-8").read()
    expect("each condition of the records has a rule in the tool", not (lost := [x["id"] for x in A.OWN.values() if x["rule"] and f'"{x["rule"]}"' not in src]), lost)
    names = json.load(open(os.path.join(ROOT, "Engineering_References", "weakness-prevention", "assets", "crosswalk.json"), encoding="utf-8"))["names"]
    wrong = [q for g in A.GROUPS.values() for q in g["crosswalk"]["NIST SP 800-53 Rev. 5"] if names["NIST SP 800-53 Rev. 5"].get(q.split(" ", 1)[0]) != q.split(" ", 1)[1]]
    wrong += [q for g in A.GROUPS.values() for q in g["crosswalk"].get("ISA/IEC 62443-3-3", []) if names["ISA/IEC 62443-3-3"].get(re.match(r"SR \d\.\d+", q)[0]) != q.split(" ", 2)[2]]
    expect("IDs and official names agree with the crosswalk of the catalog", not wrong, wrong)
    for t, k in (("building automation", "BAS"), ("SIS", "SIS"), ("burner management system", "BURNER")):
        expect(f"{t} is understood", A.system_type(t) == k)
    try:
        A.system_type("BMS")
        expect("BMS alone is a question", False)
    except A.Refused as e:
        expect("BMS alone is a question", "burner" in str(e))


def sources(d):
    p = Plant(d, approve=False)
    p.good("start", "frcs-2016", *ANA), p.good("start", "gmp-security", *ANA)
    w = p.world()
    kinds = {x["kind"] for x in w.sets.values()}
    expect("law, standard, contract, own rules and ready sets stand side by side", {"standard", "contract", "internal", "user", "customer"} <= kinds and len(w.reqs) == 9 + 50 + 18)
    expect("each requirement of each source gets a test or a person", not [r for r in w.reqs if w.req_state(r)[0] == "no test"], [r for r in w.reqs if w.req_state(r)[0] == "no test"])
    same = {s: {w.req_state(r)[0] for r, x in w.reqs.items() if x["set"] == s and x["class"] == "tested"} for s in w.sets}
    expect("a tested requirement starts as not tested, whatever its source", all(x <= {"not tested"} for x in same.values()), same)
    expect("own stage names are understood", w.req_stages("gmp-security:IQ-S1") == ["SAT"] and w.req_stages("gmp-security:PQ-S1") == ["UAT"] and w.req_stages("IEC61511:15") == ["SAT"])
    f = p.file("r.csv", "id,set,name,kinds,stages,checks\nX-1,HOUSE,Gate of the plant manager,quality,Cold test=FAT;Hot test=SAT,SEQ-01\n")
    p.good("load", "requirements", f, *ANA)
    expect("a company can use its own stage names", p.world().req_stages("HOUSE:X-1") == ["FAT", "SAT"])
    p.no("an unknown stage name is a question", "load", "requirements", p.file("r2.csv", "id,set,name,stages\nX-2,HOUSE,Something,Warm test\n"), *ANA, says="Warm test=SAT")
    p.good("load", "sets", p.file("s.csv", "id,name,kind,edition\nLAW,An act about plants,law,2025\n"), *ANA)
    c, o = p.run("plan")
    expect("somebody has to say whether a law counts, and load what it asks", c == 1 and "LAW: does An act about plants count here?" in o and "LAW: it counts here, and has no requirements" in o, o[:900])
    p.no("nobody approves before that", "approve", *ANA, says="LAW")
    expect("a named set without requirements is always a finding", "LAW SCOPE" in p.run("always")[1])
    p.no("an AI does not decide what counts", "apply", "LAW", "no", "--reason", "It is for other plants", "--evidence", p.ev, *ME, says="only a person")
    p.good("apply", "LAW", "no", "--reason", "It counts only for plants above 50 MW", "--evidence", p.ev, *ANA)
    expect("with a reason in writing it is out, and stays in the record", "LAW" not in p.run("always")[1] and p.world().applies["LAW"]["by"] == "Ana Ruiz")
    p.good("load", "sets", p.file("s.csv", "id,name,kind,edition,contract_edition\nUFC,UFC 4-010-06,customer,2016,2026\n"), *ANA)
    expect("another edition than in the contract is a finding", "UFC EDITION" in p.run("compare")[1])
    q = tempfile.mkdtemp(dir=d)
    e = Plant(q, approve=False)
    e.good("load", "sets", e.file("s.csv", "id,name,kind,edition\nURS,Needs,contract,1\nHOUSE,Rules,contract,1\n"), *ANA)
    expect("the tool asks for the user's own rules", "own rules for safety, quality or security" in e.run("plan")[1])


def plan(d):
    p = Plant(d, fixed=False, approve=False)
    c, o = p.run("plan", "--out", os.path.join(d, "s"))
    expect("plan writes a sheet for each stage, and questions for the users", {"test-sheet-FAT.csv", "test-sheet-SAT.csv", "test-sheet-UAT.csv", "cases-to-write.csv", "questions-for-users.md"} <= set(os.listdir(os.path.join(d, "s"))), o)
    lim = p.world().limit("C-01")
    expect("the strictest limit counts", lim["max"] == 2 and lim["differ"], lim)
    o = p.run("compare")[1]
    expect("different limits, a design that does not agree, a wrong part and an old spare are seen", all(x in o for x in ("C-01 DIFFER", "F-02 DIFFER", "HMI-3 PART", "PLC-3 SPARE")), o)
    bads = [("a vague expected result", "C-9,Something,FAT,works,F-01,,,stop it,", "can be read in any way"), ("no forbidden way", "C-9,Something,FAT,The valve closes at once,F-01,,,,", "forbidden or failure way"), ("none without a reason", "C-9,Something,FAT,The valve closes at once,F-01,,,none,", "why is there no")]
    for name, row, says in bads:
        q = Plant(tempfile.mkdtemp(dir=d), approve=False)
        q.good("load", "cases", q.file("c.csv", "id,what,stages,expected,function,requirements,allowed,forbidden,unit\n" + row + "\n"), *ANA)
        q.no(f"{name} stops the approval", "approve", *ANA, says=says)
    q = Plant(tempfile.mkdtemp(dir=d), approve=False)
    q.good("load", "requirements", q.file("r.csv", "id,set,name,min,max,unit\nH-1,HOUSE,Stops not faster than this,3,,s\n"), *ANA)
    q.good("load", "cases", q.file("c.csv", "id,what,stages,expected,function,requirements,allowed,forbidden\nC-9,Stop,FAT,It stops inside of the limits,F-01,HOUSE:H-1;CONTRACT:B-12,run,cut the wire\n"), *ANA)
    q.no("limits that no value can meet are a question", "approve", *ANA, says="no value can meet")
    q.good("load", "requirements", q.file("r.csv", "id,set,name\nH-2,HOUSE,Nobody thought of a test\n"), *ANA)
    q.no("a requirement without a test stops the approval", "approve", *ANA, says="HOUSE:H-2")
    q.no("BMS alone is refused", "load", "systems", q.file("y.csv", "id,what,type\nB-1,House,BMS\n"), *ANA, says="burner management")
    p.no("somebody outside of the list cannot approve", "approve", "--by", "Nobody Known", says="not on the list")
    p.good("approve", *ANA)
    p.no("a protection needs the functional safety person, too", "gate", "ready-FAT", says="not approved")
    p.no("an AI does not approve", "approve", *ME, says="only a person")
    p.good("approve", *SAM, "--role", "functional-safety")
    p.good("load", "requirements", p.file("r.csv", "id,set,name,checks\nH-3,HOUSE,One more rule,SEC-07\n"), *ANA)
    expect("a new requirement needs a new approval", not A.approved(p.world()))
    p.no("an AI without a reason is refused", "load", "people", os.path.join(SKILL, "assets", "people-example.csv"), *ME[:-2], says="--why")


def testing(d):
    p = Plant(d)
    c, o = p.test("FAT", "C-01")
    expect("no test before the gate is open", c == 1 and "ready-FAT is not open" in o, o)
    p.no("the gate needs a frozen version", "gate", "ready-FAT", says="no version is frozen")
    p.ready("FAT")
    T = lambda name, says, *a, **k: (lambda r: expect(name, r[0] == 1 and says in r[1], r[1]))(p.test(*a, **k))
    T("never in a plant that produces", "before production", "FAT", "C-01", place="running")
    T("a FAT is not done on site", "the place of a FAT", "FAT", "C-01", place="installed")
    T("only the good way is no pass", "only the good way", "FAT", "C-01", refused=None)
    T("a value above the strictest limit is no pass", "outside of the strictest limit", "FAT", "C-01", value="3")
    T("a limit needs a value", "Give the measured", "FAT", "C-01", value=None)
    T("works is no observation", "at least 3 words", "FAT", "C-01", observed="works")
    T("a hold point needs a witness", "hold point", "FAT", "C-03", witness=None)
    T("a tester is not the own witness", "no witness", "FAT", "C-03", witness="Rae Kim")
    T("evidence has to be a file", "is not a file", "FAT", "C-01", evidence="nothing.txt")
    T("a case stays in its stage", "not planned for SAT", "SAT", "C-02")
    T("real or simulated has to be said", "real or simulated", "FAT", "C-01", signals=None)
    expect("a good test is recorded", p.test("FAT", "C-01")[0] == 0)
    w = p.world()
    expect("one test counts for two sources, and each keeps its own result", all("FAT" not in w.req_state(r)[1] for r in ("URS:031", "CONTRACT:B-12")) and w.state("C-01", "FAT")[0] == "pass")
    c, o = p.test("FAT", "C-02", "fail", observed="95 percent reached the pump over the interface")
    expect("a fail is on the punch list at once", "P-001, class B" in o, o)
    c, o = p.test("FAT", "C-03", "fail", observed="The valve needed 4 seconds")
    expect("a failed protection is class A", "class A" in o, o)
    T("after a fail, a pass needs what was changed", "What was changed", "FAT", "C-02")
    p.no("an AI does not change a class", "punch", "P-002", "--class", "C", "--reason", "It is only a wish of somebody", *ME, says="only a person")
    p.no("the owner cannot lower class A", "punch", "P-002", "--class", "B", "--reason", "The time is short enough for us", *ANA, says="functional safety person")
    p.no("class A cannot be accepted with a limit", "condition", "P-002", "--limit", "Only half full", "--until", day(30), "--reason", "The ship leaves on Friday", *ANA, says="class A")
    c, o = p.test("FAT", "C-02", fixed="Limit block added in the controller")
    expect("a passed test closes the point", c == 0 and "P-001" not in A.open_points(p.world()))
    expect("and the failed run stays in the record", [r["result"] for r in p.world().runs["FAT|C-02"]] == ["fail", "pass"])
    # an AI prepares
    c, o = p.run("test", "FAT", "LINE-3/SEQ-01", "pass", "--observed", "The log shows all nine steps in order", "--refused", "Step 4 was held when the signal was missing", "--place", "factory", "--where", "Bay 2", "--signals", "simulated", "--evidence", p.ev, *ME)
    expect("what an AI read is prepared", c == 0 and p.world().state("LINE-3/SEQ-01", "FAT")[0] == "prepared", o)
    p.no("an AI does not confirm itself", "confirm", "FAT", "LINE-3/SEQ-01", *ME, says="only a person")
    p.good("confirm", "FAT", "LINE-3/SEQ-01", *DANA)
    expect("a person confirms it", p.world().state("LINE-3/SEQ-01", "FAT")[0] == "pass")
    p.good("tester", "ai", "--reason", "The model was measured with planted mistakes", *ANA)
    p.run("test", "FAT", "LINE-3/SEQ-02", "pass", "--observed", "The log shows each change of mode", "--refused", "A second place could not take over", "--place", "factory", "--where", "Bay 2", "--signals", "simulated", "--evidence", p.ev, *ME)
    p.run("test", "FAT", "TRIP-3/SIF-01", "pass", "--observed", "The log shows each trip in order", "--refused", "Nothing else moved in the log", "--place", "factory", "--where", "Bay 2", "--signals", "simulated", "--evidence", p.ev, "--witness", "Dana Lee", *ME)
    w = p.world()
    expect("a person can allow that it counts, and never at a hold point", w.state("LINE-3/SEQ-02", "FAT")[0] == "pass" and w.state("TRIP-3/SIF-01", "FAT")[0] == "prepared")
    c, o = p.test("FAT", "LINE-3/SEQ-03", "deferred", observed="The drive comes next week")
    expect("deferred needs owner and date", c == 1 and "--owner" in o, o)
    c, o = p.test("FAT", "LINE-3/SEQ-03", "deferred", observed="The drive comes next week", owner="Rae Kim", until=day(9))
    expect("and then it is recorded", c == 0, o)
    # changes
    o = p.good("change", "CH-1", "--what", "Timer of the overfill trip changed", "--affects", "F-01", "--stage", "FAT", "--in-source", "no", *RAE)
    w = p.world()
    expect("a change makes results old, also of what is built on it", w.state("C-01", "FAT")[0] == "changed" and "C-01" in o, o)
    o = p.run("compare")[1]
    expect("changed after its test, and not in the source: both are findings", "C-01 CHANGED" in o and "CH-1 BACKPORT" in o, o)
    p.no("nobody can decide it away", "decide", "C-01", "CHANGED", "--reason", "It was only a small change of a timer", "--evidence", p.ev, "--until", day(30), *ANA, "--role", "owner", says="nobody can decide")
    p.test("FAT", "C-01")
    p.test("FAT", "C-02", "na", observed="The supplier says that this never happens")
    expect("a failed check that suddenly does not apply is a finding", "C-02 EXPLAINED" in p.run("compare")[1])
    p.test("FAT", "C-02")
    expect("a new test settles it", p.world().state("C-01", "FAT")[0] == "pass")
    p.good("load", "requirements", p.file("r.csv", "id,set,name,kinds,class,stages,measure,max,unit\nB-12,CONTRACT,Feed pump stops at low level,quality,tested,FAT;SAT,time to stop,1,s\n"), *ANA)
    expect("a changed requirement makes its case stale", "C-01 STALE" in p.run("compare")[1])
    # self, silence, sheets
    p.no("a sheet stops at the line with a mistake, and records nothing", "load", "results", p.file("x.csv", "stage,case,result,observed,refused,signals,place,where,evidence,witness\nFAT,LINE-3/SEQ-01,pass,Seen at the device,It was refused there,real,factory,Bay 2,evidence.txt,Dana Lee\nFAT,LINE-3/SEQ-05,pass,works,,real,factory,Bay 2,evidence.txt,\n"), *DANA)
    con = sqlite3.connect(p.db)
    con.execute("UPDATE docs SET data=replace(data, '95 percent reached', '80 percent reached') WHERE kind='run'")
    con.commit(), con.close()
    expect("a changed record is noticed", p.run("audit")[0] == 1)


def always(d):
    p = Plant(d)
    p.ready("FAT")
    p.test("FAT", "C-01", witness="Lee Owner", by="Rae Kim")
    p.good("load", "people", p.file("pp.csv", "who,role,company\nLee Owner,witness,Example Integrators\n"), *ANA)
    o = p.run("always")[1]
    expect("only the maker saw it", "C-01 SELF" in o, o)
    p.good("decide", "C-01", "SELF", "--reason", "A small pump, and the owner looks at site", "--evidence", p.ev, "--until", day(30), *ANA, "--role", "owner")
    expect("the owner can decide that for a time, and it stays in the report", "DECIDED by Ana Ruiz" in p.run("always")[1])
    p.fill("FAT", skip=("C-01",))
    p.test("FAT", "C-01", fixed="Nothing, the owner sees it now")
    expect("what a person has to judge stops the gate", "IEC61511:13" in p.run("gate", "pass-FAT")[1])
    p.good("hand", "IEC61511:13", "--observed", "Looked at the record with the shift leader", "--evidence", p.ev, *SAM)
    o = p.gate("pass-FAT")
    expect("FAT is passed", "is open" in o, o)
    p.good("leftover", "L-9", "--kind", "bypass", "--where", "LSHH-301", "--stage", "SAT", *RAE)
    p.ready("SAT")
    p.no("a protection is never reused from the factory", "reuse", "C-03", "--from", "FAT", "--to", "SAT", "--reason", "It was tested in the factory last week", "--evidence", p.ev, *ANA, says="complete protection")
    p.no("an AI does not reuse", "reuse", "LINE-3/DOC-02", "--from", "FAT", "--to", "SAT", "--reason", "Nothing was changed since then", "--evidence", p.ev, *ME, says="only a person")
    p.good("reuse", "LINE-3/DOC-02", "--from", "FAT", "--to", "SAT", "--reason", "Same parts, sealed transport, seals were intact", "--evidence", p.ev, *ANA)
    expect("a result of the factory can count again, with a reason", p.world().state("LINE-3/DOC-02", "SAT")[0] == "reused")
    p.test("SAT", "C-03", signals="simulated")
    p.fill("SAT", skip=("C-03", "TRIP-3/SIF-02", "LINE-3/COM-01", A.TOGETHER))
    p.test("SAT", "TRIP-3/SIF-02", "fail", observed="The valve moved in 6 seconds, and 1 was asked")
    p.test("SAT", "LINE-3/COM-01")
    o = p.run("gate", "ready-UAT")[1]
    expect("what is open stops the next gate", "class A" in o and "ALL/TOGETHER" in o, o)
    p.good("freeze", "UAT", "--version", "1.0", "--evidence", p.ev, *DANA)
    o = p.gate("ready-UAT")
    expect("nobody can open it, also not the owner", "stays closed" in o, o)
    # somebody goes on in spite of it: a record of another tool, or a mistake
    v = A.Record(p.db)
    v.put("gate", "ready-UAT", {"signed": {}, "file": None, "on": day(0), "step": v.step() + 1}, "Somebody", "person", "gate opened")
    v.db.close()
    o = p.run("always")[1]
    expect("work that went on with class A, a protection only simulated, and no common event are findings", "OPENGATE" in o and "C-03 CHAIN" in o and "TOGETHER" in p.run("compare")[1], o)
    c, o = p.test("UAT", "LINE-3/USE-01", by="Rae Kim", witness="Dana Lee")
    o = p.run("always")[1]
    expect("a UAT without users is a finding", "LINE-3/USE-01 NOUSER" in o, o)
    c, o = p.run("test", "UAT", "LINE-3/USE-01", "pass", "--observed", "The shift changed the product alone", "--refused", "A wrong number was asked back", "--place", "trial-run", "--where", "Line 3", "--signals", "real", "--evidence", p.ev, "--witness", "Dana Lee", *ME)
    expect("an AI is no user", c == 1 and "done by users" in o, o)
    p.no("a safety finding is decided by the functional safety person", "decide", "C-03", "CHAIN", "--reason", "The vendor says that it is fast enough", "--evidence", p.ev, "--until", day(30), *ANA, "--role", "owner", says="functional safety")
    expect("the partner of an interface is missing", "LINE-3/COM-01 PARTNER" in p.run("compare")[1])
    p.no("whoever put it in does not say that it is gone", "removed", "L-9", "--observed", "Jumper is out, seen at the panel", *RAE, says="somebody else")
    p.good("started", day(-1), *DANA)
    expect("use before the handover is a finding", "INUSE" in p.run("compare")[1])
    p.good("warranty", day(10), *DANA), p.good("punch", "P-001", "--owner", "Rae Kim", "--until", day(20), *ANA)
    expect("a warranty that ends too early is a finding", "WARRANTY" in p.run("compare")[1])


def stages(d):
    p = Plant(d, approve=False)
    expect("SIT is a part of SAT", A.stages(A.Record(p.db)) == ["FAT", "SAT", "UAT"] and p.world().cases[A.TOGETHER]["stages"] == ["SAT"])
    g = [x for x, _ in A.gates(A.Record(p.db))]
    expect("six gates", g == ["ready-FAT", "pass-FAT", "ready-SAT", "ready-UAT", "pass-UAT", "handover"], g)
    p.good("stages", "--integration", "own", "--reason", "Our company wants a last test before production", *ANA)
    w = p.world()
    expect("or a last stage of its own before production", w.line == ["FAT", "SAT", "UAT", "SIT"] and w.cases[A.TOGETHER]["stages"] == ["SIT"] and [x for x, _ in A.gates(w.v)][-2:] == ["pass-SIT", "handover"])
    p.good("stages", "--integration", "own", "--after", "SAT", "--reason", "The users come after the integrated test", *ANA)
    expect("or between SAT and UAT", p.world().line == ["FAT", "SAT", "SIT", "UAT"])
    p.good("load", "requirements", p.file("r.csv", "id,set,name,stages,checks\nL-5,HOUSE,Integrated test level 5,L5=SIT,SEQ-01\n"), *ANA)
    expect("a set can ask for it by its own name", p.world().req_stages("HOUSE:L-5") == ["SIT"])
    p.good("load", "cases", p.file("c.csv", "id,what,stages,expected,function,requirements,allowed,forbidden\nC-5,Loss of the grid,SIT,All systems end in the designed state,F-01,HOUSE:L-5,run at full load,open the main breaker\n"), *ANA)
    p.good("approve", *ANA), p.good("approve", *SAM, "--role", "functional-safety")
    p.good("stages", "--integration", "part", "--reason", "There is no time left for it", *ANA)
    expect("dropping it after the approval is a finding", "SIT DROPPED" in p.run("compare")[1])
    p.good("date", "FAT", day(1), *ANA)
    expect("a date without a ready system is a finding", "FAT EARLY" in p.run("compare")[1])


def others(d):
    p = Plant(d)
    iec = os.path.join(ROOT, "Verification_and_Validation", "iec-62443-testing")
    X = lambda *a: P(os.path.join(iec, "scripts", "iec.py"), "--db", os.path.join(d, "i.db"), *a)
    X("init", "--project", "x")
    for k in ("zones", "systems", "assets"):
        X("load", k, os.path.join(iec, "assets", f"{k}-example.csv"), *ANA)
    r = X("share", "--out", os.path.join(d, "iec"))
    f = os.path.join(d, "iec", "test-cases-for-fat-and-sat.csv")
    rows = list(csv.DictReader(open(f, encoding="utf-8-sig"))) if os.path.exists(f) else []
    with open(f, "w", encoding="utf-8", newline="") as fh:
        c = csv.DictWriter(fh, list(rows[0]))
        c.writeheader(), c.writerows([x for x in rows if x["id"].startswith("AHU-1|")][:6])
    p.no("a part that nobody knows is a question", "collect", "--cases", f, *ME, says="to which system")
    p.good("load", "parts", p.file("q.csv", "id,what,system\nAHU-1,Controller,LINE-3\n"), *ANA)
    o = p.good("collect", "--cases", f, "--set", "SEC62443", *ME)
    w = p.world()
    expect("the open 62443 cases come in as a requirement set, with the same steps", sum(x["set"] == "SEC62443" for x in w.reqs.values()) == 6 and all(w.req_state(q)[0] == "not tested" for q, x in w.reqs.items() if x["set"] == "SEC62443"), o)
    plc = os.path.join(ROOT, "Engineering_References", "plc-logic-engineering")
    N = lambda *a: P(os.path.join(plc, "scripts", "never_list.py"), "--db", os.path.join(d, "n.db"), *a)
    N("init", "--project", "x"), N("elements", os.path.join(plc, "assets", "elements-template.csv"), *ANA)
    N("share", "--out", os.path.join(d, "never"), *ANA)
    f2 = os.path.join(d, "never", "test-cases-for-fat-and-sat.csv")
    p.good("load", "parts", p.file("q.csv", "id,what,system\n" + "".join(f"{e},Element,LINE-3\n" for e in sorted({x["element"].split()[0] for x in csv.DictReader(open(f2, encoding="utf-8-sig"))}))), *ANA)
    o = p.good("collect", "--cases", f2, *ME)
    expect("the never list of the logic skill comes in as it is", sum(x["set"] == "never" for x in p.world().reqs.values()) > 50, o)
    val = os.path.join(d, "uat-sheet.md")
    open(val, "w").write("# UAT test sheet: x\n\nPlan\n\n## UN-01/1: The operators notice the alarm\n\n- **Passes when:** acknowledged within 10 s\n- **Case:** normal, real setting, in test\n- **Done by:** 2 operators\n- **Steps:** Trip the pump during a shift change\n- **Expected:** The alarm is acknowledged within 10 seconds\n\n")
    p.no("a sheet of validation needs a system, when there are several", "collect", "--sheets", val, *ME, says="to which system")
    p.good("load", "parts", p.file("q.csv", "id,what,system\nThe,Word,LINE-3\n"), *ANA)
    p.good("collect", "--sheets", val, *ME)
    expect("sheets of validation come in", "V-UN-01-1" in p.world().cases)
    p.good("collect", "--requirements", p.file("crit.csv", "id,text,kind,priority\nQ-1,The report is right,quality,high\n"), "--set", "QA", *ME)
    expect("criteria of quality assurance come in, and each wants a test", p.world().req_state("QA:Q-1")[0] == "no test")
    p.good("load", "requirements", p.file("r.csv", "id,set,name,checks,stages,systems\nQ-1,QA,The report is right,ALM-05,FAT,LINE-3\n"), *ANA)
    p.good("approve", *ANA), p.good("approve", *SAM, "--role", "functional-safety"), p.ready("FAT")
    can = next(c for c in p.world().cases if c.startswith("AHU-1") and c.endswith("-can"))
    p.test("FAT", can), p.test("FAT", "LINE-3/ALM-05"), p.test("FAT", "C-03", "fail", observed="The valve needed 4 seconds")
    out = os.path.join(d, "share")
    p.good("share", "--out", out)
    rd = lambda n: list(csv.DictReader(open(os.path.join(out, n), encoding="utf-8-sig")))
    expect("each requirement of each source has a line with its result", len(rd("requirement-results.csv")) == len(p.world().live()))
    expect("quality assurance gets its criterion back", any(x["id"] == "Q-1" and x["result"] == "pass" for x in rd("results-for-quality-assurance.csv")))
    back = rd("results-for-iec-62443.csv")
    expect("62443 gets its result back in the form of its sheet", len(back) == 1 and back[0]["subject"] == "AHU-1" and back[0]["as"] == "can" and back[0]["item"] in json.loads(P("-c", f"import sys,json;sys.path.insert(0,{os.path.join(iec, 'scripts')!r});import iec;print(json.dumps(list(iec.ITEM)))").stdout), back)
    ver, cap, trk = (os.path.join(ROOT, *x) for x in (("Verification_and_Validation", "independent-verification", "scripts", "verify.py"), ("Quality_and_Improvement", "corrective-action", "scripts", "capa.py"), ("Workflow_and_Traceability", "poam-and-traceability", "scripts", "tracker.py")))
    P(ver, "--db", os.path.join(d, "v.db"), "init", "--project", "x")
    r = P(ver, "--db", os.path.join(d, "v.db"), "collect", "--work", os.path.join(out, "work-for-verification.csv"), *ME)
    expect("verification reads the passed checks", r.returncode == 0, r.stdout + r.stderr)
    P(cap, "--db", os.path.join(d, "c.db"), "init", "--project", "x")
    r = P(cap, "--db", os.path.join(d, "c.db"), "open", "--events", os.path.join(out, "cases-for-corrective-action.csv"), *ME)
    r = r if r.returncode == 0 else P(cap, "--db", os.path.join(d, "c.db"), "open", os.path.join(out, "cases-for-corrective-action.csv"), *ME)
    expect("corrective action opens the cases", r.returncode == 0, r.stdout + r.stderr)
    db = os.path.join(d, "poam.db")
    P(trk, "--db", db, "init", "--project", "x")
    o = p.good("push", "--poam", db, *ME)
    r = p.run("push", "--poam", db, *ME)[1]
    expect("the punch list is on the POA&M once, also after a second push", "class A" in o and o.count("\n") == r.count("\n") and sqlite3.connect(db).execute("SELECT COUNT(*) FROM items").fetchone()[0] == len(o.splitlines()), o + r)
    o = p.good("next", "--handoffs", os.path.join(d, "h"))
    expect("next names skills and people", "corrective-action:root-cause" in o and "verification:independent" in o and "requirement-testing:iec-62443" in o, o)


def clean(d):
    p = Plant(d)
    p.ready("FAT")
    p.good("place", "FAT", "--differs", "Valves were simulated, and the network had one switch", *DANA)
    p.fill("FAT")
    p.good("hand", "IEC61511:13", "--observed", "Looked at the record with the shift leader", "--evidence", p.ev, *SAM)
    expect("FAT is passed", "is open" in p.gate("pass-FAT"))
    p.ready("SAT"), p.fill("SAT")
    p.no("a set is not accepted before each requirement is shown", "accept", "IEC61511", "--reason", "All of it was looked at", "--evidence", p.ev, *SAM, "--role", "functional safety person", says="open")
    p.good("hand", "IEC61511:15", "--observed", "Looked at the record with the shift leader", "--evidence", p.ev, *SAM)
    p.ready("UAT"), p.fill("UAT")
    w = p.world()
    expect("a paper that a test only supports waits for a person", w.req_state("HOUSE:SAF-05")[0] == "by hand" and w.req_state("HOUSE:SAF-09")[0] == "by hand")
    p.no("looking at paper does not replace a test", "hand", "HOUSE:SEC-07", "--observed", "The list of accounts looks right to me", "--evidence", p.ev, *ANA, says="can be tested")
    for r in ("HOUSE:SAF-05", "HOUSE:SAF-09"):
        p.good("hand", r, "--observed", "Looked at the record with the shift leader", "--evidence", p.ev, *SAM)
    o = p.gate("pass-UAT")
    expect("UAT is passed, with the users", "is open" in o and "user" in p.world().opened["pass-UAT"]["signed"], o)
    p.no("the handover waits for the papers and for whoever accepts", "gate", "handover", says="IEC61511")
    p.no("the wrong role does not accept", "accept", "IEC61511", "--reason", "All of it was looked at", "--evidence", p.ev, *ANA, "--role", "buyer", says="is accepted by")
    p.good("accept", "IEC61511", "--reason", "All of it was looked at", "--evidence", p.ev, *SAM, "--role", "functional safety person")
    p.good("accept", "HOUSE", "--reason", "Our rules are met here", "--evidence", p.ev, "--by", "Pat Manager", "--role", "plant manager")
    p.no("what runs has to be what was accepted", "gate", "handover", says="fingerprint of what runs")
    p.no("another version needs a change", "freeze", "handover", "--version", "1.1", "--evidence", p.ev, *DANA, says="What changed")
    p.good("freeze", "handover", "--version", "1.0", "--evidence", p.ev, *DANA)
    o = p.gate("handover")
    expect("then it is handed over", "is open" in o, o)
    f = p.run("compare")
    expect("no finding is left", f[0] == 0, f[1])
    st = A.own_state(p.world(), A.findings(p.world()), {})
    for i, x in st.items():
        if x[0] != "answered":
            p.good("answer", i, "yes", "--observed", "Asked all who took part", "--evidence", p.ev, *DANA)
    c, o = p.run("report", "--out", os.path.join(d, "r"))
    text = open(os.path.join(d, "r", "acceptance-report.md"), encoding="utf-8").read()
    expect("and the report says so, for each source", c == 0 and "Accepted and handed over" in text and all(f"## {s}: " in text for s in ("URS", "CONTRACT", "HOUSE", "IEC61511")), o + text[:600])
    expect("nothing is left to do, and the record is complete", p.run("todo")[0] == 0 and p.run("audit")[0] == 0, p.run("todo")[1])
    p.good("change", "CH-9", "--what", "New firmware in the drive", "--affects", "LINE-3", "--stage", "UAT", "--in-source", "yes", *RAE)
    o = p.run("compare")[1]
    expect("a change after the handover opens it again", "CH-9 AFTER" in o and "CHANGED" in o and p.run("report", "--out", os.path.join(d, "r"))[0] == 1, o[:600])


def conditions(d):
    p = Plant(d)
    p.ready("FAT")
    p.test("FAT", "LINE-3/ALM-05", "fail", observed="The sum of the shift is wrong")
    p.fill("FAT")
    expect("a retest closes the point", not A.open_points(p.world()))
    p.good("hand", "IEC61511:13", "--observed", "Looked at the record with the shift leader", "--evidence", p.ev, *SAM)
    p.gate("pass-FAT"), p.ready("SAT")
    p.test("SAT", "LINE-3/ALM-05", "partial", observed="The sum is right, and the unit is missing")
    p.fill("SAT", skip=("LINE-3/ALM-05",))
    p.good("hand", "IEC61511:15", "--observed", "Looked at the record with the shift leader", "--evidence", p.ev, *SAM)
    p.good("freeze", "UAT", "--version", "1.0", "--evidence", p.ev, *DANA)
    o = p.run("gate", "ready-UAT")[1]
    expect("a point without owner and date stops the gate", "no owner or date" in o, o)
    i = next(iter(A.open_points(p.world())))
    p.good("punch", i, "--owner", "Rae Kim", "--until", day(20), "--class", "B", "--reason", "The report is needed for the customer", *ANA)
    expect("with both, users can start", "is open" in p.gate("ready-UAT"), p.run("gate", "ready-UAT")[1])
    p.test("UAT", "LINE-3/ALM-05", "partial", observed="The unit is still missing", witness="Dana Lee")
    p.fill("UAT", skip=("LINE-3/ALM-05",))
    for r in ("HOUSE:SAF-05", "HOUSE:SAF-09"):
        p.good("hand", r, "--observed", "Looked at the record with the shift leader", "--evidence", p.ev, *SAM)
    p.gate("pass-UAT"), p.good("freeze", "handover", "--version", "1.0", "--evidence", p.ev, *DANA)
    expect("class B stops the handover", "class B" in p.run("gate", "handover")[1], p.run("gate", "handover")[1] + p.run("punch")[1])
    p.no("somebody outside does not accept it", "condition", i, "--limit", "The unit is written by hand", "--until", day(20), "--reason", "The correction comes with the next version", *RAE, says="owner")
    p.good("condition", i, "--limit", "The unit is written by hand", "--until", day(20), "--reason", "The correction comes with the next version", *ANA)
    o = p.run("gate", "handover")[1]
    expect("the owner can accept it with a limit and a date", "class B" not in o, o)
    p.good("share", "--out", os.path.join(d, "s"))
    expect("and operation gets to know it", "written by hand" in open(os.path.join(d, "s", "for-operation.csv"), encoding="utf-8-sig").read())


def main():
    for t in (library, sources, plan, testing, always, stages, others, clean, conditions):
        d = tempfile.mkdtemp()
        try:
            t(d)
        except Exception as e:      # noqa: BLE001
            import traceback
            expect(f"{t.__name__} runs to the end", False, traceback.format_exc()[-1500:] + str(e)[:800])
        finally:
            shutil.rmtree(d, ignore_errors=True)
    print(f"{ok} checks passed" + (f", {bad} FAILED" if bad else ""))
    return int(bool(bad))


if __name__ == "__main__":
    sys.exit(main())
