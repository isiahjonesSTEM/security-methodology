#!/usr/bin/env python3
"""Tests of this skill, with an invented plant and planted mistakes. python3 run_evals.py"""
import csv
import datetime as dt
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
ROOT = os.path.join(SKILL, "..", "..")
TOOL = os.path.join(SKILL, "scripts", "iec.py")
sys.path[:0] = [os.path.join(SKILL, "scripts"), os.path.join(ROOT, "Workflow_and_Traceability", "attribution")]
import iec as I     # noqa: E402

ok = bad = 0
AI = ("--by", "helper", "--agent", "--model", "Model A 1", "--session", "s1", "--why", "It is my part of the plan")
ME = ("--by", "Kim Novak", "--why", "Test of the plan")
soon = (dt.date.today() + dt.timedelta(days=60)).isoformat()


def expect(name, cond, more=""):
    global ok, bad
    ok, bad = ok + bool(cond), bad + (not cond)
    if not cond:
        print(f"FAIL {name}\n     {str(more)[:1500]}")


class Plant:
    def __init__(self, d, name="i.db", load=True, approve=True):
        self.d, self.db = d, os.path.join(d, name)
        self.ev = os.path.join(d, "evidence.txt")
        open(self.ev, "w").write("seen on the bench\n")
        self.run("init", "--project", "Example")
        if load:
            for k in ("zones", "systems", "assets", "paths", "measures", "claims"):
                self.good("load", k, os.path.join(SKILL, "assets", f"{k}-example.csv"), *ME)
        if load and approve:
            for a, t in (("SUP-1", "SAR"), ("HOST-1", "HDR"), ("AHU-1", "EDR"), ("SW-1", "NDR"), ("BMC-1", "EDR")):
                self.good("type", a, t, "--reason", "Compared with the definitions of 4-2", *ME[:2])
            self.sign()

    def run(self, *a, env=None):
        p = subprocess.run([sys.executable, TOOL, "--db", self.db, *a], capture_output=True, text=True, encoding="utf-8", env=env)
        return p.returncode, p.stdout + p.stderr

    def good(self, *a):
        c, o = self.run(*a)
        if c:
            raise AssertionError(f"{a}: {o}")
        return o

    def sign(self):
        self.good("approve", "--by", "Ana Ruiz")
        self.good("approve", "--by", "Sam Ortiz", "--role", "functional-safety")

    def test(self, s, i, res, *more, by=ME, **k):
        x = {"as": "can", "how": "tried", "place": "bench", "where": "Bench 2", "observed": "It was refused and recorded", "evidence": self.ev, "approved-by": "Ana Ruiz", "version": I.World(I.Record(self.db)).assets.get(s, {}).get("version") or "1", **{q.replace("_", "-"): y for q, y in k.items()}}
        if x["as"] == "here" and "place" not in k:
            x["place"] = "before-start"
        return self.run("test", s, i, res, *[z for q, y in x.items() if y is not None for z in (f"--{q}", str(y))], *more, *by)

    def fill(self, subjects, results=None, modes=("can", "here"), who="Kim Novak"):
        """Fill the test sheets: everything passes, except what results says {(subject, item, mode, interface): result}."""
        out = os.path.join(self.d, "sheets")
        self.run("plan", *subjects, "--out", out)
        for s in subjects:
            path = os.path.join(out, f"test-sheet-{s}.csv")
            rows = list(csv.DictReader(open(path, encoding="utf-8-sig")))
            for r in rows:
                if r["as"] not in modes:
                    continue
                res = next((y for (a, b, c, f), y in (results or {}).items() if a == s and b == r["item"] and c in (r["as"], "*") and f in (r["interface"], "*")), "pass")
                if res is None:
                    continue
                r.update(result=res, observed=f"{r['item']} seen on {r['interface']}", how="tried", place="bench" if r["as"] == "can" else "before-start", where="Bench 2" if r["as"] == "can" else "Block A", version=r["version"] or "1", evidence=self.ev, approved_by="Ana Ruiz", tested_by=who)
            with open(path, "w", newline="") as fh:
                w = csv.DictWriter(fh, rows[0])
                w.writeheader()
                w.writerows(rows)
            self.good("load", "results", path, "--by", "Kim Novak")

    def world(self):
        return I.World(I.Record(self.db))

    def rules(self):
        return {(x["about"], x["rule"]) for x in I.findings(self.world())}


def library():
    tr = json.load(open(os.path.join(SKILL, "assets", "requirements.json"), encoding="utf-8"))
    names = I.CROSS["names"]
    expect("every requirement of 3-3 and 4-2 is there, with the same official names as in the crosswalk", {k: x["name"] for k, x in tr["requirements"].items()} == {**names["ISA/IEC 62443-3-3"], **names["ISA/IEC 62443-4-2"]})
    expect("51 and 73 requirements, 49 and 49 enhancements", [sum(x["standard"] == s for x in I.REQ.values()) for s in ("3-3", "4-2")] == [51, 73] and [sum(bool(x["re"]) for x in I.ITEM.values() if x["std"] == s) for s in ("3-3", "4-2")] == [49, 49])
    expect("levels never go down from one enhancement to the next, and are 1 to 4", all(1 <= y <= 4 for x in I.REQ.values() for y in [x["from"], *[e["from"] for e in x["enhancements"]]]) and all(e["from"] >= x["from"] for x in I.REQ.values() for e in x["enhancements"]))
    rows = {t: {I.ITEM[i]["no"] for i in I.items_of_types([t])} | {I.no_of(r) for r in I.adds([t])} for t in I.TYPES}
    expect("58, 58, 58 and 52 rows for EDR, HDR, NDR and SAR", [len(rows[t]) for t in ("EDR", "HDR", "NDR", "SAR")] == [58, 58, 58, 52])
    expect("each row has its own check for that type, and no other", all(set(x["for"]) == {t for t in I.TYPES if n in rows[t]} for n, x in I.NUM.items()))
    expect("labels that do not exist are not there", not {"SR 1.14", "CR 1.6", "CR 1.13", "CR 2.3", "CR 5.2", "CR 7.5", "EDR 1.1", "HDR 4.1", "NDR 5.1", "SAR 3.10"} & set(I.REQ))
    for t, want in (("CR1.1 re(1)", "CR 1.1 RE 1"), ("sr 5.2 RE3", "SR 5.2 RE 3"), ("EDR 3.14", "EDR 3.14")):
        expect(f"{t} is read as {want}", I.item_id(t) == want)
    for t in ("CR 1.6", "SR 1.14", "NDR 1.1", "CR 1.1 RE 9"):
        try:
            I.item_id(t)
            expect(f"{t} is refused", False)
        except I.Refused:
            expect(f"{t} is refused", True)
    for t, want in (("BAS", "BAS"), ("bcs", "BAS"), ("Building Management System", "BAS"), ("burner management system", "SIS"), ("Burner Management", "SIS"), ("BPCS", "PCS"), ("scada", "SCADA"), ("EPMS", "EPMS")):
        expect(f"{t} is {want}", I.system_type(t) == want)
    for t in ("BMS", "bms", "Tunnel system"):
        try:
            I.system_type(t)
            expect(f"{t} is not guessed", False)
        except I.Refused as e:
            expect(f"{t} is not guessed", "Which one is it" in str(e) if t.lower() == "bms" else "like" in str(e), e)
    expect("an own name works with like", I.system_type("Tunnel system", "SCADA") == "SCADA")
    expect("own conditions: 56, and 40 are looked at in the records", len(I.OWN) == 56 and sum(x["how"] == "records" for x in I.OWN.values()) == 40)
    src = open(TOOL, encoding="utf-8").read()
    used = set(re.findall(r'add\("([A-Z]+)"', src))
    expect("each rule of the conditions is a rule of the tool or is refused by it", {x["rule"] for x in I.OWN.values() if x["rule"]} - used <= {"SHARED", "TARGET", "PLANT", "RESULT"}, {x["rule"] for x in I.OWN.values()} - used)
    expect("every number has its closest controls", all(I.near(n) for n in I.NUM))
    expect("the crosswalk of a component requirement names the system requirement and the control", {x["standard"] for x in I.crosswalk(["CR 1.1 RE 1"])} == {"ISA/IEC 62443-4-2", "ISA/IEC 62443-3-3", "NIST SP 800-53 Rev. 5"})


def plan(d):
    p = Plant(d, approve=False)
    c, o = p.run("plan")
    expect("types have to be confirmed by a person", c == 1 and o.count("a person confirms the type") == 5, o)
    expect("usual parts that are missing are asked for", "BURN-1: no HDR, NDR, SAR" in o, o)
    expect("an AI does not confirm a type", "only a person can type" in p.run("type", "AHU-1", "EDR", "--reason", "It is an embedded device", *AI)[1])
    expect("an AI that does not name its model is refused", "--model" in p.run("load", "zones", os.path.join(SKILL, "assets", "zones-example.csv"), "--by", "x", "--agent")[1])
    expect("software and its computer are two assets", "two assets" in p.run("type", "SUP-1", "SAR,HDR", "--reason", "It is both of them", *ME[:2])[1])
    expect("a wrong type is refused", "EDR, HDR, NDR or SAR" in p.run("type", "SUP-1", "PLC", "--reason", "It is a controller", *ME[:2])[1])
    expect("nothing is tested before the approval", "approves the zones" in p.test("AHU-1", "CR 1.3", "pass")[1])
    expect("not approved while something is missing", "not ready" in p.run("approve", "--by", "Ana Ruiz")[1])
    o = [p.good("type", a, t, "--reason", "Compared with the definitions of 4-2", *ME[:2]) for a, t in (("SUP-1", "SAR"), ("HOST-1", "HDR"), ("AHU-1", "EDR"), ("SW-1", "EDR,NDR"), ("BMC-1", "EDR"))]
    expect("a device can have two types, and gets the checks of both", {"EDR 3.14", "NDR 3.14", "NDR 5.2"} <= set(p.world().items("SW-1")) and "SAR 3.2" not in p.world().items("SW-1"))
    expect("the owner alone is not enough with a safety zone", "functional safety person" in p.good("approve", "--by", "Ana Ruiz"))
    p.good("approve", "--by", "Sam Ortiz", "--role", "functional-safety")
    expect("approved", "Approved." in p.run("plan")[1])
    n = p.good("plan", "AHU-1", "BAS-1", "SUP-1", "--out", os.path.join(d, "s"))
    rows = list(csv.DictReader(open(os.path.join(d, "s", "test-sheet-AHU-1.csv"), encoding="utf-8-sig")))
    expect("a sheet shows each interface alone", {r["interface"] for r in rows if r["item"] == "CR 1.1"} == {"web page", "programming port"}, n)
    expect("a sheet stops at the target level", {r["from_level"] for r in rows if r["from_level"]} == {"SL 1", "SL 2", "SL 3"} and not any(r["item"] == "CR 2.1 RE 4" for r in rows))
    expect("a sheet holds SL-C and SL-A, system requirements to which it adds something, and the common rules", {r["as"] for r in rows} == {"can", "here"} and {"SR 2.3", "SR 7.5", "SR 5.4", "SR 1.6", "CCSC 1"} <= {r["item"] for r in rows})
    expect("what an EDR shows is for an EDR", all("EDR:" in r["what_this_type_shows"] for r in rows if r["from_level"]))
    sy = list(csv.DictReader(open(os.path.join(d, "s", "test-sheet-BAS-1.csv"), encoding="utf-8-sig")))
    expect("the sheet of a system asks the questions of its type", any("BACnet" in r["what_this_type_shows"] for r in sy) and all(r["item"].startswith("SR") for r in sy))
    p.good("load", "zones", os.path.join(SKILL, "assets", "zones-example.csv"), *ME)
    expect("the same table again changes nothing", "Approved." in p.run("plan")[1])
    z = os.path.join(d, "z.csv")
    for name, body, want in (("an unknown zone in a system", "id,what,type,zones\nX-1,x,SCADA,Z-NO\n", "no such zone"), ("BMS alone in a system table", "id,what,type,zones\nX-1,x,BMS,Z-BLD\n", "Which one is it"), ("an unknown column", "id,what,type,colour\nX-1,x,SCADA,red\n", "unknown columns"), ("an ID that is used", "id,what,type,zones\nAHU-1,x,SCADA,Z-BLD\n", "already belongs")):
        open(z, "w").write(body)
        c, o = p.run("load", "systems", z, *ME)
        expect(f"refused: {name}", c == 1 and want in o, o)
    open(z, "w").write("id,what,kind,connects\nC-9,x,conduit,Z-BLD\n")
    expect("a conduit connects two zones", "two zones" in p.run("load", "zones", z, *ME)[1])
    expect("what is used cannot be dropped", "still names" in p.run("drop", "zones", "Z-BLD", "--reason", "It is not needed", *ME[:2])[1])
    p.good("drop", "paths", "P-01", "--reason", "The cable was taken out", *ME[:2])
    expect("a dropped row is gone, and the approval too", "P-01" not in p.world().paths and "Not approved" in p.run("plan")[1] and p.run("audit")[0] == 0)


def results(d):
    p = Plant(d)
    T = p.test
    for name, a, k, want in (("a test in the running plant", ("AHU-1", "CR 1.3", "pass"), {"as": "here", "place": "running"}, "only read"), ("a try without approval", ("AHU-1", "CR 1.3", "pass"), {"approved_by": None}, "--approved-by"),
                             ("a bench result as SL-A", ("AHU-1", "CR 1.3", "pass"), {"as": "here", "place": "bench"}, "belongs to SL-C"), ("a requirement of another type", ("AHU-1", "NDR 5.2", "pass"), {}, "does not belong"), ("SR on a component that has the CR", ("AHU-1", "SR 1.1", "pass"), {}, "does not belong"),
                             ("a missing interface", ("AHU-1", "CR 1.1", "pass"), {}, "on which interface"), ("an unknown interface", ("AHU-1", "CR 1.1", "pass"), {"interface": "radio"}, "no interface"), ("no evidence", ("AHU-1", "CR 1.3", "pass"), {"evidence": "gone.txt"}, "not a file"),
                             ("harm with pass", ("AHU-1", "CR 1.3", "pass"), {"harm": "control"}, "did not pass"), ("deferred without owner", ("AHU-1", "CR 1.3", "deferred"), {}, "owner and a date"), ("two words only", ("AHU-1", "CR 1.3", "pass"), {"observed": "it works"}, "words"),
                             ("a test in the future", ("AHU-1", "CR 1.3", "pass"), {"on": soon}, "future")):
        c, o = T(*a, **k)
        expect(f"refused: {name}", c == 1 and want in o, o)
    st = lambda s, i, m="can": p.world().state(s, i, m)[0]
    T("AHU-1", "CR 1.3", "pass")
    expect("a tried result passes for SL-C, and SL-A stays open", st("AHU-1", "CR 1.3") == "pass" and st("AHU-1", "CR 1.3", "here") == "not tested")
    T("AHU-1", "CR 1.3", "pass", as_="", **{"as": "here", "how": "read", "place": "running", "approved_by": None}) if False else p.good("test", "AHU-1", "CR 1.3", "pass", "--as", "here", "--how", "read", "--place", "running", "--where", "Block A", "--version", "4.1", "--observed", "The account list agrees", "--evidence", p.ev, *ME)
    expect("read in the running plant counts, when the function was tried before with this version", st("AHU-1", "CR 1.3", "here") == "pass")
    p.good("test", "AHU-1", "CR 1.4", "pass", "--as", "here", "--how", "read", "--place", "running", "--where", "Block A", "--version", "4.1", "--observed", "The names were compared", "--evidence", p.ev, *ME)
    expect("reading alone does not show that it refuses", st("AHU-1", "CR 1.4", "here") == "read, not tried" and ("AHU-1", "READ") in p.rules())
    T("AHU-1", "CR 1.1", "pass", interface="web page")
    expect("one of two interfaces is not enough", st("AHU-1", "CR 1.1") == "not tested on every interface")
    T("AHU-1", "CR 1.1", "fail", interface="programming port", observed="It opened without any login")
    expect("one interface that fails, fails the requirement, and is always a finding", st("AHU-1", "CR 1.1") == "fail" and ("AHU-1", "INTERFACE") in p.rules())
    expect("a pass after a fail needs to say what was fixed", "--fixed" in T("AHU-1", "CR 1.1", "pass", interface="programming port")[1])
    expect("with the fix it passes", T("AHU-1", "CR 1.1", "pass", interface="programming port", fixed="Access level set in the project")[0] == 0 and st("AHU-1", "CR 1.1") == "pass" and ("AHU-1", "INTERFACE") not in p.rules())
    T("AHU-1", "CR 2.8", "pass", version="4.0")
    expect("a result of an older version does not count", st("AHU-1", "CR 2.8") == "old version" and ("AHU-1", "OLD") in p.rules())
    c, o = T("AHU-1", "CR 2.9", "pass", by=AI)
    expect("a result of an AI waits for a person", c == 0 and "A person confirms" in o and st("AHU-1", "CR 2.9") == "prepared", o)
    expect("an AI does not confirm it", "only a person" in p.run("confirm", "AHU-1", "CR 2.9", "--as", "can", *AI)[1])
    p.good("confirm", "AHU-1", "CR 2.9", "--as", "can", *ME[:2])
    expect("a person confirms it", st("AHU-1", "CR 2.9") == "pass")
    expect("an AI does not allow itself", "only a person" in p.run("tester", "ai", "--reason", "I am good enough for this work", *AI)[1])
    T("AHU-1", "CR 2.10", "pass", by=AI)
    p.good("tester", "ai", "--reason", "It found 19 of 20 planted mistakes in December", *ME[:2])
    expect("a person can allow it, and then it counts", st("AHU-1", "CR 2.10") == "pass")
    T("AHU-1", "CR 2.12", "pass", by=AI)
    expect("where a person has to look, it still waits", st("AHU-1", "CR 2.12") == "prepared")
    T("AHU-1", "CR 2.2", "na", observed="There is no radio in this device or its modules", by=AI)
    expect("does not apply is confirmed by a person, always", st("AHU-1", "CR 2.2") == "prepared")
    expect("what is done by hand is not passed by an AI", "by hand" in T("AHU-1", "EDR 3.11", "pass", by=AI)[1])
    T("AHU-1", "CR 7.1", "fail", harm="control", observed="The cycle stopped for two seconds")
    x = [f for f in I.findings(p.world()) if f["rule"] == "ESSENTIAL"]
    expect("a security function that harms control is always a finding", len(x) == 1 and x[0]["always"] and x[0]["level"] == "critical", x)
    dec = lambda s, r, role, by=("--by", "Ana Ruiz"), until=soon: p.run("decide", s, r, "--reason", "It is replaced in the next planned stop", "--evidence", p.ev, "--until", until, "--role", role, *by)
    expect("an AI does not decide", "only a person" in dec("AHU-1", "ESSENTIAL", "owner", AI)[1])
    expect("a decision ends within 13 months", "13 months" in dec("AHU-1", "ESSENTIAL", "owner", until="2099-01-01")[1])
    expect("the owner decides about control", dec("AHU-1", "ESSENTIAL", "owner")[0] == 0 and next(f for f in I.findings(p.world()) if f["rule"] == "ESSENTIAL")["decision"])
    T("AHU-1", "CR 7.2", "fail", harm="view", observed="The screen froze during the scan")
    expect("a decision ends when something new is seen", not next(f for f in I.findings(p.world()) if f["rule"] == "ESSENTIAL")["decision"])
    T("BMC-1", "CR 7.1", "fail", harm="protection", observed="The trip came later under load")
    expect("only the functional safety person decides about a protection", "functional safety" in dec("BMC-1", "ESSENTIAL", "owner")[1] and dec("BMC-1", "ESSENTIAL", "functional-safety", ("--by", "Sam Ortiz"))[0] == 0)
    expect("nobody decides a claim away", "nobody can decide" in dec("CL-01", "CLAIM", "owner")[1])
    T("BMC-1", "CCSC 1", "fail", **{"as": "here"}, observed="The lockout stops the reset button")
    expect("the common rule about essential functions is always a finding, too", any(f["rule"] == "ESSENTIAL" and f["requirements"] == ["CCSC 1"] for f in I.findings(p.world())))
    expect("the record is complete", p.run("audit")[0] == 0)
    open(p.ev, "a").write("changed later\n")
    expect("changed evidence is seen", "was changed after" in p.run("audit")[1])


def levels(d):
    p = Plant(d)
    subj = ["SUP-1", "HOST-1", "AHU-1", "SW-1", "BAS-1", "BMC-1", "BURN-1"]
    row = lambda s, f: (lambda r: (r["SL-T"], r["SL-C"], r["SL-A"], r["verdict"]))(p.world().row(s, str(f)))
    expect("without a test, no level is reached, and every one is open", {row(s, f)[1:] for s in subj for f in range(1, 8)} == {(0, 0, "open")}, {row(s, f) for s in subj for f in range(1, 8)})
    expect("SL 3 counts when nobody set a target", {row(s, f)[0] for s in subj for f in range(1, 8)} == {3})
    p.fill(["AHU-1"], {("AHU-1", "CR 2.1 RE 2", "here", "*"): "fail", ("AHU-1", "EDR 3.14 RE 1", "*", "*"): "fail", ("AHU-1", "CR 1.7", "*", "programming port"): "fail", ("AHU-1", "CR 1.7 RE 1", "*", "programming port"): None, ("AHU-1", "CR 6.2", "here", "*"): None, ("AHU-1", "CR 7.3", "can", "*"): "fail"})
    expect("it can, and is not set here: a setting", row("AHU-1", 2) == (3, 3, 1, "setting"), row("AHU-1", 2))
    expect("it cannot, and it is not here: a gap", row("AHU-1", 3) == (3, 1, 1, "gap"), row("AHU-1", 3))
    expect("everything shown: reached", row("AHU-1", 4) == (3, 4, 4, "reached"), row("AHU-1", 4))
    expect("not tested here: open, and never counted as reached", row("AHU-1", 6)[2:] == (1, "open") and p.world().row("AHU-1", "6")["SL-A_known"] is False, row("AHU-1", 6))
    expect("SL-A above SL-C without a measure cannot be", row("AHU-1", 7)[3] == "check", row("AHU-1", 7))
    expect("a base requirement that fails leaves level 0", row("AHU-1", 1) == (3, 0, 0, "gap"), row("AHU-1", 1))
    expect("a measure without a test does not count, and is always a finding", ("M-01", "MEASURE") in p.rules())
    p.good("test", "M-01", "MEASURE", "pass", "--how", "tried", "--place", "planned-stop", "--where", "Block A", "--version", "1", "--observed", "Door alarm came within ten seconds", "--evidence", p.ev, "--approved-by", "Ana Ruiz", *ME)
    expect("a tested measure lifts SL-A and never SL-C", row("AHU-1", 1) == (3, 0, 2, "fails") or row("AHU-1", 1)[1:3] == (0, 2) or p.world().state("AHU-1", "CR 1.7", "here")[0] == "fail" and p.world().whole("AHU-1", "CR 1.7", "here")[0] == "measure", row("AHU-1", 1))
    p.good("test", "AHU-1", "CR 1.7 RE 1", "fail", "--as", "here", "--how", "tried", "--place", "before-start", "--where", "Block A", "--version", "4.1", "--observed", "No lifetime for passwords there", "--evidence", p.ev, "--approved-by", "Ana Ruiz", "--interface", "programming port", *ME)
    expect("a measure for the requirement covers its enhancements", row("AHU-1", 1) == (3, 0, 3, "measure"), row("AHU-1", 1))
    m = os.path.join(d, "m.csv")
    open(m, "w").write("id,for,requirements,what,owner,until\nM-01,AHU-1,CR 1.7,The programming port is glued shut now,Ana Ruiz,2099-12-31\n")
    p.good("load", "measures", m, *ME)
    expect("a measure that was changed needs a new test", ("M-01", "MEASURE") in p.rules() and row("AHU-1", 1)[2] == 0)
    p.sign()
    # the system
    p.fill(["SUP-1", "HOST-1", "SW-1", "BAS-1"])
    r = row("BAS-1", 2)
    expect("the system passed its own test, and its controller holds it down", r[2] == 1 and r[3] == "setting" and ("BAS-1", "HIDE") in p.rules(), r)
    expect("where all parts and the whole pass, the system reaches it", row("BAS-1", 4) == (3, 3, 3, "reached"), row("BAS-1", 4))
    z = p.world().zone_row("Z-BLD", "2")
    expect("a zone reaches what its weakest part reaches, and says which", z["SL-A"] == 1 and z["because_of"] in ("BAS-1", "AHU-1") and z["verdict"] == "setting", z)
    expect("nothing is reported for the other system", row("BURN-1", 2)[3] == "open")
    f = I.first(p.world())
    expect("what holds down a system comes on the list of what to correct first", {(a, no) for a, no, _ in f} >= {("AHU-1", "2.1"), ("AHU-1", "1.7")}, f)
    p.good("apart", "BAS-1", "2.1", "AHU-1", "--reason", "Nobody can reach this controller from the system", *ME[:2])
    p.sign()
    expect("a person can say that a requirement does not depend on an asset", row("BAS-1", 2) == (3, 3, 3, "reached"), row("BAS-1", 2))
    # targets
    expect("an AI does not set a target", "only a person" in p.run("target", "Z-BLD", "2", "2", "--reason", "It is only a small building", "--evidence", p.ev, *AI)[1])
    expect("a target needs evidence", "not a file" in p.run("target", "Z-BLD", "2", "2", "--reason", "It is only a small building", "--evidence", "no.pdf", *ME[:2])[1])
    p.good("target", "Z-BLD", "FR 2", "1", "--reason", "Risk assessment of December, table 4", "--evidence", p.ev, *ME[:2])
    x = p.world()
    expect("the target counts for this requirement and zone alone", x.target("AHU-1", "2") == 1 and x.target("AHU-1", "3") == 3 and x.target("BMC-1", "2") == 3)
    expect("a target that goes down after a failed test is a finding", ("Z-BLD", "LOWERED") in p.rules())
    expect("a new target needs a new approval", "Not approved" in p.run("plan")[1])
    a = os.path.join(d, "a.csv")
    rows = list(csv.DictReader(open(os.path.join(SKILL, "assets", "assets-example.csv"))))
    for r in rows:
        if r["id"] == "SW-1":
            r["systems"], r["zones"] = "BAS-1;BURN-1", "C-OUT"
        if r["id"] == "AHU-1":
            r["zones"], r["version"] = "Z-BLD;Z-BURN", "4.2"
    with open(a, "w", newline="") as fh:
        w = csv.DictWriter(fh, rows[0]); w.writeheader(); w.writerows(rows)
    p.good("load", "assets", a, *ME)
    x, rs = p.world(), p.rules()
    expect("a shared part is tested for the zone that needs most", x.target("SW-1", "2") == 3 and set(x.zones_of("SW-1")) == {"C-OUT", "Z-BLD", "Z-BURN"})
    expect("a safety system that shares a part, and a device with a leg in two zones", {("SW-1", "SHARE"), ("AHU-1", "LEGS")} <= rs, rs)
    expect("a border managed from the less trusted side", ("SW-1", "MANAGED") in rs)
    expect("a new version makes every result old", x.row("AHU-1", "4")["verdict"] == "open" and ("AHU-1", "OLD") in rs)


def checks(d):
    p = Plant(d)
    rs = p.rules()
    expect("a way into the safety zone outside of a conduit is always a finding", ("P-01", "SAFETY") in rs and ("P-02", "SAFETY") not in rs, rs)
    expect("a claim without a test is always a finding, also for another version and without its condition", {("CL-01", "CLAIM"), ("CL-01", "CERT"), ("CL-01", "CERTUSE")} <= rs)
    expect("a server that runs programs is typed right", ("HOST-1", "PARTS") not in rs)
    f = os.path.join(d, "x.csv")
    head = "id,what,types,systems,zones,maker,model,version,interfaces,runs_on,runs_programs\n"
    open(f, "w").write(head + "PNL-1,Panel,EDR,BAS-1,Z-BLD,E,P,1,touch;built-in switch,,yes\nSW-2,Cloud agent,SAR,,,E,A,1,API,,\nAHU-2,Second controller,EDR,BAS-1,Z-BLD,Example,C-200,4.1,web page;programming port,,no\nMIX,Mixed,EDR,BAS-1;BURN-1,,E,Q,1,port,,\n")
    p.good("load", "assets", f, *ME)
    rs = p.rules()
    expect("a panel that runs programs and holds a switch needs more types", sum(x["about"] == "PNL-1" and x["rule"] == "PARTS" for x in I.findings(p.world())) == 2)
    expect("an AI agent without type, system and zone is always a finding", ("SW-2", "TYPE") in rs and ("SW-2", "HOST") in rs)
    for x, t in (("PNL-1", "EDR,HDR,NDR"), ("AHU-2", "EDR"), ("MIX", "EDR"), ("SW-2", "SAR")):
        p.good("type", x, t, "--reason", "Compared with the definitions of 4-2", *ME[:2])
    p.good("drop", "assets", "SW-2", "--reason", "It is not used here", *ME[:2])
    p.sign()
    p.test("AHU-1", "CR 1.3", "pass", **{"as": "here"})
    expect("one of two equal devices was tested as installed", ("AHU-1", "SAMPLE") in p.rules())
    p.test("BMC-1", "CR 1.3", "pass", **{"as": "here"})
    expect("the same evidence in two systems is seen", any(r == "COPY" for _, r in p.rules()))
    z = os.path.join(d, "z.csv")
    open(z, "w").write("id,what,kind,trust,safety,connects,secret,owner,drawing,worst\nC-X,Loose conduit,conduit,,no,Z-BLD;Z-BURN,,,,\nZ-NEW,New zone,zone,1,no,,,,,\n")
    p.good("load", "zones", z, *ME)
    open(z, "w").write("id,from,to,what,conduit\nP-09,Z-NEW,Z-BLD,Guest network,\nP-10,Z-BLD,Z-BURN,Maintenance line,C-X\n")
    p.good("load", "paths", z, *ME)
    rs = p.rules()
    expect("a conduit without drawing or owner, a zone without worst case and secrets", {("C-X", "PATH"), ("C-X", "OWNER"), ("C-X", "SECRET"), ("Z-NEW", "WORST"), ("P-09", "PATH"), ("P-10", "SAFETY")} <= rs, rs)
    open(z, "w").write(f"id,for,requirements,what,owner,until,depends_on\nM-02,SUP-1,CR 1.1,Login of the server,Ana Ruiz,{soon},SUP-1\nM-03,SUP-1,CR 1.3,Old one,Ana Ruiz,2024-01-01,\nM-04,HOST-1,CR 1.3,Nobody owns it,,,\n")
    p.good("load", "measures", z, *ME)
    rs = p.rules()
    expect("measures that depend on the weak thing, are over, or belong to nobody", {("M-02", "SAME"), ("M-03", "MEASURE"), ("M-04", "MEASURE")} <= rs and ("Z-BLD", "MANY") in rs, rs)
    # own conditions
    c, o = p.run("walk", "--out", os.path.join(d, "w", "walk.md"))
    page = open(os.path.join(d, "w", "walk.md")).read()
    expect("the walk asks for the building and for the burner in their own way", "BACnet" in page and "safety team known by name" in page and c == 0)
    expect("yes needs evidence", "needs evidence" in p.run("answer", "RQT-11", "yes", "--observed", "The stop is wired by hand", *ME)[1])
    p.good("answer", "RQT-11", "yes", "--observed", "The stop is wired by hand", "--evidence", p.ev, *AI)
    st = lambda i: I.own_state(p.world(), I.findings(p.world()), p.world().v.all("answer"))[i][0]
    expect("an answer of an AI is prepared, and a person confirms it", st("RQT-11") == "prepared" and p.run("agree", "RQT-11", *ME[:2])[0] == 0 and st("RQT-11") == "answered")
    p.good("answer", "RQT-41", "no", "--observed", "A spare part went in with factory settings", *ME)
    expect("an answer no is a finding", st("RQT-41") == "found" and st("RQT-24") == "found" and st("RQT-12") == "open")


def others(d):
    p = Plant(d)
    p.fill(["AHU-1", "SUP-1", "HOST-1", "SW-1", "BAS-1"], {("AHU-1", "CR 2.1 RE 2", "here", "*"): "fail"})
    f = os.path.join(d, "device", "checks.csv")
    os.makedirs(os.path.dirname(f))
    with open(f, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["part", "check", "official_name", "list", "class", "must_never_happen", "consequence", "state", "why", "crosswalk"])
        w.writerow(["AHU-1", "CR 4.3", "", "4-2", "T", "", "", "happens", "The library is six years old", ""])
        w.writerow(["AHU-1", "DVC-01", "", "PLANT", "T", "x", "", "shown", "tried it", "ISA/IEC 62443-4-2: EDR 3.10 Support for updates"])
        w.writerow(["SUP-7", "CR 1.1", "", "4-2", "T", "x", "", "happens", "API key in the page", ""])
        w.writerow(["GHOST", "CR 1.1", "", "4-2", "T", "x", "", "happens", "x", ""])
    o = p.good("collect", "--checks", f, *ME)
    W = p.world()
    expect("what failed in another skill counts here, by ID or pattern, and unknown parts are named", W.state("AHU-1", "CR 4.3", "here")[0] == "fail" and W.state("SUP-1", "CR 1.1", "here")[0] == "fail" and "GHOST" in o, o)
    expect("what passed there is support, and no result", W.seen["AHU-1|3.10"]["state"] == "support")
    logic, put = os.path.join(ROOT, "Engineering_References", "plc-logic-engineering"), os.path.join(d, "logic")
    N = lambda *x: subprocess.run([sys.executable, os.path.join(logic, "scripts", "never_list.py"), "--db", os.path.join(d, "n.db"), *x, "--by", "Ana Ruiz"][:None if x[0] != "init" else -2], capture_output=True, text=True, encoding="utf-8")
    N("init", "--project", "kit"), N("elements", os.path.join(logic, "assets", "elements-template.csv")), N("test", "M-101-PAIR-02", "fail", "--observed", "Both contactors were on at the same time for two seconds", "--evidence", p.ev, "--where", "test: bench 2")
    r = N("share", "--out", put)
    before = p.world().v.get("asset", "AHU-1")
    o = p.good("collect", "--checks", os.path.join(put, "never-list.csv"), *ME)
    expect("the never list of the logic skill is read as it is", r.returncode == 0 and "NOBODY has" in o and "M-101" in o and before == p.world().v.get("asset", "AHU-1"), r.stderr + o)
    with open(os.path.join(put, "never-list.csv"), encoding="utf-8") as fh:
        text = fh.read().replace(",M-101 ", ",AHU-1 ")
    with open(os.path.join(put, "never-list.csv"), "w", encoding="utf-8") as fh:
        fh.write(text)
    p.good("collect", "--checks", os.path.join(put, "never-list.csv"), *ME)
    expect("and what happened in the logic counts for its requirements", p.world().seen.get("AHU-1|3.6", {}).get("state") == "fail" and p.world().state("AHU-1", "CR 3.5", "here")[0] == "fail", p.world().seen.get("AHU-1|3.6"))
    p.test("AHU-1", "CR 4.3", "pass", **{"as": "here"})
    expect("a new test here settles it", p.world().state("AHU-1", "CR 4.3", "here")[0] == "pass")
    f = os.path.join(d, "criteria.csv")
    open(f, "w").write("id,text,kind,priority,level,requirements\nC-1,No data leaves in the clear,security,high,,CR 4.1\nC-2,Roles as in CR 2.1 RE 2 on each controller,security,high,,\nC-3,Nobody gets in,security,high,,\n")
    o = p.good("collect", "--criteria", f, *ME)
    got = {r[0]: r[1] for r in I.criterion_results(p.world())}
    expect("criteria of quality assurance get a result, or a question", got["C-2"] == "fail" and got["C-3"] == "not tested" and "C-3" in o, (got, o))
    out = os.path.join(d, "share")
    o = p.good("share", "--out", out)
    names = set(os.listdir(out))
    expect("share writes each file, with the trail", {"levels.csv", "results-for-quality-assurance.csv", "requirements-for-verification.csv", "work-for-verification.csv", "zones-and-conduits.csv", "requirements-for-controls.csv", "settings-to-correct.csv", "test-cases-for-fat-and-sat.csv", "cases-for-dynamic-testing.csv", "cases-for-corrective-action.csv", "editions.csv", "attribution.csv"} <= names, names)
    rd = lambda n: list(csv.DictReader(open(os.path.join(out, n), encoding="utf-8-sig")))
    expect("a setting to correct names device and version", any(r["asset"] == "AHU-1" and r["requirement"] == "CR 2.1 RE 2" and r["version"] == "4.1" for r in rd("settings-to-correct.csv")), rd("settings-to-correct.csv"))
    expect("the zones say what stays confidential", rd("zones-and-conduits.csv")[0]["must_stay_confidential"] == "Door and room use")
    P = lambda *a: subprocess.run([sys.executable, *a], capture_output=True, text=True, encoding="utf-8")
    ver = os.path.join(ROOT, "Verification_and_Validation", "independent-verification", "scripts", "verify.py")
    P(ver, "--db", os.path.join(d, "v.db"), "init", "--project", "x")
    r = P(ver, "--db", os.path.join(d, "v.db"), "collect", "--requirements", os.path.join(out, "requirements-for-verification.csv"), "--work", os.path.join(out, "work-for-verification.csv"), *ME)
    expect("verification takes the requirements and the work", r.returncode == 0, r.stdout + r.stderr)
    con = os.path.join(ROOT, "Engineering_References", "controls-and-benchmarks", "scripts", "controls.py")
    P(con, "--db", os.path.join(d, "k.db"), "init", "--project", "x")
    r = P(con, "--db", os.path.join(d, "k.db"), "require", os.path.join(out, "requirements-for-controls.csv"), *ME)
    expect("controls take the requirements that are open", r.returncode == 0, r.stdout + r.stderr)
    cap = os.path.join(ROOT, "Quality_and_Improvement", "corrective-action", "scripts", "capa.py")
    P(cap, "--db", os.path.join(d, "c.db"), "init", "--project", "x")
    r = P(cap, "--db", os.path.join(d, "c.db"), "open", os.path.join(out, "cases-for-corrective-action.csv"), *ME)
    expect("corrective action takes the cases", r.returncode == 0, r.stdout + r.stderr)
    # POA&M
    trk = os.path.join(ROOT, "Workflow_and_Traceability", "poam-and-traceability", "scripts", "tracker.py")
    db = os.path.join(d, "poam.db")
    P(trk, "--db", db, "init", "--project", "x")
    o = p.good("push", "--poam", db, *ME)
    con_ = sqlite3.connect(db)
    con_.row_factory = sqlite3.Row
    it = con_.execute("SELECT * FROM items").fetchall()
    expect("findings go to the POA&M with ID, official name and crosswalk", any("CR 2.1 RE 2" in x["title"] and "NIST SP 800-53" in (x["crosswalk"] or "") and "Authorization enforcement" in x["crosswalk"] for x in it), o)
    expect("a way into the safety zone is critical and about safety", any(x["rule"] == "IEC-SAFETY" and x["severity"] == "critical" and x["safety"] == "yes" for x in it))
    n = len(it)
    p.good("push", "--poam", db, *ME)
    expect("a second push makes no doubles", con_.execute("SELECT COUNT(*) FROM items").fetchone()[0] == n)
    expect("work that is only open is no finding on the POA&M", not any(x["rule"] in ("IEC-TOGETHER", "IEC-SITE", "IEC-READ") for x in it))
    P(trk, "--db", db, "decide", "1", "defer", "--until", soon, "--reason", "It is closed in the next planned stop", "--by", "Ana Ruiz")
    P(trk, "--db", db, "decide", "2", "defer", "--until", soon, "--reason", "It is closed in the next planned stop", "--by", "Somebody New")
    c, o = p.run("approvals", "--poam", db, "--people", os.path.join(SKILL, "assets", "people-example.csv"))
    expect("an approval of somebody without a role is shown", c == 1 and re.search(r"LOOK .*Somebody New: not on the list", o) and re.search(r"fits .*Ana Ruiz", o), o)
    o = p.good("next", "--handoffs", os.path.join(d, "h"))
    expect("next names the skills, and handoffs are written", "device-testing:iot (iot-device-testing)" in o and "functional-acceptance:test" in o and "engineering-check:plc-logic" not in o.split("AHU-1  ->")[0] and len(os.listdir(os.path.join(d, "h"))) > 3, o)


def reports(d):
    p = Plant(d)
    p.fill(["AHU-1", "SUP-1", "HOST-1", "SW-1", "BAS-1"], {("AHU-1", "CR 2.1 RE 2", "here", "*"): "fail"})
    p.test("BMC-1", "CR 1.3", "pass", by=AI)
    out = os.path.join(d, "r")
    c, o = p.run("report", "--out", out)
    md = open(os.path.join(out, "iec62443-report.md"), encoding="utf-8").read()
    js = json.load(open(os.path.join(out, "iec62443-report.json"), encoding="utf-8"))
    expect("the report is not good while something is open", c == 1 and "always a finding" in md, o)
    for t in ("## Zones and conduits", "## Always a finding", "## What to correct first", "## Systems", "## Components", "## Targets that a person set", "## Every requirement", "## Conditions beyond the single requirement", "## Traceability: who, what, when, where, how and why", "SL 3 counts everywhere", "Building automation system", "tested as SIS", "no certificate"):
        expect(f"the report has: {t}", t in md)
    expect("each requirement has its official name", "| CR 2.1 RE 2 | Permission mapping to roles | SL 2 |" in md)
    expect("BMS stands in the report only where the two meanings are explained", all("RQT-06" in x for x in md.splitlines() if re.search(r"\bBMS\b", x)))
    rows = list(csv.DictReader(open(os.path.join(out, "iec62443-requirements.csv"), encoding="utf-8-sig")))
    expect("the table holds each requirement and enhancement of each thing, with crosswalk", len(rows) == sum(len(p.world().items(s)) for s in ("AHU-1", "SUP-1", "HOST-1", "SW-1", "BMC-1", "BAS-1", "BURN-1")) and all(r["Crosswalk"] for r in rows))
    tr = js["attribution"]
    expect("people and AIs are in the trail, with model, session and reason", any(t["who"] == "helper" and t["model"] == "Model A 1" and t["session"] == "s1" and t["why"] != "NOT GIVEN" for t in tr) and any(t["who"] == "Ana Ruiz" and t["human_or_ai"] == "human" for t in tr))
    expect("each finding in the JSON has its crosswalk", all(f["crosswalk"] for f in js["findings"] if f["rule"] == "LEVEL"))
    c, o = p.run("todo")
    expect("todo names what a person confirms", c == 1 and "CONFIRM BMC-1 SL-C" in o, o)
    expect("levels says what is open and what is a setting", re.search(r"FR 2 .*SL 1 .*SETTING", p.run("levels", "AHU-1")[1]) is not None, p.run("levels", "AHU-1")[1])
    expect("holds says what to correct first", p.run("holds")[1].startswith("1. AHU-1 CR 2.1 RE 2"), p.run("holds")[1])
    for x in ("status", "compare", "always"):
        c, o = p.run(x)
        expect(f"{x} works", c in (0, 1) and "Error" not in o, o)
    v = sqlite3.connect(p.db)
    v.execute("UPDATE docs SET data=replace(data, 'fail', 'pass') WHERE kind='cell' AND id='AHU-1|CR 2.1 RE 2|here'")
    v.commit()
    expect("a result that somebody changed in the file is seen, and nothing is handed on", p.run("audit")[0] == 1 and "run audit first" in p.run("share", "--out", os.path.join(d, "s2"))[1])


def clean(d):
    """A plant in which everything is done has no finding. Otherwise people stop reading."""
    p = Plant(d, load=False)
    f = lambda n, t: (open(os.path.join(d, n), "w").write(t), os.path.join(d, n))[1]
    p.good("load", "zones", f("z.csv", "id,what,kind,trust,safety,connects,secret,owner,drawing,worst\nZ-1,Line,zone,2,no,,nothing,Ana Ruiz,DWG-1,Line stops for a day\n"), *ME)
    p.good("load", "systems", f("s.csv", "id,what,type,zones\nLINE,Line control,PLC,Z-1\n"), *ME)
    p.good("load", "assets", f("a.csv", "id,what,types,systems,zones,maker,model,version,interfaces,runs_on\nPLC-1,Controller,EDR,LINE,Z-1,E,C,1,port,\nPC-1,Panel computer,HDR,LINE,Z-1,E,P,3,console,\nHMI-1,Screen program,SAR,LINE,Z-1,E,H,2,client,PC-1\nSW-1,Switch,NDR,LINE,Z-1,E,S,5,web,\n"), *ME)
    for a, t in (("PLC-1", "EDR"), ("PC-1", "HDR"), ("HMI-1", "SAR"), ("SW-1", "NDR")):
        p.good("type", a, t, "--reason", "Compared with the definitions of 4-2", *ME[:2])
    p.good("approve", "--by", "Ana Ruiz")
    p.fill(["PLC-1", "PC-1", "HMI-1", "SW-1", "LINE"])
    expect("no finding in a plant where everything was shown", not p.rules(), I.findings(p.world())[:3])
    for i, x in I.own_state(p.world(), [], {}).items():
        if x[0] != "answered":
            p.good("answer", i, "yes", "--observed", "Looked at with the people of the line", "--evidence", p.ev, *ME)
    c, o = p.run("report", "--out", os.path.join(d, "r"))
    expect("and then the report says so, and every zone reaches SL 3", c == 0 and "Every zone reaches its target" in o, o + p.run("todo")[1])
    expect("SL 4 was not tested, and is not claimed", {p.world().row(s, f)["SL-A"] for s in ("PLC-1", "LINE") for f in I.FR} <= {3, 4} and p.world().row("PLC-1", "2")["SL-A"] == 3 and not p.world().row("PLC-1", "2")["SL-A_known"])
    expect("nothing is left to do", p.run("todo")[0] == 0, p.run("todo")[1])


def main():
    library()
    for t in (plan, results, levels, checks, others, reports, clean):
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
