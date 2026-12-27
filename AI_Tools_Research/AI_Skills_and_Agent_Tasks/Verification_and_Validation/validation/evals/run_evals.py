#!/usr/bin/env python3
"""Test the skill's own tool: needs, turnover, changes in production, AI roles, the decision by a user, and the POA&M.

  python3 evals/run_evals.py          needs git

Everything runs in temporary folders on this computer. Names, plants and findings are invented."""
import csv
import datetime as dt
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.join(HERE, "..", "..", "..")
VALIDATE = os.path.join(HERE, "..", "scripts", "validate.py")
VERIFY = os.path.join(TOP, "Verification_and_Validation", "independent-verification", "scripts", "verify.py")
TRACK = os.path.join(TOP, "Workflow_and_Traceability", "poam-and-traceability", "scripts", "tracker.py")
TODAY = dt.date.today()
D = lambda days: (TODAY + dt.timedelta(days=days)).isoformat()
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}")


def ai(name, session, model="B 2"):
    return ("--by", name, "--agent", "--why", "It is my part of the plan", "--model", model, "--session", session)


PLANNER, TESTER, SECOND, REVIEWER = ai("Planner bot", "p", "A 1"), ai("Tester bot", "s1"), ai("Second bot", "s2", "C 3"), ai("Reviewer bot", "s3", "D 4")
SEEN = ("--reason", "The recording shows the whole task by a real operator; a rare alarm at the same time would not be seen", "--quote", "alarm acknowledged after 6 seconds")


class Case:
    def __init__(self, d):
        self.d, self.db, self.n = d, os.path.join(d, "u.db"), 0
        self.do("init", "--project", "Test plant")

    def path(self, *x):
        return os.path.join(self.d, *x)

    def write(self, name, text):
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
        with open(self.path(name), "w", encoding="utf-8") as fh:
            fh.write(text)
        return self.path(name)

    def run(self, tool, db, *a):
        p = subprocess.run([sys.executable, tool, "--db", db, *a], capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def do(self, *a):
        return self.run(VALIDATE, self.db, *a)

    def track(self, *a):
        return self.run(TRACK, self.path("poam.db"), *a)

    def plan(self, *claims, share=0):
        return self.do("plan", self.write("plan.json", json.dumps({"repeat_share": share, "claims": claims})), *PLANNER)

    def state(self, id_):
        return next((re.sub(r"\s{2,}", "|", x).split("|")[1] for x in self.do("status")[1].splitlines() if x.startswith(id_)), None)

    def row(self, id_):
        db = sqlite3.connect(self.db)
        db.row_factory = sqlite3.Row
        return db.execute("SELECT * FROM claims WHERE id=?", (id_,)).fetchone()

    def ids(self, start=""):
        return [r[0] for r in sqlite3.connect(self.db).execute("SELECT id FROM claims WHERE id LIKE ? ORDER BY id", (start + "%",))]

    def snap(self, source, name, where, taken=D(-1), who=("--by", "Ops Ann"), more=()):
        self.n += 1
        out = self.path(f"state-{self.n}.json")
        return self.do("snapshot", source, "--name", name, "--where", where, "--taken", taken, "--out", out, *who, *more), out

    def through(self, *ids, result="pass", extra=None):
        """Plan, approve, test twice and review with AIs."""
        self.do("roles", "--by", "Dana Lee", "--approver", "ai", "--tester", "ai", "--reviewer", "ai")
        a = self.plan(*[dict(claim(i), checks=[dict(k, **(extra or {})) for k in claim(i)["checks"]]) for i in ids])
        b = self.do("approve", *ai("Approver bot", "s-app", "C 3"), "--reason", "Criteria are exact, cases cover a bad day, settings are honest, and steps are repeatable")
        log = self.write("log.txt", "Pilot line, 3 operators, alarm acknowledged after 6 seconds, version 2.1")
        out = a[1] + b[1]
        for i in ids:
            for n in (1, 2):
                for who in (TESTER, SECOND):
                    out += self.do("record", f"{i}/{n}", result, "--observed", "alarm acknowledged after 6 seconds by the operator", "--evidence", log, *who)[1]
            out += self.do("review", i, "accept", *REVIEWER, *SEEN)[1]
        return out


def claim(id_="N-1", **more):
    k = {"case": "normal", "method": "demonstration", "setting": "representative", "users": "3 operators of the day shift", "steps": "Raise the high level alarm on the pilot line and watch the operator.", "expect": "acknowledged within 10 seconds",
         "environment": "test", "differs_from_real_use": "pilot line, one tank instead of six", "differs_from_earlier_test": "real operators do the task instead of a script"}
    return dict({"id": id_, "independence": "fresh-session", "criterion": f"For {id_}, 3 of 3 operators acknowledge the alarm within 10 seconds.", "checks": [k, dict(k, case="fault")]}, **more)


NEEDS = f"""id,kind,need,user,situation,covered_by,stage,priority
N-1,need,Operators notice a high level and acknowledge it within 10 seconds,operator,night shift with one person,REQ-1,,high
N-2,scenario,The line runs again within 30 minutes after a power loss,shift lead,power loss,,,medium
R-1,misuse,A bypassed alarm is visible to the next shift,operator,shift change,REQ-9,,medium
S-1,safety,The tank does not overflow when the level sensor fails,operator,sensor failure,REQ-1,,critical
A-1,acceptance,The shift report is complete,shift lead,end of shift,REQ-2,UAT,medium
N-3,need,The system shall be user-friendly,,,REQ-1,,low
"""
CLEAN = "\n".join(x for x in NEEDS.splitlines() if not x.startswith("N-3")) + "\n"
APPROVED = "item,version,sha256,value\nplc/main,2.1," + "a" * 64 + ",\nplc/pid,1.4," + "b" * 64 + ",\nsetpoint/high,,,80\nuser/vendor_password,,,first\n"


def verification(c):
    """A small verification report, made by the verification skill itself."""
    db = c.path("v.db")
    c.run(VERIFY, db, "init", "--project", "Test plant")
    c.run(VERIFY, db, "collect", "--requirements", c.write("req.csv", "id,text\nREQ-1,The gateway shall raise the alarm within 1 second.\nREQ-2,The gateway shall write a shift report every 8 hours.\nREQ-3,The gateway shall blink a blue light every 2 seconds.\n"),
          "--work", c.write("work.csv", "id,work,who,result\nREV-1,Review of the alarm list,Lee Park,complete\n"))
    c.run(VERIFY, db, "report", "--out", c.path("vrep"))
    path = c.path("vrep", "verification-report.json")
    d = json.load(open(path))
    for x in d["claims"]:
        if x["id"] in ("REQ-1", "REV-1"):
            x.update(state="verified", reviewed_by="Vera Fox")
    json.dump(d, open(path, "w"))
    return path


def needs(d):
    c = Case(d)
    code, out = c.do("collect", "--needs", c.write("needs.csv", NEEDS), "--verification", verification(c))
    expect("needs, ways of working, misuse, safety and acceptance are read", code == 0 and all(c.row(x) for x in ("N-1", "N-2", "R-1", "S-1", "A-1")), out)
    expect("a need without a requirement is named", "NO REQUIREMENT covers N-2" in out, out)
    expect("a need whose requirement is not verified is named", "A-1: REQ-2 is not planned" in out, out)
    expect("a requirement that does not exist is named", "UNKNOWN requirement REQ-9" in out, out)
    expect("a requirement nobody needs becomes a claim", c.row("REQ-3")["kind"] == "requirement" and not c.row("REQ-1"), c.ids())
    expect("a verified review by a person is validated again, by somebody new", c.row("REV-1")["kind"] == "work" and "Lee Park" in c.row("REV-1")["made_by"] and "Vera Fox" in c.row("REV-1")["made_by"], dict(c.row("REV-1")))
    expect("it says that the verification was not signed", "No person signed the verification" in out, out)
    expect("a vague need without a user or situation is sent back", "ASK ABOUT N-3" in out and all(x in out for x in ("user-friendly", "who needs it", "which situation", "reads like a requirement")), out)
    expect("an acceptance criterion needs a stage", c.do("collect", "--needs", c.write("n2.csv", "id,kind,need\nA-9,acceptance,It works on site\n"))[0] == 1)
    expect("another report is refused", c.do("collect", "--verification", c.write("x.json", '{"tool": "other", "claims": []}'))[0] == 1)
    c.do("questions", "--out", c.path("q"))
    page = open(c.path("q", "validation-questions.md")).read()
    expect("the page asks for users, bad days, workarounds and what runs now", all(x in page for x in ("who decides at the end", "night shift", "bypassed alarms", "what runs now", "Nothing was compared yet", "Needs that no requirement covers")), page)
    expect("earlier results stay hidden", "verification: verified" not in page and "hidden" in c.do("status")[1], page)
    bad = claim("N-1")
    bad["checks"] = [dict(bad["checks"][0], setting="paper", users="", differs_from_real_use="")]
    out = c.plan(bad)[1]
    expect("a check on paper only is not enough", "real or representative" in out, out)
    expect("a plan needs the users, a bad day, and what is not like real use", all(x in out for x in ("say in users", "only a normal day", "differs_from_real_use")), out)
    bad["checks"][0].update(users="3 operators of the day shift", differs_from_real_use="only read, nothing was operated", realism_reason="The line is not built before May")
    expect("a stated reason allows less, and is reported", c.plan(dict(bad, checks=[bad["checks"][0], dict(bad["checks"][0], case="fault")]))[0] == 0 and c.do("report", "--out", c.path("rep"))[0] == 1 and "not built before May" in open(c.path("rep", "validation-report.md")).read())
    expect("one criterion for several claims is refused", "same criterion as N-1" in c.plan(claim("N-1"), dict(claim("N-2"), criterion=claim("N-1")["criterion"]))[1])
    expect("a safety claim needs a fault case", "fault case" in c.plan(claim("S-1", checks=[claim()["checks"][0]]))[1])


def turnover(d):
    c = Case(d)
    (code, out), base = c.snap(c.write("a.csv", APPROVED), "Release 2.1", "test", D(-20))
    expect("an export becomes a state", code == 0 and "4 items" in out, out)
    text = open(base).read()
    expect("a password is never stored", "first" not in text and "hidden " in text, text)
    here = "place,item,version,sha256,value\n" + "".join(f"{p},{x}\n" for p in ("Line 1", "Line 2") for x in APPROVED.splitlines()[1:])
    _, same_ = c.snap(c.write("b.csv", here), "Installed", "production: Lines 1 and 2")
    code, out = c.do("turnover", "--approved", base, "--actual", same_, "--out", c.path("cmp"), "--by", "Dana Lee")
    expect("the same content in two places is equal", code == 0 and "8 the same" in out and "0 WITHOUT APPROVAL" in out, out)
    expect("that the export is complete is a claim of its own", c.row("STATE-INSTALLED")["priority"] == "critical" and c.row("STATE-INSTALLED")["made_by"] == "Ops Ann", c.ids())
    real = here.replace("Line 2,plc/main,2.1," + "a" * 64, "Line 2,plc/main,2.1," + "c" * 64).replace("Line 1,setpoint/high,,,80", "Line 1,setpoint/high,,,95").replace("Line 1,plc/pid,1.4," + "b" * 64 + ",\n", "") + "Line 1,remote/teamhelp,9.0,,\n"
    _, now_ = c.snap(c.write("b.csv", real.replace("Line 2,user/vendor_password,,,first", "Line 2,user/vendor_password,,,second")), "Installed", "production: Lines 1 and 2")
    changes = "id,place,item,change,to_version,to_sha256,to_value,approved_by,approved_on,reason\n"
    code, out = c.do("turnover", "--approved", base, "--actual", now_, "--changes", c.write("ch.csv", changes + f"MOC-7,Line 1,setpoint/high,changed,,,95,Rob Hill,{D(-5)},Less nuisance alarms\n"), "--out", c.path("cmp"), "--by", "Dana Lee")
    rows = list(csv.DictReader(open(c.path("cmp", "turnover-differences.csv"), encoding="utf-8-sig")))
    expect("changed, missing, added and secret differences are found", code == 1 and len(rows) == 5 and "4 WITHOUT APPROVAL" in out and "1 differ as approved" in out, out + str(rows))
    expect("the same version with other content is pointed out", any("the version number is the same, but the content is not" in r["From and to"] for r in rows), rows)
    expect("an approved difference is a claim to show in use", "Less nuisance alarms" in c.row("CHG-INSTALLED-MOC-7")["claim"] and "Rob Hill" in c.row("CHG-INSTALLED-MOC-7")["made_by"], c.ids())
    expect("each unapproved difference in production is critical", len(c.ids("DIF-")) == 4 and all(c.row(x)["priority"] == "critical" for x in c.ids("DIF-")), c.ids())
    c.do("turnover", "--approved", base, "--actual", same_, "--out", c.path("cmp"), "--by", "Dana Lee")
    expect("a difference that is gone still needs an answer", all(c.row(x)["claim"].startswith("GONE") for x in c.ids("DIF-")), [c.row(x)["claim"] for x in c.ids("DIF-")])
    expect("an older state than the approved one is refused", c.do("turnover", "--approved", same_, "--actual", base, "--out", c.path("cmp"), "--by", "Dana Lee")[0] == 1)
    os.makedirs(c.path("live"))
    c.write("live/app.txt", "x")
    expect("an AI does not read a production folder by itself", c.snap(c.path("live"), "Live", "production", who=TESTER)[0][0] == 1 and c.snap(c.path("live"), "Live", "unknown", who=TESTER)[0][0] == 1)
    expect("a person does", c.snap(c.path("live"), "Live", "production")[0][0] == 0)
    expect("an older state is never overwritten", c.do("snapshot", c.path("live"), "--name", "X", "--where", "test", "--taken", D(0), "--out", base, "--by", "Ops Ann")[0] == 1)
    expect("a state from the future is refused", c.snap(c.path("live"), "Live", "test", D(3))[0][0] == 1)
    many = "item,sha256\n" + "".join(f"lib/f{i},{i:064x}\n" for i in range(60))
    _, big = c.snap(c.write("many.csv", many), "Big", "test", D(-3))
    _, big2 = c.snap(c.write("many2.csv", many.replace("0" * 40, "1" * 40)), "Big now", "test")
    c.do("turnover", "--approved", big, "--actual", big2, "--out", c.path("cmp"), "--by", "Dana Lee")
    expect("many differences in one place become one claim", len(c.ids("DIF-BIG")) == 1 and "60 items changed in lib" in c.row(c.ids("DIF-BIG")[0])["claim"], c.ids("DIF-BIG"))
    expect("a list from sha256sum works", c.snap(c.write("sums.txt", "a" * 64 + "  ./bin/app\n" + "b" * 64 + " *bin/lib\n"), "Sums", "test")[0][0] == 0)
    git = lambda *a: subprocess.run(["git", "-C", c.path("live"), "-c", "user.name=t", "-c", "user.email=t@localhost", *a], check=True, capture_output=True)
    git("init", "-q"), git("add", "-A"), git("commit", "-qm", "1"), git("tag", "v1")
    c.write("live/app.txt", "y")
    _, tag = c.snap(c.path("live"), "Tag", "test", more=("--version", "v1"))
    _, work = c.snap(c.path("live"), "Folder", "test")
    out = c.do("turnover", "--approved", tag, "--actual", work, "--out", c.path("cmp"), "--by", "Dana Lee")[1]
    expect("a release tag can be compared with a delivered folder", "Folder (test) against Tag: 0 the same, 0 differ as approved, 1 WITHOUT" in out, out)


def changes(d):
    c = Case(d)
    _, before = c.snap(c.write("a.csv", APPROVED), "Before", "production", D(-10))
    after_ = APPROVED.replace("80", "95").replace("plc/pid,1.4," + "b" * 64, "plc/pid,1.5," + "d" * 64).replace("plc/main,2.1", "plc/main,2.2")
    _, after = c.snap(c.write("b.csv", after_ + "tool/debug,1.0,,\n"), "After", "production")
    head = "id,place,item,change,to_version,to_sha256,to_value,approved_by,approved_on,reason\n"
    rows = [f"C-1,,setpoint/high,changed,,,95,Rob Hill,{D(0)},Approved the day after", "C-2,,plc/pid,changed,1.6,,,Rob Hill," + D(-5) + ",New tuning", "C-3,,plc/main,changed,,,,Rob Hill," + D(-5) + ",Fix",
            "C-4,,tool/debug,added,1.0,,,,,For the vendor", "C-5,,plc/interlock,added,1.0,,,Rob Hill," + D(-5) + ",Interlock for the pump"]
    code, out = c.do("changes", "--before", before, "--after", after, "--changes", c.write("ch.csv", head + "\n".join(rows) + "\n"), "--out", c.path("cmp"), "--by", "Dana Lee")
    why = " ".join(r["Why it does not count as approved"] for r in csv.DictReader(open(c.path("cmp", "changes-differences.csv"), encoding="utf-8-sig")))
    expect("an approval after the fact does not count", "after it was already in place" in why, why)
    expect("an approval for another version does not count", "C-2 approved something else" in why, why)
    expect("an approval that names no result does not count", "C-3 does not say which version" in why, why)
    expect("a change on the list without a name does not count", "C-4 names it, but nobody approved it" in why, why)
    expect("an approved change that is not in place is found", code == 1 and "5 approved but not in place" in out and "not in place as approved" in c.row("CHG-AFTER-CHANGES-C-5")["claim"], out)
    good = head + f"C-1,,setpoint/high,changed,,,95,Rob Hill,{D(-5)},Less nuisance alarms\nC-2,,plc/*,changed,1.5,,,Rob Hill,{D(-5)},New tuning\nC-3,,plc/main,changed,2.2,,,Rob Hill,{D(-5)},Fix\nC-4,*,tool/debug,added,1.0,,,Rob Hill,{D(-5)},For the vendor\n"
    code, out = c.do("changes", "--before", before, "--after", after, "--changes", c.write("ch.csv", good), "--out", c.path("cmp"), "--by", "Dana Lee")
    expect("changes that match their approval are fine", code == 0 and "4 differ as approved, 0 WITHOUT" in out, out)
    expect("a list without IDs is refused", c.do("changes", "--before", before, "--after", after, "--changes", c.write("ch.csv", "item,change\nplc/main,changed\n"), "--out", c.path("cmp"), "--by", "Dana Lee")[0] == 1)
    c.do("audit")
    with open(after, "a") as fh:
        fh.write(" ")
    expect("a state that was edited later is noticed", "was changed after it was compared" in c.do("audit")[1], c.do("audit"))


def decision(d):
    c = Case(d)
    c.do("collect", "--needs", c.write("needs.csv", CLEAN))
    user = ("--by", "Olga Berg", "--role", "user", "--represents", "operators of all shifts")
    expect("nothing is decided without evidence", c.do("decide", "accept", *user)[0] == 1)
    out = c.through("N-1", "N-2", "R-1", "A-1")
    expect("AIs plan, approve, test and review user needs", all(c.state(x) == "validated" for x in ("N-1", "N-2", "R-1", "A-1")), out)
    expect("a tester cannot review", c.do("review", "N-1", "repeat", *TESTER, *SEEN)[0] == 1)
    expect("without a comparison of what runs, there is no yes", "nobody compared" in c.do("decide", "accept", *user)[1])
    _, base = c.snap(c.write("a.csv", APPROVED), "Release 2.1", "test", D(-60))
    _, old = c.snap(c.write("b.csv", APPROVED), "Installed", "production", D(-45))
    c.do("turnover", "--approved", base, "--actual", old, "--out", c.path("cmp"), "--by", "Dana Lee")
    expect("an old export of production is not enough", "older than 30 days" in c.do("decide", "accept", *user)[1], c.do("decide", "accept", *user))
    _, new = c.snap(c.write("b.csv", APPROVED + "remote/teamhelp,9.0,,\n"), "Installed", "production", dt.datetime.now().isoformat(timespec="seconds"))
    c.do("turnover", "--approved", base, "--actual", new, "--out", c.path("cmp"), "--by", "Dana Lee")
    expect("a new export makes the old claim about it void", c.state("STATE-INSTALLED") == "not planned")
    dif = c.ids("DIF-")[0]
    out = c.through(dif)
    expect("an AI cannot accept a difference nobody approved", "only a person can accept it" in out and c.state(dif) == "needs review", out)
    c.do("review", dif, "accept", "--by", "Dana Lee")
    expect("a person can", c.state(dif) == "validated", c.do("todo"))
    code, out = c.do("decide", "accept", *user)
    expect("a yes without conditions needs every claim", code == 1 and "S-1" in out and "STATE-INSTALLED" in out, out)
    head = "claim,condition,owner,until,safety_person\n"
    out = c.do("decide", "accept-with-conditions", *user, "--conditions", c.write("con.csv", head + f"STATE-INSTALLED,Compare again after the next shutdown,Ops Ann,{D(20)},\n"))[1]
    expect("every open claim needs its condition", "S-1 (not planned) has no condition" in out, out)
    con = head + f"STATE-INSTALLED,Compare again after the next shutdown,Ops Ann,{D(20)},\nS-1,A second person watches the level,Shift lead,{D(10)},\n"
    expect("a safety condition needs a functional safety person", "functional safety person" in c.do("decide", "accept-with-conditions", *user, "--conditions", c.write("con.csv", con))[1])
    con = c.write("con.csv", con.replace(f"Shift lead,{D(10)},", f"Shift lead,{D(10)},Kim Roy"))
    expect("an AI cannot decide", c.do("decide", "accept-with-conditions", *REVIEWER, "--role", "owner", "--represents", "the plant owner", "--conditions", con)[0] == 1)
    code, out = c.do("decide", "accept-with-conditions", *user, "--conditions", con)
    expect("a user accepts with conditions, until the first date", code == 0 and D(10) in out, out)
    c.do("report", "--out", c.path("rep"))
    page = open(c.path("rep", "validation-report.md")).read()
    expect("the report says who decided, for whom, how real it was, and what is open", all(x in page for x in ("Fit for its use, with conditions, decided by Olga Berg (user, for operators of all shifts)", "A second person watches the level", "Representative", "S-1** (not planned)", "Reviewer bot (D 4, session s3): reviewer")), page)
    expect("the decision is not called a certificate", "not a certificate" in page)
    db = sqlite3.connect(c.db)
    kept = db.execute("SELECT value FROM settings WHERE key='decision'").fetchone()[0]
    db.execute("UPDATE settings SET value=? WHERE key='decision'", (kept.replace(D(10), D(400)),))
    db.commit()
    c.do("report", "--out", c.path("rep"))
    expect("a date that was changed by hand does not count", "does not match the history" in open(c.path("rep", "validation-report.md")).read())
    db.execute("UPDATE settings SET value=? WHERE key='decision'", (kept,))
    db.commit()
    c.do("collect", "--needs", c.write("n2.csv", "id,need,user,situation\nN-9,Maintenance can export the log without the vendor,technician,weekend\n"))
    c.do("report", "--out", c.path("rep"))
    expect("anything new ends the decision", "a new decision is needed" in open(c.path("rep", "validation-report.md")).read())
    expect("a no needs a reason, and then stands", c.do("decide", "refuse", *user)[0] == 1 and c.do("decide", "refuse", *user, "--reason", "The restart takes two hours, we need 30 minutes")[0] == 0)
    code, out = c.do("sheets", "--stage", "UAT", "--out", c.path("uat"))
    expect("UAT gets a sheet from the approved plan", code == 0 and "3 of 3 operators" in open(c.path("uat", "uat-sheet.md")).read(), out)
    expect("a stage without a plan gets none", c.do("sheets", "--stage", "SAT", "--out", c.path("uat"))[0] == 1)


def triggers(d):
    """Every kind of event, the changes that nobody has to enter, and the skills that are called."""
    sys.path.insert(0, os.path.dirname(VALIDATE))
    import validate
    with open(os.path.join(TOP, "interdependencies.json"), encoding="utf-8") as fh:
        flow = json.load(fh)
    real = {x["capability"] for x in flow["areas"]} | {n for s in flow["build_plan"]["steps"] for n in s["needs"]}
    linked = {x["needs"] for x in flow["links"] if x["from"] == "validation:intended-use"}
    called = {c for *_, caps in validate.TRIGGERS.values() for c in caps}
    expect("every skill a trigger calls is on the catalog's map", called <= real and called <= linked, (called - real, called - linked))
    c = Case(d)
    ago = lambda m: (dt.datetime.now() - dt.timedelta(minutes=m)).strftime("%Y-%m-%d %H:%M")
    report_ = verification(c)
    c.do("collect", "--needs", c.write("needs.csv", CLEAN), "--verification", report_)
    head = "id,kind,what,when,affects\n"
    code, out = c.do("collect", "--events", c.write("e.csv", head + "".join(f"E-{k},{k},Something of this kind,{ago(60)},N-1\n" for k in validate.TRIGGERS)))
    need = {k for k, x in validate.TRIGGERS.items() if x[1]}
    expect("each kind of event is taken, and those that went wrong need an action", code == 0 and {k for k in validate.TRIGGERS if f"NO CORRECTIVE ACTION for E-{k}\n" in out + "\n"} == need, out)
    expect("an unknown kind is refused", c.do("collect", "--events", c.write("e2.csv", head + f"E-9,storm,Something,{ago(60)},N-1\n"))[0] == 1)
    out = c.do("next")[1]
    expect("each one calls its skills", all(f"E-{k}  ->  {cap}" in out for k, x in validate.TRIGGERS.items() for cap in x[4]), out)
    c.through("N-1", "R-1")
    time.sleep(1.1)
    x = json.load(open(report_))
    next(k for k in x["claims"] if k["id"] == "REQ-1")["state"] = "failed"
    json.dump(x, open(report_, "w"))
    c.do("collect", "--verification", report_)
    expect("a requirement that is no longer verified makes its need due", c.state("N-1") == "due again" and c.state("R-1") == "validated", c.do("todo"))
    _, before = c.snap(c.write("a.csv", APPROVED), "Before", "production", D(-10))
    _, after = c.snap(c.write("b.csv", APPROVED.replace("80", "95")), "After", "production", (dt.datetime.now() + dt.timedelta(seconds=0)).isoformat(timespec="seconds"))
    c.do("changes", "--before", before, "--after", after, "--changes", c.write("ch.csv", f"id,item,change,to_value,approved_by,approved_on,reason,affects\nC-1,setpoint/high,changed,95,Rob Hill,{D(-5)},Less alarms,R-1\n"), "--out", c.path("cmp"), "--by", "Dana Lee")
    expect("an approved change in production makes what it touches due", c.state("R-1") == "due again", c.do("todo"))


def stack(d):
    """Languages, logic, protocols, conduits, peripherals, inputs and outputs, and what a change in one of them reaches."""
    import validate
    c = Case(d)
    head = "id,need,user,situation,parts\n"
    text = head + "N-1,Operators see the tank level on the panel,operator,every shift,Modbus RTU;RS-485;HMI\nN-2,The night report is printed,shift lead,end of shift,Python\nN-3,The door opens with a badge,guard,every day,KNX;Ethernet\n"
    code, out = c.do("collect", "--needs", c.write("n.csv", text), "--interfaces", c.write("i.csv", "id,from,to,carries,parts\nIO-1,Level sensor LT-1,PLC,Tank level 0 to 100 percent,current-loop\nIO-2,PLC,Historian,Tank level,\n"))
    expect("every part in use becomes a claim, by its layer", code == 0 and set(c.ids("PART-")) == {"PART-MODBUS-RTU", "PART-RS-485", "PART-HMI", "PART-PYTHON", "PART-KNX", "PART-ETHERNET", "PART-CURRENT-LOOP"} and "right value, unit, time" in c.row("PART-MODBUS-RTU")["claim"], (out, c.ids()))
    expect("so does each input and output", "LT-1 reaches PLC" in c.row("IO-1")["claim"] and "ASK ABOUT IO-2" in out, out)
    expect("an unknown part is refused, with a suggestion", "did you mean" in c.do("collect", "--needs", c.write("n2.csv", head + "N-9,Something works,operator,always,Modbus\n"))[1])
    expect("every part on the map can be named, and has its claim", all(validate.part(x["name"]) == k and validate.part(k) == k and x["layer"] in validate.MAP["validation"]["by_layer"] for k, x in validate.STACK.items()))
    c.through("N-1", "N-2", "N-3", "IO-1", "PART-MODBUS-RTU", "PART-HMI", "PART-CURRENT-LOOP")
    expect("needs, inputs and parts are validated", all(c.state(x) == "validated" for x in ("N-1", "N-2", "N-3", "IO-1", "PART-HMI")), c.do("todo"))
    time.sleep(1.1)
    when = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    code, out = c.do("collect", "--events", c.write("e.csv", f"id,kind,what,when,parts\nE-1,interface,The RS-485 converter was replaced,{when},RS-485\n"))
    expect("a change in a cable reaches the protocol and the display built on it", code == 0 and all(c.state(x) == "due again" for x in ("N-1", "PART-MODBUS-RTU", "PART-HMI")), out + c.do("status")[1])
    expect("and nothing that does not use them, such as KNX over Ethernet", all(c.state(x) == "validated" for x in ("N-2", "N-3", "IO-1", "PART-CURRENT-LOOP")), c.do("status"))
    out = c.do("next")[1]
    expect("the skills of the parts are called, built or not", "E-1  ->  conduit-testing:rs-485 (no skill yet, a person takes it)" in out and "PART-PYTHON  ->  defect-testing:python (python-security-defect-testing)" in out, out)
    c.do("report", "--out", c.path("rep"))
    page = open(c.path("rep", "validation-report.md")).read()
    rows = {r["Id"]: r for r in csv.DictReader(open(c.path("rep", "validation-report.csv"), encoding="utf-8-sig"))}
    expect("the report traces each need to its parts and events", "## Parts of the stack in use" in page and "protocol-testing:modbus-rtu" in rows["N-1"]["Parts"] and rows["N-1"]["Events"] == "E-1", rows["N-1"])
    f = {"fingerprint": f"{1:016x}", "rule": "PY-INJ-01", "title": "Defect", "file": "report.py", "line": 1, "cwe": "CWE-78"}
    c.track("init", "--project", "Test")
    c.track("import", c.write("r.json", json.dumps({"results": [{"finding": f, "result": "confirmed"}]})), "--by", "Finder bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    c.track("plan", "1", "--fix-by", "person", "--found-in", "test", "--fix-in", "test", "--by", "Dana Lee")
    time.sleep(1.1)
    c.track("fixed", "1", "--evidence", c.path("log.txt"), "--by", "Fixer Pat")
    c.do("collect", "--poam", c.path("poam.db"))
    expect("a fix in Python on the POA&M makes what runs in Python due", c.state("N-2") == "due again" and c.state("N-3") == "validated", c.do("status"))
    c.do("collect", "--connections", c.write("con.json", json.dumps({"tool": "python-security-defect-testing", "groups": [{"id": "G1", "kind": "same function", "where": "report.py run()"}], "fix_order": []})))
    expect("what findings share is a claim too", len(c.ids("CON-")) == 1, c.ids())


def levels(d):
    """How much has to be validated: by kind, news, place, safety, and what other skills left open."""
    import validate
    c = Case(d)
    c.do("collect", "--needs", c.write("n.csv", "id,need,user,situation,parts,covered_by,kind\nN-1,Operators see the tank level,operator,every shift,Modbus RTU,REQ-1,need\nN-2,The night report is printed,shift lead,end of shift,Python,,need\nS-1,The pump stops on a high level,operator,sensor fault,Safety logic,,safety\nN-3,The report is sent by mail,shift lead,end of shift,,,need\n"), "--requirements", c.write("r.csv", "id,text\nREQ-1,The gateway shall send the level every second.\n"))
    when = (dt.datetime.now() - dt.timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M")
    n = [0]
    def level(kind, more="", cols=""):
        n[0] += 1
        out = c.do("collect", "--events", c.write(f"e{n[0]}.csv", f"id,kind,what,when{cols}\nE-{n[0]},{kind},Something happened here,{when}{more}\n"))[1]
        got = re.search(rf"LEVEL (\w+) for E-{n[0]}, because (.*)", out)
        return got.groups() if got else (None, out)
    expect("a planned change to one part is targeted", level("change", ",Python", ",parts")[0] == "targeted")
    expect("the same change in production is extended", level("change", ",Python,production: Line 1", ",parts,where")[0] == "extended")
    expect("something new raises it again", level("change", ",Python,production: Line 1,yes", ",parts,where,new")[0] == "full")
    expect("a release is extended", level("release", ",Python", ",parts")[0] == "extended")
    expect("a new design is always full", level("design", ",Python", ",parts")[0] == "full")
    expect("safety is always full, also when only the part shows it", level("change", ",Safety logic", ",parts")[0] == "full" and level("change", ",S-1", ",affects")[0] == "full")
    got = level("weakness", ",*", ",affects")
    expect("unknown reach counts as everything", got[0] == "full" and "nobody knows" in got[1], got)
    expect("a level can be raised by request", level("change", ",Python,full", ",parts,level")[0] == "full")
    got = level("release", ",Python,targeted", ",parts,level")
    expect("lowering it needs a name and a reason", got[0] is None and "A person can lower that" in got[1], got)
    got = level("release", ",Python,targeted,Dana Lee,Only the text of the help page changed", ",parts,level,level_by,level_reason")
    expect("then it is lowered, and stays visible", got[0] == "targeted" and "LOWERED from extended by Dana Lee" in got[1], got)
    x = json.load(open(verification(c)))
    x["claims"] = [dict(k, state="failed") for k in x["claims"] if k["id"] == "REQ-1"]
    c.do("collect", "--verification", c.write("vr.json", json.dumps(x)))
    got = level("change", ",Modbus RTU", ",parts")
    expect("a requirement that verification left open raises it", got[0] == "extended" and "REQ-1" in got[1], got)
    c.track("init", "--project", "Test")
    f = {"fingerprint": f"{1:016x}", "rule": "PY-INJ-01", "title": "Defect", "file": "report.py", "line": 1, "cwe": "CWE-78"}
    c.track("import", c.write("p.json", json.dumps({"results": [{"finding": f, "result": "confirmed"}]})), "--by", "Finder bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    c.do("collect", "--poam", c.path("poam.db"))
    got = level("change", ",Python", ",parts")
    expect("so does an open finding in that part on the POA&M", got[0] == "extended" and "PL-0001" in got[1], got)
    before = c.ids()
    c.do("collect", "--needs", c.write("half.csv", "id,need,user,situation,parts\nH-1,Something the operator needs,operator,always,\nH-2,Something else,operator,always,No such part\n"))
    expect("a list with a mistake is refused as a whole", c.ids() == before, c.ids("H-"))
    t = Case(tempfile.mkdtemp(dir=d))
    kit = lambda x: os.path.join(HERE, "..", "assets", x)
    code, out = t.do("collect", "--needs", kit("needs-template.csv"), "--interfaces", kit("interfaces-template.csv"), "--handover", kit("handover-template.csv"), "--events", kit("events-template.csv"), "--actions", kit("actions-template.csv"))
    expect("the templates work as they are", code == 0 and len(t.ids("HO-")) == 14 and "LEVEL full for EV-03" in out, out)
    code, out = t.do("plan", kit("plan-example.json"), *PLANNER)
    expect("so does the example plan", code == 0 and "2 claims planned" in out, out)
    c2 = Case(tempfile.mkdtemp(dir=d))
    c2.do("collect", "--needs", c2.write("n.csv", "id,need,user,situation\nN-1,Operators see the tank level,operator,every shift\n"), "--events", c2.write("e.csv", f"id,kind,what,when,affects\nE-1,design,A new tank farm,{when},*\n"))
    c2.through("N-1", "E-1")
    _, a = c2.snap(c2.write("a.csv", APPROVED), "Release", "test", D(-5))
    _, b = c2.snap(c2.write("b.csv", APPROVED), "Installed", "test", dt.datetime.now().isoformat(timespec="seconds"))
    c2.do("turnover", "--approved", a, "--actual", b, "--out", c2.path("cmp"), "--by", "Dana Lee")
    out = c2.do("decide", "accept", "--by", "Olga Berg", "--role", "user", "--represents", "operators of all shifts")[1]
    expect("a new design is not accepted while a whole subject is missing", "how they work, also on a bad day" in out and "what is handed over" in out, out)
    c3 = Case(tempfile.mkdtemp(dir=d))
    c3.do("collect", "--needs", c3.write("n.csv", "id,need,user,situation\nN-1,Operators see the tank level,operator,every shift\n"))
    c3.through("N-1")
    time.sleep(1.1)
    _, a = c3.snap(c3.write("a.csv", APPROVED), "Before", "production", D(-5))
    _, b = c3.snap(c3.write("b.csv", APPROVED.replace("80", "95")), "After", "production", dt.datetime.now().isoformat(timespec="seconds"))
    out = c3.do("changes", "--before", a, "--after", b, "--changes", c3.write("ch.csv", f"id,item,change,to_value,approved_by,approved_on,reason\nC-1,setpoint/high,changed,95,Rob Hill,{D(-5)},Less alarms\n"), "--out", c3.path("cmp"), "--by", "Dana Lee")[1]
    expect("a production change that does not say what it touches means everything", "LEVEL full for C-1" in out and c3.state("N-1") == "due again", out)


def went_wrong(d):
    c = Case(d)
    now = lambda minutes: (dt.datetime.now() + dt.timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M")
    c.do("collect", "--needs", c.write("needs.csv", "id,need,user,situation\nN-1,Operators acknowledge an alarm within 10 seconds,operator,night\nN-2,The line runs again within 30 minutes,shift lead,power loss\n"))
    c.through("N-1", "N-2")
    _, base = c.snap(c.write("a.csv", APPROVED), "Release", "test", D(-20))
    _, live = c.snap(c.write("b.csv", APPROVED), "Installed", "production", D(-1))
    c.do("turnover", "--approved", base, "--actual", live, "--out", c.path("cmp"), "--by", "Dana Lee")
    c.through("STATE-INSTALLED")
    user = ("--by", "Olga Berg", "--role", "user", "--represents", "operators of all shifts")
    # plan and approval are renewed by each round, and the results of the others stay
    code, out = c.do("decide", "accept", *user)
    expect("before it, everything is fit for use", code == 0 and "Fit for its use" in out, out + c.do("todo")[1])
    back = sqlite3.connect(c.db)
    back.execute("UPDATE results SET at=?", ((dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)).isoformat(),))
    back.commit()
    event = "id,what,when,place,affects,restored_by\n"
    expect("an event needs a time, and what it touched", c.do("collect", "--events", c.write("e.csv", event + f"E-1,Line stopped,{D(-1)},Line 1,N-1,Ops Ann\n"))[0] == 1 and c.do("collect", "--events", c.write("e.csv", event + f"E-1,Line stopped,{now(-90)},Line 1,,Ops Ann\n"))[0] == 1)
    code, out = c.do("collect", "--events", c.write("e.csv", event + f"E-1,The line stopped after an alarm flood,{now(-90)},Line 1,N-1,Ops Ann\n"))
    expect("an event without a corrective action is named", code == 0 and "NO CORRECTIVE ACTION for E-1" in out, out)
    expect("what it touched is due again, and the rest is not", c.state("N-1") == "due again" and c.state("N-2") == "validated", c.do("status"))
    c.do("report", "--out", c.path("rep"))
    expect("the earlier yes no longer counts", "No decision counts" in open(c.path("rep", "validation-report.md")).read())
    expect("a state from before the event is not enough", "was taken before that" in c.do("decide", "accept", *user)[1], c.do("decide", "accept", *user))
    c.do("revalidate", "--by", "Dana Lee")
    expect("revalidation starts with the approved plan and no result", c.state("N-1") == "not finished" and "no result yet" in c.do("todo")[1], c.do("todo"))
    act = "id,problem,cause,action,who,done_on,check_on,event,items\n"
    expect("a corrective action needs dates to look again", c.do("collect", "--actions", c.write("a.csv", act + f"CA-1,Alarm flood,No filter,Filter added,Fixer Pat,{D(-40)},,E-1,\n"))[0] == 1)
    code, out = c.do("collect", "--actions", c.write("a.csv", act + f"CA-1,Alarm flood stopped the line,Alarms had no filter,A filter was added,Fixer Pat,{D(-40)},{D(-10)};{D(60)},E-1,\nCA-2,Operators missed the horn,The horn is too quiet,A louder horn,Fixer Pat,{D(-3)},{D(30)},,\n"))
    expect("it becomes three claims: cause gone, other places, nothing worse", {"CA-1", "CA-1-ELSEWHERE", "CA-1-SIDE"} <= set(c.ids("CA-1")) and "NO CORRECTIVE" not in out, out)
    out = c.plan(claim("CA-1"))[1]
    expect("no complaint is not proof", "would_show" in out, out)
    out = c.through("CA-1", "CA-2", extra={"would_show": "more than 10 alarms in one minute"})
    expect("an action that stood the test of time is accepted", c.state("CA-1") == "validated", out)
    expect("one that is too young is not", "too early" in out and c.state("CA-2") == "needs review", out)
    expect("the one who did it cannot validate it", "did the earlier work" in c.do("record", "CA-1/1", "pass", "--observed", "no alarm flood was seen", "--evidence", c.path("log.txt"), "--by", "Fixer Pat")[1])
    f = lambda n: {"fingerprint": f"{n:016x}", "rule": "C-MEM-06", "title": f"Defect {n}", "file": "gate.c", "line": n, "cwe": "CWE-787"}
    c.track("init", "--project", "Test")
    c.track("import", c.write("r.json", json.dumps({"results": [{"finding": f(1), "result": "confirmed"}]})), "--by", "Finder bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    c.do("collect", "--actions", c.write("a2.csv", act + f"CA-3,Overflow in the parser,No length check,Check added,Fixer Pat,{now(-60)},{now(-30)},,PL-0001\n"))
    code, out = c.do("collect", "--poam", c.path("poam.db"))
    expect("nothing came back yet", code == 0 and "CAME BACK" not in out, out)
    c.track("plan", "1", "--fix-by", "person", "--found-in", "test", "--fix-in", "test", "--by", "Dana Lee")
    c.track("fixed", "1", "--evidence", c.path("log.txt"), "--by", "Fixer Pat")
    c.track("verify", "1", "fail", "--evidence", c.path("log.txt"), "--reason", "The overflow is still there", "--by", "Sam Ortiz")
    code, out = c.do("collect", "--poam", c.path("poam.db"))
    expect("a problem that came back is noticed on the POA&M", "CAME BACK  CA-3: it came back: PL-0001 test failed" in out, out)
    c.track("import", c.write("r.json", json.dumps({"results": [{"finding": f(2), "result": "confirmed"}]})), "--by", "Finder bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    code, out = c.do("collect", "--poam", c.path("poam.db"))
    expect("so is the same kind of defect in another place", "CAME BACK  CA-3" in out and "PL-0002 found" in out, out)
    expect("any claim can get a date", c.do("revalidate", "N-2", "--on", D(90), "--by", "Dana Lee")[0] == 0 and c.do("revalidate", "N-2", "--on", D(-1), "--by", "Dana Lee")[0] == 1)
    expect("without a reason nothing is done again", c.do("revalidate", "N-2", "--by", "Dana Lee")[0] == 1)
    c.do("report", "--out", c.path("rep"))
    page = open(c.path("rep", "validation-report.md")).read()
    expect("the report shows events, actions and each round", all(x in page for x in ("## What made a new look necessary", "| E-1 | incident |", "A filter was added", "N-1: was validated until")), page)
    c.do("collect", "--events", c.write("e2.csv", event + f"E-2,Rollback after a failed update,{now(-1)},,*,Ops Ann\n"))
    expect("an event that may have touched everything makes everything due", c.state("N-2") == "due again" and c.state("CA-1") in ("due again", "validated"), c.do("status"))
    expect("audit agrees", c.do("audit")[0] == 0, c.do("audit"))


def poam(d):
    c = Case(d)
    f = lambda n: {"fingerprint": f"{n:016x}", "rule": "C-MEM-06", "title": f"Defect {n}", "file": "gate.c", "line": n, "cwe": "CWE-787"}
    c.track("init", "--project", "Test")
    c.track("import", c.write("r.json", json.dumps({"results": [{"finding": f(n), "result": "confirmed"} for n in (1, 2, 3)]})), "--by", "Finder bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    c.track("plan", "1", "--fix-by", "person", "--found-in", "test", "--fix-in", "test", "--by", "Dana Lee")
    c.track("fixed", "1", "--evidence", c.write("f.txt", "x"), "--by", "Fixer Pat")
    c.track("applied", "1", "test", "--by", "Ops Ann")
    c.track("decide", "2", "accept-risk", "--by", "Rob Hill", "--reason", "one user, offline", "--until", D(300))
    code, out = c.do("collect", "--poam", c.path("poam.db"), "--gaps-of", "approved-fix-remediation")
    expect("fixed, accepted and open items are collected", c.row("PL-0001")["kind"] == "fix" and "can live with it until" in c.row("PL-0002")["claim"] and "still open" in c.row("PL-0003")["claim"], c.ids())
    expect("so are places, and the steps of people and AIs", "Ops Ann" in c.row("PL-0001-PLACE")["made_by"] and "1 by people" in c.row("FLOW-APPROVALS")["claim"], c.ids())
    expect("so are the gaps other skills left", len(c.ids("FIX-GAP")) > 0, c.ids())
    c.do("collect", "--needs", c.write("needs.csv", CLEAN), "--handover", c.write("h.csv", "id,what,who,result\nHO-1,A restore from the handed-over backup works,Integrator Max,done\n"))
    expect("the one who hands it over cannot validate it", c.row("HO-1")["made_by"] == "Integrator Max")
    out = c.through("PL-0001", "N-2", result="fail")
    expect("a fix that does not work for the users fails", c.state("PL-0001") == "failed" and c.state("N-2") == "failed", out)
    out = c.do("next", "--handoffs", c.path("hand"))[1]
    expect("each claim gets its next step", "PL-0001  ->  defect-testing:c" in out and "N-2  ->  a person" in out and "FIX-GAP-02  ->" in out, out)
    expect("nothing goes to the POA&M before a person decided", c.do("push", "--poam", c.path("poam.db"), "--report", c.path("f.txt"), *TESTER)[0] == 1)
    expect("someone who made a fix cannot speak for the users", "cannot speak for the users" in c.do("decide", "refuse", "--by", "Fixer Pat", "--role", "user", "--represents", "all the operators", "--reason", "It does not work")[1])
    c.do("decide", "refuse", "--by", "Olga Berg", "--role", "owner", "--represents", "the plant owner", "--reason", "The fix stops the shift report")
    c.do("report", "--out", c.path("rep"))
    code, out = c.do("push", "--poam", c.path("poam.db"), "--report", c.path("rep", "validation-report.json"), *TESTER)
    expect("a failed fix is open again, and a failed need is a new item", "PL-0001: does not work in real use; open again" in out and "new item from N-2" in out, out)
    expect("the tracker agrees", "open" in c.track("show", "1")[1] and "N-2" in c.track("list")[1], c.track("list"))
    found = json.load(open(c.path("rep", "validation-findings.json")))
    expect("failures can be imported by the other skills", [r["finding"]["rule"] for r in found["results"]] == ["VAL-SCENARIO"], found)
    expect("audit agrees", c.do("audit")[0] == 0, c.do("audit"))


if __name__ == "__main__":
    for part in (needs, turnover, changes, decision, triggers, stack, levels, went_wrong, poam):
        print(f"== {part.__name__}")
        with tempfile.TemporaryDirectory() as d:
            part(d)
    print(f"{sum(checks)} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
