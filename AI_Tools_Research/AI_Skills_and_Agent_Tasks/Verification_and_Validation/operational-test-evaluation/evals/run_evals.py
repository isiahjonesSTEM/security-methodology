#!/usr/bin/env python3
"""Checks of the operational test and evaluation skill. Every plant, name and value here is invented. No internet is used, and nothing is connected.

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
TOOL = os.path.join(SKILL, "scripts", "ote.py")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import ote as O     # noqa: E402

ok = bad = 0
ME = ("--by", "Reader bot", "--agent", "--model", "Model A 1", "--session", "s1", "--why", "It is my part of the plan")
ANA, DANA, KIM, LEA, SAM, OMAR, MIA, RAE = (("--by", n) for n in ("Ana Ruiz", "Dana Lee", "Kim Novak", "Lea Stern", "Sam Ortiz", "Omar Haddad", "Mia Brandt", "Rae Kim"))
SAFE = ("--role", "functional-safety")
TABLES = ("systems", "missions", "tasks", "issues", "measures", "definitions", "people", "places", "events")
NOW = dt.datetime.now().replace(second=0, microsecond=0)
at = lambda h: (NOW + dt.timedelta(hours=h)).strftime("%Y-%m-%d %H:%M")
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
    """The plant of the example tables. Its window runs from one hour ago to four hours from now."""

    def __init__(self, d, approve=True, ready=True):
        self.d, self.db, self.n = d, os.path.join(d, "o.db"), 0
        self.ev = self.file("evidence.txt", "seen")
        self.good("init", "--project", "Example")
        for k in TABLES:
            text = open(os.path.join(SKILL, "assets", f"{k}-example.csv"), encoding="utf-8").read()
            self.good("load", k, self.file(f"{k}.csv", text.replace("2027-06-12 06:00", at(-200)).replace("2027-06-12 14:00", at(2)).replace("2027-06-12 18:00", at(4))), *ANA)
        if approve:
            self.approve()
        if ready:
            self.prepare()
            self.open()

    def approve(self):
        self.run("approve", *ANA)
        self.good("approve", *SAM, *SAFE)

    def prepare(self):
        self.good("version", "2.1", "--evidence", self.ev, *MIA)
        self.good("collect", "--operation", self.file("for-operation.csv", "what,about,text,owner,until\nbaseline,C-09,Fingerprint 41ab of version 2.1,,\ncondition,P-004,The report is typed by hand,Rae Kim," + day(30) + "\n"), *DANA)
        self.sheet(lambda k: O.CHECKS[k]["group"] in ("MIS", "RDY"))
        w = self.world()
        for e in w.events:
            for k in w.proofs_for(e):
                if w.proven(w.events[e]["place"], k):
                    self.prove(w.events[e]["place"], k)

    def open(self):
        self.run("ready", "--open", "--reason", "Everything was seen and is complete", "--evidence", self.ev, *ANA, "--role", "owner")
        return self.good("ready", "--open", "--reason", "Everything was seen and is complete", "--evidence", self.ev, *SAM, *SAFE)

    def file(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        return p

    def table(self, kind, *rows, who=DANA):
        """Load rows, each one a dict."""
        self.n += 1
        head = " ".join(O.FIELDS[kind]).split()
        p = os.path.join(self.d, f"t{self.n}.csv")
        with open(p, "w", encoding="utf-8", newline="") as fh:
            c = csv.DictWriter(fh, head)
            c.writeheader(), c.writerows(rows)
        return "load", kind, p, *who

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
        return O.World(O.Record(self.db))

    def rules(self, about=None):
        return {x["rule"] for x in O.findings(self.world()) if about in (None, x["about"]) and not x["decision"]}

    def prove(self, place, what, way="tried", who=SAM):
        return self.good("prove", place, what, "--way", way, "--observed", "Tried it at the place, together with the shift", "--evidence", self.ev, *(("--until", day(1)) if what == "cover" else ()), *who)

    def allow(self, e):
        a = ("allow", e, "--limits", "Stop at 30 degrees", "--stop", "Red", "--back", "Close the bus tie and start train 1", "--reason", "It cannot be seen in another way", "--until", day(5))
        for r in self.world().signers(e):
            o = self.run(*a, *(SAM if r == "functional-safety" else ANA), "--role", r)
        return o

    def begin(self, e, users="Kim Novak", shift="day", start=None):
        return self.run("begin", e, "--users", users, "--shift", shift, *(("--at", start) if start else ()), *DANA)

    def end(self, e, result="done", *more):
        return self.run("end", e, result, "--observed", "Chillers restarted, and the hall stayed cool", "--evidence", self.ev, *more, *DANA)

    def two(self, e):
        self.run("authenticate", e, "--reason", "Compared with the trend of the historian", *DANA, "--role", "ote-lead")
        return self.run("authenticate", e, "--reason", "This is what I saw there", *OMAR, "--role", "observer")

    def sheet(self, which, skip=()):
        w = self.world()
        rows = [f"{k},pass,{k} was seen in the plant with the shift,{self.ev},Dana Lee" for k in O.CHECKS if which(k) and k not in skip and w.wanted(k) and w.check_state(k)[0] == "open"]
        return self.good("load", "checks", self.file("sheet.csv", "check,result,observed,evidence,seen_by\n" + "\n".join(rows) + "\n"), *DANA)

    def event(self, e, users="Kim Novak", shift="day", start=None, back_=True):
        """The whole way of an event: cover, permission, begin, end, and production as before."""
        w = self.world()
        if w.needs_cover(e):
            self.prove(w.events[e]["place"], "cover")
        if w.signers(e):
            self.allow(e)
        c, o = self.begin(e, users, shift, start)
        expect(f"{e} begins", c == 0, o)
        c, o = self.end(e)
        expect(f"{e} ends", c == 0, o)
        if back_ and w.events[e]["kind"] != "watch":
            self.good("back", e, "--observed", "Settings and versions compared, all as before", "--evidence", self.ev, *MIA)

    def month(self, extra=()):
        """Six days with six units side by side, for the question I2."""
        self.good("begin", "E1", "--users", "Kim Novak, Lea Stern", "--shift", "day, night", "--at", at(-144), *DANA)
        c, o = self.end("E1", "done", *extra)
        expect("E1 ends", c == 0, o)
        self.good(*self.table("data", dict(id="X1", measure="ME3", event="E1", on=day(0), hours=860, total=6), *(dict(id=f"X{n}", measure="ME5", event="E1", on=day(0), good=1, user=u, observed="Screens and alarms are easy to follow") for n, u in ((2, "Kim Novak"), (3, "Lea Stern")))))
        self.good(*self.table("times", {"system": "COOL", "event": "E1", "from": at(-144), "to": at(0), "state": "up"}))

    def rest(self):
        """The other events of the plan, with data that holds."""
        for e, start in (("E2", None), ("E3", None), ("E4", None), ("E6", None)):
            self.event(e)
        self.event("E5", "Lea Stern", "night")
        T = day(0)
        self.good(*self.table("data", *(dict(id=f"A{n}", measure="ME1", event=e, on=T, value=x) for n, (e, x) in enumerate((("E2", 25.1), ("E2", 26.2), ("E3", 26.4)))), dict(id="B1", measure="ME2", event="E2", on=T, good=8, total=8),
                              *(dict(id=f"C{n}", measure="ME6", event=e, on=T, value=x) for n, (e, x) in enumerate((("E4", 6), ("E4", 8), ("E5", 9), ("E5", 11)))), *(dict(id=f"F{n}", measure="ME7", event="E6", on=T, value=x) for n, x in enumerate((6.1, 6.3, 6.0)))))
        for e in ("E2", "E3", "E4", "E5", "E6"):
            c, o = self.two(e)
            expect(f"{e} is authenticated", c == 0, o)

    def answers(self):
        for i, x in self.world().issues.items():
            self.good("resolve", i, "satisfied", "--reason", "Every critical measure holds in real use", *DANA)
        for c in O.ENDS:
            self.good("conclude", c, "yes", "--reason", "All questions are satisfied and nothing serious is open", *DANA)

    def decide(self, what="go", *more):
        a = ("decision", what, "--reason", "Report and limits were read by both", "--evidence", self.ev, "--next", day(180), *more)
        self.run(*a, *ANA, "--role", "owner")
        return self.run(*a, *SAM, *SAFE)


def library(_):
    L = O.LIB
    expect("110 checks, each with a way to try it, a phase and a group", len(O.CHECKS) == 110 and all(x["true"] and x["try"] and x["phases"] and x["group"] in O.GROUPS for x in O.CHECKS.values()))
    expect("a small effort still has 25 checks", sum(x["level"] == 1 for x in O.CHECKS.values()) == 25)
    expect("six places, and each kind of event is settled for each of them", len(O.PLACES) == 6 and all(set(x) == set(O.PLACES) for x in O.ALLOWED.values()))
    expect("nothing that changes, loads, breaks or attacks runs in running production", all(O.ALLOWED[k]["running"] == "no" for k in O.HARM))
    expect("a real protection always needs the functional safety person outside of the lab", all(v in ("safety", "no") for p, v in O.ALLOWED["protection"].items() if p != "lab"))
    expect("49 own conditions", len(O.OWN) == 49)
    src = open(TOOL, encoding="utf-8").read()
    lost = [x["id"] for x in O.OWN.values() if x["rule"] and f'"{x["rule"]}"' not in src]
    expect("each condition of the records has a rule in the tool", not lost, lost)
    expect("35 sources by ID and title", len(L["sources"]) == 35 and all(x["id"] and x["name"] for x in L["sources"]))
    names = json.load(open(os.path.join(ROOT, "Engineering_References", "weakness-prevention", "assets", "crosswalk.json"), encoding="utf-8"))["names"]["NIST SP 800-53 Rev. 5"]
    wrong = [q for g in O.GROUPS.values() for q in g["crosswalk"].get("NIST SP 800-53 Rev. 5", []) if names.get(q.split(" ", 1)[0]) != q.split(" ", 1)[1]]
    expect("IDs and official names agree with the crosswalk of the catalog", not wrong, wrong)
    for t, k in (("building automation", "BAS"), ("SIS", "SIS"), ("burner management system", "BURNER"), ("DCS", "PLC")):
        expect(f"{t} is understood", O.system_type(t) == k)
    try:
        O.system_type("BMS")
        expect("BMS alone is a question", False)
    except O.Refused as e:
        expect("BMS alone is a question", "burner" in str(e))
    for w in ("REL", "REL-01", "OTE-20", "window", "sources", "PLC"):
        expect(f"library {w}", P(TOOL, "library", w).returncode == 0)


def numbers(_):
    """Against values that anybody can calculate or look up in a table of the chi-square distribution."""
    near = lambda a, b, tol=0.002: abs(a - b) <= tol * abs(b)
    expect("no failure in 1000 hours shows 621 h with 80 percent", near(O.between(1000, 0, .8)[1], 621.3))
    expect("one failure in 1000 hours shows 334 h", near(O.between(1000, 1, .8)[1], 334.0))
    expect("three failures in 3000 hours show 544 h", near(O.between(3000, 3, .8)[1], 544.0))
    expect("chi-square 0.90 with 6 degrees of freedom is 10.645", near(2 * 1000 / O.between(1000, 2, .9)[1], 10.645))
    expect("the upper limit uses chi-square 0.10 with 4 degrees of freedom, 1.064", near(2 * 1000 / O.between(1000, 2, .9)[2], 1.064))
    expect("many failures do not break it", near(O.between(1e5, 400, .8)[1], 239.9, .01))
    for want, conf, n in ((.9, .8, 16), (.9, .95, 29), (.95, .95, 59), (.99, .95, 299), (.8, .8, 8)):
        expect(f"{want:.0%} with {conf:.0%} takes {n} starts", O.starts_needed(want, conf) == n)
        expect("and the interval says the same", O.share_of(n, n, conf)[1] >= want > O.share_of(n - 1, n - 1, conf)[1])
    p, lo, hi = O.share_of(18, 20, .95)
    expect("18 of 20: exact limits 0.717 and 0.982", near(lo, .7174, .003) and near(hi, .9819, .003), (lo, hi))
    expect("no good one at all", O.share_of(0, 5, .8)[1] == 0 and O.share_of(5, 5, .8)[2] == 1)
    r = P(TOOL, "enough", "--want-hours", "1000", "--want-share", "0.95")
    expect("enough answers without a record", r.returncode == 0 and "1,609" in r.stdout and "32 starts" in r.stdout, r.stdout)
    for a in (("--hours", "0", "--failures", "0"), ("--starts", "3", "--good", "4"), ("--want-share", "1"), ()):
        expect(f"nonsense is refused: {a}", P(TOOL, "enough", *a).returncode == 1)


def plan(d):
    p = Plant(d, approve=False, ready=False)
    expect("the example plan is complete", p.run("plan", "--out", os.path.join(d, "plan"))[0] == 0, p.run("plan")[1])
    expect("a protection makes it level 3", p.world().level == 3)
    p.no("and nobody can lower that", "level", "1", "--reason", "We have only little time here", *ANA, says="level 3")
    sheet = open(os.path.join(d, "plan", "observer-sheets.md"), encoding="utf-8").read()
    expect("observers get a sheet for each event", all(f"## E{n}:" in sheet for n in range(1, 7)) and "Do not help" in sheet)
    p.no("an event does not begin without a plan", "begin", "E1", "--users", "Kim Novak", "--shift", "day", *DANA, says="not approved")
    p.no("data cannot come before the plan", *p.table("data", dict(id="X1", measure="ME1", event="E2", on=day(0), value=1)), says="not approved")
    p.no("an AI does not approve", "approve", *ME, says="only a person")
    p.no("nor does somebody without the role", "approve", *RAE, says="owner")
    p.run("approve", *ANA)
    expect("with a protection, the owner alone is not enough", not O.approved(p.world()))
    p.good("approve", *SAM, *SAFE)
    for name, kind, row, says in (
            ("a question ends with a question mark", "issues", dict(id="I9", conclusion="effective", question="It works", tasks="T1"), "question mark"),
            ("a measure needs a limit, or says that there is none", "measures", dict(id="M9", issue="I1", what="Heat", type="value", basis="own"), "min or max"),
            ("nothing works every time", "measures", dict(id="M9", issue="I1", what="Starts", type="starts", basis="own", min="1"), "between 0 and 1"),
            ("an unknown role", "people", dict(who="A B", role="boss"), "role is one of"),
            ("BMS is a question", "systems", dict(id="S9", what="x", type="BMS", built_by="y"), "burner"),
            ("an attack does not belong in running production", "events", dict(id="E9", what="Scan", place="P-RUN", kind="attack", issues="I3"), "does not belong"),
            ("nor does an overload", "events", dict(id="E9", what="Overload", place="P-RUN", kind="load", issues="I1"), "does not belong"),
            ("nor a failure in a load test", "events", dict(id="E9", what="Fail", place="P-LOAD", kind="failure", issues="I1"), "does not belong"),
            ("a window has a last point to turn back", "places", dict(id="P9", kind="window", what="Stop", version="1", **{"from": at(0), "until": at(4)}), "turn"),
            ("and it lies inside of the window", "places", dict(id="P9", kind="window", what="Stop", version="1", **{"from": at(0), "until": at(4), "turn_back": at(5)}), "between")):
        p.no(name, *p.table(kind, row), says=says)
    p.good(*p.table("systems", dict(id="BAS", what="Building automation of both halls", type="building automation", built_by="Example Climate", safety="no")))
    expect("a changed plan needs a new approval", not O.approved(p.world()))
    p.good(*p.table("tasks", dict(id="T9", mission="M1", what="Restore the controller", critical="yes", consequence="Days without reserve")))
    o = p.run("plan")[1]
    expect("a critical task without a question stops the approval", "T9: no question" in o and p.run("approve", *ANA)[0] == 1, o)
    q = Plant(os.path.join(d, "q") if not os.makedirs(os.path.join(d, "q")) else "", approve=False, ready=False)
    q.good(*q.table("systems", dict(id="COOL", what="x", type="PLC", built_by="Example Assurance", safety="no")))
    expect("a test leader of a maker is a finding, and stops the plan", "INDEPENDENT" in q.rules() and "Name somebody else" in q.run("plan")[1], q.run("plan")[1])


def places(d):
    p = Plant(d, ready=False)
    p.no("no event before the readiness review", "begin", "E1", "--users", "Kim Novak", "--shift", "day", *DANA, says="readiness review")
    p.no("the review does not open without checks, version and acceptance", "ready", "--open", "--reason", "The date is fixed and near", "--evidence", p.ev, *ANA, says="acceptance")
    p.prepare()
    p.no("an AI does not open it", "ready", "--open", "--reason", "Everything is complete now", "--evidence", p.ev, *ME, says="only a person")
    p.open()
    c, o = p.begin("E3")
    expect("without cover and permission, a failure test does not begin", c == 1 and "cover" in o and "owner person has not allowed" in o, o)
    p.no("an AI does not say that a place is ready", "prove", "P-BACK", "cover", "--way", "seen", "--observed", "It is on the plan of the shift", "--evidence", p.ev, "--until", day(1), *ME, says="only a person")
    p.no("cover needs an end", "prove", "P-BACK", "cover", "--way", "seen", "--observed", "Train 1 and a rented chiller carry it", "--evidence", p.ev, *SAM, says="until")
    p.good("prove", "P-BACK", "cover", "--way", "paper", "--observed", "It is on the drawing of the plant", "--evidence", p.ev, "--until", day(1), *SAM)
    p.allow("E3")
    c, o = p.begin("E3")
    expect("paper is no cover", c == 1 and "paper only" in o, o)
    p.prove("P-BACK", "cover")
    p.good(*p.table("places", dict(id="P-BACK", kind="backup", what="Chiller train 2 with its own controller", version="2.1", systems="COOL", touches="")))
    c, o = p.begin("E3")
    expect("it must be known whether the place touches running control, and the permission ended with the change", c == 1 and "does it touch" in o and "as it is planned now" in o, o)
    p.good(*p.table("places", dict(id="P-BACK", kind="backup", what="Chiller train 2 with its own controller", version="2.1", systems="COOL", touches="yes")))
    p.allow("E3")
    expect("a place that touches running control is always a finding", "PLACE" in p.rules("P-BACK"))
    p.no("and nobody can decide it", "decide", "P-BACK", "PLACE", "--reason", "We are careful and it is short", "--evidence", p.ev, "--until", day(3), *ANA, "--role", "owner", says="nobody")
    p.good(*p.table("places", dict(id="P-BACK", kind="backup", what="Chiller train 2 with its own controller", version="2.1", systems="COOL", touches="no")))
    p.allow("E3")
    p.good("change", "CH-1", "--what", "New set of pump settings", "--affects", "COOL", *MIA)
    c, o = p.begin("E3")
    expect("a change ends what was shown", c == 1 and "CH-1 changed something" in o, o)
    c, o = p.run("allow", "E6", "--limits", "Only the valve", "--stop", "Red", "--back", "Open it again", "--reason", "It is the only way", "--until", day(3), *ANA, "--role", "owner")
    expect("a protection needs both", c == 1 and "functional-safety" in o, o)
    p.no("a permission does not hold for a year", "allow", "E6", "--limits", "Only the valve", "--stop", "Red", "--back", "Open it again", "--reason", "It is the only way", "--until", day(300), *SAM, *SAFE, says="three months")
    p.no("watching needs no permission", "allow", "E1", "--limits", "Only look at it", "--stop", "Red", "--back", "Go home again", "--reason", "It is the only way", "--until", day(3), *ANA, "--role", "owner", says="no permission")
    p.good(*p.table("places", {"id": "P-WIN", "kind": "window", "what": "Planned stop", "version": "2.1", "systems": "COOL;LEAK", "from": at(-9), "until": at(1), "turn_back": at(-1)}))
    p.allow("E6")
    for k in ("safe-state", "way-back", "informed", "same"):
        p.run("prove", "P-WIN", k, "--way", "tried", "--observed", "Tried it at the place, together with the shift", "--evidence", p.ev, *SAM)
    c, o = p.begin("E6")
    expect("nothing begins after the last point to turn back", c == 1 and "last point to turn back" in o, o)
    p.no("a cover is not decided away for a month", "decide", "E3", "COVER", "--reason", "The weather is cold for weeks", "--evidence", p.ev, "--until", day(30), *ANA, "--role", "owner", says="seven days")
    p.no("an event is not written down from memory", "begin", "E1", "--users", "Kim Novak", "--shift", "day", "--at", at(-24 * 30), *DANA, says="week")


def cheating(d):
    p = Plant(d)
    p.month()
    w = p.world()
    expect("nothing counts before two people looked at it", w.measure("ME3")["n"] == 0 and "RAW" in p.rules("E1"))
    p.no("one is not enough", "authenticate", "E1", "--reason", "Compared with the trend there", *DANA, "--role", "ote-lead", says="second person")
    p.no("the maker does not do it", "authenticate", "E1", "--reason", "Compared with the trend there", *RAE, "--role", "builder", says="maker")
    p.no("an AI does not do it", "authenticate", "E1", "--reason", "Compared with the trend there", *ME, "--role", "observer", says="only a person")
    p.good("authenticate", "E1", "--reason", "Compared with the trend there", *OMAR, "--role", "observer")
    expect("860 hours without failure show 300 h", p.world().measure("ME3")["state"] == "satisfied", p.run("measures")[1])
    for name, kind, row, says in (
            ("data without an event", "data", dict(id="Y1", measure="ME1", event="E2", on=day(0), value=20), "began and ended"),
            ("more hours than time", "data", dict(id="Y1", measure="ME3", event="E1", on=day(0), hours=500), "do not fit"),
            ("data of another question", "data", dict(id="Y1", measure="ME1", event="E1", on=day(0), value=20), "not planned for the question"),
            ("data from outside of the event", "data", dict(id="Y1", measure="ME3", event="E1", on=day(-20), hours=5), "not inside"),
            ("excluded time without a reason", "times", {"system": "COOL", "event": "E1", "from": at(-3), "to": at(-2), "state": "excluded"}, "why"),
            ("changed data", "data", dict(id="X1", measure="ME3", event="E1", on=day(0), hours=861, total=6), "not changed")):
        p.no(name, *p.table(kind, row), says=says)
    o = p.good(*p.table("failures", dict(id="F1", system="COOL", event="E1", on=at(-40), what="Both chillers stopped after a restart of the controller", kind="software", effect="mission", task="T2", noticed_by="nobody"), who=MIA))
    expect("a failure is on the list at once", "D-001" in o, o)
    expect("and changes the result", p.world().measure("ME3")["state"] == "not-resolved" and "UNREAD" in p.rules("F1"), p.run("measures")[1])
    p.no("a failure is not changed", *p.table("failures", dict(id="F1", system="COOL", event="E1", on=at(-40), what="Small thing", kind="software", effect="other")), says="score")
    p.no("nor taken out", "exclude", "F1", "--reason", "It was not a real failure at all", *DANA, says="never taken out")
    p.no("the maker has no voice", "score", "F1", "not-counted", "--reason", "Our service laptop caused it that day", *RAE, "--role", "builder", says="no voice")
    p.no("an AI does not score", "score", "F1", "not-counted", "--reason", "The laptop caused it that day", *ME, "--role", "quality", says="only a person")
    p.no("one voice makes nothing smaller", "score", "F1", "not-counted", "--reason", "The service laptop caused it that day", *ANA, "--role", "owner", says="counts as mission")
    expect("and it is always a finding", "SCORED" in p.rules("F1"))
    p.no("nobody decides that away", "decide", "F1", "SCORED", "--reason", "It was clearly the laptop there", "--evidence", p.ev, "--until", day(30), *ANA, "--role", "owner", says="nobody")
    for who, r in ((DANA, "ote-lead"), (KIM, "user")):
        c, o = p.run("score", "F1", "mission", "--reason", "The hall was without cooling for minutes", *who, "--role", r)
    expect("two roles settle it", c == 0 and "SCORED" not in p.rules("F1"), o)
    p.good(*p.table("measures", dict(id="ME3", issue="I2", what="Time between mission failures of the cooling", type="hours", basis="derived", systems="COOL", min=100, unit="h", claimed="8000 h")))
    expect("a limit that moves after the results is always a finding", "MOVED" in p.rules("ME3") and not O.approved(p.world()))
    p.approve()
    p.no("with it, the question is not satisfied", "resolve", "I2", "satisfied", "--reason", "It holds with the new limit now", *DANA, says="MOVED")
    p.good("decide", "ME3", "MOVED", "--reason", "The reserve makes 100 hours enough", "--evidence", p.ev, "--until", day(90), *ANA, "--role", "owner")
    r = p.run("report", "--out", os.path.join(d, "r"))
    text = open(os.path.join(d, "r", "ote-report.md"), encoding="utf-8").read()
    expect("the owner can decide it, and both limits stay in the report", "Before: min 300 h" in text and "Now: min 100 h" in text and "PRELIMINARY" in text, r)
    q = Plant(os.path.join(d, "q") if not os.makedirs(os.path.join(d, "q")) else "")
    q.month(("--helped", "Rae Kim", "--how", "Tuned the loops every morning"))
    q.two("E1")
    expect("when the maker helps, the data does not count", "BUILDER" in q.rules("E1") and q.world().measure("ME3")["n"] == 0, q.run("measures")[1])
    q.good("version", "2.2", "--evidence", q.ev, *MIA)
    q.good(*q.table("events", dict(id="E1b", what="Another week", place="P-RUN", kind="watch", issues="I2")))
    c, o = q.begin("E1b", "Rae Kim", "day", at(-2))
    q.end("E1b")
    expect("another version and no user are always a finding", c == 0 and "NOTREAL" in q.rules("E1b") and "BUILDER" in q.rules("E1b"), o)
    q.good(*q.table("bypasses", dict(id="B1", system="LEAK", kind="bypass", **{"from": at(-300)})))
    expect("a bypass that nobody explains is always a finding, and a long one, too", {"UNSEEN", "BYPASS"} <= q.rules("B1"))
    q.no("the owner does not decide it", "decide", "B1", "UNSEEN", "--reason", "The sensor was in calibration then", "--evidence", q.ev, "--until", day(3), *ANA, "--role", "owner", says="functional safety")
    q.good(*q.table("bypasses", dict(id="B1", system="LEAK", kind="bypass", reason="Sensor in calibration", approved_by="Sam Ortiz", meanwhile="Portable detector and a second person", **{"from": at(-300)})))
    expect("what was missing can be filled in", "UNSEEN" not in q.rules("B1"))


def lines(d):
    """What the tables of times and failures give away."""
    p = Plant(d)
    p.good("begin", "E1", "--users", "Kim Novak", "--shift", "day", "--at", at(-144), *DANA), p.end("E1")
    t = lambda a, b, s, why="": {"system": "COOL", "event": "E1", "from": at(a), "to": at(b), "state": s, "why": why}
    p.good(*p.table("times", t(-144, -100, "up"), t(-100, -99.5, "down", "Controller was restarted"), t(-99.5, -80, "excluded", "Not part of the test"), t(-78, -70, "up"), t(-70, -69, "down"), t(-69, -50, "up"), t(-50, -40, "down"), t(-40, 0, "standby")))
    p.good(*p.table("data", dict(id="X1", measure="ME3", event="E1", on=day(0), hours=140)))
    p.good(*p.table("failures", dict(id="F1", system="COOL", event="E1", on=at(-70), what="Pump 2 tripped", kind="hardware", effect="essential", covered_by="pump 1", noticed_by="shift"), dict(id="F2", system="COOL", event="E1", on=at(-50), what="Pump 2 tripped again", kind="hardware", effect="essential", same_as="F1", noticed_by="shift")))
    p.two("E1")
    for f in ("F1", "F2"):
        for who, r in ((DANA, "ote-lead"), (MIA, "maintenance")):
            p.run("score", f, "not-counted", "--reason", "The other pump ran, so it is no failure", *who, "--role", r)
    r = p.rules()
    for rule, what in (("RESTART", "a restart without a failure"), ("AFTERFAIL", "excluded time right after a failure"), ("GAP", "a gap"), ("LONGEST", "one long outage behind the average"), ("STANDBY", "standby counted as operation"), ("REDUNDANT", "the failure of a part that has a reserve"), ("ONCE", "the same failure twice")):
        expect(f"{what} is found", rule in r, r)
    a = p.world().measure("ME4")
    expect("availability is up time by time that counts", abs(a["point"] - (1 - 11.5 / 122.5)) < 1e-6 and "excluded" in a["text"], a)
    p.good("limitation", "L1", "--about", "I2", "--severity", "severe", "--text", "Only six days, and only one shift", *DANA)
    expect("a severe limitation leaves the question open", p.world().answer("I2")[0] in ("not-resolved", "not-satisfied"))
    p.no("an AI does not make it smaller", "limitation", "L1", "--about", "I2", "--severity", "minor", "--text", "Only six days, and only one shift", *ME, says="only a person")
    q = O.between(140, 0)[1]
    expect("the interval stands beside the hours", f"at least {q:,.0f} h" in p.run("measures")[1], p.run("measures")[1])
    p.good("exclude", f"COOL|{at(-40)}", "--reason", "The clock of the historian was wrong", *DANA)
    p.no("the maker takes no line out", "exclude", f"COOL|{at(-69)}", "--reason", "The clock of the historian was wrong", *RAE, says="Never the maker")


def groups(d):
    p = Plant(d)
    p.good(*p.table("events", dict(id="E7", what="Second drill", place="P-RUN", kind="drill", issues="I3", practised="yes")))
    p.event("E4")
    p.event("E5", "Lea Stern", "night")
    p.good(*p.table("measures", dict(id="ME6", issue="I3", what="Time from the strange login to the call", type="value", basis="own", source="HOUSE-SEC-07", max=15, unit="min", share=0.7, number=4, group_by="shift")))
    p.approve()
    p.good(*p.table("data", *(dict(id=f"C{n}", measure="ME6", event=e, on=day(0), value=x) for n, (e, x) in enumerate((("E4", 5), ("E4", 6), ("E4", 7), ("E5", 40))))))
    p.two("E4"), p.two("E5")
    expect("the average hides the night shift, and the tool does not", p.world().measure("ME6")["state"] == "satisfied" and "SUBGROUP" in p.rules("ME6"), p.run("compare")[1])
    expect("a practised event is training", "PRACTICE" in p.rules("E7"))
    p.good("deficiency", "D-900", "--what", "The night shift does not see the login alarm", "--level", "severe", "--task", "T3", *ME)
    p.no("the maker does not rate it", "deficiency", "D-900", "--level", "minor", "--reason", "It is only a matter of training", *RAE, says="maker")
    p.no("the owner alone does not lower it", "deficiency", "D-900", "--level", "minor", "--reason", "It is only a matter of training", *ANA, says="functional safety")
    p.good("deficiency", "D-901", "--what", "Alarm text is hard to understand", "--level", "major", "--task", "T3", *LEA)
    p.good("deficiency", "D-901", "--level", "minor", "--reason", "Most people understood it at once", *ANA)
    expect("a lowered one is hidden until the finder agrees", "HIDDEN" in p.rules("D-901"))
    p.no("nobody else agrees for the finder", "deficiency", "D-901", "--agree", *KIM, says="Lea Stern found it")
    p.good("deficiency", "D-901", "--agree", *LEA)
    expect("then it is no finding", "HIDDEN" not in p.rules("D-901"))
    p.good("change", "FIX-1", "--what", "Alarm goes to the phone of the shift", "--affects", "BAS", "--fixes", "D-900", *RAE)
    p.no("a fix does not close it", "deficiency", "D-900", "--closed-by", "E5", "--reason", "The new alarm works well", *DANA, says="before")
    p.good(*p.table("events", dict(id="E8", what="Login alarm on the copy", place="P-LAB", kind="attack", issues="I3"), dict(id="E9", what="Login alarm at night", place="P-RUN", kind="drill", issues="I3")))
    for k in ("same", "accepted"):
        p.prove("P-LAB", k)
    p.event("E8"), p.two("E8")
    expect("a fix that was seen in the lab only is a finding", "LABFIX" in p.rules("D-900"), p.run("compare")[1])
    p.no("the lab does not close it", "deficiency", "D-900", "--closed-by", "E8", "--reason", "The new alarm works well", *DANA, says="lab")
    w = p.world()
    for k in w.proofs_for("E9"):
        p.prove("P-RUN", k)
    p.event("E9", "Lea Stern", "night"), p.two("E9")
    p.no("an AI does not close it", "deficiency", "D-900", "--closed-by", "E9", "--reason", "The new alarm works well", *ME, says="only a person")
    p.good("deficiency", "D-900", "--closed-by", "E9", "--reason", "The shift called after four minutes", *DANA)
    expect("a test in real use closes it", "D-900" not in O.open_lacks(p.world()))


def clean(d):
    p = Plant(d)
    p.month(), p.two("E1"), p.rest()
    expect("all measures hold", all(p.world().measure(m)["state"] == "satisfied" for m in p.world().measures), p.run("measures")[1])
    p.sheet(lambda k: True)
    for b, s in (("C-09", "same"), ("P-004", "closed")):
        p.good("baseline", b, s, "--observed", "Compared with the running controller", "--evidence", p.ev, *MIA)
    p.no("go is not possible before the conclusions", "decision", "go", "--reason", "We want to start on Monday", "--evidence", p.ev, *ANA, "--role", "owner", says="conclude first")
    p.no("somebody else does not answer", "resolve", "I1", "satisfied", "--reason", "It works very well for us", *ANA, says="leads the test")
    p.no("an AI does not answer", "resolve", "I1", "satisfied", "--reason", "It works very well for us", *ME, says="only a person")
    p.answers()
    f = p.run("compare")
    expect("no finding is left", f[0] == 0, f[1])
    p.good("resolve", "I2", "satisfied", "--reason", "It never fails, as the month has shown", *DANA)
    expect("never fails is no result of a month", "ZERO" in p.rules("ME3"))
    p.good("resolve", "I2", "satisfied", "--reason", "860 unit hours without failure show 534 hours", *DANA)
    c, o = p.run("decision", "go", "--reason", "Report and limits were read by both", "--evidence", p.ev, "--next", day(180), *ANA, "--role", "owner")
    expect("the owner alone does not decide about a protection", c == 1 and "functional-safety" in o, o)
    c, o = p.decide()
    expect("both decide", c == 0 and "Decided: go" in o, o)
    p.good("started", day(0), *ANA)
    st = O.own_state(p.world(), {})
    for i, x in st.items():
        if x[0] != "answered":
            p.good("answer", i, "yes", "--observed", "Asked all who took part", "--evidence", p.ev, *DANA)
    c, o = p.run("report", "--out", os.path.join(d, "r"))
    text = open(os.path.join(d, "r", "ote-report.md"), encoding="utf-8").read()
    expect("the report says go, with four conclusions", c == 0 and "**GO. " in text and all(f"| {x} | yes |" in text for x in O.ENDS.values()), o + text[:900])
    rep = json.load(open(os.path.join(d, "r", "ote-report.json"), encoding="utf-8"))
    me6 = next(x for x in rep["measures"] if x["id"] == "ME6")
    expect("requirements stand there by ID and name, the own one first", me6["crosswalk"][0] == {"standard": "Requirement", "requirement": "HOUSE-SEC-07"} and {"standard": "ISA/IEC 62443-3-3", "requirement": "SR 6.2 Continuous monitoring"} in me6["crosswalk"], me6["crosswalk"])
    expect("who, what, when, where, how and why are in it", os.path.exists(os.path.join(d, "r", "ote-attribution.csv")) or any("attribution" in x for x in os.listdir(os.path.join(d, "r"))), os.listdir(os.path.join(d, "r")))
    expect("nothing is left to do, and the record is complete", p.run("todo")[0] == 0 and p.run("audit")[0] == 0, p.run("todo")[1])
    p.good("change", "CH-9", "--what", "New firmware in the controller", "--affects", "COOL", *RAE)
    o = p.run("compare")[1]
    expect("a change after it opens it again", "STALE" in o and p.run("report", "--out", os.path.join(d, "r"))[0] == 1 and p.world().measure("ME3")["n"] == 0, o)
    p.no("an AI does not say that old data still counts", "comparable", "CH-9", "--reason", "Only a display text was changed there", "--evidence", p.ev, *ME, says="only a person")
    p.good("comparable", "CH-9", "--reason", "Only a display text was changed there", "--evidence", p.ev, *DANA)
    expect("whoever leads the test can show that it still counts", p.world().measure("ME3")["n"] == 860)
    o = p.good("phase", "later", "--reason", "First winter with the plant", *DANA)
    expect("a later phase begins without old data", "later-1" in o and p.world().measure("ME3")["n"] == 0 and p.world().kind == "later")
    p.good("pool", "first", "--reason", "Same version, same users, same way of counting", "--evidence", p.ev, *DANA)
    expect("a person can say that older data counts, too", p.world().measure("ME3")["n"] == 860)
    p.file("evidence.txt", "changed")
    expect("changed evidence is seen, and stops decisions", p.run("audit")[0] == 1 and "audit" in p.decide()[1])


def limits(d):
    """Not everything holds, and the plant is used with limits."""
    p = Plant(d)
    p.month(), p.two("E1"), p.rest()
    p.sheet(lambda k: True, skip=("MNT-07",))
    p.good("check", "MNT-07", "deferred", "--observed", "No spare controller is on site yet", "--owner", "Mia Brandt", "--until", day(30), *DANA)
    for b in ("C-09", "P-004"):
        p.good("baseline", b, "same", "--observed", "Compared with the running controller", "--evidence", p.ev, *MIA)
    p.good("limitation", "L1", "--about", "I1", "--severity", "major", "--text", "The grid loss was simulated with a load bank", *DANA)
    for i in ("I1", "I2", "I3", "I4"):
        p.good("resolve", i, "satisfied", "--reason", "Every critical measure holds in real use", *DANA)
    p.no("a major limitation does not allow a plain yes", "conclude", "effective", "yes", "--reason", "Everything worked very well for all of us", *DANA, says="limits at best")
    p.good("conclude", "effective", "limits", "--reason", "A real grid loss was not seen yet", *DANA)
    for c in ("suitable", "survivable", "safe"):
        p.good("conclude", c, "yes", "--reason", "All questions are satisfied and nothing serious is open", *DANA)
    expect("a missing restore is named", "NORESTORE" in p.rules(), p.rules())
    p.no("then go is not possible", "decision", "go", "--reason", "We want to start on Monday", "--evidence", p.ev, *ANA, "--role", "owner", says="limits at best")
    p.no("limits need words and a date", "decision", "limits", "--reason", "We want to start on Monday", "--evidence", p.ev, *ANA, "--role", "owner", says="--limit")
    c, o = p.decide("limits", "--limit", "Rented chiller stays on site until a real grid loss was seen", "--until", day(120))
    expect("go with limits is possible", c == 0, o)
    p.good("statement", "I would have liked to see a second night drill", *LEA)
    p.run("report", "--out", os.path.join(d, "r"))
    text = open(os.path.join(d, "r", "ote-report.md"), encoding="utf-8").read()
    expect("limit and statement stand in the report", "GO WITH LIMITS" in text and "Rented chiller" in text.split("## Conclusions")[0] and "second night drill" in text)
    p.good(*p.table("events", dict(id="E10", what="Leak at the second sensor", place="P-WIN", kind="protection", issues="I4")))
    p.event("E10")
    p.good(*p.table("data", dict(id="F9", measure="ME7", event="E10", on=day(0), value=14)))
    c, o = p.two("E10")
    expect("a protection that was too slow is a severe deficiency at once", "D-" in o and any(x["level"] == "severe" for x in O.open_lacks(p.world()).values()), o)
    expect("and the answer is not true any more", "STALE" in p.rules("I4"), p.rules())
    c, o = p.decide("limits", "--limit", "Rented chiller stays on site until a real grid loss was seen", "--until", day(100))
    expect("nobody can go on with it", c == 1 and "not possible" in o, o)


def others(d):
    p = Plant(d)
    acc = os.path.join(ROOT, "Verification_and_Validation", "acceptance-testing")
    sys.path.insert(0, os.path.join(acc, "scripts"))
    X = lambda *a: P(os.path.join(acc, "scripts", "accept.py"), "--db", os.path.join(d, "a.db"), *a)
    X("init", "--project", "x")
    for k in ("sets", "systems", "requirements", "functions", "cases", "people", "parts"):
        X("load", k, os.path.join(acc, "assets", f"{k}-example.csv"), *ANA)
    r = X("share", "--out", os.path.join(d, "acc"))
    f = os.path.join(d, "acc", "for-operation.csv")
    expect("acceptance writes its baseline", r.returncode == 0 and os.path.exists(f), r.stdout + r.stderr)
    p.good("collect", "--operation", f, *ME)
    p.good("collect", "--criteria", p.file("crit.csv", "id,text,kind,priority\nQ-1,The report is right after each month,quality,high\nURS-014,Known already,quality,high\n"), "--out", os.path.join(d, "crit"), *ME)
    rows = list(csv.DictReader(open(os.path.join(d, "crit", "measures-to-write.csv"), encoding="utf-8-sig")))
    expect("criteria of quality assurance come in as drafts, without those that are known", [x["source"] for x in rows] == ["Q-1"], rows)
    p.month(), p.two("E1"), p.rest()
    p.good(*p.table("failures", dict(id="F1", system="COOL", event="E1", on=at(-40), what="Both chillers stopped", kind="software", effect="mission", task="T2", noticed_by="shift", hours=2)))
    p.good("baseline", "C-09", "differs", "--observed", "Fingerprint 77cd runs in the controller", "--evidence", p.ev, *MIA)
    p.good(*p.table("events", dict(id="E11", what="Twice the normal message load", place="P-LAB", kind="load", issues="I1"), dict(id="E12", what="Stolen account at the copy", place="P-LAB", kind="attack", issues="I3")))
    out = os.path.join(d, "share")
    p.good("share", "--out", out)
    rd = lambda n: list(csv.DictReader(open(os.path.join(out, n), encoding="utf-8-sig")))
    expect("each measure gives quality assurance a result", len(rd("results-for-quality-assurance.csv")) == 7 and any(x["id"] == "URS-014" and x["result"] == "pass" for x in rd("results-for-quality-assurance.csv")))
    expect("cases for dynamic and intrusive testing stay separate", [x["id"] for x in rd("cases-for-dynamic-testing.csv")] == ["E11"] and [x["id"] for x in rd("cases-for-intrusive-testing.csv")] == ["E12"])
    expect("62443 gets drills and drift", any("77cd" in x["seen"] for x in rd("results-for-iec-62443.csv")) and any(x["about"] == "P-LAB" for x in rd("results-for-iec-62443.csv")))
    expect("acceptance hears what did not hold", any(x["state"] == "differs" for x in rd("results-for-acceptance.csv")))
    ver, cap, trk = (os.path.join(ROOT, *x) for x in (("Verification_and_Validation", "independent-verification", "scripts", "verify.py"), ("Quality_and_Improvement", "corrective-action", "scripts", "capa.py"), ("Workflow_and_Traceability", "poam-and-traceability", "scripts", "tracker.py")))
    P(ver, "--db", os.path.join(d, "v.db"), "init", "--project", "x")
    r = P(ver, "--db", os.path.join(d, "v.db"), "collect", "--work", os.path.join(out, "work-for-verification.csv"), *ME)
    expect("verification reads the calculations", r.returncode == 0, r.stdout + r.stderr)
    P(cap, "--db", os.path.join(d, "c.db"), "init", "--project", "x")
    r = P(cap, "--db", os.path.join(d, "c.db"), "open", "--events", os.path.join(out, "cases-for-corrective-action.csv"), *ME)
    r = r if r.returncode == 0 else P(cap, "--db", os.path.join(d, "c.db"), "open", os.path.join(out, "cases-for-corrective-action.csv"), *ME)
    expect("corrective action opens the cases", r.returncode == 0, r.stdout + r.stderr)
    db = os.path.join(d, "poam.db")
    P(trk, "--db", db, "init", "--project", "x")
    o = p.good("push", "--poam", db, *ME)
    r = p.run("push", "--poam", db, *ME)[1]
    expect("findings and deficiencies are on the POA&M once, also after a second push", "C-09" in o and o.count("\n") == r.count("\n") and sqlite3.connect(db).execute("SELECT COUNT(*) FROM items").fetchone()[0] == len(o.splitlines()), o + r)
    o = p.good("next", "--handoffs", os.path.join(d, "h"))
    expect("next names skills and people", all(x in o for x in ("corrective-action:root-cause", "quality-control:change", "verification:independent", "dynamic-testing:input-output", "intrusive-testing:v-and-v", "engineering-check:plc-logic", "requirement-testing:iec-62443")), o)


def ai(d):
    p = Plant(d)
    p.no("an AI says who it is and why", "begin", "E1", "--users", "Kim Novak", "--shift", "day", "--by", "Bot", "--agent", says="")
    for a in (("phase", "later", "--reason", "It is time for it"), ("pool", "first", "--reason", "Same version, same users, same way of counting", "--evidence", p.ev), ("conclude", "safe", "yes", "--reason", "All questions are satisfied and nothing is open"),
              ("decision", "go", "--reason", "Everything is good and complete", "--evidence", p.ev, "--role", "owner"), ("back", "E1", "--observed", "Compared, all as before", "--evidence", p.ev), ("allow", "E3", "--limits", "Stop at 30 degrees", "--stop", "Red", "--back", "Start train 1 again", "--reason", "It is the only way", "--until", day(3), "--role", "owner"),
              ("decide", "E3", "COVER", "--reason", "The weather is cold for days", "--evidence", p.ev, "--until", day(2), "--role", "owner"), ("agree", "OTE-01"), ("confirm", "EFF-01"), ("started", day(0))):
        p.no(f"an AI does not use {a[0]}", *a, *ME, says="only a person")
    k = next(k for k in O.CHECKS if p.world().check_state(k)[0] == "open" and p.world().wanted(k))
    p.good("check", k, "pass", "--observed", "Read it in the export of the historian", "--evidence", p.ev, *ME)
    expect("what an AI checked is prepared", p.world().check_state(k)[0] == "prepared")
    p.good("confirm", k, *DANA)
    expect("until a person confirms it", p.world().check_state(k)[0] == "pass")
    p.good("answer", "OTE-01", "yes", "--observed", "Compared mission and requirements line by line", "--evidence", p.ev, *ME)
    expect("the same holds for answers", O.own_state(p.world(), p.world().v.all("answer"))["OTE-01"][0] == "prepared")
    p.good("agree", "OTE-01", *DANA)
    p.no("works is no observation", "check", k, "pass", "--observed", "It works as expected", "--evidence", p.ev, *DANA, says="not only")
    c = sqlite3.connect(p.db)
    c.execute("UPDATE docs SET data=replace(data, '2.1', '2.2') WHERE kind='place'"), c.commit(), c.close()
    expect("a changed record is seen", p.run("audit")[0] == 1)


def every_rule(d):
    """Rules that need time to pass, or a mistake that the commands would refuse. The world is changed in memory."""
    p = Plant(d)
    p.month(), p.two("E1"), p.rest()

    def see(rule, about, what, **k):
        w = p.world()
        for path, x in k.items():
            t = w
            *way, last = path.split("__")
            for y in way:
                y = y.replace("_", "-") if isinstance(t, dict) and y not in t else y
                t = t[y] if isinstance(t, dict) else getattr(t, y)
            t.__setitem__(last, x) if isinstance(t, dict) else setattr(t, last, x)
        got = [x for x in O.findings(w) if x["rule"] == rule and about in (None, x["about"])]
        expect(f"{rule}: {what}", got, sorted({(x["rule"], x["about"]) for x in O.findings(w)}))
    ch = lambda **k: dict(dict(what="New loop settings", affects=["COOL"], for_test=False, fixes="", during=[], by="Rae Kim", on=day(0), step=10 ** 9), **k)
    end_ = lambda a: dict(answer=a, reason="All was seen", by="Dana Lee", on=day(0), step=1)
    lack = dict(source="x", what="Alarm text is unclear", first="major", level="major", task="T3", issue="", found_by="Lea Stern", owner="", until="", interim="", phase="first", on=day(-9), step=1)
    go = dict(answer="limits", signed={}, limit="x", until=day(-1), next=day(-1), on=day(-9), step=1)
    see("TUNED", "CH", "the maker tunes while it runs", changes={"CH": ch(during=["E1"])})
    see("UNDONE", "CH", "changed only for the test", changes={"CH": ch(for_test=True)})
    see("PLACE", "E3", "the place is changed while a failure test runs", changes={"CH": ch(during=["E3"], affects=["P-BACK"])}, runs__E3__ended=None)
    see("LATEBACK", "E6", "it still runs after the last point to turn back", runs__E6__ended=None, places__P_WIN__turn_back=at(-1))
    see("LATEBACK", "E6", "it ended after the window", places__P_WIN__until=at(-1))
    see("COVER", "E3", "nobody covers while the reserve is tested", runs__E3__ended=None, proofs={})
    see("NOTBACK", "E2", "nobody looked whether production is as before", runs__E2__result="done", runs__E2={k: x for k, x in p.world().runs["E2"].items() if k != "back"})
    see("NOTSEEN", "I1", "a condition of the plan never came", issues__I1__conditions={"season": ["summer", "winter"]})
    see("SHIFT", "users", "a shift was never there", runs__E1__shift="day", runs__E5__shift="day")
    see("PAPER", "safe", "safety stands on papers only", events__E6__issues=["I1"])
    see("NOMEASURE", "T4", "a critical task without a measure", measures={k: x for k, x in p.world().measures.items() if k != "ME7"})
    see("GREW", "M1", "the mission grew after results", missions__M1__moved=[{"on": day(0), "by": "x", "was": {"what": "y"}}])
    see("MOVED", "mission", "a failure definition was changed after results", definitions__mission__moved=[{"on": day(0), "by": "x", "was": {"text": "y"}}])
    see("TOOSHORT", "ME3", "a claim without enough hours", measures__ME3__min=2000)
    see("CLAIM", "ME3", "the brochure says more than real use", measures__ME3__min=2000)
    for k, r in (("border", "BORDER"), ("cover", "COVERPAPER"), ("same", "ONPAPER")):
        w = p.world()
        w.proofs[f"P-BACK|{k}"] = {"way": "paper", "on": day(0), "until": "", "step": 1}
        if k == "border":
            w.events["E3"]["kind"] = "attack"
        expect(f"{r}: read from a drawing", r in {x["rule"] for x in O.findings(w)})
    see("NOLOAD", "P-BACK", "the backup did not carry the real load", proofs={}, concluded={"first|suitable": end_("yes")})
    see("ALARMSOFF", "B", "alarms were off", bypasses={"B": {"system": "COOL", "kind": "alarm-off", "from": at(-9), "until": "", "reason": "", "approved_by": "", "meanwhile": ""}})
    see("DRIFT", "x|C-09", "another version than accepted", baseline={"x|C-09": {"what": "x", "about": "C-09", "text": "Fingerprint 41ab", "owner": "", "until": "", "seen": {"state": "differs", "observed": "77cd"}}})
    see("EXPIRED", "x|P-004", "a limit of the acceptance is over", baseline={"x|P-004": {"what": "x", "about": "P-004", "text": "By hand", "owner": "", "until": day(-1)}})
    see("OVERDUE", "D", "a deficiency is late", lacks={"D": dict(lack, until=day(-1), owner="x")})
    see("NOFOLLOW", "D", "used without owner and date", lacks={"D": lack}, chosen={"first": go})
    see("NOTPASSED", "first", "nobody passed it on", lacks={"D": lack}, chosen={"first": go})
    see("OVERDUE", "first", "the follow-on test is late", chosen={"first": go})
    see("EXPIRED", "first", "the decision is over", chosen={"first": go})
    see("NOFOLLOW", "first", "no follow-on test", chosen={"first": dict(go, next="")})
    see("LIMITS", "effective", "yes, although a major limitation is there", resolved={"first|I1": dict(end_("satisfied"))}, limits={"L": {"about": "I1", "severity": "major", "text": "x", "phase": "first"}}, concluded={"first|effective": end_("yes")})
    see("UNTESTED", "first", "concluded with open checks", concluded={"first|effective": end_("yes")})
    see("STALE", "first", "changed after the conclusion", concluded={"first|effective": end_("yes")}, changes={"CH": ch()})
    p.no("an AI does not say that use began", "started", day(-3), *ME, says="only a person")
    p.good("started", day(-3), *ANA)
    expect("INUSE: used before a decision", "INUSE" in p.rules("plant"))
    import re
    src, me = open(TOOL, encoding="utf-8").read(), open(__file__, encoding="utf-8").read()
    lost = [r for r in set(re.findall(r'\bf\("([A-Z]+)"', src)) | set(O.ALWAYS) if f'"{r}"' not in me]
    expect("every rule of the tool has a check here", not lost, lost)


def main():
    for t in (library, numbers, plan, places, cheating, lines, groups, clean, limits, others, ai, every_rule):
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
