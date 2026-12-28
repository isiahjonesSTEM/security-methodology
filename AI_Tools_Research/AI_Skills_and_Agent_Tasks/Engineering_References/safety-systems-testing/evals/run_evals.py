#!/usr/bin/env python3
"""Checks of the safety systems testing skill. Every plant, person, product and number here is invented. No internet is used, and nothing is connected.

  python3 run_evals.py
"""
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
SKILL = os.path.join(HERE, "..")
ROOT = os.path.join(SKILL, "..", "..")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import safety as T     # noqa: E402

Z, D, done, failed = T.Z, tempfile.mkdtemp(), 0, []
AI = ("--by", "Reader bot", "--agent", "--model", "Model A 1", "--session", "s1", "--why", "It is my part of the plan")
KIM, DANA = ("--by", "Kim Ro"), ("--by", "Dana Lee")
FS = ("--by", "Sam Reed", "--role", "functional-safety")
at = lambda n: os.path.join(D, n)
asset = lambda n: os.path.join(SKILL, "assets", n)
day = lambda n: (dt.date.today() + dt.timedelta(days=n)).isoformat()


def check(name, good, more=""):
    global done
    done += 1
    if not good:
        failed.append(name)
        print(f"FAIL {name}  {str(more)[:1500]}")


def run(path, *x):
    p = subprocess.run([sys.executable, path, *map(str, x)], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def put(name, text):
    with open(at(name), "w", encoding="utf-8") as fh:
        fh.write(text)
    return at(name)


def rows(path):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def table(name, base, *changes, keep=True):
    """A template with changed rows: each change is (id, {column: value})."""
    got = rows(asset(base))
    out = list(got) if keep else []
    for i, new in changes:
        old = next((r for r in got if r.get("id", r.get("name")) == i), got[0])
        out = [r for r in out if r.get("id", r.get("name")) != i] + [dict(old, **{"id" if "id" in old else "name": i}, **new)]
    with open(at(name), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, list(got[0]))
        w.writeheader()
        w.writerows(out)
    return at(name)


TOOL = os.path.join(SKILL, "scripts", "safety.py")


class P:
    """One project of its own."""
    n = 0

    def __init__(self, functions=None, parts=None, limits=None, state=None):
        P.n += 1
        self.db = at(f"s{P.n}.db")
        self("init", "--project", "Demo", "--areas", "process")
        self.load(parts=parts or asset("parts-template.csv"), functions=functions or table(f"f{P.n}.csv", "functions-template.csv", ("SF-1", {"last_test": day(-200)})), **({} if limits is False else {"limits": limits or asset("limits-template.csv")}), state=state or asset("state-template.csv"))

    def load(self, **k):
        for kind, f in k.items():
            c, o = self("load", kind, f, *KIM)
            if c:
                check(f"loads {kind}", False, o)

    def __call__(self, *a):
        return run(TOOL, "--db", self.db, *a)

    def found(self, id_, word="", always=False):
        c, o = self("check")
        return any(f" {id_}: " in x and word in x and not x.startswith("QUESTION") and (not always or x.startswith("ALWAYS")) for x in o.splitlines())

    def asked(self, id_, word=""):
        return any(x.startswith("QUESTION") and f" {id_}: " in x and word in x for x in self("check")[1].splitlines())

    def state(self, about, id_):
        v = T.Q.Record(self.db)
        return T.View(v).state(about, T.LIB[id_])


# ---------- 1. the library
B = T.BOOK
check("the library is as deep as planned", len(T.LIB) >= 270 and len(T.GROUPS) >= 35, (len(T.LIB), len(T.GROUPS)))
check("each check says what must never be so, how it is tried, and what prevents it", all(c["never"] and c["how"] and c["prevent"] and set(c["way"]) <= set("SFBP") and c["way"] for c in T.LIB.values()))
check("numbers are unique, and belong to a group", all(i.split("-")[0] in T.GROUPS for i in T.LIB) and len({c["never"] for c in T.LIB.values()}) == len(T.LIB))
check("each group names design rules, areas and sources that exist", all(set(g["rules"]) <= set(T.N.RULES) and set(g["areas"]) <= set(T.AREAS) and all(T.source(s) for s in g["sources"]) for g in T.GROUPS.values()))
check("each requirement has an ID and a name", all(len(T.source(s)[1].split()) >= 3 for c in T.LIB.values() for s in c["sources"] + T.GROUPS[c["group"]]["sources"] if not s.startswith(("T0", "T1", "V", "P-"))))
check("every area has checks of its own, or is covered by the general ones", all(any(T.in_area(c, a) for c in T.LIB.values() if T.GROUPS[c["group"]]["areas"]) for a in T.AREAS), [a for a in T.AREAS if not any(T.in_area(c, a) for c in T.LIB.values() if T.GROUPS[c["group"]]["areas"])])
check("there are eleven things that are always a finding", len(T.ALWAYS) == 11 and all(a["check"] in T.LIB for a in T.ALWAYS.values()))
text = json.dumps(B)
check("building automation and burner management are written out", not re.search(r"\bBMS\b", text) and not re.search(r"\bBMS\b", open(os.path.join(SKILL, "SKILL.md"), encoding="utf-8").read()))
c, o = run(TOOL, "library", "BYP-03")
check("a check shows its requirement with ID and official name", c == 0 and "IEC 61511-1:2016 clause 11 SIS design and engineering" in o and "T0880 Loss of Safety" in o, o)
check("the PLC skill's conditions stay there, so both have one state", not any(i in T.LIB for i in T.N.LIB) and len(T.N.LIB) >= 118)
c, o = run(TOOL, "makers", "honeywell")
check("a maker is found", "Safety Manager" in o)
c, o = run(TOOL, "makers", "Nobody Knows Ltd")
check("a maker that is not listed is unknown, and not without safety products", "does not mean that it has no safety products" in o and "ask the person" in o, o)
listed = " ".join(json.load(open(asset("makers.json"), encoding="utf-8"))["makers"][i]["maker"] for i in range(len(json.load(open(asset("makers.json"), encoding="utf-8"))["makers"])))
check("the makers of the other skills are here", all(x in listed for x in ("Rockwell", "Siemens", "Honeywell", "Emerson", "Schneider", "ABB", "Yokogawa", "Beckhoff", "WAGO", "Phoenix", "Omron", "Mitsubishi", "Yaskawa", "Panasonic", "Delta", "Hitachi", "Inovance", "Unitronics", "AutomationDirect", "SEL", "Woodward", "FANUC")), listed)

# ---------- 2. numbers
close = lambda a, b, by=0.02: abs(a - b) <= by * max(abs(a), abs(b))
x = 1e-7 * 8760
for m, n, want in ((1, 1, x / 2), (1, 2, x * x / 3), (2, 2, x), (2, 3, x * x), (1, 3, x ** 3 / 4)):
    a, b = Z.stage(m, n, 1e-7, 0, 8760)
    check(f"{m}oo{n} by hand, by the equation and over time", close(a, want) and close(b, want, .03), (a, b, want))
a, b = Z.stage(1, 2, 1e-6, 0.1, 8760)
check("common cause sets the floor of a vote", a > 0.1 * 1e-6 * 8760 / 2 and close(a, b, .03), (a, b))
check("what the test does not see grows until the end of life", Z.stage(1, 1, 1e-7, 0, 8760, coverage=.5, life_h=175200)[0] > 5 * Z.stage(1, 1, 1e-7, 0, 8760)[0])
check("a longer test interval is never better", all(Z.stage(m, n, 1e-6, .05, t)[0] < Z.stage(m, n, 1e-6, .05, 2 * t)[0] for m, n in ((1, 1), (1, 2), (2, 3)) for t in (730, 8760)))
rnd = random.Random(1)


def trial(m, n, rate, hours, times=60000):
    """A third way: throw the dice."""
    lost = 0
    for _ in range(times):
        t = rnd.uniform(0, hours)
        lost += sum(rnd.expovariate(rate) < t for _ in range(n)) > n - m
    return lost / times


for m, n in ((1, 1), (1, 2), (2, 3)):
    a, b = Z.stage(m, n, 2e-5, 0, 8760)
    d = trial(m, n, 2e-5, 8760)
    check(f"{m}oo{n}: thrown dice agree with the way over time", close(b, d, .12), (a, b, d))
check("bands for demand, for hours and for PL", Z.band("SIL", 5e-3, "low") == 2 and Z.band("SIL", 5e-7, "high") == 2 and Z.band("PL", 5e-7, "high") == "d" and Z.band("SIL", .2, "low") is None and Z.band("SIL", 1e-9, "low") == 4 and Z.band("PL", 2e-6, "high") == "c")
check("the border of a band belongs to the lower level", Z.band("SIL", 1e-2, "low") == 1 and Z.band("SIL", 1e-3, "low") == 2)
check("fault tolerance follows the table", [Z.tolerance(k, "low") for k in (1, 2, 3, 4)] == [0, 0, 1, 2] and Z.tolerance(2, "high") == 1)
for bad in ("3oo2", "0oo3", "2 of 3", "oo", ""):
    try:
        Z.vote(bad)
        check(f"vote {bad!r} is refused", False)
    except Z.Wrong:
        check(f"vote {bad!r} is refused", True)
e = T.X.Reader(Z.expression(["A", "B", "C"], 2), True).expr()
w = T.X.Watch("v", {"v": Z.expression(["A", "B", "C"], 2)})
check("a vote as text is right in all eight combinations", all(bool(w.raw(e, {"A": a, "B": b, "C": c})) == (a + b + c >= 2) for a in (0, 1) for b in (0, 1) for c in (0, 1)))

# ---------- 3. what the tables show
p = P()
c, o = p("check")
check("a function that is complete has no problem", c == 0 and "0 problems, 0 questions" in o, o)
c, o = p("numbers")
check("the response time is added, and the calculation is shown by two ways", "= 2.7 s. Allowed: 4 s" in o and "Band: SIL 2" in o and "no proof of an integrity level" in o, o)
F = lambda **k: P(functions=table(f"x{P.n}.csv", "functions-template.csv", ("SF-1", dict({"last_test": day(-200)}, **k))))
G = lambda i, **k: P(parts=table(f"y{P.n}.csv", "parts-template.csv", (i, k)))
L = lambda **k: P(limits=table(f"z{P.n}.csv", "limits-template.csv", ("PT-HH", k)))


def S(*new, drop=()):
    got = [r for r in rows(asset("state-template.csv")) if r["name"] not in drop] + [dict({"since": "", "until": "", "by": "", "note": ""}, **r) for r in new]
    with open(at(f"w{P.n}.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, ["name", "value", "about", "since", "until", "by", "note"])
        w.writeheader()
        w.writerows(got)
    return P(state=at(f"w{P.n}.csv"))


check("no requirement is always a finding", F(requirement="").found("REQ-01", always=True))
check("a safe state that is not described", F(safe_state="off").found("REQ-02"))
check("no target", F(target="").found("REQ-05", "target"))
check("who wrote it also built it: a question", F(requirement_by="Northside Controls").asked("REQ-01"))
check("the same channel twice", F(demand="PT1 >= 90; PT1 >= 90; PT3 >= 90").found("VOT-05", "twice"))
check("two channels that ask one signal", F(demand="PT1 >= 90; PT1 > 89; PT3 >= 90").found("VOT-05", "same signal"))
check("the sum of the times is too long", F(response_max_s="2").found("TIM-01", "2.7 s"))
check("the requirement is slower than the process", F(response_max_s="20").found("TIM-02"))
check("more than half of the process safety time is a question", F(response_max_s="8").asked("TIM-02", "80%"))
check("a missing time is asked for", G("XV-1", time_s="").asked("TIM-01", "XV-1"))
check("a late proof test is always a finding", F(last_test=day(-500)).found("PTT-01", "was due", always=True))
check("no proof test is always a finding", F(last_test="").found("PTT-01", always=True))
check("a proof test of the logic only is always a finding", F(test_scope="logic").found("PTT-02", always=True))
check("a bypass without a time limit", F(bypass_max_s="").found("BYP-01", "time limit"))
check("a bypass without an alarm", F(bypass_alarm="").found("BYP-01", "alarm"))
check("a calculation that does not reach the target", F(target="SIL 3").found("NUM-02", "SIL 2"))
check("too few channels for the level is a question", G("LS-1", vote="1oo1", lambda_du="1e-9").asked("NUM-04") is False and F(target="SIL 3").asked("NUM-04"))
check("a vote without common cause", G("PT-1", beta="").found("NUM-05"))
check("a part that is older than its life", G("PT-1", installed="2001-01-01").found("NUM-07"))
check("channels that share a supply", G("PT-2", needs="tap B; supply A").found("INP-07", "supply A"))
check("a valve that also serves control is a question", G("XV-1", also_control="yes").asked("OUT-09"))
check("a standard controller in a safety function", G("LS-1", safety_rated="no").found("VAR-01", "standard product"))
check("unknown is a question, not a pass", G("LS-1", safety_rated="").asked("VAR-01"))
check("another order number than approved", G("LS-1", order_no="L200").found("VAR-01", "is approved"))
check("another firmware than on the certificate", G("LS-1", firmware="4.1").found("SIG-04"))
check("no support any more: what helps now, and who decides", G("LS-1", support_until="2020-01-01").found("OLD-01", "who decides"))
check("a transmitter that can be changed", G("PT-1", settings_locked="no").found("INP-09"))
check("another set value runs than approved", L(running="95").found("TRP-03", "95 runs"))
check("a pre-alarm that comes too late", L(pre_alarm="92").found("TRP-09"))
check("a trip beyond the process limit", L(running="101", approved="101").found("TRP-05"))
check("a limit without unit", L(unit="").found("REQ-03", "unit"))
check("another signature runs", S({"name": "signature_running", "value": "FFFF"}, drop=("signature_running",)).found("SIG-01", always=True))
check("no running signature is always a finding", S(drop=("signature_running",)).found("SIG-01", "not known", always=True))
check("a key that allows changes", S({"name": "key", "value": "remote program"}, drop=("key",)).found("ACC-02", always=True))
check("changes over the network", S({"name": "changes_from_network", "value": "yes"}, drop=("changes_from_network",)).found("ACC-01", always=True))
check("a border that is managed from the office", S({"name": "border_managed_from", "value": "office network"}, drop=("border_managed_from",)).found("SEP-05", always=True))
check("an AI that can write", S({"name": "writer", "about": "AI agent of the screen", "value": "Byp_PT"}).found("AIR-01", always=True))
check("a control system that can write", S({"name": "writer", "about": "Control system", "value": "limit of PT-HH"}).found("SEP-03", always=True))
check("a force in operation", S({"name": "force", "about": "PT1", "value": "0"}).found("BYP-06", "without by, since, until", always=True))
check("a bypass whose time is over", S({"name": "bypass", "about": "Byp_PT", "value": "active", "by": "Lee", "since": day(-3), "until": day(-1)}).found("BYP-01", "ended", always=True))
q = S({"name": "bypass", "about": "Byp_PT", "value": "active", "by": "Lee", "since": day(0), "until": day(0)})
check("a bypass with name, time and end is a finding, and not one of the eleven", q.found("BYP-01") and not q.found("BYP-01", always=True))
check("a standard signal that can release", S({"name": "standard_signal", "about": "HMI_Reset", "value": "release"}).found("SEP-01", always=True))
check("a standard signal that nobody described is a question", S({"name": "standard_signal", "about": "HMI_Reset", "value": "?"}).asked("SEP-01"))
check("a simulated sensor", S({"name": "simulated", "about": "PT1", "value": "yes"}).found("INP-06"))
q = S({"name": "force", "about": "PT1", "value": "0"})
q.load(state=asset("state-template.csv"))
check("a force that is gone is gone", not q.found("BYP-06"))

# ---------- 4. what is refused
p = P()
no = lambda name, says, *a: check(name, (lambda r: r[0] == 1 and says in r[1])(p(*a)), p(*a)[1])
no("a vote that does not fit its channels", "needs 4 channels", "load", "functions", table("n1.csv", "functions-template.csv", ("SF-9", {"vote": "2oo4"})), *KIM)
no("channels without a vote", "no vote", "load", "functions", table("n2.csv", "functions-template.csv", ("SF-9", {"vote": ""})), *KIM)
no("an area that does not exist", "area is one of", "load", "functions", table("n3.csv", "functions-template.csv", ("SF-9", {"area": "kitchen"})), *KIM)
no("a number that is none", "is a number", "load", "functions", table("n4.csv", "functions-template.csv", ("SF-9", {"response_max_s": "fast"})), *KIM)
no("a negative time", "cannot be", "load", "functions", table("n5.csv", "functions-template.csv", ("SF-9", {"response_max_s": "-1"})), *KIM)
no("a state that nobody knows", "knows", "load", "state", put("n6.csv", "name,value\nmood,good\n"), *KIM)
no("an AI does not approve", "only the functional safety person", "approve", *AI)
no("another person does not approve", "--role functional-safety", "approve", *DANA)
c, o = p("answer", "REQ-02", "ok", "--for", "SF-1", "--observed", "Read it against the hazard analysis page 4", "--evidence", asset("limits-template.csv"), *AI)
check("an AI does not answer for a person", c == 1 and "a person shows this" in o, o)
no("nobody answers what the logic decides", "the logic decides", "answer", "TRP-01", "ok", "--for", "SF-1", "--observed", "Looks good to me and to others", "--evidence", asset("limits-template.csv"), *DANA)
no("nobody answers what a test decides", "only a test", "answer", "OUT-01", "ok", "--for", "SF-1", "--observed", "The valve always moved in the past", "--evidence", asset("limits-template.csv"), *DANA)
no("who built it does not check it", "Somebody else", "answer", "REQ-02", "ok", "--for", "SF-1", "--observed", "Read it against the hazard analysis page 4", "--evidence", asset("limits-template.csv"), "--by", "Northside Controls")
no("an empty word is no observation", "say in --observed", "answer", "REQ-02", "ok", "--for", "SF-1", "--observed", "ok", "--evidence", asset("limits-template.csv"), *DANA)
no("running production is never tested", "never tested", "test", "SF-1-TIME", "pass", "--observed", "Closed in 2.1 s, three times", "--evidence", asset("limits-template.csv"), "--where", "production", "--order", "O-1", *DANA)
no("an AI needs the signed order", "signed", "test", "SF-1-TIME", "pass", "--observed", "Closed in 2.1 s, three times", "--evidence", asset("limits-template.csv"), "--where", "test: lab bench", *AI)
c, o = run(TOOL, "--db", p.db, "load", "state", asset("state-template.csv"), "--by", "Bot", "--agent", "--model", "M", "--session", "s")
check("an AI without a reason is refused", c == 1 and "--why" in o, o)

# ---------- 5. the search
p = P()
c, o = p("prove", asset("example-overpressure.st"), *AI)
for i in ("TRP-01", "LAT-02", "LAT-03", "LAT-04", "STA-01", "VOT-04", "BYP-01"):
    check(f"the mistake behind {i} is found, with a way", f"SF-1 {i}: HAPPENS" in o, o)
check("what is right is not reported", "BYP-05: no way in logic" in o and "LAT-01: no way in logic" in o, o)
check("the ways are written step by step", "at the start:" in o and c == 1)
check("a demand that does nothing is one of the eleven", p.state("SF-1", "TRP-01")[2] == "DEMAND" and p.state("SF-1", "LAT-03")[2] == "HOLD")
way = re.search(r"SF-1 TRP-01: HAPPENS.*?\n.*?\n((?:      \d+\..*\n)+)", o)[1]
m = T.X.Machine(open(asset("example-overpressure.st")).read())
for line in way.splitlines():       # the way is played through in the logic, by itself
    m.scan({k: (v_ == "TRUE" if v_ in ("TRUE", "FALSE") else float(v_)) for k, v_ in re.findall(r"(\w+) = ([-\w.]+)", line)}, 0)
votes = sum(m.mem[f"PT{k}"] >= 90 or m.mem[f"PT{k}_BAD"] for k in (1, 2, 3))
check("the way holds when it is played through", votes >= 2 and (m.mem["FEED_VALVE"] or m.mem["PUMP"]) and not m.mem["BYP_PT"], m.mem)
c, o = p("prove", asset("example-overpressure-corrected.st"), "--seconds", "400", *AI)
check("the corrected logic has no way to any of them", c == 0 and "HAPPENS" not in o and "not seen" not in o and o.count("no way in logic") >= 9, o)
check("and the problems are gone, as far as the logic goes", p.state("SF-1", "TRP-01")[0] == "searched" and p.state("SF-1", "BYP-01")[0] == "stand by", (p.state("SF-1", "TRP-01"), p.state("SF-1", "BYP-01")))
c, o = p("prove", put("typo.st", open(asset("example-overpressure-corrected.st")).read().replace("PT1", "PX1")), *AI)
check("a name that is not there is said, and nothing passes", "not in this logic: PT1" in o and "TRP-01: no way" not in o, o)
c, o = p("prove", put("odd.st", "PROGRAM A\nVAR_INPUT X : BOOL; END_VAR\nVAR_OUTPUT Y : BOOL; END_VAR\nMAKER_BLOCK(X, Y);\nEND_PROGRAM"), *AI)
check("a block that nobody knows is refused, not guessed", c == 1 and ("does not know" in o or "Refused" in o), o)

# fewer values lose nothing: both searches agree on random logic
agree = True
for k in range(12):
    r = random.Random(k)
    lims = [r.randint(1, 9) for _ in range(3)]
    ops = [r.choice((">=", ">", "<", "<=")) for _ in range(3)]
    st = f"PROGRAM R\nVAR_INPUT A, B : INT; S : BOOL; END_VAR\nVAR_OUTPUT Q : BOOL; END_VAR\nVAR M : BOOL; END_VAR\nIF A {ops[0]} {lims[0]} AND B {ops[1]} {lims[1]} THEN M := TRUE; END_IF;\nIF S AND A {ops[2]} {lims[2]} THEN M := FALSE; END_IF;\nQ := {'NOT ' if r.random() < .5 else ''}M;\nEND_PROGRAM"
    names = {"d": f"A {ops[0]} {lims[0]} AND B {ops[1]} {lims[1]}", "q": "Q"}
    mm = T.X.Machine(st)
    few = T.few_values(mm, [e for x in T.X.Watch("d AND q", names).names.values() for e in x])
    allv = {"A": list(range(0, 11)), "B": list(range(0, 11))}
    for text_ in ("d AND q", "RISE(q) AND d", "d AND NOT q"):
        a = T.X.explore(st, [T.Condition(text_, names)], given=few)
        b = T.X.explore(st, [T.X.Watch(text_, names)], given=allv)
        if bool(a["found"]) != bool(b["found"]) or not (a["whole"] or a["found"]):
            agree = False
            print("differs", k, text_, few)
check("one value for each outcome finds the same as all values", agree)

# a chart
c, o = p("chart", asset("chart-template.csv"), asset("example-overpressure-corrected.st"), "--seconds", "400", *AI)
check("a chart that fits the logic holds in each cell", c == 0 and "6 cells, 0 do not hold, 0 are only in the logic, 0 could not" in o, o)
q = P()
c, o = q("chart", asset("chart-template.csv"), asset("example-overpressure.st"), *AI)
check("a chart that does not fit names the cells", c == 1 and "DOES NOT HOLD" in o and q.state("SF-1", "REQ-04")[0] == "problem", o)
c, o = q("chart", put("less.csv", "cause,NOT Feed_Valve,NOT Pump\nPT1 >= 90 AND PT2 >= 90,X,\n"), asset("example-overpressure-corrected.st"), "--seconds", "60", *AI)
check("an effect that is only in the logic is a question", "QUESTION" in o and "NOT Pump" in o, o)

# Rockwell
q = P(functions=table("gate.csv", "functions-template.csv", ("SF-2", {"what": "Open gate stops the motor", "area": "machine", "hazard": "Moving parts behind the gate", "target": "PL d", "mode": "high", "demand": "NOT Gate_A; NOT Gate_B", "bad": "", "bad_counts": "", "vote": "1oo2", "outputs": "NOT Motor_OK", "trip": "Gate_Trip", "reset": "S_HMI_Reset", "bypass": "", "bypass_alarm": "", "bypass_max_s": "", "last_test": day(-10), "parts": "LS-1"}), keep=False), limits=False)
sample = os.path.join(HERE, "safety-sample.L5X")
c, o = q("facts", sample, *AI)
check("lock, signature, inhibited modules and standard tags come out of an export", "16#1a2b_3c4d" in o and "locked: NO" in o and "Guard_IO_2" in o and "standard tag HMI_Reset enters as S_HMI_Reset, used in Safety_Main" in o and "Old_Tag enters as S_Unused, not used" in o, o)
check("they become findings and questions", q.found("ACC-04") and q.asked("SEP-01", "HMI_Reset") and q.state("UNIT", "DIA-03")[0] == "problem")
c, o = q("prove", sample, "--program", "Safety_Main", *AI)
check("the ladder of a safety program is searched", "SF-2 LAT-02: HAPPENS" in o and "SF-2 TRP-01: HAPPENS" in o, o)
fixed = put("fixed.L5X", open(sample).read().replace("XIC(S_HMI_Reset)OTU", "XIC(Gate_A)XIC(Gate_B)XIC(S_HMI_Reset)OTU"))
c, o = q("compare", sample, fixed, "--program", "Safety_Main", "--by", "Kim Ro", "--why", "Reset only without a demand")
check("a compare shows the line, the function and the tests to repeat", c == 1 and "+ XIC(Gate_A)" in o and "touches SF-2" in o and "Repeat" in o, o)
c, o = q("prove", fixed, "--program", "Safety_Main", *AI)
check("after the correction, the demand wins", "SF-2 TRP-01: no way in logic" in o and "SF-2 LAT-02: no way in logic" in o, o)
check("the same file has no difference", q("compare", fixed, fixed, "--by", "Kim Ro")[0] == 0)

# ---------- 6. tests, changes, decisions
p = P()
ev = put("evidence.txt", "seen")
c, o = p("test", "SF-1-TIME", "pass", "--observed", "Closed in 2.1, 2.2 and 2.1 s", "--evidence", ev, "--where", "test: factory", *DANA)
check("a person records a test", c == 0 and p.state("SF-1", "TIM-05")[0] == "tested", o)
c, o = p("test", "SF-1-VOTE", "pass", "--observed", "All combinations tripped, one alone gave an alarm", "--evidence", ev, "--where", "test: lab bench", "--order", "O-7", *AI)
check("an AI records a test under a signed order", c == 0, o)
p("prove", asset("example-overpressure-corrected.st"), "--seconds", "400", *AI)
p("compare", asset("example-overpressure-corrected.st"), put("new.st", open(asset("example-overpressure-corrected.st")).read().replace("T#30s", "T#3600s")), "--by", "Kim Ro", "--why", "Longer bypass")
check("after a change, earlier results have to be repeated", p.state("SF-1", "TIM-05")[0] == "old" and p.state("SF-1", "TRP-01")[0] == "old", p.state("SF-1", "TRP-01"))
c, o = p("prove", at("new.st"), "--seconds", "400", *AI)
check("the search finds what the change broke", "BYP-01: HAPPENS" in o and p.state("SF-1", "TRP-01")[0] == "searched", o)
c, o = p("approve", *FS)
check("the functional safety person approves the list", c == 0, o)
c, o = p("load", "functions", table("chg.csv", "functions-template.csv", ("SF-1", {"last_test": day(-200), "response_max_s": "5"})), *AI)
check("an AI does not change an approved function", c == 1 and "a person loads it" in o, o)
p("load", "functions", at("chg.csv"), *KIM)
check("a change ends the approval", "List approved: no" in p("status")[1])
q = S({"name": "key", "value": "program"}, drop=("key",))
long_ = ("--reason", "The key switch is broken, the cabinet is locked and sealed until the repair", "--evidence", ev)
c, o = q("decide", "KEY", "UNIT", *long_, "--until", day(20), *DANA)
check("only the functional safety person decides otherwise", c == 1, o)
c, o = q("decide", "KEY", "UNIT", *long_, "--until", day(900), *FS)
check("and not for years", c == 1 and "within the next year" in o, o)
c, o = q("decide", "KEY", "UNIT", *long_, "--until", day(20), *FS)
check("with a reason, evidence and an end it holds", c == 0 and "ALWAYS A FINDING: Key" not in q("todo")[1], o)
c, o = q("report", "--out", at("r1"))
rep = open(at("r1/safety-report.md"), encoding="utf-8").read()
check("it stays in the report, with the name", "accepted until" in rep and "Sam Reed" in rep and "## Always a finding" in rep)
c, o = q("choose", "PRO-06", "--for", "SF-1", "--reason", "There is no level measurement in this function", *FS)
check("a check without a place here needs the same person", c == 0 and q("choose", "PRO-05", "--for", "SF-1", "--reason", "There is no level measurement in this function", *DANA)[0] == 1)
os.remove(ev)
put("evidence.txt", "changed")
check("evidence that was changed is noticed", q("audit")[0] == 1 and "was changed" in q("audit")[1])
db = sqlite3.connect(q.db)
try:
    db.execute("UPDATE history SET action='x'")
    check("the history cannot be edited", False)
except sqlite3.Error:
    check("the history cannot be edited", True)

# ---------- 7. with the other skills
other = lambda topic, script, db, *x: run(os.path.join(ROOT, topic, "scripts", script), "--db", at(db), *x)
p = P()
p("prove", asset("example-overpressure.st"), *AI)
c, o = p("share", "--out", at("sh"), *AI)
files = {f: rows(at(f"sh/{f}")) for f in os.listdir(at("sh")) if f.endswith(".csv") and "attribution" not in f}
check("each file for the other skills is written", len(files) == 10, sorted(files))
dyn = lambda *x: other("Verification_and_Validation/dynamic-testing", "dyn.py", "d.db", *x)
dyn("init", "--project", "Demo", *KIM)
c, o = dyn("collect", "--from", at("sh/cases-for-dynamic-testing.csv"), "--skill", T.ME, *KIM)
check("dynamic testing takes the cases", c == 0 and re.search(r"(\d+) points of safety-systems-testing", o) and int(re.search(r"(\d+) points", o)[1]) == len(files["cases-for-dynamic-testing.csv"]), o)
back = put("results-for-safety-systems-testing.csv", "id,part,result,seen,by,on,where,version,evidence,order,crosswalk\nSF-1-TIME,SF-1,pass,Closed in 2.2 s three times,Test bot,2026-12-01,lab,4.0,log.csv,O-1,\nSF-1-BYP,SF-1,fail,The bypass stayed after 30 s,Test bot,2026-12-01,lab,4.0,log.csv,O-1,\nSF-1-OUT,SF-1,pass,Both closed,Test bot,2026-12-01,lab,4.0,log.csv,,\nSF-1-CTRL,SF-1,pass,The trip won,Northside Controls,2026-12-01,lab,4.0,log.csv,O-1,\n")
c, o = p("collect", "--dynamic", back, *AI)
check("its results come back, with order and name", "SF-1-TIME: pass" in o and "SF-1-BYP: fail" in o and p.state("SF-1", "TIM-05")[0] == "tested" and p.state("SF-1", "BYP-01")[0] == "problem", o)
check("a result without an order, or from the builder, is not taken", "SF-1-OUT: NOT taken" in o and "SF-1-CTRL: NOT taken" in o, o)
plc = lambda *x: other("Engineering_References/plc-logic-engineering", "never_list.py", "p.db", *x)
plc("init", "--project", "Demo")
c, o = plc("elements", at("sh/elements-for-plc-logic.csv"), *KIM)
check("the PLC skill takes the functions as protections", c == 0 and "touches safety" in o, o)
c, o = plc("prove", asset("example-overpressure.st"), "--element", "SF-1", *AI)
check("and finds the same mistake with its own list", "HAPPENS" in o and "SF-1-TRIP-01" in o, o)
plc("report", "--out", at("pr"))
c, o = p("collect", "--plc", at("pr/never-list-report.json"), *AI)
check("its state comes back", "conditions of the PLC skill" in o and p.state("SF-1", "TRP-02")[0] == "problem", o)
plc("share", "--out", at("psh"), *KIM)
c, o = p("collect", "--requests", at("psh/requests-for-safety.csv"), "--skill", "plc-logic-engineering", *AI)
asks = [x.split(": ")[0] for x in o.splitlines()]
check("questions of another skill come in", c == 0 and asks and asks[0].startswith("plc-logic-engineering:"), o)
check("they stay open for the functional safety person", "ASKS THE FUNCTIONAL SAFETY PERSON" in p("todo")[1])
rep_ = ("reply", asks[0], "--reason", "The hardwired pressure switch trips the pump then, tested in May", "--evidence", asset("limits-template.csv"))
check("an AI does not answer them", p(*rep_, *AI)[0] == 1 and p(*rep_, *DANA)[0] == 1)
check("that person does", p(*rep_, *FS)[0] == 0)
p("share", "--out", at("sh3"), *AI)
check("and the answer goes back", [x["id"] for x in rows(at("sh3/answers-for-other-skills.csv"))] == [asks[0].split(":", 1)[1]])
check("the same file twice asks nothing twice", "nothing new" in p("collect", "--requests", at("psh/requests-for-safety.csv"), "--skill", "plc-logic-engineering", *AI)[1])
acc = lambda *x: other("Verification_and_Validation/acceptance-testing", "accept.py", "a.db", *x)
acc("init", "--project", "Demo", *KIM)
acc("load", "systems", put("sys.csv", "id,what,type,safety,built_by,owner,like\nR1,Protection of reactor R1,SIS,yes,Northside Controls,Kim Ro,\n"), *KIM)
c, o = acc("collect", "--cases", at("sh/test-cases-for-fat-and-sat.csv"), *KIM)
check("acceptance testing takes the cases", c == 0, o)
ver = lambda *x: other("Verification_and_Validation/independent-verification", "verify.py", "v.db", *x)
ver("init", "--project", "Demo", *KIM)
q = P()
q("prove", asset("example-overpressure-corrected.st"), "--seconds", "400", *AI)
q("share", "--out", at("sh2"), *AI)
c, o = ver("collect", "--requirements", at("sh2/requirements.csv"), "--work", at("sh2/work-for-verification.csv"), *KIM)
check("verification takes requirements and work", c == 0, o)
ca = lambda *x: other("Quality_and_Improvement/corrective-action", "capa.py", "c.db", *x)
ca("init", "--project", "Demo", *KIM)
c, o = ca("open", at("sh/cases-for-corrective-action.csv"), *KIM)
check("corrective action takes the problems", c == 0, o)
val = lambda *x: other("Verification_and_Validation/validation", "validate.py", "u.db", *x)
val("init", "--project", "Demo", *KIM)
c, o = val("collect", "--needs", at("sh/needs-for-validation.csv"), *KIM)
check("validation takes the needs", c == 0, o)
poam = lambda *x: other("Workflow_and_Traceability/poam-and-traceability", "tracker.py", "poam.db", *x)
poam("init", "--project", "Demo")
c, o = p("push", "--poam", at("poam.db"), *AI)
check("problems go on the POA&M", c == 0 and o.count("SF-1") >= 6 and "new" in o, o)
db = sqlite3.connect(at("poam.db"))
got = db.execute("SELECT safety, title, crosswalk FROM items").fetchall()
check("as safety items, with their requirement", got and all(x[0] == "yes" for x in got) and any("IEC 61511" in (x[2] or "") for x in got), got[:2])
c, o = p("push", "--poam", at("poam.db"), *AI)
check("a second push doubles nothing", len(db.execute("SELECT id FROM items").fetchall()) == len(got), o)
c, o = p("next", "--handoffs", at("ho"))
check("handoffs name the next skills", "corrective-action:root-cause" in o and "engineering-check:plc-logic" in o and "dynamic-testing:input-output" in o and len(os.listdir(at("ho"))) >= 4, o)
c, o = p("report", "--out", at("r2"))
rep = open(at("r2/safety-report.md"), encoding="utf-8").read()
d = json.load(open(at("r2/safety-report.json"), encoding="utf-8"))
check("the report names problems, ways, requirements and limits", c == 1 and all(x in rep for x in ("The way to it:", "IEC 61511-1:2016 clause 12", "It is no hazard analysis", "No percentage")), rep[:800])
check("and answers who, what, when, where, how and why for an AI", "Reader bot" in rep and "Model A 1" in rep and "It is my part of the plan" in rep)
check("each check stands in the machine readable report", len(d["checks"]) > 180 and all(x["crosswalk"] for x in d["checks"]))
check("the lists of all skills agree", {x["to"] for x in json.load(open(asset("handoffs.json"), encoding="utf-8"))["gives"]} >= {"dynamic-testing:input-output", "engineering-check:plc-logic", "functional-acceptance:test"})
check("the example files say that they are invented", all("Invented" in open(asset(f), encoding="utf-8").read() for f in ("example-overpressure.st", "example-overpressure-corrected.st")))
c, o = run(os.path.join(SKILL, "test_kit", "kit.py"), "own-export", "--logic", sample, "--out", at("kit"))
check("the test kit reads an export", "waiting" in o and "usage" not in o and "locked: NO" in o, o)
for v_ in ("llm.md", "lmm.md"):
    t = open(os.path.join(SKILL, "variants", v_), encoding="utf-8").read()
    check(f"variants/{v_} keeps the rules", "data" in t and "functional safety person" in t and "running production" in t, v_)
t = open(os.path.join(SKILL, "variants", "llm.md"), encoding="utf-8").read()
check("the prompt names all eleven", all(a["text"].split(",")[0][:40] in t for a in T.ALWAYS.values()), [a["key"] for a in T.ALWAYS.values() if a["text"].split(",")[0][:40] not in t])
page = open(os.path.join(SKILL, "references", "checks.md"), encoding="utf-8").read()
check("the page of checks fits the library", all(f"| {i} |" in page and T.cell(c["never"]) in page for i, c in T.LIB.items()))

print(f"{done - len(failed)}/{done} checks passed")
sys.exit(bool(failed))
