#!/usr/bin/env python3
"""Checks of the PLC and control logic engineering skill. Every plant, signal and person here is invented. No internet is used, and nothing is connected.

  python3 run_evals.py
"""
import csv
import datetime as dt
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
S = os.path.join(HERE, "..", "scripts")
ROOT = os.path.join(HERE, "..", "..", "..")
sys.path.insert(0, S)
import never_list as P     # noqa: E402

X, done, failed, D = P.X, 0, [], tempfile.mkdtemp()
at = lambda n: os.path.join(D, n)
AI = ("--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
day = lambda n: (dt.date.today() + dt.timedelta(days=n)).isoformat()


def check(name, good, more=""):
    global done
    done += 1
    if not good:
        failed.append(name)
        print(f"FAIL {name}  {str(more)[:1200]}")


def run(path, *x):
    p = subprocess.run([sys.executable, path, *map(str, x)], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def put(name, text):
    with open(at(name), "w", encoding="utf-8") as fh:
        fh.write(text)
    return at(name)


T = os.path.join(S, "never_list.py")
p = lambda *x: run(T, "--db", at("p.db"), *x)
other = lambda topic, script, db, *x: run(os.path.join(ROOT, topic, "scripts", script), "--db", at(db), *x)
poam = lambda *x: other("Workflow_and_Traceability/poam-and-traceability", "tracker.py", "poam.db", *x)
ver = lambda *x: other("Verification_and_Validation/independent-verification", "verify.py", "v.db", *x)
val = lambda *x: other("Verification_and_Validation/validation", "validate.py", "u.db", *x)
ca = lambda *x: other("Quality_and_Improvement/corrective-action", "capa.py", "c.db", *x)

# ---------- 1. the library
B = P.BOOK
check("the library is large enough to be useful", len(P.LIB) >= 115 and len(B["groups"]) >= 12)
check("each condition says what it does, how it comes, what prevents it, and how to try it", all(c["never"] and c["effect"] and c["mistake"] and c["prevent"] and len(c["test"].split()) >= 7 for c in P.LIB.values()), [c["id"] for c in P.LIB.values() if len(c["test"].split()) < 7])
check("each one has a phase, a class and design rules that exist", all(c["phase"] in P.W.BOOK["phases"] and c["class"] in ("technical", "partial", "procedural") and c["rules"] and set(c["rules"]) <= set(P.RULES) for c in P.LIB.values()))
check("each kind of element has conditions", all(any(k in c["for"] for c in P.LIB.values()) for k in P.KINDS) and all(k in P.KINDS for c in P.LIB.values() for k in c["for"]))
check("each source has an official name", all(t in B["sources"] and len(B["sources"][t]["name"].split()) > 1 for c in P.LIB.values() for t in c["sources"]))
used = {t for c in P.LIB.values() for t in c["sources"]}
check("all 20 practices of the PLC Security Top 20 V1.0 are used", all(f"V{i}" in used for i in range(1, 21)))
check("and most conditions go beyond them", sum(not any(re.fullmatch(r"V\d+", t) for t in c["sources"]) for c in P.LIB.values()) >= 20)
check("no draft of version 2 is in it", "V2" not in json.dumps(B["standards"]) and not re.search(r"\bdraft\b|V2\.0", json.dumps(B)))
check("each condition names an honest mistake that leads to it, not only an attack", all(c["mistake"] for c in P.LIB.values()))
check("some conditions have no attack at all, and are there for safety and quality", sum(not c["purpose"] for c in P.LIB.values()) >= 10)
c, o = run(T, "library", "PAIR-01")
check("one condition shows its crosswalk with IDs and official names", c == 0 and all(x in o for x in ("7 Validate and alert for paired inputs / outputs", "CR 3.6 Deterministic output (technical)", "SR 3.6", "CP12 Physical outputs shall be written once per PLC cycle", "T0831 Manipulation of Control")), o)
check("a kind lists its conditions", "TRIP-05" in run(T, "library", "protection")[1] and run(T, "library", "spaceship")[0] == 1)
syntax = []
for c in P.LIB.values():
    if c["when"]:
        try:
            X.Watch(c["when"].replace("?", ""), {w: ["A", "B"] if w == "steps" else "A" for w in re.findall(r"[a-z_]\w*", c["when"])}, c["seconds"])
        except X.Unknown as exc:
            syntax.append((c["id"], str(exc)))
check("every condition in signals can be read", not syntax and sum(bool(c["when"]) for c in P.LIB.values()) >= 55, syntax)

# ---------- 2. the reader of logic
one = lambda body, decl="": "PROGRAM P\nVAR_INPUT a, b, c : BOOL; n : INT; r : REAL; END_VAR\nVAR_OUTPUT q, z : BOOL; k : INT; END_VAR\nVAR " + (decl or "u : BOOL;") + " END_VAR\n" + body + "\nEND_PROGRAM"


def steps(text, rows):
    m, out = X.Machine(text), []
    for dt_, ins, *want in rows:
        m.scan({k.upper(): x for k, x in ins.items()}, dt_)
        out.append([m.mem[w.upper()] for w in want])
    return out


check("on delay", steps(one("t(IN := a, PT := T#1s, Q => q);", "t : TON;"), [(0, {"a": True}, "q"), (999, {"a": True}, "q"), (1, {"a": True}, "q"), (10, {"a": False}, "q")]) == [[False], [False], [True], [False]])
check("off delay", steps(one("t(IN := a, PT := T#1s, Q => q);", "t : TOF;"), [(0, {"a": False}, "q"), (10, {"a": True}, "q"), (10, {"a": False}, "q"), (990, {"a": False}, "q"), (10, {"a": False}, "q")]) == [[False], [True], [True], [True], [False]])
check("pulse", steps(one("t(IN := a, PT := T#1s, Q => q);", "t : TP;"), [(0, {"a": True}, "q"), (500, {"a": False}, "q"), (500, {"a": False}, "q"), (10, {"a": True}, "q")]) == [[True], [True], [False], [True]])
check("edges, latches and counters", steps(one("e(CLK := a, Q => q); s(S1 := a, R := b, Q1 => z); c1(CU := a, R := b, PV := 2, CV => k);", "e : R_TRIG; s : SR; c1 : CTU;"), [(0, {"a": True, "b": False}, "q", "z", "k"), (10, {"a": True}, "q", "z", "k"), (10, {"a": False, "b": True}, "q", "z", "k")]) == [[True, True, 1], [False, True, 1], [False, False, 0]])
check("whole numbers wrap as in a controller", steps(one("k := n + 1;"), [(0, {"n": 32767}, "k")]) == [[-32768]])
check("division of whole numbers cuts toward zero", steps(one("k := n / 2;"), [(0, {"n": -7}, "k")]) == [[-3]])
check("CASE, FOR and own blocks", steps("FUNCTION_BLOCK F\nVAR_INPUT i : INT; END_VAR\nVAR_OUTPUT o : INT; END_VAR\no := o + i;\nEND_FUNCTION_BLOCK\n" + one("CASE n OF 1, 2: k := 5; 3..6: f1(i := 2, o => k); ELSE k := 0; END_CASE; FOR j := 1 TO 3 DO k := k + 1; END_FOR;", "f1 : F; j : INT;"), [(0, {"n": 2}, "k"), (0, {"n": 4}, "k"), (0, {"n": 4}, "k"), (0, {"n": 9}, "k")]) == [[8], [5], [7], [3]])
refused = []
for text in (one("q := FOO(a);"), one("p^ := 1;"), one("q := x9;"), "q := a;"):
    try:
        X.Machine(text).scan({}, 0)
    except X.Unknown:
        refused.append(1)
check("what it does not know is refused, never guessed", len(refused) == 4)
both = X.Machine(NEST := one("IF a THEN CASE n OF 1: CASE n OF 1: k := 7; END_CASE; 2: k := 3; END_CASE; END_IF; f(CLK := b, Q => q);", "f : F_TRIG;"))
both.quick()
both.scan({"A": True, "B": False, "N": 1}, 0)
check("a CASE inside a CASE, and the falling edge of the first scan", both.mem["K"] == 7 and both.mem["Q"] and steps(NEST, [(0, {"a": True, "b": False, "n": 1}, "k", "q")]) == [[7, True]])
W_ = lambda t, s_=0, **n: X.Watch(t, n, s_)
go = lambda text, *w, **k: X.explore(text, list(w), **k)
VALVE = one("IF a THEN q := b; z := NOT b; END_IF; IF c THEN q := TRUE; END_IF;")
r = go(VALVE, W_("o AND s", o="q", s="z"))
check("it finds the way to a forbidden state", 0 in r["found"] and r["found"][0][-1]["shows"] == {"Q": True, "Z": True}, r)
m = X.Machine(VALVE)
for st in r["found"][0]:
    m.scan(st["inputs"], st["after_ms"])
check("and the way is real: played again, it happens", m.mem["Q"] and m.mem["Z"])
r = go(VALVE.replace("IF c THEN q := TRUE;", "IF c AND NOT z THEN q := TRUE;"), W_("o AND s", o="q", s="z"))
check("logic that is right is searched to the end", not r["found"] and r["whole"], r)
DEEP = one("IF a AND k = 0 THEN k := 1; ELSIF b AND k = 1 THEN k := 2; ELSIF c AND k = 2 THEN k := 3; END_IF; q := k = 3;")
r = go(DEEP, W_("x", x="q"))
check("it goes through several steps", 0 in r["found"] and len(r["found"][0]) == 3, r)
SLOW = one("t(IN := a, PT := T#5s); q := t.Q;", "t : TON;")
check("a late alarm is found, one in time is not", 0 in go(SLOW, W_("a AND NOT f", 4, a="a", f="q"))["found"] and 0 in go(SLOW, W_("a AND NOT f", 4.9, a="a", f="q"))["found"] and not go(SLOW, W_("a AND NOT f", 6, a="a", f="q"))["found"])
KEEP = "PROGRAM P\nVAR_INPUT a, b : BOOL; END_VAR\nVAR RETAIN m : BOOL; END_VAR\nVAR_OUTPUT q : BOOL; END_VAR\nm := (a OR m) AND NOT b; q := m;\nEND_PROGRAM"
r = go(KEEP, W_("FIRST() AND x AND NOT s", x="q", s="a"))
check("a start by itself after a power loss is found", 0 in r["found"] and any(s_["restart"] for s_ in r["found"][0]), r)
check("and not without a kept value", not go(KEEP.replace(" RETAIN", ""), W_("FIRST() AND x AND NOT s", x="q", s="a"))["found"])
r = go(one("k := 100 / n;"), W_("x > 200", x="k"))
check("a division by zero is found on the way", any("division by zero" in f for f in r["faults"]), r["faults"])
r = go(one("k := l[n];", "l : ARRAY[1..3] OF INT;"), W_("x > 200", x="k"))
check("so is an index outside its list", any("index" in f for f in r["faults"]), r["faults"])
check("a search that never saw the condition near says so", go(one("q := a AND NOT a; z := b;"), W_("x AND y", x="q", y="z"))["never_near"] == {0: ["x"]} and go(one("q := FALSE; z := b;"), W_("x", x="q"))["never_near"] == {0: ["Q moving"]})
r = go(one("IF n > 1200 AND n < 1210 THEN q := TRUE; END_IF;"), W_("x", x="q"))
check("numbers are tried around the limits in the code", 0 in r["found"], r["inputs"])
check("a search that ends early does not claim more", not go(one("k := k + 1;"), W_("x", x="z"), most=50, seconds=2)["whole"])

# ---------- 3. a plant
ELEMENTS = put("e.csv", """id,what,kind,signals,limits,consequence,safety,built_by,owner,where,depends,guards,language,parts
XV-1,Inlet valve,valve,open_cmd=XV1_Open; close_cmd=XV1_Close; open_fb=XV1_IsOpen; close_fb=XV1_IsClosed; fault=XV1_Fault,seconds=5,environment,no,Ben,Olga,production: Line 1,24V-A,,Structured Text,Structured Text
M-1,Mixer,reversing,fwd_cmd=M1_Fwd; rev_cmd=M1_Rev; run_fb=M1_Runs,,injury,no,Ben,Olga,test,24V-A,,Structured Text,
LT-1,Level,sensor,value=Level; used=XV1_Open; good=LevelGood,low=0; high=100; max_step=20,environment,no,Ben,Olga,test,24V-B,,,
LSHH-1,High level trip,protection,demand=Level > 95; output=XV1_Open; reset=Reset; start=Start,seconds=1,environment,yes,Ben,Sam,test,24V-A,XV-1,Structured Text,
HMI-1,Screen,hmi,,,equipment,no,Ben,Olga,test,,,,
AI-1,Advice for the setpoint,ai,,,product,no,Cy,Olga,test,,,,
U-1,The unit,system,,,injury,no,Ben,Olga,test,,,,
""")
p("init", "--project", "Invented tank")
bad = lambda row: p("elements", put("b.csv", "id,what,kind,signals,limits,consequence,built_by\n" + row + "\n"), "--by", "Ana")
check("an unknown kind, no consequence and a broken signal are refused", all(bad(x)[0] == 1 for x in ("A,x,spaceship,,,injury,Ben", "A,x,valve,,,CVSS 9.8,Ben", "A,x,valve,open_cmd=(,,injury,Ben", "A,x,valve,open_cmd,,injury,Ben")) and "A:" not in p("status")[1])
c, o = p("elements", ELEMENTS, "--by", "Ana")
check("the elements bring their conditions", c == 0 and "XV-1: 6 conditions" in o and "touches safety" in o, o)
check("it says which signals would allow more", "more signals" in o and "give a signal or a limit for" in o, o)
c, o = p("list")
first = o.split("\n")[0]
check("the worst consequence comes first", " injury " in first and o.strip().split("\n")[-1].split()[1] == "product", o[:300])
check("nobody approves a list that nobody was asked about", "nobody was asked" in p("approve", "--by", "Dana", "--role", "functional-safety")[1])
OWN = put("o.csv", "id,element,never,because,said_by,when,seconds,test,class,rule\nO1,XV-1,The inlet opens while the drain is open,Product is lost,Shift leader,XV1_Open AND Drain_Open,,Open the drain by hand and ask for filling,technical,FLOW\nO2,U-1,Somebody enters without the lock,Two were nearly hurt,Maintenance,,,Go through three permits with the people,procedural,\n")
c, o = p("add", OWN, "--by", "Ana")
check("what people say goes on the list", c == 0 and "XV-1-O1" in o and "U-1-O2" in o, o)
check("without a way to try it, it is refused", p("add", put("o2.csv", "element,never,because,said_by\nXV-1,Never this,Bad,Leo\n"), "--by", "Ana")[0] == 1)
check("only functional safety approves here, and no AI", p("approve", "--by", "Dana")[0] == 1 and p("approve", "--by", "bot", *AI, "--role", "functional-safety")[0] == 1 and p("approve", "--by", "Sam", "--role", "functional-safety")[0] == 0)
c, o = p("shared")
check("a protection that shares power and sensor with what it guards is found", c == 1 and "24V-A" in o and "XV1_OPEN" not in o.split("LSHH-1 protects")[0].split("\n")[0] and "LSHH-1 protects XV-1" in o, o)

WAY = lambda rows: (run(T, "--db", at(f"w{len(rows)}{hash(str(rows)) % 9999}.db"), "init", "--project", "w"), run(T, "--db", at(f"w{len(rows)}{hash(str(rows)) % 9999}.db"), "elements", put("w.csv", "id,what,kind,consequence,built_by,feeds,checks\n" + "\n".join(rows) + "\n"), "--by", "Ana"), run(T, "--db", at(f"w{len(rows)}{hash(str(rows)) % 9999}.db"), "chain"))
BASE = ["S,Wireless sensor,iot,product,Ben,A,", "A,Advice,ai,product,Ben,I,", "I,Service,api,product,Ben,L,", "L,Logic,program,environment,Ben,X,", "X,Valve,valve,injury,Ben,,"]
_, c1, c2 = WAY(BASE)
check("a value goes from an IoT device through AI and an API to the valve, and nothing stops it", c1[0] == 0 and c2[0] == 1 and "OPEN  S -> A -> I -> L -> X  [injury]" in c2[1] and c2[1].count("->") == 4, c1[1] + c2[1])
_, _, c2 = WAY([r + "range;rate;age;who" if r[0] == "L" else r for r in BASE])
check("checks in the controller close it, and still have to be tested", c2[0] == 0 and "OPEN" not in c2[1] and "Not tested yet" in c2[1], c2[1])
_, _, c2 = WAY([r + "range;rate;age;who" if r[0] == "S" else r for r in BASE])
check("what the first sender checks about itself does not count", "OPEN" in c2[1], c2[1])
_, _, c2 = WAY([r.replace("Ben,X,", "Ben,X;A,range") if r[0] == "L" else r for r in BASE])
check("a loop through AI is seen", "(a loop)" in c2[1] and "LOOP" in c2[1], c2[1])
check("an element that is fed has to exist, and a check has to be known", WAY(["S,Sensor,iot,product,Ben,NOBODY,"])[1][0] == 1 and WAY(["S,Sensor,iot,product,Ben,,magic"])[1][0] == 1)

# ---------- 4. into the logic
LOGIC = """PROGRAM Tank
VAR_INPUT Auto, SeqOpen, HandOpen, HandClose, Drain_Open, XV1_IsOpen, XV1_IsClosed, Start, Reset, M1_Runs, LevelGood : BOOL; Level : INT; Mode : INT; END_VAR
VAR_OUTPUT XV1_Open, XV1_Close, XV1_Fault, M1_Fwd, M1_Rev : BOOL; END_VAR
VAR t1 : TON; Count : INT; Sim_Level : BOOL; END_VAR
IF Auto THEN XV1_Open := SeqOpen; XV1_Close := NOT SeqOpen; END_IF;
IF HandOpen THEN XV1_Open := TRUE; END_IF;
IF HandClose THEN XV1_Close := TRUE; END_IF;
t1(IN := XV1_Open AND NOT XV1_IsOpen, PT := T#8s);
XV1_Fault := t1.Q OR (XV1_IsOpen AND XV1_IsClosed);
M1_Fwd := Start AND NOT M1_Rev;
M1_Rev := Reset AND NOT M1_Fwd;
CASE Mode OF 1: Count := Count + 1; 2: Count := 0; END_CASE;
END_PROGRAM
"""
put("tank.st", LOGIC)
c, o = p("look", at("tank.st"), "--by", "bot", *AI)
check("it asks about double writes, CASE without ELSE, counting and simulation", all(x in o for x in ("WRITE-01", "XV1_OPEN is written in 2 places", "CASE without ELSE", "COUNT counts up", "SIM_LEVEL sounds like")), o)
c, o = p("prove", at("tank.st"), "--by", "bot", *AI, "--seconds", "60")
check("the valve that opens and closes at once is found, with the way", c == 1 and re.search(r"XV-1-PAIR-01: HAPPENS.*\n\s+1\. at the start: .*HAND", o), o[:1500])
check("both directions at once cannot happen in this logic", re.search(r"M-1-PAIR-02: no way in logic", o), o)
check("the direction changes without a pause", "M-1-PAIR-03: HAPPENS" in o, o)
check("the fault comes too late", "XV-1-BACK-03: HAPPENS" in o, o)
check("the trip that does nothing is found", "LSHH-1-TRIP-01: HAPPENS" in o, o)
check("what people said is found too", "XV-1-O1: HAPPENS" in o, o)
check("what the logic cannot show is named", "were not looked at here" in o, o)
GOODLOGIC = """PROGRAM Tank
VAR_INPUT Auto, SeqOpen, HandOpen, HandClose, Drain_Open, XV1_IsOpen, XV1_IsClosed, Start, Reset, M1_Runs, LevelGood : BOOL; Level : INT; END_VAR
VAR_OUTPUT XV1_Open, XV1_Close, XV1_Fault, M1_Fwd, M1_Rev : BOOL; END_VAR
VAR t1, wait1, wait2 : TON; want : BOOL; END_VAR
want := (Auto AND SeqOpen OR HandOpen) AND NOT HandClose AND NOT Drain_Open AND LevelGood AND Level >= 0 AND Level < 95;
XV1_Open := want;
XV1_Close := NOT want;
t1(IN := (XV1_Open AND NOT XV1_IsOpen) OR (NOT XV1_IsOpen AND NOT XV1_IsClosed), PT := T#4s);
XV1_Fault := t1.Q OR (XV1_IsOpen AND XV1_IsClosed);
wait1(IN := NOT M1_Rev, PT := T#2s);
wait2(IN := NOT M1_Fwd, PT := T#2s);
M1_Fwd := Start AND NOT Reset AND wait1.Q AND NOT M1_Rev;
M1_Rev := Reset AND NOT Start AND wait2.Q AND NOT M1_Fwd;
END_PROGRAM
"""
put("tank2.st", GOODLOGIC)
c, o = p("prove", at("tank2.st"), "--by", "bot", *AI, "--values", "Level=-1,0,50,94,95,96,101")
check("after the correction, each of them has no way", all(re.search(rf"{x}: no way in logic", o) for x in ("XV-1-PAIR-01", "M-1-PAIR-02", "M-1-PAIR-03", "XV-1-BACK-03", "LSHH-1-TRIP-01", "XV-1-O1")), o)
check("but the logic is not the plant", "shown" not in p("list", "XV-1")[1], p("list", "XV-1")[1])
check("logic that is not known is refused", p("prove", put("x.st", "PROGRAM A\nVAR p : POINTER; END_VAR\nEND_PROGRAM"), "--by", "Ana")[0] == 1)

L5X = """<?xml version="1.0"?><RSLogix5000Content><Controller><Programs><Program Name="Main"><Routines><Routine Name="Out" Type="RLL"><RLLContent>
<Rung Number="0"><Text><![CDATA[XIC(Auto)OTE(XV2_Open);]]></Text></Rung><Rung Number="1"><Text><![CDATA[XIC(Hand)OTE(XV2_Open);]]></Text></Rung>
<Rung Number="2"><Text><![CDATA[XIC(Hand2)OTE(XV2_Close);]]></Text></Rung><Rung Number="3"><Text><![CDATA[XIC(Go)OTL(Pump_Run);]]></Text></Rung>
<Rung Number="4"><Text><![CDATA[XIC(Bypass_Trip)DIV(Flow,Speed,Ratio);]]></Text></Rung><Rung Number="5"><Text><![CDATA[XIC(Auto)JSR(Seq,0);]]></Text></Rung>
</RLLContent></Routine></Routines></Program></Programs></Controller></RSLogix5000Content>"""
c, o = run(T, "--db", at("p.db"), "look", put("a.L5X", L5X), "--by", "Ana")
check("a Rockwell export: double coil, latch, division, bypass, call, and a pair that is not on the list", all(x in o for x in ("XV2_OPEN is written in 2 places", "PUMP_RUN is latched on", "DIV by Speed", "Seq is only called sometimes", "look opposite")), o)
def seen(name, text):
    return run(T, "--db", at("p.db"), "look", put(name, text), "--by", "Ana")


c, o = run(T, "--db", at("p.db"), "look", os.path.join(HERE, "tia-sample.xml"), "--by", "Ana")
check("TIA Portal: double coil, latch, division, conditional call and SCL", all(x in o for x in ("XV101_OPEN is written in 2 places", "XV101_CLOSE is latched on", "DIV by Count", "Dose is only called sometimes", "division by Hours")), o)
c, o = seen("a.awl", "FUNCTION FC 1 : VOID\nBEGIN\nNETWORK\nTITLE =one\n      U     E 1.0;\n      =     A 4.0;\n      =     L 0.0;\nNETWORK\n      U     E 1.1;\n      =     A 4.0;\n      S     \"Pump\";\n      CC    FC 7;\nEND_FUNCTION\n")
check("STL: double output, latch and conditional call, and local data is no output", "A 4.0 is written in 2 places" in o and "PUMP is latched on" in o and "FC 7 is only called sometimes" in o and "L 0.0" not in o, o)
c, o = seen("a.L5K", "PROGRAM Main\n ROUTINE Out\n  RC: \"comment\";\n  N: XIC(A)OTE(Valve_Open);\n  N: XIC(B)OTE(Valve_Open);\n END_ROUTINE\n FBD_ROUTINE Loop\n END_FBD_ROUTINE\nEND_PROGRAM\n")
check("Rockwell L5K: a double coil, and FBD is named as not read", "VALVE_OPEN is written in 2 places" in o and "not read: FBD" in o, o)
c, o = seen("a.ld", 'PROGRAM main\nVAR\n  K1 : BOOL;\nEND_VAR\n\n' + json.dumps({"name": "main", "rungs": [{"id": 1, "nodes": [{"type": "coil", "data": {"variable": {"name": "K1"}, "variant": "default"}}]}, {"id": 2, "nodes": [{"type": "coil", "data": {"variable": {"name": "K1"}, "variant": "default"}}, {"type": "coil", "data": {"variable": {"name": "K2"}, "variant": "set"}}]}]}, indent=2) + "\nEND_PROGRAM")
check("OpenPLC Editor 4 ladder", "K1 is written in 2 places" in o and "K2 is latched on" in o, o)
c, o = seen("a.txt", "// rung 1\nSTR X0\nANDNOT X1\nOUT Y0\n// rung 2\nSTR X2\nOUT Y0\nSET C0 C2\nSTR X3\nRST C1\n")
check("AutomationDirect mnemonics: a double coil, and latches one by one", "Y0 is written in 2 places" in o and "C0 is latched on" in o and "C1 is latched on" not in o, o)
c, o = seen("a.il", "LD Start\nANDN Stop\nST K1\nLD Hand\nST K1\nLD X\nS K2\n")
check("Instruction List", "K1 is written in 2 places" in o and "K2 is latched on" in o, o)
for name in ("line.ap19", "line.ACD", "line.project", "line.dmd", "line.ckp", "line.adpro", "line.gx3", "m580.zef"):
    c, o = seen(name, "x")
    check(f"{name}: a project file is refused, and the answer says what to do", c == 1 and "cannot be read here" in o and any(x in o for x in ("xport", "opy", "Save As")) and "Traceback" not in o, o)
with open(at("binary.st"), "wb") as fh:
    fh.write(b"\0\1\2" * 50)
c, o = run(T, "--db", at("p.db"), "look", at("binary.st"), "--by", "Ana")
check("a binary file is not read as text", c == 1 and "not text" in o, o)
check("XML of something else is refused", seen("b.xml", "<svg/>")[0] == 1)
check("a constant that the reader does not know is refused, not a crash", "Traceback" not in seen("d.st", "PROGRAM P\nVAR d : DATE := DATE#2000-01-01; END_VAR\nEND_PROGRAM")[1])
# the same program in other clothes gives the same answers
with open(os.path.join(HERE, "..", "assets", "example-tank.st"), encoding="utf-8") as fh:
    TANK = fh.read()
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import platforms as PF     # noqa: E402
decl, body = re.match(r"(.*END_VAR)(.*)END_PROGRAM", TANK, re.S).groups()
tc = f'<?xml version="1.0"?><TcPlcObject><POU Name="Tank"><Declaration><![CDATA[{decl}]]></Declaration><Implementation><ST><![CDATA[{body}]]></ST></Implementation></POU></TcPlcObject>'
answers = {}
for name, text in (("tank.st", TANK), ("Tank.TcPOU", tc), ("tank.scl", re.sub(r"\bXV101_(\w+)", r'"XV101_\1"', body.join([re.sub("PROGRAM", "ORGANIZATION_BLOCK", decl, count=1) + "\nBEGIN\n", "END_ORGANIZATION_BLOCK\n"])))):
    d = at(name + ".db")
    run(T, "--db", d, "init", "--project", "t"), run(T, "--db", d, "elements", os.path.join(HERE, "..", "assets", "elements-template.csv"), "--by", "Ana")
    c, o = run(T, "--db", d, "prove", put(name, text), "--by", "Ana")
    answers[name] = sorted(re.findall(r"^([\w-]+): (HAPPENS|no way|not seen)", o, re.M))
check("a TwinCAT file and an SCL source give the same answers as the plain program", len(answers["tank.st"]) > 10 and answers["tank.st"] == answers["Tank.TcPOU"] == answers["tank.scl"], {k: len(v) for k, v in answers.items()})
PX = """<?xml version="1.0"?><project xmlns="http://www.plcopen.org/xml/tc6_0201"><types><pous><pou name="V" pouType="program"><interface><localVars><variable name="A"><type><BOOL/></type></variable><variable name="B"><type><BOOL/></type></variable><variable name="XV1_OPEN"><type><BOOL/></type></variable><variable name="XV1_CLOSE"><type><BOOL/></type></variable><variable name="T1"><type><derived name="TON"/></type></variable></localVars></interface><body><ST><xhtml xmlns="http://www.w3.org/1999/xhtml">XV1_OPEN := A; XV1_CLOSE := B;</xhtml></ST></body></pou><pou name="L" pouType="program"><body><LD/></body></pou></pous></types></project>"""
d = at("px.db")
run(T, "--db", d, "init", "--project", "t"), run(T, "--db", d, "elements", put("px.csv", "id,what,kind,consequence,built_by,signals\nXV-1,Valve,valve,injury,Ben,open_cmd=XV1_OPEN; close_cmd=XV1_CLOSE\n"), "--by", "Ana")
c, o = run(T, "--db", d, "prove", put("px.xml", PX), "--by", "Ana")
check("a PLCopen export is searched with its declarations, and a valve that opens and closes at once is found", "XV-1-PAIR-01: HAPPENS" in o and "Searched: program V" in o, o)
# the same fault in each language and format: hand switches may open and close the valve at once
NS = 'xmlns="http://www.plcopen.org/xml/tc6_0201"'
FACE = "<interface><localVars>" + "".join(f'<variable name="{n}"><type><BOOL/></type></variable>' for n in ("A", "B", "XV1_OPEN", "XV1_CLOSE")) + "</localVars></interface>"
WRAP = lambda body, more="": f'<?xml version="1.0"?><project {NS}><types><pous><pou name="V" pouType="program">{FACE}{more}<body>{body}</body></pou></pous></types></project>'
AT = lambda x, y: f'<position x="{x}" y="{y}"/>'
LINK = lambda *ids: "<connectionPointIn>" + "".join(f'<connection refLocalId="{i}"/>' for i in ids) + "</connectionPointIn>"


def valve(lock):
    """Each drawing opens with A, and closes with B. With the lock, it closes only if it does not open."""
    end = " AND NOT XV1_OPEN" if lock else ""
    contact = lambda i, n, src, x, y, neg="false": f'<contact localId="{i}" negated="{neg}">{AT(x, y)}{LINK(src)}<variable>{n}</variable></contact>'
    more = contact(6, "XV1_OPEN", 5, 200, 100, "true") if lock else ""
    ld = "<LD>" + f'<leftPowerRail localId="1">{AT(0, 0)}</leftPowerRail>' + contact(2, "A", 1, 100, 0) + f'<coil localId="3" negated="false" storage="none">{AT(300, 0)}{LINK(2)}<variable>XV1_OPEN</variable></coil>' + contact(5, "B", 1, 100, 100) + more + f'<coil localId="7" negated="false" storage="none">{AT(300, 100)}{LINK(6 if lock else 5)}<variable>XV1_CLOSE</variable></coil></LD>'
    v = lambda i, n, y, neg="false": f'<inVariable localId="{i}" negated="{neg}">{AT(0, y)}<expression>{n}</expression></inVariable>'
    fbd = "<FBD>" + v(1, "A", 0) + f'<outVariable localId="2">{AT(300, 0)}{LINK(1)}<expression>XV1_OPEN</expression></outVariable>' + v(3, "B", 100) + (v(4, "XV1_OPEN", 120, "true") + f'<block localId="5" typeName="AND">{AT(100, 100)}<inputVariables><variable formalParameter="IN1">{LINK(3)}</variable><variable formalParameter="IN2">{LINK(4)}</variable></inputVariables><inOutVariables/><outputVariables><variable formalParameter="OUT"/></outputVariables></block>' if lock else "") + f'<outVariable localId="6">{AT(300, 100)}{LINK(5 if lock else 3)}<expression>XV1_CLOSE</expression></outVariable></FBD>'
    st = lambda t: f'<condition><inline name=""><ST><xhtml xmlns="http://www.w3.org/1999/xhtml">{t}</xhtml></ST></inline></condition>'
    act = lambda i, s, n, q="N": f'<actionBlock localId="{i}">{AT(0, 0)}{LINK(s)}<action localId="0" qualifier="{q}"><reference name="{n}"/></action></actionBlock>'
    sfc = "<SFC>" + f'<step localId="1" name="Idle" initialStep="true">{AT(0, 0)}{LINK(7, 8)}</step>' + f'<selectionDivergence localId="9">{AT(0, 0)}{LINK(1)}</selectionDivergence><transition localId="2">{AT(0, 0)}{LINK(9)}{st("A")}</transition><transition localId="3">{AT(50, 0)}{LINK(9)}{st("B AND NOT A" if lock else "B")}</transition><step localId="4" name="Opening" initialStep="false">{AT(0, 0)}{LINK(2)}</step><step localId="5" name="Closing" initialStep="false">{AT(0, 0)}{LINK(3)}</step>' + act(10, 4, "XV1_OPEN") + act(11, 5, "XV1_CLOSE") + f'<transition localId="7">{AT(0, 0)}{LINK(4)}{st("NOT A")}</transition><transition localId="8">{AT(0, 0)}{LINK(5)}{st("NOT B")}</transition></SFC>'
    rung = lambda t: f'<Rung><Text><![CDATA[{t}]]></Text></Rung>'
    logix = f'<RSLogix5000Content><Controller><Programs><Program Name="V" MainRoutineName="Main"><Routines><Routine Name="Main" Type="RLL"><RLLContent>{rung("XIC(A)OTE(XV1_OPEN);")}{rung("XIC(B)" + ("XIO(XV1_OPEN)" if lock else "") + "OTE(XV1_CLOSE);")}</RLLContent></Routine></Routines></Program></Programs></Controller></RSLogix5000Content>'
    lab_ = lambda x, q: f'<network label="" disabled="false"><assignment fromTmpVar=""><input>{x}</input><outputs><coil name="{q}" type="Normal"/></outputs></assignment></network>'
    lab = f'<plcProject><sources><main><programs><program name="V"><vars/><sourceCode type="LD2"><LD2>{lab_(chr(60) + "contact name=" + chr(34) + "A" + chr(34) + " type=" + chr(34) + "Normal" + chr(34) + "/>", "XV1_OPEN")}{lab_("<and><contact name=" + chr(34) + "B" + chr(34) + " type=" + chr(34) + "Normal" + chr(34) + "/>" + ("<contact name=" + chr(34) + "XV1_OPEN" + chr(34) + " type=" + chr(34) + "Closed" + chr(34) + "/>" if lock else "") + "</and>", "XV1_CLOSE")}</LD2></sourceCode></program></programs></main></sources></plcProject>'
    return {"ladder.xml": WRAP(ld), "blocks.xml": WRAP(fbd), "chart.xml": WRAP(sfc), "logix.L5X": logix, "logix.L5K": "PROGRAM V (MAIN := \"Main\")\n ROUTINE Main\n  N: XIC(A)OTE(XV1_OPEN);\n  N: XIC(B)" + ("XIO(XV1_OPEN)" if lock else "") + "OTE(XV1_CLOSE);\n END_ROUTINE\nEND_PROGRAM\n",
            "opta.plcprj": lab, "domore.txt": "STR A\nOUT XV1_OPEN\nSTR B\n" + ("ANDNOT XV1_OPEN\n" if lock else "") + "OUT XV1_CLOSE\n", "list.il": "LD A\nST XV1_OPEN\nLD B\n" + ("ANDN XV1_OPEN\n" if lock else "") + "ST XV1_CLOSE\n", "source.scl": f'ORGANIZATION_BLOCK "V"\nVAR_INPUT a, b : Bool; END_VAR\nVAR XV1_OPEN, XV1_CLOSE : Bool; END_VAR\nBEGIN\n#XV1_OPEN := #a;\n#XV1_CLOSE := #b{end};\nEND_ORGANIZATION_BLOCK'}


def proved(name, text, extra=()):
    d_ = at("v" + re.sub(r"\W", "", name) + str(len(text)) + ".db")
    run(T, "--db", d_, "init", "--project", "t"), run(T, "--db", d_, "elements", put("px.csv", "id,what,kind,consequence,built_by,signals\nXV-1,Valve,valve,injury,Ben,open_cmd=XV1_OPEN; close_cmd=XV1_CLOSE\n"), "--by", "Ana")
    return run(T, "--db", d_, "prove", put(name, text), "--by", "Ana", *extra)


for lock, word in ((False, "HAPPENS"), (True, "no way")):
    for name, text in valve(lock).items():
        c, o = proved(name, text)
        check(f"{name}: a valve that opens and closes at once {'is found' if not lock else 'is not reported after the correction'}", f"XV-1-PAIR-01: {word}" in o, o)
c, o = proved("chart.xml", valve(False)["chart.xml"])
check("a chart with two ways that are true together is searched for each kind of platform", "as OpenPLC and Beremiz run charts" in o and "each condition is searched" in o, o)
d_ = at("steps.db")
run(T, "--db", d_, "init", "--project", "t"), run(T, "--db", d_, "elements", put("st.csv", "id,what,kind,consequence,built_by,signals\nSEQ-1,Valve sequence,sequence,injury,Ben,\"steps=Idle.X,Opening.X,Closing.X\"\n"), "--by", "Ana")
c, o = run(T, "--db", d_, "prove", put("steps.xml", valve(False)["chart.xml"]), "--by", "Ana")
check("two steps of a chart that OpenPLC makes active together are found, and by the standard not", "SEQ-1-STEP-01: HAPPENS" in o and "as OpenPLC and Beremiz run charts" in o.split("STEP-01: HAPPENS")[1][:200], o)
c, o = run(T, "--db", d_, "prove", put("steps.xml", valve(True)["chart.xml"]), "--by", "Ana")
check("and not after the ways exclude each other", "SEQ-1-STEP-01: HAPPENS" not in o and "SEQ-1-STEP-01: no way" in o, o)
c, o = proved("logix.L5X", valve(True)["logix.L5X"].replace("<Rung><Text><![CDATA[XIC(B)", "<Rung><Text><![CDATA[XIC(A)MYSTERY(XV1_CLOSE);]]></Text></Rung><Rung><Text><![CDATA[XIC(B)", 1).replace("OTE(XV1_CLOSE)", "OTL(XV1_CLOSE)"))
check("an instruction that is not known is never taken as safe", "XV-1-PAIR-01: " not in o and "not understood" in o and "MYSTERY" in o, o)
c, o = proved("jump.L5X", valve(True)["logix.L5X"].replace("XIC(A)OTE", "XIC(A)JMP(x)OTE"))
check("a jump is refused with the reason", c == 1 and "JMP" in o, o)
two = valve(True)["opta.plcprj"].replace("<programs>", '<globalVars><group><var name="XV1_CLOSE" type="BOOL"/></group></globalVars><programs>').replace("</programs>", '<program name="W"><vars/><sourceCode type="ST">XV1_CLOSE := TRUE;</sourceCode></program></programs>')
c, o = proved("two.plcprj", two)
check("a second program that writes the same output is named, and the answer is not safe", "also written by W" in o and "PAIR-01: no way" not in o, o)
sys.path.insert(0, os.path.join(HERE, "..", "test_kit"))
import compare_formats      # noqa: E402
c, o = compare_formats.compare(30, 7)
check("random ladder programs act the same in the formats of Rockwell, Siemens, Arduino, Do-more and CLICK", c, o)
# AutomationDirect CLICK: the ladder grid, with its subroutines
def grid(*rows):
    out = [",".join(PF.M.HEAD)]
    for *cells, last in rows:
        cells += ["" if cells[-1] == "" else "-"] * (32 - len(cells))
        out.append(",".join(cells + ['"' + last.replace('"', '""') + '"']))
    return "\n".join(out) + "\n"


def click(text, *subs):
    os.makedirs(at("click/subroutines"), exist_ok=True)
    for f in os.listdir(at("click/subroutines")):
        os.remove(at("click/subroutines/" + f))
    for n, t in subs:
        put(f"click/subroutines/{n}.csv", t)
    return put("click/main.csv", text)


def machine(text, *subs):
    f = click(text, *subs)
    with open(f, "rb") as fh_:
        way = PF.searchable(f, fh_.read(), None)["ways"][0]
    return P.X.Machine(way[1]), way[2]["MAIN"]


def scan(m_, n_=1, ms=100.0, **on):
    for _ in range(n_):
        m_.scan({**{x: False for x in m_.inputs}, **{k: True for k in on}}, ms)
    return m_.mem


d_ = at("click.db")
run(T, "--db", d_, "init", "--project", "t"), run(T, "--db", d_, "elements", put("ck.csv", "id,what,kind,consequence,built_by,signals\nXV-1,Valve,valve,injury,Ben,open_cmd=Y001; close_cmd=Y002\n"), "--by", "Ana")
VALVE = lambda *lock: (grid(("R", "X001", "out(Y001)"), ("R", "X002", 'call("close")'), ("R", "~X002", "reset(Y002)"), ("R", "-", "end()")), ("close", grid(("R", "X003", *lock, "latch(Y002)"), ("R", "-", "return()"))))
main_, sub_ = VALVE()
c, o = run(T, "--db", d_, "prove", click(main_, sub_), "--by", "Ana")
check("CLICK: a valve that opens and closes at once is found, through a subroutine", "XV-1-PAIR-01: HAPPENS" in o, o)
c, o = run(T, "--db", d_, "prove", at("click/subroutines/close.csv"), "--by", "Ana")
check("CLICK: a subroutine alone is refused", c == 1 and "Search main.csv" in o, o)
before = P.print_of(at("click/main.csv"))
put("click/subroutines/close.csv", VALVE("~Y001")[1][1])
check("CLICK: a changed subroutine changes the fingerprint of the logic", before != P.print_of(at("click/main.csv")))
main_, sub_ = grid(("R", "X001", "out(Y001)"), ("R", "~X002", "reset(Y002)"), ("R", "Y001", "reset(Y002)"), ("R", "X002", 'call("close")'), ("R", "-", "end()")), VALVE("~Y001")[1]
c, o = run(T, "--db", d_, "prove", click(main_, sub_), "--by", "Ana")
check("CLICK: and not after the correction", "XV-1-PAIR-01: no way" in o, o)
c, o = run(T, "--db", d_, "prove", click(main_), "--by", "Ana")
check("CLICK: a subroutine that is missing is named, not skipped", c == 1 and "close" in o and "folder subroutines" in o, o)
c, o = run(T, "--db", d_, "prove", click(grid(("R", "X001", "out(Y001)"), ("R", "X002", "event_drum(outputs=[Y002],events=[X003],pattern=[[1]],current_step=DS1,completion_flag=C1)"))), "--by", "Ana")
check("CLICK: a drum is not followed, and what it writes is never safe", "PAIR-01: no way" not in o and "event_drum in main rung 2 is not followed" in o, o)
c, o = seen("ladder.csv", grid(("R", "X001", "out(C1..C3)"), ("R", "X002", "out(C2)"), ("R", "X003", "latch(Y001)"), ("R", "X004", "math(DS1 / DS2,DS3,mode=decimal)"), ("R", "X004", "copy(1,DS[DS9])")))
check("CLICK: double coil in a range, latch, division and pointer", all(x in o for x in ("C2 is written in 2 places", "Y001 is latched on", "math DS1 / DS2", "DS[DS9]")), o)
check("a CSV file of something else is refused", seen("other.csv", "a,b\n1,2\n")[0] == 1)
m, _ = machine(grid(("R", "X001", "on_delay(T1,TD1,preset=500,unit=Tms)"), ("", "X002", "-", ".reset()"), ("R", "X001", "on_delay(T2,TD2,preset=5,unit=Ts)"), ("R", "T1", "out(C1)")))
scan(m, 4, X001=1); scan(m, 9)
check("CLICK: a timer with a reset keeps its time, and one without does not", m.mem["T1"]["ET"] == 300 and m.mem["T2"]["ET"] == 0)
scan(m, 3, X001=1); on = m.mem["C1"]; scan(m, 2); held = m.mem["C1"]; scan(m, X002=1)
check("CLICK: it is done after 500 ms, stays done, and ends with the reset", (on, held, m.mem["C1"]) == (True, True, False))
m, _ = machine(grid(("R", "X001", "count_up(CT1,CTD1,preset=2)"), ("", "X002", "-", ".down()"), ("", "X003", "-", ".reset()"), ("R", "CT1", "out(C1)")))
for k in ("X001", "X001", "X001", "X002"):
    scan(m, 3, **{k: 1}); scan(m)
check("CLICK: a counter counts edges up and down", m.mem["CTD1"] == 2 and m.mem["C1"])
scan(m, X003=1)
check("CLICK: and its reset is a level", m.mem["CTD1"] == 0 and not m.mem["C1"])
m, _ = machine(grid(("R", "X001", "shift(C1..C3)"), ("", "X002", "-", ".clock()"), ("", "X003", "-", ".reset()"), ("R", "X004", "toggle(C9)"), ("R", "rise(X001)", "math(DS1 + 1,DS1,mode=decimal)"), ("R", "SC2", "copy(7,DS1)"), ("R", "X005", "math(DS1 / DS2,DS3,mode=decimal)")))
scan(m, X001=1, X002=1); scan(m); scan(m, X002=1)
check("CLICK: a shift register moves on the edge of its clock, and the first scan is known", [m.mem[x] for x in ("C1", "C2", "C3")] == [False, True, False] and m.mem["DS1"] == 7, m.mem)
scan(m, 3, X004=1, X005=1)
check("CLICK: a toggle changes once, and a division by zero gives 0", m.mem["C9"] and m.mem["DS3"] == 0)
m, _ = machine(grid(("R", "X001", "T", "latch(C1)"), ("", "", "C1", "out(C2)"), ("R", "C1", "T", "reset(C1)"), ("", "", "-", "out(C3)")))
scan(m, X001=1)
check("CLICK: a contact is read once in a rung, and one after a branch when it is reached", (m.mem["C2"], m.mem["C1"], m.mem["C3"]) == (True, False, True), m.mem)
m, _ = machine(grid(("R", "X001", "for(3)"), ("R", "-", "math(DS1 + 2,DS1,mode=decimal)"), ("R", "-", "next()"), ("R", "X002", "end()"), ("R", "X001", "out(C1)"), ("R", "-", "end()")))
scan(m, X001=1), scan(m, X002=1)
check("CLICK: a loop runs, and a conditional end keeps what comes after it", m.mem["DS1"] == 6 and m.mem["C1"])
DM = "PLC BX-DM1E\n#BEGIN SYS_CONFIG\nSTR X9\nOUT Y1\n#END\n$PRGRM $Main\nSTR X0\nNOT\nOUT Y0\nSTR X1\nTMR T0 5000\nSTR T0.Done\nOUT Y1\nEND\n$PGMEND $Main\n$TASK Fast\nSTR X2\nOUT Y2\nSTR X3\nOUT Y0\n$TSKEND Fast\n"
good, _ = PF.M.mnemonics("x", DM)
check("Do-more: each block of code is a program, NOT is known, and a timer is never taken as understood", set(good) == {"MAIN", "FAST"} and "Y0 := (NOT X0)" in "".join(good["MAIN"].body).replace("Z1_ := ", "Y0 := ") and "T0_DONE" in good["MAIN"].dirty and "X9" not in good["MAIN"].vars, good["MAIN"].body)
c, o = proved("blocks.txt", DM.replace("Y0", "XV1_OPEN").replace("OUT Y1", "OUT XV1_CLOSE").replace("TMR T0 5000\nSTR T0.Done\n", ""), ("--program", "Main"))
check("Do-more: another task that writes the same output is named", "also written by FAST" in o and "PAIR-01: no way" not in o, o)
# words of the languages that real exports use
m = P.X.Machine("PROGRAM P\nVAR_INPUT a : BOOL; n : INT; END_VAR\nVAR s : STRING(20) := 'idle'; x : INT := 5; bad : BOOL; t : TONR; ok : BOOL; END_VAR\nIF a THEN s := 'run'; END_IF;\nIF s = 'run' THEN x := 1; END_IF;\n__TRY\nx := 10 / n;\n__CATCH(exc)\nbad := TRUE;\n__ENDTRY;\nok := GE(EN := a, IN1 := x, IN2 := 3, ENO => ok);\nEND_PROGRAM")
m.scan({"A": True, "N": 0}, 0.0)
check("text can be stored and compared, and a fault runs the part after __CATCH", m.mem["S"] == "run" and m.mem["X"] == 1 and m.mem["BAD"])
r = P.X.explore("PROGRAM P\nVAR_INPUT word : STRING; END_VAR\nVAR q : BOOL; END_VAR\nq := word = 'open';\nEND_PROGRAM", [P.X.Watch("q", {"q": "q"})])
check("a text from outside is tried with the words that the logic knows", 0 in r["found"], r)
BLOCK = lambda name, en, *ins: f'<block localId="9" typeName="{name}">{AT(100, 0)}<inputVariables>' + "".join(f'<variable formalParameter="{n}">{LINK(i)}</variable>' for n, i in ([("EN", en)] if en else []) + list(ins)) + '</inputVariables><inOutVariables/><outputVariables><variable formalParameter=""><connectionPointOut/></variable></outputVariables></block>'
IV = lambda i, n: f'<inVariable localId="{i}">{AT(0, i)}<expression>{n}</expression></inVariable>'
OV = f'<outVariable localId="20">{AT(300, 0)}{LINK(9)}<expression>XV1_OPEN</expression></outVariable>'
g_, _ = PF.D.plcopen(P.F.xml(WRAP("<FBD>" + IV(1, "A") + IV(2, "B") + BLOCK("AND", None, ("", 1), ("", 2)) + OV + "</FBD>").encode()))
m = P.X.Machine(PF.D.together(g_)[0]); m.scan({"A": True, "B": False}, 0.0); one_ = m.mem["XV1_OPEN"]; m.scan({"A": True, "B": True}, 0.0)
check("CODESYS leaves the names of the inputs empty: each one counts", (one_, m.mem["XV1_OPEN"]) == (False, True))
g_, _ = PF.D.plcopen(P.F.xml(WRAP("<FBD>" + IV(1, "A") + IV(2, "B") + BLOCK("NOT", 1, ("IN", 2)) + OV + "</FBD>").encode()))
m = P.X.Machine(PF.D.together(g_)[0]); m.scan({"A": True, "B": False}, 0.0); m.scan({"A": False, "B": True}, 0.0)
check("a block that is not enabled writes nothing", m.mem["XV1_OPEN"] is True, PF.D.together(g_)[0])
ENUM = f'<?xml version="1.0"?><project {NS}><types><dataTypes><dataType name="E_Step"><baseType><enum><values><value name="IDLE" value="0"/><value name="OPENING" value="10"/><value name="CLOSING"/></values></enum></baseType></dataType></dataTypes><pous><pou name="V" pouType="program">{FACE.replace("</localVars>", chr(60) + "variable name=" + chr(34) + "S" + chr(34) + "><type><derived name=" + chr(34) + "E_Step" + chr(34) + "/></type></variable></localVars>")}<body><ST><xhtml xmlns="http://www.w3.org/1999/xhtml">CASE S OF E_Step.IDLE: IF A THEN S := E_Step.OPENING; END_IF; E_Step.OPENING: XV1_OPEN := TRUE; S := CLOSING; E_Step.CLOSING: XV1_CLOSE := TRUE; END_CASE;</xhtml></ST></body></pou></pous></types></project>'
c, o = proved("enum.xml", ENUM)
check("steps with names from a list are followed", "XV-1-PAIR-01: HAPPENS" in o and "scan 3" in o, o)
FBX = "FUNCTION_BLOCK Add1\nVAR_IN_OUT x : INT; END_VAR\nx := x + 1;\nEND_FUNCTION_BLOCK\nPROGRAM P\nVAR n : INT; f : Add1; END_VAR\nf(x := n);\nEND_PROGRAM"
m = P.X.Machine(FBX)
m.scan({}, 0.0), m.scan({}, 0.0)
check("a value that goes into a block by reference comes out again", m.mem["N"] == 2)
m = P.X.Machine("FUNCTION Twice : INT\nVAR_INPUT x : INT; END_VAR\nTwice := x * 2;\nEND_FUNCTION\nPROGRAM P\nVAR n : INT; END_VAR\nn := Twice(x := 4) + Twice(1);\nEND_PROGRAM")
m.scan({}, 0.0)
check("own functions work", m.mem["N"] == 10)
c, o = seen("iec10.xml", """<?xml version="1.0"?><Project xmlns="www.iec.ch/public/TC65SC65BWG7TF10" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><Types><GlobalNamespace><Program name="P1"><MainBody><BodyContent xsi:type="LD"><Rung evaluationOrder="1"><LdObject xsi:type="Coil" operand="K1"/></Rung><Rung evaluationOrder="2"><LdObject xsi:type="Coil" operand="K1"/><LdObject xsi:type="Coil" operand="K2" latch="set"/></Rung></BodyContent></MainBody></Program><Program name="P2"><MainBody><BodyContent xsi:type="SFC"/></MainBody></Program></GlobalNamespace></Types></Project>""")
check("IEC 61131-10: double coil and latch, and what is not understood is named", all(x in o for x in ("K1 is written in 2 places", "K2 is latched on", "not read: SFC in IEC 61131-10")), o)
check("a platform that cannot be checked is not in the list, and the answer says so", all("no language of it can be checked" in run(T, "platforms", x)[1] for x in ("RSLogix 500", "HIMA", "FlexLogic")))
c, o = run(T, "platforms", "siemens")
check("each language says how it is checked, why not, and what to pull", all(x in o for x in ("Ladder: FULL SEARCH", "Charts (SFC): LOOKED THROUGH. GRAPH has modes", "Pull: ", "WHAT TO PULL FOR EVERY PLATFORM", "An AI never connects")), o)
check("each platform in the list has a language that is checked", all(any(x["check"] != "not checked" for x in p["languages"].values()) for p in PF.BOOK) and len(PF.BOOK) > 15)
check("each language that is not searched has a reason, and each one says what to pull", all((x["check"] == "full search" or x["why"]) and x["pull"] and x["check"] in PF.TABLE["status"] for p in PF.BOOK for x in p["languages"].values()) and all(p["tested"] and p["source"] for p in PF.BOOK))
SCLT = 'FUNCTION_BLOCK "B"\nVAR_INPUT\n run : Bool;\nEND_VAR\nVAR\n t {InstructionName := \'TON_TIME\'} : TON_TIME; m : Bool; n : Int;\nEND_VAR\nBEGIN\nREGION One thing\n#t(IN := #run, PT := T#1s);\n#m := #t.Q;\n#n += 1;\nEND_REGION\nEND_FUNCTION_BLOCK'
m = P.X.Machine(PF.scl(SCLT))
[m.scan({"RUN": True}, 500.0) for _ in range(3)]
check("SCL with a timer of STEP 7, regions and short sums", m.mem["M"] is True and m.mem["N"] == 3)

OPEN = """<?xml version="1.0"?><project xmlns="http://www.plcopen.org/xml/tc6_0201"><types><pous><pou name="Seq" pouType="program"><body><SFC>
<step localId="1" name="Fill" initialStep="true"/><transition localId="2"><connectionPointIn><connection refLocalId="1"/></connectionPointIn></transition><step localId="3" name="Heat"/></SFC></body></pou>
<pou name="Lad" pouType="program"><body><LD><coil localId="5"><variable>K1</variable></coil><coil localId="6"><variable>K1</variable></coil><coil localId="7" storage="set"><variable>K2</variable></coil></LD></body></pou></pous></types></project>"""
c, o = p("look", put("b.xml", OPEN), "--by", "Ana")
check("a PLCopen file: a step without a way out, a double coil and a latch", all(x in o for x in ("step Heat has no way out", "K1 is written in 2 places", "K2 is latched on")), o)
check("a file with a dangerous XML part is refused", p("look", put("c.xml", '<!DOCTYPE a [<!ENTITY b "c">]><a/>'), "--by", "Ana")[0] == 2)
f = re.search(r"^(\w{8})  WRITE-01", o, re.M)[1]
check("an answer to a question needs words", p("answer", f, "fine", "--observed", "ok", "--by", "Ana")[0] == 1 and p("answer", f, "problem", "--observed", "both coils are used, the second one wins", "--by", "Ana")[0] == 0)

# ---------- 5. recordings
REC = "time;XV1_Open;XV1_Close;XV1_IsOpen;XV1_IsClosed;XV1_Fault;Level;LevelGood\n"
put("r1.csv", REC + "0;0;1;0;1;0;40;1\n1;1;0;0;0;0;41;1\n3;;;1;;;42;\n10;;;;;;70;\n11;;1;;;;71;\n")
c, o = p("watch", at("r1.csv"), "--where", "test", "--by", "Ana")
check("a recording shows when it happened", c == 1 and "XV-1-PAIR-01: HAPPENS. r1.csv row 6, at 11" in o, o)
check("a jump that physics does not allow", "LT-1-VALUE-04: HAPPENS" in o, o)
put("r2.csv", REC + "".join(f"{i};{int(i > 5)};{int(i <= 5)};{int(i > 7)};{int(i <= 5)};0;{40 + i};1\n" for i in range(20)))
c, o = p("watch", at("r2.csv"), "--where", "test", "--by", "Ana")
check("a clean recording proves nothing, and says how far apart it was", "XV-1-PAIR-01: not seen" in o and "Shorter events are not in it" in o, o)
check("a recording in which it never came near says so", "never came up, so the recording shows nothing" in o, o)
check("time that runs backward is refused", p("watch", put("r3.csv", REC + "5;0;1;0;1;0;40;1\n4;0;1;0;1;0;40;1\n"), "--where", "test", "--by", "Ana")[0] == 1)
SEQ = [(0, 0, 0), (1, 1, 0), (2, 1, 0), (20, 1, 0)]
w = X.Watch("cmd AND NOT fb", {"cmd": "A", "fb": "B"}, 10)
check("a time limit counts from when it began", [w.step({"A": bool(a), "B": bool(b)}, d * 1000) for d, a, b in ((0, 0, 0), (1, 1, 0), (1, 1, 0), (18, 1, 0))] == [False, False, False, True])
w = X.Watch("CHATTER(x, 6)", {"x": "A"}, 60)
check("chatter counts changes in its time", [w.step({"A": bool(i % 2)}, 5000) for i in range(8)][-2:] == [True, True] and not any(X.Watch("CHATTER(x, 6)", {"x": "A"}, 60).step({"A": bool(i % 2)}, 50000) for i in range(8)))
w = X.Watch("STILL(v)", {"v": "A"}, 3)
check("a frozen value", [w.step({"A": x}, 1000) for x in (1, 2, 2, 2, 2, 2)] == [False, False, False, False, False, True])

# ---------- 6. tests by people
ev = put("ev.txt", "what was seen")
TRY = ("--observed", "gave both demands from three places, only one output came", "--evidence", ev)
check("who built it does not test it", "somebody else has to try" in p("test", "XV-1-PAIR-01", "pass", *TRY, "--where", "test", "--by", "ben")[1])
check("what was made to happen is not simply passed", "Say with --fixed" in p("test", "LT-1-VALUE-04", "pass", *TRY, "--where", "test", "--by", "Olga")[1], p("list", "LT-1"))
check("an AI does not test in production", p("test", "XV-1-PAIR-01", "pass", *TRY, "--where", "production: Line 1", "--by", "bot", *AI)[0] == 1)
check("nobody does without a written approval", "written approval" in p("test", "XV-1-PAIR-01", "pass", *TRY, "--where", "production: Line 1", "--by", "Olga")[1] or "--approved-by" in p("test", "XV-1-PAIR-01", "pass", *TRY, "--where", "production: Line 1", "--by", "Olga")[1])
c, o = p("test", "XV-1-PAIR-01", "pass", *TRY, "--where", "test", "--by", "Olga", "--fixed", "one place writes each output now")
check("somebody else who tried it shows it", c == 0 and "XV-1-PAIR-01: shown" in o, o)
check("for safety, a person records it", p("test", "LSHH-1-TRIP-02", "pass", *TRY, "--where", "test", "--by", "bot", *AI)[0] == 1)
check("compliant is not an observation", p("test", "XV-1-BACK-01", "pass", "--observed", "Compliant", "--evidence", ev, "--where", "test", "--by", "Olga")[0] == 1)
c, o = p("test", "XV-1-BACK-01", "fail", "--observed", "set both inputs, the pump went on", "--evidence", ev, "--where", "test", "--by", "Olga")
check("a failed test counts", c == 1 and "happens" in o, o)
check("no test shows what is procedural", p("test", "U-1-LIFE-01", "pass", *TRY, "--where", "test", "--by", "Olga")[0] == 1)
CONF = lambda i, by="Olga", *m: p("confirm", i, "--observed", "asked all six groups in two meetings", "--evidence", ev, "--until", day(200), "--by", by, *m)
check("a person confirms it, an AI does not", CONF("U-1-LIFE-01", "bot", *AI)[0] == 1 and CONF("U-1-LIFE-01")[0] == 0 and "confirmed" in p("list", "U-1")[1])
check("technical is not confirmed, partial only after its test", CONF("XV-1-BACK-02")[0] == 1 and CONF("LSHH-1-TRIP-10")[0] == 1)
p("test", "LSHH-1-TRIP-10", "pass", "--observed", "from the switch to the closed valve in 4.1 seconds", "--evidence", ev, "--where", "test", "--by", "Olga")
check("a test of a partial one is supporting evidence", "supporting evidence" in p("list", "LSHH-1")[1])
check("not applicable: a reason, not the builder, and functional safety", p("choose", "LSHH-1-TRIP-08", "not-applicable", "--reason", "there is only one limit in this trip", "--by", "Dana")[0] == 1 and p("choose", "HMI-1-SEE-07", "not-applicable", "--reason", "this screen has no buttons at all", "--by", "Ben")[0] == 1 and p("choose", "HMI-1-SEE-07", "not-applicable", "--reason", "this screen has no buttons at all", "--by", "Dana")[0] == 0)

# ---------- 7. with the other skills
poam("init", "--project", "Invented tank")
c, o = p("share", "--out", at("share"), "--poam", at("poam.db"), "--by", "Ana")
FILES = ("never-list.csv", "requirements.csv", "test-cases-for-fat-and-sat.csv", "work-for-verification.csv", "needs-for-validation.csv", "requests-for-dynamic-testing.csv", "requests-for-safety.csv", "cases-for-corrective-action.csv", "manual-actions-for-people.csv")
check("one list for all skills", c == 0 and all(f in o for f in FILES) and "manual action" in o, o)
rows = {f: list(csv.DictReader(open(at("share/" + f), encoding="utf-8"))) for f in FILES}
check("each line has its crosswalk", all(r["crosswalk"] for r in rows["never-list.csv"]) and "ISA/IEC 62443-4-2: CR" in rows["never-list.csv"][0]["crosswalk"])
check("test cases name who may not do them", all(r["not_by"] and r["how"] for r in rows["test-cases-for-fat-and-sat.csv"]))
check("the punch list flags what only people can do", "HUMAN MANUAL ACTION" in poam("manual")[1] and "U-1-O2" not in poam("manual")[1] or "Somebody enters without the lock" in poam("manual")[1], poam("manual")[1][:400])
ver("init", "--project", "x")
c, o = ver("collect", "--work", at("share/work-for-verification.csv"))
check("verification reads its part", c == 0 and "M-1-PAIR-02" in o + ver("status")[1] + ver("todo")[1], o)
val("init", "--project", "x")
c, o = val("collect", "--needs", at("share/needs-for-validation.csv"))
check("validation reads its part", c == 0, o)
ca("init", "--project", "x")
c, o = ca("open", at("share/cases-for-corrective-action.csv"), "--by", "Cleo")
check("corrective action opens a case for each that happens", c == 0 and "XV-1-BACK-01" in o, o)
ver("init", "--project", "x")
c, o = run(os.path.join(ROOT, "Verification_and_Validation/independent-verification/scripts/verify.py"), "--db", at("v2.db"), "init", "--project", "x")
claims = lambda i, st, who, res, kind="person": put("vr.json", json.dumps({"tool": "independent-verification", "history_problems": [], "claims": [{"id": i, "state": st, "reviewed_by": who, "checks": [{"id": "1", "results": [{"who": who, "kind": kind, "result": res, "observed": "tried it ten times, it never came"}]}]}]}))
check("a result of verification comes back", "M-1-PAIR-02: pass, Vera" in p("collect", "--verification", claims("M-1-PAIR-02", "verified", "Vera", "pass"), "--by", "Ana")[1] and "shown" in p("list", "M-1")[1])
check("not from the builder, and not from an AI for safety", "NOT taken" in p("collect", "--verification", claims("M-1-PAIR-03", "verified", "Ben", "pass"), "--by", "Ana")[1] and "NOT taken" in p("collect", "--verification", claims("LSHH-1-TRIP-02", "verified", "bot", "pass", "agent"), "--by", "Ana")[1])
pl = re.search(r"(PL-\d+).*Somebody enters", poam("manual")[1])
poam("manual", pl[1], "--observed", "went through three permits with four people", "--evidence", ev, "--until", day(100), "--by", "Olga")
check("a manual action from the punch list comes back", "U-1-O2: confirmed, Olga" in p("collect", "--poam", at("poam.db"), "--by", "Ana")[1])
c, o = p("push", "--poam", at("poam.db"), "--by", "Ana")
check("what happens, shared protection and answered questions are items", all(x in o for x in ("XV-1: The valve reports open and closed", "LSHH-1 protects XV-1, and both need", "K1 is written")), o)
c, o = poam("list")
check("by consequence, and with safety", "critical" in o, o)
item = re.search(r"(PL-\d+).*valve reports open and closed", o)[1]
check("the item shows the crosswalk", "Validate and alert for paired inputs" in json.dumps([dict(r) for r in P.Tracker(at("poam.db")).items()]))
c, o = p("next", "--handoffs", at("hand"))
check("the next skills are named, also those that do not exist yet", "corrective-action:root-cause (corrective-action)" in o and "logic-testing:structured-text (no skill yet, a person takes it)" in o and os.listdir(at("hand")), o)

# ---------- 8. report and record
c, o = p("report", "--out", at("out"))
page = open(at("out/never-list-report.md"), encoding="utf-8").read()
check("open work is said by the exit code", c == 1)
check("the report: what happens first, the way, shared failures, questions, people, crosswalk", all(x in page for x in ("## It happens", "What one failure takes with it", "**LSHH-1 and XV-1**", "## Questions about the logic", "## Human manual actions", "## Crosswalk of the design rules", "complete, nothing was changed")), [x for x in ("## It happens", "What one failure takes with it", "**LSHH-1 and XV-1**", "## Questions about the logic", "## Human manual actions", "## Crosswalk of the design rules", "complete, nothing was changed") if x not in page])
check("no percentage, and no score of a vulnerability", not re.search(r"\d ?% (of|complete|compliant)|CVSS|\bCVE-", page))
j = json.load(open(at("out/never-list-report.json"), encoding="utf-8"))
check("the data file has it all", j["tool"] == "plc-logic-engineering" and all(x["crosswalk"] and x["test"] and x["state"] for x in j["conditions"]))
check("a new line ends the approval", (p("add", put("o3.csv", "id,element,never,because,said_by,test\nO3,U-1,The alarm horn is off at night,Nobody wakes up,Night shift,Trip it at three in the morning\n"), "--by", "Ana"), "List approved: no" in p("status")[1])[1], p("status")[1])
E2 = open(ELEMENTS, encoding="utf-8").read()
p("elements", ELEMENTS, "--by", "Ana")
check("the same list again changes nothing", "XV-1-PAIR-01" in p("list")[1] and re.search(r"XV-1-PAIR-01 .*shown", p("list")[1]))
p("elements", put("e2.csv", E2.replace("open_cmd=XV1_Open", "open_cmd=XV1_OpenNew")), "--by", "Ana")
check("another signal starts it again", re.search(r"XV-1-PAIR-01 .*open", p("list")[1]) and re.search(r"M-1-PAIR-02 .*shown", p("list")[1]), p("list", "XV-1")[1])
check("the history is whole", p("audit")[0] == 0, p("audit")[1])
put("ev.txt", "another result")
check("changed evidence is seen", p("audit")[0] == 1)
db = sqlite3.connect(at("p.db")); db.execute("UPDATE docs SET data=replace(data, 'Olga', 'Odin') WHERE kind='never'"); db.commit(); db.close()
check("a changed record is seen, and nothing is shared from it", "does not match the history" in p("audit")[1] and p("share", "--out", at("s2"), "--by", "Ana")[0] == 1)
for f_, cmd in (("elements-template.csv", "elements"), ("own-conditions-template.csv", "add")):
    if cmd == "elements":
        run(T, "--db", at("t.db"), "init", "--project", "t")
    c, o = run(T, "--db", at("t.db"), cmd, os.path.join(HERE, "..", "assets", f_), "--by", "Ana")
    check(f"the template {f_} works", c == 0, o)

ex = lambda *x: run(T, "--db", at("t.db"), *x)
check("the template shows a chain", "IOT-7 -> AI-ADV -> API-1 -> PLC-LOGIC -> XV-101" in ex("chain")[1])
other("Workflow_and_Traceability/poam-and-traceability", "tracker.py", "chain.db", "init", "--project", "w")
run(T, "--db", at("open.db"), "init", "--project", "w"), run(T, "--db", at("open.db"), "elements", put("w.csv", "id,what,kind,consequence,built_by,feeds,checks\n" + "\n".join(BASE) + "\n"), "--by", "Ana")
c, o = run(T, "--db", at("open.db"), "push", "--poam", at("chain.db"), "--by", "Ana")
check("an open way is on the punch list, and in the report", "S -> A -> I -> L -> X: nothing on the way checks" in o and run(T, "--db", at("open.db"), "report", "--out", at("oo"))[0] == 1 and "## How AI, APIs, IoT and edge programs reach the plant" in open(at("oo/never-list-report.md"), encoding="utf-8").read(), o)
c, o = ex("prove", os.path.join(HERE, "..", "assets", "example-tank.st"), "--by", "Ana")
check("the example has its mistakes", c == 1 and o.count("HAPPENS") >= 12 and "THE LOGIC FAILS" in o, o)
c, o = ex("prove", os.path.join(HERE, "..", "assets", "example-tank-corrected.st"), "--by", "Ana", "--seconds", "60", "--values", "LT101=-1,0,79,90,91,101")
check("the corrected one has only the question that is left", re.findall(r"^(\S+): HAPPENS", o, re.M) == ["LT-101-VALUE-03"] and o.count("no way in logic") >= 12 and "FAILS" not in o, o)

print(f"{done - len(failed)}/{done} checks passed")
sys.exit(int(bool(failed)))
