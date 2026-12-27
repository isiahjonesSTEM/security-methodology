#!/usr/bin/env python3
"""Finds what must never happen in a plant or program, looks for it in logic, records and tests, and shares it with the other skills.

It begins with what the plant does and who gets hurt, not with a list of vulnerabilities. It reads files. It never connects to a controller.

The library:
  never_list.py library [KIND or ID]                                  118 conditions that must never happen, and basics that are often left out
  never_list.py platforms [NAME]                                      what each PLC platform exports, what is read of it, and how far that was tested

A plant or program:
  never_list.py --db p.db init --project NAME
  never_list.py --db p.db elements FILE --by NAME                     valves, motors, protections, sequences, sensors, interfaces, screens, AI
  never_list.py --db p.db add FILE --by NAME                          what people say must never happen here
  never_list.py --db p.db list [ELEMENT]                              the never list, worst consequence first
  never_list.py --db p.db choose ID not-applicable --reason TEXT --by PERSON
  never_list.py --db p.db approve --by PERSON                         the list is complete, as far as these people know
  never_list.py --db p.db chain                                       how AI, APIs, IoT and edge programs reach each valve and drive, and what stops them
  never_list.py --db p.db shared                                      what one failure takes with it, also protection

Looking for it:
  never_list.py --db p.db look LOGIC... --by NAME                     Structured Text, PLCopen XML, TwinCAT, TIA Portal, Rockwell, OpenPLC and more: double writes, latches, test code, and more
  never_list.py --db p.db prove LOGIC.st --by NAME                    tries every input, scan by scan, to make it happen in the logic
  never_list.py --db p.db watch RECORD.csv --where TEXT --by NAME     looks for it in a recording of a test, a simulation or the plant
  never_list.py --db p.db test ID pass|fail --observed TEXT --evidence FILE --where TEXT --by NAME
  never_list.py --db p.db confirm ID --observed TEXT --evidence FILE --until DATE --by PERSON        what no test can show

With the other skills:
  never_list.py --db p.db share --out FOLDER [--poam poam.db] --by NAME
  never_list.py --db p.db collect [--poam FILE] [--verification FILE] [--validation FILE] --by NAME
  never_list.py --db p.db push --poam poam.db --by NAME
  never_list.py --db p.db todo | status | next [--handoffs FOLDER] | report --out FOLDER | audit

An agent adds --agent --model NAME --session ID --why REASON to every command, or it is refused. People add --by, --why and --where. Everything is saved at once.
"""
import argparse
import csv
import datetime as dt
import io
import json
import os
import re
import sqlite3
import sys
import time
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "controls-and-benchmarks", "scripts")]
import logic as X      # noqa: E402
import platforms as PF      # noqa: E402
try:
    import controls as K    # the record, evidence, crosswalk and rules of the other reference skills
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the other reference skills of the same catalog. Get the whole catalog.")
from qc import STACK, Refused, Tracker, chain, digest, exposure, label, now, part, places, production, same, sha, split, table, today, yes      # noqa: E402
import attribution      # noqa: E402    who, what, when, where, how and why

Q, W, F, RULES, cell = K.Q, K.W, K.F, K.RULES, K.cell
with open(os.path.join(HERE, "..", "assets", "conditions.json"), encoding="utf-8") as _fh:
    BOOK = json.load(_fh)
LIB = {c["id"]: c for c in BOOK["conditions"]}
KINDS = {"valve": "Valve, damper or gate", "motor": "Motor, fan or conveyor", "pump": "Pump or compressor", "reversing": "Drive with two directions", "heater": "Heater, burner or furnace", "tank": "Tank, vessel or silo",
         "pair": "Two outputs that exclude each other", "source": "Two electrical sources on one bus", "redundant": "Redundant controllers, servers or masters", "group": "Duty and standby units", "mode": "Operating modes", "command": "Start and stop",
         "protection": "Trip, interlock or safety function", "sensor": "Measured value", "setpoint": "Setpoint or limit", "timer": "Timer or counter preset", "counter": "Counter or total", "pid": "Control loop", "sequence": "Sequence, batch or recipe",
         "controller": "PLC, RTU, IED or edge controller", "program": "Logic or program", "interface": "Protocol or signal between devices", "api": "API or service that reaches the controller", "iot": "IoT, wireless or smart device", "runtime": "Soft, virtual or edge controller on a shared computer", "hmi": "Screen or panel", "alarm": "Alarm", "ai": "AI model or agent", "system": "The whole unit, from idea to operation"}
HARM = {"injury": 0, "environment": 1, "equipment": 2, "product": 3, "downtime": 4, "data": 5, "small": 6}
LEVEL = {"injury": "critical", "environment": "critical", "equipment": "high", "product": "high", "downtime": "medium", "data": "medium", "small": "low"}
ALIAS = {"valve": {"cmd": "open_cmd", "fb": "open_fb"}, "motor": {"cmd": "run_cmd", "fb": "run_fb"}, "pump": {"cmd": "run_cmd", "fb": "run_fb"}, "heater": {"cmd": "on"}, "reversing": {"cmd": "fwd_cmd OR rev_cmd", "fb": "run_fb"}, "command": {"cmd": "run_cmd"}, "program": {}, "mode": {}}
STATES = {"happens": "It was made to happen, in the logic, in a record or in a test", "shown": "Somebody who did not build it tried to make it happen on the real thing or a true copy, and could not", "no way in logic": "The logic was searched completely and has no way to it. The device, wiring and plant still need a test",
          "not seen": "A search or a record did not show it. That is no proof", "supporting evidence": "Partly testable. The test passed, and a person has to show the rest", "open": "Nobody tried yet", "manual action": "No test can show it. A person has to do it",
          "confirmed": "A person did what no test can show, with evidence and an end date", "not applicable": "A person said why it has no place here"}
GOOD = ("shown", "confirmed", "not applicable")
DEEPER = {"valve": "peripheral-testing:actuators", "motor": "peripheral-testing:drives", "pump": "peripheral-testing:drives", "reversing": "peripheral-testing:drives", "sensor": "peripheral-testing:sensors", "hmi": "peripheral-testing:hmi", "interface": "dynamic-testing:input-output", "api": "application-testing:api", "iot": "device-testing:iot", "runtime": "protocol-testing:containers",
          "protection": "logic-testing:safety-logic", "system": "operational-test:evaluation", "ai": "ai-testing:models"}
ENTRY = ("ai", "api", "iot", "runtime")        # where something from outside the control program comes in
CHECKS = {"who": "who sent it", "range": "is the value possible", "rate": "how much and how fast it may change", "age": "is it still fresh", "person": "a person releases it"}
LANGS = {"st": "logic-testing:structured-text", "structured text": "logic-testing:structured-text", "ld": "logic-testing:ladder", "ladder": "logic-testing:ladder", "fbd": "logic-testing:fbd", "sfc": "logic-testing:sfc", "il": "logic-testing:instruction-list", "instruction list": "logic-testing:instruction-list",
         "python": "defect-testing:python", "c": "defect-testing:c", "sql": "defect-testing:sql", "java": "defect-testing:java", "nodejs": "defect-testing:nodejs", "c++": "defect-testing:cpp", "rust": "defect-testing:rust", "r": "defect-testing:r"}
ID = re.compile(r"[A-Za-z0-9][\w.-]{0,40}$")


def source(t):
    x = BOOK["sources"][t]
    return x["standard"], x["name"]


def crosswalk(c):
    """Every requirement and practice behind a condition, with its ID and official name."""
    own = [source(t) for t in c.get("sources", [])]
    return W.joined(own + [x for r in c["rules"] for x in W.crosswalk(r) if x[0] != "CWE"] + [x for r in c["rules"] for x in W.crosswalk(r) if x[0] == "CWE"][:6])


def near(c):
    """The same, short: the practices themselves, and what the first design rule names in each standard."""
    own = [source(t) for t in c.get("sources", [])]
    return W.joined(own + W.crosswalk(c["rules"][0])) if c["rules"] else W.joined(own)


def library(what=None):
    what = (what or "").strip()
    if what.upper() in LIB:
        c = LIB[what.upper()]
        out = [f"# {c['id']}: {c['never']}", "", f"Class: {c['class']}. Belongs to: {W.BOOK['phases'][c['phase']]['who']}, in {c['phase']}. For: {', '.join(c['for'])}.", "", f"- What it does: {c['effect']}", f"- How it comes by mistake: {c['mistake']}"] + ([f"- How somebody makes it on purpose: {c['purpose']}"] if c["purpose"] else []) + [f"- **What prevents it:** {c['prevent']}", f"- **The test:** {c['test']}"]
        if c["when"]:
            out.append(f"- In signals: `{c['when']}`" + (f", for {c['seconds']:g} s" if c["seconds"] else ""))
        for r in c["rules"]:
            out.append(f"- Design rule {r}: {RULES[r]['rule']}")
        return "\n".join(out + ["", "| Standard | Practice or requirement: ID and official name |", "|---|---|"] + [f"| {s} | {cell(x)} |" for s, _, x in (y.partition(": ") for y in crosswalk(c).split(" | ")) for s, x in [(s, x)]] + ["", "A practice in the same row does not make two requirements equal."])
    if what and what.lower() not in KINDS:
        raise Refused(f"{what} is not a condition or a kind. Kinds: {', '.join(KINDS)}")
    rows, g = [c for c in LIB.values() if not what or what.lower() in c["for"]], None
    out = []
    for c in rows:
        if c["group"] != g:
            g = c["group"]
            out += ["", BOOK["groups"][g].upper()]
        out.append(f"{c['id']:<9} {c['never']}" + ("" if c["class"] == "technical" else f"  [{c['class']}]"))
    return "\n".join(out).strip()


# ---------- the plant
def pairs(text, sep=";"):
    out = {}
    for x in filter(None, (y.strip() for y in str(text or "").split(sep))):
        k, eq, v = x.partition("=")
        if not eq or not v.strip():
            raise Refused(f"write signals as name=SIGNAL, not {x!r}")
        out[k.strip().lower()] = v.strip()
    return out


def elements(v, a, by):
    done = []
    for r in table(a.file, "elements", "id", "what", "kind", "consequence", "built_by"):
        kind, harm = r["kind"].lower().strip(), r["consequence"].lower().strip()
        if not ID.match(r["id"]):
            raise Refused(f"{r['id']}: an ID has letters, digits, dots and dashes")
        if kind not in KINDS:
            raise Refused(f"{r['id']}: kind is one of {', '.join(KINDS)}")
        if harm not in HARM:
            raise Refused(f"{r['id']}: consequence is the worst that can really happen: {', '.join(HARM)}")
        old = v.get("element", r["id"]) or {}
        e = {"id": r["id"], "what": r["what"], "kind": kind, "harm": harm, "safety": yes(r.get("safety", "")) or kind == "protection" and r.get("safety", "").lower() not in ("no", "n"), "built_by": r["built_by"], "owner": r.get("owner", ""), "where": r.get("where", ""), "signals": pairs(r.get("signals")), "limits": pairs(r.get("limits")),
             "depends": split(r.get("depends")), "guards": split(r.get("guards")), "feeds": split(r.get("feeds")), "checks": [c.lower() for c in split(r.get("checks"))], "language": r.get("language", "").lower(), "parts": [part(p) for p in split(r.get("parts"))]}
        if set(e["checks"]) - set(CHECKS):
            raise Refused(f"{e['id']}: checks are {', '.join(CHECKS)}")
        if e["where"]:
            places(e["where"])
        for k, x in {**e["signals"], **e["limits"]}.items():
            try:
                [X.Reader(y, True).expr() for y in x.split(",")]
            except X.Unknown as exc:
                raise Refused(f"{e['id']}: {k}={x}: {exc}") from exc
        if e != {k: old.get(k) for k in e}:
            v.put("element", e["id"], e, a.by, by, "element recorded")
        n = 0
        for c in LIB.values():
            if kind in c["for"]:
                n += 1
                write(v, f"{e['id']}-{c['id']}", {"element": e["id"], "condition": c["id"], "never": c["never"], "class": c["class"], "from": "library"}, a.by, by)
        done.append((e, n))
    known = v.all("element")
    for e, _ in done:
        for k in ("guards", "feeds"):
            lost = [x for x in e[k] if x not in known]
            if lost:
                raise Refused(f"{e['id']}: {k} {', '.join(lost)}, which is not in the list")
    if done and v.setting("approved"):
        v.setting("approved", "")
        v.log(a.by, by, "list changed", "", "the approval of the never list ended")
    return done


def write(v, id_, x, who, by):
    """A line of the never list. What was found stays, as long as the condition and its signals are the same."""
    old = v.get("never", id_)
    e = v.get("element", x["element"])
    mark = digest([x["never"], when(x, e), e["harm"], e["built_by"]])
    if old and old["mark"] == mark:
        return old
    x = dict(x, id=id_, mark=mark, seen=[], tests=[], choice=(old or {}).get("choice"), manual=None, round=(old or {}).get("round", 0) + 1)
    v.put("never", id_, x, who, by, "on the never list" if not old else "changed, so it starts again")
    return x


def add(v, a, by):
    out = []
    for r in table(a.file, "never", "element", "never", "because", "said_by"):
        e = v.get("element", r["element"])
        if not e:
            raise Refused(f"no element {r['element']}")
        k = r.get("class", "").lower() or "technical"
        if k not in ("technical", "partial", "procedural"):
            raise Refused(f"{r['never']}: class is technical, partial or procedural")
        if k != "procedural" and not r.get("test"):
            raise Refused(f"{r['never'][:60]}: say in `test` how somebody tries to make it happen")
        rules = [x for x in split(r.get("rule")) if x]
        if [x for x in rules if x not in RULES]:
            raise Refused(f"no design rule {', '.join(rules)}")
        id_ = f"{e['id']}-{r['id']}" if r.get("id") else f"{e['id']}-OWN-{digest([r['never']])[:5].upper()}"
        if not ID.match(id_):
            raise Refused(f"{id_}: an ID has letters, digits, dots and dashes")
        x = {"element": e["id"], "condition": None, "never": r["never"], "class": k, "from": r["said_by"], "effect": r["because"], "test": r.get("test", ""), "prevent": r.get("prevent", ""), "when": r.get("when", ""), "seconds": K.number(r["seconds"], r["never"]) if r.get("seconds") else 0, "rules": rules or ["FLOW"]}
        if x["when"]:
            reader(x, e, True)
        out.append(write(v, id_, x, a.by, by))
    if out and v.setting("approved"):
        v.setting("approved", "")
        v.log(a.by, by, "list changed", "", "the approval of the never list ended")
    return out


def about(x):
    """The condition from the library, or what people said."""
    return LIB[x["condition"]] if x["condition"] else dict(x, phase="requirements", mistake="", purpose="", prevent=x.get("prevent", ""), sources=[], **{"for": []})


def allowed(c, e):
    """Seconds that it may last. What must not happen at all has 0, whatever the element says."""
    return float(e["limits"].get("seconds", c["seconds"])) if c.get("seconds") else 0


def when(x, e):
    c = about(x)
    return [c.get("when", ""), allowed(c, e), sorted(e["signals"].items()), sorted(e["limits"].items())]


def reader(x, e, strict=False):
    """The condition in the signals of this element, or what is missing for that."""
    c = about(x)
    text = c.get("when", "")
    if not text:
        return None, "it cannot be read from signals"
    names = {**e["limits"], **e["signals"]}
    names.pop("seconds", None)
    for k, y in ALIAS.get(e["kind"], {}).items():
        if k not in names and all(z.lower() in names for z in re.findall(r"[a-z_]+", y)):
            names[k] = " OR ".join(names[z.lower()] for z in re.findall(r"[a-z_]+", y))
    for w in re.findall(r"([a-z_]\w*)\?", text):
        names.setdefault(w, "FALSE")
    text = text.replace("?", "")
    if not x["condition"]:      # people may write their own condition directly with signal names
        for w in re.findall(r"[A-Za-z_%][\w.\[\]]*", text):
            if w.upper() not in X.SPECIAL | {"AND", "OR", "NOT", "XOR", "MOD", "TRUE", "FALSE"} and w.lower() not in names:
                names[w.lower()] = w
        for w in sorted((n for n in names if re.search(r"[.\[%]", n)), key=len, reverse=True):
            text = re.sub(re.escape(w), "SIG_" + re.sub(r"\W", "_", w), text, flags=re.I)
            names["sig_" + re.sub(r"\W", "_", w)] = names[w]
    seconds = allowed(c, e)
    try:
        return X.Watch(text, {k: y.split(",") if k == "steps" else y for k, y in names.items() if re.fullmatch(r"[a-z_]\w*", k)}, seconds), ""
    except X.Unknown as exc:
        if strict:
            raise Refused(str(exc)) from exc
        return None, str(exc)


def one(v, id_):
    x = v.get("never", id_)
    if not x:
        raise Refused(f"no condition {id_}; see list")
    return x, v.get("element", x["element"])


def state(x, e):
    c = x["class"]
    if x["choice"]:
        return "not applicable", x["choice"]["reason"]
    last = x["tests"][-1] if x["tests"] else None
    bad = [s for s in x["seen"] if s["result"] == "happens" and (s["current"] or s["how"] == "record") and (not last or s["n"] > last["n"])]
    if last and last["result"] == "fail":
        return "happens", last["observed"]
    if bad:
        return "happens", bad[-1]["text"]
    if c == "procedural":
        return K.done_by(x["manual"], "manual action", "a person has to do it")
    if last:
        if c == "partial":
            return K.done_by(x["manual"], "supporting evidence", last["observed"])
        return "shown", f"{last['observed']} ({last['who']}, {last['where']})"
    now_ = [s for s in x["seen"] if s["current"]]
    for r in ("no way in logic", "not seen"):
        hit = [s for s in now_ if s["result"] == r]
        if hit:
            return r, hit[-1]["text"]
    return "open", "nobody tried to make it happen"


def order(v, element=None):
    es = v.all("element")
    if element and element not in es:
        raise Refused(f"no element {element}")
    rows = [(x, es[x["element"]], *state(x, es[x["element"]])) for x in v.all("never").values() if element in (None, x["element"])]
    k = list(STATES)
    return sorted(rows, key=lambda r: (HARM[r[1]["harm"]], not r[1]["safety"], k.index(r[2])))


def choose(v, a):
    x, e = one(v, a.id)
    if len(a.reason.split()) < 5:
        raise Refused("say in --reason why it cannot happen here")
    if e["safety"] and a.role != "functional-safety":
        raise Refused(f"{e['id']} touches safety. A person with --role functional-safety decides")
    if same(a.by, e["built_by"]):
        raise Refused(f"{a.by} built it; somebody else decides")
    x["choice"] = {"reason": a.reason, "who": a.by, "on": today().isoformat()}
    v.put("never", x["id"], x, a.by, "person", "not applicable")
    return x["id"]


def approve(v, a):
    es, rows = v.all("element"), v.all("never")
    if not rows:
        raise Refused("the list is empty")
    if not any(x["from"] != "library" for x in rows.values()):
        raise Refused("nobody was asked. The library knows what is common, and not your plant. Ask operation, maintenance, process and safety what must never happen here, and use add")
    if any(e["safety"] for e in es.values()) and a.role != "functional-safety":
        raise Refused("some elements touch safety. A person with --role functional-safety approves the list")
    v.setting("approved", f"{a.by}, {today().isoformat()}")
    v.log(a.by, "person", "never list approved", "", {"lines": len(rows)})


# ---------- what one failure takes with it
def print_of(path):
    """The SHA-256 of a file. For the ladder of CLICK, its subroutines belong to it."""
    folder = os.path.join(os.path.dirname(path), "subroutines")
    if not path.lower().endswith(".csv") or not os.path.isdir(folder):
        return sha(path)
    more = [os.path.join(folder, f) for f in sorted(os.listdir(folder)) if f.lower().endswith(".csv")]
    return digest([sha(path), *[os.path.basename(f) + sha(f) for f in more]])


def shared(v):
    """Signals, supplies and devices that several elements need. Worst: a protection and what it guards."""
    es, use = v.all("element"), {}
    for e in es.values():
        got = {("signal", n) for x in e["signals"].values() for y in x.split(",") for n in names_in(y)} | {("supply or device", d) for d in e["depends"]}
        for k in got:
            use.setdefault(k, []).append(e["id"])
    out = []
    for (what, n), ids in use.items():
        both = [(p, g) for p in ids for g in es[p]["guards"] if g in ids]
        if len(ids) > 1 and (both or what != "signal"):
            out.append({"what": what, "name": n, "elements": ids, "guarded": both, "harm": min((es[i]["harm"] for i in ids), key=HARM.get)})
    return sorted(out, key=lambda x: (not x["guarded"], HARM[x["harm"]], -len(x["elements"])))


def chains(v):
    """Every way from AI, an API, an IoT device or an edge program to the last element, with what each one on the way checks."""
    es, out = v.all("element"), []

    def go(path):
        nxt = es[path[-1]].get("feeds", [])
        if path[-1] in path[:-1]:
            out.append((path, True))
        elif nxt:
            for n in nxt:
                go(path + [n])
        elif len(path) > 1:
            out.append((path, False))
    for e in es.values():
        if e["kind"] in ENTRY and not any(e["id"] in x.get("feeds", []) and x["kind"] in ENTRY for x in es.values()) or e["kind"] in ENTRY and e["id"] in reach(es, e["id"]):
            go([e["id"]])
    rows = []
    for path, loop in out[:2000]:
        after = path[1:]        # what the sender checks about itself does not count
        got = {c: [i for i in after if c in es[i].get("checks", [])] for c in CHECKS}
        lack = [c for c in CHECKS if not got[c] and c != "person"]
        rows.append({"path": path, "loop": loop, "checks": {c: x for c, x in got.items() if x}, "missing": lack, "open": not any(got.values()), "harm": min((es[i]["harm"] for i in path), key=HARM.get), "kinds": list(dict.fromkeys(es[i]["kind"] for i in path)),
                     "tested": all(state(x, es[i])[0] in GOOD for i in path for x in v.all("never").values() if x["element"] == i and x["condition"] and x["condition"].startswith(("MEET", "LINK")))})
    seen, uniq = set(), []
    for r in sorted(rows, key=lambda r: (not r["open"], HARM[r["harm"]], -len(r["missing"]), len(r["path"]))):
        k = frozenset(r["path"]) if r["loop"] else tuple(r["path"])
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq


def reach(es, start):
    out, todo = set(), list(es[start].get("feeds", []))
    while todo:
        n = todo.pop()
        if n not in out:
            out.add(n)
            todo += es[n].get("feeds", [])
    return out


def chain_text(r):
    return " -> ".join(r["path"]) + (" (a loop)" if r["loop"] else "")


def names_in(text):
    def walk(e):
        if e[0] == "var":
            yield e[1]
        for y in e[1:]:
            if isinstance(y, tuple):
                yield from walk(y)
    return set(walk(X.Reader(text, True).expr()))


# ---------- looking into the logic
OPPOSITE = [("open", "close"), ("opn", "cls"), ("fwd", "rev"), ("forward", "reverse"), ("up", "down"), ("heat", "cool"), ("fill", "drain"), ("start", "stop"), ("left", "right"), ("raise", "lower"), ("extend", "retract"), ("auto", "man"), ("star", "delta"), ("on", "off"), ("in", "out")]
WORDS = re.compile(r"(?i)(?:^|[_.])(test|tst|sim|simulat\w*|bypass\w*|byp|force\w*|dummy|debug|demo|override|ovr|temp|tmp|always\w*|jumper)(?:$|[_.\d])")


def texts(path):
    """[(kind, place, code)] of a file of any platform that platforms.py knows."""
    with open(path, "rb") as fh:
        raw = fh.read(F.LIMIT)
    try:
        return PF.read(path, raw, F.xml)
    except PF.Closed as exc:
        raise Refused(f"{os.path.basename(path)}: {exc}") from exc


def look(paths):
    """[(library ID, place, what, sure)]. Each one is a question for a person or an AI that reads the logic."""
    out, writes, sets, resets, names = [], {}, {}, set(), set()
    hit = lambda id_, place, what: out.append((id_, place, what))
    for path in paths:
        got = texts(path)
        if not got:
            raise Refused(f"{path}: no logic was found in it")
        steps = [json.loads(c) for k, _, c in got if k == "step"]
        if steps:
            used = {i for k, _, c in got if k in ("transition", "selectionDivergence", "simultaneousDivergence", "simultaneousConvergence") for i in json.loads(c)["from"]}
            for s in steps:
                if s["id"] not in used:
                    hit("STEP-04", path, f"step {s['name']} has no way out")
        for kind, place, code in got:
            if kind == "ask":
                hit(json.loads(code)[0], place, json.loads(code)[1])
            elif kind == "unread":
                hit("LIFE-02", place, f"not read: {code}. Read it yourself")
            elif kind == "rung":
                for op, arg in re.findall(r"\b([A-Z]{2,5})\(([^()]*(?:\([^()]*\)[^()]*)*)\)", code):
                    t = arg.split(",")[0].strip()
                    names.add(t)
                    if op == "OTE":
                        writes.setdefault(t.upper(), []).append(place)
                    elif op == "OTL":
                        sets.setdefault(t.upper(), []).append(place)
                    elif op == "OTU":
                        resets.add(t.upper())
                    elif op == "DIV":
                        hit("VALUE-08", place, f"DIV by {arg.split(',')[1].strip() if ',' in arg else '?'}: what if it is zero?")
                    elif op in ("EQU", "NEQ") and re.search(r"\d\.\d", arg):
                        hit("VALUE-09", place, f"{op}({arg}) waits for an exact number")
                    elif op == "AFI":
                        hit("WRITE-06", place, "AFI: a rung that was switched off")
                    elif op == "MOV" and re.search(r"\.PRE$", arg.split(",")[-1].strip(), re.I):
                        hit("VALUE-10", place, f"{arg}: is the preset checked before?")
                    elif op == "JSR" and re.search(r"\b(XIC|XIO|EQU|GRT|LES)\(", code):
                        hit("WRITE-03", place, f"{t} is only called sometimes. What do its outputs do in between?")
            elif kind == "coil":
                d = json.loads(code)
                names.add(d["name"])
                if d["storage"] == "set":
                    sets.setdefault(d["name"].upper(), []).append(place)
                elif d["storage"] == "reset":
                    resets.add(d["name"].upper())
                else:
                    writes.setdefault(d["name"].upper(), []).append(place)
            elif kind == "outVariable":
                writes.setdefault(json.loads(code)["name"].upper(), []).append(place)
            elif kind == "st":
                look_st(place, code, hit, writes, sets, resets, names)
    for n, where in writes.items():
        if len(where) > 1:
            hit("WRITE-01", ", ".join(dict.fromkeys(where)), f"{n} is written in {len(where)} places. Which one wins?")
    for n, where in sets.items():
        if n not in resets:
            hit("WRITE-02", where[0], f"{n} is latched on, and nothing here takes it off")
        if len(writes.get(n, ())) == 1:
            hit("WRITE-01", where[0], f"{n} is latched and also written directly")
    for n in sorted(names):
        if WORDS.search(n):
            hit("WRITE-06", "names", f"{n} sounds like a test, a bypass or a force. Is it in the plant version, and who can set it?")
    all_ = {n.upper() for n in names} | set(writes) | set(sets)
    for n in sorted(set(writes) | set(sets)):
        for a, b in OPPOSITE:
            other = re.sub(rf"(?<![A-Z]){a.upper()}(?![A-Z])|(?<=_){a.upper()}|{a.upper()}(?=_|$)", b.upper(), n)
            if other != n and other in all_ and other in set(writes) | set(sets):
                hit("PAIR-01" if a in ("open", "opn") else "PAIR-02" if a in ("fwd", "forward") else "PAIR-04", "names", f"{n} and {other} look opposite. Put them on the list as an element, and prove that they are never on together")
    return list(dict.fromkeys(out))


def look_st(place, code, hit, writes, sets, resets, names):
    clean = re.sub(r"\(\*.*?\*\)|//[^\n]*", lambda m: re.sub(r"[^\n]", " ", m[0]), code, flags=re.S)
    try:
        units = X.Reader(code).units()
    except X.Unknown as exc:
        units = None
        hit("LIFE-02", place, f"this reader does not know all of it ({exc}), so only simple patterns were looked for. Read the rest yourself")
    if units:
        for u in units.values():
            types = {x["name"]: x["type"] for x in u["vars"]}
            names.update(types)
            state_ = {"top": 0}

            def walk(body, depth, top):
                for i, s in enumerate(body):
                    t = i if depth == 0 else top
                    if s[0] == "set":
                        n = X.root(s[1])
                        writes.setdefault((u["name"], n, t), s[3])
                        if s[2] == ("num", True) and depth:
                            sets.setdefault(n, []).append(f"{place} line {s[3]}")
                        else:
                            resets.add(n)
                        if s[2][0] == "op" and s[2][1] == "+" and s[2][2][:2] == ("var", n) and not state_.get("edge"):
                            hit("TIME-02", f"{place} line {s[3]}", f"{n} counts up. Once for each event, or in every scan?")
                        see(s[2], s[3], types)
                    elif s[0] == "if":
                        for c, b in s[1]:
                            see(c, s[3], types)
                            keep, state_["edge"] = state_.get("edge"), state_.get("edge") or ".Q" in str(c) or "'Q'" in str(c)
                            walk(b, depth + 1, t)
                            state_["edge"] = keep
                        walk(s[2], depth + 1, t)
                    elif s[0] == "case":
                        if s[3] is None:
                            hit("STEP-01", f"{place} line {s[4]}", "CASE without ELSE: what happens with a number that is not there?")
                        for _, b in s[2]:
                            walk(b, depth + 1, t)
                        walk(s[3] or [], depth + 1, t)
                    elif s[0] in ("while", "repeat"):
                        hit("START-06", f"{place} line {s[3]}", "a loop whose length depends on data")
                        walk(s[2], depth + 1, t)
                    elif s[0] == "for":
                        walk(s[5], depth + 1, t)
                    elif s[0] == "fb":
                        if depth:
                            hit("WRITE-03", f"{place} line {s[4]}", f"{s[1]} is only called sometimes. Its timers and outputs stand still in between")
                        for n, e in s[2]:
                            if n == "PT" and e[0] != "num":
                                hit("VALUE-10", f"{place} line {s[4]}", f"{s[1]}: is the preset checked before?")
                        for _, e in s[3]:
                            writes.setdefault((u["name"], X.root(e), t), s[4])

            def see(e, line, types):
                if e[0] == "op":
                    if e[1] in ("/", "MOD") and e[3][0] != "num":
                        hit("VALUE-08", f"{place} line {line}", "a division: what if the divisor is zero?")
                    if e[1] in ("=", "<>") and any(x[0] == "num" and isinstance(x[1], float) or x[0] == "var" and types.get(x[1]) in ("REAL", "LREAL") for x in e[2:4]):
                        hit("VALUE-09", f"{place} line {line}", "a comparison waits for an exact number")
                if e[0] == "[]" and e[2][0] != "num":
                    hit("VALUE-16", f"{place} line {line}", "the index comes from a value: is it checked against both ends?")
                for x in e[1:]:
                    for y in x if isinstance(x, list) else [x]:
                        if isinstance(y, tuple):
                            see(y, line, types)
            walk(u["body"], 0, 0)
        by = {}
        for k in [k for k in writes if isinstance(k, tuple)]:
            by.setdefault(k[1], []).append(f"{place} line {writes.pop(k)}")
        for n, where in by.items():
            writes.setdefault(n, []).extend(where)
    else:
        for m in re.finditer(r"([A-Za-z_][\w.]*)\s*:=\s*([^;]+);", clean):
            names.add(m[1])
        for m in re.finditer(r"/\s*([A-Za-z_][\w.]*)", clean):
            hit("VALUE-08", f"{place} line {clean[:m.start()].count(chr(10)) + 1}", f"division by {m[1]}: what if it is zero?")
        for m in re.finditer(r"\bCASE\b(?:(?!\bEND_CASE\b).)*\bEND_CASE\b", clean, re.S | re.I):
            if not re.search(r"\bELSE\b", re.sub(r"\bIF\b.*?\bEND_IF\b", "", m[0], flags=re.S | re.I), re.I):
                hit("STEP-01", f"{place} line {clean[:m.start()].count(chr(10)) + 1}", "CASE without ELSE")
        for m in re.finditer(r"\b(WHILE|REPEAT)\b", clean, re.I):
            hit("START-06", f"{place} line {clean[:m.start()].count(chr(10)) + 1}", "a loop whose length depends on data")


def record_look(v, a, by):
    if by == "agent":
        K.stated(by, a.model, a.session)
    listed = [{n for x in e["signals"].values() for y in x.split(",") for n in names_in(y)} for e in v.all("element").values()]
    known = lambda t: any({t.split(" and ")[0].upper(), t.split(" and ")[1].split(" look")[0].upper()} <= s for s in listed)
    rows, files = [r for r in look(a.files) if " look opposite" not in r[2] or not known(r[2])], [{"file": os.path.basename(p), "path": os.path.abspath(p), "sha256": print_of(p)} for p in a.files]
    d = {"files": files, "who": a.by, "by": by, "on": today().isoformat(), "found": [{"condition": i, "place": p, "what": t, "fingerprint": digest([v.setting("project"), i, t])[:16]} for i, p, t in rows], "answers": (v.get("look", "last") or {}).get("answers", {})}
    v.put("look", "last", d, a.by, by, "logic looked through")
    return d


def answer(v, a, by):
    """What somebody found out about a question from look."""
    d = v.get("look", "last")
    hit = [f for f in (d or {"found": []})["found"] if f["fingerprint"].startswith(a.finding.lower())]
    if len(hit) != 1:
        raise Refused(f"no single finding {a.finding}; see todo")
    d["answers"][hit[0]["fingerprint"]] = dict(K.said(a, by, 5), result=a.result)
    v.put("look", "last", d, a.by, by, f"answered: {a.result}")
    return hit[0]


def questions(v):
    d = v.get("look", "last") or {"found": [], "answers": {}}
    return [(f, d["answers"].get(f["fingerprint"])) for f in d["found"]]


# ---------- trying it
def note(v, x, res, text, a, by, how, evidence, more=None):
    for s in x["seen"]:
        if s["how"] == how:
            s["current"] = False        # only the newest look of each kind counts
    x["seen"].append({"n": len(x["seen"]) + len(x["tests"]) + 1, "result": res, "text": text, "how": how, "who": a.by, "by": by, "model": a.model, "on": today().isoformat(), "evidence": evidence, "current": True, "way": more})
    v.put("never", x["id"], x, a.by, by, f"{how}: {res}")


def times(ms):
    return f"{ms / 1000:g} s" if ms >= 1000 else f"{ms:g} ms"


def way_text(way):
    out, last = [], {}
    for i, s in enumerate(way, 1):
        new = {k: x for k, x in s["inputs"].items() if last.get(k, "") != x} if last else {k: x for k, x in s["inputs"].items() if x not in (False, 0, 0.0)}
        out.append(f"{i}. " + ("power is lost and comes back" if s["restart"] else f"after {times(s['after_ms'])}" if s["after_ms"] else "in the next scan" if i > 1 else "at the start") + ": " + (", ".join(f"{k} = {str(x).upper() if isinstance(x, bool) else x}" for k, x in new.items()) or ("all inputs off" if not last else "no input changes")))
        last = s["inputs"]
    return out


def prove(v, a, by):
    if by == "agent":
        K.stated(by, a.model, a.session)
    with open(a.file, "rb") as fh:
        try:
            got = PF.searchable(a.file, fh.read(F.LIMIT), F.xml)
        except PF.Closed as exc:
            raise Refused(f"{os.path.basename(a.file)}: {exc}") from exc
    for k, why in got["left"].items():
        print(f"Not searched: {k}: {why}")
    given = {k.upper(): [json.loads(y.lower()) for y in x.split(",")] for k, x in pairs(a.values).items()}
    ways, ready, left = [], [], []
    main = a.program
    for label, text, units in got["ways"]:
        progs = [u for u in (units or {}).values() if u.kind == "PROGRAM"]
        if not main and len(progs) > 1:         # the program that writes the signals of the list
            asked = {PF.D.flat(z) for x, e, _, _ in order(v, a.element) for y in e["signals"].values() for z in re.findall(r"[A-Za-z_%][\w.:\[\]]*", y)}
            count = sorted(((len(asked & u.written), u.name) for u in progs), reverse=True)
            if not count[0][0] or count[0][0] == count[1][0]:
                raise Refused("name one program with --program: " + ", ".join(u.name for u in progs))
            main = count[0][1]
            print(f"Searched: program {main}. Others in the file: {', '.join(n for _, n in count[1:])}")
        m = X.Machine(text, main)
        ways.append((label, text, m, (units or {}).get(m.main["name"]), units or {}))
    m = ways[0][2]
    if len(ways) > 1:
        print("Charts do not run alike on all platforms, so each condition is searched " + " and ".join(w[0] for w in ways))

    def plain(x):
        """Names as Motor.Run, DB1.Start or Step3.X, as they are called in the translated logic."""
        def one(z):
            n = PF.D.flat(z[0])
            return z[0] if z[0].split(".")[0].upper() in m.mem else n if n in m.mem else n + "_" if n + "_" in m.mem else z[0]
        return re.sub(r"(?<![\w#.])\"?[A-Za-z_%][\w:]*\"?(?:[.:\[]\"?\w+\"?\]?)+", one, x)
    for x, e, st, _ in order(v, a.element):
        if x["choice"]:
            continue
        if ways[0][3]:
            e = dict(e, signals={k: plain(y) for k, y in e["signals"].items()})
        w, why = reader(x, e)
        if not w:
            left.append((x["id"], why))
        elif w.used - set(m.mem):
            left.append((x["id"], "not in this logic: " + ", ".join(sorted(w.used - set(m.mem)))))
        elif "fault?" in about(x).get("when", "") and "fault" not in e["signals"] or not w.used & m.written:
            left.append((x["id"], "the plant decides about it, not the logic. Give the signal `fault`, so the reaction can be tried"))
        else:
            need = m.cone(w.used)
            own = ways[0][3]
            lost = sorted(need & own.dirty) if own else []
            others = sorted(f"{n} is also written by {o.name}" for o in ways[0][4].values() if own and o is not own and o.kind == "PROGRAM" for n in need & o.written if own.vars.get(n, {}).get("where") == "VAR_EXTERNAL")
            if lost:
                left.append((x["id"], f"it depends on {', '.join(own.raw.get(n, n) for n in lost[:4])}, and something that writes it is not understood: {'; '.join(dict.fromkeys(own.why)) or 'see above'}"))
            elif others:
                left.append((x["id"], f"{'; '.join(others[:3])}. The search follows one program at a time"))
            else:
                ready.append((x, e, w, bool(own) and bool(got["left"]) and any(own.vars.get(n, {}).get("where") == "VAR_EXTERNAL" for n in need)))
    ev = {"file": os.path.basename(a.file), "path": os.path.abspath(a.file), "sha256": print_of(a.file)}
    if not ready:
        return [], left, {}, None
    done, faults, end = [], {}, time.monotonic() + a.seconds
    for n_, (x, e, w, part_) in enumerate(ready):       # one at a time, so that one hard question does not use up the time of the others
        share_ = max((end - time.monotonic()) / (len(ready) - n_) / len(ways), 3)
        results = []
        for label, text, _, _, _ in ways:
            r = X.explore(text, [reader(x, e)[0]], main, given, a.grid, a.most, seconds=share_)
            faults.update(r["faults"])
            results.append((label, r))
            if 0 in r["found"]:
                break
        label, r = results[-1]
        size = f"{r['states']} states, {r['scans']} scans" + (f", time in steps of {times(r['grid'])}" if r["grid"] else "") + (f", numbers tried around their limits: {', '.join(r['sampled'])}" if r["sampled"] else "")
        if 0 in r["found"]:
            way = r["found"][0]
            note(v, x, "happens", f"{ev['file']}: happens in scan {len(way)}" + (f", {label}" if label else "") + ": " + "; ".join(f"{k}={str(y).upper() if isinstance(y, bool) else y}" for k, y in way[-1]["shows"].items()), a, by, "logic", ev, way_text(way))
        elif any(r["never_near"] for _, r in results):
            near_ = next(r["never_near"][0] for _, r in results if r["never_near"])
            note(v, x, "not seen", f"{ev['file']}: the search never saw {' or '.join(near_)}, so it shows nothing. Check the signal names", a, by, "logic", ev)
        elif all(r["whole"] for _, r in results) and not part_:
            note(v, x, "no way in logic", f"{ev['file']}: every state that the logic can reach was tried. {size}", a, by, "logic", ev)
        elif part_ and all(r["whole"] for _, r in results):
            note(v, x, "not seen", f"{ev['file']}: this program has no way to it, but other programs in the file were not read, and may write the same variables. {size}", a, by, "logic", ev)
        else:
            note(v, x, "not seen", f"{ev['file']}: the search ended before every state was tried. {size}", a, by, "logic", ev)
        done.append((x["id"], x["seen"][-1]))
    if m.risky():       # the places where the logic itself can stop the controller
        faults.update(X.explore(ways[0][1], [], main, given, a.grid, a.most, seconds=min(share_, 30))["faults"])
    if faults:
        e = {f: way_text(w) for f, w in faults.items()}
        v.put("fault", ev["file"], {"file": ev, "faults": e, "who": a.by, "on": today().isoformat()}, a.by, by, "the logic stops or destroys a value")
    elif v.get("fault", ev["file"]):
        v.put("fault", ev["file"], {"file": ev, "faults": {}, "who": a.by, "on": today().isoformat()}, a.by, by, "no fault any more")
    return done, left, {f: way_text(w) for f, w in faults.items()}, len(done)


def value(t):
    t = t.strip()
    if t.upper() in ("TRUE", "ON", "FALSE", "OFF"):
        return t.upper() in ("TRUE", "ON")
    try:
        x = float(t.replace(",", "."))
        return bool(x) if t in ("0", "1") else x
    except ValueError:
        return t


def seconds_of(t):
    try:
        return float(t.replace(",", "."))
    except ValueError:
        d = dt.datetime.fromisoformat(t.strip().replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).timestamp()


def watch(v, a, by):
    """A recording: the first column is the time, each other column a signal. An empty cell keeps the last value."""
    if by == "agent":
        K.stated(by, a.model, a.session)
    places(a.where)
    with open(a.file, encoding="utf-8-sig", newline="") as fh:
        body = fh.read()
    raw = list(csv.reader(io.StringIO(body), delimiter=max(";\t,", key=body.split("\n")[0].count)))
    if len(raw) < 3:
        raise Refused(f"{a.file} has fewer than two rows")
    head, env, rows, last = [h.strip().upper() for h in raw[0]], {}, [], None
    for n, r in enumerate(raw[1:], 2):
        if not any(r):
            continue
        t = seconds_of(r[0])
        if last is not None and t < last:
            raise Refused(f"row {n}: time runs backward. Is it sorted, and did the clock change?")
        env = {**env, **{h: value(c) for h, c in zip(head[1:], r[1:]) if c.strip()}}
        rows.append((t, dict(env, **{X.FIRST: False}), n))
        last = t
    gaps = [b[0] - a_[0] for a_, b in zip(rows, rows[1:])]
    usual = sorted(gaps)[len(gaps) // 2]
    ev, done, left = {"file": os.path.basename(a.file), "path": os.path.abspath(a.file), "sha256": sha(a.file)}, [], []
    for x, e, st, _ in order(v, a.element):
        if x["choice"]:
            continue
        w, why = reader(x, e)
        if not w or w.used - set(head[1:]):
            left.append((x["id"], why or "not in the recording: " + ", ".join(sorted(w.used - set(head[1:])))))
            continue
        hit, before = None, None
        for t, env, n in rows:
            if w.used - set(env):
                continue
            if w.step(env, 0 if before is None else (t - before) * 1000):
                hit = (t, env, n)
                break
            before = t
        if hit:
            note(v, x, "happens", f"{ev['file']} row {hit[2]}, at {raw[hit[2] - 1][0]}: " + "; ".join(f"{k}={str(hit[1][k]).upper() if isinstance(hit[1][k], bool) else hit[1][k]}" for k in sorted(w.used)), a, by, "record", ev)
        elif w.never_near():
            note(v, x, "not seen", f"{ev['file']}: {' and '.join(w.never_near())} never came up, so the recording shows nothing about it", a, by, "record", ev)
        else:
            note(v, x, "not seen", f"{ev['file']}: {len(rows)} rows, {rows[-1][0] - rows[0][0]:g} s, usually {usual:g} s apart, from {a.where}. Shorter events are not in it", a, by, "record", ev)
        done.append((x["id"], x["seen"][-1]))
    return done, left, usual


def test(v, a, by):
    x, e = one(v, a.id)
    if x["class"] == "procedural":
        raise Refused(f"{x['id']}: no test can show it. A person does it, and uses confirm")
    t = K.said(a, by, 5)
    if same(a.by, e["built_by"]):
        raise Refused(f"{a.by} built it; somebody else has to try")
    places(a.where)
    if production(a.where) and by == "agent":
        raise Refused("an AI does not test in production. A person does, with a written approval")
    if production(a.where) and not a.approved_by:
        raise Refused("a test in production needs --approved-by with the person who approved it in writing, for this test and time")
    if e["safety"] and a.result == "pass" and by == "agent":
        raise Refused(f"{e['id']} touches safety. A person records that its test passed")
    if a.result == "pass" and state(x, e)[0] == "happens" and not a.fixed:
        raise Refused(f"it was made to happen: {state(x, e)[1]}. Say with --fixed what was changed since then")
    x["tests"].append(dict(t, n=len(x["seen"]) + len(x["tests"]) + 1, result=a.result, where=a.where, approved_by=a.approved_by, fixed=a.fixed, evidence=K.proof(a.evidence)))
    v.put("never", x["id"], x, a.by, by, f"tried: {a.result}")
    return x, e


def confirm(v, a):
    x, e = one(v, a.id)
    if x["class"] == "technical":
        raise Refused(f"{x['id']} is technical. A test shows it, not a confirmation")
    if x["class"] == "partial" and state(x, e)[0] not in ("supporting evidence", "confirmed"):
        raise Refused(f"{x['id']}: the part that can be tested comes first")
    until = Q.day(a.until)
    if until < today() or (until - today()).days > 400:
        raise Refused("--until has to be a date within the next 13 months, so somebody looks again")
    x["manual"] = dict(K.said(a, "person", 5), until=until.isoformat(), evidence=K.proof(a.evidence))
    v.put("never", x["id"], x, a.by, "person", "manual action done")
    return x["id"]


# ---------- with the other skills
def skills(x, e):
    """Which skills go deeper into it."""
    out = [LANGS[e["language"]]] if e["language"] in LANGS else []
    out += [p for p in e["parts"]] + ([DEEPER[e["kind"]]] if e["kind"] in DEEPER else [])
    if e["safety"] and e["kind"] != "protection":
        out.append("logic-testing:safety-logic")
    return list(dict.fromkeys(out))


def manual_actions(v):
    out = []
    for x, e, st, why in order(v):
        if st in ("manual action", "supporting evidence"):
            c = about(x)
            out.append({"id": x["id"], "fingerprint": digest([v.setting("project"), "never", x["id"]])[:16], "class": x["class"], "standard": "What must never happen", "requirement": x["id"], "owner": e["owner"], "title": f"Human manual action: {e['id']}: {x['never']}"[:300], "what": c["test"], "supporting_evidence": why if st == "supporting evidence" else "", "crosswalk": near(c)})
    return out


@attribution.traced
def share(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    exposure.keep_private(a.out)
    n, rows = {}, [r for r in order(v) if r[2] not in GOOD]

    def out(file, head, lines):
        n[file] = len(lines)
        with open(os.path.join(a.out, file), "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(head)
            w.writerows(lines)
    parts = lambda e: ";".join(STACK[p]["name"].split(" (")[0] for p in e["parts"])
    pr = lambda e: LEVEL[e["harm"]]
    tech = [r for r in rows if r[0]["class"] != "procedural" and r[2] != "supporting evidence"]
    out("never-list.csv", ["id", "element", "must_never_happen", "what_it_does", "worst_consequence", "state", "why", "what_prevents_it", "test", "owner", "built_by", "crosswalk"], [[x["id"], f"{e['id']} {e['what']}", x["never"], about(x)["effect"], e["harm"], st, why, about(x)["prevent"], about(x)["test"], e["owner"], e["built_by"], near(about(x))] for x, e, st, why in order(v)])
    out("requirements.csv", ["id", "text", "kind", "priority", "level", "crosswalk"], [[x["id"], f"{e['id']} ({e['what']}): this shall never happen: {x['never']}." + (f" It shall not last longer than {reader(x, e)[0].for_ms / 1000:g} s." if reader(x, e)[0] and reader(x, e)[0].for_ms and not reader(x, e)[0].window else ""), "safety" if e["safety"] else "requirement", pr(e), "", near(about(x))] for x, e, st, _ in order(v) if st != "not applicable" and x["class"] == "technical"])
    out("test-cases-for-fat-and-sat.csv", ["id", "element", "try_to_make_this_happen", "how", "expected", "consequence", "not_by", "where", "result", "seen", "by", "evidence"], [[x["id"], f"{e['id']} {e['what']}", x["never"], about(x)["test"], "It cannot be made to happen, or the stated reaction comes in time", e["harm"], e["built_by"], "test bench, simulation or factory first", "", "", "", ""] for x, e, st, _ in tech])
    out("work-for-verification.csv", ["id", "work", "who", "result", "priority", "crosswalk"], [[x["id"], f"{e['id']} ({e['what']}) must never come to this: {x['never']}. {about(x)['test']}", e["built_by"], why if st != "open" else "not checked yet", pr(e), near(about(x))] for x, e, st, why in tech])
    out("needs-for-validation.csv", ["id", "kind", "need", "user", "situation", "covered_by", "parts", "stage", "priority", "crosswalk"], [[x["id"], "safety" if e["safety"] else "scenario", f"{x['never']}: people notice it in time and know what to do", "The people who work with it", about(x)["test"], "", parts(e), "", pr(e), near(about(x))] for x, e, _, _ in rows if e["kind"] in ("hmi", "alarm", "mode", "ai", "system", "command") and x["class"] != "procedural"])
    out("requests-for-dynamic-testing.csv", ["id", "element", "must_never_happen", "how_to_try", "parts", "where_it_runs", "test_where", "production_needs", "approved_by_person", "crosswalk"], [[x["id"], f"{e['id']} {e['what']}", x["never"], about(x)["test"], parts(e), e["where"], "development or test", "a written approval by a person, for this test and time", "", near(about(x))] for x, e, _, _ in tech])
    out("requests-for-safety.csv", ["id", "element", "question", "where_it_runs", "confirmed_by_functional_safety", "crosswalk"], [[x["id"], f"{e['id']} {e['what']}", f"Can this happen, and what does the safety function do then? {x['never']}", e["where"], "", near(about(x))] for x, e, _, _ in rows if e["safety"]])
    out("cases-for-corrective-action.csv", ["id", "kind", "what", "when", "where", "lens", "severity", "parts", "items", "crosswalk"], [[x["id"], "safety-gap" if e["safety"] else "failed-test", f"{e['id']}: {x['never']}. {why}", (x["tests"] + x["seen"])[-1]["on"], e["where"], "security;quality" + (";safety" if e["safety"] or e["harm"] in ("injury", "environment") else ""), pr(e), parts(e), "", near(about(x))] for x, e, st, why in rows if st == "happens"])
    acts = manual_actions(v)
    out("manual-actions-for-people.csv", ["id", "class", "what_must_never_happen", "what_a_person_does", "supporting_evidence", "owner", "crosswalk", "done_by", "done_on", "evidence"], [[x["id"], x["class"], x["title"].split(": ", 1)[1], x["what"], x["supporting_evidence"], x["owner"], x["crosswalk"], "", "", ""] for x in acts])
    with open(os.path.join(a.out, "change-checks.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "plc-logic-engineering", "changes": [], "checks": [], "manual_actions": acts}, fh, indent=2, ensure_ascii=False)
    if a.poam:
        got = Tracker(a.poam).load(os.path.join(a.out, "change-checks.json"), a.by, by)
        n[f"POA&M {os.path.basename(a.poam)}"] = ", ".join(f"{k} {y}" for y, k in got.items()) or "nothing new"
    return n


def collect(v, a, by):
    out, have = [], v.all("never")
    if a.poam:
        t = Tracker(a.poam)
        for x in manual_actions(v):
            for d in t.manual_done(x["fingerprint"]):
                y = have[x["id"]]
                y["manual"] = {"observed": d["observed"], "who": d["who"], "by": "person", "model": None, "session": None, "on": d["on"], "until": d["until"], "evidence": None}
                v.put("never", y["id"], y, a.by, by, "manual action done, from the POA&M")
                out.append(f"{y['id']}: confirmed, {d['who']}")
    for path, tool, good in ((a.verification, "independent-verification", "verified"), (a.validation, "validation", "validated")):
        for c in K.report_of(path, tool)["claims"] if path else []:
            x = have.get(c["id"])
            res = {good: "pass", "failed": "fail"}.get(c["state"])
            got = [r for k in c["checks"] for r in k["results"]]
            if not x or not res or not got or x["class"] == "procedural":
                continue
            r = next((r for r in got if r["result"] == res), got[-1])
            e, text = v.get("element", x["element"]), f"{c['state']} by {tool}: {r['observed']}"
            if x["tests"] and x["tests"][-1]["observed"] == text:
                continue
            if res == "pass" and same(r["who"], e["built_by"]):
                out.append(f"{x['id']}: NOT taken. {r['who']} built it")
            elif res == "pass" and e["safety"] and r["kind"] != "person":
                out.append(f"{x['id']}: NOT taken. It touches safety, so a person has to try it")
            else:
                x["tests"].append({"observed": text, "who": r["who"], "by": r["kind"], "model": None, "session": None, "on": today().isoformat(), "n": len(x["seen"]) + len(x["tests"]) + 1, "result": res, "where": f"as {tool} recorded", "approved_by": None, "fixed": None, "evidence": {"file": os.path.basename(path), "sha256": sha(path)}})
                v.put("never", x["id"], x, a.by, by, f"tried: {res}, from {tool}")
                out.append(f"{x['id']}: {res}, {r['who']}")
    return out


def problems(v):
    """What goes on the punch list: conditions that happen, faults of the logic, answers that say yes, protection that is shared."""
    es = v.all("element")
    for x, e, st, why in order(v):
        if st == "happens":
            c = about(x)
            way = next((s["way"] for s in reversed(x["seen"]) if s.get("way")), None)
            yield {"fp": ["never-item", x["id"]], "id": x["id"], "title": f"{e['id']}: {x['never']}. {why}", "rule": x["condition"] or "OWN", "file": e["id"], "level": LEVEL[e["harm"]], "safety": e["safety"] or e["harm"] in ("injury", "environment"), "where": e["where"], "crosswalk": near(c), "fix": (c["prevent"] + ". " if c["prevent"] else "") + f"Design rule {c['rules'][0]}: {RULES[c['rules'][0]]['rule']}" + (" It happens like this: " + " ".join(way) if way else "")}
    worst = min((e["harm"] for e in es.values() if e["kind"] in ("controller", "program", "system")), key=HARM.get, default="equipment")
    for f in v.all("fault").values():
        for text in f["faults"]:
            yield {"fp": ["fault", f["file"]["file"], text], "id": "VALUE-08" if "division" in text else "VALUE-16" if "index" in text else "START-06", "title": f"{f['file']['file']}: {text}", "rule": "VALUE-08" if "division" in text else "VALUE-16" if "index" in text else "START-06", "file": f["file"]["file"], "level": LEVEL[worst], "safety": False, "where": "", "crosswalk": near(LIB["VALUE-08"]), "fix": LIB["VALUE-08" if "division" in text else "VALUE-16" if "index" in text else "START-06"]["prevent"]}
    for q, ans in questions(v):
        if ans and ans["result"] == "problem":
            yield {"fp": ["look", q["fingerprint"]], "id": q["condition"], "title": f"{q['place']}: {q['what']} {ans['observed']}", "rule": q["condition"], "file": q["place"], "level": "high", "safety": False, "where": "", "crosswalk": near(LIB[q["condition"]]), "fix": LIB[q["condition"]]["prevent"]}
    for r in chains(v):
        if r["open"] or r["loop"] and {"rate"} & set(r["missing"]):
            yield {"fp": ["chain", *r["path"]], "id": "MEET-05" if r["loop"] else "MEET-01", "title": f"{chain_text(r)}: " + ("nothing on the way checks what comes" if r["open"] else "a loop, and nothing limits how much and how fast it changes"), "rule": "MEET-05" if r["loop"] else "MEET-01", "file": r["path"][-1], "level": LEVEL[r["harm"]], "safety": r["harm"] in ("injury", "environment"), "where": es[r["path"][-1]]["where"], "crosswalk": near(LIB["MEET-05" if r["loop"] else "MEET-01"]), "fix": LIB["MEET-05" if r["loop"] else "MEET-01"]["prevent"]}
    for s in shared(v):
        for p, g in s["guarded"]:
            yield {"fp": ["shared", s["name"], p, g], "id": "TRIP-05", "title": f"{p} protects {g}, and both need the {s['what']} {s['name']}. One failure takes both", "rule": "TRIP-05", "file": p, "level": LEVEL[es[g]["harm"]], "safety": True, "where": es[p]["where"], "crosswalk": near(LIB["TRIP-05"]), "fix": LIB["TRIP-05"]["prevent"]}


def push(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    t, out = Tracker(a.poam), []
    for p in problems(v):
        f = {"fingerprint": digest([v.setting("project"), *p["fp"]])[:16], "rule": f"PLC-{p['rule']}", "title": p["title"][:300], "file": p["file"], "line": 0, "crosswalk": p["crosswalk"]}
        r = t.seen(f, a.by, by, test_result="confirmed", suggested=p["level"], found_in=p["where"] or None, exact_fix=p["fix"][:1500])
        i = t.item(f["fingerprint"])
        if p["safety"] and i["safety"] != "yes":
            t.impact(f["fingerprint"], a.by, by, "it can hurt people or the environment, or touches a protection", safety="yes")
        out.append(f"{label(i['id'])}: {r}, {f['title'][:140]}")
    return out


def next_steps(v, folder):
    have, lines, done = W.built(), [], set()
    for x, e, st, why in order(v):
        if st in GOOD or st in ("manual action", "supporting evidence"):
            continue
        need = ["corrective-action:root-cause"] if st == "happens" else ["verification:independent"]
        for s in need + skills(x, e):
            if (e["id"], s) in done:
                continue
            done.add((e["id"], s))
            lines.append(f"{e['id']}  ->  {s}" + (f" ({have[s]})" if s in have else " (no skill yet, a person takes it)") + f": {x['never']}")
            if folder:
                exposure.keep_private(folder)
                path = os.path.join(folder, ".evidence.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"tool": "plc-logic-engineering", "finding": {"fingerprint": digest([v.setting("project"), "never-item", x["id"]])[:16], "rule": f"PLC-{x['condition'] or 'OWN'}", "title": f"{x['id']}: {x['never']}"[:300], "file": e["where"] or e["id"], "line": 0}}, fh)
                sys.stdout, keep = io.StringIO(), sys.stdout
                try:
                    chain.handoff(argparse.Namespace(evidence=path, needs=s, reason=x["never"], out=folder, no_wait=True))
                finally:
                    sys.stdout = keep
                    os.remove(path)
    return lines


def evidence_problems(v):
    out = []
    for x in v.all("never").values():
        for s in x["tests"] + [x["manual"] or {}]:      # recordings and logic may change; what somebody tested may not
            d = s.get("evidence")
            if not d or "path" not in d:
                continue
            if not os.path.exists(d["path"]):
                out.append(f"{x['id']}: the evidence {d['file']} is missing")
            elif print_of(d["path"]) != d["sha256"]:
                out.append(f"{x['id']}: the evidence {d['file']} was changed after it was recorded")
    return out


@attribution.traced
def report(v, folder):
    exposure.keep_private(folder)
    rows, bad, es = order(v), v.problems() + evidence_problems(v), v.all("element")
    n = {k: sum(r[2] == k for r in rows) for k in STATES}
    sh, qs, people, ch = shared(v), questions(v), manual_actions(v), chains(v)
    page = [f"# What must never happen: {v.setting('project')}", "", f"{now()}. **Made to happen: {n['happens']}. Shown that it cannot: {n['shown']}. No way in the logic, device not tested: {n['no way in logic']}. Not seen, which is no proof: {n['not seen']}. Nobody tried: {n['open']}. Waiting for a person: {len(people)}.**", "",
            f"The list was {'approved by ' + v.setting('approved') if v.setting('approved') else '**not approved** by a person'}. {sum(x['from'] != 'library' for x, *_ in rows)} lines come from people who know the plant.", "", "No percentage is given on purpose. The order is the worst that can really happen, not a score of a vulnerability.", "", "| State | Conditions | Meaning |", "|---|---|---|"] + [f"| {k.capitalize()} | {y} | {STATES[k]} |" for k, y in n.items() if y]
    hot = [r for r in rows if r[2] == "happens"]
    if hot:
        page += ["", "## It happens", ""]
        for x, e, _, why in hot:
            c = about(x)
            way = next((s["way"] for s in reversed(x["seen"]) if s.get("way")), None)
            page += [f"### {x['id']}: {x['never']}", "", f"- Worst consequence: **{e['harm']}**" + (", touches safety" if e["safety"] else ""), f"- What it does: {c['effect']}", f"- Seen: {why}"] + (["- The way to it, scan by scan:", ""] + [f"    {y}" for y in way] + [""] if way else []) + ([f"- **What prevents it:** {c['prevent']}"] if c["prevent"] else []) + [f"- What has to hold: {RULES[r]['rule']}" for r in c["rules"][:2]] + [""]
    for f in v.all("fault").values():
        if f["faults"]:
            page += ["", f"## The logic in {f['file']['file']} stops or destroys a value", ""] + [y for t, way in f["faults"].items() for y in [f"- **{t}**"] + [f"    {z}" for z in way]]
    if ch:
        page += ["", "## How AI, APIs, IoT and edge programs reach the plant", "", "A check that is named here was stated by somebody. It is not tested until its conditions are shown.", "", "| Way | Worst consequence | What is checked, and where | Not checked | Tested |", "|---|---|---|---|---|"] + [f"| {cell(chain_text(r))} | {r['harm']} | {'; '.join(c + ': ' + ', '.join(x) for c, x in r['checks'].items()) or '**nothing**'} | {', '.join(CHECKS[c] for c in r['missing']) or 'none'} | {'yes' if r['tested'] else '**no**'} |" for r in ch]
    if sh:
        page += ["", "## What one failure takes with it", "", "| Shared | Name | Elements | Protection and what it guards |", "|---|---|---|---|"] + [f"| {s['what']} | {cell(s['name'])} | {', '.join(s['elements'])} | {'**' + '; '.join(f'{p} and {g}' for p, g in s['guarded']) + '**' if s['guarded'] else ''} |" for s in sh]
    if qs:
        page += ["", "## Questions about the logic", "", "A pattern is not a defect. Somebody reads the place and answers.", "", "| Place | Question | Condition | Answer |", "|---|---|---|---|"] + [f"| {cell(q['place'])} | {cell(q['what'])} | {q['condition']} {cell(LIB[q['condition']]['never'])} | {cell(ans['result'] + ': ' + ans['observed'] + ' (' + ans['who'] + ')') if ans else '**open**'} |" for q, ans in qs]
    if people:
        page += ["", "## Human manual actions", "", "| Condition | Class | What a person does | Supporting evidence |", "|---|---|---|---|"] + [f"| {cell(x['title'].split(': ', 1)[1])} | {x['class']} | {cell(x['what'])} | {cell(x['supporting_evidence']) or 'none'} |" for x in people]
    for e in sorted(es.values(), key=lambda e: HARM[e["harm"]]):
        page += ["", f"## {e['id']}: {e['what']}", "", f"{KINDS[e['kind']]}. Worst consequence: {e['harm']}{', touches safety' if e['safety'] else ''}. Built by {e['built_by']}. Skills that go deeper: {', '.join(f'`{s}`' for s in skills(None, e)) or 'none'}.", "", "| Must never happen | State | Seen | What prevents it | Test | Practice or requirement: ID and official name |", "|---|---|---|---|---|---|"]
        for x, _, st, why in [r for r in rows if r[1]["id"] == e["id"]]:
            close = "<br>".join(f"**{y.partition(': ')[0]}:** {cell(y.partition(': ')[2])}" for y in near(about(x)).split(" | "))
            page.append(f"| {x['id']}: {cell(x['never'])}{'' if x['from'] == 'library' else ' (said by ' + cell(x['from']) + ')'} | {st if st in GOOD else '**' + st + '**'} | {cell(why)[:300]} | {cell(about(x)['prevent'])} | {cell(about(x)['test'])} | {close} |")
    used = list(dict.fromkeys(r for x, *_ in rows for r in about(x)["rules"]))
    page += ["", "## Crosswalk of the design rules", ""] + W.cross_table(used) if used else []
    page += ["", "## Limits of this report", "", "- The list is as good as the people who were asked. What nobody thought of is not on it.", "- The search reads a model of the logic: no wiring, no device, no other program that writes the same tags, and numbers only around their limits.", "- A recording shows what happened, not what can happen.", "- It supports your decision. It is not a hazard analysis, a safety validation or a certificate.", f"- History: {'complete, nothing was changed' if not bad else 'PROBLEM: ' + '; '.join(bad)}"]
    with open(os.path.join(folder, "never-list-report.md"), "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\n{3,}", "\n\n", "\n".join(page) + "\n"))
    with open(os.path.join(folder, "never-list-report.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "plc-logic-engineering", "project": v.setting("project"), "made": now(), "approved": v.setting("approved") or None, "history_problems": bad, "count": n, "elements": list(es.values()), "shared": sh, "chains": ch, "faults": v.all("fault"), "questions": [dict(q, answer=ans) for q, ans in qs], "manual_actions": people, "conditions": [dict(x, state=st, why=why, crosswalk=crosswalk(about(x)), consequence=e["harm"], test=about(x)["test"], skills=skills(x, e)) for x, e, st, why in rows]}, fh, indent=2, ensure_ascii=False)
    good = bool(rows) and all(r[2] in GOOD for r in rows) and not bad and bool(v.setting("approved")) and all(ans for _, ans in qs) and not list(problems(v))
    return good, n


# ---------- the command line
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", help="the record of your project")
    sub = ap.add_subparsers(dest="do", required=True)
    who = argparse.ArgumentParser(add_help=False)
    who.add_argument("--by", required=True, help="name of the person or agent doing this")
    who.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
    who.add_argument("--model", help="the AI model, with its version")
    who.add_argument("--session", help="an ID for this AI session")
    who.add_argument("--role", choices=("functional-safety",), help="a role this person holds")
    sub.add_parser("library").add_argument("what", nargs="?")
    sub.add_parser("platforms").add_argument("what", nargs="?")
    sub.add_parser("init").add_argument("--project", required=True)
    for n in ("elements", "add"):
        sub.add_parser(n, parents=[who]).add_argument("file")
    sub.add_parser("list").add_argument("element", nargs="?")
    p = sub.add_parser("choose", parents=[who]); p.add_argument("id"); p.add_argument("kind", choices=("not-applicable",)); p.add_argument("--reason", required=True)
    sub.add_parser("approve", parents=[who])
    sub.add_parser("look", parents=[who]).add_argument("files", nargs="+")
    p = sub.add_parser("answer", parents=[who]); p.add_argument("finding"); p.add_argument("result", choices=("fine", "problem")); p.add_argument("--observed", required=True)
    p = sub.add_parser("prove", parents=[who]); p.add_argument("file"); p.add_argument("--program"); p.add_argument("--element"); p.add_argument("--values", help="values to try for a number, such as 'Level=0,50,101; Mode=0,1,2,9'"); p.add_argument("--grid", type=float, help="milliseconds: how finely time is moved. If empty, a quarter of the shortest time in the logic"); p.add_argument("--seconds", type=float, default=300, help="time for the whole search"); p.add_argument("--most", type=int, default=30000, help="states to keep")
    p = sub.add_parser("watch", parents=[who]); p.add_argument("file"); p.add_argument("--where", required=True); p.add_argument("--element")
    p = sub.add_parser("test", parents=[who]); p.add_argument("id"); p.add_argument("result", choices=("pass", "fail")); p.add_argument("--observed", required=True); p.add_argument("--evidence", required=True); p.add_argument("--where", required=True); p.add_argument("--approved-by"); p.add_argument("--fixed", help="what was changed since it was made to happen")
    p = sub.add_parser("confirm", parents=[who]); p.add_argument("id"); p.add_argument("--observed", required=True); p.add_argument("--evidence", required=True); p.add_argument("--until", required=True)
    p = sub.add_parser("share", parents=[who]); p.add_argument("--out", required=True); p.add_argument("--poam")
    p = sub.add_parser("collect", parents=[who])
    for n in ("poam", "verification", "validation"):
        p.add_argument("--" + n)
    sub.add_parser("push", parents=[who]).add_argument("--poam", required=True)
    for n in ("shared", "chain", "todo", "status", "audit"):
        sub.add_parser(n)
    sub.add_parser("next").add_argument("--handoffs")
    sub.add_parser("report").add_argument("--out", required=True)
    a, v = attribution.parse(ap), None
    try:
        if a.do == "library":
            print(library(a.what))
            return 0
        if a.do == "platforms":
            print(PF.listing(a.what))
            return 0
        if not a.db:
            raise Refused("give --db with the record of your project")
        v = Q.Record(a.db, a.do == "init")
        by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if by == "agent" and a.do in ("choose", "approve", "confirm"):
            raise Refused(f"only a person can do this: {a.do}")
        v.db.execute("BEGIN IMMEDIATE")
        code = act(v, a, by)
        v.db.execute("COMMIT")
        return code
    except (Refused, X.Unknown) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Refused: {'this reader does not know ' if isinstance(exc, X.Unknown) else ''}{exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error, ET.ParseError, csv.Error) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def lines(done, left):
    for id_, s in done:
        print(f"{id_}: {s['result'].upper() if s['result'] == 'happens' else s['result']}. {s['text']}")
        for y in s.get("way") or []:
            print(f"      {y}")
    if left:
        print(f"{len(left)} were not looked at here: " + "; ".join(f"{i} ({w})" for i, w in left[:12]) + (f"; and {len(left) - 12} more" if len(left) > 12 else ""))


def act(v, a, by):
    if a.do == "init":
        v.setting("project", a.project)
        v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. Keep it private and backed up: it says how to hurt the plant.")
    elif a.do == "elements":
        for e, n in elements(v, a, by):
            miss = [i for i in (x["id"] for x in v.all("never").values() if x["element"] == e["id"] and about(x).get("when") and not reader(x, e)[0])]
            print(f"{e['id']}: {n} conditions, worst consequence {e['harm']}" + (", touches safety" if e["safety"] else "") + (f". {len(miss)} could be looked for in logic or records with more signals: {'; '.join(i.removeprefix(e['id'] + '-') + ' ' + reader(v.get('never', i), e)[1] for i in miss[:3])}" if miss else ""))
    elif a.do == "add":
        for x in add(v, a, by):
            print(f"{x['id']}: {x['never']}")
    elif a.do == "list":
        for x, e, st, why in order(v, a.element):
            print(f"{x['id']:<18} {e['harm']:<11} {st.upper() if st == 'happens' else st:<16} {x['never']}")
    elif a.do == "choose":
        print(f"{choose(v, a)}: not applicable")
    elif a.do == "approve":
        approve(v, a)
        print("The never list is approved. A new element or condition ends the approval")
    elif a.do == "chain":
        rows = chains(v)
        for r in rows:
            print(f"{'OPEN  ' if r['open'] else 'LOOP  ' if r['loop'] else '      '}{chain_text(r)}  [{r['harm']}]\n        checked: " + ("; ".join(f"{c} by {', '.join(x)}" for c, x in r["checks"].items()) or "nothing") + (f". Not checked: {', '.join(CHECKS[c] for c in r['missing'])}" if r["missing"] else "") + ("" if r["tested"] else ". Not tested yet"))
        print("" if rows else "No way from AI, an API, an IoT device or an edge program was found. Fill in feeds for each element")
        return int(any(r["open"] or r["missing"] for r in rows))
    elif a.do == "shared":
        rows = shared(v)
        for s in rows:
            print(f"{s['what']} {s['name']}: {', '.join(s['elements'])}" + "".join(f"\n      {p} protects {g}, and this takes both" for p, g in s["guarded"]))
        print("" if rows else "Nothing shared was found. Fill in depends and guards for each element")
        return int(any(s["guarded"] for s in rows))
    elif a.do == "look":
        d = record_look(v, a, by)
        for f in d["found"]:
            print(f"{f['fingerprint'][:8]}  {f['condition']:<9} {f['place']}: {f['what']}")
        print(f"{len(d['found'])} questions. A pattern is not a defect: read each place, then use answer")
        return int(bool(d["found"]))
    elif a.do == "answer":
        f = answer(v, a, by)
        print(f"{f['condition']} {f['place']}: {a.result}")
    elif a.do == "prove":
        done, left, faults, _ = prove(v, a, by)
        lines(done, left)
        for f, way in faults.items():
            print(f"THE LOGIC FAILS: {f}")
            for y in way:
                print(f"      {y}")
        if not done:
            print("Nothing on the list can be looked for in this logic. Give each element its signals, with the names that the logic uses")
        return int(not done or bool(faults) or any(s["result"] == "happens" for _, s in done))
    elif a.do == "watch":
        done, left, usual = watch(v, a, by)
        lines(done, left)
        return int(not done or any(s["result"] == "happens" for _, s in done))
    elif a.do == "test":
        x, e = test(v, a, by)
        st, why = state(x, e)
        print(f"{x['id']}: {st}. {why}")
        return int(st == "happens")
    elif a.do == "confirm":
        print(f"{confirm(v, a)}: confirmed by {a.by} until {a.until}")
    elif a.do == "share":
        for k, n in share(v, a, by).items():
            print(f"{k}: {n}")
    elif a.do == "collect":
        print("\n".join(collect(v, a, by)) or "nothing new")
    elif a.do == "push":
        print("\n".join(push(v, a, by)) or "nothing for the POA&M")
    elif a.do == "todo":
        rows = [r for r in order(v) if r[2] not in GOOD]
        for x, e, st, why in rows:
            print(f"{x['id']} [{e['harm']}] {'HUMAN MANUAL ACTION' if st == 'manual action' else st.upper() if st == 'happens' else st}: {x['never']}\n      {why}\n      Test: {about(x)['test']}")
        qs = [q for q, ans in questions(v) if not ans]
        for q in qs:
            print(f"{q['fingerprint'][:8]} {q['condition']} {q['place']}: {q['what']}")
        if not v.setting("approved"):
            print("The list is not approved by a person yet")
        return int(bool(rows or qs) or not v.setting("approved"))
    elif a.do == "status":
        for e in sorted(v.all("element").values(), key=lambda e: HARM[e["harm"]]):
            c = [r[2] for r in order(v, e["id"])]
            print(f"{e['id']:<14} {e['harm']:<11} " + ", ".join(f"{k} {c.count(k)}" for k in STATES if k in c) + f"  {e['what'][:60]}")
        print(f"List approved: {v.setting('approved') or 'no'}")
    elif a.do == "audit":
        bad = v.problems() + evidence_problems(v)
        print("\n".join(dict.fromkeys(bad)) or "The history is complete, and every record and evidence file matches it")
        return int(bool(bad))
    elif a.do == "report":
        good, n = report(v, a.out)
        print(f"{a.out}/never-list-report.md and .json: " + ", ".join(f"{k} {y}" for k, y in n.items() if y))
        return 0 if good else 1
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "nothing to hand over")
    return 0


if __name__ == "__main__":
    sys.exit(main())
