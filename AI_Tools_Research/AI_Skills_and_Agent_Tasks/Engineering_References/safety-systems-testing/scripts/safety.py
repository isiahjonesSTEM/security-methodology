#!/usr/bin/env python3
"""Tests safety functions and safety systems: does each one bring the unit to its safe state, every time and in time, also when a part fails,
somebody bypassed something, or the control system is wrong? For SIS, safety PLC, machines, burners, fire and gas, relays and all other safety assets.

It reads files. Tests on real equipment run over the skill dynamic-testing, under an order that the functional safety person signs.

The library:
  safety.py library [GROUP or ID]                     what must never be so, how it is tried, and what prevents it
  safety.py always                                    eleven things that are always a finding
  safety.py areas | makers [NAME]

A project:
  safety.py --db s.db init --project NAME --areas process,burner
  safety.py --db s.db load functions|parts|limits|state FILE --by NAME        tables, see assets and references/formats.md
  safety.py --db s.db approve --role functional-safety --by PERSON            the list of functions is complete, as far as this person knows

Looking:
  safety.py --db s.db check                           compares everything that was loaded: requirement, time, numbers, versions, tests, bypasses
  safety.py --db s.db numbers [FUNCTION]              failure numbers by two ways, and the sum of the response time
  safety.py --db s.db prove LOGIC --by NAME           tries every input in every state against each function
  safety.py --db s.db chart CHART.csv LOGIC --by NAME compares a cause and effect chart with the logic, cell by cell
  safety.py --db s.db facts EXPORT.L5X --by NAME      lock, signature, standard tags in the safety program, safety part of a Rockwell export
  safety.py --db s.db compare OLD NEW --by NAME       what changed, which functions it touches, and which tests must be repeated

Answers:
  safety.py --db s.db worklist [--way S|F|B|P] [--function ID]
  safety.py --db s.db answer CHECK ok|problem --for ID[,ID]|all --observed TEXT --evidence FILE --by NAME      read in files (F) or shown by a person (P)
  safety.py --db s.db test CASE pass|fail --observed TEXT --evidence FILE --where PLACE [--order ID] --by NAME
  safety.py --db s.db choose CHECK --for ID --reason TEXT --role functional-safety --by PERSON                  it has no place here
  safety.py --db s.db decide RULE ABOUT --reason TEXT --evidence FILE --until DATE --role functional-safety --by PERSON

With the other skills:
  safety.py --db s.db cases [FUNCTION]                the tests for bench, FAT, SAT, window and proof test
  safety.py --db s.db share --out FOLDER --by NAME
  safety.py --db s.db collect [--dynamic FILE.csv] [--plc never-list-report.json] --by NAME
  safety.py --db s.db collect --requests requests-for-safety.csv --skill SKILL --by NAME       what another skill asks about safety
  safety.py --db s.db reply REQUEST --reason TEXT --evidence FILE --role functional-safety --by PERSON
  safety.py --db s.db push --poam poam.db --by NAME
  safety.py --db s.db todo | status | next [--handoffs FOLDER] | report --out FOLDER | audit

An agent adds --agent --model NAME --session ID --why REASON to every command that records something, or it is refused. People add --by, --why and --where. Everything is saved at once.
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
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "plc-logic-engineering", "scripts")]
try:
    import never_list as N      # the search, the readers of each platform, the record and the crosswalk are those of the PLC skill
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs plc-logic-engineering of the same catalog. Get the whole catalog.")
import exports as E     # noqa: E402
import figures as Z     # noqa: E402

K, Q, W, F, X, PF, Refused = N.K, N.Q, N.W, N.F, N.X, N.PF, N.Refused
Tracker, attribution, digest, exposure, label, now, same, sha, split, table, today, yes, cell, production, chain = N.Tracker, N.attribution, N.digest, N.exposure, N.label, N.now, N.same, N.sha, N.split, N.table, N.today, N.yes, N.cell, N.production, N.chain
ME, CAP = "safety-systems-testing", "logic-testing:safety-logic"
with open(os.path.join(HERE, "..", "assets", "checks.json"), encoding="utf-8") as _fh:
    BOOK = json.load(_fh)
LIB, GROUPS, AREAS = {c["id"]: c for c in BOOK["checks"]}, BOOK["groups"], BOOK["areas"]
ALWAYS = {x["key"]: x for x in BOOK["always"]}
WAYS = {"S": "search in the logic", "F": "files, settings and exports compared", "B": "bench or another approved place", "P": "a person shows it"}
HARM, LEVEL = N.HARM, N.LEVEL
STAGES = ("sensor", "logic", "output", "element", "network", "supply")
UNIT = "UNIT"
ID = re.compile(r"[A-Za-z0-9][\w.-]{0,40}$")
STATES = {"problem": "It is so, by comparison, search, test or a person", "tested": "Tried in an approved place, and it held", "searched": "The logic has no way to it. Wiring, devices and plant still need a test", "read": "Files or a person show it", "stand by": "A part is shown, and another way still has to follow", "not seen": "A search ended early or said nothing. No proof",
          "old": "It was shown before a change that touches it. Repeat it", "open": "Nobody looked yet", "not applicable": "The functional safety person said why it has no place here"}
GOOD = ("tested", "searched", "read", "not applicable")
COLUMNS = {
    "functions": ("id what area hazard consequence safe_state built_by", "owner where requirement requirement_by target mode demand bad bad_counts vote outputs trip reset bypass bypass_alarm bypass_max_s logic_s response_max_s process_safety_s proof_test_months last_test test_scope parts"),
    "parts": ("id what kind", "place maker product order_no approved_order firmware approved_firmware safety_rated needs also_control time_s vote lambda_du beta coverage repair_h installed life_years support_until settings_locked note"),
    "limits": ("id function what approved running direction", "unit reason pre_alarm process_limit"),
    "state": ("name value", "about since until by note")}
STATE = {"signature_validated": "signature in the validation report", "signature_running": "signature that the running controller shows", "signature_offline": "signature of the project that is kept", "locked": "yes or no: the safety program is locked", "key": "position of the key switch, such as run, program or remote", "changes_from_network": "yes or no: it takes changes from the network with nobody at the device",
         "border_managed_from": "zone from which the border device can be managed, or none", "writer": "about: who writes. value: what it writes", "force": "about: the tag. value: its forced value", "bypass": "about: what is bypassed. value: active or off", "simulated": "about: the sensor. value: yes or no", "standard_signal": "about: the tag. value: release, trip only, or information", "remote_access": "about: who. value: open or closed"}


# ---------- the library
def source(t):
    if t in BOOK["sources"]:
        x = BOOK["sources"][t]
        m = re.match(r"((?:IEC|ISO|NFPA) [\d.:-]+(?: clause \d+)?) (.*)", x)
        return "Other standards", f"{m[1]} {m[2]}" if m else x
    return N.source(t)


def crosswalk(c, full=False):
    g = GROUPS[c["group"]]
    own = [source(t) for t in c["sources"] + g["sources"]]
    rows = [x for r in g["rules"] for x in W.crosswalk(r)] if full else W.crosswalk(g["rules"][0])
    return W.joined(own + rows)


def library(what=None):
    what = (what or "").strip().upper()
    if what in LIB:
        c = LIB[what]
        g = GROUPS[c["group"]]
        return "\n".join([f"# {what}: {c['never']}", "", f"Group: {g['name']}. For {g['lens']}. Asked once for {'the unit' if g['level'] == 'unit' else 'each function'}" + (f", in the areas {', '.join(c.get('areas') or g['areas'])}" if g["areas"] else "") + ".", "", f"- **How it is tried or found:** {c['how']}", f"- **What prevents it:** {c['prevent']}", "- Way: " + ", then ".join(WAYS[w] for w in c["way"])]
                         + [f"- Always a finding: {a['text']}" for a in ALWAYS.values() if a["check"] == what] + ["", "| Standard | Practice or requirement: ID and official name |", "|---|---|"] + [f"| {s} | {cell(x)} |" for s, _, x in (y.partition(": ") for y in crosswalk(c, True).split(" | "))] + ["", "A practice in the same table does not make two requirements equal."])
    if what and what not in GROUPS:
        raise Refused(f"{what} is not a check or a group. Groups: {', '.join(GROUPS)}")
    out = []
    for k, g in GROUPS.items():
        if what in ("", k):
            out += ["", f"{k}: {g['name'].upper()}" + (f"  [{', '.join(g['areas'])}]" if g["areas"] else "")] + [f"{c['id']:<8} {'/'.join(c['way']):<4} {c['never']}" for c in LIB.values() if c["group"] == k]
    return "\n".join(out).strip()


def page():
    """references/checks.md, made from the library."""
    out = ["# What must never be so", "", f"{len(LIB)} checks in {len(GROUPS)} groups, in our own words. The {len(N.LIB)} conditions of `plc-logic-engineering` belong to it, and are not repeated here.", "",
           "**Way:** " + ". ".join(f"{k} {t}" for k, t in WAYS.items()) + ". This page is made by `safety.py library --page`.", "", "## Always a finding", "", "| Rule | What | Check |", "|---|---|---|"] + [f"| {a['key']} | {a['text']} | {a['check']} |" for a in ALWAYS.values()]
    for k, g in GROUPS.items():
        out += ["", f"## {k}: {g['name']}", "", f"For {g['lens']}. Asked {'once, for the whole system' if g['level'] == 'unit' else 'for each function'}{' in these areas: ' + ', '.join(g['areas']) if g['areas'] else ''}. {W.joined([source(t) for t in g['sources']]).replace(' | ', '. ') if g['sources'] else ''}", "", "| ID | Must never be so | How it is tried or found | What prevents it | Way |", "|---|---|---|---|---|"]
        out += [f"| {c['id']} | {cell(c['never'])} | {cell(c['how'])} | {cell(c['prevent'])} | {' '.join(c['way'])} |" for c in LIB.values() if c["group"] == k]
    return "\n".join(out)


def makers(name=None):
    with open(os.path.join(HERE, "..", "assets", "makers.json"), encoding="utf-8") as fh:
        d = json.load(fh)
    hit = [m for m in d["makers"] if not name or name.casefold() in " ".join(map(str, m.values())).casefold()]
    if not hit:
        return f"{name} is not in the list. That does not mean that it has no safety products. Look it up at the maker, ask the person which product is installed, and add it to assets/makers.json"
    return "\n".join(f"{m['maker']}\n    controllers: {m['controllers']}\n    I/O and parts: {m['parts']}\n    looked up: {m['checked']}" for m in hit) + f"\n{d['about']}"


# ---------- the project
def number(r, k, who, low=None):
    t = str(r.get(k) or "").strip()
    if not t:
        return None
    try:
        x = float(t)
    except ValueError:
        raise Refused(f"{who}: {k} is a number, not {t!r}") from None
    if x != x or x in (float("inf"), float("-inf")) or low is not None and x < low:
        raise Refused(f"{who}: {k} cannot be {t}")
    return x


def day(t, who):
    if not str(t or "").strip():
        return None
    try:
        return dt.date.fromisoformat(str(t).strip())
    except ValueError:
        raise Refused(f"{who}: write the date as YYYY-MM-DD, not {t!r}") from None


def signals(text, who):
    """Expressions in the names that the logic uses, separated by semicolons."""
    out = split(text)
    for x in out:
        try:
            X.Reader(x, True).expr()
        except X.Unknown as exc:
            raise Refused(f"{who}: {x!r}: {exc}") from exc
    return out


def one_function(v, r):
    i = r["id"]
    area, harm, mode = r["area"].lower().strip(), r["consequence"].lower().strip(), (r["mode"].lower().strip() or "")
    if i.upper() == UNIT:
        raise Refused(f"{UNIT} stands for the whole system. Take another ID")
    if area not in AREAS:
        raise Refused(f"{i}: area is one of {', '.join(AREAS)}")
    if harm not in HARM:
        raise Refused(f"{i}: consequence is the worst that can really happen without this function: {', '.join(HARM)}")
    if mode not in ("", "low", "high"):
        raise Refused(f"{i}: mode is low (asked less than once a year) or high (more often, or all the time)")
    if r["target"] and not Z.target(r["target"]):
        raise Refused(f"{i}: target is such as SIL 2 or PL d")
    if r["test_scope"].lower() not in ("", "whole", "partial", "logic"):
        raise Refused(f"{i}: test_scope is whole (from the process to the end of the movement), partial or logic")
    if r["bad_counts"].lower() not in ("", "trip", "alarm"):
        raise Refused(f"{i}: bad_counts says what a faulty channel counts as: trip or alarm")
    f = {k: r[k].strip() for k in ("id", "what", "hazard", "safe_state", "built_by", "owner", "where", "requirement", "requirement_by", "target", "vote", "trip", "reset", "bypass_alarm")}
    f.update(area=area, harm=harm, mode=mode, bad_counts=r["bad_counts"].lower(), test_scope=r["test_scope"].lower(), parts=split(r["parts"]), last_test=(day(r["last_test"], i) or "") and day(r["last_test"], i).isoformat())
    for k in ("demand", "bad", "outputs", "bypass"):
        f[k] = signals(r[k], f"{i}, {k}")
    for k in ("trip", "reset", "bypass_alarm"):
        signals(f[k], f"{i}, {k}")
    for k in ("bypass_max_s", "logic_s", "response_max_s", "process_safety_s", "proof_test_months"):
        f[k] = number(r, k, i, 0)
    if f["vote"]:
        try:
            Z.vote(f["vote"], len(f["demand"]) or None)
        except Z.Wrong as exc:
            raise Refused(f"{i}: {exc}") from exc
    elif len(f["demand"]) > 1:
        raise Refused(f"{i}: {len(f['demand'])} channels, and no vote. Write such as 1oo{len(f['demand'])}")
    if f["bad"] and len(f["bad"]) != len(f["demand"]):
        raise Refused(f"{i}: bad has one signal for each channel of demand, in the same order")
    return f


def one_part(v, r):
    i, kind = r["id"], r["kind"].lower().strip()
    if kind not in STAGES:
        raise Refused(f"{i}: kind is one of {', '.join(STAGES)}")
    p = {k: r[k].strip() for k in COLUMNS["parts"][0].split() + COLUMNS["parts"][1].split()}
    p.update(kind=kind, needs=split(r["needs"]), safety_rated="yes" if yes(r["safety_rated"]) else "no" if r["safety_rated"].lower() in ("no", "n") else "?", also_control=yes(r["also_control"]))
    for k in ("time_s", "lambda_du", "beta", "coverage", "repair_h", "life_years"):
        p[k] = number(r, k, i, 0)
    for k in ("installed", "support_until"):
        p[k] = (day(r[k], i) or "") and day(r[k], i).isoformat()
    if p["vote"]:
        try:
            Z.vote(p["vote"])
        except Z.Wrong as exc:
            raise Refused(f"{i}: {exc}") from exc
    return p


def one_limit(v, r):
    if r["function"] not in v.all("function"):
        raise Refused(f"{r['id']}: no function {r['function']}. Load functions first")
    way = r["direction"].lower().strip()
    if way not in ("high", "low"):
        raise Refused(f"{r['id']}: direction is high (trips above) or low (trips below)")
    x = {k: r[k].strip() for k in ("id", "function", "what", "unit", "reason")} | {"direction": way}
    for k in ("approved", "running", "pre_alarm", "process_limit"):
        x[k] = number(r, k, r["id"])
    return x


def one_state(v, r):
    n = r["name"].lower().strip()
    if n not in STATE:
        raise Refused(f"state has no name {n!r}. It knows: " + "; ".join(f"{k} ({t})" for k, t in STATE.items()))
    if n in ("force", "bypass", "writer", "simulated", "standard_signal", "remote_access") and not r["about"]:
        raise Refused(f"{n}: say in `about` what it is about")
    return {k: r[k].strip() for k in ("value", "about", "by", "note")} | {"name": n, "since": (day(r["since"], n) or "") and day(r["since"], n).isoformat(), "until": (day(r["until"], n) or "") and day(r["until"], n).isoformat(), "id": n + (f":{r['about'].strip()}" if r["about"].strip() else "")}


def load(v, a, by):
    must, may = (x.split() for x in COLUMNS[a.kind])
    kind, done = {"functions": "function", "parts": "part", "limits": "limit", "state": "state"}[a.kind], []
    make = {"functions": one_function, "parts": one_part, "limits": one_limit, "state": one_state}[a.kind]
    rows = []
    for r in table(a.file, a.kind, *must):
        extra = [k for k in r if k and k not in must + may]
        if extra:
            raise Refused(f"{a.file}: unknown columns {', '.join(extra)}. Known: {', '.join(must + may)}")
        r = {k: str(r.get(k) or "") for k in must + may}
        if a.kind != "state" and not ID.match(r["id"]):
            raise Refused(f"{r['id']!r}: an ID has letters, digits, dots and dashes")
        rows.append(make(v, r))
    if a.kind == "state":       # the newest picture counts as a whole, so that a removed force is gone
        for i in v.all("state"):
            if i not in {x["id"] for x in rows} and not v.get("state", i).get("gone"):
                v.put("state", i, dict(v.get("state", i), gone=True), a.by, by, "not in the newest state")
    if a.kind == "functions":
        parts = set(v.all("part"))
        for f in rows:
            lost = [p for p in f["parts"] if p not in parts]
            if lost:
                print(f"{f['id']}: the parts {', '.join(lost)} are not loaded yet")
    for x in rows:
        old = v.get(kind, x["id"])
        if old and {k: y for k, y in old.items() if k not in ("step", "made_by")} == x:
            continue
        if kind == "function" and by == "agent" and old and v.setting("approved"):
            raise Refused(f"{x['id']}: an AI does not change a function that the functional safety person approved. Propose it, and a person loads it")
        v.put(kind, x["id"], dict(x, step=step(v) + 1, made_by=a.by), a.by, by, f"{kind} {'changed' if old else 'recorded'}")
        done.append(x["id"])
    if done and a.kind == "functions" and v.setting("approved"):
        v.setting("approved", "")
        v.log(a.by, by, "list changed", "", "the approval of the functions ended")
    return done, len(rows)


def step(v):
    return v.db.execute("SELECT COALESCE(MAX(n), 0) FROM history").fetchone()[0]


def functions(v, only=None):
    fs = v.all("function")
    if only and only not in fs:
        raise Refused(f"no function {only}")
    return {i: f for i, f in sorted(fs.items(), key=lambda x: (HARM[x[1]["harm"]], x[0])) if only in (None, i)}


def in_area(c, area):
    want = c.get("areas") or GROUPS[c["group"]]["areas"]
    return not want or area in want


def fits(c, about, v):
    g = GROUPS[c["group"]]
    if about == UNIT:
        return g["level"] == "unit"
    return g["level"] == "function" and in_area(c, v.get("function", about)["area"])


def state_of(v, name):
    return [x for x in v.all("state").values() if x["name"] == name and not x.get("gone")]


# ---------- numbers and time
def stages(v, f):
    """The parts of a function by stage: {stage: (m, n, parts, what is missing)}."""
    known, out = v.all("part"), {}
    for s in ("sensor", "logic", "output", "element"):
        ps = [known[p] for p in f["parts"] if p in known and known[p]["kind"] == s]
        if not ps:
            continue
        votes = {p["vote"].lower().replace(" ", "") for p in ps if p["vote"]}
        lack = []
        if len(votes) > 1:
            lack.append(f"the {s} parts name different votes: {', '.join(sorted(votes))}")
        m, n = (1, 1) if len(ps) == 1 and not votes else (None, len(ps))
        if votes:
            m, n = Z.vote(sorted(votes)[0])
            if n != len(ps) and not (len(ps) == 1 and s == "logic"):
                lack.append(f"{s}: vote {sorted(votes)[0]}, and {len(ps)} parts are listed")
        elif len(ps) > 1:
            lack.append(f"{s}: {len(ps)} parts, and no vote")
        out[s] = (m, n, ps, lack)
    return out


def figures(v, f):
    """What can be calculated, and what is missing for it."""
    lack, rows, total, second, fault = [], [], 0.0, 0.0, None
    mode, want = f["mode"] or "low", Z.target(f["target"])
    if not f["mode"]:
        lack.append("mode is not given, low was taken")
    st = stages(v, f)
    for need in ("sensor", "logic", "element"):
        if need not in st:
            lack.append(f"no part of the kind {need}")
    months = f["proof_test_months"]
    for s, (m, n, ps, more) in st.items():
        lack += more
        rates = [p["lambda_du"] for p in ps]
        if None in rates or m is None or not months:
            lack.append(f"{s}: " + ("no proof test interval" if not months else "no vote" if m is None else "no failure rate for " + ", ".join(p["id"] for p in ps if p["lambda_du"] is None)))
            continue
        betas = [p["beta"] for p in ps]
        if n > 1 and None in betas:
            lack.append(f"{s}: common cause (beta) is missing, so a vote would look better than it is")
            continue
        cover = min([p["coverage"] if p["coverage"] is not None else 1.0 for p in ps])
        life = max([p["life_years"] or 0 for p in ps]) * Z.YEAR or None
        if cover < 1 and not life:
            lack.append(f"{s}: the test finds {cover:.0%}, and life_years is missing. The rest stays until then")
            continue
        try:
            a, b = Z.stage(m, n, max(rates), max(x or 0 for x in betas), months * Z.MONTH, max(p["repair_h"] or 0 for p in ps), cover, life, mode)
        except Z.Wrong as exc:
            lack.append(f"{s}: {exc}")
            continue
        rows.append((s, f"{m}oo{n}", a, b))
        total, second = total + a, second + b
        fault = min(x for x in (fault, n - m) if x is not None)
    whole = bool(rows) and not [x for x in lack if "mode is not given" not in x]
    got = Z.band(want[0], second if second > total else total, mode if want[0] == "SIL" else "high") if want and rows else None
    if want and want[0] == "PL" and mode == "low":
        lack.append("PL is defined by failures per hour. Give mode high")
        whole = False
    return {"mode": mode, "rows": rows, "total": total, "second": second, "band": got, "want": want, "fault": fault, "lack": lack, "whole": whole}


def response(v, f):
    known, out, lack = v.all("part"), [], []
    for s in STAGES:
        ps = [known[p] for p in f["parts"] if p in known and known[p]["kind"] == s and s != "supply"]
        if not ps:
            continue
        if any(p["time_s"] is None for p in ps):
            lack += [p["id"] for p in ps if p["time_s"] is None]
        got = [p["time_s"] for p in ps if p["time_s"] is not None]
        if got:
            out.append((s, max(got)))
    if f["logic_s"]:
        out.append(("delay in the logic", f["logic_s"]))
    return out, lack


# ---------- comparing what was loaded
def hit(out, check, about, text, level=None, always=None, ask=False):
    out.append({"check": check, "about": about, "text": text, "level": level, "always": always, "ask": ask})


def compared(v):
    """Everything that the tables show by themselves. `ask` marks a question, the others are findings."""
    out, known, t = [], v.all("part"), today()
    for i, f in functions(v).items():
        if not f["requirement"]:
            hit(out, "REQ-01", i, "no requirement is named for this function", always="NOREQ")
        if not f["safe_state"] or len(f["safe_state"].split()) < 2:
            hit(out, "REQ-02", i, "the safe state is not described")
        lack = [k for k in ("target", "mode", "proof_test_months") if not f[k]]
        if lack:
            hit(out, "REQ-05", i, "missing: " + ", ".join(lack))
        if f["built_by"] and f["requirement_by"] and same(f["built_by"], f["requirement_by"]):
            hit(out, "REQ-01", i, f"{f['built_by']} wrote the requirement and built it. Who else read it?", ask=True)
        clean = [re.sub(r"\W", "", x).upper() for x in f["demand"]]
        if len(set(clean)) < len(clean):
            hit(out, "VOT-05", i, "the vote takes the same channel twice")
        names = [sorted(N.names_in(x)) for x in f["demand"]]
        if len(names) > 1 and any(a == b for n, a in enumerate(names) for b in names[n + 1:]) and len(set(clean)) == len(clean):
            hit(out, "VOT-05", i, "two channels of the vote ask the same signal")
        lost = [p for p in f["parts"] if p not in known]
        if lost or not f["parts"]:
            hit(out, "NUM-06", i, "parts that are not described: " + (", ".join(lost) or "all"), ask=True)
        # time
        rows, none = response(v, f)
        total = sum(x for _, x in rows)
        if f["response_max_s"] is None or f["process_safety_s"] is None:
            hit(out, "REQ-03", i, "missing: " + ", ".join(k for k in ("response_max_s", "process_safety_s") if f[k] is None), ask=True)
        else:
            if f["response_max_s"] > f["process_safety_s"]:
                hit(out, "TIM-02", i, f"the requirement allows {f['response_max_s']:g} s, and the process gives {f['process_safety_s']:g} s", "critical")
            elif f["response_max_s"] > f["process_safety_s"] / 2:
                hit(out, "TIM-02", i, f"the requirement uses {f['response_max_s'] / f['process_safety_s']:.0%} of the process safety time. Who decided on this margin?", ask=True)
        if f["response_max_s"] is not None and rows and total > f["response_max_s"]:
            hit(out, "TIM-01", i, f"the worst times add up to {total:g} s" + (f", still without {', '.join(none)}" if none else "") + f", and {f['response_max_s']:g} s are allowed")
        elif none:
            hit(out, "TIM-01", i, f"no worst time for {', '.join(none)}", ask=True)
        # proof test
        if not f["last_test"] or not f["proof_test_months"]:
            hit(out, "PTT-01", i, "no proof test is known", always="PROOF")
        else:
            due = dt.date.fromisoformat(f["last_test"]) + dt.timedelta(days=f["proof_test_months"] * 30.44)
            if due < t:
                hit(out, "PTT-01", i, f"the proof test was due on {due.isoformat()}", always="PROOF")
        if f["last_test"] and f["test_scope"] != "whole":
            hit(out, "PTT-02", i, f"the proof test covered: {f['test_scope'] or 'nobody knows what'}. It has to go from the process to the end of the movement", always="PROOF")
        # bypass
        if f["bypass"] and f["bypass_max_s"] is None:
            hit(out, "BYP-01", i, "it can be bypassed, and no time limit is given")
        if f["bypass"] and not f["bypass_alarm"]:
            hit(out, "BYP-01", i, "it can be bypassed, and no alarm for it is given")
        if not f["reset"] and f["demand"]:
            hit(out, "LAT-01", i, "no reset is named. How does it come back?", ask=True)
        # numbers
        n = figures(v, f)
        if n["want"] and n["rows"]:
            if n["whole"] and not Z.reaches(n["want"][1], n["band"]):
                hit(out, "NUM-02", i, f"the calculation gives {n['total']:.2e}, which reaches {n['want'][0] + ' ' + str(n['band']) if n['band'] else 'no level'}, and {f['target']} is needed")
            if n["want"][0] == "SIL" and n["fault"] is not None and n["fault"] < Z.tolerance(n["want"][1], n["mode"]):
                hit(out, "NUM-04", i, f"the hardware stands {n['fault']} faults, and {f['target']} asks for {Z.tolerance(n['want'][1], n['mode'])} in the table of IEC 61511-1. Is there another route, with its proof?", ask=True)
        if any("beta" in x for x in n["lack"]):
            hit(out, "NUM-05", i, next(x for x in n["lack"] if "beta" in x))
        if any("vote" in x for x in n["lack"]):
            hit(out, "NUM-01", i, next(x for x in n["lack"] if "vote" in x))
        # parts
        for s, (_, _, ps, _) in stages(v, f).items():
            for a, p in enumerate(ps):
                for q in ps[a + 1:]:
                    both = sorted(set(p["needs"]) & set(q["needs"]))
                    if both:
                        hit(out, "INP-07" if s == "sensor" else "SEP-02", i if s == "sensor" else UNIT, f"{i}: {p['id']} and {q['id']} belong to one vote, and both need {', '.join(both)}")
        for p in (known[x] for x in f["parts"] if x in known):
            if p["also_control"]:
                hit(out, "OUT-09" if p["kind"] in ("element", "output") else "SEP-02", i if p["kind"] in ("element", "output") else UNIT, f"{i}: {p['id']} ({p['what']}) also serves the control system. Is that in the analysis?", ask=True)
            if p["life_years"] and p["installed"] and dt.date.fromisoformat(p["installed"]) + dt.timedelta(days=p["life_years"] * 365.25) < t:
                hit(out, "NUM-07", i, f"{p['id']} was installed on {p['installed']}, and its life of {p['life_years']:g} years is over")
    used = {p for f in v.all("function").values() for p in f["parts"]}
    for p in known.values():
        if p["id"] not in used:
            continue
        if p["safety_rated"] == "no" and p["kind"] in ("logic", "output"):
            hit(out, "VAR-01", UNIT, f"{p['id']} ({p['product'] or p['what']}) is a standard product, and it stands in a safety function", "critical")
        elif p["safety_rated"] == "?" or p["safety_rated"] == "no":
            hit(out, "VAR-01", UNIT, f"{p['id']} ({p['product'] or p['what']}): is it the safety variant, or shown to be good enough for this use?", ask=True)
        if p["order_no"] and p["approved_order"] and p["order_no"] != p["approved_order"]:
            hit(out, "VAR-01", UNIT, f"{p['id']}: {p['order_no']} is installed, and {p['approved_order']} is approved")
        if p["firmware"] and p["approved_firmware"] and p["firmware"] != p["approved_firmware"]:
            hit(out, "SIG-04", UNIT, f"{p['id']}: firmware {p['firmware']} runs, and {p['approved_firmware']} is approved")
        elif p["kind"] == "logic" and not (p["firmware"] and p["approved_firmware"]):
            hit(out, "SIG-04", UNIT, f"{p['id']}: which firmware runs, and which one is on the certificate?", ask=True)
        if p["support_until"] and p["support_until"] < t.isoformat():
            hit(out, "OLD-01", UNIT, f"{p['id']} ({p['product'] or p['what']}) has no support since {p['support_until']}. What helps now, what protects around it, what is the way out, and who decides?")
        if p["settings_locked"].lower() in ("no", "n"):
            hit(out, "INP-09" if p["kind"] == "sensor" else "ACC-04", next(i for i, f in v.all("function").items() if p["id"] in f["parts"]) if p["kind"] == "sensor" else UNIT, f"{p['id']}: its settings are not locked")
    for x in v.all("limit").values():
        i = x["function"]
        if x["approved"] is None or x["running"] is None:
            hit(out, "TRP-03", i, f"{x['id']}: the approved or the running value is missing", ask=True)
        elif x["approved"] != x["running"]:
            hit(out, "TRP-03", i, f"{x['id']} ({x['what']}): {x['approved']:g} is approved, and {x['running']:g} runs", "critical" if (x["running"] > x["approved"]) == (x["direction"] == "high") else "high")
        up = 1 if x["direction"] == "high" else -1
        if x["pre_alarm"] is not None and x["running"] is not None and up * x["pre_alarm"] >= up * x["running"]:
            hit(out, "TRP-09", i, f"{x['id']}: the pre-alarm at {x['pre_alarm']:g} does not come before the trip at {x['running']:g}")
        if x["process_limit"] is not None and x["running"] is not None and up * x["running"] >= up * x["process_limit"]:
            hit(out, "TRP-05", i, f"{x['id']}: it trips at {x['running']:g}, and the process limit is {x['process_limit']:g}", "critical")
        if not x["unit"] or not x["reason"]:
            hit(out, "REQ-03", i, f"{x['id']}: missing {' and '.join(k for k in ('unit', 'reason') if not x[k])}")
    one = {n: (state_of(v, n) or [{"value": ""}])[0]["value"] for n in ("signature_validated", "signature_running", "signature_offline", "locked", "key", "changes_from_network", "border_managed_from")}
    if v.all("state"):
        if not one["signature_running"] or not one["signature_validated"]:
            hit(out, "SIG-01", UNIT, "the validated or the running signature is not known", always="SIGNATURE")
        elif one["signature_running"] != one["signature_validated"]:
            hit(out, "SIG-01", UNIT, f"signature {one['signature_running']} runs, and {one['signature_validated']} was validated", always="SIGNATURE")
        if one["signature_offline"] and one["signature_running"] and one["signature_offline"] != one["signature_running"]:
            hit(out, "SIG-03", UNIT, "the project that is kept is not the one that runs")
        if one["locked"] and not yes(one["locked"]):
            hit(out, "ACC-04", UNIT, "the safety program is not locked")
        if one["key"] and re.search(r"(?i)prog|remote|rem|stop\b", one["key"]):
            hit(out, "ACC-02", UNIT, f"the key switch stands in {one['key']}", always="KEY")
        if yes(one["changes_from_network"]):
            hit(out, "ACC-01", UNIT, "the safety controller takes changes from the network with nobody at the device", always="NETWORK")
        if one["border_managed_from"] and not re.match(r"(?i)(none|no|safety)\b", one["border_managed_from"]):
            hit(out, "SEP-05", UNIT, f"the border device of the safety zone can be managed from: {one['border_managed_from']}", always="BORDER")
    for x in state_of(v, "writer"):
        if x["value"]:
            hit(out, "AIR-01" if re.search(r"(?i)\b(ai|agent|script|api|bot|model)\b", x["about"]) else "SEP-03", UNIT, f"{x['about']} can write: {x['value']}", always="WRITE")
    for n in ("force", "bypass"):
        for x in state_of(v, n):
            if x["value"].lower() in ("", "off", "none", "no"):
                continue
            lack = [k for k in ("by", "since", "until") if not x[k]]
            over = x["until"] and x["until"] < t.isoformat()
            who = next((i for i, f in v.all("function").items() if x["about"] == i or x["about"].upper() in {z for y in f["demand"] + f["outputs"] + f["bypass"] for z in N.names_in(y)}), None)
            hit(out, "BYP-06" if n == "force" else "BYP-01", who or next(iter(functions(v)), UNIT), f"{n} on {x['about']} = {x['value']}" + (f", without {', '.join(lack)}" if lack else "") + (f", and its time ended on {x['until']}" if over else ""), "critical" if lack or over else "high", always="FORCE" if n == "force" or lack or over else None)
    for x in state_of(v, "simulated"):
        if yes(x["value"]):
            hit(out, "INP-06", next(iter(functions(v)), UNIT), f"{x['about']} is simulated")
    for x in state_of(v, "standard_signal"):
        if x["value"].lower() == "release":
            hit(out, "SEP-01", UNIT, f"the standard signal {x['about']} can release a safety output", always="STANDARD")
        elif x["value"].lower() not in ("trip only", "information"):
            hit(out, "SEP-01", UNIT, f"the standard signal {x['about']} enters the safety program. Can it release, or only trip?", ask=True)
    for x in state_of(v, "remote_access"):
        if x["value"].lower() == "open":
            hit(out, "ACC-07", UNIT, f"{x['about']} can reach it from outside now")
    return out


# ---------- the search
def watches(v, f):
    """What must never happen in the logic of this function: [(check, always, text, names, seconds)], and what is missing."""
    out, lack = [], []
    if not f["demand"] or not f["outputs"]:
        return [], ["give demand and outputs, in the names of the logic"]
    m = Z.vote(f["vote"], len(f["demand"]))[0] if f["vote"] else 1
    chans = [f"({c}) OR ({b})" for c, b in zip(f["demand"], f["bad"])] if f["bad"] and f["bad_counts"] == "trip" else f["demand"]
    names = {"demand": Z.expression(chans, m), "safe": " AND ".join(f"({x})" for x in f["outputs"])}
    slow = f["logic_s"] or 0
    byp = ""
    if f["bypass"]:
        names["byp"], byp = " OR ".join(f"({x})" for x in f["bypass"]), "NOT byp AND "
    out.append(("TRP-01", "DEMAND", f"demand AND {byp}NOT safe", slow))
    if len(f["outputs"]) > 1:
        for n, x in enumerate(f["outputs"], 1):
            names[f"safe{n}"] = x
    if f["reset"]:
        names["reset"] = f["reset"]
        out.append(("LAT-03", "HOLD", f"demand AND reset AND {byp}NOT safe", slow))
        out.append(("LAT-04", None, "RISE(reset) AND FALL(safe)", 0))
        if f["trip"]:
            names["trip"] = f["trip"]
            out += [("LAT-01", None, "FALL(trip) AND NOT reset", 0), ("LAT-02", None, f"FALL(trip) AND {byp}demand", 0)]
        else:
            lack.append("LAT-01, LAT-02: give the signal trip, which stays until the reset")
    else:
        lack.append("LAT-01 to LAT-04: give the signal reset")
    out.append(("STA-01", None, "FIRST() AND NOT safe", 0))
    if f["bad"]:
        names["allbad"] = " AND ".join(f"({x})" for x in f["bad"])
        out.append(("VOT-04", None, f"allbad AND {byp}NOT safe", slow))
    else:
        lack.append("VOT-04: give bad, one fault signal for each channel")
    if f["bypass"]:
        if f["bypass_max_s"] is not None:
            out.append(("BYP-01", "HOLD", "demand AND byp AND NOT safe", f["bypass_max_s"] + slow))
        else:
            lack.append("BYP-01: give bypass_max_s")
        if f["bypass_alarm"]:
            names["alarm"] = f["bypass_alarm"]
            out.append(("BYP-05", None, "byp AND NOT alarm", 2))
        if len(f["bypass"]) > 1:
            two = " OR ".join(f"(({a}) AND ({b}))" for n, a in enumerate(f["bypass"]) for b in f["bypass"][n + 1:])
            names["two"] = two
            out.append(("BYP-02", None, "two AND demand AND NOT safe", slow))
    return [(c, al, text, {k: x for k, x in names.items() if re.search(rf"\b{k}\b", text)}, s) for c, al, text, s in out], lack


def opened(path):
    with open(path, "rb") as fh:
        try:
            return PF.searchable(path, fh.read(F.LIMIT), F.xml)
        except PF.Closed as exc:
            raise Refused(f"{os.path.basename(path)}: {exc}") from exc


class Logic:
    """One export, ready for the search. Each question is asked of one program."""

    def __init__(self, path, program, asked):
        self.got, self.path = opened(path), path
        self.ways, main = [], program
        for label_, text, units in self.got["ways"]:
            progs = [u for u in (units or {}).values() if u.kind == "PROGRAM"]
            if not main and len(progs) > 1:
                names = {PF.D.flat(z) for y in asked for z in re.findall(r"[A-Za-z_%][\w.:\[\]]*", y)}
                count = sorted(((len(names & u.written), u.name) for u in progs), reverse=True)
                if not count[0][0] or count[0][0] == count[1][0]:
                    raise Refused("name one program with --program: " + ", ".join(u.name for u in progs))
                main = count[0][1]
            m = X.Machine(text, main)
            self.ways.append((label_, text, m, (units or {}).get(m.main["name"]), units or {}))
        self.main, self.m, self.own = main, self.ways[0][2], self.ways[0][3]
        self.file = {"file": os.path.basename(path), "path": os.path.abspath(path), "sha256": N.print_of(path)}

    def plain(self, x):
        """Names as Motor.Run or DB1.Start, as they are called in the translated logic."""
        def one(z):
            n = PF.D.flat(z[0])
            return z[0] if z[0].split(".")[0].upper() in self.m.mem else n if n in self.m.mem else n + "_" if n + "_" in self.m.mem else z[0]
        return re.sub(r"(?<![\w#.])\"?[A-Za-z_%][\w:]*\"?(?:[.:\[]\"?\w+\"?\]?)+", one, x) if self.own else x

    def ask(self, text, names, seconds, spend, given=None, most=30000, grid=None):
        """(result, text, way) for one forbidden condition."""
        names = {k: self.plain(x) for k, x in names.items()}
        w = Condition(text, names, seconds)
        lost = sorted(w.used - set(self.m.mem))
        if lost:
            return "missing", "not in this logic: " + ", ".join(lost), None
        if not w.used & self.m.written:
            return "missing", "nothing of it is written in this logic", None
        need = self.m.cone(w.used)
        if self.own:
            dark = sorted(need & self.own.dirty)
            if dark:
                return "missing", f"it depends on {', '.join(self.own.raw.get(n, n) for n in dark[:4])}, and something that writes it is not understood: {'; '.join(dict.fromkeys(self.own.why)) or 'see the export'}", None
            others = sorted(f"{n} is also written by {o.name}" for o in self.ways[0][4].values() if o is not self.own and o.kind == "PROGRAM" for n in need & o.written if self.own.vars.get(n, {}).get("where") == "VAR_EXTERNAL")
            if others:
                return "missing", f"{'; '.join(others[:3])}. The search follows one program at a time", None
        part = bool(self.own) and bool(self.got["left"]) and any(self.own.vars.get(n, {}).get("where") == "VAR_EXTERNAL" for n in need)
        results = []
        given = {**few_values(self.m, [e for x in w.names.values() for e in x]), **(given or {})}
        for label_, text_, *_ in self.ways:
            r = X.explore(text_, [Condition(text, names, seconds)], self.main, given, grid, most, seconds=spend / len(self.ways))
            results.append((label_, r))
            if 0 in r["found"]:
                break
        label_, r = results[-1]
        size = f"{r['states']} states, {r['scans']} scans" + (f", numbers tried around their limits: {', '.join(r['sampled'])}" if r["sampled"] else "")
        if 0 in r["found"]:
            way = r["found"][0]
            return "problem", f"happens in scan {len(way)}" + (f", {label_}" if label_ else "") + ": " + "; ".join(f"{k}={str(y).upper() if isinstance(y, bool) else y}" for k, y in way[-1]["shows"].items()), N.way_text(way)
        near = next((r["never_near"][0] for _, r in results if r["never_near"]), None)
        if near:
            return "not seen", f"the search never saw {' or '.join(near)}, so it shows nothing. Check the signal names", None
        if all(r["whole"] for _, r in results) and not part:
            return "searched", f"every state that the logic can reach was tried. {size}", None
        return "not seen", ("other programs in the file were not read, and may write the same variables. " if part else "the search ended before every state was tried. ") + size, None


COMPARE = {"=": lambda a, b: a == b, "<>": lambda a, b: a != b, "<": lambda a, b: a < b, ">": lambda a, b: a > b, "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b}


class Condition(X.Watch):
    """The same forbidden condition. Of the scan before, it keeps only what RISE and FALL look at, so the search has fewer states and loses nothing."""

    def __init__(self, *x):
        super().__init__(*x)
        self.edge = []

        def find(e, inside=False):
            if e[0] == "var" and inside:
                self.edge.append(e[1])
            for y in e[1:]:
                for z in y if isinstance(y, list) else [y]:
                    if isinstance(z, tuple):
                        find(z, inside or e[0] == "call")
        find(self.e)

    def mark(self):
        was = tuple(self.raw(self.names[n][0], self.old) for n in self.edge) if self.old and self.edge else bool(self.old)
        return was, None if self.since is None else round(min(self.now_ - self.since, self.for_ms), 3)


def few_values(m, exprs):
    """For numbers that are only compared with fixed limits: one value for each different outcome. Nothing is lost by that.

    A number that is used in any other way is left out here, and gets the values that the search takes by itself.
    """
    limits, other = {}, set()

    def see(e):
        if isinstance(e, list):
            for x in e:
                see(x)
        elif isinstance(e, tuple) and e:
            if e[0] == "op" and len(e) > 3 and e[1] in COMPARE and {e[2][0], e[3][0]} == {"var", "num"} and not any(isinstance(x[1], (bool, str)) for x in e[2:4] if x[0] == "num"):
                a, b = e[2], e[3]
                limits.setdefault(a[1] if a[0] == "var" else b[1], set()).add((e[1], a[0] == "var", b[1] if a[0] == "var" else a[1]))
            elif e[0] == "var":
                other.add(e[1])
            else:
                for x in e:
                    see(x)
    see(m.main["body"])
    for e in exprs:
        see(e)
    out = {}
    for n, tests in limits.items():
        t = m.types.get(n, {}).get("type", "")
        if n in other or n not in m.inputs or t in ("BOOL", "") or t.startswith("STRING") or m.types[n].get("size"):
            continue
        d, got = 0.1 if t in ("REAL", "LREAL") else 1, {}
        lo, hi = X.RANGE.get(t, (float("-inf"), float("inf")))
        for x in sorted({c + k for _, _, c in tests for k in (0, -d, d)} | {0}, key=abs):
            if lo <= x <= hi:
                got.setdefault(tuple(COMPARE[o](x, c) if first else COMPARE[o](c, x) for o, first, c in sorted(tests, key=str)), x)
        out[n] = sorted(got.values())
    return out


def values_of(text):
    return {k.upper(): [json.loads(y.lower()) for y in x.split(",")] for k, x in N.pairs(text).items()}


def seen(v, check, about, res, text, who, by, how, evidence, way=None, always=None):
    """The newest look of one kind at one check."""
    i = f"{about}|{check}|{how}"
    v.put("seen", i, {"check": check, "about": about, "result": res, "text": text, "how": how, "who": who, "kind": by, "on": today().isoformat(), "evidence": evidence, "way": way, "always": always, "step": step(v) + 1}, who, by, f"{check} {how}: {res}")


def prove(v, a, by):
    if by == "agent":
        K.stated(by, a.model, a.session)
    fs = functions(v, a.function)
    if not fs:
        raise Refused("load functions first")
    lg = Logic(a.file, a.program, [y for f in fs.values() for y in f["demand"] + f["outputs"]])
    for k, why in lg.got["left"].items():
        print(f"Not searched: {k}: {why}")
    todo, left = [], []
    for i, f in fs.items():
        ws, lack = watches(v, f)
        left += [(i, x) for x in lack]
        todo += [(i, *w) for w in ws]
    end, done, given = time.monotonic() + a.seconds, [], values_of(a.values)
    for n, (i, check, always, text, names, secs) in enumerate(todo):
        spend = max((end - time.monotonic()) / (len(todo) - n), 3)
        res, why, way = lg.ask(text, names, secs, spend, given, a.most, a.grid)
        if res == "missing":
            left.append((i, f"{check}: {why}"))
            continue
        about = UNIT if GROUPS[check.split("-")[0]]["level"] == "unit" else i
        seen(v, check, about, res, (f"{i}: " if about == UNIT else "") + f"{lg.file['file']}: {why}", a.by, by, f"logic {i}" if about == UNIT else "logic", lg.file, way, always if res == "problem" else None)
        done.append((i, check, res, why, way))
    return done, left


def chart(v, a, by):
    """A chart: the first column holds the causes, each other column an effect. The second row may say how an effect looks when it is safe."""
    if by == "agent":
        K.stated(by, a.model, a.session)
    with open(a.file, encoding="utf-8-sig", newline="") as fh:
        body = fh.read()
    rows = [[c.strip() for c in r] for r in csv.reader(io.StringIO(body), delimiter=max(";\t,", key=body.split("\n")[0].count)) if any(c.strip() for c in r)]
    if len(rows) < 2 or len(rows[0]) < 2 or any(len(r) > len(rows[0]) for r in rows):
        raise Refused(f"{a.file}: a chart has causes in the first column, and one column for each effect")
    effects = rows[0][1:]
    for x in effects + [r[0] for r in rows[1:]]:
        signals(x, "chart")
    where = a.function or next(iter(functions(v)), None)
    if not where:
        raise Refused("load functions first, and name one with --function")
    f = functions(v, where)[where]        # a bypass of this function is asked by prove, and not here
    marks = {"x", "t", "1", "yes"}
    lg = Logic(a.logic, a.program, effects)
    end, cells, out, need = time.monotonic() + a.seconds, [], [], {}
    for r in rows[1:]:
        for n, e in enumerate(effects, 1):
            mark = (r[n] if n < len(r) else "").lower()
            if mark and mark not in marks and mark != "-":
                raise Refused(f"chart: {r[0]}, {e}: {mark!r}. Write X where the cause has to bring the effect, or leave it empty")
            cells.append((r[0], e, mark in marks))
    for n, (c, e, want) in enumerate(cells):
        if want:
            byp = " OR ".join(f"({x})" for x in f["bypass"])
            res, why, way = lg.ask("cause AND NOT byp AND NOT effect" if byp else "cause AND NOT effect", {"cause": c, "effect": e} | ({"byp": byp} if byp else {}), a.delay, max((end - time.monotonic()) / (len(cells) - n), 3), values_of(a.values), a.most)
            out.append((c, e, res, why, way))
        else:
            if e not in need:
                w = X.Watch("effect", {"effect": lg.plain(e)})
                need[e] = lg.m.cone(w.used) if not w.used - set(lg.m.mem) else set()
            names = {PF.D.flat(z) if lg.own else z for z in N.names_in(lg.plain(c))}
            if names & need[e]:
                out.append((c, e, "ask", "the logic brings them together, and the chart has no mark", None))
    bad = [x for x in out if x[2] == "problem"]
    qs = [x for x in out if x[2] == "ask"]
    dark = [x for x in out if x[2] in ("missing", "not seen")]
    text = f"{os.path.basename(a.file)} against {lg.file['file']}: {len(cells)} cells, {len(bad)} do not hold, {len(qs)} are only in the logic, {len(dark)} could not be decided"
    res = "problem" if bad else "not seen" if dark or qs else "searched"
    ways = [f"{c} does not bring {e}: {why}" for c, e, _, why, _ in bad[:20]]
    seen(v, "REQ-04", where, res, text + (": " + "; ".join(ways[:3]) if ways else ""), a.by, by, "chart " + os.path.basename(a.file), lg.file, ways or None, "DEMAND" if bad else None)
    return out, text


def facts(v, a, by):
    with open(a.file, "rb") as fh:
        root = F.xml(fh.read(F.LIMIT))
    try:
        d = E.facts(root)
    except ValueError as exc:
        raise Refused(f"{os.path.basename(a.file)}: {exc}") from exc
    ev = {"file": os.path.basename(a.file), "path": os.path.abspath(a.file), "sha256": sha(a.file)}
    base = {"by": a.by, "since": "", "until": "", "note": f"from {ev['file']}"}

    def put(name, value, about=""):
        i = name + (f":{about}" if about else "")
        x = dict(base, name=name, value=value, about=about, id=i)
        old = v.get("state", i)
        if not old or {k: y for k, y in old.items() if k not in ("step", "made_by")} != x:
            v.put("state", i, dict(x, step=step(v) + 1, made_by=a.by), a.by, by, "state from an export")
    put("signature_offline", d["signature"] or "none")
    if d["locked"] is not None:
        put("locked", "yes" if d["locked"] else "no")
    for s, t, progs in d["used"]:
        old = v.get("state", f"standard_signal:{t}")
        if progs and not (old and old["value"] in ("release", "trip only", "information") and not old.get("gone")):
            put("standard_signal", "?", t)
    seen(v, "SIG-02", UNIT, "read" if d["signature"] else "problem", f"{ev['file']}: " + (f"signature {d['signature']}" if d["signature"] else "the safety program has no signature"), a.by, by, "export", ev, None, None if d["signature"] else "SIGNATURE")
    if d["inhibited"]:
        seen(v, "DIA-03", UNIT, "problem", f"{ev['file']}: inhibited modules: {', '.join(d['inhibited'])}", a.by, by, "export", ev)
    return d


def compare(v, a, by):
    old, new = N.texts(a.old), N.texts(a.new)
    diff = E.differences(old, new)
    words = {w.upper() for _, _, x, y in diff for t in x + y for w in re.findall(r"[A-Za-z_][\w.]*", t)}
    touched, why = {}, ""
    lg = None
    try:
        lg = Logic(a.new, a.program, [y for f in functions(v).values() for y in f["demand"] + f["outputs"]])
    except (Refused, X.Unknown) as exc:
        why = f"the new version could not be followed ({exc}), so only names were compared. Take all functions that are not sure"
    for i, f in functions(v).items():
        used = {z for y in f["demand"] + f["outputs"] + f["bad"] + f["bypass"] + [x for x in (f["trip"], f["reset"], f["bypass_alarm"]) if x] for z in N.names_in(y)}
        near = set(used)
        if lg:
            try:
                near |= {n.upper() for n in lg.m.cone({PF.D.flat(lg.plain(n)) if lg.own else n for n in used} & set(lg.m.mem))}
            except X.Unknown:
                near |= used
        flat = {PF.D.flat(w) for w in words} | words
        both = sorted(near & flat)
        if both and diff:
            touched[i] = both
    ev = {"old": {"file": os.path.basename(a.old), "sha256": N.print_of(a.old)}, "new": {"file": os.path.basename(a.new), "path": os.path.abspath(a.new), "sha256": N.print_of(a.new)}}
    if diff:
        v.put("change", digest([ev["old"]["sha256"], ev["new"]["sha256"]])[:12], {"files": ev, "diff": [list(x) for x in diff][:400], "functions": sorted(touched if lg else functions(v)), "sure": bool(lg), "who": a.by, "kind": by, "on": today().isoformat(), "reason": a.why or "", "step": step(v) + 1}, a.by, by, f"{len(diff)} places changed")
    return diff, touched, why


# ---------- cases
def cases(v, only=None):
    """The tests of each function. The numbers stay as long as the function stays."""
    out = []
    for i, f in functions(v, only).items():
        n = len(f["demand"]) or 1
        m = Z.vote(f["vote"], len(f["demand"]) or None)[0] if f["vote"] else 1
        lim = [x for x in v.all("limit").values() if x["function"] == i]
        secs = f"{f['response_max_s']:g} s" if f["response_max_s"] else "the time of the requirement"
        safe = f["safe_state"] or "the safe state"

        def add(key, check, what, how, expect, watch="Each final element with its feedback, the first-out display, the alarm and the record", stage="bench, FAT, SAT"):
            out.append({"id": f"{i}-{key}", "function": i, "check": check, "what": what, "how": how, "expect": expect, "watch": watch, "stage": stage, "harm": f["harm"]})
        for k, x in enumerate(lim, 1):
            v_ = f"{x['approved']:g} {x['unit']}" if x["approved"] is not None else "its value"
            add(f"LIM{k}", "TRP-03", f"{x['what']} trips at {v_}, {'rising' if x['direction'] == 'high' else 'falling'}", "Move the signal slowly over the value with a source at the sensor or its terminal, one channel after another", f"It trips at {v_} within the accuracy of the requirement, and the pre-alarm came first", stage="bench, FAT, SAT, proof test")
        if n > 1:
            add("VOTE", "VOT-01", f"Vote {f['vote']} of {n} channels", f"Each combination of demands: {m - 1 if m > 1 else 'no'} channel{'s' if m != 2 else ''} alone, then each group of {m}", f"Trip from {m} channels on, in each combination. Below that, an alarm")
        add("TIME", "TIM-05", "Response time of the whole way", "From the change at the sensor to the end of the movement, three times, with a clock that is fine enough", f"{safe} within {secs}. The slowest one counts", stage="FAT, SAT, proof test")
        add("FAULT", "DIA-01", "Loss of each part", "Open and short each input, take the supply of each channel, one module and the network away, one after another", f"Alarm for each one, and what the requirement says: {('a fault counts as ' + f['bad_counts']) if f['bad_counts'] else 'ask what a faulty channel counts as'}")
        add("RESET", "LAT-02", "Reset", "Reset while the demand is there, reset held down, reset without a demand", "No reset with a demand. Nothing starts by a reset alone")
        add("POWER", "STA-01", "Power loss and return", "Take the supply away in operation and during a trip, and bring it back", f"{safe}, and it stays until a person resets and starts")
        if f["bypass"]:
            add("BYP", "BYP-01", "Bypass", "Set each bypass, let its time run out, try two at once, restart with one active", f"Alarm and record, end after {f['bypass_max_s']:g} s, and one at a time" if f["bypass_max_s"] is not None else "Alarm, record and an end in time, and one at a time")
        add("OUT", "OUT-01", "Final elements", "Trip in the usual state and from the worst one, with one feedback held back", f"Each element reaches {safe}. A missing feedback is an alarm")
        add("CTRL", "SEP-03", "Control system during a trip", "The control system asks for the opposite during the trip, and its link is lost", "The trip wins, and nothing in the safety program changes")
        for c in LIB.values():
            g = GROUPS[c["group"]]
            if g["areas"] and in_area(c, f["area"]) and "B" in c["way"]:
                add(c["id"], c["id"], c["never"], c["how"], f"It cannot be made so. {c['prevent']}")
    if only is None:
        for c in LIB.values():
            if GROUPS[c["group"]]["level"] == "unit" and "B" in c["way"]:
                out.append({"id": f"{UNIT}-{c['id']}", "function": UNIT, "check": c["id"], "what": c["never"], "how": c["how"], "expect": f"It cannot be made so. {c['prevent']}", "watch": "Outputs, key, signature, alarm and record of the safety controller", "stage": "bench, FAT, SAT", "harm": min((f["harm"] for f in functions(v).values()), key=HARM.get, default="injury")})
    return out


# ---------- the state of each check
def changed_after(v, about, n, evidence=None):
    """The newest change that touches this function after step n. What was found in the new version itself is not old."""
    hit_ = [f"the change {k}" for k, c in v.all("change").items() if c["step"] > n and (about == UNIT or about in c["functions"]) and (evidence or {}).get("sha256") != c["files"]["new"]["sha256"]]
    f = v.get("function", about) if about != UNIT else None
    if f and f["step"] > n:
        hit_.append("the function itself")
    return hit_[-1] if hit_ else ""


class View:
    """Everything that is known, read once."""

    def __init__(self, v):
        self.v, self.auto = v, {}
        for h in compared(v):
            self.auto.setdefault((h["about"], h["check"]), []).append(h)
        self.seen, self.tests, self.cases = {}, {}, {c["id"]: c for c in cases(v)}
        for s in v.all("seen").values():
            self.seen.setdefault((s["about"], s["check"]), []).append(s)
        for i, t in v.all("test").items():
            if i in self.cases:
                self.tests.setdefault((self.cases[i]["function"], self.cases[i]["check"]), []).append((i, t["tries"][-1]))
        self.answers, self.choices, self.decided = v.all("answer"), v.all("choice"), v.all("decision")

    def state(self, about, c):
        """(state, why, always) of one check."""
        k = (about, c["id"])
        ch = self.choices.get("|".join(k))
        if ch:
            return "not applicable", f"{ch['reason']} ({ch['who']})", None
        bad = [h for h in self.auto.get(k, ()) if not h["ask"]]
        if bad:
            return "problem", "; ".join(h["text"] for h in bad), next((h["always"] for h in bad if h["always"]), None)
        looks, good = [], []
        ans = self.answers.get("|".join(k))
        for s in self.seen.get(k, ()):
            looks.append((s["step"], s["result"], s["text"], s["always"], "S" if s["how"].startswith(("logic", "chart")) else "F", s["evidence"]))
        for i, t in self.tests.get(k, ()):
            looks.append((t["step"], "tested" if t["result"] == "pass" else "problem", f"{i}: {t['observed']} ({t['who']}, {t['where']})", None, "B", None))
        if ans:
            looks.append((ans["step"], "read" if ans["result"] == "ok" else "problem", f"{ans['observed']} ({ans['who']})", next((a["key"] for a in ALWAYS.values() if a["check"] == c["id"]), None) if ans["result"] == "problem" else None, "P" if "P" in c["way"] else "F", None))
        fresh, old = [], ""
        for x in sorted(looks, key=lambda x: x[0]):
            ch_ = changed_after(self.v, about, x[0], x[5]) if x[1] != "problem" else ""
            if ch_:
                old = f"shown before {ch_}: {x[2]}"
            else:
                fresh.append(x)
        for x in reversed(fresh):       # a problem stays until the same way, or a real test, shows that it is gone
            if x[1] == "problem" and not any(y[0] > x[0] and y[1] in ("tested", "searched", "read") and (y[4] == x[4] or y[4] == "B") for y in fresh):
                return "problem", x[2], x[3]
        good = [x for x in fresh if x[1] in ("tested", "searched", "read")]
        asked = [h["text"] for h in self.auto.get(k, ()) if h["ask"]]
        if good and not (asked and not ans):
            lack = [w for w in c["way"] if w not in {x[4] for x in good} and not (w == "F" and any(x[4] in "PB" for x in good))]
            best = next((s for s in ("tested", "read", "searched") if any(x[1] == s for x in good)), "read")
            text = next(x[2] for x in reversed(good) if x[1] == best)
            return ("stand by", f"{text}. Still to come: {', '.join(WAYS[w] for w in lack)}", None) if lack else (best, text, None)
        if asked:
            return "open", "QUESTION: " + "; ".join(asked), None
        if old:
            return "old", old, None
        if fresh:
            return "not seen", fresh[-1][2], None
        return "open", "nobody looked", None

    def rows(self, only=None):
        fs, out = functions(self.v), []
        harm = min((f["harm"] for f in fs.values()), key=HARM.get, default="injury")
        for about in ([UNIT] if fs else []) + list(fs):
            if only in (None, about):
                for c in LIB.values():
                    if fits(c, about, self.v):
                        out.append({"about": about, "c": c, "harm": harm if about == UNIT else fs[about]["harm"], **dict(zip(("state", "why", "always"), self.state(about, c)))})
        order = list(STATES)
        return sorted(out, key=lambda r: (order.index(r["state"]), not r["always"], HARM[r["harm"]]))

    def level(self, r):
        own = [h["level"] for h in self.auto.get((r["about"], r["c"]["id"]), ()) if h["level"] and not h["ask"]]
        return "critical" if r["always"] or "critical" in own else own[0] if own else {"critical": "high"}.get(LEVEL[r["harm"]], LEVEL[r["harm"]]) if "S" not in r["c"]["way"] else LEVEL[r["harm"]]

    def otherwise(self, r):
        """A written decision of the functional safety person that still holds."""
        d = self.decided.get(f"{r['always']}|{r['about']}") if r["always"] else None
        return d if d and d["until"] >= today().isoformat() and d["text"] == r["why"] else None


# ---------- answers of people and AIs
def about_of(v, text, check):
    c = LIB.get(check.upper())
    if not c:
        raise Refused(f"no check {check}; see library")
    ids = ([UNIT] + list(functions(v)) if text.lower() == "all" else split(text.replace(",", ";")))
    ids = [i for i in ids if i == UNIT or i in v.all("function")] if text.lower() == "all" else ids
    for i in ids:
        if i != UNIT and i not in v.all("function"):
            raise Refused(f"no function {i}")
    good = [i for i in ids if fits(c, i, v)]
    if not good:
        raise Refused(f"{c['id']} is asked " + (f"once, for {UNIT}" if GROUPS[c["group"]]["level"] == "unit" else f"for each function{' in ' + ', '.join(GROUPS[c['group']]['areas']) if GROUPS[c['group']]['areas'] else ''}"))
    return c, good


def answer(v, a, by):
    c, ids = about_of(v, a.about, a.check)
    if a.result == "ok":
        if set(c["way"]) <= {"P"} and by == "agent":
            raise Refused(f"{c['id']}: a person shows this. Prepare it, and the person answers")
        if set(c["way"]) <= {"S"}:
            raise Refused(f"{c['id']}: the logic decides this. Use prove, chart or a test")
        if set(c["way"]) <= {"B"}:
            raise Refused(f"{c['id']}: only a test shows this. See cases, and record it with test")
        for i in ids:
            f = v.get("function", i) if i != UNIT else None
            if f and same(a.by, f["built_by"]):
                raise Refused(f"{a.by} built {i}. Somebody else has to look")
    s = K.said(a, by, 5)
    ev = K.proof(a.evidence) if a.evidence or a.result == "ok" else None
    for i in ids:
        v.put("answer", f"{i}|{c['id']}", dict(s, result=a.result, evidence=ev, step=step(v) + 1), a.by, by, f"{c['id']}: {a.result}")
    return c, ids


def test(v, a, by):
    c = next((x for x in cases(v) if x["id"] == a.case), None)
    if not c:
        raise Refused(f"no case {a.case}; see cases")
    s = K.said(a, by, 5)
    N.places(a.where)
    f = v.get("function", c["function"]) if c["function"] != UNIT else None
    if f and same(a.by, f["built_by"]):
        raise Refused(f"{a.by} built it. Somebody else has to test")
    live = production(a.where) and not re.search(r"(?i)window|outage|shutdown|turnaround|standstill", a.where)
    if live:
        raise Refused("running production is never tested. Name the window or outage, or another place")
    if by == "agent" and not a.order:
        raise Refused("an AI tests a safety function only under an order that the functional safety person signed. Give --order, from dynamic-testing")
    if production(a.where) and not a.order:
        raise Refused("a test in a production window needs the signed order: --order")
    old = v.get("test", c["id"]) or {"tries": []}
    old["tries"].append(dict(s, result=a.result, where=a.where, order=a.order or "", evidence=K.proof(a.evidence), step=step(v) + 1))
    v.put("test", c["id"], old, a.by, by, f"tested: {a.result}")
    return c


def safety_person(a, what):
    if a.role != "functional-safety":
        raise Refused(f"only the functional safety person can {what}, with --role functional-safety")


def choose(v, a):
    safety_person(a, "say that a check has no place here")
    c, ids = about_of(v, a.about, a.check)
    if len(a.reason.split()) < 5:
        raise Refused("say in --reason why it has no place here")
    for i in ids:
        f = v.get("function", i) if i != UNIT else None
        if f and same(a.by, f["built_by"]):
            raise Refused(f"{a.by} built {i}. Somebody else decides")
        v.put("choice", f"{i}|{c['id']}", {"reason": a.reason, "who": a.by, "on": today().isoformat()}, a.by, "person", "not applicable")
    return c, ids


def decide(v, a):
    """What is always a finding stays one. The functional safety person can accept it for a time, in writing."""
    safety_person(a, "decide otherwise")
    if a.rule.upper() not in ALWAYS:
        raise Refused(f"RULE is one of {', '.join(ALWAYS)}")
    hits = [r for r in View(v).rows() if r["always"] == a.rule.upper() and r["about"] == a.about and r["state"] == "problem"]
    if not hits:
        raise Refused(f"there is no open finding {a.rule.upper()} for {a.about}")
    if len(a.reason.split()) < 8:
        raise Refused("say in --reason why it is acceptable, and what protects instead")
    until = Q.day(a.until)
    if until < today() or (until - today()).days > 366:
        raise Refused("--until has to be within the next year")
    v.put("decision", f"{a.rule.upper()}|{a.about}", {"reason": a.reason, "who": a.by, "on": today().isoformat(), "until": until.isoformat(), "evidence": K.proof(a.evidence), "text": hits[0]["why"]}, a.by, "person", f"decided otherwise: {a.rule.upper()}")
    return hits[0]


def approve(v, a):
    safety_person(a, "approve the list of functions")
    fs = functions(v)
    if not fs:
        raise Refused("load functions first")
    mine = [i for i, f in fs.items() if same(a.by, f["built_by"])]
    if mine:
        raise Refused(f"{a.by} built {', '.join(mine)}. Somebody else approves")
    v.setting("approved", f"{a.by}, {today().isoformat()}")
    v.log(a.by, "person", "list of functions approved", "", {"functions": len(fs)})


# ---------- with the other skills
@attribution.traced
def share(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    exposure.keep_private(a.out)
    w, n, fs = View(v), {}, functions(v)
    rows = w.rows()

    def put(file, head, lines):
        n[file] = len(lines)
        with open(os.path.join(a.out, file), "w", encoding="utf-8", newline="") as fh:
            x = csv.writer(fh)
            x.writerow(head.split())
            x.writerows(lines)
    short = lambda c: crosswalk(c)
    name = lambda i: UNIT if i == UNIT else f"{i} {fs[i]['what']}"
    done = {i for ts in w.tests.values() for i, t in ts if t["result"] == "pass" and not changed_after(v, w.cases[i]["function"], t["step"])}
    todo = [c for c in w.cases.values() if c["id"] not in done]
    put("cases-for-dynamic-testing.csv", "id what how_to_try watch part place crosswalk", [[c["id"], f"{name(c['function'])}: {c['what']}. Wanted: {c['expect']}", c["how"], c["watch"], c["function"], c["stage"], short(LIB[c["check"]])] for c in todo])
    put("test-cases-for-fat-and-sat.csv", "id element try_to_make_this_happen how expected consequence not_by where result seen by evidence", [[c["id"], name(c["function"]), LIB[c["check"]]["never"], c["how"], c["expect"], c["harm"], fs[c["function"]]["built_by"] if c["function"] != UNIT else "", c["stage"], "", "", "", ""] for c in todo])
    put("requirements.csv", "id text kind priority level crosswalk", [[i, f"{f['what']}: when {f['hazard']}, it shall bring {f['safe_state']}" + (f" within {f['response_max_s']:g} s" if f["response_max_s"] else "") + (f", {f['target']}" if f["target"] else ""), "safety", LEVEL[f["harm"]], f["target"], short(LIB["REQ-01"])] for i, f in fs.items()])
    put("work-for-verification.csv", "id work who result priority crosswalk", [[f"{r['about']}-{r['c']['id']}", f"{name(r['about'])} must never come to this: {r['c']['never']}. {r['c']['how']}", fs[r["about"]]["built_by"] if r["about"] != UNIT else " and ".join(sorted({f["built_by"] for f in fs.values()})), f"{r['state']}: {r['why']}"[:600], LEVEL[r["harm"]], short(r["c"])] for r in rows if r["state"] in ("tested", "searched", "read", "stand by")])
    put("needs-for-validation.csv", "id kind need user situation covered_by parts stage priority crosswalk", [[f"{i}-{c}", "safety", f"{f['what']}: {t}", "Operators and maintenance of this unit", f["hazard"], "", "", "", LEVEL[f["harm"]], short(LIB[c])] for i, f in fs.items() for c, t in (("HMI-05", "people know what to do when it trips, is bypassed or is degraded"), ("PTT-02", "the proof test can be done as written, by the people who do it"))])
    put("elements-for-plc-logic.csv", "id what kind consequence built_by safety owner where signals", [[i, f["what"], "protection", f["harm"], f["built_by"], "yes", f["owner"], f["where"], "; ".join(f"{k}={x}" for k, x in (("demand", Z.expression(f["demand"], Z.vote(f["vote"])[0] if f["vote"] else 1) if f["demand"] else ""), ("output", " OR ".join(f"NOT ({x})" for x in f["outputs"])), ("reset", f["reset"]), ("bypass", " OR ".join(f"({x})" for x in f["bypass"])), ("bypass_alarm", f["bypass_alarm"])) if x)] for i, f in fs.items()])
    put("cases-for-corrective-action.csv", "id kind what when where lens severity parts items crosswalk", [[f"{r['about']}-{r['c']['id']}", "safety-gap", f"{name(r['about'])}: {r['c']['never']}. {r['why']}"[:600], today().isoformat(), fs[r["about"]]["where"] if r["about"] != UNIT else "", GROUPS[r["c"]["group"]]["lens"].replace("traceability", "quality").replace(", ", ";"), w.level(r), "", "", short(r["c"])] for r in rows if r["state"] == "problem"])
    put("actions-for-people.csv", "id what_a_person_shows how question crosswalk done_by done_on evidence", [[f"{r['about']}-{r['c']['id']}", f"{name(r['about'])}: this is not so: {r['c']['never']}", r["c"]["how"], r["why"], short(r["c"]), "", "", ""] for r in rows if "P" in r["c"]["way"] and r["state"] in ("open", "old", "stand by")])
    put("answers-for-other-skills.csv", "id skill part question answer by on evidence crosswalk", [[i.split(":", 1)[1], i.split(":", 1)[0], x["part"], x["question"], x["reply"], x["who"], x["on"], (x["evidence"] or {}).get("file", ""), x["crosswalk"]] for i, x in requests(v).items() if x["reply"]])
    put("state-of-functions.csv", "id what area consequence target state open_problems late_or_unknown_proof_test repeat_after_change", [[i, f["what"], f["area"], f["harm"], f["target"], "problem" if any(r["state"] == "problem" for r in rows if r["about"] == i) else "open" if any(r["state"] not in GOOD for r in rows if r["about"] == i) else "shown", sum(r["state"] == "problem" for r in rows if r["about"] == i), "yes" if any(r["always"] == "PROOF" for r in rows if r["about"] == i) else "no", "; ".join(c["id"] for c in w.cases.values() if c["function"] == i and c["id"] in v.all("test") and changed_after(v, i, v.get("test", c["id"])["tries"][-1]["step"]))] for i, f in fs.items()])
    return n


def requests(v, still_open=False):
    return {i: r for i, r in ((i, v.get("request", i)) for i in v.all("request")) if not (still_open and r["reply"])}


def reply(v, a):
    """The functional safety person answers what another skill asked."""
    safety_person(a, "answer the request of another skill")
    x = v.get("request", a.id)
    if not x:
        raise Refused(f"no request {a.id}; see todo")
    if len(a.reason.split()) < 5:
        raise Refused("say in --reason what the safety function does then, and how you know it")
    v.put("request", a.id, dict(x, reply=a.reason, who=a.by, on=today().isoformat(), evidence=K.proof(a.evidence)), a.by, "person", "request answered")


def collect(v, a, by):
    out = []
    if a.requests:
        if not a.skill:
            raise Refused("say with --skill which skill wrote this file")
        with open(a.requests, encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.DictReader(fh))
        if not rows or {"id", "question", "where_it_runs"} - set(rows[0]):
            raise Refused(f"{a.requests} is not requests-for-safety.csv of another skill, or it is empty")
        for r in rows:
            i, old = f"{a.skill}:{r['id']}", v.get("request", f"{a.skill}:{r['id']}")
            x = {"id": i, "part": r.get("part") or r.get("element") or r.get("change") or "", "question": r["question"], "where": r["where_it_runs"], "crosswalk": r.get("crosswalk") or ""}
            if old and all(old[k] == x[k] for k in x):
                continue
            v.put("request", i, dict(x, reply="", who="", on="", evidence=None), a.by, by, "asked by another skill")
            out.append(f"{i}: {x['part']}: {x['question']}")
    if a.dynamic:
        known = {c["id"]: c for c in cases(v)}
        with open(a.dynamic, encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.DictReader(fh))
        if not rows or {"id", "result", "seen", "by", "where", "order"} - set(rows[0]):
            raise Refused(f"{a.dynamic} is not results-for-{ME}.csv of dynamic-testing")
        for r in rows:
            c = known.get(r["id"])
            res = {"pass": "pass", "fail": "fail", "fails": "fail", "can close": "pass", "closed": "pass"}.get((r["result"] or "").strip().lower())
            if not c or not res:
                continue
            f = v.get("function", c["function"]) if c["function"] != UNIT else None
            if not r["order"].strip() or not r["seen"].strip() or not r["by"].strip():
                out.append(f"{c['id']}: NOT taken. Order, name or what was seen is missing")
                continue
            if res == "pass" and f and same(r["by"], f["built_by"]):
                out.append(f"{c['id']}: NOT taken. {r['by']} built it")
                continue
            old = v.get("test", c["id"]) or {"tries": []}
            if old["tries"] and old["tries"][-1]["observed"] == r["seen"] and old["tries"][-1]["result"] == res:
                continue
            old["tries"].append({"observed": r["seen"], "who": r["by"], "by": "as recorded there", "model": None, "session": None, "on": r.get("on") or today().isoformat(), "result": res, "where": r["where"], "order": r["order"], "evidence": {"file": os.path.basename(a.dynamic), "path": os.path.abspath(a.dynamic), "sha256": sha(a.dynamic)}, "step": step(v) + 1})
            v.put("test", c["id"], old, a.by, by, f"tested: {res}, from dynamic-testing")
            out.append(f"{c['id']}: {res}, {r['by']}")
    if a.plc:
        d = K.report_of(a.plc, "plc-logic-engineering")
        ev = {"file": os.path.basename(a.plc), "path": os.path.abspath(a.plc), "sha256": sha(a.plc)}
        for i in v.all("function"):
            mine = [x for x in d["conditions"] if x["element"] == i]
            bad = [x for x in mine if x["state"] == "happens"]
            if mine:
                seen(v, "TRP-02", i, "problem" if bad else "searched" if all(x["state"] in N.GOOD + ("no way in logic",) for x in mine) else "not seen", f"PLC skill: {len(mine)} conditions, {len(bad)} happen" + (": " + "; ".join(f"{x['id']} {x['never']}" for x in bad[:4]) if bad else ""), a.by, by, "logic of the PLC skill", ev, None, "DEMAND" if any((x["condition"] or "").startswith("TRIP-01") for x in bad) else None)
                out.append(f"{i}: {len(mine)} conditions of the PLC skill, {len(bad)} happen")
    return out


def finding(v, r):
    return {"fingerprint": digest([v.setting("project"), "safety", r["about"], r["c"]["id"]])[:16], "rule": f"SIS-{r['c']['id']}", "title": f"{r['about']}: {r['c']['never']}. {r['why']}"[:300], "file": r["about"], "line": 0, "crosswalk": crosswalk(r["c"])}


def push(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    t, w, out = Tracker(a.poam), View(v), []
    for r in w.rows():
        if r["state"] != "problem":
            continue
        f, c = finding(v, r), r["c"]
        d = w.otherwise(r)
        way = next((s["way"] for s in w.seen.get((r["about"], c["id"]), ()) if s["result"] == "problem" and s["way"]), None)
        where = v.get("function", r["about"])["where"] if r["about"] != UNIT else ""
        res = t.seen(f, a.by, by, test_result="confirmed", suggested=w.level(r), found_in=where or None, exact_fix=(f"{c['prevent']}. The functional safety person decides about it, and the function is tested again." + (f" Always a finding: {ALWAYS[r['always']]['text']}." if r["always"] else "") + (f" Accepted until {d['until']} by {d['who']}: {d['reason']}" if d else "") + (" It happens like this: " + " ".join(way) if way else ""))[:1500])
        if t.item(f["fingerprint"])["safety"] != "yes":
            t.impact(f["fingerprint"], a.by, by, "it touches a safety function", safety="yes")
        out.append(f"{label(t.item(f['fingerprint'])['id'])}: {res}, {f['title'][:140]}")
    return out


def skills(r):
    """Where a check goes next."""
    k = r["c"]["group"]
    out = ["corrective-action:root-cause"] if r["state"] == "problem" else []
    out += {"ACC": ["requirement-testing:iec-62443"], "SEP": ["requirement-testing:iec-62443", "engineering-check:plc-logic"], "TRP": ["engineering-check:plc-logic"], "COM": ["dynamic-testing:input-output"], "AIR": ["ai-testing:agents"], "SUP": ["reference:controls-benchmarks"], "OLD": ["device-testing:iot"], "CHG": ["quality-control:change"], "SIG": ["quality-control:change"], "PTT": ["quality-assurance:process"], "HMI": ["application-testing:api"]}.get(k, [])
    if "B" in r["c"]["way"]:
        out.append("dynamic-testing:input-output")
    return list(dict.fromkeys(out or ["verification:independent"]))


def next_steps(v, folder):
    have, lines, done, w = W.built(), [], set(), View(v)
    for r in w.rows():
        if r["state"] in GOOD or r["state"] == "open" and "QUESTION" not in r["why"] and "B" not in r["c"]["way"]:
            continue
        for s in skills(r):
            if (r["about"], s) in done:
                continue
            done.add((r["about"], s))
            lines.append(f"{r['about']}  ->  {s}" + (f" ({have[s]})" if s in have else " (no skill yet, a person takes it)") + f": {r['c']['never']}")
            if folder:
                exposure.keep_private(folder)
                path = os.path.join(folder, ".evidence.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"tool": ME, "finding": finding(v, r)}, fh)
                sys.stdout, keep = io.StringIO(), sys.stdout
                try:
                    chain.handoff(argparse.Namespace(evidence=path, needs=s, reason=r["c"]["never"], out=folder, no_wait=True))
                finally:
                    sys.stdout = keep
                    os.remove(path)
    return lines


def evidence_problems(v):
    out = []
    for kind in ("answer", "decision", "test"):
        for i, x in v.all(kind).items():
            for y in x["tries"] if kind == "test" else [x]:
                d = y.get("evidence")
                if d and not os.path.exists(d["path"]):
                    out.append(f"{i}: the evidence {d['file']} is missing")
                elif d and sha(d["path"]) != d["sha256"]:
                    out.append(f"{i}: the evidence {d['file']} was changed after it was recorded")
    return list(dict.fromkeys(out))


@attribution.traced
def report(v, folder):
    exposure.keep_private(folder)
    w, fs, bad = View(v), functions(v), v.problems() + evidence_problems(v)
    rows = w.rows()
    n = {k: sum(r["state"] == k for r in rows) for k in STATES}
    hot, alw = [r for r in rows if r["state"] == "problem"], [r for r in rows if r["always"]]
    page = [f"# Safety functions: {v.setting('project')}", "", f"{now()}. **{len(fs)} functions. Problems: {n['problem']}, of these always a finding: {len(alw)}. Tested: {n['tested']}. Searched in the logic: {n['searched']}. Read: {n['read']}. Nobody looked: {n['open']}. To be repeated after a change: {n['old']}.**", "",
            f"The list of functions was {'approved by ' + v.setting('approved') if v.setting('approved') else '**not approved** by the functional safety person'}. Areas: {', '.join(AREAS[x] for x in split(v.setting('areas') or ''))}.", "", "No percentage is given on purpose. One function that does not act is not made up for by others that do.", "", "| State | Checks | Meaning |", "|---|---|---|"] + [f"| {k.capitalize()} | {y} | {STATES[k]} |" for k, y in n.items() if y]
    if alw:
        page += ["", "## Always a finding", "", "A person looks at each one. Only the functional safety person can decide otherwise, in writing and for a limited time.", "", "| Rule | About | What was found | Decision |", "|---|---|---|---|"]
        for r in alw:
            d = w.otherwise(r)
            page.append(f"| {r['always']}: {cell(ALWAYS[r['always']]['text'])} | {r['about']} | {cell(r['why'])} | {cell('accepted until ' + d['until'] + ' by ' + d['who'] + ': ' + d['reason']) if d else '**open**'} |")
    if hot:
        page += ["", "## Problems", ""]
        for r in hot:
            c = r["c"]
            page += [f"### {r['about']}, {c['id']}: {c['never']}", "", f"- Seen: {r['why']}", f"- Severity: {w.level(r)}. For {GROUPS[c['group']]['lens']}", f"- **What prevents it:** {c['prevent']}"]
            for s in w.seen.get((r["about"], c["id"]), ()):
                if s["result"] == "problem" and s["way"]:
                    page += ["- The way to it:", ""] + [f"    {x}" for x in s["way"]] + [""]
            page += [f"- Practices and requirements: {cell(crosswalk(c)).replace(' &#124; ', '; ')}", ""]
    page += ["", "## Functions", "", "| Function | Safe state | Target | Vote | Response time, worst parts added | Allowed | Failure numbers by two ways | Reaches | Proof test |", "|---|---|---|---|---|---|---|---|---|"]
    for i, f in fs.items():
        t, lack = response(v, f)
        z = figures(v, f)
        page.append(f"| {i}: {cell(f['what'])} | {cell(f['safe_state'])} | {f['target'] or '**?**'} {f['mode']} | {f['vote'] or '1oo1'} | {sum(x for _, x in t):g} s{' without ' + ', '.join(lack) if lack else ''} | {f['response_max_s'] if f['response_max_s'] is not None else '**?**'} s of {f['process_safety_s'] if f['process_safety_s'] is not None else '**?**'} s | " + (f"{z['total']:.2e} and {z['second']:.2e}" if z["whole"] else "not complete: " + cell("; ".join(z["lack"][:3]))) + f" | {(z['want'][0] + ' ' + str(z['band'])) if z['whole'] and z['want'] and z['band'] else '?'} | {f['last_test'] or '**never**'}, every {f['proof_test_months'] or '**?**'} months, {f['test_scope'] or '**?**'} |")
    page += ["", "These numbers check the arithmetic of what people gave. They are no proof of an integrity level, which also needs systematic capability, architecture and the work of qualified people."]
    if requests(v):
        page += ["", "## What other skills asked", "", "| Skill and ID | Part | Question | Answer of the functional safety person |", "|---|---|---|---|"] + [f"| {cell(i)} | {cell(x['part'])} | {cell(x['question'])} | {cell(x['reply'] + ' (' + x['who'] + ', ' + x['on'] + ')') if x['reply'] else '**open**'} |" for i, x in requests(v).items()]
    if v.all("change"):
        page += ["", "## Changes of the logic", "", "| On | From, to | Places | Functions that are touched | Reason |", "|---|---|---|---|---|"] + [f"| {c['on']} | {cell(c['files']['old']['file'])}, {cell(c['files']['new']['file'])} | {len(c['diff'])} | {', '.join(c['functions']) or 'none found'}{'' if c['sure'] else ' (not followed, so all of them)'} | {cell(c['reason']) or '**NOT GIVEN**'} |" for c in v.all("change").values()]
    for about in [UNIT] + list(fs):
        mine = [r for r in rows if r["about"] == about]
        if mine:
            page += ["", f"## {'The system as a whole' if about == UNIT else about + ': ' + fs[about]['what']}", ""] + ([f"Hazard: {fs[about]['hazard']}. Worst consequence: {fs[about]['harm']}. Built by {fs[about]['built_by']}. Requirement: {fs[about]['requirement'] or '**none**'}.", ""] if about != UNIT else []) + ([f"**{BOOK['specialist'][fs[about]['area']]}**", ""] if about != UNIT and fs[about]["area"] in BOOK["specialist"] else [])
            page += ["| Must never be so | State | Seen | How it is tried |", "|---|---|---|---|"] + [f"| {r['c']['id']}: {cell(r['c']['never'])} | {r['state'] if r['state'] in GOOD else '**' + r['state'] + '**'} | {cell(r['why'])[:300]} | {cell(r['c']['how'])} ({'/'.join(r['c']['way'])}) |" for r in mine]
    used = list(dict.fromkeys(r for g in GROUPS.values() for r in g["rules"]))
    page += ["", "## Crosswalk of the groups", "", "| Group | Practice or requirement: ID and official name |", "|---|---|"] + [f"| {k}: {g['name']} | {cell(W.joined([source(t) for t in g['sources']]))} |" for k, g in GROUPS.items()] + ["", "Design rules behind them:", ""] + W.cross_table(used)
    page += ["", "## Limits of this report", "", "- It is no hazard analysis, no functional safety assessment, no validation and no certificate. It gives them questions, tests and evidence.", "- The search reads a model of the logic. Certified blocks of a maker that it does not know are named, not guessed. Sensors, wiring, valves and people are only seen by tests and by people.", "- Tables are as right as the people who filled them in.", f"- History: {'complete, nothing was changed' if not bad else 'PROBLEM: ' + '; '.join(bad)}"]
    with open(os.path.join(folder, "safety-report.md"), "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\n{3,}", "\n\n", "\n".join(page) + "\n"))
    with open(os.path.join(folder, "safety-report.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": ME, "project": v.setting("project"), "made": now(), "approved": v.setting("approved") or None, "history_problems": bad, "count": n, "functions": list(fs.values()), "parts": list(v.all("part").values()), "limits": list(v.all("limit").values()), "changes": v.all("change"), "always": [{"rule": r["always"], "about": r["about"], "text": r["why"], "decision": w.otherwise(r)} for r in alw],
                   "checks": [{"id": f"{r['about']}-{r['c']['id']}", "about": r["about"], "check": r["c"]["id"], "never": r["c"]["never"], "state": r["state"], "why": r["why"], "severity": w.level(r) if r["state"] == "problem" else None, "consequence": r["harm"], "way": r["c"]["way"], "crosswalk": crosswalk(r["c"])} for r in rows], "cases": [dict(c, tries=(v.get("test", c["id"]) or {"tries": []})["tries"]) for c in w.cases.values()]}, fh, indent=2, ensure_ascii=False)
    good = bool(rows) and all(r["state"] in GOOD or w.otherwise(r) for r in rows) and not bad and bool(v.setting("approved")) and not requests(v, True)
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
    who.add_argument("--role", choices=("functional-safety", "security", "quality", "owner"), help="a role this person holds")
    for n in ("library", "makers"):
        p = sub.add_parser(n)
        p.add_argument("what", nargs="?")
        if n == "library":
            p.add_argument("--page", action="store_true", help="the whole library as a page, for references/checks.md")
    for n in ("always", "areas", "check", "todo", "status", "audit"):
        sub.add_parser(n)
    p = sub.add_parser("init"); p.add_argument("--project", required=True); p.add_argument("--areas", default="", help="such as process,burner; see areas")
    p = sub.add_parser("load", parents=[who]); p.add_argument("kind", choices=tuple(COLUMNS)); p.add_argument("file")
    sub.add_parser("approve", parents=[who])
    for n in ("numbers", "cases"):
        sub.add_parser(n).add_argument("function", nargs="?")
    search = argparse.ArgumentParser(add_help=False)
    search.add_argument("--program"); search.add_argument("--function"); search.add_argument("--values", help="values to try for a number, such as 'PT1=0,89,91,200'"); search.add_argument("--seconds", type=float, default=300, help="time for the whole search"); search.add_argument("--most", type=int, default=30000, help="states to keep"); search.add_argument("--grid", type=float, help="milliseconds: how finely time is moved")
    sub.add_parser("prove", parents=[who, search]).add_argument("file")
    p = sub.add_parser("chart", parents=[who, search]); p.add_argument("file"); p.add_argument("logic"); p.add_argument("--delay", type=float, default=0, help="seconds that the logic may take")
    sub.add_parser("facts", parents=[who]).add_argument("file")
    p = sub.add_parser("compare", parents=[who]); p.add_argument("old"); p.add_argument("new"); p.add_argument("--program")
    p = sub.add_parser("worklist"); p.add_argument("--way", choices=tuple(WAYS)); p.add_argument("--function"); p.add_argument("--all", action="store_true")
    p = sub.add_parser("answer", parents=[who]); p.add_argument("check"); p.add_argument("result", choices=("ok", "problem")); p.add_argument("--for", dest="about", required=True); p.add_argument("--observed", required=True); p.add_argument("--evidence")
    p = sub.add_parser("test", parents=[who]); p.add_argument("case"); p.add_argument("result", choices=("pass", "fail")); p.add_argument("--observed", required=True); p.add_argument("--evidence", required=True); p.add_argument("--where", required=True); p.add_argument("--order", help="the signed order of dynamic-testing")
    p = sub.add_parser("choose", parents=[who]); p.add_argument("check"); p.add_argument("--for", dest="about", required=True); p.add_argument("--reason", required=True)
    p = sub.add_parser("decide", parents=[who]); p.add_argument("rule"); p.add_argument("about"); p.add_argument("--reason", required=True); p.add_argument("--evidence", required=True); p.add_argument("--until", required=True)
    sub.add_parser("share", parents=[who]).add_argument("--out", required=True)
    p = sub.add_parser("collect", parents=[who]); p.add_argument("--dynamic"); p.add_argument("--plc"); p.add_argument("--requests", help="requests-for-safety.csv of another skill"); p.add_argument("--skill", help="which skill wrote it")
    p = sub.add_parser("reply", parents=[who]); p.add_argument("id"); p.add_argument("--reason", required=True); p.add_argument("--evidence", required=True)
    sub.add_parser("push", parents=[who]).add_argument("--poam", required=True)
    sub.add_parser("next").add_argument("--handoffs")
    sub.add_parser("report").add_argument("--out", required=True)
    a, v = attribution.parse(ap), None
    try:
        if a.do in ("library", "makers", "always", "areas"):
            print((page() if a.page else library(a.what)) if a.do == "library" else makers(a.what) if a.do == "makers" else "\n".join(f"{x['key']:<10} {x['text']}  [{x['check']}]" for x in ALWAYS.values()) if a.do == "always" else "\n".join(f"{k:<11} {t}" + (f". {BOOK['specialist'][k]}" if k in BOOK["specialist"] else "") for k, t in AREAS.items()))
            return 0
        if not a.db:
            raise Refused("give --db with the record of your project")
        v = Q.Record(a.db, a.do == "init")
        by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if by == "agent" and a.do in ("choose", "approve", "decide", "reply"):
            raise Refused(f"only the functional safety person can do this: {a.do}")
        v.db.execute("BEGIN IMMEDIATE")
        code = act(v, a, by)
        v.db.execute("COMMIT")
        return code
    except (Refused, X.Unknown, Z.Wrong) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Refused: {'this reader does not know ' if isinstance(exc, X.Unknown) else ''}{exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error, ET.ParseError, csv.Error) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def act(v, a, by):
    if a.do == "init":
        areas = [x.lower() for x in split(a.areas.replace(",", ";"))]
        lost = [x for x in areas if x not in AREAS]
        if lost:
            raise Refused(f"no area {', '.join(lost)}. Areas: {', '.join(AREAS)}")
        v.setting("project", a.project)
        v.setting("areas", ";".join(areas))
        v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. Keep it private and backed up: it says where the protection of this plant is weak.")
    elif a.do == "load":
        done, n = load(v, a, by)
        print(f"{a.kind}: {n} rows, {len(done)} new or changed")
    elif a.do == "approve":
        approve(v, a)
        print("The list of functions is approved. A change ends the approval")
    elif a.do == "check":
        rows = compared(v)
        for h in sorted(rows, key=lambda h: (h["ask"], not h["always"])):
            print(f"{'QUESTION' if h['ask'] else 'ALWAYS A FINDING' if h['always'] else 'PROBLEM'}  {h['about']} {h['check']}: {h['text']}")
        print(f"{sum(not h['ask'] for h in rows)} problems, {sum(h['ask'] for h in rows)} questions. This compares tables only. Then: prove, chart, worklist")
        return int(any(not h["ask"] for h in rows))
    elif a.do == "numbers":
        for i, f in functions(v, a.function).items():
            t, lack = response(v, f)
            z = figures(v, f)
            print(f"{i}: {f['what']}\n  response: " + (" + ".join(f"{s} {x:g}" for s, x in t) + f" = {sum(x for _, x in t):g} s" if t else "no times") + (f", without {', '.join(lack)}" if lack else "") + (f". Allowed: {f['response_max_s']:g} s" if f["response_max_s"] is not None else ". Allowed: not given"))
            for s, vote_, x, y in z["rows"]:
                print(f"  {s:<8} {vote_}: {x:.2e} by the equation, {y:.2e} over time")
            if z["rows"]:
                print(f"  sum: {z['total']:.2e} and {z['second']:.2e} {'average on demand' if z['mode'] == 'low' else 'an hour'}. " + (f"Band: {z['want'][0]} {z['band'] or 'none'}, wanted: {f['target']}" if z["want"] else "No target given"))
            for x in z["lack"]:
                print(f"  missing: {x}")
        print("This checks arithmetic with numbers that people gave. It is no proof of an integrity level")
    elif a.do in ("prove", "chart"):
        if a.do == "prove":
            done, left = prove(v, a, by)
            for i, c, res, why, way in done:
                print(f"{i} {c}: {'HAPPENS' if res == 'problem' else 'no way in logic' if res == 'searched' else res}. {LIB[c]['never']}\n      {why}")
                for y in way or []:
                    print(f"      {y}")
            for i, x in left:
                print(f"not looked at here: {i}: {x}")
            return int(not done or any(r[2] == "problem" for r in done))
        out, text = chart(v, a, by)
        for c, e, res, why, way in out:
            if res != "searched":
                print(f"{'DOES NOT HOLD' if res == 'problem' else 'QUESTION' if res == 'ask' else 'NOT DECIDED'}  {c}  ->  {e}: {why}")
                for y in way or []:
                    print(f"      {y}")
        print(text)
        return int(any(r[2] != "searched" for r in out))
    elif a.do == "facts":
        d = facts(v, a, by)
        print(f"{d['product']} {d.get('processor', '')} {d.get('controller', '')}, firmware {d.get('firmware', '?')}, {d['level'] or 'no safety level given'}\nsignature: {d['signature'] or 'NONE'}\nlocked: {'yes' if d['locked'] else 'NO' if d['locked'] is False else '?'}\nsafety programs: {', '.join(d['programs']) or 'none found'}")
        for s, t, progs in d["used"]:
            print(f"standard tag {t} enters as {s}" + (f", used in {', '.join(progs)}. Can it release an output, or only trip?" if progs else ", not used"))
        if d["inhibited"]:
            print("inhibited modules: " + ", ".join(d["inhibited"]))
        print("This is the project file. Compare it with what the running controller shows, and load that as state")
    elif a.do == "compare":
        diff, touched, why = compare(v, a, by)
        for what, place, gone, came in diff:
            print(f"{what}: {place}" + "".join(f"\n    - {x[:200]}" for x in gone[:6]) + "".join(f"\n    + {x[:200]}" for x in came[:6]))
        if why:
            print(why)
        tests = [c["id"] for c in cases(v) if c["function"] in (touched if not why else functions(v)) or c["function"] == UNIT] if diff else []
        for i, both in touched.items():
            print(f"touches {i}: over {', '.join(both[:6])}")
        print(f"{len(diff)} places changed, {len(touched)} functions touched. " + (f"Repeat {len(tests)} cases, and search the new version again" if diff else "Both are the same for this reader"))
        return int(bool(diff))
    elif a.do == "worklist":
        rows = [r for r in View(v).rows(a.function) if (a.all or r["state"] not in GOOD) and (not a.way or a.way in r["c"]["way"])]
        for r in rows:
            print(f"{r['about']:<10} {r['c']['id']:<8} {'/'.join(r['c']['way']):<4} {r['state'].upper() if r['state'] == 'problem' else r['state']}: {r['c']['never']}" + (f"\n      {r['why']}" if r["why"] != "nobody looked" else "") + f"\n      How: {r['c']['how']}")
        print(f"{len(rows)} checks")
    elif a.do == "answer":
        c, ids = answer(v, a, by)
        print(f"{c['id']}: {a.result} for {', '.join(ids)}")
    elif a.do == "cases":
        for c in cases(v, a.function):
            print(f"{c['id']}  [{c['stage']}]  {c['what']}\n      do: {c['how']}\n      wanted: {c['expect']}")
    elif a.do == "test":
        c = test(v, a, by)
        print(f"{c['id']}: {a.result}")
        return int(a.result == "fail")
    elif a.do == "choose":
        c, ids = choose(v, a)
        print(f"{c['id']}: not applicable for {', '.join(ids)}")
    elif a.do == "decide":
        r = decide(v, a)
        print(f"{r['always']} for {r['about']}: accepted by {a.by} until {a.until}. It stays in every report")
    elif a.do == "share":
        for k, n in share(v, a, by).items():
            print(f"{k}: {n}")
    elif a.do == "collect":
        print("\n".join(collect(v, a, by)) or "nothing new")
    elif a.do == "reply":
        reply(v, a)
        print(f"{a.id}: answered. It goes back with answers-for-other-skills.csv of share")
    elif a.do == "push":
        print("\n".join(push(v, a, by)) or "nothing for the POA&M")
    elif a.do == "todo":
        w = View(v)
        rows = [r for r in w.rows() if r["state"] not in GOOD and not w.otherwise(r)]
        for r in rows:
            if r["state"] != "open" or "QUESTION" in r["why"]:
                print(f"{r['about']} {r['c']['id']} [{r['harm']}] {'ALWAYS A FINDING' if r['always'] else r['state'].upper()}: {r['c']['never']}\n      {r['why']}")
        for i, x in requests(v, True).items():
            print(f"{i} ASKS THE FUNCTIONAL SAFETY PERSON: {x['part']}: {x['question']}")
        print(f"{sum(r['state'] == 'open' for r in rows)} checks are open. See worklist")
        if not v.setting("approved"):
            print("The functional safety person has not approved the list of functions yet")
        return int(bool(rows) or bool(requests(v, True)) or not v.setting("approved"))
    elif a.do == "status":
        w = View(v)
        for about in [UNIT] + list(functions(v)):
            c = [r["state"] for r in w.rows(about)]
            print(f"{about:<12} " + ", ".join(f"{k} {c.count(k)}" for k in STATES if k in c))
        print(f"List approved: {v.setting('approved') or 'no'}")
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "nothing to hand over")
    elif a.do == "report":
        good, n = report(v, a.out)
        print(f"{a.out}/safety-report.md and .json: " + ", ".join(f"{k} {y}" for k, y in n.items() if y))
        return 0 if good else 1
    elif a.do == "audit":
        bad = v.problems() + evidence_problems(v)
        print("\n".join(dict.fromkeys(bad)) or "The history is complete, and every record and evidence file matches it")
        return int(bool(bad))
    return 0


if __name__ == "__main__":
    sys.exit(main())
