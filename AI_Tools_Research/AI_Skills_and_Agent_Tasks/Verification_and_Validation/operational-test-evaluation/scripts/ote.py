#!/usr/bin/env python3
"""Run operational test and evaluation (OT&E): can real users do the real mission with the accepted system, in real conditions, over time?

The library:
  ote.py library [CHECK, GROUP, SYSTEM TYPE, PLACE, OTE-ID, sources]
  ote.py enough --hours H --failures N | --starts N --good N | --want-hours H | --want-share 0.95  [--confidence 0.8]

What is tested, and what decides:
  ote.py --db o.db init --project NAME
  ote.py --db o.db load missions|tasks|issues|measures|definitions|systems|people|places|events|baseline FILE --by NAME     columns are in references/formats.md
  ote.py --db o.db level 1|2|3 --reason TEXT --by PERSON                 how much effort? Anything with a protection is level 3
  ote.py --db o.db plan [--out FOLDER]                                   what is missing, and the sheets for observers and users
  ote.py --db o.db approve --by PERSON [--role functional-safety]
  ote.py --db o.db phase early|first|later --reason TEXT --by PERSON     each later phase is a new one

Before an event:
  ote.py --db o.db version V --evidence FILE --by NAME                   what really runs in production now
  ote.py --db o.db prove PLACE WHAT --way tried|seen|paper --observed TEXT --evidence FILE [--until DATE] --by PERSON
  ote.py --db o.db allow EVENT --limits TEXT --stop WORD --back TEXT --reason TEXT --until DATE --by PERSON --role owner|functional-safety
  ote.py --db o.db ready [--open --reason TEXT --evidence FILE --by PERSON --role ROLE]        the readiness review of this phase

Running it:
  ote.py --db o.db begin EVENT --users NAME[,NAME] --shift TEXT --by NAME
  ote.py --db o.db end EVENT done|partial|stopped --observed TEXT --evidence FILE [--at "YYYY-MM-DD HH:MM"] [--helped NAME --how TEXT [--as-usual]] --by NAME
  ote.py --db o.db back EVENT --observed TEXT --evidence FILE --by PERSON               production is as before, seen by somebody else
  ote.py --db o.db load data|times|failures|bypasses FILE --by NAME
  ote.py --db o.db authenticate EVENT --reason TEXT --by PERSON --role ROLE             two people of different roles say that the data is right
  ote.py --db o.db exclude LINE --reason TEXT --by PERSON
  ote.py --db o.db score FAILURE mission|essential|other|not-counted --reason TEXT --by PERSON --role ROLE       two people of different roles agree
  ote.py --db o.db change ID --what TEXT --affects SYSTEM[,SYSTEM]|all [--for-test] [--fixes DEFICIENCY] --by NAME
  ote.py --db o.db comparable CHANGE --reason TEXT --evidence FILE --by PERSON          data from before the change still counts
  ote.py --db o.db pool PHASE --reason TEXT --evidence FILE --by PERSON                 data of another phase counts here, too
  ote.py --db o.db check CHECK pass|fail|partial|na|deferred --observed TEXT [--evidence FILE] [--owner NAME --until DATE] --by NAME
  ote.py --db o.db load checks SHEET.csv --by NAME
  ote.py --db o.db confirm CHECK ... --by PERSON                         a person confirms what an AI prepared
  ote.py --db o.db baseline ABOUT same|differs|closed --observed TEXT --evidence FILE --by NAME

What it means:
  ote.py --db o.db limitation ID --about ISSUE|all --severity minor|major|severe --text TEXT --by NAME
  ote.py --db o.db deficiency [ID [--what TEXT --task TASK --level severe|major|minor] [--owner NAME --until DATE --interim TEXT] [--agree] [--closed-by EVENT] --reason TEXT --by NAME]
  ote.py --db o.db measures | issues                                     each measure with its interval, each question with its answer
  ote.py --db o.db resolve ISSUE satisfied|not-satisfied|not-resolved --reason TEXT --by PERSON
  ote.py --db o.db conclude effective|suitable|survivable|safe yes|limits|no|not-resolved --reason TEXT --by PERSON
  ote.py --db o.db decision go|limits|fix|stop --reason TEXT --evidence FILE [--limit TEXT --until DATE] [--next DATE] --by PERSON --role owner|functional-safety
  ote.py --db o.db started YYYY-MM-DD --by NAME                          full use began
  ote.py --db o.db statement TEXT --by NAME                              anybody concerned adds it to the report

Looking at it:
  ote.py --db o.db always | compare                                      what is always a finding | every finding
  ote.py --db o.db decide ABOUT RULE --reason TEXT --evidence FILE --until DATE --by PERSON --role owner|functional-safety
  ote.py --db o.db walk --out FILE | answer OTE-ID yes|no|na|unknown --observed TEXT [--evidence FILE] --by NAME | agree OTE-ID ... --by PERSON

With the other skills:
  ote.py --db o.db collect [--operation for-operation.csv] [--criteria criteria-for-verification.csv --out FOLDER] --by NAME
  ote.py --db o.db share --out FOLDER | push --poam poam.db --by NAME | next [--handoffs FOLDER]
  ote.py --db o.db todo | status | audit | report --out FOLDER

An AI adds --agent --model MODEL --session ID --why REASON to every step, or it is refused. People add --by, --why and --where.

It never operates or connects to equipment. People run events. It plans, calculates, compares and records. Every step is saved at once
to one SQLite file, with a history that can be added to but not edited. Standard library only.
Exit codes: 0 = done, 1 = refused, or something is open or was found, 2 = error.
"""
import argparse
import csv
import datetime as dt
import json
import math
import os
import re
import sqlite3
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(SKILL, "..", "acceptance-testing", "scripts"))
try:
    import accept as A      # evidence files, plain words and tables. It brings the record of quality-control
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the acceptance-testing skill of the same catalog. Get the whole catalog.")
from accept import Q, Refused, Tracker, V, VAGUE, attribution, chain, day, digest, exposure, fault, label, now, person, proof, same, sha, split, table, words, write, yes      # noqa: E402

TOOL = "operational-test-evaluation"
with open(os.path.join(SKILL, "assets", "library.json"), encoding="utf-8") as _fh:
    LIB = json.load(_fh)
CHECKS, GROUPS, SYSTEMS, PLACES = {x["id"]: x for x in LIB["checks"]}, LIB["groups"], LIB["systems"], LIB["places"]
PROOFS, ALLOWED, OWN = LIB["proofs"], LIB["allowed"], {x["id"]: x for x in LIB["own"]}
ENDS = {"effective": "Operationally effective", "suitable": "Operationally suitable", "survivable": "Operationally survivable", "safe": "Safe in operation"}
TYPES = ("hours", "starts", "value", "availability", "person")
CLASSES = ("mission", "essential", "other", "not-counted")
LEVELS = ("severe", "major", "minor")
ROLES = ("owner", "ote-lead", "user", "observer", "functional-safety", "security", "maintenance", "builder", "quality", "authority", "scribe")
SCORERS = ("owner", "ote-lead", "user", "functional-safety", "maintenance", "quality")
HARM = ("change", "load", "failure", "attack", "protection")
FIELDS = {      # needed; may be left out
    "missions": ("id what never owner", "users length"),
    "tasks": ("id mission what consequence", "user start end critical safety"),
    "issues": ("id conclusion question tasks", "conditions"),
    "measures": ("id issue what type basis", "systems counts source min max unit confidence share number critical group_by claimed crosswalk"),
    "definitions": ("class text example", ""),
    "systems": ("id what type built_by", "like safety partners site"),
    "people": ("who role", "company shifts until"),
    "places": ("id kind what version", "systems differs from until turn_back touches"),
    "events": ("id what place kind issues", "phase conditions opens on hours practised crosswalk"),
    "baseline": ("about what text", "owner until"),
    "data": ("id measure event on", "value good total hours user shift condition observed source evidence"),
    "times": ("system event from to state", "why"),
    "failures": ("id system event on what kind effect", "task noticed_by same_as covered_by hours safety evidence"),
    "bypasses": ("id system kind from", "until reason approved_by meanwhile")}
ONE = {"missions": "mission", "tasks": "task", "issues": "issue", "measures": "measure", "definitions": "definition", "systems": "system", "people": "person", "places": "place", "events": "event", "baseline": "baseline", "data": "data", "times": "time", "failures": "failure", "bypasses": "bypass"}
NO_ID = ("people", "baseline", "definitions", "times")
PLAN = ("missions", "tasks", "issues", "measures", "definitions", "systems")
SEEN = ("data", "times", "failures", "bypasses")
FAILS = ("hardware", "software", "settings", "people", "network", "supply", "other")
STATES = ("up", "down", "standby", "planned", "excluded")
SHEET = ["check", "must_be_true", "how", "result", "observed", "evidence", "owner", "until", "seen_by"]
ALWAYS = {      # rule: (text, the role that can decide otherwise; "" = nobody)
    "BUILDER": ("The maker or integrator operated, repaired or helped during the test, more than in real life", ""),
    "NOTREAL": ("Tested version, place or users differ from real use, and nobody wrote it down", ""),
    "SCORED": ("A failure was taken out or got a lower class by one person or an AI", ""),
    "TOOSHORT": ("A claim about reliability or safety without enough hours, starts or cases", ""),
    "MOVED": ("A limit, question or failure definition was changed after results were seen", "owner"),
    "PLACE": ("Attack, load, wrong input or a change outside of its approved test place, or the place still touches running control or a protection", ""),
    "COVER": ("The backup, spare path or redundant part is under test, and nobody covers the mission or protection", "owner"),
    "UNSEEN": ("A protection was bypassed, forced or defective during the test, and nobody recorded why and what protected the people", "functional-safety"),
    "HIDDEN": ("A serious deficiency was lowered or taken out, and whoever found it does not agree", "")}
RANK = {"satisfied": 0, "not-resolved": 1, "not-satisfied": 2}
END_RANK = {"yes": 0, "limits": 1, "not-resolved": 2, "no": 3}
today = dt.date.today


class Record(Q.Record):
    def problems(self):
        bad = super().problems()

        def files(x):
            if isinstance(x, dict):
                if "sha256" in x and "path" in x:
                    yield x
                for y in x.values():
                    yield from files(y)
            elif isinstance(x, list):
                for y in x:
                    yield from files(y)
        for r in self.db.execute("SELECT kind, id, data FROM docs"):
            for e in files(json.loads(r["data"])):
                if not os.path.exists(e["path"]) or sha(e["path"]) != e["sha256"]:
                    bad.append(f"{r['kind']} {r['id']}: the evidence {os.path.basename(e['path'])} is missing or was changed after it was recorded")
        return bad

    def step(self):
        return self.db.execute("SELECT COALESCE(MAX(n), 0) FROM history").fetchone()[0]


# ---------- how much is enough
def _root(low_side, lo, hi):
    for _ in range(100):
        m = (lo + hi) / 2
        lo, hi = (m, hi) if low_side(m) else (lo, m)
    return (lo + hi) / 2


def _few(m, n):
    """Chance of at most n failures when m are expected."""
    return math.exp(-m) * math.fsum(math.exp(k * math.log(m) - math.lgamma(k + 1)) for k in range(n + 1)) if m > 0 else 1.0


def between(hours, failures, conf=0.8):
    """Mean time between failures at a constant rate: (average or None, lower limit, upper limit or None). Each limit is one-sided."""
    low = hours / _root(lambda m: _few(m, failures) > 1 - conf, 1e-9, failures * 3 + 100)
    high = hours / _root(lambda m: _few(m, failures - 1) > conf, 1e-9, failures * 3 + 100) if failures else None
    return (hours / failures if failures else None), low, high


def _tail(p, n, k):
    """Chance of k or more good ones among n."""
    if p <= 0 or p >= 1:
        return float(p >= 1 or k == 0)
    return math.fsum(math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * math.log(p) + (n - i) * math.log1p(-p)) for i in range(k, n + 1))


def share_of(good, total, conf=0.8):
    """Share of good ones: (share, lower limit, upper limit). Exact, each limit is one-sided."""
    low = 0.0 if good == 0 else _root(lambda p: _tail(p, total, good) < 1 - conf, 0, 1)
    high = 1.0 if good == total else _root(lambda p: _tail(p, total, good + 1) < conf, 0, 1)
    return good / total, low, high


def starts_needed(want, conf):
    return math.ceil(math.log(1 - conf) / math.log(want) - 1e-9)


def enough(a):
    c, out = a.confidence, []
    if not 0.5 <= c < 1:
        raise Refused("the confidence is between 0.5 and 1, such as 0.8")
    if a.hours is not None:
        if a.failures is None or a.hours <= 0 or a.failures < 0:
            raise Refused("give --hours above 0 and --failures")
        p, lo, hi = between(a.hours, a.failures, c)
        out.append(f"{a.hours:g} hours with {a.failures} failures: average " + (f"{p:,.0f} h" if p else "not known") + f", at least {lo:,.0f} h with {c:.0%} confidence" + (f", at most {hi:,.0f} h" if hi else ""))
    if a.starts is not None:
        if a.good is None or not 0 <= a.good <= a.starts or not a.starts:
            raise Refused("give --starts and --good, and not more good ones than starts")
        p, lo, hi = share_of(a.good, a.starts, c)
        out.append(f"{a.good} of {a.starts} starts worked: {p:.1%}, at least {lo:.1%} with {c:.0%} confidence, at most {hi:.1%}")
    if a.want_hours:
        out += [f"To show {a.want_hours:g} h between failures with {c:.0%} confidence:"] + [f"  with {n} failures, run {a.want_hours / between(1, n, c)[1]:,.0f} h" for n in range(4)]
    if a.want_share:
        if not 0 < a.want_share < 1:
            raise Refused("the wanted share is between 0 and 1, such as 0.95")
        out.append(f"To show that {a.want_share:.1%} work with {c:.0%} confidence: {starts_needed(a.want_share, c)} starts without a single failure")
    if not out:
        raise Refused("give --hours and --failures, --starts and --good, --want-hours, or --want-share")
    return "\n".join(out + ["This assumes a constant failure rate, and starts that do not depend on each other. For a protection, the calculation of the functional safety person counts, and not this one."])


# ---------- reading
def system_type(name, like=""):
    for t in (name, like):
        u = " ".join((t or "").upper().replace("-", " ").split())
        if u in ("BMS", "BMS SYSTEM"):
            raise Refused("BMS can mean two things. Is it the building management system? Then write building automation. Or is it the burner management system? Then write it out. Ask the person")
        for k, x in SYSTEMS.items():
            if u and u in (k, x["name"].upper(), *(y.upper() for y in x["aliases"])):
                return k
    raise Refused(f"{name!r} is not a system type here. Write the closest one into like: {', '.join(SYSTEMS)}")


def num(i, k, t):
    if t in ("", None):
        return None
    try:
        x = float(str(t).replace(",", "."))
    except ValueError:
        raise Refused(f"{i}: {k} is a number, and not {t!r}") from None
    if not math.isfinite(x) or x < 0 and k not in ("value", "min", "max"):
        raise Refused(f"{i}: {k} cannot be {t}")
    return x


def moment(t):
    for f in ("%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime((t or "").strip()[:16], f)
        except ValueError:
            pass
    raise Refused(f"{t!r} is not a time like 2027-01-31 14:05")


def levels(t):
    """season: summer, winter; load: peak  ->  {season: [summer, winter], load: [peak]}"""
    out = {}
    for p in re.split(r"[;|]", t or ""):
        k, _, x = p.partition(":" if ":" in p else "=")
        if k.strip() and x.strip():
            out.setdefault(k.strip().lower(), []).extend(y.strip().lower() for y in x.split(",") if y.strip())
    return out


def need(have, i, what, x):
    if x not in have:
        raise Refused(f"{i}: there is no {what} {x or '(nothing)'}")
    return x


def one_of(i, k, x, allowed):
    if x not in allowed:
        raise Refused(f"{i}: {k} is one of {', '.join(allowed)}, and not {x or '(nothing)'}")
    return x


def rows_of(path):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return [{str(k).strip().lower().replace(" ", "_"): (x or "").strip() for k, x in r.items() if k} for r in csv.DictReader(fh)]


def load(v, a, by):
    if a.kind == "checks":
        return load_checks(v, a, by)
    fields = FIELDS[a.kind][0].split()
    if a.kind in NO_ID:
        rows = rows_of(a.file)
        if not rows:
            raise Refused(f"{a.file} is empty")
        for n, r in enumerate(rows, 2):
            lack_ = [k for k in fields if not r.get(k)]
            if lack_:
                raise Refused(f"{a.file}, line {n}: {', '.join(lack_)} is missing")
    else:
        rows = table(a.file, a.kind, *fields)
    with v.db:
        return store(v, a.kind, rows, a.by, by, os.path.dirname(os.path.abspath(a.file))), len(rows)


def tidy(v, w, kind, x, base):
    """Check one row and bring it into form. Returns its ID."""
    i = x.get("id", "")
    if kind == "missions":
        fault(x["what"], 5)
    elif kind == "tasks":
        need(w.missions, i, "mission", x["mission"])
        x["safety"] = "yes" if yes(x["safety"]) else "no"
        x["critical"] = "no" if x["critical"].lower() in ("no", "n") and x["safety"] == "no" else "yes"
    elif kind == "issues":
        x["conclusion"], x["tasks"], x["conditions"] = one_of(i, "conclusion", x["conclusion"].lower(), ENDS), split(x["tasks"]), levels(x["conditions"])
        if not x["question"].rstrip().endswith("?"):
            raise Refused(f"{i}: a critical operational issue is a question. Write it with a question mark")
        for t in x["tasks"]:
            need(w.tasks, i, "task", t)
    elif kind == "measures":
        need(w.issues, i, "issue", x["issue"])
        x["type"], x["basis"], x["counts"] = one_of(i, "type", x["type"].lower(), TYPES), one_of(i, "basis", x["basis"].lower(), ("required", "derived", "own", "none")), one_of(i, "counts", x["counts"].lower() or "mission", ("mission", "essential", "all"))
        x["systems"] = [need(w.systems, i, "system", s) for s in split(x["systems"])]
        if x["type"] in ("hours", "availability") and not x["systems"]:
            raise Refused(f"{i}: of which systems? Name them in systems")
        x.update({k: num(i, k, x[k]) for k in ("min", "max", "confidence", "share", "number")})
        if x["type"] != "person" and x["min"] is None and x["max"] is None and x["basis"] != "none":
            raise Refused(f"{i}: give min or max. If nobody knows a limit, write none as basis, and a person judges it")
        if x["type"] in ("hours", "starts", "availability") and x["basis"] != "none" and x["min"] is None:
            raise Refused(f"{i}: {x['type']} needs min")
        if x["type"] in ("starts", "availability") and x["min"] is not None and not 0 < x["min"] < 1:
            raise Refused(f"{i}: min is a share between 0 and 1, such as 0.95. Nothing works every time")
        x["confidence"], x["share"] = x["confidence"] or 0.8, x["share"] or 1.0
        if not 0.5 <= x["confidence"] < 1 or not 0 < x["share"] <= 1:
            raise Refused(f"{i}: confidence is between 0.5 and 1, and share between 0 and 1")
        x["critical"], x["group_by"] = "no" if x["critical"].lower() in ("no", "n") else "yes", one_of(i, "group_by", x["group_by"].lower(), ("", "shift", "condition", "user"))
    elif kind == "definitions":
        i = x["class"] = one_of("definition", "class", x["class"].lower(), CLASSES)
        fault(x["example"], 3)
    elif kind == "systems":
        x["profile"], s = system_type(x["type"], x["like"]), x["safety"].lower()
        x["safety"] = "yes" if SYSTEMS[x["profile"]]["safety"] or yes(s) else "no" if s in ("no", "n") else "?"
    elif kind == "people":
        x["role"], x["shifts"] = one_of(x["who"], "role", x["role"].lower().replace(" ", "-"), ROLES), split(x["shifts"].lower())
        i = f"{x['who']}|{x['role']}"
        if x["until"]:
            day(x["until"])
    elif kind == "places":
        x["kind"], x["systems"] = one_of(i, "kind", x["kind"].lower(), PLACES), [need(w.systems, i, "system", s) for s in split(x["systems"])]
        x["touches"] = "yes" if yes(x["touches"]) else "no" if x["touches"].lower() in ("no", "n") else "?"
        if x["kind"] == "window":
            if not (x["from"] and x["until"] and x["turn_back"]):
                raise Refused(f"{i}: a maintenance window has from, until, and turn_back: the last point to turn back")
            if not moment(x["from"]) < moment(x["turn_back"]) < moment(x["until"]):
                raise Refused(f"{i}: the last point to turn back lies between start and end")
    elif kind == "events":
        p = w.places[need(w.places, i, "place", x["place"])]
        x["kind"], x["phase"] = one_of(i, "kind", x["kind"].lower(), ALLOWED), one_of(i, "phase", x["phase"].lower() or w.phase.split("-")[0], ("early", "first", "later"))
        if ALLOWED[x["kind"]][p["kind"]] == "no":
            raise Refused(f"{i}: {x['kind']} does not belong in: {PLACES[p['kind']]['name'].lower()}. It can run in: " + ", ".join(PLACES[k]["name"].lower() for k, y in ALLOWED[x["kind"]].items() if y != "no"))
        x["issues"], x["conditions"], x["hours"] = [need(w.issues, i, "issue", s) for s in split(x["issues"])], levels(x["conditions"]), num(i, "hours", x["hours"])
        if x["on"]:
            day(x["on"])
    elif kind == "baseline":
        i = f"{x['what']}|{x['about']}"
        if x["until"]:
            day(x["until"])
    elif kind == "data":
        m, e = w.measures[need(w.measures, i, "measure", x["measure"])], w.runs.get(x["event"])
        if not e or not e.get("ended"):
            raise Refused(f"{i}: data belongs to an event that began and ended here. {x['event'] or '(nothing)'} has not")
        if w.measures[x["measure"]]["issue"] not in w.events[x["event"]]["issues"]:
            raise Refused(f"{i}: {x['event']} was not planned for the question {m['issue']} of {x['measure']}. Results are not collected for whatever fits")
        if day(x["on"]) > today():
            raise Refused(f"{i}: {x['on']} is in the future")
        if not e["began"][:10] <= x["on"][:10] <= e["ended"][:10]:
            raise Refused(f"{i}: {x['on']} is not inside of {x['event']}, {e['began']} to {e['ended']}")
        x.update({k: num(i, k, x[k]) for k in ("value", "good", "total", "hours")})
        t, x["shift"], x["condition"] = m["type"], x["shift"].lower() or e["shift"], x["condition"].lower()
        if t == "availability":
            raise Refused(f"{i}: availability comes from load times")
        if t == "hours" and not x["hours"] or t == "value" and x["value"] is None or t in ("starts", "person") and x["good"] is None:
            raise Refused(f"{i}: {x['measure']} needs " + {"hours": "hours", "value": "value", "starts": "good and total", "person": "good: 1 for yes and 0 for no"}[t])
        long = (moment(e["ended"]) - moment(e["began"])).total_seconds() / 3600 + 0.1
        if t == "hours" and x["hours"] > long * (x["total"] or 1):
            raise Refused(f"{i}: {x['hours']:g} hours do not fit into {x['event']}, which took {long:.1f}. If several units ran side by side, write their number into total")
        if t in ("starts", "person"):
            x["total"] = 1.0 if x["total"] is None else x["total"]
            if not 0 <= x["good"] <= x["total"] or x["total"] < 1 or x["good"] % 1 or x["total"] % 1:
                raise Refused(f"{i}: good and total are whole numbers, and good is not more than total")
        if t == "person" and (words(x["observed"]) < 3 or VAGUE.match(x["observed"])):
            raise Refused(f"{i}: what did the person see? Write it into observed")
        x["file"], x["step"] = proof(x["evidence"], base) if x["evidence"] else None, v.step() + 1
    elif kind == "times":
        need(w.systems, "times", "system", x["system"])
        need(w.runs, "times", "event that began here:", x["event"])
        x["state"] = one_of(x["system"], "state", x["state"].lower(), STATES)
        if not moment(x["from"]) < moment(x["to"]):
            raise Refused(f"{x['system']}: {x['from']} is not before {x['to']}")
        if x["state"] in ("excluded", "planned") and words(x["why"]) < 2:
            raise Refused(f"{x['system']}, {x['from']}: why does {x['state']} time not count? Write it into why")
        i, x["step"] = f"{x['system']}|{x['from']}", v.step() + 1
    elif kind == "failures":
        need(w.systems, i, "system", x["system"])
        need(w.runs, i, "event that began here:", x["event"])
        x["kind"], x["effect"], x["noticed_by"] = one_of(i, "kind", x["kind"].lower(), FAILS), one_of(i, "effect", x["effect"].lower(), CLASSES[:3]), x["noticed_by"].lower()
        x["safety"] = "yes" if yes(x["safety"]) else "no"
        if x["task"]:
            need(w.tasks, i, "task", x["task"])
        moment(x["on"])
        x["hours"], x["file"], x["step"] = num(i, "hours", x["hours"]), proof(x["evidence"], base) if x["evidence"] else None, v.step() + 1
    elif kind == "bypasses":
        need(w.systems, i, "system", x["system"])
        x["kind"] = one_of(i, "kind", x["kind"].lower(), ("bypass", "force", "defect", "alarm-off"))
        moment(x["from"])
        if x["until"]:
            moment(x["until"])
    return i


def store(v, kind, rows, who, by, base=None):
    names, new, w, one = " ".join(FIELDS[kind]).split(), 0, World(v), ONE[kind]
    have = v.all(one)
    plain = lambda y: {k: z for k, z in y.items() if k not in ("step", "moved", "seen", "excluded")}
    if kind in ("data", "times", "failures") and not approved(w):
        raise Refused("the plan is not approved. Questions, limits and definitions stand before the first result; see plan")
    for r in rows:
        x = {k: r.get(k) or "" for k in names}
        i = tidy(v, w, kind, x, base)
        x, old = json.loads(json.dumps(x)), have.get(i)
        if old and plain(old) == plain(x):
            continue
        if old and kind == "failures":
            raise Refused(f"{i}: a recorded failure is not changed. Two people of different roles use score")
        if old and kind in ("data", "times"):
            raise Refused(f"{i}: a recorded line is not changed. Use exclude with a reason, and load a new one")
        if old and kind == "bypasses" and any(old[k] and old[k] != x[k] for k in old):
            raise Refused(f"{i}: what is recorded stays. Only empty fields can be filled in")
        if kind == "places" and old and any(not r_["ended"] and w.events[e]["place"] == i for e, r_ in w.runs.items()):
            raise Refused(f"{i}: an event runs there now")
        if kind == "events" and i in w.runs:
            raise Refused(f"{i}: it began already. Plan a new event")
        if kind in PLAN[:5] and w.results():
            x["moved"] = (old or {}).get("moved", []) + [{"on": today().isoformat(), "by": who, "was": plain(old) if old else None}]
        v.put(one, i, x, who, by, f"{one} loaded")
        have[i], new = x, new + 1
        if kind not in SEEN:
            w = World(v)
    if new and kind in PLAN:
        v.setting("approvals", "{}")
    return new


# ---------- everything together
class World:
    def __init__(self, v):
        self.v, g = v, v.all
        self.missions, self.tasks, self.issues, self.measures, self.definitions = g("mission"), g("task"), g("issue"), g("measure"), g("definition")
        self.systems, self.people, self.places, self.events, self.baseline = g("system"), g("person"), g("place"), g("event"), g("baseline")
        self.data, self.times, self.failures, self.bypasses, self.changes = g("data"), g("time"), g("failure"), g("bypass"), g("change")
        self.runs, self.proofs, self.allowed, self.checks, self.limits = g("run"), g("proof"), g("allow"), g("check"), g("limitation")
        self.lacks, self.resolved, self.concluded, self.chosen, self.decisions = g("deficiency"), g("resolved"), g("concluded"), g("choice"), g("decision")
        self.opened, self.versions, self.votes = g("ready"), g("version"), g("votes")
        self.phase = v.setting("phase") or "first"
        self.kind = self.phase.split("-")[0]
        self.protect = any(x["safety"] == "yes" for x in (*self.systems.values(), *self.tasks.values()))
        self.ai = any(x["profile"] == "AI" for x in self.systems.values())
        self.level = 3 if self.protect else int(v.setting("level") or 0)
        self.pools = json.loads(v.setting("pool") or "{}")
        self.memo = {}

    def results(self):
        return bool(self.data or self.failures or self.times)

    # people
    def has(self, role):
        return [x["who"] for x in self.people.values() if x["role"] == role and (not x["until"] or x["until"] >= today().isoformat())]

    def is_a(self, who, *roles):
        return any(same(who, p) for r in roles for p in self.has(r))

    def builder(self, who):
        """Does this person belong to a company that built something here?"""
        mine = [x for x in self.people.values() if same(x["who"], who)]
        firms = [x["company"] for x in mine if x["company"]] + [who]
        return any(x["role"] == "builder" for x in mine) or any(same(c, s["built_by"]) for c in firms for s in self.systems.values())

    # places and permission
    def running(self):
        return list(self.versions.values())[-1]["version"] if self.versions else ""

    def systems_of(self, e):
        return self.places[self.events[e]["place"]]["systems"] or list(self.systems)

    def guarded(self, e):
        return any(self.systems[s]["safety"] == "yes" for s in self.systems_of(e))

    def touched(self, change, ids):
        a = self.changes[change]["affects"]
        return "all" in a or bool(set(a) & set(ids))

    def proven(self, place, what, at=None):
        """'' when somebody showed it and it still holds, or why it does not."""
        p, at = self.proofs.get(f"{place}|{what}"), at or today().isoformat()
        if not p:
            return "nobody showed it"
        if p["way"] == "paper":
            return "it stands on paper only. Try it, or see it"
        if p["on"] > at or (day(at) - day(p["on"])).days > PROOFS[what][1] or p["until"] and p["until"] < at:
            return f"it was shown on {p['on']}, and that is too long ago or over"
        hit = [c for c, x in self.changes.items() if x["step"] > p["step"] and x["on"] <= at and self.touched(c, [place, *(self.places[place]["systems"] or self.systems)])]
        return f"{hit[-1]} changed something after it was shown" if hit else ""

    def way(self, e):
        """yes, ask or safety: which permission this event needs."""
        x = self.events[e]
        k = ALLOWED[x["kind"]][self.places[x["place"]]["kind"]]
        return "safety" if k == "ask" and x["kind"] in HARM and self.guarded(e) else k

    def signers(self, e):
        return {"yes": [], "ask": ["owner"], "safety": ["owner", "functional-safety"]}[self.way(e)] if self.protect or self.way(e) != "safety" else ["owner"]

    def needs_cover(self, e):
        x = self.events[e]
        return bool(x["opens"]) or self.places[x["place"]]["kind"] == "backup" and x["kind"] != "watch"

    def proofs_for(self, e):
        x = self.events[e]
        kind = self.places[x["place"]]["kind"]
        out = [k for k in PLACES[kind]["proofs"] if k != "cover"]
        return out + (["border"] if x["kind"] == "attack" and kind != "lab" and "border" not in out else [])

    def stops(self, e, at=None):
        """Everything that still stops this event."""
        x, out, at = self.events[e], [], at or today().isoformat()
        p = self.places[x["place"]]
        if not approved(self):
            out.append("the plan is not approved")
        if self.phase not in self.opened:
            out.append(f"the readiness review of phase {self.phase} is not open; see ready")
        if x["phase"] != self.kind:
            out.append(f"it is planned for the phase {x['phase']}, and this is {self.phase}")
        for k in self.proofs_for(e):
            why = self.proven(x["place"], k, at)
            if why:
                out.append(f"{x['place']}, {k}: {PROOFS[k][0]}. {why[0].upper() + why[1:]}")
        why = self.needs_cover(e) and self.proven(x["place"], "cover", at)
        if why and not decided(self, e, "COVER"):
            out.append(f"{x['place']}, cover: {PROOFS['cover'][0]}. {why[0].upper() + why[1:]}. Show it, or a person decides it, with: decide {e} COVER")
        for role in self.signers(e):
            al = self.allowed.get(e, {}).get(role)
            if not al or al["until"] < at or al["state"] != event_state(self, e):
                out.append(f"the {role.replace('-', ' ')} person has not allowed this event as it is planned now, with: allow")
        if x["kind"] in HARM and p["kind"] in ("backup", "test-zone") and p["touches"] != "no":
            out.append(f"{x['place']}: does it touch running control or a protection? Only no in touches lets this event begin")
        if not self.versions:
            out.append("which version runs in production now? Record it, with: version")
        return out

    # what counts
    def helped(self, e):
        """People of the maker who operated, or helped more than on a normal day."""
        r = self.runs.get(e, {})
        return [u for u in r.get("users", []) if self.builder(u)] + ([r["helped"]] if r.get("helped") and self.builder(r["helped"]) and not r["as_usual"] else [])

    def authentic(self, e):
        got = self.runs.get(e, {}).get("authentic", {})
        return len(got) > 1 and len({x["role"] for x in got.values()}) > 1

    def late(self, step, systems):
        """A later change that nobody showed to be harmless."""
        return next((c for c, x in self.changes.items() if x["step"] > step and not x.get("comparable") and self.touched(c, systems or self.systems)), "")

    def here(self, e):
        ph = self.runs.get(e, {}).get("phase")
        return ph == self.phase or ph in self.pools

    def unused(self, x, systems):
        """'' when this line counts, or why it does not."""
        e = x["event"]
        if x.get("excluded"):
            return f"taken out: {x['excluded']['reason']}"
        if not self.here(e):
            return f"from phase {self.runs.get(e, {}).get('phase')}"
        if self.helped(e):
            return "the maker helped"
        if not self.authentic(e):
            return "not authenticated yet"
        c = self.late(x["step"], systems)
        return f"from before the change {c}" if c else ""

    def verdict(self, f):
        """(class, settled). One voice alone makes nothing smaller."""
        for c in CLASSES:
            if sum(y["class"] == c for y in self.votes.get(f, {}).values()) >= 2:
                return c, True
        return self.failures[f]["effect"], False

    def fails(self, systems, counts):
        reach = CLASSES[:{"mission": 1, "essential": 2, "all": 3}[counts]]
        return [f for f, x in self.failures.items() if x["system"] in systems and self.verdict(f)[0] in reach and self.unused(x, systems) in ("", "not authenticated yet")]

    def rows(self, m):
        x = self.measures[m]
        return {i: d for i, d in self.data.items() if d["measure"] == m and not self.unused(d, x["systems"])}

    def measure(self, m):
        if m not in self.memo:
            self.memo[m] = self._measure(m)
        return self.memo[m]

    def _measure(self, m):
        x = self.measures[m]
        t, c, lo_, hi_ = x["type"], x["confidence"], x["min"], x["max"]
        free = ", without a limit: a person judges it"

        def out(state, text, n=0, point=None, low=None, high=None):
            return {"state": state, "text": text, "n": n, "point": point, "low": low, "high": high}
        why = [self.unused(d, x["systems"]) for d in self.data.values() if d["measure"] == m]
        why = [y for y in dict.fromkeys(why) if y]
        rest = f". Not counted: {'; '.join(why)}" if why else ""
        if t == "availability":
            h = dict.fromkeys(STATES, 0.0)
            for r in self.times.values():
                if r["system"] in x["systems"] and not self.unused(r, x["systems"]):
                    h[r["state"]] += (moment(r["to"]) - moment(r["from"])).total_seconds() / 3600
            total = h["up"] + h["standby"] + h["down"]
            if not total:
                return out("not-resolved", "no times that count")
            p = 1 - h["down"] / total
            left = f". Not in it: {h['planned']:,.0f} h planned, {h['excluded']:,.0f} h excluded" if h["planned"] + h["excluded"] else ""
            say = f"{p:.2%} of {total:,.0f} hours, {h['down']:,.1f} hours down"
            return out("not-resolved", say + free + left, total, p) if lo_ is None else out("satisfied" if p >= lo_ else "not-satisfied", f"{say}, wanted {lo_:.2%}{left}", total, p)
        rs = self.rows(m)
        if not rs:
            return out("not-resolved", "no data that counts" + rest)
        if t == "hours":
            h, n = sum(d["hours"] for d in rs.values()), len(self.fails(x["systems"], x["counts"]))
            p, lo, hi = between(h, n, c)
            say = f"{n} failures in {h:,.0f} hours: average {f'{p:,.0f} h' if p else 'not known'}, at least {lo:,.0f} h with {c:.0%} confidence"
            if lo_ is None:
                return out("not-resolved", say + free + rest, h, p, lo, hi)
            st = "satisfied" if lo >= lo_ else "not-satisfied" if hi is not None and hi < lo_ else "not-resolved"
            return out(st, f"{say}, wanted {lo_:,.0f} h" + (f". Too short: {lo_ / between(1, n, c)[1]:,.0f} hours without one more failure would show it" if st == "not-resolved" else "") + rest, h, p, lo, hi)
        if t in ("starts", "person"):
            g, n = int(sum(d["good"] for d in rs.values())), int(sum(d["total"] for d in rs.values()))
            if t == "person":
                no = "; ".join(d["observed"] for d in rs.values() if d["good"] < d["total"])[:300]
                return out("satisfied" if g == n else "not-satisfied", f"{g} of {n} say yes" + (f": {no}" if no else "") + rest, n, g / n)
            p, lo, hi = share_of(g, n, c)
            say = f"{g} of {n} worked: {p:.1%}, at least {lo:.1%} with {c:.0%} confidence"
            if lo_ is None:
                return out("not-resolved", say + free + rest, n, p, lo, hi)
            st = "satisfied" if lo >= lo_ else "not-satisfied" if hi < lo_ else "not-resolved"
            return out(st, f"{say}, wanted {lo_:.1%}" + (f". Too few: it takes {starts_needed(lo_, c)} without a single failure" if st == "not-resolved" else "") + rest, n, p, lo, hi)
        vals = [d["value"] for d in rs.values()]
        mid = statistics.median(vals)
        say = f"{len(vals)} values, {min(vals):g} to {max(vals):g} {x['unit']}, median {mid:g}"
        if lo_ is None and hi_ is None:
            return out("not-resolved", say + free + rest, len(vals), mid)
        k = sum(self.fits(m, y) for y in vals)
        lim = " and ".join(y for y in (f"at least {lo_:g}" if lo_ is not None else "", f"at most {hi_:g}" if hi_ is not None else "") if y)
        few = x["number"] and len(vals) < x["number"]
        st = "not-satisfied" if k < x["share"] * len(vals) - 1e-9 else "not-resolved" if few else "satisfied"
        return out(st, f"{k} of {len(vals)} inside of the limit, {lim} {x['unit']}" + (f" (wanted {x['share']:.0%})" if x["share"] < 1 else "") + f". {say}" + (f". Too few: {x['number']:g} are planned" if few else "") + rest, len(vals), mid, min(vals), max(vals))

    def fits(self, m, value):
        x = self.measures[m]
        return (x["min"] is None or value >= x["min"]) and (x["max"] is None or value <= x["max"])

    def subgroups(self, m):
        """Groups that fail although the whole may pass."""
        x, got, bad = self.measures[m], {}, []
        if not x["group_by"] or x["type"] not in ("value", "starts", "person"):
            return []
        for d in self.rows(m).values():
            got.setdefault(d[x["group_by"]] or "(not given)", []).append(d)
        for g, ds in got.items():
            if x["type"] == "value":
                k, n, want = sum(self.fits(m, d["value"]) for d in ds), len(ds), x["share"]
            else:
                k, n, want = sum(d["good"] for d in ds), sum(d["total"] for d in ds), x["min"] if x["min"] is not None else 1
            if k < want * n - 1e-9:
                bad.append((g, f"{k:g} of {n:g} good"))
        return bad

    # questions
    def unseen(self, issue):
        """Planned condition levels that no counting event had."""
        have = {}
        for e, r in self.runs.items():
            if issue in self.events[e]["issues"] and r["ended"] and r["result"] != "stopped" and self.here(e) and self.authentic(e) and not self.helped(e):
                for k, xs in {**self.events[e]["conditions"], "shift": split(r["shift"])}.items():
                    have.setdefault(k, set()).update(xs)
        return [f"{k}: {x}" for k, xs in self.issues[issue]["conditions"].items() for x in xs if x not in have.get(k, set())]

    def limits_of(self, issue):
        return {i: x for i, x in self.limits.items() if x["about"] in (issue, "all") and x["phase"] == self.phase}

    def lacks_of(self, issue):
        """Open deficiencies that touch this question."""
        tasks = set(self.issues[issue]["tasks"])
        return {i: x for i, x in open_lacks(self).items() if x["issue"] == issue or set(split(x["task"])) & tasks or not x["issue"] and not x["task"]}

    def answer(self, issue):
        """(the best answer that the records allow, why)"""
        ms = {m: self.measure(m) for m, x in self.measures.items() if x["issue"] == issue}
        crit = {m: r for m, r in ms.items() if self.measures[m]["critical"] == "yes"} or ms
        if not crit:
            return "not-resolved", "it has no measure"
        bad = [f"{m}: {r['text']}" for m, r in crit.items() if r["state"] == "not-satisfied"] + [f"severe deficiency {i} is open: {x['what']}" for i, x in self.lacks_of(issue).items() if x["level"] == "severe"]
        if bad:
            return "not-satisfied", "; ".join(bad)
        lim = self.limits_of(issue)
        sev = [i for i, x in lim.items() if x["severity"] == "severe"]
        if sev:
            return "not-resolved", f"severe limitation {', '.join(sev)}"
        lost = self.unseen(issue)
        if lost and not lim:
            return "not-resolved", f"never seen: {', '.join(lost)}. See it, or write a limitation"
        wait = [f"{m}: {r['text']}" for m, r in crit.items() if r["state"] == "not-resolved" and (self.measures[m]["basis"] != "none" or not r["n"])]
        if wait:
            return "not-resolved", "; ".join(wait)
        return "satisfied", f"{len(crit)} critical measures are met" + (f", with the limitations {', '.join(lim)}" if lim else "")

    def issue_state(self, i):
        r, (best, why) = self.resolved.get(f"{self.phase}|{i}"), self.answer(i)
        if not r:
            return "open", why
        return ("changed", f"it was {r['answer']}, and now the records allow {best} at best: {why}") if RANK[r["answer"]] < RANK[best] else (r["answer"], r["reason"])

    # checks
    def wanted(self, k):
        x = CHECKS[k]
        return self.kind in x["phases"] and x["level"] <= (self.level or 3) and (x.get("only") != "ai" or self.ai) and (not x.get("place") or any(p["kind"] == x["place"] for p in self.places.values()))

    def check_state(self, k):
        r = self.checks.get(f"{self.phase}|{k}")
        if not r:
            return "open", CHECKS[k]["true"]
        if r["kind"] == "agent" and not r.get("confirmed"):
            return "prepared", "an AI prepared it, and a person has to confirm it"
        return r["result"], r["observed"]


def open_lacks(w):
    return {i: x for i, x in w.lacks.items() if not x.get("closed")}


def event_state(w, e):
    """What was allowed. A permission ends when the event or its place changes."""
    p = w.places[w.events[e]["place"]]
    return digest([{k: x for k, x in w.events[e].items() if k != "on"}, p])


# ---------- the plan
def approved(w):
    ok = json.loads(w.v.setting("approvals") or "{}")
    return "owner" in ok and ("functional-safety" in ok or not w.protect)


def missing(w):
    """What has to be answered before the approval: (stops it?, text)."""
    if not w.missions or not w.systems:
        return [(True, "What does the site have to achieve, for whom, and what must never happen? Load missions and systems first")]
    out = []
    if not w.level:
        out.append((True, "How much effort? A person says it, with: level 1, 2 or 3"))
    out += [(True, f"{s}: is a protection in it? Write yes or no in safety") for s, x in w.systems.items() if x["safety"] == "?"]
    out += [(True, f"{m}: which tasks are critical for it? Load tasks") for m in w.missions if not any(t["mission"] == m and t["critical"] == "yes" for t in w.tasks.values())]
    out += [(True, f"{t}: no question asks about this critical task. Load issues") for t, x in w.tasks.items() if x["critical"] == "yes" and not any(t in i["tasks"] for i in w.issues.values())]
    for c, name in ENDS.items():
        if not any(x["conclusion"] == c for x in w.issues.values()):
            hard = c != "safe" or w.protect
            out.append((hard, f"No question asks whether it is {name.lower()}" + ("" if hard else ". Is there really no hazard here?")))
    for i, x in w.issues.items():
        if not any(m["issue"] == i for m in w.measures.values()):
            out.append((True, f"{i}: no measure answers it"))
        if not x["conditions"]:
            out.append((False, f"{i}: in which conditions? Season, load, shift, a part in repair"))
        elif "shift" not in x["conditions"]:
            out.append((False, f"{i}: which shifts have to be seen?"))
        if not any(i in e["issues"] for e in w.events.values()):
            out.append((False, f"{i}: no event looks at it yet"))
    lost = [c for c in CLASSES if c not in w.definitions]
    if lost:
        out.append((True, f"What is a failure? Load definitions with an example of this plant for: {', '.join(lost)}"))
    for m, x in w.measures.items():
        if x["type"] == "hours" and x["min"]:
            have, want = sum(e["hours"] or 0 for e in w.events.values() if x["issue"] in e["issues"]), x["min"] / between(1, 0, x["confidence"])[1]
            if have < want:
                out.append((False, f"{m}: {have:,.0f} hours are planned. Without any failure it takes {want:,.0f} to show {x['min']:,.0f} h with {x['confidence']:.0%} confidence, and {x['min'] / between(1, 1, x['confidence'])[1]:,.0f} with one"))
    for role, text in (("owner", "Who owns the mission, and decides?"), ("ote-lead", "Who leads the test, and is independent of the maker and the project?"), ("user", "Who are the users? Name them, with company and shifts")) + ((("functional-safety", "There is a protection. Who is the functional safety person?"),) if w.protect else ()):
        if not w.has(role):
            out.append((True, f"{text} Load people with the role {role}"))
    if w.has("ote-lead") and all(w.builder(x) for x in w.has("ote-lead")):
        out.append((True, "The one who leads the test belongs to a company that built it. Name somebody else"))
    return out


def sign(v, w, key, role, wants, a, more=None):
    """Collect one signature for each role. Returns the roles that are still missing."""
    if role not in wants or not w.is_a(a.by, role):
        raise Refused(f"this needs {', '.join(sorted(wants))}. {a.by} is not on the list of people as {role}")
    part = json.loads(v.setting(key) or "{}")
    part[role] = {"by": a.by, "on": today().isoformat(), **(more or {})}
    v.setting(key, json.dumps(part))
    v.log(a.by, "person", f"signed as {role}: {key}", key.split()[0], more or {})
    return part, sorted(set(wants) - set(part))


def approve(v, a):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    w = World(v)
    stop = [t for s, t in missing(w) if s]
    if stop:
        raise Refused("not ready:\n  " + "\n  ".join(stop[:40]))
    return sign(v, w, "approvals", a.role or "owner", {"owner"} | ({"functional-safety"} if w.protect else set()), a)[1]


def ready_open(w):
    """What is missing for the readiness review."""
    out = [] if approved(w) else ["the plan is not approved"]
    if w.kind == "first" and not w.baseline:
        out.append("nothing of the acceptance is here. Load for-operation.csv with collect, or what was accepted as baseline")
    if not w.versions:
        out.append("which version runs in production? Record it, with: version")
    lost = [k for k in CHECKS if CHECKS[k]["group"] in ("MIS", "RDY") and w.wanted(k) and w.check_state(k)[0] in ("open", "prepared", "fail")]
    if lost:
        out.append(f"{len(lost)} checks have no result that counts: {', '.join(lost)}")
    if not any(e["phase"] == w.kind and x not in w.runs for x, e in w.events.items()):
        out.append("no event is planned for this phase")
    out += [f"{x['about']} {x['rule']}: {x['text']}" for x in findings(w) if x["always"] and not x["decision"]]
    return out + [f"severe deficiency {i} is open, without interim protection: {x['what']}" for i, x in open_lacks(w).items() if x["level"] == "severe" and not x["interim"]]


def ready(v, a):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    w = World(v)
    stop = ready_open(w)
    if stop:
        raise Refused("not ready:\n  " + "\n  ".join(stop[:30]))
    file = proof(a.evidence)
    part, rest = sign(v, w, f"ready {w.phase}", a.role or "owner", {"owner"} | ({"functional-safety"} if w.protect else set()), a, {"reason": fault(a.reason or "", 4)})
    if not rest:
        v.put("ready", w.phase, {"signed": part, "file": file, "on": today().isoformat(), "step": v.step() + 1}, a.by, "person", "readiness review opened")
    return rest


# ---------- events
def prove(v, a):
    w = World(v)
    p = w.places[need(w.places, "prove", "place", a.place)]
    wants = dict.fromkeys([*PLACES[p["kind"]]["proofs"], "cover", "border"])
    if a.what not in wants:
        raise Refused(f"{PLACES[p['kind']]['name']} needs {', '.join(wants)}")
    if a.what in ("accepted", "permission", "cover") and not w.is_a(a.by, "owner", "functional-safety"):
        raise Refused(f"{a.what}: the owner or the functional safety person says that, with a name from the list of people")
    if a.what == "cover" and not a.until:
        raise Refused("until when does it cover? Give --until")
    if a.until and day(a.until) < today():
        raise Refused("the date is over")
    v.put("proof", f"{a.place}|{a.what}", {"way": a.way, "observed": fault(a.observed, 4), "file": proof(a.evidence), "until": a.until or "", "by": a.by, "on": today().isoformat(), "step": v.step() + 1}, a.by, "person", f"shown: {a.what}, {a.way}")


def allow(v, a):
    w = World(v)
    need(w.events, "allow", "event", a.event)
    wants = w.signers(a.event)
    if not wants:
        raise Refused(f"{a.event} needs no permission of its own")
    if a.role not in wants or not w.is_a(a.by, a.role):
        raise Refused(f"this needs {', '.join(wants)}. {a.by} is not on the list of people as {a.role}")
    if not today() <= day(a.until) <= today() + dt.timedelta(days=92):
        raise Refused("a permission is for one event, and ends within three months")
    got = {r: x for r, x in w.allowed.get(a.event, {}).items() if x["state"] == event_state(w, a.event)}
    got[a.role] = {"by": a.by, "on": today().isoformat(), "until": a.until, "limits": fault(a.limits), "stop": fault(a.stop, 1), "back": fault(a.back), "reason": fault(a.reason, 4), "state": event_state(w, a.event)}
    v.put("allow", a.event, got, a.by, "person", f"allowed as {a.role} until {a.until}")
    return [r for r in wants if r not in got]


def when(text):
    at = moment(text) if text else dt.datetime.now()
    if at > dt.datetime.now() + dt.timedelta(minutes=5):
        raise Refused("this is in the future")
    return at


def begin(v, a, by):
    w = World(v)
    x = w.events[need(w.events, "begin", "event", a.event)]
    if a.event in w.runs:
        raise Refused(f"{a.event} began already. Plan a new event for another run")
    at, p = when(a.at), w.places[x["place"]]
    if a.at and (dt.datetime.now() - at).days > 7:
        raise Refused("this began more than a week ago. An event is recorded when it runs, and not from memory")
    stop = w.stops(a.event)
    if p["kind"] == "window" and not moment(p["from"]) <= at < moment(p["turn_back"]):
        stop.append(f"the window runs from {p['from']}, and nothing begins after the last point to turn back, {p['turn_back']}")
    stop += [f"{y['about']} {y['rule']}: {y['text']}" for y in findings(w) if y["always"] and not y["decision"] and y["about"] in (a.event, x["place"]) and y["rule"] != "COVER"]
    if stop:
        raise Refused(f"{a.event} does not begin:\n  " + "\n  ".join(dict.fromkeys(stop)))
    v.put("run", a.event, {"phase": w.phase, "users": split(a.users), "shift": a.shift.strip().lower(), "began": at.strftime("%Y-%m-%d %H:%M"), "ended": None, "version": p["version"], "running": w.running(), "by": a.by, "kind": by, "step": v.step() + 1}, a.by, by, "event began")


def end(v, a, by):
    w = World(v)
    r = w.runs.get(a.event)
    if not r or r["ended"]:
        raise Refused(f"{a.event} is not running")
    at = when(a.at)
    if at < moment(r["began"]):
        raise Refused(f"the end lies after the start, {r['began']}")
    if VAGUE.match(a.observed):
        raise Refused("say what was seen, and not only that it works")
    if a.helped and words(a.how or "") < 3:
        raise Refused("how did they help? Write it into --how")
    if a.as_usual:
        person(by, "say that this help is the same as on a normal day")
    v.put("run", a.event, dict(r, ended=at.strftime("%Y-%m-%d %H:%M"), result=a.result, observed=fault(a.observed, 4), file=proof(a.evidence), helped=a.helped or "", how=a.how or "", as_usual=a.as_usual, ended_by=a.by), a.by, by, f"event ended: {a.result}")


def ended(w, e):
    r = w.runs.get(e)
    if not r or not r["ended"]:
        raise Refused(f"{e} has not ended here")
    return r


def back(v, a):
    r = ended(World(v), a.event)
    if same(a.by, r["by"]) or same(a.by, r["ended_by"]):
        raise Refused("somebody else than the one who ran it looks whether production is as before")
    v.put("run", a.event, dict(r, back={"by": a.by, "on": today().isoformat(), "observed": fault(a.observed, 4), "file": proof(a.evidence)}), a.by, "person", "production is as before")


def authenticate(v, a):
    w = World(v)
    r = ended(w, a.event)
    if w.builder(a.by):
        raise Refused("the maker may look at the data and explain it. Two others say that it is right")
    if a.role not in (*SCORERS, "observer", "security") or not w.is_a(a.by, a.role):
        raise Refused(f"{a.by} is not on the list of people as {a.role}")
    got = dict(r.get("authentic", {}))
    if any(same(a.by, p) and x["role"] != a.role for p, x in got.items()):
        raise Refused(f"{a.by} already signed in another role. It takes two people")
    got[a.by] = {"role": a.role, "on": today().isoformat(), "reason": fault(a.reason, 4)}
    v.put("run", a.event, dict(r, authentic=got), a.by, "person", "data looked at")
    return World(v).authentic(a.event)


def exclude(v, a):
    w = World(v)
    kind = next((k for k in ("data", "time") if v.get(k, a.id)), None)
    if not kind:
        raise Refused(f"there is no line {a.id}. A failure is never taken out here. Two people score it")
    if w.builder(a.by) or not w.is_a(a.by, "ote-lead", "quality"):
        raise Refused("whoever leads the test, or quality, takes a line out. Never the maker")
    v.put(kind, a.id, dict(v.get(kind, a.id), excluded={"by": a.by, "on": today().isoformat(), "reason": fault(a.reason, 5)}), a.by, "person", "line taken out")


def score(v, a):
    w = World(v)
    x, vs = w.failures[need(w.failures, "score", "failure", a.id)], dict(w.votes.get(a.id, {}))
    if w.builder(a.by):
        raise Refused("the maker explains, and has no voice in the scoring")
    if a.role not in SCORERS or not w.is_a(a.by, a.role):
        raise Refused(f"{a.by} is not on the list of people as {a.role}. The group is {', '.join(SCORERS)}")
    if x["safety"] == "yes" and a.cls != "mission" and a.role != "functional-safety" and vs.get("functional-safety", {}).get("class") != a.cls:
        raise Refused("a protection is touched. The functional safety person speaks first")
    if any(same(a.by, y["by"]) and r != a.role for r, y in vs.items()):
        raise Refused(f"{a.by} already spoke in another role. It takes two people")
    vs[a.role] = {"by": a.by, "class": a.cls, "reason": fault(a.reason, 5), "on": today().isoformat()}
    v.put("votes", a.id, vs, a.by, "person", f"scored {a.cls} as {a.role}")
    found(v, World(v), a.by)
    return World(v).verdict(a.id)


def change(v, a, by):
    w, ids = World(v), split(a.affects)
    lost = [i for i in ids if i not in {*w.systems, *w.places, "all"}]
    if lost or not ids:
        raise Refused(f"what does it affect? {', '.join(lost) or 'Nothing'} is not known. Name systems, places or all")
    if a.id in w.changes:
        raise Refused(f"{a.id} is used")
    if a.fixes:
        need(w.lacks, a.id, "deficiency", a.fixes)
    v.put("change", a.id, {"what": fault(a.what), "affects": ids, "for_test": a.for_test, "fixes": a.fixes or "", "during": [e for e, r in w.runs.items() if not r["ended"]], "by": a.by, "on": today().isoformat(), "step": v.step() + 1}, a.by, by, "changed")
    w = World(v)
    return [m for m, x in w.measures.items() if any(d["measure"] == m and w.late(d["step"], x["systems"]) == a.id for d in w.data.values())]


def comparable(v, a):
    w = World(v)
    x = w.changes[need(w.changes, "comparable", "change", a.id)]
    if w.builder(a.by) or not w.is_a(a.by, "ote-lead"):
        raise Refused("whoever leads the test says that. Never the maker")
    if any(w.systems[s]["safety"] == "yes" and w.touched(a.id, [s]) for s in w.systems):
        raise Refused("a protection was changed. Test it again")
    v.put("change", a.id, dict(x, comparable={"by": a.by, "on": today().isoformat(), "reason": fault(a.reason, 6), "file": proof(a.evidence)}), a.by, "person", "data from before still counts")


def pool(v, a):
    w = World(v)
    if a.phase == w.phase or not any(r["phase"] == a.phase for r in w.runs.values()):
        raise Refused(f"there is no other phase {a.phase} with events")
    if w.builder(a.by) or not w.is_a(a.by, "ote-lead"):
        raise Refused("whoever leads the test says that. Never the maker")
    d = dict(w.pools)
    d[a.phase] = {"by": a.by, "reason": fault(a.reason, 6), "file": proof(a.evidence), "on": today().isoformat()}
    v.setting("pool", json.dumps(d))
    v.log(a.by, "person", f"data of phase {a.phase} counts here, too", w.phase, {"reason": a.reason})


# ---------- checks
def check(v, a, by, base=None):
    w, k, r = World(v), a.id.upper(), a.result
    if k not in CHECKS:
        raise Refused(f"there is no check {a.id}")
    if not w.wanted(k):
        raise Refused(f"{k} is not planned in the phase {w.phase} at level {w.level or 'not set'}")
    one_of(k, "result", r, A.RESULTS)
    seen_ = fault(a.observed, 4)
    if r == "pass" and VAGUE.match(seen_):
        raise Refused("say what was seen, and not only that it works")
    if r in ("pass", "partial", "fail") and not a.evidence:
        raise Refused(f"{k}: this needs --evidence")
    if r == "deferred" and (not a.owner or not a.until or day(a.until) <= today()):
        raise Refused("deferred needs an --owner and a date in the future, --until")
    v.put("check", f"{w.phase}|{k}", {"result": r, "observed": seen_, "file": proof(a.evidence, base) if a.evidence else None, "owner": a.owner or "", "until": a.until or "", "who": a.by, "kind": by, "on": today().isoformat(), "step": v.step() + 1}, a.by, by, f"check: {r}")
    if r in ("fail", "partial"):
        lack(v, w, f"check {k}", f"{CHECKS[k]['true']}: not so. {seen_}", "major" if r == "fail" else "minor", a.by, by)


def load_checks(v, a, by):
    rows, done = rows_of(a.file), 0
    with v.db:
        for n, r in enumerate(rows, 2):
            if r.get("result"):
                try:
                    check(v, argparse.Namespace(id=r.get("check", ""), result=r["result"].lower(), observed=r.get("observed", ""), evidence=r.get("evidence") or None, owner=r.get("owner"), until=r.get("until"), by=r.get("seen_by") or a.by), by, os.path.dirname(os.path.abspath(a.file)))
                except Refused as e:
                    raise Refused(f"line {n}, after {done} results: {e}") from None
                done += 1
    return done, len(rows)


def confirm(v, a):
    w = World(v)
    for k in a.ids:
        x = w.checks.get(f"{w.phase}|{k.upper()}")
        if not x or x["kind"] != "agent" or x.get("confirmed"):
            raise Refused(f"{k}: nothing of an AI waits here")
        v.put("check", f"{w.phase}|{k.upper()}", dict(x, confirmed={"by": a.by, "on": today().isoformat()}), a.by, "person", "confirmed")


# ---------- deficiencies
def lack(v, w, source, what, level, who, by, task="", issue=""):
    """A bad result is on the list the same moment, and nobody has to remember it."""
    if any(x["source"] == source and not x.get("closed") for x in v.all("deficiency").values()):
        return None
    i = f"D-{1 + max([int(k[2:]) for k in v.all('deficiency') if re.fullmatch(r'D-[0-9]+', k)] or [0]):03}"
    v.put("deficiency", i, {"source": source, "what": what[:600], "first": level, "level": level, "task": task, "issue": issue, "found_by": who, "owner": "", "until": "", "interim": "", "phase": w.phase, "on": today().isoformat(), "step": v.step() + 1}, who, by, f"deficiency, {level}")
    return i


def found(v, w, who):
    """Counting failures, and critical measures that did not hold, become deficiencies."""
    out = []
    for f, x in w.failures.items():
        c = w.verdict(f)[0]
        if c in CLASSES[:2] and not any(y["source"] == f"failure {f}" for y in w.lacks.values()):
            out.append(lack(v, w, f"failure {f}", f"{x['system']}: {x['what']}", "severe" if x["safety"] == "yes" or w.tasks.get(x["task"], {}).get("safety") == "yes" else "major", who, "tool", x["task"]))
    for m, x in w.measures.items():
        r = w.measure(m)
        if r["state"] == "not-satisfied" and x["critical"] == "yes":
            out.append(lack(v, w, f"measure {m}", f"{x['what']}: {r['text']}", "severe" if w.issues[x["issue"]]["conclusion"] == "safe" else "major", who, "tool", issue=x["issue"]))
    return [i for i in out if i]


def deficiency(v, a, by):
    w = World(v)
    x = w.lacks.get(a.id)
    if not x:
        if not a.what or not a.level:
            raise Refused(f"there is no {a.id}. To report a new one, give --what and --level. Anybody may, also an AI")
        for t in split(a.task or ""):
            need(w.tasks, a.id, "task", t)
        v.put("deficiency", a.id, {"source": f"reported by {a.by}", "what": fault(a.what, 4), "first": a.level, "level": a.level, "task": a.task or "", "issue": "", "found_by": a.by, "owner": a.owner or "", "until": a.until or "", "interim": a.interim or "", "phase": w.phase, "on": today().isoformat(), "step": v.step() + 1}, a.by, by, f"deficiency reported, {a.level}")
        return "On the list. Only a test in real use takes it off"
    if x.get("closed"):
        raise Refused(f"{a.id} is closed. Report it again under a new ID")
    new = dict(x)
    if a.agree:
        person(by, "agree")
        if not same(a.by, x["found_by"]):
            raise Refused(f"{x['found_by']} found it, and says whether the change is right")
        new["agreed"] = {"level": x["level"], "on": today().isoformat()}
    if a.level and a.level != x["level"]:
        person(by, "change the level of a deficiency")
        if w.builder(a.by):
            raise Refused("the maker does not rate the own work")
        if x["first"] == "severe" and a.level != "severe" and w.protect and not w.is_a(a.by, "functional-safety"):
            raise Refused("only the functional safety person can lower a severe one here")
        new.update({"level": a.level, "leveled_by": a.by, "level_reason": fault(a.reason or "", 5)})
        new.pop("agreed", None)
        if same(a.by, x["found_by"]):
            new["agreed"] = {"level": a.level, "on": today().isoformat()}
    if a.until and day(a.until) <= today():
        raise Refused("the date has to be in the future")
    new.update({k: getattr(a, k) for k in ("owner", "until", "interim") if getattr(a, k)})
    if a.closed_by:
        person(by, "close a deficiency")
        e, r = w.events.get(a.closed_by), w.runs.get(a.closed_by)
        if not r or not r["ended"] or r["result"] != "done" or not w.authentic(a.closed_by):
            raise Refused(f"{a.closed_by} is no event that was done and authenticated. Only a test in real use closes a deficiency: not an ordered part, not a shop test, not an empty budget")
        if w.places[e["place"]]["kind"] == "lab":
            raise Refused("it worked in the lab. That is a good sign, and no real use yet. Test it in another place")
        if r["step"] < x["step"]:
            raise Refused(f"{a.closed_by} was before the deficiency was found")
        if w.builder(a.by) or w.helped(a.closed_by):
            raise Refused("the maker does not close it, and does not help in the test that closes it")
        if any(f["event"] == a.closed_by and w.verdict(i)[0] in CLASSES[:2] and f["system"] == w.failures.get(x["source"][8:], {}).get("system") for i, f in w.failures.items()):
            raise Refused(f"the same system failed again in {a.closed_by}")
        new["closed"] = {"event": a.closed_by, "by": a.by, "on": today().isoformat(), "reason": fault(a.reason or "", 4)}
    if new == x:
        raise Refused("nothing to change")
    v.put("deficiency", a.id, new, a.by, by, "deficiency closed" if new.get("closed") else "deficiency changed")
    return "Recorded" + (f". {x['found_by']} found it, and has to agree, with --agree" if a.level and new["level"] != new["first"] and not new.get("agreed") else "")


# ---------- what does not fit
def show(x):
    return " ".join(t for t in (f"min {x['min']:g}" if x.get("min") is not None else "", f"max {x['max']:g}" if x.get("max") is not None else "", x.get("unit", ""), f"confidence {x['confidence']:.0%}" if x.get("type") in ("hours", "starts") else "") if t)


def hours(t):
    return (moment(t["to"]) - moment(t["from"])).total_seconds() / 3600


def findings(w):
    if "findings" in w.memo:
        return w.memo["findings"]
    out, T = [], today().isoformat()

    def f(rule, about, text, level, fix=""):
        out.append({"rule": rule, "about": about, "text": text, "level": level, "always": rule in ALWAYS, "fix": fix, "decision": decided(w, about, rule)})
    risk = "critical" if w.protect else "high"
    done = {e: r for e, r in w.runs.items() if r["ended"]}
    mine = {e: r for e, r in done.items() if r["phase"] == w.phase}
    lab = lambda e: w.places[w.events[e]["place"]]["kind"] == "lab"
    # the plan
    for m, x in w.measures.items():
        for y in x.get("moved", []):
            f("MOVED", m, f"changed on {y['on']} by {y['by']}, after results were there" + (f". Before: {show(y['was'])}. Now: {show(x)}" if y["was"] else ". It is new"), "high", "Show both results, and the owner decides which limit counts")
    for kind, xs in (("issue", w.issues), ("definition", w.definitions), ("task", w.tasks), ("mission", w.missions)):
        for i, x in xs.items():
            for y in x.get("moved", []):
                f("GREW" if kind in ("mission", "task") else "MOVED", i, f"the {kind} was {'changed' if y['was'] else 'added'} on {y['on']} by {y['by']}, after results were there", "high", "Look again whether questions, limits and events still fit")
    for t, x in w.tasks.items():
        if x["critical"] == "yes" and not any(m["issue"] in w.issues and t in w.issues[m["issue"]]["tasks"] for m in w.measures.values()):
            f("NOMEASURE", t, f"critical, and nothing measures it: {x['what']}", "high", "Load a measure for it")
    for c in ("survivable", "safe"):
        its = {i for i, x in w.issues.items() if x["conclusion"] == c}
        if its and w.events and not any(set(e["issues"]) & its for e in w.events.values()):
            f("PAPER", c, f"no event looks at it: {ENDS[c].lower()} is a review of papers only", "high", "Plan drills, failovers, or a test in another place")
    lead = [x for x in w.has("ote-lead") if w.builder(x)]
    if lead:
        f("INDEPENDENT", "ote-lead", f"{', '.join(lead)} leads the test, and belongs to a company that built it", "high", "Somebody else leads, and judges")
    # places and events
    for p, x in w.places.items():
        its = [e for e, y in w.events.items() if y["place"] == p]
        hot = [e for e in its if w.events[e]["kind"] in HARM]
        if x["touches"] == "yes" and hot and x["kind"] in ("lab", "backup", "test-zone"):
            f("PLACE", p, f"{x['what']} still touches running control or a protection, and {', '.join(hot)} is planned there", "critical", "Separate it, or change the place")
        for k in sorted({k for e in its for k in [*w.proofs_for(e), *(["cover"] if w.needs_cover(e) else [])]}):
            if w.proofs.get(f"{p}|{k}", {}).get("way") == "paper":
                f("BORDER" if k == "border" else "COVERPAPER" if k == "cover" else "ONPAPER", p, f"{k} was read from a drawing or paper only", "high", "Try it, or see it, just before the event")
    for e, x in w.events.items():
        r, p = w.runs.get(e), w.places[x["place"]]
        if w.needs_cover(e) and not (r and r["ended"]) and x["phase"] == w.kind and (r or x["on"] and (day(x["on"]) - today()).days <= 3):
            why = w.proven(x["place"], "cover")
            if why:
                f("COVER", e, f"{x['opens'] or p['what']} is taken for the test, and nobody covers for it: {why}", "critical" if w.guarded(e) else "high", "Name the cover and its end, with: prove PLACE cover. Or end the test")
        if x["practised"] and yes(x["practised"]):
            f("PRACTICE", e, "the users practised exactly this before", "medium", "Use it as training. Plan another event, with what they do not know")
        if not r:
            if x["on"] and x["on"] < T and x["phase"] == w.kind:
                f("OVERDUE", e, f"it was planned for {x['on']}", "medium", "Run it, or say what is lost without it")
            continue
        if not r["ended"]:
            if p["kind"] == "window" and dt.datetime.now() > moment(p["turn_back"]):
                f("LATEBACK", e, f"the last point to turn back was {p['turn_back']}, and it still runs", "critical", "Turn back now")
            for c, y in w.changes.items():
                if e in y["during"] and x["kind"] in HARM and p["kind"] != "lab" and set(y["affects"]) & {x["place"], "all"}:
                    f("PLACE", e, f"the place was changed while the test runs, with {c}: {y['what']}", "critical", "Stop, and show the border again")
            continue
        if p["kind"] == "window" and moment(r["ended"]) > moment(p["until"]):
            f("LATEBACK", e, f"it ended at {r['ended']}, and the window at {p['until']}", "high", "Find out why, before the next window")
        hp = w.helped(e)
        if hp:
            f("BUILDER", e, f"{', '.join(hp)} belongs to the maker, and " + (f"helped: {r['how']}" if r["how"] else "operated"), "high", "These data do not count. Run it again without them")
        if not any(w.is_a(u, "user") for u in r["users"]):
            f("NOTREAL", e, f"{', '.join(r['users']) or 'nobody'} did it, and nobody of them is on the list as user", "high", "Run it with the people who do this work")
        if r["version"] != r["running"] and not p["differs"]:
            f("NOTREAL", e, f"version {r['version']} was tested, and {r['running']} runs in production. Nobody wrote down what differs", "high", "Write it into differs of the place, and as a limitation. Or test again")
        if x["kind"] != "watch" and p["kind"] != "lab" and "back" not in r:
            f("NOTBACK", e, "nobody else looked whether production is as before", risk, "Compare settings, versions, accounts, forces and redundancy, with: back")
        if not w.authentic(e) and any(d["event"] == e for d in w.data.values()):
            f("RAW", e, "its data waits for two people of different roles", "medium", "Look at it together, on the same day, with: authenticate")
    for p, x in w.places.items():
        if x["kind"] == "backup" and any(w.events[e]["place"] == p and w.events[e]["kind"] != "watch" for e in mine) and w.proven(p, "full-load") and w.concluded:
            f("NOLOAD", p, f"the backup did not show the real load for the real length: {w.proven(p, 'full-load')}", "high", "Run it at full capacity, with real load or a load bank")
    for c, x in w.changes.items():
        if x["during"] and not x["for_test"]:
            f("TUNED", c, f"{x['by']} changed something while {', '.join(x['during'])} ran: {x['what']}", "high", "In real life nobody tunes along. Start again after the change")
        if x["for_test"]:
            f("UNDONE", c, f"changed only for the test: {x['what']}", "high", "Test it as it runs every day. Or make it a change of the plant")
        if x["fixes"] in open_lacks(w):
            after = [e for e, r in done.items() if r["step"] > x["step"] and w.lacks[x["fixes"]]["issue"] in ("", *w.events[e]["issues"])]
            if after and all(map(lab, after)):
                f("LABFIX", x["fixes"], f"the fix {c} was seen in the lab only", "medium", "Test it in real use, and close it there")
    # conditions and shifts
    left = [e for e, x in w.events.items() if e not in w.runs and x["phase"] == w.kind]
    said = lambda i: w.resolved.get(f"{w.phase}|{i}", {}).get("answer")
    for i in w.issues:
        if any(i in w.events[e]["issues"] for e in mine) and (not any(i in w.events[e]["issues"] for e in left) or said(i)):
            lost = w.unseen(i)
            if lost and not w.limits_of(i):
                f("NOTSEEN", i, f"nobody saw {', '.join(lost)}", "high", "Plan an event for it, or write a limitation")
    gone = {s for x in w.people.values() if x["role"] == "user" for s in x["shifts"]} - {s for r in mine.values() for s in split(r["shift"])}
    if mine and gone and not left:
        f("SHIFT", "users", f"never seen: shift {', '.join(sorted(gone))}", "high", "Run an event with them")
    # measures
    for m, x in w.measures.items():
        r, more = w.measure(m), any(x["issue"] in w.events[e]["issues"] for e in left)
        if x["type"] in ("hours", "starts") and r["n"] and x["min"] is not None and r["state"] == "not-resolved":
            if (r["point"] is None or r["point"] >= x["min"]) and (not more or said(x["issue"]) == "satisfied"):
                f("TOOSHORT", m, r["text"], risk if w.issues[x["issue"]]["conclusion"] == "safe" else "high", "Show the interval, and test longer. Money or a date is no proof")
        words_ = " ".join([w.resolved.get(f"{w.phase}|{x['issue']}", {}).get("reason", ""), *(y["reason"] for k, y in w.concluded.items() if k.startswith(w.phase + "|"))])
        if x["type"] == "hours" and r["n"] and r["point"] is None and re.search(r"(?i)never (fails|stops|breaks)|cannot fail|(100 ?%|completely|absolutely|fully) (reliable|safe)|(no|zero) failures? (at all|ever)|without (any )?failures? (at all|ever)", words_):
            f("ZERO", m, f"the reason sounds like it never fails. No failure in {r['n']:,.0f} hours shows at least {r['low']:,.0f} h, and not more", "medium", "Say it with hours and interval")
        if x["claimed"] and r["n"] and r["state"] != "satisfied":
            f("CLAIM", m, f"the supplier claims {x['claimed']}. Real use shows: {r['text']}", "medium", "Ask for the hours, failures and conditions behind the claim")
        if r["state"] != "not-satisfied":
            for g, t in w.subgroups(m):
                f("SUBGROUP", m, f"good in total, and not for {x['group_by']} {g}: {t}", "high", "Look at this group alone, and show it in the report")
    # times
    by_sys = {}
    for t in w.times.values():
        if not t.get("excluded"):
            by_sys.setdefault(t["system"], []).append(t)
    for s, ts in by_sys.items():
        ts.sort(key=lambda t: moment(t["from"]))
        downs = [t for t in ts if t["state"] == "down"]
        for x, y in zip(ts, ts[1:]):
            g = (moment(y["from"]) - moment(x["to"])).total_seconds() / 60
            if g > 5 and x["event"] == y["event"]:
                f("GAP", s, f"nothing is recorded from {x['to']} to {y['from']}", "medium", "Ask what happened. No data is no good time")
            if g < 0:
                f("GAP", s, f"two lines overlap at {y['from']}", "medium", "Take the wrong one out, with a reason")
            if x["state"] == "down" and y["state"] in ("planned", "excluded") and 0 <= g < 24 * 60:
                f("AFTERFAIL", s, f"{y['state']} time begins right after a failure, at {y['from']}: {y['why']}", "medium", "Is it repair? Then it is down time")
        for t in downs:
            if not any(x["system"] == s and moment(t["from"]) - dt.timedelta(minutes=30) <= moment(x["on"]) <= moment(t["to"]) for x in w.failures.values()):
                f("RESTART", s, f"down from {t['from']} to {t['to']}, and no failure is recorded" + (f": {t['why']}" if t["why"] else ""), "high", "A restart that helps is a failure, too. Load it")
        if len(downs) >= 3 and max(map(hours, downs)) > sum(map(hours, downs)) / 2:
            f("LONGEST", s, f"one outage of {max(map(hours, downs)):.1f} hours is more than half of all down time. The average hides it", "medium", "Show average, median and longest")
        ran = sum((d["hours"] or 0) / (d["total"] or 1) for m, x in w.measures.items() if x["type"] == "hours" and x["systems"] == [s] for d in w.rows(m).values())
        up = sum(hours(t) for t in ts if t["state"] == "up" and not w.unused(t, [s]))
        if up and ran > up * 1.02:
            f("STANDBY", s, f"{ran:,.0f} operating hours are counted, and it was up for {up:,.0f}", "high", "Standby and stopped time are no operating hours")
    # failures and protections
    for i, x in w.failures.items():
        c, settled = w.verdict(i)
        low = [y for y in w.votes.get(i, {}).values() if CLASSES.index(y["class"]) > CLASSES.index(x["effect"])]
        if low and not settled:
            f("SCORED", i, f"{low[0]['by']} alone wants to lower it from {x['effect']} to {low[0]['class']}: {low[0]['reason']}", risk if x["safety"] == "yes" else "high", "A second person of another role agrees, or votes for the class it has")
        if c == "not-counted" and x["same_as"]:
            f("ONCE", i, f"it is not counted, because it is the same as {x['same_as']}", "high", "The same failure twice is two failures")
        if c == "not-counted" and x["covered_by"]:
            f("REDUNDANT", i, f"it is not counted, because {x['covered_by']} took over", "medium", "Count it as a failure of the part. Next time the other one is alone")
        if x["noticed_by"] in ("tool", "nobody", "log"):
            f("UNREAD", i, f"noticed by {x['noticed_by']}, and by no person: {x['what']}", "high", "Who looks, when, and what do they do then?")
    for i, x in w.bypasses.items():
        lost = [t for k, t in (("reason", "a reason"), ("approved_by", "a name who allowed it"), ("meanwhile", "what protects the people meanwhile")) if not x[k]]
        days = ((moment(x["until"]) if x["until"] else dt.datetime.now()) - moment(x["from"])).days
        if lost and x["kind"] != "alarm-off":
            f("UNSEEN", i, f"{x['system']}: {x['kind']} since {x['from']}, without {', '.join(lost)}", "critical", "Protect the people now. Then find out who, why and how long")
        if x["kind"] == "alarm-off":
            f("ALARMSOFF", i, f"{x['system']}: alarms off from {x['from']}" + (f", without {', '.join(lost)}" if lost else ""), "high" if lost or days >= 7 else "medium", "No alarm in this time means nothing")
        elif days >= 7:
            f("BYPASS", i, f"{x['system']}: {x['kind']} for {days} days", "critical", "Reliable operation with a protection off is no result. Repair it")
    # the acceptance, deficiencies
    for i, x in w.baseline.items():
        s = x.get("seen", {})
        if s.get("state") == "differs":
            f("DRIFT", i, f"accepted: {x['text']}. Now: {s['observed']}", "high", "Bring it back, or approve it as a change and test it")
        if x["until"] and x["until"] < T and s.get("state") != "closed":
            f("EXPIRED", i, f"it was accepted with a limit until {x['until']}, and is still open: {x['text']}", "high", "Close it, or stop the use that it limits")
    chosen = w.chosen.get(w.phase)
    for i, x in w.lacks.items():
        if LEVELS.index(x["level"]) > LEVELS.index(x["first"]) and x["first"] != "minor" and x.get("agreed", {}).get("level") != x["level"]:
            f("HIDDEN", i, f"{x['first']} became {x['level']} by {x['leveled_by']}: {x['level_reason']}. {x['found_by']} found it, and has not agreed", risk, "Ask whoever found it. Until then it stays as it was found")
        if x.get("closed"):
            continue
        if x["until"] and x["until"] < T:
            f("OVERDUE", i, f"due {x['until']}, owner {x['owner'] or 'nobody'}: {x['what']}", "high", "Fix it, and test it in real use. No money closes nothing")
        if chosen and not (x["owner"] and x["until"]):
            f("NOFOLLOW", i, f"no owner or no date: {x['what']}", "high", "Name both")
    # conclusions
    ends = {k.split("|")[1]: x for k, x in w.concluded.items() if k.startswith(w.phase + "|")}
    if ends.get("suitable") and w.wanted("MNT-07") and w.check_state("MNT-07")[0] != "pass":
        f("NORESTORE", "MNT-07", "nobody brought a backup back in this phase", "high", "The normal people restore the newest one, on a spare or copy")
    changed = {i for i in w.issues if w.issue_state(i)[0] == "changed"}
    for i in sorted(changed):
        f("STALE", i, w.issue_state(i)[1], "high", "Answer it again")
    for c, x in ends.items():
        its = [i for i in w.issues if w.issues[i]["conclusion"] == c]
        best = best_end(w, c)[0]
        if best and END_RANK[x["answer"]] < END_RANK[best] and x["answer"] == "yes" and best == "limits":
            f("LIMITS", c, f"concluded yes, although {best_end(w, c)[1]}", "high", "Say yes with limits, and put them on the first page")
        elif changed & set(its) or best and END_RANK[x["answer"]] < END_RANK[best]:
            f("STALE", c, "something behind this conclusion changed", "high", "Conclude again")
    if ends:
        lost = [k for k in CHECKS if w.wanted(k) and w.check_state(k)[0] in ("open", "prepared")]
        if lost:
            f("UNTESTED", w.phase, f"{len(lost)} planned checks have no result: {', '.join(lost[:8])}{' ...' if len(lost) > 8 else ''}", "high", "Not tested is not good. Test them, or say that they are open")
        after = [c for c, x in w.changes.items() if x["step"] > min(y["step"] for y in ends.values()) and not x.get("comparable")]
        if after:
            f("STALE", w.phase, f"changed after the conclusion: {', '.join(after[:6])}", "high", "How much has to be tested again? A person says it, and a later phase shows it")
    if chosen:
        if not chosen["next"]:
            f("NOFOLLOW", w.phase, "the follow-on test has no date", "medium", "Next season, version, or when the first limit ends")
        elif chosen["next"] < T:
            f("OVERDUE", w.phase, f"the follow-on test was due on {chosen['next']}", "high", "Start it, with: phase later")
        if chosen["until"] and chosen["until"] < T:
            f("EXPIRED", w.phase, f"use was decided with limits until {chosen['until']}", "high", "Decide again")
        if w.lacks and not w.v.setting("shared"):
            f("NOTPASSED", w.phase, "what operation learned was not passed on", "medium", "Use share, and give it to the designers and the next project")
    st = w.v.setting("started")
    if st and not any(x["on"] <= st and x["answer"] in ("go", "limits") for x in w.chosen.values()):
        f("INUSE", "plant", f"full use began on {st}, before there was a decision for it", risk, "Report what is known now, and let the owner decide")
    uniq, lvl = {}, ("critical", "high", "medium", "low")
    for x in out:
        uniq.setdefault((x["rule"], x["about"], x["text"]), x)
    w.memo["findings"] = sorted(uniq.values(), key=lambda x: (not x["always"], lvl.index(x["level"])))
    return w.memo["findings"]


def about_state(w, about):
    r = w.runs.get(about, {})
    return digest([w.measures.get(about), w.issues.get(about), w.definitions.get(about), w.tasks.get(about), w.events.get(about), r.get("ended"), w.bypasses.get(about), w.lacks.get(about, {}).get("level"), w.baseline.get(about)])


def decided(w, about, rule):
    d = w.decisions.get(f"{about}|{rule}")
    return d if d and d["until"] >= today().isoformat() and d["state"] == about_state(w, about) else None


def decider(w, x):
    """Who can decide this finding. '' = nobody."""
    who = ALWAYS[x["rule"]][1] if x["rule"] in ALWAYS else "owner"
    return "functional-safety" if who and x["level"] == "critical" and w.protect else who


def decide(v, a):
    w, rule = World(v), a.rule.upper()
    hit = next((x for x in findings(w) if x["about"] == a.about and x["rule"] == rule), None)
    if not hit and rule == "COVER" and a.about in w.events and w.needs_cover(a.about):
        hit = {"rule": rule, "level": "critical" if w.guarded(a.about) else "high", "fix": ""}
    if not hit:
        raise Refused(f"{a.about} has no finding {rule}")
    who = decider(w, hit)
    if not who:
        raise Refused(f"nobody can decide {rule} away. {hit['fix']}")
    if a.role != who or not w.is_a(a.by, who):
        raise Refused(f"the {who.replace('-', ' ')} person decides this: --role {who}, with a name from the list of people")
    until, most = day(a.until), 7 if rule == "COVER" else 400
    if not today() <= until <= today() + dt.timedelta(days=most):
        raise Refused(f"this decision ends within {'seven days' if most == 7 else '13 months'}")
    v.put("decision", f"{a.about}|{rule}", {"by": a.by, "role": a.role, "on": today().isoformat(), "until": until.isoformat(), "reason": fault(a.reason, 5), "file": proof(a.evidence), "state": about_state(w, a.about)}, a.by, "person", f"decided: {rule} until {until}")


# ---------- answers, conclusions, decision
def lead_only(w, who, what):
    if not w.is_a(who, "ote-lead") or w.builder(who):
        raise Refused(f"whoever leads the test {what}, and does not belong to the maker")


def resolve(v, a):
    w = World(v)
    need(w.issues, "resolve", "issue", a.issue)
    lead_only(w, a.by, "answers it")
    best, why = w.answer(a.issue)
    if RANK[a.answer] < RANK[best]:
        raise Refused(f"the records allow {best} at best: {why}")
    ev = {e for e in w.runs if a.issue in w.events[e]["issues"] and w.here(e)}
    near = lambda x: x["about"] in ev or x["about"] == a.issue or w.measures.get(x["about"], {}).get("issue") == a.issue or w.failures.get(x["about"], {}).get("event") in ev or x["rule"] in ("UNSEEN", "HIDDEN")
    stop = [f"{x['about']} {x['rule']}: {x['text']}" for x in findings(w) if x["always"] and not x["decision"] and near(x)]
    if a.answer == "satisfied" and stop:
        raise Refused("this is always a finding, and stands in the way:\n  " + "\n  ".join(stop))
    v.put("resolved", f"{w.phase}|{a.issue}", {"answer": a.answer, "reason": fault(a.reason, 5), "by": a.by, "on": today().isoformat(), "best": best, "step": v.step() + 1}, a.by, "person", f"answered: {a.answer}")


def best_end(w, c):
    """(the best conclusion that the answers allow or None, why)"""
    its = {i: w.issue_state(i)[0] for i, x in w.issues.items() if x["conclusion"] == c}
    for state, end_ in (("open", None), ("changed", None), ("not-satisfied", "no"), ("not-resolved", "not-resolved")):
        hit = [i for i, s in its.items() if s == state]
        if hit or not its:
            return end_ if its else None, f"{state}: {', '.join(hit)}" if its else "no question belongs to it"
    hard = dict.fromkeys(k for i in its for xs, key, small in ((w.limits_of(i), "severity", "minor"), (w.lacks_of(i), "level", "minor")) for k, y in xs.items() if y[key] != small)
    return ("limits", f"{', '.join(hard)} limits it") if hard else ("yes", "every question is satisfied")


def conclude(v, a):
    w = World(v)
    lead_only(w, a.by, "concludes")
    best, why = best_end(w, a.about)
    if not best:
        raise Refused(f"answer the questions first. {why[0].upper() + why[1:]}")
    if END_RANK[a.answer] < END_RANK[best]:
        raise Refused(f"the answers allow {best} at best: {why}")
    v.put("concluded", f"{w.phase}|{a.about}", {"answer": a.answer, "reason": fault(a.reason, 6), "by": a.by, "on": today().isoformat(), "step": v.step() + 1}, a.by, "person", f"{ENDS[a.about].lower()}: {a.answer}")


def decision(v, a):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    w = World(v)
    ends = {c: w.concluded.get(f"{w.phase}|{c}", {}).get("answer") for c in ENDS if any(x["conclusion"] == c for x in w.issues.values())}
    stop, use = [f"conclude first: {c}" for c, x in ends.items() if not x], a.answer in ("go", "limits")
    if not ends:
        stop.append("there is no question yet")
    if any(not r["ended"] for r in w.runs.values()):
        stop.append("an event still runs")
    if use:
        stop += [f"{x['about']} {x['rule']}: {x['text']}" for x in findings(w) if (x["always"] or x["rule"] in ("STALE", "LIMITS")) and not x["decision"]]
        if ends.get("safe") in ("no", "not-resolved"):
            stop.append("nobody showed that it is safe in operation. The decision is fix or stop")
        for i, x in open_lacks(w).items():
            if x["level"] == "severe":
                stop.append(f"severe deficiency {i}: {x['what']}")
            elif x["level"] == "major" and not (x["owner"] and x["until"] and x["interim"]):
                stop.append(f"{i}: name an owner, a date, and what protects the mission until then")
    if a.answer == "go" and any(x != "yes" for x in ends.values()):
        stop.append("go needs yes for each conclusion. Now it is limits at best: " + ", ".join(f"{c} {x or 'open'}" for c, x in ends.items() if x != "yes"))
    if a.answer == "limits" and (words(a.limit or "") < 3 or not a.until or not today() < day(a.until) <= today() + dt.timedelta(days=400)):
        stop.append("give --limit, which the shift can follow, and --until within 13 months")
    if a.next and day(a.next) <= today():
        stop.append("the date of the follow-on test lies in the future")
    if stop:
        raise Refused(f"{a.answer} is not possible:\n  " + "\n  ".join(stop[:30]))
    file, more = proof(a.evidence), {"reason": fault(a.reason, 5)}
    key = f"choice {w.phase} {digest([a.answer, a.limit, a.until, a.next, {k: x['step'] for k, x in w.concluded.items()}])[:10]}"      # both sign the same thing
    part, rest = sign(v, w, key, a.role, {"owner"} | ({"functional-safety"} if w.protect and use else set()), a, more)
    if not rest:
        v.put("choice", w.phase, {"answer": a.answer, "signed": part, "limit": a.limit or "", "until": a.until or "", "next": a.next or "", "file": file, "on": today().isoformat(), "step": v.step() + 1}, a.by, "person", f"decided: {a.answer}")
    return rest


# ---------- own conditions
def own_state(w, answers):
    by_rule, out = {}, {}
    for x in findings(w):
        if not x["decision"]:
            by_rule.setdefault(x["rule"], []).append(x)
    for i, o in OWN.items():
        hit, an = by_rule.get(o["rule"], []) if o["rule"] else [], answers.get(i)
        if hit:
            out[i] = "found", "; ".join(dict.fromkeys(f"{x['about']}: {x['text']}" for x in hit[:3])) + (f"; and {len(hit) - 3} more" if len(hit) > 3 else "")
        elif an and an["answer"] == "no":
            out[i] = "found", an["observed"]
        elif an and an["answer"] in ("yes", "na"):
            out[i] = ("answered" if an["kind"] == "person" or an.get("agreed") else "prepared"), an["observed"]
        elif an:
            out[i] = "open", "nobody knows: " + an["observed"]
        elif o["rule"] and w.results():
            out[i] = "look right", "the records show nothing against it"
        else:
            out[i] = "open", "ask the people who take part"
    return out


def answer(v, a, by):
    need(OWN, "answer", "condition", a.id)
    if a.answer == "yes" and not a.evidence:
        raise Refused("yes means that this cannot happen here. It needs evidence")
    v.put("answer", a.id, {"answer": a.answer, "observed": fault(a.observed), "file": proof(a.evidence) if a.evidence else None, "who": a.by, "kind": by, "on": today().isoformat()}, a.by, by, f"answered: {a.answer}")


# ---------- crosswalk
def crosswalk(w, about):
    """The requirement of the user first, then what is close to it."""
    src = w.lacks.get(about, {}).get("source", "")
    c = src.split(" ", 1)[1] if src.split(" ")[0] in ("check", "measure", "failure") else about
    m, out = w.measures.get(c, {}), []
    for t in (f"Requirement: {m['source']}" if m.get("source") else "", m.get("crosswalk"), w.events.get(c, {}).get("crosswalk")):
        for p in re.split(r"\s*\|\s*", t or ""):
            k, _, x = p.partition(":")
            out += [{"standard": k.strip(), "requirement": y.strip()} for y in x.split(";") if y.strip()]
    if c in CHECKS:
        g = CHECKS[c]["group"]
    elif m or c in w.issues or c in ENDS:
        g = {"effective": "EFF", "suitable": "REL", "survivable": "SUR", "safe": "SAF"}[w.issues[m["issue"]]["conclusion"] if m else w.issues[c]["conclusion"] if c in w.issues else c]
    else:
        g = "PLA" if c in w.places or c in w.events else "SAF" if c in w.bypasses else "CHG" if c in w.baseline or c in w.changes else "REL" if c in w.failures or c in w.systems else "CON"
    out += [{"standard": n, "requirement": q} for n, qs in GROUPS[g]["crosswalk"].items() for q in qs]
    return list({json.dumps(x, sort_keys=True): x for x in out}.values())


def cross_text(w, about):
    got = {}
    for x in crosswalk(w, about):
        got.setdefault(x["standard"].replace("|", "/").replace(":", " "), []).append(x["requirement"].replace("|", "/").replace(";", ","))
    return " | ".join(f"{k}: {'; '.join(y)}" for k, y in got.items())


# ---------- files for people
def drafts(w, out):
    exposure.keep_private(out)
    n = {}

    def put(name, head, rows):
        write(os.path.join(out, name), head, rows)
        n[name] = len(rows)
    put("check-sheet.csv", SHEET, [[k, x["true"], x["try"]] + [""] * (len(SHEET) - 3) for k, x in CHECKS.items() if w.wanted(k) and w.check_state(k)[0] == "open"])
    for kind in SEEN:
        put(f"{kind}.csv", " ".join(FIELDS[kind]).split(), [])
    head = " ".join(FIELDS["measures"]).split()
    put("measures-to-write.csv", head, [[f"M-{i}", i, x["question"]] + [""] * (len(head) - 3) for i, x in w.issues.items() if not any(m["issue"] == i for m in w.measures.values())])
    page = ["# Observer sheets", "", "Write down what happens. Do not help, explain or warn. If somebody can get hurt, say the stop word.", ""]
    for e, x in w.events.items():
        if e in w.runs:
            continue
        p, al = w.places[x["place"]], w.allowed.get(e, {})
        page += [f"## {e}: {x['what']}", "", f"- **Place:** {PLACES[p['kind']]['name']}, {p['what']}", f"- **Kind and permission:** {x['kind']}, " + ("needs " + " and ".join(r.replace("-", " ") for r in w.signers(e)) if w.signers(e) else "needs no permission of its own"),
                 "- **Stop word and limits:** " + ("; ".join(f"{y['stop']}: {y['limits']}" for y in al.values()) or "agree on both before it begins"), "- **Conditions:** " + ("; ".join(f"{k}: {', '.join(z)}" for k, z in x["conditions"].items()) or "write them down"),
                 "- **Who, which shift, start and end:**", "- **What happened, minute by minute:**", "- **Who noticed what, and when:**", "- **Where did somebody stop, ask, or go around?**", "- **Who helped, and would they be there on a normal day?**", "- **What failed, also if a restart helped:**"]
        page += [f"- **{m}, {y['what']}{' (' + y['unit'] + ')' if y['unit'] else ''}:**" for m, y in w.measures.items() if y["issue"] in x["issues"]] + [""]
    with open(os.path.join(out, "observer-sheets.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(page) + "\n")
    asks = ("Could you do your work? What was hard?", "How much was going on in the worst minutes, from 1 (little) to 7 (too much)?", "Which alarm or screen helped, and which one did not?", "What did you do that stands in no procedure?", "When did you not trust what you saw?", "What would have happened with one person less?", "What do you do on a normal day that nobody saw today?", "What should be fixed first?")
    with open(os.path.join(out, "questions-for-users.md"), "w", encoding="utf-8") as fh:
        fh.write("# Right after the event\n\nAsk each user alone, on the same day. Write down their words. Nobody is rated.\n\n" + "\n".join(f"- {q}" for q in asks) + "\n")
    return n


def walk(v, path):
    w = World(v)
    exposure.keep_private(os.path.dirname(os.path.abspath(path)))
    st, page, g, n = own_state(w, v.all("answer")), ["# Can this happen here?", "", "Ask the people who take part. `yes` means that it cannot happen, and needs evidence. `no` means that it can.", ""], None, 0
    for i, o in OWN.items():
        if st[i][0] in ("open", "look right"):
            if o["group"] != g:
                g = o["group"]
                page += ["", f"## {g}", ""]
            page.append(f"- **{i}** {o['never']}." + (" The records show nothing against it. Is that right?" if st[i][0] == "look right" else ""))
            n += 1
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(page) + "\n")
    return n


# ---------- the other skills
def collect(v, a, by):
    out = []
    if a.operation:
        rows = rows_of(a.operation)
        if rows and not {"what", "about", "text"} <= set(rows[0]):
            raise Refused(f"{a.operation}: this needs the columns what, about and text, as in for-operation.csv of acceptance-testing")
        with v.db:
            n = store(v, "baseline", [r for r in rows if r["about"] and r["text"]], a.by, by)
        out.append(f"{n} new lines of the acceptance: baseline, limits of use, decisions and measured values")
    if a.criteria:
        if not a.out:
            raise Refused("give --out FOLDER for the draft")
        rows, have = table(a.criteria, "criteria", "id", "text"), {x["source"] for x in World(v).measures.values()}
        exposure.keep_private(a.out)
        head = " ".join(FIELDS["measures"]).split()
        new = [r for r in rows if r["id"] not in have]
        fill = lambda r: {"id": f"M-{r['id']}", "what": r["text"], "basis": "required", "source": r["id"], "crosswalk": r.get("crosswalk", ""), "unit": r.get("unit", "")}
        write(os.path.join(a.out, "measures-to-write.csv"), head, [[fill(r).get(k, "") for k in head] for r in new])
        out.append(f"{len(new)} criteria are in measures-to-write.csv. A person says which question each one answers, and how it is measured over time")
    return out


@attribution.traced
def share(v, out):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    exposure.keep_private(out)
    w, n, T = World(v), {}, today().isoformat()
    fs, ms = [x for x in findings(w) if not x["decision"]], {m: w.measure(m) for m in w.measures}
    word = lambda s: {"satisfied": "pass", "not-satisfied": "fail"}.get(s, "not tested")

    def put(name, head, rows):
        write(os.path.join(out, name), head.split(), rows)
        n[name] = len(rows)
    put("results-for-quality-assurance.csv", "id result why criterion", [[x["source"] or m, word(ms[m]["state"]), ms[m]["text"], x["what"]] for m, x in w.measures.items()])
    put("results-for-validation.csv", "id stage result seen name date", [[i, "operation", word(w.issue_state(i)[0]), f"{x['question']} {w.issue_state(i)[1]}"[:600], w.resolved.get(f"{w.phase}|{i}", {}).get("by", ""), w.resolved.get(f"{w.phase}|{i}", {}).get("on", "")] for i, x in w.issues.items()])
    put("results-for-acceptance.csv", "what about accepted now state owner until", [[x["what"], x["about"], x["text"], x.get("seen", {}).get("observed", ""), x.get("seen", {}).get("state", "not looked at"), x["owner"], x["until"]] for x in w.baseline.values()])
    sur = [e for e, r in w.runs.items() if r["ended"] and any(w.issues[i]["conclusion"] == "survivable" for i in w.events[e]["issues"])]
    put("results-for-iec-62443.csv", "about what seen on evidence", [[w.events[e]["place"], w.events[e]["what"], w.runs[e]["observed"], w.runs[e]["ended"][:10], w.runs[e]["file"]["file"]] for e in sur] + [[x["about"], f"accepted: {x['text']}", x["seen"]["observed"], x["seen"]["on"], x["seen"]["file"]["file"]] for x in w.baseline.values() if x.get("seen", {}).get("state") == "differs"])
    put("work-for-verification.csv", "id work who result priority crosswalk", [[m, f"Calculate again from the raw data: {x['what']}. {x['type']}, {show(x)}", TOOL, ms[m]["text"], "critical" if w.issues[x["issue"]]["conclusion"] == "safe" else "high" if x["critical"] == "yes" else "medium", cross_text(w, m)] for m, x in w.measures.items() if ms[m]["n"]])
    clean = lambda t: re.sub(r"[^A-Za-z0-9_.-]+", "-", t).strip("-")
    lens = lambda bad: "safety;quality" if bad else "quality"
    put("cases-for-corrective-action.csv", "id kind what when where parts lens severity events poam crosswalk",
        [[i, "safety-gap" if x["level"] == "severe" else "failed-test", x["what"][:400], x["on"], "production", "", lens(x["level"] == "severe"), {"severe": "critical", "major": "high", "minor": "medium"}[x["level"]], "", "", cross_text(w, i)] for i, x in open_lacks(w).items()]
        + [[clean(f"{x['about']}-{x['rule']}-{digest([x['text']])[:6]}"), "safety-gap" if x["level"] == "critical" else "failed-test", f"{x['about']}: {x['text']}"[:400], T, "production", "", lens(x["level"] == "critical"), x["level"], "", "", cross_text(w, x["about"])] for x in fs if x["level"] in ("critical", "high") and x["rule"] not in ("OVERDUE", "UNTESTED", "TOOSHORT", "NOFOLLOW")])
    put("failures-for-quality-control.csv", "id system on kind what counts_as hours_to_restore", [[i, x["system"], x["on"], x["kind"], x["what"], w.verdict(i)[0], "" if x["hours"] is None else x["hours"]] for i, x in w.failures.items()])
    for kinds, name in ((("load", "failure"), "cases-for-dynamic-testing.csv"), (("attack",), "cases-for-intrusive-testing.csv")):
        put(name, "id parts what watch place allowed_by never_in crosswalk", [[e, ";".join(w.systems_of(e)), x["what"], "; ".join(y["what"] for y in w.measures.values() if y["issue"] in x["issues"]), f"{x['place']}: {PLACES[w.places[x['place']]['kind']]['name'].lower()}", "; ".join(f"{y['by']} ({r}) until {y['until']}" for r, y in w.allowed.get(e, {}).items()), "running production", cross_text(w, e)] for e, x in w.events.items() if x["kind"] in kinds and e not in w.runs])
    put("lessons-for-design.csv", "id level what tasks found_by state", [[i, x["level"], x["what"], x["task"], x["found_by"], "closed by " + x["closed"]["event"] if x.get("closed") else "open"] for i, x in w.lacks.items()])
    v.setting("shared", T)
    return n


def finding(v, w, x):
    f = {"fingerprint": digest([v.setting("project"), "ote", x["rule"], x["about"]])[:16], "rule": f"OTE-{x['rule']}", "title": (f"{x['about']}: {x['text']}" + (". Always a finding" if x.get("always") else ""))[:300], "file": x["about"], "line": 0}
    c = cross_text(w, x["about"])
    return dict(f, crosswalk=c) if c else f


def push(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    w, t, out = World(v), Tracker(a.poam), []
    rows = [(x, x["level"]) for x in findings(w) if not x["decision"]]
    rows += [({"rule": "DEFICIENCY", "about": i, "text": f"{x['level']}: {x['what']}"}, {"severe": "critical", "major": "high", "minor": "low"}[x["level"]]) for i, x in open_lacks(w).items()]
    for x, lv in rows:
        f = finding(v, w, x)
        r = t.seen(f, a.by, by, test_result="confirmed", suggested=lv)
        i = t.item(f["fingerprint"])
        if lv == "critical" and i["safety"] != "yes":
            t.impact(f["fingerprint"], a.by, by, "a protection is touched, or somebody can get hurt", safety="yes")
        out.append(f"{label(i['id'])}: {r}, {f['title'][:180]}")
    return out


GOES = {"DRIFT": ("quality-control:change", "Who changed it, and is it released?"), "STALE": ("quality-control:change", "What do these changes touch?"), "TUNED": ("quality-control:change", "Is it in the released version?"), "MOVED": ("quality-assurance:process", "Which criterion counts?"), "GREW": ("quality-assurance:process", "Which criteria belong to the new mission?"), "TOOSHORT": ("verification:independent", "Calculate it again"), "CLAIM": ("verification:independent", "Calculate the claim again"),
        "UNSEEN": ("corrective-action:root-cause", "Why could that happen unseen?"), "RESTART": ("corrective-action:root-cause", "Why does it need restarts?"), "BYPASS": ("corrective-action:root-cause", "Why is it not repaired?"), "UNREAD": ("corrective-action:root-cause", "Why did nobody notice?"), "EXPIRED": ("functional-acceptance:test", "The limit of the acceptance is over"), "NOTREAL": ("validation:intended-use", "Is it the right version, place and user?")}


def next_steps(v, folder):
    with open(os.path.join(V.ROOT, "catalog.json"), encoding="utf-8") as fh:
        have = {c: s["name"] for s in json.load(fh)["skills"] for c in s["capabilities"]}
    w, out, given = World(v), [], set()

    def give(about, skill, why):
        if (about, skill) in given:
            return
        given.add((about, skill))
        out.append(f"{about}  ->  {skill}" + (f" ({have[skill]})" if skill in have else " (no skill yet, a person takes it)") + f": {why}")
        if folder:
            exposure.keep_private(folder)
            path = os.path.join(folder, ".evidence.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"tool": TOOL, "finding": {"fingerprint": digest([v.setting("project"), "next", about, skill])[:16], "rule": "OTE", "title": f"{about}: {why}"[:300], "file": about, "line": 0}}, fh)
            keep, sys.stdout = sys.stdout, open(os.devnull, "w", encoding="utf-8")
            try:
                chain.handoff(argparse.Namespace(evidence=path, needs=skill, reason=why, out=folder, no_wait=True))
            finally:
                sys.stdout.close()
                sys.stdout = keep
                os.remove(path)
    for x in findings(w):
        if not x["decision"] and x["rule"] in GOES:
            give(x["about"], GOES[x["rule"]][0], f"{GOES[x['rule']][1]} ({x['rule']})")
    for i, x in open_lacks(w).items():
        if x["level"] != "minor":
            give(i, "corrective-action:root-cause", "Why, and where else? (deficiency)")
    for e, x in w.events.items():
        if e not in w.runs and x["kind"] in ("load", "failure", "attack"):
            give(e, "intrusive-testing:v-and-v" if x["kind"] == "attack" else "dynamic-testing:input-output", f"{x['what']}, in {x['place']}")
    if w.failures and any(x["profile"] in ("PLC", "SIS", "BURNER") for x in w.systems.values()):
        give("failures", "engineering-check:plc-logic", "Did something of the never list happen?")
    if any(r["ended"] and any(w.issues[i]["conclusion"] == "survivable" for i in w.events[e]["issues"]) for e, r in w.runs.items()):
        give("survivable", "requirement-testing:iec-62443", "Did the achieved level stay?")
    if any(w.measure(m)["n"] for m in w.measures):
        give("measures", "verification:independent", "Somebody else calculates the important ones again")
    return out


# ---------- what is open, and the report
def todo(w):
    if not approved(w):
        m = missing(w)
        return [("person" if s else "ask", t) for s, t in m] + ([] if any(s for s, _ in m) else [("person", "approve the plan" + (", also with --role functional-safety" if w.protect else ""))])
    fs = [x for x in findings(w) if not x["decision"]]
    out = [("always" if x["always"] else "found", f"{x['about']} {x['rule']}: {x['text']}") for x in fs]
    if w.phase not in w.opened:
        known = {t for _, t in out}
        return out + ([("ready", t) for t in ready_open(w) if t not in known] or [("person", "open the readiness review, with: ready --open")])
    for e, x in w.events.items():
        if e not in w.runs and x["phase"] == w.kind:
            out.append(("event", f"{e} {x['what']}: " + ("; ".join(w.stops(e)) or "nothing stands in the way, with: begin")))
        elif e in w.runs and not w.runs[e]["ended"]:
            out.append(("event", f"{e} runs since {w.runs[e]['began']}"))
    out += [("measure", f"{m}: {w.measure(m)['text']}") for m in w.measures if w.measure(m)["state"] == "not-resolved"]
    out += [("person", f"answer {i}. The records allow {w.answer(i)[0]} at best: {w.answer(i)[1]}") for i in w.issues if w.issue_state(i)[0] in ("open", "changed")]
    out += [("person", f"conclude {c}") for c in ENDS if f"{w.phase}|{c}" not in w.concluded and best_end(w, c)[0]]
    out += [("lack", f"{i}, {x['level']}: {x['what'][:200]} [{x['owner'] or 'no owner'}, {x['until'] or 'no date'}]") for i, x in open_lacks(w).items()]
    k = [x for x in CHECKS if w.wanted(x) and w.check_state(x)[0] in ("open", "prepared")]
    if k:
        out.append(("check", f"{len(k)} checks have no result that counts; see plan --out"))
    ends = [c for c in ENDS if any(x["conclusion"] == c for x in w.issues.values())]
    if w.phase not in w.chosen and all(f"{w.phase}|{c}" in w.concluded for c in ends):
        out.append(("person", "the owner decides, with: decision"))
    k = [i for i, x in own_state(w, w.v.all("answer")).items() if x[0] in ("open", "prepared")]
    return out + ([("ask", f"{len(k)} own conditions need an answer; see walk")] if k else [])


@attribution.traced
def report(v, out):
    exposure.keep_private(out)
    w, wrong, c = World(v), v.problems(), A.cell
    fs, st, ol = findings(w), own_state(w, v.all("answer")), open_lacks(w)
    live, d = [x for x in fs if not x["decision"]], w.chosen.get(w.phase)
    ends = {k: w.concluded.get(f"{w.phase}|{k}") for k in ENDS if any(i["conclusion"] == k for i in w.issues.values())}
    good = bool(d) and d["answer"] == "go" and not wrong and not live and not ol and not any(x[0] in ("found", "open", "prepared") for x in st.values())
    role = lambda r: r.replace("-", " ")
    head = f"{ {'go': 'GO', 'limits': 'GO WITH LIMITS', 'fix': 'FIX FIRST', 'stop': 'STOP'}[d['answer']]}. Decided on {d['on']} by " + ", ".join(f"{c(x['by'])} ({role(r)})" for r, x in d["signed"].items()) if d else "PRELIMINARY. No decision may rest on this report alone"
    page = [f"# Operational test and evaluation: {v.setting('project')}", "", f"{now()}. Phase: {w.phase}. Effort level: {w.level or 'not set'}. **{'' if approved(w) else 'THE PLAN IS NOT APPROVED. '}{head}.**", ""]

    def part(title, about, columns, rows, empty="None."):
        page.extend(["", f"## {title}", ""] + ([about, ""] if about else []))
        cols = columns.split("|")
        page.extend(["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)] + ["| " + " | ".join(c(x) for x in r) + " |" for r in rows] if rows else [empty])
    if d and d["limit"]:
        page += [f"**Limit of use, until {d['until']}:** {d['limit']}", ""]
    if d:
        page += [f"Follow-on test: {d['next'] or 'no date'}. " + " ".join(f"{x['by']}: {x['reason']}." for x in d["signed"].values())]
    part("Conclusions", "Each one stands alone. There is no average.", "Conclusion|Answer|Why|By", [[ENDS[k], x["answer"] if x else "open", x["reason"] if x else best_end(w, k)[1], x["by"] if x else ""] for k, x in ends.items()])
    lim = sorted(((i, x) for i, x in w.limits.items() if x["phase"] == w.phase), key=lambda y: LEVELS.index(y[1]["severity"]))
    part("Limitations", "", "ID|About|Severity|What was not real or not seen", [[i, x["about"], x["severity"], x["text"]] for i, x in lim], "None is recorded. That is rare. Ask again.")
    who = {"": "nobody can decide it away", "owner": "the owner can decide", "functional-safety": "the functional safety person can decide"}
    part("Always a finding", "", "Where|Rule|What was seen|What to do|Decided", [[x["about"], x["rule"], x["text"], x["fix"], f"{x['decision']['by']} ({role(x['decision']['role'])}) until {x['decision']['until']}: {x['decision']['reason']}" if x["decision"] else f"open, {who[decider(w, x)]}"] for x in fs if x["always"]])
    part("Deficiencies", "", "ID|Level|What it did to the mission|Found by|Owner, until|Interim protection|State", [[i, x["level"] + ("" if x["level"] == x["first"] else f", first {x['first']}"), x["what"], f"{x['found_by']}, {x['on']}", f"{x['owner'] or 'NOBODY'}, {x['until'] or 'NO DATE'}", x["interim"], f"closed by {x['closed']['event']}, {x['closed']['by']}" if x.get("closed") else "open"] for i, x in w.lacks.items()])
    part("Critical operational issues", "", "ID|Question|For|Answer|Why|Not seen", [[i, x["question"], x["conclusion"], w.issue_state(i)[0], w.issue_state(i)[1][:500], ", ".join(w.unseen(i))] for i, x in w.issues.items()])
    part("Measures", "Each limit of confidence is one-sided. The calculation assumes a constant failure rate, and starts that do not depend on each other.", "ID|What|Limit|Basis|Result|What the data says", [[m, x["what"], show(x), x["basis"] + (f", {x['source']}" if x["source"] else ""), w.measure(m)["state"], w.measure(m)["text"]] for m, x in w.measures.items()])
    part("All other findings", "", "Where|Rule|Level|What was seen|What to do|Decided", [[x["about"], x["rule"], x["level"], x["text"], x["fix"], f"{x['decision']['by']} until {x['decision']['until']}: {x['decision']['reason']}" if x["decision"] else ""] for x in fs if not x["always"]])
    rows = []
    for e, x in w.events.items():
        r, p = w.runs.get(e, {}), w.places[x["place"]]
        rows.append([f"{e}: {x['what']}", f"{PLACES[p['kind']]['name']}: {p['what']}, version {r.get('version', p['version'])}" + (f". Differs: {p['differs']}" if p["differs"] else ""), x["kind"], r.get("phase", x["phase"]), f"{', '.join(r.get('users', []))}, {r.get('shift', '')}" if r else "", f"{r['began']} to {r['ended'] or 'now'}" if r else "", r.get("result", "running") if r else "not run", r.get("observed", "")[:300], "; ".join(f"{y['by']} ({role(k)}), limits: {y['limits']}" for k, y in w.allowed.get(e, {}).items()) or "not needed", ", ".join(r.get("authentic", {}))])
    part("Events and their places", "", "Event|Place|Kind|Phase|Users, shift|From, to|Result|What was seen|Allowed by|Data looked at by", rows)
    page += ["", "What each place can show:", ""] + [f"- **{PLACES[k]['name']}:** {PLACES[k]['claims']}." for k in dict.fromkeys(p["kind"] for p in w.places.values())]
    part("Failures and their scoring", "", "ID|System|When|What|First class|Counts as|Who spoke", [[i, x["system"], x["on"], x["what"], x["effect"], w.verdict(i)[0] + ("" if w.verdict(i)[1] else ", not settled"), "; ".join(f"{y['by']} ({role(r)}): {y['class']}, {y['reason']}" for r, y in w.votes.get(i, {}).items())] for i, x in w.failures.items()])
    gone = [(i, x) for i, x in {**w.data, **w.times}.items() if x.get("excluded")]
    part("Lines taken out", "", "Line|By|Why", [[i, x["excluded"]["by"], x["excluded"]["reason"]] for i, x in gone])
    part("What was accepted, and what is there now", "", "What|About|Accepted|Now", [[x["what"], x["about"], x["text"] + (f", until {x['until']}" if x["until"] else ""), f"{x['seen']['state']}: {x['seen']['observed']}" if x.get("seen") else "NOT LOOKED AT"] for x in w.baseline.values()])
    part("Changes", "", "ID|What|Affects|Who, when|Data from before", [[i, x["what"], ", ".join(x["affects"]), f"{x['by']}, {x['on']}", f"counts, {x['comparable']['by']}: {x['comparable']['reason']}" if x.get("comparable") else "does not count"] for i, x in w.changes.items()])
    part("Checks", "", "ID|Must be true|Result|What was seen", [[k, x["true"], w.check_state(k)[0], w.checks.get(f"{w.phase}|{k}", {}).get("observed", "")[:300]] for k, x in CHECKS.items() if w.wanted(k)])
    stm = json.loads(v.setting("statements") or "[]")
    part("Statements", "Everybody concerned may add one. It stays as it was written.", "Who|When|Statement", [[x["by"] + (" (AI)" if x["kind"] == "agent" else ""), x["on"], x["text"]] for x in stm])
    part("Conditions beyond the single check", "", "ID|Must never happen|State|What was seen", [[i, OWN[i]["never"], s, t[:300]] for i, (s, t) in st.items()])
    ok = json.loads(v.setting("approvals") or "{}")
    page += ["", "## Limits of this report", "", f"- Plan approved by: {', '.join(f'{role(k)} ' + x['by'] + ', ' + x['on'] for k, x in ok.items()) or 'nobody'}.", f"- History: {'complete, nothing was changed' if not wrong else 'PROBLEM: ' + '; '.join(wrong)}.", "- It is no test by an official test agency, no authorization and no certificate.", "- It holds what people recorded. The skill itself never touched equipment.", "- For protections, the calculation of the functional safety person counts, and not the intervals here."]
    data = {"tool": TOOL, "project": v.setting("project"), "generated": now(), "phase": w.phase, "level": w.level, "preliminary": not d, "plan_approved": approved(w), "history_problems": wrong, "decision": d, "conclusions": ends, "limitations": dict(lim),
            "findings": [{**{k: x[k] for k in ("rule", "about", "text", "level", "always", "fix")}, "crosswalk": crosswalk(w, x["about"]), "decided_until": x["decision"]["until"] if x["decision"] else None} for x in fs],
            "issues": [{"id": i, "question": x["question"], "conclusion": x["conclusion"], "answer": w.issue_state(i)[0], "why": w.issue_state(i)[1]} for i, x in w.issues.items()], "measures": [dict(w.measure(m), id=m, what=x["what"], limit=show(x), crosswalk=crosswalk(w, m)) for m, x in w.measures.items()],
            "deficiencies": w.lacks, "events": {e: dict(x, run=w.runs.get(e)) for e, x in w.events.items()}, "statements": stm, "own_conditions": [{"id": i, "never": OWN[i]["never"], "state": s, "seen": t} for i, (s, t) in st.items()]}
    for name, text in (("ote-report.md", "\n".join(page) + "\n"), ("ote-report.json", json.dumps(data, indent=2, ensure_ascii=False))):
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    write(os.path.join(out, "ote-measures.csv"), ["ID", "Issue", "What", "Limit", "Result", "Average or median", "Lower limit", "Upper limit", "Hours, starts or values", "Text", "Crosswalk"], [[m, x["issue"], x["what"], show(x), *(w.measure(m)[k] for k in ("state", "point", "low", "high", "n", "text")), cross_text(w, m)] for m, x in w.measures.items()])
    return good, live, bool(d)


def library(what):
    t = " ".join((what or "").split())
    u, k = t.upper(), t.lower()
    if not t:
        return "\n".join([f"{len(CHECKS)} checks, {len(SYSTEMS)} system types, {len(PLACES)} test places, {len(OWN)} own conditions, {len(LIB['sources'])} sources"] + [f"{g}: {x['name']}, {sum(y['group'] == g for y in CHECKS.values())} checks" for g, x in GROUPS.items()] + [f"{g}: {x['name']}" for g, x in {**PLACES, **SYSTEMS}.items()])
    if u in CHECKS:
        x = CHECKS[u]
        return "\n".join([f"{u}  {x['true']}", f"  How: {x['try']}", f"  Phases: {', '.join(p + (' (a first look)' if m == 'r' and p == 'early' else ' (again)' if m == 'r' else '') for p, m in x['phases'].items())}. From effort level {x['level']}"] + [f"  {g}: {'; '.join(q)}" for g, q in GROUPS[x["group"]]["crosswalk"].items()])
    if u in GROUPS:
        return "\n".join(f"{i}  {x['true']}: {x['try']}" for i, x in CHECKS.items() if x["group"] == u)
    if u in OWN:
        return f"{u}  {OWN[u]['never']}\n  {OWN[u]['group']}. Seen by {'the records' if OWN[u]['rule'] else 'people'}"
    if k in PLACES:
        x = PLACES[k]
        return "\n".join([x["name"], f"  Good for: {x['good_for']}", f"  A result may claim: {x['claims']}"] + [f"  Show first, {p}: {PROOFS[p][0]}. Holds {PROOFS[p][1]} days" for p in x["proofs"]] + [f"  {g}: {y[k]}" for g, y in ALLOWED.items()])
    if k == "sources":
        return "\n".join(f"{x['id']}  {x['name']}: {x['use']}" for x in LIB["sources"])
    g = system_type(t)
    return "\n".join([f"{g}: {SYSTEMS[g]['name']}"] + [f"  {e}" for e in SYSTEMS[g]["watch"]])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db")
    sub = ap.add_subparsers(dest="do", required=True)
    must, may_, flag, some = {"required": True}, {}, {"action": "store_true"}, {"nargs": "+"}

    def one(*x, **more):
        return dict(more, choices=x)

    def cmd(name, *pos, by=False, **opt):
        p = sub.add_parser(name)
        for x in pos:
            p.add_argument(x) if isinstance(x, str) else p.add_argument(x[0], **x[1])
        if by is not None:
            p.add_argument("--by", required=by, help="name of the person or agent doing this")
            p.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
            p.add_argument("--model", help="the AI model, with its version")
            p.add_argument("--session", help="an ID for this AI session")
        for k, x in opt.items():
            p.add_argument("--" + k.replace("_", "-"), **x)
    cmd("library", ("what", {"nargs": "*"}))
    cmd("enough", hours={"type": float}, failures={"type": int}, starts={"type": int}, good={"type": int}, want_hours={"type": float}, want_share={"type": float}, confidence={"type": float, "default": 0.8})
    cmd("init", project=must)
    cmd("load", ("kind", one(*FIELDS, "checks")), "file", by=True)
    cmd("level", ("level", one("1", "2", "3")), by=True, reason=must)
    cmd("plan", out=may_)
    cmd("approve", by=True, role=one("owner", "functional-safety"))
    cmd("phase", ("phase", one("early", "first", "later")), by=True, reason=must)
    cmd("pool", "phase", by=True, reason=must, evidence=must)
    cmd("version", "version", by=True, evidence=must)
    cmd("prove", "place", ("what", one(*PROOFS)), by=True, way=one("tried", "seen", "paper", required=True), observed=must, evidence=must, until=may_)
    cmd("allow", "event", by=True, limits=must, stop=must, back=must, reason=must, until=must, role=one("owner", "functional-safety", required=True))
    cmd("ready", open=flag, reason=may_, evidence=may_, role=one("owner", "functional-safety"))
    cmd("begin", "event", by=True, users=must, shift=must, at=may_)
    cmd("end", "event", ("result", one("done", "partial", "stopped")), by=True, observed=must, evidence=must, at=may_, helped=may_, how=may_, as_usual=flag)
    cmd("back", "event", by=True, observed=must, evidence=must)
    cmd("authenticate", "event", by=True, reason=must, role=one(*ROLES, required=True))
    cmd("exclude", "id", by=True, reason=must)
    cmd("score", "id", ("cls", one(*CLASSES)), by=True, reason=must, role=one(*ROLES, required=True))
    cmd("change", "id", by=True, what=must, affects=must, for_test=flag, fixes=may_)
    cmd("comparable", "id", by=True, reason=must, evidence=must)
    cmd("check", "id", ("result", one(*A.RESULTS)), by=True, observed=must, evidence=may_, owner=may_, until=may_)
    cmd("confirm", ("ids", some), by=True)
    cmd("baseline", "about", ("state", one("same", "differs", "closed")), by=True, observed=must, evidence=must)
    cmd("limitation", "id", by=True, about=must, severity=one("minor", "major", "severe", required=True), text=must)
    cmd("deficiency", ("id", {"nargs": "?"}), what=may_, task=may_, level=one(*LEVELS), owner=may_, until=may_, interim=may_, agree=flag, closed_by=may_, reason=may_)
    for x in ("measures", "issues", "always", "compare", "todo", "status", "audit"):
        cmd(x)
    cmd("resolve", "issue", ("answer", one(*RANK)), by=True, reason=must)
    cmd("conclude", ("about", one(*ENDS)), ("answer", one(*END_RANK)), by=True, reason=must)
    cmd("decision", ("answer", one("go", "limits", "fix", "stop")), by=True, reason=must, evidence=must, limit=may_, until=may_, next=may_, role=one("owner", "functional-safety", required=True))
    cmd("started", "day", by=True)
    cmd("statement", "text", by=True)
    cmd("decide", "about", "rule", by=True, reason=must, evidence=must, until=must, role=one("owner", "functional-safety", required=True))
    cmd("walk", out=must)
    cmd("answer", "id", ("answer", one("yes", "no", "na", "unknown")), by=True, observed=must, evidence=may_)
    cmd("agree", ("ids", some), by=True)
    cmd("collect", by=True, operation=may_, criteria=may_, out=may_)
    cmd("share", out=must)
    cmd("push", by=True, poam=must)
    cmd("next", handoffs=may_)
    cmd("report", out=must)
    a = attribution.parse(ap)
    if a.do not in ("library", "enough") and not a.db:
        ap.error("--db is needed")
    try:
        return act(a)
    except Refused as exc:
        print(f"REFUSED: {exc}")
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


PEOPLE = {"level": "say how much effort is needed", "approve": "approve the plan", "phase": "start a phase", "pool": "say that data of another phase counts", "prove": "show that a place is ready", "allow": "allow an event", "back": "say that production is as before", "authenticate": "say that the data is right", "exclude": "take a line out", "score": "score a failure. An AI may write a proposal into statement",
          "comparable": "say that older data still counts", "confirm": "confirm it", "resolve": "answer a question", "conclude": "conclude", "decision": "decide", "decide": "decide", "agree": "confirm it", "started": "say that full use began"}


def act(a):
    if a.do == "library":
        print(library(" ".join(a.what)))
        return 0
    if a.do == "enough":
        print(enough(a))
        return 0
    v = Record(a.db, a.do == "init")
    by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) or attribution.RUN.get("kind") == "agent" else "person"
    signs = a.do == "ready" and a.open
    if (signs or a.do == "deficiency" and a.id) and not a.by:
        raise Refused("who does this? Give --by")
    if by == "agent":
        V.stated(by, getattr(a, "model", None) or attribution.RUN.get("model"), getattr(a, "session", None) or attribution.RUN.get("session"))
        if a.do in PEOPLE or signs:
            person(by, PEOPLE.get(a.do, "open the readiness review"))
    need_more = lambda rest: "" if not rest else f"Signed. Still needed: {', '.join(rest)}"
    if a.do == "init":
        v.setting("project", a.project)
        v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. What does the site have to achieve, for whom, and what must never happen? Keep it private and backed up.")
    elif a.do == "load":
        n, rows = load(v, a, by)
        print(f"{n} of {rows} lines are new or changed" + (". The plan needs an approval after this" if n and a.kind in PLAN else ""))
        if a.kind in ("data", "failures", "times"):
            new = found(v, World(v), a.by)
            if new:
                print(f"New deficiencies: {', '.join(new)}")
    elif a.do == "level":
        w = World(v)
        if w.protect and a.level != "3":
            raise Refused("a protection is part of it. That is level 3")
        if not w.is_a(a.by, "owner"):
            raise Refused("the owner says it, with a name from the list of people")
        fault(a.reason, 5)
        v.setting("level", a.level)
        v.setting("approvals", "{}")
        v.log(a.by, by, f"effort level {a.level}", "plan", {"reason": a.reason})
        print("Recorded. The plan needs an approval after this")
    elif a.do == "plan":
        w = World(v)
        m = missing(w)
        print("\n".join(f"{'MISSING' if s else 'ASK    '} {t}" for s, t in m) or "Nothing is missing. " + ("The plan is approved" if approved(w) else "A person approves it"))
        if a.out:
            print("\n".join(f"{k}: {n}" for k, n in drafts(w, a.out).items()))
        return int(any(s for s, _ in m))
    elif a.do == "approve":
        rest = approve(v, a)
        print(need_more(rest) or "The plan is approved")
        return int(bool(rest))
    elif a.do == "phase":
        w = World(v)
        if any(not r["ended"] for r in w.runs.values()):
            raise Refused("an event still runs")
        if not w.is_a(a.by, "owner", "ote-lead"):
            raise Refused("the owner or whoever leads the test starts a phase")
        past = {w.phase, *w.opened, *(r["phase"] for r in w.runs.values())}
        new = a.phase if a.phase != "later" else f"later-{1 + sum(k.startswith('later') for k in past)}"
        if new in past and (w.phase not in (new, "first") or w.runs) or new == w.phase:
            raise Refused(f"the phase {new} was there already. After the first one comes later")
        fault(a.reason, 4)
        v.setting("phase", new)
        v.setting("shared", "")
        v.log(a.by, by, f"phase {new} began", "phase", {"reason": a.reason})
        print(f"Phase {new}. It needs its own readiness review")
    elif a.do == "pool":
        pool(v, a)
        print("Recorded. It stands in the report")
    elif a.do == "version":
        v.put("version", f"{len(v.all('version')) + 1:04}", {"version": a.version, "file": proof(a.evidence), "by": a.by, "on": today().isoformat()}, a.by, by, f"version {a.version} runs in production")
        print("Recorded")
    elif a.do == "prove":
        prove(v, a)
        print("Recorded" + (". Paper does not count. Try it, or see it" if a.way == "paper" else f". It holds {PROOFS[a.what][1]} days, and ends with the next change"))
    elif a.do == "allow":
        rest = allow(v, a)
        print(need_more(rest) or "Allowed. The permission ends when the event or its place changes")
        return int(bool(rest))
    elif a.do == "ready":
        w = World(v)
        if a.open:
            rest = ready(v, a)
            print(need_more(rest) or f"Phase {w.phase} is ready, and events can begin")
            return int(bool(rest))
        m = ready_open(w)
        print(f"Phase {w.phase} is open" if w.phase in w.opened else "\n".join(m) or f"Phase {w.phase}: nothing is missing. A person opens it")
        return int(bool(m) and w.phase not in w.opened)
    elif a.do == "begin":
        begin(v, a, by)
        print(f"{a.event} runs. Write down each failure at once, also if a restart helps")
    elif a.do == "end":
        end(v, a, by)
        print("Recorded. Now, on the same day: load the data, let two people authenticate it" + (", and let somebody else look whether production is as before" if World(v).events[a.event]["kind"] != "watch" else ""))
    elif a.do == "back":
        back(v, a)
        print("Recorded")
    elif a.do == "authenticate":
        ok = authenticate(v, a)
        new = found(v, World(v), a.by) if ok else []
        print("Signed. Still needed: a second person of another role" if not ok else "The data counts now" + (f". New deficiencies: {', '.join(new)}" if new else ""))
        return int(not ok)
    elif a.do == "exclude":
        exclude(v, a)
        print("Taken out. It stays in the record and in the report, with the reason")
    elif a.do == "score":
        c, ok = score(v, a)
        print(f"{a.id} counts as {c}" if ok else f"Recorded. Until a second person of another role agrees, it counts as {c}")
        return int(not ok)
    elif a.do == "change":
        m = change(v, a, by)
        print("Recorded" + (f". Data from before does not count any more for: {', '.join(m)}. Test again, or show with comparable that it still counts" if m else ""))
    elif a.do == "comparable":
        comparable(v, a)
        print("Recorded. It stands in the report")
    elif a.do == "check":
        check(v, a, by)
        print("Recorded" + (". A person confirms it with confirm" if by == "agent" else ""))
    elif a.do == "confirm":
        confirm(v, a)
        print(f"{len(a.ids)} confirmed")
    elif a.do == "baseline":
        hit = [k for k, x in v.all("baseline").items() if a.about in (k, x["about"])]
        if len(hit) != 1:
            raise Refused(f"{a.about}: " + (f"which one? {', '.join(hit)}" if hit else "nothing of the acceptance is known about it"))
        if a.state == "closed":
            person(by, "close a limit of the acceptance")
        v.put("baseline", hit[0], dict(v.get("baseline", hit[0]), seen={"state": a.state, "observed": fault(a.observed), "file": proof(a.evidence), "by": a.by, "on": today().isoformat()}), a.by, by, f"looked at again: {a.state}")
        print("Recorded")
    elif a.do == "limitation":
        w = World(v)
        if a.about != "all":
            need(w.issues, a.id, "issue", a.about)
        old = w.limits.get(a.id)
        if old and (LEVELS.index(a.severity) > LEVELS.index(old["severity"]) or a.about != old["about"]):
            person(by, "make a limitation smaller")
            if w.builder(a.by):
                raise Refused("the maker does not make a limitation smaller")
        v.put("limitation", a.id, {"about": a.about, "severity": a.severity, "text": fault(a.text, 5), "by": a.by, "phase": w.phase, "on": today().isoformat()}, a.by, by, f"limitation, {a.severity}")
        print("Recorded. It stands on the first page of the report")
    elif a.do == "deficiency":
        if a.id:
            print(deficiency(v, a, by))
            return 0
        w = World(v)
        for i, x in w.lacks.items():
            print(f"{i} {x['level']:6} {'closed' if x.get('closed') else 'OPEN  '} {x['what'][:160]}  [{x['owner'] or 'no owner'}, {x['until'] or 'no date'}]")
        return int(bool(open_lacks(w)))
    elif a.do == "measures":
        w = World(v)
        for m, x in w.measures.items():
            print(f"{m} {w.measure(m)['state'].upper():13} {x['what']}: {w.measure(m)['text']}")
        return int(any(w.measure(m)["state"] != "satisfied" for m in w.measures))
    elif a.do == "issues":
        w = World(v)
        for i, x in w.issues.items():
            s, t = w.issue_state(i)
            print(f"{i} {s.upper():13} {x['question']} " + (f"At best {w.answer(i)[0]}: " if s == "open" else "") + t)
        for c in ENDS:
            b, t = best_end(w, c)
            print(f"{ENDS[c]}: {w.concluded.get(f'{w.phase}|{c}', {}).get('answer', 'open')}. " + (f"At best {b}: " if b else "") + t)
        return int(any(w.issue_state(i)[0] != "satisfied" for i in w.issues))
    elif a.do == "resolve":
        resolve(v, a)
        print("Recorded")
    elif a.do == "conclude":
        conclude(v, a)
        print("Recorded")
    elif a.do == "decision":
        rest = decision(v, a)
        print(need_more(rest) or f"Decided: {a.answer}")
        return int(bool(rest))
    elif a.do == "started":
        v.setting("started", day(a.day).isoformat())
        v.log(a.by, by, f"full use since {a.day}", "plant")
        print("Recorded")
    elif a.do == "statement":
        s = json.loads(v.setting("statements") or "[]") + [{"by": a.by, "kind": by, "on": today().isoformat(), "text": fault(a.text)}]
        v.setting("statements", json.dumps(s))
        v.log(a.by, by, "statement added", "report", {"text": a.text})
        print("Recorded. It stands in the report as it is")
    elif a.do in ("always", "compare"):
        out = [x for x in findings(World(v)) if x["always"] or a.do == "compare"]
        for x in out:
            print(f"{'ALWAYS A FINDING' if x['always'] else 'FOUND'}  {x['about']} {x['rule']} [{x['level']}]: {x['text']}" + (f". DECIDED by {x['decision']['by']} until {x['decision']['until']}" if x["decision"] else f". {x['fix']}" if x["fix"] else ""))
        print(f"{len(out)} findings" if out else "Nothing found in the records")
        return int(any(not x["decision"] for x in out))
    elif a.do == "decide":
        decide(v, a)
        print(f"Recorded until {a.until}. It stays in the report, and ends at once when the thing changes")
    elif a.do == "walk":
        print(f"{walk(v, a.out)} questions in {a.out}")
    elif a.do == "answer":
        answer(v, a, by)
        print("Recorded" + (". A person confirms it with agree" if by == "agent" else ""))
    elif a.do == "agree":
        A.agree(v, a)
        print(f"{len(a.ids)} confirmed")
    elif a.do == "collect":
        print("\n".join(collect(v, a, by)) or "Nothing was named")
    elif a.do == "share":
        print("\n".join(f"{k}: {n}" for k, n in share(v, a.out).items()))
    elif a.do == "push":
        print("\n".join(push(v, a, by)) or "Nothing was found, so nothing goes to the POA&M")
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "Nothing")
    elif a.do == "todo":
        t = todo(World(v))
        print("\n".join(f"{k.upper():7} {x}" for k, x in t) or "Nothing to do")
        return int(bool(t))
    elif a.do == "status":
        w = World(v)
        print(f"phase {w.phase}, plan {'approved' if approved(w) else 'NOT approved'}, {'ready' if w.phase in w.opened else 'NOT ready'}, effort level {w.level or 'not set'}")
        print(f"{len(w.issues)} questions, {len(w.measures)} measures, {sum(bool(r['ended']) for r in w.runs.values())} of {len(w.events)} events done, {len(w.failures)} failures")
        print(f"{sum(not x['decision'] for x in findings(w))} findings, {len(open_lacks(w))} open deficiencies")
    elif a.do == "report":
        good, live, final = report(v, a.out)
        print(f"Report in {a.out}. " + ("Go, and nothing is open" if good else f"{'' if final else 'It is preliminary. '}{len(live)} findings, or something is still open"))
        return int(not good)
    elif a.do == "audit":
        bad = v.problems()
        print("\n".join(bad) or "The record is complete, and nothing was changed")
        return int(bool(bad))
    return 0


if __name__ == "__main__":
    sys.exit(main())
