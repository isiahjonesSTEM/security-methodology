#!/usr/bin/env python3
"""Run factory, site and user acceptance testing (FAT, SAT, UAT) against every requirement that the user has.

The steps are the same for each requirement, whatever its source: law, regulation, standard, contract, customer, insurer, or the
user's own internal safety, quality and security rules.

The library:
  accept.py library [CHECK, GROUP, SYSTEM TYPE, LIFECYCLE, READY SET or ACT-ID]

What counts here:
  accept.py --db a.db init --project NAME
  accept.py --db a.db start frcs-2016|gmp-security --by NAME             load a ready requirement set
  accept.py --db a.db load sets|requirements|systems|functions|cases|parts|people|leftovers FILE --by NAME      columns are in references/formats.md
  accept.py --db a.db apply SET yes|no --reason TEXT --evidence FILE --by PERSON       does this requirement set count here?
  accept.py --db a.db stages [--integration part|own] [--after SAT|UAT] --reason TEXT --by PERSON      SIT is a part of SAT, or a last stage of its own
  accept.py --db a.db date STAGE YYYY-MM-DD --by PERSON
  accept.py --db a.db plan [--out FOLDER]                                what is missing, drafts for missing cases, and a test sheet for each stage
  accept.py --db a.db approve --by PERSON [--role functional-safety]
  accept.py --db a.db tester ai|person --reason TEXT --by PERSON         may results that an AI read count without a person who confirms them?

Testing:
  accept.py --db a.db freeze STAGE|handover --version V --evidence FILE --by NAME       fingerprint of what is tested, or of what runs
  accept.py --db a.db test STAGE CASE pass|fail|partial|na|deferred --observed TEXT [--refused TEXT] [--value N] --place PLACE --where TEXT
        --signals real|simulated --evidence FILE [--witness NAME] [--partner NAME] [--side TEXT] [--fixed TEXT] [--owner NAME --until DATE] --by TESTER
        places: factory, workshop, lab, bench, copy, installed, planned-stop, trial-run. Never the plant while it produces
  accept.py --db a.db load results SHEET.csv --by NAME                   a filled test sheet
  accept.py --db a.db confirm STAGE CASE ... --by PERSON                 what an AI prepared is right
  accept.py --db a.db hand REQUIREMENT --observed TEXT --evidence FILE --by PERSON      what a test cannot show, or shows only in part
  accept.py --db a.db reuse CASE --from STAGE --to STAGE --reason TEXT --evidence FILE --by PERSON
  accept.py --db a.db change ID --what TEXT --affects ID[,ID]|all --stage STAGE --in-source yes|no --by NAME
  accept.py --db a.db place STAGE --differs TEXT --by NAME               what is different from the plant here
  accept.py --db a.db leftover ID --kind KIND --where TEXT --by NAME | removed ID --observed TEXT --by NAME
  accept.py --db a.db punch [ID --class A|B|C --owner NAME --until DATE --reason TEXT --by PERSON]
  accept.py --db a.db condition PUNCH --limit TEXT --until DATE --reason TEXT --by PERSON      the owner accepts a class B point for a time
  accept.py --db a.db gate [NAME [--open --reason TEXT --evidence FILE --by PERSON --role ROLE]]
  accept.py --db a.db accept SET --reason TEXT --evidence FILE --by PERSON --role ROLE         whoever a lifecycle names accepts its part
  accept.py --db a.db started YYYY-MM-DD --by NAME | warranty YYYY-MM-DD --by NAME

Looking at it:
  accept.py --db a.db sets | requirements [SET]                          each requirement set with its own result
  accept.py --db a.db always | compare                                   what is always a finding | every finding
  accept.py --db a.db decide ABOUT RULE --reason TEXT --evidence FILE --until DATE --by PERSON --role owner|functional-safety
  accept.py --db a.db walk --out FILE | answer ACT-ID yes|no|na|unknown --observed TEXT [--evidence FILE] --by NAME | agree ACT-ID ... --by PERSON

With the other skills:
  accept.py --db a.db collect [--cases FILE ...] [--requirements FILE ...] [--sheets FILE ...] [--set ID] --by NAME
  accept.py --db a.db share --out FOLDER | push --poam poam.db --by NAME | next [--handoffs FOLDER]
  accept.py --db a.db todo | status | audit | report --out FOLDER

An AI adds --agent --model MODEL --session ID --why REASON to every step, or it is refused. People add --by, --why and --where.

It never operates or connects to equipment. People test, and it plans, compares, asks and records. Every step is saved at once to one
SQLite file, with a history that can be added to but not edited. Standard library only.
Exit codes: 0 = done, 1 = refused, or something is open or was found, 2 = error.
"""
import argparse
import csv
import datetime as dt
import json
import os
import re
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(SKILL, "..", "..", "Quality_and_Improvement", "quality-control", "scripts"))
try:
    import qc as Q      # the record with its history, and the tables
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the quality-control skill of the same catalog. Get the whole catalog.")
from qc import Refused, Tracker, V, chain, day, digest, exposure, label, now, same, sha, split, table, words, yes      # noqa: E402
import attribution      # noqa: E402    who, what, when, where, how and why

TOOL = "acceptance-testing"
with open(os.path.join(SKILL, "assets", "library.json"), encoding="utf-8") as _fh:
    LIB = json.load(_fh)
CHECKS, GROUPS, SYSTEMS, LIFE = {x["id"]: x for x in LIB["checks"]}, LIB["groups"], LIB["systems"], LIB["lifecycles"]
OWN, READY = {x["id"]: x for x in LIB["own"]}, LIB["sets"]
KINDS = ("safety", "quality", "security")
SOURCES = ("law", "regulation", "standard", "contract", "customer", "insurer", "internal", "user", "skill")
BASES = {"FAT": "factory acceptance test", "SAT": "site acceptance test", "UAT": "user acceptance test", "SIT": "site integration test"}
PLACES = {"FAT": ("factory", "workshop", "lab", "bench", "copy"), "SAT": ("installed", "planned-stop"), "UAT": ("installed", "planned-stop", "trial-run", "copy"), "SIT": ("installed", "planned-stop")}
RESULTS = ("pass", "fail", "partial", "na", "deferred")
GOOD = ("pass", "na", "reused")
LEFT = ("force", "bypass", "simulation", "jumper", "account", "connection", "port", "debug", "device", "other")
TOGETHER = "ALL/TOGETHER"
VAGUE = re.compile(r"(?i)^\W*(it )?(works?|ok(ay)?|good|fine|correct(ly)?|as (expected|required|designed|specified|needed)|passes|pass|normal|tbd|n/?a)( (correctly|fine|well|ok|as (expected|required|designed|specified)))?\W*$")
FIELDS = {      # needed; may be left out
    "sets": ("id name kind", "edition contract_edition lifecycle named_by accepted_by owner accept_role"),
    "requirements": ("id set name", "kinds class stages checks systems text criterion same_as measure min max unit owner safety crosswalk"),
    "systems": ("id what type", "safety built_by owner like site"),
    "functions": ("id what system", "required expected designed never differs safety built_by depends"),
    "cases": ("id what stages expected", "system function requirements allowed forbidden measure min max unit chain partner check hold"),
    "parts": ("id what system", "maker model serial ordered delivered spare"),
    "people": ("who role", "company stages until"),
    "leftovers": ("id kind where", "what removed removed_by")}
ONE = {"sets": "set", "requirements": "req", "systems": "system", "functions": "function", "cases": "case", "parts": "part", "people": "person", "leftovers": "leftover"}
SHEET = ["stage", "case", "what", "requirements", "allowed_way", "forbidden_or_failure_way", "expected", "limit", "witness_needed", "result", "observed", "refused", "value", "signals", "place", "where", "evidence", "tested_by", "witness", "partner", "side", "fixed", "owner", "until", "on"]
ALWAYS = {      # rule: (text, the role that can decide otherwise; "" = nobody)
    "NOTEST": ("A requirement or function counts as accepted, and nobody tested it", ""),
    "SCOPE": ("A requirement set that law, contract or owner names is missing in the plan", ""),
    "CHAIN": ("A protection was accepted with simulated signals only, and never from the real sensor to the real final element", "functional-safety"),
    "CHANGED": ("Something was changed after its test, and it was not tested again", ""),
    "LEFT": ("Something of the test is still there: force, bypass, simulation, jumper, account or connection", "owner"),
    "OPENGATE": ("Work went on with an open point that can hurt somebody or switch off a protection", "functional-safety"),
    "SELF": ("The one who built it is the only one who tested or saw it", "owner"),
    "NOUSER": ("The user acceptance test was done without the people who will work with it", "")}
ROLES = ("owner", "test-lead", "tester", "witness", "functional-safety", "security", "quality", "user", "supplier", "integrator", "maintenance", "assessor", "authority", "scribe")
today = dt.date.today
cell = lambda x: str(x if x is not None else "").replace("|", "\\|").replace("\n", " ")
num = lambda t: None if t in ("", None) else float(str(t).replace(",", "."))


class Record(Q.Record):
    def problems(self):
        bad = super().problems()
        files = [(f"{k}", r.get("file")) for k, rs in self.all("run").items() for r in rs]
        files += [(f"{kind} {i}", x.get("file")) for kind in ("decision", "answer", "applies", "frozen", "hand", "reuse", "gate", "accepted") for i, x in self.all(kind).items()]
        for k, e in files:
            if e and (not os.path.exists(e["path"]) or sha(e["path"]) != e["sha256"]):
                bad.append(f"{k}: the evidence {os.path.basename(e['path'])} is missing or was changed after it was recorded")
        return bad

    def step(self):
        return self.db.execute("SELECT COALESCE(MAX(n), 0) FROM history").fetchone()[0]


def proof(path, base=None):
    for p in (path, os.path.join(base, path) if base and path else None):
        if p and os.path.isfile(p):
            return {"path": os.path.abspath(p), "file": os.path.basename(p), "sha256": sha(p)}
    raise Refused(f"the evidence {path or '(nothing)'} is not a file here. Without evidence it does not count")


def fault(text, n=3):
    if words(text) < n:
        raise Refused(f"say it in at least {n} words, so that somebody else understands it")
    return text


def person(by, what):
    if by == "agent":
        raise Refused(f"only a person can {what}")


def system_type(name, like=""):
    for t in (name, like):
        u = " ".join((t or "").upper().replace("-", " ").split())
        if u in ("BMS", "BMS SYSTEM"):
            raise Refused("BMS can mean two things. Is it the building management system? Then write building automation. Or is it the burner management system? Then write it out. Ask the person")
        for k, x in SYSTEMS.items():
            if u and u in (k, x["name"].upper(), *(y.upper() for y in x["aliases"])):
                return k
    raise Refused(f"{name!r} is not a system type here. Write the closest one into like: {', '.join(SYSTEMS)}")


# ---------- stages and gates
def stages(v):
    s = json.loads(v.setting("stages") or "{}")
    line = ["FAT", "SAT", "UAT"]
    if s.get("integration") == "own":
        line.insert(line.index(s.get("after", "UAT")) + 1, "SIT")
    return line


def gates(v):
    """Ready for the first stage, leave the factory, ready for each one after it, accepted, handover."""
    line, out = stages(v), []
    for n, s in enumerate(line):
        out.append((f"ready-{s}", s))
        if s == "FAT" or n == len(line) - 1:
            out.append((f"pass-{s}", s))
    return out + [("handover", line[-1])]


def base_stage(v, text, life):
    """FAT, SAT, UAT or SIT for the name that a lifecycle or a company uses."""
    t = " ".join(text.upper().split())
    got = t if t in BASES else {k.upper(): x for k, x in LIFE.get(life, {}).get("map", {}).items()}.get(t) or json.loads(v.setting("names") or "{}").get(t)
    if not got:
        raise Refused(f"{text!r} is no stage of {LIFE.get(life, {}).get('name', life)}. Write STAGE=FAT, SAT, UAT or SIT, such as {text}=SAT")
    return got if got in stages(v) else "SAT"      # SIT is a part of SAT, until somebody makes it a stage of its own


# ---------- reading
def load(v, a, by):
    if a.kind == "results":
        return load_sheet(v, a, by)
    need, may = (x.split() for x in FIELDS[a.kind])
    rows = table(a.file, a.kind, *need) if a.kind != "requirements" else keyed(a.file, need)
    return store(v, a.kind, rows, a.by, by)


def keyed(path, need):
    """Two sets may use the same ID, so requirements are known as SET:ID."""
    with open(path, encoding="utf-8-sig", newline="") as fh:
        rows = json.load(fh) if path.lower().endswith(".json") else list(csv.DictReader(fh))
    rows = rows if isinstance(rows, list) else rows.get("requirements", [])
    rows = [{str(k).strip().lower().replace(" ", "_"): str(x if x is not None else "").strip() for k, x in r.items() if k} for r in rows]
    for r in rows:
        lack = [k for k in need if not r.get(k)]
        if lack:
            raise Refused(f"{path}: {r.get('id') or 'a row'} has no {', '.join(lack)}")
    ids = [(r["set"], r["id"]) for r in rows]
    if not rows or len(set(ids)) != len(ids):
        raise Refused(f"{path}: " + ("an ID is used twice in one set" if rows else "is empty"))
    return rows


def store(v, kind, rows, who, by):
    need, may = (x.split() for x in FIELDS[kind])
    new, have, names = 0, v.all(ONE[kind]), json.loads(v.setting("names") or "{}")
    sets, systems, functions, reqs = v.all("set"), v.all("system"), v.all("function"), v.all("req")
    for r in rows:
        x = {k: r.get(k, "") for k in need + may}
        i = x.get("id", "")
        if kind == "sets":
            if x["kind"].lower() not in SOURCES:
                raise Refused(f"{i}: kind is one of {', '.join(SOURCES)}")
            x["kind"], x["lifecycle"] = x["kind"].lower(), x["lifecycle"].lower() or "own"
            if x["lifecycle"] not in LIFE:
                raise Refused(f"{i}: lifecycle is one of {', '.join(LIFE)}")
        elif kind == "requirements":
            s = sets.get(x["set"])
            if not s:
                raise Refused(f"{i}: there is no requirement set {x['set']}. Load the sets first")
            i = x["id"] = f"{x['set']}:{x['id']}"
            x["kinds"] = [k.lower() for k in split(x["kinds"])] or ["quality"]
            x["class"] = x["class"].lower() or "tested"
            if set(x["kinds"]) - set(KINDS) or x["class"] not in ("tested", "supporting", "by-hand"):
                raise Refused(f"{i}: kinds are safety, quality and security. class is tested, supporting or by-hand")
            asked = []
            for t in split(x["stages"]):
                n, _, b = t.partition("=")
                if b:
                    if b.strip().upper() not in BASES:
                        raise Refused(f"{i}: {t} has to end with FAT, SAT, UAT or SIT")
                    names[n.strip().upper()] = b.strip().upper()
                    v.setting("names", json.dumps(names))
                base_stage(v, n, s["lifecycle"])
                asked.append(n.strip())
            x["stages"], x["checks"], x["systems"], x["same_as"] = asked, split(x["checks"].upper()), split(x["systems"]), [y if ":" in y else f"{x['set']}:{y}" for y in split(x["same_as"])]
            for c in x["checks"]:
                if c not in CHECKS:
                    raise Refused(f"{i}: there is no check {c}")
            for y in x["systems"]:
                if y not in systems:
                    raise Refused(f"{i}: there is no system {y}")
            x.update({k: num(x[k]) for k in ("min", "max")})
        elif kind == "systems":
            x["profile"], x["safety"] = system_type(x["type"], x["like"]), x["safety"].lower()
            x["safety"] = "yes" if SYSTEMS[x["profile"]]["safety"] or yes(x["safety"]) else "no" if x["safety"] in ("no", "n") else "?"
        elif kind == "functions":
            if x["system"] not in systems:
                raise Refused(f"{i}: there is no system {x['system']}")
            x["required"], x["depends"], x["safety"] = split(x["required"]), split(x["depends"]), "yes" if yes(x["safety"]) else "no"
        elif kind == "cases":
            if "/" in i:
                raise Refused(f"{i}: an ID with / belongs to the tool")
            x["function"] = x["function"] if x["function"] in functions else "" if not x["function"] else bad(i, "function", x["function"])
            x["system"] = x["system"] or functions.get(x["function"], {}).get("system", "")
            if x["system"] not in systems:
                raise Refused(f"{i}: to which system does it belong?")
            x["requirements"] = [full(reqs, q, i) for q in split(x["requirements"])] or functions.get(x["function"], {}).get("required", [])
            x["stages"] = list(dict.fromkeys(base_stage(v, t, "own") for t in split(x["stages"])))
            x["chain"], x["hold"], x["check"] = yes(x["chain"]) or functions.get(x["function"], {}).get("safety") == "yes", yes(x["hold"]), x["check"].upper()
            if x["check"] and x["check"] not in CHECKS:
                raise Refused(f"{i}: there is no check {x['check']}")
            x.update({k: num(x[k]) for k in ("min", "max")})
            x["wants"] = {q: digest(reqs[q]) for q in x["requirements"]}
        elif kind == "parts":
            if x["system"] not in systems:
                raise Refused(f"{i}: there is no system {x['system']}")
        elif kind == "people":
            x["role"] = x["role"].lower().replace(" ", "-")
            x["stages"] = [t.upper() for t in split(x["stages"])]
            i = f"{x['who']}|{x['role']}"
            if x["until"]:
                day(x["until"])
        elif kind == "leftovers":
            x["kind"] = x["kind"].lower()
            if x["kind"] not in LEFT:
                raise Refused(f"{i}: kind is one of {', '.join(LEFT)}")
        old = have.get(i)
        x = json.loads(json.dumps(x))
        if old and all(old.get(k) == y for k, y in x.items()):
            continue
        if kind == "cases" and ran(v, i):
            x["late"] = True
        v.put(ONE[kind], i, x, who, by, f"{ONE[kind]} loaded")
        have[i] = x
        sets, systems, functions, reqs = (have if kind == k else y for k, y in (("sets", sets), ("systems", systems), ("functions", functions), ("requirements", reqs)))
        new += 1
    if new and kind in ("sets", "requirements", "systems", "functions", "cases"):
        v.setting("approvals", "{}")
    return new, len(rows)


def bad(i, what, x):
    raise Refused(f"{i}: there is no {what} {x}")


def full(reqs, q, i):
    if q in reqs:
        return q
    hit = [k for k in reqs if k.split(":", 1)[1] == q]
    if len(hit) != 1:
        raise Refused(f"{i}: requirement {q} " + ("is in several sets. Write SET:ID" if hit else "is not loaded"))
    return hit[0]


def ran(v, case):
    return any(k.split("|", 1)[1] == case for k in v.all("run"))


def start(v, a, by):
    s = READY.get(a.set) or bad("start", "ready set", a.set)
    store(v, "sets", [{"id": a.set, "name": s["name"], "kind": s["kind"], "edition": s["edition"], "lifecycle": s["lifecycle"]}], a.by, by)
    n = store(v, "requirements", [{"id": r["id"], "set": a.set, "name": r["name"], "kinds": ";".join(r["kinds"]), "class": r["class"], "stages": ";".join(r["stages"]), "checks": ";".join(r["checks"])} for r in s["requirements"]], a.by, by)
    return n[0], s["about"]


# ---------- everything together
class World:
    def __init__(self, v):
        self.v, g = v, v.all
        self.sets, self.reqs, self.systems, self.functions = g("set"), g("req"), g("system"), g("function")
        self.parts, self.people, self.left, self.runs, self.changes = g("part"), g("person"), g("leftover"), g("run"), g("change")
        self.applies, self.frozen, self.hands, self.reuse = g("applies"), g("frozen"), g("hand"), g("reuse")
        self.opened, self.accepted, self.decisions, self.punches = g("gate"), g("accepted"), g("decision"), g("punch")
        self.line, self.ai_counts = stages(v), v.setting("tester") == "ai"
        self.names = json.loads(v.setting("names") or "{}")
        self.cases = {i: dict(x, standing=False, stages=[s if s in self.line else "SAT" for s in x["stages"]]) for i, x in g("case").items()}
        self.protect = any(x["safety"] == "yes" for x in (*self.systems.values(), *self.functions.values()))
        for s, x in self.systems.items():
            safe = x["safety"] == "yes" or any(f["safety"] == "yes" for f in self.functions.values() if f["system"] == s)
            for c, k in CHECKS.items():
                if k["group"] != "SIF" or safe:
                    self.cases[f"{s}/{c}"] = {"id": f"{s}/{c}", "what": k["works"], "system": s, "function": "", "requirements": [], "stages": [t for t in self.line if t in k["stages"]], "allowed": k["try"], "forbidden": "the forbidden or failure way of the same" if k["both"] else "none", "expected": k["works"], "check": c, "chain": c == "SIF-02", "hold": k["group"] == "SIF", "standing": True, "min": None, "max": None, "unit": "", "measure": "", "partner": "yes" if c == "COM-01" else ""}
            for n, t in enumerate(SYSTEMS[x["profile"]]["events"], 1):
                self.cases[f"{s}/EV-{n}"] = {"id": f"{s}/EV-{n}", "what": t, "system": s, "function": "", "requirements": [], "stages": ["SAT"], "allowed": t, "forbidden": "it is an event that goes wrong", "expected": "It ends in the designed state, with alarm and record", "check": "", "chain": False, "hold": x["safety"] == "yes", "standing": True, "min": None, "max": None, "unit": "", "measure": "", "partner": ""}
        if len(self.systems) > 1:
            self.cases[TOGETHER] = {"id": TOGETHER, "what": "One event hits all systems at once, such as loss of power", "system": "", "function": "", "requirements": [], "stages": ["SIT" if "SIT" in self.line else "SAT"], "allowed": "Power is lost and comes back while everything runs", "forbidden": "it is an event that goes wrong", "expected": "Protections act, each system ends in its designed state, alarms arrive, and all records show one time", "check": "", "chain": False, "hold": True, "standing": True, "min": None, "max": None, "unit": "", "measure": "", "partner": ""}
        self.memo = {}

    def counts(self, s):
        """Does this requirement set count here? yes, no, or ? when nobody said so."""
        return self.applies.get(s, {}).get("answer", "yes" if self.sets[s]["kind"] in ("internal", "user", "contract", "customer", "skill") or self.sets[s]["named_by"] else "?")

    def live(self):
        return {i: r for i, r in self.reqs.items() if self.counts(r["set"]) != "no"}

    def base(self, stage, life):
        return base_stage(self.v, stage, life)

    def req_cases(self, r):
        x = self.reqs[r]
        mates = {r, *x["same_as"], *(i for i, y in self.reqs.items() if r in y["same_as"])}
        out = [c for c, k in self.cases.items() if mates & set(k["requirements"])]
        return out + [f"{s}/{c}" for c in x["checks"] for s in (x["systems"] or self.systems) if f"{s}/{c}" in self.cases]

    def req_stages(self, r):
        x = self.reqs[r]
        return list(dict.fromkeys(self.base(t, self.sets[x["set"]]["lifecycle"]) for t in x["stages"]))

    def limit(self, c):
        """The strictest limit of the case and all its requirements, and whether they differ."""
        k, xs = self.cases[c], []
        for name, y in [(c, k)] + [(r, self.reqs[r]) for r in k["requirements"] if r in self.reqs and self.counts(self.reqs[r]["set"]) != "no"]:
            if y.get("min") is not None or y.get("max") is not None:
                xs.append((name, y.get("min"), y.get("max"), (y.get("unit") or "").strip()))
        if not xs:
            return None
        lo, hi, units = [x[1] for x in xs if x[1] is not None], [x[2] for x in xs if x[2] is not None], {x[3].lower() for x in xs}
        return {"min": max(lo) if lo else None, "max": min(hi) if hi else None, "unit": xs[0][3], "from": xs, "differ": len({(x[1], x[2]) for x in xs}) > 1, "units": len(units) > 1}

    def touched(self, c, stage, n):
        """The last change after this result that belongs to the case, also over what it is built on."""
        k = self.cases[c]
        reach, grow = {c, k["system"], k["function"], k["check"], *(p for p, x in self.parts.items() if x["system"] == k["system"])} - {""}, True
        while grow:
            more = {d for f in reach if f in self.functions for d in self.functions[f]["depends"]} - reach
            reach |= more
            grow = bool(more)
        hit = [i for i, x in self.changes.items() if x["step"] > n and ("all" in x["affects"] or c == TOGETHER or reach & set(x["affects"]))]
        return hit[-1] if hit else ""

    def state(self, c, stage):
        if (c, stage) not in self.memo:
            self.memo[c, stage] = self._state(c, stage)
        return self.memo[c, stage]

    def _state(self, c, stage):
        rs, u = self.runs.get(f"{stage}|{c}", []), self.reuse.get(f"{stage}|{c}")
        if not rs:
            if not u:
                return "not tested", "nobody tested it"
            t = self.touched(c, stage, u["step"])
            old = self.state(c, u["from"])
            return ("changed", f"changed by {t} after it was reused") if t else ("reused", f"result of {u['from']}, {u['reason']}") if old[0] in ("pass", "na") else ("not tested", f"the result of {u['from']} does not count any more")
        r = rs[-1]
        t = self.touched(c, stage, r["step"])
        if r["result"] in ("pass", "na") and t:
            return "changed", f"passed, and {t} changed it afterwards: {self.changes[t]['what']}"
        if r["result"] in ("pass", "na") and r["kind"] == "agent" and not r.get("confirmed") and (not self.ai_counts or r["result"] == "na" or CHECKS.get(self.cases[c]["check"], {}).get("person") or self.cases[c]["hold"]):
            return "prepared", "an AI prepared it, and a person has to confirm it"
        return r["result"], r["observed"]

    def req_state(self, r):
        """(state, why) of one requirement over all stages that it asks for."""
        x, h = self.reqs[r], self.hands.get(r)
        h = h if h and h["wants"] == digest({k: x[k] for k in ("name", "text", "criterion")}) else None
        if x["class"] == "by-hand":
            return ("pass", h["observed"]) if h else ("by hand", "a person looks at it, with: hand")
        cs, want = self.req_cases(r), self.req_stages(r)
        got = [(c, s, *self.state(c, s)) for c in cs for s in self.cases[c]["stages"] if not want or s in want]
        lost = [s for s in want if not any(g[1] == s for g in got)]
        if not got:
            return "no test", "no case belongs to it" if not cs else f"no case is planned for {', '.join(want)}"
        for st in ("fail", "partial", "changed", "not tested", "prepared", "deferred"):
            hit = [g for g in got if g[2] == st]
            if hit:
                return st, "; ".join(f"{s} {c}: {t}" for c, s, _, t in hit[:3]) + (f" and {len(hit) - 3} more" if len(hit) > 3 else "")
        if lost:
            return "no test", f"nothing is planned for {', '.join(lost)}"
        if x["class"] == "supporting" and not h:
            return "by hand", "the tests support it, and a person judges the rest, with: hand"
        return "pass", f"{len(got)} results" + (f", and {h['by']}: {h['observed']}" if h else "")

    def has(self, role, stage=""):
        return [x["who"] for x in self.people.values() if x["role"] == role and (not x["stages"] or not stage or stage in x["stages"]) and (not x["until"] or x["until"] >= today().isoformat())]

    def company(self, who):
        return next((x["company"] for x in self.people.values() if same(x["who"], who) and x["company"]), "")

    def safe_case(self, c):
        k = self.cases.get(c, {})
        return bool(k.get("chain") or CHECKS.get(k.get("check", ""), {}).get("group") == "SIF" or self.systems.get(k.get("system", ""), {}).get("safety") == "yes" or c == TOGETHER and self.protect or any(self.reqs[r].get("safety") and yes(self.reqs[r]["safety"]) for r in k.get("requirements", []) if r in self.reqs))

    def passed(self, stage):
        """Was this stage left behind, by a gate or by work in a later one?"""
        later = self.line[self.line.index(stage) + 1:]
        return any(g in self.opened for g in (f"pass-{stage}", "handover", *(f"ready-{s}" for s in later))) or any(k.split("|")[0] in later for k in self.runs)


# ---------- the plan
def plan_state(w):
    return digest([w.sets, w.reqs, w.systems, w.functions, w.v.all("case"), w.line, w.applies])


def approved(w):
    ok = json.loads(w.v.setting("approvals") or "{}")
    return "owner" in ok and ("functional-safety" in ok or not w.protect)


def missing(w):
    """What has to be answered before the tests start: (stops the approval?, text)."""
    if not w.sets or not w.reqs or not w.systems:
        return [(True, "Load the requirement sets, their requirements and the systems first. Which laws, standards, contracts, customers, insurers and own rules count here?")]
    out = []
    if not any(x["kind"] in ("internal", "user") for x in w.sets.values()):
        out.append((False, "Does the user have own rules for safety, quality or security? They count like all others. Load them as a set of kind internal"))
    for s, x in w.sets.items():
        c = w.counts(s)
        if c == "?":
            out.append((True, f"{s}: does {x['name']} count here? A person says so, with: apply"))
        if c != "no" and not any(r["set"] == s for r in w.reqs.values()):
            out.append((True, f"{s}: it counts here, and has no requirements. Load them, or its owner says that it does not count"))
        if c != "no" and x["kind"] not in ("internal", "user", "skill") and not x["edition"]:
            out.append((True, f"{s}: which edition of {x['name']}?"))
    for i, x in w.systems.items():
        if x["safety"] == "?":
            out.append((True, f"{i}: is a protection in this system? Write yes or no in safety"))
        if not x["built_by"]:
            out.append((True, f"{i}: which company built it? Somebody else has to test or see it"))
    for r, x in w.live().items():
        if x["class"] != "by-hand" and w.req_state(r)[0] == "no test":
            out.append((True, f"{r} {x['name']}: {w.req_state(r)[1]}"))
    for f, x in w.functions.items():
        if not x["required"] and not x["expected"]:
            out.append((False, f"{f}: which requirement or wish does {x['what']} come from?"))
        if not any(k["function"] == f for k in w.cases.values()):
            out.append((True, f"{f}: no case tests {x['what']}"))
        lost = [r for r in x["required"] if r not in w.reqs]
        if lost:
            out.append((True, f"{f}: {', '.join(lost)} is not loaded"))
    for c, k in w.cases.items():
        if k["standing"]:
            continue
        if VAGUE.match(k["expected"]) or words(k["expected"]) < 2:
            out.append((True, f"{c}: the expected result {k['expected']!r} can be read in any way. What exactly is seen?"))
        if not k["forbidden"]:
            out.append((True, f"{c}: what is the forbidden or failure way? If there is none, write none: and why"))
        elif re.match(r"(?i)none\b", k["forbidden"]) and words(k["forbidden"]) < 4:
            out.append((True, f"{c}: why is there no forbidden or failure way? Write none: and the reason"))
        lm = w.limit(c)
        if lm and lm["units"]:
            out.append((True, f"{c}: the limits have different units: " + ", ".join(f"{n} {u or '(none)'}" for n, _, _, u in lm["from"])))
        if lm and lm["min"] is not None and lm["max"] is not None and lm["min"] > lm["max"]:
            out.append((True, f"{c}: no value can meet all its requirements: at least {lm['min']:g}, and at most {lm['max']:g} {lm['unit']}. A person decides"))
    for s in w.line:
        if not w.has("test-lead", s):
            out.append((True, f"{s}: who leads the test and can stop it? Load people with the role test-lead"))
    if not w.has("user"):
        out.append((True, "Who are the users of each shift? Load people with the role user"))
    if w.protect and not w.has("functional-safety"):
        out.append((True, "There is a protection. Who is the functional safety person?"))
    if any("security" in x["kinds"] for x in w.live().values()) and not w.has("security"):
        out.append((False, "Security is tested. Who is the security person?"))
    return out


def approve(v, a):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    w = World(v)
    stop = [t for s, t in missing(w) if s]
    if stop:
        raise Refused("not ready:\n  " + "\n  ".join(stop[:40]) + (f"\n  and {len(stop) - 40} more" if len(stop) > 40 else ""))
    role = "functional-safety" if a.role else "owner"
    if not any(same(a.by, p) for p in w.has(role)):
        raise Refused(f"{a.by} is not on the list of people as {role}")
    ok = json.loads(v.setting("approvals") or "{}")
    ok[role] = {"by": a.by, "on": today().isoformat()}
    v.setting("approvals", json.dumps(ok))
    v.log(a.by, "person", f"plan approved as {role}", "plan", {"state": plan_state(w)})
    return approved(World(v))


# ---------- testing
def result(v, a, by, base=None):
    """One result, from the command line or a line of a sheet."""
    w, stage, c = World(v), a.stage.upper(), a.case
    if not approved(w):
        raise Refused("the plan is not approved yet; see plan")
    if c not in w.cases:
        raise Refused(f"there is no case {c}")
    k = w.cases[c]
    if stage not in w.line or stage not in k["stages"]:
        raise Refused(f"{c} is not planned for {stage}. It belongs to {', '.join(k['stages'])}")
    if f"ready-{stage}" not in w.opened:
        raise Refused(f"the gate ready-{stage} is not open. See: gate ready-{stage}")
    if (a.place or "").lower() in ("running", "production", "live"):
        raise Refused("acceptance is done before production. In an existing plant, use a planned stop with a way back")
    if a.place not in PLACES[stage]:
        raise Refused(f"the place of a {stage} is one of {', '.join(PLACES[stage])}")
    if a.result not in RESULTS:
        raise Refused(f"{c}: the result is one of {', '.join(RESULTS)}")
    past, r = w.runs.get(f"{stage}|{c}", []), a.result
    if k["hold"] and r in ("pass", "na") and not a.witness:
        raise Refused(f"{c} is a hold point: somebody has to see it. Name the --witness")
    if a.witness and same(a.witness, getattr(a, "tested_by", None) or a.by):
        raise Refused("a tester is no witness of the own test")
    observed, lm, value = fault(a.observed), w.limit(c), num(getattr(a, "value", None))
    if r == "pass":
        if VAGUE.match(observed):
            raise Refused("say what was seen, and not only that it works")
        if not re.match(r"(?i)none\b", k["forbidden"]) and words(a.refused or "") < 3:
            raise Refused(f"{c}: only the good way was tried. What happened in the forbidden or failure way? Write it into --refused")
        if lm and value is None:
            raise Refused(f"{c} has a limit. Give the measured --value")
        if lm and (lm["min"] is not None and value < lm["min"] or lm["max"] is not None and value > lm["max"]):
            raise Refused(f"{c}: {value:g} {lm['unit']} is outside of the strictest limit, {show(lm)}. That is a fail")
        if a.signals not in ("real", "simulated"):
            raise Refused("were the signals real or simulated? Give --signals")
        if past and past[-1]["result"] in ("fail", "partial") and words(a.fixed or "") < 3:
            raise Refused(f"{c} failed before. What was changed? Write it into --fixed")
    if r == "deferred" and (not a.owner or not a.until or day(a.until) <= today()):
        raise Refused("deferred needs an --owner and a date in the future, --until")
    if stage == "UAT" and r in ("pass", "partial", "fail") and by == "agent":
        raise Refused("a user acceptance test is done by users. Load what they did with their name as tested_by, and a person hands it in")
    when = getattr(a, "on", None) or today().isoformat()
    if day(when) > today():
        raise Refused(f"{when} is in the future")
    x = {"result": r, "observed": observed, "refused": a.refused or "", "value": value, "signals": a.signals or "", "place": a.place, "where": fault(a.where or "", 1), "file": proof(a.evidence, base), "who": getattr(a, "tested_by", None) or a.by, "entered": a.by, "kind": by, "witness": a.witness or "", "partner": a.partner or "", "side": a.side or "", "fixed": a.fixed or "",
         "owner": a.owner or "", "until": a.until or "", "on": when, "at": now(), "version": w.frozen.get(stage, {}).get("version", ""), "step": v.step() + 1}
    v.put("run", f"{stage}|{c}", past + [x], x["who"], by, f"tested: {r}")
    if r in ("fail", "partial"):
        punch(v, World(v), stage, c, x, a.by, by)


def show(lm):
    return " and ".join(t for t in (f"at least {lm['min']:g}" if lm["min"] is not None else "", f"at most {lm['max']:g}" if lm["max"] is not None else "") if t) + (f" {lm['unit']}" if lm["unit"] else "")


def load_sheet(v, a, by):
    with open(a.file, encoding="utf-8-sig", newline="") as fh:
        rows = [{str(k).strip().lower().replace(" ", "_"): (x or "").strip() for k, x in r.items() if k} for r in csv.DictReader(fh)]
    done, base = 0, os.path.dirname(os.path.abspath(a.file))
    with v.db:
        for n, r in enumerate(rows, 2):
            if not r.get("result"):
                continue
            g = lambda k: r.get(k) or None
            who = g("tested_by") or a.by
            try:
                result(v, argparse.Namespace(stage=r.get("stage", ""), case=r.get("case", ""), result=r["result"].lower(), observed=r.get("observed", ""), refused=g("refused"), value=g("value"), signals=(g("signals") or "").lower(), place=(g("place") or "").lower(), where=g("where"), evidence=g("evidence"), witness=g("witness"), partner=g("partner"), side=g("side"), fixed=g("fixed"), owner=g("owner"), until=g("until"), on=g("on"), by=a.by, tested_by=who), by, base)
            except Refused as e:
                raise Refused(f"line {n}, after {done} results: {e}") from None
            done += 1
    return done, len(rows)


def punch(v, w, stage, c, x, who, by):
    """A failed check is on the punch list the same moment. The class is a proposal until a person says it."""
    open_ = [i for i, p in w.punches.items() if p["case"] == c]
    if open_:
        p = w.punches[open_[0]]
        v.put("punch", open_[0], dict(p, step=v.step() + 1, seen=p["seen"] + [{"stage": stage, "on": x["on"], "what": x["observed"]}]), who, by, "seen again")
        return
    i = f"P-{len(w.punches) + 1:03}"
    cl = "A" if w.safe_case(c) else "B" if w.cases[c]["requirements"] or x["result"] == "fail" else "C"
    v.put("punch", i, {"case": c, "stage": stage, "what": x["observed"], "proposed": cl, "class": cl, "owner": "", "until": "", "by_person": False, "seen": [{"stage": stage, "on": x["on"], "what": x["observed"]}], "step": v.step() + 1}, who, by, f"punch list, class {cl} proposed")


def open_points(w):
    """A point is closed only by a passed test after it, at the stage where it was seen or a later one."""
    out = {}
    for i, p in w.punches.items():
        done = False
        for s in w.line[w.line.index(p["seen"][-1]["stage"]):] if p["seen"][-1]["stage"] in w.line else []:
            rs = w.runs.get(f"{s}|{p['case']}", [])
            done |= bool(rs) and rs[-1]["step"] > p["step"] and w.state(p["case"], s)[0] in ("pass", "na")
        if not done:
            out[i] = p
    return out


def set_punch(v, a):
    p = v.get("punch", a.id) or bad("punch", "point", a.id)
    new = dict(p)
    if a.cls:
        fault(a.reason or "", 4)
        order = "ABC"
        if order.index(a.cls) > order.index(p["proposed"]) and p["proposed"] == "A" and not any(same(a.by, x) for x in World(v).has("functional-safety")):
            raise Refused("only the functional safety person can lower a class A point")
        new.update({"class": a.cls, "by_person": True, "reason": a.reason, "classed_by": a.by})
    if a.owner:
        new["owner"] = a.owner
    if a.until:
        if day(a.until) <= today():
            raise Refused("the date has to be in the future")
        new["until"] = a.until
    if new == p:
        raise Refused("nothing to change: give --class with --reason, --owner or --until")
    v.put("punch", a.id, new, a.by, "person", f"punch list, class {new['class']}")


def confirm(v, a):
    n, stage = 0, a.stage.upper()
    for c in a.cases:
        rs = v.get("run", f"{stage}|{c}") or []
        if not rs or rs[-1]["kind"] != "agent" or rs[-1].get("confirmed"):
            raise Refused(f"{stage} {c}: nothing of an AI waits here")
        rs[-1]["confirmed"] = {"by": a.by, "on": today().isoformat()}
        v.put("run", f"{stage}|{c}", rs, a.by, "person", "confirmed")
        n += 1
    return n


def freeze(v, a, by):
    w, s = World(v), a.stage if a.stage == "handover" else a.stage.upper()
    if s != "handover" and s not in w.line:
        raise Refused(f"no stage {a.stage}")
    e = proof(a.evidence)
    line = [*w.line, "handover"]
    before = next((w.frozen[t] for t in reversed(line[:line.index(s) + 1]) if t in w.frozen), None)
    if before and (before["version"] != a.version or before["file"]["sha256"] != e["sha256"]) and not any(x["step"] > before["step"] for x in w.changes.values()):
        raise Refused(f"this is not the version that was tested ({before['version']}). What changed? Record it with: change")
    v.put("frozen", s, {"version": a.version, "file": e, "by": a.by, "on": today().isoformat(), "step": v.step() + 1}, a.by, by, f"version {a.version} frozen")


def change(v, a, by):
    w, ids = World(v), split(a.affects)
    known = {*w.cases, *w.systems, *w.functions, *w.parts, *CHECKS, "all"}
    lost = [i for i in ids if i not in known]
    if lost or not ids:
        raise Refused(f"what does it affect? {', '.join(lost)} is not known. Name cases, systems, functions, parts, checks or all")
    if v.get("change", a.id):
        raise Refused(f"{a.id} is used")
    v.put("change", a.id, {"what": fault(a.what), "affects": ids, "stage": a.stage_, "in_source": a.in_source == "yes", "by": a.by, "on": today().isoformat(), "after_handover": "handover" in w.opened, "step": v.step() + 1}, a.by, by, "changed")
    w2 = World(v)
    return sorted({c for k in w2.runs for s, c in [k.split("|", 1)] if c in w2.cases and w2.state(c, s)[0] == "changed"} | {k.split("|", 1)[1] for k in w2.reuse if w2.state(k.split("|", 1)[1], k.split("|", 1)[0])[0] == "changed"})


def reuse(v, a):
    w, c, f, t = World(v), a.case, a.from_.upper(), a.to.upper()
    if c not in w.cases or t not in w.cases[c]["stages"] or f not in w.line or t not in w.line or w.line.index(f) >= w.line.index(t):
        raise Refused(f"{c} cannot be taken from {f} to {t}")
    if w.state(c, f)[0] != "pass":
        raise Refused(f"{c} has no pass in {f} that still counts: {w.state(c, f)[1]}")
    if w.cases[c]["chain"]:
        raise Refused(f"{c} is a complete protection. It is tested again where it is installed")
    if t == "UAT":
        raise Refused("a result of others does not replace the users")
    v.put("reuse", f"{t}|{c}", {"from": f, "reason": fault(a.reason, 5), "file": proof(a.evidence), "by": a.by, "on": today().isoformat(), "step": v.step() + 1}, a.by, "person", f"result of {f} reused")


def by_hand(v, a):
    w = World(v)
    r = full(w.reqs, a.requirement, "hand")
    x = w.reqs[r]
    if x["class"] == "tested":
        raise Refused(f"{r} can be tested. Looking at paper does not replace that")
    v.put("hand", r, {"observed": fault(a.observed, 4), "file": proof(a.evidence), "by": a.by, "on": today().isoformat(), "wants": digest({k: x[k] for k in ("name", "text", "criterion")})}, a.by, "person", "looked at by hand")


# ---------- what does not fit
def findings(w):
    if "findings" in w.memo:
        return w.memo["findings"]
    out, T = [], today().isoformat()

    def f(rule, about, text, level, fix="", reqs=()):
        out.append({"rule": rule, "about": about, "text": text, "level": level, "always": rule in ALWAYS, "fix": fix, "requirements": list(reqs), "decision": decided(w, about, rule)})
    lv = lambda c: "critical" if w.safe_case(c) else "high"
    live, ok = w.live(), approved(w)
    ends = {s for s in w.line if w.passed(s)}
    of = lambda c: w.cases[c]["requirements"] + [r for r, x in live.items() if w.cases[c]["check"] in x["checks"] and w.cases[c]["standing"]][:3]
    # the requirement sets
    for s, x in w.sets.items():
        c, own = w.counts(s), [r for r in w.reqs if w.reqs[r]["set"] == s]
        if c != "no" and not own:
            f("SCOPE", s, f"{x['name']} counts here, and none of its requirements is in the plan", "high", "Load them. Or its owner says in writing that it does not count, with: apply")
        elif c == "?" and (w.runs or ok):
            f("SCOPE", s, f"nobody said whether {x['name']} counts here", "high", "Ask, and record it with: apply")
        if c != "no" and x["contract_edition"] and x["contract_edition"].strip().lower() != x["edition"].strip().lower():
            f("EDITION", s, f"the plan uses {x['edition'] or 'no edition'}, and the contract names {x['contract_edition']}", "high", "Use the one of the contract, or agree on the other one in writing")
        if s in w.accepted and c != "no" and any(w.req_state(r)[0] != "pass" for r in own):
            f("NOTEST", s, f"{w.accepted[s]['by']} accepted it, and {sum(w.req_state(r)[0] != 'pass' for r in own)} of its requirements are not shown any more", "high", "Test them, and let it be accepted again", [r for r in own if w.req_state(r)[0] != "pass"][:5])
    for r, x in live.items():
        st, why = w.req_state(r)
        want = w.req_stages(r) or [s for s in w.line if any(s in w.cases[c]["stages"] for c in w.req_cases(r))]
        if st in ("no test", "not tested", "by hand") and want and all(s in ends for s in want) or st == "no test" and ok or "handover" in w.opened and st in ("no test", "not tested", "by hand", "prepared"):
            f("NOTEST", r, f"{x['name']}: {why}", "critical" if yes(x["safety"]) else "high", "Test it. Or whoever owns the requirement takes it out in writing", [r])
    for x in w.functions.values():
        if x["differs"]:
            f("DIFFER", x["id"], f"required, expected and designed do not agree: {x['differs']}", "critical" if x["safety"] == "yes" else "high", "A person decides which one counts, and corrects the other", x["required"])
    for c, k in w.cases.items():
        lm = w.limit(c)
        if lm and lm["differ"] and not lm["units"]:
            f("DIFFER", c, "different limits: " + ", ".join(f"{n} {show({'min': a, 'max': b, 'unit': u})}" for n, a, b, u in lm["from"]) + f". Tested with the strictest: {show(lm)}", "medium", "A person confirms the limit, and tells whoever wrote the other one", k["requirements"])
        gone = [r for r, d in k.get("wants", {}).items() if r in w.reqs and digest(w.reqs[r]) != d]
        if gone:
            f("STALE", c, f"{', '.join(gone)} changed, and the case did not", "high", "Look at the case, correct it, and load it again", gone)
        if k.get("late"):
            f("LATEPLAN", c, "the case was changed after somebody had tested it", "medium", "Compare it with the requirement, and test again", k["requirements"])
        if not k["standing"] and VAGUE.match(k["expected"]):
            f("VAGUE", c, f"the expected result {k['expected']!r} can be read in any way", "medium", "Say exactly what is seen, with number and limit", k["requirements"])
        if not k["standing"] and re.match(r"(?i)none\b", k["forbidden"]) and k["chain"]:
            f("ONEWAY", c, "a protection is tested only in the good way", "high", "Try the failure of each part", k["requirements"])
        # results
        runs = {s: w.runs.get(f"{s}|{c}", []) for s in k["stages"]}
        for s, rs in runs.items():
            st, why = w.state(c, s)
            if st == "changed":
                f("CHANGED", c, f"{s}: {why}", lv(c), "Test it again, with what is built on it", of(c))
            if not rs:
                continue
            r = rs[-1]
            if sum(y["result"] in ("fail", "partial") for y in rs) >= 3:
                f("REPEAT", c, f"{s}: failed {sum(y['result'] in ('fail', 'partial') for y in rs)} times", "high", "Look for the cause before the next try", of(c))
            if r["result"] == "na" and any(y["result"] in ("fail", "partial") for y in rs):
                f("EXPLAINED", c, f"{s}: it failed, and now it does not apply: {r['observed']}", "critical" if w.safe_case(c) else "high", "Test it, or whoever owns the requirement takes it out in writing", of(c))
            if r["side"]:
                f("SIDE", c, f"{s}: the test itself disturbed something: {r['side']}", "critical" if w.safe_case(c) else "high", "Bring it back, tell the shift, and change the steps", of(c))
            if r["result"] == "deferred" and r["until"] < T:
                f("OVERDUE", c, f"{s}: deferred until {r['until']}, owner {r['owner']}", lv(c), "Test it, or agree on a new date", of(c))
            if r["result"] == "pass":
                built = w.functions.get(k["function"], {}).get("built_by") or w.systems.get(k["system"], {}).get("built_by", "")
                seen = [p for p in (r["who"], r["witness"]) if p]
                mine = built and all(same(w.company(p) or p, built) for p in seen)
                if mine:
                    f("SELF", c, f"{s}: only {', '.join(seen)} of {built} tested or saw it, and {built} built it", "critical" if w.safe_case(c) else "medium", "Somebody of another company tests it, or sees it", of(c))
                if s == "UAT" and not any(same(p, u) for p in seen for u in w.has("user")):
                    f("NOUSER", c, f"tested by {', '.join(seen)}, and none of them is a user", "high", "A user does it, and the project team only watches", of(c))
                if k["partner"] and not r["partner"]:
                    f("PARTNER", c, f"{s}: tested from one side only", "medium", "Both sides test together. Name the other one as partner", of(c))
        if k["chain"] and "SAT" in ends and not any(r["result"] == "pass" and r["signals"] == "real" and r["place"] in ("installed", "planned-stop") for rs in runs.values() for r in rs[-1:]):
            f("CHAIN", c, "no test with the real sensor and the real final element, where it is installed", "critical", "Test the complete chain, and measure the time", of(c))
    # left behind
    for i, x in w.left.items():
        if not x["removed"] and (w.passed(w.line[-1]) or "handover" in w.opened or f"pass-{w.line[-1]}" in w.opened or x["kind"] in ("force", "bypass", "jumper") and x.get("stage") in ends):
            f("LEFT", i, f"{x['kind']} at {x['where']} is still there" + (f": {x['what']}" if x["what"] else ""), "critical" if x["kind"] in ("force", "bypass", "jumper", "simulation") else "high", "Take it away, and let somebody else look")
    # punch list
    for i, p in open_points(w).items():
        k = p["seen"][-1]["stage"]
        if p["class"] == "A" and k in w.line and any(x["step"] > p["step"] for g, x in w.opened.items()) or p["class"] == "A" and any(r["step"] > p["step"] for q, rs in w.runs.items() if k in w.line and w.line.index(q.split("|")[0]) > w.line.index(k) for r in rs):
            f("OPENGATE", i, f"{p['case']}: {p['what']} is open, and work went on after it", "critical", "Stop, correct it, and test it again", w.cases.get(p["case"], {}).get("requirements", []))
        if p["until"] and p["until"] < T:
            f("OVERDUE", i, f"due {p['until']}, owner {p['owner'] or 'nobody'}: {p['what']}", "high" if p["class"] != "C" else "medium", "Correct it, or agree on a new date")
        if "ABC".index(p["class"]) > "ABC".index(p["proposed"]):
            f("CLASS", i, f"class {p['proposed']} was lowered to {p['class']} by {p.get('classed_by', '')}: {p.get('reason', '')}", "medium", "Somebody else looks at the reason")
        cn = p.get("condition")
        if cn and cn["until"] < T:
            f("CONDITION", i, f"accepted until {cn['until']} with the limit: {cn['limit']}. It is still open", "high", "Close it, or stop the use that it limits")
        wr = w.v.setting("warranty")
        if wr and (p["until"] or "9999") > wr:
            f("WARRANTY", i, f"the warranty ends on {wr}, before this point is due", "medium", "Correct it earlier, or extend the warranty for it")
    # stages
    first_runs = {s: [r for k, rs in w.runs.items() if k.startswith(s + "|") for r in rs] for s in w.line}
    for s in w.line:
        d = w.v.setting(f"date {s}")
        if d and f"ready-{s}" not in w.opened and (day(d) - today()).days <= 3 and gate_open(w, f"ready-{s}"):
            f("EARLY", s, f"planned for {d}, and {len(gate_open(w, f'ready-{s}'))} things are missing", "high", "Move the date. A test that is not ready costs more than a week")
        if not first_runs[s]:
            continue
        if not w.has("test-lead", s):
            f("NOSTOP", s, "nobody is named who can stop the test", "high", "Name a test lead")
        for role in (["functional-safety"] if w.protect and s != "FAT" else []) + (["user"] if s == "UAT" else []) + (["security"] if any("security" in x["kinds"] for x in live.values()) else []):
            if not w.has(role, s):
                f("ABSENT", s, f"no {role.replace('-', ' ')} person takes part", "medium", "Invite one")
        if any(r["signals"] == "simulated" for r in first_runs[s]) and not w.v.setting(f"differs {s}"):
            f("PLACE", s, "signals were simulated, and nobody wrote down what is different from the plant", "medium", "Record it with: place. Each difference is tested on site")
        same_ = {}
        for r in first_runs[s]:
            same_.setdefault((r["who"], r["at"][:16]), []).append(r)
        for (who, at), rs in same_.items():
            if len(rs) >= 10 and len({r["observed"] for r in rs}) <= max(1, len(rs) // 5):
                f("SAMETIME", s, f"{len(rs)} results of {who} have one time, {at}, and nearly the same words", "medium", "Look at some of them with the tester")
    if TOGETHER in w.cases and w.cases[TOGETHER]["stages"][0] in ends and w.state(TOGETHER, w.cases[TOGETHER]["stages"][0])[0] not in GOOD:
        f("TOGETHER", TOGETHER, "each system was accepted alone, and nobody tested the event that hits all of them", "critical" if w.protect else "high", "Plan it as one test, with all teams")
    if json.loads(w.v.setting("stages") or "{}").get("dropped"):
        f("DROPPED", "SIT", "the integration test was a stage of its own, and was taken out after the plan was approved", "high", "Is the date the reason? The event that hits all systems still has to be tested")
    for i, x in w.changes.items():
        if not x["in_source"]:
            f("BACKPORT", i, f"{x['what']}: changed on site, and not in the released source. The next update takes it back", "high", "Bring it into the released version")
        if x["after_handover"] and any(r["rule"] == "CHANGED" for r in out):
            f("AFTER", i, f"{x['what']}: changed after the handover, and not tested like before it", "high", "Test it with the cases that it affects")
    for i, x in w.parts.items():
        if x["ordered"] and x["delivered"] and x["ordered"].lower() != x["delivered"].lower():
            f("PART", i, f"{x['what']}: {x['ordered']} was ordered, and {x['delivered']} is there", "high", "Agree on it, or change it")
        if x["spare"] and x["delivered"] and x["spare"].lower() != x["delivered"].lower():
            f("SPARE", i, f"{x['what']}: {x['delivered']} was tested, and the spare has {x['spare']}", "medium", "Bring the spare to the tested version, or test the exchange")
    st = w.v.setting("started")
    if st and ("handover" not in w.opened or w.opened["handover"]["on"] > st):
        f("INUSE", "plant", f"it is in use since {st}, and was not handed over", "critical" if w.protect else "high", "Finish the acceptance. Use is no acceptance")
    if "handover" in w.opened and not any(w.state(c, s)[0] in GOOD for c, k in w.cases.items() if k["check"] == "CAP-05" for s in k["stages"]):
        f("BASELINE", "plant", "normal traffic, load and alarms were not recorded", "medium", "Record them now, while everything is as accepted")
    uniq = {}
    for x in out:
        uniq.setdefault((x["rule"], x["about"], x["text"]), x)
    lvl = ("critical", "high", "medium", "low")
    w.memo["findings"] = sorted(uniq.values(), key=lambda x: (not x["always"], lvl.index(x["level"])))
    return w.memo["findings"]


def about_state(w, about):
    c = w.cases.get(about, {})
    return digest([w.reqs.get(about), w.functions.get(about), w.left.get(about), w.punches.get(about, {}).get("class"), [w.runs.get(f"{s}|{about}") for s in c.get("stages", [])], [w.changes[t] for s in c.get("stages", []) for t in [w.touched(about, s, 0)] if t]])


def decided(w, about, rule):
    d = w.decisions.get(f"{about}|{rule}")
    return d if d and d["until"] >= today().isoformat() and d["state"] == about_state(w, about) else None


def decider(w, x):
    need = ALWAYS[x["rule"]][1] if x["rule"] in ALWAYS else "owner"
    return "functional-safety" if need and (x["level"] == "critical" or w.safe_case(x["about"])) else need


def decide(v, a):
    w = World(v)
    hit = [x for x in findings(w) if x["about"] == a.about and x["rule"] == a.rule.upper()]
    if not hit:
        raise Refused(f"{a.about} has no finding {a.rule}")
    need = decider(w, hit[0])
    if not need:
        raise Refused(f"nobody can decide {a.rule.upper()} away. {hit[0]['fix']}")
    if a.role != need or not any(same(a.by, p) for p in w.has(need)):
        raise Refused(f"the {need.replace('-', ' ')} person decides this: --role {need}, with a name from the list of people")
    until = day(a.until)
    if not today() < until <= today() + dt.timedelta(days=400):
        raise Refused("a decision ends within 13 months")
    v.put("decision", f"{a.about}|{a.rule.upper()}", {"by": a.by, "role": a.role, "on": today().isoformat(), "until": until.isoformat(), "reason": fault(a.reason, 5), "file": proof(a.evidence), "state": about_state(w, a.about)}, a.by, "person", f"decided: {a.rule.upper()} until {until}")


# ---------- gates
def gate_open(w, name):
    """What still stops this gate."""
    out, ops, T = [], open_points(w), today().isoformat()
    line = [g for g, _ in gates(w.v)]
    if name not in line:
        raise Refused(f"the gates are {', '.join(line)}")
    stage = dict(gates(w.v))[name]
    if not approved(w):
        out.append("the plan is not approved")
    before = line[:line.index(name)]
    out += [f"the gate {g} is not open" for g in before[-1:] if g not in w.opened]
    if name.startswith("ready-") and stage not in w.frozen:
        out.append(f"no version is frozen for {stage}")
    done = [stage] if name.startswith("pass-") else w.line if name == "handover" else w.line[:w.line.index(stage)]
    for s in done:
        cs = [c for c, k in w.cases.items() if s in k["stages"]]
        n = {}
        for c in cs:
            st = w.state(c, s)[0]
            if st in ("not tested", "changed", "prepared") or st == "deferred" and name == "handover":
                n.setdefault(st, []).append(c)
        out += [f"{s}: {len(x)} {st}: {', '.join(x[:4])}{' ...' if len(x) > 4 else ''}" for st, x in n.items()]
    for r, x in w.live().items():
        want = w.req_stages(r) or [w.line[-1]]
        if w.req_state(r)[0] == "by hand" and all(s in done for s in want):
            out.append(f"{r} {x['name']}: {w.req_state(r)[1]}")
    if not name.startswith("ready-") or before:
        for i, p in ops.items():
            if p["class"] == "A" and not decided(w, i, "OPENGATE"):
                out.append(f"{i}, class A: {p['case']}, {p['what']}")
            elif not p["owner"] or not p["until"]:
                out.append(f"{i}: no owner or date")
            elif p["class"] == "B" and name == "handover" and not (p.get("condition") and p["condition"]["until"] >= T):
                out.append(f"{i}, class B: close it, or the owner accepts it with a limit, with: condition")
        out += [f"{x['about']} {x['rule']}: {x['text']}" for x in findings(w) if x["always"] and not x["decision"] and x["rule"] != "OPENGATE"]
    if name == "handover":
        out += [f"{i}: {x['kind']} at {x['where']} is still there" for i, x in w.left.items() if not x["removed"] and not decided(w, i, "LEFT")]
        for r in w.live():
            st, why = w.req_state(r)
            if st != "pass" and not (st in ("fail", "partial") and all(p.get("condition") or p["class"] == "C" for p in ops.values() if p["case"] in w.req_cases(r))):
                out.append(f"{r}: {st}, {why}")
        out += [f"{s}: {accepts(w, s)} has not accepted it yet, with: accept" for s in w.sets if w.counts(s) != "no" and accepts(w, s) and s not in w.accepted]
        a, b = w.frozen.get("handover"), next((w.frozen[s] for s in reversed(w.line) if s in w.frozen), None)
        if not a:
            out.append("no fingerprint of what runs now, with: freeze handover")
        elif b and (a["version"], a["file"]["sha256"]) != (b["version"], b["file"]["sha256"]):
            out.append(f"{a['version']} runs, and {b['version']} was accepted. They are not the same")
    return list(dict.fromkeys(out))


def accepts(w, s):
    return w.sets[s]["accept_role"] or w.sets[s]["accepted_by"] or LIFE[w.sets[s]["lifecycle"]]["accepts"]


def open_gate(v, a):
    w = World(v)
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    stop = gate_open(w, a.name)
    if stop:
        raise Refused(f"{a.name} stays closed:\n  " + "\n  ".join(stop[:30]) + (f"\n  and {len(stop) - 30} more" if len(stop) > 30 else ""))
    need = {"owner"} | ({"functional-safety"} if w.protect and a.name != "ready-FAT" else set()) | ({"user"} if a.name == "pass-UAT" else set())
    role = a.role or "owner"
    if role not in need or not any(same(a.by, p) for p in w.has(role)):
        raise Refused(f"{a.name} needs {', '.join(sorted(need))}. {a.by} is not on the list of people as {role}")
    part = json.loads(v.setting(f"gate {a.name}") or "{}")
    part[role] = {"by": a.by, "on": today().isoformat(), "reason": fault(a.reason or "", 4)}
    v.setting(f"gate {a.name}", json.dumps(part))
    v.log(a.by, "person", f"gate {a.name} signed as {role}", a.name, {"reason": a.reason})
    if need - set(part):
        return sorted(need - set(part))
    v.put("gate", a.name, {"signed": part, "file": proof(a.evidence), "on": today().isoformat(), "step": v.step() + 1}, a.by, "person", "gate opened")
    v.setting(f"gate {a.name}", "{}")
    return []


def accept(v, a):
    w = World(v)
    if a.set not in w.sets or w.counts(a.set) == "no":
        raise Refused(f"{a.set} does not count here")
    rows = [(r, *w.req_state(r)) for r, x in w.reqs.items() if x["set"] == a.set]
    ops = open_points(w)
    bad_ = [f"{r}: {st}, {why}" for r, st, why in rows if st != "pass" and not (st in ("fail", "partial") and all(p.get("condition") for p in ops.values() if p["case"] in w.req_cases(r)))]
    if bad_ or not rows:
        raise Refused(f"{len(bad_)} of {len(rows)} requirements are open:\n  " + "\n  ".join(bad_[:20]))
    need = accepts(w, a.set) or "owner"
    if not same(a.role, need) and a.role.lower().replace("-", " ") not in need.lower():
        raise Refused(f"{a.set} is accepted by: {need}")
    v.put("accepted", a.set, {"by": a.by, "role": a.role, "reason": fault(a.reason, 4), "file": proof(a.evidence), "on": today().isoformat()}, a.by, "person", f"accepted as {a.role}")


# ---------- own conditions
def own_state(w, fs, answers):
    by_rule, out = {}, {}
    for x in fs:
        if not x["decision"]:
            by_rule.setdefault(x["rule"], []).append(x)
    for i, o in OWN.items():
        hit, an = by_rule.get(o["rule"], []) if o["rule"] else [], answers.get(i)
        if i == "ACT-30":
            hit = [x for x in hit if w.left.get(x["about"], {}).get("kind") in ("connection", "account", "device", "port")]
        if hit:
            out[i] = "found", "; ".join(dict.fromkeys(f"{x['about']}: {x['text']}" for x in hit[:3])) + (f" and {len(hit) - 3} more" if len(hit) > 3 else "")
        elif an and an["answer"] == "no":
            out[i] = "found", an["observed"]
        elif an and an["answer"] in ("yes", "na"):
            out[i] = ("answered" if an["kind"] == "person" or an.get("agreed") else "prepared"), an["observed"]
        elif an:
            out[i] = "open", "nobody knows: " + an["observed"]
        elif o["how"] == "records" and w.runs:
            out[i] = "look right", "the records show nothing against it"
        else:
            out[i] = "open", "ask the people who take part"
    return out


def answer(v, a, by):
    if a.id not in OWN:
        raise Refused(f"no condition {a.id}")
    if a.answer == "yes" and not a.evidence:
        raise Refused("yes means that this cannot happen here. It needs evidence")
    v.put("answer", a.id, {"answer": a.answer, "observed": fault(a.observed), "file": proof(a.evidence) if a.evidence else None, "who": a.by, "kind": by, "on": today().isoformat()}, a.by, by, f"answered: {a.answer}")


def agree(v, a):
    for i in a.ids:
        x = v.get("answer", i)
        if not x or x["kind"] != "agent":
            raise Refused(f"{i}: no answer of an AI waits here")
        v.put("answer", i, dict(x, agreed={"by": a.by, "on": today().isoformat()}), a.by, "person", "confirmed")


# ---------- crosswalk
def crosswalk(w, about, reqs=()):
    """[{standard, requirement}]: the requirements of the user first, then what is close to the check."""
    out, k = [], w.cases.get(about) or w.cases.get(w.punches.get(about, {}).get("case", ""), {})
    for r in [*reqs, *k.get("requirements", [])]:
        if r in w.reqs:
            x = w.reqs[r]
            s = w.sets[x["set"]]
            out.append({"standard": f"{s['name']}" + (f", {s['edition']}" if s["edition"] else ""), "requirement": f"{r.split(':', 1)[1]} {x['name']}"})
    if k.get("check"):
        out += [{"standard": n, "requirement": q} for n, qs in GROUPS[CHECKS[k["check"]]["group"]]["crosswalk"].items() for q in qs]
    return list({json.dumps(x, sort_keys=True): x for x in out}.values())


def cross_text(w, about, reqs=()):
    got = {}
    for x in crosswalk(w, about, reqs):
        got.setdefault(x["standard"].replace("|", "/").replace(":", " "), []).append(x["requirement"].replace("|", "/").replace(";", ","))
    return " | ".join(f"{k}: {'; '.join(y)}" for k, y in got.items())


# ---------- files
def write(path, head, rows):
    plain = lambda x: "'" + x if isinstance(x, str) and x[:1] in "=+@\t" and x else x       # a spreadsheet must not run it
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        c = csv.writer(fh)
        c.writerow(head)
        c.writerows([[plain(x) for x in r] for r in rows])


def drafts(w, out):
    """What the person needs to fill in: a sheet for each stage, and a draft for each requirement without a case."""
    exposure.keep_private(out)
    n = {}
    for s in w.line:
        rows = []
        for c, k in w.cases.items():
            if s in k["stages"]:
                lm = w.limit(c)
                rows.append([s, c, k["what"], ";".join(k["requirements"] + [r for r, x in w.live().items() if k["standing"] and k["check"] in x["checks"] and k["system"] in (x["systems"] or w.systems)]), k["allowed"], k["forbidden"], k["expected"], show(lm) if lm else "", "yes" if k["hold"] else ""] + [""] * (len(SHEET) - 9))
        write(os.path.join(out, f"test-sheet-{s}.csv"), SHEET, rows)
        n[f"test-sheet-{s}.csv"] = len(rows)
    lost = [r for r, x in w.live().items() if x["class"] != "by-hand" and w.req_state(r)[0] == "no test"]
    head = [y for x in FIELDS["cases"] for y in x.split()]
    write(os.path.join(out, "cases-to-write.csv"), head, [[{"id": f"C-{r.replace(':', '-')}", "what": w.reqs[r]["name"], "stages": ";".join(w.req_stages(r)) or "FAT;SAT", "requirements": r, "system": ";".join(w.reqs[r]["systems"]), "measure": w.reqs[r]["measure"]}.get(h, "") for h in head] for r in lost])
    n["cases-to-write.csv"] = len(lost)
    with open(os.path.join(out, "questions-for-users.md"), "w", encoding="utf-8") as fh:
        fh.write("# What do you expect?\n\nAsk people of each shift, one by one, before the test. Write down their words. Each answer becomes a requirement of a set of kind `user`, or somebody decides against it.\n\n" + "\n".join(f"- {q}" for q in ("What would surprise you if it were missing?", "What annoyed you at the old one, and what must stay as it was?", "What do you do when it fails at night, and who can you call?", "Which alarm do you have to notice, wherever you are?", "What do you do by hand today that nobody wrote down?", "Which mistake is easy to make here, and what should happen then?", "What do you need to know when the shift changes?")) + "\n")
    return n


def walk(w, path):
    exposure.keep_private(os.path.dirname(os.path.abspath(path)))
    st, page, g, n = own_state(w, findings(w), w.v.all("answer")), ["# Can this happen here?", "", "Ask the people who take part. `yes` means that it cannot happen, and needs evidence. `no` means that it can.", ""], None, 0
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
    """Cases and requirements of other skills become a requirement set, and go through the same steps as all others."""
    out = []
    w = World(v)
    if not w.systems:
        raise Refused("load the systems first")

    def add(sid, name, rows):
        store(v, "sets", [dict({k: "" for k in "edition contract_edition lifecycle named_by accepted_by owner accept_role".split()}, id=sid, name=name, kind="skill", lifecycle="iec-62443" if "62443" in name else "own", named_by="another skill")], a.by, by)
        nr = store(v, "requirements", [dict(r["req"], set=sid) for r in rows], a.by, by)[0]
        nc = store(v, "cases", [r["case"] for r in rows if r.get("case")], a.by, by)[0]
        out.append(f"{sid}: {nr} requirements and {nc} cases are new or changed, from {len(rows)} lines")

    def place(part):
        ids = {**{s: s for s in w.systems}, **{p: x["system"] for p, x in w.parts.items()}, **{f: x["system"] for f, x in w.functions.items()}}
        head = (part.split() or [""])[0]
        if head in ids:
            return ids[head]
        if len(w.systems) == 1:
            return next(iter(w.systems))
        raise Refused(f"to which system does {part!r} belong? Load it as a part or function with its system")
    clean = lambda t: re.sub(r"[^A-Za-z0-9_.-]+", "-", t).strip("-")
    for path in a.cases or []:
        with open(path, encoding="utf-8-sig", newline="") as fh:
            rows = [{str(k).strip().lower().replace(" ", "_"): (x or "").strip() for k, x in r.items() if k} for r in csv.DictReader(fh)]
        if not rows or not {"id", "how", "expected"} <= set(rows[0]):
            raise Refused(f"{path}: this needs the columns id, part or element, must_never_happen, how and expected, as in test-cases-for-fat-and-sat.csv")
        got = []
        for r in rows:
            part, never = r.get("part") or r.get("element") or "", r.get("must_never_happen") or r.get("try_to_make_this_happen") or ""
            i, sec = clean(r["id"]), bool(re.search(r"\b(SR|CR|EDR|HDR|NDR|SAR) \d", r.get("checks", "") + r["id"]))
            safe = "yes" if re.search(r"(?i)injur|death|life|hurt|environment", r.get("consequence", "")) and re.search(r"(?i)safety|trip|protect", part + never) else ""
            q = {"id": i, "name": (never or r["how"])[:200], "kinds": "security" if sec else "safety;quality" if safe else "quality", "stages": "FAT;SAT", "crosswalk": r.get("crosswalk", "") or r.get("checks", ""), "safety": safe}
            got.append({"req": q, "case": {"id": i, "what": f"{part}: {never}"[:300], "system": place(part), "requirements": f"{{set}}:{i}", "stages": "FAT;SAT", "allowed": "Normal work goes on beside the test", "forbidden": r["how"], "expected": r["expected"], "chain": safe}})
        sid = a.set or clean(os.path.basename(os.path.dirname(os.path.abspath(path))) or "cases")
        for g_ in got:
            g_["case"]["requirements"] = g_["case"]["requirements"].format(set=sid)
        add(sid, "ISA/IEC 62443 cases of iec-62443-testing" if all(g_["req"]["kinds"] == "security" for g_ in got) else f"Cases of {sid}", got)
    for path in a.requirements or []:
        rows = table(path, "requirements", "id", "text")
        sid = a.set or clean(os.path.splitext(os.path.basename(path))[0])
        add(sid, f"Requirements from {os.path.basename(path)}", [{"req": {"id": clean(r["id"]), "name": r["text"][:200], "text": r["text"], "kinds": next((k for k in KINDS if k in r.get("kind", "").lower()), "quality"), "class": r.get("class", ""), "stages": r.get("stages", ""), "crosswalk": r.get("crosswalk", ""), "criterion": r.get("criterion", "")}} for r in rows])
    for path in a.sheets or []:
        with open(path, encoding="utf-8-sig") as fh:
            text = fh.read()
        stage, got = (re.match(r"# (FAT|SAT|UAT) test sheet", text) or [None, None])[1], []
        if not stage:
            raise Refused(f"{path}: this is not a sheet of validation, from: validate.py sheets")
        for m in re.finditer(r"^## (\S+): (.+?)\n(.*?)(?=^## |\Z)", text, re.S | re.M):
            f = {k.lower(): x.strip() for k, x in re.findall(r"^- \*\*(.+?):\*\* (.*)$", m[3], re.M)}
            i = clean(m[1])
            sid = a.set or "validation"
            got.append({"req": {"id": i, "name": m[2].strip(), "criterion": f.get("passes when", ""), "kinds": "quality", "stages": stage}, "case": {"id": f"V-{i}", "what": m[2].strip(), "system": next(iter(w.systems)) if len(w.systems) == 1 else place(m[2]), "requirements": f"{sid}:{i}", "stages": stage, "allowed": f.get("steps", ""), "forbidden": f.get("steps", "") if "normal" not in f.get("case", "").lower() else "none: validation has a case of its own for it", "expected": f.get("expected") or f.get("passes when", "")}})
        add(a.set or "validation", "Needs of the users, from validation", got)
    return out


@attribution.traced
def share(v, out):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    exposure.keep_private(out)
    w, n = World(v), {}
    fs, T = [x for x in findings(w) if not x["decision"]], today().isoformat()

    def put(name, head, rows):
        write(os.path.join(out, name), head, rows)
        n[name] = len(rows)
    last = lambda r: next((w.runs[f"{s}|{c}"][-1] for s in reversed(w.line) for c in w.req_cases(r) if w.runs.get(f"{s}|{c}")), {})
    put("requirement-results.csv", ["set", "id", "official_name", "kinds", "class", "stages", "result", "why", "evidence", "tested_by", "witness", "crosswalk"], [[x["set"], r.split(":", 1)[1], x["name"], ";".join(x["kinds"]), x["class"], ";".join(x["stages"]), *w.req_state(r), last(r).get("file", {}).get("file", ""), last(r).get("who", ""), last(r).get("witness", ""), x["crosswalk"]] for r, x in w.live().items()])
    put("results-for-quality-assurance.csv", ["id", "result", "why", "criterion"], [[r.split(":", 1)[1], {"pass": "pass", "fail": "fail", "partial": "fail"}.get(w.req_state(r)[0], "not tested"), w.req_state(r)[1], x["criterion"] or x["name"]] for r, x in w.live().items()])
    done = [(s, c, w.runs[f"{s}|{c}"][-1]) for c, k in w.cases.items() for s in k["stages"] if w.runs.get(f"{s}|{c}")]
    iec = [(s, c, r) for s, c, r in done for q in w.cases[c]["requirements"] if q in w.reqs and w.sets[w.reqs[q]["set"]]["lifecycle"] == "iec-62443" for m in [re.match(r"(.+)-((?:SR|CR|EDR|HDR|NDR|SAR)-\d.*?)-(can|here)$", c)] if m]
    put("results-for-iec-62443.csv", ["subject", "item", "as", "result", "observed", "how", "place", "where", "version", "evidence", "tested_by", "on"], [[m[1], re.sub(r"-RE-", " RE ", m[2]).replace("-", " ", 1), "can" if s == "FAT" else "here", r["result"], r["observed"], "tried", {"FAT": "factory"}.get(s, "before-start" if r["place"] == "installed" else "planned-stop"), r["where"], r["version"], r["file"]["path"], r["who"], r["on"]] for s, c, r in iec for m in [re.match(r"(.+)-((?:SR|CR|EDR|HDR|NDR|SAR)-\d.*?)-(can|here)$", c)]])
    put("results-for-validation.csv", ["id", "stage", "result", "seen", "name", "date", "evidence"], [[c[2:], s, r["result"], r["observed"], r["who"], r["on"], r["file"]["file"]] for s, c, r in done if c.startswith("V-")])
    put("work-for-verification.csv", ["id", "work", "who", "result", "priority", "crosswalk"], [[f"{s}|{c}", f"{w.cases[c]['what']}. {w.cases[c]['allowed']}. {w.cases[c]['forbidden']}", r["who"], r["observed"], "critical" if w.safe_case(c) else "high" if w.cases[c]["requirements"] else "medium", cross_text(w, c)] for s, c, r in done if w.state(c, s)[0] == "pass"])
    put("punch-list.csv", ["id", "class", "case", "what", "stage", "owner", "until", "limit_of_use", "open"], [[i, p["class"], p["case"], p["what"], p["seen"][-1]["stage"], p["owner"], p["until"], p.get("condition", {}).get("limit", ""), "yes" if i in open_points(w) else "no"] for i, p in w.punches.items()])
    put("cases-for-corrective-action.csv", ["id", "kind", "what", "when", "where", "parts", "lens", "severity", "events", "poam", "crosswalk"], [[f"{x['about']}-{x['rule']}-{digest([x['text']])[:6]}".replace("/", "-").replace(":", "-"), "safety-gap" if x["level"] == "critical" else "failed-test", f"{x['about']}: {x['text']}"[:400], T, "test: acceptance", "", "safety;quality" if x["level"] == "critical" else "quality", x["level"], "", "", cross_text(w, x["about"], x["requirements"])] for x in fs if x["level"] in ("critical", "high") and x["rule"] not in ("NOTEST", "EARLY")]
        + [[i, "safety-gap" if p["class"] == "A" else "failed-test", f"{p['case']}: {p['what']}"[:400], p["seen"][-1]["on"], "test: acceptance", "", "safety;quality" if p["class"] == "A" else "quality", "critical" if p["class"] == "A" else "high", "", "", cross_text(w, i)] for i, p in open_points(w).items() if p["class"] != "C"])
    put("cases-for-dynamic-testing.csv", ["id", "part", "what", "watch", "never_in", "crosswalk"], [[c, k["system"], k["allowed"], "cycle time, outputs, alarms and the view of the operator", "a plant that produces", cross_text(w, c)] for c, k in w.cases.items() if k["check"] in ("SEC-08", "CAP-02", "COM-02") and w.state(c, "FAT")[0] == "not tested"])
    put("for-operation.csv", ["what", "about", "text", "owner", "until"], [["condition", i, f"{p['what']}. Limit: {p['condition']['limit']}", p["owner"], p["condition"]["until"]] for i, p in open_points(w).items() if p.get("condition")] + [["baseline", c, r["observed"], "", ""] for s, c, r in done if w.cases[c]["check"] == "CAP-05"] + [["measured", c, f"{r['value']:g} {(w.limit(c) or {}).get('unit', '')}", "", ""] for s, c, r in done if r["value"] is not None] + [["decision", k, d["reason"], d["by"], d["until"]] for k, d in w.decisions.items()])
    return n


def finding(v, w, x):
    f = {"fingerprint": digest([v.setting("project"), "acceptance", x["rule"], x["about"]])[:16], "rule": f"ACC-{x['rule']}", "title": (f"{x['about']}: {x['text']}" + (". Always a finding" if x.get("always") else ""))[:300], "file": x["about"], "line": 0}
    c = cross_text(w, x["about"], x["requirements"])
    return dict(f, crosswalk=c) if c else f


def push(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    w, t, out = World(v), Tracker(a.poam), []
    rows = [(finding(v, w, x), x["level"]) for x in findings(w) if not x["decision"] and x["rule"] != "NOTEST" or x["rule"] == "NOTEST" and w.runs]
    rows += [(finding(v, w, {"rule": "PUNCH", "about": i, "text": f"class {p['class']}, {p['case']}: {p['what']}", "requirements": w.cases.get(p["case"], {}).get("requirements", [])}), {"A": "critical", "B": "high", "C": "low"}[p["class"]]) for i, p in open_points(w).items()]
    for f, lv in rows:
        r = t.seen(f, a.by, by, test_result="confirmed", suggested=lv)
        i = t.item(f["fingerprint"])
        if lv == "critical" and i["safety"] != "yes":
            t.impact(f["fingerprint"], a.by, by, "a protection is touched, or somebody can get hurt", safety="yes")
        out.append(f"{label(i['id'])}: {r}, {f['title'][:180]}")
    return out


GOES = {"CHAIN": ("validation:intended-use", "Does the protection work alone, whatever happens around it?"), "OPENGATE": ("corrective-action:root-cause", "Why did work go on?"), "REPEAT": ("corrective-action:root-cause", "What is the cause behind the failures?"), "SELF": ("verification:independent", "Somebody else repeats it"), "BACKPORT": ("quality-control:change", "Is it in the released version?"), "CHANGED": ("quality-control:change", "What else does the change touch?"), "DIFFER": ("quality-assurance:process", "Which criterion counts?"), "SCOPE": ("quality-assurance:process", "Which requirement sets count?")}


def next_steps(v, folder):
    with open(os.path.join(V.ROOT, "catalog.json"), encoding="utf-8") as fh:
        have = {c: s["name"] for s in json.load(fh)["skills"] for c in s["capabilities"]}
    w, out, seen_ = World(v), [], set()

    def give(about, skill, why):
        if (about, skill) in seen_:
            return
        seen_.add((about, skill))
        out.append(f"{about}  ->  {skill}" + (f" ({have[skill]})" if skill in have else " (no skill yet, a person takes it)") + f": {why}")
        if folder:
            exposure.keep_private(folder)
            path = os.path.join(folder, ".evidence.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"tool": TOOL, "finding": {"fingerprint": digest([v.setting("project"), "next", about, skill])[:16], "rule": "ACC", "title": f"{about}: {why}"[:300], "file": about, "line": 0}}, fh)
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
    for i, p in open_points(w).items():
        if p["class"] != "C":
            give(i, "corrective-action:root-cause", "Why, and where else? (punch list)")
    if any(w.sets[r["set"]]["lifecycle"] == "iec-62443" for r in w.live().values()):
        give("ISA/IEC 62443", "requirement-testing:iec-62443", "Results of FAT are SL-C, and those of SAT are SL-A")
    for s, x in w.systems.items():
        if x["profile"] in ("PLC", "SIS", "BURNER", "DCS", "PCS"):
            give(s, "engineering-check:plc-logic", "Which never list belongs to this logic?")
        if any(w.state(c, "FAT")[0] == "not tested" for c in (f"{s}/SEC-08", f"{s}/CAP-02") if c in w.cases):
            give(s, "dynamic-testing:input-output", "Load and wrong input, on a bench")
    if any(w.state(c, s)[0] == "pass" for c, k in w.cases.items() for s in k["stages"]):
        give("passed checks", "verification:independent", "Somebody else repeats a part of them")
    if "handover" in w.opened:
        give("handover", "operational-test:evaluation", "Does it stay like this, with all shifts, seasons and loads?")
    return out


# ---------- what is open, and the report
def todo(w):
    if not approved(w):
        m = missing(w)
        return [("person" if s else "ask", t) for s, t in m] + ([] if any(s for s, _ in m) else [("person", "approve the plan" + (", also with --role functional-safety" if w.protect else ""))])
    out = [("always" if x["always"] else "found", f"{x['about']} {x['rule']}: {x['text']}") for x in findings(w) if not x["decision"]]
    g = next((g for g, _ in gates(w.v) if g not in w.opened), None)
    if g:
        m = gate_open(w, g)
        out += [("gate", f"{g}: {t}") for t in m if not any(t.startswith(f"{x['about']} {x['rule']}") for x in findings(w))] or [("person", f"open the gate {g}")]
    out += [("hand", f"{r} {w.reqs[r]['name']}: {w.req_state(r)[1]}") for r in w.live() if w.req_state(r)[0] == "by hand"]
    k = [i for i, x in own_state(w, findings(w), w.v.all("answer")).items() if x[0] in ("open", "prepared")]
    return out + ([("ask", f"{len(k)} own conditions need an answer; see walk")] if k else [])


@attribution.traced
def report(v, out):
    exposure.keep_private(out)
    w, wrong, c = World(v), v.problems(), cell
    fs, st, ops = findings(w), own_state(World(v), findings(w), v.all("answer")), open_points(w)
    live = [x for x in fs if not x["decision"]]
    rs = {r: w.req_state(r) for r in w.live()}
    good = "handover" in w.opened and not wrong and not live and all(x[0] == "pass" for x in rs.values()) and not ops and not any(x[0] in ("found", "open", "prepared") for x in st.values())
    head = "Accepted and handed over. Every requirement of every set is shown." if good else f"{'' if approved(w) else 'THE PLAN IS NOT APPROVED. '}{'Handed over, with open points. ' if 'handover' in w.opened else 'NOT ACCEPTED YET. '}{sum(x[0] == 'pass' for x in rs.values())} of {len(rs)} requirements are shown. {len(live)} findings, {sum(x['always'] for x in live)} of them are always a finding. {len(ops)} open points, {sum(p['class'] == 'A' for p in ops.values())} of class A."
    page = [f"# Acceptance report: {v.setting('project')}", "", f"{now()}. **{head}**", "", f"Stages: {', '.join(f'{s} ({BASES[s]})' for s in w.line)}." + ("" if "SIT" in w.line else " The integration test is a part of SAT."), "", "## Always a finding", ""]
    al = [x for x in fs if x["always"]]
    who = {"": "Nobody can decide it away", "owner": "The owner can decide", "functional-safety": "The functional safety person can decide"}
    page += ["| Where | Rule | What was seen | What to do | Decided |", "|---|---|---|---|---|"] + [f"| {c(x['about'])} | {x['rule']} | {c(x['text'])} | {c(x['fix'])} | " + (f"{c(x['decision']['by'])} ({x['decision']['role']}) until {x['decision']['until']}: {c(x['decision']['reason'])}" if x["decision"] else f"open. {who[decider(w, x)]}") + " |" for x in al] if al else ["None."]
    page += ["", "## Requirement sets", "", "Each source has its own result. All of them went through the same steps.", "", "| Set | Source | Edition | Counts | Shown | Open | Accepted by |", "|---|---|---|---|---|---|---|"]
    for s, x in w.sets.items():
        mine = [r for r in w.reqs if w.reqs[r]["set"] == s]
        ap = w.applies.get(s)
        say = f", {c(ap['by'])}: {c(ap['reason'])}" if ap else ""
        page.append(f"| **{s}** {c(x['name'])} | {x['kind']}{'' if x['lifecycle'] == 'own' else ', ' + c(LIFE[x['lifecycle']]['name'])} | {c(x['edition'])} | {w.counts(s)}{say} | {sum(rs.get(r, ('',))[0] == 'pass' for r in mine)} of {len(mine)} | {sum(rs.get(r, ('pass',))[0] != 'pass' for r in mine)} | " + (f"{c(w.accepted[s]['by'])} ({c(w.accepted[s]['role'])}), {w.accepted[s]['on']}" if s in w.accepted else f"open: {accepts(w, s)}" if accepts(w, s) and w.counts(s) != "no" else "") + " |")
    signed = lambda g: "; ".join(f"{k}: {x['by']}, {x['reason']}" for k, x in w.opened.get(g, {}).get("signed", {}).items())
    page += ["", "## Gates", "", "| Gate | State | Signed by |", "|---|---|---|"] + [f"| {g} | {'open since ' + w.opened[g]['on'] if g in w.opened else 'closed, ' + str(len(gate_open(w, g))) + ' things are missing'} | {c(signed(g))} |" for g, _ in gates(v)]
    page += ["", "## Punch list", ""] + (["| Point | Class | Case | What was seen | Owner, until | Limit of use | State |", "|---|---|---|---|---|---|---|"] + [f"| {i} | {p['class']}{'' if p['by_person'] else ', proposed'} | {c(p['case'])} | {c(p['what'])} | {c(p['owner']) or '**nobody**'}, {p['until'] or '**no date**'} | {c(p.get('condition', {}).get('limit', ''))} | {'open' if i in ops else 'closed by a passed test'} |" for i, p in w.punches.items()] if w.punches else ["Empty."])
    rest = [x for x in fs if not x["always"]]
    page += ["", "## All other findings", ""] + (["| Where | Level | What was seen | What to do |", "|---|---|---|---|"] + [f"| {c(x['about'])} | {x['level']} | {c(x['text'])} | {c(x['fix'])} |" for x in rest] if rest else ["None."])
    page += ["", "## Results by group and stage", "", "| Group | " + " | ".join(w.line) + " |", "|---|" + "---|" * len(w.line)]

    def tally(cs, s):
        x = [w.state(i, s)[0] for i in cs if s in w.cases[i]["stages"]]
        return f"{sum(y in GOOD for y in x)} of {len(x)}" + (f", {sum(y in ('fail', 'partial') for y in x)} failed" if any(y in ("fail", "partial") for y in x) else "") if x else ""
    page += [f"| {g} {c(x['name'])} | " + " | ".join(tally([i for i, k in w.cases.items() if CHECKS.get(k["check"], {}).get("group") == g and k["standing"]], s) for s in w.line) + " |" for g, x in GROUPS.items()]
    page += ["| Events of the system types, alone and together | " + " | ".join(tally([i for i in w.cases if "/EV-" in i or i == TOGETHER], s) for s in w.line) + " |", "| Cases for single requirements | " + " | ".join(tally([i for i, k in w.cases.items() if not k["standing"]], s) for s in w.line) + " |"]
    if w.functions:
        page += ["", "## Functions: required, expected, designed, never", "", "| Function | Required by | Expected by the users | Designed | Never | Agree? |", "|---|---|---|---|---|---|"] + [f"| {i} {c(x['what'])} | {c(', '.join(x['required'])) or '**nobody**'} | {c(x['expected'])} | {c(x['designed'])} | {c(x['never'])} | {'**no**: ' + c(x['differs']) if x['differs'] else 'yes'} |" for i, x in w.functions.items()]
    for s, x in w.sets.items():
        mine = [r for r in w.reqs if w.reqs[r]["set"] == s and r in rs]
        if mine:
            page += ["", f"## {s}: {c(x['name'])}{', ' + c(x['edition']) if x['edition'] else ''}", "", f"Source: {x['kind']}." if x["lifecycle"] == "own" else f"{c(LIFE[x['lifecycle']]['name'])}. It also asks for: {c(LIFE[x['lifecycle']]['on_top'])}.", "", "| ID | Official name | For | Shown by | Stages | Result | What was seen |", "|---|---|---|---|---|---|---|"]
            page += [f"| {c(r.split(':', 1)[1])} | {c(w.reqs[r]['name'])} | {', '.join(w.reqs[r]['kinds'])} | {w.reqs[r]['class']} | {', '.join(w.reqs[r]['stages'])} | {rs[r][0]} | {c(rs[r][1])[:260]} |" for r in mine]
    page += ["", "## Results", "", "| Stage | Case | Result | Seen | Forbidden or failure way | Value | Signals | Version | Tested by | Witness | Evidence |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    page += [f"| {k.split('|')[0]} | {c(k.split('|', 1)[1])} | {r['result']}{'' if n == len(x) - 1 else ', earlier'} | {c(r['observed'])[:200]} | {c(r['refused'])[:200]} | {'' if r['value'] is None else format(r['value'], 'g')} | {r['signals']} | {c(r['version'])} | {c(r['who'])} | {c(r['witness'])} | {c(r['file']['file'])} |" for k, x in w.runs.items() for n, r in enumerate(x)]
    if w.changes:
        page += ["", "## Changes during the acceptance", "", "| ID | What | Affects | Stage | In the released source | Who, when |", "|---|---|---|---|---|---|"] + [f"| {i} | {c(x['what'])} | {c(', '.join(x['affects']))} | {x['stage']} | {'yes' if x['in_source'] else '**no**'} | {c(x['by'])}, {x['on']} |" for i, x in w.changes.items()]
    if w.left:
        page += ["", "## Things of the test", "", "| ID | Kind | Where | Removed |", "|---|---|---|---|"] + [f"| {i} | {x['kind']} | {c(x['where'])} | {c(x['removed']) + ', ' + c(x['removed_by']) if x['removed'] else '**no**'} |" for i, x in w.left.items()]
    page += ["", "## Who took part", "", "| Name | Role | Company | Stages |", "|---|---|---|---|"] + [f"| {c(x['who'])} | {x['role']} | {c(x['company'])} | {', '.join(x['stages']) or 'all'} |" for x in w.people.values()]
    page += ["", "## Conditions beyond the single check", "", "| ID | Must never happen | State | What was seen |", "|---|---|---|---|"] + [f"| {i} | {c(OWN[i]['never'])} | {s} | {c(t)[:300]} |" for i, (s, t) in st.items()]
    ok = json.loads(v.setting("approvals") or "{}")
    page += ["", "## Limits of this report", "", f"- Plan approved by: {c(', '.join(k + ' (' + x['by'] + ', ' + x['on'] + ')' for k, x in ok.items())) or 'nobody'}. What an AI read counts {'without a person, as a person allowed' if w.ai_counts else 'only when a person confirmed it'}.", f"- History: {'complete, nothing was changed' if not wrong else 'PROBLEM: ' + '; '.join(map(c, wrong))}",
             "- It is no certificate, authorization or legal approval. Whoever a law, lifecycle or contract names decides that.", "- It holds what people recorded. The skill itself never touched equipment.", "- Of licensed standards it shows IDs and official names only."]
    d = {"tool": TOOL, "project": v.setting("project"), "generated": now(), "approved": approved(w), "accepted": "handover" in w.opened, "history_problems": wrong, "stages": w.line, "gates": {g: ("open" if g in w.opened else gate_open(w, g)) for g, _ in gates(v)},
         "findings": [{k: x[k] for k in ("rule", "about", "text", "level", "always", "fix", "requirements")} | {"crosswalk": crosswalk(w, x["about"], x["requirements"]), "decided_until": x["decision"]["until"] if x["decision"] else None} for x in fs],
         "requirements": [{"set": w.reqs[r]["set"], "id": r.split(":", 1)[1], "name": w.reqs[r]["name"], "state": s, "seen": t} for r, (s, t) in rs.items()], "sets": {s: dict(x, counts=w.counts(s), accepted=w.accepted.get(s)) for s, x in w.sets.items()}, "punch_list": {i: dict(p, open=i in ops) for i, p in w.punches.items()}, "own_conditions": [{"id": i, "never": OWN[i]["never"], "state": s, "seen": t} for i, (s, t) in st.items()]}
    for name, text in (("acceptance-report.md", "\n".join(page) + "\n"), ("acceptance-report.json", json.dumps(d, indent=2, ensure_ascii=False))):
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    write(os.path.join(out, "acceptance-requirements.csv"), ["Set", "ID", "Official name", "Kinds", "Class", "Stages", "Result", "Seen", "Cases", "Crosswalk"], [[w.reqs[r]["set"], r.split(":", 1)[1], w.reqs[r]["name"], ";".join(w.reqs[r]["kinds"]), w.reqs[r]["class"], ";".join(w.reqs[r]["stages"]), s, t, ";".join(w.req_cases(r)), w.reqs[r]["crosswalk"]] for r, (s, t) in rs.items()])
    return good, live


def library(what):
    t = " ".join((what or "").split())
    u = t.upper()
    if not t:
        return "\n".join([f"{len(CHECKS)} checks, {len(LIFE)} lifecycles, {len(SYSTEMS)} system types, {len(OWN)} own conditions, {len(READY)} ready sets"] + [f"{g}: {x['name']} ({', '.join(x['lens'])}), {sum(k['group'] == g for k in CHECKS.values())} checks" for g, x in GROUPS.items()] + [f"{k}: {x['name']}" for k, x in {**LIFE, **SYSTEMS}.items()] + [f"start {k}: {x['name']}, {len(x['requirements'])} requirements" for k, x in READY.items()])
    if u in CHECKS:
        x = CHECKS[u]
        return "\n".join([f"{u}  {x['works']}", f"  Try: {x['try']}", f"  Where: {', '.join(s + (' (a part again)' if m == 'r' else '') for s, m in x['stages'].items())}", f"  {'Both ways: what is allowed works, and the forbidden or failure way is tried' if x['both'] else 'Looked at or measured'}"] + [f"  {k}: {'; '.join(q)}" for k, q in GROUPS[x["group"]]["crosswalk"].items()])
    if u in GROUPS:
        return "\n".join(f"{i}  {x['works']}: {x['try']}" for i, x in CHECKS.items() if x["group"] == u)
    if u in OWN:
        return f"{u}  {OWN[u]['never']}\n  {OWN[u]['group']}. Seen by {'the records' if OWN[u]['how'] == 'records' else 'people'}"
    if t.lower() in READY:
        x = READY[t.lower()]
        return "\n".join([f"{x['name']}, {x['edition']}", x["about"]] + [f"  {r['id']} {r['name']} [{r['class']}] {', '.join(r['stages'])}: {', '.join(r['checks'])}" for r in x["requirements"]])
    if t.lower() in LIFE:
        x = LIFE[t.lower()]
        return "\n".join([x["name"], f"  Stages: {x['stages']}", f"  Beside FAT, SAT and UAT: {x['against']}", f"  Asks for on top: {x['on_top']}", f"  Source: {x['source']}"] + [f"  {k} = {b}" for k, b in x["map"].items()] + ([f"  Accepted by: {x['accepts']}"] if x["accepts"] else []))
    k = system_type(t)
    return "\n".join([f"{k}: {SYSTEMS[k]['name']}"] + [f"  EV-{n} {e}" for n, e in enumerate(SYSTEMS[k]["events"], 1)])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db")
    sub = ap.add_subparsers(dest="do", required=True)
    who = argparse.ArgumentParser(add_help=False)
    who.add_argument("--by", required=True, help="name of the person or agent doing this")
    who.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
    who.add_argument("--model", help="the AI model, with its version")
    who.add_argument("--session", help="an ID for this AI session")

    def cmd(name, *pos, by=False, **opt):
        p = sub.add_parser(name, parents=[who] if by else [])
        for x in pos:
            p.add_argument(x) if isinstance(x, str) else p.add_argument(x[0], **x[1])
        for k, x in opt.items():
            p.add_argument("--" + k.replace("_", "-"), **x)
        return p
    must, may_, flag = {"required": True}, {}, {"action": "store_true"}
    some = {"nargs": "+"}
    cmd("library", ("what", {"nargs": "*"}))
    cmd("init", project=must)
    cmd("start", ("set", {"choices": list(READY)}), by=True)
    cmd("load", ("kind", {"choices": [*FIELDS, "results"]}), "file", by=True)
    cmd("apply", "set", ("answer", {"choices": ("yes", "no")}), by=True, reason=must, evidence=must)
    cmd("stages", by=True, integration={"choices": ("part", "own")}, after={"choices": ("SAT", "UAT"), "default": "UAT"}, reason=must)
    cmd("date", "stage", "day", by=True)
    cmd("plan", out=may_)
    cmd("approve", by=True, role={"choices": ("functional-safety",)})
    cmd("tester", ("kind", {"choices": ("ai", "person")}), by=True, reason=must)
    cmd("freeze", "stage", by=True, version=must, evidence=must)
    cmd("test", "stage", "case", ("result", {"choices": RESULTS}), by=True, observed=must, refused=may_, value=may_, place=must, where=must, signals={"choices": ("real", "simulated")}, evidence=must, witness=may_, partner=may_, side=may_, fixed=may_, owner=may_, until=may_, on=may_)
    cmd("confirm", "stage", ("cases", some), by=True)
    cmd("hand", "requirement", by=True, observed=must, evidence=must)
    p = cmd("reuse", "case", by=True, to=must, reason=must, evidence=must)
    p.add_argument("--from", dest="from_", required=True)
    p = cmd("change", "id", by=True, what=must, affects=must, in_source={"choices": ("yes", "no"), "required": True})
    p.add_argument("--stage", dest="stage_", default="")
    cmd("place", "stage", by=True, differs=must)
    cmd("leftover", "id", by=True, kind={"choices": LEFT, "required": True}, where=must, what=may_, stage=may_)
    cmd("removed", "id", by=True, observed=must)
    p = cmd("punch", ("id", {"nargs": "?"}), owner=may_, until=may_, reason=may_, by_=may_)
    for x, y in (("--class", {"dest": "cls", "choices": ("A", "B", "C")}), ("--by", {}), ("--agent", flag), ("--model", {}), ("--session", {})):
        p.add_argument(x, **y)
    cmd("condition", "id", by=True, limit=must, until=must, reason=must)
    p = cmd("gate", ("name", {"nargs": "?"}), open=flag, reason=may_, evidence=may_, role={"choices": ("owner", "functional-safety", "user")})
    for x, y in (("--by", {}), ("--agent", flag), ("--model", {}), ("--session", {})):
        p.add_argument(x, **y)
    cmd("accept", "set", by=True, reason=must, evidence=must, role=must)
    cmd("started", "day", by=True), cmd("warranty", "day", by=True)
    cmd("sets"), cmd("requirements", ("set", {"nargs": "?"})), cmd("always"), cmd("compare")
    cmd("decide", "about", "rule", by=True, reason=must, evidence=must, until=must, role={"choices": ("owner", "functional-safety"), "required": True})
    cmd("walk", out=must)
    cmd("answer", "id", ("answer", {"choices": ("yes", "no", "na", "unknown")}), by=True, observed=must, evidence=may_)
    cmd("agree", ("ids", some), by=True)
    cmd("collect", by=True, cases=some, requirements=some, sheets=some, set=may_)
    cmd("share", out=must), cmd("push", by=True, poam=must), cmd("next", handoffs=may_), cmd("report", out=must)
    for x in ("todo", "status", "audit"):
        cmd(x)
    a = attribution.parse(ap)
    if a.do != "library" and not a.db:
        ap.error("--db is needed")
    try:
        return act(a)
    except Refused as exc:
        print(f"REFUSED: {exc}")
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


PEOPLE = ("apply", "stages", "approve", "tester", "confirm", "hand", "reuse", "condition", "accept", "decide", "agree", "date")


def act(a):
    if a.do == "library":
        print(library(" ".join(a.what)))
        return 0
    v = Record(a.db, a.do == "init")
    by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) or attribution.RUN.get("kind") == "agent" else "person"
    signs = a.do == "punch" and a.id or a.do == "gate" and a.open
    if signs and not a.by:
        raise Refused("who does this? Give --by")
    if by == "agent":
        V.stated(by, getattr(a, "model", None) or attribution.RUN.get("model"), getattr(a, "session", None) or attribution.RUN.get("session"))
        if a.do in PEOPLE or signs:
            person(by, a.do)
    if a.do == "init":
        v.setting("project", a.project)
        v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. Which requirement sets count here? The user's own rules count like laws and standards. Keep it private and backed up.")
    elif a.do == "start":
        n, about = start(v, a, by)
        print(f"{n} requirements of {a.set} loaded. {about}")
    elif a.do == "load":
        new, n = load(v, a, by)
        print(f"{new} results recorded from {n} rows" if a.kind == "results" else f"{n} {a.kind} read, {new} new or changed" + (". A person approves the plan again" if new and a.kind in ("sets", "requirements", "systems", "functions", "cases") else ""))
    elif a.do == "apply":
        if not v.get("set", a.set):
            raise Refused(f"there is no requirement set {a.set}")
        v.put("applies", a.set, {"answer": a.answer, "reason": fault(a.reason, 4), "file": proof(a.evidence), "by": a.by, "on": today().isoformat()}, a.by, "person", f"counts here: {a.answer}")
        v.setting("approvals", "{}")
        print(f"{a.set}: {a.answer}. A person approves the plan again")
    elif a.do == "stages":
        old, w = json.loads(v.setting("stages") or "{}"), World(v)
        new = {"integration": a.integration or "part", "after": a.after}
        if old.get("integration") == "own" and new["integration"] == "part" and (approved(w) or w.runs or old.get("approved")):
            new["dropped"] = True
        v.setting("stages", json.dumps(new))
        v.setting("approvals", "{}")
        v.log(a.by, "person", f"integration test: {new['integration']}", "stages", {"reason": fault(a.reason, 4)})
        print(f"{', '.join(stages(v))}. Gates: {', '.join(g for g, _ in gates(v))}")
    elif a.do == "date":
        s = a.stage.upper()
        if s not in stages(v):
            raise Refused(f"no stage {a.stage}")
        v.setting(f"date {s}", day(a.day).isoformat())
        v.log(a.by, "person", f"{s} planned for {a.day}", s)
        print("Recorded")
    elif a.do == "plan":
        w = World(v)
        m = missing(w)
        print("\n".join(f"{'MISSING' if s else 'ASK'}  {t}" for s, t in m) or "Nothing is missing.")
        if a.out:
            print("\n".join(f"{k}: {n}" for k, n in drafts(w, a.out).items()))
        print("Approved." if approved(w) else "Not approved yet.")
        return int(any(s for s, _ in m) or not approved(w))
    elif a.do == "approve":
        print("Approved. Any change of requirements, systems, functions or cases needs a new approval" if approve(v, a) else "Recorded. Still needed: " + ("the owner" if a.role else "the functional safety person, with --role functional-safety, because a protection is part of it"))
    elif a.do == "tester":
        fault(a.reason, 5)
        v.setting("tester", a.kind)
        v.log(a.by, "person", f"tester allowed: {a.kind}", "tester", {"reason": a.reason})
        print("What an AI read counts, except hold points, checks of people, and what does not apply" if a.kind == "ai" else "What an AI read is prepared, and a person confirms it")
    elif a.do == "freeze":
        freeze(v, a, by)
        print(f"{a.version} is frozen for {a.stage}")
    elif a.do == "test":
        result(v, a, by)
        p = [i for i, x in v.all("punch").items() if x["case"] == a.case and i in open_points(World(v))]
        print("Recorded" + (f". On the punch list as {p[0]}, class {v.get('punch', p[0])['class']}" if p and a.result in ("fail", "partial") else ". A person confirms it" if World(v).state(a.case, a.stage.upper())[0] == "prepared" else ""))
    elif a.do == "confirm":
        print(f"{confirm(v, a)} confirmed")
    elif a.do == "hand":
        by_hand(v, a)
        print("Recorded")
    elif a.do == "reuse":
        reuse(v, a)
        print(f"The result of {a.from_.upper()} counts for {a.to.upper()}, until something changes")
    elif a.do == "change":
        n = change(v, a, by)
        print(f"Recorded. Test again: {', '.join(n) if n else 'nothing was tested yet'}" + ("" if a.in_source == "yes" else ". Bring it into the released source, too"))
    elif a.do == "place":
        s = a.stage.upper()
        if s not in stages(v):
            raise Refused(f"no stage {a.stage}")
        v.setting(f"differs {s}", fault(a.differs))
        v.log(a.by, by, "what is different from the plant", s, {"text": a.differs})
        print("Recorded. Test each difference on site")
    elif a.do == "leftover":
        if v.get("leftover", a.id):
            raise Refused(f"{a.id} is used")
        v.put("leftover", a.id, {"id": a.id, "kind": a.kind, "where": a.where, "what": a.what or "", "stage": (a.stage or "").upper(), "put_by": a.by, "on": today().isoformat(), "removed": "", "removed_by": ""}, a.by, by, f"{a.kind} put in")
        print("On the list. It has to be gone before the handover")
    elif a.do == "removed":
        x = v.get("leftover", a.id) or bad("removed", "leftover", a.id)
        if same(x.get("put_by", ""), a.by):
            raise Refused("somebody else than the one who put it in looks that it is gone")
        v.put("leftover", a.id, dict(x, removed=fault(a.observed), removed_by=a.by), a.by, by, "gone")
        print("Recorded")
    elif a.do == "punch":
        if a.id:
            set_punch(v, a)
            print("Recorded")
        w = World(v)
        ops = open_points(w)
        for i, p in w.punches.items():
            print(f"{i} {p['class']}{'' if p['by_person'] else ' (proposed)'} {'OPEN' if i in ops else 'closed'}  {p['case']}: {p['what']}  [{p['owner'] or 'no owner'}, {p['until'] or 'no date'}]")
        return int(bool(ops) and not a.id)
    elif a.do == "condition":
        p = v.get("punch", a.id) or bad("condition", "point", a.id)
        if p["class"] != "B":
            raise Refused("a class A point is closed, and not accepted. A class C point needs no condition" if p["class"] == "A" else "a class C point needs no condition")
        if not any(same(a.by, x) for x in World(v).has("owner")):
            raise Refused("the owner decides this, with a name from the list of people")
        if not today() < day(a.until) <= today() + dt.timedelta(days=400):
            raise Refused("a condition ends within 13 months")
        v.put("punch", a.id, dict(p, condition={"limit": fault(a.limit), "until": a.until, "reason": fault(a.reason, 4), "by": a.by, "on": today().isoformat()}), a.by, "person", f"accepted with a limit until {a.until}")
        print("Recorded. The shift has to know the limit")
    elif a.do == "gate":
        w = World(v)
        if not a.name:
            for g, _ in gates(v):
                print(f"{g:12} " + (f"open since {w.opened[g]['on']}" if g in w.opened else f"closed, {len(gate_open(w, g))} things are missing"))
            return int("handover" not in w.opened)
        if a.open:
            rest = open_gate(v, a)
            print(f"{a.name} is open" if not rest else f"Signed. Still needed: {', '.join(rest)}")
            return int(bool(rest))
        m = gate_open(w, a.name)
        print("\n".join(m) if m else f"{a.name}: nothing is missing. A person opens it")
        return int(bool(m))
    elif a.do == "accept":
        accept(v, a)
        print(f"{a.set} is accepted by {a.by}")
    elif a.do in ("started", "warranty"):
        v.setting(a.do, day(a.day).isoformat())
        v.log(a.by, by, f"{'in use since' if a.do == 'started' else 'warranty until'} {a.day}", "plant")
        print("Recorded")
    elif a.do in ("sets", "requirements"):
        w, low = World(v), False
        for s, x in w.sets.items():
            if a.do == "requirements" and a.set and s != a.set:
                continue
            mine = [r for r in w.reqs if w.reqs[r]["set"] == s]
            ok = sum(w.req_state(r)[0] == "pass" for r in mine)
            print(f"{s}  {x['name']}{', ' + x['edition'] if x['edition'] else ''}: counts {w.counts(s)}, {ok} of {len(mine)} shown" + (f", accepted by {w.accepted[s]['by']}" if s in w.accepted else ""))
            low |= w.counts(s) != "no" and ok < len(mine)
            if a.do == "requirements":
                for r in mine:
                    st = w.req_state(r)
                    print(f"  {r.split(':', 1)[1]:14} {st[0].upper():10} {w.reqs[r]['name'][:80]}: {st[1][:120]}")
        return int(low)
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
        print(f"{walk(World(v), a.out)} questions in {a.out}")
    elif a.do == "answer":
        answer(v, a, by)
        print("Recorded" + (". A person confirms it with agree" if by == "agent" else ""))
    elif a.do == "agree":
        agree(v, a)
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
        rs = [w.req_state(r)[0] for r in w.live()]
        print(f"plan {'approved' if approved(w) else 'NOT approved'}, stages {', '.join(w.line)}, {len(w.sets)} requirement sets, {len(w.systems)} systems, {len(w.cases)} cases")
        print(", ".join(f"{k}: {rs.count(k)}" for k in dict.fromkeys(rs)) or "no requirements")
        print(f"{sum(not x['decision'] for x in findings(w))} findings, {len(open_points(w))} open points")
    elif a.do == "report":
        good, live = report(v, a.out)
        print(f"Report in {a.out}. " + ("Accepted and handed over" if good else f"{len(live)} findings, or something is still open"))
        return int(not good)
    elif a.do == "audit":
        bad_ = v.problems()
        print("\n".join(bad_) or "The record is complete, and nothing was changed")
        return int(bool(bad_))
    return 0


if __name__ == "__main__":
    sys.exit(main())
