#!/usr/bin/env python3
"""Test ISA/IEC 62443-4-2 for each component type and 62443-3-3 for each system type, and compare SL-T, SL-C and SL-A.

The library:
  iec.py library [REQUIREMENT, NUMBER, TYPE, SYSTEM TYPE or RQT-ID]      official names, levels, checks for each type, crosswalk

A plant:
  iec.py --db i.db init --project NAME
  iec.py --db i.db load zones|systems|assets|paths|measures|claims FILE --by NAME       columns are in references/formats.md
  iec.py --db i.db drop KIND ID --reason TEXT --by PERSON
  iec.py --db i.db type ASSET TYPE[,TYPE] --reason TEXT --by PERSON      a person confirms EDR, HDR, NDR or SAR, or several
  iec.py --db i.db target ZONE FR|all 1-4 --reason TEXT --evidence FILE --by PERSON     SL 3 stays until a person sets another one
  iec.py --db i.db apart SYSTEM NUMBER ASSET --reason TEXT --by PERSON   this requirement of the system does not depend on this asset
  iec.py --db i.db plan [SUBJECT ...] --out FOLDER                       what is missing, and one test sheet for each asset and system
  iec.py --db i.db approve --by PERSON [--role functional-safety]        the zones, types, targets and sheets
  iec.py --db i.db tester ai|person --reason TEXT --by PERSON            may results of an AI count without a person who confirms them?

Testing. An ITEM is a requirement or an enhancement, such as "CR 1.1" or "CR 1.1 RE 1":
  iec.py --db i.db test SUBJECT ITEM[,ITEM] pass|fail|partial|na|deferred --as can|here --how read|tried --place PLACE
        [--interface NAME[,NAME]] --where TEXT --version V --observed TEXT --evidence FILE [--approved-by PERSON]
        [--harm control|alarm|view|protection] [--fixed TEXT] [--owner NAME --until DATE] --by NAME
        can: what it can do with the right settings (SL-C). here: what it does as installed (SL-A)
        places: copy, bench, factory, before-start, planned-stop, running. In a running plant, things are only read
        a compensating countermeasure is tested with: test M-01 MEASURE pass|fail ...
  iec.py --db i.db load results SHEET.csv --by NAME                      a filled test sheet
  iec.py --db i.db confirm SUBJECT ITEM[,ITEM] --as can|here --by PERSON what an AI prepared is right

Looking at it:
  iec.py --db i.db levels [SUBJECT ...]                                  SL-T, SL-C and SL-A for each foundational requirement
  iec.py --db i.db holds [SUBJECT ...]                                   which requirement holds a level down, and what to fix first
  iec.py --db i.db always | compare                                      what is always a finding | every finding
  iec.py --db i.db decide SUBJECT RULE --reason TEXT --evidence FILE --until DATE --by PERSON --role owner|functional-safety
  iec.py --db i.db walk --out FILE | answer RQT-ID yes|no|na|unknown --observed TEXT [--evidence FILE] --by NAME | agree RQT-ID ... --by PERSON

With the other skills:
  iec.py --db i.db collect [--checks checks.csv ...] [--criteria criteria-for-verification.csv] --by NAME
  iec.py --db i.db approvals --poam poam.db --people roles.csv           did each approval come from a person who holds that role?
  iec.py --db i.db share --out FOLDER | push --poam poam.db --by NAME | next [--handoffs FOLDER]
  iec.py --db i.db todo | status | audit | report --out FOLDER

An AI adds --agent --model MODEL --session ID --why REASON to every step, or it is refused. People add --by, --why and --where.

It reads what people and other tools recorded. It never connects to a device or system, and sends nothing. A certificate is a claim and not
a test. Every step is saved at once to one SQLite file, with a history that can be added to but not edited. Standard library only.
Exit codes: 0 = done, 1 = refused, or something is open or was found, 2 = error.
"""
import argparse
import csv
import datetime as dt
import fnmatch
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

TOOL = "iec-62443-testing"
with open(os.path.join(SKILL, "assets", "requirements.json"), encoding="utf-8") as _fh:
    LIB = json.load(_fh)
with open(os.path.join(SKILL, "..", "..", "Engineering_References", "weakness-prevention", "assets", "crosswalk.json"), encoding="utf-8") as _fh:
    CROSS = json.load(_fh)
REQ, NUM, FR, TYPES, SYSTEMS = LIB["requirements"], LIB["numbers"], LIB["foundational"], LIB["types"], LIB["systems"]
OWN = {x["id"]: x for x in LIB["own"]}
BASELINE = 3        # the minimum, until a named person sets another level
STD = {"3-3": "ISA/IEC 62443-3-3", "4-2": "ISA/IEC 62443-4-2"}
no_of = lambda i: i.split()[1]
fr_of = lambda i: no_of(i).split(".")[0]
order = lambda i: ([int(x) for x in no_of(i).split(".")], i)
today = dt.date.today
cell = lambda x: str(x if x is not None else "").replace("|", "\\|").replace("\n", " ")

ITEM = {}       # "CR 1.1" and "CR 1.1 RE 1", each with its own level
for _r, _x in REQ.items():
    ITEM[_r] = {"id": _r, "req": _r, "no": no_of(_r), "fr": fr_of(_r), "name": _x["name"], "level": _x["from"], "std": _x["standard"], "re": 0}
    for _n, _e in enumerate(_x["enhancements"], 1):
        ITEM[f"{_r} RE {_n}"] = dict(ITEM[_r], id=f"{_r} RE {_n}", name=_e["name"], level=_e["from"], re=_n)
for _c, _t in LIB["common"].items():
    ITEM[_c] = {"id": _c, "req": _c, "no": "", "fr": "", "name": _t, "level": 0, "std": "4-2", "re": 0}

PLACES = {"copy": "a copy or virtual twin", "bench": "a bench or laboratory", "factory": "the factory", "before-start": "installed, and not started yet", "planned-stop": "a planned stop", "running": "the running plant"}
MODES = {"can": "SL-C", "here": "SL-A"}
RESULTS = ("pass", "fail", "partial", "na", "deferred")
HARM = {"control": "control", "alarm": "an alarm", "view": "the view of the operator", "protection": "a protection"}
OPEN = ("not tested", "old version", "prepared", "deferred", "read, not tried", "not tested on every interface")
FIELDS = {
    "zones": ("id what kind", "trust safety connects secret owner drawing worst"),
    "systems": ("id what type", "zones like owner site"),
    "assets": ("id what types", "systems zones asset_type maker model version interfaces runs_on runs_programs managed_from process_area subsystem owner works"),
    "paths": ("id from to what", "conduit"),
    "measures": ("id for requirements what", "owner until depends_on"),
    "claims": ("id asset document says", "version conditions conditions_met")}
ONE = {"zones": "zone", "systems": "system", "assets": "asset", "paths": "path", "measures": "measure", "claims": "claim"}
SHEET = ["subject", "item", "official_name", "from_level", "as", "interface", "must_never_happen", "what_this_type_shows", "read", "try", "result", "observed", "how", "place", "where", "version", "evidence", "approved_by", "tested_by", "on", "harm", "fixed", "owner", "until"]
ALWAYS = {      # rule: (text, the role that can decide otherwise; "" = nobody)
    "ESSENTIAL": ("A security function can stop, block or delay control, an alarm, the view or a protection", "owner"),
    "CLAIM": ("A level stands only on a certificate, a brochure or an answer, and was not tested here", ""),
    "MEASURE": ("A compensating countermeasure closes a gap without its own test, owner and end date", "owner"),
    "SAFETY": ("A safety zone can be reached from a less trusted zone in a way that stands in no approved drawing", "functional-safety"),
    "TYPE": ("A component has no confirmed 4-2 type, or no system and zone", ""),
    "INTERFACE": ("A requirement passes on one interface, and another interface of the same device does not meet it", "owner")}
VERDICT = {
    "reached": ("SL-C and SL-A reach SL-T", "Test it again after changes"),
    "setting": ("The product can do it, and it is switched off, set wrong or not connected", "Correct the setting or installation, then test again"),
    "measure": ("The product cannot do it, and a tested measure outside closes the gap", "Keep the measure in the POA&M, with owner and end date"),
    "gap": ("The product cannot do it, and nothing helps", "A person decides: a measure, another product or another design"),
    "fails": ("It does not reach the target here, and nobody tested what the product can do", "Test SL-C first. It shows whether a setting or the product is the problem"),
    "check": ("SL-A is above SL-C without a measure. This cannot be", "The test or a record is wrong. Test again"),
    "open": ("Not tested", "Test it. It never counts as reached")}


class Record(Q.Record):
    def problems(self):
        bad = super().problems()
        files = [(f"{k}, {i}", r.get("file")) for k, x in self.all("cell").items() for i, rs in x.items() for r in rs]
        files += [(f"measure {i}", r.get("file")) for i, rs in self.all("mtest").items() for r in rs]
        files += [(f"{kind} {i}", x.get("file")) for kind in ("decision", "answer", "target") for i, x in self.all(kind).items()]
        for k, e in files:
            if e and (not os.path.exists(e["path"]) or sha(e["path"]) != e["sha256"]):
                bad.append(f"{k}: the evidence {os.path.basename(e['path'])} is missing or was changed after it was recorded")
        return bad


def proof(path, base=None):
    for p in (path, os.path.join(base, path) if base and path else None):
        if p and os.path.isfile(p):
            return {"path": os.path.abspath(p), "file": os.path.basename(p), "sha256": sha(p)}
    raise Refused(f"the evidence {path or '(nothing)'} is not a file here. Without evidence it does not count")


def fault(text, n=3):
    if words(text) < n:
        raise Refused(f"say it in at least {n} words, so that somebody else understands it")
    return text


# ---------- what a system is called
def system_type(name, like=""):
    """The type of a system. BMS alone is never guessed."""
    for t in (name, like):
        t = " ".join(re.sub(r"[-_/,]+", " ", t or "").upper().split())
        if t == "BMS":
            raise Refused("BMS has two meanings. Which one is it? Mostly it is the building: write BAS, BCS or building management system. If it is burner management, "
                          "write 'burner management system'. It is a protection, and is tested like a SIS. Ask the person, and do not guess")
        for k, x in SYSTEMS.items():
            if t == k or t == x["name"].upper() or t in x["aliases"]:
                return k
    raise Refused(f"{name!r} is not a known system type. Use {', '.join(SYSTEMS)}, or keep your own name and say in the column like which of them it is closest to")


def types_of(text):
    got = [x.upper() for x in split(text)]
    bad = [x for x in got if x not in TYPES]
    if bad:
        raise Refused(f"{', '.join(bad)}: a component type of 4-2 is EDR, HDR, NDR or SAR")
    return sorted(set(got), key=list(TYPES).index)


def items_of_types(types):
    return [i for i, x in ITEM.items() if x["std"] == "4-2" and x["fr"] and (i.startswith("CR ") or i.split()[0] in types)]


def adds(types):
    """System requirements without a requirement for this component. What does it add?"""
    have = {ITEM[i]["no"] for i in items_of_types(types)}
    return [r for r, x in REQ.items() if x["standard"] == "3-3" and no_of(r) not in have]


SR_ITEMS = [i for i, x in ITEM.items() if x["std"] == "3-3"]


# ---------- reading the tables
def load(v, a, by):
    if a.kind == "results":
        return load_sheet(v, a, by)
    must, may_ = (x.split() for x in FIELDS[a.kind])
    out, kind = [], ONE[a.kind]
    rows = table(a.file, a.kind, *[k for k in must if not (a.kind == "assets" and k == "types")])
    known = {k: set(v.all(k)) for k in ("zone", "system", "asset")}
    known[kind] = known.get(kind, set()) | {r["id"] for r in rows}
    clash = set().union(*(known[k] for k in known if k != kind)) & {r["id"] for r in rows}
    if clash and kind in known:
        raise Refused(f"{', '.join(sorted(clash))}: this ID already belongs to something else")

    def check(r, key, kinds):
        bad = [x for x in r[key] if not any(x in known[k] for k in kinds)]
        if bad:
            raise Refused(f"{r['id']}: {key} names {', '.join(bad)}, and there is no such {' or '.join(kinds)}. Load that first")
    for r in rows:
        extra = [k for k in r if k and k not in must + may_]
        if extra:
            raise Refused(f"{a.file}: unknown columns {', '.join(extra)}. Known: {', '.join(must + may_)}")
        r = {k: r.get(k, "") for k in must + may_}
        old = v.get(kind, r["id"]) or {}
        if a.kind == "zones":
            r["kind"] = r["kind"].lower()
            if r["kind"] not in ("zone", "conduit"):
                raise Refused(f"{r['id']}: kind is zone or conduit")
            r["trust"] = whole(r, "trust")
            r["safety"] = "yes" if yes(r["safety"]) else "no" if r["safety"].lower() == "no" else "?" if r["kind"] == "zone" else "no"
            r["connects"] = split(r["connects"])
            check(r, "connects", ("zone",))
            if r["kind"] == "conduit" and len(r["connects"]) < 2:
                raise Refused(f"{r['id']}: a conduit connects two zones or more. Name them in connects")
        elif a.kind == "systems":
            r["profile"] = system_type(r["type"], r["like"])
            r["zones"] = split(r["zones"])
            check(r, "zones", ("zone",))
        elif a.kind == "assets":
            r["types"] = types_of(r["types"])
            for k in ("systems", "zones", "interfaces", "works"):
                r[k] = split(r[k])
            check(r, "systems", ("system",)), check(r, "zones", ("zone",))
            for k in ("runs_on", "managed_from"):
                if r[k]:
                    check({"id": r["id"], k: [r[k]]}, k, ("asset",) if k == "runs_on" else ("zone",))
            if len(set(r["interfaces"])) != len(r["interfaces"]) or "-" in r["interfaces"]:
                raise Refused(f"{r['id']}: each interface has its own name")
            if old.get("typed"):
                if by == "agent" and r["types"] != old["types"]:
                    raise Refused(f"{r['id']}: a person confirmed {', '.join(old['types'])}. An AI does not change that")
                r["typed"] = old["typed"] if r["types"] == old["types"] else None
        elif a.kind == "paths":
            for k in ("from", "to"):
                check({"id": r["id"], k: [r[k]]}, k, ("zone", "asset"))
            if r["conduit"]:
                check({"id": r["id"], "conduit": [r["conduit"]]}, "conduit", ("zone",))
        elif a.kind == "measures":
            check({"id": r["id"], "for": [r["for"]]}, "for", ("asset", "system"))
            r["requirements"] = [item_id(x) for x in split(r["requirements"])]
            r["until"] = day(r["until"]).isoformat() if r["until"] else ""
        elif a.kind == "claims":
            check({"id": r["id"], "asset": [r["asset"]]}, "asset", ("asset", "system"))
            r["says"] = claim_levels(r)
        out.append(r)
    n = 0
    for r in out:
        if v.get(kind, r["id"]) != r:
            v.put(kind, r["id"], r, a.by, by, f"{kind} recorded")
            n += 1
    if n and kind != "claim":
        v.setting("approvals", "{}")
    return n, len(out)


def whole(r, k):
    if r[k] and not re.fullmatch(r"\d{1,2}", r[k]):
        raise Refused(f"{r['id']}: {k} is a whole number, and more means more trusted")
    return int(r[k]) if r[k] else None


def claim_levels(r):
    got = [x.upper().replace("SL", "").strip(" -:") for x in split(r["says"])]
    if len(got) not in (1, 7) or any(x not in "01234" or not x for x in got):
        raise Refused(f"{r['id']}: says is one level such as 2, or seven levels for FR 1 to FR 7 such as 2;2;2;1;2;2;3")
    return {f: int(x) for f, x in zip(FR, got * 7 if len(got) == 1 else got)}


def item_id(text):
    """'cr 1.1 re(1)', 'CR1.1 RE1' and 'CR 1.1 RE 1' are the same."""
    t = re.sub(r"\s*RE\s*\(?\s*(\d)\s*\)?$", r" RE \1", " ".join(text.upper().split()))
    t = re.sub(r"^(SR|CR|EDR|HDR|NDR|SAR|CCSC)\s*(?=\d)", r"\1 ", t)
    if t not in ITEM:
        near = [i for i in ITEM if t and i.split()[-1] == t.split()[-1] or ITEM[i]["no"] == t]
        raise Refused(f"{text!r} does not exist in 62443-3-3 or 4-2" + (f". Did you mean {', '.join(near[:6])}?" if near else ""))
    return t


# ---------- everything at once, read one time for each command
class World:
    def __init__(self, v):
        self.v = v
        self.zones, self.systems, self.assets, self.paths, self.measures, self.claims = (v.all(k) for k in ("zone", "system", "asset", "path", "measure", "claim"))
        self.cells, self.mtests, self.targets, self.apart = v.all("cell"), v.all("mtest"), v.all("target"), v.all("apart")
        self.decisions, self.ai_counts, self.seen = v.all("decision"), v.setting("tester") == "ai", v.all("other")
        self.memo = {}

    def subject(self, s):
        x = self.assets.get(s) or self.systems.get(s)
        if not x:
            raise Refused(f"no asset or system {s}")
        return x

    def zones_of(self, s):
        """An asset gets the zones of its systems, too, so a shared part is tested for the one that needs most."""
        if s in self.zones:
            return [s]
        x = self.subject(s)
        return list(dict.fromkeys(x["zones"] + ([z for y in x["systems"] for z in self.systems[y]["zones"]] if s in self.assets else [])))

    def target(self, s, fr):
        return max([int(self.targets.get(f"{z}|{fr}", {}).get("level", BASELINE)) for z in self.zones_of(s)] or [BASELINE])

    def items(self, s):
        return items_of_types(self.assets[s]["types"]) if s in self.assets else SR_ITEMS

    def members(self, system):
        return [a for a, x in self.assets.items() if system in x["systems"]]

    # ----- one item
    def state(self, s, item, mode):
        k = (s, item, mode)
        if k not in self.memo:
            self.memo[k] = self._own(s, item, mode)
        return self.memo[k]

    def _own(self, s, item, mode):
        x, c, no = self.subject(s), self.cells.get(f"{s}|{item}|{mode}", {}), ITEM[item]["no"]
        faces = x["interfaces"] if s in self.assets and x["interfaces"] and no in NUM and NUM[no]["each_interface"] else ["-"]
        got = {f: self._one(x, item, mode, (c.get(f) or [None])[-1], s) for f in faces}
        st = [y for y, _ in got.values()]
        other = self.seen.get(f"{s}|{no}") if s in self.assets and mode == "here" else None
        if other and other["state"] == "fail" and not any(r["on"] > other["on"] or r["on"] == other["on"] and r["step"] > other["step"] for rs in c.values() for r in rs):
            return "fail", f"{other['from']}: {other['why']}"
        for k in ("fail", "partial"):
            if k in st:
                return k, "; ".join((f"{f}: " if f != "-" else "") + w for f, (y, w) in got.items() if y == k)
        bad = [(f, y, w) for f, (y, w) in got.items() if y in OPEN]
        if bad:
            if len(bad) < len(got) and all(y == "not tested" for _, y, _ in bad):
                return "not tested on every interface", "missing: " + ", ".join(f for f, _, _ in bad)
            return bad[0][1], "; ".join((f"{f}: " if f != "-" else "") + w for f, _, w in bad)
        return ("na" if set(st) == {"na"} else "pass"), "; ".join((f"{f}: " if f != "-" else "") + w for f, (_, w) in got.items())

    def _one(self, x, item, mode, r, s):
        if not r:
            return "not tested", "nobody tested it"
        if r["result"] == "deferred":
            return "deferred", f"until {r['until']}, {r['owner']}: {r['observed']}"
        if r["result"] in ("pass", "partial", "na") and x.get("version") and not same(r["version"], x["version"]):
            return "old version", f"tested with {r['version']}, and now it is {x['version']}"
        if r["result"] in ("pass", "na") and r["kind"] == "agent" and not r.get("confirmed") and (not self.ai_counts or r["result"] == "na" or NUM.get(ITEM[item]["no"], {}).get("class") in ("S", "P")):
            return "prepared", f"{r['who']} (AI) says {r['result']}: {r['observed']}. A person confirms it"
        if r["result"] == "pass" and r["how"] == "read" and item in REQ_TRIED:
            if mode == "can":
                return "read, not tried", "a setting was read. Nobody tried whether it refuses"
            if self.state(s, item, "can")[0] != "pass" and s in self.assets:
                return "read, not tried", "the setting is there, and nobody tried whether this version really does it (SL-C)"
        return r["result"], r["observed"]

    def measure(self, s, item):
        """A tested measure outside that closes this gap, or None."""
        for m, x in self.measures.items():
            goal = ITEM[item]["level"] <= self.target(s, ITEM[item]["fr"])      # a measure for the whole requirement goes up to the target, and not beyond
            if x["for"] == s and any(q == item or goal and ITEM[q]["req"] == ITEM[item]["req"] and not ITEM[q]["re"] for q in x["requirements"]) and self.measure_ok(m):
                return m

    def measure_ok(self, m):
        x, t = self.measures[m], (self.mtests.get(m) or [None])[-1]
        return bool(t and t["result"] == "pass" and (t["kind"] != "agent" or t.get("confirmed")) and x["owner"] and x["until"] and x["until"] >= today().isoformat() and t["what"] == digest([x["what"], x["for"], x["requirements"]]))

    def held(self, s, item, mode):
        """For a system: assets that hold this requirement down. [(asset, item, state, why)]"""
        it, out = ITEM[item], []
        for a in self.members(s):
            if a in self.apart.get(f"{s}|{it['no']}", {}):
                continue
            for i in self.items(a):
                if ITEM[i]["no"] == it["no"] and ITEM[i]["level"] <= max(it["level"], REQ[ITEM[i]["req"]]["from"]):
                    st, why = self.state(a, i, mode)
                    if st not in ("pass", "na") and not (mode == "here" and self.measure(a, i)):
                        out.append((a, i, st, why))
        return out

    def whole(self, s, item, mode, measures=True):
        """The state that counts: own test, then a measure, then the components below. (state, why)"""
        st, why = self.state(s, item, mode)
        if st in ("fail", "partial") or st in OPEN:
            m = measures and mode == "here" and self.measure(s, item)
            if not m:
                return st, why
            st, why = "measure", f"{m}: {self.measures[m]['what']}"
        if s in self.systems:
            h = self.held(s, item, mode)
            real = [x for x in h if x[2] in ("fail", "partial")]
            if h:
                x = (real or h)[0]
                return ("held" if real else "component not tested"), f"{x[0]} {x[1]}: {x[2]}" + (f", and {len(h) - 1} more" if len(h) > 1 else "")
            if mode == "here" and measures and st == "pass":
                ms = {self.measure(a, i) for a in self.members(s) for i in self.items(a) if ITEM[i]["no"] == ITEM[item]["no"] and ITEM[i]["level"] <= ITEM[item]["level"] and self.state(a, i, mode)[0] not in ("pass", "na")} - {None}
                if ms and measures:
                    return "measure", f"{', '.join(sorted(ms))} below"
        return st, why

    # ----- one level
    def level(self, s, fr, mode, measures=True):
        """(level, known, [(item, state, why)]): the highest level with everything at and below it shown. known is False when only a missing test stops it."""
        k = ("level", s, fr, mode, measures)
        if k in self.memo:
            return self.memo[k]
        bad = []
        for i in self.items(s):
            if ITEM[i]["fr"] == fr:
                st, why = self.whole(s, i, mode, measures)
                if st not in ("pass", "na", "measure"):
                    bad.append((i, st, why))
        lv = min([ITEM[i]["level"] - 1 for i, _, _ in bad] or [4])
        stop = [b for b in bad if ITEM[b[0]]["level"] - 1 == lv]
        self.memo[k] = lv, not stop or any(b[1] in ("fail", "partial", "held") for b in stop), bad
        return self.memo[k]

    def verdict(self, s, fr):
        t, (c, ck, _), (a, ak, _), (a0, a0k, _) = self.target(s, fr), self.level(s, fr, "can"), self.level(s, fr, "here"), self.level(s, fr, "here", False)
        if ck and a0 > c and c < t:
            return "check"
        if a >= t:
            return "reached" if c >= t else "measure" if ck and a0 < t else "open"
        if not ak:
            return "open"
        return "setting" if c >= t else "gap" if ck else "fails"

    def row(self, s, fr):
        c, a = self.level(s, fr, "can"), self.level(s, fr, "here")
        return {"subject": s, "fr": fr, "SL-T": self.target(s, fr), "SL-C": c[0], "SL-C_known": c[1], "SL-A": a[0], "SL-A_known": a[1], "verdict": self.verdict(s, fr)}

    def zone_row(self, z, fr):
        """A zone or conduit reaches what the weakest thing in it reaches."""
        inside = [s for s, x in self.systems.items() if z in x["zones"]] + [a for a, x in self.assets.items() if z in x["zones"]]
        rows = [(s, *self.level(s, fr, m)[:2]) for m in ("can", "here") for s in inside]
        n = len(inside)
        low = lambda rs: min(rs, key=lambda r: (r[1], not r[2])) if rs else (None, 0, False)
        c, a, t = low(rows[:n]), low(rows[n:]), self.target(z, fr)
        vs = {self.verdict(s, fr): s for s in reversed(inside)} or {"open": None}
        worst = next(k for k in ("gap", "setting", "fails", "check", "open", "measure", "reached") if k in vs)
        return {"subject": z, "fr": fr, "SL-T": t, "SL-C": c[1], "SL-C_known": c[2], "SL-A": a[1], "SL-A_known": a[2], "verdict": worst, "because_of": vs[worst]}


REQ_TRIED = {i for i, x in ITEM.items() if x["no"] and NUM[x["no"]]["class"] != "P"}
show = lambda lv, known: f"SL {lv}" if known else f"SL {lv}, more not tested" if lv else "not tested"


# ---------- people decide
def person(by, what):
    if by == "agent":
        raise Refused(f"only a person can {what}")


def set_type(v, a):
    w = World(v)
    x = w.assets.get(a.asset)
    if not x:
        raise Refused(f"no asset {a.asset}")
    t = types_of(a.types)
    if not t:
        raise Refused("name at least one of EDR, HDR, NDR, SAR")
    if {"SAR", "HDR"} <= set(t):
        raise Refused("software and the computer under it are two assets. Load the program as SAR with runs_on, and the computer as HDR")
    v.put("asset", a.asset, dict(x, types=t, typed={"by": a.by, "on": today().isoformat(), "reason": fault(a.reason)}), a.by, "person", f"type confirmed: {', '.join(t)}")
    v.setting("approvals", "{}")
    return t


def set_target(v, a):
    w = World(v)
    if a.zone not in w.zones:
        raise Refused(f"no zone or conduit {a.zone}")
    frs = list(FR) if a.fr.lower() == "all" else [x.upper().replace("FR", "").strip() for x in split(a.fr)]
    if any(f not in FR for f in frs):
        raise Refused("name FR 1 to FR 7, or all")
    fault(a.reason, 4)
    file, step = proof(a.evidence), v.db.execute("SELECT COALESCE(MAX(n), 0) FROM history").fetchone()[0]
    for f in frs:
        old = w.targets.get(f"{a.zone}|{f}", {})
        before = int(old.get("level", BASELINE))
        inside = [s for s, x in {**w.systems, **w.assets}.items() if a.zone in x["zones"]]
        failed = any(w.level(s, f, "here")[2] and any(b[1] in ("fail", "held", "partial") for b in w.level(s, f, "here")[2]) for s in inside)
        new = {"level": a.level, "by": a.by, "on": today().isoformat(), "reason": a.reason, "file": file, "before": before, "step": step, "after_a_failed_test": a.level < before and failed, "same_evidence": bool(old) and (old.get("file") or {}).get("sha256") == file["sha256"]}
        v.put("target", f"{a.zone}|{f}", new, a.by, "person", f"SL-T set from {before} to {a.level}")
    v.setting("approvals", "{}")
    return frs


def missing(w):
    """What has to be answered before the tests start: (stops the approval?, text)."""
    out = []
    if not w.assets or not w.zones or not w.systems:
        return [(True, "Load the zones, the systems and the assets first")]
    for z, x in w.zones.items():
        if x["safety"] == "?":
            out.append((True, f"{z}: does a protection work in this zone? Write yes or no in safety"))
        if x["trust"] is None and x["kind"] == "zone":
            out.append((True, f"{z}: how trusted is it, beside the others? Give a number in trust"))
        if x["kind"] == "zone" and not any(z in y["zones"] for y in (*w.systems.values(), *w.assets.values())):
            out.append((False, f"{z}: nothing is in this zone"))
        if not x["owner"]:
            out.append((False, f"{z}: nobody owns it"))
    for s, x in w.systems.items():
        if not x["zones"]:
            out.append((True, f"{s}: in which zone is it?"))
        m = w.members(s)
        if not m:
            out.append((True, f"{s}: no asset belongs to it"))
        else:
            have = {t for a in m for t in w.assets[a]["types"]}
            lost = [t for t in TYPES if t not in have]
            if lost:
                out.append((False, f"{s}: no {', '.join(lost)}. Usual here: " + "; ".join(SYSTEMS[x["profile"]]["usual"][t] for t in lost)))
    for a, x in w.assets.items():
        if not x.get("typed"):
            out.append((True, f"{a}: a person confirms the type" + (f" {', '.join(x['types'])}" if x["types"] else ", and nobody proposed one") + ", with: type"))
        if not x["systems"] or not w.zones_of(a):
            out.append((True, f"{a}: to which system and zone does it belong?"))
        if not x["version"]:
            out.append((True, f"{a}: which version? A result belongs to a version"))
        if not x["interfaces"]:
            out.append((False, f"{a}: which interfaces does it have? Without them, nobody sees which one was left out"))
        if "SAR" in x["types"] and not x["runs_on"]:
            out.append((False, f"{a}: on which computer does it run? That is an asset of its own"))
        if yes(x["runs_programs"]) and "HDR" not in x["types"]:
            out.append((False, f"{a}: it runs programs of others, so the HDR checks are needed, too"))
    return out


def approve(v, a):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    w = World(v)
    stop = [t for s, t in missing(w) if s]
    if stop:
        raise Refused("not ready:\n  " + "\n  ".join(stop))
    ok = json.loads(v.setting("approvals") or "{}")
    ok["functional-safety" if a.role else "owner"] = {"by": a.by, "on": today().isoformat()}
    v.setting("approvals", json.dumps(ok))
    v.log(a.by, "person", "plan approved" + (" as functional-safety" if a.role else ""), "plan", {"state": plan_state(w)})
    return approved(w)


def plan_state(w):
    return digest([w.zones, w.systems, w.assets, w.paths, w.targets, w.apart])


def approved(w):
    ok = json.loads(w.v.setting("approvals") or "{}")
    return "owner" in ok and ("functional-safety" in ok or not any(z["safety"] == "yes" for z in w.zones.values()))


# ---------- results
def record(v, w, s, items, r, faces, by, who):
    """One result for one or several items of one asset or system."""
    x = w.subject(s)
    if r["result"] not in RESULTS or r["as"] not in MODES or r["how"] not in ("read", "tried") or r["place"] not in PLACES:
        raise Refused(f"{s}: result is {', '.join(RESULTS)}; as is can or here; how is read or tried; place is {', '.join(PLACES)}")
    fault(r["observed"])
    if not r["where"].strip() or not r["version"].strip():
        raise Refused(f"{s}: say where it was seen, and with which version. A result without them does not count")
    mine = set(w.items(s)) | ({*adds(x["types"]), *LIB["common"]} if s in w.assets else set())
    bad = [i for i in items if i not in mine]
    if bad:
        raise Refused(f"{s} is {', '.join(x['types']) if s in w.assets else 'a system'}: {', '.join(bad)} does not belong to it")
    if r["how"] == "tried" and r["place"] == "running":
        raise Refused("in the running plant, things are only read. Try it on a copy, on a bench, at the factory, before the start or in a planned stop")
    if r["how"] == "tried" and (not r["approved_by"].strip() or by == "agent" and same(r["approved_by"], who)):
        raise Refused("a test that sends, loads or switches something needs the person who approved it: --approved-by")
    if r["as"] == "here" and r["place"] in ("copy", "bench", "factory"):
        raise Refused("SL-A is what was achieved as installed. A result from a copy, bench or factory belongs to SL-C: --as can")
    hand = [i for i in items if NUM.get(ITEM[i]["no"], {}).get("class") == "P"]
    if r["result"] == "pass" and hand and r["kind"] == "agent" and not r.get("person"):
        raise Refused(f"{', '.join(hand)}: a person does this by hand and records it")
    if r["result"] == "na" and by == "agent" and words(r["observed"]) < 5:
        raise Refused("say exactly why it does not apply. A person confirms it")
    if r["result"] == "deferred" and not (r["owner"] and r["until"]):
        raise Refused("a deferred test needs an owner and a date")
    if r["harm"] and r["harm"] not in HARM:
        raise Refused(f"harm is {', '.join(HARM)}")
    if r["harm"] and r["result"] == "pass":
        raise Refused("it does harm, so it did not pass")
    n = 0
    for i in items:
        no = ITEM[i]["no"]
        need = x["interfaces"] if s in w.assets and x["interfaces"] and no in NUM and NUM[no]["each_interface"] else ["-"]
        fs = faces or (need if need == ["-"] else [])
        if need != ["-"] and not fs:
            raise Refused(f"{s} {i}: on which interface? It has {', '.join(need)}. Each one is tested alone")
        lost = [f for f in fs if f not in need] if need != ["-"] else []
        if lost:
            raise Refused(f"{s} has no interface {', '.join(lost)}. It has {', '.join(x['interfaces'])}")
        key = f"{s}|{i}|{r['as']}"
        c = v.get("cell", key) or {}
        for f in fs if need != ["-"] else ["-"]:
            old = c.get(f) or []
            if old and old[-1]["result"] in ("fail", "partial") and r["result"] == "pass" and same(old[-1]["version"], r["version"]) and words(r["fixed"]) < 3:
                raise Refused(f"{s} {i}: it failed on {old[-1]['on']} with the same version. Say with --fixed what was changed since then")
            c[f] = old + [dict(r, who=who, step=v.db.execute("SELECT COALESCE(MAX(n), 0) FROM history").fetchone()[0] + 1)]
            n += 1
        v.put("cell", key, c, r["recorded_by"], by, f"{MODES[r['as']]} test: {r['result']}")
        w.cells[key] = c
    return n


def result(a, by, base=None, **more):
    g = lambda k: (getattr(a, k, None) or "").strip()
    r = {"result": a.result, "as": g("mode"), "how": g("how"), "place": g("place"), "where": g("where"), "version": g("version"), "observed": g("observed"), "approved_by": g("approved_by"), "harm": g("harm"), "fixed": g("fixed"), "owner": g("owner"),
         "until": day(a.until).isoformat() if g("until") else "", "on": (day(a.on) if g("on") else today()).isoformat(), "kind": by, "model": g("model"), "recorded_by": a.by, **more}
    if r["on"] > today().isoformat():
        raise Refused("a test cannot be in the future")
    return dict(r, file=proof(a.evidence, base))


def test(v, a, by):
    w = World(v)
    if a.item.upper() == "MEASURE":
        m = w.measures.get(a.subject)
        if not m:
            raise Refused(f"no measure {a.subject}")
        if a.result not in ("pass", "fail"):
            raise Refused("a measure passes or fails")
        if a.how != "tried" or a.place == "running" or not a.approved_by:
            raise Refused("a measure counts when somebody tried it, outside of the running plant, with --approved-by")
        rs = v.get("mtest", a.subject) or []
        v.put("mtest", a.subject, rs + [dict(result(a, by), who=a.by, what=digest([m["what"], m["for"], m["requirements"]]))], a.by, by, f"measure test: {a.result}")
        return 1
    if not approved(w):
        raise Refused("a person approves the zones, types and targets first, with approve. A result for the wrong type or level helps nobody")
    items = [item_id(x) for x in split(a.item)]
    return record(v, w, a.subject, items, result(a, by), split(a.interface), by, a.by)


def load_sheet(v, a, by):
    w, n, base, rows = World(v), 0, os.path.dirname(os.path.abspath(a.file)), []
    with open(a.file, encoding="utf-8-sig", newline="") as fh:
        got = [{str(k).strip().lower().replace(" ", "_"): (x or "").strip() for k, x in r.items() if k} for r in csv.DictReader(fh)]
    if not approved(w):
        raise Refused("a person approves the zones, types and targets first, with approve")
    full = [r for r in got if r.get("result")]
    v.db.execute("BEGIN")
    try:
        for r in full:
            who = r.get("tested_by") or a.by
            ns = argparse.Namespace(**{k: r.get(k, "") for k in ("result", "how", "place", "where", "version", "observed", "approved_by", "harm", "fixed", "owner", "until", "on", "evidence")}, mode=r.get("as", ""), model=getattr(a, "model", ""), by=a.by)
            ns.result = ns.result.lower()
            n += record(v, w, r["subject"], [item_id(r["item"])], result(ns, by, base, person=by == "agent" and who != a.by), split(r.get("interface", "").replace("-", "")) if r.get("interface") == "-" else split(r.get("interface", "")), by, who)
        v.db.execute("COMMIT")
    except BaseException:
        v.db.execute("ROLLBACK")
        raise
    return n, len(got)


def confirm(v, a):
    w, n = World(v), 0
    w.measures.get(a.subject) or w.subject(a.subject)
    if a.subject in w.measures:
        rs = v.get("mtest", a.subject) or []
        if not rs or rs[-1]["kind"] != "agent":
            raise Refused("nothing of an AI waits here")
        rs[-1]["confirmed"] = {"by": a.by, "on": today().isoformat()}
        v.put("mtest", a.subject, rs, a.by, "person", "confirmed")
        return 1
    for i in [item_id(x) for x in split(a.item)]:
        key = f"{a.subject}|{i}|{a.mode}"
        c = v.get("cell", key) or {}
        for rs in c.values():
            if rs[-1]["kind"] == "agent" and not rs[-1].get("confirmed"):
                if not os.path.exists(rs[-1]["file"]["path"]):
                    raise Refused(f"{i}: the evidence is gone")
                rs[-1]["confirmed"] = {"by": a.by, "on": today().isoformat()}
                n += 1
        if c:
            v.put("cell", key, c, a.by, "person", "confirmed")
    if not n:
        raise Refused("nothing of an AI waits here")
    return n


# ---------- every finding
def findings(w):
    out = []

    def add(rule, about, text, level="medium", ids=(), fix="", always=False, fr=""):
        out.append({"rule": rule, "about": about, "text": text, "level": level, "requirements": list(ids), "fix": fix, "always": always, "fr": fr, "decision": decided(w, about, rule) if always else None})
    grave = lambda s: "critical" if any(w.zones[z]["safety"] == "yes" for z in w.zones_of(s)) or s in w.systems and w.systems[s]["profile"] in ("SIS", "FGS") else "high"
    one = lambda s: grave(s) if grave(s) == "critical" else "medium"

    for a, x in w.assets.items():
        lack = [t for t, ok in (("a confirmed 4-2 type", x.get("typed")), ("a system", x["systems"]), ("a zone", w.zones_of(a))) if not ok]
        if lack:
            add("TYPE", a, f"it has no {', no '.join(t.split(' ', 1)[1] for t in lack)}", "high", fix="Name them. A person confirms the type", always=True)
        if {"SAR", "HDR"} <= set(x["types"]):
            add("HOST", a, "software and its computer are one asset here", fix="Make two assets, SAR and HDR")
        elif "SAR" in x["types"] and not x["runs_on"]:
            add("HOST", a, "nobody says on which computer it runs, so nobody tests that computer for it", fix="Load the computer as HDR, and name it in runs_on")
        elif "SAR" in x["types"] and "HDR" not in w.assets[x["runs_on"]]["types"] and "EDR" not in w.assets[x["runs_on"]]["types"]:
            add("HOST", a, f"it runs on {x['runs_on']}, and that is not typed as HDR", fix="Correct the type of the computer")
        if yes(x["runs_programs"]) and "HDR" not in x["types"]:
            add("PARTS", a, "it runs programs of others, and is not tested as HDR", fix="Confirm the type again, with HDR")
        if any(re.search(r"\bswitch|router|access point|firewall\b", f, re.I) for f in x["interfaces"]) and "NDR" not in x["types"]:
            add("PARTS", a, "it has a network part inside, and is not tested as NDR", fix="Confirm the type again, with NDR")
        zs = [z for z in x["zones"] if w.zones[z]["kind"] == "zone"]
        if len(zs) > 1 and "NDR" not in x["types"]:
            add("LEGS", a, f"it stands in {' and '.join(zs)}, and is no border device", "high", ["SR 5.1", "SR 5.2"], "Take one leg away, or put a border between them")
        safe = [s for s in x["systems"] if any(w.zones[z]["safety"] == "yes" for z in w.systems[s]["zones"])]
        if safe and len(safe) < len(x["systems"]):
            add("SHARE", a, f"a safety system ({', '.join(safe)}) shares it with {', '.join(s for s in x['systems'] if s not in safe)}", "critical", ["SR 5.1", "SR 5.4"], "Give the safety system its own, or a functional safety person shows that nothing can pass")
        if x["managed_from"]:
            top = max([w.zones[z]["trust"] or 0 for y in x["zones"] for z in (w.zones[y]["connects"] if w.zones[y]["kind"] == "conduit" else [y])] or [0])
            if (w.zones[x["managed_from"]]["trust"] or 0) < top:
                add("MANAGED", a, f"it is managed from {x['managed_from']}, which is less trusted than what it protects", "high", ["SR 5.2", "SR 2.1"], "Manage it from the more trusted side, or from an own management zone")
    for z, x in w.zones.items():
        if x["kind"] == "conduit":
            if not x["owner"]:
                add("OWNER", z, "nobody owns this conduit", ids=["SR 5.2"], fix="Name an owner")
            if not x["drawing"]:
                add("PATH", z, "this conduit stands in no approved drawing", "high", ["SR 5.1"], "Approve it with its drawing, or close it")
        if not x["secret"]:
            add("SECRET", z, "nobody named what has to stay confidential here", "low", ["SR 4.1"], "Name it, or write: nothing")
        if x["kind"] == "zone" and not x["worst"]:
            add("WORST", z, "the target level stands without the worst case that asks for it", ids=(), fix="Name the worst that can happen here, from the 3-2 risk assessment")
        for f in FR:
            t = w.targets.get(f"{z}|{f}")
            if t and t["after_a_failed_test"] and (t["same_evidence"] or t["level"] < t["before"]):
                add("LOWERED", z, f"FR {f}: the target went from {t['before']} to {t['level']} after a failed test, by {t['by']}: {t['reason']}", "high", fix="Show the new risk assessment to somebody who did not decide it", fr=f)
    zs = [z for z, x in w.zones.items() if x["kind"] == "zone"]
    if len(zs) > 1 and any(w.zones[z]["safety"] == "yes" for z in zs) and w.targets and len({tuple(w.target(z, f) for f in FR) for z in zs}) == 1:
        add("ONE", "all zones", "a person set targets, and every zone got the same, also the safety zone", fix="Ask for each zone what the worst is")
    place = lambda y: [y] if y in w.zones else w.zones_of(y)
    for p, x in w.paths.items():
        c, src, dst = w.zones.get(x["conduit"]), place(x["from"]), place(x["to"])
        ok = c and c["drawing"] and any(z in c["connects"] for z in src) and any(z in c["connects"] for z in dst)
        if set(src) & set(dst) and not x["conduit"] or ok:
            continue
        up = [z for z in dst if w.zones[z]["safety"] == "yes" and any(w.zones[y]["safety"] != "yes" for y in src)] + [z for z in src if w.zones[z]["safety"] == "yes" and any(w.zones[y]["safety"] != "yes" for y in dst)]
        what = f"{x['what']} from {x['from']} to {x['to']} " + ("uses no conduit" if not c else f"uses {x['conduit']}, which " + ("has no approved drawing" if not c["drawing"] else "does not connect these zones"))
        if up:
            add("SAFETY", p, what, "critical", ["SR 5.1", "SR 5.2"], "Close it. Only a functional safety person can allow it", always=True)
        else:
            add("PATH", p, what, "high", ["SR 5.1", "SR 5.2"], "Close it, or approve the conduit with its drawing")
    for m, x in w.measures.items():
        t = (w.mtests.get(m) or [None])[-1]
        lack = [s for s, bad in (("no owner", not x["owner"]), ("no end date", not x["until"]), (f"its date {x['until']} is over", x["until"] and x["until"] < today().isoformat()), ("no test", not t), ("the last test failed", t and t["result"] == "fail"),
                                 ("only prepared by an AI", t and t["kind"] == "agent" and not t.get("confirmed")), ("it was changed after the test", t and t["what"] != digest([x["what"], x["for"], x["requirements"]]))) if bad]
        if lack:
            add("MEASURE", m, f"{x['what']}, for {x['for']}: {', '.join(lack)}", one(x["for"]) if one(x["for"]) == "critical" else "high", x["requirements"], "Test it, and give it an owner and an end date", always=True)
        if x["depends_on"] and (same(x["depends_on"], x["for"]) or x["depends_on"] in w.assets and w.assets[x["depends_on"]].get("runs_on") == x["for"]):
            add("SAME", m, f"it depends on {x['depends_on']}, the thing that is weak", "high", x["requirements"], "Take a measure that works when that one fails")
    for c, x in w.claims.items():
        a = x["asset"]
        have = w.subject(a).get("version", "")
        if have and x["version"] and not same(have, x["version"]):
            add("CERT", c, f"{x['document']} is for version {x['version']}, and {a} has {have}", ids=(), fix="Ask the maker, and test this version")
        if x["conditions"] and not yes(x["conditions_met"]):
            add("CERTUSE", c, f"{x['document']} counts only with: {x['conditions']}. " + ("That is not so here" if x["conditions_met"].lower() == "no" else "Nobody says whether that is so here"), "high" if x["conditions_met"].lower() == "no" else "medium", fix="Set it as the certificate asks, or do not use the certificate")
        bare_ = [f for f, lv in x["says"].items() if lv and not any(w.cells.get(f"{a}|{i}|{m}") for i in w.items(a) if ITEM[i]["fr"] == f for m in MODES)]
        if bare_:
            add("CLAIM", c, f"{x['document']} says " + (f"SL {x['says']['1']} for everything" if len(bare_) == 7 and len(set(x["says"].values())) == 1 else ", ".join(f"SL {x['says'][f]} for FR {f}" for f in bare_)) + f". For {a}, nobody tested anything of it", "high", fix="Test it. Until then it is reported as not tested", always=True)
    for z in w.zones:
        held = [m for m, x in w.measures.items() if z in w.zones_of(x["for"])] + [k for k, d in w.decisions.items() if d["until"] >= today().isoformat() and k.split("|")[0] in {**w.assets, **w.systems} and z in w.zones_of(k.split("|")[0])]
        if len(held) >= 3:
            add("MANY", z, f"{len(held)} exceptions and measures hold this zone together: {', '.join(held[:8])}", "high", fix="Somebody looks at all of them at once, and says what is left when two fail")
    # results that say something by themselves
    sides = {}
    for key, c in w.cells.items():
        s, i, mode = key.split("|")
        if s not in w.assets and s not in w.systems:
            continue
        last = {f: rs[-1] for f, rs in c.items()}
        for f, r in last.items():
            if r["harm"] or i == "CCSC 1" and r["result"] == "fail":
                r = dict(r, harm=r["harm"] or "control")
                add("ESSENTIAL", s, f"{i}: it harms {HARM[r['harm']]}: {r['observed']}", "critical", [i], "Change the function, so that the plant goes on without it", always=True, fr=ITEM[i]["fr"])
        if len(last) > 1 or s in w.assets and w.assets[s]["interfaces"]:
            good, bad = [f for f, r in last.items() if r["result"] == "pass"], [f for f, r in last.items() if r["result"] in ("fail", "partial")]
            if good and bad:
                sides.setdefault((s, i, ", ".join(good), ", ".join(bad)), []).append(MODES[mode])
        n = sum(r["result"] == "fail" for rs in c.values() for r in rs)
        if n > 1 and all(r["result"] == "pass" for r in last.values()):
            add("REPEAT", s, f"{i}: it failed {n} times before it passed", "low", [i], "Look at what was changed, and try it once more by somebody else", fr=ITEM[i]["fr"])
        if any(w._one(w.subject(s), i, mode, r, s)[0] == "old version" for r in last.values()):
            add("OLD", s, f"{i} ({MODES[mode]}): the result belongs to an older version", ids=[i], fix="Test it again with this version", fr=ITEM[i]["fr"])
        if any(w._one(w.subject(s), i, mode, r, s)[0] == "read, not tried" for r in last.values()):
            add("READ", s, f"{i} ({MODES[mode]}): somebody read the setting, and nobody tried whether it refuses", "low", [i], "Try it on a copy or bench, as SL-C", fr=ITEM[i]["fr"])
    for (s, i, good, bad), ms in sides.items():
        add("INTERFACE", s, f"{i} ({' and '.join(ms)}): {good} meets it, and {bad} does not", one(s) if one(s) == "critical" else "high", [i], "Close the other way, or protect it in the same manner", always=True, fr=ITEM[i]["fr"])
    copies = {}
    for key, c in w.cells.items():
        a, i, _ = key.split("|")
        for rs in c.values():
            if a in w.assets:
                copies.setdefault((rs[-1]["file"]["sha256"], rs[-1]["file"]["file"]), {}).setdefault(i, set()).add(a)
    for (_, name), its in copies.items():
        its = {i: ss for i, ss in its.items() if len({tuple(w.assets[a]["systems"]) for a in ss}) > 1}
        if its:
            ss, ks = sorted(set().union(*its.values())), sorted(its, key=lambda i: order(i) if ITEM[i]["no"] else ([0], i))
            add("COPY", ss[0], f"the same evidence, {name}, stands for {', '.join(ss)} in different systems, in {len(ks)} requirements such as {', '.join(ks[:4])}", ids=ks[:4], fix="Test each one with its own settings")
    kin = {}
    for a, x in w.assets.items():
        if x["model"]:
            kin.setdefault((x["maker"].casefold(), x["model"].casefold()), []).append(a)
    for ss in kin.values():
        done = [a for a in ss if any(k.startswith(f"{a}|") and k.endswith("|here") for k in w.cells)]
        if len(ss) > 1 and done and len(done) < len(ss):
            add("SAMPLE", ss[0], f"{', '.join(done)} was tested as installed, and {', '.join(a for a in ss if a not in done)} of the same model was not", fix="Read the settings of each one")
    # the levels
    for s in (*w.assets, *w.systems):
        by_no = {}
        for f in FR:
            t, vd = w.target(s, f), w.verdict(s, f)
            if vd in ("setting", "gap", "fails", "check"):
                for i, st, why in w.level(s, f, "here")[2] or w.level(s, f, "can")[2]:
                    if ITEM[i]["level"] <= t and st in ("fail", "partial", "held") or vd == "check" and ITEM[i]["level"] <= t:
                        by_no.setdefault((ITEM[i]["no"], vd, f), []).append((i, st, why))
            if vd == "check" and not any(k[2] == f for k in by_no):
                by_no[f"FR {f}", vd, f] = []
        for (no, vd, f), xs in by_no.items():
            own = [x for x in xs if x[1] != "held"]
            if xs and not own:
                hide = [x for x in xs if w.state(s, x[0], "here")[0] == "pass"]
                if hide:
                    add("HIDE", s, f"{hide[0][0]}: the system passed its own test, and {hide[0][2]} below it", one(s), [hide[0][0]], "Correct the component. The strong one in front can be gone tomorrow", fr=f)
                continue
            first = min([ITEM[x[0]]["level"] for x in own] or [2])
            add("LEVEL", s, (f"{', '.join(x[0] for x in own)} ({ITEM[own[0][0]]['name']}): {own[0][2]}. " if own else f"{no}: ") + f"SL-T {w.target(s, f)}, SL-C {show(*w.level(s, f, 'can')[:2])}, SL-A {show(*w.level(s, f, 'here')[:2])}. {VERDICT[vd][0]}",
                grave(s) if first == 1 else one(s), [x[0] for x in own], VERDICT[vd][1], fr=f)
    for s in w.systems:
        below = {ITEM[q]["no"] for a in w.members(s) for q in w.items(a)}
        loose = [i for i in SR_ITEMS if ITEM[i]["level"] <= w.target(s, ITEM[i]["fr"]) and ITEM[i]["no"] in below and w.state(s, i, "here")[0] == "not tested" and not w.held(s, i, "here")]
        if loose:
            add("TOGETHER", s, f"every component passes {', '.join(loose[:4])}{f' and {len(loose) - 4} more' if len(loose) > 4 else ''}, and nobody tried the system as a whole", ids=loose, fix="Test the system from one end to the other")
        site = [i for i in SR_ITEMS if ITEM[i]["level"] <= w.target(s, ITEM[i]["fr"]) and w.state(s, i, "can")[0] == "pass" and w.state(s, i, "here")[0] == "not tested"]
        if site:
            add("SITE", s, f"{len(site)} requirements passed before the installation, and nobody tested them again as installed: {', '.join(site[:5])}{' ...' if len(site) > 5 else ''}", ids=site, fix="Test them again as installed")
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(out, key=lambda x: (bool(x["decision"]), not x["always"], rank[x["level"]]))


def decided(w, about, rule):
    d = w.decisions.get(f"{about}|{rule}")
    return d if d and d["until"] >= today().isoformat() and d["state"] == about_state(w, about) else None


def about_state(w, s):
    """A decision ends when the thing changes."""
    x = w.assets.get(s) or w.systems.get(s) or w.zones.get(s) or w.paths.get(s) or w.measures.get(s)
    return digest([x, sorted((k, [r["on"] + r["observed"] for rs in c.values() for r in rs if r["harm"]]) for k, c in w.cells.items() if k.split("|")[0] == s and any(r["harm"] for rs in c.values() for r in rs))])


def decider(w, xs):
    """The role that can decide otherwise, or "" for nobody. In a safety zone, and for a protection, it is functional safety."""
    need = ALWAYS[xs[0]["rule"]][1]
    s = w.measures[xs[0]["about"]]["for"] if xs[0]["about"] in w.measures else xs[0]["about"]
    safe = any("a protection" in x["text"] for x in xs if x["rule"] == "ESSENTIAL") or s in {**w.assets, **w.systems} and any(w.zones[z]["safety"] == "yes" for z in w.zones_of(s))
    return need and ("functional-safety" if safe else need)


def decide(v, a):
    w = World(v)
    hit = [x for x in findings(w) if x["about"] == a.subject and x["rule"] == a.rule]
    if not hit:
        raise Refused(f"{a.subject} has no finding {a.rule}")
    need = decider(w, hit)
    if not need:
        raise Refused(f"nobody can decide {a.rule} away. It stays open until it is done")
    if a.role != need:
        raise Refused(f"the {need.replace('-', ' ')} person decides this: --role {need}")
    until = day(a.until)
    if not today() < until <= today() + dt.timedelta(days=400):
        raise Refused("a decision ends within 13 months")
    v.put("decision", f"{a.subject}|{a.rule}", {"by": a.by, "role": a.role, "on": today().isoformat(), "until": until.isoformat(), "reason": fault(a.reason, 5), "file": proof(a.evidence), "state": about_state(w, a.subject)}, a.by, "person", f"decided: {a.rule} until {until}")


def first(w):
    """What to fix first: the requirement of an asset that holds down most levels."""
    out = {}
    for s in w.systems:
        for f in FR:
            for i in [i for i in SR_ITEMS if ITEM[i]["fr"] == f and ITEM[i]["level"] <= w.target(s, f)]:
                for a, q, st, why in w.held(s, i, "here"):
                    if st in ("fail", "partial"):
                        out.setdefault((a, ITEM[q]["no"]), {"why": why, "holds": set(), "items": set()})
                        out[a, ITEM[q]["no"]]["holds"].add(f"{s} {i}")
                        out[a, ITEM[q]["no"]]["items"].add(q)
    safe = lambda a: any(w.zones[z]["safety"] == "yes" for z in w.zones_of(a))
    return sorted(((a, no, x) for (a, no), x in out.items()), key=lambda y: (not safe(y[0]), -len({h.split()[0] for h in y[2]["holds"]}), -len(y[2]["holds"]), [int(n) for n in y[1].split(".")]))


# ---------- own conditions
def own_state(w, fs, answers):
    """{RQT: (state, what was seen)}: found, look right, answered, prepared, open."""
    by_rule, out = {}, {}
    for x in fs:
        if not x["decision"]:
            by_rule.setdefault(x["rule"], []).append(x)
    ran = bool(w.cells)
    for i, o in OWN.items():
        hit = by_rule.get(o["rule"], []) if o["rule"] else []
        if i == "RQT-37":
            hit = by_rule.get("INTERFACE", [])
        if o["rule"] == "ESSENTIAL":
            no = {"RQT-09": ("1.11", "2.5", "2.6", "2.7"), "RQT-10": ("5.2",)}.get(i)
            hit = [x for x in hit if not no or any(ITEM[r]["no"] in no for r in x["requirements"])]
        an = answers.get(i)
        if hit:
            out[i] = "found", "; ".join(dict.fromkeys(f"{x['about']}: {x['text']}" for x in hit[:3])) + (f" and {len(hit) - 3} more" if len(hit) > 3 else "")
        elif an and an["answer"] == "no":
            out[i] = "found", an["observed"]
        elif an and an["answer"] in ("yes", "na"):
            out[i] = ("answered" if an["kind"] == "person" or an.get("agreed") else "prepared"), an["observed"]
        elif an:
            out[i] = "open", "nobody knows: " + an["observed"]
        elif o["how"] == "records" and ran:
            out[i] = "look right", "the records show nothing against it"
        else:
            out[i] = "open", "ask the people who work with it"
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
def near(no):
    return [f"{c} {CROSS['names']['NIST SP 800-53 Rev. 5'].get(c, '')}".strip() for c in CROSS["closest"]["numbers"].get(no, [])]


def crosswalk(ids):
    """[{standard, requirement}] with ID and official name."""
    out = []
    for i in ids:
        x = ITEM.get(i)
        if not x or not x["no"]:
            continue
        mates = [r for r in REQ if no_of(r) == x["no"] and REQ[r]["standard"] != x["std"] and (x["std"] == "4-2" or r.startswith("CR"))]
        out += [{"standard": STD[x["std"]], "requirement": f"{x['req']} {REQ[x['req']]['name']}" + (f", RE {x['re']} {x['name']}" if x["re"] else "")}]
        out += [{"standard": STD[REQ[r]["standard"]], "requirement": f"{r} {REQ[r]['name']}"} for r in mates]
        out += [{"standard": "NIST SP 800-53 Rev. 5", "requirement": c} for c in near(x["no"])]
    return list({json.dumps(x, sort_keys=True): x for x in out}.values())


def cross_text(ids):
    got = {}
    for x in crosswalk(ids):
        got.setdefault(x["standard"], []).append(x["requirement"])
    return " | ".join(f"{k}: {'; '.join(y)}" for k, y in got.items())


# ---------- files
def write(path, head, rows):
    plain = lambda x: "'" + x if isinstance(x, str) and x[:1] in "=+@\t" and x else x       # a spreadsheet must not run it
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        c = csv.writer(fh)
        c.writerow(head)
        c.writerows([[plain(x) for x in r] for r in rows])


def sheets(w, out, only):
    """One sheet for each asset and system: every item up to its target, for SL-C and SL-A."""
    exposure.keep_private(out)
    n = {}
    for s in only or [*w.assets, *w.systems]:
        x, rows, asset = w.subject(s), [], s in w.assets
        for i in sorted(w.items(s), key=lambda i: (order(i)[0], i)):
            it = ITEM[i]
            if it["level"] > w.target(s, it["fr"]):
                continue
            q, faces = NUM[it["no"]], x["interfaces"] if asset and x["interfaces"] and NUM[it["no"]]["each_interface"] else ["-"]
            shows = " | ".join(f"{t}: {q['for'][t]}" for t in x["types"] if t in q["for"]) if asset else SYSTEMS[x["profile"]]["asks"][int(it["fr"]) - 1]
            for m in MODES:
                for f in faces:
                    if w.state(s, i, m)[0] not in ("pass", "na"):
                        rows.append([s, i, it["name"], f"SL {it['level']}", m, f, q["never"], shows, q["read"], q["try"], "", "", "tried" if m == "can" else "read", "", "", x.get("version", ""), "", "", "", "", "", "", "", ""])
        if asset:
            rows += [[s, r, REQ[r]["name"], "", "here", "-", NUM[no_of(r)]["never"], " | ".join(f"{t}: {NUM[no_of(r)]['for'][t]}" for t in x["types"] if t in NUM[no_of(r)]["for"]) + " (what this component adds to the system)", NUM[no_of(r)]["read"], NUM[no_of(r)]["try"], "", "", "read", "", "", x["version"], "", "", "", "", "", "", "", ""] for r in adds(x["types"]) if w.state(s, r, "here")[0] not in ("pass", "na")]
            rows += [[s, c, t, "", "here", "-", t, "", "", "", "", "", "tried", "", "", x["version"], "", "", "", "", "", "", "", ""] for c, t in LIB["common"].items() if w.state(s, c, "here")[0] not in ("pass", "na")]
        write(os.path.join(out, f"test-sheet-{re.sub(r'[^A-Za-z0-9_.-]', '_', s)}.csv"), SHEET, rows)
        n[s] = len(rows)
    return n


def walk(w, path):
    exposure.keep_private(os.path.dirname(os.path.abspath(path)))
    st, page, g = own_state(w, findings(w), w.v.all("answer")), ["# Can this happen here?", "", "Ask the people who work with it, at the place. `yes` means that it cannot happen, and needs evidence. `no` means that it can.", ""], None
    n = 0
    for i, o in OWN.items():
        if st[i][0] in ("open", "look right"):
            if o["group"] != g:
                g = o["group"]
                page += ["", f"## {g}", ""]
            page.append(f"- **{i}** {o['never']}." + (" The records show nothing against it. Is that right?" if st[i][0] == "look right" else ""))
            n += 1
    page += ["", "## For each system", ""]
    for s, x in w.systems.items():
        p = SYSTEMS[x["profile"]]
        page += [f"### {s}: {x['what']} ({x['type']})", "", f"Must go on, whatever happens: {p['must_go_on']}.", ""] + [f"- FR {f} {FR[f]}: {q}" for f, q in zip(FR, p["asks"])] + [""]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(page) + "\n")
    return n


# ---------- the other skills
def collect(v, a, by):
    """checks.csv or never-list.csv of other skills. What failed there counts here until somebody tests it again. What passed is supporting evidence."""
    w, out = World(v), []
    for path in a.checks or []:
        with open(path, encoding="utf-8-sig", newline="") as fh:
            rows = [{str(k).strip().lower().replace(" ", "_"): (x or "").strip() for k, x in r.items() if k} for r in csv.DictReader(fh)]
        for r in rows:          # never-list.csv of the logic skill says id and element
            if "element" in r and "part" not in r:
                r["part"], r["check"] = (r["element"].split() or [""])[0], r.get("id", "")
        need = {"part", "check", "state", "crosswalk"}
        if not rows or not need <= set(rows[0]):
            raise Refused(f"{path}: this needs the columns {', '.join(sorted(need))}, as in checks.csv of the device, application, model and agent skills, and never-list.csv of the logic skill")
        got, lost = {}, set()
        for r in rows:
            hit = [s for s, x in w.assets.items() if s == r["part"] or any(fnmatch.fnmatch(r["part"], p) for p in x["works"])]
            nos = {n for t, n in re.findall(r"\b(SR|CR|EDR|HDR|NDR|SAR) (\d\.\d{1,2})\b", r["check"] + " " + r["crosswalk"]) if n in NUM}
            if not hit:
                lost.add(r["part"])
            bad = r["state"].lower() in ("happens", "fail", "failed", "broken", "differs", "found", "problem")
            good = r["state"].lower() in ("shown", "pass", "passed", "works", "confirmed", "supporting evidence")
            exact = re.fullmatch(r"(SR|CR|EDR|HDR|NDR|SAR) \d\.\d{1,2}", r["check"])
            for s in hit:
                for n in ({no_of(r["check"])} if exact else nos) if bad or good else ():
                    k = f"{s}|{n}"
                    if k not in got or bad and got[k]["state"] != "fail":
                        got[k] = {"state": "fail" if bad and (exact or len(nos) <= 3) else "doubt" if bad else "support", "from": os.path.basename(os.path.dirname(os.path.abspath(path))) + "/" + r["check"], "why": (r.get("why") or r.get("must_never_happen") or r["check"])[:200], "on": today().isoformat()}
        for k, x in got.items():
            x["step"] = v.db.execute("SELECT COALESCE(MAX(n), 0) FROM history").fetchone()[0] + 1
            old = v.get("other", k)
            if not old or {q: y for q, y in old.items() if q not in ("on", "step")} != {q: y for q, y in x.items() if q not in ("on", "step")}:
                v.put("other", k, x, a.by, by, f"collected: {x['state']}")
        c = [x["state"] for x in got.values()]
        out.append(f"{os.path.basename(path)}: {c.count('fail')} failed, {c.count('doubt')} to look at, {c.count('support')} with supporting evidence" + (f". NOBODY has {', '.join(sorted(lost)[:8])}: write it into works of the asset" if lost else ""))
    if a.criteria:
        n = 0
        for r in table(a.criteria, "criteria", "id", "text"):
            ids = [item_id(x) for x in split(r.get("requirements", ""))] or list(dict.fromkeys(m.group(0) for m in re.finditer(r"\b(?:SR|CR|EDR|HDR|NDR|SAR) \d\.\d{1,2}(?: RE \d)?\b", r["text"]) if m.group(0) in ITEM))
            x = {"id": r["id"], "text": r["text"], "kind": r.get("kind", ""), "priority": r.get("priority", ""), "requirements": ids}
            if r.get("kind", "security") in ("security", "requirement") and v.get("criterion", r["id"]) != x:
                v.put("criterion", r["id"], x, a.by, by, "criterion collected")
                n += 1
        loose = [i for i, x in v.all("criterion").items() if not x["requirements"]]
        out.append(f"{n} criteria" + (f". Say in a column requirements which ones belong to {', '.join(loose[:8])}" if loose else ""))
    return out


def criterion_results(w):
    out = []
    for i, c in w.v.all("criterion").items():
        st = []
        for s in (*w.assets, *w.systems):
            st += [(s, q, *w.whole(s, q, "here")) for q in c["requirements"] if q in w.items(s)]
        res = "not tested" if not st else "fail" if any(x[2] in ("fail", "partial", "held") for x in st) else "pass" if all(x[2] in ("pass", "na", "measure") for x in st) else "not tested"
        out.append([i, res, "; ".join(f"{s} {q}: {y}" for s, q, y, _ in st if y not in ("pass", "na"))[:400] or ("no requirement was named for it" if not c["requirements"] else "each asset and system meets it"), c["text"]])
    return out


def approvals(a):
    """Every approval and decision on a POA&M, beside the list of people and roles."""
    people = table(a.people, "roles", "who", "role")
    t, out = Tracker(a.poam), []
    for r in attribution.poam(t):
        if not r["decision"]:
            continue
        mine = [p for p in people if same(p["who"], r["who"]) or same(p.get("deputy", ""), r["who"])]
        live = [p for p in mine if not p.get("until") or p["until"] >= r["when"][:10]]
        roles = {x.strip().lower() for p in live for x in split(p["role"])}
        want = {"approver", "owner", "releaser", "functional-safety", "process-owner"} if re.search(r"approv|allow|accept|clos|risk", r["what"], re.I) else None
        bad = "an AI decided. Was that allowed?" if r["human_or_ai"] == "AI" else "a script or shared account" if any(p.get("account", "person").lower() not in ("", "person") for p in live) else "not on the list of people" if not mine else "had no role on that day" if not live else f"is {', '.join(sorted(roles))}, and may not approve" if want and not roles & want else ""
        out.append((r, bad))
    return out


@attribution.traced
def share(v, out):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    exposure.keep_private(out)
    w, n = World(v), {}
    fs = [x for x in findings(w) if not x["decision"]]
    prio = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}

    def put(name, head, rows):
        write(os.path.join(out, name), head, rows)
        n[name] = len(rows)
    subj = [*w.assets, *w.systems]
    names = lambda s: f"{s} ({w.subject(s)['what']})"
    done = [(s, i, m, *w.whole(s, i, m)) for s in subj for i in w.items(s) if ITEM[i]["level"] <= w.target(s, ITEM[i]["fr"]) for m in MODES]
    put("levels.csv", ["subject", "kind", "type", "zones", "fr", "official_name", "SL-T", "SL-C", "SL-C_shown", "SL-A", "SL-A_shown", "result"], [[r["subject"], k, t, ";".join(w.zones_of(r["subject"])), f"FR {f}", FR[f], r["SL-T"], r["SL-C"], "yes" if r["SL-C_known"] else "more not tested", r["SL-A"], "yes" if r["SL-A_known"] else "more not tested", r["verdict"]]
        for s, k, t in [(s, "asset", ";".join(w.assets[s]["types"])) for s in w.assets] + [(s, "system", w.systems[s]["profile"]) for s in w.systems] + [(z, w.zones[z]["kind"], "") for z in w.zones] for f in FR for r in [w.zone_row(s, f) if s in w.zones else w.row(s, f)]])
    put("results-for-quality-assurance.csv", ["id", "result", "why", "criterion"], criterion_results(w))
    put("requirements-for-verification.csv", ["id", "text", "kind", "priority", "level", "crosswalk"], [[f"{s}-{i.replace(' ', '-')}", f"{names(s)}: this shall never happen: {NUM[ITEM[i]['no']]['never']}.", "security", "critical" if any(w.zones[z]["safety"] == "yes" for z in w.zones_of(s)) else "high" if ITEM[i]["level"] == 1 else "medium", ITEM[i]["level"], cross_text([i])] for s in subj for i in w.items(s) if not ITEM[i]["re"] and ITEM[i]["level"] <= w.target(s, ITEM[i]["fr"])])
    put("work-for-verification.csv", ["id", "work", "who", "result", "priority", "crosswalk"], [[f"{s}|{i}|{m}", f"{names(s)}: {i} {ITEM[i]['name']}, {MODES[m]}. {NUM[ITEM[i]['no']]['try']}", rs[-1]["who"], rs[-1]["observed"], "critical" if any(w.zones[z]["safety"] == "yes" for z in w.zones_of(s)) else "high", cross_text([i])]
        for s, i, m, st, _ in done if st == "pass" for rs in list(w.cells.get(f"{s}|{i}|{m}", {}).values())[:1]])
    put("zones-and-conduits.csv", ["id", "what", "kind", "trust", "safety", "connects", "must_stay_confidential", "owner", "worst", "systems", "assets"], [[z, x["what"], x["kind"], x["trust"], x["safety"], ";".join(x["connects"]), x["secret"], x["owner"], x["worst"], ";".join(s for s, y in w.systems.items() if z in y["zones"]), ";".join(a for a in w.assets if z in w.zones_of(a))] for z, x in w.zones.items()])
    put("requirements-for-controls.csv", ["standard", "requirement", "name", "class", "action", "owner", "items"], [[STD["4-2"] if s in w.assets else STD["3-3"], r, REQ[r]["name"], "", "", "", ""] for r, s in {ITEM[i]["req"]: x["about"] for x in fs if x["rule"] == "LEVEL" for i in x["requirements"] if x["about"] in {**w.assets, **w.systems} for s in [x["about"]]}.items()])
    put("settings-to-correct.csv", ["asset", "maker", "model", "version", "requirement", "official_name", "seen", "what_this_type_shows"], [[x["about"], *(w.assets[x["about"]][k] for k in ("maker", "model", "version")), i, ITEM[i]["name"], w.state(x["about"], i, "here")[1], " | ".join(NUM[ITEM[i]["no"]]["for"].get(t, "") for t in w.assets[x["about"]]["types"])] for x in fs if x["rule"] == "LEVEL" and VERDICT["setting"][0] in x["text"] and x["about"] in w.assets for i in x["requirements"]])
    todo_ = [(s, i, m) for s, i, m, st, _ in done if st in OPEN or st == "component not tested"]
    put("test-cases-for-fat-and-sat.csv", ["id", "part", "must_never_happen", "how", "expected", "checks", "consequence", "not_by", "where", "approved_by", "result", "seen", "by", "evidence"], [[f"{s}|{i}|{m}", names(s), NUM[ITEM[i]["no"]]["never"], NUM[ITEM[i]["no"]]["try"], "It is refused, recorded and reported, and control goes on", i, w.zones[w.zones_of(s)[0]]["worst"] if w.zones_of(s) else "", "", "factory, bench or copy" if m == "can" else "installed, before the start or in a planned stop", "", "", "", "", ""] for s, i, m in todo_ if w.state(s, i, m)[0] in OPEN])
    deep = {"3.1": "changed, repeated and late messages", "3.5": "wrong, empty, long and impossible values", "3.6": "loss of each partner and cable", "3.7": "each kind of error", "3.8": "old and repeated sessions", "7.1": "load step by step", "7.2": "all security functions at the same time"}
    put("cases-for-dynamic-testing.csv", ["id", "part", "requirement", "official_name", "what", "watch", "never_in", "crosswalk"], [[f"{s}|{no}", names(s), r, REQ[r]["name"], t, "cycle time, outputs, alarms and the view of the operator", "the running plant", cross_text([r])] for s in subj for no, t in deep.items() for r in [next((ITEM[i]["req"] for i in w.items(s) if ITEM[i]["no"] == no), None)] if r and w.state(s, r, "can")[0] != "pass"])
    put("cases-for-corrective-action.csv", ["id", "kind", "what", "when", "where", "parts", "lens", "severity", "events", "poam", "crosswalk"], [[f"{x['about']}-{x['rule']}-{digest([x['text']])[:6]}", "safety-gap" if x["level"] == "critical" else "failed-test", (f"{x['about']}" + (f" in {', '.join(w.zones_of(x['about']))}" if x["about"] in {**w.assets, **w.systems} else "") + f": {x['text']}")[:400], today().isoformat(), "", "", ("safety;" if x["level"] == "critical" else "") + "quality;security", prio[x["level"]], "", "", cross_text(x["requirements"])] for x in fs if x["always"] or x["level"] in ("critical", "high")])
    put("editions.csv", ["standard", "edition", "note"], [[x["standard"], x["edition"], x["note"]] for x in LIB["editions"]])
    return n


# ---------- the POA&M
def finding(v, x):
    c = cross_text(x["requirements"])
    f = {"fingerprint": digest([v.setting("project"), "iec62443", x["rule"], x["about"], x["requirements"][:1] if x["rule"] in ("LEVEL", "ESSENTIAL", "INTERFACE", "HIDE") else x["fr"]])[:16], "rule": f"IEC-{x['rule']}", "title": (f"{x['about']}: {x['text']}" + (". Always a finding" if x["always"] else ""))[:300], "file": x["about"], "line": 0}
    return dict(f, crosswalk=c) if c else f


QUIET = ("TOGETHER", "SITE", "READ")       # work that is still to do, and no mistake of somebody


def push(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    w, t, out = World(v), Tracker(a.poam), []
    st = own_state(w, [], v.all("answer"))
    todo_ = [(finding(v, x), x["level"]) for x in findings(w) if not x["decision"] and x["rule"] not in QUIET]
    todo_ += [({"fingerprint": digest([v.setting("project"), "iec62443", i])[:16], "rule": "IEC-OWN", "title": f"{i} {OWN[i]['never']}: {t_}"[:300], "file": "plant", "line": 0}, "medium") for i, (s, t_) in st.items() if s == "found"]
    for f, lv in todo_:
        r = t.seen(f, a.by, by, test_result="confirmed", suggested=lv)
        i = t.item(f["fingerprint"])
        if lv == "critical" and i["safety"] != "yes":
            t.impact(f["fingerprint"], a.by, by, "it is in a safety zone, or harms an essential function", safety="yes", security="yes")
        out.append(f"{label(i['id'])}: {r}, {f['title'][:180]}")
    return out


# ---------- what is open, and the report
def todo(w):
    out = []
    if not approved(w):
        out += [("person" if s else "ask", t) for s, t in missing(w)]
        if not any(s for s, _ in missing(w)):
            out.append(("person", "approve the zones, types and targets" + (", also with --role functional-safety" if any(z["safety"] == "yes" for z in w.zones.values()) else "")))
        return out
    out += [("always" if x["always"] else "found", f"{x['about']} {x['rule']}: {x['text']}") for x in findings(w) if not x["decision"]]
    n = {}
    for s in (*w.assets, *w.systems):
        for i in w.items(s):
            for m in MODES:
                st = w.state(s, i, m)[0]
                if ITEM[i]["level"] <= w.target(s, ITEM[i]["fr"]) and st in OPEN:
                    n.setdefault((s, m, st), []).append(i)
    out += [("confirm" if st == "prepared" else "test", f"{s} {MODES[m]}: {len(x)} {st}: {', '.join(x[:6])}{' ...' if len(x) > 6 else ''}") for (s, m, st), x in n.items()]
    out += [("test", f"{a}: {c} {t}") for a in w.assets for c, t in LIB["common"].items() if w.state(a, c, "here")[0] not in ("pass", "na")]
    st = own_state(w, findings(w), w.v.all("answer"))
    k = [i for i, x in st.items() if x[0] in ("open", "prepared")]
    if k:
        out.append(("ask", f"{len(k)} own conditions need an answer; see walk"))
    return out


@attribution.traced
def report(v, out):
    exposure.keep_private(out)
    w, bad, c = World(v), v.problems(), cell
    fs, st = findings(w), own_state(World(v), findings(w), v.all("answer"))
    live = [x for x in fs if not x["decision"]]
    zr = {z: [w.zone_row(z, f) for f in FR] for z in w.zones}
    rows = {s: [w.row(s, f) for f in FR] for s in (*w.systems, *w.assets)}
    good = approved(w) and not bad and not live and all(r["verdict"] in ("reached", "measure") for x in (*zr.values(), *rows.values()) for r in x) and not any(x[0] in ("found", "open", "prepared") for x in st.values())
    every = [r for x in rows.values() for r in x]
    cnt = {k: sum(r["verdict"] == k for r in every) for k in VERDICT}
    sl = lambda r, k: f"{r[k]}" if r[k + "_known"] else f"{r[k]}+" if r[k] else "?"
    page = [f"# ISA/IEC 62443-3-3 and 4-2 test report: {v.setting('project')}", "", f"{now()}. **" + ("Every zone reaches its target, shown by tests here." if good else f"{'' if approved(w) else 'THE PLAN IS NOT APPROVED. '}{len(live)} findings, {sum(x['always'] for x in live)} of them are always a finding. Of {len(every)} levels, {cnt['reached']} reach the target, {cnt['measure']} only with a measure outside, {cnt['setting'] + cnt['gap'] + cnt['fails'] + cnt['check']} do not, and {cnt['open']} are open.") + "**", "",
            "SL-T is the target. SL-C is what the product can do with the right settings. SL-A is what was achieved as installed. `3+` means that 3 is shown and nobody tested more, and `?` that nobody tested enough for any level. SL 3 is the minimum baseline, until a named person sets another level.", ""]
    page += ["## Zones and conduits", "", "| Zone | " + " | ".join(f"FR {f}<br>T / C / A" for f in FR) + " |", "|---|" + "---|" * 7]
    page += [f"| **{z}** {c(w.zones[z]['what'])}{', safety' if w.zones[z]['safety'] == 'yes' else ''} | " + " | ".join(f"{r['SL-T']} / {sl(r, 'SL-C')} / {sl(r, 'SL-A')}<br>{r['verdict']}" for r in x) + " |" for z, x in zr.items()]
    page += ["", ", ".join(f"FR {f} {n}" for f, n in FR.items()) + ".", "", "| Word | Means | What follows |", "|---|---|---|"] + [f"| {k} | {a} | {b} |" for k, (a, b) in VERDICT.items()]
    al = [x for x in fs if x["always"]]
    page += ["", "## Always a finding", ""] + (["| Where | Rule | What was seen | Decided |", "|---|---|---|---|"] + [f"| {c(x['about'])} | {x['rule']} | {c(x['text'])} | " + (f"{c(x['decision']['by'])} ({x['decision']['role']}) until {x['decision']['until']}: {c(x['decision']['reason'])}" if x["decision"] else "open. " + {"": "Nobody can decide it away", "owner": "The owner can decide"}.get(decider(w, [x]), "The functional safety person can decide")) + " |" for x in al] if al else ["None."])
    fi = first(w)
    if fi:
        page += ["", "## What to correct first", "", "The first line opens most system requirements, and safety zones come first.", "", "| | Component | Number | What was seen | Holds down |", "|---|---|---|---|---|"] + [f"| {n} | {a} {c(w.assets[a]['what'])} | {', '.join(sorted(x['items'], key=order))} | {c(x['why'])} | {c(', '.join(sorted(x['holds'])[:6]))}{' ...' if len(x['holds']) > 6 else ''} |" for n, (a, no, x) in enumerate(fi[:25], 1)]
    rest = [x for x in fs if not x["always"]]
    page += ["", "## All other findings", ""] + (["| Where | Level | What was seen | What to do | Crosswalk |", "|---|---|---|---|---|"] + [f"| {c(x['about'])} | {x['level']} | {c(x['text'])} | {c(x['fix'])} | {c(cross_text(x['requirements'][:3]))} |" for x in rest] if rest else ["None."])
    page += ["", "## Systems", ""]
    for s, x in w.systems.items():
        p = SYSTEMS[x["profile"]]
        page += [f"### {s}: {c(x['what'])}", "", f"{x['type']}, tested as {x['profile']}: {p['name']}. Must go on, whatever happens: {p['must_go_on']}. Components: {', '.join(w.members(s)) or 'none'}.", "", "| | SL-T | SL-C | SL-A | Result | Asked at this kind of system |", "|---|---|---|---|---|---|"] + [f"| FR {r['fr']} {FR[r['fr']]} | {r['SL-T']} | {sl(r, 'SL-C')} | {sl(r, 'SL-A')} | {r['verdict']} | {c(q)} |" for r, q in zip(rows[s], p["asks"])] + [""]
    page += ["## Components", "", "| Component | Type | Version | System, zone | " + " | ".join(f"FR {f}<br>T / C / A" for f in FR) + " |", "|---|---|---|---|" + "---|" * 7]
    page += [f"| **{a}** {c(x['what'])} | {', '.join(x['types'])}{'' if x.get('typed') else ' **not confirmed**'} | {c(' '.join(filter(None, (x['maker'], x['model'], x['version']))))} | {', '.join(x['systems'])}; {', '.join(w.zones_of(a))} | " + " | ".join(f"{r['SL-T']} / {sl(r, 'SL-C')} / {sl(r, 'SL-A')}<br>{r['verdict']}" for r in rows[a]) + " |" for a, x in w.assets.items()]
    tg = [(k, t) for k, t in w.targets.items()]
    page += ["", "## Targets that a person set", ""] + (["| Zone | FR | From | To | Who | When | Why | Evidence |", "|---|---|---|---|---|---|---|---|"] + [f"| {k.split('|')[0]} | {k.split('|')[1]} | {t['before']} | {t['level']} | {c(t['by'])} | {t['on']} | {c(t['reason'])} | {c(t['file']['file'])} |" for k, t in tg] if tg else ["None. SL 3 counts everywhere."])
    if w.measures:
        page += ["", "## Compensating countermeasures", "", "| Measure | For | Requirements | Owner, until | Counts |", "|---|---|---|---|---|"] + [f"| {m} {c(x['what'])} | {x['for']} | {', '.join(x['requirements'])} | {c(x['owner'])}, {x['until']} | {'yes, tested' if w.measure_ok(m) else '**no**'} |" for m, x in w.measures.items()]
    if w.claims:
        page += ["", "## Claims", "", "A certificate, manual or answer. It tells where to look, and is not a result.", "", "| Claim | Asset | Document | Version | Says, FR 1 to 7 |", "|---|---|---|---|---|"] + [f"| {k} | {x['asset']} | {c(x['document'])} | {c(x['version'])} | {', '.join(map(str, x['says'].values()))} |" for k, x in w.claims.items()]
    page += ["", "## Every requirement", "", "Each one up to the target level. Everything above the target is in the table `iec62443-requirements.csv`.", ""]
    for s in (*w.systems, *w.assets):
        page += [f"### {s}: {c(w.subject(s)['what'])}", "", "| Requirement | Official name | From | SL-C | SL-A | What was seen as installed |", "|---|---|---|---|---|---|"]
        page += [f"| {i} | {c(ITEM[i]['name'])} | SL {ITEM[i]['level']} | {w.whole(s, i, 'can')[0]} | {w.whole(s, i, 'here')[0]} | {c(w.whole(s, i, 'here')[1])[:220]} |" for i in sorted(w.items(s), key=order) if ITEM[i]["level"] <= w.target(s, ITEM[i]["fr"])] + [""]
        if s in w.assets:
            page += ["What it adds to system requirements without a component requirement: " + "; ".join(f"{r} {REQ[r]['name']}: {w.state(s, r, 'here')[0]}" for r in adds(w.assets[s]["types"])) + ". Common rules: " + "; ".join(f"{k}: {w.state(s, k, 'here')[0]}" for k in LIB["common"]) + ".", ""]
    page += ["## Conditions beyond the single requirement", "", "| ID | Must never happen | State | What was seen |", "|---|---|---|---|"] + [f"| {i} | {c(OWN[i]['never'])} | {s} | {c(t)[:300]} |" for i, (s, t) in st.items()]
    ok = json.loads(v.setting("approvals") or "{}")
    page += ["", "## Limits of this report", "", f"- Approved by: {c(', '.join(k + ' (' + x['by'] + ', ' + x['on'] + ')' for k, x in ok.items())) or 'nobody'}. Results of an AI count {'without a person, as a person allowed' if w.ai_counts else 'only when a person confirmed them'}.", f"- History: {'complete, nothing was changed' if not bad else 'PROBLEM: ' + '; '.join(map(c, bad))}",
             "- It is no certificate, and no assessment by ISASecure, IECEE or another body.", "- It holds what people and tools recorded. The skill itself never connected to a device.", "- Editions: " + "; ".join(f"{x['standard']} {x['edition']}" for x in LIB["editions"][:3]) + ". IDs and official names only. Read the wording in your own licensed copy."]
    allrows = [[s, "asset" if s in w.assets else "system", ";".join(w.subject(s)["types"]) if s in w.assets else w.systems[s]["profile"], i, STD[ITEM[i]["std"]], ITEM[i]["name"], ITEM[i]["level"], w.target(s, ITEM[i]["fr"]), *(y for m in MODES for y in w.whole(s, i, m)), cross_text([i])] for s in (*w.systems, *w.assets) for i in sorted(w.items(s), key=order)]
    d = {"tool": TOOL, "project": v.setting("project"), "generated": now(), "approved": approved(w), "history_problems": bad, "baseline": BASELINE, "zones": {z: x for z, x in zr.items()}, "levels": rows, "findings": [{k: x[k] for k in ("rule", "about", "text", "level", "always", "fix", "requirements")} | {"crosswalk": crosswalk(x["requirements"]), "decided_until": x["decision"]["until"] if x["decision"] else None} for x in fs],
         "correct_first": [{"asset": a, "number": no, "requirements": sorted(x["items"]), "holds": sorted(x["holds"])} for a, no, x in fi], "assets": w.assets, "systems": w.systems, "targets": w.targets, "own_conditions": [{"id": i, "never": OWN[i]["never"], "state": s, "seen": t} for i, (s, t) in st.items()], "criteria": [dict(zip(("id", "result", "why", "criterion"), r)) for r in criterion_results(w)]}
    for name, text in (("iec62443-report.md", "\n".join(page) + "\n"), ("iec62443-report.json", json.dumps(d, indent=2, ensure_ascii=False))):
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    write(os.path.join(out, "iec62443-requirements.csv"), ["Subject", "Kind", "Type", "Requirement", "Standard", "Official name", "From level", "SL-T", "SL-C state", "SL-C seen", "SL-A state", "SL-A seen", "Crosswalk"], allrows)
    return good, live


GOES = {"ESSENTIAL": ("corrective-action:root-cause", "Why could a security function stop the plant?"), "SAFETY": ("validation:intended-use", "Does the protection still work alone, whatever comes over this path?"), "PATH": ("device-testing:iot", "What can pass here, and who can change it?"),
        "MANAGED": ("device-testing:iot", "Who can change this border?"), "SETTING": ("reference:controls-benchmarks", "Which setting carries this requirement, and does it stay?"), "GAP": ("reference:cwe-cpe-cci", "Which design would meet it?"), "CLAIM": ("verification:independent", "Somebody else tries what the document says"), "INTERFACE": ("application-testing:api", "Follow the way that asks nobody")}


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
                json.dump({"tool": TOOL, "finding": {"fingerprint": digest([v.setting("project"), "next", about, skill])[:16], "rule": "IEC", "title": f"{about}: {why}"[:300], "file": about, "line": 0}}, fh)
            keep, sys.stdout = sys.stdout, open(os.devnull, "w", encoding="utf-8")
            try:
                chain.handoff(argparse.Namespace(evidence=path, needs=skill, reason=why, out=folder, no_wait=True))
            finally:
                sys.stdout.close()
                sys.stdout = keep
                os.remove(path)
    for x in findings(w):
        if not x["decision"]:
            k = "SETTING" if VERDICT["setting"][0] in x["text"] else "GAP" if VERDICT["gap"][0] in x["text"] else x["rule"]
            if k in GOES:
                give(x["about"], GOES[k][0], f"{GOES[k][1]} ({x['rule']})")
    logic = {"2.1", "3.5", "3.6", "7.2"}
    for a, x in w.assets.items():
        if "EDR" in x["types"] and any(w.state(a, i, "can")[0] in OPEN for i in w.items(a) if ITEM[i]["no"] in logic):
            give(a, "engineering-check:plc-logic", "Limits, modes and the chosen state of each output")
        if set(x["types"]) & {"EDR", "NDR"}:
            give(a, "device-testing:iot", "Firmware, ports, network role and MITRE EMB3D")
        if "SAR" in x["types"] or any(re.search(r"web|api|opc|mqtt|http", f, re.I) for f in x["interfaces"]):
            give(a, "application-testing:api", "Each function with each role, on each way in")
        if any(w.state(a, i, "can")[0] in OPEN for i in w.items(a) if ITEM[i]["no"] in ("3.5", "7.1")):
            give(a, "dynamic-testing:input-output", "Wrong input and load, on a bench")
    for s in w.systems:
        give(s, "functional-acceptance:test", "The open cases belong into FAT and SAT")
        give(s, "verification:independent", "Somebody else repeats a part of the passed tests")
    return out


def library(what):
    t = (what or "").strip()
    u = " ".join(t.upper().split())
    if not t:
        lines = [f"{len(REQ)} requirements, {sum(bool(x['re']) for x in ITEM.values())} enhancements, {len(SYSTEMS)} system types, {len(OWN)} own conditions"]
        lines += [f"{x['standard']} {x['edition']}. {x['note']}" for x in LIB["editions"]]
        lines += [f"{k}: {n}. {len({ITEM[i]['no'] for i in items_of_types([k])}) + len(adds([k]))} rows" for k, n in TYPES.items()] + [f"{k}: {x['name']}" for k, x in SYSTEMS.items()]
        return "\n".join(lines)
    if u in OWN:
        return f"{u}  {OWN[u]['never']}\n  {OWN[u]['group']}. Shown by {'the records' if OWN[u]['how'] == 'records' else 'people'}"
    if u in TYPES:
        nos = sorted({ITEM[i]["no"] for i in items_of_types([u])} | {no_of(r) for r in adds([u])}, key=lambda n: [int(y) for y in n.split(".")])
        return f"{u}: {TYPES[u]}\n" + "\n".join(f"  {n:5} [{NUM[n]['class']}] {', '.join(r for r in REQ if no_of(r) == n and (REQ[r]['standard'] == '3-3' or r.startswith('CR') or r.startswith(u)))}: {NUM[n]['for'].get(u, '')}" for n in nos)
    if u in NUM:
        q, rs = NUM[u], [r for r in REQ if no_of(r) == u]
        return "\n".join([f"{u} [{q['class']}]" + (" on each interface" if q["each_interface"] else "")] + [f"  {r} {REQ[r]['name']}, from SL {REQ[r]['from']}" + "".join(f"\n      RE {n} {e['name']}, from SL {e['from']}" for n, e in enumerate(REQ[r]["enhancements"], 1)) for r in rs]
                         + [f"  Must never happen: {q['never']}", f"  Read: {q['read']}", f"  Try, never in the running plant: {q['try']}"] + [f"  {k}: {x}" for k, x in q["for"].items()] + [f"  Closest: {'; '.join(near(u))}"])
    if u in REQ or u in ITEM:
        return library(ITEM[item_id(u)]["no"])
    k = system_type(t)
    x = SYSTEMS[k]
    return f"{k}: {x['name']}\n  Must go on: {x['must_go_on']}\n" + "\n".join(f"  {y}: {z}" for y, z in x["usual"].items()) + "\n" + "\n".join(f"  FR {f} {FR[f]}: {q}" for f, q in zip(FR, x["asks"]))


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
    must, may_ = {"required": True}, {}
    cmd("library", ("what", {"nargs": "*"}))
    cmd("init", project=must)
    cmd("load", ("kind", {"choices": [*FIELDS, "results"]}), "file", by=True)
    cmd("drop", ("kind", {"choices": list(FIELDS)}), "id", by=True, reason=must)
    cmd("type", "asset", "types", by=True, reason=must)
    cmd("target", "zone", "fr", ("level", {"type": int, "choices": (1, 2, 3, 4)}), by=True, reason=must, evidence=must)
    cmd("apart", "system", "number", "asset", by=True, reason=must)
    cmd("plan", ("subjects", {"nargs": "*"}), out=may_)
    cmd("approve", by=True, role={"choices": ("functional-safety",)})
    cmd("tester", ("kind", {"choices": ("ai", "person")}), by=True, reason=must)
    p = cmd("test", "subject", "item", ("result", {"choices": RESULTS}), by=True, how={"choices": ("read", "tried"), "required": True}, place={"choices": list(PLACES), "required": True}, interface=may_, where=must, version=must, observed=must, evidence=must, approved_by=may_, harm={"choices": list(HARM)}, fixed=may_, owner=may_, until=may_, on=may_)
    p.add_argument("--as", dest="mode", choices=list(MODES), default="here")
    p = cmd("confirm", "subject", ("item", {"nargs": "?", "default": ""}), by=True)
    p.add_argument("--as", dest="mode", choices=list(MODES), default="here")
    for x in ("levels", "holds"):
        cmd(x, ("subjects", {"nargs": "*"}))
    cmd("always"), cmd("compare")
    cmd("decide", "subject", ("rule", {"choices": list(ALWAYS)}), by=True, reason=must, evidence=must, until=must, role={"choices": ("owner", "functional-safety"), "required": True})
    cmd("walk", out=must)
    cmd("answer", "id", ("answer", {"choices": ("yes", "no", "na", "unknown")}), by=True, observed=must, evidence=may_)
    cmd("agree", ("ids", {"nargs": "+"}), by=True)
    cmd("collect", by=True, checks={"nargs": "+"}, criteria=may_)
    cmd("approvals", poam=must, people=must)
    cmd("share", out=must), cmd("push", by=True, poam=must), cmd("next", handoffs=may_), cmd("report", out=must)
    for x in ("todo", "status", "audit"):
        cmd(x)
    a = attribution.parse(ap)
    if a.do not in ("library", "approvals") and not a.db:
        ap.error("--db is needed")
    try:
        return act(a)
    except Refused as exc:
        print(f"REFUSED: {exc}")
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


PEOPLE = ("drop", "type", "target", "apart", "approve", "tester", "confirm", "decide", "agree")


def act(a):
    if a.do == "library":
        print(library(" ".join(a.what)))
        return 0
    if a.do == "approvals":
        rows = approvals(a)
        for r, bad in rows:
            print(f"{'LOOK' if bad else 'fits'}  {r['when'][:16]} {r['about']} {r['what']} by {r['who']}" + (f": {bad}" if bad else ""))
        print(f"{len(rows)} decisions, {sum(bool(b) for _, b in rows)} to look at. A name is stated, not proven: compare some with the system in which they were given")
        return int(any(b for _, b in rows))
    v = Record(a.db, a.do == "init")
    by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) or attribution.RUN.get("kind") == "agent" else "person"
    if by == "agent":
        V.stated(by, getattr(a, "model", None) or attribution.RUN.get("model"), getattr(a, "session", None) or attribution.RUN.get("session"))
        if a.do in PEOPLE:
            person(by, a.do)
    if a.do == "init":
        v.setting("project", a.project)
        v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. SL 3 counts for every zone until a named person sets another level. Keep it private and backed up.")
    elif a.do == "load":
        new, n = load(v, a, by)
        print(f"{new} results recorded from {n} rows" if a.kind == "results" else f"{n} {a.kind} read, {new} new or changed" + (". A person approves it again" if new and a.kind != "claims" else ""))
    elif a.do == "drop":
        kind = ONE[a.kind]
        x = v.get(kind, a.id)
        if not x:
            raise Refused(f"no {kind} {a.id}")
        w = World(v)
        used = [i for i, y in {**w.zones, **w.systems, **w.assets, **w.paths, **w.measures, **w.claims}.items() if i != a.id and (a.id in y.get("zones", []) or a.id in y.get("systems", []) or a.id in y.get("connects", []) or a.id in (y.get("runs_on"), y.get("managed_from"), y.get("for"), y.get("asset"), y.get("from"), y.get("to"), y.get("conduit")))]
        if used:
            raise Refused(f"{', '.join(used)} still names {a.id}. Change that first")
        v.db.execute("DELETE FROM docs WHERE kind=? AND id=?", (kind, a.id))
        v.log(a.by, "person", "taken out", f"{kind}:{a.id}", {"now": None, "reason": fault(a.reason), "was": x})
        v.setting("approvals", "{}")
        print(f"{a.id} is out, and stays in the history")
    elif a.do == "type":
        t = set_type(v, a)
        print(f"{a.asset} is {', '.join(t)}: {len({ITEM[i]['no'] for i in items_of_types(t)})} numbers of 4-2, and {len(adds(t))} of 3-3 to which it adds something")
    elif a.do == "target":
        print(f"SL-T {a.level} for {a.zone}, FR {', '.join(set_target(v, a))}. A person approves the plan again")
    elif a.do == "apart":
        w = World(v)
        if a.asset not in w.members(a.system) or a.number not in NUM:
            raise Refused(f"{a.asset} does not belong to {a.system}, or there is no number {a.number}")
        k = f"{a.system}|{a.number}"
        v.put("apart", k, dict(w.apart.get(k, {}), **{a.asset: {"reason": fault(a.reason, 5), "by": a.by, "on": today().isoformat()}}), a.by, "person", "decided: not needed for this requirement")
        v.setting("approvals", "{}")
        print("Recorded. A person approves the plan again")
    elif a.do == "plan":
        w = World(v)
        m = missing(w)
        print("\n".join(f"{'MISSING' if s else 'ASK'}  {t}" for s, t in m) or "Nothing is missing.")
        if a.out:
            print("\n".join(f"{s}: {n} rows" for s, n in sheets(w, a.out, a.subjects).items()))
        print("Approved." if approved(w) else "Not approved yet.")
        return int(any(s for s, _ in m) or not approved(w))
    elif a.do == "approve":
        print("Approved. Any change of zones, types, systems or targets needs a new approval" if approve(v, a) else "Recorded. Still needed: " + ("the owner" if a.role else "the functional safety person, with --role functional-safety, because a safety zone is part of it"))
    elif a.do == "tester":
        fault(a.reason, 5)
        v.setting("tester", a.kind)
        v.log(a.by, "person", f"tester allowed: {a.kind}", "tester", {"reason": a.reason})
        print("Results of an AI count, except when something does not apply, or when a person has to look by hand" if a.kind == "ai" else "Results of an AI are prepared, and a person confirms them")
    elif a.do == "test":
        print(f"{test(v, a, by)} recorded" + (". A person confirms it" if by == "agent" and a.result in ("pass", "na") and v.setting("tester") != "ai" else ""))
    elif a.do == "confirm":
        print(f"{confirm(v, a)} confirmed")
    elif a.do == "levels":
        w, low = World(v), False
        for s in a.subjects or [*w.zones, *w.systems, *w.assets]:
            print(f"{s}")
            for f in FR:
                r = w.zone_row(s, f) if s in w.zones else w.row(s, f)
                low |= r["verdict"] not in ("reached", "measure")
                print(f"  FR {f} {FR[f]:44} SL-T {r['SL-T']}   SL-C {show(r['SL-C'], r['SL-C_known']):24} SL-A {show(r['SL-A'], r['SL-A_known']):24} {r['verdict'].upper()}" + (f", because of {r['because_of']}" if r.get("because_of") and r["verdict"] not in ("reached", "open") else ""))
        return int(low)
    elif a.do == "holds":
        w = World(v)
        if not first(w):
            print("No component was found that holds a system down. What nobody tested is in: levels")
        for n, (s, no, x) in enumerate(first(w), 1):
            if not a.subjects or s in a.subjects or {h.split()[0] for h in x["holds"]} & set(a.subjects):
                print(f"{n}. {s} {', '.join(sorted(x['items'], key=order))}: {x['why']}\n   holds down {', '.join(sorted(x['holds']))}")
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
        rows = [w.row(s, f) for s in (*w.assets, *w.systems) for f in FR]
        print(f"plan {'approved' if approved(w) else 'NOT approved'}, {len(w.zones)} zones and conduits, {len(w.systems)} systems, {len(w.assets)} assets")
        print(", ".join(f"{k}: {sum(r['verdict'] == k for r in rows)}" for k in VERDICT))
        print(f"{sum(not x['decision'] for x in findings(w))} findings")
    elif a.do == "report":
        good, live = report(v, a.out)
        print(f"Report in {a.out}. " + ("Every zone reaches its target" if good else f"{len(live)} findings, or something is still open"))
        return int(not good)
    elif a.do == "audit":
        bad = v.problems()
        print("\n".join(bad) or "The record is complete, and nothing was changed")
        return int(bool(bad))
    return 0


if __name__ == "__main__":
    sys.exit(main())
