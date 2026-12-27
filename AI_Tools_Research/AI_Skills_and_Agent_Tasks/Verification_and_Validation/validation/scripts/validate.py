#!/usr/bin/env python3
"""Validate, independently, that a product does what its users need in real use, and that what is handed over and running is what was approved.

  validate.py --db u.db init --project NAME
  validate.py --db u.db collect [--needs FILE ...] [--requirements FILE ...] [--verification verification-report.json] [--poam poam.db]
                                [--work FILE ...] [--handover FILE ...] [--events FILE ...] [--actions FILE ...]
                                [--interfaces FILE ...] [--connections connections.json ...] [--gaps-of SKILL ...] [--handoffs FOLDER]
  validate.py --db u.db snapshot SOURCE --name NAME --where ENV --taken DATE --by NAME --out STATE.json
                                [--version TAG]
                                SOURCE is a folder, a repository, or an export: CSV, JSON or a list of checksums. It only reads
  validate.py --db u.db turnover --approved STATE --actual STATE [STATE ...] [--changes FILE] --out FOLDER --by NAME
                                is what is handed over, or in production, what was approved?
  validate.py --db u.db changes --before STATE --after STATE --changes FILE --out FOLDER --by NAME
                                is what changed in production what was approved to change, all of it and nothing else?
  validate.py --db u.db questions --out FOLDER                 what to ask the person, and a plan form to fill in
  validate.py --db u.db roles | plan | approve | run | record | review      the same as in independent-verification; see --help of each
  validate.py --db u.db revalidate [CLAIM ...] --by NAME [--reason TEXT] [--on DATE ...]
                                without a claim: everything that is due, after an event or on its date. With --on: plan it
  validate.py --db u.db sheets --stage FAT|SAT|UAT --out FOLDER             test sheets for functional acceptance
  validate.py --db u.db status | todo | audit
  validate.py --db u.db decide accept|accept-with-conditions|refuse --by PERSON --role user|owner --represents TEXT
                                [--conditions FILE] [--reason TEXT] [--no-turnover REASON]     is it fit for its use? Only a person decides
  validate.py --db u.db next [--handoffs FOLDER]               which skill or person comes next
  validate.py --db u.db report --out FOLDER
  validate.py --db u.db push --poam poam.db --report FILE --by NAME          put the results on the POA&M

An AI adds --agent --model MODEL --session ID --why REASON to every step it does, or it is refused. People add --by, --why and --where.

Verification asks whether the product meets its requirements. Validation asks whether it does what its users need, where and how
they really use it. AIs can be planner, approver, tester, second tester and reviewer. A real user or the owner decides at the end.
When something happened, such as an incident, a change or a new release, record it as an event. What it touched has to be validated again, earlier decisions end, and a new
look at production is needed. If it went
wrong, a corrective action is needed, which counts only after time has shown that the problem stays away.
A change that nobody approved can be found by an AI, but only a person can accept it.

This tool never connects to a system. It compares exports and folders that somebody gives it. Every step is saved at once to one
SQLite file, with a history that can be added to but not edited. Standard library and git only.
Exit codes: 0 = done, 1 = refused or a problem was found, 2 = error.
"""
import argparse
import csv
import datetime as dt
import fnmatch
import hashlib
import hmac
import io
import json
import os
import re
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "independent-verification", "scripts"))
try:
    import verify as V      # the record, the locked plan, the roles, the checks and the reviews are the same
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the independent-verification skill of the same catalog. Get the whole catalog.")
from verify import Refused, Tracker, chain, digest, exposure, gaps, label, now, places, production, same, sha, words     # noqa: E402
import attribution      # noqa: E402    who, what, when, where, how and why

V.KINDS.update({"need": "User need", "scenario": "Way of working", "risk": "Risk or misuse", "safety": "Safety in real use", "acceptance": "Acceptance criterion", "requirement": "Requirement without a need",
                "open": "Still open", "fix": "Fix in real use", "work": "Result of earlier work", "place": "Fix in place", "action": "Steps in the workflow", "turnover": "What was handed over or runs",
                "unapproved": "Difference nobody approved", "change": "Approved change", "handover": "Handover item", "event": "Event", "corrective": "Corrective action", "part": "Part of the stack", "interface": "Input or output"})
V.CASES = ("normal", "limit", "negative", "fault", "degraded", "emergency", "maintenance", "recovery", "misuse")
SETTINGS = {"real": "the real place, with the real equipment and people", "representative": "like the real place, such as a pilot line, a staging system or a FAT with the real users",
            "simulated": "a simulation or a test bench", "paper": "reading and reasoning only"}
OF_USERS = ("need", "scenario", "acceptance")
IN_USE = OF_USERS + ("risk", "safety", "handover", "turnover", "change", "unapproved", "place", "event", "corrective", "part", "interface")
STAGES = ("FAT", "SAT", "UAT")
# What makes a new look necessary: (what it means, needs a corrective action, needs a new look at production, lowest level, the skills to call)
TRIGGERS = {
    "design": ("Something new: a design, system, site or function", False, True, 3, ("quality-assurance:process", "verification:independent", "requirement-testing:iec-62443", "functional-acceptance:test", "operational-test:evaluation")),
    "incident": ("Something failed, stopped, was damaged or hurt someone", True, True, 2, ("corrective-action:root-cause", "orchestration:traceability")),
    "near-miss": ("It almost went wrong", True, False, 1, ("corrective-action:root-cause",)),
    "attack": ("Somebody got in, or tried to", True, True, 3, ("corrective-action:root-cause", "requirement-testing:iec-62443", "intrusive-testing:v-and-v")),
    "failed-test": ("A FAT, SAT, UAT or field test failed", True, False, 2, ("corrective-action:root-cause", "functional-acceptance:test")),
    "rollback": ("A change was taken back", True, True, 2, ("corrective-action:root-cause", "verification:independent", "quality-control:change")),
    "emergency-change": ("A change was made before it was approved", True, True, 2, ("quality-control:change", "verification:independent", "corrective-action:root-cause")),
    "change": ("A planned change in production: program, setting, device, network", False, True, 1, ("quality-control:change", "verification:independent")),
    "release": ("A new version of software, firmware or logic", False, True, 2, ("verification:independent", "functional-acceptance:test")),
    "restore": ("A backup was restored, or a device was replaced", False, True, 2, ("verification:independent",)),
    "weakness": ("A new weakness or recall in something you use, or the end of its support", False, False, 1, ("reference:cwe-cpe-cci", "remediation:pull-request")),
    "interface": ("A new or changed connection, protocol, supplier service or remote access", False, True, 2, ("dynamic-testing:input-output", "requirement-testing:iec-62443")),
    "requirement": ("A requirement, contract, law or standard changed", False, False, 1, ("verification:independent",)),
    "safety": ("A hazard, limit or safety function changed", False, True, 3, ("logic-testing:safety-logic", "verification:independent")),
    "use": ("Other users, shifts, products, loads or places than before", False, False, 2, ("operational-test:evaluation", "quality-assurance:process")),
    "people": ("Key people, the supplier or the AI model in use changed", False, False, 1, ("quality-assurance:process",)),
}
LEVELS = {1: ("targeted", "what was named, and the parts that changed"), 2: ("extended", "also everything that is built on those parts"), 3: ("full", "everything: users, ways of working, safety, parts, handover and what runs")}
WHOLE = {"what the users need": ("need",), "how they work, also on a bad day": ("scenario",), "risks, misuse or safety": ("risk", "safety"), "the parts, inputs or outputs": ("part", "interface"), "what is handed over": ("handover",)}      # a new design needs a claim of each
SECRET = re.compile(r"(?i)passw|secret|token|credential|private.?key|api.?key|community|\bpsk\b|\bpin\b|://[^/\s:]+:[^@\s]+@")
FRESH = 30      # days after which an export of production is too old for a decision
MANY = 25       # more differences than this in one place are grouped
Record = V.Record
with open(os.path.join(V.ROOT, "interdependencies.json"), encoding="utf-8") as _fh:
    MAP = json.load(_fh)
STACK = {x["capability"]: x for x in MAP["stack"]}
plain_problems, plain_review, plain_plan = V.plan_problems, V.review, V.plan


# ---------- reading
def table(path, key):
    """CSV or JSON rows with lower-case column names."""
    with open(path, encoding="utf-8-sig") as fh:
        body = fh.read()
    rows = json.loads(body) if path.lower().endswith(".json") else list(csv.DictReader(io.StringIO(body), delimiter="\t" if path.lower().endswith(".tsv") else ","))
    rows = rows if isinstance(rows, list) else rows.get(key, [])
    return [{str(k).strip().lower().replace(" ", "_"): str(x if x is not None else "").strip() for k, x in r.items() if k} for r in rows]


def identified(rows, path, *need):
    for r in rows:
        lack = [k for k in ("id", *need) if not r.get(k)]
        if lack:
            raise Refused(f"{path}: {r.get('id') or 'a row'} has no {', '.join(lack)}")
    ids = [r["id"] for r in rows]
    if not ids or len(set(ids)) != len(ids):
        raise Refused(f"{path}: " + ("an ID is used twice" if ids else "is empty"))
    return rows


def split(text):
    return [x.strip() for x in re.split(r"[;,]", text or "") if x.strip()]


def saved(v, key, new=None):
    d = json.loads(v.setting(key) or "{}")
    if new:
        d.update(new)
        v.setting(key, json.dumps(d))
    return d


def moment(text):
    """A date, or a date with a time, in one spelling that can be compared. A date alone means the start of that day."""
    try:
        t = dt.datetime.fromisoformat((text or "").strip().replace(" ", "T"))
    except ValueError:
        raise Refused(f"{text!r} is not a date like 2026-12-31 or 2026-12-31 14:30") from None
    return (t.astimezone().replace(tzinfo=None) if t.tzinfo else t).isoformat(timespec="seconds")


this_moment = lambda: dt.datetime.now().isoformat(timespec="seconds")


# ---------- what has to be true
def collect(v, a):
    n = {}

    def add(id_, kind, *x, **k):
        n[kind] = n.get(kind, 0) + v.add(id_, kind, *x, **k)
    notes, reqs = [], {}
    for path in a.requirements or []:
        reqs.update({r["id"]: {"text": r["text"], "kind": r["kind"], "state": None} for r in V.read_requirements(path) if r["id"]})
    if a.verification:
        with open(a.verification, encoding="utf-8") as fh:
            d = json.load(fh)
        if d.get("tool") != "independent-verification":
            raise Refused(f"{a.verification} is not a verification report")
        if not d.get("signed"):
            notes.append("No person signed the verification run yet, so its results can still change")
        for c in d["claims"]:
            src = f"verification of {d['project']}"
            if c["kind"] in ("requirement", "security", "safety"):
                reqs[c["id"]] = {"text": c["claim"], "kind": c["kind"], "state": c["state"]}
            elif not (a.poam and c["id"].startswith("PL-")):        # the POA&M says more about these
                did = {c["work_of"], c["reviewed_by"], *(r["who"] for k in c["checks"] for r in k["results"])} - {None, ""}
                more = {"priority": c["priority"], "made_by": ", ".join(sorted(did)) or None, "earlier": f"verification: {c['state']}"}
                if c["state"] == "verified":
                    add(c["id"], "fix" if c["kind"] == "fix" else "work", f"This also holds in real use: {c['claim']}", src, **more)
                else:
                    add(c["id"], "open", f"The users can work safely although verification left this open or found it false: {c['claim']}", src, **more)
    old = saved(v, "requirements")
    known, needs = saved(v, "requirements", reqs), {}
    for n_, x in saved(v, "needs").items():        # a need is looked at again when its requirement changed
        for q in x:
            if q in old and q in reqs and (old[q]["text"] != reqs[q]["text"] or old[q]["state"] == "verified" and reqs[q]["state"] not in (None, "verified")):
                again(v, n_, this_moment(), f"{q} " + ("has a new text" if old[q]["text"] != reqs[q]["text"] else f"was verified, and is now {reqs[q]['state']}"))
    for path in a.needs or []:
        for r in identified(table(path, "needs"), path, "need"):
            kind = r.get("kind", "").lower() or "need"
            kind = "safety" if re.search("safety|hazard", kind) else "risk" if re.search("risk|misuse|threat", kind) else kind
            if kind not in OF_USERS + ("risk", "safety"):
                raise Refused(f"{path}: {r['id']}: kind must be need, scenario, risk, safety or acceptance")
            stage = r.get("stage", "").upper()
            if kind == "acceptance" and stage not in STAGES:
                raise Refused(f"{path}: {r['id']}: an acceptance criterion needs a stage: {', '.join(STAGES)}")
            needs[r["id"]] = split(r.get("covered_by"))
            used_parts(v, r["id"], split(r.get("parts")), add)
            text = r["need"] + (f" [{'; '.join(filter(None, [r.get('user'), r.get('situation')]))}]" if r.get("user") or r.get("situation") else "")
            add(r["id"], kind, text, os.path.basename(path), priority=r.get("priority", "").lower() or ("high" if kind == "safety" else None), rule=stage or None, concerns=unclear(r))
    if needs:
        needs = saved(v, "needs", needs)
    for id_, r in known.items():
        if (v.setting("needs") and not any(id_ in x for x in saved(v, "needs").values())):
            add(id_, "requirement", f"Somebody needs this in real use, although no user need names it: {r['text']}", "requirements", earlier=f"verification: {r['state']}" if r["state"] else None)
    if a.poam:
        from_poam(v, Tracker(a.poam), os.path.basename(a.poam), add)
    for path in a.interfaces or []:
        for r in identified(table(path, "interfaces"), path, "from", "to", "carries"):
            used_parts(v, r["id"], split(r.get("parts")), add)
            add(r["id"], "interface", f"{r['carries']} from {r['from']} reaches {r['to']} with the right value, unit, time and quality, and the users see it when it does not" + (f" [{r['parts']}]" if r.get("parts") else ""), os.path.basename(path), priority=r.get("priority", "").lower() or None,
                concerns=None if r.get("parts") else "does not say which protocol, conduit or language carries it")
    for path in a.connections or []:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        for g in d.get("groups", []):
            add("CON-" + digest([g["kind"], g["where"]])[:8], "work", f"What these findings share works in real use after the fixes: {g['kind']}, {g['where']}", os.path.basename(path), made_by=d.get("tool"), priority="high")
    for path in a.events or []:
        for r in identified(table(path, "events"), path, "what", "when"):
            when, sort = moment(r["when"]), r.get("kind", "").lower() or "incident"
            if sort not in TRIGGERS:
                raise Refused(f"{path}: {r['id']}: kind must be {', '.join(TRIGGERS)}")
            if len(r["when"].strip()) <= 10 or when > this_moment():
                raise Refused(f"{path}: {r['id']}: when needs a date and a time in the past, such as 2026-12-31 14:30, to tell what was looked at before and after")
            named, caps = split(r.get("affects")), [part(x) for x in split(r.get("parts"))]
            if not named and not caps:
                raise Refused(f"{path}: {r['id']}: say what it touched: claims in affects, parts of the stack in parts, or * in affects when nobody knows")
            level, why = level_of(v, sort, r, named, caps)
            hit = touched(v, named, caps, level)
            saved(v, "events", {r["id"]: {"when": when, "kind": sort, "what": r["what"], "affects": hit, "parts": caps, "level": LEVELS[level][0], "why": "; ".join(why)}})
            v.log("tool", "tool", "level set", r["id"], {"level": LEVELS[level][0], "why": why})
            notes.append(f"LEVEL {LEVELS[level][0]} for {r['id']}, because {'; '.join(why)}. It covers {LEVELS[level][1]}")
            for c in hit:
                again(v, c, when, f"{r['id']}: {r['what']}")
            add(r["id"], "event", f"After this, everything works for the users as before, and nothing temporary was left behind: {r['what']}{' at ' + r['place'] if r.get('place') else ''}, {when}", os.path.basename(path), priority=r.get("priority", "").lower() or "high", made_by=r.get("restored_by") or None)
    for path in a.actions or []:
        actions(v, path, add)
    if a.poam:
        notes += came_back(v, Tracker(a.poam))
    lost = [x for x in saved(v, "again") if x != "*" and not v.db.execute("SELECT 1 FROM claims WHERE id=?", (x,)).fetchone()]
    notes += [f"UNKNOWN claim {x} is named by an event or a date; collect it, or correct the name" for x in lost] + [f"NO CORRECTIVE ACTION for {e}" for e in no_action(v)]
    for path in a.work or []:
        for r in V.read_work(path):
            add(r["id"], "work", f"The result of this work also holds in real use: {r['work']}", os.path.basename(path), priority=r["priority"], made_by=r["who"], earlier=f"reported result: {r['result'] or 'none given'}")
    for path in a.handover or []:
        for r in identified(table(path, "handover"), path, "what"):
            add(r["id"], "handover", r["what"], os.path.basename(path), priority=r.get("priority", "").lower() or None, made_by=r.get("who") or None, earlier=f"reported: {r['result']}" if r.get("result") else None)
    for name in a.gaps_of or []:
        if name not in gaps.folders():
            raise Refused(f"unknown skill {name}; choose from {', '.join(gaps.folders())}")
        for g in gaps.load(gaps.folders()[name])["gaps"]:
            if not g.get("closed"):
                add(g["id"], "gap", f"What {name} does not cover causes no harm in this use: {g['missing']}", f"GAPS.md of {name}")
    for name in sorted(os.listdir(a.handoffs)) if a.handoffs else []:
        if name.endswith(".json"):
            with open(os.path.join(a.handoffs, name), encoding="utf-8") as fh:
                h = json.load(fh)
            if h.get("needs") == "validation:intended-use":
                f = h["finding"]
                add(f"HO-{f['fingerprint'][:8]}", "work", f"This also holds in real use: {f['title']}", f"handoff from {h['from_skill']}", made_by=h["from_skill"], item=f["fingerprint"], rule=f.get("rule"))
    v.log("tool", "tool", "collected", "", n)
    return n, notes


# ---------- the stack: languages, logic, protocols, conduits and peripherals
def part(text):
    """The capability of a part, given as capability or as name."""
    want = " ".join(text.split()).casefold()
    hit = [c for c, x in STACK.items() if want in (c, c.split(":")[1], c.split(":")[1].replace("-", " "), x["name"].casefold(), x["name"].split(" (")[0].casefold())]
    hit = hit or [c for c, x in STACK.items() if x["name"].casefold().startswith((want + " ", want + ","))]
    if len(hit) != 1:
        near = [x["name"] for x in STACK.values() if want[:4] in x["name"].casefold()][:6]
        raise Refused(f"{text!r} is not one part on INTERDEPENDENCIES.md" + (f"; did you mean {', '.join(near)}?" if near else ""))
    return hit[0]


def built_on(caps):
    """These parts, and everything that is built on them."""
    seen, queue = set(caps), list(caps)
    while queue:
        k = queue.pop()
        for c, x in STACK.items():
            if k in x["depends_on"] and c not in seen:
                seen.add(c)
                queue.append(c)
    return seen


def level_of(v, kind, r, named, caps):
    """(level, why). Starts at the lowest level of its kind, and rises with what is new, where it is, safety, and what other skills found."""
    level, why = TRIGGERS[kind][3], [kind]
    claims = {c["id"]: c for c in v.claims()}
    near = {i for i in touched(v, named, caps, 2) if i in claims}
    if r.get("new", "").lower() in ("yes", "y", "true", "1"):
        level, why = level + 1, why + ["it is new"]
    if production(places(r.get("where"))) if r.get("where") else False:
        level, why = level + 1, why + ["it is in production"]
    layers = {STACK[c]["layer"] for c in caps}
    if len(caps) > 2 or len(layers) > 1:
        level, why = level + 1, why + ["several parts of the stack changed"]
    reqs, needs = saved(v, "requirements"), saved(v, "needs")
    weak = sorted({q for i in near for q in needs.get(i, []) if reqs.get(q, {}).get("state") not in (None, "verified")} | {i for i in near if V.judge(v, claims[i])[0] == "failed"} | {i for i, x in saved(v, "open").items() if set(x) & built_on(caps)})
    if weak:
        level, why = level + 1, why + [f"other skills left something open here: {', '.join(weak[:4])}"]
    if any(claims[i]["kind"] == "safety" for i in near) or any("safety" in c for c in caps):
        level, why = 3, why + ["it touches safety"]
    if "*" in named:
        level, why = 3, why + ["nobody knows what it touched"]
    level = min(level, 3)
    want = next((k for k, (n, _) in LEVELS.items() if n == r.get("level", "").lower()), None)
    if r.get("level") and not want:
        raise Refused(f"{r['id']}: level must be targeted, extended or full")
    if want and want > level:
        level, why = want, why + ["raised by request"]
    elif want and want < level:
        if words(r.get("level_reason")) < 4 or not r.get("level_by"):
            raise Refused(f"{r['id']}: {LEVELS[level][0]} is needed ({'; '.join(why)}). A person can lower that with their name in level_by and a reason in level_reason")
        level, why = want, why + [f"LOWERED from {LEVELS[level][0]} by {r['level_by']}: {r['level_reason']}"]
    return level, why


def touched(v, affects, parts, level=2):
    """The claims an event or change touches: those that are named, and those that use a changed part or, from level 2, one built on it."""
    if level == 3:
        return ["*"]
    def uses(mine):
        for p in parts:         # a claim that names its own cable or language is not touched by another one
            over = built_on([p])
            other = [x for x in mine if STACK[x]["layer"] == STACK[p]["layer"] and x not in over]
            if p in mine or level == 2 and not other and over & set(mine):
                return True
        return False
    return ["*"] if "*" in affects else affects + [c for c, x in saved(v, "parts").items() if c not in affects and uses(x)]


def used_parts(v, id_, names, add):
    caps = [part(x) for x in names]
    saved(v, "parts", {id_: caps})
    for c in caps:
        x = STACK[c]
        me = "PART-" + c.split(":")[1].upper()
        if not v.db.execute("SELECT 1 FROM claims WHERE id=?", (me,)).fetchone():
            text = MAP["validation"]["by_layer"][x["layer"]].format(name=x["name"])
            add(me, "part", text[0].upper() + text[1:], "INTERDEPENDENCIES.md")
        saved(v, "parts", {me: [c]})


# ---------- after something went wrong
def again(v, claim, when, why):
    """Results of this claim that are older than `when` do not count once that moment has come."""
    d = saved(v, "again")
    if [when, why] not in d.get(claim, []):
        saved(v, "again", {claim: sorted(d.get(claim, []) + [[when, why]])})


def actions(v, path, add):
    """Corrective actions: did it remove the cause, does the problem stay away, and was the same cause looked for elsewhere?"""
    for r in identified(table(path, "actions"), path, "problem", "cause", "action", "who"):
        dates = [moment(x) for x in split(r.get("check_on"))]
        done = moment(r["done_on"]) if r.get("done_on") else None
        if not dates or done and min(dates) <= done:
            raise Refused(f"{path}: {r['id']}: check_on needs one or more dates after the action was done, such as 2027-01-31;2027-06-30. A corrective action has to stand the test of time")
        events = split(r.get("event"))
        unknown = [x for x in events if x not in saved(v, "events")]
        if unknown:
            raise Refused(f"{path}: {r['id']}: unknown event {', '.join(unknown)}; give --events too")
        saved(v, "actions", {r["id"]: {"problem": r["problem"], "action": r["action"], "done": done, "check_on": dates, "event": events, "items": split(r.get("items"))}})
        more = {"priority": r.get("priority", "").lower() or "high", "made_by": r["who"]}
        lack = None if done else "the action is not done yet, so there is nothing to validate"
        add(r["id"], "corrective", f"This action removed the cause, and the problem did not come back in any form. Problem: {r['problem']}. Cause: {r['cause']}. Action: {r['action']}", os.path.basename(path), concerns=lack, **more)
        add(r["id"] + "-ELSEWHERE", "corrective", f"The same cause was looked for in every other place, product and shift, and dealt with there: {r['cause']}", os.path.basename(path), concerns=lack, **more)
        add(r["id"] + "-SIDE", "corrective", f"The action made nothing else worse for the users, and nobody works around it: {r['action']}", os.path.basename(path), concerns=lack, **more)
        for d in dates:
            for end in ("", "-SIDE"):
                again(v, r["id"] + end, d, "planned check of the corrective action")


def came_back(v, t):
    """Did an item of a corrective action open again, or did the same kind of defect show up after it?"""
    notes, items = [], {label(it["id"]): it for it in t.items()}
    for id_, x in saved(v, "actions").items():
        mine = [items[i] for i in x["items"] if i in items]
        notes += [f"UNKNOWN item {i} is named by {id_}" for i in x["items"] if i not in items]
        for it in items.values() if x["done"] else []:
            for h in t.db.execute("SELECT at, action FROM history WHERE item=? AND (action IN ('found', 'reopened', 'test failed') OR action LIKE '%opened again')", (it["id"],)):
                when, own = moment(h["at"]), any(it["id"] == m["id"] for m in mine)
                if when > x["done"] and (own if h["action"] != "found" else not own and it["rule"] in {m["rule"] for m in mine if m["rule"]}):
                    why = f"it came back: {label(it['id'])} {h['action']} on {when[:10]} ({it['rule']})"
                    again(v, id_, when, why)
                    notes.append(f"CAME BACK  {id_}: {why}")
    return notes


def no_action(v):
    has = {e for x in saved(v, "actions").values() for e in x["event"]}
    return [e for e, x in saved(v, "events").items() if TRIGGERS[x["kind"]][1] and e not in has]


def seen_at(v, c):
    """When the oldest result that still counts was recorded."""
    return min((moment(r["at"]) for k in v.checks(c["id"]) for r in v.results(k["id"])), default=None)


def due(v, c):
    """Why this claim has to be validated again, or None."""
    first, d = seen_at(v, c), saved(v, "again")
    for when, why in reversed(sorted(d.get(c["id"], []) + (d.get("*", []) if c["kind"] in IN_USE + ("fix", "work", "open") else []))):
        if first and first < when <= this_moment():
            return f"{why} ({when[:16].replace('T', ' ')})"
    return None


def revalidate(v, a, kind):
    rows = v.claims(a.claims) if a.claims else [c for c in v.claims() if due(v, c)]
    if a.on:
        if not a.claims:
            raise Refused("name the claims that get a date")
        for c in rows:
            for d in a.on:
                if moment(d) <= this_moment():
                    raise Refused(f"{d} is not in the future")
                again(v, c["id"], moment(d), a.reason or "planned check")
        v.log(a.by, kind, "revalidation planned", ", ".join(c["id"] for c in rows), {"on": a.on, "reason": a.reason})
        return rows
    for c in rows:
        why = due(v, c) or a.reason
        if words(why) < 3:
            raise Refused(f"{c['id']} is not due; say in --reason why it has to be done again")
        before = V.judge(v, c)[0]
        for k in v.checks(c["id"]):
            v.db.execute("UPDATE results SET live=0 WHERE chk=?", (k["id"],))
        v.db.execute("UPDATE claims SET state='open', reviewed_by=NULL WHERE id=?", (c["id"],))
        rounds = saved(v, "rounds").get(c["id"], [])
        saved(v, "rounds", {c["id"]: rounds + [{"ended": this_moment(), "was": SAY.get(before, before), "why": why}]})
        v.log(a.by, kind, "validated again", c["id"], {"was": before, "why": why})
    return rows


def unclear(r):
    out = []
    vague = sorted({m.lower() for m in V.VAGUE.findall(r["need"])})
    if vague:
        out.append("not measurable: " + ", ".join(vague))
    if not r.get("user"):
        out.append("does not say who needs it")
    if not r.get("situation"):
        out.append("does not say in which situation")
    if re.search(r"\bthe (system|software|device|product) (shall|must)\b", r["need"], re.I):
        out.append("reads like a requirement; ask what the user wants to get done")
    return "; ".join(out) or None


def from_poam(v, t, name, add):
    """Every item, and every kind of step that a person or an AI took on the way."""
    src, steps = f"POA&M {name}", {}
    for it in t.items():
        past = t.db.execute("SELECT * FROM history WHERE item=? ORDER BY n", (it["id"],)).fetchall()
        by = lambda *acts: ", ".join(sorted({h["who"] for h in past if h["action"].startswith(acts) and h["kind"] != "tool"})) or None
        base, more = f"({it['title']}, {it['file']}:{it['line']})", {"priority": it["severity"], "item": it["fingerprint"], "rule": it["rule"], "earlier": f"status {it['status']}, earlier test {it['test_result'] or 'none'}"}
        if it["status"] in ("fixed", "final_review", "closed"):
            add(label(it["id"]), "fix", f"With this fix the problem is gone in real use, and the users can still do their work {base}", src, made_by=by("found", "fix ", "test ", "closed"), **more)
        elif it["status"] in ("deferred", "risk_accepted"):
            add(label(it["id"]), "open", f"The users and the owner know about this, and can live with it until {it['until']} {base}", src, made_by=by("deferred", "risk accepted"), **more)
        else:
            add(label(it["id"]), "open", f"The users can work safely while this is still open {base}", src, made_by=by("found", "fix rejected"), **more)
        if it["applied_in"]:
            add(label(it["id"]) + "-PLACE", "place", f"The approved fix is in place and works in {it['applied_in']} {base}", src, made_by=by("applied in"), **more)
        home = next((cap for p, cap in V.SKILL_OF if (it["rule"] or "").startswith(p)), None)
        saved(v, "open", {label(it["id"]): [home] if home and it["status"] != "closed" else []})
        moved = [h for h in past if h["action"] in ("fix applied", "fix merged", "test failed", "reopened") or h["action"].startswith("applied in")]
        if moved:
            for end in ("", "-PLACE") if it["applied_in"] else ("",):
                again(v, label(it["id"]) + end, moment(moved[-1]["at"]), f"the POA&M moved on: {moved[-1]['action']}")
            for c in [c for c, x in saved(v, "parts").items() if home in x]:
                again(v, c, moment(moved[-1]["at"]), f"{label(it['id'])} in {STACK[home]['name']}: {moved[-1]['action']}")
        for h in past:
            for key, start in (("APPROVALS", ("approved",)), ("DELEGATIONS", ("final review handed to AI",)), ("RETESTS", ("final review: ",)), ("TESTS", ("test passed",)), ("CLOSURES", ("closed",)), ("RETURNED", ("reopened",))):
                if h["action"].startswith(start) and h["kind"] != "tool":
                    steps.setdefault(key, []).append((h["who"], h["kind"], label(it["id"])))
    say = {"APPROVALS": "What was approved is what was really done", "DELEGATIONS": "The AI did only what a person allowed, and allowing it was right", "TESTS": "The tests that passed show what happens in real use",
           "RETESTS": "What was asked again or opened again was then really done", "CLOSURES": "What was closed is solved for the users, and nobody works around it", "RETURNED": "What came back after it was closed is now solved at its cause"}
    for key, rows in steps.items():
        kinds = [k for _, k, _ in rows]
        add(f"FLOW-{key}", "action", f"{say[key]} ({len(rows)} steps, {kinds.count('person')} by people and {kinds.count('agent')} by AIs: {', '.join(sorted({x for *_, x in rows}))})", src, made_by=", ".join(sorted({w for w, *_ in rows})), priority="high")


# ---------- what is really there
def day(text):
    try:
        return dt.date.fromisoformat((text or "")[:10]).isoformat()
    except ValueError:
        raise Refused(f"{text!r} is not a date like 2026-12-31") from None


def snapshot(v, a, kind):
    if os.path.exists(a.out):
        raise Refused(f"{a.out} exists already. Give each state a file of its own, so an older one can still be checked")
    where = places(a.where)
    if not where or "," in where:
        raise Refused("say in one word where this is: development, test, staging, production or unknown, with a detail if useful, such as 'production: Line 2'")
    taken = moment(a.taken)[:19 if len(a.taken.strip()) > 10 else 10]
    if taken > this_moment():
        raise Refused("the date it was taken is in the future")
    if os.path.isdir(a.source):
        if production(where) and kind == "agent" and not saved(v, "roles").get("production"):
            raise Refused("this folder is in production; a person takes the snapshot, or allows AIs there with roles --ai-in-production")
        with tempfile.TemporaryDirectory() as d:
            root = a.source
            if a.version:
                root = os.path.join(d, "code")
                try:
                    V.copy_of(a.source, a.version, root)
                except RuntimeError as exc:
                    raise Refused(str(exc)) from None
            items = files(root)
    else:
        items = export(a.source)
    for x in items:
        if x.get("value") and SECRET.search(f"{x['item']} {x['value']}"):       # enough to see a change, not enough to use it
            x["value"] = "hidden " + hmac.new(v.setting("salt").encode(), x["value"].encode(), "sha256").hexdigest()[:16]
    keys = [(x.get("place", ""), x["item"]) for x in items]
    if not items or len(set(keys)) != len(keys):
        twice = sorted({f"{p} {i}".strip() for p, i in keys if keys.count((p, i)) > 1})[:5] if items else []
        raise Refused("there is nothing in it" if not items else f"listed twice: {', '.join(twice)}. Use the column place to tell them apart")
    exposure.keep_private(os.path.dirname(os.path.abspath(a.out)))
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump({"state": a.name, "where": where, "taken": taken, "by": a.by, "source": os.path.basename(os.path.abspath(a.source)) + (f" {a.version}" if a.version else ""), "items": sorted(items, key=lambda x: (x.get("place", ""), x["item"]))}, fh, indent=1, ensure_ascii=False)
    v.log(a.by, kind, "state taken", a.name, {"where": where, "taken": taken, "items": len(items), "sha256": sha(a.out)})
    return len(items)


def files(root):
    out = []
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(names) + [d for d in dirs if os.path.islink(os.path.join(folder, d))]:
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if os.path.islink(path):
                out.append({"item": rel, "value": "link to " + os.readlink(path)})
            elif os.path.isfile(path):
                out.append({"item": rel, "sha256": sha(path)})
    return out


def export(path):
    if not path.lower().endswith((".csv", ".tsv", ".json")):
        with open(path, encoding="utf-8-sig") as fh:
            rows = [re.fullmatch(r"([0-9a-fA-F]{32,128})\s+[* ]?(.+)", x.strip()) for x in fh if x.strip()]
        if not all(rows):
            raise Refused(f"{path}: use CSV or JSON with the columns place, item, version, sha256 and value, or a list made by sha256sum")
        return [{"item": m[2].removeprefix("./"), "sha256": m[1].lower()} for m in rows]
    out = []
    for r in table(path, "items"):
        x = {"place": r.get("place") or r.get("location") or r.get("device") or "", "item": r.get("item") or r.get("name") or r.get("setting") or r.get("file") or "", "version": r.get("version", ""),
             "sha256": (r.get("sha256") or r.get("hash") or r.get("checksum") or "").lower(), "value": r.get("value", "")}
        if not x["item"] or not (x["version"] or x["sha256"] or x["value"]):
            raise Refused(f"{path}: {x['item'] or 'a row'} needs an item, and a version, a sha256 or a value to compare")
        out.append({k: y for k, y in x.items() if y})
    return out


def state(path):
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    if not {"state", "where", "taken", "items"} <= set(d):
        raise Refused(f"{path} was not made by snapshot")
    return d


def differences(want, have):
    """[(place, item, what, from, to)] and how many are the same. An approved item without a place belongs in every place."""
    b = {(x.get("place", ""), x["item"]): x for x in have["items"]}
    where = sorted({p for p, _ in b}) or [""]
    a = {}
    for x in want["items"]:
        for p in [x["place"]] if x.get("place") else where:
            a[(p, x["item"])] = x
    out, equal = [], 0
    text = lambda x: ", ".join(f"{k} {str(x[k])[:16] if k == 'sha256' else x[k]}" for k in ("version", "sha256", "value") if x.get(k))
    for key in sorted(set(a) | set(b)):
        x, y = a.get(key), b.get(key)
        if x is None or y is None:
            out.append((*key, "added" if x is None else "removed", x, y, f"{'only here' if x is None else 'missing here'}: {text(y or x)}"))
            continue
        both = [k for k in ("version", "sha256", "value") if x.get(k) and y.get(k)]
        if both and all(x[k] == y[k] for k in both):
            equal += 1
        else:
            note = " (the version number is the same, but the content is not)" if x.get("version") and x.get("version") == y.get("version") and x.get("sha256") != y.get("sha256") else "" if both else " (nothing that can be compared)"
            out.append((*key, "changed", x, y, f"{text(x)} -> {text(y)}{note}"))
    return out, equal


def allowed(path):
    rows = identified(table(path, "changes"), path, "item", "change") if path else []
    for r in rows:
        if r["change"].lower() not in ("added", "removed", "changed"):
            raise Refused(f"{path}: {r['id']}: change is added, removed or changed")
        if r.get("approved_on"):
            day(r["approved_on"])
    return rows


def approval(rows, d, taken):
    """(the approved change that covers this difference, or None, why a near one does not count)."""
    place, item, what, _, new, _ = d
    why = ""
    for r in rows:
        if r["change"].lower() != what or not fnmatch.fnmatchcase(item, r["item"]) or r.get("place", "") not in ("*", place):
            continue
        name = r["id"]
        if not r.get("approved_by"):
            why = f"{name} names it, but nobody approved it"
        elif not r.get("approved_on"):
            why = f"{name} has no approval date"
        elif day(r["approved_on"]) > taken:
            why = f"{name} was approved on {r['approved_on']}, after it was already in place"
        elif what != "removed" and not any(r.get("to_" + k) for k in ("version", "sha256", "value")):
            why = f"{name} does not say which version, checksum or value was approved"
        elif what != "removed" and any(r.get("to_" + k) and r["to_" + k].lower() != str(new.get(k, "")).lower() for k in ("version", "sha256", "value")):
            why = f"{name} approved something else"
        else:
            return r, ""
    return None, why


def compare(v, a, kind):
    """Turnover: what was approved against what is there. Changes: before against after. Every difference needs an approval."""
    turnover = kind == "turnover"
    base, actual = (a.approved, a.actual) if turnover else (a.before, [a.after])
    want, rows, log = state(base), allowed(a.changes), []
    exposure.keep_private(a.out)
    done = saved(v, "states")
    for path in actual:
        have = state(path)
        if want["taken"] > have["taken"]:
            raise Refused(f"{have['state']} was taken on {have['taken']}, before {want['state']} on {want['taken']}. Take a new one")
        diff, equal = differences(want, have)
        live, tag = bool(production(have["where"])), re.sub(r"[^A-Za-z0-9]+", "-", have["state"]).strip("-").upper() + ("" if turnover else "-CHANGES")
        ok, bad = {}, []
        for d in diff:
            r, why = approval(rows, d, have["taken"])
            if r:
                ok.setdefault(r["id"], (r, []))[1].append(d)
            else:
                bad.append((d, why))
            log.append([have["state"], have["where"], d[0], d[1], d[2], d[5], r["id"] if r else "", r["approved_by"] if r else "", why or ("" if r else "no approval")])
        lost = [] if turnover else [r for r in rows if r["id"] not in ok]
        for r, _ in ok.values():
            named, caps, why = split(r.get("affects")), [part(p) for p in split(r.get("parts"))], f"approved change {r['id']} is in {have['state']}"
            if turnover and not named and not caps or any(w == why for x in saved(v, "again").values() for _, w in x):
                continue
            named = named or ([] if caps else ["*"])        # nobody said what it touches
            level, because = level_of(v, r.get("kind", "").lower() if r.get("kind", "").lower() in TRIGGERS else "change", dict(r, where=have["where"]), named, caps)
            print(f"LEVEL {LEVELS[level][0]} for {r['id']}, because {'; '.join(because)}")
            for x in touched(v, named, caps, level):
                again(v, x, moment(have["taken"]), why)
        src, now_ = f"{want['state']} against {have['state']}, taken {have['taken']}", set()

        def add(id_, *x, **k):
            now_.add(id_)
            v.add(id_, *x, src, who=a.by, **k)
        done[tag] = {"from": want["state"], "state": have["state"], "where": have["where"], "taken": have["taken"], "same": equal, "approved": sum(len(x) for _, x in ok.values()), "unapproved": len(bad), "not_in_place": len(lost),
                     "file": os.path.abspath(path), "sha256": sha(path), "base": os.path.abspath(base), "base_sha256": sha(base)}
        add(f"STATE-{tag}", "turnover", f"The list of {have['state']} ({have['where']}, {len(have['items'])} items, taken {have['taken']}, sha256 {sha(path)[:12]}) shows everything that is really there, and shows it correctly", priority="critical" if live else "high", made_by=have["by"],
            earlier=f"compared with {want['state']}: {equal} the same, {len(diff) - len(bad)} differ as approved, {len(bad)} differ without approval")
        for d in group(bad):
            add(f"DIF-{tag}-" + digest([d["place"], d["item"], d["what"]])[:8], "unapproved", f"This difference is known, safe and wanted, although nobody approved it: {d['text']}", priority="critical" if live else "high", concerns=d["why"] or "no approval was found")
        for r, x in ok.values():
            add(f"CHG-{tag}-{r['id']}", "change", f"Approved change {r['id']} does in real use what it was approved for, and nothing else: {r.get('reason') or 'no reason given'} ({len(x)} items: {', '.join(sorted({i[1] for i in x})[:5])})",
                priority="high" if live else None, made_by=", ".join(filter(None, [r["approved_by"], r.get("done_by")])), concerns=None if r.get("reason") else "the approval does not say what the change is for")
        for r in lost:
            add(f"CHG-{tag}-{r['id']}", "unapproved", f"It is known and wanted that change {r['id']} is on the list, but not in place as approved: {r['item']} {r['change']}", priority="high", concerns="approved change was not found in " + have["state"])
        for c in v.claims():        # what an earlier comparison showed, and this one does not
            if re.match(rf"(DIF|CHG)-{re.escape(tag)}-", c["id"]) and c["id"] not in now_ and not c["claim"].startswith("GONE"):
                v.add(c["id"], "unapproved", f"GONE since {have['taken']}: it is known why, and what it did in the meantime harmed nobody. Before: {c['claim']}", src, who=a.by, priority=c["priority"])
    v.setting("states", json.dumps(done))
    v.log(a.by, "agent" if a.agent or a.model else "person", "compared", kind, {k: {x: y for x, y in s.items() if x not in ("file", "base")} for k, s in done.items()})
    with open(os.path.join(a.out, f"{kind}-differences.csv"), "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        plain = lambda x: "'" + x if isinstance(x, str) and x[:1] in "=+-@\t" and x else x
        w.writerow(["State", "Where", "Place", "Item", "Difference", "From and to", "Approved as", "Approved by", "Why it does not count as approved"])
        w.writerows([[plain(x) for x in r] for r in log])
    return done


def group(bad):
    """One claim for each difference, or one for each folder and place when there are many."""
    if len(bad) <= MANY:
        return [{"place": d[0], "item": d[1], "what": d[2], "why": why, "text": f"{d[1]}{' at ' + d[0] if d[0] else ''} {d[2]}: {d[5]}"} for d, why in bad]
    out = {}
    for d, why in bad:
        out.setdefault((d[0], d[1].split("/")[0] if "/" in d[1] else "(single items)", d[2]), []).append((d, why))
    return [{"place": p, "item": top, "what": what, "why": "; ".join(sorted({w for _, w in rows if w})[:3]), "text": f"{len(rows)} items {what} in {top}{' at ' + p if p else ''}: {', '.join(d[1] for d, _ in rows[:5])}{' and more, all in the list of differences' if len(rows) > 5 else ''}, digest {digest([[d[1], d[5]] for d, _ in rows])[:8]}"} for (p, top, what), rows in out.items()]


# ---------- the plan
def questions(v, out):
    rows = [c for c in v.claims() if c["state"] == "open"]
    cell = lambda x: str(x or "").replace("|", "\\|").replace("\n", " ")
    cover, states = coverage(v), saved(v, "states")
    page = [f"# Validation: questions for you ({v.setting('project')})", "", "The AIs can do the work, but nothing starts until you answered these.", "",
            "1. **Who uses it, and who decides at the end?** Name the real users, or who speaks for them, and the owner.",
            "2. **What is missing from this list?** Think of a normal day, a bad day, the night shift, maintenance, a failure, the start after it, and someone who uses it in a wrong way.",
            "3. **What happened since the last time?** For each: when, and what did it touch? If it went wrong: the cause, the action taken, and when you look whether it worked."] + [f"   - `{k}`: {t}" + (" (needs a corrective action)" if x else "") for k, (t, x, *_) in TRIGGERS.items()] + ["   The level of validation, `targeted`, `extended` or `full`, follows from what changed, what is new, where it is, safety, and what other skills found. You can raise it. Lowering it needs your name and a reason."] + [
            "4. **Which parts carry it?** Languages, control logic, protocols, cables, radio, devices, and each input and output that people rely on. Use the names on `INTERDEPENDENCIES.md`.",
            "5. **What do people do today that nobody wrote down?** Workarounds, bypassed alarms, shared accounts, paper notes.",
            "6. **When does each need count as met?** The exact result, with numbers, as the user would see it.",
            "7. **How real can each check be?**"] + [f"   - `{k}`: {t}" for k, t in SETTINGS.items()]
    page += ["8. **What is being handed over, and what runs now?** For each place: who can export the list of programs, versions, checksums and settings, and on which day? Who has the list of approved changes?" + ("" if states else " **Nothing was compared yet.**"),
             "9. **Which roles do you give to AIs, and how independent must each check be?** Approver, second tester, reviewer: `ai` or `person`. " + ", ".join(f"`{k}`" for k in V.LEVELS) + ".",
             "10. **Where may it run?** Never in production, unless you allow that for a claim, with a time and a way to stop.", "11. **Which criteria belong to FAT, SAT or UAT?** They go to functional acceptance, and the results come back here.", ""]
    if cover["bare"]:
        page += ["## Needs that no requirement covers", ""] + [f"- {x}" for x in cover["bare"]] + [""]
    if cover["weak"]:
        page += ["## Needs whose requirement is not verified", ""] + [f"- {x}" for x in cover["weak"]] + [""]
    page += ["## Claims", "", "| ID | Kind | Claim | Work of | From | Priority | Look at this first |", "|---|---|---|---|---|---|---|"]
    page += [f"| {c['id']} | {V.KINDS[c['kind']]} | {cell(c['claim'])} | {cell(c['made_by'])} | {cell(c['source'])} | {c['priority']} | {cell(c['concerns'])} |" for c in rows]
    hidden = sum(bool(c["earlier"]) for c in rows)
    if hidden:
        page += ["", f"Earlier results exist for {hidden} of these. They stay hidden until the tester recorded its own."]
    form = {"repeat_share": 10, "claims": [{"id": c["id"], "claim": c["claim"], "independence": "", "made_by": c["made_by"], "made_by_model": "", "criterion": "", "production_allowed_reason": "",
                                          "checks": [{"case": "normal", "method": "demonstration", "setting": "", "users": "", "steps": "", "command": "", "expect": "", "control": "", "environment": "test", "differs_from_real_use": "", "differs_from_earlier_test": ""}]} for c in rows]}
    exposure.keep_private(out)
    for name, text in (("validation-questions.md", "\n".join(page) + "\n"), ("validation-plan.json", json.dumps(form, indent=2, ensure_ascii=False) + "\n")):
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    return len(rows)


def plan_problems(c, p):
    out, name, checks = plain_problems(c, p), c["id"], p.get("checks") or []
    for i, k in enumerate(checks, 1):
        at = f"{name} check {i}"
        if k.get("setting") not in SETTINGS:
            out.append(f"{at}: setting must be {', '.join(SETTINGS)}")
        elif k["setting"] != "real" and words(k.get("differs_from_real_use")) < 3:
            out.append(f"{at}: say in differs_from_real_use what is not like the real use")
    if c["kind"] in IN_USE and not any(k.get("setting") in ("real", "representative") for k in checks) and not any(words(k.get("realism_reason")) >= 4 for k in checks):
        out.append(f"{name}: one check has to be real or representative. If that is not possible, say why in realism_reason; the report shows it")
    if c["kind"] in OF_USERS and not any(words(k.get("users")) >= 2 for k in checks):
        out.append(f"{name}: say in users who does it: real users, or who stands in for them")
    if c["kind"] in ("need", "scenario") and checks and {k.get("case") for k in checks} <= {"normal"}:
        out.append(f"{name}: only a normal day; add a limit, degraded, emergency, maintenance, recovery or misuse case")
    if c["kind"] == "corrective" and not any(words(k.get("would_show")) >= 4 for k in checks):
        out.append(f"{name}: say in would_show how the problem would be seen if it were still there. No complaint is not proof")
    if c["kind"] == "corrective" and checks and {k.get("case") for k in checks} <= {"normal"}:
        out.append(f"{name}: try the situation in which it went wrong, not only a normal day")
    return list(dict.fromkeys(out))


def review(v, ids, choice, who, role, reason, kind="person", *rest):
    for c in v.claims(ids):
        x = saved(v, "actions").get(re.sub(r"-SIDE$", "", c["id"])) if c["kind"] == "corrective" else None
        if x and choice == "accept" and not any(r["result"] == "fail" for k in v.checks(c["id"]) for r in v.results(k["id"])):
            if not x["done"]:
                raise Refused(f"{c['id']}: the action is not done yet")
            if (seen_at(v, c) or "") < x["check_on"][0]:
                raise Refused(f"{c['id']}: it is too early to say that the problem stays away; look at it on or after {x['check_on'][0][:10]}")
        if c["kind"] == "unapproved" and kind == "agent" and choice == "accept" and V.judge(v, c)[0] == "needs review" and not any(r["result"] == "fail" for k in v.checks(c["id"]) for r in v.results(k["id"])):
            raise Refused(f"{c['id']}: nobody approved this difference, and only a person can accept it")
    return plain_review(v, ids, choice, who, role, reason, kind, *rest)


def plan(v, path, *rest):
    """Each claim needs a criterion of its own. One text for many claims says that nobody thought about them."""
    with open(path, encoding="utf-8") as fh:
        form = json.load(fh)
    flat = lambda t: " ".join(str(t or "").split()).casefold()
    seen = {flat(c["criterion"]): c["id"] for c in v.claims() if c["criterion"] and c["id"] not in {p.get("id") for p in form.get("claims", [])}}
    twice = []
    for p in form.get("claims", []):
        said = flat(p.get("criterion"))
        if said and said in seen:
            twice.append(f"{p['id']} has the same criterion as {seen[said]}")
        seen.setdefault(said, p.get("id"))
    if twice:
        raise Refused("the plan is not ready:\n  " + "\n  ".join(twice) + "\nSay for each claim what makes this one true")
    return plain_plan(v, path, *rest)


V.plan_problems, V.review, V.plan = plan_problems, review, plan


# ---------- standing
def coverage(v):
    needs, reqs = saved(v, "needs"), saved(v, "requirements")
    return {"needs": needs, "bare": [n for n, x in needs.items() if not x], "unknown": sorted({r for x in needs.values() for r in x if reqs and r not in reqs}),
            "weak": [f"{n}: {r} is {reqs[r]['state']}" for n, x in needs.items() for r in x if r in reqs and reqs[r]["state"] not in (None, "verified")]}


SAY = {"verified": "validated"}


def standing(v):
    out = []
    for c, s, n in V.standing(v):
        why = due(v, c)
        out.append((c, "due again", [f"validate it again, because {why}; start with revalidate"]) if why else (c, SAY.get(s, s), n))
    return out


def how_real(v, c):
    """The most real setting in which a check of this claim gave a result."""
    seen = [k.get("setting") for k in v.checks(c["id"]) if v.results(k["id"])]
    return next((s for s in SETTINGS if s in seen), None)


def audit(v):
    bad = v.audit()
    for tag, s in saved(v, "states").items():
        for path, h in ((s["file"], s["sha256"]), (s["base"], s["base_sha256"])):
            if not os.path.exists(path):
                bad.append(f"{tag}: {path} is missing")
            elif sha(path) != h:
                bad.append(f"{tag}: {path} was changed after it was compared")
    return bad


def decide(v, a):
    """A real user or the owner says whether it is fit for its use. Any later change ends this."""
    bad = audit(v)
    if bad:
        raise Refused("the record has a problem: " + "; ".join(bad))
    if words(a.represents) < 2:
        raise Refused("say in --represents whom you speak for, such as 'operators of Line 2, all shifts'")
    rows, states = standing(v), saved(v, "states")
    if not rows:
        raise Refused("there is nothing to decide on")
    mine = [c["id"] for c, *_ in rows if any(same(a.by, x.strip()) for x in (c["made_by"] or "").split(","))]
    built = [c["id"] for c, *_ in rows if c["id"] in mine and c["kind"] in ("fix", "change", "place")]
    if a.role == "user" and built:
        raise Refused(f"{a.by} worked on {', '.join(built[:5])} and cannot speak for the users")
    open_, conditions = {c["id"]: (c, s) for c, s, _ in rows if s != "validated"}, []
    if a.choice == "refuse":
        if words(a.reason) < 3:
            raise Refused("say in --reason what is missing, so that somebody can work on it")
    else:
        if not states and words(a.no_turnover) < 4:
            raise Refused("nobody compared what is handed over, or what runs in production, with what was approved. Do that with snapshot and turnover, or say in --no-turnover why it is not needed")
        old = [f"{s['state']} ({s['taken']})" for s in states.values() if production(s["where"]) and (dt.date.today() - dt.date.fromisoformat(s["taken"][:10])).days > FRESH]
        if old:
            raise Refused(f"older than {FRESH} days: {', '.join(old)}. Production may have changed since; take a new export and compare again")
        ev = {e: x["when"] for e, x in saved(v, "events").items() if TRIGGERS[x["kind"]][2]}
        late = [f"{s['state']} ({s['taken']})" for s in states.values() if ev and s["taken"] < max(ev.values())]
        if late:
            raise Refused(f"the last event that may have changed something was on {max(ev.values())[:16].replace('T', ' ')}, and this was taken before that, or without a time: {', '.join(late)}. Take it again and compare, so that nothing temporary stays unnoticed")
    if a.choice == "accept" and any(x["kind"] == "design" for x in saved(v, "events").values()):
        lack = [t for t, kinds in WHOLE.items() if not any(c["kind"] in kinds for c, *_ in rows)]
        if lack:
            raise Refused(f"something new needs a full validation, and nothing here is about {'; '.join(lack)}")
    if a.choice == "accept" and no_action(v):
        raise Refused(f"no corrective action for {', '.join(no_action(v))}. Add one, or accept with conditions")
    if a.choice == "accept" and open_:
        raise Refused(f"{len(open_)} claims are not validated: {', '.join(list(open_)[:8])}. Finish them, or accept with conditions")
    if a.choice == "accept-with-conditions":
        given = {r["claim"]: r for r in table(a.conditions, "conditions")} if a.conditions else {}
        lack = []
        for id_, (c, s) in open_.items():
            r = given.get(id_)
            if not r:
                lack.append(f"{id_} ({s}) has no condition")
            elif words(r.get("condition")) < 3 or not r.get("owner"):
                lack.append(f"{id_}: say what has to happen or how it may be used until then, and who takes care of it")
            elif not r.get("until") or day(r["until"]) <= dt.date.today().isoformat():
                lack.append(f"{id_}: give a future date in until")
            elif c["kind"] == "safety" and not r.get("safety_person"):
                lack.append(f"{id_} is about safety: name the functional safety person who agreed in safety_person")
            else:
                conditions.append({k: r.get(k) for k in ("claim", "condition", "owner", "until", "safety_person") if r.get(k)})
        for e in no_action(v):
            r = given.get(e)
            if e not in open_ and not (r and words(r.get("condition")) >= 3):
                lack.append(f"{e} has no corrective action and no condition")
        if not open_ and not no_action(v):
            raise Refused("nothing is open, so no condition is needed; use accept")
        if lack:
            raise Refused("not ready:\n  " + "\n  ".join(lack))
    d = {"choice": a.choice, "by": a.by, "role": a.role, "represents": a.represents, "on": now(), "state": V.fingerprint(v), "reason": a.reason, "no_turnover": None if states else a.no_turnover, "conditions": conditions, "until": min((c["until"] for c in conditions), default=None), "own_work": mine}
    v.setting("decision", json.dumps(d))
    v.log(a.by, "person", "decision", a.choice, d)
    return d


def decision(v):
    """(the decision, or None, why it does not count). It counts only for the state it was made on, and until its first date."""
    d = json.loads(v.setting("decision") or "null")
    if not d:
        return None, "nobody decided yet"
    row = v.db.execute("SELECT who, kind, detail FROM history WHERE action='decision' ORDER BY n DESC LIMIT 1").fetchone()
    if not row or row["kind"] != "person" or row["who"] != d["by"] or json.loads(row["detail"]) != d:
        return None, "the decision does not match the history"
    if d["state"] != V.fingerprint(v):
        return None, f"something changed after {d['by']} decided on {d['on'][:10]}, so a new decision is needed"
    late = [c["id"] for c, s, _ in standing(v) if s == "due again"]
    if late:
        return None, f"{', '.join(late[:5])}{' and more' if len(late) > 5 else ''} must be validated again, so a new decision is needed"
    if d["until"] and d["until"] < dt.date.today().isoformat():
        return None, f"a condition ended on {d['until']}, so a new decision is needed"
    return d, ""


# ---------- what comes next
def after(v):
    out, failed = [], {}
    for c, s, need in standing(v):
        home = next((cap for p, cap in V.SKILL_OF if (c["rule"] or "").startswith(p)), None)
        k = c["kind"]
        if s == "failed":
            failed.setdefault(k, []).append(c["id"])
            out.append((c["id"], *{"need": (None, "The product does not give the users what they need. The owner decides: change the requirement, the product or the way of working. Then verify and validate again"),
                                   "requirement": (None, "Nobody needs this. The owner decides whether it stays"), "unapproved": ("orchestration:traceability", "Nobody approved this difference. Put it on the POA&M; a person approves it, has it undone, or has it corrected"),
                                   "turnover": (None, "The list does not show what is really there. Take a new one before anything else is decided"), "handover": (None, "It goes back to whoever hands it over"), "part": (next(iter(saved(v, "parts").get(c["id"], [])), None), "It does not work in real use, so its own skill looks for the defect"),
                                   "interface": (next(iter(saved(v, "parts").get(c["id"], [])), None) or "dynamic-testing:input-output", "What arrives is not right, so the parts that carry it are tested"),
                                   "corrective": ("corrective-action:root-cause", "The problem came back, or the cause is still there somewhere. Look for the cause again, not for another repair"),
                                   "event": ("corrective-action:root-cause", "It is not solved for the users. Find the cause, and take back what is only temporary")}
                        .get(k if k != "scenario" else "need", (home or "remediation:pull-request", "It does not work in real use, so it has to be fixed again"))))
        elif s == "due again":
            out.append((c["id"], "validation:intended-use", need[0][0].upper() + need[0][1:]))
        elif s == "validated":
            if k in ("scenario", "safety") or c["priority"] == "critical" and k in IN_USE:
                out.append((c["id"], "operational-test:evaluation", "It works in the case that was tried. Operational testing shows whether it holds over time and under load"))
        elif s == "disagreement" and any("a person finds out" in x for x in need):
            out.append((c["id"], None, "Two testers disagree; a person decides"))
        elif k == "acceptance":
            out.append((c["id"], "functional-acceptance:test", f"Runs in {c['rule']}. Give them the test sheet, and record the result here"))
        elif k == "gap":
            g = next((g for f in gaps.folders().values() for g in gaps.load(f)["gaps"] if g["id"] == c["id"]), None)
            out += [(c["id"], r["skill"], r["add"]) for r in (g or {}).get("roadmap", [])] or [(c["id"], None, "A person closes this gap, as its GAPS.md says")]
        elif k in ("fix", "place") and s == "not planned":
            out.append((c["id"], "verification:independent", "Verify the fix first, if that was not done; then validate it here"))
    for e, x in saved(v, "events").items():
        if next((s for c, s, _ in standing(v) if c["id"] == e), None) != "validated":
            out += [(e, cap, f"{x['kind'].capitalize()}: {x['what']}. Its result comes back here before a new decision") for cap in dict.fromkeys(TRIGGERS[x["kind"]][4] + tuple(x["parts"]))]
    for c, s, _ in standing(v):
        if c["kind"] == "part" and s != "validated":
            out.append((c["id"], saved(v, "parts")[c["id"]][0], "Its own skill looks for defects in this part; its result comes back here"))
    out += [(", ".join(ids), "corrective-action:root-cause", f"{len(ids)} claims of the same kind failed ({V.KINDS[k].lower()})") for k, ids in failed.items() if len(ids) > 1]
    return out


def next_steps(v, folder):
    with open(os.path.join(V.ROOT, "catalog.json"), encoding="utf-8") as fh:
        have = {c: s["name"] for s in json.load(fh)["skills"] for c in s["capabilities"]}
    lines, claims = [], {c["id"]: c for c in v.claims()}
    for ids, cap, why in after(v):
        lines.append(f"{ids}  ->  {cap or 'a person'}" + (f" ({have[cap]})" if cap in have else " (no skill yet, a person takes it)" if cap else "") + f": {why}")
        c = claims.get(ids)
        if folder and cap and c is not None and c["kind"] != "gap":
            exposure.keep_private(folder)
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "e.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"tool": "validation", "finding": finding(v, c)}, fh)
                sys.stdout, keep = io.StringIO(), sys.stdout
                try:
                    chain.handoff(argparse.Namespace(evidence=path, needs=cap, reason=why, out=folder, no_wait=True))
                finally:
                    sys.stdout = keep
    return lines


def finding(v, c):
    return {"fingerprint": c["item"] or digest([v.setting("project"), c["id"]])[:16], "rule": c["rule"] if c["item"] else "VAL-" + c["kind"].upper(), "title": f"{c['id']}: {c['claim']}"[:300], "file": c["source"], "line": 0}


def sheets(v, stage, out):
    """What FAT, SAT or UAT has to do, with empty fields for what was seen."""
    rows = [(c, k) for c in v.claims() if c["kind"] == "acceptance" and c["rule"] == stage for k in v.checks(c["id"])]
    if not rows:
        raise Refused(f"no planned {stage} criterion")
    if v.setting("locked") != v.plan_hash():
        raise Refused("the plan has to be approved first")
    exposure.keep_private(out)
    page = [f"# {stage} test sheet: {v.setting('project')}", "", f"Plan {v.setting('locked')[:12]}, approved by {v.setting('approved_by')}. Do the steps as written, and write what you see. Do not change a criterion here.", ""]
    for c, k in rows:
        page += [f"## {k['id']}: {c['claim']}", "", f"- **Passes when:** {c['criterion']}", f"- **Case:** {k['case']}, {k['setting']} setting, in {k['environment']}", f"- **Done by:** {k.get('users', '')}", f"- **Steps:** {k['steps']}", f"- **Expected:** {k['expect']}", "",
                 "| Seen | Result | Name | Date | Evidence |", "|---|---|---|---|---|", "|  | pass / fail / inconclusive |  |  |  |", ""]
    path = os.path.join(out, f"{stage.lower()}-sheet.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(page))
    return path, len(rows)


# ---------- report
HEAD = {"accept": "Fit for its use", "accept-with-conditions": "Fit for its use, with conditions", "refuse": "Not fit for its use"}


@attribution.traced
def report(v, out):
    exposure.keep_private(out)
    rows, bad, (d, why), states, cover = standing(v), audit(v), decision(v), saved(v, "states"), coverage(v)
    count = {}
    for _, s, _ in rows:
        count[s] = count.get(s, 0) + 1
    good = bool(d) and d["choice"] == "accept" and not bad
    cell = lambda x: str(x if x is not None else "").replace("|", "\\|").replace("\n", " ")
    page = [f"# Validation report: {v.setting('project')}", "", f"{now()}. **" + (f"{HEAD[d['choice']]}, decided by {d['by']} ({d['role']}, for {d['represents']})." if d else f"No decision counts: {why}.") + f"** {count.get('validated', 0)} of {len(rows)} claims are validated.", "",
            "| State | Claims |", "|---|---|"] + [f"| {s.capitalize()} | {n} |" for s, n in sorted(count.items())]
    if d and d["reason"]:
        page += ["", f"Reason: {d['reason']}"]
    if d and d["conditions"]:
        page += ["", "## Conditions", "", "| Claim | Until then | Takes care of it | Until | Functional safety |", "|---|---|---|---|---|"] + [f"| {c['claim']} | {cell(c['condition'])} | {cell(c['owner'])} | {c['until']} | {cell(c.get('safety_person'))} |" for c in d["conditions"]] + ["", f"The decision ends on {d['until']}, the first of these dates."]
    page += ["", "## What is handed over and what runs", ""]
    if states:
        page += ["| State | Where | Taken | Compared with | The same | Differ as approved | Differ without approval | Approved, but not in place |", "|---|---|---|---|---|---|---|---|"]
        page += [f"| {cell(s['state'])} | {cell(s['where'])} | {s['taken']} | {cell(s['from'])} | {s['same']} | {s['approved']} | {'**' + str(s['unapproved']) + '**' if s['unapproved'] else 0} | {s['not_in_place']} |" for s in states.values()]
    else:
        page += [f"**Not compared.** {('Reason: ' + d['no_turnover']) if d and d['no_turnover'] else 'Nobody knows from this record whether what is handed over or running is what was approved.'}"]
    real = {}
    for c, s, _ in rows:
        if s == "validated":
            real[how_real(v, c)] = real.get(how_real(v, c), 0) + 1
    page += ["", "## How real the checks were", "", "| Setting | Validated claims |", "|---|---|"] + [f"| {k.capitalize()}: {t} | {real.get(k, 0)} |" for k, t in SETTINGS.items()]
    excuse = [(k["id"], k["realism_reason"]) for c, *_ in rows for k in v.checks(c["id"]) if k.get("realism_reason")]
    page += [""] + [f"- {i} was not checked in real use: {t}" for i, t in excuse]
    used = {}
    for i, caps in saved(v, "parts").items():
        for x in caps:
            used.setdefault(x, []).append(i)
    if used:
        with open(os.path.join(V.ROOT, "catalog.json"), encoding="utf-8") as fh:
            have = {c: k["name"] for k in json.load(fh)["skills"] for c in k["capabilities"]}
        state_of = {c["id"]: s for c, s, _ in rows}
        page += ["", "## Parts of the stack in use", "", "| Part | Layer | Used by | In real use | Its own skill |", "|---|---|---|---|---|"]
        page += [f"| {STACK[x]['name']} | {STACK[x]['layer']} | {', '.join(i for i in ids if not i.startswith('PART-')) or 'nothing listed'} | {state_of.get('PART-' + x.split(':')[1].upper(), '')} | {have.get(x, 'not built yet; a person tests it')} |" for x, ids in sorted(used.items())]
    if cover["needs"]:
        page += ["", "## Needs and requirements", "", f"- Needs: {len(cover['needs'])}. Without a requirement: {', '.join(cover['bare']) or 'none'}", f"- Requirement not verified: {'; '.join(cover['weak']) or 'none known'}", f"- Named by a need, but not on the list: {', '.join(cover['unknown']) or 'none'}",
                 f"- Requirements that no need names: {', '.join(c['id'] for c, *_ in rows if c['kind'] == 'requirement') or 'none'}"]
    ev, act, rounds = saved(v, "events"), saved(v, "actions"), saved(v, "rounds")
    if ev or act or rounds:
        state_of = {c["id"]: s for c, s, _ in rows}
        page += ["", "## What made a new look necessary", ""]
        if ev:
            page += ["| Event | Kind | When | What | Level | Touched | Corrective action | State |", "|---|---|---|---|---|---|---|---|"]
            page += [f"| {e} | {x['kind']} | {x['when'][:16].replace('T', ' ')} | {cell(x['what'])} | {x['level']}: {cell(x['why'])} | {'everything' if '*' in x['affects'] else ', '.join(x['affects'])} | {', '.join(i for i, y in act.items() if e in y['event']) or ('**none**' if TRIGGERS[x['kind']][1] else 'not needed')} | {state_of.get(e, '')} |" for e, x in ev.items()] + [""]
        if act:
            page += ["| Corrective action | Done | Check on | Cause gone | Other places | Nothing worse |", "|---|---|---|---|---|---|"]
            page += [f"| {i}: {cell(x['action'])} | {(x['done'] or 'not yet')[:10]} | {', '.join(d[:10] for d in x['check_on'])} | {state_of.get(i, '')} | {state_of.get(i + '-ELSEWHERE', '')} | {state_of.get(i + '-SIDE', '')} |" for i, x in act.items()] + [""]
        if rounds:
            page += ["Validated again:", ""] + [f"- {i}: was {x['was']} until {x['ended'][:16].replace('T', ' ')}, then done again because {cell(x['why'])}" for i, y in rounds.items() for x in y]
    page += ["", "## Claims", "", "| Claim | Kind | Work of | Statement | True when | Checks | State | Reviewed by |", "|---|---|---|---|---|---|---|---|"]
    data = []
    for c, s, need in rows:
        checks = v.checks(c["id"])
        said = "; ".join(f"{k['id'].split('/')[-1]} {k['case']}, {k['setting']}: " + (", ".join(f"{r['result']} ({r['who']})" for r in v.results(k["id"])) or "no result") for k in checks)
        page.append(f"| {c['id']} | {V.KINDS[c['kind']]} | {cell(c['made_by'])} | {cell(c['claim'])} | {cell(c['criterion'])} | {cell(said)} | {s} | {c['reviewed_by'] or ''} |")
        data.append({"id": c["id"], "kind": c["kind"], "claim": c["claim"], "work_of": c["made_by"], "source": c["source"], "priority": c["priority"], "criterion": c["criterion"], "independence": c["independence"], "state": s, "requirements": cover["needs"].get(c["id"], []), "parts": saved(v, "parts").get(c["id"], []), "events": [e for e, x in ev.items() if c["id"] in x["affects"] or "*" in x["affects"]], "most_real": how_real(v, c), "still_needed": "; ".join(need), "earlier_result": V.shown(v, c),
                     "reviewed_by": c["reviewed_by"], "checks": [dict(k, results=[{x: r[x] for x in ("at", "who", "kind", "model", "session", "result", "observed", "evidence_sha256")} | {"evidence": os.path.basename(r["evidence"])} for r in v.results(k["id"])]) for k in checks]})
    left = [(c, s, n) for c, s, n in rows if s != "validated"]
    if left:
        page += ["", "## Not validated", ""] + [f"- **{c['id']}** ({s}): {'; '.join(n) or 'it is false in real use'}" for c, s, n in left]
    people = sorted({r["who"] for r in v.db.execute("SELECT who FROM history WHERE kind='person'")})
    ais = {f"{r['who']} ({r['model']}, session {r['session']}): tester" for r in v.db.execute("SELECT * FROM results WHERE live=1 AND kind='agent'")}
    for h in v.db.execute("SELECT who, action, detail FROM history WHERE kind='agent' AND action IN ('plan approved','review','repeat asked')"):
        x = json.loads(h["detail"])
        ais.add(f"{h['who']} ({x['model']}, session {x['session']}): {'approver' if h['action'] == 'plan approved' else 'reviewer'}")
    page += ["", "## Who did what", "", f"- Plan approved by: {v.setting('approved_by') if v.setting('locked') else 'nobody yet'}", f"- Roles: approver {v.role('approver')}, second tester {v.role('tester')}, reviewer {v.role('reviewer')}", f"- People on record: {', '.join(people) or 'none'}",
             f"- AIs on record: {'; '.join(sorted(ais)) or 'none'}. What an AI says about its model and session is stated, not proven."]
    if d and d["own_work"]:
        page += [f"- {d['by']} also worked on: {', '.join(d['own_work'])}"]
    page += [f"- History: {'complete, nothing was changed' if not bad else 'PROBLEM: ' + '; '.join(bad)}", "", "## Limits of this report", "", "- It covers the needs, places and items listed here, on the days they were looked at. Production can change the next day.",
             "- The comparison is as complete as the exports. It cannot see what an export leaves out.", "- It supports a decision by a user or the owner. It is not a certificate, a safety assessment or a permission to operate."]
    text = "\n".join(page) + "\n"
    with open(os.path.join(out, "validation-report.md"), "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\n{3,}", "\n\n", text))
    with open(os.path.join(out, "validation-report.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "validation", "project": v.setting("project"), "generated": now(), "plan": v.setting("locked"), "decision": d, "no_decision_because": why or None, "states": {k: {x: y for x, y in s.items() if x not in ("file", "base")} for k, s in states.items()}, "coverage": cover, "events": ev, "actions": act, "rounds": rounds, "history_problems": bad, "claims": data}, fh, indent=2, ensure_ascii=False)
    with open(os.path.join(out, "validation-findings.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "validation", "results": [{"finding": finding(v, c), "result": "confirmed"} for c, s, _ in rows if s == "failed" and not c["item"]]}, fh, indent=2, ensure_ascii=False)
    with open(os.path.join(out, "validation-report.csv"), "w", encoding="utf-8-sig", newline="") as fh:
        w, keys = csv.writer(fh), ("id", "kind", "claim", "work_of", "source", "priority", "requirements", "parts", "events", "criterion", "most_real", "state", "still_needed", "reviewed_by")
        plain = lambda x: "'" + x if isinstance(x, str) and x[:1] in "=+-@\t" and x else x       # a spreadsheet must not run it
        w.writerow([k.replace("_", " ").capitalize() for k in keys])
        w.writerows([[plain(", ".join(t[k]) if isinstance(t[k], list) else t[k]) for k in keys] for t in data])
    return good, count, (HEAD[d["choice"]] if d else why)


def push(v, poam, path, who, kind):
    """Put the results on the POA&M. It never closes an item: that is the final review there."""
    d, why = decision(v)
    if not d:
        raise Refused(f"{why}. A user or the owner decides first, then the results go to the POA&M")
    if audit(v):
        raise Refused("the record has a problem; run audit first")
    t, out = Tracker(poam), []
    for c, s, _ in standing(v):
        if s not in ("validated", "failed") or not (c["item"] or s == "failed"):
            continue
        said = f"Validation in real use ({how_real(v, c)}), reviewed by {c['reviewed_by']}: {c['criterion']}"
        try:
            if not c["item"]:
                t.seen(finding(v, c), who, kind, test_result="confirmed", suggested=c["priority"] if c["priority"] in ("critical", "high", "medium", "low") else None)
                it = t.item(finding(v, c)["fingerprint"])
                t.change(it, who, kind, "validation", "validation: failed", said, path)
                out.append(f"{label(it['id'])}: new item from {c['id']}")
                continue
            it = t.item(c["item"])
            if s == "failed" and it["status"] == "fixed" and c["kind"] == "fix":
                t.verify(it["id"], "fail", said, path, who, kind)
                out.append(f"{label(it['id'])}: does not work in real use; open again")
                continue
            t.change(it, who, kind, "validation", f"validation: {s}", said, path)
            todo = {"final_review": f". A person opens it again: tracker.py final {label(it['id'])} reopen --reason \"validation failed\" --by PERSON", "closed": " but closed. Run the finding skill again and import the result; the tracker opens it again"}
            out.append(f"{label(it['id'])}: {c['id']} {s}" + (todo.get(it["status"], "") if s == "failed" else ""))
        except Refused as exc:
            out.append(f"{c['id']}: {exc}")
    return out


def whole(v, f, *a):
    """All of it is recorded, or nothing."""
    v.db.execute("BEGIN IMMEDIATE")
    try:
        out = f(v, *a)
        v.db.execute("COMMIT")
        return out
    except BaseException:
        v.db.execute("ROLLBACK")
        raise


SHARED = ("roles", "plan", "approve", "run", "record", "review")


def main():
    if any(x in SHARED for x in sys.argv[3:4]) and sys.argv[1] == "--db":
        return V.main()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True)
    sub = ap.add_subparsers(dest="do", required=True)
    who = argparse.ArgumentParser(add_help=False)
    who.add_argument("--by", required=True, help="name of the person or agent doing this")
    who.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
    who.add_argument("--model", help="the AI model, with its version")
    who.add_argument("--session", help="an ID for this AI session")
    p = sub.add_parser("init"); p.add_argument("--project", required=True)
    p = sub.add_parser("collect")
    for x in ("needs", "requirements", "work", "handover", "events", "actions", "interfaces", "connections", "gaps-of"):
        p.add_argument("--" + x, nargs="+")
    for x in ("verification", "poam", "handoffs"):
        p.add_argument("--" + x)
    p = sub.add_parser("snapshot", parents=[who]); p.add_argument("source"); p.add_argument("--version", help="a tag or commit, when the source is a repository")
    for x in ("name", "where", "taken", "out"):
        p.add_argument("--" + x, required=True)
    p = sub.add_parser("turnover", parents=[who]); p.add_argument("--approved", required=True); p.add_argument("--actual", nargs="+", required=True); p.add_argument("--changes"); p.add_argument("--out", required=True)
    p = sub.add_parser("changes", parents=[who]); p.add_argument("--before", required=True); p.add_argument("--after", required=True); p.add_argument("--changes", required=True); p.add_argument("--out", required=True)
    p = sub.add_parser("questions"); p.add_argument("--out", required=True)
    for x in SHARED:
        sub.add_parser(x, help="the same as in independent-verification")
    p = sub.add_parser("revalidate", parents=[who]); p.add_argument("claims", nargs="*"); p.add_argument("--reason"); p.add_argument("--on", nargs="+", metavar="DATE")
    p = sub.add_parser("sheets"); p.add_argument("--stage", choices=STAGES, required=True); p.add_argument("--out", required=True)
    for x in ("status", "todo", "audit"):
        sub.add_parser(x)
    p = sub.add_parser("decide", parents=[who]); p.add_argument("choice", choices=tuple(HEAD)); p.add_argument("--role", choices=("user", "owner"), required=True); p.add_argument("--represents", required=True)
    p.add_argument("--conditions"); p.add_argument("--reason"); p.add_argument("--no-turnover", metavar="REASON")
    p = sub.add_parser("next"); p.add_argument("--handoffs")
    p = sub.add_parser("report"); p.add_argument("--out", required=True)
    p = sub.add_parser("push", parents=[who]); p.add_argument("--poam", required=True); p.add_argument("--report", required=True)
    a = attribution.parse(ap)
    if a.do in SHARED:
        ap.error("put --db first, then the command")
    try:
        v = Record(a.db, a.do == "init")
        kind = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if a.do == "init":
            v.setting("project", a.project)
            if not v.setting("salt"):
                v.setting("salt", os.urandom(16).hex())
                v.log("tool", "tool", "record made", "", a.project)
            print(f"{a.db} is ready for {a.project}. Keep it private and backed up.")
        elif a.do == "collect":
            n, notes = whole(v, collect, a)
            print(", ".join(f"{k} {V.KINDS[x].lower()}" for x, k in n.items()) or "nothing given; use --needs, --verification, --poam, --handover, --events, --actions, --work or --gaps-of")
            cover = coverage(v)
            for x in notes + [f"NO REQUIREMENT covers {x}" for x in cover["bare"]] + [f"NOT VERIFIED  {x}" for x in cover["weak"]] + [f"UNKNOWN requirement {x} is named by a need" for x in cover["unknown"]] + [f"ASK ABOUT {c['id']}: {c['concerns']}" for c in v.claims() if c["concerns"]]:
                print(x)
        elif a.do == "snapshot":
            print(f"{a.out}: {snapshot(v, a, kind)} items. Keep it private")
        elif a.do in ("turnover", "changes"):
            done = whole(v, compare, a, a.do)
            for s in done.values():
                print(f"{s['state']} ({s['where']}) against {s['from']}: {s['same']} the same, {s['approved']} differ as approved, {s['unapproved']} WITHOUT APPROVAL, {s['not_in_place']} approved but not in place")
            print(f"Every difference: {a.out}/{a.do}-differences.csv")
            return int(any(s["unapproved"] or s["not_in_place"] for s in done.values()))
        elif a.do == "questions":
            print(f"{questions(v, a.out)} open claims. Show {a.out}/validation-questions.md to the person, then fill in validation-plan.json with their answers")
        elif a.do == "revalidate":
            done = whole(v, revalidate, a, kind)
            print((f"{'Planned' if a.on else 'Start again with the approved plan'}: " + ", ".join(c["id"] for c in done)) if done else "nothing is due")
        elif a.do == "sheets":
            print("{}: {} checks. Record each result here with record".format(*sheets(v, a.stage, a.out)))
        elif a.do in ("status", "todo"):
            for c, s, need in standing(v):
                if a.do == "status":
                    print(f"{c['id']:<20}  {s:<13} {c['priority']:<8} {c['claim'][:90]}" + (f"\n                      earlier: {V.shown(v, c)}" if c["earlier"] else ""))
                elif s != "validated" and need:
                    print(f"{c['id']} ({s})")
                    print("\n".join(f"    {x}" for x in need))
            if a.do == "todo" and not decision(v)[0]:
                print(f"THE DECISION\n    a real user or the owner decides whether it is fit for its use: {decision(v)[1]}")
        elif a.do == "audit":
            bad = audit(v)
            print("\n".join(bad) or "The history is complete, and the plan, results, reviews, evidence and compared states match it")
            return int(bool(bad))
        elif a.do == "decide":
            if kind == "agent":
                raise Refused("only a person can decide whether it is fit for its use")
            d = decide(v, a)
            print(f"{HEAD[d['choice']]}. " + (f"Counts until {d['until']}. " if d["until"] else "") + "Any change from now on needs a new decision")
        elif a.do == "next":
            print("\n".join(next_steps(v, a.handoffs)) or "nothing to hand over")
        elif a.do == "report":
            good, count, head = report(v, a.out)
            print(f"{a.out}/validation-report.md, .json and .csv: {head}. " + ", ".join(f"{n} {s}" for s, n in sorted(count.items())))
            return 0 if good else 1
        elif a.do == "push":
            print("\n".join(push(v, a.poam, a.report, a.by, kind)) or "nothing belongs on the POA&M")
        return 0
    except Refused as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
