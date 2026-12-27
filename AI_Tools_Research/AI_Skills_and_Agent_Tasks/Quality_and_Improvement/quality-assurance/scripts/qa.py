#!/usr/bin/env python3
"""Agree on criteria, effort, roles and evidence before work starts, and compare the work with that afterward.

  qa.py checks [--list 4-1|2-1|SSDF|QAP] [--topic TOPIC]       what this skill asks, with the crosswalk
  qa.py --db q.db init --project NAME [--as maker|integrator|owner|software ...]
  qa.py --db q.db questions --out FOLDER                       what to ask people, and empty tables for the plan
  qa.py --db q.db load KIND FILE --by NAME                     KIND: items, criteria, roles, gates (the plan),
                                                               owners, goals, models, misses, work, mistakes, pilots
  qa.py --db q.db drop KIND ID --reason TEXT --by PERSON       take a row out of the plan or the lists
  qa.py --db q.db policy --by PERSON [KEY=VALUE ...]           show or set the limits
  qa.py --db q.db plan                                         what is missing in the plan
  qa.py --db q.db approve --by PERSON [--role functional-safety] [--on DATE --evidence FILE]     approve and lock the plan
  qa.py --db q.db level [ITEM ...]                             the effort that each item needs, and why
  qa.py --db q.db may MODEL KIND [--item ITEM] [--instructions VERSION]     may this AI have a role for this kind of work now?
  qa.py --db q.db collect [--quality REPORT.json] [--verification REPORT.json] [--validation REPORT.json]
                          [--corrective REPORT.json] [--poam poam.db] [--handoffs FOLDER] --by NAME      who did what, from other skills
  qa.py --db q.db compare                                      the work beside the plan: every finding
  qa.py --db q.db always                                       only what is always a finding
  qa.py --db q.db decide WORK SELF|MOVED|UNMEASURED|GATE --reason TEXT --evidence FILE --until DATE --by PERSON
  qa.py --db q.db walk --out FILE [--topic TOPIC]              questions for the people who do the work
  qa.py --db q.db answer CHECK yes|no|na|unknown --observed TEXT [--evidence FILE] --by NAME      an AI prepares, a person confirms
  qa.py --db q.db confirm CHECK [CHECK ...] --by PERSON        what an AI prepared, or what the records show, is right
  qa.py --db q.db improve PATTERN --change TEXT --until DATE --by PERSON | --held yes|no --observed TEXT --evidence FILE --by PERSON
  qa.py --db q.db measures                                     where mistakes were made and found, goals, gates, hurry
  qa.py --db q.db share --out FOLDER                           what the other skills need from the plan
  qa.py --db q.db todo | status | audit | report --out FOLDER | next [--handoffs FOLDER] | push --poam poam.db --by NAME

An AI adds --agent --model MODEL --session ID to every step it does.

Quality control asks whether one thing is good enough. This asks whether the way of working makes it good, was agreed before, and is
followed. It judges the process and never a person: names stay in the record, and reports show "person 1".

Four things are always a finding. Only the named role can decide otherwise, in writing and with an end date:
  SELF        whoever made it also tested, approved or released it. Never allowed where somebody can get hurt
  MOVED       a criterion was changed after the result was seen, and not approved again
  UNMEASURED  an AI tested, approved or released without a measured result for this model and kind of work
  GATE        it went on without the evidence of the gate, and nobody owns the open point with a date

Every step is saved at once to one SQLite file, with a history that can be added to but not edited. Standard library only.
Exit codes: 0 = done, 1 = refused or something was found, 2 = error.
"""
import argparse
import csv
import datetime as dt
import fnmatch
import json
import os
import re
import sqlite3
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(SKILL, "..", "quality-control", "scripts"))
try:
    import qc as Q      # the record with its history, and the tables
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the quality-control skill of the same catalog. Get the whole catalog.")
from qc import Refused, Tracker, V, chain, day, digest, exposure, label, now, same, sha, split, table, words, yes      # noqa: E402

TOOL = "quality-assurance"
with open(os.path.join(SKILL, "assets", "checks.json"), encoding="utf-8") as _fh:
    LIB = json.load(_fh)
CHECK = {i["id"]: dict(i, list=x["id"], source=x["name"], edition=x["edition"]) for x in LIB["lists"] for i in x["items"]}
SCOPES = {"maker": "Makes a product", "integrator": "Builds systems from products", "owner": "Owns or runs a plant", "software": "Writes software"}
HARM = {"injury": "high", "environment": "high", "equipment": "medium", "product": "medium", "downtime": "medium", "data": "low", "small": "low"}
SEVERITY = {"high": "critical", "medium": "high", "low": "medium"}
EFFORT = {
    "high": {"criteria": "Approved before the start by the owner and the functional safety person", "tests": "A person from another team or company", "evidence": "Every criterion, on the real version", "ai": "Prepare, search, write down and repeat. A person decides each time", "months": 12, "independence": "other-organization"},
    "medium": {"criteria": "Approved before the start by the owner", "tests": "Somebody else, or an AI with a measured result", "evidence": "Every criterion", "ai": "Inspect and verify, if it was measured. A person releases", "months": 24, "independence": "other-person"},
    "low": {"criteria": "Written before the start", "tests": "Somebody else, or an AI with a measured result", "evidence": "The important ones, and a sample", "ai": "Also release, if it was measured and a person allowed it", "months": 0, "independence": "other-model"}}
KINDS = ("change", "document", "ai-work", "hardware", "code", "logic", "device", "service", "verification", "validation")
ROLES = ("maker", "tester", "approver", "releaser", "owner", "process-owner", "functional-safety", "protection-engineer")
STEPS = ("made", "tested", "approved", "released")
LENSES = ("security", "safety", "quality")
PHASES = ("plan", "design", "build", "test", "install", "accept", "operate")
OWNED = {"process": "This plan itself", "connections": "The list of what is connected with what", "maintenance": "Maintenance plans", "duty": "Duties to report", "source": "Which system counts for which record",
         "interface": "Lines between two suppliers or trades", "exceptions": "Exceptions from gates", "records": "How long records are kept"}
QUALITIES = {"Functional suitability": "Does it do all that is needed, and do it right?", "Performance efficiency": "Is it fast enough on the worst day, with the memory and power that it has?", "Compatibility": "Does it work beside the other systems?",
             "Interaction capability": "Can people use it under stress, at night, with gloves?", "Reliability": "How often may it fail, and how does it come back?", "Security": "Who could use it on purpose, and what stops them?",
             "Maintainability": "Can somebody else change, test and repair it in ten years?", "Flexibility": "What if the load, the place or the supplier changes?", "Safety": "What must it never do, and what does it do when a part fails?"}
PLAN = ("items", "criteria", "roles", "gates")
FIELDS = {
    "items": ("id what kind consequence owner", "protection parts leads_to last_look works"),
    "criteria": ("id item criterion lens how evidence", "never source priority"),
    "roles": ("id who role", "for team deputy until account skill skill_until"),
    "gates": ("id what for evidence", "released_by"),
    "owners": ("id kind what", "owner deputy every_days last within system"),
    "goals": ("id measure better goal owner", "value on action"),
    "models": ("id model maker work planted found on measured_by evidence", "critical_missed instructions"),
    "misses": ("id model work what on", "critical"),
    "work": ("id item what made_by", "version made_with made_on tested_by tested_with tested_on tested_version place result approved_by approved_on released_by released_with released_on evidence gate gate_evidence open_point owner until closed because instructions sessions"),
    "mistakes": ("id what made_in found_in", "could_in lens item"),
    "pilots": ("id what goal until", "result decision decided_by")}
LIMITS = {"found": (90.0, "percent of planted mistakes an AI has to find"), "planted": (20.0, "planted mistakes needed before that counts"), "measured_months": (6.0, "months until an AI is measured again"),
          "high_months": (12.0, "months until an item with high effort is looked at again"), "medium_months": (24.0, "months until an item with medium effort is looked at again"), "exceptions_days": (90.0, "days until somebody looks at all exceptions again"),
          "decision_months": (13.0, "months that a decision about an always-finding can last"), "enough": (20.0, "cases needed before a number says something"), "rush_days": (5.0, "fewer days than this count as rushed")}
ALWAYS = {"SELF": ("The same person or AI made it, and tested, approved or released it", "owner"), "MOVED": ("A criterion was changed after the result was seen, and not approved again", "the person who approved the plan"),
          "UNMEASURED": ("An AI tested, approved or released without a measured result for this model and kind of work", "process-owner"), "GATE": ("It went on without the evidence of its gate, and nobody owns the open point with a date", "releaser")}
today = dt.date.today
pct = lambda k, n: f"{100 * k / n:.0f}%"


def months(d, n):
    y, m = divmod(d.month - 1 + int(n), 12)
    return dt.date(d.year + y, m + 1, min(d.day, 28))


class Record(Q.Record):
    def problems(self):
        bad = super().problems()
        for kind in ("work", "decision", "model", "improvement", "answer"):
            for i, x in self.all(kind).items():
                e = x.get("file")
                if e and (not os.path.exists(e["path"]) or sha(e["path"]) != e["sha256"]):
                    bad.append(f"{kind} {i}: the evidence {os.path.basename(e['path'])} is missing or was changed after it was recorded")
        return bad

    def step(self):
        """A number that grows with every step, so the order is known even within one second."""
        return self.db.execute("SELECT COALESCE(MAX(n), 0) FROM history").fetchone()[0]


def limits(v):
    return {k: x for k, (x, _) in LIMITS.items()} | json.loads(v.setting("limits") or "{}")


def proof(path, base=None):
    """An evidence file on this computer with its checksum, or None when it is only a name."""
    for p in (path, os.path.join(base, path) if base and path else None):
        if p and os.path.isfile(p):
            return {"path": os.path.abspath(p), "sha256": sha(p)}


def rows(v, kind):
    return v.all(kind.rstrip("s") if kind not in ("criteria", "misses") else {"criteria": "criterion", "misses": "miss"}[kind])


# ---------- the plan
def load(v, a, by):
    must, may_ = (x.split() for x in FIELDS[a.kind])
    out, base = [], os.path.dirname(os.path.abspath(a.file))
    kind = {"criteria": "criterion", "misses": "miss"}.get(a.kind, a.kind.rstrip("s"))
    for r in table(a.file, a.kind, *must):
        extra = [k for k in r if k not in must + may_ and k]
        if extra:
            raise Refused(f"{a.file}: unknown columns {', '.join(extra)}. Known: {', '.join(must + may_)}")
        r = {k: r.get(k, "") for k in must + may_}
        out.append(CHECKS_OF.get(a.kind, lambda v, r, *x: r)(v, r, a, by, base))
    n = 0
    for r in out:
        old = v.get(kind, r["id"])
        plain = {k: x for k, x in (old or {}).items() if k not in ("changed", "approved", "seen")}
        if plain == {k: x for k, x in r.items() if k not in ("changed", "approved", "seen")}:
            continue
        if a.kind in PLAN and by == "agent" and old and old.get("approved"):
            raise Refused(f"{r['id']}: an AI does not change what a person approved. Propose the change, and a person loads it")
        for k in ("approved", "changed", "seen"):
            if old and k in old and k not in r:
                r[k] = old[k]
        if a.kind in PLAN:
            r["changed"] = v.step() + 1
        v.put(kind, r["id"], r, a.by, by, f"{kind} {'changed' if old else 'recorded'}")
        n += 1
    return n, len(out)


def pick_words(r, key, known, many=False):
    got = split(r[key].lower()) if many else [r[key].strip().lower()]
    bad = [x for x in got if x not in known]
    if bad or not got:
        raise Refused(f"{r['id']}: {key} is {', '.join(known)}" + (f", not {', '.join(bad)}" if bad else ""))
    return got if many else got[0]


def number(r, key, need=False):
    try:
        return float(r[key]) if r[key] or need else None
    except ValueError:
        raise Refused(f"{r['id']}: {key} has to be a number, not {r[key]!r}") from None


def date(r, key):
    return day(r[key]).isoformat() if r.get(key) else ""


def item_row(v, r, a, by, base):
    r["kind"], r["consequence"] = pick_words(r, "kind", KINDS), pick_words(r, "consequence", HARM)
    if r["protection"].strip().lower() not in ("yes", "no"):
        r["protection"] = "?"       # what nobody knows is not fine
    else:
        r["protection"] = r["protection"].lower()
    r["parts"] = [Q.part(x) for x in split(r["parts"])]
    return dict(r, leads_to=split(r["leads_to"]), works=split(r["works"]), last_look=date(r, "last_look"))


def criterion_row(v, r, a, by, base):
    r["never"] = "yes" if yes(r["never"]) else ""
    return dict(r, item=split(r["item"]) or ["*"], lens=pick_words(r, "lens", LENSES, True))


def role_row(v, r, a, by, base):
    r["account"] = r["account"].lower() or "person"
    if r["account"] not in ("person", "script", "shared", "ai"):
        raise Refused(f"{r['id']}: account is person, script, shared or ai")
    return dict(r, role=pick_words(r, "role", ROLES, True), until=date(r, "until"), skill_until=date(r, "skill_until"), **{"for": split(r["for"]) or ["*"]})


def owner_row(v, r, a, by, base):
    r["kind"] = pick_words(r, "kind", OWNED)
    return dict(r, every_days=number(r, "every_days"), last=date(r, "last"))


def goal_row(v, r, a, by, base):
    r["better"] = pick_words(r, "better", ("more", "less"))
    return dict(r, goal=number(r, "goal", True), value=number(r, "value"), on=date(r, "on"))


def model_row(v, r, a, by, base):
    if by == "agent":
        raise Refused("a person records how good an AI is, not an AI")
    e = proof(r["evidence"], base)
    if not e:
        raise Refused(f"{r['id']}: the evidence {r['evidence']} is not a file here. A result without proof does not count")
    if same(r["measured_by"], r["model"]):
        raise Refused(f"{r['id']}: an AI does not measure itself")
    p, f, c = number(r, "planted", True), number(r, "found", True), number(r, "critical_missed")
    if f > p or p < 1 or f < 0:
        raise Refused(f"{r['id']}: found {f:g} of {p:g} is not possible")
    return dict(r, work=pick_words(r, "work", KINDS), planted=p, found=f, critical_missed=c, on=date(r, "on"), file=e)


def miss_row(v, r, a, by, base):
    return dict(r, work=pick_words(r, "work", KINDS), on=date(r, "on"), critical="yes" if yes(r["critical"]) else "")


def mistake_row(v, r, a, by, base):
    for k in ("made_in", "found_in"):
        pick_words(r, k, PHASES)
    if r["could_in"]:
        r["could_in"] = pick_words(r, "could_in", PHASES)
    r["made_in"], r["found_in"] = r["made_in"].lower(), r["found_in"].lower()
    n = [PHASES.index(r[k]) for k in ("made_in", "could_in", "found_in") if r[k]]
    if n != sorted(n):
        raise Refused(f"{r['id']}: a mistake is made first, could be found then, and is found last. The order is {', '.join(PHASES)}")
    return r


def pilot_row(v, r, a, by, base):
    r["decision"] = r["decision"].lower()
    if r["decision"] not in ("", "adopt", "stop", "extend"):
        raise Refused(f"{r['id']}: decision is adopt, stop or extend")
    return dict(r, until=date(r, "until"))


def work_row(v, r, a, by, base):
    if r["item"] not in v.all("item"):
        raise Refused(f"{r['id']}: item {r['item']} is not in the plan. Load it there first, so its effort is known")
    steps = []
    for s, on in (("made", "made_on"), ("tested", "tested_on"), ("approved", "approved_on"), ("released", "released_on")):
        for who in split(r[f"{s}_by"]):
            steps.append({"step": s, "who": who, "model": r.get(f"{s}_with") or None, "on": date(r, on)})
    w = {k: r[k] for k in ("id", "item", "what", "version", "tested_version", "place", "result", "evidence", "gate", "gate_evidence", "open_point", "owner", "instructions")}
    w["because"] = r["because"].lower() or "planned"
    if w["because"] not in Q.CAUSES:
        raise Refused(f"{r['id']}: because is {', '.join(Q.CAUSES)}")
    if w["result"].lower() not in ("", "pass", "fail", "not tested"):
        raise Refused(f"{r['id']}: result is pass, fail or not tested")
    return seen(v, dict(w, result=w["result"].lower(), until=date(r, "until"), closed="yes" if yes(r["closed"]) else "", steps=steps, sessions=bool(r["sessions"].strip()), source="list", times=None, level=None, file=proof(r["evidence"], base) if r["evidence"] else None))


def seen(v, w):
    """When was this result seen? A new result, test date or evidence counts as seen now."""
    old = v.get("work", w["id"])
    mark = digest([w["result"], w.get("file") and w["file"]["sha256"], w["evidence"], [s for s in w["steps"] if s["step"] == "tested"], w["tested_version"]])
    w["mark"] = mark
    w["seen"] = old["seen"] if old and old["mark"] == mark else v.step() + 1
    if old and w["seen"] != old["seen"]:
        w["mark"] = mark
    return w


CHECKS_OF = {"items": item_row, "criteria": criterion_row, "roles": role_row, "owners": owner_row, "goals": goal_row, "models": model_row, "misses": miss_row, "mistakes": mistake_row, "pilots": pilot_row, "work": work_row,
             "gates": lambda v, r, *x: dict(r, **{"for": split(r["for"]) or ["*"]})}


def level(e):
    """High, medium or low, from the worst that can happen. Not known counts as a protection."""
    return "high" if e["protection"] != "no" else HARM[e["consequence"]]


def plan_state(v):
    return digest([{i: {k: y for k, y in x.items() if k not in ("approved", "changed")} for i, x in rows(v, k).items()} for k in PLAN] + [limits(v)])


def plan_open(v):
    """What is missing in the plan: (stops the approval?, text)."""
    out, items, crit, roles = [], v.all("item"), v.all("criterion"), v.all("role")
    if not items:
        return [(True, "No items. What is made, changed or bought here?")]
    for i, e in items.items():
        mine = criteria_of(v, i)
        if not mine:
            out.append((True, f"{i}: nobody wrote down what good enough means"))
            continue
        gone = [x for x in LENSES if not any(x in c["lens"] for c in mine)]
        if gone:
            out.append((True, f"{i}: no criterion about {', '.join(gone)}"))
        if level(e) != "low" and not any(c["never"] for c in mine):
            out.append((True, f"{i}: no criterion says what must never happen"))
        if e["protection"] == "?":
            out.append((False, f"{i}: nobody knows whether it touches a protection, so it gets the high effort"))
        out += [(True, f"{i} leads to {x}, which is not in the plan") for x in e["leads_to"] if x not in items]
        if not any(i in g["for"] or e["kind"] in g["for"] or "*" in g["for"] for g in v.all("gate").values()):
            out.append((True, f"{i}: no gate. Where does it stop until the evidence is there?"))
    for i, c in crit.items():
        why = not_exact(c)
        if why:
            out.append((True, f"{i}: {why}: {c['criterion']}"))
        out += [(True, f"{i}: item {x} is not in the plan") for x in c["item"] if x != "*" and x not in items]
        if not c["source"]:
            out.append((False, f"{i}: where does it come from: law, contract, user, risk?"))
    need = ["owner", "tester", "releaser", "process-owner"] + (["functional-safety"] if any(level(e) == "high" for e in items.values()) else [])
    out += [(True, f"nobody has the role {r}") for r in need if not any(r in x["role"] for x in roles.values())]
    for i, r in roles.items():
        if not r["deputy"] and set(r["role"]) & {"approver", "releaser", "functional-safety", "owner"}:
            out.append((False, f"{i} ({', '.join(r['role'])}): who takes over when they are away?"))
        if r["account"] != "person" and set(r["role"]) & {"owner", "functional-safety", "process-owner", "protection-engineer"}:
            out.append((True, f"{i}: only a person can be {', '.join(r['role'])}"))
    kinds = {o["kind"] for o in v.all("owner").values()}
    out += [(False, f"No owner is listed for: {t}") for k, t in OWNED.items() if k not in kinds]
    return out


def not_exact(c):
    vague = sorted({m.lower() for m in V.VAGUE.findall(c["criterion"])})
    if vague:
        return "cannot be measured (" + ", ".join(vague) + ")"
    if not re.search(r"\d|\b(no|not|never|none|nobody|every|each|all|only|always|zero|without)\b", c["criterion"], re.I):
        return "has no number, and no exact yes or no"


def criteria_of(v, item):
    return [c for c in v.all("criterion").values() if item in c["item"] or "*" in c["item"]]


def approve(v, a):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    stop = [t for s, t in plan_open(v) if s]
    if stop:
        raise Refused("the plan is not ready:\n  " + "\n  ".join(stop))
    want, on = "functional-safety" if a.role else "owner", day(a.on) if a.on else today()
    if a.on and (on > today() or not a.evidence or not os.path.isfile(a.evidence)):
        raise Refused("an approval that was given before needs its date, and the signed plan as --evidence")
    if not holds(v, a.by, want):
        raise Refused(f"{a.by} does not hold the role {want} in the plan")
    state = plan_state(v)
    ok = json.loads(v.setting("approvals") or "{}")
    ok = ok if ok.get("state") == state else {"state": state}
    ok[want] = {"by": a.by, "on": on.isoformat(), "evidence": a.evidence and {"file": os.path.basename(a.evidence), "sha256": sha(a.evidence)}}
    v.setting("approvals", json.dumps(ok))
    high = [i for i, e in v.all("item").items() if level(e) == "high"]
    whole = "owner" in ok and (not high or "functional-safety" in ok)
    if whole:
        last_ = max(y["on"] for q, y in ok.items() if q != "state")
        for k in PLAN:
            for i, x in rows(v, k).items():
                mark = digest({q: y for q, y in x.items() if q not in ("approved", "changed")})
                if (x.get("approved") or {}).get("mark") != mark:
                    v.put({"criteria": "criterion"}.get(k, k.rstrip("s")), i, dict(x, approved={"mark": mark, "on": last_, "first": (x.get("approved") or {}).get("first") or last_, "by": ok["owner"]["by"], "step": v.step() + 1}), a.by, "person", "approved")
    v.log(a.by, "person", f"plan approved as {want}", "plan", {"state": state, "complete": whole})
    return whole, high


def approved(v):
    ok = json.loads(v.setting("approvals") or "{}")
    if ok.get("state") != plan_state(v) or "owner" not in ok:
        return False
    return "functional-safety" in ok or not any(level(e) == "high" for e in v.all("item").values())


def fresh(x):
    """Is this row of the plan the one that was approved?"""
    return (x.get("approved") or {}).get("mark") == digest({q: y for q, y in x.items() if q not in ("approved", "changed")})


def drop(v, a):
    kind = {"criteria": "criterion", "misses": "miss"}.get(a.kind, a.kind.rstrip("s"))
    x = v.get(kind, a.id)
    if not x:
        raise Refused(f"no {kind} {a.id}")
    if words(a.reason) < 3:
        raise Refused("say in --reason why it goes")
    if kind in ("work", "miss", "model", "mistake"):
        raise Refused(f"a {kind} happened. It stays in the record; load a corrected row")
    v.put("dropped", f"{kind}/{a.id}/{v.step()}", {"kind": kind, "row": x, "reason": a.reason, "step": v.step() + 1}, a.by, "person", "dropped")
    v.db.execute("DELETE FROM docs WHERE kind=? AND id=?", (kind, a.id))
    v.log(a.by, "person", "taken out", f"{kind}:{a.id}", {"now": None, "reason": a.reason})


# ---------- people and AIs
def roles_of(v, who, on=None):
    on = on or today().isoformat()
    return [r for r in v.all("role").values() if (same(r["who"], who) or same(r["deputy"], who)) and (not r["until"] or r["until"] >= on)]


def holds(v, who, role, item=None, on=None):
    return any(role in r["role"] and (item is None or "*" in r["for"] or item in r["for"]) for r in roles_of(v, who, on))


def team(v, who):
    return next((r["team"].casefold() for r in v.all("role").values() if same(r["who"], who) and r["team"]), None)


def maker(v, model):
    """Who made this AI. The newest entry counts."""
    return next((m["maker"].casefold() for m in reversed(list(v.all("model").values())) if same(m["model"], model)), None)


def measured(v, model, work, instructions=None, on=None):
    """(ok, why). Is there a result for this model and kind of work that still counts on that day?"""
    x, on = limits(v), day(on) if on else today()
    mine = sorted((m for m in v.all("model").values() if same(m["model"], model) and m["work"] == work and day(m["on"]) <= on), key=lambda m: m["on"])
    if not mine:
        other = sorted({m["work"] for m in v.all("model").values() if same(m["model"], model)})
        return False, f"never measured for {work}" + (f", only for {', '.join(other)}" if other else "")
    m = mine[-1]
    if m["planted"] < x["planted"]:
        return False, f"measured with only {m['planted']:g} planted mistakes, {x['planted']:g} are needed"
    if 100 * m["found"] / m["planted"] < x["found"]:
        return False, f"found {pct(m['found'], m['planted'])}, {x['found']:g}% are needed"
    if m["critical_missed"] is None:
        return False, "nobody says whether it missed a critical mistake"
    if m["critical_missed"]:
        return False, f"missed {m['critical_missed']:g} critical planted mistakes"
    if months(day(m["on"]), x["measured_months"]) < on:
        return False, f"last measured on {m['on']}, more than {x['measured_months']:g} months ago"
    if (instructions or m["instructions"]) and not same(instructions, m["instructions"]):
        return False, f"measured with instructions {m['instructions'] or 'not named'}, used with {instructions or 'not named'}"
    bad = [y for y in v.all("miss").values() if same(y["model"], model) and y["work"] == work and y["critical"] and m["on"] <= y["on"] <= on.isoformat()]
    if bad:
        return False, f"missed something critical in real work on {bad[-1]['on']} ({bad[-1]['id']}), and was not measured since"
    return True, f"found {pct(m['found'], m['planted'])} of {m['planted']:g} on {m['on']}, no critical miss"


def may(v, model, work, item=None, instructions=None):
    ok, why = measured(v, model, work, instructions)
    e = v.get("item", item) if item else None
    if item and not e:
        raise Refused(f"no item {item}")
    lv = level(e) if e else None
    if not ok:
        return False, why + ". It can prepare work, and a person does the check"
    if lv == "high":
        return False, why + f". But {item} can hurt people or touches a protection: it prepares, and a person decides each time"
    return True, why + {"medium": ". It may inspect and verify. A person releases", "low": ". It may inspect, verify, and release if a person allowed it", None: ". Name --item to see what it may do there"}[lv]


# ---------- the work of other skills
def collect(v, a, by):
    n = {}

    def keep(w, source, path):
        w = {**{k: "" for k in ("version", "tested_version", "place", "result", "evidence", "gate", "gate_evidence", "open_point", "owner", "until", "closed", "instructions")}, "because": "planned", "sessions": True, "level": None, "times": None, "source": source, "file": {"path": os.path.abspath(path), "sha256": sha(path)} if path.endswith(".json") else None, **w}
        w["item"] = next((i for i, e in v.all("item").items() if i == w["ref"] or any(fnmatch.fnmatch(w["ref"], p) for p in e["works"])), None)
        w = seen(v, w)
        if v.get("work", w["id"]) != w:
            v.put("work", w["id"], w, a.by, by, "work collected")
            n[source] = n.get(source, 0) + 1

    def read(path, tool):
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        if d.get("tool") != tool:
            raise Refused(f"{path} is not a report of {tool}")
        if d.get("history_problems"):
            raise Refused(f"{path}: its record has a problem. Settle that first")
        return d
    if a.quality:
        d = read(a.quality, "quality-control")
        for lot in d["lots"]:
            steps = [{"step": "made", "who": x.strip(), "model": lot.get("made_by_model"), "on": ""} for x in lot["made_by"].split(",")]
            steps += [{"step": "approved", "who": lot["approved_by"], "model": None, "on": lot["approved_on"] or ""}] if lot["approved_by"] else []
            res = [r for r in d["results"] if r["lot"] == lot["id"] and r["round"] == lot["round"]]
            steps += [{"step": "tested", "who": w, "model": m, "on": max(r["at"] for r in res if r["who"] == w)[:10]} for w, m in sorted({(r["who"], r["model"]) for r in res}, key=str)]
            out = lot.get("released") if lot["state"] == "released" else None
            if out:
                steps.append({"step": "released", "who": out["by"], "model": next((r["model"] for r in res if same(r["who"], out["by"])), "not named" if out["kind"] == "agent" else None), "on": out["on"]})
            owed = [(i, x) for i, x in d["debts"].items() if x["lot"] == lot["id"] and not x["paid"]]
            keep({"id": f"QC:{lot['id']}", "ref": lot["id"], "what": lot["what"], "kind": lot["kind"], "level": "high" if lot["safety"] else "medium", "steps": steps, "place": lot["where"], "because": lot["because"], "result": {"released": "pass", "rejected": "fail"}.get(lot["state"], ""),
                  "gate": "quality control", "gate_evidence": f"{len(res)} results" if res else "", "evidence": f"{len(res)} results" if res else "", "open_point": "; ".join(f"{i}: {x['what']}" for i, x in owed), "owner": owed[0][1]["owner"] if owed else "", "until": min(x["until"] for _, x in owed) if owed else "",
                  "times": {"days": (day(out["on"]) - day(lot["opened"])).days if out else None, "rushed": lot["rushed"], "rounds": lot["round"], "event": any(lot["id"] in e["lots"] for e in d["events"].values())}}, "quality-control", a.quality)
        for x in d.get("planted_detail", []):
            i = f"{x['model']}/{x['work']}/QC"
            if x["last"]:
                v.put("model", i, {"id": i, "model": x["model"], "maker": maker(v, x["model"]) or "", "work": x["work"], "planted": float(x["planted"]), "found": float(x["found"]), "critical_missed": float(x["critical_missed"]), "on": x["last"], "measured_by": "quality control", "instructions": "", "evidence": os.path.basename(a.quality),
                                   "file": {"path": os.path.abspath(a.quality), "sha256": sha(a.quality)}}, a.by, by, "planted mistakes collected")
                n["measured AIs"] = n.get("measured AIs", 0) + 1
        for i, t in d["maintenance"].items():
            v.put("task", i, {"what": f"{t['task']} ({t['subject']})", "owner": t["owner"], "state": t["state"], "outlook": t["outlook"]}, a.by, by, "maintenance collected")
    for path, tool, short in ((a.verification, "independent-verification", "VER"), (a.validation, "validation", "VAL")):
        if path:
            d = read(path, tool)
            for c in d["claims"]:
                did = {}
                for k in c["checks"]:
                    for r in k["results"]:
                        did[(r["who"], r["model"] if r["kind"] == "agent" else None)] = r["at"][:10]
                if not did:
                    continue
                steps = [{"step": "made", "who": x.strip(), "model": None, "on": ""} for x in (c["work_of"] or "").split(",") if x.strip()] + [{"step": "tested", "who": w, "model": m, "on": on} for (w, m), on in did.items()]
                steps += [{"step": "approved", "who": c["reviewed_by"], "model": None, "on": ""}] if c["reviewed_by"] else []
                keep({"id": f"{short}:{c['id']}", "ref": c["id"], "what": c["claim"][:200], "kind": "verification" if short == "VER" else "validation", "level": "high" if c["kind"] == "safety" or "safety" in str(c.get("kind")) else "medium", "steps": steps, "result": {"verified": "pass", "validated": "pass", "failed": "fail"}.get(c["state"], ""), "evidence": f"{len(did)} testers"}, tool, path)
    if a.corrective:
        d = read(a.corrective, "corrective-action")
        for where, text in (("questions", "Yes in {n} cases: {k}"), ("categories", "{n} cases have a root cause in {k}")):
            for k, cases in d["patterns"].get(where, {}).items():
                if len(cases) > 2:
                    pattern(v, f"CA-{k}", text.format(n=len(cases), k=k), cases, a.by, by)
                    n["patterns"] = n.get("patterns", 0) + 1
    if a.poam:
        t = Tracker(a.poam)
        for it in t.items():
            if it["status"] not in ("fixed", "final_review", "closed") or it["manual"]:
                continue
            past = [dict(h) for h in t.db.execute("SELECT * FROM history WHERE item=? ORDER BY n", (it["id"],))]
            last = lambda *act: next((h for h in reversed(past) if h["action"].startswith(act) and h["kind"] != "tool"), None)
            steps = [{"step": s, "who": h["who"], "model": "not named" if h["kind"] == "agent" else None, "on": h["at"][:10]} for s, h in (("made", last("fix proposed", "fix applied")), ("approved", last("approved")), ("tested", last("test passed")), ("released", last("closed"))) if h]
            if not any(s["step"] == "made" for s in steps):
                continue
            keep({"id": f"POAM:{label(it['id'])}", "ref": label(it["id"]), "what": f"Fix of {label(it['id'])}: {it['title']}"[:200], "kind": "change", "level": "high" if it["safety"] == "yes" else "medium", "steps": steps, "place": it["applied_in"] or it["fix_in"] or "", "result": "pass" if last("test passed") else "",
                  "evidence": "test on the POA&M" if last("test passed") else "", "gate": "final review", "gate_evidence": "test on the POA&M" if last("test passed") else ""}, "POA&M", a.poam)
    for name in sorted(os.listdir(a.handoffs)) if a.handoffs else []:
        if name.endswith(".json"):
            with open(os.path.join(a.handoffs, name), encoding="utf-8") as fh:
                h = json.load(fh)
            if h.get("needs") == "quality-assurance:process":
                pattern(v, f"HO-{h['finding']['fingerprint'][:8]}", f"{h['reason']} ({h['finding']['title']})", [h["from_skill"]], a.by, by)
                n["handoffs"] = n.get("handoffs", 0) + 1
    return n


def pattern(v, id_, text, cases, who, by):
    old = v.get("pattern", id_)
    new = {"text": text, "cases": sorted(cases)}
    if not old or {k: old[k] for k in new} != new:
        v.put("pattern", id_, dict(old or {"change": None, "held": None}, **new), who, by, "pattern recorded")


# ---------- the work beside the plan
def info(v, w):
    """(item or None, level, kind of work)"""
    e = v.get("item", w["item"]) if w["item"] else None
    return e, max((level(e) if e else "low"), w.get("level") or "low", key=("low", "medium", "high").index), w.get("kind") or e["kind"]


def by_step(w, *names):
    return [s for s in w["steps"] if s["step"] in names]


def passed_on(w):
    return bool(by_step(w, "released"))


def r_self(v):
    for w in v.all("work").values():
        made = by_step(w, "made")
        for s in by_step(w, "tested", "approved", "released"):
            if any(same(s["who"], m["who"]) for m in made):
                yield w["id"], f"{s['who']} made it and {s['step']} it"


def r_moved(v):
    """A criterion that changed after the result was seen. With a new approval, the old result is only tested again."""
    gone = [x for x in v.all("dropped").values() if x["kind"] == "criterion"]
    for w in v.all("work").values():
        if not w["item"] or not by_step(w, "tested"):
            continue
        for c in criteria_of(v, w["item"]):
            if (c.get("approved") or {}) and not fresh(c) and w["seen"] <= c["changed"]:
                yield w["id"], f"{c['id']} was changed after the result, and nobody approved the change"
        if not approved(v):
            for x in gone:
                if (w["item"] in x["row"]["item"] or "*" in x["row"]["item"]) and x["row"].get("approved") and w["seen"] <= x["step"]:
                    yield w["id"], f"{x['row']['id']} was taken out after the result, and nobody approved that"


def r_again(v):
    for w in v.all("work").values():
        for c in criteria_of(v, w["item"]) if w["item"] and by_step(w, "tested") else []:
            if fresh(c) and w["seen"] < c["approved"]["step"] and c["changed"] >= w["seen"]:
                yield w["id"], f"{c['id']} is newer than the result, so it is tested again"


def r_unmeasured(v):
    for w in v.all("work").values():
        _, lv, kind = info(v, w)
        for s in by_step(w, "tested", "approved", "released"):
            if s["model"]:
                ok, why = measured(v, s["model"], kind, w["instructions"] or None, s["on"] or None) if s["model"] != "not named" else (False, "its model is not named")
                if not ok:
                    yield w["id"], f"an AI ({s['model']}) {s['step']} it: {why}"


def gates_of(v, w):
    e = v.get("item", w["item"]) if w["item"] else None
    return [g for g in v.all("gate").values() if e and (e["id"] in g["for"] or e["kind"] in g["for"] or "*" in g["for"])]


def r_gate(v):
    for w in v.all("work").values():
        if passed_on(w) and not w["gate_evidence"] and not (w["open_point"] and w["owner"] and w["until"]):
            named = w["gate"] or ", ".join(g["id"] for g in gates_of(v, w)) or "a gate that nobody named"
            yield w["id"], f"it went on without the evidence of {named}, and " + ("the open point has no owner with a date" if w["open_point"] else "nobody wrote down what is open")


def r_nocrit(v):
    for i, e in v.all("item").items():
        if not criteria_of(v, i):
            yield i, "nobody wrote down what good enough means"
    for w in v.all("work").values():
        for c in criteria_of(v, w["item"]) if w["item"] else []:
            ok = c.get("approved")
            first = min((s["on"] for s in w["steps"] if s["on"]), default="")
            if not ok:
                yield w["id"], f"work was done, and {c['id']} was never approved"
            elif first and first < ok["first"]:
                yield w["id"], f"work began on {first}, and {c['id']} was first approved on {ok['first']}"


def r_vague(v):
    for i, c in v.all("criterion").items():
        if not_exact(c):
            yield i, f"{not_exact(c)}: {c['criterion']}"


def r_lens(v):
    for i in v.all("item"):
        gone = [x for x in LENSES if not any(x in c["lens"] for c in criteria_of(v, i))]
        if gone:
            yield i, f"no criterion about {', '.join(gone)}"


def r_never(v):
    for i, e in v.all("item").items():
        if level(e) != "low" and not any(c["never"] for c in criteria_of(v, i)):
            yield i, "no criterion says what must never happen"


def r_origin(v):
    for i, c in v.all("criterion").items():
        if not c["source"]:
            yield i, "nobody says where it comes from"


def r_lowtest(v):
    for w in v.all("work").values():
        _, lv, _ = info(v, w)
        tests, made = by_step(w, "tested"), by_step(w, "made")
        if not tests:
            if passed_on(w):
                yield w["id"], "it went on, and nobody tested it"
            continue
        if lv == "high" and passed_on(w):
            people = [s for s in tests if not s["model"]]
            if not people:
                yield w["id"], "no person tested it, and it can hurt somebody or touches a protection"
                continue
            ours = {team(v, m["who"]) for m in made}
            theirs = {team(v, s["who"]) for s in people}
            if None in ours | theirs:
                yield w["id"], "nobody can tell whether the tester comes from another team. Name the teams in the roles"
            elif not theirs - ours:
                yield w["id"], "the tester comes from the team that made it, and high effort needs another one"


def r_reach(v):
    items = v.all("item")

    def ahead(i, path):
        for x in items[i]["leads_to"]:
            if x in items and x not in path:
                yield x
                yield from ahead(x, path + [x])
    for i, e in items.items():
        far = sorted({x for x in ahead(i, [i]) if level(items[x]) == "high"})
        if far and level(e) != "high":
            yield i, f"gets {level(e)} effort, and leads to {', '.join(far)} with high effort"


def r_review(v):
    x = limits(v)
    for i, e in v.all("item").items():
        lv = level(e)
        if lv == "low":
            continue
        end = months(day(e["last_look"]), x[f"{lv}_months"]) if e["last_look"] else None
        if not end or end < today():
            yield i, "nobody looked at its effort yet" if not end else f"its effort was last looked at on {e['last_look']}"


def r_role(v):
    if not v.all("role"):
        yield "plan", "nobody has a role"
    for w in v.all("work").values():
        for s in by_step(w, "approved", "released"):
            need = {"approved": ("approver", "owner", "functional-safety", "protection-engineer"), "released": ("releaser", "owner", "functional-safety", "protection-engineer")}[s["step"]]
            if not s["model"] and not any(holds(v, s["who"], r, w["item"], s["on"] or None) for r in need):
                yield w["id"], f"{s['who']} {s['step']} it, and does not hold that role in the plan" + (f" on {s['on']}" if s["on"] else "")
        for s in by_step(w, "released"):
            if s["model"] and info(v, w)[1] == "low" and not holds(v, s["who"], "releaser", w["item"], s["on"] or None):
                yield w["id"], f"an AI ({s['model']}) released it, and no person gave it the role releaser in the plan"
    for i, r in v.all("role").items():
        if r["until"] and r["until"] < today().isoformat():
            yield i, f"the role {', '.join(r['role'])} ended on {r['until']}"
        elif not r["deputy"] and set(r["role"]) & {"approver", "releaser", "functional-safety", "owner"}:
            yield i, f"nobody takes over the role {', '.join(r['role'])}"


def r_account(v):
    kind = {r["who"].casefold(): r["account"] for r in v.all("role").values()}
    for w in v.all("work").values():
        for s in by_step(w, "approved", "released"):
            if kind.get(s["who"].casefold()) in ("script", "shared") and not s["model"]:
                yield w["id"], f"a {kind[s['who'].casefold()]} account ({s['who']}) {s['step']} it"


def r_fsrole(v):
    for w in v.all("work").values():
        e, lv, _ = info(v, w)
        if (e and e["protection"] != "no" or not e and lv == "high") and passed_on(w):
            if not any(holds(v, s["who"], r, w["item"], s["on"] or None) and not s["model"] for s in by_step(w, "approved", "released") for r in ("functional-safety", "protection-engineer")):
                yield w["id"], "it touches a protection, and nobody with that role approved or released it"


def r_family(v):
    for w in v.all("work").values():
        made = [s for s in by_step(w, "made") if s["model"]]
        for s in by_step(w, "tested", "approved") if made else []:
            for m in made if s["model"] else []:
                a, b = maker(v, s["model"]), maker(v, m["model"])
                if same(s["model"], m["model"]) or a and a == b:
                    yield w["id"], f"an AI made it, and an AI of the same family {s['step']} it ({m['model']}, {s['model']})"
                elif not a or not b:
                    yield w["id"], f"nobody knows who makes {s['model'] if not a else m['model']}, so it does not count as somebody else"


def r_aialone(v):
    for w in v.all("work").values():
        _, lv, _ = info(v, w)
        if lv == "high" and any(s["model"] for s in by_step(w, "released")) or lv == "high" and passed_on(w) and all(s["model"] for s in by_step(w, "tested", "approved", "released")):
            yield w["id"], "an AI decided alone, and it can hurt somebody or touches a protection"
        elif lv == "medium" and any(s["model"] for s in by_step(w, "released")):
            yield w["id"], "an AI released it, and medium effort needs a person for that"


def r_stale(v):
    return ((w, t) for w, t in r_unmeasured(v) if "months ago" in t or "instructions" in t or "only for" in t)


def r_miss(v):
    for m in v.all("miss").values():
        since = [x for x in v.all("model").values() if same(x["model"], m["model"]) and x["work"] == m["work"] and x["on"] > m["on"]]
        used = [w["id"] for w in v.all("work").values() if info(v, w)[2] == m["work"] and any(same(s["model"], m["model"]) and s["on"] >= m["on"] for s in by_step(w, "tested", "approved", "released"))]
        if m["critical"] and not since and used:
            yield m["id"], f"{m['model']} missed something critical, was not measured since, and kept its role in {', '.join(used[:6])}"


def r_aitrace(v):
    for w in v.all("work").values():
        ai = [s for s in w["steps"] if s["model"]]
        if any(s["model"] == "not named" for s in ai) or ai and not w["sessions"]:
            yield w["id"], "an AI worked on it, and its model or session is not in the record"


def r_noevidence(v):
    for w in v.all("work").values():
        if (w["result"] == "pass" or passed_on(w)) and not w["evidence"]:
            yield w["id"], "it counts as done, and there is no evidence"
        elif w["version"] and w["tested_version"] and w["version"] != w["tested_version"]:
            yield w["id"], f"version {w['tested_version']} was tested, and version {w['version']} went on"


def r_changed(v):
    for w in v.all("work").values():
        if w.get("file") and w["source"] == "list" and (not os.path.exists(w["file"]["path"]) or sha(w["file"]["path"]) != w["file"]["sha256"]):
            yield w["id"], "the evidence was changed or is gone since it was recorded"


def r_incomplete(v):
    for w in v.all("work").values():
        t = by_step(w, "tested")
        if t and w["source"] == "list":
            lack = [n for n, ok in (("a date", all(s["on"] for s in t)), ("a place", w["place"]), ("a version", w["tested_version"]), ("a result", w["result"])) if not ok]
            if lack:
                yield w["id"], f"the test has no {', no '.join(x.split(' ', 1)[1] for x in lack)}"


def r_source(v):
    by = {}
    for i, o in v.all("owner").items():
        if o["kind"] == "source":
            by.setdefault(o["what"].casefold(), []).append((i, o["system"]))
    for what, xs in by.items():
        if len({s.casefold() for _, s in xs}) > 1:
            yield xs[0][0], f"{what}: {' and '.join(s or 'a system that is not named' for _, s in xs)} both count"
        elif not xs[0][1]:
            yield xs[0][0], f"{what}: nobody says which system counts"


def r_debt(v):
    for w in v.all("work").values():
        if w["open_point"] and not w["closed"]:
            if not w["owner"] or not w["until"]:
                yield w["id"], f"open without an owner and a date: {w['open_point'][:160]}"
            elif w["until"] < today().isoformat():
                yield w["id"], f"open since {w['until']}, owner {w['owner']}: {w['open_point'][:160]}"


def exceptions(v):
    """Everything that went on with an open point, and each decision about an always-finding."""
    return [w for w in v.all("work").values() if passed_on(w) and w["open_point"]]


def r_exception(v):
    n, x = exceptions(v), limits(v)
    if not n:
        return
    look = max((o["last"] for o in v.all("owner").values() if o["kind"] == "exceptions" and o["last"]), default=None)
    if not look or (today() - day(look)).days > x["exceptions_days"]:
        yield "exceptions", f"{len(n)} went on with an open point, and " + (f"somebody last looked at all of them on {look}" if look else "nobody ever looked at all of them")


def r_asleep(v):
    ws = [w for w in v.all("work").values() if w["source"] == "quality-control"]
    if len(ws) >= limits(v)["enough"] and not any(w["result"] == "fail" or (w["times"] or {}).get("rounds", 1) > 1 for w in ws):
        yield "quality control", f"{len(ws)} lots, and it never sent one back. Plant a mistake, and see whether it is found"


def r_squeeze(v):
    ws = [w for w in v.all("work").values() if w["times"]]
    rush = [w for w in ws if w["times"]["rushed"]]
    if len(ws) >= 5 and 2 * len(rush) >= len(ws):
        yield "schedule", f"{len(rush)} of {len(ws)} lots were rushed. Then hurry is the normal way"


def r_emergency(v):
    for w in v.all("work").values():
        if w["because"] not in ("planned",) and passed_on(w) and (w["open_point"] and not w["closed"] or not by_step(w, "tested") or not by_step(w, "approved")):
            yield w["id"], f"it went in because of {w['because']}, and " + ("something is still open" if w["open_point"] and not w["closed"] else "the missing test or approval never came")


def r_version(v):
    return ((w, t) for w, t in r_noevidence(v) if t.startswith("version "))


def r_interface(v):
    for i, o in v.all("owner").items():
        if o["kind"] == "interface" and not o["owner"]:
            yield i, f"nobody owns the line: {o['what']}"


def r_owners(v, kind):
    mine = {i: o for i, o in v.all("owner").items() if o["kind"] == kind or kind == "none"}
    if kind == "none":
        for i, o in mine.items():
            if not o["owner"]:
                yield i, f"nobody owns: {o['what']}"
        return
    if not mine:
        yield kind, f"no list. {OWNED[kind]}: who keeps it?"
    for i, o in mine.items():
        if not o["owner"]:
            yield i, f"nobody owns: {o['what']}"
        if kind == "duty" and not o["within"]:
            yield i, f"no time limit is written down: {o['what']}"
        if kind == "duty" and not o["deputy"]:
            yield i, f"nobody takes over at night or on holidays: {o['what']}"


def late(o):
    if o["every_days"] and (not o["last"] or day(o["last"]) + dt.timedelta(days=int(o["every_days"])) < today()):
        return f"last done on {o['last']}, every {o['every_days']:g} days" if o["last"] else f"never done, every {o['every_days']:g} days"


def r_overdue(v):
    for i, o in v.all("owner").items():
        if late(o):
            yield i, f"{o['what']}: {late(o)}"
    for i, t in v.all("task").items():
        if t["state"] in ("overdue", "failed", "act now"):
            yield i, f"{t['what']} is {t['state']}: {t['outlook']}"


def r_self_look(v):
    mine = [o for o in v.all("owner").values() if o["kind"] == "process"]
    if not mine:
        yield "plan", "nobody is named who looks at this plan again"
    for o in mine:
        if late(o) or not o["last"]:
            yield o["id"], f"{o['what']}: {late(o) or 'never looked at'}"


def missed(g):
    return g["value"] is not None and (g["value"] < g["goal"] if g["better"] == "more" else g["value"] > g["goal"])


def r_goal(v):
    for i, g in v.all("goal").items():
        if missed(g) and not g["action"]:
            yield i, f"{g['measure']}: {g['value']:g}, the goal is {g['goal']:g}, and nothing follows from it"
        elif g["value"] is None:
            yield i, f"{g['measure']}: nobody measured it"


def r_late(v):
    for i, m in v.all("mistake").items():
        if not m["could_in"]:
            yield i, "nobody says where it could have been found first"


def r_pattern(v):
    for i, p in v.all("pattern").items():
        if not p["change"]:
            yield i, f"{p['text']}. The way of working was not changed"
        elif p["held"] is None and p["until"] < today().isoformat():
            yield i, f"{p['text']}. Nobody looked whether the change holds, due {p['until']}"
        elif p["held"] == "no":
            yield i, f"{p['text']}. The change did not hold"


def r_pilot(v):
    for i, x in v.all("pilot").items():
        if x["until"] < today().isoformat() and x["decision"] in ("", "extend"):
            yield i, f"{x['what']}: ended on {x['until']}, and nobody decided"
        elif x["decision"] and not (x["decided_by"] and x["result"]):
            yield i, f"{x['what']}: {x['decision']} without " + (" and ".join(n for n, y in (("a name", x["decided_by"]), ("a result", x["result"])) if not y))
        elif x["decision"] and not any(holds(v, x["decided_by"], r) for r in ("owner", "process-owner")):
            yield i, f"{x['what']}: decided by somebody without the role owner or process-owner"


def r_skill(v):
    for i, r in v.all("role").items():
        if r["account"] == "person" and (not r["skill"] or r["skill_until"] and r["skill_until"] < today().isoformat()):
            yield i, f"no proof of skill for {', '.join(r['role'])}" if not r["skill"] else f"the proof of skill ended on {r['skill_until']}"


# rule: (function, the kinds of rows it needs, topic of the closest check)
RULES = {
    "SELF": (r_self, "work"), "MOVED": (r_moved, "work criterion"), "UNMEASURED": (r_unmeasured, "work"), "GATE": (r_gate, "work"), "nocrit": (r_nocrit, "item"), "vague": (r_vague, "criterion"), "lens": (r_lens, "item"), "never": (r_never, "item"),
    "origin": (r_origin, "criterion"), "LOWTEST": (r_lowtest, "work"), "reach": (r_reach, "item"), "review": (r_review, "item"), "role": (r_role, "item"), "account": (r_account, "work role"), "fsrole": (r_fsrole, "work"), "family": (r_family, "work"),
    "aialone": (r_aialone, "work"), "stale": (r_stale, "work"), "miss": (r_miss, "miss"), "aitrace": (r_aitrace, "work"), "noevidence": (r_noevidence, "work"), "changed": (r_changed, "work"), "incomplete": (r_incomplete, "work"), "source": (r_source, "owner"),
    "debt": (r_debt, "work"), "exception": (r_exception, "work"), "asleep": (r_asleep, "work"), "squeeze": (r_squeeze, "work"), "emergency": (r_emergency, "work"), "version": (r_version, "work"), "interface": (r_interface, "owner"), "overdue": (r_overdue, "owner"),
    "owners:connections": (lambda v: r_owners(v, "connections"), "owner"), "owners:duty": (lambda v: r_owners(v, "duty"), "owner"), "owners:none": (lambda v: r_owners(v, "none"), "owner"), "self": (r_self_look, "owner"), "goal": (r_goal, "goal"), "late": (r_late, "mistake"),
    "pattern": (r_pattern, "pattern"), "pilot": (r_pilot, "pilot"), "skill": (r_skill, "role"), "again": (r_again, "work criterion"), "supplied": (None, ""), }
READY = {"changed": lambda v: any(w.get("file") and w["source"] == "list" for w in v.all("work").values()), "asleep": lambda v: sum(w["source"] == "quality-control" for w in v.all("work").values()) >= limits(v)["enough"],
         "squeeze": lambda v: sum(bool(w["times"]) for w in v.all("work").values()) >= 5, "stale": lambda v: bool(v.all("model")), "aitrace": lambda v: any(s["model"] for w in v.all("work").values() for s in w["steps"])}      # too little to say anything
PART = {"stale": "UNMEASURED", "version": "noevidence"}      # shown at its check, and counted once
MEANS = {i["rule"]: i["name"] for i in reversed(list(CHECK.values())) if i["rule"] and i["list"] == "QAP"}
MEANS["again"] = "A result is older than its criterion, and has to be tested again"


def hits(v, rule):
    """[(about, text)], or None when there is nothing to look at yet."""
    f, need = RULES[rule]
    if not f or any(not v.all(k) for k in need.split()) or not READY.get(rule, bool)(v):
        return None
    return list(dict.fromkeys(f(v)))


def decided(v, rule, about):
    d = v.get("decision", f"{about}/{rule}")
    w = v.get("work", about)
    if d and w and d["work"] == digest(w) and d["until"] >= today().isoformat():
        return d


def compare(v):
    """Every finding once: {rule, about, text, always, level, decision}."""
    out, items, works = [], v.all("item"), v.all("work")
    for rule in RULES:
        if rule in PART:
            continue
        for about, text in hits(v, rule) or []:
            w = works.get(about)
            lv = info(v, w)[1] if w else level(items[about]) if about in items else "medium"
            out.append({"rule": rule, "about": about, "text": text, "always": rule in ALWAYS, "level": lv, "decision": decided(v, rule, about) if rule in ALWAYS else None})
    return sorted(out, key=lambda x: (not x["always"], ("high", "medium", "low").index(x["level"]), list(RULES).index(x["rule"])))


def decide(v, a):
    w = v.get("work", a.work)
    if not w or not any(x["rule"] == a.rule and x["about"] == a.work for x in compare(v)):
        raise Refused(f"{a.work} has no finding {a.rule}")
    _, lv, _ = info(v, w)
    e = v.get("item", w["item"]) if w["item"] else None
    if a.rule == "SELF" and lv == "high":
        raise Refused("nobody can allow this: it can hurt somebody or touches a protection. Somebody else tests it")
    if a.rule == "MOVED":
        by = (json.loads(v.setting("approvals") or "{}").get("owner") or {}).get("by") or next((c["approved"]["by"] for c in v.all("criterion").values() if c.get("approved")), None)
        if not same(by, a.by):
            raise Refused("only the person who approved the plan decides that")
        raise_role = None
    else:
        raise_role = "functional-safety" if a.rule == "GATE" and (e and e["protection"] != "no" or lv == "high") else ALWAYS[a.rule][1]
    if raise_role and not holds(v, a.by, raise_role, w["item"]):
        raise Refused(f"{a.by} does not hold the role {raise_role} in the plan" + (" for this item" if w["item"] else ""))
    if any(same(s["who"], a.by) for s in w["steps"] if s["step"] in (("made", "tested") if a.rule != "GATE" else ("made",))):
        raise Refused(f"{a.by} worked on {a.work}, and cannot decide about it")
    f = proof(a.evidence)
    if words(a.reason) < 5 or not f:
        raise Refused("a decision needs a reason of at least five words, and an evidence file")
    if not today() < day(a.until) <= months(today(), limits(v)["decision_months"]):
        raise Refused(f"--until has to be in the future, and at most {limits(v)['decision_months']:g} months away")
    v.put("decision", f"{a.work}/{a.rule}", {"rule": a.rule, "work": digest(w), "reason": a.reason, "until": day(a.until).isoformat(), "by": a.by, "file": f}, a.by, "person", "decided")


# ---------- the walk through the work
def mine(v):
    """The checks for what this project is."""
    scope = json.loads(v.setting("scope") or "[]")
    lists = {x["id"] for x in LIB["lists"] if set(x["for"]) & set(scope)}
    return {i: c for i, c in CHECK.items() if c["list"] in lists}


def check_state(v, i, seen_=None):
    """(state, text). found, met, not needed, look right, prepared, open."""
    c, r = CHECK[i], v.get("answer", i)
    h = (seen_[c["rule"]] if seen_ is not None else hits(v, c["rule"])) if c["rule"] else None
    if h:
        return "found", f"{len(h)}: " + "; ".join(f"{a}: {t}" for a, t in h[:3]) + ("; ..." if len(h) > 3 else "")
    if r:
        if r["answer"] == "no":
            return "found", r["observed"]
        if r["answer"] == "unknown":
            return "open", "nobody knows: " + r["observed"]
        if not r["confirmed_by"]:
            return "prepared", r["observed"]
        if c["rule"] and r["records"] != digest(h):
            return "open", "the records changed since it was confirmed"
        return ("met" if r["answer"] == "yes" else "not needed"), r["observed"]
    if h is not None and c["how"] == "records":
        return "look right", "the records show nothing against it. A person confirms it"
    if h is not None:
        return "open", "the records show nothing against it. That is only supporting evidence"
    return "open", LIB["how"][c["how"]].split(".")[0]


def every(v):
    s = {r: hits(v, r) for r in RULES}
    return {i: check_state(v, i, s) for i in mine(v)}


def answer(v, a, by):
    if a.check not in mine(v):
        raise Refused(f"{a.check} is not one of the checks for this project")
    if by == "agent":
        V.stated(by, a.model, a.session)
    if words(a.observed) < 4:
        raise Refused("say in --observed what was seen or said, where, and by which role")
    if a.answer == "yes" and check_state(v, a.check)[0] == "found" and hits(v, CHECK[a.check]["rule"] or "supplied"):
        raise Refused(f"{a.check}: the records say something else. {check_state(v, a.check)[1]}")
    f = proof(a.evidence) if a.evidence else None
    if a.answer == "yes" and not f:
        raise Refused("yes needs an evidence file: a record, photo or note of the talk. A rule on paper is not proof that it is followed")
    v.put("answer", a.check, {"answer": a.answer, "observed": a.observed[:2000], "file": f, "by": a.by, "confirmed_by": a.by if by == "person" else None, "on": today().isoformat(), "records": digest(hits(v, CHECK[a.check]["rule"])) if CHECK[a.check]["rule"] else None}, a.by, by, "answered")


def confirm(v, a):
    for i in a.checks:
        if i not in mine(v):
            raise Refused(f"{i} is not one of the checks for this project")
        s, text = check_state(v, i)
        if s not in ("prepared", "look right"):
            raise Refused(f"{i} is {s}, so there is nothing to confirm: {text}")
        old = v.get("answer", i)
        if old and same(old["by"], a.by):
            raise Refused(f"{i}: {a.by} prepared it. Somebody else confirms it")
        h = digest(hits(v, CHECK[i]["rule"])) if CHECK[i]["rule"] else None
        v.put("answer", i, dict(old or {"answer": "yes", "observed": "The records show nothing against it", "file": None, "by": a.by}, confirmed_by=a.by, on=today().isoformat(), records=h), a.by, "person", "confirmed")


def improve(v, a):
    p = v.get("pattern", a.pattern)
    if not p:
        raise Refused(f"no pattern {a.pattern}")
    if a.held:
        f = proof(a.evidence)
        if not p["change"] or words(a.observed) < 4 or not f:
            raise Refused("first name the change. Then say what was seen, with an evidence file")
        if a.held == "yes" and same(p["by"], a.by):
            raise Refused(f"{a.by} made the change. Somebody else says that it holds")
        p = dict(p, held=a.held, seen=a.observed)
        v.put("improvement", f"{a.pattern}/{v.step()}", {"held": a.held, "observed": a.observed, "file": f}, a.by, "person", "looked at again")
    else:
        if words(a.change) < 5 or not a.until or day(a.until) <= today():
            raise Refused("say in --change what is done in another way from now on, and in --until when somebody looks whether it holds")
        if not holds(v, a.by, "process-owner") and not holds(v, a.by, "owner"):
            raise Refused(f"{a.by} holds neither the role process-owner nor owner")
        p = dict(p, change=a.change, until=day(a.until).isoformat(), by=a.by, held=None)
    v.put("pattern", a.pattern, p, a.by, "person", "way of working changed" if a.change else "looked at again")


# ---------- numbers
def measures(v):
    x, out = limits(v), {}
    ms = list(v.all("mistake").values())
    grid = {m: {f: sum(y["made_in"] == m and y["found_in"] == f for y in ms) for f in PHASES} for m in PHASES}
    known = [m for m in ms if m["could_in"]]
    slip = [m for m in known if PHASES.index(m["found_in"]) > PHASES.index(m["could_in"])]
    out["mistakes"] = {"count": len(ms), "grid": grid, "late": len(slip), "known": len(known), "enough": len(known) >= x["enough"], "at_users": sum(m["found_in"] == "operate" for m in ms),
                       "first_place": sorted(((p, sum(m["could_in"] == p for m in slip)) for p in PHASES if any(m["could_in"] == p for m in slip)), key=lambda y: -y[1])}
    times = {}
    for w in v.all("work").values():
        t = w["times"]
        if t and t["days"] is not None:
            times.setdefault(w["kind"], []).append(t)
    out["time"] = {}
    for k, ts in times.items():
        clean = sorted(t["days"] for t in ts if not t["event"] and t["rounds"] == 1)
        rush = [t for t in ts if t["rushed"]]
        calm = [t for t in ts if not t["rushed"]]
        out["time"][k] = {"released": len(ts), "middle": statistics.median(t["days"] for t in ts), "least": clean[int(len(clean) * .1)] if len(clean) >= x["enough"] else None, "rushed": (len(rush), sum(t["event"] for t in rush)), "calm": (len(calm), sum(t["event"] for t in calm))}
    out["goals"] = {i: dict(g, missed=missed(g)) for i, g in v.all("goal").items()}
    ws = [w for w in v.all("work").values() if passed_on(w)]
    out["exceptions"] = (len(exceptions(v)), len(ws))
    return out


def measure_lines(v):
    m, x, out = measures(v), limits(v), []
    k = m["mistakes"]
    if k["count"]:
        out.append(f"{k['count']} mistakes, {k['at_users']} of them found in operation")
        if k["known"]:
            out.append(f"{k['late']} of {k['known']} were found later than possible" + (f". Most could have been found in: {', '.join(f'{p} ({n})' for p, n in k['first_place'][:3])}" if k["late"] else "") + ("" if k["enough"] else f". Fewer than {x['enough']:g} cases, so this is a hint and no trend"))
    for kind, t in m["time"].items():
        out.append(f"{kind}: {t['released']} released, half of them within {t['middle']:g} days. " + (f"Least time that went well: {t['least']} days" if t["least"] is not None else f"Fewer than {x['enough']:g} without trouble, so no least time yet"))
        (r, re_), (c, ce) = t["rushed"], t["calm"]
        if r and c:
            out.append(f"{kind}: an event followed after {re_} of {r} rushed and {ce} of {c} planned ones" + ("" if min(r, c) >= x["enough"] else ". Too few to compare"))
    for i, g in m["goals"].items():
        out.append(f"{i} {g['measure']}: " + (f"{g['value']:g}, goal {'at least' if g['better'] == 'more' else 'at most'} {g['goal']:g}, {'missed' if g['missed'] else 'reached'}" if g["value"] is not None else "not measured"))
    if m["exceptions"][1]:
        out.append(f"{m['exceptions'][0]} of {m['exceptions'][1]} went on with an open point")
    return out


# ---------- files for people and other skills
def write(path, head, body):
    plain = lambda x: "'" + x if isinstance(x, str) and x[:1] in "=+-@\t" and x else x       # a spreadsheet must not run it
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(head)
        w.writerows([[plain(x) for x in r] for r in body])


def questions(v, out):
    exposure.keep_private(out)
    page = [f"# Before the work starts: {v.setting('project')}", "", "Ask the people who own, use, build, test, operate and maintain it. Write their words, not yours. What nobody knows is written as `?`.", "",
            "## What is it, and what is the worst?", "", "- What is made, changed or bought? Name each part that is tested or released alone.", "- What can each part do at worst: hurt people, harm the environment, damage equipment or product, stop the plant, lose data?",
            "- Does it touch a protection: safety function, relay, interlock, alarm that somebody has to act on? Not known counts as yes.", "- Which small part stands on the way to a protection?", "",
            "## What must never happen?", "", "- Ask each trade alone first: operation, maintenance, safety, electrical, process, software, security. Then compare.", "- What happened before, here or elsewhere?", "",
            "## What is good enough?", "", "Ask about each of the nine qualities of ISO/IEC 25010:2023, so none is forgotten:", ""] + [f"- **{k}:** {q}" for k, q in QUALITIES.items()]
    page += ["", "Each answer needs a number or an exact yes or no, a way to test it, evidence, and a source: law, contract, user or risk.", "", "## Who?", "", "- Who tests it, and to whom do they report?", "- Who approves, who releases, and who does that when they are away?", "- Who decides about protections?",
             "- Which AI helps, with which model and instructions, and how many planted mistakes did it find?", "", "## Where does it stop?", "", "- At which points does nothing go on without evidence?", "- Who may go around a gate, and who hears of it?", "",
             "## Who keeps it going?", ""] + [f"- {t}: who, how often, and who takes over?" for t in OWNED.values()]
    with open(os.path.join(out, "questions.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(page) + "\n")
    for k, (must, may_) in FIELDS.items():
        path = os.path.join(out, f"{k}.csv")
        if not os.path.exists(path):
            write(path, must.split() + may_.split(), [])


def walk(v, a):
    st = every(v)
    todo = [i for i in st if st[i][0] in ("open", "prepared") and (not a.topic or CHECK[i]["topic"] == a.topic.upper())]
    exposure.keep_private(os.path.dirname(os.path.abspath(a.out)))
    page = ["# Questions for the people who do the work", "", "Ask at the place where the work is done, and let them show it. Ask the ones who do it, not the ones who wrote the rule. What makes the rule hard to follow? Nobody has a disadvantage from an honest answer. No names go into the report.", ""]
    for t, x in LIB["topics"].items():
        ids = [i for i in todo if CHECK[i]["topic"] == t]
        if ids:
            page += [f"## {x['name']}", ""]
            for i in ids:
                c = CHECK[i]
                page += [f"**{i}** {c['ask']}", "", f"- About: {c['source']} {c['name']}" if c["list"] != "QAP" else f"- Must never happen: {c['name']}", f"- Look at: {c['look']}", "- Seen, where, by which role:", ""]
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(page) + "\n")
    return len(todo)


def share(v, out):
    if not approved(v):
        raise Refused("a person has to approve the plan first" if not v.setting("approvals") else "the plan was changed after it was approved; have it approved again")
    exposure.keep_private(out)
    n, x = {}, limits(v)

    def put(name, head, body):
        write(os.path.join(out, name), head, body)
        n[name] = len(body)
    items = v.all("item")
    put("effort-for-all-skills.csv", ["item", "what", "kind", "parts", "effort", "worst", "criteria", "who_tests", "independence", "evidence", "ai_may", "functional_safety", "again_after_months"],
        [[i, e["what"], e["kind"], ";".join(e["parts"]), level(e), "protection" if e["protection"] != "no" else e["consequence"], EFFORT[level(e)]["criteria"], EFFORT[level(e)]["tests"], EFFORT[level(e)]["independence"], EFFORT[level(e)]["evidence"], EFFORT[level(e)]["ai"], "yes" if level(e) == "high" else "no", int(x["high_months"] if level(e) == "high" else x["medium_months"]) if level(e) != "low" else "each change"] for i, e in items.items()])
    prio = lambda c: c["priority"] or {"high": "critical", "medium": "high", "low": "medium"}[max((level(items[i]) for i in (items if "*" in c["item"] else c["item"]) if i in items), key=("low", "medium", "high").index)]
    must = lambda t: t if re.search(r"\b(shall|must|will|should|has to|needs? to)\b", t, re.I) else f"It must be true: {t}"
    put("criteria-for-verification.csv", ["id", "text", "kind", "priority", "level"], [[c["id"], must(c["criterion"]), "safety" if "safety" in c["lens"] else "security" if "security" in c["lens"] else "requirement", prio(c), ""] for c in v.all("criterion").values()])
    put("maintenance-for-quality-control.csv", ["id", "about", "subject", "phase", "type", "task", "test", "every_days", "low", "high", "lead_days", "last_done", "owner", "class", "parts"],
        [[f"QA-{i}", "operation", o["what"], "operate", "preventive", f"Look at it again: {o['what']}", "Compared with what is really there, and each difference has an owner", int(o["every_days"]), "", "", "7", o["last"], o["owner"], "critical" if o["kind"] in ("duty", "connections") else "major", ""] for i, o in v.all("owner").items() if o["every_days"] and o["owner"]])
    cases = [[f"QA-{i}", "audit", f"{p['text']}. The change of the process did not hold", today().isoformat(), "", "", "security;safety;quality", "high"] for i, p in v.all("pattern").items() if p["held"] == "no"]
    cases += [[f"QA-{i}", "escape", f"An AI ({m['model']}) missed something critical in real work: {m['what']}", m["on"], "", "", "quality", "high"] for i, m in v.all("miss").items() if m["critical"]]
    cases += [[f"QA-{i}", "defect-trend", f"A goal was missed: {g['measure']} is {g['value']:g}, the goal is {g['goal']:g}", g["on"] or today().isoformat(), "", "", "quality", "medium"] for i, g in v.all("goal").items() if missed(g)]
    put("cases-for-corrective-action.csv", ["id", "kind", "what", "when", "where", "parts", "lens", "severity"], cases)
    with open(os.path.join(out, "limits-for-quality-control.txt"), "w", encoding="utf-8") as fh:
        fh.write("Run this in the record of quality control, as the person who approves its limits:\n\n" + f"python3 qc.py --db q.db policy found={x['found']:g} planted={x['planted']:g} rush_days={x['rush_days']:g} --by \"NAME\"\n")
    n["limits-for-quality-control.txt"] = 1
    return n


def finding(v, x):
    return {"fingerprint": digest([v.setting("project"), "qa", x["rule"], x["about"]])[:16], "rule": f"QA-{x['rule'].upper().replace(':', '-')}", "title": hide(v)(f"{x['about']}: {x['text']}" + (". Always a finding" if x["always"] else ""))[:300], "file": x["about"], "line": 0}


def push(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    t, out, groups = Tracker(a.poam), [], {}
    for x in compare(v):
        if not x["decision"]:
            groups.setdefault((x["rule"], x["about"]), dict(x, texts=[]))["texts"].append(x["text"])
    todo = [(finding(v, dict(x, text="; ".join(x["texts"]))), x["level"], x["always"], near(x["rule"])) for x in groups.values()]
    todo += [({"fingerprint": digest([v.setting("project"), "qa-check", i])[:16], "rule": "QA-CHECK", "title": hide(v)(f"{i} {CHECK[i]['name']}: {r['observed']}")[:300], "file": "process", "line": 0}, "medium", False, [i]) for i, r in v.all("answer").items() if r["answer"] == "no"]
    for f, lv, always, ids in todo:
        got = {}
        for x in crosswalk(ids):
            got.setdefault(x["standard"], []).append(x["requirement"])
        f["crosswalk"] = " | ".join(f"{k}: {'; '.join(y)}" for k, y in got.items())
        r = t.seen(f, a.by, by, test_result="confirmed", suggested=SEVERITY[lv] if always or lv != "high" else "high")
        i = t.item(f["fingerprint"])
        if lv == "high" and i["safety"] != "yes":
            t.impact(f["fingerprint"], a.by, by, "it can hurt people or the environment, or touches a protection", safety="yes")
        out.append(f"{label(i['id'])}: {r}, {f['title'][:180]}")
    return out


def near(rule):
    return [i for i, c in CHECK.items() if c["rule"] == rule]


def crosswalk(ids):
    """[{standard, requirement}] with ID and official name, for these checks."""
    out = []
    for i in ids:
        c = CHECK[i]
        for j in ([i] if c["list"] != "QAP" else c["near"]):
            out.append({"standard": f"{CHECK[j]['source']} ({CHECK[j]['edition']})", "requirement": f"{j} {CHECK[j]['name']}"})
        for s, xs in LIB["topics"][c["topic"]]["crosswalk"].items():
            out += [{"standard": s, "requirement": f"{k} {n}"} for k, n in xs.items()]
    return list({json.dumps(x, sort_keys=True): x for x in out}.values())


def hide(v):
    """Replaces each name of a person with 'person 1'. AIs stay. The process is judged, not people."""
    ai = {m["model"].casefold() for m in v.all("model").values()}
    names = [s["who"] for w in v.all("work").values() for s in w["steps"] if not s["model"]] + [n for r in v.all("role").values() if r["account"] == "person" for n in (r["who"], r["deputy"]) if n] + [w["owner"] for w in v.all("work").values() if w["owner"]]
    names += [x.get(k) or "" for x in list(v.all("answer").values()) + list(v.all("decision").values()) + list(v.all("pattern").values()) for k in ("by", "confirmed_by")]
    order = [n for n in dict.fromkeys(" ".join(x.split()).casefold() for x in names if x) if n not in ai]
    where = {n: f"person {k}" for k, n in enumerate(order, 1)}
    if not where:
        return lambda t: str(t)
    look = re.compile(r"(?<!\w)(" + "|".join(re.escape(n).replace(r"\ ", r"\s+") for n in sorted(where, key=len, reverse=True)) + r")(?!\w)", re.I)
    return lambda t: look.sub(lambda m: where[" ".join(m[0].split()).casefold()], str(t))


def report(v, out):
    exposure.keep_private(out)
    h, fs, st, bad = hide(v), compare(v), every(v), v.problems()
    cell = lambda x: h(x if x is not None else "").replace("|", "\\|").replace("\n", " ")
    count = {}
    for s, _ in st.values():
        count[s] = count.get(s, 0) + 1
    live = [x for x in fs if not x["decision"]]
    good = approved(v) and not live and not bad and not count.get("found") and not count.get("open") and not count.get("prepared") and not count.get("look right")
    page = [f"# Quality assurance report: {v.setting('project')}", "", f"{now()}. **" + ("The plan is approved, and the work follows it." if good else f"{'The plan is approved' if approved(v) else 'THE PLAN IS NOT APPROVED'}. {len(live)} findings, {sum(x['always'] for x in live)} of them are always a finding. {count.get('open', 0) + count.get('prepared', 0) + count.get('look right', 0)} of {len(st)} checks wait for a person.") + "**", "",
            "## Always a finding", ""]
    al = [x for x in fs if x["always"]]
    page += (["| Work | Rule | What was seen | Decided |", "|---|---|---|---|"] + [f"| {cell(x['about'])} | {x['rule']} | {cell(x['text'])} | " + (f"{cell(x['decision']['by'])} until {x['decision']['until']}: {cell(x['decision']['reason'])}" if x["decision"] else f"open. {ALWAYS[x['rule']][1]} can decide" if not (x["rule"] == "SELF" and x["level"] == "high") else "open. Nobody can allow it") + " |" for x in al]) if al else ["Nothing."]
    page += ["", "## Effort", "", "| Item | What | Worst | Effort | Who tests | Criteria |", "|---|---|---|---|---|---|"] + [f"| {i} | {cell(e['what'])} | {e['consequence']}{', touches a protection' if e['protection'] == 'yes' else ', nobody knows about a protection' if e['protection'] == '?' else ''} | {level(e)} | {EFFORT[level(e)]['tests']} | {len(criteria_of(v, i))} |" for i, e in v.all("item").items()]
    rest = [x for x in fs if not x["always"]]
    page += ["", "## The work beside the plan", ""] + (["| Must never happen | Where | What was seen | Effort |", "|---|---|---|---|"] + [f"| {MEANS.get(x['rule'], x['rule'])} | {cell(x['about'])} | {cell(x['text'])} | {x['level']} |" for x in rest] if rest else ["Nothing was found in the records."])
    free = [w["id"] for w in v.all("work").values() if not w["item"]]
    if free:
        page += ["", f"{len(free)} pieces of work belong to no item of the plan: {', '.join(free[:30])}{', ...' if len(free) > 30 else ''}. Their effort comes from the other skill. Name them under `works` of an item."]
    ms = v.all("model")
    if ms:
        page += ["", "## AI in a role", "", "| Model | Kind of work | Planted | Found | Critical missed | On | Today |", "|---|---|---|---|---|---|---|"]
        for (m, k) in dict.fromkeys((x["model"], x["work"]) for x in ms.values()):
            x = max((y for y in ms.values() if y["model"] == m and y["work"] == k), key=lambda y: y["on"])
            ok, why = measured(v, m, k, x["instructions"] or None)
            page.append(f"| {cell(m)} | {k} | {x['planted']:g} | {x['found']:g} | {'not known' if x['critical_missed'] is None else format(x['critical_missed'], 'g')} | {x['on']} | {'may have a role' if ok else 'a person does it: ' + cell(why)} |")
    ln = measure_lines(v)
    page += ["", "## Measures", ""] + ([f"- {cell(t)}" for t in ln] or ["No numbers yet."])
    if v.all("mistake"):
        g = measures(v)["mistakes"]["grid"]
        page += ["", "| Made in, found in | " + " | ".join(PHASES) + " |", "|---|" + "---|" * len(PHASES)] + [f"| {m} | " + " | ".join(str(n) if n else "" for n in g[m].values()) + " |" for m in PHASES if any(g[m].values())]
    if v.all("pattern"):
        page += ["", "## Causes that come back", "", "| Pattern | Cases | Changed | Held |", "|---|---|---|---|"] + [f"| {cell(p['text'])} | {len(p['cases'])} | {cell(p['change'] or 'not yet')} | {p['held'] or 'not looked at yet'} |" for p in v.all("pattern").values()]
    page += ["", "## All checks", "", "| ID | Official name | State | What was seen | Closest requirements |", "|---|---|---|---|---|"]
    page += [f"| {i} | {cell(CHECK[i]['name'])} | {s} | {cell(t)} | {'; '.join(CHECK[i].get('near', [])) or '; '.join(LIB['topics'][CHECK[i]['topic']]['crosswalk']['NIST SP 800-53 Rev. 5'])} |" for i, (s, t) in st.items()]
    ok = json.loads(v.setting("approvals") or "{}")
    signed = cell(", ".join(f"{k} ({x['by']}, {x['on']})" for k, x in ok.items() if k != "state"))
    page += ["", "## Limits of this report", "", f"- Plan approved by: {signed if approved(v) else 'nobody, or it was changed since'}", f"- History: {'complete, nothing was changed' if not bad else 'PROBLEM: ' + '; '.join(map(cell, bad))}",
             "- It compares records with a plan. What nobody recorded, it does not see. The walk through the work is for that.", "- It judges the process, and no person. Do not use it to rate anybody.", "- It is no certificate for ISO 9001, CMMI, ISA/IEC 62443 or any other standard. It prepares evidence."]
    for name, d in (("assurance-report.md", "\n".join(page) + "\n"), ("assurance-report.json", h(json.dumps({"tool": TOOL, "project": v.setting("project"), "generated": now(), "plan_approved": approved(v), "limits": limits(v), "history_problems": bad, "effort": {i: level(e) for i, e in v.all("item").items()}, "findings": [{k: x[k] for k in ("rule", "about", "text", "always", "level")} | {"decided_until": x["decision"]["until"] if x["decision"] else None} for x in fs],
                    "checks": [{"id": i, "official_name": CHECK[i]["name"], "source": CHECK[i]["source"], "edition": CHECK[i]["edition"], "state": s, "seen": t, "crosswalk": crosswalk([i])} for i, (s, t) in st.items()], "measures": ln}, indent=2, ensure_ascii=False)))):
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            fh.write(d)
    write(os.path.join(out, "assurance-checks.csv"), ["ID", "Source", "Official name", "State", "What was seen", "Crosswalk"], [[i, f"{CHECK[i]['source']} {CHECK[i]['edition']}", CHECK[i]["name"], s, h(t), "; ".join(f"{c['standard']}: {c['requirement']}" for c in crosswalk([i]))] for i, (s, t) in st.items()])
    return good, len(live), count


# ---------- what comes next
GOES = {"MOVED": "verification:independent", "SELF": "verification:independent", "LOWTEST": "verification:independent", "UNMEASURED": "verification:independent", "family": "verification:independent", "aialone": "verification:independent", "again": "verification:independent", "GATE": "quality-control:change", "debt": "quality-control:change",
        "emergency": "quality-control:change", "asleep": "quality-control:change", "overdue": "quality-control:change", "never": "reference:cwe-cpe-cci", "miss": "corrective-action:root-cause", "goal": "corrective-action:root-cause"}
SAY = {"verification:independent": "Somebody who did not make it tests it", "quality-control:change": "Hold it until the open point is closed", "reference:cwe-cpe-cci": "Which weaknesses does this design invite, and what must never happen?", "corrective-action:root-cause": "Why was it possible, and why did nobody notice?"}


def next_steps(v, folder):
    with open(os.path.join(V.ROOT, "catalog.json"), encoding="utf-8") as fh:
        have = {c: s["name"] for s in json.load(fh)["skills"] for c in s["capabilities"]}
    out, seen_, h = [], set(), hide(v)

    def give(about, skill, why):
        if (about, skill) in seen_:
            return
        seen_.add((about, skill))
        out.append(f"{about}  ->  {skill}" + (f" ({have[skill]})" if skill in have else " (no skill yet, a person takes it)") + f": {why}")
        if folder:
            exposure.keep_private(folder)
            path = os.path.join(folder, ".evidence.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"tool": TOOL, "finding": {"fingerprint": digest([v.setting("project"), "next", about, skill])[:16], "rule": "QA", "title": h(f"{about}: {why}")[:300], "file": about, "line": 0}}, fh)
            keep, sys.stdout = sys.stdout, open(os.devnull, "w", encoding="utf-8")
            try:
                chain.handoff(argparse.Namespace(evidence=path, needs=skill, reason=why, out=folder, no_wait=True))
            finally:
                sys.stdout.close()
                sys.stdout = keep
                os.remove(path)
    for x in compare(v):
        if x["rule"] in GOES and not x["decision"]:
            give(x["about"], GOES[x["rule"]], SAY[GOES[x["rule"]]] + f" ({x['rule']})")
    for i, e in v.all("item").items():
        for p in e["parts"]:
            give(i, p, f"Test it with {level(e)} effort: {EFFORT[level(e)]['tests'][0].lower()}{EFFORT[level(e)]['tests'][1:]}")
        if level(e) == "high":
            give(i, "validation:intended-use", "Can people keep the plant safe with it on a bad day?")
        give(i, "functional-acceptance:test", "Its criteria and gates are what the acceptance test asks for")
    if any("security" in c["lens"] for c in v.all("criterion").values()):
        give("plan", "requirement-testing:iec-62443", "The security criteria need technical tests")
    return out


def todo(v):
    out = []
    if not approved(v):
        out += [("person" if s else "ask", t) for s, t in plan_open(v)] or [("person", "approve the plan" + (", also with --role functional-safety" if any(level(e) == "high" for e in v.all("item").values()) else ""))]
    out += [("always" if x["always"] else "found", f"{x['about']} {x['rule']}: {x['text']}") for x in compare(v) if not x["decision"]]
    s = every(v)
    n = {k: [i for i in s if s[i][0] == k] for k in ("look right", "prepared", "open")}
    if n["look right"]:
        out.append(("person", f"confirm what the records show: {' '.join(n['look right'])}"))
    if n["prepared"]:
        out.append(("person", f"confirm what an AI prepared: {' '.join(n['prepared'])}"))
    if n["open"]:
        out.append(("ask", f"{len(n['open'])} checks need a walk through the work; see walk"))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db")
    sub = ap.add_subparsers(dest="do", required=True)
    who = argparse.ArgumentParser(add_help=False)
    who.add_argument("--by", required=True, help="name of the person or agent doing this")
    who.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
    who.add_argument("--model", help="the AI model, with its version")
    who.add_argument("--session", help="an ID for this AI session")
    p = sub.add_parser("checks"); p.add_argument("--list", choices=[x["id"] for x in LIB["lists"]]); p.add_argument("--topic", type=str.upper, choices=list(LIB["topics"]))
    p = sub.add_parser("init"); p.add_argument("--project", required=True); p.add_argument("--as", dest="scope", nargs="+", choices=list(SCOPES), default=list(SCOPES))
    p = sub.add_parser("questions"); p.add_argument("--out", required=True)
    p = sub.add_parser("load", parents=[who]); p.add_argument("kind", choices=list(FIELDS)); p.add_argument("file")
    p = sub.add_parser("drop", parents=[who]); p.add_argument("kind", choices=list(FIELDS)); p.add_argument("id"); p.add_argument("--reason", required=True)
    p = sub.add_parser("policy", parents=[who]); p.add_argument("set", nargs="*")
    sub.add_parser("plan")
    p = sub.add_parser("approve", parents=[who]); p.add_argument("--role", choices=("functional-safety",)); p.add_argument("--on", help="it was approved on this earlier day"); p.add_argument("--evidence", help="the signed plan, for --on")
    p = sub.add_parser("level"); p.add_argument("items", nargs="*")
    p = sub.add_parser("may"); p.add_argument("model"); p.add_argument("kind", choices=KINDS); p.add_argument("--item"); p.add_argument("--instructions")
    p = sub.add_parser("collect", parents=[who])
    for x in ("quality", "verification", "validation", "corrective", "poam", "handoffs"):
        p.add_argument("--" + x)
    sub.add_parser("compare"); sub.add_parser("always")
    p = sub.add_parser("decide", parents=[who]); p.add_argument("work"); p.add_argument("rule", choices=list(ALWAYS)); p.add_argument("--reason", required=True); p.add_argument("--evidence", required=True); p.add_argument("--until", required=True)
    p = sub.add_parser("walk"); p.add_argument("--out", required=True); p.add_argument("--topic")
    p = sub.add_parser("answer", parents=[who]); p.add_argument("check"); p.add_argument("answer", choices=("yes", "no", "na", "unknown")); p.add_argument("--observed", required=True); p.add_argument("--evidence")
    p = sub.add_parser("confirm", parents=[who]); p.add_argument("checks", nargs="+")
    p = sub.add_parser("improve", parents=[who]); p.add_argument("pattern"); p.add_argument("--change"); p.add_argument("--until"); p.add_argument("--held", choices=("yes", "no")); p.add_argument("--observed"); p.add_argument("--evidence")
    for x in ("measures", "todo", "status", "audit"):
        sub.add_parser(x)
    p = sub.add_parser("share"); p.add_argument("--out", required=True)
    p = sub.add_parser("report"); p.add_argument("--out", required=True)
    p = sub.add_parser("next"); p.add_argument("--handoffs")
    p = sub.add_parser("push", parents=[who]); p.add_argument("--poam", required=True)
    a = ap.parse_args()
    if a.do != "checks" and not a.db:
        ap.error("--db is needed")
    try:
        return act(a)
    except Refused as exc:
        print(f"REFUSED: {exc}")
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def act(a):
    if a.do == "checks":
        for i, c in CHECK.items():
            if a.list in (None, c["list"]) and a.topic in (None, c["topic"]):
                print(f"{i}  [{c['how']}]  {c['name']}\n    {c.get('wants', 'Must never happen')}\n    Ask: {c['ask']}\n    Look at: {c['look']}\n    " + "; ".join(f"{x['standard']} {x['requirement']}" for x in crosswalk([i])))
        return 0
    v = Record(a.db, a.do == "init")
    by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) and a.do != "may" or getattr(a, "session", None) else "person"
    if by == "agent":
        V.stated(by, a.model, a.session)
        if a.do in ("policy", "approve", "decide", "confirm", "improve", "drop"):
            raise Refused(f"only a person can {a.do}")
    if a.do == "init":
        v.setting("project", a.project)
        v.setting("scope", json.dumps(a.scope))
        v.log("tool", "tool", "record made", "", {"project": a.project, "as": a.scope})
        print(f"{a.db} is ready for {a.project}: {len(mine(v))} checks. Keep it private and backed up.")
    elif a.do == "questions":
        questions(v, a.out)
        print(f"Ask people with {a.out}/questions.md. Then fill in items.csv, criteria.csv, roles.csv and gates.csv, and load them")
    elif a.do == "load":
        new, n = load(v, a, by)
        print(f"{n} {a.kind} read, {new} new or changed" + (". The plan needs an approval" if a.kind in PLAN and new else ""))
        for i, e in (rows(v, "items").items() if a.kind == "items" else ()):
            print(f"  {i}: {level(e)} effort" + (". Nobody knows whether it touches a protection, so it counts as one" if e["protection"] == "?" else ""))
    elif a.do == "drop":
        drop(v, a)
        print(f"{a.id} is out, and stays in the history" + (". The plan needs a new approval" if a.kind in PLAN else ""))
    elif a.do == "policy":
        x = json.loads(v.setting("limits") or "{}")
        for s in a.set:
            k, _, y = s.partition("=")
            if k not in LIMITS or not re.fullmatch(r"\d+(\.\d+)?", y) or k == "found" and float(y) > 100:
                raise Refused(f"{s}: use KEY=NUMBER with {', '.join(LIMITS)}")
            x[k] = float(y)
        if a.set:
            v.setting("limits", json.dumps(x))
            v.log(a.by, "person", "limits set", "limits", x)
        for k, y in limits(v).items():
            print(f"{k}={y:g}  {LIMITS[k][1]}" + ("" if y == LIMITS[k][0] else f" (proposal: {LIMITS[k][0]:g})"))
    elif a.do == "plan":
        out = plan_open(v)
        print("\n".join(f"{'MISSING' if s else 'ASK'}  {t}" for s, t in out) or "Nothing is missing.")
        print("The plan is approved." if approved(v) else "The plan is not approved.")
        return int(any(s for s, _ in out) or not approved(v))
    elif a.do == "approve":
        whole, high = approve(v, a)
        print("The plan is approved and locked. Any change needs a new approval" if whole else f"Approved. Still needed: {'the functional safety person, with --role functional-safety' if a.role is None else 'the owner'}, because of {', '.join(high)}")
    elif a.do == "level":
        items = v.all("item")
        for i in a.items or items:
            if i not in items:
                raise Refused(f"no item {i}")
            e = items[i]
            x = EFFORT[level(e)]
            print(f"{i}: {level(e).upper()} effort, because of {'a protection' if e['protection'] == 'yes' else 'a protection that nobody knows about' if e['protection'] == '?' else e['consequence']}\n  Criteria: {x['criteria']}\n  Who tests: {x['tests']}\n  Evidence: {x['evidence']}\n  An AI may: {x['ai']}")
    elif a.do == "may":
        ok, why = may(v, a.model, a.kind, a.item, a.instructions)
        print(f"{'YES' if ok else 'NO'}  {a.model}, {a.kind}: {why}")
        return int(not ok)
    elif a.do == "collect":
        n = collect(v, a, by)
        print(", ".join(f"{k}: {x}" for k, x in n.items()) or "Nothing new")
    elif a.do in ("compare", "always"):
        out = [x for x in compare(v) if a.do == "compare" or x["always"]]
        for x in out:
            print(f"{'ALWAYS A FINDING' if x['always'] else 'FOUND'}  {x['about']} {x['rule']} [{x['level']}]: {x['text']}" + (f". DECIDED by {x['decision']['by']} until {x['decision']['until']}" if x["decision"] else ""))
        print(f"{len(out)} findings" if out else "Nothing found in the records. What nobody recorded is not seen here; see walk")
        return int(any(not x["decision"] for x in out))
    elif a.do == "decide":
        decide(v, a)
        print(f"Recorded until {a.until}. It stays in the report, and ends at once when the work changes")
    elif a.do == "walk":
        print(f"{walk(v, a)} questions in {a.out}")
    elif a.do == "answer":
        answer(v, a, by)
        print(f"{a.check}: {check_state(v, a.check)[0]}" + (". A person confirms it" if by == "agent" and a.answer in ("yes", "na") else ""))
    elif a.do == "confirm":
        confirm(v, a)
        print(f"{len(a.checks)} confirmed")
    elif a.do == "improve":
        improve(v, a)
        print("Recorded")
    elif a.do == "measures":
        print("\n".join(measure_lines(v)) or "No numbers yet")
    elif a.do == "share":
        print("\n".join(f"{k}: {n}" for k, n in share(v, a.out).items()))
    elif a.do == "push":
        print("\n".join(push(v, a, by)) or "Nothing was found, so nothing goes to the POA&M")
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "Nothing")
    elif a.do == "todo":
        t = todo(v)
        print("\n".join(f"{k.upper():7} {x}" for k, x in t) or "Nothing to do")
        return int(bool(t))
    elif a.do == "status":
        s = every(v)
        for k in ("found", "open", "prepared", "look right", "met", "not needed"):
            print(f"{k}: {sum(x == k for x, _ in s.values())}")
        print(f"plan {'approved' if approved(v) else 'NOT approved'}, {len(v.all('item'))} items, {len(v.all('criterion'))} criteria, {len(v.all('work'))} pieces of work, {len(compare(v))} findings")
    elif a.do == "report":
        good, n, count = report(v, a.out)
        print(f"{os.path.join(a.out, 'assurance-report.md')}: {n} findings, " + ", ".join(f"{k} {x}" for k, x in count.items()))
        return int(not good)
    else:
        bad = v.problems()
        print("\n".join(bad) or "The history is whole, and the evidence is unchanged")
        return int(bool(bad))
    return 0


if __name__ == "__main__":
    sys.exit(main())
