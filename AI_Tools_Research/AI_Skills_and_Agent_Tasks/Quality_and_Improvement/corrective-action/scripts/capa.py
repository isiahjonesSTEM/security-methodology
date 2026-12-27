#!/usr/bin/env python3
"""Find why something went wrong, for security, safety and quality together, and keep it from happening again.

  capa.py --db c.db init --project NAME
  capa.py --db c.db roles --by PERSON [--challenger ai|person] [--closer ai|person]
  capa.py kinds                                                what can start a case, and how deep each one goes
  capa.py --db c.db open FILE --by NAME                        cases from a list
  capa.py --db c.db collect [--quality REPORT.json] [--validation REPORT.json] [--verification REPORT.json] [--poam poam.db] --by NAME
  capa.py --db c.db depth CASE correct|cause|full --reason TEXT --by PERSON       only a person can make it less deep
  capa.py --db c.db contain CASE FILE --by NAME                what protects now, until the cause is gone
  capa.py --db c.db timeline CASE FILE --by NAME               what happened, in order, with evidence, and what was different
  capa.py --db c.db barriers CASE FILE --by NAME               what should have stopped it, and what each barrier did
  capa.py --db c.db ask CASE QUESTION yes|no|unknown --observed TEXT [--evidence FILE] --by NAME
  capa.py --db c.db causes CASE FILE --by NAME                 the causes, each with the effect it leads to
  capa.py --db c.db test CASE CAUSE confirmed|ruled-out --how TEXT --observed TEXT --evidence FILE --by NAME
  capa.py --db c.db challenge CASE stands|falls --reason TEXT --by NAME       somebody else tries to prove the analysis wrong
  capa.py --db c.db actions CASE FILE --by NAME                what is done against each cause
  capa.py --db c.db approve CASE --by PERSON [--role functional-safety] [--weak-because TEXT]
  capa.py --db c.db done CASE ACTION --observed TEXT --evidence FILE --by NAME [--on DATE]
  capa.py --db c.db elsewhere CASE FILE --by NAME              the same cause in other places, products, shifts and suppliers
  capa.py --db c.db effect CASE --before COUNT/DAYS --after COUNT/DAYS --evidence FILE --by NAME
  capa.py --db c.db again CASE --when DATE --what TEXT --by NAME      it came back: the case opens again
  capa.py --db c.db close CASE --by NAME [--reason TEXT]
  capa.py --db c.db tree CASE | todo | status | audit
  capa.py --db c.db report --out FOLDER | next [--handoffs FOLDER] | pass-on --out FOLDER | push --poam poam.db --report FILE --by NAME

An AI adds --agent --model MODEL --session ID --why REASON to every step it does, or it is refused. People add --by, --why and --where.

A cause is something that can be changed. "Human error" is where the search begins, not where it ends. Every case is looked at for
security, safety and quality, whatever started it, and every action has to say what it does to the other two.
A person approves the actions. Somebody who did not do the analysis tries to prove it wrong. A case is closed only when the
problem stayed away long enough.

Every step is saved at once to one SQLite file, with a history that can be added to but not edited. Standard library only.
Exit codes: 0 = done, 1 = refused or something is open, 2 = error.
"""
import argparse
import csv
import datetime as dt
import io
import itertools
import json
import math
import os
import re
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "quality-control", "scripts"))
try:
    import qc as Q      # the record, the reading of lists, and the parts of the stack
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the quality-control skill of the same catalog. Get the whole catalog.")
from qc import MAP, STACK, V, Refused, Tracker, chain, day, digest, exposure, label, now, part, places, production, same, sha, split, stated, table, today, words, yes      # noqa: E402
import attribution      # noqa: E402    who, what, when, where, how and why

LENS = {"security": "Could somebody use this on purpose, or did somebody?", "safety": "Could this hurt people, the environment or the plant?", "quality": "Does the product or service no longer do what was promised?"}
DEPTH = {"correct": "correct it, and look whether it is alone", "cause": "find the root causes, and act on them", "full": "the same, with a timeline, barriers and a challenge by somebody else"}
# What can start a case: (what it means, how deep it goes at least, the subject it starts from, questions that matter most here)
KINDS = {
    "security-incident": ("Somebody got in, took, changed or stopped something, or tried to", "full", "security", ("leftover", "known", "detect", "prevent")),
    "security-gap": ("A weakness, missing control or requirement, open access, missing update", "cause", "security", ("known", "prevent", "skipped")),
    "safety-incident": ("Somebody was hurt, or the plant or environment was harmed", "full", "safety", ("people", "repeat", "skipped", "prevent")),
    "safety-near-miss": ("It almost happened, or a safety function was called or bypassed", "full", "safety", ("repeat", "known", "people")),
    "safety-gap": ("A hazard without protection, a missed proof test, a changed limit", "cause", "safety", ("prevent", "skipped", "known")),
    "failure": ("Equipment, software, network or a service stopped or did the wrong thing", "cause", "quality", ("predict", "prevent", "change")),
    "defect": ("A product, change or document did not meet its limit", "correct", "quality", ("detect", "repeat")),
    "defect-trend": ("The same defect again, or a process that moved", "cause", "quality", ("change", "repeat", "detect")),
    "escape": ("A defect got through testing or inspection", "cause", "quality", ("detect", "skipped", "rushed")),
    "change-violation": ("A change without approval, before its approval, outside its scope, or not taken back", "cause", "security", ("rushed", "skipped", "known")),
    "failed-test": ("FAT, SAT, UAT, verification or validation failed", "cause", "quality", ("detect", "change")),
    "maintenance": ("A task was missed or failed, or a limit was reached", "cause", "quality", ("prevent", "predict", "skipped")),
    "audit": ("A finding of an audit, assessment or authority", "cause", "quality", ("known", "repeat", "skipped")),
    "supplier": ("A supplier, part, library or service was the source", "cause", "quality", ("detect", "known", "change")),
    "data": ("Data was wrong, lost, late, leaked or changed", "cause", "security", ("detect", "prevent", "change")),
    "personnel": ("Training, permits, staffing, access or handover did not fit the task", "cause", "safety", ("people", "prevent", "rushed")),
    "ai": ("An AI gave a wrong or unsafe result, went beyond its role, or was misled", "cause", "quality", ("detect", "change", "known")),
    "complaint": ("A user or customer reported something", "correct", "quality", ("repeat", "detect")),
    "overdue": ("An open item, skipped check or accepted risk passed its date", "cause", "quality", ("known", "rushed", "skipped")),
    "action-failed": ("An earlier corrective action did not hold", "full", "quality", ("repeat", "known", "skipped")),
}
QUESTIONS = {
    "rushed": "Was something designed, changed, tested or released in a hurry before it?",
    "skipped": "Was a check, test, approval or permit left out, late or only formal?",
    "leftover": "Did an earlier event, emergency change, bypass or workaround leave it open?",
    "prevent": "Would maintenance of assets, people, data or operations have prevented it?",
    "predict": "Was there a value, log, alarm or complaint beforehand that could have warned?",
    "detect": "Should a test, review, inspection or alarm have found it earlier?",
    "known": "Was it known, reported, accepted or postponed before?",
    "repeat": "Did it, or something like it, happen before, here or elsewhere?",
    "people": "Did conditions make a mistake likely: workload, night, unclear screen or instruction, missing training or access?",
    "change": "What was different from the times when it went well?",
}
PATHS = {"occur": "why it happened", "escape": "why nobody noticed in time", "system": "why the organization let it happen"}
CATEGORIES = ("people", "method", "machine", "material", "measurement", "environment", "management", "design", "supplier", "access")
BARRIER = ("worked", "failed", "missing", "bypassed", "too weak")
STRENGTH = {"eliminate": 1, "replace": 2, "engineer": 3, "detect": 4, "maintenance": 4, "check": 4, "procedure": 5, "training": 6}
EFFECT = ("better", "same", "worse", "unknown")
BLAME = re.compile(r"(?i)\b(human|operator|user|driver|technician|staff|personal|people)('s)? (error|mistake|failure|fault)s?\b|\bmistakes? (of|by)\b|careless|negligen|inattenti|(did not|didn't|not) pay(ing)? attention|\bforgot\b|should have known|lack of (discipline|attention|care)|did not follow|not following")
THIN = re.compile(r"(?i)^\W*(unknown|bad luck|chance|software bug|bug|hardware failure|wear|communication|lack of communication|training|lack of training|time pressure|complexity|legacy|the supplier|the vendor)\W*$")
WAIT = 90       # days before one single event can be judged, if nobody says better


class Case(dict):
    pass


def case(v, id_):
    x = v.get("case", id_)
    if not x:
        raise Refused(f"no case {id_}")
    return Case(x)


def save(v, x, who, by, action):
    v.put("case", x["id"], dict(x), who, by, action)


def lens_of(text, start):
    return [x.strip().lower() for x in split(text)] or [start]


# ---------- opening
def open_case(v, r, who, by, source):
    kind = r["kind"].lower()
    if kind not in KINDS:
        raise Refused(f"{r['id']}: kind must be {', '.join(KINDS)}")
    if v.get("case", r["id"]):
        raise Refused(f"{r['id']} is open already")
    if BLAME.search(r["what"]):
        raise Refused(f"{r['id']}: describe what happened, not who is to blame")
    lens = lens_of(r.get("lens"), KINDS[kind][2])
    if set(lens) - set(LENS):
        raise Refused(f"{r['id']}: lens is {', '.join(LENS)}")
    when, where = Q.day(r["when"]).isoformat() + (r["when"].strip()[10:16].replace("T", " ") if len(r["when"].strip()) > 10 else ""), places(r.get("where"))
    level, why = list(DEPTH).index(KINDS[kind][1]), [kind]
    parts = [part(p) for p in split(r.get("parts"))]
    n, d = r.get("count") or "1", r.get("period_days") or ""
    for good, text in ((r.get("severity", "").lower() == "critical", "it is critical"), ("safety" in lens or any("safety" in p for p in parts), "it touches safety"), (len(lens) > 1, "it touches more than one of security, safety and quality"), (int(n) > 2, f"it happened {n} times")):
        if good and level < (1 if "times" in text else 2):
            level, why = level + 1, why + [text]
    x = {"id": r["id"], "kind": kind, "what": r["what"], "when": when, "where": where, "parts": parts, "severity": r.get("severity", "").lower() or "high", "lens": lens, "depth": list(DEPTH)[level], "why_deep": "; ".join(why), "count": int(n), "period": int(d) if d else None, "worked_on": split(r.get("worked_on")), "items": split(r.get("items")),
         "source": source, "opened": today().isoformat(), "round": 1, "rounds": [], "state": "open", "analysts": [], "contain": [], "timeline": [], "barriers": [], "answers": {}, "gate": None, "causes": {}, "challenge": None, "actions": {}, "approved": None, "elsewhere": [], "effect": None, "outside": None}
    x["like"] = [i for i, o in v.all("case").items() if o["kind"] == kind and set(o["parts"]) & set(parts) or set(split(r.get("items"))) & set(o["items"])]
    save(v, x, who, by, "case opened")
    return x


def collect(v, a, by):
    """Cases that the other skills found. Nothing is opened twice."""
    out, have = [], v.all("case")

    def add(id_, kind, what, **k):
        if id_ not in have and not v.get("case", id_):
            out.append(open_case(v, {"id": id_, "kind": kind, "what": what, "when": k.pop("when", None) or today().isoformat(), **{x: y for x, y in k.items() if y}}, a.by, by, k.get("source", "")))

    def read(path, tool):
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        if d.get("tool") != tool:
            raise Refused(f"{path} is not a report of {tool}")
        return d
    if a.quality:
        d = read(a.quality, "quality-control")
        lots = {x["id"]: x for x in d["lots"]}
        for i, e in d["events"].items():
            sec = any(lots[x]["because"] == "security event" for x in e["lots"] if x in lots)
            add(f"CA-{i}", "security-incident" if sec else "failure", e["what"], when=e["on"], parts=";".join(sorted({p for x in e["lots"] if x in lots for p in lots[x]["parts"]})), source="quality control")
        for i, t in d["maintenance"].items():
            if t["state"] in ("failed", "overdue") and t["class"] != "minor":
                add(f"CA-{i}", "maintenance", f"{t['task']} ({t['subject']}): {t['state']}, {t['outlook']}", parts=";".join(t["parts"]), where=t["where"], source="quality control")
        seen = {}
        for x in d["results"]:
            if x["result"] == "fail":
                seen.setdefault((lots[x["lot"]]["kind"], x["check"]), set()).add(x["lot"])
        for (k, c), n in seen.items():
            if len(n) > 2:
                add(f"CA-QC-{k}-{c}", "defect-trend", f"Check {c} failed in {len(n)} lots: {', '.join(sorted(n)[:6])}", count=str(len(n)), source="quality control")
        for k, n in d["numbers"].items():
            say = [s for s in n["signals"] if "too few" not in s and "no signal" not in s and "below" not in s]
            if say:
                add(f"CA-QC-{k}-PROCESS", "defect-trend", f"The process for {k} moved: {say[0]}", source="quality control")
        for i, q in d["debts"].items():
            if not q["paid"] and day(q["until"]) < today():
                add(f"CA-{i}", "overdue", f"Not done by {q['until']}: {q['what']}", source="quality control")
    if a.validation:
        d = read(a.validation, "validation")
        by_id = {c["id"]: c for c in d["claims"]}
        done_for = {e for x in d["actions"].values() for e in x["event"]}
        kind = {"incident": "failure", "near-miss": "safety-near-miss", "attack": "security-incident", "failed-test": "failed-test", "rollback": "failure", "emergency-change": "change-violation"}
        for i, e in d["events"].items():
            if e["kind"] in kind and i not in done_for:
                add(f"CA-{i}", kind[e["kind"]], e["what"], when=e["when"].replace("T", " "), parts=";".join(e["parts"]), source="validation")
        for c in d["claims"]:
            if c["state"] == "failed" and c["kind"] == "unapproved":
                add(f"CA-{c['id']}", "change-violation", c["claim"], severity=c["priority"], source="validation")
            elif c["state"] == "failed" and c["kind"] in ("need", "scenario", "part", "interface", "handover", "acceptance", "safety"):
                add(f"CA-{c['id']}", "safety-gap" if c["kind"] == "safety" else "failed-test", c["claim"], parts=";".join(c["parts"]), source="validation")
        for x in v.all("case").values():       # what validation says about our own actions
            ours = [by_id.get(x["id"] + end) for end in ("", "-ELSEWHERE", "-SIDE")]
            if all(ours):
                states = [c["state"] for c in ours]
                x["outside"] = {"on": d["generated"][:10], "states": states}
                save(v, x, a.by, by, "result of validation")
                if "failed" in states and x["state"] in ("open", "closed"):
                    back(v, Case(x), today().isoformat(), f"validation says that it did not hold: {', '.join(c['id'] for c in ours if c['state'] == 'failed')}", a.by, by)
                    out.append(v.get("case", x["id"]))
    if a.verification:
        d, seen = read(a.verification, "independent-verification"), {}
        for c in d["claims"]:
            if c["state"] == "failed":
                seen.setdefault(c["kind"], []).append(c["id"])
        for k, ids in seen.items():
            add(f"CA-VER-{k}-{digest(sorted(ids))[:6]}", "failed-test" if len(ids) < 3 else "defect-trend", f"Verification failed for {len(ids)} of kind {k}: {', '.join(ids[:8])}", count=str(len(ids)), source="verification")
    if a.poam:
        t, rules = Tracker(a.poam), {}
        for it in t.items():
            home = next((c for p, c in V.SKILL_OF if (it["rule"] or "").startswith(p)), "")
            base = {"items": label(it["id"]), "parts": home, "lens": ";".join(k for k in LENS if it[k] == "yes"), "severity": it["severity"], "source": "POA&M"}
            if it["reopened"]:
                add(f"CA-{label(it['id'])}-BACK", "action-failed", f"{it['title']} came back {it['reopened']} times after it was closed", count=str(it["reopened"] + 1), **base)
            if it["due"] and day(it["due"]) < today() and it["status"] not in ("closed", "risk_accepted", "deferred"):
                add(f"CA-{label(it['id'])}-LATE", "overdue", f"{it['title']} is open since {it['found_on'][:10]}, and was due on {it['due']}", **base)
            if it["rule"]:
                rules.setdefault(it["rule"], []).append((label(it["id"]), home))
        for rule, x in rules.items():
            if len(x) > 2:
                add(f"CA-{rule}", "defect-trend", f"The same weakness {rule} was found {len(x)} times", items=";".join(i for i, _ in x), parts=x[0][1], count=str(len(x)), lens="security", source="POA&M")
    return out


# ---------- the work on a case
def working(v, a, by):
    x = case(v, a.case)
    if x["state"] != "open":
        raise Refused(f"{a.case} is {x['state']}; use again when it came back")
    if by == "agent":
        stated(by, a.model, a.session)
    return x


def analyst(x, a, by):
    me = {"who": a.by, "by": by, "model": a.model, "session": a.session}
    if me not in x["analysts"]:
        x["analysts"].append(me)
    x["challenge"] = x["approved"] = None      # a changed analysis has to be challenged and approved again


def proof(path, need=True):
    if not path and not need:
        return None
    if not path or not os.path.isfile(path):
        raise Refused("an evidence file is needed")
    return {"file": os.path.basename(path), "path": os.path.abspath(path), "sha256": sha(path)}


def contain(v, a, by):
    x = working(v, a, by)
    for r in table(a.file, "contain", "id", "what", "owner", "until", "shown_by"):
        if day(r["until"]) < today():
            raise Refused(f"{r['id']}: until has passed")
        side = {k: r.get(k, "").lower() or "unknown" for k in LENS}
        if set(side.values()) - set(EFFECT):
            raise Refused(f"{r['id']}: security, safety and quality are {', '.join(EFFECT)}")
        x["contain"] = [c for c in x["contain"] if c["id"] != r["id"]] + [dict({k: r[k] for k in ("id", "what", "owner", "until", "shown_by")}, **side)]
    save(v, x, a.by, by, "contained")
    return x


def timeline(v, a, by):
    x = working(v, a, by)
    rows = table(a.file, "timeline", "when", "what", "source")
    for r in rows:
        day(r["when"])
        if r.get("type") and r["type"] not in ("normal", "different", "warning", "event", "response"):
            raise Refused(f"{r['when']}: type is normal, different, warning, event or response")
    x["timeline"] = sorted(({"when": r["when"], "what": r["what"], "source": r["source"], "type": r.get("type") or "normal"} for r in rows), key=lambda r: r["when"])
    analyst(x, a, by)
    save(v, x, a.by, by, "timeline recorded")
    return x


def barriers(v, a, by):
    x = working(v, a, by)
    rows = table(a.file, "barriers", "barrier", "lens", "did", "why")
    for r in rows:
        if r["did"] not in BARRIER or r["lens"] not in LENS:
            raise Refused(f"{r['barrier']}: did is {', '.join(BARRIER)}; lens is {', '.join(LENS)}")
    x["barriers"] = [{k: r[k] for k in ("barrier", "lens", "did", "why")} for r in rows]
    analyst(x, a, by)
    save(v, x, a.by, by, "barriers recorded")
    return x


def ask(v, a, by):
    x = working(v, a, by)
    if a.question not in QUESTIONS and a.question not in LENS:
        raise Refused(f"the questions are {', '.join([*QUESTIONS, *LENS])}")
    if words(a.observed) < 4:
        raise Refused("say in --observed what you looked at, and what it showed")
    x["answers"][a.question] = {"answer": a.answer, "observed": a.observed, "evidence": proof(a.evidence, a.answer != "unknown"), "by": a.by}
    if a.question in LENS and a.answer == "yes" and a.question not in x["lens"]:
        x["lens"].append(a.question)
        if a.question == "safety" and x["depth"] != "full":
            x["depth"], x["why_deep"] = "full", x["why_deep"] + "; it touches safety"
    analyst(x, a, by)
    save(v, x, a.by, by, f"asked: {a.question}")
    return x


def causes(v, a, by):
    """A cause leads to an effect: another cause, or TOP. Where several lead to one effect, `gate` says whether all were needed or any was enough."""
    x, old = working(v, a, by), {}
    old, x["causes"], x["gate"] = x["causes"], {}, None
    for r in table(a.file, "causes", "id", "effect", "cause", "path", "category"):
        i = r["id"]
        if i.upper() == "TOP":
            raise Refused("TOP is the problem itself")
        if r["path"] not in PATHS or r["category"] not in CATEGORIES:
            raise Refused(f"{i}: path is {', '.join(PATHS)}; category is {', '.join(CATEGORIES)}")
        if r.get("gate") and r["gate"] not in ("all", "any"):
            raise Refused(f"{i}: gate is all (every one of its causes was needed) or any (one is enough)")
        lost = set(split(r.get("answers"))) - set(QUESTIONS)
        if lost:
            raise Refused(f"{i}: unknown question {', '.join(lost)}")
        n = {"effect": r["effect"], "cause": r["cause"], "path": r["path"], "category": r["category"], "gate": r.get("gate") or None, "answers": split(r.get("answers")), "state": "possible", "test": None}
        if i in old and all(old[i][k] == n[k] for k in ("effect", "cause")):
            n.update(state=old[i]["state"], test=old[i]["test"])
        x["causes"][i] = n
    c = x["causes"]
    x["gate"] = a.gate or None
    for i, n in c.items():
        if n["effect"] != "TOP" and n["effect"] not in c:
            raise Refused(f"{i} leads to {n['effect']}, which is not in the list")
        seen, k = {i}, n["effect"]
        while k != "TOP":
            if k in seen:
                raise Refused(f"{i} is a circle: {' -> '.join(seen)}")
            seen.add(k)
            k = c[k]["effect"]
    for i in ["TOP", *c]:
        if len(under(x, i)) > 1 and not (x["gate"] if i == "TOP" else c[i]["gate"]):
            raise Refused(f"{len(under(x, i))} causes lead to {i}: say whether all were needed or any was enough" + (", with --gate" if i == "TOP" else ", in the column gate"))
    analyst(x, a, by)
    save(v, x, a.by, by, "causes recorded")
    return x


def under(x, i, live=False):
    return [k for k, n in x["causes"].items() if n["effect"] == i and not (live and n["state"] == "ruled-out")]


def roots(x):
    return [i for i, n in x["causes"].items() if n["state"] == "confirmed" and not under(x, i, True)]


def check_cause(v, a, by):
    x = working(v, a, by)
    n = x["causes"].get(a.cause)
    if not n:
        raise Refused(f"{a.case} has no cause {a.cause}")
    if words(a.how) < 4 or words(a.observed) < 4:
        raise Refused("say in --how how it was tested, and in --observed what was seen. An opinion is not a test")
    n.update(state=a.result, test={"how": a.how, "observed": a.observed, "evidence": proof(a.evidence), "by": a.by, "on": today().isoformat()})
    analyst(x, a, by)
    save(v, x, a.by, by, f"cause {a.cause} {a.result}")
    return x


def cut_sets(x):
    """The smallest combinations of root causes that are enough for the problem, as in a fault tree."""
    def sets(i, gate):
        kids = under(x, i, True)
        if not kids:
            return [frozenset([i])]
        each = [sets(k, x["causes"][k]["gate"]) for k in kids]
        out = [frozenset().union(*c) for c in itertools.islice(itertools.product(*each), 20000)] if gate == "all" else [s for e in each for s in e]
        return [s for s in set(out) if not any(o < s for o in out)]
    if not under(x, "TOP", True):
        return []
    return sorted(sets("TOP", x["gate"]), key=lambda s: (len(s), sorted(s)))


def analysis_open(x):
    """What is missing before the causes can be believed."""
    out, c, deep = [], x["causes"], x["depth"]
    left = [q for q in QUESTIONS if q not in x["answers"]] if deep != "correct" else [q for q in ("repeat", "detect") if q not in x["answers"]]
    if left:
        first = [q for q in KINDS[x["kind"]][3] if q in left]
        out.append(f"{len(left)} questions are not answered: {', '.join(first + [q for q in left if q not in first])}")
    left = [q for q in LENS if q not in x["answers"]]
    if left:
        out.append(f"not looked at for {', '.join(left)}")
    if deep == "correct":
        return out
    if deep == "full" and len(x["timeline"]) < 3:
        out.append("no timeline yet")
    if deep == "full" and not any(r["type"] == "different" for r in x["timeline"]):
        out.append("the timeline does not show what was different this time")
    if deep == "full":
        lack = [k for k in x["lens"] if not any(b["lens"] == k for b in x["barriers"])]
        out += [f"no barrier was looked at for {', '.join(lack)}"] if lack else []
    if not c:
        return out + ["no cause yet"]
    out += [f"{i} is not tested: {n['cause'][:80]}" for i, n in c.items() if n["state"] == "possible"]
    r = roots(x)
    for i in r:
        t = c[i]["cause"]
        if BLAME.search(t):
            out.append(f"{i} blames a person: {t[:80]}. Ask what made it likely, and why nothing caught it")
        elif THIN.match(t) or words(t) < 5:
            out.append(f"{i} is too thin to act on: {t[:80]}. Say what exactly was missing or wrong")
    # Every effect with a confirmed cause below it has to be confirmed itself
    out += [f"{n['effect']} was ruled out, but {i} leads to it" for i, n in c.items() if n["state"] == "confirmed" and n["effect"] in c and c[n["effect"]]["state"] == "ruled-out"]
    out += [f"no root cause for {t}" for p, t in PATHS.items() if not any(c[i]["path"] == p for i in r)]
    named = {q for n in c.values() if n["state"] == "confirmed" for q in n["answers"]}
    out += [f"the answer to {q} is yes, but no confirmed cause names it" for q, y in x["answers"].items() if q in QUESTIONS and y["answer"] == "yes" and q not in named]
    return out


def challenge(v, a, by):
    x = working(v, a, by)
    if by == "agent" and Q.role(v, "challenger") != "ai":
        raise Refused("no person gave the challenger role to an AI")
    if any(same(a.by, y["who"]) or a.session and y["session"] == a.session for y in x["analysts"]) or any(same(a.by, w) for w in x["worked_on"]):
        raise Refused(f"{a.by} worked on {a.case} and cannot challenge it")
    left = analysis_open(x)
    if left and a.result == "stands":
        raise Refused("the analysis is not finished:\n  " + "\n  ".join(left))
    if words(a.reason) < 10:
        raise Refused("say in --reason how you tried to prove it wrong: another explanation, a fact that does not fit, or a time when the cause was there and nothing happened")
    x["challenge"] = {"result": a.result, "reason": a.reason, "by": a.by, "kind": by, "model": a.model, "session": a.session, "on": today().isoformat()}
    save(v, x, a.by, by, f"challenged: {a.result}")
    return x


# ---------- actions
def wait_days(x):
    """How long nothing may happen before `effect` can say that it worked: chance alone would do that in 5% of cases."""
    return math.ceil(x["period"] * (.05 ** (-1 / x["count"]) - 1)) if x["count"] > 1 and x["period"] else None


def actions(v, a, by):
    x, new = working(v, a, by), {}
    for r in table(a.file, "actions", "id", "action", "type", "owner", "due"):
        i = r["id"]
        if r["type"] not in STRENGTH:
            raise Refused(f"{i}: type is {', '.join(STRENGTH)}")
        lost = [c for c in split(r.get("causes")) if c not in x["causes"]]
        if lost or not split(r.get("causes")) and x["depth"] != "correct":
            raise Refused(f"{i}: " + (f"no cause {', '.join(lost)}" if lost else "say in causes which root cause it removes"))
        side = {k: r.get(k, "").lower() for k in LENS}
        if set(side.values()) - set(EFFECT):
            raise Refused(f"{i}: say for security, safety and quality whether the action makes it {', '.join(EFFECT)}")
        if "worse" in side.values() and words(r.get("because")) < 5:
            raise Refused(f"{i} makes {', '.join(k for k, y in side.items() if y == 'worse')} worse; say in because how that is made up for, or choose another action")
        if r["type"] == "maintenance" and not (r.get("test") and (r.get("every_days") or r.get("low") or r.get("high"))):
            raise Refused(f"{i}: a maintenance task needs test, and every_days or a limit in low or high")
        if r["type"] == "check" and not r.get("limit"):
            raise Refused(f"{i}: a check needs a limit that can be measured")
        old = x["actions"].get(i, {})
        new[i] = {"action": r["action"], "type": r["type"], "causes": split(r.get("causes")), "owner": r["owner"], "due": day(r["due"]).isoformat(), "side": side, "because": r.get("because", ""), "extra": {k: r[k] for k in ("about", "subject", "phase", "test", "every_days", "low", "high", "lead_days", "limit", "how", "checklist") if r.get(k)}, "done": old.get("done") if old.get("action") == r["action"] else None}
    x["actions"], x["approved"] = new, None
    save(v, x, a.by, by, "actions proposed")
    return x


def plan_open(x):
    """What is missing before a person can approve the actions."""
    out = analysis_open(x)
    if not x["contain"] and x["severity"] in ("critical", "high") and x["depth"] != "correct":
        out.append("nothing protects until the actions work; contain it first, or record why nothing is needed")
    if x["depth"] == "full" and (x["challenge"] or {}).get("result") != "stands":
        out.append("nobody else challenged the analysis yet" if not x["challenge"] else f"the challenge by {x['challenge']['by']} says that it falls: {x['challenge']['reason'][:120]}")
    if not x["actions"]:
        return out + ["no action yet"]
    if x["depth"] == "correct":
        return out
    hit = {c for y in x["actions"].values() for c in y["causes"]}
    for s in cut_sets(x):
        if not s & hit:
            out.append(f"{' and '.join(sorted(s))} {'is' if len(s) == 1 else 'together are'} still enough for the problem, and no action breaks that")
    c = x["causes"]
    out += [f"no action against {PATHS[p]}" for p in PATHS if any(c[i]["path"] == p for i in roots(x)) and not any(c[i]["path"] == p for i in hit if i in c)]
    out += [f"{i}: it is not known what it does to {', '.join(k for k, s in y['side'].items() if s == 'unknown')}" for i, y in x["actions"].items() if "unknown" in y["side"].values()]
    return out


def approve(v, a):
    x = working(v, a, "person")
    left = plan_open(x)
    if left:
        raise Refused("not ready:\n  " + "\n  ".join(left))
    if any(same(a.by, y["who"]) for y in x["analysts"]) and x["depth"] == "full":
        raise Refused(f"{a.by} did the analysis; somebody else approves the actions of a full case")
    if ("safety" in x["lens"] or any(y["side"]["safety"] == "worse" for y in x["actions"].values())) and a.role != "functional-safety":
        raise Refused("this touches safety; a person with --role functional-safety approves it")
    if x["depth"] != "correct" and min(STRENGTH[y["type"]] for y in x["actions"].values()) > 3 and words(a.weak_because) < 6:
        raise Refused("every action depends on people or finds the problem only afterward. Remove, replace or block the cause, or say in --weak-because why that is not possible")
    x["approved"] = {"by": a.by, "role": a.role, "on": today().isoformat(), "weak_because": a.weak_because}
    save(v, x, a.by, "person", "actions approved")
    return x


def done(v, a, by):
    x = working(v, a, by)
    y = x["actions"].get(a.action)
    if not y:
        raise Refused(f"{a.case} has no action {a.action}")
    if not x["approved"]:
        raise Refused("no person approved the actions yet")
    if words(a.observed) < 4:
        raise Refused("say in --observed what is in place now, and where it was seen")
    on = day(a.on) if a.on else today()
    if on > today():
        raise Refused("the date is in the future")
    y["done"] = {"on": on.isoformat(), "by": a.by, "observed": a.observed, "evidence": proof(a.evidence)}
    save(v, x, a.by, by, f"action {a.action} done")
    return x


def elsewhere(v, a, by):
    x = working(v, a, by)
    rows = table(a.file, "elsewhere", "place", "same_cause", "looked_by")
    for r in rows:
        if r["same_cause"] not in ("yes", "no", "not looked"):
            raise Refused(f"{r['place']}: same_cause is yes, no or not looked")
        if r["same_cause"] != "not looked" and words(r.get("observed")) < 2:
            raise Refused(f"{r['place']}: say in observed what was seen there")
        if r["same_cause"] == "yes" and not r.get("dealt_with"):
            raise Refused(f"{r['place']}: the cause is there too; say in dealt_with what was done, or open a case for it")
    x["elsewhere"] = [{k: r.get(k, "") for k in ("place", "same_cause", "observed", "looked_by", "dealt_with")} for r in rows]
    save(v, x, a.by, by, "looked elsewhere")
    return x


def rate(text):
    m = re.fullmatch(r"\s*(\d+)\s*/\s*(\d+)\s*", text)
    if not m or int(m[2]) < 1:
        raise Refused(f"{text!r} is not COUNT/DAYS, such as 6/180")
    return int(m[1]), int(m[2])


def judged(before, after):
    """Could the drop be chance? Exact test for two counts: the chance of so few afterward if nothing had changed."""
    (b, db), (a, da) = before, after
    n, share = a + b, da / (da + db)
    p = sum(math.comb(n, k) * share ** k * (1 - share) ** (n - k) for k in range(a + 1))
    return p, "came back as often as before" if b and a / da >= b / db else "worked" if p <= .05 and a == 0 else "less often, but not gone" if p <= .05 else "too early to tell"


def last_done(x):
    return max((y["done"]["on"] for y in x["actions"].values() if y["done"]), default=None)


def effect(v, a, by):
    x = working(v, a, by)
    if any(not y["done"] for y in x["actions"].values()) or not x["actions"]:
        raise Refused("not every action is done yet")
    if any(same(a.by, y["owner"]) or same(a.by, y["done"]["by"]) for y in x["actions"].values()):
        raise Refused(f"{a.by} carried out an action and cannot judge its effect")
    before, after = rate(a.before), rate(a.after)
    span = (today() - day(last_done(x))).days
    if after[1] > span:
        raise Refused(f"the actions are in place for {span} days, so {after[1]} days afterward are not possible")
    p, say = judged(before, after)
    x["effect"] = {"before": a.before, "after": a.after, "chance": round(p, 4), "says": say, "by": a.by, "on": today().isoformat(), "evidence": proof(a.evidence)}
    save(v, x, a.by, by, f"effect: {say}")
    if say == "came back as often as before":
        back(v, x, today().isoformat(), f"{a.after} after the actions, {a.before} before", a.by, by)
    return x


def back(v, x, when, what, who, by):
    """It came back, so the cause was not the cause, or the action did not hold."""
    if x["state"] == "closed" or x["actions"]:
        x["rounds"].append({"round": x["round"], "ended": day(when).isoformat(), "what": what, "roots": [x["causes"][i]["cause"] for i in roots(x)], "actions": [y["action"] for y in x["actions"].values()]})
        x["round"] += 1
    x.update(state="open", depth="full", why_deep="it came back", challenge=None, approved=None, effect=None, outside=None, elsewhere=[], actions={}, count=x["count"] + 1)
    for n in x["causes"].values():
        n.update(state="possible", test=None)
    x["answers"].pop("repeat", None)
    save(v, x, who, by, "it came back")


def close_open(x):
    out = [] if x["approved"] else ["no person approved the actions"] + plan_open(x)
    out += [f"{i} is not done: {y['action'][:80]} (owner {y['owner']}, due {y['due']})" for i, y in x["actions"].items() if not y["done"]]
    if x["depth"] == "correct":
        return out
    if not x["elsewhere"]:
        out.append("nobody looked for the same cause elsewhere: " + (", ".join(similar(x)) or "other places, products, shifts, suppliers"))
    out += [f"not looked at yet: {r['place']}" for r in x["elsewhere"] if r["same_cause"] == "not looked"]
    if not out:
        ok = x["outside"] and set(x["outside"]["states"]) == {"validated"}
        if not ok and (x["effect"] or {}).get("says") != "worked":
            need = wait_days(x) or WAIT
            out.append(f"the effect is not shown yet. Look on or after {day(last_done(x)) + dt.timedelta(days=need)} ({need} days" + (", from how often it happened)" if wait_days(x) else ", because one event does not show how often it happens)"))
    return out


def similar(x):
    """What else is built on the same parts, and could have the same cause."""
    return [STACK[p]["name"].split(" (")[0] for p in x["parts"]] + [STACK[c]["name"].split(" (")[0] for c, y in STACK.items() if set(y["depends_on"]) & set(x["parts"])][:12]


def close(v, a, by):
    x = working(v, a, by)
    if by == "agent" and (Q.role(v, "closer") != "ai" or x["depth"] == "full" or "safety" in x["lens"]):
        raise Refused("a person closes this" + (", because no person gave the closer role to an AI" if Q.role(v, "closer") != "ai" else ", because it is a full case or touches safety"))
    if any(same(a.by, y["owner"]) for y in x["actions"].values()) or by == "agent" and any(same(a.by, y["who"]) or y["session"] == a.session for y in x["analysts"]):
        raise Refused(f"{a.by} worked on it and cannot close it")
    left = close_open(x)
    if left:
        raise Refused(f"{a.case} stays open:\n  " + "\n  ".join(left))
    x.update(state="closed", closed={"by": a.by, "kind": by, "on": today().isoformat(), "reason": a.reason})
    save(v, x, a.by, by, "closed")
    return x


# ---------- all cases together
def patterns(v):
    """What keeps coming up, over all cases."""
    out, all_ = {"questions": {}, "categories": {}, "lens": {}, "kinds": {}}, v.all("case")
    for x in all_.values():
        for q, y in x["answers"].items():
            if q in QUESTIONS and y["answer"] == "yes":
                out["questions"].setdefault(q, []).append(x["id"])
        for i in roots(x):
            out["categories"].setdefault(x["causes"][i]["category"], set()).add(x["id"])
        for k in x["lens"]:
            out["lens"].setdefault(k, []).append(x["id"])
        out["kinds"].setdefault(x["kind"], []).append(x["id"])
    return {k: dict(sorted(((a, sorted(b)) for a, b in d.items()), key=lambda y: -len(y[1]))) for k, d in out.items()}


def tree(x):
    """The causes as a Mermaid diagram."""
    q = lambda t: re.sub(r'["<>`]', "'", t)[:90]
    mark = {"confirmed": ":::yes", "ruled-out": ":::no", "possible": ""}
    r = set(roots(x))
    out = ["flowchart BT", f'  TOP["{q(x["what"])}"]:::top']
    for i, n in x["causes"].items():
        out.append(f'  {re.sub(r"[^A-Za-z0-9_]", "_", i)}["{i}: {q(n["cause"])}"]{":::root" if i in r else mark[n["state"]]}')
    for i, n in x["causes"].items():
        gate = x["gate"] if n["effect"] == "TOP" else x["causes"][n["effect"]]["gate"]
        say = f"|{'all needed' if gate == 'all' else 'one is enough'}|" if gate and len(under(x, n["effect"])) > 1 else ""
        c = lambda t: re.sub(r"[^A-Za-z0-9_]", "_", t)
        out.append(f"  {c(i)} {'-.->' if n['state'] == 'ruled-out' else '-->'}{say} {c(n['effect'])}")
    return "\n".join(out + ["  classDef top fill:#14365d,color:#fff", "  classDef root fill:#b3541e,color:#fff", "  classDef yes fill:#e8eef6,stroke:#14365d", "  classDef no fill:#f4f4f4,color:#888,stroke-dasharray:4"])


@attribution.traced
def report(v, out):
    exposure.keep_private(out)
    cell = lambda t: str(t if t is not None else "").replace("|", "\\|").replace("\n", " ")
    bad, all_ = v.problems(), v.all("case")
    left = {i: (close_open(x) if x["state"] == "open" else []) for i, x in all_.items()}
    late = [(i, k, y) for i, x in all_.items() for k, y in x["actions"].items() if not y["done"] and day(y["due"]) < today()]
    n_open = sum(x["state"] == "open" for x in all_.values())
    page = [f"# Corrective action report: {v.setting('project')}", "", f"{now()}. **{n_open} of {len(all_)} cases are open. {len(late)} actions are overdue. {sum(len(x['rounds']) for x in all_.values())} times something came back.**", "",
            "| Case | Kind | What | When | Security, safety, quality | Depth | State |", "|---|---|---|---|---|---|---|"]
    page += [f"| {i} | {x['kind']} | {cell(x['what'])} | {x['when']} | {', '.join(x['lens'])} | {x['depth']}: {cell(x['why_deep'])} | {x['state']}{', round ' + str(x['round']) if x['round'] > 1 else ''} |" for i, x in all_.items()]
    p = patterns(v)
    if len(all_) > 1:
        page += ["", "## What the cases have in common", "", "| Behind it | Cases |", "|---|---|"] + [f"| {QUESTIONS[q]} | {len(c)}: {', '.join(c[:8])} |" for q, c in p["questions"].items()]
        page += ["", "Root causes by area: " + (", ".join(f"{k} {len(c)}" for k, c in p["categories"].items()) or "none confirmed yet") + "."]
    for i, x in all_.items():
        c, r = x["causes"], roots(x)
        page += ["", f"## {i}: {x['what']}", ""]
        page += [f"- **Looked at for:** " + "; ".join(f"{k}: {x['answers'][k]['answer']}, {cell(x['answers'][k]['observed'])}" if k in x["answers"] else f"{k}: not yet" for k in LENS)]
        page += [f"- **Similar cases:** {', '.join(x['like'])}"] if x["like"] else []
        page += [f"- **Protects now:** " + "; ".join(f"{y['what']} ({y['owner']}, until {y['until']})" for y in x["contain"])] if x["contain"] else []
        page += [f"- **Came back** on {y['ended']}: {cell(y['what'])}. Causes assumed then: {cell('; '.join(y['roots']) or 'none')}" for y in x["rounds"]]
        if x["timeline"]:
            page += ["", "| When | What | Type | Source |", "|---|---|---|---|"] + [f"| {t['when']} | {cell(t['what'])} | {t['type']} | {cell(t['source'])} |" for t in x["timeline"]]
        if x["barriers"]:
            page += ["", "| Barrier | For | Did | Why |", "|---|---|---|---|"] + [f"| {cell(b['barrier'])} | {b['lens']} | {b['did']} | {cell(b['why'])} |" for b in x["barriers"]]
        if x["answers"]:
            page += ["", "| Question | Answer | What was seen |", "|---|---|---|"] + [f"| {q_} | {x['answers'][q]['answer'] if q in x['answers'] else '**open**'} | {cell(x['answers'][q]['observed']) if q in x['answers'] else ''} |" for q, q_ in QUESTIONS.items() if q in x["answers"] or x["depth"] != "correct"]
        if c:
            page += ["", "```mermaid", tree(x), "```", ""] + [f"- **Root cause {k}** ({PATHS[c[k]['path']]}, {c[k]['category']}): {cell(c[k]['cause'])}. Tested: {cell(c[k]['test']['how'])}. Seen: {cell(c[k]['test']['observed'])}" for k in r]
            one = [s for s in cut_sets(x) if len(s) == 1]
            page += [f"- One of these alone was enough: {', '.join(sorted(k for s in one for k in s))}"] if one else []
        if x["challenge"]:
            page += [f"- **Challenged** by {x['challenge']['by']}: {x['challenge']['result']}. {cell(x['challenge']['reason'])}"]
        if x["actions"]:
            page += ["", "| Action | Type | Against | Security, safety, quality | Owner | Due | Done |", "|---|---|---|---|---|---|---|"] + [f"| {k}: {cell(y['action'])} | {y['type']} | {', '.join(y['causes'])} | {', '.join(y['side'][q] for q in LENS)} | {cell(y['owner'])} | {y['due']} | {y['done']['on'] + ', ' + y['done']['by'] if y['done'] else '**overdue**' if day(y['due']) < today() else 'open'} |" for k, y in x["actions"].items()]
            page += ["", f"Approved by {x['approved']['by']} on {x['approved']['on']}" + (f". No stronger action, because {cell(x['approved']['weak_because'])}" if x["approved"]["weak_because"] else "") + "." if x["approved"] else "**Not approved yet.**"]
        if x["elsewhere"]:
            page += ["", "| Other place | Same cause | Seen | Dealt with |", "|---|---|---|---|"] + [f"| {cell(e['place'])} | {e['same_cause']} | {cell(e['observed'])} | {cell(e['dealt_with'])} |" for e in x["elsewhere"]]
        if x["effect"]:
            page += ["", f"**Effect:** {x['effect']['before']} days before, {x['effect']['after']} days after: {x['effect']['says']} (chance of this without a change: {x['effect']['chance']:.1%})."]
        page += ["", "**Still open:**", ""] + [f"- {t}" for t in left[i]] if left[i] else []
        if x["state"] == "closed":
            page += ["", f"**Closed** by {x['closed']['by']} on {x['closed']['on']}."]
    page += ["", "## Limits of this report", "", "- A confirmed cause was tested as stated. Other causes can exist that nobody thought of.", "- The calculation of the effect assumes that the problem comes at random, at a steady rate, and is counted in the same way before and after.",
             "- It describes conditions and decisions, not guilt. It is not a legal finding, and not a report to an authority.", f"- History: {'complete, nothing was changed' if not bad else 'PROBLEM: ' + '; '.join(bad)}"]
    with open(os.path.join(out, "corrective-action-report.md"), "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\n{3,}", "\n\n", "\n".join(page) + "\n"))
    with open(os.path.join(out, "corrective-action-report.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "corrective-action", "project": v.setting("project"), "generated": now(), "history_problems": bad, "patterns": p, "cases": [dict(x, roots=roots(x), cut_sets=[sorted(s) for s in cut_sets(x)] if x["causes"] else [], still_open=left[i]) for i, x in all_.items()]}, fh, indent=2, ensure_ascii=False)
    return not n_open and not bad and bool(all_), n_open, len(late)


# ---------- what comes next
def after(v):
    out, all_ = [], v.all("case")
    for i, x in all_.items():
        if x["state"] != "open":
            continue
        if x["approved"]:
            for k, y in x["actions"].items():
                if y["done"]:
                    continue
                if y["type"] in ("maintenance", "check"):
                    out.append((f"{i} {k}", "quality-control:change", "Goes on the maintenance plan or a checklist, so it is done from now on. Use pass-on"))
                else:
                    out.append((f"{i} {k}", "remediation:pull-request" if any(p.startswith(("defect", "logic", "protocol")) for p in x["parts"]) else None, f"Approved: {y['action']}. {y['owner']}, until {y['due']}"))
            if x["actions"] and all(y["done"] for y in x["actions"].values()):
                out += [(i, "verification:independent", "The actions are in place; verify them independently"), (i, "validation:intended-use", "Show on the planned dates that the problem stays away, elsewhere too, and that nothing got worse")]
        else:
            out += [(i, p, "Its own skill can test a cause in this part, and look for the same defect elsewhere") for p in x["parts"]]
        if "security" in x["lens"] and x["depth"] == "full":
            out += [(i, "requirement-testing:iec-62443", "Which security requirement would have stopped it, and is it met everywhere?"), (i, "reference:cwe-cpe-cci", "Name the weakness, the affected products and the controls")]
        if "safety" in x["lens"]:
            out.append((i, "logic-testing:safety-logic", "Test the safety function behind it, and the ones like it"))
    p = patterns(v)
    out += [(", ".join(c[:6]), "quality-assurance:process", f"{QUESTIONS[q]} Yes in {len(c)} cases. Change the process, not only the cases") for q, c in p["questions"].items() if len(c) > 2]
    out += [(", ".join(c[:6]), "quality-assurance:process", f"{len(c)} cases have a root cause in {k}. Look at that area as a whole") for k, c in p["categories"].items() if len(c) > 2]
    return out


def next_steps(v, folder):
    with open(os.path.join(V.ROOT, "catalog.json"), encoding="utf-8") as fh:
        have = {c: s["name"] for s in json.load(fh)["skills"] for c in s["capabilities"]}
    lines, all_ = [], v.all("case")
    for ids, cap, why in after(v):
        lines.append(f"{ids}  ->  {cap or 'a person'}" + (f" ({have[cap]})" if cap in have else " (no skill yet, a person takes it)" if cap else "") + f": {why}")
        x = all_.get(ids.split(" ")[0].rstrip(","))
        if folder and cap and x and "," not in ids:
            exposure.keep_private(folder)
            path = os.path.join(folder, ".evidence.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"tool": "corrective-action", "finding": finding(v, x)}, fh)
            sys.stdout, keep = io.StringIO(), sys.stdout
            try:
                chain.handoff(argparse.Namespace(evidence=path, needs=cap, reason=why, out=folder, no_wait=True))
            finally:
                sys.stdout = keep
                os.remove(path)
    return lines


def finding(v, x):
    return {"fingerprint": digest([v.setting("project"), "case", x["id"]])[:16], "rule": f"CA-{x['kind'].upper()}", "title": f"{x['id']}: {x['what']}"[:300], "file": "corrective action", "line": 0}


@attribution.traced
def pass_on(v, out):
    """Lists that validation and quality control read."""
    exposure.keep_private(out)
    all_, n = v.all("case"), {}

    def write(name, head, rows):
        n[name] = len(rows)
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(head)
            w.writerows(rows)
    kind = {"security-incident": "attack", "safety-incident": "incident", "safety-near-miss": "near-miss", "failure": "incident", "failed-test": "failed-test", "change-violation": "emergency-change"}
    name = lambda x: "; ".join(STACK[p]["name"].split(" (")[0] for p in x["parts"])
    ev = [x for x in all_.values() if x["kind"] in kind]
    write("events-for-validation.csv", ["id", "kind", "what", "when", "where", "parts", "affects"], [[f"EV-{x['id']}", kind[x["kind"]], x["what"], x["when"] if len(x["when"]) > 10 else x["when"] + " 00:01", x["where"], name(x), "" if x["parts"] else "*"] for x in ev])
    ready, rows = [x for x in all_.values() if x["approved"] and x["depth"] != "correct" and x["actions"] and all(y["done"] for y in x["actions"].values())], []
    for x in ready:
        done_, need = day(last_done(x)), wait_days(x) or WAIT
        dates = [done_ + dt.timedelta(days=need), done_ + dt.timedelta(days=max(2 * need, 180)), done_ + dt.timedelta(days=max(4 * need, 365))]
        c = x["causes"]
        rows.append([x["id"], f"EV-{x['id']}" if x in ev else "", x["what"], "; ".join(c[i]["cause"] for i in roots(x)), "; ".join(y["action"] for y in x["actions"].values()), ", ".join(sorted({y["done"]["by"] for y in x["actions"].values()})), done_, ";".join(str(d) for d in dates), ";".join(i for i in x["items"] if i.startswith("PL-")), "critical" if x["severity"] == "critical" else "high"])
    write("actions-for-validation.csv", ["id", "event", "problem", "cause", "action", "who", "done_on", "check_on", "items", "priority"], rows)
    todo = [(x, k, y) for x in all_.values() if x["approved"] for k, y in x["actions"].items()]
    write("maintenance-for-quality-control.csv", ["id", "about", "subject", "phase", "type", "task", "test", "every_days", "low", "high", "lead_days", "last_done", "owner", "class", "parts", "where"],
          [[f"{x['id']}-{k}", y["extra"].get("about") or "asset", y["extra"].get("subject") or name(x) or x["what"][:40], y["extra"].get("phase") or "operate", "predictive" if y["extra"].get("low") or y["extra"].get("high") else "preventive", y["action"], y["extra"]["test"], y["extra"].get("every_days", ""), y["extra"].get("low", ""), y["extra"].get("high", ""), y["extra"].get("lead_days", ""), "", y["owner"],
            "critical" if x["severity"] == "critical" or "safety" in x["lens"] else "major", ";".join(x["parts"]), x["where"]] for x, k, y in todo if y["type"] == "maintenance"])
    write("checks-for-quality-control.csv", ["checklist", "id", "check", "class", "limit", "how", "evidence", "auto", "when"], [[y["extra"].get("checklist") or "change", f"{x['id']}-{k}", y["action"], "critical" if x["severity"] == "critical" or "safety" in x["lens"] else "major", y["extra"]["limit"], y["extra"].get("how") or "Look, and compare with the limit", "What was seen", "", ""] for x, k, y in todo if y["type"] == "check"])
    return n


def push(v, poam, path, who, by):
    """Each open case is an item. Results are noted on the items it came from. Nothing is closed there."""
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    t, out = Tracker(poam), []
    for x in v.all("case").values():
        f = finding(v, x)
        known = t.db.execute("SELECT 1 FROM items WHERE fingerprint=?", (f["fingerprint"],)).fetchone()
        if x["state"] == "open":
            r = t.seen(f, who, by, test_result="confirmed", suggested=x["severity"] if x["severity"] in ("critical", "high", "medium", "low") else "high")
            seen = {k: y["answer"] for k, y in x["answers"].items() if k in LENS and y["answer"] in ("yes", "no")}
            it = t.item(f["fingerprint"])
            if any(it[k] != y for k, y in seen.items()) and not (by == "agent" and it["safety"] == "yes" and seen.get("safety") == "no"):
                t.impact(f["fingerprint"], who, by, f"corrective action {x['id']}: " + "; ".join(x["answers"][k]["observed"] for k in seen), **seen)
            out.append(f"{label(it['id'])}: {r}, {x['id']}")
        elif known:
            t.change(t.item(f["fingerprint"]), who, by, "corrective-action", "corrective action closed", f"{x['id']} by {x['closed']['by']} on {x['closed']['on']}", path)
            out.append(f"{label(t.item(f['fingerprint'])['id'])}: noted, {x['id']} is closed; a person closes the item there")
        for i in x["items"]:
            try:
                t.change(t.item(i), who, by, "corrective-action", f"corrective action {x['state']}", f"{x['id']}: " + ("; ".join(x["causes"][k]["cause"] for k in roots(x)) or "cause not known yet"), path)
            except Refused as exc:
                out.append(f"{x['id']}: {exc}")
    return out


def main():
    if "kinds" in sys.argv[1:4]:
        for k, (t, d, s, q) in KINDS.items():
            print(f"{k:<18} {d:<8} {s:<9} {t}")
        return 0
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True)
    sub = ap.add_subparsers(dest="do", required=True)
    who = argparse.ArgumentParser(add_help=False)
    who.add_argument("--by", required=True, help="name of the person or agent doing this")
    who.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
    who.add_argument("--model", help="the AI model, with its version")
    who.add_argument("--session", help="an ID for this AI session")
    who.add_argument("--role", choices=("functional-safety",), help="a role this person holds")

    def cmd(name, *pos, **opt):
        p = sub.add_parser(name, parents=[who])
        for x in pos:
            p.add_argument(x)
        for x, need in opt.items():
            p.add_argument("--" + x.replace("_", "-"), required=need)
        return p
    p = sub.add_parser("init"); p.add_argument("--project", required=True)
    p = cmd("roles")
    for x in ("challenger", "closer"):
        p.add_argument("--" + x, choices=("ai", "person"))
    cmd("open", "file"); cmd("collect", quality=False, validation=False, verification=False, poam=False)
    p = cmd("depth", "case", reason=True); p.add_argument("depth", choices=tuple(DEPTH))
    cmd("contain", "case", "file"); cmd("timeline", "case", "file"); cmd("barriers", "case", "file")
    p = cmd("ask", "case", "question", observed=True, evidence=False); p.add_argument("answer", choices=("yes", "no", "unknown"))
    cmd("causes", "case", "file").add_argument("--gate", choices=("all", "any"), help="how the causes directly under TOP combine")
    p = cmd("test", "case", "cause", how=True, observed=True, evidence=True); p.add_argument("result", choices=("confirmed", "ruled-out"))
    p = cmd("challenge", "case", reason=True); p.add_argument("result", choices=("stands", "falls"))
    cmd("actions", "case", "file"); cmd("approve", "case", weak_because=False); cmd("done", "case", "action", observed=True, evidence=True, on=False); cmd("elsewhere", "case", "file")
    cmd("effect", "case", before=True, after=True, evidence=True); cmd("again", "case", when=True, what=True); cmd("close", "case", reason=False)
    p = sub.add_parser("tree"); p.add_argument("case")
    for x in ("kinds", "todo", "status", "audit"):
        sub.add_parser(x)
    p = sub.add_parser("report"); p.add_argument("--out", required=True)
    p = sub.add_parser("next"); p.add_argument("--handoffs")
    p = sub.add_parser("pass-on"); p.add_argument("--out", required=True)
    cmd("push", poam=True, report=True)
    a, v = attribution.parse(ap), None
    try:
        v = Q.Record(a.db, a.do == "init")
        by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if by == "agent" and a.do in ("roles", "depth", "approve"):
            raise Refused(f"only a person can do this: {a.do}")
        v.db.execute("BEGIN IMMEDIATE")         # all of a step is recorded, or nothing
        code = act(v, a, by)
        v.db.execute("COMMIT")
        return code
    except Refused as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def act(v, a, by):
    say = lambda x: print(f"{x['id']}: " + ("\n    ".join([""] + (analysis_open(x) if not x["actions"] else plan_open(x) if not x["approved"] else close_open(x))).lstrip() or "nothing is open at this step"))
    if a.do == "init":
        v.setting("project", a.project)
        if not v.setting("salt"):
            v.setting("salt", os.urandom(16).hex())
            v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. Keep it private and backed up.")
    elif a.do == "roles":
        d = json.loads(v.setting("roles") or "{}")
        d.update({k: getattr(a, k) for k in ("challenger", "closer") if getattr(a, k)})
        v.setting("roles", json.dumps(d))
        v.log(a.by, "person", "roles given", "", d)
        print(", ".join(f"{k}: {Q.role(v, k)}" for k in ("challenger", "closer")) + ". A person approves actions, and closes full cases and safety")
    elif a.do in ("open", "collect"):
        rows = [open_case(v, r, a.by, by, os.path.basename(a.file)) for r in table(a.file, "cases", "id", "kind", "what", "when")] if a.do == "open" else collect(v, a, by)
        for x in rows:
            print(f"{x['id']}: {x['depth']}, because {x['why_deep']}. {x['what'][:90]}" + (f". SIMILAR to {', '.join(x['like'])}" if x["like"] else ""))
        print("" if rows else "nothing new")
    elif a.do == "depth":
        x = working(v, a, by)
        if words(a.reason) < 5:
            raise Refused("say in --reason why")
        if list(DEPTH).index(a.depth) < list(DEPTH).index(x["depth"]) and "safety" in x["lens"] and a.role != "functional-safety":
            raise Refused("this touches safety; a person with --role functional-safety can make it less deep")
        x.update(why_deep=f"set from {x['depth']} to {a.depth} by {a.by}: {a.reason}", depth=a.depth)
        save(v, x, a.by, by, "depth set")
        print(f"{a.case}: {a.depth}, {DEPTH[a.depth]}")
    elif a.do in ("contain", "timeline", "barriers", "ask", "causes", "test", "challenge", "actions", "done", "elsewhere"):
        f = {"contain": contain, "timeline": timeline, "barriers": barriers, "ask": ask, "causes": causes, "test": check_cause, "challenge": challenge, "actions": actions, "done": done, "elsewhere": elsewhere}[a.do]
        say(f(v, a, by))
    elif a.do == "approve":
        approve(v, a)
        print(f"The actions of {a.case} are approved")
    elif a.do == "effect":
        x = effect(v, a, by)
        print(f"{a.case}: {(x['effect'] or {}).get('says') or 'it came back, so the case starts again'}")
    elif a.do == "again":
        x = case(v, a.case)
        if words(a.what) < 3 or day(a.when) > today():
            raise Refused("say in --what what happened, and give a date that is not in the future")
        back(v, x, a.when, a.what, a.by, by)
        print(f"{a.case} is open again, round {x['round']}. The causes have to be tested again")
    elif a.do == "close":
        close(v, a, by)
        print(f"{a.case} is closed")
    elif a.do == "tree":
        x = case(v, a.case)
        print(tree(x))
        for s in cut_sets(x):
            print(f"%% enough for the problem: {' and '.join(sorted(s))}")
    elif a.do in ("todo", "status"):
        for i, x in v.all("case").items():
            if a.do == "status":
                print(f"{i:<22}  {x['state']:<7} {x['depth']:<8} {'/'.join(k[:3] for k in x['lens']):<12} {x['what'][:80]}")
            elif x["state"] == "open":
                say(x)
                for q in KINDS[x["kind"]][3] if x["depth"] != "correct" else ("repeat", "detect"):
                    if q not in x["answers"]:
                        print(f"      ask {q}: {QUESTIONS[q]}")
                for q in LENS:
                    if q not in x["answers"]:
                        print(f"      ask {q}: {LENS[q]}")
                for c in x["contain"]:
                    if day(c["until"]) < today():
                        print(f"      PROTECTION ENDED on {c['until']}: {c['what']} ({c['owner']})")
    elif a.do == "audit":
        bad = v.problems()
        for x in v.all("case").values():
            for e in [y["test"]["evidence"] for y in x["causes"].values() if y["test"]] + [y["done"]["evidence"] for y in x["actions"].values() if y["done"]] + [y["evidence"] for y in x["answers"].values() if y["evidence"]]:
                if not os.path.exists(e["path"]) or sha(e["path"]) != e["sha256"]:
                    bad.append(f"{x['id']}: evidence {e['file']} is missing or was changed")
        print("\n".join(dict.fromkeys(bad)) or "The history is complete, and every case and evidence file matches it")
        return int(bool(bad))
    elif a.do == "report":
        good, n, late = report(v, a.out)
        print(f"{a.out}/corrective-action-report.md and .json: {n} open, {late} actions overdue")
        return 0 if good else 1
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "nothing to hand over")
    elif a.do == "pass-on":
        for k, n in pass_on(v, a.out).items():
            print(f"{a.out}/{k}: {n}")
    elif a.do == "push":
        print("\n".join(push(v, a.poam, a.report, a.by, by)) or "nothing for the POA&M")
    return 0


if __name__ == "__main__":
    sys.exit(main())
