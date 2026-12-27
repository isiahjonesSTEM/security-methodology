#!/usr/bin/env python3
"""Control the quality of changes, documents, AI work and hardware before release, and test the maintenance that keeps it.

  qc.py --db q.db init --project NAME
  qc.py --db q.db policy --by PERSON [KEY=VALUE ...]           show or set the limits
  qc.py --db q.db roles --by PERSON [--inspector ai|person] [--second ai|person] [--releaser ai|person] [--ai-in-production REASON]
  qc.py --db q.db checklists [FILE ...] --by NAME              record the checklists: the ones of this skill, or your own
  qc.py --db q.db approve --by PERSON                          approve and lock the checklists and limits
  qc.py --db q.db open FILE --by NAME                          open lots, on hold until released. A lot is one change, or many units of one kind
  qc.py --db q.db collect [--poam poam.db] [--verification REPORT.json] [--validation REPORT.json] --by NAME      lots from other skills
  qc.py --db q.db facts LOT --repo PATH --base V1 --head V2 [--scope PATTERN ...] --by NAME --out FOLDER            what a script can check
  qc.py --db q.db record LOT CHECK UNIT pass|fail|na --observed TEXT --evidence FILE --by NAME [--settle]
  qc.py --db q.db results LOT FILE --by NAME                   many results of one inspector, from a CSV
  qc.py --db q.db skip LOT CHECK --reason TEXT --instead TEXT --owner NAME --until DATE --by PERSON     leaves a debt that is tracked
  qc.py --db q.db pay DEBT --observed TEXT --evidence FILE --by NAME      the skipped check was done, or the open point was closed
  qc.py --db q.db release LOT --by NAME [--role functional-safety] [--concession REASON --owner NAME --until DATE]
  qc.py --db q.db reject LOT --reason TEXT --by NAME
  qc.py --db q.db resubmit LOT --reason TEXT --by NAME         corrected; every unit is inspected again
  qc.py --db q.db plant FILE --by PERSON | unplant LOT --by PERSON      known mistakes, to measure inspectors
  qc.py --db q.db events FILE --by NAME                        what went wrong after a release, and what would have prevented it
  qc.py --db q.db maintenance FILE --by NAME                   preventive and predictive tasks for assets, people, data and operations
  qc.py --db q.db done TASK pass|fail --observed TEXT --evidence FILE --by NAME [--on DATE]
  qc.py --db q.db measure TASK VALUE --evidence FILE --by NAME [--on DATE]
  qc.py --db q.db todo | status | audit
  qc.py --db q.db report --out FOLDER                          with control charts
  qc.py --db q.db next [--handoffs FOLDER] | pass-on --out FOLDER | push --poam poam.db --report FILE --by NAME

An AI adds --agent --model MODEL --session ID --why REASON to every step it does, or it is refused. People add --by, --why and --where.

Nothing is released by itself. Whoever made it does not inspect it, and whoever inspected it does not release it, if that is an AI.
A check that is dropped, because of the schedule or an event, stays as a debt with an owner and a date. An overdue debt, an overdue
critical maintenance task, or an open point from an event holds back the next release there, so one shortcut does not cause the next event.

Every step is saved at once to one SQLite file, with a history that can be added to but not edited. Standard library and git only.
Exit codes: 0 = done, 1 = refused, held or a problem was found, 2 = error.
"""
import argparse
import csv
import datetime as dt
import fnmatch
import hashlib
import io
import json
import math
import os
import re
import sqlite3
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(SKILL, "..", "..", "Verification_and_Validation", "independent-verification", "scripts"))
try:
    import verify as V      # the record with its history
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the independent-verification skill of the same catalog. Get the whole catalog.")
from verify import Refused, Tracker, chain, digest, exposure, label, now, places, production, same, sha, stated, words     # noqa: E402
import attribution      # noqa: E402    who, what, when, where, how and why

with open(os.path.join(V.ROOT, "interdependencies.json"), encoding="utf-8") as _fh:
    MAP = json.load(_fh)
STACK = {x["capability"]: x for x in MAP["stack"]}
KINDS = {"change": "Change", "document": "Document", "ai-work": "Work of an AI", "hardware": "Hardware or delivery"}
CLASSES = ("critical", "major", "minor")
CAUSES = ("planned", "schedule", "security event", "incident", "failure")
ABOUT = {"asset": "assets", "person": "people", "data": "data", "operation": "operations"}
PHASES = ("design", "build", "install", "operate", "retire")
LIMITS = {"good": (1.0, "percent of defective units that is still good work"), "bad": (10.0, "percent of defective units that must be found"), "reject_good": (5.0, "percent risk to reject good work"), "accept_bad": (10.0, "percent risk to accept bad work"),
          "minor_bad": (20.0, "percent of units with minor defects that must be found"), "second": (10.0, "percent of ordinary results that a second inspector repeats"), "rush_days": (5.0, "fewer days than this between opening and need count as rushed"),
          "after_days": (14.0, "days until something released in a hurry is looked at again"), "found": (90.0, "percent of planted mistakes an AI has to find to inspect alone"), "planted": (20.0, "planted mistakes needed before that counts"), "baseline": (20.0, "lots needed before a control chart gives a signal")}
DOCS = "CREATE TABLE IF NOT EXISTS docs(kind TEXT, id TEXT, data TEXT, PRIMARY KEY(kind, id));"
SECRETS = re.compile(r"(?i)(passw(or)?d|secret|token|api[_-]?key|private[_-]?key)\s*[:=]\s*['\"]?[^\s'\"]{6,}|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}")
LEFT = re.compile(r"(?i)\b(TODO|FIXME|XXX|HACK)\b|\bbreakpoint\(\)|\bpdb\.set_trace|\bdebugger;|\bDEBUG\s*=\s*(True|1)\b|\b(bypass|simulat(e|ion)|force[d]?)\w*\s*(:=|=)\s*(true|1)\b")
OPEN = re.compile(r"(?i)^(<{7}|>{7}|={7}$)|\bTBD\b|\bTBC\b|lorem ipsum|\bplaceholder\b|\[(insert|add|your)[^\]]*\]")


def day(text):
    try:
        return dt.date.fromisoformat((text or "").strip()[:10])
    except ValueError:
        raise Refused(f"{text!r} is not a date like 2026-12-31") from None


today = dt.date.today
yes = lambda x: str(x or "").strip().lower() in ("yes", "y", "true", "1")
split = lambda t: [x.strip() for x in re.split(r"[;,]", t or "") if x.strip()]


class Record(V.Record):
    """The record of the verification skill, with one table for everything quality control keeps."""

    def __init__(self, path, create=False):
        super().__init__(path, create)
        self.db.executescript(DOCS)

    def put(self, kind, id_, data, who, by, action):
        self.db.execute("INSERT INTO docs VALUES(?,?,?) ON CONFLICT(kind, id) DO UPDATE SET data=excluded.data", (kind, id_, json.dumps(data, sort_keys=True)))
        self.log(who, by, action, f"{kind}:{id_}", {"now": digest(data)})

    def get(self, kind, id_):
        row = self.db.execute("SELECT data FROM docs WHERE kind=? AND id=?", (kind, id_)).fetchone()
        return json.loads(row["data"]) if row else None

    def all(self, kind):
        return {r["id"]: json.loads(r["data"]) for r in self.db.execute("SELECT id, data FROM docs WHERE kind=? ORDER BY rowid", (kind,))}

    def results(self, *start):
        """Results whose ID starts with lot, round, check and unit, as far as given."""
        key = "|".join(map(str, start)) + "|"
        return [json.loads(r["data"]) for r in self.db.execute("SELECT data FROM docs WHERE kind='result' AND id>=? AND id<? ORDER BY rowid", (key, key[:-1] + "}"))]

    def problems(self):
        bad, last = super().audit(), {}
        for r in self.db.execute("SELECT about, detail FROM history WHERE about LIKE '%:%' ORDER BY n"):
            d = json.loads(r["detail"]) if r["detail"].startswith("{") else {}
            if "now" in d:
                last[r["about"]] = d["now"]
        have = {f"{r['kind']}:{r['id']}": digest(json.loads(r["data"])) for r in self.db.execute("SELECT * FROM docs")}
        bad += [f"{k} does not match the history" for k in sorted(set(last) | set(have)) if last.get(k) != have.get(k)]
        for k, x in self.all("result").items():
            if x.get("evidence") and not os.path.exists(x["evidence"]):
                bad.append(f"{k}: the evidence {x['evidence']} is missing")
            elif x.get("evidence") and sha(x["evidence"]) != x["sha256"]:
                bad.append(f"{k}: the evidence was changed after it was recorded")
        return bad


# ---------- reading
def table(path, key, *need):
    with open(path, encoding="utf-8-sig") as fh:
        body = fh.read()
    rows = json.loads(body) if path.lower().endswith(".json") else list(csv.DictReader(io.StringIO(body)))
    rows = rows if isinstance(rows, list) else rows.get(key, [])
    rows = [{str(k).strip().lower().replace(" ", "_"): str(x if x is not None else "").strip() for k, x in r.items() if k} for r in rows]
    for r in rows:
        lack = [k for k in need if not r.get(k)]
        if lack:
            raise Refused(f"{path}: {r.get('id') or 'a row'} has no {', '.join(lack)}")
    ids = [r["id"] for r in rows if "id" in r]
    if not rows or len(set(ids)) != len(ids):
        raise Refused(f"{path}: " + ("an ID is used twice" if rows else "is empty"))
    return rows


def part(text):
    want = " ".join(text.split()).casefold()
    hit = [c for c, x in STACK.items() if want in (c, c.split(":")[1], c.split(":")[1].replace("-", " "), x["name"].casefold(), x["name"].split(" (")[0].casefold())]
    hit = hit or [c for c, x in STACK.items() if x["name"].casefold().startswith((want + " ", want + ","))]
    if len(hit) != 1:
        raise Refused(f"{text!r} is not one part on INTERDEPENDENCIES.md")
    return hit[0]


def limits(v):
    return {k: x for k, (x, _) in LIMITS.items()} | json.loads(v.setting("limits") or "{}")


def role(v, name):
    return json.loads(v.setting("roles") or "{}").get(name, "person")


# ---------- checklists
def lists(v, paths, who, by):
    paths = paths or [os.path.join(SKILL, "assets", f) for f in sorted(os.listdir(os.path.join(SKILL, "assets"))) if f.startswith("checklist-")]
    for path in paths:
        name = re.sub(r"^checklist-|\.\w+$", "", os.path.basename(path))
        rows = table(path, "checks", "id", "check", "class", "limit", "how", "evidence")
        for r in rows:
            if r["class"] not in CLASSES:
                raise Refused(f"{path}: {r['id']}: class must be {', '.join(CLASSES)}")
            if V.VAGUE.search(r["limit"]):
                raise Refused(f"{path}: {r['id']}: the limit cannot be measured: {r['limit']}")
        v.put("checklist", name, rows, who, by, "checklist recorded")
    v.setting("locked_lists", "")
    return [re.sub(r"^checklist-|\.\w+$", "", os.path.basename(p)) for p in paths]


def lists_hash(v):
    return digest([v.all("checklist"), limits(v)])


def ready(v):
    if v.setting("locked_lists") != lists_hash(v):
        raise Refused("a person has to approve the checklists and limits first" if not v.setting("locked_lists") else "the checklists or limits were changed after they were approved; have them approved again")


def checks_for(v, lot):
    """The checklist of its kind, the one for the time after an event, and the checks of each part it touches."""
    every = v.all("checklist")
    if lot["kind"] not in every:
        raise Refused(f"{lot['id']}: there is no checklist for {lot['kind']}")
    names = [lot["kind"]] + (["restore"] if lot["because"] in ("security event", "incident", "failure") and "restore" in every else [])
    on = {"": True, "production": lot["production"], "safety": lot["safety"], "rushed": lot["rushed"]}
    out = [c for n in names for c in every[n] if on.get(c.get("when", ""), True)]
    if lot["kind"] in ("change", "hardware"):
        for layer in dict.fromkeys(STACK[p]["layer"] for p in lot["parts"]):
            named = ", ".join(STACK[p]["name"].split(" (")[0] for p in lot["parts"] if STACK[p]["layer"] == layer)
            out += [dict(c, check=c["check"].format(name=named)) for c in MAP["quality_control"]["by_layer"][layer]]
    return out


# ---------- how many
def accept_chance(size, bad, n, c):
    """Chance that a sample of n from a lot with `bad` defective units shows c or fewer."""
    return sum(math.comb(bad, k) * math.comb(size - bad, n - k) for k in range(0, min(c, bad, n) + 1) if n - k <= size - bad) / math.comb(size, n)


def sampling(size, good, bad, reject_good, accept_bad):
    """The smallest sample (n, c) that keeps both risks. Exact for the size of the lot. Every unit when nothing smaller does."""
    if size <= 1:
        return size, 0
    low, high = math.floor(size * good / 100), max(1, math.ceil(size * bad / 100))
    c = 0
    for n in range(1, size):
        while c < n and accept_chance(size, high, n, c + 1) <= accept_bad / 100:
            c += 1
        if accept_chance(size, high, n, c) <= accept_bad / 100 and accept_chance(size, low, n, c) >= 1 - reject_good / 100:
            return n, c
    return size, low


def minor_limit(size, n, bad, risk):
    high, c = max(1, math.ceil(size * bad / 100)), 0
    while c < n - 1 and accept_chance(size, high, n, c + 1) <= risk / 100:
        c += 1
    return c


def plan_lot(v, lot):
    x, size = limits(v), len(lot["units"])
    before = [o for o in v.all("lot").values() if o["kind"] == lot["kind"] and same(o["made_by"], lot["made_by"]) and o["id"] != lot["id"]][-5:]
    lot["tight"] = any(o["state"] == "rejected" or o["round"] > 1 for o in before)
    if lot["safety"] or lot["round"] > 1:
        n, c = size, math.floor(size * x["good"] / 100) if size > 1 else 0
        why = "every unit, because " + ("it is about safety" if lot["safety"] else "it was corrected after a rejection")
    else:
        n, c = sampling(size, x["good"], x["bad"] / (2 if lot["tight"] else 1), x["reject_good"], x["accept_bad"])
        why = "every unit" if n == size else f"{n} of {size}" + (", tightened because a recent lot from there was rejected" if lot["tight"] else "")
    order = sorted(lot["units"], key=lambda u: hashlib.sha256(f"{v.setting('salt')}{lot['id']}{lot['round']}{u}".encode()).hexdigest())
    lot.update(sample=sorted(order[:n], key=lot["units"].index), major_limit=c, minor_limit=1 if size == 1 else minor_limit(size, n, x["minor_bad"], x["accept_bad"]), why=why)
    return lot


# ---------- lots
def open_lot(v, r, who, by, source):
    kind = r["kind"].lower()
    if kind not in KINDS:
        raise Refused(f"{r['id']}: kind must be {', '.join(KINDS)}")
    cause = r.get("because", "").lower() or "planned"
    if cause not in CAUSES:
        raise Refused(f"{r['id']}: because must be {', '.join(CAUSES)}")
    if v.get("lot", r["id"]):
        raise Refused(f"{r['id']} is open already; use resubmit after a correction")
    where, u = places(r.get("where")), r.get("units") or "1"
    units = [str(i) for i in range(1, int(u) + 1)] if u.isdigit() else split(u)
    if not units:
        raise Refused(f"{r['id']}: has no units")
    need = day(r["needed_by"]).isoformat() if r.get("needed_by") else None
    lot = {"id": r["id"], "kind": kind, "what": r["what"], "units": units, "made_by": r["made_by"], "made_by_model": r.get("made_by_model") or None, "approved_by": r.get("approved_by") or None, "approved_on": day(r["approved_on"]).isoformat() if r.get("approved_on") else None,
           "where": where, "production": bool(production(where)), "parts": [part(x) for x in split(r.get("parts"))], "needed_by": need, "because": cause, "safety": yes(r.get("safety")) or any("safety" in part(x) for x in split(r.get("parts"))), "item": r.get("item") or None, "source": source,
           "opened": today().isoformat(), "round": 1, "state": "hold"}
    lot["rushed"] = cause != "planned" or bool(need and (day(need) - today()).days < limits(v)["rush_days"])
    plan_lot(v, lot)
    lot["checks"] = checks_for(v, lot)
    v.put("lot", lot["id"], lot, who, by, "lot opened, on hold")
    if lot["because"] != "planned" and lot["kind"] == "change":
        debt(v, f"{lot['id']}-AFTER", lot["id"], "After the event or the hurry: inspect again what was changed, and what is still open", who, by, lot["approved_by"] or lot["made_by"], (today() + dt.timedelta(days=int(limits(v)["after_days"]))).isoformat(), "critical", "made by the tool")
    return lot


def collect(v, a, by):
    ready(v)
    out, have = [], v.all("lot")
    if a.poam:
        t = Tracker(a.poam)
        for it in t.items():
            id_ = f"QC-{label(it['id'])}" + (f"-{it['reopened'] + 1}" if it["reopened"] else "")
            if it["status"] in ("fixed", "final_review") and id_ not in have:
                past = [dict(h) for h in t.db.execute("SELECT * FROM history WHERE item=? ORDER BY n", (it["id"],))]
                ok = next((h for h in reversed(past) if h["action"].startswith("approved") and h["kind"] == "person"), None)
                home = next((c for p, c in V.SKILL_OF if (it["rule"] or "").startswith(p)), None)
                out.append(open_lot(v, {"id": id_, "kind": "change", "what": f"Fix of {label(it['id'])}: {it['title']}", "made_by": it["fixer"] or "not recorded", "approved_by": ok and ok["who"], "approved_on": ok and ok["at"], "where": it["fix_in"] or "", "parts": home or "", "item": it["fingerprint"],
                                    "needed_by": it["due"] or "", "safety": it["safety"] or ""}, a.by, by, f"POA&M {os.path.basename(a.poam)}"))
    for path, tool in ((a.verification, "independent-verification"), (a.validation, "validation")):
        if path:
            with open(path, encoding="utf-8") as fh:
                d = json.load(fh)
            if d.get("tool") != tool:
                raise Refused(f"{path} is not a report of {tool}")
            did = {}
            for c in d["claims"]:
                for k in c["checks"]:
                    for x in k["results"]:
                        if x["kind"] == "agent":
                            did.setdefault((x["who"], x["model"]), []).append(k["id"])
            for (who, model), units in did.items():
                id_ = f"QC-{re.sub(r'[^A-Za-z0-9]+', '-', who)}-{digest([d['generated'], who])[:6]}"
                if id_ not in have:
                    out.append(open_lot(v, {"id": id_, "kind": "ai-work", "what": f"Checks by {who} in {tool} of {d['project']}", "units": ";".join(dict.fromkeys(units)), "made_by": who, "made_by_model": model}, a.by, by, os.path.basename(path)))
    return out


def lot_of(v, id_):
    lot = v.get("lot", id_)
    if not lot:
        raise Refused(f"no lot {id_}")
    return lot


# ---------- inspecting
def live(v, lot):
    """{(check, unit): [results of this round]}"""
    out = {}
    for x in v.results(lot["id"], lot["round"]):
        out.setdefault((x["check"], x["unit"]), []).append(x)
    return out


def wants_second(v, lot, check, unit, x):
    if check["class"] == "critical" and (lot["safety"] or lot["production"] or lot["rushed"]):
        return True
    n = int(hashlib.sha256(f"{v.setting('salt')}second{lot['id']}{lot['round']}{check['id']}{unit}".encode()).hexdigest()[:8], 16)
    return n % 10000 < x["second"] * 100


def record(v, lot, check, unit, result, observed, evidence, a, by, settle=False):
    c = next((x for x in lot["checks"] if x["id"] == check), None)
    if not c or unit not in lot["sample"]:
        raise Refused(f"{lot['id']}: {check} for unit {unit} is not in the inspection" + ("" if c else "; see status"))
    if lot["state"] != "hold":
        raise Refused(f"{lot['id']} is {lot['state']}")
    if any(same(a.by, x.strip()) for x in lot["made_by"].split(",")):
        raise Refused(f"{a.by} made {lot['id']} and cannot inspect it")
    if by == "agent":
        stated(by, a.model, a.session)
    if result not in ("pass", "fail", "na"):
        raise Refused("the result is pass, fail or na")
    if words(observed) < (4 if result == "na" else 2):
        raise Refused(f"{check}: " + ("na needs the reason why it does not apply" if result == "na" else "say what was seen"))
    if not evidence or not os.path.isfile(evidence):
        raise Refused(f"{check}: an evidence file is needed")
    have = v.results(lot["id"], lot["round"], check, unit)
    if any(same(x["who"], a.by) for x in have) and not settle:
        raise Refused(f"{check} for unit {unit}: {a.by} gave a result already")
    if any(a.session and x["session"] == a.session for x in have):
        raise Refused(f"{check} for unit {unit}: the second inspector needs a session of its own")
    if settle and (by == "agent" or len({x["result"] for x in have}) < 2):
        raise Refused("a person settles a check only when two results differ")
    if by == "agent" and not settle:
        if not have and role(v, "inspector") != "ai" or have and role(v, "second") != "ai":
            raise Refused(f"no person gave the {'second' if have else 'inspector'} role to an AI")
        if not have and c["class"] == "critical" and result == "na" and lot["safety"]:
            raise Refused(f"{check}: a person decides whether a critical check about safety does not apply")
    x = {"lot": lot["id"], "round": lot["round"], "check": check, "unit": unit, "result": result, "observed": observed.strip()[:2000], "evidence": os.path.abspath(evidence), "sha256": sha(evidence), "who": a.by, "by": by, "model": a.model, "session": a.session, "at": now(), "settles": settle}
    v.put("result", f"{lot['id']}|{lot['round']}|{check}|{unit}|{a.by.casefold()}{'|settled' if settle else ''}", x, a.by, by, "inspected")
    return x


def facts(v, a, by):
    """What a script can see in a change. It fills in only the checks that it can decide."""
    lot = lot_of(v, a.lot)
    git = lambda *x: subprocess.run(["git", "-C", a.repo, *x], capture_output=True, text=True, errors="replace")
    p = git("diff", "--name-only", f"{a.base}...{a.head}")
    if p.returncode:
        raise Refused(p.stderr.strip()[:300])
    files, added, where = p.stdout.split("\n")[:-1], [], None
    for x in git("diff", "--unified=0", f"{a.base}...{a.head}").stdout.split("\n"):
        if x.startswith("+++ "):
            where = x[6:]
        elif x.startswith("+"):
            added.append((where, x[1:]))
    hits = lambda pattern: [f"{f}: {pattern.sub('(hidden)', t).strip()[:80] if pattern is SECRETS else t.strip()[:100]}" for f, t in added if pattern.search(t)]
    outside = [f for f in files if not any(fnmatch.fnmatch(f, s) for s in a.scope or [])]
    tests = [f for f in files if re.search(r"(^|/)(tests?|evals?|spec)(/|_|\.)|_test\.|test_", f)]
    ok_by, ok_on = lot["approved_by"], lot["approved_on"]
    first = git("log", "--reverse", "--format=%aI", f"{a.base}..{a.head}").stdout.split("\n")[0][:10]
    say = {"secrets": (not hits(SECRETS), hits(SECRETS), "no text that looks like a password or key"), "leftovers": (not hits(LEFT), hits(LEFT), "no debug, bypass or forced value found in the text"), "unfinished": (not hits(OPEN), hits(OPEN), "no unfinished text"),
           "tests": (bool(tests), ["no test file was changed"], f"{len(tests)} test files changed"),
           "approval": (bool(ok_by and ok_on and not same(ok_by, lot["made_by"]) and (not first or ok_on <= first)), [f"approved by {ok_by or 'nobody'} on {ok_on or 'no date'}, work began on {first or 'an unknown day'}"], f"approved by {ok_by} on {ok_on}, before the work began on {first}")}
    if a.scope:
        say["scope"] = (not outside, outside, f"all {len(files)} files are inside the approved scope")
    exposure.keep_private(a.out)
    path, out, have = os.path.join(a.out, f"{lot['id']}-facts-{lot['round']}.txt"), [], live(v, lot)
    lines = [f"{lot['id']}: {a.base} to {a.head}, {len(files)} files, {len(added)} added lines", ""]
    todo = [c for c in lot["checks"] if c.get("auto") in say and (c["id"], lot["sample"][0]) not in have]
    for c in todo:
        good, bad, text = say[c["auto"]]
        lines += [f"{c['id']} {'pass' if good else 'fail'}: {text if good else ''}"] + [f"    {x}" for x in ([] if good else bad[:200])]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    for c in todo:
        good, bad, text = say[c["auto"]]
        for u in lot["sample"]:
            out.append((record(v, lot, c["id"], u, "pass" if good else "fail", text if good else "found: " + "; ".join(bad[:5]), path, a, by), c))
    return out


# ---------- debts: what was left out
def debt(v, id_, lot, what, who, by, owner, until, cls, reason, instead=""):
    v.put("debt", id_, {"lot": lot, "what": what, "owner": owner, "until": until, "class": cls, "reason": reason, "instead": instead, "allowed_by": who, "paid": None}, who, by, "debt opened")


def skip(v, a):
    lot = lot_of(v, a.lot)
    c = next((x for x in lot["checks"] if x["id"] == a.check), None)
    if not c:
        raise Refused(f"{a.lot} has no check {a.check}")
    if words(a.reason) < 3 or words(a.instead) < 3:
        raise Refused("say in --reason why it cannot be done now, and in --instead what protects until then")
    if lot["safety"] and c["class"] == "critical" and a.role != "functional-safety":
        raise Refused(f"{a.check} is critical for safety; only a person with --role functional-safety can postpone it")
    if day(a.until) <= today():
        raise Refused("--until has to be in the future")
    if same(a.by, lot["made_by"]):
        raise Refused(f"{a.by} made {a.lot} and cannot drop a check of it")
    debt(v, f"{a.lot}-{a.check}", a.lot, f"Skipped: {c['check']}", a.by, "person", a.owner, day(a.until).isoformat(), c["class"], a.reason, a.instead)


def pay(v, a, by):
    d = v.get("debt", a.debt)
    if not d:
        raise Refused(f"no debt {a.debt}")
    if d["paid"]:
        raise Refused(f"{a.debt} is closed already")
    lot = v.get("lot", d["lot"])
    if lot and any(same(a.by, x.strip()) for x in lot["made_by"].split(",")):
        raise Refused(f"{a.by} made {d['lot']} and cannot close its debt")
    if by == "agent":
        stated(by, a.model, a.session)
        if role(v, "inspector") != "ai":
            raise Refused("no person gave the inspector role to an AI")
    if words(a.observed) < 3 or not os.path.isfile(a.evidence):
        raise Refused("say what was seen, and give an evidence file")
    v.put("debt", a.debt, dict(d, paid={"by": a.by, "on": today().isoformat(), "observed": a.observed, "evidence": os.path.basename(a.evidence), "sha256": sha(a.evidence)}), a.by, by, "debt closed")


def near(lot, where, parts):
    """Does this concern the same place or a part they share? Nothing named means everywhere."""
    if not where and not parts:
        return True
    return bool(set(parts) & set(lot["parts"]) or where and lot["where"] and set(split(where)) & set(split(lot["where"])))


def overdue(v):
    return {i: d for i, d in v.all("debt").items() if not d["paid"] and day(d["until"]) < today()}


# ---------- maintenance: preventive and predictive
def tasks(v, path, who, by):
    n = 0
    for r in table(path, "maintenance", "id", "about", "subject", "phase", "type", "task", "test", "owner"):
        if r["about"] not in ABOUT or r["phase"] not in PHASES or r["type"] not in ("preventive", "predictive"):
            raise Refused(f"{path}: {r['id']}: about is {', '.join(ABOUT)}; phase is {', '.join(PHASES)}; type is preventive or predictive")
        num = lambda k: float(r[k]) if r.get(k) else None
        if r["type"] == "preventive" and not num("every_days"):
            raise Refused(f"{path}: {r['id']}: a preventive task needs every_days")
        if r["type"] == "predictive" and num("low") is None and num("high") is None:
            raise Refused(f"{path}: {r['id']}: a predictive task needs a limit in low or high")
        old = v.get("task", r["id"]) or {}
        t = {"about": r["about"], "subject": r["subject"], "phase": r["phase"], "type": r["type"], "task": r["task"], "test": r["test"], "every": num("every_days") or (30 if r["type"] == "predictive" else None), "low": num("low"), "high": num("high"), "lead": num("lead_days") or 0, "owner": r["owner"],
             "class": r.get("class") or "major", "parts": [part(x) for x in split(r.get("parts"))], "where": places(r.get("where")), "since": old.get("since") or (day(r["last_done"]).isoformat() if r.get("last_done") else None), "opened": old.get("opened") or today().isoformat(), "log": old.get("log", [])}
        if t["class"] not in CLASSES:
            raise Refused(f"{path}: {r['id']}: class must be {', '.join(CLASSES)}")
        if t != old:
            v.put("task", r["id"], t, who, by, "maintenance task recorded")
            n += 1
    return n


def done(v, a, by, value=None):
    t = v.get("task", a.task)
    if not t:
        raise Refused(f"no task {a.task}")
    if by == "agent":
        stated(by, a.model, a.session)
    if not os.path.isfile(a.evidence):
        raise Refused("an evidence file is needed; a task without proof was not done")
    on = day(a.on) if a.on else today()
    if on > today():
        raise Refused("the date is in the future")
    if value is None:
        if t["type"] == "predictive":
            raise Refused(f"{a.task} is predictive; use measure with the value")
        if words(a.observed) < 3:
            raise Refused(f"say what the test showed: {t['test']}")
        result, seen = a.result, a.observed
    else:
        if t["type"] != "predictive":
            raise Refused(f"{a.task} is preventive; use done with pass or fail")
        result, seen = "fail" if t["low"] is not None and value < t["low"] or t["high"] is not None and value > t["high"] else "pass", f"measured {value:g}"
    t["log"].append({"on": on.isoformat(), "result": result, "seen": seen, "value": value, "by": a.by, "evidence": os.path.basename(a.evidence), "sha256": sha(a.evidence)})
    t["log"].sort(key=lambda x: x["on"])
    v.put("task", a.task, t, a.by, by, f"maintenance {result}")
    return t, result


def outlook(t):
    """(state, text). A straight line through the last measurements says when a limit will be reached."""
    last = t["log"][-1] if t["log"] else None
    if last and last["result"] == "fail":
        return "failed", f"{last['seen']} on {last['on']}, not corrected yet"
    start = max(filter(None, [last and last["on"], t["since"]]), default=None)
    if not start:
        return ("overdue" if (today() - day(t["opened"])).days > t["every"] else "never done"), "no result yet"
    due = day(start) + dt.timedelta(days=int(t["every"]))
    if due < today():
        return "overdue", f"was due on {due}"
    pts = [(day(x["on"]).toordinal(), x["value"]) for x in t["log"] if x["value"] is not None][-12:]
    if t["type"] == "predictive" and len(pts) >= 5 and len({x for x, _ in pts}) > 2:
        mx, my = (sum(z) / len(pts) for z in zip(*pts))
        slope = sum((x - mx) * (y - my) for x, y in pts) / sum((x - mx) ** 2 for x, _ in pts)
        limit = t["high"] if slope > 0 else t["low"]
        if slope and limit is not None:
            when = mx + (limit - my) / slope
            if when < today().toordinal() + 36500:
                date = max(dt.date.fromordinal(int(when)), today())
                if (date - today()).days <= t["lead"]:
                    return "act now", f"reaches its limit {limit:g} about {date}, and {t['lead']:g} days are needed"
                return "ok", f"reaches its limit {limit:g} about {date}; next measurement by {due}"
    return "ok", f"next by {due}" + (f"; {5 - len(pts)} more measurements until a forecast" if t["type"] == "predictive" and len(pts) < 5 else "")


def not_planned(v):
    have = {(t["about"], t["phase"]) for t in v.all("task").values()}
    return {a: [p for p in PHASES if (a, p) not in have] for a in ABOUT}


# ---------- events after a release
def events(v, path, who, by):
    out, known = [], {c["id"] for rows in v.all("checklist").values() for c in rows}
    for r in table(path, "events", "id", "what", "when"):
        if v.get("event", r["id"]) and v.get("event", r["id"])["what"] == r["what"] and not (r.get("prevented_by") or r.get("found_by")):
            continue
        for x in split(r.get("lots")):
            lot_of(v, x)
        lost = [x for x in split(r.get("prevented_by")) if not v.get("task", x)] + [x for x in split(r.get("found_by")) if x not in known]
        if lost:
            raise Refused(f"{path}: {r['id']}: {', '.join(lost)} is not on the maintenance plan or a checklist. Add it there first, so it is done from now on")
        e = {"what": r["what"], "on": day(r["when"]).isoformat(), "lots": split(r.get("lots")), "preventable": r.get("preventable", "").lower() or "unknown", "prevented_by": split(r.get("prevented_by")), "found_by": split(r.get("found_by"))}
        v.put("event", r["id"], e, who, by, "event recorded")
        for end, field, what in (("PREVENT", "prevented_by", "Name the maintenance that would have prevented it, and plan it"), ("DETECT", "found_by", "Name the check that would have found it before the release, and add it")):
            id_ = f"{r['id']}-{end}"
            old = v.get("debt", id_)
            if e[field] and old and not old["paid"]:
                v.put("debt", id_, dict(old, paid={"by": who, "on": today().isoformat(), "observed": f"{', '.join(e[field])}", "evidence": os.path.basename(path), "sha256": sha(path)}), who, by, "debt closed")
            elif not e[field] and not old and e["preventable"] != "no":
                debt(v, id_, e["lots"][0] if e["lots"] else None, f"{what}: {r['what']}", who, by, "corrective action", (today() + dt.timedelta(days=int(limits(v)["after_days"]))).isoformat(), "critical", "made by the tool")
        out.append(r["id"])
    return out


# ---------- known mistakes
def plant(v, path, who):
    for r in table(path, "seeds", "id", "lot", "unit", "check", "what"):
        lot = lot_of(v, r["lot"])
        if lot["state"] != "hold" or live(v, lot):
            raise Refused(f"{r['id']}: plant before the inspection begins")
        if r["unit"] not in lot["units"] or r["check"] not in {c["id"] for c in lot["checks"]}:
            raise Refused(f"{r['id']}: {r['lot']} has no unit {r['unit']} or check {r['check']}")
        if r["unit"] not in lot["sample"]:
            lot["sample"].append(r["unit"])     # it has to be seen, and it is not counted for the lot
            lot["sample"].sort(key=lot["units"].index)
            lot["extra"] = lot.get("extra", []) + [r["unit"]]
            v.put("lot", lot["id"], lot, "tool", "tool", "sample changed")
        v.put("seed", r["id"], {"lot": r["lot"], "round": lot["round"], "unit": r["unit"], "check": r["check"], "what": r["what"], "removed": False}, who, "person", "planted")


def seeded(v, lot):
    return {(s["check"], s["unit"]) for s in v.all("seed").values() if s["lot"] == lot["id"] and s["round"] == lot["round"]}


def found(v):
    """{inspector: (planted mistakes seen, found)}. AIs by name and model. People only as a group: this is not a tool to rate anyone."""
    out = {}
    for s in v.all("seed").values():
        for x in v.results(s["lot"], s["round"], s["check"], s["unit"]):
            if not x["settles"]:
                who = f"{x['who']} ({x['model']})" if x["by"] == "agent" else "people, together"
                n, k = out.get(who, (0, 0))
                out[who] = (n + 1, k + (x["result"] == "fail"))
    return out


def planted_detail(v):
    """The same for AIs, for each kind of work, with the critical ones that were missed and the last date. Quality assurance decides with it."""
    out = {}
    for s in v.all("seed").values():
        lot = lot_of(v, s["lot"])
        cls = next((c["class"] for c in lot["checks"] if c["id"] == s["check"]), None)
        for x in v.results(s["lot"], s["round"], s["check"], s["unit"]):
            if not x["settles"] and x["by"] == "agent":
                y = out.setdefault((x["model"], lot["kind"]), {"model": x["model"], "work": lot["kind"], "planted": 0, "found": 0, "critical_missed": 0, "last": ""})
                y["planted"] += 1
                y["found"] += x["result"] == "fail"
                y["critical_missed"] += x["result"] != "fail" and cls == "critical"
                y["last"] = max(y["last"], x["at"][:10])
    return list(out.values())


def weak(v):
    """AIs that found too few of enough planted mistakes."""
    x = limits(v)
    return {w for w, (n, k) in found(v).items() if n >= x["planted"] and 100 * k / n < x["found"]}


def wilson(k, n):
    p, z = k / n, 1.96
    a, b = (p + z * z / (2 * n)) / (1 + z * z / n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0, a - b), min(1, a + b)


# ---------- judging
def judge(v, lot):
    """(what holds it, number of units with critical, major and minor defects)."""
    hold, have, planted, extra = [], live(v, lot), seeded(v, lot), set(lot.get("extra", []))
    skipped = {i[len(lot["id"]) + 1:] for i, d in v.all("debt").items() if d["lot"] == lot["id"] and d["what"].startswith("Skipped")}
    bad = {c: set() for c in CLASSES}
    empty, second, poor, x = 0, 0, weak(v), limits(v)
    for c in lot["checks"]:
        if c["id"] in skipped:
            continue
        for u in lot["sample"]:
            rows = have.get((c["id"], u), [])
            if not rows:
                empty += 1
                continue
            done_ = next((y["result"] for y in rows if y["settles"]), None)
            said = {y["result"] for y in rows}
            if not done_ and len(said) > 1:
                hold.append(f"{c['id']} unit {u}: two results differ; a person settles it")
                continue
            if not done_ and len(rows) < 2 and (wants_second(v, lot, c, u, x) or rows[0]["by"] == "agent" and f"{rows[0]['who']} ({rows[0]['model']})" in poor):
                second += 1
            if (done_ or rows[0]["result"]) == "fail" and (c["id"], u) not in planted and u not in extra:
                bad[c["class"]].add(u)
    if empty:
        hold.append(f"{empty} checks have no result yet")
    if second:
        hold.append(f"{second} checks need a second inspector ({'an AI in its own session' if role(v, 'second') == 'ai' else 'a person'})")
    count = {c: len(x) for c, x in bad.items()}
    for c, most in (("critical", 0), ("major", lot["major_limit"]), ("minor", lot["minor_limit"])):
        if count[c] > most:
            hold.append(f"{count[c]} of {len(lot['sample'])} units have {c} defects, and {most} is the limit")
    if any(not s["removed"] for s in v.all("seed").values() if s["lot"] == lot["id"]):
        hold.append("planted mistakes are still in it; a person takes them out with unplant")
    if lot["kind"] in ("change", "hardware") and not (lot["approved_by"] and lot["approved_on"]):
        hold.append("nobody approved it")
    lots = v.all("lot")
    for i, d in overdue(v).items():
        o = lots.get(d["lot"] or "")
        if d["class"] != "minor" and (o is None or o["id"] == lot["id"] or near(lot, o["where"], o["parts"])):
            hold.append(f"overdue since {d['until']}: {i}, {d['what']} (owner {d['owner']})")
    if lot["kind"] in ("change", "hardware"):
        for i, t in v.all("task").items():
            s, text = outlook(t)
            if t["class"] == "critical" and s in ("overdue", "failed", "act now") and near(lot, t["where"], t["parts"]):
                hold.append(f"maintenance {i} ({t['subject']}) is {s}: {text}")
    return hold, count


def release(v, a, by):
    ready(v)
    lot = lot_of(v, a.lot)
    if lot["state"] != "hold":
        raise Refused(f"{a.lot} is {lot['state']}")
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    if any(same(a.by, x.strip()) for x in lot["made_by"].split(",")):
        raise Refused(f"{a.by} made {a.lot} and cannot release it")
    if lot["safety"] and a.role != "functional-safety":
        raise Refused(f"{a.lot} is about safety; a person with --role functional-safety releases it")
    hold, count = judge(v, lot)
    if by == "agent":
        stated(by, a.model, a.session)
        if role(v, "releaser") != "ai":
            raise Refused("no person gave the releaser role to an AI")
        why = [t for t, x in (("safety", lot["safety"]), ("production", lot["production"] and not json.loads(v.setting("roles") or "{}").get("production")), ("a hurry or an event", lot["rushed"]), ("skipped checks", any(d["lot"] == lot["id"] and d["what"].startswith("Skipped") for d in v.all("debt").values()))) if x]
        if why or a.concession:
            raise Refused(f"a person releases this, because of {', '.join(why) or 'the concession'}")
        if any(same(x["who"], a.by) or x["session"] == a.session for x in v.results(lot["id"])):
            raise Refused(f"{a.by} inspected {a.lot} and cannot release it")
    if hold and not a.concession:
        raise Refused(f"{a.lot} is on hold:\n  " + "\n  ".join(hold))
    if a.concession:
        if not hold:
            raise Refused("nothing holds it, so no concession is needed")
        stop = [h for h in hold if "no result yet" in h or "planted" in h or "nobody approved" in h or "two results differ" in h]
        if stop:
            raise Refused("a concession does not replace this:\n  " + "\n  ".join(stop) + "\nInspect it, or use skip for each check that cannot be done now")
        if words(a.concession) < 5 or not a.owner or not a.until or day(a.until) <= today():
            raise Refused("a concession needs a reason, --owner and a future --until")
        debt(v, f"{a.lot}-CONCESSION-{lot['round']}", a.lot, "Released although: " + "; ".join(hold), a.by, by, a.owner, day(a.until).isoformat(), "critical", a.concession)
    lot.update(state="released", released={"by": a.by, "kind": by, "on": today().isoformat(), "concession": a.concession, "defects": count})
    v.put("lot", a.lot, lot, a.by, by, "released with a concession" if a.concession else "released")
    return lot


def reject(v, a, by):
    lot = lot_of(v, a.lot)
    if lot["state"] != "hold" or words(a.reason) < 3:
        raise Refused(f"{a.lot} is {lot['state']}" if lot["state"] != "hold" else "say in --reason what has to be corrected")
    if by == "agent" and role(v, "releaser") != "ai":
        raise Refused("no person gave the releaser role to an AI")
    lot.update(state="rejected", rejected={"by": a.by, "on": today().isoformat(), "reason": a.reason, "defects": judge(v, lot)[1]})
    v.put("lot", a.lot, lot, a.by, by, "rejected")


def resubmit(v, a, by):
    lot = lot_of(v, a.lot)
    if lot["state"] == "released":
        raise Refused(f"{a.lot} is released; open a new lot for a new change")
    if words(a.reason) < 3:
        raise Refused("say in --reason what was corrected")
    lot.setdefault("rounds", []).append({"round": lot["round"], "ended": today().isoformat(), "defects": judge(v, lot)[1], "sampled": len(lot["sample"]) - len(lot.get("extra", [])), "corrected": a.reason})
    lot.update(state="hold", round=lot["round"] + 1, extra=[])
    plan_lot(v, lot)
    v.put("lot", a.lot, lot, a.by, by, "corrected and open again")
    return lot


# ---------- numbers over time
def series(v, kind):
    """First inspection of each lot, in order: (lot, inspected units, units with critical or major defects, rushed)."""
    out = []
    for lot in v.all("lot").values():
        if lot["kind"] == kind:
            first = (lot.get("rounds") or [None])[0]
            have = live(v, lot)
            if not first and not have:
                continue
            d = first["defects"] if first else judge(v, lot)[1]
            n = first["sampled"] if first else len(lot["sample"]) - len(lot.get("extra", []))
            if n and (first or len(have) >= len(lot["checks"]) * len(lot["sample"]) or lot["state"] != "hold"):
                out.append((lot["id"], n, min(n, d["critical"] + d["major"]), lot["rushed"]))
    return out


def signals(points, base):
    """p chart. Returns the center line, each point with its limits, and what is not chance."""
    total, first = sum(n for _, n, *_ in points), points[:base]
    if len(points) < base:
        return None, [(i, x / n, None, None) for i, n, x, _ in points], [f"{len(points)} of {base} lots; too few to tell chance from a cause"]
    p = sum(x for _, _, x, _ in first) / sum(n for _, n, *_ in first)
    rows = [(i, x / n, max(0, p - 3 * math.sqrt(p * (1 - p) / n)), min(1, p + 3 * math.sqrt(p * (1 - p) / n))) for i, n, x, _ in points]
    out = [f"{i}: {y:.0%} is above the limit of {hi:.0%}" for i, y, lo, hi in rows if y > hi and p > 0] + ([f"{i}: a defect where the first {base} lots had none" for i, y, *_ in rows[base:] if y > 0] if p == 0 else [])
    side = [0 if y == p else 1 if y > p else -1 for _, y, *_ in rows]
    for k in range(8, len(side)):
        if len(set(side[k - 8:k + 1])) == 1 and side[k]:
            out.append(f"{rows[k - 8][0]} to {rows[k][0]}: nine in a row {'above' if side[k] > 0 else 'below'} the average")
            break
    for k in range(5, len(rows)):
        six = [r[1] for r in rows[k - 5:k + 1]]
        if all(b > a for a, b in zip(six, six[1:])):
            out.append(f"{rows[k - 5][0]} to {rows[k][0]}: six in a row rising")
            break
    return p, rows, out or ["no signal; what is left is chance, or built into the process"]


def chart(path, title, center, rows):
    """A control chart as SVG."""
    w, h, left, top, bottom = 760, 260, 52, 34, 40
    most = max([0.05] + [r[1] for r in rows] + [r[3] for r in rows if r[3] is not None]) * 1.1
    x = lambda i: left + (w - left - 16) * (i + 0.5) / len(rows)
    y = lambda t: top + (h - top - bottom) * (1 - t / most)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" font-family="Arial, sans-serif" font-size="11"><rect width="{w}" height="{h}" fill="#fff"/><text x="{left}" y="18" font-size="13" font-weight="bold" fill="#14365d">{title}</text>']
    out += [f'<line x1="{left}" x2="{w - 16}" y1="{y(t):.1f}" y2="{y(t):.1f}" stroke="#e3e7ec"/><text x="{left - 6}" y="{y(t) + 4:.1f}" text-anchor="end" fill="#555">{t:.0%}</text>' for t in (0, most / 2, most)]
    if center is not None:
        out.append(f'<line x1="{left}" x2="{w - 16}" y1="{y(center):.1f}" y2="{y(center):.1f}" stroke="#2a7f62" stroke-width="1.5"/><text x="{w - 16}" y="{y(center) - 4:.1f}" text-anchor="end" fill="#2a7f62">average {center:.1%}</text>')
        out.append('<polyline fill="none" stroke="#b3541e" stroke-dasharray="5 4" points="' + " ".join(f"{x(i):.1f},{y(r[3]):.1f}" for i, r in enumerate(rows)) + '"/>')
    out.append('<polyline fill="none" stroke="#14365d" stroke-width="1.5" points="' + " ".join(f"{x(i):.1f},{y(r[1]):.1f}" for i, r in enumerate(rows)) + '"/>')
    out += [f'<circle cx="{x(i):.1f}" cy="{y(r[1]):.1f}" r="{5 if r[3] is not None and r[1] > r[3] else 3}" fill="{"#c0392b" if r[3] is not None and r[1] > r[3] else "#14365d"}"/>' for i, r in enumerate(rows)]
    step = max(1, len(rows) // 12)
    out += [f'<text x="{x(i):.1f}" y="{h - 16}" text-anchor="middle" fill="#555">{re.sub("[<>&]", "", rows[i][0])[:12]}</text>' for i in range(0, len(rows), step)]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n</svg>\n")


def hurry(v):
    """Do rushed releases cause more trouble? {rushed: (released, with a later event)}"""
    hit = {x for e in v.all("event").values() for x in e["lots"]}
    done_ = [lot for lot in v.all("lot").values() if lot["state"] == "released"]
    return {r: (sum(x["rushed"] == r for x in done_), sum(x["rushed"] == r and x["id"] in hit for x in done_)) for r in (True, False)}


# ---------- what comes next
def defects(v):
    """Every real defect that was found and settled, one for each lot and check."""
    out = {}
    for lot in v.all("lot").values():
        planted = seeded(v, lot)
        for (c, u), rows in live(v, lot).items():
            r = next((x["result"] for x in rows if x["settles"]), None) or (rows[0]["result"] if len({x["result"] for x in rows}) == 1 else None)
            if r == "fail" and (c, u) not in planted:
                out.setdefault((lot["id"], c), []).append(u)
    return out


def finding(v, lot, check, units):
    c = next(x for x in lot["checks"] if x["id"] == check)
    return {"fingerprint": digest([v.setting("project"), lot["id"], check])[:16], "rule": f"QC-{check}", "title": f"{lot['id']}: {c['check']} NOT MET for {'unit ' + ', '.join(units[:8]) if len(lot['units']) > 1 else lot['what']}"[:300], "file": lot["what"][:120], "line": 0}


def after(v):
    out, lots, seen = [], v.all("lot"), {}
    for (l, c), units in defects(v).items():
        lot = lots[l]
        seen.setdefault((lot["kind"], c), set()).add(l)
        home = lot["parts"][0] if lot["parts"] and c in ("CH-07", "CH-08", "CH-09", "CH-10") else "remediation:pull-request" if lot["kind"] == "change" else None
        out.append((f"{l} {c}", home, f"Defect in {len(units)} units; correct it, then resubmit the lot"))
    out += [(", ".join(sorted(x)), "corrective-action:root-cause", f"{c} failed in {len(x)} lots; find out why it keeps happening") for (_, c), x in seen.items() if len(x) > 2]
    for l, lot in lots.items():
        if lot["state"] == "released":
            out += [(l, "verification:independent", "Released; verify the change independently")] if lot["kind"] == "change" else []
            out += [(l, "validation:intended-use", "Released" + (" in a hurry" if lot["rushed"] else "") + "; compare what runs, and show that it works for the users")] if lot["kind"] in ("change", "hardware") else []
    out += [(i, "corrective-action:root-cause", "Something went wrong after a release; find the cause, and what would have prevented it") for i in v.all("event")]
    out += [(i, None, f"Overdue since {d['until']}: {d['what']}. {d['owner']} has to close it") for i, d in overdue(v).items()]
    for i, t in v.all("task").items():
        s, text = outlook(t)
        if s in ("overdue", "failed", "act now"):
            out.append((i, "corrective-action:root-cause" if s == "failed" else None, f"{t['task']}: {s}, {text}. {t['owner']} takes it"))
    for k in KINDS:
        s = signals(series(v, k), int(limits(v)["baseline"]))[2] if series(v, k) else []
        out += [(k, "corrective-action:root-cause", f"The process moved: {x}") for x in s if "too few" not in x and "no signal" not in x and "below" not in x]
    out += [(w, "quality-assurance:process", f"Found {k} of {n} planted mistakes; decide whether it keeps the role") for w, (n, k) in found(v).items() if "(" in w and n >= limits(v)["planted"] and 100 * k / n < limits(v)["found"]]
    return out


def next_steps(v, folder):
    with open(os.path.join(V.ROOT, "catalog.json"), encoding="utf-8") as fh:
        have = {c: s["name"] for s in json.load(fh)["skills"] for c in s["capabilities"]}
    lines, lots, bad = [], v.all("lot"), defects(v)
    for ids, cap, why in after(v):
        lines.append(f"{ids}  ->  {cap or 'a person'}" + (f" ({have[cap]})" if cap in have else " (no skill yet, a person takes it)" if cap else "") + f": {why}")
        key = tuple(ids.split(" "))
        lot = lots.get(key[0])
        if folder and cap and lot:
            f = finding(v, lot, key[1], bad[key]) if key in bad else {"fingerprint": lot["item"] or digest([v.setting("project"), lot["id"]])[:16], "rule": "QC-LOT", "title": f"{lot['id']}: {lot['what']}"[:300], "file": lot["what"][:120], "line": 0}
            exposure.keep_private(folder)
            path = os.path.join(folder, ".evidence.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"tool": "quality-control", "finding": f}, fh)
            sys.stdout, keep = io.StringIO(), sys.stdout
            try:
                chain.handoff(argparse.Namespace(evidence=path, needs=cap, reason=why, out=folder, no_wait=True))
            finally:
                sys.stdout = keep
                os.remove(path)
    return lines


@attribution.traced
def pass_on(v, out):
    """Lists that validation reads: approved changes, and events."""
    exposure.keep_private(out)
    lots = [x for x in v.all("lot").values() if x["state"] == "released" and x["kind"] in ("change", "hardware")]
    name = lambda x: "; ".join(STACK[p]["name"].split(" (")[0] for p in x["parts"])
    kind = {"planned": "change", "schedule": "change", "security event": "attack", "incident": "incident", "failure": "incident"}
    with open(os.path.join(out, "events-for-validation.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "kind", "what", "when", "where", "parts", "affects", "new"])
        for x in lots:
            w.writerow([f"QC-{x['id']}", kind[x["because"]], f"{x['what']} (released by quality control{', with a concession' if x['released']['concession'] else ''})", x["released"]["on"] + " 00:01", x["where"], name(x), "" if x["parts"] else "*", ""])
    with open(os.path.join(out, "changes-to-complete.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "place", "item", "change", "to_version", "to_sha256", "to_value", "approved_by", "approved_on", "done_by", "reason", "parts"])
        for x in lots:
            w.writerow([x["id"], "*", "", "changed", "", "", "", x["approved_by"], x["approved_on"], x["made_by"], x["what"], name(x)])
    return len(lots)


# ---------- report
@attribution.traced
def report(v, out):
    exposure.keep_private(out)
    cell = lambda x: str(x if x is not None else "").replace("|", "\\|").replace("\n", " ")
    bad, lots, debts, x = v.problems(), v.all("lot"), v.all("debt"), limits(v)
    judged = {i: judge(v, lot) for i, lot in lots.items()}
    late, count = overdue(v), {}
    for lot in lots.values():
        count[lot["state"]] = count.get(lot["state"], 0) + 1
    task = {i: (t, *outlook(t)) for i, t in v.all("task").items()}
    worry = {i: y for i, y in task.items() if y[1] in ("overdue", "failed", "act now")}
    page = [f"# Quality control report: {v.setting('project')}", "", f"{now()}. **{count.get('released', 0)} of {len(lots)} lots are released, {count.get('hold', 0)} on hold, {count.get('rejected', 0)} rejected. {len(late)} debts and {len(worry)} maintenance tasks need action.**", "",
            "| Lot | Kind | What | Made by | Because | Inspected | Defective units | State | Released by |", "|---|---|---|---|---|---|---|---|---|"]
    for i, lot in lots.items():
        c = judged[i][1]
        page.append(f"| {i} | {KINDS[lot['kind']]} | {cell(lot['what'])} | {cell(lot['made_by'])} | {lot['because']}{', rushed' if lot['rushed'] and lot['because'] == 'planned' else ''} | {cell(lot['why'])} | {c['critical']} critical, {c['major']} major, {c['minor']} minor | {lot['state']}{', round ' + str(lot['round']) if lot['round'] > 1 else ''} | {(lot.get('released') or {}).get('by', '')}{', with a concession' if (lot.get('released') or {}).get('concession') else ''} |")
    held = [(i, judged[i][0]) for i, lot in lots.items() if lot["state"] == "hold"]
    if held:
        page += ["", "## What holds them", ""] + [f"- **{i}:** {'; '.join(h) or 'nothing; it can be released'}" for i, h in held]
    page += ["", "## Left out for the schedule or an event", ""]
    page += (["| Debt | What | Protected until then by | Owner | Until | Allowed by | State |", "|---|---|---|---|---|---|---|"] + [f"| {i} | {cell(d['what'])} | {cell(d['instead'])} | {cell(d['owner'])} | {d['until']} | {cell(d['allowed_by'])} | {'closed on ' + d['paid']['on'] + ' by ' + d['paid']['by'] if d['paid'] else '**overdue**' if i in late else 'open'} |" for i, d in debts.items()]) if debts else ["Nothing."]
    h, ev = hurry(v), v.all("event")
    if any(n for n, _ in h.values()):
        page += ["", "| Released | Lots | With an event afterward |", "|---|---|---|"] + [f"| {'In a hurry or after an event' if r else 'As planned'} | {n} | {k} ({k / n:.0%}) |" for r, (n, k) in h.items() if n]
        page += ["", "Compare the two rows only when both have enough lots." if min(n for n, _ in h.values()) < 20 else "Both rows have 20 lots or more."]
    if ev:
        page += ["", "## Events after a release", "", "| Event | Date | What | Lots | Preventable | Maintenance that prevents it | Check that finds it |", "|---|---|---|---|---|---|---|"] + [f"| {i} | {e['on']} | {cell(e['what'])} | {', '.join(e['lots'])} | {e['preventable']} | {', '.join(e['prevented_by']) or '**not named yet**'} | {', '.join(e['found_by']) or '**not named yet**'} |" for i, e in ev.items()]
    page += ["", "## Maintenance", ""]
    if task:
        page += ["| Task | About | Subject | Phase | Kind | State | Outlook | Owner |", "|---|---|---|---|---|---|---|---|"] + [f"| {i}: {cell(t['task'])} | {t['about']} | {cell(t['subject'])} | {t['phase']} | {t['type']} | {'**' + s + '**' if i in worry else s} | {cell(text)} | {cell(t['owner'])} |" for i, (t, s, text) in task.items()]
        page += ["", "Nothing is planned for: " + ("; ".join(f"{ABOUT[a]} in {', '.join(p)}" for a, p in not_planned(v).items() if p) or "no gap in any phase") + "."]
    else:
        page += ["**No maintenance is planned.** Failures that could be prevented will come as events."]
    page += ["", "## Over time", ""]
    numbers = {}
    for k, name in KINDS.items():
        s = series(v, k)
        if s:
            center, rows, say = signals(s, int(x["baseline"]))
            chart(os.path.join(out, f"chart-{k}.svg"), f"{name}: share of defective units at the first inspection", center, rows)
            page += [f"### {name}", "", f"![Control chart](chart-{k}.svg)", ""] + [f"- {t}" for t in say] + [""]
            numbers[k] = {"average": center, "lots": s, "signals": say}
    if not numbers:
        page += ["No lot was inspected completely yet.", ""]
    seen = found(v)
    if seen:
        page += ["## Planted mistakes", "", "| Inspector | Planted | Found | Likely between | Meaning |", "|---|---|---|---|---|"]
        for w, (n, k) in seen.items():
            lo, hi = wilson(k, n)
            page.append(f"| {cell(w)} | {n} | {k} ({k / n:.0%}) | {lo:.0%} and {hi:.0%} | {'too few to tell' if n < x['planted'] else 'below the limit; a second inspector looks at everything' if 100 * k / n < x['found'] else 'meets the limit'} |")
        page += [""]
    page += ["## Who did what", "", f"- Checklists and limits approved by: {v.setting('lists_by') if v.setting('locked_lists') == lists_hash(v) else 'nobody yet'}", f"- Roles: inspector {role(v, 'inspector')}, second inspector {role(v, 'second')}, releaser {role(v, 'releaser')}",
             "- Inspectors: " + (", ".join(sorted({f"{r['who']} ({r['model']}, session {r['session']})" if r["by"] == "agent" else r["who"] for r in v.all("result").values()})) or "none") + ". What an AI says about its model and session is stated, not proven.", f"- History: {'complete, nothing was changed' if not bad else 'PROBLEM: ' + '; '.join(bad)}",
             "", "## Limits of this report", "", f"- A sample shows a risk, not a certainty. With these limits, a lot with {x['bad']:g}% defective units is accepted in at most {x['accept_bad']:g}% of cases.", "- A release means that the listed checks were met. It does not mean that the product is what the users need; validation looks at that.",
             "- A forecast is a straight line through past measurements. Sudden failures are not on it.", "- It is not a certificate, and not a permission to operate."]
    with open(os.path.join(out, "quality-report.md"), "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\n{3,}", "\n\n", "\n".join(page) + "\n"))
    with open(os.path.join(out, "quality-report.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "quality-control", "project": v.setting("project"), "generated": now(), "limits": x, "history_problems": bad, "lots": [dict(lot, held_by=judged[i][0], defects=judged[i][1]) for i, lot in lots.items()], "results": list(v.all("result").values()), "debts": debts, "events": ev,
                   "maintenance": {i: dict(t, state=s, outlook=text) for i, (t, s, text) in task.items()}, "numbers": numbers, "planted": {w: {"planted": n, "found": k} for w, (n, k) in seen.items()}, "planted_detail": planted_detail(v)}, fh, indent=2, ensure_ascii=False)
    with open(os.path.join(out, "quality-findings.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "quality-control", "results": [{"finding": finding(v, lots[l], c, u), "result": "confirmed"} for (l, c), u in defects(v).items()]}, fh, indent=2, ensure_ascii=False)
    return not held and not late and not worry and not bad and bool(lots), count, len(late), len(worry)


def push(v, poam, path, who, by):
    """Defects, overdue debts and maintenance that needs action become items on the POA&M. Results for known items are noted there."""
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    t, out, lots = Tracker(poam), [], v.all("lot")
    new = [(finding(v, lots[l], c, u), next(k["class"] for k in lots[l]["checks"] if k["id"] == c)) for (l, c), u in defects(v).items()]
    fake = lambda i, rule, title: {"fingerprint": digest([v.setting("project"), i])[:16], "rule": rule, "title": title[:300], "file": "quality control", "line": 0}
    new += [(fake(i, "QC-DEBT", f"{i}: {d['what']}, due {d['until']}, owner {d['owner']}"), d["class"]) for i, d in overdue(v).items()]
    new += [(fake(i, "QC-MAINTENANCE", f"{i}: {y['task']} ({y['subject']}) is {outlook(y)[0]}, {outlook(y)[1]}"), y["class"]) for i, y in v.all("task").items() if outlook(y)[0] in ("overdue", "failed", "act now")]
    for f, cls in new:
        r = t.seen(f, who, by, test_result="confirmed", suggested={"critical": "critical", "major": "high", "minor": "low"}[cls])
        out.append(f"{label(t.item(f['fingerprint'])['id'])}: {r}, {f['title'][:100]}")
    for i, lot in lots.items():
        if lot["item"] and lot["state"] in ("released", "rejected"):
            try:
                it = t.item(lot["item"])
                t.change(it, who, by, "quality-control", f"quality control: {lot['state']}", f"{i}, {lot[lot['state']]['by']} on {lot[lot['state']]['on']}", path)
                out.append(f"{label(it['id'])}: noted, {i} {lot['state']}")
            except Refused as exc:
                out.append(f"{i}: {exc}")
    return out


def main():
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
    cmd("policy").add_argument("set", nargs="*", metavar="KEY=VALUE")
    p = cmd("roles", ai_in_production=False)
    for x in ("inspector", "second", "releaser"):
        p.add_argument("--" + x, choices=("ai", "person"))
    cmd("checklists").add_argument("files", nargs="*")
    cmd("approve"); cmd("open", "file"); cmd("collect", poam=False, verification=False, validation=False)
    p = cmd("facts", "lot", repo=True, base=True, head=True, out=True); p.add_argument("--scope", nargs="+")
    p = cmd("record", "lot", "check", "unit", "result", observed=True, evidence=True); p.add_argument("--settle", action="store_true")
    cmd("results", "lot", "file"); cmd("skip", "lot", "check", reason=True, instead=True, owner=True, until=True); cmd("pay", "debt", observed=True, evidence=True)
    cmd("release", "lot", concession=False, owner=False, until=False); cmd("reject", "lot", reason=True); cmd("resubmit", "lot", reason=True)
    cmd("plant", "file"); cmd("unplant", "lot"); cmd("events", "file"); cmd("maintenance", "file")
    p = cmd("done", "task", observed=True, evidence=True, on=False); p.add_argument("result", choices=("pass", "fail"))
    p = cmd("measure", "task", evidence=True, on=False); p.add_argument("value", type=float)
    for x in ("todo", "status", "audit"):
        sub.add_parser(x)
    p = sub.add_parser("report"); p.add_argument("--out", required=True)
    p = sub.add_parser("next"); p.add_argument("--handoffs")
    p = sub.add_parser("pass-on"); p.add_argument("--out", required=True)
    cmd("push", poam=True, report=True)
    a = attribution.parse(ap)
    v = None
    try:
        v = Record(a.db, a.do == "init")
        by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if by == "agent" and a.do in ("policy", "roles", "approve", "skip", "plant", "unplant"):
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
    if a.do == "init":
        v.setting("project", a.project)
        if not v.setting("salt"):
            v.setting("salt", os.urandom(16).hex())
            v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. Keep it private and backed up.")
    elif a.do == "policy":
        new = json.loads(v.setting("limits") or "{}")
        for x in a.set:
            k, _, y = x.partition("=")
            if k not in LIMITS:
                raise Refused(f"unknown limit {k}; choose from {', '.join(LIMITS)}")
            new[k] = float(y)
        merged = {k: d for k, (d, _) in LIMITS.items()} | new
        if not 0 <= merged["good"] < merged["bad"] <= 100 or not all(0 < merged[k] < 50 for k in ("reject_good", "accept_bad")) or min(merged.values()) < 0:
            raise Refused("good must be smaller than bad, and both risks between 0 and 50 percent")
        if a.set:
            v.setting("limits", json.dumps(new))
            v.log(a.by, "person", "limits set", "", new)
        for k, y in limits(v).items():
            print(f"{k:<12} {y:g}   {LIMITS[k][1]}")
    elif a.do == "roles":
        d = json.loads(v.setting("roles") or "{}")
        d.update({k: getattr(a, k) for k in ("inspector", "second", "releaser") if getattr(a, k)})
        if a.ai_in_production:
            if words(a.ai_in_production) < 4:
                raise Refused("allowing AIs to release into production needs a reason that says when, and how it is stopped")
            d["production"] = a.ai_in_production
        v.setting("roles", json.dumps(d))
        v.log(a.by, "person", "roles given", "", d)
        print(", ".join(f"{k}: {role(v, k)}" for k in ("inspector", "second", "releaser")) + ". A person releases safety, a hurry and what had skipped checks")
    elif a.do == "checklists":
        print(f"Recorded: {', '.join(lists(v, a.files, a.by, by))}. A person approves them with approve")
    elif a.do == "approve":
        if not v.all("checklist"):
            raise Refused("there is no checklist yet")
        v.setting("locked_lists", lists_hash(v))
        v.setting("lists_by", a.by)
        v.log(a.by, "person", "checklists approved", "", {"hash": lists_hash(v)})
        print(f"{sum(map(len, v.all('checklist').values()))} checks in {len(v.all('checklist'))} checklists, and the limits, are approved and locked")
    elif a.do in ("open", "collect"):
        ready(v)
        rows = [open_lot(v, r, a.by, by, os.path.basename(a.file)) for r in table(a.file, "lots", "id", "kind", "what", "made_by")] if a.do == "open" else collect(v, a, by)
        for lot in rows:
            print(f"{lot['id']}: on hold. {len(lot['checks'])} checks, {lot['why']}, at most {lot['major_limit']} units with major defects" + (", RUSHED" if lot["rushed"] else "") + (", SAFETY" if lot["safety"] else ""))
        print("" if rows else "nothing new")
    elif a.do == "facts":
        ready(v)
        for x, c in facts(v, a, by):
            print(f"{x['result']:<5} {x['check']}  {x['observed']}")
    elif a.do in ("record", "results"):
        ready(v)
        lot = lot_of(v, a.lot)
        if a.do == "record":
            record(v, lot, a.check, a.unit, a.result, a.observed, a.evidence, a, by, a.settle)
        else:
            rows = table(a.file, "results", "check", "unit", "result", "observed", "evidence")
            base = os.path.dirname(os.path.abspath(a.file))
            for r in rows:
                record(v, lot, r["check"], r["unit"], r["result"].lower(), r["observed"], r["evidence"] if os.path.isabs(r["evidence"]) else os.path.join(base, r["evidence"]), a, by)
            print(f"{len(rows)} results")
        hold, count = judge(v, lot)
        print(f"{a.lot}: " + ("; ".join(hold) or "nothing holds it any more"))
    elif a.do == "skip":
        skip(v, a)
        print(f"{a.lot}-{a.check} is a debt of {a.owner} until {a.until}. After that it holds back every release there")
    elif a.do == "pay":
        pay(v, a, by)
        print(f"{a.debt} is closed")
    elif a.do == "release":
        lot = release(v, a, by)
        print(f"{a.lot} is released" + (" with a concession, which is a debt now" if a.concession else ""))
    elif a.do == "reject":
        reject(v, a, by)
        print(f"{a.lot} is rejected. Correct it, then use resubmit")
    elif a.do == "resubmit":
        print(f"{a.lot}: round {resubmit(v, a, by)['round']}, every unit is inspected again")
    elif a.do == "plant":
        plant(v, a.file, a.by)
        print("Planted. Do not tell the inspectors which ones, and tell people beforehand that this is done")
    elif a.do == "unplant":
        n = 0
        for i, s in v.all("seed").items():
            if s["lot"] == a.lot and not s["removed"]:
                v.put("seed", i, dict(s, removed=True), a.by, by, "planted mistake taken out")
                n += 1
        print(f"{n} taken out of {a.lot}")
    elif a.do == "events":
        print(f"{', '.join(events(v, a.file, a.by, by)) or 'nothing new'}. Name what would have prevented and found each one")
    elif a.do == "maintenance":
        print(f"{tasks(v, a.file, a.by, by)} tasks recorded. Nothing is planned for: " + ("; ".join(f"{ABOUT[k]} in {', '.join(p)}" for k, p in not_planned(v).items() if p) or "no gap"))
    elif a.do in ("done", "measure"):
        t, result = done(v, a, by, a.value if a.do == "measure" else None)
        print(f"{a.task}: {result}. {': '.join(outlook(t))}")
    elif a.do == "status":
        for i, lot in v.all("lot").items():
            c = judge(v, lot)[1]
            print(f"{i:<20}  {lot['state']:<9} {lot['kind']:<9} {'rushed ' if lot['rushed'] else ''}{c['critical']} critical, {c['major']} major, {c['minor']} minor   {lot['what'][:70]}")
        for i, t in v.all("task").items():
            print(f"{i:<20}  {': '.join(outlook(t))}   {t['task'][:70]}")
    elif a.do == "todo":
        for i, lot in v.all("lot").items():
            if lot["state"] == "hold":
                print(f"{i}\n    " + ("\n    ".join(judge(v, lot)[0]) or "release it, or reject it"))
                have = live(v, lot)
                for c in lot["checks"]:
                    left = [u for u in lot["sample"] if not have.get((c["id"], u))]
                    if left and f"{i}-{c['id']}" not in v.all("debt"):
                        print(f"      {c['id']} [{c['class']}] {c['check']}. Limit: {c['limit']}. {c['how']}" + (f". Units {', '.join(left[:12])}{' and more' if len(left) > 12 else ''}" if len(lot["units"]) > 1 else ""))
        for i, d in v.all("debt").items():
            if not d["paid"]:
                print(f"{i}: {d['what']}. {d['owner']}, until {d['until']}{', OVERDUE' if i in overdue(v) else ''}")
        for i, t in v.all("task").items():
            if outlook(t)[0] != "ok":
                print(f"{i}: {t['task']}. {t['owner']}, {': '.join(outlook(t))}")
    elif a.do == "audit":
        bad = v.problems()
        print("\n".join(bad) or "The history is complete, and every lot, result, debt, task and evidence file matches it")
        return int(bool(bad))
    elif a.do == "report":
        good, count, late, worry = report(v, a.out)
        print(f"{a.out}/quality-report.md and .json: " + ", ".join(f"{n} {s}" for s, n in sorted(count.items())) + f", {late} overdue debts, {worry} maintenance tasks need action")
        return 0 if good else 1
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "nothing to hand over")
    elif a.do == "pass-on":
        print(f"{pass_on(v, a.out)} released changes. Give {a.out}/events-for-validation.csv to validation, and fill in the items of changes-to-complete.csv")
    elif a.do == "push":
        print("\n".join(push(v, a.poam, a.report, a.by, by)) or "nothing for the POA&M")
    return 0


if __name__ == "__main__":
    sys.exit(main())
