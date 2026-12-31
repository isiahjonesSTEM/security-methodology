#!/usr/bin/env python3
"""Verify, independently, the work of other skills, other AIs and people: requirements, findings, fixes, tests and decisions.

  verify.py --db v.db init --project NAME
  verify.py --db v.db collect [--requirements FILE ...] [--poam poam.db [--only-unsettled]] [--work FILE ...] [--gaps-of SKILL ...]
                              [--handoffs FOLDER]
  verify.py --db v.db compare OURS THEIRS                      two finding lists; each difference becomes a claim
  verify.py --db v.db questions --out FOLDER                   what to ask the person, and a plan form to fill in
  verify.py --db v.db roles --by PERSON [--approver ai|person] [--tester ai|person] [--reviewer ai|person] [--claims CLAIM ...]
                            [--ai-in-production REASON]        a person gives roles to AIs, or keeps them
  verify.py --db v.db plan FILE --by NAME                      record the filled-in plan
  verify.py --db v.db approve --by NAME [--reason TEXT] [--role ROLE]       approve the plan and lock it
  verify.py --db v.db run [CLAIM ...] --by NAME [--second] [--repo PATH] --out FOLDER
  verify.py --db v.db record CHECK pass|fail|inconclusive --observed TEXT --evidence FILE --by NAME
  verify.py --db v.db todo                                     who has to do what now
  verify.py --db v.db review CLAIM [CLAIM ...] accept|repeat|reject --by NAME [--reason TEXT] [--quote TEXT] [--role ROLE]
  verify.py --db v.db signoff --by PERSON [--reason TEXT]      the person in the loop signs the whole run
  verify.py --db v.db status | audit
  verify.py --db v.db next [--handoffs FOLDER]                 which skill or person comes next for each claim
  verify.py --db v.db report --out FOLDER
  verify.py --db v.db push --poam poam.db --report FILE --by NAME     put the results on the POA&M

An AI adds --agent --model MODEL --session ID --why REASON to every step, or it is refused. People add --by, --why and --where.

A claim is one statement that is true or false, such as "the fix for PL-0004 removes the defect". A check is one way to
find out. The roles are planner, approver, tester, second tester and reviewer. AIs can hold all of them, so that large
numbers can be done, if a person said so. No one, AI or person, holds two roles for the same claim, or checks their own work.
At least one person is in the loop: they give the roles, get what the AIs cannot settle, and sign the run.

Earlier results stay hidden until the verifier recorded its own. Every step is saved at once to one SQLite file, with a
history that can be added to but not edited. Standard library and git only.
Exit codes: 0 = done, 1 = refused or a problem was found, 2 = error.
"""
import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path[:0] = [os.path.join(ROOT, "Workflow_and_Traceability", x) for x in ("poam-and-traceability/scripts", "exposure-guard", "gap-closure", "skill-chaining", "attribution")]
try:
    import attribution  # noqa: E402    who, what, when, where, how and why
    import chain        # noqa: E402
    import exposure     # noqa: E402
    import gaps         # noqa: E402
    from tracker import Refused, Tracker, label, now, places, production, same, sha     # noqa: E402
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the Workflow_and_Traceability folder of the same catalog. Get the whole catalog.")

LEVELS = {"fresh-session": "The same AI model may do it, in a new session that did not see the earlier work", "other-model": "Another AI model, from another maker",
          "other-person": "People only: someone who did not find, fix or test it", "other-organization": "People only: someone from another department or company"}
METHODS = {"test": "Run it and compare the result", "analysis": "Work it out, with the calculation shown", "inspection": "Look at it and compare with the criterion", "demonstration": "Show it working in front of a person"}
CASES = ("normal", "limit", "negative", "fault")
KINDS = {"requirement": "Requirement", "security": "Security requirement", "safety": "Safety requirement", "fix": "Fix from another skill", "finding": "Finding that needs a second look",
         "work": "Work done by a person or another AI", "decision": "Decision that was made", "place": "Fix reported as in place", "gap": "Gap another skill left", "difference": "Difference between two analyses"}
ROLES = ("approver", "tester", "reviewer")
AI_REPEATS = 2      # how often AIs may ask for a repeat of one claim before a person has to look
RESULTS = ("pass", "fail", "inconclusive")
SECURITY_ID = re.compile(r"^(SR|CR|EDR|HDR|NDR|SAR)\s?\d+\.\d+(\s?(RE|\()\s?\(?\d+\)?)?$|^(SM|SR|SD|SI|SVV|DM|SUM|SG)-\d+$", re.I)
VAGUE = re.compile(r"\b(adequate\w*|appropriate\w*|as needed|as required|if possible|where possible|user[- ]friendly|easy|easily|fast|quick\w*|robust\w*|reasonabl\w*|sufficient\w*|suitabl\w*|timely|minimi[sz]e|maximi[sz]e|optimal\w*|state of the art|best practice\w*|normal(?:ly)?|usually|and/or|etc\.?|several|some|many|TBD|TBC|to be (?:defined|decided|confirmed))\b", re.I)
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS claims(id TEXT PRIMARY KEY, kind TEXT, claim TEXT, source TEXT, priority TEXT, made_by TEXT, earlier TEXT, item TEXT, rule TEXT,
  concerns TEXT, independence TEXT, made_by_model TEXT, criterion TEXT, state TEXT, reviewed_by TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS checks(id TEXT PRIMARY KEY, claim TEXT, spec TEXT, repeat_by_person INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS results(n INTEGER PRIMARY KEY AUTOINCREMENT, chk TEXT, plan TEXT, at TEXT, who TEXT, kind TEXT, model TEXT, session TEXT, result TEXT, observed TEXT, evidence TEXT, evidence_sha256 TEXT, live INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS history(n INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, who TEXT, kind TEXT, action TEXT, about TEXT, detail TEXT, previous TEXT, hash TEXT);
CREATE TRIGGER IF NOT EXISTS history_no_edit BEFORE UPDATE ON history BEGIN SELECT RAISE(ABORT, 'history cannot be edited'); END;
CREATE TRIGGER IF NOT EXISTS history_no_delete BEFORE DELETE ON history BEGIN SELECT RAISE(ABORT, 'history cannot be deleted'); END;
"""
SKILL_OF = (("CPP-", "defect-testing:cpp"), ("C-", "defect-testing:c"), ("PY-", "defect-testing:python"), ("JAVA-", "defect-testing:java"), ("JS-", "defect-testing:nodejs"), ("CS-", "defect-testing:dotnet"), ("VB-", "defect-testing:vba"), ("SH-", "defect-testing:shell"), ("GO-", "defect-testing:go"), ("KT-", "defect-testing:kotlin"), ("SQL-", "defect-testing:sql"))
digest = lambda x: hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()
words = lambda t: len(str(t or "").split())


class Record:
    def __init__(self, path, create=False):
        if not create and not os.path.exists(path):
            raise Refused(f"{path} does not exist; run init first")
        new = not os.path.exists(path)
        self.db = sqlite3.connect(path, timeout=20, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        if "run" not in {r["name"] for r in self.db.execute("PRAGMA table_info(history)")}:
            self.db.execute("ALTER TABLE history ADD COLUMN run TEXT")
        self.folder = os.path.dirname(os.path.abspath(path))
        if new and os.name == "posix":
            os.chmod(path, 0o600)

    def setting(self, key, value=None):
        if value is not None:
            self.db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (key, value))
            return value
        row = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def log(self, who, kind, action, about="", detail=""):
        if not (who or "").strip():
            raise Refused("a name is needed: who did this?")
        last = self.db.execute("SELECT hash FROM history ORDER BY n DESC LIMIT 1").fetchone()
        row = [now(), who.strip(), kind, action, about, detail if isinstance(detail, str) else json.dumps(detail, sort_keys=True), last["hash"] if last else "start"]
        run = attribution.note(who, kind)
        self.db.execute("INSERT INTO history(at,who,kind,action,about,detail,previous,run,hash) VALUES(?,?,?,?,?,?,?,?,?)", row + [run, digest(row + ([run] if run else []))])

    def audit(self):
        previous, bad = "start", []
        for r in self.db.execute("SELECT * FROM history ORDER BY n"):
            row = [r[k] for k in ("at", "who", "kind", "action", "about", "detail", "previous")] + ([r["run"]] if r["run"] else [])
            if r["previous"] != previous or r["hash"] != digest(row):
                return [f"history entry {r['n']} was changed, or one before it is missing"]
            previous = r["hash"]
        said = {}
        for r in self.db.execute("SELECT about, detail FROM history WHERE action='result' ORDER BY n"):
            said.setdefault(r["about"], []).append(json.loads(r["detail"]))
        have = {}
        for r in self.db.execute("SELECT * FROM results ORDER BY n"):
            have.setdefault(r["chk"], []).append({k: r[k] for k in ("result", "observed", "evidence_sha256", "who", "model", "session")})
        for k in set(said) | set(have):
            if said.get(k) != have.get(k):
                bad.append(f"the results of {k} do not match the history")
        locked = self.setting("locked")
        if locked and locked != self.plan_hash():
            bad.append("the plan was changed after it was approved")
        for c in self.claims():
            r = self.db.execute("SELECT who, detail FROM history WHERE action='review' AND about=? ORDER BY n DESC LIMIT 1", (c["id"],)).fetchone()
            if c["reviewed_by"] and not (r and r["who"] == c["reviewed_by"]):
                bad.append(f"{c['id']}: the review is not in the history")
        for r in self.db.execute("SELECT DISTINCT evidence, evidence_sha256 FROM results WHERE live=1 AND evidence IS NOT NULL"):
            if not os.path.exists(r["evidence"]):
                bad.append(f"evidence file {r['evidence']} is missing")
            elif sha(r["evidence"]) != r["evidence_sha256"]:
                bad.append(f"evidence file {r['evidence']} was changed after it was recorded")
        return bad

    # ---------- reading
    def claims(self, ids=None):
        rows = self.db.execute("SELECT * FROM claims ORDER BY CASE priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id").fetchall()
        if ids:
            lost = set(ids) - {r["id"] for r in rows}
            if lost:
                raise Refused(f"no claim {', '.join(sorted(lost))}")
            rows = [r for r in rows if r["id"] in ids]
        return rows

    def checks(self, claim):
        return [dict(json.loads(r["spec"]), id=r["id"], repeat=bool(r["repeat_by_person"])) for r in self.db.execute("SELECT * FROM checks WHERE claim=? ORDER BY id", (claim,))]

    def results(self, check, kind=None):
        rows = self.db.execute("SELECT * FROM results WHERE chk=? AND live=1 ORDER BY n", (check,)).fetchall()
        return [r for r in rows if kind in (None, r["kind"])]

    def plan_hash(self):
        return digest([[dict(r) for r in self.db.execute("SELECT id, claim, independence, made_by_model, criterion FROM claims WHERE criterion IS NOT NULL ORDER BY id")],
                       [dict(r) for r in self.db.execute("SELECT * FROM checks ORDER BY id")]])

    # ---------- who may do what
    def role(self, name, claim=None):
        """'ai' when a person gave this role to AIs, else 'person'."""
        d = json.loads(self.setting("roles") or "{}")
        return d.get("claims", {}).get(claim, {}).get(name) or d.get(name) or "person"

    def people_did(self, claim):
        """Did a person hold a role for this claim?"""
        if any(self.results(k["id"], "person") for k in self.checks(claim)):
            return True
        row = self.db.execute("SELECT kind FROM history WHERE action='review' AND about=? ORDER BY n DESC LIMIT 1", (claim,)).fetchone()
        return bool(row and row["kind"] == "person")

    # ---------- what has to be true
    def add(self, id, kind, claim, source, who="tool", **more):
        have = self.db.execute("SELECT * FROM claims WHERE id=?", (id,)).fetchone()
        if have and have["claim"] == claim.strip():
            return 0
        if have:            # the requirement or item changed, so what was verified before no longer counts
            self.db.execute("UPDATE results SET live=0 WHERE chk LIKE ?", (id + "/%",))
            self.db.execute("DELETE FROM checks WHERE claim=?", (id,))
            self.db.execute("DELETE FROM claims WHERE id=?", (id,))
            self.setting("locked", "")
            self.log(who, "tool", "claim changed", id, {"before": have["claim"], "after": claim.strip(), "source": source})
            print(f"CHANGED {id}: earlier results no longer count, and the plan needs a new approval")
        row = {"id": id, "kind": kind, "claim": claim.strip(), "source": source, "priority": more.get("priority") or "medium", "made_by": more.get("made_by"), "earlier": more.get("earlier"),
               "item": more.get("item"), "rule": more.get("rule"), "concerns": more.get("concerns"), "state": "open"}
        self.db.execute(f"INSERT INTO claims({','.join(row)}) VALUES({','.join('?' * len(row))})", list(row.values()))
        if not have:
            self.log(who, "tool", "claim added", id, {"claim": row["claim"], "source": source})
        return 1


def concerns(text):
    """What makes a requirement hard to verify."""
    out = []
    vague = sorted({m.lower() for m in VAGUE.findall(text)})
    if vague:
        out.append("not measurable: " + ", ".join(vague))
    if len(re.findall(r"\b(shall|must)\b", text, re.I)) > 1:
        out.append("more than one requirement in one text; split it")
    if not re.search(r"\b(shall|must|will|should|has to|needs? to)\b", text, re.I):
        out.append("does not say what must be true")
    if words(text) < 4:
        out.append("too short to check")
    return "; ".join(out) or None


def read_requirements(path):
    """CSV or JSON with columns, or text with one requirement per line that starts with its ID."""
    with open(path, encoding="utf-8-sig") as fh:
        body = fh.read()
    if path.lower().endswith(".json"):
        d = json.loads(body)
        rows = d if isinstance(d, list) else d.get("requirements", [])
    elif path.lower().endswith((".csv", ".tsv")):
        rows = list(csv.DictReader(io.StringIO(body), delimiter="\t" if path.lower().endswith(".tsv") else ","))
    else:
        rows = [{"id": m[1], "text": m[2]} for m in re.finditer(r"^\s*(?:[-*#|]\s*)*\[?([A-Z][A-Za-z]*[-_ ]?[A-Z0-9.]*\d[\w.()-]*(?:\s?RE\s?\(?\d+\)?)?)\]?\s*[:|.)-]?\s+(\S.*?)\s*\|?\s*$", body, re.M)]
    out = []
    for r in rows:
        r = {str(k).strip().lower().replace(" ", "_"): str(v).strip() for k, v in r.items() if k and v is not None}
        id_, text = r.get("id") or r.get("requirement_id") or r.get("req_id") or r.get("number") or "", r.get("text") or r.get("requirement") or r.get("description") or r.get("statement") or ""
        kind = (r.get("kind") or r.get("type") or "").lower()
        if "safety" in kind or r.get("sil"):
            kind = "safety"
        elif "security" in kind or SECURITY_ID.match(id_):
            kind = "security"
        else:
            kind = "requirement"
        out.append({"id": id_, "text": text, "kind": kind, "priority": (r.get("priority") or "").lower() or ("high" if kind == "safety" else None), "level": r.get("level") or r.get("security_level") or r.get("sl") or r.get("sil")})
    return out


def collect(v, a):
    n = {}

    def add(*x, **k):
        n[x[1]] = n.get(x[1], 0) + v.add(*x, **k)
    for path in a.requirements or []:
        rows = read_requirements(path)
        if not rows:
            raise Refused(f"{path}: no requirement was understood. Use a CSV with the columns id and text, or one line per requirement that starts with its ID")
        ids = [r["id"] for r in rows]
        if not all(ids) or len(set(ids)) != len(ids):
            twice = sorted({i for i in ids if ids.count(i) > 1 and i})
            raise Refused(f"{path}: " + (f"used twice: {', '.join(twice[:5])}" if twice else "a requirement has no ID") + ". Every requirement needs its own ID, or nobody can trace it")
        for r in rows:
            add(r["id"], r["kind"], r["text"] or "(the text is missing)", f"{os.path.basename(path)} sha256 {sha(path)[:12]}" + (f", level {r['level']}" if r["level"] else ""), priority=r["priority"], concerns=concerns(r["text"]))
    if a.poam:
        t = Tracker(a.poam)
        for it in t.items():
            past, base = t.db.execute("SELECT * FROM history WHERE item=? ORDER BY n", (it["id"],)).fetchall(), f"({it['title']}, {it['file']}:{it['line']})"
            by = lambda *acts: ", ".join(sorted({h["who"] for h in past if h["action"].startswith(acts) and h["kind"] != "tool"})) or None
            src, more = f"POA&M {os.path.basename(a.poam)}", {"priority": it["severity"], "item": it["fingerprint"], "rule": it["rule"]}
            for end, kind, say, made, settled in claims_for(it, past, by):
                if not (settled and a.only_unsettled):
                    add(label(it["id"]) + end, kind, f"{say} {base}", src, made_by=made, earlier=f"status {it['status']}, earlier test {it['test_result'] or 'none'}" + (f", tested by {it['tester']}" if it["tester"] else ""), **more)
    for path in a.work or []:
        for r in read_work(path):
            add(r["id"], "work", f"The result reported for this work is right: {r['work']}", os.path.basename(path), priority=r["priority"], made_by=r["who"], earlier=f"reported result: {r['result'] or 'none given'}")
    for name in a.gaps_of or []:
        if name not in gaps.folders():
            raise Refused(f"unknown skill {name}; choose from {', '.join(gaps.folders())}")
        for g in gaps.load(gaps.folders()[name])["gaps"]:
            if not g.get("closed"):
                add(g["id"], "gap", f"What {name} does not cover was checked in another way for this project: {g['missing']}", f"GAPS.md of {name}")
    for name in sorted(os.listdir(a.handoffs)) if a.handoffs else []:
        if name.endswith(".json"):
            with open(os.path.join(a.handoffs, name), encoding="utf-8") as fh:
                h = json.load(fh)
            if h.get("needs") == "verification:independent":
                f = h["finding"]
                add(f"HO-{f['fingerprint'][:8]}", "fix", f"The fix removes the defect and changes nothing else ({f['title']}, {f['file']}:{f['line']})", f"handoff from {h['from_skill']}", made_by=h["from_skill"], item=f["fingerprint"], rule=f.get("rule"))
    v.log("tool", "tool", "collected", "", n)
    return n


def claims_for(it, past, by):
    """Everything on the POA&M that somebody, a skill, an AI or a person, says about one item: (suffix, kind, claim, who, settled)."""
    out, did = [], [h["action"] for h in past]
    found, fixed = by("found", "test passed", "test failed"), by("found", "fix proposed", "fix applied", "fix merged", "test passed")
    if it["status"] in ("fixed", "final_review", "closed"):
        own = it["tester"] and same(it["tester"], it["fixer"])
        out.append(("", "fix", "The fix removes the defect and changes nothing else" if it["status"] != "closed" else "The fix still holds" + ("; it was tested by the one who made it" if own else ""), fixed or found, it["status"] == "closed" and not own))
    elif not it["seen"]:
        out.append(("", "finding", "The finding is really gone, and not only hidden from the scanner", found, False))
    elif it["test_result"] == "not_reproduced":
        out.append(("", "finding", "This is not a defect", found, False))
    else:
        out.append(("", "finding", "This is a real defect, and it is described correctly", found, it["test_result"] == "confirmed"))
    if it["status"] in ("deferred", "risk_accepted"):
        out.append(("-DECISION", "decision", f"The reason for {'waiting' if it['status'] == 'deferred' else 'accepting the risk'} was right and is still true", by("deferred", "risk accepted"), False))
    if "fix rejected" in did and it["status"] == "open":
        out.append(("-REJECTED", "decision", "The reason for rejecting the proposed fix is right", by("fix rejected"), False))
    if it["applied_in"]:
        out.append(("-PLACE", "place", f"The approved fix is really in place in {it['applied_in']}", by("applied in"), it["status"] == "closed"))
    return out


def read_work(path):
    """Work to verify that is not on the POA&M: a review, a checklist, a test record, an assessment. CSV or JSON."""
    with open(path, encoding="utf-8-sig") as fh:
        body = fh.read()
    rows = json.loads(body) if path.lower().endswith(".json") else list(csv.DictReader(io.StringIO(body)))
    rows = [{str(k).strip().lower().replace(" ", "_"): str(x or "").strip() for k, x in r.items() if k} for r in (rows if isinstance(rows, list) else rows.get("work", []))]
    for r in rows:
        lack = [k for k in ("id", "work", "who") if not r.get(k)]
        if lack:
            raise Refused(f"{path}: {r.get('id') or 'a row'} has no {', '.join(lack)}. Without a name nobody can tell who may verify it")
    if not rows or len({r["id"] for r in rows}) != len(rows):
        raise Refused(f"{path}: " + ("an ID is used twice" if rows else "is empty; use the columns id, work, who, result, priority"))
    return [{"id": r["id"], "work": r["work"], "who": r["who"], "result": r.get("result"), "priority": r.get("priority", "").lower() or None} for r in rows]


# ---------- a second analysis
def read_findings(path):
    with open(path, encoding="utf-8-sig") as fh:
        body = fh.read()
    if path.lower().endswith((".csv", ".tsv")):
        rows = [{k.strip().lower(): v for k, v in r.items() if k} for r in csv.DictReader(io.StringIO(body), delimiter="\t" if path.lower().endswith(".tsv") else ",")]
        return [{"file": r.get("file") or r.get("path") or "", "line": int(float(r.get("line") or 0)), "title": r.get("title") or r.get("message") or r.get("rule") or "", "rule": r.get("rule") or ""} for r in rows]
    d = json.loads(body)
    if "runs" in d:         # SARIF, which most analyzers can write
        out = []
        for run in d["runs"]:
            for r in run.get("results", []):
                p = (r.get("locations") or [{}])[0].get("physicalLocation", {})
                out.append({"file": p.get("artifactLocation", {}).get("uri", "").removeprefix("file://"), "line": p.get("region", {}).get("startLine", 0), "title": r.get("message", {}).get("text", "")[:160], "rule": r.get("ruleId", "")})
        return out
    rows = d.get("findings") or [r["finding"] for r in d.get("results", []) or d.get("fix_order", [])]
    return [{k: f.get(k) for k in ("file", "line", "title", "rule", "fingerprint")} for f in rows]


def compare(v, ours, theirs, near=3):
    a, b = read_findings(ours), read_findings(theirs)
    end = lambda x, y: x.replace("\\", "/").lstrip("./").endswith(y.replace("\\", "/").lstrip("./")) or y.replace("\\", "/").lstrip("./").endswith(x.replace("\\", "/").lstrip("./"))
    left, both, only = list(b), 0, []
    for f in a:
        hit = next((g for g in left if f["file"] and g["file"] and end(f["file"], g["file"]) and abs((f["line"] or 0) - (g["line"] or 0)) <= near), None)
        if hit:
            both += 1
            left.remove(hit)
        else:
            only.append(f)
    for f in left:
        id_ = "DIFF-" + digest([f["file"], f["line"], f["title"]])[:8]
        v.add(id_, "difference", f"The other analysis is wrong here, and there is no defect ({f['title']}, {f['file']}:{f['line']})", f"only in {os.path.basename(theirs)}", rule=f["rule"], priority="high")
    v.log("tool", "tool", "compared", "", {"both": both, "only_ours": len(only), "only_theirs": len(left)})
    return both, only, left


# ---------- the plan
def questions(v, out):
    rows = [c for c in v.claims() if c["state"] == "open"]
    page = [f"# Verification: questions for you ({v.setting('project')})", "", "You are the person in the loop. The AIs can do the work, but nothing starts until you answered these.", "",
            "1. **What is missing from this list?** A requirement, a risk or a piece of work that is not here will not be verified.",
            "2. **Which roles do you give to AIs?** For each role, or for groups of claims: `ai` or `person`.",
            "   - Approver: checks the plan against the questions in the guide, and locks it.", "   - Second tester: repeats the chosen checks without knowing the first result.", "   - Reviewer: reads the evidence and accepts it, asks for a repeat, or rejects it.",
            "   - Every role needs its own AI session. Safety claims are approved and accepted by a functional safety person.",
            "3. **How independent must the check be?** For each claim, or for groups:"]
    page += [f"   - `{k}`: {t}" for k, t in LEVELS.items()]
    page += ["4. **When is each claim true?** Agree on the exact result before anyone looks. Not \"works\", but \"refuses a length above 32 with error 2\".",
             "5. **Where may it run?** Never in production, unless you allow that for a claim, with a reason.", "6. **How many checks get a second tester?** Always what failed, and every safety and critical claim. Of the rest, a share you choose: 10% is a start.",
             "7. **Who signs the whole run at the end?** That is a person, once, for any number of claims.", "", "## Claims", "", "| ID | Kind | Claim | Work of | From | Priority | Look at this first |", "|---|---|---|---|---|---|---|"]
    cell = lambda x: str(x or "").replace("|", "\\|").replace("\n", " ")
    page += [f"| {c['id']} | {KINDS[c['kind']]} | {cell(c['claim'])} | {cell(c['made_by'])} | {cell(c['source'])} | {c['priority']} | {cell(c['concerns'])} |" for c in rows]
    hidden = sum(bool(c["earlier"]) for c in rows)
    if hidden:
        page += ["", f"Earlier results exist for {hidden} of these. They stay hidden until the verifier recorded its own."]
    form = {"repeat_share": 10, "claims": [{"id": c["id"], "claim": c["claim"], "independence": "", "made_by": c["made_by"], "made_by_model": "", "criterion": "", "production_allowed_reason": "",
                                          "checks": [{"case": "normal", "method": "test", "steps": "", "command": "", "expect": "", "control": "", "environment": "test", "differs_from_earlier_test": ""}]} for c in rows]}
    exposure.keep_private(out)
    for name, text in (("verification-questions.md", "\n".join(page) + "\n"), ("verification-plan.json", json.dumps(form, indent=2, ensure_ascii=False) + "\n")):
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    return len(rows)


def plan_problems(c, p):
    out, name = [], c["id"]
    if p.get("independence") not in LEVELS:
        out.append(f"{name}: a person has to choose the independence: {', '.join(LEVELS)}")
    if p.get("independence") == "other-model" and not (p.get("made_by_model") or "").strip():
        out.append(f"{name}: say which model did the earlier work, or nobody can tell that this is another one")
    said = p.get("criterion") or ""
    if words(said) < 4:
        out.append(f"{name}: the criterion is missing; say the exact result that makes the claim true")
    elif VAGUE.search(said):
        out.append(f"{name}: the criterion is not measurable: {', '.join(sorted({m.lower() for m in VAGUE.findall(said)}))}")
    checks = p.get("checks") or []
    if not checks:
        out.append(f"{name}: has no check")
    cases = set()
    for i, k in enumerate(checks, 1):
        at = f"{name} check {i}"
        if k.get("method") not in METHODS:
            out.append(f"{at}: method must be {', '.join(METHODS)}")
        if k.get("case") not in CASES:
            out.append(f"{at}: case must be {', '.join(CASES)}")
        cases.add(k.get("case"))
        if words(k.get("steps")) < 4:
            out.append(f"{at}: the steps are missing; another person has to be able to repeat it")
        if words(k.get("expect")) < 1:
            out.append(f"{at}: say what is expected")
        try:
            where = places(k.get("environment"))
        except Refused as exc:
            out.append(f"{at}: {exc}")
            where = ""
        if not where:
            out.append(f"{at}: say in which environment it runs")
        if production(where) and words(p.get("production_allowed_reason")) < 4:
            out.append(f"{at}: runs in {where}; a person has to allow that with a reason that says when and how it stops")
        if k.get("command"):
            if not (k.get("control") or k.get("fails_on")):
                out.append(f"{at}: give a control, a command that must fail, or fails_on, a version where it must fail. Without one the check may pass on everything")
            if k.get("expect_text"):
                try:
                    re.compile(k["expect_text"])
                except re.error as exc:
                    out.append(f"{at}: expect_text is not a valid pattern: {exc}")
    methods = {k.get("method") for k in checks}
    if checks and "test" in methods and cases <= {"normal"}:
        out.append(f"{name}: only normal cases; add a limit, negative or fault case")
    if c["kind"] == "safety" and "fault" not in cases:
        out.append(f"{name}: a safety claim needs a fault case that ends in the safe state")
    if c["kind"] in ("fix", "finding", "work", "place") and c["made_by"] and not any(words(k.get("differs_from_earlier_test")) >= 4 for k in checks):
        out.append(f"{name}: say in one check how it differs from the earlier test. The same test again finds the same thing")
    if c["kind"] == "fix" and any(k.get("command") for k in checks) and not any(k.get("fails_on") for k in checks):
        out.append(f"{name}: one check needs fails_on, the version before the fix, to show that it sees the defect")
    return out


def roles(v, a):
    given = {k: getattr(a, k) for k in ROLES if getattr(a, k)}
    if not given and not a.ai_in_production:
        raise Refused("say which role goes to ai or person")
    d = json.loads(v.setting("roles") or "{}")
    if a.claims:
        if "approver" in given:
            raise Refused("the plan is approved as a whole, so the approver is the same for every claim")
        for c in v.claims(a.claims):
            d.setdefault("claims", {}).setdefault(c["id"], {}).update(given)
    else:
        d.update(given)
    if a.ai_in_production:
        if words(a.ai_in_production) < 4:
            raise Refused("allowing AIs in production needs a reason that says when, and how it is stopped")
        d["production"] = a.ai_in_production
    v.setting("roles", json.dumps(d))
    v.setting("signed", "")
    v.log(a.by, "person", "roles given", ", ".join(a.claims or []) or "all claims", {**given, "ai_in_production": a.ai_in_production})
    return {k: v.role(k) for k in ROLES}


def plan(v, path, who, kind, session=None):
    with open(path, encoding="utf-8") as fh:
        form = json.load(fh)
    known = {c["id"]: c for c in v.claims()}
    share = form.get("repeat_share", 10)
    problems = [f"unknown claim {p.get('id')}" for p in form.get("claims", []) if p.get("id") not in known]
    if not isinstance(share, (int, float)) or not 0 <= share <= 100:
        problems.append("repeat_share is a number from 0 to 100")
    for p in form.get("claims", []):
        if p.get("id") in known and (p.get("criterion") or any(k.get("steps") for k in p.get("checks") or [])):
            problems += plan_problems(known[p["id"]], p)
    if problems:
        raise Refused("the plan is not ready:\n  " + "\n  ".join(problems))
    done = [p for p in form["claims"] if p.get("criterion")]
    if not done:
        raise Refused("the form is still empty")
    v.db.execute("BEGIN IMMEDIATE")
    try:
        for p in done:
            v.db.execute("UPDATE claims SET independence=?, made_by_model=?, criterion=?, note=?, state='open', reviewed_by=NULL WHERE id=?", (p["independence"], p.get("made_by_model") or None, p["criterion"].strip(), p.get("production_allowed_reason") or None, p["id"]))
            old = {r["id"]: r["spec"] for r in v.db.execute("SELECT * FROM checks WHERE claim=?", (p["id"],))}
            v.db.execute("DELETE FROM checks WHERE claim=?", (p["id"],))
            for i, k in enumerate(p["checks"], 1):
                spec = json.dumps({x: y for x, y in k.items() if y not in ("", None)}, sort_keys=True)
                v.db.execute("INSERT INTO checks(id, claim, spec) VALUES(?,?,?)", (f"{p['id']}/{i}", p["id"], spec))
            for gone in set(old) | {f"{p['id']}/{i}" for i in range(1, len(p["checks"]) + 1)}:     # a new plan starts with new results
                v.db.execute("UPDATE results SET live=0 WHERE chk=?", (gone,))
        v.setting("share", str(share))
        v.setting("locked", "")
        v.setting("signed", "")
        v.log(who, kind, "plan recorded", ", ".join(p["id"] for p in done), {"form": sha(path), "session": session})
        v.db.execute("COMMIT")
    except BaseException:
        v.db.execute("ROLLBACK")
        raise
    return len(done), [c["id"] for c in known.values() if not c["criterion"] and c["id"] not in {p["id"] for p in done}]


def stated(kind, model, session):
    if kind == "agent" and not ((model or "").strip() and (session or "").strip()):
        raise Refused("an AI has to state its --model and --session, so the record shows how independent it was")


def approve(v, who, role=None, kind="person", model=None, session=None, reason=None):
    rows = [c for c in v.claims() if c["criterion"]]
    if not rows:
        raise Refused("there is no plan to approve")
    if any(c["kind"] == "safety" for c in rows) and (kind == "agent" or role != "functional-safety"):
        raise Refused("the plan holds safety claims, so a person with --role functional-safety has to approve it. Safety standards ask for a qualified person here")
    made = v.db.execute("SELECT who, kind, detail FROM history WHERE action='plan recorded' ORDER BY n DESC LIMIT 1").fetchone()
    if made["kind"] == "agent" and same(who, made["who"]) or kind == "agent" and json.loads(made["detail"]).get("session") == session:
        raise Refused(f"{who} wrote this plan and cannot approve it")
    if kind == "agent":
        if v.role("approver") != "ai":
            raise Refused("no person gave the approver role to an AI; ask them, or have them approve")
        stated(kind, model, session)
        if words(reason) < 8:
            raise Refused("an AI approver has to say in --reason what it checked: criteria, cases, controls, steps and environments")
        live = [c["id"] for c in rows for k in v.checks(c["id"]) if production(places(k["environment"]))]
        if live and not json.loads(v.setting("roles") or "{}").get("production"):
            raise Refused(f"{', '.join(sorted(set(live)))} would run in production; a person has to approve that")
    # Which checks get a second tester: every safety and critical one, and a share of the rest that nobody can foresee or choose.
    share, rest = float(v.setting("share") or 10), []
    v.db.execute("UPDATE checks SET repeat_by_person=0")
    for c in rows:
        for k in v.checks(c["id"]):
            if c["kind"] == "safety" or c["priority"] == "critical":
                v.db.execute("UPDATE checks SET repeat_by_person=1 WHERE id=?", (k["id"],))
            else:
                rest.append(k["id"])
    pick = sorted(rest, key=lambda i: hashlib.sha256((i + v.setting("salt")).encode()).hexdigest())[:max(1 if rest else 0, round(len(rest) * share / 100))]
    v.db.executemany("UPDATE checks SET repeat_by_person=1 WHERE id=?", [(i,) for i in pick])
    v.setting("locked", v.plan_hash())
    v.setting("approved_by", who)
    v.log(who, kind, "plan approved", "", {"plan": v.setting("locked"), "role": role, "repeat": pick, "model": model, "session": session, "reason": reason})
    return len(rows), v.db.execute("SELECT COUNT(*) c FROM checks WHERE repeat_by_person=1").fetchone()["c"]


# ---------- doing the work
def ready(v):
    if not v.setting("locked"):
        raise Refused("the plan has to be approved first")
    if v.setting("locked") != v.plan_hash():
        raise Refused("the plan was changed after it was approved; record it again and have it approved")


family = lambda t: set(re.findall(r"[a-z]{3,}", (t or "").lower())) - {"the", "model", "version", "pro", "large", "mini", "preview"}


def independent(c, who, kind, model, session):
    """Refuse a verifier who is not independent enough for this claim. What a verifier says about itself is recorded, not proven."""
    made = [x.strip() for x in (c["made_by"] or "").split(",") if x.strip()]
    if any(same(who, x) for x in made):
        raise Refused(f"{c['id']}: {who} did the earlier work and cannot verify it")
    if kind == "agent":
        stated(kind, model, session)
        if c["independence"] in ("other-person", "other-organization"):
            raise Refused(f"{c['id']}: a person has to do this ({c['independence']}); prepare the steps and hand them over")
        if c["independence"] == "other-model" and family(c["made_by_model"]) & family(model):
            raise Refused(f"{c['id']}: needs another model than {c['made_by_model']}")


def other_tester(v, check, who, session):
    """The second tester is somebody else: another name and, for an AI, another session."""
    for x in v.results(check):
        if session and x["session"] == session and not same(x["who"], who):
            raise Refused(f"{check}: this session already gave a result as {x['who']}; the second tester needs a session of its own")


def save(v, c, check, who, kind, model, session, result, observed, evidence):
    if result not in RESULTS:
        raise Refused(f"the result is one of {', '.join(RESULTS)}")
    if words(observed) < 3:
        raise Refused("say what was seen, not only whether it passed")
    if not evidence or not os.path.isfile(evidence):
        raise Refused("an evidence file is needed")
    other_tester(v, check, who, session)
    evidence, h = os.path.abspath(evidence), sha(evidence)
    row = {"chk": check, "plan": v.setting("locked"), "at": now(), "who": who.strip(), "kind": kind, "model": model, "session": session, "result": result, "observed": observed.strip()[:2000], "evidence": evidence, "evidence_sha256": h}
    v.db.execute("BEGIN IMMEDIATE")
    try:
        v.db.execute(f"INSERT INTO results({','.join(row)}) VALUES({','.join('?' * len(row))})", list(row.values()))
        v.log(who, kind, "result", check, {k: row[k] for k in ("result", "observed", "evidence_sha256", "who", "model", "session")})
        v.db.execute("UPDATE claims SET state='open', reviewed_by=NULL WHERE id=?", (c["id"],))     # a new result needs a new review
        v.setting("signed", "")
        v.db.execute("COMMIT")
    except BaseException:
        v.db.execute("ROLLBACK")
        raise


def copy_of(repo, version, folder):
    if version or os.path.isdir(os.path.join(repo, ".git")):
        for cmd in (["git", "clone", "-q", "--no-hardlinks", os.path.abspath(repo), folder], ["git", "-C", folder, "checkout", "-q", "--detach", version or "HEAD"]):
            p = subprocess.run(cmd, capture_output=True, text=True)
            if p.returncode:
                raise RuntimeError(f"version {version or 'HEAD'}: {p.stderr.strip()[:300]}")
    else:
        shutil.copytree(repo, folder)


def execute(command, repo, version, seconds):
    keep = {k: x for k, x in os.environ.items() if not re.search(r"(?i)token|secret|passw|_key$|credential|proxy", k)}
    with tempfile.TemporaryDirectory(prefix="verify") as d:
        work = os.path.join(d, "code")
        if repo:
            copy_of(repo, version, work)
        else:
            os.mkdir(work)
        try:
            p = subprocess.run(command, shell=True, cwd=work, capture_output=True, timeout=seconds, env=keep, stdin=subprocess.DEVNULL)
            return p.returncode, (p.stdout + p.stderr).decode(errors="replace")
        except subprocess.TimeoutExpired as exc:
            return None, ((exc.stdout or b"") + (exc.stderr or b"")).decode(errors="replace") + "\nno answer in time"


def run_check(k, repo, second=False):
    """Run a check and its control. Returns (result, what was seen, full log). A second tester uses its own command if the plan has one."""
    if second and k.get("second_command"):
        k = dict(k, command=k["second_command"], control=k.get("second_control") or k.get("control"))
    log, seconds = [], int(k.get("seconds", 300))

    def one(title, command, version):
        code, out = execute(command, repo, version, seconds)
        good = code == int(k.get("expect_exit", 0)) and (not k.get("expect_text") or bool(re.search(k["expect_text"], out)))
        log.append(f"== {title}\nversion: {version or 'as given'}\ncommand: {command}\nexit code: {code}\nas expected: {good}\n{out[-20000:]}")
        return good, code
    if (k.get("fails_on") or k.get("version")) and not repo:
        return "inconclusive", "this check compares versions and needs --repo", "\n".join(log)
    good, code = one("check", k["command"], k.get("version"))
    blind = []
    if k.get("control") and one("control, which must not give the expected result", k["control"], k.get("version"))[0]:
        blind.append("the control passed too")
    if k.get("fails_on") and one("earlier version, which must not give the expected result", k["command"], k["fails_on"])[0]:
        blind.append(f"it also passes on {k['fails_on']}, where it must fail")
    if blind:
        return "inconclusive", "the check cannot tell good from bad: " + "; ".join(blind), "\n\n".join(log)
    if code is None:
        return "inconclusive", "no answer in time", "\n\n".join(log)
    return "pass" if good else "fail", f"exit code {code}, {'as' if good else 'not as'} expected", "\n\n".join(log)


def run(v, a, kind):
    ready(v)
    exposure.keep_private(a.out)
    done, left = [], []
    for c in v.claims(a.claims):
        if not c["criterion"]:
            continue
        try:
            independent(c, a.by, kind, a.model, a.session)
        except Refused as exc:
            left.append(str(exc))
            continue
        for k in v.checks(c["id"]):
            if not k.get("command"):
                left.append(f"{k['id']}: {k['method']} without a command; do the steps, then use record")
                continue
            if production(places(k["environment"])) and kind == "agent" and not json.loads(v.setting("roles") or "{}").get("production"):
                left.append(f"{k['id']}: runs in production; a person runs it, or allows AIs there with roles --ai-in-production")
                continue
            before = v.results(k["id"])
            if a.second and not (before and (k["repeat"] or any(x["result"] == "fail" for x in before))):
                continue
            if a.second and kind == "agent" and v.role("tester", c["id"]) != "ai":
                left.append(f"{k['id']}: the second tester of this claim is a person")
                continue
            if any(same(r["who"], a.by) for r in v.results(k["id"])):
                continue
            try:
                result, seen, log = run_check(k, a.repo, a.second)
            except (RuntimeError, OSError) as exc:
                result, seen, log = "inconclusive", f"could not run: {exc}", str(exc)
            other_tester(v, k["id"], a.by, a.session)
            path = os.path.join(a.out, f"{re.sub(r'[^A-Za-z0-9.-]+', '_', k['id'])}-{re.sub(r'[^A-Za-z0-9]+', '_', a.by)}.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(f"{k['id']} by {a.by}, {a.model or 'no model stated'}, session {a.session or 'not stated'}, {now()}\nclaim: {c['claim']}\ncriterion: {c['criterion']}\n\n{log}\n")
            save(v, c, k["id"], a.by, kind, a.model, a.session, result, seen, path)
            done.append((k["id"], result, seen))
    return done, left


def record(v, a, kind):
    ready(v)
    c = next((x for x in v.claims() if any(k["id"] == a.check for k in v.checks(x["id"]))), None)
    if not c:
        raise Refused(f"no check {a.check}")
    independent(c, a.by, kind, a.model, a.session)
    k = next(k for k in v.checks(c["id"]) if k["id"] == a.check)
    if kind == "agent" and k.get("command"):
        raise Refused(f"{a.check}: has a command; use run, so the output itself is the evidence")
    if kind == "agent" and v.results(a.check) and v.role("tester", c["id"]) != "ai":
        raise Refused(f"{a.check}: the second tester of this claim is a person")
    if kind == "agent" and production(places(k["environment"])) and not json.loads(v.setting("roles") or "{}").get("production"):
        raise Refused(f"{a.check}: is about production; a person records it, or allows AIs there with roles --ai-in-production")
    save(v, c, a.check, a.by, kind, a.model, a.session, a.result, a.observed, a.evidence)
    return c


# ---------- judging
def judge(v, c):
    """(state, what is still needed). States: not planned, not finished, failed, disagreement, needs review, verified, rejected."""
    if not c["criterion"]:
        return "not planned", ["a criterion and checks"]
    if not v.setting("locked"):
        return "not finished", [f"{'an AI approver, in its own session,' if v.role('approver') == 'ai' and c['kind'] != 'safety' else 'a person'} approves the plan"]
    people = c["independence"] in ("other-person", "other-organization")
    second = "a person" if people or v.role("tester", c["id"]) == "person" else "another AI, in its own session,"
    judge_ = "a functional safety person" if c["kind"] == "safety" else "an AI reviewer, in its own session," if v.role("reviewer", c["id"]) == "ai" else "a person"
    need, final, split, seen_twice = [], [], [], []
    for k in v.checks(c["id"]):
        rows = v.results(k["id"])
        if not rows:
            need.append(f"{k['id']}: no result yet")
            continue
        last = {}
        for r in rows:
            last[(r["who"].casefold(), r["kind"])] = r["result"]
        if len(set(last.values())) > 1:
            split.append(k["id"])
        final.append(rows[-1]["result"])
        enough = len(last) > 1 if second != "a person" else any(kind == "person" for _, kind in last)
        if enough and set(last.values()) == {"fail"}:
            seen_twice.append(k["id"])
        if not enough and (k["repeat"] or "fail" in last.values()):
            need.append(f"{k['id']}: {second} repeats it" + (" because it failed" if "fail" in last.values() else ""))
    if split:
        asked = v.db.execute("SELECT COUNT(*) n FROM history WHERE action='repeat asked' AND kind='agent' AND about=?", (c["id"],)).fetchone()["n"]
        who = "a person" if judge_ == "a person" or asked >= AI_REPEATS else judge_
        return "disagreement", [f"{x}: two results differ; {who} finds out why, and asks for a repeat or a better plan" for x in split] + need
    if c["state"] == "rejected":
        return "rejected", ["the result was rejected: " + (c["note"] or "")]
    if seen_twice:          # one failure that two testers saw is enough, whatever the other checks say
        return ("failed", []) if c["state"] == "accepted" else ("needs review", [f"the claim is false ({', '.join(seen_twice)} failed, seen by {'a person' if second == 'a person' else 'two testers'}); {judge_} looks at the evidence and accepts it, or asks for a repeat"])
    if "inconclusive" in final:
        return "not finished", ["an inconclusive check has to be corrected and planned again"] + need
    if need:
        return "not finished", need
    if c["state"] == "accepted":
        return "verified", []
    return "needs review", [f"{judge_} looks at the evidence and accepts it, or asks for a repeat"]


def quoted(v, c, quote):
    """Does the reviewer's quote stand in the evidence? Shows that the evidence was opened. None when there is no text to quote."""
    flat, text = lambda t: " ".join(t.split()).casefold(), []
    for k in v.checks(c["id"]):
        for r in v.results(k["id"]):
            try:
                with open(r["evidence"], encoding="utf-8") as fh:
                    text.append(flat(fh.read()))
            except (OSError, UnicodeDecodeError):
                continue
    return None if not text else len(flat(quote or "")) >= 8 and any(flat(quote) in t for t in text)


def review(v, ids, choice, who, role, reason, kind="person", model=None, session=None, quote=None):
    out = []
    if kind == "agent":
        stated(kind, model, session)
        if len(ids) > 1 and choice == "accept":
            raise Refused("an AI reviewer accepts one claim at a time, each with its own reason and quote")
    for c in v.claims(ids):
        state, need = judge(v, c)
        if state != "needs review" and not (choice in ("repeat", "reject") and state in ("disagreement", "not finished", "failed", "verified")):
            raise Refused(f"{c['id']} is not ready for review: {'; '.join(need) or state}")
        if c["kind"] == "safety" and (kind == "agent" or role != "functional-safety"):
            raise Refused(f"{c['id']} is a safety claim; a person with --role functional-safety reviews it")
        if kind == "agent" and v.role("reviewer", c["id"]) != "ai":
            raise Refused(f"{c['id']}: no person gave the reviewer role to an AI; ask them, or have them review")
        if any(same(who, x.strip()) for x in (c["made_by"] or "").split(",")):
            raise Refused(f"{c['id']}: {who} did the work and cannot review its verification")
        tested = [r for k in v.checks(c["id"]) for r in v.results(k["id"])]
        if any(r["kind"] == "agent" and same(who, r["who"]) or session and r["session"] == session for r in tested) or kind == "agent" and any(same(who, r["who"]) for r in tested):
            raise Refused(f"{who} tested this claim and cannot review it")
        if kind == "agent":
            if words(reason) < 8:
                raise Refused("an AI reviewer has to say in --reason what the evidence shows, and which mistake these checks would not see")
            if quoted(v, c, quote) is False:
                raise Refused(f"{c['id']}: --quote has to be a piece of the evidence, word for word, so it is clear that you read it")
            if choice == "repeat" and v.db.execute("SELECT COUNT(*) n FROM history WHERE action='repeat asked' AND kind='agent' AND about=?", (c["id"],)).fetchone()["n"] >= AI_REPEATS:
                raise Refused(f"{c['id']}: AIs asked for a repeat {AI_REPEATS} times already; a person has to look at it")
        if choice != "accept" and words(reason) < 3:
            raise Refused(f"a reason is needed to {choice}")
        if choice == "repeat":
            for k in v.checks(c["id"]):
                v.db.execute("UPDATE results SET live=0 WHERE chk=?", (k["id"],))
        v.db.execute("UPDATE claims SET state=?, reviewed_by=?, note=COALESCE(?, note) WHERE id=?", ({"accept": "accepted", "reject": "rejected", "repeat": "open"}[choice], who if choice != "repeat" else None, reason, c["id"]))
        v.setting("signed", "")
        v.log(who, kind, "review" if choice != "repeat" else "repeat asked", c["id"], {"choice": choice, "role": role, "reason": reason, "quote": quote, "model": model, "session": session, "earlier": c["earlier"]})
        out.append(c["id"])
    return out


def fingerprint(v):
    return digest([[c["id"], s, c["reviewed_by"]] for c, s, _ in standing(v)])


def signoff(v, who, reason):
    """The person in the loop signs the run as it stands. Any later change takes the signature away."""
    if v.audit():
        raise Refused("the record has a problem; run audit first")
    if not v.setting("locked"):
        raise Refused("there is no approved plan yet")
    v.setting("signed", json.dumps({"by": who, "on": now(), "state": fingerprint(v)}))
    v.log(who, "person", "run signed", "", {"state": fingerprint(v), "reason": reason})


def signed(v):
    d = json.loads(v.setting("signed") or "null")
    if not d or d["state"] != fingerprint(v):
        return None
    row = v.db.execute("SELECT who, kind, detail FROM history WHERE action='run signed' ORDER BY n DESC LIMIT 1").fetchone()
    return d if row and row["kind"] == "person" and row["who"] == d["by"] and json.loads(row["detail"])["state"] == d["state"] else None


def standing(v):
    return [(c, *judge(v, c)) for c in v.claims()]


def shown(v, c):
    """The earlier result, only after the verifier has its own."""
    if not c["earlier"]:
        return ""
    return c["earlier"] if v.checks(c["id"]) and all(v.results(k["id"]) for k in v.checks(c["id"])) else "hidden until every check has a result"


# ---------- what comes next
def after(v):
    """(claim, capability, why) for every claim that needs another skill."""
    out, failed = [], {}
    for c, state, need in standing(v):
        home = next((cap for p, cap in SKILL_OF if (c["rule"] or "").startswith(p)), None)
        if state == "failed":
            failed.setdefault(c["rule"] or c["kind"], []).append(c["id"])
            out.append((c["id"], home or "corrective-action:root-cause", "The claim is false, so the work goes back to where it came from"))
        elif state == "disagreement" and any("a person finds out" in x for x in need):
            out.append((c["id"], None, "Two testers disagree; a person decides"))
        elif state == "verified" and c["kind"] in ("requirement", "safety", "security"):
            out.append((c["id"], "validation:intended-use", "It meets the requirement; validation shows whether the requirement fits the real use"))
        elif c["kind"] == "gap" and state in ("not planned", "not finished"):
            g = next((g for f in gaps.folders().values() for g in gaps.load(f)["gaps"] if g["id"] == c["id"]), None)
            out += [(c["id"], r["skill"], r["add"]) for r in (g or {}).get("roadmap", [])] or [(c["id"], None, "A person closes this gap, as its GAPS.md says")]
        elif c["kind"] == "security" and state in ("not planned", "not finished"):
            out.append((c["id"], "requirement-testing:iec-62443", "Technical test of the requirement at its security level"))
        elif c["kind"] == "safety" and state == "not planned":
            out.append((c["id"], "logic-testing:safety-logic", "The safety function needs its own test"))
    for rule, ids in failed.items():
        if len(ids) > 1:
            out.append((", ".join(ids), "corrective-action:root-cause", f"The same kind of claim ({rule}) failed {len(ids)} times"))
    return out


def next_steps(v, folder):
    with open(os.path.join(ROOT, "catalog.json"), encoding="utf-8") as fh:
        have = {c: s["name"] for s in json.load(fh)["skills"] for c in s["capabilities"]}
    lines, claims = [], {c["id"]: c for c in v.claims()}
    for ids, cap, why in after(v):
        lines.append(f"{ids}  ->  {cap or 'a person'}" + (f" ({have[cap]})" if cap in have else " (no skill yet, a person takes it)" if cap else "") + f": {why}")
        c = claims.get(ids)
        if folder and cap and c is not None and c["item"]:
            exposure.keep_private(folder)
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "e.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"tool": "independent-verification", "finding": {"fingerprint": c["item"], "rule": c["rule"], "title": c["claim"][:200], "file": c["source"], "line": 0}}, fh)
                sys.stdout, keep = io.StringIO(), sys.stdout
                try:
                    chain.handoff(argparse.Namespace(evidence=path, needs=cap, reason=why, out=folder, no_wait=True))
                finally:
                    sys.stdout = keep
    return lines


# ---------- report
@attribution.traced
def report(v, out):
    exposure.keep_private(out)
    rows, bad = standing(v), v.audit()
    count = {}
    for _, s, _ in rows:
        count[s] = count.get(s, 0) + 1
    repeats = [k for c in v.claims() for k in v.checks(c["id"]) if k["repeat"]]
    done = [k for k in repeats if len({(r["who"].casefold(), r["session"]) for r in v.results(k["id"])}) > 1]
    people = sorted({r["who"] for r in v.db.execute("SELECT who FROM history WHERE kind='person'")})
    machines = {}
    for r in v.db.execute("SELECT * FROM results WHERE live=1 AND kind='agent'"):
        machines.setdefault((r["who"], r["model"], r["session"]), set()).add("tester")
    for h in v.db.execute("SELECT who, action, detail FROM history WHERE kind='agent' AND action IN ('plan approved','review','repeat asked')"):
        x = json.loads(h["detail"])
        machines.setdefault((h["who"], x["model"], x["session"]), set()).add("approver" if h["action"] == "plan approved" else "reviewer")
    machines = [f"{w} ({m}, session {n}): {', '.join(sorted(x))}" for (w, m, n), x in sorted(machines.items())]
    gave = v.db.execute("SELECT who FROM history WHERE action='roles given' ORDER BY n DESC LIMIT 1").fetchone()
    sign = signed(v)
    cell = lambda x: str(x if x is not None else "").replace("|", "\\|").replace("\n", " ")
    every = bool(rows) and all(s == "verified" for _, s, _ in rows) and not bad
    whole = every and bool(sign)
    page = [f"# Verification report: {v.setting('project')}", "", f"{now()}. **" + ("Every claim is verified, and a person signed the run." if whole else "Every claim is verified, but no person signed the run yet." if every else f"Not everything is verified: {count.get('verified', 0)} of {len(rows)} claims are.") + "**", "",
            "| State | Claims |", "|---|---|"] + [f"| {s.capitalize()} | {n} |" for s, n in sorted(count.items())]
    page += ["", f"- Plan approved by: {v.setting('approved_by') if v.setting('locked') else 'nobody yet'}", f"- Person in the loop: {sign['by'] + ' signed this state on ' + sign['on'] if sign else 'NOT SIGNED YET'}", f"- Roles: approver {v.role('approver')}, second tester {v.role('tester')}, reviewer {v.role('reviewer')}" + (f", given by {gave['who']}" if gave else ", as set at the start"),
             f"- People on record: {', '.join(people) or 'none'}", f"- AIs on record: {'; '.join(machines) or 'none'}. What an AI says about its model and session is stated, not proven.",
             f"- Checks repeated by a second tester: {len(done)} of {len(repeats)} chosen", f"- History: {'complete, nothing was changed' if not bad else 'PROBLEM: ' + '; '.join(bad)}", "",
             "## Traceability", "", "| Claim | Kind | Work of | Statement | True when | Checks | Independence | State | Reviewed by |", "|---|---|---|---|---|---|---|---|---|"]
    table = []
    for c, state, need in rows:
        checks = v.checks(c["id"])
        said = "; ".join(f"{k['id'].split('/')[-1]} {k['method']} {k['case']}: " + (", ".join(f"{r['result']} ({r['who']})" for r in v.results(k["id"])) or "no result") for k in checks)
        page.append(f"| {c['id']} | {KINDS[c['kind']]} | {cell(c['made_by'])} | {cell(c['claim'])} | {cell(c['criterion'])} | {cell(said)} | {c['independence'] or ''} | {state} | {c['reviewed_by'] or ''} |")
        table.append({"id": c["id"], "kind": c["kind"], "claim": c["claim"], "work_of": c["made_by"], "source": c["source"], "priority": c["priority"], "criterion": c["criterion"], "independence": c["independence"], "state": state, "still_needed": "; ".join(need),
                      "earlier_result": shown(v, c), "reviewed_by": c["reviewed_by"], "checks": [dict(k, results=[{x: r[x] for x in ("at", "who", "kind", "model", "session", "result", "observed", "evidence_sha256")} | {"evidence": os.path.basename(r["evidence"])} for r in v.results(k["id"])]) for k in checks]})
    todo = [(c, s, n) for c, s, n in rows if s != "verified"]
    if todo:
        page += ["", "## Not verified", ""] + [f"- **{c['id']}** ({s}): {'; '.join(n) or 'the claim is false'}" for c, s, n in todo]
    other = [t for t in table if t["earlier_result"] and "hidden" not in t["earlier_result"]]
    if other:
        page += ["", "## Compared with the earlier result", "", "| Claim | Earlier | Now |", "|---|---|---|"] + [f"| {t['id']} | {cell(t['earlier_result'])} | {t['state']} |" for t in other]
    page += ["", "## Limits of this report", "", "- It covers the claims listed here and nothing else.", "- Verified means that the stated criterion was met in the stated environment. It does not mean that the requirement itself is right; validation looks at that.",
             "- It supports a verification process. It does not make a product compliant or certified."]
    with open(os.path.join(out, "verification-report.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(page) + "\n")
    with open(os.path.join(out, "verification-report.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "independent-verification", "project": v.setting("project"), "generated": now(), "plan": v.setting("locked"), "approved_by": v.setting("approved_by"), "signed": sign, "roles": json.loads(v.setting("roles") or "{}"), "history_problems": bad, "claims": table}, fh, indent=2, ensure_ascii=False)
    with open(os.path.join(out, "verification-report.csv"), "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["ID", "Kind", "Claim", "Work of", "Source", "Priority", "True when", "Independence", "State", "Still needed", "Reviewed by"])
        plain = lambda x: "'" + x if isinstance(x, str) and x[:1] in "=+-@\t" and x else x       # a spreadsheet must not run it
        w.writerows([[plain(t[k]) for k in ("id", "kind", "claim", "work_of", "source", "priority", "criterion", "independence", "state", "still_needed", "reviewed_by")] for t in table])
    return whole, count


def push(v, poam, path, who, kind):
    """Put finished results on the POA&M. It never closes an item: that is the final review there."""
    if v.audit():
        raise Refused("the record has a problem; run audit first")
    if not signed(v):
        raise Refused("no person signed this run yet; they sign once for all of it, then the results go to the POA&M")
    t, out = Tracker(poam), []
    for c, state, _ in standing(v):
        if not c["item"] or state not in ("verified", "failed"):
            continue
        try:
            it = t.item(c["item"])
            said = f"Independent verification ({c['independence']}), reviewed by {c['reviewed_by']}: {c['criterion']}"
            if c["kind"] == "fix" and it["status"] == "fixed":
                t.verify(it["id"], "pass" if state == "verified" else "fail", said, path, who, kind)
                out.append(f"{label(it['id'])}: test {'passed; final review is next' if state == 'verified' else 'failed; open again'}")
            elif c["kind"] == "fix" and it["status"] == "final_review" and state == "failed":
                out.append(f"{label(it['id'])}: FAILED. A person opens it again: tracker.py final {label(it['id'])} reopen --reason \"independent verification failed\" --by PERSON")
            elif it["status"] == "closed" and state == "failed":
                out.append(f"{label(it['id'])}: FAILED but closed. Run the finding skill again and import the result; the tracker opens it again")
            else:
                t.change(it, who, kind, "independent-verification", f"verification: {state}", said, path)
                out.append(f"{label(it['id'])}: noted, {state}")
        except Refused as exc:
            out.append(f"{c['id']}: {exc}")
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
    p = sub.add_parser("init"); p.add_argument("--project", required=True)
    p = sub.add_parser("collect"); p.add_argument("--requirements", nargs="+"); p.add_argument("--poam"); p.add_argument("--only-unsettled", action="store_true", help="leave out what was proven or closed by an independent test"); p.add_argument("--work", nargs="+"); p.add_argument("--gaps-of", nargs="+"); p.add_argument("--handoffs")
    p = sub.add_parser("compare"); p.add_argument("ours"); p.add_argument("theirs")
    p = sub.add_parser("questions"); p.add_argument("--out", required=True)
    p = sub.add_parser("plan", parents=[who]); p.add_argument("file")
    p = sub.add_parser("roles", parents=[who]); p.add_argument("--claims", nargs="+"); p.add_argument("--ai-in-production", metavar="REASON")
    for x in ROLES:
        p.add_argument("--" + x, choices=("ai", "person"))
    p = sub.add_parser("approve", parents=[who]); p.add_argument("--reason")
    p = sub.add_parser("signoff", parents=[who]); p.add_argument("--reason")
    p = sub.add_parser("run", parents=[who]); p.add_argument("claims", nargs="*"); p.add_argument("--second", action="store_true", help="as the second tester: only the chosen and the failed checks"); p.add_argument("--repo"); p.add_argument("--out", required=True)
    p = sub.add_parser("record", parents=[who]); p.add_argument("check"); p.add_argument("result", choices=RESULTS); p.add_argument("--observed", required=True); p.add_argument("--evidence", required=True)
    sub.add_parser("todo")
    p = sub.add_parser("review", parents=[who]); p.add_argument("claims", nargs="+"); p.add_argument("choice", choices=("accept", "repeat", "reject")); p.add_argument("--reason"); p.add_argument("--quote", help="a piece of the evidence, word for word")
    sub.add_parser("status")
    sub.add_parser("audit")
    p = sub.add_parser("next"); p.add_argument("--handoffs")
    p = sub.add_parser("report"); p.add_argument("--out", required=True)
    p = sub.add_parser("push", parents=[who]); p.add_argument("--poam", required=True); p.add_argument("--report", required=True)
    a = attribution.parse(ap)
    try:
        v = Record(a.db, a.do == "init")
        kind = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if kind == "agent" and a.do in ("roles", "signoff"):
            raise Refused("only a person can " + ("give roles" if a.do == "roles" else "sign the run"))
        if a.do == "init":
            v.setting("project", a.project)
            if not v.setting("salt"):
                v.setting("salt", os.urandom(16).hex())
                v.log("tool", "tool", "record made", "", a.project)
            print(f"{a.db} is ready for {a.project}. Keep it private and backed up.")
        elif a.do == "collect":
            n = collect(v, a)
            print(", ".join(f"{k} {KINDS[x].lower()}" for x, k in n.items()) or "nothing given; use --requirements, --poam, --gaps-of or --handoffs")
            for c in v.claims():
                if c["concerns"]:
                    print(f"ASK ABOUT {c['id']}: {c['concerns']}")
        elif a.do == "compare":
            both, only, left = compare(v, a.ours, a.theirs)
            print(f"{both} in both, {len(only)} only in ours, {len(left)} only in theirs. Each of those {len(left)} is now a claim to settle")
            for f in only:
                print(f"ONLY OURS  {f['file']}:{f['line']}  {f['title']}")
        elif a.do == "questions":
            print(f"{questions(v, a.out)} open claims. Show {a.out}/verification-questions.md to the person, then fill in verification-plan.json with their answers")
        elif a.do == "roles":
            print(", ".join(f"{k}: {x}" for k, x in roles(v, a).items()) + ". Safety claims stay with a functional safety person")
        elif a.do == "signoff":
            signoff(v, a.by, a.reason)
            print("Signed. Any change from now on takes the signature away")
        elif a.do == "plan":
            n, rest = plan(v, a.file, a.by, kind, a.session)
            print(f"{n} claims planned. Next: {'an AI approver in its own session, or a person,' if v.role('approver') == 'ai' else 'a person'} approves the plan" + (f". NOT PLANNED: {', '.join(rest)}" if rest else ""))
        elif a.do == "approve":
            n, k = approve(v, a.by, a.role, kind, a.model, a.session, a.reason)
            print(f"The plan for {n} claims is approved and locked. A second tester repeats {k} checks; todo shows who does what")
        elif a.do == "run":
            done, left = run(v, a, kind)
            for i, r, s in done:
                print(f"{r:<13} {i}  {s}")
            for x in left:
                print(f"NOT RUN       {x}")
        elif a.do == "record":
            c = record(v, a, kind)
            print(f"{a.check}: {a.result}. {c['id']} is {judge(v, c)[0]}")
        elif a.do in ("status", "todo"):
            for c, state, need in standing(v):
                if a.do == "status":
                    print(f"{c['id']:<14} {state:<13} {c['priority']:<8} {c['claim'][:90]}" + (f"\n               earlier: {shown(v, c)}" if c["earlier"] else ""))
                elif state != "verified" and need:
                    print(f"{c['id']} ({state})")
                    for x in need:
                        print(f"    {x}")
            if a.do == "todo" and v.setting("locked") and not signed(v):
                print("THE RUN\n    a person signs it when nothing is left above, or signs what is there with a reason")
        elif a.do == "review":
            print(f"{a.choice}: {', '.join(review(v, a.claims, a.choice, a.by, a.role, a.reason, kind, a.model, a.session, a.quote))}")
        elif a.do == "audit":
            bad = v.audit()
            print("\n".join(bad) or "The history is complete, and the plan, results, reviews and evidence match it")
            return int(bool(bad))
        elif a.do == "next":
            print("\n".join(next_steps(v, a.handoffs)) or "nothing to hand over")
        elif a.do == "report":
            whole, count = report(v, a.out)
            print(f"{a.out}/verification-report.md, .json and .csv: " + ", ".join(f"{n} {s}" for s, n in sorted(count.items())))
            return 0 if whole else 1
        elif a.do == "push":
            print("\n".join(push(v, a.poam, a.report, a.by, kind)) or "no finished claim belongs to an item on the POA&M")
        return 0
    except Refused as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
