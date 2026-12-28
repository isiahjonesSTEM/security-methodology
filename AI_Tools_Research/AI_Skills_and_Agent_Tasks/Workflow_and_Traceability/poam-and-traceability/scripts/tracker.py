#!/usr/bin/env python3
"""Track every finding from discovery to closure: POA&M, punch list, decisions and evidence.

  tracker.py --db poam.db init --project NAME
  tracker.py --db poam.db import FILE [FILE ...] --by NAME [--agent]     results.json, connections.json, evidence.json, change-checks.json
  tracker.py --db poam.db assign ID [--owner NAME] [--due DATE] [--severity LEVEL] --by NAME
  tracker.py --db poam.db impact ID [--security yes|no] [--safety yes|no] [--quality yes|no] --reason TEXT --by NAME [--agent]
  tracker.py --db poam.db decide ID approve|edit|reject|defer|accept-risk --reason TEXT --by PERSON [--until DATE]
                                 [--ai-final close,retest,reopen]     with an approval: let the AI do the final review
  tracker.py --db poam.db decide --form decision.json                    a decision form a person filled in
  tracker.py --db poam.db sync-github                                    read decisions from linked pull requests
  tracker.py --db poam.db plan ID [ID ...] --fix-by ai|person --found-in ENV,ENV --fix-in ENV,ENV --by PERSON
                                 [--reason TEXT] [--ai-in-production]    who fixes it, and in which environments
  tracker.py --db poam.db fixed ID --evidence evidence.json --by NAME [--agent]
  tracker.py --db poam.db verify ID pass|fail --evidence FILE --reason TEXT --by NAME [--agent]
  tracker.py --db poam.db applied ID ENV --by NAME [--evidence FILE] [--agent]    the fix is now in this environment
  tracker.py --db poam.db delegate ID [ID ...] [--allow close,retest,reopen | --stop] --by PERSON
  tracker.py --db poam.db final ID close|retest|reopen --by NAME [--reason TEXT] [--agent]    the final review
  tracker.py --db poam.db checks [--change ID] [--skill CAPABILITY] [--open]      the checks that all skills share for each change
  tracker.py --db poam.db check CHECK pass|fail|not-needed --observed TEXT [--evidence FILE] --by NAME [--agent]
  tracker.py --db poam.db manual [ID --observed TEXT --evidence FILE --until DATE --by PERSON]      manual actions: list them, or record one as done
  tracker.py --db poam.db list [--status S] [--overdue] | show ID | history [ID] | audit
  tracker.py --db poam.db policy critical=7 high=30 medium=90 low=180 --by PERSON

Every change is saved at once to one SQLite file, with who, when, what and why. The history can be added to
but not edited; `audit` shows whether anyone changed it outside this tool.

A person approves every fix, and chooses which fixes the AI makes and which stay manual. Each item is looked at for safety, quality and security, whatever it was found as.
ENV is development, test, staging, production or unknown, with a detail if useful, such as "production: Line 2". Unknown counts as production.
The AI may touch production only for an item where a person allowed it, and only after the fix passed its test.
After the fix passed its test, the final review closes the item, asks for another
test, or opens it again. A person does the final review, unless the person who decided handed it to the AI for
that item. That permission ends when the item opens again. The history shows who allowed it and who did each step.
A change of code, logic or settings brings one list of checks, and each check belongs to one skill or person. All of them read
and write it here. An item with a failed check cannot close. Only a person says that a check is not needed.
Exports, dashboards and other trackers: see report.py. Standard library only.
Exit codes: 0 = done, 1 = refused or a problem was found, 2 = error.
"""
import argparse
import datetime as dt
import functools
import hashlib
import json
import os
import re
import sqlite3
import sys
import urllib.request

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "attribution"))
import attribution      # noqa: E402    who, what, when, where, how and why

LEVELS = ("critical", "high", "medium", "low", "info")
TIER = {1: "critical", 2: "critical", 3: "high", 4: "medium", 5: "medium", 6: "low", 7: "info"}
STATUS = {"open": "Needs a fix or a decision", "awaiting_decision": "A fix is proposed; a person must decide",
          "approved": "Approved; the fix may be applied", "fixed": "Applied; it must be tested",
          "final_review": "Test passed; it needs a final review: close, retest or open again", "deferred": "Postponed by a person until a date",
          "risk_accepted": "Risk accepted by a person until a date", "closed": "Approved by a person, fixed, tested, and closed at the final review"}
FINAL = ("close", "retest", "reopen")
PLACES = ("development", "test", "staging", "production", "unknown")
OPEN = [s for s in STATUS if s != "closed"]
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS items(
  id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT UNIQUE NOT NULL, title TEXT, weakness TEXT, rule TEXT, file TEXT, line INTEGER,
  scope TEXT, severity TEXT, severity_basis TEXT, status TEXT NOT NULL, owner TEXT, due TEXT, until TEXT, fix_order INTEGER,
  shared_cause TEXT, test_result TEXT, exact_fix TEXT, pull_request TEXT, pr_repository TEXT, pr_number INTEGER, next_skills TEXT,
  chain TEXT, approver TEXT, fixer TEXT, tester TEXT, found_by TEXT, found_on TEXT, last_seen TEXT, seen INTEGER DEFAULT 1,
  reopened INTEGER DEFAULT 0, closed_on TEXT, updated TEXT, ai_final TEXT, fix_by TEXT, found_in TEXT, fix_in TEXT, applied_in TEXT, production_ok TEXT, security TEXT, safety TEXT, quality TEXT, crosswalk TEXT, manual TEXT);
CREATE TABLE IF NOT EXISTS history(
  n INTEGER PRIMARY KEY AUTOINCREMENT, item INTEGER, at TEXT NOT NULL, who TEXT NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL,
  action TEXT NOT NULL, before TEXT, after TEXT, reason TEXT, evidence TEXT, evidence_sha256 TEXT, previous TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS history_no_edit BEFORE UPDATE ON history BEGIN SELECT RAISE(ABORT, 'history cannot be edited'); END;
CREATE TRIGGER IF NOT EXISTS history_no_delete BEFORE DELETE ON history BEGIN SELECT RAISE(ABORT, 'history cannot be deleted'); END;
CREATE TABLE IF NOT EXISTS changes(id TEXT PRIMARY KEY, what TEXT, place TEXT, made_by TEXT, approved_by TEXT, approved_on TEXT, safety TEXT, item INTEGER, source TEXT, crosswalk TEXT);
CREATE TABLE IF NOT EXISTS checks(id TEXT PRIMARY KEY, change TEXT NOT NULL, question TEXT, skill TEXT, round INTEGER DEFAULT 1, state TEXT NOT NULL, observed TEXT,
  evidence TEXT, evidence_sha256 TEXT, who TEXT, kind TEXT, at TEXT);
CREATE TABLE IF NOT EXISTS targets(name TEXT PRIMARY KEY, kind TEXT, place TEXT, allowed_by TEXT, allowed_on TEXT, last_history INTEGER DEFAULT 0);
"""
CHECK = {"open": "Nobody has done it yet", "pass": "Passed", "fail": "Failed", "not-needed": "A person said that it is not needed"}
LENS = ("safety", "quality", "security")
FIELDS = ("item", "at", "who", "kind", "source", "action", "before", "after", "reason", "evidence", "evidence_sha256", "previous")


class Refused(Exception):
    pass


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def label(n):
    return f"PL-{n:04d}"


def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def same(a, b):
    """The same person, whatever the capitals or spaces."""
    return bool(a and b) and " ".join(a.split()).casefold() == " ".join(b.split()).casefold()


def day(text):
    return dt.date.fromisoformat(text).isoformat()


def allowed(text):
    """Which final review choices a person gives the AI. Nothing, or "no", keeps the final review with a person."""
    words = [w for w in re.split(r"[\s,]+", (text or "").strip().lower()) if w]
    if words in ([], ["no"]):
        return None
    if set(words) - set(FINAL):
        raise Refused(f"the AI can be allowed to {', '.join(FINAL)}; not understood: {text}")
    return ", ".join(w for w in FINAL if w in words)


def places(text):
    """Environments in one spelling. Anything else is refused, so production cannot hide behind another name."""
    out = []
    for part in filter(None, (x.strip() for x in (text or "").split(","))):
        name, _, detail = (x.strip() for x in part.partition(":"))
        if name.lower() not in PLACES:
            raise Refused(f"environment {part!r} is not one of {', '.join(PLACES)}; add a detail after a colon, such as 'production: Line 2'")
        text = name.lower() + (f": {detail}" if detail else "")
        if text not in out:
            out.append(text)
    return ", ".join(out)


def missing(want, have):
    """Environments in `want` that are not in `have`."""
    have = [x.casefold() for x in (have or "").split(", ")]
    return [x for x in (want or "").split(", ") if x and x.casefold() not in have]


def production(text):
    """The production environments in a list. Unknown counts, until a person says what it is."""
    return [x for x in (text or "").split(", ") if x.startswith(("production", "unknown"))]


@functools.lru_cache(None)
def crosswalk_of(cwe):
    """The requirements behind a CWE, with ID and official name, from the weakness prevention skill."""
    n = re.search(r"\d+", str(cwe or ""))
    if not n:
        return None
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "Engineering_References", "weakness-prevention", "scripts")
        if path not in sys.path:
            sys.path.append(path)
        import prevent
        rule = prevent.rule_of(None, int(n[0]))
        return f"Design rule: {rule} {prevent.RULES[rule]['name']} | {prevent.cross_text([rule])}" if rule else None
    except (ImportError, OSError):      # the tracker also works alone
        return None


class Tracker:
    def __init__(self, path, create=False):
        if not create and not os.path.exists(path):
            raise Refused(f"{path} does not exist; run init first")
        new = not os.path.exists(path)
        self.db = sqlite3.connect(path, timeout=20, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        have = {r["name"] for r in self.db.execute("PRAGMA table_info(items)")}
        for column in ("ai_final", "fix_by", "found_in", "fix_in", "applied_in", "production_ok", *LENS, "crosswalk", "manual"):
            if column not in have:      # a record made by an earlier version
                self.db.execute(f"ALTER TABLE items ADD COLUMN {column} TEXT")
        if "crosswalk" not in {r["name"] for r in self.db.execute("PRAGMA table_info(changes)")}:
            self.db.execute("ALTER TABLE changes ADD COLUMN crosswalk TEXT")
        if "run" not in {r["name"] for r in self.db.execute("PRAGMA table_info(history)")}:
            self.db.execute("ALTER TABLE history ADD COLUMN run TEXT")
        if new and os.name == "posix":
            os.chmod(path, 0o600)

    def setting(self, key, value=None):
        if value is None:
            row = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return row["value"] if row else None
        self.db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (key, value))

    def item(self, ref):
        m = re.fullmatch(r"(?:PL-)?0*(\d+)", str(ref), re.I) if len(str(ref)) < 12 else None
        row = self.db.execute("SELECT * FROM items WHERE id=?", (int(m.group(1)),)).fetchone() if m else \
            self.db.execute("SELECT * FROM items WHERE fingerprint=?", (str(ref),)).fetchone()
        if not row:
            raise Refused(f"no item {ref}")
        return row

    def items(self, where="1=1", args=()):
        return self.db.execute(f"SELECT * FROM items WHERE {where} ORDER BY CASE status WHEN 'closed' THEN 1 ELSE 0 END, "
                               "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, "
                               "COALESCE(fix_order, 9999), id", args).fetchall()

    def log(self, item, who, kind, source, action, before=None, after=None, reason=None, evidence=None, at=None):
        if not (who or "").strip():
            raise Refused("a name is needed: who did this?")
        last = self.db.execute("SELECT hash FROM history ORDER BY n DESC LIMIT 1").fetchone()
        row = {"item": item, "at": at or now(), "who": who.strip(), "kind": kind, "source": source, "action": action, "before": before, "after": after,
               "reason": reason, "evidence": os.path.basename(evidence) if evidence else None,
               "evidence_sha256": sha(evidence) if evidence else None, "previous": last["hash"] if last else "start"}
        run = attribution.note(who, kind) if source != "GitHub" else None
        row["hash"] = hashlib.sha256(json.dumps([row[k] for k in FIELDS] + ([run] if run else [])).encode()).hexdigest()
        self.db.execute(f"INSERT INTO history({','.join(FIELDS)},run,hash) VALUES({','.join('?' * 14)})", [row[k] for k in FIELDS] + [run, row["hash"]])

    def change(self, it, who, kind, source, action, reason=None, evidence=None, at=None, **new):
        """One item change and its history entry, saved together or not at all."""
        if new.get("status") in ("open", "awaiting_decision"):      # a new decision by a person is needed, and with it new permissions
            new.update({k: None for k in ("ai_final", "fix_by", "fix_in", "applied_in", "production_ok") if it[k]})
        old = {k: it[k] for k in new if it[k] != new[k]}
        if it["manual"] and kind == "agent" and new.get("status") in ("fixed", "final_review", "closed"):
            raise Refused(f"{label(it['id'])} is a manual action; only a person can do it")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            sets = ", ".join(f"{k}=?" for k in new) + (", " if new else "") + "updated=?"
            self.db.execute(f"UPDATE items SET {sets} WHERE id=?", [*new.values(), now(), it["id"]])
            self.log(it["id"], who, kind, source, action, json.dumps(old), json.dumps({k: new[k] for k in old}), reason, evidence, at)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return self.item(it["id"])

    # ---------- findings in
    def due_for(self, severity):
        days = json.loads(self.setting("policy") or "{}").get(severity)
        return (dt.date.today() + dt.timedelta(days=days)).isoformat() if days is not None else None

    def seen(self, f, who, kind, **more):
        f = dict(f, crosswalk=f.get("crosswalk") or crosswalk_of(f.get("cwe")))
        row = self.db.execute("SELECT * FROM items WHERE fingerprint=?", (f["fingerprint"],)).fetchone()
        base = {"title": f.get("title"), "weakness": f.get("cwe"), "rule": f.get("rule"), "file": f.get("file"), "line": f.get("line"),
                "scope": f.get("scope"), **{k: f[k] for k in ("crosswalk", "manual") if f.get(k)}, "last_seen": now(), "seen": 1, **{k: v for k, v in more.items() if v is not None}}
        if row is None:
            level = base.pop("suggested", None) or "medium"
            base.update(severity=level, severity_basis="suggested, not confirmed by a person", status="open", found_by=who, found_on=now(),
                        updated=now(), due=self.due_for(level), fingerprint=f["fingerprint"])
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(f"INSERT INTO items({','.join(base)}) VALUES({','.join('?' * len(base))})", list(base.values()))
                self.log(cur.lastrowid, who, kind, "import", "found", None, json.dumps({"status": "open", "severity": level}))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            return "new"
        level = base.pop("suggested", None)
        if level and row["severity_basis"].startswith("suggested"):
            base["severity"] = level
        if row["status"] == "closed":
            self.change(row, who, kind, "import", "reopened", "found again after it was closed", status="open", reopened=row["reopened"] + 1,
                        closed_on=None, approver=None, fixer=None, tester=None, pull_request=None, pr_repository=None, pr_number=None, **base)
            return "reopened"
        changed = {k: v for k, v in base.items() if k not in ("last_seen",) and row[k] != v}
        if changed:
            self.change(row, who, kind, "import", "updated", **base)
            return "updated"
        self.db.execute("UPDATE items SET last_seen=? WHERE id=?", (base["last_seen"], row["id"]))
        return "unchanged"

    def load(self, path, who, kind):
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        count = {}

        def add(result):
            count[result] = count.get(result, 0) + 1
        if "changes" in d and "checks" in d:
            for text in self.share(d, path, who, kind):
                add(text)
            for m in d.get("manual_actions", []):
                it = self.db.execute("SELECT * FROM items WHERE fingerprint=?", (m["fingerprint"],)).fetchone()
                if m["class"] not in ("partial", "procedural"):
                    raise Refused(f"{path}: a manual action is for a partial or procedural requirement")
                if it and it["status"] == "closed":
                    continue        # done by a person, until its date
                r = self.seen({"fingerprint": m["fingerprint"], "title": m["title"], "rule": "MANUAL", "file": m["standard"], "line": 0, "crosswalk": m.get("crosswalk"), "manual": m["class"]}, who, kind, exact_fix=m["what"])
                if r == "new" and m.get("owner"):
                    self.assign(m["fingerprint"], who, kind, owner=m["owner"])
                add(f"{r} manual action" + (" for a person" if r == "new" else ""))
            return count
        if "fix_order" in d:
            causes = {g["id"]: f"{g['kind']}: {g['where']}" for g in d["groups"]}
            for r in d["fix_order"]:
                add(self.seen(r["finding"], who, kind, suggested=TIER.get(r["tier"], "medium"), fix_order=r["order"],
                              test_result=r["result"], shared_cause="; ".join(causes[g] for g in r["groups"]) or None,
                              next_skills=", ".join(n["capability"] for n in r["next_skills"]) or None))
            current = {r["finding"]["fingerprint"] for r in d["fix_order"]}
            for it in self.items("status != 'closed' AND seen=1 AND rule IS NOT NULL"):
                if it["fingerprint"] not in current:
                    self.change(it, who, kind, "import", "not seen in the latest scan", "still open: a missing finding is not proof of a fix", seen=0)
                    add("not seen, still open")
        elif "gates" in d:
            if d["status"] != "ready_for_human_review":
                raise Refused(f"{path}: this fix was blocked by its checks, so it cannot be proposed")
            pr = d.get("pull_request") or {}
            for f in d["findings"]:
                add(self.seen(f, who, kind))
                it = self.item(f["fingerprint"])
                last = self.db.execute("SELECT evidence_sha256 e FROM history WHERE item=? AND action='fix proposed' ORDER BY n DESC LIMIT 1", (it["id"],)).fetchone()
                if it["status"] in ("open", "awaiting_decision", "deferred") or it["status"] == "approved" and not (last and last["e"] == sha(path)):
                    self.change(it, who, kind, "import", "fix proposed", evidence=path, status="awaiting_decision", fixer=who,
                                exact_fix=d["fix"].get("exact_fix"), pull_request=pr.get("url"), pr_repository=pr.get("repository"),
                                pr_number=pr.get("number"), chain=(d.get("chain") or {}).get("id"))
        elif "results" in d:
            for r in d["results"]:
                add(self.seen(r["finding"], who, kind, test_result=r["result"]))
        else:
            raise Refused(f"{path} is not a results, connections, evidence or change checks file")
        return count

    # ---------- the checks that all skills share for each change
    def share(self, d, path, who, kind):
        """Changes and checks from a skill. A result that is here already stays, unless the change was made again (a higher round)."""
        out, known = [], {c["id"] for c in d["changes"]} | {r["id"] for r in self.db.execute("SELECT id FROM changes")}
        for c in d["checks"]:
            if c["change"] not in known or c.get("state", "open") not in CHECK:
                raise Refused(f"{path}: {c['id']} belongs to no change, or has an unknown state")
            if c.get("state") == "not-needed" and c.get("kind") != "person":
                raise Refused(f"{path}: {c['id']}: only a person can say that a check is not needed")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            for c in d["changes"]:
                item = self.item(c["item"])["id"] if c.get("item") else None
                row = [c["id"], c["what"], c.get("where"), c.get("made_by"), c.get("approved_by"), c.get("approved_on"), c.get("safety"), item, d.get("tool"), c.get("crosswalk")]
                old = self.db.execute("SELECT * FROM changes WHERE id=?", (c["id"],)).fetchone()
                if old and old["item"] and not item:
                    row[7] = old["item"]
                if not old or list(old) != row:
                    self.db.execute("INSERT OR REPLACE INTO changes VALUES(?,?,?,?,?,?,?,?,?,?)", row)
                    self.log(row[7], who, kind, "import", f"change {c['id']} " + ("updated" if old else "recorded"), None, json.dumps({"change": c["id"], "row": row}), c["what"], path)
                    out.append("change updated" if old else "new change")
            for c in d["checks"]:
                old = self.db.execute("SELECT * FROM checks WHERE id=?", (c["id"],)).fetchone()
                again = old and int(c.get("round", 1)) > old["round"]
                if old and not again and (c.get("state", "open") == "open" or (old["state"], old["observed"]) == (c["state"], c.get("observed"))):
                    out.append("check unchanged")
                    continue
                self.keep(c, c.get("who") or who, c.get("kind") or kind, "import", again=again)
                out.append("check due again" if again and c.get("state", "open") == "open" else f"check {c.get('state', 'open')}" if old else "new check")
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return out

    def keep(self, c, who, kind, source, again=False, path=None):
        old = self.db.execute("SELECT * FROM checks WHERE id=?", (c["id"],)).fetchone()
        ch = self.db.execute("SELECT * FROM changes WHERE id=?", (c["change"],)).fetchone()
        state_ = c.get("state", "open")
        if state_ in ("pass", "fail") and same(who, ch["made_by"]):
            raise Refused(f"{c['id']}: {who} made the change; somebody else has to check it")
        row = {"id": c["id"], "change": c["change"], "question": c["question"], "skill": c["skill"], "round": int(c.get("round", 1)), "state": state_, "observed": c.get("observed"), "evidence": os.path.basename(path) if path else c.get("evidence"),
               "evidence_sha256": sha(path) if path else c.get("evidence_sha256"), "who": who if state_ != "open" else None, "kind": kind if state_ != "open" else None, "at": c.get("on") or now() if state_ != "open" else None}
        self.db.execute(f"INSERT OR REPLACE INTO checks({','.join(row)}) VALUES({','.join('?' * len(row))})", list(row.values()))
        self.log(ch["item"], who, kind, source, f"check {c['id']}: " + ("due again" if again and state_ == "open" else state_), old["state"] if old else None, json.dumps({"check": c["id"], "state": state_, "round": row["round"], "observed": row["observed"]}), row["observed"] or c["question"], path)
        if state_ == "fail" and not ch["item"]:         # a failed check always has an item, so it is on the punch list
            f = {"fingerprint": hashlib.sha256(f"{self.setting('project')}|change|{ch['id']}".encode()).hexdigest()[:16], "title": f"Change {ch['id']}: {ch['what']}"[:300], "rule": "CHANGE-CHECK", "file": ch["place"] or "", "line": 0}
            it = self.db.execute("SELECT id FROM items WHERE fingerprint=?", (f["fingerprint"],)).fetchone()
            if not it:
                level = "critical" if ch["safety"] == "yes" else "high"
                try:
                    env = places(ch["place"]) if ch["place"] else None
                except Refused:
                    env = None
                new = dict(f, found_in=env, crosswalk=ch["crosswalk"], severity=level, severity_basis="suggested, not confirmed by a person", status="open", found_by=who, found_on=now(), last_seen=now(), updated=now(), due=self.due_for(level), test_result="confirmed", **({"safety": "yes"} if ch["safety"] == "yes" else {}))
                cur = self.db.execute(f"INSERT INTO items({','.join(new)}) VALUES({','.join('?' * len(new))})", list(new.values()))
                self.log(cur.lastrowid, who, kind, source, "found", None, json.dumps({"status": "open", "severity": level}), f"{c['id']} failed: {row['observed']}")
                it = {"id": cur.lastrowid}
            self.db.execute("UPDATE changes SET item=? WHERE id=?", (it["id"], ch["id"]))
            new_row = list(self.db.execute("SELECT * FROM changes WHERE id=?", (ch["id"],)).fetchone())
            self.log(it["id"], who, kind, source, f"change {ch['id']} linked", None, json.dumps({"change": ch["id"], "row": new_row}))
        elif state_ == "fail":
            it = self.item(ch["item"])
            if it["status"] == "closed":
                self.db.execute("UPDATE items SET status='open', reopened=reopened+1, closed_on=NULL, approver=NULL, fixer=NULL, tester=NULL, ai_final=NULL, fix_by=NULL, fix_in=NULL, applied_in=NULL, production_ok=NULL, updated=? WHERE id=?", (now(), it["id"]))
                self.log(it["id"], who, kind, source, "reopened", json.dumps({"status": "closed"}), json.dumps({"status": "open", **{k: None for k in ("approver", "tester", "ai_final", "fix_by", "fix_in", "applied_in", "production_ok")}}), f"{c['id']} failed: {row['observed']}")
        return row

    def check(self, ref, result, observed, who, kind, evidence=None):
        old = self.db.execute("SELECT * FROM checks WHERE id=?", (ref,)).fetchone()
        if not old:
            raise Refused(f"no check {ref}")
        if len((observed or "").split()) < 4:
            raise Refused("say in --observed what was done and seen, or why it is not needed")
        if result == "not-needed" and kind != "person":
            raise Refused("only a person can say that a check is not needed")
        if result != "not-needed" and not evidence:
            raise Refused("a result needs --evidence")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.keep(dict(old, state=result, observed=observed, on=None, evidence=None, evidence_sha256=None), who, kind, "stated", path=evidence)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return row

    def checks(self, where="1=1", args=()):
        return self.db.execute(f"SELECT c.*, h.what, h.place, h.made_by, h.approved_by, h.item, h.safety, h.crosswalk FROM checks c JOIN changes h ON h.id=c.change WHERE {where} "
                               "ORDER BY CASE c.state WHEN 'fail' THEN 0 WHEN 'open' THEN 1 ELSE 2 END, CASE h.safety WHEN 'yes' THEN 0 ELSE 1 END, c.change, c.rowid", args).fetchall()

    # ---------- decisions
    def decide(self, ref, choice, reason, who, until=None, source="stated", at=None, evidence=None, ai_final=None):
        ai_final = allowed(ai_final)
        if ai_final and choice not in ("approve", "edit"):
            raise Refused("the final review can be handed to the AI only with an approval")
        it = self.item(ref)
        if choice in ("approve", "edit"):
            if it["status"] != "awaiting_decision":
                raise Refused(f"{label(it['id'])} has no proposed fix to approve (status {it['status']})")
            made = self.db.execute("SELECT kind FROM history WHERE item=? AND action='fix proposed' ORDER BY n DESC LIMIT 1", (it["id"],)).fetchone()
            if made and made["kind"] == "agent" and same(who, it["fixer"]):
                raise Refused(f"{who} proposed this fix and cannot approve it")
            it = self.change(it, who, "person", source, "approved" if choice == "approve" else "approved with edits", reason, evidence, at,
                             status="approved", approver=who, until=None)
            return self.delegate(it["id"], ai_final, who, source, at, evidence) if ai_final else it
        if not (reason or "").strip():
            raise Refused(f"a reason is needed to {choice.replace('-', ' ')}")
        if it["status"] == "closed":
            raise Refused(f"{label(it['id'])} is closed")
        if choice == "reject":
            return self.change(it, who, "person", source, "fix rejected", reason, evidence, at, status="open", approver=None)
        if not until or day(until) <= dt.date.today().isoformat():
            raise Refused("give a future end date with --until; it opens again on that day")
        return self.change(it, who, "person", source, "deferred" if choice == "defer" else "risk accepted", reason, evidence, at,
                           status="deferred" if choice == "defer" else "risk_accepted", until=day(until))

    def delegate(self, ref, choices, who, source="stated", at=None, evidence=None):
        """A person lets the AI do the final review of one item they decided on, or takes that back."""
        it, choices = self.item(ref), allowed(choices)
        if it["status"] not in ("approved", "fixed", "final_review"):
            raise Refused(f"{label(it['id'])} needs a person's approval of the fix first (status {it['status']})")
        return self.change(it, who, "person", source, "final review handed to AI" if choices else "final review kept with a person",
                           f"AI may: {choices}" if choices else None, evidence, at, ai_final=choices)

    def form(self, path):
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        if not d.get("decided_by", "").strip() or not d.get("decided_on", "").strip():
            raise Refused("the form has no name or date; a person has to fill it in")
        words = {"approve", "edit", "reject"}
        blank = [f["fingerprint"] for f in d["findings"] if f["decision"].strip().lower() not in words]
        for f in d["findings"]:
            allowed(f.get("ai_final_review"))       # refuse a form that is not clear before anything is recorded
        done = [self.decide(f["fingerprint"], f["decision"].strip().lower(), f.get("reason") or None, d["decided_by"], source="decision form", evidence=path,
                            ai_final=f.get("ai_final_review") if f["decision"].strip().lower() != "reject" else None)
                for f in d["findings"] if f["decision"].strip().lower() in words]
        return done, blank

    def manual(self, ref, observed, evidence, until, who, kind):
        """A person did what no test can show. It closes until its date."""
        it = self.item(ref)
        if not it["manual"]:
            raise Refused(f"{label(it['id'])} is not a manual action; it needs a fix, a test and a final review")
        if kind != "person":
            raise Refused("only a person can do a manual action, and say that it was done")
        if it["status"] == "closed":
            raise Refused(f"{label(it['id'])} is done until {it['until']}")
        if len((observed or "").split()) < 5 or not evidence or not until:
            raise Refused("a manual action needs --observed with what was done and seen, --evidence and --until")
        end = day(until)
        if end <= dt.date.today().isoformat() or end > (dt.date.today() + dt.timedelta(days=400)).isoformat():
            raise Refused("--until has to be a date within the next 13 months, so somebody looks again")
        return self.change(it, who, kind, "stated", "manual action done", observed, evidence, status="closed", approver=who, tester=who, closed_on=now(), until=end)

    def manual_done(self, fingerprint):
        """[what a person recorded], when the action is done and its date has not passed."""
        it = self.db.execute("SELECT * FROM items WHERE fingerprint=? AND status='closed'", (fingerprint,)).fetchone()
        h = it and self.db.execute("SELECT * FROM history WHERE item=? AND action='manual action done' AND kind='person' ORDER BY n DESC LIMIT 1", (it["id"],)).fetchone()
        return [{"observed": h["reason"], "who": h["who"], "on": h["at"][:10], "until": it["until"]}] if h else []

    def expire(self):
        """Postponed and accepted items, and manual actions, open again when their date passes."""
        today = dt.date.today().isoformat()
        for it in self.items("status='closed' AND manual IS NOT NULL AND until < ?", (today,)):
            self.change(it, "tracker", "tool", "date", "manual action is due again", f"end date {it['until']} passed", status="open", until=None, approver=None, tester=None, closed_on=None)
        for it in self.items("status IN ('deferred','risk_accepted') AND until < ?", (today,)):
            self.change(it, "tracker", "tool", "date", f"{it['status'].replace('_', ' ')} ended", f"end date {it['until']} passed", status="open", until=None)

    def sync(self, fetch):
        out = []
        for it in self.items("status='awaiting_decision' AND pr_number IS NOT NULL"):
            pr = fetch(f"/repos/{it['pr_repository']}/pulls/{it['pr_number']}")
            if pr.get("merged"):
                by = pr.get("merged_by") or {}
                if by.get("type") != "User":
                    out.append((it, "merged by a bot, which is not an approval; a person must decide"))
                    continue
                reviews = fetch(f"/repos/{it['pr_repository']}/pulls/{it['pr_number']}/reviews")
                approved = [r["user"]["login"] for r in reviews if r["state"] == "APPROVED" and r["user"]["type"] == "User"]
                who = approved[-1] if approved else by["login"]
                it = self.change(it, who, "person", "GitHub", "approved", f"{'review approved' if approved else 'merged, no separate review'}: {it['pull_request']}",
                                 at=pr["merged_at"], status="approved", approver=who)
                it = self.change(it, by["login"], "person", "GitHub", "fix merged", it["pull_request"], at=pr["merged_at"], status="fixed")
                text = f"approved by {who}, merged by {by['login']}"
                # The person who approved or merged can hand over the final review with one line in a review or comment.
                for n in reviews + fetch(f"/repos/{it['pr_repository']}/issues/{it['pr_number']}/comments"):
                    said = re.search(r"^AI final review:[ \t]*(.+?)\s*$", n.get("body") or "", re.I | re.M)
                    if said and n["user"]["type"] == "User" and n["user"]["login"] in (who, by["login"]):
                        try:
                            it = self.delegate(it["id"], said.group(1), n["user"]["login"], "GitHub", pr["merged_at"])
                            text += f"; final review: {'AI may ' + it['ai_final'] if it['ai_final'] else 'a person'}"
                        except Refused as exc:
                            text += f"; final review stays with a person: {exc}"
                out.append((it, text))
            elif pr.get("state") == "closed":
                shut = fetch(f"/repos/{it['pr_repository']}/issues/{it['pr_number']}").get("closed_by") or {}
                if shut.get("type") != "User":
                    out.append((it, "closed by a bot or an unknown account, which is not a decision; a person must decide"))
                    continue
                who = shut["login"]
                notes = fetch(f"/repos/{it['pr_repository']}/issues/{it['pr_number']}/comments")
                said = [n for n in notes if n["user"]["type"] == "User"]
                reason = said[-1]["body"][:500] if said else "NO REASON GIVEN; ask the person who closed it"
                self.change(it, who, "person", "GitHub", "fix rejected", reason, at=pr["closed_at"], status="open")
                out.append((it, "rejected" + ("" if said else ", no reason given")))
            else:
                out.append((it, "waiting for a decision"))
        return out

    # ---------- who fixes it, and where
    def plan(self, ref, fix_by, found_in, fix_in, reason, who, ai_in_production=False, source="stated", evidence=None, dry=False):
        it = self.item(ref)
        name, found, to = label(it["id"]), places(found_in), places(fix_in)
        if fix_by not in ("ai", "person"):
            raise Refused(f"{name}: say who makes the fix, ai or person")
        if not found or not to:
            raise Refused(f"{name}: say which environments have the problem and which ones get the fix")
        if any(x.startswith("unknown") for x in to.split(", ")):
            raise Refused(f"{name}: a fix cannot go to an unknown environment")
        ok = ("approved", "fixed", "final_review") + (("open", "awaiting_decision") if fix_by == "person" else ())
        if it["status"] not in ok:
            raise Refused(f"{name} is {it['status'].replace('_', ' ')}; the AI can only be given a fix that a person approved")
        left = missing(found, to)
        if left and not (reason or "").strip():
            raise Refused(f"{name}: the problem is in {', '.join(left)} but the fix does not go there; give a reason or add it")
        if ai_in_production and (fix_by != "ai" or not production(to)):
            raise Refused(f"{name}: allowing the AI in production needs fix by ai and production in the environments")
        if ai_in_production and not (reason or "").strip():
            raise Refused(f"{name}: allowing the AI in production needs a reason that says when, and how to undo it")
        if dry:
            return it
        text = f"fix by {'the AI' if fix_by == 'ai' else 'a person'}; problem in {found}; fix goes to {to}" + \
            ("; the AI may apply it in production" if ai_in_production else "") + (f"; NOT fixed in {', '.join(left)}" if left else "") + (f". {reason}" if reason else "")
        new = {"fix_by": fix_by, "found_in": found, "fix_in": to, "production_ok": who if ai_in_production else None}
        if it["status"] in ("open", "awaiting_decision"):
            it = self.change(it, who, "person", source, "approved for a manual fix", reason, evidence, status="approved", approver=who, until=None)
        return self.change(it, who, "person", source, "fix planned", text, evidence, **new)

    def applied(self, ref, env, who, kind, evidence=None):
        it, env = self.item(ref), places(env)
        name = label(it["id"])
        if it["status"] not in ("fixed", "final_review"):
            raise Refused(f"{name} has no finished fix to apply (status {it['status']})")
        if not env or "," in env or missing(env, it["fix_in"]):
            raise Refused(f"{name}: the plan by a person covers {it['fix_in'] or 'no environment'}, not {env}")
        if production(env) and kind == "agent":
            if not it["production_ok"]:
                raise Refused(f"{name}: no person allowed the AI in production; a person applies it there")
            if it["status"] != "final_review":
                raise Refused(f"{name}: the fix has to pass its test before the AI applies it in production")
        return self.change(it, who, kind, "stated", f"applied in {env}", None, evidence, applied_in=", ".join(filter(None, [it["applied_in"], *missing(env, it["applied_in"])])))

    # ---------- fix, test, close
    def fixed(self, ref, evidence, who, kind):
        it = self.item(ref)
        if it["status"] != "approved":
            raise Refused(f"{label(it['id'])} is not approved (status {it['status']}); only approved fixes may be applied")
        if kind == "agent" and it["fix_by"] != "ai":
            raise Refused(f"{label(it['id'])} " + ("stays a manual fix; a person makes it" if it["fix_by"] else "has no plan; ask a person who makes the fix and where it goes"))
        return self.change(it, who, kind, "stated", "fix applied", None, evidence, status="fixed", fixer=who)

    def verify(self, ref, result, reason, evidence, who, kind):
        it = self.item(ref)
        if it["status"] != "fixed":
            raise Refused(f"{label(it['id'])} has no applied fix to test (status {it['status']})")
        if not (reason or "").strip():
            raise Refused("say what was tested")
        if result == "pass":
            return self.change(it, who, kind, "stated", "test passed", reason, evidence, status="final_review", tester=who)
        return self.change(it, who, kind, "stated", "test failed", reason, evidence, status="open", tester=None, approver=None)

    def final(self, ref, choice, reason, who, kind="person"):
        it = self.item(ref)
        if it["status"] != "final_review":
            raise Refused(f"{label(it['id'])} is not ready for final review (status {it['status']}): it needs a fix approved by a person and a passed test")
        ok = self.db.execute("SELECT n, who, kind FROM history WHERE item=? AND action LIKE 'approved%' ORDER BY n DESC LIMIT 1", (it["id"],)).fetchone()
        if not ok or ok["kind"] != "person" or not same(ok["who"], it["approver"]):
            raise Refused(f"{label(it['id'])} has no approval by a person on record")
        by = ""
        if kind == "agent":
            gave = self.db.execute("SELECT n, who, kind, action, after FROM history WHERE item=? AND action LIKE 'final review %person' OR item=? AND action='final review handed to AI' "
                                   "ORDER BY n DESC LIMIT 1", (it["id"], it["id"])).fetchone()
            if not (it["ai_final"] and gave and gave["kind"] == "person" and gave["n"] > ok["n"] and gave["action"].endswith("AI")):
                raise Refused(f"no person handed the final review of {label(it['id'])} to the AI; ask a person to decide")
            if choice not in it["ai_final"].split(", "):
                raise Refused(f"the AI may only {it['ai_final']} at the final review of {label(it['id'])}; ask a person to {choice} it")
            by = f" (AI, allowed by {gave['who']})"
        if choice == "close":
            shared = self.checks("h.item=? AND c.state IN ('open','fail')", (it["id"],))
            if any(c["state"] == "fail" for c in shared):
                raise Refused(f"{label(it['id'])}: {', '.join(c['id'] for c in shared if c['state'] == 'fail')} failed. Correct it and check it again, or open the item again")
            todo, left = missing(it["fix_in"], it["applied_in"]), missing(it["found_in"], it["fix_in"])
            text = "; ".join(filter(None, [f"the fix is not in {', '.join(todo)} yet" if todo else "", f"the problem stays in {', '.join(left)}" if left else "", f"nobody has done {', '.join(c['id'] for c in shared)}" if shared else ""]))
            if kind == "agent" and (text or not it["fix_in"]):
                raise Refused(f"{label(it['id'])}: {text or 'no person said which environments get the fix'}; a person has to decide")
            if text and not (reason or "").strip():
                raise Refused(f"{label(it['id'])}: {text}; apply it there, or give a reason to close anyway")
            by += f". CLOSED WHILE {text}" if text else ""
        if choice != "close" and not (reason or "").strip():
            raise Refused(f"a reason is needed to {choice}: what should be looked at again?")
        if choice == "retest":
            return self.change(it, who, kind, "stated", "final review: retest", reason + by, status="fixed", tester=None)
        if choice == "reopen":
            return self.change(it, who, kind, "stated", "final review: opened again", reason + by, status="open", tester=None, approver=None)
        text = f"Approved by {it['approver']}, tested by {it['tester']}, final review by {who}{by}"
        return self.change(it, who, kind, "stated", "closed", f"{reason}. {text}" if reason else text, status="closed", closed_on=now())

    def assign(self, ref, who, kind, owner=None, due=None, severity=None):
        it, new = self.item(ref), {}
        if owner:
            new["owner"] = owner
        if due:
            new["due"] = day(due)
        if severity:
            if kind != "person":
                raise Refused("an agent can suggest a severity but a person sets it")
            new.update(severity=severity, severity_basis=f"set by {who}")
            if not due and self.due_for(severity) and it["severity_basis"].startswith("suggested"):
                new["due"] = self.due_for(severity)
        if not new:
            raise Refused("nothing to change")
        return self.change(it, who, kind, "stated", "assigned", **new)

    def impact(self, ref, who, kind, reason, **said):
        """What the item means for safety, quality and security."""
        it, new = self.item(ref), {k: v for k, v in said.items() if v}
        if not new:
            raise Refused("say yes or no for safety, quality or security")
        if len((reason or "").split()) < 3:
            raise Refused("say in --reason what it means, or why it does not")
        if kind == "agent" and it["safety"] == "yes" and new.get("safety") == "no":
            raise Refused("an agent cannot take back that it touches safety; a person does")
        return self.change(it, who, kind, "stated", "looked at for " + ", ".join(new), reason, **new)

    def audit(self):
        problems, previous, state, shared = [], "start", {}, {}
        for r in self.db.execute("SELECT * FROM history ORDER BY n"):
            if r["previous"] != previous or r["hash"] != hashlib.sha256(json.dumps([r[k] for k in FIELDS] + ([r["run"]] if r["run"] else [])).encode()).hexdigest():
                problems.append(f"history entry {r['n']} was changed or an entry before it is missing")
                break
            previous = r["hash"]
            got = json.loads(r["after"] or "{}") if (r["after"] or "").startswith("{") else {}
            if "check" in got or "change" in got and "row" in got:
                shared[("check", got["check"]) if "check" in got else ("change", got["change"])] = got
                continue
            if r["item"] is None:       # settings, such as the due date policy
                continue
            state.setdefault(r["item"], {}).update(json.loads(r["after"] or "{}"))
        if not problems:
            real = {("check", c["id"]): {"check": c["id"], "state": c["state"], "round": c["round"], "observed": c["observed"]} for c in self.db.execute("SELECT * FROM checks")}
            real.update({("change", c["id"]): {"change": c["id"], "row": list(c)} for c in self.db.execute("SELECT * FROM changes")})
            problems += [f"{k} {i} does not match the history" for k, i in sorted(set(real) | set(shared)) if real.get((k, i)) != shared.get((k, i))]
            for it in self.items():
                want = state.get(it["id"])
                if want is None:
                    problems.append(f"{label(it['id'])} has no history")
                    continue
                for k in ("status", "approver", "tester", "severity", "ai_final", "fix_by", "found_in", "fix_in", "applied_in", "production_ok"):
                    if k in want and want[k] != it[k]:
                        problems.append(f"{label(it['id'])}: {k} is {it[k]!r} but the history says {want[k]!r}")
        return problems

    def metrics(self):
        today, rows = dt.date.today(), self.items()
        live = [r for r in rows if r["status"] != "closed"]
        late = [r for r in live if r["due"] and r["due"] < today.isoformat() and r["status"] not in ("deferred", "risk_accepted")]
        days = lambda a, b: (dt.datetime.fromisoformat(b.replace("Z", "+00:00")) - dt.datetime.fromisoformat(a)).total_seconds() / 86400
        shut = [days(r["found_on"], r["closed_on"]) for r in rows if r["closed_on"]]
        wait = []
        for r in rows:
            h = self.db.execute("SELECT action, at FROM history WHERE item=? AND action IN ('fix proposed','approved','approved with edits','fix rejected') ORDER BY n", (r["id"],)).fetchall()
            start = None
            for e in h:
                if e["action"] == "fix proposed":
                    start = start or e["at"]
                elif start:
                    wait.append(max(0, days(start, e["at"])))
                    start = None
        rejected = self.db.execute("SELECT COUNT(*) c, SUM(reason LIKE 'NO REASON%') n FROM history WHERE action LIKE 'fix rejected%'").fetchone()
        trend, opened, closed = [], {}, {}
        for r in self.db.execute("SELECT substr(at,1,10) d, action, COUNT(*) c FROM history WHERE action IN ('found','reopened','closed') GROUP BY d, action"):
            (closed if r["action"] == "closed" else opened)[r["d"]] = (closed if r["action"] == "closed" else opened).get(r["d"], 0) + r["c"]
        level = 0
        for d in sorted(set(opened) | set(closed)):
            level += opened.get(d, 0) - closed.get(d, 0)
            trend.append({"date": d, "found": opened.get(d, 0), "closed": closed.get(d, 0), "open": level})
        mean = lambda x: round(sum(x) / len(x), 1) if x else None
        return {"project": self.setting("project"), "generated": now(), "total": len(rows), "open": len(live), "closed": len(rows) - len(live),
                "by_status": {s: sum(r["status"] == s for r in rows) for s in STATUS},
                "open_by_severity": {s: sum(r["severity"] == s for r in live) for s in LEVELS},
                "in_production": sum(bool([x for x in production(r["found_in"]) if missing(x, r["applied_in"])]) for r in live),
                "no_environment": sum(not r["found_in"] for r in live), "overdue": len(late), "no_owner": sum(not r["owner"] for r in live), "no_due_date": sum(not r["due"] for r in live),
                "severity_not_confirmed": sum(r["severity_basis"].startswith("suggested") for r in live),
                "not_looked_at": sum(not all(r[k] for k in LENS) for r in live), "open_by_subject": {k: sum(r[k] == "yes" for r in live) for k in LENS},
                "manual_actions": sum(bool(r["manual"]) for r in live), "changes": self.db.execute("SELECT COUNT(*) c FROM changes").fetchone()["c"], "changes_with_open_checks": self.db.execute("SELECT COUNT(DISTINCT change) c FROM checks WHERE state IN ('open','fail')").fetchone()["c"],
                "checks_open": self.db.execute("SELECT COUNT(*) c FROM checks WHERE state='open'").fetchone()["c"], "checks_failed": self.db.execute("SELECT COUNT(*) c FROM checks WHERE state='fail'").fetchone()["c"],
                "checks_not_needed": self.db.execute("SELECT COUNT(*) c FROM checks WHERE state='not-needed'").fetchone()["c"],
                "reopened": sum(r["reopened"] for r in rows), "rejected": rejected["c"], "rejected_without_reason": rejected["n"] or 0,
                "average_days_to_decision": mean(wait), "average_days_to_close": mean(shut), "trend": trend}


def github(path):
    base, token = os.environ.get("GITHUB_API_URL", "https://api.github.com"), os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    head = {"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {token}"} if token else {})}
    with urllib.request.urlopen(urllib.request.Request(base + path, headers=head), timeout=30) as r:
        return json.load(r)


def line(it):
    late = " OVERDUE" if it["due"] and it["due"] < dt.date.today().isoformat() and it["status"] in ("open", "awaiting_decision", "approved", "fixed", "final_review") else ""
    return f"{label(it['id'])}  {it['severity']:<8} {it['status']:<17} {it['owner'] or 'no owner':<14} {it['due'] or 'no due date':<11}{late}  {'HUMAN MANUAL ACTION  ' if it['manual'] else ''}{it['title'].removeprefix('Human manual action: ') if it['manual'] else it['title']}  {it['file']}{':' + str(it['line']) if it['line'] else ''}"


def check_line(c):
    return f"{c['id']}  {c['state'].upper() if c['state'] == 'fail' else c['state']:<10} {c['skill']:<28} {label(c['item']) if c['item'] else 'no item':<8} {c['question']}" + (f"  [{c['who']}{' (AI)' if c['kind'] == 'agent' else ''}: {c['observed']}]" if c["who"] else "")


def open_eyes(it):
    """What nobody has looked at yet."""
    return [k for k in LENS if not it[k]]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True)
    sub = ap.add_subparsers(dest="do", required=True)
    who = argparse.ArgumentParser(add_help=False)
    who.add_argument("--by", required=True, help="name of the person or agent doing this")
    auto = argparse.ArgumentParser(add_help=False)
    auto.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
    p = sub.add_parser("init"); p.add_argument("--project", required=True)
    p = sub.add_parser("import", parents=[who, auto]); p.add_argument("files", nargs="+")
    p = sub.add_parser("assign", parents=[who, auto]); p.add_argument("id"); p.add_argument("--owner"); p.add_argument("--due"); p.add_argument("--severity", choices=LEVELS)
    p = sub.add_parser("impact", parents=[who, auto]); p.add_argument("id"); p.add_argument("--reason", required=True)
    for k in LENS:
        p.add_argument("--" + k, choices=("yes", "no"))
    p = sub.add_parser("decide", parents=[auto]); p.add_argument("id", nargs="?"); p.add_argument("choice", nargs="?", choices=("approve", "edit", "reject", "defer", "accept-risk"))
    p.add_argument("--reason"); p.add_argument("--by"); p.add_argument("--until"); p.add_argument("--form")
    p.add_argument("--ai-final", nargs="?", const=",".join(FINAL), help="with an approval: the AI may do the final review")
    sub.add_parser("sync-github")
    p = sub.add_parser("plan", parents=[who, auto]); p.add_argument("ids", nargs="+"); p.add_argument("--fix-by", required=True, choices=("ai", "person")); p.add_argument("--reason")
    p.add_argument("--found-in", required=True); p.add_argument("--fix-in", required=True); p.add_argument("--ai-in-production", action="store_true")
    p = sub.add_parser("applied", parents=[who, auto]); p.add_argument("id"); p.add_argument("env"); p.add_argument("--evidence")
    p = sub.add_parser("fixed", parents=[who, auto]); p.add_argument("id"); p.add_argument("--evidence", required=True)
    p = sub.add_parser("verify", parents=[who, auto]); p.add_argument("id"); p.add_argument("result", choices=("pass", "fail")); p.add_argument("--evidence", required=True); p.add_argument("--reason", required=True)
    p = sub.add_parser("delegate", parents=[who, auto]); p.add_argument("ids", nargs="+"); p.add_argument("--allow", default=",".join(FINAL)); p.add_argument("--stop", action="store_true")
    p = sub.add_parser("final", parents=[who, auto]); p.add_argument("id"); p.add_argument("choice", choices=("close", "retest", "reopen")); p.add_argument("--reason")
    p = sub.add_parser("checks"); p.add_argument("--change"); p.add_argument("--skill"); p.add_argument("--open", action="store_true", help="only open and failed ones")
    p = sub.add_parser("check", parents=[who, auto]); p.add_argument("id"); p.add_argument("result", choices=("pass", "fail", "not-needed")); p.add_argument("--observed", required=True); p.add_argument("--evidence")
    p = sub.add_parser("manual", parents=[auto]); p.add_argument("id", nargs="?"); p.add_argument("--observed"); p.add_argument("--evidence"); p.add_argument("--until"); p.add_argument("--by")
    p = sub.add_parser("list"); p.add_argument("--status", choices=STATUS); p.add_argument("--overdue", action="store_true")
    p = sub.add_parser("show"); p.add_argument("id")
    p = sub.add_parser("history"); p.add_argument("id", nargs="?")
    sub.add_parser("audit")
    p = sub.add_parser("policy", parents=[who, auto]); p.add_argument("days", nargs="+", help="severity=days")
    a = attribution.parse(ap)
    try:
        t = Tracker(a.db, a.do == "init")
        kind = "agent" if getattr(a, "agent", False) else "person"
        if kind == "agent" and a.do in ("decide", "delegate", "plan", "policy"):
            raise Refused("only a person can " + {"delegate": "hand over the final review", "plan": "choose who makes a fix and where it goes", "policy": "set the policy"}.get(a.do, "decide"))
        if a.do == "init":
            t.setting("project", a.project)
            print(f"{a.db} is ready for {a.project}. Keep it private and backed up.")
            return 0
        t.expire()
        if a.do == "import":
            for f in a.files:
                print(f"{f}: " + (", ".join(f"{n} {k}" for k, n in t.load(f, a.by, kind).items()) or "nothing new"))
        elif a.do == "assign":
            print(line(t.assign(a.id, a.by, kind, a.owner, a.due, a.severity)))
        elif a.do == "impact":
            it = t.impact(a.id, a.by, kind, a.reason, **{k: getattr(a, k) for k in LENS})
            print(line(it) + "  " + ", ".join(f"{k}: {it[k] or 'not looked at'}" for k in LENS))
        elif a.do == "decide":
            if a.form:
                done, blank = t.form(a.form)
                for it in done:
                    print(line(it))
                for b in blank:
                    print(f"NO DECISION for {b}; it stays open")
            else:
                if not (a.id and a.choice):
                    ap.error("give an ID and a decision, or --form")
                it = t.decide(a.id, a.choice, a.reason, a.by, a.until, ai_final=a.ai_final)
                print(line(it))
                if a.choice in ("accept-risk", "defer") and open_eyes(it):
                    print(f"NOBODY LOOKED at this for {', '.join(open_eyes(it))}. Do that now with impact, or the decision is a guess")
        elif a.do == "sync-github":
            for it, text in t.sync(github):
                print(f"{label(it['id'])}  {text}")
        elif a.do == "plan":
            ask = (a.fix_by, a.found_in, a.fix_in, a.reason, a.by, a.ai_in_production)
            for i in a.ids:
                t.plan(i, *ask, dry=True)       # all or none
            for i in a.ids:
                it = t.plan(i, *ask)
                print(f"{label(it['id'])}  fix by {it['fix_by']}  found in {it['found_in']}  goes to {it['fix_in']}" + ("  PRODUCTION" if production(it["found_in"]) or production(it["fix_in"]) else ""))
        elif a.do == "applied":
            it = t.applied(a.id, a.env, a.by, kind, a.evidence)
            print(f"{label(it['id'])}  in place in {it['applied_in']}; still to do: {', '.join(missing(it['fix_in'], it['applied_in'])) or 'none'}")
        elif a.do == "fixed":
            print(line(t.fixed(a.id, a.evidence, a.by, kind)))
        elif a.do == "verify":
            it = t.verify(a.id, a.result, a.reason, a.evidence, a.by, kind)
            print(line(it))
            if it["status"] == "final_review":
                print(f"FINAL REVIEW: a person let the AI {it['ai_final']} {label(it['id'])}; check the evidence, then use final with --agent" if it["ai_final"] else
                      f"FINAL REVIEW NEEDED: ask a person to close {label(it['id'])}, retest it, or open it again")
        elif a.do == "delegate":
            for i in a.ids:
                it = t.delegate(i, None if a.stop else a.allow, a.by)
                print(f"{label(it['id'])}  final review: " + (f"the AI may {it['ai_final']}" if it["ai_final"] else "a person"))
        elif a.do == "final":
            print(line(t.final(a.id, a.choice, a.reason, a.by, kind)))
        elif a.do == "policy":
            days = {k: int(v) for k, v in (x.split("=") for x in a.days)}
            if set(days) - set(LEVELS):
                raise Refused(f"severity must be one of {', '.join(LEVELS)}")
            t.log(None, a.by, "person", "stated", "due date policy set", t.setting("policy"), json.dumps(days))
            t.setting("policy", json.dumps(days))
            print("Due dates for new items: " + ", ".join(f"{k} {v} days" for k, v in days.items()))
        elif a.do == "manual":
            if a.id:
                it = t.manual(a.id, a.observed, a.evidence, a.until, a.by, kind)
                print(f"{label(it['id'])}  done by {a.by} until {it['until']}")
            else:
                rows = t.items("manual IS NOT NULL AND status!='closed'")
                for it in rows:
                    print(f"{line(it)}\n      {it['exact_fix'] or ''}" + (f"\n      {it['crosswalk']}" if it["crosswalk"] else ""))
                print(f"{len(rows)} manual actions for people")
        elif a.do == "checks":
            rows = [c for c in t.checks() if a.change in (None, c["change"]) and a.skill in (None, c["skill"]) and (not a.open or c["state"] in ("open", "fail"))]
            for c in rows:
                print(check_line(c))
            print(f"{len(rows)} checks")
        elif a.do == "check":
            t.check(a.id, a.result, a.observed, a.by, kind, a.evidence)
            c = t.checks("c.id=?", (a.id,))[0]
            print(check_line(c))
            return int(c["state"] == "fail")
        elif a.do == "list":
            rows = t.items("status=?" if a.status else "status!='closed'", (a.status,) if a.status else ())
            rows = [r for r in rows if not a.overdue or " OVERDUE" in line(r)]
            print("\n".join(map(line, rows)) or "none")
            print(f"{len(rows)} items")
        elif a.do == "show":
            it = t.item(a.id)
            for k in it.keys():
                if it[k] not in (None, ""):
                    print(f"{k.replace('_', ' '):<16} {label(it[k]) if k == 'id' else it[k]}")
            for c in t.checks("h.item=?", (it["id"],)):
                print(f"{'change check':<16} {check_line(c)}")
        elif a.do == "history":
            rows = t.db.execute("SELECT * FROM history ORDER BY n").fetchall()
            if a.id:        # also what the checks of its change showed before the item was there
                n = t.item(a.id)["id"]
                own = {f"check {c['id']}:" for c in t.checks("h.item=?", (n,))}
                rows = [r for r in rows if r["item"] == n or r["action"].startswith("check ") and r["action"].split(":")[0] + ":" in own]
            for r in rows:
                x = attribution.poam(t, {r["item"]}, r["n"])[0]
                print(f"{r['at']}  {label(r['item']) if r['item'] else '-':<8} {attribution.person(x)} ({r['source']}): {r['action']}. Where: {x['where']}. How: {x['how'] or 'not given'}. Why: {r['reason'] or x['why']}" + (f" [{r['evidence']} sha256 {r['evidence_sha256'][:12]}]" if r["evidence"] else ""))
        elif a.do == "audit":
            bad = t.audit()
            print("\n".join(bad) or "History is complete and matches every item")
            return 1 if bad else 0
        return 0
    except Refused as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
