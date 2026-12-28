#!/usr/bin/env python3
"""Tests on a real database that is not production, or in an approved maintenance window. A named person approves the order before anything connects.

  python3 server.py new      --order order.json --place test             write an order to fill in
  python3 server.py check    --order order.json                          is it complete? Connects to nothing
  python3 server.py approve  --order order.json --by "Dana Lee" --why "..."      only a person, never an AI
  python3 server.py identify --order order.json                          connect, compare name, version and mark, look for signs of production
  python3 server.py run      --order order.json --out DIR                all of the above again, and then the cases

Places: test, lab, factory, spare, preprod, and maintenance (production, inside of an approved window).
A running production database outside of a window gets no test. A person can run a read-only query file there; see facts.py.

A case is a file like a proof, with sections setup, normal_use, control, attack and cleanup, and a line -- kind: read, write, wrong-input, roles,
two-sessions, load or interface. Every case runs in transactions that are rolled back at its end, unless it says -- keeps: yes and the order allows it.
The approval holds for exactly these cases, this server and this time. A changed order or case has to be approved again.
The record holds answers (yes or no), numbers and times. It never holds rows, passwords or the text of your data.

Exit codes: 0 = every case as expected, 1 = something is confirmed, stopped or not run, 2 = error, refused or not approved.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engines              # noqa: E402
import prove                # noqa: E402
import scan as scanner      # noqa: E402
import sqlmodel as M        # noqa: E402
from engines import DatabaseError, Late, Missing        # noqa: E402
from project import bare, sources   # noqa: E402

PLACES = ("test", "lab", "factory", "spare", "preprod", "maintenance")
KINDS = ("read", "write", "wrong-input", "roles", "two-sessions", "load", "interface")
WINDOW_HOURS = {"maintenance": 12}
TEMPLATE = {
    "order": "SQL-1", "place": "test", "purpose": "",
    "server": {"tool": "psql", "args": ["-h", "HOST", "-U", "USER", "-d", "DATABASE"], "password_from": "TEST_DB_PASSWORD", "dialect": "postgres"},
    "roles": {},
    "is": {"name": "", "database": "", "version": "", "mark": {"query": "", "answer": ""}},
    "not_production": {"said_by": "", "connected_to": "What reads or writes this database, and what is behind it: programs, controllers, screens. Write nothing if it is nothing", "signs_accepted": {}},
    "may_write": [], "may_keep": False,
    "limits": {"seconds_per_statement": 5, "minutes": 30, "statements": 5000, "per_second": 50, "sessions": 5},
    "from": "", "until": "", "backup": {"restored_on": "", "by": ""}, "way_back": "", "stand_by": "", "how_to_stop": "Ctrl+C, or the file named stop beside the order",
    "cases": [], "approval": None}

WHO_AM_I = {    # one row: server, database, version
    "postgres": "SELECT coalesce(host(inet_server_addr()), 'local'), current_database(), current_setting('server_version')",
    "mysql": "SELECT @@hostname, DATABASE(), VERSION()",
    "tsql": "SELECT CONCAT(@@SERVERNAME, CHAR(31), DB_NAME(), CHAR(31), CAST(SERVERPROPERTY('ProductVersion') AS VARCHAR(40)))",
    "oracle": "SELECT SYS_CONTEXT('USERENV', 'SERVER_HOST'), SYS_CONTEXT('USERENV', 'DB_NAME'), (SELECT MAX(version) FROM product_component_version) FROM dual",
    "firebird": "SELECT 'local' AS A, RDB$GET_CONTEXT('SYSTEM', 'DB_NAME') AS B, RDB$GET_CONTEXT('SYSTEM', 'ENGINE_VERSION') AS C FROM RDB$DATABASE",
    "sqlite": "SELECT 'file', 'main', sqlite_version()",
    "db2": "SELECT HOST_NAME, CURRENT SERVER, SERVICE_LEVEL FROM TABLE(SYSPROC.ENV_GET_SYS_INFO()), TABLE(SYSPROC.ENV_GET_INST_INFO())"}
SIGNS = {       # a number above 0 is a sign that somebody works with it
    "postgres": (("other sessions", "SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND client_addr IS NOT NULL"), ("copies to other servers", "SELECT count(*) FROM pg_stat_replication"), ("links to other servers", "SELECT count(*) FROM pg_foreign_server"),
                 ("rows written in the last minutes", "SELECT count(*) FROM pg_stat_user_tables WHERE last_autoanalyze > now() - interval '10 minutes'")),
    "mysql": (("other sessions", "SELECT COUNT(*) FROM information_schema.processlist WHERE id <> CONNECTION_ID() AND command <> 'Daemon' AND user NOT IN ('system user', 'event_scheduler')"), ("events that run by themselves", "SELECT COUNT(*) FROM information_schema.events WHERE status = 'ENABLED'")),
    "tsql": (("other sessions", "SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE is_user_process = 1 AND session_id <> @@SPID"), ("links to other servers", "SELECT COUNT(*) FROM sys.servers WHERE is_linked = 1"), ("writes in the last 10 minutes", "SELECT COUNT(*) FROM sys.dm_db_index_usage_stats WHERE database_id = DB_ID() AND last_user_update > DATEADD(MINUTE, -10, GETDATE())"),
             ("copies to other servers", "SELECT COUNT(*) FROM sys.databases WHERE database_id = DB_ID() AND (is_published = 1 OR replica_id IS NOT NULL)")),
    "oracle": (("other sessions", "SELECT COUNT(*) FROM v$session WHERE type = 'USER' AND sid <> SYS_CONTEXT('USERENV', 'SID')"), ("links to other servers", "SELECT COUNT(*) FROM all_db_links"), ("jobs that run by themselves", "SELECT COUNT(*) FROM user_scheduler_jobs WHERE enabled = 'TRUE'")),
    "firebird": (("other sessions", "SELECT COUNT(*) FROM MON$ATTACHMENTS WHERE MON$ATTACHMENT_ID <> CURRENT_CONNECTION AND MON$USER NOT IN ('Cache Writer', 'Garbage Collector')"),),
    "sqlite": ()}
BEGIN = {"tsql": "BEGIN TRANSACTION", "mysql": "START TRANSACTION", "oracle": None, "firebird": None}
SOUNDS_LIVE = re.compile(r"(?i)(?:^|[^a-z])(?:prod|production|live|plant|hist\w*|scada|dcs|hmi)(?:[^a-z]|\d|$)")
STRONG = re.compile(prove.NEVER.pattern + r"|\bDROP\s+(?:DATABASE|LOGIN|USER|ROLE)\b|\bRESTORE\b|\bBACKUP\b|\bRECONFIGURE\b|\bsp_configure\b|\bKILL\b|\bSET\s+(?:GLOBAL|PERSIST)\b|\bALTER\s+(?:DATABASE|LOGIN|SERVER|USER|ROLE)\b|\bCREATE\s+(?:LOGIN|USER|ROLE)\b|\bGRANT\b|\bREVOKE\b|\bDENY\b|\bOPENQUERY\b|\bOPENROWSET\b|\bFLUSH\b|\bCHECKPOINT\b|\bDBCC\b|\bpg_terminate_backend\b|\bpg_promote\b|\bVACUUM\s+FULL\b|\bTRUNCATE\b|\bEXEC\w*\s*\([^)]*\)\s*AT\b")
SAVES = re.compile(r"(?i)^\s*(?:COMMIT|END\s+TRANSACTION|SET\s+AUTOCOMMIT|SET\s+IMPLICIT_TRANSACTIONS\s+OFF|PREPARE\s+TRANSACTION|ALTER|CREATE|DROP)\b")


class Refused(Exception):
    """The order, or what stands behind it, does not allow this."""


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save(path, o):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(o, fh, indent=2)


def when(text):
    """A time with its zone."""
    t = dt.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError(f"{text}: write the zone, too, such as 2026-05-04T06:00+02:00")
    return t


def cases_of(o, base):
    out = []
    for c in o.get("cases") or []:
        c = c if isinstance(c, dict) else {"file": c}
        out.append({**c, "path": os.path.join(base, c.get("file", ""))})
    return out


def digest(o, base):
    """What the person approved: the whole order, and every case."""
    h = hashlib.sha256(json.dumps({k: v for k, v in o.items() if k != "approval"}, sort_keys=True).encode())
    for c in cases_of(o, base):
        with open(c["path"], "rb") as fh:
            h.update(hashlib.sha256(fh.read()).digest())
        if c.get("target"):
            with open(os.path.join(base, c["target"].rpartition(":")[0]), "rb") as fh:
                h.update(hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def problems(o, base, now=None):
    """What is missing or not allowed. Nobody can approve an order with a problem."""
    out, place = [], o.get("place")
    need = lambda ok, text: None if ok else out.append(text)
    if place not in PLACES:
        return [f"the place is one of {', '.join(PLACES)}. A running production database outside of a window gets no test"]
    s = o.get("server") or {}
    need(s.get("tool") or s.get("driver"), "server: which tool or driver reaches it?")
    need(not re.search(r"(?i)password\s*[=:]\s*[^;\s{]|pwd\s*=\s*[^;\s{]|-P\s*\S|://[^:/@\s]+:[^@\s]+@", json.dumps(s).replace("password_from", "").replace("password_key", "")), "server: a password stands in the order. Write the name of the variable in password_from")
    need(not any("HOST" == x or "DATABASE" == x or "USER" == x for x in map(str, s.get("args", []))), "server: HOST, USER and DATABASE are still the words of the template")
    me = o.get("is") or {}
    for k in ("name", "database", "version"):
        need(str(me.get(k) or "").strip(), f"is.{k}: what does the server say about itself? It is compared before the first statement")
    mark = me.get("mark") or {}
    need(mark.get("query") and str(mark.get("answer") or "").strip(), "is.mark: a query and its answer that only this database gives, such as a table test_mark with one row. Production must not have it")
    if mark.get("query"):
        need(reads(mark["query"], s.get("dialect", "ansi")), "is.mark: the query may only read")
    said = o.get("not_production") or {}
    if place == "maintenance":
        need(o.get("backup", {}).get("restored_on") and o["backup"].get("by"), "backup: when was the backup restored once, and by whom?")
        for k, t in (("way_back", "what brings the plant back when it goes wrong?"), ("stand_by", "who from the plant stands by?")):
            need(len(str(o.get(k) or "").split()) > 1, f"{k}: {t}")
    else:
        need(len(str(said.get("said_by") or "").split()) > 1, "not_production.said_by: which person says that it is not production?")
        need(str(said.get("connected_to") or "").strip() and not said["connected_to"].startswith("What reads"), "not_production.connected_to: what reads or writes it, and what stands behind it?")
        if o.get("may_keep"):
            need(o.get("backup", {}).get("restored_on") or len(str(o.get("way_back") or "").split()) > 1, "changes that stay need a restored backup, or a way to make the copy again")
    try:
        a, b = when(o.get("from")), when(o.get("until"))
        need(a < b, "until is before from")
        need((b - a).total_seconds() <= 3600 * WINDOW_HOURS.get(place, 24 * 31), f"the time is longer than {WINDOW_HOURS.get(place, 24 * 31)} hours")
        need(b > (now or dt.datetime.now(dt.timezone.utc)), "the time is over")
    except (ValueError, TypeError) as exc:
        out.append(f"from, until: {exc}")
    lim = o.get("limits") or {}
    for k, most in (("seconds_per_statement", 60), ("minutes", 720), ("statements", 1_000_000), ("per_second", 2000), ("sessions", 100)):
        need(isinstance(lim.get(k), (int, float)) and 0 < lim[k] <= most, f"limits.{k}: a number up to {most}")
    need(o.get("cases"), "cases: which cases run?")
    for c in cases_of(o, base):
        name = os.path.basename(c["path"])
        try:
            head, sections = prove.read_proof(c["path"])
        except (OSError, ValueError) as exc:
            out.append(f"case {name}: {exc}")
            continue
        need(head.get("kind") in KINDS, f"case {name}: -- kind: one of {', '.join(KINDS)}")
        need(all(sections.get(x) for x in ("normal_use", "control", "attack")), f"case {name}: normal_use, control and attack are needed")
        for step, what in steps_of(sections):
            bad = STRONG.search(what)
            need(not bad, f"case {name}: {bad[0].strip()[:40] if bad else ''} reaches further than a test here may. Give it to dynamic testing (leftovers.py)")
            if step == "session" and " as " in what:
                need(what.split(" as ")[1].strip() in (o.get("roles") or {}), f"case {name}: the role {what.split(' as ')[1].strip()} is not in roles")
        if head.get("keeps", "").startswith("y"):
            need(o.get("may_keep"), f"case {name}: it keeps its changes, and the order does not allow that (may_keep)")
            need(sections.get("cleanup"), f"case {name}: it keeps its changes, so it needs a cleanup")
        if c.get("target"):
            need(target(c, base, s.get("dialect")), f"case {name}: nothing found at {c['target']}")
    return out


def steps_of(sections):
    return [(w, v) for x in sections.values() for w, v in x if w in ("sql", "send", "repeat", "session")]


def reads(sql, dialect):
    """Does it only read?"""
    u = M.Unit("x", sql, M.dialect_named(dialect)[0] or "ansi")
    return not u.modules and bool(u.statements) and all(s.kind in ("SELECT", "WITH", "SHOW", "EXPLAIN") and not re.search(r"\bINTO\b(?! \x01)|\b(?:INSERT|UPDATE|DELETE|MERGE|NEXTVAL|SETVAL)\b", s.n) for s in u.statements)


def target(c, base, dialect):
    file, _, line = c["target"].rpartition(":")
    return prove.target_of({"file": file, "line": int(line)}, base, dialect)


def approved(o, base):
    a = o.get("approval")
    if not a:
        raise Refused("nobody approved this order")
    if a.get("sha256") != digest(o, base):
        raise Refused("the order or a case was changed after the approval. A person has to approve it again")


def approve(o, base, a):
    if os.environ.get("ACTOR_MODEL") or getattr(a, "model", None) or getattr(a, "agent", None):
        raise Refused("an AI cannot approve an order. The person runs this command, without --model and --agent")
    if len(str(a.by or "").split()) < 2 or len(str(a.why or "").split()) < 3:
        raise Refused("who approves (--by, first and last name), and why (--why)?")
    lack = problems(o, base)
    if lack:
        raise Refused("the order is not complete:\n- " + "\n- ".join(lack))
    o["approval"] = {"by": a.by, "on": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "why": a.why, "sha256": digest(o, base)}


# ---------- the server
def ask(s, sql, dialect, seconds):
    rows = s.run(sql, seconds)
    row = [str(x or "") for x in rows[0]] if rows else []
    return row[0].split("\x1f") if len(row) == 1 and "\x1f" in row[0] else row


def identify(o, s):
    """Is it the server that the person approved, and does nobody work with it? Returns what was seen."""
    d, me, sec = o["server"].get("dialect", "ansi"), o["is"], o["limits"]["seconds_per_statement"]
    d = M.dialect_named(d)[0] or "ansi"
    if d not in WHO_AM_I:
        got = [me["name"], me["database"], me["version"]]
        seen = {"server": "not asked, because this kind of database has no query here; only the mark was compared"}
    else:
        got = ask(s, WHO_AM_I[d], d, sec)
        seen = {"server": got[0], "database": got[1], "version": got[2]}
        for k, have in zip(("name", "database", "version"), got):
            want = str(me[k])
            if want.lower() != have.lower() and not (k == "version" and have.lower().startswith(want.lower())) and not (k == "database" and os.path.basename(have).lower() == want.lower()):
                raise Refused(f"this is not the approved server: {k} is {have!r}, and the order says {want!r}. Nothing was tested")
    try:
        mark = ask(s, me["mark"]["query"], d, sec)
    except DatabaseError:
        mark = []
    if not mark or mark[0].strip() != str(me["mark"]["answer"]).strip():
        raise Refused("the mark of the approved database is not there. Nothing was tested")
    signs = {}
    if SOUNDS_LIVE.search(" ".join(got[:2])):
        signs["name"] = "its name sounds like production"
    for name, q in SIGNS.get(d, ()):
        try:
            n = ask(s, q, d, sec)
            if n and n[0].isdigit() and int(n[0]) > 0:
                signs[name] = int(n[0])
        except DatabaseError:
            signs[name] = "could not be asked: the account may not see it"
    ok = (o.get("not_production") or {}).get("signs_accepted") or {}
    seen["signs"] = signs
    open_ = [k for k in signs if len(str(ok.get(k, "")).split()) < 3]
    if open_:
        raise Refused("signs that somebody uses this database: " + "; ".join(f"{k}: {signs[k]}" for k in open_) + ". Ask the person. If it is right, they write the reason under not_production.signs_accepted, and approve again. Nothing was tested")
    return seen


class Guard:
    """Looks at every statement before it is sent, and holds to the limits."""
    def __init__(self, o, base, keeps):
        self.o, self.base, self.keeps, self.n, self.last = o, base, keeps, 0, 0.0
        self.end = min(time.monotonic() + 60 * o["limits"]["minutes"], time.monotonic() + (when(o["until"]) - dt.datetime.now(dt.timezone.utc)).total_seconds())
        self.may = [x.upper() for x in o.get("may_write") or []]
        self.dialect = M.dialect_named(o["server"].get("dialect", "ansi"))[0] or "ansi"

    def stop(self):
        if os.path.exists(os.path.join(self.base, "stop")):
            raise Refused("stopped by a person: the file named stop is there")
        if time.monotonic() > self.end:
            raise Refused("the approved time is over")

    def look(self, sql):
        self.stop()
        self.n += 1
        if self.n > self.o["limits"]["statements"]:
            raise Refused(f"more than {self.o['limits']['statements']} statements")
        bad = STRONG.search(sql)
        if bad:
            raise Refused(f"{bad[0].strip()[:40]} is not sent here")
        if SAVES.search(sql) and not self.keeps:
            raise Refused(f"{sql.split()[0]} would stay after the test, and this case does not keep anything")
        u = M.Unit("x", sql, self.dialect)
        for st in u.statements + [x for m in u.modules for x in m.statements]:
            for t in re.findall(r"^(?:INSERT(?: INTO)?|UPDATE|DELETE(?: FROM)?|MERGE(?: INTO)?|REPLACE(?: INTO)?|CREATE (?:TEMP(?:ORARY)? )?TABLE|ALTER TABLE|DROP TABLE(?: IF EXISTS)?) ([\w.$#@]+)", st.n):
                if t.startswith(("#", "@")) or "TEMP" in st.n[:22]:
                    continue
                if not any(t == m or bare(t) == bare(m) and ("." not in t or "." not in m) for m in self.may):
                    raise Refused(f"{t.lower()} is not in may_write")

    def pace(self):
        gap = 1.0 / self.o["limits"]["per_second"] - (time.monotonic() - self.last)
        if gap > 0:
            time.sleep(gap)
        self.last = time.monotonic()


def play(o, base, c, opened):
    """One case. Every section begins in a new transaction and is taken back."""
    head, sections = prove.read_proof(c["path"])
    keeps = head.get("keeps", "").startswith("y") and o.get("may_keep")
    g = Guard(o, base, keeps)
    d, sec = g.dialect, min(o["limits"]["seconds_per_statement"], head["seconds"])
    aim = target(c, base, o["server"].get("dialect")) if c.get("target") else {"text": "", "name": c.get("name", ""), "kind": "STATEMENT"}
    out = {"case": os.path.basename(c["path"]), "kind": head["kind"], "why": head.get("why", ""), "finding": c.get("finding", "")}

    def new(role):
        if len(opened) >= o["limits"]["sessions"]:
            raise DatabaseError(f"more than {o['limits']['sessions']} sessions")
        s = engines.server(o["roles"][role] if role else o["server"])
        opened.append(s)
        if not keeps and d in ("tsql", "mysql", "postgres", "sqlite", "ansi", "timeseries"):
            s.run(BEGIN.get(d, "BEGIN"), sec)
        return s
    try:
        for name in ("normal_use", "control", "attack"):
            p = prove.Player(new, aim, head, d, sec, look=g.look, pace=g.pace)
            began = time.monotonic()
            try:
                why = ""
                if sections.get("setup"):
                    said, why = p.play(sections["setup"])
                if why and "neither" not in why:
                    out[name] = {"answer": None, "problem": "setup: " + why}
                    continue
                p.late = False
                said, why = p.play(sections[name])
                out[name] = {"answer": said, "problem": why, "late": p.late, "statements": p.statements, "seconds": round(time.monotonic() - began, 2)}
            finally:
                for s in p.sessions.values():
                    if not keeps:
                        try:
                            s.run("ROLLBACK", sec)
                        except (DatabaseError, Late):
                            pass
                    s.close()
                    opened.remove(s)
                if keeps and sections.get("cleanup"):
                    q = prove.Player(new, aim, head, d, sec, look=g.look)
                    _, why = q.play(sections["cleanup"])
                    for s in q.sessions.values():
                        s.close()
                        opened.remove(s)
                    if why and "neither" not in why:
                        raise Refused(f"the cleanup of {out['case']} failed: {why}. A person looks at the database before anything else runs")
    except Refused as exc:
        return {**out, "result": "stopped", "detail": str(exc)}
    n, q, a = (out[k] for k in ("normal_use", "control", "attack"))
    hang = a.get("late") and head["kind"] in ("load", "two-sessions", "wrong-input")
    lost = [f"{k}: {v['problem'] or 'did not answer as it should'}" for k, v, want in (("normal_use", n, 1), ("control", q, 0)) if v["answer"] != want] + ([f"attack: {a['problem']}"] if a["answer"] is None and not hang else [])
    return {**out, "result": "inconclusive" if lost else "confirmed" if a["answer"] == 1 or hang else "not_reproduced", "detail": "; ".join(lost)}


def run(o, base, path, a):
    approved(o, base)
    lack = problems(o, base)
    if lack:
        raise Refused("the order is not complete:\n- " + "\n- ".join(lack))
    if dt.datetime.now(dt.timezone.utc) < when(o["from"]):
        raise Refused(f"the approved time begins at {o['from']}")
    opened, results, seen = [], [], {}
    try:
        s = engines.server(o["server"])
        opened.append(s)
        seen = identify(o, s)
        s.close()
        opened.remove(s)
        print(f"{seen.get('server')} {seen.get('database', '')} {seen.get('version', '')}: this is the approved database")
        if a.action == "identify":
            return [], seen
        for c in cases_of(o, base):
            r = play(o, base, c, opened)
            results.append(r)
            print(f"{r['result']:<15} {r['case']} ({r['kind']})" + (f"\n                {r['detail']}" if r["detail"] else ""))
            if r["result"] == "stopped":
                break
    except KeyboardInterrupt:
        results.append({"case": "", "kind": "", "result": "stopped", "detail": "stopped by a person"})
    finally:
        for s in list(opened):
            s.close()
    done = {r["case"] for r in results}
    results += [{"case": os.path.basename(c["path"]), "kind": "", "result": "not_run", "detail": "the run was stopped before"} for c in cases_of(o, base) if os.path.basename(c["path"]) not in done]
    return results, seen


def report(o, results, seen):
    out = [f"# Tests on a real database: {o['order']}", "", f"Place: **{o['place']}**. Server {seen.get('server', '')}, database {seen.get('database', '')}, version {seen.get('version', '')}.", "",
           f"Approved by {o['approval']['by']} on {o['approval']['on']}: {o['approval']['why']}", "", f"Signs of use: {', '.join(f'{k}: {v}' for k, v in (seen.get('signs') or {}).items()) or 'none seen'}.", "", "| Case | Kind | Result | Detail | Finding |", "|---|---|---|---|---|"]
    out += [f"| {r['case']} | {r['kind']} | {r['result'].replace('_', ' ')} | {prove.cell(r['detail'])} | {r.get('finding', '')} |" for r in results]
    return "\n".join(out + ["", "The record holds answers, numbers and times. No rows and no passwords were stored."]) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("new", "check", "approve", "identify", "run"))
    ap.add_argument("--order", required=True)
    ap.add_argument("--place", choices=PLACES, default="test")
    ap.add_argument("--out", default="server-test-results")
    a = scanner.parse(ap)
    base = os.path.dirname(os.path.abspath(a.order))
    try:
        if a.action == "new":
            if os.path.exists(a.order):
                raise Refused(f"{a.order} exists already")
            save(a.order, dict(TEMPLATE, place=a.place))
            print(f"Fill in {a.order}. Then: server.py check")
            return 0
        o = load(a.order)
        if a.action == "check":
            lack = problems(o, base)
            print("\n".join(f"- {x}" for x in lack) or "The order is complete. A person approves it now.")
            return 1 if lack else 0
        if a.action == "approve":
            approve(o, base, a)
            save(a.order, o)
            print(f"{o['order']} is approved by {a.by}, for {len(o['cases'])} cases, until {o['until']}")
            return 0
        results, seen = run(o, base, a.order, a)
        if a.action == "identify":
            return 0
        scanner.exposure.keep_private(a.out) if scanner.exposure else os.makedirs(a.out, exist_ok=True)
        ap_ = o["approval"]
        earlier = [{"what": "tests on a real database approved", "about": o["order"], "by": ap_["by"], "when": ap_["on"], "where": o["place"], "how": "server.py approve", "why": ap_["why"]}] if False else []
        who = scanner.trail("tests on a real database", ", ".join(f"{sum(r['result'] == k for r in results)} {k.replace('_', ' ')}" for k in ("confirmed", "not_reproduced", "inconclusive", "stopped", "not_run") if any(r["result"] == k for r in results)), f"{o['place']}: {seen.get('server', o['is']['name'])}", earlier, os.path.basename(a.order))
        with open(os.path.join(a.out, "server-results.json"), "w", encoding="utf-8") as fh:
            json.dump({"tool": scanner.TOOL, "version": scanner.VERSION, "order": o["order"], "place": o["place"], "seen": seen, "approval": ap_, "results": results, "attribution": who}, fh, indent=2)
        with open(os.path.join(a.out, "server-report.md"), "w", encoding="utf-8") as fh:
            fh.write(report(o, results, seen) + scanner.trail_text(who))
        return 0 if all(r["result"] == "not_reproduced" for r in results) else 1
    except (Refused, Missing) as exc:
        print(f"Refused: {exc}", file=sys.stderr)
    except (DatabaseError, Late) as exc:
        print(f"The database: {exc}", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
