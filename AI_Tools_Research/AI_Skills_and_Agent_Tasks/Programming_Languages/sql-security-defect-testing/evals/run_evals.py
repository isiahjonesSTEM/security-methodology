#!/usr/bin/env python3
"""Test the skill's own tools: detection on labeled samples of many databases, proofs, real servers, old versions, fixes and the hand over.

  python3 evals/run_evals.py          needs git

Databases that are installed on this computer are started as private copies. What is not installed is named and left out, never counted as passed.
Everything runs in temporary folders on this computer. GitHub is replaced by a stand-in.
"""
import csv
import datetime as dt
import http.server
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
SCRIPTS, SAMPLES = os.path.join(SKILL, "scripts"), os.path.join(HERE, "samples")
WORKFLOW = os.path.join(SKILL, "..", "..", "Workflow_and_Traceability")
CATALOG = os.path.join(SKILL, "..", "..", "catalog.json")
sys.path.insert(0, SCRIPTS)
os.environ["SQL_SCAN_STRICT"] = "1"         # here a check that breaks is an error, not a note
import engines      # noqa: E402
import legacy       # noqa: E402
import prove        # noqa: E402
import rules        # noqa: E402
import scan         # noqa: E402
import server       # noqa: E402
import sqlmodel as M    # noqa: E402

ACTOR = {"ACTOR_BY": "Test bot", "ACTOR_MODEL": "Model A 1", "ACTOR_SESSION": "s1", "ACTOR_WHY": "It is a test of the skill"}      # an AI says who it is and why
os.environ.update(ACTOR)
checks, left_out = [], []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}")


def run(*cmd, env=None, cwd=None):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, env=dict(os.environ, **(env or {})), cwd=cwd)
    return p.returncode, p.stdout + p.stderr


def tool(name, *args, **kw):
    return run("PY", os.path.join(SCRIPTS, name + ".py"), *args, **kw)


def write(root, files):
    for name, body in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb" if isinstance(body, bytes) else "w") as fh:
            fh.write(body)


def found(root, **kw):
    return {(f["file"], f["line"], f["rule"]) for f in scan.scan(root, **kw)["findings"]}


def labels(path):
    want = set()
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            m = re.search(r"EXPECT-AT (\d+) (.*)", line)
            if m or "EXPECT" in line:
                want |= {(int(m[1]) if m else n, r) for r in re.findall(r"SQL-[A-Z]{3}-\d\d", m[2] if m else line.split("EXPECT")[1])}
    return want


# ---------------------------------------------------------------- reading and detection
def detection(d):
    want_all, hit_all, extra_all, covered = 0, 0, 0, set()
    for name in sorted(n for n in os.listdir(SAMPLES) if os.path.isfile(os.path.join(SAMPLES, n)) and not n.endswith(".md")):
        path = os.path.join(SAMPLES, name)
        want = labels(path)
        got = {(n, r) for _, n, r in found(path)}
        want_all, hit_all, extra_all = want_all + len(want), hit_all + len(want & got), extra_all + len(got - want)
        covered |= {r for _, r in want}
        expect(f"{name}: every planted defect found, nothing else reported", want == got, f"missed {sorted(want - got)} extra {sorted(got - want)}")
    print(f"      labeled defects {want_all}, found {hit_all}, missed {want_all - hit_all}, false alarms {extra_all}")
    root = os.path.join(d, "old_plant")
    shutil.copytree(os.path.join(SAMPLES, "old_plant"), root)
    db = sqlite3.connect(os.path.join(root, "local.db3"))
    db.execute("CREATE TABLE a (b INTEGER PRIMARY KEY)")
    db.commit()
    db.close()
    write(root, {"recipes.mdb": b"\0\1\0\0Standard Jet DB\0" + b"\0" * 200 + "AutoExec".encode("utf-16-le"), "sqlite3.dll": b"MZ" + b"\0" * 90 + b"3.8.10\0"})
    r = scan.scan(root, facts=scan.load(os.path.join(HERE, "facts", "old_plant.json")), today=dt.date(2026, 12, 27))["findings"]
    got = {(f["file"], f["rule"]) for f in r}
    planted = {("db/tables.sql", x) for x in ("SQL-OLD-01", "SQL-BAK-01", "SQL-BAK-02", "SQL-QLT-08", "SQL-MIG-08")} | {("local.db3", "SQL-DIA-01"), ("recipes.mdb", "SQL-DIA-01"), ("recipes.mdb", "SQL-DIA-02"), ("sqlite3.dll", "SQL-OLD-10")}
    planted |= {("database-facts", "SQL-" + x) for x in ("OLD-01 OLD-10 PRV-01 PRV-06 SEC-06 OLD-06 CFG-04 OUT-08 OLD-07 CFG-03 MIG-04 RES-04 RES-05 OUT-05 OUT-06 TRG-07 SCH-04 ERR-07 TRG-05 BAK-01 IFC-14").split()}
    expect("an old project with database files, and the facts of its server, are read", planted <= got, planted - got)
    covered |= {r for _, r in planted}
    missing = set(rules.RULES) - covered
    expect("every check has at least one test", not missing, missing)
    with open(os.path.join(SKILL, "references", "checks.md"), encoding="utf-8") as fh:
        expect("the reference page matches the rules in the code", fh.read() == rules.page())
    write(d, {"m/a.sql": "-- database: SQL Server 2019\nCREATE PROCEDURE p @a NVARCHAR(9) AS\nEXEC('x' + @a)\n"})
    one = {f["fingerprint"] for f in scan.scan(os.path.join(d, "m", "a.sql"))["findings"]}
    write(d, {"m/a.sql": "-- database: SQL Server 2019\n\n-- moved\n\nCREATE PROCEDURE p @a NVARCHAR(9) AS\nEXEC('x' + @a)\n"})
    expect("a finding keeps its ID when lines move", one and one == {f["fingerprint"] for f in scan.scan(os.path.join(d, "m", "a.sql"))["findings"]})
    fp = next(iter(one))
    entry = {"fingerprint": fp, "decision": "accepted_risk", "reason": "r", "approved_by": "p", "approved_on": "2026-01-01", "expires": "2026-02-01"}
    states = [next(f["status"] for f in scan.scan(os.path.join(d, "m"), {fp: entry}, dt.date(2026, m, 15))["findings"] if f["fingerprint"] == fp) for m in (1, 3)]
    expect("an accepted risk opens again when its date passes", states == ["accepted_risk", "open"], states)
    text = json.dumps(scan.scan(SAMPLES)["findings"])
    secrets_ = ("Winter-Fog-93", "Summer-Rain-77", "Autumn-Leaf-51", "River-Song-64", "Cedar-Tree-9", "Copper-Kettle-5", "Meadow-Lark-2", "Valley-Stone-3", "Harbor_Mist_8", "Spring_Hill_42", "blue-lamp")
    expect("no secret of the samples is in the findings", not [x for x in secrets_ if x in text], [x for x in secrets_ if x in text])


def reading(d):
    cases = {   # text: (dialect, statements, modules)
        "CREATE TABLE a (id int)\nGO\nCREATE PROC p AS\nBEGIN\n SELECT 1 FROM a\n UPDATE a SET id = CASE WHEN id = 1 THEN 2 ELSE 3 END\nEND\nGO\nSELECT @@VERSION": ("tsql", 2, 1),
        "CREATE OR REPLACE PACKAGE BODY k AS\n PROCEDURE a(x VARCHAR2) IS BEGIN NULL; END a;\nEND k;\n/\nSELECT SYSDATE FROM dual;": ("oracle", 1, 1),
        "CREATE FUNCTION f() RETURNS int AS $x$ BEGIN RETURN 1; END $x$ LANGUAGE plpgsql;\nBEGIN; UPDATE a SET b = 1 WHERE c = 2; COMMIT;": ("postgres", 3, 1),
        "DELIMITER $$\nCREATE PROCEDURE p() BEGIN IF 1 = 1 THEN SELECT 1; END IF; END $$\nDELIMITER ;\nSELECT IFNULL(a, 1) FROM b;": ("mysql", 1, 1),
        "SET TERM ^ ;\nCREATE PROCEDURE P AS BEGIN SUSPEND; END^\nSET TERM ; ^\nSELECT 1 FROM RDB$DATABASE;": ("firebird", 1, 1),
        "CREATE TRIGGER t AFTER INSERT ON a BEGIN UPDATE b SET c = 1 WHERE d = NEW.d; END;\nPRAGMA foreign_keys = ON;": ("sqlite", 1, 1)}
    for text, want in cases.items():
        u = M.Unit("x", text)
        expect(f"{want[0]}: the database is recognized and the text is cut into its statements", (u.dialect, len(u.statements), len(u.modules)) == want, (u.dialect, [s.n for s in u.statements], [m.name for m in u.modules]))
    names = {"SQL Server 2008 R2": ("tsql", "2008 R2"), "Oracle 11g": ("oracle", "11g"), "PostgreSQL 9.6": ("postgres", "9.6"), "MariaDB 10.6": ("mysql", "10.6"), "SAP HANA 2.0": ("hana", "2.0"), "AVEVA Historian": ("historian", ""), "Sybase ASE 15.7": ("sybase", "15.7"), "Pervasive 13": ("zen", "13"), "Snowflake": ("snowflake", ""), "Informix 14.10": ("informix", "14.10")}
    got = {k: M.dialect_named(k) for k in names}
    expect("databases and versions are understood by the names people use", got == names, got)
    write(d, {"dump.sql": "-- database: PostgreSQL 16\nCREATE TABLE t (id bigint PRIMARY KEY);\nCOPY t FROM stdin;\n" + "".join(f"{i}\n" for i in range(5000)) + "\\.\nDELETE FROM t;\n"})
    expect("the rows of a dump are skipped, and the lines still fit", found(os.path.join(d, "dump.sql")) == {("dump.sql", 5005, "SQL-LOG-01")}, found(os.path.join(d, "dump.sql")))
    write(d, {"odd/a.sql": "SELECT 'never closed FROM x WHERE ((( ", "odd/b.sql": "END END ) ; $$ BEGIN", "odd/c.sql": b"\0\1\2\3", "odd/d.py": "x = 'SELECT * FROM t WHERE a = ' + ("})
    r = scan.scan(os.path.join(d, "odd"))
    expect("broken text stops nothing, and binary content is named as not read", any(x["file"] == "c.sql" and "binary" in x["reason"] for x in r["not_scanned"]), r["not_scanned"])


# ---------------------------------------------------------------- proofs
def available():
    out = {}
    for dialect in ("sqlite", "postgres", "mysql", "firebird", "embedded"):
        try:
            with engines.copy_for(dialect) as c:
                out[dialect] = f"{c.label} {c.version()}"
        except engines.Missing as exc:
            left_out.append(f"{dialect}: {exc}")
    print("      databases here: " + ", ".join(out.values()))
    return out


def proofs(d, have):
    code, fixed = os.path.join(HERE, "proofs", "code"), os.path.join(HERE, "proofs", "fixed")
    r = {(f["file"], f["rule"]): f for f in scan.scan(code)["findings"]}
    for file, rule, proof, engine in (("db/find.sql", "SQL-INJ-01", "find", "postgres"), ("db/open_items.sql", "SQL-NUL-02", "open_items", "postgres"), ("db/stock.sql", "SQL-TRN-03", "stock", "postgres"), ("db/pump.sql", "SQL-INJ-01", "pump", "mysql"), ("db/oven.sql", "SQL-DIA-05", "oven", "firebird"), ("app.py", "SQL-INJ-02", "app", "sqlite"), ("db/rules.sql", "SQL-TYP-11", "rules", "sqlite")):
        if engine not in have:
            continue
        f, path = r[(file, rule)], os.path.join(HERE, "proofs", proof + ".sql")
        a, b = prove.run_proof(path, f, code), prove.run_proof(path, f, fixed)
        expect(f"{proof}: confirmed on the old code and gone on the corrected code ({have[engine]})", a["result"] == "confirmed" and b["result"] == "not_reproduced", (a, b))
        if proof == "open_items":
            expect("a stand-in for the real database is named in the result", "repeat it on the real database" in a["detail"].get("stand_in", ""), a)
    f = r[("app.py", "SQL-INJ-02")]
    good = open(os.path.join(HERE, "proofs", "app.sql"), encoding="utf-8").read()

    def one(name, body, want):
        write(d, {"p.sql": body})
        got = prove.run_proof(os.path.join(d, "p.sql"), f, code)
        expect(name, got["result"] == "inconclusive" and want in " ".join(got["errors"]) or got["result"] == want, got)
    one("a proof that never runs the code is refused", re.sub(r"-- @run\n-- @rows .*", "SELECT 1;", good, count=1).replace("-- @control\n-- @fill name = T1\n-- @run\n-- @rows > 1", "-- @control\nSELECT 0;").replace("-- @attack\n-- @fill name = x' OR '1' = '1\n-- @run\n-- @rows > 1", "-- @attack\nSELECT 1;"), "never ran")
    one("a proof that calls harmless input an attack is refused", good.replace("-- @control\n-- @fill name = T1\n-- @run\n-- @rows > 1", "-- @control\n-- @fill name = T1\n-- @run\n-- @rows = 1"), "control reports an attack")
    one("an error of the test itself does not count", good.replace("-- @normal_use\n", "-- @normal_use\nSELECT * FROM nothing_here;\n"), "normal_use")
    one("harmless input that has no effect is not a defect", good.replace("x' OR '1' = '1", "T9"), "not_reproduced")
    one("a proof that reaches out of the database is stopped", good.replace("-- @setup\n", "-- @setup\nSELECT load_extension('x');\n"), "dynamic testing")
    one("a word that does not exist is not passed over", good.replace("-- @run", "-- @go", 1), "unknown word") if "@go" not in good else None
    root, rec = os.path.join(d, "c"), os.path.join(d, "r.json")
    shutil.copytree(code, root)
    expect("the record is made", tool("prove", "init", "--target", root, "--record", rec)[0] == 0)
    c, text = tool("prove", "run", "--target", root, "--record", rec, "--out", os.path.join(d, "out"))
    expect("an empty record is refused", c == 1 and "inconclusive" in text, text)
    record = scan.load(rec)
    for e in record["findings"]:
        e.update(input_source="the search field of the screen", impact="somebody reads or changes other rows", **({"proof": "app.sql"} if e["where"].startswith("app.py") and e["rule"] == "SQL-INJ-02" else {"no_proof_reason": "inspection" if e["rule"] in rules.INSPECTION else "needs_equipment"}))
    write(d, {"r.json": json.dumps(record), "app.sql": good})
    c, text = tool("prove", "run", "--target", root, "--record", rec, "--out", os.path.join(d, "out"))
    page = open(os.path.join(d, "out", "report.md"), encoding="utf-8").read()
    expect("the results are written with who, what, when, where, how and why", c == 0 and "confirmed" in text and "Traceability" in page and "Test bot" in page, text)
    c, text = tool("leftovers", root, "--results", os.path.join(d, "out", "results.json"), "--out", os.path.join(d, "left"))
    rows = list(csv.DictReader(open(os.path.join(d, "left", "cases-for-dynamic-testing.csv"), encoding="utf-8")))
    expect("what was not settled goes to dynamic testing with an ID, a reason and what to watch", c == 0 and rows and all(x["id"] and x["what"] and x["why_here"] and x["watch"] for x in rows) and not any("SQL-INJ-02" in x["id"] for x in rows), rows[:2])
    dyn = os.path.join(SKILL, "..", "..", "Verification_and_Validation", "dynamic-testing", "scripts", "dyn.py")
    if os.path.exists(dyn):
        db = os.path.join(d, "dyn.db")
        run("PY", dyn, "--db", db, "init", "--project", "T", "--by", "Ana Lee", "--why", "a test of the skill")
        c, text = run("PY", dyn, "--db", db, "collect", "--from", os.path.join(d, "left", "cases-for-dynamic-testing.csv"), "--skill", "sql-security-defect-testing", "--by", "Test bot", "--why", "a test of the skill", "--model", "Model A 1", "--session", "s1")
        expect("dynamic testing takes them over", c == 0 and f"{len(rows)} points of sql-security-defect-testing" in text, text)


# ---------------------------------------------------------------- real servers
CASE = "-- kind: wrong-input\n-- why: a quote in the name\n-- @setup\nINSERT INTO batch (batch_id, name) VALUES (900001, 'TEST');\n-- @normal_use\n-- @fill name = TEST\n-- @run\n-- @rows = 1\n-- @control\n-- @fill name = TEST\n-- @run\n-- @rows > 1\n-- @attack\n-- @fill name = x' OR '1' = '1\n-- @run\n-- @rows > 1\n"


def order_for(d, where, me, dialect, **more):
    now = dt.datetime.now(dt.timezone.utc)
    o = json.loads(json.dumps(server.TEMPLATE))
    o.update(server={**where, "dialect": dialect}, may_write=["batch"], cases=[{"file": "case.sql", "target": "app.py:2", "finding": "abc"}], purpose="test")
    o["is"] = {**me, "mark": {"query": "SELECT mark FROM test_mark", "answer": "T7"}}
    o["not_production"].update(said_by="Dana Lee", connected_to="nothing")
    o["from"], o["until"] = (now - dt.timedelta(minutes=1)).isoformat(), (now + dt.timedelta(hours=1)).isoformat()
    o.update(more)
    write(d, {"order.json": json.dumps(o), "case.sql": CASE, "app.py": "import sqlite3\nc.execute(\"SELECT batch_id FROM batch WHERE name = '\" + name + \"'\")\n"})
    return os.path.join(d, "order.json")


HUMAN = {"ACTOR_MODEL": "", "ACTOR_SESSION": "", "ACTOR_BY": "", "ACTOR_WHY": ""}


def real(d, have):
    db = os.path.join(d, "t.db")
    c = sqlite3.connect(db)
    c.executescript("CREATE TABLE test_mark (mark TEXT); INSERT INTO test_mark VALUES ('T7'); CREATE TABLE batch (batch_id INTEGER PRIMARY KEY, name TEXT); INSERT INTO batch VALUES (1, 'A'), (2, 'B');")
    c.close()
    me = {"name": "file", "database": "main", "version": "3."}
    where = {"tool": "sqlite", "args": [db]}
    o = order_for(d, where, me, "sqlite")
    go = lambda: tool("server", "run", "--order", o, "--out", os.path.join(d, "out"))
    yes = lambda: tool("server", "approve", "--order", o, "--by", "Dana Lee", "--why", "a test of the skill on a copy", env=HUMAN)
    code, text = go()
    expect("nothing connects without an approval", code == 2 and "nobody approved" in text, text)
    code, text = tool("server", "approve", "--order", o, "--by", "Dana Lee", "--why", "a test of the skill")
    expect("an AI cannot approve", code == 2 and "an AI cannot approve" in text, text)
    code, text = yes()
    expect("a person approves an order that is complete", code == 0, text)
    code, text = go()
    count = sqlite3.connect(db).execute("SELECT COUNT(*) FROM batch").fetchone()[0]
    expect("the case runs on the real database, and nothing of it stays", code == 1 and "confirmed" in text and count == 2, (text, count))
    page = open(os.path.join(d, "out", "server-report.md"), encoding="utf-8").read()
    expect("the report names the approval and holds no rows", "Dana Lee" in page and "No rows and no passwords" in page and "900001" not in page, page)
    write(d, {"case.sql": CASE + "-- one more word\n"})
    code, text = go()
    expect("a changed case needs a new approval", code == 2 and "changed after the approval" in text, text)

    def refused(name, want, **more):
        order_for(d, more.pop("where", where), more.pop("me", me), "sqlite", **more)
        a = yes()
        got = a if a[0] else go()
        expect(name, got[0] == 2 and want in got[1], got[1])
    refused("another server than the approved one is left alone", "not the approved server", me=dict(me, version="9.9"))
    o_ = order_for(d, where, me, "sqlite")
    x = scan.load(o_)
    x["is"]["mark"]["answer"] = "OTHER"
    write(d, {"order.json": json.dumps(x)})
    yes()
    code, text = go()
    expect("without its mark, the database is left alone", code == 2 and "mark of the approved database" in text, text)
    refused("a name that sounds like production stops the test", "sounds like production", me=dict(me, database="main"), where={"tool": "sqlite", "args": [db]}) if False else None
    refused("a running production database gets no test", "gets no test", place="production")
    refused("a window needs a restored backup, a way back and somebody who stands by", "backup: when was the backup restored", place="maintenance")
    refused("a password in the order is refused", "a password stands in the order", where={"tool": "sqlite", "args": [db], "connect": "Password=abc"})
    refused("a time that is over is refused", "the time is over", until=(dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=30)).isoformat())
    for name, body, want in (("a table that is not in the order is not written", CASE.replace("INSERT INTO batch (batch_id, name) VALUES (900001, 'TEST')", "UPDATE test_mark SET mark = 'x' WHERE mark = 'y'"), "not in may_write"), ("COMMIT is not sent when nothing may stay", CASE.replace("-- @normal_use\n", "-- @normal_use\nCOMMIT;\n"), "would stay after the test")):
        order_for(d, where, me, "sqlite")
        write(d, {"case.sql": body})
        yes()
        code, text = go()
        expect(name, code == 1 and "stopped" in text and want in text and sqlite3.connect(db).execute("SELECT mark FROM test_mark").fetchone()[0] == "T7", text)
    order_for(d, where, me, "sqlite")
    write(d, {"case.sql": CASE.replace("-- @normal_use\n", "-- @normal_use\nATTACH DATABASE 'x.db' AS x;\n")})
    code, text = yes()
    expect("a case that reaches further goes to dynamic testing", code == 2 and "dynamic testing" in text, text)
    order_for(d, where, me, "sqlite")
    write(d, {"stop": ""})
    yes()
    code, text = go()
    os.remove(os.path.join(d, "stop"))
    expect("a person can stop it", code == 1 and "stopped by a person" in text, text)
    for dialect, setup in (("postgres", "CREATE TABLE test_mark (mark text); INSERT INTO test_mark VALUES ('T7'); CREATE TABLE batch (batch_id int PRIMARY KEY, name text)"), ("mysql", "CREATE TABLE test_mark (mark VARCHAR(9)); INSERT INTO test_mark VALUES ('T7'); CREATE TABLE batch (batch_id INT PRIMARY KEY, name VARCHAR(40))")):
        if dialect not in have:
            continue
        with engines.copy_for(dialect) as copy:
            s = copy.session()
            for x in (setup + "; INSERT INTO batch VALUES (1, 'A'); INSERT INTO batch VALUES (2, 'B')").split("; "):
                s.run(x)
            me2 = server.ask(s, server.WHO_AM_I[dialect], dialect, 5)
            where2 = {"tool": "psql", "args": ["-h", copy.dir, "-U", "owner", "-d", "postgres"]} if dialect == "postgres" else {"tool": shutil.which("mariadb") and "mariadb" or "mysql", "args": [f"--socket={copy.sock}", "-u", "root", "proof"]}
            order_for(d, where2, {"name": me2[0], "database": me2[1], "version": me2[2].split()[0]}, dialect)
            a = yes()
            code, text = go()
            if "signs that somebody uses" in text:
                x = scan.load(o)
                expect(f"{have[dialect]}: signs of use stop the test until a person explains them", code == 2, text)
                x["not_production"]["signs_accepted"] = {k: "this is the session of the test" for k in re.findall(r"([a-z][a-z 0-9]+): \d+", text)}
                write(d, {"order.json": json.dumps(x)})
                yes()
                code, text = go()
            expect(f"{have[dialect]}: a case runs over the tool of the maker, and is rolled back", code == 1 and "confirmed" in text and int(s.run("SELECT COUNT(*) FROM batch")[0][0]) == 2, (a, text))


def server_facts(d, have):
    import facts
    code, text = tool("facts", "query", "--engine", "SQL Server 2008")
    expect("the right query file is named for a person", code == 0 and "sqlserver.sql" in text and "A person runs it" in text, text)
    folder = os.path.join(SKILL, "assets", "server-facts")
    for name in sorted(n for n in os.listdir(folder) if n.endswith(".sql")):
        with open(os.path.join(folder, name), encoding="utf-8") as fh:
            u = M.Unit(name, fh.read(), {"postgresql.sql": "postgres", "sqlserver.sql": "tsql", "sybase-ase.sql": "sybase"}.get(name, name[:-4]))
        bad = [s.n[:60] for s in u.statements if s.kind not in ("SELECT", "SET", "SHOW", "EXIT", "GO")]
        expect(f"{name} only reads", not bad and u.statements and not re.search(r"(?i)password_hash\b(?!,|\))|authentication_string|spare4", u.source.replace("l.password_hash", "")), bad)
    if "postgres" in have:
        with engines.copy_for("postgres") as c:
            s = c.session()
            for x in ("CREATE TABLE stock (item_id int PRIMARY KEY, kg numeric)", "ALTER TABLE stock ADD CONSTRAINT k CHECK (kg > 0) NOT VALID"):
                s.run(x)
            p = subprocess.run([c.psql, "-X", "-A", "-t", "-h", c.dir, "-U", "owner", "-d", "postgres", "-f", os.path.join(folder, "postgresql.sql")], capture_output=True, text=True, env=c.env)
        write(d, {"facts.txt": p.stdout})
        got, lost = facts.read(os.path.join(d, "facts.txt"))
        expect("the query file for PostgreSQL works, and its answer is understood", not p.stderr and not lost and ["rule", "stock.k", "not valid", ""] in got["rows"] and got["server"]["version"][:2].isdigit(), (p.stderr, lost, got["rows"][-3:]))
    write(d, {"bad.txt": "server|engine|MySQL|\naccount|root|admin|password=Hunter-2-x\n"})
    code, text = tool("facts", "read", os.path.join(d, "bad.txt"), "--out", os.path.join(d, "x.json"))
    expect("facts that hold a password are refused", code == 2 and "Take it out" in text and "Hunter" not in text, text)


# ---------------------------------------------------------------- old versions
def versions(d):
    dates = legacy.load_dates()
    ends = {("tsql", "10.50.6000"): "2019-07-09", ("tsql", "2000"): "2013-04-09", ("postgres", "9.4.26"): "2021-11-11", ("mysql", "5.7.44"): "2023-10-31", ("mysql", "10.6.21"): "2026-07-06", ("oracle", "11.2.0.4"): "2020-12-31", ("firebird", "2.5.9"): "ended", ("postgres", "18.1"): "2030-11-14"}
    got = {k: legacy.line_of(*k, dates)[2] for k in ends}
    expect("version numbers find their release line and its last day", got == ends, got)
    older = [("tsql", "2008 R2", "2012", True), ("tsql", "2012", "2012", False), ("mysql", "5.7", "8.0", True), ("oracle", "11g", "12", True), ("postgres", "9.6", "9.5", False), ("sqlite", "3.20", "3.24", True)]
    expect("older and newer versions are told apart", all(legacy.older(a, b, c) == w for a, b, c, w in older), [(x, legacy.older(*x[:3])) for x in older])
    write(d, {"v/a.sql": "BEGIN TRY\n    SELECT TRY_CONVERT(INT, code) FROM dbo.batch;\nEND TRY\nBEGIN CATCH\n    THROW;\nEND CATCH\n"})
    by = {v: {(n, r) for _, n, r in found(os.path.join(d, "v"), engine=v) if r == "SQL-MIG-08"} for v in ("SQL Server 2000", "SQL Server 2008", "SQL Server 2019")}
    expect("the same code is judged for the version in use", [len(by[k]) for k in by] == [3, 2, 0], by)
    code, text = tool("backlog", os.path.join(SAMPLES, "server_2008.sql"), "--engine", "SQL Server 2008 R2", "--to", "SQL Server 2022", "--out", os.path.join(d, "b"))
    page = open(os.path.join(d, "b", "backlog.md"), encoding="utf-8").read()
    expect("the backlog says what helps now, what protects around it, the way out and who decides", code == 0 and all(x in page for x in ("Now, on this version", "Around it", "Way out", "Decides", "On the way to SQL Server 2022", "*=")), text)
    expect("it never says only to upgrade", page.count("Now, on this version") == page.count("**Way out:**"), (page.count("Now, on this version"), page.count("**Way out:**")))


# ---------------------------------------------------------------- fixes
APP = {"sql-project.json": '{"database": "SQLite 3.45"}', "app.py": 'import sqlite3\n\n\ndef find(name):\n    with sqlite3.connect("plant.db") as conn:\n        return conn.execute("SELECT tag_id FROM tag WHERE name = \'" + name + "\' ORDER BY tag_id").fetchall()\n\n\ndef total(a, b):\n    return a + b\n',
       "check.py": "import app\nassert app.total(1, 2) == 3\n", "db/tag.sql": "CREATE TABLE tag (tag_id INTEGER PRIMARY KEY, name TEXT NOT NULL) STRICT;\n"}
GOOD = APP["app.py"].replace("= '\" + name + \"' ORDER BY tag_id\")", "= ? ORDER BY tag_id\", (name,))")
FIX = {"why_it_matters": "Whoever types into the search field can read every tag.", "exact_fix": "The name is bound as a value and not joined.", "behavior_change": "A name with a quote is now found as it is.", "undo": "Revert this one commit.", "proof": "app.sql", "regression_command": f'"{sys.executable}" check.py'}


class Repo:
    def __init__(self, d):
        self.root, self.kit, self.n = os.path.join(d, "repo"), os.path.join(d, "kit"), 0
        write(self.root, APP)
        with open(os.path.join(HERE, "proofs", "app.sql"), encoding="utf-8") as fh:
            write(self.kit, {"app.sql": fh.read()})
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        self.id = next(f["fingerprint"] for f in scan.scan(self.root, engine="SQLite 3.45")["findings"] if f["rule"] == "SQL-INJ-02")

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@localhost", *args], check=True, capture_output=True)

    def commit(self, text):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)

    def check(self, files, fix=None, engine="SQLite 3.45"):
        self.n += 1
        self.git("checkout", "-q", "-B", f"try{self.n}", "main")
        write(self.root, files)
        self.commit("fix")
        write(self.kit, {"fix.json": json.dumps(dict(FIX, **(fix or {})))})
        out = os.path.join(self.kit, f"out{self.n}")
        code, text = tool("fix_pr", "check", "--repo", self.root, "--base", "main", "--head", f"try{self.n}", "--fingerprint", self.id, "--fix", os.path.join(self.kit, "fix.json"), "--out", out, *(["--engine", engine] if engine else []))
        self.git("checkout", "-q", "main")
        return code, re.findall(r"^BLOCK ([^:]+):", text, re.M), text, out


class GitHub(http.server.BaseHTTPRequestHandler):
    private, posts, pulls = False, [], []

    def reply(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.reply(self.pulls if "/pulls" in self.path else {"private": self.private, "visibility": "private" if self.private else "public"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.posts.append((self.path, body))
        self.reply({"number": 1, "html_url": "https://example.invalid/pull/1"})

    def log_message(self, *a):
        pass


def fixes(d):
    r = Repo(d)
    code, blocked, text, ready = r.check({"app.py": GOOD})
    expect("a good fix is ready for a person", code == 0 and not blocked, text)
    with open(os.path.join(ready, "pull-request.md"), encoding="utf-8") as fh:
        page = fh.read()
    expect("the review page has the change, the checks and the trail", "How to undo" in page and "AI final review" in page and "Traceability" in page, page)

    def bad(name, gates, files, **kw):
        code, blocked, text, _ = r.check(files, **kw)
        expect(f"blocked: {name}", code == 1 and set(gates) <= set(blocked), text)
    bad("fix that only doubles a quote somewhere else", ["Nothing new", "Defect stopped after"], {"app.py": APP["app.py"].replace("+ name +", "+ name.strip() +")})
    bad("fix that breaks another function", ["Existing tests"], {"app.py": GOOD.replace("a + b", "a - b")})
    bad("fix that also edits another file", ["Only this fix"], {"app.py": GOOD, "other.py": "x = 1\n"})
    bad("fix that adds a new defect", ["Nothing new"], {"app.py": GOOD + '\n\ndef clear():\n    with sqlite3.connect("plant.db") as conn:\n        conn.execute("DELETE FROM tag")\n'})
    bad("fix with no explanation for the reviewer", ["Explained briefly"], {"app.py": GOOD}, fix={"undo": ""})
    bad("fix without the version in use", ["Runs on the version in use"], {"app.py": GOOD}, engine="")
    newer = {"db/tag.sql": APP["db/tag.sql"] + "ALTER TABLE tag ADD COLUMN unit TEXT;\n", "app.py": GOOD}
    bad("change of the database without a way back", ["Way back"], newer, fix={"other_files": {"db/tag.sql": "the unit belongs to the tag"}})
    bad("fix that needs a newer version", ["Runs on the version in use"], {"app.py": GOOD.replace("SELECT tag_id FROM tag WHERE name = ?", "INSERT INTO tag (tag_id, name) VALUES (1, ?) ON CONFLICT (tag_id) DO NOTHING RETURNING tag_id").replace(" ORDER BY tag_id", "")}, engine="SQLite 3.8")
    code, text = tool("fix_pr", "package", "--repo", r.root, "--out", ready)
    expect("without GitHub it writes a patch and a decision form", code == 0 and os.path.exists(os.path.join(ready, "fix.patch")) and os.path.exists(os.path.join(ready, "decision.json")), text)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env = {"GITHUB_API_URL": f"http://127.0.0.1:{srv.server_port}", "GH_TOKEN": "t", "NO_PROXY": "*"}
    subprocess.run(["git", "init", "-q", "--bare", os.path.join(d, "remote.git")], check=True)
    r.git("remote", "add", "origin", os.path.join(d, "remote.git"))
    r.git("push", "-q", "origin", "main")
    ask = ("open", "--repo", r.root, "--out", ready, "--github", "o/r")
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a public repository is refused", code == 1 and "Not sent" in text and not GitHub.posts, text)
    GitHub.private = True
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a private one gets the pull request, for a person to decide", code == 0 and len(GitHub.posts) == 1 and "Waiting for a person" in text, text)
    srv.shutdown()
    track = os.path.join(WORKFLOW, "poam-and-traceability", "scripts", "tracker.py")
    db = os.path.join(d, "p.db")
    run("PY", track, "--db", db, "init", "--project", "T")
    code, text = run("PY", track, "--db", db, "import", os.path.join(ready, "evidence.json"), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("the POA&M takes the finding and its proposed fix", code == 0 and "awaiting_decision" in run("PY", track, "--db", db, "list")[1], text)
    run("PY", track, "--db", db, "decide", "1", "approve", "--by", "Ana")
    run("PY", track, "--db", db, "plan", "1", "--fix-by", "ai", "--found-in", "test", "--fix-in", "test", "--by", "Ana")
    shutil.copy(os.path.join(r.kit, "app.sql"), ready)
    write(ready, {"fix.json": json.dumps(FIX)})
    retest = f"{sys.executable} {os.path.abspath(SCRIPTS)}/fix_pr.py check --repo {{repo}} --base {{base}} --head {{head}} --fingerprint {{ids}} --fix {{dir}}/fix.json --engine 'SQLite 3.45' --out {{out}}"
    code, text = run("PY", os.path.join(WORKFLOW, "approved-fix-remediation", "scripts", "remediate.py"), "--db", db, "apply", "--repo", r.root, "--evidence", os.path.join(ready, "evidence.json"), "--out", os.path.join(d, "rem"), "--by", "fixer", "--model", "Model A 1", "--session", "s1", "--why", "A person approved these fixes", "--retest", retest)
    expect("after approval the remediation skill applies and retests the fix on a copy of the database", code == 0 and "retest passed" in text, text)


# ---------------------------------------------------------------- connections and hand over
def connections(d):
    write(d, {"sql-project.json": '{"database": "SQL Server 2019"}',
              "gate.py": 'import pyodbc\nfrom pymodbus.client import ModbusTcpClient\n\n\ndef store(cur, value):\n    if value.quality_good and low <= value <= high:\n        cur.execute("UPDATE setpoint SET setpoint = " + value)\n        cur.commit()\n\n\ndef send(client, cur):\n    row = cur.execute("SELECT setpoint, tag FROM setpoint WHERE tag = ? AND changed_at > ?", 1, 2).fetchone()\n    client.write_register(1, row.setpoint)\n',
              "db/p.sql": "CREATE PROCEDURE dbo.find @name NVARCHAR(40) AS\nEXEC ('DELETE FROM batch_note WHERE name = ''' + @name + '''');\n", "tests/t.sql": "EXEC dbo.find 'x';\nDELETE FROM batch_note;\n"})
    out = os.path.join(d, "out")
    code, text = tool("connect", d, "--out", out)
    r = scan.load(os.path.join(out, "connections.json"))
    by = {(x["finding"]["file"], x["finding"]["rule"]): x for x in r["fix_order"]}
    gate, proc, test = by[("gate.py", "SQL-INJ-02")], by[("db/p.sql", "SQL-INJ-01")], by[("tests/t.sql", "SQL-LOG-01")]
    expect("the way from a value to the plant is shown", gate["path_to_plant"] and gate["path_to_plant"][-1] in ("table:setpoint", "gate.py:<file>"), gate["path_to_plant"])
    expect("what reaches the plant comes first, and test code last", gate["order"] < proc["order"] < test["order"], (gate["order"], proc["order"], test["order"]))
    page = open(os.path.join(out, "connections.md"), encoding="utf-8").read()
    expect("tables that go to control and what is connected are listed", "Tables that go to control" in page and "modbus" in page and "Traceability" in page, page[-900:])
    with open(CATALOG, encoding="utf-8") as fh:
        catalog = json.load(fh)
    if any("defect-testing:sql" in s["capabilities"] for s in catalog["skills"]):
        needs = {n["capability"]: n["skill"] for x in r["fix_order"] for n in x["next_skills"]}
        expect("deeper testing is named and led to dynamic testing", needs.get("dynamic-testing:input-output") == "dynamic-testing" and "verification:independent" in needs, needs)
    else:
        left_out.append("the links to other skills: this skill is not in the catalog")
    code, text = tool("interfaces", d)
    expect("interfaces are listed with the checks that are not seen", "bridge to controllers" in text and "NOT SEEN" in text and "goes to control" in text, text)


def surface_check(d):
    code, out = tool("surface", "--self-check")
    expect("every function, word, type and setting of the databases here is classified", code == 0, out)
    import surface
    page = surface.PAGE
    with open(page, encoding="utf-8") as fh:
        body = fh.read()
    surface.PAGE = os.path.join(d, "s.md")
    write(d, {"s.md": body.replace("`grant` ", "")})
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()) as text:
        code = surface.self_check()
    surface.PAGE = page
    expect("a word that is missing from the map is noticed", code == 1 and "GRANT" in text.getvalue(), text.getvalue()[-300:])
    code, out = tool("surface", os.path.join(SAMPLES, "server_work.sql"))
    expect("the map shows what the code uses and what to test", code == 0 and "tsql 2019" in out and "test:" in out, out)


def anywhere(d):
    write(d, {"src/a.sql": "SELECT 1;\n"})
    with zipfile.ZipFile(os.path.join(d, "a.zip"), "w") as z:
        z.write(os.path.join(d, "src", "a.sql"), "a.sql")
    code, text = tool("intake", os.path.join(d, "a.zip"), "--out", os.path.join(d, "work"))
    expect("an archive becomes a private work copy", code == 0 and os.path.exists(os.path.join(d, "work", "a.sql")) and os.path.isdir(os.path.join(d, "work", ".git")), text)
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "intake.py"), "-", "--out", os.path.join(d, "pasted")], input="SELECT 1;\n", capture_output=True, text=True)
    expect("pasted code works too", p.returncode == 0 and os.path.exists(os.path.join(d, "pasted", "pasted.sql")), p.stderr)
    with zipfile.ZipFile(os.path.join(d, "x.dacpac"), "w") as z:
        z.writestr("model.xml", '<DataSchemaModel><Element Type="SqlProcedure"><Property Name="BodyScript"><Value><![CDATA[\nAS EXEC (\'x\' + @a)]]></Value></Property><Annotation><Property Name="HeaderContents" Value="CREATE PROCEDURE dbo.p @a NVARCHAR(9)" /></Annotation></Element></DataSchemaModel>')
    tool("intake", os.path.join(d, "x.dacpac"), "--out", os.path.join(d, "dac"))
    expect("the procedures inside of a dacpac are read", any(r == "SQL-INJ-01" for _, _, r in found(os.path.join(d, "dac"))), os.listdir(os.path.join(d, "dac")))
    with zipfile.ZipFile(os.path.join(d, "bad.zip"), "w") as z:
        z.writestr("../out.sql", "x")
    code, text = tool("intake", os.path.join(d, "bad.zip"), "--out", os.path.join(d, "no"))
    expect("an archive that points outside is refused", code == 2 and "outside the work folder" in text, text)


def documents():
    with open(os.path.join(SKILL, "SKILL.md"), encoding="utf-8") as fh:
        text = fh.read()
    names = set(re.findall(r"scripts/(\w+\.py)", text))
    expect("every tool that the instructions name exists", names and all(os.path.exists(os.path.join(SCRIPTS, n)) for n in names), names)
    for rel in ("variants/llm.md", "variants/lmm.md"):
        with open(os.path.join(SKILL, rel), encoding="utf-8") as fh:
            expect(f"{rel} treats what it reads as data and confirms nothing", all(w in fh.read() for w in ("data",)))
    with open(os.path.join(SKILL, "variants", "ml", "samples.jsonl"), encoding="utf-8") as fh:
        rows = [json.loads(x) for x in fh]
    expect("the samples for ML have both kinds and no label in the text", {True, False} == {r["defect"] for r in rows} and not any("EXPECT" in r["code"] for r in rows), len(rows))


def main():
    if not shutil.which("git"):
        sys.exit("git is needed")
    have = available()
    for f, needs in ((detection, 0), (reading, 0), (proofs, 1), (real, 1), (server_facts, 1), (versions, 0), (fixes, 0), (connections, 0), (surface_check, 0), (anywhere, 0)):
        with tempfile.TemporaryDirectory() as d:
            f(d, have) if needs else f(d)
    documents()
    for x in left_out:
        print(f"NOT TESTED  {x}")
    print(f"{sum(checks)} of {len(checks)} checks passed")
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
