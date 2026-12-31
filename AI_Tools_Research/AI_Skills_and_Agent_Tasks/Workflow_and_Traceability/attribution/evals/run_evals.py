#!/usr/bin/env python3
"""Who, what, when, where, how and why: tested over all skills of the catalog together. Everything runs in temporary folders, and names are invented."""
import csv
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(HERE, ".."))
import attribution as T     # noqa: E402
with open(os.path.join(TOP, "catalog.json"), encoding="utf-8") as fh:
    CATALOG = json.load(fh)
# skill: its tool with a record
RECORD = {"independent-verification": "verify", "validation": "validate", "quality-assurance": "qa", "quality-control": "qc", "corrective-action": "capa", "weakness-prevention": "prevent", "controls-and-benchmarks": "controls",
          "plc-logic-engineering": "never_list", "safety-systems-testing": "safety", "api-application-testing": "apptest", "ai-model-testing": "aitest", "ai-agent-testing": "agenttest", "iot-device-testing": "devicetest", "iec-62443-testing": "iec", "acceptance-testing": "accept", "operational-test-evaluation": "ote", "dynamic-testing": "dyn"}
OTHER = {"python-security-defect-testing", "c-security-defect-testing", "cpp-security-defect-testing", "java-security-defect-testing", "javascript-security-defect-testing", "csharp-security-defect-testing", "visual-basic-security-defect-testing", "shell-powershell-security-defect-testing", "go-security-defect-testing", "kotlin-security-defect-testing", "sql-security-defect-testing", "poam-and-traceability", "approved-fix-remediation"}
FOLDER = {s["name"]: os.path.join(TOP, os.path.dirname(s["path"])) for s in CATALOG["skills"]}
AI = ("--by", "Reader bot", "--agent", "--model", "Model A 1", "--session", "s7", "--why", "The owner asked for it")
HUMAN = ("--by", "Dana Lee", "--why", "Line 2 starts on Monday", "--where", "Plant North, line 2")
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}")


def run(path, *a, env=None, cwd=None):
    clean = {k: v for k, v in os.environ.items() if not k.startswith("ACTOR_")}
    p = subprocess.run([sys.executable, path, *map(str, a)], capture_output=True, text=True, encoding="utf-8", errors="replace", env={**clean, **(env or {})}, cwd=cwd)
    return p.returncode, p.stdout + p.stderr


def read(*p):
    with open(os.path.join(*p), encoding="utf-8-sig") as fh:
        return fh.read()


def every_skill(d):
    expect("every skill of the catalog is tested here", set(RECORD) | OTHER == set(FOLDER), set(FOLDER) ^ (set(RECORD) | OTHER))
    for skill, tool in RECORD.items():
        path, db, out = os.path.join(FOLDER[skill], "scripts", f"{tool}.py"), os.path.join(d, f"{tool}.db"), os.path.join(d, tool)
        code, text = run(path, "--db", db, "init", "--project", "Test plant", "--by", "Reader bot", "--agent", "--model", "Model A 1", "--session", "s7")
        expect(f"{skill}: an AI without a reason is refused, and nothing is written", code == 1 and "--why" in text and not os.path.exists(db), text)
        run(path, "--db", db, "init", "--project", "Test plant", *HUMAN)
        code, text = run(path, "--db", db, "report", "--out", out, *AI)
        md = [f for f in (os.listdir(out) if os.path.isdir(out) else []) if f.endswith("-report.md")]
        if not md:
            expect(f"{skill}: writes a report", False, text)
            continue
        page, data = read(out, md[0]), json.loads(read(out, md[0].replace(".md", ".json")))
        step = (data.get("attribution") or [{}])[0]
        expect(f"{skill}: its report answers who, what, when, where, how and why", f"## {T.HEAD}" in page and "Dana Lee (human)" in page and "Plant North, line 2" in page and "Line 2 starts on Monday" in page and all(step.get(k) for k in ("who", "what", "when", "where", "how", "why")), (page[-600:], step))
        rows = list(csv.DictReader(read(out, md[0].replace("-report.md", "-attribution.csv")).splitlines()))
        expect(f"{skill}: and the CSV file has one line for each step", len(rows) == len(data["attribution"]) >= 1 and rows[0]["who"] == "Dana Lee", rows)
        con = sqlite3.connect(db)
        con.execute("DROP TRIGGER history_no_edit")
        con.execute("UPDATE history SET run=replace(run, 'Monday', 'Friday')")
        con.commit()
        code, text = run(path, "--db", db, "audit")
        expect(f"{skill}: a changed reason is noticed", code == 1 and "changed" in text, text)


def instructions(d):
    for s in CATALOG["skills"]:
        skill, chat = read(TOP, s["path"]), read(FOLDER[s["name"]], "variants", "llm.md")
        expect(f"{s['name']}: the instructions tell the AI to document, track and report it", all(x in skill for x in ("Document, track and report every step", "who, what, when, where, how and why", "ACTOR_WHY", "| Traceability |")) and "who (for an AI also model and session), what, when, where, how and why" in chat)


def answers(d):
    path = os.path.join(FOLDER["quality-control"], "scripts", "qc.py")
    db = os.path.join(d, "a.db")
    q = lambda *a, **k: run(path, "--db", db, *a, **k)
    code, text = q("init", "--project", "Test plant")
    expect("a step without a name is not hidden", code == 0)
    env = {"ACTOR_BY": "Reader bot", "ACTOR_MODEL": "Model A 1", "ACTOR_SESSION": "s9", "ACTOR_WHY": "Release of version 2"}
    code, text = q("checklists", "--by", "Reader bot", "--agent", env=env)
    expect("an AI can say it once for its session", code == 0, text)
    q("approve", "--by", "Dana Lee", env=env)
    q("report", "--out", os.path.join(d, "r"))
    rows = json.loads(read(d, "r", "quality-report.json"))["attribution"]
    expect("a person does not get the model or reason of the AI", [(r["who"], r["human_or_ai"], r["model"], r["why"]) for r in rows if r["what"] == "checklists approved"] == [("Dana Lee", "human", "", "NOT GIVEN")], rows)
    page = read(d, "r", "quality-report.md")
    expect("what is missing is counted at the top", "**Not answered:** who in 1 step, why of a decision in 1 step" in page, page[-1500:])
    expect("steps of the AI have its model and session", any(r["who"] == "Reader bot" and r["session"] == "s9" and r["why"] == "Release of version 2" and "qc.py checklists" in r["how"] for r in rows))
    expect("writing something down is an action, and approving it is a decision", all(r["decision"] == ("approved" in r["what"]) for r in rows), rows)
    expect("decisions stand before actions", page.index("### Decisions") < page.index("### Actions"))
    code, text = run(os.path.join(HERE, "..", "attribution.py"), "missing", os.path.join(d, "r", "quality-report.json"))
    expect("the tool names what is missing", code == 1 and "why of a decision: 1" in text, text)


def life(d):
    """One defect, from the scan to the handoff."""
    py, wf = os.path.join(FOLDER["python-security-defect-testing"], "scripts"), os.path.join(TOP, "Workflow_and_Traceability")
    src = os.path.join(d, "gateway")
    os.makedirs(src)
    with open(os.path.join(src, "tool.py"), "w", encoding="utf-8") as fh:
        fh.write("import subprocess\n\n\ndef ping(host):\n    return subprocess.run('ping ' + host, shell=True)\n")
    code, text = run(os.path.join(py, "scan.py"), src, "--out", os.path.join(d, "scan.json"), *AI)
    expect("the scan names who ran it", T.missing(json.loads(read(d, "scan.json"))["attribution"]) == {}, text)
    run(os.path.join(py, "prove.py"), "init", "--target", src, "--record", os.path.join(d, "record.json"), *AI)
    rec = json.loads(read(d, "record.json"))
    for e in rec["findings"]:
        e.update(input_source="A name that a user types", impact="Somebody runs a command", no_proof_reason="hardware_needed")
    with open(os.path.join(d, "record.json"), "w", encoding="utf-8") as fh:
        json.dump(rec, fh)
    run(os.path.join(py, "prove.py"), "run", "--target", src, "--record", os.path.join(d, "record.json"), "--out", os.path.join(d, "proof"), *AI)
    run(os.path.join(py, "connect.py"), src, "--results", os.path.join(d, "proof", "results.json"), "--out", os.path.join(d, "map"), *AI)
    con = json.loads(read(d, "map", "connections.json"))
    expect("the trail grows from the scan to the test and the map", [r["what"] for r in con["attribution"]] == ["code scanned", "findings tested", "findings connected and put in order"], con["attribution"])
    expect("and it is in both reports", all(f"## {T.HEAD}" in read(d, *p) and "Reader bot (AI, Model A 1, session s7)" in read(d, *p) for p in (("proof", "report.md"), ("map", "connections.md"))))
    t = lambda *a: run(os.path.join(wf, "poam-and-traceability", "scripts", "tracker.py"), "--db", os.path.join(d, "p.db"), *a)
    t("init", "--project", "Test plant")
    t("import", os.path.join(d, "map", "connections.json"), *AI)
    code, text = t("import", os.path.join(d, "map", "connections.json"), "--by", "Reader bot", "--agent")
    expect("the POA&M refuses an AI without model, session and reason", code == 1 and "--model, --session, --why" in text, text)
    t("decide", "1", "defer", "--reason", "The spare part comes in May", "--until", "2099-01-01", "--by", "Dana Lee", "--where", "Weekly meeting")
    run(os.path.join(wf, "poam-and-traceability", "scripts", "report.py"), "--db", os.path.join(d, "p.db"), "export", os.path.join(d, "x"))
    files = os.listdir(os.path.join(d, "x"))
    name = next(f[:-4] for f in files if f.endswith(".csv"))
    row = next(csv.DictReader(read(d, "x", name + ".csv").splitlines(True)))
    way = row["Traceability: who, what, when, where, how and why"]
    expect("the punch list shows the whole way of each item", all(x in way for x in ("Reader bot (AI, Model A 1, session s7): found", "Dana Lee (human): deferred", "Where: Weekly meeting", "How: tracker.py decide", "Why: The spare part comes in May")) and re.search(r"\d{4}-\d\d-\d\d \d\d:\d\d", way), way)
    with zipfile.ZipFile(os.path.join(d, "x", name + ".xlsx")) as z:
        book = z.read("xl/workbook.xml").decode() + "".join(z.read(n).decode() for n in z.namelist() if "sheet" in n and n.endswith(".xml"))
    expect("the workbook has a sheet with every step", 'name="Traceability"' in book and "Human or AI" in book and "Weekly meeting" in book)
    expect("the dashboard shows model, place and reason", "Weekly meeting" in read(d, "x", name + ".html") and "session s7" not in read(d, "x", name + ".html").split("<script")[0])
    js = json.loads(read(d, "x", name + ".json"))
    expect("the JSON export answers every question", js["attribution"] and "why of a decision" not in js["not_answered"], js.get("not_answered"))
    expect("the record is whole", t("audit")[0] == 0, t("audit"))
    f = con["fix_order"][0]["finding"]
    with open(os.path.join(d, "e.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "python-security-defect-testing", "finding": f, "attribution": con["attribution"]}, fh)
    run(os.path.join(wf, "skill-chaining", "chain.py"), "handoff", "--evidence", os.path.join(d, "e.json"), "--needs", "defect-testing:c", "--reason", "The program behind it is written in C", "--no-wait", "--out", os.path.join(d, "h"), *AI)
    hand = json.loads(read(d, "h", next(x for x in os.listdir(os.path.join(d, "h")) if x.endswith(".json"))))
    expect("a handoff carries the steps before it, and who hands over", [r["what"] for r in hand["handed_over"]][-1] == "handed over to defect-testing:c" and len(hand["handed_over"]) == 4, hand)
    code, text = run(os.path.join(HERE, "..", "attribution.py"), "show", os.path.join(d, "h", os.listdir(os.path.join(d, "h"))[0]) if os.listdir(os.path.join(d, "h"))[0].endswith(".json") else os.path.join(d, "map", "connections.json"))
    expect("one command shows the way over several skills", code == 0 and "code scanned" in text, text)


def older(d):
    """A record of an earlier version, without the new column."""
    import hashlib
    path = os.path.join(d, "old.db")
    q = lambda *a: run(os.path.join(FOLDER["quality-control"], "scripts", "qc.py"), "--db", path, *a)
    q("init", "--project", "Old plant")
    con = sqlite3.connect(path)
    r = con.execute("SELECT at, who, kind, action, about, detail, previous FROM history").fetchone()
    con.executescript("DROP TRIGGER history_no_edit; DROP TRIGGER history_no_delete; ALTER TABLE history DROP COLUMN run;") if sqlite3.sqlite_version_info >= (3, 35) else None
    con.execute("UPDATE history SET hash=?", (hashlib.sha256(json.dumps(list(r), sort_keys=True).encode()).hexdigest(),))
    con.commit()
    con.close()
    code, text = q("audit")
    expect("a record of an earlier version still opens, and is whole", code == 0, text)
    code, text = q("report", "--out", os.path.join(d, "r"))
    expect("and shows what it does not know", "NOT NAMED" in read(d, "r", "quality-report.md"), text)


if __name__ == "__main__":
    for f in (every_skill, instructions, answers, life, older):
        print(f"\n{f.__name__}")
        with tempfile.TemporaryDirectory() as tmp:
            f(tmp)
    print(f"\n{sum(checks)} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
