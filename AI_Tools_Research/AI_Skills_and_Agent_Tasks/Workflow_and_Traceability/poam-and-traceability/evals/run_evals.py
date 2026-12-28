#!/usr/bin/env python3
"""Test the tracker: the human approval, history, exports, dashboards and updates to existing trackers.

  python3 evals/run_evals.py          standard library only; GitHub is replaced by a local stand-in
"""
import csv
import datetime as dt
import http.server
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import xml.dom.minidom
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-700:]}")


def finding(n, rule="PY-SQL-01"):
    return {"fingerprint": f"{n:016x}", "rule": rule, "cwe": "CWE-89", "title": "=SUM(1) sample title" if n == 9 else f"Sample {n}", "file": "a.py", "line": n, "scope": "f"}


def connections(ids, tier=3):
    return {"fix_order": [{"finding": finding(i), "order": n, "tier": tier, "result": "confirmed", "groups": [], "next_skills": []} for n, i in enumerate(ids, 1)], "groups": []}


def proposal(ids, number=None, status="ready_for_human_review"):
    pr = {"url": f"https://example.invalid/{number}", "repository": "o/r", "number": number} if number else None
    return {"gates": [], "status": status, "findings": [finding(i) for i in ids], "fix": {"exact_fix": "Use a bound parameter"}, "chain": None, "pull_request": pr}


class GitHub(http.server.BaseHTTPRequestHandler):
    data, sent = {}, []

    def answer(self, d):
        raw = json.dumps(d).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = self.path.split("?")[0]
        self.answer(self.data[path]) if path in self.data else self.send_error(404)

    def write(self):
        self.sent.append((self.command, self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.answer({"number": 1})
    do_POST = do_PATCH = write

    def log_message(self, *a):
        pass


def main(d):
    db, env = os.path.join(d, "p.db"), dict(os.environ, NO_PROXY="*", GH_TOKEN="t")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env["GITHUB_API_URL"] = f"http://127.0.0.1:{server.server_port}"

    def run(tool, *args):
        p = subprocess.run([sys.executable, os.path.join(SCRIPTS, tool), "--db", db, *map(str, args)], capture_output=True, text=True, env=env)
        return p.returncode, p.stdout + p.stderr
    t, r = lambda *a: run("tracker.py", *a), lambda *a: run("report.py", *a)

    def put(name, data):
        path = os.path.join(d, name)
        with open(path, "w") as fh:
            json.dump(data, fh)
        return path
    proof = put("proof.json", {"ok": 1})
    t("init", "--project", "Test")
    t("policy", "high=30", "--by", "Ana")
    code, out = t("import", put("c.json", connections([1, 2, 3, 9])), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("findings become items with a due date from the policy", "4 new" in out and "no due date" not in t("list")[1], out)
    expect("importing the same results again changes nothing", "4 unchanged" in t("import", os.path.join(d, "c.json"), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")[1])
    code, out = t("import", put("bad.json", proposal([1], status="blocked")), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("a fix that failed its checks cannot be proposed", code == 1, out)

    def made(n):
        """A person gives the fix to the AI, the AI makes it, and it is in place in the only environment."""
        t("plan", n, "--fix-by", "ai", "--found-in", "test", "--fix-in", "test", "--by", "Ana")
        t("fixed", n, "--evidence", proof, "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
        t("applied", n, "test", "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")

    # ---- roles
    for do in (("decide", 1, "approve", "--by", "bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1"), ("delegate", 1, "--by", "bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1"),
               ("plan", 1, "--fix-by", "ai", "--found-in", "test", "--fix-in", "test", "--by", "bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1"), ("policy", "high=1", "--by", "bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")):
        code, out = t(*do)
        expect(f"an agent cannot {do[0]}", code == 1 and "only a person" in out, out)
    expect("nothing can be approved before a fix is proposed", t("decide", 1, "approve", "--by", "Ana")[0] == 1)
    t("import", put("e1.json", proposal([1])), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("a fix cannot be applied before approval", t("fixed", 1, "--evidence", proof, "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")[0] == 1)
    expect("the agent that proposed a fix cannot approve it under its own name", t("decide", 1, "approve", "--by", "skill")[0] == 1)
    expect("a rejection needs a reason", t("decide", 1, "reject", "--by", "Ana")[0] == 1)
    t("decide", 1, "approve", "--by", "Ana")
    made(1)
    expect("an item cannot close without a passed test", t("final", 1, "close", "--by", "Ana")[0] == 1)
    passed = ("verify", 1, "pass", "--evidence", proof, "--reason", "repeated the attack", "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    code, out = t(*passed)
    expect("a passed test calls for a person's final review and does not close", code == 0 and "FINAL REVIEW NEEDED" in out and "final_review" in t("list")[1], out)
    code, out = t("final", 1, "close", "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("an agent cannot do the final review without permission", code == 1 and "no person handed" in out, out)
    expect("asking for a retest needs a reason", t("final", 1, "retest", "--by", "Ana")[0] == 1)
    t("final", 1, "retest", "--reason", "test it with the new gateway", "--by", "Ana")
    expect("a retest sends it back to testing and cannot be skipped", re.search(r"PL-0001\s+\w+\s+fixed", t("list")[1]) and t("final", 1, "close", "--by", "Ana")[0] == 1)
    t(*passed)
    t("final", 1, "reopen", "--reason", "the fix is incomplete", "--by", "Ana")
    expect("a person can open it again at the final review", re.search(r"PL-0001\s+\w+\s+open", t("list")[1]))
    t("import", put("e1.json", proposal([1])), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("a reopened item needs a new approval", t("fixed", 1, "--evidence", proof, "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")[0] == 1)
    t("decide", 1, "approve", "--by", "Ana")
    made(1)
    t(*passed)
    code, out = t("final", 1, "close", "--by", "Ana")
    expect("a person closes it at the final review", code == 0 and "closed" in out, out)
    who = t("history", 1)[1]
    expect("history names who, when and what evidence", all(x in who for x in ("skill (AI, Model A 1, session s1)", "Ana (human) (stated): approved", "final review: retest", "Ana (human) (stated): closed", "sha256", "Where: ", "How: tracker.py decide", "Why: ")) and re.search(r"\d{4}-\d\d-\d\dT", who), who)
    code, out = t("import", put("c2.json", connections([1, 2])), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("a closed finding that returns is opened again", "1 reopened" in out and "open" in t("list")[1], out)
    expect("a finding missing from a scan stays open", "2 not seen, still open" in out and "PL-0003" in t("list")[1], out)
    t("import", put("e1.json", proposal([1])), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    t("decide", 1, "approve", "--by", "Ana")
    made(1)
    t("verify", 1, "fail", "--evidence", proof, "--reason", "attack still works", "--by", "Ben")
    expect("a failed test opens it again", re.search(r"PL-0001\s+\w+\s+open", t("list")[1]))
    expect("accepting a risk needs a future end date", t("decide", 2, "accept-risk", "--reason", "isolated", "--by", "Ana")[0] == 1)
    out = t("decide", 2, "accept-risk", "--reason", "isolated", "--by", "Ana", "--until", "2999-01-01")[1]
    expect("it warns when a risk is accepted that nobody looked at for safety, quality and security", "NOBODY LOOKED at this for safety, quality, security" in out, out)
    code, out = t("impact", 2, "--security", "yes", "--safety", "yes", "--reason", "can change the pressure limit", "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("an item says what it means for each of the three", code == 0 and "safety: yes, quality: not looked at, security: yes" in out, out)
    expect("an agent cannot take back that it touches safety", t("impact", 2, "--safety", "no", "--reason", "I think it does not", "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")[0] == 1 and t("impact", 2, "--safety", "no", "--quality", "no", "--reason", "seen with the safety engineer", "--by", "Ana")[0] == 0)
    c = sqlite3.connect(db)
    c.execute("UPDATE items SET until='2001-01-01' WHERE id=2")
    c.commit()
    expect("an accepted risk opens again when its date passes", re.search(r"PL-0002\s+\w+\s+open", t("list")[1]))
    form = put("form.json", {"findings": [{"fingerprint": finding(3)["fingerprint"], "decision": "approve, edit or reject", "reason": ""}], "decided_by": "", "decided_on": ""})
    expect("a decision form nobody signed is refused", t("decide", "--form", form)[0] == 1)
    t("import", put("e3.json", proposal([3])), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    put("form.json", {"findings": [{"fingerprint": finding(3)["fingerprint"], "decision": "Approve", "reason": "ok"}], "decided_by": "Ana", "decided_on": "2026-01-05"})
    code, out = t("decide", "--form", form)
    expect("a signed decision form is read", code == 0 and "approved" in out, out)

    # ---- GitHub decisions
    t("import", put("e9.json", proposal([9], 5)), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    base = "/repos/o/r/pulls/5"
    GitHub.data[base] = {"merged": False, "state": "open"}
    expect("an undecided pull request keeps waiting", "waiting" in t("sync-github")[1])
    GitHub.data[base] = {"merged": True, "merged_at": "2026-01-02T00:00:00Z", "merged_by": {"login": "bot", "type": "Bot"}}
    expect("a merge by a bot is not an approval", "not an approval" in t("sync-github")[1])
    GitHub.data[base] = {"merged": False, "state": "closed", "closed_at": "2026-01-02T00:00:00Z"}
    GitHub.data.update({"/repos/o/r/issues/5": {"closed_by": {"login": "ana", "type": "User"}}, "/repos/o/r/issues/5/comments": []})
    out = t("sync-github")[1]
    expect("a rejection without a reason is recorded with the person's name", "no reason" in out and "ana (human) (GitHub)" in t("history", 4)[1], t("history", 4)[1])
    t("import", os.path.join(d, "e9.json"), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    GitHub.data[base] = {"merged": True, "merged_at": "2026-01-03T00:00:00Z", "merged_by": {"login": "cy", "type": "User"}}
    GitHub.data[base + "/reviews"] = [{"state": "APPROVED", "user": {"login": "ana", "type": "User"}}]
    GitHub.data["/repos/o/r/issues/5/comments"] = [{"body": "AI final review: close, retest, reopen", "user": {"login": "guest", "type": "User"}},
                                                   {"body": "> AI final review: reopen\nThanks\nAI final review: close, retest", "user": {"login": "cy", "type": "User"}}]
    out = t("sync-github")[1]
    expect("reviewer and merger are both recorded", "approved by ana, merged by cy" in out, out)
    expect("only the approver or merger can hand over the final review on GitHub", "AI may close, retest" in out and "reopen" not in out and "guest" not in t("history", 4)[1], out)

    # ---- exports and dashboard
    box = os.path.join(d, "out")
    code, out = r("export", box)
    names = {f"POAM_punch_list.{x}" for x in ("xlsx", "csv", "pdf", "docx", "json", "html")}
    expect("every format is written and kept out of git", names | {".gitignore"} == set(os.listdir(box)), os.listdir(box))
    for f in ("xlsx", "docx"):
        with zipfile.ZipFile(os.path.join(box, f"POAM_punch_list.{f}")) as z:
            for n in z.namelist():
                xml.dom.minidom.parseString(z.read(n))
    with open(os.path.join(box, "POAM_punch_list.csv"), encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    expect("text cannot run as a spreadsheet formula", any(x["Finding"].startswith("'=SUM") for x in rows), rows)
    pdf = open(os.path.join(box, "POAM_punch_list.pdf"), "rb").read()
    expect("the PDF file is well formed", all(pdf[int(m):].startswith(f"{i} 0 obj".encode()) for i, m in enumerate(re.findall(rb"(\d{10}) 00000 n", pdf), 1)))
    port = 18770 + os.getpid() % 500
    p = subprocess.Popen([sys.executable, os.path.join(SCRIPTS, "report.py"), "--db", db, "serve", "--port", str(port)], stdout=subprocess.PIPE, env=env)
    p.stdout.readline()

    def get(path="/state", host=None, method="GET"):
        q = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Host": host} if host else {}, method=method)
        return json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(q, timeout=5))
    before = get()["metrics"]["no_owner"]
    t("assign", 3, "--owner", "Dee", "--by", "Ana")
    expect("the live dashboard shows a change at once", get()["metrics"]["no_owner"] == before - 1)
    for name, kw in (("another site's address", {"host": "evil.example"}), ("a request to change data", {"method": "POST"})):
        try:
            get(**kw)
            expect(f"the dashboard refuses {name}", False)
        except urllib.error.HTTPError as e:
            expect(f"the dashboard refuses {name}", e.code in (403, 501))
    p.terminate()
    p.wait()

    # ---- existing trackers
    proj = os.path.join(d, "proj")
    os.makedirs(os.path.join(proj, ".git"))
    os.makedirs(os.path.join(proj, "grafana"))
    for n, x in (("tracking.csv", "Item ID,Weakness Description,Responsible,Scheduled Completion Date,Status,Budget\nPL-0002,Old text,Eve,2020-01-01,Ongoing,500\nX-1,Theirs,Fay,2020-02-02,Open,900\n"),
                 ("grafana/board.json", "{}"), ("jira.yml", ""), ("POAM_2025.xlsx", ""), (".git/config", '[remote "origin"]\n\turl = git@github.com:o/r.git\n'), ("data.csv", "a,b\n1,2\n")):
        with open(os.path.join(proj, n), "w") as fh:
            fh.write(x)
    code, out = r("detect", proj)
    expect("existing trackers and dashboards are detected", all(x in out for x in ("tracking.csv", "grafana", "jira.yml", "POAM_2025.xlsx", "o/r")) and "data.csv" not in out, out)
    expect("an agent cannot connect a tracker by itself", r("connect", "x", "csv", "x.csv", "--by", "bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")[0] == 1)
    table = os.path.join(proj, "tracking.csv")
    r("connect", "sheet", "csv", table, "--by", "Ana")
    r("connect", "board", "metrics", os.path.join(proj, "m"), "--by", "Ana")
    r("connect", "jira", "feed", "PROJ", "--by", "Ana")
    r("connect", "hub", "github-issues", "o/r", "--by", "Ana")
    GitHub.data["/repos/o/r"] = {"private": False}
    code, out = r("update", "--send")
    expect("issues are not written to a public repository", "hub: NOT UPDATED" in out and "PUBLIC" in out and not GitHub.sent, out)
    with open(table, newline="") as fh:
        got = {x["Item ID"]: x for x in csv.DictReader(fh)}
    expect("their table is updated and their own rows and columns are kept", got["PL-0002"]["Weakness Description"] == "Sample 2" and got["PL-0002"]["Budget"] == "500"
           and got["PL-0002"]["Responsible"] == "Eve" and got["X-1"]["Weakness Description"] == "Theirs" and "PL-0003" in got, got)
    text = open(os.path.join(proj, "m", "poam_metrics.prom")).read()
    expect("metrics are written for dashboards", 'poam_open_by_severity{project="Test",severity="high"}' in text, text)
    GitHub.data.update({"/repos/o/r": {"private": True}, "/repos/o/r/issues": []})
    r("update")
    expect("online services are not touched without --send", not GitHub.sent)
    r("update", "--send")
    expect("one issue is opened per open item", len(GitHub.sent) == 4 and all(x[0] == "POST" for x in GitHub.sent), GitHub.sent)
    first = json.loads(r("changes", "jira")[1])["items"]
    r("changes", "jira", "--done")
    t("assign", 2, "--owner", "Gil", "--by", "Ana")
    expect("other tools get only what changed", len(first) == 4 and [x["ID"] for x in json.loads(r("changes", "jira")[1])["items"]] == ["PL-0002"])

    # ---- a person can hand the final review to the AI, one item at a time
    skill = ("--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    t("import", put("many.json", {"results": [{"result": "confirmed", "finding": finding(n)} for n in range(11, 15)]}), *skill)
    ref = {n: finding(n)["fingerprint"] for n in range(11, 15)}
    def go(n, *how):
        t("import", put(f"d{n}.json", proposal([n])), *skill)
        t("decide", ref[n], "approve", "--by", "Ana", *how)
        made(ref[n])
        return t("verify", ref[n], "pass", "--evidence", proof, "--reason", "repeated the attack", *skill)[1]
    expect("the final review cannot be handed over before a person approves", t("delegate", ref[11], "--by", "Ana")[0] == 1)
    out = go(11, "--ai-final", "close,retest")
    expect("an approval can hand the final review to the AI", "a person let the AI close, retest" in out, out)
    expect("the AI is held to what the person allowed", t("final", ref[11], "reopen", "--reason", "x", *skill)[0] == 1)
    t("final", ref[11], "retest", "--reason", "one more input", *skill)
    expect("the AI still needs a passed test to close", t("final", ref[11], "close", *skill)[0] == 1)
    t("verify", ref[11], "pass", "--evidence", proof, "--reason", "again", *skill)
    code, out = t("final", ref[11], "close", *skill)
    expect("the AI closes with permission, and the record names who allowed it", code == 0 and "skill (AI, allowed by Ana)" in t("history", ref[11])[1], out)
    go(12, "--ai-final")
    t("final", ref[12], "reopen", "--reason", "incomplete", *skill)
    expect("the permission ends when an item opens again", "no person handed" in (go(12) and t("final", ref[12], "close", *skill)[1]))
    go(13)
    code, out = t("delegate", ref[12], ref[13], "--allow", "close", "--by", "Ana")
    expect("one command can hand over many items a person approved", code == 0 and out.count("the AI may close") == 2, out)
    t("delegate", ref[13], "--stop", "--by", "Ana")
    expect("a person can take the permission back", t("final", ref[13], "close", *skill)[0] == 1 and t("final", ref[12], "close", *skill)[0] == 0)
    t("import", put("d14.json", proposal([14])), *skill)
    signed = {"findings": [{"fingerprint": ref[14], "decision": "approve", "reason": "", "ai_final_review": "maybe"}], "decided_by": "Ana", "decided_on": "2026-01-05"}
    expect("an unclear permission on a form is refused", t("decide", "--form", put("f14.json", signed))[0] == 1 and "awaiting_decision" in t("show", ref[14])[1])
    signed["findings"][0]["ai_final_review"] = "close"
    t("decide", "--form", put("f14.json", signed))
    expect("a decision form can hand over the final review", "AI may: close" in t("history", ref[14])[1])
    c.execute("UPDATE items SET ai_final='close, retest, reopen' WHERE fingerprint=?", (ref[14],))
    c.commit()
    expect("a permission changed outside the tool is found", "ai_final" in t("audit")[1])
    c.execute("UPDATE items SET ai_final='close' WHERE fingerprint=?", (ref[14],))
    c.commit()

    # ---- who makes each fix, and in which environments
    t("import", put("env.json", {"results": [{"result": "confirmed", "finding": finding(n)} for n in range(21, 26)]}), *skill)
    ref = {n: finding(n)["fingerprint"] for n in range(21, 26)}
    t("import", put("d21.json", proposal([21, 22])), *skill)
    ana, ai, person = ("--by", "Ana"), ("--fix-by", "ai"), ("--fix-by", "person")
    both = ("--found-in", "test, production: Line 2", "--fix-in", "test, production: line 2")
    expect("the AI cannot be given a fix nobody approved", t("plan", ref[21], *ai, *both, *ana)[0] == 1)
    for n in (21, 22):
        t("decide", ref[n], "approve", "--by", "Ana", "--ai-final", "close")
    code, out = t("fixed", ref[21], "--evidence", proof, *skill)
    expect("the AI makes no fix until a person says who makes it", code == 1 and "ask a person who makes the fix" in out, out)
    expect("an environment with another name is refused", "is not one of" in t("plan", ref[21], *ai, "--found-in", "live", "--fix-in", "test", *ana)[1])
    expect("a fix cannot go to an unknown environment", t("plan", ref[21], *ai, "--found-in", "unknown", "--fix-in", "unknown", *ana)[0] == 1)
    code, out = t("plan", ref[21], *ai, "--found-in", "test, production", "--fix-in", "test", *ana)
    expect("leaving production unfixed needs a reason", code == 1 and "production" in out, out)
    expect("letting the AI into production needs a reason", t("plan", ref[21], *ai, *both, "--ai-in-production", *ana)[0] == 1)
    expect("one bad item stops the whole plan", t("plan", ref[22], ref[23], *ai, *both, *ana)[0] == 1 and "fix planned" not in t("history", ref[22])[1])
    code, out = t("plan", ref[21], ref[22], *ai, *both, *ana)
    expect("one plan covers many items, and production is flagged", code == 0 and out.count("PRODUCTION") == 2, out)
    t("fixed", ref[21], "--evidence", proof, *skill)
    expect("the AI cannot apply a fix in production without permission", "no person allowed the AI in production" in t("applied", ref[21], "production: Line 2", *skill)[1])
    expect("a fix cannot go outside the plan", t("applied", ref[21], "staging", *skill)[0] == 1)
    t("applied", ref[21], "test", *skill)
    t("verify", ref[21], "pass", "--evidence", proof, "--reason", "repeated the attack", *skill)
    code, out = t("final", ref[21], "close", *skill)
    expect("the AI cannot close while production still waits for the fix", code == 1 and "not in production: Line 2" in out.replace("line", "Line"), out)
    expect("a person needs a reason to close then", t("final", ref[21], "close", *ana)[0] == 1)
    t("applied", ref[21], "production: line 2", "--by", "Omar")
    expect("once a person applied it in production, the AI may close", t("final", ref[21], "close", *skill)[0] == 0)
    t("plan", ref[22], *ai, *both, "--ai-in-production", "--reason", "Sunday 02:00 window, revert the commit to undo", *ana)
    t("fixed", ref[22], "--evidence", proof, *skill)
    expect("the AI applies nothing in production before a passed test", "pass its test" in t("applied", ref[22], "production: Line 2", *skill)[1])
    t("verify", ref[22], "pass", "--evidence", proof, "--reason", "repeated the attack", *skill)
    expect("with permission and a passed test, it may", t("applied", ref[22], "production: Line 2", *skill)[0] == 0)
    t("plan", ref[23], *person, "--found-in", "production", "--fix-in", "production", *ana)
    expect("a person can keep a finding as a manual fix without a proposal", "approved for a manual fix" in t("history", ref[23])[1])
    expect("the AI cannot make a manual fix", "stays a manual fix" in t("fixed", ref[23], "--evidence", proof, *skill)[1])
    expect("the person who keeps it can", t("fixed", ref[23], "--evidence", proof, "--by", "Omar")[0] == 0)
    m = json.load(open(os.path.join(d, "out2", "POAM_punch_list.json")))["metrics"] if r("export", os.path.join(d, "out2"))[0] == 0 else {}
    expect("unfixed production problems are counted", m.get("in_production") == 1 and m.get("no_environment", 0) > 0, m)
    t("import", put("d24.json", proposal([24])), *skill)
    t("decide", ref[24], "edit", "--by", "Ana")
    t("import", put("d24b.json", dict(proposal([24]), note="edited")), *skill)
    expect("a changed fix goes back to the person for approval", re.search(r"awaiting_decision", t("show", ref[24])[1]))
    old = os.path.join(d, "old.db")
    with sqlite3.connect(old) as o:
        o.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, fingerprint TEXT, title TEXT, status TEXT, severity TEXT, severity_basis TEXT, fix_order INTEGER, until TEXT, due TEXT, owner TEXT, file TEXT, line INTEGER)")
        o.execute("INSERT INTO items VALUES(1, 'f', 'T', 'open', 'high', 'x', 1, NULL, NULL, NULL, 'a.py', 1)")
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "tracker.py"), "--db", old, "show", "1"], capture_output=True, text=True)
    with sqlite3.connect(old) as o:
        names = [x[1] for x in o.execute("PRAGMA table_info(items)")]
    expect("a record made by an earlier version is brought up to date", p.returncode == 0 and "fix_by" in names and "applied_in" in names, p.stderr)

    # ---- an approval by a person can never be skipped
    c.execute("UPDATE items SET status='final_review', approver='Ana' WHERE id=2")
    c.commit()
    code, out = t("final", 2, "close", "--by", "Ana")
    expect("an item whose fix no person approved cannot close", code == 1 and "no approval by a person" in out, out)
    c.execute("UPDATE items SET status='open', approver=NULL WHERE id=2")
    c.commit()

    # ---- the checks that all skills share for a change
    share = {"tool": "any", "changes": [{"id": "MOC-7", "what": "Fewer tries", "where": "production: Line 1", "made_by": "Ben", "approved_by": "Ana", "approved_on": "2026-01-01", "safety": "yes"}],
             "checks": [{"id": f"MOC-7-{x}", "change": "MOC-7", "question": f"Question {x}?", "skill": s, "state": "open"} for x, s in (("EFFECT", "verification:independent"), ("IO", "dynamic-testing:input-output"))]}
    code, out = t("import", put("ch.json", share), *skill)
    expect("a change brings its checks", code == 0 and "2 new check" in out, out)
    expect("they are listed for one skill", "1 checks" in t("checks", "--skill", "dynamic-testing:input-output")[1])
    ev = put("seen.json", {"seen": 1})
    seen = ("--observed", "all points answered in time", "--evidence", ev)
    expect("whoever made the change does not check it", t("check", "MOC-7-IO", "pass", *seen, "--by", "ben")[0] == 1)
    expect("a result needs evidence", t("check", "MOC-7-IO", "pass", "--observed", "all points answered in time", "--by", "Tess")[0] == 1)
    expect("a failed check becomes an item that touches safety", t("check", "MOC-7-IO", "fail", *seen, "--by", "Tess")[0] == 1 and re.search(r"critical.*Change MOC-7", t("list")[1]), t("list")[1])
    expect("importing the open list again does not remove a result", "check unchanged" in t("import", put("ch.json", share), *skill)[1] and "FAIL" in t("checks", "--change", "MOC-7")[1])
    share["checks"][1]["round"] = 2
    expect("a change that is made again makes its check due again", "check due again" in t("import", put("ch2.json", share), *skill)[1] and "FAIL" not in t("checks", "--change", "MOC-7")[1])
    share["checks"][0].update(state="not-needed", kind="agent")
    expect("an AI cannot say that a check is not needed", t("import", put("ch3.json", share), *skill)[0] == 1)

    # ---- what only a person can do, and the crosswalk
    act = {"tool": "any", "changes": [], "checks": [], "manual_actions": [{"fingerprint": "m1", "class": "procedural", "title": "Human manual action: ISA/IEC 62443-4-1 SM-4 Security expertise", "standard": "ISA/IEC 62443-4-1", "what": "Show who was trained", "owner": "Olga", "crosswalk": "NIST SP 800-53 Rev. 5: AT-3 Role-based Training"}]}
    code, out = t("import", put("ma.json", act), *skill)
    ma = re.search(r"(PL-\d+).*SM-4", t("manual")[1])
    expect("a manual action is flagged, with its crosswalk", code == 0 and ma and "HUMAN MANUAL ACTION" in t("list")[1] and "AT-3 Role-based Training" in t("manual")[1], out + t("manual")[1])
    ma, far = ma[1], (dt.date.today() + dt.timedelta(days=90)).isoformat()
    did = ("--observed", "read the training records of six people", "--evidence", ev)
    expect("an agent cannot do it", t("manual", ma, *did, "--until", far, *skill)[0] == 1)
    expect("it needs an end date", t("manual", ma, *did, "--by", "Olga")[0] == 1 and t("manual", ma, *did, "--until", "2099-01-01", "--by", "Olga")[0] == 1)
    expect("a person does it", t("manual", ma, *did, "--until", far, "--by", "Olga")[0] == 0 and "done until" in t("manual", ma, *did, "--until", far, "--by", "Olga")[1])
    expect("importing it again does not open it", t("import", put("ma.json", act), *skill)[0] == 0 and "0 manual actions" in t("manual")[1], t("manual")[1])
    act["manual_actions"][0]["class"] = "technical"
    expect("a technical requirement is no manual action", t("import", put("mb.json", act), *skill)[0] == 1)
    expect("another item is not a manual action", t("manual", ref[21], *did, "--until", far, "--by", "Olga")[0] == 1)
    t("import", put("cw.json", {"results": [{"result": "confirmed", "finding": {"fingerprint": "cw1", "title": "Password in the code", "cwe": "CWE-798", "file": "x.py", "line": 1}}]}), *skill)
    x = c.execute("SELECT crosswalk FROM items WHERE fingerprint='cw1'").fetchone()[0]
    expect("an item gets the crosswalk of its CWE, with official names", all(y in x for y in ("IA-5 Authenticator Management", "CR 1.5 Authenticator management", "SR 1.5 Authenticator management")), x)

    # ---- history cannot be quietly changed
    expect("the history is complete", t("audit")[0] == 0, t("audit"))
    try:
        c.execute("UPDATE history SET who='Mallory' WHERE n=1")
        expect("the history refuses edits", False)
    except sqlite3.Error:
        expect("the history refuses edits", True)
    c.execute("UPDATE items SET status='closed' WHERE id=3")
    c.commit()
    expect("an item changed outside the tracker is found", t("audit")[0] == 1 and "PL-0003" in t("audit")[1])
    c.execute("DROP TRIGGER history_no_edit")
    c.execute("UPDATE history SET who='Mallory' WHERE n=2")
    c.commit()
    expect("a forced edit of the history is found", "entry 2" in t("audit")[1], t("audit"))
    c.close()
    server.shutdown()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        main(tmp)
    print(f"{sum(checks)} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
