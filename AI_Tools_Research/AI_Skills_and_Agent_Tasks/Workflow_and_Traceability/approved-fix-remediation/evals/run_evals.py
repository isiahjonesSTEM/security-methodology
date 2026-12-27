#!/usr/bin/env python3
"""Test the remediation skill from proposal to closure, with real fixes made and checked by the Python skill.

  python3 evals/run_evals.py          needs git, openssl, requests, pytest

Everything runs in temporary folders on this machine. GitHub is replaced by a local stand-in, so nothing is sent.
"""
import http.server
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..", "..")
TOOL = os.path.join(HERE, "..", "scripts", "remediate.py")
TRACK = os.path.join(ROOT, "Workflow_and_Traceability", "poam-and-traceability", "scripts", "tracker.py")
PYTHON = os.path.join(ROOT, "Programming_Languages", "python-security-defect-testing")
spec = importlib.util.spec_from_file_location("python_evals", os.path.join(PYTHON, "evals", "run_evals.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
RETEST = f"{sys.executable} {os.path.abspath(PYTHON)}/scripts/fix_pr.py check --repo {{repo}} --base {{base}} --head {{head}} --fingerprint {{ids}} --fix {{dir}}/fix.json --out {{out}}"
os.environ.update(ACTOR_BY="Test bot", ACTOR_MODEL="Model A 1", ACTOR_SESSION="s1", ACTOR_WHY="It is a test of the skill")      # an AI says who it is and why
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}")


class GitHub(http.server.BaseHTTPRequestHandler):
    private, sent = False, []

    def answer(self, d):
        raw = json.dumps(d).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.answer({"private": self.private, "visibility": "private" if self.private else "public"})

    def do_POST(self):
        self.sent.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.answer({"number": len(self.sent), "html_url": f"https://example.invalid/pull/{len(self.sent)}"})

    def log_message(self, *a):
        pass


class Case:
    """One project with two real defects, a proposed fix for each, and a fresh record."""
    def __init__(self, d):
        self.d = d
        self.r = lab.Repo(d)
        self.db, self.out = os.path.join(d, "p.db"), os.path.join(d, "out")
        self.ev = {}
        for name, files, ids, more in (("cmd", {"plant/tools.py": lab.GOOD_CMD}, self.r.cmd, {}), ("tls", {"plant/client.py": lab.GOOD_TLS}, self.r.tls, {"proof": "tls.py"})):
            code, _, text, out = self.r.check(files, ids, more)
            assert code == 0, text
            for f in ("cmd.py", "tls.py", "fix.json"):
                shutil.copy(os.path.join(self.r.kit, f), out)
            self.ev[name] = os.path.join(out, "evidence.json")
        self.track("init", "--project", "Test")
        self.track("import", self.ev["cmd"], self.ev["tls"], "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")

    def run(self, tool, *args, env=None):
        p = subprocess.run([sys.executable, tool, "--db", self.db, *map(str, args)], capture_output=True, text=True, env=dict(os.environ, **(env or {})))
        return p.returncode, p.stdout + p.stderr

    def track(self, *a):
        return self.run(TRACK, *a)

    def tool(self, *a, env=None):
        return self.run(TOOL, *a, env=env)

    def approve(self, *ids):
        for i in ids:
            self.track("decide", i, "approve", "--by", "Ana", "--ai-final", "close")

    def plan(self, i, by="ai", found="test", to="test", *more):
        return self.track("plan", i, "--fix-by", by, "--found-in", found, "--fix-in", to, "--by", "Ana", *more)

    def apply(self, *names, retest=RETEST, out=None, more=()):
        return self.tool("apply", "--repo", self.r.root, "--evidence", *[self.ev[n] for n in names], "--out", out or self.out, "--by", "fixer", "--model", "Model A 1", "--session", "s1", "--why", "A person approved these fixes", *(["--retest", retest] if retest else []), *more)

    def branches(self):
        return subprocess.run(["git", "-C", self.r.root, "branch", "--list", "approved-fixes/*", "--format=%(refname:short)"], capture_output=True, text=True).stdout.split()

    def show(self, ref):
        return subprocess.run(["git", "-C", self.r.root, "show", ref], capture_output=True, text=True).stdout


def asking(d):
    c = Case(d)
    code, out = c.tool("questions", "--out", c.out)
    page = open(os.path.join(c.out, "remediation-questions.md")).read()
    path = os.path.join(c.out, "remediation-plan.json")
    form = json.load(open(path))
    expect("a person is asked who fixes each item and where it goes", code == 0 and "ASK A PERSON: 2 choices" in out and "PL-0001" in page and "Where is the problem now" in page, out)
    expect("the form is empty, so silence is not a choice", all(f["fix_by"] == "" and f["fix_in"] == "" and f["ai_in_production"] == "no" for f in form["fixes"]))
    expect("an unsigned form is refused", c.tool("plan", path)[0] == 1)
    form.update(decided_by="Ana", decided_on="2026-01-05")
    form["fixes"][0].update(fix_by="ai", found_in="production", fix_in="production")
    json.dump(form, open(path, "w"))
    expect("the form cannot give the AI a fix nobody approved", c.tool("plan", path)[0] == 1)
    c.approve(1)
    code, out = c.tool("plan", path)
    expect("a signed form is recorded, production is flagged and blanks are named", code == 0 and "PRODUCTION" in out and "NO CHOICE for PL-0002" in out, out)
    code, out = c.tool("questions", "--out", c.out)
    expect("answered items are not asked again", "1 choices for 1 items" in out, out)
    c.track("plan", 2, "--fix-by", "person", "--found-in", "production: Line 2", "--fix-in", "production: Line 2", "--by", "Ana")
    out = c.tool("status")[1]
    expect("the status starts with what is still open in production, and lists manual fixes", out.index("IN PRODUCTION AND NOT FIXED THERE (2)") < out.index("manual fixes (1)") and "Line 2" in out, out)


def fixing(d):
    c = Case(d)
    head = c.show("HEAD")
    code, out = c.apply("cmd", "tls")
    expect("nothing is fixed before approval", code == 1 and out.count("NOT APPLIED") == 2 and not c.branches(), out)
    c.approve(1, 2)
    code, out = c.apply("cmd")
    expect("nothing is fixed before a person says who fixes it", code == 1 and "has no plan" in out and not c.branches(), out)
    c.plan(1)
    c.plan(2, "person")
    code, out = c.apply("cmd", "tls")
    expect("only the item given to the AI is fixed; the manual one is left alone", "FIXED PL-0001" in out and "PL-0002 stays a manual fix" in out and len(c.branches()) == 1, out)
    b = c.branches()[0]
    expect("the fix is in its own branch and the person's branch is untouched", c.show(f"{b}:plant/tools.py") == lab.GOOD_CMD and c.show(f"{b}:plant/client.py") == lab.APP["plant/client.py"] and c.show("HEAD") == head)
    expect("the commit names the approver and the finding", "Approved by Ana" in c.show(b) and c.r.cmd in c.show(b))
    expect("the original skill retested the fix, and the record moved to final review", "retest passed" in out and re.search(r"PL-0001\s+\w+\s+final_review", c.track("list")[1]), out)
    ai = ("--by", "fixer", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("the AI cannot close before the fix is in place", "is not in test yet" in c.track("final", 1, "close", *ai)[1])
    c.track("applied", 1, "test", *ai)
    expect("it closes once the fix is in place, tested and allowed", c.track("final", 1, "close", *ai)[0] == 0 and c.track("audit")[0] == 0)
    code, out = c.apply("cmd")
    expect("a finished fix is not made twice", code == 1 and "is closed, not approved" in out, out)


def production(d):
    c = Case(d)
    c.approve(1, 2)
    c.plan(1, "ai", "test", "test")
    c.plan(2, "ai", "production: Line 2", "test, production: Line 2")
    code, out = c.apply("cmd", "tls")
    names = c.branches()
    expect("production fixes get their own branch", code == 0 and len(names) == 2 and sum("/production-" in n for n in names) == 1 and "FOR PRODUCTION" in out, out)
    live = next(n for n in names if "/production-" in n)
    page = open(os.path.join(c.out, live.replace("/", "-") + ".md")).read()
    expect("the pull request warns about production and says how to undo it", page.startswith("> **PRODUCTION.**") and "Line 2" in page and "Undo:" in page and "PL-0001" not in page, page)
    expect("the AI does not apply it in production", "no person allowed the AI" in c.track("applied", 2, "production: Line 2", "--by", "fixer", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")[1])
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {"GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}", "GH_TOKEN": "t", "NO_PROXY": "*"}
    remote = os.path.join(d, "remote.git")
    subprocess.run(["git", "init", "-q", "--bare", remote], check=True)
    c.r.git("remote", "add", "origin", remote)
    ask = ("open", "--repo", c.r.root, "--out", c.out, "--github", "o/r")
    code, out = c.tool(*ask, env=env)
    expect("nothing is sent without --send", code == 0 and "Nothing sent" in out and not GitHub.sent, out)
    code, out = c.tool(*ask, "--send", env=env)
    expect("nothing is sent to a public repository", code == 1 and "Not sent" in out and not GitHub.sent, out)
    GitHub.private = True
    code, out = c.tool(*ask, "--send", env=env)
    expect("one pull request opens for each branch, production marked in its title", code == 0 and len(GitHub.sent) == 2 and sum(x[1]["title"].startswith("[PRODUCTION]") for x in GitHub.sent) == 1, out)
    c.tool(*ask, "--send", env=env)
    expect("they are not opened twice, and the record holds the link", len(GitHub.sent) == 2 and "example.invalid/pull" in c.track("show", 2)[1])
    server.shutdown()


def tricks(d):
    c = Case(os.path.join(d, "a"))
    c.approve(1, 2)
    c.plan(1), c.plan(2)
    keep = open(c.ev["cmd"]).read()
    patch = os.path.join(os.path.dirname(c.ev["cmd"]), "fix.patch")
    e = json.loads(keep)
    real = subprocess.run(["git", "-C", c.r.root, "diff", "--binary", e["base"], e["head"]], capture_output=True, text=True).stdout
    open(patch, "w").write(real.replace('["ls", "--", path]', '["ls", path]'))
    code, out = c.apply("cmd")
    expect("a patch that differs from what the person saw is refused", code == 1 and "differs from the change the person was shown" in out and not c.branches(), out)
    os.remove(patch)
    open(c.ev["cmd"], "w").write(keep.replace("Pass the command", "Pass  the command"))
    code, out = c.apply("cmd")
    expect("evidence changed after the approval is refused", "not the evidence the person approved" in out and not c.branches(), out)
    open(c.ev["cmd"], "w").write(keep)
    code, out = c.apply("cmd", "tls", retest=f"{sys.executable} -c \"import sys,subprocess;sys.exit('tools.py' in subprocess.check_output(['git','diff','--name-only','{{base}}','{{head}}'],text=True))\"")
    b = c.branches()
    expect("a fix that fails its retest is taken off the branch; the others stay", code == 1 and len(b) == 1 and c.show(b[0] + ":plant/tools.py") == lab.APP["plant/tools.py"]
           and c.show(b[0] + ":plant/client.py") == lab.GOOD_TLS, out)
    expect("its item opens again and needs a new decision", re.search(r"PL-0001\s+\w+\s+open", c.track("list")[1]))

    c = Case(os.path.join(d, "b"))
    c.track("decide", 1, "edit", "--by", "Ana")
    c.plan(1)
    code, out = c.apply("cmd")
    expect("a fix approved with edits is proposed again first", "approved with edits" in out and not c.branches(), out)
    c.approve(2)
    c.plan(2)
    lab.write(c.r.root, {"plant/client.py": lab.APP["plant/client.py"].replace("session.verify = False", "session.verify = bool(0)")})
    c.r.commit("the code moved on")
    code, out = c.apply("tls")
    expect("an approved fix that no longer fits is not forced", code == 1 and "no longer fits" in out and "approved" in c.track("list")[1] and not c.branches(), out)

    c = Case(os.path.join(d, "c"))
    c.approve(1)
    c.plan(1)
    code, out = c.apply("cmd", retest=None)
    expect("without a retest it says so and waits for a test", code == 0 and "NOT TESTED YET" in out and re.search(r"PL-0001\s+\w+\s+fixed", c.track("list")[1]), out)
    import sqlite3
    with sqlite3.connect(c.db) as db:
        db.execute("UPDATE items SET status='approved', approver='Ana', fix_by='ai' WHERE id=2")
    code, out = c.apply("tls")
    expect("a record changed outside the tracker stops everything", code == 1 and "does not match its history" in out, out)

    c = Case(os.path.join(d, "e"))
    both = c.r.cmd + "," + c.r.tls
    code, _, text, folder = c.r.check({"plant/tools.py": lab.GOOD_CMD, "plant/client.py": lab.GOOD_TLS}, both, {"shared_cause": "Unsafe defaults in the plant helpers", "proof": None, "proofs": {c.r.cmd: "cmd.py", c.r.tls: "tls.py"}})
    for f in ("cmd.py", "tls.py", "fix.json"):
        shutil.copy(os.path.join(c.r.kit, f), folder)
    c.ev["both"] = os.path.join(folder, "evidence.json")
    c.track("import", c.ev["both"], "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    c.tool("questions", "--out", c.out)
    expect("items that one change fixes are asked about together", len(json.load(open(os.path.join(c.out, "remediation-plan.json")))["fixes"]) == 1)
    c.approve(1)
    c.plan(1)
    code, out = c.apply("both")
    expect("a shared fix is not made when only some of its items are approved", code == 1 and "not approved" in out and not c.branches(), out)
    c.approve(2)
    c.plan(2)
    code, out = c.apply("both")
    expect("once all are approved, one commit fixes them all", code == 0 and "FIXED PL-0001, PL-0002" in out, out)


def safety_and_gaps(d):
    sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
    import remediate
    item = {"file": "gateway/valve.c", "scope": "regulate", "title": "Sensor value drives an output without a plausibility check", "weakness": "CWE-1284", "rule": "C-SAF-02"}
    expect("a safety finding is pointed out for a functional safety person", any("functional safety person" in x for x in remediate.look_closely(item)) and not any("functional safety" in x for x in remediate.look_closely(dict(item, rule="C-MEM-06"))))
    copy = os.path.join(d, "catalog")
    shutil.copytree(os.path.join(HERE, "..", "..", ".."), copy, ignore=shutil.ignore_patterns("*.zip", "__pycache__", "*.pdf", "kit-results"))
    tool = os.path.join(copy, "Workflow_and_Traceability", "gap-closure", "gaps.py")
    ask = lambda *a: subprocess.run([sys.executable, tool, *a], capture_output=True, text=True)
    expect("every gap says what, why, how and where, and every page is current", ask("check").returncode == 0, ask("check").stdout)
    proof = os.path.join(d, "kit-results.json")
    close = ("close", "c-security-defect-testing", "C-GAP-03", "--evidence", proof)
    with open(proof, "w") as fh:
        json.dump({"steps": [{"step": "unset", "result": "skipped"}]}, fh)
    expect("a skipped step does not close a gap", ask(*close, "--by", "Dana Lee").returncode == 1)
    with open(proof, "w") as fh:
        json.dump({"steps": [{"step": "unset", "result": "pass"}]}, fh)
    expect("an AI cannot close a gap", ask(*close, "--by", "Release bot").returncode == 1)
    done = ask(*close, "--by", "Dana Lee")
    page = open(os.path.join(copy, "Programming_Languages", "c-security-defect-testing", "GAPS.md")).read()
    expect("a person closes it with evidence, and the page shows who and when", done.returncode == 0 and "| C-GAP-03 | Clang and unset values | Dana Lee |" in page, done.stdout + done.stderr)


if __name__ == "__main__":
    for part in (asking, fixing, production, tricks, safety_and_gaps):
        with tempfile.TemporaryDirectory() as folder:
            part(folder)
    print(f"{sum(checks)} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
