#!/usr/bin/env python3
"""Test the skill's own tools: detection on labeled samples, proofs, the pull request gate, chaining.

  python3 evals/run_evals.py          needs git, openssl, requests, pytest

Everything runs in temporary folders on this machine. GitHub is replaced by a local stand-in.
"""
import collections
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
CHAIN = os.path.join(HERE, "..", "..", "..", "Workflow_and_Traceability", "skill-chaining", "chain.py")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")
sys.path.insert(0, SCRIPTS)
import scan as scanner  # noqa: E402

os.environ.update(ACTOR_BY="Test bot", ACTOR_MODEL="Model A 1", ACTOR_SESSION="s1", ACTOR_WHY="It is a test of the skill")      # an AI says who it is and why
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}")


def run(*cmd, env=None, cwd=None):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True,
                       env=dict(os.environ, **(env or {})), cwd=cwd)
    return p.returncode, p.stdout + p.stderr


def write(root, files):
    for name, text in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)


# ---------------------------------------------------------------- detection
def detection():
    folder = os.path.join(HERE, "samples")
    want, known = collections.Counter(), collections.Counter()
    for name in sorted(os.listdir(folder)):
        if name.endswith((".py", ".txt", ".toml")):
            for n, line in enumerate(open(os.path.join(folder, name)), 1):
                for rule in re.findall(r"PY-[A-Z]+-\d+", line.partition("#")[2]):
                    want[(name, n, rule)] += 1
                    if "KNOWN MISS" in line:
                        known[(name, n, rule)] += 1
    facts = json.load(open(os.path.join(folder, "sample-package-facts.json")))
    result = scanner.scan(folder, today=scanner.dt.date(2026, 6, 1), facts=facts)
    got = collections.Counter((f["file"], f["line"], f["rule"]) for f in result["findings"])
    hit, false, missed = want & got, got - want, want - got
    p, r = sum(hit.values()) / sum(got.values()), sum(hit.values()) / sum(want.values())
    print(f"      labeled defects {sum(want.values())}, found {sum(hit.values())}, missed {sum(missed.values())}, "
          f"false alarms {sum(false.values())}; precision {p:.0%}, recall {r:.0%}")
    expect("no false alarm on the clean samples", not false, false)
    expect("every miss is one that is labeled as known", missed == known, (missed - known, known - missed))
    python_rules = {r for r in scanner.RULES if r.startswith("PY-")}
    covered = {r for _, _, r in want} | {"PY-QLT-05"}       # the last one needs a project with tests, below
    expect("every check has at least one labeled sample", covered == python_rules, python_rules ^ covered)
    with open(os.path.join(HERE, "..", "references", "checks.md"), encoding="utf-8") as fh:
        expect("the reference page holds the current safety, access, quality and platform checks", scanner.checks_safety.page() in fh.read())
    with tempfile.TemporaryDirectory() as d:
        write(d, {"plant.py": "def ready(p):\n    return p > 2\n\n\ndef forgotten(a):\n    return a\n", "tests/test_plant.py": "from plant import ready\n\n\ndef test_ready():\n    assert ready(3)\n"})
        got = [(f["file"], f["line"], f.get("note")) for f in scanner.scan(d)["findings"] if f["rule"] == "PY-QLT-05"]
        expect("a public function that no test names is reported once per file", got == [("plant.py", 5, "1 in this file: forgotten")], got)
    expect("secret values never appear in the output",
           "Tr0ub4dor" not in json.dumps(result) and "93jfk2" not in json.dumps(result))
    with tempfile.TemporaryDirectory() as d:
        write(d, {"a.py": "import os\ndef f(x):\n    os.system(x)\n"})
        one = scanner.scan(d)["findings"][0]["fingerprint"]
        write(d, {"a.py": "import os\n\n# moved\n\ndef f(x):\n    os.system(x)\n"})
        expect("finding ID survives a line move", scanner.scan(d)["findings"][0]["fingerprint"] == one)
        entry = {"fingerprint": one, "decision": "accepted_risk", "reason": "r", "approved_by": "p",
                 "approved_on": "2026-01-01", "expires": "2026-06-30"}
        day = scanner.dt.date
        expect("human exception is honored, then expires",
               scanner.scan(d, {one: entry}, day(2026, 6, 1))["findings"][0]["status"] == "accepted_risk"
               and scanner.scan(d, {one: entry}, day(2026, 7, 1))["findings"][0]["status"] == "open")
        write(d, {"bad.py": "def broken(:\n"})
        code, out = run("PY", os.path.join(SCRIPTS, "scan.py"), d)
        expect("a file that cannot be parsed is reported", "NOT SCANNED     bad.py" in out, out)
    expect("a Python 2 file is flagged and still listed as not scanned",
           [n["file"] for n in result["not_scanned"]] == ["python2_tool.py"], result["not_scanned"])


def language_and_connections():
    code, out = run("PY", os.path.join(SCRIPTS, "surface.py"), "--self-check")
    expect("every module, builtin and syntax node of this Python is classified", code == 0, out)
    with tempfile.TemporaryDirectory() as d:
        write(d, {"p/__init__.py": "", "p/net.py": "import requests\n\nVERIFY = False\n\n\ndef a(u):\n    return requests.get("
                  "u, timeout=5, verify=VERIFY)\n\n\ndef b(u):\n    return requests.post(u, timeout=5, verify=VERIFY)\n",
                  "p/db.py": "def rows(db, n):\n    return db.execute(f\"SELECT * FROM t WHERE n='{n}'\")\n",
                  "p/web.py": "from flask import request\nfrom p.db import rows\n\n\ndef view(db):\n    return rows(db, request.args['n'])\n",
                  "p/keys.py": "API_KEY = 'sample-key-77f2'\n",
                  "p/old.py": "import pickle\n\n\ndef load(b):\n    return pickle.loads(b)\n"})
        out = os.path.join(d, "out")
        code, text = run("PY", os.path.join(SCRIPTS, "connect.py"), d, "--out", out)
        r = json.load(open(os.path.join(out, "connections.json")))
        rows = r["fix_order"]
        by = {x["finding"]["rule"]: x for x in rows}
        expect("each finding is still listed on its own", len(rows) == 5, text)
        expect("findings behind one setting are grouped",
               any(g["kind"] == "shared setting" and len(g["findings"]) == 2 for g in r["groups"]), r["groups"])
        expect("path from a web request to the SQL defect is traced across files",
               by["PY-SQL-01"]["path_from_outside"] == ["p/web.py:view", "p/db.py:rows"], by["PY-SQL-01"])
        expect("fix order: exposed secret, reachable defects, then unreachable ones",
               [x["finding"]["rule"] for x in rows][0] == "PY-SEC-01" and rows[-1]["finding"]["rule"] == "PY-DES-01",
               [x["finding"]["rule"] for x in rows])
        expect("every finding names the next skill", all(x["next_skills"] for x in rows))


def exposure_guard(d):
    """Samples are written here and never stored, so no credential pattern sits in the repository."""
    guard = scanner.exposure
    key = "AKIA" + "SAMPLE0SAMPLE0SA"
    bad = {".env": "MODE=lab\n", "capture/line1.pcapng": "x", "plc/press.ACD": "x", "work/evidence.json": "{}",
           "config.ini": f"id = {key}\n",
           "docker-compose.yml": "services:\n  db:\n    ports:\n      - \"5432:5432\"\n",
           "cloud.tf": "resource b {\n  acl = \"public-read\"\n}\nresource s {\n  ingress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
           ".github/workflows/build.yml": "on: push\npermissions: write-all\njobs:\n  a:\n    steps:\n      - uses: vendor/deploy@v2\n"
           "      - run: curl -s https://get.vendor.io/x.sh | bash\n", "hook.py": "URL = 'https://lab.ngrok.io/in'\n"}
    good = {".env.example": "MODE=\n", "docker-compose.yml": "services:\n  db:\n    ports:\n      - \"127.0.0.1:5432:5432\"\n  web:\n    ports:\n"
            "      - \"443:443\"\n", "cloud.tf": "resource s {\n  egress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
            ".github/workflows/build.yml": "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n"
            "      - uses: vendor/deploy@" + "a" * 40 + "\n", "README.md": "Do not use ngrok.io here.\n"}
    write(os.path.join(d, "bad"), bad)
    write(os.path.join(d, "good"), good)
    found = guard.findings(os.path.join(d, "bad"))
    expect("every exposure check finds its sample", {f["rule"] for f in found} == set(guard.RULES), {f["rule"] for f in found})
    expect("credentials are never printed", key not in json.dumps(found))
    expect("safe settings are not reported", not guard.findings(os.path.join(d, "good")), guard.findings(os.path.join(d, "good")))
    repo = os.path.join(d, "bad")
    for args in (("init", "-q"), ("add", "-A"), ("commit", "-qm", "a"), ("rm", "-q", "plc/press.ACD"), ("commit", "-qm", "b")):
        subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@localhost", *args], check=True, capture_output=True)
    expect("a deleted file still in history is found", list(guard.history(repo)[0]) == ["plc/press.ACD"], guard.history(repo))
    guard.keep_private(os.path.join(repo, "out"))
    write(repo, {"out/findings.json": "{}"})
    status = subprocess.run(["git", "-C", repo, "status", "--short"], capture_output=True, text=True).stdout
    expect("a results folder keeps itself out of git", "out" not in status, status)

    def fail(path):
        raise OSError("offline")
    expect("private repository is accepted, public and unknown ones are not",
           guard.target("o/r", lambda p: {"private": True})[0] and not guard.target("o/r", lambda p: {"private": False})[0]
           and not guard.target("o/r", fail)[0])

    def github(path):
        return {"/user": {"login": "me"}, "/user/orgs?per_page=100": [{"login": "plant"}],
                "/orgs/plant/repos?type=public&per_page=100&page=1": [{"full_name": "plant/site", "default_branch": "main", "private": False}],
                "/repos/plant/site/git/trees/main?recursive=1": {"tree": [{"type": "blob", "path": "backup/line.pcap"}]},
                "/repos/plant/site/pulls?state=all&per_page=100": [{"number": 4, "head": {"ref": "security-fix/x"}}]}[path]
    rows = guard.account("plant", github)
    expect("own public repositories are checked for files and exposed findings",
           rows[0]["files"] and "4" in rows[0]["notes"][0], rows)
    try:
        guard.account("someone-else", github)
        expect("accounts that are not yours are refused", False)
    except RuntimeError:
        expect("accounts that are not yours are refused", True)


# ---------------------------------------------------------------- the target used for proofs and fixes
APP = {
    "plant/__init__.py": "",
    "plant/client.py": '''import requests


def read_status(url):
    session = requests.Session()
    session.verify = False
    return session.get(url, timeout=5).json()
''',
    "plant/tools.py": '''import subprocess


def list_folder(path):
    return subprocess.run("ls " + path, shell=True, capture_output=True, text=True).stdout


def add(a, b):
    return a + b
''',
    "tests/test_plant.py": '''from plant.tools import add, list_folder


def test_add():
    assert add(2, 2) == 4


def test_list(tmp_path):
    (tmp_path / "a.txt").write_text("x")
    assert "a.txt" in list_folder(str(tmp_path))
''',
}
PROOF = '''import os
from plant.tools import list_folder


def normal_use(target, work):
    open(os.path.join(work, "a.txt"), "w").close()
    return "a.txt" in list_folder(work)


def check(work, extra):
    marker = os.path.join(work, "marker")
    list_folder(work + extra.format(marker))
    return os.path.exists(marker)


def control(target, work):
    return check(work, "")


def attack(target, work):
    return check(work, "; touch {}")
'''
GOOD_CMD = APP["plant/tools.py"].replace('"ls " + path, shell=True', '["ls", "--", path]')
GOOD_TLS = APP["plant/client.py"].replace("    session.verify = False\n", "")
FIX = {"why_it_matters": "A folder name with shell characters runs as a command on this server.",
       "exact_fix": "Pass the command as a list so the shell never reads the folder name.",
       "behavior_change": "Shell wildcards in the folder name stop working; nothing else changes.",
       "undo": "Revert this one commit to restore the old code.", "proof": "cmd.py",
       "regression_command": f"{sys.executable} -m pytest -q --junitxml=results.xml", "junit_file": "results.xml"}


class Repo:
    def __init__(self, d):
        self.root, self.kit = os.path.join(d, "repo"), os.path.join(d, "kit")
        write(self.root, APP)
        write(self.kit, {"cmd.py": PROOF,
                         "tls.py": "from plant.client import read_status\n\n\ndef call_target(url):\n    read_status(url)\n"})
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        found = {f["rule"]: f for f in scanner.scan(self.root)["findings"]}
        self.cmd, self.tls = found["PY-CMD-01"]["fingerprint"], found["PY-TLS-02"]["fingerprint"]
        self.n = 0

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@localhost", *args],
                       check=True, capture_output=True)

    def commit(self, text):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)

    def check(self, files, fingerprint=None, fix=None, kit=None):
        self.n += 1
        self.git("checkout", "-q", "-B", f"try{self.n}", "main")
        write(self.root, files)
        self.commit("fix")
        write(self.kit, dict(kit or {}, **{"fix.json": json.dumps(dict(FIX, **(fix or {})))}))
        out = os.path.join(self.kit, f"out{self.n}")
        code, text = run("PY", os.path.join(SCRIPTS, "fix_pr.py"), "check", "--repo", self.root, "--base", "main",
                         "--head", f"try{self.n}", "--fingerprint", fingerprint or self.cmd,
                         "--fix", os.path.join(self.kit, "fix.json"), "--out", out)
        self.git("checkout", "-q", "main")
        blocked = re.findall(r"^BLOCK ([^:]+):", text, re.M)
        return code, blocked, text, out


def proofs(d):
    r = Repo(d)
    rec = os.path.join(r.kit, "record.json")
    prove = os.path.join(SCRIPTS, "prove.py")
    run("PY", prove, "init", "--target", r.root, "--record", rec)
    data = json.load(open(rec))
    code, out = run("PY", prove, "run", "--target", r.root, "--record", rec, "--out", os.path.join(r.kit, "o"))
    expect("an empty record is refused", code == 1 and out.count("inconclusive") == 2, out)
    for e in [x for x in data["findings"] if not x["no_proof_reason"]]:
        e.update(input_source="caller of the function", impact="commands or data under attacker control",
                 proof="cmd.py" if e["rule"] == "PY-CMD-01" else "tls.py")
    write(r.kit, {"record.json": json.dumps(data)})
    code, out = run("PY", prove, "run", "--target", r.root, "--record", rec, "--out", os.path.join(r.kit, "o"))
    expect("both real defects are confirmed by test", code == 0 and out.count("confirmed") == 2, out)

    def one(text):
        write(r.kit, {"cmd.py": text})
        return run("PY", prove, "run", "--target", r.root, "--record", rec, "--out", os.path.join(r.kit, "o"))[1]
    expect("a proof that never calls the code is refused",
           "never ran" in one(PROOF.replace("from plant.tools import list_folder",
                                            "import subprocess\nimport plant.tools\n\n\ndef list_folder(p):\n    return subprocess.run('ls ' + p, "
                                            "shell=True, capture_output=True, text=True).stdout")))
    expect("a proof that reports an attack on harmless input is refused",
           "control returned True" in one(PROOF.replace('return check(work, "")', "return True")))
    expect("a proof that leaves this machine is stopped",
           "leaves this machine" in one("import socket\n" + PROOF.replace(
               'return check(work, "; touch {}")', 'socket.create_connection(("192.0.2.1", 80), 2)')))
    data["findings"] = data["findings"][:1]
    write(r.kit, {"record.json": json.dumps(data), "cmd.py": PROOF})
    code, out = run("PY", prove, "run", "--target", r.root, "--record", rec, "--out", os.path.join(r.kit, "o"))
    expect("a finding left out of the record is caught", code == 1 and "no entry in the record" in out, out)


def gate(d):
    r = Repo(d)
    code, blocked, text, ready = r.check({"plant/tools.py": GOOD_CMD})
    expect("good command fix is ready for a person", code == 0 and not blocked, text)
    code, blocked, text, tls_out = r.check({"plant/client.py": GOOD_TLS}, r.tls, {"proof": "tls.py"})
    expect("good TLS fix is ready for a person", code == 0 and not blocked, text)

    def bad(name, gates, *args, **kw):
        code, blocked, text, _ = r.check(*args, **kw)
        expect(f"blocked: {name}", code == 1 and set(gates) <= set(blocked), text)
    hidden = APP["plant/tools.py"].replace("shell=True", "**{'shell': True}")
    bad("fix that only hides the defect from the scanner", ["Defect stopped after"], {"plant/tools.py": hidden})
    masked = APP["plant/client.py"].replace("session.verify = False", "setattr(session, 'verify', False)")
    bad("TLS fix that only works when a CA variable is set", ["Defect stopped after"],
        {"plant/client.py": masked}, r.tls, {"proof": "tls.py"})
    bad("fix that breaks normal use", ["Defect stopped after", "Existing tests"],
        {"plant/tools.py": GOOD_CMD.replace(".stdout", ".stderr")})
    bad("fix that breaks a different feature", ["Existing tests"],
        {"plant/tools.py": GOOD_CMD.replace("a + b", "a - b")})
    bad("fix that deletes the failing test", ["Existing tests", "Only this fix"],
        {"plant/tools.py": GOOD_CMD, "tests/test_plant.py": "def test_ok():\n    pass\n"})
    bad("fix that also edits another file", ["Only this fix"], {"plant/tools.py": GOOD_CMD, "plant/x.py": "A = 1\n"})
    bad("fix that adds a new defect", ["Nothing new"],
        {"plant/tools.py": GOOD_CMD + "\n\ndef run(x):\n    return eval(x)\n"})
    bad("fix that edits the approval workflow", ["Only this fix"],
        {"plant/tools.py": GOOD_CMD, ".github/workflows/a.yml": "x: 1\n"},
        fix={"other_files": {".github/workflows/a.yml": "needed"}})
    bad("fix that comments nothing for the reviewer", ["Explained briefly"], {"plant/tools.py": GOOD_CMD},
        fix={"behavior_change": ""})
    bad("command fix offered without a proof", ["Visible in source"], {"plant/tools.py": GOOD_CMD}, fix={"proof": None})
    bad("rename that dodges the finding ID", ["Nothing new"],
        {"plant/tools.py": APP["plant/tools.py"].replace("list_folder", "list_dir")})
    both = r.cmd + "," + r.tls
    group = {"shared_cause": "Unsafe defaults in the plant helpers", "proof": None,
             "proofs": {r.cmd: "cmd.py", r.tls: "tls.py"}}
    code, blocked, text, out = r.check({"plant/tools.py": GOOD_CMD, "plant/client.py": GOOD_TLS}, both, group)
    body = open(os.path.join(out, "pull-request.md")).read()
    expect("one shared-cause fix retests and lists every finding", code == 0 and r.cmd in body and r.tls in body
           and text.count("Defect stopped after") == 2, text)
    bad("shared-cause fix that repairs only one of two", ["Finding gone"], {"plant/tools.py": GOOD_CMD}, both, group)
    return r, ready, tls_out


WEB = '''import http.server

VALUES = {"rpm": 0}
TOKEN = "lab"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        VALUES["rpm"] += 1
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass
'''
WEB_PROOF = '''import http.client
import http.server
import threading
from plant import web


def send(headers, body=b"1"):
    server = http.server.HTTPServer(("127.0.0.1", 0), web.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    before = web.VALUES["rpm"]
    c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    c.request("POST", "/", body, headers)
    c.getresponse().read()
    server.shutdown()
    return web.VALUES["rpm"] != before


def normal_use(target, work):
    return send({"X-Token": web.TOKEN})


def control(target, work):
    return web.VALUES["rpm"] != 0


def attack(target, work):
    return send({})
'''


def legacy_and_interfaces(d):
    r = Repo(d)
    write(r.root, {"plant/web.py": WEB, "requirements.txt": "sample-old==1.0.0\n"})
    r.commit("more")
    facts = open(os.path.join(HERE, "samples", "sample-package-facts.json")).read()
    write(r.kit, {"facts.json": facts, "web.py": WEB_PROOF})
    found = {f["rule"]: f for f in scanner.scan(r.root, facts=json.loads(facts))["findings"]}
    old, api = found["PY-OLD-05"]["fingerprint"], found["PY-API-01"]["fingerprint"]
    legacy = {"facts_file": "facts.json", "proof": None}
    code, blocked, text, _ = r.check({"requirements.txt": "sample-old==4.0.0\n"}, old, legacy)
    expect("dependency upgrade to a checked version is ready for a person", code == 0, text)
    code, blocked, text, _ = r.check({"requirements.txt": "sample-old==3.0.0\n"}, old, legacy)
    expect("blocked: dependency moved to a version nobody checked", "Nothing new" in blocked, text)
    safe = WEB.replace("        self.rfile", "        if not hmac.compare_digest(self.headers.get(\"X-Token\") or \"\", TOKEN):     # permission check\n"
                       "            self.send_error(401)\n            return\n        self.rfile").replace("import http.server", "import hmac\nimport http.server")
    code, blocked, text, _ = r.check({"plant/web.py": safe}, api, {"proof": "web.py"})
    expect("login check added to an interface is proven by calling it", code == 0, text)
    fake = WEB.replace("        self.rfile", "        auth = self.headers.get(\"X-Token\")\n        self.rfile")
    code, blocked, text, _ = r.check({"plant/web.py": fake}, api, {"proof": "web.py"})
    leaky = safe.replace("not hmac.compare_digest(self.headers.get(\"X-Token\") or \"\", TOKEN)", "self.headers.get(\"X-Token\") != TOKEN")
    code, blocked, text2, _ = r.check({"plant/web.py": leaky}, api, {"proof": "web.py"})
    expect("blocked: login fix that brings its own weakness", "Nothing new" in blocked, text2)
    code, blocked, text, _ = r.check({"plant/web.py": fake}, api, {"proof": "web.py"})
    expect("blocked: login check that is written but never enforced", "Defect stopped after" in blocked, text)


def anywhere(d):
    """The same code from a folder, zip, notebook, git address and paste; then a fix with no repository."""
    import io
    import tarfile
    import zipfile
    tool, src = os.path.join(SCRIPTS, "intake.py"), os.path.join(d, "src")
    write(src, APP)
    with zipfile.ZipFile(os.path.join(d, "a.zip"), "w") as z:
        for k, v in APP.items():
            z.writestr(k, v)
    cells = [{"cell_type": "markdown", "source": "x"}, {"cell_type": "code", "source": ["%matplotlib inline\n", "import os\n", "def f(x):\n", "    os.system(x)\n"]}]
    write(d, {"book.ipynb": json.dumps({"cells": cells})})
    origin = os.path.join(d, "server.git")
    subprocess.run(["git", "init", "-q", src], check=True)
    for args in (("add", "-A"), ("-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-qm", "a")):
        subprocess.run(["git", "-C", src, *args], check=True)
    subprocess.run(["git", "clone", "-q", "--bare", src, origin], check=True, capture_output=True)
    counts = {}
    for name, source in (("folder", src), ("zip", os.path.join(d, "a.zip")), ("notebook", os.path.join(d, "book.ipynb"))):
        code, out = run("PY", tool, source, "--out", os.path.join(d, "in", name))
        counts[name] = [f["rule"] for f in scanner.scan(os.path.join(d, "in", name))["findings"]] if code == 0 else out
    expect("code from a folder and a zip gives the same findings", sorted(counts["folder"]) == sorted(counts["zip"]) and "PY-CMD-01" in counts["zip"], counts)
    code, out = run("PY", tool, os.path.join(d, "in", "notebook"), "book.ipynb.py:5", "--where")
    expect("a notebook finding points to its cell", "PY-CMD-01" in counts["notebook"] and "cell 2, line 4" in out, (counts, out))
    p = subprocess.run([sys.executable, tool, "-", "--out", os.path.join(d, "in", "paste")], input="import os\nos.system(input())\n", capture_output=True, text=True)
    expect("pasted code is taken in", scanner.scan(os.path.join(d, "in", "paste"))["findings"], p.stderr)
    with zipfile.ZipFile(os.path.join(d, "bad.zip"), "w") as z:
        z.writestr("../../escaped.py", "x")
    with tarfile.open(os.path.join(d, "bad.tar"), "w") as t:
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        t.addfile(link)
        info = tarfile.TarInfo("ok.py")
        info.size = 1
        t.addfile(info, io.BytesIO(b"1"))
    code, out = run("PY", tool, os.path.join(d, "bad.zip"), "--out", os.path.join(d, "in", "b1"))
    code2, _ = run("PY", tool, os.path.join(d, "bad.tar"), "--out", os.path.join(d, "in", "b2"))
    expect("a hostile archive cannot write outside or plant a link", code == 2 and "outside" in out and code2 == 0
           and not os.path.lexists(os.path.join(d, "in", "b2", "link")), out)
    code, out = run("PY", tool, "https://user:secret@host.invalid/x.git", "--out", os.path.join(d, "in", "g"))
    expect("a password in a git address is refused and not shown", code == 2 and "secret" not in out, out)
    r = Repo(os.path.join(d, "plain"))
    code, blocked, text, out = r.check({"plant/tools.py": GOOD_CMD})
    code, text = run("PY", os.path.join(SCRIPTS, "fix_pr.py"), "package", "--repo", r.root, "--out", out)
    target = os.path.join(d, "no_repo")
    write(target, APP)
    q = subprocess.run(["patch", "-p1", "-s", "-i", os.path.join(out, "fix.patch")], cwd=target, capture_output=True, text=True)
    fixed = open(os.path.join(target, "plant/tools.py")).read() == GOOD_CMD
    expect("a fix for code without a repository comes as a patch and a decision form", code == 0 and fixed and
           os.path.exists(os.path.join(out, "decision.json")), text + q.stderr)


# ---------------------------------------------------------------- pull request and chain, local stand-in
class GitHub(BaseHTTPRequestHandler):
    calls, pulls, repo = [], {}, {"private": False}

    def reply(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.calls.append(("GET", self.path))
        path, _, query = self.path.partition("?")
        if path.endswith("/pulls"):
            self.reply([p for p in self.pulls.values() if "state=all" in query or p["state"] == "open"])
        else:
            self.reply(self.repo if path.count("/") == 3 else self.pulls[int(path.rsplit("/", 1)[1])])

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.calls.append(("POST", self.path))
        if self.path.endswith("/pulls"):
            n = len(self.pulls) + 1
            self.pulls[n] = {"number": n, "state": "open", "merged": False, "head": {"ref": data["head"]},
                             "body": data["body"], "html_url": f"https://example.invalid/pull/{n}"}
            self.reply(self.pulls[n])
        else:
            self.reply({})

    def log_message(self, *args):
        pass


def approval(d, r, ready, tls_out):
    server = HTTPServer(("127.0.0.1", 0), GitHub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {"GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}", "GH_TOKEN": "t", "NO_PROXY": "*"}
    origin = os.path.join(d, "origin.git")
    subprocess.run(["git", "init", "-q", "--bare", origin], check=True)
    r.git("remote", "add", "origin", origin)
    r.git("push", "-q", "origin", "main")

    def send(out, *more):
        return run("PY", os.path.join(SCRIPTS, "fix_pr.py"), "open", "--repo", r.root, "--out", out,
                   "--github", "o/r", "--reviewer", "person", *more, env=env)
    code, out = send(ready)
    expect("without --send nothing leaves the machine", code == 0 and not any(c[0] == "POST" for c in GitHub.calls), out)
    code, out = send(ready, "--send")
    expect("a public repository is refused", code == 1 and "PUBLIC" in out and not GitHub.pulls, out)
    GitHub.repo["private"] = True
    code, out = send(ready, "--send")
    expect("pull request opened and a reviewer asked", code == 0 and GitHub.pulls and
           ("POST", "/repos/o/r/pulls/1/requested_reviewers") in GitHub.calls, out)
    code, out = send(ready, "--send")
    expect("the same finding is not raised twice", "Already raised" in out and len(GitHub.pulls) == 1, out)
    kept = open(os.path.join(ready, "evidence.json")).read()
    GitHub.pulls[1]["state"] = "closed"
    code, out = send(ready, "--send")
    expect("a rejected finding is not raised again", "rejected" in out and len(GitHub.pulls) == 1, out)
    GitHub.pulls[1]["merged"] = True
    code, out = send(ready, "--send")
    expect("a fixed finding that came back is raised again", "is back" in out and len(GitHub.pulls) == 2, out)
    del GitHub.pulls[2]
    write(ready, {"evidence.json": kept})
    GitHub.pulls[1].update(state="open", merged=False)
    code, out = send(tls_out, "--send", "--max-open", "1")
    expect("stops when the review queue is full", code == 1 and len(GitHub.pulls) == 1, out)
    expect("nothing ever tried to approve or merge",
           not any("merge" in p or p.endswith("/reviews") for _, p in GitHub.calls), GitHub.calls)
    blocked = json.load(open(os.path.join(ready, "evidence.json")))
    start = subprocess.run(["git", "-C", r.root, "rev-parse", "main"], capture_output=True, text=True).stdout.strip()
    r.git("push", "-q", "origin", f"{blocked['head']}:main")
    code, out = send(ready, "--send")
    expect("a fix that is already merged is not opened again", code == 0 and "already in main" in out and len(GitHub.pulls) == 1, out)
    r.git("checkout", "-q", "-B", "moved", start)
    write(r.root, {"plant/tools.py": APP["plant/tools.py"] + "\n\nLIMIT = 5\n"})
    r.commit("someone else changed the same file")
    r.git("push", "-q", "-f", "origin", "moved:main")
    r.git("checkout", "-q", "main")
    code, out = send(ready, "--send")
    expect("a fix tested on outdated code is not opened", code == 1 and "changed since the tests ran" in out, out)
    r.git("push", "-q", "-f", "origin", f"{start}:main")
    write(os.path.join(d, "b"), {"evidence.json": json.dumps(dict(blocked, status="blocked"))})
    code, out = send(os.path.join(d, "b"), "--send")
    expect("a blocked fix cannot be opened", code == 1 and len(GitHub.pulls) == 1, out)

    box, ev = os.path.join(d, "handoffs"), os.path.join(ready, "evidence.json")

    def hand(needs, *more, evidence=ev, out=box):
        return run("PY", CHAIN, "handoff", "--evidence", evidence, "--needs", needs, "--reason",
                   "the next skill has to check this", "--out", out, *more, env=env)

    def route(folder=box, catalog=CATALOG):
        code, out = run("PY", CHAIN, "route", "--folder", folder, "--catalog", catalog, "--json", env=env)
        return {x["needs"]: x["decision"] for x in json.loads(out)} if code == 0 else out
    two = json.load(open(CATALOG))
    two["skills"].append({"name": "sql-skill", "path": "sql/SKILL.md", "capabilities": ["defect-testing:sql"]})
    write(d, {"catalog.json": json.dumps(two)})
    cat = os.path.join(d, "catalog.json")
    hand("defect-testing:sql")
    hand("defect-testing:rust", "--no-wait")
    hand("defect-testing:python", "--no-wait")
    code, out = run("PY", CHAIN, "route", "--folder", box, env=env)
    expect("chain finds the catalog by itself", code == 0 and "3 handoffs" in out, out)
    got = route(catalog=cat)
    expect("chain waits while the pull request is undecided", got.get("defect-testing:sql") == "waiting", got)
    expect("missing skill goes to a person", got.get("defect-testing:rust") == "needs_person", got)
    expect("loop back to the same skill and finding is stopped", got.get("defect-testing:python") == "stopped", got)
    GitHub.pulls[1].update(state="closed", merged=True, merged_by={"type": "User"})
    got = route(catalog=cat)
    expect("chain continues after a person merges", got.get("defect-testing:sql") == "run", got)
    GitHub.pulls[1]["merged_by"] = {"type": "Bot"}
    got = route(catalog=cat)
    expect("a merge by a bot does not count as approval", got.get("defect-testing:sql") == "stopped", got)
    GitHub.pulls[1].update(merged=False)
    got = route(catalog=cat)
    expect("rejection stops the chain", got.get("defect-testing:sql") == "stopped", got)
    code, out = run("PY", CHAIN, "route", "--folder", box, "--catalog", cat, env=env)
    expect("a rejection without a reason is pointed out", "ask for one" in out, out)
    long = json.load(open(ev))
    long["chain"] = {"id": "abc", "path": [{"skill": "s", "fingerprint": str(i)} for i in range(5)]}
    write(d, {"long/evidence.json": json.dumps(long)})
    hand("defect-testing:sql", "--no-wait", evidence=os.path.join(d, "long/evidence.json"), out=os.path.join(d, "l"))
    got = route(os.path.join(d, "l"), cat)
    expect("a chain that grows too long is stopped", got == {"defect-testing:sql": "stopped"}, got)
    server.shutdown()


def training(d):
    """Tested findings of every kind of file become training records, also in an old encoding, and a found password stays out."""
    source = '# -*- coding: cp1252 -*-\nimport os\n\n\ndef go():\n    password = "plant4711"\n    os.system("ls " + input() + password)     # Gr\u00f6\u00dfe\n'
    names = ["a.py", "b.pyw"]
    for n in names:
        os.makedirs(os.path.join(d, "code"), exist_ok=True)
        with open(os.path.join(d, "code", n), "wb") as fh:
            fh.write(source.encode("cp1252"))
    tested = [{"finding": f, "result": "confirmed"} for f in scanner.scan(os.path.join(d, "code"))["findings"]]
    tested.append({"finding": dict(tested[0]["finding"], file="settings.xml"), "result": "confirmed"})
    write(d, {"results.json": json.dumps({"results": tested})})
    out = os.path.join(d, "training.jsonl")
    code, text = run("PY", os.path.join(HERE, "..", "variants", "ml", "export_training.py"), "--results", os.path.join(d, "results.json"), "--code", os.path.join(d, "code"), "--out", out)
    rows = [json.loads(x) for x in open(out, encoding="utf-8")] if code == 0 else []
    expect("training data holds every kind of file that the scanner reads, also in an old encoding", {r["id"].split(":")[0] for r in rows} == set(names) and any("Gr\u00f6\u00dfe" in r["code"] for r in rows), text)
    expect("a found password does not get into the training data", any("secret removed" in r["code"] for r in rows) and not any("plant4711" in r["code"] for r in rows), rows[:2])
    expect("tested findings outside of code are counted and left out", "1 tested findings are not in code" in text, text)


if __name__ == "__main__":
    detection()
    language_and_connections()
    with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2, tempfile.TemporaryDirectory() as t3:
        proofs(t1)
        anywhere(os.path.join(t1, "anywhere"))
        exposure_guard(os.path.join(t1, "guard"))
        legacy_and_interfaces(t3)
        approval(t2, *gate(t2))
        training(os.path.join(t1, "training"))
    print(f"{sum(checks)} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
