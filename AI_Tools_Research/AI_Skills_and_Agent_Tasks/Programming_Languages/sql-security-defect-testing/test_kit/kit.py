#!/usr/bin/env python3
"""Test kit of the SQL skill: what works on this computer, and with your databases.

  python3 kit.py                                    every step that this computer can do
  python3 kit.py --list                             the steps
  python3 kit.py engine --order work/order.json     one real server of yours, after a person approved the order
  python3 kit.py facts --facts facts.txt --engine "SQL Server 2016"
  python3 kit.py github --answer github=pass --by "Dana Lee"

Nothing leaves this computer, except the step "engine", which goes only to the server in the approved order.
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts")]
from kit_runner import Manual, Skip, main, model_score, step     # noqa: E402

import engines      # noqa: E402
import extract      # noqa: E402
import scan         # noqa: E402

SAMPLES = os.path.join(SKILL, "evals", "samples")


def run(*cmd, seconds=900):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, timeout=seconds, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


@step("reading", "the scanner finds the labeled defects here, too")
def reading(a):
    bad = []
    for name in sorted(n for n in os.listdir(SAMPLES) if os.path.isfile(os.path.join(SAMPLES, n)) and not n.endswith(".md")):
        path, want = os.path.join(SAMPLES, name), set()
        with open(path, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                m = re.search(r"EXPECT-AT (\d+) (.*)", line)
                if m or "EXPECT" in line:
                    want |= {(int(m[1]) if m else n, r) for r in re.findall(r"SQL-[A-Z]{3}-\d\d", m[2] if m else line.split("EXPECT")[1])}
        got = {(f["line"], f["rule"]) for f in scan.scan(path)["findings"]}
        bad += [f"{name}:{n} {r}" for n, r in sorted(want ^ got)]
    return not bad, "; ".join(bad[:10])


@step("copies", "which databases run here as private copies")
def copies(a):
    said = []
    for d in ("sqlite", "postgres", "mysql", "firebird", "embedded"):
        try:
            with engines.copy_for(d) as c:
                rows = c.session().run("SELECT 1" + (" FROM RDB$DATABASE" if d == "firebird" else ""))
                said.append((str(rows[0][0]) == "1", f"{c.label} {c.version()}"))
        except engines.Missing as exc:
            said.append((None, f"not here: {exc}"))
        except (engines.DatabaseError, engines.Late) as exc:
            said.append((False, f"{d}: {exc}"))
    return not any(ok is False for ok, _ in said), "; ".join(x for _, x in said)


@step("surface", "every function, word, type and setting of the databases here is classified")
def surface(a):
    code, out = run("PY", os.path.join(SKILL, "scripts", "surface.py"), "--self-check")
    return code == 0, out


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"))
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith(("FAIL", "NOT TESTED")) or "checks passed" in x) or out[-900:]


@step("project", "the findings in a real project of yours are right")
def project(a):
    if not a.project:
        raise Skip('give --project FOLDER, and --engine "NAME VERSION"')
    r = scan.scan(a.project, engine=a.engine)
    by = {}
    for f in r["findings"]:
        by.setdefault(f["rule"], []).append(f"{f['file']}:{f['line']}")
    shown = "; ".join(f"{k} {len(v)}x, such as {v[0]}" for k, v in sorted(by.items(), key=lambda x: -len(x[1]))[:15])
    raise Manual(f"{len(r['findings'])} findings, databases {r['dialects']}, {len(r['not_scanned'])} files not fully read. {shown}. Read three of each kind, and look for the same mistakes elsewhere. Answer pass when they are right and nothing was missed; write down every other case, because it becomes a new sample")


@step("facts", "the query file works on your server, and its answer is understood")
def facts(a):
    if not a.facts:
        raise Skip("a person runs the file that facts.py query names. Then give --facts FILE and --engine")
    with tempfile.TemporaryDirectory() as d:
        code, out = run("PY", os.path.join(SKILL, "scripts", "facts.py"), "read", a.facts, *(["--engine", a.engine] if a.engine else []), "--out", os.path.join(d, "f.json"), "--by", a.by or "test kit", "--why", "Test kit of the SQL skill")
    return code == 0, out


@step("engine", "tests run on a real server of yours, and nothing stays there")
def engine(a):
    if not a.order:
        raise Skip("needs a test server, and an order that a person approved. Give --order FILE; see step 4 of SKILL.md")
    with tempfile.TemporaryDirectory() as d:
        code, out = run("PY", os.path.join(SKILL, "scripts", "server.py"), "run", "--order", a.order, "--out", d, "--by", a.by or "test kit", "--why", "Test kit of the SQL skill")
    if code == 2:
        return False, out
    raise Manual(out[-900:] + " Look into the approved tables with your own tool: nothing of the test may be left. Then compare the results with what you know of this server")


@step("dacpac", "procedures are taken out of your dacpac or project file")
def dacpac(a):
    if not a.package:
        raise Skip("give --package FILE.dacpac")
    with tempfile.TemporaryDirectory() as d:
        code, out = run("PY", os.path.join(SKILL, "scripts", "intake.py"), a.package, "--out", os.path.join(d, "w"))
        got = [os.path.join(b, n) for b, _, fs in os.walk(os.path.join(d, "w")) for n in fs if n.endswith(".xml.sql")]
        n = sum(len(scan.project.Unit("x", open(p, encoding="utf-8").read()).modules) for p in got)
    if code or not n:
        return False, out + " No procedure was found in it"
    raise Manual(f"{n} procedures, views and triggers were taken out. Compare the number with your project, and one text with the original")


@step("tools", "SQL is found in the files of your HMI, historian, report or ETL tool")
def tools(a):
    if not a.project:
        raise Skip("give --project FOLDER with an export of your tool")
    seen = {}
    for b, _, fs in os.walk(a.project):
        for n in fs:
            ext = os.path.splitext(n)[1].lower()
            if ext in extract.MARKUP or ext in extract.LANG:
                with open(os.path.join(b, n), encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                seen[ext] = seen.get(ext, 0) + len(extract.statements(text, extract.LANG[ext]) if ext in extract.LANG else extract.markup(text, ext))
    raise Manual(f"statements found by kind of file: {seen}. Compare with the statements that your tool shows. Answer pass when none is missing")


@step("github", "a real pull request opens in a private repository")
def github(a):
    raise Manual("In a private test repository, follow steps 6 to 8 of SKILL.md with fix_pr.py open --send. Check the text, the reviewer and that nothing merged by itself")


@step("safety", "a functional safety person agrees with the safety findings")
def safety(a):
    raise Manual("Show the SQL-SAF findings of a project of yours to your functional safety person. Answer pass when the person agrees with the list, and write down what is missing")


@step("model", "your chat or multimodal model finds the labeled defects")
def model(a):
    return model_score(a, os.path.join(SKILL, "variants", "ml", "samples.jsonl"))


if __name__ == "__main__":
    sys.exit(main("sql-security-defect-testing", __doc__, (("--project", "folder with your own code"), ("--engine", "your database and version"), ("--facts", "text that the query file gave"), ("--order", "approved order for a real server"), ("--package", "a dacpac"), ("--answers", "answers of a model, one JSON object per line"))))
