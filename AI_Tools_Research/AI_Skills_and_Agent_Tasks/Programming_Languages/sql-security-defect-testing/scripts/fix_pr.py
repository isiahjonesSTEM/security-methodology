#!/usr/bin/env python3
"""Check one fix and open one pull request for a person to review, edit, reject or approve.

One fix is either one finding or one shared cause that clears several findings together. Each finding is
still proven, retested and listed on its own.

  python3 fix_pr.py check --repo PATH --base REF --head REF --fingerprint ID[,ID...] --fix fix.json --out DIR
  python3 fix_pr.py package --repo PATH --out DIR
  python3 fix_pr.py open  --repo PATH --out DIR --github OWNER/NAME [--reviewer LOGIN] [--send]

check  tests the code before and after the fix, in separate clean copies, and writes evidence.json
       and pull-request.md. Every gate must pass or no pull request can be opened.
package  for code that is not on GitHub: writes the change as fix.patch and a decision.json for the person
       to fill in, beside pull-request.md. Use them in any review tool, ticket or email.
open   shows what would be sent. With --send it pushes the branch and opens the pull request, using
       the GH_TOKEN or GITHUB_TOKEN environment variable. It cannot approve or merge: there is no
       code here that does either.

Exit codes: 0 = done, 1 = a gate blocked the fix, 2 = error.
"""
import argparse
import contextlib
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import prove                # noqa: E402
import scan as scanner      # noqa: E402

NARRATIVE = {"why_it_matters": 90, "exact_fix": 90, "behavior_change": 90, "undo": 60}   # word limits
PROTECTED = re.compile(r"(^|/)(\.github/|\.gitlab-ci|CODEOWNERS$|security-dispositions\.json$)")
MAX_LINES = 120


def git(repo, *args, check=True):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"git {args[0]}: {p.stderr.strip()}")
    return p.stdout.strip()


@contextlib.contextmanager
def clean_copy(repo, sha):
    with tempfile.TemporaryDirectory(prefix="fixpr") as d:
        path = os.path.join(d, "tree")
        git(repo, "worktree", "add", "--detach", "--force", path, sha)
        try:
            yield path
        finally:
            git(repo, "worktree", "remove", "--force", path, check=False)


def regression(tree, command, junit):
    """Build and run the project's own tests. With a JUnit file, results are compared test by test."""
    with tempfile.TemporaryDirectory(prefix="home") as home:
        env = {k: v for k, v in os.environ.items() if not re.search(r"(?i)token|secret|passw|key|credential", k)}
        env.update(HOME=home, LC_ALL="C")
        try:
            p = subprocess.run(command, shell=isinstance(command, str), cwd=tree, env=env, capture_output=True,
                               text=True, timeout=3600)
            code, log = p.returncode, p.stdout + p.stderr
        except (subprocess.TimeoutExpired, OSError) as exc:
            code, log = 999, str(exc)
    tests, path = {}, os.path.join(tree, junit) if junit else None
    if path and os.path.exists(path):
        for t in ET.parse(path).iter("testcase"):
            bad = any(t.find(k) is not None for k in ("failure", "error"))
            state = "fail" if bad else "skip" if t.find("skipped") is not None else "pass"
            tests[f"{t.get('classname')}.{t.get('name')}"] = state
    return {"exit_code": code, "tests": tests, "log_sha256": hashlib.sha256(log.encode()).hexdigest(),
            "log_tail": log[-1500:]}


def check(a):
    fix = json.load(open(a.fix, encoding="utf-8"))
    repo = os.path.abspath(a.repo)
    base, head = git(repo, "rev-parse", a.base + "^{commit}"), git(repo, "rev-parse", a.head + "^{commit}")
    gates = []

    def gate(name, ok, detail):
        gates.append({"gate": name, "passed": bool(ok), "detail": detail})
        print(f"{'pass ' if ok else 'BLOCK'} {name}: {detail}")

    prefix = fix.get("scan_folder", "")     # optional: scan one folder of a large repository
    with clean_copy(repo, base) as before, clean_copy(repo, head) as after:
        facts = None        # facts of the server from facts.py
        if fix.get("facts_file"):
            with open(os.path.join(os.path.dirname(os.path.abspath(a.fix)), fix["facts_file"]), encoding="utf-8") as fh:
                facts = json.load(fh)
        b = scanner.scan(os.path.join(before, prefix), facts=facts, engine=a.engine)
        h = scanner.scan(os.path.join(after, prefix), facts=facts, engine=a.engine)
        ids = a.fingerprint.split(",")
        known = {f["fingerprint"]: f for f in b["findings"]}
        absent = [i for i in ids if i not in known]
        if absent:
            raise RuntimeError(f"not in the code at {a.base}: {', '.join(absent)}")
        mine = [dict(known[i], file=os.path.join(prefix, known[i]["file"]).replace(os.sep, "/")) for i in ids]
        old, new = ({x["fingerprint"] for x in s["findings"]} for s in (b, h))
        left = [i for i in ids if i in new]
        gate("Finding gone", not left, "the scanner no longer reports " + (f"any of the {len(ids)} findings" if len(ids) > 1 else "it")
             if not left else f"still reported: {', '.join(left)}")
        gate("Nothing new", new <= old and len(h["not_scanned"]) <= len(b["not_scanned"]),
             "no new findings" if new <= old else f"new findings: {', '.join(sorted(new - old))}")

        stat = [x.split("\t") for x in git(repo, "diff", "--numstat", "--no-renames", base, head).splitlines()]
        files, count = [x[2] for x in stat], sum(int(n) for x in stat for n in x[:2] if n.isdigit())
        allowed = {f["file"] for f in mine} | set(fix.get("other_files", {}))
        extra = sorted(set(files) - allowed)
        locked = [x for x in files if PROTECTED.search(x) and x not in {f["file"] for f in mine}]
        gate("Only this fix", files and not extra and not locked and count <= MAX_LINES,
             f"{count} lines in {', '.join(files)}" if not extra and not locked else
             f"files outside this fix: {', '.join(extra or locked)}")

        runs = []
        for f in mine:
            tag, full = f" [{f['fingerprint'][:6]}]" if len(mine) > 1 else "", f["file"]
            proof = fix.get("proofs", {}).get(f["fingerprint"]) or fix.get("proof")
            if not proof:
                runs.append((None, None))
                gate("Visible in source" + tag, f["rule"] in prove.INSPECTION,
                     "settled by reading the line, no test" if f["rule"] in prove.INSPECTION
                     else f"{f['rule']} needs a proof test")
                continue
            path = os.path.join(os.path.dirname(os.path.abspath(a.fix)), proof)
            r0 = prove.run_proof(path, f, before, a.engine)
            g = moved(f, after, a.engine)
            r1 = prove.run_proof(path, g, after, a.engine) if g else {"result": "inconclusive", "detail": {}, "errors": [f"{f['scope']} no longer exists in {full}"]}
            runs.append((r0, r1))
            gate("Defect proven before" + tag, r0["result"] == "confirmed",
                 "; ".join(r0["errors"]) or ("the attack took effect on the old code" if r0["result"] == "confirmed"
                                             else "the attack had no effect on the old code"))
            gate("Defect stopped after" + tag, r1["result"] == "not_reproduced",
                 "; ".join(r1["errors"]) or ("the same attack had no effect and normal use still works"
                 if r1["result"] == "not_reproduced" else "the attack still takes effect"))

        # what holds for a database: the fix has to run on the version in use, and there is a way back
        late = [x for x in h["findings"] if x["rule"] == "SQL-MIG-08" and x["fingerprint"] in new - old]
        gate("Runs on the version in use", a.engine and not late, (f"nothing in it is newer than {a.engine}" if a.engine else "which database and version runs in the plant? Give --engine") if not late else late[0]["note"])
        changes = []
        for y in [y for y in files if y.lower().endswith(scanner.extract.SQL_FILES) and os.path.exists(os.path.join(after, y))]:
            with open(os.path.join(after, y), encoding="utf-8", errors="replace") as fh:
                u = scanner.project.Unit(y, fh.read(), default=scanner.project.M.dialect_named(a.engine) if a.engine else None)
            new_rows = {int(m[1]) + i for m in re.finditer(r"(?m)^@@ -\S+ \+(\d+)(?:,(\d+))? @@", git(repo, "diff", "-U0", "--no-renames", base, head, "--", y)) for i in range(int(m[2] or 1))}
            changes += [s for s in u.statements if s.kind in ("ALTER", "DROP", "TRUNCATE", "UPDATE", "DELETE", "INSERT", "MERGE") and new_rows & set(range(s.line, s.end_line + 1))]
        back = fix.get("way_back") or {}
        gate("Way back", not changes or len(str(back.get("how", "")).split()) > 3 and str(back.get("tried_on", "")).strip(), "the change of the database can be taken back" if changes and back.get("tried_on") else "nothing in the database changes when this is merged" if not changes else "the change touches the database. way_back needs how, and on which copy it was tried (tried_on)")

        command = fix.get("regression_command")
        if command:
            t0, t1 = (regression(t, command, fix.get("junit_file")) for t in (before, after))
            lost = sorted(k for k, v in t0["tests"].items() if v == "pass" and t1["tests"].get(k) != "pass")
            if t0["tests"] and t1["tests"]:
                ok, detail = not lost, f"{len(t0['tests'])} tests before, {len(t1['tests'])} after, " \
                    f"{len(lost)} that passed before no longer pass" + (": " + ", ".join(lost[:5]) if lost else "")
            else:
                ok = t0["exit_code"] == 0 == t1["exit_code"]
                detail = f"exit code {t0['exit_code']} before, {t1['exit_code']} after"
        else:
            t0 = t1 = None
            ok = len(str(fix.get("no_regression_tests_reason", "")).split()) >= 3
            detail = "NOT RUN: " + fix["no_regression_tests_reason"] if ok else "no test command and no reason given"
        gate("Existing tests", ok, detail)

    if len(mine) > 1:
        NARRATIVE.setdefault("shared_cause", 40)
    words = {k: len(str(fix.get(k) or "").split()) for k in NARRATIVE}
    wrong = [k for k, n in words.items() if n < 4 or n > NARRATIVE[k]]
    gate("Explained briefly", not wrong, "every explanation is present" if not wrong else
         "missing or too long: " + ", ".join(wrong))
    past = []
    for path in a.earlier:
        with open(path, encoding="utf-8") as fh:
            past += [r for r in json.load(fh).get("attribution") or [] if r not in past]
    who = scanner.trail("fix checked", ", ".join(ids), a.github or os.path.basename(repo), past, "evidence.json")
    lack = scanner.attribution.missing(who[-1:]) if who else {}
    gate("Traceable", not lack, f"{scanner.attribution.person(who[-1])} checked it" if who and not lack else "the attribution folder is missing" if not who else "not answered: " + ", ".join(k.replace(" of another step", "") for k in lack) + ". Add --by and --why, and for an AI --agent, --model and --session")
    diff = git(repo, "diff", "--no-renames", base, head)
    if any(f["rule"] in scanner.SECRETS for f in mine):
        diff = "\n".join("-<line with the secret, hidden here>" if x.startswith("-") and not x.startswith("---")
                         else x for x in diff.splitlines())
    evidence = {"tool": scanner.TOOL, "version": scanner.VERSION,
                "status": "ready_for_human_review" if all(g["passed"] for g in gates) else "blocked",
                "human_decision": None, "base": base, "head": head, "finding": mine[0], "findings": mine, "fix": fix,
                "chain": fix.get("chain"), "gates": gates,
                "tests": [{"fingerprint": f["fingerprint"], "before": r[0], "after": r[1]} for f, r in zip(mine, runs)],
                "regression": {"before": t0, "after": t1}, "diff": diff, "attribution": who}
    scanner.exposure.keep_private(a.out) if scanner.exposure else os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "evidence.json"), "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=2)
    with open(os.path.join(a.out, "pull-request.md"), "w", encoding="utf-8") as fh:
        fh.write(body(evidence))
    print(f"{evidence['status']}: {os.path.join(a.out, 'pull-request.md')}")
    return 0 if evidence["status"] != "blocked" else 1


def scope_span(rel, source, scope):
    if scope == "<file>":
        return (1, 10 ** 9)
    f = next((m for m in scanner.project.Unit(rel, source).modules if m.name == scope), None)
    return (f.line, f.end_line) if f else None


def moved(f, tree, engine):
    """The same finding in the changed copy: its line, when the procedure or the statement moved."""
    path = os.path.join(tree, f["file"])
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as fh:
        source = fh.read()
    span = scope_span(f["file"], source, f["scope"])
    if not span:
        return None
    if f["scope"] != "<file>":
        return dict(f, line=span[0] + min(1, span[1] - span[0]))
    old = " ".join(f["code"].split()[:3]).lower()
    near = sorted((abs(n - f["line"]), n) for n, x in enumerate(source.split("\n"), 1) if " ".join(x.split()[:3]).lower() == old)
    return dict(f, line=near[0][1] if near else f["line"])


def title(e):
    f, n = e["finding"], len(e["findings"])
    if n > 1:
        return f"[Shared cause] {e['fix'].get('shared_cause') or f['title']} ({n} findings)"
    return f"[{f['cwe']}] {f['title']}: {f['file']}:{f['line']}"


def body(e):
    f, x, c = e["finding"], e["fix"], e.get("chain") or {}
    out = ["" if e["status"] != "blocked" else "> **BLOCKED. This fix failed a gate and must not be opened.**\n",
           "**Your decision is needed.** Nothing merges until a person approves it.", "",
           "| | |", "|---|---|"]
    if len(e["findings"]) == 1:
        out += [f"| **What** | {f['cwe']} {f['title']} |",
                f"| **Where** | `{f['file']}` line {f['line']}, in `{f['scope']}` |"]
    else:
        out += [f"| **What** | One shared cause behind {len(e['findings'])} findings |",
                f"| **Shared cause** | {prove.cell(x.get('shared_cause'))} |"]
        out += [f"| **Finding {i}** | {g['cwe']} {g['title']}. `{g['file']}` line {g['line']}, in `{g['scope']}`. "
                f"ID `{g['fingerprint']}` |" for i, g in enumerate(e["findings"], 1)]
    if x.get("fix_order"):
        out.append(f"| **Fix order** | {prove.cell(x['fix_order'])} |")
    out += [
           f"| **Why it matters** | {prove.cell(x.get('why_it_matters'))} |",
           f"| **Exact fix** | {prove.cell(x.get('exact_fix'))} |",
           f"| **What will behave differently** | {prove.cell(x.get('behavior_change'))} |",
           f"| **How to undo** | {prove.cell(x.get('undo'))} |",
           *([f"| **Way back for the database** | {prove.cell(x['way_back'].get('how'))} Tried on: {prove.cell(x['way_back'].get('tried_on'))} |"] if x.get("way_back") else []),
           *([f"| **On the old version** | {prove.cell(x['old_version'])} |"] if x.get("old_version") else []), "", "## Change", "",
           "````diff", e["diff"], "````", "", "## Checks", "", "| Check | Result | Detail |", "|---|---|---|"]
    out += [f"| {g['gate']} | {'Pass' if g['passed'] else '**Blocked**'} | {prove.cell(g['detail'])} |" for g in e["gates"]]
    seen = sorted({r["detail"]["checker_report"] for t in e["tests"] for r in [t["before"] or {}] if (r.get("detail") or {}).get("checker_report")})
    if seen:
        out += ["", "What the database did before the fix:", ""] + [f"- `{h}`" for h in seen]
    for path, why in x.get("other_files", {}).items():
        out += ["", f"Also changed: `{path}`. {why}"]
    if x.get("reviewer_questions"):
        out += ["", "## Questions only you can answer", ""] + [f"- {q}" for q in x["reviewer_questions"]]
    if x.get("next_skills"):
        out += ["", "## Deeper testing to run next", ""] + [f"- `{k}`: {v}" for k, v in x["next_skills"].items()]
    if c:
        out += ["", "## Chain", "", f"Chain `{c['id']}`, link {len(c['path']) + 1}.", ""]
        out += [f"{i}. {p['skill']}: `{p['fingerprint']}` {p.get('pull_request') or ''}" for i, p in enumerate(c["path"], 1)]
    out += ["", "## Your options", "", "- **Approve** and merge if the fix and its effects are right.",
            "- **Edit** the branch, then run the check again, because the results above cover only commit "
            f"`{e['head'][:12]}`.", "- **Reject** by closing, with the reason in a comment, so it is not raised again.",
            "- **After the fix is tested,** a person closes the item. To let the AI do that for this one, add this line to a "
            "comment before you merge, with only the choices you allow: `AI final review: close, retest, reopen`", "",
            "These tests were run by the same automation that proposed the fix. They are evidence for your "
            "review, not independent testing.", "",
            "Finding ID: " + ", ".join(f"`{g['fingerprint']}`" for g in e["findings"])]
    if x.get("assisted_by"):
        out += ["", f"Assisted by {x['assisted_by']}"]
    return "\n".join(out).lstrip("\n") + "\n" + scanner.trail_text(e.get("attribution") or [])


def api(method, path, token, data=None):
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    req = urllib.request.Request(base + path, method=method, data=json.dumps(data).encode() if data else None,
                                 headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"null")


def package(a):
    e = json.load(open(os.path.join(a.out, "evidence.json"), encoding="utf-8"))
    if e["status"] != "ready_for_human_review":
        print("Blocked: a gate failed, so there is nothing to review.", file=sys.stderr)
        return 1
    repo = os.path.abspath(a.repo)
    p = subprocess.run(["git", "-C", repo, "diff", "--no-renames", "--binary", e["base"], e["head"]], capture_output=True)
    if p.returncode:
        raise RuntimeError(p.stderr.decode())
    with open(os.path.join(a.out, "fix.patch"), "wb") as fh:
        fh.write(p.stdout)
    decision = {"findings": [{"fingerprint": f["fingerprint"], "file": f["file"], "line": f["line"], "decision": "approve, edit or reject", "reason": "", "ai_final_review": "no"}
                             for f in e["findings"]], "decided_by": "", "decided_on": "", "patch_sha256": hashlib.sha256(p.stdout).hexdigest()}
    with open(os.path.join(a.out, "decision.json"), "w", encoding="utf-8") as fh:
        json.dump(decision, fh, indent=2)
    print(f"Ready for a person: {a.out}/pull-request.md, fix.patch and decision.json")
    print("After approval, test the patch on the original with: git apply --check fix.patch, or patch -p1 --dry-run < fix.patch")
    return 0


def open_pr(a):
    e = json.load(open(os.path.join(a.out, "evidence.json"), encoding="utf-8"))
    if e["status"] != "ready_for_human_review":
        print("Blocked: a gate failed, so no pull request can be opened.", file=sys.stderr)
        return 1
    ids = sorted(f["fingerprint"] for f in e["findings"])
    e["attribution"] = scanner.trail("pull request opened" if a.send else "pull request prepared", ", ".join(ids), a.github, e.get("attribution"), "evidence.json")
    label = "shared-cause" if len(ids) > 1 else e["finding"]["rule"].lower()
    branch = f"security-fix/{label}-{ids[0]}-{e['head'][:7]}"
    print(f"{a.github}: {branch} into {a.into}\nTitle: {title(e)}\nReviewer: {a.reviewer or 'none requested'}")
    safe, reasons = scanner.exposure.target(a.github) if scanner.exposure else \
        (False, ["the exposure-guard folder is missing, so the repository could not be checked"])
    for r in reasons:
        print(f"EXPOSURE: {r}")
    if a.send and not safe and not a.allow_public:
        print("Not sent. A pull request describes a weakness and how to use it. Send it to a private repository. "
              "If a person accepts that everyone can read this, they can add --allow-public.")
        return 1
    if not a.send:
        print("Nothing sent. Add --send to push the branch and open the pull request.")
        return 0
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("set GH_TOKEN or GITHUB_TOKEN")
    repo = os.path.abspath(a.repo)
    git(repo, "fetch", "--quiet", a.remote, a.into)
    tip = git(repo, "rev-parse", "FETCH_HEAD")
    if subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", e["head"], tip], capture_output=True).returncode == 0:
        print(f"This fix is already in {a.into}. Nothing to open.")
        return 0
    touched = git(repo, "diff", "--name-only", e["base"], e["head"]).splitlines()
    moved = git(repo, "diff", "--name-only", e["base"], tip, "--", *touched)
    if moved:
        print(f"Not sent. {a.into} changed since the tests ran: {', '.join(moved.splitlines())}. Update the branch and run check again.")
        return 1
    ours, page = [], 1      # every earlier fix, decided or not, whoever opened it
    while True:
        batch = api("GET", f"/repos/{a.github}/pulls?state=all&per_page=100&page={page}", token)
        ours += [p for p in batch if p["head"]["ref"].startswith("security-fix/")]
        if len(batch) < 100:
            break
        page += 1
    for p in ours:
        same = [i for i in ids if i in (p["body"] or "")]
        if same and p["state"] == "open":
            print(f"Already raised and waiting for a person: {p['html_url']}. Not opening it again.")
            return 0
        if same and not (p.get("merged_at") or p.get("merged")):
            print(f"A person rejected this in {p['html_url']}. Not opening it again.")
            return 0
        if same:
            print(f"Note: {', '.join(same)} was fixed in {p['html_url']} and is back.")
    mine = [p for p in ours if p["state"] == "open"]
    if len(mine) >= a.max_open:
        print(f"{len(mine)} security fixes already wait for a person (limit {a.max_open}). Try again after review.")
        return 1
    git(repo, "push", a.remote, f"{e['head']}:refs/heads/{branch}")
    pr = api("POST", f"/repos/{a.github}/pulls", token,
             {"title": title(e), "head": branch, "base": a.into, "body": body(e)})
    if a.reviewer:
        try:
            api("POST", f"/repos/{a.github}/pulls/{pr['number']}/requested_reviewers", token, {"reviewers": [a.reviewer]})
        except urllib.error.HTTPError as exc:
            print("Pull request opened. GitHub refused the reviewer request" + (
                ": the reviewer opened it, or has no access to the repository." if exc.code == 422 else f": {exc}"))
    e["pull_request"] = {"repository": a.github, "number": pr["number"], "url": pr["html_url"]}
    with open(os.path.join(a.out, "evidence.json"), "w", encoding="utf-8") as fh:
        json.dump(e, fh, indent=2)
    print(f"Waiting for a person: {pr['html_url']}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("check", "package", "open"))
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--base")
    ap.add_argument("--head")
    ap.add_argument("--fingerprint")
    ap.add_argument("--fix")
    ap.add_argument("--engine", help='database and version in use, such as "SQL Server 2012"')
    ap.add_argument("--github", help="OWNER/NAME")
    ap.add_argument("--into", default="main", help="branch the pull request targets")
    ap.add_argument("--remote", default="origin")
    ap.add_argument("--reviewer")
    ap.add_argument("--max-open", type=int, default=5, help="stop when this many fixes already wait for review")
    ap.add_argument("--allow-public", action="store_true", help="a person accepts that everyone can read the finding")
    ap.add_argument("--send", action="store_true")
    ap.add_argument("--earlier", nargs="+", default=[], help="results.json and connections.json, so that their trail stays with the fix")
    a = scanner.parse(ap)
    need = ("base", "head", "fingerprint", "fix") if a.action == "check" else ("github",) if a.action == "open" else ()
    for k in need:
        if not getattr(a, k):
            ap.error(f"{a.action} needs --{k}")
    try:
        return {"check": check, "package": package, "open": open_pr}[a.action](a)
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
