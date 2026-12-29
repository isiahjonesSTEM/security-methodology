#!/usr/bin/env python3
"""Make only the fixes a person approved, and keep the POA&M up to date.

  remediate.py --db poam.db questions --out DIR          what a person has to choose, as a page and a form to fill in
  remediate.py --db poam.db plan DIR/remediation-plan.json        record the form a person filled in
  remediate.py --db poam.db apply --repo PATH --evidence FILE [FILE ...] --out DIR --by NAME [--base REF] [--retest COMMAND]
  remediate.py --db poam.db open  --repo PATH --out DIR --github OWNER/NAME [--into main] [--reviewer LOGIN] [--send]
  remediate.py --db poam.db status                       what is done, what waits, and who it waits for

apply  makes the fixes on a new branch in a separate copy, one commit per approved fix, in fix order. Fixes that go
       to production get their own branch. It never changes your current branch or any running system.
       --retest runs after each fix. {repo} {base} {head} {out} {ids} {evidence} {dir} are filled in. Exit code 0 means
       passed. A fix that fails is taken off the branch and its items open again.
open   shows the pull request. --send pushes the branch and opens it, with GH_TOKEN or GITHUB_TOKEN. A person merges it.

The record of who approved, planned, fixed and applied what is the tracker of the poam-and-traceability skill.
Standard library and git only. Exit codes: 0 = done, 1 = something was refused or failed, 2 = error.
"""
import argparse
import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "poam-and-traceability", "scripts"), os.path.join(HERE, "..", "..", "exposure-guard")]
try:
    import exposure     # noqa: E402
    from tracker import Refused, Tracker, attribution, label, line, missing, production, sha     # noqa: E402
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the poam-and-traceability and exposure-guard folders beside it. Get the whole catalog.")

LOOK = (("login, access or permission", {"CWE-250", "CWE-284", "CWE-287", "CWE-306", "CWE-732", "CWE-862", "CWE-863"}, r"auth|login|permission|session|token"),
        ("a password or key: it also has to be changed where it is used, which no code change can do", {"CWE-798", "CWE-538", "CWE-540"}, r"$^"),
        ("safety, control or alarm logic", set(), r"safety|interlock|e_?stop|trip|alarm|setpoint|sis\b|plc"),
        ("the structure or upgrade of a database", set(), r"migrat|schema|alembic"),
        ("a dependency or language version, which can change other behavior", {"CWE-477", "CWE-1104", "CWE-1395"}, r"requirements|pyproject|dockerfile|package\.json|pom\.xml"))

SAFETY = "a safety function: a functional safety person decides, and the safety tests have to be repeated"


def git(repo, *args, check=True, raw=False):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    if check and p.returncode:
        raise RuntimeError(f"git {args[0]}: {p.stderr.decode(errors='replace').strip()}")
    return p.stdout if raw else p.stdout.decode(errors="replace").strip()


def write(folder, name, text):
    exposure.keep_private(folder)
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text if isinstance(text, str) else json.dumps(text, indent=2))
    return path


# ---------- ask a person
def proposed(t, it):
    row = t.db.execute("SELECT evidence, evidence_sha256 FROM history WHERE item=? AND action='fix proposed' ORDER BY n DESC LIMIT 1", (it["id"],)).fetchone()
    return tuple(row) if row else (None, None)


def look_closely(it):
    where = f"{it['file']} {it['scope']} {it['title']}".lower()
    out = [text for text, cwes, words in LOOK if it["weakness"] in cwes or re.search(words, where)]
    if re.match(r"[A-Z]+-SAF-", it["rule"] or ""):       # found by a safety check of a language skill
        out = [SAFETY] + [x for x in out if x != LOOK[2][0]]
    return out


def groups(t, rows):
    """Items that one proposed change fixes together need one answer."""
    out = {}
    for it in rows:
        out.setdefault(proposed(t, it)[1] or f"none-{it['id']}", []).append(it)
    return list(out.values())


def questions(t, a):
    rows = [r for r in t.items("status IN ('open','awaiting_decision','approved','fixed','final_review')") if not r["fix_by"]]
    if not rows:
        print("No questions. Every open item has a plan.")
        return 0
    form = {"decided_by": "", "decided_on": "", "fixes": []}
    page = ["# Who makes each fix, and where?", "", f"{len(rows)} open items need your choice. Fill in `remediation-plan.json`, or tell your AI the answers.", "",
            "1. **Who makes the fix?** `ai` or `person`. Leave it empty to decide later. Nothing happens to an item without an answer.",
            "2. **Where is the problem now?** `development`, `test`, `staging`, `production` or `unknown`. Add a detail if it helps: `production: Line 2`.",
            "3. **Where should the fix go?** Name every environment.",
            "4. **May the AI apply it in production?** `no`, unless you write `yes` with a reason that says when, and how to undo it.", "",
            "**Does merging into your main branch update a running system by itself?** If so, treat the merge as applying the fix there.", ""]
    for n, group in enumerate(groups(t, rows), 1):
        top, state = group[0], {r["status"] for r in group}
        page += [f"## {n}. " + ", ".join(label(r["id"]) for r in group), ""]
        page += [f"- **{label(r['id'])}** {r['severity']}: {r['title']}. `{r['file']}:{r['line']}`. {r['status'].replace('_', ' ')}" for r in group]
        page += ["", f"**Fix:** {top['exact_fix'] or 'none proposed yet'}", ""]
        if len(group) > 1:
            page += ["One change fixes all of these, so give them the same answer.", ""]
        known = ", ".join(filter(None, {r["found_in"] for r in group}))
        if production(known):
            page += [f"> **IN PRODUCTION NOW:** {', '.join(production(known))}", ""]
        for text in sorted({x for r in group for x in look_closely(r)}):
            page += [f"- Look closely before you choose `ai`: this touches {text}."]
        if state - {"approved", "fixed", "final_review"}:
            page += ["- Not approved yet. You can choose `person` now. For `ai`, approve a proposed fix first."]
        page.append("")
        form["fixes"].append({"items": [label(r["id"]) for r in group], "what": top["title"], "fix_by": "", "found_in": known, "fix_in": "",
                              "ai_in_production": "no", "reason": ""})
    print(write(a.out, "remediation-questions.md", "\n".join(page)))
    print(write(a.out, "remediation-plan.json", form))
    print(f"ASK A PERSON: {len(form['fixes'])} choices for {len(rows)} items")
    return 0


def plan(t, a):
    with open(a.form, encoding="utf-8") as fh:
        d = json.load(fh)
    if not d.get("decided_by", "").strip() or not d.get("decided_on", "").strip():
        raise Refused("the form has no name or date; a person has to fill it in")
    todo, blank = [], []
    for f in d["fixes"]:
        if not f["fix_by"].strip():
            blank += f["items"]
            continue
        if f.get("ai_in_production", "no").strip().lower() not in ("", "no", "yes"):
            raise Refused(f"{', '.join(f['items'])}: ai_in_production must be yes or no")
        for i in f["items"]:
            todo.append((i, f["fix_by"].strip().lower(), f["found_in"], f["fix_in"], f.get("reason"), d["decided_by"],
                         f.get("ai_in_production", "no").strip().lower() == "yes", "plan form", a.form))
    for x in todo:
        t.plan(*x, dry=True)        # a mistake in one line stops the form before anything is recorded
    for x in todo:
        it = t.plan(*x)
        print(f"{label(it['id'])}  {'AI' if it['fix_by'] == 'ai' else 'person':<7} found in {it['found_in']}; goes to {it['fix_in']}" + ("  PRODUCTION" if production(it["found_in"]) or production(it["fix_in"]) else ""))
    if blank:
        print(f"NO CHOICE for {', '.join(blank)}; nothing happens to them")
    return 0


# ---------- make the approved fixes
def lines(diff):
    """The change itself, without the parts git writes differently each time."""
    return [x.rstrip("\r") for x in diff.strip("\n").rstrip().split("\n") if not x.startswith("index ")]      # an empty last line of context is not part of the change


def same_change(shown, patch):
    """Is the patch what the person was shown? A hidden secret counts as shown, because its place was."""
    a, b = lines(shown), lines(patch)
    return len(a) == len(b) and all(x == y or x == "-<line with the secret, hidden here>" and y.startswith("-") for x, y in zip(a, b))


def ready(t, path, repo):
    """The items, evidence and patch of one approved fix, or a reason not to touch it."""
    with open(path, encoding="utf-8") as fh:
        e = json.load(fh)
    if e.get("status") != "ready_for_human_review":
        raise Refused("its checks did not pass when it was proposed")
    rows = [t.item(f["fingerprint"]) for f in e["findings"]]
    for r in rows:
        name = label(r["id"])
        if r["status"] != "approved":
            raise Refused(f"{name} is {r['status'].replace('_', ' ')}, not approved" + (". The same change fixes it, so ask for a smaller fix or a decision on it" if len(rows) > 1 else ""))
        if r["fix_by"] != "ai":
            raise Refused(f"{name} " + ("stays a manual fix" if r["fix_by"] else "has no plan; ask a person who makes the fix and where it goes"))
        if proposed(t, r)[1] != sha(path):
            raise Refused(f"{name}: this is not the evidence the person approved")
        last = t.db.execute("SELECT action, kind FROM history WHERE item=? AND action LIKE 'approved%' ORDER BY n DESC LIMIT 1", (r["id"],)).fetchone()
        if not last or last["kind"] != "person":
            raise Refused(f"{name} has no approval by a person on record")
        if last["action"] != "approved":
            raise Refused(f"{name} was approved with edits. Propose the edited version again, so the person approves exactly what is applied")
    if len({(r["fix_in"], r["production_ok"]) for r in rows}) > 1:
        raise Refused("its items have different plans, but one change fixes them all; ask for one plan")
    beside = os.path.join(os.path.dirname(os.path.abspath(path)), "fix.patch")
    if os.path.exists(beside):
        with open(beside, "rb") as fh:
            patch = fh.read()
    else:
        try:
            patch = git(repo, "diff", "--no-renames", "--binary", e["base"], e["head"], raw=True)
        except RuntimeError:
            raise Refused("no fix.patch beside the evidence, and the repository does not hold the proposed commit") from None
    if not patch.strip() or not same_change(e["diff"], patch.decode(errors="replace")):
        raise Refused("the patch differs from the change the person was shown")
    return rows, e, patch


@contextlib.contextmanager
def separate_copy(repo, ref):
    folder = tempfile.mkdtemp(prefix="remediate")
    tree = os.path.join(folder, "tree")
    git(repo, "worktree", "add", "--detach", "--force", tree, ref)
    try:
        yield tree
    finally:
        git(repo, "worktree", "remove", "--force", tree, check=False)
        shutil.rmtree(folder, ignore_errors=True)


def apply(t, a):
    repo, base = os.path.abspath(a.repo), git(a.repo, "rev-parse", a.base + "^{commit}")
    work, skipped, results = {}, [], []
    for path in a.evidence:
        try:
            rows, e, patch = ready(t, path, repo)
            work.setdefault(bool(production(rows[0]["fix_in"])), []).append((min(r["fix_order"] or 9999 for r in rows), path, rows, e, patch))
        except Refused as exc:
            skipped.append((path, str(exc)))
            print(f"NOT APPLIED {path}: {exc}")
    for live, fixes in sorted(work.items()):
        done = []
        with separate_copy(repo, base) as tree:
            for _, path, rows, e, patch in sorted(fixes, key=lambda x: x[0]):
                names, before = [label(r["id"]) for r in rows], git(tree, "rev-parse", "HEAD")
                p = subprocess.run(["git", "-C", tree, "apply", "--index", "-"], input=patch, capture_output=True)
                if p.returncode:
                    why = "the code changed since the approval, so the approved change no longer fits. Propose it again"
                    skipped.append((path, why))
                    print(f"NOT APPLIED {', '.join(names)}: {why}")
                    continue
                approver = ", ".join(sorted({r["approver"] for r in rows}))
                who = [] if git(repo, "config", "user.email", check=False) else ["-c", f"user.name={a.by}", "-c", "user.email=remediation@localhost"]
                git(tree, *who, "commit", "-q", "--no-verify", "-m", f"Fix {', '.join(names)}: {e['fix'].get('shared_cause') or rows[0]['title']}\n\nApproved by {approver}.\nFinding ID: "
                    + ", ".join(r["fingerprint"] for r in rows))
                head = git(tree, "rev-parse", "HEAD")
                note = {"items": names, "approved_by": approver, "found_in": rows[0]["found_in"], "fix_in": rows[0]["fix_in"], "ai_in_production_allowed_by": rows[0]["production_ok"],
                        "proposal": {"file": os.path.basename(path), "sha256": sha(path)}, "base": before, "commit": head, "exact_fix": e["fix"].get("exact_fix"),
                        "undo": e["fix"].get("undo"), "behavior_change": e["fix"].get("behavior_change"), "title": e["fix"].get("shared_cause") or rows[0]["title"], "retest": None}
                if a.retest:
                    out = os.path.join(os.path.abspath(a.out), f"retest-{names[0]}")
                    exposure.keep_private(a.out)
                    fill = {"repo": repo, "base": before, "head": head, "out": out, "ids": ",".join(r["fingerprint"] for r in rows), "evidence": os.path.abspath(path), "dir": os.path.dirname(os.path.abspath(path))}
                    command = [re.sub(r"\{(\w+)\}", lambda m: fill.get(m[1], m[0]), x) for x in shlex.split(a.retest)]
                    try:
                        q = subprocess.run(command, cwd=tree, capture_output=True, text=True, timeout=a.timeout, env={**os.environ, **attribution.environment()})
                        code, log = q.returncode, q.stdout + q.stderr
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        code, log = None, str(exc)
                    note["retest"] = {"command": a.retest, "exit_code": code, "passed": code == 0, "log_tail": log[-3000:]}
                file = write(a.out, f"applied-{names[0]}.json", note)
                for r in rows:
                    t.fixed(r["id"], file, a.by, "agent")
                    if note["retest"]:
                        t.verify(r["id"], "pass" if note["retest"]["passed"] else "fail", f"retested on the fix branch, exit code {code}", file, a.by, "agent")
                if note["retest"] and not note["retest"]["passed"]:
                    git(tree, "reset", "-q", "--hard", before)
                    skipped.append((path, "the retest failed; the fix was taken off the branch and the items are open again"))
                    print(f"FAILED {', '.join(names)}: retest exit code {code}. Taken off the branch; open again. See {file}")
                    continue
                done.append(note)
                print(f"FIXED {', '.join(names)} in commit {head[:10]}" + (", retest passed" if note["retest"] else ", NOT TESTED YET"))
            if done:
                branch = f"approved-fixes/{'production' if live else 'non-production'}-{done[-1]['commit'][:8]}"
                git(repo, "branch", branch, done[-1]["commit"])
                results.append({"branch": branch, "production": live, "base": base, "head": done[-1]["commit"], "fixes": done})
                print(f"BRANCH {branch}: {len(done)} fixes" + (". FOR PRODUCTION: needs a person's merge and a planned window" if live else ""))
    for b in results:
        b["attribution"] = attribution.poam(t, {t.item(i)["id"] for f in b["fixes"] for i in f["items"]})
    write(a.out, "remediation.json", {"tool": "approved-fix-remediation", "version": "1.0.0", "by": a.by, "branches": results, "attribution": attribution.stamp("approved fixes applied", ", ".join(b["branch"] for b in results) or "none", os.path.basename(os.path.abspath(a.repo))),
                                      "not_applied": [{"evidence": os.path.basename(p), "why": w} for p, w in skipped]})
    for b in results:
        write(a.out, b["branch"].replace("/", "-") + ".md", body(b))
        with open(os.path.join(a.out, b["branch"].replace("/", "-") + ".patch"), "wb") as fh:
            fh.write(git(repo, "diff", "--no-renames", "--binary", b["base"], b["head"], raw=True))
    if not results and not skipped:
        print("Nothing to apply.")
    return 1 if skipped else 0


# ---------- the pull request
def title(b):
    n = sum(len(f["items"]) for f in b["fixes"])
    return ("[PRODUCTION] " if b["production"] else "") + f"Approved fixes for {n} item{'s' if n > 1 else ''}"


def body(b):
    cell = lambda x: str(x or "not given").replace("|", "\\|").replace("\n", " ")
    live = sorted({x for f in b["fixes"] for x in production(f["fix_in"])})
    out = []
    if b["production"]:
        out += [f"> **PRODUCTION.** These fixes go to {', '.join(live)}. Before merging, confirm the time window, a backup, who watches it, and how to undo each fix. "
                "If merging updates production by itself, the merge is the change.", ""]
    out += ["**A person already approved each fix below. Merging is your decision.** Nothing else was changed.", "",
            "| Items | Fix | Approved by | Problem is in | Fix goes to | Retest | Commit |", "|---|---|---|---|---|---|---|"]
    out += [f"| {', '.join(f['items'])} | {cell(f['exact_fix'])} | {cell(f['approved_by'])} | {cell(f['found_in'])} | {cell(f['fix_in'])} | "
            f"{'Passed' if f['retest'] else '**Not tested yet**'} | `{f['commit'][:10]}` |" for f in b["fixes"]]
    out += ["", "## What will behave differently, and how to undo it", ""]
    out += [f"- **{', '.join(f['items'])}:** {f['behavior_change'] or 'not given'} Undo: {f['undo'] or 'revert the commit.'}" for f in b["fixes"]]
    out += ["", "## Your options", "", "- **Merge** to accept them all.", "- **Take one out** by reverting its commit on this branch. Each fix is its own commit.", "- **Close** with a reason in a comment.", "",
            "An item stays open on the POA&M until its fix is in place in every environment listed and it passes the final review."]
    return "\n".join(out) + "\n" + ("\n" + attribution.section(b["attribution"]) if b.get("attribution") else "")


def api(method, path, token, data=None):
    req = urllib.request.Request(os.environ.get("GITHUB_API_URL", "https://api.github.com") + path, method=method, data=json.dumps(data).encode() if data else None,
                                 headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"null")


def open_pr(t, a):
    path = os.path.join(a.out, "remediation.json")
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    for b in d["branches"]:
        print(f"{a.github}: {b['branch']} into {a.into}\nTitle: {title(b)}\nReviewer: {a.reviewer or 'none requested'}")
    safe, reasons = exposure.target(a.github)
    for r in reasons:
        print(f"EXPOSURE: {r}")
    if a.send and not safe and not a.allow_public:
        print("Not sent. The pull request lists weaknesses. Send it to a private repository. If a person accepts that everyone can read this, they can add --allow-public.")
        return 1
    if not a.send:
        print("Nothing sent. Add --send to push and open.")
        return 0
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("set GH_TOKEN or GITHUB_TOKEN")
    for b in d["branches"]:
        if b.get("pull_request"):
            print(f"Already open: {b['pull_request']}")
            continue
        git(a.repo, "push", a.remote, f"{b['head']}:refs/heads/{b['branch']}")
        pr = api("POST", f"/repos/{a.github}/pulls", token, {"title": title(b), "head": b["branch"], "base": a.into, "body": body(b)})
        b["pull_request"] = pr["html_url"]
        write(a.out, "remediation.json", d)
        for i in (x for f in b["fixes"] for x in f["items"]):
            t.change(t.item(i), d["by"], "agent", "stated", "fix pull request opened", pr["html_url"], pull_request=pr["html_url"])
        if a.reviewer:
            try:
                api("POST", f"/repos/{a.github}/pulls/{pr['number']}/requested_reviewers", token, {"reviewers": [a.reviewer]})
            except OSError as exc:
                print(f"Pull request opened. GitHub refused the reviewer request: {exc}")
        print(f"Waiting for a person to merge: {pr['html_url']}")
    return 0


# ---------- what is left
def status(t, a):
    rows = t.items("status != 'closed'")
    def show(name, pick, extra=lambda r: ""):
        got = [r for r in rows if pick(r)]
        if got:
            print(f"\n{name} ({len(got)})")
            for r in got:
                print("  " + line(r) + extra(r))
    where = lambda r: f"\n           problem in {r['found_in']}; fix goes to {r['fix_in']}; in place in {r['applied_in'] or 'none yet'}"
    show("IN PRODUCTION AND NOT FIXED THERE", lambda r: [x for x in production(r["found_in"]) if missing(x, r["applied_in"])], where)
    show("Waiting for a person: decide on the proposed fix", lambda r: r["status"] == "awaiting_decision")
    show("Waiting for a person: who makes the fix, and where", lambda r: r["status"] in ("approved", "fixed", "final_review") and not r["fix_by"])
    show("Waiting for a person: manual fixes", lambda r: r["status"] == "approved" and r["fix_by"] == "person", lambda r: f"\n           {r['exact_fix']}" if r["exact_fix"] else "")
    show("Ready for the AI to fix", lambda r: r["status"] == "approved" and r["fix_by"] == "ai")
    show("Fixed, waiting for a test", lambda r: r["status"] == "fixed")
    show("Tested, not yet in every planned environment", lambda r: r["status"] == "final_review" and missing(r["fix_in"], r["applied_in"]), where)
    show("Waiting for the final review", lambda r: r["status"] == "final_review" and not missing(r["fix_in"], r["applied_in"]))
    show("No fix proposed yet", lambda r: r["status"] == "open")
    print(f"\n{len(rows)} open items")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True)
    sub = ap.add_subparsers(dest="do", required=True)
    p = sub.add_parser("questions"); p.add_argument("--out", required=True)
    p = sub.add_parser("plan"); p.add_argument("form")
    p = sub.add_parser("apply"); p.add_argument("--repo", required=True); p.add_argument("--evidence", nargs="+", required=True); p.add_argument("--out", required=True)
    p.add_argument("--by", required=True); p.add_argument("--agent", action="store_true", default=True, help="always on: a script makes these changes"); p.add_argument("--base", default="HEAD"); p.add_argument("--retest"); p.add_argument("--timeout", type=int, default=3600)
    p = sub.add_parser("open"); p.add_argument("--repo", required=True); p.add_argument("--out", required=True); p.add_argument("--github", required=True); p.add_argument("--into", default="main")
    p.add_argument("--remote", default="origin"); p.add_argument("--reviewer"); p.add_argument("--allow-public", action="store_true"); p.add_argument("--send", action="store_true")
    sub.add_parser("status")
    a = attribution.parse(ap)
    try:
        t = Tracker(a.db)
        bad = t.audit()
        if bad:
            raise Refused("the record does not match its history, so nothing is changed: " + "; ".join(bad))
        t.expire()
        return {"questions": questions, "plan": plan, "apply": apply, "open": open_pr, "status": status}[a.do](t, a)
    except Refused as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
