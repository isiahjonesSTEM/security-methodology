#!/usr/bin/env python3
"""Pass a finding from one skill to another, with a person approving every link.

  python3 chain.py handoff --evidence evidence.json --needs CAPABILITY --reason TEXT --out FOLDER
                           [--no-wait]
  python3 chain.py route   --folder FOLDER [--catalog catalog.json] [--json]

handoff  writes one handoff file from a skill's evidence.json.
route    reads every handoff file in the folder and says what may happen next:
           run        the skill exists and any pull request it depends on was merged by a person
           waiting    the earlier pull request has not been decided
           needs_person  no skill in the catalog does this yet
           stopped    the earlier pull request was rejected, or the chain loops or is too long

Reads pull request state with GH_TOKEN or GITHUB_TOKEN when set. Never approves, merges or runs a skill.
Python 3.9 or later, standard library only. Exit codes: 0 = done, 2 = error.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "attribution"))
import attribution      # noqa: E402    who, what, when, where, how and why

MAX_LINKS = 6
CAPABILITY = re.compile(r"^[a-z0-9-]+:[a-z0-9-]+$")
REQUIRED = ("version", "chain", "from_skill", "needs", "reason", "finding", "waits_for_parent")


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def handoff(a):
    e = load(a.evidence)
    if not CAPABILITY.match(a.needs):
        raise ValueError("--needs must look like discipline:topic, for example defect-testing:sql")
    if len(a.reason.split()) < 4:
        raise ValueError("--reason must say why the next skill is needed")
    f = e["finding"]
    chain = e.get("chain") or {"id": hashlib.sha256(
        f"{e.get('base', '')}{f['fingerprint']}".encode()).hexdigest()[:12], "path": []}
    pr = e.get("pull_request") or {}
    chain = {"id": chain["id"], "path": chain["path"] + [{
        "skill": e["tool"], "fingerprint": f["fingerprint"], "repository": pr.get("repository"),
        "number": pr.get("number"), "pull_request": pr.get("url")}]}
    if not a.no_wait and not pr:
        raise ValueError("this handoff waits for a pull request, but the evidence has none. Open it first or use --no-wait")
    data = {"version": "1.0", "chain": chain, "from_skill": e["tool"], "needs": a.needs, "reason": a.reason,
            "waits_for_parent": not a.no_wait, "handed_over": attribution.stamp(f"handed over to {a.needs}", f["fingerprint"], f.get("file") or "", a.reason, e.get("attribution")),
            "finding": {k: f.get(k) for k in ("fingerprint", "rule", "cwe", "title", "file", "line", "scope")}
            | {"commit": e.get("head") or e.get("base")}}
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, f"{chain['id']}-{len(chain['path'])}-{a.needs.replace(':', '-')}-{f['fingerprint']}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    print(path)


def pull_request(link):
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    head = {"Accept": "application/vnd.github+json"}
    if token:
        head["Authorization"] = f"Bearer {token}"
    if not re.match(r"^[\w.-]+/[\w.-]+$", link["repository"]):
        raise ValueError(f"bad repository name {link['repository']!r}")
    req = urllib.request.Request(f"{base}/repos/{link['repository']}/pulls/{int(link['number'])}", headers=head)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def decide(h, catalog, fetch=pull_request):
    missing = [k for k in REQUIRED if k not in h]
    if missing:
        return "stopped", f"handoff file is missing {', '.join(missing)}", None
    path = h["chain"]["path"]
    if not path:
        return "stopped", "handoff has no history", None
    if len(path) >= MAX_LINKS:
        return "stopped", f"chain reached {MAX_LINKS} links; a person must look at the whole chain", None
    skill = next((s for s in catalog["skills"] if h["needs"] in s["capabilities"]), None)
    if skill and any(p["skill"] == skill["name"] and p["fingerprint"] == h["finding"]["fingerprint"] for p in path):
        return "stopped", f"loop: {skill['name']} already handled this finding in this chain", None
    if h["waits_for_parent"]:
        link = path[-1]
        if not link.get("number"):
            return "stopped", "waits for a pull request that is not recorded", None
        try:
            pr = fetch(link)
        except (OSError, ValueError, KeyError) as exc:
            return "waiting", f"could not read pull request {link['number']}: {exc}", None
        if not pr.get("merged"):
            if pr.get("state") == "closed":
                said = (pr.get("comments") or 0) + (pr.get("review_comments") or 0)
                return "stopped", f"a person rejected {link['pull_request']}; the finding stays open" + (
                    "" if said else ". No reason was written there, so ask for one"), None
            return "waiting", f"waiting for a person to decide {link['pull_request']}", None
        if (pr.get("merged_by") or {}).get("type") != "User":
            return "stopped", f"{link['pull_request']} was not merged by a person", None
    if not skill:
        return "needs_person", f"no skill in the catalog provides {h['needs']}", None
    return "run", f"next skill: {skill['name']}", skill["path"]


def route(a):
    catalog, rows = load(a.catalog), []
    for name in sorted(n for n in os.listdir(a.folder) if n.endswith(".json")):
        try:
            h = load(os.path.join(a.folder, name))
            state, why, path = decide(h, catalog)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            h, state, why, path = {}, "stopped", f"unreadable handoff: {exc}", None
        rows.append({"file": name, "decision": state, "why": why, "skill_path": path, "needs": h.get("needs")})
    if a.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            print(f"{r['decision']:<13} {r['needs']}  {r['file']}\n              {r['why']}")
        print(f"{len(rows)} handoffs")


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="action", required=True)
    p = sub.add_parser("handoff")
    p.add_argument("--evidence", required=True)
    p.add_argument("--needs", required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--no-wait", action="store_true", help="the next skill does not depend on this pull request")
    p = sub.add_parser("route")
    p.add_argument("--folder", required=True)
    p.add_argument("--catalog", default=os.path.join(here, "..", "..", "catalog.json"))
    p.add_argument("--json", action="store_true")
    a = attribution.parse(ap)
    try:
        handoff(a) if a.action == "handoff" else route(a)
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
