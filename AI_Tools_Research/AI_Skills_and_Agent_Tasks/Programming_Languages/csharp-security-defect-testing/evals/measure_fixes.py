#!/usr/bin/env python3
"""Measure the scanner on real defects: public security advisories for NuGet packages, and the change that fixed each one.

  python3 evals/measure_fixes.py ALL.ZIP WORK [--out results.json] [--only GHSA-...]

ALL.ZIP is the public list of advisories for NuGet, https://osv-vulnerabilities.storage.googleapis.com/NuGet/all.zip. For each
advisory that names a change on GitHub, git fetches that one change into WORK. The C# files it touched are read alone, as they
were before and after. Nothing is compiled or run. Needs git and about 1 GB of space.

noticed   a check reports a line that the fix changed
gone      and no longer reports it after the fix. Whether it is the same defect as in the advisory, only a person can say
Quality checks are not counted.
"""
import argparse
import collections
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import scan             # noqa: E402

LEAVE_OUT = re.compile(r"(?i)(^|/)[^/]*(tests?|benchmarks?|samples?|examples?)[^/]*/|tests?\.cs$")
NOT_COUNTED = ("CS-QLT", "CS-ANA", "CS-BLD", "EXP")


def advisories(path):
    with zipfile.ZipFile(path) as z:
        for n in sorted(z.namelist()):
            d = json.loads(z.read(n))
            if d["id"].startswith("MAL") or d.get("withdrawn"):
                continue
            for r in d.get("references", []):
                m = re.match(r"https://github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{40})$", r["url"])
                if m:
                    yield {"id": d["id"], "repository": m[1], "change": m[2], "weakness": d.get("database_specific", {}).get("cwe_ids", []), "summary": d.get("summary", "")}
                    break


def fetch(job):
    """The files before and after one change. Returns the job with its C# files."""
    item, work = job
    d = os.path.join(work, item["id"])

    def git(*args):
        return subprocess.run(["git", "-C", d, *args], capture_output=True, text=True, errors="replace", timeout=200, env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
    os.makedirs(d, exist_ok=True)
    try:
        if not os.path.isdir(os.path.join(d, ".git")):
            git("init", "-q")
            git("remote", "add", "origin", f"https://github.com/{item['repository']}")
            git("config", "remote.origin.promisor", "true")
            git("config", "remote.origin.partialclonefilter", "blob:none")
        if git("cat-file", "-e", item["change"] + "^{commit}").returncode and git("fetch", "-q", "--depth", "2", "--filter=blob:none", "origin", item["change"]).returncode:
            return dict(item, files=[], problem="could not be fetched")
        rows = [x.split("\t") for x in git("diff", "--name-status", "--no-renames", item["change"] + "^", item["change"]).stdout.splitlines()]
        files = [r[1] for r in rows if r[0] == "M" and r[1].endswith(".cs") and not LEAVE_OUT.search(r[1])][:25]
        for side, at in (("before", "^"), ("after", "")):
            for f in files:
                p = os.path.join(d, side, f)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(git("show", f"{item['change']}{at}:{f}").stdout)
        lines, now = collections.defaultdict(list), None
        for x in git("diff", "-U0", "--no-renames", item["change"] + "^", item["change"], "--", *files).stdout.splitlines() if files else ():
            m = re.match(r"@@ -(\d+)(?:,(\d+))? ", x)
            if x.startswith("--- a/"):
                now = x[6:].strip()
            elif m:
                lines[now].append((int(m[1]) - 2, int(m[1]) + max(int(m[2] or 1), 1) + 2))
        return dict(item, files=files, lines=lines)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return dict(item, files=[], problem=type(exc).__name__)


def compare(job):
    item, work = job
    d = os.path.join(work, item["id"])
    old = scan.scan(os.path.join(d, "before"))["findings"]
    new = {f["fingerprint"] for f in scan.scan(os.path.join(d, "after"))["findings"]}
    near = [f for f in old if not f["rule"].startswith(NOT_COUNTED) and any(a <= f["line"] <= b for a, b in item["lines"].get(f["file"], ()))]
    return dict({k: item[k] for k in ("id", "repository", "change", "weakness", "summary")}, noticed=[f"{f['rule']} {f['file']}:{f['line']}" for f in near], gone=[f"{f['rule']} {f['file']}:{f['line']}" for f in near if f["fingerprint"] not in new])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("list")
    ap.add_argument("work")
    ap.add_argument("--only")
    ap.add_argument("--out")
    a = ap.parse_args()
    items = [x for x in advisories(a.list) if a.only in (None, x["id"])]
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        ready = [x for x in pool.map(fetch, [(x, a.work) for x in items]) if x["files"]]
    with concurrent.futures.ProcessPoolExecutor() as pool:
        rows = list(pool.map(compare, [(x, a.work) for x in ready]))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(rows, fh, indent=1)
    for r in rows:
        print(f"{'gone   ' if r['gone'] else 'noticed' if r['noticed'] else 'nothing'} {r['id']} {','.join(r['weakness']):<20} {r['summary'][:70]}")
    print(f"{len(items)} advisories with a change, {len(rows)} of them in C# files. Something noticed at {sum(bool(r['noticed']) for r in rows)}, gone after the fix at {sum(bool(r['gone']) for r in rows)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
