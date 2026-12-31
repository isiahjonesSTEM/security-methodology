#!/usr/bin/env python3
"""Measure the scanner on real defects: small changes in public Kotlin projects whose message says that they repair something.

  python3 evals/measure_fixes.py FOLDER [--take 1000] [--part 2] [--out results.json]

FOLDER holds git clones with their history. Changes are drawn from all projects in turn, and the small ones are read (at most two Kotlin files and
30 lines, no tests). The package of each changed file is read as it was before and after. Nothing is compiled or run. --part draws another sample, so that
one can be used to improve the checks and another one to measure them.

noticed   a check reports a line that the repair changed
gone      and no longer reports it afterwards. Whether it is the same defect as in the message, only a person can say
Quality checks are not counted.
"""
import argparse
import collections
import concurrent.futures
import json
import os
import random
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import ktlook           # noqa: E402
import scan             # noqa: E402

NOT_COUNTED = ("KT-QLT", "KT-ANA", "KT-BLD", "KT-OLD", "KT-PKG", "KT-RUN", "KT-APK", "EXP")
TOPICS = {"null": r"\bnull|\bnpe\b|lateinit|not initiali[sz]ed", "crash or exception": r"crash|exception|\banr\b|force.?close", "coroutine, thread or race": r"\brac(e|y|es)\b|deadlock|mutex|concurren|\block(s|ed|ing)?\b|coroutine|cancel|dispatcher|thread|main thread",
          "leak": r"leak|not closed|unregister|close (the )?(stream|cursor|connection|response|socket)", "index or length": r"out of (range|bounds)|index|off.by.one|overflow|bounds|empty list",
          "screen": r"rotat|configuration change|recompos|lifecycle|recreat|fragment|state (is )?(lost|restor)|process death", "endless wait": r"\bhang|stuck|freez|timeout|time.?out|infinite|never (end|return|stop)",
          "security": r"security|vulnerab|\bcve\b|travers|inject|escap|saniti|privilege|unauthor|exported|permission|pendingintent", "wrong number or time": r"wrong (value|unit|sign|type)|rounding|precision|endian|byte order|signed|timezone|time zone|\butc\b|locale|decimal"}
WORDS = re.compile("|".join(TOPICS.values()), re.I)


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, errors="replace", timeout=300, env=dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1")).stdout


def named(repo):
    """[(commit, subject)] of the changes whose message says that they repair something, in random order."""
    rows = [r.partition(" ")[::2] for r in git(repo, "log", "--no-merges", "--format=%H %s").splitlines()]
    out = [r for r in rows if WORDS.search(r[1]) and re.search(r"(?i)\bfix|bug|avoid|prevent|correct|handle|check|repair|resolve", r[1]) and not re.search(r"(?i)revert|typo|lint|test|comment|doc|example", r[1])]
    random.Random(os.path.basename(repo)).shuffle(out)
    return out


def files_of(repo, commit):
    """The one or two Kotlin files of a small change, or nothing."""
    rows = [r.split("\t") for r in git(repo, "diff", "--numstat", "--no-renames", commit + "^", commit, "--", "*.kt").splitlines() if r.count("\t") == 2]
    mine = [r for r in rows if not ktlook.is_test(r[2]) and not re.search(r"(^|/)(third_party|examples?|samples?|build|generated)/|\.kts$", r[2])]
    good = 1 <= len(mine) <= 2 and all(r[0].isdigit() and r[1].isdigit() for r in mine) and sum(int(r[0]) + int(r[1]) for r in mine) <= 30 and any(int(r[1]) for r in mine)
    return [r[2] for r in mine] if good else []


def package(repo, at, folder):
    """The Kotlin files of one folder at one commit, without tests."""
    names = [p for p in git(repo, "ls-tree", "--name-only", at, (folder + "/") if folder else ".").splitlines() if p.endswith(".kt") and not ktlook.is_test(p)][:150]
    raw = subprocess.run(["git", "-C", repo, "cat-file", "--batch"], input="".join(f"{at}:{p}\n" for p in names).encode(), capture_output=True, timeout=300, env=dict(os.environ, GIT_NO_LAZY_FETCH="1")).stdout
    i = 0
    for p in names:
        end = raw.find(b"\n", i)
        head = raw[i:end].split()
        i = end + 1
        if len(head) == 3 and head[2].isdigit():
            yield p, raw[i:i + int(head[2])]
            i += int(head[2]) + 1


def compare(job):
    repo, commit, subject = job
    files = files_of(repo, commit)
    if not files:
        return None
    row = {"project": os.path.basename(repo).replace("__", "/"), "change": commit, "subject": subject, "topics": [k for k, v in TOPICS.items() if re.search(v, subject, re.I)], "noticed": [], "gone": []}
    lines, now = collections.defaultdict(list), None
    for x in git(repo, "diff", "-U0", "--no-renames", commit + "^", commit, "--", *files).splitlines():
        m = re.match(r"@@ -(\d+)(?:,(\d+))? ", x)
        if x.startswith("--- a/"):
            now = x[6:].strip()
        elif m:
            n = int(m[2]) if m[2] is not None else 1
            lines[now].append((int(m[1]) - 1, int(m[1]) + max(n, 1) + 1))
    with tempfile.TemporaryDirectory(prefix="fixes") as d:
        got = []
        for side, at in (("before", commit + "^"), ("after", commit)):
            for folder in sorted({os.path.dirname(f) for f in files}):
                for p, text in package(repo, at, folder):
                    to = os.path.join(d, side, p)
                    os.makedirs(os.path.dirname(to), exist_ok=True)
                    with open(to, "wb") as fh:
                        fh.write(text)
            try:
                got.append(scan.scan(os.path.join(d, side))["findings"] if os.path.isdir(os.path.join(d, side)) else [])
            except (ValueError, KeyError, RecursionError) as exc:
                return dict(row, problem=str(exc))
    later = {f["fingerprint"] for f in got[1]}
    near = [f for f in got[0] if not f["rule"].startswith(NOT_COUNTED) and any(a <= f["line"] <= b for a, b in lines.get(f["file"], ()))]
    row["noticed"] = [f"{f['rule']} {f['file']}:{f['line']}" for f in near]
    row["gone"] = [f"{f['rule']} {f['file']}:{f['line']}" for f in near if f["fingerprint"] not in later]
    return row


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--take", type=int, default=1000, help="how many changes to draw")
    ap.add_argument("--part", type=int, default=1)
    ap.add_argument("--out")
    a = ap.parse_args()
    repos = sorted(os.path.join(a.folder, n) for n in os.listdir(a.folder) if os.path.isdir(os.path.join(a.folder, n, ".git")))
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        lists = dict(zip(repos, pool.map(named, repos)))
    turns = [(r, *x) for n in range(max(map(len, lists.values()), default=0)) for r in repos for x in lists[r][n:n + 1]]       # one of each project, again and again
    jobs = turns[a.take * (a.part - 1):a.take * a.part]
    with concurrent.futures.ProcessPoolExecutor(2) as pool:
        rows = [r for r in pool.map(compare, jobs, chunksize=4) if r]
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(rows, fh, indent=1)
    count = collections.defaultdict(collections.Counter)
    for r in rows:
        for t in r["topics"] + ["all"]:
            count[t].update(changes=1, noticed=bool(r["noticed"]), gone=bool(r["gone"]))
    print(f"{len(repos)} projects with {len(turns)} changes that name a repair; {len(jobs)} drawn, {len(rows)} of them small enough to be read")
    print(f"{'what the message is about':<28}{'changes':>9}{'noticed':>9}{'gone':>9}")
    for t in [*TOPICS, "all"]:
        c = count[t]
        print(f"{t:<28}{c['changes']:>9}{c['noticed']:>9}{c['gone']:>9}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
