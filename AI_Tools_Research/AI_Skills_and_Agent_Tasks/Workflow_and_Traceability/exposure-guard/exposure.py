#!/usr/bin/env python3
"""Keep findings and private data out of public places, and find what is already public.

  python3 exposure.py files FOLDER                 sensitive files, credentials and open external settings in a project
  python3 exposure.py history REPO                 sensitive files that were deleted but are still in git history
  python3 exposure.py target OWNER/NAME            is it safe to send findings to this repository?
  python3 exposure.py account OWNER                what the owner's public repositories already show

`account` works only for the account that owns the token and organizations it belongs to.
Reads only. Never prints a credential. Uses GH_TOKEN or GITHUB_TOKEN for the last two.
Python 3.9 or later, standard library only. Exit codes: 0 = nothing found, 1 = exposure found, 2 = error.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

RULES = {
    "EXP-01": ("CWE-538", "Sensitive file stored in the repository",
               "Remove it, add it to .gitignore, and replace any credential it holds. Removing it does not clear git history"),
    "EXP-02": ("CWE-540", "Credential in a known format stored in a file",
               "Replace the credential at its provider first, then read it from a vault or the environment"),
    "EXP-03": ("CWE-1327", "Container port published on every network interface",
               "Bind it to 127.0.0.1 or an internal network"),
    "EXP-04": ("CWE-732", "Cloud storage open to the public", "Block public access and share with named accounts"),
    "EXP-05": ("CWE-284", "Network rule open to the whole internet", "Limit it to the addresses that need it"),
    "EXP-06": ("CWE-829", "Third-party build action not pinned to a commit",
               "Pin it to a full commit ID, with the version in a comment"),
    "EXP-07": ("CWE-250", "Build workflow has more rights than it needs",
               "Set permissions to read, and add single write rights per job. Do not run outside code with secrets"),
    "EXP-08": ("CWE-668", "Tunnel, paste or request-capture service used", "Remove it, or use an approved internal service"),
    "EXP-09": ("CWE-494", "Script downloaded and run without checking it", "Download a fixed version and check its hash first"),
}
SENSITIVE = [
    ("environment or credential file", r"(^|/)(\.env(\.(?!example|sample|template)[\w-]+)?|\.netrc|\.pgpass|\.htpasswd|credentials(\.json)?|\.git-credentials|\.pypirc)$"),
    ("private key or key store", r"(\.(pem|key|pfx|p12|jks|keystore|ppk|kdbx)|(^|/)id_(rsa|dsa|ecdsa|ed25519))$"),
    ("network capture", r"\.(pcap|pcapng|cap)$"),
    ("PLC, HMI or controller project", r"\.(acd|l5k|l5x|rss|rslogix|mwp|s7p|ap1[1-9]|ap2\d|zap1\d|stu|sta|xef|zef|mer|apa|project\.archive|gxw|gx3|smc)$"),
    ("database or data export", r"\.(sqlite3?|db|mdb|accdb|bak|dump|sql\.gz)$"),
    ("infrastructure state", r"\.(tfstate|tfstate\.backup)$|(^|/)kubeconfig$"),
    ("test findings or evidence", r"(^|/)(evidence|connections|findings|surface|interfaces|record|results|facts)\.json$|"
                                  r"(^|/)(pull-request|connections)\.md$|(^|/)(poam|poa&m|punch[-_ ]?list)[^/]*\.(xlsx|csv|json|db|md)$"),
]
SENSITIVE = [(k, re.compile(p, re.I)) for k, p in SENSITIVE]
CREDENTIALS = [(k, re.compile(p)) for k, p in (
    ("private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{20,}"), ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("Stripe key", r"\b[rs]k_live_[0-9A-Za-z]{20,}"), ("PyPI token", r"\bpypi-AgE[A-Za-z0-9_-]{50,}"),
    ("Azure storage key", r"AccountKey=[A-Za-z0-9+/]{80,}={0,2}"),
    ("password in an address", r"\b[a-z][a-z0-9+.-]*://[^\s/:@'\"<>{}$]+:(?!\*|<|\$|\{|password|pass@|pwd)[^\s/:@'\"<>{}$]{4,}@[\w.-]+\.[a-z]{2,}"))]
TUNNELS = re.compile(r"\b[\w-]*\.?(ngrok(?:-free)?\.(?:io|app|dev|com)|trycloudflare\.com|loca\.lt|serveo\.net|webhook\.site|requestbin\.\w+|"
                     r"pastebin\.com|hastebin\.com|transfer\.sh|pipedream\.net|beeceptor\.com)\b", re.I)
RUN_REMOTE = re.compile(r"(curl|wget)\b[^|;&\n]*https?://[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|(iwr|irm|Invoke-WebRequest)\b[^|\n]*\|\s*iex\b", re.I)
SKIP = {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__", ".tox"}


def make(rule, rel, n, code, **extra):
    return {"rule": rule, "cwe": RULES[rule][0], "title": RULES[rule][1], "remediation": RULES[rule][2], "file": rel, "line": n,
            "end_line": n, "column": 1, "scope": "<module>", "scope_lines": None, "code": code[:200], "only_when": [], "names": [], **extra}


def git(repo, *args):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, errors="replace")
    return p.stdout if p.returncode == 0 else None


def listed(base):
    """Files git would publish. Without git, every file in the folder."""
    out = git(base, "ls-files", "-z")
    if out:
        return [f for f in out.split("\0") if f]
    found = []
    for folder, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        found += [os.path.relpath(os.path.join(folder, f), base).replace(os.sep, "/") for f in sorted(files)]
    return found


def kind_of(path):
    return next((k for k, p in SENSITIVE if p.search(path)), None)


def lines_of(rel, text):
    """Findings inside one text file."""
    name, out = rel.rsplit("/", 1)[-1].lower(), []
    rows = text.splitlines()
    workflow = bool(re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", rel))
    compose = re.search(r"(docker-)?compose[^/]*\.ya?ml$", name)
    cloud = name.endswith((".tf", ".tf.json", ".yaml", ".yml", ".json", ".bicep"))
    docs = name.endswith((".md", ".rst", ".txt", ".html"))
    outside_code = workflow and "pull_request_target" in text and re.search(r"github\.event\.pull_request\.head|github\.head_ref", text)
    ingress = False
    for n, line in enumerate(rows, 1):
        if len(line) > 5000:
            continue
        for kind, p in CREDENTIALS:
            if p.search(line):
                digest = hashlib.sha256(p.search(line).group().encode()).hexdigest()[:8]
                out.append(make("EXP-02", rel, n, f"<{kind} hidden, sha256 starts {digest}>", kind=kind))
        code = line.split(" #")[0]
        if not code.strip() or code.lstrip().startswith(("#", "//")):
            continue
        if TUNNELS.search(code) and not docs:
            out.append(make("EXP-08", rel, n, code.strip()))
        if RUN_REMOTE.search(code) and not docs:
            out.append(make("EXP-09", rel, n, code.strip()))
        if compose:
            m = re.match(r"\s*-\s*[\"']?(?:0\.0\.0\.0:)?(\d+)(?:-\d+)?:(\d+)", code)
            if m and m.group(2) not in ("80", "443"):
                out.append(make("EXP-03", rel, n, code.strip(), port=m.group(1)))
        if cloud and not workflow:
            if re.search(r"\"?(acl|AccessControl)\"?\s*[=:]\s*\"?public-read|\ballUsers\b|allAuthenticatedUsers|"
                         r"(block_public_acls|block_public_policy|restrict_public_buckets|ignore_public_acls|BlockPublicAcls|"
                         r"BlockPublicPolicy|RestrictPublicBuckets)\"?\s*[=:]\s*\"?false|allow_blob_public_access\s*=\s*true", code, re.I):
                out.append(make("EXP-04", rel, n, code.strip()))
            if re.search(r"\bingress\b|SecurityGroupIngress|type\s*=\s*\"ingress\"|source_ranges|sourceRanges", code):
                ingress = True
            elif re.search(r"\begress\b|SecurityGroupEgress|type\s*=\s*\"egress\"", code):
                ingress = False
            if ingress and re.search(r"0\.0\.0\.0/0|::/0", code):
                out.append(make("EXP-05", rel, n, code.strip()))
        if workflow:
            m = re.match(r"\s*-?\s*uses:\s*[\"']?([\w.-]+)/([\w./-]+)@([\w./-]+)", code)
            if m and m.group(1).lower() not in ("actions", "github") and not re.fullmatch(r"[0-9a-f]{40}", m.group(3)):
                out.append(make("EXP-06", rel, n, code.strip(), action=f"{m.group(1)}/{m.group(2)}"))
            if re.match(r"\s*permissions:\s*write-all", code) or outside_code and re.match(r"\s*-?\s*pull_request_target|.*\bpull_request_target\b", code):
                out.append(make("EXP-07", rel, n, code.strip()))
    return out


def findings(base):
    out = []
    for rel in listed(base):
        if any(part in SKIP for part in rel.split("/")):
            continue
        path = os.path.join(base, rel)
        kind = kind_of(rel)
        try:
            if not os.path.isfile(path) or os.path.islink(path):
                continue
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                raw = fh.read(3_000_000)
        except OSError:
            continue
        public_key = kind == "private key or key store" and rel.lower().endswith(".pem") and b"PRIVATE KEY" not in raw
        if kind and size and not public_key:
            out.append(make("EXP-01", rel, 1, f"{kind}: {rel}", kind=kind))
        if b"\0" not in raw[:4096]:
            out += lines_of(rel, raw.decode("utf-8", "replace"))
    return out


def history(repo):
    """Sensitive files in any commit that are gone from the current files."""
    log = git(repo, "log", "--all", "--diff-filter=AM", "--name-only", "--format=\x01%h %ad", "--date=short")
    if log is None:
        raise RuntimeError("not a git repository")
    now, seen, commit = set(listed(repo)), {}, ""
    for line in log.splitlines():
        if line.startswith("\x01"):
            commit = line[1:]
        elif line and line not in now and line not in seen and kind_of(line):
            seen[line] = commit
    return seen, (git(repo, "rev-parse", "--is-shallow-repository") or "").strip() == "true"


def api(path):
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    head = {"Accept": "application/vnd.github+json"}
    if token:
        head["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(base + path, headers=head), timeout=30) as r:
        return json.load(r)


def target(name, get=api):
    """(safe, reasons). Anything that cannot be confirmed counts as not safe."""
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", name):
        return False, [f"{name!r} is not OWNER/NAME"]
    try:
        r = get(f"/repos/{name}")
    except (OSError, ValueError) as exc:
        return False, [f"could not confirm that {name} is private: {exc}"]
    reasons = []
    if r.get("private") is not True:
        reasons.append(f"{name} is PUBLIC. Findings, attack details and fixes sent there can be read by anyone")
    if r.get("has_pages"):
        reasons.append(f"{name} publishes a website, and pages from a private repository can be public")
    return not reasons, reasons


def keep_private(folder):
    """Results folders ignore themselves, so git never picks them up by accident."""
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, ".gitignore")
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("# Findings and evidence. Keep out of git.\n*\n")
    tracked = git(folder, "ls-files", ".")
    if tracked:
        print(f"WARNING: {len(tracked.splitlines())} files in {folder} are already in git. Remove them with git rm --cached, "
              "and treat them as exposed if the repository is or was public.", file=sys.stderr)


def account(owner, get=api):
    """Risky files in the owner's own public repositories, by name only."""
    if not re.fullmatch(r"[\w.-]+", owner):
        raise RuntimeError("OWNER must be an account name")
    me = get("/user")["login"]
    mine = {me.lower()} | {o["login"].lower() for o in get("/user/orgs?per_page=100")}
    if owner.lower() not in mine:
        raise RuntimeError(f"{owner} is not your account or one of your organizations; this check covers only your own")
    path = "/user/repos?affiliation=owner&visibility=public" if owner.lower() == me.lower() else f"/orgs/{owner}/repos?type=public"
    repos, page = [], 1
    while True:
        batch = get(f"{path}&per_page=100&page={page}")
        repos += batch
        if len(batch) < 100:
            break
        page += 1
    out = []
    for r in repos:
        if r.get("private"):
            continue
        row = {"repository": r["full_name"], "files": [], "notes": [], "fork": r.get("fork", False)}
        try:
            tree = get(f"/repos/{r['full_name']}/git/trees/{r['default_branch']}?recursive=1")
            row["files"] = [(kind_of(t["path"]), t["path"]) for t in tree["tree"] if t["type"] == "blob" and kind_of(t["path"])]
            if tree.get("truncated"):
                row["notes"].append("too large to list completely; clone it and run `files` and `history`")
        except (OSError, KeyError) as exc:
            row["notes"].append(f"files not checked: {exc}")
        try:
            prs = get(f"/repos/{r['full_name']}/pulls?state=all&per_page=100")
            shown = [p["number"] for p in prs if p["head"]["ref"].startswith("security-fix/")]
            if shown:
                row["notes"].append(f"pull requests that describe weaknesses are public: {', '.join(map(str, shown))}")
        except (OSError, KeyError):
            row["notes"].append("pull requests not checked")
        out.append(row)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("files", "history", "target", "account"))
    ap.add_argument("what")
    ap.add_argument("--out", help="also write JSON here")
    a = ap.parse_args()
    try:
        if a.action == "files":
            data = findings(a.what)
            for f in data:
                print(f"{f['rule']} {f['file']}:{f['line']}  {f['title']}\n        {f['code']}\n        Fix: {f['remediation']}")
        elif a.action == "history":
            seen, shallow = history(a.what)
            data = [{"file": f, "kind": kind_of(f), "commit": c} for f, c in seen.items()]
            for d in data:
                print(f"In history: {d['file']} ({d['kind']}), commit {d['commit']}")
            if data:
                print("Deleting a file does not remove it from history. If this repository is or was public, treat the contents as known: "
                      "replace credentials first, then decide whether to rewrite history.")
            if shallow:
                print("NOT COMPLETE: this is a shallow copy. Fetch the full history and run it again.")
        elif a.action == "target":
            safe, data = target(a.what)
            print("\n".join(data) if data else f"{a.what} is private and publishes no website")
        else:
            data = account(a.what)
            for r in data:
                print(f"{r['repository']} (public{', fork' if r['fork'] else ''}): {len(r['files'])} files to check")
                for kind, f in r["files"][:40]:
                    print(f"    {kind}: {f}")
                for n in r["notes"]:
                    print(f"    {n}")
            print(f"{len(data)} public repositories. File names only were checked, not their contents or history.")
        if a.out:
            keep_private(os.path.dirname(os.path.abspath(a.out)))
            with open(a.out, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
        return 1 if (any(r["files"] or r["notes"] for r in data) if a.action == "account" else data) else 0
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
