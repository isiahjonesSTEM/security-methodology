#!/usr/bin/env python3
"""Map everything the scripts of a project use against the full language surface.

  python3 surface.py TARGET [--out surface.json]      words, commands, programs and starters in use, with the risk and what to test
  python3 surface.py --self-check                     every command of the shells, PowerShell, Tcl and Expect on this computer is classified

The surface is references/language-surface.md.
Exit codes: 0 = done, 1 = something is not classified, 2 = error.
"""
import argparse
import collections
import html
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engines      # noqa: E402
import scan         # noqa: E402
import shfiles      # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "..", "references", "language-surface.md")
KIND = {"unix": "shell", "powershell": "PowerShell", "batch": "batch", "tcl": "Tcl or Expect", "text": "file that starts scripts"}
# ways to ask a program for its own commands
ZSH = "for m in zsh/system zsh/net/tcp zsh/files zsh/stat zsh/zutil zsh/sched zsh/zselect zsh/zpty zsh/datetime zsh/zftp zsh/cap zsh/clone zsh/attr zsh/net/socket; do zmodload $m 2>/dev/null; done; print -l ${(k)builtins} ${(k)reswords}"
ASK = {"bash": ("bash", ["-c", "compgen -b; compgen -k"]), "zsh": ("zsh", ["-fc", ZSH]), "ksh93": ("ksh93", ["-c", "builtin"]), "busybox": ("busybox", ["--list"])}
WORDS = "[enum]::GetValues([System.Management.Automation.Language.TokenKind]) | Where-Object { [System.Management.Automation.Language.TokenTraits]::GetTraits($_) -band [System.Management.Automation.Language.TokenFlags]::Keyword } | ForEach-Object { \"$_\" }; Get-Command -CommandType Cmdlet,Function -Module Microsoft.PowerShell.*,ThreadJob,PSReadLine,PowerShellGet,PackageManagement | ForEach-Object { $_.Name }"


def load():
    """{name in small letters: (section, risk, test, as written)}"""
    out, section = {}, ""
    with open(PAGE, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = line[3:].strip()
            cells = [c.strip() for c in line.split("|")[1:-1]]
            if len(cells) == 3 and not cells[0].startswith("---") and cells[0] != "Element":
                for w in re.findall(r"`([^`]+)`", cells[0]):
                    out.setdefault(w.lower(), (section, html.unescape(cells[1]), html.unescape(cells[2]), w))
    return out


def ask(command, text=None):
    try:
        r = subprocess.run(command, input=text, capture_output=True, text=True, timeout=120, env=None if os.name == "nt" else dict(engines.CLEAN))
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return {w.strip() for w in r.stdout.split("\n") if w.strip()}


def live():
    """{program: its commands} of this computer."""
    out = {}
    for name, (program, how) in ASK.items():
        w = engines.where(program)
        if w:
            out[engines.version(w[0])] = {x for x in ask([w[0], *how]) if "/" not in x}
    for v, p in engines.powershells():
        out["PowerShell " + v] = {x for x in ask([p, "-NoProfile", "-NonInteractive", "-Command", WORDS]) if "-" in x or x.isalpha()}
    for n in ("tclsh", "expect"):
        w = engines.where(n)
        if w:
            out[engines.version(w[0])] = ask([w[0]], "puts [join [info commands] \\n]\nexit\n")
    return out


def self_check():
    known, bad = load(), 0
    print(f"{len(known)} names classified")
    found = live()
    if not found:
        print("No shell, PowerShell or Tcl was found, so nothing was compared.", file=sys.stderr)
        return 2
    for program, names in found.items():
        lost = sorted({n for n in names if n.lower() not in known and "-" + n.lower() not in known})
        bad += len(lost)
        print(f"{program}: {len(names)} names compared, {len(lost)} not classified" + ("" if not lost else ": " + ", ".join(lost[:40])))
    return 1 if bad else 0


def survey(root):
    known, found = load(), shfiles.read(os.path.abspath(root))[1]
    scan.prepare(found.units, found.problems)
    used, strange, kinds = collections.defaultdict(collections.Counter), collections.Counter(), collections.Counter()
    for u in found.units:
        if u.facts.get("origin") != "inner":
            kinds[KIND.get(u.lang, u.lang)] += 1
        own = {f.lower() for f in u.funcs or ()}
        names = collections.Counter()
        for c in getattr(u, "calls", ()):
            if isinstance(c.name, str):
                full = c.full if isinstance(c.full, str) else c.name
                names[(c.name if u.lang != "powershell" else full).rsplit("/", 1)[-1].lower()] += 1
        if u.body is None or u.lang == "text":
            for w in re.findall(r"[%@.$]?[A-Za-z_][\w.+-]*", "\n".join(s for s in u.lines if not s.lstrip().startswith("#"))):
                if w.lower() in known and known[w.lower()][0] == "Files that start scripts":
                    names[w.lower()] += 1
        else:
            text = re.sub(r"(?m)^\s*(#|rem\b|::).*$", "", u.source)
            for w in re.findall(r"(?<![\w$/.-])(?:-[a-z]{2,12}|\$\w+(?::\w+)?|%~?\w+%?|\[\[|[a-z][\w-]*)(?![\w-])", text, re.I):
                w = w.lower()
                if w in known and w not in names and (w[0] in "-$%[" or known[w][0].startswith(("Words", "PowerShell: words", "Batch")) and known[w][0].split(" ")[0] == {"unix": "Words", "powershell": "PowerShell:", "batch": "Batch"}.get(u.lang)):
                    names[w] += text.lower().count(w)
        for w, k in names.items():
            if w in known:
                used[known[w][0]][known[w][3]] += k
            elif w and w not in own and re.fullmatch(r"[\w.+-]+", w):
                strange[w] += k
    rows, out = {k.lower(): v for k, v in known.items()}, []
    for section, names in used.items():
        tests = collections.OrderedDict()
        for n, c in names.most_common():
            tests.setdefault(rows[n.lower()][2], []).append((n, c))
        out.append({"section": section, "names": dict(names.most_common()), "tests": [{"names": [n for n, _ in x], "uses": sum(c for _, c in x), "risk": rows[x[0][0].lower()][1], "test": t} for t, x in tests.items()]})
    return {"files": sum(kinds.values()), "languages": dict(kinds), "not_read": found.problems, "surface": out, "not_on_the_page": dict(strange.most_common())}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.self_check:
        return self_check()
    if not a.target or not os.path.exists(a.target):
        ap.error("give a target or --self-check")
    r = survey(a.target)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    print(f"{r['files']} files: " + ", ".join(f"{n} {k}" for k, n in r["languages"].items()))
    for x in r["surface"]:
        print(x["section"])
        for t in sorted(x["tests"], key=lambda t: -t["uses"]):
            print(f"  {t['uses']:>5}  {', '.join(t['names'][:10])}\n{'':<9}test: {t['test']}")
    if r["not_on_the_page"]:
        print("Programs and functions that are not on the page; look at what they do: " + ", ".join(list(r["not_on_the_page"])[:40]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
