#!/usr/bin/env python3
"""Map everything a C project uses against the full language surface.

  python3 surface.py TARGET [--out surface.json]      headers, functions, language features and dialect in use
  python3 surface.py --self-check [--cc gcc]          every standard header function on this machine is classified

The surface is references/language-surface.md: every keyword, directive, ISO C header and POSIX header, with its risk
areas and what to test. Nothing is compiled except in the self-check. Exit codes: 0 = done, 1 = something is not classified, 2 = error.
"""
import argparse
import collections
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cmodel       # noqa: E402
import scan         # noqa: E402

PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "references", "language-surface.md")


def load():
    """{header: {names, risk, test}}, keywords, directives"""
    headers, words, section = {}, {}, ""
    with open(PAGE, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = line[3:].strip()
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
            if len(cells) < 3 or cells[0].startswith("---"):
                continue
            if m := re.match(r"`([\w/.]+\.h)`", cells[0]):
                headers[m[1]] = {"names": set(re.findall(r"\b[A-Za-z_]\w*", cells[3] if len(cells) > 3 else "")), "risk": cells[1], "test": cells[2]}
            elif re.match(r"`", cells[0]):
                for w in re.findall(r"`([^`]+)`", cells[0]):
                    words[w] = {"section": section, "risk": cells[1], "test": cells[2]}
    return headers, words


def declared(header, cc, flags):
    """Functions a header declares, as the compiler sees it."""
    p = subprocess.run([cc, "-E", *flags, "-x", "c", "-"], input=f"#include <{header}>\n", capture_output=True, text=True)
    if p.returncode:
        return None
    body = re.sub(r"__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)|__asm__\s*\([^)]*\)", " ", re.sub(r"^#.*$", "", p.stdout, flags=re.M))
    return {m[1] for m in re.finditer(r"extern[^;{}]*?\b([A-Za-z]\w*)\s*\((?!\*)[^;{}]*\)\s*(?:__\w+\s*)*;", body) if not m[1].startswith("_")}


def self_check(cc):
    headers, words = load()
    bad, seen = [], 0
    for flags in (["-std=c17", "-pedantic"], ["-std=c17", "-D_XOPEN_SOURCE=700"]):
        everything = set().union(*(h["names"] for h in headers.values()))
        for h in headers:
            names = declared(h, cc, flags)
            if names is None:
                continue
            seen += len(names)
            bad += [f"{h}: {n}" for n in sorted(names - everything)]
    for w in cmodel.KEYWORDS - {"defined", "asm", "__asm__", "__asm", "__attribute__", "__declspec", "typeof", "__typeof__", "alignof", "static_assert"}:
        if w not in words:
            bad.append(f"keyword {w}")
    print(f"{len(headers)} headers, {sum(len(h['names']) for h in headers.values())} functions and {len(words)} language features classified; {seen} declarations checked with {cc}")
    for b in sorted(set(bad)):
        print(f"NOT CLASSIFIED {b}")
    return 1 if bad else 0


def survey(root):
    headers, words = load()
    owner = {n: h for h, v in headers.items() for n in v["names"]}
    _, units, problems = scan.read_project(os.path.abspath(root))
    mine = {f.name for u in units for f in u.functions}
    own_headers = {os.path.basename(u.path) for u in units}
    used, outside, other, features = collections.defaultdict(collections.Counter), collections.Counter(), collections.Counter(), collections.Counter()
    for u in units:
        for line, name, rest in u.directives:
            features["#" + name] += 1
            m = re.match(r'[<"]([^>"]+)[>"]', rest) if name == "include" else None
            if m and m[1] not in headers and os.path.basename(m[1]) not in own_headers:
                outside[m[1]] += 1
        for x in u.tokens:
            if x.kind == "id" and x.text in words:
                features[x.text] += 1
        for f in u.functions:
            for c in f.calls:
                if c.name in mine:
                    continue
                if c.name in owner:
                    used[owner[c.name]][c.name] += 1
                elif not c.name.isupper():
                    other[c.name] += 1
            if f.kr:
                features["K&R definition"] += 1
    return {"files": len(units), "functions": len(mine), "not_scanned": problems,
            "standard_library": [{"header": h, "risk": headers[h]["risk"], "test": headers[h]["test"], "calls": dict(c.most_common())} for h, c in sorted(used.items(), key=lambda x: -sum(x[1].values()))],
            "outside_headers": dict(outside.most_common()), "outside_functions": dict(other.most_common(300)), "language_features": dict(features.most_common())}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--cc", default="gcc")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        if a.self_check:
            return self_check(a.cc)
        if not a.target:
            ap.error("give a target or --self-check")
        r = survey(a.target)
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    print(f"{r['files']} files, {r['functions']} functions")
    for x in r["standard_library"]:
        print(f"  {x['header']:<20} {sum(x['calls'].values()):>5} calls  {', '.join(list(x['calls'])[:8])}\n{'':<22}test: {x['test']}")
    if r["outside_headers"]:
        print("  Headers from outside this project: " + ", ".join(list(r["outside_headers"])[:25]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
