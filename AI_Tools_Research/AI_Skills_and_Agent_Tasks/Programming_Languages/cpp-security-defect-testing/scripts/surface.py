#!/usr/bin/env python3
"""Map everything a C++ project uses against the full language surface.

  python3 surface.py TARGET [--out surface.json]      headers, library names, language features and age of the code
  python3 surface.py --self-check [--cxx g++]         every name in the standard headers of this machine is classified

The surface is references/language-surface.md: every keyword, directive, standard library header from C++98 to the C++26
draft, C header and POSIX header, with its risk and what to test. Nothing is compiled except in the self-check.
Exit codes: 0 = done, 1 = something is not classified, 2 = error.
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
INSIDE = {"std", "chrono", "filesystem", "pmr", "ranges", "views", "this_thread", "execution", "placeholders", "numbers", "regex_constants", "literals", "chrono_literals", "string_literals",
          "complex_literals", "string_view_literals"}
NOT_NAMES = cmodel.KEYWORDS | cmodel.QUALIFIERS | cmodel.TYPES | {"const", "auto", "inline", "constexpr", "explicit", "final", "override", "volatile", "std", "literals", "filesystem", "ranges", "views",
                                                                    "chrono", "pmr", "operator", "__extension__"}


def load():
    """{header: {names, risk, test}}, {word: {...}}"""
    headers, words, section = {}, {}, ""
    with open(PAGE, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = line[3:].strip()
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
            if len(cells) < 3 or cells[0].startswith("---"):
                continue
            m = re.match(r"`<([\w/.]+)>`$|`([\w/.]+\.h)`", cells[0])
            if m:
                names = cells[3].replace("as in the C table, and ", "") if len(cells) > 3 and cells[3] not in ("names not settled yet", "as in the C table") else ""
                headers[m[1] or m[2]] = {"names": set(re.findall(r"\b[A-Za-z_]\w*", names)), "risk": cells[1], "test": cells[2], "section": section}
            elif section[:4] in ("Keyw", "Prep", "Exte"):
                for w in re.findall(r"`([^`]+)`", cells[0]):
                    words[w] = {"section": section, "risk": cells[1], "test": cells[2]}
    return headers, words


def declared(text):
    """Names that preprocessed library text puts in namespace std or a public namespace inside it."""
    text = re.sub(r'^#.*$', "", text, flags=re.M)
    toks = re.findall(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|[A-Za-z_]\w*|\d[\w.]*|::|->|&&|\S', text)
    out, where, now, i = set(), [], [], 0
    outer = lambda: bool(where) and "std" in where and all(x in INSIDE or x in ("__cxx11", "_V2", "__8", "__1", "__c") for x in where)
    while i < len(toks):
        t = toks[i]
        if t in ("{", ";"):
            head = now
            space = "namespace" in head[:3] and "using" not in head[:2]
            if t == "{" and space:
                names = [x for x in head if re.match(r"[A-Za-z_]", x) and x not in ("inline", "namespace", "__attribute__", "__abi_tag__", "__visibility__")]
                where.append(names[0] if names else "__unnamed")
                now, i = [], i + 1
                continue
            if t == "{" and (head.count("(") > head.count(")") or head[:1] == ["template"] and head.count("<") - head.count("<=") > head.count(">") and "(" not in head):
                depth, i = 1, i + 1                 # braces inside a parameter list or template head
                while i < len(toks) and depth:
                    depth += (toks[i] == "{") - (toks[i] == "}")
                    i += 1
                now = head
                continue
            if head and (outer() or not where) and not (not where and head[0] != "std"):
                n = name(head)
                if n and outer():
                    out.add(n)
            if t == "{":
                if head[:1] == ["extern"] and len(head) == 2:
                    where.append("__c")
                    now, i = [], i + 1
                    continue
                depth, i = 1, i + 1
                while i < len(toks) and depth:
                    depth += (toks[i] == "{") - (toks[i] == "}")
                    i += 1
                kind = [x for x in head if x in ("class", "struct", "union", "enum")]
                now = [] if not kind or "(" in head else ["__after_class"]
                if not kind and i < len(toks) and toks[i] in (";", ","):
                    now = []
                continue
            now = []
        elif t == "}":
            if where:
                where.pop()
            now = []
        else:
            now.append(t)
        i += 1
    return {n for n in out if not n.startswith("_") and n not in NOT_NAMES}


def name(head):
    if head[0] in ("__after_class", "static_assert", "friend", "extern"):
        return None
    toks, i = [], 0
    if head[0] == "template" and "<" not in head[:2]:
        return None                                 # explicit instantiation
    while i < len(head):                            # drop template heads and attributes
        if head[i] == "template" and head[i + 1:i + 2] == ["<"]:
            if head[i + 2:i + 3] == [">"]:
                return None                         # a specialization brings no new name
            depth, i = 1, i + 2
            while i < len(head) and depth:
                depth += (head[i] == "<") - (head[i] == ">")
                if head[i] == "(":
                    d = 1
                    while d and i + 1 < len(head):
                        i += 1
                        d += (head[i] == "(") - (head[i] == ")")
                i += 1
            continue
        if head[i] in ("__attribute__", "alignas", "noexcept") or head[i:i + 2] == ["[", "["]:
            opener = "(" if head[i] != "[" else "["
            closer, d, i = ")" if opener == "(" else "]", 0, i + (head[i] != "[")
            while i < len(head):
                d += (head[i] == opener) - (head[i] == closer)
                i += 1
                if not d:
                    break
            continue
        toks.append(head[i])
        i += 1
    if not toks:
        return None
    ident = lambda x: re.match(r"[A-Za-z_]\w*$", x)
    if toks[0] == "requires":
        return None
    if toks[0] == "using":
        if "=" in toks:
            return toks[1]
        return toks[-1] if "namespace" not in toks and ident(toks[-1]) else None
    if toks[0] == "concept":
        return toks[1]
    if toks[0] == "typedef":
        return toks[-1] if ident(toks[-1]) else None
    if toks[0] in ("class", "struct", "union", "enum") and "(" not in toks:
        rest = [x for x in toks[1:] if x not in ("class", "struct")]
        return rest[0] if rest and ident(rest[0]) and rest[1:2] not in (["<"], ["::"]) else None
    depth = 0
    for k, x in enumerate(toks):
        if x == "operator":
            return None
        depth += (x == "<") - (x == ">")
        if x == "(" and depth <= 0:
            return toks[k - 1] if k and ident(toks[k - 1]) and toks[k - 2:k - 1] != ["::"] and toks[k - 1] not in ("decltype", "requires") else None
        if x in ("=",) and depth <= 0:
            return toks[k - 1] if k and ident(toks[k - 1]) else None
    return toks[-1] if len(toks) > 1 and ident(toks[-1]) and "::" not in toks[-2:-1] else None


def folder(cxx):
    """Where this compiler keeps its C++ headers."""
    p = subprocess.run([cxx, "-H", "-x", "c++", "-std=c++17", "-E", "-o", os.devnull, "-"], input="#include <vector>\n", capture_output=True, text=True)
    m = re.search(r"^\. (.*)/vector$", p.stderr, re.M)
    return m[1] if m else None


def self_check(cxx):
    headers, words = load()
    everything = set().union(*(h["names"] for h in headers.values()))
    bad, seen, used, notes = [], 0, 0, []
    place = folder(cxx)
    if place is None:
        print(f"{cxx} did not compile a small test file", file=sys.stderr)
        return 2
    here = [f for f in sorted(os.listdir(place)) if os.path.isfile(os.path.join(place, f)) and re.fullmatch(r"[a-z_]+", f) and not f.startswith("_")]
    for h in here:
        if h not in headers:
            bad.append(f"header <{h}>")
    for h in [x for x in headers if "." not in x]:
        for std in ("c++26", "c++2c", "c++23", "c++2b", "c++20", "c++17"):
            p = subprocess.run([cxx, "-E", f"-std={std}", "-x", "c++", "-"], input=f"#include <{h}>\n", capture_output=True, text=True)
            if not p.returncode:
                break
        else:
            notes.append(h)
            continue
        names = declared(p.stdout)
        seen += len(names)
        used += 1
        bad += [f"<{h}>: {n}" for n in sorted(names - everything)]
    known = set(words)
    for w in (cmodel.KEYWORDS | {"class", "struct", "union", "virtual", "explicit", "mutable", "constexpr", "consteval", "constinit", "typename", "this"}) - {"defined", "__asm__", "__asm", "__typeof__", "_Alignof", "_Generic", "_Static_assert"}:
        if w not in known:
            bad.append(f"keyword {w}")
    print(f"{len(headers)} headers, {sum(len(h['names']) for h in headers.values())} names and {len(words)} language features classified; {seen} declarations in {used} headers checked with {cxx}")
    if notes:
        print("Not in this compiler, so not checked: " + ", ".join(notes))
    for b in sorted(set(bad)):
        print(f"NOT CLASSIFIED {b}")
    return 1 if bad else 0


def survey(root):
    headers, words = load()
    owner = {}
    for h, v in headers.items():
        for n in v["names"]:
            owner.setdefault(n, h)
    _, units, problems = scan.read_project(os.path.abspath(root))
    mine = {f.name for u in units for f in u.functions}
    own_headers = {os.path.basename(u.path) for u in units}
    used, outside, other, features, included = collections.defaultdict(collections.Counter), collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
    for u in units:
        for line, name_, rest in u.directives:
            features["#" + name_] += 1
            m = re.match(r'[<"]([^>"]+)[>"]', rest) if name_ == "include" else None
            if m and m[1] in headers:
                included[m[1]] += 1
            elif m and os.path.basename(m[1]) not in own_headers:
                outside[m[1]] += 1
        for x in u.tokens:
            if x.kind == "id":
                if x.text in words:
                    features[x.text] += 1
                for m in re.finditer(r"\b(?:std|chrono|filesystem|fs|ranges|views|pmr|this_thread|execution)::(\w+)", x.text):
                    if m[1] in owner:
                        used[owner[m[1]]][m[1]] += 1
        for f in u.functions:
            for c in f.calls:
                if c.name in mine or getattr(c, "member", False):
                    continue
                if c.name in owner:
                    if "." in owner[c.name]:
                        used[owner[c.name]][c.name] += 1
                elif not c.name.isupper():
                    other[c.name] += 1
    for h in included:
        used[h]
    return {"files": len(units), "functions": len(mine), "not_scanned": problems,
            "standard_library": [{"header": h, "risk": headers[h]["risk"], "test": headers[h]["test"], "included": included[h], "used": dict(c.most_common())}
                                 for h, c in sorted(used.items(), key=lambda x: (-sum(x[1].values()), x[0]))],
            "outside_headers": dict(outside.most_common()), "outside_functions": dict(other.most_common(300)), "language_features": dict(features.most_common())}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--cxx", "--cc", default="g++")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        if a.self_check:
            return self_check(a.cxx)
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
        print(f"  {x['header']:<20} {sum(x['used'].values()):>5} uses  {', '.join(list(x['used'])[:8])}\n{'':<22}test: {x['test']}")
    if r["outside_headers"]:
        print("  Headers from outside this project: " + ", ".join(list(r["outside_headers"])[:25]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
