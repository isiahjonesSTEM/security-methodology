#!/usr/bin/env python3
"""Map everything a Java project uses against the full language surface.

  python3 surface.py TARGET [--out surface.json]      library classes, language features and outside packages in use
  python3 surface.py --self-check [--java 21]         every public class of the Java on this machine is classified

The surface is references/language-surface.md: every keyword, language feature and public library class from Java 8 to
Java 25, enterprise, plant and device packages, and build files, with the risk and what to test.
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
import prove        # noqa: E402
import scan         # noqa: E402
from jlook import nodes     # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "..", "references", "language-surface.md")
RESERVED = set("abstract assert boolean break byte case catch char class const continue default do double else enum extends final finally float for goto if implements import instanceof int interface long native new package private protected public return short static strictfp super switch synchronized this throw throws transient try void volatile while true false null "
               "var yield record sealed permits non-sealed when module requires exports opens uses provides to with transitive open _".split())
# language features that the parser can see
SEEN = {"lambda": lambda u: count(u, "Lambda"), "method reference": lambda u: count(u, "Ref"), "try-with-resources": lambda u: sum(bool(getattr(n, "resources", None) or getattr(n, "res", None)) for m in u.methods for n in nodes(m, "Try")), "text blocks": lambda u: u.source.count('"""') // 2,
        "annotations": lambda u: sum(len(x.annos) for c in u.all_types for x in [c, *c.methods, *c.fields]), "generics": lambda u: sum(bool(c.typarams) for c in u.all_types), "inner classes": lambda u: sum(c.outer is not None for c in u.all_types), "finalizers": lambda u: sum(m.name == "finalize" and not m.params for m in u.methods),
        "static blocks": lambda u: sum(len(c.inits) for c in u.all_types), "ternary": lambda u: count(u, "Cond"), "unicode escapes": lambda u: len(re.findall(r"\\u+[0-9a-fA-F]{4}", u.source)), "virtual threads": lambda u: len(re.findall(r"ofVirtual\(|startVirtualThread|VirtualThreadPerTask", u.source)), "varargs": lambda u: sum(p.varargs for m in u.methods for p in m.params)}


def count(u, kind):
    return sum(len(nodes(m, kind)) for m in u.methods if m.body is not None)


def load():
    """({package: {names, risk, test}}, {word: {...}}, [(prefix, row)])"""
    packages, words, others, section = {}, {}, [], ""
    with open(PAGE, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = line[3:].strip()
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
            if len(cells) < 3 or cells[0].startswith("---") or cells[0] in ("Element", "Package"):
                continue
            row = {"section": section, "risk": html.unescape(cells[1]), "test": html.unescape(cells[2])}
            if len(cells) == 5:
                packages[cells[0].strip("`")] = dict(row, names={re.match(r"[\w$]+", x.strip())[0] for x in cells[4].split(",")}, java=cells[3])
            elif section in ("Keywords", "Language features"):
                for w in re.findall(r"`([^`]+)`", cells[0]):
                    words[w] = row
            elif section.startswith(("Enterprise", "Plant")):
                others += [(w, row) for w in re.findall(r"`([^`]+)`", cells[0])]
    return packages, words, others


def offered(version, home):
    """Every public type of this Java: {(package, name)}"""
    if version >= 11:
        p = subprocess.run([prove.tool(home, "java"), os.path.join(HERE, "runner", "ListTypes.java")], capture_output=True, text=True, env=prove.clean(home))
        return {tuple(x.split()[1:]) for x in p.stdout.splitlines() if x.count(" ") == 2}
    import zipfile

    import classes
    out = set()
    for b, _, fs in os.walk(os.path.join(home, "jre", "lib")):
        for n in fs:
            if n.endswith(".jar") and (n in ("rt.jar", "jce.jar", "jsse.jar") or b.endswith("ext")):
                with zipfile.ZipFile(os.path.join(b, n)) as z:
                    for e in z.namelist():
                        if e.endswith(".class") and "$" not in e and e.startswith(("java/", "javax/", "org/w3c/", "org/xml/", "org/omg/", "org/ietf/")) and classes.Class(z.read(e)).flags & 1:
                            out.add(tuple(e[:-6].replace("/", ".").rsplit(".", 1)))
    return out


def self_check(java=None):
    packages, words, others = load()
    bad = [f"keyword {w}" for w in sorted(RESERVED - set(words))] + [f"language feature {w}" for w in SEEN if w not in words]
    known = sum(len(p["names"]) for p in packages.values())
    print(f"{len(packages)} packages with {known} public types, {len(words)} keywords and language features, and {len(others)} outside packages classified")
    homes = {java: prove.pick(java)[1]} if java else prove.homes()
    if not homes or None in homes.values():
        print("No Java development kit was found, so the class names were not compared.", file=sys.stderr)
        return 2
    for version, home in homes.items():
        here = offered(int(version), home)
        if not here:
            print(f"Java {version} did not answer", file=sys.stderr)
            return 2
        new = [f"{p}.{n}" for p, n in sorted(here) if p not in packages or n not in packages[p]["names"]]
        print(f"Java {version}: {len(here)} public types compared, {len(new)} not listed")
        bad += new
    for b in bad:
        print(f"NOT CLASSIFIED {b}")
    return 1 if bad else 0


def survey(root):
    packages, words, others = load()
    _, units, problems = scan.read_project(os.path.abspath(root))
    mine = {u.package for u in units} | {c.name for u in units for c in u.all_types}
    used, outside, features, plant = collections.defaultdict(collections.Counter), collections.Counter(), collections.Counter(), collections.defaultdict(collections.Counter)
    lang = packages["java.lang"]["names"]
    for u in units:
        code = re.sub(r'"(?:\\.|[^"\\\n])*"|/\*.*?\*/|//[^\n]*', " ", u.source, flags=re.S)
        ids = collections.Counter(re.findall(r"[A-Za-z_]\w*", code))
        for full, static, star, _ in u.imports:
            full = full.rsplit(".", 1)[0] if static and not star else full
            package, _, name = (full, "", "") if star and not static else full.rpartition(".")
            while package not in packages and name and package.rpartition(".")[0] in packages:        # Map.Entry
                package, _, name = package.rpartition(".")
            if package in packages:
                for n in [name] if name else packages[package]["names"] & ids.keys():
                    used[package][n] += max(1, ids[n] - 1)
            elif package not in mine:
                home = next((w for w, _ in sorted(others, key=lambda x: -len(x[0])) if (full + ".").startswith(w + ".")), None)
                (plant[home] if home else outside)[full] += 1
        for n in lang & ids.keys() - mine:
            used["java.lang"][n] += ids[n]
        for m in re.finditer(r"\b((?:java|javax|com\.sun|jdk)(?:\.[a-z]\w*)+)\.([A-Z]\w*)", re.sub(r"(?m)^\s*(import|package)\b[^\n]*", "", code)):
            if m[1] in packages:
                used[m[1]][m[2]] += 1
        for w in RESERVED & ids.keys():
            features[w] += ids[w]
        for w, look in SEEN.items():
            n = look(u)
            if n:
                features[w] += n
    rows = dict(others)
    return {"files": len(units), "methods": sum(len(u.methods) for u in units), "not_scanned": problems,
            "library": [{"package": p, "risk": packages[p]["risk"], "test": packages[p]["test"], "java": packages[p]["java"], "used": dict(c.most_common())} for p, c in sorted(used.items(), key=lambda x: (-sum(x[1].values()), x[0]))],
            "frameworks_and_plant": [{"package": p, "risk": rows[p]["risk"], "test": rows[p]["test"], "used": dict(c.most_common())} for p, c in sorted(plant.items())],
            "outside": dict(outside.most_common()), "language_features": dict(features.most_common())}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--java", help="only this Java version, such as 21")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        if a.self_check:
            return self_check(a.java)
        if not a.target:
            ap.error("give a target or --self-check")
        r = survey(a.target)
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    print(f"{r['files']} files, {r['methods']} methods")
    for x in r["library"] + r["frameworks_and_plant"]:
        gone = f"  (Java {x['java']})" if x.get("java", "all") not in ("all",) else ""
        print(f"  {x['package']:<30} {sum(x['used'].values()):>5} uses{gone}  {', '.join(list(x['used'])[:8])}\n{'':<32}test: {x['test']}")
    if r["outside"]:
        print("  Classes from outside this project that are not on the page: " + ", ".join(list(r["outside"])[:25]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
