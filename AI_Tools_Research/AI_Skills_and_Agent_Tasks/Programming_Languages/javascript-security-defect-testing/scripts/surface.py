#!/usr/bin/env python3
"""Map everything a JavaScript or TypeScript project uses against the full language surface.

  python3 surface.py TARGET [--out surface.json]      objects, modules, language features and packages in use
  python3 surface.py --self-check [--node 24]         every public name of the Node.js on this machine is classified

The surface is references/language-surface.md: every keyword, language feature, built-in object, module of Node.js and
browser interface, with frameworks, plant packages and build files, and for each the risk and what to test.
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
import flow         # noqa: E402
import prove        # noqa: E402
import scan         # noqa: E402
from jslook import walk     # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "..", "references", "language-surface.md")
RESERVED = set("break case catch class const continue debugger default delete do else enum export extends false finally for function if import in instanceof new null return super switch this throw true try typeof var void while with yield "
               "let static async await of get set as from using implements interface package private protected public arguments eval".split())
# language features found in the source, by a pattern or by the parser
SEEN = {"==": r"[^=!<>]==[^=]", "!=": r"!=[^=]", "BigInt": r"\b\d+n\b|\bBigInt\(", "template literals": "Tpl", "regular expressions": "Rx", "optional chaining": r"\?\.[\w\[(]", "nullish coalescing": r"\?\?[^=]", "??=": r"\?\?=|\|\|=|&&=", "spread": "Spread", "top-level await": None, "Proxy": r"\bnew Proxy\(",
        "decorators": r"(?m)^\s*@[A-Za-z][\w.]*(\(|\s*$)", "JSX": "Jsx", "any": r":\s*any\b|\bas any\b|<any>", "as": r"\bas\s+(?!const\b)[A-Z{\[(]\w*", "@ts-ignore": r"@ts-(ignore|expect-error|nocheck)", "JSON": r"\bJSON\.", "__proto__": r"\b__proto__\b", "workers": r"\bnew (Shared)?Worker\(", "Atomics": r"\bAtomics\.", "with": None, "octal": r"(?<![\w.\"'])0[0-7]+\b(?!\.)"}


def cells(line):
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line)[1:-1]]


def load():
    """({module: row}, {object: row}, [browser area], {word: row}, {package: row})"""
    modules, objects, browser, words, packages, section = {}, {}, [], {}, {}, ""
    with open(PAGE, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = line[3:].strip()
            if not line.startswith("|") or line.startswith(("|---", "| Element |", "| Name |", "| File |", "| Edition |")):
                continue
            c = cells(line)
            row = {"section": section, "risk": c[1], "test": c[2]}
            if len(c) == 5:
                row.update(node=c[3], names={x.strip().split(" (")[0] for x in c[4].split(",")} - {"(value)"})
                if section == "Browser":
                    browser.append((c[0], row))
                else:
                    (modules if section.startswith("Modules") else objects)[c[0].strip("`")] = row
            elif section in ("Keywords", "Language features", "TypeScript"):
                words.update({w.strip('"'): row for w in re.findall(r"`([^`]+)`", c[0])})
            elif section in ("Other platforms", "Frameworks and packages", "Plant and device packages", "Build and settings files"):
                packages.update({w: row for w in re.findall(r"`([^`]+)`", c[0])})
    return modules, objects, browser, words, packages


def offered(home):
    p = subprocess.run([home, os.path.join(HERE, "runner", "names.js")], capture_output=True, text=True, timeout=60)
    return json.loads(p.stdout) if p.returncode == 0 else None


def self_check(version=None):
    modules, objects, browser, words, packages = load()
    bad = [f"keyword {w}" for w in sorted(RESERVED - set(words))] + [f"language feature {w}" for w in SEEN if w not in words]
    print(f"{len(words)} keywords and language features, {len(objects)} built-in objects with {sum(len(o['names']) for o in objects.values())} names, {len(modules)} modules of Node.js with "
          f"{sum(len(m['names']) for m in modules.values())} names, {sum(len(r['names']) for _, r in browser)} browser names, and {len(packages)} packages, platforms and files classified")
    homes = prove.homes()
    if version:
        homes = {k: v for k, v in homes.items() if str(k).split(".")[0] == str(version).split(".")[0]}
    if not homes:
        print("No Node.js was found, so the names were not compared.", file=sys.stderr)
        return 2
    for v, home in homes.items():
        here = offered(home)
        if here is None:
            print(f"Node.js {v} did not answer", file=sys.stderr)
            return 2
        new, count = [], 0
        for kind, known in (("modules", modules), ("globals", objects)):
            for name, keys in here[kind].items():
                count += 1 + len(keys)
                if name not in known:
                    new.append(f"{kind[:-1]} {name}")
                else:
                    new += [f"{name}.{k}" for k in sorted(set(keys) - known[name]["names"])]
        print(f"Node.js {v}: {count} names compared, {len(new)} not listed")
        bad += new
    for b in bad:
        print(f"NOT CLASSIFIED {b}")
    return 1 if bad else 0


def home_of(source):
    parts = source.split("/")
    return "/".join(parts[:2]) if source.startswith("@") else parts[0]


def survey(root):
    modules, objects, browser, words, packages = load()
    _, units, problems, flows, _ = scan.read_project(os.path.abspath(root))
    flow.Project(units)
    used, outside, features, known, pages = collections.defaultdict(collections.Counter), collections.Counter(), collections.Counter(), collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    globals_ = collections.defaultdict(collections.Counter)
    where = {n: area for area, r in browser for n in r["names"]}
    for u in units:
        for s in sources(u):
            name = s[5:] if s.startswith("node:") else s
            if name in modules:
                used[name]["(loaded)"] += 1
            elif not s.startswith((".", "/", "#")) and not re.match(r"https?:", s):
                base = home_of(s)
                (known[base] if base in packages else outside)[s] += 1
        for n in walk(u.tree, "Call", "New", "Mem"):
            full = u.look.cname(n.f if n.k in ("Call", "New") else n)
            if not full:
                continue
            base, _, name = full.partition(".")
            name = name.split(".")[0]
            if base in modules and name in modules[base]["names"]:
                used[base][name] += 1
            elif base in objects and name in objects[base]["names"]:
                globals_[base][name] += 1
            elif base in packages and base not in modules and n.k != "Mem":
                known[base][full] += 1
        code = u.text
        declared = set(re.findall(r"\b(?:const|let|var|function|class|import|interface|type)\s+\{?\s*(\w+)", code))
        page = re.search(r"\b(document|window|globalThis\.document)\.", code)
        ids = collections.Counter(re.findall(r"(?<![\w$.\"'])[A-Za-z_$][\w$]*", re.sub(r"'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"", "''", code)))
        for w, c in ids.items():
            if w in RESERVED:
                features[w] += c
            elif w in declared:
                continue
            elif w in objects and not globals_[w]:
                globals_[w]["(used)"] += c
            elif w in where and u.host != "node-red" and (w[0].isupper() or page and w not in ("length", "name", "event", "status", "open", "close", "stop", "parent", "self", "top")):
                pages[where[w]][w] += c
        for w, look in SEEN.items():
            if look:
                c = sum(1 for _ in walk(u.tree, look)) if re.fullmatch(r"[A-Z][a-z]+", look) else len(re.findall(look, u.raw if w == "@ts-ignore" else code))
                if c:
                    features[w] += c
    rows = dict(browser)

    def out(found, table):
        return [{"name": k, "risk": table[k]["risk"], "test": table[k]["test"], **({"node": table[k]["node"]} if "node" in table[k] else {}), "used": dict(c.most_common(40))} for k, c in sorted(found.items(), key=lambda x: (-sum(x[1].values()), x[0])) if c]
    nodes = collections.Counter(n.get("type") for rel, (ns, _) in flows.items() for n in ns if isinstance(n, dict))
    return {"files": len(units), "functions": sum(len(u.functions) for u in units), "not_scanned": problems, "modules": out(used, modules), "objects": out(globals_, objects), "browser": out(pages, rows), "frameworks_and_plant": out(known, packages),
            "outside": dict(outside.most_common()), "language_features": dict(features.most_common()), "node_red_nodes": dict(nodes.most_common())}


def sources(u):
    """Every module this file loads."""
    got = [n.source for n in walk(u.tree, "Import", "Export") if getattr(n, "source", None)]
    got += re.findall(r"\b(?:require|import)\(\s*['\"]([^'\"]+)['\"]\s*\)", u.raw)
    return [s if isinstance(s, str) else getattr(s, "v", "") for s in got]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--node", help="only this version of Node.js, such as 24")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        if a.self_check:
            return self_check(a.node)
        if not a.target:
            ap.error("give a target or --self-check")
        r = survey(a.target)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    print(f"{r['files']} files, {r['functions']} functions")
    for title, key in (("Modules of Node.js", "modules"), ("Built-in objects", "objects"), ("Browser", "browser"), ("Frameworks and plant packages", "frameworks_and_plant")):
        if r[key]:
            print(f"\n{title}")
        for x in r[key][:30]:
            print(f"  {x['name']}: {', '.join(list(x['used'])[:8])}\n      risk: {x['risk']}\n      test: {x['test']}")
    if r["outside"]:
        print("\nOther packages, not classified here: " + ", ".join(list(r["outside"])[:60]))
    if r["node_red_nodes"]:
        print("\nNode-RED nodes: " + ", ".join(f"{k} ({v})" for k, v in list(r["node_red_nodes"].items())[:40]))
    print("\nLanguage features: " + ", ".join(f"{k} ({v})" for k, v in list(r["language_features"].items())[:40]))
    if r["not_scanned"]:
        print(f"\nNot read: {len(r['not_scanned'])} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
