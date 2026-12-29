#!/usr/bin/env python3
"""Map everything a C# or .NET project uses against the full language surface.

  python3 surface.py TARGET [--out surface.json]      library types, language features and outside packages in use
  python3 surface.py --self-check                     every public type of the .NET versions on this computer is classified

The surface is references/language-surface.md: every keyword, language feature and namespace of .NET Framework 2.0 to 4.8.1
and .NET Core 2.1 to .NET 11, web, plant and device packages, and build files, with the risk and what to test. The names of
the types stand in references/public-types.txt. TARGET can also hold compiled files: what they use is read without running them.
Exit codes: 0 = done, 1 = something is not classified, 2 = error.
"""
import argparse
import collections
import html
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import assemblies   # noqa: E402
import scan         # noqa: E402
import sdk          # noqa: E402
from cslook import code_of, nodes       # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "..", "references", "language-surface.md")
TYPES = os.path.join(HERE, "..", "references", "public-types.txt")
RESERVED = set("abstract as base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly ref return sbyte sealed short sizeof stackalloc static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using virtual void volatile while "
               "add alias allows and ascending async await by closed descending equals extension field file from get global group init into join let managed nameof not notnull on or orderby partial record remove required scoped select set union unmanaged value when where with yield dynamic var nint nuint safe".split())
# parts of .NET that no program is meant to use
INNER = re.compile(r"(^|\.)Internal(\.|$)|^(Microsoft\.CodeAnalysis|Remotion|Accessibility|UIAutomationClientsideProviders|IEHost|XamlGeneratedNamespace|Microsoft_VsaVb|Microsoft\.DotNet\.PlatformAbstractions|Mono|Interop|FxResources|SR|MS|Novell|Commons|Cairo|RabbitMQ|IBM|ByteFX|ICSharpCode|Mainsoft|NUnit)(\.|$)|Analyzers?\b|^$")
SEEN = {"lambda": lambda u: count(u, "Lambda"), "LINQ": lambda u: count(u, "Query") + len(re.findall(r"using System\.Linq\b", u.source)), "pattern matching": lambda u: count(u, "InstanceOf"), "switch expressions": lambda u: count(u, "SwitchExpr"), "tuples": lambda u: count(u, "Tuple"), "string interpolation": lambda u: count(u, "Interp"),
        "raw strings": lambda u: u.source.count('"""') // 2, "attributes": lambda u: sum(len(x.annos) for c in u.all_types for x in [c, *c.methods, *c.fields]), "generics": lambda u: sum(bool(c.typarams) for c in u.all_types), "finalizers": lambda u: sum(m.name == "<finalize>" for m in u.methods),
        "spans": lambda u: len(re.findall(r"\b(?:ReadOnly)?(?:Span|Memory)<", u.source)), "conditional compilation": lambda u: len(re.findall(r"(?m)^\s*#\s*if\b", u.source)), "nullable reference types": lambda u: len(re.findall(r"(?m)^\s*#\s*nullable\b", u.source)), "source generators": lambda u: len(re.findall(r"\[(?:GeneratedRegex|LoggerMessage|JsonSerializable|LibraryImport)\b", u.source)),
        "unsafe code": lambda u: len(re.findall(r"\bunsafe\b", code_of(u))), "async streams": lambda u: len(re.findall(r"\bawait\s+foreach\b|IAsyncEnumerable<", u.source)), "iterators": lambda u: len(re.findall(r"\byield\s+(?:return|break)\b", code_of(u))), "local functions": lambda u: sum(m.outer is not None for m in u.methods)}


def count(u, kind):
    return sum(len(nodes(m, kind)) for m in u.methods if m.body is not None)


def load():
    """({namespace pattern: row}, {word: row}, [(package, row)], {type: row}, {namespace: {type: where it exists}})"""
    spaces, words, others, special, section = {}, {}, [], {}, ""
    with open(PAGE, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = line[3:].strip()
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
            if len(cells) != 3 or cells[0].startswith("---") or cells[0] in ("Element", "Namespace", "Type", "File"):
                continue
            row = {"section": section, "risk": html.unescape(cells[1]), "test": html.unescape(cells[2])}
            to = spaces if section.startswith("Library: ") else words if section in ("Keywords", "Language features") else special if section == "Types that need care" else None
            for w in re.findall(r"`([^`]+)`", cells[0]):
                if to is not None:
                    to[w] = row
                elif not section.startswith("Build files"):
                    others.append((w, row))
    types = collections.defaultdict(dict)
    with open(TYPES, encoding="utf-8") as fh:
        for line in fh:
            if " | " in line and not line.startswith("#"):
                n, where, names = line.rstrip("\n").split(" | ")
                types[n].update({t: where for t in names.split()})
    return spaces, words, others, special, types


def rule(spaces, namespace):
    """The row of the longest name that fits: X, or X.* for X and everything below it."""
    parts = namespace.split(".")
    if namespace in spaces:
        return namespace
    for i in range(len(parts), 0, -1):
        if ".".join(parts[:i]) + ".*" in spaces:
            return ".".join(parts[:i]) + ".*"
    return None


def installed():
    """[(name, files)] of the .NET versions on this computer: reference packs first, else the runtime itself."""
    out = []
    for v, r, folder in sdk.runtimes():
        line = ".".join(v.split(".")[:2])
        out.append((f".NET {line}", sdk.references(line, web=True)))
    if sdk.mono()[0]:
        out.append(("Mono, with the interface of .NET Framework", sdk.old_references()))
    if sdk.framework():
        out.append((".NET Framework", sdk.old_references(sdk.framework())))
    return out


def self_check():
    spaces, words, others, special, types = load()
    bad = [f"keyword {w}" for w in sorted(RESERVED - set(words))] + [f"language feature {w}" for w in SEEN if w not in words]
    bad += [f"namespace {n}: no row says what to test" for n in sorted(types) if rule(spaces, n) is None]
    bad += [f"type {t} of the page is not in the list of types" for t in special for x in t.split(",") if x.strip().rpartition(".")[2] not in types.get(x.strip().rpartition(".")[0], ())]
    print(f"{len(types)} namespaces with {sum(map(len, types.values()))} public types, {len(words)} keywords and language features, and {len(others)} outside packages classified")
    have = installed()
    if not have:
        print("No .NET was found, so the type names were not compared.", file=sys.stderr)
        return 2
    for name, files in have:
        here = set()
        for p in files:
            try:
                with open(p, "rb") as fh:
                    here |= {(n, t.split("`")[0]) for n, t in assemblies.Assembly(fh.read()).offered if not INNER.search(n) and (not name.startswith("Mono") or re.match(r"(System|Microsoft)(\.|$)", n))}     # Mono brings libraries of others
            except (ValueError, OSError):
                continue
        new = sorted(f"{n}.{t}" for n, t in here if t not in types.get(n, ()))
        print(f"{name}: {len(here)} public types compared, {len(new)} not listed")
        bad += new
        if not here:
            bad.append(f"{name} gave no answer")
    for b in bad:
        print(f"NOT CLASSIFIED {b}")
    return 1 if bad else 0


def survey(root):
    spaces, words, others, special, types = load()
    base, units, problems = scan.read_project(os.path.abspath(root))
    mine = {c.name for u in units for c in u.all_types}
    used, outside, features, packages = collections.defaultdict(collections.Counter), collections.Counter(), collections.Counter(), collections.defaultdict(collections.Counter)

    def take(namespace, names, n=1):
        for t in names:
            used[namespace][t] += n

    def foreign(full):
        home = next((w for w, _ in sorted(others, key=lambda x: -len(x[0])) if (full + ".").startswith(w + ".")), None)
        (packages[home] if home else outside)[full] += 1
    spots = {x for u in units for x in re.findall(r"\bnamespace\s+([\w.]+)", u.source)}
    for u in units:
        ids = collections.Counter(re.findall(r"[A-Za-z_]\w*", code_of(u)))
        for item in u.imports:
            full = str(item[0]).split("=")[-1].strip().replace("global::", "")
            if full in types:
                take(full, types[full].keys() & ids.keys() - mine)
            elif full.rpartition(".")[0] in types and full.rpartition(".")[2] in types[full.rpartition(".")[0]]:
                take(full.rpartition(".")[0], [full.rpartition(".")[2]])
            elif not any(full == s or s.startswith(full + ".") or full.startswith(s + ".") for s in spots):
                foreign(full)
        for m in re.finditer(r"\b((?:System|Microsoft)(?:\.[A-Z]\w*)*)\.([A-Z]\w*)", re.sub(r"(?m)^\s*(?:global\s+)?using\b[^\n]*", "", code_of(u))):
            if m[2] in types.get(m[1], ()):
                take(m[1], [m[2]])
        for w in RESERVED & ids.keys():
            features[w] += ids[w]
        for w, look in SEEN.items():
            n = look(u)
            if n:
                features[w] += n
    compiled = 0
    for b, dirs, fs in os.walk(base if os.path.isdir(root) else ""):
        dirs[:] = [d for d in dirs if d not in scan.SKIP_DIRS]
        for n in fs:
            if n.lower().endswith((".dll", ".exe")):
                for _, x, _ in assemblies.read(os.path.join(b, n)):
                    if x is None or not x.managed:
                        continue
                    compiled += 1
                    for t in {m.rpartition(".")[0] if m.rpartition(".")[0].rpartition(".")[2] in types.get(m.rpartition(".")[0].rpartition(".")[0], ()) else m for m in x.members}:
                        space, _, name = t.partition("`")[0].rpartition(".")
                        if name in types.get(space, ()):
                            take(space, [name])
    rows, one = dict(others), {x.strip(): row for k, row in special.items() for x in k.split(",")}
    lib = []
    for n, c in sorted(used.items(), key=lambda x: (-sum(x[1].values()), x[0])):
        row = spaces.get(rule(spaces, n)) or {"risk": "", "test": "not on the page"}
        lib.append({"namespace": n, "risk": row["risk"], "test": row["test"], "used": dict(c.most_common()), "only_framework": sorted(t for t in c if types[n][t] == "framework"), "care": {t: one[f"{n}.{t}"]["test"] for t in c if f"{n}.{t}" in one}})
    return {"files": len(units), "methods": sum(len(u.methods) for u in units), "compiled_files": compiled, "not_scanned": problems, "library": lib,
            "packages": [{"package": p, "risk": rows[p]["risk"], "test": rows[p]["test"], "used": dict(c.most_common())} for p, c in sorted(packages.items())],
            "outside": dict(outside.most_common()), "language_features": dict(features.most_common())}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        if a.self_check:
            return self_check()
        if not a.target or not os.path.exists(a.target):
            ap.error("give a target or --self-check")
        r = survey(a.target)
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    print(f"{r['files']} files, {r['methods']} methods, {r['compiled_files']} compiled files")
    for x in r["library"]:
        print(f"  {x['namespace']:<34} {sum(x['used'].values()):>5} uses  {', '.join(list(x['used'])[:8])}\n{'':<36}test: {x['test']}")
        if x["only_framework"]:
            print(f"{'':<36}only in .NET Framework: {', '.join(x['only_framework'][:10])}")
    for x in r["packages"]:
        print(f"  {x['package']:<34} {sum(x['used'].values()):>5} uses\n{'':<36}test: {x['test']}")
    if r["outside"]:
        print("  Namespaces from outside this project that are not on the page: " + ", ".join(list(r["outside"])[:25]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
