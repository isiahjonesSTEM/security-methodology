#!/usr/bin/env python3
"""Map everything a Go project uses against the full language surface.

  python3 surface.py TARGET [--out surface.json]      packages, language features, settings and outside modules in use, with the risk and what to test
  python3 surface.py --self-check                     every word, package, function and GODEBUG setting of the Go versions on this computer is classified

The surface is references/language-surface.md; the names of the standard library stand in std.txt. TARGET can also hold compiled Go programs:
the modules in them are read without running them.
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
import binaries     # noqa: E402
import gomodel      # noqa: E402
import gosdk        # noqa: E402
import scan         # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "..", "references", "language-surface.md")
NAMES = os.path.join(HERE, "std.txt")
INNER = re.compile(r"(^|/)(internal|vendor|testdata|_\w+)(/|$)|^cmd(/|$)|^runtime/_|^(gc|go/analysis)$|(^|/)astutil$")     # parts of Go that no program can use
KNOWN_LINE = 27
GODEBUG = "Settings of the running program (GODEBUG)"


def code(u):
    """The source without comments."""
    return re.sub(r'("(?:[^"\\\n]|\\.)*"|`[^`]*`)|//[^\n]*|/\*.*?\*/', lambda m: m[1] or " ", u.source, flags=re.S)


SEEN = {"goroutines": r"\bgo\s+[\w.(]", "closures": r"[=(,{]\s*func\s*\(", "methods with a value receiver": r"(?m)^func\s*\(\s*\w+\s+[A-Za-z]\w*(\[[^\]]*\])?\s*\)", "embedded types": r"(?m)^\t+\*?([a-z]\w*\.)?[A-Z]\w*\s*(`[^`]*`)?$", "type assertions": r"\.\((?!type\))[\w.*\[\]{} ]+\)", "type switches": r"\.\(type\)",
        "generics": r"(?m)^(func|type)\s*(\([^)]*\)\s*)?\w+\[[^\]]+\s", "range over functions": r"\biter\.Seq2?\[", "struct tags": r"`\w+:\"", "labels": r"(?m)^\s*[A-Za-z_]\w*:\s*$(?!\s*(case|default))", "raw strings": r"`[^`\n]*\n", "init functions": r"(?m)^func init\(\)", "dot imports": r"(?m)^\s*(import\s+)?\.\s+\"",
        "cgo": r'(?m)^\s*(import\s+)?"C"\s*$'}
COMMENTS = re.compile(r"^(//go:\w+|// \+build|//export|//nolint|// ?#nosec|//lint:ignore)\b")


def load():
    """({name: row}, {package: {name: Go version that brought it}})"""
    out, section = {}, ""
    with open(PAGE, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = line[3:].strip()
            cells = [c.strip() for c in line.split("|")[1:-1]]
            if len(cells) == 3 and not cells[0].startswith("---") and cells[0] not in ("Element", "Package", "Setting"):
                for w in re.findall(r"`([^`]+)`", cells[0]):
                    out.setdefault((section, w), {"section": section, "risk": html.unescape(cells[1]), "test": html.unescape(cells[2])})
    std, here = {}, {}
    with open(NAMES, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("= "):
                here = std[line[2:].strip()] = {}
            elif line[0] not in "#-" and line.strip():
                since = re.search(r" ~(\d+)$", line.strip())
                what = line.strip()
                m = re.match(r"(?:(?:func|type|var|const) (\w+)|method \(\*?(\w+)(?:\[[^\]]*\])?\) (\w+))", what)
                if m:
                    here.setdefault(m[1] or f"{m[2]}.{m[3]}", int(since[1]) if since else 0)
    return out, std


def section_of(rows, name):
    return {w: r for (s, w), r in rows.items() if s == name}


def self_check():
    rows, std = load()
    packages = {**section_of(rows, "Standard library"), **section_of(rows, "TinyGo")}
    settings, words, inbuilt = section_of(rows, GODEBUG), section_of(rows, "Keywords"), section_of(rows, "Built-in functions and values")
    bad = [f"keyword {w}" for w in sorted(gomodel.KEYWORDS - set(words))] + [f"language feature {w}" for w in SEEN if w not in section_of(rows, "Language features")]
    bad += [f"package {p}: no row says what to test" for p in sorted(std) if p not in packages]
    print(f"{len(rows)} names classified; {len(std)} packages with {sum(map(len, std.values()))} names in the list")
    have = gosdk.roots()
    if not have:
        print("No Go was found, so the names were not compared.", file=sys.stderr)
        return 2
    for v, line, root in have:
        src, lost, later, count, names = os.path.join(root, "src"), [], [], 0, set()
        for b, dirs, files in os.walk(src):
            rel = os.path.relpath(b, src).replace(os.sep, "/")
            dirs[:] = [d for d in dirs if d not in ("testdata", "vendor", "internal")]
            if INNER.search(rel) or not any(f.endswith(".go") and not f.endswith("_test.go") for f in files) or rel in (".", "builtin"):
                continue
            count += 1
            if rel not in packages:
                (later if line > KNOWN_LINE else lost).append(f"package {rel}")
        api = os.path.join(root, "api")
        for f in os.listdir(api) if os.path.isdir(api) else ():
            m = re.fullmatch(r"go1(?:\.(\d+))?\.txt", f)
            if m is None:
                continue
            with open(os.path.join(api, f), encoding="utf-8") as fh:
                for row in fh:
                    k = re.match(r"pkg ([^ ,]+)(?: \([^)]*\))?, (?:(?:func|type|var|const) (\w+)|method \(\*?(\w+)(?:\[[^\]]*\])?\) (\w+))", row)
                    if k and k[1] in std and "//deprecated" not in row:
                        n = k[2] or f"{k[3]}.{k[4]}"
                        names.add((k[1], n))
                        if n not in std[k[1]] and k[1] != "syscall":
                            (later if int(m[1] or 0) > KNOWN_LINE else lost).append(f"{k[1]}.{n}")
        path = os.path.join(src, "internal", "godebugs", "table.go")
        asks = set()
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                asks = set(re.findall(r'\{Name: "(\w+)"', fh.read()))
            (later if line > KNOWN_LINE else lost).extend(f"GODEBUG {x}" for x in sorted(asks - set(settings)))
        path = os.path.join(src, "builtin", "builtin.go")
        with open(path, encoding="utf-8") as fh:
            u = gomodel.parse("builtin.go", fh.read())
        own = {f.name for f in u.funcs} | set(u.types)
        lost += [f"built-in {x}" for x in sorted(own - set(inbuilt)) if not re.search(r"^(Type1?|TypeOrExpr|IntegerType|FloatType|ComplexType)$", x)]
        print(f"Go {v}: {count} packages, {len(names)} names and {len(asks)} settings compared, {len(set(lost))} not classified" + (f", {len(set(later))} newer than this page: {', '.join(sorted(set(later))[:8])}" if later else ""))
        bad += [f"Go {v}: {x}" for x in sorted(set(lost))]
    for b in bad:
        print(f"NOT CLASSIFIED {b}")
    return 1 if bad else 0


def survey(root):
    rows, std = load()
    base, units, problems = scan.read_project(os.path.abspath(root))
    outside = {w: r for (s, w), r in rows.items() if s.endswith("libraries") or s == "TinyGo" and "/" in w and "." in w}
    used, packages, strange, features, own = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter), collections.Counter(), collections.Counter(), set()
    for b, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in scan.SKIP_DIRS]
        if "go.mod" in files:
            with open(os.path.join(b, "go.mod"), encoding="utf-8", errors="replace") as fh:
                m = re.search(r"(?m)^module\s+\"?([^\s\"]+)", fh.read())
            own |= {m[1]} if m else set()

    def foreign(path, n):
        home = next((w for w in sorted(outside, key=len, reverse=True) if (path + "/").startswith(w + "/") or re.match(re.escape(w) + r"\.v\d+(/|$)", path)), None)
        (packages[home] if home else strange)[path] += n
    settings, commands = section_of(rows, GODEBUG), section_of(rows, "Settings of the go command")
    notes = set(section_of(rows, "Comments that change the program"))
    for u in units:
        text = code(u)
        for name, path in u.imports.items():
            if path in std or ("Standard library", path) in rows or ("TinyGo", path) in rows:
                hits = collections.Counter(re.findall(rf"(?<![\w.]){re.escape(name)}\.([A-Z]\w*)", text)) if name[0] != "." else collections.Counter({"(import)": 1})
                used[path].update(hits or {"(import)": 1})
            elif path != "C" and not any((path + "/").startswith(m + "/") for m in own):
                foreign(path, max(1, len(re.findall(rf"(?<![\w.]){re.escape(name)}\.", text))))
        ids = collections.Counter(re.findall(r"(?<![\w.])[a-z_]\w*", re.sub(r'"(?:[^"\\\n]|\\.)*"|`[^`]*`', '""', text)))
        for w in (gomodel.KEYWORDS | set(section_of(rows, "Built-in functions and values"))) & ids.keys():
            features[w] += ids[w]
        for w, look in SEEN.items():
            n = len(re.findall(look, text))
            if n:
                features[w] += n
        for _, c in u.comments:
            m = COMMENTS.match(c)
            if m and m[1].replace("//#", "// #") in notes:
                features[m[1].replace("//#", "// #")] += 1
        for w in settings:
            if re.search(rf"\b{w}=\w", u.source):
                features[f"GODEBUG {w}"] += 1
    compiled = []
    for b, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in scan.SKIP_DIRS]
        for f in files:
            p = os.path.join(b, f)
            rel = os.path.relpath(p, base).replace(os.sep, "/")
            if not f.endswith(".go") and binaries.looks(p):
                got = binaries.read(p)
                if got:
                    compiled.append({"file": rel, "go": got.get("go"), "modules": len(got.get("modules") or ())})
                    for m in got.get("modules") or ():
                        foreign(m["name"] if isinstance(m, dict) else m[0], 1)
            elif re.search(r"(?i)(^|/)(makefile|dockerfile[\w.]*|taskfile\.ya?ml|\.gitlab-ci\.yml|jenkinsfile)$|\.(mk|sh|service|env|ya?ml|ps1|bat|cmd)$", rel) and os.path.getsize(p) < 1 << 20:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    s = fh.read()
                for w in commands:
                    n = len(re.findall(rf"(?<![\w-]){re.escape(w)}(?![\w-])", s)) if w[0] != "-" or re.search(r"\bgo (build|test|install|run)\b", s) else 0
                    if n:
                        features[w] += n
    row = lambda p: rows.get(("Standard library", p)) or rows.get(("TinyGo", p)) or {"risk": "", "test": "not on the page"}
    where = {w: r for (s, w), r in rows.items() if s in ("Keywords", "Built-in functions and values", "Language features", "Comments that change the program", "Settings of the go command")}
    where.update({f"GODEBUG {w}": r for w, r in settings.items()})
    return {"files": len(units), "functions": sum(len(u.funcs) for u in units), "compiled_programs": compiled, "not_scanned": problems,
            "library": [{"package": p, "risk": row(p)["risk"], "test": row(p)["test"], "used": dict(c.most_common()), "newest": max([std.get(p, {}).get(n, 0) for n in c] or [0])} for p, c in sorted(used.items(), key=lambda x: (-sum(x[1].values()), x[0]))],
            "modules": [{"module": p, "risk": outside[p]["risk"], "test": outside[p]["test"], "used": dict(c.most_common())} for p, c in sorted(packages.items())],
            "outside": dict(strange.most_common()), "language_features": {w: {"uses": n, "risk": where[w]["risk"], "test": where[w]["test"]} for w, n in features.most_common() if w in where}}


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
    print(f"{r['files']} files, {r['functions']} functions, {len(r['compiled_programs'])} compiled Go programs")
    for x in r["library"]:
        print(f"  {x['package']:<28} {sum(x['used'].values()):>5} uses  {', '.join(list(x['used'])[:8])}" + (f"  (needs Go 1.{x['newest']})" if x["newest"] else "") + f"\n{'':<30}test: {x['test']}")
    for x in r["modules"]:
        print(f"  {x['module']:<44} {sum(x['used'].values()):>5} uses\n{'':<30}test: {x['test']}")
    tests = collections.OrderedDict()
    for w, x in r["language_features"].items():
        tests.setdefault(x["test"], []).append(f"{w} ({x['uses']})")
    print("Language, comments and settings")
    for t, ws in tests.items():
        print(f"  {', '.join(ws)}\n{'':<30}test: {t}")
    if r["outside"]:
        print("  Modules that are not on the page; look at what they do: " + ", ".join(list(r["outside"])[:25]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
