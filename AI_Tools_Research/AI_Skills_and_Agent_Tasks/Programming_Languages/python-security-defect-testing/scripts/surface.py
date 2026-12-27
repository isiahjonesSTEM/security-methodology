#!/usr/bin/env python3
"""Map the whole Python language surface a project uses, not only the known-bad parts.

  python3 surface.py PATH [--out surface.json]     what the code touches, by risk area
  python3 surface.py --self-check                  is every module, builtin and syntax node of this
                                                   Python version in references/language-surface.md?

Exit codes: 0 = done, 1 = something is not classified, 2 = error.
"""
import argparse
import ast
import builtins
import collections
import importlib
import json
import os
import re
import sys
import warnings

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan as scanner      # noqa: E402

TABLES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "references", "language-surface.md")
OS_EXEC = re.compile(r"^(system|popen|startfile|exec|spawn|posix_spawn)")
OS_CONC = re.compile(r"^(fork|kill|wait|register_at_fork)")
OS_SYS = re.compile(r"^(set|get|umask|environ|putenv|unsetenv|uname|cpu|nice|sched|sysconf|chroot)")


def standard_library():
    """Python 3.10 and later say it themselves. Before that, it is what stands in the folder of the standard library."""
    if hasattr(sys, "stdlib_module_names"):
        return set(sys.stdlib_module_names)
    import sysconfig
    home, out = sysconfig.get_paths()["stdlib"], set(sys.builtin_module_names)
    for folder in (home, os.path.join(home, "lib-dynload")):
        for f in os.listdir(folder) if os.path.isdir(folder) else []:
            name = f.split(".")[0]
            if f.endswith((".py", ".so", ".pyd")) or os.path.exists(os.path.join(folder, f, "__init__.py")):
                out.add(name)
    return out - {"site-packages", "xxsubtype", "sitecustomize", "usercustomize"}


STDLIB = standard_library()


def load_tables():
    out, section = {"modules": {}, "builtins": {}, "syntax": {}, "hooks": {}}, None
    heads = {"## Standard library modules": "modules", "## Builtins": "builtins", "## Syntax": "syntax",
             "## Hooks that run without being called": "hooks"}
    with open(TABLES, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = heads.get(line.strip())
            elif section and line.startswith("| ") and not line.startswith(("| Module |", "| Builtins |",
                                                                            "| Syntax nodes |", "| Hook |")):
                names, areas, test = (c.strip() for c in line.strip().strip("|").split(" | ", 2))
                keys = [names] if section == "modules" else re.split(r"[ ,]+", names.replace("`", ""))
                for k in keys:
                    out[section][k] = {"areas": areas.split(), "test": test}
    return out


def self_check():
    t, missing = load_tables(), []
    std = {m for m in STDLIB if not m.startswith("_")}
    missing += [f"module {m}" for m in sorted(std - set(t["modules"]))]
    names = {b for b in dir(builtins) if b != "_"}
    exceptions = {b for b in names if isinstance(getattr(builtins, b), type)
                  and issubclass(getattr(builtins, b), BaseException)}
    missing += [f"builtin {b}" for b in sorted(names - exceptions - set(t["builtins"]))]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        nodes = {n for n in dir(ast) if isinstance(getattr(ast, n), type) and issubclass(getattr(ast, n), ast.AST)}
    nodes = {n for n in nodes if not n.startswith("_")}
    missing += [f"syntax {n}" for n in sorted(nodes - set(t["syntax"]))]
    functions = 0
    for m in sorted(std - {"antigravity", "this", "idlelib", "turtledemo", "test"}):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                functions += sum(callable(getattr(importlib.import_module(m), n, None))
                                 for n in dir(importlib.import_module(m)) if not n.startswith("_"))
        except Exception:       # modules of other operating systems cannot be imported here
            pass
    print(f"Python {sys.version.split()[0]}: {len(std)} public modules with {functions} public functions and classes "
          f"importable here, {len(names - exceptions)} builtins, {len(nodes)} syntax nodes")
    for m in missing:
        print(f"NOT CLASSIFIED  {m}")
    print("every one is classified" if not missing else f"{len(missing)} not classified")
    return 1 if missing else 0




def areas_of(module, name, tables):
    if module in ("os", "posix", "nt"):
        fn = name.split(".")[1] if "." in name else ""
        return ["EXEC"] if OS_EXEC.match(fn) else ["CONC"] if OS_CONC.match(fn) else \
            ["SYS"] if OS_SYS.match(fn) else ["FILE"]
    return tables["modules"][module]["areas"]


def survey(root):
    tables = load_tables()
    base = os.path.abspath(root) if os.path.isdir(root) else os.path.dirname(os.path.abspath(root))
    files = list(scanner.python_files(os.path.abspath(root)))
    local = {os.path.relpath(f, base).split(os.sep)[0].removesuffix(".py") for f in files}
    local |= {os.path.basename(f).removesuffix(".py") for f in files} | \
        {os.path.basename(os.path.dirname(f)) for f in files if f.endswith("__init__.py")}
    uses, outside, hooks = collections.defaultdict(list), collections.defaultdict(set), collections.defaultdict(list)
    dynamic, skipped, unknown = [], [], collections.defaultdict(set)
    for path in files:
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
            tree = ast.parse(raw)
            s = scanner.Scanner(rel, "")
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    s.visit_Import(n)
                elif isinstance(n, ast.ImportFrom) and not n.level:
                    s.visit_ImportFrom(n)
        except (SyntaxError, ValueError, OSError, RecursionError) as exc:
            skipped.append({"file": rel, "reason": str(exc)})
            continue
        for n in ast.walk(tree):
            roots = []
            if isinstance(n, ast.Import):
                roots = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom) and not n.level and n.module:
                roots = [n.module]
            for r in roots:
                top = r.split(".")[0]
                if top in local or top == "__future__":
                    continue
                if top in tables["modules"]:
                    uses[(top, r)].append((rel, n.lineno))
                elif top in STDLIB:
                    unknown[top].add(rel)
                else:
                    outside[top].add(rel)
            if isinstance(n, ast.Call):
                name = s.dotted(n.func)
                if name:
                    top = name.split(".")[0]
                    if top in tables["modules"] and top in {v.split(".")[0] for v in s.alias.values()} and "." in name:
                        uses[(top, name)].append((rel, n.lineno))
                    elif name in tables["builtins"]:
                        uses[("builtins", name)].append((rel, n.lineno))
                elif not isinstance(n.func, ast.Attribute):
                    dynamic.append({"file": rel, "line": n.lineno})
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in tables["hooks"]:
                hooks[n.name].append(f"{rel}:{n.lineno}")
    rows = []
    for (module, name), where in sorted(uses.items()):
        a = tables["builtins"][name]["areas"] if module == "builtins" else areas_of(module, name, tables)
        test = tables["builtins"][name]["test"] if module == "builtins" else tables["modules"][module]["test"]
        rows.append({"module": module, "name": name, "areas": a, "what_to_test": test, "count": len(where),
                     "where": [f"{f}:{n}" for f, n in where[:50]]})
    return {"files": len(files) - len(skipped), "not_read": skipped, "uses": rows,
            "third_party": {k: sorted(v) for k, v in sorted(outside.items())},
            "hooks_defined": dict(hooks), "calls_that_cannot_be_named": dynamic,
            "not_classified": {k: sorted(v) for k, v in unknown.items()}}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.self_check:
        return self_check()
    if not a.path or not os.path.exists(a.path):
        ap.error("give an existing PATH, or --self-check")
    r = survey(a.path)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    area = collections.defaultdict(lambda: [0, set()])
    for u in r["uses"]:
        for x in u["areas"]:
            area[x][0] += u["count"]
            area[x][1].add(u["module"])
    print(f"{r['files']} files, {len({u['module'] for u in r['uses']})} standard modules, "
          f"{len(r['third_party'])} other packages, {len(r['hooks_defined'])} kinds of automatic hook")
    for k, (n, mods) in sorted(area.items(), key=lambda x: -x[1][0]):
        print(f"  {k:<7} {n:>6} uses  {', '.join(sorted(mods)[:9])}{' ...' if len(mods) > 9 else ''}")
    print("  other packages: " + (", ".join(r["third_party"]) or "none"))
    for k, v in r["not_classified"].items():
        print(f"NOT CLASSIFIED  {k} in {', '.join(v)}")
    for n in r["not_read"]:
        print(f"NOT READ  {n['file']}: {n['reason']}")
    return 1 if r["not_classified"] or r["not_read"] else 0


if __name__ == "__main__":
    sys.exit(main())
