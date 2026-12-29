#!/usr/bin/env python3
"""Map everything a Visual Basic project uses against the full language surface.

  python3 surface.py TARGET [--out surface.json]      statements, functions, objects, controls, Windows calls and products in use
  python3 surface.py --self-check                     every word the reader knows and every name of the .NET runtime library is classified

The surface is references/language-surface.md, with the risk and what to test for each name.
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
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import look         # noqa: E402
import prove        # noqa: E402
import sdk          # noqa: E402
import vbapi        # noqa: E402
import vbfiles      # noqa: E402
import vbmodel      # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "..", "references", "language-surface.md")
# what the reader knows beside plain words
JOINED = {"cvdate", "asc0", "getelementsbyname0", "error"}


def load():
    """{name in small letters: (section, risk, test, as written)}"""
    out, section = {}, ""
    with open(PAGE, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = line[3:].strip()
            cells = [c.strip() for c in line.split("|")[1:-1]]
            if len(cells) == 3 and not cells[0].startswith("---") and cells[0] not in ("Element", "File"):
                for w in re.findall(r"`([^`]+)`", cells[0]):
                    out.setdefault(w.lower(), (section, html.unescape(cells[1]), html.unescape(cells[2]), w))
    return out


def runtime_names():
    """[(type, name)] of the runtime library of Visual Basic .NET on this computer, or None."""
    if not sdk.compilers() or not sdk.runtimes():
        return None
    version, root, program = sdk.compilers()[0]
    run, r, folder = sdk.runtimes()[0]
    core = os.path.join(folder, "Microsoft.VisualBasic.Core.dll")
    if not os.path.exists(core):
        return None
    with tempfile.TemporaryDirectory(prefix="vbnames") as tmp:
        exe = os.path.join(tmp, "names.dll")
        problem = prove.csc(root, program, ["/target:exe", *["/r:" + p for p in sdk.references(".".join(run.split(".")[:2]))]], [os.path.join(HERE, "runner", "Names.cs")], exe)
        if problem:
            raise OSError(problem)
        prove.config(os.path.join(tmp, "names.runtimeconfig.json"), run, False)
        said = subprocess.run([sdk.host(r), "exec", exe, core], capture_output=True, text=True, env=prove.clean(HOME=tmp)).stdout
    return [tuple(x.split(" ", 1)) for x in said.split("\n") if " " in x]


def self_check():
    known = load()
    words = set(vbmodel.MODS) | set(vbmodel.CASTS) | set(vbmodel.LEVEL) | vbmodel.CLAUSE | vbmodel.AMBIGUOUS | vbmodel.WORDS_NOT_NAMES | {s.low[2:] if hasattr(s, "low") else s[2:] for s in dir(vbmodel.Parser) if s.startswith("s_")}
    words = {w for w in words if re.fullmatch(r"[a-z]\w*", w)} - {"redim_", "dim", "protected", "expression", "assign"} | set(vbapi.NUMBER) - {"tickcount", "indexof"}
    bad = sorted(f"word {w}" for w in words - set(known) - JOINED - {"dim", "protected"})
    print(f"{len(known)} names classified, {len(words)} words of the reader compared, {len(bad)} not classified")
    names = runtime_names()
    if names is None:
        print("No .NET SDK was found, so the runtime library was not compared.", file=sys.stderr)
        code = 2
    else:
        code = 0
        lost = sorted({f"{t}.{n}" for t, n in names if t != "type" and t not in ("Constants", "ControlChars") and n.lower() not in known and t != "SpecialDirectories"})
        print(f"runtime library of Visual Basic .NET: {len({n for t, n in names if t != 'type'})} names compared, {len(lost)} not classified")
        bad += lost
    for b in bad:
        print(f"NOT CLASSIFIED {b}")
    return 1 if bad else code


def survey(root):
    known, found = load(), vbfiles.read(os.path.abspath(root))[1]
    used, strange, kinds = collections.defaultdict(collections.Counter), collections.Counter(), collections.Counter()
    for u in found.units:
        look.link(u)
        kinds[{"vb6": "Visual Basic 6", "vba": "VBA", "vbs": "VBScript", "vbnet": "Visual Basic .NET", "basic": "Basic of a product"}[u.dialect]] += 1
        own = {p.low for x in found.units for p in x.procs} | {t.low for x in found.units for t in x.types}
        text = "\n".join(s for n, s in enumerate(u.source.split("\n"), 1) if n in u.read_lines or not u.read_lines)
        text = re.sub(r"'[^\n]*", "", re.sub(r'"([^"\n]*)"', lambda m: " " + m[1] + " " if re.fullmatch(r"[\w.]+", m[1]) else " ", text))
        for m in re.finditer(r"#?[^\W\d]\w*(?:\.[^\W\d]\w*)*", text):
            parts = m[0].lower().split(".")
            for i in range(len(parts)):
                whole = ".".join(parts[i:i + 2])
                hit = whole if len(parts) > i + 1 and whole in known else parts[i] if parts[i] in known else None
                if hit and not (hit in own and i == 0):
                    section, _, _, name = known[hit]
                    used[section][name] += 1
        for t in u.types:
            for d in t.declares:
                if d.low not in known and re.sub(r"[aw]$", "", d.low) not in known:
                    strange[f"Declare {d.name} Lib {d.lib}"] += 1
        for kind, *_ in u.controls.values():
            hit = known.get(kind.rsplit(".", 1)[-1].lower())
            if hit:
                used[hit[0]][hit[3]] += 1
            elif kind.lower() not in ("vb.form", "class", "vb.mdiform", "vb.menu", "vb.line", "vb.shape", "vb.usercontrol"):
                strange[f"control {kind}"] += 1
        for p in u.procs:
            for e in look.nodes(p, "Call"):
                if e.low == "createobject" and e.args and isinstance(look.const(e.args[0]), str) and look.const(e.args[0]).lower() not in known and look.const(e.args[0]).split(".")[0].lower() not in known:
                    strange[f"CreateObject {look.const(e.args[0])}"] += 1
    rows = {k.lower(): v for k, v in known.items()}
    out = []
    for section, names in used.items():
        tests = collections.OrderedDict()
        for n, c in names.most_common():
            tests.setdefault(rows[n.lower()][2], []).append((n, c))
        out.append({"section": section, "names": dict(names.most_common()), "tests": [{"names": [n for n, _ in x], "uses": sum(c for _, c in x), "risk": rows[x[0][0].lower()][1], "test": t} for t, x in tests.items()]})
    return {"files": len(found.units), "dialects": dict(kinds), "not_read": found.problems, "surface": out, "not_on_the_page": dict(strange.most_common())}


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
    print(f"{r['files']} files: " + ", ".join(f"{n} {k}" for k, n in r["dialects"].items()))
    for x in r["surface"]:
        print(x["section"])
        for t in sorted(x["tests"], key=lambda t: -t["uses"]):
            print(f"  {t['uses']:>5}  {', '.join(t['names'][:10])}\n{'':<9}test: {t['test']}")
    if r["not_on_the_page"]:
        print("Parts from outside that are not on the page: " + ", ".join(list(r["not_on_the_page"])[:25]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
