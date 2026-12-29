#!/usr/bin/env python3
"""Prove or reject candidate defects by running small tests. The result comes from the test, not from the AI.

  python3 prove.py init --target PATH --record record.json [--dispositions FILE]
  python3 prove.py run  --target PATH --record record.json --out DIR [--node 24] [--dispositions FILE]
  python3 prove.py node                                      which versions of Node.js this machine has

init  scans the target and writes one record entry per open candidate, for the agent to fill in.
run   scans again (so no candidate can be left out), makes a private copy of the project for every step, runs each step of
      each proof in its own program, and writes results.json and report.md. The copy gets marks that note which lines ran.
      The program can only reach 127.0.0.1: a request to any other place ends the test.

Results:  confirmed       normal use works, harmless input is quiet, and the attack takes effect
          not_reproduced  normal use works and the attack has no effect
          needs_human     cannot be shown by a safe local test; the reason is recorded
          inconclusive    the test did not run properly; this never counts as a pass

Exit codes: 0 = every candidate has a result, 1 = something is inconclusive or missing, 2 = error.
"""
import argparse
import glob
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jsmodel              # noqa: E402
import marks                # noqa: E402
import deps                 # noqa: E402
import scan as scanner      # noqa: E402
from jslook import Look     # noqa: E402
from rules import INSPECTION, RULES     # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
INSPECTION = INSPECTION | {r for r in scanner.RULES if r.startswith("EXP-")} | {r for r in RULES if r.startswith(("JS-BLD-", "JS-PKG-", "JS-RUN-"))}
NO_PROOF = {"intentional": "The code does this on purpose; a person decides if that is acceptable",
            "inspection": "Visible in the source, package file, setting or bundle; no test needed to see it",
            "needs_equipment": "Needs a gateway, controller, panel, phone, license or a live service that is not available",
            "unsafe_to_test": "A test could cause harm"}
TEXT_FIELDS = ("input_source", "impact")
LEAVE = {".git", ".hg", ".svn", "coverage", ".next", ".nuxt", ".cache"}
WINDOWS = {k: os.environ[k] for k in ("SYSTEMROOT", "PATH", "TEMP", "TMP") if k in os.environ} if os.name == "nt" else {}


def homes():
    """{version: program} for every Node.js on this machine. Versions are named by their first number, and 0.x by two."""
    places = [os.environ.get("NODE", "")] + [v for k, v in os.environ.items() if re.match(r"NODE_?\d+(_HOME)?$", k)]
    places += os.environ.get("NODES", "").split(os.pathsep)            # folders that hold more versions
    places.append(shutil.which("node") or "")
    for pattern in ("~/.nvm/versions/node/*", "~/.fnm/node-versions/*/installation", "~/.local/share/fnm/node-versions/*/installation", "~/.volta/tools/image/node/*", "~/.nodenv/versions/*", "~/.asdf/installs/nodejs/*", "/usr/local/n/versions/node/*", "/opt/node*", "/opt/nodejs/*", "/usr/local/node*", "/opt/homebrew/opt/node*", "C:/Program Files/nodejs", "~/AppData/Roaming/nvm/*"):
        places += sorted(glob.glob(os.path.expanduser(pattern)))
    more = []
    for p in places:
        if p and os.path.isdir(p) and not program(p):
            more += sorted(glob.glob(os.path.join(p, "*")))
    out, seen = {}, set()
    for p in places + more:
        node = p if p and os.path.isfile(p) else program(p) if p else None
        real = os.path.realpath(node) if node else ""
        if not real or real in seen:
            continue
        seen.add(real)
        try:
            v = subprocess.run([real, "--version"], capture_output=True, text=True, timeout=20, env={"PATH": "/usr/bin:/bin", **WINDOWS}).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        m = re.match(r"v(\d+)\.(\d+)", v)
        if m:
            out.setdefault(m[1] if m[1] != "0" else f"0.{m[2]}", real)
    return dict(sorted(out.items(), key=lambda x: number(x[0])))


def program(folder):
    """node inside a folder of an installation."""
    return next((p for p in (os.path.join(folder, "bin", "node"), os.path.join(folder, "node.exe"), os.path.join(folder, "node")) if os.path.isfile(p)), None)


def number(version):
    a, _, b = str(version).partition(".")
    return int(a) * 100 + (int(b or 0) if a == "0" else 0)


def pick(want):
    """(version, program) of the wanted Node.js, or the one that the word node starts."""
    have = homes()
    if want:
        want = re.sub(r"^v|\.x$", "", str(want))
        want = ".".join(want.split(".")[:2]) if want.startswith("0.") else want.split(".")[0]
        return (want, have.get(want))
    first = os.path.realpath(shutil.which("node") or "")
    return next(((v, p) for v, p in have.items() if p == first), list(have.items())[-1] if have else (None, None))


def entry_problems(entry, finding):
    out = [f"{k} is empty" for k in TEXT_FIELDS if len(str(entry.get(k) or "").split()) < 3]
    proof, reason = entry.get("proof"), entry.get("no_proof_reason")
    if bool(proof) == bool(reason):
        out.append("give either proof or no_proof_reason, not both and not neither")
    if reason and reason not in NO_PROOF:
        out.append(f"no_proof_reason must be one of {', '.join(NO_PROOF)}")
    if reason == "inspection" and finding["rule"] not in INSPECTION:
        out.append(f"{finding['rule']} needs a test, inspection is not enough")
    return out


def private_copy(root, folder):
    """The project in a folder of its own. Installed packages are only linked, and nothing is written into them."""
    to = os.path.join(folder, "project")

    def skip(base, names):
        return [n for n in names if n in LEAVE or os.path.islink(os.path.join(base, n)) or n == "node_modules" and not deps.own(base, n)]
    shutil.copytree(root, to, ignore=skip)
    for b, dirs, _ in os.walk(root):
        rel = os.path.relpath(b, root)
        if "node_modules" in dirs and not deps.own(b, "node_modules") and os.path.isdir(os.path.join(to, rel)):
            os.symlink(os.path.join(b, "node_modules"), os.path.join(to, rel, "node_modules"), target_is_directory=True)
        dirs[:] = [d for d in dirs if d not in LEAVE and (d != "node_modules" or deps.own(b, d)) and not os.path.islink(os.path.join(b, d))]
    return to


def compiler():
    """The TypeScript compiler of this machine (or of the variable TSC), never the one of the project."""
    found = os.environ.get("TSC") or shutil.which("tsc")
    return found if found and os.path.exists(found) else None


def ready(root, file, spec, version, node, folder):
    """Copy the project, put the marks into the file under test, translate TypeScript when Node.js cannot read it.
    Returns ({root, lines, piece}, problem)."""
    copy = private_copy(root, folder)
    path, lines, piece = os.path.join(copy, file), [], None
    expose = ";global.__proofInside = {" + ", ".join(f"{json.dumps(n)}: {n}" for n in spec.get("expose", []) if re.fullmatch(r"[\w$]+", n)) + "};\n" if spec.get("expose") else ""
    low = file.lower()
    if low.endswith(scanner.HOSTS):                      # the scripts inside a page
        units = [u for u in scanner.read_project(os.path.join(root, file))[1] if not u.problems]
        text = ""
        for u in units:
            u.look = Look(u)
            got, more = marks.mark(u)
            got = re.sub(r"__proofRan\((\d+)\)", lambda m, n=len(lines): f"__proofRan({int(m[1]) + n})", got)
            lines += more
            text += "\n" * max(0, u.first - 1 - text.count("\n")) + got.lstrip("\n") if u.first > 1 else got
        piece = os.path.join(folder, "piece.js")
        with open(piece, "w", encoding="utf-8") as fh:
            fh.write(text + expose)
    elif not low.endswith(".json"):
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            unit = jsmodel.Unit(file, fh.read())
        unit.look = Look(unit)
        if unit.problems:
            return None, f"{file} cannot be read completely: {unit.problems[0]}"
        text, lines = marks.mark(unit)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + expose)
    typed = low.endswith((".ts", ".tsx", ".mts", ".cts", ".jsx"))
    if typed and (spec.get("translate") or number(version) < 2200 or low.endswith((".tsx", ".jsx")) or NEEDS_TSC.search(unit.text)):
        tsc = compiler()
        if tsc is None:
            return None, f"Node.js {version} cannot read this kind of file. Install TypeScript on this machine (or set TSC), or test with Node.js 22 or later"
        kind = "ES5" if number(version) < 600 else "ES2015" if number(version) < 800 else "ES2017" if number(version) < 1400 else "ES2020"
        names = [os.path.join(b, f) for b, ds, fs in walk_copy(copy) for f in fs if f.lower().endswith((".ts", ".tsx", ".mts", ".cts", ".jsx")) and not f.lower().endswith(".d.ts")]
        cmd = [*([node] if tsc.endswith(".js") else []), tsc, "--noCheck", "--noResolve", "--skipLibCheck", "--allowJs", "--jsx", "react", "--module", "commonjs", "--target", kind, "--experimentalDecorators", "--emitDecoratorMetadata", "--esModuleInterop", "--ignoreDeprecations", "5.0", "--inlineSourceMap", "false", "--outDir", copy, "--rootDir", copy, *names]
        for drop in ((), ("--ignoreDeprecations", "5.0"), ("--noCheck",)):     # not every version knows every option
            line, i = [], 0
            while i < len(cmd):
                if cmd[i] == "--inlineSourceMap" or drop and cmd[i] == drop[0]:
                    i += 2 if cmd[i] in ("--inlineSourceMap", "--ignoreDeprecations") else 1
                    continue
                line.append(cmd[i])
                i += 1
            p = subprocess.run(line, capture_output=True, text=True, cwd=copy, errors="replace", env={"PATH": os.path.dirname(node) + ":/usr/bin:/bin", **WINDOWS})
            made = re.sub(r"\.(tsx?|jsx|mts|cts)$", lambda m: {"mts": ".mjs", "cts": ".cjs"}.get(m[1], ".js"), path)
            if os.path.exists(made) and os.path.getmtime(made) >= os.path.getmtime(path) - 5 and made != path:
                break
        else:
            return None, "TypeScript did not translate the file: " + (p.stdout + p.stderr)[:300]
        return {"root": copy, "lines": lines, "piece": None, "file": os.path.relpath(made, copy).replace(os.sep, "/"), "translated": True}, None
    return {"root": copy, "lines": lines, "piece": piece, "file": file, "translated": False}, None


def walk_copy(root):
    for b, dirs, fs in os.walk(root):
        dirs[:] = [d for d in dirs if d not in LEAVE and (d != "node_modules" or deps.own(b, d))]
        yield b, dirs, fs


NEEDS_TSC = re.compile(r"^\s*(export\s+)?(const\s+)?enum\s+\w|^\s*(export\s+)?(namespace|module)\s+[A-Z]\w*\s*\{|constructor\s*\([^)]*\b(private|public|protected|readonly)\s+\w|^\s*@[A-Z]\w*\s*(\(|$)|\bimport\s+\w+\s*=\s*require", re.M)


def run_step(made, version, node, proof, step, spec):
    seconds = spec.get("seconds", 20)
    with tempfile.TemporaryDirectory(prefix="proof") as work, tempfile.TemporaryDirectory(prefix="proofout") as out:
        env = {"PATH": os.path.dirname(node) + os.pathsep + "/usr/bin:/bin", "HOME": work, "TMPDIR": work, "LC_ALL": "C.UTF-8", "TZ": spec.get("timezone", "UTC"), "NODE_ENV": "test", "PROOF_ROOT": made["root"], "PROOF_FILE": made["file"], "PROOF_WORK": work,
               "PROOF_SPEC": json.dumps(spec), **{k: str(v) for k, v in spec.get("env", {}).items()}, **WINDOWS}
        if made["piece"]:
            env["PROOF_PIECE"] = made["piece"]
        flags = [f"--max-old-space-size={spec.get('memory', 256)}", *spec.get("node_flags", [])]
        flags += ["--no-warnings"] if number(version) >= 600 else []
        cmd = [sys.executable, os.path.join(HERE, "runner", "alone.py"), os.path.join(out, "alone.txt"), node, *flags, os.path.join(HERE, "runner", "step.js"), os.path.abspath(proof), step, out]
        late, log = False, ""
        p = subprocess.Popen(cmd if os.name != "nt" else cmd[3:], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env, start_new_session=True)
        try:
            log = p.communicate(timeout=seconds)[0].decode(errors="replace")
        except subprocess.TimeoutExpired:
            late = True
        finally:
            if hasattr(os, "killpg"):
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            p.kill()
            if late:
                log = (p.communicate()[0] or b"").decode(errors="replace")
        text = {n: open(os.path.join(out, n), encoding="utf-8", errors="replace").read() if os.path.exists(os.path.join(out, n)) else "" for n in ("said.txt", "ran.txt", "alone.txt")}
    said = text["said.txt"]
    ran = set()
    for k in text["ran.txt"].split():
        if k.startswith("node:"):
            ran.add(node_line(made, k[5:]))
        elif int(k) < len(made["lines"]):
            ran |= set(made["lines"][int(k)])
    end = re.search(r"^PROOF: RETURNED (.*)$", said, re.M)
    here = os.path.join(made["root"], made["file"])
    frames = {int(n) for n, f in re.findall(r"^PROOF: AT (\d+) (.*)$", said, re.M) if os.path.realpath(f) == os.path.realpath(here)}
    left = re.search(r"^PROOF: LEFT (.*)", said, re.M)
    crash = re.findall(r"FATAL ERROR:[^\n]*|Allocation failed[^\n]*|Segmentation fault", log)[:1]
    return {"returned": end[1] if end else None, "ended": [x.strip() for x in re.findall(r"^PROOF: ENDED (?:by )?(.*)$", said, re.M)][:3] + crash, "frames": set() if made["translated"] else frames, "ran": ran | (set() if made["translated"] else frames),
            "left": left[1] if left else None, "late": late, "log": log[-4000:] + "\n".join(re.findall(r"^PROOF: NOT STARTED (.*)$", said, re.M)), "started": "PROOF: STARTED" in said, "nothing": "PROOF: NOTHING LEFT" in said, "alone": text["alone.txt"] == "yes"}


def node_line(made, name):
    with open(os.path.join(made["root"], made["file"]), encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    i = text.find(f'"{name}"')
    return text.count("\n", 0, i) + 1 if i >= 0 else 0


def run_proof(proof, finding, root, node=None, span=None, spec=None):
    """One result for one finding on one copy of the code. span = lines that must have run."""
    root, span, spec = os.path.abspath(root), span or (finding["line"], finding["end_line"]), spec or {}
    whole = finding["scope_lines"] if span == (finding["line"], finding["end_line"]) and finding.get("scope_lines") else span
    errors, detail = [], {}
    version, program_ = pick(spec.get("node") or node)
    if program_ is None:
        return {"result": "inconclusive", "detail": detail, "errors": [f"no Node.js {version or ''} on this machine. It has: {', '.join(homes()) or 'none'}"]}
    s = {}
    for k in ("normalUse", "control", "attack"):               # each step gets a fresh copy
        with tempfile.TemporaryDirectory(prefix="jsproof") as folder:
            made, problem = ready(root, finding["file"], spec, version, program_, folder)
            if problem:
                return {"result": "inconclusive", "detail": detail, "errors": [problem]}
            s[k] = run_step(made, version, program_, proof, k, spec)
    detail["node"] = version
    detail["network"] = "cut off by the system" if all(x["alone"] for x in s.values()) else "blocked by the test runner only"
    inside = lambda x: any(whole[0] <= n <= whole[1] for n in x["frames"])
    here = lambda x: any(whole[0] <= n <= whole[1] for n in x["ran"])
    normal, quiet, attack = s["normalUse"], s["control"], s["attack"]
    detail["normal_use"] = normal["returned"] == "true" and not normal["ended"]
    detail["control"] = quiet["returned"] == "true" or bool(quiet["ended"])
    whole_end = [x for x in attack["ended"] if x.startswith(("the code ended", "FATAL ERROR", "Allocation failed", "Segmentation", "an error that nobody"))]
    stopped = bool(attack["ended"]) and (inside(attack) or bool(whole_end) and here(attack) or made["translated"] and here(attack))
    hang = (attack["late"] or attack["nothing"]) and here(attack)
    detail["attack_effect"] = attack["returned"] == "true" or stopped or hang
    if stopped:
        detail["report"] = attack["ended"][0][:300]
    if hang:
        detail["report"] = "the flagged code ran and never came to an end" if attack["late"] else "the program came to its end while the caller was still waiting for the flagged code"
    ran = set().union(*(x["ran"] for x in s.values()))
    detail["flagged_code_ran"] = any(span[0] <= n <= span[1] for n in ran)
    for k, x in s.items():
        if x["left"]:
            errors.append(f"{k} tried to leave this machine: {x['left']}")
        elif not x["started"]:
            errors.append(f"{k} did not start" + (f": {x['log'][-300:].strip()}" if x["log"].strip() else ""))
    if not detail["normal_use"] and not normal["left"]:
        errors.append("normalUse " + (f"failed: {normal['ended'][0][:200]}" if normal["ended"] else "did not return true: ordinary use does not work" if normal["returned"] is not None else "took too long, or waited for something that never came"))
    if detail["control"]:
        errors.append("control reports an attack on harmless input" + (f": {quiet['ended'][0][:200]}" if quiet["ended"] else ""))
    elif quiet["returned"] is None and not quiet["left"]:
        errors.append("control took too long, or waited for something that never came")
    if attack["ended"] and not stopped and attack["returned"] != "true":
        errors.append(f"the attack ended outside the flagged function: {attack['ended'][0][:200]}")
    elif attack["returned"] is None and not detail["attack_effect"] and not attack["left"]:
        errors.append("the attack took too long, and not in the flagged function")
    if not detail["flagged_code_ran"]:
        errors.append(f"lines {span[0]}-{span[1]} of {finding['file']} never ran, so the test proves nothing")
    return {"result": "inconclusive" if errors else "confirmed" if detail["attack_effect"] else "not_reproduced", "detail": detail, "errors": errors}


def skeleton(f):
    entry = {"fingerprint": f["fingerprint"], "rule": f["rule"], "where": f"{f['file']}:{f['line']}", "input_source": "", "impact": "", "proof": None, "build": {}, "no_proof_reason": None, "note": ""}
    if f["rule"].startswith("JS-QLT-"):        # settled by reading; nothing to attack
        entry.update(no_proof_reason="inspection", input_source="none, this is a quality finding", impact="other defects are harder to find and to test")
    return entry


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(results, scan_result, target):
    order = ["confirmed", "needs_human", "inconclusive", "not_reproduced"]
    results = sorted(results, key=lambda r: (order.index(r["result"]), r["finding"]["file"], r["finding"]["line"]))
    count = {k: sum(r["result"] == k for r in results) for k in order}
    out = [f"# JavaScript security defect test report: {target}", "",
           f"**{count['confirmed']} confirmed**, {count['needs_human']} need a person, {count['inconclusive']} inconclusive, {count['not_reproduced']} not reproduced. "
           f"{scan_result['files_scanned']} files and {scan_result['functions']} functions read, {len(scan_result['not_scanned'])} files not fully read.", ""]
    out += [f"- Not fully read: `{n['file']}` ({n['reason']})" for n in scan_result["not_scanned"]]
    out += ["", "| Result | What | Where | ID |", "|---|---|---|---|"]
    out += [f"| {r['result'].replace('_', ' ')} | {r['finding']['cwe']} {cell(r['finding']['title'])} | `{cell(r['finding']['file'])}:{r['finding']['line']}` | {r['finding']['fingerprint']} |" for r in results]
    for r in results:
        f, e = r["finding"], r["entry"]
        out += ["", f"## {f['file']}:{f['line']} ({r['result'].replace('_', ' ')})", "", f"**{f['cwe']} {f['title']}**, in `{f['scope']}`", "", "```js", f["code"], "```", ""]
        if f.get("also"):
            out.append(f"- Also reported by: {cell('; '.join(f['also'])[:400])}")
        if f.get("note"):
            out.append(f"- What the scanner saw: {f['note']}")
        out += [f"- Where the input comes from: {e.get('input_source')}", f"- What could happen: {e.get('impact')}"]
        if e.get("no_proof_reason"):
            out.append(f"- Not tested: {NO_PROOF.get(e['no_proof_reason'], e['no_proof_reason'])}")
        out += [f"- {k.replace('_', ' ').capitalize()}: {v}" for k, v in (r.get("detail") or {}).items()]
        out += [f"- Problem: {p}" for p in r["errors"]]
        if e.get("note"):
            out.append(f"- Note: {e['note']}")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("init", "run", "node"))
    ap.add_argument("--target")
    ap.add_argument("--record")
    ap.add_argument("--out", default="defect-test-results")
    ap.add_argument("--node", help="version of Node.js for the proofs, such as 18 or 24, when the record does not say one")
    ap.add_argument("--sarif", action="append", default=[], help="result file of another analyzer, as for scan.py")
    ap.add_argument("--dispositions")
    ap.add_argument("--facts", help="package facts from deps.py")
    ap.add_argument("--analyze", action="store_true")
    if sys.argv[1:2] == ["node"]:
        for v, home in homes().items():
            print(f"Node.js {v:<5} {home}")
        return 0 if homes() else 2
    a = scanner.parse(ap)
    if not a.target or not a.record:
        ap.error("--target and --record are needed")
    if not os.path.isdir(a.target):
        ap.error("--target must be a folder")
    facts = None
    if a.facts:
        with open(a.facts, encoding="utf-8") as fh:
            facts = json.load(fh)
    found = scanner.scan(a.target, scanner.load_dispositions(a.dispositions), facts=facts, analyze=a.analyze, sarif=a.sarif)
    todo = {f["fingerprint"]: f for f in found["findings"] if f["status"] == "open"}
    if a.action == "init":
        if os.path.exists(a.record):
            ap.error(f"{a.record} already exists; delete it or choose another name")
        with open(a.record, "w", encoding="utf-8") as fh:
            json.dump({"findings": [skeleton(f) for f in todo.values()], "attribution": scanner.trail("code scanned", f"{len(todo)} candidates", os.path.basename(os.path.abspath(a.target)))}, fh, indent=2)
        print(f"{len(todo)} candidates written to {a.record}")
        return 0
    if pick(a.node)[1] is None:
        print(f"Error: no Node.js {a.node or ''} was found. This machine has: {', '.join(homes()) or 'none'}", file=sys.stderr)
        return 2
    base = os.path.dirname(os.path.abspath(a.record))
    with open(a.record, encoding="utf-8") as fh:
        entries = {e["fingerprint"]: e for e in json.load(fh)["findings"]}
    results = []
    for fp, f in todo.items():
        entry = entries.pop(fp, None)
        r = {"finding": f, "entry": entry or {}, "errors": [], "detail": {}}
        r["errors"] = ["no entry in the record"] if entry is None else entry_problems(entry, f)
        if r["errors"]:
            r["result"] = "inconclusive"
        elif entry.get("no_proof_reason"):
            r["result"] = "needs_human"
        else:
            path = os.path.join(base, entry["proof"])
            if os.path.exists(path):
                r.update(run_proof(path, f, a.target, a.node, spec=entry.get("build")))
            else:
                r.update(result="inconclusive", errors=[f"proof file {entry['proof']} does not exist"])
        results.append(r)
        print(f"{r['result']:<15} {f['rule']} {f['file']}:{f['line']}" + "".join(f"\n                {p}" for p in r["errors"]))
    for fp in entries:
        print(f"record entry {fp} matches nothing in the code any more")
    scanner.exposure.keep_private(a.out) if scanner.exposure else os.makedirs(a.out, exist_ok=True)
    count = {k: sum(r["result"] == k for r in results) for k in ("confirmed", "needs_human", "inconclusive", "not_reproduced")}
    who = scanner.trail("findings tested", ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in count.items() if n) or "none", os.path.basename(os.path.abspath(a.target)), json.load(open(a.record, encoding="utf-8")).get("attribution") or (), os.path.basename(a.record))
    with open(os.path.join(a.out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": scanner.TOOL, "version": scanner.VERSION, "not_scanned": found["not_scanned"], "results": results, "attribution": who}, fh, indent=2)
    with open(os.path.join(a.out, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(report(results, found, os.path.basename(os.path.abspath(a.target))) + scanner.trail_text(who))
    return 1 if any(r["result"] == "inconclusive" for r in results) or found["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
