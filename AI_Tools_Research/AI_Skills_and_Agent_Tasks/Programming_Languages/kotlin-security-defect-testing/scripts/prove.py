#!/usr/bin/env python3
"""Prove or reject candidate defects by building and running small tests. The result comes from the test, not from the AI.

  python3 prove.py init --target PATH --record record.json [--dispositions FILE]
  python3 prove.py run  --target PATH --record record.json --out DIR [--kotlin 2.4] [--java 21] [--dispositions FILE]
  python3 prove.py versions                                  which Kotlin compilers and Java versions this machine has

init  scans the target and writes one record entry per open candidate, for the agent to fill in.
run   scans again (so no candidate can be left out), compiles every proof with the code under test, runs each step in
      its own virtual machine, and writes results.json and report.md. A small debugger watches from outside: it notes
      which lines ran, and ends the run when something would leave this machine. The code itself is not changed.

Results:  confirmed       normal use works, harmless input is quiet, and the attack takes effect
          not_reproduced  normal use works and the attack has no effect
          needs_human     cannot be shown by a safe local test; the reason is recorded
          inconclusive    the test did not build or run properly; this never counts as a pass

Exit codes: 0 = every candidate has a result, 1 = something is inconclusive or missing, 2 = error.
"""
import argparse
import atexit
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ktsdk                # noqa: E402
import scan as scanner      # noqa: E402
from rules import INSPECTION, RULES     # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
INSPECTION = INSPECTION | {r for r in scanner.RULES if r.startswith("EXP-")} | {r for r in RULES if r.startswith(("KT-BLD-", "KT-APK-", "KT-OLD-", "KT-PKG-", "KT-RUN-"))}
NO_PROOF = {"intentional": "The code does this on purpose; a person decides if that is acceptable",
            "inspection": "Visible in the source, build, setting or compiled file; no test needed to see it",
            "needs_equipment": "Needs a phone, Mac, gateway, controller, license or a live service that is not available",
            "unsafe_to_test": "A test could cause harm"}
TEXT_FIELDS = ("input_source", "impact")
FRAME = re.compile(r"^PROOF-AT (\S+) (\S+) (\d+)$", re.M)
ENDED = re.compile(r"^PROOF: ((?:ended by|a thread was ended by|threads wait for each other|the code ended the whole program)[^\n]*)", re.M)
CRASH = re.compile(r"A fatal error has been detected by the Java Runtime Environment[^\n]*|java\.lang\.OutOfMemoryError[^\n]*")
INLINED = re.compile(r"^MAP (\S+) (\d+) (\d+)$", re.M)
PLUGINS = {"serialization": "kotlinx-serialization-compiler-plugin.jar", "parcelize": "parcelize-compiler.jar", "compose": "compose-compiler-plugin.jar", "allopen": "allopen-compiler-plugin.jar", "noarg": "noarg-compiler-plugin.jar"}
_built = {}


def runner(version, home):
    """Compile the watcher once for each Java version. Returns (folder, error)."""
    if home not in _built:
        folder = tempfile.mkdtemp(prefix="proofrunner")
        atexit.register(shutil.rmtree, folder, True)
        at = os.path.join(HERE, "runner")
        old = ["-cp", os.path.join(home, "lib", "tools.jar")] if version < 9 else []
        p = subprocess.run([ktsdk.tool(home, "javac"), "-nowarn", "-g", *old, "-d", folder, *[os.path.join(at, n) for n in ("ProofMain.java", "ProofWatch.java", "proof/Check.java")]], capture_output=True, text=True, env=ktsdk.clean(home))
        _built[home] = (folder, "; ".join(re.findall(r"error: [^\n]*", p.stderr)[:3]) or p.stderr[-300:] if p.returncode else None)
    return _built[home]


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


def package(text):
    m = re.search(r"^\s*(?:@file:[^\n]*\n\s*)*package\s+([\w.`]+)", re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S), re.M)
    return m[1].replace("`", "") if m else ""


TOP = re.compile(r"^(?:@[\w.:]+(?:\([^)\n]*\))?\s+)*(?:(?:public|internal|private|open|abstract|sealed|data|enum|annotation|inline|value|const|lateinit|suspend|operator|infix|tailrec|external|expect|actual|fun|final|static|strictfp|protected)\s+)*"
                 r"(?:class|interface|object|typealias|fun|val|var|enum|record|@interface)\s+(?:<[^>\n]*>+\s*)?(?:[\w<>?*, .]+\.)?`?(\w+)", re.M)


def index(root):
    """{name: files that declare it at the top}, {file: package}, {file: text} for the Kotlin and Java files of the project, without its tests."""
    names, packs, texts = {}, {}, {}
    for b, dirs, fs in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in scanner.SKIP_DIRS)
        for n in sorted(fs):
            rel = os.path.relpath(os.path.join(b, n), root).replace(os.sep, "/")
            if not n.endswith((".kt", ".java")) or n in ("package-info.java", "module-info.java") or scanner.ktlook.is_test(rel):
                continue
            try:
                with open(os.path.join(b, n), encoding="utf-8-sig", errors="replace") as fh:
                    text = fh.read(3_000_000)
            except OSError:
                continue
            packs[rel], texts[rel] = package(text), text
            for m in TOP.finditer(re.sub(r"/\*.*?\*/", " ", text, flags=re.S)):
                names.setdefault(m[1], []).append(rel)
    return names, packs, texts


def needed(root, first, given):
    """The files of the project that the flagged file and the proof use, and the ones that those use."""
    names, packs, texts = index(root)
    todo, out = [(t, package(t)) for t in given], {}
    for f in first:
        if f in texts:
            out[f] = True
            todo.append((texts[f], packs[f]))
    while todo and len(out) < 400:
        text, mine = todo.pop()
        code = re.sub(r'"(?:[^"\\\n$]|\\.)*"|/\*.*?\*/|//[^\n]*', " ", text, flags=re.S)
        asked = set(re.findall(r"^\s*import\s+(?:static\s+)?([\w.]+)", code, re.M))
        open_ = {mine} | set(re.findall(r"^\s*import\s+(?:static\s+)?([\w.]+)\.\*", code, re.M))
        for w in set(re.findall(r"\w+", code)) & names.keys():
            for f in names[w]:
                full = f"{packs[f]}.{w}".lstrip(".")
                if f not in out and (packs[f] in open_ or any(a == full or a.startswith(full + ".") for a in asked) or full in code):
                    out[f] = True
                    todo.append((texts[f], packs[f]))
    return list(out)


def said(text):
    """The first mistakes the compiler names."""
    rows = re.findall(r"([^\s/\\:]+\.(?:kts?|java)):(\d+)(?::\d+)?: error: ([^\n]*)", text)[:3]
    return "; ".join(f"{f}:{n} {t}" for f, n, t in rows) or "; ".join(re.findall(r"error: ([^\n]*)", text)[:3]) or text[-300:]


def build(proof, spec, root, file, kotlin, java, folder):
    """Compile the proof with the code under test. Returns ({home, version, kotlin, path, main}, error)."""
    kit, spec = os.path.dirname(os.path.abspath(proof)), spec or {}
    kotlin, sdk = ktsdk.pick(str(spec.get("kotlin") or kotlin or "") or None)
    if sdk is None:
        return None, f"no Kotlin {kotlin or ''} compiler on this machine. It has: {', '.join(ktsdk.kotlins()) or 'none'}"
    version, home = ktsdk.java_for(kotlin, spec.get("java") or java)
    if home is None:
        return None, f"no Java {version or ''} development kit on this machine that Kotlin {kotlin} runs on. It has: {', '.join(map(str, ktsdk.javas())) or 'none'}"
    watch, problem = runner(version, home)
    if problem:
        return None, f"the test runner does not compile with Java {version}: {problem}"
    with open(proof, encoding="utf-8") as fh:
        body = fh.read()
    if not re.search(r"^fun\s+attack\s*\(", body, re.M):
        return None, "the proof has no top level functions normalUse(), control() and attack()"
    work, classes = os.path.join(folder, "src"), os.path.join(folder, "classes")
    os.makedirs(work, exist_ok=True)
    os.makedirs(classes, exist_ok=True)
    shutil.copy(proof, os.path.join(work, "Proof.kt"))
    jars = [os.path.join(kit if not os.path.exists(os.path.join(root, x)) else root, x) for x in spec.get("libs", [])]
    jars = [y for x in jars for y in (sorted(glob.glob(os.path.join(x, "*.jar"))) if os.path.isdir(x) else [x])]
    stubs = [y for x in spec.get("stubs", []) for y in (sorted(glob.glob(os.path.join(kit, x, "**", "*.*"), recursive=True)) if os.path.isdir(os.path.join(kit, x)) else [os.path.join(kit, x)]) if y.endswith((".kt", ".java"))]
    texts = [body]
    for y in stubs:
        with open(y, encoding="utf-8", errors="replace") as fh:
            texts.append(fh.read())
    mine = spec["sources"] if "sources" in spec else needed(root, [file], texts[:1])
    sources = [os.path.join(work, "Proof.kt"), *stubs, *[os.path.join(root, s) for s in mine if s.endswith((".kt", ".java"))]]
    for s in mine:
        if os.path.exists(os.path.join(root, s)):
            with open(os.path.join(root, s), encoding="utf-8", errors="replace") as fh:
                texts.append(fh.read())
    whole = "\n".join(texts)
    if "kotlinx.coroutines" in whole and not any("coroutines-core" in os.path.basename(j) for j in jars):
        jars += ktsdk.library(sdk, "kotlinx-coroutines-core-jvm.jar", "kotlinx-coroutines-core.jar", "kotlinx-coroutines-core-1.0.1.jar")[:1]
    plugins = list(spec.get("plugins", []))
    if "serialization" not in plugins and "@Serializable" in whole and any("serialization" in os.path.basename(j) for j in jars):
        plugins.append("serialization")
    more = [f"-Xplugin={p}" for x in plugins for p in ktsdk.library(sdk, PLUGINS.get(x, x + ".jar"))]
    std = ktsdk.standard(sdk)
    path = os.pathsep.join([watch, *jars, *std])
    java_files = [s for s in sources if s.endswith(".java")]
    if java_files:                                  # a folder, because the first compilers do not take single Java files
        at = os.path.join(folder, "java")
        for f in java_files:
            with open(f, encoding="utf-8", errors="replace") as fh:
                pack = package(fh.read()).split(".")
            os.makedirs(os.path.join(at, *pack), exist_ok=True)
            shutil.copy(f, os.path.join(at, *pack, os.path.basename(f)))
        java_files = sorted(glob.glob(os.path.join(at, "**", "*.java"), recursive=True))
        sources = [s for s in sources if not s.endswith(".java")] + [at]
    p = ktsdk.compile(sdk, home, ["-nowarn", *more, *spec.get("compile_flags", []), "-cp", path, "-d", classes, *sources], folder)
    if p is None:
        return None, "the compiler took too long"
    if p.returncode:
        return None, f"does not compile with Kotlin {kotlin}: " + said(p.stdout + p.stderr)
    if java_files:
        p = subprocess.run([ktsdk.tool(home, "javac"), "-g", "-nowarn", "-proc:none", "-encoding", spec.get("encoding", "UTF-8"), "-cp", os.pathsep.join([classes, path]), "-d", classes, *java_files], capture_output=True, text=True, errors="replace", cwd=folder, env=ktsdk.clean(home))
        if p.returncode:
            return None, "the Java files do not compile: " + said(p.stderr)
    for b, dirs, fs in os.walk(root):               # settings and texts the code reads from its class path
        dirs[:] = [d for d in dirs if d not in scanner.SKIP_DIRS]
        if os.path.basename(b) == "resources":
            jars.append(b)
    pack = package(body)
    named = re.search(r"^\s*@file:JvmName\(\"(\w+)\"\)", body, re.M)
    return {"home": home, "version": version, "kotlin": kotlin, "path": os.pathsep.join([classes, watch, *jars, *std]), "watch": watch, "main": (pack + "." if pack else "") + (named[1] if named else "ProofKt")}, None


def run_step(made, step, file, root, spec):
    seconds = spec.get("seconds", 20)
    with tempfile.TemporaryDirectory(prefix="proof") as work, tempfile.TemporaryDirectory(prefix="proofout") as out:
        names = {"localhost": "127.0.0.1", **{k.lower(): v for k, v in spec.get("hosts", {}).items() if re.match(r"127\.|::1$", v)}}
        with open(os.path.join(out, "hosts"), "w") as fh:
            fh.write("".join(f"{v} {k}\n" for k, v in names.items()))
        if made["version"] >= 9:                    # names are looked up in this file only, never on the network
            guard = [f"-Djdk.net.hosts.file={out}/hosts"]
            allowed = "*"
        else:
            guard, allowed = [], ",".join(names)
        with open(os.path.join(root, file), encoding="utf-8", errors="replace") as fh:
            pack = package(fh.read())
        prefix = pack + "." if pack else ""
        env = dict(ktsdk.clean(made["home"]), HOME=work, TMPDIR=work, PROOF_WORK=work)
        code = [ktsdk.tool(made["home"], "java"), f"-Xmx{spec.get('memory', 256)}m", "-XX:-UsePerfData", f"-Duser.home={work}", f"-Djava.io.tmpdir={work}", f"-XX:ErrorFile={out}/crash.log", "-Djava.awt.headless=true", *guard, *spec.get("java_flags", []), "-cp", made["path"], "ProofMain", made["main"], step, str(seconds)]
        old = [os.path.join(made["home"], "lib", "tools.jar")] if made["version"] < 9 else []
        try:
            p = subprocess.run([ktsdk.tool(made["home"], "java"), "-Xmx128m", "-XX:-UsePerfData", "-cp", os.pathsep.join([made["watch"], *old]), "ProofWatch", os.path.basename(file), prefix, out, allowed, *code], cwd=work, capture_output=True, text=True, errors="replace", timeout=seconds + 40, env=env, stdin=subprocess.DEVNULL)
            said = p.stdout
        except subprocess.TimeoutExpired as exc:
            said = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout or ""
        log = ""
        for n in ("stdout.txt", "stderr.txt"):
            if os.path.exists(os.path.join(out, n)):
                with open(os.path.join(out, n), encoding="utf-8", errors="replace") as fh:
                    log += fh.read(2000000)
    end = re.search(r"^PROOF: returned (true|false|.*)$", log, re.M)
    left = re.search(r"^LEFT (.*)", said, re.M)
    ran = re.search(r"^RAN(.*)", said, re.M)
    mine = os.path.basename(file)
    called = {(c, int(a)): int(b) for c, a, b in INLINED.findall(said)}       # inline code: the line that asked for it
    frames = {called.get((c, int(n)), int(n)) for c, f, n in FRAME.findall(log) if f == mine and c.startswith(prefix)}
    return {"returned": end[1] if end else None, "ended": [x.strip() for x in ENDED.findall(log)] + CRASH.findall(log)[:1], "frames": frames, "ran": {int(n) for n in ran[1].split()} | frames if ran else frames,
            "left": left[1] if left else None, "late": "PROOF: no answer in time" in log or not ran and not end, "log": log[-4000:], "started": "NOT STARTED" not in said}


def run_proof(proof, finding, root, kotlin=None, java=None, span=None, spec=None):
    """One result for one finding on one copy of the code. span = lines that must have run."""
    root, span, spec = os.path.abspath(root), span or (finding["line"], finding["end_line"]), spec or {}
    whole = finding["scope_lines"] if span == (finding["line"], finding["end_line"]) and finding.get("scope_lines") else span
    errors, detail = [], {}
    with tempfile.TemporaryDirectory(prefix="kotlinproof") as folder:
        made, problem = build(proof, spec, root, finding["file"], kotlin, java, folder)
        if problem:
            return {"result": "inconclusive", "detail": detail, "errors": [problem]}
        detail["kotlin"], detail["java"] = made["kotlin"], made["version"]
        s = {k: run_step(made, k, finding["file"], root, spec) for k in ("normalUse", "control", "attack")}
    inside = lambda x: any(whole[0] <= n <= whole[1] for n in x["frames"])
    here = lambda x: any(whole[0] <= n <= whole[1] for n in x["ran"])
    normal, quiet, attack = s["normalUse"], s["control"], s["attack"]
    detail["normal_use"] = normal["returned"] == "true" and not normal["ended"]
    detail["control"] = quiet["returned"] == "true" or bool(quiet["ended"])
    whole_end = [x for x in attack["ended"] if x.startswith(("the code ended", "A fatal error", "java.lang.OutOfMemory"))]
    stopped = bool(attack["ended"]) and (inside(attack) or bool(whole_end) and here(attack))
    hang = attack["late"] and inside(attack)
    detail["attack_effect"] = attack["returned"] == "true" or stopped or hang
    if stopped:
        detail["report"] = attack["ended"][0][:300]
    if hang:
        detail["report"] = "no answer in time, and the flagged code was still running or waiting"
    ran = set().union(*(x["ran"] for x in s.values()))
    detail["flagged_code_ran"] = any(span[0] <= n <= span[1] for n in ran)
    for k, x in s.items():
        if x["left"]:
            errors.append(f"{k} tried to leave this machine: {x['left']}")
        if not x["started"]:
            errors.append(f"{k}: the virtual machine did not start" + (f": {x['log'][-200:].strip()}" if x["log"].strip() else ""))
    if not detail["normal_use"] and not normal["left"]:
        errors.append("normalUse " + (f"failed: {normal['ended'][0][:200]}" if normal["ended"] else "did not return true: ordinary use does not work" if normal["returned"] is not None else "took too long"))
    if detail["control"]:
        errors.append("control reports an attack on harmless input" + (f": {quiet['ended'][0][:200]}" if quiet["ended"] else ""))
    elif quiet["returned"] is None and not quiet["left"]:
        errors.append("control took too long")
    if attack["ended"] and not stopped and attack["returned"] != "true":
        errors.append(f"the attack ended outside the flagged method: {attack['ended'][0][:200]}")
    elif attack["returned"] is None and not detail["attack_effect"] and not attack["left"]:
        errors.append("the attack took too long, and not in the flagged method")
    if not detail["flagged_code_ran"]:
        errors.append(f"lines {span[0]}-{span[1]} of {finding['file']} never ran, so the test proves nothing")
    return {"result": "inconclusive" if errors else "confirmed" if detail["attack_effect"] else "not_reproduced", "detail": detail, "errors": errors}


def skeleton(f):
    entry = {"fingerprint": f["fingerprint"], "rule": f["rule"], "where": f"{f['file']}:{f['line']}", "input_source": "", "impact": "", "proof": None, "build": {}, "no_proof_reason": None, "note": ""}
    if f["rule"].startswith("KT-QLT-"):        # settled by reading; nothing to attack
        entry.update(no_proof_reason="inspection", input_source="none, this is a quality finding", impact="other defects are harder to find and to test")
    return entry


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(results, scan_result, target):
    order = ["confirmed", "needs_human", "inconclusive", "not_reproduced"]
    results = sorted(results, key=lambda r: (order.index(r["result"]), r["finding"]["file"], r["finding"]["line"]))
    count = {k: sum(r["result"] == k for r in results) for k in order}
    out = [f"# Kotlin security defect test report: {target}", "",
           f"**{count['confirmed']} confirmed**, {count['needs_human']} need a person, {count['inconclusive']} inconclusive, {count['not_reproduced']} not reproduced. "
           f"{scan_result['files_scanned']} files and {scan_result['functions']} functions read, {len(scan_result['not_scanned'])} files not fully read.", ""]
    out += [f"- Not fully read: `{n['file']}` ({n['reason']})" for n in scan_result["not_scanned"]]
    out += ["", "| Result | What | Where | ID |", "|---|---|---|---|"]
    out += [f"| {r['result'].replace('_', ' ')} | {r['finding']['cwe']} {cell(r['finding']['title'])} | `{cell(r['finding']['file'])}:{r['finding']['line']}` | {r['finding']['fingerprint']} |" for r in results]
    for r in results:
        f, e = r["finding"], r["entry"]
        out += ["", f"## {f['file']}:{f['line']} ({r['result'].replace('_', ' ')})", "", f"**{f['cwe']} {f['title']}**, in `{f['scope']}`", "", "```kotlin", f["code"], "```", ""]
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
    ap.add_argument("action", choices=("init", "run", "versions"))
    ap.add_argument("--target")
    ap.add_argument("--record")
    ap.add_argument("--out", default="defect-test-results")
    ap.add_argument("--kotlin", help="Kotlin version for the proofs, such as 1.9 or 2.4.21, when the record does not say one")
    ap.add_argument("--java", help="Java version for the proofs, such as 8 or 21, when the record does not say one")
    ap.add_argument("--sarif", action="append", default=[], help="result file of another analyzer, as for scan.py")
    ap.add_argument("--dispositions")
    ap.add_argument("--facts", help="library facts from deps.py")
    ap.add_argument("--analyze", action="store_true")
    if sys.argv[1:2] == ["versions"]:
        for v, at in ktsdk.kotlins().items():
            print(f"Kotlin {v:<14} on Java {ktsdk.java_for(v)[0] or 'none of this machine':<4} {at}")
        for v, home in ktsdk.javas().items():
            print(f"Java {v:<3} {home}")
        return 0 if ktsdk.kotlins() and ktsdk.javas() else 2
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
    version, sdk = ktsdk.pick(a.kotlin)
    if sdk is None or ktsdk.java_for(version, a.java)[1] is None:
        print(f"Error: no Kotlin {a.kotlin or ''} compiler with a Java {a.java or ''} development kit was found. This machine has Kotlin {', '.join(ktsdk.kotlins()) or 'none'} and Java {', '.join(map(str, ktsdk.javas())) or 'none'}. Set KOTLIN_VERSIONS to a folder with compilers.", file=sys.stderr)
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
                r.update(run_proof(path, f, a.target, a.kotlin, a.java, spec=entry.get("build")))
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
