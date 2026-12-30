#!/usr/bin/env python3
"""Prove or reject candidate defects by building and running small tests. The result comes from the test, not from the AI.

  python3 prove.py init --target PATH --record record.json [--dispositions FILE]
  python3 prove.py run  --target PATH --record record.json --out DIR [--go 1.21] [--dispositions FILE] [--test-computer "NAME OF THE PERSON, NAME OF THE COMPUTER"]
  python3 prove.py go                                        which versions of Go this computer has

init  scans the target and writes one record entry per open candidate, for the agent to fill in.
run   scans again (so no candidate can be left out), compiles every proof together with a copy of the package under test, runs each step in
      its own process, and writes results.json and report.md. The flagged file goes in as a copy with a mark before each statement,
      which says that the line ran; your files are not changed. The tests of the project are not used and not run.

A proof is a small Go file in the package under test, with the functions normalUse, control and attack: func attack(p *Proof) bool.
p.Dir, p.Write, p.Read, p.Exists   files          p.Web, p.Ask, p.Listen, p.Pipe   other computers, played by the proof
p.Within, p.Panics, p.Says         what it does   p.Goroutines, p.OpenFiles, p.Memory   what it leaves behind       p.Program   a stand-in for a program

On Linux each step runs on a private computer: the programs of this computer can only be read, and files, devices, network and processes
are its own and gone afterwards. If that cannot be made, nothing runs. On Windows and macOS there is no such fence, so a person has to say
with --test-computer that this computer is there for tests.

Results:  confirmed       normal use works, harmless input is quiet, and the attack takes effect
          not_reproduced  normal use works and the attack has no effect
          needs_human     cannot be shown by a safe local test; the reason is recorded
          inconclusive    the test did not build or run properly; this never counts as a pass

Exit codes: 0 = every candidate has a result, 1 = something is inconclusive or missing, 2 = error.
"""
import argparse
import functools
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gomarks              # noqa: E402
import gomodel              # noqa: E402
import gosdk                # noqa: E402
import scan as scanner      # noqa: E402
from rules import INSPECTION, RULES     # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
INSPECTION = INSPECTION | {r for r in scanner.RULES if r.startswith("EXP-")} | {r for r in RULES if r.startswith(("GO-BLD-", "GO-BIN-", "GO-PKG-", "GO-RUN-", "GO-OLD-"))}
NO_PROOF = {"intentional": "The code does this on purpose; a person decides if that is acceptable",
            "inspection": "Visible in the source, module, build file, setting or compiled program; no test needed to see it",
            "needs_other_system": "Needs another system or processor, a C library, or a small device with TinyGo; see test_kit",
            "needs_equipment": "Needs a controller, device, broker, account or a live service that is not available",
            "unsafe_to_test": "A test could cause harm"}
TEXT_FIELDS = ("input_source", "impact")
STEPS = ("normalUse", "control", "attack")
LARGE, TOGETHER = 8 << 20, 200 << 20
CRASH = re.compile(r"^(panic: [^\n]*|fatal error: [^\n]*|runtime: goroutine stack exceeds[^\n]*|SIGSEGV[^\n]*|unexpected fault address[^\n]*|signal: [^\n]*)", re.M)
RACE = "WARNING: DATA RACE"
NOWAY = re.compile(r"network is unreachable|no such host|Temporary failure in name resolution|server misbehaving|lookup [\w.-]+: [^\n]*|dial tcp [^\n]*: connect: network[^\n]*")


@functools.lru_cache(None)
def fence():
    """(True, "") when this system can give a step a computer of its own."""
    if not sys.platform.startswith("linux"):
        return False, "only Linux can give a test a private computer"
    if not shutil.which("unshare") or not shutil.which("ip"):
        return False, "the programs unshare and ip are missing"
    try:
        p = subprocess.run(["unshare", "-rnmpfui", "--kill-child", "sh", "-c", "ip link set lo up && mount -t tmpfs none /mnt"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return (True, "") if p.returncode == 0 else (False, "this system does not let a person make a private computer: " + p.stderr.strip()[-120:])


def pick(want):
    """The Go for this proof: the newest one, or the newest of a line such as 1.20."""
    if not want:
        return gosdk.newest()
    want = re.sub(r"^go", "", str(want))
    return next((r for r in gosdk.roots() if r[0] == want or r[0].startswith(want + ".") or r[0].startswith(want) and re.match(r"rc|beta", r[0][len(want):])), None)


def entry_problems(entry, finding):
    out = [f"{k} is empty or shorter than three words" for k in TEXT_FIELDS if len(str(entry.get(k) or "").split()) < 3]
    proof, reason = entry.get("proof"), entry.get("no_proof_reason")
    if bool(proof) == bool(reason):
        out.append("give either proof or no_proof_reason, not both and not neither")
    if reason and reason not in NO_PROOF:
        out.append(f"no_proof_reason must be one of {', '.join(NO_PROOF)}")
    if reason == "inspection" and finding["rule"] not in INSPECTION:
        out.append(f"{finding['rule']} needs a test, inspection is not enough")
    return out


def module_of(root, file):
    """The folder of the go.mod that counts for this file, or None."""
    folder = os.path.dirname(file)
    while True:
        if os.path.exists(os.path.join(root, folder, "go.mod")):
            return folder
        if not folder:
            return None
        folder = os.path.dirname(folder)


def copy_tree(source, out, package):
    """A copy of the module: small files only, without history and without the tests of the package under test."""
    left, size = [], 0
    for folder, dirs, names in os.walk(source):
        rel = os.path.relpath(folder, source)
        dirs[:] = [d for d in dirs if d not in (".git", ".svn", ".hg", "node_modules")]
        os.makedirs(os.path.join(out, rel), exist_ok=True)
        here = os.path.normpath(rel) == os.path.normpath(package or ".")
        for n in names:
            p = os.path.join(folder, n)
            if here and n.endswith("_test.go") or os.path.islink(p) or not os.path.isfile(p):
                continue
            big = os.path.getsize(p)
            if big > LARGE or size + big > TOGETHER:
                left.append(os.path.relpath(p, source).replace(os.sep, "/"))
                continue
            size += big
            shutil.copy(p, os.path.join(out, rel, n))
    return left


def build(proof, spec, root, file, go, folder):
    """Compile the proof with the code under test. Returns (what to run, problem)."""
    root = os.path.abspath(root)
    have = pick(spec.get("go") or go)
    if have is None:
        return None, f"Go {spec.get('go') or go or ''} is not on this computer. It has: {', '.join(r[0] for r in gosdk.roots()) or 'none'}. GO_VERSIONS can name a folder with more"
    try:
        with open(os.path.join(root, *file.split("/")), encoding="utf-8-sig", errors="replace") as fh:
            source = fh.read().replace("\r\n", "\n")
        text, marks = gomarks.marked(file, source)
        with open(proof, encoding="utf-8-sig") as fh:
            body = fh.read()
        mine = gomodel.parse("proof.go", body.replace("\r\n", "\n"))
    except (OSError, ValueError) as exc:
        return None, str(exc)
    missing = set(STEPS) - {f.name for f in mine.funcs if f.recv is None}
    if missing:
        return None, "the proof needs the functions normalUse, control and attack; missing: " + ", ".join(sorted(missing))
    name = gomodel.parse(file, source).package
    if mine.package not in (name, "proof"):
        return None, f"the proof has to be in package {name}, like the code under test, and not in package {mine.package}"
    top = module_of(root, file)
    old = have[1] < 11 or bool(spec.get("gopath"))
    copy = os.path.join(folder, "src", *(spec.get("gopath") or "proofcode").split("/")) if old else os.path.join(folder, "code")
    source_folder = os.path.join(root, *(top or "").split("/")) if top else root
    package = os.path.relpath(os.path.dirname(os.path.join(root, *file.split("/"))), source_folder)
    if spec.get("alone"):                               # only the flagged file and what is named
        os.makedirs(os.path.join(copy, package), exist_ok=True)
        left = []
        for rel in spec["alone"] if isinstance(spec["alone"], list) else []:
            if os.path.isabs(rel) or ".." in rel.split("/"):
                return None, f"{rel} is not inside of the project"
            to = os.path.join(copy, os.path.relpath(os.path.join(root, rel), source_folder))
            os.makedirs(os.path.dirname(to), exist_ok=True)
            shutil.copy(os.path.join(root, rel), to)
        if top is not None:
            for n in ("go.mod", "go.sum"):
                if os.path.exists(os.path.join(source_folder, n)):
                    shutil.copy(os.path.join(source_folder, n), copy)
    else:
        left = copy_tree(source_folder, copy, package)
    here = os.path.join(copy, package)
    line = max([text.count("\n") + 2, *marks])
    with open(os.path.join(here, os.path.basename(file)), "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    with open(os.path.join(HERE, "runner", "ProofKit.go"), encoding="utf-8") as fh:
        kit = fh.read().replace("package PACKAGE", "package " + name).replace("[PROOFLINES]", f"[{line + 1}]")
    with open(os.path.join(here, "proof_kit_test.go"), "w", encoding="utf-8") as fh:
        fh.write(kit)
    # the marks have to be there also for packages that import this one, so they stand in a normal file, too
    split = kit.index("// Proof is what each step gets.")
    need = '\nimport (\n\t"os"\n\t"sync"\n\t"sync/atomic"\n)\n'
    head = kit[:split]
    with open(os.path.join(here, "proof_marks.go"), "w", encoding="utf-8") as fh:
        fh.write("package " + name + "\n" + need + "\n" + head[head.index("var proofLines"):])
    with open(os.path.join(here, "proof_kit_test.go"), "w", encoding="utf-8") as fh:
        fh.write(head[:head.index("var proofLines")].replace('\t"sync"\n\t"sync/atomic"\n', "") + kit[split:])
    with open(os.path.join(here, "proof_case_test.go"), "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"(?m)^package proof\b", "package " + name, re.sub(r"(?m)^//go:build ignore\n+", "", body), count=1))
    more, flags, stubs = {}, [], {}
    for k, v in (spec.get("stubs") or {}).items():
        stub = os.path.join(os.path.dirname(os.path.abspath(proof)), *v.split("/"))
        if not os.path.isdir(stub):
            return None, f"the folder {v} with the stand-in for {k} does not exist"
        to = os.path.join(folder, "src", *k.split("/")) if old else os.path.join(copy, "proofstubs", re.sub(r"\W", "_", k))
        shutil.copytree(stub, to, dirs_exist_ok=True)
        stubs[k] = to
    if old:
        more = {"GOPATH": folder, "GO111MODULE": "off"}
    else:
        path = os.path.join(copy, "go.mod")
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(f"module {spec.get('module', 'proofcode')}\n\ngo {spec.get('go_line', '1.%d' % have[1])}\n")
        with open(path, encoding="utf-8") as fh:
            mod = fh.read()
        if spec.get("go_line"):
            mod = re.sub(r"(?m)^go \S+", f"go {spec['go_line']}", mod)
        mod = re.sub(r"(?m)^toolchain \S+.*$", "", mod)
        for k, to in stubs.items():
            if not os.path.exists(os.path.join(to, "go.mod")):
                with open(os.path.join(to, "go.mod"), "w", encoding="utf-8") as fh:
                    fh.write(f"module {k}\n")
            mod = re.sub(r"(?m)^(replace\s+)?" + re.escape(k) + r"(\s+v\S+)?\s*=>.*$", "", mod)
            if not re.search(r"(?m)^\s*(require\s+)?" + re.escape(k) + r"\s+v", mod):
                mod += f"\nrequire {k} v0.0.0\n"
            mod += f"\nreplace {k} => ./proofstubs/{os.path.basename(to)}\n"
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(mod)
        if spec.get("stubs") or not os.path.isdir(os.path.join(copy, "vendor")):
            flags = ["-mod=mod"] if have[1] >= 14 else []
        if os.path.exists(os.path.join(copy, "go.work")):
            more["GOWORK"] = "off"
    if spec.get("race"):
        more["CGO_ENABLED"] = "1"
        flags.append("-race")
        if not (shutil.which("gcc") or shutil.which("clang")):
            return None, "a proof with race needs a C compiler on this computer"
    if spec.get("tags"):
        flags.append("-tags=" + str(spec["tags"]))
    if spec.get("checkptr"):
        flags.append("-gcflags=all=-d=checkptr")
    out = os.path.join(folder, "proof.test")
    more["GOCACHE"] = os.environ.get("GOCACHE") or os.path.join(tempfile.gettempdir(), "go-proof-cache")
    if spec.get("offline"):
        more["GOPROXY"] = "off"
    p = gosdk.call([gosdk.tool(have), "test", "-c", *flags, "-o", out, "."], here, have, 900, **more)
    if p is None or p.returncode or not os.path.exists(out):
        said = (p.stdout + p.stderr if p else "the compiler took too long").replace(folder, "")
        rows = [x for x in said.split("\n") if re.search(r"\.go:\d+", x) or re.search(r"cannot find|no required module|missing go\.sum|build constraints|requires go", x)]
        return None, "does not compile: " + "; ".join(x.strip()[:200] for x in rows[:4]) if rows else "does not compile: " + said.strip()[-400:]
    return {"go": have, "package": here, "marks": marks, "left": left, "copy": copy}, None


def one_step(made, step, folder, spec, fenced, lines):
    with open(os.path.join(folder, "marks"), "wb") as fh:
        fh.write(bytes(lines + 2))
    open(os.path.join(folder, "result"), "w").close()
    for n in ("root", "work"):
        shutil.rmtree(os.path.join(folder, n), True)
    if not fenced:
        os.makedirs(os.path.join(folder, "work"))
    seconds = spec.get("seconds", 20)
    job = {"folder": folder, "package": made["package"], "fence": fenced, "step": step, "env": spec.get("env") or {}, "seconds": seconds, "memory": int(spec.get("memory", 512)), "disk": int(spec.get("disk", 256)), "files": int(spec.get("files", 256)),
           "race": bool(spec.get("race")), "names": [str(n) for n in spec.get("names") or [] if re.fullmatch(r"[\w.-]+", str(n))]}
    path = os.path.join(folder, "job.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(job, fh)
    command = [os.path.realpath(sys.executable), "-I", os.path.join(HERE, "runner", "step.py"), path]
    if fenced:
        command = ["unshare", "-rnmpfui", "--kill-child", *command]
    env = None if os.name == "nt" else {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}
    p = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=os.name != "nt", cwd=folder, env=env)
    try:
        said = p.communicate(timeout=seconds + 40)[0].decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        end_group(p)
        said = ""
    m = re.search(r"^PROOF-SAID (.*)$", said, re.M)
    out = json.loads(m[1]) if m else {"fence": None, "error": "the step ended without a result: " + said[-300:], "code": None, "late": True, "log": ""}
    try:
        with open(os.path.join(folder, "result"), encoding="utf-8") as fh:
            out.update(json.load(fh))
    except ValueError:
        pass
    with open(os.path.join(folder, "marks"), "rb") as fh:
        out["ran"] = {n for n, b in enumerate(fh.read()) if b}
    return out


def end_group(p):
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
        else:
            os.killpg(p.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass
    p.wait()


def near(marked, span):
    """The marks that stand for the flagged lines: those inside of them, or the last one before when a line has none of its own."""
    inside = {n for n in marked if span[0] <= n <= span[1]}
    before = [n for n in marked if n < span[0]]
    return inside or set(before[-1:]) or set(marked[:1])


def frames(text, file):
    """The lines of the flagged file in a trace, but only of its goroutines that matter: all of them."""
    base = os.path.basename(file)
    return {int(n) for n in re.findall(r"[/\\]" + re.escape(base) + r":(\d+)", text)}


def run_proof(proof, finding, root, go=None, spec=None, computer=None, span=None):
    """One result for one finding on one copy of the code. span = lines that must have run."""
    spec, span = spec or {}, span or (finding["line"], finding["end_line"])
    whole = finding["scope_lines"] if span == (finding["line"], finding["end_line"]) and finding.get("scope_lines") else span
    fenced, why = fence()
    if not fenced and not computer:
        return {"result": "inconclusive", "detail": {}, "errors": [f"nothing was run, because {why}. On a computer that is there for tests, a person can start it with --test-computer"]}
    with tempfile.TemporaryDirectory(prefix="goproof") as folder:
        folder = os.path.realpath(folder)
        made, problem = build(proof, spec, root, finding["file"], go, folder)
        if problem:
            return {"result": "inconclusive", "detail": {}, "errors": [problem]}
        detail = {"go": made["go"][0], "computer": "private computer without network" if fenced else f"test computer: {computer}"}
        if made["left"]:
            detail["not_copied"] = f"{len(made['left'])} large files, such as {made['left'][0]}"
        with open(os.path.join(root, *finding["file"].split("/")), "rb") as fh:
            lines = fh.read().count(b"\n") + 2
        s = {k: one_step(made, k, folder, spec, fenced, lines) for k in STEPS}
        clear(folder)
    return judge(s, finding, near(made["marks"], span), span, whole, detail, spec)


def clear(folder):
    """The module cache is read-only, and a step can leave such files, too."""
    for b, dirs, _ in os.walk(folder):
        for d in dirs:
            try:
                os.chmod(os.path.join(b, d), 0o700)
            except OSError:
                pass


def crash_of(x, file, whole):
    """(text of the crash, did it happen in the flagged function). A crash of the whole program, a panic of the step, a race, or no answer."""
    log = x["log"]
    text = x.get("panic")
    trace = x.get("stack") or ""
    if text is None and x.get("returned") is None:
        m = CRASH.search(log)
        text = m[1] if m else None
        trace = log[m.start():] if m else ""
        first = trace.split("\n\ngoroutine ", 2)            # the goroutine that failed stands first
        trace = "\n\ngoroutine ".join(first[:2]) if text and text.startswith("panic") else trace
    if text is None:
        return None, False
    return text, any(whole[0] <= n <= whole[1] for n in frames(trace, file))


def judge(s, finding, need, span, whole, detail, spec):
    """What the three steps show together."""
    file, errors = finding["file"], []
    crash = {k: crash_of(x, file, whole) for k, x in s.items()}
    race = {k: RACE in x["log"] and any(whole[0] <= n <= whole[1] for n in frames("".join(re.findall(RACE + r"(.*?)={10}", x["log"], re.S)), file)) for k, x in s.items()}
    hang = {k: x["late"] and any(whole[0] <= n <= whole[1] for n in frames(x["log"], file)) for k, x in s.items()}
    ended = {k: x["code"] not in (0, None, 66) and x.get("returned") is None and crash[k][0] is None and not x["late"] for k, x in s.items()}      # os.Exit, log.Fatal, or killed
    normal, quiet, attack = s["normalUse"], s["control"], s["attack"]
    detail["normal_use"] = normal.get("returned") is True and not race["normalUse"]
    detail["control"] = quiet.get("returned") is True or race["control"] or bool(crash["control"][0])
    detail["attack_effect"] = attack.get("returned") is True or crash["attack"][1] or race["attack"] or hang["attack"] or ended["attack"] and bool(attack["ran"] & need)
    if crash["attack"][1]:
        detail["report"] = crash["attack"][0][:300]
    elif race["attack"]:
        detail["report"] = "a data race in the flagged function"
    elif hang["attack"]:
        detail["report"] = "no answer in time, and the flagged code was still running or waiting"
    elif ended["attack"] and detail["attack_effect"]:
        detail["report"] = f"the code ended the whole program with code {attack['code']}"
    if attack.get("notes"):
        detail["notes"] = "; ".join(attack["notes"])[:400]
    ran = set().union(*(x["ran"] for x in s.values()))
    detail["flagged_code_ran"] = bool(ran & need)
    for k, x in s.items():
        if x["fence"]:
            errors.append(f"{k}: nothing was run, because the private computer is not closed: {x['fence']}")
        elif x["error"]:
            errors.append(f"{k}: {x['error']}")
        elif not x.get("started"):
            errors.append(f"{k}: the process did not start: {x['log'][-300:].strip()}")
    if errors:
        return {"result": "inconclusive", "detail": detail, "errors": errors}
    last = lambda x: ("; last output: " + " ".join(x["log"].split())[-300:]) if x["log"].strip() else ""
    if not detail["normal_use"]:
        errors.append("normalUse " + (f"failed: {crash['normalUse'][0][:200]}" if crash["normalUse"][0] else "took too long" if normal["late"] else "shows a data race" if race["normalUse"] else "did not return true: ordinary use does not work") + ("" if crash["normalUse"][0] else last(normal)))
    if detail["control"]:
        errors.append("control reports an attack on harmless input" + (f": {crash['control'][0][:200]}" if crash["control"][0] else ""))
    elif quiet["late"] or quiet.get("returned") is None:
        errors.append("control " + ("took too long" if quiet["late"] else "ended the program") + last(quiet))
    if crash["attack"][0] and not detail["attack_effect"]:
        errors.append(f"the attack ended outside the flagged function: {crash['attack'][0][:200]}")
    elif attack["late"] and not detail["attack_effect"]:
        errors.append("the attack took too long, and not in the flagged function")
    if not detail["flagged_code_ran"]:
        errors.append(f"lines {span[0]}-{span[1]} of {file} never ran, so the test proves nothing")
    away = next((m for m in (NOWAY.search((x.get("panic") or "") + x["log"]) for x in s.values()) if m), None)
    if away and not detail["attack_effect"]:
        errors.append(f"a step tried to reach another computer, and there is none: {away[0][:120]}. Name it in names, and play it in the proof")
    return {"result": "inconclusive" if errors else "confirmed" if detail["attack_effect"] else "not_reproduced", "detail": detail, "errors": errors}


def skeleton(f):
    entry = {"fingerprint": f["fingerprint"], "rule": f["rule"], "where": f"{f['file']}:{f['line']}", "input_source": "", "impact": "", "proof": None, "build": {}, "no_proof_reason": None, "note": ""}
    if f["rule"].startswith("GO-QLT-"):        # settled by reading; nothing to attack
        entry.update(no_proof_reason="inspection", input_source="none, this is a quality finding", impact="other defects are harder to find and to test")
    return entry


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(results, scan_result, target):
    order = ["confirmed", "needs_human", "inconclusive", "not_reproduced"]
    results = sorted(results, key=lambda r: (order.index(r["result"]), r["finding"]["file"], r["finding"]["line"]))
    count = {k: sum(r["result"] == k for r in results) for k in order}
    out = [f"# Go security defect test report: {target}", "",
           f"**{count['confirmed']} confirmed**, {count['needs_human']} need a person, {count['inconclusive']} inconclusive, {count['not_reproduced']} not reproduced. "
           f"{scan_result['files_scanned']} files and {scan_result['functions']} functions read, {len(scan_result['not_scanned'])} files not fully read.", ""]
    out += [f"- Not fully read: `{n['file']}` ({n['reason']})" for n in scan_result["not_scanned"]]
    out += ["", "| Result | What | Where | ID |", "|---|---|---|---|"]
    out += [f"| {r['result'].replace('_', ' ')} | {r['finding']['cwe']} {cell(r['finding']['title'])} | `{cell(r['finding']['file'])}:{r['finding']['line']}` | {r['finding']['fingerprint']} |" for r in results]
    for r in results:
        f, e = r["finding"], r["entry"]
        out += ["", f"## {f['file']}:{f['line']} ({r['result'].replace('_', ' ')})", "", f"**{f['cwe']} {f['title']}**, in `{f['scope']}`", "", "```go", f["code"], "```", ""]
        if f.get("also"):
            out.append(f"- Also reported by: {cell('; '.join(map(str, f['also']))[:400])}")
        if f.get("note"):
            out.append(f"- What the scanner saw: {f['note']}")
        out += [f"- Where the input comes from: {e.get('input_source')}", f"- What could happen: {e.get('impact')}"]
        if e.get("no_proof_reason"):
            out.append(f"- Not tested: {NO_PROOF.get(e['no_proof_reason'], e['no_proof_reason'])}")
        out += [f"- {k.replace('_', ' ').capitalize()}: {cell(v)}" for k, v in (r.get("detail") or {}).items()]
        out += [f"- Problem: {p}" for p in r["errors"]]
        if e.get("note"):
            out.append(f"- Note: {e['note']}")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("init", "run", "go"))
    ap.add_argument("--target")
    ap.add_argument("--record")
    ap.add_argument("--out", default="defect-test-results")
    ap.add_argument("--go", help="version for the proofs, such as 1.21, when the record does not say one")
    ap.add_argument("--test-computer", metavar="WHO, WHICH", help="a person says that this computer is there for tests and may be changed; needed where no private computer can be made")
    ap.add_argument("--sarif", action="append", default=[], help="result file of another analyzer, as for scan.py")
    ap.add_argument("--dispositions")
    ap.add_argument("--facts", help="library facts from deps.py")
    ap.add_argument("--analyze", action="store_true")
    if sys.argv[1:2] == ["go"]:
        for v, _, p in gosdk.roots():
            print(f"Go {v:<10} {p}")
        ok, why = fence()
        print("fence      " + ("each step gets a private computer without network" if ok else f"none: {why}. Proofs need --test-computer"))
        return 0 if gosdk.roots() else 2
    a = scanner.parse(ap)
    if not a.target or not a.record:
        ap.error("--target and --record are needed")
    if not os.path.isdir(a.target):
        ap.error("--target must be a folder")
    if a.test_computer is not None and len(a.test_computer.split(",")) < 2:
        ap.error("--test-computer needs the name of the person and of the computer, with a comma between them")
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
                r.update(run_proof(path, f, a.target, a.go, entry.get("build"), a.test_computer))
            else:
                r.update(result="inconclusive", errors=[f"proof file {entry['proof']} does not exist"])
        results.append(r)
        print(f"{r['result']:<15} {f['rule']} {f['file']}:{f['line']}" + "".join(f"\n                {p}" for p in r["errors"]))
    for fp in entries:
        print(f"record entry {fp} matches nothing in the code any more")
    scanner.exposure.keep_private(a.out) if scanner.exposure else os.makedirs(a.out, exist_ok=True)
    count = {k: sum(r["result"] == k for r in results) for k in ("confirmed", "needs_human", "inconclusive", "not_reproduced")}
    with open(a.record, encoding="utf-8") as fh:
        before = json.load(fh).get("attribution") or ()
    who = scanner.trail("findings tested", ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in count.items() if n) or "none", os.path.basename(os.path.abspath(a.target)), before, os.path.basename(a.record))
    with open(os.path.join(a.out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": scanner.TOOL, "version": scanner.VERSION, "not_scanned": found["not_scanned"], "results": results, "attribution": who}, fh, indent=2)
    with open(os.path.join(a.out, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(report(results, found, os.path.basename(os.path.abspath(a.target))) + scanner.trail_text(who))
    return 1 if any(r["result"] == "inconclusive" for r in results) or found["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
