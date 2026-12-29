#!/usr/bin/env python3
"""Prove or reject candidate defects by building and running small tests. The result comes from the test, not from the AI.

  python3 prove.py init --target PATH --record record.json [--dispositions FILE]
  python3 prove.py run  --target PATH --record record.json --out DIR [--dotnet 8.0] [--dispositions FILE]
  python3 prove.py dotnet                                    which versions this machine has: SDKs, runtimes, Mono

init  scans the target and writes one record entry per open candidate, for the agent to fill in.
run   scans again (so no candidate can be left out), compiles every proof with the code under test, runs each step in
      its own process, and writes results.json and report.md. The flagged file goes in as a copy with a mark before each
      statement, which says that the line ran; your file is not changed. On Linux the process has a network of its own
      without a way out. On .NET 5 and later connections and name lookups are watched from inside on every system.

Results:  confirmed       normal use works, harmless input is quiet, and the attack takes effect
          not_reproduced  normal use works and the attack has no effect
          needs_human     cannot be shown by a safe local test; the reason is recorded
          inconclusive    the test did not build or run properly; this never counts as a pass

Needs the .NET SDK 6 or later to compile. The tests then run on every version found: .NET, .NET Core, Mono, and .NET Framework on Windows.
Exit codes: 0 = every candidate has a result, 1 = something is inconclusive or missing, 2 = error.
"""
import argparse
import atexit
import functools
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
import scan as scanner      # noqa: E402
import sdk                  # noqa: E402
from rules import INSPECTION, RULES     # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
INSPECTION = INSPECTION | {r for r in scanner.RULES if r.startswith("EXP-")} | {r for r in RULES if r.startswith(("CS-BLD-", "CS-ASM-", "CS-PKG-", "CS-RUN-", "CS-OLD-", "CS-WFM-"))}
NO_PROOF = {"intentional": "The code does this on purpose; a person decides if that is acceptable",
            "inspection": "Visible in the source, build, setting or compiled file; no test needed to see it",
            "needs_windows": "Needs Windows: .NET Framework, a window, a service, COM or the registry; see test_kit",
            "needs_equipment": "Needs a controller, gateway, small device, license or a live service that is not available",
            "unsafe_to_test": "A test could cause harm"}
TEXT_FIELDS = ("input_source", "impact")
FRAME = re.compile(r"^PROOF-AT (.*?) (\S+) (\d+)$", re.M)
ENDED = re.compile(r"^PROOF: ((?:ended by|a thread was ended by|the code ended the whole program)[^\n]*)", re.M)
CRASH = re.compile(r"Stack overflow\.|Fatal error\.[^\n]*|Process terminated\.[^\n]*|Out of memory\.?|Got a SIG(?:SEGV|ABRT)[^\n]*|Unhandled exception\. System\.(?:OutOfMemory|AccessViolation|StackOverflow)[^\n]*")
NOWAY = re.compile(r"Network is unreachable|Resource temporarily unavailable|Name or service not known|Temporary failure in name resolution|No such host is known|Could not resolve host|nodename nor servname[^\n]*")
NETWORK = re.compile(r"System\.Net|HttpClient|WebClient|WebRequest|TcpClient|UdpClient|\bSocket\b|\bDns\b|SmtpClient|SqlConnection|Process\.Start|ProcessStartInfo")
AWAY = re.compile(r"\bUdpClient|\bSendTo(Async)?\(|SocketType\.(Dgram|Raw)|\bnew Ping\b|\bProcess\.Start\(|ProcessStartInfo\b")     # what .NET does not report from inside
ROOM = 4 * 513
_made = {}


def versions():
    """[(name, (version, installation, folder))] of every runtime a proof can run on."""
    out = [(".".join(v.split(".")[:2]), (v, r, folder)) for v, r, folder in sdk.runtimes()]
    if sdk.mono()[0]:
        out.append(("mono", (sdk.mono()[0], None, None)))
    if sdk.framework():
        out.append(("framework", (sdk.framework(), None, None)))
    return out


def pick(want):
    have = dict(versions())
    if want:
        want = re.sub(r"^net(coreapp)?(?=\d)", "", str(want)).split("-")[0]
        want = want if "." in want or not want.isdigit() else want + ".0"
        return want, have.get(want)
    return next(iter(have.items()), (None, None))


def clean(**more):
    """Only what .NET needs. No tokens, no options from outside."""
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1", "DOTNET_EnableDiagnostics": "0", "COMPlus_EnableDiagnostics": "0"}
    if os.name == "nt":
        env.update({k: os.environ[k] for k in ("SYSTEMROOT", "PATH", "TEMP", "TMP", "windir") if k in os.environ})
    return {**env, **more}


def config(path, version, web, switches=None):
    """The file that says which runtime a program starts with."""
    major = int(version.split(".")[0])
    names = ["Microsoft.NETCore.App"] + (["Microsoft.AspNetCore.App"] if web else [])
    parts = [{"name": n, "version": version} for n in names]
    options = {"tfm": ("net" if major >= 5 else "netcoreapp") + ".".join(version.split(".")[:2]), "configProperties": dict(switches or {})}
    options.update({"frameworks": parts} if major >= 3 and web else {"framework": parts[-1]})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"runtimeOptions": options}, fh)


@functools.lru_cache(None)
def fence():
    """Can this system give a process a network of its own, without a way out?"""
    if not sys.platform.startswith("linux") or not shutil.which("unshare") or not shutil.which("ip"):
        return False
    try:
        return subprocess.run(["unshare", "-rnm", "sh", "-c", "ip link set lo up && mount --bind /etc/hosts /etc/hosts"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def folder_for(key):
    if key not in _made:
        _made[key] = tempfile.mkdtemp(prefix="proofdotnet")
        atexit.register(shutil.rmtree, _made[key], True)
        return _made[key], True
    return _made[key], False


def csc(root, program, options, sources, out):
    p = subprocess.run([sdk.host(root), program, "/noconfig", "/nologo", "/nostdlib+", "/debug:portable", "/optimize+", "/nowarn:1701,1702,1685", "/out:" + out, *options, *sources], capture_output=True, text=True, errors="replace", env=clean(HOME=tempfile.gettempdir()))
    return "; ".join(re.findall(r"error [^\n]*", p.stdout)[:3]) or p.stderr[-300:] or p.stdout[-300:] if p.returncode else None


def builder():
    """The program that marks and compiles, made once. Returns (command, problem)."""
    have = [x for x in sdk.compilers() if int(x[0].split(".")[0]) >= 6 and any(v.split(".")[0] == x[0].split(".")[0] and r == x[1] for v, r, _ in sdk.runtimes())]
    if not have:
        return None, "no .NET SDK 6 or later on this machine; it is needed to compile the test"
    version, root, program = have[0]
    roslyn = os.path.dirname(program)
    folder, new = folder_for("builder")
    dll = os.path.join(folder, "ProofBuild.dll")
    if new:
        run = next(v for v, r, _ in sdk.runtimes() if v.split(".")[0] == version.split(".")[0] and r == root)
        config(os.path.join(folder, "ProofBuild.runtimeconfig.json"), run, False)
        line = ".".join(run.split(".")[:2])
        refs = [*sdk.references(line), *[os.path.join(roslyn, n) for n in ("Microsoft.CodeAnalysis.dll", "Microsoft.CodeAnalysis.CSharp.dll")]]
        problem = csc(root, program, ["/target:exe", *["/r:" + p for p in refs]], [os.path.join(HERE, "runner", "ProofBuild.cs")], dll)
        if problem:
            return None, "the builder of the skill does not compile: " + problem
    return [sdk.host(root), "exec", dll, roslyn], None


def starter(name, found):
    """The program that runs one step, made once for each version. Returns (file, problem)."""
    folder, new = folder_for("start " + name)
    out = os.path.join(folder, "ProofStart.exe" if name in ("mono", "framework") else "ProofStart.dll")
    if new:
        version, root, program = sdk.compilers()[0]
        refs = libraries(name, found, False)
        define = defines(name)
        problem = csc(root, program, ["/target:exe", "/langversion:latest", "/define:" + ";".join(define), *["/r:" + p for p in refs]], [os.path.join(HERE, "runner", "ProofStart.cs")], out)
        if problem:
            return None, f"the test runner does not compile for {name}: {problem}"
    return (out, None) if os.path.exists(out) else (None, f"the test runner does not compile for {name}")


def libraries(name, found, web):
    if name in ("mono", "framework"):
        return sdk.old_references(found[0] if name == "framework" else None)
    return sdk.references(name, web)


def defines(name):
    if name in ("mono", "framework"):
        return ["TRACE", "NETFRAMEWORK", "NET48"] + [f"NET{x}_OR_GREATER" for x in (45, 451, 452, 46, 461, 462, 47, 471, 472, 48)] + (["MONO"] if name == "mono" else [])
    major, minor = (int(x) for x in name.split("."))
    core = [f"NETCOREAPP{x}_OR_GREATER" for x in ("2_0", "2_1", "3_0", "3_1") if tuple(map(int, x.split("_"))) <= (major, minor)]
    new = [f"NET{x}_0_OR_GREATER" for x in range(5, major + 1)]
    return ["TRACE", "NETCOREAPP", *core, *new, *(["NET", f"NET{major}_{minor}"] if major >= 5 else [f"NETCOREAPP{major}_{minor}"])]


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


KIND = re.compile(r"\b(?:class|struct|interface|enum|record(?:\s+(?:class|struct))?|delegate\s+[\w<>\[\].,? ]+?)\s+(\w+)")


@functools.lru_cache(8)
def index(root):
    """{name of a type: files that declare it} for the code under test, and which files hold a part of a partial type."""
    names, parts, uses = {}, {}, set()
    for b, dirs, fs in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in scanner.SKIP_DIRS)
        for n in sorted(fs):
            p = os.path.join(b, n)
            if n.endswith(".cs") and not n.endswith((".AssemblyInfo.cs", ".AssemblyAttributes.cs")):
                with open(p, encoding="utf-8-sig", errors="replace") as fh:
                    text = re.sub(r"/\*.*?\*/|//[^\n]*", "", fh.read(), flags=re.S)
                for m in KIND.finditer(text):
                    names.setdefault(m[1], []).append(p)
                    if re.search(r"\bpartial\s+$", text[max(0, m.start() - 12):m.start()]):
                        parts.setdefault(m[1], []).append(p)
                if re.search(r"^\s*global\s+using\b", text, re.M):
                    uses.add(p)
    return names, parts, uses


def closure(files, root):
    """The files, and the other parts of their partial types."""
    _, parts, uses = index(root)
    out = list(files) + [p for p in sorted(uses) if p not in files]
    for group in parts.values():
        if any(p in out for p in group):
            out += [p for p in group if p not in out]
    return out


def implicit(root, file, web):
    """The using lines that a project adds by itself."""
    folder = os.path.dirname(os.path.join(root, file))
    while True:
        for p in glob.glob(os.path.join(glob.escape(folder), "*.csproj")) + glob.glob(os.path.join(glob.escape(folder), "Directory.Build.props")):
            with open(p, encoding="utf-8-sig", errors="replace") as fh:
                text = fh.read()
            if re.search(r"<ImplicitUsings>\s*(enable|true)", text):
                more = ["Microsoft.AspNetCore.Builder", "Microsoft.AspNetCore.Hosting", "Microsoft.AspNetCore.Http", "Microsoft.AspNetCore.Routing", "Microsoft.Extensions.Configuration", "Microsoft.Extensions.DependencyInjection", "Microsoft.Extensions.Hosting", "Microsoft.Extensions.Logging", "System.Net.Http.Json"]
                return ["System", "System.Collections.Generic", "System.IO", "System.Linq", "System.Net.Http", "System.Threading", "System.Threading.Tasks"] + (more if web else [])
        if os.path.abspath(folder) == os.path.abspath(root) or os.path.dirname(folder) == folder:
            return []
        folder = os.path.dirname(folder)


def build(proof, spec, root, file, dotnet, folder):
    """Compile the proof with the code under test. Returns (what to run, error)."""
    kit, spec = os.path.dirname(os.path.abspath(proof)), spec or {}
    name, found = pick(spec.get("dotnet") or dotnet)
    if found is None:
        return None, f".NET {name or ''} is not on this machine. It has: {', '.join(n for n, _ in versions()) or 'none'}"
    command, problem = builder()
    if problem:
        return None, problem
    start, problem = starter(name, found)
    if problem:
        return None, problem
    with open(proof, encoding="utf-8-sig") as fh:
        body = fh.read()
    bare = re.sub(r"/\*.*?\*/|//[^\n]*", "", body, flags=re.S)
    space = re.search(r"^\s*namespace\s+([\w.]+)", bare, re.M)
    main = re.search(r"\bclass\s+(\w*Proof\w*)", bare) or re.search(r"\bclass\s+(\w+)", bare)
    if not main:
        return None, "the proof has no class"
    mark = os.path.join(root, file) if file.endswith(".cs") else ""
    sources = closure([os.path.join(root, x) for x in spec.get("sources", [file] if mark else [])], root)
    stubs = [q for x in spec.get("stubs", []) for q in (sorted(glob.glob(os.path.join(kit, x, "**", "*.cs"), recursive=True)) if os.path.isdir(os.path.join(kit, x)) else [os.path.join(kit, x)])]
    libs = [q for x in spec.get("libs", []) for q in (sorted(glob.glob(os.path.join(root, x, "*.dll"))) if os.path.isdir(os.path.join(root, x)) else [os.path.join(root, x)])]
    out = os.path.join(folder, "proof.dll")
    names, tried = index(root)[0], set()
    for _ in range(15):
        text = ""
        for p in [*sources, *stubs, proof]:
            with open(p, encoding="utf-8-sig", errors="replace") as fh:
                text += fh.read()
        web = name not in ("mono", "framework") and bool(spec.get("web", re.search(r"\bMicrosoft\.(AspNetCore|Extensions)\b", text)))
        refs = libraries(name, found, web)
        if not refs:
            return None, f"no reference files for .NET {name}"
        tools = sdk.generators(name, web) if re.search(r"\bpartial\b", text) and re.search(r"GeneratedRegex|JsonSerializable|LoggerMessage|LibraryImport", text) else []
        rows = [("out", out), ("mark", mark), ("marks", str(spec.get("marks", "all"))), ("how", "release" if spec.get("release") else "debug"), ("ref", start)]
        rows += [("how", "checked")] if spec.get("checked") else []
        rows += [("lang", str(spec["lang"]))] if spec.get("lang") else []
        rows += [("source", os.path.abspath(p)) for p in [*sources, *stubs, proof]] + [("ref", p) for p in [*refs, *libs]] + [("generator", p) for p in tools]
        rows += [("define", d) for d in [*defines(name), *spec.get("define", [])]] + [("usings", u) for u in implicit(root, file, web)]
        with open(os.path.join(folder, "list.txt"), "w", encoding="utf-8") as fh:
            fh.write("".join(f"{k} {v}\n" for k, v in rows))
        p = subprocess.run([*command, os.path.join(folder, "list.txt")], capture_output=True, text=True, errors="replace", cwd=folder, env=clean(HOME=folder))
        if not p.returncode:
            break
        lost = {n for x in re.findall(r"error CS(?:0246|0103|0234|0535|0115|8795|0012|0534): ([^\n]*)", p.stdout) for n in re.findall(r"'([\w.]+?)(?:<[^']*)?'", x)}
        more = [q for n in sorted(lost) for q in names.get(n.split(".")[-1], []) if q not in sources and q not in tried]
        if not more:
            break
        tried |= set(more)
        sources = closure(sources + more, root)
    if p.returncode:
        first = re.findall(r"([^/\\\n]*\(\d+\)): error (CS\d+: [^\n]*)", p.stdout)[:3]
        return None, "does not compile: " + ("; ".join(f"{a} {b}" for a, b in first) or (p.stdout + p.stderr)[-300:])
    spans = {}
    with open(out + ".lines", encoding="utf-8") as fh:
        for line in fh:
            a, b = line.split()
            spans.setdefault(int(a), set()).add(int(b))
    if name not in ("mono", "framework"):
        config(os.path.join(folder, "run.json"), found[0], web, spec.get("switches"))
    return {"name": name, "found": found, "start": start, "proof": out, "spans": spans, "libs": libs, "network": bool(NETWORK.search(text)), "away": bool(AWAY.search(text)), "main": (space[1] + "." if space else "") + main[1], "folder": folder}, None


def end_group(p):
    """End a program and everything it started."""
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
        else:
            os.killpg(p.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass
    p.wait()


def run_step(made, step, file, root, spec):
    seconds, size = spec.get("seconds", 20), 0
    with open(os.path.join(root, file), "rb") as fh:
        size = fh.read().count(b"\n") + 2
    with tempfile.TemporaryDirectory(prefix="proof") as work, tempfile.TemporaryDirectory(prefix="proofout") as out:
        hosts = {k.lower(): v for k, v in spec.get("hosts", {}).items() if re.match(r"127\.|::1$", v)}
        with open(os.path.join(out, "hosts"), "w") as fh:
            fh.write("127.0.0.1 localhost\n::1 localhost\n" + "".join(f"{v} {k}\n" for k, v in hosts.items()))
        marks = os.path.join(out, "marks")
        with open(marks, "wb") as fh:
            fh.write(bytes(ROOM + size))
        limit = spec.get("memory", 256)
        env = clean(HOME=work, TMPDIR=work, PROOF_WORK=work, PROOF_MARKS=marks, PROOF_LIBS=os.pathsep.join(os.path.abspath(p) for p in made["libs"]), **{k: v for k, v in spec.get("env", {}).items() if not k.startswith(("PROOF_", "DOTNET_ROOT", "PATH"))})
        args = [made["start"], made["proof"], made["main"], step, str(seconds), "localhost", *hosts]
        if made["name"] == "mono":
            env["MONO_GC_PARAMS"] = f"max-heap-size={limit}m"
            command = [made["found"][0], "--debug", *args]
        elif made["name"] == "framework":
            command = args
        else:
            old = int(made["name"].split(".")[0]) < 5
            env.update({"DOTNET_GCHeapHardLimit": f"{limit << 20:x}", "COMPlus_GCHeapHardLimit": f"{limit << 20:x}", "DOTNET_ROOT": made["found"][1]}, **({"DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"} if old else {}))
            command = [sdk.host(made["found"][1]), "exec", "--runtimeconfig", os.path.join(made["folder"], "run.json"), *args]
        if fence():
            command = ["unshare", "-rnm", "sh", "-c", f'ip link set lo up && mount --bind {out}/hosts /etc/hosts && exec "$@"', "sh", *command]
        with open(os.path.join(out, "log"), "wb") as fh:
            p = subprocess.Popen(command, cwd=work, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT, env=env, start_new_session=True)
            try:
                p.wait(seconds + 20)
                stuck = False
            except subprocess.TimeoutExpired:
                stuck = True
            finally:
                end_group(p)
        with open(os.path.join(out, "log"), encoding="utf-8", errors="replace") as fh:
            log = fh.read(4_000_000)
        killed = {-6: "abort", -11: "forbidden memory", 134: "abort", 139: "forbidden memory", 3221225477: "forbidden memory", 3221225725: "stack overflow"}.get(p.returncode) if not stuck and not end_group(p) else None
        with open(marks, "rb") as fh:
            raw = fh.read()
    begun = {n for n, b in enumerate(raw[ROOM:]) if b}
    ran = {x for n in begun for x in made["spans"].get(n, {n})}
    last = {int(n) for n in re.findall(r"^PROOF-LAST (\d+)$", log, re.M)} or {n for n in (int.from_bytes(raw[i:i + 4], "little") for i in range(0, ROOM, 4)) if n}
    end = re.search(r"^PROOF: returned (true|false|.*)$", log, re.M)
    left = re.search(r"^PROOF-LEFT (.*)", log, re.M)
    noway = NOWAY.search(log) if fence() else None
    mine = os.path.basename(file)
    frames = {int(n) for f, c, n in FRAME.findall(log) if f == mine}
    return {"returned": end[1] if end else None, "ended": [x.strip() for x in ENDED.findall(log)] + (CRASH.findall(log)[:1] or [f"the system ended the process: {killed}"] if killed else CRASH.findall(log)[:1]), "frames": frames, "last": last, "ran": ran | frames,
            "left": left[1] if left else f"the way out is closed: {noway[0]}" if noway and not (end and end[1] == "true" and step == "normalUse") else None, "late": stuck or "PROOF: no answer in time" in log, "log": log[-4000:],
            "started": "PROOF: started" in log and "NOT STARTED" not in log}


STEPS = {"normalUse": "NormalUse", "control": "Control", "attack": "Attack"}


def run_proof(proof, finding, root, dotnet=None, span=None, spec=None):
    """One result for one finding on one copy of the code. span = lines that must have run."""
    root, span, spec = os.path.abspath(root), span or (finding["line"], finding["end_line"]), spec or {}
    whole = finding["scope_lines"] if span == (finding["line"], finding["end_line"]) and finding.get("scope_lines") else span
    errors, detail = [], {}
    with tempfile.TemporaryDirectory(prefix="csproof") as folder:
        made, problem = build(proof, spec, root, finding["file"], dotnet, folder)
        if problem:
            return {"result": "inconclusive", "detail": detail, "errors": [problem]}
        detail["dotnet"] = made["name"]
        inside_guard = made["name"] not in ("mono", "framework") and int(made["name"].split(".")[0]) >= 5
        if made["network"] and not fence() and not inside_guard:
            return {"result": "inconclusive", "detail": detail, "errors": [f"this code uses the network, and on this system nothing shows whether it leaves the machine on {made['name']}; use .NET 5 or later, or Linux"]}
        if made["away"] and not fence():
            return {"result": "inconclusive", "detail": detail, "errors": ["datagrams, pings and other programs can be watched on Linux only, where the test gets a network without a way out"]}
        if spec.get("hosts") and not fence():
            return {"result": "inconclusive", "detail": detail, "errors": ["names of other computers can be given to the test on Linux only"]}
        s = {k: run_step(made, v, finding["file"], root, spec) for k, v in STEPS.items()}
    inside = lambda x: any(whole[0] <= n <= whole[1] for n in x["frames"])
    normal, quiet, attack = s["normalUse"], s["control"], s["attack"]
    detail["normal_use"] = normal["returned"] == "true" and not normal["ended"]
    detail["control"] = quiet["returned"] == "true" or bool(quiet["ended"])
    crashed = [x for x in attack["ended"] if not x.startswith(("ended by", "a thread was ended"))]
    stopped = bool(attack["ended"]) and (inside(attack) or bool(crashed) and any(whole[0] <= n <= whole[1] for n in attack["last"]))
    hang = attack["late"] and any(whole[0] <= n <= whole[1] for n in attack["last"])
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
            errors.append(f"{k}: the process did not start" + (f": {x['log'][-200:].strip()}" if x["log"].strip() else ""))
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
    if f["rule"].startswith("CS-QLT-"):        # settled by reading; nothing to attack
        entry.update(no_proof_reason="inspection", input_source="none, this is a quality finding", impact="other defects are harder to find and to test")
    return entry


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(results, scan_result, target):
    order = ["confirmed", "needs_human", "inconclusive", "not_reproduced"]
    results = sorted(results, key=lambda r: (order.index(r["result"]), r["finding"]["file"], r["finding"]["line"]))
    count = {k: sum(r["result"] == k for r in results) for k in order}
    out = [f"# C# and .NET security defect test report: {target}", "",
           f"**{count['confirmed']} confirmed**, {count['needs_human']} need a person, {count['inconclusive']} inconclusive, {count['not_reproduced']} not reproduced. "
           f"{scan_result['files_scanned']} files and {scan_result['functions']} methods read, {len(scan_result['not_scanned'])} files not fully read.", ""]
    out += [f"- Not fully read: `{n['file']}` ({n['reason']})" for n in scan_result["not_scanned"]]
    out += ["", "| Result | What | Where | ID |", "|---|---|---|---|"]
    out += [f"| {r['result'].replace('_', ' ')} | {r['finding']['cwe']} {cell(r['finding']['title'])} | `{cell(r['finding']['file'])}:{r['finding']['line']}` | {r['finding']['fingerprint']} |" for r in results]
    for r in results:
        f, e = r["finding"], r["entry"]
        out += ["", f"## {f['file']}:{f['line']} ({r['result'].replace('_', ' ')})", "", f"**{f['cwe']} {f['title']}**, in `{f['scope']}`", "", "```csharp", f["code"], "```", ""]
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
    ap.add_argument("action", choices=("init", "run", "dotnet"))
    ap.add_argument("--target")
    ap.add_argument("--record")
    ap.add_argument("--out", default="defect-test-results")
    ap.add_argument("--dotnet", help="version for the proofs, such as 8.0, 3.1, mono or framework, when the record does not say one")
    ap.add_argument("--sarif", action="append", default=[], help="result file of another analyzer, as for scan.py")
    ap.add_argument("--dispositions")
    ap.add_argument("--facts", help="library facts from deps.py")
    ap.add_argument("--analyze", action="store_true")
    if sys.argv[1:2] == ["dotnet"]:
        for v, r, _ in sdk.compilers():
            print(f"SDK      {v:<12} {r}")
        for n, x in versions():
            print(f"runtime  {n:<12} {x[2] or x[0]}")
        print("network  " + ("closed for every test" if fence() else "watched from inside on .NET 5 and later"))
        return 0 if versions() and sdk.compilers() else 2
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
    if pick(a.dotnet)[1] is None:
        print(f"Error: .NET {a.dotnet or ''} was not found. This machine has: {', '.join(n for n, _ in versions()) or 'none'}", file=sys.stderr)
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
                r.update(run_proof(path, f, a.target, a.dotnet, spec=entry.get("build")))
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
