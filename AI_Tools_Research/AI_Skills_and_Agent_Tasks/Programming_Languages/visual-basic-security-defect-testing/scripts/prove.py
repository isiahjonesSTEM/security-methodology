#!/usr/bin/env python3
"""Prove or reject candidate defects by building and running small tests. The result comes from the test, not from the AI.

  python3 prove.py init --target PATH --record record.json [--dispositions FILE]
  python3 prove.py run  --target PATH --record record.json --out DIR [--dotnet 8.0] [--dispositions FILE]
  python3 prove.py export --target PATH --record record.json --out DIR      proofs of VBA and Visual Basic 6 as modules for the real editor
  python3 prove.py read --target PATH --record record.json --out DIR        the logs that came back, as results
  python3 prove.py engines                                   what this machine has: .NET, Mono, LibreOffice, script host

init  scans the target and writes one record entry per open candidate, for the agent to fill in.
run   scans again (so no candidate can be left out), runs each step of every proof in its own process, and writes results.json
      and report.md. The flagged code goes in as a copy with a mark before each statement, which says that the line ran;
      your file is not changed. On Linux the process has a network of its own without a way out.

Engines, chosen by the flagged file:
  .vb                   the Visual Basic compiler of the .NET SDK 6 or later; runs on .NET, .NET Core, Mono, and .NET Framework on Windows
  VBA, Visual Basic 6   LibreOffice in its VBA mode. It is not Microsoft Office; gaps.json names what differs
  VBScript, ASP         cscript on Windows, or the script host of Wine, which is not the one of Microsoft
A command, a message box or a Windows part is never started. It is written down (ProofSaid) or answered by a stand-in of the proof.

Results:  confirmed       normal use works, harmless input is quiet, and the attack takes effect
          not_reproduced  normal use works and the attack has no effect
          needs_human     cannot be shown by a safe local test; the reason is recorded
          inconclusive    the test did not build or run properly; this never counts as a pass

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
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engines             # noqa: E402
import scan as scanner      # noqa: E402
import sdk                  # noqa: E402
import vbfiles              # noqa: E402
import vbmodel              # noqa: E402
from rules import INSPECTION, RULES     # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
INSPECTION = INSPECTION | {r for r in scanner.RULES if r.startswith("EXP-")} | {r for r in RULES if r.startswith(("VB-BLD-", "VB-BIN-", "VB-OLD-", "VB-XLS-"))}
NO_PROOF = {"intentional": "The code does this on purpose; a person decides if that is acceptable",
            "inspection": "Visible in the source, build, setting or compiled file; no test needed to see it",
            "needs_windows": "Needs Windows, Microsoft Office, Visual Basic 6 or the product of a vendor; see test_kit",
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
    if sdk.mono():
        out.append(("mono", (sdk.mono(), None, None)))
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


def csc(root, folder, options, sources, out):
    p = subprocess.run([sdk.host(root), os.path.join(folder, "csc.dll"), "/noconfig", "/nologo", "/nostdlib+", "/debug:portable", "/optimize+", "/nowarn:1701,1702,1685", "/out:" + out, *options, *sources], capture_output=True, text=True, errors="replace", env=clean(HOME=tempfile.gettempdir()))
    return "; ".join(re.findall(r"error [^\n]*", p.stdout)[:3]) or p.stderr[-300:] or p.stdout[-300:] if p.returncode else None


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


def options_of(root, file):
    """What the project file says to the compiler: options, name space of the project, and names that are always imported."""
    folder, out = os.path.dirname(os.path.join(root, file)), {}
    while True:
        for p in sorted(glob.glob(os.path.join(glob.escape(folder), "*.vbproj"))):
            with open(p, encoding="utf-8-sig", errors="replace") as fh:
                text = fh.read()
            for key in ("OptionStrict", "OptionExplicit", "OptionInfer", "OptionCompare", "RemoveIntegerChecks", "RootNamespace", "DefineConstants"):
                m = re.search(rf"(?i)<{key}>\s*([^<]*?)\s*</", text)
                if m:
                    out[key] = m[1]
            out["Import"] = re.findall(r'(?i)<Import\s+Include="([\w.]+)"', text)
            return out
        if os.path.abspath(folder) == os.path.abspath(root) or os.path.dirname(folder) == folder:
            return out
        folder = os.path.dirname(folder)


IMPORTS = ["Microsoft.VisualBasic", "System", "System.Collections", "System.Collections.Generic", "System.Diagnostics", "System.Linq", "System.Threading.Tasks"]


@functools.lru_cache(8)
def index(root):
    """{name of a type: files that declare it}, and the files of each type that is written in several parts."""
    names, parts = {}, {}
    for u in engines.units(root):
        if u.net and u.path.lower().endswith(".vb") and not u.path.lower().endswith((".assemblyinfo.vb", ".assemblyattributes.vb")):
            for t in u.types:
                if t is not u.top and t.name:
                    names.setdefault(t.low, []).append(u.path)
                    parts.setdefault(t.low, set()).add(u.path)
    return names, {k: v for k, v in parts.items() if len(v) > 1}


def closure(files, root):
    """The files, and the other parts of their types."""
    out = list(files)
    for group in index(root)[1].values():
        if any(p in out for p in group):
            out += [p for p in sorted(group) if p not in out]
    return out


def marked(root, file, folder):
    """A copy of the flagged file with a mark before each statement."""
    u = engines.unit_of(root, file)
    lines = u.source.split("\n")
    for n, col in engines.spots(u).items():
        lines[n - 1] = lines[n - 1][:col] + f"Global.ProofMark.At({n}) : " + lines[n - 1][col:]
    path = os.path.join(folder, "marked", os.path.basename(file))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8-sig") as fh:
        fh.write("\n".join(lines))
    return path


def vbc(options, sources, out, refs, base, folder, entry):
    """Compile Visual Basic. Returns (errors as text, all output)."""
    version, root, program = sdk.compilers()[0]
    runtime = next((p for n in ("microsoft.visualbasic.core.dll", "microsoft.visualbasic.dll") for p in refs if os.path.basename(p).lower() == n), None)
    rows = ["-nologo", "-nostdlib", "-define:_MYTYPE=\\\"Empty\\\"", "-sdkpath:" + base, "-target:exe", "-main:" + entry, "-debug:portable", "-out:" + out, *options, *["-r:" + p for p in refs], *sources]
    with open(os.path.join(folder, "vb.rsp"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(x if x.startswith("-define") else f'"{x}"' for x in rows + (["-vbruntime:" + runtime] if runtime else [])))
    p = subprocess.run([sdk.host(root), os.path.join(program, "vbc.dll"), "-noconfig", "@" + os.path.join(folder, "vb.rsp")], capture_output=True, text=True, errors="replace", cwd=folder, env=clean(HOME=folder))
    return p.returncode, p.stdout + p.stderr


LOST = re.compile(r"error BC(?:30002|30451|30456|30182|40056|31091|30652|30269|30149): ([^\n]*)")


def build_net(proof, spec, root, file, dotnet, folder):
    """Compile the proof with the code under test. Returns (what to run, error)."""
    kit = os.path.dirname(os.path.abspath(proof))
    name, found = pick(spec.get("dotnet") or dotnet)
    if found is None:
        return None, f".NET {name or ''} is not on this machine. It has: {', '.join(n for n, _ in versions()) or 'none'}"
    if not [x for x in sdk.compilers() if int(x[0].split(".")[0]) >= 6]:
        return None, "no .NET SDK 6 or later on this machine; it is needed to compile the test"
    start, problem = starter(name, found)
    if problem:
        return None, problem
    with open(proof, encoding="utf-8-sig") as fh:
        body = fh.read()
    p = vbmodel.parse("proof.vb", body, "vbnet")
    main = next((t for t in p.types if t is not p.top and {"normaluse", "control", "attack"} <= {x.low for x in t.procs}), None)
    if main is None:
        return None, "the proof has no Module with NormalUse, Control and Attack"
    said = options_of(root, file)
    sources = closure(spec.get("sources", [file]), root)
    stubs = [q for x in spec.get("stubs", []) for q in (sorted(glob.glob(os.path.join(kit, x, "**", "*.vb"), recursive=True)) if os.path.isdir(os.path.join(kit, x)) else [os.path.join(kit, x)])]
    libs = [q for x in spec.get("libs", []) for q in (sorted(glob.glob(os.path.join(root, x, "*.dll"))) if os.path.isdir(os.path.join(root, x)) else [os.path.join(root, x)])]
    out, copy = os.path.join(folder, "proof.dll"), marked(root, file, folder)
    names, tried, space = index(root)[0], set(), said.get("RootNamespace", "")
    options = [f"-optionstrict{'+' if said.get('OptionStrict', '').lower() == 'on' else '-'}", f"-optionexplicit{'-' if said.get('OptionExplicit', '').lower() == 'off' else '+'}", f"-optioninfer{'-' if said.get('OptionInfer', '').lower() == 'off' else '+'}", "-optioncompare:" + (said.get("OptionCompare", "").lower() if said.get("OptionCompare", "").lower() in ("text", "binary") else "binary"),
               f"-removeintchecks{'+' if said.get('RemoveIntegerChecks', '').lower() == 'true' else '-'}", f"-optimize{'+' if spec.get('release') else '-'}", "-langversion:latest", "-nowarn", "-imports:" + ",".join(dict.fromkeys(IMPORTS + said.get("Import", []) + spec.get("imports", [])))]
    options += ["-rootnamespace:" + space] if space else []
    entry = os.path.join(folder, "ProofEntry.vb")
    with open(entry, "w", encoding="utf-8") as fh:              # a program and not a library, because only that may use End
        fh.write("Module ProofEntry\n    Sub Main()\n    End Sub\nEnd Module\n")
    options += [f"-define:{d}=True" for d in [*defines(name), *spec.get("define", [])] if "_OR_GREATER" not in d]
    for _ in range(15):
        text = body
        for q in [*[os.path.join(root, x) for x in sources], *stubs]:
            with open(q, "rb") as fh:
                text += vbfiles.text_of(fh.read())
        web = name not in ("mono", "framework") and bool(spec.get("web", re.search(r"\bMicrosoft\.(AspNetCore|Extensions)\b", text)))
        refs = libraries(name, found, web)
        if not refs:
            return None, f"no reference files for .NET {name}"
        files = [copy if x == file else os.path.join(root, x) for x in sources] + [os.path.abspath(q) for q in [*stubs, proof, entry]]
        code, log = vbc(options, files, out, [*refs, *libs, start], os.path.dirname(refs[0]), folder, (space + "." if space else "") + "ProofEntry")
        if not code:
            break
        lost = {n.lower() for x in LOST.findall(log) for n in re.findall(r"'([\w.]+)", x)}
        more = [q for n in sorted(lost) for q in names.get(n.split(".")[-1], []) if q not in sources and q not in tried]
        if not more:
            break
        tried |= set(more)
        sources = closure(sources + more, root)
    if code:
        first = re.findall(r"([^/\\\n]*\(\d+\)) : error (BC\d+: [^\n]*)", log)[:3]
        return None, "does not compile: " + ("; ".join(f"{a} {b}" for a, b in first) or log[-300:])
    if name not in ("mono", "framework"):
        config(os.path.join(folder, "run.json"), found[0], web, spec.get("switches"))
    path = main.name
    outer = main.outer
    while outer is not None and outer is not p.top:
        path, outer = outer.name + ("." if outer.kind == "namespace" else "+") + path, outer.outer
    return {"engine": "net", "name": name, "found": found, "start": start, "proof": out, "spans": {}, "libs": libs, "network": bool(NETWORK.search(text)), "away": bool(AWAY.search(text)), "main": (space + "." if space else "") + path, "folder": folder}, None


def build(proof, spec, root, file, dotnet, folder, line=0):
    """Make a proof ready to run in the engine that fits the file. Returns (what to run, error)."""
    u = engines.unit_of(root, file, line)
    if u is None:
        return None, f"{file} holds no Visual Basic that can be read"
    if u.net:
        return build_net(proof, spec, root, file, dotnet, folder)
    kind = "script" if u.dialect == "vbs" else "office"
    if not engines.version(kind):
        return None, "this machine has no LibreOffice for tests of VBA and Visual Basic 6 code; the test kit runs the same proof in Office or Visual Basic 6" if kind == "office" else "this machine has no script host; on Linux install Wine, or run the proof on Windows"
    with open(proof, "rb") as fh:
        body = vbfiles.text_of(fh.read())
    missing = {"normaluse", "control", "attack"} - {p.low for p in vbmodel.parse("proof.bas", body, "vbs" if kind == "script" else "vba").procs}
    if missing:
        return None, "the proof needs the functions NormalUse, Control and Attack; missing: " + ", ".join(sorted(missing))
    stubs = engines.stub_files(os.path.dirname(os.path.abspath(proof)), spec.get("stubs", []))
    try:
        if kind == "office":
            engines.office_profile(os.path.join(folder, "profile"), engines.office_modules(root, file, line, body, stubs, spec.get("sources")))
            scope = next((p for p in u.procs if p.line <= line <= p.end), None)
            return {"engine": "office", "explicit": scope is not None and bool(engines.EXPLICIT.search("\n".join(u.source.split("\n")[scope.line - 1:scope.end]))), "name": "LibreOffice " + engines.version("office"), "profile": os.path.join(folder, "profile"), "network": False, "away": False}, None
        text = engines.script_text(root, file, line, body, stubs)
    except engines.Needs as exc:
        return None, str(exc)
    made = {"engine": "script", "name": engines.version("script"), "script": os.path.join(folder, "proof.vbs"), "network": False, "away": False}
    with open(made["script"], "wb") as fh:
        fh.write(engines.windows_text(text))
    return made, None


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


def other_step(made, step, spec):
    """One step in LibreOffice or in the script host."""
    seconds = spec.get("seconds", 20)
    with tempfile.TemporaryDirectory(prefix="proof") as work, tempfile.TemporaryDirectory(prefix="proofout") as out:
        log = os.path.join(out, "log")
        args, env = engines.command(made, step, log, work, os.path.join(out, "profile"))
        if fence():
            args = ["unshare", "-rnm", "sh", "-c", 'ip link set lo up && exec "$@"', "sh", *args]
        with open(os.path.join(out, "said"), "wb") as fh:
            p = subprocess.Popen(args, cwd=work, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT, env=env or clean(HOME=out), start_new_session=True)
            stuck, begin, seen = True, time.monotonic(), False
            try:
                while time.monotonic() - begin < (seconds + 1 if seen else 30 if made["engine"] == "script" else 12):
                    if p.poll() is not None:
                        stuck = False
                        break
                    if not seen and os.path.exists(log):
                        seen, begin = True, time.monotonic()
                    time.sleep(0.02)
            finally:
                end_group(p)
        text = ""
        for n in ("log", "said"):
            if os.path.exists(os.path.join(out, n)):
                with open(os.path.join(out, n), encoding="utf-8", errors="replace") as fh:
                    text += fh.read(4_000_000).replace("\r", "")
    return heard(text, stuck, p.returncode, made["engine"])


def heard(text, stuck, code, engine):
    """What the log of one step says."""
    ran = [int(n) for n in re.findall(r"^PROOF-RAN (\d+)$", text, re.M)]
    last = re.search(r"^PROOF-LAST (-?\d+)$", text, re.M)
    end = re.search(r"^PROOF: returned (true|false)$", text, re.M)
    ended = [x.strip() for x in ENDED.findall(text)]
    needs = re.search(r"^PROOF-NEEDS (.*)$", text, re.M)
    started = "PROOF: started" in text
    if started and not end and not ended and not stuck and not needs:
        ended = ["the code ended the whole program"] if code in (0, None) or engine == "script" else [f"the system ended the process: code {code}"]
    here = {int(last[1])} - {0} if last else set(ran[-1:]) - {0}
    return {"returned": end[1] if end else None, "ended": ended, "frames": here if ended else set(), "last": here, "ran": set(ran) - {0}, "left": None, "late": stuck, "log": re.sub(r"(?m)^PROOF-RAN .*\n", "", text)[-4000:],
            "started": started, "needs": needs[1] if needs else None}


def run_step(made, step, file, root, spec):
    if made["engine"] != "net":
        return other_step(made, step, spec)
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
    with tempfile.TemporaryDirectory(prefix="vbproof") as folder:
        made, problem = build(proof, spec, root, finding["file"], dotnet, folder, span[0] if span != (finding["line"], finding["end_line"]) else finding["line"])
        if problem:
            return {"result": "inconclusive", "detail": detail, "errors": [problem]}
        detail["engine"] = made["name"]
        inside_guard = made["engine"] == "net" and made["name"] not in ("mono", "framework") and int(made["name"].split(".")[0]) >= 5
        if made["network"] and not fence() and not inside_guard:
            return {"result": "inconclusive", "detail": detail, "errors": [f"this code uses the network, and on this system nothing shows whether it leaves the machine on {made['name']}; use .NET 5 or later, or Linux"]}
        if made["away"] and not fence():
            return {"result": "inconclusive", "detail": detail, "errors": ["datagrams, pings and other programs can be watched on Linux only, where the test gets a network without a way out"]}
        if spec.get("hosts") and not fence():
            return {"result": "inconclusive", "detail": detail, "errors": ["names of other computers can be given to the test on Linux only"]}
        s = {k: run_step(made, v, finding["file"], root, spec) for k, v in STEPS.items()}
    return judge(s, made, finding, span, whole, detail, errors)


def judge(s, made, finding, span, whole, detail, errors):
    """What the three steps show together."""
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
        if x.get("needs"):
            errors.append(f"{k}: the proof has to answer for {x['needs']}")
        if x["left"]:
            errors.append(f"{k} tried to leave this machine: {x['left']}")
        if not x["started"]:
            errors.append(f"{k}: the process did not start" + (f": {x['log'][-200:].strip()}" if x["log"].strip() else ": the engine cannot read the copy of the code or the proof" if made["engine"] == "office" else ""))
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
    if not errors and not detail["attack_effect"] and finding["rule"] in engines.DIFFERENT.get(made["engine"], {}) and not (finding["rule"] in ("VB-NUM-09", "VB-VAL-19") and made.get("explicit")):
        errors.append(f"{made['name']} is not the engine of Microsoft: {engines.DIFFERENT[made['engine']][finding['rule']]}. Without an effect here, the answer comes from the kit in Office, Visual Basic 6 or Windows")
    return {"result": "inconclusive" if errors else "confirmed" if detail["attack_effect"] else "not_reproduced", "detail": detail, "errors": errors}


def export(results, target, base, out):
    """Write the proofs of VBA and Visual Basic 6 code as modules that a person imports into Office or Visual Basic 6 on a test computer."""
    done = []
    for f, entry in results:
        u = engines.unit_of(os.path.abspath(target), f["file"], f["line"])
        if not entry.get("proof") or u is None or u.net or u.dialect == "vbs":
            continue
        spec, proof = entry.get("build") or {}, os.path.join(base, entry["proof"])
        with open(proof, "rb") as fh:
            body = vbfiles.text_of(fh.read())
        folder = os.path.join(out, f["fingerprint"])
        os.makedirs(folder, exist_ok=True)
        try:
            files = engines.for_import(os.path.abspath(target), f["file"], f["line"], body, engines.stub_files(os.path.dirname(proof), spec.get("stubs", [])), spec.get("sources"))
        except engines.Needs as exc:
            print(f"{f['fingerprint']}  {exc}")
            continue
        for name, text in files.items():
            with open(os.path.join(folder, name), "wb") as fh:
                fh.write(engines.windows_text(text))
        done.append(f["fingerprint"])
    return done


def read_logs(f, folder):
    """The result of a proof that a person ran in Office or Visual Basic 6."""
    s = {}
    for k, step in STEPS.items():
        path = os.path.join(folder, f"proof-{step}.txt")
        text = ""
        if os.path.exists(path):
            with open(path, "rb") as fh:
                text = vbfiles.text_of(fh.read())
        s[k] = heard(text, False, 0, "kit")
    span = (f["line"], f["end_line"])
    return judge(s, {"engine": "kit", "name": "Office or Visual Basic 6 of the test computer"}, f, span, f.get("scope_lines") or span, {"engine": "Office or Visual Basic 6 of the test computer"}, [])


def skeleton(f):
    entry = {"fingerprint": f["fingerprint"], "rule": f["rule"], "where": f"{f['file']}:{f['line']}", "input_source": "", "impact": "", "proof": None, "build": {}, "no_proof_reason": None, "note": ""}
    if f["rule"].startswith("VB-QLT-"):        # settled by reading; nothing to attack
        entry.update(no_proof_reason="inspection", input_source="none, this is a quality finding", impact="other defects are harder to find and to test")
    return entry


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(results, scan_result, target):
    order = ["confirmed", "needs_human", "inconclusive", "not_reproduced"]
    results = sorted(results, key=lambda r: (order.index(r["result"]), r["finding"]["file"], r["finding"]["line"]))
    count = {k: sum(r["result"] == k for r in results) for k in order}
    out = [f"# Visual Basic security defect test report: {target}", "",
           f"**{count['confirmed']} confirmed**, {count['needs_human']} need a person, {count['inconclusive']} inconclusive, {count['not_reproduced']} not reproduced. "
           f"{scan_result['files_scanned']} files and {scan_result['functions']} procedures read, {len(scan_result['not_scanned'])} files not fully read.", ""]
    out += [f"- Not fully read: `{n['file']}` ({n['reason']})" for n in scan_result["not_scanned"]]
    out += ["", "| Result | What | Where | ID |", "|---|---|---|---|"]
    out += [f"| {r['result'].replace('_', ' ')} | {r['finding']['cwe']} {cell(r['finding']['title'])} | `{cell(r['finding']['file'])}:{r['finding']['line']}` | {r['finding']['fingerprint']} |" for r in results]
    for r in results:
        f, e = r["finding"], r["entry"]
        out += ["", f"## {f['file']}:{f['line']} ({r['result'].replace('_', ' ')})", "", f"**{f['cwe']} {f['title']}**, in `{f['scope']}`", "", "```vb", f["code"], "```", ""]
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
    ap.add_argument("action", choices=("init", "run", "engines", "export", "read"))
    ap.add_argument("--target")
    ap.add_argument("--record")
    ap.add_argument("--out", default="defect-test-results")
    ap.add_argument("--dotnet", help="version for the proofs, such as 8.0, 3.1 or framework, when the record does not say one")
    ap.add_argument("--sarif", action="append", default=[], help="result file of another analyzer, as for scan.py")
    ap.add_argument("--dispositions")
    ap.add_argument("--analyze", action="store_true")
    if sys.argv[1:2] == ["engines"]:
        for v, r, _ in sdk.compilers():
            print(f"SDK      {v:<12} {r}")
        for n, x in versions():
            print(f"runtime  {n:<12} {x[2] or x[0]}")
        print("VBA      " + (f"LibreOffice {engines.version('office')}" if engines.version("office") else "no LibreOffice here"))
        print("VBScript " + (engines.version("script") or "no script host here"))
        print("network  " + ("closed for every test" if fence() else "watched from inside on .NET 5 and later"))
        return 0 if versions() and sdk.compilers() or engines.version("office") or engines.version("script") else 2
    a = scanner.parse(ap)
    if not a.target or not a.record:
        ap.error("--target and --record are needed")
    if not os.path.isdir(a.target):
        ap.error("--target must be a folder")
    found = scanner.scan(a.target, scanner.load_dispositions(a.dispositions), analyze=a.analyze, sarif=a.sarif)
    todo = {f["fingerprint"]: f for f in found["findings"] if f["status"] == "open"}
    if a.action == "init":
        if os.path.exists(a.record):
            ap.error(f"{a.record} already exists; delete it or choose another name")
        with open(a.record, "w", encoding="utf-8") as fh:
            json.dump({"findings": [skeleton(f) for f in todo.values()], "attribution": scanner.trail("code scanned", f"{len(todo)} candidates", os.path.basename(os.path.abspath(a.target)))}, fh, indent=2)
        print(f"{len(todo)} candidates written to {a.record}")
        return 0
    if a.dotnet and pick(a.dotnet)[1] is None:
        print(f"Error: .NET {a.dotnet} was not found. This machine has: {', '.join(n for n, _ in versions()) or 'none'}", file=sys.stderr)
        return 2
    base = os.path.dirname(os.path.abspath(a.record))
    with open(a.record, encoding="utf-8") as fh:
        entries = {e["fingerprint"]: e for e in json.load(fh)["findings"]}
    if a.action == "export":
        done = export([(f, entries[fp]) for fp, f in todo.items() if fp in entries], a.target, base, a.out)
        print(f"{len(done)} proofs written to {a.out}. Import the files of one folder into an empty workbook or project on a test computer, run ProofNormalUse, ProofControl and ProofAttack, and copy the three files proof-*.txt from the folder of temporary files into the same folder.")
        return 0 if done else 1
    results = []
    for fp, f in todo.items():
        entry = entries.pop(fp, None)
        r = {"finding": f, "entry": entry or {}, "errors": [], "detail": {}}
        r["errors"] = ["no entry in the record"] if entry is None else entry_problems(entry, f)
        if r["errors"]:
            r["result"] = "inconclusive"
        elif entry.get("no_proof_reason"):
            r["result"] = "needs_human"
        elif a.action == "read" and os.path.exists(os.path.join(a.out, fp, "proof-Attack.txt")):
            r.update(read_logs(f, os.path.join(a.out, fp)))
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
