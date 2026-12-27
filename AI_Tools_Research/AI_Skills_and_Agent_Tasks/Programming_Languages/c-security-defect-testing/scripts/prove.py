#!/usr/bin/env python3
"""Prove or reject candidate defects by building and running small tests. The result comes from the test, not from the AI.

  python3 prove.py init --target PATH --record record.json [--dispositions FILE]
  python3 prove.py run  --target PATH --record record.json --out DIR [--cc gcc] [--dispositions FILE]

init  scans the target and writes one record entry per open candidate, for the agent to fill in.
run   scans again (so no candidate can be left out), builds every proof with the address and undefined behavior
      sanitizers, runs it on this machine, and writes results.json and report.md.

Results:  confirmed       normal use works, harmless input is quiet, and the attack takes effect
          not_reproduced  normal use works and the attack has no effect
          needs_human     cannot be shown by a safe local test; the reason is recorded
          inconclusive    the test did not build or run properly; this never counts as a pass

Exit codes: 0 = every candidate has a result, 1 = something is inconclusive or missing, 2 = error.
"""
import argparse
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

try:
    import resource
except ImportError:         # Windows has no such limits
    resource = None

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan as scanner      # noqa: E402
from rules import INSPECTION    # noqa: E402

INSPECTION = INSPECTION | {r for r in scanner.RULES if r.startswith("EXP-")}
NO_PROOF = {"intentional": "The code does this on purpose; a person decides if that is acceptable",
            "inspection": "Visible in the source, build or compiled file; no test needed to see it",
            "needs_equipment": "Needs hardware, a kernel, a license or a live service that is not available",
            "unsafe_to_test": "A test could cause harm"}
TEXT_FIELDS = ("input_source", "impact")
NET_GUARD = sys.platform.startswith("linux")      # only the Linux linker can put a guard in front of connect and sendto
RUNNER = r"""
#ifdef PROOF_NET_GUARD
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern int normal_use(void), control(void), attack(void);
#ifdef PROOF_NET_GUARD
extern void __gcov_dump(void) __attribute__((weak));
extern void __sanitizer_set_death_callback(void (*)(void)) __attribute__((weak));
static void save(void) { if (__gcov_dump) __gcov_dump(); }
#define AT_DEATH(f) do { if (__sanitizer_set_death_callback) __sanitizer_set_death_callback(f); } while (0)
#else
void __gcov_dump(void);
static void save(void) { __gcov_dump(); }
#ifdef PROOF_CHECKER
void __sanitizer_set_death_callback(void (*)(void));
#define AT_DEATH(f) __sanitizer_set_death_callback(f)
#else
#define AT_DEATH(f) (void)0
#endif
#endif
#ifdef PROOF_NET_GUARD
static int local(const struct sockaddr *a) {
    if (!a || a->sa_family == AF_UNIX) return 1;
    if (a->sa_family == AF_INET) return (ntohl(((const struct sockaddr_in *)a)->sin_addr.s_addr) >> 24) == 127;
    if (a->sa_family == AF_INET6) return IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)a)->sin6_addr);
    return 0;
}
static int stop(void) { fprintf(stderr, "PROOF: connection leaves this machine\n"); save(); _Exit(97); }
int __real_connect(int, const struct sockaddr *, socklen_t);
int __wrap_connect(int s, const struct sockaddr *a, socklen_t n) { return local(a) ? __real_connect(s, a, n) : stop(); }
ssize_t __real_sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
ssize_t __wrap_sendto(int s, const void *b, size_t n, int f, const struct sockaddr *a, socklen_t l) { return local(a) ? __real_sendto(s, b, n, f, a, l) : stop(); }
#endif
int main(int argc, char **argv) {
    int r;
    AT_DEATH(save);
    r = !strcmp(argv[1], "normal_use") ? normal_use() : !strcmp(argv[1], "control") ? control() : attack();
    fflush(NULL);
    fprintf(stderr, "PROOF: returned %d\n", r);
    save();
    return 0;
}
"""
CHECKERS = {"address": ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"], "thread": ["-fsanitize=thread"], "memory": ["-fsanitize=memory", "-fno-omit-frame-pointer"], "none": []}
REPORT = re.compile(r"(ERROR: (?:Address|Leak|Thread|Memory)Sanitizer[^\n]*|WARNING: (?:Thread|Memory)Sanitizer[^\n]*|[^\n]*: runtime error: [^\n]*)")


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


def build(proof, spec, root, file, cc, folder):
    """Compile the proof with the code under test. Returns (program, error)."""
    kit = os.path.dirname(os.path.abspath(proof))
    spec = spec or {}
    checker = spec.get("checker", "address")
    if checker not in CHECKERS:
        return None, f"checker must be one of {', '.join(CHECKERS)}"
    if checker == "memory" and "clang" not in cc:
        return None, "the memory checker needs --cc clang"
    with open(proof, encoding="utf-8") as fh:
        body = fh.read()
    included = re.search(r'#\s*include\s+[<"]' + re.escape(file) + r'[>"]|TARGET_FILE', body)
    sources = spec.get("sources")
    if sources is None:
        sources = [] if included else [file]
    headers = sorted({os.path.dirname(os.path.join(b, n)) for b, d, fs in os.walk(root) if ".git" not in b.split(os.sep) for n in fs if n.endswith(".h")})
    include = [os.path.join(kit, x) for x in spec.get("stubs", [])] + [os.path.join(root, x) for x in spec.get("include", [])] + [root, os.path.dirname(os.path.join(root, file))] + headers[:200]
    with open(os.path.join(folder, "runner.c"), "w") as fh:
        fh.write(RUNNER)
    program = os.path.join(folder, "proof.exe" if os.name == "nt" else "proof")
    base = [cc, "-g", "-O0", "-U_FORTIFY_SOURCE", "--coverage", *CHECKERS[checker], *spec.get("flags", []), *(["-DPROOF_NET_GUARD"] if NET_GUARD else ["-DPROOF_CHECKER"] if checker != "none" else []), f'-DTARGET_FILE="{os.path.join(root, file)}"', *[f"-D{x}" for x in spec.get("defines", [])], *[f"-I{x}" for x in include]]
    objects = []
    for i, src in enumerate([os.path.abspath(proof), os.path.join(folder, "runner.c"), *[os.path.join(root, s) for s in sources]]):
        obj = os.path.join(folder, f"p{i}.o")
        extra = ["-w"] if i != 0 else ["-w", "-Werror=implicit-function-declaration"]
        # The code under test is compiled as it is. Its main, if any, is renamed so the test can supply its own.
        p = subprocess.run([*base, *extra, *(["-Dmain=target_main"] if i != 1 else []), "-c", src, "-o", obj], capture_output=True, text=True, cwd=folder)
        if p.returncode:
            return None, f"{os.path.basename(src)} does not compile: " + "; ".join(re.findall(r"error: [^\n]*", p.stderr)[:3])
        objects.append(obj)
    p = subprocess.run([cc, "--coverage", *CHECKERS[checker], *[x for x in spec.get("flags", []) if x.startswith("-m")], *objects, *(["-Wl,--wrap=connect,--wrap=sendto"] if NET_GUARD else []), "-o", program, *[f"-l{x}" for x in spec.get("libs", [])], *(["-lm", "-lpthread"] if os.name != "nt" else [])], capture_output=True, text=True, cwd=folder)
    if p.returncode:
        return None, "the test does not link: " + "; ".join(re.findall(r"undefined reference to [^\n]*|Undefined symbols[^\n]*|unresolved external[^\n]*|error: [^\n]*", p.stderr)[:3])
    return program, None


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 28, 1 << 28))
    resource.setrlimit(resource.RLIMIT_NPROC, (4096, 4096))


def coverage(folder, target, cc):
    """Lines of the file under test that ran."""
    tool = ["xcrun", "llvm-cov", "gcov"] if sys.platform == "darwin" else ["llvm-cov", "gcov"] if "clang" in cc else [cc.replace("gcc", "gcov") if "gcc" in os.path.basename(cc) else "gcov"]
    if not shutil.which(tool[0]):
        found = sorted(x for d in os.environ.get("PATH", "").split(os.pathsep) if os.path.isdir(d) for x in os.listdir(d) if x.startswith(tool[0] + "-"))
        if not found:
            return set()
        tool[0] = found[-1]
    lines = set()
    for name in [x for x in os.listdir(folder) if x.endswith(".gcda")]:
        if tool[0].startswith(("llvm-cov", "xcrun")):
            subprocess.run([*tool, "-b", name], capture_output=True, cwd=folder)
        else:
            subprocess.run([*tool, "--json-format", name], capture_output=True, cwd=folder)
    for name in os.listdir(folder):
        path = os.path.join(folder, name)
        if name.endswith(".gcov.json.gz"):
            with gzip.open(path, "rt") as fh:
                for f in json.load(fh)["files"]:
                    if os.path.realpath(os.path.join(folder, f["file"])) == os.path.realpath(target):
                        lines |= {x["line_number"] for x in f["lines"] if x["count"]}
            os.remove(path)
        elif name.endswith(".gcov"):
            with open(path, errors="replace") as fh:
                body = fh.read()
            m = re.search(r"-:\s+0:Source:(.*)", body)
            if m and os.path.realpath(m[1].strip()) == os.path.realpath(target):
                lines |= {int(n) for n in re.findall(r"^\s*[\d]+\*?:\s*(\d+):", body, re.M)}
            os.remove(path)
    return lines


def run_step(program, step, folder, target, cc, seconds):
    for n in os.listdir(folder):
        if n.endswith(".gcda"):
            os.remove(os.path.join(folder, n))
    with tempfile.TemporaryDirectory(prefix="proof") as work:
        env = {"PATH": "/usr/bin:/bin", "HOME": work, "TMPDIR": work, "LC_ALL": "C", "PROOF_WORK": work, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=0:allocator_may_return_null=1:exitcode=98:detect_stack_use_after_return=1",
               "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=0", "TSAN_OPTIONS": "exitcode=98", "MSAN_OPTIONS": "exitcode=98"}
        if os.name == "nt":         # Windows programs do not start without these
            env.update({k: os.environ[k] for k in ("SYSTEMROOT", "PATH", "TEMP", "TMP") if k in os.environ})
        if not sys.platform.startswith("linux"):
            env["ASAN_OPTIONS"] = env["ASAN_OPTIONS"].replace("detect_leaks=1:", "")        # the leak checker is for Linux only
        try:
            p = subprocess.run([program, step], cwd=work, capture_output=True, timeout=seconds, env=env, preexec_fn=limits if resource else None, stdin=subprocess.DEVNULL)
            log, code = p.stderr.decode(errors="replace"), p.returncode
        except subprocess.TimeoutExpired as exc:
            log, code = (exc.stderr or b"").decode(errors="replace") + "\nPROOF: no answer in time", None
    said = re.search(r"PROOF: returned (-?\d+)", log)
    reports = [x.strip() for x in REPORT.findall(log)]
    frames = {(os.path.realpath(f), int(n)) for f, n in re.findall(r"((?:[A-Za-z]:)?[/\\][^\s:()]+):(\d+)(?::\d+)?", log)}
    where = {n for f, n in frames if f == os.path.realpath(target)}
    return {"returned": int(said[1]) if said else None, "reports": reports[:5], "report_lines": sorted(where), "ran": coverage(folder, target, cc) | where, "exit_code": code, "log": log[-4000:],
            "left": "leaves this machine" in log, "late": code is None}


def run_proof(proof, finding, root, cc="gcc", span=None, spec=None):
    """One result for one finding on one copy of the code. span = lines that must have run."""
    root, span = os.path.abspath(root), span or (finding["line"], finding["end_line"])
    target = os.path.join(root, finding["file"])
    whole = finding["scope_lines"] if span == (finding["line"], finding["end_line"]) and finding.get("scope_lines") else span
    errors, detail = [], {"checker": (spec or {}).get("checker", "address"), "network_guard": NET_GUARD}
    with tempfile.TemporaryDirectory(prefix="cproof") as folder:
        program, problem = build(proof, spec, root, finding["file"], cc, folder)
        if problem:
            return {"result": "inconclusive", "detail": detail, "errors": [problem]}
        s = {k: run_step(program, k, folder, target, cc, (spec or {}).get("seconds", 30)) for k in ("normal_use", "control", "attack")}
    inside = lambda x: any(whole[0] <= n <= whole[1] for n in x["report_lines"])
    normal, quiet, attack = s["normal_use"], s["control"], s["attack"]
    detail["normal_use"] = normal["returned"] == 1 and not normal["reports"]
    detail["control"] = quiet["returned"] == 1 or bool(quiet["reports"])
    memory = bool(attack["reports"]) and inside(attack)
    hang = attack["late"] and finding["rule"] in ("C-INT-06", "C-EMB-02", "C-NET-04", "C-RES-02", "C-RES-04", "C-CON-03")
    detail["attack_effect"] = attack["returned"] == 1 or memory or hang
    if memory:
        detail["checker_report"] = attack["reports"][0][:300]
    if hang:
        detail["checker_report"] = "no answer in time"
    ran = set().union(*(x["ran"] for x in s.values()))
    detail["flagged_code_ran"] = any(span[0] <= n <= span[1] for n in ran)
    if any(x["left"] for x in s.values()):
        errors.append("the test tried a connection that leaves this machine")
    if not detail["normal_use"]:
        errors.append("normal_use " + (f"was stopped by the checker: {normal['reports'][0][:200]}" if normal["reports"] else "did not return 1: ordinary use does not work" if normal["returned"] is not None else "ended early or took too long"))
    if detail["control"]:
        errors.append("control reports an attack on harmless input" + (f": {quiet['reports'][0][:200]}" if quiet["reports"] else ""))
    elif quiet["returned"] is None:
        errors.append("control ended early or took too long")
    if attack["reports"] and not memory and attack["returned"] != 1:
        errors.append(f"the checker stopped the attack outside the flagged function: {attack['reports'][0][:200]}")
    elif attack["returned"] is None and not detail["attack_effect"]:
        errors.append("attack ended early or took too long" + (f" (signal {-attack['exit_code']})" if attack["exit_code"] and attack["exit_code"] < 0 else ""))
    if not detail["flagged_code_ran"]:
        errors.append(f"lines {span[0]}-{span[1]} of {finding['file']} never ran, so the test proves nothing")
    return {"result": "inconclusive" if errors else "confirmed" if detail["attack_effect"] else "not_reproduced", "detail": detail, "errors": errors}


def skeleton(f):
    entry = {"fingerprint": f["fingerprint"], "rule": f["rule"], "where": f"{f['file']}:{f['line']}", "input_source": "", "impact": "", "proof": None, "build": {}, "no_proof_reason": None, "note": ""}
    if f["rule"].startswith("C-QLT-"):        # settled by reading; nothing to attack
        entry.update(no_proof_reason="inspection", input_source="none, this is a quality finding", impact="other defects are harder to find and to test")
    return entry


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(results, scan_result, target):
    order = ["confirmed", "needs_human", "inconclusive", "not_reproduced"]
    results = sorted(results, key=lambda r: (order.index(r["result"]), r["finding"]["file"], r["finding"]["line"]))
    count = {k: sum(r["result"] == k for r in results) for k in order}
    out = [f"# C security defect test report: {target}", "",
           f"**{count['confirmed']} confirmed**, {count['needs_human']} need a person, {count['inconclusive']} inconclusive, {count['not_reproduced']} not reproduced. "
           f"{scan_result['files_scanned']} files and {scan_result['functions']} functions read, {len(scan_result['not_scanned'])} files not fully read.", ""]
    out += [f"- Not fully read: `{n['file']}` ({n['reason']})" for n in scan_result["not_scanned"]]
    if not NET_GUARD:
        out.append("- Connections that leave this machine were **not** blocked: only the Linux version can do that. Run it without a network.")
    out += ["", "| Result | What | Where | ID |", "|---|---|---|---|"]
    out += [f"| {r['result'].replace('_', ' ')} | {r['finding']['cwe']} {cell(r['finding']['title'])} | `{cell(r['finding']['file'])}:{r['finding']['line']}` | {r['finding']['fingerprint']} |" for r in results]
    for r in results:
        f, e = r["finding"], r["entry"]
        out += ["", f"## {f['file']}:{f['line']} ({r['result'].replace('_', ' ')})", "", f"**{f['cwe']} {f['title']}**, in `{f['scope']}`", "", "```c", f["code"], "```", ""]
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
    ap.add_argument("action", choices=("init", "run"))
    ap.add_argument("--target", required=True)
    ap.add_argument("--record", required=True)
    ap.add_argument("--out", default="defect-test-results")
    ap.add_argument("--cc", default="gcc", help="gcc or clang on this machine")
    ap.add_argument("--dispositions")
    ap.add_argument("--facts", help="library facts from deps.py")
    ap.add_argument("--analyze", action="store_true")
    a = scanner.parse(ap)
    if not os.path.isdir(a.target):
        ap.error("--target must be a folder")
    facts = None
    if a.facts:
        with open(a.facts, encoding="utf-8") as fh:
            facts = json.load(fh)
    found = scanner.scan(a.target, scanner.load_dispositions(a.dispositions), facts=facts, analyze=a.analyze)
    todo = {f["fingerprint"]: f for f in found["findings"] if f["status"] == "open"}
    if a.action == "init":
        if os.path.exists(a.record):
            ap.error(f"{a.record} already exists; delete it or choose another name")
        with open(a.record, "w", encoding="utf-8") as fh:
            json.dump({"findings": [skeleton(f) for f in todo.values()], "attribution": scanner.trail("code scanned", f"{len(todo)} candidates", os.path.basename(os.path.abspath(a.target)))}, fh, indent=2)
        print(f"{len(todo)} candidates written to {a.record}")
        return 0
    if not shutil.which(a.cc):
        print(f"Error: {a.cc} was not found", file=sys.stderr)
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
                r.update(run_proof(path, f, a.target, a.cc, spec=entry.get("build")))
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
