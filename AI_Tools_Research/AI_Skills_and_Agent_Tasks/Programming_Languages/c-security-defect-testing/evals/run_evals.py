#!/usr/bin/env python3
"""Test the skill's own tools: detection on labeled samples, proofs, builds, legacy, fixes and the hand over.

  python3 evals/run_evals.py          needs git and gcc with its sanitizer libraries

Everything runs in temporary folders on this machine. GitHub and the vulnerability service are replaced by stand-ins.
"""
import collections
import datetime as dt
import http.server
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS, SAMPLES = os.path.join(HERE, "..", "scripts"), os.path.join(HERE, "samples")
WORKFLOW = os.path.join(HERE, "..", "..", "..", "Workflow_and_Traceability")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")
sys.path.insert(0, SCRIPTS)
import builds       # noqa: E402
import cmodel       # noqa: E402
import deps         # noqa: E402
import legacy       # noqa: E402
import rules        # noqa: E402
import scan         # noqa: E402

os.environ.update(ACTOR_BY="Test bot", ACTOR_MODEL="Model A 1", ACTOR_SESSION="s1", ACTOR_WHY="It is a test of the skill")      # an AI says who it is and why
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}")


def run(*cmd, env=None, cwd=None):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, env=dict(os.environ, **(env or {})), cwd=cwd)
    return p.returncode, p.stdout + p.stderr


def tool(name, *args, **kw):
    return run("PY", os.path.join(SCRIPTS, name + ".py"), *args, **kw)


def write(root, files):
    for name, body in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(body)


def found(root, **kw):
    return {(f["file"], f["line"], f["rule"]) for f in scan.scan(root, **kw)["findings"]}


# ---------------------------------------------------------------- reading and detection
def detection(d):
    want_all, hit_all, extra_all, known_all, covered = 0, 0, 0, 0, set()
    for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith(".c")):
        path, want, known = os.path.join(SAMPLES, name), set(), set()
        with open(path) as fh:
            for n, line in enumerate(fh, 1):
                for word, box in (("EXPECT", want), ("KNOWN MISS", known)):
                    if word in line:
                        box |= {(n, r) for r in re.findall(r"C-[A-Z]{3}-\d\d", line.split(word)[1])}
        got = {(n, r) for _, n, r in found(path) if r.startswith("C-")}
        want_all, hit_all, extra_all, known_all = want_all + len(want | known), hit_all + len(want & got), extra_all + len(got - want - known), known_all + len(known - got)
        covered |= {r for _, r in want}
        expect(f"{name}: every planted defect found, nothing else reported", want <= got and not got - want - known, f"missed {sorted(want - got)} extra {sorted(got - want - known)}")
    print(f"      labeled defects {want_all}, found {hit_all}, missed {want_all - hit_all}, false alarms {extra_all}; precision {hit_all / max(1, hit_all + extra_all):.0%}, recall {hit_all / want_all:.0%}")
    root = os.path.join(SAMPLES, "old_project")
    got = {(f, r) for f, _, r in found(root)} | {("old_device/" + f, r) for f, _, r in found(os.path.join(SAMPLES, "old_device"))}
    with open(os.path.join(root, "Makefile")) as fh:
        planted = {("Makefile", r) for r in re.findall(r"C-[A-Z]{3}-\d\d", fh.read())}
    planted |= {("Dockerfile", "C-OLD-08"), ("src/main.c", "C-OLD-08"), ("src/zlib.h", "C-OLD-07"), ("config/CMakeLists.txt", "C-OLD-10"), ("third_party/tinything", "C-OLD-10"), ("old_device/FreeRTOSConfig.h", "C-EMB-06")}
    expect("an old build, compiler, platform and copied-in libraries are found", planted <= got, planted - got)
    got = {(f, r) for f, _, r in found(os.path.join(SAMPLES, "other_platforms"))}
    other = {("firmware/pump.ewp", "C-TCH-01"), ("firmware/pump.ewp", "C-TCH-02"), ("firmware/pump.ewp", "C-TCH-03"), ("mac/plant.entitlements", "C-MAC-07"), ("firmware/pump.c", "C-QLT-05")}
    expect("embedded and macOS project settings and untested functions are found", other <= got, other - got)
    planted |= other
    covered |= {r for _, r in planted} | {"C-OLD-06", "C-BLD-08", "C-ANA-01", "C-ANA-02"}      # the last four are tested below
    missing = set(rules.RULES) - covered
    expect("every check has at least one test", not missing, missing)
    with open(os.path.join(HERE, "..", "references", "checks.md"), encoding="utf-8") as fh:
        expect("the reference page matches the rules in the code", fh.read() == rules.page())
    with open(os.path.join(HERE, "..", "references", "coding-standards.md"), encoding="utf-8") as fh:
        expect("the coding standards page matches the rules in the code", fh.read() == rules.standards())
    write(d, {"a.c": "int f(char *s)\n{\n    return system(s);\n}\n"})
    one = {f["fingerprint"] for f in scan.scan(d)["findings"]}
    write(d, {"a.c": "/* moved */\n\n\nint f(char *s)\n{\n    return system(s);\n}\n"})
    expect("a finding keeps its ID when lines move", one and one == {f["fingerprint"] for f in scan.scan(d)["findings"]})
    fp = next(iter(one))
    entry = {"fingerprint": fp, "decision": "accepted_risk", "reason": "r", "approved_by": "p", "approved_on": "2026-01-01", "expires": "2026-02-01"}
    states = [scan.scan(d, {fp: entry}, dt.date(2026, m, 15))["findings"][0]["status"] for m in (1, 3)]
    expect("an accepted risk opens again when its date passes", states == ["accepted_risk", "open"], states)


def reading(d):
    u = cmodel.Unit("x.c", 'int old(a, b)\nint a;\nchar *b;\n{ return a; }\n#if A\nint two(void) {\n#else\nint two(int x) {\n#endif\n  return 1; }\n#ifdef __cplusplus\nextern "C" {\n#endif\nstatic int __init three(struct s *p, void (*cb)(int)) { return p->n; }\n#ifdef __cplusplus\n}\n#endif\n#if 0\nvoid never(void) { gets(0); }\n#endif\n')
    expect("old and split definitions are read", [(f.name, f.kr, len(f.params)) for f in u.functions] == [("old", True, 2), ("two", False, 0), ("three", False, 2)], [(f.name, f.kr, len(f.params)) for f in u.functions])
    expect("code that is never built is left out and said so", any(w == "#if 0" for _, w in u.left_out))
    write(d, {"net.c": "#include <stdint.h>\nint take(int s) { uint8_t b[64]; if (recv(s, b, 64, 0) != 64) return 0; return use(b[0], b); }\n",
              "use.c": "#include <stdint.h>\nstatic int t[8];\nint use(uint8_t n, const uint8_t *p) { return t[n] + p[1]; }\n"})
    expect("outside data is followed from one file into another", ("use.c", 3, "C-MEM-20") in found(d), found(d))
    write(d, {"use.c": "#include <stdint.h>\nstatic int t[8];\nint use(uint8_t n, const uint8_t *p) { if (n >= 8) return -1; return t[n] + p[1]; }\n"})
    expect("a limit in the called function clears it", ("use.c", 3, "C-MEM-20") not in found(d), found(d))
    write(d, {"b.h": "class A { public: int x; };\n", "c.c": "\0\0\0\1binary"})
    odd = {x["file"]: x["reason"] for x in scan.scan(d)["not_scanned"]}
    expect("C++ and binary content are reported as not read", "C++" in odd.get("b.h", "") and "binary" in odd.get("c.c", ""), odd)


def surface_check(d):
    code, out = tool("surface", "--self-check")
    expect("every function of the installed C and POSIX headers is classified", code == 0 and " 0 functions" not in out, out)
    import surface
    page = surface.PAGE
    with open(page, encoding="utf-8") as fh:
        body = fh.read()
    surface.PAGE = os.path.join(d, "s.md")
    with open(surface.PAGE, "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\bfscanf\b", "x", body))
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()) as text:
        code = surface.self_check("gcc")
    surface.PAGE = page
    expect("a function missing from the surface is noticed", code == 1 and "fscanf" in text.getvalue(), text.getvalue()[-300:])


# ---------------------------------------------------------------- old and new versions
def versions(d):
    dates = {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    expect("old and current release lines are told apart", legacy.ended("openssl", "1.0.2k", dates, "2026-12-26") and legacy.ended("gcc", "4.8", dates, "2026-12-26") and not legacy.ended("openssl", "3.5.1", dates, "2026-12-26")
           and not legacy.ended("gcc", "16.1", dates, "2026-12-26") and legacy.ended("openssl", "0.9.6", dates, "2026-12-26"))
    fw = b"\0\0x" + b"OpenSSL 1.0.2k  26 Jan 2017\0junk\0BusyBox v1.22.1 (2016)\0Linux version 3.10.14\0" + b"\0" * 64
    write(d, {"src/zlib.h": '#define ZLIB_VERSION "1.2.11"\n', "lib/expat.h": "#define XML_MAJOR_VERSION 2\n#define XML_MINOR_VERSION 2\n#define XML_MICRO_VERSION 9\n", "conanfile.txt": "[requires]\nlibcurl/7.50.0\n", "vcpkg.json": '{"overrides":[{"name":"sqlite3","version":"3.8.2"}]}'})
    with open(os.path.join(d, "image.bin"), "wb") as fh:
        fh.write(fw)
    got = {(x["name"], x["version"]) for x in deps.find(d)}
    expect("library versions are read from headers, package files and firmware", {("zlib", "1.2.11"), ("expat", "2.2.9"), ("curl", "7.50.0"), ("sqlite", "3.8.2"), ("openssl", "1.0.2k"), ("busybox", "1.22.1"), ("linux", "3.10.14")} <= got, got)
    asked = []

    def ask(url, data=None):
        asked.append(data)
        return {"vulns": [{"id": "OSV-1", "aliases": ["CVE-2018-25032"]}]} if "zlib" in json.dumps(data) else {}
    keep, deps.ask = deps.ask, ask
    items = deps.find(d)
    deps.osv(items)
    deps.ask = keep
    by = {x["name"]: x for x in items}
    expect("known vulnerabilities are looked up for the exact old version", by["zlib"]["vulnerabilities"] == ["CVE-2018-25032"] and any(q["version"] == "v1.2.11" for q in asked if q.get("package")), by["zlib"])
    expect("no record is never reported as safe", "not proof" in by["expat"]["lookup"], by["expat"])
    expect("only names, versions and commits are sent", all(set(q) <= {"package", "version", "commit", "page_token"} for q in asked), asked)
    r = {(f["file"], f["rule"]) for f in scan.scan(d, facts={"libraries": items, "vulnerabilities_checked": True, "dates": dates})["findings"]}
    expect("they become findings with an order and an ID like any other", ("src/zlib.h", "C-OLD-06") in r and ("image.bin", "C-OLD-07") in r, r)


def compiled(d):
    write(d, {"h.c": '#include <stdio.h>\n#include <string.h>\nint main(int c, char **v) { char b[8]; strcpy(b, v[c - 1]); puts(b); return 0; }\n'})
    src, bad, good = (os.path.join(d, x) for x in ("h.c", "bad.elf", "good.elf"))
    run("gcc", "-w", "-fno-stack-protector", "-no-pie", "-U_FORTIFY_SOURCE", "-Wl,-z,execstack,-z,norelro,-rpath,./x", "-o", bad, src)
    run("gcc", "-w", "-O2", "-D_FORTIFY_SOURCE=2", "-fstack-protector-all", "-fPIE", "-pie", "-Wl,-z,relro,-z,now", "-o", good, src)
    a, b = ({f["rule"] for f in builds.compiled(p, "p")} for p in (bad, good))
    expect("missing protections and unsafe calls are read from a compiled file", {"C-BLD-02", "C-BLD-03", "C-BLD-04", "C-BLD-05", "C-BLD-07", "C-BLD-08"} <= a, a)
    expect("a hardened file is not reported for them", not {r for r in b if r.startswith("C-BLD")}, b)
    head = bytearray(b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40) + b"PE\0\0" + b"\0" * 200)
    expect("a Windows file without protections is recognized", {"C-BLD-03", "C-BLD-05"} <= {f["rule"] for f in builds.compiled(put(d, "a.exe", head), "a.exe")})
    mach = lambda flags: struct.pack("<8I", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, flags, 0) + b"\0" * 64
    got = [{f["rule"] for f in builds.compiled(put(d, "a.mac", mach(x)), "a.mac")} for x in (0x20000, 0x200000)]
    expect("a macOS file without protections is recognized, and one with them is not reported", {"C-BLD-03", "C-BLD-05"} <= got[0] and not got[1], got)
    write(d, {"an/a.c": "#include <stdlib.h>\n#include <stdio.h>\nint pick(int k) { int *p = 0; if (k) p = malloc(4); if (!k) return *p; free(p); return 0; }\nint sum(int a) { int t; if (a > 3) t = 1; return t + a; }\nint half(unsigned a) { return a << 40; }\n"})
    r = {f["rule"] for f in scan.scan(os.path.join(d, "an"), analyze=True)["findings"]}
    expect("the compiler's analyzer adds memory errors", "C-ANA-01" in r, r)
    expect("security relevant compiler warnings are added", "C-ANA-02" in r, r)


def put(d, name, data):
    path = os.path.join(d, name)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


# ---------------------------------------------------------------- the target used for proofs and fixes
APP = {
    "src/frame.h": "#include <stddef.h>\n#include <stdint.h>\nint handle_request(const uint8_t *frame, size_t len);\nint show(const char *name);\nint total(int a, int b);\n",
    "src/frame.c": '''#include <stdio.h>
#include <string.h>
#include "frame.h"

int handle_request(const uint8_t *frame, size_t len)
{
    uint8_t reply[32];
    if (len < 34)
        return -1;
    size_t want = frame[1];
    memcpy(reply, frame + 2, want);
    return reply[0];
}

int show(const char *name)
{
    char b[16];
    sprintf(b, "tag %s", name);
    return puts(b);
}

int total(int a, int b)
{
    return a + b;
}
''',
    "tests/test.c": '#include "../src/frame.h"\nint main(void) { uint8_t f[40] = {0, 4, 9}; if (handle_request(f, 40) != 9) return 1; if (total(2, 2) != 4) return 2; return show("pump") < 0; }\n',
    "Makefile": "CFLAGS = -Wall -fstack-protector-strong -D_FORTIFY_SOURCE=2 -O2\ntest: tests/test.c src/frame.c\n\t$(CC) $(CFLAGS) -o t.out $^ && ./t.out\n"}
COPY = '''#include TARGET_FILE
static int ask(int n) { uint8_t *f = __builtin_malloc(40); __builtin_memset(f, 0, 40); f[1] = (uint8_t)n; f[2] = 7; int r = handle_request(f, 40); __builtin_free(f); return r; }
int normal_use(void) { return ask(4) == 7; }
int control(void) { return ask(32) != 7; }
int attack(void) { ask(200); return 0; }
'''
SHOW = '#include "frame.h"\nint normal_use(void) { return show("pump") > 0; }\nint control(void) { return show("valve") <= 0; }\nint attack(void) { show("a-very-long-name-that-does-not-fit"); return 0; }\n'
GOOD = APP["src/frame.c"].replace("    size_t want = frame[1];\n", "    size_t want = frame[1];\n    if (want > sizeof reply)\n        return -1;\n")
GOOD_SHOW = APP["src/frame.c"].replace('    sprintf(b, "tag %s", name);\n', '    int n = snprintf(b, sizeof b, "tag %s", name);\n    if (n < 0 || (size_t)n >= sizeof b)\n        return -1;\n')
FIX = {"why_it_matters": "A message with a large length field overwrites the stack of the gateway.", "exact_fix": "Refuse a length that is larger than the reply buffer.",
       "behavior_change": "Messages with a length above 32 now get an error instead of an answer.", "undo": "Revert this one commit.", "proof": "copy.c", "regression_command": "make -s test"}


class Repo:
    def __init__(self, d):
        self.root, self.kit, self.n = os.path.join(d, "repo"), os.path.join(d, "kit"), 0
        write(self.root, APP)
        write(self.kit, {"copy.c": COPY, "show.c": SHOW})
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        by = {f["rule"]: f for f in scan.scan(self.root)["findings"]}
        self.copy, self.show = by["C-NET-06"]["fingerprint"], by["C-MEM-04"]["fingerprint"]

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@localhost", *args], check=True, capture_output=True)

    def commit(self, text):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)

    def check(self, files, fingerprint=None, fix=None):
        self.n += 1
        self.git("checkout", "-q", "-B", f"try{self.n}", "main")
        write(self.root, files)
        self.commit("fix")
        write(self.kit, {"fix.json": json.dumps(dict(FIX, **(fix or {})))})
        out = os.path.join(self.kit, f"out{self.n}")
        code, text = tool("fix_pr", "check", "--repo", self.root, "--base", "main", "--head", f"try{self.n}", "--fingerprint", fingerprint or self.copy, "--fix", os.path.join(self.kit, "fix.json"), "--out", out)
        self.git("checkout", "-q", "main")
        return code, re.findall(r"^BLOCK ([^:]+):", text, re.M), text, out


def proofs(d):
    r = Repo(d)
    rec, out = os.path.join(r.kit, "record.json"), os.path.join(r.kit, "o")
    tool("prove", "init", "--target", r.root, "--record", rec)
    with open(rec) as fh:
        data = json.load(fh)
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--out", out)
    expect("an empty record is refused", code == 1 and "inconclusive" in text, text)
    for e in data["findings"]:
        e.update(input_source="message from the network", impact="memory of the gateway is overwritten")
        e.update({"C-NET-06": {"proof": "copy.c"}, "C-MEM-04": {"proof": "show.c"}}.get(e["rule"], {"no_proof_reason": "inspection"}))
    write(r.kit, {"record.json": json.dumps(data)})
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--out", out)
    expect("both overflows are confirmed under the memory checker", text.count("confirmed ") == 2 and "inconclusive" not in text, text)
    import prove
    keep, prove.NET_GUARD = prove.NET_GUARD, False       # the way it is built on macOS and Windows
    got = prove.run_proof(os.path.join(r.kit, "copy.c"), next(f for f in scan.scan(r.root)["findings"] if f["fingerprint"] == r.copy), r.root)
    prove.NET_GUARD = keep
    expect("a proof also works without the Linux network guard", got["result"] == "confirmed", got)

    def one(name, body, want, **build):
        write(r.kit, {"copy.c": body})
        for e in data["findings"]:
            if e["rule"] == "C-NET-06":
                e["build"] = build
        write(r.kit, {"record.json": json.dumps(data)})
        text = tool("prove", "run", "--target", r.root, "--record", rec, "--out", out)[1]
        expect(name, want in text, text)
    one("a proof that never calls the code is refused", "int normal_use(void) { return 1; }\nint control(void) { return 0; }\nint attack(void) { return 1; }\n", "never ran", sources=["src/frame.c"])
    one("a proof that calls harmless input an attack is refused", COPY.replace("return ask(32) != 7;", "ask(33); return 0;"), "control reports an attack")
    one("a crash inside the test itself does not count", COPY.replace("ask(200); return 0;", "char x[2]; volatile int i = 9; x[i] = 1; return x[i] == 0;"), "outside the flagged function")
    one("a proof that does not compile is not a pass", COPY + "int broken(\n", "does not compile")
    one("a proof that leaves this machine is stopped", "#include <arpa/inet.h>\n#include <sys/socket.h>\n#include <netinet/in.h>\n" + COPY.replace("{ ask(200); return 0; }",
        '{ struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(80); a.sin_addr.s_addr = inet_addr("192.0.2.1"); ask(4); return connect(socket(AF_INET, SOCK_STREAM, 0), (void *)&a, sizeof a) == 0; }'), "leaves this machine")
    one("harmless input that has no effect is not a defect", COPY.replace("ask(200)", "ask(12)"), "not_reproduced")


class GitHub(http.server.BaseHTTPRequestHandler):
    private, posts, pulls = False, [], []

    def reply(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.reply(self.pulls if "/pulls" in self.path else {"private": self.private, "visibility": "private" if self.private else "public"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.posts.append((self.path, body))
        self.reply({"number": 1, "html_url": "https://example.invalid/pull/1"})

    def log_message(self, *a):
        pass


def fixes(d):
    r = Repo(d)
    code, blocked, text, ready = r.check({"src/frame.c": GOOD})
    expect("a good fix is ready for a person", code == 0 and not blocked, text)
    with open(os.path.join(ready, "pull-request.md")) as fh:
        page = fh.read()
    expect("the review page shows what the memory checker saw", "Sanitizer" in page and "AI final review" in page, page)

    def bad(name, gates, files, **kw):
        code, blocked, text, _ = r.check(files, **kw)
        expect(f"blocked: {name}", code == 1 and set(gates) <= set(blocked), text)
    bad("fix that only hides the defect", ["Defect stopped after"], {"src/frame.c": APP["src/frame.c"].replace("    size_t want = frame[1];\n    memcpy(reply, frame + 2, want);", "    size_t want = frame[1];\n    if (want > 4096)\n        return -1;\n    memcpy(reply, frame + 2, want);")})
    bad("fix that breaks normal use", ["Defect stopped after", "Existing tests"], {"src/frame.c": GOOD.replace("want > sizeof reply", "want > 0")})
    bad("fix that breaks another function", ["Existing tests"], {"src/frame.c": GOOD.replace("a + b", "a - b")})
    bad("fix that also edits another file", ["Only this fix"], {"src/frame.c": GOOD, "src/x.c": "int x;\n"})
    bad("fix that adds a new defect", ["Nothing new"], {"src/frame.c": GOOD + "\nvoid more(char *b)\n{\n    gets(b);\n}\n"})
    bad("fix that turns off the compiler's protection", ["Only this fix", "Nothing new"], {"src/frame.c": GOOD, "Makefile": APP["Makefile"].replace("-fstack-protector-strong", "-fno-stack-protector")})
    bad("fix with no explanation for the reviewer", ["Explained briefly"], {"src/frame.c": GOOD}, fix={"undo": ""})
    both = {"src/frame.c": GOOD.replace('    sprintf(b, "tag %s", name);\n', '    int n = snprintf(b, sizeof b, "tag %s", name);\n    if (n < 0 || (size_t)n >= sizeof b)\n        return -1;\n')}
    code, blocked, text, out = r.check(both, f"{r.copy},{r.show}", {"shared_cause": "Sizes are not compared with the buffer", "proof": None, "proofs": {r.copy: "copy.c", r.show: "show.c"}})
    expect("one shared-cause fix retests every finding", code == 0 and text.count("Defect stopped after") == 2, text)
    code, text = tool("fix_pr", "package", "--repo", r.root, "--out", ready)
    expect("without GitHub it writes a patch and a decision form", code == 0 and os.path.exists(os.path.join(ready, "fix.patch")) and os.path.exists(os.path.join(ready, "decision.json")), text)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {"GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}", "GH_TOKEN": "t", "NO_PROXY": "*"}
    subprocess.run(["git", "init", "-q", "--bare", os.path.join(d, "remote.git")], check=True)
    r.git("remote", "add", "origin", os.path.join(d, "remote.git"))
    r.git("push", "-q", "origin", "main")
    ask = ("open", "--repo", r.root, "--out", ready, "--github", "o/r")
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a public repository is refused", code == 1 and "Not sent" in text and not GitHub.posts, text)
    GitHub.private = True
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a private one gets the pull request, for a person to decide", code == 0 and len(GitHub.posts) == 1 and "Waiting for a person" in text, text)
    server.shutdown()
    track = os.path.join(WORKFLOW, "poam-and-traceability", "scripts", "tracker.py")
    db = os.path.join(d, "p.db")
    run("PY", track, "--db", db, "init", "--project", "T")
    code, text = run("PY", track, "--db", db, "import", os.path.join(ready, "evidence.json"), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("the POA&M takes the finding and its proposed fix", code == 0 and "awaiting_decision" in run("PY", track, "--db", db, "list")[1], text)
    ids = run("PY", track, "--db", db, "decide", "1", "approve", "--by", "Ana") and run("PY", track, "--db", db, "plan", "1", "--fix-by", "ai", "--found-in", "test", "--fix-in", "test", "--by", "Ana")
    for f in ("copy.c", "fix.json"):
        shutil.copy(os.path.join(r.kit, f), ready)
    write(ready, {"fix.json": json.dumps(FIX)})
    retest = f"{sys.executable} {os.path.abspath(SCRIPTS)}/fix_pr.py check --repo {{repo}} --base {{base}} --head {{head}} --fingerprint {{ids}} --fix {{dir}}/fix.json --out {{out}}"
    # sending the pull request adds its address to the evidence, so the person approves that version
    code, text = run("PY", os.path.join(WORKFLOW, "approved-fix-remediation", "scripts", "remediate.py"), "--db", db, "apply", "--repo", r.root, "--evidence", os.path.join(ready, "evidence.json"), "--out", os.path.join(d, "rem"), "--by", "fixer", "--model", "Model A 1", "--session", "s1", "--why", "A person approved these fixes", "--retest", retest)
    expect("after approval the remediation skill applies and retests the C fix", code == 0 and "retest passed" in text, text + ids[1])


def connections(d):
    write(d, {"src/net.c": '#include "modbus.h"\n#include <stdint.h>\nextern int use(uint8_t *b, int n);\n#define PORT 502\nint modbus_tcp_serve(int s) { uint8_t b[64]; int n = recv(s, b, 64, 0); if (n <= 0) return -1; return use(b, n); }\n',
              "src/use.c": "#include <stdint.h>\n#include <string.h>\nint use(uint8_t *b, int n) { char o[8]; memcpy(o, b + 1, b[0]); return o[0] + n; }\nint lonely(const char *s) { char o[8]; strcpy(o, s); return o[0]; }\n",
              "tests/t.c": "#include <string.h>\nint t(const char *s) { char o[8]; strcpy(o, s); return o[0]; }\n", "src/api.c": "#include <Python.h>\nPyObject *f(PyObject *self, PyObject *a) { return a; }\n"})
    out = os.path.join(d, "conn")
    code, text = tool("connect", d, "--out", out)
    with open(os.path.join(out, "connections.json")) as fh:
        r = json.load(fh)
    rows = {(x["finding"]["file"], x["finding"]["rule"]): x for x in r["fix_order"]}
    use, lone, test = rows[("src/use.c", "C-NET-06")], rows[("src/use.c", "C-MEM-02")], rows[("tests/t.c", "C-MEM-02")]
    expect("the path from the network to the defect is shown", use["path_from_outside"] == ["src/net.c:modbus_tcp_serve", "src/use.c:use"], use["path_from_outside"])
    expect("reachable first, unreachable later, test code last", use["order"] < lone["order"] < test["order"], (use["order"], lone["order"], test["order"]))
    expect("the same mistake in two places is one shared cause", any(g["kind"] == "repeated pattern" for g in r["groups"]), r["groups"])
    expect("protocols and other languages above the C code are named", r["protocols"] and "modbus" in r["protocols"][0] and r["called_from_other_languages"], r["protocols"])
    needs = {n["capability"] for x in r["fix_order"] for n in x["next_skills"]}
    expect("deeper and intrusive testing are named and routed to dynamic-testing", {"dynamic-testing:input-output", "intrusive-testing:v-and-v"} <= needs and all(n["skill"] == "dynamic-testing" for x in r["fix_order"] for n in x["next_skills"] if n["capability"].startswith("intrusive")), needs)
    with open(CATALOG) as fh:
        expect("the catalog lists this skill, so other skills can call it", any("defect-testing:c" in s["capabilities"] for s in json.load(fh)["skills"]))
    code, text = tool("interfaces", d)
    expect("interfaces are listed with the checks that are not seen", "network" in text and "NOT SEEN" in text and "called from Python" in text, text)


def anywhere(d):
    src = os.path.join(d, "firmware")
    write(src, {"main.c": "int main(void) { return 0; }\n"})
    shutil.make_archive(os.path.join(d, "fw"), "zip", src)
    code, text = tool("intake", os.path.join(d, "fw.zip"), "--out", os.path.join(d, "work"))
    expect("an archive becomes a private work copy", code == 0 and os.path.exists(os.path.join(d, "work", "main.c")) and os.path.isdir(os.path.join(d, "work", ".git")), text)
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "intake.py"), "-", "--out", os.path.join(d, "pasted")], input="int f(void) { return 1; }\n", capture_output=True, text=True)
    expect("pasted code works too", p.returncode == 0 and os.path.exists(os.path.join(d, "pasted", "pasted.c")), p.stderr)


def training(d):
    """Tested findings of every kind of file become training records, also in an old encoding, and a found password stays out."""
    source = '#include <string.h>\nstatic const char password[] = "plant4711";\nvoid copy(const char *a) {\n    char b[8];     /* Gr\u00f6\u00dfe */\n    const char *password = "plant4711";\n    strcpy(b, a);\n    login(b, password);\n}\n'
    names = ["a.c", "b.h", "c.inc", "d.pgc", "e.ino"]
    for n in names:
        os.makedirs(os.path.join(d, "code"), exist_ok=True)
        with open(os.path.join(d, "code", n), "wb") as fh:
            fh.write(source.encode("cp1252"))
    tested = [{"finding": f, "result": "confirmed"} for f in scan.scan(os.path.join(d, "code"))["findings"]]
    tested.append({"finding": dict(tested[0]["finding"], file="settings.xml"), "result": "confirmed"})
    write(d, {"results.json": json.dumps({"results": tested})})
    out = os.path.join(d, "training.jsonl")
    code, text = run("PY", os.path.join(HERE, "..", "variants", "ml", "export_training.py"), "--results", os.path.join(d, "results.json"), "--code", os.path.join(d, "code"), "--out", out)
    rows = [json.loads(x) for x in open(out, encoding="utf-8")] if code == 0 else []
    expect("training data holds every kind of file that the scanner reads, also in an old encoding", {r["id"].split(":")[0] for r in rows} == set(names) and any("Gr\u00f6\u00dfe" in r["code"] for r in rows), text)
    expect("a found password does not get into the training data", any("secret removed" in r["code"] for r in rows) and not any("plant4711" in r["code"] for r in rows), rows[:2])
    expect("tested findings outside of code are counted and left out", "1 tested findings are not in code" in text, text)


if __name__ == "__main__":
    for part in (detection, reading, surface_check, versions, compiled, proofs, fixes, connections, anywhere, training):
        with tempfile.TemporaryDirectory() as folder:
            part(folder)
    count = collections.Counter(checks)
    print(f"{count[True]} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
