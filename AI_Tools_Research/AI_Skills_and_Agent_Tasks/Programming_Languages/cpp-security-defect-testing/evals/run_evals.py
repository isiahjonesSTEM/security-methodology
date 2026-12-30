#!/usr/bin/env python3
"""Test the skill's own tools: detection on labeled samples, proofs, builds, legacy, fixes and the hand over.

  python3 evals/run_evals.py          needs git and g++ with its sanitizer libraries; clang++ and valgrind are used when present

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
ID = r"C(?:PP)?-[A-Z]{3}-\d\d"


def detection(d):
    want_all, hit_all, extra_all, known_all, covered = 0, 0, 0, 0, set()
    for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith((".cpp", ".mm", ".hpp"))):
        path, want, known = os.path.join(SAMPLES, name), set(), set()
        with open(path) as fh:
            for n, line in enumerate(fh, 1):
                for word, box in (("EXPECT", want), ("KNOWN MISS", known)):
                    if word in line:
                        box |= {(n, r) for r in re.findall(ID, line.split(word)[1])}
        got = {(n, r) for _, n, r in found(path)}
        want_all, hit_all, extra_all, known_all = want_all + len(want | known), hit_all + len(want & got), extra_all + len(got - want - known), known_all + len(known - got)
        covered |= {r for _, r in want}
        expect(f"{name}: every planted defect found, nothing else reported", want <= got and not got - want - known, f"missed {sorted(want - got)} extra {sorted(got - want - known)}")
    print(f"      labeled defects {want_all}, found {hit_all}, missed {want_all - hit_all}, false alarms {extra_all}; precision {hit_all / max(1, hit_all + extra_all):.0%}, recall {hit_all / want_all:.0%}")
    here = lambda folder: {(f, r) for f, _, r in found(os.path.join(SAMPLES, folder))}

    def labels(folder, name):
        with open(os.path.join(SAMPLES, folder, name)) as fh:
            return {(name, r) for r in re.findall(ID, fh.read())}
    places = {
        "an old build, compiler, platform and copied-in libraries are found": ("old_project", labels("old_project", "Makefile") | labels("old_project", "config/CMakeLists.txt") | {
            ("Dockerfile", "CPP-OLD-09"), ("bin/gateway.pdb", "CPP-DIS-01"), ("bin/msvcp120.dll", "CPP-ABI-04"), ("src/zlib.h", "CPP-OLD-07"), ("third_party/tinything", "CPP-BLD-08")}),
        "defects that show only when files are compared are found": ("old_project", {
            ("src/line.cpp", "CPP-TMP-02"), ("src/line.cpp", "CPP-UND-01"), ("src/line.h", "CPP-QLT-07"), ("src/mixer_generated.cpp", "CPP-CTL-06"), ("src/plant.cpp", "CPP-POL-02"), ("src/plant.cpp", "CPP-UND-03"),
            ("src/plant.h", "CPP-ABI-03"), ("src/units.cppm", "CPP-BLD-11")}),
        "a build that says nothing about protections, standard and versions is reported": ("plain_project", labels("plain_project", "CMakeLists.txt") | {("src/pump.cpp", "CPP-QLT-04")}),
        "embedded, controller and macOS project settings are found": ("other_platforms", {("firmware/pump.ewp", "CPP-TCH-01"), ("firmware/pump.ewp", "CPP-TCH-02"), ("firmware/pump.ewp", "CPP-TCH-03"), ("mac/plant.entitlements", "C-MAC-07"),
                                                                         ("plcnext/CMakeLists.txt", "CPP-CTL-04")}),
        "a device whose stack checks are off is found": ("old_device", {("FreeRTOSConfig.h", "C-EMB-06")})}
    for text, (folder, planted) in places.items():
        got = here(folder)
        expect(text, planted <= got, planted - got)
        covered |= {r for _, r in planted}
    covered |= {"CPP-OLD-08", "C-BLD-08", "CPP-ANA-01", "CPP-ANA-02"}      # these are tested below
    missing = set(rules.RULES) - covered
    expect("every check has at least one test", not missing, missing)
    clean = [os.path.join(SAMPLES, "clean.cpp")]
    for cxx in ("g++", "clang++"):
        if shutil.which(cxx):
            code, text = run(cxx, "-std=c++20", "-Wall", "-Wextra", "-Wconversion", "-fsyntax-only", *clean)
            expect(f"the correct sample is real C++ and {cxx} has no warning about it", code == 0 and not text.strip(), text)
    with open(os.path.join(HERE, "..", "references", "checks.md"), encoding="utf-8") as fh:
        expect("the reference page matches the rules in the code", fh.read() == rules.page())
    with open(os.path.join(HERE, "..", "references", "coding-standards.md"), encoding="utf-8") as fh:
        expect("the coding standards page matches the rules in the code", fh.read() == rules.standards())
    write(d, {"a.cpp": "#include <cstdlib>\nint f(const char *s)\n{\n    return std::system(s);\n}\n"})
    one = {f["fingerprint"] for f in scan.scan(d)["findings"] if f["rule"] == "CPP-CMD-01"}
    write(d, {"a.cpp": "// moved\n\n\n#include <cstdlib>\nint f(const char *s)\n{\n    return std::system(s);\n}\n"})
    expect("a finding keeps its ID when lines move", one and one == {f["fingerprint"] for f in scan.scan(d)["findings"] if f["rule"] == "CPP-CMD-01"})
    fp = next(iter(one))
    entry = {"fingerprint": fp, "decision": "accepted_risk", "reason": "r", "approved_by": "p", "approved_on": "2026-01-01", "expires": "2026-02-01"}
    states = [next(f for f in scan.scan(d, {fp: entry}, dt.date(2026, m, 15))["findings"] if f["fingerprint"] == fp)["status"] for m in (1, 3)]
    expect("an accepted risk opens again when its date passes", states == ["accepted_risk", "open"], states)


def reading(d):
    u = cmodel.Unit("x.cpp", '''namespace plant { namespace {
template <typename T, int N = 4> class Ring final : public Base<T> {
public:
    explicit Ring(int n) : n_{n}, v_(new T[N]) { fill(); }
    ~Ring() override { delete[] v_; }
    Ring(const Ring&) = delete;
    auto at(int i) const noexcept -> const T& { return v_[i]; }
    bool operator<(const Ring& o) const { return n_ < o.n_; }
private:
    int n_; T* v_;
};
} }
#if A
int two(int a) {
#else
int two(long a) {
#endif
    auto cb = [a](int x) { return x << a; };
    if constexpr (sizeof(int) == 4) return cb(1);
    return 0; }
int plant::Pump::run() try { return 1; } catch (...) { return 0; }
#if 0
void never() { gets(0); }
#endif
''')
    names = [f.name.split("::")[-1] for f in u.functions]
    expect("classes, templates, constructors, operators and split definitions are read", {"Ring", "~Ring", "at", "operator<", "two", "run"} <= set(names) and "never" not in names, names)
    expect("code that is never built is left out and said so", any(w == "#if 0" for _, w in u.left_out))
    keep = {"in.h": "#pragma once\n#include <vector>\n#include <cstdint>\nstruct Msg { std::vector<std::uint8_t> raw; };\nclass Table { public: int take(const Msg& m); private: int t_[8] = {}; };\n",
            "in.cpp": '#include "in.h"\n#include <sys/socket.h>\nint serve(int s, Table& t) { Msg m; m.raw.resize(64); auto n = recv(s, m.raw.data(), m.raw.size(), 0); if (n != 64) return 0; return t.take(m); }\n',
            "use.cpp": '#include "in.h"\nint Table::take(const Msg& m) {\n    return t_[m.raw[0]];\n}\n'}
    write(d, keep)
    expect("outside data is followed through a class into another file", ("use.cpp", 3, "CPP-ITR-05") in found(d), found(d))
    write(d, {"use.cpp": '#include "in.h"\nint Table::take(const Msg& m) {\n    return m.raw[0] < 8 ? t_[m.raw[0]] : -1;\n}\n'})
    expect("a limit in the called function clears it", ("use.cpp", 3, "CPP-ITR-05") not in found(d), found(d))
    write(d, {"own.cpp": "struct A { int* p; A() : p(new int[4]) {} ~A() { delete p; } A(const A&) = delete; A& operator=(const A&) = delete; };\n"})
    expect("an owner is followed from the constructor to the destructor", any(f == "own.cpp" and r == "CPP-OWN-02" for f, _, r in found(d)), found(d))
    write(d, {"b.c": "int plain(void) { return 1; }\n", "c.cpp": "\0\0\0\1binary", "v.vcxproj": "<Project/>"})
    odd = {x["file"]: x["reason"] for x in scan.scan(d)["not_scanned"]}
    expect("C files are sent on to the C skill", "defect-testing:c" in odd.get("b.c", ""), odd)
    expect("binary content is reported as not read", "binary" in odd.get("c.cpp", ""), odd)


def surface_check(d):
    code, out = tool("surface", "--self-check")
    expect("every name in the installed standard library headers is classified", code == 0 and " 0 declarations" not in out, out)
    import surface
    page = surface.PAGE
    with open(page, encoding="utf-8") as fh:
        body = fh.read()
    surface.PAGE = os.path.join(d, "s.md")
    with open(surface.PAGE, "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\bstable_sort\b", "x", body))
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()) as text:
        code = surface.self_check("g++")
    surface.PAGE = page
    expect("a name missing from the surface is noticed", code == 1 and "stable_sort" in text.getvalue(), text.getvalue()[-300:])
    code, out = tool("surface", os.path.join(SAMPLES, "old_project"))
    expect("the surface of a project is listed", code == 0 and "test:" in out, out)


# ---------------------------------------------------------------- old and new versions
def versions(d):
    dates = {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    expect("old and current release lines are told apart", legacy.ended("openssl", "1.0.2k", dates, "2026-12-26") and legacy.ended("gcc", "4.8", dates, "2026-12-26") and not legacy.ended("openssl", "3.5.1", dates, "2026-12-26")
           and not legacy.ended("gcc", "16.1", dates, "2026-12-26") and legacy.ended("openssl", "0.9.6", dates, "2026-12-26"))
    fw = b"\0\0x" + b"OpenSSL 1.0.2k  26 Jan 2017\0junk\0BusyBox v1.22.1 (2016)\0Linux version 3.10.14\0" + b"\0" * 64
    write(d, {"src/version.hpp": '#define BOOST_LIB_VERSION "1_58"\n', "QtCore/qconfig.h": '#define QT_VERSION_STR "5.12.2"\n', "src/zlib.h": '#define ZLIB_VERSION "1.2.11"\n', "lib/expat.h": "#define XML_MAJOR_VERSION 2\n#define XML_MINOR_VERSION 2\n#define XML_MICRO_VERSION 9\n", "conanfile.txt": "[requires]\nlibcurl/7.50.0\n", "vcpkg.json": '{"overrides":[{"name":"sqlite3","version":"3.8.2"}]}'})
    with open(os.path.join(d, "image.bin"), "wb") as fh:
        fh.write(fw)
    got = {(x["name"], x["version"]) for x in deps.find(d)}
    expect("library versions are read from headers, package files and firmware", {("boost", "1.58"), ("qt", "5.12.2"), ("zlib", "1.2.11"), ("expat", "2.2.9"), ("curl", "7.50.0"), ("sqlite", "3.8.2"), ("openssl", "1.0.2k"), ("busybox", "1.22.1"), ("linux", "3.10.14")} <= got, got)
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
    expect("they become findings with an order and an ID like any other", ("src/zlib.h", "CPP-OLD-08") in r and ("image.bin", "CPP-OLD-07") in r, r)


def compiled(d):
    write(d, {"h.cpp": '#include <cstdio>\n#include <cstring>\nstruct Pump { virtual ~Pump() = default; virtual int go(int c, char **v) { char b[8]; std::strcpy(b, v[c - 1]); return std::puts(b); } };\nint main(int c, char **v) { Pump p; Pump &q = p; return q.go(c, v) < 0; }\n'})
    src, bad, good = (os.path.join(d, x) for x in ("h.cpp", "bad.elf", "good.elf"))
    run("g++", "-w", "-fno-stack-protector", "-no-pie", "-U_FORTIFY_SOURCE", "-Wl,-z,execstack,-z,norelro,-rpath,./x", "-o", bad, src)
    run("g++", "-w", "-O2", "-D_FORTIFY_SOURCE=2", "-fstack-protector-all", "-fPIE", "-pie", "-Wl,-z,relro,-z,now", "-o", good, src)
    a, b = ({rules.name(f["rule"]) for f in builds.compiled(p, "p")} for p in (bad, good))
    expect("missing protections and unsafe calls are read from a compiled file", {"CPP-BLD-01", "C-BLD-07", "C-BLD-08"} <= a, a)
    expect("a hardened file is not reported for them", not {r for r in b if "-BLD-" in r}, b)
    head = bytearray(b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40) + b"PE\0\0" + b"\0" * 200)
    expect("a Windows file without protections is recognized", "CPP-BLD-01" in {rules.name(f["rule"]) for f in builds.compiled(put(d, "a.exe", head), "a.exe")})
    mach = lambda flags: struct.pack("<8I", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, flags, 0) + b"\0" * 64
    got = [{rules.name(f["rule"]) for f in builds.compiled(put(d, "a.mac", mach(x)), "a.mac")} for x in (0x20000, 0x200000)]
    expect("a macOS file without protections is recognized, and one with them is not reported", "CPP-BLD-01" in got[0] and not got[1], got)
    write(d, {"an/a.cpp": "#include <memory>\n#include <utility>\nint pick(int k) { int *p = nullptr; if (k) p = new int(4); int r = k ? *p : 0; delete p; if (!k) return *p; return r; }\nint sum(int a) { int t; if (a > 3) t = 1; return t + a; }\nint moved() { auto a = std::make_unique<int>(3); auto b = std::move(a); return *a + *b; }\nstruct B { virtual int f(); }; void drop(B *b) { delete b; }\nint quiet(int a) { return a; }\n"})
    r = {f["rule"] for f in scan.scan(os.path.join(d, "an"), analyze=True)["findings"]}
    expect("security relevant results of the compilers and their analyzers are added", "CPP-ANA-01" in r, r)
    write(d, {"an/ext.sarif": json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Other analyzer", "rules": [{"id": "X1", "properties": {"tags": ["external/cwe/cwe-416"]}}]}}, "results": [
        {"ruleId": "X1", "message": {"text": "pointer used after delete"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.cpp"}, "region": {"startLine": 7}}}]}, {"ruleId": "X1", "message": {"text": "agrees"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.cpp"}, "region": {"startLine": 6}}}]},
        {"ruleId": "X1", "message": {"text": "elsewhere"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/usr/include/other.h"}, "region": {"startLine": 3}}}]}]}]}),
              "an/run.log": "a.cpp:4:59: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n==12==ERROR: AddressSanitizer: heap-use-after-free on address 0x1 at pc 0x2\n    #0 0x1 in pick(int) /build/a.cpp:3:88\n"})
    out = os.path.join(d, "an.json")
    tool("scan", os.path.join(d, "an"), "--sarif", os.path.join(d, "an/ext.sarif"), "--logs", os.path.join(d, "an/run.log"), "--out", out)
    with open(out) as fh:
        got = json.load(fh)["findings"]
    rows = {(f["rule"], f["line"], f["cwe"]) for f in got if "-ANA-" in f["rule"]}
    expect("results of another analyzer are read, and only for this project", ("CPP-ANA-01", 7, "CWE-416") in rows and len([r for r in rows if r[0] == "CPP-ANA-01"]) == 1, rows)
    expect("an analyzer that agrees with a finding is noted on it", any(f["line"] == 6 and "agrees" in " ".join(f.get("also", [])) for f in got), [f for f in got if f["line"] == 6])
    expect("reports of sanitizers from your own tests are read", {("CPP-ANA-02", 3, "CWE-416"), ("CPP-ANA-02", 4, "CWE-190")} <= rows, rows)


def put(d, name, data):
    path = os.path.join(d, name)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


# ---------------------------------------------------------------- the target used for proofs and fixes
APP = {
    "src/frame.hpp": "#pragma once\n#include <cstddef>\n#include <cstdint>\n#include <string>\n#include <vector>\nint handle_request(const std::uint8_t *frame, std::size_t len);\nclass Trend {\npublic:\n    Trend() { v_.reserve(2); v_.push_back(1); }\n    int add(int v);\n    std::size_t size() const { return v_.size(); }\nprivate:\n    std::vector<int> v_;\n};\nint total(int a, int b);\n",
    "src/frame.cpp": '''#include <array>
#include <cstring>
#include "frame.hpp"

int handle_request(const std::uint8_t *frame, std::size_t len)
{
    std::array<std::uint8_t, 32> reply{};
    if (len < 34)
        return -1;
    const std::size_t want = frame[1];
    std::memcpy(reply.data(), frame + 2, want);
    return reply[0];
}

int Trend::add(int v)
{
    if (v_.empty())
        return -1;
    int &first = v_.front();
    v_.push_back(v);
    return first;
}

int total(int a, int b)
{
    return a + b;
}
''',
    "tests/test.cpp": '#include "../src/frame.hpp"\nint main() { std::uint8_t f[40] = {0, 4, 9}; if (handle_request(f, 40) != 9) return 1; if (total(2, 2) != 4) return 2; Trend t; t.add(3); return t.size() != 2; }\n',
    "Makefile": "CXXFLAGS = -std=c++20 -Wall -fstack-protector-strong -D_FORTIFY_SOURCE=2 -D_GLIBCXX_ASSERTIONS -O2\ntest: tests/test.cpp src/frame.cpp\n\t$(CXX) $(CXXFLAGS) -o t.out $^ && ./t.out\n"}
COPY = '''#include TARGET_FILE
static int ask(int n) { std::vector<std::uint8_t> f(40); f[1] = static_cast<std::uint8_t>(n); f[2] = 7; return handle_request(f.data(), f.size()); }
int normal_use() { return ask(4) == 7; }
int control() { return ask(32) != 7; }
int attack() { ask(200); return 0; }
'''
SHOW = '#include TARGET_FILE\nint normal_use() { Trend t; t.add(3); return t.size() == 2; }\nint control() { Trend t; t.add(3); return t.size() != 2; }\nint attack() { Trend t; t.add(3); return t.add(4) == 77; }\n'
GOOD = APP["src/frame.cpp"].replace("    const std::size_t want = frame[1];\n", "    const std::size_t want = frame[1];\n    if (want > reply.size())\n        return -1;\n")
SAFE_ADD = ("    int &first = v_.front();\n", "    const int first = v_.front();\n")
FIX = {"why_it_matters": "A message with a large length field overwrites the stack of the gateway.", "exact_fix": "Refuse a length that is larger than the reply buffer.",
       "behavior_change": "Messages with a length above 32 now get an error instead of an answer.", "undo": "Revert this one commit.", "proof": "copy.cpp", "regression_command": "make -s test"}


class Repo:
    def __init__(self, d):
        self.root, self.kit, self.n = os.path.join(d, "repo"), os.path.join(d, "kit"), 0
        write(self.root, APP)
        write(self.kit, {"copy.cpp": COPY, "show.cpp": SHOW})
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        by = {f["rule"]: f for f in scan.scan(self.root)["findings"]}
        self.copy, self.show = by["CPP-NET-06"]["fingerprint"], by["CPP-ITR-01"]["fingerprint"]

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
        e.update({"CPP-NET-06": {"proof": "copy.cpp"}, "CPP-ITR-01": {"proof": "show.cpp"}}.get(e["rule"], {"no_proof_reason": "inspection"}))
    write(r.kit, {"record.json": json.dumps(data)})
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--out", out)
    expect("an overflow and a dead reference are confirmed under the memory checker", text.count("confirmed ") == 2 and "inconclusive" not in text, text)
    import prove
    keep, prove.NET_GUARD = prove.NET_GUARD, False       # the way it is built on macOS and Windows
    got = prove.run_proof(os.path.join(r.kit, "copy.cpp"), next(f for f in scan.scan(r.root)["findings"] if f["fingerprint"] == r.copy), r.root)
    prove.NET_GUARD = keep
    expect("a proof also works without the Linux network guard", got["result"] == "confirmed", got)

    def one(name, body, want, **build):
        write(r.kit, {"copy.cpp": body})
        for e in data["findings"]:
            if e["rule"] == "CPP-NET-06":
                e["build"] = build
        write(r.kit, {"record.json": json.dumps(data)})
        text = tool("prove", "run", "--target", r.root, "--record", rec, "--out", out)[1]
        expect(name, want in text, text)
    one("a proof that never calls the code is refused", "int normal_use() { return 1; }\nint control() { return 0; }\nint attack() { return 1; }\n", "never ran", sources=["src/frame.cpp"])
    one("a proof that calls harmless input an attack is refused", COPY.replace("return ask(32) != 7;", "ask(33); return 0;"), "control reports an attack")
    one("a crash inside the test itself does not count", COPY.replace("ask(200); return 0;", "char x[2]; volatile int i = 9; x[i] = 1; return x[i] == 0;"), "outside the flagged function")
    one("a proof that does not compile is not a pass", COPY + "int broken(\n", "does not compile")
    one("a proof that leaves this machine is stopped", "#include <arpa/inet.h>\n#include <sys/socket.h>\n#include <netinet/in.h>\n" + COPY.replace("{ ask(200); return 0; }",
        '{ sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(80); a.sin_addr.s_addr = inet_addr("192.0.2.1"); ask(4); return connect(socket(AF_INET, SOCK_STREAM, 0), reinterpret_cast<sockaddr *>(&a), sizeof a) == 0; }'), "leaves this machine")
    one("harmless input that has no effect is not a defect", COPY.replace("ask(200)", "ask(12)"), "not_reproduced")


    kinds(d)


# one class, five kinds of C++ defect: what stops the program is different for each
CLASSES = '''#include <memory>
#include <mutex>
#include <string>
#include <vector>
class Line {
public:
    int at(unsigned i) const { return v_[i]; }
    bool twice(bool again) { std::lock_guard<std::mutex> l(m_); return again ? twice(false) : true; }
private:
    std::vector<int> v_{1};
    std::mutex m_;
};
struct Base { explicit Base(bool early) { if (early) go(); } virtual ~Base() = default; void go() { run(); } virtual void run() = 0; };
struct Real : Base { explicit Real(bool e) : Base(e) {} void run() override {} };
int parse(const std::string& s) noexcept { return std::stoi(s); }
'''
KINDS = {
    "an index caught by the checks of the standard library": ("CPP-ITR-05", 7, "int normal_use() { Line l; return l.at(0) == 1; }\nint control() { Line l; return l.at(0) != 1; }\nint attack() { Line l; volatile int x = l.at(7); (void)x; return 0; }\n", {}),
    "a lock taken twice, seen by the time limit": ("CPP-CON-16", 8, "int normal_use() { Line l; return l.twice(false); }\nint control() { Line l; return !l.twice(false); }\nint attack() { Line l; l.twice(true); return 0; }\n", {"checker": "none", "seconds": 3}),
    "a pure virtual call": ("CPP-POL-12", 13, "int normal_use() { Real r(false); r.go(); return 1; }\nint control() { Real r(false); r.go(); return 0; }\nint attack() { Real r(true); return 0; }\n", {}),
    "an exception that ends the program": ("CPP-EXC-01", 15, 'int normal_use() { return parse("4") == 4; }\nint control() { return parse("5") == 4; }\nint attack() { parse("x"); return 0; }\n', {})}


def kinds(d):
    import prove
    root = os.path.join(d, "kinds")
    write(root, {"src/a.cpp": CLASSES})
    for name, (rule, line, body, spec) in KINDS.items():
        write(d, {"k.cpp": "#include TARGET_FILE\n" + body})
        f = {"rule": rule, "file": "src/a.cpp", "line": line, "end_line": line, "scope_lines": [line, line]}
        for cxx in ("g++", "clang++"):
            if shutil.which(cxx):
                got = prove.run_proof(os.path.join(d, "k.cpp"), f, root, cxx, spec=spec)
                expect(f"confirmed with {cxx}: {name}", got["result"] == "confirmed", got)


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
    code, blocked, text, ready = r.check({"src/frame.cpp": GOOD})
    expect("a good fix is ready for a person", code == 0 and not blocked, text)
    with open(os.path.join(ready, "pull-request.md")) as fh:
        page = fh.read()
    expect("the review page shows what the memory checker saw", "Sanitizer" in page and "AI final review" in page, page)

    def bad(name, gates, files, **kw):
        code, blocked, text, _ = r.check(files, **kw)
        expect(f"blocked: {name}", code == 1 and set(gates) <= set(blocked), text)
    bad("fix that only hides the defect", ["Defect stopped after"], {"src/frame.cpp": GOOD.replace("want > reply.size()", "want > 4096")})
    bad("fix that breaks normal use", ["Defect stopped after", "Existing tests"], {"src/frame.cpp": GOOD.replace("want > reply.size()", "want > 0")})
    bad("fix that breaks another function", ["Existing tests"], {"src/frame.cpp": GOOD.replace("a + b", "a - b")})
    bad("fix that also edits another file", ["Only this fix"], {"src/frame.cpp": GOOD, "src/x.cpp": "static int x;\n"})
    bad("fix that adds a new defect", ["Nothing new"], {"src/frame.cpp": GOOD + "\nint *more()\n{\n    int n = 4;\n    return &n;\n}\n"})
    bad("fix that turns off the compiler's protection", ["Only this fix", "Nothing new"], {"src/frame.cpp": GOOD, "Makefile": APP["Makefile"].replace("-fstack-protector-strong", "-fno-stack-protector")})
    bad("fix with no explanation for the reviewer", ["Explained briefly"], {"src/frame.cpp": GOOD}, fix={"undo": ""})
    both = {"src/frame.cpp": GOOD.replace(*SAFE_ADD)}
    code, blocked, text, out = r.check(both, f"{r.copy},{r.show}", {"shared_cause": "The program relies on memory that is not there", "proof": None, "proofs": {r.copy: "copy.cpp", r.show: "show.cpp"}})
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
    for f in ("copy.cpp", "fix.json"):
        shutil.copy(os.path.join(r.kit, f), ready)
    write(ready, {"fix.json": json.dumps(FIX)})
    retest = f"{sys.executable} {os.path.abspath(SCRIPTS)}/fix_pr.py check --repo {{repo}} --base {{base}} --head {{head}} --fingerprint {{ids}} --fix {{dir}}/fix.json --out {{out}}"
    # sending the pull request adds its address to the evidence, so the person approves that version
    code, text = run("PY", os.path.join(WORKFLOW, "approved-fix-remediation", "scripts", "remediate.py"), "--db", db, "apply", "--repo", r.root, "--evidence", os.path.join(ready, "evidence.json"), "--out", os.path.join(d, "rem"), "--by", "fixer", "--model", "Model A 1", "--session", "s1", "--why", "A person approved these fixes", "--retest", retest)
    expect("after approval the remediation skill applies and retests the C++ fix", code == 0 and "retest passed" in text, text + ids[1])


def hidden(d):
    r = Repo(d)
    write(r.root, {"src/link.cpp": '#include <string>\nstd::string link()\n{\n    const std::string password = "Pl4nt-Key-77";\n    return password;\n}\n'})
    r.commit("link")
    found = next(f for f in scan.scan(r.root)["findings"] if f["file"] == "src/link.cpp" and f["rule"] == "CPP-SEC-01")
    code, blocked, text, out = r.check({"src/link.cpp": '#include <cstdlib>\n#include <string>\nstd::string link()\n{\n    const char *p = std::getenv("PLANT_KEY");\n    return p == nullptr ? std::string() : std::string(p);\n}\n'}, found["fingerprint"], {"proof": None})
    pages = ""
    for name in ("pull-request.md", "evidence.json"):
        with open(os.path.join(out, name)) as fh:
            pages += fh.read()
    expect("a removed password is not shown in the review page or the evidence", code == 0 and "hidden here" in pages and "Pl4nt" not in pages + text, text + pages)


def connections(d):
    write(d, {"src/link.hpp": "#pragma once\n#include <cstdint>\n#include <vector>\nclass Decoder { public: int take(const std::vector<std::uint8_t>& b); };\nint lonely(const char *s);\n",
              "src/net.cpp": '#include "link.hpp"\n#include <sys/socket.h>\n#include "modbus.h"\nconstexpr int PORT = 502;\nint modbus_tcp_serve(int s) { std::vector<std::uint8_t> b(64); auto n = recv(s, b.data(), b.size(), 0); if (n <= 0) return -1; Decoder d; return d.take(b); }\n',
              "src/use.cpp": '#include "link.hpp"\n#include <cstring>\nint Decoder::take(const std::vector<std::uint8_t>& b) { char o[8]; std::memcpy(o, b.data() + 1, b[0]); return o[0]; }\nint lonely(const char *s) { char o[8]; std::strcpy(o, s); return o[0]; }\n',
              "tests/t.cpp": "#include <cstring>\nint t(const char *s) { char o[8]; std::strcpy(o, s); return o[0]; }\n", "src/api.cpp": "#include <pybind11/pybind11.h>\nint f(int a) { return a; }\nPYBIND11_MODULE(plant, m) { m.def(\"f\", &f); }\n"})
    out = os.path.join(d, "conn")
    code, text = tool("connect", d, "--out", out)
    with open(os.path.join(out, "connections.json")) as fh:
        r = json.load(fh)
    rows = {(x["finding"]["file"], x["finding"]["rule"]): x for x in r["fix_order"]}
    use, lone, test = rows[("src/use.cpp", "CPP-NET-06")], rows[("src/use.cpp", "C-MEM-02")], rows[("tests/t.cpp", "C-MEM-02")]
    expect("the path from the network to the defect is shown, through a class", [x.split(":", 1)[0] for x in use["path_from_outside"]] == ["src/net.cpp", "src/use.cpp"], use["path_from_outside"])
    expect("reachable first, unreachable later, test code last", use["order"] < lone["order"] < test["order"], (use["order"], lone["order"], test["order"]))
    expect("the same mistake in two places is one shared cause", any(g["kind"] == "repeated pattern" for g in r["groups"]), r["groups"])
    expect("protocols and other languages above the C++ code are named", r["protocols"] and "modbus" in r["protocols"][0] and r["called_from_other_languages"], (r["protocols"], r["called_from_other_languages"]))
    needs = {n["capability"] for x in r["fix_order"] for n in x["next_skills"]}
    expect("deeper and intrusive testing are named and routed to dynamic-testing", {"dynamic-testing:input-output", "intrusive-testing:v-and-v"} <= needs and all(n["skill"] == "dynamic-testing" for x in r["fix_order"] for n in x["next_skills"] if n["capability"].startswith("intrusive")), needs)
    with open(CATALOG) as fh:
        expect("the catalog lists this skill, so other skills can call it", any("defect-testing:cpp" in s["capabilities"] for s in json.load(fh)["skills"]))
    code, text = tool("interfaces", d)
    expect("interfaces are listed with the checks that are not seen", "network" in text and "NOT SEEN" in text and "called from Python" in text, text)


def anywhere(d):
    src = os.path.join(d, "firmware")
    write(src, {"main.cpp": "int main() { return 0; }\n"})
    shutil.make_archive(os.path.join(d, "fw"), "zip", src)
    code, text = tool("intake", os.path.join(d, "fw.zip"), "--out", os.path.join(d, "work"))
    expect("an archive becomes a private work copy", code == 0 and os.path.exists(os.path.join(d, "work", "main.cpp")) and os.path.isdir(os.path.join(d, "work", ".git")), text)
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "intake.py"), "-", "--out", os.path.join(d, "pasted")], input="int f() { return 1; }\n", capture_output=True, text=True)
    expect("pasted code works too", p.returncode == 0 and os.path.exists(os.path.join(d, "pasted", "pasted.cpp")), p.stderr)


def learning(d):
    code = os.path.join(d, "code")
    write(code, {"src/a.cpp": "#include <cstring>\nint copy(const char *s) {\n    const char *password = \"Pl4nt-Key-77\";\n    char b[8];\n    std::strcpy(b, s);\n    return b[0] + password[0];\n}\n",
                 "src/b.hpp": "#include <memory>\ninline int twice(int *p) {\n    std::unique_ptr<int> a(p);\n    std::unique_ptr<int> b(p);\n    return *a + *b;\n}\n"})
    results = [{"finding": f, "result": "inspection" if f["rule"] in scan.HIDE else "confirmed"} for f in scan.scan(code)["findings"]]
    write(d, {"results.json": json.dumps({"results": results})})
    ml, out = os.path.join(HERE, "..", "variants", "ml"), os.path.join(d, "training.jsonl")
    code, text = run("PY", os.path.join(ml, "export_training.py"), "--results", os.path.join(d, "results.json"), "--code", code, "--out", out)
    rows = [json.loads(x) for x in open(out)] if code == 0 else []
    expect("tested C++ functions become training data, from source and header files", {r["id"].split(":")[0] for r in rows} == {"src/a.cpp", "src/b.hpp"} and all(r["language"] == "cpp" and r["defect"] for r in rows), (rows, text))
    expect("a password found by the scanner is left out of it", any("CPP-SEC-01" == r["finding"]["rule"] for r in results) and "secret removed" in str(rows) and "Pl4nt" not in str(rows), (rows, text))
    with open(os.path.join(ml, "finding.schema.json")) as fh:
        shape = json.load(fh)["properties"]["rule"]["pattern"]
    lost = [k for k in rules.RULES if not k.startswith("EXP-") and not re.search(shape, k)]
    expect("the format for model output takes every check of this skill, and no other", not lost and not re.search(shape, "PY-SEC-01"), lost[:9])


def training(d):
    """Tested findings of every kind of file become training records, also in an old encoding, and a found password stays out."""
    source = '#include <cstring>\nvoid copy(const char *a) {\n    const char *password = "plant4711";\n    char b[8];     /* Gr\u00f6\u00dfe */\n    strcpy(b, a);\n    login(b, password);\n}\n'
    names = ["a.cpp", "b.C", "c.hpp", "d.ino", "e.cxx"]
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
    for part in (detection, reading, surface_check, versions, compiled, proofs, fixes, hidden, connections, anywhere, learning, training):
        with tempfile.TemporaryDirectory() as folder:
            part(folder)
    count = collections.Counter(checks)
    print(f"{count[True]} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
