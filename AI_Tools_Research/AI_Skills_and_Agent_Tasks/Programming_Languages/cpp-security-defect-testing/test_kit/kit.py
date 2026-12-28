#!/usr/bin/env python3
"""Test kit of the C++ skill: what works on this computer, with this compiler.

  python3 kit.py                          every step that this computer can do
  python3 kit.py --list                   the steps
  python3 kit.py proof --cxx clang++       one step, with another compiler
  python3 kit.py firmware --project FOLDER --firmware pump.elf
  python3 kit.py github --answer github=pass --by "Dana Lee"

Nothing leaves this computer. The proof programs are small, made for this test, and run in a temporary folder.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts")]
from kit_runner import Manual, Skip, main, model_score, step     # noqa: E402

def run(*cmd, cwd=None, seconds=900):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, cwd=cwd, timeout=seconds, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr

def own_tests():
    code, out = run("PY", os.path.join(SKILL, "evals", "run_evals.py"))
    return code == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]

import re        # noqa: E402
import shutil    # noqa: E402
import tempfile  # noqa: E402

import builds    # noqa: E402
import prove     # noqa: E402
import scan      # noqa: E402

FRAME = '''#include <array>
#include <cstdint>
#include <cstring>
int handle_request(const std::uint8_t *frame, std::size_t len)
{
    std::array<std::uint8_t, 32> reply{};
    if (len < 34)
        return -1;
    const std::size_t want = frame[1];
    std::memcpy(reply.data(), frame + 2, want);
    return reply[0];
}
'''
FRAME_PROOF = '''#include TARGET_FILE
static int ask(int length) { std::uint8_t frame[40] = {0, static_cast<std::uint8_t>(length), 7}; return handle_request(frame, sizeof frame); }
int normal_use() { return ask(4) == 7; }
int control() { return ask(32) != 7; }
int attack() { ask(200); return 0; }
'''
OWNER = '''#include <memory>
#include <string>
struct Session { std::string name = "pump station number one"; };
class Link {
public:
    void close() { session_.reset(); }
    std::size_t length() const { return kept_->name.size(); }
    Link() : session_(std::make_unique<Session>()), kept_(session_.get()) {}
private:
    std::unique_ptr<Session> session_;
    Session *kept_;
};
'''
OWNER_PROOF = '''#include TARGET_FILE
int normal_use() { Link l; return l.length() == 23; }
int control() { Link l; return l.length() != 23; }
int attack() { Link l; l.close(); return l.length() == 99; }
'''
INDEX = '''#include <vector>
struct Table {
    std::vector<int> rows = std::vector<int>(4, 1);
    int at(unsigned n) const { return rows[n]; }
};
'''
INDEX_PROOF = '''#include TARGET_FILE
int normal_use() { Table t; return t.at(3) == 1; }
int control() { Table t; return t.at(0) != 1; }
int attack() { Table t; return t.at(9) == 77; }
'''
THROWN = '''#include <string>
int setpoint(const std::string& text) noexcept
{
    return std::stoi(text);
}
'''
THROWN_PROOF = '''#include TARGET_FILE
int normal_use() { return setpoint("4") == 4; }
int control() { return setpoint("5") == 4; }
int attack() { return setpoint("x") == 77; }
'''
UNSET = '''int level(bool known)
{
    int value;
    if (known)
        value = 3;
    return value > 2 ? 1 : 0;
}
'''
UNSET_PROOF = '''#include TARGET_FILE
int normal_use() { return level(true) == 1; }
int control() { return level(true) != 1; }
int attack() { return level(false) < 0; }
'''
RACE = '''int total;
void add()
{
    for (int i = 0; i < 100000; i++)
        total++;
}
'''
RACE_PROOF = '''#include <thread>
#include TARGET_FILE
int normal_use() { total = 0; add(); return total == 100000; }
int control() { total = 0; add(); add(); return total != 200000; }
int attack() { std::thread a(add), b(add); a.join(); b.join(); return 0; }
'''

def compiler(a):
    cc = a.cxx or next((c for c in (("clang++", "g++", "c++") if sys.platform != "linux" else ("g++", "clang++", "c++")) if shutil.which(c)), None)
    if not cc or not shutil.which(cc):
        raise Skip("no g++ or clang++ was found. On macOS install the Xcode command line tools; on Windows install LLVM or MSYS2")
    return cc

def prove_one(cc, source, proof, first, last, spec, rule="CPP-NET-06"):
    with tempfile.TemporaryDirectory() as d:
        root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
        os.mkdir(root), os.mkdir(kit)
        with open(os.path.join(root, "part.cpp"), "w") as fh:
            fh.write(source)
        with open(os.path.join(kit, "p.cpp"), "w") as fh:
            fh.write(proof)
        finding = {"file": "part.cpp", "line": last, "end_line": last, "scope_lines": [first, last + 2], "rule": rule}
        r = prove.run_proof(os.path.join(kit, "p.cpp"), finding, root, cc, spec=spec)
    return r["result"] == "confirmed", f"{r['result']} with {cc}. {'; '.join(r['errors'])} {r['detail'].get('checker_report', '')}"

@step("reading", "the scanner finds the same defects here as on Linux")
def reading(a):
    folder, bad = os.path.join(SKILL, "evals", "samples"), []
    for name in sorted(n for n in os.listdir(folder) if n.endswith((".cpp", ".mm", ".hpp"))):
        path = os.path.join(folder, name)
        with open(path, encoding="utf-8") as fh:
            want = {(n, r) for n, line in enumerate(fh, 1) if "EXPECT" in line for r in re.findall(r"C(?:PP)?-[A-Z]{3}-\d\d", line.split("EXPECT")[1])}
        got = {(f["line"], f["rule"]) for f in scan.scan(path)["findings"]}
        bad += [f"{name}:{n} {r}" for n, r in sorted(want ^ got)]
    return not bad, "; ".join(bad[:10])

@step("headers", "every name in this system's standard library headers is classified")
def headers(a):
    code, out = run("PY", os.path.join(SKILL, "scripts", "surface.py"), "--self-check", "--cxx", compiler(a))
    return code == 0, out

@step("compiled", "the protections of a program built here are read correctly")
def compiled(a):
    cc = compiler(a)
    with tempfile.TemporaryDirectory() as d:
        src, out = os.path.join(d, "a.cpp"), os.path.join(d, "a.exe")
        with open(src, "w") as fh:
            fh.write("#include <iostream>\nint main() { std::cout << \"ok\\n\"; }\n")
        code, text = run(cc, "-O2", "-o", out, src)
        if code:
            return False, text
        with open(out, "rb") as fh:
            data = fh.read()
        kind = "elf" if data[:4] == b"\x7fELF" else "pe" if data[:2] == b"MZ" else "macho" if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe") else None
        info = getattr(builds, kind)(data) if kind else None
        return bool(info and info["linked"] and info["program"]), f"{kind}: " + (", ".join(f"{k} {v}" for k, v in info.items() if k in ("pie", "nx", "relro", "now")) if info else "not understood")

@step("proof", "a proof program builds, runs and catches a memory defect here")
def proof(a):
    return prove_one(compiler(a), FRAME, FRAME_PROOF, 4, 10, None)

@step("objects", "proofs catch a dead object, a wrong index and an exception here")
def objects(a):
    cc, said, good = compiler(a), [], True
    for name, source, proof, first, last, rule in (("dead object", OWNER, OWNER_PROOF, 7, 7, "CPP-OWN-09"), ("wrong index", INDEX, INDEX_PROOF, 4, 4, "CPP-ITR-05"), ("exception", THROWN, THROWN_PROOF, 2, 4, "CPP-EXC-02")):
        ok, text = prove_one(cc, source, proof, first, last, None, rule)
        good = good and ok
        said.append(f"{name}: {text}")
    return good, "; ".join(said)

@step("threads", "the thread checker catches a race here")
def threads(a):
    if os.name == "nt":
        raise Skip("the thread checker does not exist for Windows")
    return prove_one(compiler(a), RACE, RACE_PROOF, 2, 5, {"checker": "thread"}, "CPP-CON-01")

@step("unset", "the memory checker catches a value read before it is set")
def unset(a):
    if sys.platform != "linux" or not shutil.which("clang++"):
        raise Skip("needs clang++ with its sanitizer libraries on Linux")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "a.cpp"), "w") as fh:
            fh.write("int main() { return 0; }\n")
        if run("clang++", "-fsanitize=memory", "-o", os.path.join(d, "a"), os.path.join(d, "a.cpp"))[0]:
            raise Skip("clang++ is here without its sanitizer libraries. Install the compiler-rt package of your clang version")
    return prove_one("clang++", UNSET, UNSET_PROOF, 1, 6, {"checker": "memory"}, "CPP-UND-06")

@step("own-tests", "the skill's own tests pass here")
def tests(a):
    if sys.platform != "linux":
        raise Skip("these tests build Linux files. The other steps cover this system")
    return own_tests()

@step("platform-api", "the checks for your platform are right on a real project of yours")
def platform_api(a):
    if not a.project:
        raise Skip("give --project FOLDER with code for this platform")
    found = [f for f in scan.scan(a.project)["findings"] if f["rule"].split("-")[1] in ("WIN", "MAC", "QTF", "LIB", "CTL", "AIR", "KRN", "FFI", "EMB", "TCH", "SAF", "ACC", "BLD", "ABI")]
    shown = "; ".join(f"{f['rule']} {f['file']}:{f['line']}" for f in found[:15])
    raise Manual(f"{len(found)} findings: {shown}. Read each one, and look for the same mistakes elsewhere in the code. Answer pass when they are right and nothing was missed; write down every other case, because it becomes a new sample")

@step("firmware", "your special compiler, its version and output are recognized")
def firmware(a):
    if not a.project:
        raise Skip("give --project FOLDER with the project files, and --firmware FILE if you have the output")
    found = [f for f in scan.scan(a.project)["findings"] if f["rule"] in ("CPP-TCH-01", "CPP-TCH-02", "CPP-TCH-03", "CPP-CTL-04", "CPP-OLD-06")]
    if not found:
        return False, "no embedded compiler was recognized. Add its name and options to scripts/checks_platforms.py"
    said = "; ".join(f"{f['rule']} {f['note']}" for f in found[:6])
    if a.firmware:
        import deps
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(a.firmware, d)
            said += "; in the firmware: " + (", ".join(f"{x['name']} {x['version']}" for x in deps.find(d)) or "no library version found")
    raise Manual(said + ". Answer pass when the name, version and options match your project")

@step("hardware", "a proof that used stand-ins gives the same result on the real board")
def hardware(a):
    raise Manual("Pick one confirmed finding whose proof used stand-in headers. On a test board that controls nothing, never on equipment in use, run normal_use and control, and compare with the result here. Do not run the attack there without the approval your process asks for")

@step("github", "a real pull request opens in a private repository")
def github(a):
    raise Manual("In a private test repository, follow steps 5 to 7 of SKILL.md with fix_pr.py open --send. Check the text, the reviewer and that nothing merged by itself")

@step("model", "your chat or multimodal model finds the labeled defects")
def model(a):
    return model_score(a, os.path.join(SKILL, "variants", "ml", "samples.jsonl"))

if __name__ == "__main__":
    sys.exit(main("cpp-security-defect-testing", __doc__, (("--cxx", "compiler to use"), ("--project", "folder with your own code"), ("--firmware", "compiled firmware file"), ("--answers", "answers of a model, one JSON object per line"))))
