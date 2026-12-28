"""How the program is built and what the compiled file really contains, plus the compiler's own analyzers."""
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile

import deps
from legacy import build_files, note

EMBEDDED = re.compile(r"-mcpu=cortex|arm-none-eabi|\bavr-gcc\b|-mmcu=|-nostdlib|-ffreestanding|xtensa|riscv\d*-(unknown|none)-elf|FreeRTOS|platformio|\bsdcc\b|\bxc(8|16|32)\b|iccarm|armclang|\.uvproj", re.I)
UNSAFE_IMPORTS = {"gets", "mktemp", "tmpnam", "tempnam", "strcpy", "strcat", "sprintf", "vsprintf"}
BAD_OPTIONS = {"-fno-stack-protector": ("C-BLD-01", "turns stack protection off"), "-z execstack": ("C-BLD-05", "asks for a stack that can run code"), "-no-pie": ("C-BLD-03", "turns position independence off"),
               "-fno-pie": ("C-BLD-03", "turns position independence off"), "norelro": ("C-BLD-04", "turns RELRO off"), "-U_FORTIFY_SOURCE": ("C-BLD-02", "turns checked calls off"), "_FORTIFY_SOURCE=0": ("C-BLD-02", "turns checked calls off"),
               "-ffast-math": ("C-BLD-10", "ignores infinities, NaN and signed zero"), "-Ofast": ("C-BLD-10", "includes -ffast-math"), "-fpermissive": ("C-BLD-10", "accepts invalid code"), "-Wno-format-security": ("C-BLD-06", "hides format string defects"),
               "-Wno-implicit-function-declaration": ("C-BLD-06", "hides calls the compiler cannot check"), "-Wno-int-conversion": ("C-BLD-06", "hides pointer and integer mix-ups"), "-Wno-incompatible-pointer-types": ("C-BLD-06", "hides wrong pointer types"),
               "/GS-": ("C-BLD-01", "turns stack protection off"), "/NXCOMPAT:NO": ("C-BLD-05", "data can run as code"), "/DYNAMICBASE:NO": ("C-BLD-03", "fixed addresses"), "/SAFESEH:NO": ("C-BLD-10", "exception handlers are not checked")}
WARNINGS = {"array-bounds", "stringop-overflow", "stringop-overread", "stringop-truncation", "overflow", "use-after-free", "free-nonheap-object", "maybe-uninitialized", "uninitialized", "return-local-addr", "dangling-pointer", "sizeof-pointer-memaccess", "sizeof-array-argument", "format-overflow",
            "format-security", "format", "implicit-function-declaration", "int-conversion", "incompatible-pointer-types", "div-by-zero", "shift-count-overflow", "shift-count-negative", "shift-negative-value", "null-dereference", "return-type", "nonnull", "memset-transposed-args", "memset-elt-size",
            "misleading-indentation", "logical-not-parentheses", "bool-compare", "tautological-compare", "duplicated-cond", "infinite-recursion", "mismatched-dealloc", "restrict", "sequence-point", "strict-aliasing", "return-stack-address", "sometimes-uninitialized", "conditional-uninitialized", "unsequenced",
            "non-virtual-dtor", "delete-non-virtual-dtor", "delete-abstract-non-virtual-dtor", "delete-incomplete", "reorder", "reorder-ctor", "overloaded-virtual", "class-memaccess", "nontrivial-memaccess", "nontrivial-memcall", "catch-value", "exceptions", "terminate", "pessimizing-move", "redundant-move", "self-move", "dangling-reference", "dangling-gsl", "dangling-initializer-list",
            "dangling-assignment", "dangling-field", "dangling-else", "init-list-lifetime", "return-std-move", "deprecated-copy", "deprecated-copy-dtor", "mismatched-new-delete", "placement-new", "range-loop-construct", "range-loop-bind-reference", "virtual-move-assign", "conversion-null", "call-to-pure-virtual-from-ctor-dtor",
            "dynamic-class-memaccess", "undefined-var-template", "uninitialized-const-reference", "vexing-parse", "unused-result", "unused-value", "varargs", "non-pod-varargs", "address-of-temporary", "aligned-new", "invalid-offsetof", "undefined-reinterpret-cast", "thread-safety-analysis", "coroutine-missing-unhandled-exception", "odr"}
# clang-tidy checks that point at a defect and not at a style
TIDY = "-*,bugprone-*,cert-*,concurrency-*,clang-analyzer-*,cppcoreguidelines-slicing,cppcoreguidelines-virtual-class-destructor,cppcoreguidelines-pro-type-member-init,cppcoreguidelines-no-malloc,cppcoreguidelines-avoid-capturing-lambda-coroutines,cppcoreguidelines-rvalue-reference-param-not-moved,misc-new-delete-overloads,misc-throw-by-value-catch-by-reference,performance-move-const-arg,performance-noexcept-move-constructor,-bugprone-easily-swappable-parameters,-cert-dcl21-cpp,-cert-err58-cpp,-bugprone-reserved-identifier"


def project(root, units, analyze=None):
    out = []
    files = list(build_files(root))
    makers = [(rel, n, body) for rel, n, body in files if not n.startswith("dockerfile") and n not in ("compile_commands.json", ".travis.yml", ".gitlab-ci.yml", "jenkinsfile") and not n.endswith((".yml", ".yaml", ".bb", ".dockerfile"))]
    everything = "\n".join(b for _, _, b in makers)
    embedded = bool(EMBEDDED.search(everything)) or any(u.path.endswith(("FreeRTOSConfig.h", ".ino")) for u in units)
    flagged = [x for x in makers if re.search(r"CFLAGS|CXXFLAGS|C_FLAGS|CXX_FLAGS|compile_options|add_compile|COMPILE_FLAGS|c_args|cpp_args|build_flags|ClCompile|AM_CPPFLAGS|ccflags|<Cads>|copts", x[2])]
    main = min(flagged or [x for x in makers if re.search(r"\.(c|cc|cpp|cxx)\b|\.o\b|add_executable|add_library|executable\(|cc_binary", x[2])], key=lambda x: (x[0].count("/"), x[0]), default=None)
    if main and any(u.functions for u in units):
        rel, n, body = main
        msvc = n.endswith((".vcxproj", ".vcproj", ".dsp"))
        anchor = re.search(r"^(?!\s*#).*(CXXFLAGS|CXX_FLAGS|CFLAGS|C_FLAGS|compile_options|add_executable|add_library|c_args|build_flags|ClCompile).*$", body, re.M)
        line, code = (body.count("\n", 0, anchor.start()) + 1, anchor[0]) if anchor else (1, n)

        def lacks(rule, pattern, why):
            if not re.search(pattern, everything):
                out.append(note(rule, rel, line, code, why, f"{rule} missing in {rel}"))
        if not msvc:
            lacks("C-BLD-01", r"-fstack-protector|fstack-protector|hardening|b_pie|CONFIG_COMPILER_STACK", "no -fstack-protector option in any build file")
            lacks("C-BLD-06", r"-Wall|-Wextra|-Weverything|warning_level|/W[34]|AX_COMPILER_FLAGS|--warn", "no -Wall in any build file")
            if not embedded:
                lacks("C-BLD-02", r"_FORTIFY_SOURCE|hardening|fhardened", "no _FORTIFY_SOURCE in any build file")
                if re.search(r"add_executable|bin_PROGRAMS|executable\(|-o \$@|-o \w+", everything):
                    lacks("C-BLD-03", r"-pie\b|-fPIE|-fpie|POSITION_INDEPENDENT_CODE|b_pie|CheckPIESupported|hardening", "no -fPIE or -pie in any build file; the compiler's default decides")
                    lacks("C-BLD-04", r"z,?\s*,?relro|-z,now|z now|hardening", "no -z relro -z now in any build file; the linker's default decides")
    for rel, n, body in makers:
        plain = "\n".join(re.sub(r"(^|\s)#.*", "", x) if n in ("makefile", "gnumakefile", "cmakelists.txt", "makefile.am") or n.endswith((".mk", ".cmake")) else x for x in body.split("\n"))
        for option, (rule, why) in BAD_OPTIONS.items():
            m = re.search(r"(?<![\w-])" + re.escape(option).replace(r"\ ", r"[ ,]\s*") + r"(?![\w-])", plain)
            if m:
                k = plain.count("\n", 0, m.start())
                out.append(note(rule, rel, k + 1, body.split("\n")[k], f"{option} {why}"))
        m = re.search(r"(?:^|[\s\"'=])-w(?=[\s\"']|$)", plain, re.M)
        if m:
            k = plain.count("\n", 0, m.start() + 1)
        if m and re.search(r"(?i)flags|\bcc\b|gcc|g\+\+|clang|\$\((CC|CXX)\)|options|\bcl\b", body.split("\n")[k]):
            out.append(note("C-BLD-06", rel, k + 1, body.split("\n")[k], "-w turns every warning off"))
        for m in re.finditer(r"-rpath[=, ]+(?:-Wl,)?([^\s,\"')]+)", plain):
            if not m[1].startswith(("/usr", "/opt", "/lib", "$$ORIGIN", "$ORIGIN", "\\$$ORIGIN", "$(", "${", "@")):
                k = plain.count("\n", 0, m.start())
                out.append(note("C-BLD-07", rel, k + 1, body.split("\n")[k], m[1]))
        for m in re.finditer(r"^.*(?:release|prod).*(-O0|-fsanitize=\w+|-DDEBUG\b|-D_DEBUG\b).*$", plain, re.M | re.I):
            k = plain.count("\n", 0, m.start())
            out.append(note("C-BLD-09", rel, k + 1, m[0], m[1]))
    for path in deps.walk(root):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if rel.lower().endswith(deps.COMPILED) or re.search(r"\.so(\.\d+)+$", rel) or "." not in os.path.basename(rel):
            out += compiled(path, rel)
    if analyze:
        out += analyzers(root, units, files)
    return out


# ---------- compiled files
def compiled(path, rel):
    try:
        with open(path, "rb") as fh:
            data = fh.read(200_000_000)
    except OSError:
        return []
    info = elf(data) if data[:4] == b"\x7fELF" else pe(data) if data[:2] == b"MZ" else macho(data) if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe") else None
    if not info:
        return []
    out = []
    say = lambda rule, why: out.append(note(rule, rel, 0, f"{os.path.basename(rel)}: {why}", why, f"{rule} {why}"))
    if info["linked"]:
        if not info["nx"]:
            say("C-BLD-05", "stack or data can run as code")
        if info["program"] and not info["pie"]:
            say("C-BLD-03", "fixed addresses")
        if info["kind"] == "elf" and info["dynamic"] and not (info["relro"] and info["now"]):
            say("C-BLD-04", "no full RELRO" if info["relro"] else "no RELRO")
        if info["kind"] == "elf" and info["dynamic"] and not info["canary"] and info["size"] > 20000:
            say("C-BLD-01", "no sign of stack protection")
        if info["kind"] == "elf" and info["dynamic"] and not info["fortified"] and info["imports"] & {"memcpy", "strcpy", "sprintf", "printf", "fprintf", "snprintf", "read", "recv", "strcat"}:
            say("C-BLD-02", "no checked library calls")
        for p in info["rpath"]:
            if not p.startswith(("/usr", "/opt", "/lib", "$ORIGIN")) or p.startswith("/usr/local/tmp"):
                say("C-BLD-07", f"search path {p}")
        bad = sorted(info["imports"] & UNSAFE_IMPORTS)
        if bad:
            say("C-BLD-08", f"calls {', '.join(bad)}")
    m = re.findall(rb"GCC: \([^)]*\) (\d+)\.(\d+)", data)
    if m:
        import datetime as dt
        from legacy import ended
        dates = {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
        old = sorted({(int(a), int(b)) for a, b in m if ended("gcc", a.decode(), dates, dt.date.today().isoformat())})
        if old:
            say("C-OLD-05", f"built with GCC {old[0][0]}.{old[0][1]}, which has no upstream support; a distribution may still maintain it")
    return out


def elf(d):
    """Protection settings of an ELF file, read directly so that no other tool is needed."""
    try:
        wide, e = d[4] == 2, "<" if d[5] == 1 else ">"
        kind = struct.unpack_from(e + "H", d, 16)[0]
        phoff = struct.unpack_from(e + ("Q" if wide else "I"), d, 32 if wide else 28)[0]
        phsize, phnum = struct.unpack_from(e + "HH", d, 54 if wide else 42)
        r = {"kind": "elf", "linked": kind in (2, 3), "program": False, "pie": kind == 3, "nx": False, "relro": False, "now": False, "dynamic": False, "rpath": [], "imports": set(), "size": len(d)}
        loads, dyn, stack_seen = [], None, False
        for i in range(phnum):
            o = phoff + i * phsize
            if wide:
                ptype, flags, off, vaddr, _, fsz, _, _ = struct.unpack_from(e + "IIQQQQQQ", d, o)
            else:
                ptype, off, vaddr, _, fsz, _, flags, _ = struct.unpack_from(e + "8I", d, o)
            if ptype == 1:
                loads.append((vaddr, off, fsz))
            elif ptype == 2:
                dyn, r["dynamic"] = (off, fsz), True
            elif ptype == 3:
                r["program"] = True
            elif ptype == 0x6474E551:
                stack_seen, r["nx"] = True, not flags & 1
            elif ptype == 0x6474E552:
                r["relro"] = True
        if kind == 2:
            r["program"] = True
        if not stack_seen and not r["dynamic"]:
            r["linked"] = False         # firmware image without an operating system: these settings do not apply
        place = lambda v: next((v - a + o for a, o, n in loads if a <= v < a + n), None)
        if dyn:
            tags, step = {}, 16 if wide else 8
            for o in range(dyn[0], dyn[0] + dyn[1], step):
                tag, val = struct.unpack_from(e + ("QQ" if wide else "II"), d, o)
                if tag == 0:
                    break
                tags.setdefault(tag, []).append(val)
            strtab = place(tags.get(5, [0])[0]) or 0
            word = lambda n: d[strtab + n:d.index(b"\0", strtab + n)].decode("latin-1")
            r["now"] = 24 in tags or bool(tags.get(30, [0])[0] & 8) or bool(tags.get(0x6FFFFFFB, [0])[0] & 1)
            for t in (15, 29):
                for v in tags.get(t, []):
                    r["rpath"] += [x for x in word(v).split(":")]
            symtab, size = place(tags.get(6, [0])[0]), 24 if wide else 16
            if symtab:
                o = symtab
                while o + size <= len(d) and o < (strtab if strtab > symtab else len(d)):
                    if wide:
                        name, _, _, shndx = struct.unpack_from(e + "IBBH", d, o)
                    else:
                        name, _, _, _, _, shndx = struct.unpack_from(e + "IIIBBH", d, o)
                    if shndx == 0 and name:
                        r["imports"].add(word(name).split("@")[0])
                    o += size
        r["canary"] = "__stack_chk_fail" in r["imports"] or b"__stack_chk_fail" in d
        r["fortified"] = any(x.endswith("_chk") and x != "__stack_chk_fail" for x in r["imports"])
        return r
    except (struct.error, ValueError, IndexError):
        return None


def pe(d):
    try:
        o = struct.unpack_from("<I", d, 0x3C)[0]
        if d[o:o + 4] != b"PE\0\0":
            return None
        traits = struct.unpack_from("<H", d, o + 22)[0]
        flags = struct.unpack_from("<H", d, o + 24 + 70)[0]
        names = {x for x in UNSAFE_IMPORTS if re.search(rb"\0" + x.encode() + rb"\0", d)}
        return {"kind": "pe", "linked": True, "program": not traits & 0x2000, "pie": bool(flags & 0x40), "nx": bool(flags & 0x100), "dynamic": False, "rpath": [], "imports": names, "size": len(d)}
    except struct.error:
        return None


def macho(d):
    """Protection settings of a macOS program or library. In a file for several processors, the first 64-bit one."""
    try:
        at = 0
        if d[:4] == b"\xca\xfe\xba\xbe":
            count = struct.unpack_from(">I", d, 4)[0]
            if count > 12:          # a Java class file starts the same way
                return None
            at = next((o for i in range(count) for o in [struct.unpack_from(">I", d, 8 + i * 20 + 8)[0]] if d[o:o + 4] == b"\xcf\xfa\xed\xfe"), None)
            if at is None:
                return None
        kind, ncmds, _, flags = struct.unpack_from("<IIII", d, at + 12)
        r = {"kind": "macho", "linked": kind in (2, 6, 8), "program": kind == 2, "pie": bool(flags & 0x200000), "nx": not flags & 0x20000, "dynamic": False, "rpath": [], "imports": set(), "size": len(d)}
        o = at + 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", d, o)
            if cmd == 0x8000001C:
                r["rpath"].append(d[o + struct.unpack_from("<I", d, o + 8)[0]:o + size].split(b"\0")[0].decode("latin-1").replace("@loader_path", "$ORIGIN").replace("@executable_path", "$ORIGIN").replace("@rpath", "$ORIGIN"))
            o += size
        r["imports"] = {x for x in UNSAFE_IMPORTS if re.search(rb"\0_" + x.encode() + rb"\0", d)}
        return r
    except (struct.error, IndexError):
        return None


# ---------- the compiler's own analyzers
def used(analyze):
    return [x for x in ("g++", "clang++", "clang-tidy") if shutil.which(x)] if analyze else []


def analyzers(root, units, files):
    """Ask g++, clang++ --analyze and clang-tidy. Files that do not compile here are skipped and reported by the caller's count."""
    out, options = [], {}
    for rel, n, body in files:
        if n == "compile_commands.json":
            try:
                for x in json.loads(body):
                    words = x.get("arguments") or x.get("command", "").split()
                    p = os.path.relpath(os.path.join(x["directory"], x["file"]), root)
                    options[p] = [w if not w.startswith("-I") or os.path.isabs(w[2:]) else "-I" + os.path.join(x["directory"], w[2:]) for w in words if re.match(r"-(I|D|std|isystem|include)", w)]
            except (ValueError, KeyError):
                pass
    include = sorted({os.path.dirname(u.path) for u in units if u.path.endswith((".h", ".hpp", ".hh", ".hxx"))})
    folders = include + sorted({os.path.dirname(x) for x in include if os.path.basename(x) and x})
    default = [f"-I{os.path.join(root, x)}" for x in folders][:200] + [f"-I{root}"]
    env = dict(os.environ, LC_ALL="C")
    with tempfile.TemporaryDirectory() as tmp:
        for u in units:
            if not u.path.endswith((".cpp", ".cc", ".cxx", ".c++", ".C")):
                continue
            path, opts = os.path.join(root, u.path), options.get(u.path, default)
            runs = []
            opts = opts if any(w.startswith("-std") for w in opts) else ["-std=c++20", *opts]
            if shutil.which("g++"):
                runs.append(["g++", "-c", "-O2", "-Wall", "-Wextra", "-Wformat=2", "-Wnull-dereference", "-Wduplicated-cond", "-Wnon-virtual-dtor", "-Woverloaded-virtual", "-Wcatch-value=3", "-Wextra-semi", *opts, path, "-o", os.path.join(tmp, "x.o")])
            if shutil.which("clang++"):
                runs.append(["clang++", "--analyze", "--analyzer-output", "text", "-Wall", "-Wextra", "-Wnon-virtual-dtor", "-Wdangling", "-Wmove", "-Wthread-safety", "-Xclang", "-analyzer-checker=core,unix,cplusplus,optin.cplusplus.UninitializedObject,optin.cplusplus.VirtualCall,security.insecureAPI.gets,security.insecureAPI.mktemp,security.FloatLoopCounter", *opts, path])
            if shutil.which("clang-tidy"):
                runs.append(["clang-tidy", "--quiet", f"--checks={TIDY}", path, "--", *opts])
            seen = set()
            for cmd in runs:
                try:
                    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env, cwd=tmp)
                except (subprocess.TimeoutExpired, OSError):
                    continue
                for m in re.finditer(r"^(.+?):(\d+):\d+: warning: (.*?)((?: ?\[[^\]]+\])*)$", p.stderr + p.stdout, re.M):
                    rel = os.path.relpath(m[1], root).replace(os.sep, "/")
                    if rel.startswith("..") or (rel, m[2]) in seen:
                        continue
                    cwe, flag = re.search(r"CWE-\d+", m[4]), re.search(r"-W([\w=+-]+)\]", m[4]) or re.search(r"\[((?:bugprone|cert|concurrency|cppcoreguidelines|misc|performance|clang-analyzer)-[\w.,-]+)\]", m[4])
                    name = (flag[1] if flag else "").split("=")[0].removeprefix("error")
                    memory = name.startswith("analyzer-") or cmd[0] == "clang++" and not flag or name in ("array-bounds", "stringop-overflow", "stringop-overread", "use-after-free", "return-local-addr", "dangling-pointer", "free-nonheap-object", "maybe-uninitialized", "uninitialized", "null-dereference")
                    if not (memory or name in WARNINGS or cmd[0] == "clang-tidy"):
                        continue
                    seen.add((rel, m[2]))
                    lines = next((x.lines for x in units if x.path == rel), [])
                    f = next((g for x in units if x.path == rel for g in x.functions if g.line <= int(m[2]) <= g.end_line), None)
                    item = note("C-ANA-01" if memory else "C-ANA-02", rel, int(m[2]), lines[int(m[2]) - 1] if 0 < int(m[2]) <= len(lines) else "", f"{cmd[0]}: {m[3][:160]}")
                    guess = next((c for words, c in (("leak", "CWE-401"), ("use of memory after", "CWE-416"), ("after it is freed", "CWE-416"), ("null", "CWE-476"), ("garbage", "CWE-457"), ("undefined", "CWE-457"), ("uninitialized", "CWE-457"), ("division by zero", "CWE-369")) if words in m[3].lower()), None)
                    if cwe or guess:
                        item["cwe"] = cwe[0] if cwe else guess
                    if f:
                        item.update(scope=f.name, scope_lines=[f.line, f.end_line])
                    out.append(item)
    return out
