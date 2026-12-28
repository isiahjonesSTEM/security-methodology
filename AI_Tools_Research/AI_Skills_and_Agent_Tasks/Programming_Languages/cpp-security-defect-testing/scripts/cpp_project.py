"""What only the build files, the headers together, the compiled files and the age of the code can show."""
import os
import re

import deps
from cmodel import text
from legacy import build_files, note
from view import ID, short

STD = re.compile(r"[-/]std[=:]\s*(?:c|gnu)\+\+(\w+)|CMAKE_CXX_STANDARD\s+(\d+)|cxx_std_(\d+)|cpp_std\s*[=:]\s*['\"]?(?:c|gnu|vc)\+\+(\w+)|LanguageStandard>\s*stdcpp(\w+)|CLANG_CXX_LANGUAGE_STANDARD\s*=\s*\"?(?:c|gnu)\+\+(\w+)|CONFIG\s*\+=\s*c\+\+(\w+)|CXX_STANDARD\s+(\d+)|cxxopt=-std=(?:c|gnu)\+\+(\w+)|cpp_std=(?:c|gnu)\+\+(\w+)")
DRAFT = {"0x": 11, "1y": 14, "1z": 17, "2a": 20, "2b": 23, "2c": 26, "latest": 26, "98": 98, "03": 3}
REMOVED = {"random_shuffle": "std::shuffle", "bind1st": "a lambda", "bind2nd": "a lambda", "mem_fun": "std::mem_fn", "mem_fun_ref": "std::mem_fn", "ptr_fun": "a lambda", "unary_function": "nothing; remove the base class", "binary_function": "nothing; remove the base class", "set_unexpected": "noexcept",
           "get_temporary_buffer": "std::vector", "uncaught_exception": "std::uncaught_exceptions", "raw_storage_iterator": "std::uninitialized_copy"}
DEPRECATED = {"result_of": "std::invoke_result", "aligned_storage": "alignas and a byte array", "aligned_union": "alignas and a byte array", "codecvt_utf8": "a conversion library", "codecvt_utf16": "a conversion library", "codecvt_utf8_utf16": "a conversion library", "wstring_convert": "a conversion library", "strstream": "std::spanstream or std::ostringstream",
              "istrstream": "std::ispanstream", "ostrstream": "std::ospanstream", "is_literal_type": "nothing", "is_pod": "is_trivially_copyable and is_standard_layout", "is_trivial": "is_trivially_copyable", "iterator": "the five type names in the class", "pointer_to_unary_function": "a lambda", "not1": "std::not_fn", "not2": "std::not_fn"}
OLD_HEADERS = {"iostream.h", "fstream.h", "iomanip.h", "strstrea.h", "strstream.h", "vector.h", "list.h", "map.h", "set.h", "algo.h", "algobase.h", "function.h", "new.h", "iterator.h", "pair.h", "stack.h", "deque.h", "multimap.h", "hash_map.h", "bstring.h", "rw/cstring.h", "classlib/arrays.h", "constrea.h", "generic.h", "stream.h"}
CLASS_LIBRARIES = ((r"^owl[/\\]|^owl\.h$", "Borland OWL"), (r"^vcl[/\\.]|^vcl\.h$", "Borland or Embarcadero VCL; read the version of C++Builder"), (r"^rw[/\\]", "Rogue Wave Tools.h++ or SourcePro; read the version"), (r"^stlport[/\\]", "STLport, last release 2008"), (r"^ospace[/\\]|^ostore", "ObjectSpace"),
                   (r"^(orbix|visibroker|CORBA\.h|omniORB|tao/|vbroker)", "CORBA; read which ORB and whether it still gets corrections"), (r"^Vk[/\\]Vk|^X11/Xt|^Xm/", "Motif or ViewKit"), (r"^qwidget\.h$|^qstring\.h$|^qapplication\.h$|^qptrlist\.h$|^q3\w+", "Qt 3 or older"), (r"^classlib[/\\]|^bwcc", "Borland class library"), (r"^afxole|^afxdao|^afxdb", None),
                   (r"^zApp|^zinc", "zApp or Zinc"), (r"^atlcom|^atlbase", None))
OLD_COMPILERS = ((re.compile(r"__BORLANDC__|__TURBOC__|__BCPLUSPLUS__|__CODEGEARC__"), "Borland C++ or C++Builder"), (re.compile(r"__WATCOMC?__|__WATCOM_CPLUSPLUS__"), "Watcom C++"), (re.compile(r"__SUNPRO_CC"), "Sun or Oracle Studio C++"), (re.compile(r"__HP_aCC"), "HP aC++"), (re.compile(r"__sgi\b|_MIPSPRO|__mips.*_COMPILER_VERSION"), "SGI MIPSpro"),
                 (re.compile(r"__DECCXX|__DECCPP"), "DEC C++"), (re.compile(r"__MWERKS__"), "CodeWarrior"), (re.compile(r"__SC__|__ZTC__"), "Symantec or Zortech C++"), (re.compile(r"_MSC_VER\s*(<|<=|==)\s*(1[0-8]\d\d)\b"), "Visual C++ before 2015"), (re.compile(r"__GNUC__\s*(<|<=|==)\s*[2-4]\b"), "GCC before 5"))
CHECKS = {"_GLIBCXX_ASSERTIONS": "libstdc++", "_LIBCPP_HARDENING_MODE": "libc++", "_ITERATOR_DEBUG_LEVEL": "Microsoft", "_MSVC_STL_HARDENING": "Microsoft"}
LAYOUT = re.compile(r"(-fpack-struct(?:=\d+)?|/Zp\d+|-fshort-enums|-fshort-wchar|-malign-double|-mms-bitfields|--enum_is_int|/vd\d|/vm\w)")
ABI = re.compile(r"_GLIBCXX_USE_CXX11_ABI=(\d)|_ITERATOR_DEBUG_LEVEL=(\d)|_GLIBCXX_DEBUG\b|[/\"'>](MT|MD|MTd|MDd)\b|RuntimeLibrary>\s*(\w+)|-stdlib=(lib\w+\+\+)|/D_HAS_EXCEPTIONS=(\d)")


def standard(project, files):
    """The newest number set in a build file: 98, 3, 11, 14, 17, 20, 23, 26. None when it is not set."""
    found = []
    for rel, n, body in files:
        for m in STD.finditer(body):
            w = next((g for g in m.groups() if g), "").lower()
            v = DRAFT.get(w, int(w) if w.isdigit() else None)
            if v is not None:
                found.append((v, rel, body.count("\n", 0, m.start()) + 1, m[0]))
    return found


def before(project, root):
    """Called before the checks, because some depend on the standard that is built with."""
    files = list(build_files(root)) if os.path.isdir(root) else []
    project.files, project.kept = files, set()
    project.standards = standard(project, files)
    values = [v for v, *_ in project.standards]
    project.standard = min(values, key=lambda v: {98: -2, 3: -1}.get(v, v)) if values else None
    everything = "\n".join(b for _, _, b in files)
    project.options = everything
    project.sros = bool(re.search(r"ROS_SECURITY|sros2", everything))


# ---------------------------------------------------------------- one file
def source(r, u, project, views):
    hit = r.hit
    for line, name, rest in u.directives:
        m = re.match(r'\s*[<"]([^>"]+)[>"]', rest) if name == "include" else None
        if m:
            low = m[1].lower()
            if low in OLD_HEADERS:
                hit("CPP-OLD-03", line, None, f"<{m[1]}> is from before the 1998 standard")
            for pattern, what in CLASS_LIBRARIES:
                if what and re.search(pattern, m[1], re.I):
                    hit("CPP-OLD-07", line, None, what)
            if m[1].startswith("experimental/") or m[1] in ("contracts", "meta") or m[1].startswith("ext/") and "hash" in m[1]:
                hit("CPP-OLD-12", line, None, f"<{m[1]}>")
            if low in ("codecvt", "strstream"):
                hit("CPP-OLD-04", line, None, f"<{m[1]}>")
        if name in ("if", "elif", "ifdef"):
            for pattern, what in OLD_COMPILERS:
                if pattern.search(rest) and what not in project.kept and not re.search(r"pragma once", u.lines[line - 1]):
                    project.kept.add(what)
                    hit("CPP-OLD-06", line, None, f"code for {what} is kept here; ask whether it is still built with it")
                    break
        if name == "pragma" and re.match(r"clang\s+contract|contract", rest):
            hit("CPP-OLD-13", line, None, rest[:60])
        if name in ("ifdef", "if", "ifndef") and re.search(r"\bNDEBUG\b|\b_DEBUG\b", rest):
            k = line
            body = []
            while k < len(u.lines) and not re.match(r"\s*#\s*(endif|else|elif)", u.lines[k]):
                body.append(u.lines[k])
                k += 1
            c = next((c for c in u.classes if c.line < line < c.end_line), None)
            if c is not None and any(re.search(r"^\s*[\w:<>]+\s+\w+(\s*=[^;]+)?;", z) for z in body) and not any("(" in z for z in body[:1]):
                hit("CPP-ABI-02", line, None, f"{c.short} has another size in a debug build")
    t = u.tokens
    code = "\n".join(re.sub(r"//.*", "", z) for z in u.lines)
    seen = set()
    for i, q in enumerate(t):
        if q.kind != "id":
            continue
        w = q.text
        base = re.sub(r"<.*", "", w)
        if re.match(r"^(std::)?auto_ptr<", w) and "auto_ptr" not in seen:
            seen.add("auto_ptr")
            hit("CPP-OLD-01", q.line)
        s = base.replace("std::", "")
        if s in REMOVED and (base.startswith("std::") or "using namespace std" in code) and s not in seen:
            seen.add(s)
            hit("CPP-OLD-02", q.line, None, f"{s}: use {REMOVED[s]}")
        if s in DEPRECATED and base.startswith("std::") and s not in seen:
            seen.add(s)
            hit("CPP-OLD-04", q.line, None, f"{s}: use {DEPRECATED[s]}")
        if base.startswith("std::experimental::") and "exp" not in seen:
            seen.add("exp")
            hit("CPP-OLD-12", q.line, None, base)
        if base in ("std::atomic_init", "ATOMIC_VAR_INIT", "std::atomic_shared_ptr") and s not in seen:
            seen.add(s)
            hit("CPP-OLD-04", q.line, None, f"{s}")
        if w == "register" and "register" not in seen and i + 1 < len(t) and t[i + 1].kind == "id" and "asm" not in u.lines[q.line - 1]:
            seen.add("register")
            hit("CPP-OLD-02", q.line, None, "register: remove the word")
        if w in ("contract_assert", "^^"):
            hit("CPP-OLD-12", q.line, None, "contracts are part of a draft that is not published")
            if i + 1 < len(t) and t[i + 1].text == "(":
                part = []
                k = i + 2
                while k < len(t) and t[k].text != ";":
                    part.append(t[k])
                    k += 1
                if any(z.text in ("++", "--", "=", "+=", "-=") for z in part):
                    hit("CPP-OLD-13", q.line, None, "the condition changes something, and it may not run or run twice")
    for x in views:
        f = x.f
        if re.search(r"(^| )(pre|post) ?\(", f.tail):
            hit("CPP-OLD-12", f.line, f, "contracts are part of a draft that is not published")
            if re.search(r"\+\+|--|[^=!<>]=[^=]", re.sub(r"^.*?(pre|post) ?\(", "", f.tail)):
                hit("CPP-OLD-13", f.line, f, "the condition changes something, and it may not run or run twice")
        if f.ret == "" and not f.cls and f.name not in ("main", "WinMain") and not f.name.isupper() and "operator" not in f.name and not f.mark and re.match(rf"\s*{re.escape(f.name)}\s*\(", u.lines[f.line - 1]):
            hit("CPP-OLD-03", f.line, f, "no return type")
        renewed(r, u, x, project)
    for v in u.globals.values():
        fixed_time(r, v, None)
        young(r, u, v, project)
    for f in u.functions:
        for v in f.every:
            if v.pos >= 0:
                fixed_time(r, v, f)
    casts = sum(len(re.findall(r"[=(,]\s*\((?:unsigned |const )?(?:char|int|long|short|float|double|\w+_t|[A-Z]\w+)\s*\*?\s*\)\s*[A-Za-z_&(]", z)) for z in code.split("\n"))
    raw = len(re.findall(r"\bnew\s+\w", code)) and len(re.findall(r"\bdelete\b", code))
    nulls = len(re.findall(r"\bNULL\b", code))
    if casts + raw + nulls >= 8 and len(u.lines) > 40:
        first = next((n for n, z in enumerate(u.lines, 1) if re.search(r"\bNULL\b|\bnew\s+\w|\bdelete\b", z)), 1)
        hit("CPP-OLD-11", first, None, f"{casts} old casts, {nulls} NULL and {raw} raw deletes in this file")
    made = re.search(r"(?i)(code generated (by|for)[^\n]{0,60}|\bgenerated by[^\n]{0,60}|do not (edit|modify)[^\n]{0,40})", "\n".join(u.lines[:30]))
    if made:
        mark = next((n for n, z in enumerate(u.lines, 1) if re.search(r"(?i)//.*\b(hand[- ]?(edit|fix|changed)|manual(ly)? (fix|chang|edit)|patched|hotfix|changed by|modified by)\b", z)), None)
        if mark:
            hit("CPP-CTL-06", mark, None, made[0].strip()[:80])
    if re.search(r"\bTcCOM|\bADS\b|AdsSync|(?i:plcnext)|\bArp::|\b[sS]7|(?i:snap7)|\b(?i:plc)|_plc|libplctag|ctrlx", code[:6000] + u.path):
        for c in u.classes:
            if c.kind == "struct" and c.members and re.search(r"(?i:plc)|\bAds|ADS|UDT|DUT|\bS7|\bDB\d|\bST_|HMI|Hmi|Exchange|Gds|GDS", c.short) and "virtual" not in str(c.members) and not re.search(rf"static_assert\s*\(\s*(sizeof|offsetof)\s*\(\s*{re.escape(c.short)}", "\n".join(w.source for w in project.units)):
                what = next((v for v in c.members if re.search(r"\b(bool|long|int|enum|wchar_t|std::string|double|size_t)$", v.base) and not v.ptr), None)
                if what is not None and len({v.base for v in c.members}) > 1:
                    hit("CPP-CTL-03", c.line, None, f"nothing states the size of {c.short}; {what.base} {what.name} moves or grows between compilers", [c.short])
    if re.search(r"MiniDumpWriteDump|google_breakpad|crashpad|setrlimit\s*\(\s*RLIMIT_CORE\s*,|PR_SET_DUMPABLE\s*,\s*1", code):
        m = re.search(r"MiniDumpWriteDump|google_breakpad|crashpad|RLIMIT_CORE|PR_SET_DUMPABLE\s*,\s*1", code)
        area = code[max(0, m.start() - 600):m.start() + 600]
        if re.search(r"MiniDumpWithFullMemory|RLIM_INFINITY|/tmp|C:\\\\|http|upload|PR_SET_DUMPABLE\s*,\s*1|(?i:temp)", area) and not re.search(r"SetNamedSecurityInfo|permissions\(|chmod|0600|MADV_DONTDUMP|consent", code):
            hit("CPP-DIS-05", code.count("\n", 0, m.start()) + 1, None, m[0])


def fixed_time(r, v, f):
    s = text(v.init) if v.init else ""
    if re.search(r"^(const )?(int|unsigned|(std::)?u?int32_t|DWORD|long|qint32|quint32)( int)?$", v.type) and not v.ptr and re.search(r"to_time_t\(|\.GetTime\(\)|SinceEpoch\(\)|toTime_t\(\)|\btime\((nullptr|NULL|0)\)$|system_clock::now\(\)\.time_since_epoch\(\).*count\(\)", s):
        r.hit("CPP-OLD-10", v.line, f, f"{v.name} has 32 bits" if not v.type.endswith("long") else f"{v.name} has 32 bits on Windows and 32-bit systems", [v.name])
    if re.search(r"duration<(int|int32_t|std::int32_t|uint32_t)\b", v.type):
        r.hit("CPP-OLD-10", v.line, f, f"{v.name} counts in 32 bits", [v.name])


def young(r, u, v, project):
    """Objects made before main() on a small device."""
    from cpp_platforms import device
    if not device(u, project) or v.ptr or re.search(r"constexpr|constinit|extern|const char", v.type):
        return
    c = project.classes.get(short(v.base))
    if c is None or not c.has("ctor"):
        return
    for f in project.bodies(c):
        if f.ctor:
            bad = next((d for d in f.calls if re.search(r"(?i)HAL_|xTaskCreate|xSemaphoreCreate|xQueueCreate|osMutexNew|malloc|clock|gpio|spi|i2c|uart|begin$|k_|tx_|millis|delay|vTask|Serial", d.name)), None)
            reg = next((q for q in f.t if q.kind == "id" and re.match(r"^(GPIO[A-K]|RCC|SPI\d|I2C\d|USART\d|TIM\d+|ADC\d|PORT[A-Z]|DDR[A-Z])$", q.text)), None)
            if bad is not None or reg is not None:
                r.hit("CPP-EMB-02", v.line, None, f"the constructor of {c.short} uses {bad.name.replace('->', '') if bad is not None else reg.text} before main() has started", [v.name])
                return


def renewed(r, u, x, project):
    """The same text means something else in a newer standard."""
    f = x.f
    for v in f.every:
        if v.pos >= 0 and v.init and re.match(r'^u8"', text(v.init)) and re.search(r"\b(char|string|auto)\b", v.type):
            r.hit("CPP-OLD-05", v.line, f, "u8 text is char8_t from C++20 on", [v.name])
    if f.short == "operator==" and f.cls and "const" not in f.tail.split() and "friend" not in " ".join(f.words):
        r.hit("CPP-OLD-05", f.line, f, "from C++20 on, a == b also tries b == a, and this one is not const")
    for i, m in x.find(rf"({ID}) \[ ({ID}) (\+\+)? ?\] = \2(\+\+)? |({ID}) \[ ({ID}) \] = \6 \+\+ "):
        if not (m[3] or m[4] or m[6]):
            continue
        r.hit("CPP-OLD-05", x.line(i), f, "the order was open before C++17")
    for i, m in x.find(r"\+\+ (\w+) == true|(\w+) \+\+ ;"):
        n = m[2]
        v = f.vars.get(n) if n else None
        if v is not None and v.type == "bool":
            r.hit("CPP-OLD-02", x.line(i), f, "++ on bool was removed in C++17", [n])


# ---------------------------------------------------------------- the whole project
def project(base, units, project, facts):
    out = []
    files = getattr(project, "files", None)
    if files is None:
        files = list(build_files(base))
    makers = [(rel, n, body) for rel, n, body in files if not n.startswith("dockerfile") and not n.endswith((".yml", ".yaml"))]
    plain_ = {rel: "\n".join(re.sub(r"(^|\s)#(?!include).*", "", z) for z in body.split("\n")) if n in ("makefile", "gnumakefile", "cmakelists.txt", "makefile.am") or n.endswith((".mk", ".cmake", ".pro")) else body for rel, n, body in makers}
    say = lambda rule, rel, body, m, why: out.append(note(rule, rel, body.count("\n", 0, m.start()) + 1, body.split("\n")[body.count("\n", 0, m.start())], why))
    every = "\n".join(plain_.values())
    has_code = any(u.functions for u in units)
    device = bool(getattr(project, "device", False))
    main = min((z for z in makers if re.search(r"CXXFLAGS|CXX_FLAGS|compile_options|add_executable|add_library|cpp_args|executable\(|ClCompile|\.cpp\b|\.o\b|build_flags|SOURCES", plain_[z[0]])), key=lambda z: (z[0].count("/"), z[0]), default=None)
    if main and has_code:
        rel, n, body = main
        anchor = re.search(r"^(?!\s*#).*(CXXFLAGS|CXX_FLAGS|compile_options|add_executable|add_library|cpp_args|ClCompile|SOURCES).*$", body, re.M)
        line, code = (body.count("\n", 0, anchor.start()) + 1, anchor[0]) if anchor else (1, n)
        lack = lambda rule, why: out.append(note(rule, rel, line, code, why, f"{rule} missing in {rel}"))
        msvc = n.endswith((".vcxproj", ".vcproj", ".dsp")) or "/EHsc" in every
        if not re.search("|".join(CHECKS) + r"|_GLIBCXX_DEBUG|_FORTIFY_SOURCE=3.*_GLIBCXX|-fhardened", every) and not device:
            lack("CPP-BLD-02", "the standard library checks no index and no empty container")
        if not re.search(r"-fcf-protection|-fsanitize=cfi|/guard:cf|ControlFlowGuard|-mbranch-protection|-fhardened|cet", every, re.I) and not device:
            lack("CPP-BLD-03", "no -fcf-protection, -mbranch-protection, -fsanitize=cfi or /guard:cf in any build file; the default of the compiler decides")
        if not project.standards:
            lack("CPP-BLD-12", "no build file sets the C++ standard")
        elif msvc is False and n == "cmakelists.txt" and "CXX_STANDARD" in every and not re.search(r"CXX_EXTENSIONS\s+(OFF|FALSE|NO|0)", every, re.I):
            m = re.search(r"^.*CXX_STANDARD\s+\d+.*$", body, re.M)
            if m:
                say("CPP-BLD-12", rel, body, m, "CMake builds with gnu++ unless CXX_EXTENSIONS is OFF")
        fixed = [z for z in ("conan.lock", "vcpkg-configuration.json", "CMakePresets.json", "flake.lock", "toolchain.cmake", "Dockerfile", "MODULE.bazel.lock", ".devcontainer/devcontainer.json") if os.path.exists(os.path.join(base, z))]
        bom = [z for z in ("sbom.json", "sbom.spdx", "sbom.spdx.json", "bom.json", "sbom.cdx.json", "bom.xml") if os.path.exists(os.path.join(base, z))]
        if not fixed and not bom:
            lack("CPP-BLD-10", "no file fixes the compiler, and there is no list of parts (SBOM)")
        if re.search(r"WX|-Werror", every) is None and re.search(r"-Wno-(non-virtual-dtor|delete-non-virtual-dtor|overloaded-virtual|return-type|reorder|dangling|deprecated-declarations|conversion)\b", every):
            m0 = next(((rel2, b, m) for rel2, b in plain_.items() for m in [re.search(r"-Wno-(non-virtual-dtor|delete-non-virtual-dtor|overloaded-virtual|return-type|reorder|dangling|deprecated-declarations|conversion)\b", b)] if m), None)
            if m0:
                say("CPP-BLD-04", m0[0], m0[1], m0[2], f"{m0[2][0]} hides defects of classes")
    released = lambda b, m: re.search(r"(?i)release|minsize|relwithdeb|prod", b[max(0, b.rfind("\n", 0, m.start())):b.find("\n", m.end())]) is not None
    tagcast = [(u, f, n) for u in units for f in u.functions for n in [next((q.line for q in f.t if q.text.startswith("static_cast<") and "*" in q.text and short(re.sub(r"[*& ]|const", "", q.text[12:-1])) in project.classes and project.ancestors(project.classes[short(re.sub(r"[*& ]|const", "", q.text[12:-1]))])), None)] if n]
    for rel, body in plain_.items():
        m = re.search(r"-fno-rtti|/GR-|RuntimeTypeInfo>\s*false|--no_rtti", body)
        if m and tagcast:
            say("CPP-POL-14", rel, body, m, f"{len(tagcast)} casts down the class tree, such as {tagcast[0][0].path}, line {tagcast[0][2]}")
        m = re.search(r"(?m)^(?!\s*option).*?-fno-exceptions|--no_exceptions|_HAS_EXCEPTIONS=0|ExceptionHandling>\s*(false|No)", body)
        if m:
            ends = [(u, c) for u in units for f in u.functions for c in f.calls if re.search(r"^->(at|value|resize|push_back|insert|emplace_back|reserve)$|^std::(stoi|stod|stol|make_unique<.*|make_shared<.*|get<.*)$", c.name)] or [(u, v) for u in units for f in u.functions for v in f.every if v.pos >= 0 and re.search(r"\bstd::(vector<|string$|map<|function<)", v.type)]
            if ends:
                say("CPP-EXC-11", rel, body, m, f"{len(ends)} calls that would throw, such as {getattr(ends[0][1], 'name', '').replace('->', '')} in {ends[0][0].path}, line {ends[0][1].line}")
        m = re.search(r"-fno-threadsafe-statics|/Zc:threadSafeInit-", body)
        if m:
            many = [(u, v) for u in units for f in u.functions for v in f.every if v.pos >= 0 and "static" in v.type.split() and "constexpr" not in v.type and v.init]
            say("CPP-EMB-03", rel, body, m, f"{len(many)} local statics" + (f", such as {many[0][1].name} in {many[0][0].path}, line {many[0][1].line}" if many else ""))
        m = re.search(r"-fno-strict-aliasing|(?<![\w-])/permissive(?!-)\b|ConformanceMode>\s*false|/fp:fast|-funsafe-math-optimizations|-fno-delete-null-pointer-checks", body)
        if m:
            say("CPP-BLD-05", rel, body, m, m[0])
        for m in re.finditer(r"_GLIBCXX_DEBUG\b(?!_)|_ITERATOR_DEBUG_LEVEL=2|-fsanitize=(address|undefined|thread|memory)[\w,]*|/fsanitize=address", body):
            if released(body, m):
                say("CPP-BLD-06", rel, body, m, m[0])
        for m in re.finditer(r"(?:FetchContent_Declare|ExternalProject_Add|CPMAddPackage)\s*\(([^)]*)\)", body, re.S):
            url, tag, hash_ = re.search(r"\bURL\s+(\S+)", m[1]), re.search(r"GIT_TAG\s+\"?([\w./${}-]+)", m[1]), re.search(r"URL_HASH|URL_MD5", m[1])
            if url and not hash_ or not url and (tag is None or not re.fullmatch(r"[0-9a-f]{40}", tag[1])) and re.search(r"GIT_REPOSITORY|GITHUB_REPOSITORY|gh:|git", m[1]):
                name = m[1].split()[0] if m[1].split() else ""
                say("CPP-BLD-07", rel, body, m, f"{name}: " + ("no hash" if url else f"{tag[1]} is a name that can move; a commit cannot" if tag else "no version at all"))
        for m in re.finditer(r"file\s*\(\s*DOWNLOAD\s+[^)]*\)", body, re.S):
            if "EXPECTED_HASH" not in m[0]:
                say("CPP-BLD-07", rel, body, m, "a download without EXPECTED_HASH")
        for m in re.finditer(r"^.*\b(curl|wget|Invoke-WebRequest)\b[^\n]*(\|\s*(ba)?sh|&&\s*(ba)?sh|iex).*$|(?:COMMAND|execute_process\s*\([^)]*COMMAND)\s+[^\n)]*(/tmp/|\$ENV\{TEMP\}|%TEMP%|C:[/\\]Temp)[^\n]*|^.*-fplugin=(?!/usr)\S+.*$", body, re.M):
            say("CPP-BLD-09", rel, body, m, "it runs what it finds there")
        m = re.search(r"--eec\+\+|--ec\+\+|--embedded_cplusplus|ExtendedEmbeddedCpp|<name>IccCppDialect</name>\s*<state>[01]|-nostdlib\+\+|-ftms470|--no_stl|-library=stlport4", body)
        if m:
            say("CPP-TCH-02", rel, body, m, m[0][:60])
        m = re.search(r"-fcontracts?\b|-fcontract-(evaluation-)?semantic=\w+|-freflection|-std=(c|gnu)\+\+(2c|26)", body)
        if m:
            say("CPP-OLD-12", rel, body, m, m[0])
    settings = {}
    for rel, body in plain_.items():
        for m in re.finditer(r"-fcontract-(?:evaluation-)?semantic=(\w+)|-fcontract-build-level=(\w+)", body):
            settings.setdefault(m[1] or m[2], (rel, body, m))
    if len(settings) > 1:
        say("CPP-OLD-13", *list(settings.values())[1], f"{' and '.join(sorted(settings))} in the same project")
    layouts = {}
    for rel, body in plain_.items():
        for m in LAYOUT.finditer(body):
            layouts.setdefault(m[1], []).append((rel, body, m))
    for option, rows in layouts.items():
        if len(plain_) > 1 and len({z[0] for z in rows}) < len([1 for b in plain_.values() if re.search(r"add_library|add_executable|\.cpp\b|CXXFLAGS|ClCompile", b)]) or option.startswith("-fpack-struct"):
            say("CPP-ABI-02", *rows[0], f"{option} is not set in every part that shares types" if not option.startswith("-fpack") else f"{option} changes types that the system libraries also use")
    kinds = {}
    for rel, body in plain_.items():
        for m in ABI.finditer(body):
            key = "runtime" if m[3] or m[4] else "library" if m[5] else "string layout" if m[1] else "iterator checks" if m[2] or "GLIBCXX_DEBUG" in m[0] else "exceptions"
            value = (m[1] or m[2] or m[3] or m[4] or m[5] or m[0])
            if key == "runtime" and re.search(r"(?i)debug|d$", value):
                continue
            kinds.setdefault(key, {}).setdefault(value, (rel, body, m))
    for key, rows in kinds.items():
        if len(rows) > 1:
            last = list(rows.values())[-1]
            say("CPP-ABI-01", *last, f"{key}: {' and '.join(sorted(rows))} in the same project")
    if len({v for v, *_ in project.standards}) > 1:
        rows = {v: (rel, line, word) for v, rel, line, word in project.standards}
        (v1, a), (v2, b) = list(rows.items())[:2]
        out.append(note("CPP-ABI-01", b[0], b[1], b[2], f"{a[2].strip()} in {a[0]}, line {a[1]}, and {b[2].strip()} here"))
    modules = [u for u in units if u.path.endswith((".cppm", ".ixx", ".mpp")) or u.has(r"^\s*export\s+module\s+\w", re.M)]
    if modules and len({v for v, *_ in project.standards}) > 1 or modules and re.search(r"\.(gcm|pcm|ifc)\b", every):
        u = modules[0]
        out.append(note("CPP-BLD-11", u.path, 1, u.lines[0], "its compiled form is only good for the same compiler and options"))
    out += files_there(base)
    out += circles(units)
    out += public(units, base)
    if any(re.search(r"PLCnext|Arp|TwinCAT|\.tmc|tcpou|ctrlx", b) for b in plain_.values()):
        for rel, body in plain_.items():
            m = re.search(r"(?i)find_package\s*\(\s*(ArpDevice|ArpProgramming|ctrlx\w*)\s*(?!\s*[\d.$])[^)]*\)|TwinCATVersion|TcSign\w*>\s*(false|0)?\s*<|ARP_DEVICE_VERSION\s*\"?ANY", body)
            if m:
                out.append(note("CPP-CTL-04", rel, body.count("\n", 0, m.start()) + 1, m[0], "the version of the runtime or the signature is left open"))
    return out


def files_there(base):
    out = []
    for path in deps.walk(base):
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        n = os.path.basename(rel).lower()
        if n.endswith((".pdb", ".dsym", ".debug", ".map", ".ilk")) and not re.search(r"(^|/)(tests?|symbols)/", rel):
            out.append(note("CPP-DIS-01", rel, 0, n, "debug file next to the program", rel))
        if re.match(r"(msvcp|msvcr|vcruntime|concrt)\d+d?\.dll$|libstdc\+\+\.so|libstdc\+\+-6\.dll|libc\+\+(abi)?\.so|libgcc_s\S*|mfc\d+u?\.dll|borlndmm\.dll|cc32\d+(mt)?\.dll|qtcore4?5?\.dll", n):
            m = re.match(r"(?:msvcp|msvcr|vcruntime|mfc)(\d+)", n)
            old = m and int(m[1]) < 140
            out.append(note("CPP-ABI-04", rel, 0, n, "its support has ended" if old else "the project must update it by itself", rel))
        if n.endswith((".so", ".dll", ".exe", ".a", ".elf", ".bin", ".out", ".dylib")) or re.search(r"\.so(\.\d+)+$", n) or "." not in n:
            try:
                with open(path, "rb") as fh:
                    head = fh.read(4)
                    if head not in (b"\x7fELF", b"MZ\x90\0", b"\xcf\xfa\xed\xfe"):
                        continue
                    data = head + fh.read(60_000_000)
            except OSError:
                continue
            if head == b"\x7fELF" and b".symtab" in data and b".debug_info" in data:
                out.append(note("CPP-DIS-01", rel, 0, n, "symbols and debug information inside", rel))
            elif re.search(rb"(/home/|/Users/|C:\\Users\\)[\w.-]+[/\\][^\0]{3,80}\.(cpp|cc|cxx|hpp|h)\0", data):
                out.append(note("CPP-DIS-01", rel, 0, n, "paths of the computer that built it", rel))
            if re.search(rb"__asan_init|__ubsan_handle|__tsan_init", data):
                out.append(note("CPP-BLD-06", rel, 0, n, "built with a test sanitizer", rel))
            if head == b"\x7fELF" and b"_ZNSs" in data and b"__cxx11" in data and b"libstdc++" in data and data.count(b"_ZNSs4") > 2 and data.count(b"NSt7__cxx1112basic_string") > 2:
                out.append(note("CPP-ABI-01", rel, 0, n, "it uses the old and the new std::string at the same time", rel))
    return out


def circles(units):
    """Headers that include each other."""
    where, links = {}, {}
    for u in units:
        where.setdefault(os.path.basename(u.path), []).append(u.path)
    for u in units:
        for line, name, rest in u.directives:
            m = re.match(r'\s*"([^"]+)"', rest) if name == "include" else None
            if not m:
                continue
            tail = m[1].replace("\\", "/").lstrip("./")
            near = os.path.normpath(os.path.join(os.path.dirname(u.path), m[1])).replace(os.sep, "/")
            found = [p for p in where.get(os.path.basename(tail), []) if p == near] or [p for p in where.get(os.path.basename(tail), []) if p.endswith(tail)]
            if len(found) == 1 and found[0] != u.path:
                links.setdefault(u.path, []).append((found[0], line))
    out, done, lines = [], set(), {u.path: u.lines for u in units}

    def walk(path, trail):
        for to, line in links.get(path, []):
            if to in trail:
                ring = trail[trail.index(to):]
                key = frozenset(ring)
                if key not in done:
                    done.add(key)
                    out.append(note("CPP-QLT-07", path, line, lines[path][line - 1], " > ".join(ring + [to])[:200]))
            elif to not in seen:
                seen.add(to)
                walk(to, trail + [to])
    for start in sorted(links):
        seen = set()
        if len(done) < 20:
            walk(start, [start])
    return out


def public(units, base):
    """Classes that other programs load, with their members open to change."""
    out = []
    for u in units:
        if not u.path.lower().endswith((".h", ".hpp", ".hh", ".hxx")):
            continue
        for c in u.classes:
            head = u.lines[c.line - 1]
            if re.search(r"\b(\w+_(API|EXPORT|DLL)|__declspec\s*\(\s*dllexport|Q_DECL_EXPORT|__attribute__\s*\(\(visibility\(\"default\"\)\)\))", head) and c.members and not any(re.search(r"(?i)impl|d_ptr|pimpl|^d$|private", v.name + v.type) for v in c.members) and any(m.virtual for m in c.methods):
                out.append(note("CPP-ABI-03", u.path, c.line, head, f"{len(c.members)} members and virtual functions of {c.short} are fixed for every program that was built with it"))
    return out
