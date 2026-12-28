"""Legacy backlog: old C dialects, obsolete functions, old compilers, platforms and third-party code.
scan.py calls this, so legacy findings get the same IDs, order and pull requests as any other."""
import datetime as dt
import os
import re

import deps
from cmodel import text

OBSOLETE = {"bcopy": "memmove", "bzero": "memset", "bcmp": "memcmp", "index": "strchr", "rindex": "strrchr", "ftime": "clock_gettime", "usleep": "nanosleep", "ualarm": "timer_settime", "getwd": "getcwd", "utime": "utimensat", "gets_s": "fgets", "cfree": "free",
            "valloc": "posix_memalign", "getpass": "a terminal read with echo off", "sigset": "sigaction", "sigvec": "sigaction", "sigblock": "sigprocmask", "siginterrupt": "sigaction with SA_RESTART", "makecontext": "threads", "gcvt": "snprintf", "ecvt": "snprintf", "fcvt": "snprintf",
            "asctime": "strftime", "ctime": "strftime", "asctime_r": "strftime", "ctime_r": "strftime", "gettimeofday": "clock_gettime", "vfork": "posix_spawn", "wait3": "waitpid", "ttyslot": "nothing; remove it", "strlwr": "tolower in a loop"}
OLD_STD = re.compile(r"[-/]std[=:]\s*(c89|c90|gnu89|gnu90|iso9899:1990|iso9899:199409|c99|gnu99|c9x|gnu9x|iso9899:1999)\b|(?<![\w-])-ansi\b|(?<![\w-])-traditional\b|C_STANDARD\s+(90|99)\b|--c(89|90|99)\b")
IMAGE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(?:[\w.-]+(?::\d+)?/)*([\w-]+):([\w.-]+)", re.M | re.I)
CODENAMES = {"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04", "wheezy": "7", "jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13"}
OLD_WINDOWS = {"0x0400": "Windows NT 4", "0x0500": "Windows 2000", "0x0501": "Windows XP", "0x0502": "Windows Server 2003", "0x0600": "Windows Vista", "0x0601": "Windows 7", "0x0602": "Windows 8", "0x0603": "Windows 8.1"}
TOOLSETS = {"v80": "8.0", "v90": "9.0", "v100": "10.0", "v110": "11.0", "v120": "12.0", "v140": "14.0"}
PLATFORM_MARKS = ((re.compile(r"\b(_WIN32_WCE|UNDER_CE|WINCE)\b"), "Windows CE; Microsoft support has ended"), (re.compile(r"\b(__TURBOC__|__BORLANDC__|__DJGPP__|_MSDOS|__MSDOS__)\b"), "MS-DOS or a compiler from that time"),
                  (re.compile(r"\b(VXWORKS_5|_WRS_VXWORKS_5_X|VxWorks 5)\b"), "VxWorks 5; confirm its support with the vendor"), (re.compile(r"\b(__QNX4__|__QNXNTO__\s*<\s*650)\b"), "old QNX; confirm its support with the vendor"))


def source(r, u, project):
    for f in u.functions:
        if f.kr:
            r.hit("C-OLD-01", f.line, f, "", [f.name])
        for c in f.calls:
            if c.name in OBSOLETE and c.name not in project.functions:
                r.hit("C-OLD-02", c.line, f, f"{c.name}: use {OBSOLETE[c.name]}")
            if c.name == "time" and not (c.args and len(text(c.args[0])) > 12):
                got = f.assigned(c)
                v = f.vars.get(got) or u.globals.get(got)
                a, _ = f.statement(c.pos)
                before = text(f.t[a:c.pos])
                if v and not v.ptr and (v.bits == 32 or re.fullmatch(r"(unsigned )?long( int)?", v.type)) or re.search(r"\((unsigned|int|uint32_t|unsigned int|u32|UINT32|int32_t|DWORD)\)$", before):
                    r.hit("C-OLD-09", c.line, f, "", [got] if got else [])
    t = u.tokens
    for i in range(2, len(t) - 1):
        if t[i].text == "(" and t[i + 1].text == ")" and t[i - 1].kind == "id" and i + 2 < len(t) and t[i + 2].text == ";" and (t[i - 2].kind == "id" and t[i - 2].text not in ("return", "else", "do", "goto", "case") or t[i - 2].text == "*" and t[i - 3].kind == "id") \
                and not any(f.line <= t[i].line <= f.end_line for f in u.functions) and not t[i - 1].text.isupper():
            r.hit("C-OLD-03", t[i].line, None, t[i - 1].text)
    if re.search(r"\?\?[=/'()!<>-]", re.sub(r'"(?:\\.|[^"\\\n])*"|/\*.*?\*/', "", u.source, flags=re.S)):
        line = u.source[:re.search(r"\?\?[=/'()!<>-]", u.source).start()].count("\n") + 1
        r.hit("C-OLD-03", line, None, "trigraph, removed in C23")
    told = set()
    for line, name, rest in u.directives:
        for mark, what in PLATFORM_MARKS:
            if name in ("if", "ifdef", "elif", "define") and mark.search(rest):
                if what not in told:
                    r.hit("C-OLD-08", line, None, what)
                told.add(what)
                break
        m = re.match(r"(?:_WIN32_WINNT|WINVER|NTDDI_VERSION)\s+\(?(0x0[4-6]0[0-3])", rest) if name == "define" else None
        if m and m[1] in OLD_WINDOWS:
            r.hit("C-OLD-08", line, None, OLD_WINDOWS[m[1]])


def note(rule, rel, line, code, why, key=None):
    from rules import RULES, name
    known = RULES.get(name(rule) or rule, ("", ""))         # some checks of the C skill have another number here; scan.py renames them
    return {"rule": rule, "cwe": known[0], "title": known[1], "file": rel, "line": line, "end_line": line, "column": 0, "scope": "<file>", "scope_lines": None, "code": code.strip()[:300], "key": key or code.strip(),
            "note": why, "only_when": [], "names": []}


def ended(product, version, dates, today):
    line, end = deps.cycle(product, version, dates)
    if end and (end < today or not end[:1].isdigit()):
        return f"{product} {line}: support ended {end}" if end[:1].isdigit() else f"{product} {line}: support has ended"
    return None


def build_files(root):
    for path in deps.walk(root):
        n = os.path.basename(path).lower()
        if n in ("makefile", "gnumakefile", "cmakelists.txt", "configure.ac", "configure.in", "meson.build", "sconstruct", "sconscript", "platformio.ini", "compile_commands.json", "dockerfile", ".travis.yml", ".gitlab-ci.yml", "jenkinsfile", "wscript", "build.gradle", "makefile.am", "kbuild", "premake5.lua") or \
                n.endswith((".mk", ".mak", ".cmake", ".vcxproj", ".vcproj", ".dsp", ".uvproj", ".uvprojx", ".ewp", ".cproject", ".dockerfile", ".gyp", ".pro", ".bb", ".gpj", ".ewt", ".dep", ".mcp", ".cproj", ".ccsproject", ".ccxml", "configurations.xml", "project.pbxproj", ".xcconfig")) or n.startswith("dockerfile.") or "/.github/workflows/" in path.replace(os.sep, "/") and n.endswith((".yml", ".yaml")):
            try:
                if os.path.getsize(path) < 5_000_000:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        yield os.path.relpath(path, root).replace(os.sep, "/"), n, fh.read()
            except OSError:
                continue


def project(root, units, facts, today=None):
    day = (today or dt.date.today()).isoformat()
    dates = (facts or {}).get("dates") or {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    out = []
    for rel, name, body in build_files(root):
        at = lambda m: body.count("\n", 0, m.start()) + 1
        row = lambda m: body.splitlines()[at(m) - 1] if body.splitlines() else ""
        m = OLD_STD.search(body)
        if m:
            out.append(note("C-OLD-04", rel, at(m), row(m), m[0].strip()))
        seen = set()
        for m in re.finditer(r"\b(?:[\w-]+-)?(?:gcc|g\+\+|arm-none-eabi|gnueabihf?|arm-none-eabi-gcc)[-_:/ ]v?(\d+)(?:[._](\d+))?", body):
            v = m[1] + (f".{m[2]}" if m[2] else "")
            why = ended("gcc", v, dates, day) if 2 <= int(m[1]) <= 30 else None
            if why and v not in seen:
                seen.add(v)
                out.append(note("C-OLD-05", rel, at(m), row(m), why))
        for m in re.finditer(r"PlatformToolset>\s*(v\d+)", body):
            v = TOOLSETS.get(m[1])
            why = ended("visual-studio", v, dates, day) if v else None
            if v and m[1] not in seen:
                seen.add(m[1])
                out.append(note("C-OLD-05", rel, at(m), row(m), why or f"Visual Studio toolset {m[1]}; support not checked"))
        if name.endswith((".dsp", ".vcproj")):
            out.append(note("C-OLD-05", rel, 1, name, "Visual Studio project format from before 2010"))
        m = re.search(r"\bV5\.\d+(?:::)?\.?\d*.{0,20}ARMCC|<uAC6>0</uAC6>|\barmcc\b(?!\s*lang)", body)
        if m and name.endswith((".uvproj", ".uvprojx", "makefile", ".mk")):
            out.append(note("C-OLD-05", rel, at(m), row(m), "Arm Compiler 5 or older; confirm its support with the vendor"))
        for m in IMAGE.finditer(body):
            product = {"alpine": "alpine", "rockylinux": "rocky", "gcc": "gcc", "ubi7": "rhel", "ubi8": "rhel"}.get(m[1].lower(), m[1].lower())
            v = re.match(r"[\d.]+", m[2])
            v = CODENAMES.get(m[2].lower().split("-")[0], v[0] if v else "")
            if product in dates and v and product != "gcc":
                why = ended(product, v, dates, day)
                if why:
                    out.append(note("C-OLD-08", rel, at(m), row(m), why))
        for m in re.finditer(r"(?:runs-on|os|image|vmImage)\s*:\s*[\"'\[]*\s*(ubuntu|debian|centos)[-:]([\d.]+)", body):
            why = ended(m[1], m[2], dates, day)
            if why:
                out.append(note("C-OLD-08", rel, at(m), row(m), why))
    libs = (facts or {}).get("libraries")
    checked = bool(facts and facts.get("vulnerabilities_checked"))
    for x in libs if libs is not None else deps.find(root):
        name, shown = x["name"], f"{x['name']} {x['version']} ({x['how']})"
        if x.get("vulnerabilities"):
            ids = x["vulnerabilities"]
            out.append(note("C-OLD-06", x["file"], x["line"], shown, f"{len(ids)} known: {', '.join(ids[:8])}{' ...' if len(ids) > 8 else ''}", shown))
        product = deps.LIBS[name][4] if name in deps.LIBS else None
        why = ended(product, x["version"], dates, day) if product else None
        if why:
            out.append(note("C-OLD-07", x["file"], x["line"], shown, why, shown))
        elif not checked and not x.get("vulnerabilities"):
            out.append(note("C-OLD-07", x["file"], x["line"], shown, "not checked: run deps.py with --osv --dates, then pass --facts", shown))
        if x["how"] in ("downloaded by CMake", "component manifest", "git submodule") and re.fullmatch(r"(?i)(main|master|develop|trunk|head|latest|none|not recorded|\*)", x["version"]):
            out.append(note("C-OLD-10", x["file"], x["line"], shown, "not pinned to a version or commit", shown))
    for base in sorted({u.path.split("/", 2)[0] + "/" + u.path.split("/", 2)[1] for u in units if u.path.count("/") >= 2 and re.match(r"(?i)^(third[-_]?party|3rd[-_]?party|vendor|external|extern|contrib|deps|libs?|Middlewares|Drivers)$", u.path.split("/")[0])}):
        has = any(x["file"].startswith(base + "/") for x in (libs if libs is not None else deps.find(root)))
        stated = any(os.path.exists(os.path.join(root, base, n)) for n in ("VERSION", "version.txt", "CHANGELOG", "CHANGELOG.md", "CHANGES", "ChangeLog", "METADATA", "README.chromium", "manifest.yml", "library.json", ".cid", "SBOM", "sbom.json", "sbom.spdx"))
        if not has and not stated:
            out.append(note("C-OLD-10", base, 0, base, "no version found"))
    return out
