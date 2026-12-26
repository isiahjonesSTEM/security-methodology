"""Checks for one platform: Windows, macOS and iOS, and embedded compilers. They read source and project files, so
they work on any computer. What a program really does there is only shown by a run on that platform: see ../test_kit."""
import re

import checks_system
from checks_code import literal
from cmodel import ids, text
from legacy import build_files, note

RUN = {"ShellExecute": 2, "ShellExecuteA": 2, "ShellExecuteW": 2, "WinExec": 0}
IMPERSONATE = {"ImpersonateNamedPipeClient", "ImpersonateLoggedOnUser", "ImpersonateSelf", "RpcImpersonateClient", "SetThreadToken", "RevertToSelf", "CoImpersonateClient"}
OLD_CRYPTO = {"CryptGenRandom", "CryptAcquireContext", "CryptAcquireContextA", "CryptAcquireContextW", "CryptDeriveKey", "CryptCreateHash"}
OLD_WINDOWS = {"lstrcpy": "StringCchCopy", "lstrcpyA": "StringCchCopyA", "lstrcpyW": "StringCchCopyW", "lstrcat": "StringCchCat", "lstrcatA": "StringCchCatA", "lstrcatW": "StringCchCatW", "wsprintf": "StringCchPrintf", "wsprintfA": "StringCchPrintfA", "wsprintfW": "StringCchPrintfW", "_mbscpy": "_mbscpy_s", "StrCpy": "StringCchCopy",
               "IsBadReadPtr": "correct pointers; remove the call", "IsBadWritePtr": "correct pointers; remove the call", "IsBadStringPtr": "correct pointers; remove the call", "GetVersion": "VerifyVersionInfo", "GetVersionEx": "VerifyVersionInfo", "GetVersionExA": "VerifyVersionInfo", "GetVersionExW": "VerifyVersionInfo", "TerminateThread": "a stop event", "OemToChar": "OemToCharBuff"}
ALL_RIGHTS = re.compile(r"^(PROCESS_ALL_ACCESS|THREAD_ALL_ACCESS|KEY_ALL_ACCESS|SERVICE_ALL_ACCESS|SC_MANAGER_ALL_ACCESS|TOKEN_ALL_ACCESS|GENERIC_ALL|SECTION_ALL_ACCESS|FILE_MAP_ALL_ACCESS)$")
OLD_APPLE = {"SecTrustEvaluate": "SecTrustEvaluateWithError", "SSLCreateContext": "Network.framework", "SSLHandshake": "Network.framework", "SecKeychainFindGenericPassword": "SecItemCopyMatching", "SecKeychainAddGenericPassword": "SecItemAdd", "SMJobBless": "SMAppService", "SecKeyRawVerify": "SecKeyVerifySignature",
             "OSAtomicIncrement32": "stdatomic.h", "OSAtomicAdd32": "stdatomic.h", "OSSpinLockLock": "os_unfair_lock", "NXOpenEventStatus": "IOKit", "FSRefMakePath": "CFURL", "FSPathMakeRef": "CFURL", "LSOpenFSRef": "LSOpenCFURLRef", "SecRequirementEvaluate": "SecCodeCheckValidity"}
ENTITLEMENTS = {"com.apple.security.cs.disable-library-validation": "loads libraries signed by anyone", "com.apple.security.cs.allow-dyld-environment-variables": "outside settings can add code to the program", "com.apple.security.cs.allow-unsigned-executable-memory": "memory can be written and run",
                "com.apple.security.cs.disable-executable-page-protection": "code can be changed while it runs", "com.apple.security.get-task-allow": "any program can debug it; for development only", "com.apple.security.cs.allow-jit": "memory can be written and run by a JIT"}
VENDOR = (("IAR Embedded Workbench", re.compile(r"<name>\s*(ARM|AVR|MSP430|RL78|RX|STM8|8051|RISCV)\s*</name>|\biccarm\b|\biccavr\b|\bicc430\b|\biccrl78\b")), ("Microchip XC", re.compile(r"\bxc(8|16|32)(-cc|-gcc)?\b|<languageToolchain>XC(8|16|32)")), ("SDCC", re.compile(r"(?<![\w-])sdcc(?![\w-])")),
          ("TI compiler", re.compile(r"(?<![\w-])(armcl|cl430|cl2000|cl6x|tiarmclang)(?![\w-])|com\.ti\.ccstudio")), ("Keil C51 or C166", re.compile(r"(?<![\w-])[cC](51|166|251)(\.exe)?(?![\w-])|<Toolset(Name|Number)>.*(C51|C166|8051)")),
          ("Arm Compiler 6", re.compile(r"(?<![\w-])armclang(?![\w-])|ARMCLANG")), ("Renesas CC-RX, CC-RL or CC-RH", re.compile(r"(?<![\w-])cc(rx|rl|rh)(?![\w-])")), ("Green Hills", re.compile(r"(?<![\w-])cc(arm|ppc|rh850|thumb)(?![\w-])|\.gpj\b")), ("Tasking", re.compile(r"(?<![\w-])c(ctc|carm|c166)(?![\w-])")), ("CodeWarrior", re.compile(r"(?i)(?<![\w-])mwcc\w*|<option .*codewarrior")),
          ("Wind River Diab", re.compile(r"(?<![\w-])dcc\s+-t|WIND_BASE")), ("Watcom", re.compile(r"(?<![\w-])(wcl|wcc)(386)?(?![\w-])")))
GUARDED = re.compile(r"-fstack-protector|--stack_protection|--protect_stack|<option>\s*<name>CCStackProtection</name>\s*<state>1|-qstackprotect|-stack_protection|--stack-protect|stackprotect", re.I)
SILENCED = re.compile(r"--diag_suppress[= ]\s*[\w,-]+|--remarks_are_off|<name>CCDiagSuppress</name>\s*<state>\s*[\w][^<]*|#pragma\s+(?:diag_suppress|warning\s*\(?\s*disable|warning\s+disable|warning\s+push\s*,?\s*0)[^\n]*", re.I)
SHOWS_REASON = re.compile(r"/\*|//")


def run(r, u, project):
    for f in u.functions:
        windows(r, u, f, project)
        apple(r, u, f, project)
    quiet = []
    for line, name, rest in u.directives:
        if name == "pragma" and SILENCED.match("#pragma " + rest) and not SHOWS_REASON.search(u.lines[line - 1]) and not SHOWS_REASON.search(u.lines[line - 2] if line > 1 else ""):
            quiet.append((line, rest[:60]))
    if quiet:
        r.hit("C-TCH-02", quiet[0][0], None, quiet[0][1] + (f"; {len(quiet)} in this file" if len(quiet) > 1 else ""))
    t = u.tokens
    for i, x in enumerate(t):           # driver control codes are usually macros, so look at the definitions
        if x.text == "CTL_CODE":
            code(r, x.line, text(t[i:i + 14]))
    for name, (line, _, value) in u.macros.items():
        if value and value.startswith("CTL_CODE"):
            code(r, line, value)


def code(r, line, said):
    if re.search(r"METHOD_NEITHER|FILE_ANY_ACCESS", said):
        r.hit("C-WIN-11", line, None, ", ".join(re.findall(r"METHOD_NEITHER|FILE_ANY_ACCESS", said)))


def windows(r, u, f, project):
    t = f.t
    for c in f.calls:
        a, n = c.args, c.name
        plain = re.sub(r"[AW]$", "", n)
        said = [text(x) for x in a]
        if plain in ("CreateProcess", "CreateProcessAsUser") and len(a) >= 9:
            k = plain == "CreateProcessAsUser"
            line = u.expand(a[1 + k])
            quoted = any(x.kind == "str" and '\\"' in x.text for x in line)
            path = "".join(x.text for x in line if x.kind == "str")
            if said[0 + k] in ("NULL", "0", "nullptr") and not quoted and not (path and " " not in path.strip('"L')):
                r.hit("C-WIN-01", c.line, f, "", ids(a[1 + k]))
            if said[4 + k] in ("TRUE", "true", "1") and "PROC_THREAD_ATTRIBUTE_HANDLE_LIST" not in u.source:
                r.hit("C-WIN-13", c.line, f)
        if n in RUN and len(a) > RUN[n]:
            why = checks_system.built(f, project, a[RUN[n]], c.pos)
            if why:
                r.hit("C-WIN-02", c.line, f, why, ids(a[RUN[n]]))
        if n == "SetSecurityDescriptorDacl" and len(a) > 2 and said[1] in ("TRUE", "true", "1") and re.fullmatch(r"\(?(\(\w+\))?(NULL|0|nullptr)\)?", said[2]):
            r.hit("C-WIN-03", c.line, f)
        if plain == "CreateNamedPipe" and len(a) > 2:
            lack = [w for w, k in (("FILE_FLAG_FIRST_PIPE_INSTANCE", 1), ("PIPE_REJECT_REMOTE_CLIENTS", 2)) if w not in said[k]]
            if lack:
                r.hit("C-WIN-04", c.line, f, "without " + " and ".join(lack))
        if n in IMPERSONATE and c.alone:
            r.hit("C-WIN-05", c.line, f, n)
        if plain in ("RegQueryValueEx", "RegQueryValue") and len(a) > 4:
            got = ids(a[4])[-1:]
            v = f.vars.get(got[0]) if got else None
            if v and (v.array or v.ptr) and re.search(r"(?i)char", v.type) and not re.search(r"(?i)unsigned", v.type) and used_as_text(f, got[0], c.end) and not ends_text(f, got[0]):
                r.hit("C-WIN-06", c.line, f, got[0], got[:1])
        if plain == "CreateFile":
            got = f.assigned(c)
            if got and any(t[i].text == got and (t[i + 1].text in ("==", "!=") and t[i + 2].text in ("NULL", "0") or t[i - 1].text == "!" and t[i + 1].text == ")") for i in range(c.end, len(t) - 2)) and "INVALID_HANDLE_VALUE" not in [x.text for x in t]:
                r.hit("C-WIN-07", c.line, f, got, [got])
        if n in ("VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx", "CreateFileMapping", "CreateFileMappingA", "CreateFileMappingW") and any("PAGE_EXECUTE_READWRITE" in x for x in said):
            r.hit("C-WIN-08", c.line, f, n)
        if n in OLD_CRYPTO:
            r.hit("C-WIN-09", c.line, f, n)
        rights = next((x for x in said if ALL_RIGHTS.match(x)), None)
        if rights and re.match(r"Open|Reg|Create|Duplicate|Map", n):
            r.hit("C-WIN-10", c.line, f, rights)
        if n in ("MultiByteToWideChar", "GetModuleFileNameW", "GetTempPathW", "swprintf_s", "StringCchCopyW", "wcscpy_s", "GetEnvironmentVariableW"):
            k = {"MultiByteToWideChar": 5, "GetModuleFileNameW": 2, "GetTempPathW": 0, "GetEnvironmentVariableW": 2}.get(n, 1)
            m = re.fullmatch(r"\(?sizeof[ (]*(\w+)\)*", said[k]) if len(a) > k else None
            v = f.vars.get(m[1]) if m else None
            if v and v.array and re.search(r"(?i)wchar|\bWCHAR\b|TCHAR", v.type):
                r.hit("C-WIN-12", c.line, f, said[k], [m[1]])
        if n in OLD_WINDOWS:
            r.hit("C-WIN-14", c.line, f, f"{n}: use {OLD_WINDOWS[n]}")


def used_as_text(f, name, pos):
    return any(c.pos > pos and c.name in ("strcpy", "strcat", "strlen", "printf", "fopen", "strcmp", "lstrcpyA", "CreateFileA", "LoadLibraryA", "sprintf", "snprintf", "strstr", "atoi", "puts", "wcslen", "wcscpy", "CreateFileW", "LoadLibraryW") and any(name in ids(x) for x in c.args) for c in f.calls)


def ends_text(f, name):
    t = f.t
    return any(t[i].text == name and t[i + 1].text == "[" and i + 1 in f.match and f.match[i + 1] + 2 < len(t) and t[f.match[i + 1] + 1].text == "=" and t[f.match[i + 1] + 2].text in ("0", "'\\0'", "L'\\0'") for i in range(len(t) - 3))


def apple(r, u, f, project):
    t, words = f.t, None
    for c in f.calls:
        a, n = c.args, c.name
        said = [text(x) for x in a]
        if n == "AuthorizationExecuteWithPrivileges":
            r.hit("C-MAC-01", c.line, f)
        if n in ("SecTrustEvaluateWithError", "SecTrustEvaluate", "SecTrustEvaluateAsync") and c.alone:
            r.hit("C-MAC-02", c.line, f, f"result of {n} ignored")
        if n == "SSLSetSessionOption" and len(a) > 2 and "BreakOnServerAuth" in said[1] and said[2] in ("true", "1", "TRUE") and "SecTrustEvaluate" not in u.source:
            r.hit("C-MAC-02", c.line, f, "the check is taken over here, but never made")
        if n in ("SSLSetEnableCertVerify", "SSLSetAllowsAnyRoot", "SecTrustSetExceptions") and (n == "SecTrustSetExceptions" or said[-1:] == [{"SSLSetEnableCertVerify": "false"}.get(n, "true")]):
            r.hit("C-MAC-02", c.line, f, n)
        if n in ("xpc_connection_create_mach_service", "xpc_main") and (n == "xpc_main" or "LISTENER" in "".join(said)) and not re.search(r"set_peer_code_signing_requirement|audit_token|SecCodeCheckValidity|peer_requirement", u.source):
            r.hit("C-MAC-03", c.line, f, n)
        if n == "SecRandomCopyBytes" and c.alone:
            r.hit("C-MAC-04", c.line, f)
        if n in ("CFStringGetCStringPtr", "CFStringGetCharactersPtr"):
            got = f.assigned(c)
            outer = next((d for d in f.calls if d.pos < c.pos < d.end and d.name not in ("if", "sizeof")), None)
            use = next((i for i in range(c.end, len(t)) if t[i].text == got), None) if got else None
            check = f.tested(got, c.end) if got else None
            if outer and not got or got and use is not None and (check is None or check > use):
                r.hit("C-MAC-05", c.line, f, n)
        if n in OLD_APPLE:
            r.hit("C-MAC-06", c.line, f, f"{n}: use {OLD_APPLE[n]}")
    for x in t:
        if x.text in ("kSecAttrAccessibleAlways", "kSecAttrAccessibleAlwaysThisDeviceOnly"):
            r.hit("C-MAC-08", x.line, f, x.text)


def project(root, units):
    """Project files: entitlements, old deployment targets, and embedded compiler settings."""
    import os
    import deps
    out, files = [], list(build_files(root))
    for path in deps.walk(root):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if rel.endswith((".entitlements", ".plist", ".pbxproj", ".xcconfig")) and os.path.getsize(path) < 5_000_000:
            with open(path, encoding="utf-8", errors="replace") as fh:
                body = fh.read()
            for key, why in ENTITLEMENTS.items():
                m = re.search(re.escape(key) + r"</key>\s*<true\s*/>", body)
                if m:
                    out.append(note("C-MAC-07", rel, body.count("\n", 0, m.start()) + 1, key, why))
            m = re.search(r"MACOSX_DEPLOYMENT_TARGET\s*=\s*\"?(10\.\d+|11|12)(\.\d+)*\b", body)
            if m:
                out.append(note("C-OLD-08", rel, body.count("\n", 0, m.start()) + 1, m[0], "still supports an old macOS; check its support with Apple"))
            m = re.search(r"NSAllowsArbitraryLoads</key>\s*<true\s*/>", body)
            if m:
                out.append(note("C-MAC-07", rel, body.count("\n", 0, m.start()) + 1, "NSAllowsArbitraryLoads", "clear text connections to every server are allowed"))
    seen = {}
    for rel, n, body in files:
        for vendor, mark in VENDOR:
            m = mark.search(body)
            if m and vendor not in seen:
                k = body.count("\n", 0, m.start())
                seen[vendor] = (rel, k + 1, body.split("\n")[k])
                v = re.search(r"(?i)(?:version|toolchain|xc\d+[/\\]v?|ewarm|sdcc)[^\d\n]{0,12}(\d+\.\d+(?:\.\d+)?)", re.sub(r"<\?xml[^>]*>", "", body))
                out.append(note("C-TCH-03", rel, k + 1, seen[vendor][2], f"{vendor}{' ' + v[1] if v else ', version not stated'}", f"C-TCH-03 {vendor}"))
        for m in SILENCED.finditer(body):
            k = body.count("\n", 0, m.start())
            out.append(note("C-TCH-02", rel, k + 1, body.split("\n")[k], m[0].strip()[:60]))
    if seen and not any(GUARDED.search(b) for _, _, b in files):
        vendor, (rel, line, row) = next(iter(seen.items()))
        if vendor not in ("SDCC", "Keil C51 or C166", "Watcom"):        # these have no such option
            out.append(note("C-TCH-01", rel, line, row, f"{vendor}: no stack protection option in any project file", "C-TCH-01"))
    return out
