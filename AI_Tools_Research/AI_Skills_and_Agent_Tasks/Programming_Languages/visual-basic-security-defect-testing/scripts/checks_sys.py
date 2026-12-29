"""Checks on what the code reaches: Windows, commands, databases, files, network, web pages, scripts, secrets, logins, cryptography and logs."""
import re

from checks_lang import SQLISH, asked_number, assigns, hit, inside, is_event, joined, loops, name_of, region, top
from look import after, calls, const, handled, kind, leaves, news, nodes, outside, pat, statement, stmts, text_of, unknown, ups, val, whole
from vbflow import ARGS, BASE, CELL, ENV_, FILE, HAND, NET_, NUMERIC, PARAM, REG, WEB, base_type
from vbmodel import show

SECRET = re.compile(r"(?i)(pass(word|wd|wort|phrase)?|pwd|secret|api_?key|private_?key|access_?key|token|shared_?key|auth_?key|encryption_?key|community)s?\d?$|^(pw|psk)$|^(str|s|c|m_|g_|txt)?(pass\w*|pwd|kennwort|passwort)$")
NOT_SECRET = re.compile(r"(?i)^$|^(password|passwort|pwd|secret|token|user ?name|none|null|empty|true|false|xxx+|\*+|\.+|<.*>|\{.*\}|%.*%|your.*|enter.*|example.*|n/a|please.*|.*[?:]\s*|\w+ is .*|.* .* .*)$")
KEYLIKE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|SharedAccessKey=[A-Za-z0-9+/=]{20,}|AccountKey=[A-Za-z0-9+/=]{40,}")
INTERPRETER = re.compile(r"(?i)\b(cmd(\.exe)?\b.*/[ckr]\b|%?comspec%?|command\.com|powershell|pwsh|wscript|cscript|mshta|bash|wsl)")
SYSTEM_DLL = {"kernel32", "user32", "gdi32", "advapi32", "shell32", "ole32", "oleaut32", "winmm", "comctl32", "comdlg32", "ws2_32", "wsock32", "wininet", "winhttp", "urlmon", "version", "psapi", "ntdll", "msvcrt", "crypt32", "winspool.drv", "netapi32", "mpr", "secur32", "shlwapi", "iphlpapi", "gdiplus",
              "msimg32", "imm32", "uxtheme", "setupapi", "wtsapi32", "bcrypt", "userenv", "dwmapi", "rpcrt4", "vba6", "msvbvm60", "vbe7", "vbe6", "hhctrl.ocx", "icmp", "oleacc", "opengl32", "dbghelp", "libc", "libc.dylib", "odbc32", "odbccp32", "powrprof", "olepro32", "wintrust", "lz32", "avicap32", "hid", "winusb"}
SHELLS = {"shell", "run", "exec", "start", "shellexecute", "shellexecutea", "winexec"}
HTTP_OBJECTS = re.compile(r"(?i)^(msxml2?\d?\.(server)?xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest|xmlhttp|serverxmlhttp|winhttprequest)")
OPEN_PLACES = re.compile(r"(?i)^(c:\\(te?mp|programdata|users\\public)\\|c:\\[\w. -]+\.(exe|dll|vbs|bat|cmd|ps1)|%te?mp%|%public%|\\\\[\w.-]+\\(public|share|transfer|temp)\\)")
ASPISH = {"asp", "page", "inline"}


def run(r, u, project):
    code = whole(u)
    unit(r, u, project, code)
    for t in u.types:
        for d in t.declares:
            declared(r, u, t, d)
        for f in t.fields:
            if f.init is not None and f.init.k == "Lit":
                secret_value(r, u, f.name, f.init.value, f.line, None)
        for p in t.procs:
            if p.body is None:
                continue
            for part in (native, commands, databases, files, network, web, scripts, secrets, logins, crypto, logs):
                part(r, u, t, p, project)


def unit(r, u, project, code):
    raw = "\n".join(u.lines)
    if u.page in ("asp", "browser", "hta", "page"):
        for m in re.finditer(r"(?i)<object\b[^>]*\bcodebase\s*=", raw):
            hit(r, "NAT-10", raw[:m.start()].count("\n") + 1)
        if u.page in ("hta", "browser"):
            m = re.search(r"(?i)<script\b[^>]*vbs", raw)
            hit(r, "WEB-13", raw[:m.start()].count("\n") + 1 if m else 1, note="HTA" if u.page == "hta" else "VBScript in a page")
    if re.search(r"(?i)\bIObjectSafety\b", code):
        hit(r, "NAT-10", next(n for n, s in enumerate(u.lines, 1) if re.search(r"(?i)iobjectsafety", s)))
    first = next((s.line for p in u.procs for s in stmts(p)), None)
    if u.dialect == "vbs" and first and u.page not in ("browser", "hta") and not u.path.lower().endswith((".inc",)):
        hit(r, "WSH-01", next((n for n, s in enumerate(u.source.split("\n"), 1) if s.strip() and not re.match(r"(?i)\s*(?:'|rem\b|:\s*$)", s)), first), note="classic ASP" if u.page == "asp" else "")
    if u.dialect in ("vba", "vb6"):
        for p in u.procs:
            for e in calls(p, "createobject"):
                c = const(e.args[0]) if e.args else None
                if isinstance(c, str) and c.lower() == "vbscript.regexp":
                    hit(r, "WSH-01", e, p, c, once="regexp")
            for e in calls(p, "shell", "run", "exec"):
                if e.args and re.search(r"(?i)\.vbs\b", pat(e.args[0])):
                    hit(r, "WSH-01", e, p, show(e), once="vbs")
    if u.page == "asp":
        changes = [e for p in u.procs for e in calls(p) for a in e.args[:1] if re.search(r"(?i)^\s*(insert|update|delete)\b", pat(a))]
        login = re.search(r"(?i)\bif\b[^\n]*session\s*\(\s*\"\w*(user|login|auth|id|name|role)\w*\"\s*\)|#include\s+(file|virtual)\s*=\s*\"[^\"]*(auth|login|check|secur|access|session)", raw)
        if changes:
            if not login:
                hit(r, "WEB-04", changes[0], changes[0].home)
            if not re.search(r"(?i)token|csrf|nonce", raw) and any(val(a) is not None and WEB in val(a).taint for e in changes for a in e.args):
                hit(r, "WEB-03", changes[0], changes[0].home)
    m = re.search(r"(?i)\b(date_?of_?birth|birth_?date|ssn|social_?security|diagnosis|blood_?type|sick_?days|sick_?leave|passport_?n\w*|iban)\b", code)
    if m:
        hit(r, "LOG-04", code[:m.start()].count("\n") + 1, note=m[0])


# Windows functions
def declared(r, u, t, d):
    real = (d.alias or d.name).split("#")[0]
    low = re.sub(r"[AW]$", "", real).lower()
    lib = d.lib.lower()
    name = re.sub(r"\.dll$", "", lib.replace("/", "\\").rsplit("\\", 1)[-1])
    if u.dialect == "vba" and not d.ptrsafe:
        hit(r, "NAT-01", d.line, None, f"{d.name} without PtrSafe", once="ptrsafe")
    elif u.dialect == "vba" and name in SYSTEM_DLL and any(re.match(r"(?i)(h[A-Z]|hwnd|lp(?!sz|str)\w*|ptr|p[A-Z]\w*addr|address)", v.name) and not re.search(r"(?i)len|size|count|family|space", v.name) and base_type(v.type) == "long" and v.byval for v in d.params):
        v = next(v for v in d.params if re.match(r"(?i)(h[A-Z]|hwnd|lp(?!sz|str)\w*|ptr|p[A-Z]\w*addr|address)", v.name) and not re.search(r"(?i)len|size|count|family|space", v.name) and base_type(v.type) == "long" and v.byval)
        hit(r, "NAT-01", d.line, None, f"{v.name} As Long")
    if low == "getlasterror":
        hit(r, "NAT-04", d.line, None, d.name)
    if re.match(r"(virtualalloc(ex)?|virtualprotect(ex)?|writeprocessmemory|createremotethread(ex)?|ntcreatethreadex|queueuserapc|ntallocatevirtualmemory|createthread)$", low):
        hit(r, "NAT-09", d.line, None, d.name)
    if name not in SYSTEM_DLL and "\\" not in d.lib and "/" not in d.lib or re.match(r"\.{1,2}[\\/]", d.lib):
        hit(r, "NAT-08", d.line, None, d.lib)
    if not u.net:
        if real.endswith("W") and any(base_type(v.type) == "string" for v in d.params):
            hit(r, "NAT-06", d.line, None, f"{real} takes Unicode, and String hands over ANSI")
        elif any(base_type(v.type) == "boolean" for v in d.params) or base_type(d.ret) == "boolean":
            hit(r, "NAT-06", d.line, None, "Boolean has 2 bytes, BOOL has 4")
        elif any(base_type(v.type) == "string" and not v.byval and v.dims is None for v in d.params):
            hit(r, "NAT-06", d.line, None, "String without ByVal")
    elif any(base_type(v.type) == "integer" and re.match(r"(?i)(h[A-Z]|hwnd)", v.name) for v in d.params):
        hit(r, "NAT-06", d.line, None, "handle as Integer; it has 8 bytes in a 64-bit process")


def real_name(e):
    d = getattr(e, "declare", None)
    return re.sub(r"[AW]$", "", (d.alias or d.name).split("#")[0]).lower() if d is not None else ""


def native(r, u, t, p, project):
    text = text_of(p)
    for e in nodes(p, "Call"):
        real = real_name(e)
        if not real:
            if e.low in ("loadlibrary", "loadfrom", "loadfile", "unsafeloadfrom") and e.args and outside(e.args[0]):
                hit(r, "NAT-11", e, p, show(e))
            continue
        d = e.declare
        args = [a.e if a.k in ("How", "Arg") else a for a in e.args]
        if real in ("loadlibrary", "loadlibraryex") and args and outside(args[0]):
            hit(r, "NAT-11", e, p, show(e))
        if real in ("rtlmovememory", "copymemory", "rtlcopymemory", "memcpy", "writeprocessmemory") and len(args) >= 3:
            moved = any(n.k == "Bin" and n.op in ("+", "-") for a in args[:2] for n in a.walk())
            if const(args[2]) is None and not re.search(r"(?i)^lenb?\(", show(args[2])) or moved:
                hit(r, "NAT-05", e, p, show(e))
        if e.up is not None and e.up.k == "Expr" and d.ret and re.match(r"(open|create|write|read|reg(open|set|create|query|delete)|get\w*(name|path|string|state|status)|find|load|connect|deviceio|set(com|time|environment)|copyfile|movefile|deletefile|shellexecute|plc|mb|modbus|s7|daq|io|init)", real):
            hit(r, "NAT-03", e, p, show(e))
        for k, a in enumerate(args):
            if a.k != "Name" or base_type(d.params[k].type if k < len(d.params) else "") != "string" or not re.match(r"(get|reg(query|enum)|formatmessage|querydos|internet\w*get|waveout)", real):
                continue
            size = None
            for s in assigns(p, a.low):
                x = s.right
                if s.line <= e.line and x.k == "Call" and x.low in ("space", "string") and x.args:
                    size = const(x.args[0])
            dim = next((v for n in nodes(p, "Dim") for v in n.vars if v.low == a.low), None)
            if dim is not None and dim.fixed:
                size = dim.fixed
            told = next((const(b) for b in args[k + 1:] if isinstance(const(b), int)), None)
            if dim is not None and size is None and not any(s.line <= e.line for s in assigns(p, a.low)):
                hit(r, "NAT-02", e, p, f"{a.name} has no room", [a.name])
            elif isinstance(size, int) and isinstance(told, int) and told > size:
                hit(r, "NAT-02", e, p, f"{a.name} has {size} letters, and {told} are promised", [a.name])
        for a in args:
            if a.k == "AddressOf" and real in ("setwindowlong", "setwindowlongptr", "settimer", "setwindowshookex", "setwineventhook"):
                gone = {"settimer": "killtimer", "setwindowshookex": "unhookwindowshookex", "setwineventhook": "unhookwinevent"}.get(real)
                every = whole(u)
                if gone and not re.search(rf"(?i)\b{gone}\b(?!\s*lib)", re.sub(r"(?im)^.*\bdeclare\b.*$", "", every)) or not gone and len(re.findall(r"(?i)\bsetwindowlong(ptr)?\s*\(?", re.sub(r"(?im)^.*\bdeclare\b.*$", "", every))) < 2:
                    hit(r, "NAT-07", e, p, show(e))
    for b in nodes(p, "Bin"):
        if b.op == "\\" and const(b.r) in (65536, 0x10000, 0x1000000) and b.l.k in ("Name", "Field") and kind(b.l) in ("long", "") and not re.search(r"(?i)&h7fff|<\s*0|&hffff0000|&hff000000", text) and not u.net:
            hit(r, "NAT-12", b, p, show(b))


# commands
def command(e):
    """The expression with the command line, when this call starts a program."""
    if e.low not in SHELLS or not e.args:
        return None
    tk, tn = kind(e.target) if e.target is not None else "", name_of(e.target) if e.target is not None else ""
    if e.low == "shell" and (e.target is None or tn in ("vba", "interaction")) and not getattr(e, "goes", None):
        return e.args[0]
    if e.low in ("run", "exec") and e.target is not None and (tk == "wscript.shell" or re.search(r"(?i)(ws|wsh|shell|sh)$", tn)):
        return e.args[0]
    if e.low == "start" and tn.rsplit(".", 1)[-1] == "process":
        return e.args[0]
    if e.low == "shellexecute" and e.target is not None:
        return e.args[0]
    if getattr(e, "declare", None) is not None and real_name(e) in ("shellexecute", "winexec"):
        return e.args[2] if real_name(e) == "shellexecute" and len(e.args) > 2 else e.args[0]
    return None


def commands(r, u, t, p, project):
    text = text_of(p)
    started = []
    for e in nodes(p, "Call"):
        c = command(e)
        if c is not None:
            started.append(e)
            line = pat(c)
            more = e.args[1] if e.low == "start" and len(e.args) > 1 and kind(e.args[1]) in ("string", "") else e.args[3] if real_name(e) == "shellexecute" and len(e.args) > 3 else None
            everything = line + " " + (pat(more) if more is not None else "")
            parts = [x for y in ([c, more] if more is not None else [c]) for x in joined(y) + [y] if outside(x) - {ENV_, REG} and not val(x).flags & {"arg"}]
            if parts:
                m = re.match(r'^\s*("[^"\0]+"|[^\s"\0]+)\s', line)
                if INTERPRETER.search(everything):
                    hit(r, "CMD-02", e, p, show(e))
                elif (m or more is not None and "\0" not in line) and re.search(r'"\0"', everything):
                    hit(r, "CMD-03", e, p, show(e))
                else:
                    hit(r, "CMD-01", e, p, show(e))
            if re.match(r"(?i)(?![a-z]:\\[^\" ]*\.(exe|com|bat|cmd)\b)[a-z]:\\[^\"]* [^\"]*\.(exe|com|bat|cmd)\b", line) and more is None and e.low != "start":
                hit(r, "CMD-04", e, p, line.replace("\0", "...")[:80])
            elif re.match(r"[\w.-]+(\s|$)", line) and "\0" not in line.split(" ")[0]:
                hit(r, "CMD-05", e, p, line.split(" ")[0])
            hidden = any(re.search(r"(?i)vbhide", show(a)) for a in e.args[1:]) or e.low == "run" and len(e.args) > 1 and const(e.args[1]) == 0 and not isinstance(const(e.args[1]), bool)
            if re.search(r"(?i)-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=\0]{8,}|-w(indowstyle)?\s+hidden|-e(p|xecutionpolicy)\s+(bypass|unrestricted)", everything) or hidden and INTERPRETER.search(everything):
                hit(r, "CMD-10", e, p, show(e))
            if re.search(r"(?i)\brunas\b|net(\.exe)?\s+user\s+\S+\s+\S+\s+/add|psexec", everything) or any(isinstance(const(a), str) and const(a).lower() == "runas" for a in e.args):
                hit(r, "CMD-12", e, p, show(e))
            if OPEN_PLACES.match(line.strip('"')):
                hit(r, "WSH-03" if re.search(r"(?i)\.(vbs|vbe|bat|cmd|ps1|js|wsf)\b", line) else "FIL-05", e, p, line.replace("\0", "...")[:80])
            waits = e.low == "run" and len(e.args) > 2 and const(e.args[2]) is True or e.low in ("exec",) or re.search(r"(?i)waitforsingleobject|waitforexit|openprocess", text)
            if not waits and e.low in ("shell", "run"):
                nxt = [s for s in after(p, e)[:2]]
                if any(s.k == "File" and s.name == "open" or any(n.k == "Call" and n.low in ("open", "opentext", "opentextfile", "filecopy", "kill", "readalltext") for n in s.walk()) for s in nxt):
                    hit(r, "CMD-09", e, p, show(e))
            if SECRET_ARG.search(everything):
                hit(r, "SEC-05", e, p, show(e))
        a = e.args[0] if e.args else None
        if a is None:
            continue
        tk = kind(e.target) if e.target is not None else ""
        if e.target is None and e.low in ("execute", "executeglobal", "eval", "evaluate") and u.dialect in ("vbs", "vba", "vb6") and not getattr(e, "goes", None) or e.low in ("eval", "executestatement", "addcode") and "scriptcontrol" in tk or e.low == "run" and name_of(e.target) == "application" or e.low == "evaluate" and name_of(e.target) == "application":
            if outside(a) and (e.low != "evaluate" or outside(a) - {CELL}):
                hit(r, "CMD-06", e, p, show(e))
            if e.low in ("execute", "executeglobal", "eval") and (sum(n.k == "Call" and n.low in ("chr", "chrw") for n in a.walk()) >= 3 or any(n.k == "Call" and n.low in ("strreverse", "unescape") or n.k == "Call" and re.search(r"(?i)(decode|decrypt|deobf|unpack)", n.name) for n in a.walk())):
                hit(r, "WSH-02", e, p, show(e))
        if e.low in ("createobject", "getobject") and e.target is None and outside(a) and pat(a).startswith("\0") or e.low == "callbyname" and len(e.args) > 1 and outside(e.args[1]) or e.low in ("createinstance", "gettype") and e.target is not None and name_of(e.target).rsplit(".", 1)[-1] in ("activator", "type", "assembly") and outside(a):
            hit(r, "CMD-07", e, p, show(e))
        if e.low in ("runas",):
            hit(r, "CMD-12", e, p)
        if e.low in ("selectsinglenode", "selectnodes", "evaluate") and e.target is not None and any(outside(x) and not val(x).number for x in joined(a)) and "\0" in pat(a) and pat(a) != "\0":
            hit(r, "CMD-13", e, p, show(a))
    loads = [e for e in nodes(p, "Call") if real_name(e) == "urldownloadtofile" or e.low in ("downloadfile", "savetofile") and (e.low == "downloadfile" or re.search(r"(?i)responsebody", text))]
    if loads and started and started[-1].line > loads[0].line and not re.search(r"(?i)hash|sha256|signature|certutil -hash", text):
        hit(r, "CMD-08", started[-1], p, show(started[-1]))
    for e in calls(p, "execute", "executeglobal", "eval"):
        if e.args and val(e.args[0]) is not None and NET_ in val(e.args[0]).taint and e.target is None:
            hit(r, "CMD-08", e, p, show(e))
    for n in nodes(p, "Field", "Call"):
        if n.low == "vbproject" and not re.search(r"(?i)insertlines|addfromstring|addfromfile|\.import\b|deletelines|replaceline|vbcomponents\.(add|remove)|createeventproc|importvba", text_of(p)):
            continue                                # it only reads the code
        if n.low in ("vbproject", "insertlines", "addfromstring", "addfromfile", "normaltemplate") and n.target is not None:
            hit(r, "CMD-11", n, p, show(n), once=("vbproject", p.low))
    for s in nodes(p, "Assign"):
        if s.left.k == "Field" and s.left.low == "filter" and (kind(s.left.target) == "directorysearcher" or re.search(r"(?i)search|ldap", name_of(s.left.target))) and any(outside(x) for x in joined(s.right)):
            hit(r, "CMD-13", s, p, show(s.right))
        if re.search(r"(?i)<?ldap://", pat(s.right)) and any(outside(x) for x in joined(s.right)) and "=" in pat(s.right):
            hit(r, "CMD-13", s, p, show(s.right))
        if s.left.k == "Field" and s.left.low in ("filename", "arguments") and "startinfo" in name_of(s.left.target) + kind(s.left.target) and any(outside(x) - {ENV_, REG} for x in joined(s.right)):
            hit(r, "CMD-02" if INTERPRETER.search(text) else "CMD-01", s, p, show(s.right))


SECRET_ARG = re.compile(r"(?i)(\s|^)(-p|-pw|/p|--password|-password|/pass|/password|-pass)[ :=]?\"?\0|://\0:\0@|/user:\S+\s+\0")


# databases
def databases(r, u, t, p, project):
    text = text_of(p)
    seen = set()
    changes, ran = [], []
    for b in nodes(p, "Bin", "Interp"):
        if b.k == "Bin" and b.op not in ("&", "+") or top(b) is not b:
            continue
        text_ = pat(b)
        if not SQLISH.search(text_) or not re.search(r"(?i)\b(select|insert|update|delete|exec|execute|where|order\s+by|values)\b", text_):
            continue
        kind_ = None
        for x in joined(b):
            v = val(x)
            if v is None or not unknown(x) or v.number or v.pat is not None and "\0" not in v.pat or x.k == "Lit":
                continue
            if x.k == "Bin" and x.op in ("&", "+"):
                continue
            if v.pat is not None and v.pat != "\0" and SQLISH.search(v.pat) and not outside(x):
                continue
            here = place(b, x)
            far = outside(x) - {CELL} if u.dialect != "vba" else outside(x)
            if "sql" in v.flags:
                if here is not None and not here.endswith("'") and not re.search(r"(?i)'[^']*$", re.sub(r"'[^']*'", "", here)):
                    kind_ = kind_ or "SQL-03"
                continue
            if "listed" in v.flags or asked_number(p, x):
                continue
            if here is not None and re.search(r"(?i)\b(from|join|into|update|table|order\s+by|select)\s+\[?$", here) and far:
                kind_ = "SQL-04"
            elif far:
                kind_ = "SQL-01"
            elif kind_ is None and v.t in ("string", "") and not (x.k == "Name" and re.search(r"(?i)^(vb|sql|crlf|nl|where|cond|filter|str(sql|where))", x.low)):
                kind_ = "SQL-02"
        if kind_ and b.line not in seen:
            seen.add(b.line)
            hit(r, kind_, b, p, show(b))
        if re.search(r"(?i)password\s*=\s*'\0'|pwd\s*=\s*'\0'|kennwort\s*=\s*'\0'", text_):
            hit(r, "ACC-05", b, p, show(b))
    executed = []
    for e in nodes(p, "Call", "New"):
        if e.k == "New":
            if base_type(e.tname) in ("sqlcommand", "oledbcommand", "odbccommand", "sqldataadapter", "oledbdataadapter") and e.args:
                executed.append((e, e.args[0]))
            continue
        if e.low in ("execute", "openrecordset", "runsql", "open", "executesql", "query") and e.args and (e.target is not None or e.low == "runsql"):
            executed.append((e, e.args[0]))
    for s in nodes(p, "Assign"):
        if s.left.k == "Field" and s.left.low in ("commandtext", "sql", "recordsource", "rowsource", "source"):
            executed.append((s, s.right))
    for e, a in executed:
        q = pat(a)
        change = bool(re.match(r"(?is)\s*(insert|update|delete)\b", q))
        ran.append((e, q))
        if change:
            changes.append(e)
            if re.match(r"(?is)\s*(update\b(?!.*\bwhere\b)|delete\b(?!.*\bwhere\b))", q) and "\0" not in q[-3:]:
                hit(r, "SQL-11", e, p, q.replace("\0", "...")[:90])
            if e.k == "Call" and e.low == "execute" and (kind(e.target) == "dao.database" or name_of(e.target) == "currentdb") and len(e.args) < 2:
                hit(r, "SQL-07", e, p, show(e))
        if re.match(r"(?is)\s*select\s+\*", q):
            hit(r, "SQL-10", e, p, q.replace("\0", "...")[:90], once=("star", p.low))
        if re.search(r"(?i)\b(xp_cmdshell|sp_oacreate|openrowset|opendatasource)\b", q):
            hit(r, "SQL-17", e, p, q.replace("\0", "...")[:90])
        if re.match(r"(?is)\s*select\b", q) and any(lp.k in ("For", "ForEach") or lp.cond is not None and re.search(r"(?i)eof", show(lp.cond)) for lp in loops(e)) and e.k != "New":
            hit(r, "SQL-09", e, p, show(e))
    if len(changes) > 1 and changes[-1].line > changes[0].line and not re.search(r"(?i)begintrans|transactionscope", text) and not all(inside(c, "If", "Case") for c in changes):
        hit(r, "SQL-06", changes[1], p, f"with line {changes[0].line}")
    high = next((e for e, q in ran if re.search(r"(?i)\bmax\s*\(", q)), None)
    if high is not None and any(c.line > high.line and re.match(r"(?is)\s*insert", dict((id(e), q) for e, q in ran).get(id(c), "")) for c in changes) and not re.search(r"(?i)begintrans|transactionscope", text):
        hit(r, "SQL-16", high, p, "highest number read, and then used")
    for e in nodes(p, "Call"):
        if e.low in ("dlookup", "dcount", "dsum", "dmax", "dmin", "davg", "dfirst") and len(e.args) > 2 and open_text(e.args[2]):
            hit(r, "SQL-05", e, p, show(e.args[2]))
        if e.low in ("findfirst", "findnext", "find", "seek0") and e.args and kind(e.target) in ("dao.recordset", "adodb.recordset") and open_text(e.args[0]):
            hit(r, "SQL-05", e, p, show(e.args[0]))
        if e.low in ("openform", "openreport") and len(e.args) > 3 and open_text(e.args[3]):
            hit(r, "SQL-05", e, p, show(e.args[3]))
        if e.low == "setwarnings" and e.args and const(e.args[0]) in (False, 0):
            hit(r, "SQL-12", e, p)
    for s in nodes(p, "Assign"):
        if s.left.k == "Field" and s.left.low == "filter" and kind(s.left.target) != "directorysearcher" and open_text(s.right) and not re.search(r"\*\.\w+\|?", pat(s.right)):
            hit(r, "SQL-05", s, p, show(s.right))
    for s in nodes(p, "Assign") + nodes(p, "Dim"):
        pairs = [(name_of(s.left), s.right)] if s.k == "Assign" else [(v.low, v.init) for v in s.vars if v.init is not None]
        for low, x in pairs:
            if x.k == "Call" and x.low in ("execute", "openrecordset", "executereader") and re.match(r"(?is)\s*select\b", pat(x.args[0]) if x.args else "select") and low:
                rx = re.escape(low)
                if re.search(rf"(?i)\b{rx}\s*(\(|!|\.fields|\.item|\.get)", text) and not re.search(rf"(?i)\b{rx}\.(eof|bof|recordcount|read|hasrows)\b", text) and not re.search(r"(?i)\b(count|max|min|sum)\s*\(", pat(x.args[0]) if x.args else ""):
                    hit(r, "SQL-08", s, p, low, [low])
    for n in nodes(p, "Lit", "Bin"):
        if n.k == "Bin" and (n.op not in ("&", "+") or top(n) is not n) or n.k == "Lit" and (n.type != "String" or top(n) is not n):
            continue
        connection(r, pat(n), n, p)
    for f in t.fields if p is next((x for x in t.procs if x.body is not None), None) else ():
        if f.init is not None and f.init.k == "Lit" and isinstance(f.init.value, str):
            connection(r, f.init.value, f.line, None)


def place(b, x):
    """The text of the joined expression before this part."""
    out = ""
    for y in joined(b):
        if y is x:
            return out
        out += pat(y)
    return None


def open_text(a):
    """Criteria joined from texts that are neither numbers nor cleaned."""
    return any(unknown(x) and val(x) is not None and not val(x).number and "sql" not in val(x).flags and val(x).t in ("string", "") and x.k != "Lit" for x in joined(a)) and "\0" in pat(a) and bool(re.search(r"[=<>]|(?i:like)", pat(a)))


def connection(r, c, n, p):
    if not isinstance(c, str) or not re.search(r"(?i)\b(data source|server|provider|driver|dsn|dbq|initial catalog)\s*=", c):
        return
    if re.search(r"(?i)\b(uid|user id|user)\s*=\s*(sa|root|admin(istrator)?|sysdba|system|postgres)\s*(;|$)", c):
        hit(r, "SQL-14", n, p)
    if re.search(r"(?i)encrypt\s*=\s*(no|false|optional)|trustservercertificate\s*=\s*(yes|true)", c) or re.search(r"(?i)(sqloledb|sqlncli|msoledbsql|\{sql server[^}]*\}|odbc driver \d+)", c) and not re.search(r"(?i)encrypt\s*=", c) and not re.search(r"(?i)(data source|server)\s*=\s*(\.|\(local\)|localhost|127\.)", c):
        hit(r, "SQL-13", n, p)
    if re.search(r"(?i)\.(mdb|accdb|mde)", c) and (re.search(r"(?i)(data source|dbq)\s*=\s*\\\\", c) or re.search(r"(?i)database password\s*=\s*[^;\s\0]", c)):
        hit(r, "SQL-15", n, p)
    w = re.search(r"(?i)(?:^|;)\s*(?:jet oledb:database )?(?:password|pwd)\s*=\s*([^;\0]+)", c)
    if w and not NOT_SECRET.match(w[1].strip()):
        hit(r, "SEC-02", n, p, "password in the connection text")


# files
WRITERS = {"kill", "deletefile", "deletefolder", "filecopy", "copyfile", "movefile", "name", "createtextfile", "saveas", "savecopyas", "rmdir", "delete", "move", "copy", "writealltext", "writeallbytes", "savetofile", "movefolder"}
READS = {"opentextfile", "readalltext", "readallbytes", "loadpicture", "opentext", "loadfromfile", "readalllines", "transmitfile", "writefile", "getfile"}


def files(r, u, t, p, project):
    text = text_of(p)
    far = {WEB, NET_, FILE, BASE}
    safe = re.search(r"(?i)getfullpath|getabsolutepathname|startswith\(|instr\([^)]*\"\.\.\"", text)
    for f in nodes(p, "File"):
        if f.name != "open":
            continue
        got = outside(f.path)
        v = val(f.path)
        q = pat(f.path)
        if got & far and not (v.flags & {"path", "dialog"}) and not safe:
            hit(r, "FIL-02" if f.open in ("output", "append", "binary", "random") else "FIL-01", f, p, show(f.path))
        elif f.path.k in ("Lit",) or "\0" not in q and q:
            if not re.match(r"[A-Za-z]:|\\\\|%|/|com\d|lpt", q, re.I):
                hit(r, "FIL-04", f, p, q)
        if f.open == "output" and any(x.name == "open" and x.open == "input" and show(x.path).lower() == show(f.path).lower() for q_ in t.procs if q_.body is not None for x in nodes(q_, "File")):
            hit(r, "FIL-06", f, p, show(f.path))
    for e in nodes(p, "Call"):
        args = [a.e if a.k == "Arg" else a for a in e.args]
        tk, tn = kind(e.target) if e.target is not None else "", name_of(e.target) if e.target is not None else ""
        fileish = e.target is None and e.low in ("kill", "filecopy", "name", "rmdir", "loadpicture") or tk == "scripting.filesystemobject" or tn.rsplit(".", 1)[-1] in ("file", "directory", "filesystem", "workbooks", "response") or tk in ("workbook", "adodb.stream", "worksheet") or tn.endswith(("workbook", "fso"))
        if not args:
            continue
        if fileish and e.low in WRITERS | READS | {"open"}:
            for a in args[:2]:
                got, v = outside(a), val(a)
                if got & (far | ({HAND} if e.low in ("kill", "deletefile", "deletefolder", "delete") else set())) and not v.flags & {"path", "dialog", "listed"} and not safe:
                    hit(r, "FIL-02" if e.low in WRITERS else "FIL-01", e, p, show(e))
                    break
            q = pat(args[0])
            if q and "\0" not in q and not re.match(r"[A-Za-z]:|\\\\|%|/|https?:|\*", q, re.I) and e.low in ("open", "opentextfile", "filecopy", "kill", "readalltext", "createtextfile", "saveas", "deletefile", "writealltext") and tk not in ("adodb.stream",) and "response" not in tn:
                hit(r, "FIL-04", e, p, q)
            if e.low in ("kill", "deletefile", "deletefolder") and (re.search(r"[*?]", q) or q.startswith("\0") and e.low == "deletefolder"):
                hit(r, "FIL-07", e, p, q.replace("\0", "...")[:80])
        if e.low == "chdir" and e.target is None or e.low == "setcurrentdirectory":
            hit(r, "FIL-04", e, p, show(e))
        if e.low == "saveas" and re.search(r"(?i)\.(filename|postedfile)", show(args[0], 300)) and not re.search(r"(?i)newguid|allowed|extension\s*(=|<>)|getextension", text):
            hit(r, "FIL-09", e, p, show(e))
        if e.low in ("input",) and e.target is None and len(args) == 2 and re.search(r"(?i)\blof\b", show(args[0])) and not re.search(r"(?i)\blof\b[^\n]*[<>]|filelen", text):
            hit(r, "FIL-10", e, p, show(e))
    for s in nodes(p, "If"):
        c = show(s.cond, 300)
        m = re.search(r"(?i)\b(?:dir\$?|fileexists)\s*\(\s*([^,()]+(?:\([^()]*\))?)", c)
        if m and not handled(s) and "goto" not in " ".join(x.what for x in nodes(p, "OnError")) and not nodes(p, "OnError", "Try"):
            low = m[1].strip().lower()
            for x in s.then.walk():
                if (x.k == "Call" and x.low in ("kill", "deletefile", "filecopy", "name", "movefile") and x.args and show(x.args[0]).lower() == low) or x.k == "File" and x.name == "open" and x.open in ("output", "append") and show(x.path).lower() == low:
                    hit(r, "FIL-03", x, p, show(s.cond))
                    break
    for lp in nodes(p, "Do"):
        inner = [n for n in lp.body.walk() if n.k == "Call" and n.low == "dir" and n.target is None]
        if any(not n.args for n in inner) or any(n.k == "Name" and n.low == "dir" for n in lp.body.walk()):
            again = [n for n in inner if n.args] or [n for n in lp.body.walk() if n.k == "Call" and getattr(n, "goes", None) is not None and n.goes is not p and n.goes.body is not None and any(x.low == "dir" for x in calls(n.goes))]
            if again:
                hit(r, "FIL-08", again[0], p, show(again[0]))
    for f in nodes(p, "File"):
        if f.name in ("line input", "input") and not re.search(r"(?i)\beof\b|\blof\b", text) and loops(f):
            hit(r, "FIL-10", f, p, "no EOF", once=("eof", p.low))


# network
def network(r, u, t, p, project):
    text = text_of(p)
    http = [e for e in calls(p, "open") if e.target is not None and (HTTP_OBJECTS.match(kind(e.target)) or len(e.args) >= 2 and isinstance(const(e.args[0]), str) and const(e.args[0]).upper() in ("GET", "POST", "PUT", "DELETE", "HEAD", "PATCH"))]
    addresses = [(e, e.args[1]) for e in http if len(e.args) > 1] + [(e, e.args[0]) for e in calls(p, "downloadstring", "downloadfile", "downloaddata", "uploadstring", "getstringasync", "getasync", "postasync", "openurl", "create") if e.args and (e.low != "create" or "request" in name_of(e.target)) and e.target is not None]
    for e, a in addresses:
        q = pat(a)
        if re.match(r"(?i)(http|ftp)://(?!localhost|127\.|\[::1\]|schemas\.|www\.w3\.org)", q):
            hit(r, "NET-01", e, p, q.replace("\0", "...")[:80])
        if q.startswith("\0") and outside(a) & {WEB, FILE, BASE, NET_}:
            hit(r, "NET-08", e, p, show(a))
    for s in nodes(p, "Assign"):
        left = show(s.left).lower()
        if re.search(r"(?i)\.(url|remotehost|servername)$", left) and re.match(r"(?i)(ftp|telnet)://", pat(s.right)):
            hit(r, "NET-01", s, p, pat(s.right).replace("\0", "...")[:80])
        if s.left.k == "Call" and s.left.low == "option" and s.left.args and (const(s.left.args[0]) in (4,) or re.search(r"(?i)sslerrorignore", show(s.left.args[0]))) and const(s.right) not in (0,):
            hit(r, "NET-02", s, p, show(s.left))
        if s.left.k == "Call" and s.left.low == "option" and s.left.args and (const(s.left.args[0]) == 9 or re.search(r"(?i)secureprotocols", show(s.left.args[0]))) and isinstance(const(s.right), int) and const(s.right) & 0xA8 | (const(s.right) & 0x200 if isinstance(const(s.right), int) else 0):
            hit(r, "NET-03", s, p, show(s.right))
        if s.left.k == "Field" and s.left.low == "servercertificatevalidationcallback" and re.search(r"(?i)true\s*$|function\([^)]*\)\s*true", "\n".join(u.lines[s.line - 1:s.end]).strip()):
            hit(r, "NET-02", s, p)
        if s.left.k == "Field" and s.left.low == "securityprotocol" and re.search(r"(?i)\b(ssl3|tls|tls11)\b", show(s.right)) and not re.search(r"(?i)tls12|tls13", show(s.right)):
            hit(r, "NET-03", s, p, show(s.right))
        if s.left.k == "Field" and s.left.low == "enablessl" and const(s.right) is False:
            hit(r, "NET-09", s, p)
    for e in calls(p, "setoption"):
        if len(e.args) == 2 and const(e.args[0]) == 2 and const(e.args[1]) not in (0, None):
            hit(r, "NET-02", e, p, show(e))
    for e in calls(p, "send"):
        if e.target is not None and (HTTP_OBJECTS.match(kind(e.target)) or http) and not u.net:
            if not re.search(r"(?i)settimeouts|\.timeout|waitforresponse", text):
                hit(r, "NET-04", e, p, show(e.target))
    for n in nodes(p, "Field", "Call"):
        if n.low in ("responsetext", "responsebody", "responsexml", "responsestream") and not re.search(r"(?i)\.status\b", text):
            hit(r, "NET-05", n, p, show(n), once=("status", p.low))
    if re.search(r"_connectionrequest$", p.low):
        for e in calls(p, "accept"):
            if not re.search(r"(?i)remotehostip|remotehost\b", text):
                hit(r, "NET-06", e, p, show(e))
    for e in calls(p, "accepttcpclient", "acceptsocket"):
        if not re.search(r"(?i)remoteendpoint|authenticat", text):
            hit(r, "NET-06", e, p, show(e))
    arrives = re.search(r"_(dataarrival|oncomm|datareceived)$", p.low) or any(re.search(r"(?i)\.datareceived$", h) for h in p.handles)
    if arrives and not re.search(r"(?i)\b(\w+)\s*=\s*\1\s*(&|\+)|&=|\.append|redim\s+preserve|readline", text):
        got = [n for n in nodes(p, "Call") if n.low in ("getdata", "readexisting", "read")] + [n for n in nodes(p, "Field") if n.low == "input"]
        if got:
            hit(r, "NET-07", got[0], p, show(got[0]))
    if re.search(r"(?i)smtpserver\b", text) and re.search(r"(?i)sendpassword|smtpauthenticate", text) and not re.search(r"(?i)smtpusessl\"?\s*\)\s*(\.value)?\s*=\s*(true|1)", text):
        n = next(k for k, s in enumerate(u.lines[p.line - 1:p.end], p.line) if re.search(r"(?i)sendpassword|smtpauthenticate", s))
        hit(r, "NET-09", n, p)


# web pages
def web(r, u, t, p, project):
    if u.page not in ASPISH and not (u.net and re.search(r"(?i)\b(response|request)\.", text_of(p))):
        return
    text = text_of(p)
    for e in nodes(p, "Call"):
        tn = name_of(e.target) if e.target is not None else ""
        a = e.args[0] if e.args else None
        response = tn in ("response", "httpcontext.current.response", "context.response", "me.response")
        if response and e.low in ("write", "output") and a is not None:
            bad = [x for x in joined(a) if outside(x) & {WEB, BASE, FILE, NET_} and "html" not in val(x).flags]
            if bad:
                hit(r, "WEB-01", e, p, show(bad[0]))
            if re.search(r"(?i)\berr\.description|\bex\w*\.(message|tostring|stacktrace)", show(a, 300)):
                hit(r, "WEB-07", e, p, show(a))
        if response and e.low == "redirect" and a is not None:
            if pat(a).startswith("\0") and outside(a) & {WEB, BASE}:
                hit(r, "WEB-05", e, p, show(a))
            if len(e.args) > 1 and const(e.args[1]) is False and after(p, e) and not re.search(r"(?i)completerequest", text):
                hit(r, "WEB-14", e, p, show(e))
        if response and e.low in ("addheader", "appendheader") and len(e.args) > 1:
            if any(outside(x) & {WEB} for x in joined(e.args[1])) and not re.search(r"(?i)replace\([^)]*vb(crlf|cr|lf)", text):
                hit(r, "WEB-10", e, p, show(e))
            if isinstance(const(a), str) and const(a).lower() == "access-control-allow-origin" and const(e.args[1]) == "*":
                hit(r, "WEB-16", e, p)
        if tn == "server" and e.low in ("execute", "transfer") and a is not None and outside(a):
            hit(r, "WEB-11", e, p, show(e))
        if e.low == "binaryread" and a is not None and re.search(r"(?i)totalbytes", show(a)) and not re.search(r"(?i)totalbytes\s*(>|<)", text):
            hit(r, "WEB-15", e, p, show(e))
        if u.page == "asp" and e.target is None and e.low == "request" and a is not None:
            hit(r, "WEB-02", e, p, show(e), once=("request", show(a).lower()))
    for s in nodes(p, "Assign"):
        x = s.left
        if x.k == "Call" and x.low == "cookies" and re.search(r"(?i)sess|user|auth|token|login|pass", show(x)) and not re.search(r"(?i)\.secure\s*=\s*true", text):
            hit(r, "WEB-09", s, p, show(x))
        if x.k == "Call" and x.target is None and x.low == "application" and not re.search(r"(?i)application\.lock\b", text) or x.k == "Call" and x.target is None and x.low in ("application", "session") and s.set:
            hit(r, "WEB-12", s, p, show(x))
        if x.k == "Call" and x.target is None and x.low == "session" and x.args and isinstance(const(x.args[0]), str) and re.search(r"(?i)user|login|auth", const(x.args[0])) and const(s.right) != "" and not any(re.search(r"(?i)session\.abandon", whole(y)) for y in project.units):
            hit(r, "WEB-06", s, p, show(x), once="session")
        if x.k == "Field" and x.low == "scripttimeout" and isinstance(const(s.right), int) and const(s.right) > 600:
            hit(r, "WEB-15", s, p, f"{const(s.right)} seconds")
        if x.k == "Field" and x.low in ("to", "subject", "cc", "bcc", "from") and any(outside(y) & {WEB} for y in joined(s.right)) and not re.search(r"(?i)replace\([^)]*vb(crlf|cr|lf)", text):
            hit(r, "WEB-10", s, p, show(x))
        if u.net and x.k == "Field" and x.low in ("text", "innerhtml") and re.search(r"(?i)^(me\.)?(lbl|lit|label|literal)\w*$|innerhtml$", show(x.target) if x.low == "text" else show(x)) and any(outside(y) & {WEB, BASE} and "html" not in val(y).flags for y in joined(s.right)):
            hit(r, "WEB-01", s, p, show(s.right))
    for s in nodes(p, "If"):
        if u.page == "asp" and re.search(r"(?i)session\s*\(\s*\"\w*(user|login|auth|id|role)", show(s.cond)) and s.other is None and not leaves(s.then) and any(n.k == "Call" and n.low == "write" for n in s.then.walk()) and not any(n.k == "Call" and n.low in ("redirect", "end", "transfer") for n in s.then.walk()):
            hit(r, "WEB-14", s, p, show(s.cond))


# scripts of Windows
def scripts(r, u, t, p, project):
    alone = u.dialect == "vbs" and u.page in ("", "script file") and u.path.lower().endswith((".vbs", ".wsf")) and not re.search(r"(?i)hmiruntime|smarttags|screenitems", whole(u))
    for e in nodes(p, "Call"):
        a = e.args[0] if e.args else None
        if e.low == "mapnetworkdrive" and len(e.args) > 4 and isinstance(const(e.args[4]), str) and const(e.args[4]) or e.low == "connectserver" and len(e.args) > 3 and isinstance(const(e.args[3]), str) and const(e.args[3]):
            hit(r, "WSH-04", e, p)
        if a is not None and command(e) is not None:
            q = pat(command(e))
            if re.search(r"(?i)\bnet\s+use\b.*(/user:\S+\s+[^\s\0*/]|\s[^\s/\\*:]{4,}\s+/user:)", q):
                hit(r, "WSH-04", e, p)
            if re.search(r"(?i)netsh\s+(adv)?firewall.*(off|allow|delete)|set-mppreference|disablerealtime|sc(\.exe)?\s+(stop|config|delete)\s|net\s+stop\s|bcdedit|reg(\.exe)?\s+add.*(enablelua|vbawarnings|accessvbom)", q):
                hit(r, "WSH-05", e, p, q.replace("\0", "...")[:80])
            if re.search(r"(?i)schtasks(\.exe)?\s+/create", q):
                hit(r, "WSH-10", e, p, q.replace("\0", "...")[:80])
        if e.low == "regwrite" and a is not None:
            if re.search(r"(?i)\\currentversion\\run", pat(a)):
                hit(r, "WSH-10", e, p, pat(a).replace("\0", "...")[:80])
            if re.search(r"(?i)enablelua|vbawarnings|accessvbom|disableantispyware|enablefirewall|\\policies\\", pat(a)):
                hit(r, "WSH-05", e, p, pat(a).replace("\0", "...")[:80])
            if SECRET.search(re.split(r"[\\/]", pat(a))[-1]):
                hit(r, "SEC-03", e, p)
        if e.low in ("copyfile", "copy", "createshortcut") and a is not None and re.search(r"(?i)specialfolders\(\"startup|\\startup\\", show(e, 400) + pat(a) + (pat(e.args[1]) if len(e.args) > 1 else "")):
            hit(r, "WSH-10", e, p, show(e))
        if e.low in ("execquery", "execnotificationquery", "get") and e.target is not None and a is not None and "wmi" in kind(e.target) + name_of(e.target) and any(outside(x) and not val(x).number for x in joined(a)):
            hit(r, "WSH-09", e, p, show(a))
        if alone and e.low in ("msgbox", "inputbox", "echo") and re.search(r"(?i)scheduled|nightly|every (night|day|hour)|task scheduler|backup job|unattended", "\n".join(u.lines)):
            hit(r, "WSH-07", e, p, show(e), once="waits")
    if u.dialect == "vbs":
        for lp in nodes(p, "Do"):
            endless = lp.cond is None or lp.cond.k == "Lit"
            if endless and any(n.k == "Call" and n.low in ("sleep", "nextevent") for n in lp.body.walk()) and not any(n.k in ("Exit",) or n.k == "Call" and n.low == "quit" for n in lp.body.walk()):
                hit(r, "WSH-08", lp, p)
    if alone and p.kind == "script" and not re.search(r"(?i)wscript\.quit", whole(u)):
        work = [e for q in u.procs for e in calls(q) if e.low in ("copyfile", "movefile", "deletefile", "run", "execute", "createtextfile", "opentextfile", "copyfolder", "send", "savetofile", "deletefolder", "regwrite")]
        if work:
            hit(r, "WSH-06", work[0], work[0].home, "no WScript.Quit with a number")


# secrets
def secret_value(r, u, name, v, line, p, rule="SEC-01"):
    if isinstance(v, str) and (SECRET.search(re.sub(r"^.*\.", "", name)) and not NOT_SECRET.match(v) and len(v) >= 3 and not (re.search(r"(?i)token$", name) and not re.search(r"\d", v)) and not re.search(r"(?i)caption|label|title|prompt|column|field|table|url|path|file|msg", name) or KEYLIKE.search(v)):
        hit(r, rule, line, p, f"{name} has a fixed value")
        return True
    return False


def secrets(r, u, t, p, project):
    for s in nodes(p, "Assign"):
        if s.op == "=":
            v = const(s.right) if s.right.k == "Lit" or s.right.k == "Bin" else None
            name = show(s.left)
            if s.left.k == "Call" and s.left.args and isinstance(const(s.left.args[0]), str):
                name = const(s.left.args[0]).rsplit("/", 1)[-1]
                if name.lower() == "sendpassword" and isinstance(v, str) and v:
                    hit(r, "SEC-01", s, p, "password of the mail server")
                    continue
            secret_value(r, u, name, v, s.line, p)
        if s.left.k in ("Call", "Field") and re.search(r"(?i)\b(range|cells|worksheets|sheets)\b", show(s.left)) and s.right.k in ("Name", "Field") and SECRET.search(s.right.name if s.right.k == "Name" or s.right.low not in ("text", "value") else getattr(s.right.target, "name", "")):
            hit(r, "SEC-03", s, p, show(s.left))
    for d in nodes(p, "Dim"):
        for v in d.vars:
            if v.init is not None and v.init.k == "Lit":
                secret_value(r, u, v.name, v.init.value, v.line, p)
    for n in nodes(p, "Lit"):
        if n.type == "String" and KEYLIKE.search(n.value):
            hit(r, "SEC-01", n, p, "key in the code")
    for e in nodes(p, "Call"):
        if e.low == "savesetting" and len(e.args) > 3 and isinstance(const(e.args[2]), str) and SECRET.search(const(e.args[2])) or real_name(e).startswith("writeprivateprofilestring") and len(e.args) > 1 and isinstance(const(e.args[1]), str) and SECRET.search(const(e.args[1])):
            hit(r, "SEC-03", e, p)
        if e.low == "sendkeys" and any(SECRET.search(getattr(n, "name", "")) for a in e.args for n in a.walk() if n.k in ("Name", "Field")):
            hit(r, "SEC-05", e, p)
    code = text_of(p)
    if re.search(r"(?i)crypt|cipher|scramble|encode|decode|obfus|passw|pwd", p.name + " " + " ".join(v.name for v in p.params)):
        for lp in nodes(p, "For", "Do"):
            for b in lp.body.walk():
                if b.k == "Call" and b.low in ("chr", "chrw") and any(n.k == "Bin" and n.op in ("xor", "+", "-") for a in b.args for n in a.walk()) and re.search(r"(?i)\basc[w]?\$?\(", code) and not re.search(r"(?i)base64|hex|\burl", p.name):
                    hit(r, "SEC-04", b, p, show(b), once=("own", p.low))


# logins
PASS = re.compile(r"(?i)pass(w|wort|word|code|phrase)|pwd|kennwort|\bpin\b|pincode")


def logins(r, u, t, p, project):
    text = text_of(p)
    tests = []
    for b in nodes(p, "Bin"):
        if b.op not in ("=", "<>") or b.up is not None and b.up.k == "Assign" and b.up.right is b and False:
            continue
        for a, c in ((b.l, b.r), (b.r, b.l)):
            n = show(a, 200)
            if not PASS.search(n) or a.k == "Lit":
                continue
            v = const(c)
            if c.k in ("Lit", "Name") and isinstance(v, (str, int)) and not isinstance(v, bool) and v not in ("", 0) and not isinstance(v, bool):
                hit(r, "ACC-01", b, p, n)
                tests.append(b)
            elif val(c) is not None and val(c).taint & {BASE, CELL} and not re.search(r"(?i)hash", show(b, 300)):
                hit(r, "ACC-05", b, p, n)
                tests.append(b)
            elif PASS.search(show(c)):
                continue
            else:
                continue
            if u.options.get("compare") == "text" or re.search(r"(?i)\b(ucase|lcase|toupper|tolower)\b", show(b, 300)):
                hit(r, "ACC-07", b, p, show(a))
            break
    if tests and not re.search(r"(?i)tries|attempt|fail(ed|s|count)|count|lock(ed|out)|versuch", text):
        hit(r, "ACC-04", p.line if p.kind != "script" else tests[0], p)
    weak = {"username", "userdomain", "computername"}
    for e in nodes(p, "Call", "Field", "Name"):
        who = e.k == "Call" and e.low == "environ" and e.args and isinstance(const(e.args[0]), str) and const(e.args[0]).lower() in weak or e.k in ("Field", "Call") and e.low == "username" and name_of(getattr(e, "target", None)) == "application" or e.k == "Call" and e.low == "servervariables" and e.args and isinstance(const(e.args[0]), str) and const(e.args[0]).lower() in ("remote_addr", "http_x_forwarded_for", "http_referer")
        if not who:
            continue
        up = next((x for x in ups(e) if x.k in ("Bin", "Select", "Assign", "Expr", "Case")), None)
        s = statement(e)
        decides = up is not None and (up.k == "Bin" and up.op in ("=", "<>", "like") and const(up.l) not in ("", 0) and const(up.r) not in ("", 0) or up.k == "Select") or s.k == "Assign" and s.left.k == "Name" and any(b.op in ("=", "<>") and s.left.low in (name_of(b.l), name_of(b.r)) for b in nodes(p, "Bin"))
        if decides:
            hit(r, "ACC-03", e, p, show(e))
    if re.search(r"(?i)^(\w*login|auth\w*|check(pass|user|right|access|login|perm)\w*|is(allowed|admin|authori[sz]ed)\w*|has(right|access|perm)\w*|verify(user|pass)\w*)$", p.name) and p.kind.startswith("function") and not u.net:
        yes = [s for s in assigns(p, p.low) if const(s.right) is True]
        for s in nodes(p, "OnError"):
            if s.what == "next" and yes:
                hit(r, "ACC-06", s, p, f"{p.name} goes on after an error")
                break
        else:
            for lab in nodes(p, "Label"):
                if getattr(lab, "handler", False) and any(s in yes for s in region(p, lab)):
                    hit(r, "ACC-06", lab, p, "the handler lets the user in")
    if t.kind in ("form", "document") or "form" in " ".join(t.inherits).lower():
        for s in nodes(p, "If"):
            if not re.search(r"(?i)level|admin|role|right|operator|supervisor", show(s.cond)):
                continue
            for x in s.walk():
                if x.k == "Assign" and x.left.k == "Field" and x.left.low in ("visible", "enabled") and x.left.target is not None:
                    c = name_of(x.left.target).split(".")[-1]
                    q = t.proc(c + "_click")
                    if q is not None and q.body is not None and not re.search(r"(?i)level|admin|role|right|supervisor|isallowed|access", text_of(q)):
                        hit(r, "ACC-02", x, p, f"{q.name} does not check it", [c])


# cryptography
def crypto(r, u, t, p, project):
    weak = re.compile(r"(?i)(^|\.)(md5|sha1|des|rc2|rc4|tripledes|hmacmd5)(cryptoserviceprovider|managed|cng)?$|^capicom\.")
    for e in nodes(p, "New"):
        if weak.search(base_type(e.tname)):
            hit(r, "CRY-01", e, p, e.tname)
    for e in nodes(p, "Call"):
        c = const(e.args[0]) if e.args else None
        if e.low == "createobject" and isinstance(c, str) and weak.search(c):
            hit(r, "CRY-01", e, p, c)
        if e.low in ("create", "hashdata") and weak.search(name_of(e.target).rsplit(".", 1)[-1] if e.target is not None else ""):
            hit(r, "CRY-01", e, p, show(e))
        if e.low in ("computehash", "computehash_2", "hashdata") and any(PASS.search(show(a, 300)) for a in e.args):
            hit(r, "CRY-06", e, p, show(e))
    for s in nodes(p, "Assign"):
        if s.left.k == "Field" and s.left.low in ("key", "iv") and s.left.target is not None:
            x = s.right
            fixed = x.k == "Call" and x.low == "getbytes" and x.args and isinstance(const(x.args[0]), str) or x.k == "New" and x.init is not None and x.init.k == "Array" and x.init.items and all(i.k == "Lit" for i in x.init.items) or x.k == "Lit" and isinstance(x.value, str)
            if fixed and re.search(r"(?i)aes|des|rijndael|cipher|crypt|hmac|provider|alg", kind(s.left.target) + name_of(s.left.target)):
                hit(r, "CRY-02", s, p)
        if s.left.k == "Field" and s.left.low == "mode" and re.search(r"(?i)ciphermode\.ecb", show(s.right)):
            hit(r, "CRY-05", s, p)
        if s.left.k in ("Name", "Field") and re.search(r"(?i)token|passw|pwd|otp|session_?id|secret|key$|^pin", s.left.name) or s.left.k == "Name" and s.left.low == p.low and re.search(r"(?i)token|passw|pwd|otp|session|secret|key|pin", p.name):
            if any(n.k in ("Call", "Name") and (n.low == "rnd" or n.low == "next" and "random" in kind(n.target) + name_of(n.target)) for n in s.right.walk() if n.k != "Name" or n.low == "rnd"):
                hit(r, "CRY-03", s, p, show(s.right))
    for e in nodes(p, "New"):
        if base_type(e.tname) == "rfc2898derivebytes" and len(e.args) > 1 and re.search(r"(?i)getbytes\(\"", show(e.args[1])):
            hit(r, "CRY-02", e, p)
    if re.search(r"(?i)crc|checksum", p.name) and re.search(r"(?i)tamper|manipulat|signature|licen[sc]e", "\n".join(u.lines[max(0, p.line - 4):p.end])):
        hit(r, "CRY-04", p.line, p, p.name)


# logs
def logs(r, u, t, p, project):
    text = text_of(p)
    for e in nodes(p, "Call", "File"):
        f = e.k == "File"
        if f and e.name not in ("print", "write"):
            continue
        out = f or e.low in ("print", "writeline", "write", "logevent", "msgbox", "echo", "appendalltext", "trace", "writeentry") and name_of(getattr(e, "target", None)) not in ("response",)
        own = not f and not re.search(r"(?i)(dia|cata|ana|back|pro)log$", e.name) and re.search(r"(?i)^(write|add|append)?_?log\w*$|^\w*log$", e.name) and e.args
        if not out and not own:
            continue
        for a in e.args:
            for x in joined(a):
                n = x.name if x.k == "Name" else x.target.name if x.k == "Field" and x.low in ("text", "value") and getattr(x.target, "name", None) else x.name if x.k == "Field" else ""
                if n and SECRET.search(n) and x.k != "Lit" and not re.search(r"(?i)token$", n):
                    hit(r, "LOG-01", e, p, n)
        logfile = own or f and re.search(r"(?i)\blog", text) or not f and re.search(r"(?i)log|trace", show(e.target) if e.target is not None else "")
        if logfile and any(outside(x) & {WEB, NET_, HAND, ARGS} and not val(x).number for a in e.args for x in joined(a) if name_of(x) not in {v.low for v in p.params}) and not re.search(r"(?i)replace\w*\([^)]*vb(crlf|cr|lf|newline)", text):
            hit(r, "LOG-02", e, p, show(e) if not f else "")
    if re.search(r"(?i)^(write|add|append)?_?log\w*$|^\w+log$", p.name) and p.body is not None:
        w = [f for f in nodes(p, "File") if f.name == "open" and f.open == "append"]
        if w and not nodes(p, "OnError", "Try"):
            hit(r, "LOG-03", w[0], p, "an error here stops the caller")


assert PARAM and NUMERIC and is_event and news and loops
