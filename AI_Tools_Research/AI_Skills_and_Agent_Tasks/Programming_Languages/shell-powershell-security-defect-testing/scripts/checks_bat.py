"""Checks of batch files, from MS-DOS to Windows 11."""
import re

import batmodel
from look import inside, looks_secret, scope, ups

USER_DIR = re.compile(r"(?i)(%temp%|%tmp%|%userprofile%|%appdata%|%localappdata%|%public%|%programdata%|[a-z]:\\(users|temp|tmp|scripts?|tools|batch|programdata)\\)")
SYSTEM_VARS = {"errorlevel", "date", "time", "cd", "random", "path", "temp", "tmp", "computername", "username", "userprofile", "systemroot", "windir", "programfiles", "programfiles(x86)", "programdata", "appdata", "localappdata", "comspec", "systemdrive", "homedrive", "homepath", "public", "processor_architecture", "os", "number_of_processors", "pathext", "userdomain", "allusersprofile", "commonprogramfiles", "cmdcmdline", "logonserver", "sessionname", "processor_architew6432", "programw6432", "highestnumanodenumber", "prompt"}
RISKY = {"copy", "xcopy", "robocopy", "move", "del", "erase", "net", "sc", "reg", "msiexec", "sqlcmd", "osql", "bcp", "schtasks", "netsh", "ren", "rename", "format", "diskpart", "ftp", "7z", "expand", "regsvr32", "wusa", "dism", "icacls", "psexec"}
OWN = {"echo", "set", "if", "for", "goto", "call", "exit", "rem", "setlocal", "endlocal", "shift", "pause", "cls", "title", "color", "cd", "chdir", "pushd", "popd", "md", "mkdir", "rd", "rmdir", "del", "erase", "copy", "move", "ren", "rename", "type", "ver", "vol", "date", "time", "path", "prompt", "start", "assoc", "ftype", "break", "verify", "dir", "mklink"}


class Ctx:
    def __init__(self, r, u):
        self.r, self.u, self.calls, self.src = r, u, u.calls, u.source
        self.nodes = {}
        for n in u.body.walk():
            self.nodes.setdefault(n.k, []).append(n)
        self.whole = u.facts.get("origin") in (None, "file")
        self.sets = {}
        for c in self.calls:
            if c.name == "set":
                t = c.tail
                m = re.match(r'(?i)/p\s+"?([^=]+)=(.*)', t)
                if m:
                    self.sets.setdefault(m[1].strip().lower(), []).append((c, "ask", m[2]))
                    continue
                m = re.match(r'(?i)/a\s+"?(.*)', t)
                if m:
                    for g in re.finditer(r"([A-Za-z_][\w.]*)\s*(?:[-+*/%&|^]|<<|>>)?=", m[1]):
                        self.sets.setdefault(g[1].lower(), []).append((c, "number", m[1]))
                    continue
                m = re.match(r'"?([^="]+)=(.*?)"?\s*$', t)
                if m:
                    self.sets.setdefault(m[1].strip().lower(), []).append((c, "set", m[2]))
        for n in self.nodes.get("For", ()):
            pass
        self.high = bool(re.search(r"(?i)net session|openfiles|fsutil|runas|sc (create|config|stop|start)|/ru\s+system|HKLM|bcdedit|%systemroot%|administrator", self.src))

    def hit(self, rule, n, note="", names=(), once=None):
        line = n if isinstance(n, int) else n.line
        self.r.hit("SH-" + rule, line, scope(self.u, n) if not isinstance(n, int) else None, note, names, once=once)

    def kind(self, k):
        return self.nodes.get(k, ())

    def of(self, *names):
        return [c for c in self.calls if c.name in names]

    def outside(self, ref, deep=0):
        """Where a value comes from: argument, keyboard, file, or nothing."""
        if ref.kind == "arg":
            return "" if ref.name == "0" else "arguments"
        if ref.kind == "loop":
            return ""
        for c, how, text in self.sets.get(ref.low, ()):
            if how == "ask":
                return "keyboard"
            if how == "set" and deep < 3:
                f = inside(c.node, "For")
                got = [self.outside(q, deep + 1) for q in batmodel.refs(text) if q.low != ref.low]
                got = [g for g in got if g]
                if got:
                    return got[0]
                if f is not None and f.how == "/f" and any(q.kind == "loop" for q in batmodel.refs(text)) and not re.match(r"['`\"]", f.items):
                    return "file"
        return ""

    def asked(self, low, line):
        n = re.escape(low)
        for i, row in enumerate(self.u.source.split("\n"), 1):
            if i >= line + 0 and line and i > line:
                break
            if re.search(r"(?i)if\s+(/i\s+)?(not\s+)?(defined\s+" + n + r"\b|\"?[%!]" + n + r"[%!]\"?\s*==\s*(\"\"|\"?$)|\"\"\s*==\s*\"[%!]" + n + r"|exist\s+\"?[%!]" + n + r"\b)", row):
                return True
        return False


def run(r, u, p):
    if u.lang != "batch":
        return
    x = Ctx(r, u)
    x.elsewhere = p.bat_names - set(x.sets)
    x.started = p.started
    if x.whole:
        for why in u.problems[:1]:
            m = re.match(r"line (\d+): (.*)", why)
            if m and "{{" not in x.src:
                x.hit("ERR-21", int(m[1]), m[2])
    for part in (values, errors, flow, commands, rights, quality):
        part(x)


def names_of(text):
    return batmodel.refs(text)


def unquoted(refs):
    return [q for q in refs if not q.q]


def blocks(x):
    """What goes wrong inside of ( ), and !x! without the switch for it."""
    depth, rows = 0, x.src.split("\n")
    for n, row in enumerate(rows, x.u.body.line):
        s = re.sub(r"\^.|\"[^\"]*\"", "", row.strip())
        low = s.lower().lstrip("@")
        if depth > 0 and s.startswith("::"):
            after = next((r.strip() for r in rows[n - x.u.body.line + 1:] if r.strip()), "")
            if after.startswith(("::", ")")):               # one label with a command behind it does no harm
                x.hit("BAT-32", n, row.strip()[:60], once="BAT-32")
            continue
        if low.startswith(("rem ", "::")) or not s:
            continue
        if s.startswith(":") and not s.startswith("::"):
            depth = 0                                       # a label that others jump to stands outside
        if depth > 0 and re.match(r"echo[ .:(]", low) and ")" in s and not re.search(r"\)\s*(else\b.*)?$", s[s.rfind(")"):] if s.count(")") == 1 and "(" not in s else "x"):
            x.hit("BAT-33", n, row.strip()[:80], once="BAT-33")
            continue
        if low.startswith("echo") and depth > 0:
            continue
        depth = max(0, depth - (1 if re.match(r"\)", s) or s.endswith(")") and s.count(")") > s.count("(") else 0)) + (1 if s.endswith("(") else 0)
    if not re.search(r"(?i)enabledelayedexpansion|/v:on|delayedexpansion", x.src):
        names = {k for k in x.sets} | {"errorlevel"}
        for n, row in enumerate(x.src.split("\n"), x.u.body.line):
            m = None if re.match(r"(?i)\s*(@?rem\b|::)", row) else next((m for m in re.finditer(r"!(\w+)!", row) if m[1].lower() in names), None)
            if m:
                x.hit("BAT-31", n, m[0], once="BAT-31")
                break


def values(x):
    blocks(x)
    delayed = bool(re.search(r"(?i)enabledelayedexpansion|/v:on", x.src))
    for c in x.calls:
        t = c.node.tail_all if hasattr(c.node, "tail_all") else c.tail
        refs = names_of(t)
        if c.name in ("rem", "title", "color", "goto") or not refs or re.match(r"(?i)[%!]\w*(print|log|echo|msg)\w*[%!]$", c.node.name):
            continue
        for q in unquoted(refs):
            src = x.outside(q)
            if src and c.name not in ("echo", "set", "shift", "exit", "call", "if") and not re.match(r"%~?\w*0", q.text):
                if src == "arguments" and q.kind == "arg" and c.name not in OWN and False:
                    continue
                if src in ("keyboard", "file") or q.kind == "arg":
                    x.hit("BAT-01", c, f"{q.text} comes from: {src}", [q.name], once="BAT-01" + q.low)
                    break
            if src == "keyboard" and c.name in ("echo", "call"):
                x.hit("BAT-01", c, f"{q.text} comes from: {src}", [q.name], once="BAT-01" + q.low)
                break
        # paths without quotes
        if c.name in ("cd", "chdir", "copy", "xcopy", "move", "del", "erase", "md", "mkdir", "rd", "rmdir", "type", "call", "start", "pushd", "robocopy", "ren", "regsvr32") or c.name == "" or c.node.name.startswith("%"):
            for q in unquoted(refs):
                if q.kind in ("env", "late") and any(how == "set" and re.search(r"\S \S", text) for _, how, text in x.sets.get(q.low, ())) and t[q.end:q.end + 1] == "\\" or q.low in ("programfiles", "programfiles(x86)", "userprofile", "appdata", "localappdata", "allusersprofile", "commonprogramfiles", "homepath", "programw6432") or re.search(r"(?i)(dir|path|folder|file|home|root|dest|src|source|target)$", q.name) and q.kind in ("env", "late") and q.low not in ("path", "windir") and any(how == "set" and re.search(r"\s\S|%~dp0|%cd%|programfiles|userprofile", text, re.I) for _, how, text in x.sets.get(q.low, ())) or q.kind == "arg" and q.text.lower() == "%~dp0" and c.name not in ("cd", "chdir", "pushd"):
                    if c.name in ("cd", "chdir") and not re.search(r"[&()]", t):
                        continue
                    if not x.outside(q) or q.kind == "arg":
                        x.hit("BAT-09", c, f"{q.text} is not in quotes", [q.name], once="BAT-09")
                        break
    # %x% in brackets
    for n in x.kind("Group"):
        if inside(n, "Group") is not None:
            continue
        inner = [c for c in x.calls if any(up is n for up in ups(c.node))]
        set_here = {}
        for c in inner:
            if c.name == "set":
                m = re.match(r'(?i)(?:/[ap]\s+)?"?([A-Za-z_]\w*)\s*[-+*/]?=', c.tail)
                if m:
                    set_here.setdefault(m[1].lower(), c)
        # errorlevel too
        cmds = [c for c in inner if c.name not in ("echo", "set", "rem", "if")]
        for c in inner:
            for q in names_of(c.tail if c.name != "set" else re.sub(r"^[^=]*=", "", c.tail)):
                if q.kind == "env" and q.low in set_here and set_here[q.low].line < c.line and set_here[q.low] is not c:
                    x.hit("BAT-03", c, f"{q.text} was set in line {set_here[q.low].line} of the same block", [q.name], once="BAT-03" + q.low)
        for f in [m for m in x.kind("If") if any(up is n for up in ups(m))]:
            for q in names_of(f.cond.raw):
                if q.kind == "env" and q.low in set_here and set_here[q.low].line < f.line:
                    x.hit("BAT-03", f, f"{q.text} was set in line {set_here[q.low].line} of the same block", [q.name], once="BAT-03" + q.low)
                elif q.kind == "env" and q.low == "errorlevel" and any(c.line < f.line and c.line > n.line for c in cmds):
                    x.hit("BAT-03", f, "%errorlevel% is that from before the block", once="BAT-03errorlevel")
    for n in x.kind("If"):
        c = n.cond
        if c.kind == "errorlevel" and c.a == "0" and not c.neg:
            x.hit("BAT-05", n, "if errorlevel 0")
        if c.kind == "compare":
            for side in (c.a, c.b):
                q = next((q for q in names_of(side) if not q.q), None)
                if q is not None and side.strip() == q.text and q.low not in SYSTEM_VARS and q.low not in x.elsewhere and q.kind in ("arg", "env") and not x.asked(q.low, n.line) and not any(how == "number" for _, how, _ in x.sets.get(q.low, ())):
                    vals = x.sets.get(q.low, ())
                    if vals and all(how == "set" and re.fullmatch(r"[^\s%!]+", text) for _, how, text in vals) and not inside(vals[0][0].node, "If"):
                        continue
                    x.hit("BAT-10", n, f"{q.text} can be empty", [q.name], once="BAT-10" + q.low)
                    break
    for c in x.of("set"):
        t = c.tail
        if re.match(r"(?i)/[ap]", t):
            m = re.match(r"(?i)/a\s+(.*)", t)
            if m:
                for q in names_of(m[1]) + []:
                    if any(how == "set" and re.search(r"(?i)%(date|time):~", text) for _, how, text in x.sets.get(q.low, ())) and not re.search(r"1%" + re.escape(q.name) + r"%\s*-\s*10", m[1]) or q.low in ("date", "time"):
                        x.hit("BAT-12", c, f"{q.text} can be 08 or 09", [q.name])
                        break
                if re.search(r"(?<![\w.])0[89]\b", m[1]):
                    x.hit("BAT-12", c, c.node.text[:60])
            continue
        m = re.match(r"([A-Za-z_]\w*)(\s+)=(\s*)(.*)", t)
        if m:
            name = m[1].lower()
            if re.search(r"(?i)[%!]" + re.escape(name) + r"[%!:]", x.src):
                x.hit("BAT-11", c, f"makes a variable named \"{m[1]} \"", [m[1]])
    for m in re.finditer(r"(?i)%(date|time):~[-\d,]+%", x.src):
        line = x.src.count("\n", 0, m.start()) + x.u.body.line
        c = next((c for c in x.calls if c.line == line and c.name != "echo"), None)
        if c is not None:
            x.hit("BAT-08", c, m[0], once="BAT-08")
    for m in re.finditer(r"(?im)^\s*(?:set\s+\"?\w+=|for /f[^\n]*in\s*\()[^\n]*%(date|time)%", x.src):
        line = x.src.count("\n", 0, m.start()) + x.u.body.line
        c = next((c for c in x.calls if c.line >= line), None)
        if c is not None and ("for" in m[0].lower() or re.search(r"(?i)file|log|name|dir|stamp", m[0])):
            x.hit("BAT-08", c if c.line == line else line, m[0].strip()[:60], once="BAT-08")
    for n in x.kind("For"):
        if n.how == "/f" and not re.match(r"['`]", n.items) and n.inner is None and re.search(r"(?i)\.(txt|csv|lst|ini|cfg|log|conf)\b|%\w*file\w*%", n.items) and not (n.items.startswith('"') and "usebackq" not in n.opts.lower()):
            if not re.search(r"(?i)delims=|tokens=", n.opts) and re.search(r"%%" + re.escape(n.var), " ".join(c.node.text for c in x.calls if any(up is n for up in ups(c.node)))):
                x.hit("BAT-23", n, f"over {n.items}")
        if delayed and n.how in ("", "/r") and re.search(r"[*?]", n.items) and re.search(r"(?i)setlocal\s+.*enabledelayedexpansion", x.src[:sum(len(s) + 1 for s in x.src.split(chr(10))[:n.line])]):
            use = [c for c in x.calls if any(up is n for up in ups(c.node)) and re.search(r"%%~?\w*" + re.escape(n.var), c.node.text) and c.name in ("copy", "move", "del", "ren", "rename", "set", "xcopy", "call")]
            if use:
                x.hit("BAT-29", n, f"%%{n.var} in line {use[0].line}", once="BAT-29")


def errors(x):
    calls = x.calls
    flat = [c for c in calls]
    looked = {n.line for n in x.kind("If") if n.cond.kind == "errorlevel" or "errorlevel" in n.cond.raw.lower()}
    any_ = bool(looked) or bool(re.search(r"(?i)\|\||&&", x.src))
    important = [c for c in flat if c.name in ("copy", "xcopy", "move", "net", "sc", "msiexec", "sqlcmd", "osql", "bcp", "ftp", "7z", "dism", "regsvr32", "reg", "schtasks") and not (c.name == "net" and re.match(r"(?i)(session|config|user\s*$)", c.tail)) and not (c.name in ("sc", "reg", "schtasks") and re.match(r"(?i)/?(query|qc)", c.tail))]
    for i, c in enumerate(flat):
        if c not in important or c.node.up is None or c.node.up.k not in ("Block",):
            continue
        rows = c.node.up.stmts
        k = next((j for j, s in enumerate(rows) if s is c.node), None)
        if k is None or k + 1 >= len(rows):
            continue
        near = [s for s in rows[k + 1:k + 3] if s.k == "If" and ("errorlevel" in s.cond.raw.lower() or s.cond.kind == "errorlevel")]
        if near:
            continue
        nxt = rows[k + 1]
        if nxt.k == "Cmd":
            srcs = {w.strip('"').lower() for w in c.args if len(w) > 3 and not w.startswith("/")}
            hit = [w for w in re.findall(r'"[^"]*"|\S+', nxt.tail) if w.strip('"').lower() in srcs]
            if nxt.low in ("del", "erase", "rd", "rmdir") and hit or nxt.low in ("net", "sc") and re.match(r"(?i)start", nxt.tail) and c.name in ("copy", "xcopy", "move", "msiexec"):
                x.hit("BAT-04", c, f"line {nxt.line} goes on with {nxt.low}")
    if x.whole and important and not any_ and len(important) >= 3 and not re.search(r"(?i)errorlevel", x.src):
        x.hit("BAT-04", important[0], f"{len(important)} such commands, and nothing in this file asks for errorlevel", once="BAT-04all")
    last = next((s for s in reversed(x.u.body.stmts) if s.k == "Cmd"), None)
    if x.whole and last is not None and last.low == "exit" and re.fullmatch(r"(?i)(/b\s*)?0", last.tail.strip()) and important and not x.u.labels and "errorlevel" not in x.src.lower():
        x.hit("BAT-06", last, f"the result of {important[-1].name} in line {important[-1].line} is lost")
    for c in calls:
        outs = " ".join(f"{r.fd}{r.op}{r.to}" for r in c.redirs).lower()
        if ("2>nul" in outs or ">nul" in outs and "2>&1" in outs) and c.name in ("copy", "xcopy", "move", "sqlcmd", "sc", "net", "msiexec", "reg", "schtasks", "7z", "ftp") and not re.match(r"(?i)/?(query|stop|delete|session|use\s+\S+\s+/d)", c.tail):
            up = c.node.up
            rows = up.stmts if up is not None and up.k == "Block" else []
            k = next((j for j, s in enumerate(rows) if s is c.node), None)
            nxt = rows[k + 1] if k is not None and k + 1 < len(rows) else None
            if not (nxt is not None and nxt.k == "If" and "errorlevel" in nxt.cond.raw.lower()) and not (up is not None and up.k == "AndOr"):
                x.hit("BAT-15", c, c.node.text[:80], once="BAT-15" + c.name)
        if c.name == "taskkill" and re.search(r"(?i)/f\b", c.tail) and x.whole:
            if re.search(r"(?i)\b(sql|excel|scada|hmi|wincc|intouch|historian|server|plc|citect|ignition|kepware|factorytalk|view|java|node|w3wp|svc|service|client|\w*db)\w*(\.exe)?", c.tail) and not re.search(r"(?i)taskkill(?![^\n]*/f)[^\n]*" + re.escape((c.args[-1] if c.args else "").strip('"')), x.src):
                x.hit("BAT-25", c, c.node.text[:80])
        if c.name in ("ping", "timeout") and x.whole and (c.name == "timeout" or re.search(r"(?i)(127\.0\.0\.1|localhost)", c.tail) and re.search(r"(?i)-n\s+\d+", c.tail)):
            rows = c.node.up.stmts if c.node.up is not None and c.node.up.k == "Block" else []
            k = next((j for j, s in enumerate(rows) if s is c.node), None)
            if k:
                prev = rows[k - 1]
                if prev.k == "Cmd" and (prev.low == "start" or prev.low in ("net", "sc") and re.match(r"(?i)(start|stop)", prev.tail)) and k + 1 < len(rows) and rows[k + 1].k == "Cmd" and rows[k + 1].low not in ("exit", "echo", "goto"):
                    x.hit("BAT-26", c, f"after {prev.text[:50]}")
        if c.name in ("robocopy",) and re.search(r"(?i)/(mir|purge)\b", c.tail):
            src = c.args[0] if c.args else ""
            if not re.search(r"(?i)if\s+(not\s+)?exist\s+\"?" + re.escape(src.strip('"').rstrip("\\")), x.src):
                x.hit("BAT-28", c, f"{src} is not checked before")
        if c.name == "robocopy":
            f = next((n for n in x.kind("If") if n.line > c.line and n.line - c.line < 4 and n.cond.kind == "errorlevel" and n.cond.a == "1" or n.line > c.line and n.line - c.line < 4 and re.search(r"(?i)errorlevel%?\s*\"?\s*(neq|!=)\s*\"?0", n.cond.raw)), None)
            if f is not None:
                x.hit("BAT-28", f, "robocopy gives 1 to 7 when it copied something")
        if c.name in ("pause", "choice") and (x.u.facts.get("origin") == "task" or re.search(r"(?i)nightly|unattended|(run|started|called) by (the )?(task scheduler|scheduled task|schtasks|a task)|logon script|startup script", x.src[:800])) and not re.search(r"(?i)/t\b", c.tail):
            x.hit("BAT-24", c, c.node.text[:60], once="BAT-24")
        if c.name == "set" and re.match(r"(?i)/p\s", c.tail) and (x.u.facts.get("origin") in ("task", "github", "azure", "jenkins")):
            x.hit("BAT-24", c, c.node.text[:60], once="BAT-24")


def flow(x):
    u = x.u
    labels = u.labels
    if x.whole:
        for c in x.calls:
            m = re.match(r":?\s*([^\s:&|<>+]+)", c.tail) if c.name == "goto" else re.match(r":([^\s:&|<>+]+)", c.tail) if c.name == "call" and c.tail.startswith(":") else None
            if c.name.startswith("goto:"):
                m = re.match(r"goto:([^\s]+)", c.name)
            if m and "%" not in m[1] and "!" not in m[1] and m[1].lower() != "eof" and m[1].lower() not in labels:
                x.hit("BAT-13", c, f"there is no label :{m[1]}")
        subs = {re.match(r":([^\s:&|<>+]+)", c.tail)[1].lower() for c in x.calls if c.name == "call" and re.match(r":[^\s:&|<>+]+", c.tail)}
        gotos = {re.match(r":?\s*([^\s:&|<>+]+)", c.tail)[1].lower() for c in x.calls if c.name == "goto" and re.match(r":?\s*[^\s:&|<>+]+", c.tail)}
        rows = u.body.stmts
        for i, s in enumerate(rows):
            if s.k == "Label" and s.name.lower() in subs and s.name.lower() not in gotos and i:
                prev = rows[i - 1]
                if ends(prev):
                    continue
                x.hit("BAT-13", s, f"line {prev.line} runs on into :{s.name}", [s.name])
                break
        for c in x.calls:
            low = (c.node.name or "").lower()
            if low.endswith((".bat", ".cmd")) and c.name != "call" and c.node.up is not None and c.node.up.k in ("Block",) and c.node.home is None or low in ("npm", "yarn", "mvn", "gradle", "gradlew", "npx") and c.node.up is not None and c.node.up.k == "Block":
                after = c.node.up.stmts
                k = next((i for i, s in enumerate(after) if s is c.node), 0)
                if k + 1 < len(after) and after[k + 1].k != "Label" and not (after[k + 1].k == "Cmd" and after[k + 1].low == "exit"):
                    x.hit("BAT-07", c, f"line {after[k + 1].line} never runs")
        for i, s in enumerate(rows):
            if s.k != "Label":
                continue
            end = next((j for j in range(i + 1, len(rows)) if rows[j].k == "Label"), len(rows))
            part = rows[i + 1:end]
            back = [c for c in x.calls if c.name == "goto" and re.match(r":?\s*" + re.escape(s.name) + r"\s*$", c.tail, re.I) and any(q is c.node or c.node in list(q.walk()) for q in part)]
            if back:
                t = "\n".join(x.src.split("\n")[s.line - 1:part[-1].end if part else s.line])
                if not re.search(r"(?i)\btimeout\b|\bping\b|\bchoice\b|\bpause\b|set\s+/p|set\s+/a|\bshift\b|sleep|waitfor|start\s+/w|\bsort\b", t) and re.search(r"(?i)\b(tasklist|sc\s+query|if\s+(not\s+)?exist|net\s+use|curl|copy)\b", t):
                    x.hit("BAT-14", back[0], f"back to :{s.name} without a pause or a number of tries")
        sets = [c for c in x.of("set") if not re.match(r"(?i)/p|\"?(path|path\s)", c.tail) and c.tail] + [c for c in x.of("cd", "chdir") if c.tail and "%~dp0" not in c.tail.lower()]
        if len(sets) >= 3 and not re.search(r"(?i)\bsetlocal\b", x.src) and not re.search(r"(?i)(env|vars|config|settings|setup|set_?\w*path|activate|profile|init)\w*\.(bat|cmd)$", u.path) and u.path.lower().rsplit("/", 1)[-1] in getattr(x, "started", ()) and not re.search(r"(?i)(^|[/_-])lib([/_.-]|$)", u.path):
            x.hit("BAT-22", sets[0], "another file starts this one", once="BAT-22")
        elif len(sets) >= 8 and not re.search(r"(?i)\bsetlocal\b", x.src) and not re.search(r"(?i)(env|vars|config|settings|setup|activate|profile|init)\w*\.(bat|cmd)$", u.path):
            x.hit("BAT-22", sets[0], f"{len(sets)} values stay in the window or in the file that started this one", once="BAT-22")
        if not re.search(r"(?i)(cd|chdir|pushd)\s+(/d\s+)?\"?%~dp0|%~dp0", x.src):
            c = next((c for c in x.calls if c.name in ("copy", "xcopy", "move", "del", "sqlcmd", "call", "start", "type", "regsvr32", "msiexec") and any(re.fullmatch(r'"?(\.\\|\.\.\\)?[\w -]+(\\[\w -]+)*\.(txt|csv|ini|sql|exe|cmd|bat|dll|msi|xml|cfg|json|log)"?', w) for w in c.args if not w.startswith(("/", ":")))), None)
            if c is not None and not any(d.name in ("cd", "chdir", "pushd") and d.line < c.line for d in x.calls):
                x.hit("BAT-27", c, c.node.text[:80], once="BAT-27")


def ends(s):
    """Whether nothing runs behind this statement."""
    if s.k == "Cmd":
        return s.low == "exit" or s.low == "goto" or s.low.startswith("goto:") or s.low == "cmd" and False
    if s.k == "If":
        return s.other is not None and ends(s.body) and ends(s.other)
    if s.k == "Group":
        return bool(s.body.stmts) and ends(s.body.stmts[-1])
    if s.k == "Block":
        return bool(s.stmts) and ends(s.stmts[-1])
    if s.k == "AndOr":
        return ends(s.l) and ends(s.r)
    return False


def commands(x):
    for c in x.calls:
        t = c.tail
        low = t.lower()
        if c.name in ("del", "erase", "rd", "rmdir", "format"):
            deep = c.name in ("rd", "rmdir") and "/s" in low or c.name in ("del", "erase") and ("/s" in low or "*" in t) or c.name == "format"
            if not deep:
                continue
            for w in c.args:
                if w.startswith("/"):
                    continue
                q = next(iter(names_of(w)), None)
                if q is None or w.strip('"')[:len(q.text)] != q.text or q.low in SYSTEM_VARS or q.kind == "loop" or re.match(r"(?i)%~dp0", q.text):
                    continue
                rest = w.strip('"')[len(q.text):]
                if x.asked(q.low, c.line) or q.kind == "arg" and re.search(r'(?i)if\s+"?%~?1"?\s*==\s*("")?|if\s+"?%~?1', x.src):
                    continue
                rows = x.sets.get(q.low, ())
                fixed = rows and all(how == "set" and re.match(r"[^%!\s]", text) for _, how, text in rows)
                if fixed:
                    continue
                if re.match(r"\\", rest) or c.name == "format":
                    x.hit("BAT-02", c, f"without {q.text} the path is {rest or 'empty'}", [q.name])
                    break
        if c.name in ("certutil", "bitsadmin", "curl", "powershell", "wget") and re.search(r"(?i)-urlcache|/transfer|https?://", low):
            m = re.search(r"(?i)([\w%\\:.~!-]+\.(exe|msi|bat|cmd|ps1|zip|dll))\"?\s*(['\")]|$)", t)
            f = m[1] if m else ""
            if f and not re.search(r"(?i)-hashfile|Get-FileHash|Get-AuthenticodeSignature|sha256", x.src):
                rest = "\n".join(x.src.split("\n")[c.line - x.u.body.line + 1:])
                leaf = re.escape(re.split(r"[\\/]", f)[-1])
                if re.search(r"(?im)(^|[&(\s\"\\])" + leaf, rest) or re.search(r"(?i)start-process|invoke-expression|\biex\b", low):
                    x.hit("BAT-20", c, c.node.text[:90])
        # passwords
        m = None
        if c.name == "net":
            m = re.match(r"(?i)use\s+(?:\S+\s+)?\\\\\S+\s+(\S+)\s+/user|use\s+.*?/user:\S+\s+([^/\s]\S*)|user\s+\S+\s+([^/\s*]\S*)", t)
        elif c.name == "schtasks":
            m = re.search(r"(?i)/rp\s+(\S+)", t)
        elif c.name in ("sqlcmd", "osql", "bcp", "isql"):
            m = re.search(r"-P\s*(\S+)", t)
        elif c.name in ("psexec", "psexec64", "pskill", "psservice", "psshutdown"):
            m = re.search(r"\s-p\s+(\S+)", " " + t)
        elif c.name == "cmdkey":
            m = re.search(r"(?i)/pass:(\S+)", t)
        elif c.name in ("plink", "pscp", "psftp"):
            m = re.search(r"-pw\s+(\S+)", t)
        elif c.name == "sc":
            m = re.search(r"(?i)password=\s*(\S+)", t)
        if m:
            val = next(g for g in m.groups() if g).strip('"')
            if looks_secret(val) and "%" not in val and "!" not in val:
                x.hit("BAT-16", c, f"password of {c.name}")
            elif "%" in val and any(how == "set" and looks_secret(text.strip('"')) and "%" not in text for q in names_of(val) for _, how, text in x.sets.get(q.low, ())):
                x.hit("BAT-16", c, f"password of {c.name} stands in this file")
        if c.name == "set" and (m := re.match(r'"?(\w*(?:pass(?:word|wd)?|pwd|secret|token|apikey))=([^"]+)"?$', t, re.I)) and looks_secret(m[2].strip()) and "%" not in m[2]:
            x.hit("BAT-16", c, m[1])
        # old commands
        if c.name in ("wmic", "at", "xcacls", "cacls", "rcp", "rsh", "rexec", "ntbackup") or c.name == "net" and re.match(r"(?i)send\b", t):
            x.hit("BAT-21", c, c.name if c.name != "net" else "net send", once="BAT-21" + c.name)
        if c.name == "echo" and re.search(r"(?i)^\s*y\s*$", t) and c.node.up is not None and c.node.up.k == "Pipe" and re.match(r"(?i)plink|pscp|psftp", c.node.up.cmds[1].low if len(c.node.up.cmds) > 1 and c.node.up.cmds[1].k == "Cmd" else ""):
            x.hit("PSN-07", c, "the key of the server is taken without a look")


def rights(x):
    for c in x.calls:
        t, low = c.tail, c.tail.lower()
        if c.name == "schtasks" and "/create" in low and (re.search(r"(?i)/ru\s+\"?(nt authority\\)?system|/rl\s+highest", t)):
            m = re.search(r"(?i)/tr\s+(\"(?:\\\"|[^\"])*\"|\S+)", t)
            path = m[1] if m else ""
            for q in names_of(path):
                for _, how, text in x.sets.get(q.low, ()):
                    path += " " + text
            if USER_DIR.search(path) or "%~dp0" in path.lower():
                x.hit("BAT-17", c, path[:80])
        if c.name == "sc" and re.match(r"(?i)(\\\\\S+\s+)?(create|config)\b", t):
            m = re.search(r"(?i)binpath=\s*(\"[^\"]*\"|\S+)", t)
            if m and USER_DIR.search(m[1]):
                x.hit("BAT-17", c, m[1][:80])
        if c.name == "netsh" and re.search(r"(?i)advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(mode=)?disable", t) or c.name in ("sc", "net") and re.search(r"(?i)\b(stop|disabled|delete)\b", t) and re.search(r"(?i)\b(windefend|mpssvc|wscsvc|sense|wdnissvc|eventlog)\b", t) or c.name == "reg" and re.search(r"(?i)enablelua|disableantispyware|disablerealtimemonitoring|enablesmartscreen", t) and re.search(r"(?i)/d\s+\"?[01]", t) and re.match(r"(?i)add", t) and not re.search(r"(?i)enablelua.*/d\s+\"?1|disableanti.*/d\s+\"?0|enablesmart.*/d\s+\"?1", t) or c.name == "powershell" and re.search(r"(?i)Set-MpPreference\s+-Disable\w+\s+\$true", t):
            x.hit("BAT-19", c, c.node.text[:90])
        if c.name == "powershell" and re.search(r"(?i)Set-ExecutionPolicy\s+(-\w+\s+)?(bypass|unrestricted)", t) and "process" not in low:
            x.hit("PSR-01", c, c.node.text[:80])
        if c.name == "powershell" and re.search(r"(?i)-v(ersion)?\s+2\b", t):
            x.hit("PSO-01", c, c.node.text[:80])
        if c.name in ("powershell", "pwsh") and re.search(r"(?i)\s-e(nc?|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", " " + t):
            x.hit("PSC-10", c, "-EncodedCommand")
        if c.name == "net" and re.match(r"(?i)share\s", t) and re.search(r"(?i)/grant:\"?(everyone|jeder|authenticated users)\"?,\s*(full|change)", t) or c.name in ("icacls", "cacls", "xcacls") and re.search(r"(?i)(everyone|jeder|\*s-1-1-0|\busers\b|authenticated users)\"?:\"?(\([^)]*\))*\(?(f|m|c)\b", t):
            x.hit("BAT-30", c, c.node.text[:90])
        if x.high and x.whole and c.name not in OWN | RISKY and c.node.name and "\\" not in c.node.name and "/" not in c.node.name and "%" not in c.node.name and not c.name.startswith(("goto", "echo")) and c.node.name.lower().endswith(".exe") and not re.search(r"(?i)cd\s+/d|pushd", x.src):
            x.hit("BAT-18", c, c.node.name, once="BAT-18")


def quality(x):
    if not x.whole:
        return
    rows = [s for s in x.src.split("\n") if s.strip() and not re.match(r"(?i)\s*(rem\b|::)", s)]
    if len(rows) > 600:
        x.hit("QLT-02", 1, f"{len(rows)} lines")
    called = " ".join(c.node.text.lower() for c in x.calls if c.name in ("goto", "call") or c.name.startswith("goto"))
    for name, lab in x.u.labels.items():
        if x.u.body.stmts and not re.search(r"(?:^|[\s:])" + re.escape(name) + r"(?:\s|$|\))", called) and "%" not in called and lab is not x.u.body.stmts[0]:
            k = next((i for i, s in enumerate(x.u.body.stmts) if s is lab), 0)
            if k and ends(x.u.body.stmts[k - 1]) and k + 1 < len(x.u.body.stmts) and name != "eof":
                x.hit("QLT-03", lab, f"nothing leads to :{lab.name}")
