"""Checks of PowerShell: values, errors, code made from text, files, network, rights, remote sessions, endpoints, DSC and versions."""
import re

import look
from look import ARGS, BUILD, FILE, HAND, NAMES, NET, PARAM, STRONG, TAG, inside, later, looks_secret, pat, scope, secret_name, ups
from psmodel import show

AUTO = {"_", "psedition", "psitem", "args", "input", "matches", "error", "host", "pid", "home", "pshome", "psscriptroot", "pscommandpath", "myinvocation", "psboundparameters", "pscmdlet", "true", "false", "null", "lastexitcode", "?", "^", "$", "executioncontext", "psversiontable", "profile", "pwd", "shellid", "ofs", "psculture", "psuiculture", "stacktrace", "this", "sender", "eventargs", "event", "eventsubscriber", "sourceeventargs", "sourceargs", "foreach", "switch", "nestedpromptlevel", "consolefilename", "iswindows", "islinux", "ismacos", "iscoreclr", "erroractionpreference", "warningpreference", "verbosepreference", "debugpreference", "informationpreference", "progresspreference", "confirmpreference", "whatifpreference", "psdefaultparametervalues", "outputencoding", "maximumhistorycount", "psmoduleautoloadingpreference", "psnativecommandusependencyargumentpassing", "psnativecommanduseerroractionpreference", "psstyle", "using", "pseditor", "psise", "configurationdata", "allnodes", "node", "nodename", "selectednodes", "logcommandhealthevent", "psemailserver", "pssenderinfo", "pssessionoption", "formatenumerationlimit", "wsmancredential", "dscresource"}
READERS = {"get-content": FILE, "import-csv": FILE, "import-clixml": FILE, "select-string": FILE, "convertfrom-csv": None, "invoke-webrequest": NET, "invoke-restmethod": NET, "read-host": HAND, "invoke-sqlcmd": FILE, "get-childitem": NAMES, "get-clipboard": HAND, "import-powershelldatafile": FILE, "receive-job": None, "get-opctag": TAG, "read-s7": TAG, "get-modbusdata": TAG}
CAN_BE_EMPTY = {"get-aduser", "get-adcomputer", "get-adgroup", "get-process", "get-service", "get-childitem", "get-item", "get-itemproperty", "select-string", "where-object", "select-object", "get-ciminstance", "get-wmiobject", "get-content", "import-csv", "get-netadapter", "get-netipaddress", "get-scheduledtask", "get-vm", "get-disk", "get-volume", "get-package", "get-command", "get-module", "find-module", "get-localuser", "invoke-sqlcmd", "get-winevent", "get-eventlog", "invoke-restmethod", "get-mailbox", "get-hotfix", "get-physicaldisk", "get-pnpdevice", "get-printer"}
# cmdlets whose usual errors do not stop a script by themselves
GOES_ON = {"get-item", "get-childitem", "get-content", "remove-item", "copy-item", "move-item", "rename-item", "get-service", "stop-service", "start-service", "restart-service", "set-service", "get-process", "stop-process", "new-item", "get-itemproperty", "set-itemproperty", "new-itemproperty", "remove-itemproperty", "invoke-command", "new-pssession", "test-connection", "get-winevent", "import-module", "get-acl", "set-acl", "register-scheduledtask", "get-scheduledtask", "unregister-scheduledtask", "new-netfirewallrule", "set-content", "add-content", "get-ciminstance", "get-wmiobject", "copy-vmfile", "restart-computer", "stop-computer", "expand-archive", "set-netipaddress", "new-netipaddress"}
CHANGING = {"remove-item", "move-item", "copy-item", "set-content", "out-file", "new-item", "set-itemproperty", "new-itemproperty", "remove-itemproperty", "stop-service", "start-service", "restart-service", "set-service", "new-service", "stop-process", "start-process", "stop-computer", "restart-computer", "set-acl", "new-netfirewallrule", "set-netfirewallprofile", "register-scheduledtask", "invoke-webrequest", "expand-archive", "compress-archive", "set-date", "rename-item", "add-content", "rename-computer", "set-adaccountpassword", "remove-aduser", "set-aduser", "invoke-sqlcmd", "backup-sqldatabase", "restore-sqldatabase"}
NATIVE_OK = {"echo", "cmd", "net", "sc", "where", "find", "findstr", "ping", "ipconfig", "hostname", "whoami", "tree", "ver", "title", "color", "pause", "clear", "chcp", "systeminfo", "netstat", "tasklist", "query", "quser", "gpresult", "nslookup", "tracert", "route", "arp", "timeout"}
NATIVE = {"robocopy", "msiexec", "git", "docker", "dotnet", "msbuild", "npm", "python", "python3", "pip", "sqlcmd", "bcp", "schtasks", "reg", "regsvr32", "dism", "sfc", "bcdedit", "netsh", "icacls", "takeown", "7z", "7za", "tar", "curl", "ssh", "scp", "plink", "pscp", "winscp", "psexec", "cmake", "make", "nuget", "az", "aws", "kubectl", "helm", "terraform", "w32tm", "wevtutil", "xcopy", "certutil", "mosquitto_pub", "wmic", "choco", "winget", "vstest.console", "signtool", "chmod", "apt-get", "sudo", "psftp", "sqlpackage", "devenv", "mage"}


class Values:
    """Per file: what each variable is set to and where that comes from."""
    def __init__(self, u):
        self.u, self.sets, self.kinds, self.funcs = u, {}, {}, u.funcs
        src = u.source
        m = re.search(r"(?im)^\s*\$(?:global:|script:)?ErrorActionPreference\s*=\s*['\"]?(\w+|\[[^\]]*\]::(\w+))", src)
        self.eap = (m[2] or m[1]).lower() if m else ""
        if u.facts.get("origin") in ("github", "azure") and not self.eap:
            self.eap = "stop"
        self.strict = bool(re.search(r"(?i)Set-StrictMode", src))
        self.params = {}
        for n in u.body.walk():
            if n.k == "Assign":
                t = n.target
                for x in (t.items if t.k == "List" else [t]):
                    while x.k in ("Cast", "Paren") and x.x is not None:
                        x = x.x
                    if x.k == "Var":
                        self.sets.setdefault(x.low, []).append((n, n.value, "set" if n.op == "=" else "add", n.home))
                    elif x.k in ("Index", "Member") and base_var(x) is not None:
                        self.sets.setdefault(base_var(x).low, []).append((n, n.value, "part", n.home))
            elif n.k == "For" and n.target is not None and n.target.k == "Var":
                self.sets.setdefault(n.target.low, []).append((n, n.items, "for", n.home))
            elif n.k == "Param":
                self.params.setdefault((getattr(n.home, "name", None) if n.home is not None else None), {})[n.name.lower()] = n
                self.sets.setdefault(n.name.lower(), []).append((n, n.default, "param", n.home))
            elif n.k == "Step" and n.x.k == "Var":
                self.sets.setdefault(n.x.low, []).append((n, None, "step", n.home))
            elif n.k == "Cmd":
                c = n.name.lower() if n.name else ""
                if c in ("set-variable", "new-variable", "sv", "nv"):
                    for a in n.args:
                        if a.k in ("Word", "Str") and a.value:
                            self.sets.setdefault(a.value.lower(), []).append((n, None, "name", n.home))
                            break
                for i, a in enumerate(n.args):
                    if a.k == "ParamArg" and a.name.lower() in ("outvariable", "ov", "errorvariable", "ev", "pipelinevariable", "pv", "sessionvariable", "warningvariable", "informationvariable", "wv", "iv", "responseheadersvariable", "statuscodevariable") and (a.value is not None or i + 1 < len(n.args)):
                        w = a.value if a.value is not None else n.args[i + 1]
                        if w.k in ("Word", "Str") and w.value:
                            self.sets.setdefault(w.value.strip("+").lower(), []).append((n, None, "name", n.home))
            elif n.k == "Un" and False:
                pass
            elif n.k == "Cast" and n.type.name.lower() == "ref" and n.x.k == "Var":
                self.sets.setdefault(n.x.low, []).append((n, None, "name", n.home))
        self.calls = {}
        for c in u.calls:
            if c.name in self.funcs:
                self.calls.setdefault(c.name, []).append(c)
        for _ in range(6):
            before = {k: set(v) for k, v in self.kinds.items()}
            for name, rows in self.sets.items():
                k = self.kinds.setdefault(name, set())
                for node, value, how, home in rows:
                    if how == "param":
                        if home is None:
                            k.add(ARGS)
                        elif home.name.lower() in self.calls:
                            f = home
                            pos = next((i for i, p in enumerate(f.params) if p.name.lower() == name), None)
                            for c in self.calls[home.name.lower()]:
                                if name in c.params and c.params[name] is not None:
                                    k |= self.of(c.params[name])
                                elif pos is not None and pos < len(c.pos):
                                    k |= self.of(c.pos[pos])
                        else:
                            k.add(PARAM)
                    elif value is not None:
                        k |= self.of(value)
            if before == {k: set(v) for k, v in self.kinds.items()}:
                break

    def of(self, e):
        """Where the text of an expression can come from."""
        if e is None or isinstance(e, str):
            return set()
        k = e.k
        if k == "Var":
            if e.low == "args":
                return {ARGS}
            if e.low in ("_", "psitem"):
                at = e
                for p in ups(e):
                    if p.k == "Pipe" and p.cmds[0] is not at:
                        return self.of(p.cmds[0])
                    at = p
                return set()
            if e.scope == "env":
                return {ARGS} if re.match(r"(?i)(input_|github_head_ref)", e.name) else set()
            if e.low in ("batchvalue_", "batchvalue") or e.low.startswith("batchvalue"):
                return {ARGS}
            return set(self.kinds.get(e.low, ()))
        if k == "Str" or k == "Word":
            out = set()
            for p in e.parts:
                if not isinstance(p, str):
                    out |= self.of(p)
                elif "GITHUBVALUE" in p:
                    out.add(BUILD)
            if k == "Word" and "GITHUBVALUE" in (e.text or ""):
                out.add(BUILD)
            return out
        if k == "Cmd":
            name = look.ALIAS.get((e.name or "").lower(), (e.name or "").lower())
            if name in READERS and READERS[name]:
                return {READERS[name]}
            if re.search(r"(?i)^(get|read)-.*(tag|plc|opc|modbus|s7|cip|register|sensor)", name):
                return {TAG}
            if name.lower() in self.funcs or name.startswith(("test-", "measure-", "get-date", "get-random")):
                return set()
            if name in ("join-path", "split-path", "resolve-path", "convertfrom-json", "convertto-json", "write-output", "select-object", "convert-path", "convertto-securestring", "foreach-object", "out-string", "select-string", "convertfrom-csv", "get-item"):
                return set().union(*[self.of(a) for a in e.args] or [set()])
            return set()
        if k == "Pipe":
            out = set()
            for c in e.cmds:
                out |= self.of(c)
            return out
        if k == "Cast":
            if re.match(r"(?i)(u?int(16|32|64)?|long|double|float|decimal|byte|bool|datetime|ipaddress|net\.ipaddress|version|guid|timespan|switch|securestring|pscredential)$", e.type.name):
                return set()
            return self.of(e.x)
        if k in ("Paren", "Un", "Step"):
            return self.of(e.x)
        if k == "Bin":
            if e.op in ("+", "f", "replace", "ireplace", "creplace", "split", "join", "??", "ireplace"):
                return self.of(e.l) | self.of(e.r)
            if e.op == "..":
                return set()
            return set()
        if k in ("Array", "Sub"):
            return set().union(*[self.of(s) for s in e.body.stmts] or [set()])
        if k == "List":
            return set().union(*[self.of(s) for s in e.items] or [set()])
        if k == "Member":
            if e.static or (e.name or "").lower() in ("count", "length", "exitcode", "hresult", "statuscode"):
                return set()
            return self.of(e.obj)
        if k == "Index":
            return self.of(e.obj)
        if k == "Invoke":
            if e.static:
                t = getattr(e.obj, "name", "").lower()
                if t.endswith("file") and re.match(r"(?i)read", e.name or ""):
                    return {FILE}
                if t.endswith("environment") and e.name.lower() == "getcommandlineargs":
                    return {ARGS}
                if t.endswith("regex") and e.name.lower() == "escape":
                    return set()
                return set().union(*[self.of(a) for a in e.args] or [set()])
            if (e.name or "").lower() in ("downloadstring", "downloaddata", "readtoend", "getresponse", "receive"):
                return {NET}
            return self.of(e.obj) if (e.name or "").lower() not in ("count", "gettype", "contains", "startswith", "endswith", "addparameters") else set()
        if k == "Ternary":
            return self.of(e.a) | self.of(e.b)
        if k == "Assign":
            return self.of(e.value)
        return set()

    def rows(self, low):
        return self.sets.get(low, ())

    def type_of(self, name, near):
        """The type that a parameter or variable is given, in small letters."""
        for node, value, how, home in self.rows(name):
            if how == "param":
                t = next((a.full.lower() for a in node.attrs if not a.args and not a.named and a.name.lower() not in ("parameter", "validatenotnullorempty", "validatenotnull", "allownull", "allowemptystring", "alias", "cmdletbinding")), "")
                if t:
                    return t
            elif how == "set":
                t = node.target
                if t.k == "Cast":
                    return t.type.full.lower()
                if value is not None and value.k == "Cast":
                    return value.type.full.lower()
        return ""


def base_var(e):
    while e is not None and e.k in ("Index", "Member", "Invoke"):
        e = e.obj
    return e if e is not None and e.k == "Var" else None


class Ctx:
    def __init__(self, r, u, p):
        self.r, self.u, self.p, self.v, self.calls, self.src = r, u, p, u.values, u.calls, u.source
        self.nodes, self.name = {}, {}
        for n in u.body.walk():
            self.nodes.setdefault(n.k, []).append(n)
        for c in u.calls:
            self.name.setdefault(c.name, []).append(c)
        self.whole = u.facts.get("origin") in (None, "file")
        self.low = u.path.lower()
        self.data = self.low.endswith((".psd1", ".pssc", ".psrc"))
        req = " ".join(u.requires)
        m = re.search(r"(?i)-version\s+(\d+)(?:\.(\d+))?", req)
        self.needs = (int(m[1]), int(m[2] or 0)) if m else None
        self.core = bool(re.search(r"(?i)-psedition\s+core", req)) or bool(self.needs and self.needs[0] >= 6) or bool(re.search(r"(?m)^#!.*pwsh", self.src)) or u.facts.get("origin") in ("github", "docker")
        self.desktop = bool(re.search(r"(?i)-psedition\s+desktop", req)) or bool(self.needs and self.needs[0] < 6)

    def hit(self, rule, n, note="", names=(), once=None):
        line = n if isinstance(n, int) else n.line
        self.r.hit("SH-" + rule, line, scope(self.u, n) if not isinstance(n, int) else None, note, names, once=once)

    def of(self, *names):
        for x in names:
            yield from self.name.get(x, ())

    def kind(self, k):
        return self.nodes.get(k, ())

    def show(self, n, limit=80):
        n = getattr(n, "node", n)
        if getattr(n, "stop", 0):
            return re.sub(r"\s+", " ", self.u.source[n.pos:n.stop])[:limit]
        return n.k


def run(r, u, p):
    if u.lang != "powershell":
        return
    x = Ctx(r, u, p)
    if x.whole:
        for why in u.problems[:1]:
            m = re.match(r"line (\d+): (.*)", why)
            if m and "{{" not in x.src and "<%" not in x.src:
                x.hit("ERR-21", int(m[1]), m[2])
    for part in (values, tests, errors, code, files, network, rights, versions, quality):
        part(x)


def param(c, *names):
    """The value of a parameter by one of its names, also when it is cut short."""
    for k, v in c.params.items():
        if any(n == k or len(k) >= 3 and n.startswith(k) for n in names):
            return v
    return None


def has(c, *names):
    return any(any(n == k or len(k) >= 3 and k not in ("skip", "trust", "use") and n.startswith(k) for n in names) for k in c.params)


def text(x, e):
    return x.show(e, 200)


def strip(e):
    while e is not None and e.k in ("Paren",):
        e = e.x
    return e


def last_cmd(e):
    """The command whose result an expression is, or None."""
    e = strip(e)
    if e is None:
        return None
    if e.k == "Pipe":
        return e.cmds[-1] if e.cmds[-1].k == "Cmd" else None
    return e if e.k == "Cmd" else None


def lowname(n):
    return look.ALIAS.get((n.name or "").lower(), (n.name or "").lower()) if n is not None else ""


def many(e):
    """Whether the result of a command can be nothing, one item or a list."""
    c = last_cmd(e)
    if c is None:
        return False
    name = lowname(c)
    if name in ("measure-object", "group-object", "convertto-json", "out-string", "get-date", "join-path"):
        return False
    if name == "select-object":
        if any(a.k == "ParamArg" and a.name.lower() in ("first", "last") for a in c.args):
            i = next(i for i, a in enumerate(c.args) if a.k == "ParamArg" and a.name.lower() in ("first", "last"))
            if i + 1 < len(c.args) and c.args[i + 1].k in ("Num", "Word") and pat(c.args[i + 1]) == "1":
                return False
        if any(a.k == "ParamArg" and a.name.lower().startswith("exp") for a in c.args) and strip(e).k == "Pipe":
            return many_first(strip(e))
    return name in CAN_BE_EMPTY - {"get-item", "get-itemproperty", "select-object", "invoke-restmethod"} or name in ("where-object",)


def many_first(p):
    return any(lowname(c) in CAN_BE_EMPTY - {"get-item", "get-itemproperty", "invoke-restmethod", "select-object"} for c in p.cmds if c.k == "Cmd")


def asked_null(x, name, line):
    """Whether the file looks if a variable is there."""
    n = re.escape(name)
    return bool(re.search(r"(?i)if\s*\(\s*(-not\s*|!\s*)?\(?\s*\$" + n + r"\s*\)|if\s*\(\s*!?\s*\$" + n + r"\s*(-and|-or|\))|\$null\s+-(eq|ne)\s+\$" + n + r"\b|\$" + n + r"\s+-(eq|ne)\s+\$null|\$" + n + r"\.count\b|IsNullOr\w+\(\s*\$" + n + r"|foreach\s*\([^)]*\$" + n + r"\b|\(\s*\$" + n + r"\s*\)\.count|while\s*\(\s*!?\$" + n + r"\s*\)|\$" + n + r"\?\.|Where-Object[^\n]*\$" + n, x.src)) or bool(re.search(r"(?i)@\(\s*\$" + n + r"\s*\)", x.src))


# --- values
def values(x):
    v = x.v
    if x.data:
        return
    for name, rows in v.sets.items():
        plain = [r for r in rows if r[2] == "set"]
        if not plain or any(r[2] == "param" for r in rows):
            continue
        typed = v.type_of(name, None)
        for node, value, how, home in plain:
            if value is None or typed.endswith("[]") or typed in ("array", "bool", "string", "int"):
                continue
            e = strip(value)
            if many(e) or e.k == "For":
                for q in x.kind("Member"):
                    if q.obj.k == "Var" and q.obj.low == name and (q.name or "").lower() == "count" and q.line >= node.line and q.obj.home is home:
                        up = q.up
                        if v.strict or not (x.core or True) or up is not None:
                            if not re.search(r"(?i)\[array\]\s*\$" + re.escape(name), x.src) and v.strict:
                                x.hit("PSV-01", q, f"${name} comes from line {node.line}; with one item or none .Count is missing in strict mode and before PowerShell 3", [name], once="PSV-01" + name)
                                break
                for q in x.kind("Index"):
                    if q.obj.k == "Var" and q.obj.low == name and q.obj.home is home and q.x.k == "Num" and q.line >= node.line and not asked_count(x, name) and inside(q, "For") is None:
                        c = last_cmd(e)
                        if lowname(c) in ("get-content", "select-object", "foreach-object", "import-csv") or c is None:
                            x.hit("PSV-01", q, f"${name} is a text when line {node.line} gives one item, and [{q.x.text}] is then one letter of it", [name], once="PSV-01i" + name)
                            break
                add = next((r for r in rows if r[2] == "add" and r[0].op == "+=" and r[3] is home and r[0].line > node.line and r[1] is not None), None)
                if add is not None and lowname(last_cmd(e)) in ("get-content", "select-object", "get-childitem", "get-process", "get-service", "import-csv", "get-aduser", "get-ciminstance", "where-object"):
                    x.hit("PSV-01", add[0], f"${name} from line {node.line} is no list when it is one item", [name], once="PSV-01a" + name)
            c = last_cmd(e)
            if c is not None and lowname(c) in CAN_BE_EMPTY - {"get-item", "get-content", "import-csv", "invoke-restmethod", "get-childitem", "select-object", "foreach-object", "get-disk", "get-ciminstance", "get-wmiobject"} and len(plain) == 1 and not asked_null(x, name, node.line) and inside(node, "Try") is None and v.eap != "stop":
                for q in x.kind("Invoke"):
                    if q.obj.k == "Var" and q.obj.low == name and q.line > node.line and q.obj.home is home and inside(q, "Try") is None:
                        x.hit("PSV-02", q, f"line {node.line} can find nothing", [name], once="PSV-02" + name)
                        break
    for c in x.calls:
        f = v.funcs.get(c.name)
        if f is not None and f.how != "method" and len(f.params) > 1 and len(c.args) == 1 and c.args[0].k == "Paren" and c.args[0].x is not None and c.args[0].x.k == "List" and not c.node.word.k == "Str":
            gap = x.src[c.node.word.stop:c.args[0].pos] if getattr(c.node.word, "stop", 0) else " "
            x.hit("PSV-08", c, x.show(c), [c.name]) if gap in ("", " ") else None
    # functions that return more than their result
    for f in x.kind("Func"):
        if f.how not in ("function",) or not f.body.stmts:
            continue
        rets = [n for n in x.kind("Return") if n.home is f and n.value is not None]
        if not rets or (f.name or "").lower() not in {c.name for c in x.calls if inside(c.node, "Assign") is not None or inside(c.node, "If") is not None}:
            continue
        for s in f.body.walk():
            if s.k == "Invoke" and s.up is not None and s.up.k == "Block" and s.home is f and inside(s, "Script", "Sub", "Array", "Hash") is None and not s.static and (s.name or "").lower() in ("add", "append", "appendline", "remove", "insert", "executenonquery", "waitforexit") and s.args:
                low = (s.name or "").lower()
                o = base_var(s.obj)
                kind = v.type_of(o.low, None) if o is not None else ""
                src = " ".join(x.show(r[0], 200) for r in v.rows(o.low)) if o is not None else ""
                if low == "add" and re.search(r"(?i)arraylist", src + kind) or low in ("append", "appendline") and re.search(r"(?i)stringbuilder", src) or low == "executenonquery":
                    x.hit("PSV-09", s, f"{x.show(s, 50)} gives a value that comes back with the result", [f.name], once="PSV-09" + f.name)
            if s.k == "Cmd" and s.up is not None and s.up.k == "Block" and s.home is f and inside(s, "Script", "Sub", "Array") is None and lowname(s) in ("new-item",) and not s.redirs:
                x.hit("PSV-09", s, f"{x.show(s, 50)} gives an object that comes back with the result", [f.name], once="PSV-09" + f.name)
    # changed in a function, read outside
    top = {}
    for name, rows in v.sets.items():
        outer_ = [r for r in rows if r[3] is None and r[2] in ("set",) and inside(r[0], "Script") is None]
        inner = [r for r in rows if r[3] is not None and r[2] in ("set", "add", "step") and target_var(r[0]) is not None and not target_var(r[0]).scope and not any(q[3] is r[3] and q[2] in ("param",) for q in rows)]
        if outer_ and inner and name not in AUTO:
            o, i = outer_[0], inner[0]
            if i[2] in ("add", "step") and i[3].line and not any(q[3] is i[3] and q[2] == "set" and q[0].line < i[0].line for q in rows):
                read = next((q for q in x.kind("Var") if q.low == name and q.home is None and q.line > i[3].end and not is_target(q)), None)
                if read is not None:
                    x.hit("PSV-10", i[0], f"${name} of line {o[0].line} keeps its old value; line {read.line} reads it", [name], once="PSV-10" + name)
        top[name] = outer_
    # remote blocks
    for c in x.calls:
        block = None
        if c.name == "invoke-command" and (has(c, "computername", "session", "vmname", "hostname", "sshconnection", "cn")) or c.name in ("start-job", "start-threadjob") or c.name == "foreach-object" and has(c, "parallel") or c.name == "register-objectevent" and False:
            block = next((a for a in list(c.params.values()) + c.pos if a is not None and a.k == "Script"), None)
        if block is None:
            continue
        own = {p.name.lower() for p in block.params}
        for s in block.body.walk():
            if s.k in ("Assign", "For") and target_var(s) is not None:
                own.add(target_var(s).low)
            elif s.k == "Assign" and s.target.k == "List":
                own |= {q.low for q in s.target.walk() if q.k == "Var"}
        for q in block.body.walk():
            if q.k == "Var" and q.scope not in ("using", "env", "global", "function", "variable", "script") and q.low not in AUTO and q.low not in own and any(r[2] in ("set", "param", "for") and (r[0].line < block.line or r[2] == "param") and not any(up is block for up in ups(r[0])) for r in v.rows(q.low)):
                x.hit("PSV-11", q, f"${q.name} is empty there", [q.name], once=f"PSV-11{q.low}{block.line}")
    # never set
    if x.whole and not x.low.endswith(".psm1") and not re.search(r"(?im)^\s*\.\s+[\"'$\w\\/.]|Invoke-Expression|\biex\b|Import-Module\s+\.|ExecutionContext\.InvokeCommand", x.src):
        for q in x.kind("Var"):
            if q.scope or q.low in AUTO or q.low in v.sets or q.low in x.p.ps_names or not re.fullmatch(r"[A-Za-z]\w*", q.name) or len(q.name) < 3 or asked_null(x, q.name, 0):
                continue
            near = next((k for k in v.sets if len(k) > 3 and near_name(k, q.low)), None)
            if near or getattr(q, "inside", False) or x.v.strict:
                x.hit("PSV-12", q, f"${q.name} is set nowhere" + (f"; ${near} is" if near else ""), [q.name], once="PSV-12" + q.low)
    for s in x.kind("Str"):
        if s.q != '"':
            continue
        for i, p in enumerate(s.parts):
            if isinstance(p, str) or p.k != "Var" or p.scope:
                continue
            nxt = s.parts[i + 1] if i + 1 < len(s.parts) and isinstance(s.parts[i + 1], str) else ""
            m = re.match(r"\.([A-Za-z]\w*)", nxt)
            if m and any(q.k == "Member" and q.obj.k == "Var" and q.obj.low == p.low and (q.name or "").lower() == m[1].lower() for q in x.kind("Member")) and not re.match(r"(?i)\.(txt|log|csv|xml|json|ps1|exe|dll|zip|com|local|html?|bak|msi|cfg|ini|dat)\b", nxt):
                x.hit("PSV-13", p, f"\"${p.name}.{m[1]}\" shows the object and the text .{m[1]}", [p.name], once="PSV-13" + p.low + m[1])
            m = re.match(r"\[(\d+|\$?\w+)\]", nxt)
            if m and any(q.k == "Index" and q.obj.k == "Var" and q.obj.low == p.low for q in x.kind("Index")) and not s.here:
                x.hit("PSV-13", p, f"\"${p.name}{m[0]}\" shows the whole list and the text {m[0]}", [p.name], once="PSV-13" + p.low + m[1])
        for p in s.parts:
            if not isinstance(p, str) and p.k == "Var" and p.scope and p.scope not in ("env", "script", "global", "using", "local", "private", "variable", "function") and v.rows(p.scope):
                x.hit("PSV-13", p, f"\"${p.scope}:{p.name}\" is read as the variable {p.name} of a drive {p.scope}", [p.scope])
    for c in x.calls:
        a = next((a for a in c.args if a.k == "Word" and re.match(r"\[[\w.]+\]::\w+$", a.text if isinstance(getattr(a, "text", None), str) else "")), None)
        if a is not None and c.name not in ("write-host", "echo") and x.src[a.stop:a.stop + 1] == "(":
            x.hit("PSV-23", c, a.text)
    for n in x.kind("Cast"):
        t = n.type.name.lower()
        if t in ("int", "int32", "system.int32"):
            e = strip(n.x)
            if e is not None and e.k == "Bin" and e.op == "/" :
                x.hit("PSV-07", n, x.show(n), once="PSV-07")
            if e is not None and re.search(r"(?i)\.(length|freespace|size|capacity|ticks|workingset|totalphysicalmemory|totalmilliseconds)\b", x.show(e, 200)) and not (e.k == "Bin" and e.op == "/") and not re.search(r"(?i)/\s*1[kmg]b", x.show(e, 200)) and re.search(r"(?i)freespace|size|capacity|ticks|workingset|physicalmemory", x.show(e, 200)):
                x.hit("PSV-17", n, x.show(n), once="PSV-17")
        if t in ("datetime", "system.datetime", "double", "decimal", "float", "single") and v.of(n.x) & {HAND, FILE, NET, TAG} and False:
            x.hit("PSV-16", n, x.show(n))
    for name, rows in v.sets.items():
        t = v.type_of(name, None)
        if t in ("int", "int32"):
            for node, value, how, home in rows:
                if how == "set" and value is not None and re.search(r"(?i)\.(freespace|size|capacity|ticks|workingset64?|totalphysicalmemory)\b", x.show(value, 200)) and not re.search(r"(?i)/\s*1[kmgt]b", x.show(value, 200)):
                    x.hit("PSV-17", node, x.show(node), [name])
    for n in x.kind("Invoke"):
        low = (n.name or "").lower()
        if n.static and n.obj.k == "Type":
            t = n.obj.name.lower().split(".")[-1]
            if t in ("datetime", "double", "decimal", "float", "single") and low in ("parse", "tryparse") and "invariant" not in x.show(n, 300).lower() and len(n.args) < 3:
                x.hit("PSV-16", n, x.show(n), once="PSV-16")
        elif low == "tostring" and not n.args and n.obj.k in ("Paren", "Invoke", "Var") and re.search(r"(?i)get-date|\[datetime\]::", x.show(n.obj, 100)):
            up = inside(n, "Assign", "Cmd")
            if up is not None and re.search(r"(?i)file|path|log|csv|sql|out-|export|content", x.show(up, 200)):
                x.hit("PSV-16", n, x.show(n), once="PSV-16")
    for s in x.kind("Str"):
        if not s.here and any(not isinstance(p, str) and p.k == "Sub" and re.fullmatch(r"\$\(\s*(Get-Date|\[datetime\]::Now)\s*\)", x.show(p), re.I) for p in s.parts) and re.search(r"(?i)\.(log|csv|txt|json)|path|file", (s.value or "") + "".join(p for p in s.parts if isinstance(p, str)) + x.show(look.outer(s), 200)):
            x.hit("PSV-16", s, x.show(s, 70), once="PSV-16")
    for n in x.kind("Assign"):
        if n.op == "+=" and n.target.k == "Var" and inside(n, "For", "While", "CFor", "Script") is not None:
            name = n.target.low
            first = next((r for r in v.rows(name) if r[2] == "set"), None)
            e = strip(first[1]) if first is not None and first[1] is not None else None
            loop = inside(n, "For", "While", "CFor")
            if e is not None and e.k == "Array" and not e.body.stmts and loop is not None and (loop.k == "For" and (inside(loop, "For", "While", "CFor") is not None and first[0].line < inside(loop, "For", "While", "CFor").line or many(loop.items) or loop.items is not None and strip(loop.items).k == "Var" and any(r[1] is not None and lowname(last_cmd(r[1])) in ("get-content", "import-csv", "get-aduser", "get-adcomputer", "get-childitem", "get-winevent", "get-eventlog", "invoke-sqlcmd") for r in v.rows(strip(loop.items).low)))) and first[0].home is n.home:
                x.hit("PSV-18", n, f"${n.target.name} is copied in each round", [n.target.name], once="PSV-18")
        t = n.target
        t = t.x if t.k == "Cast" else t
        if t.k == "Var" and not t.scope and t.low in ("input", "args", "matches", "error", "host", "pid", "home", "pshome", "psversiontable", "myinvocation", "this", "sender", "event", "profile", "pwd", "true", "false", "null", "lastexitcode", "psscriptroot", "foreach", "switch") and not (t.low in ("null", "lastexitcode") or t.low == "profile" and False):
            x.hit("PSV-22", n, f"${t.name}", [t.name], once="PSV-22" + t.low)
    for n in x.kind("Param"):
        if n.name.lower() in ("input", "args", "error", "host", "pid", "home", "matches", "event", "sender"):
            x.hit("PSV-22", n, f"parameter ${n.name}", [n.name])
    for n in x.kind("Switch"):
        kinds = v.of(n.word)
        if kinds & {HAND, NET, TAG} and not any(pat(a.pat).lower() == "default" for a in n.arms):
            x.hit("PSV-19", n, f"{x.show(n.word)} comes from: {', '.join(sorted(kinds & STRONG))}")
    for home, ps in v.params.items():
        for name, p in ps.items():
            attrs = {a.name.lower(): a for a in p.attrs}
            pa = attrs.get("parameter")
            must = pa is not None and "mandatory" in pa.named and (pa.named["mandatory"] is None or "false" not in x.show(pa, 200).lower().split("mandatory")[1][:12])
            if must and p.default is not None:
                x.hit("PSV-21", p, f"${p.name} is Mandatory, and its default value is never used", [p.name])
            if "switch" in {a.full.lower() for a in p.attrs} and p.default is not None and x.show(p.default).lower() == "$true":
                x.hit("PSV-21", p, f"[switch] ${p.name} is on by itself", [p.name])
            if not must and p.default is None and not any(k.startswith("validate") for k in attrs):
                for c in x.calls:
                    if c.home is p.home and c.name in ("remove-item", "stop-computer", "restart-computer", "format-volume", "clear-disk", "stop-process", "remove-aduser", "stop-service") and not asked_null(x, p.name, 0):
                        w = next((a for a in list(c.params.values()) + c.pos if a is not None and a.k in ("Var", "Str") and any(q.k == "Var" and q.low == name for q in a.walk())), None)
                        if w is not None:
                            x.hit("PSV-20", p, f"${p.name} goes to {c.name} in line {c.line}", [p.name])
                            break


def target_var(n):
    t = n.target if n.k in ("Assign", "For") else n.x if n.k == "Step" else None
    while t is not None and t.k in ("Cast", "Paren"):
        t = t.x
    return t if t is not None and t.k == "Var" else None


def is_target(q):
    up = q.up
    while up is not None and up.k == "Cast":
        q, up = up, up.up
    return up is not None and up.k == "Assign" and up.target is q and up.op == "="


def near_name(a, b):
    from checks_sh import close
    return close(a, b)


def asked_count(x, name):
    return bool(re.search(r"(?i)\$" + re.escape(name) + r"\.(count|length)|\$" + re.escape(name) + r"\s*=\s*@\(|\[(array|string\[\]|object\[\])\]\s*\$" + re.escape(name) + r"|-is\s+\[array\]", x.src))


def conditions(x):
    for n in x.kind("If"):
        for c, b in n.arms:
            yield n, c
    for n in x.kind("While"):
        yield n, n.cond


def tests(x):
    v = x.v
    for n, c in conditions(x):
        c = strip(c)
        if c is None:
            continue
        if c.k == "Assign" and c.op == "=" and strip(c.value) is not None and strip(c.value).k in ("Num", "Str", "Var") and not (n.k == "While"):
            x.hit("PSV-05", c, x.show(c))
        for r in getattr(c, "redirs", None) or []:
            if r.op == ">" and r.to is not None:
                x.hit("PSV-05", c, f"{x.show(c)} writes a file named {pat(r.to)}")
        for q in c.walk():
            if q.k == "Var" and q.low not in AUTO and (q is c or q.up is not None and q.up.k in ("Un", "Bin") and getattr(q.up, "op", "") in ("not", "!", "and", "or")):
                kinds = v.of(q)
                rows = [r for r in v.rows(q.low) if r[2] == "set" and r[1] is not None]
                if rows and any(strip(r[1]).k == "Str" and (strip(r[1]).value or "").lower() in ("false", "0", "no", "off") for r in rows) or rows and any(last_cmd(r[1]) is not None and lowname(last_cmd(r[1])) in ("read-host",) for r in rows) and q.up.k in ("If",) and False:
                    x.hit("PSV-15", q, f"${q.name} is a text", [q.name], once="PSV-15" + q.low)
            if q.k == "Member" and (q is c or q.up is not None and q.up.k == "Un") and v.of(q.obj) & {FILE} and re.search(r"(?i)^(enabled|active|is\w+|allow\w*|use\w*|disabled|locked)$", q.name or "") and re.search(r"(?i)import-csv|convertfrom-csv", x.src):
                x.hit("PSV-15", q, f"{x.show(q)} comes from a file and is a text", once="PSV-15" + (q.name or ""))
    for n in x.kind("Bin"):
        op = n.op.lstrip("ic") if n.op in ("ieq", "ine", "igt", "ilt", "ige", "ile", "ceq", "cne", "clike", "ilike", "imatch", "cmatch", "icontains", "ccontains") else n.op
        l, r = strip(n.l), strip(n.r)
        if l is None or r is None:
            continue
        cond = inside(n, "If", "While") is not None
        if op in ("eq", "ne") and r.k == "Var" and r.low == "null" and not (l.k == "Var" and l.low in ("null", "_")) and l.k in ("Var", "Member", "Pipe", "Cmd"):
            rows = v.rows(l.low) if l.k == "Var" else ()
            listy = any(r2[1] is not None and (many(r2[1]) or strip(r2[1]).k in ("Array", "List")) or r2[2] == "add" for r2 in rows) or l.k in ("Pipe", "Cmd") and many(l) or l.k == "Var" and (v.type_of(l.low, None).endswith("[]") or v.type_of(l.low, None) == "array")
            if listy:
                x.hit("PSV-03", n, x.show(n), once="PSV-03" + x.show(l))
        if op in ("eq", "ne") and cond and l.k == "Var" and not (r.k == "Var" and r.low == "null"):
            rows = v.rows(l.low)
            if rows and any(r2[2] == "set" and r2[1] is not None and strip(r2[1]).k in ("Array", "List") and (strip(r2[1]).k == "List" or strip(r2[1]).body.stmts) for r2 in rows) or v.type_of(l.low, None) in ("array", "string[]", "object[]", "int[]"):
                if not any(r2[2] in ("for",) for r2 in rows):
                    x.hit("PSV-04", n, x.show(n), [l.name])
        if op in ("gt", "lt", "ge", "le") and r.k == "Num" and l.k in ("Var", "Member", "Index", "Str"):
            got = v.of(l) if l.k != "Member" else v.of(l.obj) & {FILE}
            rows = v.rows(l.low) if l.k == "Var" else ()
            text_ = l.k == "Str" or l.k == "Var" and v.type_of(l.low, None) == "string" or l.k == "Var" and got & {HAND, FILE} and not v.type_of(l.low, None) and any(r2[2] == "set" and lowname(last_cmd(r2[1])) in ("read-host", "get-content") for r2 in rows if r2[1] is not None) or l.k == "Member" and got and re.search(r"(?i)import-csv", x.src) and any(lowname(last_cmd(r2[1])) == "import-csv" for q in [base_var(l)] if q is not None for r2 in all_rows(v, q.low) if r2[1] is not None)
            if text_ and (l.name if l.k != "Str" else "").lower() not in ("count", "length"):
                x.hit("PSV-06", n, f"{x.show(l)} is a text", once="PSV-06" + x.show(l))
        if op == "contains" and l.k in ("Var", "Member", "Str"):
            if l.k == "Str" or l.k == "Var" and (v.type_of(l.low, None) == "string" or any(r2[2] == "set" and r2[1] is not None and strip(r2[1]).k == "Str" for r2 in v.rows(l.low))) or l.k == "Member" and (l.name or "").lower() in ("name", "message", "path", "fullname", "displayname", "description"):
                x.hit("PSV-14", n, f"{x.show(n)}: -contains asks for a member of a list")
        if op == "like" and r.k == "Str" and r.value and not re.search(r"[*?\[]", r.value):
            x.hit("PSV-14", n, f"{x.show(n)}: without * it is the same as -eq")
        if op in ("match", "replace") and r.k in ("Var",) and v.of(r) & {HAND, NAMES, FILE, NET} and not re.search(r"(?i)pattern|regex|escape", r.name + " ".join(x.show(z[0], 200) for z in v.rows(r.low))):
            x.hit("PSV-14", n, f"${r.name} is read as a pattern", [r.name], once="PSV-14" + r.low)


def all_rows(v, low, deep=0):
    for r in v.rows(low):
        yield r
        if deep < 3 and r[2] == "for" and r[1] is not None:
            e = strip(r[1])
            if e is not None and e.k == "Var" and e.low != low:
                yield from all_rows(v, e.low, deep + 1)


# --- errors
def stops(x, c):
    """Whether an error of a cmdlet stops: -ErrorAction Stop, or the setting of the file."""
    ea = param(c, "erroraction", "ea")
    if ea is not None:
        return pat(ea).lower() in ("stop", "1")
    return x.v.eap in ("stop", "1")


def errors(x):
    v = x.v
    if x.data:
        return
    doing = [c for c in x.calls if c.name in CHANGING]
    if x.whole and not v.eap and len(doing) >= 4 and not x.kind("Try") and not any(has(c, "erroraction", "ea") for c in doing) and not x.low.endswith(".psm1") and not re.search(r"(?i)trap\s*\{|PSDefaultParameterValues", x.src):
        x.hit("PSE-12", 1, f"{len(doing)} commands that change something")
    for n in x.kind("Try"):
        inner = [c for c in x.calls if any(up is n.body for up in ups(c.node)) and next((up for up in ups(c.node) if up.k == "Try"), None) is n]
        cm = [c for c in inner if re.match(r"[a-z]+-[a-z]", c.name) and c.name not in v.funcs and not c.name.startswith(("write-", "out-null", "start-sleep", "get-date", "select-", "where-", "foreach-", "convertto-", "convertfrom-", "new-object", "add-type", "import-module", "join-path", "test-path", "format-", "sort-", "measure-", "group-")) and c.name not in ("invoke-restmethod", "invoke-webrequest", "invoke-expression", "invoke-sqlcmd")]
        if n.catches and cm and not any(stops(x, c) for c in cm) and not v.eap == "stop" and cm[0].name in GOES_ON and not any(s.k == "Throw" for s in n.body.walk()) and not any(s.k == "Invoke" for s in n.body.walk()):
            c = cm[0]
            x.hit("PSE-01", c, f"{c.full}: a usual error does not reach catch in line {n.catches[0].line}")
        for c in n.catches:
            if not c.body.stmts and any(q.name in CHANGING - {"invoke-webrequest", "stop-process"} or q.name in ("sc", "net", "reg", "invoke-command", "schtasks", "start-process") for q in inner):
                x.hit("PSE-02", c, "catch { } around " + next(q.full for q in inner if q.name in CHANGING or q.name in ("sc", "net", "reg", "invoke-command", "schtasks", "start-process")))
        generic = next((i for i, c in enumerate(n.catches) if not c.types or any(t.name.lower() in ("exception", "system.exception") for t in c.types)), None)
        if generic is not None and generic + 1 < len(n.catches):
            x.hit("PSE-07", n.catches[generic + 1], f"line {n.catches[generic].line} takes every error first")
        if n.up is not None and n.fin is None:
            opened = next((s for s in n.body.stmts if s.k == "Assign" and s.target.k == "Var" and (lowname(last_cmd(s.value)) in ("new-pssession", "new-cimsession") or re.search(r"(?i)New-Object\s+(System\.)?(Data\.SqlClient\.SqlConnection|Data\.\w+\.\w+Connection|IO\.(StreamWriter|StreamReader|FileStream)|Net\.Sockets\.TcpClient)|\[(System\.)?IO\.File\]::Open|-ComObject\s+[\"']?Excel", x.show(s, 300)))), None)
            if opened is not None:
                name = opened.target.name
                inside_ = re.search(r"(?i)\$" + re.escape(name) + r"\.(close|dispose|quit)\(|Remove-(PS|Cim)Session[^\n]*\$" + re.escape(name), x.src[n.body.pos:n.body.stop])
                if inside_ and len(n.body.stmts) > 2 and not any(re.search(r"(?i)\$" + re.escape(name) + r"\.(close|dispose|quit)\(|Remove-(PS|Cim)Session", x.src[c.body.pos:c.body.stop]) for c in n.catches):
                    x.hit("PSE-09", opened, f"${name} stays open when a line in between fails", [name])
    for c in x.calls:
        ea = param(c, "erroraction", "ea")
        if ea is not None and pat(ea).lower() in ("silentlycontinue", "ignore", "0") and c.name in ("stop-service", "start-service", "restart-service", "copy-item", "move-item", "set-content", "backup-sqldatabase", "restore-sqldatabase", "set-service", "set-itemproperty", "invoke-command", "register-scheduledtask", "export-csv", "compress-archive") and not (c.name == "stop-service" and False):
            nxt = next(iter(later(c.node)), None)
            if not has(c, "errorvariable", "ev") and not (nxt is not None and re.search(r"\$\?|\$error", x.show(nxt, 200), re.I)) and inside(c.node, "If") is None or c.name in ("backup-sqldatabase", "start-service"):
                x.hit("PSE-03", c, x.show(c), once="PSE-03" + c.name)
    if v.eap in ("silentlycontinue", "ignore") and x.whole:
        n = next((n for n in x.kind("Assign") if n.target.k == "Var" and n.target.low == "erroractionpreference"), None)
        if n is not None and n.home is None:
            x.hit("PSE-03", n, "for the whole script")
    prefs = [n for n in x.kind("Assign") if n.target.k == "Var" and n.target.low == "erroractionpreference" and n.home is None]
    if len(prefs) == 1 and prefs[0].line > 25 and pat(strip(prefs[0].value)).lower() in ("silentlycontinue", "continue", "ignore") and len(x.u.lines) - prefs[0].line > 15:
        x.hit("PSE-08", prefs[0], "it stays that way to the end")
    native = []
    for c in x.calls:
        name = re.sub(r"\.exe$", "", (c.full or "").replace("\\", "/").rsplit("/", 1)[-1].lower())
        exe = (c.full or "").lower().endswith(".exe") or name in NATIVE and c.name not in v.funcs
        if not exe or name in NATIVE_OK or c.name in ("curl", "sort", "invoke-webrequest"):
            continue
        native.append((c, name))
    checks = [m.start() for m in re.finditer(r"(?i)\$LASTEXITCODE|\$\?|-PassThru|PSNativeCommandUseErrorActionPreference", x.src)]
    for c, name in native:
        if name in ("git", "docker", "az", "kubectl", "npm") and x.u.facts.get("origin") in ("github", "azure") or name == "robocopy" and False:
            continue
        rest = [k for k in checks if k > c.node.pos]
        if inside(c.node, "If") is not None and any(up.k == "If" and any(q is c.node or any(z is c.node for z in ups(c.node)) for q, _ in up.arms) for up in ups(c.node)) and False:
            continue
        if not rest or x.src.count("\n", c.node.pos, rest[0]) > 6:
            got = inside(c.node, "Assign", "AndOr")
            risky = name in ("msiexec", "robocopy", "sqlcmd", "bcp", "msbuild", "dism", "scp", "pscp", "winscp", "psexec", "7z", "7za", "xcopy", "sqlpackage", "signtool", "mosquitto_pub", "schtasks", "reg", "netsh", "w32tm", "icacls", "docker", "dotnet", "git", "npm", "tar", "certutil", "bcdedit", "wevtutil") or (c.full or "").lower().endswith(".exe")
            if risky and got is None and not checks:
                x.hit("PSE-04", c, f"{name}: nothing in this file looks at $LASTEXITCODE", once="PSE-04")
                break
    for q in x.kind("Var"):
        if q.low == "lastexitcode" and not is_target(q):
            s = look.outer(q)
            prev = next(iter(look.earlier(q)), None)
            if prev is not None and prev.k == "Cmd" and re.match(r"(?i)start-process$|^saps$", prev.name or "") :
                x.hit("PSE-05", q, "Start-Process does not set $LASTEXITCODE; -PassThru gives the process with its ExitCode")
        if q.low == "?" and inside(q, "If") is not None:
            s = look.outer(q)
            rows = s.up.stmts if s.up is not None and s.up.k == "Block" else []
            k = next((i for i, z in enumerate(rows) if z is s), 0)
            if k and rows[k - 1].k == "Cmd" and lowname(rows[k - 1]) in ("write-host", "write-output", "write-verbose", "start-sleep", "out-null", "add-content"):
                x.hit("PSE-05", q, f"$? is that of {rows[k - 1].name} in line {rows[k - 1].line}")
    for n in x.kind("Try"):
        for c in n.catches:
            rows = list(c.body.walk())
            t = x.src[c.body.pos:c.body.stop]
            if any(s.k == "Exit" and s.value is not None and x.show(s.value).strip() == "0" for s in rows):
                x.hit("PSE-06", next(s for s in rows if s.k == "Exit"), "exit 0 behind an error")
            elif x.whole and n.home is None and c.body.stmts and not re.search(r"(?i)\b(throw|exit|break|continue|return|\$\w*(fail|err|success|result|status|exit|ok)\w*\s*(=|\+=|\+\+)|Stop-|Write-Error[^\n]*Stop|SetShouldExit|retry|\+\+)", t) and n.up is x.u.body and len([1 for s in n.body.walk() if s.k == "Cmd"]) >= 2 and later_empty(n) and re.search(r"(?i)Write-(Host|Output|Error|Warning|Log)|Add-Content|Out-File", t):
                x.hit("PSE-06", c, "the script ends behind it, and its result is 0")
    for n in x.kind("While"):
        t = x.src[n.pos:n.stop]
        body = [c for c in x.calls if any(up is n.body for up in ups(c.node))]
        forever = strip(n.cond) is not None and x.show(strip(n.cond)).lower() in ("$true", "1")
        if any(s.k == "Try" for s in n.body.walk()) and not re.search(r"(?i)start-sleep|\bsleep\b|WaitOne|Wait-|\+\+|\+=|timeout|-gt|-ge|-lt|stopwatch|ReadLine|Read-Host|AcceptTcp|GetContext", t):
            x.hit("PSE-10", n, "the loop has no pause and no number of tries")
        elif not forever and re.search(r"(?i)test-(connection|netconnection|path)|get-service|\.status|get-process", x.show(n.cond, 200)) and not re.search(r"(?i)\+\+|\+=|timeout|stopwatch|get-date|break|-lt|-gt|-le|-ge|random", t) and body:
            x.hit("PSE-10", n, "waits without a limit")
    for c in x.calls:
        if c.name in ("wait-job", "wait-process") and not has(c, "timeout", "timeoutsec"):
            x.hit("PSE-11", c, x.show(c), once="PSE-11" + c.name)
    for n in x.kind("Invoke"):
        if (n.name or "").lower() in ("waitforexit", "waitforstatus", "waitone") and len(n.args) < (2 if n.name.lower() == "waitforstatus" else 1):
            x.hit("PSE-11", n, x.show(n), once="PSE-11" + n.name.lower())


def later_empty(n):
    rows = n.up.stmts
    k = next((i for i, s in enumerate(rows) if s is n), len(rows))
    return all(s.k == "Cmd" and lowname(s) in ("write-host", "write-output", "stop-transcript", "write-verbose") for s in rows[k + 1:])


# --- code and commands made from text
def text_with(x, e):
    """Kinds of the values that stand in a text."""
    e = strip(e)
    if e is None:
        return set(), False
    built = e.k == "Str" and any(not isinstance(p, str) for p in e.parts) or e.k == "Bin" and e.op in ("+", "f") or e.k == "Var" or e.k == "Invoke" or e.k == "Member" or e.k == "Word" and e.value is None
    if e.k == "Var":
        for r in x.v.rows(e.low):
            if r[1] is not None and r[2] in ("set", "add"):
                b = strip(r[1])
                if b.k == "Str" and any(not isinstance(p, str) for p in b.parts) or b.k == "Bin" and b.op in ("+", "f"):
                    return x.v.of(b) | x.v.of(e), True
                if b.k == "Str" and b.value is not None and len(x.v.rows(e.low)) == 1:
                    return set(), False
        return x.v.of(e), bool(x.v.of(e))
    return x.v.of(e), built


SQL = re.compile(r"(?i)\b(select\b.+\bfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|exec\s+\w|drop\s+table|truncate\s+table|merge\s+into)\b", re.S)


def sql_text(x, e, deep=0):
    """(the text is SQL, the uses of values in it)."""
    e = strip(e)
    if e is None or deep > 3:
        return False, []
    if e.k == "Str":
        return bool(SQL.search(pat(e))), [p for p in e.parts if not isinstance(p, str)]
    if e.k == "Bin" and e.op in ("+", "f"):
        a, b = sql_text(x, e.l, deep + 1), sql_text(x, e.r, deep + 1)
        vals = a[1] + b[1] + [q for q in (strip(e.l), strip(e.r)) if q is not None and q.k in ("Var", "Member", "Index", "Invoke")]
        return a[0] or b[0], vals
    if e.k == "Var":
        for r in x.v.rows(e.low):
            if r[1] is not None and r[2] in ("set", "add"):
                got = sql_text(x, r[1], deep + 1)
                if got[0]:
                    return got
    if e.k == "List":
        for q in e.items:
            got = sql_text(x, q, deep + 1)
            if got[0]:
                return got
    return False, []


def numeric_var(x, q):
    q0 = q
    while q.k == "Sub" and len(q.body.stmts) == 1:
        q = q.body.stmts[0]
    if q.k == "Cast" and re.match(r"(?i)int|long|double|decimal|datetime|guid", q.type.name):
        return True
    if q.k == "Var":
        return bool(re.match(r"(int|long|double|decimal|datetime|bool|guid|uint)", x.v.type_of(q.low, None)))
    return q0.k == "Num"


def code(x):
    v = x.v
    for c in x.of("invoke-expression"):
        a = param(c, "command") or (c.pos[0] if c.pos else None)
        up = c.node.up
        if a is None and up is not None and up.k == "Pipe":
            k = next((i for i, q in enumerate(up.cmds) if q is c.node), 0)
            a = up.cmds[k - 1] if k else None
        if a is None:
            continue
        t = x.show(up if up is not None and up.k == "Pipe" else c, 300)
        if re.search(r"(?i)downloadstring|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|\bcurl\b|\bwget\b", t) or v.of(a) & {NET}:
            x.hit("PSC-06", c, x.show(c, 90))
            continue
        if re.search(r"(?i)frombase64|-join|\[char\]|-bxor|gzipstream|deflate", t):
            x.hit("PSC-10", c, x.show(c, 90))
            continue
        kinds, built = text_with(x, a)
        if kinds & (STRONG | {PARAM, NAMES}):
            x.hit("PSC-01", c, f"values from: {', '.join(sorted(kinds))}")
        else:
            x.hit("PSC-02", c, x.show(c, 80), once="PSC-02")
    for n in x.kind("Invoke"):
        low = (n.name or "").lower()
        if low == "create" and n.static and n.obj.k == "Type" and n.obj.name.lower().endswith("scriptblock") or low in ("newscriptblock", "expandstring", "invokescript", "addscript"):
            kinds, built = text_with(x, n.args[0]) if n.args else (set(), False)
            if n.args and kinds & {NET}:
                x.hit("PSC-06", n, x.show(n))
            elif n.args and (kinds or low == "expandstring" and built) and not (low == "create" and re.fullmatch(r"\$\w*(script|block|content|code)\w*", x.show(n.args[0]), re.I) and kinds <= {FILE}):
                x.hit("PSC-03", n, x.show(n))
        if low in ("deserialize",) and re.search(r"(?i)BinaryFormatter|SoapFormatter|LosFormatter", x.src):
            x.hit("PSC-07", n, x.show(n))
        if low in ("downloadfile",) and False:
            pass
        if low in ("executenonquery", "executescalar", "executereader", "fill"):
            pass
    for c in x.of("add-type"):
        a = param(c, "typedefinition", "memberdefinition")
        if a is not None and strip(a).k == "Str" and any(not isinstance(p, str) for p in strip(a).parts) and v.of(a):
            x.hit("PSC-03", c, "Add-Type with a value in its program text")
    for c in x.calls:
        if c.name in ("start-process", "cmd", "powershell", "pwsh", "msiexec", "wscript", "cscript"):
            if c.name == "start-process":
                al = param(c, "argumentlist", "args") or (c.pos[1] if len(c.pos) > 1 else None)
                prog = param(c, "filepath") or (c.pos[0] if c.pos else None)
                shell = prog is not None and re.search(r"(?i)\b(cmd|powershell|pwsh)(\.exe)?$", pat(prog))
                kinds, built = text_with(x, al) if al is not None else (set(), False)
                if al is not None and strip(al).k == "List":
                    kinds, built = v.of(al), True
                if prog is not None and v.of(prog) & {HAND, NET, FILE, TAG} and strip(prog).k == "Var" and not re.search(r"(?i)validateset", x.src):
                    x.hit("PSC-04", c, f"{x.show(prog)} decides which program runs")
                elif built and kinds & (STRONG | ({PARAM} if shell else set())) and (shell or strip(al).k in ("Str", "Bin")):
                    x.hit("PSC-04", c, f"values from: {', '.join(sorted(kinds))}", once="PSC-04")
            else:
                t = c.args
                k = next((i for i, a in enumerate(t) if re.fullmatch(r"(?i)[/-](c|k|command)", pat(a)) or a.k == "ParamArg" and a.name.lower() in ("c", "command")), None)
                if k is not None and c.name in ("cmd", "powershell", "pwsh"):
                    for a in t[k + (t[k].k != "ParamArg" or t[k].value is None):]:
                        if a is not None and a.k in ("Str", "Word", "Var") and v.of(a) & (STRONG | {PARAM}):
                            x.hit("PSC-04", c, f"{x.show(a, 50)} is part of a command line of {c.name}", once="PSC-04")
                            break
        enc = next((a for a in c.args if a.k == "ParamArg" and re.fullmatch(r"(?i)e(n(c(odedcommand|odedc.*|)?)?)?|ec", a.name)), None)
        if c.name in ("powershell", "pwsh") and enc is not None and not re.search(r"(?i)ToBase64String", x.src):
            x.hit("PSC-10", c, "-EncodedCommand")
        if c.name == "start-process" and re.search(r"(?i)-e(nc|ncodedcommand)?\s", " ".join(pat(a) for a in c.args)) and re.search(r"(?i)powershell", x.show(c, 300)) and not re.search(r"(?i)ToBase64String", x.src):
            x.hit("PSC-10", c, "-EncodedCommand")
    seen = set()
    for c in x.calls:
        q = param(c, "query") if c.name in ("invoke-sqlcmd", "invoke-sqlcmd2", "invoke-dbaquery", "invoke-sqlitequery", "invoke-mysqlquery", "invoke-sqlquery") else None
        if q is None and c.name == "new-object" and re.search(r"(?i)sqlcommand|sqldataadapter|oledbcommand|odbccommand|sqlitecommand", x.show(c, 200)):
            q = next((a for a in list(c.params.values()) + c.pos if a is not None and sql_text(x, a)[0]), None)
        if q is not None:
            sql_hit(x, c, q, seen)
    for n in x.kind("Assign"):
        if n.target.k == "Member" and (n.target.name or "").lower() == "commandtext":
            sql_hit(x, n, n.value, seen)
    for c in x.calls:
        if c.name in ("import-clixml",):
            a = param(c, "path", "literalpath") or (c.pos[0] if c.pos else None)
            t = x.show(a, 200) if a is not None else ""
            if a is not None and (re.search(r"(?i)\\\\|temp|public|share|download|programdata", t + (const_text(x, a) or "")) or v.of(a) & {HAND, NET, ARGS}):
                x.hit("PSC-07", c, x.show(c))
        if c.name == "unblock-file":
            if re.search(r"(?i)invoke-webrequest|downloadfile|start-bitstransfer|invoke-restmethod", x.src):
                x.hit("PSC-07", c, "the mark of a file from the internet is taken away")
        f = param(c, "filter", "ldapfilter", "query", "xpath", "filterxpath")
        if f is not None and c.name in ("get-aduser", "get-adcomputer", "get-adgroup", "get-adobject", "get-ciminstance", "get-wmiobject", "invoke-wmimethod", "get-winevent", "select-xml") and strip(f).k in ("Str", "Bin") and v.of(f) & {HAND, FILE, NET, ARGS, PARAM, TAG}:
            x.hit("PSC-08", c, f"values from: {', '.join(sorted(v.of(f)))}", once="PSC-08" + c.name)
        if c.name in ("remove-item", "get-content", "copy-item", "move-item", "rename-item", "test-path", "get-item", "set-content", "get-acl", "set-acl") and not has(c, "literalpath", "lp"):
            a = param(c, "path") or (c.pos[0] if c.pos else None)
            e = strip(a)
            if e is None:
                continue
            got = v.of(e)
            loop = e.k == "Member" and (e.name or "").lower() in ("fullname", "name", "path", "pspath") and base_var(e) is not None and (base_var(e).low in ("_", "psitem") or any(r[2] == "for" for r in v.rows(base_var(e).low)))
            if loop and got & {NAMES} and c.name in ("remove-item", "move-item", "copy-item", "rename-item", "set-content", "get-content"):
                x.hit("PSC-09", c, x.show(c), once="PSC-09")
            elif e.k == "Var" and got & {HAND, FILE, NET} and c.name in ("remove-item", "move-item", "copy-item", "set-content"):
                x.hit("PSC-09", c, x.show(c), once="PSC-09")
        if c.name == "searcher":
            pass
    for n in x.kind("Assign"):
        if n.target.k == "Member" and (n.target.name or "").lower() == "filter" and re.search(r"(?i)DirectorySearcher|adsisearcher", x.src) and v.of(n.value) & {HAND, FILE, NET, ARGS, PARAM}:
            x.hit("PSC-08", n, x.show(n))


def const_text(x, e):
    e = strip(e)
    if e.k in ("Str", "Word"):
        return pat(e)
    if e.k == "Var":
        for r in x.v.rows(e.low):
            if r[1] is not None:
                return x.show(r[1], 200)
    return ""


def fixed(x, e):
    """A variable whose nearest value in the same function is a text without variables."""
    near = [r for r in x.v.rows(e.low) if r[2] == "set" and r[3] is e.home and r[0].line <= e.line]
    return bool(near) and near[-1][1] is not None and strip(near[-1][1]).k == "Str" and "$" not in x.show(near[-1][1], 400)


def sql_hit(x, c, q, seen):
    yes, vals = sql_text(x, q)
    vals = [q2 for q2 in vals if not (strip(q2).k == "Var" and fixed(x, strip(q2)))]
    vals = [q2 for q2 in vals if not numeric_var(x, q2) and "-join" not in x.show(q2, 200) and not re.search(r"(?i)^\$?\(?\$?\w*(table|schema|database|db|server|columns?|fields?|from)(name)?\)?$", x.show(q2, 60))]
    if yes and vals and c.line not in seen:
        seen.add(c.line)
        x.hit("PSC-05", c, f"{x.show(vals[0], 50)} stands in the SQL text")


# --- files and objects
def files(x):
    v = x.v
    for c in x.of("remove-item"):
        if not has(c, "recurse", "r"):
            continue
        a = param(c, "path", "literalpath") or (c.pos[0] if c.pos else None)
        e = strip(a)
        if e is None:
            continue
        parts = e.parts if e.k in ("Str", "Word") else [e]
        first = next((p for p in parts if not isinstance(p, str) or p), None)
        if first is None or isinstance(first, str):
            continue
        q = first
        while q.k == "Sub" and len(q.body.stmts) == 1:
            q = q.body.stmts[0]
        b = q if q.k == "Var" else base_var(q)
        if b is None or b.scope == "env" and b.low not in ("workspace",) or b.low in AUTO:
            continue
        rest = "".join(p if isinstance(p, str) else "\0" for p in parts[1:]) if e.k in ("Str", "Word") else ""
        kinds = v.of(b)
        rows = v.rows(b.low)
        guarded = asked_null(x, b.name, c.line) or re.search(r"(?i)Test-Path[^\n]*\$" + re.escape(b.name) + r"\b", x.src)
        empty = not rows or any(r[2] == "param" and not any(z.name.lower().startswith("validate") or "mandatory" in z.named for z in r[0].attrs) and r[1] is None for r in rows) or any(r[1] is not None and last_cmd(r[1]) is not None and lowname(last_cmd(r[1])) in CAN_BE_EMPTY | {"read-host"} for r in rows) or q.k == "Member"
        if re.match(r"[\\/]", rest) and empty and not guarded:
            x.hit("PSF-01", c, f"without ${b.name} the path begins at the top of the drive: {rest[:30]}".replace("\0", "..."), [b.name])
        elif kinds & {HAND, NET, FILE, TAG} and not guarded:
            x.hit("PSF-01", c, f"{x.show(e, 60)} comes from: {', '.join(sorted(kinds & STRONG))}", [b.name])
    for n in x.kind("Pipe"):
        reads = [c for c in n.cmds if c.k == "Cmd" and lowname(c) in ("get-content", "import-csv") and first_arg(c) is not None]
        writes = [c for c in n.cmds if c.k == "Cmd" and lowname(c) in ("set-content", "out-file", "export-csv", "add-content") and first_arg(c) is not None]
        if reads and writes and n.cmds[0] is reads[0]:
            a, b = x.show(first_arg(reads[0]), 200).strip("\"'"), x.show(first_arg(writes[0]), 200).strip("\"'")
            if a == b and not any(z.k == "ParamArg" and z.name.lower() == "raw" for z in reads[0].args):
                x.hit("PSF-02", n, f"{a} is read and written by the same pipe")
        for i, c in enumerate(n.cmds[:-1]):
            if c.k == "Cmd" and lowname(c) in ("format-table", "format-list", "format-wide"):
                nxt = lowname(n.cmds[i + 1]) if n.cmds[i + 1].k == "Cmd" else ""
                if nxt in ("export-csv", "where-object", "sort-object", "select-object", "convertto-csv", "convertto-json", "convertto-html", "group-object", "measure-object", "export-clixml"):
                    x.hit("PSF-09", c, f"{nxt} gets the parts of a picture and no values")
        where = next((i for i, c in enumerate(n.cmds) if c.k == "Cmd" and lowname(c) == "where-object"), None)
        first = n.cmds[0]
        if where == 1 and first.k == "Cmd":
            t = x.show(first, 200)
            name = lowname(first)
            if name in ("get-eventlog", "get-winevent") and not re.search(r"(?i)-(filter\w*|newest|maxevents|after|instanceid)", t) or name in ("get-aduser", "get-adcomputer") and re.search(r"(?i)-filter\s+['\"]?\*", t) and False or name == "get-childitem" and re.search(r"(?i)-(recurse|r)\b", t) and re.search(r"(?i)[\"' ]([A-Z]:\\?|\\\\[^\\]+\\[^\\]+)[\"' ]", t + " ") and not re.search(r"(?i)-(filter|include)", t):
                x.hit("PSF-08", n, x.show(n, 90), once="PSF-08")
    both = not x.core
    for c in x.calls:
        if c.name in ("set-content", "out-file", "add-content", "export-csv") and not has(c, "encoding", "asbytestream") and c.splat is None and x.whole and both:
            t = x.show(c, 300)
            if re.search(r"(?i)\.(json|xml|ya?ml|cfg|conf|ini|csv|sql|config|properties|toml)\b", t + (const_text(x, first_arg(c.node)) or "" if first_arg(c.node) is not None else "")):
                x.hit("PSF-03", c, x.show(c), once="PSF-03")
        if c.name == "convertto-json" and not has(c, "depth") and c.splat is None:
            up = c.node.up
            src = up.cmds[0] if up is not None and up.k == "Pipe" else None
            t = x.show(up, 400) if up is not None else ""
            deep = False
            e = strip(src) if src is not None else (param(c, "inputobject") or (c.pos[0] if c.pos else None))
            if e is not None and e.k == "Var":
                rows = [r[1] for r in v.rows(e.low) if r[1] is not None]
                deep = any(nest(r) >= 3 for r in rows) or any(lowname(last_cmd(r)) in ("convertfrom-json", "invoke-restmethod") for r in rows if last_cmd(r) is not None) or any(re.search(r"(?i)ConvertFrom-Json", x.show(r, 300)) for r in rows)
            elif e is not None:
                deep = nest(e) >= 3
            if deep:
                x.hit("PSF-04", c, x.show(c), once="PSF-04")
        if c.name == "export-csv" and not has(c, "notypeinformation", "nti", "includetypeinformation") and c.splat is None and not x.core:
            x.hit("PSF-07", c, x.show(c), once="PSF-07")
        if c.name in ("out-file", "set-content", "add-content", "new-item", "invoke-webrequest", "export-csv", "copy-item", "start-transcript"):
            a = param(c, "filepath", "path", "outfile", "destination") or (c.pos[0] if c.pos else None)
            fixed_temp(x, c, a)
        if c.name == "where-object" and re.search(r"(?i)(LastWriteTime|CreationTime)[^|}]*-lt|-lt[^|}]*(LastWriteTime|CreationTime)", x.show(c, 300)):
            up = c.node.up
            if up is not None and up.k == "Pipe" and any(q.k == "Cmd" and lowname(q) == "remove-item" or "remove-item" in x.show(q, 200).lower() for q in up.cmds) and re.search(r"(?i)backup|bak|dump|archive|\.zip|\.sql", x.show(up, 400) + x.u.path) and not re.search(r"(?i)-skip\s|-gt\s+\d+\s*\)|\.count\s+-gt|SkipLast", x.src):
                x.hit("PSF-10", c, x.show(up, 90))
    for n in x.kind("Assign"):
        if n.target.k == "Var":
            e = strip(n.value)
            if e is not None and e.k in ("Str", "Cmd") and any(c.name in ("out-file", "set-content", "add-content", "invoke-webrequest", "export-csv", "start-transcript") and re.search(r"(?i)\$" + re.escape(n.target.name) + r"\b", x.show(first_arg(c.node), 100) if first_arg(c.node) is not None else "") for c in x.calls):
                fixed_temp(x, n, e)


def fixed_temp(x, c, a):
    if a is None:
        return
    t = x.show(a, 200)
    if re.search(r"(?i)^[\"']?(\$env:te?mp\\|\$\(\$env:te?mp\)\\|c:\\temp\\|c:\\windows\\temp\\|\$\{env:te?mp\}\\|/tmp/)[^$\n]*$|^\(?Join-Path\s+\$env:te?mp\s+[\"']?[\w.-]+[\"']?\)?$", t):
        x.hit("PSF-06", c, t[:80], once="PSF-06" + t)


def first_arg(n):
    """The path of a cmdlet for files."""
    for i, a in enumerate(n.args):
        if a.k == "ParamArg" and a.name.lower() in ("path", "literalpath", "filepath", "outfile"):
            return a.value if a.value is not None else n.args[i + 1] if i + 1 < len(n.args) else None
    k = 0
    while k < len(n.args):
        a = n.args[k]
        if a.k == "ParamArg":
            k += 1 if a.value is not None or a.name.lower() in look.SWITCHES else 2
            continue
        return a
    return None


def nest(e):
    """How deep hashtables and lists stand in each other."""
    e = strip(e)
    if e is None:
        return 0
    if e.k == "Cast":
        return nest(e.x)
    if e.k == "Hash":
        return 1 + max([nest(b) for _, b in e.pairs] or [0])
    if e.k == "Array":
        return 1 + max([nest(b) for b in e.body.stmts] or [0])
    if e.k == "List":
        return max([nest(b) for b in e.items] or [0])
    return 0


# --- network
def network(x):
    v = x.v
    for c in x.calls:
        t = x.show(c, 400)
        if has(c, "skipcertificatecheck", "skipcacheck", "trustservercertificate", "skipcertificatecheck") or re.search(r"(?i)TrustServerCertificate\s*=\s*(true|yes|1)", t):
            x.hit("PSN-01", c, x.show(c), once="PSN-01")
        if c.name in ("invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "invoke-command"):
            if has(c, "allowunencryptedauthentication"):
                x.hit("PSN-03", c, "-AllowUnencryptedAuthentication")
            u = param(c, "uri", "source") or (c.pos[0] if c.pos else None)
            if u is not None:
                m = re.match(r"(?i)(http|ftp)://([^/\s\"'\0:]+)", pat(strip(u)) if strip(u).k in ("Str", "Word") else const_text(x, u).strip("\"'"))
                if m and not re.match(r"(?i)(localhost|127\.|\[?::1|169\.254\.169\.254|schemas)", m[2]):
                    x.hit("PSN-03", c, m[0], once="PSN-03" + m[0])
            if c.name in ("invoke-webrequest",) and not has(c, "usebasicparsing", "outfile") and not x.core and c.splat is None and x.whole and not re.search(r"(?i)PSDefaultParameterValues[^\n]*UseBasicParsing", x.src):
                x.hit("PSN-06", c, x.show(c), once="PSN-06")
            if c.name in ("invoke-webrequest", "invoke-restmethod") and not has(c, "timeoutsec", "operationtimeoutseconds") and c.splat is None and (inside(c.node, "While", "For") is not None and re.search(r"(?i)while\s*\(\s*\$true|start-sleep", x.src)):
                x.hit("PSN-05", c, x.show(c), once="PSN-05")
            o = param(c, "outfile", "destination")
            if o is not None and c.name in ("invoke-webrequest", "start-bitstransfer", "invoke-restmethod"):
                fetched(x, c, o)
        if c.name in ("plink", "pscp", "psftp") and c.node.up is not None and c.node.up.k == "Pipe" and re.match(r"(?i)[\"']?(echo\s+)?[\"']?y\b", x.show(c.node.up.cmds[0])) or c.name in ("new-sshsession", "new-sftpsession", "get-scpfile", "set-scpfile", "get-scpitem", "set-scpitem") and has(c, "acceptkey", "force"):
            x.hit("PSN-07", c, x.show(c))
        if c.name == "set-netfirewallprofile" and re.search(r"(?i)-enabled\s*:?\s*[\"']?(false|\$false)", t) or c.name == "netsh" and re.search(r"(?i)advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(mode=)?disable", t):
            x.hit("PSN-08", c, x.show(c))
        if c.name == "new-netfirewallrule" and re.search(r"(?i)-action\s+allow", t) and re.search(r"(?i)-direction\s+inbound", t) and not has(c, "localport", "program", "service", "remoteaddress", "icmptype") and c.splat is None:
            x.hit("PSN-08", c, "lets everything in")
    for n in x.kind("Invoke"):
        if (n.name or "").lower() in ("downloadfile", "downloadfileasync") and len(n.args) > 1:
            fetched(x, n, n.args[1])
        if (n.name or "").lower() in ("downloadfile", "downloadstring", "downloaddata") and n.args and re.match(r"(?i)[\"']http://(?!localhost|127\.)", x.show(n.args[0])):
            x.hit("PSN-03", n, x.show(n.args[0]), once="PSN-03" + x.show(n.args[0]))
    for n in x.kind("Assign"):
        t = x.show(n, 300)
        if re.search(r"(?i)ServerCertificateValidationCallback\s*=\s*\{?\s*\{?\s*(\$true|return \$true|param)|ServerCertificateValidationCallback\s*=.*TrustAll|CertificatePolicy\s*=\s*.*TrustAll|GiveUpSecurityAndAcceptAny\w*TlsHostCertificate\s*=\s*\$true|SslOptions.*-1", t):
            x.hit("PSN-01", n, x.show(n, 90))
        if re.search(r"(?i)SecurityProtocol\s*=", t) and re.search(r"(?i)\b(Ssl3|Tls|Tls11)\b(?!1[23])", re.sub(r"(?i)SecurityProtocolType", "", t.split("=", 1)[1])) :
            x.hit("PSN-02", n, x.show(n, 90))
        if re.search(r"(?i)GiveUpSecurityAndAcceptAnySshHostKey\s*=\s*\$true|SshHostKeyPolicy\s*=.*(GiveUp|AcceptNew)", t):
            x.hit("PSN-07", n, x.show(n, 90))
    if re.search(r"(?i)GiveUpSecurityAndAcceptAnySshHostKey", x.src):
        for n in x.kind("Hash"):
            for k, b in n.pairs:
                if pat(k).lower() == "giveupsecurityandacceptanysshhostkey":
                    x.hit("PSN-07", k, "the key of the server is not looked at")
    for s in x.kind("Str"):
        if re.search(r"(?i)TrustServerCertificate\s*=\s*(true|yes)", pat(s)):
            x.hit("PSN-01", s, "TrustServerCertificate", once="PSN-01")


def fetched(x, c, o):
    """A downloaded file that is started or installed without a check."""
    if re.search(r"(?i)Get-FileHash|Get-AuthenticodeSignature|\bcertutil\b.*-hashfile|sha256", x.src):
        return
    name = x.show(o, 200).strip("\"'")
    esc = re.escape(name)
    leaf = re.escape(re.split(r"[\\/]", name)[-1])
    rest = x.src[getattr(c, "node", c).stop:]
    m = re.search(r"(?im)(?:Start-Process[^\n]*(?:" + esc + "|" + leaf + r")|&\s*[\"']?(?:" + esc + "|" + leaf + r")|msiexec[^\n]*(?:" + esc + "|" + leaf + r")|Install-Package[^\n]*" + leaf + r"|Import-Module[^\n]*" + leaf + r"|Add-AppxPackage[^\n]*" + leaf + r"|^\s*(?:\.\\)" + leaf + ")", rest) if name else None
    if m:
        x.hit("PSN-04", c, f"{name[:50]} is used: {m[0].strip()[:70]}")


# --- rights, remote sessions, endpoints and settings
def rights(x):
    v = x.v
    for c in x.calls:
        t = x.show(c, 500)
        if c.name == "set-executionpolicy" and re.search(r"(?i)\b(bypass|unrestricted)\b", t) and not re.search(r"(?i)-scope\s+process", t):
            x.hit("PSR-01", c, x.show(c))
        if c.name == "convertto-securestring" and has(c, "asplaintext"):
            a = param(c, "string") or (c.pos[0] if c.pos else None)
            e = strip(a)
            if e is not None and e.k in ("Str", "Word") and e.value and looks_secret(e.value):
                x.hit("PSR-02", c, "the password stands in the script")
            elif e is not None and e.k == "Var" and any(r[1] is not None and strip(r[1]).k == "Str" and strip(r[1]).value and looks_secret(strip(r[1]).value) for r in v.rows(e.low)):
                x.hit("PSR-02", c, f"${e.name} is a fixed text")
        for name in ("password", "adminpassword", "servicepassword", "pass", "apikey", "token", "nugetapikey", "smbpassword", "passphrase"):
            a = c.params.get(name)
            e = strip(a) if a is not None else None
            if e is not None and e.k in ("Str", "Word") and e.value and looks_secret(e.value) and not e.value.startswith("$"):
                x.hit("PSR-02", c, f"-{name} of {c.name}")
        if c.name == "convertfrom-securestring" and has(c, "key"):
            k = param(c, "key")
            if k is not None and (strip(k).k in ("List", "Array") or strip(k).k == "Var" and any(r[1] is not None and (strip(r[1]).k in ("List", "Array", "Cast") or strip(r[1]).k == "Bin" and strip(r[1]).op == "..") for r in v.rows(strip(k).low))):
                x.hit("PSR-04", c, "the key stands in the script")
        if c.name == "convertto-securestring" and has(c, "key"):
            k = strip(param(c, "key"))
            if k is not None and (k.k in ("List", "Array") or k.k == "Var" and any(r[1] is not None and re.search(r"(?i)\(?\s*\d+\s*(\.\.|,)\s*\d+|get-content", x.show(r[1], 100)) for r in v.rows(k.low))):
                x.hit("PSR-04", c, "the key stands in the script or beside the file")
        if c.name == "convertfrom-securestring" and has(c, "asplaintext"):
            x.hit("PSR-03", c, x.show(c), once="PSR-03p")
        if c.name in ("set-item", "winrm") and re.search(r"(?i)TrustedHosts\W+(-Value\s+)?[\"'@{]*(TrustedHosts=)?[\"']?\*", t) or c.name in ("set-item", "winrm") and re.search(r"(?i)AllowUnencrypted\W+(-Value\s+)?[\"'=]*\$?true|AllowUnencrypted=\"?true", t) or c.name in ("set-item", "winrm") and re.search(r"(?i)Auth\\Basic\W+(-Value\s+)?[\"']?\$?true|Basic=\"?true", t) or c.name == "enable-wsmancredssp" or c.name == "enable-psremoting" and has(c, "skipnetworkprofilecheck"):
            x.hit("PSR-05", c, x.show(c, 90))
        if c.name in ("new-pssession", "invoke-command", "enter-pssession") and re.search(r"(?i)-authentication\s+[\"']?(basic|credssp)", t) and not re.search(r"(?i)https://|-usessl", t):
            x.hit("PSR-05", c, x.show(c, 90))
        if c.name in ("register-scheduledtask", "new-scheduledtaskprincipal", "schtasks"):
            if re.search(r"(?i)SYSTEM\b|-RunLevel\s+[\"']?Highest|/rl\s+highest", t) or re.search(r"(?i)-RunLevel\s+[\"']?Highest|-UserI?d?\s+[\"']?(NT AUTHORITY\\)?SYSTEM", x.src) and c.name == "register-scheduledtask":
                p = re.search(r"(?i)[A-Z]:\\(Users\\|Temp|Scripts?\\|ProgramData\\|Tools\\|Windows\\Temp)[^\"'\s]*|\$env:(temp|tmp|userprofile|appdata|localappdata|public|programdata)[^\"'\s]*", x.src)
                if p and not re.search(r"(?i)(icacls|Set-Acl)[^\n]*" + re.escape(re.split(r"\\[^\\]*$", p[0])[0]), x.src):
                    x.hit("PSR-07", c, f"{p[0][:60]} can often be changed by a user", once="PSR-07")
        if c.name in ("set-mppreference", "add-mppreference") and re.search(r"(?i)-(disable\w+\s+:?\s*(\$true|1)|exclusion\w+)", t):
            wide = re.search(r"(?i)-exclusionpath\s+[\"']?([A-Z]:\\?[\"']?(\s|$))|-exclusionextension|-disable", t)
            x.hit("PSR-08", c, x.show(c, 90) + ("; that is very wide" if wide else ""))
        if c.name in ("set-itemproperty", "new-itemproperty", "reg") and re.search(r"(?i)EnableScriptBlockLogging|EnableModuleLogging|DisableAntiSpyware|EnableLUA|DisableRealtimeMonitoring|LocalAccountTokenFilterPolicy|SmartScreenEnabled|EnableSmartScreen|RunAsPPL", t):
            m = re.search(r"(?i)(EnableScriptBlockLogging|EnableModuleLogging|EnableLUA|EnableSmartScreen|RunAsPPL)\W+.*?(-Value\s+|/d\s+)[\"']?0\b|(DisableAntiSpyware|DisableRealtimeMonitoring|LocalAccountTokenFilterPolicy)\W+.*?(-Value\s+|/d\s+)[\"']?1\b", t)
            if m:
                x.hit("PSR-08", c, x.show(c, 90))
        if c.name in ("disable-windowsoptionalfeature", "uninstall-windowsfeature") and re.search(r"(?i)defender", t):
            x.hit("PSR-08", c, x.show(c, 90))
        if c.name == "icacls" and re.search(r"(?i)/grant(:r)?\s+[\"']?(everyone|users|\*S-1-1-0|\*S-1-5-32-545|authenticated users|jeder|benutzer)[\"']?:[\"']?(\([^)]*\))*\(?(F|M)\b", t):
            x.hit("PSR-09", c, x.show(c, 90))
        if c.name == "new-object" and re.search(r"(?i)FileSystemAccessRule|RegistryAccessRule", t) and re.search(r"(?i)everyone|BUILTIN\\\\?Users|authenticated users", t) and re.search(r"(?i)fullcontrol|modify", t) or c.name in ("grant-smbshareaccess", "new-smbshare") and re.search(r"(?i)(-fullaccess|-accountname)\s+[\"']?everyone", t) and re.search(r"(?i)full", t):
            x.hit("PSR-09", c, x.show(c, 90))
        if c.name in ("write-host", "write-output", "write-verbose", "write-information", "add-content", "out-file", "write-log", "write-debug", "write-warning"):
            for a in list(c.params.values()) + c.pos:
                q = next((q for q in (a.walk() if a is not None else ()) if q.k == "Var" and secret_name(q.name) and q.low not in AUTO and not (q.up is not None and q.up.k == "Member" and (q.up.name or "").lower() in ("length", "count", "username"))), None)
                if q is not None and v.type_of(q.low, None) not in ("securestring", "pscredential", "switch", "bool", "int", "system.security.securestring") and not any(up.k == "If" and any(z is q or any(w is q for w in z.walk()) for z, _ in up.arms if z is not None) for up in ups(q)):
                    x.hit("PSR-11", c, f"${q.name}", [q.name], once="PSR-11" + q.low)
                    break
        if c.name in ("install-module", "install-package", "install-script", "update-module", "install-psresource") and not has(c, "requiredversion", "version", "maximumversion") and c.splat is None and x.whole:
            x.hit("PSR-12", c, x.show(c), once="PSR-12")
    for home, ps in v.params.items():
        for name, p in ps.items():
            t = {a.full.lower() for a in p.attrs}
            if secret_name(p.name) and ("string" in t or "system.string" in t) and re.search(r"(?i)pass(word|wd|phrase)?|pwd|secret|api_?key", p.name) and not re.search(r"(?i)hash", p.name):
                x.hit("PSR-03", p, f"${p.name} is a plain text", [p.name])
            if secret_name(p.name) and p.default is not None and strip(p.default).k == "Str" and strip(p.default).value and looks_secret(strip(p.default).value):
                x.hit("PSR-02", p, f"default of ${p.name}", [p.name])
    for n in x.kind("Invoke"):
        if (n.name or "").lower() == "getnetworkcredential" and n.up is not None and n.up.k == "Member" and (n.up.name or "").lower() == "password" or (n.name or "").lower() in ("ptrtostringauto", "ptrtostringbstr", "ptrtostringuni") or (n.name or "").lower() in ("securestringtobstr",) and False:
            x.hit("PSR-03", n, "a SecureString becomes plain text", once="PSR-03p")
        if n.static and n.obj.k == "Type" and (n.name or "").lower() == "exec":
            pass
    for n in x.kind("Assign"):
        t = n.target
        name = t.name if t.k in ("Var", "Member") else ""
        e = strip(n.value)
        if name and secret_name(name) and e is not None and e.k == "Str" and e.value and looks_secret(e.value) and not (t.k == "Var" and t.scope == "env" and False):
            x.hit("PSR-02", n, f"{x.show(t)}", [name])
        if e is not None and e.k == "Str" and e.value and re.search(r"(?i)(password|pwd)\s*=\s*([^;\s$]{4,})", e.value) and looks_secret(re.search(r"(?i)(password|pwd)\s*=\s*([^;\s$]{4,})", e.value)[2]):
            x.hit("PSR-02", n, "password in a connection text")
    for n in x.kind("Hash"):
        for k, b in n.pairs:
            e = strip(b)
            if secret_name(pat(k)) and e is not None and e.k == "Str" and e.value and looks_secret(e.value):
                x.hit("PSR-02", k, pat(k), [pat(k)])
            if pat(k).lower() == "psdscallowplaintextpassword" and x.show(b).lower() == "$true":
                x.hit("PSR-14", k, "PSDscAllowPlainTextPassword = $true")
    if x.low.endswith((".pssc", ".psrc")):
        for n in x.kind("Hash"):
            for k, b in n.pairs:
                key, t = pat(k).lower(), x.show(b, 1000)
                if key == "languagemode" and re.search(r"(?i)fulllanguage", t):
                    x.hit("PSR-06", k, "LanguageMode = FullLanguage")
                if key == "sessiontype" and re.search(r"(?i)['\"]default", t):
                    x.hit("PSR-06", k, "SessionType = Default gives all cmdlets")
                if key in ("visiblecmdlets", "visiblefunctions", "visibleexternalcommands", "visibleproviders") and e_star(b):
                    x.hit("PSR-06", k, f"{pat(k)} holds *")
                if key in ("visiblecmdlets", "visiblefunctions") and (m := re.search(r"(?i)[\"'](Invoke-Expression|Start-Process|Invoke-Command|Add-Type|New-Object|Set-Content|Copy-Item|Set-ItemProperty|New-Service|Import-Module|Start-Job|Register-ScheduledTask|Set-Service)[\"']", t)) and not re.search(r"(?i)ValidateSet|ValidatePattern", t):
                    x.hit("PSR-06", k, f"{m[1]} without limits leads out of the endpoint")
                if key == "visibleexternalcommands" and (m := re.search(r"(?i)(cmd|powershell|net|sc|reg|msiexec|wscript|cscript|psexec)\.exe", t)):
                    x.hit("PSR-06", k, f"{m[0]} leads out of the endpoint")
    if x.whole and not x.data and not x.low.endswith(".psm1") and not re.search(r"(?i)RunAsAdministrator|WindowsBuiltInRole|IsInRole|IsAdmin|Test-Admin|elevat|#Requires", x.src):
        n = next((c for c in x.calls if c.name in ("new-service", "set-netfirewallprofile", "new-netfirewallrule", "register-scheduledtask", "enable-windowsoptionalfeature", "install-windowsfeature", "set-executionpolicy") and c.home is None or c.name in ("set-itemproperty", "new-itemproperty") and re.search(r"(?i)HKLM:|HKEY_LOCAL_MACHINE", x.show(c, 300)) and c.home is None), None)
        if n is not None:
            x.hit("PSR-15", n, x.show(n))
    for f in x.kind("Func"):
        if f.how == "function" and re.match(r"(?i)(remove|stop|restart|disable|uninstall|clear|format|reset)-\w", f.name or "") and any(c.home is f and c.name in ("remove-item", "stop-service", "restart-service", "stop-process", "stop-computer", "restart-computer", "remove-aduser", "disable-adaccount", "clear-content", "remove-itemproperty", "format-volume", "uninstall-package") for c in x.calls):
            if not any("supportsshouldprocess" in a.named for a in getattr(f.body, "attrs", [])):
                x.hit("PSR-16", f, f.name, [f.name])


def e_star(b):
    b = strip(b)
    if b is None:
        return False
    if b.k == "Str":
        return b.value == "*"
    if b.k == "List":
        return any(e_star(i) for i in b.items)
    if b.k == "Array":
        return any(e_star(i) for i in b.body.stmts)
    return False


# --- versions
SHORT = {"curl": "curl", "wget": "wget", "ls": "ls", "rm": "rm", "cat": "cat", "cp": "cp", "mv": "mv", "ps": "ps", "kill": "kill", "man": "man", "diff": "diff", "sort": "sort", "sleep": "sleep", "tee": "tee", "mount": "mount"}


def versions(x):
    for c in x.calls:
        t = x.show(c, 300)
        low = (c.full or "").lower()
        if c.name in ("powershell",) and re.search(r"(?i)-v(ersion)?\s+[\"']?2(\.0)?\b", t) or c.name in ("enable-windowsoptionalfeature",) and re.search(r"(?i)MicrosoftWindowsPowerShellV2", t):
            x.hit("PSO-01", c, x.show(c, 90))
        if c.name in ("get-wmiobject", "set-wmiinstance", "invoke-wmimethod", "remove-wmiobject", "register-wmievent", "get-eventlog", "write-eventlog", "new-eventlog", "clear-eventlog", "limit-eventlog", "new-webserviceproxy", "add-pssnapin", "checkpoint-computer", "add-computer", "remove-computer", "reset-computermachinepassword", "test-computersecurechannel", "get-controlpanelitem", "start-transaction", "convertfrom-string", "set-localgroup") and c.name not in ("add-computer", "remove-computer", "set-localgroup", "checkpoint-computer") and not x.v.funcs.get(c.name):
            x.hit("PSO-02", c, c.full, once="PSO-02" + c.name)
        if low in SHORT and c.name != low and x.whole and low not in x.v.funcs:
            x.hit("PSO-04", c, f"{c.full} is {c.name} in Windows PowerShell", once="PSO-04" + low)
        if low == "sort" and False:
            pass
        if c.name == "wmic" or re.search(r"(?i)^wmic(\.exe)?$", low):
            x.hit("BAT-21", c, "wmic", once="BAT-21")
    for f in x.kind("Func"):
        if f.how == "workflow":
            x.hit("PSO-02", f, f"workflow {f.name}", once="PSO-02wf")
    if x.desktop or re.search(r"(?i)powershell(\.exe)?\s+5\.1|Windows PowerShell 5", x.src[:1500]):
        for n, what in [(n, "?:") for n in x.kind("Ternary")] + [(n, "??") for n in x.kind("Bin") if n.op == "??"] + [(n, n.op) for n in x.kind("AndOr")] + [(n, "??=") for n in x.kind("Assign") if n.op == "??="]:
            x.hit("PSO-03", n, what, once="PSO-03" + what)
        for c in x.of("foreach-object"):
            if has(c, "parallel"):
                x.hit("PSO-03", c, "-Parallel", once="PSO-03p")
    m = re.search(r"(?i)PowerShell-?/?(?:v)?(6\.\d|7\.[0-5])(?:\.\d+)?(?=[-/\w.]*\.(msi|zip|tar|deb|rpm)|/|-win)|powershell:(?:lts-)?(6\.\d|7\.[0-5])\b", x.src)
    if m and x.whole:
        line = x.src.count("\n", 0, m.start()) + 1
        if not re.match(r"\s*#", x.u.lines[line - 1] if line <= len(x.u.lines) else ""):
            x.hit("PSO-05", line, m[0])
    if x.needs and x.needs[0] in (6,) or x.needs and x.needs == (2, 0) and False:
        x.hit("PSO-05", 1, f"#Requires -Version {x.needs[0]}.{x.needs[1]}")
    f = x.u.facts
    if x.whole and not f.get("mark") and f.get("raw") and not x.core:
        for s in x.kind("Str"):
            t = pat(s)
            if re.search(r"[^\x00-\x7f]", t.replace("\0", "")) and not re.search(r"[\U0001f000-\U0001ffff\u2500-\u27bf\u2190-\u21ff]", t):
                x.hit("PSO-07", s, "in a text", once="PSO-07")
                break


def quality(x):
    if not x.whole or x.data:
        return
    v = x.v
    for f in x.kind("Func"):
        ways = 1 + sum(1 for n in f.walk() if n.k in ("If", "While", "For", "CFor", "Switch", "Catch")) + sum(len(n.arms) - 1 for n in f.walk() if n.k in ("If", "Switch")) + sum(1 for n in f.walk() if n.k == "Bin" and n.op in ("and", "or"))
        if ways > 40:
            x.hit("QLT-01", f, f"{ways} ways through {f.name}")
        if f.end - f.line > 250:
            x.hit("QLT-02", f, f"{f.end - f.line + 1} lines in {f.name}")
    if not x.low.endswith(".psm1") and not re.search(r"(?i)Export-ModuleMember|^\s*\.\s+", x.src) and x.calls:
        called = {c.name for c in x.calls} | {(s.value or "").lower() for s in x.kind("Str")} | {(s.value or "").lower() for s in x.kind("Word")}
        out = [c for c in x.calls if c.home is None]
        if len(out) > 2:
            for f in x.kind("Func"):
                if f.how == "function" and (f.name or "").lower() not in called and len(re.findall(r"(?i)(?<![\w-])" + re.escape(f.name or "") + r"(?![\w-])", re.sub(r"(?m)#.*$", "", x.src))) < 2 and not re.search(r"(?i)^(prompt|tabexpansion|global:)", f.name or ""):
                    if (f.name or "").lower() not in x.p.words(x.u):
                        x.hit("QLT-03", f, f"nobody calls {f.name}", once="QLT-03")
    if not re.search(r"(?i)Get-Variable|Invoke-Expression|\biex\b|ExpandString|^\s*\.\s+", x.src) and not x.low.endswith(".psm1"):
        used = {}
        for q in x.kind("Var"):
            if not is_target(q):
                used[q.low] = True
        for s in x.kind("Splat"):
            used[s.name.lower()] = True
        for name, rows in v.sets.items():
            if name not in used and rows[0][2] == "set" and not (target_var(rows[0][0]) is not None and target_var(rows[0][0]).scope) and name not in AUTO and name not in ("dummy", "ignore", "junk", "unused") and len(rows) == 1 and rows[0][0].op == "=":
                if name not in x.p.words(x.u):
                    x.hit("QLT-04", rows[0][0], f"${name}", [name], once="QLT-04")
    for n in x.kind("If"):
        seen = {}
        for cond, b in n.arms:
            t = x.show(cond, 300)
            if t in seen:
                x.hit("QLT-09", cond, f"the same condition as in line {seen[t]}")
            seen[t] = cond.line
        if n.other is not None and len(n.arms) == 1 and n.other.stmts and re.sub(r"\s+", " ", x.src[n.other.pos:n.other.stop]) == re.sub(r"\s+", " ", x.src[n.arms[0][1].pos:n.arms[0][1].stop]):
            x.hit("QLT-09", n, "both branches do the same")
