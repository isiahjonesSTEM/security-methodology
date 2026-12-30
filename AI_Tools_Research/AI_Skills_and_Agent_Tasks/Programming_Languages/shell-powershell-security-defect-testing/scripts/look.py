"""What the checks share: one form for the commands of all languages, where values come from, and small questions about the tree."""
import os
import re

import batmodel

ARGS, HAND, FILE, NET, WEB, TAG, BUILD, NAMES, ENV, PARAM = "arguments", "keyboard", "file", "network", "web request", "device or message", "build pipeline", "file names", "environment", "argument of the function"
OUTSIDE = {ARGS, HAND, FILE, NET, WEB, TAG, BUILD, PARAM}
STRONG = {HAND, FILE, NET, WEB, TAG, BUILD, ARGS}
PREFIX = {"sudo", "doas", "env", "nohup", "exec", "command", "builtin", "time", "timeout", "nice", "ionice", "busybox", "stdbuf", "setsid", "chroot", "flock", "gtimeout", "eatmydata", "chrt", "taskset", "unbuffer", "watch", "faketime", "su-exec", "gosu", "noglob", "runuser"}
TAKES = {"sudo": "ugpCcrtTRDh", "timeout": "ks", "env": "uCS", "nice": "n", "ionice": "cnp", "flock": "wEc", "chrt": "TPD", "stdbuf": "ioe", "doas": "uC", "watch": "n", "runuser": "ugG", "gtimeout": "ks"}
FETCH = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "lynx", "http", "aws", "gh", "dig", "nslookup", "host", "getent", "aria2c", "fetch", "ftp", "telnet"}
DEVICE = {"mosquitto_sub", "snmpget", "snmpwalk", "snmpbulkwalk", "mbpoll", "modpoll", "mbget", "bacrp", "bacepics", "opcua-client", "uaread", "opcua", "minicom", "cu", "stty", "mqtt", "candump", "i2cget", "gpioget", "read_plc", "plctag", "uals", "hub-ctrl", "redis-cli", "upsc", "ipmitool", "modbus", "modbus_client", "mqttcli", "lp-read", "nodered", "influx", "psql", "mysql", "sqlite3", "sqlcmd", "isql"}
READS = {"cat", "head", "tail", "grep", "egrep", "fgrep", "awk", "gawk", "mawk", "sed", "cut", "jq", "xmllint", "sort", "uniq", "tac", "strings", "zcat", "xmlstarlet", "yq", "od", "xxd", "hexdump", "tr", "perl", "python", "python3", "column", "paste", "nl", "rev", "fold"}
PASS = {"echo", "printf", "basename", "dirname", "realpath", "readlink", "tr", "sed", "awk", "gawk", "cut", "grep", "egrep", "xargs", "sort", "uniq", "head", "tail", "tee", "cat", "rev", "jq", "base64", "iconv", "fold", "perl", "python3", "python", "expand"}
CLEAN = {"date", "wc", "id", "whoami", "hostname", "uname", "nproc", "pwd", "mktemp", "tput", "stat", "du", "df", "arch", "getconf", "seq", "expr", "bc", "sha256sum", "md5sum", "sha1sum", "cksum", "test", "pgrep", "pidof", "logname", "dpkg", "rpm", "lsb_release", "which", "type", "command", "git", "systemctl", "openssl", "docker", "uptime", "free", "nvcc", "gcc", "cmake", "tty", "stty", "locale", "blkid", "lsblk", "findmnt", "mount", "ip", "ifconfig", "ps"}
CGI = re.compile(r"^(QUERY_STRING|REQUEST_URI|PATH_INFO|HTTP_\w+|CONTENT_(TYPE|LENGTH)|REMOTE_(USER|HOST)|SCRIPT_NAME|POST_\w+|REQUEST_BODY)$")
SETS = {"PATH", "HOME", "PWD", "OLDPWD", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "IFS", "RANDOM", "SECONDS", "LINENO", "HOSTNAME", "HOSTTYPE", "OSTYPE", "MACHTYPE", "BASH", "BASH_SOURCE", "BASH_VERSION", "BASH_VERSINFO", "BASH_REMATCH", "FUNCNAME", "PIPESTATUS", "REPLY", "UID", "EUID", "PPID", "OPTARG", "OPTIND", "COLUMNS", "LINES", "PS1", "PS2", "PS3", "PS4", "TMPDIR", "EDITOR", "PAGER", "DISPLAY", "SHLVL", "BASHPID", "GROUPS", "DIRSTACK", "COMP_WORDS", "COMP_CWORD", "COMP_LINE", "COMP_POINT", "COMPREPLY", "EPOCHSECONDS", "EPOCHREALTIME", "MAPFILE", "BASH_ENV", "BASH_COMMAND", "BASH_LINENO", "BASH_SUBSHELL", "SUDO_USER", "SUDO_UID", "SUDO_GID", "MAIL", "TZ", "KSH_VERSION", "ZSH_VERSION", "ZSH_NAME", "status", "pipestatus", "COPROC", "TIMEFORMAT", "HISTFILE", "HISTSIZE", "INSIDE_EMACS", "MANPATH", "LD_LIBRARY_PATH", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SSH_AUTH_SOCK", "OPTERR", "BASH_XTRACEFD", "VISUAL", "BROWSER", "XDG_SESSION_TYPE", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY", "NOTIFY_SOCKET", "LISTEN_FDS", "MAINPID", "CREDENTIALS_DIRECTORY", "INVOCATION_ID"}


def base(x):
    return x.rsplit("/", 1)[-1] if x else ""


class Call:
    """One command of any language. args holds the words behind the name; prefix holds sudo, timeout and the like."""
    def __init__(self, u, node, line, name, args, prefix=(), assigns=()):
        self.u, self.node, self.line, self.full, self.args, self.prefix, self.assigns = u, node, line, name or "", args, set(prefix), assigns
        self.name = re.sub(r"(?i)\.(exe|com)$", "", base((name or "").replace("\\", "/") if u.lang != "unix" else (name or ""))).lower() if u.lang != "unix" else base(name)
        self.home, self.end = getattr(node, "home", None), max(getattr(node, "end", line) or line, line)
        self.redirs = getattr(node, "redirs", [])

    @property
    def text(self):
        return " ".join(words(self.args))

    def flag(self, short="", *longs):
        """Whether an option is there: one of the letters behind a single -, or one of the long names."""
        for a in self.args:
            v = pat(a)
            if v == "--" and self.name not in ("ssh", "git"):
                break
            if any(v == x or v.startswith(x + "=") for x in longs):
                return True
            if short and re.fullmatch(r"-[A-Za-z0-9]+", v) and any(c in v[1:] for c in short):
                return True
        return False

    def value(self, *names):
        """The word behind an option, or in it: -o x, --out x, --out=x. Returns the word or None."""
        for i, a in enumerate(self.args):
            v = pat(a)
            for n in names:
                if v == n:
                    return self.args[i + 1] if i + 1 < len(self.args) else None
                if len(n) == 2 and len(v) > 2 and re.fullmatch(r"-[A-Za-z]+", v) and v.endswith(n[1]) and i + 1 < len(self.args):
                    return self.args[i + 1]
                if n.startswith("--") and v.startswith(n + "=") or len(n) == 2 and v.startswith(n) and not v.startswith("--") and len(v) > 2:
                    return a
        return None

    def plain(self):
        """The words that are no options."""
        out, stop = [], False
        for a in self.args:
            v = pat(a)
            if v == "--" and not stop:
                stop = True
            elif stop or not (v.startswith("-") and len(v) > 1):
                out.append(a)
        return out


def pat(w):
    """Text of a word with \\0 for what is not fixed."""
    if isinstance(w, str):
        return w
    if hasattr(w, "pat"):
        return w.pat()
    k = w.k
    if k == "Word":
        if w.value is not None:
            return w.value
        if w.parts and hasattr(w.parts[0], "text") and w.parts[0].k == "lit" or any(p.k in ("var", "cmd") for p in w.parts if hasattr(p, "k")):
            return "".join(p.text if p.k == "lit" else "\0" for p in w.parts)
        return re.sub(r"\$\{[^}]*\}|\$\([^)]*\)|\$[\w:]+", "\0", getattr(w, "text", ""))
    if k == "Str":
        return "".join(p if isinstance(p, str) else "\0" for p in w.parts)
    if k == "Num":
        return w.text
    if k == "ParamArg":
        return "-" + w.name + (":" + pat(w.value) if w.value is not None else "")
    if k == "List":
        return ",".join(pat(x) for x in w.items)
    if k == "Paren" and w.x is not None:
        return pat(w.x)
    if k == "Bin" and w.op == "+":
        return pat(w.l) + pat(w.r)
    return "\0"


def words(ws):
    return [pat(w) for w in ws]


def unwrap(ws):
    """(prefixes, words without sudo, timeout and the like)."""
    pre = []
    while ws:
        name = base(ws[0].value or "")
        if name not in PREFIX or len(ws) == 1 and name in ("exec", "env", "time", "command"):
            break
        i, takes = 1, TAKES.get(name, "")
        while i < len(ws):
            v = ws[i].value or ""
            if v == "--":
                i += 1
                break
            if name in ("env", "sudo") and re.match(r"\w+=", ws[i].pat()):
                i += 1
                continue
            if v.startswith("-") and len(v) > 1:
                i += 1 + (len(v) == 2 and v[1] in takes)
                if name == "command" and v in ("-v", "-V"):
                    return pre, ws
                continue
            break
        if name in ("timeout", "gtimeout", "chroot", "flock", "su-exec", "gosu", "taskset") and i < len(ws):
            i += 1
        if name == "sudo" and any((w.value or "") in ("-s", "-i", "-e", "-l", "-v") for w in ws[1:i]) and i >= len(ws):
            break
        if i >= len(ws):
            break
        pre.append(name)
        pre += [w.value for w in ws[1:i] if w.value and w.value.startswith("-")]
        ws = ws[i:]
    return pre, ws


def calls_of(u):
    """Every command of a unit, in the order of the lines."""
    out = []
    if u.lang == "unix":
        for n in u.body.walk():
            if n.k == "Simple" and n.words:
                pre, ws = unwrap(n.words)
                out.append(Call(u, n, n.line, ws[0].value if ws[0].value is not None else ws[0].pat(), ws[1:], pre, n.assigns))
    elif u.lang == "powershell":
        for n in u.body.walk():
            if n.k == "Cmd":
                c = Call(u, n, n.line, n.name if n.name is not None else pat(n.word), n.args)
                c.params, c.pos = {}, []
                i = 0
                while i < len(n.args):
                    a = n.args[i]
                    if a.k == "ParamArg":
                        if a.value is not None:
                            c.params[a.name.lower()] = a.value
                        elif i + 1 < len(n.args) and n.args[i + 1].k not in ("ParamArg",) and a.name.lower() not in SWITCHES:
                            c.params[a.name.lower()] = n.args[i + 1]
                            i += 1
                        else:
                            c.params[a.name.lower()] = None
                    else:
                        c.pos.append(a)
                    i += 1
                c.name = ALIAS.get(c.name, c.name)
                c.splat = next((a.name for a in n.args if a.k == "Splat"), None)
                out.append(c)
    elif u.lang == "batch":
        for n in u.body.walk():
            if n.k == "Cmd" and n.name:
                c = Call(u, n, n.line, n.name, [m[0] for m in re.finditer(r'(?:"[^"]*"|[^\s"])+', n.tail)])
                c.name, c.tail = n.low, n.tail
                if n.low == "call" and n.tail and not n.tail.startswith(":"):
                    pass
                out.append(c)
    elif u.lang == "tcl":
        for n in u.body.walk():
            if n.k in ("Cmd", "Proc"):
                out.append(Call(u, n, n.line, n.name or pat(n.words[0]), n.words[1:]))
    return out


SWITCHES = {"force", "recurse", "r", "verbose", "whatif", "wait", "passthru", "nonewline", "append", "noclobber", "notypeinformation", "usebasicparsing", "asplaintext", "asjob", "quiet", "raw", "nonewwindow", "autosize", "unique", "file", "directory", "hidden", "leaf", "parent", "resolve", "casesensitive", "simplematch", "allmatches", "notmatch", "descending", "skipcertificatecheck", "allowunencryptedauthentication", "useculture", "ascii", "allowclobber", "skippublishercheck", "enableexit", "online", "all", "norestart", "wrap", "compress", "asarray", "ashashtable", "newwindow", "async", "disablenamechecking", "global", "usedefaultcredentials", "encryptconnection", "noprofile", "noninteractive", "nologo", "exact", "allusers", "isvalid", "acceptkey", "examples", "full", "detailed", "listavailable", "scriptblocklogging", "runasadministrator"}
ALIAS = {"iex": "invoke-expression", "iwr": "invoke-webrequest", "irm": "invoke-restmethod", "icm": "invoke-command", "saps": "start-process", "start": "start-process", "gc": "get-content", "sc": "set-content", "ri": "remove-item", "rm": "remove-item", "del": "remove-item", "rmdir": "remove-item", "rd": "remove-item", "erase": "remove-item", "gci": "get-childitem", "ls": "get-childitem", "dir": "get-childitem", "gwmi": "get-wmiobject", "cp": "copy-item", "copy": "copy-item", "cpi": "copy-item", "mv": "move-item", "move": "move-item", "mi": "move-item", "cat": "get-content", "type": "get-content", "?": "where-object", "where": "where-object", "%": "foreach-object", "foreach": "foreach-object", "select": "select-object", "echo": "write-output", "write": "write-output", "sleep": "start-sleep", "ft": "format-table", "fl": "format-list", "sls": "select-string", "kill": "stop-process", "spps": "stop-process", "sp": "set-itemproperty", "gp": "get-itemproperty", "ni": "new-item", "md": "new-item", "mkdir": "new-item", "epcsv": "export-csv", "ipcsv": "import-csv", "ipmo": "import-module", "nmo": "new-module", "gsv": "get-service", "sasv": "start-service", "spsv": "stop-service", "gps": "get-process", "ps": "get-process", "sort": "sort-object", "measure": "measure-object", "tee": "tee-object", "cd": "set-location", "sl": "set-location", "chdir": "set-location", "pushd": "push-location", "popd": "pop-location", "gal": "get-alias", "oh": "out-host", "cls": "clear-host", "clear": "clear-host", "curl": "invoke-webrequest", "wget": "invoke-webrequest", "nsn": "new-pssession", "etsn": "enter-pssession", "rsn": "remove-pssession", "h": "get-history", "history": "get-history", "man": "help", "ii": "invoke-item", "iwmi": "invoke-wmimethod", "swmi": "set-wmiinstance", "gcim": "get-ciminstance", "icim": "invoke-cimmethod", "diff": "compare-object", "compare": "compare-object", "set": "set-variable", "sv": "set-variable", "gv": "get-variable", "gm": "get-member", "group": "group-object", "gu": "get-unique", "lp": "out-printer", "rjb": "remove-job", "sajb": "start-job", "wjb": "wait-job", "rcjb": "receive-job", "gjb": "get-job", "asnp": "add-pssnapin", "rvpa": "resolve-path", "tnc": "test-netconnection"}


def is_test(path):
    return bool(re.search(r"(?i)(^|/)(tests?|testing|testsuite|t|spec|unittests?|fixtures?|testdata)/|\.tests?\.(ps1|sh|bash|tcl)$|(^|/)test[_-][\w.-]+\.(sh|ps1|bash|tcl|exp|bat)$|_test\.(sh|bash|tcl)$|\.bats$", path))


class Mark:
    """What a report needs to know about the function that a line stands in."""
    def __init__(self, scope, line, end):
        self.scope, self.line, self.end, self.start = scope, line, end, line


def scope(u, n):
    """The function around a node as Mark, or None."""
    h = n if getattr(n, "k", "") in ("Func", "Proc") else getattr(n, "home", None)
    if h is None:
        return None
    if h.k == "Label":
        ends = [x.line for x in u.body.stmts if x.k == "Label" and x.line > h.line]
        return Mark(":" + h.name, h.line, (min(ends) - 1) if ends else len(u.lines))
    return Mark(getattr(h, "fname", None) or getattr(h, "name", "") or "<script>", h.line, h.end)


def ups(n):
    n = getattr(n, "up", None)
    while n is not None:
        yield n
        n = getattr(n, "up", None)


def inside(n, *kinds):
    return next((x for x in ups(n) if x.k in kinds), None)


def outer(n):
    """The statement that stands directly in a block."""
    while n.up is not None and n.up.k != "Block":
        n = n.up
    return n


def later(n):
    """Statements behind this one in the same block, then those behind the block around it."""
    s = outer(n)
    while s is not None and s.up is not None:
        rows = s.up.stmts
        k = next((i for i, x in enumerate(rows) if x is s), None)
        if k is not None:
            yield from rows[k + 1:]
        if s.up.up is None or s.up.up.k in ("Func", "Proc", "Script"):
            break
        s = outer(s.up)


def earlier(n):
    s = outer(n)
    while s is not None and s.up is not None:
        rows = s.up.stmts
        k = next((i for i, x in enumerate(rows) if x is s), None)
        if k is not None:
            yield from reversed(rows[:k])
        if s.up.up is None:
            break
        s = outer(s.up)


def asked(n):
    """Whether the success of a command is looked at: it stands in a condition, or && or || follows, or $? is used right after it."""
    x, up = n, n.up
    while up is not None:
        if up.k == "Pipe":
            if up.neg:
                return True
            if up.cmds[-1] is not x and not getattr(up, "asks_all", False):
                return False
        elif up.k == "AndOr":
            if up.l is x or up.op == "&&" and up.r is x and up.up is not None and up.up.k == "AndOr" and up.up.l is up:
                return True
            if up.r is x and up.op == "||":
                return False
        elif up.k == "Block":
            if up.up is not None and up.up.k in ("If",) and any(c is up for c, _ in up.up.arms) and up.stmts[-1] is x:
                return True
            if up.up is not None and up.up.k == "While" and up.up.cond is up and up.stmts[-1] is x:
                return True
            k = next((i for i, s in enumerate(up.stmts) if s is x), None)
            if k is not None and k + 1 < len(up.stmts):
                nxt = up.stmts[k + 1]
                if any(p.k == "var" and p.name in ("?", "PIPESTATUS") for p in nxt.walk()):
                    return True
                return False
            if up.up is not None and up.up.k in ("Group", "Subshell"):
                x, up = up.up, up.up.up
                continue
            if up.up is not None and up.up.k == "Func":
                return "last"
            return False
        x, up = up, up.up
    return False


# --- where values of a shell script come from
class Values:
    """Per file: what each variable is set to, where that comes from, and whether it can be empty."""
    def __init__(self, u, calls):
        self.u, self.calls, self.sets, self.kinds = u, calls, {}, {}
        self.params, self.funcs, self.asking, self.known = {}, u.funcs, set(), set()
        src = u.source
        self.errexit = bool(re.search(r"(?m)^\s*set\s+(?:-o\s+\w+\s+)*-\w*e|set\s+-o\s+errexit|^#!.*\s-\w*e", src))
        self.nounset = bool(re.search(r"(?m)^\s*set\s+(?:-o\s+\w+\s+)*-\w*u|set\s+(?:-\w+\s+)*-\w*o\s+nounset|^#!.*\s-\w*u", src))
        self.pipefail = bool(re.search(r"\bpipefail\b", src)) or bool(u.facts.get("pipefail")) or u.facts.get("origin") == "github" and u.dialect == "bash" and bool(re.search(r"shell\s*:\s*bash", "\n".join(u.lines)))
        if u.facts.get("origin") in ("github", "make", "gitlab", "travis"):
            self.errexit = True
        self.collect()
        self.spread()

    def put(self, name, node, value, how, home, extra=None):
        self.sets.setdefault(name, []).append((node, value, how, home, extra))

    def collect(self):
        for n in self.u.body.walk():
            if n.k == "Assign":
                self.put(n.name, n, n.value, "list" if n.items is not None else "index" if n.index is not None else "set", n.home, n.items)
            elif n.k == "For":
                self.put(n.var, n, None, "for", n.home, n.words)
            elif n.k == "CFor":
                for m in re.finditer(r"([A-Za-z_]\w*)\s*(?:=|\+\+|--|[-+*/]=)", n.text):
                    self.put(m[1], n, None, "number", n.home)
            elif n.k == "Arith" or n.k == "arith":
                for m in re.finditer(r"([A-Za-z_]\w*)\s*(?:=(?!=)|\+\+|--|[-+*/%|&^]=)|(?:\+\+|--)([A-Za-z_]\w*)", n.text):
                    self.put(m[1] or m[2], n, None, "number", n.home)
            elif n.k == "var" and n.op in (":=", "=") and n.arg is not None:
                self.put(n.name, n, n.arg, "set", n.home)
            elif n.k == "Redir" and n.fd.startswith("{"):
                self.put(n.fd[1:-1], n, None, "number", n.home)
        for c in self.calls:
            ws = c.args
            if c.name == "read":
                names = [w.value for w in ws if w.value and re.fullmatch(r"[A-Za-z_]\w*", w.value)]
                for opt in ("-p", "-t", "-n", "-N", "-d", "-u", "-i"):
                    v = c.value(opt)
                    if v is not None and v.value in names:
                        names.remove(v.value)
                m = re.search(r"(?:^|\s)([A-Za-z_]\w*)\?", c.text)
                for x in names or ([m[1]] if m else ["REPLY"]):
                    self.put(x, c.node, None, "read", c.home, c)
            elif c.name in ("mapfile", "readarray"):
                names = [w.value for w in ws if w.value and re.fullmatch(r"[A-Za-z_]\w*", w.value)]
                self.put(names[-1] if names else "MAPFILE", c.node, None, "read", c.home, c)
            elif c.name == "getopts" and len(ws) > 1 and ws[1].value:
                self.put(ws[1].value, c.node, None, "getopts", c.home)
            elif c.name == "printf" and ws and ws[0].value == "-v" and len(ws) > 1 and ws[1].value:
                self.put(ws[1].value, c.node, ws[-1], "set", c.home)
            elif c.name in ("export", "local", "declare", "typeset", "readonly", "unset", "integer"):
                for w in ws:
                    if w.value and re.fullmatch(r"[A-Za-z_]\w*", w.value):
                        self.put(w.value, c.node, None, "number" if c.flag("i") else "name" if c.name != "unset" else "unset", c.home)
            elif c.name == "let":
                for m in re.finditer(r"([A-Za-z_]\w*)\s*(?:=|\+\+|--|[-+*/%]=)", c.text):
                    self.put(m[1], c.node, None, "number", c.home)
            elif c.name in ("dialog", "whiptail", "zenity") or c.name in ("wait",) and c.value("-p"):
                pass

    def spread(self):
        """Kinds of every variable, until nothing changes."""
        use = {}
        for c in self.calls:
            if c.name in self.funcs and c.node.words:
                use.setdefault(c.name, []).append(c)
        self.used = use
        for _ in range(8):
            before = {k: set(v) for k, v in self.kinds.items()}, {k: set(v) for k, v in self.params.items()}
            for name, cs in use.items():
                for c in cs:
                    for i, w in enumerate(c.args, 1):
                        self.params.setdefault((name, str(i)), set()).update(self.of(w))
                        for all_ in "@*":
                            self.params.setdefault((name, all_), set()).update(self.of(w))
            for name, rows in self.sets.items():
                k = self.kinds.setdefault(name, set())
                for node, value, how, home, extra in rows:
                    if how in ("set", "index"):
                        k |= self.of(value) if value is not None else set()
                    elif how in ("list", "for"):
                        for w in extra or ():
                            k |= self.of(w)
                            if how == "for" and any(p.k == "glob" for p in w.parts):
                                k.add(NAMES)
                        if how == "for" and not node.given:
                            k.add(ARGS if home is None else PARAM)
                    elif how == "read":
                        k |= self.of_read(node, extra)
                    elif how == "getopts":
                        pass
            if before == ({k: set(v) for k, v in self.kinds.items()}, {k: set(v) for k, v in self.params.items()}):
                break

    def of_read(self, node, c):
        for r in getattr(node, "redirs", []):
            if r.op == "<<<":
                return self.of(r.to)
            if r.op == "<":
                return {FILE} | self.of_proc(r.to)
            if r.op == "<<":
                return set()
        x = node
        for up in ups(node):
            if up.k == "Pipe" and up.cmds[0] is not x:
                k = next((i for i, m in enumerate(up.cmds) if m is x), 1)
                got = self.of_cmds(up.cmds[:k])
                return got
            for r in getattr(up, "redirs", None) or []:
                if r.op == "<":
                    return {FILE} | self.of_proc(r.to) if not any(p.k == "proc" for p in r.to.parts) else self.of_proc(r.to)
                if r.op == "<<<":
                    return self.of(r.to)
                if r.op in ("<<", "<<-"):
                    return set()
            if up.k == "Func":
                break
            x = up
        return {HAND}

    def of_proc(self, w):
        out = set()
        for p in w.parts:
            if p.k == "proc":
                out |= self.of_block(p.body)
        return out

    def of_block(self, b):
        out = set()
        for s in b.stmts:
            out |= self.of_node(s)
        return out

    def of_node(self, s):
        if s.k == "Pipe":
            return self.of_cmds(s.cmds)
        if s.k == "AndOr":
            return self.of_node(s.l) | self.of_node(s.r)
        if s.k in ("Group", "Subshell"):
            return self.of_block(s.body)
        if s.k == "Simple":
            return self.of_cmds([s])
        if s.k == "If":
            return set().union(*(self.of_block(b) for _, b in s.arms)) | (self.of_block(s.other) if s.other else set())
        return set()

    def of_cmds(self, cmds):
        """What the output of a pipe can hold."""
        got = set()
        for i, s in enumerate(cmds):
            if s.k != "Simple":
                got |= self.of_node(s)
                continue
            if not s.words:
                for r in s.redirs:
                    if r.op == "<":
                        got.add(FILE)
                continue
            _, ws = unwrap(s.words)
            name = base(ws[0].value or "")
            if name in self.funcs:
                continue
            mine = set()
            for w in ws[1:]:
                mine |= self.of(w)
            fixed = [w for w in ws[1:] if not w.pat().startswith("-")]
            if name in DEVICE:
                got = {TAG}
            elif name in FETCH and name not in ("getent", "host", "nslookup", "dig"):
                got = {NET}
            elif name in ("ls", "find", "locate"):
                got = got | {NAMES}
            elif name in ("wc", "sha256sum", "md5sum", "cksum", "bc", "expr", "seq", "date"):
                got = set()
            elif name in ("cat", "head", "tail", "tac", "strings", "zcat", "sort") and fixed and any(not re.fullmatch(r"-?\d+", w.pat()) for w in fixed) and i == 0:
                got = got | ({FILE} if not re.match(r"/(sys|proc)/", fixed[-1].pat()) else set())
            elif name in ("grep", "egrep", "awk", "gawk", "sed", "jq", "cut", "yq") and i == 0 and len(fixed) > 1:
                got = got | ({FILE} if not re.match(r"/(sys|proc|etc/os-release)", fixed[-1].pat()) else set())
            elif name in ("tr", "cut", "sed", "awk", "grep") and i and name == "tr" and re.search(r"-\w*c\w*d|-\w*d\w*c", " ".join(words(ws[1:]))):
                got = set()
            elif name in PASS:
                got = got | mine
            elif name in CLEAN:
                got = set()
            elif name in ("dialog", "whiptail", "zenity", "kdialog"):
                got = {HAND}
            for r in s.redirs:
                if r.op == "<" and name in READS:
                    got.add(FILE)
                if r.op == "<<<":
                    got |= self.of(r.to)
            if name in ("grep", "egrep") and (i and re.search(r"\^\[0-9", " ".join(words(ws[1:]))) or any(re.fullmatch(r"-\w*[cq]\w*", w.pat()) for w in ws[1:])):
                got = set()
        return got

    def of_var(self, p):
        if p.name.isdigit() or p.name in "@*":
            if p.home is None:
                return {ARGS} if p.name != "0" and self.u.facts.get("origin") in (None, "file", "uboot") else set()
            key = (p.home.name, p.name)
            if p.home.name in self.used:
                return set(self.params.get(key, ()))
            return {PARAM}
        if p.name in ("?", "#", "$", "!", "-", "_", "0", ""):
            return set()
        if p.op == "length":
            return set()
        if CGI.match(p.name):
            return {WEB}
        if p.name == "SSH_ORIGINAL_COMMAND":
            return {NET}
        if p.name == "OPTARG":
            return {ARGS}
        if p.name in ("REPLY",) and "REPLY" not in self.sets:
            return set()
        return set(self.kinds.get(p.name, ()))

    def of(self, w):
        """Where the text of a word can come from."""
        if w is None:
            return set()
        out = set()
        for p in w.parts:
            if p.k == "var":
                out |= self.of_var(p)
                if p.arg is not None and p.op in (":-", "-", ":=", "=", ":+", "+"):
                    out |= self.of(p.arg)
            elif p.k in ("cmd", "proc"):
                out |= self.of_block(p.body)
            elif p.k == "lit" and "GITHUBVALUE" in p.text:
                out.add(BUILD)
        return out

    # what is known about a variable
    def numeric(self, name):
        rows = self.sets.get(name)
        if name in ("?", "#", "$", "!", "SECONDS", "RANDOM", "UID", "EUID", "PPID", "LINENO", "OPTIND", "BASHPID", "SHLVL", "COLUMNS", "LINES", "EPOCHSECONDS"):
            return True
        if not rows or ("number", name) in self.asking:
            return bool(rows)
        self.asking.add(("number", name))
        try:
            return self.all_numbers(name, rows)
        finally:
            self.asking.discard(("number", name))

    def all_numbers(self, name, rows):
        for node, value, how, home, extra in rows:
            if how == "number":
                continue
            if how in ("name", "unset"):
                continue
            if how == "for" and extra and all(re.fullmatch(r"[\d.{}]+", w.text) or any(p.k == "cmd" and "seq" in first_word(p.body) for p in w.parts) for w in extra):
                continue
            if how not in ("set",):
                return False
            if value is None:
                return False
            if not all(p.k == "arith" or p.k == "lit" and re.fullmatch(r"-?\d*", p.text) or p.k == "var" and (p.op == "length" or p.name in ("?", "#", "$", "!", "SECONDS") or p.name != name and self.numeric(p.name) if p.name != name else True) or p.k == "cmd" and re.search(r"(^|\s|\|)\s*(wc|nproc|expr|date \+%s|id -u|stat -c ?%[sY]|stat -c|cksum|seq|pgrep|pidof)\b", block_text(p.body)) for p in value.parts):
                return False
        return True

    def constants(self, name):
        """The fixed texts a variable can have, or None when something else is possible."""
        rows, out = self.sets.get(name), []
        if not rows:
            return None
        for node, value, how, home, extra in rows:
            if how == "name":
                continue
            if how == "for" and extra and all(w.value is not None for w in extra):
                out += [w.value for w in extra]
                continue
            if how != "set" or node.k == "Assign" and node.op == "+=":
                return None
            if value is None:
                out.append("")
            elif value.value is not None:
                out.append(value.value)
            else:
                return None
        return out or None

    def checked(self, name, before=None):
        """Whether the file asks if the variable is empty, or gives it a value, before the line."""
        v = re.escape(name)
        for n, row in enumerate(self.u.source.split("\n"), self.u.body.line if self.u.facts.get("origin") not in (None, "file") else 1):
            if before is not None and n > before:
                break
            if name.isdigit() and re.search(r"\$#|\(\(\s*#|\$\{#\}", row):
                return True
            if re.search(r"-[zn]\s+\"?\$\{?" + v + r"\b|\$\{" + v + r":?\?|\[\[?\s+!?\s*\"?\$\{?" + v + r"\}?\"?\s+\]|\$\{" + v + r"(?::-|:=)[^}\s]", row):
                return True
            if re.search(r"(?:\"|x)\$\{?" + v + r"\}?\"?\s*(?:=|==|!=)\s*(?:\"\"|''|x\b)", row):
                return True
            if re.search(r"-[defrsx]\s+\"?\$\{?" + v + r"\}?[\"\s]", row):
                return True
        return False

    def can_be_empty(self, p):
        """(yes or no, reason). p is a use of a variable."""
        if p.name in self.asking:
            return False, ""
        self.asking.add(p.name)
        try:
            return self.empty(p)
        finally:
            self.asking.discard(p.name)

    def empty(self, p):
        if p.op in (":?", "?") or p.op in (":-", ":=", "-", "=") and p.arg is not None and (p.arg.value or p.arg.value is None and self.never_empty(p.arg)):
            return False, ""
        name = p.name
        if name in ("$", "#", "?", "0", "PWD", "HOME", "RANDOM", "UID", "EUID", "!", "SECONDS", "HOSTNAME", "USER") and name != "HOME":
            return False, ""
        if self.checked(name, p.line):
            return False, ""
        if name.isdigit():
            if p.home is not None and p.home.name in self.used:
                bad = [c for c in self.used[p.home.name] if len(c.args) < int(name) and not any(q.k == "var" and q.name in "@*" for w in c.args for q in w.parts)]
                if bad:
                    return True, f"line {bad[0].line} calls {p.home.name} without it"
                for c in self.used[p.home.name]:
                    if len(c.args) >= int(name):
                        w = c.args[int(name) - 1]
                        if len(w.parts) == 1 and w.parts[0].k == "var" and w.parts[0] is not p and not w.parts[0].name.isdigit():
                            got, why = self.can_be_empty(w.parts[0]) if w.parts[0].name != name else (False, "")
                            if got:
                                return got, why
                return False, ""
            return not self.nounset, "it is an argument that may be missing"
        rows = [r for r in self.sets.get(name, ()) if r[2] != "name"]
        if not rows:
            if self.nounset or name in SETS or name in self.known:
                return False, ""
            return True, "nothing in this file sets it"
        for node, value, how, home, extra in rows:
            if how in ("for", "number", "list", "index"):
                continue
            if how == "read":
                return True, f"read in line {node.line} can give nothing"
            if how == "unset":
                continue
            if how != "set":
                continue
            if value is None or value.value == "":
                if len(rows) == 1 or not any(r[0].line > node.line for r in rows):
                    return True, f"line {node.line} makes it empty"
                continue
            if self.never_empty(value):
                continue
            if len(value.parts) == 1:
                q = value.parts[0]
                if q.k == "var" and q.name != name:
                    if q.op in ("##", "#", "%", "%%", "/", "//") :
                        return True, f"line {node.line} can cut everything off"
                    got, why = self.can_be_empty(q)
                    if got:
                        return True, f"line {node.line}: {why}"
                elif q.k == "cmd":
                    if self.errexit and not getattr(node, "declared", None) and not re.search(r"\|", block_text(q.body)) or asked(outer(node)) or re.match(r"\s*(pwd|cd\b.*pwd|dirname|date|hostname|whoami|id|uname|basename)\b", block_text(q.body)):
                        continue
                    return True, f"the command in line {node.line} can fail or give nothing"
        return False, ""

    def never_empty(self, w):
        return any(p.k == "lit" and p.text.strip("/ ") for p in w.parts) or any(p.k == "arith" for p in w.parts)

    def spaces(self, p):
        """Whether the value can hold blanks or signs of a pattern."""
        if self.numeric(p.name) or p.op == "length":
            return False
        const = self.constants(p.name)
        if const is not None:
            return any(re.search(r"[\s*?\[]", c) for c in const) and "some"
        return True


def first_word(b):
    s = b.stmts[0] if b.stmts else None
    while s is not None and s.k in ("Pipe", "AndOr"):
        s = s.cmds[0] if s.k == "Pipe" else s.l
    return s.words[0].text if s is not None and s.k == "Simple" and s.words else ""


def block_text(b):
    from shmodel import show
    return "; ".join(show(s, 400) for s in b.stmts)


def refs_in(text):
    return batmodel.refs(text)


def origin_line(u, line):
    return u.lines[line - 1] if 0 < line <= len(u.lines) else ""


def read_file(path):
    with open(path, "rb") as fh:
        return fh.read()


SECRET = re.compile(r"(?i)(?:^|_|-|\b)(pass(?:wd|word|phrase)?|pwd|secret|token|api_?key|access_?key|private_?key|credential|psk|auth_?key|client_?secret|connection_?string|shared_?key|sas_?key)(?:$|_|-|\b|[A-Z0-9])")


def secret_name(x):
    x = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", x)
    return bool(SECRET.search(x)) and not re.search(r"(?i)(file|path|dir|url|len|length|min|max|policy|prompt|name|id|expir|age|count|type|hash_?alg|regex|pattern|store|manager|cmd|command|command_?line|changed?|ok|valid|required|set|is_|has_|no_|use_|show|old_?pwd|_pwd$|authentication|field|label|text|title|msg|message|option|flag|enabled)$", x) and not x.upper() in ("PWD", "OLDPWD")


def looks_secret(v):
    """A text that can be a real secret and is no example."""
    if not v or len(v) < 4 or re.search(r"\s", v.strip()) or "\0" in v:
        return False
    return not re.search(r"(?i)^(x{3,}|\*+|\.{3,}|<.*>|\[.*\]|\{.*\}|your[-_ ]?.*|change[-_]?me.*|example.*|dummy|placeholder|none|null|true|false|yes|no|todo|n/a|test|foo|bar|undefined|empty|default|inherit|\$.*|%.*%|/.*|~.*|https?://[^@]*|@.*|-.*|.*\.(txt|key|pem|json|yml|yaml|conf|env|pwd))$", v.strip())
