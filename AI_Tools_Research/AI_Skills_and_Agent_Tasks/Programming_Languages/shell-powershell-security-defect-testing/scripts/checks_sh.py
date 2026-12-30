"""Checks of Unix shell scripts, also of those inside of cron, Docker, make and pipelines."""
import os
import re

from look import ARGS, BUILD, FILE, HAND, NAMES, NET, PARAM, STRONG, TAG, WEB, asked, base, block_text, earlier, inside, later, looks_secret, outer, pat, scope, secret_name, ups, words
from shmodel import show

PATHLIKE = re.compile(r"(?i)(dir|path|file|folder|home|root|dest|target|src|source|name|location|mount|prefix|base|out(put)?|log|backup)s?$")
CHANGES = {"rm", "mv", "cp", "dd", "mkfs", "install", "ln", "chmod", "chown", "systemctl", "service", "mount", "umount", "apt-get", "apt", "yum", "dnf", "opkg", "apk", "dpkg", "rpm", "tar", "rsync", "scp", "sed", "tee", "kill", "pkill", "killall", "iptables", "nft", "useradd", "usermod", "reboot", "shutdown", "ip", "sysctl", "crontab", "mosquitto_pub", "snmpset", "flashcp", "nandwrite", "fw_setenv"}
WANTED = {"mount", "cp", "mv", "tar", "dd", "scp", "rsync", "curl", "wget", "unzip", "mysqldump", "pg_dump", "sqlcmd", "git", "sftp", "cryptsetup", "flashcp", "nandwrite", "make", "sqlite3", "ssh"}
SYSTEM = re.compile(r"^/(?:|\*|(?:bin|boot|dev|etc|lib|lib64|opt|proc|root|run|sbin|srv|sys|usr|var|home)(?:/?\*?|/(?:lib|bin|sbin|share|log|local)/?\*?))$")
OPEN_DIRS = re.compile(r"^(?:/tmp|/var/tmp|/dev/shm)(?:/|$)")


def run(r, u, p):
    if u.lang != "unix":
        return
    v, calls = u.values, u.calls
    ctx = Ctx(r, u, p, v, calls)
    v.known = p.others(u) if all(s.k in ("Func", "Unread") or s.k == "Simple" and not s.words for s in u.body.stmts) or re.search(r"(?m)^\s*(?:source|\.)\s+\S", u.source) or os.path.basename(u.path).lower() in p.started or u.facts.get("origin") in (None, "file") and not u.source.startswith("#!") else set()
    for part in (syntax, values, tests, numbers, errors, deleting, commands, rights, files, network, secrets, portable, old, quality):
        part(ctx)


class Ctx:
    def __init__(self, r, u, p, v, calls):
        self.r, self.u, self.p, self.v, self.calls = r, u, p, v, calls
        self.name = {}
        for c in calls:
            self.name.setdefault(c.name, []).append(c)
        self.nodes = {}
        for n in u.body.walk():
            self.nodes.setdefault(n.k, []).append(n)
        self.origin = u.facts.get("origin")
        self.src = u.source
        self.whole = self.origin in (None, "file")
        self.root = root_script(self)

    def hit(self, rule, n, note="", names=(), once=None, end=None):
        line = n if isinstance(n, int) else n.line
        self.r.hit("SH-" + rule, line, scope(self.u, n) if not isinstance(n, int) else None, note, names, end_line=end, once=once)

    def of(self, *names):
        for x in names:
            yield from self.name.get(x, ())

    def kind(self, k):
        return self.nodes.get(k, ())


def root_script(x):
    """Whether this script is meant for the user root."""
    if x.origin == "cron":
        return x.u.facts.get("user") == "root"
    if x.origin in ("docker", "spec"):
        return True
    if any(c.name in ("useradd", "systemctl", "mount", "mkfs", "iptables", "insmod", "modprobe") and "sudo" not in c.prefix for c in x.calls):
        return True
    return bool(re.search(r"\$EUID|\$UID|id -u|/etc/init\.d|whoami.{0,20}root", x.src)) or bool(re.search(r"(^|/)(init\.d|rc\.d|cron\.(daily|hourly|weekly|monthly)|etc)/", x.u.path))


def syntax(x):
    if x.whole:
        for why in x.u.problems[:1]:
            m = re.match(r"line (\d+): (.*)", why)
            if m and not re.search(r"(?m)^\s*@(test|setup)\b", x.src) and not re.search(r"\{\{|<%|@@\w+@@|\{%", x.src):
                x.hit("ERR-21", min(int(m[1]), len(x.src.rstrip().split("\n"))), m[2])


# --- values
def splits(w, i=None):
    """Uses of variables and commands in a word that stand outside of quotes."""
    return [p for p in w.parts if p.k in ("var", "cmd") and not p.q]


NO_SPLIT = {"local", "export", "readonly", "declare", "typeset", "let", "integer", "[["}


def values(x):
    v, u = x.v, x.u
    zsh = u.dialect == "zsh"
    for c in x.calls:
        if c.name in NO_SPLIT:
            continue
        for w in c.args:
            for q in splits(w):
                if q.k == "cmd":
                    if zsh and False:
                        continue
                    kinds = v.of_block(q.body)
                    text = block_text(q.body)
                    if kinds & {NAMES, FILE, NET, HAND, TAG} and not re.search(r"^(pgrep|pidof|ls -\w*1?|seq|id|uname)\b|\bwc\b|\|\s*(wc|nproc)", text) and c.name in ("rm", "mv", "cp", "chown", "chmod", "tar", "scp", "rsync", "kill", "mount", "umount", "ln", "cat", "source", ".", "docker", "mkdir", "rmdir", "test", "["):
                        if len(w.parts) == 1 and c.name in ("kill", "docker"):
                            continue
                        x.hit("VAL-04", q, f"$({text[:60]})", once="VAL-04")
                    continue
                if zsh or q.name in ("@", "*") or q.op == "length" or q.index in ("@", "*"):
                    if q.name in ("@", "*") and not zsh and q.op != "length" and c.name not in ("echo", "shift", "test", "[") and (q.home is None or True):
                        x.hit("VAL-03", q, f"{q.text} without quotes", once="VAL-03")
                    elif q.index in ("@", "*") and q.op == "" and not zsh:
                        x.hit("VAL-03", q, f"{q.text} without quotes", [q.name], once="VAL-03" + q.name)
                    continue
                if not v.spaces(q) or c.name in ("echo", "exit", "return", "shift", "sleep", "true", "set", ":", "log", "printf") or c.name in v.funcs and False:
                    continue
                kinds = v.of_var(q)
                if c.name in ("[", "test"):
                    continue
                if c.name == "rm" and "DEL-03":
                    if PATHLIKE.search(q.name) or kinds & STRONG or q.name.isdigit():
                        if not re.search(r"(?i)(s|files|list|dirs|args|opts)$", q.name) or q.name.isdigit():
                            x.hit("DEL-03", q, f"{q.text} is not in quotes", [q.name], once="DEL-03" + q.name)
                    continue
                if kinds & (STRONG - {FILE}) or kinds & {FILE} and not PATHLIKE.search(q.name):
                    src = ", ".join(sorted(kinds & (STRONG | {NAMES})))
                    if re.search(r"(?i)(opts?|options?|args|flags?|params?|files|list|cmd|command)$", q.name) or any(s[1] is not None and s[1].text.strip("\"'").startswith("-") for s in v.sets.get(q.name, ())):
                        continue
                    x.hit("VAL-01", q, f"{q.text} comes from: {src}", [q.name], once="VAL-01" + q.name)
                elif PATHLIKE.search(q.name) and v.constants(q.name) is None and not re.search(r"(?i)(files|names|dirs|paths|folders|list)$", q.name) and any(s[2] in ("set", "for") for s in v.sets.get(q.name, ())) and (kinds & {NAMES, ARGS, PARAM} or re.search(r"\$HOME|pwd|dirname|~", " ".join(s[1].text for s in v.sets[q.name] if s[1] is not None))):
                    x.hit("VAL-02", q, f"{q.text} is not in quotes", [q.name], once="VAL-02" + q.name)
    for n in x.kind("For"):
        for w in n.words:
            for q in w.parts:
                if q.k == "cmd" and not q.q:
                    t = block_text(q.body)
                    m = re.match(r"\s*(ls|find|cat|locate)\b", t)
                    if m and not re.search(r"\|\s*(wc|sort -n|grep -oE|awk|cut)|^cat /(proc|sys)", t) and not (m[1] == "find" and "-name" not in t and "-type" not in t):
                        x.hit("VAL-05", n, f"for {n.var} in $({t[:60]})")
            if w.value is None and w.parts and all(q.k == "glob" or q.k == "lit" or q.k == "var" and q.q for q in w.parts) and any(q.k == "glob" for q in w.parts) or any(q.k == "glob" for q in w.parts):
                b = "\n".join(u.source.split("\n")[max(0, n.line - u.body.line if x.whole is False else n.line - 1):n.end])
                if not re.search(r"nullglob|failglob|-[efdhLrsx]\s+\"?\$\{?" + n.var + r"\b|\[\[?\s+.{0,30}\$\{?" + n.var + r"\}?\"?\s*(=|!=|==)|\|\|\s*(continue|true|break)|\|\|\s*:", x.src[:4000] if False else b) and "nullglob" not in x.src and not zsh and re.search(r"\$\{?" + n.var + r"\b", b) and w.text not in ("*", "*/") and not re.match(r"/(sys|proc|etc)/", w.text) and n.body.stmts:
                    first = next((c for c in x.calls if n.line <= c.line <= n.end and c.name in ("cp", "mv", "rm", "tar", "scp", "curl", "mysql", "psql", "cat", "gzip", "mosquitto_pub", "source", ".", "python", "python3", "convert", "unzip", "ln", "chmod", "install", "sed") and re.search(r"\$\{?" + n.var + r"\b", " ".join(a.text for a in c.args))), None)
                    if first is not None and first.name not in ("rm",):
                        x.hit("FIL-06", n, f"{w.text} when no file fits", [n.var])
    typed(x)
    # used and never set
    if x.whole and not re.search(r"(?m)^\s*(?:source|\.)\s+\S|\beval\b|\bgetopt\b|\bdeclare\s+-n|\bread\b.*-a|local\s+-n", x.src) and "/" + "completions" not in u.path and not u.path.endswith((".inc", ".subr", ".shlib")) and re.match(r"#!", x.src):
        known = set(v.sets) | {"OPTARG", "OPTIND"}
        for q in x.kind("var"):
            if q.name and re.fullmatch(r"[a-z][a-z0-9_]*[a-z0-9]", q.name) and q.name not in known and q.op not in (":-", "-", ":=", "=", ":?", "?", ":+", "+") and q.name not in ("status", "pipestatus", "path", "argv", "fpath", "match", "module_path", "http_proxy", "https_proxy", "no_proxy", "ftp_proxy", "rvm_path") and not getattr(q, "bare", False) and not v.checked(q.name) and not zsh:
                near = next((k for k in v.sets if k.lower() == q.name.lower() or abs(len(k) - len(q.name)) <= 1 and close(k, q.name) and k.rstrip("s") != q.name.rstrip("s") and not re.search(r"\d$", k + q.name)), None)
                if near is None or q.name in x.p.others(u) or os.path.basename(u.path).lower() in x.p.started:
                    continue
                x.hit("VAL-06", q, f"{q.name} is set nowhere" + (f"; {near} is" if near else ""), [q.name], once="VAL-06" + q.name)
    # $10, lost variables behind a pipe, arrays used like one value, quotes in a text
    for q in x.kind("var"):
        if getattr(q, "ten", False) and not re.search(r"\$" + q.name + r"0*[a-zA-Z%/]", x.u.lines[q.line - 1] if q.line <= len(x.u.lines) else "") and u.dialect != "zsh":
            up = q.up
            t = getattr(up, "text", "")
            if re.search(r"\$" + q.name + r"[0-9](?![0-9])", t if isinstance(t, str) else ""):
                x.hit("VAL-24", q, f"${q.name} with a digit behind it means ${{{q.name}}} and that digit")
    lost(x)
    arrays = {k for k, rows in v.sets.items() if any(how == "list" and len(extra or ()) > 1 or node.k == "Assign" and node.op == "+=" and how == "list" for node, _, how, _, extra in rows)}
    mixed = {k for k in arrays if any(how in ("set", "for", "read") for _, _, how, _, _ in v.sets[k])}
    for q in x.kind("var"):
        if q.name in arrays - mixed and q.index is None and not getattr(q, "bare", False) and q.op not in (":+", "+", "!") and not zsh and not re.search(r"(?i)version", q.name):
            if inside(q, "Test") and re.search(r"-[nz]\s+\"?\$", show(inside(q, "Test"))) or re.search(r"^\[ (! )?-[nz] ", show(inside(q, "Simple") or q)):
                continue
            x.hit("VAL-18", q, f"{q.name} is a list, and {q.text} is only its first member", [q.name], once="VAL-18" + q.name)
    for name, rows in v.sets.items():
        for node, value, how, home, extra in rows:
            if how == "set" and value is not None and node.k == "Assign" and value.parts and value.parts[0].q and re.search(r"(^|[\s=])(\\?[\"'])\S.*\s.*\2(\s|$)", "".join(p.text if p.k == "lit" else "V" for p in value.parts)) and not re.search(r"[;|&]|\n", pat(value)):
                use = next((q for q in x.kind("var") if q.name == name and not q.q and isinstance(q.up, object) and q.up.k == "Word" and q.up.up is not None and q.up.up.k == "Simple" and q.up in q.up.up.words[0:] and (q.up.up.words[0].value or "") not in ("eval", "echo", "sh", "bash", "ssh", "su")), None)
                if use is not None:
                    x.hit("VAL-19", node, f"{name} is used as options in line {use.line}", [name])
    # case without a branch for the rest
    for n in x.kind("Case"):
        kinds = v.of(n.word)
        if n.arms and not any(p.pat().strip() in ("*", "?*", "\0") or p.text == "*" for a in n.arms for p in a.pats) and (kinds & {TAG, WEB} or kinds & {ARGS} and any(q.k == "var" and (q.name.isdigit() or any(s[2] == "set" and s[1] is not None and re.fullmatch(r"\"?\$\{?\d\}?\"?", s[1].text) for s in v.sets.get(q.name, ()))) for q in n.word.parts)) and not any(q.name in ("-",) for q in n.word.parts if q.k == "var") and len(n.arms) > 1:
            x.hit("VAL-23", n, f"{n.word.text} comes from: {', '.join(sorted(kinds & STRONG))}")
    # IFS
    for n in x.kind("Assign"):
        if n.name == "IFS" and n.up is not None and n.up.k == "Simple" and not n.up.words and not getattr(n, "declared", None) and inside(n, "Subshell", "Pipe") is None and x.whole:
            val = n.value.text if n.value is not None else ""
            back = [m for m in x.kind("Assign") if m.name == "IFS" and m.line > n.line] or [c for c in x.of("unset") if "IFS" in c.text and c.line > n.line]
            if not back and n.home is None and not re.match(r"\$'\\n\\t'|\$OLD|\"?\$\{?[A-Za-z_]*(old|save|orig|bak|o_?ifs)", val, re.I) and not any(c.name in ("local",) and "IFS" in c.text for c in x.calls):
                x.hit("VAL-27", n, f"IFS={val[:20]}")
    # arguments
    if x.whole and not zsh:
        need = [q for c in x.calls if c.name in ("rm", "cp", "mv", "dd", "mount", "scp", "curl", "systemctl", "tar", "mosquitto_pub", "kill", "mbpoll", "chown", "sqlcmd", "mysql", "psql", "sqlite3", "mkfs", "service") and c.home is None for w in c.args for q in w.parts if q.k == "var" and q.name and q.name in "123456789" and q.op not in (":-", "-", ":=", ":?", "?", ":+", "+", "length")]
        if need and not re.search(r"\$#|\$\{#\}|\bgetopts?\b|\(\(\s*#|\bshift\b|\$@|\$\*", x.src) and not any(v.checked(q.name) for q in need) and not x.u.path.endswith(("rc", "profile")) and not v.nounset:
            q = need[0]
            x.hit("VAL-22", q, f"${max(int(q.name) for q in need)} is used, and nothing asks for the number of arguments")
    # read without -r
    for c in x.of("read"):
        if not c.flag("r") and v.of_read(c.node, c) & {FILE, NAMES, NET} and not zsh:
            x.hit("VAL-20", c, "text from " + ", ".join(sorted(v.of_read(c.node, c))), once="VAL-20")
    # $x=value and blanks around =
    for c in x.calls:
        w = c.node.words[0] if c.node.words else None
        if w is None or w is not c.node.words[0]:
            continue
        if w.parts and w.parts[0].k == "var" and not w.parts[0].q and w.parts[0].op == "" and len(w.parts) > 1 and w.parts[1].k == "lit" and w.parts[1].text.startswith("="):
            x.hit("VAL-25", w, show(c.node, 60))
        elif w.value and re.fullmatch(r"[A-Za-z_]\w*", w.value) and len(c.node.words) > 1 and c.node.words[1].text in ("=", "+=") and not c.prefix and w.value not in v.funcs and not (w.value in ("expr", "test")):
            x.hit("VAL-25", w, show(c.node, 60))


def close(a, b):
    """One letter apart."""
    if len(a) < 4 or len(b) < 4:
        return False
    if len(a) == len(b):
        odd = [i for i, (p, q) in enumerate(zip(a, b)) if p != q]
        return len(odd) == 1 or len(odd) == 2 and odd[1] == odd[0] + 1 and a[odd[0]] == b[odd[1]] and a[odd[1]] == b[odd[0]]
    s, t = (a, b) if len(a) < len(b) else (b, a)
    return any(t[:i] + t[i + 1:] == s for i in range(len(t)))


def lost(x):
    """Variables that are set in a part of a pipe and read behind it."""
    if x.u.dialect in ("ksh", "zsh") or "lastpipe" in x.src:
        return
    for n in x.kind("Pipe"):
        for part in n.cmds:
            if part.k not in ("While", "For", "Group") or part.k != "While" and part is n.cmds[0]:
                continue
            sets = {}
            for m in part.walk():
                if m.k == "Assign" and not getattr(m, "declared", None) and m.up.k == "Simple" and not m.up.words:
                    sets.setdefault(m.name, m)
                elif m.k in ("Arith",):
                    for g in re.finditer(r"([A-Za-z_]\w*)\s*(?:=(?!=)|\+\+|--|[-+*/%]=)", m.text):
                        sets.setdefault(g[1], m)
            if not sets:
                continue
            for s in later(n):
                if s.k == "Func":
                    continue
                for q in s.walk():
                    if q.k == "Assign" and q.name in sets and q.op == "=":
                        sets.pop(q.name, None)
                    elif q.k == "var" and q.name in sets:
                        x.hit("VAL-17", sets[q.name], f"{q.name} is read in line {q.line}, outside of the pipe", [q.name], once="VAL-17" + q.name)
                        sets.pop(q.name, None)
                if not sets:
                    break


BINARY_N = {"-eq", "-ne", "-lt", "-le", "-gt", "-ge"}


def tests(x):
    v, zsh = x.v, x.u.dialect == "zsh"
    for c in x.of("[", "test"):
        a = [w for w in c.args if w.value != "]"]
        t = [w.pat() for w in a]
        for r in c.redirs:
            if r.op in ("<", ">") and r.to is not None and (r.to.value or "").isdigit():
                x.hit("VAL-08", c, show(c.node, 80))
        if len(a) == 1 and c.args and (a[0].parts and any(p.k == "lit" and re.search(r"(?<![=!<>])(==?|!=)(?!=)|-eq|-ne|-gt|-lt", p.text) for p in a[0].parts)) and len(a[0].parts) > 1:
            x.hit("VAL-15", c, show(c.node, 80))
        if len(a) == 2 and t[0] in ("-n",) and not a[1].quoted and a[1].parts and all(p.k in ("var", "cmd") and not p.q for p in a[1].parts) and not zsh:
            x.hit("VAL-28", c, show(c.node, 80))
        if len(a) == 1 and a[0].value and re.fullmatch(r"[a-z][\w-]+", a[0].value) and (a[0].value in ("grep", "true", "false", "mount") or a[0].value in v.funcs):
            x.hit("ERR-17", c, show(c.node, 80))
        if len(a) == 1 and len(a[0].parts) == 1 and a[0].parts[0].k == "cmd":
            s = block_text(a[0].parts[0].body)
            if re.search(r"^(grep -\w*q|systemctl is-active -q|command -v|test |\[ |ping |mkdir |cd |true|false)", s) or re.search(r">\s*/dev/null", s):
                x.hit("ERR-17", c, show(c.node, 80))
        for i in range(1, len(a) - 1):
            op = t[i]
            if op in ("=", "==", "!=") and not zsh:
                bad = [w for w in (a[i - 1], a[i + 1]) if len(w.parts) == 1 and w.parts[0].k in ("var", "cmd") and not w.parts[0].q and (w.parts[0].k == "cmd" or not v.numeric(w.parts[0].name) and w.parts[0].op != "length" and not never(v, w.parts[0]))]
                if bad:
                    x.hit("VAL-07", c, f"{bad[0].text} can be empty or hold blanks", once="VAL-07" + bad[0].text)
            if op in BINARY_N:
                number_test(x, c, a[i - 1], a[i + 1], False)
        ors(x, c, t, a)
        if "-a" in t[1:-1] or "-o" in t[1:-1]:
            k = t.index("-a") if "-a" in t[1:-1] else t.index("-o")
            if k > 1:
                x.hit("OLD-02", c, "-a or -o in [ ]", once="OLD-02a")
    for n in x.kind("Test"):
        it = n.items
        t = [i if isinstance(i, str) else i.pat() for i in it]
        for i in range(1, len(it) - 1):
            op = t[i]
            if op in ("<", ">") and isinstance(it[i], str) and not isinstance(it[i - 1], str) and not isinstance(it[i + 1], str):
                if num(v, it[i - 1]) and num(v, it[i + 1]) or re.fullmatch(r"\d+", t[i + 1]) or re.fullmatch(r"\d+", t[i - 1]):
                    if not re.search(r"(?i)ver|date|time|expir|now|epoch|stamp", t[i - 1] + t[i + 1] + (it[i - 1].text or "")):
                        x.hit("VAL-09", n, show(n, 80))
            if op in BINARY_N and not isinstance(it[i - 1], str) and not isinstance(it[i + 1], str):
                number_test(x, n, it[i - 1], it[i + 1], True)
            if op in ("==", "=", "!=") and not isinstance(it[i + 1], str):
                w = it[i + 1]
                if w.parts and all(p.k == "var" and not p.q for p in w.parts) and v.of(w) & (STRONG | {PARAM, NAMES}) and not zsh and not re.search(r"(?i)pat|glob|regex", w.text):
                    x.hit("VAL-26", n, f"{w.text} is read as a pattern", once="VAL-26" + w.text)
        ors(x, n, t, it)
    for n in x.kind("AndOr"):
        if n.op == "||":
            a, b = [y.words if y.k == "Simple" else None for y in (n.l, n.r)] if n.l.k == n.r.k == "Simple" else (None, None)
            if a and b and len(a) >= 4 and len(b) >= 4 and (a[0].value, b[0].value) == ("[", "[") and a[2].value == b[2].value == "!=" and a[1].text.strip('"') == b[1].text.strip('"') and a[3].text != b[3].text and a[3].value is not None and b[3].value is not None:
                x.hit("VAL-16", n, show(n, 90))
            if n.l.k == "Test" and n.r.k == "Test":
                p, q = [[i if isinstance(i, str) else i.text for i in y.items] for y in (n.l, n.r)]
                if len(p) == len(q) == 3 and p[1] == q[1] == "!=" and p[0] == q[0] and p[2] != q[2] and "$" not in p[2] + q[2]:
                    x.hit("VAL-16", n, show(n, 90))
    for c in x.of("grep", "egrep"):
        if c.flag("F", "--fixed-strings") or c.flag("P", "E") and False:
            continue
        e = c.value("-e")
        plain = [w for w in c.plain() if w is not c.value("-m") and w is not c.value("-A") and w is not c.value("-B") and w is not c.value("-C")]
        w = e or (plain[0] if plain else None)
        if w is not None and w.parts and len(w.parts) == 1 and w.parts[0].k == "var" and (v.of_var(w.parts[0]) & {HAND, WEB, TAG, NAMES} or v.of_var(w.parts[0]) & {FILE, NET, ARGS} and re.search(r"(?i)ip|addr|host|file|path|email|url|domain|user|client", w.parts[0].name)) and not re.search(r"(?i)pat|regex|expr|search", w.parts[0].name):
            x.hit("VAL-26", c, f"{w.text} is read as a pattern", once="VAL-26" + w.text)


def ors(x, n, t, items):
    for i in range(len(t) - 6):
        if t[i + 1] == "!=" and t[i + 3] in ("-o", "||") and t[i + 5] == "!=" and items[i] is not None:
            a, b = [items[k] if isinstance(items[k], str) else items[k].text for k in (i, i + 4)]
            c, d = t[i + 2], t[i + 6]
            if a == b and c != d and "\0" not in c + d:
                x.hit("VAL-16", n, show(n, 90))


def never(v, p):
    if p.op == "length" or p.name in ("$", "#", "?", "UID", "EUID"):
        return True
    const = v.constants(p.name)
    return const is not None and all(c and not re.search(r"[\s*?\[]", c) for c in const) and p.op == "" and not p.name.isdigit()


def num(v, w):
    return bool(w.parts) and all(p.k == "arith" or p.k == "lit" and re.fullmatch(r"-?\d+", p.text) or p.k == "var" and v.numeric(p.name) for p in w.parts)


def guarded(x, name, line):
    """Whether the file makes sure that a value is a number."""
    n = re.escape(name)
    return bool(re.search(r"\$\{?" + n + r"\}?\"?\s*=~|case\s+\"?\$\{?" + n + r"\}?\"?\s+in|expr\s+\"?\$\{?" + n + r"\b|\$\{" + n + r"//\[|\$\{" + n + r"//\D|printf\s+[\"']?%d|declare -i " + n + r"|" + n + r"=\$\(\(|\$\{?" + n + r"\}?\"?\s*\|\s*grep|typeset -i " + n + r"|" + n + r"//\[!0-9", x.src))


def number_test(x, n, a, b, new):
    v = x.v
    for w, other in ((a, b), (b, a)):
        if w.value is not None and w.value and not re.fullmatch(r"\s*-?\d+\s*", w.value) and not (new and (re.fullmatch(r"[A-Za-z_]\w*(\[.*\])?", w.value) and w.value in v.sets or re.search(r"[-+*/()]", w.value))) and not re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+#\w+", w.value):
            x.hit("VAL-10", n, show(getattr(n, "node", n), 80))
            return
    for w in (a, b):
        if len(w.parts) == 1 and w.parts[0].k == "var" and w.parts[0].op in ("", ":-"):
            q = w.parts[0]
            kinds = v.of_var(q)
            if not v.numeric(q.name) and kinds & {ARGS, HAND, FILE, NET, WEB, TAG} and not guarded(x, q.name, 0) and not (q.op == ":-" and kinds <= set()):
                x.hit("VAL-21", n, f"{q.text} comes from: {', '.join(sorted(kinds & STRONG))}", [q.name], once="VAL-21" + q.name)


def numbers(x):
    v = x.v
    seen = set()
    for n in list(x.kind("arith")) + list(x.kind("Arith")) + [m for m in x.kind("CFor")]:
        text = n.text
        clean = re.sub(r"\$\{[^}]*\}|\$\([^)]*\)", "V", text)
        if re.search(r"(?<![\w.$#])\d+\.\d+(?![\w.])", clean) and x.u.dialect not in ("zsh", "ksh"):
            x.hit("VAL-12", n, f"(({text.strip()[:50]}))")
        if re.search(r"(?<![\w\[(])[\w$]+\s*/\s*\d+\s*\*\s*\d", clean) and "/ 60 * 60" not in text and "/60*60" not in text.replace(" ", ""):
            x.hit("VAL-13", n, f"(({text.strip()[:50]}))")
        for m in re.finditer(r"[/%]\s*(\$?\{?([A-Za-z_]\w*)\}?)", text):
            name = m[2]
            if name in seen:
                continue
            const = v.constants(name)
            if const and all(re.fullmatch(r"[1-9]\d*", c) for c in const):
                continue
            rows = v.sets.get(name, ())
            if not rows or all(r[2] in ("number", "for") for r in rows) or v.checked(name) or re.search(r"\b" + name + r"\b\s*(-(eq|gt|ne|le|lt|ge)|[<>]|[!=]=)\s*0?|\(\(\s*!?\s*" + name + r"\s*(\)\)|&&|\|\||[<>=!])", x.src) or const:
                continue
            seen.add(name)
            x.hit("VAL-14", n, f"{name} is never compared with 0", [name], once="VAL-14" + name)
        for q in getattr(n, "names", ()):
            if q.k != "var":
                continue
            kinds = v.of_var(q)
            if re.search(r"\(\(\s*" + re.escape(q.name) + r"\s*=\s*\d+\s*;", x.src):          # it counts in a loop
                continue
            if kinds & {ARGS, HAND, FILE, NET, WEB, TAG} and not v.numeric(q.name) and not guarded(x, q.name, 0) and x.u.dialect in ("bash", "ksh", "mksh", "zsh"):
                rows = v.sets.get(q.name, ())
                if any(node.k == "Assign" and node.value is not None and any(p.k == "cmd" and re.search(r"\bawk\b|\bgrep -\w*c|\bwc\b|\bjq\b|cut |tr -\w*[cd]|stat |date|df |du ", block_text(p.body)) for p in node.value.parts) for node, *_ in rows):
                    continue
                x.hit("CMD-11", n, f"{q.name} comes from: {', '.join(sorted(kinds & STRONG))}", [q.name], once="CMD-11" + q.name)
        # month, hour and day begin with 0
        for m in re.finditer(r"(10#)?\$?\{?([A-Za-z_]\w*)\}?", text):
            if m[1]:
                continue
            for node, value, how, *_ in v.sets.get(m[2], ()):
                if how == "set" and value is not None and len(value.parts) == 1 and value.parts[0].k == "cmd" and re.search(r"\bdate\s+(-\w\s+\S+\s+|-u\s+)*[\"']?\+%[HMSdmyIjVUW][\"']?\s*$", block_text(value.parts[0].body)) and x.u.dialect not in ("zsh", "mksh"):
                    x.hit("VAL-11", n, f"{m[2]} is a text such as 08", [m[2]], once="VAL-11" + m[2])
        if re.search(r"\$\(date\s+\+%[HMSdm]\)", text) and not re.search(r"10#\$\(date", text) and x.u.dialect not in ("zsh", "mksh"):
            x.hit("VAL-11", n, "the text of date can be 08 or 09")
    for c in x.of("expr"):
        if any(re.fullmatch(r"\d+\.\d+", t) for t in words(c.args)):
            x.hit("VAL-12", c, show(c.node, 80))


# --- errors
def is_error_text(c):
    return c.name in ("echo", "printf", "print") and re.search(r"(?i)\b(error|fail(ed|ure)?|cannot|can't|could not|unable|not found|missing|invalid|fatal|abort)\b", " ".join(a.text for a in c.args)) and not re.search(r"(?i)\bno errors?\b|0 (errors|failed)|if .* fail|error[_ ]?(log|count|rate)", " ".join(a.text for a in c.args))


def typed(x):
    """Slips of the keyboard that the shell does not report."""
    v = x.v
    for n in x.kind("Simple"):
        for w in n.words:
            t = next((p.text for p in w.parts if p.k == "lit" and not getattr(p, "q", None) and re.match(r"[\u2013\u2014]\w|[\u201c\u201d\u2018\u2019]", p.text)), None)
            if t and w is not n.words[0] and n.words[0].value not in ("echo", "printf"):
                x.hit("VAL-29", n, w.text[:40], once="VAL-29")
        if n.words and base(n.words[0].value or "") in ("sudo", "doas") or n.words and re.fullmatch(r"\$\{?SUDO\}?", n.words[0].text):
            to = next((r for r in n.redirs if r.op in (">", ">>") and re.match(r"/(etc|usr|sys|proc|boot|root|lib|opt|var/lib)/", r.to.pat() if r.to is not None else "")), None)
            if to is not None and len(n.words) > 1 and base(n.words[1].value or "") in ("echo", "cat", "printf", "sed", "grep", "awk"):
                x.hit("PRV-17", n, show(n, 80))
    for n in x.kind("Assign"):
        items = getattr(n, "items", None) or []
        if len(items) > 1 and sum(1 for w in items[:-1] if w.text.endswith(",")) == len(items) - 1 or len(items) > 2 and any(re.search(r"[\"'],$", w.text) for w in items[:-1]):
            x.hit("VAL-30", n, " ".join(w.text for w in items)[:80])
    for n in x.kind("For"):
        words_ = getattr(n, "words", None) or []
        if len(words_) == 1 and len(words_[0].parts) == 1 and words_[0].parts[0].k == "var" and words_[0].parts[0].q and words_[0].parts[0].name not in ("@", "*") and words_[0].parts[0].index not in ("@", "*") and words_[0].parts[0].op != "length" and not re.search(r"\$\{!|[@*]\}", words_[0].text):
            x.hit("VAL-31", n, words_[0].text)
    for c in x.of("grep", "egrep", "sed", "awk", "gawk", "expr"):
        if c.name in ("grep",) and (c.flag("P", "--perl-regexp") or c.flag("F")):
            continue
        t = next((a.text for a in c.args if re.search(r"(?<!\\)\\d(?![0-9])", a.text) and "$" not in a.text[:1]), None)
        if t and not re.search(r"\\d(ate|ir|ev)", t):
            x.hit("VAL-32", c, t[:60])
    for q in x.kind("var"):                                 # two letters changed places
        if q.name and len(q.name) > 4 and re.fullmatch(r"[A-Z][A-Z0-9_]*", q.name) and q.name not in v.sets and q.op not in (":-", "-", ":=", "=", ":?", "?", ":+", "+"):
            twin = next((k for k in v.sets if len(k) == len(q.name) and k != q.name and sorted(k) == sorted(q.name) and sum(a != b for a, b in zip(k, q.name)) == 2), None)
            if twin and q.name not in x.p.others(x.u):
                x.hit("VAL-06", q, f"{q.name} is set nowhere; {twin} is", [q.name], once="VAL-06" + q.name)


def errors(x):
    v, calls = x.v, x.calls
    doing = [c for c in calls if c.name in CHANGES and not (c.name == "sed" and not c.flag("i"))]
    library = all(s.k in ("Func", "Assign") or s.k == "Simple" and (not s.words or s.words[0].value in ("readonly", "export", "declare", "typeset", "return")) for s in x.u.body.stmts)     # others load it
    if x.whole and not library and re.match(r"#!", x.src) and len(doing) >= 3 and not v.errexit and x.u.dialect in ("sh", "bash", "ksh", "mksh", "zsh"):
        n = [c for c in doing if asked(c.node)]
        if len(n) * 3 < len(doing) and not re.search(r"trap\s+.*\bERR\b", x.src):
            x.hit("ERR-01", 1, f"{len(doing)} commands that change something, {len(n)} of them checked")
    # cd
    for c in x.of("cd", "pushd"):
        if v.errexit and not inside(c.node, "AndOr") or asked(c.node) and asked(c.node) != "last" or not c.args:
            continue
        w = c.plain()[0] if c.plain() else None
        if w is None or w.value in ("/", "..", "-", "~", "$HOME") or w.text in ("$HOME", '"$HOME"', "~", "-", "..", "/tmp", "/") or re.search(r"dirname|BASH_SOURCE|%/\*|\$\{?PWD|:[-=?]|\$0", w.text):
            continue
        if any(d.name == "mkdir" and d.line < c.line and w.text.strip("\"'") in d.text for d in calls) or any(node.value is not None and re.search(r"dirname|mktemp|BASH_SOURCE|pwd", node.value.text) for q in w.parts if q.k == "var" for node, *_ in v.sets.get(q.name, ()) if node.k == "Assign"):
            continue
        nxt = [s for s in later(c.node)]
        danger = next((d for s in nxt[:12] for d in [m for m in calls if s.line <= m.line <= s.end and m.name in ("rm", "mv", "chmod", "chown", "dd") or s.line <= m.line <= s.end and (m.name == "find" and re.search(r"-delete|rm\b", m.text) or m.name == "git" and re.search(r"^(clean|reset|checkout)", m.text) or m.name == "sed" and m.flag("i") or m.name in ("tar", "unzip", "cp") and any(not t.startswith(("/", "-")) for t in words(m.args)))]), None)
        if danger is not None and not (c.name == "cd" and danger.name in ("cp", "mv") and all(p.startswith("/") for p in words(danger.plain()))) and not (danger.name in ("rm", "chmod", "chown") and all(p.startswith(("/", "\0")) for p in words(danger.plain()))):
            x.hit("ERR-02", c, f"{danger.name} in line {danger.line} then works in the wrong folder")
    # pipes
    for n in x.kind("Pipe"):
        if v.pipefail or x.origin == "docker":
            continue
        first = n.cmds[0]
        if first.k == "Simple" and first.words:
            from look import unwrap
            _, ws = unwrap(first.words)
            name = base(ws[0].value or "")
            last = n.cmds[-1]
            lname = base(last.words[0].value or "") if last.k == "Simple" and last.words else ""
            if name in ("mysqldump", "pg_dump", "pg_dumpall", "tar", "dd", "mongodump", "curl", "wget", "cpio", "btrfs", "zfs", "make", "sqlcmd", "influxd") and (lname in ("gzip", "bzip2", "xz", "zstd", "pigz", "tee", "ssh", "openssl", "gpg", "dd", "cat", "tar", "psql", "mysql", "zfs", "sqlite3") or name == "make"):
                if name in ("curl", "wget") and lname == "tar" and False or lname in ("sh", "bash"):
                    continue
                x.hit("ERR-03", n, f"the failure of {name} is lost; the result is that of {lname}", once=f"ERR-03{name}{lname}")
    for n in x.kind("Assign"):
        if getattr(n, "declared", None) in ("local", "export", "readonly", "declare", "typeset") and n.value is not None:
            q = next((p for p in n.value.parts if p.k == "cmd"), None)
            if q is None:
                continue
            t = block_text(q.body)
            if re.match(r"\s*(date|echo|printf|basename|dirname|hostname|whoami|uname|pwd|cd |id\b|wc|tput|nproc)", t):
                continue
            up = n.up
            follow = next(iter(later(up)), None) if up is not None else None
            if follow is not None and any(p.k == "var" and p.name == "?" for h in ([follow] if follow.k == "Simple" else [c for c, _ in follow.arms[:1]] if follow.k == "If" else [follow.word] if follow.k == "Case" else [follow.l] if follow.k == "AndOr" else []) for p in h.walk()):
                x.hit("ERR-04", n, f"$? in line {follow.line} is that of {n.declared} and not of the command", [n.name])
            elif v.errexit and re.search(r"\b(curl|wget|mktemp|ssh|mysql|psql|git|docker|aws|jq|cat|openssl|snmpget|mbpoll|find)\b", t):
                x.hit("ERR-04", n, f"$({t[:50]})", [n.name], once="ERR-04")
    # $? too late
    for q in x.kind("var"):
        if q.name != "?":
            continue
        s = outer(q)
        if s.up is not None and s.up.up is not None and s.up.up.k == "If" and s.up.up.arms[0][0] is s.up:
            s = s.up.up
        if s.up is None or s.up.up is not None and s.up.up.k == "cmd":
            continue
        k = next((i for i, y in enumerate(s.up.stmts) if y is s), 0)
        if k and s.k in ("Simple", "If", "Case"):
            prev = s.up.stmts[k - 1]
            if prev.k == "Simple" and prev.words and prev.words[0].value in ("echo", "printf", "log", "sleep", "sync", "[", "set", "true", "popd", "cd") and not prev.assigns and q.line - prev.end <= 3:
                before = s.up.stmts[k - 2] if k > 1 else None
                if before is not None and before.k in ("Simple", "Pipe") and not (before.k == "Simple" and (not before.words or before.words[0].value in ("echo", "printf"))) and prev.words[0].value not in ("cd", "popd", "set", "true"):
                    x.hit("ERR-05", q, f"{prev.words[0].value} in line {prev.line} stands between")
    # thrown away
    for n in x.kind("AndOr"):
        r = n.r
        if n.op == "||" and r.k == "Simple" and r.words and r.words[0].value in ("true", ":") and n.l.k == "Simple" and n.l.words:
            from look import unwrap
            _, ws = unwrap(n.l.words)
            name = base(ws[0].value or "")
            if name in ("mount", "mysqldump", "pg_dump", "tar", "rsync", "scp", "fsck", "mkfs", "iptables", "nft", "dd", "mosquitto_pub", "flashcp", "sqlcmd", "cryptsetup", "swupdate", "certbot", "sha256sum", "gpg", "apt-get", "chown", "cp", "mv", "sqlite3", "psql", "mysql"):
                x.hit("ERR-06", n, show(n, 80))
        if n.op == "||" and n.l.k == "AndOr" and n.l.op == "&&":
            mid, last = n.l.r, n.r
            if mid.k == "Simple" and mid.words and last.k == "Simple" and last.words:
                a, b = mid.words[0].value or "", last.words[0].value or ""
                if a not in ("echo", "printf", "true", ":", "exit", "return", "continue", "break", "[", "test", "log", "print", "grep", "command", "touch", "set", "export", "local", "shift") and b not in ("true", ":", "exit", "return", "echo", "die", "continue", "break", "printf", "fail", "error", "err", "abort", "log", "false", "fatal", "exit_code", "_error", "[", "test") and not b.startswith(("die", "err", "fail", "log", "warn", "abort", "print", "msg")) and n.l.l.k in ("Simple", "Test") and (n.l.l.k == "Test" or n.l.l.words and n.l.l.words[0].value in ("[", "test", "command", "grep", "which", "type")):
                    x.hit("ERR-09", n, f"{b} also runs when {a} fails")
    # success behind a failure
    for n in x.kind("If"):
        arms = [(c, b) for c, b in n.arms] + ([(None, n.other)] if n.other is not None else [])
        for cond, b in arms:
            mine = [c for c in calls if b.line <= c.line <= b.end and any(up is b for up in ups(c.node))]
            bad = next((c for c in mine if c.name in ("exit", "return") and (c.args[0].value if c.args else None) == "0" and c.node.up is b), None)
            if bad is not None:
                k = next(i for i, s in enumerate(b.stmts) if s is bad.node)
                if any(is_error_text(c) for c in mine if any(c.node is s for s in b.stmts[max(0, k - 4):k])):
                    x.hit("ERR-07", bad, f"{bad.name} 0 behind an error message")
    for c in x.of("exit", "return"):
        a = c.args[0].value if c.args else None
        if a and re.fullmatch(r"-?\d+", a) and not 0 <= int(a) <= 255:
            x.hit("ERR-14", c, f"{c.name} {a} becomes {int(a) % 256}")
        up = inside(c.node, "Subshell", "Pipe", "Func", "cmd")
        if c.name == "exit" and up is not None and (up.k == "Subshell" or up.k == "Pipe") and not (up.k == "Pipe" and up.cmds[-1].k == "Simple" and False):
            if up.k == "Pipe" and x.u.dialect in ("zsh", "ksh"):
                continue
            if up.k == "Pipe" and all(c.node is not y for y in up.cmds) and not any(y.k in ("While", "Group", "For", "If") for y in up.cmds):
                continue
            code = a or ""
            if code not in ("0",) and not asked(up) and not v.errexit and inside(up, "cmd") is None and not up.bg:
                x.hit("ERR-11", c, "the script itself goes on behind line " + str(up.end))
    # set -e and functions in conditions
    if v.errexit and x.whole:
        for c in calls:
            f = v.funcs.get(c.name)
            if f is None or not c.node.words or c.prefix:
                continue
            up = c.node.up
            cond = up.k == "AndOr" and up.l is c.node or up.k == "Pipe" and up.neg or up.k == "Block" and up.up is not None and up.up.k in ("If", "While") and (any(q is up for q, _ in getattr(up.up, "arms", ())) or getattr(up.up, "cond", None) is up)
            if cond and f.body.k == "Group":
                rows = [s for s in f.body.body.stmts[:-1] if s.k == "Simple" and s.words and base(s.words[0].value or "") in CHANGES | {"make", "curl", "wget", "git", "docker"}]
                if rows:
                    x.hit("ERR-08", c, f"line {rows[0].line} in {c.name} can fail without a stop", once="ERR-08" + c.name)
    # states that stay
    trap = bool(re.search(r"(?m)\btrap\b", x.src))
    if x.whole and not trap:
        pairs = (("mount", "umount"), ("cryptsetup", "cryptsetup"), ("losetup", "losetup"))
        for a, b in pairs:
            for c in x.of(a):
                if c.plain() and c.home is None and (a == "mount" and len(c.plain()) > 0 or "open" in c.text or c.flag("f")):
                    end = next((d for d in x.of(b) if d.line > c.line and (a == "mount" or "close" in d.text or d.flag("d"))), None)
                    if end is not None and any(m for m in calls if c.line < m.line < end.line):
                        x.hit("ERR-10", c, f"line {end.line} is not reached when the script ends in between")
                        break
        for c in x.of("systemctl", "service"):
            w = words(c.args)
            if "stop" in w:
                unit = next((t for t in w if t not in ("stop", "start") and not t.startswith("-")), "")
                end = next((d for d in x.of("systemctl", "service") if d.line > c.line and ("start" in words(d.args) or "restart" in words(d.args)) and unit in words(d.args)), None)
                if end is not None and unit and (v.errexit or any(m.name in ("exit",) and c.line < m.line < end.line for m in calls)):
                    x.hit("ERR-10", c, f"{unit.replace(chr(0), '...')} stays stopped when the script ends before line {end.line}")
                    break
    # result not looked at, and the next line depends on it
    if not v.errexit:
        for c in calls:
            if c.name not in WANTED - {"git", "make", "ssh"} or asked(c.node) or c.node.up is None or c.node.up.k != "Block" or c.node.bg:
                continue
            rows = c.node.up.stmts
            k = next((i for i, s in enumerate(rows) if s is c.node), None)
            if k is None or k + 1 >= len(rows):
                continue
            nxt = rows[k + 1]
            if nxt.k == "Simple" and nxt.words:
                from look import unwrap
                _, ws = unwrap(nxt.words)
                name = base(ws[0].value or "")
                out = c.value("-o", "-O", "--output") if c.name in ("curl", "wget") else next((w for w in c.args if w.pat().startswith("of=")), None) if c.name == "dd" else c.plain()[-1] if c.plain() else None
                src = {w.text.strip('"') for w in c.plain() if len(w.text) > 3} if name == "rm" else {out.text.strip('"')} if out is not None and len(out.text) > 3 else set()
                hits = [w.text.strip('"') for w in ws[1:] if w.text.strip('"') in src]
                if name == "rm" and hits and c.name in ("cp", "tar", "scp", "rsync", "mv", "dd") or name in ("systemctl", "reboot", "sh", "bash", "tar", "unzip", "dpkg", "rpm", "chmod", "./install.sh") and (hits or name == "reboot") and c.name in ("curl", "wget", "scp", "cp", "mount", "dd", "flashcp"):
                    x.hit("ERR-12", c, f"line {nxt.line} goes on with {name}")
    # loops that repeat
    for n in x.kind("While"):
        t = block_text(n.cond)
        body = [c for c in calls if n.body.line <= c.line <= n.body.end and any(up is n.body for up in ups(c.node))]
        names = {c.name for c in body}
        cond_calls = [c for c in calls if n.line <= c.line <= n.cond.end and any(up is n.cond for up in ups(c.node))]
        tries = [c for c in cond_calls if c.name in ("ping", "curl", "wget", "nc", "ssh", "mount", "docker", "systemctl", "pg_isready", "mysqladmin", "lsusb", "pgrep", "pidof", "test", "[", "ip", "nslookup", "scp", "rsync", "mosquitto_pub")]
        forever = t.strip() in (":", "true", "[ 1 ]", "((1))", "[ true ]", "[[ 1 ]]", "1") or n.k == "CFor" and not n.text.strip(" ;")
        count = bool(re.search(r"(?i)\(\(|expr|let |\+\+|\+= ?1|-lt|-gt|-ge|-le|\bbreak\b|\bexit\b|\breturn\b|SECONDS|timeout", t + "\n" + "\n".join(x.src.split("\n")[n.body.line - x.u.body.line if not x.whole else n.body.line - 1:n.body.end])))
        start = bool(re.search(r"(^|/)(init\.d|rc\.d|rc\.local|rcS|cont-init\.d)(/|$)", x.u.path))
        waits = bool(names & {"sleep", "read", "wait", "inotifywait", "mosquitto_sub", "usleep", "timeout", "select"}) or re.search(r"-[wW]\s*\d", t)
        if forever and not waits and names and not any(re.search(r"\bread\b", block_text(n.body)) for _ in (0,)) and not names & {"tail", "nc", "socat", "journalctl", "ssh", "dialog", "whiptail", "accept", "shift", "getopts"} and not count:
            x.hit("ERR-13", n, "the loop has no pause")
        elif tries and not forever and not count and tries[0].name not in ("test", "[", "pgrep", "pidof"):
            x.hit("SVC-15" if start else "ERR-13", n, f"{tries[0].name} is repeated without a limit")
        elif tries and not forever and tries[0].name in ("test", "[") and re.search(r"-[efdbcSs]\s", t) and not count:
            x.hit("SVC-15" if start else "ERR-13", n, "waits for a file without a limit")
    # kill
    for c in x.of("kill"):
        if asked(c.node) and asked(c.node) != "last" and False:
            continue
        for w in c.plain():
            q = next((p for p in w.parts if p.k in ("cmd", "var")), None)
            if q is None:
                continue
            t = block_text(q.body) if q.k == "cmd" else " ".join(block_text(p.body) for node, value, how, *_ in v.sets.get(q.name, ()) if value is not None for p in value.parts if p.k == "cmd")
            if re.search(r"^\s*(cat|head|<)\s|\bpidfile|\.pid\b", t) and not re.search(r"/proc/\$|\bps\b.*-p|kill\s+-0", x.src):
                x.hit("ERR-15", c, "the number comes from a file, and nothing checks whose process it is", once="ERR-15")
            elif re.search(r"\bps\b.*\|\s*grep", t) and "-v grep" not in t and "[" not in t:
                x.hit("ERR-15", c, "ps | grep also finds the grep itself", once="ERR-15")
    if v.errexit:
        off = [c for c in x.of("set") if re.search(r"(^|\s)\+\w*e", c.text)]
        for c in off:
            if re.search(r"(?i)clean|rollback|trap|err|exit|fail|abort", getattr(c.home, "name", "")) or re.search(r"\b(exit|return|false)\b", " ".join(show(s, 200) for s in list(later(c.node))[:3])):
                continue
            if not any(d.line > c.line and re.search(r"(^|\s)-\w*e|errexit", d.text) for d in x.of("set")) and inside(c.node, "Subshell", "cmd") is None and any(d.line > c.line + 1 and d.name in CHANGES for d in calls):
                x.hit("ERR-16", c, "nothing switches it on again")
    for c in calls:
        if is_error_text(c) and not any(r.op in (">&", ">", ">>", "&>") for r in c.redirs) and c.home is None and x.whole:
            nxt = next(iter(later(c.node)), None)
            if nxt is not None and nxt.k == "Simple" and nxt.words and nxt.words[0].value == "exit" and nxt.up is c.node.up and inside(c.node, "Group") is None and not re.search(r"(?m)^\s*exec\s+.*>", x.src):
                x.hit("ERR-18", c, show(c.node, 70), once="ERR-18")
    extra = [c for c in calls if c.name in ("jq", "yq", "mbpoll", "modpoll", "mosquitto_pub", "mosquitto_sub", "sqlite3", "socat", "expect", "xmlstarlet", "influx", "inotifywait", "ipmitool", "dos2unix", "snmpget", "snmpset", "snmpwalk", "nmap", "sshpass", "parallel", "bacrp", "bacwp", "smbclient")] if x.whole and x.origin == "file" and re.match(r"#!", x.src) else []
    missing = sorted({c.name for c in extra if not re.search(r"(command -v|which|type|hash|install|requires?|need|depend|check|for \w+ in)\b[^\n]*\b" + re.escape(c.name) + r"\b", x.src)})
    if missing and not v.errexit and not any(c.name in ("apt-get", "apt", "yum", "dnf", "apk", "opkg") for c in calls):
        x.hit("ERR-20", next(c for c in extra if c.name in missing), ", ".join(missing), once="ERR-20")
    # questions in a job without a person
    if x.origin in ("cron", "docker", "github", "gitlab", "travis", "azure", "ansible", "cloudinit", "spec", "make") or re.search(r"(^|/)cron\.\w+/", x.u.path):
        for c in calls:
            if c.name in ("apt-get", "apt", "yum", "dnf", "zypper") and "install" in words(c.args) and not c.flag("y", "--yes", "--assume-yes", "--non-interactive", "--assumeyes", "-qq", "-qqy", "-yqq", "-n") and not re.search(r"\byes\b|APT::Get::Assume-Yes|DEBIAN_FRONTEND", x.src) and not re.search(r"-\w*(y|qq)", c.text):
                x.hit("ERR-19", c, show(c.node, 70))
            elif c.name == "read" and v.of_read(c.node, c) == {HAND} and x.origin not in ("make",) and not c.flag("t"):
                x.hit("ERR-19", c, "nobody answers read here")
            elif c.name in ("ssh", "scp", "sftp") and x.origin == "cron" and "BatchMode" not in c.text:
                x.hit("ERR-19", c, "without BatchMode=yes it can ask for a password", once="ERR-19s")


# --- deleting and overwriting
def top_level(x, w):
    """Variables whose loss turns the path into a top folder. Returns (parts that can be empty, what is left) or None."""
    parts, left, lost_ = w.parts, "", []
    for i, p in enumerate(parts):
        if p.k == "var":
            got, why = x.v.can_be_empty(p)
            if not got:
                return None if not left or not left.startswith("/") else (lost_, left + "...") if lost_ and SYSTEM.match(left) else None
            lost_.append((p, why))
        elif p.k in ("lit", "glob", "range"):
            left += p.text
        else:
            return None
    return (lost_, left) if lost_ else None


def deleting(x):
    v = x.v
    for c in x.of("rm", "rmdir", "shred", "srm"):
        deep = c.flag("rR", "--recursive")
        for w in c.plain():
            t = w.pat()
            if deep or any(p.k == "glob" for p in w.parts):
                got = top_level(x, w)
                if got and (SYSTEM.match(got[1]) or re.fullmatch(r"/\.?[\w.*-]*/?\*?", got[1])) and got[1]:
                    p, why = got[0][0]
                    x.hit("DEL-01", c, f"without {p.text} the path is {got[1]}" + (f"; {why}" if why else ""), [q.name for q, _ in got[0]])
                    continue
            if deep and t and "\0" not in t and SYSTEM.match(t.rstrip("*") or "/") and not re.match(r"/(opt|srv|home|run|proc|sys|dev)$", t.rstrip("/*")) and x.origin != "docker":
                x.hit("DEL-07", c, show(c.node, 80))
            kinds = v.of(w)
            if kinds & {HAND, NET, WEB, FILE, TAG} and any(p.k == "var" for p in w.parts):
                q = next(p for p in w.parts if p.k == "var")
                if not re.search(r"realpath|readlink -f|basename", x.src) and not v.checked(q.name) or kinds & {WEB}:
                    if v.sets.get(q.name) or q.name.isdigit() or kinds & {WEB}:
                        x.hit("DEL-02", c, f"{q.text} comes from: {', '.join(sorted(kinds & STRONG))}", [q.name], once="DEL-02" + q.name)
        star = next((w for w in c.plain() if w.text.startswith("*") and w.text.endswith("*")), None)
        if star is not None and "--" not in words(c.args) and x.origin != "make":
            x.hit("DEL-04", c, show(c.node, 70))
    for c in x.of("cp", "mv", "install"):                              # the place that is written over
        to = c.value("-t", "--target-directory") or (c.plain()[-1] if len(c.plain()) > 1 else None)
        q = next((p for p in getattr(to, "parts", ()) if p.k == "var"), None)
        if q is not None and v.of_var(q) & {HAND, NET, WEB, FILE, TAG} and len(to.parts) > 1 and not re.search(r"realpath|readlink -f|basename", x.src) and not v.checked(q.name) and not re.search(r"(?i)version|arch|date|time", q.name):
            x.hit("DEL-02", c, f"{q.text} comes from: {', '.join(sorted(v.of_var(q) & STRONG))}", [q.name], once="DEL-02" + q.name)
    for c in x.of("chown", "chmod", "chgrp", "tar", "cp", "mv", "gzip", "scp"):
        star = next((w for w in c.plain() if w.text.startswith("*") and len(w.parts) == 1), None)
        if star is not None and "--" not in words(c.args) and c.name in ("chown", "chmod", "chgrp", "tar", "scp") and not (x.origin in ("docker", "github", "gitlab", "make", "travis")):
            x.hit("DEL-04", c, show(c.node, 70), once="DEL-04" + c.name)
        if c.name in ("chown", "chmod", "chgrp") and c.flag("R", "--recursive"):
            for w in c.plain()[1:]:
                got = top_level(x, w)
                if got and SYSTEM.match(got[1]):
                    x.hit("DEL-01", c, f"without {got[0][0][0].text} {c.name} -R works on {got[1]}", [got[0][0][0].name])
                elif w.value and re.fullmatch(r"/(etc|usr|var|bin|lib|sbin|boot|dev|)/?\*?", w.value) and x.origin != "docker":
                    x.hit("DEL-07", c, show(c.node, 80))
    for c in x.of("find"):
        t = words(c.args)
        kill = "-delete" in t or any(t[i] in ("-exec", "-execdir", "-ok") and i + 1 < len(t) and base(t[i + 1]) == "rm" for i in range(len(t)))
        if not kill and not (c.node.up is not None and c.node.up.k == "Pipe" and re.search(r"xargs.*\brm\b", show(c.node.up, 400))):
            continue
        place = next((w for w in c.args if not (w.value or "").startswith("-")), None)
        if "-delete" in t:
            k = t.index("-delete")
            if any(q in ("-name", "-mtime", "-iname", "-type", "-mmin", "-path", "-regex", "-user", "-size") for q in t[k + 1:]) and not any(q in ("-name", "-mtime", "-iname", "-mmin", "-path", "-regex", "-size") for q in t[:k]):
                x.hit("DEL-06", c, show(c.node, 90))
        if place is not None:
            if OPEN_DIRS.match(place.pat()) and place.pat().rstrip("/") in ("/tmp", "/var/tmp", "/dev/shm") or c.flag("", "-L", "-follow"):
                if "-delete" not in t or c.flag("", "-L", "-follow"):
                    x.hit("DEL-05", c, show(c.node, 90))
            if place.parts and place.parts[0].k == "var":
                got = top_level(x, place)
                if got and (SYSTEM.match(got[1]) or not got[1]) and got[1]:
                    x.hit("DEL-01", c, f"without {got[0][0][0].text} find begins at {got[1]}", [got[0][0][0].name])
        if any(q in ("-mtime", "-ctime", "-mmin", "-atime") for q in t):
            if re.search(r"(?i)backup|bak|archiv|dump|\.tar|\.gz|\.sql|snapshot", x.src[:3000] + show(c.node, 300)) and re.search(r"(?i)backup|bak|dump|\.tar|\.gz|\.sql|\.zip|snapshot", show(c.node, 300)) and not re.search(r"\btail -n \+|head -n -|\bwc -l", x.src):
                x.hit("DEL-13", c, show(c.node, 90))
    for n in x.kind("Simple"):
        outs = [r for r in n.redirs if r.op in (">", ">|") and r.to is not None and r.fd in ("", "1")]
        if outs and n.words:
            from look import unwrap
            _, ws = unwrap(n.words)
            name = base(ws[0].value or "")
            t = outs[0].to.text.strip('"')
            pipe = n.up if n.up is not None and n.up.k == "Pipe" else None
            reads = [w.text.strip('"') for w in ws[1:]] + [r.to.text.strip('"') for r in n.redirs if r.op == "<"]
            if pipe is not None:
                for m in pipe.cmds:
                    if m is not n and m.k == "Simple":
                        reads += [w.text.strip('"') for w in m.words[1:]] + [r.to.text.strip('"') for r in m.redirs if r.op == "<"]
            if t in reads and not t.startswith("MAKEVAR") and name not in ("echo", "printf", "touch", "tee", "[") and not t.startswith("/dev/"):
                x.hit("DEL-08", n, f"{t} is read and emptied by the same line")
            elif name in ("mysqldump", "pg_dump", "curl", "wget", "ssh", "openssl", "sed", "awk", "jq", "envsubst", "python", "python3", "crontab", "iptables-save", "sqlcmd") and re.search(r"^/etc/|\.(conf|cfg|ini|json|ya?ml|xml|service)$", outs[0].to.pat()) and not re.search(r"(?i)tmp|new|temp|bak|\$\$", t) and not asked(n):
                x.hit("DEL-17", n, f"{t} is empty when {name} fails")
        if n.words and n.words[0].value in ("echo", "printf", "cat") and outs and re.search(r"^/(etc|var/lib|opt|boot)/.*\.(conf|cfg|ini|json|ya?ml|xml|db|csv|dat|txt)$|^/etc/(hosts|resolv\.conf|fstab|network/interfaces)$|^/boot/\w", outs[0].to.pat()) and x.origin not in ("docker", "github", "gitlab", "travis", "spec", "cloudinit") and not re.search(r"(?i)tmp|new", outs[0].to.pat()):
            if re.search(r"^/etc/(hosts|resolv\.conf|fstab|network/interfaces|wpa_supplicant|dhcpcd\.conf|passwd|shadow)|^/boot/|state|config\.(json|xml|ini|ya?ml)|settings", outs[0].to.pat()):
                x.hit("DEL-09", n, f"{outs[0].to.text} is written in place", once="DEL-09" + outs[0].to.text)
    for c in x.of("dd", "mkfs", "fdisk", "parted", "sfdisk", "wipefs", "sgdisk", "mke2fs", "mkswap", "badblocks", "mkfs.ext4", "mkfs.vfat", "mkfs.ext3", "mkfs.fat", "mkfs.xfs", "mkfs.btrfs", "mkfs.f2fs", "blkdiscard"):
        if c.name == "dd":
            tgt = next((w for w in c.args if w.pat().startswith("of=")), None)
        else:
            tgt = next((w for w in c.plain() if w.pat().startswith("/dev/") or w.parts and w.parts[0].k == "var"), None)
            if c.flag("l", "--list", "-l"):
                continue
        if tgt is None:
            continue
        t = tgt.pat()[3:] if c.name == "dd" else tgt.pat()
        if re.match(r"/dev/(sd[a-z]|mmcblk\d|nvme\d|hd[a-z]|vd[a-z])", t):
            x.hit("DEL-11", c, show(c.node, 80), once="DEL-11")
        elif "\0" in t:
            q = next((p for w in [tgt] for p in w.parts if p.k == "var"), None)
            if q is None or re.search(r"(?i)img|image|file|loop|out", q.name) and c.name == "dd" and not re.search(r"(?i)dev", q.name):
                continue
            const = v.constants(q.name)
            if const and all(re.match(r"/dev/(disk|loop|mapper|mtd)", k) for k in const):
                continue
            if const and all(re.match(r"/dev/(sd|mmcblk|nvme|hd|vd)", k) for k in const):
                x.hit("DEL-11", c, f"{q.name} is {const[0]}", [q.name], once="DEL-11")
            elif not re.search(r"\blsblk\b|\bblkid\b|\bmountpoint\b|/sys/block|blockdev|udevadm|-b\s+\"?\$\{?" + re.escape(q.name) + r"|/proc/mounts|\bmount\b\s*\|", x.src) and (v.of_var(q) & {ARGS, HAND, PARAM} or v.can_be_empty(q)[0]):
                x.hit("DEL-10", c, f"{q.text} is not checked", [q.name], once="DEL-10")
    # the old backup goes before the new one is there
    makes = [c for c in x.calls if c.name in ("tar", "mysqldump", "pg_dump", "cp", "rsync", "dd", "zip", "7z", "sqlcmd", "sqlite3") and (c.name not in ("cp", "rsync", "dd") or re.search(r"(?i)backup|bak", show(c.node, 300))) and not (c.name == "tar" and not (c.flag("c") or c.args and re.match(r"-?\w*c", c.args[0].pat())))]
    for c in x.of("rm"):
        t = show(c.node, 300)
        if re.search(r"(?i)backup|\bbak|old|\.tar|\.tgz|\.gz|dump", t) and makes and c.home is None:
            m = makes[0]
            same = {w.text.strip("\"'") for w in c.plain()} & {w.text.strip("\"'") for w in m.args}
            stem = {re.sub(r"[/*]+$", "", w.text.strip("\"'")) for w in c.plain()}
            if c.line < m.line and (same or any(s and len(s) > 4 and s in show(m.node, 400) for s in stem)) and m.home is None and not re.search(r"(?i)tmp|temp", t):
                x.hit("DEL-12", c, f"the new one is made in line {m.line}")
    for c in x.of("tar", "unzip", "cpio", "7z", "bsdtar"):
        t = words(c.args)
        out = c.name == "tar" and (c.flag("x", "--extract") or t and re.fullmatch(r"-?\w*x\w*", t[0]) and not t[0].startswith("--")) or c.name in ("unzip", "bsdtar") or c.name == "cpio" and c.flag("i") or c.name == "7z" and t[:1] in (["x"], ["e"])
        if not out:
            continue
        to = c.value("-C", "--directory", "-d", "-D")
        src = [w for w in c.args if w is not to and v.of(w) & {ARGS, HAND, NET, FILE, WEB, NAMES}]
        fetched = c.node.up is not None and c.node.up.k == "Pipe" and any(y.k == "Simple" and y.words and base(y.words[0].value or "") in ("curl", "wget", "nc", "ssh") for y in c.node.up.cmds)
        if to is not None and SYSTEM.match(to.pat().rstrip("/") or "/") and (src or fetched) and x.origin not in ("docker",):
            x.hit("DEL-14", c, f"unpacks into {to.text}")
        elif to is not None and re.fullmatch(r"/", to.pat()) and x.origin != "docker" and x.whole:
            x.hit("DEL-14", c, "unpacks into /", once="DEL-14")
    for c in x.of("rsync"):
        if any(t.startswith("--del") for t in words(c.args)):
            src = c.plain()[0] if c.plain() else None
            if src is None or re.search(r":", src.pat()) or "--max-delete" in c.text:
                continue
            if any(p.k == "var" for p in src.parts) or re.match(r"/(mnt|media|run/media)", src.pat()):
                q = re.escape(src.text.strip("\"'").rstrip("/"))
                if not re.search(r"mountpoint|-[defs]\s+\"?" + q + r"|findmnt|ls -A", x.src):
                    x.hit("DEL-15", c, f"{src.text} is not checked before {show(c.node, 60)}")
    for c in x.of("cp", "mv"):
        w = c.plain()
        if len(w) == 2 and c.name == "cp" and c.flag("f", "--force") and re.match(r"/etc/[\w./-]+\.(conf|cfg|ini|json|ya?ml|xml)$|/etc/(hosts|fstab|sudoers)", w[1].pat()) and not c.flag("bn", "--backup") and x.origin not in ("docker",) and not re.search(r"(?i)\.(bak|orig|old|save)|backup", x.src):
            x.hit("DEL-16", c, show(c.node, 80), once="DEL-16")


# --- commands made from text
def dynamic(w):
    return any(p.k in ("var", "cmd") for p in w.parts)


def code_text(x, c, w, rule="CMD-03"):
    """A word that another shell reads as code: which values stand in it."""
    v = x.v
    for p in w.parts:
        if p.k == "var" and not p.name.isdigit() and v.numeric(p.name):
            continue
        if p.k in ("var", "cmd"):
            kinds = v.of_var(p) if p.k == "var" else v.of_block(p.body)
            if p.k == "var" and (p.op == "@" or re.search(r"printf\s+(-v\s+\S+\s+)?['\"]?%q", " ".join(show(node, 300) for node, *_ in v.sets.get(p.name, ())))):
                continue
            got = kinds & (STRONG | {PARAM, NAMES} if rule != "CMD-03" else STRONG | {PARAM})
            if got:
                return p, got
    return None, set()


def commands(x):
    v = x.v
    for c in x.of("eval"):
        t = c.text
        whole = " ".join(a.text for a in c.args)
        if re.search(r"ssh-agent|dircolors|brew shellenv|locale|resize|pyenv|rbenv|direnv|minikube|docker-machine|shellcheck|getopt|keychain|stty|lesspipe|_init|hook (bash|zsh)|completion|opam|thefuck|starship|\benv\b.*export|apt-config", whole) or not any(dynamic(a) for a in c.args):
            continue
        if any(p.k == "cmd" and re.search(r"^(\S*/)?getopt\b", block_text(p.body)) for a in c.args for p in a.parts) or re.search(r"set -- ?\"?\$(TEMP|OPTS|ARGS|PARSED|OPTIONS|options|args|opts|parsed)", whole):
            continue
        kinds = set()
        for a in c.args:
            kinds |= v.of(a)
        got = kinds & (STRONG | {NAMES})
        if re.fullmatch(r"\"?\\?\$?\\?\$?\{?\w*\}?\"?", whole) and False:
            continue
        if got - {ARGS} or got and x.whole and re.search(r"\$[1-9@*]", whole):
            x.hit("CMD-01", c, f"values from: {', '.join(sorted(got))}")
        else:
            x.hit("CMD-02", c, show(c.node, 80), once="CMD-02")
    for c in x.of("sh", "bash", "dash", "ksh", "su", "zsh", "ssh", "sudo", "runuser", "docker", "kubectl", "lxc-attach", "podman", "parallel"):
        code = None
        if c.name in ("ssh",):
            plain, skip = [], False
            for a in c.args:
                t = a.pat()
                if skip:
                    skip = False
                    continue
                if t.startswith("-") and not plain:
                    skip = len(t) == 2 and t[1] in "bcDEeFIiJLlmOopQRSWw"
                    continue
                plain.append(a)
            code = plain[1:] or None
        elif c.name in ("sh", "bash", "dash", "ksh", "zsh", "su", "runuser"):
            k = next((i for i, a in enumerate(c.args) if re.fullmatch(r"-[a-z]*c|--command", a.pat())), None)
            code = [c.args[k + 1]] if k is not None and k + 1 < len(c.args) else None
        elif c.name in ("docker", "kubectl", "podman", "lxc-attach"):
            k = next((i for i, a in enumerate(c.args) if a.pat() == "-c" and i and base(c.args[i - 1].pat()) in ("sh", "bash")), None)
            code = [c.args[k + 1]] if k is not None and k + 1 < len(c.args) else None
        if not code:
            continue
        for a in code:
            p, got = code_text(x, c, a)
            if c.name == "ssh" and got == {ARGS} and p is not None and p.name in ("@", "*"):
                continue
            if p is not None:
                x.hit("CMD-03", c, f"{show(p, 40)} comes from: {', '.join(sorted(got))}", [getattr(p, 'name', '')], once=f"CMD-03{c.line}")
                break
    for n in x.kind("Simple"):
        if not n.words:
            continue
        w = n.words[0]
        if len(w.parts) >= 1 and w.parts[0].k == "var" and (len(w.parts) == 1 or w.parts[-1].k == "var"):
            q = w.parts[-1]
            arm = next((up for up in ups(n) if up.k == "Case" and any(p.k == "var" and p.name == q.name for p in getattr(up.word, "parts", ()))), None)
            if arm is not None and any(all(p.value is not None and not re.search(r"[*?\[]", p.text) for p in a.pats) for a in arm.arms if a.line <= n.line and any(up is a.body for up in ups(n))):
                continue                        # case has already compared the value with fixed words
            if q.op in ("",) and v.of_var(q) & {HAND, FILE, NET, WEB, TAG, ARGS} and q.name not in ("@", "*") and q.index not in ("@", "*") and not re.search(r"(?i)editor|pager|browser", q.name) and v.constants(q.name) is None:
                if q.name.isdigit() or v.of_var(q) & {HAND, FILE, NET, WEB, TAG}:
                    if not re.search(r"case\s+\"?\$\{?" + re.escape(q.name) + r"\}?\"?\s+in|type\s+(-t\s+)?\"?\$\{?" + re.escape(q.name) + r"|declare -[fF]", x.src):
                        x.hit("CMD-04", n, f"{q.text} comes from: {', '.join(sorted(v.of_var(q) & STRONG))}", [q.name], once="CMD-04" + q.name)
    risky = {"tar", "rsync", "git", "find", "scp", "ssh", "curl", "wget", "chown", "chmod", "grep", "sort", "sed", "awk", "mount", "zip", "dd", "tcpdump", "man", "python", "python3", "cp", "mv", "rm", "cat"}
    for c in x.calls:
        if c.name in risky and "--" not in words(c.args) and c.name not in ("dd",):
            for w in c.args:
                if w.parts and w.parts[0].k == "var" and v.of_var(w.parts[0]) & {HAND, NET, WEB, TAG} and w is not c.value("-o", "-C", "-f", "-m", "-p", "-d", "-H", "-u", "-e", "-i") and w.parts[0].op == "" and v.sets.get(w.parts[0].name, [(None, None, "")])[0][2] in ("read", "set"):
                    x.hit("CMD-05", c, f"{w.text} comes from: {', '.join(sorted(v.of_var(w.parts[0]) & STRONG))}", [w.parts[0].name], once="CMD-05" + w.parts[0].name)
                    break
    for c in x.of("sqlite3", "mysql", "psql", "sqlcmd", "isql", "mariadb", "influx", "sqlplus", "bteq", "isql-fb"):
        codes = [w for w in c.args if re.search(r"(?i)\b(select|insert|update|delete|drop|create|alter|exec|grant)\b", w.pat())] + [r for r in c.redirs if r.op in ("<<", "<<-", "<<<")]
        for w in codes:
            parts = w.parts if w.k == "Word" or w.op != "<<<" else w.to.parts
            for i, p in enumerate(parts):
                if p.k == "var" and (v.of_var(p) & (STRONG | {PARAM}) or not v.numeric(p.name) and v.sets.get(p.name) and v.constants(p.name) is None) and not v.numeric(p.name) and not re.search(r"(?i)^(db|database|table|schema|user|host)\w*$|_?(db|database|schema|table)$", p.name):
                    x.hit("CMD-06", c, f"{p.text} stands in the SQL text", [p.name], once=f"CMD-06{c.line}")
                    break
    for c in x.of("awk", "gawk", "mawk", "sed", "perl", "python", "python3", "jq", "ruby", "node", "php"):
        prog = None
        if c.name in ("awk", "gawk", "mawk", "sed", "jq"):
            if c.value("-f") is not None and c.name != "jq":
                continue
            e = c.value("-e", "--expression") if c.name == "sed" else None
            skip = {id(c.value(o)) for o in ("-v", "-F", "--arg", "--argjson", "-l", "--indent", "-i") if c.value(o) is not None}
            if c.name == "jq":
                k = [i for i, a in enumerate(c.args) if a.pat() in ("--arg", "--argjson", "--slurpfile", "--rawfile")]
                skip |= {id(c.args[i + d]) for i in k for d in (1, 2) if i + d < len(c.args)}
            if c.name == "sed" and any(a.pat() in ("-i",) for a in c.args) and False:
                pass
            prog = e or next((a for a in c.plain() if id(a) not in skip or c.name == "sed"), None)
        else:
            k = next((i for i, a in enumerate(c.args) if re.fullmatch(r"-[a-z]*[ec]|-r", a.pat())), None)
            prog = c.args[k + 1] if k is not None and k + 1 < len(c.args) else None
        if prog is None:
            continue
        for p in prog.parts:
            if p.k == "var" and not v.numeric(p.name):
                kinds = v.of_var(p)
                got = kinds & (STRONG | {PARAM, NAMES})
                if c.name in ("sed",) and got and not (kinds & {HAND, NET, WEB, FILE, TAG, ARGS}) or re.search(r"(?i)pattern|sed|expr|instruction|script|regex|filter|query|program|cmd", p.name):
                    continue
                if got and not (c.name in ("awk", "gawk", "mawk") and re.search(r"NR ?==|\{ ?print \\?\$$", prog.pat())):
                    x.hit("CMD-07", c, f"{p.text} stands in the program of {c.name}", [p.name], once="CMD-07" + p.name)
                    break
    for c in x.of("find", "xargs", "parallel"):
        t = words(c.args)
        for i, a in enumerate(t):
            if re.fullmatch(r"-\w*c", a) and i and base(t[i - 1]) in ("sh", "bash") and i + 1 < len(t) and "{}" in t[i + 1]:
                x.hit("CMD-08", c, show(c.node, 90))
        if c.name == "xargs" and re.search(r"-I\s?(\S+)", " ".join(t)):
            mark = re.search(r"-I\s?(\S+)", " ".join(t))[1]
            k = next((i for i, a in enumerate(t) if re.fullmatch(r"-\w*c", a)), None)
            if k and k + 1 < len(t) and mark != "{}" and mark in t[k + 1]:
                x.hit("CMD-08", c, show(c.node, 90))
    for c in x.of("xargs"):
        up = c.node.up
        if c.flag("0", "--null") or c.value("-d") is not None or c.flag("d", "--delimiter") or up is None or up.k != "Pipe":
            continue
        k = next((i for i, m in enumerate(up.cmds) if m is c.node), 0)
        got = v.of_cmds(up.cmds[:k])
        if got & {NAMES} and c.args and not re.search(r"\bpgrep|\bpidof", show(up, 300)):
            x.hit("CMD-09", c, show(up, 90))
    for c in x.of(".", "source"):
        w = c.args[0] if c.args else None
        if w is None:
            continue
        t = w.pat()
        if OPEN_DIRS.match(t):
            x.hit("CMD-10", c, f"{w.text} lies where everybody can write")
        elif any(p.k == "var" and v.of_var(p) & {HAND, NET, WEB, FILE, TAG, ARGS} for p in w.parts) and x.whole:
            q = next(p for p in w.parts if p.k == "var" and v.of_var(p) & (STRONG))
            if len(w.parts) == 1 or v.of_var(q) & {NET, WEB, HAND}:
                x.hit("CMD-10", c, f"{w.text} comes from: {', '.join(sorted(v.of(w) & STRONG))}", [q.name], once="CMD-10" + q.name)
        elif re.match(r"\.\w+|\./", t) and x.root and re.search(r"(?i)\.env$|config|settings", t):
            x.hit("CMD-10", c, f"{w.text} is taken from the folder in which the script is started", once="CMD-10r")
    for c in x.of("printf"):
        a = [w for w in c.args if w.value not in ("--",)]
        if a and a[0].value == "-v":
            a = a[2:]
        if a and any(p.k in ("var", "cmd") for p in a[0].parts):
            q = next(p for p in a[0].parts if p.k in ("var", "cmd"))
            if q.k == "cmd" or not re.search(r"(?i)^(fmt|format|red|green|yellow|blue|bold|reset|nc|normal|cyan|white|color\w*|\w*color|\w*_?col|c_\w+|end|sgr\w*|indent|pad\w*|tput\w*|bg\w*|fg\w*|clear|off|txt\w+|ansi\w*)$", q.name) and (v.of_var(q) & (STRONG | {PARAM, NAMES})):
                if len(a) == 1 or len(a[0].parts) == 1:
                    x.hit("CMD-12", c, f"{a[0].text[:50]} is the format", once="CMD-12")
    for c in x.of("trap", "alias"):
        a = [w for w in c.args if w.value not in ("--",)]
        if not a:
            continue
        w = a[0]
        bad = next((p for p in w.parts if p.k in ("var", "cmd") and p.q and not v.numeric(getattr(p, "name", ""))), None)
        if bad is not None and c.name == "trap" and not (len(w.parts) == 1):
            name = getattr(bad, "name", "")
            const = v.constants(name) if name else None
            rows = v.sets.get(name, ())
            if const is not None and len(const) == 1 and " " not in const[0] and all(r[0].line < c.line for r in rows):
                continue
            late = [r[0].line for r in rows if r[0].line > c.line]
            x.hit("CMD-13", c, f"{show(bad, 40)} is filled in now" + (f", and line {late[0]} sets it later" if late else "; a quote or blank in it becomes code"), [name])
    if any(re.search(r"^(QUERY_STRING|REQUEST_METHOD|PATH_INFO|HTTP_\w+|CONTENT_LENGTH)$", q.name) for q in x.kind("var")):
        for c in x.calls:
            if c.name in ("echo", "printf", "[", "test", "export", "read", "local", "exit", "cat", "sed", "tr", "awk", "grep", "cut", "urldecode"):
                continue
            w = next((w for w in c.args if v.of(w) & {WEB} and any(p.k == "var" for p in w.parts)), None)
            if w is not None and not re.search(r"case\s+\"?\$\{?" + re.escape(next(p.name for p in w.parts if p.k == "var")) + r"\b|=~", x.src):
                x.hit("CMD-14", c, f"{w.text} is part of a web request", once="CMD-14" + c.name)
    if x.origin in ("github", "azure", "jenkins", "gitlab"):
        for c in x.calls + []:
            pass
        for n in range(x.u.body.line, x.u.body.end + 1):
            row = x.u.lines[n - 1] if n <= len(x.u.lines) else ""
            m = re.search(r"\$\{\{\s*[^}]*\b(github\.event\.(?:issue|pull_request|comment|review|review_comment|head_commit|commits|discussion|workflow_run|inputs|pages)[\w.\[\]*-]*|github\.head_ref|inputs\.[\w-]+)[^}]*\}\}", row)
            if m and not re.search(r"\.(number|id|sha|merged|draft|node_id|created_at|base\.\w+)\s*\}\}|head\.sha|commits\[\d\]\.id", m[0]) and not re.match(r"\s*(#|\w+:\s*\$\{\{)", row) and not (m[1].startswith("inputs.") and re.search(r"type:\s*(boolean|choice|number)", "\n".join(x.u.lines))):
                x.hit("CMD-15", n, m[1])
            m = re.search(r"\$\{\{\s*[^}]*\b(github\.ref_name|github\.actor)\b", row)
    for c in x.calls:
        if c.name == "echo" and c.flag("e") or c.name == "logger":
            w = next((w for w in c.args if v.of(w) & {HAND, NET, WEB, TAG}), None)
            if w is not None:
                x.hit("CMD-16", c, f"{w.text[:50]} comes from: {', '.join(sorted(v.of(w) & STRONG))}", once="CMD-16")
    for n in x.kind("Pipe"):
        last = n.cmds[-1]
        first = n.cmds[0]
        if last.k == "Simple" and last.words and first.k == "Simple" and first.words:
            from look import unwrap
            a, b = base(unwrap(first.words)[1][0].value or ""), base(unwrap(last.words)[1][0].value or "")
            if b in ("sh", "bash", "ksh", "python", "python3", "perl") and a in ("mosquitto_sub", "nc", "ncat", "redis-cli", "socat") and len(unwrap(last.words)[1]) < 3:
                x.hit("CMD-17", n, show(n, 90))
    for n in x.kind("While"):
        if re.search(r"\bread\b", block_text(n.cond)):
            for c in x.calls:
                if any(up is n.body for up in ups(c.node)) and c.name in ("eval", "sh", "bash") or any(up is n.body for up in ups(c.node)) and c.node.words[0].parts[0].k == "var":
                    names = [q.name for w in c.node.words for q in w.parts if q.k == "var"]
                    if any(v.kinds.get(q, set()) & {NET, TAG} for q in names):
                        x.hit("CMD-17", c, "the text comes from: " + ", ".join(sorted(set().union(*(v.kinds.get(q, set()) for q in names)) & STRONG)))


# --- rights
def rights(x):
    v = x.v
    for c in x.of("chmod"):
        mode = c.plain()[0].pat() if c.plain() else ""
        if re.fullmatch(r"0?[0-7]?[0-7][0-7][2367]", mode) and not re.fullmatch(r"0?1[0-7]{3}", mode) or re.search(r"(^|,)(a|o|ugo|)\+\w*w", mode) and not re.search(r"(^|,)\+\w*w", mode) or re.search(r"\bo[+=]\w*w", mode):
            x.hit("PRV-01", c, show(c.node, 80), once="PRV-01" + mode + (c.plain()[-1].text if len(c.plain()) > 1 else ""))
        if re.fullmatch(r"0?[4267][0-7]{3}", mode) and not re.fullmatch(r"0?1[0-7]{3}|0[0-7]{3}", mode) and mode.lstrip("0")[:1] in "4267" and len(mode.lstrip("0")) == 4 or re.search(r"[ugo]*\+\w*s", mode):
            if not re.search(r"^2|g\+s", mode.lstrip("0")) or not c.flag("R"):
                x.hit("PRV-06", c, show(c.node, 80))
    for c in x.of("install", "mkdir"):
        m = c.value("-m", "--mode")
        if m is not None and re.search(r"0?[0-7]?[0-7]{2}[2367]$", m.pat()) and not re.search(r"0?1777$", m.pat()):
            x.hit("PRV-01", c, show(c.node, 80))
        if m is not None and re.search(r"(^|=|-m)0?[4][0-7]{3}$", m.pat()):
            x.hit("PRV-06", c, show(c.node, 80))
    if x.root or any("sudo" in c.prefix for c in x.calls):
        for c in x.calls:
            t = c.full if isinstance(c.full, str) else ""
            script = c.args[0].pat() if c.name in ("sh", "bash", "python", "python3", "perl", "source", ".") and c.args else t
            if (x.root or "sudo" in c.prefix) and OPEN_DIRS.match(script) and "\0" not in script and c.name not in (".", "source"):
                made = any(d.line < c.line and script in show(d.node, 400) for d in x.calls)
                x.hit("PRV-04", c, f"{script} lies where everybody can write" + ("; the name is fixed, too" if made else ""))
    for c in x.calls:
        script = c.args[0].pat() if c.name in ("sh", "bash", "python", "python3", "source", ".") and c.args else c.full if isinstance(c.full, str) else ""
        if re.match(r"/(media|mnt/(usb|stick|share)|run/media)\b", script):
            x.hit("SVC-14", c, script.replace("\0", "..."))
    for n in x.kind("Assign"):
        if n.name == "PATH" and n.value is not None:
            t = n.value.pat()
            bits = n.value.text.strip('"').split(":")
            if any(b in (".", "") for b in bits) and not re.search(r"::?$|^:", n.value.text.strip('"')) or any(OPEN_DIRS.match(b) for b in bits) or bits and (bits[0] == "." or bits[-1] == "."):
                x.hit("PRV-05", n, f"PATH={n.value.text[:70]}")
            elif "sudo" in x.src and False:
                pass
    fixed_tmp(x)
    for i, c in enumerate(x.calls):
        if c.name == "chmod" and c.plain() and re.fullmatch(r"0?[4-7]?00", c.plain()[0].pat()[-3:]) and len(c.plain()) > 1:
            f = c.plain()[1].text.strip('"')
            if re.search(r"\bumask\s+0?[0-7]7", x.src) or not re.search(r"(?i)pass|secret|key|token|cred|\.env|shadow|private|psk", f):
                continue
            made = next((s for s in earlier(c.node) if any(r.op in (">", ">>") and r.to is not None and r.to.text.strip('"') == f for q in s.walk() if q.k in ("Simple", "Group") for r in getattr(q, "redirs", []))), None)
            if made is not None:
                x.hit("PRV-08", made, f"{f} gets its rights in line {c.line}")
    for c in x.calls:
        if "sudo" in c.prefix and ("-E" in c.prefix or "--preserve-env" in c.prefix):
            x.hit("PRV-10", c, show(c.node, 70), once="PRV-10")
        if c.name == "setenforce" and c.text.strip() in ("0", "Permissive", "permissive"):
            x.hit("PRV-12", c, show(c.node, 70))
        if c.name in ("systemctl", "service", "chkconfig", "update-rc.d") and re.search(r"\b(stop|disable|mask|off|remove)\b", c.text) and re.search(r"\b(firewalld|ufw|apparmor|auditd|iptables|nftables|fail2ban|selinux)\b", c.text) and not re.search(r"(?m)\b(enable|start|restart|defaults)\s+(?:--now\s+)?" + re.search(r"\b(firewalld|ufw|apparmor|auditd|iptables|nftables|fail2ban|selinux)\b", c.text)[1] + r"\b|\b" + re.search(r"\b(firewalld|ufw|apparmor|auditd|iptables|nftables|fail2ban|selinux)\b", c.text)[1] + r"\s+(--force\s+)?(enable|start|restart|defaults)\b", x.src):
            x.hit("PRV-12", c, show(c.node, 70))
        if c.name in ("sed", "echo") and re.search(r"SELINUX=(disabled|permissive)", " ".join(a.text for a in c.args)):
            x.hit("PRV-12", c, "SELinux is switched off for good")
        if c.name in ("aa-disable", "aa-teardown") or c.name == "sysctl" and re.search(r"randomize_va_space=0|kptr_restrict=0|rp_filter=0|yama.ptrace_scope=0", c.text):
            x.hit("PRV-12", c, show(c.node, 70))
        if c.name == "passwd" and c.flag("d", "--delete") or c.name in ("useradd", "adduser") and c.flag("", "--disabled-login") and False:
            x.hit("PRV-13", c, show(c.node, 70))
        if c.name in ("sed", "echo") and re.search(r"PermitRootLogin\s+yes|PermitEmptyPasswords\s+yes|root::0:|PasswordAuthentication\s+yes", re.sub(r"s/[^/]*/", "", " ".join(a.text for a in c.args), count=1) if c.name == "sed" else " ".join(a.text for a in c.args)):
            x.hit("PRV-13", c, show(c.node, 90))
        if c.name == "mount" and c.plain():
            o = c.value("-o", "--options")
            opt = o.pat() if o is not None else ""
            dev = " ".join(words(c.plain()))
            if re.search(r"/dev/(sd|\0|disk/by-label)|//|:/", dev) and re.search(r"/media|/mnt|usb|\0", dev) and not c.flag("", "--bind", "-B") and x.whole and "loop" not in opt:
                if re.search(r"[uf]?mask=0*0?0(,|$)|file_mode=0?777|dir_mode=0?777", opt):
                    x.hit("PRV-14", c, show(c.node, 90))
                elif re.search(r"(?i)usb|stick|/media", show(c.node, 300) + x.u.path) and not re.search(r"nosuid", opt):
                    x.hit("PRV-14", c, show(c.node, 90))
        if c.name == "chown" and c.flag("R", "--recursive") and x.root and len(c.plain()) > 1 and x.origin not in ("docker", "spec"):
            owner = c.plain()[0].pat()
            place = c.plain()[1]
            if not re.match(r"root\b|0\b", owner) and re.match(r"/(home|var/www|tmp|srv)\b", place.pat()) or re.search(r"\$\{?SUDO_USER|\$USER", c.plain()[0].text) and re.search(r"HOME|/home", place.text):
                x.hit("PRV-15", c, show(c.node, 80), once="PRV-15")
        if c.name in ("usermod", "adduser", "gpasswd", "addgroup") and re.search(r"(^|[\s,])(docker|sudo|wheel|disk|lxd|root|kvm)($|[\s,])", c.text) and not (c.name in ("adduser", "addgroup") and len(c.plain()) < 2):
            g = re.search(r"(^|[\s,])(docker|sudo|wheel|disk|lxd|root)($|[\s,])", c.text)
            if g:
                x.hit("PRV-16", c, show(c.node, 80))
        if c.name in ("echo", "tee", "printf") and re.search(r"NOPASSWD:\s*ALL", " ".join(a.text for a in c.args)):
            x.hit("PRV-03", c, show(c.node, 90))


def fixed_tmp(x):
    """Fixed names in folders for all."""
    if x.origin in ("docker", "github", "gitlab", "travis", "azure", "make", "ansible"):
        return
    v, seen = x.v, set()

    def look_at(w, n):
        t = w.pat()
        if OPEN_DIRS.match(t) and t.rstrip("/") not in ("/tmp", "/var/tmp", "/dev/shm") and "XXX" not in t:
            stem = t.split("/tmp/")[-1] if "/tmp/" in t else t
            vars_ = [p for p in w.parts if p.k in ("var", "cmd")]
            if "\0" not in t:
                if t not in seen:
                    seen.add(t)
                    x.hit("PRV-07", n, w.text[:80], once="PRV-07" + t)
            elif any(p.k == "var" and p.name in ("$", "RANDOM") or p.k == "cmd" and re.search(r"\bdate\b", block_text(p.body)) for p in vars_):
                if t not in seen:
                    seen.add(t)
                    x.hit("FIL-04", n, w.text[:80], once="FIL-04" + t)
            return stem
    for n in list(x.kind("Simple")) + list(x.kind("While")) + list(x.kind("Group")) + list(x.kind("Subshell")):
        for r in getattr(n, "redirs", ()):
            if r.op in (">", ">>", "&>", ">|", "&>>") and r.to is not None:
                look_at(r.to, r)
    for c in x.calls:
        if c.name in ("touch", "tee", "mkdir", "wget", "curl", "cp", "mv", "tar", "git", "dd", "ln"):
            out = c.value("-O", "-o", "--output") if c.name in ("wget", "curl") else c.plain()[-1] if c.plain() else None
            if out is not None and not (c.name == "tar" and False):
                look_at(out, c)
    for n in x.kind("Assign"):
        if n.value is not None and n.up is not None and not getattr(n.up, "words", None) and OPEN_DIRS.match(n.value.pat()):
            name = n.name
            written = any(r.op in (">", ">>", "&>") and r.to is not None and any(q.k == "var" and q.name == name for q in r.to.parts) for m in list(x.kind("Simple")) + list(x.kind("While")) + list(x.kind("Group")) for r in getattr(m, "redirs", ())) or any(c.name in ("mkdir", "touch", "tee", "wget", "curl", "cp", "mv") and any(q.k == "var" and q.name == name for w in c.plain() for q in w.parts) for c in x.calls)
            if written:
                look_at(n.value, n)


# --- files, time and running twice
def files(x):
    v = x.v
    for n in list(x.kind("If")) + list(x.kind("AndOr")):
        cond = n.arms[0][0] if n.k == "If" else n.l
        t = block_text(cond) if n.k == "If" else show(n.l, 200)
        m = re.search(r"-[ef]\s+(\"?[^\s\"\]]+\"?)", t)
        if m and re.search(r"(?i)lock|\.pid|running", m[1] + (t if "$" in m[1] else "")):
            f = m[1].strip('"')
            rest = "\n".join(x.src.split("\n")[n.line - (1 if x.whole else x.u.body.line):])
            made = re.search(r"(?:touch|>)\s*\"?" + re.escape(f) + r"\"?", rest)
            if made and not re.search(r"\bflock\b|noclobber|set -C|mkdir\s+\"?" + re.escape(f), x.src):
                x.hit("FIL-01", n, f"{f} is asked for and then made", once="FIL-01")
                if not re.search(r"\btrap\b", x.src) and not re.search(r"kill -0|/proc/\$|ps -p", x.src):
                    x.hit("FIL-03", n, f"nothing removes {f} after a crash", once="FIL-03")
    tz = bool(re.search(r"(?m)^\s*(export\s+)?TZ=|date\s+(-\w*u|--utc)", x.src))
    for q in list(x.kind("cmd")) + [n for n in x.kind("Simple")]:
        pass
    for c in x.of("date"):
        t = " ".join(a.text for a in c.args)
        utc = c.flag("u", "--utc", "--universal") or tz or re.search(r"%s|%z|%Z|%:z|Z\b", t) or any(a.name == "TZ" for a in c.assigns)
        up = inside(c.node, "Word", "Assign", "Redir")
        cmd = inside(c.node, "cmd")
        ctx = show(outer(c.node), 300)
        if not utc and re.search(r"%[-_]?[HIMS]|%T|%R|%X|%c", t) and cmd is not None:
            into = inside(cmd, "Assign")
            what = (into.name if into is not None else "") + " " + show(inside(cmd, "Simple") or cmd, 200)
            if re.search(r"(?i)\.(csv|log|json|sql|tar|gz|txt|db|zip|bak)|insert|mosquitto|record|stamp|backup|logfile|filename", what) and not re.search(r"(?i)^\s*echo[^>]*$", what):
                x.hit("FIL-08", c, show(c.node, 60), once="FIL-08")
        if re.search(r"-d\s*[\"'][^\"']*(\d+\s*days?\s+ago|yesterday|-\s*\d+\s*days?)", t) and re.search(r"%[-_]?[dmYjF]|%Y", t) and not c.flag("u") and not re.search(r"\b1[0-2]:00|noon", t):
            x.hit("FIL-09", c, show(c.node, 80), once="FIL-09")
        if not re.search(r"\+", t) and cmd is not None and not c.args and (inside(cmd, "Assign") is not None or re.search(r"\|\s*(awk|cut|sed)", ctx)):
            up2 = c.node.up
            if up2 is not None and up2.k == "Pipe":
                x.hit("FIL-10", c, "date without a form depends on the language", once="FIL-10")
        if re.search(r"%[xXc]\b", t):
            x.hit("FIL-10", c, show(c.node, 60), once="FIL-10")
    for n in list(x.kind("arith")) + list(x.kind("Arith")):
        if re.search(r"\b86400\b|60\s*\*\s*60\s*\*\s*24|24\s*\*\s*(60\s*\*\s*60|3600)", n.text) and re.search(r"date\s+-(d|r)|@\$|%s", x.src) and re.search(r"[-+]\s*(\(|\d+\s*\*|86400|\$?\w+\s*\*)", n.text):
            x.hit("FIL-09", n, f"(({n.text.strip()[:50]}))", once="FIL-09")
    for n in x.kind("Pipe"):
        first = n.cmds[0]
        if first.k != "Simple" or not first.words:
            continue
        a = base(first.words[0].value or "")
        env = {q.name for q in first.assigns}
        cut = next((m for m in n.cmds[1:] if m.k == "Simple" and m.words and base(m.words[0].value or "") in ("awk", "cut", "grep", "sed")), None)
        if a in ("df", "free", "ifconfig", "lscpu", "who", "last", "ls") and cut is not None and not env & {"LC_ALL", "LANG", "LANGUAGE"} and not re.search(r"(?m)^\s*(export\s+)?(LC_ALL|LANG)=", x.src):
            if a in ("free", "ifconfig", "lscpu") and re.search(r"(?i)mem|inet|model name|swap", show(cut, 200)):
                x.hit("FIL-10", n, show(n, 80), once="FIL-10")
        if a == "ls" and cut is not None and not re.search(r"/dev/|/sys/|/proc/", show(first, 200)) or a == "ls" and any(m.k == "While" for m in n.cmds[1:]) or a == "ls" and any(m.k == "Simple" and m.words and base(m.words[0].value or "") in ("xargs",) for m in n.cmds[1:]):
            x.hit("FIL-07", n, show(n, 80), once="FIL-07")
    for c in x.of("mktemp"):
        into = inside(c.node, "Assign")
        if into is None or x.origin in ("docker", "github", "gitlab", "travis"):
            continue
        name = into.name
        if re.search(r"(local|declare|typeset)\s+-n\s+" + re.escape(name), x.src):
            continue
        if not re.search(r"(rm|rmdir|mv|shred|cleanup)\b[^\n]*\$\{?" + re.escape(name) + r"\b|trap\b[^\n]*(" + re.escape(name) + r"|cleanup|clean_up|finish)", x.src) and not re.search(r"\b(echo|printf|return|export)\b[^\n]*\$\{?" + re.escape(name) + r"\b\}?\"?\s*$", x.src):
            x.hit("FIL-05", into, f"nothing removes {name}", [name])
    # jobs
    if x.origin == "cron" or re.search(r"(^|/)cron\.\w+/", x.u.path):
        body = x.src
        if x.origin == "cron" and x.u.facts.get("when") and re.match(r"(\*|\*/[1-5])\s+\*", x.u.facts["when"]) and not re.search(r"flock|run-one|setlock|solo", body):
            x.hit("SVC-11", x.u.body.line, f"{x.u.facts['when']} without a lock")
        elif x.origin == "file" and [c for c in x.calls if c.name in ("rsync", "tar", "mysqldump", "pg_dump", "dd", "mbpoll")] and not re.search(r"flock|lock|pidof|pgrep", body):
            x.hit("FIL-02", next(c for c in x.calls if c.name in ("rsync", "tar", "mysqldump", "pg_dump", "dd", "mbpoll")), "nothing stops a second copy")
    # logs without an end
    if x.whole:
        for n in x.kind("While"):
            if block_text(n.cond).strip() in ("true", ":", "[ 1 ]", "((1))"):
                for m in n.body.walk():
                    if m.k == "Redir" and m.op == ">>" and m.to is not None and not re.search(r"logrotate|truncate|\bsplit\b", x.src) and not re.search(r"^/dev/|%[dFjm]|\$", m.to.text) and not re.search(r"(?m)\b(rm|mv|tail|find|head)\b[^\n]*" + re.escape(m.to.text.strip("\"'")), x.src):
                        x.hit("FIL-11", m, f"{m.to.text} grows with each round", once="FIL-11")
                        break
    # large copies
    for c in x.of("tar", "mysqldump", "pg_dump", "dd", "rsync"):
        t = show(c.node, 300)
        if x.whole and (c.name != "tar" or c.flag("c") or c.args and re.match(r"-?\w*c", c.args[0].pat())) and re.search(r"(?i)backup|dump", t) and re.search(r"(?i)backup|dump", x.u.path + x.src[:1500]) and not re.search(r"\bdf\b|quota|stat -f", x.src) and c.name != "dd":
            x.hit("FIL-12", c, show(c.node, 70), once="FIL-12")
            break
    for n in x.kind("While"):
        cond = block_text(n.cond)
        if not re.search(r"\bread\b", cond):
            continue
        src = [r for r in n.redirs if r.op == "<"]
        fed = src and not any(p.k == "proc" for p in src[0].to.parts)
        if fed and "||" not in cond and not re.search(r"-n\s+\"?\$", cond) and re.search(r"(?i)\.(csv|txt|list|conf|cfg|dat)|\$\{?[1-9]|file|list", src[0].to.text):
            x.hit("FIL-13", n, f"a last line without line end in {src[0].to.text} is lost", once="FIL-13")
        up = n.up
        if fed or up is not None and up.k == "Pipe":
            if any(re.search(r"read\s+(-\w+\s+)*-u|<&\d", cond) for _ in (0,)):
                continue
            for c in x.calls:
                if any(q is n.body for q in ups(c.node)) and c.name in ("ssh", "ffmpeg", "mplayer", "HandBrakeCLI", "plink") and not c.flag("nf") and not any(r.op in ("<", "<<", "<<<") for r in c.redirs) and not any(r.op in ("<", "<<", "<<<") for q in ups(c.node) for r in getattr(q, "redirs", ()) if q is not n) and not (c.node.up.k == "Pipe" and c.node.up.cmds[0] is not c.node):
                    x.hit("FIL-14", c, f"{c.name} reads the rest of the list")
    for c in x.of("tar", "cp", "mv", "mysqldump", "pg_dump", "zip", "rsync"):
        out = c.value("-f", "-r", "--result-file") if c.name == "tar" else c.plain()[-1] if c.plain() else None
        dest = [w for w in ([out] if out is not None else []) + [r.to for r in c.redirs if r.op == ">"] if w is not None]
        for w in dest:
            if re.match(r"/(var/www|srv/www|usr/share/nginx|var/www/html)\b", w.pat()) and re.search(r"(?i)backup|dump|\.sql|\.tar|\.zip|\.gz|\.bak", w.text):
                x.hit("FIL-16", c, w.text)
    # backups that nobody checks
    if x.whole and re.search(r"(?i)backup", os.path.basename(x.u.path)):
        make = next((c for c in x.calls if c.name in ("tar", "mysqldump", "pg_dump", "zip", "sqlite3", "dd", "influxd", "mongodump") and not (c.name == "tar" and c.flag("x"))), None)
        if make is not None and not re.search(r"tar\s+-?\w*t|gzip -t|zip -T|unzip -t|sha\d+sum|md5sum|cmp |diff |pg_restore|--verify|integrity_check|-s\s+\"?\$|\bstat\b|\bdu\b|\bwc -c|gunzip -t|zstd -t|xz -t", x.src):
            x.hit("FIL-17", make, show(make.node, 70))
    for c in x.of("cp", "rsync", "tar", "mv", "mysqldump", "dd"):
        dest = [w for w in c.plain()[-1:]] + [r.to for r in c.redirs if r.op == ">" and r.to is not None] + ([c.value("-f")] if c.name == "tar" and c.value("-f") is not None else [])
        for w in dest:
            if w is None:
                continue
            t = w.pat()
            if t.startswith("\0") and w.parts[0].k == "var":
                const = v.constants(w.parts[0].name)
                t = const[0] if const else t
            if re.match(r"/(mnt|media|run/media)/", t) and x.whole and not re.search(r"mountpoint|findmnt|/proc/mounts|grep[^\n]*mount|mount\s*\|\s*grep|\bmount\b[^\n]*(\|\||&&)|-d\s+\"?" + re.escape(t[:20]), x.src) and not (v.errexit and re.search(r"(?m)^\s*(sudo\s+)?mount\s", x.src)) and not re.match(r"/mnt/c/|/mnt/(gentoo|rootfs|root|sysimage|target)", t):
                x.hit("FIL-18", c, f"{w.text} may not be mounted", once="FIL-18")
    for c in x.of("cp", "tar", "rsync", "scp"):
        t = show(c.node, 300)
        m = re.search(r"/var/lib/(mysql|postgresql|influxdb|mongodb|grafana)\b(?![\w/.-]*\.(conf|cnf))|\S+\.(sqlite3?|db3?|mdf|ldf|fdb|ibd)\b", t)
        if m and x.whole and not re.search(r"(?i)systemctl\s+stop|service\s+\S+\s+stop|docker\s+stop|--stop|\.backup|pg_start_backup|FLUSH TABLES|snapshot|lvcreate|btrfs sub", x.src) and re.search(r"(?i)backup|bak|/mnt|dest|\.tar", t):
            x.hit("FIL-19", c, m[0], once="FIL-19")
    bg = [n for k in ("Simple", "Pipe", "Group", "Subshell", "AndOr") for n in x.kind(k) if getattr(n, "bg", False)]
    if bg and x.whole and not re.search(r"\bwait\b", x.src):
        for n in bg:
            outs = [r.to.text.strip('"') for m in n.walk() if m.k in ("Simple", "Group", "Subshell") for r in getattr(m, "redirs", ()) if r.op in (">", ">>") and r.to is not None and not r.to.pat().startswith("/dev/")]
            use = next((s for s in later(n) for f in outs if f in "\n".join(show(q, 300) for q in s.walk() if q.k == "Simple") and re.search(r"\b(cat|grep|sort|tar|source|cp|mv|awk|sed|wc)\b", show(s, 300))), None)
            if use is not None:
                x.hit("FIL-21", n, f"line {use.line} uses its result")
    for c in x.of("find"):
        t = " ".join(words(c.args))
        m = re.search(r"-[mac]time\s+(\+[01])(?!\d)", t)
        if m and re.search(r"-delete|rm\b", t + show(outer(c.node), 300)):
            x.hit("FIL-22", c, f"-mtime {m[1]} means older than {'two days' if m[1] == '+1' else 'one day'}")


# --- network
URL = re.compile(r"(?i)\b(https?|ftp|tftp)://([^\s/\"'\0:]*)?")


def is_local(host):
    return bool(re.match(r"(?i)(localhost|127\.|\[?::1|0\.0\.0\.0|host\.docker\.internal|169\.254\.169\.254)", host or "")) or host in ("", None) and False


def network(x):
    v = x.v
    for n in x.kind("Pipe"):
        names = []
        for m in n.cmds:
            if m.k == "Simple" and m.words:
                from look import unwrap
                _, ws = unwrap(m.words)
                names.append((base(ws[0].value or ""), ws, m))
        for (a, wa, ma), (b, wb, mb) in zip(names, names[1:]):
            if a in ("curl", "wget", "lynx", "fetch") and b in ("sh", "bash", "python", "python3", "perl", "zsh", "ksh", "node", "ruby") and not (b.startswith("python") and len(wb) > 1 and wb[1].value in ("-c", "-m")) and not (b in ("perl", "ruby", "node") and len(wb) > 1):
                x.hit("NET-01", n, show(n, 100))
    for q in list(x.kind("cmd")) + list(x.kind("proc")):
        t = block_text(q.body)
        if re.match(r"\s*(curl|wget)\b", t) and "|" not in t:
            c = inside(q, "Simple")
            if c is not None and c.words:
                name = base(c.words[0].value or "")
                if name in ("eval", "source", ".") or name in ("bash", "sh", "python", "ruby") and (q.k == "proc" or any(w.value == "-c" or w.value == "-e" for w in c.words)):
                    x.hit("NET-01", c, show(c, 100))
    for c in x.calls:
        t = " ".join(a.text for a in c.args)
        name = c.name
        if name == "curl":
            if c.flag("k", "--insecure") and re.search(r"(^|\s)(-[a-zA-Z]*k[a-zA-Z]*|--insecure)(\s|$)", t):
                x.hit("NET-02", c, show(c.node, 90), once="NET-02")
            if re.search(r"--(sslv[23]|tlsv1(\.[01])?)(\s|$)|--ciphers\s+\S*(SECLEVEL=0|RC4|DES)", t):
                x.hit("NET-12", c, show(c.node, 90))
        if name == "wget" and "--no-check-certificate" in t or name == "git" and re.search(r"http\.sslVerify[= ]+(false|0)", t) or name in ("npm", "yarn") and re.search(r"strict-ssl\s+false", t) or name == "pip" and "--trusted-host" in t or name in ("mosquitto_pub", "mosquitto_sub") and "--insecure" in t:
            x.hit("NET-02", c, show(c.node, 90), once="NET-02")
        for a in c.assigns:
            if a.name in ("GIT_SSL_NO_VERIFY", "NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY", "LDAPTLS_REQCERT") and a.value is not None:
                x.hit("NET-02", c, f"{a.name}={a.value.text}")
        if name in ("curl", "wget", "ftp", "lftp", "fetch", "aria2c", "git"):
            for a in c.args:
                m = URL.search(a.pat())
                if m and m[1].lower() in ("http", "ftp") and not is_local(m[2]) and m[2] and not re.search(r"^(169\.254|metadata|supervisor$)|schemas|example\.(com|org)$", m[2]):
                    x.hit("NET-03", c, m[0], once="NET-03" + m[0])
        if name in ("ssh", "scp", "sftp", "rsync", "sshfs", "autossh"):
            if re.search(r"StrictHostKeyChecking[= ]\"?(no|off)|UserKnownHostsFile[= ]\"?/dev/null", t):
                x.hit("NET-04", c, show(c.node, 90), once="NET-04")
            if re.search(r"(KexAlgorithms|HostKeyAlgorithms|Ciphers|PubkeyAccepted\w+|MACs)[= ]\+?\S*(group1-sha1|ssh-dss|ssh-rsa|3des|arcfour|cbc)", t):
                x.hit("NET-12", c, show(c.node, 90), once="NET-12")
            if name in ("ssh", "autossh") and c.flag("RwD") and re.search(r"(^|\s)-\w*[RwD]\w*\s", t) or name in ("ssh", "autossh") and re.search(r"(^|\s)-\w*g\w*\s", t) and "-L" in t:
                x.hit("NET-14", c, show(c.node, 90))
        if name == "ssh-keyscan" and any(r.op in (">>", ">") and r.to is not None and "known_hosts" in r.to.text for r in c.redirs) and not re.search(r"ssh-keygen\s+-\w*l|fingerprint", x.src):
            x.hit("NET-04", c, show(c.node, 90), once="NET-04")
        if name in ("echo", "cat") and re.search(r"StrictHostKeyChecking\s+no", t) or name in ("cat", "echo", "tee") and any("StrictHostKeyChecking no" in (r.body or "") for r in c.redirs):
            x.hit("NET-04", c, "for all later connections", once="NET-04")
        if name in ("curl", "wget"):
            out = c.value("-o", "-O", "--output", "--output-document")
            saves = out is not None or c.flag("O", "--remote-name") or name == "wget"
            opts = " ".join(k for a in c.args for p in getattr(a, "parts", ()) if p.k == "var" for k in v.constants(p.name) or ())
            if name == "curl" and not c.flag("f", "--fail", "--fail-with-body") and not re.search(r"(^|\s)-\w*f|--fail", opts) and not re.search(r"-\w*w|%\{http_code|--write-out|-X|--data|-d\b|-I\b", t) and (saves or any(r.op == ">" for r in c.redirs)):
                tgt = out.text if out is not None else next((r.to.text for r in c.redirs if r.op == ">"), "")
                if "/dev/null" not in tgt:
                    x.hit("NET-06", c, show(c.node, 80), once="NET-06")
            if saves or any(r.op == ">" for r in c.redirs):
                fetched(x, c, out)
            job = x.origin in ("cron",) or re.search(r"(?i)cron|daemon|watch|monitor|poll", x.u.path) or inside(c.node, "While") is not None
            if job and not re.search(r"--max-time|--connect-timeout|(^|\s)-\w*m\s?\d|--timeout|(^|\s)-T\s?\d", t) and "timeout" not in c.prefix:
                x.hit("NET-07", c, show(c.node, 80), once="NET-07")
        if name in ("ssh", "nc") and (x.origin == "cron" or inside(c.node, "While") is not None) and not re.search(r"ConnectTimeout|(^|\s)-\w*w\s*\d", t) and "timeout" not in c.prefix and not (name == "nc" and c.flag("l")):
            x.hit("NET-07", c, show(c.node, 80), once="NET-07")
        if name in ("nc", "ncat", "netcat") and c.flag("l", "--listen") and not re.search(r"127\.0\.0\.1|localhost|::1", t) and not c.flag("z") or name == "socat" and re.search(r"(?i)(TCP\d?|UDP\d?)-L(ISTEN)?:", t) and not re.search(r"(?i)bind=(127|localhost)", t) or name in ("python", "python3", "python2") and re.search(r"-m\s+(http\.server|SimpleHTTPServer)", t) and not re.search(r"(--bind|-b)\s+(127|localhost)", t):
            x.hit("NET-08", c, show(c.node, 90))
        if name in ("iptables", "ip6tables") and (re.search(r"-P\s+(INPUT|FORWARD)\s+ACCEPT", t) or c.flag("F", "--flush") and len(c.args) == 1 and not re.search(r"iptables\s+(-\w+\s+)*-A|iptables-restore|-P\s+INPUT\s+DROP", x.src)) or name == "ufw" and re.search(r"\bdisable\b|default allow incoming", t) or name == "nft" and re.search(r"flush ruleset", t) and not re.search(r"nft\s+(-f|add)", x.src) or name in ("aws", "gcloud", "az") and re.search(r"0\.0\.0\.0/0", t):
            x.hit("NET-09", c, show(c.node, 90))
        secret_args(x, c, t)
        if name in ("curl", "wget"):
            for a in c.plain():
                q = a.parts[0] if a.parts else None
                if q is not None and q.k == "var" and v.of_var(q) & {NET, WEB, TAG, HAND, FILE} and v.constants(q.name) is None or any(p.k == "var" and v.of_var(p) & {WEB} for p in a.parts):
                    if not re.search(r"case\s+\"?\$\{?" + re.escape(getattr(q, "name", "") or "-") + r"\b", x.src):
                        x.hit("NET-11", c, f"{a.text} comes from: {', '.join(sorted(v.of(a) & STRONG))}", once="NET-11" + a.text)
        if name == "sysctl" and re.search(r"ip_forward\s*=\s*1|forwarding\s*=\s*1", t) or name == "echo" and c.args and c.args[0].value == "1" and any(r.to is not None and "ip_forward" in r.to.text for r in c.redirs):
            x.hit("NET-14", c, show(c.node, 90))
        if name in ("apt-get", "apt", "yum", "dnf", "zypper", "opkg", "apk", "pacman") and re.search(r"--allow-unauthenticated|--force-yes|--nogpgcheck|--no-gpg-checks?|--allow-untrusted|--allow-insecure-repositories", t) or name in ("echo", "tee", "printf", "sed") and re.search(r"trusted=yes|gpgcheck=0|\[trusted", t):
            x.hit("NET-15", c, show(c.node, 90))


def fetched(x, c, out):
    """A file from the network that is run or installed later without a check."""
    if out is not None:
        f = out.text.strip("\"'")
        if f in ("-", "/dev/null") or re.match(r"-[oO]-?$", f):
            return
        f = re.sub(r"^-[oO]", "", f)
    else:
        w = next((a for a in c.plain() if "://" in a.pat() or "/" in a.pat()), None)
        f = next((r.to.text.strip("\"'") for r in c.redirs if r.op == ">" and r.to is not None), None) or (w.text.strip("\"'").split("?")[0].rsplit("/", 1)[-1] if w is not None else "")
    if not f or len(f) < 3:
        return
    esc = re.escape(f)
    name = re.escape(f.rsplit("/", 1)[-1])
    rest = "\n".join(x.src.split("\n")[c.line - (1 if x.whole else x.u.body.line):])
    if re.search(r"sha(1|256|384|512)sum|shasum|md5sum|gpg\s+(--\w+\s+)*--?verify|cosign|minisign|openssl dgst|gpgv|rpm\s+-K|sha256\s", x.src):
        return
    run_ = re.search(r"(?m)(?:^|[;&|]|sudo |\bthen )\s*(?:sudo\s+)?(?:(?:sh|bash|python3?|perl)\s+(?:-\w+\s+)*[\"']?(?:\./)?(?:" + esc + "|" + name + r")|(?:dpkg|rpm|apt(?:-get)?|yum|dnf|opkg|pip3?)\s[^\n]*(?:" + esc + "|" + name + r")|[\"']?(?:\./|)" + esc + r"[\"']?(?:\s|$)|\./" + name + r"|chmod\s+(?:\+x|[0-7]*[157][0-7]*)\s+[\"']?(?:" + esc + "|" + name + r"))", rest)
    if run_:
        x.hit("NET-05", c, f"{f} is run or installed: {run_[0].strip()[:70]}")


def secret_args(x, c, t):
    v, name = x.v, c.name

    def said(w, what):
        fixed = w.value is not None
        val = re.sub(r"^(-p|--password=|--user=|-u|-P|-a|pass=)", "", w.pat())
        if fixed and not looks_secret(val.split(":")[-1]):
            return
        if fixed:
            x.hit("SEC-01", c, f"{what} of {name}")
        x.hit("NET-10" if name in ("curl", "wget", "mount", "mysql", "mysqldump", "sshpass", "psql", "mount.cifs", "smbclient") else "SEC-02", c, f"{what} of {name}")
    if name == "sshpass" and (w := c.value("-p")) is not None:
        said(w, "-p")
    if name in ("mysql", "mysqldump", "mysqladmin", "mariadb"):
        w = next((a for a in c.args if re.match(r"-p.|--password=.", a.pat())), None)
        if w is not None and not w.pat().startswith("-port"):
            said(w, "password")
    if name in ("curl", "wget"):
        w = c.value("-u", "--user", "--password", "--http-password")
        if w is not None and ":" in w.pat() and not re.search(r":\s*$", w.pat()) or w is not None and c.value("--password", "--http-password") is w:
            said(w, "login")
        for a in c.args:
            if re.search(r"://[^/\s:@]+:[^/\s@]+@", a.pat()):
                m = re.search(r"://[^/\s:@]+:([^/\s@]+)@", a.pat())
                if "\0" in m[1] or looks_secret(m[1]):
                    x.hit("NET-10", c, "login in the address")
                    if "\0" not in m[1]:
                        x.hit("SEC-01", c, "login in the address")
    if name in ("mount", "mount.cifs", "smbclient") and re.search(r"pass(word)?=", t):
        m = re.search(r"pass(?:word)?=([^,\s\"']+)", t)
        x.hit("NET-10", c, f"password of {name}")
        if m and "$" not in m[1] and looks_secret(m[1]):
            x.hit("SEC-01", c, f"password of {name}")
    if name in ("openssl",) and re.search(r"-(pass|passin|passout|k)\s+(\"?pass:)?", t):
        w = c.value("-pass", "-passin", "-passout", "-k")
        if w is not None and (w.pat().startswith("pass:") or c.value("-k") is w):
            x.hit("SEC-02", c, "password of openssl")
            if w.value is not None and looks_secret(w.value.replace("pass:", "")):
                x.hit("SEC-01", c, "password of openssl")
    if name in ("mosquitto_pub", "mosquitto_sub", "ldapsearch", "redis-cli", "sqlcmd", "influx", "ipmitool", "gpg", "htpasswd", "zip", "7z", "docker", "vncserver", "useradd", "snmpset", "snmpget", "opcua-client"):
        w = {"mosquitto_pub": ("-P",), "mosquitto_sub": ("-P",), "ldapsearch": ("-w",), "redis-cli": ("-a",), "sqlcmd": ("-P",), "influx": ("-password", "--password"), "ipmitool": ("-P",), "gpg": ("--passphrase",), "zip": ("-P",), "7z": (), "docker": ("-p", "--password"), "snmpset": ("-A", "-X"), "snmpget": ("-A", "-X"), "opcua-client": ("--password",)}.get(name, ())
        w = c.value(*w) if w and not (name == "docker" and "login" not in t.split()[:1]) else None
        if w is not None:
            said(w, "password")
    if name == "7z":
        w = next((a for a in c.args if re.match(r"-p.", a.pat())), None)
        if w is not None:
            said(w, "password")


# --- secrets
KEYLIKE = re.compile(r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9a-zA-Z]{24}|glpat-[A-Za-z0-9_-]{20}")


def secrets(x):
    v = x.v
    for n in x.kind("Assign"):
        w = n.value
        if w is None or w.value is None or not secret_name(n.name):
            continue
        if looks_secret(w.value) and not re.search(r"^\d{1,3}$", w.value):
            x.hit("SEC-01", n, f"{n.name}", [n.name])
    for q in x.kind("var"):
        if q.op in (":-", "-", ":=", "=") and q.arg is not None and q.arg.value and secret_name(q.name) and looks_secret(q.arg.value):
            x.hit("SEC-01", q, f"default of {q.name}", [q.name])
    names = {k for k in v.sets if secret_name(k)}
    for c in x.calls:
        t = " ".join(a.text for a in c.args)
        if c.name in ("echo", "printf", "logger", "log", "print", "tee"):
            q = next((p for w in c.args for p in w.parts if p.k == "var" and secret_name(p.name) and p.op not in ("length", ":+", "+") and not (re.fullmatch(r"\w+", p.name) and v.numeric(p.name))), None)
            if q is not None and inside(c.node, "cmd", "proc") is None and not (c.node.up is not None and c.node.up.k == "Pipe" and c.node.up.cmds[-1] is not c.node):
                outs = [r for r in c.redirs if r.op in (">", ">>") and r.to is not None]
                if not outs or re.search(r"(?i)log|/tmp", outs[0].to.text):
                    if not any(getattr(m, "redirs", None) and any(r.op in (">", ">>") and not re.search(r"(?i)log", r.to.text) for r in m.redirs if r.to is not None) for m in ups(c.node)):
                        x.hit("SEC-03", c, f"{q.name} is written out", [q.name], once="SEC-03" + q.name)
        if c.name in ("md5sum", "sha1sum", "md5") :
            what = show(outer(c.node), 300)
            if re.search(r"(?i)pass|secret|token", what) or (c.flag("c", "--check") and re.search(r"(?i)\.(sh|bin|tar|gz|deb|rpm|img|fw|zip)", x.src)):
                x.hit("SEC-06", c, show(c.node, 80), once="SEC-06")
        if c.name == "openssl" and c.args and c.args[0].value in ("enc", "aes-256-cbc", "aes-128-cbc", "des3", "des", "rc4", "bf", "aes-256-ecb"):
            if re.search(r"\b(des3?|rc4|rc2|bf)\b|-ecb", t) or not re.search(r"-pbkdf2|-K\b|-iter|(^|\s)-d(\s|$)", t):
                x.hit("SEC-08", c, show(c.node, 60).split("-k ")[0].split("-pass")[0])
        if c.name == "zip" and c.flag("P", "--password") and c.value("-P", "--password") is not None:
            x.hit("SEC-08", c, "the protection of zip is weak")
        if c.name == "ssh-keygen" and re.search(r"-N\s*(\"\"|'')", t) and "-A" not in t and x.origin not in ("github", "gitlab", "travis"):
            x.hit("SEC-09", c, show(c.node, 80))
        if c.name == "set" and re.search(r"(^|\s)-\w*x|xtrace", t) and x.whole:
            later_ = next((d for d in x.calls if d.line > c.line and any(p.k == "var" and secret_name(p.name) for w in d.args for p in w.parts)), None)
            off = [d.line for d in x.of("set") if re.search(r"(^|\s)\+\w*x", " ".join(a.text for a in d.args))]
            if later_ is not None and not any(c.line < o < later_.line for o in off):
                x.hit("SEC-03", c, f"line {later_.line} is shown with its secret")
    if x.whole and re.match(r"#!.*-\w*x", x.src) and names:
        x.hit("SEC-03", 1, "every line is shown with its values")
    for n in x.kind("Assign"):
        if secret_name(n.name) and n.value is not None:
            t = n.value.text
            if re.search(r"\$\{?RANDOM|date \+%s|date \+%N|\$\$", t) and not re.search(r"urandom|openssl rand|uuidgen", t):
                x.hit("SEC-05", n, f"{n.name}={t[:60]}" if False else n.name, [n.name])
        if secret_name(n.name) and getattr(n, "declared", None) == "export" and re.search(r"(^|/)(\.bashrc|\.profile|\.bash_profile|\.zshrc|profile|environment)$|profile\.d/", x.u.path):
            x.hit("SEC-07", n, n.name, [n.name])
    for c in x.of("echo", "tee", "printf", "cat"):
        if any(r.op in (">>", ">") and r.to is not None and re.search(r"/etc/(environment|profile)|\.bashrc|\.profile|\.bash_profile", r.to.text) for r in c.redirs) and any(secret_name(m) for a in c.args for m in re.findall(r"(\w+)=", a.text)):
            x.hit("SEC-07", c, "for every program and user")
    if x.whole or x.origin in ("docker", "make", "cron", "github", "gitlab"):
        for n in range(x.u.body.line, max(x.u.body.end, len(x.src.split("\n")) if x.whole else 0) + 1):
            row = x.u.lines[n - 1] if 0 < n <= len(x.u.lines) else ""
            m = KEYLIKE.search(row)
            if m and not re.search(r"(?i)example|some[-_]|your|token[-_]?value|placeholder|x{6}|1234567", row):
                x.hit("SEC-01", n, "form of a real key")


# --- shells and systems that differ
BASHISMS = (("[[ ]]", "Test"), ("(( ))", "Arith"), ("for ((", "CFor"))
NEWER = (("declare -A", 4.0, r"\b(?:declare|local|typeset)\s+-\w*A"), ("${x,,} or ${x^^}", 4.0, None), ("mapfile or readarray", 4.0, None), ("local -n", 4.3, r"\b(?:declare|local|typeset)\s+-\w*n\w*\s"), ("${x@Q}", 4.4, None), ("EPOCHSECONDS", 5.0, r"\$\{?EPOCH(?:SECONDS|REALTIME)"), ("wait -n", 4.3, r"\bwait\s+-n"), ("&>>", 4.0, r"&>>"), ("coproc", 4.0, r"(?m)^\s*coproc\s"))
GNU = [("sed -i without a suffix", lambda c, t: c.name == "sed" and re.search(r"(^|\s)-\w*i(\s|$)", t)), ("date -d", lambda c, t: c.name == "date" and re.search(r"(^|\s)(-d|--date)", t)), ("readlink -f", lambda c, t: c.name == "readlink" and c.flag("f")), ("grep -P", lambda c, t: c.name == "grep" and c.flag("P", "--perl-regexp")),
       ("stat -c", lambda c, t: c.name == "stat" and c.flag("c", "--format")), ("find -printf", lambda c, t: c.name == "find" and "-printf" in t), ("sort -V", lambda c, t: c.name == "sort" and c.flag("V")), ("cp --parents", lambda c, t: c.name == "cp" and "--parents" in t)]


def portable(x):
    u, v = x.u, x.v
    sh = u.dialect == "sh" and (x.whole and re.match(r"#!", x.src) or x.origin in ("docker", "cron", "make", "unit")) and x.origin != "uboot"
    if sh and x.origin == "docker" and re.search(r"(?m)^\s*SHELL\s.*bash", "\n".join(u.lines)):
        sh = False
    if sh and not re.search(r"BASH_VERSION|exec bash|exec /bin/bash", x.src):
        for what, k in BASHISMS:
            for n in x.kind(k)[:1] if isinstance(x.kind(k), list) else []:
                x.hit("POR-01", n, what, once="POR-01" + what)
        for n in x.kind("Assign"):
            if n.items is not None:
                x.hit("POR-01", n, "a list ( )", once="POR-01list")
            elif n.op == "+=":
                x.hit("POR-01", n, "+=", once="POR-01plus")
        for n in x.kind("Func"):
            if re.match(r"\s*function\s", x.src.split("\n")[n.line - (1 if x.whole else u.body.line)] if x.whole and n.line <= len(x.src.split("\n")) else ""):
                x.hit("POR-01", n, "the word function", once="POR-01f")
        for n in x.kind("Redir"):
            if n.op in ("<<<", "&>", "&>>") and not (n.op != "<<<" and x.origin == "make" and False):
                x.hit("POR-01", n, n.op, once="POR-01" + n.op)
        for n in x.kind("proc"):
            x.hit("POR-01", n, "<( )", once="POR-01proc")
        for n in x.kind("lit"):
            if getattr(n, "ansi", False):
                x.hit("POR-01", n, "$'...'", once="POR-01ansi")
        for q in x.kind("var"):
            if q.op in ("/", "//", ":", "^", "^^", ",", ",,", "@") and not getattr(q, "odd", False) or q.op == "!" and q.name not in ("#",) or q.name in ("RANDOM", "BASH_SOURCE", "FUNCNAME", "PIPESTATUS", "EUID", "UID") and False:
                if q.op == ":" and u.dialect == "sh" and "busybox" in x.src.split("\n")[0]:
                    continue
                x.hit("POR-01", q, q.text[:40], once="POR-01" + q.op)
        for c in x.calls:
            if c.name in ("source", "pushd", "popd", "shopt", "declare", "typeset", "mapfile", "readarray", "disown", "let") and c.name not in v.funcs:
                x.hit("POR-01", c, c.name, once="POR-01" + c.name)
            elif c.name in ("[", "test") and "==" in words(c.args):
                x.hit("POR-01", c, "== in [ ]", once="POR-01==")
            elif c.name == "read" and c.flag("panNdtuesi") and re.search(r"(^|\s)-\w*[panNdtusi]", " ".join(words(c.args))):
                x.hit("POR-01", c, "options of read", once="POR-01read")
            elif c.name == "echo" and c.args and (re.fullmatch(r"-[neE]+", c.args[0].pat()) or False) and x.origin != "docker":
                x.hit("POR-02", c, show(c.node, 60), once="POR-02")
            elif c.name == "set" and re.search(r"pipefail", " ".join(words(c.args))) and not re.search(r"\|\||2>\s*/dev/null", show(outer(c.node), 200)):
                x.hit("POR-01", c, "pipefail; dash knows it only from version 0.5.13", once="POR-01pf") if False else None
    if x.whole and re.match(r"#!", x.src):
        many = re.search(r"(?i)freebsd|openbsd|darwin|macos|os x\b|solaris|\baix\b|\bqnx\b", x.src)
        if many and not re.search(r"\bgsed\b|\bgdate\b|\bggrep\b|gnubin|coreutils", x.src):
            for c in x.calls:
                t = " ".join(words(c.args))
                for what, test in GNU:
                    if test(c, t):
                        # a branch for the system itself is what is wanted
                        if any(q.k in ("If", "Case", "AndOr") and re.search(r"(?i)uname|ostype|linux|darwin|bsd|\bos\b|platform", show_head(q)) for q in ups(c.node)):
                            continue
                        x.hit("POR-03", c, what, once="POR-03" + what)
        first = x.src.split("\n")[0]
        if re.match(r"#!\s*/usr/local/bin/(bash|zsh|ksh)", first) or re.match(r"#!\s*/bin/bash", first) and re.search(r"(?i)freebsd|openbsd|\bpkg install", x.src) and not re.search(r"(?i)linux|apt|debian|ubuntu", x.src) or re.match(r"#!\s*(bash|sh|ksh)\b", first) or re.match(r"#!\s*/(usr/)?s?bin/\w+sh\s+\S+\s+\S", first) and "env" not in first and not re.match(r"#!\s*\S+\s+-\w+\s*$", first):
            x.hit("POR-04", 1, first[:60])
    elif x.whole and not re.search(r"(^|/)(\.|profile|bashrc|completions?|lib|functions?|include|inc)|\.(inc|subr|bats)$|rc$|_functions|-lib|_lib|common|utils|config|env", x.u.path) and x.src.strip() and (x.u.facts.get("mode", 0) & 0o111) and x.u.path.endswith(".sh") and os.path.basename(x.u.path).lower() not in x.p.started and sum(s.k in ("Simple", "Pipe", "AndOr") and not (s.k == "Simple" and not s.words) for s in x.u.body.stmts) >= 3:
        x.hit("POR-04", 1, "the file can be started and has no first line")
    f = u.facts
    if x.whole and (f.get("crlf") and f.get("raw", b"").count(b"\r\n") > 1 or f.get("mark") and re.match(r"#!", x.src.lstrip("\ufeff"))):
        x.hit("POR-05", 1, "line ends of Windows" if f.get("crlf") else "a mark in front of #!")
    # versions of Bash
    old = re.search(r"(?i)bash\s*(?:version\s*)?(?:>=\s*)?([234])\.(\d)|macos|darwin|BASH_VERSINFO", x.src)
    if x.whole and u.dialect == "bash" and old and not re.search(r"BASH_VERSINFO|BASH_VERSION\b", x.src):
        need = float(f"{old[1]}.{old[2]}") if old[1] else 3.2
        for what, ver, look_ in NEWER:
            if ver <= need:
                continue
            m = re.search(look_, x.src) if look_ else None
            line = x.src.count("\n", 0, m.start()) + 1 if m else None
            if what.startswith("${x,,}"):
                q = next((q for q in x.kind("var") if q.op in (",,", "^^", ",", "^")), None)
                line = q.line if q is not None else None
            elif what.startswith("mapfile"):
                q = next(iter(x.of("mapfile", "readarray")), None)
                line = q.line if q is not None else None
            elif what.startswith("${x@Q}"):
                q = next((q for q in x.kind("var") if q.op == "@" and q.arg is not None and q.arg.text in ("Q", "E", "P", "A", "a")), None)
                line = q.line if q is not None else None
            if line and not re.match(r"\s*#", x.u.lines[line - 1]):
                x.hit("POR-06", line, f"{what} needs Bash {ver}; the file names {need}", once="POR-06" + what)
    if u.dialect == "zsh":
        for q in x.kind("var"):
            if q.index == "0" and "KSH_ARRAYS" not in x.src and "ksh_arrays" not in x.src:
                x.hit("POR-07", q, f"{q.text}: lists begin at 1 in Zsh", once="POR-07")
        for c in x.calls:
            for w in c.args:
                for q in splits(w):
                    if q.k == "var" and re.search(r"(?i)(opts|options|args|flags)$", q.name) and q.index is None and not any(r[2] == "list" for r in v.sets.get(q.name, ())) and v.sets.get(q.name) and any(r[1] is not None and " " in r[1].pat() for r in v.sets[q.name]) and "shwordsplit" not in x.src.lower().replace("_", ""):
                        x.hit("POR-07", q, f"{q.text} is one word in Zsh", once="POR-07" + q.name)
    for c in x.calls:
        if c.name in ("ifconfig", "netstat", "route", "which", "egrep", "fgrep", "arp", "iwconfig", "service") and c.name not in v.funcs and x.origin not in ("docker", "github") and u.dialect != "zsh":
            if c.name == "service" and not re.search(r"systemctl|systemd", x.src):
                continue
            x.hit("POR-08", c, c.name, once="POR-08" + c.name)
        if c.name in ("tr",) and re.search(r"\[?[a-z]-[z]\]?|\[?A-Z\]?", " ".join(words(c.args))) and re.search(r"(^|\s)'?\[?(a-z|A-Z)\]?'?\s+'?\[?(a-z|A-Z)", " ".join(words(c.args))) and not re.search(r"(?m)LC_ALL|LANG=", x.src):
            x.hit("POR-09", c, show(c.node, 60), once="POR-09")
        if c.name in ("comm", "join") and not re.search(r"LC_ALL", x.src):
            x.hit("POR-09", c, f"{c.name} needs the same order as sort", once="POR-09c")
        for w in c.args + [r.to for r in c.redirs if r.to is not None]:
            m = re.search(r"/dev/(tty(USB|ACM)\d+|sd[a-z]\d+)|(^|\s)(eth\d|wlan\d)($|[\s:.])", w.pat())
            if m and x.whole and c.name not in ("echo", "printf", "dd", "mkfs", "fdisk", "parted") and x.origin != "docker" and not c.name.startswith("mkfs"):
                x.hit("POR-10", c, m[0].strip(), once="POR-10" + m[0].strip())
    for n in x.kind("Assign"):
        if n.value is not None and n.value.value and re.fullmatch(r"/dev/tty(USB|ACM)\d+", n.value.value) and x.whole:
            x.hit("POR-10", n, n.value.value, [n.name], once="POR-10" + n.value.value)


def show_head(n):
    if n.k == "If":
        return " ".join(block_text(c) for c, _ in n.arms)
    if n.k == "Case":
        return n.word.text
    return show(n.l, 200)


# --- legacy
DEAD = re.compile(r"(?i)\b(?:FROM\s+|image:\s*)?(debian:(?:7|8|9|10|buster|stretch|jessie|wheezy)|ubuntu:(?:1[0-8]\.\d\d|20\.04|bionic|focal|xenial|trusty)|centos:?[5-8]\b|alpine:3\.(?:\d|1\d)(?!\d)|raspbian:?(?:jessie|stretch|buster))")


def old(x):
    v = x.v
    for c in x.calls:
        t = " ".join(words(c.args))
        if c.name in ("telnet", "rsh", "rlogin", "rexec", "rcp", "tftp", "atftp") and c.name not in v.funcs:
            x.hit("OLD-03", c, show(c.node, 70), once="OLD-03" + c.name)
        if c.name in ("python2", "python2.7", "python2.6", "perl4", "pip2"):
            x.hit("OLD-07", c, c.name, once="OLD-07")
        if c.name in ("apt-get", "apt", "yum", "dnf", "apk") and re.search(r"\bpython(2|2\.7|-pip|-dev)?\b(?![-3])", t) and "install" in t and re.search(r"\s(python2(\.7)?|python-pip|python-dev|python-setuptools)(\s|$)", " " + t):
            x.hit("OLD-07", c, show(c.node, 80), once="OLD-07")
        if c.name in ("update-rc.d", "chkconfig") or c.name == "cp" and re.search(r"/etc/(init\.d|rc\.local|inittab)", t):
            x.hit("OLD-06", c, show(c.node, 70), once="OLD-06")
        if c.name == "expr" and x.whole and re.search(r"\s[-+*/%\\]+\s", " " + " ".join(a.text for a in c.args) + " "):
            x.hit("OLD-02", c, "expr for a calculation", once="OLD-02e")
        if c.name == "bash" and False:
            pass
    for n in x.kind("arith"):
        if getattr(n, "old", False):
            x.hit("OLD-02", n, "$[ ]", once="OLD-02b")
    m = re.search(r"(?i)\bbash[-_ ]?(?:version\s*)?(?:v)?([1-3]\.\d+(?:\.\d+)?|4\.[0-2](?:\.\d+)?|4\.3(?:\.(?:[01]?\d|2[0-6]))?)(?!\d|\.\d)(?:\.tar|\.deb|\.rpm|-\d|\s|$)", re.sub(r"(?m)^\s*#.*$", "", x.src))
    if m and x.whole and re.search(r"(?i)\b(install|wget|curl|tar|dpkg|rpm|make|version=|configure)\b", x.src):
        line = re.sub(r"(?m)^\s*#.*$", "", x.src).count("\n", 0, m.start()) + 1
        x.hit("OLD-01", line, m[0].strip())


# --- quality
def quality(x):
    u, v = x.u, x.v
    if not x.whole:
        return
    lines = x.src.split("\n")
    for name, f in list(v.funcs.items()):
        ways = 1 + sum(1 for n in f.walk() if n.k in ("If", "While", "For", "CFor", "Case", "AndOr")) + sum(len(n.arms) - 1 for n in f.walk() if n.k in ("If", "Case"))
        if ways > 40:
            x.hit("QLT-01", f, f"{ways} ways through {name}")
        if f.end - f.line > 200:
            x.hit("QLT-02", f, f"{f.end - f.line + 1} lines in {name}")
        body = f.body.body if f.body.k == "Group" else f.body
        for c in x.calls:
            if c.name == name and c.home is f and not c.prefix and c.node.words and c.node.words[0].value == name:
                if c.node.up is body and len(getattr(body, "stmts", ())) and all(s.line >= c.line or s.k in ("Simple",) and not any(q.words and q.words[0].value in ("return", "exit") for q in s.walk() if q.k == "Simple") for s in body.stmts):
                    x.hit("QLT-10", c, f"{name} calls itself")
        if name in ("cd", "ls", "rm", "test", "echo", "kill", "read", "date", "find", "mount", "sudo", "systemctl", "grep", "cp", "mv", "exit") and not re.search(r"\b(command|builtin)\s+" + name, x.src):
            inner = next((c for c in x.calls if c.name == name and c.home is f), None)
            if inner is not None:
                x.hit("QLT-10", inner, f"the function has the name of the command {name}")
    if not v.funcs and len([1 for s in lines if s.strip() and not s.lstrip().startswith("#")]) > 600:
        x.hit("QLT-02", 1, f"{len(lines)} lines without a function")
    called = {c.name for c in x.calls} | {w.value for c in x.calls for w in c.args if w.value}
    text = "\n".join(re.sub(r"#.*", "", s) for s in lines)
    if re.match(r"#!", x.src) and not re.search(r"^\s*\"?\$\{?[\w@*]+[}\"]*\s*(?:\"?\$@|$)|^\s*\"?\$[@*1]", text, re.M) and not re.search(r"declare -[fF]|type -t|compgen|(?:^|\n)\s*(?:source|\.)\s", text) and not re.search(r"(^|/)(lib|functions|include|common)", u.path) and not x.p.by_name():
        for name, f in v.funcs.items():
            if name not in called and len(re.findall(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", text)) < 2 and not re.search(r"^(start|stop|status|restart|reload|usage|main|help|depend|setup|teardown|test_|_)", name):
                if name not in x.p.words(u):
                    x.hit("QLT-03", f, f"nobody calls {name}", once="QLT-03")
        used = {q.name for q in x.kind("var")} | {m for n in list(x.kind("Arith")) + list(x.kind("arith")) + list(x.kind("CFor")) for m in re.findall(r"[A-Za-z_]\w*", n.text)}
        for name, rows in v.sets.items():
            if name not in used and name not in ("_", "IFS", "PATH", "PS1", "PS4", "LANG", "LC_ALL", "TZ", "HOME", "DEBIAN_FRONTEND", "REPLY", "junk", "dummy", "ignore") and rows[0][2] == "set" and rows[0][0].k == "Assign" and getattr(rows[0][0], "declared", None) not in ("export",) and not rows[0][0].up.words and not re.search(r"\bexport\b[^\n]*\b" + name + r"\b|\ballexport\b|set -\w*a|\$\{!|\b(?:eval|envsubst)\b", text) and len(re.findall(r"\b" + re.escape(name) + r"\b", text)) == len(rows):
                if name not in x.p.words(u):
                    x.hit("QLT-04", rows[0][0], name, [name], once="QLT-04")
    for n in x.kind("If"):
        seen = {}
        for cond, b in n.arms:
            t = block_text(cond)
            if t in seen:
                x.hit("QLT-09", cond, f"the same condition as in line {seen[t]}")
            seen[t] = cond.line
        if n.other is not None and len(n.arms) == 1 and n.other.stmts and n.arms[0][1].stmts:
            a, b = block_text(n.arms[0][1]), block_text(n.other)
            if a == b and "..." not in a and not any(s.k not in ("Simple", "Pipe", "AndOr") for s in n.other.stmts):
                x.hit("QLT-09", n, "both branches do the same")
    for n in x.kind("Case"):
        seen = {}
        for a in n.arms:
            for p in a.pats:
                if p.text in seen and seen[p.text] != a.line:
                    x.hit("QLT-09", a, f"{p.text} stands in line {seen[p.text]}, too")
                seen.setdefault(p.text, a.line)
    for a, b in zip([s for blk in x.kind("Block") for s in blk.stmts], [None]):
        pass
    for blk in x.kind("Block"):
        for i, s in enumerate(blk.stmts[:-1]):
            if s.k == "Simple" and s.words and s.words[0].value in ("exit", "exec") and s.up is blk and len(s.words) < 3 and s.words[0].value == "exit" and blk.stmts[i + 1].k != "Func":
                x.hit("QLT-03", blk.stmts[i + 1], f"stands behind exit in line {s.line}", once="QLT-03x")
