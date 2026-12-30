"""Checks of the files that start scripts or carry them: cron, systemd, Dockerfile, Makefile, pipelines, udev, sudoers, SSH settings, scheduled tasks. And of the quality of all scripts."""
import hashlib

import re


from checks_sh import DEAD, KEYLIKE
from look import looks_secret, secret_name

USER_PLACE = re.compile(r"(?<![\w.])(/home/[^/\s]+/|/tmp/|/var/tmp/|/dev/shm/|/media/|/mnt/usb)\S*")


class Ctx:
    def __init__(self, r, u, p):
        self.r, self.u, self.p, self.src = r, u, p, u.source

    def hit(self, rule, line, note="", names=(), once=None):
        self.r.hit("SH-" + rule, line, None, note, names, once=once)


def run(r, u, p):
    x = Ctx(r, u, p)
    kind = u.dialect if u.lang == "text" else None
    if kind == "cron":
        cron(x)
    elif kind == "unit":
        unit(x)
    elif kind == "docker":
        docker(x)
    elif kind == "make":
        make(x)
    elif kind == "yaml":
        pipeline(x)
    elif kind == "udev":
        udev(x)
    elif kind == "sudoers":
        sudoers(x)
    elif kind == "sshconf":
        sshconf(x)
    elif kind == "inittab":
        inittab(x)
    elif kind == "task":
        task(x)
    elif kind == "csh":
        csh(x)
    if u.facts.get("origin") in (None, "file", "uboot") and u.lang != "text":
        general(x)


# --- cron
FULL = {"[", "test", "echo", "cd", "if", "true", "false", "export", ":", "printf", "exit", "sleep", "umask", "set", "command", "find", "rm", "cp", "mv", "cat", "grep", "date", "sh", "bash", "logger", "nice", "ionice", "tar", "gzip", "ls", "touch", "chmod", "chown", "sed", "awk", "sync", "mkdir", "timeout", "flock", "env", "kill", "ps", "test", "curl", "wget", "python", "python3", "perl", "run-parts", "ssh", "scp", "rsync", "mysqldump", "php", "node", "docker", "systemctl", "service", "find", "head", "tail", "sort", "mail", "certbot", "apt-get", "/usr/bin/env"}


def cron(x):
    path = x.u.env.get("PATH")
    for n, when, user, cmd in x.u.jobs:
        f = when.split()
        if re.search(r"(?<!\\)%", cmd):
            x.hit("SVC-07", n, cmd[:80])
        if re.search(r">\s*/dev/null\s+2>&1|&>\s*/dev/null|>\s*/dev/null\s*2>\s*/dev/null", cmd):
            x.hit("SVC-09", n, cmd[-60:])
        m = USER_PLACE.search(cmd)
        if m and (user == "root" or user is None and not re.search(r"crontabs/(?!root)", x.u.path)):
            if m[1].startswith("/home/") or not re.search(r"(?:>|rm\s|find\s+)\s*" + re.escape(m[0]), cmd):
                word = re.match(r"\s*(?:\S*/)?(?:sh|bash|python3?|perl|nice|flock\s+\S+\s+\S+|\.|source)?\s*" + re.escape(m[0]), cmd) or m[1].startswith("/home/") and re.search(re.escape(m[0]) + r"(?:\s|$)", cmd) and re.search(r"\.(sh|py|pl)\b|/bin/", m[0])
                if word and (user == "root" or m[1] in ("/tmp/", "/var/tmp/", "/dev/shm/")):
                    x.hit("SVC-06", n, m[0])
        first = re.match(r"\s*(?:[A-Z_]+=\S+\s+)*([^\s;|&]+)", cmd)
        if first and not path and not first[1].startswith(("/", "@", "$", "(", "~", "[", "test")) and first[1] not in FULL:
            x.hit("SVC-08", n, f"{first[1]} without its path")
        elif first and first[1] in ("sh", "bash", "python", "python3", "perl", "node", "php") and re.match(r"\s*\S+\s+(?!-|/|~|\$)[\w./]+\.\w+", cmd):
            x.hit("SVC-08", n, cmd[:60])
        if len(f) == 5:
            if re.fullmatch(r"[12]", f[1]) or re.fullmatch(r"[12](,\d+)*", f[1]) or f[1] == "3" and f[0] == "0" and False:
                if f[1].split(",")[0] in ("1", "2") and "CRON_TZ" not in x.u.env and x.u.env.get("TZ", "") not in ("UTC", "Etc/UTC") and f[2] == "*" or f[1] in ("1", "2") and re.fullmatch(r"0|7|sun|SUN", f[4]):
                    x.hit("SVC-10", n, when)
            if f[2] != "*" and f[4] != "*" and not f[2].startswith("*/"):
                x.hit("SVC-12", n, when)


# --- systemd
def unit(x):
    keys = x.u.keys
    get = lambda name, sec=None: [(v, n) for s, k, v, n in keys if k == name and (sec is None or s == sec)]
    service = [n for s, k, v, n in keys if s == "Service"]
    if not service or x.u.path.endswith(".conf"):
        execs(x, keys)
        return
    line = next((i for i, row in enumerate(x.u.lines, 1) if row.strip() == "[Service]"), 1)
    start = get("ExecStart")
    first = start[0] if start else ("", line)
    oneshot = any(v == "oneshot" for v, _ in get("Type"))
    if start and not get("User") and not get("DynamicUser") and "%i" not in x.u.path and not re.search(r"user/", x.u.path):
        x.hit("SVC-01", first[1], first[0][:80])
    if start and not any(get(k) for k in ("NoNewPrivileges", "ProtectSystem", "PrivateTmp", "ProtectHome", "CapabilityBoundingSet", "SystemCallFilter", "RestrictAddressFamilies")):
        x.hit("SVC-02", line, "none of them is set")
    restart = get("Restart")
    if start and not oneshot and not restart and get("WantedBy", "Install") and not any(v in ("forking",) for v, _ in get("Type")) or start and not oneshot and not restart and any(v == "forking" for v, _ in get("Type")) and get("WantedBy", "Install"):
        x.hit("SVC-03", line, "no Restart=; it stays down after a crash")
    elif restart and restart[0][0] == "always" and not get("RestartSec") and not get("StartLimitIntervalSec") and not get("StartLimitInterval") and not get("StartLimitBurst"):
        x.hit("SVC-03", restart[0][1], "Restart=always without RestartSec=")
    elif any(v == "0" for v, _ in get("StartLimitIntervalSec") + get("StartLimitInterval")) and not get("RestartSec"):
        x.hit("SVC-03", (get("StartLimitIntervalSec") + get("StartLimitInterval"))[0][1], "without a limit and without a pause")
    after = " ".join(v for k in ("After", "Wants", "Requires", "BindsTo", "RequiresMountsFor") for v, _ in get(k))
    text = " ".join(v for v, _ in start) + " " + x.u.path + " " + " ".join(v for v, _ in get("Description"))
    if start:
        if re.search(r"(?i)\b(mqtt|mosquitto_(pub|sub)|curl|wget|ssh|autossh|tunnel|modbus|opc|ntp|http|client|agent|bridge|publisher|gateway|vpn)\b", text) and not re.search(r"network", after):
            x.hit("SVC-04", first[1], "needs the network")
        elif re.search(r"(?<!\w)/(mnt|media)/", text) and not re.search(r"\.mount|/mnt|/media|remote-fs|local-fs", after):
            x.hit("SVC-04", first[1], "needs a mount")
        elif re.search(r"(?i)\b(postgres|mysql|influx|mariadb|redis)\w*\b", " ".join(v for v, _ in get("Environment")) + " ".join(v for v, _ in get("Description"))) and not re.search(r"(?i)postgres|mysql|influx|mariadb|redis|docker", after):
            x.hit("SVC-04", first[1], "needs a database")
    execs(x, keys)


def execs(x, keys):
    for s, k, v, n in keys:
        if s == "Service" and k.startswith("Exec"):
            shell = re.search(r"\bsh\s+-\w*c\b|bash\s+-\w*c", v)
            if not shell and re.search(r"\s(\|\|?|>>?|&&|2>&1|;)\s|\s(>|2>)\S|(?<![\w\\])\*\.\w+|`|\$\(", v) and not re.search(r"\s;\s", v):
                x.hit("SVC-05", n, v[:80])
            m = USER_PLACE.search(v)
            if m and not re.search(r"(?m)^\s*User\s*=\s*(?!root)", x.src):
                x.hit("SVC-06", n, m[0])
        if k in ("Environment", "PassEnvironment"):
            for m in re.finditer(r"([A-Za-z_]\w*)=([^\s\"']+)", v):
                if secret_name(m[1]) and looks_secret(m[2]):
                    x.hit("SEC-01", n, m[1], [m[1]])
        if s == "Timer" and k == "OnCalendar" and re.search(r"(?<!\d)0?[12]:\d\d", v) and not re.search(r"UTC", v):
            x.hit("SVC-10", n, v)
        if re.search(r"(?i)/etc/init\.d/|/etc/rc\.d/", v) and k.startswith("Exec"):
            x.hit("OLD-06", n, v[:80])
        if s == "Service" and k == "ExecStart" and re.search(r"agetty.*--autologin|agetty.*-a\s+root", v):
            x.hit("SVC-16", n, v[:80])


# --- Docker
def docker(x):
    steps = x.u.steps
    froms = [(n, t) for n, w, t, _ in steps if w == "FROM"]
    names = set()
    args = {}
    for n, w, t, _ in steps:
        if w == "ARG" and "=" in t:
            k, _, v = t.partition("=")
            args[k.strip()] = v.strip()
    for n, t in froms:
        m = re.match(r"(?:--platform=\S+\s+)?(\S+)(?:\s+[Aa][Ss]\s+(\S+))?", t)
        if not m:
            continue
        img = re.sub(r"\$\{?(\w+)(?::-([^}]*))?\}?", lambda k: args.get(k[1], k[2] or "$" + k[1]), m[1])
        if m[2]:
            names.add(m[2].lower())
        if img.lower() in names or img == "scratch" or "$" in img:
            continue
        if "@sha256:" not in img and (":" not in img.rsplit("/", 1)[-1] or img.endswith(":latest")):
            x.hit("BLD-01", n, img)
        d = DEAD.search("FROM " + img)
        if d:
            x.hit("OLD-05", n, d[1])
        m2 = re.search(r"(?i)powershell:(?:lts-)?(6\.\d|7\.[0-5])\b|\bpython:2\b|\bnode:(?:[0-9]|1[0-9])\b(?!\d)", img)
        if m2:
            x.hit("PSO-05" if "powershell" in m2[0].lower() else "OLD-07", n, m2[0])
    last = [i for i, s in enumerate(steps) if s[1] == "FROM"]
    end = steps[last[-1]:] if last else steps
    windows = bool(re.search(r"(?i)windows|nanoserver|servercore", " ".join(t for _, t in froms)))
    user = [(n, t) for n, w, t, _ in end if w == "USER"]
    if end and not windows and any(w in ("CMD", "ENTRYPOINT") for _, w, _, _ in end) and (not user or re.match(r"(root|0)\b", user[-1][1])) and not re.search(r"(?i)distroless.*nonroot|gosu|su-exec|setpriv", x.src):
        n = user[-1][0] if user else next(n for n, w, _, _ in end if w in ("CMD", "ENTRYPOINT"))
        x.hit("BLD-02", n, "USER " + user[-1][1] if user else "no USER in the last part")
    for n, w, t, whole in steps:
        if w in ("ENV", "ARG", "LABEL"):
            for m in re.finditer(r"([A-Za-z_]\w*)(?:=|\s+)(\"[^\"]*\"|'[^']*'|[^\s]+)", t):
                if secret_name(m[1]) and looks_secret(m[2].strip("\"'")):
                    x.hit("BLD-04", n, m[1], [m[1]])
            if w == "ARG" and secret_name(t.split("=")[0].strip()) and "=" not in t:
                x.hit("BLD-04", n, f"ARG {t} is kept in the history of the image", [t.strip()])
        if w == "COPY" and re.search(r"(?i)(^|\s|/)(id_rsa|id_ed25519|\S+\.pem|\S+\.key|\.env|\.npmrc|\.netrc|\.aws/\S*|\S*credentials\S*|\.git)(\s|$)", re.sub(r"--\w+=\S+", "", t)) and not re.search(r"(?i)\.pub\b|public|ca\.pem|ca-cert", t):
            x.hit("BLD-04", n, "COPY " + t[:60])
        if w == "ADD" and re.search(r"https?://", t) and "--checksum" not in t:
            x.hit("BLD-06", n, t[:80])
        if w in ("CMD", "ENTRYPOINT") and not t.startswith("[") and not re.match(r"exec\s", t) and not windows and t:
            x.hit("BLD-07", n, f"{w} {t[:60]}")
        if w == "RUN" and re.search(r"(?<!\|)\|(?!\|)", re.sub(r"\"[^\"]*\"|'[^']*'", "", t)) and not getattr(x.u, "pipefail", False) and "pipefail" not in t and re.search(r"\b(curl|wget|cat|unzip|tar|gpg|openssl|npm|pip|dpkg)\b[^|&;]*\|(?!\|)", re.sub(r"\"[^\"]*\"|'[^']*'", "", t)):
            x.hit("BLD-05", n, re.search(r"\b(curl|wget|cat|unzip|tar|gpg|openssl|npm|pip|dpkg)\b[^|&;]*\|(?!\|)[^&;]*", re.sub(r"\"[^\"]*\"|'[^']*'", "", t))[0][:80])
    keys(x)


def keys(x):
    for n, row in enumerate(x.u.lines, 1):
        if KEYLIKE.search(row) and not NO_KEY.search(row):
            x.hit("SEC-01", n, "form of a real key")


# --- make
def make(x):
    v = x.u.vars

    for n, target, raw, sign in x.u.recipes:
        body = raw[len(sign):]
        if "-" in sign and re.match(r"(?:cp|mv|install|scp|rsync|tar|dd|flash\w*|\S*(?:test|check)\S*|\$\((?:CC|CXX|MAKE|LD|INSTALL|OBJCOPY)\)|openssl|gpg|sign\w*)\b|\$\((?:CC|CXX|MAKE|LD|INSTALL)\)", body) or re.search(r"\|\|\s*(true|:)\s*$", body) and re.search(r"(?i)\b(test|check|lint|cp|install|sign|flash|pytest|ctest)\b", body):
            x.hit("BLD-10", n, raw[:80])
        m = re.match(r"cd\s+[^;&|]+$", body.strip())
        if m and not x.u.one:
            nxt = next((r for r in x.u.recipes if r[0] > n and r[1] == target), None)
            if nxt is not None:
                x.hit("BLD-11", n, f"line {nxt[0]} runs in the first folder again")
        m = re.match(r"(?:export\s+)?([A-Za-z_]\w*)=\S*\s*$", body.strip())
        if m and not x.u.one:
            nxt = next((r for r in x.u.recipes if r[0] > n and r[1] == target and re.search(r"\$\$\{?" + m[1] + r"\b", r[2])), None)
            if nxt is not None:
                x.hit("BLD-11", n, f"{m[1]} is empty in line {nxt[0]}")
        for m in re.finditer(r"(?<!\$)\$([a-zA-Z])([A-Za-z_]\w*)", body):
            if m[1] not in v and not re.match(r"[@<^+*?%|]", m[1]) and (re.search(r"\b" + m[1] + m[2] + r"=|for\s+" + m[1] + m[2] + r"\s+in", x.src) or m[1] + m[2] in ("HOME", "PATH", "USER", "PWD")):
                x.hit("BLD-12", n, f"${m[1]}{m[2]} is read as $({m[1]}){m[2]}")
        for m in re.finditer(r"\brm\s+(-\w*r\w*\s+|-\w+\s+)*([^\n;&|]+)", body):
            for w in m[2].split():
                k = re.match(r"\"?((?:\$[({]\w+[)}])+)(/\S*)?\"?$", w)
                if not k or not k[2] or not re.search(r"-\w*r", m[0]):
                    continue
                vars_ = re.findall(r"\w+", k[1])
                empty = [q for q in vars_ if q not in v or v[q] == ""]
                left = k[2]
                if len(empty) == len(vars_) and re.fullmatch(r"/\*?|/[\w.-]+/?\*?", left) and vars_[0] not in ("CURDIR", "HOME", "PWD", "MAKEFILE_DIR") and not re.search(r"ifndef\s+" + vars_[0] + r"|\$\(if \$\(" + vars_[0] + r"|test -n \"?\$\(" + vars_[0], x.src):
                    if vars_[0] == "DESTDIR":
                        continue
                    x.hit("BLD-13", n, f"$({empty[0]}) has no value here; without it the path is {left}", empty)
                    break


# --- pipelines, Ansible, compose, Kubernetes
def pipeline(x):
    what = x.u.what
    lines = x.u.lines
    for n, row in enumerate(lines, 1):
        s = row.strip()
        if s.startswith("#"):
            continue
        if what == "github":
            m = re.match(r"-?\s*uses:\s*[\"']?([^\s\"'#]+)@([^\s\"'#]+)", s)
            if m and not re.fullmatch(r"[0-9a-f]{40}", m[2]) and not m[1].startswith(("./", "docker://")):
                first = m[1].split("/")[0]
                if m[2] in ("main", "master", "dev", "latest", "HEAD", "develop"):
                    x.hit("BLD-08", n, f"{m[1]}@{m[2]}")
                elif first not in ("actions", "github"):
                    x.hit("BLD-08", n, f"{m[1]}@{m[2]}", once="BLD-08")
            if re.match(r"permissions:\s*write-all", s):
                x.hit("BLD-09", n, s)
            if re.match(r"-?\s*pull_request_target\b", s) or re.match(r"on:\s*\[?[^#]*pull_request_target", s):
                if re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.|github\.head_ref", x.src):
                    x.hit("BLD-09", n, "pull_request_target builds the code of the request")
        if what in ("compose", "kube", "ansible", "gitlab", "azure"):
            if re.match(r"-?\s*privileged:\s*(true|yes)", s) or re.match(r"-\s*[\"']?/var/run/docker\.sock:", s) or re.match(r"(network_mode|pid|ipc):\s*[\"']?host", s) or re.match(r"hostNetwork:\s*true|hostPID:\s*true", s) or re.match(r"-\s*[\"']?/:/", s) or re.match(r"path:\s*[\"']?(/|/var/run/docker\.sock)[\"']?\s*$", s) and "hostPath" in "\n".join(lines[max(0, n - 3):n]) or re.match(r"-\s*SYS_ADMIN|-\s*[\"']?ALL[\"']?\s*$", s) and "cap_add" in "\n".join(lines[max(0, n - 4):n]):
                x.hit("BLD-03", n, s[:80])
            m = re.match(r"-?\s*image:\s*[\"']?([^\s\"'#]+)", s)
            if m and what in ("compose", "kube", "gitlab") and "$" not in m[1] and "{{" not in m[1] and "@sha256:" not in m[1] and (":" not in m[1].rsplit("/", 1)[-1] or m[1].endswith(":latest")):
                if not re.search(r"build:", "\n".join(lines[max(0, n - 4):n + 3])):
                    x.hit("BLD-01", n, m[1])
            d = DEAD.search("image: " + m[1]) if m else None
            if d:
                x.hit("OLD-05", n, d[1])
        m = re.match(r"-?\s*[\"']?([A-Za-z_][\w.-]*)[\"']?\s*[:=]\s*[\"']?([^\s\"'#]+)[\"']?\s*$", s)
        if m and secret_name(m[1]) and looks_secret(m[2]) and m[2] not in ("write", "read") and not re.search(r"\$\{?|\{\{|secrets\.|vault|!vault|lookup", m[2]) and not re.fullmatch(r"\d+", m[2]) and not re.search(r"(?i)secretName|passwordSecret|secretKey|keyName|_key$|^key$|cache.?key|apiKey.*Ref", m[1]):
            if re.search(r"(?i)pass|pwd|secret|token", m[1]):
                x.hit("SEC-01", n, m[1], [m[1]])
        if what == "ansible" and re.match(r"(validate_certs|ansible_ssh_common_args|host_key_checking):", s) and re.search(r"validate_certs:\s*(no|false)|StrictHostKeyChecking=no|host_key_checking:\s*(no|false)", s):
            x.hit("NET-02" if "validate_certs" in s else "NET-04", n, s[:80])
        if what == "ansible" and (m := re.match(r"mode:\s*[\"']?(0?[0-7]?[0-7]{2}[2367])[\"']?\s*$", s)) and not m[1].startswith("1"):
            x.hit("PRV-01", n, s)
    keys(x)


# --- the rest
def udev(x):
    for n, row in enumerate(x.u.lines, 1):
        if row.lstrip().startswith("#"):
            continue
        m = re.search(r"\bRUN(?:\{\w+\})?\s*\+?=\s*\"([^\"]*)\"", row)
        if m and (re.search(r"\$env\{ID_\w+\}|%E\{ID_|\$attr\{|%s\{|\$env\{", m[1]) or re.search(r"\bmount\b|pmount|udisksctl", m[1]) or re.search(r"\bsh\s+-c\b", m[1]) and re.search(r"%[knEs]|\$", m[1])):
            if not re.search(r"ATTRS\{serial\}==\"[^\"*]+\"", row):
                x.hit("SVC-13", n, m[1][:80])
        if m and USER_PLACE.match(re.sub(r"^\S*sh\s+(-c\s+)?['\"]?", "", m[1])):
            x.hit("SVC-06", n, m[1][:80])
        if re.search(r"MODE\s*:?=\s*\"0?[0-7]?[0-7]?[0-7][67]\"", row) and re.search(r"MODE\s*:?=\s*\"0?6[67]6\"|MODE\s*:?=\s*\"0?777\"", row):
            x.hit("PRV-01", n, re.search(r"MODE\s*:?=\s*\"\d+\"", row)[0])


NO_KEY = re.compile(r"(?i)example|some[-_]|your|token[-_]?value|placeholder|x{6}|1234567")
ESCAPE = r"(vi|vim|nano|less|more|man|find|awk|gawk|python3?|perl|ruby|tar|zip|rsync|bash|sh|dash|env|tee|cp|mv|dd|nmap|ssh|scp|gdb|docker|git|systemctl|journalctl|ed|emacs|make|apt|apt-get|yum|dnf|pip3?|chmod|chown|mount)"


def sudoers(x):
    for n, row in enumerate(x.u.lines, 1):
        if row.lstrip().startswith("#") and not row.lstrip().startswith("#includedir"):
            continue
        if re.search(r"NOPASSWD\s*:\s*(\w+:\s*)*ALL\s*(,|$)", row) or re.search(r"NOPASSWD\s*:.*?/(?:\w+/)*" + ESCAPE + r"\s*(,|$|\*)", row):
            x.hit("PRV-03", n, row.strip()[:90])
        elif re.search(r"NOPASSWD\s*:.*\*", row):
            x.hit("PRV-03", n, row.strip()[:90] + "; * also takes further arguments")
        elif re.search(r"NOPASSWD\s*:.*(/home/|/tmp/)", row):
            x.hit("PRV-04", n, row.strip()[:90])
        if re.search(r"env_keep\s*\+?=.*\b(LD_\w+|PATH|PYTHONPATH|PERL5LIB|BASH_ENV|ENV|IFS)\b|!env_reset|!authenticate", row):
            x.hit("PRV-10" if "authenticate" not in row else "PRV-03", n, row.strip()[:90])


def sshconf(x):
    for n, row in enumerate(x.u.lines, 1):
        s = row.strip()
        if s.startswith("#"):
            continue
        if re.match(r"(?i)(PermitRootLogin\s+yes|PermitEmptyPasswords\s+yes)", s):
            x.hit("PRV-13", n, s)
        if re.match(r"(?i)StrictHostKeyChecking\s+no|UserKnownHostsFile\s+/dev/null", s):
            x.hit("NET-04", n, s)
        if re.match(r"(?i)(KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms|PubkeyAccepted\w+)\s+.*(group1-sha1|ssh-dss|arcfour|3des|hmac-md5|-cbc)", s) or re.match(r"(?i)Protocol\s+.*1", s):
            x.hit("NET-12", n, s[:80])
        if re.match(r"(?i)(GatewayPorts\s+(yes|clientspecified)|PermitTunnel\s+yes)", s):
            x.hit("NET-14", n, s)


def inittab(x):
    x.hit("OLD-06", 1, "inittab")
    for n, row in enumerate(x.u.lines, 1):
        s = row.strip()
        if s.startswith("#"):
            continue
        if re.search(r":(respawn|askfirst|once|wait):.*(-/bin/(sh|ash|bash)|/bin/login -f|getty.*(-n|--autologin|-l\s*/bin/(sh|ash)))", s) or re.search(r"telnetd|ftpd|rshd", s):
            x.hit("SVC-16", n, s[:80])


def task(x):
    root = re.search(r"<RunLevel>\s*HighestAvailable|<UserId>\s*S-1-5-18|<UserId>\s*(NT AUTHORITY\\)?SYSTEM", x.src)
    for n, row in enumerate(x.u.lines, 1):
        if root and re.search(r"<(Command|Arguments)>", row) and re.search(r"(?i)[A-Z]:\\(Users|Temp|Scripts?|ProgramData|Tools|Batch)\\|%(temp|userprofile|appdata|public|programdata)%", row):
            x.hit("BAT-17", n, re.sub(r"\s*</?\w+>\s*", " ", row).strip()[:80])
    if re.search(r"<ExecutionTimeLimit>\s*PT0S", x.src):
        n = next(i for i, row in enumerate(x.u.lines, 1) if "ExecutionTimeLimit" in row)
        x.hit("ERR-19", n, "ExecutionTimeLimit PT0S: the task may run forever")


def csh(x):
    x.hit("OLD-04", 1, x.u.lines[0][:60])
    for n, row in enumerate(x.u.lines, 1):
        s = re.sub(r"(^|\s)#.*", "", row)
        if re.search(r"\brm\s+(-\w*r\w*\s+)+\S*\$\w+(/\*|/\s*$|/$)", s):
            x.hit("DEL-01", n, s.strip()[:80])
        if re.search(r"\beval\b.*\$(argv|<|\d)", s):
            x.hit("CMD-01", n, s.strip()[:80])
        m = re.match(r"\s*(?:set|setenv)\s+(\w+)\s*=?\s*[\"']?([^\s\"']+)", s)
        if m and secret_name(m[1]) and looks_secret(m[2]):
            x.hit("SEC-01", n, m[1], [m[1]])


# --- quality of every script
TODO = re.compile(r"(?i)\b(TODO|FIXME|HACK|XXX)\b(.*)")
ABOUT = re.compile(r"(?i)secur|safe|password|secret|encrypt|valid|sanitiz|auth|certificate|verify|check|escape|injection|race|lock|backup|rollback|error handling|quote|permission|interlock|bypass|alarm|limit|unsafe|insecure")


def general(x):
    u, src = x.u, x.src
    lines = u.lines
    marks = {"unix": r"^\s*#", "powershell": r"^\s*#", "tcl": r"^\s*#", "batch": r"(?i)^\s*(rem\b|::)"}[u.lang]
    note = re.compile(marks)
    run_, begin = 0, 0
    codey = {"unix": r"[;=|$]|^\s*(if|fi|then|done|do|else|echo|rm|cp|mv|sudo|cd|exit|return|export)\b", "powershell": r"^\s*\$\w+\s*=|\||^\s*[A-Z][a-z]+-[A-Z]\w+|^\s*[{}]|\)\s*\{", "tcl": r"^\s*(set|puts|if|exec|send|expect|proc|return)\b|[\[\]{}$]", "batch": r"(?i)^\s*(set|if|echo|call|goto|copy|del|for|net|start|reg)\b"}[u.lang]
    code = re.compile(codey)
    for n, row in enumerate(lines + [""], 1):
        if note.search(row) and n > 1:
            t = re.sub(marks, "", row, count=1)
            m = TODO.search(t)
            if m and ABOUT.search(m[2]) and not re.search(r"\w+[-_]TODO", t):
                x.hit("QLT-06", n, t.strip()[:100])
            if code.search(t) and not re.match(r"\s*(\w+ ){5,}", re.sub(r"[^\w ]", "\0", t)) and not re.search(r"[a-z]{2,} [a-z]{2,} [a-z]{2,} [a-z]{2,}", t):
                run_, begin = run_ + 1, begin or n
                continue
            if run_ and not t.strip():
                continue
        if run_ >= 12 and begin > 25:
            x.hit("QLT-07", begin, f"{run_} lines", once="QLT-07")
        run_, begin = 0, 0
    acts = [c for c in u.calls if c.name in ("systemctl", "service", "rm", "dd", "mkfs", "iptables", "reboot", "shutdown", "mosquitto_pub", "mbpoll", "snmpset", "remove-item", "stop-service", "restart-service", "set-itemproperty", "stop-computer", "restart-computer", "sc", "net", "reg", "del", "rd", "taskkill", "spawn", "apt-get", "useradd", "chmod", "chown", "mount")]
    if len(acts) >= 3 and len([s for s in lines if s.strip()]) > 25 and not x.u.path.lower().endswith((".psm1", ".psd1", ".bats")):

        said = "\n".join(s for s in lines[:40] if note.search(s) and not s.startswith("#!")) + getattr(u, "help", "")
        words = len(re.findall(r"[A-Za-z]{3,}", said))
        if words < 6 and not re.search(r"(?i)usage\s*[:(]|--help|\.synopsis", src):
            x.hit("QLT-08", 1, f"{len(acts)} commands that change the machine")
    for n, row in enumerate(lines, 1):
        if note.search(row):
            continue
        m = re.search(r"(?i)(?<![\w.])(/home/(?!pi\b|user\b|ubuntu\b|runner\b|vagrant\b|\$|username|linuxbrew|node\b|app\b|docker\b|builder?\b|\w*user\b)[a-z][\w.-]+/|[A-Z]:\\Users\\(?!Public|Default|Administrator|All Users|runneradmin|ContainerAdministrator|\w*user\w*\\|<)[A-Za-z][\w. -]+\\)", row)
        if m:
            x.hit("QLT-13", n, m[1], once="QLT-13")
    seen = {}
    text = [re.sub(r"\s+", " ", s).strip() for s in lines]
    size = 9
    for i in range(len(text) - size):
        part = text[i:i + size]
        if sum(len(s) for s in part) < 200 or any(not s for s in part[:1]) or sum(1 for s in part if note.search(s) or len(s) < 6) > 3:
            continue
        k = hashlib.md5("\n".join(part).encode()).hexdigest()
        if k in seen and i - seen[k] >= size:
            x.hit("QLT-05", i + 1, f"the same {size} lines as from line {seen[k] + 1}", once="QLT-05")
            break
        seen.setdefault(k, i)
    if u.lang in ("powershell", "batch", "tcl") and u.facts.get("origin") in (None, "file"):
        for n, row in enumerate(lines, 1):
            if KEYLIKE.search(row) and not NO_KEY.search(row):
                x.hit("SEC-01", n, "form of a real key")
