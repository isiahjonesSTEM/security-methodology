"""Finds every file that holds a script, and takes scripts out of the files that carry them: cron, systemd, Dockerfile, Makefile, pipelines, udev, sudoers and scheduled tasks.

Everything is read as text. Nothing is started. Python standard library only.
"""
import os
import re

import batmodel
import psmodel
import shmodel
import tclmodel

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".vs", ".idea"}
LARGEST = 3_000_000
SHELL = re.compile(r"#!\s*\S*?(?:/|\s|^)(?:env\s+(?:-\S+\s+)*)?(?:busybox\s+)?(ba|da|k|mk|z|a|c|tc|pdk|lk|ya|po|rba)?sh\d?\b")
UNITS = (".service", ".timer", ".socket", ".mount", ".path")


class Text:
    """A file that is no script itself: rows with line numbers, for the checks of cron, systemd and the like."""
    def __init__(self, path, source, dialect):
        self.path, self.source, self.dialect, self.kind, self.lang, self.base = path, source, dialect, "text", "text", 0
        self.lines, self.problems, self.comments, self.funcs, self.body, self.facts = source.split("\n"), [], {}, {}, None, {}


class Found:
    def __init__(self):
        self.units, self.problems = [], []


def text_of(raw):
    """(text, encoding, had a mark)."""
    for mark, enc in ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if raw.startswith(mark):
            return raw.decode(enc, "replace"), enc, True
    if len(raw) > 3 and raw[1:2] == b"\0" and raw[3:4] == b"\0":
        return raw.decode("utf-16-le", "replace"), "utf-16-le", False
    try:
        return raw.decode("utf-8"), "utf-8", False
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace"), "cp1252", False


def files(root):
    if os.path.isfile(root):
        yield root
        return
    for base, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(base, d)))
        for n in sorted(names):
            p = os.path.join(base, n)
            if not os.path.islink(p) and os.path.isfile(p):
                yield p


def kind_of(rel, head):
    """Which reader fits: sh, csh, ps, bat, tcl, cron, unit, docker, make, yaml, task, udev, sudoers, jenkins, compose, or None."""
    name, low = os.path.basename(rel), rel.lower()
    base = name.lower()
    ext = os.path.splitext(base)[1]
    first = head.split("\n")[0]
    if ext in (".ps1", ".psm1", ".psd1", ".pssc", ".psrc", ".ps1xml"):
        return "ps" if ext != ".ps1xml" else None
    if ext in (".bat", ".cmd"):
        if re.search(r"(?m)^\s*(?:setenv|bootm|bootz|booti|fatload|ext[24]load|load)\s", head) and not re.search(r"(?i)@echo|%\w+%", head):
            return "uboot"
        if ext == ".cmd" and re.match(r"#!", first):
            return "sh"
        return "bat"
    if re.match(r"#!.*\b(tclsh|wish|expect)", first) or re.match(r"#!\s*/bin/sh", first) and re.search(r"(?m)^\s*exec\s+(?:\S*/)?(?:tclsh|wish|expect)\S*\s+\"?\$0", head):
        return "tcl"
    if ext in (".tcl", ".exp", ".expect", ".tm", ".itcl"):
        return "tcl"
    if SHELL.match(first):
        return "csh" if re.search(r"\bt?csh\b", first) else "sh"
    if re.match(r"#!.*\b(pwsh|powershell)", first):
        return "ps"
    if re.match(r"#!\s*(/sbin/openrc-run|/sbin/runscript|/etc/rc\.common|/usr/sbin/nft)", first):
        return "sh" if "nft" not in first else None
    if ext in (".csh", ".tcsh") or base in (".cshrc", ".tcshrc", ".login"):
        return "csh"
    if ext in (".sh", ".bash", ".ksh", ".mksh", ".zsh", ".ash", ".bats", ".command", ".inc") and (ext != ".inc" or re.search(r"(?m)^\s*(?:if \[|fi$|function \w+|\w+\(\)\s*\{)", head)) and not re.match(r"#!.*\b(python|perl|ruby|node)", first) and not head.startswith("<?php"):
        return "sh"
    if base in (".bashrc", ".bash_profile", ".bash_aliases", ".profile", ".zshrc", ".zshenv", ".zprofile", ".kshrc", "rc.local", "profile", "bashrc", "bash.bashrc") or re.search(r"(?:^|/)(?:etc/)?profile\.d/", low):
        return "sh"
    if base in ("preinst", "postinst", "prerm", "postrm") or re.fullmatch(r"[\w.+-]+\.(?:preinst|postinst|prerm|postrm)", base):
        return "sh"
    if re.search(r"(?:^|/)cron\.d/[\w-]+$", low) or base in ("crontab", "crontabs", "root.cron") or ext in (".cron", ".crontab") or re.search(r"(?:^|/)crontabs/\w+$", low):
        return "cron"
    if ext in UNITS and re.search(r"(?m)^\s*\[(?:Unit|Service|Timer|Socket|Mount|Path)\]", head) or low.endswith(".conf") and re.search(r"\.(?:service|timer)\.d/", low):
        return "unit"
    if re.match(r"(?:docker|container)file(?:\..+)?$", base) or ext in (".dockerfile", ".containerfile"):
        return "docker"
    if base in ("makefile", "gnumakefile") or ext in (".mk", ".mak", ".make"):
        return "make"
    if base == "jenkinsfile" or ext == ".jenkinsfile" or base.startswith("jenkinsfile"):
        return "jenkins"
    if ext == ".rules" and re.search(r"(?m)^\s*(?:ACTION|KERNEL|SUBSYSTEM|ATTRS?|ENV|SUBSYSTEMS|RUN)\b", head):
        return "udev"
    if base == "sudoers" or re.search(r"(?:^|/)sudoers(?:\.d/[\w-]+|)$", low):
        return "sudoers"
    if base == "inittab":
        return "inittab"
    if ext in (".yml", ".yaml"):
        return "yaml"
    if base == "cloud.cfg" or base in ("user-data",) and head.startswith("#cloud-config"):
        return "yaml"
    if ext == ".xml" and "schemas.microsoft.com/windows/2004/02/mit/task" in head:
        return "task"
    if ext == ".spec" and re.search(r"(?m)^%(?:post|pre|install|build)\b", head):
        return "spec"
    if base in ("sshd_config", "ssh_config") or re.search(r"(?:^|/)sshd?_config(?:\.d/[\w.-]+)?$", low) or base == "authorized_keys":
        return "sshconf"
    if base == "config" and low.endswith(".ssh/config"):
        return "sshconf"
    if ext in (".awk", ".sed") or re.match(r"#!.*\b(g?awk|sed)\b", first):
        return "awk"
    return None


def add(found, u, facts):
    u.facts = dict(facts)
    found.units.append(u)
    for why in u.problems[:6]:
        found.problems.append({"file": u.path, "reason": why})
    return u


def sh(found, rel, text, line=1, dialect=None, **facts):
    if not text.strip():
        return None
    u = shmodel.parse(rel, text, dialect or shmodel.dialect_of(rel, text), line)
    u.first = line
    u.lines = facts.pop("lines", u.lines)
    return add(found, u, facts)


def ps(found, rel, text, line=1, **facts):
    u = psmodel.parse(rel, text, line)
    u.first = line
    u.lines = facts.pop("lines", u.lines)
    return add(found, u, facts)


def bat(found, rel, text, line=1, **facts):
    u = batmodel.parse(rel, text, line)
    u.first = line
    u.lines = facts.pop("lines", u.lines)
    return add(found, u, facts)


def tcl(found, rel, text, line=1, **facts):
    u = tclmodel.parse(rel, text, line)
    u.first = line
    u.lines = facts.pop("lines", u.lines)
    return add(found, u, facts)


def read(root):
    """(folder that names are given from, Found)."""
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    found = Found()
    for path in files(root):
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                raw = fh.read(LARGEST + 1)
        except OSError as exc:
            found.problems.append({"file": rel, "reason": f"cannot be read: {exc.strerror}"})
            continue
        if b"\0" in raw[:400] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")) and raw[1:2] != b"\0":
            continue
        head = text_of(raw[:6000 - len(raw[:6000]) % 2])[0].replace("\r\n", "\n")
        kind = kind_of(rel, head)
        if kind is None:
            continue
        if size > LARGEST:
            found.problems.append({"file": rel, "reason": "larger than 3 MB; read it by hand"})
            continue
        text, enc, mark = text_of(raw)
        facts = {"path": path, "raw": raw, "encoding": enc, "mark": mark, "crlf": b"\r\n" in raw, "origin": "file", "mode": os.stat(path).st_mode & 0o7777}
        text = text.replace("\r\n", "\n").replace("\r", "\n") if kind not in ("sh", "csh") else text.replace("\r\n", "\n")
        try:
            READERS[kind](found, rel, text, facts)
        except (ValueError, IndexError, KeyError, AttributeError, TypeError, RecursionError) as exc:
            found.problems.append({"file": rel, "reason": f"not read: {type(exc).__name__}: {exc}"})
            if os.environ.get("SCAN_DEBUG"):
                raise
    inner(found)
    return base, found


def r_sh(found, rel, text, facts):
    d = shmodel.dialect_of(rel, text)
    if d == "csh":
        return r_csh(found, rel, text, facts)
    sh(found, rel, text, 1, d, **facts)


def r_csh(found, rel, text, facts):
    u = add(found, Text(rel, text, "csh"), facts)
    found.problems.append({"file": rel, "reason": "C shell is read line by line only; see the gaps"})
    return u


def r_uboot(found, rel, text, facts):
    sh(found, rel, text, 1, "sh", **dict(facts, origin="uboot"))


def r_awk(found, rel, text, facts):
    add(found, Text(rel, text, "awk"), facts)


def r_text(kind):
    return lambda found, rel, text, facts: add(found, Text(rel, text, kind), dict(facts, origin=kind)) and None


CRON = re.compile(r"\s*(@\w+|(?:[\d*/,\-A-Za-z]+\s+){4}[\d*/,\-A-Za-z]+)\s+(.*)$")


def r_cron(found, rel, text, facts):
    t = add(found, Text(rel, text, "cron"), dict(facts, origin="cron"))
    t.jobs, t.env = [], {}
    system = bool(re.search(r"cron\.d/|(?:^|/)crontab$|etc/", rel)) and "crontabs/" not in rel
    for n, row in enumerate(t.lines, 1):
        if row.lstrip().startswith("#") or not row.strip():
            continue
        m = re.match(r"\s*([A-Za-z_]\w*)\s*=\s*(.*)", row)
        if m:
            t.env[m[1]] = m[2].strip().strip("\"'")
            continue
        m = CRON.match(row)
        if not m:
            continue
        rest, user = m[2], None
        if system:
            m2 = re.match(r"([a-z_][\w-]*|\*)\s+(?=\S)(.*)", rest)
            if m2 and not m2[1].endswith(("sh", "python", "test")):
                user, rest = m2[1], m2[2]
        cmd = re.split(r"(?<!\\)%", rest, maxsplit=1)
        t.jobs.append((n, m[1], user, rest))
        sh(found, rel, cmd[0].replace("\\%", "%"), n, "sh" if "bash" not in t.env.get("SHELL", "") else "bash", lines=t.lines, origin="cron", user=user, when=m[1], path=facts["path"], env=t.env)


def r_unit(found, rel, text, facts):
    t = add(found, Text(rel, text, "unit"), dict(facts, origin="unit"))
    t.section, t.keys, section = {}, [], ""
    n = 0
    while n < len(t.lines):
        row, at = t.lines[n], n + 1
        while row.endswith("\\") and n + 1 < len(t.lines):
            n += 1
            row = row[:-1] + " " + t.lines[n]
        n += 1
        if row.lstrip().startswith(("#", ";")):
            continue
        m = re.match(r"\s*\[(\w+)\]", row)
        if m:
            section = m[1]
            continue
        m = re.match(r"\s*([A-Za-z]\w*)\s*=\s*(.*)", row)
        if m:
            t.keys.append((section, m[1], m[2].strip(), at))
            if section == "Service" and m[1].startswith("Exec"):
                shell = re.match(r"[-+!@:]*(?:/usr)?(?:/bin/)(ba|da|k)?sh\s+-\w*c\s+(['\"])(.*)\2\s*$", m[2].strip())
                if shell:
                    sh(found, rel, shell[3].replace("$$", "$").replace("%%", "%"), at, "bash" if shell[1] == "ba" else "sh", lines=t.lines, origin="unit", path=facts["path"])


def r_docker(found, rel, text, facts):
    t = add(found, Text(rel, text, "docker"), dict(facts, origin="docker"))
    t.steps, n, shell = [], 0, "sh"
    while n < len(t.lines):
        row, at = t.lines[n], n + 1
        n += 1
        if row.lstrip().startswith("#") or not row.strip():
            continue
        rows = [row]
        while n < len(t.lines) and re.search(r"\\\s*$", next(r for r in reversed(rows) if r is row or r.strip() and not r.lstrip().startswith("#"))):
            rows.append(t.lines[n])
            n += 1
        m = re.match(r"\s*([A-Za-z]+)\s*(.*)", rows[0], re.S)
        if not m:
            continue
        word = m[1].upper()
        here = re.search(r"<<-?\s*[\"']?(\w+)[\"']?", rows[-1]) if word in ("RUN", "COPY") else None
        if here:
            while n < len(t.lines) and t.lines[n].strip() != here[1]:
                rows.append(t.lines[n])
                n += 1
            n += 1
        whole = "\n".join([rows[0][m.start(2):]] + ["\\" if re.match(r"\s*#|\s*$", r) and not here else r for r in rows[1:]])      # a comment inside of a continued command is dropped by the builder
        t.steps.append((at, word, re.sub(r"\\\n\s*", " ", whole).strip(), whole))
        if word == "SHELL":
            shell = "ps" if re.search(r"(?i)powershell|pwsh", whole) else "bat" if re.search(r"(?i)cmd", whole) else "bash" if "bash" in whole else "sh"
            t.pipefail = "pipefail" in whole
        body = re.sub(r"^((?:--\w+(?:=\S+)?\s+)+)", lambda k: " " * len(k[1]), whole)
        if word == "RUN" and not body.lstrip().startswith("["):
            if shell == "ps":
                ps(found, rel, body.replace("\\\n", "`\n"), at, lines=t.lines, origin="docker", path=facts["path"])
            elif shell == "bat":
                bat(found, rel, body, at, lines=t.lines, origin="docker", path=facts["path"])
            elif here:
                sh(found, rel, "\n" + body.split("\n", 1)[1] if "\n" in body else body, at, shell, lines=t.lines, origin="docker", path=facts["path"])
            else:
                sh(found, rel, body, at, shell, lines=t.lines, origin="docker", path=facts["path"], pipefail=getattr(t, "pipefail", False))


def r_make(found, rel, text, facts):
    t = add(found, Text(rel, text, "make"), dict(facts, origin="make"))
    t.recipes, t.vars, target, n = [], {}, None, 0
    t.one = bool(re.search(r"(?m)^\.ONESHELL\s*:", text))
    while n < len(t.lines):
        row, at = t.lines[n], n + 1
        n += 1
        rows = [row]
        while rows[-1].endswith("\\") and n < len(t.lines):
            rows.append(t.lines[n])
            n += 1
        if row.startswith("\t") and target is not None:
            raw = "\n".join([row[1:]] + rows[1:])
            sign = re.match(r"[\s@+-]*", raw)[0]
            t.recipes.append((at, target, raw, sign))
            clean = " " * len(sign) + raw[len(sign):]
            clean = re.sub(r"\$\$", "\1", clean)
            clean = re.sub(r"\$[({][^(){}$]*[)}]|\$[@<^+*?%]", lambda k: "MAKEVAR" + "_" * max(0, len(k[0]) - 7), clean)
            clean = re.sub(r"\$[({](?:[^(){}]|\([^()]*\)|\{[^{}]*\})*[)}]", lambda k: "MAKEVAR" + "_" * max(0, len(k[0]) - 7), clean)
            clean = clean.replace("\1", "$")
            sh(found, rel, clean, at, "bash" if "bash" in t.vars.get("SHELL", "") else "sh", lines=t.lines, origin="make", path=facts["path"], target=target, sign=sign)
            continue
        whole = " ".join(r.rstrip("\\") for r in rows)
        m = re.match(r"\s*(?:export\s+|override\s+)?([\w.-]+)\s*(?:[:?+!]|::)?=\s*(.*)", whole)
        if m and not row.startswith("\t"):
            t.vars.setdefault(m[1], m[2].strip())
            continue
        m = re.match(r"([^\s#=][^=#]*?)\s*::?(?!=)", row)
        if m:
            target = m[1]
        elif row.strip() and not row.startswith(("\t", " ", "#", "if", "else", "endif", "include", "-include", "define", "endef")):
            target = None


def scalar(lines, n, indent):
    """The rows of a block text (| or >) that begins after row n."""
    out, i, first = [], n, None
    while i < len(lines):
        row = lines[i]
        if not row.strip():
            out.append("")
            i += 1
            continue
        deep = len(row) - len(row.lstrip())
        if deep <= indent:
            break
        first = deep if first is None else first
        out.append(row[min(first, deep):])
        i += 1
    return "\n".join(out), i


KEYS = {"run": None, "script": "sh", "before_script": "sh", "after_script": "sh", "bash": "bash", "powershell": "ps", "pwsh": "ps", "shell": "sh", "ansible.builtin.shell": "sh", "ansible.builtin.command": "sh", "command": "sh", "cmd": "sh", "raw": "sh",
        "win_shell": "ps", "ansible.windows.win_shell": "ps", "win_command": "bat", "runcmd": "sh", "bootcmd": "sh", "inline": "sh", "commands": "sh", "install": "sh", "before_install": "sh", "deploy": "sh", "entrypoint": "sh", "preStop": None}


def r_yaml(found, rel, text, facts):
    low = rel.lower()
    lines = text.split("\n")
    ansible = bool(re.search(r"(?m)^\s*-?\s*(?:hosts|become|gather_facts|tasks|roles|ansible\.\w+\.\w+)\s*:", text)) or bool(re.search(r"(?:^|/)(?:tasks|handlers|roles|playbooks?)/", low))
    what = "github" if ".github/" in low or re.search(r"(?m)^\s*(?:runs-on|uses)\s*:", text) else "gitlab" if "gitlab-ci" in low else "azure" if "azure-pipelines" in low or re.search(r"(?m)^\s*(?:pool|vmImage)\s*:", text) else "compose" if re.search(r"(?:^|/)(?:docker-)?compose[\w.-]*\.ya?ml$", low) or re.search(r"(?m)^services\s*:", text) and re.search(r"(?m)^\s+image\s*:", text) \
        else "cloudinit" if text.startswith("#cloud-config") else "ansible" if ansible else "travis" if low.endswith(".travis.yml") else "kube" if re.search(r"(?m)^kind\s*:", text) and re.search(r"(?m)^apiVersion\s*:", text) else None
    if what is None:
        return
    t = add(found, Text(rel, text, "yaml"), dict(facts, origin=what))
    t.what = what
    if what == "kube":
        return
    n, stack = 0, []
    windows = bool(re.search(r"(?i)runs-on\s*:\s*\[?\s*windows", text)) and not re.search(r"(?i)runs-on\s*:\s*\[?\s*(ubuntu|macos)", text)
    while n < len(lines):
        row = lines[n]
        m = re.match(r"(\s*(?:-\s+)*)([\w.-]+|\"[^\"]+\")\s*:(?:\s+(.*)|)$", row)
        if not m or row.lstrip().startswith("#"):
            n += 1
            continue
        key, value, indent = m[2].strip('"'), (m[3] or "").strip(), len(m[1])
        if key not in KEYS or key in ("command", "cmd", "shell", "install", "deploy", "raw", "script") and what in ("github",) or key in ("entrypoint", "command") and what not in ("compose", "ansible") or key == "run" and what not in ("github", "travis", "azure") or key in ("command", "shell", "raw", "cmd") and what not in ("ansible", "compose") or key == "install" and what != "travis" or key == "deploy":
            n += 1
            continue
        lang = KEYS[key]
        if key == "script" and what == "azure" and re.search(r"(?i)task\s*:\s*(powershell|azurepowershell)@", "\n".join(lines[max(0, n - 7):n])):
            lang = "ps"
        elif key == "script" and what == "azure" and windows_pool(text):
            lang = "bat"
        if key == "run":
            near = "\n".join(lines[max(0, n - 8):n + 1])
            after = []
            j = n + 1
            while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) >= indent) and not re.match(r"\s*-\s", lines[j][:indent + 1] if len(lines[j]) - len(lines[j].lstrip()) < indent else ""):
                after.append(lines[j])
                j += 1
            step = re.split(r"(?m)^\s*-\s", near)[-1] + "\n" + "\n".join(after)
            s = re.search(r"(?m)^\s*(?:-\s+)?shell\s*:\s*[\"']?(\w+)", step) or re.search(r"(?ms)defaults\s*:.*?shell\s*:\s*[\"']?(\w+)", text)
            word = s[1].lower() if s else "pwsh" if windows else "bash"
            lang = "ps" if word in ("pwsh", "powershell") else "bat" if word == "cmd" else "sh" if word == "sh" else "bash" if word == "bash" else None
            if lang is None:
                n += 1
                continue
        put = {"sh": sh, "bash": sh, "ps": ps, "bat": bat}[lang]
        more = {"dialect": "bash" if lang == "bash" or what in ("gitlab", "travis") else "sh"} if put is sh else {}

        def give(body, at):
            body = re.sub(r"\$\{\{.*?\}\}", lambda k: "GITHUBVALUE" + "_" * max(0, len(k[0]) - 11), body) if what in ("github", "azure") else re.sub(r"\{\{.*?\}\}|\{%.*?%\}", lambda k: "ANSIBLEVALUE" + "_" * max(0, len(k[0]) - 12), body) if what == "ansible" else body
            if body.strip():
                put(found, rel, body, at, lines=lines, origin=what, path=facts["path"], key=key, **more)
        if re.match(r"[|>][+-]?\d*[+-]?\s*(#.*)?$", value):
            body, j = scalar(lines, n + 1, indent if not m[1].strip() else len(m[1]) - 2 if False else (len(row) - len(row.lstrip())) + (len(m[1].lstrip()) if "-" in m[1] else 0))
            give(body if value[0] == "|" else body, n + 2)
            n = j
            continue
        if value and not value.startswith(("[", "{")):
            give(value.strip("\"'") if value[0] in "\"'" and value[-1:] == value[0] else re.sub(r"\s+#.*$", "", value), n + 1)
            n += 1
            continue
        if not value and key in ("script", "before_script", "after_script", "runcmd", "bootcmd", "inline", "commands", "before_install", "install"):
            j, rows, at, tail = n + 1, [], n + 2, 0
            own = len(row) - len(row.lstrip())
            while j < len(lines):
                r2 = lines[j]
                if not r2.strip() or r2.lstrip().startswith("#"):
                    rows.append("")
                    j += 1
                    continue
                deep = len(r2) - len(r2.lstrip())
                item = re.match(r"\s*-\s+(.*)", r2)
                if not item and rows and deep > own + 1 and not re.match(r"\s*[\w.-]+:(\s|$)", r2):
                    rows[-1] = (rows[-1] + " " + r2.strip()) if rows[-1] else r2.strip()          # YAML folds the rows of a plain text
                    tail += 1
                    j += 1
                    continue
                if deep < own or not item:
                    break
                rows += [""] * tail
                tail = 0
                v = item[1].strip()
                if re.match(r"[|>][+-]?$", v):
                    body, k = scalar(lines, j + 1, deep)
                    rows.append("")
                    rows += body.split("\n")
                    j = k
                    continue
                if v.startswith("["):
                    parts = re.findall(r"\"((?:[^\"\\]|\\.)*)\"|'([^']*)'|([^\s,\[\]\"']+)", v)
                    v = " ".join(shmodel_quote(a or b or c) for a, b, c in parts)
                elif len(v) > 1 and v[0] in "\"'" and v[-1] == v[0]:
                    v = v[1:-1].replace('\\"', '"') if v[0] == '"' else v[1:-1].replace("''", "'")
                rows.append(v)
                j += 1
            give("\n".join(rows), at)
            n = j
            continue
        n += 1


def windows_pool(text):
    """The script steps of a pipeline on a Windows machine go to cmd."""
    return bool(re.search(r"(?i)vmImage\s*:\s*['\"]?(windows|vs20)", text)) and not re.search(r"(?i)vmImage\s*:\s*['\"]?(ubuntu|macos)", text)


def shmodel_quote(x):
    return x if re.fullmatch(r"[\w./:=@%+,-]+", x) else "'" + x.replace("'", "'\\''") + "'"


def r_jenkins(found, rel, text, facts):
    t = add(found, Text(rel, text, "jenkins"), dict(facts, origin="jenkins"))
    for m in re.finditer(r"\b(sh|bat|powershell|pwsh)\b\s*\(?\s*(?:script\s*:\s*)?('''|\"\"\"|'|\")(.*?)(?<!\\)\2", text, re.S):
        at = text.count("\n", 0, m.start(3)) + 1
        body = m[3]
        if m[2] in ('"""', '"'):
            body = re.sub(r"(?<!\\)\$\{[^}]*\}", lambda k: "GITHUBVALUE" + "_" * max(0, len(k[0]) - 11), body).replace("\\$", "$")
        put = {"sh": sh, "bat": bat}.get(m[1], ps)
        put(found, rel, body, at, lines=t.lines, origin="jenkins", path=facts["path"], **({"dialect": "sh"} if put is sh else {}))


def r_spec(found, rel, text, facts):
    t = add(found, Text(rel, text, "spec"), dict(facts, origin="spec"))
    for m in re.finditer(r"(?ms)^%(pre|post|preun|postun|pretrans|posttrans|install|build)\b([^\n]*)\n(.*?)(?=^%(?:pre|post|preun|postun|pretrans|posttrans|install|build|files|changelog|description|prep|check|clean|package)\b|\Z)", text):
        body = re.sub(r"%\{[^}]*\}|%\w+", lambda k: "MACRO" + "_" * max(0, len(k[0]) - 5), m[3])
        sh(found, rel, body, text.count("\n", 0, m.start(3)) + 1, "bash", lines=t.lines, origin="spec", path=facts["path"], section=m[1])


def r_task(found, rel, text, facts):
    t = add(found, Text(rel, text, "task"), dict(facts, origin="task"))
    for m in re.finditer(r"(?s)<Exec>(.*?)</Exec>", text):
        at = text.count("\n", 0, m.start(1)) + 1
        cmd = re.search(r"<Command>(.*?)</Command>", m[1], re.S)
        args = re.search(r"<Arguments>(.*?)</Arguments>", m[1], re.S)
        line = " ".join(x[1].strip() for x in (cmd, args) if x)
        for a, b in (("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&apos;", "'"), ("&amp;", "&")):
            line = line.replace(a, b)
        at += m[1].count("\n", 0, cmd.start()) if cmd else 0
        bat(found, rel, line, at, lines=t.lines, origin="task", path=facts["path"])


READERS = {"sh": r_sh, "csh": r_csh, "uboot": r_uboot, "awk": r_awk, "ps": lambda f, r, t, x: ps(f, r, t, 1, **x), "bat": lambda f, r, t, x: bat(f, r, t, 1, **x), "tcl": lambda f, r, t, x: tcl(f, r, t, 1, **x),
           "cron": r_cron, "unit": r_unit, "docker": r_docker, "make": r_make, "yaml": r_yaml, "jenkins": r_jenkins, "spec": r_spec, "task": r_task, "udev": r_text("udev"), "sudoers": r_text("sudoers"), "inittab": r_text("inittab"), "sshconf": r_text("sshconf")}


def inner(found):
    """Scripts inside of scripts: powershell -Command "...", sh -c '...', cmd /c "..."."""
    for u in list(found.units):
        if u.lang == "batch":
            for n in u.body.walk():
                if n.k != "Cmd" or n.low not in ("powershell", "pwsh"):
                    continue
                m = re.search(r"(?i)-c(?:o(?:m(?:mand)?)?)?\s+(.*)$", n.tail, re.S) or (re.match(r'\s*((?:"|&|\$|[A-Z][a-z]+-[A-Z]).*)$', n.tail, re.S) if not re.search(r"(?i)-f(ile)?\b|-enc", n.tail) else None)
                if not m:
                    continue
                body = m[1].strip()
                if body.startswith('"') and body.endswith('"') and len(body) > 1:
                    body = body[1:-1].replace('\\"', '"').replace('""', '"')
                body = re.sub(r"%[^%\s]+%|%~?\w*\d|%%~?\w+", lambda k: "$BATCHVALUE" + "_" * max(0, len(k[0]) - 11), body)
                ps(found, u.path, body, n.line, lines=u.lines, origin="inner", path=u.facts.get("path"), outer=u, node=n)
        elif u.lang == "unix":
            for n in u.body.walk():
                if n.k != "Simple" or not n.words:
                    continue
                name = os.path.basename(n.words[0].value or "")
                if name in ("sh", "bash", "dash", "ksh", "su", "sudo"):
                    ws = n.words
                    k = next((i for i, w in enumerate(ws) if w.value and re.fullmatch(r"-[a-z]*c", w.value)), None)
                    if k and k + 1 < len(ws) and ws[k + 1].value and "\n" not in ws[k + 1].value[:1] and any(os.path.basename(w.value or "") in ("sh", "bash", "dash", "ksh", "su") for w in ws[:k]) and len(ws[k + 1].value) > 3:
                        sh(found, u.path, ws[k + 1].value, ws[k + 1].line, "bash" if any(os.path.basename(w.value or "") == "bash" for w in ws[:k]) else "sh", lines=u.lines, origin="inner", path=u.facts.get("path"), outer=u, node=n)
                elif name in ("pwsh", "powershell"):
                    k = next((i for i, w in enumerate(n.words) if w.value and re.fullmatch(r"(?i)-c(ommand)?", w.value)), None)
                    if k and k + 1 < len(n.words) and n.words[k + 1].value:
                        ps(found, u.path, n.words[k + 1].value, n.words[k + 1].line, lines=u.lines, origin="inner", path=u.facts.get("path"), outer=u, node=n)
