"""Checks of scripts that reach a plant: controllers, HMI, historians, clocks, networks, and everything about functional safety."""
import re

import look
from look import inside, later, looks_secret, scope, ups

WRITERS = {"mosquitto_pub", "snmpset", "bacwp", "bacwpm", "cip-write", "s7write", "plcwrite", "uawrite", "opcwrite", "write-s7", "set-opctag", "write-opctag", "write-plctag", "set-plctag", "write-modbusregister", "set-modbusregister", "write-modbus", "write-register", "tagwrite", "knxtool", "ipmitool0", "cansend", "i2cset", "gpioset", "pymodbus", "hart-write", "dnp3-write", "write-tag", "set-tag", "ethercat"}
SERVICE = re.compile(r"(?i)(wincc|ccag|intouch|wonderware|aveva|aaservice|archestra|slssvc|historian|ihistor|pi-?(?:archive|server|bufs|net)|osisoft|citect|scada|\bhmi|ignition|kepserver|kepware|topserver|factorytalk|rslinx|rnadir|rsview|ftview|codesys|softplc|openplc|plcnext|twincat|tcsys|iconics|genesis|zenon|movicon|ifix|proficy|cimplicity|opc|modbus|node-?red|nodered|mosquitto|influx|grafana|telegraf|deltav|experion|pcs7|simatic|s7\w*|sinec|desigo|bacnet|niagara|metasys|plc|historian|gateway|scheider|ecostruxure|geoscada|clearscada|victoriametrics)")
SAFETY = re.compile(r"(?i)(?<![a-z])(triconex|tricon|trident|tristation|hima|himax|himatrix|silworx|prosafe|fsc|safety[-_ ]?manager|safety[-_ ]?plc|safety[-_ ]?controller|safety[-_ ]?system|safety[-_ ]?relay|guardlogix|f-?cpu|s7-?\d*f\b|failsafe[-_ ]?cpu|sis(?:[-_ ]?\w*)?(?=$|[^a-z])|esd(?=$|[^a-z])|e-?stop|emergency[-_ ]?stop|emergency[-_ ]?shutdown|burner[-_ ]?management|flame[-_ ]?(?:safeguard|guard)|pilz|pnoz|psc[-_ ]?safety|fire[-_ ]?and[-_ ]?gas|hipps|sil[1-4](?=$|[^a-z]))")
BYPASS = re.compile(r"(?i)(?<![a-z])(bypass(?:es|ed)?|override|overrides|inhibit(?:ed)?|force[-_ ]?(?:on|off|enable|tag|value|io)|forced?[-_ ](?:value|output|input|bit)|mos(?=[-_/]\d*|$)|jumper|defeat|maintenance[-_ ]?override|interlock[-_ ]?(?:off|disable|bypass)|disable[-_ ]?interlock)")
RESETS = re.compile(r"(?i)(?<![a-z])((?:trip|alarm|safety|sis|esd|estop|e-stop|interlock|fault|lockout|horn)s?[-_ /]?(?:reset|ack|acknowledge|silence|clear|mute)|(?:reset|ack|acknowledge|silence|clear|mute)[-_ /]?(?:trip|alarm|safety|sis|esd|estop|interlock|lockout|horn)s?)")
MOVES = re.compile(r"(?i)(?<![a-z])((?:pump|motor|fan|valve|conveyor|compressor|burner|boiler|heater|drive|vfd|crane|gate|door|breaker|robot|axis|damper|mixer|turbine|generator|press|lift|winch|actuator|blower|chiller|feeder)[-_ /]?\w*[-_ /]?(?:start|run|on|open|close|stop|go|cmd|command|jog|enable|speed|set|sp|setpoint)|(?:start|run|open|close|jog|enable)[-_ /]?(?:pump|motor|fan|valve|conveyor|compressor|burner|boiler|heater|drive|crane|gate|door|breaker|robot|axis|damper|mixer|turbine|generator|press|lift|winch|blower|chiller|feeder))")
TOPIC_WRITE = re.compile(r"(?i)(cmd|command|/set\b|/set$|write|setpoint|/sp\b|control|output|/do\d*|coil|relay|switch)")
LOADERS = re.compile(r"(?i)\b(plcdownload|download(?:to)?plc|program[-_ ]?download|fw[-_]?update|firmware[-_ ]?(?:update|upgrade|load|flash)|controlflash|flashcp|sysupgrade|nandwrite|mtd\s+write|dfu-util|avrdude|esptool|openocd|st-flash|JLinkExe|jlink|stm32flash|bossac|teensy_loader|codesysuploadtool|arduino-cli\s+upload|swupdate|rauc\s+install|mender\s+install|plc(?:nextctl|ncli)\s+deploy|snap7\w*\s+(?:down|up)load|logix\w*\s+download|mcuboot|fwupdmgr\s+(?:update|install)|fw_setenv)\b")
DEFAULTS = {("admin", "admin"), ("admin", "password"), ("admin", "1234"), ("admin", "12345"), ("root", "root"), ("root", "admin"), ("administrator", "administrator"), ("user", "user"), ("plcuser", "plcuser"), ("admin", "wago"), ("root", "wago"), ("user", "user00"), ("root", "calvin"), ("admin", "private"), ("operator", "operator"), ("basisk", "basisk"), ("wincc", "wincc"), ("sa", ""), ("pi", "raspberry"), ("service", "service"), ("guest", "guest"), ("administrator", "vxworks"), ("target", "password"), ("admin", "factory"), ("admin", ""), ("admin", "default"), ("ubnt", "ubnt"), ("cisco", "cisco"), ("admin", "moxa"), ("sysdba", "masterkey"), ("ftpuser", "password"), ("engineer", "engineer"), ("supervisor", "supervisor")}


class Ctx:
    def __init__(self, r, u):
        self.r, self.u, self.src, self.calls = r, u, u.source, u.calls
        self.whole = u.facts.get("origin") in (None, "file")
        self.v = getattr(u, "values", None)
        self.name = {}
        for c in u.calls:
            self.name.setdefault(c.name, []).append(c)
        low = self.src
        self.plant = bool(re.search(r"(?i)\b(plc|scada|hmi|historian|modbus|opc|mqtt|mosquitto|bacnet|profinet|ethernet/ip|setpoint|pump|valve|boiler|turbine|tank|conveyor|compressor|rtu|vfd|sensor|actuator|telemetry|wincc|ignition|kepserver|codesys|twincat|plcnext|s7-?\d+)\b", low))

    def hit(self, rule, n, note="", names=(), once=None):
        line = n if isinstance(n, int) else n.line
        self.r.hit("SH-" + rule, line, scope(self.u, n) if not isinstance(n, int) else None, note, names, once=once)

    def text(self, c):
        """The words of a command as they are written."""
        u = self.u
        if u.lang == "powershell":
            n = c.node
            return re.sub(r"\s+", " ", u.source[n.pos:n.stop]) if getattr(n, "stop", 0) else c.name
        if u.lang == "batch":
            return c.node.text
        if u.lang == "tcl":
            return " ".join(w.raw for w in c.node.words)
        return " ".join([c.full if isinstance(c.full, str) else ""] + [getattr(a, "text", "") or "" for a in c.args])

    def value_text(self, c):
        """The words with the fixed values of variables filled in."""
        t = self.text(c)
        if self.u.lang == "unix":
            def fill(m):
                const = self.v.constants(m[1] or m[2])
                return const[0] if const else m[0]
            return re.sub(r"\$(?:\{(\w+)\}|(\w+))", fill, t)
        if self.u.lang == "powershell":
            def fill2(m):
                for r in self.v.rows(m[1].lower()):
                    if r[1] is not None and r[1].k == "Str" and r[1].value:
                        return r[1].value
                return m[0]
            return re.sub(r"\$(\w+)", fill2, t)
        if self.u.lang == "batch":
            return re.sub(r"%(\w+)%", lambda m: (re.search(r"(?im)^\s*set\s+\"?" + m[1] + r"=([^\"\n]*)", self.src) or [0, m[0]])[1], t)
        return t


def run(r, u, p):
    if u.body is None or u.lang == "text":
        if u.lang == "text":
            around(r, u)
        return
    x = Ctx(r, u)
    writes = []
    for c in x.calls:
        t = x.value_text(c)
        w = writing(x, c, t)
        if w:
            writes.append((c, t, w))
    for part in (writers, services, clocks, networks, values_, safety, reach, records):
        part(x, writes)


def around(r, u):
    x = Ctx.__new__(Ctx)
    x.r, x.u, x.src = r, u, u.source
    if u.dialect == "cron":
        for n, when, user, cmd in u.jobs:
            if re.search(r"(?i)(^|[;&|]\s*|sudo\s+|/sbin/|systemctl\s+)(shutdown|reboot|poweroff|init\s+[06])\b", cmd):
                x.r.hit("SH-SCD-06", n, None, cmd[:80])
            if re.search(r"(?i)\b(apt(-get)?\s+(-\w+\s+)*(dist-|full-)?upgrade|(yum|dnf)\s+(-\w+\s+)*(update|upgrade)|opkg\s+upgrade|docker(-compose|\s+compose)?\s+pull|pip3?\s+install\s+(-\w+\s+)*(-U|--upgrade)|unattended-upgrade|snap\s+refresh)\b", cmd):
                x.r.hit("SH-SCD-14", n, None, cmd[:80])


def writing(x, c, t):
    """What a command writes to a controller or device: a short text, or None."""
    n = c.name
    if n in ("mbpoll", "modpoll"):
        t2 = re.sub(r"\s-(?:[arctbdpsPlom])\s*[^\s-]\S*", " ", " " + t)
        return f"{n} writes registers" if len([w for w in t2.split()[1:] if not w.startswith("-") and not re.match(r"[<>|&]|\d>", w)]) > 1 else None
    if n in ("modbus", "modbus-cli", "modbus_client", "mbtget"):
        if n in ("modbus", "modbus-cli", "modbus_client") and re.search(r"(?i)\bwrite\b|\s-w\b|--write|\w+=\d", t) or n == "mbtget" and re.search(r"\s-w\d", t):
            return f"{n} writes registers"
        return None
    if n in WRITERS and n != "mosquitto_pub":
        return f"{n}"
    if n == "mosquitto_pub":
        m = re.search(r"-t\s*[\"']?([^\s\"']+)", t)
        if m and (TOPIC_WRITE.search(m[1]) or MOVES.search(m[1]) or SAFETY.search(m[1]) or BYPASS.search(m[1]) or RESETS.search(m[1])):
            return f"the topic {m[1]}"
        return None
    if n in ("python", "python3", "node", "java") or c.full and re.search(r"\.(py|js|jar)$", str(c.full)):
        m = re.search(r"(?i)[\w/.-]*(write|set)[-_]?(tag|reg|register|coil|plc|value|setpoint|node)[\w.-]*|[\w/.-]*(plc|modbus|opc|s7|tag)[-_]?(write|set)[\w.-]*", t)
        return m[0] if m else None
    if n in ("curl", "wget", "invoke-restmethod", "invoke-webrequest") and re.search(r"(?i)-X\s*[\"']?(POST|PUT)|--data|-d\s|--post-data|-Method\s+[\"']?(POST|PUT)", t):
        m = re.search(r"(?i)https?://\S*?(/(?:tag|tags|write|setpoint|cmd|command|output|relay|coil|do\d|control|plc|rpc|cgi-bin/\w*(?:set|write|do)\w*)\b[^\s\"']*)", t)
        return f"the address {m[1]}" if m else None
    if n in ("echo", "printf") and any(getattr(r_, "to", None) is not None and re.search(r"/dev/(tty(?:S|USB|ACM|AMA|RS485|O|mxc)\w*|modbus|i2c)|/sys/class/(gpio|pwm|leds/relay)|/sys/class/backlight0", look.pat(r_.to) if not isinstance(r_.to, str) else r_.to) for r_ in c.redirs):
        to = next(look.pat(r_.to) if not isinstance(r_.to, str) else r_.to for r_ in c.redirs)
        if re.search(r"(export|direction|edge)$", to) or to.startswith("/sys/") and not x.plant:
            return None
        return f"writes to {to}"
    if x.u.lang == "tcl" and n in ("send", "exp_send") and re.search(r"(?i)\b(write|set)\s+(tag|coil|register|output|setpoint)\b", t):
        return t[:50]
    return None


PAIRS = {"on": "off", "1": "0", "open": "close", "start": "stop", "true": "false", "run": "stop", "enable": "disable", "opened": "closed", "auto": "manual"}


def left_open(x, writes):
    """Something is switched on, and the line that switches it off is not reached when the script ends in between."""
    if x.u.lang != "unix" or re.search(r"(?m)\btrap\b", x.src):
        return
    said = [(c, [look.pat(a) for a in c.args]) for c, _, _ in writes]
    for i, (c, a) in enumerate(said):
        if not a or not isinstance(a[-1], str):
            continue
        off = PAIRS.get(a[-1].lower())
        end = next((d for d, b in said[i + 1:] if off and b and b[:-1] == a[:-1] and str(b[-1]).lower() == off and d.home is c.home), None)
        if end is not None and any(c.line < m.line < end.line and m.name not in ("echo", "printf", "sleep", ":") for m in x.calls):
            x.hit("ERR-10", c, f"line {end.line} is not reached when the script ends in between")
            return


def writers(x, writes):
    v = x.v
    left_open(x, writes)
    for c, t, w in writes:
        x.hit("SCD-01", c, w, once="SCD-01" + w)
        val = None
        words = c.args
        if c.name == "mosquitto_pub":
            val = c.value("-m", "--message")
        elif c.name in ("mbpoll", "modpoll"):
            val = c.plain()[-1] if len(c.plain()) > 1 else None
        elif words:
            val = words[-1]
        if x.u.lang == "unix" and val is not None and hasattr(val, "parts"):
            q = next((q for q in val.parts if q.k == "var"), None)
            if q is not None and v.of_var(q) & (look.STRONG | {look.PARAM}) and not re.search(r"\$\{?" + re.escape(q.name) + r"\}?\"?\s*(-(lt|gt|le|ge))|\(\(\s*[^)]*\b" + re.escape(q.name) + r"\b\s*[<>]", x.src):
                x.hit("SCD-02", c, f"{q.text} comes from: {', '.join(sorted(v.of_var(q) & (look.STRONG | {look.PARAM})))}", [q.name])
        elif x.u.lang == "powershell":
            val = next((a for k, a in getattr(c, "params", {}).items() if k in ("value", "val", "body") and a is not None), None)
            if val is not None and val.k == "Var" and v.of(val) & (look.STRONG | {look.PARAM}) and not re.search(r"(?i)\$" + re.escape(val.name) + r"\s+-(lt|gt|le|ge)\b|ValidateRange", x.src):
                x.hit("SCD-02", c, f"${val.name} has no limits", [val.name])
        elif x.u.lang == "batch" and c.args:
            q = next(iter(look.refs_in(c.args[-1])), None)
            if q is not None and q.kind in ("arg", "env") and not re.search(r"(?i)[%!~]" + re.escape(q.name) + r"[%!]?\"?\s+(lss|gtr|leq|geq)", x.src) and (q.kind == "arg" or re.search(r"(?i)set\s+/p\s+\"?" + re.escape(q.name) + r"=", x.src)):
                x.hit("SCD-02", c, f"{q.text} has no limits", [q.name])
        if c.name not in ("cansend",) and not look.asked(c.node) if x.u.lang == "unix" else not re.search(r"(?i)errorlevel|LASTEXITCODE|catch", x.src):
            rest = "\n".join(x.src.split("\n")[c.line - x.u.body.line + 1:c.line - x.u.body.line + 9])
            if not re.search(r"(?i)\bread|verify|check|mosquitto_sub|mbpoll(?![^\n]*\s\d+\s*$)|get-|snmpget|bacrp|state", rest) and not (x.u.lang == "unix" and v.errexit and c.name != "mosquitto_pub"):
                x.hit("SCD-03", c, w, once="SCD-03")
    for c in x.calls:
        t = x.value_text(c)
        m = LOADERS.search(t)
        if m and c.name not in ("echo", "printf", "write-host", "write-output", "grep", "apt-get", "apt", "rem", "command", "which", "log", "puts", "set", "test", "[", "pip", "pip3", "yum", "dnf", "opkg", "man", "title", "label", "send_user", "cp", "rm", "cat", "mkdir", "cd", "ls", "chmod") and re.match(r"(?i)[\w./\\:-]*" + re.escape(m[0].split()[0]), t.strip("\"'& ")):
            x.hit("SCD-04", c, m[0], once="SCD-04" + m[0].lower())


def services(x, writes):
    for c in x.calls:
        t = x.value_text(c)
        n = c.name
        act = None
        if n in ("systemctl", "service", "rc-service", "supervisorctl", "sv", "initctl", "docker", "podman", "docker-compose", "pm2", "snap") or c.full and re.search(r"/etc/(init|rc)\.d/", str(c.full)):
            m = re.search(r"\b(stop|restart|kill|disable|mask|down|force-reload|try-restart)\b", t)
            act = m[1] if m else None
        elif n in ("net", "sc"):
            m = re.match(r"(?i)\S+\s+(?:\\\\\S+\s+)?(stop|delete|pause)\b", t)
            act = m[1] if m else None
        elif n in ("stop-service", "restart-service", "stop-process", "suspend-service"):
            act = n.split("-")[0]
        elif n in ("taskkill", "killall", "pkill", "kill", "pskill", "stop-website", "iisreset", "stop-webapppool"):
            act = "end"
        if not act:
            continue
        rest = re.sub(r"(?i)^\S+", "", t)
        m = SERVICE.search(rest)
        if m and not re.search(r"(?i)systemctl\s+(is-|status|enable|start\b)", t) and not SAFETY.search(rest):
            x.hit("SCD-05", c, f"{act}: {m[0]}", once="SCD-05" + m[0].lower() + act)
    for c in x.calls:
        t = x.value_text(c)
        n = c.name
        off = n in ("reboot", "poweroff", "halt") or n == "shutdown" and not re.search(r"(?i)(^|\s)([/-]a|-c)(\s|$)", t) or n in ("restart-computer", "stop-computer") or n == "systemctl" and re.search(r"\b(reboot|poweroff|halt|kexec)\b", t) or n in ("init", "telinit") and re.search(r"\s[06]\b", t)
        if off and x.u.lang in ("unix", "powershell", "batch"):
            if x.u.lang == "unix" and x.u.facts.get("origin") in ("docker", "github", "gitlab"):
                continue
            person = asks_person(x, c)
            if not person:
                x.hit("SCD-06", c, t[:70], once="SCD-06")


def asks_person(x, c):
    """Whether a person is asked in front of a command."""
    rows = [re.sub(r"(^|\s)(#|rem\b|::).*", "", s) for s in x.src.split("\n")[:max(0, c.line - x.u.body.line + 1)]]
    near = "\n".join(rows[-25:])
    return bool(re.search(r"(?i)\bread\b\s+-?|Read-Host|PromptForChoice|\bchoice\b|set\s+/p|dialog\s|whiptail|zenity|-Confirm(?!:\$false)|yes/no|\[y/n\]", near))


def clocks(x, writes):
    for c in x.calls:
        t = x.text(c)
        n = c.name
        if n == "date" and x.u.lang == "unix" and (re.search(r"\s(-s|--set)\b", t) or re.fullmatch(r"date\s+(-u\s+)?\d{8,12}(\.\d\d)?", t)) or n in ("ntpdate", "rdate", "sntp") and not re.search(r"\s-q\b", t) or n == "timedatectl" and "set-time" in t or n == "ntpd" and re.search(r"\s-\w*[gq]", t) and "-q" in t or n == "chronyc" and "makestep" in t or n == "chronyd" and re.search(r"\s-q", t) or n == "w32tm" and re.search(r"(?i)/resync", t) and re.search(r"(?i)/force|/rediscover|/nowait", t) or n == "set-date" or n in ("date", "time") and x.u.lang == "batch" and re.search(r"\d", c.tail) and not re.search(r"(?i)/t", c.tail) or n == "net" and re.match(r"(?i)net\s+time\s+.*/set", t):
            if x.u.facts.get("origin") in ("docker", "github"):
                continue
            x.hit("SCD-07", c, t[:70], once="SCD-07")


def networks(x, writes):
    undo = bool(re.search(r"(?i)\btrap\b|rollback|revert|restore|at now|commit confirm|reload in|iptables-restore|netplan try|finally", x.src))
    for c in x.calls:
        t = x.value_text(c)
        n = c.name
        if x.u.facts.get("origin") in ("docker", "github", "gitlab", "travis"):
            break
        if not undo and x.whole and (n == "ip" and re.search(r"\b(addr|address|route|link|rule)\s+(add|del|delete|flush|replace|change|set)\b", t) and not re.search(r"\b(lo|can\d*|vcan\d*|docker\d*|veth\w*|dummy\d*|br-\w+|tun\d*|tap\d*|wg\d*|vlan\w*)\b", t) or n == "ifconfig" and re.search(r"\b(eth|en|wlan|wl)\w+\s+(\d+\.|down|netmask)", t) or n == "nmcli" and re.search(r"\b(con\w*|dev\w*)\s+(mod\w*|down|delete)\b", t) or n in ("new-netipaddress", "set-netipaddress", "remove-netipaddress", "new-netroute", "set-dnsclientserveraddress", "disable-netadapter", "remove-netroute") or n == "netsh" and re.search(r"(?i)interface\s+(ip|ipv4)\s+(set|add|delete)", t) or n == "route" and re.search(r"(?i)\s(add|delete|del|change)\b", t)):
            x.hit("SCD-08", c, t[:80], once="SCD-08")
        if n in ("nmap", "masscan", "zmap", "unicornscan", "arp-scan", "fping", "nbtscan", "plcscan", "angry") and re.search(r"/(8|16|2[0-4])\b|-iL|-g\b|\d-\d", t) and not (n == "nmap" and re.search(r"-T[01]\b|--scan-delay|--max-rate", t)):
            x.hit("SCD-12", c, t[:80])
        if n in ("vncserver", "x11vnc", "x0vncserver", "vino-server", "anydesk", "teamviewer", "ngrok", "cloudflared", "frpc", "rustdesk", "localtunnel", "lt") and not re.search(r"-kill|--help|--version", t) or n in ("apt-get", "apt", "yum", "dnf", "choco", "winget", "snap") and re.search(r"(?i)\b(install|add)\b", t) and re.search(r"(?i)\b(x11vnc|tightvnc\w*|tigervnc\w*|realvnc\w*|teamviewer\w*|anydesk|xrdp|ngrok|rustdesk|ultravnc|logmein|splashtop\w*)\b", t) or re.search(r"(?i)fDenyTSConnections", t) and re.search(r"(?i)(-Value\s+|/d\s+)[\"']?0\b", t) or n == "tailscale" and re.search(r"\bup\b", t) and "advertise-routes" in t:
            x.hit("SCD-13", c, t[:80], once="SCD-13" + n)
        job = x.u.facts.get("origin") in ("cron", "task", "unit") or re.search(r"(?i)(^|/)cron\.\w+/|nightly|autoupdate|auto-update|unattended", x.u.path)
        if job and (n in ("apt-get", "apt", "yum", "dnf", "opkg") and re.search(r"\b((dist-|full-)?upgrade|update)\b", t) and not (n in ("apt-get", "apt", "opkg") and not re.search(r"upgrade", t)) or n in ("install-windowsupdate", "wuauclt", "usoclient") or n in ("docker", "docker-compose") and re.search(r"\bpull\b", t)):
            x.hit("SCD-14", c, t[:80], once="SCD-14")


DEVICE_READ = r"mosquitto_sub|mbpoll|modpoll|snmpget|snmpwalk|bacrp|i2cget|read_plc|plctag|modbus|opcua|mbtget|/dev/tty|ipmitool"


def values_(x, writes):
    v = x.v
    if x.u.lang == "unix":
        for name, rows in v.sets.items():
            for node, value, how, home, extra in rows:
                if how != "set" or value is None or len(value.parts) != 1 or value.parts[0].k != "cmd":
                    continue
                t = look.block_text(value.parts[0].body)
                if not re.search(DEVICE_READ, t):
                    continue
                if not v.checked(name) and not look.asked(node.up) and not v.errexit:
                    use = next((c for c in x.calls if c.line > node.line and c.name in ("curl", "mosquitto_pub", "sqlite3", "mysql", "psql", "influx", "echo", "logger", "printf", "sqlcmd") and re.search(r"\$\{?" + re.escape(name) + r"\b", x.text(c)) and (c.name not in ("echo", "printf") or any(getattr(r_, "op", "") in (">>", ">") for r_ in c.redirs))), None)
                    if use is not None:
                        x.hit("SCD-09", node, f"{name} goes on in line {use.line}, also when the read gave nothing", [name], once="SCD-09" + name)
                if re.search(r"\|\s*(awk|cut|sed|tr|head|tail)\b", t) and not re.search(r"\$\{?" + re.escape(name) + r"\}?\"?\s*(=~|\|\s*grep)|case\s+\"?\$\{?" + re.escape(name), x.src):
                    x.hit("SCD-10", node, f"{name}=$({t[:60]})", [name], once="SCD-10")
        for n in x.u.body.walk():
            if n.k in ("arith", "Arith") and x.plant and re.search(r"(\*|/)\s*10{1,4}\b|<<\s*(8|16)|>>\s*8|-\s*(4096|819|6242|32768|65536)\b", n.text) and re.search(r"(?i)reg|raw|val|temp|press|flow|level|adc|word|hi|lo", n.text) and re.search(DEVICE_READ, x.src):
                row = "\n".join(x.u.lines[max(0, n.line - 4):n.line])
                if "#" not in row:
                    x.hit("SCD-11", n, f"(({n.text.strip()[:50]}))", once="SCD-11")
        for n in x.u.body.walk():
            if n.k == "While" and re.search(r"^\s*(true|:|\[ 1 \])", look.block_text(n.cond)):
                body = [c for c in x.calls if any(up is n.body for up in ups(c.node))]
                dev = next((c for c in body if c.name in ("mbpoll", "modpoll", "snmpget", "snmpwalk", "bacrp", "i2cget", "mbtget")), None)
                slow = next((c for c in body if c.name in ("sleep", "usleep", "read", "timeout")), None)
                if dev is not None and (slow is None or slow.name == "sleep" and slow.args and re.fullmatch(r"0?\.0?\d+", look.pat(slow.args[0]))):
                    x.hit("SCD-12", dev, "asked again without a pause")
    # logins that come with the device
    for c in x.calls:
        t = x.value_text(c)
        m = re.search(r"(?i)(?:-u|--user|-U|-l|/user:|--username|-u\s)\s*[\"']?(\w+)[\"']?\s+(?:-p|-P|-a|--password|-pw|/pass(?:word)?:)\s*[\"']?([\w!@#]*)[\"']?", t) or re.search(r"(?i)(?:-u\s*[\"']?|://)(\w+):([\w!@#]*)(?:@|[\"']?(?:\s|$))", t)
        if m and (m[1].lower(), m[2].lower()) in DEFAULTS and not re.search(r"(?i)localhost|127\.0\.0\.1", t) and c.name not in ("echo", "docker", "useradd"):
            x.hit("SCD-19", c, f"the login {m[1]}")
        if c.name in ("mosquitto_pub", "mosquitto_sub") and not re.search(r"--cafile|--capath|--cert|--psk|--tls|-p\s*8883|(^|\s)-L\s*[\"']?mqtts:|--unix", t):
            host = re.search(r"(?:-h|--host)\s*[\"']?([^\s\"']+)", t)
            if host and not re.match(r"localhost|127\.|::1", host[1]):
                x.hit("SCD-20", c, f"MQTT to {host[1]} without TLS", once="SCD-20mqtt")
        if c.name in ("snmpget", "snmpset", "snmpwalk", "snmpbulkwalk", "snmptrap") and re.search(r"-v\s*(1|2c)\b", t):
            x.hit("SCD-20", c, "SNMP v1 or v2c", once="SCD-20snmp")
        if re.search(r"(?i)security(mode|policy)?[= :]+[\"']?none\b", t) and re.search(r"(?i)opc", t):
            x.hit("SCD-20", c, "OPC UA without protection", once="SCD-20opc")
    if x.whole and re.search(r"(?i)backup", x.u.path + x.src[:600]) and x.plant:
        for c in x.calls:
            t = x.value_text(c)
            if (c.name in ("copy", "xcopy", "robocopy", "copy-item", "compress-archive", "scp", "rsync", "cp", "tar", "7z", "tftp", "curl", "backup-sqldatabase", "sqlcmd")) and re.search(r"(?i)" + SERVICE.pattern[4:], t) and not re.search(r"(?i)sha256|Get-FileHash|fc\s+/b|\bcmp\b|\bdiff\b|\bcomp\b|Test-Path|errorlevel|-s\s+\"?\$|\.Length|Compare-Object|gzip -t|tar\s+-?t|verify|%~z", x.src):
                x.hit("SCD-16", c, t[:80], once="SCD-16")
                break


def safety(x, writes):
    """Always findings: only the functional safety person can decide otherwise."""
    writer = {id(c.node): (c, w) for c, t, w in writes}
    for c in x.calls:
        t = x.value_text(c)
        n = c.name
        if n in ("echo", "write-host", "write-output", "printf", "log", "puts", "send_user", "logger", "title", "rem", "write-verbose", "write-log", "write-warning", "grep", "set", "cd", "mkdir", "md", "test", "[", "ls", "dir", "cat", "read", "select-string", "findstr", "type", "find") and id(c.node) not in writer:
            continue
        is_write = id(c.node) in writer
        s, b, r = SAFETY.search(t), BYPASS.search(t), RESETS.search(t)
        remote = n in ("ssh", "scp", "sftp", "curl", "wget", "ping", "telnet", "spawn", "invoke-command", "invoke-restmethod", "invoke-webrequest", "copy", "xcopy", "robocopy", "copy-item", "net", "sc", "systemctl", "service", "restart-service", "stop-service", "snmpget", "rsync", "ftp", "tftp", "plink", "nc", "cp", "del", "remove-item", "rm", "start-process", "taskkill", "send") or is_write or n in ("mbpoll", "modpoll", "mosquitto_sub")
        if s and remote and (x.plant or is_write or len(s[0]) > 4) and not re.search(r"(?i)analysis|assist|basis|thesis|genesis|oasis|persis", t[max(0, s.start() - 4):s.end() + 4]):
            if len(s[0]) <= 4 and not re.search(r"(?i)[-_/.@\\\"' ]" + re.escape(s[0]) + r"([-_/.:\\\"' \d]|$)", " " + t):
                pass
            else:
                x.hit("SAF-01", c, f"{s[0]}: {t[:70]}")
        if b and is_write:
            x.hit("SAF-02", c, f"{b[0]}: {t[:70]}")
        if r and is_write:
            x.hit("SAF-03", c, f"{r[0]}: {t[:70]}")
        m = MOVES.search(t)
        if m and is_write:
            x.hit("SAF-07", c, f"{m[0]}: {t[:70]}")
    # a limit that stops the machine
    if x.u.lang not in ("unix", "powershell", "batch", "tcl"):
        return
    for n in x.u.body.walk():
        if n.k != "If":
            continue
        cond = cond_text(x, n)
        if not re.search(r"(?i)(-gt|-ge|-lt|-le|[<>]|gtr|geq|lss|leq)", cond) or not re.search(r"(?i)temp|press|level|speed|rpm|flow|vibration|gas|current|voltage|torque|tank|boiler|limit|max|co2?\b|ch4|h2s", cond):
            continue
        mine = [(c, t, w) for c, t, w in writes if any(up is n for up in ups(c.node))]
        stop = next((c for c, t, w in mine if re.search(r"(?i)stop|off|close|trip|shut|\b0\b|disable", t)), None)
        if stop is not None:
            x.hit("SAF-04", n, f"{cond[:60]} stops the machine in line {stop.line}")
            if x.u.lang == "unix":
                q = next((q for q in re.findall(r"\$\{?(\w+)", cond) if any(re.search(DEVICE_READ, look.block_text(p.body)) for node, value, how, *_ in x.v.sets.get(q, ()) if value is not None for p in value.parts if p.k == "cmd")), None)
                if q and not x.v.checked(q) and not x.v.errexit:
                    x.hit("SAF-05", n, f"without a value for {q} the condition is not true, and the machine runs on", [q])


def cond_text(x, n):
    if x.u.lang == "unix":
        return " ".join(look.block_text(c) for c, _ in n.arms)
    if x.u.lang == "powershell":
        return " ".join(x.u.source[c.pos:c.stop] for c, _ in n.arms if c is not None and getattr(c, "stop", 0))
    if x.u.lang == "batch":
        return n.cond.raw
    return ""


AI = re.compile(r"(?i)\b(openai|api\.openai\.com|anthropic|claude|gpt-?\d|chatgpt|ollama|llama|langchain|copilot|gemini|generativelanguage|mistral|huggingface|bedrock|function_call|tool_calls?|mcp)\b")


def reach(x, writes):
    acts = [c for c, t, w in writes] + [c for c in x.calls if c.name in ("systemctl", "stop-service", "restart-service", "reboot", "gpioset") and re.search(SERVICE, x.text(c))]
    m = AI.search(re.sub(r"(?m)^\s*(#|rem\b|::).*$", "", x.src))
    if acts and m:
        x.hit("SAF-08", acts[0], f"{m[0]} is used in the same script", once="SAF-08")
    elif acts and x.u.lang == "unix":
        hook = next((c for c, t, w in writes if any(x.v.of(a) & {look.WEB, look.NET} for a in c.args if hasattr(a, "parts"))), None)
        if hook is not None:
            x.hit("SAF-08", hook, "values from the network or a web request reach the plant", once="SAF-08")


def records(x, writes):
    if not x.whole:
        return
    strong = [c for c, t, w in writes]
    if strong and not re.search(r"(?i)\blogger\b|Write-EventLog|New-WinEvent|syslog|>>|Add-Content|Out-File[^\n]*-Append|Start-Transcript|\blog\w*\s*\(|\btee\s+-a|log_file|eventcreate|exec\s*>\s*>?\(", x.src):
        x.hit("SCD-15", strong[0], f"{len(strong)} writes, and nothing is written down", once="SCD-15")
    dog = re.search(r"(?i)watchdog|alarm|alert|notify|pager|sms", x.u.path.rsplit("/", 1)[-1])
    if dog and (dog[0].lower() in ("watchdog", "alarm") or x.plant) and (x.plant or any(c.name in ("mail", "sendmail", "send-mailmessage", "mosquitto_pub", "curl", "msmtp") for c in x.calls)) and not re.search(r"(?i)heartbeat|alive|systemd-notify|sd_notify|WATCHDOG=1|healthcheck|hc-ping|/dev/watchdog|life", x.src):
        x.hit("SCD-17", 1, f"{dog[0]} in the name", once="SCD-17")
