#!/usr/bin/env python3
"""List every place outside data enters or leaves the scripts of a project, who starts each script, and what checks are visible there.

  python3 interfaces.py TARGET [--out interfaces.json]

Covers arguments, typed input, environment, files, network, web requests, brokers, controllers, serial and bus, databases, mail, registry,
other programs and scripts, disks and devices, timers, services, containers, pipelines, USB rules, remote logins, and the ICS, OT and IoT
protocols that the commands speak. "Checks" are what the source shows. Only a test shows what really happens.
Exit codes: 0 = done, 2 = error.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import look             # noqa: E402
import scan             # noqa: E402
import shfiles          # noqa: E402

COMMANDS = {
    "network client": "curl wget invoke-webrequest invoke-restmethod iwr irm start-bitstransfer lynx aria2c certutil bitsadmin http https telnet ftp tftp sftp scp rsync nc ncat netcat socat git docker podman apt-get apt yum dnf opkg apk pip pip3 npm install-module test-netconnection",
    "remote login": "ssh sshpass autossh plink pscp winscp psexec new-pssession enter-pssession invoke-command winrs rsh rlogin mstsc xfreerdp",
    "network server": "sshd nginx httpd lighttpd telnetd dropbear uhttpd vsftpd inetd xinetd iperf3",
    "message": "mosquitto_sub mosquitto_pub mqtt amqp-publish amqp-consume kafka-console-consumer.sh nats redis-cli",
    "plant value": "mbpoll modpoll mbtget mbget snmpget snmpwalk snmpbulkwalk snmpset bacrp bacwp bacwi bacepics opcua-client uaread uawrite uacall plctag tagread tagwrite cip-write s7write s7read get-opctag set-opctag read-plctag write-plctag get-s7 write-s7 knxtool ipmitool sensors",
    "serial or bus": "stty minicom screen picocom cu candump cansend cangen canplayer i2cget i2cset i2cdump spidev_test gpioget gpioset gpiomon ethercat mode",
    "database": "sqlite3 mysql mysqldump mariadb psql pg_dump pg_restore sqlcmd osql isql bcp influx influxd mongo mongosh mongodump invoke-sqlcmd backup-sqldatabase restore-sqldatabase",
    "mail": "mail mailx sendmail mutt msmtp send-mailmessage swaks blat",
    "registry": "reg get-itemproperty set-itemproperty new-itemproperty remove-itemproperty regedit uci nvram fw_setenv fw_printenv",
    "service": "systemctl service sc net start-service stop-service restart-service set-service new-service rc-service initctl supervisorctl schtasks register-scheduledtask crontab at",
    "started program": "eval exec sh bash dash zsh ksh cmd cmd.exe powershell pwsh python python3 perl ruby node java php start start-process invoke-expression iex xargs parallel nohup spawn invoke-item cscript wscript osascript rundll32 msiexec",
    "disk or device": "dd mount umount mkfs fdisk parted format diskpart flashcp flash_erase nandwrite mtd sysupgrade fwupdate insmod modprobe rmmod hdparm wipefs losetup",
    "clock": "ntpdate date hwclock timedatectl chronyc w32tm set-date",
    "network setting": "ip ifconfig route iptables ip6tables nft ufw firewall-cmd netsh set-netfirewallprofile new-netfirewallrule new-netipaddress sysctl brctl bridge tc wg openvpn",
    "account or right": "useradd usermod passwd chpasswd adduser net1 new-localuser add-localgroupmember set-aduser new-aduser icacls set-acl chown chmod setfacl visudo setcap",
}
KIND = {c: k for k, names in COMMANDS.items() for c in names.split()}
READS = {"read": "operator input", "read-host": "operator input", "choice": "operator input", "set": None, "dialog": "operator input", "whiptail": "operator input", "zenity": "operator input"}
TAINT = {look.ARGS: "command line", look.HAND: "operator input", look.FILE: "file", look.NET: "network", look.WEB: "web address", look.TAG: "plant value", look.BUILD: "build pipeline"}
STARTED = {"cron": "timer", "unit": "service", "docker": "container", "make": "build", "github": "build pipeline", "gitlab": "build pipeline", "azure": "build pipeline", "travis": "build pipeline", "jenkins": "build pipeline", "circle": "build pipeline", "task": "scheduled task", "udev": "plugged-in device", "sudoers": "sudo", "inittab": "start of the system", "spec": "package", "ansible": "remote login",
           "compose": "container", "k8s": "container", "ssh": "remote login", "uboot": "start of the system", "cloud": "start of the system"}
PROTOCOLS = {"modbus-tcp": (502, r"modbus|\bmbpoll|\bmodpoll|\bmbtget|modbus-tcp"), "modbus-rtu": (0, r"(mbpoll|modpoll)[^\n]*(-m rtu|/dev/tty|COM\d)|modbus\w*rtu"), "ethernet-ip-cip": (44818, r"ethernetip|enip|\bcip-|plctag|libplctag|pylogix|rslinx"), "s7comm": (0, r"\bs7(read|write|comm|plus)?\b|snap7|sharp7|libnodave"), "dnp3": (20000, r"dnp3"), "iec-60870-5-104": (2404, r"iec-?(60870|104)|lib60870"), "iec-61850-mms": (0, r"iec-?61850"),
             "bacnet": (47808, r"bacnet|\bbacrp|\bbacwp|\bbacwi|\bbacepics"), "opc-ua": (4840, r"opc[._-]?ua|\bua(read|write|browse|subscribe)\b|opc\.tcp"), "opc-classic": (135, r"opcda|opc[._-]?classic|opcenum"), "mqtt": (1883, r"mosquitto|\bmqtt"), "canopen": (0, r"canopen"), "can-j1939": (0, r"\bcansend|\bcandump|j1939|\bcan0\b|slcan"), "knx": (3671, r"\bknx"), "dlms-cosem": (4059, r"dlms|cosem"), "beckhoff-ads": (48898, r"twincat|\bads[._-]?(read|write|route)|tcads"),
             "omron-fins": (9600, r"\bfins\b|omron"), "mitsubishi-slmp": (5007, r"melsec|slmp"), "profinet": (0, r"profinet|\bpn[-_]?dcp"), "ethercat": (0, r"\bethercat\b"), "http": (80, r"\bcurl\b|\bwget\b|https?://|invoke-(webrequest|restmethod)"), "snmp": (161, r"\bsnmp"), "ssh": (22, r"\bssh\b|\bscp\b|\bsftp\b|\bplink\b"), "telnet": (23, r"\btelnet"), "ftp": (0, r"\bftp://|\bl?ftp\b|ftpput|ftpget"), "tftp": (69, r"\btftp"),
             "ntp": (123, r"ntpdate|chrony|\bntpd?\b|w32tm"), "syslog": (514, r"\blogger\b|syslog"), "smb": (445, r"mount[^\n]*cifs|smbclient|net use|\\\\\\\\[\w.-]+\\"), "smtp": (25, r"sendmail|mailx|send-mailmessage|smtp"), "ldap": (389, r"ldapsearch|ldap://|get-ad(user|computer|group)"), "winrm": (5985, r"pssession|invoke-command[^\n]*-computername|winrs|winrm"), "wmi": (0, r"get-wmiobject|get-ciminstance|\bwmic\b"), "i2c": (0, r"\bi2c(get|set|dump|detect)|/dev/i2c"),
             "gpio": (0, r"\bgpio(get|set|mon)|/sys/class/gpio|raspi-gpio|pinctrl"), "serial": (0, r"/dev/tty(S|USB|ACM|AMA|XR)|\bstty\b|\bCOM\d+:|SerialPort"), "ipmi": (623, r"ipmitool"), "vnc": (5900, r"\bvnc")}
CHECKED = {"command line", "operator input", "file", "network", "network client", "web address", "plant value", "message", "build pipeline", "serial or bus"}
OTHERS = {"python": "Python", "python3": "Python", "python2": "Python", "py": "Python", "java": "Java", "javaw": "Java", "node": "JavaScript", "npm": "JavaScript", "npx": "JavaScript", "ts-node": "TypeScript", "gcc": "C", "cc": "C", "g++": "C++", "make": "C", "cmake": "C++", "dotnet": "C# or .NET", "msbuild": "C# or .NET", "csc": "C#", "cscript": "VBScript", "wscript": "VBScript", "sqlcmd": "SQL", "psql": "SQL", "mysql": "SQL", "sqlite3": "SQL", "osql": "SQL", "perl": "Perl", "ruby": "Ruby", "php": "PHP", "go": "Go", "cargo": "Rust", "lua": "Lua", "awk": "awk", "gawk": "awk"}


def read(root):
    """(Project, units) with every value followed, as the scan sees it."""
    found = shfiles.read(os.path.abspath(root))[1]
    return scan.prepare(found.units, found.problems), found.units


def where(u, n):
    m = look.scope(u, n)
    return m.scope if m is not None else "<file>"


def checks(u, kind, text):
    out = {}
    if kind in CHECKED:
        out["length, range or form compared"] = bool(re.search(r"(?i)\[\[?\s[^\]]*(=~|-(lt|gt|le|ge|eq))|\bcase\b.*\bin\b|\bgrep -\w*q|\bexpr\b|Validate(Range|Pattern|Set|Length|Script)|-(match|notmatch|lt|gt|le|ge|in)\b|TryParse|\b(gtr|lss|geq|leq)\b|findstr\s+/r|string is |regexp ", text))
    if kind in ("network", "network client", "message", "serial or bus", "plant value", "remote login"):
        out["time limit in this file"] = bool(re.search(r"(?i)--max-time|\s-m\s?\d|--connect-timeout|--timeout|-TimeoutSec|ConnectTimeout|\btimeout\s+(-\w+\s+)*\d|set timeout \d|\s-W\s?\d|\s-w\s?\d", text))
    if kind in ("network", "network client", "message"):
        out["encryption in this file"] = bool(re.search(r"(?i)https://|--cafile|--capath|\bssh\b|\bscp\b|sftp|mqtts|:8883|--tls|openssl|gpg", text))
    return out


def survey(root, ready=None):
    project, units = ready or read(root)
    rows, protocols, foreign = [], {}, []
    for u in units:
        if look.is_test(u.path):
            continue
        origin = u.facts.get("origin")
        first = getattr(u, "first", 1)
        text = u.source

        def add(kind, line, through, scope="<file>"):
            rows.append({"file": u.path, "line": line, "function": scope, "kind": kind, "through": through, "checks": checks(u, kind, text)})
        if origin in STARTED and u.body is not None:
            add(STARTED[origin], first, (u.facts.get("when") or u.facts.get("target") or origin or "") + (f" as {u.facts['user']}" if u.facts.get("user") else ""))
        if u.body is None or u.lang == "text":
            continue
        for c in u.calls:
            name = c.name if isinstance(c.name, str) else ""
            scope = where(u, c.node)
            kind = KIND.get(name) or READS.get(name)
            if name == "set" and u.lang == "batch" and re.match(r"(?i)\s*/p", c.tail):
                kind = "operator input" if "<" not in c.node.text else "file"
            if name in ("nc", "ncat", "netcat", "socat") and re.search(r"\s-\w*l|LISTEN", " " + c.text if isinstance(c.text, str) else ""):
                kind = "network server"
            if name == "date" and not re.search(r"\s(-s|--set)\b", c.text if isinstance(c.text, str) else "") or name in ("start", "set-content") and u.lang == "tcl":
                kind = None
            if kind:
                add(kind, c.line, name, scope)
            if name in OTHERS:
                foreign.append({"file": u.path, "line": c.line, "function": scope, "calls_into": f"{OTHERS[name]} through {name}"})
            script = next((w for w in [c.full] + [look.pat(a) for a in c.args[:4]] if isinstance(w, str) and re.search(r"(?i)\.(sh|bash|ps1|psm1|bat|cmd|tcl|exp|py|js|vbs|jar)$", w)), None)
            if script and not kind:
                add("started program", c.line, re.split(r"[/\\]", script)[-1], scope)
        v = getattr(u, "values", None)
        if u.lang == "unix" and v is not None:
            for n in u.body.walk():
                if n.k == "var" and n.name:
                    for s in v.of_var(n) & set(TAINT):
                        add(TAINT[s], n.line, "$" + n.name, where(u, n))
        elif u.lang == "powershell" and v is not None:
            for n in u.body.walk():
                if n.k == "Var":
                    for s in v.of(n) & set(TAINT):
                        add(TAINT[s], n.line, "$" + n.name, where(u, n))
        elif u.lang == "batch":
            for m in re.finditer(r"%~?\w*?([1-9*])(?!\w*%)", text):
                add("command line", first + text.count("\n", 0, m.start()), m[0])
        elif u.lang == "tcl":
            for m in re.finditer(r"\$argv\b|\bargv\b", text):
                add("command line", first + text.count("\n", 0, m.start()), "argv")
        for name, (port, pattern) in PROTOCOLS.items():
            if re.search(pattern, text, re.I) or port > 200 and re.search(rf"(?i)(?:port\w*\W{{0,12}}|:|\s-p\s?){port}\b", text):
                protocols.setdefault(name, [])
                if u.path not in protocols[name]:
                    protocols[name].append(u.path)
    seen, out = set(), []
    for r in rows:
        key = (r["file"], r["function"], r["kind"], r["through"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    once = {(f["file"], f["function"], f["calls_into"]): f for f in reversed(foreign)}
    return {"interfaces": out, "protocols": {k: v[:10] for k, v in sorted(protocols.items())}, "other_languages": sorted(once.values(), key=lambda f: (f["file"], f["line"])),
            "started_by": {k: sorted(set(v)) for k, v in sorted(project.started.items())}}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--out")
    a = ap.parse_args()
    if not os.path.exists(a.target):
        print(f"Error: no such path: {a.target}", file=sys.stderr)
        return 2
    r = survey(a.target)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    for x in r["interfaces"]:
        no = [k for k, v in x["checks"].items() if not v]
        print(f"{x['kind']:<20} {x['file']}:{x['line']} {x['function']}  via {x['through']}" + (f"  NOT SEEN: {', '.join(no)}" if no else ""))
    for k, v in r["protocols"].items():
        print(f"protocol {k}: {', '.join(v[:4])}")
    for k, v in r["started_by"].items():
        print(f"{k} is started by {', '.join(v[:4])}")
    for x in r["other_languages"]:
        print(f"calls {x['calls_into']}: {x['file']}:{x['line']} {x['function']}")
    print(f"{len(r['interfaces'])} interfaces, {len(r['protocols'])} protocols, {len(r['other_languages'])} links to other languages. None were run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
