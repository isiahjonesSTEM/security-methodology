"""One step of a proof: builds a private computer around itself, runs the proof function in it, and writes down what happened.
prove.py starts this file; nobody else has to. On Linux the private computer has its own files, network, processes and devices:
the programs of this computer can be read there, everything else is empty and gone afterwards."""
import ctypes
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback

libc = ctypes.CDLL(None, use_errno=True) if sys.platform.startswith("linux") else None
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 1, 2, 4, 32, 4096, 16384, 1 << 18
FROM_ETC = ("alternatives", "ld.so.cache", "ld.so.conf", "ld.so.conf.d", "ssl", "pki", "services", "protocols", "localtime", "terminfo", "ca-certificates", "crypto-policies", "fonts")
DEVICES = ("null", "zero", "full", "random", "urandom", "tty")
LETTER = "Z:"


class NoFence(Exception):
    pass


# ---------- the private computer ----------
def mount(what, where, kind=None, flags=0, options=None):
    if libc.mount(what.encode(), where.encode(), kind and kind.encode(), ctypes.c_ulong(flags), options and options.encode()):
        raise NoFence(f"mount {where}: {os.strerror(ctypes.get_errno())}")


class Attr(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("put", "clear", "spread", "user")]


def read_only(path):
    """Make a mount and all mounts below it read-only."""
    a = Attr(1, 0, 0, 0)
    if libc.syscall(442, -100, path.encode(), 0x8000, ctypes.byref(a), ctypes.sizeof(a)) == 0:
        return
    here = os.path.realpath(path)                           # a kernel before 5.12: one mount after the other
    with open("/proc/self/mountinfo") as fh:
        rows = [r.split() for r in fh]
    for r in rows:
        place = re.sub(r"\\(\d{3})", lambda m: chr(int(m[1], 8)), r[4])
        if place == here or place.startswith(here + "/"):
            keep = sum(v for k, v in {"nosuid": 2, "nodev": 4, "noexec": 8, "noatime": 1024, "nodiratime": 2048, "relatime": 1 << 21}.items() if k in r[5].split(","))
            mount("none", place, None, MS_REMOUNT | MS_BIND | MS_RDONLY | keep)


def show(root, source, target=None, write=False):
    """A file or folder of the real computer at the same place of the private one, to be read only."""
    source = os.path.realpath(source) if target else source
    place = root + (target or source)
    if os.path.isdir(source):
        os.makedirs(place, exist_ok=True)
    else:
        os.makedirs(os.path.dirname(place), exist_ok=True)
        if not os.path.exists(place):
            open(place, "w").close()
    mount(source, place, None, MS_BIND | (MS_REC if os.path.isdir(source) else 0))
    if not write:
        read_only(place)


def put(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, mode)


def private_computer(job):
    """A root of its own in memory. Raises NoFence when a part of it cannot be made, and then nothing is run."""
    os.umask(0o022)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    mount("none", "/", None, MS_REC | MS_PRIVATE)
    root = job["folder"] + "/root"
    os.makedirs(root, exist_ok=True)
    mount("tmpfs", root, "tmpfs", MS_NOSUID | MS_NODEV, "size=1g,mode=755")
    for n in ("bin", "sbin", "lib", "lib32", "lib64", "libx32"):
        if os.path.islink("/" + n):
            os.symlink(os.readlink("/" + n), root + "/" + n)
        elif os.path.isdir("/" + n):
            show(root, "/" + n)
    show(root, "/usr")
    for p in job["programs"]:
        if not p.startswith(("/usr/", "/bin/", "/sbin/", "/lib")):
            show(root, p)
    for n in FROM_ETC:
        if os.path.exists("/etc/" + n):
            show(root, "/etc/" + n, "/etc/" + n)
    for n in ("tmp", "var/tmp", "var/log", "var/run", "run/lock", "home/operator", "root", "dev/pts", "dev/shm", "proc", "sys", "mnt", "media", "opt", "srv", "work"):
        os.makedirs(f"{root}/{n}", exist_ok=True)
    os.chmod(root + "/tmp", 0o1777)
    put(root + "/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\noperator:x:1000:1000::/home/operator:/bin/sh\n")
    put(root + "/etc/group", "root:x:0:\nnogroup:x:65534:\noperator:x:1000:\n")
    put(root + "/etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\nservices: files\n")
    put(root + "/etc/hosts", "127.0.0.1 localhost proof\n::1 localhost\n")
    put(root + "/etc/hostname", "proof\n")
    socket.sethostname("proof")
    for n in DEVICES:
        if os.path.exists("/dev/" + n):
            open(f"{root}/dev/{n}", "w").close()
            mount("/dev/" + n, f"{root}/dev/{n}", None, MS_BIND)
    mount("devpts", root + "/dev/pts", "devpts", MS_NOSUID, "newinstance,ptmxmode=0666")
    os.symlink("pts/ptmx", root + "/dev/ptmx")
    for n, t in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")):
        os.symlink(t, f"{root}/dev/{n}")
    mount("proc", root + "/proc", "proc", MS_NOSUID)
    read_only(root + "/proc")
    os.makedirs(root + "/proof/bin")
    show(root, job["code"], "/proof/code")
    show(root, job["proofs"], "/proof/kit")
    for n in ("marks", "calls", "result"):                      # files that a script cannot take away, because something is mounted on them
        show(root, os.path.join(job["folder"], n), "/proof/" + n, write=True)
    for n in os.listdir(job["folder"]):                          # the marks, and how a script is started
        if n.endswith((".sh", ".ps1", ".tcl")):
            shutil.copy(os.path.join(job["folder"], n), root + "/proof/" + n)
    if job.get("wine"):
        show(root, job["wine"], "/proof/windows")
    os.makedirs(root + "/old")
    os.chdir(root)
    if libc.syscall({"x86_64": 155, "aarch64": 41, "armv7l": 218, "i686": 217, "ppc64le": 203, "s390x": 217, "riscv64": 41}.get(os.uname().machine, 155), b".", b"old"):
        raise NoFence(f"pivot_root: {os.strerror(ctypes.get_errno())}")
    os.chroot(".")
    os.chdir("/")
    if libc.umount2(b"/old", 2):
        raise NoFence("the real files stay visible")
    os.rmdir("/old")
    layer("/usr/bin")
    layer("/usr/sbin")
    if job.get("wine"):
        layer("/proof/windows")
    check()


def layer(path):
    """A folder that can be changed without changing what is below it."""
    if os.path.islink(path) or not os.path.isdir(path):
        return
    up = "/proof/layer" + path
    os.makedirs(up + "/up", exist_ok=True)
    os.makedirs(up + "/work", exist_ok=True)
    mount("overlay", path, "overlay", 0, f"lowerdir={path},upperdir={up}/up,workdir={up}/work,userxattr")


def check():
    """Look from inside whether the fence is closed. One hole, and nothing is run."""
    for path in ("/usr/lib/proof-try", "/proof/code/proof-try", "/proof/kit/proof-try", "/proc/sys/kernel/hostname"):
        try:
            with open(path, "a"):
                pass
        except OSError:
            continue
        raise NoFence(f"{path} can be written")
    with open("/proc/net/route") as fh:
        if len(fh.read().strip().split("\n")) > 1:
            raise NoFence("there is a way into a network")
    left = [d for d in os.listdir("/dev") if d not in DEVICES + ("pts", "ptmx", "shm", "fd", "stdin", "stdout", "stderr")]
    if left or os.path.exists("/old"):
        raise NoFence("parts of the real computer are visible")
    with open("/proc/self/mountinfo") as fh:
        for r in fh:
            p = r.split()
            if "rw" in p[5].split(",") and p[p.index("-") + 1] not in ("tmpfs", "overlay", "proc", "devpts", "devtmpfs") and p[4] not in ("/proof/marks", "/proof/calls", "/proof/result") and not p[4].startswith("/dev/"):
                raise NoFence(f"{p[4]} can be written")


# ---------- what a proof can use ----------
class Result:
    """What one run gave: out, err, code, and late when it had to be stopped."""
    def __init__(self, out, err, code, late):
        self.out, self.err, self.code, self.late = out, err, code, late
        self.text = out + err

    def __repr__(self):
        return f"code {self.code}{' (stopped, no answer in time)' if self.late else ''}, out {self.out[-300:]!r}, err {self.err[-300:]!r}"


SUDO = r"""while [ $# -gt 0 ]; do case $1 in -u|-g|-p|-C|-h|-U) shift 2;; --) shift; break;; -*) shift;; *=*) export "$1"; shift;; *) break;; esac; done
[ $# -eq 0 ] || exec "$@"
"""
SU = r"""c=; u=; while [ $# -gt 0 ]; do case $1 in -c|--command) c=$2; shift 2;; -s|--shell|-g|-G) shift 2;; *) shift;; esac; done
[ -z "$c" ] || exec sh -c "$c"
"""
ALWAYS = {n: {} for n in "reboot shutdown poweroff halt init telinit systemctl service rc-service rc-update initctl update-rc.d chkconfig insmod rmmod modprobe apt apt-get aptitude yum dnf zypper opkg apk snap docker podman kubectl ssh scp sftp ssh-copy-id mail mailx sendmail logger wall crontab at iptables ip6tables nft ufw firewall-cmd timedatectl hwclock ntpdate chronyc fw_setenv fw_printenv flashcp flash_erase nandwrite sysupgrade mtd".split()}
ALWAYS.update({"sudo": {"do": SUDO}, "doas": {"do": SUDO}, "su": {"do": SU}, "runuser": {"do": SU}})
# deleting with everything below, and writing over disks: written down, never done, also not on the private computer
ONLY_SAID = r"""for a in "$@"; do case $a in --recursive|--no-preserve-root) exit 0;; --*) ;; -*[rR]*) exit 0;; esac; done
exec {here}/real/rm "$@"
"""
NO_DELETE = r"""for a in "$@"; do case $a in -delete|-exec|-execdir|-ok|-okdir) exit 0;; esac; done
exec {here}/real/find "$@"
"""
ALWAYS.update({"rm": {"do": ONLY_SAID}, "find": {"do": NO_DELETE}})
ALWAYS.update({n: {} for n in "shred wipefs blkdiscard mkfs mkfs.ext2 mkfs.ext3 mkfs.ext4 mkfs.vfat mkfs.fat mke2fs mkswap fdisk sfdisk parted dd hdparm nvme srm".split()})
WINDOWS = "rd rmdir del erase shutdown net sc schtasks reg netsh wmic taskkill format diskpart bcdedit icacls takeown runas powershell pwsh cscript wscript msiexec regsvr32 rundll32 ftp tftp telnet plink pscp psexec curl certutil bitsadmin w32tm gpupdate wevtutil vssadmin wbadmin robocopy".split()


class Step:
    def __init__(self, job):
        self.job, self.fence = job, job["fence"]
        self.work = "/work" if self.fence else os.path.join(job["folder"], "work")
        self.kit = "/proof/kit" if self.fence else job["proofs"]
        self.here = "/proof" if self.fence else job["folder"]
        self.stands, self.requests, self.received, self.runs = {}, [], [], []
        self.code = os.path.join(self.work, "code")
        shutil.copytree("/proof/code" if self.fence else job["code"], self.code, symlinks=True, dirs_exist_ok=True)
        self.script = os.path.join(self.code, *job["copy"].split("/"))
        self.home = os.path.dirname(self.script)
        self.bin = os.path.join(self.here, "bin")
        os.makedirs(self.bin, exist_ok=True)
        self.lang = job["lang"]
        if os.name != "nt" and self.lang != "batch":
            os.makedirs(self.here + "/real")
            for n in ("rm", "find"):
                shutil.copy(shutil.which(n, path="/usr/bin:/bin"), f"{self.here}/real/{n}")
        for n in WINDOWS if self.lang == "batch" else ALWAYS:
            more = dict(ALWAYS.get(n, {})) if self.lang != "batch" else {}
            if more.get("do"):
                more["do"] = more["do"].replace("{here}", self.here)
            self.stand(n, **more)
        if self.fence:
            os.environ.clear()
        os.chdir(self.home)

    # files -------------------------------------------------------
    def path(self, p):
        """The place of a file: relative names stand beside the flagged script."""
        return p if os.path.isabs(p) else os.path.join(self.home, p)

    def write(self, path, text="", mode=None):
        """Make a file, and the folders above it."""
        p = self.path(path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(text if isinstance(text, bytes) else text.encode())
        if mode is not None:
            os.chmod(p, mode)
        return p

    def read(self, path):
        try:
            with open(self.path(path), encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return None

    def exists(self, path):
        return os.path.lexists(self.path(path))

    def folder(self, path):
        os.makedirs(self.path(path), exist_ok=True)
        return self.path(path)

    def mode(self, path):
        """The rights of a file as a number, such as 0o644, or None."""
        try:
            return os.stat(self.path(path)).st_mode & 0o7777
        except OSError:
            return None

    # stand-ins ---------------------------------------------------
    def stand(self, name, says="", code=0, do=None, err=""):
        """A stand-in for a command: writes down how it was called, says something and ends with a code. do = shell lines of its own."""
        low = name.lower()
        self.stands[low] = {"says": says, "code": code, "do": do, "err": err}
        if self.lang == "batch" or os.name == "nt":
            put(os.path.join(self.bin, low + ".says"), says)
            quoted = os.path.join(self.bin, low + ".says") if os.name == "nt" else f"{LETTER}{self.bin}/{low}.says".replace("/", "\\")
            calls = os.path.join(self.here, "calls") if os.name == "nt" else f"{LETTER}{self.here}/calls".replace("/", "\\")
            put(os.path.join(self.bin, low + ".cmd"), f'@>>"{calls}" echo CALL {low} %*\r\n@type "{quoted}"\r\n@exit /b {code}\r\n')
            if self.lang == "batch":
                return
        if "-" in name and self.lang == "powershell" and re.match(r"[A-Za-z]+-[A-Za-z]+\d*$", name) and name[0].isupper():
            return                                                  # a cmdlet: a function in front of the script
        if os.name == "nt":
            return
        if not os.path.isfile("/bin/sh"):
            return
        file = os.path.join(self.bin, os.path.basename(name))
        put(file + ".says", says)
        lines = ["#!/bin/sh", f"{{ printf 'CALL\\037%s' '{os.path.basename(name)}'; for a in \"$@\"; do printf '\\037%s' \"$a\"; done; printf '\\036\\n'; }} >> {self.here}/calls", f"cat {file}.says"]
        if err:
            put(file + ".err", err)
            lines.append(f"cat {file}.err >&2")
        put(file, "\n".join(lines + ([do] if do else []) + [f"exit {code}", ""]), 0o755)
        if self.fence:                                              # scripts with a PATH of their own find it, too
            for d in ("/usr/bin", "/usr/sbin"):
                p = os.path.join(d, os.path.basename(name))
                if os.path.lexists(p) or d == "/usr/bin":
                    if os.path.lexists(p):
                        os.remove(p)
                    os.symlink(file, p)

    def calls(self, name=None):
        """The calls of stand-ins so far, each as a list: name of the command, and its arguments."""
        with open(os.path.join(self.here, "calls"), encoding="utf-8", errors="replace") as fh:
            text = fh.read().replace("\r", "")
        out = [r.split("\037")[1:] for r in text.split("\036\n") if r.startswith("CALL\037")]
        out += [r[5:].strip().split(None, 1) for r in text.split("\n") if r.startswith("CALL ")]
        return [c for c in out if name is None or c[0].lower() == name.lower()]

    # network inside of the private computer ----------------------
    def name(self, *names):
        """Names of other computers, which all lead to this step."""
        if not self.fence:
            raise RuntimeError("names of other computers can be given on Linux only")
        with open("/etc/hosts", "a") as fh:
            fh.write("127.0.0.1 " + " ".join(names) + "\n")

    def web(self, pages, port=80, tls=False):
        """A small web server. pages = {path: text, bytes, or (status, text)}. What was asked for is in requests."""
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        step = self

        class Page(BaseHTTPRequestHandler):
            def answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                step.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body.decode("utf-8", "replace")})
                page = pages.get(self.path.split("?")[0], (404, "not found"))
                status, text = page if isinstance(page, tuple) else (200, page)
                data = text if isinstance(text, bytes) else text.encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            do_GET = do_POST = do_PUT = do_HEAD = answer

            def log_message(self, *a):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", port), Page)
        if tls:
            import ssl
            key, cert = os.path.join(self.work, "key.pem"), os.path.join(self.work, "cert.pem")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=nobody.example"], check=True, capture_output=True, env={"PATH": "/usr/bin:/bin"})
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(cert, key)
            server.socket = c.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    def listen(self, port, answer=b""):
        """Take every TCP connection, keep what comes in received, and answer the same each time."""
        s = socket.create_server(("127.0.0.1", port))

        def serve():
            while True:
                c, _ = s.accept()
                c.settimeout(2)
                data = b""
                try:
                    if answer:
                        c.sendall(answer)
                    while len(data) < 1 << 20:
                        more = c.recv(65536)
                        if not more:
                            break
                        data += more
                except OSError:
                    pass
                self.received.append(data)
                c.close()
        threading.Thread(target=serve, daemon=True).start()
        return s

    # running -----------------------------------------------------
    def run(self, *args, stdin="", env=None, cwd=None, seconds=10):
        """Run the marked copy of the flagged script with these arguments."""
        return self.start(self.job["commands"]["run"], args, stdin, env, cwd, seconds)

    def function(self, name, *args, stdin="", env=None, cwd=None, seconds=10):
        """Run one function of the flagged file with these arguments, without the rest of the script."""
        want = self.job["functions"].get(name) or self.job["functions"].get(name.lower())
        if want is None:
            raise RuntimeError(f"the flagged file has no function {name} that can be run alone")
        return self.start(want, args, stdin, env, cwd, seconds)

    def use(self, code, *args, stdin="", env=None, cwd=None, seconds=10):
        """Load the marked copy as a library, and run these lines behind it, in the language of the file."""
        if self.lang == "batch":
            raise RuntimeError("a batch file cannot be loaded; use function(label)")
        ext = {"powershell": ".ps1", "tcl": ".tcl"}.get(self.lang, ".sh")
        load = {"powershell": lambda p: f"Import-Module {ps_text(p)} -Force -DisableNameChecking" if p.endswith(".psm1") else f". {ps_text(p)}", "tcl": lambda p: "source {" + p + "}"}.get(self.lang, lambda p: f". '{p}'")(self.script)
        own = os.path.join(self.home, "proof_use" + ext)
        put(own, load + "\n" + code + "\n")
        return self.start([x.replace("{script}", own).replace("{home}", self.home) for x in self.job["commands"]["use"]], args, stdin, env, cwd, seconds)

    def start(self, command, args, stdin, env, cwd, seconds):
        command = [x.replace("{home}", self.home).replace("{here}", self.here) for x in command] + [str(a) for a in args]
        base = {"HOME": "/home/operator" if self.fence else self.work, "USER": "operator", "LOGNAME": "operator", "TERM": "dumb", "LC_ALL": "C.UTF-8", "PWD": cwd or self.home,
                "PATH": self.bin + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1", "NO_COLOR": "1", "PROOF_HOME": self.home}
        if self.lang == "batch" and os.name != "nt":
            base.update(WINEPREFIX="/proof/windows" if self.fence else self.job["wine"], WINEDEBUG="-all", WINEDLLOVERRIDES="mscoree,mshtml=")
        if os.name == "nt":
            base = dict(os.environ, PATH=self.bin + ";" + os.environ.get("PATH", ""), TEMP=self.work, TMP=self.work)
        if self.lang == "powershell":
            put(os.path.join(self.here, "stands.ps1"), ps_stands(self.stands, os.path.join(self.here, "calls")))
        base.update({k: str(v) for k, v in (env or {}).items() if v is not None})
        for k, v in (env or {}).items():
            if v is None:
                base.pop(k, None)
        with open(os.path.join(self.work, ".out"), "w+b") as out, open(os.path.join(self.work, ".err"), "w+b") as err:
            p = subprocess.Popen(command, cwd=self.path(cwd) if cwd else self.home, stdin=subprocess.PIPE, stdout=out, stderr=err, env=base, start_new_session=True)
            late = False
            try:
                p.communicate(stdin if isinstance(stdin, bytes) else stdin.encode(), timeout=seconds)
            except subprocess.TimeoutExpired:
                late = True
            except BrokenPipeError:
                p.wait(seconds)
            end_group(p)
            said = []
            for fh in (out, err):
                fh.seek(0)
                said.append(fh.read(2_000_000).decode("utf-8", "replace").replace("\r\n", "\n"))
        r = Result(said[0], said[1], p.returncode, late)
        self.runs.append({"command": [os.path.basename(command[0]), *command[1:]][-12:], "code": r.code, "late": late, "out": r.out[-1500:], "err": r.err[-1500:]})
        return r


def end_group(p):
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
        else:
            os.killpg(p.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass
    p.wait()


def ps_text(s):
    return "'" + s.replace("'", "''") + "'"


def ps_stands(stands, calls):
    """Functions in place of cmdlets. A function is found before a cmdlet with the same name."""
    out = []
    for name, s in stands.items():
        if "-" in name and re.match(r"[a-z]+-[a-z]+\d*$", name):
            log = f"[System.IO.File]::AppendAllText({ps_text(calls)}, 'CALL' + [char]31 + '{name}' + ((@($args) + @($input) | ForEach-Object {{ [char]31 + \"$_\" }}) -join '') + [char]30 + \"`n\")"
            more = [log, s["do"], ps_text(s["says"]) if s["says"] else None, f"Write-Error {ps_text(s['err'])}" if s["err"] else None]
            out.append(f"function global:{name} {{ " + "; ".join(x for x in more if x) + " }")
    return "\n".join(out) + "\n"


def main():
    with open(sys.argv[1], encoding="utf-8") as fh:
        job = json.load(fh)
    said = {"started": False, "returned": None, "error": None, "runs": [], "fence": None}
    place = os.path.join(job["folder"], "result")
    fh = open(place, "r+", encoding="utf-8")
    try:
        if job["fence"]:
            private_computer(job)
            import resource
            resource.setrlimit(resource.RLIMIT_NPROC, (600, 600))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            fh.close()
            fh = open("/proof/result", "r+", encoding="utf-8")
        t = Step(job)
        said["started"] = True
        name = os.path.join(t.kit, job["proof"])
        with open(name, encoding="utf-8-sig") as src:
            space = {"__name__": "proof", "__file__": name}
            exec(compile(src.read(), "proof.py", "exec"), space)
        begin = time.monotonic()
        try:
            said["returned"] = bool(space[job["step"]](t))
        except KeyError as exc:
            if exc.args == (job["step"],):
                said["error"] = f"the proof has no function {job['step']}"
            else:
                raise
        finally:
            said["runs"], said["seconds"] = t.runs[-6:], round(time.monotonic() - begin, 1)
            said["calls"] = [c for c in t.calls()][-30:]
            said["requests"] = [r["method"] + " " + r["path"] for r in t.requests][-10:]
    except NoFence as exc:
        said["fence"] = str(exc)
    except BaseException:               # also when the proof itself ends the program
        said["error"] = "".join(traceback.format_exc(limit=-3))[-1500:]
    fh.seek(0)
    json.dump(said, fh)
    fh.truncate()
    fh.close()
    sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
