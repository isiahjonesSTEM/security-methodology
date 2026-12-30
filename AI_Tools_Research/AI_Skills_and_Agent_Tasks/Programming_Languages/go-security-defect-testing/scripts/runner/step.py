"""One step of a proof: builds a private computer around itself, starts the compiled test in it, and writes down what happened.
prove.py starts this file; nobody else has to. On Linux the private computer has its own files, network, processes and devices:
the programs of this computer can be read there, everything else is empty and gone afterwards."""
import ctypes
import json
import os
import re
import signal
import socket
import subprocess
import sys

libc = ctypes.CDLL(None, use_errno=True) if sys.platform.startswith("linux") else None
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 1, 2, 4, 32, 4096, 16384, 1 << 18
FROM_ETC = ("alternatives", "ld.so.cache", "ld.so.conf", "ld.so.conf.d", "ssl", "pki", "services", "protocols", "localtime", "ca-certificates")
DEVICES = ("null", "zero", "full", "random", "urandom", "tty")
OURS = ("marks", "result")


class NoFence(Exception):
    pass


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
    """A file or folder of the real computer inside of the private one, to be read only."""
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
    mount("tmpfs", root, "tmpfs", MS_NOSUID | MS_NODEV, f"size={job['disk']}m,mode=755")
    for n in ("bin", "sbin", "lib", "lib32", "lib64", "libx32"):
        if os.path.islink("/" + n):
            os.symlink(os.readlink("/" + n), root + "/" + n)
        elif os.path.isdir("/" + n):
            show(root, "/" + n)
    show(root, "/usr")
    for n in FROM_ETC:
        if os.path.exists("/etc/" + n):
            show(root, "/etc/" + n, "/etc/" + n)
    for n in ("tmp", "var/tmp", "var/log", "var/run", "run/lock", "home/operator", "root", "dev/shm", "proc", "sys", "mnt", "media", "opt", "srv", "work"):
        os.makedirs(f"{root}/{n}", exist_ok=True)
    os.chmod(root + "/tmp", 0o1777)
    put(root + "/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\noperator:x:1000:1000::/home/operator:/bin/sh\n")
    put(root + "/etc/group", "root:x:0:\nnogroup:x:65534:\noperator:x:1000:\n")
    put(root + "/etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\nservices: files\n")
    put(root + "/etc/hosts", "127.0.0.1 localhost proof\n::1 localhost\n" + "".join(f"127.0.0.1 {n}\n" for n in job["names"]))
    put(root + "/etc/hostname", "proof\n")
    socket.sethostname("proof")
    for n in DEVICES:
        if os.path.exists("/dev/" + n):
            open(f"{root}/dev/{n}", "w").close()
            mount("/dev/" + n, f"{root}/dev/{n}", None, MS_BIND)
    for n, t in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")):
        os.symlink(t, f"{root}/dev/{n}")
    mount("proc", root + "/proc", "proc", MS_NOSUID)
    read_only(root + "/proc")
    os.makedirs(root + "/proof")
    show(root, os.path.join(job["folder"], "proof.test"), "/proof/proof.test")
    show(root, job["package"], "/proof/package")
    for n in OURS:                                              # files that the code cannot take away, because something is mounted on them
        show(root, os.path.join(job["folder"], n), "/proof/" + n, write=True)
    os.makedirs(root + "/old")
    os.chdir(root)
    if libc.syscall({"x86_64": 155, "aarch64": 41, "armv7l": 218, "i686": 217, "ppc64le": 203, "s390x": 217, "riscv64": 41}.get(os.uname().machine, 155), b".", b"old"):
        raise NoFence(f"pivot_root: {os.strerror(ctypes.get_errno())}")
    os.chroot(".")
    os.chdir("/")
    if libc.umount2(b"/old", 2):
        raise NoFence("the real files stay visible")
    os.rmdir("/old")
    check()


def check():
    """Look from inside whether the fence is closed. One hole, and nothing is run."""
    for path in ("/usr/lib/proof-try", "/proof/package/proof-try", "/proc/sys/kernel/hostname"):
        try:
            with open(path, "a"):
                pass
        except OSError:
            continue
        raise NoFence(f"{path} can be written")
    with open("/proc/net/route") as fh:
        if len(fh.read().strip().split("\n")) > 1:
            raise NoFence("there is a way into a network")
    left = [d for d in os.listdir("/dev") if d not in DEVICES + ("shm", "fd", "stdin", "stdout", "stderr")]
    if left or os.path.exists("/old"):
        raise NoFence("parts of the real computer are visible")
    with open("/proc/self/mountinfo") as fh:
        for r in fh:
            p = r.split()
            if "rw" in p[5].split(",") and p[p.index("-") + 1] not in ("tmpfs", "proc", "devtmpfs") and p[4] not in tuple("/proof/" + n for n in OURS) and not p[4].startswith("/dev/"):
                raise NoFence(f"{p[4]} can be written")


def end_group(p):
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
        else:
            os.killpg(p.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass
    p.wait()


def main():
    with open(sys.argv[1], encoding="utf-8") as fh:
        job = json.load(fh)
    said = {"fence": None, "error": None, "code": None, "late": False, "log": ""}
    out = sys.stdout
    try:
        here = job["folder"]
        if job["fence"]:
            private_computer(job)
            here = "/proof"
        work = "/work" if job["fence"] else os.path.join(here, "work")
        base = {"HOME": "/home/operator" if job["fence"] else work, "USER": "operator", "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR": "/tmp" if job["fence"] else work, "LC_ALL": "C.UTF-8", "TZ": "UTC", "GOTRACEBACK": "all"}
        if os.name == "nt":
            base = dict(os.environ, TEMP=work, TMP=work, GOTRACEBACK="all")
        base.update({k: str(v) for k, v in job["env"].items()})
        if not job["race"]:
            base.setdefault("GOMEMLIMIT", f"{job['memory']}MiB")
        base.update(PROOF_STEP=job["step"], PROOF_DIR=work, PROOF_MARKS=os.path.join(here, "marks"), PROOF_RESULT=os.path.join(here, "result"))

        def limits():
            import resource
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_NPROC, (600, 600))
            resource.setrlimit(resource.RLIMIT_NOFILE, (job["files"], job["files"]))
            if not job["race"]:
                resource.setrlimit(resource.RLIMIT_AS, (job["memory"] * 4 << 20,) * 2)
        cwd = "/proof/package" if job["fence"] else job["package"]
        log = os.path.join("/tmp" if job["fence"] else here, "log")
        with open(log, "w+b") as fh:
            p = subprocess.Popen([os.path.join(here, "proof.test"), "-test.run", "^TestProof$", "-test.v"], cwd=cwd, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT, env=base, start_new_session=os.name != "nt", preexec_fn=limits if os.name != "nt" else None)
            try:
                p.wait(job["seconds"])
            except subprocess.TimeoutExpired:
                said["late"] = True
                if os.name != "nt":
                    p.send_signal(signal.SIGQUIT)               # Go then writes where every goroutine stands
                    try:
                        p.wait(5)
                    except subprocess.TimeoutExpired:
                        pass
            end_group(p)
            said["code"] = p.returncode
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(0)
            text = fh.read(400_000)
            if size > 800_000:
                fh.seek(-400_000, 2)
                text += b"\n...\n" + fh.read()
            said["log"] = text.decode("utf-8", "replace")
    except NoFence as exc:
        said["fence"] = str(exc)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        said["error"] = f"{type(exc).__name__}: {exc}"
    out.write("\nPROOF-SAID " + json.dumps(said) + "\n")
    out.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
