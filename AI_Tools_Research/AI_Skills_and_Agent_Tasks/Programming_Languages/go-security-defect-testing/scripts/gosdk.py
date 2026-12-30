"""Finds the Go tools on this computer, in all versions, and the environment to run them in without surprises."""
import glob
import os
import re
import shutil
import subprocess

FOUND = {}


def roots():
    """[(version text, minor, folder)] of every Go here, newest first. GO_VERSIONS can name more folders."""
    if "roots" in FOUND:
        return FOUND["roots"]
    home = os.path.expanduser("~")
    places = [os.environ.get("GOROOT", ""), "/usr/local/go", "/usr/lib/go", "/opt/go", "/opt/homebrew/opt/go/libexec", "/usr/local/opt/go/libexec", r"C:\Program Files\Go", r"C:\Go"]
    places += glob.glob(os.path.join(home, "sdk", "go*")) + glob.glob("/usr/lib/go-1*") + glob.glob(os.path.join(home, "go", "pkg", "mod", "golang.org", "toolchain@*"))
    for extra in os.environ.get("GO_VERSIONS", "").split(os.pathsep):
        if extra:
            places += [extra, *glob.glob(os.path.join(extra, "go*"))]
    on_path = shutil.which("go")
    if on_path:
        places.append(os.path.dirname(os.path.dirname(os.path.realpath(on_path))))
    out = {}
    for p in places:
        tool = os.path.join(p, "bin", "go.exe" if os.name == "nt" else "go") if p else ""
        note = os.path.join(p, "VERSION") if p else ""
        if tool and os.path.isfile(tool) and os.path.isfile(note):
            with open(note, encoding="utf-8", errors="replace") as fh:
                m = re.match(r"go(1\.(\d+)\S*)", fh.read())
            if m:
                out.setdefault(m[1], (m[1], int(m[2]), os.path.realpath(p)))
    FOUND["roots"] = sorted(out.values(), key=lambda x: ([int(n) for n in re.findall(r"\d+", re.split(r"rc|beta", x[0])[0])] + [0, 0], "rc" not in x[0]), reverse=True)
    return FOUND["roots"]


def newest(at_least=0):
    """The newest finished Go here, or None."""
    return next((r for r in roots() if r[1] >= at_least and not re.search(r"rc|beta", r[0])), None)


def tool(root):
    return os.path.join(root[2], "bin", "go.exe" if os.name == "nt" else "go")


def env(root, **more):
    """Only what Go needs. It takes no other version by itself, sends no usage data and starts no C compiler."""
    keep = ("HOME", "PATH", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "GOPROXY", "GOPRIVATE", "GONOSUMDB", "GOSUMDB", "GOMODCACHE", "GOCACHE", "GOPATH")
    e = {k: os.environ[k] for k in keep if k in os.environ}
    e.update({"GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOTELEMETRY": "off", "GOFLAGS": "", "GOROOT": root[2], "GOENV": "off", "LC_ALL": "C.UTF-8"})
    e["PATH"] = os.path.join(root[2], "bin") + os.pathsep + e.get("PATH", "")
    e.update(more)
    return e


def helper(name):
    """staticcheck, gosec, errcheck or govulncheck: on the PATH, in ~/go/bin or in GO_TOOLS."""
    exe = name + (".exe" if os.name == "nt" else "")
    for p in [os.environ.get("GO_TOOLS", ""), os.path.join(os.path.expanduser("~"), "go", "bin")]:
        if p and os.path.isfile(os.path.join(p, exe)):
            return os.path.join(p, exe)
    return shutil.which(name)


def call(args, cwd, root, seconds=600, **more):
    try:
        return subprocess.run(args, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=seconds, env=env(root, **more))
    except (OSError, subprocess.TimeoutExpired):
        return None


__all__ = ["roots", "newest", "tool", "env", "helper", "call"]
