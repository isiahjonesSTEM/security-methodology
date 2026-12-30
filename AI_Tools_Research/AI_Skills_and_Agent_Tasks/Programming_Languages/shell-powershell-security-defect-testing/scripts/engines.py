"""The programs that run a proof: shells, PowerShell, batch and Tcl. What this computer has, and how each one is started."""
import functools
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CLEAN = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": tempfile.gettempdir(), "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1"}
UNIX = {"sh": ("dash", "sh", "busybox ash"), "bash": ("bash",), "ksh": ("ksh93", "ksh", "mksh"), "mksh": ("mksh", "lksh"), "zsh": ("zsh",)}
KNOWN = ("dash", "bash", "ksh93", "mksh", "zsh", "busybox ash", "yash", "posh", "oksh", "loksh")


def extra():
    """Programs that a person names in PROOF_PROGRAMS: other versions, or the shell of a device."""
    return [p for p in os.environ.get("PROOF_PROGRAMS", "").split(os.pathsep) if p and os.path.isfile(p)]


def where(name):
    """[program, words behind it] of a shell such as bash, busybox ash or /opt/device/busybox ash."""
    first, *rest = name.split()
    path = first if os.path.isabs(first) and os.path.isfile(first) else shutil.which(first)
    path = path or next((p for p in extra() if os.path.basename(p) == first), None)
    return [path, *rest] if path else None


@functools.lru_cache(None)
def powershells():
    """[(version, program)], the newest first."""
    names = extra() + [p for n in ("pwsh", "powershell") for p in [shutil.which(n)] if p]
    names += glob.glob("/opt/microsoft/powershell/*/pwsh") + glob.glob("/usr/local/microsoft/powershell/*/pwsh") + glob.glob(r"C:\Program Files\PowerShell\*\pwsh.exe")
    out = {}
    for p in names:
        if not re.search(r"(?i)(pwsh|powershell)(\.exe)?$", p):
            continue
        try:
            r = subprocess.run([p, "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()"], capture_output=True, text=True, timeout=60, env=None if os.name == "nt" else CLEAN)
        except (OSError, subprocess.TimeoutExpired):
            continue
        m = re.search(r"\d+\.\d+[\w.-]*", r.stdout)
        if m:
            out.setdefault(m[0], os.path.realpath(p) if os.name != "nt" else p)
    return sorted(out.items(), key=lambda x: [int(n) for n in re.findall(r"\d+", x[0])[:3]], reverse=True)


def powershell(want=None):
    return next(((v, p) for v, p in powershells() if not want or v == want or v.startswith(str(want) + ".")), None)


def wine():
    return next((p for p in ("/usr/lib/wine/wine64", shutil.which("wine64"), shutil.which("wine")) if p and os.path.exists(p)), None)


@functools.lru_cache(None)
def version(program, *words):
    """What the program says about itself, short."""
    base = os.path.basename(program)
    ask = {"bash": ["--version"], "zsh": ["--version"], "yash": ["--version"], "ksh93": ["-c", "echo ${.sh.version}"], "mksh": ["-c", "echo $KSH_VERSION"], "busybox": [], "expect": ["-v"], "wine64": ["--version"], "wine": ["--version"]}.get(base)
    if base.startswith("tclsh"):
        try:
            return "Tcl " + subprocess.run([program], input="puts [info patchlevel]", capture_output=True, text=True, timeout=20, env=CLEAN).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return base
    if ask is None:
        return " ".join([base, *words])
    try:
        r = subprocess.run([program, *ask], capture_output=True, text=True, errors="replace", timeout=20, env=dict(CLEAN, WINEDEBUG="-all"), stdin=subprocess.DEVNULL)
        m = re.search(r"\d+\.\d+[\w.+-]*(?:\s*\d{4}-\d\d-\d\d)?|R\d+", r.stdout + r.stderr)
        return " ".join([base, *words]) + (" " + m[0] if m else "")
    except (OSError, subprocess.TimeoutExpired):
        return base


@functools.lru_cache(None)
def windows_folder():
    """An empty Windows folder for the batch interpreter of Wine, made once for each run of the tool and never changed afterwards."""
    folder = tempfile.mkdtemp(prefix="proofwine")
    import atexit
    atexit.register(shutil.rmtree, folder, True)
    env = dict(CLEAN, WINEPREFIX=folder, WINEDEBUG="-all", WINEDLLOVERRIDES="mscoree,mshtml=")
    subprocess.run([wine(), "wineboot", "-i"], capture_output=True, timeout=300, env=env)
    subprocess.run([shutil.which("wineserver") or "wineserver", "-w"], capture_output=True, timeout=60, env=env)
    return folder


@functools.lru_cache(None)
def fence():
    """(True, "") when this system can give a proof a private computer, else (False, why)."""
    if not sys.platform.startswith("linux"):
        return False, "only Linux can give a script files, devices and a network of its own"
    for n in ("unshare", "ip"):
        if not shutil.which(n):
            return False, f"the program {n} is missing"
    try:
        r = subprocess.run(["unshare", "-rnmpfui", "true"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return (True, "") if r.returncode == 0 else (False, "this system does not allow it: " + r.stderr.strip()[:200])


def python_places():
    """What Python needs to start again inside of the private computer."""
    return sorted({os.path.realpath(sys.base_prefix), os.path.realpath(sys.executable)} if not os.path.realpath(sys.executable).startswith("/usr/") else {})


def choose(lang, dialect, want):
    """(name for the report, start of the command, places of the program) or (None, why, None)."""
    if lang == "unix":
        for name in [want] if want else UNIX.get(dialect, ()):
            w = where(name)
            if w:
                return version(*w), w, [os.path.realpath(w[0])]
        return None, f"no {want or dialect} on this computer" + ("; proofs of csh are not possible here" if dialect == "csh" else "; name the program in PROOF_PROGRAMS"), None
    if lang == "powershell":
        p = powershell(want)
        if not p:
            return None, f"no PowerShell {want or ''} on this computer; name the program in PROOF_PROGRAMS".replace("  ", " "), None
        return ("Windows PowerShell " if os.path.basename(p[1]).lower().startswith("powershell") else "PowerShell ") + p[0], [p[1], *([] if os.name != "nt" else ["-ExecutionPolicy", "Bypass"]), "-NoProfile", "-NonInteractive", "-File"], [os.path.dirname(p[1])]
    if lang == "batch":
        if os.name == "nt":
            return "cmd of Windows", [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c"], []
        w = wine()
        if not w:
            return None, "no Wine on this computer; a batch file runs on Windows or in Wine", None
        return version(w) + ", cmd of Wine", [w, "cmd", "/d", "/c"], [os.path.dirname(os.path.realpath(w))]
    if lang == "tcl":
        w = where(want or ("expect" if dialect == "expect" else "tclsh"))
        return (version(*w), w, [os.path.realpath(w[0])]) if w else (None, f"no {want or dialect} on this computer", None)
    return None, "this kind of file is read, not run", None


def list_all():
    out = []
    for n in KNOWN:
        w = where(n)
        if w:
            out.append(("shell", version(*w), w[0]))
    out += [("PowerShell", v, p) for v, p in powershells()]
    if os.name == "nt":
        out.append(("batch", "cmd of Windows", os.environ.get("COMSPEC", "cmd.exe")))
    elif wine():
        out.append(("batch", version(wine()) + ", cmd of Wine", wine()))
    for n in ("tclsh", "expect"):
        w = where(n)
        if w:
            out.append(("Tcl", version(*w), w[0]))
    return out
