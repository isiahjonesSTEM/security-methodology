"""Finds the Kotlin compilers and Java development kits of this machine, and starts them without anything from the project.

Compilers are looked for in KOTLIN_VERSIONS (a folder with one folder for each version), KOTLIN_HOME, the path, SDKMAN,
Homebrew, IntelliJ and Android Studio. Nothing is downloaded and the build files of the project are never run."""
import glob
import os
import re
import shutil
import subprocess

# which Java each compiler runs on, tried with every pair: first version -> (oldest, newest) Java
JAVAS = [((2, 5), 17, 99), ((2, 1), 8, 25), ((1, 5), 8, 21), ((1, 4), 8, 11), ((1, 2), 8, 21), ((1, 0), 8, 8)]
EXE = ".exe" if os.name == "nt" else ""


def number(text):
    """1.9.25 -> (1, 9, 25); a preview comes before its release."""
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?(-\w+)?", text or "")
    return (int(m[1]), int(m[2]), int(m[3] or 0), 0 if m[4] and not re.match(r"-(release|RELEASE)", m[4]) else 1) if m else (0, 0, 0, 0)


def clean(home):
    """Only what Java needs. No tokens, no options from outside."""
    env = {"PATH": os.path.join(home, "bin") + os.pathsep + "/usr/bin:/bin", "JAVA_HOME": home, "LC_ALL": "C.UTF-8"}
    if os.name == "nt":
        env.update({k: os.environ[k] for k in ("SYSTEMROOT", "PATH", "TEMP", "TMP") if k in os.environ})
    return env


def tool(home, name):
    return os.path.join(home, "bin", name + EXE)


_javas = _kotlins = None


def javas():
    """{version: folder} for every Java development kit on this machine."""
    global _javas
    if _javas is not None:
        return _javas
    places = [os.environ.get("JAVA_HOME", "")] + [v for k, v in os.environ.items() if re.match(r"JAVA_?\d+_HOME|JDK_?\d+", k)]
    found = shutil.which("javac")
    if found:
        places.append(os.path.dirname(os.path.dirname(os.path.realpath(found))))
    for pattern in ("/usr/lib/jvm/*", "/opt/java/*", "/opt/jdk*", "/Library/Java/JavaVirtualMachines/*/Contents/Home", "~/.sdkman/candidates/java/*", "~/.jdks/*", "/Applications/Android Studio.app/Contents/jbr/Contents/Home", "/opt/android-studio/jbr", "~/android-studio/jbr",
                    "C:/Program Files/Java/*", "C:/Program Files/Eclipse Adoptium/*", "C:/Program Files/Microsoft/jdk*", "C:/Program Files/Android/Android Studio/jbr"):
        places += sorted(glob.glob(os.path.expanduser(pattern)))
    out, seen = {}, set()
    for p in places:
        real = os.path.realpath(p) if p else ""
        if not real or real in seen or not os.path.exists(tool(real, "javac")):
            continue
        seen.add(real)
        text = ""
        if os.path.exists(os.path.join(real, "release")):
            with open(os.path.join(real, "release"), encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        m = re.search(r'JAVA_VERSION="?(?:1\.)?(\d+)', text)
        if not m:
            q = subprocess.run([tool(real, "javac"), "-version"], capture_output=True, text=True, env=clean(real))
            m = re.search(r"javac (?:1\.)?(\d+)", q.stdout + q.stderr)
        if m:
            out.setdefault(int(m[1]), real)
    _javas = dict(sorted(out.items()))
    return _javas


def kotlins():
    """{version: folder} for every Kotlin command line compiler on this machine."""
    global _kotlins
    if _kotlins is not None:
        return _kotlins
    places = [os.environ.get("KOTLIN_HOME", "")]
    for d in filter(None, os.environ.get("KOTLIN_VERSIONS", "").split(os.pathsep)):
        places += sorted(glob.glob(os.path.join(d, "*"))) + [d]
    found = shutil.which("kotlinc")
    if found:
        up = os.path.dirname(os.path.dirname(os.path.realpath(found)))
        places += [up, os.path.join(up, "libexec")]
    for pattern in ("~/.sdkman/candidates/kotlin/*", "/opt/kotlin*", "/usr/local/kotlin*", "/snap/kotlin/current", "/opt/homebrew/opt/kotlin/libexec", "/usr/local/opt/kotlin/libexec", "/Applications/*.app/Contents/plugins/Kotlin/kotlinc", "/opt/*/plugins/Kotlin/kotlinc", "~/android-studio/plugins/Kotlin/kotlinc",
                    "C:/Program Files/*/*/plugins/Kotlin/kotlinc", "~/kotlinc"):
        places += sorted(glob.glob(os.path.expanduser(pattern)))
    out = {}
    for p in places:
        for at in (p, os.path.join(p, "kotlinc")) if p else ():
            lib = os.path.join(at, "lib")
            if os.path.exists(os.path.join(lib, "kotlin-compiler.jar")) and os.path.exists(os.path.join(lib, "kotlin-preloader.jar")):
                text = ""
                if os.path.exists(os.path.join(at, "build.txt")):
                    with open(os.path.join(at, "build.txt"), encoding="utf-8", errors="replace") as fh:
                        text = fh.read(200)
                m = re.search(r"\d+\.\d+(?:\.\d+)?(?:-(?:Beta|RC|M|eap)[\w-]*?(?=-release|\s|$))?", text)
                if m:
                    out.setdefault(m[0], os.path.realpath(at))
    _kotlins = dict(sorted(out.items(), key=lambda x: number(x[0])))
    return _kotlins


def releases(have=None):
    """The compilers that are no preview."""
    have = kotlins() if have is None else have
    return {k: v for k, v in have.items() if number(k)[3]} or have


def pick(want=None):
    """(version, folder) of the wanted Kotlin: 2.4.21, or 2.4 for the newest of that line. Without a wish the newest release."""
    have = kotlins()
    if not want:
        return list(releases(have).items())[-1] if have else (None, None)
    if want in have:
        return want, have[want]
    line = [k for k in have if number(k)[:2] == number(want)[:2] and str(want).count(".") < 2]
    return (line[-1], have[line[-1]]) if line else (want, None)


def java_for(kotlin, want=None):
    """(version, folder) of a Java that this compiler runs on, or (version, None)."""
    _, low, high = next((x for x in JAVAS if number(kotlin)[:2] >= x[0]), JAVAS[-1])
    have = {k: v for k, v in javas().items() if low <= k <= high}
    if want:
        want = int(re.sub(r"^1\.", "", str(want)))
        return want, have.get(want)
    best = [k for k in have if k in (8, 11, 17, 21, 25)] or list(have)
    return (best[-1], have[best[-1]]) if best else (None, None)


def library(folder, *names):
    """The files of the compiler's own library folder that exist."""
    return [p for p in (os.path.join(folder, "lib", n) for n in names) if os.path.exists(p)]


def standard(folder):
    """What every Kotlin program needs to run."""
    return library(folder, "kotlin-stdlib.jar", "kotlin-runtime.jar", "kotlin-stdlib-jdk7.jar", "kotlin-stdlib-jdk8.jar", "kotlin-reflect.jar")


def compile(folder, home, args, cwd, seconds=600):
    """Start the compiler. Returns the finished process, or None when it took too long. No plugins and no annotation processors are loaded."""
    lib = os.path.join(folder, "lib")
    cmd = [tool(home, "java"), "-Xmx1500m", "-XX:-UsePerfData", "-Djava.awt.headless=true", f"-Duser.home={cwd}", f"-Djava.io.tmpdir={cwd}", "-cp", os.path.join(lib, "kotlin-preloader.jar"), "org.jetbrains.kotlin.preloading.Preloader", "-cp", os.path.join(lib, "kotlin-compiler.jar"),
           "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib", *([] if number(folder and version_of(folder))[:2] < (1, 1) else ["-no-reflect"]), *args]
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=seconds, cwd=cwd, env=dict(clean(home), HOME=cwd), stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None


def version_of(folder):
    return next((k for k, v in kotlins().items() if v == folder), "0.0")


def helper(name):
    """A checking tool: a JAR in KOTLIN_TOOLS or a command on the path. Returns the command to start it, or None."""
    for d in filter(None, os.environ.get("KOTLIN_TOOLS", "").split(os.pathsep)):
        jars = sorted(glob.glob(os.path.join(d, name + "*all*.jar"))) or sorted(glob.glob(os.path.join(d, name + "*.jar")))
        home = next((javas()[v] for v in (17, 21, 11, 25) if v in javas()), None)
        if jars and home:
            return [tool(home, "java"), "-Xmx1500m", "-jar", jars[-1]]
    found = shutil.which(name)
    return [found] if found else None
