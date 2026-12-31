"""Everything beside the source: Gradle files, manifests, network settings, resources, server settings, containers, pipelines and finished apps."""
import datetime as dt
import os
import re

import binaries
import deps
from checks_sec import KEYLIKE, real_secret
from ktlook import is_example, is_test

SKIP = {".git", ".hg", ".svn", "node_modules", ".gradle", ".kotlin", ".idea", "__pycache__", "target", ".m2", "Pods", "intermediates"}
READ = re.compile(r"(?i)\.(gradle|kts|properties|toml|ya?ml|json|xml|conf|cfg|ini|env|pro|service|sh|bash|bat|cmd|ps1|plist|policy)$|(^|/)(dockerfile[\w.-]*|[\w.-]*\.dockerfile|jenkinsfile|procfile|\.env[\w.-]*|proguard[\w.-]*|consumer-rules[\w.-]*|makefile|fastfile)$")
LOCAL = re.compile(r"(?i)^\w+://(localhost|127\.|10\.0\.2\.2|0\.0\.0\.0|\[?::1|host\.docker)")
API = {14: "4.0", 15: "4.0", 16: "4.1", 17: "4.2", 18: "4.3", 19: "4.4", 21: "5.0", 22: "5.1", 23: "6.0", 24: "7.0", 25: "7.1", 26: "8.0", 27: "8.1", 28: "9", 29: "10", 30: "11", 31: "12", 32: "12.1", 33: "13", 34: "14", 35: "15", 36: "16", 37: "17"}
HARD = {"WRITE_SECURE_SETTINGS", "INSTALL_PACKAGES", "REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "MANAGE_EXTERNAL_STORAGE", "QUERY_ALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "READ_LOGS", "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS", "WRITE_SETTINGS", "REBOOT", "DELETE_PACKAGES", "MANAGE_ACCOUNTS", "READ_PRIVILEGED_PHONE_STATE", "MASTER_CLEAR", "DEVICE_POWER"}
# what the code uses when it needs a right
USES = {"CAMERA": r"camera|CameraX|Barcode|scan|ImageCapture|ACTION_IMAGE", "RECORD_AUDIO": r"AudioRecord|MediaRecorder|SpeechRecognizer|microphone", "ACCESS_FINE_LOCATION": r"[Ll]ocation|Bluetooth|BLUETOOTH|[Ww]ifi|WIFI", "ACCESS_BACKGROUND_LOCATION": r"[Ll]ocation|geofenc", "READ_CONTACTS": r"ContactsContract|contacts", "READ_PHONE_STATE": r"Telephony|PhoneState|TelecomManager",
        "BLUETOOTH_CONNECT": r"[Bb]luetooth|BLE|kable|nordic", "BLUETOOTH_SCAN": r"[Bb]luetooth|BLE|kable|nordic", "NFC": r"\bnfc\b|Nfc|Ndef", "READ_EXTERNAL_STORAGE": r"External|MediaStore|Storage|ContentResolver|contentResolver", "WRITE_EXTERNAL_STORAGE": r"External|MediaStore|Storage|ContentResolver|contentResolver|Download",
        "RECEIVE_BOOT_COMPLETED": r"BOOT_COMPLETED|Boot", "SCHEDULE_EXACT_ALARM": r"AlarmManager|setExact", "CALL_PHONE": r"ACTION_CALL|tel:", "READ_CALENDAR": r"Calendar"}


SAME = {"PKG-02", "PKG-03", "PKG-04", "PKG-05", "PKG-08", "BLD-01", "BLD-06", "BLD-07", "OLD-01", "OLD-02", "OLD-04", "OLD-05", "OLD-07", "OLD-08", "OLD-09", "AND-13"}


class Out:
    """Findings outside the source, one for each check, file, line and note."""

    def __init__(self):
        self.items, self.seen, self.same = [], {}, {}

    def add(self, rule, file, line, code="", note="", names=(), once=None):
        key = (rule, file, once if once is not None else line)
        if key in self.seen:
            old = self.seen[key]
            if note and note not in old["note"] and len(old["note"]) < 300:
                old["note"] = old["note"] + "; " + note if old["note"] else note
            return
        if rule in ("SEC-02", "SEC-03", "BLD-02", "APK-04"):
            code = re.sub(r'(\\?["\'])(?:(?!\1).)*\1', '"<hidden>"', re.sub(r"(?i)((?:password|passwd|pwd|secret|token|key|psk)[\w.-]*\"?\s*[=:>]\s*)[^\s<]+", r"\1<hidden>", re.sub(r">[^<>]+<", "><hidden><", code)))
        if note and rule in SAME:                   # the same in many modules: one finding that names the others
            old = self.same.get((rule, note))
            if old is not None:
                if file != old["file"] and file not in old["also"]:
                    old["also"].append(file)
                return
        f = {"rule": "KT-" + rule, "also": [], "file": file, "line": line, "code": code.strip()[:300], "note": note[:400], "names": sorted({n for n in names if n})[:8]}
        self.seen[key] = f
        self.same.setdefault((rule, note), f)
        self.items.append(f)

    def done(self):
        for f in self.items:
            f["base"], more = f["note"], f.pop("also")
            if more:
                f["note"] += f"; also in {len(more)} more file{'s' if len(more) > 1 else ''}: " + ", ".join(more[:3])
        return self.items


def lines(text, pattern, flags=0):
    for m in re.finditer(pattern, text, flags):
        n = text.count("\n", 0, m.start()) + 1
        end = text.find("\n", m.start())
        yield m, n, text[text.rfind("\n", 0, m.start()) + 1:end if end >= 0 else len(text)]


def comment(line):
    return line.strip().startswith(("#", "//", "<!--", "*", "REM ", "rem ", "::"))


def bare(text):
    """Gradle text without its comments, with the same lines."""
    return re.sub(r"/\*.*?\*/", lambda m: "\n" * m[0].count("\n"), re.sub(r"(?m)(^|[ \t])//[^\n]*", r"\1", text), flags=re.S)


def bare_xml(text):
    return re.sub(r"<!--.*?-->", lambda m: "\n" * m[0].count("\n"), text, flags=re.S)


def files_of(base):
    out = []
    for b, dirs, fs in os.walk(base):
        rel = os.path.relpath(b, base).replace(os.sep, "/")
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (d in ("build", "out") and not rel.endswith("src") and any(n.startswith(("build.gradle", "settings.gradle")) for n in fs)))
        out += [os.path.join(b, n) for n in sorted(fs)]
    return out


def run(root, units, facts=None, today=None):
    out = Out()
    if os.path.isfile(root):
        binaries.run(out, os.path.dirname(root), [root], units, {}, facts, today)
        return out.done()
    files = files_of(root)
    day = (today or dt.date.today()).isoformat()
    dates = (facts or {}).get("dates") or {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    texts = {}
    for p in files:
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        if is_test(rel) or not READ.search(rel) or os.path.getsize(p) > 3_000_000 or re.search(r"(?i)(^|/)(package-lock|lint-baseline|detekt-baseline)", rel):
            continue
        try:
            with open(p, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        if b"\0" not in raw[:4000]:
            texts[rel] = raw.decode("utf-8-sig", "replace").replace("\r\n", "\n")
    source = "\n".join(u.source for u in units if not is_test(u.path))
    gradle_all(out, texts, units, dates, day)
    for rel, text in texts.items():
        low, name = rel.lower(), os.path.basename(rel).lower()
        if name.startswith("dockerfile") or low.endswith(".dockerfile"):
            docker(out, rel, text, dates, day)
        if re.search(r"(^|/)\.github/(workflows|actions)/|\.gitlab-ci|bitrise|circleci|azure-pipelines|(^|/)action\.ya?ml$|jenkinsfile", low):
            pipeline(out, rel, text)
        if low.endswith(".service"):
            unit_file(out, rel, text)
        start(out, rel, text)
        if low.endswith((".yml", ".yaml", ".properties", ".conf", ".json", ".env", ".ini", ".toml", ".cfg")) or name.startswith(".env"):
            settings(out, rel, text)
        if low.endswith(".xml"):
            markup(out, rel, bare_xml(text), name, source, texts)
        if low.endswith(".pro") or name.startswith(("proguard", "consumer-rules")):
            shrinking(out, rel, text)
    devices(out, source, units)
    both_sides(out, units)
    libraries(out, root, facts, dates, day)
    keys(out, root, files)
    binaries.run(out, root, files, units, texts, facts, today)
    return out.done()


# ---- Gradle

def version_ended(product, v, dates, day):
    if not re.match(r"\d", v or ""):
        return None
    c, last = deps.cycle(product, v, dates)
    return (c, last) if c and deps.ended(last, day) else None


def since(last):
    return f" since {last}" if last[:4].isdigit() else ""


def java_ended(v, dates, day):
    v = re.sub(r"^1[._](\d+).*", r"\1", str(v))
    last = dates.get("java", {}).get(v)
    return (v, last) if last and deps.ended(last, day) else None


def gradle_all(out, texts, units, dates, day):
    top, kotlin, versions, fixed = None, [], {}, False
    for rel, text in texts.items():
        name = os.path.basename(rel).lower()
        if name in ("settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts", "pom.xml") and (top is None or rel.count("/") < top.count("/")):
            top = rel
        if name == "gradle-wrapper.properties":
            m = re.search(r"distributionUrl\s*=\s*(\S+)", text)
            n = text.count("\n", 0, m.start()) + 1 if m else 1
            if "distributionSha256Sum" not in text:
                out.add("PKG-05", rel, n, m[0] if m else "", "distributionSha256Sum is missing, so nobody checks Gradle itself")
            if m and m[1].startswith(("http\\://", "http://")):
                out.add("PKG-04", rel, n, m[0], "Gradle itself comes over http")
            v = re.search(r"gradle-(\d+(?:\.\d+)*)", m[1]) if m else None
            old = version_ended("gradle", v[1], dates, day) if v else None
            if old:
                out.add("OLD-02", rel, n, m[0], f"Gradle {v[1]}: no repairs{since(old[1])}")
        if name.endswith((".gradle", ".gradle.kts")):
            build_file(out, rel, bare(text), dates, day, versions, kotlin)
        elif name.endswith(".versions.toml"):
            catalog(out, rel, text, dates, day, versions, kotlin)
        elif name == "gradle.properties":
            for m, n, line in lines(text, r"(?m)^[ \t]*(kotlin\.native\.binary\.memoryModel\s*=\s*strict|org\.gradle\.dependency\.verification\s*=\s*(off|lenient)|kotlin\.js\.compiler\s*=\s*(legacy|both)|android\.enableJetifier\s*=\s*true|kotlin\.native\.binary\.freezing\s*=\s*\S+)"):
                rule = "NAT-10" if "native" in m[1] else "PKG-05" if "verification" in m[1] else "OLD-09" if "js" in m[1] else "OLD-02"
                out.add(rule, rel, n, line, m[1] + ("; old libraries from before AndroidX are rewritten at each build" if "Jetifier" in m[1] else ""))
            m = re.search(r"(?m)^\s*kotlin(?:_|\.)?[vV]ersion\s*=\s*(\d[\w.-]*)", text)
            if m:
                kotlin.append((m[1], rel, text.count("\n", 0, m.start()) + 1, m[0]))
        elif name in ("verification-metadata.xml", "gradle.lockfile"):
            fixed = fixed or name.startswith("verification")
    for rel, text in texts.items():
        if rel.endswith("buildSrc/src/main/kotlin") or re.search(r"(?i)buildsrc/.*\.kt$", rel):
            for m, n, line in lines(text, r'val\s+kotlin\w*\s*(?::\s*String)?\s*=\s*"(\d[\w.-]*)"'):
                kotlin.append((m[1], rel, n, line))
    for u in units:
        if re.search(r"(?i)(^|/)build-?src/", u.path):
            for m, n, line in lines(u.source, r'(?i)val\s+kotlin(?:_?version)?\s*(?::\s*String)?\s*=\s*"(\d[\w.-]*)"'):
                kotlin.append((m[1], u.path, n, line))
    said = set()
    for v, rel, n, line in kotlin:
        old = version_ended("kotlin", v, dates, day)
        if old and (rel, v) not in said:
            said.add((rel, v))
            out.add("OLD-01", rel, n, line, f"Kotlin {v}: no repairs{since(old[1])}")
        if re.match(r"1\.([0-6]\.|7\.[01]\d?\b)", v) and any(re.search(r"/(iosMain|nativeMain|appleMain|darwinMain)/", "/" + u.path) for u in units):
            out.add("NAT-10", rel, n, line, f"Kotlin {v} still has the old memory model")
    if top and units and not fixed and any(os.path.basename(r).startswith(("build.gradle", "settings.gradle")) for r in texts) and not os.path.basename(top) == "pom.xml":
        out.add("PKG-05", top, 1, "", "gradle/verification-metadata.xml is missing, so nobody checks the packages", once="verification")
    together(out, versions, kotlin)


def together(out, versions, kotlin):
    """KSP carries the version of Kotlin in its name up to 2.2; the old Compose compiler belongs to one version."""
    ks = {v for v, *_ in kotlin}
    if len(ks) == 1:
        k = next(iter(ks))
        for v, rel, n, line in versions.get("ksp", ()):
            m = re.match(r"(\d+\.\d+\.\d+(?:-[A-Za-z]+\d*)?)-\d", v)
            if m and m[1] != k:
                out.add("PKG-07", rel, n, line, f"KSP {v} belongs to Kotlin {m[1]}, and the project has {k}")
        for v, rel, n, line in versions.get("serialization", ()):
            if re.match(r"[12]\.\d+\.\d+", v) and v != k and re.match(r"[2]\.|1\.[4-9]", v) and rel.endswith((".toml", ".kts", ".gradle")):
                out.add("PKG-07", rel, n, line, f"plugin of serialization {v}, and Kotlin {k}")
    elif len({re.match(r"\d+\.\d+", v)[0] for v in ks if re.match(r"\d+\.\d+", v)}) > 1:
        v, rel, n, line = kotlin[0]
        out.add("PKG-07", rel, n, line, "more than one version of Kotlin: " + ", ".join(sorted(ks)), once="kotlin")


def catalog(out, rel, text, dates, day, versions, kotlin):
    part = ""
    for i, line in enumerate(text.split("\n"), 1):
        m = re.match(r"\s*\[(\w+)\]", line)
        if m:
            part = m[1]
            continue
        if comment(line):
            continue
        m = re.match(r'\s*([\w.-]+)\s*=\s*"([^"]+)"', line)
        if part == "versions" and m:
            k = m[1].lower()
            if k in ("kotlin", "kotlinversion", "kotlin-version", "kgp", "org-jetbrains-kotlin", "org-jetbrains-kotlin-android", "jetbrains-kotlin", "jetbrainskotlin", "kotlin-gradle", "kotlin-gradle-plugin"):
                kotlin.append((m[2], rel, i, line))
            elif k in ("ksp", "kspversion", "ksp-version"):
                versions.setdefault("ksp", []).append((m[2], rel, i, line))
            elif k in ("agp", "androidgradleplugin", "android-gradle-plugin", "androidgradle", "android-gradle", "agpversion", "gradleplugin"):
                agp(out, rel, i, line, m[2])
            elif k in ("minsdk", "min-sdk", "targetsdk", "target-sdk", "android-minsdk", "android-targetsdk") and m[2].isdigit():
                sdk(out, rel, i, line, "targetSdk" if "target" in k else "minSdk", int(m[2]), dates, day)
        if re.search(r'"[^"]*(\+|latest\.\w+|\[[^"]*,[^"]*|SNAPSHOT)"', line) and part in ("versions", "libraries", "plugins") and not re.search(r"strictly|bundles", line):
            out.add("PKG-03", rel, i, line, re.search(r'"([^"]*(\+|latest\.\w+|SNAPSHOT|,[^"]*))"', line)[1][:60] if re.search(r'"([^"]*(\+|latest\.\w+|SNAPSHOT|,[^"]*))"', line) else "")


def agp(out, rel, n, line, v):
    if re.match(r"[0-7]\.", v):
        out.add("OLD-02", rel, n, line, f"plugin of Android {v}; versions before 8 get no repairs, and their R8 and lint are as old")


def sdk(out, rel, n, line, what, api, dates, day):
    v = API.get(api) or ("4" if api < 14 else None)
    if v is None:
        return
    last = dates.get("android", {}).get(v) or ("ended" if api < 14 else "")
    if what == "targetSdk" and api < 34:
        out.add("AND-13", rel, n, line, f"targetSdk {api} (Android {v}); newer protections are switched off for this app")
    elif what == "minSdk" and api < 24:
        out.add("AND-13", rel, n, line, f"minSdk {api} (Android {v}); certificates of the user are trusted and clear text is allowed on these devices")
    elif what == "minSdk" and last and deps.ended(last, day):
        out.add("OLD-07", rel, n, line, f"the app still runs on Android {v}, which gets no repairs{since(last)}")


def build_file(out, rel, text, dates, day, versions, kotlin):
    for m, n, line in lines(text, r"""(?:url|uri|maven)\s*(?:=|\()?\s*(?:uri\s*\()?\s*["'](http://[^"']+)|(?:isA|a)llowInsecureProtocol\s*(?:=\s*)?\(?\s*true"""):
        if not (m[1] and (LOCAL.match(m[1]) or re.search(r"(?i)licen[cs]e|\.(txt|html)$|scm|github\.com|homepage", line))):
            out.add("PKG-04", rel, n, line, (m[1] or "allowInsecureProtocol")[:80])
    for m, n, line in lines(text, r"\bjcenter\s*\(|\bmavenLocal\s*\(|https://jitpack\.io|oss\.sonatype\.org/content/repositories/snapshots|dl\.bintray\.com"):
        what = m[0]
        if "mavenLocal" in what and re.search(r"publish", text) and "repositories" not in text:
            continue
        whole = text[max(0, m.start() - 200):m.start() + 400]
        if "jitpack" in what and re.search(r"includeGroup|includeModule|exclusiveContent", whole):
            continue
        out.add("PKG-04", rel, n, line, "jcenter is closed since 2021 and only read" if "jcenter" in what else "bintray is closed" if "bintray" in what else "mavenLocal() takes what lies on the computer" if "Local" in what else "every public project at GitHub can put packages there; name the groups that may come from it" if "jitpack" in what else "snapshots change every day")
    for m, n, line in lines(text, r"""["']([\w.-]+:[\w.-]+):([^"':@$]*(?:\+|latest\.\w+|\[[^"']*,[^"']*|SNAPSHOT))["']"""):
        out.add("PKG-03", rel, n, line, f"{m[1]} {m[2]}")
    for name, v, pos in deps.plugins(text):
        n = text.count("\n", 0, pos) + 1
        line = text.split("\n")[n - 1]
        if name in deps.PLUGINS:
            out.add("OLD-04", rel, n, line, f"{name}: {deps.PLUGINS[name]}")
        if v and re.search(r"\+|latest|SNAPSHOT", v):
            out.add("PKG-08", rel, n, line, f"{name} {v}")
        if name.startswith("org.jetbrains.kotlin.plugin.serialization") and re.match(r"\d", v):
            versions.setdefault("serialization", []).append((v, rel, n, line))
        elif name.startswith("org.jetbrains.kotlin.") and re.match(r"\d", v):
            kotlin.append((v, rel, n, line))
        elif name == "com.google.devtools.ksp" and re.match(r"\d", v):
            versions.setdefault("ksp", []).append((v, rel, n, line))
        elif re.match(r"com\.android\.(application|library)$", name) and v:
            agp(out, rel, n, line, v)
    for m, n, line in lines(text, r"""com\.android\.tools\.build:gradle:(\d[\w.-]*)"""):
        agp(out, rel, n, line, m[1])
    for m, n, line in lines(text, r"""(?i)kotlin_?version\s*(?:=|by extra\s*\{?|,)\s*["'](\d[\w.-]*)["']|org\.jetbrains\.kotlin:kotlin-gradle-plugin:(\d[\w.-]*)"""):
        kotlin.append((m[1] or m[2], rel, n, line))
    for m, n, line in lines(text, r"""apply\s*\(?\s*from\s*[:=]\s*(?:uri\s*\(\s*)?["'](https?://[^"']+)|["'](?:bash|sh)["'][^\n]*curl[^\n]*\||curl\s[^\n|]*\|\s*(?:ba)?sh"""):
        out.add("BLD-04", rel, n, line, (m[1] or "fetched and run")[:80])
    for m, n, line in lines(text, r"""flatDir|(?:implementation|compile|api|runtimeOnly|compileOnly|debugImplementation)\s*\(?\s*(?:files|fileTree)\s*\([^\n]*|(?:implementation|compile|api)\s*\(?\s*name\s*[:=]\s*["'][^\n]*"""):
        if not re.search(r"plugins?/|gradleApi|layout\.buildDirectory|buildDir", line):
            out.add("PKG-06", rel, n, line, " ".join(m[0].split())[:80])
    release = part(text, r"""(?:\brelease\s*\{|getByName\(["']release["']\)\s*\{|named\(["']release["']\)\s*\{)""", r"buildTypes\s*\{")
    if release and "com.android.library" not in text:
        at, body = release
        n0 = text.count("\n", 0, at) + 1
        for m, n, line in lines(body, r"(?:is)?[dD]ebuggable\s*(?:=\s*)?\(?\s*true"):
            out.add("BLD-01", rel, n0 + n - 1, line, "the release version is debuggable")
        for m, n, line in lines(body, r"""signingConfig\s*(?:=\s*)?signingConfigs(?:\.debug|\.getByName\(["']debug["']\)|\[["']debug["']\])"""):
            out.add("BLD-01", rel, n0 + n - 1, line, "the release version is signed with the debug key, which everybody has")
        for m, n, line in lines(body, r"(?:isMinifyEnabled\s*=\s*|minifyEnabled\s*(?:=\s*)?)false"):
            out.add("BLD-01", rel, n0 + n - 1, line, "without shrinking: names, unused code and logs stay in the app")
    for m, n, line in lines(text, r"""\b(storePassword|keyPassword)\s*(?:=|\()?\s*["']([^"'$]{1,60})["']"""):
        if m[2] != "android":
            out.add("BLD-02", rel, n, line, m[1])
    for m, n, line in lines(text, r"""\b(buildConfigField|resValue)\s*\(?\s*["']\w+["']\s*,\s*["'](\w+)["']\s*,\s*(["'][^\n]*)"""):
        v = re.sub(r"""\\?["']|\)\s*$""", "", m[3]).strip()
        if re.search(r"(?i)key|secret|token|passw|pwd|credential", m[2]) and (real_secret(v) or "$" in m[3] or "+" in m[3] or not v and re.search(r"[\w)]\s*$", m[3].rstrip(")\n "))) and not re.search(r"(?i)alias|public|key_?(name|id)$|_url$|enabled", m[2]):
            out.add("SEC-03", rel, n, line, m[2])
    for m, n, line in lines(text, r"""(?i)\b([\w.]*(?:password|passwd|secret|token|api_?key|private_?key))\s*(?:=|\()\s*["']([^"'$\s]{4,120})["']"""):
        if m[1].lower() not in ("storepassword", "keypassword") and real_secret(m[2]):
            out.add("SEC-02", rel, n, line, m[1])
    for m, n, line in lines(text, r"abortOnError\s*(?:=\s*)?\(?\s*false|checkReleaseBuilds\s*(?:=\s*)?\(?\s*false|ignoreFailures\s*(?:=\s*)?\(?\s*true|suppressWarnings(?:\.set\(|\s*=\s*)true|warningsAsErrors\s*(?:=\s*)?false|failBuildOnCVSS\s*=\s*1[1-9]"):
        if re.search(r"warningsAsErrors", m[0]):
            continue
        out.add("BLD-07", rel, n, line, " ".join(m[0].split()))
    for m, n, line in lines(text, r"""(minSdk|targetSdk)(?:Version|Preview)?\s*(?:=|\()?\s*(\d+)"""):
        sdk(out, rel, n, line, m[1], int(m[2]), dates, day)
    for m, n, line in lines(text, r"""(?:(source|target)Compatibility|jvmTarget(?:\.set)?|jvmToolchain|languageVersion(?:\.set)?)\s*(?:=|\()?[^\n]*?(?:VERSION_|JVM_|["'(\s])(1[._]\d+|\d+)\b"""):
        if re.match(r"1[._][67]$", m[2]):
            out.add("OLD-09", rel, n, line, f"code for Java {m[2].replace('_', '.')}")
        else:
            got = java_ended(m[2], dates, day)
            if got and int(got[0]) > 8 and "languageVersion" not in m[0]:
                out.add("OLD-02", rel, n, line, f"Java {got[0]}: no repairs{since(got[1])}")
    for m, n, line in lines(text, r"""js\s*\(\s*(?:LEGACY|BOTH)\s*\)|useExperimentalWasm|konanArtifacts|kotlinFrontend\s*\{"""):
        out.add("OLD-09", rel, n, line, m[0])


def part(text, pattern, inside=""):
    """The position and the text of a { block }."""
    begin = 0
    if inside:
        m = re.search(inside, text)
        if not m:
            return None
        begin = m.end()
    m = re.search(pattern, text[begin:])
    if not m:
        return None
    at = begin + m.end()
    deep = 1
    for i in range(at, len(text)):
        deep += (text[i] == "{") - (text[i] == "}")
        if not deep:
            return at, text[at:i]
    return at, text[at:]


def shrinking(out, rel, text):
    for m, n, line in lines(text, r"(?m)^\s*(-keep(?:classmembers|names|classeswithmembers)?(?:,\w+)*\s+(?:class|interface)\s+\*\*?\s*(?:\{\s*\*;?\s*\})?\s*$|-dontwarn\s+\*\*?\s*$|-ignorewarnings|-dontobfuscate|-dontshrink|-dontoptimize\b)"):
        if m[1] in ("-dontobfuscate", "-dontoptimize"):
            continue
        out.add("BLD-03", rel, n, line, " ".join(m[1].split()))


# ---- containers, pipelines, services

def docker(out, rel, text, dates, day):
    last, user, stages = 0, None, set()
    for i, line in enumerate(text.split("\n"), 1):
        m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
        if m:
            image = m[1]
            last, user = i, None
            if image not in stages and ("@sha256" not in image):
                if ":" not in image.rsplit("/", 1)[-1] and not re.match(r"(?i)scratch|\$", image) or re.search(r":(latest|edge|nightly)$", image):
                    out.add("BLD-05", rel, i, line, f"{image} without a fixed version")
                if re.match(r"(?:library/)?(openjdk|java)(:|$)", image):
                    out.add("BLD-05", rel, i, line, "this image is not maintained any more; eclipse-temurin or another supported one")
                v = re.search(r"(?:jdk|jre|java|temurin|corretto|zulu|openjdk)[:-]?(?:jdk-?|jre-?)?(1\.\d|\d+)", image, re.I)
                got = java_ended(v[1], dates, day) if v else None
                if got:
                    out.add("OLD-02", rel, i, line, f"Java {got[0]}: no repairs{since(got[1])}")
            if m[2]:
                stages.add(m[2])
        m = re.match(r"\s*USER\s+(\S+)", line, re.I)
        if m:
            user = m[1]
        m = re.match(r"\s*(?:ENV|ARG)\s+(\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY)\w*)[=\s]+[\"']?([^\s\"']+)", line, re.I)
        if m and real_secret(m[2]):
            out.add("BLD-05", rel, i, re.sub(r"[=\s]\S+$", "=<hidden>", line), f"{m[1]} stands in the image")
        if re.search(r"(curl|wget)[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b", line):
            out.add("BLD-04", rel, i, line, "fetched and run")
    if last and re.search(r"(?i)java|jar|jdk|jre|temurin|corretto|gradle|kotlin|ktor", text) and user in (None, "root", "0", "0:0") and not re.search(r"(?i)distroless\S*nonroot|:nonroot", text):
        out.add("BLD-05", rel, last, text.split("\n")[last - 1], "no USER, so the program runs as root", once="root")


def pipeline(out, rel, text):
    for m, n, line in lines(text, r"(?m)^\s*-?\s*uses:\s*([\w.-]+/[\w./-]+)@(\S+)"):
        if not re.fullmatch(r"[0-9a-f]{40}", m[2].strip("\"'")) and not re.match(r"actions/|github/", m[1]):
            out.add("BLD-06", rel, n, line, f"{m[1]}@{m[2]} can change")
    if re.search(r"pull_request_target", text) and re.search(r"head\.(sha|ref)|github\.head_ref", text):
        n = text.count("\n", 0, text.index("pull_request_target")) + 1
        out.add("BLD-06", rel, n, "pull_request_target", "code of a foreign change runs with the secrets of this project")
    for m, n, line in lines(text, r"(curl|wget)[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b"):
        out.add("BLD-04", rel, n, line, "fetched and run")
    for m, n, line in lines(text, r"""(?im)^\s*-?\s*["']?([\w-]*(?:password|secret|token|api_?key)[\w-]*)["']?\s*:\s*["']?([^\s"'${}][^\s"']*)"""):
        if real_secret(m[2]) and "," not in m[2] and not re.search(r"(?i)permissions|id-token|secrets?\.|inherit|^\s*secrets:|names:|\\\$\{", line):
            out.add("SEC-02", rel, n, line, m[1])
    for m, n, line in lines(text, r"(?m)^\s*permissions:\s*write-all"):
        out.add("BLD-06", rel, n, line, "all rights for every step")


def unit_file(out, rel, text):
    if not re.search(r"(?i)java|\.jar|kotlin|gradle|/bin/[\w-]+", text) or "[Service]" not in text:
        return
    n = text.count("\n", 0, text.index("[Service]")) + 1
    user = re.search(r"(?m)^\s*User\s*=\s*(\S+)", text)
    if "DynamicUser=yes" not in text and (not user or user[1] in ("root", "0")):
        out.add("RUN-02", rel, n, "[Service]", "runs as root" if user else "no User=, so it runs as root")
    if not re.search(r"NoNewPrivileges\s*=\s*(yes|true)|ProtectSystem\s*=", text):
        out.add("RUN-02", rel, n, "[Service]", "NoNewPrivileges and ProtectSystem are missing")
    if not re.search(r"MemoryMax|MemoryLimit|-Xmx|MaxRAM", text):
        out.add("RUN-03", rel, n, "[Service]", "no limit for memory")
    if re.search(r"(?m)^\s*Restart\s*=\s*(always|on-failure)", text) and not re.search(r"RestartSec|StartLimit", text):
        out.add("RUN-03", rel, n, "[Service]", "restarts at once and without an end")


def start(out, rel, text):
    if rel.endswith((".xml", ".toml", ".pro", ".gradle", ".kts")) or re.search(r"(^|/)(debug|dev|local)/", rel):
        return
    for i, line in enumerate(text.split("\n"), 1):
        if comment(line) or len(line) > 5000 or "org.gradle.jvmargs" in line:
            continue
        if re.search(r"-agentlib:jdwp|-Xrunjdwp", line) and not re.search(r"address=(localhost|127\.)", line):
            out.add("RUN-01", rel, i, line, "a debugger can connect")
        if re.search(r"jmxremote\.(authenticate|ssl)=false", line):
            out.add("RUN-01", rel, i, line, "JMX without a login or TLS")
        if re.search(r"-Dio\.ktor\.development=true|--spring\.devtools", line):
            out.add("RUN-01", rel, i, line, "development mode")


# ---- settings of servers

def flat(text):
    """Settings of a YAML file as dotted names: [(name, value, line)]."""
    out, path = [], []
    for i, line in enumerate(text.split("\n"), 1):
        m = re.match(r"^(\s*)(?:- )?([\w.\-\"'/]+)\s*:(?:\s+(.*))?$", line)
        if not m or line.lstrip().startswith("#"):
            continue
        while path and path[-1][0] >= len(m[1]):
            path.pop()
        path.append((len(m[1]), m[2].strip("\"'")))
        v = re.sub(r"\s+#.*", "", m[3] or "").strip().strip("\"'")
        if v:
            out.append((".".join(p for _, p in path), v, i))
    return out


def hocon(text):
    """application.conf of Ktor: { } and dots."""
    out, path = [], []
    for i, line in enumerate(text.split("\n"), 1):
        line = re.sub(r"(^|\s)(#|//).*", "", line)
        m = re.match(r"\s*([\w.\"-]+)\s*(?:=|:)?\s*\{", line)
        if m and "}" not in line:
            path.append(m[1].strip('"'))
            continue
        m = re.match(r"\s*([\w.\"-]+)\s*[=:]\s*(.+?)\s*,?$", line)
        if m:
            out.append((".".join([*path, m[1].strip('"')]), m[2].strip().strip('"'), i))
        elif line.strip().startswith("}") and path:
            path.pop()
    return out


NAMES = re.compile(r"(?i)(encoder|policy|length|expire|expiration|url|uri|path|file|location|field|label|message|title|prompt|name|type|class|format|hint|min|max|error|forgot|reset|change|confirm|validity|header|alias|names|secrets|_id|\.id|lifetime|ttl|enabled|parameters)$")


def settings(out, rel, text):
    low = rel.lower()
    if re.search(r"(?i)(^|/)(\.github/|locales?/|i18n/|lang/|openapi|swagger|schemas?/|detekt|\.editorconfig|renovate|codecov)", rel) or low.endswith(("google-services.json", ".versions.toml")):
        if low.endswith("google-services.json"):
            return
        if not low.endswith(".versions.toml"):
            return
    if low.endswith((".yml", ".yaml")):
        got = flat(text)
    elif low.endswith(".conf"):
        got = hocon(text)
    elif low.endswith(".json"):
        got = [(m[1], m[2].strip('"'), n) for m, n, line in lines(text, r'"([\w.-]+)"\s*:\s*("[^"]*"|\w+)')]
    elif low.endswith(".versions.toml"):
        return
    else:
        got = [(m[1].strip(), m[2].strip().strip("\"'"), n) for m, n, line in lines(text, r"(?m)^[ \t]*(?:export\s+)?([^#!\s=:;][^=:\n]*?)[ \t]*[=:][ \t]*(.+?)[ \t]*$")]
    if re.search(r"(?i)test-?(suite|data|vectors?|fixtures?)|/META-INF/", "/" + rel):
        got = []
    row = text.split("\n")
    server = re.search(r"(^|/)application[\w-]*\.(ya?ml|properties|conf)$|ktor|spring", low + text[:2000].lower()) is not None
    for k, v, n in got:
        code = row[n - 1] if 0 < n <= len(row) else ""
        key, val = k.lower(), v.lower()
        last = re.split(r"[.:]", key)[-1]
        if (re.search(r"(?i)(pass(word|wd|phrase)?|pwd|secret|token|api_?-?key|private_?-?key|access_?-?key|client_?-?secret|psk|community)$", last) and not NAMES.search(last) and real_secret(v) or KEYLIKE.search(v)) and not re.search(r"(?i)messages?(_\w+)?\.properties|strings|translations", low) and not v.startswith(("${", "$", "ENC(", "vault:", "env:")):
            out.add("SEC-02", rel, n, code, k)
        if not server:
            continue
        if key.endswith("management.endpoints.web.exposure.include") and "*" in v or key.endswith(("spring.h2.console.enabled", "spring.h2.console.settings.web-allow-others", "management.endpoint.shutdown.enabled", "management.endpoint.heapdump.enabled")) and val in ("true", "always") or key.endswith("server.error.include-stacktrace") and val == "always" or re.search(r"(allowed-?origins?|cors\.\w*origins?|allowedhosts)$", key) and v.strip("[]\"' ") == "*" or key.endswith("management.security.enabled") and val == "false":
            out.add("RUN-04", rel, n, code, f"{k}: {v}")
        if key.endswith("ktor.development") and val == "true" or key == "development" and val == "true" and "ktor" in text:
            out.add("RUN-01", rel, n, code, "development mode of Ktor: files are loaded again, and errors go to the caller")
        if re.search(r"(max-?(file|request|http-form-post)-?size|maxrequestsize|max-swallow-size)$", key) and re.match(r"-1|0$|\d+\s*GB", v, re.I):
            out.add("WEB-08", rel, n, code, f"{k}: {v}")


# ---- manifests, resources

def markup(out, rel, text, name, source, texts):
    at = lambda p: text.count("\n", 0, p) + 1
    row = text.split("\n")
    code = lambda n: row[n - 1] if n <= len(row) else ""
    if name == "androidmanifest.xml":
        manifest(out, rel, text, at, code, source, texts)
    if "<network-security-config" in text[:3000]:
        for m in re.finditer(r"cleartextTrafficPermitted\s*=\s*\"true\"|<certificates\s[^>]*src\s*=\s*\"(user|@raw/[^\"]+)\"", text):
            before = text[:m.start()]
            if before.rfind("<debug-overrides") > before.rfind("</debug-overrides>"):
                continue
            n = at(m.start())
            if "cleartext" in m[0]:
                host = re.search(r"<domain[^>]*>([^<]+)", text[m.start():m.start() + 400]) if before.rfind("<domain-config") > before.rfind("</domain-config") else None
                if not (host and re.match(r"(localhost|127\.|10\.0\.2\.2)", host[1].strip())):
                    out.add("NET-08", rel, n, code(n), "clear text is allowed" + (f" for {host[1].strip()}" if host else " for every address"))
            elif m[1] == "user":
                out.add("TLS-04", rel, n, code(n), "certificates added by the user are trusted")
        for m in re.finditer(r"<pin-set([^>]*)>(.*?)</pin-set>", text, re.S):
            pins = len(re.findall(r"<pin\b", m[2]))
            if pins < 2 or "expiration" not in m[1]:
                n = at(m.start())
                out.add("TLS-07", rel, n, code(n), ("only one pin" if pins < 2 else "") + ("; " if pins < 2 and "expiration" not in m[1] else "") + ("no end date" if "expiration" not in m[1] else ""))
    if re.search(r"<paths\b", text[:1500]):
        for m in re.finditer(r"<(root-path|external-path|files-path|cache-path|external-files-path|external-cache-path|external-media-path)\b([^>]*)", text):
            p = re.search(r"path\s*=\s*\"([^\"]*)\"", m[2])
            if m[1] == "root-path" or p and p[1] in (".", "", "/", "./"):
                n = at(m.start())
                out.add("STO-04", rel, n, code(n), f"{m[1]} with path=\"{p[1] if p else ''}\"")
    if re.search(r"(^|/)res/values/", rel):
        for m in re.finditer(r"<string\s+name=\"([^\"]+)\"[^>]*>([^<]+)</string>", text):
            v = m[2].strip()
            if KEYLIKE.search(v) and not re.match(r"AIza", v) or re.search(r"(?i)(api_?key|secret|password|token|passwd|private_?key)$", m[1]) and real_secret(v) and re.search(r"\d", v) and len(v) > 7 and not re.search(r"(?i)hint|label|title|google_(api|maps|crash)", m[1]):
                out.add("SEC-03", rel, at(m.start()), code(at(m.start())), m[1])


def lowest(texts):
    """The lowest minSdk of the project; from Android 11 on, the system no longer lets a foreign app join a task."""
    got = [int(m[1]) for r, t in texts.items() if re.search(r"(?i)\.(gradle|kts|toml)$", r) for m in re.finditer(r"(?i)min-?_?Sdk\w*\s*(?:=|\()?\s*\"?(\d+)", t)]
    return min(got, default=0)


def manifest(out, rel, text, at, code, source, texts):
    debug = re.search(r"(^|/)src/(debug|androidTest|test|staging)/", rel) is not None
    app = re.search(r"<application\b[^>]*>", text, re.S)
    has = lambda a, v="true": re.search(rf"android:{a}\s*=\s*\"{v}\"", text)
    if debug:
        return
    m = has("debuggable")
    if m:
        out.add("AND-12", rel, at(m.start()), code(at(m.start())), "debuggable")
    m = has("testOnly")
    if m:
        out.add("AND-12", rel, at(m.start()), code(at(m.start())), "testOnly")
    m = has("usesCleartextTraffic")
    if m:
        out.add("NET-08", rel, at(m.start()), code(at(m.start())), "usesCleartextTraffic")
    if app and re.search(r"<activity", text):
        m = has("allowBackup", "false")
        q = has("allowBackup")
        if not m and not re.search(r"android:(dataExtractionRules|fullBackupContent)\s*=", app[0]) and (q or "android.intent.category.LAUNCHER" in text):
            n = at(q.start() if q else app.start())
            out.add("STO-03", rel, n, code(n), "data of the app goes into backups" if q else "allowBackup is not set, and that means yes")
    for m in re.finditer(r"<(activity|activity-alias|service|receiver|provider)\b([^>]*?)(/>|>(.*?)</\1>)", text, re.S):
        head, inner = m[2], m[4] or ""
        name = re.search(r"android:name\s*=\s*\"([^\"]+)", head)
        name = name[1] if name else ""
        told = re.search(r"android:exported\s*=\s*\"(true|false)\"", head)
        open_ = told[1] == "true" if told else "<intent-filter" in inner
        guard = re.search(r"android:(permission|readPermission|writePermission)\s*=", head)
        n = at(m.start())
        if open_ and not guard and "android.intent.category.LAUNCHER" not in inner and "android.appwidget.action" not in inner and not re.search(r"android\.(service\.quicksettings|intent\.action\.(BOOT_COMPLETED|MY_PACKAGE_REPLACED|LOCKED_BOOT))|com\.google\.(firebase|android\.gms)|androidx\.", inner + name):
            web = "android.intent.category.BROWSABLE" in inner
            out.add("AND-01", rel, n, code(n), f"{m[1]} {name}" + ("; exported is not set, and the filter opens it" if not told else "") + ("; opened by links" if web else ""), [name.rsplit(".", 1)[-1]])
        if m[1] == "activity" and re.search(r"launchMode\s*=\s*\"singleTask\"", head) and "taskAffinity" not in head and not (app and re.search(r"taskAffinity\s*=\s*\"\"", app[0])) and open_ and lowest(texts) < 30:
            out.add("AND-15", rel, n, code(n), f"{name}: singleTask, and on Android 10 and older any app can join its task", [name.rsplit(".", 1)[-1]])
    names = set(re.findall(r"<permission\s[^>]*?android:name\s*=\s*\"([^\"]+)", text, re.S))
    for m in re.finditer(r"<permission\s([^>]*)>", text, re.S):
        level = re.search(r"protectionLevel\s*=\s*\"([^\"]+)", m[1])
        if not level or "signature" not in level[1]:
            who = re.search(r"android:name\s*=\s*\"([^\"]+)", m[1])
            out.add("AND-14", rel, at(m.start()), code(at(m.start())), f"{who[1] if who else ''}: {level[1] if level else 'no protectionLevel, which means normal'}")
    for m in re.finditer(r"android:(?:permission|readPermission|writePermission)\s*=\s*\"([^\"]+)", text):
        if not m[1].startswith(("android.", "com.google.", "com.android.", "androidx.", "$")) and m[1] not in names and not any(m[1] in t for r, t in texts.items() if r != rel and r.lower().endswith("androidmanifest.xml") and "<permission" in t):
            out.add("AND-14", rel, at(m.start()), code(at(m.start())), f"{m[1]} is not defined here; the first app that defines it gives it to whom it likes")
    for m in re.finditer(r"<uses-permission(?:-sdk-\d+)?\s([^>]*)>", text, re.S):
        who = re.search(r"android:name\s*=\s*\"(?:android\.permission\.|com\.android\.\w+\.permission\.)?([\w.]+)", m[1])
        if not who or "tools:node=\"remove\"" in m[1]:
            continue
        n = at(m.start())
        if who[1] in HARD:
            out.add("AND-07", rel, n, code(n), f"{who[1]}: a right over the whole device")
        elif who[1] in USES and source and not re.search(USES[who[1]], source):
            out.add("AND-07", rel, n, code(n), f"{who[1]}: nothing in the Kotlin code uses it")


def devices(out, source, units):
    """An app for a panel or a shared tablet, without a word about who manages the device."""
    if not re.search(r"(?i)kiosk|lockTask|DevicePolicyManager|shared tablet|wall panel", source):
        return
    if not re.search(r"startLockTask|setLockTaskPackages|lockTaskMode|if_whitelisted", source):
        for u in units:
            m = re.search(r"(?i)kiosk|shared tablet|wall panel", u.source)
            if m and not is_test(u.path):
                n = u.source.count("\n", 0, m.start()) + 1
                out.add("RUN-05", u.path, n, u.lines[n - 1], "the app speaks of a fixed panel, and lock task mode is nowhere switched on")
                return


# ---- expect and actual

GUARDS = (("a limit", r"coerceIn|coerceAt|\brequire\(|\bcheck\(| !?in [\w.]+\.\."), ("encryption", r"(?i)encrypt|keystore|keychain|cipher|SecItem|EncryptedShared"), ("a check of the certificate", r"(?i)certificate|serverTrust|pinning|pinner"), ("an exception", r"\bthrow\b"))


def both_sides(out, units):
    table = {}
    for u in units:
        if is_test(u.path):
            continue
        for f in u.funcs:
            if f.kind == "fun" and "actual" in f.mods or f.cls is not None and "actual" in getattr(f.cls.node, "mods", ()) and f.kind == "fun":
                table.setdefault((u.package, f.scope if f.cls is not None else f.name, len(f.params)), []).append(f)
        for f in u.funcs:
            if f.kind == "fun" and "actual" in f.mods and f.body is not None and re.search(r"\bTODO\(|NotImplementedError|not (yet )?(implemented|supported)", u.text(f.line, f.end)):
                out.add("NAT-09", u.path, f.line, u.lines[f.line - 1], f"{f.name} is not made for this platform", [f.name])
    for (_, name, _), fs in table.items():
        if len(fs) < 2:
            continue
        texts = [(f, f.unit.text(f.line, f.end)) for f in fs]
        if any(re.search(r"\bTODO\(|NotImplementedError", t) for _, t in texts):
            continue
        for what, pat in GUARDS[:3]:
            yes = [f for f, t in texts if re.search(pat, t)]
            no = [f for f, t in texts if not re.search(pat, t)]
            if yes and no and re.search(r"(?i)save|store|put|write|set|send|encrypt|secure|validate|connect|token|password|speed|limit", name):
                f = no[0]
                out.add("NAT-09", f.unit.path, f.line, f.unit.lines[f.line - 1], f"{name}: {what} only in {', '.join(sorted({g.unit.path.rsplit('/', 1)[-1] for g in yes}))[:80]}", [name], once=("NAT-09", name))
                break


# ---- libraries and keys

def libraries(out, root, facts, dates, day):
    libs = (facts or {}).get("libraries")
    libs = libs if libs is not None else deps.find(root)
    for x in libs:
        if is_test(x["file"]) or "inside" in x["how"] and x["file"].lower().endswith((".apk", ".aab", ".apks", ".xapk")):
            continue                                # binaries.py says it for the finished app
        shown = f"{x['name']} {x['version']}"
        for why in deps.attention(x, dates, day):
            if x.get("scope", "") and "test" in x["scope"].lower() and " known: " not in why:
                continue
            if why.startswith("Kotlin "):
                continue                            # OLD-01 says it at the version
            rule = "PKG-01" if " known: " in why else "OLD-08" if re.search(r"switched off", why) else "OLD-05" if "coroutines from the time" in why else "OLD-04" if re.search(r"kotlin-android-extensions|anko", x["name"]) else "PKG-02"
            out.add(rule, x["file"], x["line"], shown, f"{shown}: {why}", [x["name"].split(":")[-1]], once=shown)


def keys(out, root, files):
    for p in files:
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        low = rel.lower()
        if low.endswith((".jks", ".keystore", ".p12", ".pfx", ".bks", ".p8", ".pepk")) and not is_test(rel) and not re.search(r"(?i)truststore|cacerts", low):
            debug = "debug" in os.path.basename(low)
            if not debug:
                out.add("SEC-07", rel, 0, "", "a store with keys", [os.path.basename(rel)])
        elif low.endswith((".pem", ".key")) and os.path.getsize(p) < 100_000 and not is_test(rel) and not is_example(rel):
            with open(p, "rb") as fh:
                if re.search(rb"-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----", fh.read()):
                    out.add("SEC-07", rel, 1, "", "a private key", [os.path.basename(rel)])
