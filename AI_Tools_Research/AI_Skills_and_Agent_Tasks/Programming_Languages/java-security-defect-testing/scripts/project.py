"""Everything beside the source: build files, settings of frameworks and servers, start commands, manifests, containers and compiled archives."""
import datetime as dt
import os
import re
import xml.etree.ElementTree as ET

import classes
import deps
import legacy
from checks_sec import KEYLIKE, LOCAL, NAMESPACE, PLACEHOLDER, SECRET
from jlook import is_test

SKIP = {".git", ".hg", ".svn", "node_modules", ".gradle", ".idea", "__pycache__", "target", ".m2"}
START = re.compile(r"(?i)(\.(sh|bash|bat|cmd|ps1|service|conf|ini|env|plist|options|vmoptions|jnlp|desktop|init|rc|yml|yaml|launch)|(^|/)(setenv|jvm\.options|procfile|makefile|\.mavenrc|jvm\.config|dockerfile[\w.-]*|[\w.-]*\.dockerfile|environment|start\w*|run\w*))$")
CONFIG = re.compile(r"(?i)\.(properties|ya?ml|conf|cfg|ini|toml|json|xml|env)$")
WRAPPER = re.compile(r"(gradle|maven)-wrapper\.jar$")


class Out:
    """Findings outside the Java source, one for each check, file, line and note."""

    def __init__(self):
        self.items, self.seen = [], {}

    def add(self, rule, file, line, code, note="", names=(), once=None):
        key = (rule, file, once if once is not None else line)
        if key in self.seen:
            old = self.seen[key]
            if note and note not in old["note"] and len(old["note"]) < 300:
                old["note"] = old["note"] + "; " + note if old["note"] else note
            return
        hide = rule in ("SEC-01", "JVM-04", "JAR-07")
        code = re.sub(r'("|\')[^"\']*\1', '"<hidden>"', re.sub(r"(?i)((?:password|passwd|pwd|secret|token|key)[\w.-]*\s*[=:>]\s*)[^\s<]+", r"\1<hidden>", code)) if hide else code
        f = {"rule": "JAVA-" + rule, "file": file, "line": line, "code": code.strip()[:300], "note": note[:400], "names": sorted({n for n in names if n})[:8]}
        self.seen[key] = f
        self.items.append(f)


def run(base, units, facts=None, today=None):
    out = Out()
    files = []
    for b, dirs, fs in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        files += [os.path.join(b, n) for n in sorted(fs)]
    day = (today or dt.date.today()).isoformat()
    dates = (facts or {}).get("dates") or {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    texts = {}
    for p in files:
        rel = os.path.relpath(p, base).replace(os.sep, "/")
        low = rel.lower()
        if is_test(rel) or os.path.getsize(p) > 3_000_000:
            continue
        name = os.path.basename(low)
        if name in ("pom.xml", "build.xml", "ivy.xml", "web.xml", "androidmanifest.xml") or low.endswith((".gradle", ".gradle.kts", ".mf", ".bnd", ".policy", ".security", ".jnlp", ".pom")) or START.search(low) or CONFIG.search(low) or name in (".java-version", ".sdkmanrc", "java.security", "module.xml") or "." not in name:
            try:
                with open(p, "rb") as fh:
                    raw = fh.read()
                if b"\0" in raw[:4000]:
                    continue
                texts[rel] = raw.decode("utf-8", "replace").replace("\r\n", "\n")
            except OSError:
                continue
    builds(out, texts, units, dates, day)
    for rel, text in texts.items():
        low = rel.lower()
        name = os.path.basename(low)
        if name.startswith("dockerfile") or low.endswith(".dockerfile"):
            docker(out, rel, text, dates, day)
        start(out, rel, text, dates, day)
        if CONFIG.search(low) and name not in ("package.json", "package-lock.json", "pom.xml", "build.xml"):
            settings(out, rel, text)
        if low.endswith(".xml"):
            markup(out, rel, text, name, dates, day)
        if low.endswith((".mf", ".bnd")) or name in ("config.ini", "osgi.bnd"):
            osgi(out, rel, text)
        if low.endswith((".policy", ".security")) or name in ("java.security", "java.policy"):
            security(out, rel, text)
        if low.endswith(".jnlp"):
            out.add("OLD-02", rel, 1, "", "Java Web Start; gone since Java 11")
    for rule, file, line, shown, why in legacy.libraries(base, facts, today):
        out.add(rule, file, line, shown, f"{shown}: {why}", once=shown)
    libs = (facts or {}).get("libraries")
    for x in libs if libs is not None else deps.find(base):
        if x["name"].endswith("log4j-core") and re.match(r"2\.(\d|1[0-4])(\D|$)", x["version"] or ""):
            out.add("LOG-04", x["file"], x["line"], f"{x['name']} {x['version']}", f"log4j-core {x['version']} evaluates ${{...}} in messages", once="log4j")
    archives(out, base, files, dates, day)
    return out.items


def lines(text, pattern, flags=0):
    for m in re.finditer(pattern, text, flags):
        n = text.count("\n", 0, m.start()) + 1
        yield m, n, text.split("\n", n)[n - 1] if n <= text.count("\n") + 1 else ""


def comment(line):
    return line.strip().startswith(("#", "//", "<!--", "*", "REM ", "rem ", "::"))


def java_ended(v, dates, day):
    """Is this Java version without security fixes? Gives (version, last day)."""
    v = re.sub(r"^1\.(\d+).*", r"\1", str(v)) if not re.match(r"1\.[0-4]\b", str(v)) else re.match(r"1\.\d", str(v))[0]
    v = v if v.startswith("1.") else re.match(r"\d*", v)[0]
    last = dates.get("java", {}).get(v)
    return (v, last) if last and deps.ended(last, day) else None


def tell(v, last):
    return f"Java {v}: no security fixes" + (f" since {last}" if last[:4].isdigit() else "")


def own_modules(texts):
    """artifactId of each module of this project."""
    out = set()
    for rel, text in texts.items():
        if rel.lower().endswith("pom.xml"):
            m = re.search(r"<artifactId>\s*([^<\s]+)", re.sub(r"<parent>.*?</parent>|<!--.*?-->", "", text, flags=re.S))
            if m:
                out.add(m[1])
    return out


def builds(out, texts, units, dates, day):
    mine = own_modules(texts)
    lint, tops, stated = False, [], False
    root_sources = [u for u in units if not is_test(u.path)]
    for rel, text in texts.items():
        name = os.path.basename(rel.lower())
        if name == "pom.xml" or name.endswith(".pom"):
            tops.append(rel)
            pom(out, rel, text, dates, day, mine)
            stated = stated or bool(re.search(r"<(release|source|target|maven\.compiler\.\w+|java\.version|jdk\.version)>\s*[\d$]", text)) or "<parent>" in text
        elif name.endswith((".gradle", ".gradle.kts")):
            tops.append(rel)
            gradle(out, rel, text, dates, day)
            stated = stated or bool(re.search(r"(source|target)Compatibility|languageVersion|JavaVersion|options\.release", text))
        elif name == "build.xml" and "<project" in text:
            tops.append(rel)
            ant(out, rel, text, dates, day)
            stated = stated or bool(re.search(r"<javac[^>]*(source|release|target)=", text))
        elif name == "gradle-wrapper.properties" or name == "maven-wrapper.properties":
            if "distributionSha256Sum" not in text:
                m = re.search(r"distributionUrl=.*", text)
                out.add("BLD-02", rel, text.count("\n", 0, m.start()) + 1 if m else 1, m[0] if m else "", "distributionSha256Sum is missing")
            if re.search(r"distributionUrl=http\\?://", text):
                out.add("BLD-01", rel, 1, "", "the build tool itself is downloaded over http")
        elif name == "gradle.properties":
            for m, n, line in lines(text, r"(?m)^\s*(org\.gradle\.dependency\.verification\s*=\s*(off|lenient))", re.M):
                out.add("BLD-06", rel, n, line, m[1])
        lint = lint or bool(re.search(r"-Xlint|errorprone|spotbugs|checkerframework|find-?sec-?bugs|sonar|nullaway", text)) and name.endswith((".xml", ".gradle", ".kts", ".pom"))
    if tops and root_sources:
        top = min(tops, key=lambda p: (p.count("/"), p))
        if not lint:
            out.add("BLD-10", top, 1, "", "-Xlint is nowhere switched on, and no analyzer runs in the build", once="lint")
        if not stated:
            out.add("BLD-07", top, 1, "", "no file says for which Java version this is built", once="version")


CORE = {"maven-compiler-plugin", "maven-surefire-plugin", "maven-jar-plugin", "maven-resources-plugin", "maven-install-plugin", "maven-deploy-plugin", "maven-clean-plugin", "maven-site-plugin", "maven-war-plugin", "maven-ear-plugin", "maven-ejb-plugin", "maven-rar-plugin"}


def pom(out, rel, text, dates, day, mine=()):
    try:
        e = deps.xml(text)
    except (ET.ParseError, ValueError):
        e = None
    for m, n, line in lines(text, r"<(?:repository|pluginRepository|snapshotRepository|mirror)>.*?</(?:repository|pluginRepository|snapshotRepository|mirror)>", re.S):
        u = re.search(r"<url>\s*(http://[^<]+)", m[0])
        if u and not LOCAL.match(u[1]):
            out.add("BLD-01", rel, n + m[0].count("\n", 0, u.start()), u[0], u[1][:80])
    repos = re.findall(r"<repositories>.*?</repositories>", text, re.S)
    many = [r for r in re.findall(r"<repository>.*?</repository>", "".join(repos), re.S)]
    if many:
        n = text.count("\n", 0, text.index("<repositories>")) + 1
        out.add("BLD-05", rel, n, "<repositories>", f"{len(many)} more than Maven Central, and every library may come from each of them")
    values = {deps.tag(c): (c.text or "").strip() for p in (e.iter() if e is not None else ()) if deps.tag(p) == "properties" for c in p}
    for m, n, line in lines(text, r"<dependency>.*?</dependency>|<plugin>.*?</plugin>", re.S):
        a = re.search(r"<artifactId>\s*([^<\s]+)", m[0])
        v = re.search(r"<version>\s*([^<]+?)\s*</version>", m[0])
        scope = re.search(r"<scope>\s*(\w+)", m[0])
        plugin = m[0].startswith("<plugin")
        ver = deps.fill(v[1], values) if v else None
        shown = f"{a[1] if a else '?'} {ver or 'without a version'}"
        if ver and re.search(r"^(LATEST|RELEASE)$|^[\[(].*[,\])]|\+$", ver) and not re.fullmatch(r"\[[^,]+\]", ver):
            out.add("BLD-08" if plugin else "BLD-03", rel, n, shown, shown)
        elif plugin and not ver and a and a[1] not in CORE and "<pluginManagement>" not in text and "<parent>" not in text:
            out.add("BLD-08", rel, n, shown, shown)
        if ver and "SNAPSHOT" in ver and not plugin and not (a and a[1] in mine):
            out.add("BLD-04", rel, n, shown, shown)
        if a and re.match(r"(junit|testng|mockito|assertj|hamcrest|h2$|hsqldb|spring-boot-devtools|powermock|wiremock|jmh)", a[1]) and not plugin and not (scope and scope[1] in ("test", "provided", "runtime")) and "<dependencyManagement>" not in text[:text.find(m[0])].split("</dependencyManagement>")[-1] and "optional" not in m[0]:
            if not re.match(r"(h2$|hsqldb)", a[1]):
                out.add("BLD-04", rel, n, shown, f"{a[1]} without the test scope")
        if scope and scope[1] == "system":
            p = re.search(r"<systemPath>\s*([^<]+)", m[0])
            out.add("BLD-09", rel, n, shown, f"{shown} from {p[1].strip() if p else 'a folder'}")
    for m, n, line in lines(text, r"<(skipTests|maven\.test\.skip|skipITs|dependency-check\.skip|spotbugs\.skip|enforcer\.skip|maven\.test\.failure\.ignore|testFailureIgnore)>\s*true"):
        out.add("BLD-06", rel, n, line, m[1])
    for m, n, line in lines(text, r"<(failOnError|failOnViolation|checksumPolicy|failBuildOnCVSS)>\s*(false|ignore|warn|1[1-9])\s*<"):
        if m[1] != "checksumPolicy" or m[2] != "false":
            out.add("BLD-06", rel, n, line, f"{m[1]} {m[2]}")
    for m, n, line in lines(text, r"<(?:maven\.compiler\.)?(source|target|release|java\.version|jdk\.version)>\s*([^<\s]+)\s*<"):
        v = deps.fill(m[2], values)
        got = java_ended(v, dates, day) if re.match(r"\d", v) else None
        if got:
            out.add("BLD-07", rel, n, line, tell(*got))
    if re.search(r"<plugin>(?:(?!</plugin>).)*(exec-maven-plugin|maven-antrun-plugin|download-maven-plugin)(?:(?!</plugin>).)*(https?://\S+?)[<\"]", text, re.S):
        m = re.search(r"(exec-maven-plugin|maven-antrun-plugin|download-maven-plugin)", text)
        if not re.search(r"<(sha256|sha512|md5|checksum)", text):
            out.add("BLD-02", rel, text.count("\n", 0, m.start()) + 1, m[0], f"{m[1]} downloads something and checks nothing")


def gradle(out, rel, text, dates, day):
    for m, n, line in lines(text, r"(?:url|uri)\s*(?:=|\()?\s*(?:uri\s*\()?\s*[\"'](http://[^\"']+)|allowInsecureProtocol\s*=\s*true|isAllowInsecureProtocol\s*=\s*true"):
        if not comment(line) and not (m[1] and LOCAL.match(m[1])):
            out.add("BLD-01", rel, n, line, (m[1] or m[0])[:80])
    block = [m for m, n, line in lines(text, r"(?:maven\s*\{|maven\s*\(|mavenLocal\s*\(|jcenter\s*\(|flatDir)") if not comment(line)]
    if block and not re.search(r"exclusiveContent|includeGroup|content\s*\{", text) and re.search(r"mavenCentral|google\(|gradlePluginPortal|maven\s*[\{(]", text):
        n = text.count("\n", 0, block[0].start()) + 1
        if re.search(r"dependencies\s*\{|repositories\s*\{", text):
            out.add("BLD-05", rel, n, block[0][0], "several repositories without content filters" + ("; mavenLocal() takes what lies on the machine" if "mavenLocal" in text else "") + ("; jcenter is closed" if "jcenter" in text else ""))
    for m, n, line in lines(text, r"""["']([\w.-]+:[\w.-]+):([^"':@]*(?:\+|latest\.\w+|\[[^"']*,[^"']*|SNAPSHOT))["']"""):
        if not comment(line):
            out.add("BLD-04" if "SNAPSHOT" in m[2] else "BLD-03", rel, n, line, f"{m[1]} {m[2]}")
    for m, n, line in lines(text, r"""apply\s*\(?\s*from\s*[:=]\s*["'](https?://[^"']+)"""):
        out.add("BLD-08", rel, n, line, m[1][:80])
    for m, n, line in lines(text, r"""id\s*\(?\s*["']([\w.-]+)["']\s*\)?\s*version\s*\(?\s*["']([^"']*(?:\+|latest)[^"']*)"""):
        out.add("BLD-08", rel, n, line, f"{m[1]} {m[2]}")
    for m, n, line in lines(text, r"flatDir|fileTree\s*\([^)]*(?:\.jar|lib)[^)]*\)|(?:implementation|compile|api|runtimeOnly)\s*\(?\s*files\s*\([^)]*\)"):
        if not comment(line):
            out.add("BLD-09", rel, n, line, m[0][:80])
    for m, n, line in lines(text, r"(?:test\w*\s*\{[^}]*(?:enabled\s*=\s*false)|tasks\.test[^\n]*enabled\s*=\s*false|ignoreFailures\s*=\s*true|abortOnError\s*(?:=\s*)?false|checkReleaseBuilds\s*(?:=\s*)?false|failBuildOnCVSS\s*=\s*1[1-9]|verification\w*\s*=\s*[\"']?off)"):
        if not comment(line):
            out.add("BLD-06", rel, n, line, re.sub(r"\s+", " ", m[0])[:80])
    for m, n, line in lines(text, r"(?:sourceCompatibility|targetCompatibility|options\.release|languageVersion)[^\n]*?(?:VERSION_)?(1[._]\d+|\d+)\b"):
        got = java_ended(m[1].replace("_", "."), dates, day)
        if got and not comment(line):
            out.add("BLD-07", rel, n, line, tell(*got))
    for m, n, line in lines(text, r"release\s*\{[^}]*(?:debuggable|isDebuggable)\s*=?\s*true|options\.debug\s*=\s*true"):
        out.add("BLD-10", rel, n, line, re.sub(r"\s+", " ", m[0])[:60])
    for m, n, line in lines(text, r"new URL\s*\(\s*[\"'](https?://[^\"']+)|ant\.get\s*\(|\bdownload\s*\{|task\s+\w*download\w*"):
        if not re.search(r"sha256|sha512|checksum|Verify", text) and not comment(line):
            out.add("BLD-02", rel, n, line, (m[1] or m[0])[:80])
    android(out, rel, text, dates, day)


API = {14: "4.0", 15: "4.0", 16: "4.1", 17: "4.2", 18: "4.3", 19: "4.4", 21: "5.0", 22: "5.1", 23: "6.0", 24: "7.0", 25: "7.1", 26: "8.0", 27: "8.1", 28: "9", 29: "10", 30: "11", 31: "12", 32: "12.1", 33: "13", 34: "14", 35: "15", 36: "16"}


def android(out, rel, text, dates, day):
    for m, n, line in lines(text, r"(minSdk|targetSdk)(?:Version|Preview)?\s*(?:=|\()?\s*(\d+)|android:(minSdk|targetSdk)Version=\"(\d+)\""):
        what, api = m[1] or m[3], int(m[2] or m[4])
        v = API.get(api) or ("4" if api < 14 else None)
        if v is None:
            continue
        c, last = deps.cycle("android", v, dates)
        if last and deps.ended(last, day) or api < 14:
            if what == "targetSdk" or api < 26:
                out.add("AND-11", rel, n, line, f"{what} {api} is Android {v}" + ("; " + {True: "the system switches newer protections off for this app"}[True] if what == "targetSdk" else ", which gets no security fixes"))


def ant(out, rel, text, dates, day):
    for m, n, line in lines(text, r"<get\s[^>]*src=\"([^\"]+)\"[^>]*>"):
        out.add("BLD-02", rel, n, line, m[1][:80])
        if m[1].startswith("http://"):
            out.add("BLD-01", rel, n, line, m[1][:80])
    for m, n, line in lines(text, r"<javac\b[^>]*>", re.S):
        t = m[0]
        v = re.search(r"(?:release|target|source)=\"(1\.\d|\d+)\"", t)
        got = java_ended(v[1], dates, day) if v else None
        if got:
            out.add("BLD-07", rel, n, line, tell(*got))
        if re.search(r"debug=\"(on|true|yes)\"", t):
            out.add("BLD-10", rel, n, line, "debug information in the product")
    for m, n, line in lines(text, r"<fileset\s[^>]*dir=\"([^\"]*lib[^\"]*)\"|<pathelement\s[^>]*location=\"([^\"]+\.jar)\""):
        out.add("BLD-09", rel, n, line, f"{m[1] or m[2]}: nobody can see from where and which version", once="lib")
    for m, n, line in lines(text, r"haltonfailure=\"(no|false|off)\"|failonerror=\"false\""):
        out.add("BLD-06", rel, n, line, m[0])
    for m, n, line in lines(text, r"<(import|include)\s[^>]*(?:file|url)=\"(https?://[^\"]+)"):
        out.add("BLD-08", rel, n, line, m[2][:80])


def docker(out, rel, text, dates, day):
    last_from, user = 0, None
    for i, line in enumerate(text.split("\n"), 1):
        m = re.match(r"\s*FROM\s+(\S+)", line, re.I)
        if m:
            last_from, user = i, None
            v = re.search(r"(?:openjdk|java|temurin|corretto|zulu\w*|jdk|jre|liberica\S*|tomcat|maven|gradle)[:\w/-]*?[:-](?:jdk-?|jre-?)?(\d+)(?:[.\-u]|$)", m[1], re.I)
            j = re.search(r"(?:jdk|jre|java)-?(\d+)", m[1], re.I)
            image = re.search(r"tomcat:(\d+(?:\.\d+)?)", m[1])
            if image:
                c, last = deps.cycle("tomcat", image[1], dates)
                if last and deps.ended(last, day):
                    out.add("OLD-08", rel, i, line, f"Tomcat {c}: no security fixes")
            got = java_ended(j[1] if j else v[1], dates, day) if (j or v and not re.search(r"(?i)tomcat|maven|gradle", m[1])) else None
            if got:
                out.add("OLD-05", rel, i, line, tell(*got))
            if re.match(r"(?:library/)?(openjdk|java)(:|$)", m[1]):
                out.add("BLD-11", rel, i, line, "this image is no longer maintained; eclipse-temurin or another supported one")
            elif ":" not in m[1].rsplit("/", 1)[-1] and "@" not in m[1] and not re.match(r"(?i)scratch|\$", m[1]) or m[1].endswith(":latest"):
                out.add("BLD-03", rel, i, line, f"{m[1]} without a fixed version")
        if re.match(r"\s*USER\s+(\S+)", line, re.I):
            user = re.match(r"\s*USER\s+(\S+)", line, re.I)[1]
        if re.search(r"(curl|wget|ADD\s+https?://)", line) and re.search(r"\.(jar|war|tar\.gz|zip|modl)\b|\|\s*(sh|bash)", line) and not re.search(r"sha(256|512)sum|gpg|--checksum", text):
            out.add("BLD-02", rel, i, line, "downloaded and not checked")
    if last_from and re.search(r"(?i)java|jar|jdk|jre|tomcat|temurin|corretto|jetty|wildfly", text) and user in (None, "root", "0"):
        out.add("BLD-11", rel, last_from, text.split("\n")[last_from - 1], "no USER, so Java runs as root")


def start(out, rel, text, dates, day):
    """Options of java, wherever they are written."""
    if rel.lower().endswith((".gradle", ".kts", "pom.xml", ".json", ".toml")) and "jvmArgs" not in text and "argLine" not in text:
        return
    for i, line in enumerate(text.split("\n"), 1):
        if comment(line) or len(line) > 5000 or "org.gradle.jvmargs" in line or "<argLine>" in line:      # options of the build tool and the tests
            continue
        if re.search(r"-agentlib:jdwp|-Xrunjdwp|-Xdebug\b", line):
            out.add("JVM-01", rel, i, line, (re.search(r"address=[^\s,\"']+", line) or ["jdwp"])[0])
        if re.search(r"jmxremote\.(authenticate|ssl)=false", line):
            out.add("JVM-02", rel, i, line, ", ".join(re.findall(r"jmxremote\.(?:authenticate|ssl)=false", line)))
        elif re.search(r"jmxremote\.port=", line) and not re.search(r"jmxremote\.(authenticate|password|access)", text):
            out.add("JVM-02", rel, i, line, "a port is opened, and nothing is said about login and TLS")
        if re.search(r"useCodebaseOnly=false|trustURLCodebase=true", line):
            out.add("RMI-04", rel, i, line, re.search(r"[\w.]*(useCodebaseOnly=false|trustURLCodebase=true)", line)[0])
        m = re.search(r"-Xverify:none|-noverify|-XX:-BytecodeVerification\w*|-Dcom\.sun\.net\.ssl\.checkRevocation=false|-Djdk\.internal\.httpclient\.disableHostnameVerification(=true)?|-Dcom\.sun\.jndi\.ldap\.object\.disableEndpointIdentification=true|-Djdk\.tls\.disabledAlgorithms=\S*|-Djdk\.security\.allowNonCaAnchor=true|--add-(opens|exports)[= ]\S+=ALL-UNNAMED|--illegal-access=\w+|-Dtrust_all_cert=true", line)
        if m:
            out.add("JVM-03", rel, i, line, m[0][:80], once=("borders" if m[0].startswith("--add") else i))
        m = re.search(r"-D([\w.-]*(?:password|passwd|pwd|secret|token|keyStorePassword|trustStorePassword)[\w.-]*)=[\"']?([^\s\"'$%{]+)", line, re.I)
        if m:
            out.add("JVM-04", rel, i, line, m[1])
        if re.search(r"--enable-native-access[= ]ALL-UNNAMED|--illegal-native-access=allow", line):
            out.add("NAT-05", rel, i, line, re.search(r"--(enable|illegal)-native-access\S*", line)[0])
        if re.search(r"-Djava\.security\.manager\b", line):
            out.add("JVM-07", rel, i, line, "java.security.manager" + ("; every right is given by the policy" if "AllPermission" in text else ""))
        if re.search(r"allowunsignedmodules=true", line, re.I):
            out.add("SCD-03", rel, i, line, "unsigned modules are allowed")
        if re.search(r"(?:^|\s|/|\")java(?:\.exe)?\"?\s+(?:-\S+\s+)*(-jar|-cp|-classpath|org\.|com\.)", line) and not re.search(r"-Xmx|-XX:MaxRAM|\$\{?\w*(OPTS|OPTIONS|ARGS)|%\w*(OPTS|OPTIONS)%", line):
            out.add("JVM-05", rel, i, line, "no -Xmx")
        elif re.search(r"\s-Xmx\d", line) and not re.search(r"ExitOnOutOfMemoryError|CrashOnOutOfMemoryError|OnOutOfMemoryError", text) and re.search(r"java|JAVA|jvm|JVM", line):
            out.add("JVM-05", rel, i, line, "goes on half alive after memory ran out; -XX:+ExitOnOutOfMemoryError is missing", once="oom")
        m = re.search(r"(?:jdk|jre|java)[-_/]?1\.([1-7])(?:\.0)?(?:_\d+)?\b", line)
        if m and not rel.lower().endswith((".md", ".xml")):
            got = java_ended("1." + m[1] if int(m[1]) < 5 else m[1], dates, day)
            if got:
                out.add("OLD-05", rel, i, line, tell(*got))
        if re.search(r"-osgi\.console|\s-console\s+\d+|osgi\.console\s*=\s*\S*\d+|osgi\.shell\.telnet", line):
            out.add("EMB-02", rel, i, line, "OSGi console on the network")
    if os.path.basename(rel) in (".java-version", ".sdkmanrc"):
        m = re.search(r"(?:java=)?(1\.\d|\d+)", text)
        got = java_ended(m[1], dates, day) if m else None
        if got:
            out.add("OLD-05", rel, 1, text.split("\n")[0], tell(*got))


def flat(text):
    """Settings of a YAML file as dotted names: [(name, value, line)]. Enough for plain settings files."""
    out, path = [], []
    for i, line in enumerate(text.split("\n"), 1):
        m = re.match(r"^(\s*)(?:- )?([\w.\-\"'/]+)\s*:(?:\s+(.*))?$", line)
        if not m or line.lstrip().startswith("#"):
            continue
        depth = len(m[1])
        while path and path[-1][0] >= depth:
            path.pop()
        path.append((depth, m[2].strip("\"'")))
        v = re.sub(r"\s+#.*", "", m[3] or "").strip().strip("\"'")
        if v:
            out.append((".".join(p for _, p in path), v, i))
    return out


def settings(out, rel, text):
    low = rel.lower()
    if low.endswith((".yml", ".yaml")):
        got = flat(text)
    elif low.endswith(".json"):
        got = [(m[1], m[2].strip('"'), n) for m, n, line in lines(text, r'"([\w.-]+)"\s*:\s*("[^"]*"|\w+)')]
    elif low.endswith(".xml"):
        got = [(m[1] or m[3] or m[5], (m[2] or m[4] or m[6] or ""), n) for m, n, line in lines(text, r'(?:name|key)="([\w.:-]+)"\s+value="([^"]*)"|<([\w.:-]+)>([^<>\n]+)</|(?<=\s)([\w-]*(?:[pP]assword|[sS]ecret|[pP]asswd)[\w-]*)="([^"]*)"')]
    else:
        got = [(m[1].strip(), m[2].strip().strip("\"'"), n) for m, n, line in lines(text, r"(?m)^[ \t]*(?:export\s+|set\s+)?([^#!\s=:;][^=:\n]*?)[ \t]*[=:][ \t]*(.+?)[ \t]*$")]
    names = {k.lower(): v for k, v, _ in got}
    row = text.split("\n")
    for k, v, n in got:
        code = row[n - 1] if 0 < n <= len(row) else ""
        key, val = k.lower(), v.lower()
        last = re.split(r"[.:]", key)[-1]
        if (SECRET.search(re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", re.split(r"[.:]", k)[-1]).replace("-", "_")) or last in ("password", "passwd", "pwd", "secret", "secretkey", "apikey", "keystorepassword", "truststorepassword")) and not re.search(r"(?i)(encoder|policy|length|expire|expiration|url|uri|path|file|location|field|label|message|title|prompt|name|type|class|format|hint|min|max|error|forgot|reset|change|confirm|validity|header)$", k) and not re.search(r"(?i)messages?(_\w+)?\.properties|/i18n/|/lang|/locale|labels|\.md$|translations", rel):
            if (not PLACEHOLDER.match(v) or val in ("password", "secret", "changeme", "admin", "test")) and not re.search(r"\s\w+\s|^(\{cipher\}|ENC\(|\$|@|/|classpath:|vault:|env:|file:|true$|false$|\d{1,3}$|<|\[|\{)", v) and len(v) > 1:
                out.add("SEC-01", rel, n, code, k)
        elif KEYLIKE.search(v):
            out.add("SEC-01", rel, n, code, k)
        if re.match(r"(?i)^(http|ftp|ldap|ws|tcp|mqtt)://", v) and not NAMESPACE.search(v) and not LOCAL.match(v) and re.search(r"(?i)url|uri|endpoint|host|server|address|broker|base|service", key) and not re.search(r"(?i)license|homepage|website|scm|docs?\b|xmlns|schema|organi[sz]ation|issue", key):
            out.add("PRT-02" if re.match(r"(?i)(tcp|mqtt)://", v) else "TLS-05", rel, n, code, f"{k}: {v[:60]}")
        if re.match(r"(?i)jdbc:.*(usessl=false|sslmode=disable|encrypt=false|trustservercertificate=true)", v):
            out.add("TLS-05", rel, n, code, f"{k}: the database is reached without TLS, or without checking its certificate")
        # Spring Boot and others
        if key.endswith("management.endpoints.web.exposure.include") and "*" in v or key.endswith(("management.endpoint.shutdown.enabled", "management.endpoint.env.show-values", "endpoints.shutdown.enabled", "spring.h2.console.enabled", "spring.h2.console.settings.web-allow-others", "management.endpoint.heapdump.enabled")) and val in ("true", "always") or key.endswith(("management.security.enabled", "endpoints.sensitive")) and val == "false" or key.endswith("security.ignored") and "*" in v:
            out.add("FRM-01", rel, n, code, f"{k}: {v}")
        if key.endswith(("server.error.include-stacktrace", "server.error.include-message", "server.error.include-exception", "server.error.include-binding-errors")) and val in ("always", "true", "on_param", "on-param") or key in ("debug", "spring.devtools.remote.secret", "spring.jpa.show-sql", "quarkus.http.test-host", "server.error.whitelabel") and val in ("true",) or re.match(r"logging\.level\.(root|org\.springframework(\.security|\.web)?|org\.hibernate\.(sql|type)\w*)$", key) and val in ("debug", "trace"):
            if key != "debug" or os.path.basename(low).startswith("application"):
                out.add("FRM-03", rel, n, code, f"{k}: {v}")
        if key.endswith("session.timeout") and re.match(r"-1|0[smh]?$", val) or key == "session-timeout" and re.match(r"-1|0$", val):
            out.add("ACC-04", rel, n, code, f"{k}: {v}")
        if re.search(r"session\.cookie\.(secure|http-?only)$", key) and val == "false":
            out.add("WEB-06", rel, n, code, f"{k}: {v}")
        if re.search(r"(allowed-?origins?|cors\.allowed-?origins?|access-control-allow-origin|http\.cors\.origins)$", key) and v.strip("\"'") == "*":
            out.add("WEB-07", rel, n, code, f"{k}: {v}")
        if re.search(r"ssl\.(enabled-?protocols?|protocol)$", key) and re.search(r"SSLv3|TLSv1(\.1)?(?![.\d])", v):
            out.add("TLS-03", rel, n, code, f"{k}: {v}")
        if re.search(r"\b(devmode|struts\.devmode)$", key) and val == "true" or re.search(r"enable\.dynamicmethodinvocation$", key) and val == "true":
            out.add("FRM-08", rel, n, code, f"{k}: {v}")
        if key in ("security.protocol", "sasl.mechanism") and v in ("PLAINTEXT",) or key in ("listeners", "advertised.listeners") and "PLAINTEXT://" in v and not re.search(r"localhost|127\.0", v) or key in ("allow_anonymous", "anonymousaccessallowed") and val == "true":
            out.add("PRT-02", rel, n, code, f"{k}: {v[:60]}")
        if re.search(r"(auto-?login|autologon|autologin\.enabled|trialmode|demo-?mode|demostation)", key) and val == "true":
            out.add("SCD-08", rel, n, code, f"{k}: {v}")
        if key.endswith("allowunsignedmodules") and val == "true":
            out.add("SCD-03", rel, n, code, "unsigned modules are allowed")
        if key in ("mail.smtp.auth", "spring.mail.properties.mail.smtp.auth") and val == "true" and not any("starttls" in x or "ssl" in x for x in names):
            out.add("NET-05", rel, n, code, "mail login without starttls")
        if "securitypolicy" in key.replace("-", "").replace("_", "") and val == "none" and re.search(r"(?i)opc", text):
            out.add("PRT-01", rel, n, code, f"{k}: {v}")
        if re.search(r"formatmsgnolookups$", key) and val == "false":
            out.add("LOG-04", rel, n, code, f"{k}: {v}")


def markup(out, rel, text, name, dates, day):
    at = lambda i: text.count("\n", 0, i) + 1
    row = text.split("\n")
    code = lambda n: row[n - 1] if n <= len(row) else ""
    if name == "web.xml" or "<web-app" in text[:3000]:
        for m in re.finditer(r"<security-constraint>.*?</security-constraint>", text, re.S):
            k = re.search(r"<http-method>\s*(\w+)", m[0])
            if k:
                n = at(m.start() + k.start())
                out.add("WEB-15", rel, n, code(n), "only " + ", ".join(re.findall(r"<http-method>\s*(\w+)", m[0])) + (" asks for a role" if "<auth-constraint" in m[0] else ""))
        for m in re.finditer(r"<session-timeout>\s*(-?\d+)", text):
            if int(m[1]) <= 0:
                out.add("ACC-04", rel, at(m.start()), code(at(m.start())), "never")
        for m in re.finditer(r"<(secure|http-only)>\s*false", text):
            out.add("WEB-06", rel, at(m.start()), code(at(m.start())), f"{m[1]} is false")
        for m in re.finditer(r"<param-name>\s*(listings|readonly|debug|development|javax\.faces\.STATE_SAVING_METHOD|cors\.allowed\.origins|allowedOrigins|struts\.devMode)\s*</param-name>\s*<param-value>\s*([^<]+?)\s*<", text):
            n = at(m.start())
            bad = {"listings": ("FRM-08", "true"), "readonly": ("FRM-08", "false"), "development": ("FRM-03", "true"), "javax.faces.STATE_SAVING_METHOD": ("FRM-08", "client"), "cors.allowed.origins": ("WEB-07", "*"), "allowedOrigins": ("WEB-07", "*"), "struts.devMode": ("FRM-08", "true")}.get(m[1])
            if bad and m[2] == bad[1]:
                out.add(bad[0], rel, n, code(n), f"{m[1]} is {m[2]}" + ("; anybody can write files" if m[1] == "readonly" else ""))
        for m in re.finditer(r"<servlet-class>\s*([\w.]*(?:InvokerServlet|AxisServlet|AdminServlet|H2Console|WebServlet|JMXProxyServlet)\w*)", text):
            out.add("FRM-08" if "Invoker" in m[1] else "FRM-01", rel, at(m.start()), code(at(m.start())), m[1])
    if name == "server.xml" and "<Connector" in text:
        for m in re.finditer(r"<Connector\b[^>]*>", text, re.S):
            n = at(m.start())
            if "AJP" in m[0] and not re.search(r"secret=\"[^\"]+", m[0]):
                out.add("FRM-08", rel, n, code(n), "AJP connector without a secret")
            if re.search(r"allowTrace=\"true\"", m[0]):
                out.add("FRM-08", rel, n, code(n), "allowTrace")
            p = re.search(r"(?:sslEnabledProtocols|sslProtocol|protocols)=\"([^\"]*)\"", m[0])
            if p and re.search(r"SSLv3|TLSv1(\.1)?(?![.\d])", p[1]):
                out.add("TLS-03", rel, n, code(n), p[1])
    if name == "tomcat-users.xml":
        for m in re.finditer(r"<user\s[^>]*roles=\"[^\"]*manager[^\"]*\"[^>]*>", text):
            out.add("FRM-01", rel, at(m.start()), "<user>", "a user for the Tomcat manager")
    if name == "context.xml":
        for m in re.finditer(r"\b(privileged|crossContext|allowLinking)=\"true\"", text):
            out.add("FRM-08", rel, at(m.start()), code(at(m.start())), m[0])
    for m in re.finditer(r"<constant\s+name=\"(struts\.devMode|struts\.enable\.DynamicMethodInvocation|struts\.ognl\.allowStaticMethodAccess)\"\s+value=\"true\"", text):
        out.add("FRM-08", rel, at(m.start()), code(at(m.start())), m[1])
    if "<mapper" in text[:2000] and "namespace=" in text[:3000]:
        for m in re.finditer(r"\$\{(\w[\w.]*)\}", text):
            n = at(m.start())
            out.add("SQL-03", rel, n, code(n), m[0], [m[1]])
    if name == "androidmanifest.xml":
        manifest(out, rel, text, at, code)
        android(out, rel, text, dates, day)
    if re.search(r"<network-security-config", text[:2000]):
        for m in re.finditer(r"cleartextTrafficPermitted=\"true\"|<certificates\s+src=\"user\"", text):
            before = text[:m.start()]
            if before.rfind("<debug-overrides") <= before.rfind("</debug-overrides>"):
                out.add("AND-05", rel, at(m.start()), code(at(m.start())), "certificates added by the user are trusted" if "user" in m[0] else "clear text is allowed")
    if name in ("module-permissions.xml", "module-permission.xml") or "<req-permission" in text:
        for m in re.finditer(r"<req-permission>.*?</req-permission>|<req-permission\b[^>]*>", text, re.S):
            k = re.search(r"<name>\s*([\w.]+)|name=\"([\w.]+)\"", m[0])
            what = (k[1] or k[2]) if k else ""
            if re.search(r"(?i)all|REFLECTION|LOAD_LIBRARIES|SHUTDOWN|EXEC|ACCESS_CLASS|MANAGE_EXECUTION|NETWORK_COMMUNICATION", what):
                out.add("SCD-03", rel, at(m.start()), code(at(m.start())), f"asks for {what}")


def manifest(out, rel, text, at, code):
    app = re.search(r"<application\b[^>]*>", text, re.S)
    for a, rule, note in (("debuggable", "AND-06", "debuggable"), ("usesCleartextTraffic", "AND-05", "clear text is allowed"), ("allowBackup", "AND-06", "data of the app goes into backups")):
        m = re.search(rf"android:{a}=\"true\"", text)
        if m:
            out.add(rule, rel, at(m.start()), code(at(m.start())), note)
    if app and "allowBackup" not in app[0]:
        out.add("AND-06", rel, at(app.start()), "<application>", "allowBackup is not set, and that means yes")
    for m in re.finditer(r"<(activity|service|receiver|provider)\b([^>]*?)(/>|>(.*?)</\1>)", text, re.S):
        head, inner = m[2], m[4] or ""
        name = re.search(r"android:name=\"([^\"]+)", head)
        out_ = re.search(r"android:exported=\"(true|false)\"", head)
        open_ = out_[1] == "true" if out_ else "<intent-filter" in inner
        if open_ and "android:permission=" not in head and "android.intent.category.LAUNCHER" not in inner:
            out.add("AND-01", rel, at(m.start()), code(at(m.start())), f"{m[1]} {name[1] if name else ''}" + ("; exported is not set, and the filter opens it" if not out_ else ""))
        if m[1] == "provider" and re.search(r"grantUriPermissions=\"true\"", head):
            out.add("AND-04", rel, at(m.start()), code(at(m.start())), f"provider {name[1] if name else ''} hands out rights to its files")


def osgi(out, rel, text):
    for m, n, line in lines(text, r"(?m)^DynamicImport-Package:\s*\*"):
        out.add("EMB-01", rel, n, line, "DynamicImport-Package: * takes every package from everybody")
    for m, n, line in lines(text, r"(?m)^(Premain-Class|Agent-Class|Launcher-Agent-Class):\s*(\S+)"):
        out.add("RFL-06", rel, n, line, f"{m[1]} {m[2]}")
    for m, n, line in lines(text, r"(?m)^\s*(osgi\.console|org\.osgi\.service\.http\.port|felix\.webconsole\.password)\s*=\s*(\S+)"):
        if m[1] == "osgi.console" or "password" in m[1]:
            out.add("EMB-02", rel, n, line, m[1])
    for m, n, line in lines(text, r"(?m)^Enable-Native-Access:\s*ALL-UNNAMED"):
        out.add("NAT-05", rel, n, line, "Enable-Native-Access: ALL-UNNAMED")


def security(out, rel, text):
    for m, n, line in lines(text, r"permission\s+java\.security\.AllPermission"):
        if not comment(line):
            grant = text[:m.start()].rfind("grant")
            whom = re.search(r"codeBase\s+\"([^\"]+)", text[grant:m.start()]) if grant >= 0 else None
            out.add("JVM-06", rel, n, line, "all rights" + (f" for {whom[1]}" if whom else " for all code"))
    for m, n, line in lines(text, r"(?m)^\s*(jdk\.(?:tls|certpath|jar)\.disabledAlgorithms|securerandom\.source|networkaddress\.cache\.ttl|crypto\.policy|jdk\.tls\.legacyAlgorithms)\s*=\s*(.*)"):
        v = m[2]
        if "disabledAlgorithms" in m[1] and (not v.strip() or not re.search(r"MD5|SSLv3|TLSv1\b|RC4", v)):
            out.add("JVM-06", rel, n, line, f"{m[1]} no longer names what is broken")
        elif m[1] == "networkaddress.cache.ttl" and v.strip() == "-1":
            out.add("JVM-06", rel, n, line, "an address is kept for ever")


# calls worth a look when there is only the compiled class
DANGER = {"java.lang.Runtime.exec": "starts programs", "java.lang.ProcessBuilder.start": "starts programs", "java.io.ObjectInputStream.readObject": "reads stored objects", "javax.script.ScriptEngine.eval": "runs scripts", "java.lang.System.load": "loads native code", "java.lang.System.loadLibrary": "loads native code", "java.lang.reflect.AccessibleObject.setAccessible": "opens private parts",
          "java.beans.XMLDecoder.readObject": "runs what the XML says", "java.rmi.registry.LocateRegistry.createRegistry": "opens RMI", "java.net.URLClassLoader.<init>": "loads classes from an address", "javax.naming.Context.lookup": "looks up names", "javax.naming.InitialContext.lookup": "looks up names", "sun.misc.Unsafe.putAddress": "writes memory", "java.net.ServerSocket.<init>": "listens on the network",
          "java.lang.ClassLoader.defineClass": "makes classes from bytes", "org.python.util.PythonInterpreter.exec": "runs Python", "groovy.lang.GroovyShell.evaluate": "runs Groovy"}
WEAK = {"DES", "DESede", "RC4", "ARCFOUR", "MD5", "SHA1", "SHA-1", "AES/ECB/PKCS5Padding", "DES/ECB/PKCS5Padding", "Blowfish", "SSLv3", "TLSv1"}


def archives(out, base, files, dates, day):
    unsigned, home = [], {}
    for p in files:
        rel = os.path.relpath(p, base).replace(os.sep, "/")
        low = rel.lower()
        if low.endswith(".class"):
            try:
                with open(p, "rb") as fh:
                    one_class(out, rel, "", classes.Class(fh.read()), dates, day)
            except (OSError, ValueError, KeyError, IndexError):
                pass
            continue
        if not low.endswith(classes.ARCHIVES) or low.endswith(".zip") or WRAPPER.search(low) or is_test(rel) and "/lib" not in low:
            continue
        try:
            found = classes.read_archive(p)
        except OSError:
            continue
        for a in found:
            where = a.inner or os.path.basename(rel)
            state, note = classes.signature(a) if any(n.endswith(".class") for n in a.entries) else ("", "")
            if state in ("broken", "weak"):
                out.add("JAR-02", rel, 0, where, f"{where}: {note}", once=(where, "sig"))
            elif state == "not signed" and not a.inner:
                unsigned.append(rel)
            for k in ("Premain-Class", "Agent-Class", "Launcher-Agent-Class"):
                if k in a.manifest:
                    out.add("RFL-06", rel, 0, where, f"{where}: {k} {a.manifest[k]}", once=(where, k))
            if a.manifest.get("Enable-Native-Access"):
                out.add("NAT-05", rel, 0, where, f"{where}: Enable-Native-Access", once=(where, "native"))
            for n in a.sizes:
                if re.search(r"(?i)\.(exe|scr|bat|cmd|ps1|vbs|sh|com|hta)$", n) or re.search(r"(^|/)\.\.(/|$)|^/", n):
                    out.add("JAR-06", rel, 0, where, f"{where}: {n}", once=(where, "odd"))
            calls, major, secret = {}, {}, []
            third = a.libs and a.libs[0][0].startswith(("org.apache", "org.springframework", "com.fasterxml", "com.google", "org.slf4j", "ch.qos", "io.netty", "org.eclipse", "org.bouncycastle"))
            for n, k in a.classes():
                major[k.major] = major.get(k.major, 0) + 1
                if third:
                    continue
                for c in k.calls():
                    if c in DANGER:
                        calls.setdefault(c, k.name)
                for t in k.texts():
                    if KEYLIKE.search(t) or re.search(r"(?i)(password|pwd)=[^;&\s${}%<]{3,}", t):
                        secret.append(k.name)
                for flags, name, desc in k.fields:
                    if flags & 0x0010 and desc == "Ljava/lang/String;" and re.search(r"(?i)^(\w*_)?(password|passwd|secret_?key|api_?key|private_?key)$", name):
                        secret.append(f"{k.name}.{name}")
            if calls:
                out.add("JAR-03", rel, 0, where, f"{where}: " + "; ".join(f"{v} {DANGER[c]} ({c.rsplit('.', 2)[-2]}.{c.rsplit('.', 1)[-1]})" for c, v in sorted(calls.items())[:8]), once=(where, "calls"))
            if secret:
                out.add("JAR-07", rel, 0, where, f"{where}: {', '.join(sorted(set(secret))[:5])}", once=(where, "secret"))
            if major:
                top = max(major)
                v = classes.java_of(top)
                got = java_ended(v, dates, day)
                if got:
                    out.add("JAR-04", rel, 0, where, f"{where}: {tell(*got)}", once=(where, "version"))
        if not low.endswith((".war", ".ear", ".apk")):
            folder = os.path.dirname(rel)
            for n in classes.names_of(p):
                home.setdefault((folder, n), []).append(os.path.basename(rel))
    pairs = {}
    for (folder, n), jars in home.items():
        if len(jars) > 1:
            pairs.setdefault((folder, tuple(sorted(jars)[:3])), []).append(n)
    for (folder, jars), names in sorted(pairs.items())[:20]:
        out.add("JAR-05", f"{folder}/{jars[0]}" if folder else jars[0], 0, jars[0], f"{len(names)} classes also in {', '.join(jars[1:])}, such as {sorted(names)[0].replace('/', '.')[:-6]}", once=jars)
    if unsigned:
        out.add("JAR-02", unsigned[0], 0, os.path.basename(unsigned[0]), "not signed: " + ", ".join(os.path.basename(x) for x in unsigned[:12]) + (f" and {len(unsigned) - 12} more" if len(unsigned) > 12 else ""), once="unsigned")


def one_class(out, rel, where, k, dates, day):
    calls = sorted(c for c in k.calls() if c in DANGER)
    if calls:
        out.add("JAR-03", rel, 0, k.name, f"{k.name}: " + "; ".join(f"{DANGER[c]} ({c.rsplit('.', 2)[-2]}.{c.rsplit('.', 1)[-1]})" for c in calls[:8]))
    got = java_ended(classes.java_of(k.major), dates, day)
    if got:
        out.add("JAR-04", rel, 0, k.name, f"{k.name}: {tell(*got)}")
    if any(KEYLIKE.search(t) for t in k.texts()):
        out.add("JAR-07", rel, 0, k.name, k.name)
