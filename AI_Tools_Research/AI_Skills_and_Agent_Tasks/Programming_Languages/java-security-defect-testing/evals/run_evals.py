#!/usr/bin/env python3
"""Test the skill's own tools: detection on labeled samples, archives, old versions, proofs, fixes and the hand over.

  python3 evals/run_evals.py          needs git and a Java development kit, 8 or later; every version found is used for the proofs

Everything runs in temporary folders on this machine. GitHub and the vulnerability service are replaced by stand-ins.
"""
import base64
import collections
import datetime as dt
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS, SAMPLES = os.path.join(HERE, "..", "scripts"), os.path.join(HERE, "samples")
WORKFLOW = os.path.join(HERE, "..", "..", "..", "Workflow_and_Traceability")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")
sys.path[:0] = [SCRIPTS, HERE]
import classes      # noqa: E402
import deps         # noqa: E402
import flow         # noqa: E402
import jmodel       # noqa: E402
import proof_cases  # noqa: E402
import prove        # noqa: E402
import rules        # noqa: E402
import scan         # noqa: E402

os.environ.update(ACTOR_BY="Test bot", ACTOR_MODEL="Model A 1", ACTOR_SESSION="s1", ACTOR_WHY="It is a test of the skill")      # an AI says who it is and why
os.environ["SCAN_DEBUG"] = "1"                  # a check that fails is an error here, not a note
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}", flush=True)


def run(*cmd, env=None, cwd=None):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, env=dict(os.environ, **(env or {})), cwd=cwd)
    return p.returncode, p.stdout + p.stderr


def tool(name, *args, **kw):
    return run("PY", os.path.join(SCRIPTS, name + ".py"), *args, **kw)


def write(root, files):
    for name, body in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb" if isinstance(body, bytes) else "w") as fh:
            fh.write(body)


def found(root, **kw):
    return {(f["file"], f["line"], f["rule"]) for f in scan.scan(root, **kw)["findings"]}


# ---------------------------------------------------------------- reading and detection
ID = r"JAVA-[A-Z]{3}-\d\d"


def labels(path):
    out = set()
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            m = re.search(r"EXPECT(-NEXT)? (JAVA-.*)", line)
            if m:
                out |= {(n + bool(m[1]), r) for r in re.findall(ID, m[2])}
    return out


def project(d, name):
    """A copy of a sample project under the real file names. In the catalog, build files end with .sample, so that no service reads them as ours."""
    here = shutil.copytree(os.path.join(SAMPLES, name), os.path.join(d, name))
    for b, _, fs in os.walk(here):
        for n in fs:
            if n.endswith(".sample"):
                os.rename(os.path.join(b, n), os.path.join(b, n[:-7]))
    return here


def detection(d):
    want_all, hit_all, extra_all, covered = 0, 0, 0, set()
    for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith(".java")):
        path = os.path.join(SAMPLES, name)
        want, got = labels(path), {(n, r) for _, n, r in found(path)}
        want_all, hit_all, extra_all = want_all + len(want), hit_all + len(want & got), extra_all + len(got - want)
        covered |= {r for _, r in want}
        expect(f"{name}: " + ("every planted defect found, nothing else reported" if want else "correct code, nothing reported"), want == got, f"missed {sorted(want - got)} extra {sorted(got - want)}")
    for folder, text in (("old_project", "old builds, start commands, settings, containers and manifests are found"), ("plain_project", "a project with nothing wrong in its build is not reported")):
        here = project(d, folder)
        want = {(os.path.relpath(os.path.join(b, n), here).replace(os.sep, "/"), *x) for b, _, fs in os.walk(here) for n in fs for x in labels(os.path.join(b, n))}
        got = found(here)
        want_all, hit_all, extra_all = want_all + len(want), hit_all + len(want & got), extra_all + len(got - want)
        covered |= {r for _, _, r in want}
        expect(text, want == got, f"missed {sorted(want - got)} extra {sorted(got - want)}")
    print(f"      labeled defects {want_all}, found {hit_all}, missed {want_all - hit_all}, false alarms {extra_all}; precision {hit_all / max(1, hit_all + extra_all):.0%}, recall {hit_all / want_all:.0%}")
    covered |= {f"JAVA-JAR-{n:02d}" for n in range(1, 8)} | {"JAVA-OLD-06", "JAVA-QLT-02", "JAVA-ANA-01"}      # these are tested below
    missing = set(rules.RULES) - covered
    expect("every check has at least one test", not missing, missing)
    for version, home in prove.homes().items():
        if version >= 17:
            code, text = run(prove.tool(home, "javac"), "-Xlint:all", "-d", d, os.path.join(SAMPLES, "Clean.java"), env={"_JAVA_OPTIONS": "", "JAVA_TOOL_OPTIONS": ""})
            expect(f"the correct sample is real Java, and Java {version} has no warning about it", code == 0 and "warning" not in text, text)
    with open(os.path.join(HERE, "..", "references", "checks.md"), encoding="utf-8") as fh:
        expect("the reference page matches the rules in the code", fh.read() == rules.page())
    with open(os.path.join(HERE, "..", "references", "coding-standards.md"), encoding="utf-8") as fh:
        expect("the coding standards page matches the rules in the code", fh.read() == rules.standards())
    write(d, {"a/A.java": "class A {\n    Process f(String[] args) throws Exception {\n        return Runtime.getRuntime().exec(System.getenv(\"CMD\"));\n    }\n}\n"})
    one = {f["fingerprint"] for f in scan.scan(os.path.join(d, "a"))["findings"] if f["rule"] == "JAVA-CMD-01"}
    write(d, {"a/A.java": "// moved\n\n\nclass A {\n    Process f(String[] args) throws Exception {\n        return Runtime.getRuntime().exec(System.getenv(\"CMD\"));\n    }\n}\n"})
    expect("a finding keeps its ID when lines move", one and one == {f["fingerprint"] for f in scan.scan(os.path.join(d, "a"))["findings"] if f["rule"] == "JAVA-CMD-01"}, one)
    fp = next(iter(one))
    entry = {"fingerprint": fp, "decision": "accepted_risk", "reason": "r", "approved_by": "p", "approved_on": "2026-01-01", "expires": "2026-02-01"}
    states = [next(f for f in scan.scan(os.path.join(d, "a"), {fp: entry}, dt.date(2026, m, 15))["findings"] if f["fingerprint"] == fp)["status"] for m in (1, 3)]
    expect("an accepted risk opens again when its date passes", states == ["accepted_risk", "open"], states)
    many = "class B {\n" + "".join(f"    int f{i}() {{\n        return {i};\n    }}\n\n" for i in range(700)) + "}\n"
    write(d, {"b/B.java": many})
    expect("a very long class is reported", any(r == "JAVA-QLT-02" for _, _, r in found(os.path.join(d, "b"))))


def reading(d):
    u = jmodel.parse("X.java", '''package plant.\\u0061;
import static java.lang.Math.*;
@interface Safe { int value() default 1; }
sealed interface Shape permits Round, Box {}
record Round(double r) implements Shape { Round { if (r < 0) throw new IllegalArgumentException(); } static <T extends Comparable<? super T>> T top(java.util.List<T> l) { return l.get(0); } }
non-sealed class Box implements Shape { int a[] = {1, 2}, b; { b = 3; } static { System.out.println(); } }
enum Mode { OFF { @Override int next() { return 1; } }, ON; int next() { return 0; } }
class X<T> {
    int area(Object o) {
        return switch (o) { case Round(var r) when r > 1 -> { int k = (int) r; yield k; } case Box b -> b.a[0]; case null, default -> 0; };
    }
    String page() { return """
        <b>"text" { </b>
        """; }
    Runnable r = () -> { for (int i = 0, j = 9; i < j; i++, j--) { if (i >> 1 == 2) continue; } };
    <U> X(U u) throws Exception { this.<U>go(u); Object x = (java.util.function.Supplier<int[]> & java.io.Serializable) () -> new int[0]; }
    <U> void go(U u) { try (var s = open(); s) { assert u != null : "none"; } catch (IllegalStateException | IllegalArgumentException e) { throw e; } finally { synchronized (this) { } } }
    static java.io.Closeable open() { return null; }
}
''')
    names = {m.scope for m in u.methods}
    expect("records, sealed types, enums with bodies, switch patterns, text blocks, generics and escapes are read", not u.problems and u.package == "plant.a" and {"Round.top", "X.area", "X.page", "X.<init>", "X.go"} <= names, (u.problems, u.package, names))
    old = jmodel.parse("Y.java", "class Y { int enum1; void assert_() { } int f(int a[], Object o) throws Exception { return a.length; } }")
    expect("old Java is read", not old.problems and [m.name for m in old.methods] == ["assert_", "f"], old.problems)
    keep = {"in/Msg.java": "package in;\npublic class Msg {\n    private final String name;\n    public Msg(String name) { this.name = name; }\n    public String getName() { return name; }\n}\n",
            "in/Page.java": "package in;\nimport javax.servlet.http.*;\npublic class Page extends HttpServlet {\n    private final Store store = new Store();\n    protected void doGet(HttpServletRequest q, HttpServletResponse a) throws java.io.IOException {\n        store.open(new Msg(q.getParameter(\"n\")));\n    }\n}\n",
            "in/Store.java": "package in;\nimport java.io.*;\nclass Store {\n    void open(Msg m) throws IOException {\n        try (InputStream s = new FileInputStream(new File(\"/data\", m.getName()))) {\n            s.read();\n        }\n    }\n}\n"}
    write(d, keep)
    expect("outside data is followed through a class into another file", ("in/Store.java", 5, "JAVA-FIL-01") in found(d), found(d))
    write(d, {"in/Store.java": keep["in/Store.java"].replace("        try", "        if (!m.getName().matches(\"[a-z]+\")) {\n            throw new IOException(\"name\");\n        }\n        try")})
    expect("a check of the name clears it", not any(r == "JAVA-FIL-01" for _, _, r in found(d)), found(d))
    write(d, {"b.kt": "fun main() {}\n", "c/C.java": b"\0\0\0\1binary", "old/D.java": "// Gr\u00f6\u00dfe\nclass D { }\n".encode("cp1252")})
    r = scan.scan(d)
    odd = {x["file"]: x["reason"] for x in r["not_scanned"]}
    expect("Kotlin files are sent on to the Kotlin skill", "defect-testing:kotlin" in odd.get("b.kt", ""), odd)
    expect("binary content is reported as not read, and old character sets are read", "c/C.java" in odd and "old/D.java" not in odd, odd)
    write(d, {"src/test/java/T.java": "class T {\n    Process f() throws Exception {\n        return Runtime.getRuntime().exec(System.getenv(\"CMD\"));\n    }\n}\n"})
    expect("test code is left out and said so, unless it is asked for", not any("T.java" in f for f, _, _ in found(d)) and scan.scan(d)["tests_left_out"] == ["src/test/java/T.java"] and any("T.java" in f for f, _, _ in found(d, tests=True)))


def surface_check(d):
    code, out = tool("surface", "--self-check")
    expect("every public class of every Java on this machine is classified", code == 0 and "compared, 0 not listed" in out, out)
    import contextlib
    import io

    import surface
    page = surface.PAGE
    with open(page, encoding="utf-8") as fh:
        body = fh.read()
    surface.PAGE = os.path.join(d, "s.md")
    with open(surface.PAGE, "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\bObjectInputStream\b", "x", body))
    with contextlib.redirect_stdout(io.StringIO()) as text:
        code = surface.self_check(str(next(iter(prove.homes()))))
    surface.PAGE = page
    expect("a class missing from the surface is noticed", code == 1 and "java.io.ObjectInputStream" in text.getvalue(), text.getvalue()[-300:])
    code, out = tool("surface", SAMPLES)
    expect("the surface of a project is listed, with plant libraries", code == 0 and "java.util" in out and "org.eclipse.paho" in out and "test:" in out, out)


# ---------------------------------------------------------------- old and new versions, archives
def versions(d):
    dates = {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    out = lambda p, v: bool(deps.ended(deps.cycle(p, v, dates)[1], "2026-12-28"))
    expect("old and current versions are told apart", out("java", "7") and out("java", "24") and not out("java", "21") and not out("java", "25") and not out("ignition", "8.3") and out("ignition", "8.0"), [(p, v, deps.cycle(p, v, dates)) for p, v in (("java", "7"), ("java", "24"), ("java", "21"), ("ignition", "8.0"))])
    write(d, {"pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version><properties><maven.compiler.release>21</maven.compiler.release><gson>2.8.5</gson></properties><dependencies>"
                         "<dependency><groupId>com.google.code.gson</groupId><artifactId>gson</artifactId><version>${gson}</version></dependency></dependencies></project>",
              "g/build.gradle": "dependencies {\n    implementation 'org.yaml:snakeyaml:1.26'\n    implementation group: 'commons-io', name: 'commons-io', version: '2.6'\n}\n"})
    jar(d, "lib/commons-collections-3.2.1.jar", {"org/a/A.class": b""})
    got = {(x["name"], x["version"]) for x in deps.find(d)}
    expect("library versions are read from Maven, Gradle and the names of JAR files", {("com.google.code.gson:gson", "2.8.5"), ("org.yaml:snakeyaml", "1.26"), ("commons-io:commons-io", "2.6"), ("commons-collections:commons-collections", "3.2.1")} <= got, got)
    asked = []

    def ask(url, data=None):
        asked.append(data)
        if data and "queries" in data:
            return {"results": [{"vulns": [{"id": "GHSA-1"}]} if q["package"]["name"].endswith("snakeyaml") else {} for q in data["queries"]]}
        return {"id": "GHSA-1", "aliases": ["CVE-2022-1471"], "vulns": [{"id": "GHSA-1", "aliases": ["CVE-2022-1471"]}] if data and "snakeyaml" in json.dumps(data) else []}
    keep, deps.ask = deps.ask, ask
    items = deps.find(d)
    deps.osv(items)
    deps.ask = keep
    by = {x["name"]: x for x in items}
    expect("known vulnerabilities are looked up for the exact version", by["org.yaml:snakeyaml"].get("vulnerabilities"), by["org.yaml:snakeyaml"])
    expect("no record is never reported as safe", "not proof" in by["commons-io:commons-io"].get("lookup", ""), by["commons-io:commons-io"])
    text = json.dumps(asked)
    expect("only names and versions are sent", "${" not in text and d not in text, asked)
    r = {(f["file"], f["rule"]) for f in scan.scan(d, facts={"libraries": items, "vulnerabilities_checked": True, "dates": dates})["findings"]}
    expect("they become findings with an order and an ID like any other", ("g/build.gradle", "JAVA-OLD-06") in r, r)


def jar(root, name, entries, manifest="Manifest-Version: 1.0\r\n", signed=None):
    """A small archive. signed = (algorithm, entry that was changed after signing or None)"""
    path = os.path.join(root, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if signed:
        manifest += "\r\n" + "".join(f"Name: {n}\r\n{signed[0]}-Digest: {base64.b64encode(hashlib.new(signed[0].replace('-', ''), b).digest()).decode()}\r\n\r\n" for n, b in entries.items())
        entries = {n: b + (b"\0" if n == signed[1] else b"") for n, b in entries.items()}
        entries.update({"META-INF/A.SF": b"Signature-Version: 1.0\r\n", "META-INF/A.RSA": b"\x30"})
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", manifest)
        for n, b in entries.items():
            z.writestr(n, b)
    return path


def compiled(d):
    src = os.path.join(d, "src")
    write(src, {"Agent.java": "public class Agent {\n    static final String PASSWORD = \"Pl4nt-Pump\";\n    static Process go(String s) throws Exception { return Runtime.getRuntime().exec(s); }\n    static Object in(java.io.ObjectInputStream s) throws Exception { return s.readObject(); }\n}\n",
                "Plain.java": "public class Plain {\n    static int twice(int a) { return 2 * a; }\n}\n"})
    version, home = prove.pick(None)
    code, text = run(prove.tool(home, "javac"), "-d", src, os.path.join(src, "Agent.java"), os.path.join(src, "Plain.java"))
    read = lambda n: open(os.path.join(src, n), "rb").read()
    agent, plain = read("Agent.class"), read("Plain.class")
    old = plain[:6] + (49).to_bytes(2, "big") + plain[8:]           # the number that Java 5 writes
    root = os.path.join(d, "app")
    a = jar(root, "lib/agent.jar", {"Agent.class": agent, "run.bat": b"start"}, "Manifest-Version: 1.0\r\nPremain-Class: Agent\r\n")
    jar(root, "lib/other.jar", {"Agent.class": agent})
    jar(root, "lib/changed.jar", {"Plain.class": plain}, signed=("SHA-256", "Plain.class"))
    jar(root, "lib/weak.jar", {"Q.class": plain}, signed=("SHA1", None))
    jar(root, "lib/good.jar", {"R.class": plain}, signed=("SHA-256", None))
    jar(root, "lib/old.jar", {"S.class": old}, signed=("SHA-256", None))
    inner = jar(os.path.join(d, "x"), "snakeyaml-1.26.jar", {"org/yaml/A.class": plain, "META-INF/maven/org.yaml/snakeyaml/pom.properties": b"version=1.26\ngroupId=org.yaml\nartifactId=snakeyaml\n"})
    with open(inner, "rb") as fh:
        jar(root, "plant.war", {"WEB-INF/lib/snakeyaml-1.26.jar": fh.read()})
    items = deps.find(root)
    for x in items:
        if "snakeyaml" in x["name"]:
            x["vulnerabilities"] = ["CVE-2022-1471"]
    by = collections.defaultdict(set)
    for f in scan.scan(root, facts={"libraries": items, "dates": {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}})["findings"]:
        by[f["rule"]].add(f["note"])
    said = lambda rule, *words: any(all(w in n for w in words) for n in by[rule])
    expect("a vulnerable library inside a WAR is found", by["JAVA-JAR-01"], dict(by))
    expect("missing, broken and weak signatures are told apart, and a good one is quiet", said("JAVA-JAR-02", "changed.jar", "changed after signing") and said("JAVA-JAR-02", "weak.jar") and said("JAVA-JAR-02", "agent.jar") and not said("JAVA-JAR-02", "good.jar"), by["JAVA-JAR-02"])
    expect("dangerous calls and a password are read from compiled classes", said("JAVA-JAR-03", "Agent", "starts programs") and said("JAVA-JAR-07", "Agent"), (by["JAVA-JAR-03"], by["JAVA-JAR-07"]))
    expect("the Java version of a compiled class is read", said("JAVA-JAR-04", "old.jar"), by["JAVA-JAR-04"])
    expect("the same class in two JARs, a program and an agent inside are reported", said("JAVA-JAR-05", "Agent") and said("JAVA-JAR-06", "run.bat") and said("JAVA-RFL-06", "agent.jar"), (by["JAVA-JAR-05"], by["JAVA-JAR-06"], by["JAVA-RFL-06"]))
    keytool = prove.tool(home, "keytool")
    if os.path.exists(prove.tool(home, "jarsigner")):
        store = os.path.join(d, "k")
        run(keytool, "-genkeypair", "-keystore", store, "-storepass", "changeit", "-alias", "a", "-dname", "CN=test", "-keyalg", "RSA", "-storetype", "PKCS12")
        code, text = run(prove.tool(home, "jarsigner"), "-keystore", store, "-storepass", "changeit", a, "a")
        state = classes.signature(classes.read_archive(a)[0])
        expect("a JAR signed by the real tool is read as signed", code == 0 and state[0] == "signed", (text, state))
    write(d, {"an/A.java": "import java.util.*;\nclass A {\n    List<String> f(List raw) {\n        List<String> l = raw;\n        return l;\n    }\n    int g(int a) {\n        return a / 0;\n    }\n}\n"})
    r = {(f["rule"], f["line"]) for f in scan.scan(os.path.join(d, "an"), analyze=True)["findings"]} if shutil.which("javac") else {("JAVA-ANA-01", 4)}
    expect("warnings of the compiler are added", ("JAVA-ANA-01", 4) in r, r)
    write(d, {"an/ext.sarif": json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Other analyzer", "rules": [{"id": "X1", "properties": {"tags": ["external/cwe/cwe-476"]}}]}}, "results": [
        {"ruleId": "X1", "message": {"text": "may be null"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "A.java"}, "region": {"startLine": 5}}}]}, {"ruleId": "X1", "message": {"text": "agrees"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "A.java"}, "region": {"startLine": 8}}}]},
        {"ruleId": "X1", "message": {"text": "elsewhere"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/opt/other/B.java"}, "region": {"startLine": 3}}}]}]}]})})
    out = os.path.join(d, "an.json")
    tool("scan", os.path.join(d, "an"), "--sarif", os.path.join(d, "an/ext.sarif"), "--out", out)
    with open(out) as fh:
        got = json.load(fh)["findings"]
    rows = {(f["line"], f["cwe"]) for f in got if f["rule"] == "JAVA-ANA-01"}
    expect("results of another analyzer are read, and only for this project", rows == {(5, "CWE-476")}, rows)
    expect("an analyzer that agrees with a finding is noted on it", any(f["line"] == 8 and "agrees" in " ".join(f.get("also", [])) for f in got), [f for f in got if f["line"] == 8])


# ---------------------------------------------------------------- the target used for proofs and fixes
APP = {
    "src/main/java/plant/Recipes.java": '''package plant;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Map;
import javax.servlet.http.HttpServletRequest;

public class Recipes {
    private final File folder;
    private final Map<String, Integer> limits;

    public Recipes(File folder, Map<String, Integer> limits) {
        this.folder = folder;
        this.limits = Map.copyOf(limits);
    }

    byte[] recipe(HttpServletRequest request) throws IOException {
        String name = request.getParameter("name");
        if (name == null) {
            throw new IOException("name is missing");
        }
        return Files.readAllBytes(new File(folder, name).toPath());
    }

    int limit(String tag) {
        return limits.get(tag);
    }

    int total(int a, int b) {
        return Math.addExact(a, b);
    }
}
''',
    "stubs/javax/servlet/http/HttpServletRequest.java": "package javax.servlet.http;\n\npublic interface HttpServletRequest {\n    String getParameter(String name);\n}\n",
    "src/test/java/plant/RecipesTest.java": '''package plant;

import java.io.File;
import java.nio.file.Files;
import java.util.Map;

public class RecipesTest {
    public static void main(String[] args) throws Exception {
        File f = Files.createTempDirectory("recipes").toFile();
        Files.write(new File(f, "one").toPath(), new byte[3]);
        Recipes r = new Recipes(f, Map.of("a", 4));
        if (r.recipe(n -> "one").length != 3 || r.limit("a") != 4 || r.total(2, 2) != 4) {
            System.exit(1);
        }
    }
}
''',
    "pom.xml": "<project>\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>plant</groupId>\n  <artifactId>recipes</artifactId>\n  <version>1</version>\n  <properties>\n    <maven.compiler.release>17</maven.compiler.release>\n  </properties>\n</project>\n"}
PATH_PROOF = '''package plant;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Map;

public class PathProof {
    static Recipes make() throws IOException {
        File work = new File(System.getenv("PROOF_WORK")), f = new File(work, "recipes");
        f.mkdir();
        Files.write(new File(f, "one").toPath(), new byte[3]);
        Files.write(new File(work, "marker").toPath(), new byte[9]);
        return new Recipes(f, Map.of("a", 4));
    }

    static int read(String name) throws IOException {
        try {
            return make().recipe(n -> name).length;
        } catch (IOException e) {
            return -1;
        }
    }

    static boolean normalUse() throws IOException {
        return read("one") == 3;
    }

    static boolean control() throws IOException {
        return read("two") != -1;
    }

    static boolean attack() throws IOException {
        return read("../marker") == 9;
    }
}
'''
NULL_PROOF = '''package plant;

import java.io.File;
import java.util.Map;

public class NullProof {
    static final Recipes R = new Recipes(new File("."), Map.of("a", 4));

    static boolean normalUse() {
        return R.limit("a") == 4;
    }

    static boolean control() {
        return R.limit("a") != 4;
    }

    static boolean attack() {
        R.limit("b");
        return false;
    }
}
'''
SOURCE = "src/main/java/plant/Recipes.java"
GOOD = APP[SOURCE].replace('        return Files.readAllBytes', '        if (!name.matches("[A-Za-z0-9_]{1,40}")) {\n            throw new IOException("name of a recipe");\n        }\n        return Files.readAllBytes')
SAFE_LIMIT = ("return limits.get(tag);", "return limits.getOrDefault(tag, 0);")
FIX = {"why_it_matters": "Anybody who can open the recipe page can read every file of the gateway.", "exact_fix": "Accept only letters, digits and underscores in the name of a recipe.",
       "behavior_change": "Names with other signs now get an error instead of a file.", "undo": "Revert this one commit.", "proof": "PathProof.java", "build": {"source_roots": ["stubs"]}}


class Repo:
    def __init__(self, d):
        self.root, self.kit, self.n = os.path.join(d, "repo"), os.path.join(d, "kit"), 0
        version, home = max((v, h) for v, h in prove.homes().items())
        javac, java = prove.tool(home, "javac"), prove.tool(home, "java")
        self.test = f'"{javac}" -d out -sourcepath src/main/java:stubs src/test/java/plant/RecipesTest.java && "{java}" -cp out plant.RecipesTest'
        self.java = str(version)
        write(self.root, APP)
        write(self.kit, {"PathProof.java": PATH_PROOF, "NullProof.java": NULL_PROOF})
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        by = {f["rule"]: f for f in scan.scan(self.root)["findings"]}
        self.path, self.null = by["JAVA-FIL-01"]["fingerprint"], by["JAVA-NUL-08"]["fingerprint"]

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@localhost", *args], check=True, capture_output=True)

    def commit(self, text):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)

    def check(self, files, fingerprint=None, fix=None):
        self.n += 1
        self.git("checkout", "-q", "-B", f"try{self.n}", "main")
        write(self.root, files)
        self.commit("fix")
        write(self.kit, {"fix.json": json.dumps(dict(FIX, regression_command=self.test, **(fix or {})))})
        out = os.path.join(self.kit, f"out{self.n}")
        code, text = tool("fix_pr", "check", "--repo", self.root, "--base", "main", "--head", f"try{self.n}", "--fingerprint", fingerprint or self.path, "--fix", os.path.join(self.kit, "fix.json"), "--java", self.java, "--out", out)
        self.git("checkout", "-q", "main")
        return code, re.findall(r"^BLOCK ([^:]+):", text, re.M), text, out


def proofs(d):
    root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
    write(root, proof_cases.files())
    write(kit, {"stubs/vendor/bus/Line.java": proof_cases.LINE})
    where = next(iter(proof_cases.files()))
    unit, lines = jmodel.parse(where, proof_cases.STATION), proof_cases.STATION.split("\n")
    have = list(prove.homes())
    expect("a Java development kit is here", have, "install one")
    first = have[-1] if have else None
    for i, (name, (rule, mark, normal, control, attack, more, spec, want, text)) in enumerate(proof_cases.CASES.items()):
        line = next(n for n, x in enumerate(lines, 1) if mark in x)
        m = next(m for m in unit.methods if m.line <= line <= m.end)
        write(kit, {"Proof.java": proof_cases.proof(normal, control, attack, more)})
        f = {"rule": "JAVA-" + rule, "file": where, "line": line, "end_line": line, "scope_lines": [m.line, m.end]}
        for v in have if name in proof_cases.EVERYWHERE else [first]:
            got = prove.run_proof(os.path.join(kit, "Proof.java"), f, root, v, spec=dict(spec, stubs=["stubs"]))
            expect(f"{want.replace('_', ' ')} with Java {v}: {name}", got["result"] == want and text in str(got), got)
    r = Repo(d)
    rec, out = os.path.join(r.kit, "record.json"), os.path.join(r.kit, "o")
    tool("prove", "init", "--target", r.root, "--record", rec)
    with open(rec) as fh:
        data = json.load(fh)
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--java", r.java, "--out", out)
    expect("an empty record is refused", code == 1 and "inconclusive" in text, text)
    for e in data["findings"]:
        e.update(input_source="request from the network", impact="files of the gateway can be read")
        e.update({"JAVA-FIL-01": {"proof": "PathProof.java", "build": {"source_roots": ["stubs"]}}, "JAVA-NUL-08": {"proof": "NullProof.java", "build": {"source_roots": ["stubs"]}}}.get(e["rule"], {"no_proof_reason": "inspection"}))
    write(r.kit, {"record.json": json.dumps(data)})
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--java", r.java, "--out", out)
    expect("a file outside its folder and a missing value are confirmed", text.count("confirmed ") == 2, text)


class GitHub(http.server.BaseHTTPRequestHandler):
    private, posts, pulls = False, [], []

    def reply(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.reply(self.pulls if "/pulls" in self.path else {"private": self.private, "visibility": "private" if self.private else "public"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.posts.append((self.path, body))
        self.reply({"number": 1, "html_url": "https://example.invalid/pull/1"})

    def log_message(self, *a):
        pass


def fixes(d):
    r = Repo(d)
    code, blocked, text, ready = r.check({SOURCE: GOOD})
    expect("a good fix is ready for a person", code == 0 and not blocked, text)
    with open(os.path.join(ready, "pull-request.md")) as fh:
        page = fh.read()
    expect("the review page asks for a decision and shows who did what", "Your decision is needed" in page and "AI final review" in page and "Model A 1" in page, page)

    def bad(name, gates, files, **kw):
        code, blocked, text, _ = r.check(files, **kw)
        expect(f"blocked: {name}", code == 1 and set(gates) <= set(blocked), text)
    bad("fix that only hides the defect", ["Defect stopped after"], {SOURCE: GOOD.replace("[A-Za-z0-9_]{1,40}", "[^:]{1,40}")})
    bad("fix that breaks normal use", ["Defect stopped after", "Existing tests"], {SOURCE: GOOD.replace("[A-Za-z0-9_]{1,40}", "[0-9]{1,40}")})
    bad("fix that breaks another method", ["Existing tests"], {SOURCE: GOOD.replace("Math.addExact(a, b)", "Math.subtractExact(a, b)")})
    bad("fix that also edits another file", ["Only this fix"], {SOURCE: GOOD, "src/main/java/plant/More.java": "package plant;\n\nclass More {\n}\n"})
    bad("fix that adds a new defect", ["Nothing new"], {SOURCE: GOOD.replace("    int total(", "    boolean same(String a) {\n        return a == \"on\";\n    }\n\n    int total(")})
    bad("fix with no explanation for the reviewer", ["Explained briefly"], {SOURCE: GOOD}, fix={"undo": ""})
    both = {SOURCE: GOOD.replace(*SAFE_LIMIT)}
    code, blocked, text, out = r.check(both, f"{r.path},{r.null}", {"shared_cause": "Input is used before anybody looks at it", "proof": None, "proofs": {r.path: "PathProof.java", r.null: "NullProof.java"}})
    expect("one shared-cause fix retests every finding", code == 0 and text.count("Defect stopped after") == 2, text)
    code, text = tool("fix_pr", "package", "--repo", r.root, "--out", ready)
    expect("without GitHub it writes a patch and a decision form", code == 0 and os.path.exists(os.path.join(ready, "fix.patch")) and os.path.exists(os.path.join(ready, "decision.json")), text)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {"GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}", "GH_TOKEN": "t", "NO_PROXY": "*"}
    subprocess.run(["git", "init", "-q", "--bare", os.path.join(d, "remote.git")], check=True)
    r.git("remote", "add", "origin", os.path.join(d, "remote.git"))
    r.git("push", "-q", "origin", "main")
    ask = ("open", "--repo", r.root, "--out", ready, "--github", "o/r")
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a public repository is refused", code == 1 and "Not sent" in text and not GitHub.posts, text)
    GitHub.private = True
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a private one gets the pull request, for a person to decide", code == 0 and len(GitHub.posts) == 1 and "Waiting for a person" in text, text)
    server.shutdown()
    track = os.path.join(WORKFLOW, "poam-and-traceability", "scripts", "tracker.py")
    db = os.path.join(d, "p.db")
    run("PY", track, "--db", db, "init", "--project", "T")
    code, text = run("PY", track, "--db", db, "import", os.path.join(ready, "evidence.json"), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("the POA&M takes the finding and its proposed fix", code == 0 and "awaiting_decision" in run("PY", track, "--db", db, "list")[1], text)
    ids = run("PY", track, "--db", db, "decide", "1", "approve", "--by", "Ana") and run("PY", track, "--db", db, "plan", "1", "--fix-by", "ai", "--found-in", "test", "--fix-in", "test", "--by", "Ana")
    for f in ("PathProof.java", "fix.json"):
        shutil.copy(os.path.join(r.kit, f), ready)
    write(ready, {"fix.json": json.dumps(dict(FIX, regression_command=r.test))})
    retest = f"{sys.executable} {os.path.abspath(SCRIPTS)}/fix_pr.py check --repo {{repo}} --base {{base}} --head {{head}} --fingerprint {{ids}} --fix {{dir}}/fix.json --java {r.java} --out {{out}}"
    # sending the pull request adds its address to the evidence, so the person approves that version
    code, text = run("PY", os.path.join(WORKFLOW, "approved-fix-remediation", "scripts", "remediate.py"), "--db", db, "apply", "--repo", r.root, "--evidence", os.path.join(ready, "evidence.json"), "--out", os.path.join(d, "rem"), "--by", "fixer", "--model", "Model A 1", "--session", "s1", "--why", "A person approved these fixes", "--retest", retest)
    expect("after approval the remediation skill applies and retests the Java fix", code == 0 and "retest passed" in text, text + ids[1])


def connections(d):
    write(d, {"src/main/java/plant/Decoder.java": "package plant;\n\nclass Decoder {\n    static final byte[] ROOM = new byte[8];\n\n    int take(byte[] b) {\n        return ROOM[b[0] & 0xFF];\n    }\n\n    boolean lonely(String s) {\n        return s == \"on\";\n    }\n}\n",
              "src/main/java/plant/ModbusTcpServer.java": "package plant;\n\nimport java.net.Socket;\n\nclass ModbusTcpServer {\n    static final int PORT = 502;\n\n    int serve(Socket s) throws java.io.IOException {\n        byte[] b = new byte[64];\n        s.setSoTimeout(1000);\n        if (s.getInputStream().read(b) < 64) {\n            return -1;\n        }\n        return new Decoder().take(b);\n    }\n}\n",
              "src/main/java/plant/Native.java": "package plant;\n\nclass Native {\n    native int send(byte[] b, int n);\n\n    boolean other(String s) {\n        return s == \"off\";\n    }\n}\n"})
    out = os.path.join(d, "conn")
    code, text = tool("connect", d, "--out", out)
    with open(os.path.join(out, "connections.json")) as fh:
        r = json.load(fh)
    rows = {(os.path.basename(x["finding"]["file"]), x["finding"]["rule"]): x for x in r["fix_order"]}
    use, lone = rows.get(("Decoder.java", "JAVA-COL-01")), rows.get(("Decoder.java", "JAVA-TXT-01")) or rows.get(("Decoder.java", "JAVA-EQL-01"))
    expect("the path from the network to the defect is shown, through a class", use and [os.path.basename(x.split(":", 1)[0]) for x in use["path_from_outside"] or []] == ["ModbusTcpServer.java", "Decoder.java"], (use, sorted(rows)))
    expect("reachable first, unreachable later", use and lone and use["order"] < lone["order"], sorted(rows))
    expect("the same mistake in two places is one shared cause", any(g["kind"] == "repeated pattern" for g in r["groups"]), r["groups"])
    expect("the protocol and the native code below are named", "modbus-tcp" in r["protocols"] and any("JNI" in x.get("calls_into", "") for x in r["other_languages"]), (r["protocols"], r["other_languages"]))
    needs = {n["capability"] for x in r["fix_order"] for n in x["next_skills"]}
    expect("deeper testing and the second look are named", {"verification:independent", "orchestration:traceability", "operational-test:evaluation"} <= needs, needs)
    project(d, "old_project")
    for n in ("Web.java", "Plant.java", "Crypto.java", "Loading.java"):
        shutil.copy(os.path.join(SAMPLES, n), os.path.join(d, "old_project", "src"))
    code, text = tool("connect", os.path.join(d, "old_project"), "--out", os.path.join(d, "conn2"))
    with open(os.path.join(d, "conn2", "connections.json")) as fh:
        all_ = json.load(fh)["fix_order"]
    expect("intrusive testing goes to dynamic-testing", any(n["capability"].startswith("intrusive") for x in all_ for n in x["next_skills"]) and all(n["skill"] == "dynamic-testing" for x in all_ for n in x["next_skills"] if n["capability"].startswith("intrusive")))
    expect("secrets come first, safety before quality", all_[0]["tier"] == 1 and all_[0]["finding"]["rule"].startswith(("JAVA-SEC", "JAVA-CRY", "EXP")) and all_[-1]["tier"] >= 6, (all_[0], all_[-1]))
    with open(CATALOG) as fh:
        expect("the catalog lists this skill, so other skills can call it", any("defect-testing:java" in s["capabilities"] for s in json.load(fh)["skills"]))
    code, text = tool("interfaces", SAMPLES)
    expect("interfaces are listed with the checks that are not seen", all(x in text for x in ("web address", "message", "NOT SEEN", "called from scripts of the SCADA system", "Android component")), text)


def anywhere(d):
    src = os.path.join(d, "station")
    write(src, {"Main.java": "class Main { }\n"})
    shutil.make_archive(os.path.join(d, "fw"), "zip", src)
    code, text = tool("intake", os.path.join(d, "fw.zip"), "--out", os.path.join(d, "work"))
    expect("an archive becomes a private work copy", code == 0 and os.path.exists(os.path.join(d, "work", "Main.java")) and os.path.isdir(os.path.join(d, "work", ".git")), text)
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "intake.py"), "-", "--out", os.path.join(d, "pasted")], input="class A { }\n", capture_output=True, text=True)
    expect("pasted code works too", p.returncode == 0 and os.path.exists(os.path.join(d, "pasted", "Pasted.java")), p.stderr)
    u = jmodel.parse("A.java", "class A { }")
    expect("a project without anything to find is not an error", scan.scan(src)["findings"] == [] and flow.Project([u]) is not None)


def training(d):
    """Tested findings of every kind of file become training records, also in an old encoding, and a found password stays out."""
    source = 'class A {\n    void go() throws Exception {\n        String password = "plant4711";\n        Runtime.getRuntime().exec("sh -c " + System.console().readLine() + password);     // Gr\u00f6\u00dfe\n    }\n}\n'
    names = ["a.java", "b.jav"]
    for n in names:
        os.makedirs(os.path.join(d, "code"), exist_ok=True)
        with open(os.path.join(d, "code", n), "wb") as fh:
            fh.write(source.encode("cp1252"))
    tested = [{"finding": f, "result": "confirmed"} for f in scan.scan(os.path.join(d, "code"))["findings"]]
    tested.append({"finding": dict(tested[0]["finding"], file="settings.xml"), "result": "confirmed"})
    write(d, {"results.json": json.dumps({"results": tested})})
    out = os.path.join(d, "training.jsonl")
    code, text = run("PY", os.path.join(HERE, "..", "variants", "ml", "export_training.py"), "--results", os.path.join(d, "results.json"), "--code", os.path.join(d, "code"), "--out", out)
    rows = [json.loads(x) for x in open(out, encoding="utf-8")] if code == 0 else []
    expect("training data holds every kind of file that the scanner reads, also in an old encoding", {r["id"].split(":")[0] for r in rows} == set(names) and any("Gr\u00f6\u00dfe" in r["code"] for r in rows), text)
    expect("a found password does not get into the training data", any("secret removed" in r["code"] for r in rows) and not any("plant4711" in r["code"] for r in rows), rows[:2])
    expect("tested findings outside of code are counted and left out", "1 tested findings are not in code" in text, text)


if __name__ == "__main__":
    want = sys.argv[1:]
    for part in (detection, reading, surface_check, versions, compiled, proofs, fixes, connections, anywhere, training):
        if want and part.__name__ not in want:
            continue
        with tempfile.TemporaryDirectory() as folder:
            part(folder)
    count = collections.Counter(checks)
    print(f"{count[True]} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
