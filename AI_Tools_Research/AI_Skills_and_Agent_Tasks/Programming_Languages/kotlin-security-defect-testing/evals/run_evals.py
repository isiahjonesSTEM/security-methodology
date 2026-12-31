#!/usr/bin/env python3
"""Test the skill's own tools: detection on labeled samples, finished apps, old versions, proofs, fixes and the hand over.

  python3 evals/run_evals.py          needs git, a Java development kit and a Kotlin compiler; every version of Kotlin found (see KOTLIN_VERSIONS) is used for the proofs

Everything runs in temporary folders on this machine. GitHub and the vulnerability service are replaced by stand-ins.
"""
import base64
import collections
import contextlib
import datetime as dt
import http.server
import io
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
import deps         # noqa: E402
import ktmodel      # noqa: E402
import ktsdk        # noqa: E402
import labels       # noqa: E402
import proof_cases  # noqa: E402
import prove        # noqa: E402
import reports      # noqa: E402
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
def detection(d):
    want_all, hit_all, extra_all, covered = 0, 0, 0, set()

    def add(text, want, got):
        nonlocal want_all, hit_all, extra_all
        want_all, hit_all, extra_all = want_all + len(want), hit_all + len(want & got), extra_all + len(got - want)
        covered.update(x[-1] for x in want)
        expect(text, want == got, f"missed {sorted(want - got)} extra {sorted(got - want)}")
    for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith(".kt")):
        path = os.path.join(d, name[:-3], name)
        labels.without(os.path.join(SAMPLES, name), path)
        want = labels.labels(os.path.join(SAMPLES, name))
        add(f"{name}: " + ("every planted defect found, nothing else reported" if want else "correct code, nothing reported"), want, {(n, r) for _, n, r in found(path)})
    for folder, text in (("panel", "an Android project: manifest, build files, network settings, resources and shared code are read"), ("gateway", "a server project: settings, container, service file and pipeline are read"), ("plain_project", "a correct project, nothing reported")):
        want = labels.project(os.path.join(SAMPLES, folder), os.path.join(d, folder))
        add(text, want, found(os.path.join(d, folder)))
    print(f"      labeled defects {want_all}, found {hit_all}, missed {want_all - hit_all}, false alarms {extra_all}; precision {hit_all / max(1, hit_all + extra_all):.0%}, recall {hit_all / want_all:.0%}")
    write(d, {"rest/shared/src/iosMain/kotlin/Bus.kt": "package plant\n\nfun open(name: String) {\n    if (name.isEmpty()) throw IllegalArgumentException(\"name\")\n}\n",
              "rest/shared/src/commonTest/kotlin/BusTest.kt": "package plant\n\nimport kotlin.test.Test\n\nclass BusTest {\n    @Test\n    fun opens() {\n        println(\"a\")\n    }\n}\n",
              "rest/shared/src/commonMain/kotlin/Broken.kt": "package plant\n\nfun cut(a: Int): Int {\n    return a + (\n",
              "rest/release.jks": b"\xfe\xed\xfe\xed\0\0\0\2"})
    want = {("shared/src/iosMain/kotlin/Bus.kt", "KT-NAT-06"), ("shared/src/commonTest/kotlin/BusTest.kt", "KT-QLT-07"), ("shared/src/commonMain/kotlin/Broken.kt", "KT-QLT-08"), ("release.jks", "KT-SEC-07"), ("release.jks", "EXP-01")}
    add("an error for Swift, an empty test, a broken file and a store with keys are found", want, {(p, r) for p, _, r in found(os.path.join(d, "rest"))} & {(p, r) for p, _, r in found(os.path.join(d, "rest")) if r[:7] != "KT-BLD-"})
    covered.update(("KT-ANA-01", "KT-PKG-01", "KT-PKG-06", *(f"KT-APK-0{n}" for n in range(1, 7))))        # these are tested below
    missing = set(rules.RULES) - covered
    expect("every check has at least one test", not missing, sorted(missing))
    version, sdk = ktsdk.pick()
    with tempfile.TemporaryDirectory() as out:
        java, stubs = ktsdk.java_for(version)[1], os.path.join(out, "stubs")
        write(out, {"LoggerFactory.java": "package org.slf4j;\n\npublic class LoggerFactory {\n    public static Logger getLogger(Class<?> c) {\n        return null;\n    }\n}\n",
                    "Logger.java": "package org.slf4j;\n\npublic interface Logger {\n    void info(String text, Object value);\n\n    void warn(String text, Throwable reason);\n}\n"})
        subprocess.run([ktsdk.tool(java, "javac"), "-d", stubs, os.path.join(out, "Logger.java"), os.path.join(out, "LoggerFactory.java")], check=True, capture_output=True)
        p = ktsdk.compile(sdk, java, ["-cp", os.pathsep.join([*ktsdk.standard(sdk), *ktsdk.library(sdk, "kotlinx-coroutines-core-jvm.jar"), stubs]), "-d", os.path.join(out, "o"), os.path.join(SAMPLES, "clean.kt")], out)
    expect(f"the correct sample is real Kotlin, and Kotlin {version} has no warning about it", p is not None and p.returncode == 0 and "warning:" not in p.stdout + p.stderr, p and p.stdout + p.stderr)
    with open(os.path.join(HERE, "..", "references", "checks.md"), encoding="utf-8") as fh:
        expect("the reference page matches the rules in the code", fh.read() == rules.page())
    with open(os.path.join(HERE, "..", "references", "coding-standards.md"), encoding="utf-8") as fh:
        expect("the coding standards page matches the rules in the code", fh.read() == rules.standards())
    write(d, {"a/A.kt": "fun go(args: Array<String>) {\n    Runtime.getRuntime().exec(readln())\n}\n"})
    one = {f["fingerprint"] for f in scan.scan(os.path.join(d, "a"))["findings"] if f["rule"].startswith("KT-CMD")}
    write(d, {"a/A.kt": "// moved\n\n\nfun go(args: Array<String>) {\n    Runtime.getRuntime().exec(readln())\n}\n"})
    expect("a finding keeps its ID when lines move", one and one == {f["fingerprint"] for f in scan.scan(os.path.join(d, "a"))["findings"] if f["rule"].startswith("KT-CMD")}, one)
    fp = next(iter(one), "")
    entry = {"fingerprint": fp, "decision": "accepted_risk", "reason": "r", "approved_by": "p", "approved_on": "2026-01-01", "expires": "2026-02-01"}
    states = [next((f for f in scan.scan(os.path.join(d, "a"), {fp: entry}, dt.date(2026, m, 15))["findings"] if f["fingerprint"] == fp), {}).get("status") for m in (1, 3)]
    expect("an accepted risk opens again when its date passes", states == ["accepted_risk", "open"], states)


def reading(d):
    u = ktmodel.parse("X.kt", '''@file:JvmName("Tools")
package plant.a
import kotlin.math.*
annotation class Safe(val value: Int = 1)
sealed interface Shape { data class Round(val r: Double) : Shape { init { require(r > 0) } } data object Dot : Shape }
@JvmInline value class Bar(val mbar: Int)
enum class Mode { OFF { override fun next() = 1 }, ON; open fun next(): Int = 0 }
typealias Step = suspend (Int) -> Unit
class X<T : Comparable<T>>(private val list: MutableList<T> = mutableListOf(), vararg names: String) : Iterable<T> by list {
    var level: Int = 0
        private set(value) { field = value.coerceIn(0, 100) }
    val both by lazy(LazyThreadSafetyMode.NONE) { 2 }
    companion object { const val TOP = 0xFF_FF; operator fun invoke() = X<Int>() }
    fun area(o: Any?): Int = when (o) { is Shape.Round if o.r > 1 -> { val k = o.r.toInt(); k }; null, 1, in 2..3 -> 0; !is Int -> 1; else -> o shl 2 and 0x7F }
    fun page(n: Int) = """<b>${"text $n"}</b> \\$ { $$ """ + 'x' + "\\u0041${ if (n > 1) "a" else { "b" } }"
    inline fun <reified R> T?.go(crossinline block: T.(Int) -> R): R? = this?.run { return@run block(1) }
    suspend fun run() { outer@ for ((i, v) in list.withIndex()) { do { if (i == 2) continue@outer } while (v == list[0] && !false) } }
    fun `with spaces`(a: Int, b: (Int) -> Int = { it * 2 }) { val (x, y) = a to b(a); try { x!! } catch (e: Exception) { throw e } finally { println(y) } }
}
''')
    names = {f.scope for f in u.funcs}
    expect("sealed types, value classes, enums with bodies, delegates, guards, text blocks, labels and generics are read", not u.problems and u.package == "plant.a" and {"X.area", "X.page", "X.run", "X.with spaces"} <= names, (u.problems, u.package, sorted(names)))
    old = ktmodel.parse("Y.kt", "class Y { header fun a(); inline class B(val x: Int); fun f(vararg a: Int): Int { val (p, _) = 1 to 2; return a.size + p } }\n")
    expect("old Kotlin is read", [f.name for f in old.funcs if f.kind == "fun"] == ["a", "f"], (old.problems, [f.name for f in old.funcs]))
    keep = {"in/Msg.kt": "package inn\n\ndata class Msg(val name: String)\n",
            "in/Page.kt": "package inn\n\nimport io.ktor.server.application.*\nimport io.ktor.server.routing.*\n\nfun Route.pages(store: Store) {\n    get(\"/recipe\") {\n        store.open(Msg(call.parameters[\"n\"] ?: \"\"))\n    }\n}\n",
            "in/Store.kt": "package inn\n\nimport java.io.File\n\nclass Store {\n    fun open(m: Msg): ByteArray {\n        return File(\"/data\", m.name).readBytes()\n    }\n}\n"}
    write(d, keep)
    expect("outside data is followed through a class into another file", ("in/Store.kt", 7, "KT-FIL-01") in found(d), found(d))
    write(d, {"in/Store.kt": keep["in/Store.kt"].replace("        return File", "        require(m.name.matches(Regex(\"[a-z]+\")))\n        return File")})
    expect("a check of the name clears it", not any(r == "KT-FIL-01" for _, _, r in found(d)), found(d))
    write(d, {"B.java": "class B { }\n", "c/C.kt": b"\0\0\0\1binary", "old/D.kt": "// Gr\u00f6\u00dfe\nclass D\n".encode("cp1252")})
    odd = {x["file"]: x["reason"] for x in scan.scan(d)["not_scanned"]}
    expect("Java files are sent on to the Java skill", any("defect-testing:java" in x for x in odd.values()), odd)
    expect("binary content is reported as not read, and old character sets are read", "c/C.kt" in odd and "old/D.kt" not in odd, odd)


def surface_check(d):
    code, out = tool("surface", "--self-check")
    expect("every word and package of every Kotlin on this machine is classified", code == 0 and "compared, 0 not classified" in out, out)
    import surface
    page = surface.PAGE
    with open(page, encoding="utf-8") as fh:
        body = fh.read()
    surface.PAGE = os.path.join(d, "s.md")
    with open(surface.PAGE, "w", encoding="utf-8") as fh:
        fh.write(body.replace("`kotlin.random` ", ""))
    with contextlib.redirect_stdout(io.StringIO()) as text:
        code = surface.self_check()
    surface.PAGE = page
    expect("a package missing from the surface is noticed", code == 1 and "kotlin.random" in text.getvalue(), text.getvalue()[-300:])
    labels.project(os.path.join(SAMPLES, "panel"), os.path.join(d, "panel"))
    shutil.copy(os.path.join(SAMPLES, "plant.kt"), os.path.join(d, "panel"))
    code, out = tool("surface", os.path.join(d, "panel"))
    expect("the surface of a project is listed, with Android settings and plant libraries", code == 0 and "org.eclipse.paho" in out and "exported" in out and "test:" in out, out)


# ---------------------------------------------------------------- old and new versions, archives
def versions(d):
    dates = {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    out = lambda p, v: bool(deps.ended(deps.cycle(p, v, dates)[1], "2026-12-30"))
    expect("old and current versions are told apart", out("kotlin", "1.9.25") and out("kotlin", "2.2.21") and not out("kotlin", "2.4.21") and not out("kotlin", "2.5.0") and out("java", "24") and not out("java", "21"), [(p, v, deps.cycle(p, v, dates)) for p, v in (("kotlin", "1.9.25"), ("kotlin", "2.2.21"), ("kotlin", "2.4.21"), ("kotlin", "2.5.0"))])
    write(d, {"build.gradle.kts": 'plugins {\n    kotlin("jvm") version "1.4.32"\n}\n\nval snake = "1.26"\n\ndependencies {\n    implementation("org.yaml:snakeyaml:$snake")\n    implementation(libs.io)\n}\n', "gradle/libs.versions.toml": '[versions]\nio = "2.6"\n\n[libraries]\nio = { module = "commons-io:commons-io", version.ref = "io" }\n'})
    items = deps.find(d)
    got = {(x["name"], x["version"]) for x in items}
    expect("versions are read from build files and version catalogs", {("org.yaml:snakeyaml", "1.26"), ("commons-io:commons-io", "2.6")} <= got, got)
    asked = []

    def ask(url, data=None):
        asked.append(data)
        if data and "queries" in data:
            return {"results": [{"vulns": [{"id": "GHSA-1"}]} if q["package"]["name"].endswith("snakeyaml") else {} for q in data["queries"]]}
        return {"id": "GHSA-1", "aliases": ["CVE-2022-1471"], "vulns": [{"id": "GHSA-1", "aliases": ["CVE-2022-1471"]}] if data and "snakeyaml" in json.dumps(data) else []}
    keep, deps.ask = deps.ask, ask
    deps.osv(items)
    deps.ask = keep
    by = {x["name"]: x for x in items}
    expect("known vulnerabilities are looked up for the exact version", by["org.yaml:snakeyaml"].get("vulnerabilities"), by["org.yaml:snakeyaml"])
    expect("no record is never reported as safe", "not proof" in by["commons-io:commons-io"].get("lookup", ""), by["commons-io:commons-io"])
    expect("only names and versions are sent", d not in json.dumps(asked), asked)
    r = {(f["file"], f["rule"]) for f in scan.scan(d, facts={"libraries": items, "vulnerabilities_checked": True, "dates": dates})["findings"]}
    expect("they become findings with an order and an ID like any other, and so does the old Kotlin", ("build.gradle.kts", "KT-PKG-01") in r and ("build.gradle.kts", "KT-OLD-01") in r, r)


def finished(d):
    """Finished files: made from compiled/App.kt.sample with the tools of Android, stored as text."""
    with open(os.path.join(SAMPLES, "compiled", "files.json"), encoding="utf-8") as fh:
        files = {k: base64.b64decode(v) for k, v in json.load(fh).items()}
    said = {}
    for name, body in files.items():
        write(d, {f"{name}/{name}": body})
        said[name] = {(f["rule"], f["note"]) for f in scan.scan(os.path.join(d, name))["findings"]}
    has = lambda name, rule, *words: any(r == rule and all(w in n for w in words) for r, n in said[name])
    expect("signatures of an app are told apart: none, the debug key, and only the old way", has("unsigned.apk", "KT-APK-01", "not signed") and has("debug.apk", "KT-APK-01", "debug key") and has("old.apk", "KT-APK-01", "(v1)") and not has("debug.apk", "KT-APK-01", "not signed"), said)
    expect("the manifest inside an APK and an AAB is read", all(has(n, "KT-APK-01", "debuggable") and has(n, "KT-APK-02", "WriteService") and has(n, "KT-APK-02", "clear text") and not has(n, "KT-APK-02", "Main") for n in ("debug.apk", "app.aab")), said)
    expect("the address of a plant is read from the code of the app", has("app.aab", "KT-APK-04", "10.20.30.40"), said["app.aab"])
    expect("what a JAR without a source does is named", has("lib.jar", "KT-PKG-06", "loads code", "stored objects"), said["lib.jar"])
    with zipfile.ZipFile(io.BytesIO(files["debug.apk"])) as z:
        dex = z.read("classes.dex")
    elf = bytearray(64 + 56 * 2)
    elf[:20] = b"\x7fELF\x02\x01\x01" + bytes(9) + (3).to_bytes(2, "little") + (183).to_bytes(2, "little")
    elf[32:40], elf[54:56], elf[56:58] = (64).to_bytes(8, "little"), (56).to_bytes(2, "little"), (2).to_bytes(2, "little")
    elf[64:72], elf[112:120] = (1).to_bytes(4, "little") + (5).to_bytes(4, "little"), (0x1000).to_bytes(8, "little")
    elf[120:128] = (0x6474E551).to_bytes(4, "little") + (7).to_bytes(4, "little")
    write(d, {"loose/classes.dex": dex, "loose/src/main/jniLibs/arm64-v8a/libbus.so": bytes(elf)})
    r = {(f["rule"], f["note"]) for f in scan.scan(os.path.join(d, "loose"))["findings"]}
    expect("a loose DEX file and a native library are read", any(x == "KT-APK-06" for x, _ in r) and any(x == "KT-APK-05" and "16 KB" in n and "stack" in n for x, n in r), r)
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("META-INF/maven/org.yaml/snakeyaml/pom.properties", "version=1.26\ngroupId=org.yaml\nartifactId=snakeyaml\n")
    aar = io.BytesIO()
    with zipfile.ZipFile(aar, "w") as z:
        z.writestr("libs/snakeyaml.jar", inner.getvalue())
        z.writestr("classes.jar", files["lib.jar"])
    write(d, {"aar/bus.aar": aar.getvalue()})
    items = deps.find(os.path.join(d, "aar"))
    for x in items:
        x["vulnerabilities"] = ["CVE-2022-1471"] if "snakeyaml" in x["name"] else []
    r = {(f["rule"], f["note"]) for f in scan.scan(os.path.join(d, "aar"), facts={"libraries": items, "dates": {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}})["findings"]}
    expect("an old library inside an AAR is found", any(x == "KT-APK-03" and "snakeyaml" in n for x, n in r), (r, items))


def others(d):
    write(d, {"an/A.kt": "fun take(x: Any): List<String> {\n    return x as List<String>\n}\n\nfun first(m: Map<String, Int>): Int {\n    return m[\"a\"]!!\n}\n"})
    r = {(f["rule"], f["line"]) for f in scan.scan(os.path.join(d, "an"), analyze=True)["findings"]}
    expect("warnings of the Kotlin compiler are added", ("KT-ANA-01", 2) in r or ("KT-JVA-04", 2) in r, r)
    place = lambda uri, line: [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]
    write(d, {"an/ext.sarif": json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Other analyzer", "rules": [{"id": "X1", "properties": {"tags": ["external/cwe/cwe-190"]}}]}}, "results": [
        {"ruleId": "X1", "message": {"text": "may be too large"}, "locations": place("A.kt", 5)}, {"ruleId": "X1", "message": {"text": "agrees"}, "locations": place("A.kt", 6)}, {"ruleId": "X1", "message": {"text": "elsewhere"}, "locations": place("/opt/other/B.kt", 3)}]}]}),
              "an/lint.xml": '<?xml version="1.0"?>\n<issues format="6" by="lint 8.9.0">\n<issue id="SetJavaScriptEnabled" category="Security" message="scripts are on"><location file="A.kt" line="1"/></issue>\n<issue id="HardcodedText" category="Internationalization" message="text"><location file="A.kt" line="3"/></issue>\n</issues>\n'})
    out = os.path.join(d, "an.json")
    code, text = tool("scan", os.path.join(d, "an"), "--sarif", os.path.join(d, "an/ext.sarif"), "--sarif", os.path.join(d, "an/lint.xml"), "--out", out)
    with open(out) as fh:
        got = json.load(fh)["findings"]
    lines = {f["line"] for f in got if f["rule"] == "KT-ANA-01"}
    expect("results of another analyzer and of Android lint are read, only for this project and without matters of style", lines == {1, 5}, (lines, text))
    expect("an analyzer that agrees with a finding is noted on it", any(f["line"] == 6 and "agrees" in " ".join(f.get("also", [])) for f in got), [f for f in got if f["line"] == 6])
    expect("a document that defines its own parts is refused", refused(d), "")


def refused(d):
    write(d, {"bad.xml": '<!DOCTYPE a [<!ENTITY b "c">]><issues/>'})
    try:
        reports.sarif(d, os.path.join(d, "bad.xml"))
        return False
    except ValueError:
        return True


# ---------------------------------------------------------------- the target used for proofs and fixes
SOURCE = "src/main/kotlin/plant/Recipes.kt"
APP = {
    SOURCE: '''package plant

import java.io.File
import java.io.IOException
import javax.servlet.http.HttpServletRequest

class Recipes(private val folder: File, private val limits: Map<String, Int>) {
    fun recipe(request: HttpServletRequest): ByteArray {
        val name = request.getParameter("name") ?: throw IOException("name is missing")
        return File(folder, name).readBytes()
    }

    fun limit(tag: String): Int {
        return limits[tag]!!
    }

    fun total(a: Int, b: Int): Int {
        return Math.addExact(a, b)
    }
}
''',
    "stubs/javax/servlet/http/HttpServletRequest.java": "package javax.servlet.http;\n\npublic interface HttpServletRequest {\n    String getParameter(String name);\n}\n",
    "src/test/kotlin/plant/RecipesTest.kt": '''package plant

import java.io.File
import java.nio.file.Files
import javax.servlet.http.HttpServletRequest

fun main() {
    val f = Files.createTempDirectory("recipes").toFile()
    File(f, "one").writeBytes(ByteArray(3))
    val r = Recipes(f, mapOf("a" to 4))
    check(r.recipe(HttpServletRequest { "one" }).size == 3 && r.limit("a") == 4 && r.total(2, 2) == 4)
}
''',
    "build.gradle.kts": "plugins {\n    kotlin(\"jvm\") version \"2.5.0\"\n}\n", "gradle/verification-metadata.xml": "<verification-metadata/>\n"}
PATH_PROOF = '''package plant

import java.io.File
import java.io.IOException
import javax.servlet.http.HttpServletRequest

fun make(): Recipes {
    val work = File(System.getenv("PROOF_WORK"))
    val f = File(work, "recipes")
    f.mkdir()
    File(f, "one").writeBytes(ByteArray(3))
    File(work, "marker").writeBytes(ByteArray(9))
    return Recipes(f, mapOf("a" to 4))
}

fun read(name: String): Int = try {
    make().recipe(HttpServletRequest { name }).size
} catch (e: IOException) {
    -1
}

fun normalUse(): Boolean = read("one") == 3

fun control(): Boolean = read("two") != -1

fun attack(): Boolean = read("../marker") == 9
'''
NULL_PROOF = '''package plant

import java.io.File

val r = Recipes(File("."), mapOf("a" to 4))

fun normalUse(): Boolean = r.limit("a") == 4

fun control(): Boolean = r.limit("a") != 4

fun attack(): Boolean {
    r.limit("b")
    return false
}
'''
GOOD = APP[SOURCE].replace("        return File(", '        if (!name.matches(Regex("[A-Za-z0-9_]{1,40}"))) {\n            throw IOException("name of a recipe")\n        }\n        return File(')
SAFE_LIMIT = ("limits[tag]!!", "limits[tag] ?: throw IllegalArgumentException(\"no limit for this name\")")
ZERO_PROOF = NULL_PROOF.replace('''fun attack(): Boolean {
    r.limit("b")
    return false
}''', '''fun attack(): Boolean = try {
    r.limit("b")
    false
} catch (e: NullPointerException) {
    true
} catch (e: IllegalArgumentException) {
    false                                           // the caller is told what is missing
}''')
FIX = {"why_it_matters": "Anybody who can open the recipe page can read every file of the gateway.", "exact_fix": "Accept only letters, digits and underscores in the name of a recipe.",
       "behavior_change": "Names with other signs now get an error instead of a file.", "undo": "Revert this one commit.", "proof": "PathProof.kt", "build": {"stubs": ["stubs"]}}


class Repo:
    def __init__(self, d):
        self.root, self.kit, self.n = os.path.join(d, "repo"), os.path.join(d, "kit"), 0
        self.kotlin, sdk = ktsdk.pick()
        java = ktsdk.java_for(self.kotlin)[1]
        lib = os.path.join(sdk, "lib")
        std = os.path.join(lib, "kotlin-stdlib.jar")
        run_ = f'"{ktsdk.tool(java, "java")}" -cp "{os.path.join(lib, "kotlin-preloader.jar")}" org.jetbrains.kotlin.preloading.Preloader -cp "{os.path.join(lib, "kotlin-compiler.jar")}" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib'
        self.test = f'"{ktsdk.tool(java, "javac")}" -d out stubs/javax/servlet/http/HttpServletRequest.java && {run_} -cp "out:{std}" -d out src/main/kotlin src/test/kotlin && "{ktsdk.tool(java, "java")}" -cp "out:{std}" plant.RecipesTestKt'
        write(self.root, APP)
        write(self.kit, {"PathProof.kt": PATH_PROOF, "NullProof.kt": ZERO_PROOF, "stubs/javax/servlet/http/HttpServletRequest.java": APP["stubs/javax/servlet/http/HttpServletRequest.java"]})
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        by = {f["rule"]: f for f in scan.scan(self.root)["findings"]}
        self.path, self.null = by["KT-FIL-01"]["fingerprint"], by["KT-NUL-01"]["fingerprint"]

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
        code, text = tool("fix_pr", "check", "--repo", self.root, "--base", "main", "--head", f"try{self.n}", "--fingerprint", fingerprint or self.path, "--fix", os.path.join(self.kit, "fix.json"), "--kotlin", self.kotlin, "--out", out)
        self.git("checkout", "-q", "main")
        return code, re.findall(r"^BLOCK ([^:]+):", text, re.M), text, out


def proofs(d):
    root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
    write(root, proof_cases.files())
    write(kit, proof_cases.STUBS)
    have = list(ktsdk.releases())
    expect("a Kotlin compiler and a Java development kit are here", have and ktsdk.javas(), "install both")
    for name, case in proof_cases.CASES.items():
        rule, mark, spec, want, said = case[0], case[1], *case[6:9]
        text, where = proof_cases.text_of(case)
        source = proof_cases.files()[where]
        line = next(n for n, x in enumerate(source.split("\n"), 1) if mark in x)
        f = next(f for f in ktmodel.parse(where, source).funcs if f.kind == "fun" and f.line <= line <= f.end)
        write(kit, {"Proof.kt": text})
        finding = {"rule": "KT-" + rule, "file": where, "line": line, "end_line": line, "scope_lines": [f.line, f.end]}
        for v in have if name in proof_cases.EVERYWHERE else have[-1:]:
            got = prove.run_proof(os.path.join(kit, "Proof.kt"), finding, root, v, spec=dict(spec, stubs=["stubs"]))
            expect(f"{want.replace('_', ' ')} with Kotlin {v}: {name}", got["result"] == want and said in str(got), got)
    r = Repo(d)
    rec, out = os.path.join(r.kit, "record.json"), os.path.join(r.kit, "o")
    tool("prove", "init", "--target", r.root, "--record", rec)
    with open(rec) as fh:
        data = json.load(fh)
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--out", out)
    expect("an empty record is refused", code == 1 and "inconclusive" in text, text)
    for e in data["findings"]:
        e.update(input_source="request from the network", impact="files of the gateway can be read")
        e.update({"KT-FIL-01": {"proof": "PathProof.kt", "build": {"stubs": ["stubs"]}}, "KT-NUL-01": {"proof": "NullProof.kt", "build": {"stubs": ["stubs"]}}}.get(e["rule"], {"no_proof_reason": "inspection"}))
    write(r.kit, {"record.json": json.dumps(data)})
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--out", out)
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
    bad("fix that breaks another function", ["Existing tests"], {SOURCE: GOOD.replace("Math.addExact(a, b)", "Math.subtractExact(a, b)")})
    bad("fix that also edits another file", ["Only this fix"], {SOURCE: GOOD, "src/main/kotlin/plant/More.kt": "package plant\n\nclass More\n"})
    bad("fix that adds a new defect", ["Nothing new"], {SOURCE: GOOD.replace("    fun total(", "    fun other(tag: String): Int {\n        return limits[tag]!! + 1\n    }\n\n    fun total(")})
    bad("fix with no explanation for the reviewer", ["Explained briefly"], {SOURCE: GOOD}, fix={"undo": ""})
    both = {SOURCE: GOOD.replace(*SAFE_LIMIT)}
    code, blocked, text, out = r.check(both, f"{r.path},{r.null}", {"shared_cause": "Input is used before anybody looks at it", "proof": None, "proofs": {r.path: "PathProof.kt", r.null: "NullProof.kt"}})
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
    shutil.copy(os.path.join(r.kit, "PathProof.kt"), ready)
    shutil.copytree(os.path.join(r.kit, "stubs"), os.path.join(ready, "stubs"))
    write(ready, {"fix.json": json.dumps(dict(FIX, regression_command=r.test))})
    retest = f"{sys.executable} {os.path.abspath(SCRIPTS)}/fix_pr.py check --repo {{repo}} --base {{base}} --head {{head}} --fingerprint {{ids}} --fix {{dir}}/fix.json --kotlin {r.kotlin} --out {{out}}"
    # sending the pull request adds its address to the evidence, so the person approves that version
    code, text = run("PY", os.path.join(WORKFLOW, "approved-fix-remediation", "scripts", "remediate.py"), "--db", db, "apply", "--repo", r.root, "--evidence", os.path.join(ready, "evidence.json"), "--out", os.path.join(d, "rem"), "--by", "fixer", "--model", "Model A 1", "--session", "s1", "--why", "A person approved these fixes", "--retest", retest)
    expect("after approval the remediation skill applies and retests the Kotlin fix", code == 0 and "retest passed" in text, text + ids[1])


def connections(d):
    write(d, {"src/main/kotlin/plant/Decoder.kt": "package plant\n\nval ROOM = ByteArray(8)\n\ninterface Reader {\n    fun take(b: ByteArray): Byte\n}\n\nclass Decoder : Reader {\n    override fun take(b: ByteArray): Byte {\n        return ROOM[b[0].toInt() and 0xFF]\n    }\n}\n\nfun lonely(level: Double, limit: Double): Boolean {\n    return level * 0.1 == limit\n}\n",
              "src/main/kotlin/plant/ModbusTcpServer.kt": "package plant\n\nimport java.net.Socket\n\nconst val PORT = 502\n\nclass ModbusTcpServer(private val reader: Reader) {\n    fun serve(s: Socket): Byte {\n        val b = ByteArray(64)\n        s.soTimeout = 1000\n        if (s.getInputStream().read(b) < 64) {\n            return -1\n        }\n        return reader.take(b)\n    }\n}\n",
              "src/main/kotlin/plant/Native.kt": "package plant\n\nexternal fun send(b: ByteArray, n: Int): Int\n\nfun other(level: Double, limit: Double): Boolean {\n    return level * 0.1 == limit\n}\n"})
    out = os.path.join(d, "conn")
    code, text = tool("connect", d, "--out", out)
    with open(os.path.join(out, "connections.json")) as fh:
        r = json.load(fh)
    rows = {(os.path.basename(x["finding"]["file"]), x["finding"]["rule"]): x for x in r["fix_order"]}
    use, lone = rows.get(("Decoder.kt", "KT-COL-01")), rows.get(("Decoder.kt", "KT-NUM-06"))
    expect("the path from the network to the defect is shown, through an interface and two files", use and [os.path.basename(x.split(":", 1)[0]) for x in use["path_from_outside"] or []] == ["ModbusTcpServer.kt", "Decoder.kt"], (use, sorted(rows)))
    expect("reachable first, unreachable later", use and lone and use["order"] < lone["order"], sorted(rows))
    expect("the same mistake in two places is one shared cause", any(g["kind"] == "repeated pattern" for g in r["groups"]), r["groups"])
    expect("the protocol and the native code below are named", "modbus-tcp" in r["protocols"] and any("JNI" in x.get("calls_into", "") for x in r["other_languages"]), (r["protocols"], r["other_languages"]))
    needs = {n["capability"] for x in r["fix_order"] for n in x["next_skills"]}
    expect("deeper testing and the second look are named", {"verification:independent", "orchestration:traceability"} <= needs, needs)
    here = os.path.join(d, "all")
    labels.project(os.path.join(SAMPLES, "gateway"), here)
    for n in ("server.kt", "plant.kt", "control.kt", "network.kt", "threads.kt", "coroutines.kt", "quality.kt", "service.kt"):
        labels.without(os.path.join(SAMPLES, n), os.path.join(here, "more", n[:-3], n))
    code, text = tool("connect", here, "--out", os.path.join(d, "conn2"))
    with open(os.path.join(d, "conn2", "connections.json")) as fh:
        all_ = json.load(fh)["fix_order"]
    expect("intrusive testing goes to dynamic-testing", any(n["capability"].startswith("intrusive") for x in all_ for n in x["next_skills"]) and all(n["skill"] == "dynamic-testing" for x in all_ for n in x["next_skills"] if n["capability"].startswith("intrusive")))
    expect("races, leaks and lost alarms go on to a test under load and over time", any(n["capability"] == "operational-test:evaluation" for x in all_ for n in x["next_skills"] if x["finding"]["rule"].startswith(("KT-THR", "KT-COR", "KT-RES", "KT-FLW"))))
    expect("secrets come first, safety before quality", all_[0]["tier"] == 1 and max(x["order"] for x in all_ if x["finding"]["rule"].startswith("KT-SAF")) < min(x["order"] for x in all_ if x["finding"]["rule"].startswith("KT-QLT")), (all_[0], all_[-1]))
    with open(CATALOG) as fh:
        expect("the catalog lists this skill, so other skills can call it", any("defect-testing:kotlin" in s["capabilities"] for s in json.load(fh)["skills"]))
    code, text = tool("interfaces", SAMPLES)
    expect("interfaces are listed with the checks that are not seen", all(x in text for x in ("web address", "message", "NOT SEEN", "another app", "Bluetooth", "write to the plant", "calls into C", "protocol modbus-tcp")), text)


def anywhere(d):
    src = os.path.join(d, "station")
    write(src, {"Main.kt": "class Main\n"})
    shutil.make_archive(os.path.join(d, "fw"), "zip", src)
    code, text = tool("intake", os.path.join(d, "fw.zip"), "--out", os.path.join(d, "work"))
    expect("an archive becomes a private work copy", code == 0 and os.path.exists(os.path.join(d, "work", "Main.kt")) and os.path.isdir(os.path.join(d, "work", ".git")), text)
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "intake.py"), "-", "--out", os.path.join(d, "pasted")], input="class A\n", capture_output=True, text=True)
    expect("pasted code works too", p.returncode == 0 and os.path.exists(os.path.join(d, "pasted", "pasted.kt")), p.stderr)
    expect("a project without anything to find is not an error", scan.scan(src)["findings"] == [], scan.scan(src)["findings"])


def training(d):
    """Tested findings of every kind of file become training records, also in an old encoding, and a found password stays out."""
    source = 'fun start(args: Array<String>) {\n    val password = "plant4711x"\n    Runtime.getRuntime().exec("sh -c " + System.getenv("CMD") + password) // Gr\u00f6\u00dfe\n}\n'
    names = ["a.kt", "b/b.kt", "tool.main.kts"]
    for n in names:
        write(os.path.join(d, "code"), {n: source.encode("cp1252")})
    tested = [{"finding": f, "result": "confirmed"} for f in scan.scan(os.path.join(d, "code"))["findings"]]
    tested.append({"finding": dict(tested[0]["finding"], file="build.gradle"), "result": "confirmed"})
    write(d, {"results.json": json.dumps({"results": tested})})
    out = os.path.join(d, "training.jsonl")
    code, text = run("PY", os.path.join(HERE, "..", "variants", "ml", "export_training.py"), "--results", os.path.join(d, "results.json"), "--code", os.path.join(d, "code"), "--out", out)
    rows = [json.loads(x) for x in open(out, encoding="utf-8")] if code == 0 else []
    expect("training data holds every kind of file that the scanner reads, also in an old encoding", {r["id"].split(":")[0] for r in rows} == set(names) and any("Gr\u00f6\u00dfe" in r["code"] for r in rows), text)
    expect("a found password does not get into the training data", any("secret removed" in r["code"] for r in rows) and not any("plant4711x" in r["code"] for r in rows), rows[:2])
    expect("tested findings outside of code are counted and left out", "1 tested findings are not in code" in text, text)


if __name__ == "__main__":
    want = sys.argv[1:]
    for part in (detection, reading, surface_check, versions, finished, others, proofs, fixes, connections, anywhere, training):
        if want and part.__name__ not in want:
            continue
        with tempfile.TemporaryDirectory() as folder:
            part(folder)
    count = collections.Counter(checks)
    print(f"{count[True]} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
