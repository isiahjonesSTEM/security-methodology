#!/usr/bin/env python3
"""Find the libraries, plugins and versions of Kotlin, Java, Gradle and Android in a project, in old and new builds, and look up what is known about them.

  python3 deps.py PROJECT [--osv] [--dates] [--refresh-dates] [--out facts.json]

Reads Gradle files in Kotlin and Groovy, version catalogs, lock files, Dependencies.kt in buildSrc, pom.xml, and the JAR, AAR, APK and AAB files themselves,
also JARs inside JARs. Nothing is built or run.

--osv    sends group, name and version of each library, nothing else, to https://api.osv.dev
--dates  asks https://endoflife.date for current support dates (product names only)
--refresh-dates  writes those dates into references/support-dates.json
Pass the result to scan.py with --facts.
Exit codes: 0 = done, 1 = something needs attention, 2 = error.
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

import classes

HERE = os.path.dirname(os.path.abspath(__file__))
DATES = os.path.join(HERE, "..", "references", "support-dates.json")
SKIP = {".git", ".hg", ".svn", "node_modules", ".gradle", ".kotlin", ".idea", "__pycache__", "target", ".m2", "intermediates", "Pods"}
BINARY = (".jar", ".war", ".ear", ".modl", ".apk", ".aab", ".aar", ".apks", ".xapk")
# product: name at endoflife.date
PRODUCTS = {"kotlin": "kotlin", "java": "eclipse-temurin", "oracle-jdk": "oracle-jdk", "gradle": "gradle", "android": "android", "maven": "apache-maven", "spring-boot": "spring-boot", "spring-framework": "spring-framework", "spring-security": "spring-security", "tomcat": "tomcat", "jetty": "eclipse-jetty", "log4j": "log4j",
            "kafka": "apache-kafka", "hibernate": "hibernate-orm", "quarkus": "quarkus-framework", "micronaut": "micronaut", "keycloak": "keycloak", "elasticsearch": "elasticsearch", "ios": "ios", "alpine": "alpine-linux", "debian": "debian", "ubuntu": "ubuntu"}
# library (group or group:name) -> product with support dates
LINES = {"org.springframework.boot": "spring-boot", "org.springframework.security": "spring-security", "org.springframework": "spring-framework", "org.apache.tomcat.embed": "tomcat", "org.eclipse.jetty": "jetty", "org.apache.kafka": "kafka", "org.hibernate:hibernate-core": "hibernate", "org.hibernate.orm": "hibernate", "io.quarkus": "quarkus",
         "org.apache.logging.log4j": "log4j", "log4j:log4j": "log4j", "io.micronaut": "micronaut", "org.keycloak": "keycloak", "org.elasticsearch": "elasticsearch", "com.inductiveautomation.ignition": "ignition", "com.inductiveautomation.ignitionsdk": "ignition"}
# libraries that nobody maintains any more, and what took their place; group:* means the whole group
GONE = {"com.android.support:*": "ended 2018; androidx", "android.arch.lifecycle:*": "ended 2018; androidx.lifecycle", "android.arch.persistence.room:*": "ended 2018; androidx.room", "android.arch.work:*": "ended; androidx.work", "android.arch.navigation:*": "ended; androidx.navigation", "org.jetbrains.anko:*": "ended 2020; Compose or view binding, and coroutines",
        "org.jetbrains.kotlin:kotlin-android-extensions": "removed in Kotlin 1.8; view binding", "org.jetbrains.kotlin:kotlin-android-extensions-runtime": "removed in Kotlin 1.8; kotlin-parcelize-runtime", "org.jetbrains.kotlin:kotlin-stdlib-jre7": "removed in Kotlin 1.4; kotlin-stdlib", "org.jetbrains.kotlin:kotlin-stdlib-jre8": "removed in Kotlin 1.4; kotlin-stdlib",
        "androidx.security:security-crypto": "deprecated, no further versions; Keystore and a stored key of its own, or Tink", "androidx.security:security-crypto-ktx": "deprecated, no further versions; Keystore, or Tink", "androidx.lifecycle:lifecycle-extensions": "ended; the single parts of androidx.lifecycle", "androidx.legacy:legacy-support-v4": "only for old code",
        "com.google.android.exoplayer:*": "ended; androidx.media3", "com.jakewharton:butterknife": "ended; view binding", "com.jakewharton:butterknife-compiler": "ended; view binding", "com.squareup.picasso:picasso": "ended; Coil or Glide", "com.squareup.okhttp:okhttp": "2.x, ended; com.squareup.okhttp3", "com.squareup.retrofit:retrofit": "1.x, ended; com.squareup.retrofit2",
        "io.reactivex:*": "RxJava 1, ended 2018; coroutines, or RxJava 3", "io.reactivex.rxjava2:*": "RxJava 2, ended 2021; coroutines, or RxJava 3", "org.koin:*": "ended; io.insert-koin", "org.greenrobot:greendao": "ended; Room", "org.jetbrains.kotlinx:kotlinx-coroutines-core-native": "ended; kotlinx-coroutines-core", "org.jetbrains.kotlinx:kotlinx-coroutines-core-common": "ended; kotlinx-coroutines-core",
        "com.google.android.gms:play-services-gcm": "switched off 2019; firebase-messaging", "com.google.android.gms:play-services-safetynet": "switched off; Play Integrity", "com.google.android.gms:play-services-vision": "ended; ML Kit", "com.google.firebase:firebase-iid": "ended; firebase-installations and firebase-messaging", "com.google.firebase:firebase-dynamic-links": "switched off in August 2025; App Links",
        "com.google.firebase:firebase-dynamic-links-ktx": "switched off in August 2025; App Links", "com.crashlytics.sdk.android:crashlytics": "switched off 2020; firebase-crashlytics", "io.fabric.tools:gradle": "switched off 2020; firebase-crashlytics", "com.google.firebase:firebase-ml-vision": "ended; ML Kit", "com.google.android.things:androidthings": "ended 2022",
        "org.eclipse.paho:org.eclipse.paho.android.service": "not maintained, and fails on Android 12 and later; a maintained MQTT client", "org.eclipse.paho:org.eclipse.paho.client.mqttv3": "last release 2020; check for a maintained client", "com.google.accompanist:accompanist-insets": "ended; part of Compose", "com.google.accompanist:accompanist-pager": "ended; part of Compose",
        "com.google.accompanist:accompanist-systemuicontroller": "ended; enableEdgeToEdge", "com.google.accompanist:accompanist-swiperefresh": "ended; part of Material", "com.google.accompanist:accompanist-flowlayout": "ended; part of Compose", "com.google.accompanist:accompanist-webview": "ended; AndroidView with a WebView",
        "com.jcraft:jsch": "no release since 2018; com.github.mwiede:jsch", "net.wimpi:jamod": "not maintained; j2mod", "org.rxtx:rxtx": "not maintained; jSerialComm", "log4j:log4j": "ended 2015; slf4j with logback or log4j 2", "commons-lang:commons-lang": "2.x, ended; commons-lang3", "commons-httpclient:commons-httpclient": "ended; okhttp or Ktor",
        "commons-collections:commons-collections": "3.x, ended; commons-collections4", "org.bouncycastle:bcprov-jdk15on": "ended with 1.70; bcprov-jdk18on", "org.bouncycastle:bcpkix-jdk15on": "ended with 1.70; bcpkix-jdk18on", "org.apache.httpcomponents:httpclient-android": "ended; okhttp or Ktor", "io.springfox:springfox-swagger2": "no release since 2020; springdoc-openapi",
        "org.springframework.security.oauth:spring-security-oauth2": "ended 2022; Spring Security itself", "junit:junit-dep": "ended; junit", "com.nhaarman:mockito-kotlin": "ended; org.mockito.kotlin:mockito-kotlin", "com.nhaarman.mockitokotlin2:mockito-kotlin": "ended; org.mockito.kotlin:mockito-kotlin", "com.facebook.stetho:stetho": "ended; Flipper ended too, use the tools of Android Studio",
        "com.facebook.flipper:flipper": "ended 2024", "com.google.dagger:hilt-android-gradle-plugin-alpha": "ended"}
# plugins of Gradle and Kotlin that are retired
PLUGINS = {"kotlin-android-extensions": "removed in Kotlin 1.8; view binding and kotlin-parcelize", "org.jetbrains.kotlin.android.extensions": "removed in Kotlin 1.8; view binding and kotlin-parcelize", "kotlin-kapt": "kapt is only kept working; KSP", "org.jetbrains.kotlin.kapt": "kapt is only kept working; KSP", "io.fabric": "switched off 2020; com.google.firebase.crashlytics",
           "kotlin2js": "removed; org.jetbrains.kotlin.multiplatform with js(IR)", "org.jetbrains.kotlin.frontend": "ended; org.jetbrains.kotlin.multiplatform", "kotlin-platform-common": "removed; org.jetbrains.kotlin.multiplatform", "kotlin-platform-android": "removed; org.jetbrains.kotlin.multiplatform", "kotlin-platform-jvm": "removed; org.jetbrains.kotlin.multiplatform", "kotlin-platform-js": "removed; org.jetbrains.kotlin.multiplatform",
           "konan": "removed; org.jetbrains.kotlin.multiplatform", "kotlin-native": "removed; org.jetbrains.kotlin.multiplatform", "com.github.dcendents.android-maven": "ended; maven-publish", "android-apt": "ended; KSP", "com.neenbedankt.android-apt": "ended; KSP", "com.android.feature": "ended; com.android.dynamic-feature", "maven": "removed in Gradle 7; maven-publish", "realm-android": "Realm ended in September 2025; Room"}

# names of JAR files that say nothing about their group
NAMES = {"log4j": "log4j:log4j", "log4j-core": "org.apache.logging.log4j:log4j-core", "log4j-api": "org.apache.logging.log4j:log4j-api", "commons-collections": "commons-collections:commons-collections", "commons-collections4": "org.apache.commons:commons-collections4", "commons-beanutils": "commons-beanutils:commons-beanutils", "commons-fileupload": "commons-fileupload:commons-fileupload",
         "commons-io": "commons-io:commons-io", "commons-lang": "commons-lang:commons-lang", "commons-lang3": "org.apache.commons:commons-lang3", "commons-httpclient": "commons-httpclient:commons-httpclient", "commons-text": "org.apache.commons:commons-text", "commons-compress": "org.apache.commons:commons-compress", "commons-net": "commons-net:commons-net", "httpclient": "org.apache.httpcomponents:httpclient",
         "jackson-databind": "com.fasterxml.jackson.core:jackson-databind", "jackson-core": "com.fasterxml.jackson.core:jackson-core", "jackson-mapper-asl": "org.codehaus.jackson:jackson-mapper-asl", "gson": "com.google.code.gson:gson", "snakeyaml": "org.yaml:snakeyaml", "xstream": "com.thoughtworks.xstream:xstream", "guava": "com.google.guava:guava", "spring-core": "org.springframework:spring-core",
         "spring-web": "org.springframework:spring-web", "spring-webmvc": "org.springframework:spring-webmvc", "spring-beans": "org.springframework:spring-beans", "spring-context": "org.springframework:spring-context", "spring-expression": "org.springframework:spring-expression", "struts2-core": "org.apache.struts:struts2-core", "struts": "struts:struts", "struts-core": "org.apache.struts:struts-core",
         "tomcat-embed-core": "org.apache.tomcat.embed:tomcat-embed-core", "jetty-server": "org.eclipse.jetty:jetty-server", "jetty": "org.mortbay.jetty:jetty", "netty": "io.netty:netty", "netty-all": "io.netty:netty-all", "h2": "com.h2database:h2", "derby": "org.apache.derby:derby", "hsqldb": "org.hsqldb:hsqldb", "mysql-connector-java": "mysql:mysql-connector-java", "postgresql": "org.postgresql:postgresql",
         "sqlite-jdbc": "org.xerial:sqlite-jdbc", "xercesImpl": "xerces:xercesImpl", "xalan": "xalan:xalan", "dom4j": "org.dom4j:dom4j", "jdom": "org.jdom:jdom", "jdom2": "org.jdom:jdom2", "velocity": "org.apache.velocity:velocity", "freemarker": "org.freemarker:freemarker", "groovy": "org.codehaus.groovy:groovy", "groovy-all": "org.codehaus.groovy:groovy-all", "jython": "org.python:jython",
         "jython-standalone": "org.python:jython-standalone", "bcprov-jdk15on": "org.bouncycastle:bcprov-jdk15on", "bcprov-jdk18on": "org.bouncycastle:bcprov-jdk18on", "jsch": "com.jcraft:jsch", "jamod": "net.wimpi:jamod", "j2mod": "com.ghgande:j2mod", "modbus4j": "com.infiniteautomation:modbus4j", "RXTXcomm": "org.rxtx:rxtx", "axis": "axis:axis", "activemq-all": "org.apache.activemq:activemq-all",
         "amqp-client": "com.rabbitmq:amqp-client", "org.eclipse.paho.client.mqttv3": "org.eclipse.paho:org.eclipse.paho.client.mqttv3", "fastjson": "com.alibaba:fastjson", "json": "org.json:json", "jasperreports": "net.sf.jasperreports:jasperreports", "poi": "org.apache.poi:poi", "itext": "com.lowagie:itext", "quartz": "org.quartz-scheduler:quartz", "hibernate-core": "org.hibernate:hibernate-core",
         "logback-classic": "ch.qos.logback:logback-classic", "logback-core": "ch.qos.logback:logback-core", "jna": "net.java.dev.jna:jna", "zookeeper": "org.apache.zookeeper:zookeeper", "kafka-clients": "org.apache.kafka:kafka-clients", "undertow-core": "io.undertow:undertow-core", "shiro-core": "org.apache.shiro:shiro-core", "protobuf-java": "com.google.protobuf:protobuf-java"}


def walk(root):
    if os.path.isfile(root):
        yield root
        return
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for n in sorted(files):
            yield os.path.join(base, n)


def text_of(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def tag(e):
    return e.tag.rsplit("}", 1)[-1] if isinstance(e.tag, str) else ""


def child(e, name):
    return next((c for c in e if tag(c) == name), None) if e is not None else None


def value(e, name):
    c = child(e, name)
    return (c.text or "").strip() if c is not None else ""


def xml(text):
    """The root of an XML file, without its DOCTYPE and entities: nothing from outside is read."""
    text = re.sub(r"<!DOCTYPE[^>\[]*(\[.*?\])?\s*>", "", text, flags=re.S)
    text = re.sub(r"&(?!(lt|gt|amp|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", text)
    return ET.fromstring(text.lstrip("\ufeff \n\r\t").encode("utf-8") if "encoding" not in text[:200] else re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("\ufeff")).encode())


def poms(root):
    """All pom.xml files with their properties, and those of the parents in the same project."""
    out = {}
    for path in walk(root):
        if os.path.basename(path) == "pom.xml" or path.endswith(".pom"):
            try:
                out[path] = (text_of(path), xml(text_of(path)))
            except (ET.ParseError, OSError, ValueError):
                out[path] = ("", None)
    return out


def pom_values(path, all_poms, depth=0):
    text, e = all_poms.get(path, ("", None))
    if e is None or depth > 8:
        return {}
    parent = child(e, "parent")
    got = {}
    if parent is not None:
        rel = value(parent, "relativePath") or "../pom.xml"
        up = os.path.normpath(os.path.join(os.path.dirname(path), rel))
        got = dict(pom_values(up if up.endswith((".xml", ".pom")) else os.path.join(up, "pom.xml"), all_poms, depth + 1))
        got["project.parent.version"] = value(parent, "version")
    got["project.version"] = got["version"] = value(e, "version") or got.get("project.version", "") or got.get("project.parent.version", "")
    got["project.groupId"] = value(e, "groupId") or got.get("project.groupId", "") or value(parent, "groupId")
    p = child(e, "properties")
    for c in p if p is not None else ():
        got[tag(c)] = (c.text or "").strip()
    return got


def fill(v, values):
    for _ in range(5):
        new = re.sub(r"\$\{([^}]+)\}", lambda m: values.get(m[1], m[0]), v)
        if new == v:
            break
        v = new
    return v


def find(root):
    """[{name: group:artifact, version, file, line, how, scope}]"""
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    out = []

    def add(name, version, path, line, how, **more):
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        version = "set elsewhere" if "$" in version else version
        if not any(x["name"] == name and x["version"] == version and x["file"] == rel for x in out):
            out.append(dict({"name": name, "version": version, "file": rel, "line": line, "how": how}, **more))
    all_poms = poms(root)
    managed = {}
    for path, (text, e) in all_poms.items():
        values = pom_values(path, all_poms)
        for d in e.iter() if e is not None else ():
            if tag(d) == "dependencyManagement":
                for x in d.iter():
                    if tag(x) == "dependency":
                        managed.setdefault((fill(value(x, "groupId"), values), fill(value(x, "artifactId"), values)), fill(value(x, "version"), values))
    for path, (text, e) in all_poms.items():
        if e is None:
            continue
        values = pom_values(path, all_poms)
        at = lambda g, a: next((text.count("\n", 0, m.start()) + 1 for m in re.finditer(r"<artifactId>\s*" + re.escape(a) + r"\s*</artifactId>", text)), 1)
        for x in e.iter():
            if tag(x) in ("dependency", "parent") and value(x, "artifactId"):
                g, a = fill(value(x, "groupId"), values), value(x, "artifactId")
                v = fill(value(x, "version"), values) or managed.get((g, a), "")
                add(f"{g}:{a}", v or "set elsewhere", path, at(g, a), "pom.xml" if tag(x) == "dependency" else "parent in pom.xml", scope=value(x, "scope") or "compile")
    for path in walk(root):
        low = os.path.basename(path).lower()
        try:
            if low.endswith((".gradle", ".gradle.kts")) or low == "gradle.properties":
                gradle(path, add, base)
            elif low.endswith(".versions.toml"):
                catalog(path, add)
            elif low.endswith(".kt") and re.search(r"(?i)(^|/)(build-?src|build-?logic|build-plugin|plugins)/", os.path.relpath(path, base).replace(os.sep, "/")):
                constants(path, add)
            elif low == "gradle.lockfile" or low.endswith(".lockfile"):
                for i, line in enumerate(text_of(path).split("\n"), 1):
                    m = re.match(r"([\w.-]+:[\w.-]+):([\w.+-]+)=", line)
                    if m:
                        add(m[1], m[2], path, i, "Gradle lock file")
            elif low == "ivy.xml" or low.endswith("-ivy.xml"):
                for m in re.finditer(r"<dependency\s[^>]*>", text := text_of(path)):
                    got = dict(re.findall(r'(\w+)="([^"]*)"', m[0]))
                    if "org" in got and "name" in got:
                        add(f"{got['org']}:{got['name']}", got.get("rev", ""), path, text.count("\n", 0, m.start()) + 1, "ivy.xml")
            elif low.endswith(BINARY):
                for j in classes.read_archive(path):
                    for g, a, v in j.libs:
                        add(f"{g}:{a}" if g else NAMES.get(a, a), v, path, 0, "stated inside " + (j.inner or os.path.basename(path)))
                    if not j.libs:
                        got = named(j.inner.rsplit("/", 1)[-1].rsplit("!", 1)[-1] if j.inner else os.path.basename(path), j.manifest)
                        if got:
                            add(*got, path, 0, "name of the file" + (f" inside, {j.inner}" if j.inner else ""))
        except (OSError, ValueError, ET.ParseError):
            continue
    return out


def named(file, manifest):
    """group:artifact and version from the name of a JAR and its manifest."""
    m = re.match(r"(.+?)[-_](\d[\w.]*(?:[-.][\w.]+)?)\.\w+$", file)
    name = m[1] if m else re.sub(r"\.\w+$", "", file)
    v = m[2] if m else manifest.get("Implementation-Version") or manifest.get("Bundle-Version") or manifest.get("Specification-Version")
    return (NAMES.get(name, name), v) if v and re.match(r"\d", v) else None


def gradle(path, add, base):
    text = text_of(path)
    values = {}
    here = os.path.dirname(path)
    while here.startswith(base):
        p = os.path.join(here, "gradle.properties")
        if os.path.exists(p):
            for m in re.finditer(r"^\s*([\w.]+)\s*=\s*(\S+)", text_of(p), re.M):
                values.setdefault(m[1], m[2])
        if here == base:
            break
        here = os.path.dirname(here)
    for m in re.finditer(r"(?:def|val|ext\.|set\()?\s*[\"']?([\w.]+)[\"']?\s*[=,]\s*[\"']([\d][\w.+-]*)[\"']", text):
        values[m[1]] = m[2]
    at = lambda m: text.count("\n", 0, m.start()) + 1
    put = lambda s: re.sub(r"\$\{?([\w.]+)\}?", lambda k: values.get(k[1].split(".")[-1], values.get(k[1], k[0])), s)
    for m in re.finditer(r"""^\s*(\w+)\s*\(?\s*(?:platform\s*\(|enforcedPlatform\s*\()?\s*["']([\w.-]+):([\w.-]+):([^"'\s:@]+)""", text, re.M):
        if m[1] not in ("url", "id", "group"):
            add(f"{m[2]}:{m[3]}", put(m[4]), path, at(m), "Gradle", scope="test" if "test" in m[1].lower() else m[1])
    for m in re.finditer(r"""group\s*[:=]\s*["']([\w.-]+)["']\s*,\s*name\s*[:=]\s*["']([\w.-]+)["']\s*,\s*version\s*[:=]\s*["']?([\w.$+{}\[\],-]+)""", text):
        add(f"{m[1]}:{m[2]}", put(m[3]), path, at(m), "Gradle")
    for name, v, pos in plugins(text):
        known = {"org.springframework.boot": "org.springframework.boot:spring-boot", "io.quarkus": "io.quarkus:quarkus-core", "io.micronaut.application": "io.micronaut:micronaut-core", "io.ktor.plugin": "io.ktor:ktor-server-core", "com.android.application": "com.android.tools.build:gradle", "com.android.library": "com.android.tools.build:gradle"}.get(name) or ("org.jetbrains.kotlin:kotlin-gradle-plugin" if name.startswith("org.jetbrains.kotlin.") else None)
        if known and v:
            add(known, put(v), path, text.count("\n", 0, pos) + 1, "Gradle plugin")


PLUGIN = re.compile(r"""^\s*(?:id\s*\(?\s*["']([\w.-]+)["']\s*\)?|kotlin\s*\(\s*["']([\w.-]+)["']\s*\))(?:\s*(?:\.\s*)?version\s*\(?\s*["']([^"']+)["'])?""", re.M)


def plugins(text):
    """[(name, version, position)] of a Gradle file: plugins { }, apply plugin and buildscript."""
    out = [(m[1] or "org.jetbrains.kotlin." + m[2], m[3] or "", m.start()) for m in PLUGIN.finditer(text)]
    out += [(m[1], "", m.start()) for m in re.finditer(r"""apply\s*\(?\s*plugin\s*[:=]\s*["']([\w.-]+)["']""", text)]
    return out


def constants(path, add):
    """object Versions { const val okhttp = "4.9.0" } and "group:name:$version" in buildSrc."""
    text = text_of(path)
    values = {m[1]: m[2] for m in re.finditer(r'val\s+(\w+)(?:\s*:\s*String)?\s*=\s*"([\d][\w.+-]*)"', text)}
    for m in re.finditer(r'"([\w.-]+):([\w.-]+):([^"\s:@]+)"', text):
        v = re.sub(r"\$\{?([\w.]+)\}?", lambda k: values.get(k[1].split(".")[-1], k[0]), m[3])
        add(f"{m[1]}:{m[2]}", v, path, text.count("\n", 0, m.start()) + 1, "constant in Kotlin")


def catalog(path, add):
    text, part, versions, rows = text_of(path), "", {}, []
    for i, line in enumerate(text.split("\n"), 1):
        m = re.match(r"\s*\[(\w+)\]", line)
        if m:
            part = m[1]
        elif part == "versions" and (m := re.match(r"\s*([\w.-]+)\s*=\s*(?:\{[^}]*?(?:strictly|require|prefer)\s*=\s*)?\"([^\"]+)\"", line)):
            versions[m[1]] = m[2]
        elif part == "libraries":
            rows.append((i, line))
        elif part == "plugins":
            m = re.search(r'id\s*=\s*"([\w.-]+)"', line) or re.search(r'=\s*"([\w.-]+):([\w.+-]+)"', line)
            ref = re.search(r'version\.ref\s*=\s*"([^"]+)"', line)
            v = versions.get(ref[1], "") if ref else (re.search(r'version\s*=\s*"([^"]+)"', line) or [None, m[2] if m and m.lastindex == 2 else ""])[1]
            if m and v and re.match(r"org\.jetbrains\.kotlin\.|com\.android\.(application|library)$", m[1]):
                add("com.android.tools.build:gradle" if m[1].startswith("com.android") else "org.jetbrains.kotlin:kotlin-gradle-plugin", v, path, i, "plugin in the version catalog")
    for i, line in rows:
        ga = re.search(r'module\s*=\s*"([\w.-]+:[\w.-]+)"', line) or re.search(r'=\s*"([\w.-]+:[\w.-]+):([\w.+-]+)"', line)
        g, n = re.search(r'group\s*=\s*"([^"]+)"', line), re.search(r'name\s*=\s*"([^"]+)"', line)
        name = ga[1] if ga else f"{g[1]}:{n[1]}" if g and n else None
        ref = re.search(r'version\.ref\s*=\s*"([^"]+)"', line)
        v = versions.get(ref[1], "") if ref else (re.search(r'version\s*=\s*"([^"]+)"', line) or [None, ga[2] if ga and ga.lastindex == 2 else ""])[1]
        if name:
            add(name, v or "set elsewhere", path, i, "version catalog")


def ask(url, data=None):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data else None, headers={"Content-Type": "application/json", "User-Agent": "kotlin-security-defect-testing"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def osv(items):
    """Known vulnerabilities by exact version. A library without records is marked as such, never as safe."""
    done = {}
    for x in items:
        key = (x["name"], x["version"])
        if ":" not in x["name"] or not re.match(r"\d[\w.+-]*$", x["version"]):
            x["lookup"] = "not possible: no exact version or no group"
            continue
        if key not in done:
            ids, token = {}, None
            try:
                for _ in range(10):
                    r = ask("https://api.osv.dev/v1/query", dict({"package": {"name": x["name"], "ecosystem": "Maven"}, "version": x["version"]}, **({"page_token": token} if token else {})))
                    for v in r.get("vulns", []):
                        name = next((a for a in [v["id"], *v.get("aliases", [])] if a.startswith("CVE-")), v["id"])
                        fixed = sorted({e["fixed"] for a in v.get("affected", []) if a.get("package", {}).get("name") == x["name"] for g in a.get("ranges", []) for e in g.get("events", []) if "fixed" in e}, key=number)
                        later = [f for f in fixed if number(f) > number(x["version"])]
                        ids[name] = later[0] if later else ""
                    token = r.get("next_page_token")
                    if not token:
                        break
                done[key] = ids, None
            except (urllib.error.URLError, OSError, ValueError) as exc:
                done[key] = {}, f"failed: {exc}"
        ids, failed = done[key]
        x["vulnerabilities"] = sorted(ids)
        best = [v for v in ids.values() if v]
        x["fixed_in"] = max(best, key=number) if best and all(ids.values()) else ""
        x["lookup"] = failed or (f"{len(ids)} found" if ids else "no records found; that is not proof that there are none")


def number(v):
    return [int(n) for n in re.findall(r"\d+", v)[:4]]


def cycle(product, version, dates):
    """The longest release line in the date table that matches this version, and its last day."""
    table = dates.get(product, {})
    best = max((c for c in table if version == c or version.startswith(c + ".") or version.startswith(c + "-")), key=len, default=None)
    if best:
        return best, table[best]
    if table and re.match(r"\d", version):          # older than everything listed
        if number(version) and number(version) < min(number(c) for c in table if number(c)):
            return min((c for c in table if number(c)), key=number), "before the listed versions"
    return None, None


def ended(last, day):
    return bool(last) and (last.startswith(("ended", "before")) or last[:4].isdigit() and last < day)


def line_of(name):
    """The product with support dates that a library belongs to."""
    g = name.split(":")[0]
    if name.split(":")[-1].startswith("ia-"):       # a library that comes along, with a version of its own
        return None
    return next((LINES[k] for k in sorted(LINES, key=len, reverse=True) if name == k or g == k or g.startswith(k + ".") and "ignition" not in k), None)


def load_dates():
    try:
        with open(DATES, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def refresh(dates):
    for key, product in PRODUCTS.items():
        try:
            rows = ask(f"https://endoflife.date/api/{product}.json")
            table = {str(r["cycle"]): r["eol"] if isinstance(r["eol"], str) else "" if r["eol"] is False else "ended, date not given" for r in rows}
            dates[key] = dict(dates.get(key, {}), **table)
        except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
            print(f"  dates for {product} not updated: {exc}", file=sys.stderr)
    dates["as_of"] = dt.date.today().isoformat()
    return dates


def attention(x, dates, day):
    """Why a person has to look at this library: a list of short reasons."""
    why = []
    if x.get("vulnerabilities"):
        why.append(f"{len(x['vulnerabilities'])} known: " + ", ".join(x["vulnerabilities"][:6]) + (" and more" if len(x["vulnerabilities"]) > 6 else "") + (f"; fixed from {x['fixed_in']}" if x.get("fixed_in") else ""))
    old = GONE.get(x["name"]) or GONE.get(x["name"].split(":")[0] + ":*")
    if old:
        why.append("not maintained any more: " + old)
    if x["name"].startswith("org.jetbrains.kotlin:kotlin-") and re.match(r"\d", x["version"]):
        c, last = cycle("kotlin", x["version"], dates)
        if c and ended(last, day):
            why.append(f"Kotlin {c}: no repairs" + (f" since {last}" if last[:4].isdigit() else ""))
    if x["name"].startswith("org.jetbrains.kotlinx:kotlinx-coroutines") and re.match(r"0\.", x["version"]):
        why.append("not maintained any more: coroutines from the time of experiments; kotlinx.coroutines 1.x")
    if x["name"].startswith("io.ktor:") and re.match(r"[01]\.", x["version"]):
        why.append("not maintained any more: Ktor before 2; Ktor 3")
    p = line_of(x["name"])
    if p and re.match(r"\d", x["version"]):
        c, last = cycle(p, x["version"], dates)
        if c and ended(last, day):
            why.append(f"{p} {c}: no security fixes" + (f" since {last}" if last[:4].isdigit() else ""))
    return why


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project", nargs="?")
    ap.add_argument("--osv", action="store_true")
    ap.add_argument("--dates", action="store_true")
    ap.add_argument("--refresh-dates", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    dates = load_dates()
    if a.refresh_dates:
        dates = refresh(dates)
        with open(DATES, "w", encoding="utf-8") as fh:
            json.dump(dates, fh, indent=1)
            fh.write("\n")
        print(f"support dates updated, as of {dates['as_of']}")
        return 0
    if not a.project or not os.path.exists(a.project):
        ap.error("no such project")
    items = find(a.project)
    if a.osv:
        osv(items)
    if a.dates:
        dates = refresh(dates)
    day, need = dt.date.today().isoformat(), 0
    for x in items:
        x["attention"] = attention(x, dates, day)
        need += bool(x["attention"])
        print(f"{'LOOK' if x['attention'] else 'ok  '} {x['name']} {x['version']}  {x['file']}{':' + str(x['line']) if x['line'] else ''} ({x['how']})" + ("  " + "; ".join(x["attention"]) if x["attention"] else "") + (f"  [{x['lookup']}]" if x.get("lookup") and not x["attention"] else ""))
    print(f"{len(items)} libraries, {need} need attention" + ("" if a.osv else ". Known vulnerabilities were not looked up; use --osv") + f". Support dates as of {dates.get('as_of', 'unknown')}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"tool": "kotlin-security-defect-testing/deps.py", "vulnerabilities_checked": a.osv, "dates": {k: v for k, v in dates.items() if isinstance(v, dict)}, "dates_as_of": dates.get("as_of"), "libraries": items}, fh, indent=2)
    return 1 if need else 0


if __name__ == "__main__":
    sys.exit(main())
