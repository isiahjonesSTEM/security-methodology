"""Finished apps and libraries: APK, AAB, AAR, JAR, DEX and native parts. They are read as data; nothing is loaded or run."""
import datetime as dt
import os
import re
import struct

import classes
import deps
from checks_sec import KEYLIKE
from ktlook import is_test

ENDS = (".apk", ".aab", ".apks", ".xapk", ".aar", ".jar", ".dex", ".class", ".so")
APPS = (".apk", ".aab", ".apks", ".xapk")
WRAPPER = re.compile(r"(gradle|maven)-wrapper\.jar$")
# functions worth a look when there is only the finished file
DOES = {"dalvik.system.DexClassLoader.<init>": "loads code from a file", "dalvik.system.PathClassLoader.<init>": "loads code from a file", "dalvik.system.InMemoryDexClassLoader.<init>": "loads code from memory", "java.lang.Runtime.exec": "runs programs", "java.lang.ProcessBuilder.start": "runs programs", "java.lang.System.load": "loads a native library by its path",
        "android.webkit.WebView.addJavascriptInterface": "opens the program to pages", "java.io.ObjectInputStream.readObject": "reads stored objects", "javax.script.ScriptEngine.eval": "runs scripts", "java.net.ServerSocket.<init>": "listens on the network", "java.lang.reflect.AccessibleObject.setAccessible": "opens private parts",
        "android.telephony.SmsManager.sendTextMessage": "sends messages", "android.app.admin.DevicePolicyManager.lockNow": "manages the device"}
PLANT = re.compile(r"^(?:(?:tcp|ssl|mqtts?|https?|wss?|opc\.tcp|modbus)://)?((?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2,3})(?::\d+)?(?:/\S*)?$")


def looks(path):
    return os.path.isfile(path) and path.lower().endswith(ENDS)


def run(out, base, files, units, texts, facts=None, today=None):
    day = (today or dt.date.today()).isoformat()
    dates = (facts or {}).get("dates") or {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    known = {x["name"] + "|" + x["file"]: x for x in (facts or {}).get("libraries", ())}
    own = {u.package for u in units if u.package}
    for p in files:
        rel = os.path.relpath(p, base).replace(os.sep, "/")
        low = rel.lower()
        if not low.endswith(ENDS) or WRAPPER.search(low) or is_test(rel) and len(files) > 1:
            continue
        try:
            if low.endswith(APPS):
                app(out, p, rel, texts, dates, day, known)
            elif low.endswith((".jar", ".aar")):
                library(out, p, rel, own, dates, day, known)
            elif low.endswith(".dex"):
                with open(p, "rb") as fh:
                    d = classes.Dex(fh.read())
                out.add("APK-06", rel, 0, "", what(d.calls) or "compiled code without its source")
            elif low.endswith(".class") and "/build/" not in low:
                with open(p, "rb") as fh:
                    c = classes.Class(fh.read())
                if c.name.rpartition(".")[0] not in own:
                    out.add("APK-06", rel, 0, c.name, what(c.calls()) or "compiled class without its source")
            elif low.endswith(".so"):
                with open(p, "rb") as fh:
                    native(out, rel, os.path.basename(rel), fh.read())
        except (OSError, ValueError, KeyError, IndexError, struct.error):
            continue


def what(calls):
    return ", ".join(sorted({DOES[c] for c in calls if c in DOES}))


def app(out, path, rel, texts, dates, day, known):
    """An app that is ready to be installed."""
    archives = classes.read_archive(path)
    a = archives[0]
    ways, debug_key = classes.signing(path)
    rows = classes.app_manifest(a)
    dexes = []
    for x in archives:
        for n, data in x.entries.items():
            if n.endswith(".dex"):
                try:
                    dexes.append(classes.Dex(data))
                except (ValueError, IndexError, struct.error):
                    continue
    if rel.lower().endswith(".apk"):
        if not ways:
            out.add("APK-01", rel, 0, "", "not signed", once="sign")
        elif ways == ["v1"]:
            out.add("APK-01", rel, 0, "", "signed only in the old way (v1), which leaves gaps", once="sign")
        if debug_key:
            out.add("APK-01", rel, 0, "", "signed with the debug key, which everybody has", once="debug key")
    inside(out, rel, rows, texts)
    if any('~~D8{"' in s and '"debug"' in s for d in dexes for s in d.strings if s.startswith("~~")):
        out.add("APK-01", rel, 0, "", "compiled in debug mode", once="debug")
    versions(out, rel, archives, dates, day, known)
    seen = set()
    for d in dexes:
        for s in d.strings:
            if KEYLIKE.search(s) and len(s) < 5000:
                out.add("APK-04", rel, 0, "", "a key in the code", once="key")
            m = PLANT.match(s)
            if m and s not in seen and len(seen) < 6 and not s.startswith(("10.0.2.", "10.0.3.", "192.168.0.0", "10.0.0.0", "192.168.0.1", "192.168.1.1")):
                seen.add(s)
    if seen:
        out.add("APK-04", rel, 0, "", "address of a closed network: " + ", ".join(sorted(seen)), once="address")
    for x in archives:
        for n, data in x.entries.items():
            if re.search(r"(?i)\.(json|properties|xml|txt|yml|yaml|env|conf|pem|key|js)$", n) and len(data) < 2_000_000 and not n.startswith("META-INF/"):
                t = data.decode("utf-8", "replace")
                m = KEYLIKE.search(t)
                if m and not (n.endswith("google-services.json") or m[0].startswith("AIza")):
                    out.add("APK-04", rel, 0, "", f"a key in {n}", once=n)
            elif re.search(r"(?i)\.(jks|keystore|p12|pfx|bks)$", n):
                out.add("APK-04", rel, 0, "", f"{n}: a store with keys", once=n)
            elif n.endswith(".so"):
                try:
                    native(out, rel, n, data)
                except (ValueError, IndexError, struct.error):
                    continue


def inside(out, rel, rows, texts):
    """The manifest of the finished app, compared with the one of the source."""
    if not rows:
        return
    source = "\n".join(t for r, t in texts.items() if r.lower().endswith("androidmanifest.xml"))
    stack = []
    for i, (name, got, depth) in enumerate(rows):
        stack = stack[:depth] + [name]
        if name == "application":
            if got.get("debuggable") is True:
                out.add("APK-01", rel, 0, "", "debuggable", once="debuggable")
            if got.get("testOnly") is True:
                out.add("APK-01", rel, 0, "", "only for tests (testOnly)", once="testOnly")
            if got.get("usesCleartextTraffic") is True and "usesCleartextTraffic" not in source:
                out.add("APK-02", rel, 0, "", "clear text is allowed" + ("; the source does not say so" if source else ""), once="clear")
            if got.get("allowBackup") is not False and "allowBackup=\"true\"" not in source and "dataExtractionRules" not in got:
                out.add("APK-02", rel, 0, "", "backup is on" + ("; the source does not say so" if source else ""), once="backup")
        elif name in ("activity", "activity-alias", "service", "receiver", "provider"):
            kids = []
            for m, g, d in rows[i + 1:]:
                if d <= depth:
                    break
                kids.append((m, g))
            open_ = got.get("exported") is True or got.get("exported") is None and any(m == "intent-filter" for m, _ in kids)
            who = str(got.get("name", ""))
            if open_ and not got.get("permission") and not got.get("readPermission") and not any(g.get("name") == "android.intent.category.LAUNCHER" for _, g in kids):
                if not source or who.rsplit(".", 1)[-1] not in source:
                    out.add("APK-02", rel, 0, "", f"{name} {who} is open to all apps" + ("; it comes from a library" if source else ""), [who.rsplit(".", 1)[-1]], once=who)


def versions(out, rel, archives, dates, day, known):
    said = set()
    for x in archives:
        for g, n, v in x.libs:
            name = f"{g}:{n}"
            if (name, v) in said:
                continue
            said.add((name, v))
            entry = dict(known.get(f"{name}|{rel}", {"name": name, "version": v}))
            for why in deps.attention(entry, dates, day):
                out.add("APK-03", rel, 0, f"{name} {v}", f"{name} {v}: {why}", [n], once=name)
            if name == "com.android.tools.build:gradle" and re.match(r"[0-7]\.", v):
                out.add("APK-03", rel, 0, f"{name} {v}", f"built with the plugin of Android {v}", once=name)


def native(out, rel, name, data):
    if not re.search(r"(^|/)(arm64-v8a|x86_64|armeabi-v7a|x86|Android[\w-]*/\w+)/[^/]+$", rel if name in rel else name) and not rel.lower().endswith(APPS):
        return
    e = classes.elf(data)
    bad = []
    if e["bits"] == 64 and e["align"] < 0x4000:
        bad.append(f"parts of {e['align'] // 1024} KB; it does not load on devices with pages of 16 KB")
    if e["executable_stack"]:
        bad.append("its stack can hold code")
    if not e["relro"]:
        bad.append("no RELRO")
    if bad:
        out.add("APK-05", rel, 0, "", f"{name}: " + ", ".join(bad), [os.path.basename(name)], once=name)


def library(out, path, rel, own, dates, day, known):
    archives = classes.read_archive(path)
    did, packs = set(), set()
    for x in archives:
        for n, c in x.classes():
            did |= {DOES[k] for k in c.calls() if k in DOES}
            packs.add(c.name.rpartition(".")[0])
        for n, data in x.entries.items():
            if n.endswith(".so"):
                try:
                    native(out, rel, n, data)
                except (ValueError, IndexError, struct.error):
                    continue
    versions_of = [f"{g}:{n} {v}" for x in archives for g, n, v in x.libs]
    if packs and packs & own:
        return
    out.add("PKG-06", rel, 0, "", ("states " + ", ".join(versions_of[:3]) if versions_of else "nothing inside says where it comes from or which version it is") + ("; it " + ", ".join(sorted(did)) if did else ""), [os.path.basename(rel)])
    for x in archives:
        for g, n, v in x.libs:
            entry = dict(known.get(f"{g}:{n}|{rel}", {"name": f"{g}:{n}", "version": v}))
            for why in deps.attention(entry, dates, day):
                if x.inner:
                    out.add("APK-03", rel, 0, f"{n} {v}", f"{n} {v}: {why}", [n], once=n)
