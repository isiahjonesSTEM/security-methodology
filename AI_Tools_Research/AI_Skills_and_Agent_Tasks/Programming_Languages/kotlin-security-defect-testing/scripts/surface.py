#!/usr/bin/env python3
"""Map everything a Kotlin project uses against the full language surface.

  python3 surface.py TARGET [--out surface.json]      packages, language features, annotations, Android settings and build settings in use, with the risk and what to test
  python3 surface.py --self-check                     every word and package of the Kotlin versions on this computer is classified
  python3 surface.py --self-check --android android.jar      the same for the packages of an Android version

The surface is references/language-surface.md; the types and functions of the libraries stand in libs.txt.
Exit codes: 0 = done, 1 = something is not classified, 2 = error.
"""
import argparse
import collections
import html
import json
import os
import re
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import classes      # noqa: E402
import ktsdk        # noqa: E402
import kttypes      # noqa: E402
import scan         # noqa: E402

PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "references", "language-surface.md")
WORDS, FEATURES, NOTES, MANIFEST, BUILD = "Keywords", "Language features", "Annotations that change the program", "Android manifest", "Build files and settings"
STDLIB = "Standard library of Kotlin"
PLAIN = (WORDS, FEATURES, NOTES, MANIFEST, BUILD)
INNER = re.compile(r"(^|\.)internal(\.|$)|^android\.(filterfw|filterpacks|ddm|metrics|security\.(net\.config|keymaster|maintenance)|sysprop|frameworks|hidl)|^kotlin\.(internal|script)")
# strings in the token table of the compiler that are no words of the language
NOISE = {"k", "mv", "xi", "d1", "d2", "id", "name", "add", "iterator", "next", "plus", "put", "register", "error", "keyword", "create", "modifier", "soft", "-", "--", "!", "!!", "?", "&&"}
SEEN = {"string templates": r'"[^"\n]*\$[\w{]', "raw strings": r'"""', "!!": r"(?<=[\w)\]>])!!", "safe calls": r"\?\.", "elvis operator": r"\?:", "lambdas": r"\{\s*(\(?\w+(\s*:\s*[\w<>?.]+)?[\w,\s)]*->|it\b)", "scope functions": r"\.(let|run|apply|also)\s*\{|\bwith\s*\(",
        "extension functions": r"\bfun\s+(<[^>]+>\s*)?[A-Z]\w*(<[^>]*>)?\??\.\w+\s*\(", "delegated properties": r"\bva[lr]\s+\w+(\s*:\s*[^=\n]+?)?\s+by\s", "destructuring": r"\bva[lr]\s*\(|\bfor\s*\(\s*\(|\{\s*\(\w+,", "default and named arguments": r"[(,]\s*\w+\s*=\s*[^=]",
        "operator overloading": r"\boperator\s+fun\b", "ranges": r"\.\.|\buntil\b|\bdownTo\b", "generics": r"\b(fun\s*<|class\s+\w+\s*<)", "coroutines": r"\bsuspend\b|\blaunch\s*[({]|\basync\s*[({]|\brunBlocking\b", "flows": r"\b(Mutable)?(State|Shared)?Flow\b|\bflow\s*\{", "labels": r"\b\w+@\s*\{|\b(return|break|continue|this)@\w+",
        "unsigned numbers": r"\b(UInt|ULong|UByte|UShort|UIntArray|UByteArray)\b|\b\d+[uU]L?\b", "value classes": r"\b(value|inline)\s+class\b", "contracts": r"\bcontract\s*\{", "multi-dollar strings": r'\$\$+"', "when guards": r"(?m)^\s*is\s+[\w.<>*]+\s+if\s", "context parameters": r"(?m)^\s*context\s*\(",
        "explicit backing fields": r"(?m)^\s*field\s*(:[^=\n]+)?=", "companion blocks": r"\bcompanion\s*\{", "DSL builders": r"\b(buildString|buildList|buildMap|buildJsonObject|routing|html)\s*\{", "Compose screens": r"@Composable\b"}


def load():
    """{(section, name): risk and test}"""
    out, section = {}, ""
    with open(PAGE, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = line[3:].strip()
            cells = [c.strip() for c in line.split("|")[1:-1]]
            if len(cells) == 3 and not cells[0].startswith("---") and cells[0] not in ("Element", "Package", "Setting"):
                for w in re.findall(r"`([^`]+)`", cells[0]):
                    out[section, w] = {"section": section, "risk": html.unescape(cells[1]), "test": html.unescape(cells[2])}
    return out


def section_of(rows, name):
    return {w: r for (s, w), r in rows.items() if s == name}


def packages_of(path, start):
    """{package: number of open types} of a JAR."""
    out = collections.Counter()
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            if n.endswith(".class") and n.startswith(start) and n.count("/"):
                p = n.rsplit("/", 1)[0].replace("/", ".")
                if INNER.search(p):
                    continue
                try:
                    c = classes.Class(z.read(n))
                except (ValueError, KeyError, IndexError):
                    continue
                if c.flags & 1:
                    out[p] += 1
    return out


def words_of(folder):
    """The words in the token table of the compiler itself."""
    with zipfile.ZipFile(os.path.join(folder, "lib", "kotlin-compiler.jar")) as z:
        name = next((n for n in z.namelist() if n.endswith("/lexer/KtTokens.class")), None)
        pool = classes.Class(z.read(name)).pool if name else {}
    texts = {pool[int.from_bytes(x[1], "big")][1] for x in pool.values() if x[0] == 8}
    return {t for t in texts if re.fullmatch(r"!?[a-z]{2,20}\??", t)} - NOISE


def covered(p, packages):
    while p:
        if p in packages:
            return True
        p = p.rpartition(".")[0]
    return False


def self_check(android=None):
    rows = load()
    words, features = section_of(rows, WORDS), section_of(rows, FEATURES)
    packs = {w for (s, w) in rows if s not in PLAIN}
    lib = kttypes.Library()
    mine = {x.rpartition(".")[0] for x in lib.classes} | set(lib.packs)
    bad = [f"language feature {w}" for w in SEEN if w not in features]
    bad += [f"package {p} of libs.txt" for p in sorted(mine) if not covered(p, packs) and not any(m.startswith(p + ".") for m in lib.classes if m.rpartition(".")[0] != p) and p not in lib.classes]
    print(f"{len(rows)} names classified; {len(lib.classes)} types and {sum(map(len, lib.tops.values())) + sum(map(len, lib.exts.values()))} functions and properties of {len(mine)} packages in libs.txt")
    have = ktsdk.kotlins()
    if not have:
        print("No Kotlin compiler was found, so the names were not compared.", file=sys.stderr)
        return 2
    exact = set(section_of(rows, STDLIB))
    for v, folder in have.items():
        lost, count, types = [], 0, 0
        for jar in ktsdk.library(folder, "kotlin-stdlib.jar", "kotlin-runtime.jar", "kotlin-stdlib-jdk7.jar", "kotlin-stdlib-jdk8.jar", "kotlin-reflect.jar", "kotlin-test.jar", "kotlin-test-junit.jar"):
            for p, n in packages_of(jar, "kotlin/").items():
                count, types = count + 1, types + n
                if p not in exact:
                    lost.append(f"package {p}")
        known = words_of(folder)
        lost += [f"keyword {w}" for w in sorted(known - set(words))]
        print(f"Kotlin {v}: {len(known)} words and {count} packages with {types} open types compared, {len(set(lost))} not classified")
        bad += [f"Kotlin {v}: {x}" for x in sorted(set(lost))]
    if android:
        got = packages_of(android, "android/")
        lost = [p for p in got if not covered(p, packs)]
        with zipfile.ZipFile(android) as z:
            whole = any(n.startswith("com/android/internal/") for n in z.namelist())
        print(f"{os.path.basename(android)}: {len(got)} packages of Android with {sum(got.values())} open types compared, {len(lost)} not classified")
        if whole:
            print("  This file is the whole system, with inner packages that no app can use. Use the android.jar of the SDK for an exact answer. Not on the page: " + ", ".join(sorted(lost)))
        else:
            bad += [f"Android: package {p}" for p in sorted(lost)]
    for b in bad:
        print(f"NOT CLASSIFIED {b}")
    return 1 if bad else 0


def read(path):
    try:
        if os.path.getsize(path) < 1 << 20:
            with open(path, encoding="utf-8", errors="replace") as fh:
                return fh.read()
    except OSError:
        pass
    return ""


def survey(root):
    rows = load()
    base, units, problems = scan.read_project(os.path.abspath(root))
    packs = {w: r for (s, w), r in rows.items() if s not in PLAIN}
    order = sorted(packs, key=len, reverse=True)
    own = {u.package for u in units if u.package}
    used, strange, features = collections.defaultdict(collections.Counter), collections.Counter(), collections.Counter()
    words, notes = section_of(rows, WORDS), section_of(rows, NOTES)
    for u in units:
        text = re.sub(r"//[^\n]*|/\*.*?\*/", " ", u.source, flags=re.S)
        bare = re.sub(r'"""(?s:.*?)"""|"(?:[^"\\\n]|\\.)*"', '""', text)
        for name, path in [*u.imports.items(), *(("*", s) for s in u.stars)]:
            if any(path == p or path.startswith(p + ".") for p in own):
                continue
            home = next((w for w in order if path == w or path.startswith(w + ".")), None)
            n = max(1, len(re.findall(rf"(?<![\w.]){re.escape(name)}\b", bare)) - 1) if name != "*" else 1
            if home:
                used[home][name if name != "*" else "(all)"] += n
            else:
                strange[".".join(path.split(".")[:3])] += n
        ids = collections.Counter(re.findall(r"(?<![\w.@])!?[a-z]+\b", bare))
        for w in words:
            if ids.get(w):
                features[w] += ids[w]
        for w, look in SEEN.items():
            n = len(re.findall(look, text))
            if n:
                features[w] += n
        for a in re.findall(r"@(?:\w+:)?(\w+)", bare):
            if "@" + a in notes:
                features["@" + a] += 1
        if u.path.endswith(".kts") and not u.path.endswith(".gradle.kts"):
            features["scripts"] += 1
    manifest, build = section_of(rows, MANIFEST), section_of(rows, BUILD)
    for b, dirs, files in os.walk(base) if os.path.isdir(root) else ():
        dirs[:] = [d for d in dirs if d not in scan.SKIP_DIRS or d == ".github"]
        for f in files:
            p, low = os.path.join(b, f), f.lower()
            for w in build:
                if w in (f, "Jenkinsfile" if f == "Jenkinsfile" else None) or w[0] == "." and low.endswith(w) and w.count(".") == 1 and len(w) < 6:
                    features[w] += 1
            if low.endswith(".xml"):
                text = read(p)
                look = manifest if f == "AndroidManifest.xml" else {k: manifest[k] for k in ("cleartextTrafficPermitted", "trust-anchors", "certificates", "debug-overrides", "pin-set", "domain-config", "external-path", "root-path", "files-path", "cache-path") if k in manifest} if "<network-security-config" in text or "<paths" in text else {}
                for w in look:
                    n = len(re.findall(rf"(?:<|\bandroid:|\s){re.escape(w.replace('android:', ''))}(?=[\s=>])", text))
                    if n:
                        features[w] += n
            elif low.endswith((".gradle.kts", ".gradle", ".toml")) or low in ("gradle.properties", "pom.xml"):
                text = read(p)
                for w in build:
                    if len(w) > 2 and "." != w[0]:
                        n = len(re.findall(rf"(?<![\w-]){re.escape(w)}(?![\w-])", text))
                        if n:
                            features[w] += n
    where = {w: r for (s, w), r in rows.items() if s in PLAIN}
    return {"files": len(units), "functions": sum(len(u.funcs) for u in units), "not_scanned": problems,
            "packages": [{"package": p, "section": packs[p]["section"], "risk": packs[p]["risk"], "test": packs[p]["test"], "used": dict(c.most_common())} for p, c in sorted(used.items(), key=lambda x: (-sum(x[1].values()), x[0]))],
            "outside": dict(strange.most_common()), "language_features": {w: {"uses": n, "risk": where[w]["risk"], "test": where[w]["test"]} for w, n in features.most_common() if w in where}}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--android", help="an android.jar to compare with")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        if a.self_check:
            return self_check(a.android)
        if not a.target or not os.path.exists(a.target):
            ap.error("give a target or --self-check")
        r = survey(a.target)
    except (OSError, zipfile.BadZipFile) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    print(f"{r['files']} files, {r['functions']} functions")
    for x in r["packages"]:
        print(f"  {x['package']:<36} {sum(x['used'].values()):>5} uses  {', '.join(list(x['used'])[:8])}\n{'':<30}test: {x['test']}")
    tests = collections.OrderedDict()
    for w, x in r["language_features"].items():
        tests.setdefault(x["test"], []).append(f"{w} ({x['uses']})")
    print("Language, annotations and settings")
    for t, ws in tests.items():
        print(f"  {', '.join(ws)}\n{'':<30}test: {t}")
    if r["outside"]:
        print("  Packages that are not on the page; look at what they do: " + ", ".join(list(r["outside"])[:25]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
