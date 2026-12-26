#!/usr/bin/env python3
"""Find old Python, old dependencies and old native libraries: the legacy backlog.

  python3 legacy.py PROJECT [--facts facts.json]           offline: versions, Python 2 code, removed features
  python3 legacy.py PROJECT --collect facts.json [--osv]   ask the package index about each pinned package
  python3 legacy.py --interpreter PYTHON                   versions of the libraries inside an installation
  python3 legacy.py --refresh-dates                        update references/support-dates.json

--collect sends package names to pypi.org. --osv also sends names and versions to api.osv.dev.
scan.py uses this file too, so legacy findings get the same IDs, connections and pull requests as any other.
Exit codes: 0 = nothing found, 1 = legacy items found, 2 = error.
"""
import argparse
import ast
import datetime as dt
import json
import os
import re
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DATES = os.path.join(HERE, "..", "references", "support-dates.json")
SURFACE = os.path.join(HERE, "..", "references", "language-surface.md")
RULES = {
    "PY-OLD-01": ("CWE-477", "Standard library module removed or being removed from Python"),
    "PY-OLD-02": ("CWE-477", "Function removed or deprecated in newer Python"),
    "PY-OLD-03": ("CWE-1104", "Python 2 code; no security fixes since January 2020"),
    "PY-OLD-04": ("CWE-1104", "Project uses or allows a Python version without security support"),
    "PY-OLD-05": ("CWE-1395", "Pinned dependency with known vulnerabilities"),
    "PY-OLD-06": ("CWE-1104", "Pinned dependency is withdrawn, abandoned, far behind, or was not checked"),
}
# name -> (removed or deprecated in, replacement)
OLD_NAMES = {
    "ssl.wrap_socket": ("removed in 3.12", "SSLContext.wrap_socket"),
    "ssl.match_hostname": ("removed in 3.12", "check_hostname on the context"),
    "inspect.getargspec": ("removed in 3.11", "inspect.signature"),
    "asyncio.coroutine": ("removed in 3.11", "async def"),
    "asyncio.async": ("removed in 3.7", "asyncio.create_task"),
    "asyncio.Task.all_tasks": ("removed in 3.9", "asyncio.all_tasks"),
    "base64.encodestring": ("removed in 3.9", "base64.encodebytes"),
    "base64.decodestring": ("removed in 3.9", "base64.decodebytes"),
    "time.clock": ("removed in 3.8", "time.perf_counter"),
    "cgi.escape": ("removed in 3.8", "html.escape"),
    "platform.linux_distribution": ("removed in 3.8", "platform.freedesktop_os_release"),
    "platform.dist": ("removed in 3.8", "platform.freedesktop_os_release"),
    "collections.Mapping": ("removed in 3.10", "collections.abc.Mapping"),
    "collections.MutableMapping": ("removed in 3.10", "collections.abc.MutableMapping"),
    "collections.Callable": ("removed in 3.10", "collections.abc.Callable"),
    "collections.Iterable": ("removed in 3.10", "collections.abc.Iterable"),
    "collections.Sequence": ("removed in 3.10", "collections.abc.Sequence"),
    "locale.format": ("removed in 3.12", "locale.format_string"),
    "fractions.gcd": ("removed in 3.9", "math.gcd"),
    "importlib.find_loader": ("removed in 3.12", "importlib.util.find_spec"),
    "configparser.SafeConfigParser": ("removed in 3.12", "configparser.ConfigParser"),
    "unittest.makeSuite": ("removed in 3.13", "unittest.TestLoader"),
    "locale.resetlocale": ("removed in 3.13", "locale.setlocale"),
    "re.template": ("removed in 3.13", "re.compile"),
    "datetime.datetime.utcnow": ("deprecated in 3.12", "datetime.now(timezone.utc)"),
    "datetime.datetime.utcfromtimestamp": ("deprecated in 3.12", "datetime.fromtimestamp(t, timezone.utc)"),
    "os.tmpnam": ("removed in 3.0", "tempfile.mkstemp"),
    "string.maketrans": ("removed in 3.0", "str.maketrans"),
    "itertools.izip": ("removed in 3.0", "zip"),
}
PY2_MODULES = {"urllib2", "urlparse", "ConfigParser", "cPickle", "StringIO", "cStringIO", "Queue", "SocketServer",
               "BaseHTTPServer", "SimpleHTTPServer", "httplib", "commands", "Tkinter", "__builtin__", "HTMLParser",
               "cookielib", "Cookie", "xmlrpclib", "SimpleXMLRPCServer", "md5", "sha", "sets", "thread", "exceptions"}
PY2_LINES = [re.compile(p) for p in (
    r"^\s*print\s+[\"'\w(%]", r"^\s*except\s+[\w.()]+\s*,\s*\w+\s*:", r"^\s*raise\s+\w+\s*,\s*", r"^\s*exec\s+[\"'\w]",
    r"[^<>]<>[^<>]", r"\b(raw_input|xrange|unicode|basestring|unichr|long)\s*\(", r"\.has_key\s*\(", r"\bur[\"']")]
CONFIG = re.compile(r"(^|/)(pyproject\.toml|setup\.cfg|setup\.py|\.python-version|runtime\.txt|tox\.ini|Pipfile|"
                    r"environment\.ya?ml|[^/]*Dockerfile[^/]*|[^/]+\.ya?ml|(requirements|constraints)[^/]*\.txt)$")
VERSION_LINES = [re.compile(p, re.I) for p in (
    r"requires-python\s*=\s*[\"'][^\"']*?(?:>=|~=|==|\^)\s*(\d\.\d+)", r"python_requires\s*=\s*[\"']?[^\"'\n]*?(?:>=|~=|==)\s*(\d\.\d+)",
    r"^\s*python(?:_version)?\s*=\s*[\"'][\^~>=]*\s*(\d\.\d+)", r"^\s*FROM\s+\S*python:(\d\.\d+)", r"image:\s*[\"']?python:(\d\.\d+)",
    r"^\s*-?\s*python\s*[=:]+\s*[\"']?(\d\.\d+)")]


def dates():
    with open(DATES, encoding="utf-8") as fh:
        return json.load(fh)


def series(version, table):
    """The support entry for a version: 3.0 for 3.0.13, 1.1.1 for 1.1.1w."""
    return next((k for k in sorted(table, key=len, reverse=True) if re.match(re.escape(k) + r"(\D|$)", version)), None)


def unsupported(version, table, today=None):
    today = (today or dt.date.today()).isoformat()
    key = series(version, table)
    if key:
        return table[key] if table[key] < today else None
    known = [tuple(map(int, k.split("."))) for k in table]
    mine = tuple(int(x) for x in re.findall(r"\d+", version)[:2])
    return "before the oldest listed" if mine and mine < min(known) else None


def removed_modules():
    out = {}
    with open(SURFACE, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r"\| (\w+) \| [A-Z ]+ \| Removed in (\d\.\d+)", line)
            if m:
                out[m.group(1)] = m.group(2)
    return out


def run(s, tree):
    """Legacy features in one parsed file. s is the Scanner."""
    gone = removed_modules()
    fallback = set()    # imports kept only for old versions: try/except ImportError, or a version test
    for t in ast.walk(tree):
        if isinstance(t, ast.Try) and any(re.search(r"ImportError|ModuleNotFoundError|AttributeError", ast.unparse(h.type or t))
                                          for h in t.handlers) or \
                isinstance(t, ast.If) and re.search(r"version_info|PY2|PY3|sys\.version", ast.unparse(t.test)):
            fallback |= set(ast.walk(t))
    held = s.conditions
    for node in ast.walk(tree):
        s.conditions = ["kept as a fallback for old versions"] if node in fallback else []
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
            [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else []
        for name in names:
            top = name.split(".")[0]
            if top in gone:
                s.add("PY-OLD-01", node, removed_in=gone[top])
            elif top in PY2_MODULES:
                s.add("PY-OLD-03", node)
        if isinstance(node, ast.ImportFrom) and not node.level:
            for a in node.names:
                full = f"{node.module}.{a.name}"
                if full in OLD_NAMES:
                    s.add("PY-OLD-02", node, status=OLD_NAMES[full][0], replacement=OLD_NAMES[full][1])
        elif isinstance(node, (ast.Attribute, ast.Name)) and s.dotted(node) in OLD_NAMES and \
                (isinstance(node, ast.Attribute)):
            old = OLD_NAMES[s.dotted(node)]
            s.add("PY-OLD-02", node, status=old[0], replacement=old[1])
    s.conditions = held


def plain(rule, rel, n, line, **extra):
    return {"rule": rule, "cwe": RULES[rule][0], "title": RULES[rule][1], "file": rel, "line": n, "end_line": n,
            "column": 1, "scope": "<module>", "scope_lines": None, "code": line.strip()[:200], "only_when": [], "names": [], **extra}


def python2(rel, text):
    """A file that does not parse as Python 3: is it Python 2? One finding per file, at the first sign."""
    signs = [(n, line) for n, line in enumerate(text.splitlines(), 1)
             if any(p.search(line) for p in PY2_LINES) or re.match(r"\s*(import|from)\s+(%s)\b" % "|".join(PY2_MODULES), line)]
    return [plain("PY-OLD-03", rel, signs[0][0], signs[0][1], signs_found=len(signs))] if signs else []


def pinned(rel, text):
    for n, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*([A-Za-z0-9][\w.-]*)(?:\[[^]]*\])?\s*===?\s*([\w.+!-]+)", line)
        if m and not rel.endswith((".toml", ".cfg", ".yml", ".yaml", ".ini")):
            yield n, line, re.sub(r"[-_.]+", "-", m.group(1)).lower(), m.group(2)


def config_files(base):
    skip = {".git", ".tox", ".venv", "venv", "node_modules", "__pycache__", "site-packages"}
    for folder, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for name in sorted(files):
            rel = os.path.relpath(os.path.join(folder, name), base).replace(os.sep, "/")
            if CONFIG.search(rel):
                try:
                    with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as fh:
                        yield rel, fh.read()
                except OSError:
                    continue


def project(base, facts=None, today=None):
    """Findings in project files: Python versions always, pinned packages when facts are given."""
    table, out = dates()["python"], []
    for rel, text in config_files(base):
        name = rel.rsplit("/", 1)[-1]
        for n, line in enumerate(text.splitlines(), 1):
            code = line.split(" #")[0]
            found = {m.group(1) for p in VERSION_LINES for m in [p.search(code)] if m}
            if name in (".python-version", "runtime.txt"):
                found |= set(re.findall(r"(\d\.\d+)", code)[:1])
            if re.search(r"python-version", code) and name.endswith((".yml", ".yaml")):
                found |= set(re.findall(r"\b([23]\.\d+)\b", code))
            old = {v: unsupported(v, table, today) for v in found}
            old = {v: d for v, d in old.items() if d}
            if old:
                out.append(plain("PY-OLD-04", rel, n, code, versions=old))
        if facts is not None and re.match(r"(requirements|constraints).*\.txt$", name):
            for n, line, pkg, version in pinned(rel, text):
                out.extend(package(rel, n, line.split(" #")[0], pkg, version, facts, today))
    return out


def package(rel, n, line, pkg, version, facts, today=None):
    f = facts["packages"].get(pkg)
    v = (f or {}).get("versions", {}).get(version)
    if not v:
        return [plain("PY-OLD-06", rel, n, line, package=pkg, version=version, reasons=["version not checked; collect facts again"])]
    out, why = [], []
    if v.get("vulnerabilities"):
        out.append(plain("PY-OLD-05", rel, n, line, package=pkg, version=version, vulnerabilities=v["vulnerabilities"], latest=f["latest"]))
    today = today or dt.date.today()
    if v["yanked"]:
        why.append("withdrawn by its authors" + (f": {v['yanked_reason']}" if v.get("yanked_reason") else ""))
    if f["inactive"]:
        why.append("its authors mark it inactive")
    if f["latest_released"] and (today - dt.date.fromisoformat(f["latest_released"])).days > 3 * 365:
        why.append(f"no new release since {f['latest_released']}, possibly abandoned")
    major = lambda x: int((re.match(r"(?:\d+!)?(\d+)", x) or re.match(r"()", "")).group(1) or 0)
    if version != f["latest"] and (major(f["latest"]) - major(version) >= 2 or v["released"] and f["latest_released"] and (
            dt.date.fromisoformat(f["latest_released"]) - dt.date.fromisoformat(v["released"])).days > 2 * 365):
        why.append(f"released {v['released']}; latest is {f['latest']} from {f['latest_released']}")
    if why:
        out.append(plain("PY-OLD-06", rel, n, line, package=pkg, version=version, reasons=why, latest=f["latest"]))
    return out


def fetch(url, data=None):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Content-Type": "application/json", "User-Agent": "python-security-defect-testing"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def collect(base, osv):
    want = {}
    for rel, text in config_files(base):
        if rel.endswith(".txt") and not rel.endswith("runtime.txt"):
            for _, _, pkg, version in pinned(rel, text):
                want.setdefault(pkg, set()).add(version)
    out, failed = {"collected": dt.date.today().isoformat(), "vulnerabilities_checked": osv, "packages": {}}, []
    for pkg, versions in sorted(want.items()):
        try:
            d = fetch(f"https://pypi.org/pypi/{pkg}/json")
        except OSError as exc:
            failed.append(f"{pkg}: {exc}")
            continue
        latest = d["info"]["version"]
        entry = {"latest": latest, "latest_released": None, "versions": {},
                 "inactive": any("7 - Inactive" in c for c in d["info"].get("classifiers") or [])}
        for v in sorted(versions | {latest}):
            files = d["releases"].get(v)
            if files:
                entry["versions"][v] = {"released": files[0]["upload_time_iso_8601"][:10], "yanked": all(x["yanked"] for x in files),
                                        "yanked_reason": files[0].get("yanked_reason")}
        entry["latest_released"] = entry["versions"].get(latest, {}).get("released")
        out["packages"][pkg] = entry
    if osv:
        pairs = [(p, v) for p, e in out["packages"].items() for v in e["versions"]]
        res = fetch("https://api.osv.dev/v1/querybatch", {"queries": [
            {"package": {"name": p, "ecosystem": "PyPI"}, "version": v} for p, v in pairs]})["results"] if pairs else []
        for (p, v), r in zip(pairs, res):
            out["packages"][p]["versions"][v]["vulnerabilities"] = sorted(x["id"] for x in r.get("vulns", []))
    return out, failed


INSIDE = r"""
import importlib.metadata as m, json, platform, re, sys
o = {"python": platform.python_version(), "libraries": {}, "bundled": []}
for name, get in (("OpenSSL", lambda: __import__("ssl").OPENSSL_VERSION), ("SQLite", lambda: __import__("sqlite3").sqlite_version),
                  ("zlib", lambda: __import__("zlib").ZLIB_RUNTIME_VERSION), ("expat", lambda: __import__("pyexpat").EXPAT_VERSION)):
    try: o["libraries"][name] = get()
    except Exception as e: o["libraries"][name] = "not present"
for d in m.distributions():
    for f in d.files or []:
        if re.search(r"\.(so|pyd|dll|dylib)(\.\d+)*$", str(f)):
            try: data = open(d.locate_file(f), "rb").read()
            except OSError: continue
            for v in sorted(set(re.findall(rb"OpenSSL (\d+\.\d+\.\d+[a-z]*) {1,2}\d", data))):
                o["bundled"].append([d.metadata["Name"], d.version, str(f), "OpenSSL", v.decode()])
print(json.dumps(o))
"""


def interpreter(python):
    p = subprocess.run([python, "-c", INSIDE], capture_output=True, text=True, timeout=300)
    if p.returncode:
        raise RuntimeError(p.stderr[-300:])
    r, t, bad = json.loads(p.stdout), dates(), 0

    def show(label, version, table):
        nonlocal bad
        end = unsupported(version, table) if table else None
        bad += bool(end)
        print(f"  {label}: {version}" + (f"  NO SECURITY SUPPORT since {end}" if end else "" if table else "  (support dates not tracked, check the project)"))
    show("Python", r["python"], t["python"])
    for name, v in r["libraries"].items():
        m = re.search(r"\d+\.\d+\.\d+[a-z]*", v)
        show(name, m.group() if m else v, t["openssl"] if name == "OpenSSL" and m else None)
    for pkg, ver, f, lib, v in r["bundled"]:
        show(f"{lib} inside {pkg} {ver} ({f.rsplit('/', 1)[-1]})", v, t["openssl"])
    print("Operating system vendors may patch versions the original project no longer supports. Check before upgrading.")
    return 1 if bad else 0


def refresh():
    d = dates()
    for key in ("python", "openssl"):
        for row in fetch(f"https://endoflife.date/api/{key}.json"):
            if isinstance(row["eol"], str):
                d[key][row["cycle"]] = row["eol"]
    d["as_of"] = dt.date.today().isoformat()
    with open(DATES, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=2)
    print(f"Support dates updated, {len(d['python'])} Python and {len(d['openssl'])} OpenSSL versions")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project", nargs="?")
    ap.add_argument("--facts")
    ap.add_argument("--collect")
    ap.add_argument("--osv", action="store_true")
    ap.add_argument("--interpreter")
    ap.add_argument("--refresh-dates", action="store_true")
    a = ap.parse_args()
    try:
        if a.refresh_dates:
            return refresh()
        if a.interpreter:
            return interpreter(a.interpreter)
        if not a.project or not os.path.isdir(a.project):
            ap.error("give a PROJECT folder, --interpreter or --refresh-dates")
        if a.collect:
            facts, failed = collect(a.project, a.osv)
            with open(a.collect, "w", encoding="utf-8") as fh:
                json.dump(facts, fh, indent=2)
            print(f"{len(facts['packages'])} packages checked" + ("" if a.osv else "; known vulnerabilities NOT checked, add --osv"))
            for f in failed:
                print(f"NOT CHECKED  {f}")
            return 1 if failed else 0
        import scan
        facts = json.load(open(a.facts, encoding="utf-8")) if a.facts else None
        items = [f for f in scan.scan(a.project, facts=facts)["findings"] if f["rule"].startswith("PY-OLD")]
        for f in items:
            more = f.get("reasons") or f.get("vulnerabilities") or \
                [f"{v}: no support since {d}" for v, d in f.get("versions", {}).items()] or \
                [x for x in (f.get("status"), f.get("replacement") and f"use {f['replacement']}", f.get("removed_in") and f"removed in {f['removed_in']}") if x]
            print(f"{f['rule']} {f['file']}:{f['line']}  {f['code'][:70]}  ({'; '.join(more)})")
        print(f"{len(items)} legacy items" + ("" if facts else ". Pinned packages NOT checked; use --collect, then --facts"))
        return 1 if items else 0
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    sys.exit(main())
