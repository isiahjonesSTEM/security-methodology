#!/usr/bin/env python3
"""Find the packages, runtimes and frameworks of a project, in old and new builds, and look up what is known about them.

  python3 deps.py PROJECT [--osv] [--dates] [--refresh-dates] [--out facts.json]

Reads package.json, package-lock.json, npm-shrinkwrap.json, yarn.lock (1 and 2+), pnpm-lock.yaml, bun.lock, deno.lock, bower.json,
script addresses in pages, and the version in bundled library files. Nothing is installed or run.

--osv    sends name and version of each public package, nothing else, to https://api.osv.dev
--dates  asks https://endoflife.date for current support dates (product names only)
--refresh-dates  writes those dates into references/support-dates.json
--private NAME   a scope or name that must never be sent, such as @plant (can be given several times)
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

HERE = os.path.dirname(os.path.abspath(__file__))
DATES = os.path.join(HERE, "..", "references", "support-dates.json")
SKIP = {".git", ".hg", ".svn", "node_modules", "bower_components", "__pycache__", ".next", ".nuxt", ".cache", ".yarn"}
# package -> product with support dates
PRODUCT = {"node": "nodejs", "electron": "electron", "@angular/core": "angular", "angular": "angularjs", "vue": "vue", "react": "react", "react-dom": "react", "next": "nextjs", "nuxt": "nuxt", "express": "express", "jquery": "jquery", "jquery-ui": "jquery-ui", "bootstrap": "bootstrap", "deno": "deno", "bun": "bun", "@nestjs/core": "nestjs", "svelte": "svelte", "eslint": "eslint", "yarn": "yarn", "pnpm": "pnpm", "strapi": "strapi", "react-native": "react-native", "@ionic/core": "ionic"}
# checked with npm on 2026-12-28, in the words of its makers or shorter
ENDED = {"request": "deprecated 2020; fetch, undici or got", "request-promise": "deprecated with request", "request-promise-native": "deprecated with request", "har-validator": "no longer supported", "left-pad": "String.prototype.padStart", "node-uuid": "uuid, or crypto.randomUUID", "jade": "renamed to pug", "tslint": "typescript-eslint", "popper.js": "@popperjs/core or @floating-ui/dom", "coffee-script": "coffeescript", "babel-eslint": "@babel/eslint-parser", "istanbul": "nyc or c8", "gulp-util": "deprecated; separate packages", "natives": "breaks with new Node.js versions",
         "inflight": "leaks memory; lru-cache", "node-sass": "sass", "csurf": "archived; csrf-csrf or SameSite cookies", "express-validation": "retired", "crypto": "built into Node.js; the package is empty", "uglify-es": "terser", "phantomjs": "a current browser with Playwright", "phantomjs-prebuilt": "a current browser with Playwright", "apollo-server": "@apollo/server", "apollo-server-express": "@apollo/server", "express-graphql": "graphql-http", "nomnom": "no longer supported", "boom": "@hapi/boom", "cryptiles": "@hapi/cryptiles", "topo": "@hapi/topo", "sntp": "@hapi/sntp", "hoek": "@hapi/hoek", "q": "native promises",
         "@serialport/bindings": "@serialport/bindings-cpp", "aws-sdk": "version 2 ended; @aws-sdk/client-*", "node-red-dashboard": "@flowfuse/node-red-dashboard", "crypto-js": "discontinued; the crypto module or WebCrypto", "babel-preset-es2015": "@babel/preset-env", "@angular/http": "@angular/common/http", "protractor": "ended 2023; Playwright", "tslint-react": "ended with tslint", "vue-cli": "@vue/cli, or create-vue",
         "vm2": "not a safe sandbox; a process or container without rights", "node-serialize": "runs code when it reads; JSON", "bower": "npm", "mosca": "aedes", "moment": "in maintenance only; Temporal, date-fns or Luxon", "xmldom": "@xmldom/xmldom", "ffi": "koffi or ffi-napi", "marked-sanitizer-github": "DOMPurify", "faker": "@faker-js/faker"}
OLDER = {"core-js": (3, "3"), "rimraf": (4, "a current version"), "glob": (9, "a current version"), "eslint": (9, "a current version"), "puppeteer": (24, "24.15 or later"), "formidable": (2, "3"), "superagent": (10, "10.2.2 or later"), "joi": (17, "17 or later"), "multer": (2, "2")}
# versions that carried harmful code, checked with OSV on 2026-12-28
HARMFUL = {"event-stream": {"3.3.6"}, "flatmap-stream": {"0.1.1"}, "ua-parser-js": {"0.7.29", "0.8.0", "1.0.0"}, "coa": {"2.0.3", "2.0.4"}, "rc": {"1.2.9", "1.3.9", "2.3.9"}, "colors": {"1.4.1", "1.4.2"}, "faker": {"6.6.6"}, "node-ipc": {"10.1.1", "10.1.2"}, "eslint-scope": {"3.7.2"}, "eslint-config-eslint": {"5.0.2"}, "chalk": {"5.6.1"}, "debug": {"4.4.2"}, "ansi-styles": {"6.2.2"}, "ansi-regex": {"6.2.1"}, "strip-ansi": {"7.1.1"},
           "@solana/web3.js": {"1.95.6", "1.95.7"}, "axios": {"1.14.1", "0.30.4"}, "@ledgerhq/connect-kit": {"1.1.5"}, "@lottiefiles/lottie-player": {"2.0.5"}, "eslint-config-prettier": {"8.10.1"}, "nx": {"20.9.0", "21.5.0"}, "@ctrl/tinycolor": {"4.1.1"}, "plain-crypto-js": {"4.2.1"}}
LOOKALIKE = {"crossenv": "cross-env", "cross-env.js": "cross-env", "d3.js": "d3", "fabric-js": "fabric", "ffmepg": "ffmpeg", "gruntcli": "grunt-cli", "http-proxy.js": "http-proxy", "jquery.js": "jquery", "mariadb": None, "mongose": "mongoose", "mssql.js": "mssql", "mssql-node": "mssql", "mysqljs": "mysql", "nodecaffe": "caffe", "nodefabric": "fabric", "node-fabric": "fabric", "nodeffmpeg": "ffmpeg", "nodemailer-js": "nodemailer", "nodemailer.js": "nodemailer", "nodemssql": "mssql", "node-opencv": None, "node-openssl": None, "noderequest": "request", "nodesass": "node-sass", "nodesqlite": "sqlite3", "node-sqlite": "sqlite3", "node-tkinter": None,
             "opencv.js": None, "openssl.js": None, "proxy.js": None, "shadowsock": None, "smb": None, "sqlite.js": "sqlite3", "sqliter": None, "sqlserver": "mssql", "tkinter": None, "loadsh": "lodash", "lodahs": "lodash", "lodashs": "lodash", "expres": "express", "expresss": "express", "electorn": "electron", "reactt": "react", "axois": "axios", "discord.jss": "discord.js", "momnet": "moment", "twilio-npm": "twilio", "rimrafall": "rimraf", "getcookies": None, "electron-native-notify": None}
WELL_KNOWN = ["express", "lodash", "react", "axios", "moment", "request", "commander", "chalk", "mongoose", "webpack", "typescript", "electron", "socket.io", "node-red", "serialport", "modbus-serial", "nodes7", "node-opcua", "mqtt", "johnny-five", "jsonwebtoken", "passport", "sequelize", "body-parser", "nodemailer", "puppeteer", "cheerio", "winston", "dotenv", "bcrypt", "jquery", "bootstrap", "angular", "redis", "mysql", "sqlite3", "cross-env", "nodemon", "eslint", "prettier", "vue", "next", "fastify"]


def own(base, name):
    """A folder called node_modules is source of the project when nothing beside it says that a tool filled it."""
    return name == "node_modules" and not any(os.path.exists(os.path.join(base, n)) for n in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml")) and os.path.basename(base) in ("packages", "src", "source", "lib")


def walk(root):
    if os.path.isfile(root):
        yield root
        return
    for b, dirs, fs in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP or own(b, d))
        for n in sorted(fs):
            yield os.path.join(b, n)


def text_of(path):
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        return fh.read()


def loads(text):
    """JSON, also with comments and commas at the end."""
    try:
        return json.loads(text)
    except ValueError:
        t = re.sub(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*.*?\*/', lambda m: m[1] or "", text, flags=re.S)
        t = re.sub(r",(\s*[}\]])", r"\1", t)
        return json.loads(t)


def line_of(text, what):
    i = text.find(what)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def find(root):
    """[{name, version, file, line, how, direct}]"""
    base = root if os.path.isdir(root) else os.path.dirname(root)
    out, seen = [], set()

    def add(name, version, path, line, how, **more):
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        key = (name, str(version), rel)
        if name and key not in seen:
            seen.add(key)
            out.append({"name": name, "version": str(version), "file": rel, "line": line, "how": how, **more})
    for path in walk(root):
        n = os.path.basename(path)
        try:
            if os.path.getsize(path) > 60_000_000:
                continue
            if n in ("package.json", "bower.json"):
                t = text_of(path)
                j = loads(t)
                if not isinstance(j, dict):
                    continue
                for part in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    for k, v in (j.get(part) or {}).items() if isinstance(j.get(part), dict) else ():
                        if isinstance(v, str):
                            add(k, v, path, line_of(t, f'"{k}"'), "bower" if n == "bower.json" else part, direct=True)
                e = j.get("engines")
                if isinstance(e, dict) and isinstance(e.get("node"), str):
                    add("node", e["node"], path, line_of(t, '"node"'), "engines", direct=True)
            elif n in ("package-lock.json", "npm-shrinkwrap.json"):
                t = text_of(path)
                j = loads(t)
                for k, v in (j.get("packages") or {}).items():
                    if "node_modules/" in k and isinstance(v, dict) and v.get("version") and not v.get("link"):
                        add(k.rsplit("node_modules/", 1)[1], v["version"], path, line_of(t, f'"{k}"') if len(t) < 3_000_000 else 1, "lock file", integrity=bool(v.get("integrity")), resolved=v.get("resolved", ""), script=bool(v.get("hasInstallScript")), dev=bool(v.get("dev")))
                if not j.get("packages"):
                    nested(j.get("dependencies") or {}, path, t, add)
            elif n == "yarn.lock":
                yarn(path, add)
            elif n == "pnpm-lock.yaml":
                t = text_of(path)
                for m in re.finditer(r"^\s{2}'?/?((?:@[\w.-]+/)?[\w.-]+)[@/](\d[\w.+-]*)[^:\n]*'?:", t, re.M):
                    add(m[1], m[2], path, t.count("\n", 0, m.start()) + 1, "lock file")
            elif n == "bun.lock":
                t = text_of(path)
                for m in re.finditer(r'\[\s*"((?:@[\w.-]+/)?[\w.-]+)@(\d[\w.+-]*)"', t):
                    add(m[1], m[2], path, t.count("\n", 0, m.start()) + 1, "lock file")
            elif n == "deno.lock":
                j = loads(text_of(path))
                for k in list((j.get("npm") or {}).keys()) + list(((j.get("npm") or {}).get("packages") or {}).keys()):
                    m = re.match(r"((?:@[\w.-]+/)?[\w.-]+)@(\d[\w.+-]*)", k)
                    if m:
                        add(m[1], m[2], path, 1, "lock file")
            elif n in (".nvmrc", ".node-version"):
                m = re.search(r"v?(\d[\d.]*|lts/\w+|0\.\d+)", text_of(path))
                if m:
                    add("node", m[1], path, 1, n, direct=True)
            elif n.lower().startswith("dockerfile") or n.lower().endswith(".dockerfile"):
                t = text_of(path)
                for m in re.finditer(r"^\s*FROM\s+(?:--\S+\s+)?(\S*?/)?(node|denoland/deno|oven/bun|nodered/node-red):?v?([\w.-]*)", t, re.M | re.I):
                    add({"node": "node", "denoland/deno": "deno", "oven/bun": "bun"}.get(m[2].lower(), m[2]), m[3] or "latest", path, t.count("\n", 0, m.start()) + 1, "image", direct=True)
            elif n.endswith((".yml", ".yaml")) and os.path.getsize(path) < 300_000:
                t = text_of(path)
                for m in re.finditer(r"node-version['\"]?\s*:\s*\[?\s*['\"]?v?(\d[\d.x]*)|runtime\s*:\s*['\"]?nodejs(\d+)(?:\.x)?", t, re.I):
                    add("node", m[1] or m[2], path, t.count("\n", 0, m.start()) + 1, "build" if m[1] else "cloud function", direct=True)
            elif n.lower().endswith((".html", ".htm", ".vue", ".asp", ".php", ".jsp", ".ejs", ".hbs", ".cshtml")) and os.path.getsize(path) < 3_000_000:
                t = text_of(path)
                for m in re.finditer(r"<script[^>]+src\s*=\s*[\"']([^\"']+)", t, re.I):
                    got = from_address(m[1])
                    if got:
                        add(got[0], got[1], path, t.count("\n", 0, m.start()) + 1, "script in a page", direct=True)
            elif n.lower().endswith((".js", ".mjs")):
                got = from_file(path)
                if got:
                    add(got[0], got[1], path, 1, "copied file", direct=True)
        except (ValueError, OSError, KeyError, TypeError, AttributeError, RecursionError):
            continue
    return out


def nested(deps, path, t, add):
    for k, v in deps.items():
        if isinstance(v, dict) and v.get("version"):
            add(k, v["version"], path, line_of(t, f'"{k}"') if len(t) < 3_000_000 else 1, "lock file", integrity=bool(v.get("integrity")), resolved=v.get("resolved", ""), dev=bool(v.get("dev")))
            nested(v.get("dependencies") or {}, path, t, add)


def yarn(path, add):
    t = text_of(path)
    for m in re.finditer(r'^("?[^\s#"].*?):\n((?:[ \t]+.*\n?)+)', t, re.M):
        name = re.match(r'"?((?:@[^@/"]+/)?[^@"]+)@', m[1])
        v = re.search(r'^\s+version:?\s+"?([^"\s]+)"?', m[2], re.M)
        if name and v and "workspace:" not in m[1]:
            r = re.search(r'resolved\s+"([^"]+)"', m[2])
            add(name[1], v[1], path, t.count("\n", 0, m.start()) + 1, "lock file", integrity="integrity" in m[2] or "checksum" in m[2], resolved=r[1] if r else "")


LIBS = r"(jquery-ui|jquery-migrate|jquery|bootstrap|angular|vue|react-dom|react|lodash|underscore|backbone|handlebars|mustache|moment|knockout|ember|dojo|prototype|scriptaculous|mootools|yui|extjs|ext-all|d3|chart|highcharts|socket\.io|require|modernizr|axios|dompurify|marked|raphael|zepto|three)"


def from_address(src):
    """Library and version in the address of a script."""
    m = re.search(rf"(?:^|/){LIBS}(?:\.js)?[@/-]v?(\d+(?:\.\d+)+)|(?:^|/)(?:npm/|ajax/libs/)((?:@[\w.-]+/)?[\w.-]+)[@/](\d+(?:\.\d+)+)|(?:^|/){LIBS}[-.](\d+(?:\.\d+)+)(?:[.-](?:min|slim))*\.js", src, re.I)
    if not m:
        return None
    name, ver = (m[1], m[2]) if m[1] else (m[3], m[4]) if m[3] else (m[5], m[6])
    return name.lower().replace(".js", "") if name.lower() not in ("socket.io",) else name.lower(), ver


BANNERS = [(r"jQuery (?:JavaScript Library )?v(\d+\.\d+(?:\.\d+)?)", "jquery"), (r"jQuery UI(?: Core)? (?:- v)?(\d+\.\d+\.\d+)", "jquery-ui"), (r"AngularJS v(\d+\.\d+\.\d+)", "angular"), (r"Bootstrap(?:\.js)? v(\d+\.\d+\.\d+)", "bootstrap"), (r"Vue\.js v(\d+\.\d+\.\d+)", "vue"), (r"lodash (?:lodash\.com/license|v?(\d+\.\d+\.\d+))", "lodash"), (r"Underscore\.js (\d+\.\d+\.\d+)", "underscore"), (r"Backbone\.js (\d+\.\d+\.\d+)", "backbone"), (r"@license\s+handlebars v(\d+\.\d+\.\d+)|handlebars v(\d+\.\d+\.\d+)", "handlebars"), (r"//! (?:moment\.js[\s\S]{0,40})?version : (\d+\.\d+\.\d+)", "moment"), (r"Prototype JavaScript framework, version (\d+\.\d+(?:\.\d+)?)", "prototype"), (r"MooTools Core (\d+\.\d+\.\d+)|MooTools: [\s\S]{0,60}version: '(\d+\.\d+\.\d+)'", "mootools"),
           (r"Knockout JavaScript library v(\d+\.\d+\.\d+)", "knockout"), (r"YUI (\d+\.\d+\.\d+)", "yui"), (r"Ext JS (?:Library )?(\d+\.\d+(?:\.\d+)?)", "extjs"), (r"@license DOMPurify (\d+\.\d+\.\d+)", "dompurify"), (r"Socket\.IO v(\d+\.\d+\.\d+)", "socket.io"), (r"Raphaël? (\d+\.\d+\.\d+)", "raphael"), (r"axios v(\d+\.\d+\.\d+)", "axios"), (r"Zepto v(\d+\.\d+(?:\.\d+)?)", "zepto")]


def from_file(path):
    """Library and version in the first lines of a copied file."""
    with open(path, "rb") as fh:
        head = fh.read(1500).decode("utf-8", "replace")
    if "/*" not in head and "//" not in head:
        return None
    for rx, name in BANNERS:
        m = re.search(rx, head)
        if m and next((g for g in m.groups() if g), None):
            return name, next(g for g in m.groups() if g)
    return None


def ask(url, data=None):
    req = urllib.request.Request(url, json.dumps(data).encode() if data is not None else None, {"content-type": "application/json", "user-agent": "javascript-security-defect-testing"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


PUBLIC = re.compile(r"https?://(registry\.npmjs\.org|registry\.yarnpkg\.com|registry\.npmmirror\.com|npm\.jsr\.io|codeload\.github\.com|github\.com)/")


def exact(v):
    m = re.match(r"^[\^~=v]*\s*(\d+(?:\.\d+){0,2}(?:-[\w.]+)?)$", v.strip())
    return m[1] if m else None


def osv(items, private=()):
    """Known vulnerabilities by exact version. A package without records is marked as such, never as safe."""
    locked = {x["name"] for x in items if x["how"] == "lock file"}
    inside = {x["name"] for x in items if re.match(r"https?://", x.get("resolved", "")) and not PUBLIC.match(x["resolved"])}
    ask_for = {}
    for x in items:
        v = x["version"] if x["how"] == "lock file" else exact(x["version"])
        if any(x["name"] == p or x["name"].startswith(p.rstrip("/") + "/") for p in private):
            x["lookup"] = "not sent: private name"
        elif re.match(r"https?://", x.get("resolved", "")) and not PUBLIC.match(x["resolved"]) or x["name"] in inside:
            x["lookup"] = "not sent: comes from a registry of your own"
        elif x["name"] in ("node", "deno", "bun") or x.get("resolved", "").startswith(("git", "file:")) or not v or not re.match(r"\d", v):
            x["lookup"] = "not possible: no exact version"
        elif x["how"] in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies") and x["name"] in locked:
            x["lookup"] = "see the lock file"
        else:
            ask_for.setdefault((x["name"], v), []).append(x)
    keys, found, failed = list(ask_for), {}, None
    try:
        for i in range(0, len(keys), 500):
            part = keys[i:i + 500]
            r = ask("https://api.osv.dev/v1/querybatch", {"queries": [{"package": {"name": n, "ecosystem": "npm"}, "version": v} for n, v in part]})
            for k, got in zip(part, r["results"]):
                found[k] = [v["id"] for v in got.get("vulns", [])]
        detail = {}
        for vid in sorted({v for ids in found.values() for v in ids}):
            detail[vid] = ask(f"https://api.osv.dev/v1/vulns/{vid}")
    except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
        failed = f"failed: {exc}"
    for k, xs in ask_for.items():
        ids = {}
        for vid in found.get(k, ()) if not failed else ():
            v = detail[vid]
            name = next((a for a in [v["id"], *v.get("aliases", [])] if a.startswith("CVE-")), v["id"])
            fixed = sorted({e["fixed"] for a in v.get("affected", []) if a.get("package", {}).get("name") == k[0] for g in a.get("ranges", []) for e in g.get("events", []) if "fixed" in e}, key=number)
            later = [f for f in fixed if number(f) > number(k[1])]
            ids[name] = later[0] if later else ""
            if vid.startswith("MAL-") or re.search(r"malicious|malware|embedded malicious", v.get("summary", "") + str(v.get("database_specific", {}).get("cwe_ids", "")), re.I) and "CWE-506" in str(v.get("database_specific", {})):
                for x in xs:
                    x["harmful"] = vid
        best = [v for v in ids.values() if v]
        for x in xs:
            x["vulnerabilities"] = sorted(ids)
            x["fixed_in"] = max(best, key=number) if best and all(ids.values()) else ""
            x["lookup"] = failed or (f"{len(ids)} found" if ids else "no records found; that is not proof that there are none")


def number(v):
    return [int(x) for x in re.findall(r"\d+", str(v).split("-")[0])][:4] or [0]


def cycle(product, version, dates):
    """(release line, last day of support) for a version, or None."""
    lines = dates.get(product)
    if not lines:
        return None
    m = re.search(r"\d+(?:\.\d+)*", str(version))
    if not m:
        return None
    parts = m[0].split(".")
    for k in (".".join(parts[:2]), parts[0]):
        if k in lines:
            return k, lines[k]
    return None


def ended(last, day):
    return last == "ended" or bool(last) and last < day


def load_dates():
    if not os.path.exists(DATES):
        return {}
    with open(DATES, encoding="utf-8") as fh:
        return json.load(fh)


def refresh(dates):
    for product in sorted(set(PRODUCT.values())):
        if product in dates.get("by_hand", ()):
            continue
        try:
            rows = ask(f"https://endoflife.date/api/{product}.json")
        except (urllib.error.URLError, OSError, ValueError):
            continue
        old = dates.get(product, {})
        new = {str(r["cycle"]): r["eol"] if isinstance(r["eol"], str) else "ended" if r["eol"] else "" for r in rows}
        dates[product] = dict({k: v for k, v in old.items() if k not in new}, **new)
        dates[product] = dict(sorted(dates[product].items(), key=lambda kv: [-n for n in number(kv[0])]))
    dates["as_of"] = dt.date.today().isoformat()
    return dates


def attention(x, dates, day):
    """What a person should look at for this package."""
    out = []
    if x.get("harmful"):
        out.append(f"known as harmful: {x['harmful']}")
    elif exact(x["version"]) in HARMFUL.get(x["name"], ()):
        out.append("this version carried harmful code")
    if x["name"] in LOOKALIKE:
        out.append("known harmful name" + (f"; {LOOKALIKE[x['name']]} is meant" if LOOKALIKE[x["name"]] else ""))
    if x.get("vulnerabilities"):
        v = x["vulnerabilities"]
        out.append(f"{len(v)} known vulnerabilities: {', '.join(v[:6])}{' ...' if len(v) > 6 else ''}" + (f"; fixed in {x['fixed_in']}" if x.get("fixed_in") else ""))
    if x["name"] in ENDED:
        out.append(f"no longer maintained: {ENDED[x['name']]}")
    elif x["name"] in OLDER and re.search(r"\d", x["version"]) and number(re.search(r"\d[\w.]*", x["version"])[0])[0] < OLDER[x["name"]][0]:
        out.append(f"this version is no longer supported: {OLDER[x['name']][1]}")
    p = PRODUCT.get(x["name"])
    if p:
        c = cycle(p, x["version"], dates)
        if c and ended(c[1], day):
            x["support_ended"] = c[1]
            out.append(f"{p} {c[0]}: support ended" + (f" {c[1]}" if c[1] != "ended" else ""))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project", nargs="?")
    ap.add_argument("--osv", action="store_true")
    ap.add_argument("--dates", action="store_true")
    ap.add_argument("--refresh-dates", action="store_true")
    ap.add_argument("--private", action="append", default=[])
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
        osv(items, a.private)
    if a.dates:
        dates = refresh(dates)
    day, need = dt.date.today().isoformat(), 0
    for x in items:
        x["attention"] = attention(x, dates, day)
        need += bool(x["attention"])
        if x["attention"] or x.get("direct"):
            print(f"{'LOOK' if x['attention'] else 'ok  '} {x['name']} {x['version']}  {x['file']}{':' + str(x['line']) if x['line'] else ''} ({x['how']})" + ("  " + "; ".join(x["attention"]) if x["attention"] else "") + (f"  [{x['lookup']}]" if x.get("lookup") and not x["attention"] else ""))
    print(f"{len(items)} packages, {need} need attention" + ("" if a.osv else ". Known vulnerabilities were not looked up; use --osv") + f". Support dates as of {dates.get('as_of', 'unknown')}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"tool": "javascript-security-defect-testing/deps.py", "vulnerabilities_checked": a.osv, "dates": {k: v for k, v in dates.items() if isinstance(v, dict)}, "dates_as_of": dates.get("as_of"), "libraries": items}, fh, indent=2)
    return 1 if need else 0


if __name__ == "__main__":
    sys.exit(main())
