#!/usr/bin/env python3
"""What stands beside the source: package files, lock files, build settings, containers, services, cloud settings, manifests,
Node-RED settings and flows, pages and bundled files. Everything is read as text; nothing is installed or run."""
import json
import os
import re

import deps
from checks_sec import KEYLIKE, weak_csp
from jslook import caught, dotted, fixed, prop, text, value, walk

SKIP = deps.SKIP
BUILTIN = set("assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain events fs http http2 https inspector module net os path perf_hooks process punycode querystring readline repl stream string_decoder sys test timers tls trace_events tty url util v8 vm wasi worker_threads zlib sqlite sea".split())
ROUTE = re.compile(r"(^|\s)(curl|wget)\b[^|&;\n]*\|\s*(sudo\s+)?(ba|z)?sh\b")


class Settings:
    """What package.json and its friends say about the whole project."""

    def __init__(self, base):
        self.base, self.packages, self.locked = base, [], {}
        if base is None:
            return
        for path in deps.walk(base):
            n = os.path.basename(path)
            if n == "package.json":
                try:
                    j = deps.loads(deps.text_of(path))
                except (ValueError, OSError):
                    continue
                if isinstance(j, dict):
                    self.packages.append((os.path.relpath(path, base).replace(os.sep, "/"), j))

    def version(self, name):
        for _, j in self.packages:
            for part in ("dependencies", "devDependencies", "peerDependencies"):
                v = (j.get(part) or {}).get(name) if isinstance(j.get(part), dict) else None
                if isinstance(v, str):
                    return v
        return None

    def major(self, name, default):
        v = self.version(name)
        m = re.search(r"\d+", v or "")
        return int(m[0]) if m else default

    def strict(self, path):
        """The nearest tsconfig.json has strict, so the compiler itself looks for missing values."""
        if not hasattr(self, "configs"):
            self.configs = {}
            for p in deps.walk(self.base) if self.base else ():
                if re.match(r"tsconfig[\w.-]*\.json$", os.path.basename(p)):
                    try:
                        o = deps.loads(deps.text_of(p)).get("compilerOptions") or {}
                    except (ValueError, OSError, AttributeError):
                        continue
                    d = os.path.relpath(os.path.dirname(p), self.base).replace(os.sep, "/")
                    v = o.get("strictNullChecks", o.get("strict"))
                    if v is not None:
                        self.configs["" if d == "." else d + "/"] = v is True
        near = max((d for d in self.configs if path.startswith(d)), key=len, default=None)
        return self.configs[near] if near is not None else False

    def places(self, source):
        """Where an import such as '@core/utils', or the name of a package of the same repository, can lie."""
        if not hasattr(self, "short"):
            self.short = []
            for p in deps.walk(self.base) if self.base else ():
                if re.match(r"(ts|js)config[\w.-]*\.json$", os.path.basename(p)):
                    try:
                        o = deps.loads(deps.text_of(p)).get("compilerOptions") or {}
                        d = os.path.join(os.path.dirname(p), o.get("baseUrl") or ".")
                        for name, to in (o.get("paths") or {}).items():
                            for t in to if isinstance(to, list) else ():
                                at = os.path.relpath(os.path.join(d, t.rstrip("*")), self.base).replace(os.sep, "/")
                                self.short.append((name.rstrip("*"), name.endswith("*"), "" if at == "." else at + ("/" if t.endswith("/*") else "")))
                    except (ValueError, OSError, AttributeError, TypeError):
                        continue
            for rel, j in self.packages:
                if isinstance(j.get("name"), str) and "/" in rel:
                    self.short.append((j["name"], None, rel.rsplit("/", 1)[0]))
        out = []
        for name, star, to in self.short:
            if star and source.startswith(name) and name:
                out.append(to + source[len(name):])
            elif source == name:
                out += [to] if star is False else [f"{to}/{x}/index" for x in ("src", "source", "lib")] + [f"{to}/index"]
            elif star is None and source.startswith(name + "/"):
                out.append(to + source[len(name):])
        return out[:8]

    def is_library(self, units):
        """Made to be used by other code: what it gives out can be called with anything."""
        if not self.packages:
            return False
        top = min(self.packages, key=lambda p: p[0].count("/"))[1]
        if top.get("private") is True or "workspaces" in top and len(self.packages) > 1:
            return False
        return bool(top.get("name")) and not any(re.search(r"\.listen\(\s*(process\.env|PORT|port|\d)", u.text) for u in units if not re.search(r"example|demo|test|bin/", u.path))


def run(base, units, info, flows, made, facts, today):
    out = []
    root = base if os.path.isdir(base) else os.path.dirname(base)

    def say(rule, file, line, code, note="", names=()):
        out.append({"rule": "JS-" + rule, "file": file, "line": line, "code": str(code).strip(), "note": note, "names": list(names)})
    files = []
    for path in deps.walk(base):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        files.append((rel, path))
    names = {rel for rel, _ in files}
    for rel, path in files:
        n = os.path.basename(rel).lower()
        try:
            if os.path.getsize(path) > 8_000_000:
                continue
            for look, f in READERS:
                if re.search(look, rel if "/" in look else n, re.I):
                    f(rel, deps.text_of(path), say, info, names, units)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            if os.environ.get("SCAN_DEBUG"):
                raise
            say("PKG-03" if n.endswith("lock.json") else "BLD-05", rel, 1, rel, f"could not be read: {type(exc).__name__}")
    for rel, (nodes, source) in flows.items():
        red_flow(rel, nodes, source, say)
    for u in units:
        if re.search(r"(^|/)(red-)?settings\.js$|node-red.*settings.*\.js$", u.file) and re.search(r"flowFile|uiPort|adminAuth|httpAdminRoot|functionGlobalContext|credentialSecret|editorTheme", u.text):
            red_settings(u, say)
    for rel, source in made:
        bundle(rel, source, say, names)
    packages(root, info, names, units, say)
    libraries(base, facts, say, today)
    return out


# ---------------------------------------------------------------- package.json and its friends
def package(rel, t, say, info, names, units):
    j = deps.loads(t)
    if not isinstance(j, dict):
        return
    line = lambda w: deps.line_of(t, w)
    code = lambda w: t.split("\n")[line(w) - 1]
    folder = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
    parts = [(p, j.get(p)) for p in ("dependencies", "devDependencies", "optionalDependencies") if isinstance(j.get(p), dict)]
    real = {k: v for p, d in parts for k, v in d.items() if isinstance(v, str)}
    locks = [x for x in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb") if folder + x in names or x in names]
    if real and not locks:
        say("PKG-03", rel, 1, rel, "there is no lock file")
    for k, v in real.items():
        at = f'"{k}"'
        if re.match(r"git\+|git:|github:|gitlab:|bitbucket:|https?:|[\w.-]+/[\w.-]+(#.*)?$", v) and not v.startswith("npm:"):
            fixed_ = re.search(r"#[0-9a-f]{40}$", v)
            if v.startswith("http://") or not fixed_:
                say("PKG-05", rel, line(at), code(at), "http, so it can be changed on the way" if v.startswith("http:") else "no fixed commit", [k])
        elif v.strip() in ("*", "latest", "x", "", "next") or re.match(r">=?\s*\d", v) and "<" not in v:
            say("PKG-07", rel, line(at), code(at), v or "empty", [k])
        if k in deps.LOOKALIKE:
            m = deps.LOOKALIKE[k]
            say("PKG-08", rel, line(at), code(at), f"{m} is meant?" if m else "known as harmful", [k])
        elif deps.exact(v) in deps.HARMFUL.get(k, ()):
            say("PKG-08", rel, line(at), code(at), "this version carried harmful code; replace every secret of the machines that installed it", [k])
        else:
            near = next((w for w in deps.WELL_KNOWN if w != k and len(w) > 5 and one_off(w, k)), None)
            if near and near not in real:
                say("PKG-08", rel, line(at), code(at), f"one character from {near}", [k])
    if locks and "package-lock.json" in "".join(locks):
        p = folder + "package-lock.json" if folder + "package-lock.json" in names else "package-lock.json"
        if info.base and os.path.exists(os.path.join(info.base, p)) and p == folder + "package-lock.json":
            try:
                lock = deps.loads(deps.text_of(os.path.join(info.base, p)))
                top = (lock.get("packages") or {}).get("")
                if isinstance(top, dict):
                    have = {**(top.get("dependencies") or {}), **(top.get("devDependencies") or {}), **(top.get("optionalDependencies") or {})}
                    lost = [k for k, v in real.items() if have.get(k) != v]
                    if lost:
                        say("PKG-03", rel, line(f'"{lost[0]}"'), code(f'"{lost[0]}"'), f"not the same as in the lock file: {', '.join(lost[:5])}", lost[:3])
            except (ValueError, OSError):
                pass
    s = j.get("scripts") if isinstance(j.get("scripts"), dict) else {}
    for k in ("preinstall", "install", "postinstall"):
        if isinstance(s.get(k), str):
            v = s[k]
            odd = re.search(r"curl|wget|https?://|node\s+-e|base64|eval|powershell|\bnc\b|/dev/tcp", v)
            if odd or not re.search(r"^(husky|patch-package|node-gyp|prebuild|electron-builder install-app-deps|ngcc|lerna|npm run|yarn|pnpm|nx|npx husky|is-ci|cross-env)", v):
                say("PKG-04", rel, line(f'"{k}"'), code(f'"{k}"'), "it loads something from the network" if odd else v[:80], [k])
    if not j.get("private") and j.get("name") and j.get("version") and (j.get("main") or j.get("exports") or j.get("bin")) and "files" not in j and folder + ".npmignore" not in names:
        say("PKG-10", rel, 1, rel, "no files list and no .npmignore")
    for k, v in s.items():
        if not isinstance(v, str):
            continue
        at = f'"{k}"'
        command(v, rel, line(at), code(at), say, k)
        if k in ("start", "serve", "prod", "production", "start:prod") and re.search(r"\b(nodemon|ts-node(-dev)?|tsx watch|vite(?! (build|preview))\b|webpack-dev-server|webpack serve|next dev|nuxt dev|ng serve|react-scripts start|vue-cli-service serve|parcel(?! build)\b|http-server|live-server)", v):
            say("RUN-05", rel, line(at), code(at), re.search(r"nodemon|ts-node(-dev)?|tsx watch|vite|webpack-dev-server|webpack serve|next dev|nuxt dev|ng serve|react-scripts start|vue-cli-service serve|parcel|http-server|live-server", v)[0], [k])
        if k == "test" and re.search(r"no test specified|exit 0|^true$|^echo", v):
            say("BLD-05", rel, line(at), code(at), "there are no tests", [k])
        if re.search(r"(lint|tsc|typecheck|test|audit)[^&|;]*(\|\|\s*(true|exit 0|:))", v):
            say("BLD-05", rel, line(at), code(at), "the result is ignored", [k])
        if re.search(r"tsc[^&|;]*--noEmitOnError\s+false|--transpile-only|TS_NODE_TRANSPILE_ONLY", v):
            say("TSC-09", rel, line(at), code(at), "", [k])
        for m in re.finditer(r"\bnpx\s+(-y\s+|--yes\s+)?((?:@[\w.-]+/)?[\w.-]+)(@[\w.-]+)?", v):
            if m[2] not in real and not m[3] and not re.match(r"(pre|post)?(clean|lint|format|doc)", k):
                say("BLD-04", rel, line(at), code(at), f"npx {m[2]} without a version", [m[2]])
    e = j.get("engines")
    if real and not e and any(re.search(r"\.listen\(|process\.argv", u.text) for u in units[:200]) and False:
        pass
    b = j.get("build")
    if isinstance(b, dict) and "electron-builder" in json.dumps(real):
        electron_build(rel, t, b, say)
    lic = [k for k in ("resolutions", "overrides")]
    del lic


def one_off(a, b):
    """The same but for one character: added, lost, changed or two swapped."""
    if a == b or abs(len(a) - len(b)) > 1 or "/" in b or "-" in b and "-" not in a:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 and not (a[d[0]].isdigit() or b[d[0]].isdigit()) or len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]]
    x, y = (a, b) if len(a) > len(b) else (b, a)
    return any(x[:i] + x[i + 1:] == y for i in range(len(x))) and y + "s" != x


def command(v, rel, line, code, say, name=""):
    """A command that starts Node.js or another runtime."""
    m = re.search(r"--inspect(-brk)?(=\S+)?", v)
    if m and not re.search(r"debug|dev|test", name, re.I) or m and re.search(r"0\.0\.0\.0", m[0]):
        say("RUN-01", rel, line, code, m[0], [name] if name else [])
    m = re.search(r"--insecure-http-parser|--tls-min-v1\.[01]\b|--unhandled-rejections=(none|warn)|NODE_TLS_REJECT_UNAUTHORIZED=['\"]?0|--no-experimental-permission|--openssl-legacy-provider|--allow-natives-syntax", v)
    if m:
        say("TLS-01" if "REJECT" in m[0] else "RUN-02", rel, line, code, m[0], [name] if name else [])
    if re.search(r"\b(deno\s+(run|serve)\b[^&|;]*(\s-A\b|--allow-all))", v):
        say("CLD-06", rel, line, code, "all rights", [name] if name else [])
    if re.search(r"(^|\s)sudo\s+(node|npm|npx|pm2)\b", v):
        say("RUN-03", rel, line, code, "sudo", [name] if name else [])


def lock(rel, t, say, info, names, units):
    j = deps.loads(t)
    no, other = [], []
    for k, v in (j.get("packages") or {}).items():
        if "node_modules/" not in k or not isinstance(v, dict) or v.get("link") or v.get("inBundle"):
            continue
        r = v.get("resolved") or ""
        if r.startswith("http") and not v.get("integrity"):
            no.append(k)
        if r.startswith("http") and not re.match(r"https://(registry\.npmjs\.org|registry\.yarnpkg\.com|npm\.pkg\.github\.com|registry\.npmmirror\.com)/", r) and (r.startswith("http://") or "/-/" not in r):
            other.append((k, r))
    if no:
        at = f'"{no[0]}"'
        say("PKG-09", rel, deps.line_of(t, at), no[0], f"{len(no)} packages without integrity", [no[0].rsplit("node_modules/", 1)[1]])
    for k, r in other[:5]:
        say("PKG-09", rel, deps.line_of(t, f'"{k}"'), k, "from " + re.sub(r"//[^/@]*@", "//", r)[:80], [k.rsplit("node_modules/", 1)[1]])


def yarnlock(rel, t, say, info, names, units):
    bad = [m for m in re.finditer(r'^\s+resolved\s+"(http://[^"]+)"', t, re.M)]
    if bad:
        say("PKG-09", rel, t.count("\n", 0, bad[0].start()) + 1, bad[0][0], f"{len(bad)} packages over http")


def npmrc(rel, t, say, info, names, units):
    for i, s in enumerate(t.split("\n"), 1):
        if re.search(r"_authToken\s*=\s*(?!\$)\S{10,}|_password\s*=\s*(?!\$)\S+|_auth\s*=\s*(?!\$)\S+", s):
            say("SEC-03", rel, i, re.sub(r"=\s*\S+$", "=<hidden>", s), "a token for the registry")
        if re.search(r"strict-ssl\s*=\s*false", s):
            say("TLS-01", rel, i, s, "for every package")
        if re.search(r"registry\s*=\s*http://", s):
            say("PKG-05", rel, i, s, "the registry is asked over http")
        if re.search(r"^\s*(ignore-scripts\s*=\s*false|allow-scripts\s*=\s*(true|\*))", s):
            say("PKG-04", rel, i, s, "every package may run scripts")


def envfile(rel, t, say, info, names, units):
    if re.search(r"example|sample|template|dist$|test|schema", rel, re.I):
        return
    for i, s in enumerate(t.split("\n"), 1):
        m = re.match(r"\s*(?:export\s+)?(\w*(SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE|API_?KEY|CREDENTIAL)\w*)\s*=\s*['\"]?([^'\"\s#]{6,})", s, re.I)
        if m and not re.match(r"\$|<|your|change|xxx|example|\*", m[3], re.I):
            say("SEC-03", rel, i, f"{m[1]}=<hidden>", "a secret in a file of the project", [m[1]])
            return


def keyfile(rel, t, say, info, names, units):
    if KEYLIKE.search(t) and "PRIVATE KEY" in t:
        say("SEC-03", rel, 1, rel, "private key", [rel.rsplit("/", 1)[-1]])


# ---------------------------------------------------------------- compilers and bundlers
def tsconfig(rel, t, say, info, names, units):
    j = deps.loads(t)
    o = j.get("compilerOptions") if isinstance(j, dict) else None
    if not isinstance(o, dict):
        return
    line = lambda w: deps.line_of(t, f'"{w}"')
    row = lambda w: t.split("\n")[line(w) - 1]
    if o.get("strict") is False:
        say("TSC-08", rel, line("strict"), row("strict"), "strict is off", ["strict"])
    elif "strict" not in o and "extends" not in j and o.get("strictNullChecks") is not True and info.major("typescript", 5) < 6:
        say("TSC-08", rel, line("compilerOptions"), row("compilerOptions"), "strict is not set, and it was off before TypeScript 6")
    for k in ("strictNullChecks", "noImplicitAny", "useUnknownInCatchVariables", "strictFunctionTypes"):
        if o.get(k) is False:
            say("TSC-08", rel, line(k), row(k), f"{k} is off", [k])
    if o.get("noEmitOnError") is False:
        say("TSC-09", rel, line("noEmitOnError"), row("noEmitOnError"), "the build goes on")
    target = str(o.get("target", "")).lower()
    if target in ("es3", "es5"):
        say("OLD-09", rel, line("target"), row("target"), f"target {o['target']}")
    if str(o.get("module", "")).lower() in ("amd", "umd", "system", "none"):
        say("OLD-09", rel, line("module"), row("module"), f"module {o['module']}")
    if str(o.get("moduleResolution", "")).lower() in ("classic", "node10") and info.major("typescript", 5) >= 6:
        say("OLD-09", rel, line("moduleResolution"), row("moduleResolution"), str(o["moduleResolution"]))


def bundler(rel, t, say, info, names, units):
    for i, s in enumerate(t.split("\n"), 1):
        if re.match(r"\s*(//|\*)", s):
            continue
        if re.search(r"ignoreBuildErrors\s*:\s*true|transpileOnly\s*:\s*true", s):
            say("TSC-09", rel, i, s, "type errors do not stop the build")
        if re.search(r"ignoreDuringBuilds\s*:\s*true", s):
            say("BLD-05", rel, i, s, "lint errors do not stop the build")
        if re.search(r"productionBrowserSourceMaps\s*:\s*true|\bsourcemap\s*:\s*true|devtool\s*:\s*['\"](?!hidden|eval|false|nosources)[\w-]*source-map['\"]", s) and not re.search(r"isDev|development|\?", s):
            say("BLD-01", rel, i, s, "source maps go into the product")
        if re.search(r"(DefinePlugin|define)\b", s) or re.search(r"process\.env\.\w*(SECRET|PASSWORD|TOKEN|PRIVATE|KEY)\w*['\"]?\]?\s*:\s*JSON\.stringify", s):
            m = re.search(r"\w*(SECRET|PASSWORD|TOKEN|PRIVATE_KEY|API_?KEY)\w*", s)
            if m and "JSON.stringify" in s:
                say("BLD-03", rel, i, s, "the value is copied into the page", [m[0]])
        if re.search(r"allowedHosts\s*:\s*(true|['\"]all['\"])|disableHostCheck\s*:\s*true|host\s*:\s*['\"]0\.0\.0\.0['\"]", s):
            say("NET-04", rel, i, s, "development server open to the network")


def eslintrc(rel, t, say, info, names, units):
    for i, s in enumerate(t.split("\n"), 1):
        m = re.search(r"['\"](no-eval|no-implied-eval|no-new-func|security/[\w-]+|react/no-danger|no-unsanitized/\w+|@typescript-eslint/no-floating-promises|@typescript-eslint/no-explicit-any|eqeqeq|no-script-url)['\"]\s*:\s*['\"\[]*\s*(off|0)\b", s)
        if m:
            say("BLD-05", rel, i, s, f"{m[1]} is off", [m[1]])


def bundle(rel, source, say, names):
    """A minified or bundled file: only its age, its secrets and whether its source is there."""
    head = source[:3000]
    if KEYLIKE.search(source):
        m = KEYLIKE.search(source)
        say("SEC-01", rel, source.count("\n", 0, m.start()) + 1, "<hidden>", "a key in a bundled file")
    if re.search(r"sourceMappingURL=data:|sourceMappingURL=\S+\.map", source[-3000:]):
        m = re.search(r"sourceMappingURL=(\S{0,60})", source[-3000:])
        if m[1].startswith("data:") or rel.rsplit("/", 1)[0] + "/" + m[1] in names or m[1] in names:
            say("BLD-01", rel, source.count("\n") + 1, "sourceMappingURL=" + m[1][:40], "the map lies beside the file")
    known = any(re.search(rx, head) for rx, _ in deps.BANNERS) or re.search(r"/\*!|@license|@preserve|v\d+\.\d+", head[:800])
    stem = re.sub(r"[.-]min(?=\.)|\.bundle(?=\.)", "", rel)
    if not known and stem not in names and not re.search(r"(^|/)(dist|build|out|public/build|_next|assets)/", rel):
        say("BLD-06", rel, 1, rel, "nobody can say what it is or how it was made")
    inner = {name: next(g for g in m.groups() if g) for rx, name in deps.BANNERS for m in [re.search(rx, source)] if m and any(m.groups())}
    dates, day = deps.load_dates(), __import__("datetime").date.today().isoformat()
    for name, v in inner.items():
        why = old_library(name, v, dates, day)
        if why:
            say("BLD-07" if deps.from_address(rel) is None and not any(re.search(rx, head) for rx, n in deps.BANNERS if n == name) else "OLD-04", rel, 1, f"{name} {v}", why, [name])


FIXED = {"jquery": ("3.5.0", "CVE-2020-11022 and older ones"), "jquery-ui": ("1.13.2", "CVE-2022-31160 and older ones"), "bootstrap": ("3.4.1", "CVE-2019-8331 and older ones"), "handlebars": ("4.7.7", "CVE-2021-23369 and older ones"), "lodash": ("4.17.21", "CVE-2021-23337 and older ones"), "underscore": ("1.13.0", "CVE-2021-23358"), "moment": ("2.29.4", "CVE-2022-31129 and older ones"), "dompurify": ("3.2.4", "CVE-2025-26791 and older ones"), "axios": ("1.8.2", "CVE-2025-27152 and older ones")}
DEAD = {"angular": "AngularJS, ended 2021", "prototype": "ended", "mootools": "ended", "yui": "ended 2014", "extjs": "old line", "scriptaculous": "ended", "dojo": None, "zepto": "ended", "raphael": None, "knockout": None, "backbone": None}


def old_library(name, v, dates, day):
    if name in FIXED and deps.number(v) < deps.number(FIXED[name][0]):
        return f"known weaknesses: {FIXED[name][1]}; fixed in {FIXED[name][0]}"
    if name == "angular" and deps.number(v)[0] < 2 or name != "angular" and DEAD.get(name):
        return DEAD[name]
    p = deps.PRODUCT.get(name)
    c = deps.cycle(p, v, dates) if p else None
    if c and deps.ended(c[1], day):
        return f"{name} {c[0]}: support ended" + (f" {c[1]}" if c[1] != "ended" else "")
    return None


# ---------------------------------------------------------------- pages
def markup(rel, t, say, info, names, units):
    at = lambda m: t.count("\n", 0, m.start()) + 1
    for m in re.finditer(r"<a\b[^>]*target\s*=\s*[\"']_blank[\"'][^>]*>", t, re.I):
        if re.search(r"rel\s*=\s*[\"'][^\"']*\bopener\b", m[0], re.I) and "noopener" not in m[0]:
            say("BRW-04", rel, at(m), m[0][:120])
    for m in re.finditer(r"<script\b[^>]*src\s*=\s*[\"']((?:https?:)?//[^\"']+)[\"'][^>]*>", t, re.I):
        if m[1].startswith("http://"):
            say("NET-07", rel, at(m), m[0][:160], "a script over http")
        elif "integrity" not in m[0]:
            say("BRW-05", rel, at(m), m[0][:160])
    for m in re.finditer(r"<iframe\b[^>]*sandbox\s*=\s*[\"']([^\"']*)[\"']", t, re.I):
        if "allow-scripts" in m[1] and "allow-same-origin" in m[1]:
            say("BRW-10", rel, at(m), m[0][:160])
    for m in re.finditer(r"<meta\b[^>]*http-equiv\s*=\s*[\"']Content-Security-Policy[\"'][^>]*content\s*=\s*\"([^\"]*)\"", t, re.I):
        why = weak_csp(m[1])
        if why:
            say("BRW-06", rel, at(m), m[0][:160], why)
    for m in re.finditer(r"<%-\s*(?!include)[^%]*%>|(?<!\{)\{\{\{\s*[^}>][^}]*\}\}\}|\{\{[^}]*\|\s*safe\b[^}]*\}\}|\{@html\s+[^}]+\}|\bv-html\s*=\s*\"[^\"]+\"|<!=|^\s*\w*!=\s", t, re.M):
        s = m[0].strip()
        if re.search(r"saniti|escape|purify|JSON\.stringify|markdown|body\b\s*\}\}\}|content_for", s, re.I) or s.startswith("<!=") or re.match(r"\w*!=", s) and not rel.endswith((".pug", ".jade")):
            continue
        say("DOM-03" if "v-html" in s or "@html" in s else "DOM-05", rel, at(m), s[:120])
    for m in re.finditer(r"<!--\[if\s+(lt|lte|gt|gte|IE|!IE)[^\]]*\]>|<script[^>]+language\s*=\s*[\"']?vbscript|<object[^>]+classid\s*=", t, re.I):
        say("OLD-03", rel, at(m), m[0][:120], "only Internet Explorer reads this")
        break
    if rel.lower().endswith((".hta", ".wsf", ".wsh")):
        say("OLD-08", rel, 1, rel, "HTML application or script host")
    for m in re.finditer(r"<(embed|object)\b[^>]*(\.swf|application/x-shockwave|x-java-applet)", t, re.I):
        say("OLD-06", rel, at(m), m[0][:120], "Flash or an applet")
        break
    if re.search(r"<applet\b", t, re.I):
        say("OLD-06", rel, t[:t.lower().find("<applet")].count("\n") + 1, "<applet", "applets do not run in any browser")


def pug(rel, t, say, info, names, units):
    for m in re.finditer(r"^\s*[\w.#()'\"=\s-]*!=\s*(?!include)(.+)$|!\{([^}]+)\}", t, re.M):
        if not re.search(r"saniti|escape|purify|JSON\.stringify|markdown", m[0], re.I):
            say("DOM-05", rel, t.count("\n", 0, m.start()) + 1 + (m[0][:len(m[0]) - len(m[0].lstrip())].count("\n")), m[0].strip()[:120])


# ---------------------------------------------------------------- containers, services, clouds
def docker(rel, t, say, info, names, units):
    if not re.search(r"\b(node|npm|yarn|pnpm|deno|bun)\b", t):
        return
    lines = t.split("\n")
    last_user = None
    dates, day = deps.load_dates(), __import__("datetime").date.today().isoformat()
    for i, s in enumerate(lines, 1):
        if re.match(r"\s*USER\s+", s):
            last_user = s
        m = re.match(r"\s*FROM\s+(?:--\S+\s+)?(\S*?/)?(node|nodered/node-red)(?::v?([\w.-]*))?(\s|$)", s, re.I)
        if m and m[2].lower() == "node":
            v = m[3] or "latest"
            c = deps.cycle("nodejs", v, dates) if re.match(r"\d", v) else None
            if c and deps.ended(c[1], day):
                say("BLD-02", rel, i, s, f"Node.js {c[0]}: support ended {c[1]}")
            elif v in ("latest", "lts", "current"):
                say("BLD-04", rel, i, s, "the image can change any day")
        if re.match(r"\s*(ARG|ENV)\s+\w*(SECRET|PASSWORD|TOKEN|PRIVATE|API_?KEY)\w*", s, re.I):
            m = re.match(r"\s*(ARG|ENV)\s+(\w+)", s)
            say("BLD-03", rel, i, re.sub(r"=.*", "=<hidden>", s), "it stays in the image", [m[2]])
        if re.match(r"\s*(COPY|ADD)\s+(--\S+\s+)*\.\s+", s) and not re.search(r"--from", s):
            folder = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
            if folder + ".dockerignore" not in names and ".dockerignore" not in names:
                say("BLD-03", rel, i, s, "there is no .dockerignore, so .env and .git go into the image")
        if ROUTE.search(s):
            say("BLD-04", rel, i, s, "a script from the network is run")
        if re.search(r"npm\s+(install|i)\b(?!.*-g)", s) and not re.search(r"npm\s+ci", s) and re.match(r"\s*RUN", s):
            say("PKG-03", rel, i, s, "npm install can take other versions than the lock file: npm ci")
        m = re.match(r"\s*(CMD|ENTRYPOINT|ENV)\s+(.*)", s)
        if m:
            v = re.sub(r"[\[\]\",]", " ", m[2])
            command(v, rel, i, s, say)
            if re.search(r"\b(nodemon|ts-node|next dev|vite\s*$|webpack-dev-server|npm run dev|yarn dev)\b", v):
                say("RUN-05", rel, i, s, "a development server in the image")
    if last_user is None or re.search(r"USER\s+(root|0)\b", last_user):
        i = next((k for k, s in enumerate(lines, 1) if re.match(r"\s*(CMD|ENTRYPOINT)", s)), 1)
        say("BLD-02", rel, i, lines[i - 1], "it runs as root")


def workflow(rel, t, say, info, names, units):
    if not re.search(r"\b(npm|yarn|pnpm|node|deno|bun)\b", t):
        return
    for i, s in enumerate(t.split("\n"), 1):
        if ROUTE.search(s):
            say("BLD-04", rel, i, s, "a script from the network is run")
        m = re.search(r"\bnpx\s+(-y\s+|--yes\s+)?((?:@[\w.-]+/)?[\w.-]+)(@[\w.-]+)?", s)
        if m and not m[3] and info.version(m[2]) is None:
            say("BLD-04", rel, i, s, f"npx {m[2]} without a version", [m[2]])
        if re.search(r"NODE_AUTH_TOKEN|NPM_TOKEN", s) and re.search(r"npm\s+publish|yarn\s+publish|semantic-release|changeset", t):
            say("PKG-11", rel, i, s, "a long-lived token can be stolen and used from anywhere")
            break
    m = re.search(r"npm\s+publish(?![^\n]*--provenance)[^\n]*", t)
    if m and "id-token: write" not in t:
        say("PKG-11", rel, t.count("\n", 0, m.start()) + 1, m[0], "published without provenance")
    m = re.search(r"npm\s+(install|i)\s*(\n|$|&&)", t)
    if m and "npm ci" not in t:
        say("PKG-03", rel, t.count("\n", 0, m.start()) + 1, m[0], "npm install can take other versions than the lock file: npm ci")


def service(rel, t, say, info, names, units):
    if not re.search(r"\b(node|npm|pm2|deno|bun|node-red)\b", t):
        return
    lines = t.split("\n")
    i = next((k for k, s in enumerate(lines, 1) if s.strip().startswith("ExecStart")), 1)
    command(lines[i - 1], rel, i, lines[i - 1], say)
    if not re.search(r"^\s*(User|DynamicUser)\s*=\s*(?!root)", t, re.M):
        say("RUN-03", rel, i, lines[i - 1], "no User=, so it runs as root")
    if not re.search(r"^\s*Restart\s*=\s*(always|on-failure)", t, re.M) or not re.search(r"MemoryMax|MemoryLimit|max-old-space-size|WatchdogSec", t):
        say("RUN-04", rel, i, lines[i - 1], "Restart is missing" if not re.search(r"^\s*Restart\s*=", t, re.M) else "no memory limit and no watchdog")
    for k, s in enumerate(lines, 1):
        if re.match(r"\s*Environment\s*=", s):
            command(s, rel, k, s, say)
            if re.search(r"(SECRET|PASSWORD|TOKEN|API_?KEY)\w*=\S{6,}", s):
                say("SEC-03", rel, k, re.sub(r"(=)[^=\s]+$", r"\1<hidden>", s), "a secret in the unit file")


def compose(rel, t, say, info, names, units):
    if not re.search(r"\b(node|npm|node-red|deno|bun)\b", t):
        return
    for i, s in enumerate(t.split("\n"), 1):
        if re.search(r"command\s*:|entrypoint\s*:|NODE_OPTIONS|NODE_TLS_REJECT", s):
            command(re.sub(r":\s*", "=", s) if "NODE_TLS" in s else s, rel, i, s, say)
        if re.search(r"NODE_ENV\s*[:=]\s*['\"]?development", s) and re.search(r"prod", rel, re.I):
            say("FRM-10", rel, i, s, "development in production")


def cloud(rel, t, say, info, names, units):
    if not re.search(r"nodejs|serverless|lambda|function|worker|AWS::|azurerm|google_cloud", t, re.I):
        return
    for i, s in enumerate(t.split("\n"), 1):
        if re.search(r"AuthType\s*:\s*['\"]?NONE|authorization_type\s*=\s*\"NONE\"|AuthorizationType\s*:\s*['\"]?NONE|allUsers|\"authLevel\"\s*:\s*\"anonymous\"|authLevel\s*:\s*['\"]anonymous|--allow-unauthenticated", s):
            say("CLD-01", rel, i, s)
        if re.search(r"^\s*-?\s*['\"]?(Action|Resource|actions|resources)['\"]?\s*[:=]\s*\[?\s*['\"]\*['\"]", s) or re.search(r"^\s*-\s*['\"]\*['\"]\s*$", s) and re.search(r"(Action|Resource)\s*:\s*$", "\n".join(t.split("\n")[max(0, i - 3):i - 1]), re.M):
            say("CLD-02", rel, i, s)


def azure_function(rel, t, say, info, names, units):
    j = deps.loads(t)
    for b in j.get("bindings", []) if isinstance(j, dict) else ():
        if isinstance(b, dict) and b.get("type") == "httpTrigger" and b.get("authLevel") == "anonymous":
            say("CLD-01", rel, deps.line_of(t, "authLevel"), '"authLevel": "anonymous"')


# ---------------------------------------------------------------- extensions, Electron, phone apps, native code
def manifest(rel, t, say, info, names, units):
    j = deps.loads(t)
    if not isinstance(j, dict):
        return
    if "manifest_version" in j:
        line = lambda w: deps.line_of(t, w)
        row = lambda w: t.split("\n")[line(w) - 1]
        ask = [x for k in ("permissions", "host_permissions", "optional_permissions") for x in (j.get(k) or []) if isinstance(x, str)]
        wide = [x for x in ask if x in ("<all_urls>", "debugger", "nativeMessaging", "webRequestBlocking", "proxy", "management", "cookies") or re.match(r"(\*|https?)://\*/", x)]
        if wide:
            say("EXT-01", rel, line(f'"{wide[0]}"'), row(f'"{wide[0]}"'), ", ".join(wide[:5]), wide[:3])
        csp = j.get("content_security_policy")
        c = json.dumps(csp) if csp else ""
        if j["manifest_version"] == 2:
            say("EXT-04", rel, line("manifest_version"), row("manifest_version"), "browsers no longer run version 2")
        if "unsafe-eval" in c or re.search(r"https?://", c):
            say("EXT-04", rel, line("content_security_policy"), row("content_security_policy"), "code from outside or from text")
        e = j.get("externally_connectable")
        if isinstance(e, dict) and any(re.match(r"(\*|https?)://\*", x) for x in e.get("matches", []) if isinstance(x, str)):
            say("EXT-02", rel, line("externally_connectable"), row("externally_connectable"), "every page can send messages")
    elif "mver" in j or "control" in j and "types" in j and "contracts" in json.dumps(j)[:3000]:
        pass


def electron_build(rel, t, b, say):
    s = json.dumps(b)
    if re.search(r'"publish"', s) and re.search(r"http://", s) or re.search(r'"verifyUpdateCodeSignature"\s*:\s*false', s):
        w = "verifyUpdateCodeSignature" if "verifyUpdateCodeSignature" in s else "publish"
        say("ELE-06", rel, deps.line_of(t, w), w, "over http" if w == "publish" else "the signature is not checked")
    if "electronFuses" not in s and "afterPack" not in s:
        say("ELE-08", rel, deps.line_of(t, '"build"'), '"build"', "the fuses are left as they are")


def builder_yml(rel, t, say, info, names, units):
    m = re.search(r"verifyUpdateCodeSignature\s*:\s*false|^\s*url\s*:\s*['\"]?http://\S+", t, re.M)
    if m:
        say("ELE-06", rel, t.count("\n", 0, m.start()) + 1, m[0], "the signature is not checked" if "verify" in m[0] else "over http")
    if "electronFuses" not in t and "afterPack" not in t and re.search(r"appId", t):
        say("ELE-08", rel, 1, rel, "the fuses are left as they are")


def appjson(rel, t, say, info, names, units):
    j = deps.loads(t)
    e = j.get("expo") if isinstance(j, dict) else None
    if isinstance(e, dict) and isinstance(e.get("updates"), dict) and e["updates"].get("url") and "codeSigningCertificate" not in e["updates"]:
        say("MOB-04", rel, deps.line_of(t, '"updates"'), '"updates"', "updates come without a signature")
    if isinstance(j, dict) and "codepush" in t.lower() and "publicKey" not in t:
        say("MOB-04", rel, deps.line_of(t.lower(), "codepush"), "codepush", "updates come without a signature")


def gyp(rel, t, say, info, names, units):
    say("NAT-01", rel, 1, rel, "C or C++ is built into this program", ["binding.gyp"])


def engine_c(rel, t, say, info, names, units):
    """Small engines that lie in the source of a device."""
    for rx, name in ((r"#define\s+DUK_VERSION\s+(\d+)L?", "Duktape"), (r"#define\s+JERRY_API_MAJOR_VERSION\s+(\d+)", "JerryScript"), (r"#define\s+MJS_VERSION\s+\"([\d.]+)", "mJS"), (r"#define\s+JS_VERSION_(?:MAJOR)\s+(\d+)", "MuJS"), (r"#define\s+CONFIG_VERSION\s+\"([\d-]+)\"", "QuickJS"), (r"IOTJS_VERSION", "IoT.js"), (r"#define\s+ELK_VERSION\s+\"([\d.]+)", "Elk")):
        m = re.search(rx, t)
        if m:
            v = m[1] if m.groups() else ""
            if name == "Duktape":
                v = f"{int(v) // 10000}.{int(v) // 100 % 100}.{int(v) % 100}"
            say("EMB-05", rel, t.count("\n", 0, m.start()) + 1, m[0], f"{name} {v}: look up its weaknesses; it is C code", [name])


def shelly(rel, t, say, info, names, units):
    if re.search(r'"(auth_en|enable_control|rpc)"', t) and re.search(r'"auth_en"\s*:\s*false', t):
        say("EMB-01", rel, deps.line_of(t, "auth_en"), '"auth_en": false', "the device has no password")


# ---------------------------------------------------------------- Node-RED
def red_settings(u, say):
    look = u.look
    o = value(look.exports.get("default")) if look.exports.get("default") is not None and hasattr(look.exports.get("default"), "k") else None
    if o is None or o.k != "Obj":
        return
    lines = u.lines

    def tell(rule, n, note=""):
        say(rule, u.file, n.line, lines[n.line - 1], note)
    top = o
    admin = prop(o, "adminAuth")
    off = prop(o, "httpAdminRoot")
    closed = off is not None and fixed(off) is False
    if admin is None and not closed:
        tell("RED-01", top, "adminAuth is missing")
    elif admin is not None:
        t = u.text_of(admin)
        if re.search(r"default\s*:\s*\{[^}]*permissions\s*:\s*['\"]\*", t):
            tell("RED-01", admin, "everybody without a login may do everything")
        for p in walk(admin, "Prop"):
            if p.key == "password" and text(p.value) is not None and not re.match(r"\$2[aby]\$", text(p.value)):
                say("ACC-11", u.file, p.line, "password: <hidden>", "the password is not hashed")
    if prop(o, "httpNodeAuth") is None and prop(o, "httpNodeMiddleware") is None and fixed(prop(o, "httpNodeRoot")) is not False:
        tell("RED-02", top, "httpNodeAuth is missing")
    c = prop(o, "credentialSecret")
    if c is not None and (fixed(c) is False or text(c) is not None):
        say("RED-03", u.file, c.line, "credentialSecret: " + ("false" if fixed(c) is False else "<hidden>"), "credentials are stored in clear" if fixed(c) is False else "the key stands in the settings")
    e = prop(o, "functionExternalModules")
    if e is not None and fixed(e) is True:
        tell("RED-05", e, "function nodes may load every module")
    g = value(prop(o, "functionGlobalContext")) if prop(o, "functionGlobalContext") is not None else None
    if g is not None and g.k == "Obj":
        for p in g.props:
            if p.k == "Prop" and p.value is not None and re.match(r"(fs|child_process|os|process|vm|net|require)\b", look.cname(p.value) or ""):
                tell("RED-05", p, look.cname(p.value))
    x = value(prop(o, "externalModules")) if prop(o, "externalModules") is not None else None
    pal = value(prop(x, "palette")) if x is not None and prop(x, "palette") is not None else None
    if pal is None or fixed(prop(pal, "allowInstall")) is not False and prop(pal, "allowList") is None:
        th = value(prop(value(prop(o, "editorTheme")) or o, "palette")) if prop(o, "editorTheme") is not None else None
        if not (th is not None and fixed(prop(th, "editable")) is False):
            tell("RED-12", pal if pal is not None else top, "everybody with the editor can install nodes")
    if prop(o, "functionTimeout") is None or fixed(prop(o, "functionTimeout")) == 0:
        tell("RED-14", prop(o, "functionTimeout") if prop(o, "functionTimeout") is not None else top, "functionTimeout is not set")
    h = prop(o, "uiHost")
    if prop(o, "https") is None and (h is None or text(h) in ("0.0.0.0", "::")) and not closed:
        tell("NET-04", h if h is not None else top, "the editor listens on every interface, without TLS")
    if dotted(top) and False:
        pass


def red_flow(rel, nodes, source, say):
    byid = {n["id"]: n for n in nodes if isinstance(n, dict) and "id" in n}

    def line(n):
        i = source.find(f'"{n.get("id")}"')
        return source.count("\n", 0, i) + 1 if i >= 0 else 1

    def tell(rule, n, note):
        nm = n.get("name") or n.get("type")
        say(rule, rel, line(n), f"{n.get('type')} {nm}", note, [str(nm)])
    equipment = re.compile(r"modbus|s7 out|^s7|opcua|opc-?ua|plc|bacnet|gpio|serial|relay|dashboard-write|pigpiod|ads|knx|coil", re.I)

    def next_of(n, deep=0, seen=None):
        seen = seen if seen is not None else set()
        for wires in n.get("wires", []) or []:
            for w in wires or []:
                if w in byid and w not in seen and deep < 8:
                    seen.add(w)
                    yield byid[w]
                    yield from next_of(byid[w], deep + 1, seen)
    for n in nodes:
        if not isinstance(n, dict) or n.get("d") is True:
            continue
        t = n.get("type", "")
        if t == "exec" and (n.get("addpay") not in (False, "", None) or not n.get("command")):
            tell("RED-04", n, f"{n.get('addpay') if isinstance(n.get('addpay'), str) and n.get('addpay') else 'payload'} is added to {n.get('command') or 'an empty command'!r}")
        elif t == "template" and re.search(r"\{\{\{|\{\{&", n.get("template", "")) and n.get("syntax", "mustache") == "mustache":
            tell("RED-06", n, "{{{ }}} does not escape")
        elif t in ("file", "file in") and (not n.get("filename") or n.get("filenameType") == "msg") or t == "http request" and (not n.get("url") or "{{" in str(n.get("url"))) or t in ("mysql", "postgresql", "sqlite", "MSSQL") and re.search(r"\{\{\{", str(n.get("query", ""))) or t in ("postgresql",) and False:
            tell("RED-07", n, "it is taken from the message")
        elif t == "sqlite" and n.get("sqlquery") == "msg.topic" or t == "mysql" and "topic" not in n and False:
            tell("RED-07", n, "the whole query is taken from msg.topic")
        elif t == "inject" and n.get("once") is True:
            to = next((x for x in next_of(n) if equipment.search(x.get("type", "")) and re.search(r"write|out|set|coil|output", x.get("type", ""), re.I)), None)
            if to is not None:
                tell("RED-11", n, f"it reaches {to.get('name') or to.get('type')}")
        elif t == "mqtt-broker" and not n.get("usetls"):
            tell("RED-13", n, "no TLS")
        elif t in ("OpcUa-Endpoint", "opcua-endpoint") and str(n.get("secmode", n.get("securityMode", "None"))).lower() == "none":
            tell("RED-13", n, "security None")
        elif t in ("http request",) and str(n.get("url", "")).startswith("http://") and not re.match(r"http://(localhost|127\.)", str(n.get("url"))):
            tell("RED-13", n, "over http")
        elif t == "websocket-listener" and False:
            pass
        elif t == "tls-config" and n.get("verifyservercert") is False:
            say("TLS-01", rel, line(n), f"tls-config {n.get('name', '')}", "the certificate is not checked")
        elif t == "http in" and False:
            pass
    unsafe = re.compile(r"writ|modbus-write|s7 out|coil", re.I)
    for n in nodes:
        if isinstance(n, dict) and unsafe.search(str(n.get("type", ""))) and re.search(r"safety|e-?stop|interlock|bypass|inhibit|override|\besd\b|\bsis\b|trip", str(n.get("name", "")) + str(n.get("variable", "")) + str(n.get("tag", "")), re.I):
            tell("SAF-04", n, "a flow writes to something with a safety name")


# ---------------------------------------------------------------- packages in use
def packages(root, info, names, units, say):
    if not info.packages:
        return
    listed = {}
    for rel, j in info.packages:
        folder = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
        d = {p: set(j.get(p) or {}) if isinstance(j.get(p), dict) else set() for p in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")}
        listed[folder] = (d, j.get("name"))
    own = {v[1] for v in listed.values()}
    done = set()
    for u in units:
        if u.host is not None or re.search(r"(^|/)(tests?|__tests__|spec|e2e|examples?|docs?|scripts|\.storybook|cypress|benchmarks?)/|\.(test|spec|stories|config)\.|(^|/)[\w.-]*(config|rc|setup|gulpfile|gruntfile|karma|jest|webpack|vite|rollup)[\w.-]*\.[cm]?[jt]s$|\.d\.ts$", u.path, re.I):
            continue
        near = max((f for f in listed if u.path.startswith(f)), key=len, default=None)
        if near is None:
            continue
        have = [listed[f] for f in listed if u.path.startswith(f)]
        good = set().union(*(h[0]["dependencies"] | h[0]["peerDependencies"] | h[0]["optionalDependencies"] for h in have))
        dev = set().union(*(h[0]["devDependencies"] for h in have))
        for n in walk(u.tree, "Import", "Call"):
            if n.k == "Import":
                s = n.source if not n.type_only and (n.names or "import type" not in u.text_of(n)) else None
            else:
                s = n.args[0].v if n.f.k == "Id" and n.f.name == "require" and n.args and n.args[0].k == "Str" else None
            if n.k == "Call" and caught(n):
                continue                                      # an optional package
            if not s or s[0] in ".~#/$" or ":" in s or s.startswith("@/"):
                continue
            p = "/".join(s.split("/")[:2]) if s.startswith("@") else s.split("/")[0]
            if p in BUILTIN or p in good or p in own or (near, p) in done or p in ("electron", "vscode", "virtual", "src", "app", "k6", "RED"):
                continue
            done.add((near, p))
            if p in dev:
                if re.search(r"electron|webpack|vite|next|react|angular|svelte|rollup|parcel|esbuild|tsup", " ".join(dev)):
                    continue                                  # the bundler puts it into the product
                say("PKG-12", u.file, n.line, u.lines[n.line - 1], f"{p} stands under devDependencies only", [p])
            elif not re.search(r"@types/" + re.escape(p), " ".join(dev)) and good | dev and not (u.kind == "ts" and has_paths(info)):
                say("PKG-12", u.file, n.line, u.lines[n.line - 1], f"{p} is not in package.json", [p])
    scopes = {}
    for rel, j in info.packages:
        for part in ("dependencies", "devDependencies"):
            for k, v in (j.get(part) or {}).items() if isinstance(j.get(part), dict) else ():
                if re.search(r"(^|[-/])(internal|intern|private|corp|inhouse|in-house)([-/]|$)", k) and not k.startswith("@") and not str(v).startswith(("file:", "link:", "workspace:", "git", "http")):
                    scopes.setdefault((rel, k), v)
    for (rel, k), v in scopes.items():
        t = deps.text_of(os.path.join(root, rel))
        say("PKG-06", rel, deps.line_of(t, f'"{k}"'), f'"{k}": "{v}"', "a private name without a scope", [k])
    for rel, j in info.packages:
        for k, v in {**(j.get("dependencies") or {}), **(j.get("devDependencies") or {})}.items() if isinstance(j.get("dependencies") or {}, dict) else ():
            if k == "electron":
                dates, day = deps.load_dates(), __import__("datetime").date.today().isoformat()
                c = deps.cycle("electron", v, dates)
                if c and deps.ended(c[1], day):
                    t = deps.text_of(os.path.join(root, rel))
                    say("ELE-07", rel, deps.line_of(t, '"electron"'), f'"electron": "{v}"', f"Electron {c[0]}: support ended {c[1]}", ["electron"])


def has_paths(info):
    if not hasattr(info, "paths_"):
        info.paths_ = False
        for path in deps.walk(info.base):
            if re.match(r"tsconfig.*\.json$", os.path.basename(path)):
                t = deps.text_of(path)
                info.paths_ = info.paths_ or '"paths"' in t or '"baseUrl"' in t
    return info.paths_


def libraries(base, facts, say, today):
    """Old packages, runtimes and frameworks. With facts from deps.py also what the vulnerability service knows."""
    items = (facts or {}).get("libraries") or deps.find(base)
    dates, day = deps.load_dates(), (today or __import__("datetime").date.today()).isoformat()
    if facts and facts.get("dates"):
        dates = dict(dates, **facts["dates"])
    seen = set()
    for x in items:
        key = (x["name"], x["version"], x["file"])
        if key in seen:
            continue
        seen.add(key)
        code = f"{x['name']} {x['version']}"
        page = x["how"] in ("script in a page", "copied file")
        if x.get("harmful") or deps.exact(x["version"]) in deps.HARMFUL.get(x["name"], ()) and x["how"] == "lock file":
            say("PKG-08", x["file"], x["line"], code, f"known as harmful: {x.get('harmful') or 'this version carried harmful code'}; replace every secret of the machines that installed it", [x["name"]])
            continue
        if x.get("vulnerabilities"):
            v = x["vulnerabilities"]
            say("PKG-01" if not page else "OLD-04", x["file"], x["line"], code, f"{', '.join(v[:8])}{' ...' if len(v) > 8 else ''}" + (f"; fixed in {x['fixed_in']}" if x.get("fixed_in") else ""), [x["name"]])
            continue
        if page:
            why = old_library(x["name"], x["version"], dates, day)
            if why:
                say("OLD-04", x["file"], x["line"], code, why, [x["name"]])
            continue
        p = deps.PRODUCT.get(x["name"])
        c = deps.cycle(p, x["version"], dates) if p else None
        if x["name"] == "node":
            if c and deps.ended(c[1], day) and x["how"] != "image" and not re.search(r">=|\*", x["version"]):
                say("OLD-01", x["file"], x["line"], code, f"Node.js {c[0]}: support ended" + (f" {c[1]}" if c[1] != "ended" else ""), ["node"])
        elif c and deps.ended(c[1], day) and x["name"] != "electron" and (x.get("direct") or not any(y["name"] == x["name"] and y.get("direct") for y in items)):
            if x["name"] == "react-dom" and any(y["name"] == "react" for y in items):
                continue
            say("OLD-07", x["file"], x["line"], code, f"{p} {c[0]}: support ended" + (f" {c[1]}" if c[1] != "ended" else ""), [x["name"]])
        elif x.get("direct"):
            if x["name"] in deps.ENDED:
                say("PKG-02", x["file"], x["line"], code, deps.ENDED[x["name"]], [x["name"]])
            elif x["name"] in deps.OLDER and re.search(r"\d", x["version"]) and deps.number(re.search(r"\d[\w.]*", x["version"])[0])[0] < deps.OLDER[x["name"]][0]:
                say("PKG-02", x["file"], x["line"], code, f"this version is no longer supported: {deps.OLDER[x['name']][1]}", [x["name"]])
            if x["how"] == "bower":
                say("OLD-07", x["file"], x["line"], code, "Bower: npm", [x["name"]])


READERS = [(r"^package\.json$", package), (r"^(package-lock|npm-shrinkwrap)\.json$", lock), (r"^yarn\.lock$", yarnlock), (r"^\.npmrc$|^\.yarnrc(\.yml)?$", npmrc), (r"^\.env(\.[\w.-]+)?$", envfile), (r"\.(pem|key|ppk)$|^id_(rsa|dsa|ecdsa|ed25519)$", keyfile), (r"^tsconfig[\w.-]*\.json$|^jsconfig\.json$", tsconfig), (r"^(webpack|vite|rollup|next|nuxt|vue|craco|esbuild|parcel|angular|svelte|astro|rspack)[\w.-]*\.(config\.)?[cm]?[jt]s(on)?$", bundler),
           (r"^\.eslintrc|^eslint\.config\.", eslintrc), (r"\.(html?|xhtml|hta|vue|svelte|ejs|hbs|handlebars|mustache|njk|asp|jsp|php|cshtml|astro|wsf)$", markup), (r"\.(pug|jade)$", pug), (r"^(dockerfile|containerfile)|\.dockerfile$", docker), (r"(^|/)\.github/workflows/[^/]+\.ya?ml$|(^|/)(\.gitlab-ci|azure-pipelines|bitbucket-pipelines)\.yml$|(^|/)\.circleci/config\.yml$", workflow), (r"\.service$", service),
           (r"^(docker-)?compose[\w.-]*\.ya?ml$", compose), (r"^(serverless|template|sam|cloudformation)[\w.-]*\.(ya?ml|json)$|\.tf$", cloud), (r"^function\.json$", azure_function), (r"^manifest\.json$", manifest), (r"^electron-builder\.(ya?ml)$", builder_yml), (r"^app\.json$", appjson), (r"^binding\.gyp$", gyp), (r"^(duktape|duk_config|jerryscript(-core)?|jerryscript-types|mjs|mujs|jsi|quickjs|elk|iotjs_def)\.[ch]$|^quickjs.*\.h$", engine_c), (r"shelly.*\.json$", shelly)]
