"""Everything beside the Go source: go.mod, vendor folder, build scripts, pipelines, containers, services, settings and compiled programs."""
import datetime as dt
import os
import re

import binaries
import deps
from checks_sec import KEYLIKE, in_link, real_secret
from golook import is_example, nodes

SKIP = deps.SKIP | {"vendor", "bower_components"}
SCRIPT = (".sh", ".bash", ".mk", ".yml", ".yaml", ".ps1", ".bat", ".cmd", ".toml", ".service", ".env", ".json", ".ini", ".conf", ".cfg", ".properties", ".dockerfile")
NAMES = ("makefile", "gnumakefile", "dockerfile", "containerfile", "jenkinsfile", "justfile", "taskfile", ".env", "go.mod", "go.work", "go.sum", ".goreleaser.yml", ".goreleaser.yaml", ".golangci.yml", ".golangci.yaml")
SECRET = re.compile(r"(?i)(pass(word|wd|phrase|code)?|pwd|secret(_?key)?|api_?key|access_?key|private_?key|shared_?key|client_?secret|token|psk|community)$")
EMPTY = re.compile(r"(?i)^$|^(null|none|nil|true|false|xxx+|\*+|<.*>|\$\{?.*|\{\{.*\}\}|__\w+__|%.*%|your[-_ ].*|change.*|enter.*|set in .*|todo|\.+|\[.*\]?|example.*|dummy|test|password|secret|token|admin0|\d{1,3}|env:.*|/.*|file:.*|vault:.*|arn:.*)$")
PRIVATE = re.compile(r"(?i)\.(local|internal|lan|corp|intra|intranet|home)$|^(git|gitlab|gitea|bitbucket|stash|svn|code)\.(?!(com|org|io|net|dev)$)[\w-]+\.\w+")


class Out:
    """Findings outside of the Go files, one for each check, file, line and note."""

    def __init__(self):
        self.items, self.seen, self.more = [], {}, {}

    def add(self, rule, file, line, code, note="", names=(), once=None):
        key = (rule, file, once if once is not None else line)
        if key in self.seen:
            old = self.seen[key]
            if once == "pseudo":
                self.more[key] = self.more.get(key, 0) + 1
                old["note"] = re.sub(r"( and \d+ more)?$", f" and {self.more[key]} more", old["note"], count=1)
                return
            if note and note not in old["note"] and len(old["note"]) < 300:
                old["note"] = old["note"] + "; " + note if old["note"] else note
            return
        if rule.startswith("SEC-"):
            code = re.sub(r'(?i)((?:pass\w*|pwd|secret|token|key|psk|community|value)[\w.:-]*["\']?\s*[=:>]\s*)("[^"]*"|\'[^\']*\'|[^\s,]+)', r"\1<hidden>", code)
            code = re.sub(r"(://[^\s:/@]*:)[^\s@]+@", r"\1<hidden>@", KEYLIKE.sub("<hidden>", code))
        f = {"rule": "GO-" + rule, "file": file, "line": line, "code": code.strip()[:300], "note": note[:400], "names": sorted({n for n in names if n})[:8]}
        self.seen[key] = f
        self.items.append(f)


def lines(text, pattern, flags=0):
    row = None
    for m in re.finditer(pattern, text, flags):
        row = row if row is not None else text.split("\n")
        n = text.count("\n", 0, m.start()) + 1
        yield m, n, row[n - 1] if n <= len(row) else ""


def beside_test(rel):
    return re.search(r"(^|/)(testdata|tests?|e2e|fixtures?|mocks?)/|(^|[/_.-])test[_.-]|_test\.", rel, re.I) is not None


def run(base, units, facts=None, today=None):
    out = Out()
    files, folders = [], set()
    if os.path.isfile(base):
        files = [base]
        base = os.path.dirname(base)
    else:
        for b, dirs, fs in os.walk(base):
            if "vendor" in dirs:
                folders.add(os.path.relpath(os.path.join(b, "vendor"), base).replace(os.sep, "/"))
            dirs[:] = sorted(d for d in dirs if d not in SKIP)
            files += [os.path.join(b, n) for n in sorted(fs)]
    day = (today or dt.date.today()).isoformat()
    dates = (facts or {}).get("dates") or {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    texts = {}
    for p in files:
        rel = os.path.relpath(p, base).replace(os.sep, "/")
        low, name = rel.lower(), os.path.basename(rel).lower()
        if (low.endswith(SCRIPT) or name.startswith(NAMES)) and os.path.getsize(p) < 2_000_000:
            try:
                texts[rel] = deps.text_of(p)
            except (OSError, ValueError):
                continue
    modules(out, texts, units, folders, dates, day, base)
    race = re.compile(r"\bgo\s+test\b[^\n]*\s--?race|-race\b[^\n]*\bgo\s+test|gotestsum[^\n]*-race")
    shares = any(nodes(f, "Go") for u in units if not u.is_test for f in u.funcs)
    pipes = [r for r in texts if re.search(r"(^|/)(\.github/workflows/|\.gitlab-ci|jenkinsfile|azure-pipelines|\.circleci/|\.travis|\.drone|bitbucket-pipelines|makefile|gnumakefile|taskfile)", r, re.I)]
    tested = [(r, m, n, row) for r in pipes for m, n, row in lines(texts[r], r"(?m)^(?!\s*#).*\bgo\s+test\b.*$")]
    if shares and tested and not any(race.search(t) or re.search(r"(?m)^(?!.*\bgo\s+(build|install)\b).*\s--?race\b", t) for t in texts.values()):
        r, m, n, row = tested[0]
        out.add("BLD-06", r, n, row, "no go test with -race in any pipeline or Makefile")
    for rel, text in texts.items():
        name = os.path.basename(rel).lower()
        if beside_test(rel):
            continue
        if name.startswith(("dockerfile", "containerfile")) or name.endswith(".dockerfile"):
            docker(out, rel, text, dates, day)
        if name not in ("go.mod", "go.sum", "go.work"):
            script(out, rel, text, name)
        if name.endswith(".service"):
            service(out, rel, text)
        if not is_example(rel):
            secrets(out, rel, text, name)
    for u in units:
        if u.is_test:
            continue
        for n, c in u.comments:
            m = re.match(r"//go:generate\s+(.*)", c)
            if m and re.search(r"(curl|wget)\b[^|]*\|\s*(ba)?sh|go\s+(run|install)\s+\S+@(latest|master|main)\b", m[1]):
                out.add("BLD-02", u.path, n, c, m[1][:100])
    packages(out, base, facts)
    compiled(out, base, files, dates, day)
    return out.items


# ---- go.mod and its neighbors

def modules(out, texts, units, folders, dates, day, base):
    mods = {r: deps.mod(t) for r, t in texts.items() if os.path.basename(r) == "go.mod" and not beside_test(r)}
    for rel, rows in mods.items():
        folder = os.path.dirname(rel)
        text = texts[rel].split("\n")
        need = {}
        for w, rest, n, note in rows:
            line = text[n - 1]
            if w == "go":
                name, last, over = deps.go_support(rest, dates, day)
                if over:
                    out.add("OLD-01", rel, n, line, f"{name} has been without fixes since {last}; its behavior counts for this code")
            elif w == "toolchain":
                name, last, over = deps.go_support(rest, dates, day)
                if over:
                    out.add("BLD-04", rel, n, line, f"{name}: no fixes since {last}")
            elif w == "godebug" or w == "//" and rest.startswith("go:debug"):
                out.add("OLD-03", rel, n, line, rest[:80])
            elif w == "require":
                f = rest.split()
                if len(f) == 2:
                    need[f[0]] = (f[1], n)
                    if re.search(r"-0\.\d{14}-[0-9a-f]{12}|v0\.0\.0-\d{14}-[0-9a-f]{12}", f[1]) and not note.startswith("indirect"):
                        d = re.search(r"(\d{4})(\d\d)\d{8}-", f[1])
                        if not re.match(r"golang\.org/x/|google\.golang\.org/genproto", f[0]):
                            out.add("PKG-06", rel, n, line, f"{f[0]}: a state of {d[1]}-{d[2]} without a version", once="pseudo")
                    if PRIVATE.search(f[0].split("/")[0]) and not any(re.search(r"GOPRIVATE|GONOPROXY", t) for t in texts.values()):
                        out.add("PKG-10", rel, n, line, f"{f[0]} looks like an own server, and GOPRIVATE is set nowhere", once="private")
            elif w == "replace" and "=>" in rest:
                a, b = (x.strip() for x in rest.split("=>"))
                if b.startswith((".", "/")):
                    inside = os.path.normpath(os.path.join(folder, b)).replace(os.sep, "/")
                    if b.startswith("/") or inside.startswith(".."):
                        out.add("PKG-03", rel, n, line, f"{a.split()[0]} comes from a folder outside of this project")
                elif a.split()[0] != b.split()[0]:
                    out.add("PKG-03", rel, n, line, f"{a.split()[0]} comes from {b.split()[0]}")
        gosum = texts.get((folder + "/" if folder else "") + "go.sum")
        vendored = (folder + "/" if folder else "") + "vendor" in folders
        if need and gosum is None and not vendored and not os.path.exists(os.path.join(base, folder, "go.sum")):
            out.add("PKG-04", rel, 1, text[0], "there is no go.sum")
        elif gosum is not None:
            have = {(f[0], f[1].replace("/go.mod", "")) for f in (r.split() for r in gosum.split("\n")) if len(f) == 3}
            swapped = {r.split("=>")[0].split()[0] for w, r, _, _ in rows if w == "replace" and "=>" in r}
            miss = [(k, v) for k, v in need.items() if (k, v[0]) not in have and k not in swapped]
            if miss:
                out.add("PKG-04", rel, miss[0][1][1], text[miss[0][1][1] - 1], f"{len(miss)} without an entry in go.sum: " + ", ".join(k for k, _ in miss[:4]))
        if vendored:
            path = os.path.join(base, folder, "vendor", "modules.txt")
            if os.path.exists(path):
                got = dict(re.findall(r"(?m)^# (\S+) (v\S+)", deps.text_of(path)))
                odd = [k for k, (v, _) in need.items() if k in got and got[k] != v]
                gone = [k for k, (_, n) in need.items() if k not in got and "indirect" not in text[n - 1]]
                if odd or gone:
                    k = (odd or gone)[0]
                    out.add("PKG-08", rel, need[k][1], text[need[k][1] - 1], f"{k}: {'vendor has ' + got[k] if odd else 'not in vendor'}" + (f", and {len(odd) + len(gone) - 1} more" if len(odd) + len(gone) > 1 else ""))
    old = [n for n in ("Gopkg.toml", "Gopkg.lock", "glide.yaml", "glide.lock", "Godeps/Godeps.json", "vendor/vendor.json") if os.path.exists(os.path.join(base, n))]
    if old:
        out.add("PKG-09", old[0], 1, "", {"Gopk": "dep", "glid": "glide", "Gode": "godep", "vend": "govendor"}[old[0][:4]] + (" beside go.mod" if "go.mod" in mods else ""))
    elif units and not mods and not any(n == "go.mod" for n in texts) and len({os.path.dirname(u.path) for u in units}) > 1 and not os.path.exists(os.path.join(base, "go.mod")):
        out.add("PKG-09", units[0].path, 1, units[0].lines[0], "no go.mod, so nobody can say which versions belong to this program")


# ---- scripts, pipelines and settings

def script(out, rel, text, name):
    runs = name.endswith((".sh", ".bash", ".mk", ".yml", ".yaml", ".ps1", ".bat", ".cmd", ".env", ".service", ".toml", ".dockerfile")) or name.startswith(("makefile", "gnumakefile", "dockerfile", "containerfile", "jenkinsfile", "justfile", "taskfile", ".env", ".goreleaser"))
    if not runs:
        return

    def add(rule, pattern, note=None, flags=re.M, once=None):
        for m, n, row in lines(text, pattern, flags):
            if not row.strip().startswith(("#", "//", "REM ", "rem ")):
                out.add(rule, rel, n, row, (note(m) if callable(note) else note) or m[0].strip()[:90], once=once)
    add("PKG-05", r"\b(GONOSUMCHECK|GONOSUMDB|GONOSUM|GOINSECURE)\s*[=:]\s*[\"']?(?!\s*$|[\"']?\$)[^\s\"']+|\bGOSUMDB\s*[=:]\s*[\"']?off\b|\bGOFLAGS\s*[=:][^\n]*-insecure\b|\bgo\s+get\s+[^\n]*-insecure\b")
    add("PKG-11", r"\bGOPROXY\s*[=:]\s*[\"']?[^\n]*http://(?!localhost|127\.)[^\s\"',]+")
    add("BLD-02", r"(?:curl|wget)\s[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", lambda m: re.sub(r"\s+", " ", m[0])[:100])
    add("PKG-06", r"\bgo\s+(?:install|get|run)\s+(?:-\S+\s+)*[\w./~-]+@(latest|master|main|HEAD)\b", lambda m: m[0][:100])
    add("BLD-01", r"\bgo\s+(?:build|install)\b[^\n]*\s--?race\b", "a release with -race")
    add("BLD-01", r"\bgo\s+(?:build|install)\b[^\n]*\s-tags[ =][\"']?[^\s\"']*\b(debug|dev|test|testing|mock|simulat\w*|unsafe_\w+)\b", lambda m: f"tag {m[1]}")
    add("BLD-01", r"\bgo\s+build\s[^\n]*-gcflags[ =][\"']?(?:all=)?-N(?:\s+-l)?", "built without optimization, for a debugger")
    add("BLD-05", r"\bgo\s+(?:test|build)\s[^\n]*-vet=off|\bgosec\s[^\n]*-exclude=\S*(G[1-6]\d\d)|\bgo\s+vet\b[^\n]*\|\|\s*true|golangci-lint\s+run[^\n]*\|\|\s*true|\bstaticcheck\b[^\n]*\|\|\s*true|\bgovulncheck\b[^\n]*\|\|\s*true")
    for m, n, row in lines(text, r"-X[ =]?[\"']?\s*[\w./{}$()-]*\.(\w*(?:[Pp]assw|[Ss]ecret|[Tt]oken|[Aa]pi_?[Kk]ey|[Pp]rivate_?[Kk]ey|[Cc]redential)\w*)=([^\s\"']*)"):
        out.add("SEC-05", rel, n, row, m[1])
    add("OLD-03", r"\bGODEBUG\s*[=:]\s*[\"']?[^\s\"']*(tls10server|tlsrsakex|tls3des|x509sha1|x509ignoreCN|netdns0|http2client0|tlsmaxrsasize|tlsunsafeekm|httplaxcontentlength|panicnil|execerrdot|zipinsecurepath|tarinsecurepath|x509negativeserial|gotypesalias0|rsa1024min|sha1)=[^\s\"',]+", lambda m: m[0][:100])
    add("RUN-01", r"\bGOGC\s*[=:]\s*[\"']?off\b", "GOGC=off")
    add("OLD-07", r"\bGOOS[= :]+[\"']?(nacl)\b|\bGOARCH[= :]+[\"']?(amd64p32|sparc64)\b|\bdarwin/386\b", lambda m: m[0].strip()[:60])


def service(out, rel, text):
    if not re.search(r"(?m)^\s*\[Service\]", text):
        return
    m = re.search(r"(?m)^\s*Restart\s*=\s*(\S+)", text)
    n = next((i for i, r in enumerate(text.split("\n"), 1) if r.strip().startswith("ExecStart=")), 1)
    row = text.split("\n")[n - 1]
    kind = re.search(r"(?m)^\s*Type\s*=\s*(\S+)", text)
    if kind and kind[1] == "oneshot":
        return
    if m is None or m[1] == "no":
        out.add("RUN-02", rel, n, row, "no Restart=, so it stays down after a panic")
    elif m[1] == "always" and not re.search(r"(?m)^\s*(RestartSec|StartLimit\w+)\s*=", text):
        out.add("RUN-02", rel, n, row, "Restart=always without RestartSec")


def docker(out, rel, text, dates, day):
    last, user, names = 0, None, {}
    rows = text.split("\n")
    for i, row in enumerate(rows, 1):
        m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", row, re.I)
        if m:
            last, user, image = i, None, m[1]
            base = names.get(image.lower(), image)
            if m[2]:
                names[m[2].lower()] = base
            v = re.search(r"(?:^|/)golang:(1\.\d+)", image)
            if v:
                name, end, over = deps.go_support(v[1], dates, day)
                if over:
                    out.add("BLD-04", rel, i, row, f"{name}: no fixes since {end}")
            for product in ("alpine", "debian", "ubuntu"):
                w = re.search(rf"(?:^|/){product}:(\d[\d.]*)", image)
                if w:
                    table = dates.get(product, {})
                    k = next((c for c in (w[1], ".".join(w[1].split(".")[:2]), w[1].split(".")[0]) if c in table), None)
                    if k and table[k] and table[k] < day:
                        out.add("BLD-03", rel, i, row, f"{product} {k}: no fixes since {table[k]}")
            if image.lower() not in names and "$" not in image and "{" not in image and image != "scratch" and (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")) and "@sha256" not in image:
                out.add("BLD-03", rel, i, row, f"{image} without a fixed version")
        k = re.match(r"\s*USER\s+(\S+)", row, re.I)
        if k:
            user = k[1]
    if not last:
        return
    final = rows[last - 1]
    image = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", final, re.I)[1]
    whole = "\n".join(rows[last - 1:])
    runs = re.search(r"(?im)^\s*(ENTRYPOINT|CMD)\b", whole)
    if runs and re.search(r"(?i)golang|go build|\bgo\b", text):
        if user in (None, "root", "0", "0:0") and not re.search(r"nonroot|windows|nanoserver", image) and not re.search(r"nonroot", names.get(image.lower(), "")):
            out.add("BLD-03", rel, last, final, "no USER, so the program runs as root")
        if re.search(r"(?:^|/)golang(:|$)", names.get(image.lower(), image)) and len(re.findall(r"(?im)^\s*FROM\s", text)) == 1:
            out.add("BLD-03", rel, last, final, "the image with compiler and tools runs in the plant")


def secrets(out, rel, text, name):
    if name in ("go.mod", "go.sum", "go.work") or not name.endswith((".yml", ".yaml", ".toml", ".env", ".json", ".ini", ".conf", ".cfg", ".properties", ".service")) and not name.startswith(".env") or re.search(r"(?i)(^|/)(node_modules|locales?|i18n|lang|swagger|openapi|schema)|package(-lock)?\.json$|example|sample|template|\.dist$", rel):
        return
    for m, n, row in lines(text, r"(?m)^[ \t-]*[\"']?([\w.-]+)[\"']?\s*[:=]\s*[\"']?([^\"'\n#,]+?)[\"']?\s*,?\s*(?:#.*)?$"):
        k, v = m[1], m[2].strip()
        if SECRET.search(k) and not EMPTY.match(v) and " " not in v and real_secret(k, v) and (re.search(r"\d", v) or not re.search(r"(?i)token|key", k)):
            out.add("SEC-01", rel, n, row, f"{k} in a settings file", [k])
        elif in_link(v) or KEYLIKE.search(v):
            out.add("SEC-01", rel, n, row, "a password in an address" if in_link(v) else "a key", [k])


# ---- what deps.py found, and compiled programs

def packages(out, base, facts):
    items = (facts or {}).get("libraries")
    if items is None:
        items = deps.find(base)
    named = {x["name"] for x in items if x["how"].startswith("go.mod")}
    for x in items:
        if x["how"] == "vendor folder" and x["name"] in named:
            continue                                    # reported in go.mod
        if beside_test(x["file"]) and x["how"] != "compiled file":
            continue
        for rule, why in deps.attention(x):
            if rule == "PKG-06" and x["how"] == "tool in a script":
                continue                                # found in the script itself
            out.add(rule, x["file"], x["line"], f"{x['name']} {x['version']}", f"{x['name']} {x['version']}: {why} ({x['how']})", [x["name"]], once=(x["name"], x["version"]))


def compiled(out, base, files, dates, day):
    for p in files:
        name = os.path.basename(p)
        ext = os.path.splitext(name)[1].lower()
        if ext and ext not in (".exe", ".dll", ".so", ".dylib", ".bin", ".elf", ".test", ".out") and not re.fullmatch(r"\.\d+", ext) or not binaries.looks(p):
            continue
        try:
            b = binaries.read(p)
        except OSError:
            continue
        if b is None:
            continue
        rel = os.path.relpath(p, base).replace(os.sep, "/")
        line, last, over = deps.go_support(b["go"], dates, day)
        if over:
            out.add("BIN-01", rel, 0, name, f"{b['go']}: no fixes since {last}", once="go")
        s = b["settings"]
        if not b["exact"] or not b["path"] and not b["modules"]:
            out.add("BIN-05", rel, 0, name, "no list of modules in the file" + (f"; made with {b['go']}" if b["go"] else ""), once="list")
        swapped = [x for x in b["modules"] if x["replaced"]]
        if swapped:
            out.add("BIN-03", rel, 0, name, "replaced: " + ", ".join(f"{x['name']} by {x['replaced'][0]}" for x in swapped[:4]), once="replaced")
        if s.get("vcs.modified") == "true":
            out.add("BIN-03", rel, 0, name, f"built from changed source after {s.get('vcs.revision', '')[:12]}", once="changed")
        if s.get("-race") == "true" or "-cover" in s or re.search(r"\b(debug|dev|test|mock|simulat\w*)\b", s.get("-tags", "")):
            out.add("BIN-04", rel, 0, name, ", ".join(f"{k}={v}" for k, v in s.items() if k in ("-race", "-cover", "-tags")), once="tests")
        if b["home"]:
            out.add("BLD-08", rel, 0, name, re.sub(r"^((?:[A-Z]:)?/(?:home|Users)/)[^/]+", r"\1...", b["home"]), once="home")
        del line


__all__ = ["run"]
