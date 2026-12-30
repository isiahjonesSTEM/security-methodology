#!/usr/bin/env python3
"""Find the modules, Go versions and compiled programs of a project, in new and old formats, and look up what is known about them.

  python3 deps.py PROJECT [--osv] [--proxy] [--dates] [--refresh-dates] [--out facts.json]

Reads go.mod, go.work, go.sum, vendor/modules.txt, Gopkg.lock, glide.lock, Godeps.json, vendor.json, "go install" lines and the
compiled programs themselves. Nothing is built, downloaded into the project or run.

--osv    sends the name and version of each module, and the version of Go, nothing else, to https://api.osv.dev
--proxy  asks https://proxy.golang.org which modules their makers marked as deprecated or took back (names only)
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

import binaries

HERE = os.path.dirname(os.path.abspath(__file__))
DATES = os.path.join(HERE, "..", "references", "support-dates.json")
SKIP = {".git", ".hg", ".svn", "node_modules", "__pycache__"}
PRODUCTS = {"go": "go", "alpine": "alpine-linux", "debian": "debian", "ubuntu": "ubuntu"}
# modules without fixes, and what took their place (dates of the last version from proxy.golang.org)
GONE = {"github.com/golang/protobuf": "marked deprecated; google.golang.org/protobuf", "github.com/streadway/amqp": "marked deprecated; github.com/rabbitmq/amqp091-go", "github.com/garyburd/redigo": "marked deprecated; github.com/gomodule/redigo", "github.com/aws/aws-sdk-go": "marked deprecated; aws-sdk-go-v2", "github.com/dgrijalva/jwt-go": "last version 2018; github.com/golang-jwt/jwt/v5",
        "github.com/satori/go.uuid": "last version 2018; github.com/google/uuid", "github.com/nu7hatch/gouuid": "last version 2013; github.com/google/uuid", "github.com/boltdb/bolt": "last version 2017; go.etcd.io/bbolt", "github.com/golang/mock": "last version 2021; go.uber.org/mock", "github.com/tarm/serial": "last version 2018; go.bug.st/serial",
        "github.com/jacobsa/go-serial": "last version 2018; go.bug.st/serial", "github.com/goburrow/serial": "last version 2017; go.bug.st/serial", "github.com/goburrow/modbus": "last version 2018; github.com/grid-x/modbus or github.com/simonvetter/modbus", "gopkg.in/mgo.v2": "last version 2019; go.mongodb.org/mongo-driver", "github.com/globalsign/mgo": "last version 2018; go.mongodb.org/mongo-driver",
        "github.com/jinzhu/gorm": "last version 2020; gorm.io/gorm", "github.com/go-martini/martini": "last version 2017", "github.com/nats-io/go-nats": "last version 2019; github.com/nats-io/nats.go", "github.com/astaxie/beego": "last version 2020; github.com/beego/beego/v2", "github.com/yosssi/gmq": "last version 2014; github.com/eclipse/paho.mqtt.golang", "github.com/kidoman/embd": "last version 2017; periph.io/x/conn/v3",
        "github.com/fvbock/endless": "last version 2017; Shutdown of net/http", "github.com/knetic/govaluate": "last version 2017; github.com/expr-lang/expr", "github.com/mitchellh/mapstructure": "last version 2022; github.com/go-viper/mapstructure/v2", "github.com/square/go-jose": "last version 2021; github.com/go-jose/go-jose/v4", "gopkg.in/square/go-jose.v2": "last version 2021; github.com/go-jose/go-jose/v4",
        "github.com/uber/jaeger-client-go": "last version 2021; go.opentelemetry.io/otel", "github.com/jteeuwen/go-bindata": "last version 2014; embed", "github.com/gobuffalo/packr": "last version 2019; embed", "github.com/google/gopacket": "last version 2020; github.com/gopacket/gopacket", "github.com/coreos/etcd": "last version 2017; go.etcd.io/etcd", "github.com/pquerna/ffjson": "last version 2019; encoding/json"}
# modules that carry malware, from public reports (sources in references/standards.md)
WIPES, LOADS = "loads a program that overwrites the disk", "loads and starts a program from the internet"
MALICIOUS = {"github.com/truthfulpharm/prototransform": WIPES, "github.com/blankloggia/go-mcp": WIPES, "github.com/steelpoor/tlsproxy": WIPES, "github.com/boltdb-go/bolt": "lets others run commands; imitates github.com/boltdb/bolt", "github.com/shopsprint/decimal": "takes commands over DNS; imitates github.com/shopspring/decimal",
             "github.com/xinfeisoft/crypto": "steals passwords; imitates golang.org/x/crypto", "github.com/bpoorman/uuid": "sends data away; imitates github.com/pborman/uuid", "github.com/bpoorman/uid": "sends data away; imitates github.com/pborman/uuid"}
MALICIOUS.update({"github.com/" + m: LOADS for m in ("shallowmulti/hypert", "shadowybulk/hypert", "belatedplanet/hypert", "thankfulmai/hypert", "vainreboot/layout", "ornatedoctrin/layout", "utilizedsun/layout", "stripedconsu/linker", "agitatedleopa/stm", "expertsandba/opt", "wetteepee/hcloud-ip-floater", "weightycine/replika", "ordinarymea/tnsr_ids", "cavernouskina/mcp-go", "lastnymph/gouid", "sinfulsky/gouid", "briefinitia/gouid")})
# names that others imitate: owner/name of modules that every plant or web program uses
KNOWN = ("goburrow/modbus", "simonvetter/modbus", "grid-x/modbus", "gopcua/opcua", "robinson/gos7", "eclipse/paho.mqtt.golang", "mochi-mqtt/server", "gosnmp/gosnmp", "nats-io/nats.go", "rabbitmq/amqp091-go", "gorilla/mux", "gorilla/websocket", "gin-gonic/gin", "labstack/echo", "gofiber/fiber", "go-chi/chi", "sirupsen/logrus", "spf13/cobra", "spf13/viper", "spf13/pflag",
         "stretchr/testify", "google/uuid", "pborman/uuid", "shopspring/decimal", "boltdb/bolt", "etcd-io/bbolt", "golang-jwt/jwt", "jmoiron/sqlx", "go-sql-driver/mysql", "mattn/go-sqlite3", "jackc/pgx", "prometheus/client_golang", "hashicorp/vault", "docker/docker", "fsnotify/fsnotify", "pelletier/go-toml", "influxdata/influxdb-client-go", "redis/go-redis", "aws/aws-sdk-go-v2", "tidwall/gjson")


def walk(root):
    if os.path.isfile(root):
        yield root
        return
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for n in sorted(files):
            yield os.path.join(base, n)


def text_of(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    return raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace").replace("\r\n", "\n")


def number(v):
    return [int(n) for n in re.findall(r"\d+", v.split("+")[0].split("-")[0])[:4]]


def mod(text):
    """The lines of a go.mod or go.work: [(word, rest, line, comment)]."""
    out, block = [], None
    for n, row in enumerate(text.split("\n"), 1):
        body, _, note = row.partition("//")
        body = body.strip()
        if not body:
            if note.strip():
                out.append(("//", note.strip(), n, ""))
            continue
        if block:
            if body.startswith(")"):
                block = None
            else:
                out.append((block, body, n, note.strip()))
            continue
        w, _, rest = body.partition(" ")
        rest = rest.strip()
        if rest.startswith("("):
            block = w
        else:
            out.append((w, rest, n, note.strip()))
    return out


def find(root):
    """Every module and program: name, version, file, line, how it was found."""
    base = root if os.path.isdir(root) else os.path.dirname(os.path.abspath(root))
    items, seen = [], set()

    def add(name, version, path, line, how, **more):
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        key = (name, version, rel)
        name = name.strip('"')
        if name and key not in seen:
            seen.add(key)
            items.append(dict({"name": name, "version": (version or "").strip('"'), "file": rel, "line": line, "how": how}, **more))
    for path in walk(root):
        name = os.path.basename(path)
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        try:
            if name in ("go.mod", "go.work") and not re.search(r"(^|/)(vendor|testdata)/", rel):
                rows = mod(text_of(path))
                swap = {}
                for w, rest, n, _ in rows:
                    if w == "replace" and "=>" in rest:
                        a, b = (x.split() for x in rest.split("=>"))
                        swap[a[0]] = b
                for w, rest, n, note in rows:
                    f = rest.split()
                    if w == "require" and len(f) == 2:
                        to = swap.get(f[0])
                        if to and len(to) == 2:
                            add(to[0], to[1], path, n, "replace in go.mod", stands_for=f[0])
                        else:
                            add(f[0], f[1], path, n, "go.mod, indirect" if note.startswith("indirect") else "go.mod")
                    elif w in ("go", "toolchain") and f:
                        add("stdlib", f[0], path, n, w + " line")
            elif name == "modules.txt" and rel.endswith("vendor/modules.txt"):
                for n, row in enumerate(text_of(path).split("\n"), 1):
                    m = re.match(r"# (\S+) (v\S+)(?: => (\S+) (v\S+))?", row)
                    if m:
                        add(m[3] or m[1], m[4] or m[2], path, n, "vendor folder")
            elif name in ("Gopkg.lock",):
                t = text_of(path)
                for m in re.finditer(r"(?s)\[\[projects\]\](.*?)(?=\n\[\[|\n\[|\Z)", t):
                    a, v = re.search(r'name = "([^"]+)"', m[1]), re.search(r'version = "([^"]+)"', m[1]) or re.search(r'revision = "([^"]+)"', m[1])
                    if a:
                        add(a[1], v[1] if v else "", path, t.count("\n", 0, m.start()) + 1, "dep")
            elif name == "glide.lock":
                for n, row in enumerate(text_of(path).split("\n"), 1):
                    m = re.match(r"- name: (\S+)", row)
                    if m:
                        v = re.search(r"version: (\S+)", "\n".join(text_of(path).split("\n")[n:n + 2]))
                        add(m[1], v[1] if v else "", path, n, "glide")
            elif name in ("Godeps.json", "vendor.json") and not re.search(r"(^|/)testdata/", rel):
                t = text_of(path)
                d = json.loads(t)
                for x in d.get("Deps") or d.get("package") or []:
                    k = x.get("ImportPath") or x.get("path") or ""
                    add(k, x.get("Comment") or x.get("version") or x.get("Rev") or x.get("revision") or "", path, t.count("\n", 0, max(0, t.find(k))) + 1, "Godeps" if name[0] == "G" else "govendor")
            elif name.lower().endswith((".sh", ".yml", ".yaml", ".mk", ".ps1", ".bat", ".cmd")) or name in ("Makefile", "GNUmakefile", "Dockerfile", "Justfile", "Jenkinsfile", "Taskfile"):
                if os.path.getsize(path) < 2_000_000:
                    for n, row in enumerate(text_of(path).split("\n"), 1):
                        for m in re.finditer(r"\bgo\s+(?:install|get|run)\s+(?:-\S+\s+)*((?:[\w-]+\.)+[a-z]{2,}/[\w./~-]+)@(v?[\w.+-]+)", row):
                            add(m[1], m[2], path, n, "tool in a script")
            elif not os.path.splitext(name)[1] or name.lower().endswith((".exe", ".dll", ".so", ".dylib", ".bin", ".elf", ".test", ".out")):
                if binaries.looks(path):
                    b = binaries.read(path)
                    if b:
                        add("stdlib", b["go"], path, 0, "compiled file")
                        for x in b["modules"]:
                            to = x["replaced"]
                            add(to[0] if to else x["name"], to[1] if to else x["version"], path, 0, "compiled file")
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return items


def ask(url, data=None):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data else None, headers={"Content-Type": "application/json", "User-Agent": "go-security-defect-testing"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def plain_version(v):
    """v1.2.3+incompatible and go1.21.3 as OSV writes them."""
    v = re.sub(r"^(go|v)", "", v)
    v = v.split("+")[0]
    m = re.match(r"(\d+)\.(\d+)(rc|beta)(\d+)$", v)
    if m:
        return f"{m[1]}.{m[2]}.0-{m[3]}{m[4]}"
    return v + ".0" if re.fullmatch(r"\d+\.\d+", v) else v


def osv(items):
    """Known weaknesses by exact version. A module without records is marked as such, never as safe."""
    done = {}
    for x in items:
        v = plain_version(x["version"])
        key = (x["name"], v)
        if not re.match(r"\d+\.\d+", v):
            x["lookup"] = "not possible: no exact version"
            continue
        if key not in done:
            ids, token = {}, None
            try:
                for _ in range(10):
                    r = ask("https://api.osv.dev/v1/query", dict({"package": {"name": x["name"], "ecosystem": "Go"}, "version": v}, **({"page_token": token} if token else {})))
                    for q in r.get("vulns", []):
                        name = next((a for a in [q["id"], *q.get("aliases", [])] if a.startswith(("CVE-", "MAL-"))), q["id"])
                        fixed = sorted({e["fixed"] for a in q.get("affected", []) if a.get("package", {}).get("name") == x["name"] for g in a.get("ranges", []) for e in g.get("events", []) if "fixed" in e}, key=number)
                        later = [f for f in fixed if number(f) > number(v)]
                        ids[name] = later[0] if later else ""
                    token = r.get("next_page_token")
                    if not token:
                        break
                done[key] = ids, None
            except (urllib.error.URLError, OSError, ValueError) as exc:
                done[key] = {}, f"failed: {exc}"
        ids, failed = done[key]
        x["vulnerabilities"] = sorted(ids)
        best = [f for f in ids.values() if f]
        x["fixed_in"] = max(best, key=number) if best and all(ids.values()) else ""
        x["lookup"] = failed or (f"{len(ids)} found" if ids else "no records found; that is not proof that there are none")


def makers(items):
    """What the makers say in the newest go.mod: deprecated, or a version taken back."""
    done = {}
    for x in items:
        k = x["name"]
        if k == "stdlib" or "." not in k.split("/")[0]:
            continue
        if k not in done:
            path = re.sub(r"[A-Z]", lambda m: "!" + m[0].lower(), k)
            try:
                last = ask(f"https://proxy.golang.org/{path}/@latest")
                with urllib.request.urlopen(f"https://proxy.golang.org/{path}/@v/{urllib.request.quote(last['Version'])}.mod", timeout=60) as r:
                    rows = mod(r.read().decode("utf-8", "replace"))
                gone = next((rest[11:].strip() for w, rest, _, _ in rows if w == "//" and rest.startswith("Deprecated:")), "")
                back = [(rest, note) for w, rest, _, note in rows if w == "retract"]
                done[k] = gone, back, last.get("Time", "")[:10]
            except (urllib.error.URLError, OSError, ValueError, KeyError):
                done[k] = "", [], ""
        gone, back, last = done[k]
        if gone:
            x["deprecated"] = "marked deprecated by its maker: " + gone[:120]
        x["last_version"] = last
        for rest, note in back:
            vs = re.findall(r"v[\w.+-]+", rest)
            if x["version"] in vs or len(vs) == 2 and rest.startswith("[") and number(vs[0]) <= number(x["version"]) <= number(vs[1]):
                x["retracted"] = "taken back by its maker" + (f": {note}" if note else "")


def owner(name):
    m = re.match(r"github\.com/([^/]+/[^/]+)", name)
    return m[1].lower() if m else ""


def close(name):
    """A well-known module that this name imitates, or None."""
    n = owner(name)
    if not n or n in KNOWN:
        return None
    for k in KNOWN:
        a, b = n.split("/"), k.split("/")
        if a[1] == b[1] and a[0] != b[0] and (distance(a[0], b[0]) == 1 or a[0].replace("-", "") == b[0].replace("-", "") or a[0] in (b[0] + "-go", b[0] + "go", b[0] + "-io", b[0] + "-org")) and len(b[0]) > 4 or a[0] == b[0] and a[1] != b[1] and distance(a[1], b[1]) == 1 and len(b[1]) > 5:
            return "github.com/" + k
    return None


def distance(a, b):
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        new = [i]
        for j, y in enumerate(b, 1):
            new.append(min(row[j] + 1, new[-1] + 1, row[j - 1] + (x != y)))
        row = new
    return row[-1]


def go_support(version, dates, day):
    """(name of the release line, last day of support, over?) of a version such as go1.20.3 or 1.21."""
    m = re.match(r"(?:go)?(1\.\d+)", version)
    if not m:
        return None, None, False
    last = dates.get("go", {}).get(m[1])
    return "Go " + m[1], last, bool(last) and last < day


def load_dates():
    try:
        with open(DATES, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def refresh(dates):
    for key, product in PRODUCTS.items():
        try:
            table = {str(r["cycle"]): r["eol"] if isinstance(r["eol"], str) else "" if r["eol"] is False else "ended, date not given" for r in ask(f"https://endoflife.date/api/{product}.json")}
            dates[key] = dict(dates.get(key, {}), **table)
        except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
            print(f"  dates for {product} not updated: {exc}", file=sys.stderr)
    dates["as_of"] = dt.date.today().isoformat()
    return dates


def attention(x):
    """Why a person has to look at this module: [(check, reason)]."""
    why, k = [], x["name"].lower()
    base = re.sub(r"/v\d+$", "", k)
    built = x["how"] == "compiled file"
    if base in MALICIOUS:
        why.append(("PKG-02", MALICIOUS[base]))
    known = x.get("vulnerabilities") or []
    bad = [v for v in known if v.startswith("MAL-")]
    if bad and base not in MALICIOUS:
        why.append(("PKG-02", "reported as malicious: " + ", ".join(bad[:4])))
    if len(known) > len(bad):
        rest = [v for v in known if v not in bad]
        why.append(("BIN-02" if built else "PKG-01", f"{len(rest)} known: " + ", ".join(rest[:6]) + (" and more" if len(rest) > 6 else "") + (f"; fixed from {x['fixed_in']}" if x.get("fixed_in") else "")))
    if x.get("retracted"):
        why.append(("PKG-02", x["retracted"]))
    if base not in MALICIOUS and not built:
        like = close(k)
        if like:
            why.append(("PKG-02", f"the name looks like {like}; a fork, or an imitation"))
    if base in GONE and not built:
        why.append(("PKG-07", GONE[base]))
    elif x.get("deprecated") and not built:
        why.append(("PKG-07", x["deprecated"]))
    if x["how"] == "tool in a script" and not re.match(r"v\d+\.\d+\.\d+", x["version"]):
        why.append(("PKG-06", f"@{x['version']}: another program every time"))
    return why


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project", nargs="?")
    for o in ("--osv", "--proxy", "--dates", "--refresh-dates"):
        ap.add_argument(o, action="store_true")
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
    if a.proxy:
        makers(items)
    if a.dates:
        dates = refresh(dates)
    need = 0
    for x in items:
        why = attention(x)
        x["attention"] = [f"{c}: {t}" for c, t in why]
        need += bool(why)
        print(f"{'LOOK' if why else 'ok  '} {x['name']} {x['version']}  {x['file']}{':' + str(x['line']) if x['line'] else ''} ({x['how']})" + ("  " + "; ".join(t for _, t in why) if why else "") + (f"  [{x['lookup']}]" if x.get("lookup") and not x.get("vulnerabilities") else ""))
    print(f"{len(items)} modules and versions, {need} need attention" + ("" if a.osv else ". Known weaknesses were not looked up; use --osv") + f". Support dates as of {dates.get('as_of', 'unknown')}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"tool": "go-security-defect-testing/deps.py", "vulnerabilities_checked": a.osv, "dates": {k: v for k, v in dates.items() if isinstance(v, dict)}, "dates_as_of": dates.get("as_of"), "libraries": items}, fh, indent=2)
    return 1 if need else 0


if __name__ == "__main__":
    sys.exit(main())
