#!/usr/bin/env python3
"""Find the packages, .NET versions and compiled libraries of a project, in old and new project formats, and look up what is known about them.

  python3 deps.py PROJECT [--osv] [--nuget] [--dates] [--refresh-dates] [--out facts.json]

Reads project files, Directory.*.props, packages.config, packages.lock.json, project.assets.json, *.deps.json, paket.lock,
project.json, .nuspec, #:package lines, and the DLL and EXE files themselves. Nothing is built, restored or run.

--osv    sends the name and version of each package, nothing else, to https://api.osv.dev
--nuget  asks https://api.nuget.org which packages their makers marked as deprecated (names only)
--dates  asks https://endoflife.date for current support dates (product names only)
--refresh-dates  writes those dates into references/support-dates.json
Pass the result to scan.py with --facts.
Exit codes: 0 = done, 1 = something needs attention, 2 = error.
"""
import argparse
import datetime as dt
import gzip
import json
import os
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

import assemblies

HERE = os.path.dirname(os.path.abspath(__file__))
DATES = os.path.join(HERE, "..", "references", "support-dates.json")
SKIP = {".git", ".hg", ".svn", ".vs", "node_modules", "__pycache__"}
PROJECTS = (".csproj", ".vbproj", ".fsproj", ".vcxproj", ".nfproj", ".wixproj", ".shproj", ".projitems", ".props", ".targets", ".netproj")
# product in support-dates.json: name at endoflife.date
PRODUCTS = {"dotnet": "dotnet", "dotnetfx": "dotnetfx", "windows-server": "windows-server", "windows-embedded": "windows-embedded", "sql-server": "mssqlserver", "powershell": "powershell", "umbraco": "umbraco", "unity": "unity", "alpine": "alpine-linux", "debian": "debian", "ubuntu": "ubuntu"}
# packages without fixes, and what took their place; "@" = only versions below this one
GONE = {"system.data.sqlclient": "no new functions; Microsoft.Data.SqlClient", "windowsazure.storage": "marked deprecated; Azure.Storage.Blobs", "microsoft.azure.storage.blob": "marked deprecated; Azure.Storage.Blobs", "microsoft.azure.storage.common": "marked deprecated; Azure.Storage.Common", "microsoft.azure.servicebus": "marked deprecated; Azure.Messaging.ServiceBus",
        "microsoft.azure.eventhubs": "marked deprecated; Azure.Messaging.EventHubs", "microsoft.azure.keyvault": "marked deprecated; Azure.Security.KeyVault", "microsoft.identitymodel.clients.activedirectory": "marked deprecated; Microsoft.Identity.Client", "identityserver3": "marked deprecated; Duende.IdentityServer or another server",
        "identityserver4": "marked deprecated; Duende.IdentityServer or another server", "identitymodel": "marked deprecated; Duende.IdentityModel", "dotnetzip": "marked deprecated; System.IO.Compression", "ionic.zip": "marked deprecated; System.IO.Compression", "m2mqtt": "last version 2015; MQTTnet", "m2mqttdotnetcore": "last version 2020; MQTTnet",
        "xamarin.forms": "support ended May 2024; .NET MAUI", "xamarin.essentials": "support ended May 2024; .NET MAUI", "mvvmlight": "marked deprecated; CommunityToolkit.Mvvm", "mvvmlightlibs": "marked deprecated; CommunityToolkit.Mvvm", "nmodbus4": "last version 2016; NModbus", "titaniumas.opc.client": "last version 2016", "bouncycastle": "marked deprecated; BouncyCastle.Cryptography",
        "portable.bouncycastle": "last version 2021; BouncyCastle.Cryptography", "elmah": "last version 2012", "elmah.mvc": "last version 2015", "microsoft.bcl.async": "marked deprecated; part of .NET Framework 4.5 and later", "microsoft.tpl.dataflow": "marked deprecated; System.Threading.Tasks.Dataflow", "rx-main": "replaced; System.Reactive", "rx-core": "replaced; System.Reactive",
        "microsoft.sqlserver.compact": "last version 2012; SQLite", "antixss": "last version 2014; the encoders of .NET", "itext7": "marked deprecated; itext", "common.logging": "last version 2017; Microsoft.Extensions.Logging", "enterpriselibrary.common": "last version 2013", "enterpriselibrary.data": "last version 2013", "enterpriselibrary.exceptionhandling": "last version 2013",
        "enterpriselibrary.logging": "last version 2013", "enterpriselibrary.validation": "last version 2013", "enterpriselibrary.cryptography": "last version of its line 2009"}
OLD = {"entityframework": ("6", "Entity Framework before 6"), "newtonsoft.json": ("13.0.1", "Newtonsoft.Json before 13.0.1 can be stopped with deeply nested data"), "log4net": ("2.0.10", "log4net before 2.0.10 reads XML with references from outside"), "opcfoundation.netstandard.opc.ua": ("1.5.374.158", "OPC UA stack before 1.5.374.158"),
       "opcfoundation.netstandard.opc.ua.core": ("1.5.374.158", "OPC UA stack before 1.5.374.158"), "opcfoundation.netstandard.opc.ua.server": ("1.5.374.158", "OPC UA stack before 1.5.374.158")}
# packages that carry sabotage or theft, from public reports (sources in references/support-dates.json)
MALICIOUS = {"sharp7extend": "ends the program at random and lets writes to Siemens S7 controllers fail without an error", "sqlunicorn.core": "ends the program from a hidden date on", "sqlunicorncore": "ends the program from a hidden date on", "sqlunicorncoretest": "ends the program from a hidden date on", "sqldbrepository": "ends the program from a hidden date on",
             "sqlliterepository": "ends the program from a hidden date on", "sqlrepository": "ends the program from a hidden date on", "mydbrepository": "ends the program from a hidden date on", "mcdbrepository": "ends the program from a hidden date on"}
# names that others imitate, for plant protocols and what every program uses
KNOWN = ("sharp7", "s7netplus", "nmodbus", "nmodbus4", "easymodbustcp", "fluentmodbus", "libplctag", "mqttnet", "opcfoundation.netstandard.opc.ua", "opclabs.quickopc", "beckhoff.twincat.ads", "bacnet", "lextm.sharpsnmplib", "newtonsoft.json", "dapper", "npgsql", "serilog", "nlog", "log4net", "autofac", "automapper", "restsharp", "polly", "moq",
         "entityframework", "microsoft.data.sqlclient", "system.data.sqlclient", "mysql.data", "mysqlconnector", "hslcommunication", "titaniumas.opc.client", "iec61850dotnet", "lib60870.net", "dnp3", "ssh.net", "mailkit", "yamldotnet", "messagepack", "influxdb.client")
FRIENDS = {"npgsql", "nlog", "moq", "nmodbus", "nmodbus4", "mysql.data", "mysqlconnector", "polly", "dnp3", "bacnet"}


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


def tag(e):
    return e.tag.rsplit("}", 1)[-1] if isinstance(e.tag, str) else ""


def xml(text):
    """The root of an XML file, without its DOCTYPE and entities: nothing from outside is read."""
    text = re.sub(r"<!DOCTYPE[^>\[]*(\[.*?\])?\s*>", "", text, flags=re.S)
    text = re.sub(r"&(?!(lt|gt|amp|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", text)
    return ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("\ufeff \n\r\t")).encode())


def number(v):
    return [int(n) for n in re.findall(r"\d+", v)[:4]]


def values_of(path, base, cache):
    """Properties of a project file, with those of Directory.Build.props and Directory.Packages.props above it."""
    got = {}
    here, above = os.path.dirname(path), []
    while True:
        above.append(here)
        if os.path.abspath(here) == os.path.abspath(base) or os.path.dirname(here) == here or not os.path.abspath(here).startswith(os.path.abspath(base)):
            break
        here = os.path.dirname(here)
    for f in [os.path.join(d, n) for d in reversed(above) for n in ("Directory.Build.props", "Directory.Packages.props", "Directory.Build.targets")] + [path]:
        if f not in cache:
            try:
                e = xml(text_of(f)) if os.path.exists(f) else None
            except (ET.ParseError, OSError, ValueError):
                e = None
            cache[f] = {} if e is None else {tag(c): (c.text or "").strip() for p in e.iter() if tag(p) == "PropertyGroup" for c in p}, {} if e is None else {(c.get("Include") or c.get("Update") or "").lower(): c.get("Version") or "" for c in e.iter() if tag(c) == "PackageVersion"}
        got.update(cache[f][0])
        got.update({"@" + k: v for k, v in cache[f][1].items()})
    return got


def fill(v, values):
    for _ in range(5):
        new = re.sub(r"\$\((\w+)\)", lambda m: values.get(m[1], m[0]), v or "")
        if new == v:
            break
        v = new
    return v


def find(root):
    """Every package and library: name, version, file, line, how it was found."""
    base = root if os.path.isdir(root) else os.path.dirname(os.path.abspath(root))
    items, seen, cache = [], set(), {}

    def add(name, version, path, line, how, **more):
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        key = (name.lower(), version, rel)
        if name and key not in seen:
            seen.add(key)
            items.append(dict({"name": name, "version": version or "", "file": rel, "line": line, "how": how}, **more))
    for path in walk(root):
        name = os.path.basename(path).lower()
        rel = os.path.relpath(path, base).replace(os.sep, "/").lower()
        try:
            if name.endswith(PROJECTS) or name.endswith(".nuspec"):
                project(path, base, cache, add)
            elif name == "packages.config":
                for m, n in rows(text_of(path), r"<package\s[^>]*>"):
                    i, v = (re.search(rf'\b{k}="([^"]*)"', m[0], re.I) for k in ("id", "version"))
                    add(i[1] if i else "", v[1] if v else "", path, n, "packages.config", development='developmentDependency="true"' in m[0])
            elif name in ("packages.lock.json", "project.assets.json") or name.endswith(".deps.json") or name == "project.json":
                locked(path, name, add)
            elif name in ("paket.lock",):
                for m, n in rows(text_of(path), r"(?m)^ {4}([\w.-]+) \(([\w.+-]+)\)"):
                    add(m[1], m[2], path, n, "Paket")
            elif name.endswith((".cs", ".csx", ".cake")) and os.path.getsize(path) < 2_000_000:
                for m, n in rows(text_of(path), r"(?m)^\s*#(?::package\s+([\w.]+)@(\S+)|r\s+\"nuget:\s*([\w.]+)\s*,\s*([\w.*-]+)|(?:addin|tool)\s+\"?nuget:\?package=([\w.]+)&version=([\w.*-]+))"):
                    add(m[1] or m[3] or m[5], m[2] or m[4] or m[6], path, n, "in the source")
            elif name.endswith(assemblies.BINARY) and not re.search(r"(^|/)obj/", rel):
                for _, a, _ in assemblies.read(path):
                    if a is not None and a.managed and a.name:
                        add(a.name, a.attributes.get("AssemblyInformationalVersion", "").split("+")[0] or a.attributes.get("AssemblyFileVersion", "") or a.version, path, 0, "compiled file", target=a.target())
            elif name.endswith(".nupkg"):
                m = re.match(r"(.+?)\.(\d+\.\d[\w.-]*)\.nupkg$", os.path.basename(path), re.I)
                if m:
                    add(m[1], m[2], path, 0, "package file")
        except (OSError, ValueError, KeyError, ET.ParseError):
            continue
    return items


def rows(text, pattern, flags=0):
    for m in re.finditer(pattern, text, flags):
        yield m, text.count("\n", 0, m.start()) + 1


def project(path, base, cache, add):
    text = text_of(path)
    values = values_of(path, base, cache)
    for m, n in rows(text, r"<(PackageReference|PackageVersion|PackageDownload|GlobalPackageReference|DotNetCliToolReference|dependency)\b([^>]*?)(/>|>(.*?)</\1>)", re.S):
        head, inner = m[2], m[4] or ""
        i = re.search(r"\b(?:Include|Update|id)=\"([^\"]+)\"", head)
        v = re.search(r"\b(?:Version|VersionOverride)=\"([^\"]*)\"", head, re.I) or re.search(r"<(?:Version|VersionOverride)>\s*([^<]*?)\s*<", inner)
        if i:
            v = fill(v[1], values) if v else fill(values.get("@" + i[1].lower(), ""), values)
            for one in re.split(r"\s*;\s*", i[1]):
                add(one, v.strip("[]") if re.fullmatch(r"\[[^,]+\]", v) else v, path, n, "central version" if m[1] == "PackageVersion" else "nuspec" if m[1] == "dependency" else m[1])
    for m, n in rows(text, r"<Reference\s+Include=\"([\w.]+)(?:,\s*Version=([\d.]+)[^\"]*)?\"[^>]*>(?:(?!</Reference>).)*?<HintPath>([^<]*)", re.S):
        k = re.search(r"[\\/]packages[\\/](.+?)\.(\d+\.\d[\w.-]*)[\\/]", m[3])
        add(k[1] if k else m[1], k[2] if k else m[2] or "", path, n, "Reference with a path", hint=m[3])


def locked(path, name, add):
    text = text_of(path)
    d = json.loads(text)
    at = {}
    for i, line in enumerate(text.split("\n"), 1):
        m = re.match(r'\s*"([\w./-]+)"\s*:', line)
        if m:
            at.setdefault(m[1].lower(), i)
    if name == "packages.lock.json":
        for target in d.get("dependencies", {}).values():
            for k, x in target.items():
                if x.get("type") != "Project":
                    add(k, x.get("resolved", ""), path, at.get(k.lower(), 1), "lock file")
    elif name == "project.json":
        for k, x in (d.get("dependencies") or {}).items():
            add(k, x if isinstance(x, str) else (x or {}).get("version", ""), path, at.get(k.lower(), 1), "project.json")
    else:
        for k, x in (d.get("libraries") or {}).items():
            if x.get("type") == "package" and "/" in k:
                n, v = k.rsplit("/", 1)
                add(n, v, path, at.get(k.lower(), 1), "resolved" if name == "project.assets.json" else "deps.json")


def ask(url, data=None):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data else None, headers={"Content-Type": "application/json", "User-Agent": "csharp-security-defect-testing", "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read()
    return json.loads(gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw)


def osv(items):
    """Known weaknesses by exact version. A package without records is marked as such, never as safe."""
    done = {}
    for x in items:
        key = (x["name"], x["version"])
        if not re.match(r"\d[\w.+-]*$", x["version"]):
            x["lookup"] = "not possible: no exact version"
            continue
        if key not in done:
            ids, token = {}, None
            try:
                for _ in range(10):
                    r = ask("https://api.osv.dev/v1/query", dict({"package": {"name": x["name"], "ecosystem": "NuGet"}, "version": x["version"]}, **({"page_token": token} if token else {})))
                    for v in r.get("vulns", []):
                        name = next((a for a in [v["id"], *v.get("aliases", [])] if a.startswith(("CVE-", "MAL-"))), v["id"])
                        fixed = sorted({e["fixed"] for a in v.get("affected", []) if a.get("package", {}).get("name", "").lower() == x["name"].lower() for g in a.get("ranges", []) for e in g.get("events", []) if "fixed" in e}, key=number)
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


def deprecated(items):
    """What the makers themselves say on nuget.org."""
    done = {}
    for x in items:
        k = x["name"].lower()
        if k not in done:
            try:
                last = ask(f"https://api.nuget.org/v3/registration5-gz-semver2/{urllib.request.quote(k)}/index.json")["items"][-1]
                e = (last.get("items") or ask(last["@id"])["items"])[-1]["catalogEntry"].get("deprecation") or {}
                done[k] = f"marked deprecated by its maker ({', '.join(e.get('reasons', []))})" + (f"; {e['alternatePackage']['id']}" if e.get("alternatePackage") else "") if e else ""
            except urllib.error.HTTPError as exc:
                done[k] = "" if exc.code != 404 else "?not known at nuget.org"
            except (urllib.error.URLError, OSError, ValueError, KeyError, IndexError):
                done[k] = ""
        if done[k].startswith("?"):
            x["unknown"] = done[k][1:]
        elif done[k]:
            x["deprecated"] = done[k]


def close(name):
    """A well-known package that this name imitates, or None."""
    n = re.sub(r"[^a-z0-9]", "", name.lower())
    for k in KNOWN:
        q = re.sub(r"[^a-z0-9]", "", k)
        if name.lower() == k or k in FRIENDS and abs(len(n) - len(q)) > 1:
            continue
        if n == q or len(q) > 5 and abs(len(n) - len(q)) <= 1 and distance(n, q) == 1 or len(q) > 5 and n.startswith(q) and re.fullmatch(r"(extend|extended|ex|plus|pro|new|core2|net2|fix|fixed|update|official|helper0)", n[len(q):]) or n == q + "s":
            if name.lower() not in KNOWN:
                return k
    return None


def distance(a, b):
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        new = [i]
        for j, y in enumerate(b, 1):
            new.append(min(row[j] + 1, new[-1] + 1, row[j - 1] + (x != y)))
        row = new
    return row[-1]


def cycle(product, version, dates):
    """The longest release line in the date table that matches this version, and its last day."""
    table = dates.get(product, {})
    best = max((c for c in table if version == c or version.startswith(c + ".") or version.startswith(c + "-")), key=len, default=None)
    return (best, table[best]) if best else (None, None)


def ended(last, day):
    return bool(last) and (last.startswith(("ended", "before")) or last[:4].isdigit() and last < day)


def framework(short, dates):
    """(name for people, last day of support) of a target such as net48, net8.0-windows, netcoreapp3.1, v4.5.2 or netcf35."""
    s = short.strip().lower().split("-")[0]
    m = re.fullmatch(r"netcoreapp(\d+\.\d+)|net(\d+\.\d+)", s)
    if m:
        v = m[1] or m[2]
        if m[2] and int(v.split(".")[0]) < 5:
            return framework("v" + v, dates)
        c, last = cycle("dotnet", v, dates)
        if c is None:
            c, last = cycle("dotnet", v.split(".")[0], dates)
        return (".NET Core " if float(v) < 5 else ".NET ") + (v if float(v) < 5 else v.split(".")[0]), last
    m = re.fullmatch(r"v?(\d(?:\.\d+)*)|net(\d{2,3})", s)
    if m:
        v = m[1] or ".".join(m[2])
        table = dates.get("dotnetfx", {})
        return f".NET Framework {v}", table.get(v, table.get("4.8" if v == "4.8.0" else v))
    old = {"sl": "Silverlight", "wp": "Windows Phone", "netcf": ".NET Compact Framework", "netmf": ".NET Micro Framework", "dnx": "DNX", "dotnet": "DNX", "win": "Windows Store", "monoandroid": "Xamarin", "xamarin": "Xamarin"}
    k = next((k for k in sorted(old, key=len, reverse=True) if s.startswith(k)), None)
    return (old[k], "ended") if k and s not in ("winforms", "windows") else (None, None)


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
    """Why a person has to look at this package: [(check, reason)]."""
    why, k = [], x["name"].lower()
    if k in MALICIOUS:
        why.append(("PKG-02", MALICIOUS[k]))
    known = x.get("vulnerabilities") or []
    bad = [v for v in known if v.startswith("MAL-")]
    if bad and k not in MALICIOUS:
        why.append(("PKG-02", "reported as malicious: " + ", ".join(bad[:4])))
    if len(known) > len(bad):
        rest = [v for v in known if v not in bad]
        why.append(("PKG-01", f"{len(rest)} known: " + ", ".join(rest[:6]) + (" and more" if len(rest) > 6 else "") + (f"; fixed from {x['fixed_in']}" if x.get("fixed_in") else "")))
    elif k in OLD and re.match(r"\d", x["version"]) and x["how"] != "compiled file" and number(x["version"]) < number(OLD[k][0]):
        why.append(("OLD-06" if k == "entityframework" else "PKG-01", OLD[k][1]))
    if k not in MALICIOUS and x["how"] != "compiled file":
        like = close(x["name"])
        if like:
            why.append(("PKG-03", f"looks like {like}"))
        elif x.get("unknown") and x["how"] not in ("Reference with a path",):
            why.append(("PKG-03", x["unknown"] + "; an own package, or a name that somebody else can take"))
    if k in GONE:
        why.append(("OLD-06" if re.match(r"enterpriselibrary|identityserver", k) else "PKG-09", GONE[k]))
    elif x.get("deprecated"):
        why.append(("PKG-09", x["deprecated"]))
    return why


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project", nargs="?")
    for o in ("--osv", "--nuget", "--dates", "--refresh-dates"):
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
    if a.nuget:
        deprecated(items)
    if a.dates:
        dates = refresh(dates)
    need = 0
    for x in items:
        why = attention(x)
        x["attention"] = [f"{c}: {t}" for c, t in why]
        need += bool(why)
        print(f"{'LOOK' if why else 'ok  '} {x['name']} {x['version']}  {x['file']}{':' + str(x['line']) if x['line'] else ''} ({x['how']})" + ("  " + "; ".join(t for _, t in why) if why else "") + (f"  [{x['lookup']}]" if x.get("lookup") and not x.get("vulnerabilities") else ""))
    print(f"{len(items)} packages and libraries, {need} need attention" + ("" if a.osv else ". Known weaknesses were not looked up; use --osv") + f". Support dates as of {dates.get('as_of', 'unknown')}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"tool": "csharp-security-defect-testing/deps.py", "vulnerabilities_checked": a.osv, "dates": {k: v for k, v in dates.items() if isinstance(v, dict)}, "dates_as_of": dates.get("as_of"), "libraries": items}, fh, indent=2)
    return 1 if need else 0


if __name__ == "__main__":
    sys.exit(main())
