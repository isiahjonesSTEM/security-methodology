"""Everything beside the C# source: project files, packages, settings of IIS, WCF, ASP.NET Core and the runtime, pages, screens, containers and compiled files."""
import datetime as dt
import json
import os
import re
import xml.etree.ElementTree as ET

import assemblies
import deps
from checks_sec import KEYLIKE
from cslook import in_connection, is_test

SKIP = deps.SKIP | {"packages", "bower_components", ".nuget"}
PROJECT = (".csproj", ".vbproj", ".fsproj", ".nfproj", ".props", ".targets")
LOCAL = re.compile(r"(?i)^\w+://(localhost|127\.|\[::1\]|0\.0\.0\.0|\+|\*|host\.docker|example\.)")
SECRET = re.compile(r"(?i)(pass(word|wd|phrase|code)?|pwd|secret(_?key)?|api_?key|access_?key|private_?key|shared_?key|client_?secret|token|psk|instrumentation_?key0|account_?key)$")
EMPTY = re.compile(r"(?i)^$|^(null|none|true|false|xxx+|\*+|<.*>|\$\{.*\}|\$\(.*\)|#\{.*\}|\{\{.*\}\}|__\w+__|%.*%|your[-_ ].*|enter.*|set in .*|todo|\.+|\[.*\]|secret ?manager.*|user ?secrets?.*|key ?vault.*|@Microsoft\.KeyVault.*|env:.*)$")
WEBPAGE = (".cshtml", ".razor", ".vbhtml", ".aspx", ".ascx", ".master", ".ashx", ".asmx", ".asax", ".svc")


class Out:
    """Findings outside of the C# files, one for each check, file, line and note."""

    def __init__(self):
        self.items, self.seen = [], {}

    def add(self, rule, file, line, code, note="", names=(), once=None):
        key = (rule, file, once if once is not None else line)
        if key in self.seen:
            old = self.seen[key]
            if note and note not in old["note"] and len(old["note"]) < 300:
                old["note"] = old["note"] + "; " + note if old["note"] else note
            return
        if rule in ("SEC-02", "SEC-01", "WFM-01", "WFM-09", "PKG-07", "WIN-02"):
            code = re.sub(r'(?i)((?:password|passwd|pwd|secret|token|key|value)[\w.:-]*\s*[=:>]\s*)("[^"]*"|\'[^\']*\'|[^\s<;,]+)', r"\1<hidden>", code)
            code = re.sub(r"(?i)((?:password|pwd)\s*=\s*)[^;\"']+", r"\1<hidden>", code)
        f = {"rule": "CS-" + rule, "file": file, "line": line, "code": code.strip()[:300], "note": note[:400], "names": sorted({n for n in names if n})[:8]}
        self.seen[key] = f
        self.items.append(f)


def run(base, units, facts=None, today=None):
    out = Out()
    files = []
    for b, dirs, fs in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and d != "obj")
        files += [os.path.join(b, n) for n in sorted(fs)]
    day = (today or dt.date.today()).isoformat()
    dates = (facts or {}).get("dates") or {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    texts, names = {}, []
    for p in files:
        rel = os.path.relpath(p, base).replace(os.sep, "/")
        names.append(rel)
        low, name = rel.lower(), os.path.basename(rel).lower()
        if low.endswith(PROJECT + WEBPAGE + (".config", ".json", ".nuspec", ".manifest", ".application", ".xaml", ".axaml", ".resx", ".settings", ".sln", ".slnx", ".ps1", ".cmd", ".bat", ".sh", ".yml", ".yaml", ".xml", ".pubxml", ".user", ".env", ".service", ".ruleset", ".editorconfig", ".rsp", ".wxs", ".iss", ".proj", ".ini", ".http", ".bim")) or name.startswith("dockerfile") or name.endswith(".dockerfile") or name in (".env", "paket.dependencies"):
            if os.path.getsize(p) < 3_000_000 and not (is_test(rel) and not name.endswith(PROJECT)):
                try:
                    texts[rel] = deps.text_of(p)
                except (OSError, ValueError):
                    continue
    projects(out, texts, units, names, dates, day, base)
    browser(out, texts, units)
    unsafe(out, texts, units)
    for rel, text in texts.items():
        low, name = rel.lower(), os.path.basename(rel).lower()
        if is_test(rel):
            continue
        if low.endswith(".config") or name.endswith(".config.transform"):
            sources(out, rel, text) if name == "nuget.config" else config(out, rel, text, name, dates, day)
        elif low.endswith(".json"):
            settings(out, rel, text, name, dates, day)
        elif low.endswith(WEBPAGE):
            page(out, rel, text, name)
        elif low.endswith((".xaml", ".axaml")):
            screen(out, rel, text)
        elif name.startswith("dockerfile") or name.endswith(".dockerfile"):
            docker(out, rel, text, dates, day)
        elif low.endswith((".manifest", ".application")):
            manifest(out, rel, text)
        elif low.endswith((".resx", ".settings", ".user", ".pubxml", ".env", ".ini")) or name == ".env":
            plain(out, rel, text)
        if low.endswith((".ps1", ".cmd", ".bat", ".sh", ".yml", ".yaml", ".service", ".env", ".wxs", ".iss", ".pubxml", ".user", ".xml")) or name.startswith("dockerfile") or name == "launchsettings.json0":
            start(out, rel, text)
    packages(out, base, facts)
    compiled(out, base, files, dates, day)
    return out.items


def lines(text, pattern, flags=0):
    row = None
    for m in re.finditer(pattern, text, flags):
        row = row if row is not None else text.split("\n")
        n = text.count("\n", 0, m.start()) + 1
        yield m, n, row[n - 1] if n <= len(row) else ""


def open_comment(text, i):
    """Is this place inside an XML comment?"""
    return text.rfind("<!--", 0, i) > text.rfind("-->", 0, i)


def xmls(text, pattern, flags=0):
    for m, n, line in lines(text, pattern, flags):
        if not open_comment(text, m.start()):
            yield m, n, line


def ended(target, dates, day):
    name, last = deps.framework(target, dates)
    return f"{name}: no security fixes" + (f" since {last}" if last[:4].isdigit() else "") if name and last and deps.ended(last, day) else ""


# project files
def projects(out, texts, units, names, dates, day, base):
    tops, analyzers, nullable, locks, signed = [], False, False, any(n.lower().endswith("packages.lock.json") for n in names), False
    script = "\n".join(t for r, t in texts.items() if r.lower().endswith((".yml", ".yaml", ".ps1", ".sh", ".cmd", ".bat", ".proj")) or "dockerfile" in r.lower())
    everything = "\n".join(t for r, t in texts.items() if r.lower().endswith(PROJECT + (".editorconfig", ".rsp")))
    for rel, text in texts.items():
        low, name = rel.lower(), os.path.basename(rel).lower()
        if not low.endswith(PROJECT):
            continue
        if name == "directory.packages.props" or "<Project" not in text[:3000]:
            continue
        test = is_test(rel) or re.search(r"<IsTestProject>\s*true|Microsoft\.NET\.Test\.Sdk", text)
        if low.endswith("proj") and not test:
            tops.append((rel, text))
        project(out, rel, text, dates, day, test)
    values = lambda rel, text: everything if "Directory.Build" in " ".join(texts) else text
    for rel, text in tops:
        seen = values(rel, text)
        analyzers = re.search(r"<(EnableNETAnalyzers>\s*true|AnalysisLevel>|AnalysisMode>)|FxCopAnalyzers|NetAnalyzers|SonarAnalyzer|Roslynator|SecurityCodeScan|StyleCop", seen)
        nullable = re.search(r"<Nullable>\s*(enable|warnings)", seen)
        target = targets(text) or targets(seen)
        new = any(re.match(r"net([5-9]|[1-9]\d)\.", t) for t in target)
        if not nullable and low_code(rel, units):
            out.add("BLD-02", rel, 1, "<Project>", "Nullable is not switched on, so the compiler says nothing about null", once="nullable")
        if not analyzers and not new and low_code(rel, units):
            out.add("BLD-02", rel, 1, "<Project>", "the .NET analyzers are not switched on; before .NET 5 they are not on by themselves", once="analyzers")
        signed = signed or re.search(r"<SignAssembly>\s*true|signtool|SignFile|AzureSignTool|<SignManifests>\s*true", seen + script)
    if tops:
        rel, text = min(tops, key=lambda x: (x[0].count("/"), x[0]))
        uses = any(re.search(r"<PackageReference", t) for _, t in tops)
        if uses and not locks and "RestorePackagesWithLockFile" not in everything:
            out.add("PKG-08", rel, 1, "<Project>", "no packages.lock.json", once="lock")
        elif uses and not re.search(r"--locked-mode|RestoreLockedMode", script + everything):
            out.add("PKG-08", rel, 1, "<Project>", "there is a lock file, and no build insists on it (--locked-mode)", once="lock")
        if not signed and any(re.search(r"<OutputType>\s*(Win)?Exe", t) or "Microsoft.NET.Sdk.W" in t for _, t in tops):
            out.add("BLD-05", rel, 1, "<Project>", "nothing here signs the program", once="sign")
    for n in names:
        if re.search(r"(?i)\.(snk|pfx|p12)$", n) and not is_test(n):
            with open(os.path.join(base, n), "rb") as fh:
                private = n.lower().endswith((".pfx", ".p12")) or b"RSA2" in fh.read(64)
            if private:
                out.add("BLD-06", n, 1, os.path.basename(n), "with its private half")
    if any(n.lower().endswith("packages.config") for n in names):
        n = next(n for n in names if n.lower().endswith("packages.config"))
        out.add("OLD-07", n, 1, "packages.config", "packages.config; its scripts and imports run in Visual Studio")


def low_code(rel, units):
    folder = os.path.dirname(rel)
    return any(u.path.startswith(folder + "/") or not folder for u in units)


def targets(text):
    m = re.findall(r"<(?:TargetFrameworks?|TargetFrameworkVersion)(?:\s[^>]*)?>\s*([^<]+?)\s*<", text)
    return [t for x in m for t in x.split(";") if t and "$(" not in t]


def project(out, rel, text, dates, day, test):
    for m, n, line in xmls(text, r"<(TargetFrameworks?|TargetFrameworkVersion)(?:\s[^>]*)?>\s*([^<]+?)\s*<"):
        for t in m[2].split(";"):
            if m[1] == "TargetFrameworkVersion" and re.search(r"<TargetFrameworkIdentifier>\s*(\.NETCoreApp|\.NETStandard|WindowsPhone|Silverlight|\.NETnanoFramework)|WindowsCE|nfproj", text):
                continue
            got = ended(t, dates, day) if t.strip() and "$(" not in t else ""
            if got and not test:
                out.add("BLD-08", rel, n, line, got)
    if not re.search(r"<Project[^>]*\bSdk=|<Sdk\s|<Import[^>]*Sdk=", text) and rel.lower().endswith("proj") and "nfproj" not in rel.lower():
        out.add("OLD-07", rel, 1, text.split("\n")[0], "project format of Visual Studio 2015 and before", once="format")
    if re.search(r"WindowsCE|Smartphone|PocketPC|\.NETCompactFramework|<TargetFrameworkIdentifier>\s*WindowsCE", text):
        out.add("EMB-06", rel, 1, "<Project>", "Compact Framework", once="ce")
    if re.search(r"\.NETMicroFramework|MicroFramework\.CSharp", text):
        out.add("EMB-06", rel, 1, "<Project>", "Micro Framework", once="ce")
    if test:
        return
    for m, n, line in xmls(text, r"<(PackageReference|PackageVersion|PackageDownload)\b([^>]*?)(/>|>.*?</\1>)", re.S):
        i, v = re.search(r"\b(?:Include|Update)=\"([^\"]+)", m[0]), re.search(r"\bVersion(?:Override)?(?:=\"|>)\s*([^\"<]*)", m[0])
        if i and v and re.search(r"\*|^[\[(].*,\s*[\])]$|^[\[(][^,\])]*,", v[1]) and not re.fullmatch(r"[\[(]\d[^,]*,\s*\d[^,]*[\])]", v[1]):
            out.add("PKG-04", rel, n, line, f"{i[1]} {v[1]}")
        elif i and v and re.fullmatch(r"[\[(]\d[^,]*,\s*\d[^,]*[\])]", v[1]):
            out.add("PKG-04", rel, n, line, f"{i[1]} {v[1]}")
    for m, n, line in xmls(text, r"<(TreatWarningsAsErrors0|WarningLevel|NoWarn|EnableNETAnalyzers|RunAnalyzers|RunAnalyzersDuringBuild|NuGetAudit|NuGetAuditLevel|CheckEolTargetFramework|Nullable|AnalysisMode|EnforceCodeStyleInBuild0|RunCodeAnalysis)(?:\s[^>]*)?>\s*([^<]*?)\s*<"):
        k, v = m[1], m[2].lower()
        if k == "NoWarn":
            bad = [x for x in re.findall(r"(?:CS|CA|SYSLIB|NU|NETSDK)?\d{3,4}", m[2]) if re.match(r"NU190|SYSLIB|(CS)?0?(618|612|649|4014|1998|162|168x|219|420|728|675|665|652|472)$|(CS)?86\d\d|CA(2|3|5)\d{3}|NETSDK1138", x)]
            audit = [x for x in bad if x.startswith("NU190")]
            if audit:
                out.add("PKG-10", rel, n, line, ", ".join(audit))
            if [x for x in bad if x not in audit]:
                out.add("BLD-01", rel, n, line, ", ".join(x for x in bad if x not in audit)[:120])
        elif k == "WarningLevel" and v.isdigit() and int(v) < 4:
            out.add("BLD-01", rel, n, line, f"WarningLevel {v}")
        elif k in ("EnableNETAnalyzers", "RunAnalyzers", "RunAnalyzersDuringBuild") and v == "false" or k == "AnalysisMode" and v == "none":
            out.add("BLD-02", rel, n, line, f"{k} {v}")
        elif k == "Nullable" and v == "disable":
            out.add("BLD-02", rel, n, line, "Nullable disable")
        elif k == "NuGetAudit" and v == "false" or k == "NuGetAuditLevel" and v in ("critical", "high"):
            out.add("PKG-10", rel, n, line, f"{k} {v}")
        elif k == "CheckEolTargetFramework" and v == "false":
            out.add("BLD-01", rel, n, line, "the warning about versions without support is off")
    for m, n, line in xmls(text, r"<(EnableUnsafeBinaryFormatterSerialization|EnableUnsafeUTF7Encoding|GenerateResourceUsePreserializedResources0|InvariantGlobalization0|SuppressTfmSupportBuildWarnings)>\s*true"):
        out.add({"EnableUnsafeBinaryFormatterSerialization": "SER-11", "EnableUnsafeUTF7Encoding": "RUN-01"}.get(m[1], "BLD-01"), rel, n, line, m[1])
    for m, n, line in xmls(text, r"<RuntimeHostConfigurationOption\s+Include=\"([\w.]+)\"[^>]*Value=\"(\w+)\""):
        switch(out, rel, n, line, m[1], m[2])
    for m, n, line in xmls(text, r"<(PreBuildEvent|PostBuildEvent|Exec\s+Command=\")(?:>)?([^<\"]*(?:curl|wget|Invoke-WebRequest|DownloadFile|DownloadString|https?://|iex|\\\\\\\\|bitsadmin|certutil)[^<\"]*)", re.S):
        out.add("BLD-03", rel, n, line, re.sub(r"\s+", " ", m[2])[:120])
    for m, n, line in xmls(text, r"<DownloadFile\b[^>]*SourceUrl=\"([^\"]+)"):
        if not re.search(r"VerifyFileHash|GetFileHash", text):
            out.add("BLD-03", rel, n, line, m[1][:100])
    for m, n, line in xmls(text, r"<PropertyGroup[^>]*Release[^>]*>(.*?)</PropertyGroup>", re.S):
        k = re.search(r"<DefineConstants>[^<]*\bDEBUG\b(?!_)[^<]*<|<Optimize>\s*false", m[1])
        if k and not re.search(r"!DEBUG", k[0]):
            at = n + m[1].count("\n", 0, k.start())
            out.add("BLD-04", rel, at, k[0], "in the Release settings")
    if re.search(r"<SelfContained>\s*true|<PublishSelfContained>\s*true|<PublishAot>\s*true", text):
        m = re.search(r"<(SelfContained|PublishSelfContained|PublishAot)>\s*true", text)
        out.add("BLD-09", rel, text.count("\n", 0, m.start()) + 1, m[0], "the runtime inside gets fixes only with a new build")
    for m, n, line in xmls(text, r"<Reference\s+Include=\"([^\",]+)[^>]*>(?:(?!</Reference>).)*?<HintPath>([^<]*)", re.S):
        if not re.search(r"(?i)[\\/]packages[\\/]", m[2]):
            out.add("BLD-10", rel, n, line, f"{m[1]} from {m[2]}", once=m[1])
    for m, n, line in xmls(text, r"<(RollForward)>\s*(\w+)"):
        if m[2] in ("Major", "LatestMajor"):
            out.add("RUN-04", rel, n, line, f"RollForward {m[2]}")
    for m, n, line in xmls(text, r"<(LangVersion)>\s*(preview)"):
        out.add("BLD-01", rel, n, line, "LangVersion preview: parts of the language that can still change")
    for m, n, line in xmls(text, r"<(GenerateManifests|InstallUrl|PublishUrl|BootstrapperEnabled|SignManifests|TargetZone)>\s*([^<]*)"):
        if m[1] in ("InstallUrl", "PublishUrl") and m[2].startswith("http://") or m[1] == "SignManifests" and m[2].strip() == "false" and re.search(r"<GenerateManifests>\s*true", text):
            out.add("WIN-05", rel, n, line, f"{m[1]} {m[2]}".strip()[:100])


def unsafe(out, texts, units):
    """The right to use pointers, and nobody uses it."""
    for rel, text in texts.items():
        m = re.search(r"<AllowUnsafeBlocks>\s*true", text)
        if m and rel.lower().endswith("proj") and not is_test(rel):
            folder = os.path.dirname(rel)
            mine = [u for u in units if u.path.startswith(folder + "/") or not folder]
            if mine and not any(re.search(r"\bunsafe\b|\bfixed\s*\(|LibraryImport|SkipLocalsInit|\bdelegate\*", u.source) for u in mine):
                out.add("UNS-06", rel, text.count("\n", 0, m.start()) + 1, m[0], "no unsafe code in this project")


def browser(out, texts, units):
    """Blazor WebAssembly: everything in this project goes to the browser."""
    for rel, text in texts.items():
        if rel.lower().endswith(".csproj") and re.search(r"Sdk=\"Microsoft\.NET\.Sdk\.BlazorWebAssembly|Components\.WebAssembly\"", text):
            folder = os.path.dirname(rel)
            for u in units:
                if u.path.startswith(folder + "/") or not folder:
                    for i, line in enumerate(u.lines, 1):
                        if re.search(r"new\s+(SqlConnection|NpgsqlConnection|MySqlConnection)\(|(?i:const\s+string\s+\w*(password|secret|api_?key|connection_?string)\w*\s*=\s*\")", line):
                            out.add("FRM-08", u.path, i, re.sub(r'"[^"]*"', '"<hidden>"', line), "this file is sent to the browser")
            for other, body in texts.items():
                if re.search(r"(^|/)wwwroot/appsettings[\w.]*\.json$", other) and (other.startswith(folder + "/") or not folder):
                    for m, n, line in lines(body, r"\"(\w*(?:[Pp]assword|[Ss]ecret|[Aa]pi_?[Kk]ey|[Cc]onnection[Ss]tring)\w*)\"\s*:\s*\"[^\"]+"):
                        out.add("FRM-08", other, n, re.sub(r':\s*"[^"]*"', ': "<hidden>"', line), f"{m[1]} is sent to the browser")


def packages(out, base, facts):
    libs = (facts or {}).get("libraries")
    for x in libs if libs is not None else deps.find(base):
        for rule, why in deps.attention(x):
            if x["how"] == "compiled file" and rule == "PKG-01":
                rule = "ASM-05"
            if is_test(x["file"]) and rule not in ("PKG-02", "PKG-03"):
                continue
            shown = f"{x['name']} {x['version']}".strip()
            out.add(rule, x["file"], x["line"], shown, f"{shown}: {why}", once=shown.lower())
        if x["name"].lower() == "system.runtime.serialization.formatters" and re.match(r"(8\.1|9|1\d)", x["version"] or ""):
            out.add("SER-11", x["file"], x["line"], x["name"], "the compatibility package brings BinaryFormatter back", once="formatter")


def sources(out, rel, text):
    here = [(m, n, line) for m, n, line in xmls(text, r"<add\s+key=\"([^\"]+)\"\s+value=\"([^\"]+)\"[^>]*>") if text.rfind("<packageSources>", 0, m.start()) > text.rfind("</packageSources>", 0, m.start())]
    many = [x for x in here if not re.match(r"[A-Za-z]:|\\\\|\.|/", x[0][2])]
    for m, n, line in here:
        if m[2].startswith("http://") and not LOCAL.match(m[2]):
            out.add("PKG-06", rel, n, line, m[2][:80])
        elif "allowInsecureConnections=\"true\"" in m[0]:
            out.add("PKG-06", rel, n, line, "allowInsecureConnections")
    if len(many) > 1 and "<packageSourceMapping" not in text:
        out.add("PKG-05", rel, many[0][1], many[0][2], f"{len(many)} sources, and every package may come from each of them")
    elif many and "<clear" not in text and any("nuget.org" not in x[0][2] for x in many):
        out.add("PKG-05", rel, many[0][1], many[0][2], "without <clear />, sources of the computer are used as well")
    for m, n, line in xmls(text, r"key=\"ClearTextPassword\"\s+value=\"([^\"]+)\""):
        if not re.match(r"%\w+%$", m[1]):
            out.add("PKG-07", rel, n, line, "ClearTextPassword")


# web.config, app.config and machine.config
def config(out, rel, text, name, dates, day):
    row = text.split("\n")

    def has(rule, pattern, note="", flags=0, names=()):
        for m, n, line in xmls(text, pattern, flags):
            out.add(rule, rel, n, line, note or re.sub(r"\s+", " ", m[0])[:100], names)
    web = "web" in name or "<system.web" in text or "<system.webServer" in text
    for m, n, line in xmls(text, r"<machineKey\b[^>]*>", re.S):
        k = re.search(r"(validationKey|decryptionKey)=\"(?!AutoGenerate)[0-9A-Fa-f]{16,}", m[0])
        if k:
            out.add("WFM-01", rel, n, line, k[1])
        if re.search(r"validation=\"(MD5|3DES|SHA1|None)\"", m[0], re.I) or re.search(r"decryption=\"(DES|3DES)\"", m[0], re.I):
            out.add("CRY-02", rel, n, line, "machineKey with a broken algorithm")
    has("WFM-02", r"enableViewStateMac=\"false\"|aspnet:AllowInsecureDeserialization\"\s+value=\"true|viewStateEncryptionMode=\"Never\"")
    has("WFM-04", r"validateRequest=\"false\"|requestValidationMode=\"[0-2]\.0\"|aspnet:UseLegacyRequestUrlGeneration0")
    has("WFM-05", r"<compilation\b[^>]*debug=\"true\"")
    has("WFM-06", r"<customErrors\b[^>]*mode=\"Off\"|<httpErrors\b[^>]*errorMode=\"Detailed\"|<deployment\s+retail=\"false\"")
    has("WFM-07", r"<trace\b(?=[^>]*enabled=\"true\")(?![^>]*localOnly=\"true\")[^>]*>|<security\s+allowRemoteAccess=\"(1|true|yes)\"|elmah\.mvc\.requiresAuthentication\"\s+value=\"false")
    has("WFM-08", r"<httpCookies\b[^>]*(?:httpOnlyCookies|requireSSL)=\"false\"|cookieless=\"(?:true|UseUri|AutoDetect|UseDeviceProfile)\"")
    if web and "<system.web" in text and "<httpCookies" not in text and re.search(r"<(authentication|sessionState|compilation)\b", text):
        i = text.index("<system.web")
        out.add("WFM-08", rel, text.count("\n", 0, i) + 1, "<system.web>", "httpCookies is missing, so cookies go without requireSSL and httpOnlyCookies", once="cookies")
    for m, n, line in xmls(text, r"<authorization>(.*?)</authorization>", re.S):
        i, j = m[1].find('<allow users="*"'), m[1].find("<deny")
        if i >= 0 and (j < 0 or i < j):
            out.add("WFM-10", rel, n + m[1].count("\n", 0, i), '<allow users="*"', "everybody, before any other rule")
    for m, n, line in xmls(text, r"<location\s+path=\"([^\"]*(?:admin|manage|config|setup)[^\"]*)\"[^>]*>(.*?)</location>", re.S | re.I):
        if "<deny" not in m[2]:
            out.add("WFM-10", rel, n, line, f"{m[1]} without <deny>")
    for m, n, line in xmls(text, r"<forms\b[^>]*>"):
        if 'requireSSL="true"' not in m[0]:
            out.add("WFM-11", rel, n, line, "requireSSL is not true")
        t = re.search(r"timeout=\"(\d+)\"", m[0])
        if t and int(t[1]) > 10080:
            out.add("ACC-05", rel, n, line, f"{int(t[1]) // 1440} days")
        if re.search(r"protection=\"(None|Encryption|Validation)\"", m[0]):
            out.add("ACC-05", rel, n, line, "ticket without full protection")
        if 'enableCrossAppRedirects="true"' in m[0]:
            out.add("WEB-02", rel, n, line, "enableCrossAppRedirects")
    if re.search(r"<basicAuthentication\s+enabled=\"true\"", text) and not re.search(r"sslFlags=\"[^\"]*Ssl", text):
        has("WFM-11", r"<basicAuthentication\s+enabled=\"true\"", "Basic login without TLS")
    has("WFM-12", r"<directoryBrowse\s+enabled=\"true\"|<add\b[^>]*verb=\"[^\"]*(?:PUT|DELETE|TRACE|PROPFIND)[^\"]*\"[^>]*(?:WebDAV|StaticFile)[^>]*>|<handlers\s+accessPolicy=\"[^\"]*Write|<add\b[^>]*path=\"\*\"[^>]*verb=\"\*\"[^>]*StaticFile")
    for m, n, line in xmls(text, r"<httpRuntime\b[^>]*>"):
        t = re.search(r"targetFramework=\"([\d.]+)\"", m[0])
        if not t:
            out.add("WFM-13", rel, n, line, "httpRuntime without targetFramework keeps the behavior of 4.0")
        elif deps.number(t[1]) < [4, 7]:
            out.add("WFM-13", rel, n, line, f"httpRuntime targetFramework {t[1]}")
        k = re.search(r"maxRequestLength=\"(\d+)\"", m[0])
        if k and int(k[1]) > 1_000_000:
            out.add("WEB-10", rel, n, line, f"maxRequestLength {k[1]} KB")
        if re.search(r"enableVersionHeader=\"true\"", m[0]):
            out.add("WEB-09", rel, n, line, "enableVersionHeader")
    for m, n, line in xmls(text, r"maxAllowedContentLength=\"(\d+)\""):
        if int(m[1]) > 1_000_000_000:
            out.add("WEB-10", rel, n, line, f"maxAllowedContentLength {m[1]}")
    has("WEB-06", r"Access-Control-Allow-Origin\"\s+value=\"\*\"")
    has("ACC-10", r"minRequiredPasswordLength=\"[0-7]\"|passwordFormat=\"(?:Clear|Encrypted)\"")
    has("ACC-06", r"maxInvalidPasswordAttempts=\"(?:[1-9]\d{2,}|2147483647)\"")
    for m, n, line in xmls(text, r"<sessionState\b[^>]*timeout=\"(\d+)\""):
        if int(m[1]) > 720:
            out.add("ACC-05", rel, n, line, f"session of {int(m[1]) // 60} hours")
    for m, n, line in xmls(text, r"<identity\b[^>]*impersonate=\"true\"[^>]*password=\"([^\"]+)|<(?:user|network)\b[^>]*\b(?:password)=\"([^\"]+)|<credentials\b[^>]*passwordFormat=\"Clear\"|<processModel\b[^>]*password=\"(?!AutoGenerate)([^\"]+)"):
        if not EMPTY.match(m[1] or m[2] or m[3] or "x"):
            out.add("WFM-09", rel, n, line, re.sub(r"\"[^\"]*\"", '""', m[0])[:80])
    for m, n, line in xmls(text, r"connectionString=\"([^\"]*)\""):
        v = m[1].replace("&quot;", '"').replace("&amp;", "&")
        connection(out, rel, n, line, v, "WFM-09")
    for m, n, line in xmls(text, r"<add\s+key=\"([^\"]+)\"\s+value=\"([^\"]*)\""):
        k, v = m[1], m[2]
        if in_connection(v):
            connection(out, rel, n, line, v, "WFM-09")
        elif SECRET.search(k.split(":")[-1].split(".")[-1]) and not EMPTY.match(v) and len(v) > 2 or KEYLIKE.search(v):
            out.add("SEC-02", rel, n, line, k)
        elif re.match(r"(?i)(http|ftp|ws|ldap|mqtt)://", v) and not LOCAL.match(v) and re.search(r"(?i)url|uri|address|endpoint|server|service|host", k):
            out.add("NET-02", rel, n, line, f"{k}: {v[:60]}")
        elif k.startswith(("aspnet:", "Switch.", "System.")) and v.lower() in ("true", "false"):
            switch(out, rel, n, line, k, v)
        elif re.search(r"(?i)owin:AutomaticAppStartup0|PreserveLoginUrl0", k):
            continue
    for m, n, line in xmls(text, r"<setting\s+name=\"([^\"]+)\"[^>]*>\s*<value>([^<]*)</value>", re.S):
        if in_connection(m[2]):
            connection(out, rel, n, line, m[2], "WFM-09")
        elif SECRET.search(m[1]) and not EMPTY.match(m[2].strip()) and len(m[2].strip()) > 2:
            out.add("SEC-02", rel, n, line, m[1])
    # WCF and Remoting
    has("RMT-01", r"<system\.runtime\.remoting>|typeFilterLevel=\"Full\"")
    for m, n, line in xmls(text, r"<security\s+mode=\"None\"|<netTcpSecurity0"):
        out.add("RMT-02", rel, n, line, "security mode None")
    if re.search(r"basicHttpBinding|webHttpBinding", text) and re.search(r"<services>", text) and not re.search(r"<security\s+mode=\"(Transport|TransportWithMessageCredential|Message)\"", text):
        has("RMT-02", r"<endpoint\b[^>]*binding=\"(?:basicHttpBinding|webHttpBinding)\"", "without <security mode=\"Transport\">")
    has("RMT-03", r"clientCredentialType=\"None\"")
    has("RMT-04", r"includeExceptionDetailInFaults=\"true\"")
    has("RMT-05", r"httpGetEnabled=\"true\"|httpsGetEnabled=\"true\"|contract=\"IMetadataExchange\"")
    for m, n, line in xmls(text, r"(maxReceivedMessageSize|maxBufferSize|maxStringContentLength|maxArrayLength|maxBufferPoolSize|maxItemsInObjectGraph)=\"(2147483647|9223372036854775807)\""):
        out.add("RMT-06", rel, n, line, m[1])
    has("LOG-01", r"<messageLogging\b[^>]*logEntireMessage=\"true\"|logKnownPii=\"true\"")
    has("WEB-09", r"<serviceDebug\b[^>]*httpHelpPageEnabled=\"true\"|<protocols>\s*<add\s+name=\"Documentation0")
    # runtime
    has("RUN-01", r"<(?:NetFx40_LegacySecurityPolicy|legacyCasPolicy|useLegacyJit|Thread_UseAllCpuGroups0|generatePublisherEvidence0)\s+enabled=\"(?:true|1)\"")
    has("RUN-02", r"<loadFromRemoteSources\s+enabled=\"true\"|<trust\s+[^>]*level=\"(?:High|Medium|Low|Minimal)\"|<bypassTrustedAppStrongNames\s+enabled=\"true\"", "")
    has("RUN-05", r"<legacyUnhandledExceptionPolicy\s+enabled=\"(?:true|1)\"|<legacyUnhandledExceptionPolicy|<ThrowUnobservedTaskExceptions\s+enabled=\"false\"")
    for m, n, line in xmls(text, r"<AppContextSwitchOverrides\s+value=\"([^\"]*)\""):
        for one in m[1].split(";"):
            if "=" in one:
                switch(out, rel, n, line, *one.split("=", 1))
    for m, n, line in xmls(text, r"<supportedRuntime\s+version=\"(v[\d.]+)\"(?:\s+sku=\"\.NETFramework,Version=(v[\d.]+))?"):
        got = ended(m[2] or {"v1.0.3705": "v1.0", "v1.1.4322": "v1.1"}.get(m[1], "v4.8"), dates, day)
        if got:
            out.add("BLD-08", rel, n, line, got)
    has("TLS-04", r"checkCertificateRevocationList=\"false\"|revocationMode=\"NoCheck\"")
    has("TLS-01", r"certificateValidationMode=\"None\"")
    has("SER-08", r"System\.Windows\.Forms\.DisableDataGridView0")
    has("PRT-01", r"<(?:\w+:)?SecurityMode>\s*None|<(?:\w+:)?SecurityPolicyUri>[^<]*#None|<(?:\w+:)?TokenType>\s*Anonymous", "", re.S)
    has("PRT-02", r"<(?:\w+:)?AutoAcceptUntrustedCertificates>\s*true")
    has("PRT-03", r"<(?:\w+:)?SecurityPolicyUri>[^<]*#(?:Basic128Rsa15|Basic256)\s*<")
    logs = re.search(r"<level\s+value=\"(DEBUG|ALL|TRACE)\"|minlevel=\"(Trace|Debug)\"", text)
    if logs and re.search(r"release|prod", name):
        has("RUN-06", re.escape(logs[0]), "log level")
    del row


SWITCHES = {"switch.system.net.dontenablestrongcrypto": ("TLS-02", "true", "old TLS versions are used"), "switch.system.servicemodel.dontenablesystemdefaulttlsversions": ("TLS-02", "true", "old TLS versions are used"), "switch.system.net.dontenablesystemdefaulttlsversions": ("TLS-02", "true", "old TLS versions are used"),
            "switch.system.net.dontcheckcertificateekus": ("TLS-03", "true", "the purpose of a certificate is not checked"), "switch.system.identitymodel.disablemultipledncentriesinsancertificate": ("TLS-03", "true", ""), "switch.system.xml.allowdefaultresolver": ("XML-01", "true", "XML follows references again"),
            "switch.system.xml.dontthrowoninvalidsurrogatepairs": ("RUN-01", "true", ""), "switch.system.xml.ignoreemptykeysequences": ("RUN-01", "true", ""), "switch.system.io.uselegacypathhandling": ("RUN-01", "true", "paths are checked in the old way"), "switch.system.io.blocklongpaths": ("RUN-01", "true", ""), "switch.system.io.compression.zipfile.usebackslash": ("RUN-01", "true", ""),
            "switch.system.security.cryptography.xml.uselegacysignedxml0": ("RUN-01", "true", ""), "switch.system.security.cryptography.uselegacyfipsthrow": ("RUN-01", "true", ""), "switch.system.security.cryptography.pkcs.uselegacydecryption": ("RUN-01", "true", ""), "switch.system.windows.forms.donotloadlatestricheditcontrol": ("RUN-01", "true", ""),
            "system.runtime.serialization.enableunsafebinaryformatterserialization": ("SER-11", "true", "BinaryFormatter is switched on again"), "system.text.encoding.enableunsafeutf7encoding": ("RUN-01", "true", "UTF-7"), "system.resources.extensions.usebinaryformatter": ("SER-11", "true", "resources through BinaryFormatter"),
            "windows.forms.clipboard.enableunsafebinaryformatterserialization": ("SER-11", "true", "clipboard through BinaryFormatter"), "system.net.http.usesocketshttphandler": ("RUN-01", "false", "the old HTTP client"), "system.net.security.nocheckcertificaterevocation0": ("TLS-04", "true", ""), "switch.microsoft.aspnetcore.server.kestrel.experimentalwebtransportandh3datagrams0": ("RUN-01", "true", ""),
            "system.net.http.socketshttphandler.http2unencryptedsupport": ("NET-02", "true", "HTTP/2 without TLS"), "system.data.enableunsafedeserialization0": ("SER-06", "true", ""), "switch.system.data.allowarbitrarydatasettypeinstantiation": ("SER-06", "true", "DataSet makes objects of every type"), "aspnet:allowrelaxedhttpusername": ("RUN-01", "true", ""), "aspnet:uselegacyencryption": ("WFM-02", "true", "the weak encryption of 2010"),
            "aspnet:uselegacymachinekeyencryption": ("WFM-02", "true", ""), "aspnet:allowrelaxedrelativeurl": ("RUN-01", "true", ""), "aspnet:uselegacyformsauthenticationticketcompatibility": ("ACC-05", "true", ""), "aspnet:maxhttpcollectionkeys0": ("WEB-10", "true", ""), "aspnet:allowanonymousimpersonation": ("ACC-13", "true", ""), "aspnet:scriptresourceallownonjsfiles": ("WEB-12", "true", "")}


def switch(out, rel, n, line, key, value):
    got = SWITCHES.get(key.strip().lower())
    if got and value.strip().lower() == got[1]:
        out.add(got[0], rel, n, line, f"{key.strip()}={value.strip()}" + (f": {got[2]}" if got[2] else ""), once=key.lower())


def connection(out, rel, n, line, v, rule):
    if in_connection(v) and not EMPTY.match(in_connection(v)):
        out.add(rule, rel, n, line, "connection text with a password")
    if re.search(r"(?i)(user id|uid|username)\s*=\s*(sa|root|postgres|sys|admin(istrator)?)\s*(;|$)", v):
        out.add("SQL-11", rel, n, line, "administrator of the database")
    if re.search(r"(?i)encrypt\s*=\s*(false|no|optional)|trust\s*server\s*certificate\s*=\s*(true|yes)|ssl\s*mode\s*=\s*(none|disabled?|preferred)", v) and not re.search(r"(?i)\(localdb\)|server\s*=\s*(localhost|\.|127\.)", v):
        out.add("SQL-12", rel, n, line, re.search(r"(?i)encrypt\s*=\s*\w+|trust\s*server\s*certificate\s*=\s*\w+|ssl\s*mode\s*=\s*\w+", v)[0])


# JSON settings
def flat(d, path=""):
    if isinstance(d, dict):
        for k, v in d.items():
            yield from flat(v, f"{path}:{k}" if path else str(k))
    elif isinstance(d, list):
        for i, v in enumerate(d):
            yield from flat(v, f"{path}:{i}")
    else:
        yield path, d


def clean_json(text):
    """JSON without comments and commas at the end."""
    text = re.sub(r'("(?:[^"\\\n]|\\.)*")|//[^\n]*|/\*.*?\*/', lambda m: m[1] or "", text, flags=re.S)
    return re.sub(r",(\s*[}\]])", r"\1", text)


def settings(out, rel, text, name, dates, day):
    if name in ("package.json", "package-lock.json", "packages.lock.json", "project.assets.json", "tsconfig.json", "bower.json", "libman.json") or name.endswith((".deps.json", ".sarif.json")):
        return
    try:
        d = json.loads(clean_json(text))
    except (ValueError, RecursionError):
        return
    row = text.split("\n")
    used = set()

    def at(path):
        last = path.split(":")[-1] if not path.split(":")[-1].isdigit() else path.split(":")[-2]
        for i, line in enumerate(row, 1):
            if f'"{last}"' in line and (i, last) not in used:
                used.add((i, last))
                return i, line
        return 1, ""
    dev = re.search(r"(?i)development|local|debug|test|sample|example", name)
    if name == "global.json":
        v = (d.get("sdk") or {}) if isinstance(d, dict) else {}
        if v.get("version"):
            c, last = deps.cycle("dotnet", ".".join(v["version"].split(".")[:2]) if v["version"][0] in "123" and v["version"][1] == "." else v["version"].split(".")[0], dates)
            if last and deps.ended(last, day):
                out.add("OLD-07", rel, *at("version"), f"SDK {v['version']}: no security fixes since {last}")
        if str(v.get("rollForward", "")).lower() in ("major", "latestmajor"):
            out.add("RUN-04", rel, *at("rollForward"), f"rollForward {v['rollForward']}")
        return
    if not (name.startswith(("appsettings", "secrets", "launchsettings", "hosting", "config", "settings", "connection", "local.settings", "nlog", "serilog")) or name.endswith((".runtimeconfig.json", ".runtimeconfig.template.json", "settings.json", "config.json"))):
        return
    for path, v in flat(d):
        key, last, s = path.lower(), path.split(":")[-1], "" if v is None else str(v)
        if name.endswith(("runtimeconfig.json", "runtimeconfig.template.json")):
            if last in ("version", "Microsoft.NETCore.App") or key.endswith("framework:version") or key.endswith("tfm"):
                got = ended(s if key.endswith("tfm") else "net" + ".".join(s.split(".")[:2]) if s[:1].isdigit() and int(s.split(".")[0]) >= 5 else "netcoreapp" + ".".join(s.split(".")[:2]), dates, day) if re.search(r"\d", s) else ""
                if got:
                    out.add("ASM-01", rel, *at(path), got, once="runtime")
            if last.lower() == "rollforward" and s.lower() in ("major", "latestmajor"):
                out.add("RUN-04", rel, *at(path), f"rollForward {s}")
            for k in SWITCHES:
                if key.endswith(k):
                    switch(out, rel, *at(path), k, s)
            continue
        if in_connection(s) or re.search(r"(?i)(server|data source|host)\s*=[^;]*;", s):
            connection(out, rel, *at(path), s, "SEC-02")
        elif (SECRET.search(last) or KEYLIKE.search(s)) and isinstance(v, str) and not EMPTY.match(s) and len(s) > 2 and not re.search(r"(?i)path|file|url|name|policy|scheme|header", last):
            out.add("SEC-02", rel, *at(path), path + ("; a file for development, still in the source" if dev else ""))
        elif re.match(r"(?i)(http|ftp|ws|ldap|mqtt|amqp|redis)://", s) and not LOCAL.match(s) and not name.startswith("launch") and not re.search(r"(?i)schema|\$|license|docs?$|namespace", path) and re.search(r"(?i)url|uri|address|endpoint|server|service|host|authority|broker", path):
            out.add("PRT-07" if s.lower().startswith("mqtt") else "NET-02", rel, *at(path), f"{path}: {s[:60]}")
        if dev:
            continue
        if last.lower() == "allowedhosts" and s == "*":
            out.add("RUN-06", rel, *at(path), "AllowedHosts is *")
        elif re.search(r"(?i)log(ging)?.*:(default|microsoft(\.aspnetcore)?|minimumlevel)$|minimumlevel(:default)?$", path) and s.lower() in ("debug", "trace", "verbose"):
            out.add("RUN-06", rel, *at(path), f"{path}: {s}")
        elif re.search(r"(?i)(aspnetcore|dotnet)_environment$", last) and s.lower() == "development" and not name.startswith("launch"):
            out.add("RUN-03", rel, *at(path), f"{last}: {s}")
        elif re.search(r"(?i)detailederrors$|includeerrordetails$", last) and s.lower() == "true":
            out.add("FRM-10", rel, *at(path), f"{path}: {s}")
        elif re.search(r"(?i)kestrel:endpoints:\w+:url$", path) and re.match(r"http://(\*|\+|0\.0\.0\.0|\[::\])", s) or key == "urls" and re.search(r"http://(\*|\+|0\.0\.0\.0)", s):
            out.add("FRM-03", rel, *at(path), f"{path}: {s}")
        elif re.search(r"(?i)kestrel:.*ssl?protocols", path) and re.search(r"(?i)\b(tls|tls11|ssl3)$", s):
            out.add("TLS-02", rel, *at(path), f"{path}: {s}")
        elif re.search(r"(?i)autoaccept(untrusted)?certificates?$|allowuntrusted", last) and s.lower() == "true":
            out.add("PRT-02", rel, *at(path), f"{path}: {s}")
        elif re.search(r"(?i)securitymode$|securitypolicy$", last) and s.lower() == "none":
            out.add("PRT-01", rel, *at(path), f"{path}: {s}")
        elif re.search(r"(?i)(cors|allowed)\w*origins?(:\d+)?$", path) and s == "*":
            out.add("WEB-06", rel, *at(path), f"{path}: *")
        elif re.search(r"(?i)auto_?login|simulat(ion|e)(mode)?$|demo_?mode$", last) and s.lower() == "true":
            out.add("ACC-14" if "login" in last.lower() else "SAF-10", rel, *at(path), f"{path}: {s}")


# pages
def page(out, rel, text, name):
    aspx = name.endswith((".aspx", ".ascx", ".master"))

    def has(rule, pattern, note="", flags=0):
        for m, n, line in lines(text, pattern, flags):
            out.add(rule, rel, n, line, note or re.sub(r"\s+", " ", m[0])[:100])
    if aspx:
        for m, n, line in lines(text, r"<%=\s*(.+?)%>", re.S):
            if re.search(r"Request|QueryString|Eval\(|Session|\.Text\b|Params|Model\.", m[1]) and not re.search(r"Encode|ToInt|int\.Parse|GetRouteUrl|ResolveUrl", m[1]):
                out.add("WEB-01", rel, n, line, m[0][:100])
        for m, n, line in lines(text, r"<%#\s*(.+?)%>", re.S):
            if re.search(r"Eval\(|Bind\(|Request", m[1]) and "Encode" not in m[1] and not re.search(r"(Text|Value)=[\"']<%#\s*Bind", line) and re.search(r">\s*<%#", line):
                out.add("WEB-01", rel, n, line, m[0][:100] + "; <%: and <%#: encode")
        has("WFM-02", r"(?i)EnableViewStateMac=[\"']false|ViewStateEncryptionMode=[\"']Never")
        has("WFM-04", r"(?i)<%@\s*Page[^%]*ValidateRequest=[\"']false[^%]*%>")
        has("WFM-07", r"(?i)<%@\s*Page[^%]*Trace=[\"']true[^%]*%>")
        has("WFM-05", r"(?i)<%@\s*Page[^%]*Debug=[\"']true[^%]*%>")
        has("WEB-01", r"(?i)<asp:(?:Literal)\b[^>]*Mode=[\"']PassThrough")
    else:
        for m, n, line in lines(text, r"@(?:Html\.Raw|new\s+(?:HtmlString|MarkupString))\s*\(\s*([^\n]*)|@\(\(MarkupString\)\s*([^\n)]+)"):
            v = m[1] or m[2] or ""
            if not re.match(r"\s*(\"[^\"]*\"\s*\)|Json\.Serialize|JsonSerializer|JsonConvert)", v):
                out.add("FRM-07", rel, n, line, m[0][:100])
        for m, n, line in lines(text, r"<script\b[^>]*>(.*?)</script>", re.S | re.I):
            for k in re.finditer(r"['\"]@(?!Url|Html|Json|Href|section|\()(\w[\w.\[\]\"]*)|\bvar\s+\w+\s*=\s*@(?!Html\.Raw\(Json|Json|JsonSer|Url)(\w[\w.]*)", m[1]):
                at = n + m[1].count("\n", 0, k.start())
                out.add("FRM-07", rel, at, k[0], "a value from the page inside of JavaScript")
        for m, n, line in lines(text, r"\s(?:href|src)=[\"']@(?!Url|Href|\(|Html)(\w[\w.]*(?:Url|Link|Uri|Href|Website)\w*)[\"']", re.I):
            out.add("FRM-07", rel, n, line, f"{m[1]} can be javascript:")
        if name.endswith((".cshtml", ".vbhtml")):
            for m, n, line in lines(text, r"<form\b[^>]*method=[\"']post[\"'][^>]*>(.*?)</form>", re.S | re.I):
                if "AntiForgeryToken" not in m[1] and not re.search(r"asp-(action|controller|page|antiforgery)", m[0][:300]) and "action=" in m[0][:300]:
                    out.add("WEB-04", rel, n, line, "a form without a token against foreign calls")
        if name.endswith(".razor"):
            has("FRM-04", r"(?m)^@attribute\s+\[AllowAnonymous\]")
    for m, n, line in lines(text, r"<input\b(?=[^>]*\bname=[\"']?\w*(?:pass(?:word|wd)?|pwd|pin)\b)(?=[^>]*\btype=[\"']?text)[^>]*>|<asp:TextBox\b(?=[^>]*\bID=[\"']\w*(?:Password|Pwd|Pin)\b)(?![^>]*TextMode=[\"']Password)[^>]*>", re.I):
        out.add("GUI-06", rel, n, line, m[0][:100])
    for m, n, line in lines(text, r"<form\b[^>]*method=[\"']get[\"'][^>]*>(?:(?!</form>).)*?type=[\"']password", re.I | re.S):
        out.add("SEC-03", rel, n, line, "the form puts the password into the address")
    for m, n, line in lines(text, r"\b(?:var|const|let|string)\s+\w*(?:password|secret|apiKey|token)\w*\s*=\s*[\"']([^\"'@<{]{4,})[\"']", re.I):
        if not EMPTY.match(m[1]):
            out.add("SEC-01", rel, n, line, "in a page")


def screen(out, rel, text):
    for m, n, line in xmls(text, r"<ObjectDataProvider\b[^>]*(?:MethodName|ObjectType)=\"([^\"]*(?:Process|Start|Assembly)[^\"]*)"):
        out.add("SER-08", rel, n, line, m[1])
    for m, n, line in xmls(text, r"<(PasswordBox|TextBox)\b[^>]*(?:x:)?Name=\"([^\"]*(?:[pP]assword|[pP]wd|Pin)[^\"]*)\"[^>]*>"):
        if m[1] == "TextBox":
            out.add("GUI-06", rel, n, line, f"{m[2]} is a TextBox")
    for m, n, line in xmls(text, r"<(?:DataTrigger|Trigger)\b[^>]*>(.*?)</(?:DataTrigger|Trigger)>", re.S):
        if re.search(r"Property=\"(Background|Foreground|Fill|Stroke)\"\s+Value=\"(Red|Green|Lime|Yellow|#)", m[1]) and not re.search(r"Property=\"(Text|Content|Visibility|Source|Data|ToolTip)\"", m[1]) and re.search(r"(?i)alarm|state|status|running|fault|open", m[0]):
            out.add("GUI-10", rel, n, line, "only the color changes", once="color")
    for m, n, line in xmls(text, r"<WebBrowser\b|<wv2:WebView2\b[^>]*Source=\"http://[^\"]*"):
        if "http://" in m[0]:
            out.add("GUI-09", rel, n, line, m[0][:80])


def manifest(out, rel, text):
    for m, n, line in xmls(text, r"requestedExecutionLevel\s[^>]*level=\"(requireAdministrator|highestAvailable)\"|uiAccess=\"true\""):
        out.add("WIN-02", rel, n, line, m[1] or "uiAccess")
    for m, n, line in xmls(text, r"<PermissionSet\b[^>]*Unrestricted=\"true\"|deploymentProvider\s+codebase=\"http://[^\"]*|publicKeyToken=\"0000000000000000\""):
        out.add("WIN-05", rel, n, line, m[0][:80])


def plain(out, rel, text):
    for m, n, line in lines(text, r"(?m)^\s*(?:export\s+)?([\w.:-]+)\s*=\s*[\"']?([^\"'\n]+)|<data\s+name=\"([^\"]+)\"[^>]*>\s*<value>([^<]+)|<Setting\s+Name=\"([^\"]+)\"[^>]*>\s*<Value[^>]*>([^<]+)|<(\w*Password\w*)>([^<]+)<"):
        k, v = next(((m[i], (m[i + 1] or "").strip()) for i in (1, 3, 5, 7) if m[i]), ("", ""))
        if in_connection(v):
            connection(out, rel, n, line, v, "SEC-02")
        elif (SECRET.search(k) or k in ("Password",)) and not EMPTY.match(v) and len(v) > 2 and " " not in v and not rel.lower().endswith((".resx",)) or KEYLIKE.search(v):
            out.add("SEC-02", rel, n, line, k)


# start commands, services, installers and containers
def start(out, rel, text):
    for m, n, line in lines(text, r"(?i)(ASPNETCORE_ENVIRONMENT|DOTNET_ENVIRONMENT)[\"']?\s*(?:value=|[=:])\s*[\"']?Development\b"):
        if not line.strip().startswith(("#", "//", "REM")) and not re.search(r"(?i)docker-compose\.(override|dev)|\.dev\.|local", rel):
            out.add("RUN-03", rel, n, line, m[0][:60])
    for m, n, line in lines(text, r"DOTNET_DiagnosticPorts\s*[=:]\s*\S+|DOTNET_EnableDiagnostics[=:]\s*1|COMPlus_EnableDiagnostics=1"):
        out.add("RUN-03", rel, n, line, m[0][:60])
    for m, n, line in lines(text, r"DOTNET_SYSTEM_\w*UNSAFE\w*\s*[=:]\s*\"?1|DOTNET_SYSTEM_NET_HTTP_USESOCKETSHTTPHANDLER\s*[=:]\s*\"?(?:0|false)|DOTNET_ROLL_FORWARD\s*[=:]\s*\"?(LatestMajor|Major)|NUGET_CERT_REVOCATION_MODE\s*[=:]\s*\"?offline"):
        out.add("RUN-04" if "ROLL_FORWARD" in m[0] else "RUN-01", rel, n, line, m[0][:80])
    for m, n, line in lines(text, r"(?i)\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:create|config)\s+\S+\s+[^\n]*binpath=\s*(\"?[^\n]*)"):
        v = m[1]
        if re.match(r"\"?[A-Za-z]:\\[^\"\\]*(?:\\[^\"\\]*)*\s[^\"]*\.exe", v) and not re.match(r"\"\\\"|\"\"\"|'\"", v):
            out.add("WIN-01", rel, n, line, "binPath without inner quotes")
        if re.search(r"(?i)obj=\s*\"?LocalSystem", m[0]):
            out.add("WIN-02", rel, n, line, "LocalSystem")
    for m, n, line in lines(text, r"<ServiceInstall\b[^>]*>", re.S):
        if not re.search(r"Account=\"(?!.*LocalSystem)", m[0]):
            out.add("WIN-02", rel, n, line, "ServiceInstall without Account runs as LocalSystem")
    for m, n, line in lines(text, r"(?i)icacls\s+[^\n]*(?:everyone|\*S-1-1-0|users|\*S-1-5-32-545)\S*:\S*[\(,]?[FMW]\b|<util:PermissionEx\b[^>]*User=\"(?:Everyone|Users)\"[^>]*GenericAll=\"yes\"|Permissions:\s*(?:everyone|users)-(?:full|modify)|sc\s+sdset\s"):
        out.add("WIN-03", rel, n, line, re.sub(r"\s+", " ", m[0])[:100])
    for m, n, line in lines(text, r"(?i)(?:iex|Invoke-Expression)\b[^\n]*(?:DownloadString|iwr|Invoke-WebRequest|curl)|(?:curl|wget)\s[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b|dotnet\s+nuget\s+[^\n]*--api-key\s+(?!\$|%|\"\$)[\w-]{20,}"):
        out.add("SEC-02" if "api-key" in m[0] else "BLD-03", rel, n, line, re.sub(r"(--api-key\s+)\S+", r"\1<hidden>", m[0])[:100])
    for m, n, line in lines(text, r"dotnet\s+(?:publish|build)\s[^\n]*(?:-c|--configuration)\s+Debug|msbuild\s[^\n]*Configuration=Debug", re.I):
        if re.search(r"(?i)publish|deploy|release|docker", rel + line):
            out.add("BLD-04", rel, n, line, m[0][:80])


def docker(out, rel, text, dates, day):
    last, user, i = 0, None, 0
    for i, line in enumerate(text.split("\n"), 1):
        m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", line, re.I)
        if m:
            last, user, image = i, None, m[1]
            v = re.search(r"dotnet[\w/-]*:(\d+\.\d+)", image)
            f = re.search(r"dotnet/framework/\w+:(\d[\d.]*)", image)
            got = ended(("net" if int(v[1].split(".")[0]) >= 5 else "netcoreapp") + v[1] if v else "v" + f[1].rstrip(".") if f else "", dates, day) if v or f else ""
            if got:
                out.add("BLD-07", rel, i, line, got)
            elif re.search(r"microsoft/(dotnet|aspnetcore|aspnet)", image) or re.match(r"mono(:|$)", image):
                out.add("BLD-07", rel, i, line, "this image gets no fixes any more")
            elif re.search(r"dotnet/", image) and (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")):
                out.add("BLD-07", rel, i, line, f"{image} without a fixed version")
        k = re.match(r"\s*USER\s+(\S+)", line, re.I)
        if k:
            user = k[1]
    final = "\n".join(text.split("\n")[last - 1:]) if last else ""
    if last and re.search(r"(?i)dotnet|aspnet|mono|\.dll", text) and user in (None, "root", "0") and not re.search(r"windows|nanoserver|chiseled|framework", final.split("\n")[0]):
        out.add("BLD-07", rel, last, text.split("\n")[last - 1], "no USER, so the program runs as root")
    if last and re.search(r"dotnet/sdk", final.split("\n")[0]):
        out.add("BLD-07", rel, last, final.split("\n")[0], "the SDK image runs in the plant; the compiler and its tools do not belong there")


# compiled files
def compiled(out, base, files, dates, day):
    unsigned, symbols = [], []
    for p in files:
        rel = os.path.relpath(p, base).replace(os.sep, "/")
        low = rel.lower()
        if re.search(r"(^|/)(ref|refs)/", low) and low.endswith(".dll"):
            continue
        if low.endswith(".pdb"):
            symbols.append(rel)
        if not low.endswith(assemblies.BINARY + (".nupkg",)) or is_test(rel) and "/bin/" not in low:
            continue
        try:
            found = list(assemblies.read(p))
        except OSError:
            continue
        for inner, a, error in found:
            where = inner or os.path.basename(rel)
            if a is None:
                if error and "no Windows program file" not in error:
                    out.add("ASM-07", rel, 0, where, f"{where}: {error}", once=(where, "bad"))
                continue
            if not a.managed:
                if a.bundle:
                    out.add("ASM-07", rel, 0, where, f"{where}: one file with a whole .NET inside; unpack it with the maker's list of parts", once=(where, "bundle"))
                miss = a.missing_protection()
                if miss:
                    out.add("ASM-06", rel, 0, where, f"{where}: native, without {', '.join(miss)}", once=(where, "native"))
                continue
            known = re.match(r"(System|Microsoft|mscorlib|netstandard|WindowsBase|Presentation)\b", a.name) and a.key
            t = a.target()
            got = ended(t, dates, day) if t and not t.startswith("netstandard") and " to " not in t else ""
            if " to " in t:
                got = "" if known else ".NET Framework 2.0 to 3.5: only 3.5 SP1 still gets security fixes"
            if got and not known:
                out.add("ASM-01", rel, 0, where, f"{where}: {got}", once=(where, "version"))
            if a.debug:
                out.add("ASM-02", rel, 0, where, f"{where}: debug build", once=(where, "debug"))
            if not a.strong and not a.authenticode:
                unsigned.append(where)
            if not known:
                look = sorted({w for k, w in assemblies.DANGER.items() if k in a.members and w not in ("loads assemblies", "MD5")})
                if look:
                    out.add("ASM-04", rel, 0, where, f"{where}: {', '.join(look)}", once=(where, "danger"))
                words = [x for x in a.texts() if KEYLIKE.search(x) or in_connection(x)]
                if words:
                    out.add("SEC-01", rel, 0, where, f"{where}: a password or key is inside", once=(where, "secret"))
            miss = a.missing_protection()
            if not a.il_only and miss or "DEP" in miss and not known:
                out.add("ASM-06", rel, 0, where, f"{where}: without {', '.join(miss)}", once=(where, "flags"))
            odd = a.hidden()
            if odd or not a.il_only and not known:
                out.add("ASM-07", rel, 0, where, f"{where}: " + (f"names or code are hidden ({', '.join(odd)})" if odd else "native and .NET code mixed; the native half cannot be read here"), once=(where, "hidden"))
        for inner, body in assemblies.inside_archive(open(p, "rb").read(), p) if low.endswith(".nupkg") else ():
            if re.search(r"(?i)(^|/)(init|install)\.ps1$", inner):
                out.add("BLD-03", rel, 0, inner, f"{inner} runs in Visual Studio when the package is added", once=("script", inner))
            elif re.search(r"(?i)\.targets$", inner) and re.search(rb"<Exec\b|DownloadFile|RoslynCodeTaskFactory|CodeTaskFactory", body):
                out.add("BLD-03", rel, 0, inner, f"{inner} runs commands in every build", once=("script", inner))
    if unsigned:
        first = next(os.path.relpath(p, base).replace(os.sep, "/") for p in files if os.path.basename(p) == os.path.basename(unsigned[0]) or p.lower().endswith(".nupkg"))
        out.add("ASM-03", first, 0, unsigned[0], "neither strong name nor signature: " + ", ".join(unsigned[:12]) + (f" and {len(unsigned) - 12} more" if len(unsigned) > 12 else ""), once="unsigned")
    if symbols and any(p.lower().endswith((".dll", ".exe")) for p in files):
        out.add("ASM-08", symbols[0], 0, os.path.basename(symbols[0]), f"{len(symbols)} .pdb files beside the program")


__all__ = ["run", "ET"]
