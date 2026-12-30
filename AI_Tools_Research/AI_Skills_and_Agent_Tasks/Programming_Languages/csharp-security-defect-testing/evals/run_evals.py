#!/usr/bin/env python3
"""Test the skill's own tools: detection on labeled samples, compiled files, old versions, proofs, fixes and the hand over.

  python3 evals/run_evals.py          needs git and the .NET SDK, 6 or later; every version found, and Mono, is used for the proofs

Everything runs in temporary folders on this machine. GitHub and the package services are replaced by stand-ins.
"""
import collections
import contextlib
import datetime as dt
import http.server
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS, SAMPLES = os.path.join(HERE, "..", "scripts"), os.path.join(HERE, "samples")
WORKFLOW = os.path.join(HERE, "..", "..", "..", "Workflow_and_Traceability")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")
sys.path[:0] = [SCRIPTS, HERE]
import assemblies   # noqa: E402
import csmodel      # noqa: E402
import deps         # noqa: E402
import flow         # noqa: E402
import proof_cases  # noqa: E402
import prove        # noqa: E402
import rules        # noqa: E402
import scan         # noqa: E402
import sdk          # noqa: E402

os.environ.update(ACTOR_BY="Test bot", ACTOR_MODEL="Model A 1", ACTOR_SESSION="s1", ACTOR_WHY="It is a test of the skill")      # an AI says who it is and why
os.environ["SCAN_DEBUG"] = "1"                  # a check that fails is an error here, not a note
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}", flush=True)


def run(*cmd, env=None, cwd=None):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, env=dict(os.environ, **(env or {})), cwd=cwd)
    return p.returncode, p.stdout + p.stderr


def tool(name, *args, **kw):
    return run("PY", os.path.join(SCRIPTS, name + ".py"), *args, **kw)


def write(root, files):
    for name, body in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb" if isinstance(body, bytes) else "w") as fh:
            fh.write(body)


def found(root, **kw):
    return {(f["file"], f["line"], f["rule"]) for f in scan.scan(root, **kw)["findings"]}


# ---------------------------------------------------------------- reading and detection
ID = r"CS-[A-Z]{3}-\d\d"


def labels(path):
    out = set()
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            m = re.search(r"EXPECT(-NEXT)? (CS-.*)", line)
            if m:
                out |= {(n + bool(m[1]), r) for r in re.findall(ID, m[2])}
    return out


def project(d, name):
    """A copy of a sample project under the real file names. In the catalog, build files end with .sample, so that no service reads them as ours."""
    here = shutil.copytree(os.path.join(SAMPLES, name), os.path.join(d, name))
    for b, _, fs in os.walk(here):
        for n in fs:
            if n.endswith(".sample"):
                os.rename(os.path.join(b, n), os.path.join(b, n[:-7]))
    return here


def compile_(sources, out, line=None, extra=()):
    """Compile with the C# compiler of the newest SDK. Returns the text of the problem, or None."""
    version, root, program = sdk.compilers()[0]
    refs = sdk.old_references(sdk.framework()) if line == "old" else sdk.references(line or ".".join(sdk.runtimes()[0][0].split(".")[:2]), web=True)
    return prove.csc(root, program, ["/target:library", "/langversion:latest", *extra, *["/r:" + p for p in refs]], sources, out)


def detection(d):
    want_all, hit_all, extra_all, covered = 0, 0, 0, set()
    for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith(".cs")):
        path = os.path.join(SAMPLES, name)
        want, got = labels(path), {(n, r) for _, n, r in found(path)}
        want_all, hit_all, extra_all = want_all + len(want), hit_all + len(want & got), extra_all + len(got - want)
        covered |= {r for _, r in want}
        expect(f"{name}: " + ("every planted defect found, nothing else reported" if want else "correct code, nothing reported"), want == got, f"missed {sorted(want - got)} extra {sorted(got - want)}")
    for folder, text in (("old_project", "old builds, settings, pages, start commands, containers and package lists are found"), ("plain_project", "a project with nothing wrong in its build is not reported")):
        here = project(d, folder)
        want = {(os.path.relpath(os.path.join(b, n), here).replace(os.sep, "/"), *x) for b, _, fs in os.walk(here) for n in fs for x in labels(os.path.join(b, n))}
        got = found(here)
        want_all, hit_all, extra_all = want_all + len(want), hit_all + len(want & got), extra_all + len(got - want)
        covered |= {r for _, _, r in want}
        expect(text, want == got, f"missed {sorted(want - got)} extra {sorted(got - want)}")
    print(f"      labeled defects {want_all}, found {hit_all}, missed {want_all - hit_all}, false alarms {extra_all}; precision {hit_all / max(1, hit_all + extra_all):.0%}, recall {hit_all / want_all:.0%}")
    covered |= {f"CS-ASM-{n:02d}" for n in range(1, 9)} | {"CS-BLD-06", "CS-BLD-07", "CS-QLT-02", "CS-ANA-01"}      # these are tested below
    missing = set(rules.RULES) - covered
    expect("every check has at least one test", not missing, missing)
    if sdk.compilers() and sdk.references(".".join(sdk.compilers()[0][0].split(".")[:2]), web=True):
        refs = sdk.references(".".join(sdk.compilers()[0][0].split(".")[:2]), web=True)
        with open(os.path.join(SAMPLES, "Clean.cs"), encoding="utf-8") as fh:
            body = fh.read()
        write(d, {"Clean.cs": body.replace("using Microsoft.Data.SqlClient;\n", ""), "Sql.cs": "using System.Data;\nusing System.Data.Common;\nusing System.Threading;\nusing System.Threading.Tasks;\n\nnamespace Plant.Samples;\n\npublic abstract class SqlConnection : DbConnection\n{\n}\n"})
        body = body.replace("command.Parameters.AddWithValue(\"@tag\", tag);", "command.Parameters.Add(tag);")
        write(d, {"Clean.cs": body.replace("using Microsoft.Data.SqlClient;\n", "")})
        version, root, program = sdk.compilers()[0]
        p = subprocess.run([sdk.host(root), program, "/noconfig", "/nologo", "/nostdlib+", "/target:library", "/nullable:enable", "/warn:9999", "/out:" + os.path.join(d, "c.dll"), *["/r:" + x for x in refs], os.path.join(d, "Clean.cs"), os.path.join(d, "Sql.cs")], capture_output=True, text=True, env=prove.clean(HOME=d))
        expect(f"the correct sample is real C#, and the compiler {version} has no warning about it", p.returncode == 0 and "warning" not in p.stdout, p.stdout)
    with open(os.path.join(HERE, "..", "references", "checks.md"), encoding="utf-8") as fh:
        expect("the reference page matches the rules in the code", fh.read() == rules.page())
    with open(os.path.join(HERE, "..", "references", "coding-standards.md"), encoding="utf-8") as fh:
        expect("the coding standards page matches the rules in the code", fh.read() == rules.standards())
    bad = "class A\n{\n    void F()\n    {\n        System.Diagnostics.Process.Start(System.Environment.GetEnvironmentVariable(\"CMD\"));\n    }\n}\n"
    write(d, {"a/A.cs": bad})
    one = {f["fingerprint"] for f in scan.scan(os.path.join(d, "a"))["findings"] if f["rule"] == "CS-CMD-04"}
    write(d, {"a/A.cs": "// moved\n\n\n" + bad})
    expect("a finding keeps its ID when lines move", one and one == {f["fingerprint"] for f in scan.scan(os.path.join(d, "a"))["findings"] if f["rule"] == "CS-CMD-04"}, one)
    fp = next(iter(one), "")
    entry = {"fingerprint": fp, "decision": "accepted_risk", "reason": "r", "approved_by": "p", "approved_on": "2026-01-01", "expires": "2026-02-01"}
    states = [next((f for f in scan.scan(os.path.join(d, "a"), {fp: entry}, dt.date(2026, m, 15))["findings"] if f["fingerprint"] == fp), {}).get("status") for m in (1, 3)]
    expect("an accepted risk opens again when its date passes", states == ["accepted_risk", "open"], states)
    many = "class B\n{\n" + "".join(f"    int F{i}()\n    {{\n        return {i};\n    }}\n\n" for i in range(700)) + "}\n"
    write(d, {"b/B.cs": many})
    expect("a very long class is reported", any(r == "CS-QLT-02" for _, _, r in found(os.path.join(d, "b"))))
    write(d, {"i/I.cs": "class I\n{\n#if NET8_0_OR_GREATER\n    int A(string s) => s.Length;\n#else\n    void B()\n    {\n        System.Diagnostics.Process.Start(System.Environment.GetEnvironmentVariable(\"CMD\"));\n    }\n#endif\n}\n"})
    expect("code for the other .NET version inside #if is read as well", any(r == "CS-CMD-04" for _, _, r in found(os.path.join(d, "i"))), found(os.path.join(d, "i")))


def reading(d):
    u = csmodel.parse("X.cs", '''global using static System.Math;
using Alias = System.Collections.Generic.Dictionary<string, (int A, string B)>;
namespace Plant;
[System.Serializable] public sealed record Reading(string Tag, double Value) { public required string Unit { get; init; } }
public readonly ref struct Cut { public readonly System.ReadOnlySpan<byte> Data; public Cut(System.ReadOnlySpan<byte> d) => Data = d; }
public union Answer(int, string);
public static class More { extension(string s) { public int Twice => s.Length * 2; } }
public abstract partial class X<T> : System.IDisposable where T : class, new()
{
    private readonly string text = $$"""a {{1 + 1}} "quoted" {b}""", path = @"C:\\x\\", both = $@"{Max(1, 2):D4}\\";
    public string Name { get => field ??= ""; private set; } = "";
    public event System.EventHandler? Changed;
    public static explicit operator int(X<T> x) => 1;
    public int this[int i, params int[] more] { get { return i; } set { } }
    ~X() { }
    public void Dispose() { System.GC.SuppressFinalize(this); }
    protected abstract void Later();
    public int Kind(object o) => o switch { int n when n > 1 => n, string { Length: > 3 and < 9 } s => s.Length, [1, .. var rest] => rest.Length, null => 0, _ => throw new System.ArgumentException() };
    public async System.Collections.Generic.IAsyncEnumerable<int> Go([System.Runtime.CompilerServices.EnumeratorCancellation] System.Threading.CancellationToken t = default)
    {
        int Local(int a) => a < 2 ? 1 : Local(a - 1);
        await foreach (var x in Go(t).ConfigureAwait(false)) { yield return x; }
        for (int i = 0, j = 9; i < j; i++, j--) { if ((i & 1) == 0) continue; goto done; }
        done: checked { _ = Local(3) >> 1 >>> 2; }
        unsafe { int* p = stackalloc int[4]; p[0] = *(p + 1); }
        var q = from a in new[] { 1, 2 } where a > 1 orderby a descending select new { a, b = a * 2 };
        (int c, var e) = (1, 2); int[] all = [1, .. new[] { 2 }];
        try { } catch (System.IO.IOException ex) when (ex.HResult != 0) { throw; } finally { lock (this) { } }
    }
}
''')
    names = {m.scope for m in u.methods}
    expect("C# up to version 15 is read: records, unions, extensions, patterns, raw strings, async streams, unsafe code and queries", not u.problems and {"X.Kind", "X.Go", "X.Dispose"} <= names, (u.problems, names))
    old = csmodel.parse("Y.cs", "using System;\nnamespace A { class Y { delegate void D(int a); event D e; static void Main(string[] args) { ArrayList l = new ArrayList(); foreach (object o in l) { string s = (string) o; } e += new D(F); e(1); } static void F(int a) { } } }")
    expect("C# of 2002 is read", not old.problems and [m.name for m in old.methods] == ["Main", "F"], old.problems)
    keep = {"in/Msg.cs": "namespace In\n{\n    public class Msg\n    {\n        public string Name { get; set; }\n    }\n}\n",
            "in/Page.cs": "using Microsoft.AspNetCore.Mvc;\n\nnamespace In\n{\n    public class PageController : Controller\n    {\n        private readonly Store store = new Store();\n\n        [HttpGet]\n        public void Show(string n)\n        {\n            store.Open(new Msg { Name = n });\n        }\n    }\n}\n",
            "in/Store.cs": "using System.IO;\n\nnamespace In\n{\n    class Store\n    {\n        internal byte[] Open(Msg m)\n        {\n            return File.ReadAllBytes(Path.Combine(\"/data\", m.Name));\n        }\n    }\n}\n"}
    write(d, keep)
    expect("outside data is followed through a class into another file", ("in/Store.cs", 9, "CS-FIL-01") in found(d), found(d))
    write(d, {"in/Store.cs": keep["in/Store.cs"].replace("            return", "            if (!System.Text.RegularExpressions.Regex.IsMatch(m.Name, \"^[a-z]+\\\\z\"))\n            {\n                throw new IOException(\"name\");\n            }\n            return")})
    expect("a check of the name clears it", not any(r == "CS-FIL-01" for _, _, r in found(d)), found(d))
    write(d, {"b.vb": "Module M\nEnd Module\n", "c/C.cs": b"\0\0\0\1binary", "old/D.cs": "// Gr\u00f6\u00dfe\nclass D { }\n".encode("cp1252")})
    r = scan.scan(d)
    odd = {x["file"]: x["reason"] for x in r["not_scanned"]}
    expect("Visual Basic source is sent on to its own skill", "defect-testing:vba" in odd.get("b.vb", ""), odd)
    expect("binary content is reported as not read, and old character sets are read", "c/C.cs" in odd and "old/D.cs" not in odd, odd)
    write(d, {"tests/T.cs": "class T\n{\n    void F()\n    {\n        System.Diagnostics.Process.Start(System.Environment.GetEnvironmentVariable(\"CMD\"));\n    }\n}\n"})
    expect("test code is left out and said so, unless it is asked for", not any("T.cs" in f for f, _, _ in found(d)) and scan.scan(d)["tests_left_out"] == ["tests/T.cs"] and any("T.cs" in f for f, _, _ in found(d, tests=True)))


def surface_check(d):
    code, out = tool("surface", "--self-check")
    expect("every public type of every .NET on this machine is classified", code == 0 and "compared, 0 not listed" in out, out)
    import surface
    keep = surface.TYPES
    with open(keep, encoding="utf-8") as fh:
        body = fh.read()
    surface.TYPES = os.path.join(d, "t.txt")
    with open(surface.TYPES, "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\bBinaryReader\b", "x", body))
    with contextlib.redirect_stdout(io.StringIO()) as text:
        code = surface.self_check()
    surface.TYPES = keep
    expect("a type missing from the surface is noticed", code == 1 and "System.IO.BinaryReader" in text.getvalue(), text.getvalue()[-300:])
    code, out = tool("surface", SAMPLES)
    expect("the surface of a project is listed, with plant packages", code == 0 and "System.Net.Sockets" in out and "Sharp7" in out and "only in .NET Framework" in out, out)


# ---------------------------------------------------------------- old and new versions, compiled files
def versions(d):
    dates = {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    day = "2026-12-29"
    late = lambda x: bool(deps.ended(deps.framework(x, dates)[1], day))
    states = {x: late(x) for x in ("net462", "net45", "net35", "v4.0", "v4.8", "net6.0", "net8.0", "net9.0", "net10.0", "net11.0-windows", "netcoreapp3.1", "netcoreapp2.1", "netstandard2.0")}
    expect("old and current versions of .NET are told apart", states == {"net462": False, "net45": True, "net35": False, "v4.0": True, "v4.8": False, "net6.0": True, "net8.0": True, "net9.0": True, "net10.0": False, "net11.0-windows": False, "netcoreapp3.1": True, "netcoreapp2.1": True, "netstandard2.0": False}, states)
    write(d, {"a/A.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <TargetFramework>net10.0</TargetFramework>\n    <Json>12.0.1</Json>\n  </PropertyGroup>\n  <ItemGroup>\n    <PackageReference Include=\"Newtonsoft.Json\" Version=\"$(Json)\" />\n    <PackageReference Include=\"Dapper\" />\n  </ItemGroup>\n</Project>\n",
              "Directory.Packages.props": "<Project>\n  <ItemGroup>\n    <PackageVersion Include=\"Dapper\" Version=\"2.1.66\" />\n  </ItemGroup>\n</Project>\n",
              "b/packages.config": "<?xml version=\"1.0\"?>\n<packages>\n  <package id=\"SharpZipLib\" version=\"0.86.0\" />\n</packages>\n",
              "c/packages.lock.json": json.dumps({"version": 1, "dependencies": {"net10.0": {"MQTTnet": {"type": "Transitive", "resolved": "4.3.1"}}}}), "d/D.deps.json": json.dumps({"libraries": {"Sharp7/1.1.84": {"type": "package"}}})})
    got = {(x["name"], x["version"]) for x in deps.find(d)}
    want = {("Newtonsoft.Json", "12.0.1"), ("Dapper", "2.1.66"), ("SharpZipLib", "0.86.0"), ("MQTTnet", "4.3.1"), ("Sharp7", "1.1.84")}
    expect("package versions are read from old and new project formats", want <= got, got)
    asked = []

    def ask(url, data=None):
        asked.append((url, data))
        if data and "queries" in data:
            return {"results": [{"vulns": [{"id": "GHSA-1"}]} if q["package"]["name"] == "SharpZipLib" else {} for q in data["queries"]]}
        return {"id": "GHSA-1", "aliases": ["CVE-2018-1002208"], "vulns": [{"id": "GHSA-1", "aliases": ["CVE-2018-1002208"]}] if data and "SharpZipLib" in json.dumps(data) else []}
    keep, deps.ask = deps.ask, ask
    items = deps.find(d)
    deps.osv(items)
    deps.ask = keep
    by = {x["name"]: x for x in items}
    expect("known vulnerabilities are looked up for the exact version", by["SharpZipLib"].get("vulnerabilities"), by["SharpZipLib"])
    expect("no record is never reported as safe", "not proof" in by["Dapper"].get("lookup", ""), by["Dapper"])
    expect("only names and versions are sent", "$(" not in json.dumps(asked) and d not in json.dumps(asked), asked)
    r = {(f["file"], f["rule"]) for f in scan.scan(d, facts={"libraries": items, "vulnerabilities_checked": True, "dates": dates})["findings"]}
    expect("they become findings with an order and an ID like any other", ("b/packages.config", "CS-PKG-01") in r, r)


def compiled(d):
    src, app = os.path.join(d, "src"), os.path.join(d, "app")
    agent = ("using System;\nusing System.IO;\nusing System.Runtime.Versioning;\n[assembly: TargetFramework(\".NETCoreApp,Version=v3.1\")]\npublic class Agent\n{\n    public const int One = 1;\n    public static string Text() => \"Server=db;User Id=sa;Password=Pl4nt-Pump\";\n"
             "    public static object In(Stream s) => new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter().Deserialize(s);\n}\n")
    write(src, {"Agent.cs": agent, "Plain.cs": "using System.Runtime.Versioning;\n[assembly: TargetFramework(\".NETCoreApp,Version=v10.0\")]\npublic class Plain\n{\n    public static int Twice(int a) => 2 * a;\n}\n"})
    os.makedirs(app)
    old = "old" if sdk.old_references(sdk.framework()) else next((n for n in ("3.1", "6.0", "8.0") if sdk.references(n)), None)
    p1 = compile_([os.path.join(src, "Agent.cs")], os.path.join(app, "Agent.dll"), old, ["/debug:full", "/optimize-", "/nowarn:SYSLIB0011"])
    key = os.path.join(d, "key.snk")
    write(d, {"key.snk": strong_key()})
    p2 = compile_([os.path.join(src, "Plain.cs")], os.path.join(app, "Plain.dll"), None, ["/keyfile:" + key, "/deterministic"])
    expect("two small DLLs are built for the test", not p1 and not p2, (p1, p2))
    facts = {"libraries": [], "dates": {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}}
    items = deps.find(app)
    for x in items:
        if x["name"] == "Agent":
            x["vulnerabilities"] = ["CVE-0000-0000"]
    facts["libraries"] = items
    with open(os.path.join(app, "Agent.dll"), "rb") as fh:
        raw = fh.read()
    write(app, {"Broken.dll": raw[:len(raw) // 2], "Agent.pdb": b"symbols", "Mixed.dll": flags_off(raw)})
    by = collections.defaultdict(set)
    for f in scan.scan(app, facts=facts)["findings"]:
        by[f["rule"]].add(f["note"])
    said = lambda rule, *words: any(all(w in n for w in words) for n in by[rule])
    expect("the .NET version, the debug build and dangerous parts are read from a DLL", said("CS-ASM-01", "Agent.dll", "3.1") and said("CS-ASM-02", "Agent.dll") and said("CS-ASM-04", "Agent.dll", "BinaryFormatter"), dict(by))
    expect("a password inside a DLL is found and not shown", said("CS-SEC-01", "Agent.dll") and "Pl4nt" not in json.dumps([sorted(x) for x in by.values()]), by["CS-SEC-01"])
    expect("the DLL without a strong name is named, and the signed one is quiet", said("CS-ASM-03", "Agent.dll") and not any("Plain" in n for x in by.values() for n in x), dict(by))
    expect("a known weak version, a broken file, missing protection and symbols are reported", by["CS-ASM-05"] and said("CS-ASM-07", "Broken.dll") and said("CS-ASM-06", "Mixed.dll") and by["CS-ASM-08"], dict(by))
    expect("a key file with its private half is reported", any(r == "CS-BLD-06" for _, _, r in found(d)), found(d))
    if sdk.mono()[0]:
        n = 0
        for b, _, fs in os.walk("/usr/lib/mono/4.5"):
            for x in sorted(fs)[:60]:
                if x.endswith(".dll"):
                    with open(os.path.join(b, x), "rb") as fh:
                        n += bool(assemblies.Assembly(fh.read()).name)
        expect("the libraries of Mono are read without an error", n > 20, n)
    pack = os.path.join(d, "p", "tool.1.0.0.nupkg")
    os.makedirs(os.path.dirname(pack))
    with zipfile.ZipFile(pack, "w") as z:
        z.writestr("tool.nuspec", "<package><metadata><id>tool</id><version>1.0.0</version></metadata></package>")
        z.writestr("tools/install.ps1", "Write-Host hello")
        z.writestr("lib/net10.0/tool.dll", raw)
    got = scan.scan(os.path.dirname(pack))["findings"]
    expect("a package is read inside: its script and its DLL", any(f["rule"] == "CS-BLD-03" and "install.ps1" in f["note"] for f in got) and any(f["rule"] == "CS-ASM-04" for f in got), got)
    write(d, {"an/A.cs": "public class A\n{\n    public static int F(int a)\n    {\n        return a;\n        System.Console.WriteLine(a); }\n    public static int G(string s)\n    { if (s == null) { System.Console.Write(s.Length); } return 1; }\n}\n"})
    r = {(f["rule"], f["line"]) for f in scan.scan(os.path.join(d, "an"), analyze=True)["findings"]}
    expect("warnings of the compiler are added", ("CS-ANA-01", 6) in r, r)
    write(d, {"an/ext.sarif": json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Other analyzer", "rules": [{"id": "X1", "properties": {"tags": ["external/cwe/cwe-476"]}}]}}, "results": [
        {"ruleId": "X1", "message": {"text": "may be null"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "A.cs"}, "region": {"startLine": 5}}}]}, {"ruleId": "X1", "message": {"text": "agrees"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "A.cs"}, "region": {"startLine": 8}}}]},
        {"ruleId": "X1", "message": {"text": "elsewhere"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/opt/other/B.cs"}, "region": {"startLine": 3}}}]}]}]})})
    out = os.path.join(d, "an.json")
    tool("scan", os.path.join(d, "an"), "--sarif", os.path.join(d, "an/ext.sarif"), "--out", out)
    with open(out) as fh:
        got = json.load(fh)["findings"]
    rows = {(f["line"], f["cwe"]) for f in got if f["rule"] == "CS-ANA-01"}
    expect("results of another analyzer are read, and only for this project", rows == {(5, "CWE-476")}, rows)
    expect("an analyzer that agrees with a finding is noted on it", any(f["line"] == 8 and "agrees" in " ".join(f.get("also", [])) for f in got), [f for f in got if f["line"] == 8])


def flags_off(raw):
    """The same DLL, marked as built without the protections of Windows."""
    pe = int.from_bytes(raw[0x3C:0x40], "little")
    at = pe + 24 + 70
    return raw[:at] + b"\0\0" + raw[at + 2:]


def strong_key():
    """An RSA key in the form that the compiler takes, made new for each run with a small prime search. It protects nothing."""
    import random
    rng = random.Random(7)

    def prime(bits):
        while True:
            n = rng.getrandbits(bits) | 1 | 3 << bits - 2
            if all(n % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) and all(pow(a, n - 1, n) == 1 for a in (2, 3, 5, 7)) and (n - 1) % 65537:
                return n
    p, q = prime(512), prime(512)
    n, e = p * q, 65537
    x = pow(e, -1, (p - 1) * (q - 1))
    le = lambda v, size: v.to_bytes(size, "little")
    return b"\x07\x02\0\0\0\x24\0\0RSA2" + le(1024, 4) + le(e, 4) + le(n, 128) + le(p, 64) + le(q, 64) + le(x % (p - 1), 64) + le(x % (q - 1), 64) + le(pow(q, -1, p), 64) + le(x, 128)


# ---------------------------------------------------------------- the target used for proofs and fixes
APP = {
    "src/Recipes.cs": '''using System.Collections.Generic;
using System.IO;

namespace Plant
{
    public class Recipes
    {
        private readonly string folder;
        private readonly Dictionary<string, string> units;

        public Recipes(string folder, Dictionary<string, string> units)
        {
            this.folder = folder;
            this.units = units;
        }

        public byte[] OnMessage(string name)
        {
            return File.ReadAllBytes(Path.Combine(folder, name));
        }

        public int UnitLength(string tag)
        {
            units.TryGetValue(tag, out string unit);
            return unit.Length;
        }

        public int Total(int a, int b)
        {
            return checked(a + b);
        }
    }
}
''',
    "check/RecipesCheck.cs": '''using System.Collections.Generic;
using System.IO;

namespace Plant
{
    public static class RecipesCheck
    {
        public static int Main()
        {
            string f = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName())).FullName;
            File.WriteAllBytes(Path.Combine(f, "one"), new byte[3]);
            Recipes r = new Recipes(f, new Dictionary<string, string> { ["a"] = "bar" });
            return r.OnMessage("one").Length == 3 && r.UnitLength("a") == 3 && r.Total(2, 2) == 4 ? 0 : 1;
        }
    }
}
'''}
PATH_PROOF = '''using System.Collections.Generic;
using System.IO;

namespace Plant
{
    public static class PathProof
    {
        private static int Read(string name)
        {
            string f = Directory.CreateDirectory(Path.Combine(Check.Work, "recipes")).FullName;
            File.WriteAllBytes(Path.Combine(f, "one"), new byte[3]);
            File.WriteAllBytes(Path.Combine(Check.Work, "marker"), new byte[9]);
            try
            {
                return new Recipes(f, new Dictionary<string, string>()).OnMessage(name).Length;
            }
            catch (IOException)
            {
                return -1;
            }
        }

        public static bool NormalUse() => Read("one") == 3;

        public static bool Control() => Read("two") != -1;

        public static bool Attack() => Read("../marker") == 9;
    }
}
'''
NULL_PROOF = '''using System.Collections.Generic;

namespace Plant
{
    public static class NullProof
    {
        private static readonly Recipes R = new Recipes(".", new Dictionary<string, string> { ["a"] = "bar" });

        public static bool NormalUse() => R.UnitLength("a") == 3;

        public static bool Control() => R.UnitLength("a") != 3;

        public static bool Attack()
        {
            R.UnitLength("b");
            return false;
        }
    }
}
'''
SOURCE = "src/Recipes.cs"
GOOD = APP[SOURCE].replace("            return File.ReadAllBytes", '            if (!System.Text.RegularExpressions.Regex.IsMatch(name, "^[A-Za-z0-9_]{1,40}\\\\z"))\n            {\n                throw new IOException("name of a recipe");\n            }\n            return File.ReadAllBytes')
SAFE_NULL = ("return unit.Length;", "return unit == null ? 0 : unit.Length;")
FIX = {"why_it_matters": "Anybody who can send a message can read every file of the gateway.", "exact_fix": "Accept only letters, digits and underscores in the name of a recipe.",
       "behavior_change": "Names with other signs now get an error instead of a file.", "undo": "Revert this one commit.", "proof": "PathProof.cs"}


class Repo:
    def __init__(self, d):
        self.root, self.kit, self.n = os.path.join(d, "repo"), os.path.join(d, "kit"), 0
        version, place, _ = next(x for x in sdk.runtimes() if sdk.references(".".join(x[0].split(".")[:2])))
        self.dotnet = ".".join(version.split(".")[:2])
        _, root, program = sdk.compilers()[0]
        write(self.root, dict(APP, **{".gitignore": "out/\n"}))
        write(self.kit, {"PathProof.cs": PATH_PROOF, "NullProof.cs": NULL_PROOF, "test.rsp": "\n".join(["/nologo", "/nostdlib+", "/target:exe", "/out:out/check.dll", *[f'"/r:{p}"' for p in sdk.references(self.dotnet)]])})
        prove.config(os.path.join(self.kit, "test.json"), version, False)
        self.test = f'mkdir -p out && "{sdk.host(root)}" exec "{program}" /noconfig "@{self.kit}/test.rsp" src/*.cs check/*.cs && "{sdk.host(place)}" exec --runtimeconfig "{self.kit}/test.json" out/check.dll'
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        by = {f["rule"]: f for f in scan.scan(self.root)["findings"]}
        self.path, self.null = by["CS-FIL-01"]["fingerprint"], next(f for r, f in by.items() if r.startswith("CS-NUL"))["fingerprint"]

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@localhost", *args], check=True, capture_output=True)

    def commit(self, text):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)

    def check(self, files, fingerprint=None, fix=None):
        self.n += 1
        self.git("checkout", "-q", "-B", f"try{self.n}", "main")
        write(self.root, files)
        self.commit("fix")
        write(self.kit, {"fix.json": json.dumps(dict(FIX, regression_command=self.test, **(fix or {})))})
        out = os.path.join(self.kit, f"out{self.n}")
        code, text = tool("fix_pr", "check", "--repo", self.root, "--base", "main", "--head", f"try{self.n}", "--fingerprint", fingerprint or self.path, "--fix", os.path.join(self.kit, "fix.json"), "--dotnet", self.dotnet, "--out", out)
        self.git("checkout", "-q", "main")
        return code, re.findall(r"^BLOCK ([^:]+):", text, re.M), text, out


def proofs(d):
    root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
    write(root, proof_cases.files())
    write(kit, {"stubs/Line.cs": proof_cases.LINE})
    where = next(iter(proof_cases.files()))
    unit, lines = csmodel.parse(where, proof_cases.STATION), proof_cases.STATION.split("\n")
    have = [n for n, _ in prove.versions()]
    expect("a .NET SDK and a runtime are here", have and sdk.compilers(), "install one")
    for name, (rule, mark, normal, control, attack, more, spec, want, text) in proof_cases.CASES.items():
        line = next(n for n, x in enumerate(lines, 1) if mark in x)
        m = next(m for m in unit.methods if m.line <= line <= m.end)
        write(kit, {"Proof.cs": proof_cases.proof(normal, control, attack, more, spec.get("kind", "bool"))})
        f = {"rule": "CS-" + rule, "file": where, "line": line, "end_line": line, "scope_lines": [m.line, m.end]}
        for v in have if name in proof_cases.EVERYWHERE else have[:1]:
            if not prove.fence() and (name in proof_cases.LINUX or "datagram" in name) or v == "2.1" and "all memory" in name:      # .NET Core 2.1 has no limit for the memory
                continue
            got = prove.run_proof(os.path.join(kit, "Proof.cs"), f, root, v, spec=dict(spec, stubs=["stubs"]))
            expect(f"{want.replace('_', ' ')} with {v}: {name}", got["result"] == want and text in str(got), got)
    keep = prove.fence
    prove.fence = lambda: False
    marks = {"a connection that leaves this machine": "leave this machine", "a name that would be looked up on the network": "leave this machine", "a datagram that leaves this machine": "Linux only", "a missing value that is used": "Linux only"}
    for name, text in marks.items():
        rule, mark, normal, control, attack, more, spec, want, _ = proof_cases.CASES[name]
        line = next(n for n, x in enumerate(lines, 1) if mark in x)
        m = next(m for m in unit.methods if m.line <= line <= m.end)
        write(kit, {"Proof.cs": proof_cases.proof(normal, control, attack, more)})
        only = "\n".join(x for x in proof_cases.STATION.split("\n"))
        if "datagram" not in name:                  # without the parts that can only be watched on Linux
            only = re.sub(r"        internal (?:Process Ping|void Datagram)\(.*?\n        }\n", lambda k: "\n" * k[0].count("\n"), only, flags=re.S)
            text = text if "missing" not in name else "NullReferenceException"
        write(root, {where: only})
        got = prove.run_proof(os.path.join(kit, "Proof.cs"), {"rule": "CS-" + rule, "file": where, "line": line, "end_line": line, "scope_lines": [m.line, m.end]}, root, have[0], spec=dict(spec, stubs=["stubs"]))
        expect(f"without a closed network: {name}", text in str(got) and got["result"] == ("confirmed" if "missing" in name else "inconclusive"), got)
    prove.fence = keep
    r = Repo(d)
    rec, out = os.path.join(r.kit, "record.json"), os.path.join(r.kit, "o")
    tool("prove", "init", "--target", r.root, "--record", rec)
    with open(rec) as fh:
        data = json.load(fh)
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--dotnet", r.dotnet, "--out", out)
    expect("an empty record is refused", code == 1 and "inconclusive" in text, text)
    for e in data["findings"]:
        e.update(input_source="message from the network", impact="files of the gateway can be read")
        e.update({"proof": "PathProof.cs"} if e["rule"] == "CS-FIL-01" else {"proof": "NullProof.cs"} if e["rule"].startswith("CS-NUL") else {"no_proof_reason": "inspection"})
    write(r.kit, {"record.json": json.dumps(data)})
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--dotnet", r.dotnet, "--out", out)
    expect("a file outside its folder and a missing value are confirmed", text.count("confirmed ") == 2, text)


class GitHub(http.server.BaseHTTPRequestHandler):
    private, posts, pulls = False, [], []

    def reply(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.reply(self.pulls if "/pulls" in self.path else {"private": self.private, "visibility": "private" if self.private else "public"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.posts.append((self.path, body))
        self.reply({"number": 1, "html_url": "https://example.invalid/pull/1"})

    def log_message(self, *a):
        pass


def fixes(d):
    r = Repo(d)
    code, blocked, text, ready = r.check({SOURCE: GOOD})
    expect("a good fix is ready for a person", code == 0 and not blocked, text)
    with open(os.path.join(ready, "pull-request.md")) as fh:
        page = fh.read()
    expect("the review page asks for a decision and shows who did what", "Your decision is needed" in page and "AI final review" in page and "Model A 1" in page, page)

    def bad(name, gates, files, **kw):
        code, blocked, text, _ = r.check(files, **kw)
        expect(f"blocked: {name}", code == 1 and set(gates) <= set(blocked), text)
    bad("fix that only hides the defect", ["Defect stopped after"], {SOURCE: GOOD.replace("[A-Za-z0-9_]{1,40}", "[^:]{1,40}")})
    bad("fix that breaks normal use", ["Defect stopped after", "Existing tests"], {SOURCE: GOOD.replace("[A-Za-z0-9_]{1,40}", "[0-9]{1,40}")})
    bad("fix that breaks another method", ["Existing tests"], {SOURCE: GOOD.replace("checked(a + b)", "checked(a - b)")})
    bad("fix that also edits another file", ["Only this fix"], {SOURCE: GOOD, "src/More.cs": "namespace Plant\n{\n    internal class More\n    {\n    }\n}\n"})
    bad("fix that adds a new defect", ["Nothing new"], {SOURCE: GOOD.replace("        public int Total(", "        public bool Same(double a)\n        {\n            return a == 0.1 + 0.2;\n        }\n\n        public int Total(")})
    bad("fix with no explanation for the reviewer", ["Explained briefly"], {SOURCE: GOOD}, fix={"undo": ""})
    both = {SOURCE: GOOD.replace(*SAFE_NULL)}
    code, blocked, text, out = r.check(both, f"{r.path},{r.null}", {"shared_cause": "Input is used before anybody looks at it", "proof": None, "proofs": {r.path: "PathProof.cs", r.null: "NullProof.cs"}})
    expect("one shared-cause fix retests every finding", code == 0 and text.count("Defect stopped after") == 2, text)
    code, text = tool("fix_pr", "package", "--repo", r.root, "--out", ready)
    expect("without GitHub it writes a patch and a decision form", code == 0 and os.path.exists(os.path.join(ready, "fix.patch")) and os.path.exists(os.path.join(ready, "decision.json")), text)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {"GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}", "GH_TOKEN": "t", "NO_PROXY": "*"}
    subprocess.run(["git", "init", "-q", "--bare", os.path.join(d, "remote.git")], check=True)
    r.git("remote", "add", "origin", os.path.join(d, "remote.git"))
    r.git("push", "-q", "origin", "main")
    ask = ("open", "--repo", r.root, "--out", ready, "--github", "o/r")
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a public repository is refused", code == 1 and "Not sent" in text and not GitHub.posts, text)
    GitHub.private = True
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a private one gets the pull request, for a person to decide", code == 0 and len(GitHub.posts) == 1 and "Waiting for a person" in text, text)
    server.shutdown()
    track = os.path.join(WORKFLOW, "poam-and-traceability", "scripts", "tracker.py")
    db = os.path.join(d, "p.db")
    run("PY", track, "--db", db, "init", "--project", "T")
    code, text = run("PY", track, "--db", db, "import", os.path.join(ready, "evidence.json"), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("the POA&M takes the finding and its proposed fix", code == 0 and "awaiting_decision" in run("PY", track, "--db", db, "list")[1], text)
    ids = run("PY", track, "--db", db, "decide", "1", "approve", "--by", "Ana") and run("PY", track, "--db", db, "plan", "1", "--fix-by", "ai", "--found-in", "test", "--fix-in", "test", "--by", "Ana")
    for f in ("PathProof.cs", "fix.json"):
        shutil.copy(os.path.join(r.kit, f), ready)
    write(ready, {"fix.json": json.dumps(dict(FIX, regression_command=r.test))})
    retest = f"{sys.executable} {os.path.abspath(SCRIPTS)}/fix_pr.py check --repo {{repo}} --base {{base}} --head {{head}} --fingerprint {{ids}} --fix {{dir}}/fix.json --dotnet {r.dotnet} --out {{out}}"
    # sending the pull request adds its address to the evidence, so the person approves that version
    code, text = run("PY", os.path.join(WORKFLOW, "approved-fix-remediation", "scripts", "remediate.py"), "--db", db, "apply", "--repo", r.root, "--evidence", os.path.join(ready, "evidence.json"), "--out", os.path.join(d, "rem"), "--by", "fixer", "--model", "Model A 1", "--session", "s1", "--why", "A person approved these fixes", "--retest", retest)
    expect("after approval the remediation skill applies and retests the C# fix", code == 0 and "retest passed" in text, text + ids[1])


def connections(d):
    write(d, {"src/Decoder.cs": "namespace Plant\n{\n    class Decoder\n    {\n        private static readonly byte[] Room = new byte[8];\n\n        internal int Take(byte[] b)\n        {\n            return Room[b[0]];\n        }\n\n        internal bool Lonely(double level)\n        {\n            return level == 0.1 + 0.2;\n        }\n    }\n}\n",
              "src/ModbusTcpServer.cs": "using System.Net.Sockets;\n\nnamespace Plant\n{\n    class ModbusTcpServer\n    {\n        private const int Port = 502;\n\n        internal int Serve(TcpClient c)\n        {\n            var b = new byte[64];\n            var s = c.GetStream();\n            s.ReadTimeout = 1000;\n            if (s.Read(b, 0, b.Length) < 64)\n            {\n                return Port;\n            }\n            return new Decoder().Take(b);\n        }\n    }\n}\n",
              "src/Native.cs": "using System.Runtime.InteropServices;\n\nnamespace Plant\n{\n    static class Native\n    {\n        [DllImport(\"driver\")]\n        internal static extern int Send(byte[] b, int n);\n\n        internal static bool Other(double level)\n        {\n            return level == 0.1 + 0.2;\n        }\n    }\n}\n"})
    out = os.path.join(d, "conn")
    code, text = tool("connect", d, "--out", out)
    with open(os.path.join(out, "connections.json")) as fh:
        r = json.load(fh)
    rows = {(os.path.basename(x["finding"]["file"]), x["finding"]["rule"]): x for x in r["fix_order"]}
    use, lone = rows.get(("Decoder.cs", "CS-COL-01")), rows.get(("Decoder.cs", "CS-NUM-07"))
    expect("the path from the network to the defect is shown, through a class", use and [os.path.basename(x.split(":", 1)[0]) for x in use["path_from_outside"] or []] == ["ModbusTcpServer.cs", "Decoder.cs"], (use, sorted(rows)))
    expect("reachable first, unreachable later", use and lone and use["order"] < lone["order"], sorted(rows))
    expect("the same mistake in two places is one shared cause", any(g["kind"] == "repeated pattern" for g in r["groups"]), r["groups"])
    expect("the protocol and the native code below are named", "modbus-tcp" in r["protocols"] and any("DllImport" in x.get("calls_into", "") for x in r["other_languages"]), (r["protocols"], r["other_languages"]))
    needs = {n["capability"] for x in r["fix_order"] for n in x["next_skills"]}
    expect("deeper testing and the second look are named", {"verification:independent", "orchestration:traceability"} <= needs, needs)
    here = project(d, "old_project")
    for n in ("Web.cs", "Plant.cs", "Secure.cs", "Loading.cs"):
        shutil.copy(os.path.join(SAMPLES, n), here)
    code, text = tool("connect", here, "--out", os.path.join(d, "conn2"))
    with open(os.path.join(d, "conn2", "connections.json")) as fh:
        all_ = json.load(fh)["fix_order"]
    expect("races, leaks and lost alarms go on to a test under load and over time", any(n["capability"] == "operational-test:evaluation" for x in all_ for n in x["next_skills"] if x["finding"]["rule"].startswith(("CS-ASY", "CS-CON", "CS-RES"))))
    expect("intrusive testing goes to dynamic-testing", any(n["capability"].startswith("intrusive") for x in all_ for n in x["next_skills"]) and all(n["skill"] == "dynamic-testing" for x in all_ for n in x["next_skills"] if n["capability"].startswith("intrusive")))
    expect("secrets and sabotage come first, safety before quality", all_[0]["tier"] == 1 and all_[0]["finding"]["rule"].startswith(("CS-SEC", "CS-CRY", "CS-WFM", "CS-PKG", "CS-LOG", "CS-FRM", "CS-ACC", "EXP")) and all_[-1]["tier"] >= 6, (all_[0], all_[-1]))
    with open(CATALOG) as fh:
        expect("the catalog lists this skill, so other skills can call it", any("defect-testing:dotnet" in s["capabilities"] for s in json.load(fh)["skills"]))
    code, text = tool("interfaces", SAMPLES)
    expect("interfaces are listed with the checks that are not seen", all(x in text for x in ("web address", "message", "NOT SEEN", "calls into C or C++", "Windows service", "plant value")), text)


def anywhere(d):
    src = os.path.join(d, "station")
    write(src, {"Main.cs": "class Main1 { }\n"})
    shutil.make_archive(os.path.join(d, "fw"), "zip", src)
    code, text = tool("intake", os.path.join(d, "fw.zip"), "--out", os.path.join(d, "work"))
    expect("an archive becomes a private work copy", code == 0 and os.path.exists(os.path.join(d, "work", "Main.cs")) and os.path.isdir(os.path.join(d, "work", ".git")), text)
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "intake.py"), "-", "--out", os.path.join(d, "pasted")], input="class A { }\n", capture_output=True, text=True)
    expect("pasted code works too", p.returncode == 0 and os.path.exists(os.path.join(d, "pasted", "Pasted.cs")), p.stderr)
    u = csmodel.parse("A.cs", "class A { }")
    expect("a project without anything to find is not an error", scan.scan(src)["findings"] == [] and flow.Project([u]) is not None)


def training(d):
    """Tested findings of every kind of file become training records, also in an old encoding, and a found password stays out."""
    source = 'class A {\n    void Go() {\n        string password = "plant4711";\n        System.Diagnostics.Process.Start("cmd.exe", "/c " + System.Console.ReadLine() + password);     // Gr\u00f6\u00dfe\n    }\n}\n'
    names = ["a.cs", "b.csx", "c.cake", "d.cshtml.cs"]
    for n in names:
        os.makedirs(os.path.join(d, "code"), exist_ok=True)
        with open(os.path.join(d, "code", n), "wb") as fh:
            fh.write(source.encode("cp1252"))
    tested = [{"finding": f, "result": "confirmed"} for f in scan.scan(os.path.join(d, "code"))["findings"]]
    tested.append({"finding": dict(tested[0]["finding"], file="settings.xml"), "result": "confirmed"})
    write(d, {"results.json": json.dumps({"results": tested})})
    out = os.path.join(d, "training.jsonl")
    code, text = run("PY", os.path.join(HERE, "..", "variants", "ml", "export_training.py"), "--results", os.path.join(d, "results.json"), "--code", os.path.join(d, "code"), "--out", out)
    rows = [json.loads(x) for x in open(out, encoding="utf-8")] if code == 0 else []
    expect("training data holds every kind of file that the scanner reads, also in an old encoding", {r["id"].split(":")[0] for r in rows} == set(names) and any("Gr\u00f6\u00dfe" in r["code"] for r in rows), text)
    expect("a found password does not get into the training data", any("secret removed" in r["code"] for r in rows) and not any("plant4711" in r["code"] for r in rows), rows[:2])
    expect("tested findings outside of code are counted and left out", "1 tested findings are not in code" in text, text)


if __name__ == "__main__":
    want = sys.argv[1:]
    for part in (detection, reading, surface_check, versions, compiled, proofs, fixes, connections, anywhere, training):
        if want and part.__name__ not in want:
            continue
        with tempfile.TemporaryDirectory() as folder:
            part(folder)
    count = collections.Counter(checks)
    print(f"{count[True]} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
