"""Old functions, classes and habits in the source: what .NET marks as obsolete, what is gone, and what breaks on new versions."""
import re

from cslook import calls, kind, news, nodes
from csmodel import dotted, show

# class or class.member -> (check, what)
OBSOLETE = {
    "Uri.EscapeUriString": ("OLD-01", "SYSLIB0013; it leaves / ? # and & as they are, so the value can change the address"), "Encoding.UTF7": ("OLD-08", "UTF-7 is unsafe"), "UTF7Encoding": ("OLD-08", "UTF-7 is unsafe"), "Thread.VolatileRead": ("OLD-01", "SYSLIB0054"), "Assembly.ReflectionOnlyLoad": ("OLD-02", "throws on .NET"), "Assembly.ReflectionOnlyLoadFrom": ("OLD-02", "throws on .NET"),
    "AppDomain.CreateDomain": ("OLD-02", "throws on .NET"), "AppDomain.Unload": ("OLD-02", "throws on .NET"), "AppDomain.ExecuteAssembly": ("OLD-01", "no separation on .NET"), "RijndaelManaged": ("OLD-01", "use Aes"), "Rijndael": ("OLD-01", "use Aes"), "RNGCryptoServiceProvider": ("OLD-01", "use RandomNumberGenerator"),
    "AesCryptoServiceProvider": ("OLD-01", "use Aes.Create"), "AesManaged": ("OLD-01", "use Aes.Create"), "SHA256Managed": ("OLD-01", "use SHA256.Create"), "SHA512Managed": ("OLD-01", "use SHA512.Create"), "SHA256CryptoServiceProvider": ("OLD-01", "use SHA256.Create"),
    "WebClient": ("OLD-03", "use HttpClient"), "HttpWebRequest": ("OLD-03", "use HttpClient"), "WebRequest.Create": ("OLD-03", "use HttpClient"), "WebRequest.CreateHttp": ("OLD-03", "use HttpClient"), "ServicePointManager.SecurityProtocol0": ("OLD-03", ""), "ArrayList": ("OLD-03", "use List"), "Hashtable": ("OLD-03", "use Dictionary"),
    "BackgroundWorker": ("OLD-03", "use Task"), "OracleClient": ("OLD-03", "use the package of the maker"), "FormsAuthentication.HashPasswordForStoringInConfigFile": ("OLD-01", "a fast hash without salt"), "FormsAuthentication.Authenticate": ("OLD-01", "passwords in web.config"),
    "PermissionSet": ("OLD-05", "code access security"), "SecurityPermission": ("OLD-05", "code access security"), "FileIOPermission": ("OLD-05", "code access security"), "PrincipalPermission": ("OLD-05", "ignored on .NET"), "SecurityManager": ("OLD-05", "code access security"), "ReflectionPermission": ("OLD-05", "code access security"),
    "CSharpCodeProvider": ("OLD-02", "compiling throws on .NET"), "CodeDomProvider": ("OLD-02", "compiling throws on .NET"), "SmtpClient0": ("OLD-03", ""), "XmlValidatingReader": ("OLD-01", "use XmlReader"), "XslTransform": ("OLD-01", "use XslCompiledTransform"), "SoapFormatter0": ("OLD-01", ""),
    "ServicePointManager.CertificatePolicy": ("OLD-01", "use the callback"), "Dns.GetHostByName": ("OLD-01", "use GetHostEntry"), "Dns.GetHostByAddress": ("OLD-01", "use GetHostEntry"), "Dns.Resolve": ("OLD-01", "use GetHostEntry"), "Thread.GetNamedDataSlot0": ("OLD-01", ""), "GlobalProxySelection": ("OLD-01", "use WebRequest.DefaultWebProxy"),
    "SqlContext": ("OLD-04", "CLR inside of SQL Server"), "TcpClientChannel": ("OLD-04", "Remoting"),
}
FRAMEWORKS = {"System.Web.UI": "Web Forms", "System.ServiceModel.Web": "WCF for the web", "System.ServiceModel.Activation": "WCF server", "System.Workflow": "Workflow Foundation 3", "System.Windows.Browser": "Silverlight", "Microsoft.Phone": "Windows Phone", "System.Data.SqlServerCe": "SQL Server Compact", "System.EnterpriseServices": "COM+ services",
              "Microsoft.WindowsCE": "Compact Framework", "Microsoft.WindowsMobile": "Compact Framework", "System.Web.Services": "ASMX web services", "System.Runtime.Remoting": "Remoting", "Microsoft.SPOT": "Micro Framework", "Microsoft.Practices.EnterpriseLibrary": "Enterprise Library", "System.Data.Linq": "LINQ to SQL", "System.Activities": "Workflow Foundation 4"}
CAS = {"PrincipalPermission", "FileIOPermission", "SecurityPermission", "PermissionSet", "ReflectionPermission", "RegistryPermission", "EnvironmentPermission", "SocketPermission", "WebPermission", "AllowPartiallyTrustedCallers", "StrongNameIdentityPermission", "SecurityTransparent0"}


def hit(r, rule, node, m, note="", names=(), once=None):
    r.hit("CS-" + rule, node if isinstance(node, int) else getattr(node, "at", None) or node.line, m, note, names, once=once)


def run(r, u, project):
    for full, how, alias, line, _ in u.imports:
        for k, what in FRAMEWORKS.items():
            if full == k or full.startswith(k + "."):
                rule = "EMB-06" if "Compact" in what and "SQL" not in what or "Micro Framework" in what else "OLD-06" if "Enterprise Library" in what else "OLD-04"
                hit(r, rule, line, None, what, once=(rule, what))
        if full == "System.Data.SqlClient":
            hit(r, "OLD-03", line, None, "System.Data.SqlClient gets no new functions; use Microsoft.Data.SqlClient")
        if full == "System.Data.OracleClient":
            hit(r, "OLD-03", line, None, "System.Data.OracleClient; use the package of the maker")
    for x in [a for c in u.all_types for a in c.annos] + [a for m in u.methods for a in m.annos] + list(u.annos):
        if x.short in CAS and not (x.short == "PermissionSet" and False):
            hit(r, "OLD-05", x.line, None, x.short)
    for n, word, rest in u.directives:
        if word == "pragma" and "disable" in rest:
            codes = re.findall(r"(?:CS|CA|SYSLIB|NU)?\d{3,4}|SYSLIB\d+", rest)
            bad = [x for x in codes if re.match(r"SYSLIB|(CS)?0?618$|(CS)?4014|(CS)?0?612|CA(53|23|30|21)\d\d|(CS)?86\d\d|(CS)?0?649x", x)]
            if bad or not codes:
                hit(r, "BLD-01", n, None, "all warnings are off" if not codes else ", ".join(bad))
        if word == "nullable" and rest.startswith("disable"):
            hit(r, "BLD-02", n, None, "#nullable disable")
    for m in u.methods:
        if m.body is None:
            continue
        for e in news(m, "TcpListener"):
            if len(e.args) == 1:
                hit(r, "OLD-01", e, m, "TcpListener without an address: marked obsolete; it also listens on all addresses")
        for e in nodes(m, "Field"):
            if e.name in ("VirtualMemorySize", "WorkingSet", "PagedMemorySize", "PeakWorkingSet", "PrivateMemorySize", "NonpagedSystemMemorySize", "PagedSystemMemorySize", "PeakPagedMemorySize", "PeakVirtualMemorySize") and kind(e.target) == "Process":
                hit(r, "OLD-01", e, m, f"{e.name}: an int that overflows above 2 GB; use {e.name}64")
        for e in news(m):
            row = OBSOLETE.get(e.type.short)
            if row and project.look(e.type.name, u) is None:
                hit(r, row[0], e, m, f"{e.type.short}: {row[1]}", once=(row[0], e.type.short, m.name))
        for e in nodes(m, "Call", "Field"):
            t = dotted(e.target)
            if t:
                short = t.split(".")[-1]
                row = OBSOLETE.get(f"{short}.{e.name}") or (OBSOLETE.get(short) if e.k == "Call" and e.name in ("Create", "CreateProvider") else None)
                if row and project.look(short, u) is None:
                    hit(r, row[0], e, m, f"{short}.{e.name}: {row[1]}", once=(row[0], short, e.name, m.name))
        for e in calls(m, "GetHashCode"):
            up = getattr(e, "up", None)
            if kind(e.target) == "string" and m.name != "GetHashCode" and re.search(r"(?i)insert|save|store|write|file|cache_?key|send|persist|id\b", m.name + show(up, 200)) and up is not None and up.k != "Binary":
                hit(r, "OLD-08", e, m, f"{show(e)}: another number in each run")
        for e in nodes(m, "Field"):
            if e.name == "Default" and show(e.target).endswith("Encoding") and re.search(r"(?i)file|stream|read|write", show(getattr(e, "up", None), 200)):
                hit(r, "OLD-08", e, m, "Encoding.Default: ANSI on .NET Framework, UTF-8 on .NET")
