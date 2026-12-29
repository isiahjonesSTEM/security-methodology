"""Checks on security: stored objects, services, XML, native code, cryptography, TLS, secrets, web, rights, network, files, commands and databases."""
import re

from cslook import annos, body_text, calls, caught, code_of, const, home, in_catch, in_connection, inside, is_null, kind, leaves, news, nodes, taint, ups
from csmodel import PRIMITIVE, dotted, show

FORMATTERS = {"BinaryFormatter", "SoapFormatter", "NetDataContractSerializer", "LosFormatter", "ObjectStateFormatter"}
SECRET_NAME = re.compile(r"(?i)(pass(word|wd|phrase|code)?|pwd|secret|api_?key|private_?key|access_?key|token|credential|connection_?string|shared_?key|client_?secret|auth_?key|license_?key0|community)s?$|^(pw|psk|pin)$")
NOT_SECRET = re.compile(r"(?i)^$|^(password|passwort|pwd|secret|token|user ?name|none|null|empty|true|false|xxx+|\*+|\.+|<.*>|\$?\{.*\}|%.*%|your.*|enter.*|change.?me0|example.*|test0|n/a|bearer|basic|access_token|refresh_token|id_token|api[-_]?key|x-api-key|authorization)$|\s.*\s|^[\w.]+:[\w.]+$|^/|^[A-Z][a-z]+([A-Z][a-z]+)+$|^[a-z]+([-_.][a-z]+)+$")
KEYLIKE = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|SharedAccessKey=[A-Za-z0-9+/=]{20,}|AccountKey=[A-Za-z0-9+/=]{40,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.)")
CHANGES = re.compile(r"(?i)^(set|write|update|delete|remove|add|create|insert|save|start|stop|reset|open|close|execute|run|send|post|put|enable|disable|acknowledge|ack|upload|import|change|approve|transfer|force|bypass|override|download|load|clear|move|trip|activate|deactivate)")
PASSW = re.compile(r"(?i)pass(word|wd|phrase)|pwd|\bpin\b|secret|token|api_?key|credential")


def run(r, u, project):
    whole = code_of(u)
    for c in u.all_types:
        klass(r, u, c, project)
        for m in c.methods:
            if m.body is not None:
                src = body_text(m)
                for part in (stored, services, xml, native, reflect, crypto, tls, secrets, logs, web, rights, startup, network, windows, files, commands, data):
                    part(r, u, c, m, project, src)
    declared(r, u, project)
    del whole


def hit(r, rule, node, m, note="", names=(), once=None):
    r.hit("CS-" + rule, node if isinstance(node, int) else getattr(node, "at", None) or node.line, m, note, names, once=once)


def settings(m, *names):
    """(node, class, name, right side) for each property that is set, also in { } after new."""
    out = []
    for s in nodes(m, "Assign"):
        if s.op != "=":
            continue
        if getattr(s, "member", False):
            new = next((x for x in ups(s) if x.k in ("New", "With")), None)
            short, name = (new.type.short if new is not None and new.k == "New" else ""), s.left.name
            if short == "?" and new is not None:
                short = kind(new)
        elif s.left.k == "Field":
            short, name = kind(s.left.target) or show(s.left.target).split(".")[-1], s.left.name
        elif s.left.k == "Name":
            short, name = "", s.left.name
        else:
            continue
        if not names or name in names:
            out.append((s, short, name, s.right))
    return out


# stored objects
def stored(r, u, c, m, project, src):
    for e in news(m, *FORMATTERS):
        hit(r, "SER-02", e, m, show(e))
    for s, short, name, x in settings(m, "TypeNameHandling"):
        v = show(x)
        if re.search(r"TypeNameHandling\.(All|Auto|Objects|Arrays)$", v) or const(x) in (1, 2, 3, 4):
            if not re.search(r"SerializationBinder\s*=|Binder\s*=", src):
                hit(r, "SER-03", s, m, v)
    for e in news(m, "JavaScriptSerializer"):
        if e.args:
            hit(r, "SER-04", e, m, show(e))
    for e in calls(m, "Deserialize", "DeserializeObject", "ToObject", "Load", "Parse"):
        k = getattr(e, "short", "") or kind(e.target)
        if k in ("JSON",) and "fastJSON" in u.source:
            hit(r, "SER-04", e, m, show(e))
        if ((k in ("Deserializer", "IDeserializer") or k in ("", "string") and "YamlDotNet" in u.source) and re.search(r"DeserializerBuilder\(\)[^;]*WithTagMapping|new Deserializer\(\)", src) and not e.targs and len(e.args) == 1 or k == "MessagePackSerializer" and re.search(r"Typeless", show(e) + src)) and (taint(e.args[0]) if e.args else False):
            hit(r, "SER-09", e, m, show(e))
    for e in nodes(m, "Field"):
        if e.name == "Typeless" and "MessagePackSerializer" in show(e.target):
            hit(r, "SER-09", e, m, show(e))
    if m.name == "BindToType" and m.ret is not None:
        backs = nodes(m, "Return")
        if any(is_null(s.value) for s in backs) or any(s.value is not None and re.search(r"Type\.GetType\(|Assembly\.Load", show(s.value, 200)) for s in backs) and not re.search(r"(?i)allow|known|throw|contains|switch|==", src):
            hit(r, "SER-07", m, m, "every type is given back")
    for e in calls(m, "Deserialize", "DeserializeObject", "ReadFromJsonAsync", "GetFromJsonAsync"):
        t = project.look(e.targs[0].name, u) if e.targs else None
        if t is None or not e.args and e.name not in ("ReadFromJsonAsync",):
            continue
        v = getattr(e, "v", None)
        name = next((v2.name for x in list(ups(e))[:4] if x.k == "Local" for v2 in x.vars), None)
        if name and (v is None or v.taint or e.args and taint(e.args[0])) and any(f.type.name in PRIMITIVE and re.search(r"(?i)limit|setpoint|value|speed|max|min|address|count|size|id$|amount|register|level|temp|press", f.name) for f in t.fields):
            used = [n for n in nodes(m, "Field") if dotted(n.target) == name and re.search(r"(?i)limit|setpoint|value|speed|max|min|address|count|size|amount|register|level|temp|press", n.name)]
            if used and not re.search(rf"\b{re.escape(name)}\.\w+\s*(<|>|<=|>=|is\b)|(<|>)=?\s*{re.escape(name)}\.|Clamp|(?i:valid\w*|check\w*)\([^)]*\b{re.escape(name)}\b", src):
                hit(r, "SER-12", used[0], m, show(used[0]), [name])


# Remoting, WCF, DCOM
def services(r, u, c, m, project, src):
    for e in nodes(m, "Call", "New"):
        t = e.type.short if e.k == "New" else getattr(e, "short", "") or show(e.target).split(".")[-1]
        if e.k == "New" and t in ("TcpChannel", "HttpChannel", "TcpServerChannel", "HttpServerChannel", "IpcServerChannel") or e.k == "Call" and t == "RemotingConfiguration" and e.name in ("RegisterWellKnownServiceType", "Configure", "RegisterActivatedServiceType"):
            hit(r, "RMT-01", e, m, show(e))
        if e.k == "New" and t in ("BasicHttpBinding", "NetTcpBinding", "WSHttpBinding", "NetNamedPipeBinding", "WebHttpBinding", "NetMsmqBinding", "WSDualHttpBinding"):
            mode = " ".join(show(a) for a in e.args)
            up = next((v.name for x in list(ups(e))[:2] if x.k == "Local" for v in x.vars), "")
            if re.search(r"Mode\.None", mode) or up and re.search(rf"\b{up}\.Security\.Mode\s*=\s*\w*SecurityMode\.None", src) or t == "BasicHttpBinding" and not re.search(r"Security", mode + src) or t == "WebHttpBinding" and not re.search(r"Security", mode + src):
                hit(r, "RMT-02", e, m, show(e))
    for s, short, name, x in settings(m, "ClientCredentialType"):
        if show(x).endswith(".None"):
            hit(r, "RMT-03", s, m, show(s))
    for s, short, name, x in settings(m, "IncludeExceptionDetailInFaults"):
        if const(x) is True:
            hit(r, "RMT-04", s, m, show(s))
    for s, short, name, x in settings(m, "HttpGetEnabled"):
        if const(x) is True and "ServiceMetadataBehavior" in short + src:
            hit(r, "RMT-05", s, m, show(s))
    for s, short, name, x in settings(m, "MaxReceivedMessageSize", "MaxBufferSize", "MaxBufferPoolSize", "MaxStringContentLength", "MaxArrayLength", "MaxDepth", "MaxBytesPerRead"):
        if re.search(r"(int|Int32|long|Int64)\.MaxValue", show(x)) or const(x) in (2147483647, 9223372036854775807):
            hit(r, "RMT-06", s, m, show(s), once=("limits", m.name))
    for e in calls(m, "CoInitializeSecurity"):
        hit(r, "RMT-08", e, m, show(e))
    clients = [(v.name, s) for s in nodes(m, "Local") for v in s.vars if (project.is_a(project.look(kind(v.init) or v.type.name, u), "ClientBase") if project.look(kind(v.init) or v.type.name, u) is not None else re.search(r"(Service|Soap)Client$", v.type.short + kind(v.init)) and "ServiceModel" in u.source)]
    for name, s in clients:
        if (s.using or re.search(rf"\b{re.escape(name)}\.Close\(", src)) and not re.search(rf"\b{re.escape(name)}\.Abort\(", src):
            hit(r, "RMT-09", s, m, name, [name])


# XML
def xml(r, u, c, m, project, src):
    for s, short, name, x in settings(m, "DtdProcessing", "ProhibitDtd", "XmlResolver"):
        if name == "DtdProcessing" and show(x).endswith(".Parse") or name == "ProhibitDtd" and const(x) is False:
            limited = re.search(r"MaxCharactersFromEntities\s*=", src)
            if not re.search(r"XmlResolver\s*=\s*null", src):
                hit(r, "XML-01", s, m, show(s))
            elif not limited:
                hit(r, "XML-02", s, m, show(s))
        elif name == "XmlResolver" and x.k == "New" and x.type.short in ("XmlUrlResolver", "XmlPreloadedResolver0"):
            hit(r, "XML-01", s, m, show(s))
    old = old_framework(project)
    if old or not project.settings.get("frameworks") and not re.search(r"(?m)^namespace\s+[\w.]+;|\bnameof\(|\$\"|\?\.|\bis not\b|\busing var\b|\brecord\b|=>\s*\w+;|AspNetCore", u.source):      # no project file, and the source is of the time before 4.5.2
        for e in news(m, "XmlDocument", "XmlTextReader"):
            up = next((x for x in ups(e) if x.k in ("Local", "Assign")), None)
            name = up.vars[0].name if up is not None and up.k == "Local" else dotted(up.left) if up is not None else None
            if name and re.search(rf"\b{re.escape(name)}\.(Load|LoadXml|Read)\(", src) or e.type.short == "XmlTextReader" and e.args:
                if not re.search(r"XmlResolver\s*=\s*null|DtdProcessing\.(Prohibit|Ignore)|ProhibitDtd\s*=\s*true", src):
                    hit(r, "XML-01", e, m, f"{show(e)}: before .NET Framework 4.5.2 it follows references by default")
    for e in nodes(m, "Field"):
        if e.name == "TrustedXslt" and "XsltSettings" in show(e.target):
            hit(r, "XML-03", e, m, show(e))
    for e in news(m, "XsltSettings"):
        if any(const(a) is True for a in e.args):
            hit(r, "XML-03", e, m, show(e))
    for e in calls(m, "CheckSignature"):
        if not e.args and kind(e.target) in ("SignedXml", ""):
            hit(r, "XML-05", e, m, f"{show(e)}: the key comes from the file")
        elif kind(e.target) == "SignedXml" and "References" not in src and "GetIdElement" not in src:
            hit(r, "XML-05", e, m, f"{show(e)}: nobody looks which part is signed")


def old_framework(project):
    """Is the project built for .NET Framework before 4.5.2?"""
    return any(re.match(r"v?[1-3](\.|$)|v?4\.0|v?4\.5(\.[01])?$|net(11|20|35|40|45|451)$", x) for x in project.settings.get("frameworks", ()))


# native code
def declared(r, u, project):
    lib = [m for m in u.methods if any(a.short in ("DllImport", "LibraryImport") for a in m.annos)]
    whole = code_of(u)
    safe_dirs = re.search(r"DefaultDllImportSearchPaths|SetDefaultDllDirectories|SetDllImportResolver", "\n".join(code_of(x) for x in project.units if "DllImport" in x.source)) if lib else None
    for m in lib:
        a = next(a for a in m.annos if a.short in ("DllImport", "LibraryImport"))
        name = const(a.args.get(0)) if a.args.get(0) is not None else None
        args = {str(k): show(v) for k, v in a.args.items()}
        if isinstance(name, str) and not re.search(r"[\\/]", name) and not re.match(r"(?i)(kernel32|user32|gdi32|advapi32|ntdll|ole32|oleaut32|shell32|ws2_32|crypt32|bcrypt|secur32|libc|winmm|setupapi|dbghelp|psapi|iphlpapi|comctl32|rpcrt4|netapi32|shlwapi|version|wininet|winhttp|dwmapi|uxtheme|imm32|mscoree|hid|cfgmgr32|dnsapi|wtsapi32|userenv|mpr|avrt|powrprof|libsystem\w*|QCall|__Internal)(\.dll|\.so.*|\.dylib)?$", name) and not safe_dirs:
            hit(r, "NAT-01", m, None, name, once=("dll", name))
        if any(p.type.name in ("string",) or p.type.short == "StringBuilder" for p in m.params) and "CharSet" not in args and "StringMarshalling" not in args and not any(x.short == "MarshalAs" for p in m.params for x in p.annos):
            hit(r, "NAT-07", m, None, m.name)
        if any(p.type.name in ("int", "uint") and re.match(r"(?i)h(wnd|andle|process|file|module|instance|dc|key|thread|icon|menu|dev)|handle|.*handle$|.*ptr$|lp[A-Z]", p.name) for p in m.params) or m.ret is not None and m.ret.name in ("int", "uint") and re.match(r"(OpenProcess|CreateFile|LoadLibrary|GetModuleHandle|FindWindow|GetDC|CreateMutex|OpenSCManager|OpenService)", m.name):
            hit(r, "NAT-06", m, None, m.name)
        if "public" in m.mods and "public" in m.cls.mods:
            hit(r, "NAT-09", m, None, m.name)
        fails = m.ret is not None and m.ret.name in ("bool", "IntPtr", "int", "uint", "nint") or m.ret is not None and m.ret.short in ("IntPtr", "SafeFileHandle")
        uses = [(q, e) for x in project.units for q in x.methods if q.body is not None for e in nodes(q, "Call") if e.name == m.name and (getattr(e, "goes", None) is m or e.target is None)]
        if uses and fails:
            q = next((e for q, e in uses if "GetLastWin32Error" in body_text(q)), None)
            if q is not None and "SetLastError" not in args:
                hit(r, "NAT-04", m, None, f"{m.name}: SetLastError is missing, and the error is read at line {q.line}")
    for u2 in (u,):
        for m in u2.methods:
            if m.body is None:
                continue
            for s in nodes(m, "Expr"):
                g = getattr(s.e, "goes", None) if s.e.k == "Call" else None
                if g is not None and any(a.short in ("DllImport", "LibraryImport") for a in g.annos) and g.ret is not None and g.ret.name in ("bool", "int", "uint") and re.match(r"(?i)(set|write|create|open|close0|adjust|protect|virtual|connect|read|send|start|stop|load|register|init|dnc|cnc|plc|db)", g.name):
                    hit(r, "NAT-04", s, m, f"{show(s.e)}: the result is ignored")
    del whole


def native(r, u, c, m, project, src):
    for e in nodes(m, "Call"):
        g = getattr(e, "goes", None)
        if g is None or not any(a.short in ("DllImport", "LibraryImport") for a in g.annos):
            continue
        for a, p in zip(e.args, g.params):
            t = project.look(p.type.name, g.cls.unit)
            if t is not None and t.kind == "delegate" or p.type.short in ("Delegate",):
                if a.k == "Lambda" or a.k in ("Name", "Field") and project.field(c, (dotted(a) or "?").replace("this.", ""))[1] is None and "KeepAlive" not in src and "GCHandle" not in src and (project.method(c, a.name, [None] * len(t.components) if t is not None else []) is not None or a.name in {v.name for s in nodes(m, "Local") for v in s.vars}):
                    if re.search(r"(?i)set|register|hook|install|add|subscribe|start|callback", g.name):
                        hit(r, "NAT-05", e, m, show(e))
                    f = next((x for q in c.parts for x in q.methods if a.k in ("Name", "Field") and x.name == a.name), None)
                    body = a.body if a.k == "Lambda" else f.body if f is not None else None
                    if body is not None and body.k == "Block" and not any(s.k == "Try" for s in body.stmts) and any(n.k in ("Throw", "Call", "Index") for n in body.walk()):
                        hit(r, "NAT-10", f or e, f or m, f"{(f.name if f is not None else 'lambda')} is called by native code")
            if p.type.short == "StringBuilder" or p.type.name in ("byte", "char") and p.type.dims:
                name = dotted(a)
                size = next((v.init for s in nodes(m, "Local") for v in s.vars if v.name == name and v.init is not None), None)
                have = const(size.args[0]) if size is not None and size.k == "New" and size.args else const(size.sizes[0]) if size is not None and size.k == "NewArray" and size.sizes else None
                i = next((i for i, x in enumerate(e.args) if x is a), 0)
                told = const(e.args[i + 1]) if i + 1 < len(e.args) else None
                if isinstance(have, int) and isinstance(told, int) and told > have:
                    hit(r, "NAT-03", e, m, f"{name} has {have}, and {told} is told", [name or ""])
    coms = [(v.name, s) for s in nodes(m, "Local") for v in s.vars if v.init is not None and (re.search(r"new\s+(Excel|Word|Outlook|OPCAutomation|\w*Interop\S*)\.?\w*|Application\(", show(v.init, 200)) and re.search(r"(?i)interop|excel|word|outlook|opcautomation|OPCServer", show(v.init, 200) + u.source[:3000]) or "GetTypeFromProgID" in show(v.init, 300) and "CreateInstance" in show(v.init, 300) or v.init.k == "Call" and v.init.name == "CreateInstance" and "ProgID" in src)]
    for name, s in coms[:1]:
        if not re.search(r"ReleaseComObject|FinalReleaseComObject", src):
            hit(r, "NAT-08", s, m, name, [name])
    for e in calls(m, "LoadFrom", "LoadFile", "UnsafeLoadFrom", "LoadFromAssemblyPath", "Load"):
        if e.name == "Load" and not (show(e.target).endswith("Assembly") and e.args and isinstance(const(e.args[0]), str) and const(e.args[0]).lower().endswith(".dll")):
            continue
        s = show(e, 300)
        if re.search(r"GetCurrentDirectory|CurrentDirectory|GetTempPath|LocalApplicationData|\\\\\\\\|SpecialFolder\.(ApplicationData|MyDocuments|Desktop)|\"\w+\.dll\"\)", s) or e.args and isinstance(const(e.args[0]), str) and not re.match(r"[A-Za-z]:\\|/", const(e.args[0])):
            hit(r, "NAT-11", e, m, show(e))


def reflect(r, u, c, m, project, src):
    for e in calls(m, "GetField", "GetMethod", "GetProperty", "InvokeMember", "GetFields"):
        if re.search(r"BindingFlags\.NonPublic", " ".join(show(a, 200) for a in e.args)) and not re.search(r"typeof\(" + re.escape(c.name) + r"\)", show(e.target, 200)):
            hit(r, "RFL-03", e, m, show(e))
    for e in calls(m, "SetValue"):
        if kind(e.target) in ("PropertyInfo", "", "FieldInfo") and re.search(r"GetProperty\(\s*[a-z]\w*(\.\w+)*\s*\)|GetProperties\(", src) and any(taint(a) for a in e.args) and not re.search(r"(?i)allow|ignore|contains\(|attribute", src):
            hit(r, "RFL-05", e, m, show(e))
    for s in nodes(m, "Local"):
        for v in s.vars:
            if v.type.name == "dynamic" and v.init is not None and re.search(r"Deserialize|Parse|ReadAsAsync", show(v.init, 200)) and not re.search(rf"\b{v.name}\.\w+\s*(==|!=)\s*null|\?\.", src) and not caught(v.init, "RuntimeBinderException", "Exception"):
                if any(n.k == "Field" and dotted(n.target) == v.name for n in m.body.walk()):
                    hit(r, "RFL-06", s, m, v.name, [v.name])


# cryptography
def words(m, c, e=None):
    """Names around a place, to see what it is for."""
    return " ".join([m.name, c.name] + [x.vars[0].name if x.k == "Local" and x.vars else show(x.left) if x.k == "Assign" else x.name if x.k == "Call" else "" for x in (list(ups(e))[:5] if e is not None else ())])


def fixed_bytes(e, m, c, project):
    """Is this byte array made only from constants?"""
    if e is None:
        return False
    if e.k in ("NewArray", "ArrayInit"):
        init = e.init if e.k == "NewArray" else e
        if init is not None:
            return bool(init.items) and all(x.k == "Lit" or const(x) is not None for x in init.items)
        name = next((v.name for x in list(ups(e))[:1] if x.k == "Local" for v in x.vars), None)
        return bool(e.sizes) and not (name and re.search(rf"(GetBytes|Fill|Read|Copy|BlockCopy|NextBytes)\([^;]*\b{re.escape(name)}\b", body_text(m)))
    if e.k == "Call" and e.name in ("GetBytes", "FromBase64String", "FromHexString") and e.args:
        return isinstance(const(e.args[0]), str) or e.name == "GetBytes" and e.args[0].k in ("Name", "Field") and isinstance(const(e.args[0]), str)
    if e.k == "Lit":
        return isinstance(e.value, str)
    name = dotted(e)
    if name:
        for s in nodes(m, "Local"):
            for v in s.vars:
                if v.name == name:
                    return v.init is not None and v.init is not e and fixed_bytes(v.init, m, c, project) and not re.search(rf"(GetBytes|Fill|Read|Copy|BlockCopy|NextBytes|ReadExactly)\([^;]*\b{re.escape(name)}\b|\b{re.escape(name)}\[[^\]]+\]\s*=|\b{re.escape(name)}\s*=\s*(?!new byte)", "\n".join(body_text(m).split("\n")[s.line - m.line + 1:]))
        f = project.field(c, name.replace("this.", ""))[1]
        if f is not None and f.init is not None:
            return fixed_bytes(f.init, m, c, project) and not any(m2 is None or True for _, m2 in project.assigned.get(f.name, ())) if f.init.k != "NewArray" or f.init.init is not None else False
    return isinstance(const(e), str)


BROKEN = {"DES", "DESCryptoServiceProvider", "TripleDES", "TripleDESCryptoServiceProvider", "TripleDESCng", "RC2", "RC2CryptoServiceProvider"}
WEAK_HASH = {"MD5", "MD5CryptoServiceProvider", "MD5Cng", "SHA1", "SHA1Managed", "SHA1CryptoServiceProvider", "SHA1Cng", "HMACMD5", "RIPEMD160", "RIPEMD160Managed", "MD5Managed"}


def crypto(r, u, c, m, project, src):
    for e in nodes(m, "New", "Call"):
        t = e.type.short if e.k == "New" else show(e.target).split(".")[-1] if e.target is not None and e.name in ("Create", "HashData", "CreateEncryptor0") else ""
        name = const(e.args[0]) if e.k == "Call" and e.name in ("Create", "CreateFromName") and e.args else None
        t = {"DES": "DES", "3DES": "TripleDES", "TripleDES": "TripleDES", "RC2": "RC2", "MD5": "MD5", "SHA1": "SHA1", "SHA-1": "SHA1", "SHA": "SHA1"}.get(name, t) if isinstance(name, str) else t
        if t in BROKEN:
            hit(r, "CRY-01", e, m, show(e))
        elif t in WEAK_HASH:
            w = words(m, c, e)
            if re.search(r"(?i)pass(word|wd)|pwd|pin\b", w + src) and re.search(r"(?i)hash|comput", src):
                hit(r, "CRY-07", e, m, show(e))
            elif not re.search(r"(?i)etag|cache|bucket|guid|uuid|dedup|websocket|sec-websocket|checksum0|gravatar", w + src):
                hit(r, "CRY-02", e, m, show(e))
        elif t in ("SHA256", "SHA512", "SHA256Managed", "SHA512Managed", "SHA256CryptoServiceProvider", "SHA384") and re.search(r"(?i)pass(word|wd)|pwd\b", words(m, c, e) + " ".join(p.name for p in m.params) + " ".join(show(a, 200) for a in e.args)) and not re.search(r"(?i)token|sign|hmac|challenge|nonce|digest", words(m, c, e)):
            hit(r, "CRY-07", e, m, show(e))
        elif t == "RSA" and e.k == "Call" and e.name == "Create" and e.args and isinstance(const(e.args[0]), int) and const(e.args[0]) < 2048 or t in ("RSACryptoServiceProvider", "RSACng", "DSACryptoServiceProvider") and e.args and isinstance(const(e.args[0]), int) and 256 <= const(e.args[0]) < 2048:
            hit(r, "CRY-09", e, m, show(e))
        elif t in ("Rfc2898DeriveBytes", "PasswordDeriveBytes") and e.k == "New":
            rounds = next((const(a) for a in e.args[2:3] if isinstance(const(a), int)), None)
            salt = e.args[1] if len(e.args) > 1 else None
            if t == "PasswordDeriveBytes":
                hit(r, "CRY-08", e, m, f"{show(e)}: the old way to make a key")
            elif len(e.args) == 2 or rounds is not None and rounds < 100000 or len(e.args) >= 3 and not any("HashAlgorithmName" in show(a) for a in e.args) or any("HashAlgorithmName.SHA1" in show(a) for a in e.args):
                hit(r, "CRY-08", e, m, f"{show(e)}: " + (f"{rounds} rounds" if rounds is not None and rounds < 100000 else "SHA-1 when nothing else is said, and 1,000 rounds" if len(e.args) == 2 else "SHA-1"))
            elif salt is not None and fixed_bytes(salt, m, c, project):
                hit(r, "CRY-08", e, m, "the salt is fixed")
            if e.args and (e.args[0].k == "Lit" or isinstance(const(e.args[0]), str)):
                hit(r, "CRY-04", e, m, "the password for the key is in the code")
        elif t in ("HMACSHA256", "HMACSHA1", "HMACSHA512", "HMACSHA384", "SymmetricSecurityKey", "AesGcm", "ChaCha20Poly1305") and e.args and fixed_bytes(e.args[0], m, c, project):
            hit(r, "CRY-04", e, m, show(e))
    for s, short, name, x in settings(m, "Key", "IV", "Mode", "Padding"):
        cipher = re.search(r"Aes|DES|Rijndael|RC2|Symmetric", short) or name in ("Mode",) and "CipherMode" in show(x)
        if not cipher:
            continue
        if name == "Mode" and show(x).endswith(".ECB"):
            hit(r, "CRY-03", s, m, show(s))
        elif name == "Key" and fixed_bytes(x, m, c, project):
            hit(r, "CRY-04", s, m, show(s))
        elif name == "IV" and (fixed_bytes(x, m, c, project) or show(x).split(".")[-1] == "Key" or re.search(r"(?i)key", show(x)) and not re.search(r"(?i)iv", show(x))):
            hit(r, "CRY-05", s, m, show(s))
    for e in calls(m, "CreateEncryptor", "CreateDecryptor", "EncryptCbc", "EncryptEcb", "DecryptEcb", "Encrypt"):
        if e.name in ("EncryptEcb", "DecryptEcb"):
            hit(r, "CRY-03", e, m, show(e))
        elif e.name.startswith("Create") and len(e.args) == 2:
            if fixed_bytes(e.args[0], m, c, project):
                hit(r, "CRY-04", e, m, show(e))
            if e.name == "CreateEncryptor" and (fixed_bytes(e.args[1], m, c, project) or dotted(e.args[0]) and dotted(e.args[0]) == dotted(e.args[1])):
                hit(r, "CRY-05", e, m, show(e))
        elif e.name == "Encrypt" and kind(e.target) in ("AesGcm", "ChaCha20Poly1305") and e.args and fixed_bytes(e.args[0], m, c, project):
            hit(r, "CRY-05", e, m, show(e))
        elif e.name == "Encrypt" and re.search(r"RSA", kind(e.target)) and len(e.args) == 2 and (const(e.args[1]) is False or show(e.args[1]).endswith("Pkcs1")):
            hit(r, "CRY-10", e, m, show(e))
    if re.search(r"CreateEncryptor\(|EncryptCbc\(|CryptoStreamMode\.Write", src) and re.search(r"Aes|Rijndael", src) and not re.search(r"HMAC|Hmac|AesGcm|ComputeHash|Sign", home(c)) and not re.search(r"CipherMode\.ECB", src):
        e = next((e for e in calls(m, "CreateEncryptor", "EncryptCbc")), None)
        if e is not None and re.search(r"(?i)send|network|message|token|cookie|store|save|file|protect|encrypt", words(m, c)):
            hit(r, "CRY-11", e, m, "CBC without HMAC")
    for s in nodes(m, "Expr"):
        if s.e.k == "Call" and s.e.name in ("VerifyData", "VerifyHash", "CheckSignature", "VerifySignature", "Verify", "FixedTimeEquals") and (re.search(r"RSA|DSA|ECDsa|SignedXml|SignedCms|Cryptographic", kind(s.e.target) + show(s.e.target)) or s.e.name != "Verify") and not (kind(s.e.target) == "SignedCms"):
            hit(r, "CRY-12", s, m, show(s.e))
    if re.search(r"(?i)encrypt|decrypt|protect|cipher|obfusc|scramble|encode(pass|secret|key)|crypt", m.name) and not re.search(r"Aes|RSA|ProtectedData|DataProtect|CreateEncryptor|CreateDecryptor|ICryptoTransform|\bRijndael|DES\b|TripleDES|\.(Encrypt|Decrypt|Protect|Unprotect)\(", src):
        x = next((n for n in m.body.walk() if (n.k == "Binary" and n.op == "^" and not any(y.k == "Assign" and y.op == "|=" for y in ups(n)) or n.k == "Assign" and n.op == "^=") or n.k == "Call" and n.name in ("ToBase64String", "FromBase64String")), None)
        if x is not None:
            hit(r, "CRY-13", x, m, show(x))
    for e in calls(m, "Protect", "Unprotect"):
        if show(e.target).endswith("ProtectedData") and len(e.args) >= 3 and show(e.args[2]).endswith("LocalMachine") and is_null(e.args[1]):
            hit(r, "CRY-14", e, m, show(e))
    for e in calls(m, "Next", "NextBytes", "NextDouble", "NextInt64"):
        if kind(e.target) == "Random" or re.search(r"(?i)\b(rand|random|rnd|rng)\b|Random\.Shared|new Random", show(e.target, 200)):
            w = words(m, c, e)
            if re.search(r"(?i)password|passwd|token|secret|key\b|key[A-Z_]|_key|session|nonce|salt|\biv\b|otp|pin\b|code$|captcha|ticket|csrf|Key$", w) and not re.search(r"(?i)test|demo|simul|shuffle|jitter", w):
                hit(r, "CRY-06", e, m, show(e))
            elif any(x.k == "Assign" and re.search(r"(?i)(header|query|transaction|request|packet|message)\w*\.?_?id$", dotted(x.left) or "") for x in ups(e)):
                hit(r, "CRY-06", e, m, f"{show(e)}: the number of a request can be guessed, and a false answer is taken for the right one")
    for e in news(m, "Random"):
        if e.args and (isinstance(const(e.args[0]), int) or re.search(r"DateTime|TickCount|Millisecond", show(e.args[0], 200))) and re.search(r"(?i)id\b|unique|token|serial|password|code|name|nonce|key|port|ticket", words(m, c, e) + src):
            hit(r, "CRY-15", e, m, show(e))
        elif not e.args and inside(e, "For", "While", "ForEach") is not None:
            hit(r, "CRY-15", e, m, "a new one for each round")


# TLS
def always_true(x, m, c, project):
    """A function that answers true to every certificate."""
    if x is None:
        return False
    if x.k == "Lambda":
        b = x.body
        if b.k == "Block":
            backs = [s for s in b.walk(into_lambdas=False) if s.k == "Return"]
            return bool(backs) and all(const(s.value) is True and s.value.k == "Lit" for s in backs if s.value is not None)
        return b.k == "Lit" and b.value is True
    while x.k == "New" and x.args:
        x = x.args[0]
        if x.k == "Lambda":
            return always_true(x, m, c, project)
    if x.k in ("Name", "Field"):
        if x.name == "DangerousAcceptAnyServerCertificateValidator":
            return True
        f = next((q for p in c.parts for q in p.methods if q.name == x.name and q.body is not None), None)
        if f is not None:
            backs = nodes(f, "Return")
            return bool(backs) and all(s.value is not None and s.value.k == "Lit" and s.value.value is True for s in backs)
    return False


def tls(r, u, c, m, project, src):
    for s in nodes(m, "Assign"):
        name = s.left.name if s.left.k in ("Name", "Field") else ""
        if name in ("ServerCertificateValidationCallback", "ServerCertificateCustomValidationCallback", "RemoteCertificateValidationCallback", "ClientCertificateValidation", "RemoteCertificateValidationHandler", "CertificateValidationCallback", "ServerCertificateValidator") and always_true(s.right, m, c, project):
            hit(r, "TLS-01", s, m, name)
        elif name == "AllowUntrustedCertificates" and const(s.right) is True or name == "TrustServerCertificate" and const(s.right) is True and False:
            hit(r, "TLS-01", s, m, show(s))
        elif name in ("SecurityProtocol", "SslProtocols", "EnabledSslProtocols", "SslProtocol") and re.search(r"\.(Ssl2|Ssl3|Tls|Tls11|Default)\b", show(s.right, 300)):
            if not (s.op == "&=" or "~" in show(s.right)):
                hit(r, "TLS-02", s, m, show(s))
        elif name in ("RevocationMode", "CertificateRevocationCheckMode") and show(s.right).endswith(".NoCheck") or name in ("CheckCertificateRevocationList", "CheckCertificateRevocation") and const(s.right) is False:
            hit(r, "TLS-04", s, m, show(s))
        elif name == "VerificationFlags" and re.search(r"AllFlags|AllowUnknown|IgnoreInvalid|IgnoreWrong|IgnoreNotTime", show(s.right, 300)):
            hit(r, "TLS-03", s, m, show(s))
        elif name == "HostKeyReceived" and s.op == "+=":
            pass
    for e in news(m, "SslStream", "RemoteCertificateValidationCallback"):
        if any(always_true(a, m, c, project) for a in e.args[1:] if e.type.short == "SslStream"):
            hit(r, "TLS-01", e, m, show(e))
    for e in calls(m, "AuthenticateAsClient", "AuthenticateAsServer", "AuthenticateAsClientAsync", "AuthenticateAsServerAsync", "WithSslProtocols"):
        t = " ".join(show(a, 200) for a in e.args)
        if re.search(r"SslProtocols\.(Ssl2|Ssl3|Tls|Tls11|Default)\b", t):
            hit(r, "TLS-02", e, m, show(e))
        if e.name.endswith("Server") and len(e.args) >= 4 and const(e.args[3]) is False or e.name == "AuthenticateAsClient" and len(e.args) >= 4 and const(e.args[3]) is False:
            hit(r, "TLS-04", e, m, show(e))
    for s in nodes(m, "Expr"):
        if s.e.k == "Call" and s.e.name == "Build" and kind(s.e.target) == "X509Chain" and "ChainStatus" not in src:
            hit(r, "TLS-03", s, m, show(s.e))
    for e in nodes(m, "Binary", "Call"):
        parts = (e.left, e.right) if e.k == "Binary" and e.op in ("==", "!=") else (e.target,) if e.k == "Call" and e.name in ("Contains", "Equals", "StartsWith", "EndsWith") and e.target is not None else ()
        if any(re.search(r"(?i)cert\w*(\?|!)?\.(Subject|FriendlyName|Issuer|IssuerName)\b", show(x, 200)) or x.k == "Call" and x.name == "GetNameInfo" for x in parts) and any(x.k in ("If", "Return", "Lambda", "Cond") for x in list(ups(e))[:4]):
            hit(r, "TLS-05", e, m, show(e))
    for e in calls(m, "Add", "Import"):
        if re.search(r"StoreName\.(Root|AuthRoot)|StoreName\.CertificateAuthority", src) and kind(e.target) in ("X509Store", "X509Certificate2Collection"):
            hit(r, "TLS-06", e, m, show(e))
    if re.search(r"new\s+(SftpClient|SshClient|ScpClient)\(", src) and "HostKeyReceived" not in home(c):
        e = next((e for e in news(m, "SftpClient", "SshClient", "ScpClient")), None)
        if e is not None:
            hit(r, "TLS-07", e, m, show(e.type and e))
    for l in nodes(m, "Assign"):
        if l.op == "+=" and l.left.k == "Field" and l.left.name == "HostKeyReceived" and re.search(r"CanTrust\s*=\s*true", "\n".join(u.lines[l.line - 1:l.end])) and not re.search(r"(?i)fingerprint|sequenceequal|==", "\n".join(u.lines[l.line - 1:l.end])):
            hit(r, "TLS-07", l, m, "every key is trusted")


# secrets
def real_secret(v):
    return isinstance(v, str) and not re.match(r"\w+://", v) and not ("token" in v.lower() and not re.search(r"\d", v)) and len(v) >= 3 and not NOT_SECRET.search(v) and not re.search(r"^\W+$", v)


def secrets(r, u, c, m, project, src):
    for s in nodes(m, "Local", "Assign"):
        rows = [(v.name, v.init) for v in s.vars] if s.k == "Local" else [(s.left.name if s.left.k in ("Name", "Field") else "", s.right)]
        for name, x in rows:
            if name and x is not None and x.k == "Lit" and SECRET_NAME.search(name) and real_secret(x.value) and not re.search(r"(?i)name|label|text|title|column|header|param|field|prompt|url|path|file|format", name) and not (s.k == "Assign" and re.search(r"(?i)textbox|label|lbl|column", show(s.left))):
                if not in_connection(x.value):
                    hit(r, "SEC-01", s, m, name, [name])
    for n in nodes(m, "Lit"):
        if n.type == "string" and isinstance(n.value, str) and (KEYLIKE.search(n.value) or in_connection(n.value)):
            hit(r, "SEC-01", n, m, "connection text with a password" if in_connection(n.value) else "a real key")
    for e in nodes(m, "Binary"):
        if e.op in ("==", "!="):
            a, b = e.left, e.right
            for x, y in ((a, b), (b, a)):
                if y.k == "Lit" and y.type == "string" and y.value and PASSW.search(show(x).split(".")[-1]) and not PASSW.fullmatch(y.value) and len(y.value) > 1 and not re.search(r"(?i)type|kind|mode|name|length|scheme|state|status|field", show(x).split(".")[-1]):
                    hit(r, "ACC-02", e, m, show(x), [dotted(x) or ""])
    for e in calls(m, "Equals", "Compare"):
        rows = ([e.target] if e.target is not None else []) + e.args
        if any(x.k == "Lit" and x.type == "string" and x.value and len(x.value) > 1 for x in rows) and any(PASSW.search((dotted(x) or "").split(".")[-1]) for x in rows if x.k != "Lit"):
            hit(r, "ACC-02", e, m, "fixed text")
    for e in nodes(m, "Interp", "Binary"):
        if e.k == "Binary" and (e.op != "+" or e.up is not None and e.up.k == "Binary" and e.up.op == "+"):
            continue
        text = show(e, 400) if e.k == "Interp" else " ".join(show(x, 200) for x in e.walk() if x.k in ("Lit", "Name", "Field"))
        if re.search(r"(?i)https?://", text) and re.search(r"(?i)[?&]\w*(password|pwd|token|api_?key|secret|pass)\w*=", text):
            hit(r, "SEC-03", e, m, "secret in an address")
        if any(x.k == "Assign" and x.left.k in ("Field", "Name") and x.left.name == "Arguments" for x in list(ups(e))[:3]) and any(x.k in ("Name", "Field") and PASSW.search(x.name) for x in e.walk()):
            hit(r, "SEC-03", e, m, "secret on a command line")
    for e in news(m, "HttpCookie", "Cookie") + calls(m, "Append"):
        if (e.k == "New" or re.search(r"(?i)cookies$", show(e.target))) and len(e.args) > 1 and re.search(r"(?i)^(pass(word|wd)?|pwd)", (dotted(e.args[1]) or "").split(".")[-1]):
            hit(r, "SEC-03", e, m, "password in a cookie")
    if re.search(r"(?i)decrypt|unprotect|getpassword|loadpassword|restore\w*pass", m.name) and re.search(r"(?i)pass|pwd|secret|credential", m.name + src) and re.search(r"CreateDecryptor|\.Decrypt\(", src):
        k = next((x for s, sh, n, x in settings(m, "Key")), None) or next((e.args[0] for e in calls(m, "CreateDecryptor") if e.args), None)
        if k is not None and fixed_bytes(k, m, c, project):
            hit(r, "SEC-05", m, m, "the key lies beside it")


def logs(r, u, c, m, project, src):
    for e in nodes(m, "Call"):
        t = show(e.target) if e.target is not None else ""
        if re.search(r"(?i)(^|\.|_)(log(ger)?|console|trace|debug|eventlog)$", t) and re.match(r"(Log\w*|Info\w*|Warn\w*|Error\w*|Debug\w*|Trace\w*|Fatal\w*|Write\w*)$", e.name):
            for a in e.args:
                bad = next((n for n in a.walk() if n.k in ("Name", "Field") and re.search(r"(?i)(^|_|(?-i:(?<=[a-z])(?=[A-Z])))(pass(word|wd|phrase)|pwd|secret|api_?key|private_?key|connection_?string|client_?secret)$|^(token|access_?token|psk)$", n.name.lstrip("_")) and not re.search(r"(?i)hash|mask|encrypt|protect|wrong|invalid|missing|^(is|has|no|need|use|require)(?-i:[A-Z_])", n.name.lstrip("_")) and not (n.up is not None and n.up.k == "Field" and n.up.target is n and n.up.name in ("Length", "Count"))), None)
                if bad is not None:
                    hit(r, "LOG-01", e, m, show(bad), [dotted(bad) or ""])
                    break
            first = next((a for a in e.args if kind(a) != "" and not re.search(r"^(ex|e|exception)$", show(a))), None)
            if e.name.startswith("Log") and re.search(r"(?i)log(ger)?$", t) and first is not None and (first.k == "Interp" and any(p.k != "Lit" for p in first.parts) or first.k == "Binary" and first.op == "+" and const(first) is None):
                hit(r, "LOG-06", e, m, show(e), once=("template", c.name))
        if e.name == "Show" and t.split(".")[-1] == "MessageBox" and any(re.search(r"^(ex|e|exception|err)\.(ToString\(\)|StackTrace)$", show(a)) for x in e.args for a in x.walk() if a.k in ("Call", "Field")):
            hit(r, "LOG-02", e, m, show(e))
        if e.name == "Assert" and t.split(".")[-1] == "Debug" and e.args and (any(n.k == "Assign" or n.k == "Unary" and n.op in ("++", "--") for n in e.args[0].walk()) or any(n.k == "Call" and re.match(r"(Remove|Add|Try|Set|Write|Open|Close|Delete|Check|Validate|Connect|Start|Verify)", n.name) for n in e.args[0].walk())):
            hit(r, "LOG-05", e, m, show(e))
    trigger(r, m, src)
    if re.search(r"(?i)^(back_?door|debug_?login|test_?login|master_?password|dev_?login|bypass_?(auth|login))", m.name) or any(n.k == "Lit" and n.type == "string" and re.search(r"(?i)^(back_?door|letmein|superuser123|master_?password)$", n.value or "") for n in nodes(m, "Lit")):
        hit(r, "LOG-03", m, m, m.name)
    if (re.search(r"(?i)^(log_?in|sign_?in|authenticate|change_?password|add_?user(?!_?name)|delete_?user|grant|revoke|set_?role|reset_?password)", m.name) and m.outer is None and not m.mods & {"abstract"} and len(m.body.stmts) > 1 and re.search(r"(?i)password|user|role", src)
            and not re.search(r"(?i)(?<![a-z])log(?!in|out|on|off)|audit|record|journal|event|trace|history", src[src.find("{"):]) and ("public" in m.mods or getattr(m, "web", ""))):
        hit(r, "LOG-04", m, m, m.name)


ENDS = re.compile(r"Process\.Start|\.Start\(|Environment\.(Exit|FailFast)|\.Kill\(|(File|Directory)\.Delete|Assembly\.Load|Application\.Exit|Format\(|Shutdown|throw new")


def trigger(r, m, src):
    """Something that waits for a day, a number or chance, and then ends, deletes or starts something. This is how sabotaged packages work."""
    days = {v.name: v.init for s in nodes(m, "Local") for v in s.vars if v.init is not None}

    def day(x):
        x = days.get(dotted(x) or "", x)
        return x.k == "New" and x.type.short in ("DateTime", "DateOnly", "DateTimeOffset") and len(x.args) >= 3 and all(isinstance(const(a), int) for a in x.args[:3]) or x.k == "Call" and x.name.startswith("Parse") and show(x.target).endswith(("DateTime", "DateOnly")) and x.args and isinstance(const(x.args[0]), str)

    def now(x):
        x = days.get(dotted(x) or "", x)
        return bool(re.search(r"\b(DateTime|DateTimeOffset)\.(Now|UtcNow|Today)\b", show(x, 200)))
    for s in nodes(m, "If"):
        body = "\n".join(m.cls.unit.lines[s.then.line - 1:s.then.end])
        for e in s.cond.walk():
            pairs = (e.left, e.right) if e.k == "Binary" and e.op in ("<", ">", "<=", ">=", "==") else (e.args[0], e.args[1]) if e.k == "Call" and e.name == "Compare" and len(e.args) > 1 else ()
            if pairs and (day(pairs[0]) and now(pairs[1]) or day(pairs[1]) and now(pairs[0])):
                what = ENDS.search(body)
                if what and not re.search(r"(?i)licen[cs]e|trial|expir", body + m.name + show(s.cond, 200)):
                    hit(r, "LOG-03", s, m, f"{show(s.cond)}: on a fixed day this runs {what[0].strip('.(')}")
                break
            if pairs and re.search(r"\.(Next|NextDouble)\(", show(e, 300)) and re.search(r"Environment\.(Exit|FailFast)|\.Kill\(|(File|Directory)\.Delete", body):
                hit(r, "LOG-03", s, m, f"{show(s.cond)}: by chance, this ends or deletes something")
                break
    if re.search(r"FromBase64String\(\s*\"[A-Za-z0-9+/=]{8,}\"|FromHexString\(\s*\"", src) or any(isinstance(const(e.args[0]), str) for e in calls(m, "FromBase64String", "FromHexString") if e.args):
        e = next((e for e in calls(m, "Start", "Load", "AddScript", "EvaluateAsync") if re.search(r"Process|Assembly|PowerShell|CSharpScript", show(e.target) + kind(e.target))), None)
        if e is not None:
            hit(r, "LOG-03", e, m, f"{show(e)}: what is started here is hidden in an encoded text")


# web
def web_method(m):
    return getattr(m, "web", "") == "web request"


def verbs(m):
    return {a.short for a in m.annos}


def web(r, u, c, m, project, src):
    is_controller = project.is_a(c, "Controller", "ControllerBase", "ApiController", "PageModel")
    v = verbs(m)
    if web_method(m) and is_controller:
        changes = bool(CHANGES.match(m.name)) or re.search(r"SaveChanges|ExecuteNonQuery|\.(Write|Delete|Remove|Update)\w*\(", src)
        get = "HttpGet" in v or not v & {"HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "AcceptVerbs"} and not m.name.startswith(("Post", "Put", "Delete", "Patch", "OnPost", "OnPut", "OnDelete"))
        api = any("ApiController" in annos(p) for p in c.parts) or project.is_a(c, "ApiController")
        if changes and get and not (api and project.is_a(c, "ApiController") and "HttpGet" not in v):
            hit(r, "WEB-05", m, m, m.name)
        elif changes and v & {"HttpPost"} and not api and project.is_a(c, "Controller") and not project.is_a(c, "ControllerBase0"):
            whole = "\n".join(code_of(x) for x in project.units if "AntiForgery" in x.source or "Antiforgery" in x.source)
            if not (v | {a.short for p in c.parts for a in p.annos}) & {"ValidateAntiForgeryToken", "AutoValidateAntiforgeryToken", "IgnoreAntiforgeryToken0"} and not re.search(r"AutoValidateAntiforgeryTokenAttribute|new\s+ValidateAntiForgeryTokenAttribute", whole):
                hit(r, "WEB-04", m, m, m.name)
        if "IgnoreAntiforgeryToken" in v and changes:
            hit(r, "WEB-04", m, m, "IgnoreAntiforgeryToken")
        for p in m.params:
            t = project.look(p.type.name, u)
            if t is not None and changes and not {a.short for a in p.annos} & {"FromServices", "Bind"} and re.search(rf"\.(Add|Update|Attach)\(\s*{re.escape(p.name)}\s*\)|Entry\(\s*{re.escape(p.name)}\s*\)", src):
                if any(re.search(rf"DbSet<\s*{re.escape(t.name)}\s*>", code_of(x)) for x in project.units) or any(re.search(r"(?i)admin|role|price|balance|owner|approved|limit", f.name) for f in t.fields):
                    hit(r, "WEB-08", m, m, f"{p.type} {p.name}", [p.name])
            if t is not None and changes and not api and "ModelState" not in src and not re.search(r"(?i)valid", src) and any(f.annos for f in t.fields) and t.kind != "enum":
                hit(r, "WEB-11", m, m, f"{p.type} {p.name}", [p.name])
    if "ValidateInput" in v and any(const(x) is False for a in m.annos if a.short == "ValidateInput" for x in a.args.values()):
        hit(r, "WFM-04", m, m, "ValidateInput(false)")
    for t in nodes(m, "Try"):
        for k in t.catches:
            if not k.name:
                continue
            for n in k.body.walk():
                if n.k == "Call" and (n.name in ("Content", "BadRequest", "StatusCode", "Json", "Ok", "NotFound", "Problem", "WriteAsync", "InternalServerError") or n.name == "Write" and re.search(r"Response", show(n.target) + kind(n.target))) and any(re.search(rf"\b{re.escape(k.name)}(\.(ToString\(\)|StackTrace|Message|InnerException\S*))?$", show(a, 200)) or re.search(rf"\{{{re.escape(k.name)}(\.\w+)?\}}", show(a, 200)) for a in n.args) and (is_controller or re.search(r"(?i)response|context|http", (show(n.target) + kind(n.target)) if n.target is not None else "")):
                    hit(r, "WEB-09", n, m, show(n), [k.name])
                    break
    for s, short, name, x in settings(m, "Secure", "HttpOnly", "SameSite", "SecurePolicy"):
        if (short in ("CookieOptions", "HttpCookie", "Cookie", "CookieBuilder", "") or "ookie" in show(s.left)) and (const(x) is False or show(x).endswith("CookieSecurePolicy.None") or name == "SameSite" and show(x).endswith("SameSiteMode.None")):
            hit(r, "WEB-07", s, m, show(s))
    for e in news(m, "CookieOptions", "HttpCookie"):
        name = next((v2.name for x in list(ups(e))[:2] if x.k == "Local" for v2 in x.vars), None)
        text = src
        got = " ".join(n.left.name for n in (e.init.items if e.init is not None else ()) if n.k == "Assign" and n.left.k == "Name") + (" ".join(re.findall(rf"\b{re.escape(name)}\.(\w+)\s*=", text)) if name else "")
        if "Expires" in got and re.search(r"AddDays\(-|MinValue|UnixEpoch", text):
            continue
        need = [x for x in ("Secure", "HttpOnly") if x not in got]
        if need and (name or e.type.short == "CookieOptions"):
            hit(r, "WEB-07", e, m, f"without {' and '.join(need)}", [name or ""])
    for e in calls(m, "Append"):
        if re.search(r"Response\.Cookies$", show(e.target)) and len(e.args) == 2:
            hit(r, "WEB-07", e, m, f"{show(e)}: no options")
    for n in nodes(m, "Field"):
        if n.name == "Host" and re.search(r"Request$", show(n.target)) and re.search(r"(?i)link|url|reset|mail|confirm|callback|redirect", words(m, c, n)) and any(x.k in ("Interp", "Binary", "Assign", "Local", "Call") for x in list(ups(n))[:3]):
            hit(r, "WEB-13", n, m, show(n))
    for n in nodes(m, "Index", "Call"):
        k = const(n.i) if n.k == "Index" else const(n.args[0]) if n.args else None
        if isinstance(k, str) and re.match(r"(?i)(x-forwarded-for|x-real-ip|client-ip|x-original-url|x-forwarded-user|http_x_forwarded_for|x-user\w*)$", k) and re.search(r"(?i)allow|admin|local|trust|auth|rate|internal|check|valid|user|filter", words(m, c, n) + " ".join(show(x.cond) for x in nodes(m, "If"))):
            hit(r, "WEB-14", n, m, k)
    for a in m.annos:
        if a.short in ("DisableRequestSizeLimit",) or a.short in ("RequestSizeLimit", "RequestFormLimits") and any(isinstance(const(x), int) and const(x) > 500_000_000 or "MaxValue" in show(x) for x in a.args.values()):
            hit(r, "WEB-10", m, m, a.short)
    for n in nodes(m, "Lit"):
        if n.type == "string" and isinstance(n.value, str) and re.search(r"(?i)<input\b(?=[^>]*\bname=[\"']?\w*(pass(word|wd)?|pwd|pin)\b)(?=[^>]*\btype=[\"']?text)", n.value):
            hit(r, "GUI-06", n, m, "input type=text")
    # uploads
    for e in calls(m, "SaveAs", "CopyTo", "CopyToAsync", "Create", "Combine"):
        if e.name == "Combine" and re.search(r"FileName\b", show(e, 300)) and not re.search(r"GetExtension|GetRandomFileName|NewGuid|allowed|AllowedExt", src) and re.search(r"IFormFile|HttpPostedFile", src + " ".join(str(p.type) for p in m.params)):
            hit(r, "FIL-09", e, m, show(e))


def rights(r, u, c, m, project, src):
    is_controller = project.is_a(c, "Controller", "ControllerBase", "ApiController", "PageModel", "Hub")
    have = verbs(m) | {a.short for p in c.parts for a in p.annos}
    base = any({"Authorize"} & {a.short for q in x.parts for a in q.annos} for x in project.above(c)) if project.above(c) else False
    if web_method(m) and (is_controller or "WebMethod" in have or "OperationContract" in verbs(m)):
        important = CHANGES.match(m.name) or re.search(r"(?i)setpoint|\.(Write|Delete|Remove|Update)\w*\(|SaveChanges|ExecuteNonQuery|password|user", src + m.name)
        login = re.search(r"(?i)^(log_?in|sign_?in|register|forgot|callback|logout|log_?off|health|ping|index|error)", m.name)
        ruled = "Authorize" in have or any(re.search(r"(?i)authori[sz]e|permission|role|apikey", a) for a in have) or base or project.guarded
        if important and not login and not ruled and not re.search(r"(?i)IsInRole|User\.Identity|HasClaim|AuthorizeAsync|IsAuthenticated|CheckPermission|CheckAccess|GetUserId|Unauthorized\(|Forbid\(", src):
            hit(r, "FRM-04" if project.is_a(c, "Hub") else "ACC-01", m, m, m.name)
        if "AllowAnonymous" in have and "Authorize" in have and important and not login:
            hit(r, "ACC-09", m, m, m.name)
    for e in nodes(m, "Call"):
        if e.name in ("PasswordSignInAsync", "CheckPasswordSignInAsync") and e.args and const(e.args[-1]) is False:
            hit(r, "ACC-06", e, m, "lockoutOnFailure is false")
        if e.name in ("ReadJwtToken", "ReadToken") and re.search(r"(?i)handler|jwt", show(e.target)) and "ValidateToken" not in src and any(x.k in ("Local", "Return", "Assign", "Field", "Call") for x in list(ups(e))[:2]) and re.search(r"(?i)claims|role|user|sub\b", src):
            hit(r, "ACC-07", e, m, show(e))
    for s, short, name, x in settings(m, "ValidateIssuer", "ValidateAudience", "ValidateLifetime", "ValidateIssuerSigningKey", "RequireSignedTokens", "RequireExpirationTime", "ValidateActor0"):
        if const(x) is False:
            hit(r, "ACC-07", s, m, show(s), once=("jwt", m.name))
    for s, short, name, x in settings(m, "SignatureValidator"):
        hit(r, "ACC-07", s, m, show(s), once=("jwt", m.name))
    for s, short, name, x in settings(m, "ExpireTimeSpan", "IdleTimeout", "Expires", "Timeout", "SlidingExpiration0"):
        w = re.search(r"From(Days|Hours|Minutes)\((\d+)\)|Add(Days|Hours|Years|Months)\((\d+)\)", show(x, 200))
        if w and (short in ("CookieAuthenticationOptions", "SessionOptions", "SecurityTokenDescriptor", "") or "ookie" in src) and re.search(r"(?i)cookie|session|token|auth|jwt", src + short):
            days = {"Days": 1, "Hours": 1 / 24, "Minutes": 1 / 1440, "Years": 365, "Months": 30}[w[1] or w[3]] * int(w[2] or w[4])
            if days > 7:
                hit(r, "ACC-05", s, m, show(s))
    for s, short, name, x in settings(m, "Timeout"):
        if short in ("HttpSessionState", "HttpSessionStateBase", "Session") and isinstance(const(x), int) and (const(x) <= 0 or const(x) > 720):
            hit(r, "ACC-05", s, m, show(s))
    for s, short, name, x in settings(m, "RequiredLength", "RequireNonAlphanumeric", "RequireDigit", "RequireUppercase", "MaxFailedAccessAttempts"):
        if name == "RequiredLength" and isinstance(const(x), int) and const(x) < 8:
            hit(r, "ACC-10", s, m, show(s))
        elif name == "MaxFailedAccessAttempts" and isinstance(const(x), int) and const(x) > 20:
            hit(r, "ACC-06", s, m, show(s))
    if re.search(r"(?i)^(log_?in|sign_?in|do_?login|on_?login|authenticate)", m.name) and re.search(r"Session\[\s*\"\w+\"\s*\]\s*=|Session\.SetString\(", src) and not re.search(r"Session\.(Abandon|Clear|RemoveAll)|SessionIDManager|RegenerateId", src) and web_context(u, c, project):
        n = next((n for n in m.body.walk() if n.k == "Assign" and n.left.k == "Index" and re.search(r"Session$", show(n.left.a)) or n.k == "Call" and n.name == "SetString"), m)
        hit(r, "ACC-04", n, m, m.name)
    for e in nodes(m, "Binary", "Call"):
        rows = (e.left, e.right) if e.k == "Binary" and e.op in ("==", "!=") else tuple(([e.target] if e.target is not None else []) + e.args) if e.k == "Call" and e.name in ("Equals", "SequenceEqual") else ()
        web_ = web_context(u, c, project) and len(rows) > 1
        if web_ and any(re.search(r"(?i)(UserHostAddress|RemoteIpAddress|UserHostName|MachineName)", show(x, 200)) for x in rows) and not any(is_null(x) for x in rows) and any(x.k in ("If", "Return", "Cond") for x in list(ups(e))[:4]):
            hit(r, "ACC-08", e, m, show(e))
        if web_ and any(taint(x) and re.search(r"(?i)role|isadmin|permission|level", show(x)) and any("web" in t for t in taint(x)) for x in rows):
            hit(r, "ACC-11", e, m, show(e))
        if len(rows) < 2 or any(is_null(x) or x.k == "Lit" for x in rows):
            continue
        names = [(dotted(x) or show(x)).split(".")[-1].lower() for x in rows]
        if any(re.search(r"(?i)(hash|hmac|mac|signature|token|api_?key|password|secret|digest)$", n) for n in names) and re.search(r"(?i)hash|hmac|mac\b|signature|token|api_?key|password|secret|digest", names[0] + " " + names[1]) and all(kind(x) in ("string", "byte[]", "", "StringValues", "object", "ReadOnlySpan") for x in rows) and re.search(r"(?i)valid|verify|check|auth|login|compare|sign", m.name + c.name) and not re.search(r"(?i)cancellation|confirm|newpass|repeat", " ".join(names) + show(e)):
            hit(r, "ACC-12", e, m, show(e))
    for s in nodes(m, "If"):
        x = s.cond
        if x.k in ("Name", "Field") and re.search(r"(?i)^is_?admin$|^admin$", x.name) and any("web" in t for t in taint(x)):
            hit(r, "ACC-11", x, m, show(x))
    for e in calls(m, "Impersonate"):
        used = any(x.k == "Using" or x.k == "Local" and x.using for x in ups(e))
        if not used and not re.search(r"finally[\s\S]*\.(Undo|Dispose)\(", src):
            hit(r, "ACC-13", e, m, show(e))


def web_context(u, c, project):
    return project.is_a(c, "Controller", "ControllerBase", "ApiController", "PageModel", "Page", "IHttpHandler", "UserControl0", "Hub") or bool(re.search(r"System\.Web\b|Microsoft\.AspNetCore|HttpContext", u.source))


# start of a web program
def startup(r, u, c, m, project, src):
    for l in [a for e in calls(m, "Run", "QueueUserWorkItem", "StartNew") for a in e.args if a.k == "Lambda"]:
        if re.search(r"\b(HttpContext|Request|User)\.(?!Current\b)\w", "\n".join(u.lines[l.line - 1:l.end])) and web_context(u, c, project) and web_method(m):
            hit(r, "FRM-12", l, m, "in a task that goes on after the answer")
    if not re.search(r"\b(app|services|builder|options|endpoints|o|opt|webBuilder|context|config)\b", src):
        return
    order = [e for e in nodes(m, "Call") if e.target is not None and re.match(r"(Use|Map|Add)[A-Z]", e.name)]
    at = {}
    for e in order:
        at.setdefault(e.name, e)
    for e in order:
        near = inside(e, "If")
        dev = near is not None and re.search(r"IsDevelopment|IsStaging|EnvironmentName|DEBUG", show(near.cond, 200)) or any(n <= e.line and "DEBUG" in rest and w == "if" for n, w, rest in u.directives if False)
        if e.name in ("UseDeveloperExceptionPage", "UseDatabaseErrorPage") and not dev:
            hit(r, "FRM-01", e, m, show(e))
        if e.name in ("UseSwagger", "UseSwaggerUI", "UseGlimpse", "UseBrowserLink", "UseMiniProfiler", "UseHangfireDashboard", "MapHangfireDashboard", "UseElmah", "MapOpenApi", "UseSerilogUi") and not dev and not (e.name.endswith("Dashboard") and "Authorization" in show(e, 400)) and "RequireAuthorization" not in "\n".join(u.lines[e.line - 1:e.end + 1]):
            hit(r, "WEB-15", e, m, show(e), once=("debug pages", m.name))
        if e.name == "UseDirectoryBrowser" or e.name == "AddDirectoryBrowser" and False:
            hit(r, "WEB-12", e, m, show(e))
        if e.name in ("AllowAnyOrigin",):
            pass
        if e.name in ("MapPost", "MapPut", "MapDelete", "MapPatch") and re.search(r"(?i)app|endpoints|group|route", show(e.target)) and not project.guarded:
            stmt = next((x for x in ups(e) if x.k == "Expr"), None)
            text = "\n".join(u.lines[(stmt or e).line - 1:(stmt or e).end])
            if not re.search(r"RequireAuthorization|\[Authorize|AllowAnonymous|User\.|(?i:login|health|token)", text) and not re.search(r"MapGroup\([^;]*RequireAuthorization", src, re.S):
                hit(r, "FRM-04", e, m, show(e))
        if e.name in ("MapHub",) and not re.search(r"RequireAuthorization", "\n".join(u.lines[e.line - 1:e.line + 2])) and not project.guarded:
            hub = project.look(e.targs[0].name, u) if e.targs else None
            if hub is not None and "Authorize" not in {a.short for p in hub.parts for a in p.annos}:
                hit(r, "FRM-04", e, m, show(e))
    for e in calls(m, "AllowAnyOrigin", "SetIsOriginAllowed", "WithOrigins"):
        if e.name == "AllowAnyOrigin" or e.name == "SetIsOriginAllowed" and e.args and e.args[0].k == "Lambda" and const(e.args[0].body) is True or e.name == "WithOrigins" and any(const(a) == "*" for a in e.args):
            hit(r, "WEB-06", e, m, show(e))
    if "UseAuthorization" in at and "UseAuthentication" in at and at["UseAuthorization"].line < at["UseAuthentication"].line:
        hit(r, "FRM-02", at["UseAuthorization"], m, "UseAuthorization before UseAuthentication")
    elif "UseAuthorization" in at and "MapControllers" in at and at["MapControllers"].line < at["UseAuthorization"].line and "UseEndpoints" not in at:
        hit(r, "FRM-02", at["UseAuthorization"], m, "the endpoints come before the check of the rights")
    if ("MapControllers" in at or "UseEndpoints" in at or "MapRazorPages" in at or "MapControllerRoute" in at or "UseMvc" in at) and "UseHttpsRedirection" not in at and "UseHsts" not in at and not re.search(r"ForwardedHeaders|UseHttps", src):
        hit(r, "FRM-03", at.get("MapControllers") or at.get("UseEndpoints") or at.get("MapRazorPages") or at.get("MapControllerRoute") or at.get("UseMvc"), m, "no HTTPS redirect and no HSTS")
    for e in calls(m, "UseUrls", "ListenAnyIP"):
        if re.search(r"http://(\*|0\.0\.0\.0|\+|\[::\])", show(e, 300)) or e.name == "ListenAnyIP" and "UseHttps" not in show(e, 400) + "\n".join(u.lines[e.line - 1:e.end]):
            hit(r, "FRM-03", e, m, show(e))
    for s, short, name, x in settings(m, "EnableDetailedErrors", "IncludeErrorDetails", "DetailedErrors"):
        if const(x) is True and not (inside(s, "If") is not None and "Development" in show(inside(s, "If").cond, 200)):
            hit(r, "FRM-10", s, m, show(s))
    for e in calls(m, "EnableSensitiveDataLogging", "EnableDetailedErrors", "UseHttpLogging"):
        near = inside(e, "If")
        if not (near is not None and "Development" in show(near.cond, 200)) and not (e.args and const(e.args[0]) is not True and e.name != "UseHttpLogging"):
            hit(r, "FRM-10" if e.name == "EnableDetailedErrors" else "FRM-11", e, m, show(e))
    for s, short, name, x in settings(m, "MaximumReceiveMessageSize", "MaxReceiveMessageSize", "MaxSendMessageSize", "MaxMessageSize"):
        if is_null(x) or "MaxValue" in show(x) or isinstance(const(x), int) and const(x) > 200_000_000:
            hit(r, "FRM-09", s, m, show(s))
    for s, short, name, x in settings(m, "MaxRequestBodySize", "MultipartBodyLengthLimit", "MaxAllowedContentLength"):
        if is_null(x) or "MaxValue" in show(x) or isinstance(const(x), int) and const(x) > 1_000_000_000:
            hit(r, "WEB-10", s, m, show(s))
    for e in calls(m, "AddSingleton"):
        t = project.look((e.targs[-1] if e.targs else None).name, u) if e.targs else None
        if t is not None:
            for q in [q for p in t.parts for q in p.methods if q.name == "<init>"] + [t]:
                for p in (q.params if hasattr(q, "params") else q.components):
                    if p.type.short in ("IHttpContextAccessor0",) or p.type.short.endswith("DbContext") or any(re.search(rf"Add(Scoped|DbContext)<[^>]*\b{re.escape(p.type.short)}\b", code_of(x)) for x in project.units):
                        hit(r, "FRM-05", e, m, f"{t.name} holds {p.type.short}")


# network
def network(r, u, c, m, project, src):
    for e in nodes(m, "New", "Call"):
        t = e.type.short if e.k == "New" else ""
        args = " ".join(show(a, 200) for a in e.args)
        if t in ("TcpListener", "UdpClient", "IPEndPoint") and re.search(r"IPAddress\.(Any|IPv6Any)\b|\"0\.0\.0\.0\"", args) and re.search(r"TcpListener|\.Bind\(|Listen", src) and (t != "IPEndPoint" or ".Bind(" in src):
            hit(r, "NET-01", e, m, show(e))
        elif e.k == "Call" and e.name == "Add" and re.search(r"Prefixes$", show(e.target)) and e.args and isinstance(const(e.args[0]), str) and re.match(r"https?://[*+]", const(e.args[0])):
            hit(r, "NET-01", e, m, const(e.args[0]))
            if const(e.args[0]).startswith("http:"):
                hit(r, "NET-02", e, m, const(e.args[0]))
        if t == "NamedPipeServerStream" and not re.search(r"CurrentUserOnly|PipeSecurity|pipeSecurity|security", args + src):
            hit(r, "NET-06", e, m, show(e))
        if t == "PipeAccessRule" and re.search(r"(?i)everyone|WorldSid|S-1-1-0", args):
            hit(r, "NET-06", e, m, show(e))
        if t == "SmtpClient" and "EnableSsl" not in src and re.search(r"System\.Net\.Mail", u.source):
            hit(r, "NET-02", e, m, "SMTP without TLS")
        if t in ("TcpClient",) and re.search(r"\b(23|21)\b\)?$", args):
            hit(r, "NET-02", e, m, show(e))
    for n in nodes(m, "Lit"):
        if n.type == "string" and isinstance(n.value, str) and re.match(r"(?i)(http|ftp|telnet|ldap|ws)://(?!localhost|127\.|\[::1\]|schemas\.|www\.w3\.org|tempuri|xmlns|purl\.|opcfoundation\.org/|ns\.|docs\.|example\.)", n.value) and not re.search(r"(?i)namespace|xmlns|schema|\.xsd|\.dtd|/ns/", n.value + show(n.up, 200) if n.up is not None else n.value):
            up = next((x for x in list(ups(n))[:4] if x.k in ("Call", "New", "Assign", "Local")), None)
            if up is not None and not (up.k == "Call" and up.name in ("StartsWith", "EndsWith", "Equals", "Contains", "IndexOf", "Replace", "TrimStart", "Split", "Compare")) and re.search(r"(?i)uri|url|get|post|request|client|address|endpoint|connect|download|upload|server|host|base|navigate|send", show(up, 200) + (up.vars[0].name if up.k == "Local" and up.vars else "")):
                hit(r, "NET-02", n, m, n.value[:80])
    for s, short, name, x in settings(m, "EnableSsl", "Timeout", "ReceiveTimeout", "ReadTimeout"):
        if name == "EnableSsl" and const(x) is False:
            hit(r, "NET-02", s, m, show(s))
        elif name != "EnableSsl" and (re.search(r"Infinite", show(x)) or const(x) in (0, -1) and name != "Timeout"):
            hit(r, "NET-03", s, m, show(s))
    if re.search(r"new\s+(TcpClient|Socket|SerialPort)\(", src) and re.search(r"\.(Read|Receive|ReadLine|ReadByte)\(", src) and not re.search(r"Timeout|CancellationToken|Poll\(|DataAvailable|token", home(c)):
        e = next((e for e in calls(m, "Read", "Receive", "ReadLine", "ReadByte")), None)
        if e is not None:
            hit(r, "NET-03", e, m, show(e))
    for s in nodes(m, "Expr", "Local", "Assign"):
        x = s.e if s.k == "Expr" else s.vars[0].init if s.k == "Local" and s.vars else s.right if s.k == "Assign" else None
        while x is not None and x.k == "Await":
            x = x.e
        if x is None or x.k != "Call" or x.name not in ("Receive", "Read", "ReadAsync", "ReceiveAsync") or len(x.args) < 1:
            continue
        if kind(x.target) in ("Stream", "FileStream", "MemoryStream", "GZipStream", "DeflateStream", "CryptoStream", "BufferedStream", "BinaryReader"):
            name = s.vars[0].name if s.k == "Local" else dotted(s.left) if s.k == "Assign" else ""
            if s.k == "Expr" or name and len(re.findall(rf"\b{re.escape(name)}\b", src)) == 1:
                hit(r, "COL-12", s, m, f"{show(x)}: the number of bytes is ignored")
            elif name and re.search(rf"\b{re.escape(name)}\s*[!=]=\s*-1\b", src):
                hit(r, "COL-12", s, m, f"{show(x)}: 0 means the end, never -1", [name])
            continue
        if kind(x.target) not in ("Socket", "NetworkStream", "SslStream", "SerialPort", "NamedPipeClientStream", "NamedPipeServerStream"):
            continue
        loop = inside(s, "While", "Do", "For")
        if s.k == "Expr":
            hit(r, "NET-04", s, m, f"{show(x)}: the number of bytes is ignored")
        elif loop is None:
            name = s.vars[0].name if s.k == "Local" else dotted(s.left)
            if not re.search(rf"\b{re.escape(name or '?')}\s*(<|!=|==|>=|<=|>)\s*(?!0\b)", src):
                hit(r, "NET-04", s, m, f"{show(x)}: one read is taken as the whole message", [name or ""])
    for e in calls(m, "AcceptTcpClient", "AcceptSocket", "AcceptTcpClientAsync", "Accept", "GetContext"):
        loop = inside(e, "While", "For", "Do")
        if loop is None or kind(e.target) not in ("TcpListener", "Socket", "HttpListener"):
            continue
        body = "\n".join(u.lines[loop.line - 1:loop.end])
        if not re.search(r"Task\.|Thread|ThreadPool|Begin|_ =|QueueUserWorkItem|Parallel", body):
            hit(r, "NET-07", e, m, "one client after the other")
        elif not re.search(r"catch", body) and not in_catch(loop) and "catch" not in home(c):
            hit(r, "NET-07", e, m, "an error with one client ends the server")
        whole = home(c)
        if re.search(r"(?i)\b(start|stop|write|set|open|close|delete|reset)\b", " ".join(str(n.value) for x in c.parts for q in x.methods if q.body is not None for n in nodes(q, "Lit") if n.type == "string")) and not re.search(r"(?i)auth|login|password|certificate|token|SslStream|IsInRole|credential", whole):
            hit(r, "NET-05", e, m, "commands without a login")
    for e in calls(m, "GetHostEntry", "GetHostByAddress", "GetHostByName", "Resolve"):
        if show(e.target).endswith("Dns") and any(x.k in ("If", "Return") for n in m.body.walk() if n.k == "Field" and n.name == "HostName" for x in list(ups(n))[:5]):
            hit(r, "NET-08", e, m, show(e))


# Windows
def windows(r, u, c, m, project, src):
    service = project.is_a(c, "ServiceBase")
    if service and m.name == "OnStart":
        slow = next((n for n in m.body.walk(into_lambdas=False) if n.k == "While" or n.k == "Call" and re.match(r"(Sleep|Connect|Open|Wait|Join|ExecuteNonQuery|Accept\w*|GetResponse)$", n.name) or n.k == "For" and n.cond is None), None)
        if slow is not None and "RequestAdditionalTime" not in src:
            hit(r, "WIN-07", slow, m, show(slow) if slow.k == "Call" else "loop")
    if service and m.name == "OnStart":
        stop = next((q for p in c.parts for q in p.methods if q.name == "OnStop"), None)
        if re.search(r"new\s+(Thread|Timer|Task)|Task\.Run|\.Start\(", src) and (stop is None or stop.body is None or not re.search(r"Cancel|\bStop\w*\(|Join|Dispose|Wait|= false|Set\(", body_text(stop)[body_text(stop).find("{"):])):
            hit(r, "WIN-08", stop or m, stop or m, "the work goes on")
    for s, short, name, x in settings(m, "Account"):
        if show(x).endswith("ServiceAccount.LocalSystem"):
            hit(r, "WIN-02", s, m, show(s))
    for n in nodes(m, "Lit"):
        if n.type == "string" and isinstance(n.value, str) and re.match(r"(?i)[A-Z]:\\[^\"]*\s[^\"]*\.exe(\s|$)", n.value) and re.search(r"(?i)ImagePath|binPath|CreateService|Process|Start|sc\b|CreateProcess|Run\b", show(n.up, 300) + words(m, c, n)) and not re.search(r"FileName\s*=", show(n.up, 300)):
            hit(r, "WIN-01", n, m, n.value[:80])
    for e in calls(m, "AddAccessRule", "SetAccessRule"):
        if re.search(r"(?i)everyone|WorldSid|BUILTIN\\\\Users|BuiltinUsersSid|Authenticated ?Users", src) and re.search(r"FullControl|Modify|Write", src) and re.search(r"Allow", src):
            rule = "WIN-03" if re.search(r"Registry|Service|ProgramFiles", src) else "FIL-07"
            hit(r, rule, e, m, show(e))
    if re.search(r"(?i)update|upgrade|install|patch", m.name + c.name) and re.search(r"DownloadFile|GetByteArrayAsync|DownloadData|GetStreamAsync|CopyToAsync", src) and re.search(r"Process\.Start|new Process", src + "") and not re.search(r"(?i)VerifyData|VerifyHash|WinVerifyTrust|X509Certificate|signature|CheckSignature|AuthenticodeS|ComputeHash|HashData", home(c)):
        e = next((e for e in calls(m, "Start") if "Process" in show(e.target) or kind(e.target) == "Process"), None)
        if e is not None:
            hit(r, "WIN-04", e, m, show(e))
    for e in calls(m, "GetValue"):
        t = show(e, 300)
        if (re.search(r"CurrentUser|HKEY_CURRENT_USER", t) or re.search(r"Registry\.CurrentUser", src)) and re.search(r"(?i)admin|licens|allow|enable|path|exe|dll|role|bypass|safety", t + words(m, c, e)):
            hit(r, "WIN-06", e, m, show(e))
    if m.name == "WndProc" and re.search(r"WM_COPYDATA|0x004A|0x4A\b", src) and not re.search(r"(?i)GetWindowThreadProcessId|valid|check|auth", src):
        hit(r, "WIN-09", m, m, "WM_COPYDATA from every program")
    for e in calls(m, "CreateOrOpen", "CreateNew"):
        if "MemoryMappedFile" in show(e.target) and e.args and isinstance(const(e.args[0]), str) and "Global" in const(e.args[0]) and "Security" not in src:
            hit(r, "WIN-09", e, m, show(e))


# files
def files(r, u, c, m, project, src):
    for e in calls(m, "ExtractToDirectory", "ExtractToFile"):
        if (e.name == "ExtractToDirectory" and any(re.search(r"web|network|archive", t) for a in e.args[:1] for t in taint(a)) or e.name == "ExtractToDirectory" and re.search(r"(?i)upload|import|download|receive", m.name + c.name)) and not re.search(r"(?i)\.Length|max|limit|CompressedLength", src):
            hit(r, "FIL-03", e, m, show(e))
    for e in calls(m, "CopyTo", "CopyToAsync", "ReadToEnd"):
        if kind(e.target) in ("GZipStream", "DeflateStream", "BrotliStream", "ZLibStream") and not re.search(r"(?i)max|limit", src):
            hit(r, "FIL-03", e, m, show(e))
    for e in calls(m, "Combine"):
        if show(e.target).endswith("Path") and len(e.args) > 1:
            for a in e.args[1:]:
                v = getattr(a, "v", None)
                if v is not None and v.taint and any(re.search(r"web|network|message|archive", t) for t in v.taint) and not v.clean & {"path", "checked", "num", "enum"} and not re.search(r"GetFullPath|IsPathRooted|IsPathFullyQualified|GetFileName\(|StartsWith", src):
                    hit(r, "FIL-04", e, m, show(e), [dotted(a) or ""])
                    break
    for s in nodes(m, "If"):
        x = next((n for n in s.cond.walk() if n.k == "Call" and n.name == "Exists" and show(n.target).split(".")[-1] in ("File", "Directory")), None)
        if x is not None and x.args:
            name = show(x.args[0])
            neg = any(n.k == "Unary" and n.op == "!" for n in s.cond.walk())
            body = s.then if not neg else s.up
            use = next((n for n in (body.walk() if body is not None else ()) if n.k in ("Call", "New") and n.line >= s.line and n is not x and any(show(a) == name for a in n.args) and (n.k == "New" and n.type.short in ("FileStream", "StreamReader", "StreamWriter") or n.k == "Call" and re.match(r"(Open|ReadAll|WriteAll|Delete|Move|Copy|Create|AppendAll)", n.name) and show(n.target).split(".")[-1] == "File")), None)
            if use is not None and not (use.k == "Call" and use.name == "Delete") and re.search(r"(?i)temp|upload|shared|token|key|config|lock|update|recipe|plugin", name + m.name + c.name) and not caught(use, "IOException", "FileNotFoundException", "Exception"):
                hit(r, "FIL-05", s, m, f"{show(x)}, used at line {use.line}", [name])
        for n in s.cond.walk():
            if n.k == "Call" and n.name in ("Contains", "StartsWith") and n.args:
                k = const(n.args[0])
                if n.name == "Contains" and k in ("..", "../", "..\\") and "GetFullPath" not in src and re.search(r"File\.|FileStream|Path\.|Directory\.", src):
                    hit(r, "FIL-08", n, m, show(n))
                elif n.name == "StartsWith" and "GetFullPath" in src and re.search(r"(?i)path|full|file|dest|dir|folder|out|target", show(n.target)) and not isinstance(k, str) and not re.search(r"Separator|\"/\"|'/'|\"\\\\\\\\\"|'\\\\\\\\'", show(n.args[0], 200) + " ".join(re.findall(rf"\b{re.escape((dotted(n.args[0]) or '?').split('.')[-1])}\b[^;\n]*(?:=|EndsWith|TrimEnd)[^;]*;?", src))):
                    hit(r, "FIL-08", n, m, f"{show(n)}: without a separator at the end")
    for e in calls(m, "Combine", "GetTempPath", "GetTempFileName"):
        t = show(e, 300)
        if e.name == "Combine" and "GetTempPath" in t and not re.search(r"GetRandomFileName|NewGuid|Guid", t) and (len(e.args) > 1 and (isinstance(const(e.args[-1]), str) or e.args[-1].k in ("Name", "Interp"))):
            hit(r, "FIL-06", e, m, show(e))
    for e in calls(m, "SetUnixFileMode", "SetAccessControl"):
        if re.search(r"UnixFileMode\.Other(Write|Read)", show(e, 400)):
            hit(r, "FIL-07", e, m, show(e))
    for e in calls(m, "WriteAllText", "WriteAllBytes", "WriteAllLines", "WriteAllTextAsync", "Create", "Save"):
        if e.args and re.search(r"(?i)recipe|config|settings|state|setpoint|limits|calib|project|retain", show(e.args[0], 200) + m.name) and not re.search(r"(?i)\.Replace\(|\.Move\(|tmp|temp|backup|\.bak", src) and (show(e.target).split(".")[-1] in ("File", "XmlDocument") or e.name == "Save" and kind(e.target) in ("XmlDocument", "XDocument")):
            hit(r, "FIL-10", e, m, show(e))
    for e in calls(m, "Delete"):
        if show(e.target).split(".")[-1] == "Directory" and len(e.args) > 1 and const(e.args[1]) is True and not re.search(r"ReparsePoint|LinkTarget", src) and any(re.search(r"web|network|message", t) for t in taint(e.args[0])):
            hit(r, "FIL-11", e, m, show(e))


# commands
def commands(r, u, c, m, project, src):
    starts = [e for e in calls(m, "Start") if show(e.target).split(".")[-1] == "Process" or kind(e.target) == "Process"]
    infos = news(m, "ProcessStartInfo")
    puts = settings(m, "FileName")
    names = [(e, const(e.args[0])) for e in starts + infos if e.args and isinstance(const(e.args[0]), str)] + [(s, const(x)) for s, short, _, x in puts if short in ("ProcessStartInfo", "Process", "") and isinstance(const(x), str) and ("Process" in src or "StartInfo" in show(s))]
    for e, name in names:
        if name and not re.search(r"[\\/:]", name) and not re.match(r"(?i)https?|explorer(\.exe)?$|mailto", name):
            hit(r, "CMD-03", e, m, name)
    if re.search(r"RedirectStandardOutput\s*=\s*true", src) and re.search(r"\.WaitForExit\(\s*\)", src):
        w = re.search(r"\.WaitForExit\(\s*\)", src)
        read = re.search(r"StandardOutput\.(ReadToEnd|ReadLine|BaseStream|ReadToEndAsync|CopyTo)|BeginOutputReadLine", src)
        if read is None or read.start() > w.start():
            e = next(e for e in calls(m, "WaitForExit"))
            hit(r, "CMD-05", e, m, "the output is read too late" if read else "the output is never read")
        elif re.search(r"RedirectStandardError\s*=\s*true", src) and re.search(r"StandardOutput\.ReadToEnd\(\)[\s\S]*StandardError\.ReadToEnd\(\)", src) and not re.search(r"Async|BeginError", src):
            e = next((e for e in calls(m, "ReadToEnd")), None)
            hit(r, "CMD-05", e, m, "output and errors are read one after the other")
    for s, short, name, x in settings(m, "Verb", "Password", "UserName"):
        if name == "Verb" and const(x) == "runas" or name == "Password" and short == "ProcessStartInfo":
            hit(r, "CMD-06", s, m, show(s) if name == "Verb" else "start as another user")
    for s, short, name, x in settings(m, "UseShellExecute"):
        if const(x) is True:
            f = next((y for _, _, n, y in settings(m, "FileName")), None) or next((e.args[0] for e in infos if e.args), None)
            if f is not None and const(f) is None and not re.search(r"(?i)scheme|https|StartsWith|IsWellFormed|TryCreate|allowed", src):
                hit(r, "CMD-07", s, m, show(f), [dotted(f) or ""])


# databases
def data(r, u, c, m, project, src):
    ef = re.search(r"DbContext|EntityFramework|_context|_db\b|\bdb\b|dbContext", home(c))
    for e in nodes(m, "Lit"):
        if e.type == "string" and isinstance(e.value, str) and re.search(r"(?i)(server|data source|host|datasource)\s*=", e.value) and re.search(r"(?i);", e.value):
            v = e.value
            if re.search(r"(?i)(user id|uid|user|username)\s*=\s*(sa|root|postgres|sys|system|admin(istrator)?)\s*(;|$)", v):
                hit(r, "SQL-11", e, m, "administrator in the connection text")
            if re.search(r"(?i)encrypt\s*=\s*(false|no|optional)|trust\s*server\s*certificate\s*=\s*(true|yes)|ssl\s*mode\s*=\s*(none|disabled?|preferred)", v):
                hit(r, "SQL-12", e, m, "connection without protection")
    for s, short, name, x in settings(m, "Encrypt", "TrustServerCertificate", "SslMode"):
        if name == "Encrypt" and const(x) is False or name == "TrustServerCertificate" and const(x) is True or name == "SslMode" and re.search(r"\.(None|Disabled?|Prefer(red)?)$", show(x)):
            hit(r, "SQL-12", s, m, show(s))
    for s in nodes(m, "Expr"):
        x = s.e
        while x.k == "Await":
            x = x.e
        if x.k == "Call" and x.name in ("ExecuteNonQuery", "ExecuteNonQueryAsync") and re.search(r"(?i)\b(update|delete)\b[^;]*\bwhere\b", src) and re.search(r"(?i)setpoint|limit|user|password|state|status|order|recipe|valve|pump|alarm", src):
            hit(r, "SQL-07", s, m, show(x))
    for e in nodes(m, "Call"):
        loop = inside(e, "ForEach", "For", "While")
        if loop is None:
            continue
        if any(y is e for y in (loop.source.walk() if loop.k == "ForEach" else loop.cond.walk() if loop.cond is not None else ())):
            continue
        db = e.name in ("ExecuteReader", "ExecuteScalar", "ExecuteReaderAsync", "ExecuteScalarAsync") or ef and e.name in ("FirstOrDefault", "Single", "First", "Find", "ToList", "SingleOrDefault", "FindAsync", "FirstOrDefaultAsync", "Load", "ToListAsync") and re.search(r"(?i)^(_?context|_?db|_?dbcontext|ctx)\b", show(e, 200))
        if db:
            hit(r, "SQL-08", e, m, show(e), once=("in a loop", m.name))
        if e.name in ("SaveChanges", "SaveChangesAsync"):
            hit(r, "SQL-13", e, m, f"{show(e)} for each row")
    if ef and re.search(r"\b(_context|_db|db|context|ctx|dbContext|_dbContext)\.(\w+\.)?(Add|Update|Remove|AddRange|RemoveRange)\(", src) and not re.search(r"SaveChanges|Commit|Complete\(|UnitOfWork", src) and web_method(m):
        e = next((e for e in calls(m, "Add", "Update", "Remove", "AddRange", "RemoveRange")), None)
        if e is not None and re.match(r"(?i)_?(db)?context|_?db|ctx", show(e.target)):
            hit(r, "SQL-13", e, m, "SaveChanges is missing")
    for s in nodes(m, "Using") + [s for s in nodes(m, "Local") if s.using]:
        res = s.res if s.k == "Using" else s
        if res.k == "Local" and re.search(r"Context$|Entities$", kind(res.vars[0].init) or res.vars[0].type.short):
            for x in (s.body.walk() if s.k == "Using" else (y for b in ups(s) if b.k == "Block" for z in b.stmts if z.line > s.line for y in z.walk())):
                if x.k == "Return" and x.value is not None and re.search(rf"\b{re.escape(res.vars[0].name)}\.", show(x.value, 300)) and x.value.k == "Call" and x.value.name in ("Where", "OrderBy", "Select", "AsQueryable"):
                    hit(r, "SQL-09", x, m, show(x.value))
                    break
    for e in nodes(m, "Call"):
        if e.name in ("ForEach", "Run", "Invoke") and show(e.target).endswith("Parallel") and any(re.search(r"\b(_context|_db|dbContext|_dbContext)\b", "\n".join(u.lines[a.line - 1:a.end])) for a in e.args if a.k == "Lambda"):
            hit(r, "SQL-09", e, m, "one DbContext in several threads")
    for e in nodes(m, "Cast", "Call"):
        x = e.e if e.k == "Cast" else e.args[0] if e.args and e.name in ("ToInt32", "ToDouble", "ToDateTime", "ToString", "ToInt64", "ToDecimal", "ToBoolean") and show(e.target).endswith("Convert") else e.target if e.k == "Call" and e.name == "ToString" and False else None
        if x is None:
            continue
        reader = x.k == "Index" and re.search(r"Reader$|DataRow$|IDataRecord", kind(x.a)) or x.k == "Call" and x.name in ("ExecuteScalar",)
        if reader and not re.search(r"IsDBNull|DBNull|IsNull\(", src) and not (e.k == "Cast" and e.type.opt and False) and (e.k == "Cast" and e.type.name != "object" or e.k == "Call" and e.name != "ToString"):
            hit(r, "SQL-10", e, m, show(e), once=("dbnull", m.name))
    for e in calls(m, "GetInt32", "GetString", "GetDouble", "GetDateTime", "GetDecimal", "GetFloat", "GetInt16", "GetInt64"):
        if re.search(r"DataReader$|IDataRecord", kind(e.target)) and re.search(r"(?i)select\b[^\"]*\b(comment|note|description|last_?\w*|end_?\w*|ack\w*|optional\w*|value|quality)\b", src) and not re.search(r"IsDBNull", src):
            hit(r, "SQL-10", e, m, show(e), once=("dbnull", m.name))
    # a row chosen by a number from the request
    asks = [n.name for s in nodes(m, "Local", "Assign") for n in (s.vars if s.k == "Local" else [s.left] if s.left.k == "Name" else []) if any("web request" in t for x in ((n.init if s.k == "Local" else s.right),) if x is not None for t in taint(x))]
    if (web_method(m) or asks) and not re.search(r"(?i)User\.|IsInRole|OwnerId|UserId|GetUserId|TenantId|AuthorizeAsync|CustomerId|currentUser", src):
        where = next((x for x in nodes(m, "Lit") if x.type == "string" and re.search(r"(?i)\b(select|update|delete)\b[^;]*\bwhere\s+\w*id\s*=\s*@", x.value or "")), None) if asks else None
        if where is not None and re.search(r"(?i)order|invoice|account|profile|document|user|customer|message|report|payment|file|address", where.value):
            hit(r, "SQL-05", where, m, asks[0], asks[:1])
        for p in m.params:
            if re.match(r"(?i)(id|.*Id|number|.*No)$", p.name) and p.type.name in ("int", "long", "Guid", "string") and web_method(m):
                e = next((e for e in calls(m, "Find", "FindAsync", "FirstOrDefault", "SingleOrDefault", "FirstOrDefaultAsync", "SingleOrDefaultAsync", "First", "Single") if re.search(rf"\b{re.escape(p.name)}\b", " ".join("\n".join(u.lines[a.line - 1:a.end]) for a in e.args)) and ef), None) or next((x for x in nodes(m, "Lit") if x.type == "string" and re.search(r"(?i)\b(select|update|delete)\b[^;]*\bwhere\s+\w*id\s*=\s*@", x.value or "")), None)
                if e is not None and re.search(r"(?i)order|invoice|account|profile|document|user|customer|message|report|payment|file|address", src + c.name):
                    hit(r, "SQL-05", e, m, p.name, [p.name])
                    break
    # CSV and Excel
    if re.search(r"(?i)csv|excel|export|spreadsheet", m.name + c.name):
        for e in nodes(m, "Interp", "Call"):
            text = e.k == "Interp" and re.search(r"\}\s*[,;]\s*\{", e.text) or e.k == "Call" and e.name == "Join" and e.args and const(e.args[0]) in (",", ";", "\t")
            if text and not re.search(r"(?i)escape|sanitize|quote|StartsWith\(\s*[\"']=|\"'\"", src):
                parts = e.parts if e.k == "Interp" else e.args[1:]
                if any(kind(p) in ("string", "", "string[]") and p.k != "Lit" for p in parts):
                    hit(r, "INJ-05", e, m, show(e), once=("csv", m.name))


def klass(r, u, c, project):
    whole = home(c)
    if c.parts[0] is not c:
        return
    a = annos(c)
    if ("Serializable" in a or "DataContract" in a) and any(SECRET_NAME.search(f.name.lstrip("_")) and f.type.name == "string" and not {x.short for x in f.annos} & {"NonSerialized", "JsonIgnore", "XmlIgnore", "IgnoreDataMember"} and ("DataContract" not in a or "DataMember" in {x.short for x in f.annos}) for f in c.fields):
        f = next(f for f in c.fields if SECRET_NAME.search(f.name.lstrip("_")) and f.type.name == "string")
        hit(r, "SER-10", f.line, None, f.name, [f.name])
    for f in c.fields:
        x = f.init
        if x is not None and x.k == "Lit" and x.type == "string" and "enum" not in f.mods:
            if in_connection(x.value) or KEYLIKE.search(x.value or ""):
                hit(r, "SEC-01", f.line, None, "connection text with a password" if in_connection(x.value) else "a real key", [f.name])
            elif SECRET_NAME.search(f.name.lstrip("_")) and real_secret(x.value) and not re.search(r"(?i)name|label|text|title|column|header|param|field|prompt|url|path|file|format|property|policy|scheme|claim", f.name):
                hit(r, "SEC-01", f.line, None, f.name, [f.name])
            if isinstance(x.value, str) and re.search(r"(?i)(server|data source|host)\s*=[^;]*;", x.value):
                if re.search(r"(?i)(user id|uid|user|username)\s*=\s*(sa|root|postgres|sys|admin(istrator)?)\s*(;|$)", x.value):
                    hit(r, "SQL-11", f.line, None, f.name, [f.name])
                if re.search(r"(?i)encrypt\s*=\s*(false|no|optional)|trust\s*server\s*certificate\s*=\s*(true|yes)|ssl\s*mode\s*=\s*(none|disabled?|preferred)", x.value):
                    hit(r, "SQL-12", f.line, None, f.name, [f.name])
        if f.type.name == "string" and re.search(r"(?i)^_?m?_?(pass(word|wd|phrase)|pwd)$", f.name) and f.what == "field" and not f.mods & {"const"} and (x is None or const(x) == "") and not project.is_a(c, "Form", "Window") and not re.search(rf"\b{re.escape(f.name)}\s*=\s*(null|string\.Empty|\"\")\s*;", re.sub(rf"string\??\s+{re.escape(f.name)}\s*=\s*\"\"\s*;", "", whole)) and len(re.findall(rf"\b{re.escape(f.name)}\b", whole)) > 2:
            hit(r, "SEC-04", f.line, None, f.name, [f.name])
    if "ServiceBehavior" in a:
        text = " ".join(show(x) for x in a["ServiceBehavior"].args.values())
        if "IncludeExceptionDetailInFaults" in a["ServiceBehavior"].args and const(a["ServiceBehavior"].args["IncludeExceptionDetailInFaults"]) is True:
            hit(r, "RMT-04", a["ServiceBehavior"].line, None, "IncludeExceptionDetailInFaults")
        if "ConcurrencyMode.Multiple" in text and "InstanceContextMode.Single" in text and not re.search(r"\block\s*\(|Interlocked|Concurrent|SemaphoreSlim", whole) and any(not f.mods & {"readonly", "const"} for f in c.fields):
            hit(r, "RMT-07", a["ServiceBehavior"].line, None, c.name)
    if "ComVisible" in a and const(a["ComVisible"].args.get(0)) is True and project.is_a(c, "ServicedComponent") and "ComponentAccessControl" not in a and "ApplicationAccessControl" not in {x.short for x in u.annos}:
        hit(r, "RMT-08", c.line, None, c.name)
    if project.is_a(c, "MarshalByRefObject") and re.search(r"System\.Runtime\.Remoting|RemotingConfiguration", "\n".join(code_of(x) for x in project.units if "Remoting" in x.source)):
        hit(r, "RMT-01", c.line, None, c.name)
    if project.is_a(c, "Page") and "System.Web" in u.source and re.search(r"_Click\s*\(", whole) and "ViewStateUserKey" not in whole and not any("ViewStateUserKey" in x.source for x in project.units):
        hit(r, "WFM-03", c.line, None, c.name)
    if project.is_a(c, "ServicePointManager0"):
        hit(r, "TLS-01", c.line, None, c.name)


__all__ = ["run", "leaves", "KEYLIKE"]
