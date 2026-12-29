"""Checks on what happens while the program runs: async, threads, locks, timers, files and connections, native code, and quality."""
import re

import csapi
from cslook import annos, assigned, body_text, calls, caught, class_text, code_of, const, home, in_catch, inside, is_null, kind, leaves, news, nodes, same, stmts, taint, ups, uses
from csmodel import PRIMITIVE, dotted, show
from flow import INTS

CLOSE = {"FileStream", "StreamReader", "StreamWriter", "BinaryReader", "BinaryWriter", "TcpClient", "UdpClient", "Socket", "SerialPort", "SqlConnection", "OleDbConnection", "OdbcConnection", "MySqlConnection", "NpgsqlConnection", "OracleConnection", "SqliteConnection", "SQLiteConnection", "SqlCommand", "Process", "Bitmap",
         "NamedPipeServerStream", "NamedPipeClientStream", "NetworkStream", "SslStream", "GZipStream", "ZipArchive", "CryptoStream", "WebClient", "SmtpClient", "XmlWriter", "XmlTextWriter", "FileSystemWatcher", "Mutex", "EventLog", "RegistryKey", "X509Store", "Font0", "DirectoryEntry", "DirectorySearcher", "TcpListener0", "HttpListener", "Aes0", "Ping", "BufferedStream", "DeflateStream", "GpioController", "SpiDevice", "I2cDevice"}
OPENS = {("File", n) for n in ("Open", "OpenRead", "OpenWrite", "Create", "OpenText", "CreateText", "AppendText")} | {("ZipFile", "OpenRead"), ("ZipFile", "Open"), ("RegistryKey", "OpenSubKey"), ("RegistryKey", "CreateSubKey"), ("Process", "Start"), ("DbCommand", "ExecuteReader"), ("SqlCommand", "ExecuteReader"), ("DbConnection", "CreateCommand0"), ("TcpListener", "AcceptTcpClient"),
         ("WebRequest", "GetResponse"), ("HttpWebRequest", "GetResponse"), ("WebResponse", "GetResponseStream"), ("HttpWebResponse", "GetResponseStream"), ("FileInfo", "OpenRead"), ("FileInfo", "Open"), ("Socket", "Accept")}
WRITERS = {"StreamWriter", "BinaryWriter", "GZipStream", "CryptoStream", "XmlWriter", "XmlTextWriter", "ZipArchive", "DeflateStream", "BufferedStream"}
SAFE_TYPES = re.compile(r"^(Concurrent\w+|Immutable\w+|Blocking\w+|Interlocked|SemaphoreSlim|Channel|CancellationTokenSource|ManualResetEvent\w*|AutoResetEvent|Lazy|ThreadLocal|AsyncLocal|Timer|Thread|Task|Lock|object|ILogger|HttpClient|ReaderWriterLock\w*)$")
SLOW = re.compile(r"^(Sleep|Read\w*|Write\w*|Connect\w*|Send\w*|Receive\w*|Execute\w*|GetResponse\w*|Download\w*|Upload\w*|Get(String|Stream|ByteArray)?Async|Post\w*|Wait\w*|Join|Open|SaveChanges\w*|Publish\w*|Ping)$")
SLOW_ON = re.compile(r"(?i)stream|socket|client|port|plc|command|cmd|thread|connection|conn|file|http|master|device|session|db|context|reader|task|process|driver|channel|opc|modbus")


def run(r, u, project):
    for c in u.all_types:
        shared = why_shared(project, u, c)
        klass(r, u, c, project, shared)
        for m in c.methods:
            if m.body is not None:
                for part in (tasks, threads, locks, resources, low, quality, unused, flow_quality):
                    part(r, u, c, m, project)
    whole_file(r, u)


def hit(r, rule, node, m, note="", names=(), once=None):
    r.hit("CS-" + rule, node if isinstance(node, int) else getattr(node, "at", None) or node.line, m, note, names, once=once)


def in_thread(project, c):
    """Methods of this class that run in another thread, and how."""
    got = getattr(c, "threaded", None)
    if got is not None:
        return got
    got = {}
    for p in c.parts:
        for m in p.methods:
            if m.body is None:
                continue
            started = {}
            for n in m.body.walk(into_classes=False):
                fs, how = [], ""
                if n.k == "New" and n.type.short in ("Thread", "Timer", "Task", "BackgroundWorker", "PeriodicTimer") or n.k == "New" and n.type.short in ("ThreadStart", "TimerCallback", "ElapsedEventHandler", "WaitCallback"):
                    fs, how = n.args, n.type.short
                elif n.k == "Call" and (n.name in ("QueueUserWorkItem", "StartNew", "BeginInvoke", "UnsafeQueueUserWorkItem") or n.name == "Run" and show(n.target).endswith("Task") or n.name in ("Invoke", "For", "ForEach", "ForEachAsync") and show(n.target).endswith("Parallel")):
                    if n.name == "BeginInvoke" and re.search(r"(?i)dispatcher|control|form|this|^$", show(n.target) if n.target is not None else ""):
                        continue
                    fs, how = n.args, n.name
                elif n.k == "Assign" and n.op == "+=" and n.left.k in ("Name", "Field") and re.search(r"(Elapsed|DoWork|DataReceived|Received|Completed|Notification|Changed)$", n.left.name) and (not n.left.name.endswith("Changed") or n.left.k == "Field" and re.search(r"Watcher", kind(n.left.target))) and not re.search(r"(?i)selection|text|property|index|checked|size|value|visible", n.left.name):
                    fs, how = [n.right], n.left.name
                for f in fs:
                    while f.k == "New" and f.args:
                        f = f.args[0]
                    if f.k in ("Name", "Field") and (f.k == "Name" or f.target.k == "This" or how == "Thread" and any(q.name == f.name for x in c.parts for q in x.methods)):
                        got.setdefault(f.name, how)
                        started[f.name, show(f)] = started.get((f.name, show(f)), 0) + 1
                        if started[f.name, show(f)] > 1:
                            got[f.name] = "Parallel"                     # the same work several times at once
                    elif f.k == "Lambda":
                        for x in f.body.walk():
                            if x.k == "Call" and (x.target is None or x.target.k == "This"):
                                got.setdefault(x.name, how)
                        f.runs = how
    for p in c.parts:
        p.threaded = got
    return got


def why_shared(project, u, c):
    """Is one object of this class used by several threads?"""
    if project.is_a(c, "Controller", "ControllerBase", "PageModel", "ApiController", "Hub"):
        return ""
    for p in c.parts:
        for a in p.annos:
            if a.short == "ServiceBehavior" and "Single" in " ".join(show(x) for x in a.args.values()) and "Multiple" in " ".join(show(x) for x in a.args.values()):
                return "one WCF object for all calls"
    if project.is_a(c, "IHttpHandler", "BackgroundService") and project.is_a(c, "IHttpHandler") and re.search(r"IsReusable\s*(=>\s*true|\{\s*get\s*\{\s*return true)", home(c)):
        return "handler that is used again"
    if any(re.search(rf"AddSingleton<[^>]*\b{re.escape(c.name)}\b", code_of(x)) for x in project.units):
        return "singleton service"
    if project.is_a(c, "IMiddleware0", "HttpModule0"):
        return "for all requests"
    return ""


def held(e):
    """The locks around this place."""
    out = [show(x.lock) for x in ups(e) if x.k == "Sync"]
    m = getattr(e, "home", None)
    if m is not None and m.body is not None and not out:
        src = body_text(m).split("\n")
        before = "\n".join(src[:max(0, e.line - m.line)])
        for w in re.finditer(r"([\w.]+)\.(Enter\w*|Wait\w*|WaitOne)\((\w+)?", before):
            if w[1] == "Monitor" and w[3]:
                if f"Monitor.Exit({w[3]}" not in before[w.end():]:
                    out.append(w[3])
            elif re.search(r"(?i)lock|sem|mutex|gate", w[1]) and not re.search(rf"{re.escape(w[1])}\.(Exit|Release)", before[w.end():]):
                out.append(w[1])
    return out


def field_uses(c, name):
    """(node, method, written) for each use of a field."""
    out = []
    for p in c.parts:
        for m in p.methods:
            if m.body is None or m.outer is not None:
                continue
            hidden = {p.name for p in m.params} | {v.name for n in nodes(m, "Local") for v in n.vars}
            for n in m.body.walk():
                if n.k == "Name" and n.name == name and name not in hidden and not (getattr(n, "up", None) is not None and n.up.k == "Assign" and getattr(n.up, "member", False) and n.up.left is n) or n.k == "Field" and n.name == name and n.target.k == "This":
                    w = getattr(n, "up", None) is not None and (n.up.k == "Assign" and n.up.left is n or n.up.k == "Unary" and n.up.op in ("++", "--"))
                    out.append((n, m, w))
    return out


def klass(r, u, c, project, shared):
    whole = home(c)
    if c.parts[0] is not c:
        return
    if not project.is_a(c, "Page", "UserControl", "Window", "MonoBehaviour", "HttpApplication", "Form", "MasterPage", "Application") and c.kind != "interface":
        text = "\n".join("\n".join(x.unit.lines[x.line - 1:x.end]) for x in c.parts)
        for m in (m for p in c.parts for m in p.methods):
            if m.body is not None and not m.mods & {"public", "protected", "internal", "override", "partial", "extern"} and re.match(r"[A-Za-z_]\w*$", m.name) and m.name != "Main" and not m.prop and not m.annos and not m.explicit and m.outer is None and not any(q.type.short.endswith("Args") for q in m.params) and len(re.findall(rf"\b{re.escape(m.name)}\b", text)) == 1 and m.cls.unit is u:
                hit(r, "QLT-03", m, m, f"nobody calls the private function {m.name}", [m.name])
    threaded = in_thread(project, c)
    fields = [(p, f) for p in c.parts for f in p.fields if f.what != "event" and not (f.what == "prop" and not getattr(f, "auto", True))]
    for p, f in fields:
        rr = r if p.unit is u else None
        if rr is None or f.mods & {"const", "readonly"} and f.type.short not in ("List", "Dictionary", "HashSet", "Queue", "Hashtable", "ArrayList", "StringBuilder") or SAFE_TYPES.match(f.type.short) or "enum" in f.mods:
            continue
        rows = [x for x in field_uses(c, f.name) if x[1].name not in ("<init>", "<static>", "Dispose", "<finalize>")]
        if not rows:
            continue
        inside_ = [x for x in rows if x[1].name in threaded or any(getattr(y, "runs", None) for y in ups(x[0]))]
        outside = [x for x in rows if x not in inside_]
        many = shared or "static" in f.mods and re.search(r"ASP|Controller|Hub|Http|Web", whole + u.source[:2000]) and False
        if not (inside_ and outside or many or any(held(x[0]) and x[2] for x in rows) or any(threaded.get(x[1].name) in ("Parallel", "For", "ForEach", "ForEachAsync") for x in inside_) or any(getattr(y, "runs", "") in ("For", "ForEach", "Invoke") for x in inside_ for y in ups(x[0]))):
            continue
        box = f.type.short in ("List", "Dictionary", "HashSet", "Queue", "Hashtable", "ArrayList", "StringBuilder", "Stack")
        changes = [x for x in rows if x[2] or box and x[0].up is not None and (x[0].up.k in ("Call",) and x[0].up.target is x[0] and re.match(r"(Add|Remove|Clear|Insert|Enqueue|Dequeue|Push|Pop|Append|Sort)", x[0].up.name) or x[0].up.k == "Index" and x[0].up.a is x[0] and x[0].up.up is not None and x[0].up.up.k == "Assign" and x[0].up.up.left is x[0].up)]
        if not changes:
            continue
        with_, without = [x for x in rows if held(x[0])], [x for x in rows if not held(x[0])]
        n = changes[0][0]
        grows = next((x[0] for x in changes if x[0].up is not None and (x[0].up.k == "Unary" or x[0].up.k == "Assign" and (x[0].up.op != "=" or any(y.k in ("Name", "Field") and y.name == f.name for y in x[0].up.right.walk())))), None)
        if [x for x in changes if held(x[0])] and [x for x in changes if not held(x[0])]:
            y = next(x for x in changes if not held(x[0]))
            hit(r, "CON-02", y[0], y[1], f"{f.name} is changed under {held(with_[0][0])[0]} at line {with_[0][0].line}", [f.name])
        elif without and not with_:
            if box:
                hit(r, "COL-10", n, changes[0][1], f"{f.name}: {shared or 'used by ' + str(len({x[1].name for x in rows})) + ' methods, one of them in another thread'}", [f.name])
            elif grows is not None and not re.search(rf"Interlocked\.\w+\(\s*ref\s+(this\.)?{re.escape(f.name)}\b", whole):
                g = next(x[1] for x in changes if x[0] is grows)
                hit(r, "FRM-06" if shared == "singleton service" else "CON-01", grows, g, f"{f.name}: {shared or 'also used by a thread of its own'}", [f.name])
            elif f.type.name in ("long", "double", "ulong", "decimal", "DateTime") and f.type.name != "DateTime" and not re.search(r"Volatile\.|Interlocked\.", whole):
                hit(r, "CON-16", n, changes[0][1], f"{f.type} {f.name}", [f.name])
            elif shared == "singleton service" and f.type.name in PRIMITIVE | {"string"}:
                hit(r, "FRM-06", n, changes[0][1], f"{f.name}: {shared}", [f.name])
    # waiting for a flag
    for p in c.parts:
        for m in p.methods if p.unit is u else ():
            if m.body is None:
                continue
            for s in nodes(m, "While"):
                x = s.cond
                while x.k == "Unary" and x.op == "!":
                    x = x.e
                f = project.field(c, (dotted(x) or "?").replace("this.", ""))[1]
                if f is not None and f.type.name == "bool" and "volatile" not in f.mods and f.what in ("field", "prop") and not held(s) and not any(n.k in ("Assign",) and dotted(n.left) == dotted(x) for n in s.body.walk()) and any(y[2] and y[1] is not m for y in field_uses(c, f.name)) and "Volatile.Read" not in show(s.cond, 200):
                    empty = not any(n.k == "Call" for n in s.body.walk())
                    if empty or (m.name in threaded or any(getattr(y, "runs", None) for y in ups(s))):
                        hit(r, "CON-08", s, m, f"{show(s.cond)}, and {f.name} is not volatile", [f.name])
    # what must be closed
    if c.kind == "class" and c.unit is u:
        dis = project.is_a(c, "IDisposable", "IAsyncDisposable", "Form", "UserControl", "Component", "Control", "Window", "ServiceBase", "ControllerBase", "Controller", "ComponentBase", "Page", "DbContext", "BackgroundService") or re.search(r"\bvoid\s+Dispose\(", whole)
        own = [f for p, f in fields if f.type.short in CLOSE - {"SqlCommand", "Process"} | {"Timer", "CancellationTokenSource", "SemaphoreSlim0", "ManualResetEvent", "HttpClient0"} and "static" not in f.mods and (f.init is not None and f.init.k == "New" or any(re.search(rf"\b{re.escape(f.name)}\s*=\s*(new\b|File\.Open|File\.Create)", body_text(m)) for q in c.parts for m in q.methods if m.body is not None))]
        if own and not dis and not (c.unit.main is not None):
            hit(r, "RES-03", own[0].line, None, f"{own[0].type} {own[0].name}", [own[0].name])
        fin = next((m for p in c.parts for m in p.methods if m.name == "<finalize>"), None)
        dm = next((m for p in c.parts for m in p.methods if m.name == "Dispose" and not m.params and m.body is not None), None)
        if fin is not None and fin.cls.unit is u:
            if dm is not None and "SuppressFinalize" not in whole:
                hit(r, "RES-08", dm, dm, f"{c.name} has a finalizer, and Dispose does not call GC.SuppressFinalize")
            elif fin.body is not None and not fin.body.stmts:
                hit(r, "RES-08", fin, fin, "empty finalizer")
        d2 = next((m for p in c.parts for m in p.methods if m.name == "Dispose" and "override" in m.mods and m.body is not None and m.cls.unit is u), None)
        if d2 is not None and "base.Dispose" not in body_text(d2):
            hit(r, "RES-08", d2, d2, "Dispose of the class above is not called")
        for p, f in fields:
            if f.type.short in ("MemoryCache", "ConcurrentDictionary") and "static" in f.mods and False:
                hit(r, "RES-07", f.line, None, f.name)
    for m in c.methods:
        if "async" in m.mods and m.ret is not None and m.ret.name == "void" and m.outer is None:
            handler = len(m.params) == 2 and (m.params[1].type.short.endswith("EventArgs") or m.params[0].type.name == "object") or "override" in m.mods and re.match(r"On[A-Z]", m.name)
            if not handler or m.body is not None and not any(s.k == "Try" for s in m.body.stmts) and any(n.k == "Await" for n in m.body.walk()):
                hit(r, "ASY-01", m, m, m.name + (": the event handler has no try around its work" if handler else ""))
    for f in c.fields:
        if any(a.short == "ThreadStatic" for a in f.annos) and f.init is not None:
            hit(r, "CON-17", f.line, None, f.name, [f.name])


def tasks(r, u, c, m, project):
    src = body_text(m)
    is_async = "async" in m.mods
    console = any(q.name in ("Main", "<main>") for p in c.parts for q in p.methods)      # no thread there that others wait for
    for e in nodes(m, "Field"):
        if e.name == "Result" and (kind(e.target) in ("Task", "ValueTask") or e.target.k == "Call" and e.target.name.endswith("Async")) and "ContinueWith" not in " ".join(show(x, 200) for x in ups(e) if x.k == "Call") and not done_before(e, src):
            if kind(e.target) == "ValueTask":
                hit(r, "ASY-09", e, m, show(e))
            else:
                hit(r, "ASY-02", e, m, show(e))
    for e in calls(m, "Wait", "WaitAll", "GetResult"):
        t = kind(e.target)
        if e.name == "Wait" and t in ("Task",) and not e.args or e.name == "GetResult" and e.target is not None and e.target.k == "Call" and e.target.name == "GetAwaiter" or e.name == "WaitAll" and show(e.target).endswith("Task") and is_async:
            if console and not is_async or e.name == "Wait" and done_before(e, src):
                continue
            hit(r, "ASY-02", e, m, show(e))
    for s in nodes(m, "Expr"):
        e = s.e
        if e.k != "Call" or s.up is not None and s.up.k == "Lambda":
            continue
        g = getattr(e, "goes", None)
        t = getattr(e, "v", None)
        if g is not None and g.ret is not None and g.ret.short in ("Task", "ValueTask") or g is None and (e.name.endswith("Async") and e.name not in ("BeginAsync",) and not (t is not None and t.t is not None and t.t.name == "void") or e.name == "Run" and show(e.target).endswith("Task") or e.name == "StartNew"):
            if g is None and e.name.endswith("Async") and re.search(r"(?i)webclient|smtp|worker|control|soap", kind(e.target) + show(e.target)):
                continue                                     # the old event style
            if e.name in ("Run", "StartNew") and any(n.k == "Try" for a in e.args for n in a.walk()):
                continue
            hit(r, "ASY-03", s, m, show(e))
    for s in nodes(m, "Assign", "Local"):
        name, x = (dotted(s.left), s.right) if s.k == "Assign" else (s.vars[0].name, s.vars[0].init) if s.vars else ("", None)
        if name == "_" and x is not None and x.k == "Call" and (x.name.endswith("Async") or x.name in ("Run", "StartNew")) and not any(n.k == "Try" for a in x.args for n in a.walk()) and not (getattr(x, "goes", None) is not None and x.goes.body is not None and any(q.k == "Try" for q in x.goes.body.stmts)):
            hit(r, "ASY-03", s, m, show(x), once=("dropped", c.full))
    if not is_async and m.ret is not None and m.ret.short in ("Task", "ValueTask"):
        for s in nodes(m, "Return"):
            if s.value is None or s.value.k != "Call" or inside(s, "Lambda") is not None:
                continue
            up = inside(s, "Using")
            decl = next((y for b in ups(s) if b.k == "Block" for y in b.stmts if y.k == "Local" and y.using and y.line < s.line), None)
            res = up.res.vars[0].name if up is not None and up.res.k == "Local" else decl.vars[0].name if decl is not None else ""
            if res and re.search(rf"\b{re.escape(res)}\b", show(s.value, 300)) and not s.value.name.startswith("From"):
                hit(r, "ASY-04", s, m, show(s.value), [res])
    tokens = [p.name for p in m.params if p.type.short == "CancellationToken"]
    for e in nodes(m, "Call"):
        if tokens and e.name.endswith("Async") and e.up is not None and any(x.k == "Await" for x in list(ups(e))[:2]) and not any(re.search(rf"\b({'|'.join(map(re.escape, tokens))})\b", show(a, 200)) for a in e.args) and re.search(r"^(Read|Write|Send|Get|Post|Put|Delete|Connect|Receive|Execute|Open|Save|Delay|Wait|ToList|FirstOrDefault|Copy|Query|Publish|Flush)", e.name) and not re.search(r"\bcts?\b|token|Token", " ".join(show(a, 200) for a in e.args)) and not (getattr(e, "goes", None) is not None and not any(p.type.short == "CancellationToken" for p in e.goes.params)):
            hit(r, "ASY-05", e, m, f"{show(e)} does not get {tokens[0]}")
        for a in e.args:
            if a.k == "Lambda" and "async" in a.mods and (e.name == "ForEach" or e.name in ("For", "Invoke") and show(e.target).endswith("Parallel") or e.name in ("QueueUserWorkItem",)) and e.name != "ForEachAsync":
                hit(r, "ASY-06", e, m, show(e))
            if a.k == "Lambda" and "async" in a.mods and e.name == "StartNew" and ".Unwrap()" not in src:
                hit(r, "ASY-10", e, m, show(e))
        if e.name == "Start" and e.target is not None and False:
            pass
    for e in news(m, "Thread", "Timer"):
        if e.args and e.args[0].k == "Lambda" and "async" in e.args[0].mods:
            hit(r, "ASY-10", e, m, show(e))
    if is_async or any("async" in n.mods for n in nodes(m, "Lambda")):
        for e in calls(m, "Sleep"):
            lam = inside(e, "Lambda")
            if show(e.target).endswith("Thread") and ("async" in lam.mods if lam is not None else is_async):
                hit(r, "ASY-07", e, m, show(e))
    if is_async:
        for s in nodes(m, "If"):
            names = {dotted(n) for n in s.cond.walk() if n.k in ("Name", "Field")}
            fs = {n for n in names if n and project.field(c, n.replace("this.", ""))[1] is not None and project.field(c, n.replace("this.", ""))[1].type.name in PRIMITIVE - {"void"}}
            fs = {n for n in fs if not project.field(c, n.replace("this.", ""))[1].mods & {"readonly", "const"}}
            if not fs or leaves(s.then) or held(s):
                continue
            seen = None
            for n in s.then.walk(into_lambdas=False):
                if n.k == "Await":
                    seen = seen or n
                elif seen is not None and n.k == "Assign" and dotted(n.left) in fs and n.line >= seen.line and "Wait" not in show(seen, 200) and not re.search(r"Semaphore|WaitAsync", src):
                    hit(r, "ASY-08", n, m, f"{dotted(n.left)} was checked at line {s.line}, before the await at line {seen.line}", [dotted(n.left)])
                    break
    twice = {}
    for n in nodes(m, "Await"):
        d = dotted(n.e)
        if d and kind(n.e) == "ValueTask":
            if d in twice:
                hit(r, "ASY-09", n, m, f"{d} was awaited at line {twice[d]}", [d])
            twice.setdefault(d, n.line)
    for t in nodes(m, "Try"):
        awaits = any(n.k == "Await" for n in t.body.walk())
        got = [x.short for k in t.catches for x in k.types]
        if awaits and got and got[0] == "Exception" and tokens and not any(k.when is not None for k in t.catches) and not any(n.k in ("Throw",) for k in t.catches for n in k.body.walk()) and "OperationCanceledException" not in " ".join(got):
            k = t.catches[0]
            if any(n.k == "Call" and re.search(r"(?i)error|alarm|fail|critical", n.name + " ".join(show(a) for a in n.args)) for n in k.body.walk()):
                hit(r, "ASY-11", k, m, "a cancel ends up here, too", once=("cancel", c.full))
        for k in t.catches:
            if {x.short for x in k.types} & {"OperationCanceledException", "TaskCanceledException"} and k.when is None and not k.body.stmts and re.search(r"CancelAfter|Timeout|TimeSpan", src):
                hit(r, "ASY-11", k, m, "a time limit that was reached looks like a cancel")
    for e in calls(m, "WaitAsync", "Wait"):
        name = dotted(e.target)
        if kind(e.target) in ("SemaphoreSlim", "Semaphore") and name and re.search(rf"\b{re.escape(name)}\.Release\(", src) and not in_finally(m, name + ".Release") and not re.search(rf"\b{re.escape(name)}\.WaitAsync\([^;]*;\s*{re.escape(name)}\.Release\(", src):
            hit(r, "ASY-12", e, m, show(e), [name])


def done_before(e, src):
    """Is the task known to be finished here?"""
    name = dotted(e.target) or "?"
    return bool(re.search(rf"(await\s+(Task\.When(All|Any)\([^)]*\b)?{re.escape(name)}\b|IsCompleted|IsCompletedSuccessfully|\bWhenAll\([^)]*\b{re.escape(name)}\b)", src))


def in_finally(m, text):
    return any(t.fin is not None and text in " ".join(show(n, 200) for n in t.fin.walk() if n.k == "Call") for t in nodes(m, "Try"))


def threads(r, u, c, m, project):
    src = body_text(m)
    whole = home(c)
    for e in calls(m, "Abort", "Suspend", "Resume", "Interrupt"):
        if kind(e.target) == "Thread" and e.name != "Interrupt":
            hit(r, "CON-13", e, m, show(e))
    for e in news(m, "Thread", "Timer") + [x for x in calls(m, "Run", "StartNew", "QueueUserWorkItem") if x.target is not None and re.search(r"(Task|Factory|ThreadPool)$", show(x.target))]:
        f = e.args[0] if e.args else None
        while f is not None and f.k == "New" and f.args:
            f = f.args[0]
        body = f.body if f is not None and f.k == "Lambda" else None
        t = project.method(c, f.name, [None] * 0) if f is not None and f.k in ("Name", "Field") else None
        if f is not None and f.k in ("Name", "Field") and t is None:
            t = next((x for p in c.parts for x in p.methods if x.name == f.name), None)
        if body is not None and body.k == "Call" and getattr(body, "goes", None) is not None:
            t, body = body.goes, None
        body = body if body is not None else t.body if t is not None else None
        if e.k == "New" and body is not None and not any(s.k == "Try" for s in body.walk()) and any(n.k in ("Throw", "Index") or n.k == "Call" and not show(n.target).endswith("Console") for n in body.walk()):
            hit(r, "CON-12", e, m, show(e))
        loop = inside(e, "While", "For", "ForEach", "Do")
        if loop is not None and any(n.k == "Call" and re.match(r"(Accept|GetContext|Receive|WaitForConnection|Dequeue)", n.name) for n in loop.walk() if not any(y is e for y in ups(n))) and not re.search(r"Semaphore|MaxDegree|Interlocked|Count\s*[<>]", src):
            hit(r, "CON-14", e, m, show(e))
        if e.k == "New" and e.type.short == "Timer":
            timer(r, u, c, m, e, body, t, project)
    for s in nodes(m, "Assign"):
        if s.op == "+=" and s.left.k == "Field" and s.left.name == "Elapsed":
            f = s.right
            while f.k == "New" and f.args:
                f = f.args[0]
            t = next((x for p in c.parts for x in p.methods if f.k in ("Name", "Field") and x.name == f.name), None)
            body = f.body if f.k == "Lambda" else t.body if t is not None else None
            of = dotted(s.left.target) or "?"
            if body is not None:
                text = "\n".join(body_text(t).split("\n")) if t is not None else show(body, 300) + "\n".join(u.lines[s.line - 1:s.end])
                if not re.search(rf"{re.escape(of.split('.')[-1])}\.(Stop|Enabled\s*=\s*false)|Monitor\.TryEnter|Interlocked\.|_?(busy|running|active)\b", text) and not re.search(r"AutoReset\s*=\s*false", whole) and any(n.k == "Call" and SLOW.match(n.name) for n in body.walk()):
                    hit(r, "CON-10", s, m, show(s), [of])
                if not any(x.k == "Try" for x in body.walk()) and any(n.k == "Call" for n in body.walk()):
                    hit(r, "CON-12", s, m, show(s), [of])
    for e in nodes(m, "Call"):
        k = kind(e.target)
        if "Concurrent" in k and e.name == "ContainsKey":
            s = inside(e, "If")
            name = show(e.target)
            if s is not None and any(n.k in ("Call", "Index") and show(n.target if n.k == "Call" else n.a) == name and (n.k == "Index" or n.name in ("TryAdd", "TryRemove", "AddOrUpdate", "GetOrAdd")) for n in s.walk() if n is not e) and not held(e):
                hit(r, "CON-15", e, m, show(e), [name])
        if e.name in ("Join", "WaitOne", "WaitForExit", "WaitAll", "WaitAny", "Wait", "SignalAndWait") and not any(kind(a) in INTS | {"TimeSpan", "CancellationToken"} for a in e.args):
            if e.name == "Join" and k == "Thread" or e.name in ("WaitOne", "SignalAndWait") and k in ("ManualResetEvent", "AutoResetEvent", "Mutex", "EventWaitHandle", "WaitHandle", "Semaphore") or e.name == "WaitForExit" and k == "Process" or e.name in ("WaitAll", "WaitAny") and show(e.target).endswith("WaitHandle") or e.name == "Wait" and (k in ("ManualResetEventSlim", "CountdownEvent", "SemaphoreSlim", "Barrier") or show(e.target).endswith("Monitor") and len(e.args) == 1):
                if not re.search(r"(?i)timeout|token|Main", " ".join(show(a) for a in e.args) + m.name) and not (k == "SemaphoreSlim" and in_finally(m, "Release")):
                    hit(r, "CON-18", e, m, show(e))


def timer(r, u, c, m, e, body, t, project):
    many = len(e.args) >= 4 and const(e.args[3]) not in (-1,) and not re.search(r"Infinite", show(e.args[3]))
    if many and body is not None and any(n.k == "Call" and SLOW.match(n.name) and not show(n.target).endswith("Console") or getattr(n, "goes", None) is not None and any(SLOW.match(y.name) or y.name in ("Connect",) for y in nodes(n.goes, "Call") + []) or n.k == "Call" and getattr(n, "goes", None) is not None and any(y.type.short == "TcpClient" for y in news(n.goes)) for n in body.walk()):
        text = body_text(t) if t is not None else show(body, 300) + "\n".join(u.lines[e.line - 1:e.end])
        if not re.search(r"\.Change\(|TryEnter|Interlocked\.|_?(busy|running|active)\b", text):
            hit(r, "CON-10", e, m, show(e))
    up = e.up
    if up is not None and up.k == "Local" and not up.using:
        name = up.vars[0].name
        later = "\n".join(body_text(m).split("\n")[e.line - m.line + 1:])
        if not re.search(rf"\b(return|KeepAlive\(|Add\()\s*{re.escape(name)}\b|=\s*{re.escape(name)}\s*;|\b{re.escape(name)}\b", later) and len(e.args) >= 3:
            hit(r, "CON-11", e, m, name, [name])
    elif up is not None and up.k == "Expr" and len(e.args) >= 3:
        hit(r, "CON-11", e, m, show(e))


def locks(r, u, c, m, project):
    src = body_text(m)
    for s in nodes(m, "Sync"):
        x = s.lock
        name = dotted(x)
        if x.k in ("This", "ClassLit", "Lit") or x.k == "Call" and x.name == "GetType" or kind(x) == "string" or isinstance(const(x), str):
            hit(r, "CON-04", s, m, show(x))
        elif x.k in ("New", "Call") or name and not any(y.k == "Lambda" and not any(n.k == "Local" and any(v.name == name for v in n.vars) for n in y.walk()) for y in ups(s)) and any(n.k == "Local" and any(v.name == name and v.init is not None and v.init.k == "New" for v in n.vars) for n in nodes(m, "Local")) or kind(x) in PRIMITIVE:
            hit(r, "CON-05", s, m, show(x))
        elif name:
            f = project.field(c, name.replace("this.", ""))[1]
            if f is not None and "readonly" not in f.mods and any(m2 is None or m2.name not in ("<init>", "<static>") for c2, m2 in project.assigned.get(f.name, ()) if c2 in c.parts):
                hit(r, "CON-05", s, m, f"{name} is replaced", [name])
        for n in s.body.walk(into_lambdas=False):
            if n.k == "Call" and SLOW.match(n.name) and getattr(n, "goes", None) is None and (n.name == "Sleep" or SLOW_ON.search((show(n.target, 200) if n.target is not None else "") + kind(n.target)) and kind(n.target) not in ("StringBuilder", "List", "Dictionary", "Queue", "MemoryStream", "string") and not show(n.target).endswith(("Monitor", "Console", "Volatile", "Interlocked"))):
                if n.name == "Wait" and show(n.target).endswith("Monitor"):
                    continue
                hit(r, "CON-07", n, m, f"{show(n)} while {show(x)} is held", once=("slow", m.name, s.line))
                break
    for e in calls(m, "Enter", "WaitOne", "EnterWriteLock", "EnterReadLock", "TryEnter", "AcquireWriterLock"):
        t = show(e.target)
        out = {"Enter": "Exit", "TryEnter": "Exit", "WaitOne": "ReleaseMutex", "EnterWriteLock": "ExitWriteLock", "EnterReadLock": "ExitReadLock", "AcquireWriterLock": "ReleaseWriterLock"}[e.name]
        if e.name in ("Enter", "TryEnter") and not t.endswith("Monitor") and kind(e.target) != "Lock" or e.name == "WaitOne" and kind(e.target) != "Mutex":
            continue
        if re.search(rf"\.{out}\(", src) and not in_finally(m, "." + out) or not re.search(rf"\.{out}\(", home(c)):
            hit(r, "CON-06", e, m, show(e))
    # lazy creation
    for s in nodes(m, "If"):
        x = s.cond
        if x.k == "Binary" and x.op == "==" and is_null(x.right) and dotted(x.left):
            name = dotted(x.left).replace("this.", "")
            f = project.field(c, name)[1]
            if f is not None and "static" in f.mods and not held(s) and "ThreadStatic" not in annos(f):
                a = next((n for n in s.then.walk(into_lambdas=False) if n.k == "Assign" and dotted(n.left) == name and n.right.k in ("New", "Call")), None)
                if a is not None and (not held(a) or "volatile" not in f.mods and not any(y.k == "If" and y is not s and any(z is a for z in y.then.walk()) for y in s.then.walk())):
                    hit(r, "CON-09", s, m, name, [name], once=("lazy", c.full))
    if m.outer is None:
        order(r, u, c, m, project)


def order(r, u, c, m, project):
    mine = pairs(m)
    for p in c.parts:
        for q in p.methods:
            if q is m or q.body is None or (q.cls.unit.path, q.line) > (m.cls.unit.path, m.line):
                continue
            other = pairs(q)
            for (a, b), n in mine.items():
                if (b, a) in other and a != b and all(project.field(c, x.replace("this.", ""))[1] is not None for x in (a, b)):
                    hit(r, "CON-03", n, m, f"{a} and then {b}; {q.name} takes them the other way round", [a, b])
                    return


def pairs(m, depth=0):
    """{(first lock, second lock): place}"""
    got = getattr(m, "lock_pairs", None)
    if got is None:
        got = m.lock_pairs = {}
        for s in nodes(m, "Sync"):
            first = show(s.lock).replace("this.", "")
            for n in s.body.walk(into_lambdas=False):
                if n.k == "Sync":
                    got.setdefault((first, show(n.lock).replace("this.", "")), n)
                elif n.k == "Call" and getattr(n, "goes", None) is not None and depth < 3 and n.goes.body is not None and n.goes.cls is m.cls:
                    for x in nodes(n.goes, "Sync"):
                        got.setdefault((first, show(x.lock).replace("this.", "")), n)
    return got


def opens(x):
    """The class of what this expression opens, or None."""
    if x is None:
        return None
    if x.k == "New" and x.type.short in CLOSE:
        return x.type.short
    if x.k == "Call" and getattr(x, "goes", None) is None:
        k = getattr(x, "short", "")
        for _ in range(4):
            if (k, x.name) in OPENS:
                return kind(x) or k
            k = csapi.LIKE.get(k)
            if k is None:
                break
    return None


def resources(r, u, c, m, project):
    src = body_text(m)
    for s in nodes(m, "Local", "Assign", "Expr"):
        if s.k == "Local":
            if s.using or not s.vars:
                continue
            rows = [(v.name, v.init) for v in s.vars]
        elif s.k == "Assign":
            rows = [(dotted(s.left), s.right)] if s.op == "=" and s.left.k == "Name" and project.field(c, s.left.name)[1] is None else []
        else:
            rows = [("", s.e)] if s.e.k in ("New", "Call") else []
        for name, x in rows:
            what = opens(x)
            if s.k == "Expr" and x.k == "Call" and what is None:
                y = x
                while y is not None and y.k == "Call" and what is None:      # new StreamReader(...).ReadToEnd()
                    y = y.target
                    what = opens(y)
                if what in ("SqlCommand",):
                    what = None
            if what is None or s.up is not None and s.up.k in ("Using", "Fixed"):
                continue
            if x.k == "Call" and x.name == "Start" and (s.k == "Expr" or not re.search(r"RedirectStandard|WaitForExit", src)):
                continue
            if not name or name == "_":
                hit(r, "RES-01", s, m, f"{what}: {show(x)}")
                continue
            given = {p.name for p in m.params}
            if x.k == "New" and x.args and x.args[0].k == "Call" and x.args[0].name == "GetStream" and x.args[0].target is not None and x.args[0].target.k == "Name" and x.args[0].target.name in given:
                continue
            if x.k == "New" and x.args and x.args[0].k in ("Name", "Field") and re.search(r"Stream|Socket", kind(x.args[0])) and (dotted(x.args[0]) in given or project.field(c, (dotted(x.args[0]) or "?").replace("this.", ""))[1] is not None):
                continue                                     # what is inside belongs to somebody else
            late = "\n".join(src.split("\n")[s.end - m.line:]) if s.end > s.line else "\n".join(src.split("\n")[s.line - m.line:])
            late = late[late.find(";") + 1:] if ";" in late.split("\n")[0] else late
            n = re.escape(name)
            if re.search(rf"\breturn\s+(await\s+)?(\(.*\)\s*)?{n}\s*;|\breturn\s+new\s+\w+[^;]*\b{n}\b|=\s*{n}\s*;|\.(Add|Enqueue|TryAdd|Push|Register\w*)\([^;]*\b{n}\b|yield return {n}|\bout\b[^;]*\b{n}\b|=>\s*{n}\b|using\s*\(\s*{n}\b|using\s*\([^)]*\b{n}\b", late) or re.search(rf"\b{n}\b", " ".join(p.name for p in m.params if p.mods & {"out", "ref"})):
                continue
            if any(y.k == "New" and any(dotted(a) == name for a in y.args) and (y.type.short in CLOSE or project.look(y.type.name, u) is not None) for y in m.body.walk()) and not re.search(rf"\b{n}\.(Close|Dispose)", src):
                wrap = next(y for y in m.body.walk() if y.k == "New" and any(dotted(a) == name for a in y.args))
                if any(z.k == "Using" or z.k == "Local" and z.using for z in ups(wrap)) or project.look(wrap.type.name, u) is not None:
                    continue
            closed = re.search(rf"\b{n}(\?|!)?\.(Close|Dispose|DisposeAsync)\(", late)
            if any(y.k == "Call" and any(dotted(a) == name for a in y.args) and getattr(y, "goes", None) is not None for y in m.body.walk()) and not closed:
                continue
            if not closed:
                hit(r, "RES-10" if what in WRITERS and re.search(rf"\b{n}\.Write", late) and not re.search(rf"\b{n}\.Flush", late) else "RES-01", s, m, f"{what} {name}", [name])
            elif not in_finally(m, name + ".") and not in_finally(m, name + "?.") and any(y.k in ("Call", "Throw", "Return") and s.end <= y.line and show(y) and not (y.k == "Call" and dotted(y.target) == name and y.name in ("Close", "Dispose")) and y.line < s.end + late[:closed.start()].count("\n") + 1 for y in m.body.walk()):
                hit(r, "RES-02", s, m, f"{what} {name}", [name])
    for e in news(m, "HttpClient"):
        if not e.args or e.args[0].k != "Name" or True:
            loc = next((x for x in ups(e) if x.k in ("Local", "Assign", "Using", "Expr", "Return")), None)
            if loc is not None and (loc.k == "Local" or loc.k == "Using" or loc.k == "Assign" and project.field(c, (dotted(loc.left) or "?").replace("this.", ""))[1] is None) and m.name not in ("Main", "<main>", "<static>", "<init>", "ConfigureServices"):
                hit(r, "RES-04", e, m, show(e))
    for e in calls(m, "ReadToEnd", "ReadToEndAsync", "ReadAllBytes", "CopyTo", "CopyToAsync"):
        v = getattr(e.target, "v", None)
        if v is not None and any(re.search(r"web|network", t) for t in v.taint) and not re.search(r"(?i)max|limit|ContentLength|RequestSizeLimit", src) and e.name != "ReadAllBytes":
            hit(r, "RES-05", e, m, show(e))
    for e in calls(m, "GetTempFileName", "GetRandomFileName"):
        if e.name == "GetTempFileName" and not re.search(r"\.(Delete|Move|Replace)\(|DeleteOnClose|TempFileCollection", home(c)):
            hit(r, "RES-06", e, m, show(e))
    for e in calls(m, "Rent"):
        if "ArrayPool" in show(e.target, 200) or "Pool" in show(e.target):
            name = next((v.name for x in list(ups(e))[:2] if x.k == "Local" for v in x.vars), None)
            backs = [x for x in calls(m, "Return") if "Pool" in show(x.target, 200)]
            if name and not backs and not re.search(rf"return\s+{name}|=\s*{name}\s*;|new\s+\w+[^;]*\b{name}\b", src):
                hit(r, "RES-09", e, m, f"{name} is not returned", [name])
            elif backs:
                last = backs[-1]
                after = next((n for n in m.body.walk() if n.k == "Name" and n.name == name and n.line > last.line), None)
                if len([b for b in backs if inside(b, "If", "Try") is None or inside(b, "Try") is not None]) > 1 and not any(leaves(x) for x in nodes(m, "If")):
                    hit(r, "RES-09", backs[1], m, f"{name} is returned twice", [name or ""])
                elif after is not None and not in_finally(m, "Return"):
                    hit(r, "RES-09", after, m, f"{name} is used after it was returned", [name])
                elif not in_finally(m, "Return") and any(x.k == "Call" and e.line < x.line < last.line for x in m.body.walk()):
                    hit(r, "RES-09", e, m, f"{name} is lost when something throws", [name or ""])
    for e in calls(m, "BeginTransaction", "BeginTransactionAsync"):
        name = next((v.name for x in list(ups(e))[:3] if x.k == "Local" for v in x.vars), None)
        used = any(x.k == "Using" or x.k == "Local" and x.using for x in ups(e))
        if name and (not re.search(rf"\b{name}\.Commit", src) or not used and not re.search(rf"\b{name}\.Rollback", src)) and not re.search(rf"return\s+{name}", src):
            hit(r, "RES-11", e, m, f"{name}", [name])


def low(r, u, c, m, project):
    """Pointers and native memory."""
    src = body_text(m)
    for e in nodes(m, "StackAlloc"):
        if inside(e, "For", "While", "ForEach", "Do") is not None:
            hit(r, "UNS-03", e, m, "stackalloc in a loop")
    pointers = {v.name for s in nodes(m, "Local") for v in s.vars if v.type.ptr} | {p.name for p in m.params if p.type.ptr}
    for n in nodes(m, "Index", "Pointed"):
        name = dotted(n.a) if n.k == "Index" else next((dotted(x) for x in n.e.walk() if dotted(x) in pointers), None)
        i = n.i if n.k == "Index" else next((x.right for x in n.e.walk() if x.k == "Binary" and x.op in "+-"), None)
        if name in pointers and i is not None and const(i) is None:
            v = getattr(i, "v", None)
            names = {dotted(x) for x in i.walk() if x.k == "Name"} - {name}
            limited = any(re.search(rf"\b{re.escape(x)}\s*(<|<=|>|>=)|(<|<=|>|>=)\s*{re.escape(x)}\b", src) for x in names if x)
            if v is not None and v.taint and not v.hi or names and not limited and any(p.name in names for p in m.params):
                hit(r, "UNS-01", n, m, show(n) if n.k == "Index" else "*" + show(n.e), [name], once=("ptr", m.name, name))
    for e in calls(m, "FreeHGlobal", "Free", "FreeCoTaskMem"):
        name = dotted(e.args[0]) if e.args and e.name != "Free" else dotted(e.target)
        if not name or e.name == "Free" and kind(e.target) != "GCHandle":
            continue
        block = inside(e, "Block")
        late = next((n for s in block.stmts if s.line > e.line for n in s.walk() if n.k == "Name" and n.name == name and not (n.up is not None and n.up.k == "Assign" and n.up.left is n)), None) if block is not None else None
        if late is not None:
            hit(r, "UNS-04", late, m, f"{name} was given back at line {e.line}", [name])
    for s in nodes(m, "Fixed"):
        for n in s.body.walk():
            if n.k == "Assign" and dotted(n.right) in {v.name for v in s.res.vars} and project.field(c, (dotted(n.left) or "?").replace("this.", ""))[1] is not None:
                hit(r, "UNS-04", n, m, f"{show(n.left)} keeps an address after fixed ends", [dotted(n.left) or ""])
    for e in calls(m, "AllocHGlobal", "AllocCoTaskMem", "StringToHGlobalAnsi", "StringToHGlobalUni", "StringToHGlobalAuto", "StringToCoTaskMemUni", "StringToBSTR", "SecureStringToBSTR", "Alloc"):
        if e.name == "Alloc" and not show(e.target).endswith("GCHandle"):
            continue
        name = next((v.name for x in list(ups(e))[:3] if x.k == "Local" for v in x.vars), None) or next((dotted(x.left) for x in list(ups(e))[:3] if x.k == "Assign"), None)
        frees = r"Free\w*\(|ZeroFree\w*\(" if e.name != "Alloc" else r"\.Free\("
        f = project.field(c, (name or "?").replace("this.", ""))[1]
        if f is not None and re.search(frees, home(c)):
            continue
        if not re.search(frees, src) and not (name and re.search(rf"return\s+{re.escape(name)}|=\s*{re.escape(name)}\s*;", src)) or re.search(frees, src) and not any(t.fin is not None and re.search(r"Free", " ".join(show(n, 200) for n in t.fin.walk() if n.k == "Call")) for t in nodes(m, "Try")) and any(n.k == "Call" and n.line > e.line and not re.search(r"Free|SizeOf|Marshal", show(n)) for n in m.body.walk()):
            hit(r, "UNS-05", e, m, show(e), [name or ""])


def complexity(m):
    n = 1
    for x in m.body.walk(into_classes=False):
        n += x.k in ("If", "While", "For", "ForEach", "Do", "Catch", "Cond") or x.k == "Case" and not (x.default and not x.labels) and not x.arrow or x.k == "Binary" and x.op in ("&&", "||", "??")
    return n


def changed_elsewhere(m, s):
    """Is a variable of this condition changed in a lambda, or in the try that this catch or finally belongs to?"""
    names = {n.name for n in s.cond.walk() if n.k == "Name"}
    for n in m.body.walk(into_classes=False):
        x = n.left if n.k == "Assign" else n.e if n.k == "RefArg" or n.k == "Unary" and n.op in ("++", "--") else None
        if x is not None and dotted(x) in names:
            if inside(n, "Lambda", "LocalFunc") is not None or any(t.k == "Try" and any(y is n for y in t.body.walk()) and not any(y is s for y in t.body.walk()) for t in ups(n)):
                return True
    return False


def no_way_out(m):
    """Does this method call itself before anything decides whether to go on?"""
    if m.varied:
        return False
    for s in m.body.stmts:
        for x in s.walk(into_lambdas=False):
            if x.k == "Call" and getattr(x, "goes", None) is m and inside(x, "If", "Cond", "Switch", "SwitchExpr", "While", "For", "ForEach", "Do", "Lambda", "Try") is None and not any(y.k == "Binary" and y.op in ("&&", "||", "??") for y in ups(x)):
                return len(x.targs or ()) in (0, len(m.typarams or ())) and (x.target is None or x.target.k == "This")
        if any(x.k in ("Return", "Throw", "ThrowExpr", "YieldBreak", "Goto") for x in s.walk(into_lambdas=False)):
            return False
    return False


def quality(r, u, c, m, project):
    if m.outer is None:
        n = complexity(m)
        if n > 20:
            hit(r, "QLT-01", m, m, f"{n} ways through {m.name}")
        if m.end - m.line > 150:
            hit(r, "QLT-02", m, m, f"{m.name} has {m.end - m.line + 1} lines")
    if len(m.params) > 7 and m.name[:1] != "<" and "override" not in m.mods:
        hit(r, "QLT-08", m, m, f"{m.name} has {len(m.params)} parameters")
    src = body_text(m)
    for b in nodes(m, "Block"):
        for i, s in enumerate(b.stmts[:-1]):
            if s.k in ("Return", "Throw", "Break", "Continue", "Goto", "YieldBreak") and b.stmts[i + 1].k not in ("Labeled", "LocalFunc", "Empty"):
                hit(r, "QLT-03", b.stmts[i + 1], m, f"after {s.k.lower()} at line {s.line}")
                break
    for s in nodes(m, "If"):
        ways = getattr(s, "ways", ())
        x = s.cond
        if x.k == "Binary" and x.op in ("==", "!=") and (is_null(x.left) or is_null(x.right)) or x.k == "InstanceOf":     # null: only when this function itself says so
            name = dotted(x.left if x.k == "Binary" and is_null(x.right) else x.right if x.k == "Binary" else x.e)
            given = [v.init for n in nodes(m, "Local") for v in n.vars if v.name == name] + [n.right for n in nodes(m, "Assign") if dotted(n.left) == name]
            if not given or not all(y is not None and (y.k == "New" or is_null(y)) for y in given):
                ways = ()
        fixed = next(iter(ways)) if len(ways) == 1 else None
        if fixed is not None and s.cond.k == "Lit":
            dead = s.then if fixed is False else s.other
            if dead is not None:
                hit(r, "QLT-03", s, m, f"{show(s.cond)}")
        elif fixed is not None and not changed_elsewhere(m, s) and not any(n.k in ("Call", "Assign", "New", "Index", "Await", "Field") or n.k == "Name" and (n.name.isupper() or project.field(c, n.name)[1] is not None) for n in s.cond.walk()):
            f = project.field(c, dotted(s.cond) or "?")[1]
            if not (f is not None and f.mods & {"const", "readonly", "static"}):
                hit(r, "QLT-09", s, m, f"{show(s.cond)} is always {str(fixed).lower()} here")
        if s.other is not None and same(s.then, s.other):
            hit(r, "QLT-14", s, m, "both branches do the same")
        x, seen = s, [s.cond]
        while x.other is not None and x.other.k == "If":
            x = x.other
            if any(same(x.cond, y) for y in seen) and not any(n.k in ("Call", "Unary", "Assign") and (n.k != "Unary" or n.op in ("++", "--")) for n in x.cond.walk()):
                hit(r, "QLT-14", x, m, f"{show(x.cond)} was asked before")
            seen.append(x.cond)
        for y in (s.cond,):
            for n in y.walk():
                if n.k == "Assign" and n.op == "=" and (n.right.k == "Lit" and n.right.type == "bool" or n is s.cond) and not getattr(n, "paren", False):
                    hit(r, "QLT-10", n, m, show(n), [dotted(n.left) or ""])
        if s.then.k == "Block" and not s.then.stmts and not has_comment(u, s.then) and s.other is None:
            hit(r, "QLT-06", s, m, show(s.cond))
        if s.then.k == "Empty":
            hit(r, "QLT-11", s, m, "; directly after the if")
    for s in nodes(m, "While", "For", "ForEach"):
        if s.body.k == "Empty" and s.k != "For" and not any(n.k in ("Call", "Unary", "Assign") for n in (s.cond.walk() if s.k == "While" else ())):
            hit(r, "QLT-11", s, m, f"; directly after the {s.k.lower()}")
    for b in nodes(m, "Block", "Case"):
        for x, y in zip(b.stmts, b.stmts[1:]):
            if x.k == "If" and x.other is None and x.then.k not in ("Block", "Empty") and x.then.end == y.line and x.then.line >= x.line and x.then.k not in ("Return", "Throw", "Break", "Continue", "Goto") and y.k in ("Expr", "Return", "Local"):
                hit(r, "QLT-11", y, m, f"stands on the same line, and runs without the if of line {x.line}")
                continue
            low = x
            while low.k in ("If", "While", "For", "ForEach") and (low.then if low.k == "If" else low.body).k not in ("Block", "Empty"):
                inner = low.other if low.k == "If" and low.other is not None else low.then if low.k == "If" else low.body
                if inner.k in ("Block",):
                    break
                if inner.line > low.line and y.line == inner.end + 1 and y.k in ("Expr", "Return", "Local") and inner.k not in ("If", "While", "For", "ForEach"):
                    a, d, e = (len(u.lines[k - 1]) - len(u.lines[k - 1].lstrip()) for k in (inner.line, y.line, x.line))
                    if a == d > e and "\t" not in u.lines[y.line - 1][:d].replace("\t" * d, ""):
                        hit(r, "QLT-11", y, m, f"does not belong to line {x.line}")
                low = inner
    for s in nodes(m, "While", "Do", "For"):
        endless = s.k == "For" and s.cond is None or s.cond is not None and const(s.cond) is True and s.cond.k == "Lit"
        if endless and not any(n.k in ("Break", "Return", "Throw", "Goto", "YieldReturn", "YieldBreak", "ThrowExpr") for n in s.body.walk(into_classes=False, into_lambdas=False)) and not re.search(r"(?i)\b(Read|Receive|Accept|Wait|Sleep|Delay|Dequeue|Take|GetContext|Poll|GetMessage)\w*\(", "\n".join(u.lines[s.line - 1:s.end])):
            hit(r, "QLT-12", s, m, f"{s.k.lower()} without a way out")
        elif not endless and s.cond is not None and s.k == "While":
            names = {dotted(n) for n in s.cond.walk() if n.k in ("Name", "Field")}
            if names and not any(n.k in ("Call", "Index", "Await") for n in s.cond.walk()) and all(n in {v.name for x in nodes(m, "Local") for v in x.vars} | {p.name for p in m.params} for n in names) and not any(assigned(s.body, n) for n in names) and not any(n.k in ("Break", "Return", "Throw", "Goto") for n in s.body.walk(into_lambdas=False)) and not any(n.k == "RefArg" or n.k == "Call" and any(dotted(a) in names for a in n.args) for n in s.body.walk()):
                hit(r, "QLT-12", s, m, f"nothing in the loop changes {', '.join(sorted(names))}", sorted(names))
    m.varied = sum(q.name == m.name for x in [m.cls] + list(project.above(m.cls)) for p in x.parts for q in p.methods) > 1       # other functions with the same name
    if m.name[:1] != "<" and not m.prop and re.search(r"(?i)parse|read|decode|load|visit|convert|deseriali|build|walk", m.name) and any(p.type.short in ("BinaryReader", "Stream", "XmlReader", "XmlNode", "XmlElement", "XElement", "JsonElement", "JToken", "JObject", "JsonNode", "Utf8JsonReader", "JsonReader", "TextReader") or p.type.name == "byte" and p.type.dims or p.type.short in ("Span", "ReadOnlySpan", "ReadOnlyMemory") for p in m.params) and not re.search(r"(?i)depth|level|nest|EnsureSufficientExecutionStack|TryEnsureSufficient", src):
        x = next((x for x in nodes(m, "Call") if getattr(x, "goes", None) is m), None)
        if x is not None:
            hit(r, "PAR-03", x, m, f"{m.name} calls itself for each level", [m.name])
    first = m.body.stmts[0] if m.body.stmts else None
    e = first.e if first is not None and first.k == "Expr" else first.value if first is not None and first.k == "Return" else None
    if e is not None and e.k == "Call" and getattr(e, "goes", None) is m and len(e.targs or ()) == len(m.typarams or ()) and not m.explicit and not m.varied and (e.target is None or e.target.k == "This") and len(e.args) == len(m.params) and all(dotted(a) == p.name for a, p in zip(e.args, m.params)):
        hit(r, "QLT-13", first, m, f"{m.name} calls itself first", [m.name])
    elif m.name[:1] != "<" and not m.prop and not m.explicit and no_way_out(m):
        hit(r, "QLT-13", m, m, f"{m.name} calls itself on every way through it", [m.name])
    elif m.name[:1] != "<" and not m.prop and not m.explicit and not m.varied and any(getattr(x, "goes", None) is m and len(x.targs or ()) in (0, len(m.typarams or ())) and len(x.args) == len(m.params) and all(dotted(a) == p.name for a, p in zip(x.args, m.params)) and (x.target is None or x.target.k == "This") and inside(x, "If", "Cond", "Switch", "While", "For", "ForEach", "SwitchExpr", "Try", "Lambda") is None and not any(y.k == "If" and leaves(y.then) and y.line < x.line for y in m.body.stmts) and not any(assigned(m.body, p.name) for p in m.params) for x in nodes(m, "Call")):
        hit(r, "QLT-13", m, m, f"{m.name} calls itself with the same values", [m.name])
    for e in nodes(m, "Binary"):
        if e.op in ("<", ">", "<=", ">=") and e.right.k == "Lit" and e.right.type in ("double", "int", "float", "decimal") and isinstance(e.right.value, (int, float)) and abs(e.right.value) not in (0, 1, 2, 10, 100, 1000) and re.search(r"(?i)pressure|temp|level|speed|flow|voltage|current|rpm|bar\b|psi|setpoint|torque|vibration|ph\b|limit", show(e.left)) and inside(e, "Attribute") is None:
            hit(r, "QLT-15", e, m, show(e), once=("number", m.name, show(e.left)))
    del src


def has_comment(u, b):
    return any(b.line <= n <= b.end for n, _ in u.comments)


def unused(r, u, c, m, project):
    """Local variables that get a value nobody reads."""
    if any(n.k in ("Goto", "Labeled") for n in m.body.walk()):
        return
    reads, writes = {}, {}
    locals_ = {v.name: v for s in nodes(m, "Local") if not s.using for v in s.vars if v.type.name != "ref" and not v.type.ref}
    for n in m.body.walk():
        if n.k == "Call" and n.target is None and n.name in locals_:
            reads.setdefault(n.name, []).append(n)           # a delegate that is called
        if n.k == "Name" and n.name in locals_:
            w = n.up is not None and n.up.k == "Assign" and n.up.left is n and n.up.op == "=" and n.up.up is not None and n.up.up.k == "Expr" or n.up is not None and n.up.k == "RefArg" and n.up.mode == "out" or n.up is not None and n.up.k == "Unary" and n.up.op in ("++", "--") and n.up.up is not None and n.up.up.k == "Expr"
            (writes if w else reads).setdefault(n.name, []).append(n)
    text = " ".join(x.text for x in nodes(m, "Interp"))
    for name, v in locals_.items():
        if name in reads or name.startswith("_") or name in text:
            continue
        if v.init is None and name not in writes:
            hit(r, "QLT-04", v.line, m, f"{name} is declared and never used", [name])
            continue
        if v.init is not None and (v.init.k in ("Call", "New", "Await") and name not in writes) and kind(v.init) not in PRIMITIVE | {"string"}:
            continue                                         # the call is made for what it does
        if any(x.k == "Fixed" for x in ups(v.init) if v.init is not None) or any(re.search(rf"\b{re.escape(name)}\b", x) for x in m.cls.unit.lines[v.line:m.end] if "#if" in x):
            continue
        hit(r, "QLT-04", v.line, m, name, [name])
    for b in nodes(m, "Block"):
        for a, d in zip(b.stmts, b.stmts[1:]):
            x = a.e if a.k == "Expr" and a.e.k == "Assign" and a.e.op == "=" else None
            y = d.e if d.k == "Expr" and d.e.k == "Assign" and d.e.op == "=" else None
            if x is not None and y is not None and dotted(x.left) and dotted(x.left) == dotted(y.left) and x.left.k == "Name" and not uses(y.right, x.left.name) and x.right.k not in ("Call", "New", "Await") and x.left.name in locals_:
                hit(r, "QLT-04", a, m, f"{x.left.name} gets another value at line {d.line}", [x.left.name])


def flow_quality(r, u, c, m, project):
    return


def whole_file(r, u):
    if len(u.lines) > 2000:
        hit(r, "QLT-02", 1, None, f"{len(u.lines)} lines")
    for c in u.all_types:
        if c.end - c.line > 1500 and len(u.lines) <= 2000:
            hit(r, "QLT-02", c.line, None, f"{c.name} has {c.end - c.line + 1} lines")
    for n, text in u.comments:
        if re.search(r"(?i)\b(TODO|FIXME|HACK|XXX)\b", text) and re.search(r"(?i)secur|password|auth|encrypt|certificate|valid|interlock|safety|trip|alarm|limit|unsafe|injection|race|leak|credential|token|bypass|setpoint", text):
            hit(r, "QLT-07", n, None, text.strip("/* \n")[:120])
    seen = {}
    for m in u.methods:
        if m.body is None or len(m.body.stmts) < 5 or m.end - m.line < 7 or m.outer is not None:
            continue
        lines = [re.sub(r"\s+", " ", x).strip() for x in body_text(m).split("\n")[1:]]
        key = "\n".join(x for x in lines if x and x not in "{}")
        if key in seen and len(key) > 120:
            hit(r, "QLT-05", m, m, f"same as {seen[key].scope} at line {seen[key].line}")
        seen.setdefault(key, m)


__all__ = ["run", "in_catch", "class_text", "caught", "taint", "stmts"]
