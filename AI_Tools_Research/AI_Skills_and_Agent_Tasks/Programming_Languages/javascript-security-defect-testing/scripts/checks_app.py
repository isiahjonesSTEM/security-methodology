#!/usr/bin/env python3
"""Checks for frameworks and places where JavaScript runs: servers, React, Angular, Vue, Electron, browser extensions, phone
apps, tool servers for AI agents, cloud functions, Deno, Bun, native add-ons and WebAssembly."""
import re

from checks_run import ftext, handler, ident
from jslook import begins, callback, dotted, fixed, own, prop, strip, text, value, walk

WRITEDEV = re.compile(r"write(Register|Coil|Tag|Variable|Property|Symbol|Attribute|Item)|setpoint|set_?tag|publish|start_?pump|stop_?pump|open_?valve|close_?valve|actuat|switch(On|Off)|turn(On|Off)", re.I)
CHANGES = re.compile(r"\b(writeFile|unlink|rm|rmSync|rmdir|delete\w*|remove\w*|drop|update\w*|insert\w*|exec|execFile|spawn|sendMail|send|transfer|deploy|publish|kill|shutdown|reboot|format)(Sync)?\s*\(", re.I)
ASKS = re.compile(r"confirm|approv|dry.?run|elicit|human|destructiveHint|requireApproval|consent", re.I)
LASTS = re.compile(r"\b(valueChanges|statusChanges|params|queryParams|paramMap|queryParamMap|fragment|events|data|store|select|interval|timer|fromEvent|merge|combineLatest|asObservable|Subject|onLangChange|changes)\b|\$\b|\.on[A-Z]\w*\b|\bon[A-Z]\w*\.subscribe|emitter", re.I)     # these go on until somebody stops them


def run(r, u, project):
    look = u.look

    def hit(rule, n, note="", names=(), once=None):
        r.hit(rule, getattr(n, "at", None) or n.line, n.fn, note, names, n.end_line if n.end_line - n.line < 12 else None, once=once)
    for n in walk(u.tree):
        f = VISIT.get(n.k)
        if f is not None:
            f(n, hit, u, look, project)
    for f in u.functions:
        function(f, hit, u, look, project)
    if u.first == 1:
        modules(hit, u, look, project)


def v_Call(n, hit, u, look, project):
    cn = look.cname(n.f)
    f = n.f
    name = f.prop if f.k == "Mem" and not f.computed else f.name if f.k == "Id" else ""
    a = strip(n.args[0]) if n.args else None
    servers(n, cn, name, a, hit, u, look, project)
    effects(n, cn, name, a, hit, u, look, project)
    electron(n, cn, name, a, hit, u, look, project)
    others(n, cn, name, a, hit, u, look, project)


# ---------------------------------------------------------------- servers and pages
def servers(n, cn, name, a, hit, u, look, project):
    if name == "use" and re.search(r"express", cn):
        for x in n.args:
            g = callback(x)
            if g is not None and len(g.params) in (2, 3) and g.params[0].id.k == "Id" and re.fullmatch(r"err|error|e", g.params[0].id.name):
                hit("JS-FRM-02", g, "Express only knows it as an error handler with four parameters")
    if cn in ("errorhandler",) or cn == "morgan" and a is not None and text(a) == "dev" and "NODE_ENV" not in u.text:
        hit("JS-FRM-10", n, cn)
    if re.search(r"(^|\.)ValidationPipe$", cn) and False:
        pass
    if name in ("serveStatic",) and False:
        pass
    if re.search(r"^(graphql-yoga\.createYoga|express-graphql(\.graphqlHTTP)?|@apollo/server.*|apollo-server(-\w+)?\.ApolloServer|graphql-http.*createHandler)$", cn):
        graph(n, a, hit, u)
    if name in ("emit",) and False:
        pass
    if name in ("on",) and re.search(r"io\.socket|ws\.socket", cn) and a is not None and text(a) not in ("disconnect", "error", "close", "disconnecting", "pong", "ping", None):
        g = callback(n.args[-1])
        if g is not None and not re.search(r"handshake\.auth|socket\.(user|data\.user|request\.session)|verify|token|auth|isAlive|session", u.text_of(n.fn) if n.fn is not None else u.text, re.I) and not re.search(r"\b(io|server|wss|nsp|namespace)\.use\(", u.text) and re.search(r"\(|=", u.text_of(g.body) if g.body is not None else ""):
            hit("JS-FRM-05", n, f"event {text(a)}", [text(a) or ""], once="socket")
    if cn == "http.res.set" and False:
        pass


def graph(n, a, hit, u):
    t = u.text_of(n)
    if re.search(r"introspection\s*:\s*true|graphiql\s*:\s*true|playground\s*:\s*true", t) or not re.search(r"depthLimit|costAnalysis|complexity|validationRules|armor|maxDepth", u.text):
        m = re.search(r"(introspection|graphiql|playground)\s*:\s*true", t)
        hit("JS-FRM-04", n, m[0] if m else "no limit of depth or cost")


def v_New(n, hit, u, look, project):
    cn = look.cname(n.f)
    a = strip(n.args[0]) if n.args else None
    if re.search(r"(^|\.)(ApolloServer|GraphQLServer)$", cn):
        graph(n, a, hit, u)
    elif re.search(r"(^|\.)ValidationPipe$", cn):
        o = value(a) if a is not None else None
        if o is None or fixed(prop(o, "whitelist")) is not True:
            hit("JS-FRM-03", n, "whitelist is not set")
    elif cn == "electron.BrowserWindow" or cn in ("electron.BrowserView", "electron.WebContentsView"):
        window(n, a, hit, u)
    elif re.search(r"(^|\.)(WebAssembly\.Module)$", cn):
        pass
    elif re.search(r"StreamableHTTPServerTransport|SSEServerTransport$", cn):
        t = u.text
        if not re.search(r"allowedHosts|allowedOrigins|enableDnsRebindingProtection|requireBearerAuth|authorization|verifyAccessToken|req\.auth|hostHeaderValidation|\.origin\b|localhostHostValidation|createMcpExpressApp", t, re.I):
            hit("JS-MCP-02", n)
        if n.fn is None or n.up is not None and n.up.k == "Dtor" and n.fn is None:
            if re.search(r"\.(post|get|all|use)\(|createServer", t) and "sessionIdGenerator: undefined" not in t:
                hit("JS-MCP-06", n, "made once for all requests")
    elif cn == "Function" and False:
        pass


def effects(n, cn, name, a, hit, u, look, project):
    """React hooks, state and subscriptions."""
    if re.search(r"(^|\.)(useEffect|useLayoutEffect)$", cn) and a is not None and callback(a) is not None:
        g = callback(a)
        if g.body is None:
            return
        t = u.text_of(g.body)
        opens = re.search(r"\b(setInterval|addEventListener|subscribe|new\s+(WebSocket|EventSource)|\.on|io|connect)\s*\(", t)
        if opens and g.body.k == "Block" and not any(x.e is not None for x in own(g, "Ret")):
            hit("JS-FRM-07", n, f"{(opens[1] or '').strip('.')} without a cleanup")
        elif len(n.args) > 1 and strip(n.args[1]).k == "Arr" and u.first == 1:
            have = {ident(x) if x is not None and strip(x).k == "Id" else (u.text_of(x).split(".")[0].split("?")[0] if x is not None else "") for x in strip(n.args[1]).items}
            comp = n.fn
            lost = []
            for x in walk(g, "Id"):
                b = getattr(x, "bind", None)
                if b is None or b.scope.home().node is not comp or comp is None or b.name in have or b.name in lost:
                    continue
                state = b.kind == "const" and b.key and b.key[0] == 0 and b.init is not None and re.search(r"useState|useReducer", look.cname(b.init)) or b.kind == "param"
                if state:
                    lost.append(b.name)
            if lost:
                hit("JS-FRM-07", n, f"not in the list: {', '.join(lost[:5])}", lost[:3])
    if name in ("push", "splice", "sort", "reverse", "unshift", "pop", "shift", "fill") and n.f.k == "Mem":
        o = strip(n.f.obj)
        root = o
        while root.k == "Mem":
            root = strip(root.obj)
        if root.k == "Id" and getattr(root, "bind", None) is not None and state_of(root.bind, look):
            hit("JS-FRM-08", n, f"{root.name} is state", [root.name])
        elif re.match(r"this\.(state|props)\.", dotted(o) or ""):
            hit("JS-FRM-08", n)
    if name == "subscribe" and n.f.k == "Mem" and re.search(r"@Component|@Directive|@Injectable|@angular/core", u.text) and n.up is not None and n.up.k == "Expr":
        c = look.klass(n)
        if c is not None and not re.search(r"takeUntil|take\(|first\(|firstValueFrom|afterClosed|\\.open[<(]|http\.|\.unsubscribe\(|DestroyRef|untilDestroyed", u.text_of(c)) and not re.search(r"http|\.(get|post|put|delete)\(", u.text_of(n.f)) and LASTS.search(u.text_of(n.f)):
            hit("JS-FRM-09", n)


def state_of(b, look):
    return b.key and b.key[0] == 0 and b.init is not None and hasattr(b.init, "k") and re.search(r"(^|\.)useState\(\)$", look.cname(b.init) or "") is not None


def v_Asg(n, hit, u, look, project):
    l = n.left
    d = dotted(l) or ""
    if re.match(r"this\.(state|props)\.\w", d) or d == "this.state" and n.fn is not None and not (n.fn.method is not None and getattr(n.fn.method, "kind", "") == "constructor") and re.search(r"setState\(|['\"]react['\"]|\bReact\b", u.text) and not re.search(r"@angular/core|['\"]lit['\"]", u.text):
        hit("JS-FRM-08", n)
    if l.k == "Mem":
        root = strip(l.obj)
        while root.k == "Mem":
            root = strip(root.obj)
        if root.k == "Id" and getattr(root, "bind", None) is not None and state_of(root.bind, look):
            hit("JS-FRM-08", n, f"{root.name} is state", [root.name])
    if d.endswith(".onmessage") and False:
        pass


# ---------------------------------------------------------------- Electron
def window(n, a, hit, u):
    o = value(a) if a is not None else None
    w = value(prop(o, "webPreferences")) if o is not None and prop(o, "webPreferences") is not None else None
    if w is None:
        return
    bad = [f"{k}: {str(fixed(prop(w, k))).lower()}" for k, v in (("nodeIntegration", True), ("contextIsolation", False), ("sandbox", False), ("webSecurity", False), ("allowRunningInsecureContent", True), ("nodeIntegrationInWorker", True), ("nodeIntegrationInSubFrames", True), ("enableRemoteModule", True), ("webviewTag", True), ("experimentalFeatures", True)) if prop(w, k) is not None and fixed(prop(w, k)) is v]
    if bad:
        hit("JS-ELE-01", prop(w, bad[0].split(":")[0]).up if prop(w, bad[0].split(":")[0]).up is not None else n, ", ".join(bad))


def electron(n, cn, name, a, hit, u, look, project):
    if re.search(r"electron\.ipcMain\.(on|handle|once|handleOnce)$|^\?ipcMain\.(on|handle)$", cn):
        g = callback(n.args[-1]) if n.args else None
        if g is None or g.body is None:
            return
        t = u.text_of(g.body)
        takes = [p for p in g.params[1:]]
        acts = re.search(r"\b(exec|execFile|spawn|writeFile\w*|readFile\w*|unlink\w*|rm\w*|openExternal|openPath|loadURL|write\w*|query|eval|require)\s*\(", t)
        if takes and acts and not re.search(r"senderFrame|sender\.getURL|validateSender|typeof\s|\.parse\(|includes\(|\.has\(|===|test\(", t):
            hit("JS-ELE-02", n, f"{text(a) or 'event'} runs {acts[1]}", [text(a) or ""])
    if re.search(r"contextBridge\.exposeInMainWorld$", cn) and len(n.args) > 1:
        o = value(n.args[1])
        t = u.text_of(o) if o is not None else ""
        whole = o is not None and (look.cname(o) in ("electron.ipcRenderer", "electron", "require", "fs", "child_process") or o.k == "Obj" and any(p.k == "Prop" and p.value is not None and (look.cname(p.value) in ("electron.ipcRenderer", "electron.ipcRenderer.send", "electron.ipcRenderer.invoke", "electron.ipcRenderer.on", "require", "fs", "child_process", "electron.shell", "child_process.exec")) for p in o.props))
        free = re.search(r"(\w+)\s*(,\s*\.\.\.\w+|,\s*\w+)?\)\s*=>\s*(\{\s*(return\s+)?)?ipcRenderer\.(send|invoke|sendSync)\(\s*(\w+)\s*[,)]", t)
        if whole or free and re.search(rf"\(\s*{re.escape(free[6])}\b", t):
            hit("JS-ELE-03", n, "the page can use every channel")
    if name == "loadURL" and re.search(r"electron|\?(win|window|mainWindow)", cn) and a is not None:
        s = begins(a)
        if re.match(r"http:|https://(?!localhost)", s) and "localhost" not in s and "127.0.0.1" not in s:
            hit("JS-ELE-05", n, s[:80])
    if re.search(r"autoUpdater\.setFeedURL$|electron-updater.*setFeedURL", cn) and re.search(r"['\"`]http://", u.text_of(n)):
        hit("JS-ELE-06", n, "over http")
    if name == "commandLine.appendSwitch" or cn.endswith("commandLine.appendSwitch") and a is not None and text(a) in ("ignore-certificate-errors", "disable-web-security", "allow-running-insecure-content", "remote-debugging-port", "no-sandbox"):
        hit("JS-ELE-08" if text(a) in ("remote-debugging-port", "no-sandbox") else "JS-TLS-01" if "certificate" in text(a) else "JS-ELE-01", n, text(a))
    if name == "on" and a is not None and text(a) == "certificate-error" and re.search(r"callback\(\s*true|\(\s*true\s*\)", u.text_of(n)) and not re.search(r"\bif\b|===", u.text_of(n)):
        hit("JS-TLS-01", n, "every certificate is accepted")


# ---------------------------------------------------------------- everything else
def others(n, cn, name, a, hit, u, look, project):
    # tool servers for AI agents
    if name in ("tool", "registerTool", "addTool") and re.search(r"mcp|McpServer|\?server|FastMCP", cn, re.I):
        g = next((callback(x) for x in reversed(n.args) if callback(x) is not None), None)
        o = value(n.args[-1]) if n.args else None
        if g is None and o is not None and o.k == "Obj" and prop(o, "execute", "handler") is not None:
            g = callback(prop(o, "execute", "handler"))
        if g is not None and g.body is not None:
            tool(n, a, g, hit, u, look, project)
    if name == "setRequestHandler" and a is not None and re.search(r"CallTool|tools/call", u.text_of(a)):
        g = callback(n.args[-1])
        if g is not None and g.body is not None:
            tool(n, None, g, hit, u, look, project)
    if re.search(r"\.connect$", cn) and False:
        pass
    # extensions
    if re.search(r"(runtime|extension)\.onMessage(External)?\.addListener$", cn):
        g = callback(a) if a is not None else None
        if g is not None and g.body is not None:
            t = u.text_of(g.body)
            if ("External" in cn or re.search(r"executeScript|fetch\(|cookies|storage|tabs\.|eval|innerHTML|native", t)) and not re.search(r"sender\.(id|origin|url|tab)|sender\b.*===", t):
                hit("JS-EXT-02", n)
    # phone apps
    if re.search(r"AsyncStorage\.setItem$|Preferences\.set$|@capacitor/preferences.*set$|async-storage(\.default)?\.setItem$", cn) and re.search(r"token|password|secret|jwt|pin|credential", u.text_of(n), re.I):
        hit("JS-MOB-02", n)
    if re.search(r"Linking\.(addEventListener|getInitialURL)$", cn) or cn.endswith("App.addListener") and a is not None and text(a) == "appUrlOpen":
        g = callback(n.args[-1]) if n.args else None
        t = u.text_of(g) if g is not None else ftext(n, u)
        if re.search(r"navigate|fetch\(|openURL|loadURL|set\w+\(", t) and not re.search(r"startsWith|includes\(|=== |allow|new URL|\.host\b|\.has\(", t):
            hit("JS-MOB-03", n)
    # native code
    if cn in ("process.dlopen",) or re.search(r"^(ffi-napi|ffi|node-ffi|koffi|ref-napi|bindings|node-gyp-build|ffi-rs|bun:ffi\.dlopen|Deno\.dlopen)(\.\w+)*$", cn) or cn in ("require",) and a is not None and re.search(r"\.node$", text(a) or ""):
        if cn == "require" or a is not None and (text(a) is not None or a.k in ("Obj",)) or a is None or cn in ("bindings", "node-gyp-build"):
            hit("JS-NAT-01", n, text(a) if a is not None and text(a) else cn)
        else:
            hit("JS-NAT-01", n, cn)
    if cn == "require" and n.up is not None and n.up.k == "Dtor" and a is not None and re.search(r"\.node$", text(a) or "") and False:
        pass
    if re.search(r"^WebAssembly\.(instantiate|instantiateStreaming|compile|compileStreaming)$", cn):
        t = ftext(n, u)
        if re.search(r"https?://", t) or re.search(r"\b(fs|child_process|exec|process)\b", " ".join(u.text_of(x) for x in n.args[1:])) or re.search(r"wasi", t, re.I) and re.search(r"preopens\s*:\s*\{[^}]*['\"]/['\"]\s*:\s*['\"]/['\"]", t):
            hit("JS-NAT-04", n)
    # code from the network
    if cn in ("eval", "Function", "vm.runInThisContext", "vm.runInNewContext", "importScripts", "import") and a is not None and re.search(r"fetch\(|\.data\b|responseText|https?://", u.text_of(a)) and re.search(r"https?://", u.text_of(a) + ftext(n, u)):
        hit("JS-COD-08", n)
    # the order of checking and decoding
    if cn in ("decodeURIComponent", "decodeURI", "unescape", "Buffer.from") and n.fn is not None and a is not None:
        nm = u.text_of(a)
        if re.fullmatch(r"[\w$.]+", nm) and cn != "Buffer.from":
            t = u.text[n.fn.start:n.start]
            if re.search(rf"if\s*\([^{{;]*{re.escape(nm)}\s*\.(includes|indexOf|startsWith|match|test)\(|\.test\(\s*{re.escape(nm)}\s*\)", t):
                hit("JS-TXT-08", n, f"{nm} was checked before it was decoded", [ident(a)])
    if name == "normalize" and n.f.k == "Mem" and n.fn is not None and not cn.startswith("path"):
        nm = u.text_of(n.f.obj)
        t = u.text[n.fn.start:n.start]
        if re.fullmatch(r"[\w$.]+", nm) and re.search(rf"if\s*\([^{{;]*{re.escape(nm)}\s*\.(includes|indexOf|match)\(|\.test\(\s*{re.escape(nm)}\s*\)", t):
            hit("JS-TXT-08", n, f"{nm} was checked before it was changed", [nm])
    if re.search(r"\.(findOne|findUnique|findFirst|findByUsername|find)$", cn) and a is not None and handler(n):
        for p in walk(a, "Prop"):
            if p.key in ("username", "userName", "login", "email", "name") and p.value is not None and re.search(r"toLowerCase\(\)", u.text_of(p.value)) and "normalize" not in ftext(n, u):
                hit("JS-TXT-10", p, names=[p.key])


def tool(n, a, g, hit, u, look, project):
    t = u.text_of(g.body)
    nm = text(a) if a is not None else "tool"
    texts = u.text_of(n)
    if (WRITEDEV.search(t) or CHANGES.search(t)) and not ASKS.search(texts):
        m = WRITEDEV.search(t) or CHANGES.search(t)
        hit("JS-MCP-03", n, f"{nm}: {m[0].strip('( ')}", [nm or ""])
    if a is not None and g.params:
        o = next((value(x) for x in n.args[1:-1] if value(x) is not None and value(x).k == "Obj"), None)
        sch = prop(o, "inputSchema") if o is not None and prop(o, "inputSchema") is not None else o
        s = u.text_of(sch) if sch is not None else ""
        if sch is None and len(n.args) < 4 and not re.search(r"inputSchema|parameters", texts) or re.search(r"z\.any\(\)|z\.unknown\(\)|additionalProperties\s*:\s*true|z\.record\(", s):
            hit("JS-MCP-04", n, nm or "", [nm or ""])
    if re.search(r"\bfetch\(|axios|got\(|readFile|page\.content|innerText", t) and re.search(r"type\s*:\s*['\"]text['\"]\s*,\s*text\s*:", t) and not re.search(r"untrusted|<data>|quote|saniti|truncate|as data", t, re.I):
        hit("JS-MCP-05", n, nm or "", [nm or ""])


def function(f, hit, u, look, project):
    if f.body is None:
        return
    roles = {b.role for b in getattr(f, "pbinds", ()) if b.role}
    t = None
    if getattr(f, "action", False):
        t = u.text_of(f.body)
        if CHANGES.search(t) and not re.search(r"auth|session|getUser|currentUser|cookies\(\)|permission|verify", t, re.I):
            hit("JS-FRM-06", f, "server action", [f.label])
    elif re.search(r"route\.[jt]sx?$|pages/api/|/api/.*\.[jt]sx?$|\+server\.[jt]s$", u.path) and "http.req" in roles and f.fn is None:
        t = u.text_of(f.body)
        if (f.label in ("POST", "PUT", "PATCH", "DELETE") or f.label in ("handler", "default") and CHANGES.search(t)) and not re.search(r"auth|session|getUser|currentUser|token|permission|verify|signature|secret|middleware", u.text, re.I):
            hit("JS-FRM-06", f, f.label, [f.label])
    elif f.label in ("action", "loader") and "http.req" in roles and re.search(r"remix|react-router", u.text):
        t = u.text_of(f.body)
        if f.label == "action" and not re.search(r"auth|session|requireUser|getUser|permission", t, re.I):
            hit("JS-FRM-06", f, f.label, [f.label])
    if "msg.event" in roles:
        lambda_(f, hit, u, look, project)


def lambda_(f, hit, u, look, project):
    t = u.text_of(f.body)
    if f.asyn and len(f.params) > 2 and re.search(rf"\b{re.escape(ident(f.params[2].id) or '~')}\(", t):
        hit("JS-CLD-04", f, "async and callback together")
    elif f.asyn and re.search(r"\.forEach\(\s*async|setTimeout\(", t):
        hit("JS-CLD-04", f, "the work goes on after the answer")
    if re.search(r"Records|SQS|SNS|EventBridge|detail-type|dynamodb", u.text) and re.search(r"\.(send|put|insert\w*|update\w*|publish|charge|writeRegister\w*)\(", t) and not re.search(r"idempot|messageId|dedup|ConditionExpression|eventID|MessageDeduplicationId|processed", u.text, re.I):
        hit("JS-CLD-05", f)
    for a in own(f, "Asg"):
        l = strip(a.left)
        if l.k == "Id" and l.bind is not None and l.bind.scope is look.top and l.bind.kind in ("let", "var") and re.search(r"event|user|token|body|claims", u.text_of(a.right)):
            hit("JS-CLD-03", a, f"{l.name} is still there at the next call", [l.name])
            break
    for c in own(f, "Call"):
        if c.f.k == "Mem" and c.f.prop == "push" and strip(c.f.obj).k == "Id" and strip(c.f.obj).bind is not None and strip(c.f.obj).bind.scope is look.top and strip(c.f.obj).bind.kind in ("const", "let", "var") and strip(c.f.obj).bind.kind != "import":
            hit("JS-CLD-03", c, f"{ident(c.f.obj)} keeps the data of earlier calls", [ident(c.f.obj)])
            break


def modules(hit, u, look, project):
    if re.search(r"NODE_ENV\s*[=:]\s*['\"]development['\"]", u.text) and re.search(r"process\.env\.NODE_ENV\s*=\s*['\"]development", u.text):
        n = next((a for a in walk(u.tree, "Asg") if (dotted(a.left) or "") == "process.env.NODE_ENV"), None)
        if n is not None:
            hit("JS-FRM-10", n, "NODE_ENV is set to development")
    # data of one request in a variable of the module
    for a in walk(u.tree, "Asg"):
        l = strip(a.left)
        if l.k == "Id" and getattr(l, "bind", None) is not None and l.bind.scope is look.top and l.bind.kind in ("let", "var") and a.fn is not None and handler(a) and u.host is None:
            t = u.text_of(a.right)
            if re.search(r"\breq(uest)?\.(body|query|params|user|session|headers|cookies)|ctx\.(request|query|params)|\bpayload\b", t) and re.search(r"user|name|id|token|session|current|body|query|request|email|role|tenant|order", l.name, re.I):
                hit("JS-CLS-03", a, f"{l.name} belongs to all requests", [l.name])
    # settings that a polluted prototype can decide
    for n in walk(u.tree, "If", "Cond"):
        t = strip(n.test)
        if t.k == "Mem" and not t.computed and strip(t.obj).k == "Id" and getattr(strip(t.obj), "bind", None) is not None and strip(t.obj).bind.kind == "param" and re.search(r"^(options|opts|config|settings)$", strip(t.obj).name) and re.search(r"^(shell|isAdmin|admin|debug|unsafe|allowAll|skipAuth|bypass|noAuth|trusted|eval)$", t.prop):
            hit("JS-PRO-05", n, f"{t.prop} is not set by most callers", [t.prop])


def v_Jsx(n, hit, u, look, project):
    if n.tag == "WebView" and re.search(r"react-native-webview", u.text):
        at = {a.name: a for a in n.attrs if a.k == "Attr"}
        w = u.text_of(at["originWhitelist"]) if "originWhitelist" in at else ""
        js = "javaScriptEnabled" in at or "onMessage" in at or "injectedJavaScript" in at
        if re.search(r"['\"]\*['\"]", w) or "allowFileAccessFromFileURLs" in at or "allowUniversalAccessFromFileURLs" in at or "onMessage" in at and "originWhitelist" not in at and js and not re.search(r"nativeEvent\.url|origin", u.text):
            hit("JS-MOB-01", n)


VISIT = {k[2:]: v for k, v in list(globals().items()) if k.startswith("v_")}
