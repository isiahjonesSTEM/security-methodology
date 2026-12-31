"""Where a value from outside does harm: files, commands, SQL, pages, addresses, code, logs, devices."""
import re

from ktapi import FAR, WIDE, writes_plant
from ktlook import (arg, fixed_text, inside, is_example, name_of, outermost, plain, show, statement, text, text_parts, tname, ups, value)
from kttypes import FLOAT, INT

SERVER = re.compile(r"io\.ktor\.server|org\.springframework\.(web|boot|stereotype)|jakarta\.servlet|javax\.servlet|com\.sun\.net\.httpserver|io\.javalin|io\.vertx|org\.http4k|spark\.Spark")
HTML = re.compile(r"(?i)ContentType\.Text\.Html|text/html|MediaType\.TEXT_HTML")
# methods that open, read, write or delete the file they belong to
ON_FILE = re.compile(r"^(kotlin\.io\.(path\.)?(readText|readBytes|readLines|useLines|forEachLine|inputStream|bufferedReader|reader|outputStream|writeText|writeBytes|appendText|appendBytes|bufferedWriter|writer|printWriter|copyTo|copyRecursively|deleteRecursively|createDirectories|createFile|writeLines|deleteIfExists)"
                     r"|java\.io\.File\.(delete|deleteOnExit|mkdirs?|createNewFile|renameTo|listFiles|list|toURI))$")
IN_FILE = re.compile(r"^(java\.io\.(FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|PrintWriter)\.new|java\.util\.zip\.ZipFile\.new|java\.nio\.file\.Files\.(newInputStream|newOutputStream|newBufferedReader|newBufferedWriter|copy|move|delete|deleteIfExists|write|writeString|readString|readAllBytes|readAllLines|lines|createDirectories|createDirectory|createFile|list|walk)"
                     r"|io\.ktor\.server\.(response|http\.content)\.\S*(respondFile|respondPath)|android\.os\.ParcelFileDescriptor\.open|android\.content\.Context\.(openFileOutput|openFileInput|deleteFile)|org\.springframework\.core\.io\.(FileSystemResource|PathResource|UrlResource)\.new|org\.springframework\.web\.multipart\.MultipartFile\.transferTo)$|\.(transferTo|respondFile)$")
RUN_SQL = re.compile(r"^(executeQuery|executeUpdate|execute|executeLargeUpdate|rawQuery|rawQueryWithFactory|execSQL|prepareStatement|prepareCall|exec|query|queryForObject|queryForList|queryForMap|queryForRowSet|update|createQuery|createNativeQuery|nativeQuery|batchUpdate|addBatch|compileStatement|sql)$")
SQL = re.compile(r"(?i)\b(select\s.+\sfrom\b|insert\s+(or\s+\w+\s+)?into\b|replace\s+into\b|update\s+\S+\s+set\s|delete\s+from\b|drop\s+(table|index|view)|alter\s+table|create\s+(table|index|view)|truncate\s|pragma\s|call\s+\w|exec\s+\w|merge\s+into\b|where\s+\S+\s*(=|<|>|like|in)\s*)", re.S)
FETCH = re.compile(r"^(java\.net\.URL\.(openStream|openConnection|getContent|readText|readBytes)|java\.net\.(Socket|InetSocketAddress)\.new|java\.net\.http\.HttpRequest\.(Builder\.uri|newBuilder)|okhttp3\.Request\.Builder\.url|org\.jsoup\.Jsoup\.connect|io\.ktor\.client\.request\.(get|post|put|delete|request|url|prepareGet|head|patch)|org\.springframework\.web\.client\.RestTemplate\.\w+|\S*WebClient\S*\.uri|\S*RestClient\S*\.uri|javax\.imageio\.ImageIO\.read)$")
MINE = re.compile(r"(?i)NdefRecord|NdefMessage|records\b|payload.*tag|Barcode|qr|scan|rawValue|displayValue|\bcontents\b")


def fine(v, kind):
    """A number cannot carry a path, a command or a statement."""
    return not v.bad(kind) or "number" in v.clean or "all" in v.clean


def numeric(x):
    x = plain(x)
    return x.t is not None and (x.t.name in INT or x.t.name in FLOAT or x.t.name in ("kotlin.Boolean", "java.util.UUID", "kotlin.uuid.Uuid"))


def dirty_parts(e, x, env, kind, labels=FAR):
    """The parts of a text that come from outside, with the fixed text before each."""
    y = plain(x)
    for _ in range(4):                              # val text = "...$name..."; the same names are still known there
        if y is not None and y.k == "Name" and y.var is not None and y.var.kind == "local" and y.var.init is not None and not y.var.mut and plain(y.var.init).k in ("Str", "Binary", "Name"):
            y = plain(y.var.init)
        else:
            break
    fixed, free = text_parts(y)
    if not free and not fixed:
        fixed, free = ["\0"], [y]
    out, before, left = [], "", list(free)
    for t in fixed:
        if t == "\0" and left:
            p = left.pop(0)
            v = e.peek(p, env)
            if v.bad(kind, labels) and "number" not in v.clean and not numeric(p):
                out.append((before, p, v))
        before += t
    for p in left:                                  # the values of format(...)
        v = e.peek(p, env)
        if v.bad(kind, labels) and "number" not in v.clean and not numeric(p):
            out.append((before, p, v))
    return out, before


def times(c, e, x, name, n, recv, args, y, env):
    """A time from outside is taken as it is."""
    if not re.search(r"^(java\.time\.(Instant|LocalDateTime|OffsetDateTime|ZonedDateTime)\.(parse|ofEpoch\w+)|java\.util\.Date\.new|kotlin(x\.date)?time\.\S*(parse|fromEpoch\w+)|java\.sql\.Timestamp\.new)$", name) or not args:
        return
    v = args[0]
    if v.taint & {"msg", "device", "net", "web", "udp"} and "all" not in v.clean and not (v.lo and v.hi):
        t = text(outermost(e.func))
        if not re.search(r"(?i)\bnow\b|isAfter|isBefore|currentTimeMillis|between|\bage\b|stale|fresh|clock", t) and re.search(r"(?i)value|measure|reading|sample|temp|pressure|level|speed|telemetry|status|state", t):
            if plain(x.args[0].x).k != "This":
                c.hit("TIM-08", x, e, show(x.args[0].x), v)


def look(c, e, x, name, n, recv, args, y, env):
    if e.func.unit.path.endswith((".kts",)) and "/src/" not in e.func.unit.path:
        return
    plant(c, e, x, name, n, recv, args, y, env)
    if not (recv.taint or any(a.taint for a in args)):
        return
    files(c, e, x, name, n, recv, args, y, env)
    commands(c, e, x, name, n, recv, args, y, env)
    sql(c, e, x, name, n, recv, args, y, env)
    pages(c, e, x, name, n, recv, args, y, env)
    addresses(c, e, x, name, n, recv, args, y, env)
    code(c, e, x, name, n, recv, args, y, env)
    logs(c, e, x, name, n, recv, args, y, env)
    times(c, e, x, name, n, recv, args, y, env)
    phone(c, e, x, name, n, recv, args, y, env)


# ---- files

def files(c, e, x, name, n, recv, args, y, env):
    hits = []
    if ON_FILE.match(name) and tname(y) in ("java.io.File", "java.nio.file.Path"):
        hits.append((recv, y))
        if n in ("copyTo", "renameTo", "copyRecursively") and args and tname(x.args[0].x) in ("java.io.File", "java.nio.file.Path"):
            hits.append((args[0], x.args[0].x))
    elif IN_FILE.search(name) and (n != "transferTo" or x.args and tname(x.args[0].x) in ("java.io.File", "java.nio.file.Path")):
        for a, v in zip(x.args[:2], args):
            t = tname(a.x)
            if t in ("java.io.File", "java.nio.file.Path", "kotlin.String", "java.net.URI") and not (name.endswith((".write", ".writeString")) and a is not x.args[0]):
                hits.append((v, a.x))
    for v, a in hits:
        if "zip" in v.taint and "path" not in v.clean:
            c.hit("FIL-02", x, e, show(a), v, once=("FIL-02", e.func.scope))
            return
        if fine(v, "path") or not v.taint & FAR:
            if "db" in v.taint and "path" not in v.clean and "DISPLAY_NAME" in e.func.unit.source and re.search(r"DISPLAY_NAME", v.src + text(outermost(e.func))):
                c.hit("FIL-08", x, e, show(a), v)
                return
            continue
        t = text(outermost(e.func))
        if "web" in v.taint and re.search(r"(?i)original_?file_?name|submittedFileName", v.src):
            c.hit("FIL-04", x, e, show(a), v)
        elif "app" in v.taint and re.search(r"(?i)DISPLAY_NAME|lastPathSegment", t) and outermost(e.func).name not in ("openFile", "query", "openAssetFile"):
            c.hit("FIL-08", x, e, show(a), v)
        elif "app" in v.taint and outermost(e.func).name in ("openFile", "openAssetFile", "openTypedAssetFile", "query", "delete", "update", "insert", "call"):
            c.hit("AND-09", x, e, show(a), v)
        else:
            c.hit("FIL-01", x, e, show(a), v)
        return


# ---- commands

def commands(c, e, x, name, n, recv, args, y, env):
    if name not in ("java.lang.Runtime.exec", "java.lang.ProcessBuilder.new", "java.lang.ProcessBuilder.command"):
        return
    vs = [(a.x, v) for a, v in zip(x.args, args) if v.bad("cmd") and "number" not in v.clean]
    if not vs:
        return
    a, v = vs[0]
    whole = e.func.unit.source[x.args[0].x.pos:x.args[-1].x.stop]
    parts = list(x.args)
    first = plain(x.args[0].x)
    if first.k == "Call" and name_of(first) in ("listOf", "arrayOf", "mutableListOf", "arrayListOf"):
        parts = first.args
    if name == "java.lang.Runtime.exec" and tname(x.args[0].x) == "kotlin.String":
        c.hit("CMD-01", x, e, show(a), v)
    elif re.search(r'"(/bin/|/usr/bin/|/system/bin/)?(ba|z|k|da)?sh"|"cmd(\.exe)?"|"powershell(\.exe)?"|"pwsh"|"su"', whole) and re.search(r'"(-c|/c|/C|-Command)"', whole):
        c.hit("CMD-01", x, e, show(a), v)
    elif parts and (e.peek(parts[0].x, env) or v).bad("cmd") and parts[0].x is not first or plain(parts[0].x) is plain(a) and first.k != "Call" and tname(a) == "kotlin.String":
        c.hit("CMD-01", x, e, f"{show(parts[0].x)} is the program", v)
    elif '"--"' not in whole:
        c.hit("CMD-02", x, e, show(a), v)


# ---- databases

def sql(c, e, x, name, n, recv, args, y, env):
    if name in ("androidx.sqlite.db.SimpleSQLiteQuery.new",) and args and args[0].bad("sql"):
        parts, _ = dirty_parts(e, x.args[0].x, env, "sql")
        if parts:
            c.hit("SQL-08", x, e, show(parts[0][1]), parts[0][2])
        return
    if n in ("setString", "bindString", "setParameter", "bind") and args and args[-1].taint & FAR and tname(x.args[-1].x) == "kotlin.String":
        t = fixed_text(x.args[-1].x)
        if t.startswith("%") or t.endswith("%"):
            if not re.search(r"(?i)escape", text(outermost(e.func))):
                c.hit("SQL-04", x, e, show(x.args[-1].x), args[-1])
        return
    if n == "query" and name.startswith(("android.database.sqlite.SQLiteDatabase", "android.content.ContentResolver")):
        for i, a in enumerate(x.args):
            if i in (2, 6, 4) and args[i].bad("sql") and tname(a.x) == "kotlin.String" and dirty_parts(e, a.x, env, "sql")[0]:
                c.hit("AND-09" if outermost(e.func).name == "query" and "app" in args[i].taint else "SQL-01" if i == 2 else "SQL-02", x, e, show(a.x), args[i])
                return
    if not RUN_SQL.match(n) or name.startswith(("kotlin.", "java.util", "java.lang.", "java.io.")) or not args or not args[0].bad("sql"):
        return
    parts, whole = dirty_parts(e, x.args[0].x, env, "sql")
    if not SQL.search(whole) and not SQL.search(whole.replace("\0", "x")):
        if not (whole.strip("\0") == "" and args[0].taint & FAR and name.startswith(("java.sql.", "android.database.sqlite", "org.springframework.jdbc"))):
            return
    for before, p, v in parts:
        if re.search(r"(?i)(order\s+by|group\s+by|from|join|into|update|table|\basc|\bdesc|select|column)\s+(\w+\s*,\s*)*[\"`\[]?$", before.replace("\0", "x")):
            c.hit("SQL-02", x, e, show(p), v)
        else:
            c.hit("SQL-01", x, e, show(p), v)
        return


# ---- pages, headers, templates, tables

def pages(c, e, x, name, n, recv, args, y, env):
    src = e.func.unit.source
    if n in ("respondText", "respondBytes") and args and args[0].bad("html") and HTML.search(show(x)) and "number" not in args[0].clean:
        c.hit("INJ-01", x, e, show(x.args[0].x), args[0])
    elif n in ("write", "print", "println", "append") and args and args[0].bad("html") and re.search(r"(?i)(resp(onse)?|res)\w*\.(writer|outputStream|getWriter\(\))|^\s*writer\b", show(y)) and re.search(r"(?i)setContentType\(\"text/html|contentType\s*=\s*\"text/html", src) and "number" not in args[0].clean:
        c.hit("INJ-01", x, e, show(x.args[0].x), args[0])
    elif name.startswith("kotlinx.html") and n in ("raw", "unsafe") and args and args[0].bad("html") or n == "raw" and args and args[0].bad("html") and "kotlinx.html" in src:
        c.hit("INJ-01", x, e, show(x.args[0].x), args[0])
    if n in ("write", "print", "println", "writeUtf8", "writeBytes", "writeStringUtf8", "sendCommand", "writeText") and args and args[0].bad("crlf") and "number" not in args[0].clean:
        a = plain(x.args[0].x)
        while a.k == "Call" and name_of(a) in ("toByteArray", "encodeToByteArray", "getBytes") and a.fn.k == "Sel":
            a = plain(a.fn.x)
        parts, whole = dirty_parts(e, a, env, "crlf")
        if parts and ("\r\n" in whole or re.search(r"(?i)ftp|smtp|telnet", name)) and not re.search(r"(?i)file|csv|path|report", show(y)):
            c.hit("INJ-02", x, e, show(parts[0][1]), parts[0][2])
    elif n in ("setHeader", "addHeader", "setSubject", "header") and re.search(r"(javax|jakarta)\.mail", name) and any(a.bad("crlf") for a in args):
        c.hit("INJ-02", x, e, show(x.args[-1].x), next(a for a in args if a.taint))
    elif n in ("header", "append", "setHeader", "addHeader") and len(args) == 2 and re.search(r"(?i)content.?disposition", show(x.args[0].x)) and args[1].bad("crlf") and SERVER.search(src):
        c.hit("INJ-02", x, e, f"{show(x.args[1].x)}: a quote ends the name", args[1])
    if re.search(r"(DirContext|LdapContext|LdapTemplate)\.search$", name):
        a = next(((q.x, v) for q, v in zip(x.args[1:], args[1:]) if v.bad("ldap") and tname(q.x) == "kotlin.String"), None)
        if a is not None:
            c.hit("INJ-03", x, e, show(a[0]), a[1])
    elif re.search(r"javax\.xml\.xpath\.XPath\.(evaluate|compile)$", name) and args[0].bad("xpath") or re.search(r"(org\.bson\.Document\.(Companion\.)?parse|BasicQuery\.new|BasicDBObject\.parse|Filters\.where)$", name) and args and args[0].bad("json"):
        c.hit("INJ-03", x, e, show(x.args[0].x), args[0])
    elif name == "freemarker.template.Template.new" and len(args) > 1 and any(a.bad("template") for a in args[1:]):
        c.hit("INJ-05", x, e, show(x.args[1].x), next(a for a in args[1:] if a.taint))
    elif re.search(r"(StringTemplateLoader\.putTemplate|Velocity\.evaluate|VelocityEngine\.evaluate|Handlebars\.compileInline|MustacheFactory\.compile|TemplateEngine\.process|PebbleEngine\.getLiteralTemplate|Jinjava\.render)$", name):
        i = {"putTemplate": 1, "evaluate": 3, "process": 0}.get(n, 0)
        if i < len(args) and args[i].bad("template"):
            c.hit("INJ-05", x, e, show(x.args[i].x), args[i])
    if AI_LIB.search(src) and args and re.search(r"(?i)^(generateContent(Stream)?|system\w*|systemMessage|instruct\w*|prompt|chat|text|content|ask|generate|execute|run|sendMessage|user|\w*prompt\w*)$", n) and x.args and (tname(x.args[0].x) == "kotlin.String" or show(x.args[0].x)[:1] == '"'):
        parts, whole = dirty_parts(e, x.args[0].x, env, "prompt")
        if parts and len(re.sub(r"[\0\s]", "", whole)) >= 15:           # own instructions and foreign text in one piece; a plain question of a user is no defect
            c.hit("INJ-06", x, e, show(parts[0][1]), parts[0][2])


AI_LIB = re.compile(r"(?m)^\s*import\s+(com\.aallam\.openai|com\.openai|dev\.langchain4j|ai\.koog|org\.springframework\.ai|com\.google\.ai\.client|com\.google\.genai|com\.google\.firebase\.(ai|vertexai)|com\.anthropic|io\.modelcontextprotocol|com\.google\.mlkit\.genai|org\.tensorflow\.lite|com\.google\.ai\.edge|ai\.onnxruntime|com\.azure\.ai)\b")


# ---- addresses

def addresses(c, e, x, name, n, recv, args, y, env):
    src = e.func.unit.source
    if n in ("respondRedirect", "sendRedirect", "seeOther", "temporaryRedirect") and args and args[0].bad("redirect") and not args[0].clean & {"host", "number"}:
        c.hit("WEB-06", x, e, show(x.args[0].x), args[0])
    if y is not None and tname(y) == "java.net.URL" and n in ("readText", "readBytes", "openStream", "openConnection"):
        v, a = recv, y
    elif FETCH.match(name) and args:
        v, a = args[0], x.args[0].x
    else:
        return
    if v.bad("url") and v.taint & {"web", "msg"} and not v.clean & {"host", "number"} and SERVER.search(src):
        c.hit("WEB-05", x, e, show(a), v)
    if n in ("readText", "readBytes") and v.taint & FAR and tname(y) == "java.net.URL":
        c.hit("JSN-09", x, e, f"{n}() reads until the other side ends", v)


# ---- code and libraries

def code(c, e, x, name, n, recv, args, y, env):
    if not args:
        return
    v, a = args[0], x.args[0].x
    if name in ("java.lang.Class.forName", "java.lang.ClassLoader.loadClass") or n in ("loadClass",) and "ClassLoader" in tname(y):
        if v.bad("class"):
            c.hit("JVA-01", x, e, show(a), v)
    elif re.search(r"(javax\.script\.ScriptEngine|GroovyShell|JexlEngine|org\.graalvm\.polyglot\.Context|org\.mozilla\.javascript\.Context|BasicJvmScriptingHost|QuickJs|org\.mvel2\.MVEL)\.(eval|evaluate|parse|createExpression|createScript|evaluateString|compile)$", name) or n == "parseExpression" and "expression" in name or n == "eval" and "ScriptEngine" in src_of(e) and name.startswith("?"):
        i = next((i for i, w in enumerate(args) if w.bad("code")), None)
        if i is not None:
            c.hit("JVA-02", x, e, show(x.args[i].x), args[i])
    elif n == "eval" and re.search(r"ScriptEngine|getEngineByName", show(y)):
        if v.bad("code"):
            c.hit("JVA-02", x, e, show(a), v)
    elif name in ("java.lang.System.load", "java.lang.System.loadLibrary", "java.lang.Runtime.load", "java.lang.Runtime.loadLibrary") and v.bad("path"):
        c.hit("NAT-04", x, e, show(a), v)
    elif name in ("kotlin.js.eval", "kotlin.js.js") and v.bad("js"):
        c.hit("NAT-07", x, e, show(a), v)


def src_of(e):
    return e.func.unit.source


# ---- logs

def logs(c, e, x, name, n, recv, args, y, env):
    from checks_lang import logs as is_log
    if not is_log(x) or name.startswith(("kotlin.io.", "kotlin.error", "android.util", "timber")) or c.p.settings.get("android"):
        return
    for a, v in zip(x.args, args):
        if v.taint & {"web", "msg", "stdin", "net", "udp"} and v.bad("log") and "number" not in v.clean and not numeric(a.x) and tname(a.x) in ("kotlin.String", "kotlin.Any", ""):
            parts, _ = dirty_parts(e, a.x, env, "log")
            if parts and any(tname(p) == "kotlin.String" for _, p, _ in parts):
                c.hit("LOG-01", x, e, show(parts[0][1]), parts[0][2])
                return


# ---- phones

def phone(c, e, x, name, n, recv, args, y, env):
    if n in ("startActivity", "startActivityForResult", "startService", "startForegroundService", "sendBroadcast", "setResult") and args:
        for a, v in zip(x.args, args):
            if tname(a.x) == "android.content.Intent" and v.taint & {"app", "page", "device"} and "all" not in v.clean and not v.clean & {"component"}:
                made = own_intent(a.x)
                if not made and re.search(r"get(Parcelable|Serializable)Extra|parseUri|getParcelable|IntentCompat", v.src + text(outermost(e.func))) and not re.search(r"resolveActivity|IntentSanitizer|setPackage|\.component\s*=\s*null", text(outermost(e.func))):
                    c.hit("AND-03", x, e, show(a.x), v)
                    return
    web = tname(y) == "android.webkit.WebView" or "WebView" in tname(y)
    if web and args:
        v, a = args[0], x.args[0].x
        t = fixed_text(a)
        if n == "evaluateJavascript" or n == "loadUrl" and t.startswith("javascript:"):
            parts, _ = dirty_parts(e, a, env, "js", FAR | {"user"})
            if parts:
                c.hit("WVW-06", x, e, show(parts[0][1]), parts[0][2])
        elif n == "loadUrl" and v.taint & (FAR - {"page"} | {"db"}) and v.bad("url", FAR) and not v.clean & {"host", "scheme", "number"}:
            c.hit("WVW-01", x, e, show(a), v)
        elif n in ("loadData", "loadDataWithBaseURL"):
            i = 1 if n.endswith("URL") else 0
            if i < len(args) and args[i].bad("html", FAR):
                c.hit("WVW-06", x, e, show(x.args[i].x), args[i])


def own_intent(t):
    """Intent(...).putExtra(...).apply { }: the program made it itself."""
    for _ in range(40):
        t = plain(t)
        if t is None:
            return False
        if t.k == "Call" and (t.callee.startswith("android.content.Intent.new") or name_of(t) == "Intent"):
            return True
        if t.k == "Call" and t.fn.k == "Sel":
            t = t.fn.x
        elif t.k == "Name" and t.var is not None and t.var.init is not None:
            t = t.var.init
        elif t.k == "This":
            g = next((u.func for u in ups(t) if u.k == "Lambda"), None)
            k = getattr(g, "taker", None) if g is not None else None
            if k is None or k.fn.k != "Sel":
                return False
            t = k.fn.x
        else:
            return False
    return False


def plant(c, e, x, name, n, recv, args, y, env):
    """What reaches a device."""
    if not writes_plant(x, n):
        return
    host = outermost(e.func)
    sent = False
    for a, v in zip(x.args, args):
        if not v.taint & (FAR | {"user"}) or "all" in v.clean or tname(a.x) == "kotlin.Boolean":
            continue
        num = numeric(a.x) or "number" in v.clean
        if num and v.lo and v.hi and "udp" not in v.taint:
            continue
        if "udp" in v.taint:
            rule = "NET-05"
        elif "device" in v.taint:
            if not MINE.search(v.src):
                continue                            # the value of one device goes to another one
            rule = "BLE-08"
        elif "app" in v.taint:
            if re.search(r"BatteryManager|EXTRA_LEVEL|EXTRA_PLUGGED|WifiManager\.EXTRA|ConnectivityManager\.EXTRA", v.src):
                continue                            # only Android itself sends these
            rule = "WVW-07" if re.search(r"(?i)\bdata(String)?\b|getData", v.src) else "AND-02"
        else:
            rule = "SCD-01"
        c.hit(rule, x, e, show(a.x), v)
        sent = True
        if num and holds_decimal(a.x) and not re.search(r"(?i)isFinite|isNaN|takeIf", text(host)):
            c.hit("NUM-07", x, e, show(a.x), v)
        break
    if sent or is_example(e.func.unit.path):
        return
    f = e.func
    for i in ups(x):
        if i.k not in ("If", "When"):
            continue
        cond = i.cond if i.k == "If" else i.subject
        if cond is None:
            continue
        for q in sides(cond):
            v = e.peek(q, env)
            if not v.taint:
                continue
            if "net" in v.taint and re.search(r"ServerSocket|\.accept\(", f.unit.source) and not re.search(r"(?i)login|auth|token|password|hmac|signature|SSLServerSocket", text(host)):
                c.hit("SCD-02", x, e, f"the word {show(q)} is enough", v)
                return
            if "udp" in v.taint:
                c.hit("NET-05", x, e, f"the word {show(q)} is enough", v)
                return


def sides(cond):
    cond = plain(cond)
    if cond.k == "Binary":
        return sides(cond.l) + sides(cond.r)
    if cond.k == "Unary":
        return sides(cond.x)
    if cond.k == "Call" and cond.fn.k == "Sel":
        return [cond.fn.x, *[a.x for a in cond.args]]
    return [cond]


def holds_decimal(x):
    x = plain(x)
    return x.t is not None and x.t.name in FLOAT


def written(c, e, x, v, env, node):
    """x = v"""
    if x.k != "Sel" or not v.taint:
        return
    if x.name in ("innerHTML", "outerHTML") and v.bad("html", WIDE):
        c.hit("NAT-07", node if node is not None else x, e, show(x), v)
    elif x.name in ("__html",) and v.bad("html", WIDE):
        c.hit("NAT-07", node if node is not None else x, e, show(x), v)


def returned(c, e, x, v, env):
    f = e.func
    if x.x is None or not v.taint & {"web"} or f.kind != "fun":
        return
    if not any(re.search(r"(Get|Post|Put|Delete|Patch|Request)Mapping$", a.name) for a in f.annos):
        return
    out_of(c, e, x, x.x, v, env)


def out_of(c, e, at, x, v, env):
    """What a function of Spring gives back."""
    f = e.func
    t = fixed_text(x)
    if re.match(r"redirect:\0", t) and not v.clean & {"redirect", "host"}:
        c.hit("WEB-06", at, e, show(x), v)
        return
    notes = " ".join(show(a) for a in f.annos) + f.name
    if re.search(r"(?i)csv", notes) or re.search(r"\n[^\n]*\0[^\n]*[;,\t][^\n]*\n", t):
        parts, _ = dirty_parts(e, x, env, "csv")
        if parts:
            c.hit("INJ-04", at, e, show(parts[0][1]), parts[0][2])
            return
    if re.search(r"<\w+[^>]*>[^<]*\0|<\w+[^>]*\0", t) or HTML.search(notes):
        parts, _ = dirty_parts(e, x, env, "html")
        if parts:
            c.hit("INJ-01", at, e, show(parts[0][1]), parts[0][2])


def table(c, e, x, name, n, recv, args, y, env):
    """Rows of a table file."""
    if n not in ("write", "append", "appendLine", "println", "writeText", "appendText", "respondText") or not args or not args[0].taint & FAR or not args[0].bad("csv"):
        return
    if not re.search(r"(?i)csv|text/csv", show(x) + show(y) + outermost(e.func).name + e.func.unit.path):
        return
    parts, whole = dirty_parts(e, x.args[0].x, env, "csv")
    if parts and re.search(r"[;,\t]", whole):
        c.hit("INJ-04", x, e, show(parts[0][1]), parts[0][2])


__all__ = ["arg", "inside", "statement", "value"]
