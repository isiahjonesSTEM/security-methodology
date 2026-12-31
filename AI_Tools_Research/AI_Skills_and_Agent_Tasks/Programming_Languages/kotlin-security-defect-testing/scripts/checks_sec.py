"""Checks of security: files, commands, databases, web servers, logins, network, certificates, cryptography, secrets, logs, and the borders to Java, C and the browser."""
import math
import re

from checks_lang import hit, logs, name_given
from ktapi import EQUIPMENT, SECRETWORD, writes_plant
from ktlook import (after, arg, around, below, chain_up, everything, fixed_text, in_loop, inside, is_example, is_test, lambdas, name_of, nodes, null_test, outermost, plain, recv_of, statement, taker, text, text_parts, tname, unused, ups, uses, value)
from ktmodel import Func, show, type_text
from kttypes import FLOAT, INT

ROUTES = ("get", "post", "put", "delete", "patch", "head", "options", "webSocket", "handle")
REAL = re.compile(r"AKIA(?![0-9A-Z]*EXAMPLE)[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|gh[pousr]_[0-9A-Za-z]{36}|xox[baprs]-[0-9A-Za-z-]{10,}|sk_live_[0-9a-zA-Z]{20,}|glpat-[0-9A-Za-z_\-]{20}")
KEYLIKE = re.compile(r"AKIA(?![0-9A-Z]*EXAMPLE)[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|gh[pousr]_[0-9A-Za-z]{36}|xox[baprs]-[0-9A-Za-z-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.|sk_live_[0-9a-zA-Z]{20,}|glpat-[0-9A-Za-z_\-]{20}")
SECRET_NAME = re.compile(r"(?i)(^|[_a-z.])(pass(word|wd|phrase|code)?|pwd|secret(_?key)?|api_?key|access_?key|private_?key|shared_?key|encryption_?key|client_?secret|auth_?token|access_?token|psk|community|store_?pass(word)?|key_?pass(word)?)$")
EMPTY = re.compile(r"(?i)^$|^(null|none|nil|true|false|xxx+|\*+|<.*>|\$\{?.*|\{\{.*\}\}|your[-_ ].*|change.*|enter.*|todo|\.+|example.*|dummy|test\w*|password\d*|passwd|secret\w*|token|foo|bar|hint|\d{1,3}|/.*|file:.*|[a-z_]+\.[a-z_.]+|[a-z]+(_[a-z]+)+|[a-z]+([A-Z][a-z]+)+|[A-Z][a-z]+( [A-Za-z]+)*[.:?!]?|[A-Z]+(_[A-Z]+)*|[a-z]+(-[a-z]+)+|\W+)$")
DEFAULTS = {"admin", "password", "1234", "12345", "123456", "0000", "1111", "root", "default", "changeme", "admin123", "operator", "guest", "user", "public", "private", "service", "plc", "siemens", "schneider", "wago", "00000000", "letmein", "system"}
SQL = re.compile(r"(?i)\b(select\s.+\sfrom\s|insert\s+into\s|update\s+\S+\s+set\s|delete\s+from\s|drop\s+(table|index)|alter\s+table|create\s+table|truncate\s)", re.S)
RUN_SQL = re.compile(r"^(executeQuery|executeUpdate|execute|rawQuery|execSQL|prepareStatement|prepareCall|exec|query|queryForObject|queryForList|update|createQuery|createNativeQuery|createStatement|nativeQuery|batchUpdate|addBatch|compileStatement|queryForMap)$")
GUARD = re.compile(r"(?i)auth(enticate|orize|entication)|requireRole|hasRole|hasAuthority|permission|principal|validateToken|verifyToken|session|bearer|jwt|apiKey|checkAccess|isAllowed|withRole|signature|hmac|requireLogin")


def entropy(s):
    return -sum(p * math.log2(p) for p in (s.count(c) / len(s) for c in set(s))) if s else 0


def real_secret(s):
    """Looks like a password or key that somebody uses, not like a name or a placeholder."""
    return isinstance(s, str) and 4 <= len(s) <= 400 and not EMPTY.match(s) and not re.search(r"\s", s) and (entropy(s) > 2.4 or KEYLIKE.search(s) is not None) and not re.search(r"(?i)^(https?|android|com|org|content|androidx|preference|pref)[.:_]", s)


def run(r, u, p):
    if u.path.endswith(".gradle.kts"):              # project.py reads the build files
        return
    if is_test(u.path):
        for f in u.funcs:
            if f.body is not None:
                for x in nodes(f, "Lit"):
                    if x.kind == "str" and REAL.search(x.value or ""):
                        hit(r, "SEC-01", x, f, "a key")
        return
    for f in u.funcs:
        if f.body is None:
            if f.kind == "fun" and "external" in f.mods:
                outside_function(r, f, p)
            continue
        files(r, f, p)
        commands(r, f, p)
        database(r, f, p)
        server(r, f, p)
        by_address(r, f)
        only_here(r, f, p)
        logins(r, f, p)
        network(r, f, p)
        crypto(r, f, p)
        secrets(r, f, p)
        logging(r, f, p)
        java(r, f, p)
        native(r, f, p)
    for c in u.classes:
        trust(r, u, c, p)
        open_to_java(r, u, c, p)


def class_text(f):
    c = f.cls
    while c is not None and c.outer is not None and c.kind in ("companion", "object"):
        c = c.outer
    return f.unit.text(c.line, c.end) if c is not None else text(outermost(f))


def around_text(f, n, before=4, behind=4):
    return "\n".join(f.unit.lines[max(0, n.line - 1 - before):getattr(n, "end", n.line) + behind])


# ---- files

def files(r, f, p):
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if name == "java.io.File.new" and c.args:
            t = fixed_text(c.args[0].x) + ("/" + fixed_text(c.args[1].x) if len(c.args) > 1 else "")
            if re.match(r"(/tmp|/var/tmp|C:\\\\?Temp|/data/local/tmp|/dev/shm)/[^\0]+$", t):
                hit(r, "FIL-05", c, f, t)
        elif name in ("java.io.File.setReadable", "java.io.File.setWritable", "java.io.File.setExecutable") and len(c.args) == 2 and value(c.args[0].x) is True and value(c.args[1].x) is False:
            hit(r, "FIL-07", c, f, f"{n}(true, false)")
        elif name.endswith("PosixFilePermissions.fromString") and c.args and re.search(r"(?:^......|^...).w.", str(value(c.args[0].x) or "")) and re.match(r".{7}w|.{4}w", str(value(c.args[0].x))):
            hit(r, "FIL-07", c, f, str(value(c.args[0].x)))
        elif n == "copyTo" and re.search(r"(?i)zip|gzip|inflater|tar", show(recv_of(c)) + tname(recv_of(c))) or n in ("readBytes", "readAllBytes", "readText") and re.search(r"(GZIP|Zip|Inflater|TarArchive)InputStream", tname(recv_of(c)) + show(recv_of(c))):
            t = text(outermost(f))
            if not re.search(r"(?i)max|limit|too (large|big)|\.size\s*>|total|coerceAtMost|\bcount\b", t):
                hit(r, "FIL-03", c, f, "no limit for the size")
    for i in nodes(f, "If"):
        q = plain(i.cond)
        neg = q.k == "Unary" and q.op == "!"
        q = plain(q.x) if neg else q
        if q.k == "Call" and q.callee == "java.io.File.exists" and neg and len(i.then.body) == 1:
            s = plain(i.then.body[0])
            if s.k == "Call" and name_of(s) in ("writeText", "writeBytes", "createNewFile", "outputStream") and show(recv_of(s)) == show(recv_of(q)) and not re.search(r"(?i)cache|dir", show(recv_of(q))):
                hit(r, "FIL-06", i, f, show(recv_of(q)))


# ---- commands

def commands(r, f, p):
    t = text(outermost(f))
    for c in nodes(f, "Call"):
        name = c.callee
        if name in ("java.lang.Runtime.exec", "java.lang.ProcessBuilder.new", "java.lang.ProcessBuilder.command") and c.args:
            first = f.unit.source[c.args[0].x.pos:c.args[-1].x.stop]
            if re.search(r"^\s*(arrayOf\(|listOf\()?\s*\"su(do)?[\" ]", first):
                hit(r, "CMD-05", c, f, first[:60])
        if name in ("java.lang.Process.waitFor",) and not c.args:
            hit(r, "CMD-03", c, f, "waitFor() without a time limit")
            if unused(c) and not re.search(r"exitValue\(\)", t):
                hit(r, "CMD-04", c, f, "the exit code is thrown away")


# ---- databases

def database(r, f, p):
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if RUN_SQL.match(n) and c.args and not name.startswith(("kotlin.", "java.util.concurrent", "java.lang.")):
            a = c.args[0].x
            fixed, free = text_parts(a)
            s = "".join(fixed)
            if not SQL.search(s) and not SQL.search(s.replace("\0", "x")):
                continue
            risky = [x for x in free if not const_like(x) and not (x.t is not None and (x.t.name in INT or x.t.name in FLOAT or x.t.name == "kotlin.Boolean"))]
            if risky:
                if not all(re.search(r"(?i)placeholders|joinToString|questionmarks|\bTABLE\b|table_?name|column|COL_|KEY_|_ID\b|projection", show(x)) for x in risky):
                    hit(r, "SQL-03", c, f, ", ".join(show(x) for x in risky[:4]))
            if not re.search(r"(?i)migrat|clear|reset|(delete|remove)_?all|restore|drop|wipe|purge|upgrade|schema|create", f.name + outermost(f).name + (f.cls.name if f.cls is not None else "") + " ".join(name_of(u) for u in ups(c) if u.k == "Call")) and re.match(r"(?i)\s*(delete\s+from\s+\S+\s*;?\s*$|update\s+(?!.*\bwhere\b))", s) and "\0" not in s[-3:]:
                hit(r, "SQL-09", c, f, "every row")
            if re.match(r"(?i)\s*select\s", s) and re.search(r"(?i)\bfrom\s+\w*(history|trend|samples|events|log|archive|measurements|alarms)\w*\b", s) and not re.search(r"(?i)\b(where|limit|top\s|fetch first|count\(|max\(|min\(|avg\(|sum\()", s):
                hit(r, "SQL-07", c, f, s[:60])
            if re.match(r"(?i)\s*select\s", s) and re.search(r"(?i)\bwhere\b.*\bid\s*=", s, re.S) and in_loop(c) is not None:
                hit(r, "SQL-05", c, f, f"in the loop of line {in_loop(c).line}")
        elif name in ("androidx.sqlite.db.SimpleSQLiteQuery.new",) and c.args:
            _, free = text_parts(c.args[0].x)
            risky = [x for x in free if not const_like(x)]
            if risky:
                if not (len(c.args) > 1 and len(risky) == 1 and plain(c.args[0].x).k in ("Name", "Sel")):         # a finished statement with its values beside it
                    hit(r, "SQL-08", c, f, ", ".join(show(x) for x in risky[:4]))
    body = nodes(f, "Block")
    for b in body[:1]:
        steps = [s for s in b.body if any(q.k == "Call" and name_of(q) in ("executeUpdate", "execSQL", "insert", "deleteWhere", "insertAndGetId") for q in below(s, False)) and any(re.search(r"(?i)\b(insert\s+into|update\s+\S+\s+set|delete\s+from)", fixed_text(a.x)) for q in below(s) if q.k == "Call" for a in q.args)]
        if len(steps) >= 2 and f.kind == "fun" and not re.search(r"(?i)migrat|upgrade|downgrade|onCreate|onOpen", f.name + (f.cls.name if f.cls is not None else "") + f.unit.path) and not re.search(r"(?i)transaction|autoCommit|commit\(|create\s+table|drop\s+table|delete from|alter table", text(f)):
            hit(r, "SQL-06", steps[1], f, f"{len(steps)} changes")


def const_like(x):
    """A name of the program: TABLE_NAME, or an entry of a class of constants."""
    x = plain(x)
    if value(x) is not None:
        return True
    if x.k == "Name":
        return x.name.isupper() and len(x.name) > 1 or x.var is not None and "const" in (getattr(x.var.node, "mods", None) or ())
    if x.k == "Sel":
        return x.name.isupper() or getattr(x.x, "names", None) is not None and x.name[:1].isupper() or x.name in ("tableName", "TABLE_NAME")
    return False


# ---- web servers

def route_of(f):
    """The Ktor route, or the function of Spring, that this code answers: (kind, path, node)."""
    for g in chain_up(f):
        c = taker(g)
        if c is not None and c.callee.startswith(("io.ktor.server", "io.ktor.server.websocket")) and name_of(c) in ROUTES:
            t = value(c.args[0].x) if c.args and not c.args[0].behind else ""
            return name_of(c), t if isinstance(t, str) else "", c
        for a in g.annos:
            m = re.match(r"(Get|Post|Put|Delete|Patch|Request)Mapping$", a.name.rsplit(".", 1)[-1])
            if m:
                t = " ".join(str(value(x.x)) for x in a.args if isinstance(value(x.x), str))
                return m.group(1).lower(), t, g.node
    return None


def guarded(f, c, p):
    """Somebody checks the login before this route."""
    if p.settings.get("guarded") and not f.unit.source.count("io.ktor"):
        return True
    g = f
    while g is not None:
        k = taker(g)
        if k is not None and name_of(k) in ("authenticate", "withRole", "authorized", "requireRole", "rateLimit") and name_of(k) != "rateLimit" or k is not None and re.search(r"(?i)auth|role|permission|secured", name_of(k)):
            return True
        g = g.outer
    o = outermost(f)
    if any(re.search(r"(?i)PreAuthorize|Secured|RolesAllowed|Authenticated|RequiresPermissions", a.name) for a in o.annos + (o.cls.annos if o.cls is not None else [])):
        return True
    return False


CHANGES = re.compile(r"(?i)^(set|write|start|stop|open|close|delete|update|insert|save|reset|execute|command|publish|send|switch|toggle|create|remove|unlock|enable|disable|apply|activate)([A-Z_]|$)")


def server(r, f, p):
    c0 = taker(f)
    if c0 is not None and c0.callee.startswith("io.ktor.server") and name_of(c0) in ROUTES and lambdas(c0) and f.node is lambdas(c0)[-1]:
        route(r, f, c0, p)
    elif f.kind == "fun" and any(re.match(r"(Get|Post|Put|Delete|Patch|Request)Mapping$", a.name) for a in f.annos):
        spring(r, f, p)
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if n == "anyHost" and "io.ktor" in f.unit.source or n in ("allowedOrigins", "addAllowedOrigin", "allowedOriginPatterns", "addAllowedOriginPattern", "setAllowedOrigins") and c.args and any(value(a.x) == "*" or "\"*\"" in show(a.x) for a in c.args):
            hit(r, "WEB-04", c, f, show(c))
        elif n in ("staticFiles", "files", "static", "staticResources") and name.startswith("io.ktor.server") and len(c.args) >= 2:
            t = show(c.args[1].x)
            if re.search(r'File\("(\.|/|\./|\.\.|/etc|/home|/opt|/var|user\.dir)"\)', t):
                hit(r, "WEB-11", c, f, t)
        elif name in ("io.ktor.server.response.ResponseCookies.append",) or n == "append" and "cookies" in show(c.fn):
            t = f.unit.source[c.pos:c.stop]
            if not (re.search(r"httpOnly\s*=\s*true", t) and re.search(r"secure\s*=\s*true", t)):
                if re.search(r"(?i)session|token|auth|login|jwt", t):
                    hit(r, "WEB-09", c, f, "without secure, httpOnly and SameSite")
        elif n == "cookie" and name.startswith("io.ktor.server.sessions") and lambdas(c):
            t = f.unit.source[c.pos:c.stop]
            miss = [w for w, q in (("secure", r"secure\s*=\s*true"), ("a signature (transform)", r"transform\(")) if not re.search(q, t)]
            if miss and not re.search(r"SessionStorage|storage", show(c)):
                hit(r, "WEB-09", c, f, "without " + " and ".join(miss))
        elif n == "install" and c.args and show(c.args[0].x) == "WebSockets" and not re.search(r"maxFrameSize", f.unit.source[c.pos:c.stop]):
            hit(r, "WEB-08", c, f, "WebSockets without maxFrameSize: one message can be as large as the sender likes")
        elif n in ("receiveMultipart", "receiveStream", "receiveChannel") and name.startswith("io.ktor.server.request") and not c.args and not p.settings.get("limited") and not re.search(r"(?i)contentLength|max|limit", text(outermost(f))):
            hit(r, "WEB-08", c, f, f"{n}() without a limit")
        elif n in ("requestMatchers", "antMatchers", "mvcMatchers", "securityMatcher") and c.args and "org.springframework.security" in f.unit.source:
            bare = [value(a.x) for a in c.args if isinstance(value(a.x), str) and re.fullmatch(r"/[\w/-]+", value(a.x))]
            s = f.unit.source[c.pos:c.stop + 60]
            if bare and n == "antMatchers" and not re.search(r"permitAll", s):
                hit(r, "WEB-14", c, f, f"{bare[0]} does not cover {bare[0]}/ and what stands below it")
        elif n in ("csrf",) and re.search(r"csrf\s*(\{\s*(it\.)?disable\(\)\s*\}|\(\)\s*\.\s*disable\(\)|\{\s*disable\(\)\s*\})", around_text(f, c, 0, 2)):
            if re.search(r"(?i)formLogin|sessionManagement|httpSession|cookie", f.unit.source) and not re.search(r"STATELESS", f.unit.source):
                hit(r, "WEB-03", c, f, "switched off, with a login in a cookie")
        elif n in ("respondText", "respond", "body", "sendError") and re.search(r"stackTrace|printStackTrace", show(c)) or n == "respondText" and re.search(r"\b(e|ex|cause|exception|error)\.(message|localizedMessage|stackTraceToString\(\)|toString\(\))", show(c)) and route_of(f) is not None and "stackTrace" in show(c):
            hit(r, "WEB-07", c, f, show(c)[:70])
    for a in f.annos:
        if a.name.endswith("CrossOrigin") and (not a.args or any('"*"' in show(x.x) for x in a.args)):
            hit(r, "WEB-04", a, f, "@CrossOrigin for all")
    if f.cls is not None and f.kind == "fun":
        for a in f.cls.annos:
            if a.name.endswith("CrossOrigin") and (not a.args or any('"*"' in show(x.x) for x in a.args)):
                hit(r, "WEB-04", a, f, "@CrossOrigin for all", once=("WEB-04", f.cls.full))


def route(r, f, c, p):
    n, path = name_of(c), value(c.args[0].x) if c.args and not c.args[0].behind else ""
    cs = everything(f, "Call")
    ws = [q for q in cs if writes_plant(q, name_of(q))]
    free = not guarded(f.outer or f, c, p) and not re.search(r"principal|sessions\.get|validate|verify|hasRole|bearer|apiKey", text(f))
    login = re.search(r"(?i)login|token|auth|signin", str(path)) is not None
    if n == "get" and (ws or re.search(r"(?i)/(delete|remove|start|stop|on|off|reset|open|close)\b", str(path)) and any(CHANGES.match(name_of(q)) for q in cs)):
        hit(r, "WEB-10", c, f.outer or f, f"GET {path}")
    if ws and n != "webSocket":
        recorded(r, f, ws[0], p)
    if n == "webSocket":
        if free and not re.search(r"(?i)origin|token", text(f)):
            hit(r, "WEB-13", c, f.outer or f, str(path))
    elif free and not login:
        w = ws[0] if ws else next((q for q in cs if n in ("post", "put", "delete", "patch") and CHANGES.match(name_of(q)) and not q.callee.startswith(("kotlin.", "java.", "io.ktor")) and isinstance(q.to, Func)), None)
        if w is not None:
            hit(r, "WEB-01", w, w.home, f"{n.upper()} {path}")
    if n == "post" and login and re.search(r"(?i)login|signin|auth", str(path)) and not re.search(r"(?i)rateLimit|attempt|lock|throttle|tooMany", f.unit.source):
        hit(r, "ACC-05", c, f.outer or f, str(path))
    if not free and re.search(r"\{(user|name|owner|account|customer|user_?id|username|email)\w*\}", str(path)) and not re.search(r"(?i)principal|callId|currentUser|session|userId\s*[!=]=|owner\s*[!=]=|forbidden|hasAccess|isOwner|authorize", text(f)):
        use = next((q for q in cs if isinstance(q.to, Func) and any(q2.k == "Name" for a in q.args for q2 in below(a.x))), None)
        if use is not None:
            hit(r, "WEB-02", use, use.home, f"{path}: nobody compares the name with the login")


def spring(r, f, p):
    got = route_of(f)
    if got is None:
        return
    kind, path, _ = got
    ws = [q for q in everything(f, "Call") if writes_plant(q, name_of(q))]
    if kind == "get" and ws:
        hit(r, "WEB-10", f.node, f, f"GET {path}")
    if ws:
        recorded(r, f, ws[0], p)
    if ws and not guarded(f, None, p):
        hit(r, "WEB-01", ws[0], ws[0].home, f"{kind.upper()} {path}")


def by_address(r, f):
    """if (path.startsWith("/admin")) in a filter"""
    if not re.search(r"(?i)filter|intercept|auth|guard|allowed|protect|permitted|public", f.name + " " + (f.cls.name if f.cls is not None else "") + " " + (name_of(taker(f)) if taker(f) is not None else "")):
        return
    for i in nodes(f, "If"):
        for x in below(i.cond):
            a = b = None
            if x.k == "Call" and name_of(x) in ("startsWith", "equals", "endsWith", "contains") and len(x.args) == 1 and recv_of(x) is not None:
                a, b = recv_of(x), x.args[0].x
            elif x.k == "Binary" and x.op in ("==", "!="):
                a, b = (x.l, x.r) if isinstance(value(x.r), str) else (x.r, x.l)
            if a is None or not isinstance(value(b), str) or not re.match(r"/\w", value(b)):
                continue
            if re.search(r"(?i)(request\w*|call|exchange|it|ctx|req)\b.*\b(uri|path|requestURI|servletPath)\b", show(a)) and not re.search(r"(?i)normalize|canonical|lowercase|trimEnd", show(a)):
                hit(r, "WEB-14", i, f, f"{show(x)}: another way to write the address passes")
                return


ROLE = re.compile(r"(?i)\b(is_?admin|is_?supervisor|is_?operator|has(Role|Permission|Right)\w*|can(Write|Control|Operate|Edit)\w*|role)\b")
CLIENT = re.compile(r"okhttp3|retrofit2|io\.ktor\.client")


def only_here(r, f, p):
    """The app asks for the right, and then sends. The server or controller has to ask too."""
    if f.kind not in ("fun", "lambda") or not (p.settings.get("android") or CLIENT.search(f.unit.source)) or "io.ktor.server" in f.unit.source:
        return
    for i in nodes(f, "If"):
        if not ROLE.search(show(i.cond)):
            continue
        s, body = statement(i)
        after_ = body[body.index(s) + 1:] if s in body else []
        left = i.then is not None and i.els is None and any(q.k in ("Return", "Throw") for q in below(i.then, False))
        where = after_ if left else [i.then]
        w = next((q for b in where if b is not None for q in below(b) if q.k == "Call" and writes_plant(q, name_of(q))), None)
        if w is not None:
            hit(r, "ACC-06", i, f, f"{show(i.cond)[:60]} is asked here; does the server or controller ask it too?")
            return


def recorded(r, f, w, p):
    """A command from the network that nobody writes down."""
    t = f.unit.text(outermost(f).line, outermost(f).end) if outermost(f).end - outermost(f).line < 60 else text(f)
    if isinstance(w.to, Func):
        t += "\n".join(text(g) for g in ([w.to] if w.to.body is not None else p.bodies(w.to)) if g.body is not None)
    if not re.search(r"(?i)\b(log|logger|audit|record|journal|history|trail|event)\w*\b", t):
        hit(r, "ACC-09", w, w.home, "who, when, old and new value are written nowhere")


# ---- logins and rights

def logins(r, f, p):
    for x in nodes(f, "Binary"):
        if x.op not in ("==", "!="):
            continue
        for a, b in ((plain(x.l), plain(x.r)), (plain(x.r), plain(x.l))):
            w = value(b)
            nm = a.name if a.k in ("Name", "Sel") else name_of(a) if a.k == "Call" else ""
            if isinstance(w, str) and b.k == "Lit" and len(w) >= 4 and (re.search(r"(?i)^(password|passwd|pwd|pin|secret|token|login_?code|api_?key|passcode|access_?code)$", nm) or nm == "code" and re.search(r"(?i)login|access|unlock|service", show(a))) and not re.fullmatch(r"[A-Z_]{2,}|[a-z]+", w) and inside(x, "If") is not None and not re.search(r"(?i)country|error|status|http|response|zip|lang|currency|event", show(a)):
                hit(r, "ACC-01", x, f, show(a))
                break
            if w is None and not re.fullmatch(r"[A-Z][A-Z_0-9]+", nm) and b.k in ("Name", "Sel", "Call") and re.search(r"(?i)(password|secret|token|hmac|signature|digest|(?<![a-z])mac|api_?key|stored_?code|login_?code|passcode|csrf|checksum_?key)$", nm) and tname(a) in ("kotlin.String", "") and not is_null_like(b) and not re.fullmatch(r"[A-Z_0-9]+", other_name(b)) and re.search(r"(?i)expected|stored|hash|hmac|signature|digest|(?<![a-z])mac|secret|correct|known|api_?key|config", show(a) + show(b)) and not re.search(r"(?i)confirm|repeat|again|old|previous|last|new|push|fcm|cached|current|saved|mac_?address", show(a) + show(b)):
                other = b.name if b.k in ("Name", "Sel") else name_of(b)
                if re.search(r"(?i)password|secret|token|hmac|sign|digest|mac|key|code|expected|hash", other or ""):
                    hit(r, "ACC-02", x, f, show(x))
                    break
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if name == "java.security.MessageDigest.digest" or n == "digest" and "MessageDigest" in show(c.fn):
            t = show(c)
            if re.search(r"(?i)passw|passphrase|(?<![a-z])pin(?![a-z])|passcode", t + " " + f.name + " " + around_text(f, c, 2, 0)) and re.search(r"(?i)passw|passphrase|passcode|\bpin\b", t + " ".join(show(q) for q in below(c))) and not re.search(r"(?i)pwned|breach|hibp|range", f.unit.source):
                hit(r, "ACC-03", c, f, "one round of a quick hash")
        elif n == "decode" and (name.startswith("com.auth0.jwt.JWT") or show(c.fn) == "JWT.decode"):
            if not re.search(r"\.verify\(|JWT\.require|verifier", f.unit.source):
                hit(r, "ACC-04", c, f, "decode reads the token without checking it")
        elif n in ("parseClaimsJwt", "parseUnsecuredClaims", "unsecured") and name.startswith("io.jsonwebtoken") or n == "none" and "Algorithm" in show(c.fn):
            hit(r, "ACC-04", c, f, n)
        elif n == "sign" and name.startswith("com.auth0.jwt") and "withExpiresAt" not in f.unit.source[max(0, c.pos - 50):c.stop] and "withExpiresAt" not in text(outermost(f)):
            hit(r, "ACC-07", c, f, "withExpiresAt is missing")
        elif n == "compact" and name.startswith("io.jsonwebtoken") and not re.search(r"(?i)expiration", text(outermost(f))):
            hit(r, "ACC-07", c, f, "expiration is missing")


def other_name(b):
    return (b.name if b.k in ("Name", "Sel") else name_of(b) if b.k == "Call" else "") or ""


def is_null_like(b):
    return b.k == "Lit" or show(b) in ("null", "\"\"")


# ---- network

HTTP = re.compile(r"^(http|ws|ftp|tcp|mqtt)://(?!localhost|127\.|10\.0\.2\.2|0\.0\.0\.0|\[::1\]|schemas?\.|www\.w3\.org|xmlns|ns\.adobe|java\.sun|xml\.|purl|\0?$)([^/\s\"]*)")


def network(r, f, p):
    src = f.unit.source
    for x in nodes(f, "Lit", "Str"):
        if x.k == "Lit" and x.kind != "str" or x.up is not None and x.up.k == "Str" and x.k == "Lit":
            continue
        s = fixed_text(x)
        m = HTTP.match(s)
        if m and not in_comparison(x) and not is_example(f.unit.path) and not re.search(r"(?i)namespace|xmlns|schema|licen[cs]e|doc(s|umentation)?$|homepage|website|help", name_given(x) + (f.name or "")) and not re.search(r"(?i)\.(dtd|xsd)$|/ns/|licenses|/schema/|example\.(com|org)(/|$)|hl7\.|fhir|StructureDefinition|snomed|loinc|unitsofmeasure|europa\.eu|/xml|xml\.org|terminology|openid\.net/specs|w3id\.org|/spec/", s) and not re.search(r"(?i)namespace|fhir|(code|identifier)_?systems?|xmlns|/schemas?/", f.unit.path + f.scope):
            u = next((q for q in ups(x) if q.k in ("Call", "Prop", "Assign")), None)
            if u is not None and not (u.k == "Call" and (logs(u) or name_of(u) in ("removePrefix", "replace", "startsWith", "contains", "Regex", "toRegex", "Uri", "equals", "substringAfter"))):
                if re.search(r"(?i)licen[cs]e|ACTION_VIEW|browse|openUri", f.unit.lines[x.line - 1]) or re.search(r"Preview|Sample", f.scope) or outermost(f).anno("Preview", "PreviewLightDark", "PreviewParameter"):
                    continue                        # a page for a person to read
                if m.group(1) in ("tcp", "mqtt") and re.search(r"(?i)mqtt", src):
                    continue                        # PRT-02 says it better
                hit(r, "NET-01", x, f, s.replace("\0", "...")[:60])
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if n == "embeddedServer" or name in ("java.net.ServerSocket.new", "java.net.DatagramSocket.new", "java.net.InetSocketAddress.new", "com.sun.net.httpserver.HttpServer.create"):
            if any(value(a.x) == "0.0.0.0" for a in c.args) and not is_example(f.unit.path):
                hit(r, "NET-02", c, f, "0.0.0.0")
        if name == "java.net.Socket.new" and len(c.args) >= 2 and value(c.args[0].x) not in ("localhost", "127.0.0.1") and "soTimeout" not in text(outermost(f)):
            hit(r, "NET-03", c, f, "Socket(host, port) waits as long as the system does")
        elif name in ("java.net.URL.openConnection",) and not re.search(r"getResource|localhost|127\.0", show(recv_of(c))) and "connectTimeout" not in text(outermost(f)) and "setConnectTimeout" not in text(outermost(f)) and "readTimeout" not in text(outermost(f)):
            hit(r, "NET-03", c, f, "connectTimeout and readTimeout are missing")
        elif name in ("okhttp3.OkHttpClient.Builder.connectTimeout", "okhttp3.OkHttpClient.Builder.readTimeout", "okhttp3.OkHttpClient.Builder.callTimeout") and c.args and value(c.args[0].x) == 0 and not re.search(r"(?i)websocket|sse|stream", src):
            hit(r, "NET-03", c, f, f"{n}(0) means without an end")
        elif name in ("java.io.InputStream.read", "java.io.DataInputStream.read", "java.io.BufferedInputStream.read") and c.args and unused(c):
            hit(r, "NET-04", c, f, "the number of bytes is not looked at")
        elif name == "okhttp3.Call.execute":
            t = text(outermost(f))
            if not re.search(r"isSuccessful|\.code\b|expectSuccess|isRedirect", t) and re.search(r"\.body\b|\.string\(\)|bytes\(\)|byteStream", t):
                hit(r, "NET-06", c, f, "isSuccessful is missing")
        elif n in ("setConfig", "put") and any("StrictHostKeyChecking" in str(value(a.x)) for a in c.args) and any(value(a.x) == "no" for a in c.args) or n == "addHostKeyVerifier" and "Promiscuous" in show(c):
            hit(r, "TLS-05", c, f, show(c)[:70])
        elif n == "createSocket" and c.args and not (f.cls is not None and re.search(r"(?i)(Socket_?Factory|Listener|Server)$", f.cls.name)) and re.search(r"SSLSocketFactory", show(c.fn) + tname(recv_of(c))) and not re.search(r"endpointIdentificationAlgorithm|HostnameVerifier|setEndpointIdentificationAlgorithm|hostnameVerifier", class_text(f)) and not re.search(r"SSLSocketFactory\s*\(\)", class_text(f)[:300]):
            hit(r, "TLS-06", c, f, "nobody compares the name")
        elif n in ("hostnameVerifier", "setHostnameVerifier", "setDefaultHostnameVerifier") and c.args:
            verifier(r, f, c.args[0].x, c)
        elif name in ("javax.net.ssl.HostnameVerifier.new", "javax.net.ssl.HostnameVerifier") and lambdas(c):
            verifier(r, f, c, c)
        elif name == "javax.net.ssl.SSLContext.getInstance" and c.args and re.fullmatch(r"SSL|SSLv\d|TLSv1(\.[01])?", str(value(c.args[0].x))):
            hit(r, "TLS-03", c, f, str(value(c.args[0].x)))
        elif n in ("tlsVersions",) and re.search(r"TLS_1_[01]\b|SSL_3", show(c)) or n in ("setEnabledProtocols",) and re.search(r"TLSv1(\.1)?\"|SSLv3", show(c)):
            hit(r, "TLS-03", c, f, show(c)[:70])
    for s in nodes(f, "Assign"):
        if s.l.k == "Sel" and s.l.name == "hostnameVerifier":
            verifier(r, f, s.r, s)
        elif s.l.k == "Sel" and s.l.name == "enabledProtocols" and re.search(r"TLSv1(\.1)?\"|SSLv3", show(s.r)):
            hit(r, "TLS-03", s, f, show(s.r)[:70])
    for x in nodes(f, "Binary"):
        if x.op in ("==", "!=", "in", "!in"):
            for a, b in ((x.l, x.r), (x.r, x.l)):
                t = show(plain(a))
                if re.search(r"(?i)\b(inetAddress\.(hostAddress|hostName|canonicalHostName)|remoteAddr(ess)?|remoteHost|origin\.remote\w+|clientIp|X-Forwarded-For)\b", t) and (isinstance(value(b), str) or x.op in ("in", "!in")) and not logs_near(x):
                    hit(r, "NET-07", x, f, show(x))
                    break


def logs_near(x):
    return any(u.k == "Call" and logs(u) for u in ups(x))


def in_comparison(x):
    u = x.up
    return u is not None and u.k == "Binary" and u.op in ("==", "!=", "in", "!in") or u is not None and u.k in ("Anno",) or any(q.k == "Anno" for q in ups(x)) or u is not None and u.k == "Case"


def verifier(r, f, x, at):
    """{ _, _ -> true }"""
    x = plain(x)
    if "ALLOW_ALL_HOSTNAME_VERIFIER" in show(x) or "NoopHostnameVerifier" in show(x) or "AllowAllHostnameVerifier" in show(x):
        hit(r, "TLS-02", at, f, show(x))
        return
    for q in below(x):
        if q.k in ("Lambda", "FunLit") and q.body is not None and q.body.body:
            last = q.body.body[-1]
            y = plain(last.x) if last.k == "Return" and last.x is not None else plain(last)
            if value(y) is True and len(q.body.body) == 1:
                hit(r, "TLS-02", at, f, "gives true for every name")
                return


def trust(r, u, c, p):
    """TrustManager and HostnameVerifier of the project."""
    from ktlook import kinds_of
    kinds = kinds_of(c, p)
    if kinds & {"X509TrustManager", "X509ExtendedTrustManager", "TrustManager"}:
        for f in c.funcs:
            if f.name == "checkServerTrusted" and f.body is not None:
                body = [s for s in f.body.body if not (s.k == "Return" and (s.x is None or show(s.x) in ("Unit", "kotlin.Unit")))]
                if not any(q.k == "Throw" or q.k == "Call" and not logs(q) for s in body for q in below(s)):
                    hit(r, "TLS-01", c.node, f, f"{c.name if c.node.k == 'Class' else 'the object'} accepts every certificate", [c.name])
                break
    if "HostnameVerifier" in kinds:
        for f in c.funcs:
            if f.name == "verify" and f.body is not None and len(f.body.body) == 1:
                last = f.body.body[0]
                if value(last.x if last.k == "Return" else last) is True:
                    hit(r, "TLS-02", f.node, f, "gives true for every name", [c.name])


# ---- cryptography

def crypto(r, f, p):
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        a = value(c.args[0].x) if c.args else None
        if name == "javax.crypto.Cipher.getInstance" and isinstance(a, str):
            t = a.upper()
            if re.match(r"(DES|DESEDE|TRIPLEDES|RC2|RC4|ARCFOUR|BLOWFISH)\b", t):
                hit(r, "CRY-01", c, f, a)
            elif t.startswith("AES") and ("/ECB/" in t or "/" not in t):
                hit(r, "CRY-02", c, f, f"{a} means ECB")
            elif re.search(r"/(CBC|CTR|CFB|OFB)/", t) and not re.search(r"(?i)hmac|Mac\.getInstance|signature", class_text(f)):
                hit(r, "CRY-06", c, f, a)
        elif name == "java.security.MessageDigest.getInstance" and isinstance(a, str) and re.fullmatch(r"(?i)md[245]|sha-?1", a):
            t = f.name + " " + (f.cls.name if f.cls is not None else "") + " " + f.unit.path
            if re.search(r"(?i)subject_?key|(?<![a-z])id(?![a-z])|thumbprint|avatar", f.scope + " " + f.unit.path.rsplit("/", 1)[-1] + " " + " ".join(u.name for u in ups(c) if u.k == "Prop" and u.name)):
                continue                            # a short name for something, no protection
            if not re.search(r"(?i)etag|cache|checksum|gravatar|websocket|fingerprint|dedup|git|uuid|bucket|s3|file_?hash|color", t):
                hit(r, "CRY-01", c, f, a)
        elif name == "javax.crypto.Mac.getInstance" and isinstance(a, str) and re.search(r"(?i)md5", a):
            hit(r, "CRY-01", c, f, a)
        elif name in ("javax.crypto.spec.IvParameterSpec.new", "javax.crypto.spec.GCMParameterSpec.new") and c.args:
            y = c.args[-1].x if name.endswith("GCMParameterSpec.new") and len(c.args) > 1 else c.args[0].x
            if fixed_bytes(y, f) and "DECRYPT" not in around_text(f, c, 0, 1):
                hit(r, "CRY-03", c, f, show(y))
        elif name in ("javax.crypto.spec.SecretKeySpec.new",) and c.args:
            y = plain(c.args[0].x)
            t = constant_source(y)
            if t is not None:
                hit(r, "CRY-04", c, f, "the key stands in the code")
        elif name in ("java.util.Random.new", "java.lang.Math.random", "kotlin.random.Random", "kotlin.random.nextInt", "kotlin.random.Random.Default.nextInt", "kotlin.random.Random.Default.nextBytes", "kotlin.random.Random.nextBytes", "kotlin.random.Random.nextInt", "kotlin.random.Random.nextLong") or name.startswith("kotlin.random.Random") and n.startswith("next"):
            t = " ".join([f.name if re.search(r"(?i)(token|nonce|salt|iv|secret|otp|key|password|pin)$", f.name) else "", name_given(c), *[u.name for u in ups(c) if u.k == "Prop" and u.name]])
            if re.search(r"(?i)token|secret|password|(?<![a-z])key(?!board)|nonce|salt|(?<![a-z])iv(?![a-z])|session_?id|(?<![a-z])pin(?![a-z])|otp|challenge", t) and not re.search(r"(?i)keyframe|test|mock|preview", t):
                hit(r, "CRY-05", c, f, t.strip()[:60])
        elif n == "setSeed" and tname(recv_of(c)) == "java.security.SecureRandom" and (value(c.args[0].x) is not None if c.args else False):
            hit(r, "CRY-05", c, f, "a fixed seed")
        elif n in ("initialize", "init", "setKeySize") and isinstance(a, int):
            t = around_text(f, c, 3, 0) + show(recv_of(c)) + tname(recv_of(c)) + scope_names(f)
            if re.search(r"\"RSA\"|KEY_ALGORITHM_RSA|\"DSA\"|\"DH\"", t) and a < 2048 or re.search(r"\"EC\"|KEY_ALGORITHM_EC\b", t) and a < 224:
                hit(r, "CRY-07", c, f, f"{a} bits")
        elif name == "javax.crypto.spec.PBEKeySpec.new" and len(c.args) >= 3:
            k = value(c.args[2].x)
            if isinstance(k, int) and k < 100000:
                hit(r, "CRY-07", c, f, f"{k} rounds")
        elif name == "java.security.Signature.verify" and unused(c):
            hit(r, "CRY-08", c, f, "the answer is thrown away")
        elif name in ("java.util.zip.CRC32.new", "java.util.zip.Adler32.new") or n in ("crc16", "crc32"):
            t = f.name + " " + name_given(c)
            if re.search(r"(?i)sign|auth|verify_?(command|message|token)|tamper|secure|integrity_?token|protect", t):
                hit(r, "CRY-09", c, f, f.name)


def scope_names(f):
    out = []
    for g in chain_up(f):
        c = taker(g)
        if c is not None and name_of(c) in ("apply", "run", "with", "also", "let"):
            out.append(show(c))
    return " ".join(out)


def fixed_bytes(y, f):
    y = plain(y)
    if y.k == "Name" and y.var is not None and y.var.init is not None and not y.var.mut:
        v = y.var
        if any(q.up is not None and (q.up.k == "Arg" and re.search(r"nextBytes|copyInto|copyTo|arraycopy|read|get\b", name_of(q.up.up) if q.up.up is not None and q.up.up.k == "Call" else "") or q.up.k == "Index") for q in v.reads):
            return False
        return fixed_bytes(v.init, f)
    if y.k == "Call":
        if y.callee == "kotlin.ByteArray.new" and len(y.args) == 1 and value(y.args[0].x) is not None:
            return True
        if y.callee in ("kotlin.byteArrayOf",) and all(value(a.x) is not None for a in y.args):
            return True
        if name_of(y) in ("toByteArray", "encodeToByteArray") and isinstance(value(recv_of(y)), str):
            return True
    return False


def constant_source(y):
    """The text behind a key that is written into the code."""
    y = plain(y)
    if y is None:
        return None
    if y.k == "Name" and y.var is not None and y.var.init is not None and not y.var.mut:
        return constant_source(y.var.init)
    if y.k == "Call":
        if name_of(y) in ("toByteArray", "encodeToByteArray", "getBytes", "copyOf", "decode", "toCharArray", "digest") and (recv_of(y) is not None):
            t = value(recv_of(y))
            if isinstance(t, str) and len(t) >= 4:
                return t
            if y.args and isinstance(value(y.args[0].x), str) and name_of(y) == "decode":
                return value(y.args[0].x)
            return constant_source(recv_of(y)) if name_of(y) in ("copyOf",) else None
        if y.callee == "kotlin.byteArrayOf" and len(y.args) >= 8 and all(value(a.x) is not None for a in y.args):
            return "bytes"
    return None


# ---- secrets

def secrets(r, f, p):
    for x in nodes(f, "Lit"):
        if x.kind != "str" or not x.value:
            continue
        s = x.value
        if KEYLIKE.search(s):
            hit(r, "SEC-01", x, f, "a key")
            continue
        u = x.up
        name = ""
        if u is not None and u.k == "Prop":
            name = u.name or ""
        elif u is not None and u.k == "Assign" and u.op == "=":
            name = u.l.name if u.l.k in ("Name", "Sel") else ""
        elif u is not None and u.k == "Arg":
            name = u.name or name_given(x)
            if u.up is not None and u.up.k == "Call" and len(u.up.args) == 2 and u.up.args[1] is u and isinstance(value(u.up.args[0].x), str) and name_of(u.up) in ("put", "set", "header", "addHeader", "setProperty", "setRequestProperty", "to"):
                name = value(u.up.args[0].x)
            if u.up is not None and u.up.k == "Call" and name_of(u.up) in ("basic",) and len(u.up.args) == 2 and u.up.args[1] is u:
                name = "password"
        elif u is not None and u.k == "Infix" and u.name == "to" and u.r is x:
            name = str(value(u.l) or "")
        if not name or re.search(r"(?i)preference|pref_|_key$|^key_|KEY_|hint|label|title|url|name|header|param|field|extra|regex|pattern|tag$|alias|error|message|type|prefix", name) and not re.search(r"(?i)api_?key$|secret_?key$|private_?key$|encryption_?key$|access_?key$", name):
            continue
        if SECRET_NAME.search(name) and s.lower() in name.lower():
            continue
        if SECRET_NAME.search(name) and s.lower() in DEFAULTS and not re.search(r"(?i)example|sample|test|preview|fake", f.unit.path + f.name):
            hit(r, "SEC-06", x, f, name)
        elif SECRET_NAME.search(name) and real_secret(s) and not re.search(r"(?i)preview|fake|mock|sample", f.name + f.unit.path) and not (s.startswith("%") or "{" in s):
            hit(r, "SEC-01", x, f, name)
    for x in nodes(f, "Str"):
        fixed, free = text_parts(x)
        s = "".join(fixed)
        m = re.search(r"[?&](api_?key|token|access_?token|password|pwd|secret|auth|key)=\0", s, re.I)
        if m and re.search(r"(?i)https?://|/|\?", s) and not logs_near(x) and "otpauth" not in s:
            hit(r, "SEC-05", x, f, m.group(1))
        if re.search(r"://[^/\s:@\0]+:[^/\s@\0]{3,}@", s) and "(?" not in s and not re.search(r"(?i)user(name)?:pass(word)?@|<|example", s):
            hit(r, "SEC-01", x, f, "a password in an address")
    for c in nodes(f, "Call"):
        if logs(c) and c.args:
            for a in c.args:
                bad = next((q for q in below(a.x) if q.k in ("Name", "Sel") and re.search(r"(?i)^(user_?|new_?|old_?)?(password|passwd|pwd|passphrase|secret|api_?key|private_?key|client_?secret|access_?token|refresh_?token|auth_?token|token|psk|pin_?code)$", q.name or "") and tname(q) in ("kotlin.String", "kotlin.CharArray", "kotlin.ByteArray", "") and not (q.up is not None and q.up.k == "Sel" and q.up.name in ("length", "size", "isEmpty", "isNotEmpty", "isBlank", "hashCode", "type", "kind", "isNullOrEmpty"))), None)
                if bad is not None and any(u.k == "Call" and re.search(r"(?i)sensitive|mask|redact|hide|obfus|anonym|shorten|hash|^secret$", name_of(u)) for u in [bad, *ups(bad)]) or bad is not None and any(u.k == "For" and re.search(r"split|token", show(u.x)) for u in ups(c)):
                    continue                        # it is made unreadable first, or it is a word of a text
                if bad is not None and not re.search(r"(?i)cancellation|lexer|parser|fcm|tokeni", f.unit.path + type_of_text(bad)):
                    hit(r, "SEC-04", c, f, show(bad))
                    break


def type_of_text(x):
    return tname(x)


# ---- logs

def logging(r, f, p):
    src = f.unit.source
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if n in ("setLevel",) and "Level.BODY" in show(c) and "HttpLogging" in src or name in ("java.lang.Throwable.printStackTrace", "kotlin.printStackTrace") and not c.args or n == "printStackTrace" and not c.args:
            if n == "printStackTrace":
                if not is_example(f.unit.path) and outermost(f).name != "main":
                    hit(r, "LOG-03", c, f, "printStackTrace")
            elif not re.search(r"BuildConfig\.DEBUG|isDebug|debug", around_text(f, c, 4, 2)):
                hit(r, "LOG-02", c, f, "BODY")
        elif logs(c) and re.search(r"(^|\.)(error|e|warn|w)$", show(c.fn)) and not name.startswith("kotlin."):
            k = inside(c, "Catch")
            if k is not None and k.var is not None and not uses(k.body, k.var) and n in ("error", "e") and not re.search(r"(?i)//.*\b(do not|don.t|never|without)\b.*\b(log|write|exception|trace)", around_text(f, c, 3, 0)):
                if k.type.k == "TName" and k.type.name.endswith(("InterruptedException", "CancellationException")):
                    continue                        # there is nothing more to say
                hit(r, "LOG-04", c, f, "the exception is not written")
    for s in nodes(f, "Assign"):
        if s.l.k in ("Name", "Sel") and s.l.name == "level" and re.search(r"(HttpLoggingInterceptor\.)?Level\.BODY|LogLevel\.(ALL|BODY)", show(s.r)) and not re.search(r"BuildConfig\.DEBUG|isDebug|debug", around_text(f, s, 4, 2)):
            hit(r, "LOG-02", s, f, show(s.r))
    if f.kind == "prop" and getattr(f, "prop", None) is not None:
        d = f.prop
        if d.init is not None and value(d.init) is True and re.search(r"(?i)(debug|test|dev|fake|mock|bypass|skip|disable|allow).*(login|auth(?!or)|security|pin(?![a-z])|cert|tls|ssl|safety|interlock)|^(is_?)?(debug|test|demo|dev)_?(mode|build)$", d.name or ""):
            hit(r, "LOG-05", d, f, d.name, [d.name])


# ---- Java, reflection, C, Swift, browser

def java(r, f, p):
    for x in nodes(f, "As"):
        t = x.type
        if t.k == "TName" and t.args and not x.safe and not all(a.k == "TStar" for a in t.args) and re.search(r"(^|\.)(List|MutableList|Map|MutableMap|Set|MutableSet|Collection|ArrayList|HashMap|Array|Flow|Pair|Result)$", t.name):
            y = plain(x.x)
            if y.t is None or y.t.name in ("kotlin.Any", "java.io.Serializable") or y.t.name.startswith("kotlin.collections") and (not y.t.args or any(a is None or a.name == "kotlin.Any" for a in y.t.args)):
                if not re.search(r"ViewModel", type_text(t)) and y.t is not None:
                    hit(r, "JVA-04", x, f, type_text(t), once="JVA-04")
    for s in nodes(f, "Assign"):
        if s.l.k == "Sel" and s.l.name == "isAccessible" and value(s.r) is True:
            hit(r, "JVA-06", s, f, show(s.l.x))
    for c in nodes(f, "Call"):
        if name_of(c) == "setAccessible" and c.args and value(c.args[0].x) is True:
            hit(r, "JVA-06", c, f, show(c))
    for a in f.annos:
        t = " ".join(str(value(x.x)) for x in a.args)
        if a.name in ("Suppress", "SuppressWarnings", "SuppressLint") and re.search(r"UNSAFE_CALL|UNREACHABLE_CODE|USELESS|NO_ELSE_IN_WHEN|SENSELESS_COMPARISON|TrustAllX509|BadHostname|CustomX509|HardcodedDebug|SetJavaScriptEnabled0|UnspecifiedImmutableFlag|UnsafeIntentLaunch|MissingPermission|ExportedReceiver|SdCardPath|WorldReadable|ApplySharedPref0|NON_EXHAUSTIVE_WHEN|UnprotectedAppLinks|UnspecifiedRegisterReceiverFlag|SwallowedException|ReturnFromFinally", t):
            if "MissingPermission" in t and re.search(r"checkSelfPermission|has\w*Permissions?\w*\(|isGranted|SecurityException", text(f)):
                continue                            # it is asked right here
            hit(r, "JVA-07", a, f, t[:80], once=("JVA-07", t))
    if f.kind == "fun" and f.cls is not None:
        ret = getattr(f, "ret_t", None)
        for x in nodes(f, "Return"):
            y = plain(x.x) if x.x is not None else None
            if y is not None and y.k == "Name" and y.var is not None and y.var.param is not None and y.var.t is not None and y.var.t.name.startswith("java.util.") and ret is not None and ret.name in ("kotlin.collections.List", "kotlin.collections.Map", "kotlin.collections.Set") and "private" not in f.mods:
                hit(r, "JVA-05", x, f, f"{y.name} is a {y.var.t.short} that others hold")
    if f.kind == "fun" and p.settings.get("java_near") and f.cls is not None and f.cls.kind in ("object", "companion") and "private" not in f.mods and "internal" not in f.mods and any(q.default is not None for q in f.params) and not f.anno("JvmOverloads", "JvmStatic", "Composable", "JvmSynthetic") and not f.suspend and "inline" not in f.mods and f.recv_type is None and "private" not in f.cls.mods and "internal" not in f.cls.mods:
        if f.name in p.settings.get("java_words", ()) and (f.cls.name if f.cls.kind == "object" else f.cls.outer.name if f.cls.outer is not None else "") in p.settings.get("java_words", ()):
            hit(r, "JVA-08", f.node, f, f"Java calls {f.cls.name}.{f.name}", [f.name])


def open_to_java(r, u, c, p):
    """internal functions that change a plant are open to Java."""
    for f in c.funcs:
        if f.kind == "fun" and "internal" in f.mods and not f.anno("JvmSynthetic", "JvmName") and re.search(r"(?i)interlock|bypass|safety|trip|e_?stop|override_?limit", f.name) and re.match(r"(?i)(set|reset|disable|bypass|override|force|clear|skip)", f.name):
            hit(r, "JVA-03", f.node, f, f"in Java it is {f.name}$module", [f.name])


def outside_function(r, f, p):
    if any(re.search(r"(?i)write|set|command|output|size|length|copy|buffer|address", w) for w in [f.name, *[q.name for q in f.params]]) and f.params and not any(re.search(r"(?i)handle|ptr", q.name) for q in f.params):
        whole = f.unit.text(f.cls.line, f.cls.end) if f.cls is not None else f.unit.source
        used = [x for x in p.used.get(f, ()) if getattr(x, "home", None) is not None]
        if "private" in f.mods and used and all(re.search(r"\brequire\(|\bcheck\(|coerceIn| in \w+\.\.", text(outermost(x.home))) for x in used):
            return
        if "private" not in f.mods and "internal" not in f.mods and not re.search(r"\brequire\(|coerceIn", whole):
            hit(r, "NAT-05", f.node, f, f"{f.name}({', '.join(q.name for q in f.params)})", [f.name])


def native(r, f, p):
    src = f.unit.source
    if "kotlinx.cinterop" in src:
        for c in nodes(f, "Call"):
            n = name_of(c)
            if n == "memScoped" and lambdas(c):
                b = lambdas(c)[-1].body.body
                last = plain(b[-1]) if b else None
                if last is not None and not unused(c) and (last.k == "Call" and re.match(r"(alloc|allocArray|allocArrayOf|allocPointerTo|getPointer)$", name_of(last)) or last.k == "Sel" and last.name == "ptr" or last.k == "Name" and last.var is not None and last.var.init is not None and re.match(r"(alloc|allocArray|allocArrayOf)\b", show(last.var.init))):
                    hit(r, "NAT-01", c, f, f"{show(last)} is gone when memScoped ends")
            elif n in ("alloc", "allocArray") and "nativeHeap" in show(c.fn) and not re.search(r"nativeHeap\.free|\.free\(", src):
                hit(r, "NAT-01", c, f, "nativeHeap.free is missing")
            elif n in ("readBytes", "memcpy", "memmove") and c.args and n == "readBytes" and "CPointer" in tname(recv_of(c)) + show_type(recv_of(c)):
                a = plain(c.args[0].x)
                if a.k in ("Name", "Sel") and a.var is not None and a.var.kind == "param" and not re.search(re.escape(a.name) + r"\s*(<|>|<=|>=|in)\s*|require\(", text(outermost(f)).split("readBytes")[0].split("{", 1)[-1] if "{" in text(outermost(f)) else ""):
                    hit(r, "NAT-02", c, f, show(a))
            elif n == "create" and "StableRef" in show(c.fn) and not re.search(r"\.dispose\(\)", src):
                hit(r, "NAT-03", c, f, "dispose() is missing")
    for x in nodes(f, "Call"):
        if name_of(x) == "unsafeCast":
            hit(r, "NAT-08", x, f, show(x))
    if f.kind == "fun" and f.cls is None or f.kind == "fun":
        if re.search(r"/(iosMain|appleMain|nativeMain|darwinMain)/", "/" + f.unit.path) and "private" not in f.mods and "internal" not in f.mods and not f.anno("Throws") and any(x.k == "Throw" and inside(x, "Try") is None for x in nodes(f, "Throw")):
            hit(r, "NAT-06", f.node, f, "Swift cannot catch what is not announced", [f.name])


def show_type(x):
    x = plain(x)
    v = x.var if x is not None and x.k in ("Name", "Sel") else None
    t = getattr(v.node, "type", None) if v is not None and v.node is not None else None
    return type_text(t) if t is not None else ""


__all__ = ["EQUIPMENT", "SECRETWORD", "after", "arg", "around", "null_test", "statement"]
