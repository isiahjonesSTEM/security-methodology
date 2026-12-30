"""Checks for security: programs, databases, web servers, logins, networks, certificates, keys, secrets, files and logs."""
import re

from goapi import LOGGING, SECRETWORD
from golook import (after, basic_name, below, calls, ends_way, error_test, everything, handler, serves, in_main, inside, is_error, is_example, is_nil, is_test, nodes, outermost, plain, started, statement, text, tname, ups, uses)
from gomodel import Func, show
from goapi import SHELLS
from gotypes import INT

KEYLIKE = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20}|SharedAccessKey=[A-Za-z0-9+/=]{20,}|AccountKey=[A-Za-z0-9+/=]{40,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.)")
NOT_SECRET = re.compile(r"(?i)name|label|text|title|column|header|param|field|prompt|url|uri|path|file|format|property|policy|scheme|claim|type|kind|env|flag|prefix|suffix|usage|help|desc|regex|pattern|topic|bucket|error|err$|msg|message|query|sql|stmt|provider|mode|method|endpoint|cookie|store|key_?id|public|namespace|expir|ttl|length|size|algo|index|version|resource|annotation|placeholder|hint|event|action|grant|scope|issuer|audience|template|route|source|setting|option|config|class|status|state|command|cmd|_?hash$")
DUMMY = re.compile(r"(?i)^$|^[<{\[$%*.xX#-]|\s|change_?me|your[_-]|example|placeholder|dummy|^test|^(true|false|none|null|nil|empty|unset|unknown|default|optional|required|password|passwd|secret|token|apikey|api_key|key|bearer|basic|auth|jwt|user|pass|pwd|community|credentials?|redacted|hidden|masked)$|xxxx|^0?1234567\d*$|\*\*\*|redact|^https?://|^/|^\w+(\.\w+){2,}$|^--?\w")


def real_secret(name, v):
    """Does this text look like a value and not like the name of something?"""
    if not isinstance(v, str) or len(v) < 4 or DUMMY.search(v) or v.lower().replace("_", "").replace("-", "") == name.lower().replace("_", ""):
        return False
    if re.fullmatch(r"[a-z]+([_-][a-z]+)+|[a-z]+([A-Z][a-z]+)+|[A-Z]+(_[A-Z]+)+|[A-Z][a-z]+([ -][A-Za-z]+)*", v) and not re.search(r"\d", v):
        return False
    return len(set(v)) > 3


LINK = re.compile(r"\w+://[^\s:/@\"%{$]*:([^\s:/@\"%{$]+)@[\w.-]+|(?i:password|pwd)=([^;\s\"%{$&']+)")


def in_link(v):
    """A password inside of an address: postgres://user:password@host."""
    m = LINK.search(v) if isinstance(v, str) else None
    if not m:
        return False
    w = m[1] or m[2]
    return not DUMMY.search(w) and not re.search(r"(?i)^(pass|password|pw|secret|user|postgres|root|guest|admin|test\w*|foo|bar|redacted|x+)$", w) and not re.search(r"@(localhost|127\.0\.0\.1|example\.|host\b)", v)


def is_hit_secret(name, v):
    return SECRETWORD.search(name) is not None and not NOT_SECRET.search(name) and real_secret(name, v)


CHANGES = re.compile(r"(?i)^(handle_?)?(set|write|update|delete|remove|add|create|insert|save|start|stop|reset|open|close|execute|run|post|put|enable|disable|ack|upload|import|change|approve|transfer|force|bypass|override|download_?to|load|clear|move|trip|activate|deactivate|reboot|restart|shutdown|purge|edit|patch|register|apply)")
WHO = re.compile(r"(?i)auth|session|claims|principal|permission|\brole|token|isadmin|hasright|allowed|unauthorized|forbidden|\bacl\b|casbin|\bjwt\b|whoami|currentuser|loggedin|login|signature|hmac|\bcsrf|secret|\bapi_?key|userid|user_id|\buser\b")
ROWS = "Query QueryContext QueryRow QueryRowContext Queryx QueryRowx"


def run(r, u, p):
    imports = "\n".join(u.imports.values() if isinstance(u.imports, dict) else u.imports)
    if is_test(u.path):
        tests_only(r, u)
        return
    for f in u.funcs:
        if f.body is None:
            continue
        src = text(f)
        programs(r, u, f, p, src)
        files(r, u, f, p, src)
        databases(r, u, f, p, src)
        web(r, u, f, p, src)
        access(r, u, f, p, src)
        network(r, u, f, p, src)
        certificates(r, u, f, p, src)
        crypto(r, u, f, p, src)
        secrets(r, u, f, p, src)
        logs(r, u, f, p, src)
        texts(r, u, f, p)
    around(r, u, p, imports)


def tests_only(r, u):
    """In tests only a real key counts."""
    for n, row in enumerate(u.lines, 1):
        if KEYLIKE.search(row):
            r.hit("GO-SEC-01", n, None, "a key")


def shown(x):
    return show(x)[:100]


# ---- programs

KNOWN_FULL = re.compile(r"^(/|[A-Za-z]:\\|\./|\.\\)")


def programs(r, u, f, p, src):
    for c in calls(f, "os/exec.Command", "os/exec.CommandContext"):
        at = 0 if c.callee.endswith("Command") else 1
        if len(c.args) <= at:
            continue
        prog = c.args[at].c
        service = re.search(r"kardianos/service|windows/svc|daemon", "\n".join(q.source[:3000] for q in u.pkg.units)) is not None or re.search(r"(?i)\b(sudo|setuid|root|systemctl)\b", src) is not None
        if isinstance(prog, str) and not KNOWN_FULL.search(prog) and service:
            r.hit("GO-CMD-04", c.line, f, prog, once=("CMD-04", prog))
        if at == 0 and (serves(f) or started(f) or service) and not re.search(r"WithTimeout|WithDeadline|time\.After|\.Kill\(\)|Timer", text(outermost(f))) and runs(c, f):
            r.hit("GO-CMD-05", c.line, f, shown(c))
        for i, a in enumerate(c.args[at + 1:]):
            s = a.c if isinstance(a.c, str) else ""
            n = show(plain(a))
            y = plain(a)
            y = plain(y.r) if y.k == "Binary" and y.op == "+" else y
            name = y.name if y.k in ("Name", "Sel") else ""
            if name and re.search(r"(?i)(passw(or)?d|passwd|pwd|secret|api_?key|token|passphrase|psk)$", name) and a.c is None:
                r.hit("GO-CMD-07", c.line, f, f"{prog if isinstance(prog, str) else show(c.args[at])} ... {n[:60]}")
            elif re.search(r"(?i)(--?(password|token|secret)=)[^\s$%{]{4,}$", s):
                r.hit("GO-CMD-07", c.line, f, s.split("=")[0])
            del i
    for s in nodes(f, "ExprS", "Assign"):
        c = plain(s.x) if s.k == "ExprS" else plain(s.rhs[0]) if len(s.rhs) == 1 and plain(s.lhs[-1]).k == "Name" and plain(s.lhs[-1]).name == "_" else None
        if c is not None and c.k == "Call" and c.callee in ("os/exec.Cmd.Run", "os/exec.Cmd.Output", "os/exec.Cmd.CombinedOutput", "os/exec.Cmd.Start"):
            r.hit("GO-CMD-06", s.line, f, shown(c))
    ws = calls(f, "os/exec.Cmd.Wait", "os/exec.Cmd.Run")
    pipes = calls(f, "os/exec.Cmd.StdoutPipe", "os/exec.Cmd.StderrPipe")
    if ws and pipes:
        for c in pipes:
            s, _ = statement(c)
            x = plain(s.lhs[0]) if s is not None and s.k == "Assign" else None
            w = next((q for q in ws if q.recv is not None and show(q.recv) == show(c.recv)), None)
            if w is None or x is None or x.k != "Name" or x.var is None:
                continue
            if w.callee.endswith(".Run"):
                r.hit("GO-CMD-08", w.line, f, f"Run with {show(c)}; Run waits before anybody reads")
                continue
            reads = [n for g in [f, *f.inner] for n in nodes(g, "Name") if n.var is x.var and n.line != s.line]
            late = [n for n in reads if n.line > w.line and n.home is f]
            if late and not [n for n in reads if n.line < w.line]:
                r.hit("GO-CMD-08", w.line, f, f"{x.name} is read only behind Wait")
    for c in calls(f, "os/exec.Cmd.Start"):
        what = plain(c.recv)
        if what is None or what.k != "Name" or what.var is None or what.var.func is not f:
            continue
        whole = text(outermost(f))
        if not re.search(r"\b" + re.escape(what.name) + r"\.(Wait|Process\.(Wait|Release))\(", whole) and not kept(f, what.var, c):
            r.hit("GO-CMD-09", c.line, f, shown(c))


def runs(c, f):
    """The command is run here, and not only built."""
    s, _ = statement(c)
    if s is None:
        return False
    if s.k == "Assign":
        x = plain(s.lhs[0])
        return plain(s.rhs[0]) is not c or x.k == "Name" and re.search(r"\b" + re.escape(x.name) + r"\.(Run|Output|CombinedOutput|Wait)\(", text(f)) is not None
    return s.k in ("ExprS", "If") or s.k == "Return" and plain(s.values[0]) is not c


def kept(f, v, c):
    for n in below(f.body):
        if n.k == "Name" and n.var is v and n.up is not None:
            q = n.up
            while q is not None and q.k in ("Unary", "Paren"):
                q = q.up
            if q is not None and (q.k in ("Return", "CompositeLit", "Send") or q.k == "Assign" and any(uses(y, v) for y in q.rhs) or q.k == "Call" and q is not c and any(uses(a, v) for a in q.args)):
                return True
    return False


# ---- files

def files(r, u, f, p, src):
    for c in nodes(f, "Call"):
        n = c.callee
        if n in ("os.WriteFile", "io/ioutil.WriteFile", "os.OpenFile", "os.Mkdir", "os.MkdirAll", "os.Chmod", "os.File.Chmod"):
            a = c.args[-1] if c.args else None
            v = plain(a).c if a is not None else None
            if isinstance(v, int) and not isinstance(v, bool):
                lit = plain(a)
                if lit.k == "Lit" and re.fullmatch(r"[1-7][0-7]{2}", lit.text):
                    r.hit("GO-FIL-06", c.line, f, f"{lit.text} is 0{v:o}")
                    continue
                folder = "Mkdir" in n
                first = show(c.args[0]) if n != "os.File.Chmod" else show(c.recv)
                secret = re.search(r"(?i)secret|passw|private|credential|token|\.key\b|\bkey_?(file|path)|\.pem\b|id_rsa|htpasswd|shadow", first + (str(c.args[0].c) if c.args and isinstance(c.args[0].c, str) else ""))
                if v & 0o002 and not (folder and v & 0o1000) and not (n == "os.OpenFile" and len(c.args) > 1 and not re.search(r"O_CREATE", show(c.args[1]))):
                    r.hit("GO-FIL-05", c.line, f, f"0{v:o}: everybody can write")
                elif secret and v & 0o044 and not re.search(r"(?i)public|\.pub\b|cert", first) and not (n == "os.OpenFile" and len(c.args) > 1 and not re.search(r"O_CREATE", show(c.args[1]))):
                    r.hit("GO-FIL-05", c.line, f, f"0{v:o}: everybody can read {first[:40]}")
        if n in ("os.WriteFile", "io/ioutil.WriteFile", "os.Create") and c.args:
            a = plain(c.args[0])
            words = show(a) + " " + " ".join(str(q.c) for q in below(a) if isinstance(q.c, str))
            if re.search(r"(?i)config|settings|recipe|\bstate\b|state_?file|checkpoint|calibrat|setpoint|\.(ya?ml|toml|json|ini|conf|db)\b", words) and not re.search(r"(?i)te?mp|\.new|\.bak|backup|out(put)?|export|dump|report|example|sample|log", words) and not re.search(r"os\.Rename|(?i:atomic|renameio)", text(outermost(f))) and not is_example(u.path) and not re.search(r"(?i)generate|export|init|scaffold|example|create_?default|dump", f.name) and u.package != "main":
                r.hit("GO-FIL-09", c.line, f, shown(c))
        if n == "os.OpenFile" and len(c.args) > 1:
            fl = show(c.args[1])
            if re.search(r"O_(WRONLY|RDWR)", fl) and "O_CREATE" in fl and not re.search(r"O_(TRUNC|APPEND|EXCL)", fl) and re.search(r"\.Write(String)?\(|io\.Copy|Encode\(|Fprint", src) and not re.search(r"\.Truncate\(|Seek\(|WriteAt|ReadAt|flock|Flock|lock|Lock", src):
                r.hit("GO-FIL-14", c.line, f, shown(c))
        if n in ("strings.HasPrefix",) and len(c.args) == 2 and re.search(r"(?i)(dir|root|base|folder|path|prefix)$", show(plain(c.args[1]))) and (re.search(r"(?i)path|file|full|target|dest|name|abs|clean", show(c.args[0])) or plain(c.args[0]).k == "Name" and plain(c.args[0]).var is not None and plain(c.args[0]).var.init is not None and "filepath." in show(plain(c.args[0]).var.init)) and re.search(r"filepath\.(Clean|Join|Abs)", src) and re.search(r"\bos\.|ServeFile|Open\(", src):
            b = plain(c.args[1])
            whole = src
            if b.k in ("Name", "Sel") and not re.search(re.escape(show(b)) + r"\s*(\+=|=[^=\n]*\+)\s*(string\()?(\"/\"|os\.PathSep|filepath\.Sep|\"\\\\)", whole) and "Separator" not in whole:
                r.hit("GO-FIL-07", c.line, f, shown(c))
        if n in ("net/http.FileServer", "net/http.FileServerFS") and c.args:
            a = show(c.args[0])
            v = next((q.c for q in below(c.args[0]) if isinstance(q.c, str)), None)
            if v in ("/", ".", "./", "") and "http.Dir" in a and not is_example(u.path):
                r.hit("GO-FIL-12", c.line, f, a)
        if n in ("path.Join", "path.Base", "path.Dir", "path.Clean", "path.Ext"):
            up = c.up
            if up is not None and up.k == "Call" and re.match(r"(os\.(Open|Create|ReadFile|WriteFile|OpenFile|Stat|Remove|MkdirAll|Mkdir|ReadDir)|io/ioutil\.\w+)$", up.callee):
                r.hit("GO-FIL-15", c.line, f, shown(up))
        if n in ("os.Create", "os.WriteFile", "io/ioutil.WriteFile", "os.OpenFile", "os.MkdirAll", "os.Mkdir") and c.args:
            v = next((q.c for q in below(c.args[0]) if isinstance(q.c, str)), None)
            if isinstance(v, str) and re.match(r"/(var/)?tmp/[^%]+$", v) and not (n == "os.OpenFile" and re.search("O_EXCL", show(c.args[1]))) or show(plain(c.args[0])).startswith(("os.TempDir() +", "filepath.Join(os.TempDir(), \"")) and not re.search(r"(?i)rand|uuid|pid", show(c.args[0])):
                r.hit("GO-FIL-04", c.line, f, shown(c))
    for s in nodes(f, "If"):
        c = s.init and s.init.k == "Assign" and plain(s.init.rhs[0])
        if not c or c.k != "Call" or c.callee not in ("os.Stat", "os.Lstat") or not c.args:
            continue
        what = show(plain(c.args[0]))
        cond = show(s.cond)
        if re.search(r"IsNotExist|ErrNotExist", cond) and not cond.startswith("!"):
            for q in below(s.then):
                if q.k == "Call" and q.callee in ("os.Create", "os.WriteFile", "io/ioutil.WriteFile") and q.args and show(plain(q.args[0])) == what:
                    r.hit("GO-FIL-08", q.line, f, f"{what} was looked at in line {s.line}")
                    break
    del p


# ---- databases

DB = re.compile(r"^(database/sql|github\.com/jmoiron/sqlx|github\.com/jackc/pgx(/pgxpool)?)\.(\w+)\.(\w+)$")


def databases(r, u, f, p, src):
    for c in nodes(f, "Call"):
        n = c.callee
        m = DB.match(n)
        if m:
            q = next((a.c for a in c.args[:2] if isinstance(a.c, str)), None)
            if q is None:
                q = next((lit.c for a in c.args[:2] for lit in below(a, False) if isinstance(lit.c, str)), "")
            if m[4] in ("Query", "QueryContext", "Queryx") and re.match(r"(?is)\s*(insert|update|delete|create|drop|alter|replace)\b", q or "") and not re.search(r"(?i)\breturning\b|\boutput\b", q):
                r.hit("GO-SQL-04", c.line, f, q.strip()[:60])
            if re.match(r"(?is)\s*(delete\s+from\s+\S+|update\s+\S+\s+set\s+.*)\s*;?\s*$", q or "") and not re.search(r"(?i)\bwhere\b", q) and re.search(r"(?i)^\s*(delete|update)", q) and any(a.c == q for a in c.args[:2]):
                r.hit("GO-SQL-09", c.line, f, q.strip()[:60])
            if m[1] == "database/sql" and m[3] in ("DB", "Tx", "Conn", "Stmt") and m[4] in ("Query", "QueryRow", "Exec", "Prepare", "Begin", "Ping") and (serves(f) or any(str(v.t) == "context.Context" and v.name not in ("_", "") for v in outermost(f).params)):
                r.hit("GO-SQL-10", c.line, f, shown(c), once=("SQL-10", f.scope))
        if n in ("database/sql.Row.Scan", "github.com/jackc/pgx.Row.Scan") and c.recv is not None:
            q = next((lit.c for lit in below(c.recv, False) if isinstance(lit.c, str)), "")
            if re.match(r"(?is)\s*select\s+(max|min|sum|avg)\s*\(", q) and not re.search(r"(?i)coalesce|ifnull|isnull|group\s+by", q) and c.args and plain(c.args[0]).k == "Unary" and basic_name(plain(c.args[0]).x.t, p):
                r.hit("GO-SQL-07", c.line, f, f"{q.strip()[:60]} gives NULL for an empty table")
        if n in ("database/sql.Open", "github.com/jmoiron/sqlx.Open", "github.com/jmoiron/sqlx.Connect"):
            if serves(f):
                r.hit("GO-SQL-06", c.line, f, "opened for each request")
            elif not is_example(u.path) and not any(re.search(r"SetMaxOpenConns|SetConnMaxLifetime", q.source) for q in u.pkg.units) and u.package != "main" and not re.search(r"sqlite", "\n".join(q.source for q in u.pkg.units)):
                r.hit("GO-SQL-06", c.line, f, "no SetMaxOpenConns")
        if n == "database/sql.Row.Scan" or n == "github.com/jackc/pgx.Row.Scan":
            s = inside(c, "If", "Assign", "Return")
            body = text(f)
            if s is not None and s.k == "Return" and False:
                continue
            if serves(f) and not re.search(r"ErrNoRows", "\n".join(q.source for q in [u])):
                r.hit("GO-SQL-05", c.line, f, shown(c))
            del body
    for x in nodes(f, "Lit"):
        dsn(r, u, f, x)
    for x in nodes(f, "CompositeLit"):
        for k, v in x.items:
            if k is not None and k.k == "Name" and k.name == "AllowGlobalUpdate" and v.c is True:
                r.hit("GO-SQL-09", v.line, f, "AllowGlobalUpdate: true")
    if any(c.callee.endswith((".QueryRow", ".QueryRowContext", ".Get", ".GetContext")) and DB.match(c.callee) for c in nodes(f, "Call")) and not re.search(r"\.Begin(Tx|x)?\(|FOR UPDATE|(?i:\bversion\s*=\s*)|\btx\b|\.Lock\(\)", text(outermost(f))) and not re.search(r"\btx\b", src):
        again(r, f)
    del p


def again(r, f):
    """A number is read, changed here, and written back."""
    got = {}
    for c in nodes(f, "Call"):
        if c.callee.endswith("sql.Row.Scan"):
            for a in c.args:
                a = plain(a)
                if a.k == "Unary" and a.op == "&" and plain(a.x).k == "Name":
                    got[plain(a.x).var] = c
    if not got:
        return
    for s in nodes(f, "Assign", "IncDec"):
        for x in (s.lhs if s.k == "Assign" else [s.x]):
            x = plain(x)
            if x.k == "Name" and x.var in got and (s.k == "IncDec" or s.op in ("+=", "-=") or any(uses(y, x.var) for y in s.rhs)):
                w = next((c for c in nodes(f, "Call") if c.line > s.line and re.search(r"\.Exec(Context)?$", c.callee) and any(uses(a, x.var) for a in c.args)), None)
                if w is not None:
                    r.hit("GO-SQL-11", w.line, f, f"{x.name} was read in line {got[x.var].line}")
                    return
    for w in nodes(f, "Call"):
        if re.search(r"\.Exec(Context)?$", w.callee):
            for a in w.args:
                y = plain(a)
                if y.k == "Binary" and y.op in ("+", "-") and plain(y.l).k == "Name" and plain(y.l).var in got and got[plain(y.l).var].line < w.line:
                    r.hit("GO-SQL-11", w.line, f, f"{show(y)} was read in line {got[plain(y.l).var].line}")
                    return


def dsn(r, u, f, x):
    v = x.c
    if not isinstance(v, str) or len(v) < 8:
        return
    if re.search(r"sslmode=(disable|allow|prefer|require)\b|tls=(skip-verify|false|preferred)\b|(?i:encrypt=(disable|false))|TrustServerCertificate=true", v) and not re.search(r"@?(localhost|127\.0\.0\.1|\[::1\])|host=(localhost|127\.|/)", v) and not is_example(u.path):
        r.hit("GO-SQL-08", x.line, f, re.search(r"\w+=(disable|allow|prefer\w*|require|skip-verify|false|true)", v, re.I)[0])


# ---- web

def web(r, u, f, p, src):
    h = handler(f)
    o = outermost(f)
    for c in nodes(f, "Call"):
        n = c.callee
        if n in ("net/http.ListenAndServe", "net/http.ListenAndServeTLS", "net/http.Serve", "net/http.ServeTLS"):
            r.hit("GO-WEB-01", c.line, f, f"{shown(c)} has no time limits")
            if len(c.args) > 1 and is_nil(c.args[-1]) and not is_example(u.path):
                r.hit("GO-WEB-18", c.line, f, "", once="WEB-18")
            s, _ = statement(c)
            if s is not None and s.k == "ExprS" and plain(s.x) is c or s is not None and s.k == "Go":
                r.hit("GO-WEB-17", c.line, f, "its error is not seen")
        if n in ("net/http.Server.ListenAndServe", "net/http.Server.ListenAndServeTLS", "net/http.Server.Serve"):
            s, _ = statement(c)
            if s is not None and (s.k == "ExprS" and plain(s.x) is c or s.k == "Go" and plain(s.call) is c):
                r.hit("GO-WEB-17", c.line, f, "its error is not seen")
        if n == "net/http.Server.Close" and not re.search(r"\.Shutdown\(", "\n".join(q.source for q in u.pkg.units)) and re.search(r"(?i)stop|close|shutdown", f.name):
            r.hit("GO-WEB-17", c.line, f, f"{shown(c)} cuts off running requests")
        if n.endswith("gin-gonic/gin.SetMode") and c.args and "DebugMode" in show(c.args[0]) and inside(c, "If", "Case") is None or n.endswith("Engine.SetTrustedProxies") and c.args and re.search(r"0\.0\.0\.0/0", show(c.args[0])):
            r.hit("GO-WEB-14", c.line, f, shown(c))
        if n in ("net/http.Header.Set", "net/http.Header.Add") and len(c.args) == 2 and isinstance(c.args[0].c, str) and c.args[0].c.lower() == "access-control-allow-origin":
            v = plain(c.args[1])
            if v.c == "*":
                if re.search(r"(?i)access-control-allow-credentials", src):
                    r.hit("GO-WEB-04", c.line, f, "* together with cookies")
                elif not is_example(u.path):
                    r.hit("GO-WEB-04", c.line, f, "*")
            elif v.c is None and re.search(r"(?i)origin", show(v)) and not re.search(r"(?i)allowed|whitelist|trusted|is_?valid|check|contains|match|==", src):
                r.hit("GO-WEB-04", c.line, f, "the Origin of the caller is sent back")
        if n in ("net/http.Header.Get", "github.com/gin-gonic/gin.Context.GetHeader") and c.args and isinstance(c.args[0].c, str):
            k = c.args[0].c.lower()
            if k in ("x-forwarded-for", "x-real-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip", "forwarded") and not re.search(r"(?i)trusted|proxy|proxies", src + o.name):
                r.hit("GO-WEB-11", c.line, f, c.args[0].c)
            elif re.fullmatch(r"x-((auth|remote|plant|app|current)-)?(is-)?(user|role|admin|userid|username|group|tenant|permission|operator)(-?(id|name|role|group))?s?|remote-user", k) and not re.search(r"(?i)proxy|trusted|gateway", src + u.path):
                r.hit("GO-ACC-07", c.line, f, c.args[0].c)
        if n == "net/http.SetCookie" or n.endswith("gin.Context.SetCookie") and False:
            pass
        if n.endswith("gin-gonic/gin.Context.SetCookie") and len(c.args) == 7 and (c.args[5].c is False or c.args[6].c is False):
            r.hit("GO-WEB-06", c.line, f, "Secure" if c.args[5].c is False else "HttpOnly")
        if h and n in ("net/http.Error", "net/http.ResponseWriter.Write", "fmt.Fprintf", "fmt.Fprintln", "fmt.Fprint", "io.WriteString") or h and re.search(r"gin\.Context\.(JSON|String|AbortWithStatusJSON)$|echo\.Context\.(JSON|String)$", n):
            leaks(r, f, c, n)
    for x in nodes(f, "CompositeLit"):
        t = tname(x.t)
        fields = {k.name: v for k, v in x.items if k is not None and k.k == "Name"}
        if t == "net/http.Server" and x.items is not None and not is_test(u.path):
            if not {"ReadTimeout", "ReadHeaderTimeout"} & set(fields) and not re.search(r"\.Read(Header)?Timeout\s*=", "\n".join(q.source for q in u.pkg.units)):
                r.hit("GO-WEB-01", x.line, f, "neither ReadTimeout nor ReadHeaderTimeout")
        if t == "net/http.Cookie":
            miss = [k for k in ("Secure", "HttpOnly", "SameSite") if k not in fields or fields[k].c is False]
            gone = "MaxAge" in fields and isinstance(fields["MaxAge"].c, int) and fields["MaxAge"].c < 0
            if (miss and len(miss) > 1 or "Secure" in miss or "HttpOnly" in miss) and h_in_chain(f) and not gone and not re.search(r"\.(Secure|HttpOnly|SameSite)\s*=", src):
                r.hit("GO-WEB-06", x.line, f, ", ".join(miss))
        if t.endswith("websocket.Upgrader") and "CheckOrigin" in fields and says_yes(fields["CheckOrigin"]):
            r.hit("GO-WEB-13", x.line, f, "CheckOrigin always says yes")
        if t.endswith("websocket.AcceptOptions") and "InsecureSkipVerify" in fields and fields["InsecureSkipVerify"].c is True:
            r.hit("GO-WEB-13", x.line, f, "InsecureSkipVerify")
        if t.endswith("cors.Options") or t.endswith("cors.Config"):
            star = any(isinstance(q.c, str) and q.c == "*" for k, v in x.items if k is not None and k.k == "Name" and re.search(r"Origins?$", k.name) for q in below(v)) or getattr(fields.get("AllowAllOrigins"), "c", None) is True
            if star and getattr(fields.get("AllowCredentials"), "c", None) is True:
                r.hit("GO-WEB-04", x.line, f, "* together with cookies")
    for s in nodes(f, "Assign"):
        for x, y in zip(s.lhs, s.rhs):
            if plain(x).k == "Sel" and plain(x).name == "CheckOrigin" and says_yes(y):
                r.hit("GO-WEB-13", s.line, f, "CheckOrigin always says yes")
    if h:
        going_on(r, f)
        late_header(r, f)
        methods(r, u, f, p, src)
        framework(r, f)
    del p


def h_in_chain(f):
    return serves(f) or handler(f) or any(tname(v.t) == "net/http.ResponseWriter" for v in f.params) or re.search(r"(?i)cookie|session|login", f.name) is not None


def says_yes(x):
    x = plain(x)
    if x.k == "FuncLit":
        rs = [n for n in below(x.body) if n.k == "Return"]
        return bool(rs) and all(len(n.values) == 1 and n.values[0].c is True for n in rs)
    return False


def leaks(r, f, c, n):
    at = c.args[1:] if n in ("net/http.Error", "fmt.Fprintf", "fmt.Fprintln", "fmt.Fprint", "io.WriteString") or "Context" in n else c.args
    if n.startswith(("fmt.", "io.")) and tname(c.args[0].t) != "net/http.ResponseWriter":
        return
    code = show(c.args[-1]) if n == "net/http.Error" and c.args else show(c.args[0]) if "Context" in n and c.args else ""
    for a in at:
        for q in below(a, False):
            if q.k == "Call" and q.callee == "runtime/debug.Stack":
                r.hit("GO-LOG-04", c.line, f, shown(c))
                return
            if q.k == "Call" and q.callee == "error.Error" and re.search(r"(?i)InternalServerError|\b500\b", code):
                r.hit("GO-WEB-12", c.line, f, shown(c))
                return
        if n.startswith("fmt.") and is_error(a.t) and re.search(r"(?i)sql|os\.|query|exec", text(f)):
            r.hit("GO-WEB-12", c.line, f, shown(c))
            return


ANSWERS = re.compile(r"^(net/http\.(Error|Redirect|NotFound)|github\.com/gin-gonic/gin\.Context\.(Abort\w*|Redirect))$")


def going_on(r, f):
    """After the refusal the function does more than it should."""
    for s in nodes(f, "If"):
        if not s.then.body:
            continue
        last = s.then.body[-1]
        c = plain(last.x) if last.k == "ExprS" else None
        if c is None or c.k != "Call" or not ANSWERS.match(c.callee) or s.els is not None:
            continue
        rest = after(s)
        st = s
        while not rest and getattr(st, "up", None) is not None and st.up.k == "Block" and st.up.up is not None and st.up.up.k == "If" and st.up.up.els is None:
            st = st.up.up
            rest = after(st)
        if any(n.k in ("Call", "Send") for t in rest for n in below(t)) and not (rest[0].k == "Return" and not rest[0].values):
            r.hit("GO-WEB-07", c.line, f, f"{shown(c)}, and line {rest[0].line} goes on")


def late_header(r, f):
    body = f.body.body
    first = None
    for t in body:
        for n in below(t, False):
            if n.k != "Call":
                continue
            if inside(n, "If", "Switch", "For", "Range", "Select") is not None and t.k in ("If", "Switch", "For", "Range", "Select") and first is None:
                continue
            writes = n.callee in ("net/http.ResponseWriter.Write", "net/http.ResponseWriter.WriteHeader") or n.callee in ("fmt.Fprintf", "fmt.Fprint", "fmt.Fprintln", "io.WriteString") and n.args and tname(n.args[0].t) == "net/http.ResponseWriter"
            if first is None and writes and t.k == "ExprS":
                first = n
            elif first is not None and t.k == "ExprS":
                head = n.callee == "net/http.ResponseWriter.WriteHeader" or n.callee in ("net/http.Header.Set", "net/http.Header.Add") and re.search(r"\.Header\(\)", show(n.fn)) and not re.search(r"(?i)trailer", show(n))
                if head and tname(getattr(plain(n.recv), "t", None)) != "net/http.Request" and "http.Request" not in show(n.recv):
                    r.hit("GO-WEB-08", n.line, f, f"{shown(n)} after {shown(first)[:40]} in line {first.line}")
                    return


def routes(p):
    """name of a handler -> how its route is written."""
    got = p.cache.get("routes")
    if got is None:
        got = p.cache["routes"] = {}
        for u in p.units:
            if is_test(u.path):
                continue
            for f in u.funcs:
                if f.body is None:
                    continue
                for c in nodes(f, "Call"):
                    if re.search(r"(HandleFunc|Handle|Get|Post|Put|Delete|Patch|GET|POST|PUT|DELETE|PATCH|Any|Method|MethodFunc)$", c.fn.name if c.fn.k in ("Sel", "Name") else "") and len(c.args) >= 2:
                        line = "\n".join(u.lines[c.line - 1:max(c.line, getattr(c, "end", c.line))])
                        for a in c.args[1:]:
                            for q in below(a, False):
                                if q.k in ("Name", "Sel") and isinstance(q.var and q.var.to or getattr(q, "to", None) or q.member and q.member[0] == "method" and q.member[1], Func):
                                    g = q.var.to if q.var is not None and isinstance(q.var.to, Func) else q.to if isinstance(getattr(q, "to", None), Func) else q.member[1]
                                    got.setdefault(g, []).append((c, line))
                                elif q.k == "FuncLit":
                                    got.setdefault(q.func, []).append((c, line))
    return got


def methods(r, u, f, p, src):
    """A handler that changes something, by its name and what it does."""
    rs = routes(p).get(f, [])
    if not rs or p.settings.get("guarded") and False:
        return
    c, line = rs[0]
    name = f.name if f.outer is None else ""
    path = next((a.c for a in c.args if isinstance(a.c, str)), "")
    word = path.rstrip("/").split("/")[-1] if path else ""
    acts = next((q for q in everything(f, "Call") if re.search(r"(\.Exec(Context)?|os\.(Remove|RemoveAll|WriteFile|Rename)|os/exec\.Cmd\.(Run|Output|CombinedOutput|Start)|gorm\.DB\.(Create|Save|Delete|Update\w*))$", q.callee)), None)
    if not acts or not (CHANGES.search(name) or CHANGES.search(word)):
        return
    if re.search(r"\"GET /|\.(GET|Get)\(|MethodGet", line):
        r.hit("GO-WEB-05", acts.line, f, f"{path or name} is a GET, and it runs {shown(acts)}")
    verb = re.search(r"(?i)\"?(POST|PUT|DELETE|PATCH)\b|\.Methods\(", line + path) or re.search(r"(?i)\.(post|put|delete|patch)\(", line)
    asks = re.search(r"\.Method\b", src)
    if not verb and not asks and not re.search(r"\"GET /|\.(GET|Get)\(", line):
        r.hit("GO-WEB-16", acts.line, f, f"{path or name} is answered for every method")
    whole = "\n".join(q.source for q in u.pkg.units if not q.is_test)
    if not WHO.search(src) and not p.settings.get("guarded") and not re.search(r"(?i)\w*(auth|login|protect|secure|require|permission|admin)\w*\(", line) and not re.search(r"(?i)\.Use\([^\n]*(auth|login|jwt|session|acl|permission)|(auth|login|jwt|session)\w*(middleware|handler)|middleware\w*(auth|login)|basicauth\w*\([^)]", whole) and not is_example(u.path):
        r.hit("GO-ACC-01", acts.line, f, f"{path or name}: {shown(acts)}")


def framework(r, f):
    """gin.Context, fiber and fasthttp use their memory again after the handler."""
    v = next((v for v in f.params if v.t is not None and tname(v.t) in ("github.com/gin-gonic/gin.Context", "github.com/gofiber/fiber.Ctx", "github.com/valyala/fasthttp.RequestCtx")), None)
    if v is None:
        return
    for g in f.inner:
        if started(g) and any(n.k == "Name" and n.var is v for n in below(g.body)):
            r.hit("GO-WEB-15", g.line, f, f"{v.name} in a goroutine")
            return


# ---- access

def access(r, u, f, p, src):
    for b in nodes(f, "Binary"):
        if b.op not in ("==", "!="):
            continue
        for x, y in ((b.l, b.r), (b.r, b.l)):
            n = last(x)
            if re.search(r"(?i)(passw(or)?d|passwd|secret|token|api_?key|signature|\bsig|hmac|\bmac|digest|csrf)$", n) and not re.search(r"(?i)type|kind|mode|name|len|scheme|state|status|index|count", n) and basic_name(x.t, p) in ("string", "") and not is_nil(y):
                if y.c in ("",) or isinstance(y.c, str) and not real_secret(n, y.c) and len(y.c) < 4:
                    break
                if isinstance(y.c, str):
                    if real_secret(n, y.c) and SECRETWORD.search(n) and not re.search(r"token\.|\btok\b", show(x)):
                        r.hit("GO-ACC-03", b.line, f, n)
                    break
                other = last(y)
                if u.package in ("parser", "ast", "lexer", "scanner", "token") or re.search(r"(?i)confirm|repeat|again|old|new|prev|next|last|changed|dirty|len\(|EOF|ILLEGAL", show(b)) or re.search(r"(?i)token", n) and re.search(r"(?i)\btoken\.[A-Z]", show(b)):
                    break
                if serves(f) or re.search(r"(?i)auth|login|check|verify|valid|compare|callback|password", f.name) or re.search(r"(?i)expected|stored|config|cfg|want|valid", other + show(y)):
                    r.hit("GO-ACC-02", b.line, f, show(b))
                break
    for c in nodes(f, "Call"):
        n = c.callee
        if n in ("bytes.Equal", "strings.EqualFold", "strings.Compare", "reflect.DeepEqual", "bytes.Compare") and len(c.args) == 2 and any(re.search(r"(?i)(passw(or)?d|secret|token|signature|\bsig|hmac|\bmac|tag)$", last(a)) for a in c.args) and not re.search(r"(?i)hardware|addr|\bmac_?addr", show(c) + f.name):
            if (any(re.search(r"(?i)hmac|mac\b|sig|passw", last(a)) for a in c.args) or serves(f) or re.search(r"(?i)auth|login|check|verify|valid|compare", f.name) or re.search(r"(?i)expected|stored|config|want", show(c))) and any(re.search(r"(?i)hmac|mac\b|sig|passw|secret|token", last(a)) for a in c.args) and not any(isinstance(a.c, str) for a in c.args) and not re.search(r"(?i)\bhw|ether|lladdr", src):
                r.hit("GO-ACC-02", c.line, f, shown(c))
        if re.search(r"(golang-jwt/jwt|dgrijalva/jwt-go)(/v\d)?\.(Parser\.)?ParseUnverified$", n) and not re.search(r"\.(Parse|ParseWithClaims)\(", src):
            r.hit("GO-ACC-04", c.line, f, shown(c))
        if re.search(r"(golang-jwt/jwt|dgrijalva/jwt-go)(/v\d)?\.(Parser\.)?(Parse|ParseWithClaims)$", n) and not re.search(r"WithValidMethods|ValidMethods|\.Method\b|\bAlg\(\)|SigningMethod", "\n".join(u.lines[c.line - 1:getattr(c, "end", c.line)]) + src):
            r.hit("GO-ACC-04", c.line, f, "nobody asks for the method")
        if re.search(r"(golang-jwt/jwt|dgrijalva/jwt-go)(/v\d)?\.NewWithClaims$", n) and len(c.args) > 1 and not re.search(r"\"exp\"|Expires|\bExp\b", src + "\n".join(u.lines)):
            r.hit("GO-ACC-05", c.line, f, "no end in the claims")
        if re.search(r"(golang-jwt/jwt|dgrijalva/jwt-go)(/v\d)?\.WithoutClaimsValidation$", n):
            r.hit("GO-ACC-05", c.line, f, shown(c))
        if n in ("net/http.Request.URL.Path",):
            pass
    for s in nodes(f, "Assign"):
        for x, y in zip(s.lhs, s.rhs):
            if plain(x).k == "Sel" and plain(x).name == "SkipClaimsValidation" and y.c is True:
                r.hit("GO-ACC-05", s.line, f, show(x))
        if len(s.lhs) >= 1 and any(re.search(r"(?i)(session|sess|token|sid|otp|nonce|secret|api_?key)(id|_id|key|num\w*)?$", last(x)) for x in s.lhs):
            for y in s.rhs:
                y = plain(y)
                if y.k == "Call" and not re.match(r"(fmt\.Sprint|strconv\.|conversion$|math/rand|time\.|encoding/|crypto/(md5|sha)|strings\.)", y.callee):
                    continue
                weak = next((q for q in below(y, False) if q.k == "Call" and (re.match(r"math/rand(/v2)?\.", q.callee) or q.callee in ("time.Time.UnixNano", "time.Time.Unix"))), None)
                if weak is not None and not re.search(r"(?i)expir|time|age|ttl", " ".join(last(x) for x in s.lhs)):
                    r.hit("GO-ACC-06", s.line, f, f"{show(s.lhs[0])} from {show(weak)[:60]}")
    paths(r, f, src)
    failing(r, f)
    keys(r, u, f)
    if handler(f) and re.search(r"(?i)login|signin|authenticate", f.name) and re.search(r"StatusUnauthorized|\b401\b", src) and not re.search(r"(?i)log|audit|slog|record|event|metric", re.sub(r"(?i)login|logic", "", src)):
        s = next((c for c in nodes(f, "Call") if re.search(r"StatusUnauthorized|\b401\b", show(c))), None)
        if s is not None:
            r.hit("GO-LOG-03", s.line, f, shown(s))


def last(x):
    x = plain(x)
    if x.k == "Star":
        return last(x.x)
    if x.k in ("Name", "Sel"):
        return x.name
    if x.k == "Call" and x.callee == "conversion" and x.args:
        return last(x.args[0])
    if x.k == "Call" and x.callee in ("net/http.Header.Get", "net/http.Request.FormValue", "net/url.Values.Get", "os.Getenv") and x.args and isinstance(x.args[0].c, str):
        return x.args[0].c.replace("-", "_")
    return ""


def paths(r, f, src):
    if not handler(f) and not re.search(r"http\.Handler", show(f.type) if f.type is not None else ""):
        return
    for s in nodes(f, "If"):
        for c in below(s.cond, False):
            if c.k == "Call" and c.callee == "strings.HasPrefix" and len(c.args) == 2 and re.search(r"\.(URL\.Path|RequestURI)$", show(c.args[0])) and isinstance(c.args[1].c, str) and (re.search(r"(?i)auth|session|login|unauthorized|forbidden|admin", show(s.cond).replace(show(c), "") + "\n".join(f.unit.lines[s.line:s.then.end])) and re.search(r"(?i)unauthorized|forbidden|401|403|auth", src)):
                if "path.Clean" not in src:
                    r.hit("GO-ACC-10", c.line, f, shown(c))
                    return


CHECK = re.compile(r"(?i)(check|verify|validate|require|is|has|authenticate|authorize)\w*(auth\w*|perm\w*|role|access|token|login|password|admin|signature|session)|^(authenticate|authorize|login|verify)$")


def failing(r, f):
    """An error of a check for rights is only written down."""
    for s in nodes(f, "If"):
        v, bad = error_test(s.cond)
        if v is None or not bad or ends_way(s.then) or s.els is not None:
            continue
        made = s.init
        if made is None:
            st, body = statement(s)
            i = body.index(st) if st in body else 0
            made = body[i - 1] if i else None
        c = plain(made.rhs[0]) if made is not None and made.k == "Assign" and len(made.rhs) == 1 else None
        if c is not None and c.k == "Call" and CHECK.search(show(c.fn).split(".")[-1]) and any(plain(x).k == "Name" and plain(x).var is v for x in made.lhs) and s.then.body and after(s):
            assigned = any(q.k in ("Assign", "Send") for t in s.then.body for q in below(t))
            if not assigned:
                r.hit("GO-ACC-08", s.line, f, f"{shown(c)} failed, and the function goes on")


def keys(r, u, f):
    """An SSH server keeps the key in a variable of its own while the client only offers it."""
    if f.node.k != "FuncLit":
        return
    up = f.node.up
    where = None
    q = up
    if q is not None and q.k == "CompositeLit":
        where = next((k.name for k, v in q.items if plain(v) is f.node and k is not None and k.k == "Name"), None)
    elif q is not None and q.k == "Assign" and plain(q.lhs[0]).k == "Sel":
        where = plain(q.lhs[0]).name
    if where != "PublicKeyCallback":
        return
    for s in nodes(f, "Assign"):
        for x in s.lhs:
            x = plain(x)
            root = x
            while root.k in ("Sel", "Index", "Star"):
                root = plain(root.x)
            if root.k == "Name" and root.var is not None and root.var.func is not f and s.op == "=":
                r.hit("GO-ACC-11", s.line, f, show(x))
                return
    del u


# ---- network

FRESH = {"net/http.Get", "net/http.Post", "net/http.PostForm", "net/http.Head"}
CONN = re.compile(r"^(net\.\w*Conn|crypto/tls\.Conn)$")


def network(r, u, f, p, src):
    for c in nodes(f, "Call"):
        n = c.callee
        if n in FRESH or n.startswith("net/http.Client.") and c.recv is not None and show(plain(c.recv)) in ("http.DefaultClient", "&http.DefaultClient"):
            ctx = "WithContext" in src or n.endswith(".Do") and re.search(r"NewRequestWithContext", src)
            if not ctx and not is_example(u.path):
                r.hit("GO-NET-01", c.line, f, shown(c))
        if n in ("net.Dial", "net.DialTCP", "crypto/tls.Dial") and not is_example(u.path):
            a = next((q.c for q in c.args[:1] if isinstance(q.c, str)), "tcp")
            if a.startswith("tcp") and not (len(c.args) > 1 and isinstance(c.args[1].c, str) and re.match(r"(localhost|127\.|\[::1\])", c.args[1].c)):
                r.hit("GO-NET-02", c.line, f, shown(c))
        if n in ("net.Listen", "net/http.ListenAndServe", "net.ListenPacket", "net/http.ListenAndServeTLS") and not is_example(u.path):
            a = next((q.c for q in c.args if isinstance(q.c, str) and re.match(r"^(0\.0\.0\.0|\[::\])?:\d+$", q.c)), None)
            if a and not a.endswith(":0"):
                r.hit("GO-NET-04", c.line, f, a)
        if re.match(r"google\.golang\.org/grpc(/credentials/insecure\.NewCredentials|\.WithInsecure)$", n) and not is_example(u.path) and not re.search(r"(?i)localhost|127\.0\.0\.1|unix:|bufconn|insecure\s*(:?=|\{|\))|if\s+[^\n]*(insecure|tls|secure)", src):
            r.hit("GO-NET-12", c.line, f, shown(c))
        if n == "google.golang.org/grpc.NewServer" and not is_example(u.path) and not re.search(r"Interceptor|Creds\(|interceptor", src + " ".join(show(a) for a in c.args)) and not c.spread:
            r.hit("GO-NET-13", c.line, f, shown(c))
        if n == "fmt.Sprintf" and c.args and c.args[0].c in ("%s:%d", "%s:%s", "%v:%d", "%s:%v", "%v:%v") and len(c.args) == 3:
            where = joined_to(c)
            if where or re.search(r"(?i)(host|addr|ip)\w*$", last(c.args[1])) and re.search(r"(?i)port", show(c.args[2])):
                r.hit("GO-NET-15", c.line, f, shown(c))
        for a in c.args:
            if isinstance(a.c, str) and re.match(r"(telnet|ftp|tftp)://", a.c) and not is_example(u.path):
                r.hit("GO-NET-10", c.line, f, a.c.split("?")[0][:60])
        if n in ("net.Dial", "net.DialTimeout") and len(c.args) > 1 and isinstance(c.args[1].c, str) and re.search(r":(23|21|69)$", c.args[1].c):
            r.hit("GO-NET-10", c.line, f, c.args[1].c)
        if re.search(r"jlaffaye/ftp\.Dial$|pin/tftp", n):
            r.hit("GO-NET-10", c.line, f, shown(c))
        if n == "net/http.Request.SetBasicAuth" and re.search(r"\"http://(?!localhost|127\.)", src) or n == "net/smtp.PlainAuth" and False:
            r.hit("GO-ACC-09", c.line, f, shown(c))
        if re.search(r"go-ldap/ldap(/v3)?\.DialURL$", n) and c.args and isinstance(c.args[0].c, str) and c.args[0].c.startswith("ldap://") and "StartTLS" not in src:
            r.hit("GO-ACC-09", c.line, f, c.args[0].c[:60])
        if n == "net/http.Client.Do" and re.search(r"&?http\.Client\{\}", src) and c.recv is not None and plain(c.recv).k == "Name" and plain(c.recv).var is not None and plain(c.recv).var.init is not None and show(plain(c.recv).var.init).replace(" ", "") in ("&http.Client{}", "http.Client{}") and not re.search(r"\.Timeout\s*=|WithContext|WithTimeout", src):
            r.hit("GO-NET-01", c.line, f, "http.Client without Timeout")
    limits = [c for c in nodes(f, "Call") if re.match(r"(net\.\w+|crypto/tls\.Conn)\.Set(Read)?Deadline$", c.callee)]
    for s in nodes(f, "For") if limits else ():
        got = next((c for c in below(s.body, False) if c.k == "Call" and READS.match(c.callee)), None)
        first = next((c for c in limits if c.line < s.line and inside(c, "For") is None), None)
        if got is not None and first is not None and not any(s.line <= c.line <= s.body.end for c in limits) and not re.search(r"(?i)total|whole|overall|handshake", src):
            r.hit("GO-NET-14", first.line, f, f"{shown(first)} counts for all reads of the loop in line {s.line}")
    reading(r, f, src)
    accepting(r, f, src)
    retry(r, f)
    for s in nodes(f, "For", "Range"):
        pass
    if any(c.callee in ("net.UDPConn.ReadFromUDP", "net.PacketConn.ReadFrom", "net.UDPConn.ReadFromUDPAddrPort", "net.UDPConn.ReadFrom") for c in nodes(f, "Call")):
        for b in nodes(f, "Binary"):
            if b.op in ("==", "!=") and re.search(r"(?i)\.(IP|String\(\)|Addr\(\))$|addr|remote|from|src", show(b.l)) and re.search(r"(?i)allowed|trusted|master|server|peer|expected|known", show(b.r)):
                r.hit("GO-NET-09", b.line, f, show(b))
                break
    del p


def joined_to(c):
    up = c.up
    while up is not None and up.k in ("Paren",):
        up = up.up
    return up is not None and up.k == "Call" and re.match(r"(net\.(Dial\w*|Listen\w*|Resolve\w*)|crypto/tls\.(Dial|Listen)|net/http\.ListenAndServe\w*)$", up.callee) is not None


READS = re.compile(r"^(net\.\w*Conn|crypto/tls\.Conn)\.Read$|^(io\.ReadFull|io\.ReadAtLeast|bufio\.(Reader|Scanner)\.(Read\w*|Scan|Peek))$")


def reading(r, f, src):
    """Reads from a partner in a loop, and never sets a deadline."""
    if re.search(r"Set(Read)?Deadline|WithTimeout|\.Close\(\)[^\n]*\n[^\n]*<-", text(outermost(f))) or is_example(f.unit.path):
        return
    conns = [v for g in [f, outermost(f)] for v in [*g.params, *g.locals] if v is not None and v.t is not None and CONN.match(tname(v.t))] if True else []
    got = next((c for c in nodes(f, "Call") if READS.match(c.callee)), None)
    if got is None:
        return
    direct = got.callee.startswith(("net.", "crypto/")) and "UDP" not in got.callee and "Packet" not in got.callee
    made = any(c.callee in ("bufio.NewReader", "bufio.NewScanner", "bufio.NewReaderSize") and c.args and CONN.match(tname(c.args[0].t)) for g in {f, outermost(f)} for c in nodes(g, "Call"))
    full = got.callee.startswith("io.Read") and got.args and CONN.match(tname(got.args[0].t))
    if (direct or made or full) and not re.search(r"Set(Read)?Deadline|(Read|Idle)Timeout", "\n".join(q.source for q in f.unit.pkg.units if not q.is_test)):
        r.hit("GO-NET-03", got.line, f, shown(got), once="NET-03")
    del conns, src


def accepting(r, f, src):
    for s in nodes(f, "For"):
        a = next((c for c in below(s.body, False) if c.k == "Call" and re.search(r"^net\.\w*Listener\.Accept\w*$", c.callee)), None)
        if a is None:
            continue
        for q in s.body.body:
            if q.k == "If":
                v, bad = error_test(q.cond)
                if v is not None and bad:
                    t = "\n".join(f.unit.lines[q.line - 1:q.then.end])
                    if q.then.body and q.then.body[-1].k == "Branch" and q.then.body[-1].how == "continue" and not re.search(r"(?i)Sleep|Closed|delay|backoff|wait|return|break|select", t):
                        r.hit("GO-NET-05", q.line, f, "runs without a pause when Accept fails")
                    elif any(n.k == "Call" and (n.callee.startswith("log.Fatal") or n.callee == "panic") for n in below(q.then)) and not is_example(f.unit.path):
                        r.hit("GO-NET-05", q.line, f, "one failed Accept ends the program")
        if any(n.k == "Go" for n in below(s.body, False)) and not re.search(r"(?i)LimitListener|\bsem(aphore)?\b|max_?(conn|client|session|peer)|(conn|client|session)\w*_?limit|len\(\w*\.?\w*(conns|clients|sessions|connections)\w*\)", src + "\n".join(q.source for q in f.unit.pkg.units if not q.is_test)) and not is_example(f.unit.path):
            r.hit("GO-NET-11", a.line, f, shown(a))


def retry(r, f):
    for s in nodes(f, "For"):
        if s.cond is not None and s.post is not None:
            continue
        t = "\n".join(f.unit.lines[s.line - 1:s.body.end])
        c = next((c for c in below(s.body, False) if c.k == "Call" and re.search(r"(^net\.(Dial\w*|Dialer\.Dial\w*)|\.(Connect|Reconnect|Dial\w*|Open))$", c.callee or show(c.fn))), None)
        if c is None or re.search(r"(?i)sleep|time\.After|backoff|timer|ticker|wait|delay|<-|select|retry", t):
            continue
        for q in below(s.body, False):
            if q.k == "If":
                v, bad = error_test(q.cond)
                if v is not None and bad and q.then.body and (q.then.body[-1].k == "Branch" and q.then.body[-1].how == "continue" or not ends_way(q.then) and q is s.body.body[-1]):
                    r.hit("GO-NET-08", q.line, f, f"{shown(c)} again at once")
                    return


# ---- certificates

def certificates(r, u, f, p, src):
    rows = [(x, {k.name: v for k, v in x.items if k is not None and k.k == "Name"}) for x in nodes(f, "CompositeLit") if tname(x.t) == "crypto/tls.Config"]
    sets = {}
    for s in nodes(f, "Assign"):
        for x, y in zip(s.lhs, s.rhs):
            x = plain(x)
            if x.k == "Sel" and tname(x.x.t) == "crypto/tls.Config":
                rows.append((s, {x.name: y}))
                sets[x.name] = y
            if x.k == "Sel" and x.name == "HostKeyCallback" and "InsecureIgnoreHostKey" in show(y):
                r.hit("GO-TLS-05", s.line, f, show(y))
    whole = " ".join(sets)
    for x, fs in rows:
        v = fs.get("InsecureSkipVerify")
        if v is not None and v.c is True:
            own = "VerifyConnection" in fs or "VerifyConnection" in whole
            half = "VerifyPeerCertificate" in fs or "VerifyPeerCertificate" in whole
            if half and not own:
                r.hit("GO-TLS-10", v.line, f, "only VerifyPeerCertificate checks")
            elif not own:
                r.hit("GO-TLS-01", v.line, f, "InsecureSkipVerify: true")
        for k in ("VerifyPeerCertificate", "VerifyConnection"):
            y = plain(fs[k]) if k in fs else None
            if y is not None and y.k == "FuncLit":
                rs = [n for n in below(y.body) if n.k == "Return"]
                if rs and all(len(n.values) == 1 and is_nil(n.values[0]) for n in rs):
                    r.hit("GO-TLS-03", y.line, f, f"{k} always says yes")
        v = fs.get("MinVersion")
        if v is not None and re.search(r"VersionTLS1[01]$|VersionSSL30", show(v)) or v is not None and isinstance(v.c, int) and 0 < v.c < 0x303:
            r.hit("GO-TLS-02", v.line, f, show(v))
        v = fs.get("CipherSuites")
        weak = next((q.name for q in below(v) if q.k in ("Sel", "Name") and re.search(r"^TLS_\w*(RC4|3DES|RSA_WITH|CBC_SHA$)|InsecureCipherSuites", q.name)), None) if v is not None else None
        if weak:
            r.hit("GO-TLS-04", v.line, f, weak)
        v = fs.get("ClientAuth")
        if v is not None and re.search(r"RequestClientCert$|RequireAnyClientCert$|VerifyClientCertIfGiven$", show(v)) and "VerifyPeerCertificate" not in fs and "VerifyConnection" not in fs and not re.search(r"\.Verify\(", src):
            r.hit("GO-TLS-06", v.line, f, show(v))
        v = fs.get("KeyLogWriter")
        if v is not None and not is_nil(v):
            r.hit("GO-TLS-07", v.line, f, show(v)[:60])
        v = fs.get("ServerName")
        if v is not None and v.c == "" and False:
            r.hit("GO-TLS-09", v.line, f, "")
    for c in nodes(f, "Call"):
        if c.callee.endswith("x/crypto/ssh.InsecureIgnoreHostKey") and inside(c, "Assign") is None or c.callee.endswith("x/crypto/ssh.InsecureIgnoreHostKey"):
            r.hit("GO-TLS-05", c.line, f, shown(c))
        if c.callee == "crypto/tls.LoadX509KeyPair" and "certificate ends" not in p.cache:
            p.cache["certificate ends"] = True
            if not any(re.search(r"NotAfter|autocert|certmagic|GetCertificate", q.source) for q in p.units if not is_test(q.path)) and not is_example(u.path):
                r.hit("GO-TLS-08", c.line, f, "nobody in this program looks at NotAfter")
        if c.callee == "crypto/x509.Certificate.Verify" and c.args and plain(c.args[0]).k == "CompositeLit" and not re.search(r"DNSName|KeyUsages", show(c.args[0]) + src) and not re.search(r"VerifyHostname|opts?\.\w+\s*=", src) and re.search(r"(?i)peer|server", src):
            r.hit("GO-TLS-09", c.line, f, "the name is not checked")
    for x in nodes(f, "CompositeLit"):
        if tname(x.t).endswith("x/crypto/ssh.ServerConfig"):
            fs = {k.name: v for k, v in x.items if k is not None and k.k == "Name"}
            if getattr(fs.get("NoClientAuth"), "c", None) is True and "NoClientAuthCallback" not in fs:
                r.hit("GO-ACC-01", x.line, f, "NoClientAuth: true")
    del u, p


# ---- keys and ciphers

def crypto(r, u, f, p, src):
    for c in nodes(f, "Call"):
        n = c.callee
        near = show(statement(c)[0].lhs[0]) if statement(c)[0] is not None and statement(c)[0].k == "Assign" else ""
        words = f.name + " " + near + " " + " ".join(show(a) for a in c.args)
        if n in ("crypto/md5.New", "crypto/md5.Sum", "crypto/sha1.New", "crypto/sha1.Sum"):
            if re.search(r"(?i)passw|secret|token|sign|auth|\bmac\b|verify|credential|session", words) and not re.search(r"(?i)etag|cache|digest_?auth|wsse|websocket|checksum|finger|gravatar|ha1|ha2|scram|rtsp|sip", words + src[:200] + u.path) or c.up is not None and c.up.k == "Call" and c.up.callee == "crypto/hmac.New" and "md5" in n:
                r.hit("GO-CRY-07" if re.search(r"(?i)passw", words) else "GO-CRY-01", c.line, f, shown(c))
        elif n in ("crypto/des.NewCipher", "crypto/des.NewTripleDESCipher", "crypto/rc4.NewCipher") or re.search(r"x/crypto/(blowfish|tea|xtea|cast5|twofish)\.New", n):
            r.hit("GO-CRY-02", c.line, f, shown(c))
        elif n in ("crypto/sha256.Sum256", "crypto/sha512.Sum512", "crypto/sha256.New") and re.search(r"(?i)passw", words) and not re.search(r"(?i)scram|sasl|mysql|derive|pbkdf|totp|bcrypt|compare", words + src):
            r.hit("GO-CRY-07", c.line, f, shown(c))
        elif re.search(r"x/crypto/bcrypt\.GenerateFromPassword$", n) and len(c.args) == 2:
            v = c.args[1].c
            if isinstance(v, int) and v < 10 or "MinCost" in show(c.args[1]):
                r.hit("GO-CRY-07", c.line, f, f"cost {show(c.args[1])}")
            if not re.search(r"\b72\b|len\(", src) and serves(f):
                r.hit("GO-CRY-13", c.line, f, shown(c))
        elif n == "crypto/rsa.GenerateKey" and len(c.args) == 2 and isinstance(c.args[1].c, int) and c.args[1].c < 2048:
            r.hit("GO-CRY-08", c.line, f, f"{c.args[1].c} bits")
        elif n == "crypto/rsa.EncryptPKCS1v15" or n == "crypto/rsa.DecryptPKCS1v15":
            r.hit("GO-CRY-10", c.line, f, shown(c))
        elif re.match(r"hash/(crc32|crc64|adler32|fnv)\.", n) and re.search(r"(?i)sign|auth|secret|passw|token|tamper", words) and not re.search(r"(?i)\bsigned\b|unsigned|design|author", words):
            r.hit("GO-CRY-11", c.line, f, shown(c))
        elif re.search(r"(x/crypto/pbkdf2|crypto/pbkdf2)\.Key$", n):
            v = next((a.c for a in c.args[2:4] if isinstance(a.c, int) and not isinstance(a.c, bool) and a.c > 64), None)
            if v is not None and v < 100_000:
                r.hit("GO-CRY-12", c.line, f, f"{v} rounds")
        elif n in ("crypto/aes.NewCipher",) and c.args:
            a = plain(c.args[0])
            if a.k == "Call" and a.callee == "conversion" and a.args and re.search(r"(?i)passw|phrase", show(a.args[0])):
                r.hit("GO-CRY-12", c.line, f, shown(c))
        elif n in ("crypto/cipher.NewCBCEncrypter", "crypto/cipher.NewCTR", "crypto/cipher.NewCFBEncrypter", "crypto/cipher.NewOFB"):
            whole = "\n".join(q.source for q in u.pkg.units if not q.is_test)
            if not re.search(r"(?i)hmac|\bmac\b|poly1305|NewGCM|ConstantTime|authenticat", whole):
                r.hit("GO-CRY-06", c.line, f, shown(c))
            fixed_iv(r, f, c, c.args[1] if len(c.args) > 1 else None)
        elif n == "crypto/cipher.AEAD.Seal" and len(c.args) == 4:
            fixed_iv(r, f, c, c.args[1])
        elif re.match(r"math/rand(/v2)?\.", n) and not n.endswith((".Seed", ".NewSource", ".New")):
            s, _ = statement(c)
            what = " ".join(last(x) for x in getattr(s, "lhs", ())) + " " + f.name
            if re.search(r"(?i)passw|secret|token|nonce|salt|session|private_?key|\bkey$|\bkey\b|apikey|otp|\biv\b|csrf|challenge", what) and not re.search(r"(?i)test|mock|fake|jitter|backoff|bench|keyboard|keys$", what + u.path):
                r.hit("GO-CRY-04", c.line, f, f"{what.strip()}: {shown(c)}")
        elif n == "crypto/cipher.Block.Encrypt" and inside(c, "For", "Range") is not None:
            t = "\n".join(u.lines[inside(c, "For", "Range").line - 1:inside(c, "For", "Range").body.end])
            if "^" not in t and "xor" not in t.lower() and "XORBytes" not in t:
                r.hit("GO-CRY-03", c.line, f, shown(c))
    for s in nodes(f, "ExprS", "Assign"):
        c = plain(s.x) if s.k == "ExprS" else plain(s.rhs[0]) if len(s.rhs) == 1 and all(plain(x).k == "Name" and plain(x).name == "_" for x in s.lhs) else None
        if c is not None and c.k == "Call" and (c.callee == "crypto/rand.Read" or c.callee in ("io.ReadFull",) and c.args and show(c.args[0]) == "rand.Reader") and (u.go is None or u.go < 24):
            r.hit("GO-CRY-09", s.line, f, shown(c))
    del p


def fixed_iv(r, f, c, a):
    if a is None:
        return
    a = plain(a)
    root = plain(a.x) if a.k == "Slice" else a
    if root.k == "Call" and root.callee == "conversion" and root.args and isinstance(root.args[0].c, str) or root.k == "CompositeLit":
        r.hit("GO-CRY-05", c.line, f, show(a)[:60])
        return
    if root.k == "Call" and root.callee == "make":
        r.hit("GO-CRY-05", c.line, f, "all zero")
        return
    if root.k == "Name" and root.var is not None and root.var.kind == "local" and root.var.func is f:
        i = plain(root.var.init) if root.var.init is not None else None
        if i is not None and (i.k == "Call" and i.callee == "make" or i.k == "CompositeLit" and not any(True for _ in ())) and len(root.var.sets) == 1:
            used = [n for n in nodes(f, "Name") if n.var is root.var and n.line <= c.line and n.line != root.var.line]
            if not [n for n in used if not any(q is c for q in ups(n))]:
                r.hit("GO-CRY-05", c.line, f, f"{root.name} is always the same")
        elif i is not None and i.k == "Call" and i.callee == "conversion" and i.args and isinstance(i.args[0].c, str):
            r.hit("GO-CRY-05", c.line, f, f"{root.name} is always the same")
    elif root.k == "Name" and root.var is not None and root.var.kind == "global" and root.var.init is not None and (plain(root.var.init).k == "CompositeLit" or isinstance(root.var.init.c, str) or plain(root.var.init).k == "Call" and plain(root.var.init).callee == "conversion"):
        r.hit("GO-CRY-05", c.line, f, f"{root.name} is always the same")


# ---- secrets

def secrets(r, u, f, p, src):
    example = is_example(u.path)
    for s in nodes(f, "Assign"):
        for x, y in zip(s.lhs, s.rhs):
            n = last(x) or (str(plain(x).idx[0].c) if plain(x).k == "Index" and isinstance(plain(x).idx[0].c, str) else "")
            if n and is_hit_secret(n, y.c) and not example:
                r.hit("GO-SEC-01", s.line, f, n)
    for s in nodes(f, "DeclS"):
        for d in s.decls:
            if d.k in ("Var", "Const"):
                for n, v in zip(d.names, d.values):
                    if is_hit_secret(n, v.c) and not example:
                        r.hit("GO-SEC-01", d.line, f, n)
    for x in nodes(f, "CompositeLit"):
        for k, v in x.items:
            n = k.name if k is not None and k.k == "Name" else k.c if k is not None and isinstance(k.c, str) else ""
            if n and is_hit_secret(n, v.c) and not example:
                r.hit("GO-SEC-01", v.line, f, n)
    for x in nodes(f, "Lit"):
        if isinstance(x.c, str) and (KEYLIKE.search(x.c) and not re.search(r"(?i)example|regexp|MustCompile|Contains|HasPrefix|pem\.Block|Type:", u.lines[x.line - 1]) or in_link(x.c) and not example):
            r.hit("GO-SEC-01", x.line, f, "a key" if KEYLIKE.search(x.c) else "a password in an address")
    for c in nodes(f, "Call"):
        n = c.callee
        if not (LOGGING.match(n) or re.search(r"(?i)(^|\.)(\w*log\w*|lc)\.(\w+)$", show(c.fn)) or n in ("fmt.Println", "fmt.Printf", "fmt.Print", "fmt.Errorf", "errors.New")):
            if n in ("fmt.Sprintf", "net/http.NewRequest", "net/http.Get"):
                in_address(r, f, c)
            continue
        for a in c.args:
            y = plain(a)
            if y.k == "Binary" and y.op == "+":
                y = next((plain(q) for q in below(y, False) if q.k in ("Name", "Sel") and SECRETWORD.search(q.name)), y)
            if y.k in ("Name", "Sel") and y.c is None and basic_name(y.t, p) in ("string", "") and (y.t is None or str(y.t) in ("string", "[]byte", "[]uint8")) and re.search(r"(?i)(passw(or)?d|passwd|secret|api_?key|private_?key|passphrase|\bpsk|(access|auth|bearer|refresh|session|jwt|api)_?token|^token)$", y.name) and not re.search(r"(?i)hash|masked|redact|name|path|file|url|hidden", y.name) and not re.search(r"(?i)generated|initial|new password|one-?time", show(c)):
                r.hit("GO-SEC-02", c.line, f, y.name)
                break
            if y.k == "Call" and y.callee == "os.Environ":
                r.hit("GO-SEC-06", c.line, f, shown(c))
    for s in nodes(f, "Range"):
        if show(s.x) == "os.Environ()" and re.search(r"(fmt\.F?[Pp]rint|log\.|\.Info|\.Debug)", "\n".join(u.lines[s.line - 1:s.body.end])):
            r.hit("GO-SEC-06", s.line, f, "os.Environ()")
    del src


def in_address(r, f, c):
    v = next((a.c for a in c.args if isinstance(a.c, str) and "://" in a.c or isinstance(a.c, str) and re.search(r"[?&]\w+=", a.c)), None)
    if v and re.search(r"(?i)[?&](password|passwd|pwd|token|access_token|api_?key|secret|key)=%", v):
        r.hit("GO-SEC-03", c.line, f, re.search(r"(?i)[?&]\w*(password|passwd|pwd|token|key|secret)=", v)[0])


# ---- logs, prints, regular expressions

def logs(r, u, f, p, src):
    for c in nodes(f, "Call"):
        if c.callee in ("print", "println") and "machine" not in "\n".join(u.imports.values() if isinstance(u.imports, dict) else u.imports) and u.package != "main" and not is_example(u.path) and not re.search(r"(?i)debug|dump|print", f.name):
            r.hit("GO-LOG-01", c.line, f, shown(c), once="LOG-01")
        elif c.callee in ("fmt.Println", "fmt.Printf", "fmt.Print") and (u.package != "main") and re.search(r"(?i)\b(debug|here|xxx|foo|test)\b|^\"?(===|---|\*\*\*|>>>)", " ".join(str(a.c) for a in c.args if isinstance(a.c, str))):
            r.hit("GO-LOG-01", c.line, f, shown(c))
        if c.callee.rsplit(".", 1)[-1] in ("Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Fatalw") and LOGGING.match(c.callee) and not c.callee.startswith("log.") and u.package != "main" and serves(f):
            r.hit("GO-LOG-05", c.line, f, shown(c))
    for c in calls(f, "log.SetOutput", "log.New"):
        a = plain(c.args[0]) if c.args else None
        if a is not None and a.k == "Name" and a.var is not None and tname(a.t) == "os.File" and re.search(r"O_APPEND", src) and not re.search(r"(?i)lumberjack|rotat", "\n".join(q.source for q in u.pkg.units)):
            r.hit("GO-LOG-02", c.line, f, f"{a.name} only grows")
    del p


def texts(r, u, f, p):
    for s in nodes(f, "If"):
        for c in below(s.cond, False):
            if c.k == "Call" and c.callee in ("regexp.Regexp.MatchString", "regexp.MatchString") and c.recv is not None and plain(c.recv).k == "Name" and plain(c.recv).var is not None and plain(c.recv).var.init is not None:
                i = plain(plain(c.recv).var.init)
                v = i.args[0].c if i.k == "Call" and i.args and isinstance(i.args[0].c, str) else None
                neg = re.search(r"!\s*" + re.escape(show(c.recv)) + r"\.MatchString", show(s.cond))
                if v and neg and ends_way(s.then) and re.search(r"[\[\\.*+]", v) and not (v.startswith(("^", "(?i)^", "\\A", "(?:^")) and v.endswith(("$", "\\z"))) and serves(f):
                    r.hit("GO-STR-05", c.line, f, f"{plain(c.recv).name}: {v[:60]}")
    del u, p


# ---- the file outside of functions

def around(r, u, p, imports):
    example = is_example(u.path)
    for d in u.vars + u.consts:
        for n, v in zip(d.names, d.values):
            if is_hit_secret(n, v.c) and not example:
                r.hit("GO-SEC-01", v.line, None, n)
            for q in below(v):
                if q.k == "Lit" and isinstance(q.c, str) and (KEYLIKE.search(q.c) and not re.search(r"(?i)example|regexp|MustCompile", u.lines[q.line - 1]) or in_link(q.c) and not example):
                    r.hit("GO-SEC-01", q.line, None, "a key" if KEYLIKE.search(q.c) else "a password in an address")
                if q.k == "CompositeLit":
                    for k, w in q.items:
                        m = k.name if k is not None and k.k == "Name" else ""
                        if m and is_hit_secret(m, w.c) and not example:
                            r.hit("GO-SEC-01", w.line, None, m)
                        if m == "InsecureSkipVerify" and w.c is True:
                            r.hit("GO-TLS-01", w.line, None, "InsecureSkipVerify: true")
                        if m == "CheckOrigin" and says_yes(w):
                            r.hit("GO-WEB-13", w.line, None, "CheckOrigin always says yes")
    for n, c in u.comments:
        m = re.match(r"//go:embed\s+(.+)", c)
        if m and (re.search(r"(?i)\.(key|pem|p12|pfx|jks|kdbx|env)\b|secret|passw|credential|id_rsa", m[1]) and not re.search(r"(?i)pub|cert|\bca\b", m[1]) or "all:" in m[1] and False):
            r.hit("GO-SEC-04", n, None, m[1][:80])
    if re.search(r"^net/http/pprof$|^expvar$", imports, re.M):
        ln = next((i for i, row in enumerate(u.lines, 1) if '"net/http/pprof"' in row or '"expvar"' in row), 1)
        whole = "\n".join(q.source for q in u.pkg.units)
        served = re.search(r"ListenAndServe\w*\(|\.Serve\(", whole)
        if served and not re.search(r"(?i)pprof[^\n]*(127\.0\.0\.1|localhost)|(localhost|127\.0\.0\.1):\d+", whole):
            r.hit("GO-WEB-09", ln, None, "pprof" if "pprof" in u.lines[ln - 1] else "expvar")
    del p


__all__ = ["run", "KEYLIKE", "INT", "SHELLS", "in_main"]
