"""Checks that depend on where a value comes from and what is known about it: injection, paths, numbers, sizes, nil."""
import re

import checks_plant
from flow import MANY, Quiet
from goapi import FAR, FIBER, GIN, LOGGING, LOGNAME, LOGWORD, PEOPLE, SECRETWORD, SHELLS, WIDE
from golook import after, basic_name, below, bits, error_test, inside, is_error, plain, statement, tname, uses
from gomodel import show
from gotypes import FLOAT, INT

SINKS = {}


def sink(rule, clean, calls, args=None, labels=FAR):
    for c in calls.split():
        SINKS.setdefault(c, []).append((args, rule, clean, labels))


FS = "os.Open os.OpenFile os.Create os.ReadFile os.WriteFile os.Remove os.Rename os.Mkdir os.MkdirAll os.Chmod os.Chown os.Stat0 os.ReadDir os.Symlink os.Link os.Truncate os.Lstat0 io/ioutil.ReadFile io/ioutil.WriteFile io/ioutil.ReadDir net/http.ServeFile path/filepath.Walk0 archive/zip.OpenReader database/sql.x os.CopyFS os.DirFS"
sink("FIL-01", "path", FS, None, FAR | {"archive"})
sink("FIL-01", "path", f"{GIN}File {GIN}FileAttachment {FIBER}SendFile {FIBER}Download github.com/labstack/echo.Context.File github.com/labstack/echo.Context.Attachment github.com/labstack/echo.Context.Inline", (0,))
sink("FIL-01", "path", f"{GIN}SaveUploadedFile {FIBER}SaveFile", (1,))
sink("FIL-11", "path", "os.RemoveAll", (0,), FAR | {"archive"})
sink("CMD-02", "shell", "os/exec.Command os.StartProcess syscall.Exec", (0,))
sink("CMD-02", "shell", "os/exec.CommandContext", (1,))
sink("SQL-01", "sql", " ".join(f"database/sql.{t}.{m}" for t in ("DB", "Tx", "Conn") for m in ("Query", "QueryRow", "Exec", "Prepare")), (0,))
sink("SQL-01", "sql", " ".join(f"database/sql.{t}.{m}" for t in ("DB", "Tx", "Conn") for m in ("QueryContext", "QueryRowContext", "ExecContext", "PrepareContext")), (1,))
sink("SQL-01", "sql", " ".join(f"github.com/jackc/pgx.{t}.{m}" for t in ("Conn", "Tx") for m in ("Query", "QueryRow", "Exec")) + " " + " ".join(f"github.com/jackc/pgx/pgxpool.{t}.{m}" for t in ("Pool", "Conn", "Tx") for m in ("Query", "QueryRow", "Exec")), (1,))
sink("SQL-01", "sql", " ".join(f"github.com/jmoiron/sqlx.{t}.{m}" for t in ("DB", "Tx") for m in ("Queryx", "QueryRowx", "MustExec", "NamedExec", "NamedQuery", "Preparex")), (0,))
sink("SQL-01", "sql", " ".join(f"github.com/jmoiron/sqlx.{t}.{m}" for t in ("DB", "Tx") for m in ("Select", "Get")), (1,))
sink("SQL-03", "sql", " ".join(f"gorm.io/gorm.DB.{m}" for m in ("Where", "Or", "Not", "Order", "Group", "Having", "Joins", "Select", "Raw", "Exec", "Table", "Pluck")), (0,))
sink("SQL-03", "sql", " ".join(f"gorm.io/gorm.DB.{m}" for m in ("First", "Find", "Take", "Last", "Delete")), (1,))
sink("INJ-02", "html", "html/template.HTML html/template.JS html/template.URL html/template.CSS html/template.HTMLAttr html/template.JSStr html/template.Srcset", (0,), PEOPLE)
sink("INJ-03", "", "text/template.Template.Parse html/template.Template.Parse", (0,), PEOPLE)
sink("INJ-04", "ldap", "github.com/go-ldap/ldap.NewSearchRequest", (0, 6))
sink("INJ-05", "", "github.com/influxdata/influxdb-client-go/api.QueryAPI.Query github.com/influxdata/influxdb-client-go/v2/api.QueryAPI.Query github.com/influxdata/influxdb/client.NewQuery github.com/influxdata/influxdb/client/v2.NewQuery", (0, 1))
sink("INJ-07", "crlf", "net/smtp.SendMail", (4,), PEOPLE)
sink("WEB-03", "url redirect", "net/http.Redirect", (2,), PEOPLE)
sink("WEB-03", "url redirect", f"{GIN}Redirect github.com/labstack/echo.Context.Redirect", (1,), PEOPLE)
sink("WEB-03", "url redirect", f"{FIBER}Redirect", (0,), PEOPLE)
sink("WEB-10", "", "net/http.Get net/http.Post net/http.PostForm net/http.Head net/http.Client.Get net/http.Client.Post net/http.Client.Head net/http.Client.PostForm", (0,), PEOPLE)
sink("WEB-10", "", "net/http.NewRequest net.Dial net.DialTimeout net.Dialer.Dial", (1,), PEOPLE)
sink("WEB-10", "", "net/http.NewRequestWithContext net.Dialer.DialContext", (2,), PEOPLE)
sink("RFL-01", "", "reflect.Value.MethodByName reflect.Value.FieldByName reflect.Type.MethodByName", (0,))
sink("RFL-02", "path", "plugin.Open syscall.LoadLibrary syscall.LoadDLL golang.org/x/sys/windows.LoadDLL golang.org/x/sys/windows.LoadLibrary", (0,), WIDE - {"args"})
sink("RFL-03", "", "github.com/dop251/goja.Runtime.RunString github.com/dop251/goja.Compile github.com/robertkrimen/otto.Otto.Run github.com/robertkrimen/otto.Otto.Eval github.com/traefik/yaegi/interp.Interpreter.Eval github.com/yuin/gopher-lua.LState.DoString github.com/expr-lang/expr.Compile github.com/expr-lang/expr.Eval "
     "github.com/Knetic/govaluate.NewEvaluableExpression github.com/dop251/goja.Runtime.RunScript github.com/dop251/goja.Runtime.RunProgram0 go.starlark.net/starlark.ExecFile", None)
sink("STR-06", "regex", "regexp.Compile regexp.MatchString regexp.Match regexp.CompilePOSIX", (0,))
sink("PAN-06", "regex", "regexp.MustCompile regexp.MustCompilePOSIX net/netip.MustParseAddr net/netip.MustParsePrefix github.com/google/uuid.MustParse", (0,))
sink("CMD-10", "", "os.Setenv", None)
FORMAT = {"fmt.Printf": 0, "fmt.Sprintf": 0, "fmt.Errorf": 0, "fmt.Fprintf": 1, "log.Printf": 0, "log.Fatalf": 0, "log.Panicf": 0, "fmt.Appendf": 1}
SQLISH = re.compile(r"(?i)\b(select\s|insert\s+into|update\s+\S+\s+set|delete\s+from|where\s|order\s+by|drop\s|create\s+(table|index)|alter\s|limit\s)")
JSONISH = re.compile(r"[{\[]\s*\"[\w-]+\"\s*:|<\w+[^>]*>\s*%|\"\s*:\s*\"%")
GUARDS = re.compile(r"(?i)auth|session|claims|principal|permission|role|user(id|name)?\b|owner|tenant|isadmin|hasright|allowed")
BIT = {n: b for n, b in INT.items()}


def span(name):
    b = INT[name]
    return (0, 2 ** b - 1) if name.startswith("u") else (-(2 ** (b - 1)), 2 ** (b - 1) - 1)


def filled(x):
    """A list that is written out in the code and never changed."""
    v = x.var if x.k == "Name" else None
    made = v.init if v is not None and v.init is not None else None
    if made is None and v is not None and len(v.sets) == 1 and v.sets[0].k == "Assign" and len(v.sets[0].rhs) == 1:
        made = v.sets[0].rhs[0]
    return made is not None and len(v.sets) <= 1 and plain(made).k == "CompositeLit" and bool(plain(made).items)


def made_smaller(f, node, l, r):
    """if b > a { b = a } stands in front of a - b."""
    if r is None:
        return False
    a, b = show(plain(l)), show(plain(r))
    for n in below(f.body):
        if n.k == "If" and n.line <= node.line and plain(n.cond).k == "Binary" and any(t.k == "Assign" and t.op == "=" and show(plain(t.lhs[0])) == b and show(plain(t.rhs[0])) == a for t in n.then.body):
            return True
    return False


def from_pattern(x):
    """One of the matches of a regular expression."""
    v = x.var if x.k == "Name" else None
    loop = v.node if v is not None and getattr(v.node, "k", "") == "Range" else None
    c = plain(loop.x) if loop is not None else None
    if c is not None and c.k == "Name" and c.var is not None:
        c = plain(c.var.init) if c.var.init is not None else plain(c.var.sets[0].rhs[0]) if c.var.sets and c.var.sets[0].k == "Assign" else None
    return c is not None and c.k == "Call" and re.match(r"regexp\.Regexp\.FindAll\w*Submatch", c.callee) is not None


class FlowChecks(Quiet):
    def __init__(self, reports, project, limited):
        self.reports, self.p, self.limited = reports, project, limited

    def hit(self, rule, node, e, note="", v=None, line=None, **kw):
        f = e.func
        r = self.reports.get(f.unit.path)
        if r is not None:
            told = re.sub(r"^((split|maybe-empty \w+|parsed:\d+:)\s*)+", "", v.src) if v is not None else ""
            src = f"from {told}" if told else ""
            r.hit("GO-" + rule, line or getattr(node, "at", node.line), f, "; ".join(x for x in (note, src) if x), names_of(node), outside=bool(v is not None and v.taint), **kw)

    # ---- nil and errors

    def nil(self, e, node, x, v, env):
        if v.err is not None:
            if v.nil == "maybe" and is_error(v.err.t):
                self.hit("ERR-05", node, e, f"{show(x)} from {v.why}", once=("ERR-05", e.func.scope, show(x), v.why))
            return
        why = v.why
        pair = inside(node, "Binary", "If", "Return", "Assign", "ExprS")
        if v.nil == "yes" and why == "checked above" and not re.search(re.escape(show(x)) + r"\s*[!=]=\s*nil", "\n".join(e.func.unit.lines[e.func.line - 1:max(e.func.end, e.func.line)])):
            return                                          # the check stands in a caller, and this one may not be meant
        if v.nil == "yes" and why == "checked above":
            if pair is not None and pair.k == "Binary" and any(b.op in ("&&", "||") for b in [pair, *[u for u in chain(pair)]]):
                same = uses_check(pair, x)
                self.hit("NIL-05" if same else "NIL-03", node, e, show(x))
            else:
                self.hit("NIL-03", node, e, show(x))
        elif v.nil == "yes" and why == "not found":
            self.hit("NIL-03", node, e, f"{show(x)}, although it was not found")
        elif v.nil == "yes" and why == "declared without a value":
            self.hit("NIL-03", node, e, f"{show(x)} never got a value")
        elif v.nil == "maybe" and why == "nilnil":
            self.hit("NIL-02", node, e, show(x))
        elif v.nil == "maybe" and why.startswith("entry of a map"):
            if "outside" in why and why.endswith(f"in {e.func.scope}"):
                self.hit("NIL-06", node, e, show(x), v)
        elif v.nil == "maybe" and why.startswith("field that"):
            self.hit("NIL-08", node, e, show(x), v, once=("NIL-08", e.func.scope, show(x)))
        elif v.nil == "maybe" and why and "(" not in why and why not in ("type assertion", "nil", "declared without a value", "checked above", "not found") and x.k == "Name" and x.var is not None:
            s = x.var.sets[-1] if x.var.sets else None
            if s is not None and s.k == "Assign" and len(s.lhs) > 1 and is_error(getattr(s.lhs[-1], "t", None)):
                if not re.search(r"errors\.(As|Is)\(|\.\(\*?[\w.]+\)", "\n".join(e.func.unit.lines[max(e.func.line - 1, getattr(node, "line", e.func.line) - 25):getattr(node, "line", e.func.line)])):
                    self.hit("ERR-11", node, e, f"{show(x)} from {why}")

    def asserted(self, e, x, v, env):
        up = plain_up(x)
        pair = up is not None and up.k in ("Assign", "Var") and (len(getattr(up, "lhs", ())) == 2 or len(getattr(up, "names", ())) == 2) and len(getattr(up, "rhs", getattr(up, "values", ()))) == 1
        y = plain(x.x)
        t = self.p.under(y.x.t) if y.k == "Index" and y.x.t is not None and y.x.t.k == "named" else y.x.t if y.k == "Index" else None
        from_map = t is not None and t.k == "map" and t.elem is not None and t.elem.k in ("iface", "basic") and basic_name(t.elem, self.p) in ("any", "") and str(t.elem) in ("any", "interface{}")
        plain_type = re.fullmatch(r"string|bool|u?int\d*|float(32|64)|map\[string\](any|interface\{\})|\[\](any|interface\{\})|\[\]byte|(encoding/)?json\.Number", show(x.type)) if x.type is not None else None
        if not pair and plain_type and (v.bad("x", FAR) and str(y.t) in ("any", "interface{}") and y.k != "Sel" or from_map and v.taint & WIDE) and not (up is not None and up.k == "TypeSwitch"):
            self.hit("PAN-07", x, e, show(x), v)

    def stored(self, e, x, v, env):
        if x.k == "Index":
            t = self.p.under(x.x.t) if x.x.t is not None and x.x.t.k == "named" else x.x.t
            if t is not None and t.k == "map":
                m = e.read(x.x, env)
                if m.nil == "yes":
                    self.hit("NIL-01", x, e, show(x.x))
        checks_plant.stored(self, e, x, v, env)

    def literal(self, e, x, env):
        if tname(x.t) == "github.com/go-ldap/ldap.SearchRequest":
            for k, v in x.items:
                w = e.ev(v, env)
                if k is not None and k.k == "Name" and k.name in ("Filter", "BaseDN") and w.bad("ldap"):
                    self.hit("INJ-04", v, e, k.name, w)
        elif tname(x.t) in ("go.mongodb.org/mongo-driver/bson.M", "go.mongodb.org/mongo-driver/bson/primitive.M", "go.mongodb.org/mongo-driver/bson.D"):
            for k, v in x.items:
                w = e.ev(v, env)
                b = v.t
                if w.bad("x") and b is not None and (b.k in ("iface", "map") or str(b) in ("any",)):
                    self.hit("INJ-05", v, e, "a whole object can come in here, not only a text", w)
        elif tname(x.t) == "os/exec.Cmd":
            for k, v in x.items:
                w = e.ev(v, env)
                if k is not None and k.k == "Name" and k.name == "Path" and w.bad("shell"):
                    self.hit("CMD-02", v, e, k.name, w)

    def switched(self, e, s, v, env):
        """An unknown value from outside does nothing, and nobody hears of it."""
        consts = [x for c in s.cases for x in c.values or () if x.c is not None]
        if v.bad("x", FAR) and len(consts) > 1 and not any(c.values is None for c in s.cases) and basic_name(s.tag.t, self.p) != "bool":
            rest = after(s)
            if not (rest and rest[0].k in ("Return", "If")) and not any(q.k == "Return" and q.values for q in rest):
                self.hit("TYP-03", s, e, show(s.tag), v)

    # ---- positions, sizes, numbers

    def place_of(self, rule, v):
        """A message of a device or broker has its own check."""
        return "PRT-07" if v.taint & {"msg", "device"} and not v.taint & {"web"} else rule

    def index(self, e, x, v, i, env):
        n = x.idx[0].c
        t = self.p.under(x.x.t) if x.x.t is not None and x.x.t.k == "named" else x.x.t
        if t is not None and t.k == "ptr":
            t = t.elem
        fixed = t.n if t is not None and t.k == "array" and isinstance(t.n, int) else None
        if isinstance(n, int):
            if fixed is not None or v.size > n:
                return
            if v.src.startswith("split") and v.taint & WIDE and from_pattern(plain(x.x)):
                return                                  # every match has a place for each group of the pattern
            if v.src.startswith("split") and v.taint & WIDE:
                self.hit("STR-11", x, e, show(x), v)
            elif v.src.startswith("maybe-empty"):
                self.hit("SLC-12", x, e, f"{show(x)}; {v.src[12:]} gives an empty one when nothing fits")
            elif v.bad("x", FAR) and v.size <= n:
                self.hit(self.place_of("SLC-02" if basic_name(x.x.t, self.p) != "string" and n > 0 else "SLC-12", v), x, e, show(x), v)
            return
        if i.bad("x", FAR):
            b, unsigned = bits(x.idx[0].t, self.p)
            room = fixed if fixed is not None else len(x.x.c) if isinstance(x.x.c, str) else 0
            if room and unsigned and 2 ** small(x.idx[0], self.p) <= room:
                return
            lo, hi = i.lo or unsigned, i.hi or fixed is not None and b and b < 32 and 2 ** b <= fixed
            if not (lo and hi):
                self.hit(self.place_of("SLC-01", i), x, e, show(x) + ("" if hi else "; upper limit not checked") + ("" if lo else "; can be negative"), i)
        y = plain(x.idx[0])
        if y.k == "Binary" and y.op == "-" and y.r.c == 1 and plain(y.l).k == "Call" and plain(y.l).callee == "len" and v.bad("x", FAR) and v.size < 1 and show(plain(y.l).args[0]) == show(x.x):
            self.hit(self.place_of("SLC-12", v), x, e, show(x), v)

    def cut(self, e, x, v, bounds, env):
        for b, node in zip(bounds, (x.lo, x.hi, x.max)):
            if b is None or node is None:
                continue
            if isinstance(node.c, int):
                if node.c > 0 and v.size < node.c and v.bad("x", FAR) and basic_name(x.x.t, self.p) != "string" and not (x.x.t is not None and x.x.t.k == "array"):
                    self.hit(self.place_of("SLC-02", v), x, e, show(x), v)
                    return
                if node.c > 0 and v.size < node.c and v.bad("x", FAR) and basic_name(x.x.t, self.p) == "string":
                    self.hit(self.place_of("SLC-02", v), x, e, show(x), v)
                    return
            elif b.bad("x", FAR) and not (b.hi and (b.lo or bits(node.t, self.p)[1])) and v.size < MANY:
                self.hit(self.place_of("SLC-02", b), x, e, show(x), b)
                return

    def made(self, e, x, args, env):
        for a, node in zip(args[1:], x.args[1:]):
            if a.bad("x", FAR) and not a.hi:
                b, _ = bits(node.t, self.p)
                if small(node, self.p) > 16:
                    del b
                    self.hit("NET-06" if a.taint & {"net", "device"} else "SLC-08", x, e, show(x), a)
                    return

    def converted(self, e, x, v, env):
        a = x.args[0] if x.args else None
        if str(x.conv).startswith("html/template.") and v.bad("html", PEOPLE):
            self.hit("INJ-02", x, e, show(x), v)
            return
        if a is None or x.c is not None or a.c is not None:
            return
        frm, to = basic_name(a.t, self.p), basic_name(x.conv, self.p)
        if to in INT and frm in FLOAT:
            if v.bad("x", FAR) and not (v.lo and v.hi):
                self.hit("NUM-11", x, e, show(x), v)
            return
        if to not in INT or frm not in INT or (v.lo and v.hi):
            return
        a1, b1 = span(frm)
        a2, b2 = span(to)
        parsed = v.src.startswith("parsed:")
        if parsed:
            k = int(v.src.split(":")[1])
            a1, b1 = span(("uint" if frm.startswith("u") else "int") + str(k)) if k in (8, 16, 32, 64) else (a1, b1)
        if a1 >= a2 and b1 <= b2:
            return
        if (v.lo or a1 >= a2) and (v.hi or b1 <= b2):
            return
        if to == "int" and frm in ("int64", "uint32") or to in ("uint8", "uint16", "uint32") and masked(x):
            return
        if to == "uint64" and frm in ("int", "int64") and not v.taint & FAR:
            return
        if parsed and INT[to] < INT[frm]:
            self.hit("NUM-12", x, e, f"{show(x)}, read with {k} bits")
        elif v.bad("x", FAR) and small(a, self.p) > INT[to] - (0 if to.startswith("u") else 1) and not (plain(a).k == "Call" and re.search(r"Endian\.Uint\d+$|ByteOrder\.Uint\d+$", plain(a).callee) and INT.get(frm) == INT[to]):
            self.hit("NUM-02", x, e, f"{show(x)}: {frm} into {to}", v)

    def calculated(self, e, node, op, a, b, l, r):
        if getattr(node, "c", None) is not None:
            return
        t = getattr(node, "t", None) or l.t
        n = basic_name(t, self.p)
        if op in ("/", "%"):
            if r.c is None and b.bad("x", FAR) and not b.nz and not (b.lo and b.hi and "all" in b.clean):
                if n in INT or n in FLOAT and op == "/":
                    self.hit("NUM-05", node, e, show(node) if node.k == "Binary" else show(r), b)
            elif n in INT and r.c is None:
                y = plain(r)
                while y.k == "Call" and y.callee == "conversion" and y.args:
                    y = plain(y.args[0])
                if y.k == "Call" and y.callee == "len" and y.args and b.size == 0 and not self.asked(e, y) and not filled(plain(y.args[0])):
                    self.hit("NUM-05", node, e, f"{show(y)} can be 0")
            return
        if n not in INT or HASHY.search(e.func.name) or n == "uintptr":
            return
        if op == "-" and n.startswith("u"):
            up = getattr(node, "up", None)
            if made_smaller(e.func, node, l, r) or r.c == 48 and re.search(r"[<>]=?\s*'[09]'|isDigit|IsDigit", "\n".join(e.func.unit.lines[e.func.line - 1:e.func.end])):
                return
            if up is not None and up.k == "Binary" and up.op in (">", ">=") and up.r.c is not None:
                return                                  # the huge number is refused by this comparison
            if (a.bad("x", FAR) and not a.lo or b.bad("x", FAR) and not b.hi) and not isinstance(l.c, int):
                self.hit("NUM-03", node, e, show(node) if node.k == "Binary" else show(l), a if a.taint else b)
            return
        if op == "*" and str(getattr(node, "t", "")) != "time.Duration" and small(l, self.p) + small(r, self.p) >= INT[n] and (a.bad("x", FAR) and not a.hi or b.bad("x", FAR) and not b.hi):
            w = a if a.taint else b
            if small(l, self.p) + small(r, self.p) > INT[n] - (0 if n.startswith("u") else 1):
                self.hit("NUM-01", node, e, show(node) if node.k == "Binary" else f"{show(l)} *= {show(r)}", w)
        elif op == "+" and INT[n] <= 32 and a.bad("x", FAR) and b.bad("x", FAR) and not a.hi and not b.hi and not str(t).startswith("const"):
            self.hit("NUM-01", node, e, show(node) if node.k == "Binary" else show(l), a)
        elif op == "<<" and r.c is None and b.bad("x", FAR) and not b.hi:
            self.hit("NUM-01", node, e, show(node) if node.k == "Binary" else show(l), b)

    def asked(self, e, call):
        """The length is looked at somewhere before in this function."""
        what = show(call)
        head = e.func.unit.lines[e.func.line - 1:call.line]
        s, _ = statement(call)
        body = "\n".join(head[:-1])
        del s
        return re.search(re.escape(what) + r"\s*(==|>|!=|<|>=|<=)|(==|>|!=|<|>=|<=)\s*" + re.escape(what), "\n".join([body, head[-1]])) is not None

    def compared(self, e, x, a, b, env):
        if x.op in ("==", "!="):
            for v, n in ((a, x.l), (b, x.r)):
                if v.bad("x", FAR) and n.t is not None and str(n.t) == "any" and not any(plain(q).k == "Lit" or plain(q).c is not None or plain(q).k == "Name" and plain(q).name == "nil" for q in (x.l, x.r)):
                    self.hit("TYP-04", x, e, show(x), v)
                    return

    # ---- calls

    def called(self, e, x, name, recv, args, env):
        for at, rule, clean, labels in SINKS.get(name, ()):
            for i, v in enumerate(args):
                if at is not None and i not in at or not v.bad("x", labels) or any(c in v.clean for c in clean.split()):
                    continue
                t = basic_name(x.args[i].t, self.p)
                if t in INT or t in FLOAT or t == "bool":
                    continue
                if rule.startswith("SQL") and x.args[i].c is not None:
                    continue
                self.place(e, x, name, rule, i, v)
                break
        if name in ("os/exec.Command", "os/exec.CommandContext"):
            self.program(e, x, args, 0 if name.endswith("Command") else 1)
        f = FORMAT.get(name)
        if f is None and x.fn.k == "Sel" and x.fn.name.endswith("f") and is_log(x):
            f = 0
        if f is not None and f < len(args) and args[f].bad("x", FAR) and x.args[f].c is None and "log" not in args[f].clean:
            self.hit("STR-09", x, e, show(x), args[f])
        if name == "fmt.Sprintf" and args and isinstance(x.args[0].c, str):
            self.built(e, x, args)
        if name in ("fmt.Errorf", "github.com/pkg/errors.Wrap", "github.com/pkg/errors.Wrapf"):
            for a, v in zip(x.args, args):
                s = inside(x, "If")
                if s is not None and error_test(s.cond) == (plain(a).var, False):
                    continue                            # the check itself is the wrong way round
                if v.nil == "yes" and plain(a).k == "Name" and is_error(a.t) and plain(a).name != "nil":
                    self.hit("ERR-17", x, e, f"{show(a)} is nil here")
        if name in ("fmt.Fprintf", "fmt.Fprint", "fmt.Fprintln", "io.WriteString", "net/http.ResponseWriter.Write", "text/template.Template.Execute", "text/template.Template.ExecuteTemplate"):
            self.page(e, x, name, args)
        if is_log(x):
            self.logged(e, x, args)
        if name in ("encoding/json.Decoder.Decode", "encoding/xml.Decoder.Decode", "gopkg.in/yaml.Decoder.Decode", "encoding/gob.Decoder.Decode") and recv.taint & FAR:
            if name.startswith("encoding/gob"):
                self.hit("JSN-11", x, e, "", recv)
            elif "size" not in recv.clean and not self.limited and recv.taint & {"web", "net"} and "Response" not in recv.src and "resp" not in recv.src.lower():
                self.hit("JSN-06", x, e, "", recv)
        if name in ("io.ReadAll", "io/ioutil.ReadAll") and args and args[0].taint & {"web", "net", "msg"} and "size" not in args[0].clean:
            web = args[0].taint & {"web"} and not re.search(r"(?i)resp|res\.Body", args[0].src)
            if not (web and self.limited):
                self.hit("WEB-02" if web else "FIL-10", x, e, show(x), args[0])
        if name in ("net/http.Request.ParseMultipartForm", "net/http.Request.ParseForm") and False:
            pass
        if name in ("io.Copy", "io.CopyBuffer", "io.ReadAll", "io/ioutil.ReadAll") and len(x.args) > (0 if "ReadAll" in name else 1):
            src = x.args[0 if "ReadAll" in name else 1]
            t = tname(src.t)
            from_us = src.k == "Name" and src.var is not None and src.var.init is not None and re.search(r"(?i)embed|asset|bytes\.NewReader", show(src.var.init))
            if t == "archive/tar.Reader" or t in ("compress/gzip.Reader", "compress/flate.Reader", "compress/bzip2.Reader", "compress/zlib.Reader") and args[0 if "ReadAll" in name else 1].taint & WIDE and not from_us or t == "io.ReadCloser" and from_zip(src):
                self.hit("FIL-03", x, e, show(x))
        if name in ("strconv.ParseFloat",):
            pass
        checks_plant.called(self, e, x, name, recv, args, env)

    def place(self, e, x, name, rule, i, v):
        node = x.args[i]
        note = show(x)[:120]
        if rule == "FIL-01":
            y = plain(node)
            if name.endswith((".Stat", ".Lstat")):
                return
            if name == "os.Open" and v.taint == {"file"}:
                return
            if "archive" in v.taint or entry_name(y, e):
                rule = "FIL-02"
            elif "FileHeader" in v.src or ".Filename" in show(y):
                rule = "FIL-13"
        if rule in ("SQL-01", "SQL-03"):
            y = plain(node)
            if y.k == "Name" and y.var is not None and y.var.kind == "const":
                return
            if rule == "SQL-01" and re.search(r"(?i)(order\s+by|from|into|table|update)\s+['\"`\[]?%[sv]|(order by|from|into|table)\s+['\"`]?\"?\s*\+", show(y)):
                rule = "SQL-02"
        if rule == "WEB-10" and name.startswith("net.Dial") and v.taint <= {"msg"}:
            return
        if rule == "WEB-03" and re.search(r"\bURL\b", v.src) and re.search(r"(?i)https?://\"?\s*\+|\.String\(\)|RequestURI|\.Path\b", show(node) + v.src):
            return                                      # the same address with another scheme or slash
        if rule == "CMD-02" and SHELLS.search(str(node.c or "")):
            return
        self.hit(rule, x, e, note, v)

    def program(self, e, x, args, at):
        if len(x.args) <= at:
            return
        prog = x.args[at].c
        rest = list(zip(x.args[at + 1:], args[at + 1:]))
        shell = isinstance(prog, str) and SHELLS.search(prog)
        if shell or any(isinstance(n.c, str) and n.c in ("-c", "/c", "/C", "-Command") for n, _ in rest):
            for n, v in rest:
                if v.bad("shell") and "all" not in v.clean:
                    self.hit("CMD-01", x, e, show(x)[:120], v)
                    return
        if isinstance(prog, str) and not shell:
            for i, (n, v) in enumerate(rest):
                if v.bad("option") and basic_name(n.t, self.p) not in INT and "num" not in v.clean:
                    before = [m.c for m, _ in rest[:i]]
                    y = plain(n)
                    glued = y.k == "Binary" and y.op == "+" and isinstance(leftmost(y).c, str) and leftmost(y).c or y.k == "Call" and y.callee == "fmt.Sprintf" and y.args and isinstance(y.args[0].c, str) and not y.args[0].c.startswith("%")
                    if "--" not in before and not glued and not (i and isinstance(before[-1], str) and before[-1].startswith("-") and before[-1] != "-"):
                        self.hit("CMD-03", x, e, show(x)[:120], v)
                        return

    def built(self, e, x, args):
        s = x.args[0].c
        for a, v in zip(x.args[1:], args[1:]):
            if not v.bad("x", FAR) or basic_name(a.t, self.p) in INT or basic_name(a.t, self.p) in FLOAT:
                continue
            if JSONISH.search(s) and "html" not in v.clean and not SQLISH.search(s) and not re.search(r"(?i)<(html|body|div|p|a|h\d|td|tr|li|span|b|title)\b", s):
                self.hit("JSN-12", x, e, s[:60], v)
                return
            if re.match(r"(?i)https?://|/", s) and re.search(r"[/=?&]%[sv]", s) and not {"url", "all"} & v.clean and re.search(r"(?i)https?://", s):
                self.hit("INJ-08", x, e, s[:60], v)
                return

    def page(self, e, x, name, args):
        t = tname(x.args[0].t) if x.args and not name.endswith(("Write", "Execute", "ExecuteTemplate")) else ""
        to = name == "net/http.ResponseWriter.Write" or t == "net/http.ResponseWriter" or name.startswith("text/template") and x.args and tname(x.args[0].t) == "net/http.ResponseWriter"
        if not to:
            return
        whole = "\n".join(e.func.unit.lines[e.func.line - 1:e.func.end])
        plain_text = re.search(r"(?i)application/(json|octet|xml|vnd|yaml|pdf|zip|x-)|text/(plain|csv|event)|image/|\.Encode\(", whole)
        for a, v in list(zip(x.args, args))[0 if name.endswith("Write") else 1:]:
            if v.bad("html", PEOPLE) and basic_name(a.t, self.p) not in INT and not plain_text:
                y = plain(a)
                if name.endswith("Write") and y.k == "Call" and y.callee.startswith("encoding/"):
                    continue
                if is_error(a.t):
                    continue
                self.hit("INJ-01", x, e, show(x)[:120], v)
                return

    def logged(self, e, x, args):
        fields = re.search(r"slog|zap|zerolog|klog\.\w+S$|Fields|w$|Context$", x.callee or show(x.fn)) is not None
        fmt = next((a.c for a in x.args if isinstance(a.c, str)), "")
        if not fields and "%q" not in fmt and "%+q" not in fmt:
            for a, v in zip(x.args, args):
                if v.bad("log", PEOPLE) and "crlf" not in v.clean and basic_name(a.t, self.p) == "string" and "url" not in v.clean:
                    self.hit("INJ-06", x, e, show(x)[:100], v, once="log")
                    break


HASHY = re.compile(r"(?i)hash|crc|checksum|sum$|digest|murmur|fnv|random|seed|encode|decode|mix")


def chain(n):
    out = []
    while getattr(n, "up", None) is not None and n.up.k in ("Binary", "Paren", "Unary"):
        n = n.up
        if n.k == "Binary":
            out.append(n)
    return out


def uses_check(pair, x):
    """The same condition holds the check for nil."""
    top = chain(pair)[-1] if chain(pair) else pair
    return re.search(re.escape(show(x)) + r"\s*(==|!=)\s*nil", show(top)) is not None


def plain_up(n):
    n = getattr(n, "up", None)
    while n is not None and n.k == "Paren":
        n = n.up
    return n


PARTS = {"Hour": 5, "Minute": 6, "Second": 6, "Day": 5, "Month": 4, "Weekday": 3, "YearDay": 9, "Year": 14, "Nanosecond": 30}


def small(x, p):
    """How many bits a value can really have: int(b[0])<<8 has 16."""
    x = plain(x)
    if isinstance(x.c, int):
        return max(1, abs(x.c).bit_length())
    if x.k == "Call" and x.callee.startswith("time.Time.") and x.callee[10:] in PARTS:
        return PARTS[x.callee[10:]]
    if x.k == "Call" and x.callee == "conversion" and x.args and basic_name(x.args[0].t, p) in INT:
        return min(small(x.args[0], p), INT.get(basic_name(x.conv, p), 64))
    if x.k == "Binary" and basic_name(x.t, p) in INT:
        a, b = small(x.l, p), small(x.r, p)
        if x.op == "<<" and isinstance(x.r.c, int):
            return min(a + x.r.c, 64)
        if x.op == ">>" and isinstance(x.r.c, int):
            return max(1, a - x.r.c)
        if x.op == "&":
            return min(a, b)
        if x.op in ("|", "^"):
            return max(a, b)
        if x.op == "+":
            return max(a, b) + 1
        if x.op == "%":
            return b
        if x.op == "*":
            return min(64, a + b)
    if x.k == "Call" and x.callee.endswith((".Uint16", ".Int16")):
        return 16
    if x.k == "Call" and x.callee == "len":
        return 31
    if x.k == "Name" and x.var is not None and x.var.kind == "local" and x.var.init is not None and len(x.var.sets) == 1 and x.var.init is not x and x.var.init.k in ("Call", "Binary"):
        if x.var.init.k == "Binary" or x.var.init.callee == "conversion":
            return small(x.var.init, p) if x.var.line <= x.line else INT.get(basic_name(x.t, p), 64)
    return INT.get(basic_name(x.t, p), 64)


def masked(x):
    """byte(v >> 8) and byte(v): a number is taken apart on purpose."""
    a = plain(x.args[0])
    if a.k == "Binary" and a.op in (">>", "&"):
        return True
    s, body = statement(x)
    t = show(a)
    near = [y for y in body[max(0, body.index(s) - 9):body.index(s) + 10]] if s in body else [s]
    return any(n.k == "Binary" and n.op == ">>" and t in show(n.l) for y in near if y is not None for n in _below(y))


def _below(y):
    from golook import below
    return below(y)


def leftmost(y):
    while y.k in ("Binary", "Paren"):
        y = y.l if y.k == "Binary" else y.x
    return y


def names_of(node):
    out = []
    for n in _below(node):
        if n.k == "Name" and n.var is not None and n.var.kind in ("const", "global"):
            out.append(n.name)
    return out


def from_zip(x):
    x = plain(x)
    if x.k == "Name" and x.var is not None and x.var.sets and x.var.sets[-1].k == "Assign":
        r = plain(x.var.sets[-1].rhs[0])
        return r.k == "Call" and r.callee == "archive/zip.File.Open"
    return False


def entry_name(y, e):
    """The path is made from the name of an entry in an archive."""
    def seen(x, depth=0):
        for n in _below(x):
            if n.k == "Sel" and n.name == "Name" and tname(n.x.t) in ("archive/zip.File", "archive/zip.FileHeader", "archive/tar.Header"):
                return True
            if n.k == "Name" and n.var is not None and n.var.kind == "local" and n.var.init is not None and depth < 3 and n.var.init is not x and seen(n.var.init, depth + 1):
                return True
        return False
    return seen(y)


def is_log(x):
    f = plain(x.fn)
    if x.callee and LOGGING.match(x.callee):
        return True
    return f.k == "Sel" and LOGWORD.match(f.name) is not None and LOGNAME.search(show(f.x)) is not None


def secret_name(s):
    return SECRETWORD.search(s) is not None


__all__ = ["FlowChecks", "GUARDS", "BIT", "uses", "secret_name", "is_log"]
