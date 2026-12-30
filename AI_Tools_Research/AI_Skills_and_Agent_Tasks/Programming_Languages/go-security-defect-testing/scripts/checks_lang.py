"""Checks of the language itself: errors, panic, nil, numbers, text, time, slices, maps, types, defer and stored data."""
import re

from goapi import CONTROL, LOGGING, PLANTWORD, QUIET, SECRETWORD, WRITES
from golook import (Ways, after, basic_name, below, bits, calls, deferred, ends_way, error_test, everything, handler, serves, in_main, inside, is_error, is_example, is_nil, is_test, names_in, nil_test, nodes, outermost, plain, started, statement, tname, ups, uses)
from gomodel import base_name, show
from gotypes import FLOAT, INT

ACTION = re.compile(r"^(Write|Send|Publish|Set|Save|Commit|Exec|Flush|Sync|Start|Run|Connect|Subscribe|Delete|Update|Insert|Create|Put|Register|Mkdir|MkdirAll|Rename|Chmod|Chown|Truncate|Copy|Unmarshal|Decode|Scan|Load|Open|Init|Apply|Shutdown|Wait|Store|Add|Upload|Download|Execute|Process|Handle|Configure|Enable|Disable|Stop|Reset|Restore|Migrate|Marshal|Encode)")
PURE = {"strings": "Replace ReplaceAll Trim TrimSpace TrimPrefix TrimSuffix TrimLeft TrimRight TrimFunc ToUpper ToLower Title Repeat Join Split Fields Map Clone", "bytes": "Replace ReplaceAll Trim TrimSpace TrimPrefix TrimSuffix ToUpper ToLower Repeat Join Split Clone",
        "time.Time": "Add AddDate Truncate Round UTC Local In Sub Format", "slices": "Delete Insert Compact CompactFunc DeleteFunc Replace Grow Clip Clone Concat Sorted", "strconv": "Itoa Quote FormatInt Atoi", "path/filepath": "Join Clean Base Dir Ext", "path": "Join Clean Base Dir", "net/url.URL": "JoinPath String", "maps": "Clone",
        "fmt": "Sprintf Sprint Sprintln", "context": "WithValue", "math": "Abs Round Floor Ceil Max Min", "net/http.Request": "WithContext Clone", "html": "EscapeString", "sort": "Reverse", "errors": "Join Unwrap"}
PURE = {f"{p}.{n}" for p, ns in PURE.items() for n in ns.split()}
UNIT = {"Nanosecond", "Microsecond", "Millisecond", "Second", "Minute", "Hour"}
LOCKS = {"sync.Mutex", "sync.RWMutex", "sync.WaitGroup", "sync.Once", "sync.Cond", "sync.Pool", "sync.Map", "sync/atomic.Int32", "sync/atomic.Int64", "sync/atomic.Uint32", "sync/atomic.Uint64", "sync/atomic.Bool", "sync/atomic.Value", "sync/atomic.Pointer"}
VERB = re.compile(r"%(?:\[(\d+)\])?([-+# 0]*)(\*|\d+)?(?:\.(\*|\d+)?)?(?:\[(\d+)\])?([a-zA-Z%])")
PRINTF = {"fmt.Sprintf": 0, "fmt.Printf": 0, "fmt.Errorf": 0, "fmt.Fprintf": 1, "log.Printf": 0, "log.Fatalf": 0, "log.Panicf": 0, "fmt.Appendf": 1, "github.com/pkg/errors.Errorf": 0, "github.com/pkg/errors.Wrapf": 1, "testing.T.Errorf": 0, "log.Logger.Printf": 0, "log.Logger.Fatalf": 0}


def run(r, u, p):
    for d in u.decls:
        if d.k == "TypeDecl":
            types(r, u, p, d)
    for f in u.funcs:
        if f.body is None:
            continue
        errors(r, f, p)
        panics(r, f, p)
        nils(r, f, p)
        numbers(r, f, p)
        texts(r, f, p)
        times(r, f, p)
        slices(r, f, p)
        flow(r, f, p)
        stored(r, f, p)
    package(r, u, p)


# ---- errors

def gives_error(c):
    t = c.t
    if t is None:
        return False
    return is_error(t) or t.k == "tuple" and bool(t.results) and is_error(t.results[-1])


def logs(s):
    """The statement only writes something for people."""
    if s.k != "ExprS":
        return False
    c = plain(s.x)
    if c.k != "Call":
        return False
    n = c.callee or show(c.fn)
    return bool(LOGGING.match(n)) or n.startswith(("fmt.Print", "fmt.Fprint")) or re.search(r"(?i)(^|\.)(\w*log\w*|lc|slog|klog|l|t|b|s\.\w*log\w*)\.(\w+)$|\.(Print|Info|Warn|Warning|Error|Debug|Trace|Notice)(f|w|ln)?$", show(c.fn)) is not None


WHY = re.compile(r"(?i)ignor|best.?effort|purpose|intent|deliberat|don'?t (care|need|want)|doesn'?t matter|not matter|not (an? )?(error|fatal|critical|important|a problem|needed)|never|cannot|can'?t|safe|expected|optional|no error|always|\bfine\b|\bok(ay)?\b|skip|may (fail|not)|might|could|harmless|already|if (it|this|that|there|the|we)|fall ?back|default|instead|because|since|swallow|discard|drop|nothing|regardless|even (if|when|though)|must not|should not|unless|just|only")


def told(u, a, b, why=False):
    """A comment says that this is on purpose. why=True: any comment is not enough, it has to give a reason."""
    return any(a - 1 <= n <= b and (not re.match(r"//\s*(go:|nolint)", c) and (not why or WHY.search(c)) or "nilerr" in c) for n, c in u.comments)


def errors(r, f, p):
    u = f.unit
    sample = is_example(u.path)
    results = f.results or ()
    last_error = bool(results) and is_error(results[-1].t)
    for s in nodes(f, "ExprS") if not sample else ():
        c = plain(s.x)
        if c.k != "Call":
            continue
        n = c.callee
        if n in ("errors.New", "fmt.Errorf", "github.com/pkg/errors.New", "github.com/pkg/errors.Errorf"):
            r.hit("GO-ERR-16", s.line, f, show(c)[:100])
            continue
        if not gives_error(c) or n in QUIET or deferred(f) or c.recv is not None and show(c.recv) in ("os.Stdout", "os.Stderr"):
            continue
        name = c.fn.name if c.fn.k in ("Sel", "Name") else ""
        own = c.to is not None and not c.to.unit.is_test
        if own and getattr(c.to, "body", None) is not None and not fails(c.to):
            continue                                        # it has an error in its result and never gives one
        if n.startswith("text/tabwriter.") or re.search(r"(ResponseWriter|http\.\w*Writer|Context)\.Write\w*$", n):
            continue
        if name in ("Close", "Fprintf", "Fprintln", "Fprint", "Printf", "Println", "Print", "Setenv", "Unsetenv", "Remove", "RemoveAll", "Help", "Usage", "Shutdown", "Kill", "Signal", "Release") and not own or name.lower().startswith(("print", "log", "close", "must", "debug", "trace", "warn", "info")):
            continue
        if re.match(r"net\.\w+\.Set\w*(Deadline|KeepAlive|NoDelay)|crypto/tls\.Conn\.Set", n) or "/websocket." in n and "Deadline" in n:
            continue
        if cannot_fail(f, c, n, name, own):
            continue
        if n in WRITES or CONTROL.search(n) or own or ACTION.match(name) or walks(n, c):
            r.hit("GO-ERR-01", s.line, f, show(c)[:100])
    for s in nodes(f, "Assign") if not sample else ():
        assigned(r, f, p, s, last_error)
    for s in nodes(f, "If"):
        checked(r, f, p, s, last_error)
    for b in nodes(f, "Binary") if f.name not in ("Is", "As", "Unwrap") else ():
        if b.op in ("==", "!="):
            for x, y in ((b.l, b.r), (b.r, b.l)):
                y = plain(y)
                if is_error(x.t) and is_error(y.t) and not is_nil(y) and not is_nil(x) and y.k in ("Name", "Sel") and re.match(r"(Err[A-Z]|err[A-Z]|\w+Error$)", y.name) and (y.path is not None or y.var is not None and y.var.kind == "global"):
                    full = f"{y.path}.{y.name}" if y.path else y.name
                    if full not in ("net/http.ErrServerClosed", "io.EOF") and plain(x).k in ("Name", "Call") and not (plain(x).k == "Call" and plain(x).callee.endswith("errors.Cause")):
                        r.hit("GO-ERR-08", b.line, f, show(b))
                    break
            for x, y in ((b.l, b.r), (b.r, b.l)):
                x = plain(x)
                if x.k == "Call" and x.callee == "error.Error" and not is_test(u.path):
                    r.hit("GO-ERR-12", b.line, f, show(b)[:100])
                    break
    for c in calls(f, "strings.Contains", "strings.HasPrefix", "strings.HasSuffix", "strings.EqualFold", "regexp.MatchString"):
        for a in c.args[:2]:
            a = plain(a)
            if a.k == "Call" and a.callee == "error.Error":
                r.hit("GO-ERR-12", c.line, f, show(c)[:100])
    for a in nodes(f, "Assert") if f.name not in ("Is", "As", "Unwrap", "Cause") else ():
        if is_error(a.x.t) and a.type is not None and a.type.k != "IfaceT" and not (a.t is not None and is_iface(a.t, p) and not str(a.t).startswith("net.")):
            r.hit("GO-ERR-09", a.line, f, show(a))
    for s in nodes(f, "TypeSwitch"):
        if is_error(s.x.t) and any(t is not None and t.k == "ptr" for c in s.cases for t in getattr(c, "types", ())):
            r.hit("GO-ERR-09", s.line, f, f"switch {show(s.x)}.(type)")
    for c in calls(f, "errors.As"):
        if len(c.args) == 2 and c.args[1].t is not None and c.args[1].t.k in ("named", "basic", "struct") and str(c.args[1].t) not in ("any",) and not is_iface(c.args[1].t, p):
            r.hit("GO-ERR-21", c.line, f, show(c))
        x = plain(c.args[1]) if len(c.args) == 2 else None
        if x is not None and x.k == "Name" and x.var is not None and x.var.kind == "local" and not x.var.taken and getattr(x.var.node, "k", "") == "Var" and not x.var.node.values and x.t is not None and x.t.k == "ptr" and len(x.var.sets) < 2:
            r.hit("GO-ERR-21", c.line, f, f"{show(c)}: {x.name} is still nil")
    for c in calls(f, "fmt.Errorf"):
        s = c.args[0].c if c.args else None
        if isinstance(s, str) and "%w" not in s and asks_kind(u.pkg) and any(is_error(a.t) and plain(a).k in ("Name", "Sel") for a in c.args[1:]):
            r.hit("GO-ERR-10", c.line, f, show(c)[:100], once="ERR-10")
    loops(r, f, p)
    hidden(r, f)
    typed_nil(r, f, p, results)


def is_iface(t, p):
    t = p.under(t) if t is not None and t.k == "named" else t
    return t is not None and t.k == "iface"


def cannot_fail(f, c, n, name, own):
    """Writes into memory, fixed first values, and answers to a partner who may be gone: nobody could do anything with the error."""
    kinds = [str(a.t) for a in c.args if a.t is not None]
    if n.startswith("net/http.ResponseController.") or n == "encoding/json.Encoder.Encode" and "ResponseWriter" in (str(plain(plain(c.fn).x).args[0].t) if c.fn.k == "Sel" and plain(plain(c.fn).x).k == "Call" and plain(plain(c.fn).x).args else ""):
        return True
    if re.match(r"(hash(/\w+)?|crypto/\w+)\.\w+(\.\w+)?\.?Write$", n) or not own and name == "Write" and kinds and re.fullmatch(r"\*?(bytes\.Buffer|strings\.Builder)", kinds[0]):
        return True
    if own and any(re.search(r"\bbytes\.Buffer|strings\.Builder", k) for k in kinds) and re.match(r"(?i)(write|put|append|encode|add)", name):
        return True
    if own and any("ResponseWriter" in k for k in kinds) and re.search(r"(?i)err|resp|reply|write|json|render|answer|send", name):
        return True
    x = plain(c.recv) if c.recv is not None else None
    return own and bool(c.args) and all(a.c is not None for a in c.args) and re.match(r"(?i)new|make|default", f.name) is not None and x is not None and x.k == "Name" and x.var is not None and x.var.kind == "local"


def walks(n, c):
    """A walk through folders whose function gives errors back."""
    if n not in ("path/filepath.Walk", "path/filepath.WalkDir", "io/fs.WalkDir") or not c.args or plain(c.args[-1]).k != "FuncLit":
        return False
    return any(x.k == "Return" and x.values and not is_nil(plain(x.values[-1])) and not show(plain(x.values[-1])).endswith((".SkipDir", ".SkipAll")) for x in below(plain(c.args[-1]).body))


def asks_kind(pkg):
    got = getattr(pkg, "asks", None)
    if got is None:
        got = pkg.asks = any(re.search(r"errors\.(Is|As|AsType)\(", u.source) for u in pkg.units if not u.is_test)
    return got


SHORT = re.compile(r"^(strconv\.(Atoi|Parse\w+)|time\.(Parse|ParseDuration|LoadLocation|ParseInLocation)|net/url\.Parse|os\.(Open|OpenFile|Create|ReadFile|Stat|ReadDir)|io\.ReadAll|io/ioutil\.Read\w+|net\.(ParseCIDR|ResolveTCPAddr|ResolveUDPAddr|Dial\w*|Listen\w*)|encoding/hex\.DecodeString|encoding/base64\.Encoding\.DecodeString|encoding/binary\.Read|net/http\.(Get|Post|NewRequest\w*|Client\.Do)|regexp\.Compile|database/sql\.\w+\.(Query|Exec|Prepare|Begin)\w*|encoding/json\.Unmarshal|os/exec\.Cmd\.(Output|CombinedOutput)|crypto/x509\.Parse\w+)$")


def looked_at(s):
    """The next line asks whether the result is there."""
    st, body = statement(s)
    nxt = body[body.index(st) + 1] if st in body and body.index(st) + 1 < len(body) else None
    first = plain(s.lhs[0])
    return nxt is not None and nxt.k == "If" and first.k in ("Name", "Sel") and any(nil_test(b)[0] is not None and show(nil_test(b)[0]) == show(first) for b in either(nxt.cond))


OPENS = re.compile(r"^[\w.-]+\.\w+/.*\.(New\w*(Client|Server|Reader|Writer|Conn\w*|Session|With\w+)|(Open|Dial|Connect|Listen|Parse|Decode|Unmarshal)[A-Z]?\w*)$")


def assigned(r, f, p, s, last_error):
    u = f.unit
    if len(s.rhs) != 1:
        return
    c = plain(s.rhs[0])
    last = plain(s.lhs[-1])
    if c.k == "Call" and last.k == "Name" and last.var is not None and not is_error(last.t) and re.search(r"(?i)err", last.name) and len(s.lhs) > 1:        # an error with a type of its own
        st, body = statement(s)
        nxt = body[body.index(s) + 1] if st is s and body.index(s) + 1 < len(body) else None
        if nxt is not None and nxt.k == "If" and nxt.init is None:
            other, bad = error_test(nxt.cond)
            if other is not None and bad and uses(nxt.then, last.var) and not uses(nxt.then, other):
                r.hit("GO-ERR-06", nxt.line, f, f"{other.name} is checked, {last.name} was set")
    if c.k == "Call" and c.t is None and c.to is None and len(s.lhs) == 2 and last.k == "Name" and last.name == "_" and OPENS.search(c.callee) and plain(s.lhs[0]).k == "Name" and plain(s.lhs[0]).name != "_" and not told(u, s.line, s.line, True):
        r.hit("GO-ERR-02", s.line, f, show(c)[:100])            # a module that is not here; by its name it opens or reads something
    if c.k != "Call" or not gives_error(c):
        return
    several = c.t.k == "tuple" and len(c.t.results) == len(s.lhs) or is_error(c.t) and len(s.lhs) == 1
    if not several:
        return
    if last.k == "Name" and last.name == "_":
        n = c.callee
        if n in WRITES or CONTROL.search(n) or n.endswith((".Commit", ".Exec", ".ExecContext")) and len(s.lhs) == 1:
            r.hit("GO-ERR-02", s.line, f, show(c)[:100])
        elif len(s.lhs) > 1 and any(plain(x).k != "Name" or plain(x).name != "_" for x in s.lhs[:-1]) and not told(u, s.line, s.line, True):
            if looked_at(s):
                return
            if SHORT.match(n) and not all(a.c is not None for a in c.args) or c.to is not None and not c.to.unit.is_test and c.to.body is not None and fails(c.to):
                r.hit("GO-CRY-09" if n == "crypto/rand.Read" else "GO-ERR-02", s.line, f, show(c)[:100])
        return
    if last.k != "Name" or last.var is None:
        return
    err = last.var
    st, body = statement(s)
    if st is not s:
        return
    rest = body[body.index(s) + 1:]
    for t in rest:                                      # the next statement that touches err
        if not uses(t, err):
            continue
        if t.k == "Assign" and any(plain(x).k == "Name" and plain(x).var is err for x in t.lhs) and not any(uses(y, err) for y in t.rhs) and err.kind != "global" and not err.taken and not err.inner:
            r.hit("GO-ERR-03", s.line, f, f"{show(c)[:80]}, then line {t.line}")
        break
    if rest and rest[0].k == "If" and rest[0].init is None:
        other, bad = error_test(rest[0].cond)
        if other is not None and other is not err and bad and not uses(rest[0], err) and other.sets and all(x is not s for x in other.sets) and other.line != last.line and asked_before(body, s, other):
            r.hit("GO-ERR-06", rest[0].line, f, f"{other.name} is checked, {err.name} was set")
    if s.op == ":=" and getattr(last, "hides", None) is not None and is_error(last.hides.t) and last.hides.kind in ("local", "result") and last.hides.func is f:
        shadowed(r, f, s, err, last.hides, rest)


def fails(g):
    """The function can really give an error."""
    return any(len(n.values) > 1 and not is_nil(n.values[-1]) or len(n.values) == 1 and not is_nil(n.values[0]) for n in nodes(g, "Return")) and not all(not n.values for n in nodes(g, "Return"))


def asked_before(body, s, var):
    return any(t.k == "If" and uses(t.cond, var) for t in body[:body.index(s)])


def either(c):
    """The parts of a || b || c."""
    c = plain(c)
    return either(c.l) + either(c.r) if c.k == "Binary" and c.op == "||" else [c]


def shadowed(r, f, s, err, outer, rest):
    """The inner err is only logged or tested, and the outer one is returned or tested behind the block."""
    block = getattr(s, "up", None)
    if block is None or block.k != "Block" or block is f.body:
        return
    if any(n.k in ("Return", "Branch") or n.k == "Call" and any(uses(a, err) for a in n.args) for t in rest for n in below(t) if not (t.k == "If" and error_test(t.cond) == (err, False) and t.els is None)):
        pass
    elif rest and rest[0].k == "If" and error_test(rest[0].cond) == (err, False) and rest[0].els is None and outer.kind == "result" and not told(f.unit, s.line, rest[0].line) and any(n.k == "Return" and not n.values for n in f.body.body[-1:]):
        r.hit("GO-ERR-04", s.line, f, f"{err.name} here is a new one, and the function returns the outer one")
        return
    for n in below(block):
        if n.k == "Return" and any(uses(v, err) for v in n.values) or n.k == "Assign" and any(uses(v, err) for v in n.rhs) and any(plain(x).k == "Name" and plain(x).var is outer for x in n.lhs):
            return
        if n.k == "If" and ends_way(n.then) and any(error_test(b) == (err, True) for b in either(n.cond)):
            return
    st, body = statement(block)
    behind = body[body.index(st) + 1:] if st in body else []
    for t in behind:
        if t.k == "Assign" and any(plain(x).k == "Name" and plain(x).var is outer for x in t.lhs):
            return
        if uses(t, outer):
            r.hit("GO-ERR-04", s.line, f, f"{err.name} here is a new one; line {t.line} looks at the outer one")
            return


def hidden(r, f):
    """v, ok := m[k]; if !ok { v := make() }: the new value stays in the block."""
    for s in nodes(f, "If"):
        c = plain(s.cond)
        if c.k != "Unary" or c.op != "!" or plain(c.x).k != "Name" or s.els is not None or ends_way(s.then):
            continue
        for t in s.then.body:
            x = plain(t.lhs[0]) if t.k == "Assign" and t.op == ":=" and len(t.lhs) == 1 else None
            old = getattr(x, "hides", None) if x is not None and x.k == "Name" else None
            if old is not None and old.kind == "local" and any(q.k == "Assign" and len(q.lhs) == 2 and plain(q.lhs[0]).k == "Name" and plain(q.lhs[0]).var is old and plain(q.lhs[1]).k == "Name" and plain(q.lhs[1]).var is plain(c.x).var for q in old.sets) and any(uses(q, old) for q in after(s)):
                r.hit("GO-ERR-04", t.line, f, f"{x.name} here is a new one; behind the block the old one is used")


def checked(r, f, p, s, last_error):
    var, bad = error_test(s.cond)
    u = f.unit
    if var is None:
        if s.cond.k == "Binary" and s.cond.op in ("&&", "||") and False:
            return
        return
    body = s.then.body
    if not bad:                                         # if err == nil
        for t in body[:3]:
            if t.k == "Return" and t.values and last_error and plain(t.values[-1]).k == "Call" and plain(t.values[-1]).callee in ("errors.New", "fmt.Errorf", "github.com/pkg/errors.New") and len(body) == 1 and uses(t.values[-1], var):
                r.hit("GO-ERR-18", s.line, f, show(s.cond))
            elif t.k == "ExprS" and plain(t.x).k == "Call" and plain(t.x).callee.startswith("log.Fatal") and any(uses(a, var) for a in plain(t.x).args):
                r.hit("GO-ERR-18", s.line, f, show(s.cond))
        return
    if not body:
        r.hit("GO-ERR-11", s.line, f, "the block is empty") if not told(u, s.line, s.then.end) else None
        return
    ret = body[-1] if body[-1].k == "Return" else None
    used = any(uses(t, var) for t in body)
    if ret is not None and ret.values and not used and not told(u, s.line, s.then.end) and var.kind != "global":
        if last_error and is_nil(ret.values[-1]) and len(ret.values) == len(f.results) and not re.search(r"NotExist|NotFound|NoRows", "\n".join(u.lines[(s.up.line if s.up is not None and s.up.k == "If" else s.line) - 1:s.line])):
            r.hit("GO-ERR-07", ret.line, f, f"{var.name} is lost here")
        elif not last_error and len(body) == 1 and not any(is_error(v.t) for v in f.results) and all(isinstance(plain(v).c, (int, float, str)) and not isinstance(plain(v).c, bool) or is_nil(v) for v in ret.values) and any(basic_name(v.t, p) in INT or basic_name(v.t, p) in FLOAT for v in f.results):
            if plain(ret.values[0]).c in (0, "") and plain(ret.values[0]).c is not False and not is_example(u.path):
                r.hit("GO-ERR-20", ret.line, f, f"{show(ret.values[0])} for {var.name}")
    st, around = statement(s)
    if around and not is_example(u.path) and not ends_way(s.then) and s.els is None and all(logs(t) for t in body):
        made = s.init if s.init is not None else around[around.index(st) - 1] if around.index(st) else None
        if made is not None and made.k == "Assign" and len(made.lhs) > 1 and plain(made.lhs[-1]).k == "Name" and plain(made.lhs[-1]).var is var and s.init is None and not told(u, made.line, made.line, True):
            for x in made.lhs[:-1]:
                x = plain(x)
                if x.k == "Name" and x.var is not None and any(uses(t, x.var) for t in around[around.index(st) + 1:around.index(st) + 6]):
                    n = plain(made.rhs[0])
                    if n.k == "Call" and x.t is not None and x.t.k != "ptr" and not (n.callee.startswith(("os.Hostname", "io.Copy")) or n.callee.endswith((".Read", ".Write"))):
                        r.hit("GO-ERR-11", s.line, f, f"{x.name} is used although {show(n.fn)} failed")
                    break
    made = s.init or (around[around.index(st) - 1] if around and around.index(st) else None)
    if made is not None and made.k == "Assign" and len(made.lhs) == 2 and len(made.rhs) == 1:
        c = plain(made.rhs[0])
        n = plain(made.lhs[0])
        if c.k == "Call" and c.callee == "io.Reader.Read" and n.k == "Name" and n.var is not None and ends_way(s.then) and not uses(s, n.var) and s.init is None:
            r.hit("GO-ERR-19", s.line, f, show(c))


def loops(r, f, p):
    whole = "\n".join(f.unit.lines[f.line - 1:f.end])
    for s in nodes(f, "For"):
        c = plain(s.cond) if s.cond is not None else None
        if c is None or c.k != "Call" or c.recv is None:
            continue
        what = show(c.recv)
        if c.callee.endswith((".Rows.Next", "/sqlx.Rows.Next", ".Cursor.Next")) and not re.search(re.escape(what) + r"\.Err\(\)", whole) and f"return {what}" not in whole:
            r.hit("GO-ERR-14", s.line, f, f"{what}.Err")
        elif c.callee == "bufio.Scanner.Scan" and not re.search(re.escape(what) + r"\.Err\(\)", whole):
            v = plain(c.recv)
            made = v.var.init if v.k == "Name" and v.var is not None else None
            a = plain(made.args[0]) if made is not None and made.k == "Call" and made.args else None
            if a is None or not (a.k == "Call" and a.callee in ("strings.NewReader", "bytes.NewReader", "bytes.NewBuffer", "bytes.NewBufferString")):
                r.hit("GO-ERR-14", s.line, f, f"{what}.Err")
    for d in nodes(f, "Defer"):
        c = plain(d.call)
        if c.k == "Call" and c.callee == "os.File.Close" and c.recv is not None and plain(c.recv).k == "Name" and plain(c.recv).var is not None:
            v = plain(c.recv).var
            made = plain(v.init) if v.init is not None else plain(v.sets[0].rhs[0]) if v.sets and v.sets[0].k == "Assign" and len(v.sets[0].rhs) == 1 else None
            if made is not None and made.k == "Call" and (made.callee in ("os.Create", "os.CreateTemp") or made.callee == "os.OpenFile" and len(made.args) > 1 and re.search(r"O_(WRONLY|RDWR|APPEND)", show(made.args[1]))) and not re.search(r"(?<!defer )\b" + re.escape(v.name) + r"\.(Sync|Close)\(\)", whole):
                r.hit("GO-ERR-13", d.line, f, f"{v.name} from {show(made.fn)}")


def typed_nil(r, f, p, results):
    for s in nodes(f, "Return"):
        for v, res in zip(s.values, results if len(results) == len(s.values) else ()):
            x = plain(v)
            if x.k == "Name" and x.var is not None and x.var.kind == "local" and x.t is not None and x.t.k == "ptr" and x.t.elem is not None and is_iface_or_error(res.t, p):
                made = x.var.sets[0] if x.var.sets else None
                if made is not None and made.k == "Var" and not made.values:
                    r.hit("GO-ERR-15" if is_error(res.t) else "GO-NIL-10", s.line, f, f"{x.name} is a {show_type(x.t)}")


def is_iface_or_error(t, p):
    return is_error(t) or t is not None and t.k == "named" and is_iface(t, p)


def show_type(t):
    return re.sub(r"[\w./-]*/", "", str(t))


# ---- panic, recover, nil

def panics(r, f, p):
    u = f.unit
    main = in_main(f) or re.search(r"(^|/)(cmd|cli|commands?)(/|$)", u.path) is not None or f.name in ("init", "TestMain") or outermost(f).name.startswith(("must", "Must", "init"))
    for c in calls(f, "panic"):
        x = plain(c.args[0]) if c.args else None
        if x is None or main or is_example(u.path) or told(u, c.line, c.line, True) or re.search(r"\brand\.|template\.|regexp\.", "\n".join(u.lines[max(c.line - 4, 0):c.line])):
            continue
        s = inside(c, "If")
        if is_error(x.t) and x.k == "Name" and u.package != "main":
            r.hit("GO-PAN-01", c.line, f, show(c), once=("PAN-01", f.scope))
        elif s is not None and s.k == "If" and serves(f) and x.t is not None:
            r.hit("GO-PAN-01", c.line, f, show(c)[:100])
    for c in calls(f):
        fatal = c.callee in ("os.Exit", "log.Fatal", "log.Fatalf", "log.Fatalln")
        if not fatal or is_test(u.path):
            continue
        before = [d for d in nodes(f, "Defer") if d.line < c.line and not inside_branch_end(d, c)]
        if before:
            r.hit("GO-PAN-02", c.line, f, f"defer in line {before[0].line} does not run", once=("PAN-02", f.scope))
        elif u.package != "main" and not main:
            r.hit("GO-PAN-02", c.line, f, show(c)[:100], once=("PAN-02", f.scope))
        elif serves(f) and not in_main(f):
            r.hit("GO-PAN-02", c.line, f, show(c)[:100])
    for c in calls(f, "recover"):
        up = c.up
        if up is not None and up.k == "Defer":
            r.hit("GO-PAN-03", c.line, f, "defer recover()")
            continue
        if f.node.k == "FuncLit":
            if not deferred(f) and f.outer is not None and any(deferred(g) for g in outers(f)):
                r.hit("GO-PAN-03", c.line, f, "one function too deep")
                continue
        if deferred(f) or f.node.k == "FuncDecl":
            quiet(r, f, c)
    if server_loop(f):
        for g in nodes(f, "Go"):
            c = plain(g.call)
            to = c.to
            if to is not None and hasattr(to, "body") and to.body is not None and not recovers(to, 0) and any(tname(v.t) in ("net.Conn", "net.TCPConn", "net.UDPConn") for v in [*to.params, *([to.recv_var] if to.recv_var else [])] if v.t is not None):
                r.hit("GO-PAN-05", g.line, f, show(c)[:80])


def inside_branch_end(d, c):
    """The defer stands in a block that c is not in."""
    b = inside(d, "Block")
    return b is not None and b not in list(ups(c))


def outers(f):
    while f.outer is not None:
        f = f.outer
        yield f


def server_loop(f):
    return any(c.callee.endswith((".Accept", ".AcceptTCP")) for c in everything(f, "Call"))


def recovers(f, depth):
    if any(c.callee == "recover" for c in everything(f, "Call")):
        return True
    return depth < 2 and any(plain(d.call).to is not None and hasattr(plain(d.call).to, "body") and plain(d.call).to.body is not None and recovers(plain(d.call).to, depth + 1) for d in nodes(f, "Defer"))


def quiet(r, f, c):
    """What recover gives is thrown away without a word."""
    s = inside(c, "Assign", "ExprS", "If")
    if told(f.unit, f.line, f.end, why=s is not None and s.k != "ExprS"):
        return
    if s is None:
        return
    if s.k == "ExprS" and plain(s.x) is c or s.k == "Assign" and plain(s.lhs[0]).k == "Name" and plain(s.lhs[0]).name == "_":
        r.hit("GO-PAN-04", c.line, f, "")
    elif s.k == "Assign":
        st = inside(c, "If")
        if st is not None and st.init is s and not st.then.body:
            r.hit("GO-PAN-04", c.line, f, "")
    elif s.k == "If" and not s.then.body:
        r.hit("GO-PAN-04", c.line, f, "")


def nils(r, f, p):
    for s in nodes(f, "If"):
        x, isnil = nil_test(s.cond)
        if x is None or x.k not in ("Name", "Sel") or x.t is None or x.t.k != "ptr" or not isnil:
            continue
        st, body = statement(s)
        if st is not s:
            continue
        what = show(x)
        for t in reversed(body[max(0, body.index(s) - 6):body.index(s)]):
            if t.k == "Assign" and any(show(y) == what or what.startswith(show(y) + ".") for y in t.lhs) or t.k == "DeclS" or t.k not in ("Assign", "ExprS", "Defer"):
                break
            if t.k == "Defer":
                continue
            hit = next((n for n in below(t, False) if (n.k == "Sel" and show(n.x) == what and n.member is not None and n.member[0] == "field" or n.k == "Star" and show(n.x) == what) and not guarded(n, what)), None)
            if hit is not None and x.k == "Name" and x.var is not None and not x.var.inner:
                r.hit("GO-NIL-04", hit.line, f, f"{show(hit)}, checked in line {s.line}")
                break
    for k in ("Send", "Recv"):
        for s in nodes(f, k):
            x = plain(s.ch if k == "Send" else s.x)
            if x.k == "Name" and x.var is not None and x.var.kind == "local" and x.var.func is f and len(x.var.sets) == 1 and x.var.sets[0].k == "Var" and not x.var.sets[0].values and not x.var.taken and not x.var.inner and inside(s, "Select") is None:
                r.hit("GO-NIL-09", s.line, f, show(x))
    for c in calls(f):
        fn = plain(c.fn)
        if c.dyn and fn.k == "Sel" and fn.member is not None and fn.member[0] == "field" and fn.name[:1].isupper() and c.to is None:
            own = tname(fn.x.t)
            if own and never_checked(f, fn) and left_out(p, own, fn.name):
                r.hit("GO-NIL-07", c.line, f, show(c.fn))


def guarded(n, what):
    for u in ups(n):
        if u.k == "Binary" and re.search(re.escape(what) + r" != nil", show(u)):
            return True
    return False


def never_checked(f, fn):
    what = re.escape(show(fn))
    whole = "\n".join(outermost(f).unit.lines[outermost(f).line - 1:outermost(f).end])
    return re.search(what + r"\s*[!=]=\s*nil", whole) is None


def left_out(p, own, name):
    """Somewhere in the project the struct is made without this field, and nobody sets it later."""
    table = p.cache.get("literals")
    if table is None:
        table = p.cache["literals"] = {"made": {}, "set": set()}
        for u in p.units:
            if u.is_test:
                continue
            for f in u.funcs:
                for x in nodes(f, "CompositeLit"):
                    t = tname(x.t)
                    if t:
                        table["made"].setdefault(t, []).append({k.name for k, _ in x.items if k is not None and k.k == "Name"} if not x.items or x.items[0][0] is not None else None)
                for s in nodes(f, "Assign"):
                    for x in s.lhs:
                        x = plain(x)
                        if x.k == "Sel" and tname(x.x.t):
                            table["set"].add((tname(x.x.t), x.name))
    return (own, name) not in table["set"] and any(m is not None and name not in m for m in table["made"].get(own, ()))


# ---- numbers

def numbers(r, f, p):
    for b in nodes(f, "Binary"):
        lt, rt = basic_name(b.l.t, p), basic_name(b.r.t, p)
        if b.op in ("==", "!=") and lt in FLOAT and rt in FLOAT | {"float", "int"} | FLOAT and b.c is None:
            if any(plain(x).k == "Call" and plain(x).callee == "math.NaN" for x in (b.l, b.r)):
                r.hit("GO-NUM-09", b.line, f, show(b))
            elif b.l.c is None and b.r.c is None and show(plain(b.l)) != show(plain(b.r)) and not any(plain(x).k == "Call" and plain(x).callee == "conversion" and basic_name(plain(x).args[0].t, p) in FLOAT for x in (b.l, b.r)) and not is_test(f.unit.path) and not whole_number(b.l) and not whole_number(b.r):
                if not re.search(r"(?i)equal|same|changed|dirty|sentinel|trunc|floor|round|inf\b|prev|last|old|initial|before|cached|current|default", f.name + show(b)):
                    r.hit("GO-NUM-07", b.line, f, show(b))
        if b.op == "<<" and isinstance(b.r.c, int) and b.l.c is None:
            n, _ = bits(b.l.t, p)
            if n and b.r.c >= n:
                r.hit("GO-NUM-10" if n == 8 else "GO-NUM-17", b.line, f, show(b))
        if b.op == ">>" and isinstance(b.r.c, int) and b.l.c is None:
            n, _ = bits(b.l.t, p)
            if n and b.r.c >= n:
                r.hit("GO-NUM-17", b.line, f, show(b))
        if b.op == "^" and isinstance(b.l.c, int) and isinstance(b.r.c, int) and b.l.c in (2, 10) and plain(b.l).k == "Lit" and plain(b.r).k == "Lit" and plain(b.l).text in ("2", "10"):
            r.hit("GO-NUM-13", b.line, f, f"{show(b)} is {b.l.c ^ b.r.c}")
        if b.op in ("<", ">=") and b.r.c == 0 and not isinstance(b.r.c, bool) and b.l.c is None:
            _, unsigned = bits(b.l.t, p)
            x = plain(b.l)
            if unsigned or x.k == "Call" and x.callee in ("len", "cap"):
                r.hit("GO-NUM-14", b.line, f, show(b))
        if b.op == "-" and basic_name(b.l.t, p).startswith("u") and plain(b.l).k == "Call" and plain(b.l).callee == "conversion" and plain(b.l).args and plain(plain(b.l).args[0]).k == "Call" and plain(plain(b.l).args[0]).callee == "len" and isinstance(b.r.c, int) and b.r.c > 0:
            what = show(plain(b.l).args[0])
            whole = "\n".join(f.unit.lines[f.line - 1:b.line])
            if not re.search(re.escape(what) + r"\s*(<|<=|==|>|>=)", whole):
                r.hit("GO-NUM-03", b.line, f, show(b))
    for c in calls(f, "conversion"):
        if len(c.args) == 1 and basic_name(c.conv, p) == "int" and isinstance(c.args[0].c, int) and abs(c.args[0].c) > 2 ** 31 or len(c.args) == 1 and isinstance(getattr(c, "c", None), int) and basic_name(c.conv, p) == "int" and abs(c.c) > 2 ** 31:
            r.hit("GO-NUM-16", c.line, f, show(c))
        if len(c.args) != 1 or c.c is not None:
            continue
        x, to = plain(c.args[0]), basic_name(c.conv, p)
        if x.k == "Binary" and to in FLOAT and x.op == "/" and basic_name(x.t, p) in INT and x.c is None and c.args[0].c is None:
            if not re.search(r"(?i)time|dur|elapsed|since", show(x)) and str(c.conv).endswith(("float64", "float32")):
                r.hit("GO-NUM-06", c.line, f, show(c))
        if x.k == "Binary" and to in ("int64", "uint64") and x.op in ("*", "<<") and x.c is None:
            n, _ = bits(x.t, p)
            if 0 < n <= 32 and not (isinstance(x.r.c, int) and x.op == "<<" and x.r.c < 8):
                r.hit("GO-NUM-04", c.line, f, show(c))
        if to in INT and x.k == "Binary" and x.op == "*" and basic_name(x.t, p) in FLOAT and any(plain(y).c in (10, 100, 1000, 10000, 10.0, 100.0, 1000.0) for y in (x.l, x.r)) and not re.search(r"(?i)time|sec|dur|delay|percent|progress|alpha|pixel|width|height|jitter|backoff", show(x)):
            r.hit("GO-NUM-15", c.line, f, show(c))
        if to == "int" and x.k == "Call" and x.callee in ("time.Time.UnixNano", "time.Time.UnixMilli", "time.Time.UnixMicro"):
            r.hit("GO-NUM-16", c.line, f, show(c))
    for c in calls(f, "strconv.ParseFloat"):
        o = outermost(f)
        whole = "\n".join(o.unit.lines[o.line - 1:o.end])
        s, _ = statement(c)
        near = show(c) + " ".join(show(x) for x in getattr(s, "lhs", ())) + o.name
        if not re.search(r"IsNaN|IsInf|Validate|valid", whole) and (re.search(r"(?i)limit|max|min|price|amount|set_?point|target|threshold|interval", near) or PLANTWORD.search(near)) and not is_test(o.unit.path):
            r.hit("GO-NUM-08", c.line, f, show(c))


def whole_number(x):
    x = plain(x)
    return x.k == "Call" and (x.callee in ("math.Trunc", "math.Floor", "math.Round", "math.Ceil", "math.Inf") or x.callee == "conversion" and x.args and str(x.args[0].t) in INT)


# ---- text

def texts(r, f, p):
    u = f.unit
    for s in nodes(f, "ExprS"):
        c = plain(s.x)
        if c.k == "Call" and c.callee in PURE:
            r.hit("GO-STR-03", s.line, f, show(c)[:100])
    for c in calls(f):
        n = c.callee
        if n == "conversion" and len(c.args) == 1 and basic_name(c.conv, p) == "string" and c.args[0].t is not None:
            t = basic_name(c.args[0].t, p)
            if t in INT and t not in ("uint8", "int32") and c.c is None:
                r.hit("GO-STR-02", c.line, f, show(c))
        elif n in ("strings.Trim", "strings.TrimLeft", "strings.TrimRight", "bytes.Trim", "bytes.TrimLeft", "bytes.TrimRight") and len(c.args) == 2 and isinstance(c.args[1].c, str):
            w = c.args[1].c
            if re.search(r"[A-Za-z]{2,}", w) and len(w) < 20 and not re.search(r"abc|ABC", w) and (len(set(w)) < len(w) or re.search(r"[./:_-]", w) or re.match(r"[A-Za-z]{3,}$", w) and n.endswith(("Left", "Right"))):
                r.hit("GO-STR-04", c.line, f, show(c))
        elif n in ("regexp.MustCompile", "regexp.Compile", "regexp.MatchString", "regexp.Match") and c.args and isinstance(c.args[0].c, str) and not is_test(u.path):
            loop = inside(c, "For", "Range", stop=())
            if loop is not None and getattr(loop, "k", "") and c not in list(below(loop.x if loop.k == "Range" else loop.body))[:0] or handler(f):
                if not (loop is not None and loop.k == "Range" and any(x is c for x in below(loop.x))):
                    r.hit("GO-STR-07", c.line, f, show(c)[:100])
        if n in PRINTF or c.fn.k == "Sel" and c.fn.name.endswith("f") and LOGGING.match(n):
            formats(r, f, p, c, PRINTF.get(n, 0))
    for s in nodes(f, "Assign"):
        if s.op == "+=" and basic_name(getattr(s.lhs[0], "t", None), p) == "string":
            loop = inside(s, "For", "Range")
            x = plain(s.lhs[0])
            if loop is not None and x.k == "Name" and x.var is not None and x.var.line < loop.line and not (loop.k == "Range" and isinstance(getattr(plain(loop.x), "c", None), str)):
                r.hit("GO-STR-10", s.line, f, show(x), once=("STR-10", f.scope, x.name))
    truncated(r, f, p)
    positions(r, f, p)


def truncated(r, f, p):
    """if len(s) > 100 { s = s[:100] }"""
    for s in nodes(f, "If"):
        c = plain(s.cond)
        if c.k != "Binary" or c.op not in (">", ">=") or plain(c.l).k != "Call" or plain(c.l).callee != "len":
            continue
        x = plain(plain(c.l).args[0])
        if basic_name(x.t, p) != "string" or c.r.c is not None and isinstance(c.r.c, int) and c.r.c < 8:
            continue
        for t in s.then.body[:2]:
            for n in below(t, False):
                if n.k == "Slice" and show(plain(n.x)) == show(x) and not any(q.k == "Call" and re.search(r"(?i)rune|utf8|valid", show(q.fn)) for q in ups(n)) and n.lo is None and n.hi is not None and not re.search(r"(?i)hash|sha|hex|uuid|digest|commit|token|key|addr|\bid\b|base64|fingerprint|prefix|suffix", show(x)) and "utf8" not in "\n".join(f.unit.lines[s.line - 1:s.then.end]):
                    r.hit("GO-STR-01", n.line, f, show(n))
                    return


def positions(r, f, p):
    whole = None
    for n in nodes(f, "Slice"):
        for b in (n.lo, n.hi):
            if b is None:
                continue
            y = plain(b)
            base = plain(y.l) if y.k == "Binary" and y.op == "+" else y
            if base.k == "Call" and re.match(r"(strings|bytes)\.(Last)?Index", base.callee):
                if y.k == "Binary" and y.r.c == 1 and b is n.lo and base.callee.endswith(("Index", "IndexByte", "IndexRune")):
                    continue                            # without the mark, +1 gives the whole text
                r.hit("GO-STR-12", n.line, f, show(n)[:100])
            elif base.k == "Name" and base.var is not None and base.var.kind == "local" and base.var.init is not None and len(base.var.sets) == 1:
                i = plain(base.var.init)
                if i.k == "Call" and re.match(r"(strings|bytes)\.(Last)?Index", i.callee) and not (y.k == "Binary" and y.r.c == 1 and b is n.lo):
                    whole = whole or "\n".join(f.unit.lines[f.line - 1:f.end])
                    if not re.search(r"\b" + re.escape(base.name) + r"\b\s*(==|!=|<|>|<=|>=)|(==|!=|<|>|<=|>=)\s*\b" + re.escape(base.name) + r"\b|switch\s+" + re.escape(base.name), whole):
                        hay = re.escape(show(i.args[0]))
                        if not re.search(r"(Contains|HasPrefix|HasSuffix|Count)\w*\(" + hay, whole):
                            r.hit("GO-STR-12", n.line, f, show(n)[:100])


def formats(r, f, p, c, at):
    if len(c.args) <= at or not isinstance(c.args[at].c, str) or c.spread:
        return
    s = c.args[at].c
    want, kinds = 0, []
    for m in VERB.finditer(s):
        if m[1] or m[5]:
            return
        for star in (m[3], m[4]):
            if star == "*":
                want += 1
                kinds.append("*")
        if m[6] != "%":
            want += 1
            kinds.append(m[6])
    have = len(c.args) - at - 1
    if re.search(r"%($|[^-+# 0-9.*\[a-zA-Z%])", s) and "%" in s and want == have:
        return
    if want != have:
        r.hit("GO-STR-08", c.line, f, f"{want} places and {have} values: {s[:60]!r}")
        return
    for k, a in zip(kinds, c.args[at + 1:]):
        if k in "sdvqx" and plain(a).k == "Sel" and plain(a).member and plain(a).member[0] == "method":
            r.hit("GO-STR-08", c.line, f, f"{show(a)} is a function here; the () are missing")
            continue
        t = basic_name(a.t, p)
        own = a.t is not None and a.t.k == "named" and any(p.member(a.t, m) for m in ("String", "Error", "Format"))
        if own or not t or t in ("any", "error"):
            continue
        t = {"int": "int", "rune": "int32", "float": "float64"}.get(t, t)
        if k in "do" and (t == "string" or t in FLOAT or t == "bool") or k == "s" and (t in INT or t in FLOAT or t == "bool") or k in "feg" and (t in INT or t == "string") or k == "t" and t != "bool":
            r.hit("GO-STR-08", c.line, f, f"%{k} for a {t}: {show(a)[:40]}")
            return


# ---- time

def has_unit(x):
    return any(n.k == "Sel" and n.path == "time" and n.name in UNIT for n in below(x, False))


def times(r, f, p):
    u = f.unit
    old = u.go is None or u.go < 23
    for c in calls(f):
        n = c.callee
        if n in ("time.Sleep", "time.After", "time.NewTimer", "time.NewTicker", "time.Tick", "context.WithTimeout", "time.AfterFunc"):
            a = plain(c.args[1 if n == "context.WithTimeout" else 0]) if len(c.args) > (n == "context.WithTimeout") else None
            if a is not None and a.k == "Lit" and isinstance(a.c, int) and 0 < a.c < 1_000_000:
                r.hit("GO-TIM-02", c.line, f, show(c))
        if n in ("time.Time.Format", "time.Parse", "time.ParseInLocation", "time.Time.AppendFormat"):
            a = c.args[0].c if c.args else None
            if isinstance(a, str) and (re.search(r"[Yy]{4}|\bMM\b|\bDD\b|\bdd\b|HH|hh:|%[YmdHMS]", a) or re.search(r"2006[-/.]02[-/.]01|\b(19|20)\d\d-\d\d-\d\d", a) and not re.search(r"2006-01-02", a)):
                r.hit("GO-TIM-04", c.line, f, repr(a))
            if n == "time.Parse" and isinstance(a, str) and "2006" in a and re.search(r"15|03|3:", a) and not re.search(r"MST|Z07|-07|\"Z\"|Z$|UTC|GMT", a):
                whole = "\n".join(u.lines[f.line - 1:f.end])
                if re.search(r"time\.(Now|Since|Until)\(", whole):
                    r.hit("GO-TIM-05", c.line, f, show(c))
        if n in ("time.After", "time.Tick") and old and not is_test(u.path):
            loop = inside(c, "For", "Range")
            if loop is not None and any(x is c for x in below(loop.body)) and (n == "time.Tick" or inside(c, "Comm") is not None):
                r.hit("GO-TIM-07", c.line, f, show(c))
        if n == "time.Timer.Reset" and old and c.recv is not None:
            what = show(c.recv)
            before = "\n".join(u.lines[f.line - 1:c.line])
            if f"{what}.Stop()" not in before and f"<-{what}.C" not in before:
                r.hit("GO-TIM-08", c.line, f, show(c))
        if n == "time.Time.AddDate" and len(c.args) == 3 and c.args[1].c != 0 and c.args[2].c == 0:
            r.hit("GO-TIM-11", c.line, f, show(c))
        if n in ("time.Time.Truncate", "time.Time.Add") and c.args and show(plain(c.args[0])).replace(" ", "") in ("24*time.Hour", "time.Hour*24", "-24*time.Hour") and (n.endswith("Truncate") or re.search(r"(?i)day|midnight|tomorrow|yesterday|daily", "\n".join(u.lines[max(0, c.line - 3):c.line + 1]))):
            r.hit("GO-TIM-09", c.line, f, show(c))
        if n == "time.NewTicker" and old and not is_test(u.path):
            s, _ = statement(c)
            x = plain(s.lhs[0]) if s is not None and s.k == "Assign" and len(s.lhs) == 1 else None
            if x is not None and x.k == "Name" and x.var is not None and not in_main(f):
                o = outermost(f)
                whole = "\n".join(u.lines[o.line - 1:o.end])
                if f"{x.name}.Stop" not in whole and not re.search(r"return\b[^\n]*\b" + re.escape(x.name) + r"\b|[=(,]\s*" + re.escape(x.name) + r"\s*[,)\n]", whole) and any(nodes(f, "Return")):
                    r.hit("GO-TIM-10", c.line, f, show(c))
    for b in nodes(f, "Binary"):
        if b.op == "*" and str(b.l.t) == "time.Duration" and str(b.r.t) == "time.Duration" or b.op == "*" and has_unit(b.l) and has_unit(b.r):
            if duration(b.l) and duration(b.r):
                r.hit("GO-TIM-03", b.line, f, show(b))
        if b.op in ("==", "!=") and str(b.l.t) == "time.Time" and str(b.r.t) == "time.Time" and not zero_time(b.l) and not zero_time(b.r):
            r.hit("GO-TIM-06", b.line, f, show(b))
        if b.op == "-" and plain(b.l).k == "Call" and plain(b.l).callee in ("time.Time.Unix", "time.Time.UnixNano", "time.Time.UnixMilli") and show(b.l).startswith("time.Now()"):
            y = plain(b.r)
            up = getattr(b, "up", None)
            if y.c is None and (up is not None and up.k in ("Binary", "Paren") or re.search(r"(?i)elapsed|dur|age|diff|took|since", show(getattr(statement(b)[0], "lhs", [b])[0]) if statement(b)[0] is not None and statement(b)[0].k == "Assign" else "")):
                r.hit("GO-TIM-01", b.line, f, show(b))
    for x in nodes(f, "CompositeLit"):
        fs = None
        for k, v in x.items:
            v = plain(v)
            if k is not None and k.k == "Name" and v.k == "Lit" and isinstance(v.c, int) and not isinstance(v.c, bool) and 0 < v.c < 1_000_000:
                fs = p.fields(x.t) if fs is None else fs
                if k.name in fs and str(fs[k.name][0]) == "time.Duration":
                    r.hit("GO-TIM-02", v.line, f, f"{k.name}: {show(v)}")


def duration(x):
    """The value has a unit already."""
    x = plain(x)
    if x.k == "Call" and x.callee == "conversion":
        return bool(x.args) and str(x.args[0].t) == "time.Duration" or has_unit(x)
    if x.k == "Binary" and x.op in ("+", "-"):
        return duration(x.l) or duration(x.r)
    if x.k == "Binary" and x.op == "/":
        return False
    if has_unit(x):
        return True
    return x.k in ("Name", "Sel") and x.c is None and not (x.k == "Name" and x.var is not None and x.var.init is not None and plain(x.var.init).k == "Call" and plain(x.var.init).callee == "conversion" and not has_unit(x.var.init)) and re.search(r"(?i)timeout|interval|delay|period|duration|wait|ttl|deadline", show(x)) is not None


def zero_time(x):
    x = plain(x)
    return x.k == "CompositeLit" or x.k == "Name" and re.search(r"(?i)zero|empty|none", x.name) is not None


# ---- slices and maps

DECODER = re.compile(r"(?i)^(\w*(decode|decrypt|unmarshal|deserial|unpack)\w*|parse\w*|\w*frombytes)$")


def short_message(r, f, p):
    """A function that reads a message begins at fixed places, and neither it nor its callers look at the length."""
    if not DECODER.match(f.name) or not f.name[:1].isupper() or f.name == "UnmarshalJSON" or is_test(f.unit.path) or told(f.unit, f.line, f.line) and re.search(r"(?i)length|at least|must|bytes long|caller", "\n".join(c for n, c in f.unit.comments if f.line - 8 <= n <= f.line)):
        return
    for v in f.params:
        if v.t is None or p.under(v.t) is not None and p.under(v.t).k != "slice" or p.under(v.t) is None or basic_name(p.under(v.t).elem, p) not in ("byte", "uint8"):
            continue
        name, first = v.name, None
        for n in everything(f, "Slice", "Index", "Call"):
            if n.k == "Call":
                if n.callee in ("len", "bytes.HasPrefix", "bytes.NewReader", "bytes.NewBuffer") and n.args and show(plain(n.args[0])) == name:
                    return
                continue
            if plain(n.x).k != "Name" or plain(n.x).var is not v:
                continue
            at = [b.c for b in ((n.lo, n.hi) if n.k == "Slice" else n.idx[:1]) if b is not None and isinstance(b.c, int)]
            if at and (n.k == "Index" or max(at) > 0) and first is None:
                first = n
        if first is None or v.sets:
            continue
        spot = f.params.index(v)
        for g in f.unit.pkg.units:
            for h in g.funcs if not is_test(g.path) else ():
                for c in everything(h, "Call") if h.body is not None and h.outer is None else ():
                    if c.to is f and spot < len(c.args):
                        a = plain(c.args[spot])
                        a = plain(a.x) if a.k == "Slice" else a
                        if any(x.callee == "len" and x.args and show(plain(x.args[0])) == show(a) or x.callee == "make" and any(q.c is not None for q in x.args[1:]) for x in everything(h, "Call")):
                            return
        r.hit("GO-SLC-02", first.line, f, f"{show(first)} without a look at len({name})")


def trimmed(r, f, p):
    """The first letters of a text that can be empty after Trim."""
    for n in nodes(f, "Slice", "Index"):
        x = plain(n.x)
        at = n.hi if n.k == "Slice" else n.idx[0]
        if x.k != "Name" or x.var is None or x.var.init is None or len(x.var.sets) > 1 or at is None or not isinstance(at.c, int) or n.k == "Slice" and at.c < 1 or basic_name(x.t, p) != "string":
            continue
        made = [c for c in below(x.var.init, False) if c.k == "Call" and c.callee.startswith("strings.Trim")]
        whole = "\n".join(f.unit.lines[f.line - 1:n.line])
        if made and not re.search(r"\blen\(" + re.escape(x.name) + r"\)|\b" + re.escape(x.name) + r"\s*[!=]=|HasPrefix\(" + re.escape(x.name), whole):
            r.hit("GO-SLC-02", n.line, f, f"{show(n)}; nothing can be left after {made[0].callee}")


def slices(r, f, p):
    u = f.unit
    short_message(r, f, p)
    trimmed(r, f, p)
    whole = None
    for s in nodes(f, "Assign"):
        for x, y in zip(s.lhs, s.rhs):
            c = plain(y)
            if c.k != "Call" or c.callee != "append" or not c.args or s.op not in ("=", ":="):
                continue
            a = plain(c.args[0])
            to = show(plain(x))
            if a.k == "Slice" and a.max is None and a.hi is not None and show(plain(a.x)) != to and a.hi.c != 0 and base_kind(a.x, p) == "slice":
                rest = after(s)
                if any(show(plain(a.x)) in show_all(t) for t in rest):
                    r.hit("GO-SLC-04", s.line, f, show(c)[:100])
            elif a.k in ("Name", "Sel") and show(a) != to and len(c.args) > 1 and plain(x).k == "Name" and plain(x).name != "_":
                loop = inside(s, "For", "Range")
                twice = [t for t in nodes(f, "Call") if t.callee == "append" and t is not c and t.args and show(plain(t.args[0])) == show(a) and not (isinstance(statement(t)[0], type(s)) and statement(t)[0].k == "Assign" and show(plain(statement(t)[0].lhs[0])) == show(a))]
                fresh = a.k == "Name" and a.var is not None and a.var.kind == "local" and loop is None and not twice
                if not fresh and (twice and same_time(twice[0], c) or loop is not None and a.k == "Name" and a.var is not None and a.var.line < loop.line and s.op == ":=" and not a.var.kind == "const" and kept(s, x)):
                    r.hit("GO-SLC-03", s.line, f, f"{to} and {show(a)} can share one memory")
    for n in nodes(f, "Range"):
        copies(r, f, p, n)
        orders(r, f, p, n)
        for s in below(n.body, False):
            if s.k == "Assign" and len(s.lhs) == 1 and show(plain(s.lhs[0])) == show(plain(n.x)) and plain(s.rhs[0]).k == "Call" and plain(s.rhs[0]).callee == "append" and plain(plain(s.rhs[0]).args[0]).k == "Slice" and show(plain(plain(plain(s.rhs[0]).args[0]).x)) == show(plain(n.x)):
                rest = after(s)
                if not any(t.k in ("Return", "Branch") and getattr(t, "how", "break") in ("break", "goto") for t in rest):
                    r.hit("GO-SLC-13", s.line, f, show(plain(s.rhs[0]))[:100])
    for s in nodes(f, "If"):
        c = plain(s.cond)
        if c.k == "Binary" and c.op in (">", "<") and s.els is None and ends_way(s.then):
            i, m = (plain(c.l), plain(c.r)) if c.op == ">" else (plain(c.r), plain(c.l))
            if i.k in ("Name", "Sel") and m.k == "Call" and m.callee == "len":
                what = show(plain(m.args[0]))
                for t in after(s)[:4]:
                    hit = next((n for n in below(t, False) if n.k == "Index" and show(plain(n.x)) == what and show(plain(n.idx[0])) == show(i)), None)
                    if hit is not None and not re.search(re.escape(show(i)) + r"\s*(<|!=)\s*len|len\([^)]*\)\s*(>|!=)\s*" + re.escape(show(i)), "\n".join(f.unit.lines[s.end if hasattr(s, "end") else s.line:hit.line])) and inside(hit, "Range") is inside(s, "Range") and inside(hit, "For") is inside(s, "For"):
                        r.hit("GO-SLC-11", s.line, f, f"{show(c)}, and then {show(hit)} in line {hit.line}")
                        break
                    if any(n.k in ("Assign", "IncDec") and any(show(plain(x)) == show(i) for x in (n.lhs if n.k == "Assign" else [n.x])) for n in below(t, False)):
                        break
    for s in nodes(f, "Assign"):                        # n, _, err := c.ReadFrom(buf), and then buf[2:n]
        c = plain(s.rhs[0]) if len(s.rhs) == 1 else None
        n = plain(s.lhs[0])
        if c is None or c.k != "Call" or not re.search(r"\.(Read|ReadFrom\w*|ReadMsg\w*)$", c.callee) or not c.args or n.k != "Name" or n.var is None or len(n.var.sets) != 1:
            continue
        for t in after(s):
            if re.search(r"\b" + re.escape(n.name) + r"\s*(<|>|==|!=)|len\(", "\n".join(f.unit.lines[t.line - 1:getattr(t, "end", t.line)])):
                break
            hit = next((q for q in below(t) if q.k == "Slice" and show(plain(q.x)) == show(plain(c.args[0])) and q.lo is not None and isinstance(q.lo.c, int) and q.lo.c > 0 and q.hi is not None and plain(q.hi).k == "Name" and plain(q.hi).var is n.var), None)
            if hit is not None:
                r.hit("GO-SLC-02", hit.line, f, f"{show(hit)}; {n.name} can be smaller than {hit.lo.c}")
                break
    for s in nodes(f, "For"):
        c = plain(s.cond) if s.cond is not None else None
        if c is not None and c.k == "Binary" and c.op == "<=" and plain(c.r).k == "Call" and plain(c.r).callee == "len" and plain(c.l).k == "Name":
            what = show(plain(plain(c.r).args[0]))
            if any(n.k == "Index" and show(plain(n.x)) == what and show(plain(n.idx[0])) == plain(c.l).name and not guarded_index(n, s) for n in below(s.body, False)):
                r.hit("GO-SLC-11", s.line, f, show(c))
    for c in calls(f, "make"):
        s, body = statement(c)
        if s is None or s.k != "Assign" or len(s.lhs) != 1 or plain(s.rhs[0]) is not c or len(c.args) != 2 or c.args[1].c == 0 or c.t is None or c.t.k != "slice":
            continue
        x = plain(s.lhs[0])
        if x.k != "Name" or x.var is None:
            continue
        for t in body[body.index(s) + 1:] if s in body else ():
            if not uses(t, x.var):
                continue
            got = next((n for n in below(t, False) if n.k == "Name" and n.var is x.var or n.k == "Call" and n.callee == "append" and n.args and plain(n.args[0]).k == "Name" and plain(n.args[0]).var is x.var), None)
            first = [n for n in below(t, False) if n.k == "Assign" and any(plain(q).k == "Name" and plain(q).var is x.var for q in n.lhs)]
            only = all(n.k != "Index" or not uses(n.x, x.var) for n in below(t)) and first and plain(first[0].rhs[0]).k == "Call" and plain(first[0].rhs[0]).callee == "append" and plain(plain(first[0].rhs[0]).args[0]).k == "Name" and plain(plain(first[0].rhs[0]).args[0]).var is x.var
            if only and got is not None and not any(n.k == "Call" and n.callee != "append" and any(uses(a, x.var) for a in n.args) and n.line < first[0].line for n in below(t)):
                r.hit("GO-SLC-09", c.line, f, f"{show(c)}, then append in line {first[0].line}")
            break
    for c in calls(f, "copy"):
        d = plain(c.args[0]) if len(c.args) == 2 else None
        if d is not None and d.k == "Name" and d.var is not None and d.var.kind == "local" and len(d.var.sets) == 1 and d.t is not None and d.t.k == "slice":
            made = d.var.sets[0]
            i = plain(d.var.init) if d.var.init is not None else None
            if made.k == "Var" and not made.values or i is not None and i.k == "Call" and i.callee == "make" and len(i.args) > 1 and i.args[1].c == 0 or i is not None and i.k == "CompositeLit" and not i.items:
                r.hit("GO-SLC-10", c.line, f, show(c))
    for s in nodes(f, "Assign", "ExprS"):
        c = plain(s.rhs[0]) if s.k == "Assign" and len(s.rhs) == 1 else plain(s.x) if s.k == "ExprS" else None
        if c is None or c.k != "Call" or len(c.args) != 1 or not re.search(r"\.Read$", c.callee) or c.callee.startswith(("crypto/", "math/")):
            continue
        ignored = s.k == "ExprS" or s.k == "Assign" and plain(s.lhs[0]).k == "Name" and plain(s.lhs[0]).name == "_"
        x = plain(c.args[0])
        x = plain(x.x) if x.k == "Slice" else x
        if ignored and x.k in ("Name", "Sel") and c.t is not None and c.t.k == "tuple" and any(n.k in ("Name", "Sel") and show(n) == show(x) for t in after(s)[:8] for n in below(t)) and tname(getattr(c.recv, "t", None)) not in ("bytes.Buffer", "bytes.Reader", "strings.Reader", "hash.Hash"):
            r.hit("GO-NET-07" if re.search(r"^(net|crypto/tls)\.", c.callee) else "GO-SLC-14", s.line, f, show(c))
    whole = whole or "\n".join(u.lines[f.line - 1:f.end])
    if ".Bytes()" in whole or "ReadSlice(" in whole or ".Text" in whole:
        keeps(r, f, p)
    if f.recv is not None and re.search(r"\.R?Lock\(\)", whole):
        for s in nodes(f, "Return"):
            for v in s.values:
                x = plain(v)
                x = plain(x.x) if x.k == "Unary" and x.op == "&" else x
                if x.k == "Name" and x.var is not None and x.var.kind == "local" and x.var.init is not None and len(x.var.sets) == 1:       # val := s.values; return val
                    x = plain(x.var.init)
                if x.k == "Sel" and plain(x.x).k == "Name" and plain(x.x).var is f.recv_var and base_kind(x, p) in ("slice", "map") and changed_elsewhere(f, x.name):
                    r.hit("GO-SLC-05", s.line, f, show(x))


def show_all(t):
    return " ".join(show(n) for n in below(t) if n.k in ("Name", "Sel", "Index", "Slice"))


def base_kind(x, p):
    t = p.under(x.t) if x.t is not None and x.t.k == "named" else x.t
    return t.k if t is not None else ""


def same_time(a, b):
    """Both statements can run in one pass: not in two branches of the same question."""
    chain_a = [u for u in ups(a)]
    for u in ups(b):
        if u in chain_a:
            return u.k not in ("If", "Switch", "TypeSwitch", "Select")
    return False


def kept(s, x):
    """The result is stored or handed to a goroutine, so it lives longer than the round."""
    v = plain(x).var
    return v is not None and any(t.k == "Go" and uses(t, v) or t.k == "Assign" and any(uses(y, v) for y in t.rhs) or t.k == "Send" and uses(t, v) for q in after(s) for t in below(q))


def copies(r, f, p, n):
    if len(n.lhs) < 2 or plain(n.lhs[1]).k != "Name" or plain(n.lhs[1]).var is None:
        return
    v = plain(n.lhs[1]).var
    t = p.under(v.t) if v.t is not None and v.t.k == "named" else v.t
    if t is None or t.k != "struct" or v.taken or v.inner:
        return
    wrote = [s for s in below(n.body, False) if s.k in ("Assign", "IncDec") and any(field_of(x, v) for x in (s.lhs if s.k == "Assign" else [s.x]))]
    if not wrote:
        return
    last = wrote[-1].line
    for x in below(n.body):
        if x.k == "Name" and x.var is v and x.line >= wrote[0].line:
            up = getattr(x, "up", None)
            if not (up is not None and up.k == "Sel" and any(show(plain(q)) == show(up) for s in wrote for q in (s.lhs if s.k == "Assign" else [s.x]))):
                return
    r.hit("GO-SLC-06", last, f, f"{v.name} is a copy")


def field_of(x, v):
    x = plain(x)
    return x.k == "Sel" and plain(x.x).k == "Name" and plain(x.x).var is v


def orders(r, f, p, n):
    t = p.under(n.x.t) if n.x.t is not None and n.x.t.k == "named" else n.x.t
    if t is None or t.k != "map" or is_test(f.unit.path):
        return
    for c in below(n.body, False):
        if c.k != "Call":
            continue
        name = c.callee
        if re.match(r"(hash\.Hash|crypto/\w+)\.Write|io\.WriteString$|strings\.Builder\.Write|bytes\.Buffer\.Write", name) or name in WRITES or name in ("fmt.Fprintf", "fmt.Fprintln", "fmt.Fprint") and c.args and (tname(c.args[0].t) in ("os.File", "strings.Builder", "bytes.Buffer", "net/http.ResponseWriter", "bufio.Writer", "io.Writer")):
            if re.search(r"(?i)debug|print|dump|string|usage|log|help", f.name):
                return
            r.hit("GO-SLC-07", c.line, f, f"{show(c)[:70]} in the order of {show(n.x)}")
            return


def guarded_index(n, loop):
    for u in ups(n):
        if u is loop:
            return False
        if u.k == "If" and re.search(r"\blen\(", show(u.cond)) or u.k == "Binary" and u.op in ("&&", "||") and "len(" in show(u):
            return True
    return False


def keeps(r, f, p):
    """Bytes of a scanner are stored although the next Scan writes over them."""
    names = {}
    for s in nodes(f, "Assign"):
        c = plain(s.rhs[0])
        if c.k == "Call" and c.callee in ("bufio.Scanner.Bytes", "bufio.Reader.ReadSlice") and plain(s.lhs[0]).k == "Name":
            names[plain(s.lhs[0]).var] = c
    for c in nodes(f, "Call", "Send", "Assign"):
        loop = inside(c, "For", "Range")
        if loop is None:
            continue
        vals = c.args[1:] if c.k == "Call" and c.callee == "append" and not c.spread else [c.x] if c.k == "Send" else [c.rhs[0]] if c.k == "Assign" and plain(c.lhs[0]).k in ("Index",) else []
        for v in vals:
            v = plain(v)
            if v.k == "Call" and v.callee == "bufio.Scanner.Bytes" or v.k == "Name" and v.var in names:
                r.hit("GO-SLC-15", c.line, f, show(v))


def changed_elsewhere(f, name):
    p = f.unit.pkg
    for g in p.methods.get(f.recv_type, {}).values():
        if g is f or g.body is None:
            continue
        for s in everything(g, "Assign"):
            for x in s.lhs:
                x = plain(x)
                if x.k == "Index" and show(plain(x.x)).endswith("." + name) or x.k == "Sel" and x.name == name and s.rhs and plain(s.rhs[0]).k == "Call" and plain(s.rhs[0]).callee == "append":
                    return True
        if any(c.callee == "delete" and c.args and show(plain(c.args[0])).endswith("." + name) for c in everything(g, "Call")):
            return True
    return False


# ---- methods, defer, control flow

def holds_lock(t, p, depth=0):
    if t is None or depth > 4:
        return False
    if t.k == "named" and str(t) in LOCKS:
        return True
    if t.k == "array":
        return holds_lock(t.elem, p, depth + 1)
    if t.k not in ("named", "struct"):
        return False
    return any(holds_lock(x[0], p, depth + 1) for x in p.fields(t).values())


def flow(r, f, p):
    u = f.unit
    if f.recv is not None and f.recv.type.k != "Star":
        v = f.recv_var
        if holds_lock(v.t, p):
            r.hit("GO-TYP-02", f.line, f, f"{f.recv_type} holds a lock, and the method gets a copy")
        t = p.under(v.t) if v.t is not None else None
        if t is not None and t.k == "struct" and v.name != "_" and not v.taken:
            for s in nodes(f, "Assign", "IncDec"):
                for x in s.lhs if s.k == "Assign" else [s.x]:
                    if field_of(x, v):
                        later = [n for t2 in f.body.body for n in below(t2) if n.k == "Name" and n.var is v and n.line >= s.line and not (n.line == s.line and n is plain(plain(x).x))]
                        if not later:
                            r.hit("GO-TYP-01", s.line, f, show(plain(x)))
    for v in f.params:
        if v.t is not None and v.t.k == "named" and holds_lock(v.t, p):
            r.hit("GO-TYP-02", f.line, f, f"{v.name} {show_type(v.t)}")
    for s in nodes(f, "Return") if any(x.t is not None and x.t.k == "named" and holds_lock(x.t, p) for x in f.results or ()) else ():
        for y in s.values:
            if plain(y).k in ("Name", "Star", "Sel") and plain(y).t is not None and plain(y).t.k == "named" and holds_lock(plain(y).t, p):
                r.hit("GO-TYP-02", s.line, f, f"return {show(y)}")
    for s in nodes(f, "Assign"):
        for y in s.rhs:
            y = plain(y)
            if y.k == "Star" and y.t is not None and y.t.k == "named" and holds_lock(y.t, p):
                r.hit("GO-TYP-02", s.line, f, show(y))
        for x, y in zip(s.lhs, s.rhs):
            if s.op == "=" and show(plain(x)) == show(plain(y)) and plain(x).k in ("Name", "Sel") and plain(x).k == plain(y).k:
                r.hit("GO-TYP-10", s.line, f, f"{show(x)} = {show(y)}")
    for b in nodes(f, "Binary"):
        if b.op in ("==", "!=", "<", ">", "<=", ">=", "&&", "||", "-", "/", "%", "&", "|", "^") and b.c is None and show(plain(b.l)) == show(plain(b.r)) and not any(n.k in ("Call", "Recv", "FuncLit", "CompositeLit") for n in below(b.l)):
            t = basic_name(b.l.t, p)
            if not (b.op in ("==", "!=") and (t in FLOAT or t == "")) and not is_test(u.path):
                r.hit("GO-TYP-10", b.line, f, show(b))
    for s in nodes(f, "Defer"):
        defers(r, f, p, s)
    branches(r, f, p)
    for s in nodes(f, "For"):
        never_ends(r, f, s)
    for s in nodes(f, "Branch"):
        leaves(r, f, s)
    itself(r, f)


def defers(r, f, p, s):
    c = plain(s.call)
    if c.k != "Call":
        return
    loop = inside(s, "For", "Range")
    if loop is not None:
        if not ends_way(loop.body) and not re.search(r"\b(wg|cancel)\b|Done$", show(c.fn)) and plain(c.fn).k != "FuncLit":
            r.hit("GO-TYP-07", s.line, f, show(c)[:80])
    if plain(c.fn).k != "FuncLit":
        for a in c.args:
            for n in below(a, False):
                if n.k == "Call" and n.callee in ("time.Since", "time.Now") and c.callee != "time.Since" and not (n.callee == "time.Now" and re.search(r"(?i)start|begin|track|trace|elapsed|timer|since|measure|observe|duration", show(c.fn))):
                    r.hit("GO-TYP-06", s.line, f, show(c)[:100])
                    return
            x = plain(a)
            if x.k == "Name" and x.var is not None and is_error(x.t) and x.var.kind in ("local", "result") and any(q.line > s.line for q in x.var.sets):
                r.hit("GO-TYP-06", s.line, f, f"{show(c)[:80]} keeps {x.name} as it is now")
                return
    else:
        g = plain(c.fn).func
        named = {v for v in f.results if v.name}
        if f.results and not named:
            for a in nodes(g, "Assign"):
                for x in a.lhs:
                    x = plain(x)
                    if x.k == "Name" and x.var is not None and x.var.func is f and x.var.kind == "local" and a.op == "=" and any(plain(v).k == "Name" and plain(v).var is x.var for q in nodes(f, "Return") for v in q.values) and not any(n.k == "Name" and n.var is x.var and n.line > a.line for n in below(g.body)):
                        r.hit("GO-TYP-08", a.line, f, f"{x.name} is returned before the deferred function changes it")
                        return


def branches(r, f, p):
    seen = set()
    for s in nodes(f, "If"):
        if s.line in seen:
            continue
        conds, one = {}, s
        while one is not None and one.k == "If":
            seen.add(one.line)
            if one.init is None:
                c = show(one.cond)
                if c in conds and not any(n.k in ("Call", "Recv") for n in below(one.cond)):
                    r.hit("GO-TYP-11", one.line, f, f"{c} was already asked in line {conds[c]}")
                conds[c] = one.line
            if one.els is not None and one.els.k == "Block" and one.then.body and same_code(f.unit, one.then, one.els):
                r.hit("GO-TYP-11", one.line, f, "both ways do the same")
            one = one.els
    for s in nodes(f, "Switch"):
        have = {}
        for c in s.cases:
            for v in c.values or ():
                k = show(v)
                if k in have and not any(n.k == "Call" for n in below(v)) and s.tag is None:
                    r.hit("GO-TYP-11", c.line, f, f"{k} was already asked in line {have[k]}")
                have[k] = c.line


def same_code(u, a, b):
    def lines(x):
        return [q.strip() for q in u.lines[x.line:x.end - 1] if q.strip() and not q.strip().startswith("//")]
    x, y = lines(a), lines(b)
    return bool(x) and x == y


def never_ends(r, f, s):
    if s.cond is None or s.post is not None or s.cond.c is not None:
        return
    if any(n.k in ("Call", "Recv", "Sel", "Index", "Star") and not (n.k == "Call" and n.callee == "len") for n in below(s.cond)):
        return
    names = names_in(s.cond)
    if not names or any(v is None or v.kind not in ("local", "param") or v.taken or v.inner for v in names):
        return
    if any(n.k in ("Return",) or n.k == "Branch" and n.how in ("break", "goto") for n in below(s.body, False)):
        return
    for n in below(s.body):
        if n.k in ("Assign", "Range") and any(plain(x).k == "Name" and plain(x).var in names or plain(x).k == "Index" and names_in(plain(x).x) & names for x in n.lhs) or n.k == "IncDec" and names_in(n.x) & names or n.k == "Call" and n.callee in ("panic", "os.Exit", "log.Fatal", "runtime.Goexit"):
            return
    r.hit("GO-TYP-12", s.line, f, show(s.cond))


def leaves(r, f, s):
    if s.how != "break" or s.label is not None:
        return
    around = inside(s, "Select", "Switch", "TypeSwitch", "For", "Range")
    if around is None or around.k in ("For", "Range"):
        return
    loop = inside(around, "For", "Range")
    if loop is None:
        return
    case = inside(s, "Comm", "Case")
    if case is None or case.body is not s.up:
        return
    if around.k == "Select":
        c = case.comm
        x = plain(c.x) if c is not None and c.k == "ExprS" else plain(c.rhs[0]) if c is not None and c.k == "Assign" else None
        if x is not None and x.k == "Recv" and re.search(r"(?i)done|quit|stop|exit|clos|shutdown|cancel|sig", show(x)) and loop.k == "For" and loop.cond is None:
            if not after(around) or not any(n.k in ("Return", "Branch") for n in after(around)):
                r.hit("GO-TYP-05", s.line, f, f"{show(x)} only leaves select")
    elif loop.k == "For" and loop.cond is None and len(case.body.body) == 1 and around.k == "Switch" and re.search(r"(?i)quit|stop|exit|done|eof|end\b|close", " ".join(show(v) for v in case.values or ())) and not after(around):
        r.hit("GO-TYP-05", s.line, f, "only leaves switch")


def itself(r, f):
    """A method String that formats its own receiver, or a function that only calls itself."""
    if len(f.body.body) == 1 and f.body.body[0].k in ("Return", "ExprS"):
        s = f.body.body[0]
        c = plain(s.values[0] if s.k == "Return" and len(s.values) == 1 else s.x if s.k == "ExprS" else None) if s.k == "ExprS" or len(s.values) == 1 else None
        if c is not None and c.k == "Call" and c.to is f and [show(a) for a in c.args] == [v.name for v in f.params] and (f.recv_var is None or c.recv is not None and show(c.recv) == f.recv_var.name):
            r.hit("GO-TYP-13", c.line, f, f"{show(c)[:60]} calls itself again and again")
            return
    if f.recv is None or f.name not in ("String", "Error", "MarshalJSON", "GoString", "Format"):
        return
    for c in calls(f, "fmt.Sprintf", "fmt.Sprint", "fmt.Sprintln", "encoding/json.Marshal"):
        want = f.name == "MarshalJSON"
        if want != c.callee.startswith("encoding"):
            continue
        fmt = c.args[0].c if c.args and isinstance(c.args[0].c, str) else ""
        for i, a in enumerate(c.args):
            x = plain(a)
            if x.k == "Star" and f.recv.type.k == "Star":
                continue                                # *x does not have the method of the pointer
            x = plain(x.x) if x.k in ("Star", "Unary") else x
            if x.k == "Name" and x.var is f.recv_var and (want or c.callee != "fmt.Sprintf" or verb_of(fmt, i) in ("v", "s", "q")):
                b = p_basic(f)
                if not (want and False) and not (b and verb_of(fmt, i) == "d"):
                    r.hit("GO-TYP-13", c.line, f, show(c)[:80])
                    return


def verb_of(fmt, i):
    vs = [m[6] for m in VERB.finditer(fmt) if m[6] != "%"]
    return vs[i - 1] if 0 < i <= len(vs) else ""


def p_basic(f):
    return f.recv_var.t is not None and f.recv_var.t.k == "basic"


# ---- types and stored data

TAG = re.compile(r'^(?:\s*[^\s:"]+:"(?:[^"\\]|\\.)*")*\s*$')


def tags(tag):
    return dict(re.findall(r'([^\s:"]+):"((?:[^"\\]|\\.)*)"', tag or ""))


def types(r, u, p, d):
    if d.type.k != "StructT" or is_test(u.path):
        return
    names, tagged = {}, False
    for x in d.type.fields:
        if x.tag is None:
            continue
        ts = tags(x.tag)
        if not TAG.match(x.tag) and re.search(r"json|yaml|xml|db|toml|bson|gorm|mapstructure", x.tag):
            r.hit("GO-JSN-03", x.line, None, f"{d.name}.{x.names[0]}: {x.tag[:60]}")
        j = ts.get("json")
        tagged = tagged or j is not None
        for n in x.names:
            if n[:1].islower() and any(k in ts and ts[k] != "-" for k in ("json", "yaml", "xml", "bson", "toml")) and not x.embedded and not any(f.recv_type == d.name and re.match(r"(Unm|M)arshal", f.name) for q in u.pkg.units for f in q.funcs):
                r.hit("GO-JSN-02", x.line, None, f"{d.name}.{n}")
        if j and j.split(",")[0] not in ("", "-"):
            n = j.split(",")[0]
            if n in names:
                r.hit("GO-JSN-03", x.line, None, f"{d.name}: {n} is there twice, first in line {names[n]}")
            names[n] = x.line
        if j and "omitempty" in j.split(",")[1:] and x.type.k == "Name" and (x.type.name in INT or x.type.name in FLOAT or x.type.name == "bool") and PLANTWORD.search(x.names[0]) and PLANTWORD.search(d.name + u.path + u.package):
            r.hit("GO-JSN-10", x.line, None, f"{d.name}.{x.names[0]}")
        for n in x.names:
            if j is not None and j.split(",")[0] != "-" and SECRETWORD.search(n) and x.type.k == "Name" and x.type.name == "string" and re.search(r"(?i)resp(onse)?$|result$|view$|dto$|info$", d.name) and not re.search(r"(?i)token|key", n) and not re.search(r"yaml:|toml:|mapstructure:", x.tag):
                r.hit("GO-SEC-07", x.line, None, f"{d.name}.{n}")
    if len(d.type.fields) > 1 and tagged:
        for x in d.type.fields:
            if x.embedded and show(x.type) in ("time.Time", "*time.Time", "big.Int", "*big.Int", "uuid.UUID", "url.URL"):
                r.hit("GO-JSN-14", x.line, None, f"{d.name} with {show(x.type)} inside")


DECODERS = {"encoding/json.Unmarshal": 1, "encoding/xml.Unmarshal": 1, "gopkg.in/yaml.Unmarshal": 1, "encoding/json.Decoder.Decode": 0, "encoding/xml.Decoder.Decode": 0, "gopkg.in/yaml.Decoder.Decode": 0}
SPECIAL = re.compile(r"(?i)^(role|roles|is_?admin|admin|is_?super\w*|balance|price|password_?hash|verified|approved|owner(id)?|user_?id|permissions?|credit)$")


def stored(r, f, p):
    for c in calls(f, *DECODERS):
        i = DECODERS[c.callee]
        if len(c.args) <= i:
            continue
        a, t = plain(c.args[i]), c.args[i].t
        if t is not None and t.k in ("struct", "slice", "map") or t is not None and t.k == "named" and base_kind(a, p) in ("struct", "slice", "map") and a.k != "Call":
            r.hit("GO-JSN-08", c.line, f, show(c))
            continue
        to = t.elem if t is not None and t.k == "ptr" else None
        if to is not None and to.k == "named":
            fields = p.fields(to)
            secret = [n for n, (_, _, x) in fields.items() if SPECIAL.match(n) and x is not None and tags(x.tag).get("json") != "-"]
            base = [x for _, _, x in fields.values() if x is not None]
            if secret and serves(f) and (any(x.embedded and show(x.type) == "gorm.Model" for x in base) or any(k in tags(x.tag) for x in base for k in ("gorm", "bson", "db", "bun", "xorm"))) and re.search(r"\.(Create|Save|Updates?|Insert\w*|NamedExec|Model|Put|Add)\(", "\n".join(f.unit.lines[c.line - 1:f.end])):
                r.hit("GO-JSN-09", c.line, f, f"{show_type(to)} with {', '.join(secret[:4])}")
    if serves(f):
        ds = [c for c in calls(f, "encoding/json.Decoder.Decode") if c.recv is not None and ".Body" in show(c.recv)]
        if len(ds) == 1 and inside(ds[0], "For") is None and not re.search(r"\.More\(\)|io\.EOF|\.Token\(\)", "\n".join(f.unit.lines[ds[0].line - 1:f.end])) and "one value" not in p.cache:
            p.cache["one value"] = True
            r.hit("GO-JSN-07", ds[0].line, f, f"{show(ds[0])}; the same way of reading is likely in other handlers")
    for s in nodes(f, "Assign"):
        for x, y in zip(s.lhs, s.rhs):
            x = plain(x)
            if x.k == "Sel" and x.name == "Strict" and tname(x.x.t) == "encoding/xml.Decoder" and y.c is False:
                r.hit("GO-JSN-13", s.line, f, show(x))
    for c in calls(f, "conversion"):
        a = plain(c.args[0]) if c.args else None
        if a is not None and a.k == "Assert" and show(a.type) == "float64" and basic_name(c.conv, p) in ("int64", "uint64", "int", "uint") and re.search(r"(?i)id\b|\"\w*id\"|serial|number|count|time|stamp", show(a)):
            r.hit("GO-JSN-05", c.line, f, show(c))
    if any(s.k == "Defer" for s in nodes(f, "Defer")) and False:
        started(f)


# ---- the package as a whole

EARLY = re.compile(r"^(os\.(Open|Create|ReadFile|OpenFile|WriteFile|MkdirAll)|io/ioutil\.ReadFile|net\.(Dial\w*|Listen\w*)|net/http\.(Get|Post|ListenAndServe\w*)|database/sql\.Open|os/exec\.\w+|log\.Fatal\w*|os\.Exit|.*\.(Connect|Dial|Open)$|github\.com/stianeikeland/go-rpio\.Open)")


def package(r, u, p):
    if is_test(u.path):
        return
    for f in u.funcs:
        if f.node.k == "FuncDecl" and f.name == "init" and f.recv is None and f.body is not None:
            for c in calls(f):
                if EARLY.match(c.callee) and not re.search(r"flag\.|prometheus", c.callee):
                    r.hit("GO-TYP-09", c.line, f, show(c)[:80])
                    break
    for d in u.vars:
        for v in d.values:
            for c in below(v, False) if plain(v).k != "FuncLit" else ():
                if c.k == "Call" and EARLY.match(c.callee):
                    r.hit("GO-TYP-09", c.line, None, show(c)[:80])
                    break
    for d in u.vars:                                    # maps and slices that only grow
        for n in d.names:
            v = u.pkg.scope.get(n)
            if v is None or v.node is not d or n[:1].isupper():
                continue
            t = p.under(v.t) if v.t is not None and v.t.k == "named" else v.t
            if t is None or t.k != "map":
                continue
            grows, shrinks = None, False
            for f in (g for q in u.pkg.units if not q.is_test for g in q.funcs if g.body is not None):
                for s in nodes(f, "Assign", "IncDec"):
                    for x in s.lhs if s.k == "Assign" else [s.x]:
                        x = plain(x)
                        if x.k == "Index" and plain(x.x).k == "Name" and plain(x.x).var is v and outermost(f).name not in ("init", "main") and handler_like(outermost(f)) and plain(x.idx[0]).c is None:
                            grows = grows or (f, s.line)
                        if x.k == "Name" and x.var is v:
                            shrinks = True
                if any(c.callee in ("delete", "clear") and plain(c.args[0]).k == "Name" and plain(c.args[0]).var is v for c in nodes(f, "Call") if c.args):
                    shrinks = True
            if grows and not shrinks and grows[0].unit is u:
                r.hit("GO-SLC-16", grows[1], grows[0], n)


def handler_like(f):
    return handler(f) or any(tname(v.t) in ("net.Conn", "github.com/eclipse/paho.mqtt.golang.Message", "github.com/nats-io/nats.go.Msg") for v in f.params if v.t is not None)


__all__ = ["run", "Ways", "base_name", "bits"]
