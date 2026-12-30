"""Checks of parallel work and resources: goroutines, channels, locks, contexts, files, answers, unsafe memory and C."""
import re

from goapi import CONTROL, WRITES
from golook import (Ways, after, below, calls, ends_way, error_test, everything, handler, serves, in_main, inside, is_error, is_example, is_nil, is_test, names_in, nodes, outermost, plain, started, statement, text, tname, ups, uses)
from gomodel import Func, show


def run(r, u, p):
    if is_test(u.path):
        return
    for f in u.funcs:
        if f.body is None:
            continue
        goroutines(r, f, p)
        channels(r, f, p)
        locks(r, f, p)
        contexts(r, f, p)
        resources(r, f, p)
        memory(r, f, p)
        with_c(r, f, p)
    package(r, u, p)


# ---- goroutines

def bodies(g):
    """The function that a go statement starts, when it is in this project."""
    c = plain(g.call)
    if c.k != "Call":
        return None
    if plain(c.fn).k == "FuncLit":
        return plain(c.fn).func
    return c.to if isinstance(c.to, Func) and c.to.body is not None else None


def way_out(f):
    """Can this function end, or be told to?"""
    t = text(f)
    return re.search(r"\.Done\(\)|\bquit\b|\bdone\b|\bstop\w*\b|\bclos(e|ed|ing)\b|\bexit\w*\b|\bctx\b|shutdown|cancel|Err\(\)", t, re.I) is not None


def endless(f):
    """The loop in f that never ends by itself."""
    for s in nodes(f, "For"):
        if s.cond is None and not any(n.k == "Return" or n.k == "Branch" and n.how in ("break", "goto") for n in below(s.body, False)) and not any(n.k == "Call" and (n.callee in ("panic", "os.Exit") or n.callee.startswith("log.Fatal")) for n in below(s.body, False)):
            return s
    return None


def goroutines(r, f, p):
    u = f.unit
    old = u.go is None or u.go < 22
    for g in nodes(f, "Go"):
        to = bodies(g)
        c = plain(g.call)
        loop = inside(g, "For", "Range")
        if to is None:
            continue
        lit = to.outer is not None
        if endless(to) is not None and not way_out(to) and (serves(f) or loop is not None and not starting(f) or not starting(f) and called_often(outermost(f))):
            r.hit("GO-GOR-02", g.line, f, show(c)[:80])
        for a in calls(to, "sync.WaitGroup.Add"):
            what = plain(a.recv)
            if lit and what.k in ("Name", "Sel") and (what.k == "Sel" or what.var is not None and what.var.func is not to) and not any(q.k == "Go" for q in nodes(to, "Go")):
                r.hit("GO-GOR-03", a.line, to, show(a))
        if lit and old and loop is not None:
            vs = loop_vars(loop)
            inner = {n.var for n in below(plain(c.fn).body) if n.k == "Name"}
            for v in vs & inner:
                r.hit("GO-GOR-05", g.line, f, v.name)
        if loop is not None and loop.k == "Range" and outside(loop.x, f) and not limited(loop, f) and serves(f):
            r.hit("GO-GOR-06", g.line, f, f"for each entry of {show(loop.x)}")
        if lit:
            lost_error(r, f, g, to)
            read_outside(r, f, g, to)
        done(r, to)
    if old:
        for g in f.inner:                                # stored in a slice or map in the loop
            up = getattr(g.node, "up", None)
            loop = inside(g.node, "For", "Range")
            if loop is not None and up is not None and (up.k == "Call" and up.callee == "append" or up.k == "Assign" and up.lhs and plain(up.lhs[0]).k == "Index"):
                for v in loop_vars(loop) & {n.var for n in below(g.node.body) if n.k == "Name"}:
                    r.hit("GO-GOR-05", g.line, f, v.name)
    if in_main(f) and f.outer is None:
        gs = nodes(f, "Go")
        if gs and f.body.body and not re.search(r"\.Wait\(\)|<-|select\b|ListenAndServe|\.Serve\w*\(|\.Run\(|\.Start\w*\(|for\s*\{|\.Join\(|Execute\(|\bblock|for\s+range|Sleep|\bLoop\(|main\w*\(", "\n".join(u.lines[gs[0].line:f.end])) and gs[0].up is f.body:
            to = bodies(gs[0])
            if to is not None and not re.search(r"<-|\.Done\(\)", text(to)):
                r.hit("GO-GOR-08", gs[0].line, f, show(plain(gs[0].call))[:80])


def starting(f):
    f = outermost(f)
    return f.name in ("main", "init", "Start", "Run", "Serve", "New", "Listen", "ListenAndServe", "Init", "Open") or re.match(r"(New|Start|Run|Serve|start|run|init|serve|Init|Launch|launch|Open|Setup|setup|new)", f.name) is not None


def called_often(f):
    return handler(f) or any(tname(v.t) in ("net.Conn", "github.com/eclipse/paho.mqtt.golang.Message") for v in f.params if v.t is not None)


def loop_vars(loop):
    if loop.k == "Range":
        return {plain(x).var for x in loop.lhs if plain(x).k == "Name" and plain(x).var is not None and plain(x).name != "_"} if loop.define else set()
    return {plain(x).var for x in loop.init.lhs if plain(x).k == "Name" and plain(x).var is not None} if loop.init is not None and loop.init.k == "Assign" and loop.init.op == ":=" else set()


def outside(x, f):
    x = plain(x)
    s = show(x)
    return re.search(r"(?i)\b(req|request|body|payload|input|items|messages|ids|urls|params)\b", s) is not None and f is not None


def limited(loop, f):
    t = "\n".join(f.unit.lines[f.line - 1:f.end])
    return re.search(r"(?i)semaphore|\bsem\b|SetLimit|limiter|make\(chan struct\{\}, |Acquire|throttle|workers?|pool", t) is not None and loop is not None


def lost_error(r, f, g, to):
    """The goroutine finds an error, and only stops."""
    for s in nodes(to, "If"):
        v, bad = error_test(s.cond)
        if v is None or not bad:
            continue
        body = s.then.body
        if len(body) == 1 and body[0].k == "Return" and not body[0].values and not re.search(r"//", "\n".join(f.unit.lines[s.line - 1:s.then.end])):
            if v.func is to and not re.search(r"(?i)\bclos|cancel|eof|errors\.Is|defer", text(to)):
                r.hit("GO-GOR-07", s.line, to, show(s.cond))
            return


def done(r, f):
    """WaitGroup.Done on every way out."""
    ds = [c for c in nodes(f, "Call") if c.callee == "sync.WaitGroup.Done"]
    if not ds or any(d.up is not None and d.up.k == "Defer" for d in ds) or any(c.callee == "sync.WaitGroup.Done" for g in f.inner if getattr(g.node, "up", None) is not None for c in nodes(g, "Call")):
        return
    what = show(ds[0].recv)
    if len({show(d.recv) for d in ds}) > 1:
        return
    w = Ways(lambda n: n.k == "Call" and n.callee == "sync.WaitGroup.Done")
    ends = w.run(f.body.body, False)
    if w.open or False in ends and len(ds) < 2 and ds[0].up.up is f.body:
        r.hit("GO-GOR-04", (w.open or [ds[0].line])[0], f, f"{what}.Done is not reached")


def read_outside(r, f, g, to):
    """A variable is written in the goroutine and read behind it, and nobody waits in between."""
    if inside(g, "For", "Range") is not None and False:
        return
    if re.search(r"\.Lock\(\)|atomic\.|Once", text(to)):
        return
    behind = after(g)
    if not behind:
        return
    for s in nodes(to, "Assign", "IncDec"):
        for x in s.lhs if s.k == "Assign" else [s.x]:
            x = plain(x)
            if x.k != "Name" or x.var is None or x.var.kind != "local" or x.var.func is to or x.var.func is not f:
                continue
            for t in behind:
                if waits(t):
                    break
                if any(n.k == "Name" and n.var is x.var for n in below(t, False)) and not (t.k == "Go" or t.k == "Assign" and any(plain(y).k == "Name" and plain(y).var is x.var for y in t.lhs) and not any(uses(y, x.var) for y in t.rhs)):
                    if t.k in ("Defer",) or any(waits(q) for q in below(t)):
                        break
                    r.hit("GO-GOR-09", t.line, f, f"{x.name} is written by the goroutine in line {g.line}")
                    return


def waits(t):
    return any(n.k in ("Recv", "Select") or n.k == "Range" and n.x.t is not None and n.x.t.k == "chan" or n.k == "Call" and re.search(r"(\.Wait|\.Lock|\.RLock|\.Sleep|\.Do|\.Eventually|\.Join|\.Stop|\.Close|\.Shutdown)$", n.callee or show(n.fn)) for n in below(t))


# ---- channels

def capacity(var):
    """The number of places of a channel that is made here, or None."""
    i = plain(var.init) if var is not None and var.init is not None else None
    if i is not None and i.k == "Call" and i.callee == "make" and i.t is not None and i.t.k == "chan":
        return 0 if len(i.args) < 2 else i.args[1].c if isinstance(i.args[1].c, int) else -1
    return None


def channels(r, f, p):
    for c in calls(f, "os/signal.Notify"):
        x = plain(c.args[0]) if c.args else None
        if x is not None and x.k == "Name" and capacity(x.var) == 0 and len(x.var.sets) == 1:
            r.hit("GO-CHN-03", c.line, f, f"{x.name} has no place")
    gave_up(r, f)
    closes(r, f)
    for s in nodes(f, "For"):
        if s.cond is not None or len(s.body.body) != 1 or s.body.body[0].k != "Select":
            continue
        d = next((c for c in s.body.body[0].cases if c.comm is None), None)
        if d is not None and not any(n.k in ("Return", "Recv", "Send", "Branch") or n.k == "Call" for n in below(d.body)):
            r.hit("GO-CHN-05", s.line, f, "default does nothing, and the loop runs on at once")
    for s in nodes(f, "Select"):
        send = next((c for c in s.cases if c.comm is not None and c.comm.k == "Send"), None)
        other = next((c for c in s.cases if c.comm is None), None)
        if send is not None and other is not None and len(s.cases) == 2 and not other.body.body:
            t = getattr(send.comm.ch.t, "elem", None)
            if t is not None and show_type(t) not in ("struct{}", "bool", "error", "os.Signal") and not any(s.line <= n <= s.end for n, _ in f.unit.comments):
                r.hit("GO-CHN-07", s.line, f, f"{show(send.comm)} is given up without a word")
    if serves(f) and not started(f):
        for x in nodes(f, "Recv"):
            ch = plain(x.x)
            if inside(x, "Select", "Comm") is None and ch.k in ("Name", "Sel") and ch.t is not None and ch.t.k == "chan" and not re.search(r"\bclose\(" + re.escape(show(ch)), text(outermost(f))) and not re.search(r"(?i)done|time|tick", show(ch)):
                r.hit("GO-CHN-04", x.line, f, show(x))
    for x in nodes(f, "Recv"):
        up = plain_up(x)
        ch = plain(x.x)
        if up is None or ch.t is None or ch.t.k != "chan" or ch.t.elem is not None and show_type(ch.t.elem) in ("struct{}", "os.Signal", "time.Time", "error", "bool"):
            continue
        if up.k == "Assign" and len(up.lhs) == 1 and up.op == ":=":
            loop = inside(x, "For")
            if loop is not None and loop.cond is None and closed_somewhere(ch, f):
                if not re.search(re.escape(show(plain(up.lhs[0]))) + r"\s*[!=]=\s*(nil|\"\"|0)", text(f)):
                    r.hit("GO-CHN-02", x.line, f, show(x))
    for s in nodes(f, "Send"):
        x = plain(s.ch)
        if x.k == "Name" and x.var is not None and x.var.func is f and capacity(x.var) == 0 and len(x.var.sets) == 1 and inside(s, "Select") is None and not x.var.inner and not x.var.taken:
            first = min((n.line for n in nodes(f, "Go", "Call", "Return", "CompositeLit", "Assign") if n.line <= s.line and any(uses(q, x.var) for q in ([n.call] if n.k == "Go" else n.args if n.k == "Call" else n.values if n.k == "Return" else [v for _, v in n.items] if n.k == "CompositeLit" else n.rhs)) and n.k != "Assign" or n.k == "Assign" and n.line > x.var.line and n.line <= s.line and any(uses(q, x.var) for q in n.rhs)), default=None)
            if first is None:
                r.hit("GO-CHN-06", s.line, f, show(s))
    del p


def show_type(t):
    s = str(t)
    return "struct{}" if s.startswith("struct") else s


def plain_up(n):
    n = getattr(n, "up", None)
    while n is not None and n.k == "Paren":
        n = n.up
    return n


def closed_somewhere(ch, f):
    if ch.k == "Name" and ch.var is not None and ch.var.kind != "global":
        return any(c.callee == "close" and c.args and plain(c.args[0]).k == "Name" and plain(c.args[0]).var is ch.var for c in everything(outermost(f), "Call"))
    name = show(ch).split(".")[-1]
    return any(re.search(r"\bclose\((\w+\.)*" + re.escape(name) + r"\)", q.source) for q in f.unit.pkg.units if not q.is_test)


def gave_up(r, f):
    """A goroutine sends into a channel without a place, and the reader has another way out."""
    for g in f.inner:
        if not started(g):
            continue
        for s in nodes(g, "Send"):
            x = plain(s.ch)
            if x.k != "Name" or x.var is None or x.var.func is not f or capacity(x.var) != 0 or inside(s, "Select") is not None:
                continue
            for q in nodes(f, "Select"):
                reads = [c for c in q.cases if c.comm is not None and any(n.k == "Recv" and plain(n.x).k == "Name" and plain(n.x).var is x.var for n in below(c.comm))]
                others = [c for c in q.cases if c not in reads and c.comm is not None and ends_way(c.body)]
                if reads and others and inside(q, "For", "Range") is None:
                    r.hit("GO-GOR-01", s.line, g, f"{show(s)[:60]}; the reader in line {q.line} can leave without reading")
                    return
            rs = [n for n in nodes(f, "Recv") if plain(n.x).k == "Name" and plain(n.x).var is x.var]
            if rs and inside(s, "For", "Range") is None:
                go = g.node.up.up
                for t in after(go):
                    if any(n is rs[0] for n in below(t)):
                        break
                    e = next((n for n in below(t, False) if n.k == "Return"), None)
                    if e is not None and t.k == "If":
                        r.hit("GO-GOR-01", s.line, g, f"{show(s)[:60]}; line {e.line} returns before anybody reads")
                        return


def closes(r, f):
    cs = [c for c in nodes(f, "Call") if c.callee == "close" and c.args]
    seen = {}
    for c in cs:
        what = show(plain(c.args[0]))
        s, body = statement(c)
        other = seen.get(what)
        if other is not None and (other[1] is body and not any(q.k in ("Return",) for q in body[body.index(other[0]):body.index(s)]) or other[0].k == "Defer" and s.k != "Defer"):
            if inside(c, "Select") is None:
                r.hit("GO-CHN-01", c.line, f, f"close({what}) again, first in line {other[0].line}")
        seen.setdefault(what, (s, body))
    for c in cs:
        x = plain(c.args[0])
        if x.k != "Name" or x.var is None or x.var.func is not f:
            continue
        senders = [g for g in f.inner if started(g) and any(plain(s.ch).k == "Name" and plain(s.ch).var is x.var for s in nodes(g, "Send"))]
        if senders and statement(c)[0].k != "Defer":
            whole = "\n".join(f.unit.lines[senders[0].end - 1:c.line])
            if not re.search(r"\.Wait\(\)|<-|range\b|select\b", whole):
                r.hit("GO-CHN-01", c.line, f, f"{x.name} is closed while the goroutine in line {senders[0].line} can still send")


# ---- locks

LOCK = {"Lock": "Unlock", "RLock": "RUnlock"}


def is_lock(c, name):
    if name.endswith("nlock") and c.k == "Sel" and c.name == name and not (getattr(c, "up", None) is not None and c.up.k == "Call"):
        return True                                     # return mu.Unlock: the caller unlocks
    return c.k == "Call" and re.match(r"sync\.(RW)?(Mutex|Locker)\." + name + "$", c.callee) is not None


def lock_name(c):
    if c.k == "Sel":
        return show(c.x)
    return show(c.recv) if c.recv is not None else show(plain(c.fn).x)


def held_parts(f):
    """(lock call, its name, statements that run while it is held, is it held until the end)"""
    got = getattr(f, "held", None)
    if got is not None:
        return got
    got = f.held = []
    for how, back in LOCK.items():
        for c in nodes(f, "Call"):
            if not is_lock(c, how):
                continue
            s, body = statement(c)
            if s is None or s.k != "ExprS" or s not in body:
                continue
            what, rest = lock_name(c), body[body.index(s) + 1:]
            part, whole = [], False
            for t in rest:
                if t.k == "Defer" and any(is_lock(n, back) and lock_name(n) == what for n in below(t)):
                    whole = True
                    continue
                if not whole and any(is_lock(n, back) and lock_name(n) == what for n in below(t, False)):
                    if t.k == "ExprS":
                        break
                    part.append(t)
                    if t is body[-1] and ends_way(type(t)("Block", t.line, body=[t])):
                        break
                    continue
                part.append(t)
            got.append((c, what, how, part, whole))
    return got


SLOW = re.compile(r"^(net/http\.(Get|Post|Head|PostForm|Client\.\w+)|net\.(Dial\w*|Dialer\.\w+|Lookup\w*)|time\.Sleep|os/exec\.Cmd\.(Run|Output|CombinedOutput|Wait)|database/sql\.\w+\.(Query|Exec|QueryRow|QueryContext|ExecContext|Ping)|net\.\w*Conn\.(Read|Write)|sync\.WaitGroup\.Wait|io\.(Copy|ReadAll|ReadFull)|github\.com/(goburrow|grid-x)/modbus\.Client\.\w+|github\.com/simonvetter/modbus\.ModbusClient\.(Read|Write|Open)\w*|github\.com/gosnmp/gosnmp\.GoSNMP\.(Get|Set|Walk|Bulk|Connect)\w*|github\.com/robinson/gos7\.Client\.\w+|crypto/tls\.Dial)")
CONNLOCK = re.compile(r"(?i)conn|write|read|send|io|client|port|serial|bus|request|tx|rx|stream|socket|dial|transport")


def locks(r, f, p):
    parts = held_parts(f)
    for c, what, how, part, whole in parts:
        back = LOCK[how]
        s, body = statement(c)
        nxt = body[body.index(s) + 1] if body.index(s) + 1 < len(body) else None
        if nxt is not None and nxt.k == "ExprS" and is_lock(plain(nxt.x), back) and lock_name(plain(nxt.x)) == what and not re.search(r"//", "\n".join(f.unit.lines[s.line - 2:nxt.line])):
            r.hit("GO-CON-13", nxt.line, f, f"{show(nxt.x)} directly after {show(c)}")
            continue
        if nxt is not None and nxt.k == "Defer" and is_lock(plain(nxt.call), how) and lock_name(plain(nxt.call)) == what:
            r.hit("GO-CON-13", nxt.line, f, f"defer {show(nxt.call)}: Lock instead of Unlock")
        if not whole:
            has = any(is_lock(n, back) and lock_name(n) == what for t in part for n in below(t)) or any(is_lock(n, back) and lock_name(n) == what for n in nodes(f, "Call"))
            if has and not any(d.k == "Defer" and any(is_lock(n, back) for n in below(d)) for d in nodes(f, "Defer")):
                w = Ways(lambda n, a=back, b=what: is_lock(n, a) and lock_name(n) == b)
                w.run(body[body.index(s) + 1:], False)
                if w.open:
                    r.hit("GO-CON-03", w.open[0], f, f"{what} from line {c.line} stays locked")
                loop = inside(c, "For", "Range")
                for line, way in w.left if loop is not None and s in loop.body.body else ():
                    if way == "continue" or not any(is_lock(n, back) and lock_name(n) == what for t in after(loop) for n in below(t)):
                        r.hit("GO-CON-03", line, f, f"{what} from line {c.line} stays locked after {way}")
                        break
        slow = None if how == "RLock" and False else next((n for t in part for n in below(t, False) if n.k == "Call" and SLOW.match(n.callee) and not any(q.k in ("Go", "Defer") for q in ups_until(n, t)) and not given_back(n, c, what, how) and not waits_for_bus(n, f, part)), None)
        if slow is not None and guards_it(f, what, slow):
            pass                                        # the lock is there for this connection
        elif slow is not None and not CONNLOCK.search(what.split(".")[-1]) and not in_main(f):
            r.hit("GO-CON-06", slow.line, f, f"{show(slow)[:60]} while {what} is held")
        elif slow is None:
            ch = next((n for t in part for n in below(t, False) if (n.k == "Send" or n.k == "Recv" and n.x.t is not None and n.x.t.k == "chan") and inside(n, "Select") is None and not (n.k == "Send" and plain(n.ch).k == "Name" and plain(n.ch).var is not None and capacity(plain(n.ch).var) not in (0, None)) and not given_back(n, c, what, how)), None)
            if ch is not None:
                r.hit("GO-CON-06", ch.line, f, f"{show(ch)[:60]} while {what} is held")
        if how == "RLock":
            own = re.sub(r"(?i)_?(rw)?_?(mutex|mutx|mut|mtx|mux|lock|mu|guard)$", "", what.rsplit(".", 1)[-1] if "." in what else "").lower()     # historyMutex is there for the history
            for t in part:
                for n in below(t, False):
                    if n.k in ("Assign", "IncDec"):
                        for x in n.lhs if n.k == "Assign" else [n.x]:
                            x = plain(x)
                            root = plain(x.x) if x.k == "Index" else x
                            if root.k == "Sel" and plain(root.x).k == "Name" and plain(root.x).var is not None and (plain(root.x).var is f.recv_var or plain(root.x).var.kind == "global") and (what + ".").startswith(show(root.x) + ".") and not any(is_lock(q, "Lock") for q in nodes(f, "Call")) and (own in root.name.lower() or root.name.lower() in own):
                                r.hit("GO-CON-05", n.line, f, f"{show(x)} is written, and only {what}.RLock is held")
        again(r, f, c, what, how, part)
    for c in nodes(f, "Call"):
        if c.callee == "sync.Cond.Wait":
            loop = inside(c, "For")
            if loop is None:
                r.hit("GO-CON-12", c.line, f, show(c))
        if re.match(r"sync/atomic\.(Add|Swap)", c.callee):
            s, _ = statement(c)
            if s is not None and s.k == "Assign" and plain(s.rhs[0]) is c and c.args and plain(c.args[0]).k == "Unary" and show(plain(c.args[0]).x) == show(plain(s.lhs[0])):
                r.hit("GO-CON-14", c.line, f, f"{show(s.lhs[0])} = {show(c)}")
        if c.callee == "sync.Pool.Put" and c.args and plain(c.args[0]).k == "Name" and plain(c.args[0]).var is not None and statement(c)[0].k == "ExprS":
            v = plain(c.args[0]).var
            for t in after(c):
                if t.k == "Assign" and any(plain(x).k == "Name" and plain(x).var is v for x in t.lhs) and not any(uses(y, v) for y in t.rhs):
                    break
                if uses(t, v):
                    r.hit("GO-CON-10", t.line, f, f"{v.name} is back in the pool since line {c.line}")
                    break
    lazy(r, f)
    del p


def waits_for_bus(n, f, part):
    """A short pause between two steps of the chip that this lock is there for."""
    return n.callee == "time.Sleep" and f.recv_var is not None and any(q.k == "Call" and q.recv is not None and show(q.recv).startswith(f.recv_var.name + ".") and re.search(r"\.(Tx|WriteReg\w*|ReadReg\w*|Transfer|Write|Read|Set|High|Low|Out)$", show(q.fn)) for t in part for q in below(t))


def guards_it(f, what, slow):
    root = what.split(".")[0]
    x = show(plain(slow.recv)) if slow.recv is not None else ""
    if re.match(r"net\.|crypto/tls\.|github\.com|io\.", slow.callee) and (x.startswith(root + ".") and len(what.split(".")) == 2 or any(show(a).startswith(root + ".") and "Conn" in str(a.t) for a in slow.args)):
        return True
    s, _ = statement(slow)
    whole = "\n".join(f.unit.lines[f.line - 1:f.end])
    return re.search(r"Dial", slow.callee) is not None and re.search(re.escape(root) + r"\.\w*([cC]onn|client|Client)\w*\s*=", whole) is not None and s is not None


def given_back(n, c, what, how):
    """On the way to n the lock of c was given back, for example at the start of an inner block."""
    back = LOCK[how]

    def gives(t):
        if t.k == "ExprS" and plain(t.x).k == "Call":
            return True if is_lock(plain(t.x), back) and lock_name(plain(t.x)) == what else False if is_lock(plain(t.x), how) and lock_name(plain(t.x)) == what else None
        if t.k == "If" and t.els is not None:
            both = [[gives(q) for q in b.body] for b in (t.then, t.els) if b.k == "Block"]
            if len(both) == 2 and all(any(x is True for x in b) or ends_way(w) for b, w in zip(both, (t.then, t.els))) and any(any(x is True for x in b) for b in both):
                return True
        return None
    out = False
    chain = [n, *ups(n)]
    for low, up in reversed(list(zip(chain, chain[1:]))):
        if up.k == "FuncLit":
            out = False
        if up.k in ("Block", "Case", "CommCase") and isinstance(getattr(up, "body", None), list) and low in up.body:
            for t in up.body[:up.body.index(low)]:
                if t.line >= c.line:
                    x = gives(t)
                    out = out if x is None else x
    return out


def ups_until(n, top):
    for q in ups(n):
        yield q
        if q is top:
            return


def again(r, f, c, what, how, part):
    """A method that is called while the lock is held takes the same lock."""
    if f.recv_var is None or not what.startswith(f.recv_var.name + "."):
        return
    field = what[len(f.recv_var.name):]
    for t in part:
        if t.k in ("Go", "Defer"):
            continue
        for n in below(t, False):
            if n.k == "Call" and isinstance(n.to, Func) and n.to.recv is not None and n.to.recv_type == f.recv_type and n.recv is not None and show(n.recv) == f.recv_var.name and n.to is not f and n.to.recv_var is not None and not any(q.k == "Go" for q in ups_until(n, t)) and not given_back(n, c, what, how):
                for d, w2, h2, _, _ in held_parts(n.to):
                    if w2 == n.to.recv_var.name + field and (how == "Lock" or h2 == "Lock") and statement(d)[1] is n.to.body.body:
                        r.hit("GO-CON-04", n.line, f, f"{show(n)[:60]} takes {what} again, and it is held since line {c.line}")
                        return


def lazy(r, f):
    """if x == nil { x = make } for a package variable, without a lock."""
    if f.name == "init" or re.search(r"\.Lock\(\)|Once|atomic\.", text(outermost(f))):
        return
    for s in nodes(f, "If"):
        c = plain(s.cond)
        if c.k == "Binary" and c.op == "==" and is_nil(c.r) and plain(c.l).k == "Name" and plain(c.l).var is not None and plain(c.l).var.kind == "global" and not is_error(plain(c.l).t):
            v = plain(c.l).var
            if any(t.k == "Assign" and any(plain(x).k == "Name" and plain(x).var is v for x in t.lhs) for t in s.then.body) and parallel(f.unit.pkg) and not re.search(r"(?i)^(init|setup|main|new|start|configure|load|parse)", outermost(f).name):
                r.hit("GO-CON-09", s.line, f, v.name)


def parallel(pkg):
    got = getattr(pkg, "many", None)
    if got is None:
        got = pkg.many = any(re.search(r"\bgo\s+(func\b|\w[\w.]*\()|http\.(HandleFunc|Handler|ResponseWriter)", u.source) for u in pkg.units if not u.is_test)
    return got


# ---- context

def ctx_of(f):
    """The context that a caller gave to this function."""
    g = f
    while g is not None:
        for v in g.params:
            if v.t is not None and str(v.t) == "context.Context" and v.name not in ("_", ""):
                return v
        if handler(g) and tname(next(v for v in g.params if tname(v.t)).t):
            for v in g.params:
                if tname(v.t) == "net/http.Request" and v.name not in ("_", ""):
                    return v
        g = g.outer
    return None


def contexts(r, f, p):
    v = ctx_of(f)
    apart = any(started(g) for g in chain(f))
    for c in calls(f, "context.Background", "context.TODO"):
        up = plain_up(c)
        if v is not None and str(v.t) == "context.Context" and not apart and up is not None and up.k == "Call":
            if re.search(r"(?i)//.*(ctx|context|cancel|background|detach|independent|cleanup|clean up|even if|still)", "\n".join(f.unit.lines[max(0, c.line - 4):c.line])):
                continue
            if inside(c, "Defer") is not None or any(g.node.up is not None and g.node.up.k == "Call" and getattr(g.node.up, "up", None) is not None and g.node.up.up.k == "Defer" for g in chain(f) if g.outer is not None):
                continue
            if re.search(r"(?i)shutdown|cleanup|close|stop|rollback|release|detach|unlock|delete|remove|disconnect|logout", show(up) + f.name) or up.callee in ("context.WithValue",) or f.outer is not None and not_now(f):
                continue
            if v.name and any(uses(s, v) for s in outermost(f).body.body) or v.name == "ctx":
                r.hit("GO-CTX-01", c.line, f, show(up)[:90])
    for c in calls(f, "context.WithCancel", "context.WithTimeout", "context.WithDeadline", "context.WithCancelCause", "context.WithTimeoutCause"):
        s, body = statement(c)
        if s is None or s.k != "Assign" or len(s.lhs) != 2:
            continue
        x = plain(s.lhs[1])
        if x.k == "Name" and x.name == "_":
            r.hit("GO-CTX-02", c.line, f, show(c)[:90])
        elif x.k == "Name" and x.var is not None and x.var.func is f and s in body and s.op == ":=":
            rest = body[body.index(s) + 1:]
            if not any(uses(t, x.var) for t in rest):
                r.hit("GO-CTX-02", c.line, f, f"{x.name} is never called")
            elif all_called(rest, x.var):
                w = Ways(lambda n, v=x.var: n.k == "Name" and n.var is v)
                end = w.run(rest, False)
                if w.open:
                    r.hit("GO-CTX-02", w.open[0], f, f"{x.name} from line {c.line} is not called on this way")
                del end
    for c in calls(f):
        if c.args and is_nil(c.args[0]) and c.to is not None and isinstance(c.to, Func) and c.to.params and str(c.to.params[0].t) == "context.Context" or c.args and is_nil(c.args[0]) and re.match(r"(context\.With|net/http\.NewRequestWithContext|os/exec\.CommandContext|database/sql\.\w+\.\w+Context)", c.callee):
            r.hit("GO-CTX-06", c.line, f, show(c)[:90])
    if serves(f) and started(f) and v is not None:
        for c in nodes(f, "Call"):
            for a in c.args:
                a = plain(a)
                if a.k == "Call" and a.callee == "net/http.Request.Context" or a.k == "Name" and a.var is not None and str(a.t) == "context.Context" and from_request(a.var):
                    g = f.node.up.up
                    if not any(waits(t) for t in after(g)):
                        r.hit("GO-CTX-05", c.line, f, show(c)[:90])
                        break
    if v is not None and str(v.t) == "context.Context" and v.name not in ("_", ""):
        for s in nodes(f, "For"):
            if s.cond is None and not any(uses(t, v) for t in s.body.body) and any(n.k == "Call" and n.callee == "time.Sleep" for n in below(s.body, False)) and not any(n.k == "Name" and n.name in ("ctx", "done", "quit", "stop") for n in below(s.body)):
                r.hit("GO-CTX-04", s.line, f, f"{v.name} is not looked at in this loop")
    del p


def chain(f):
    while f is not None:
        yield f
        f = f.outer


def not_now(f):
    up = getattr(f.node, "up", None)
    return not (up is not None and up.k == "Call" and plain(up.fn) is f.node)


def all_called(rest, var):
    """cancel is only called here, and not stored or handed on."""
    for t in rest:
        for n in below(t):
            if n.k == "Name" and n.var is var:
                up = n.up
                if not (up is not None and up.k == "Call" and plain(up.fn) is n):
                    return False
                if any(q.k == "FuncLit" for q in ups_until(n, t)):
                    return False
    return True


def from_request(var):
    i = plain(var.init) if var.init is not None else None
    return i is not None and i.k == "Call" and i.callee == "net/http.Request.Context"


# ---- files, answers, rows, transactions

OPENED = {"os.Open": "file", "os.Create": "file", "os.OpenFile": "file", "os.CreateTemp": "file", "io/ioutil.TempFile": "file", "net.Dial": "connection", "net.DialTimeout": "connection", "net.Listen": "listener", "net.ListenPacket": "connection", "net.DialTCP": "connection", "net.DialUDP": "connection", "net.ListenUDP": "connection", "net.ListenTCP": "listener", "crypto/tls.Dial": "connection",
          "archive/zip.OpenReader": "file", "go.bug.st/serial.Open": "port", "github.com/tarm/serial.OpenPort": "port", "compress/gzip.NewReader0": "reader", "net.Dialer.Dial": "connection", "net.Dialer.DialContext": "connection"}
BODY = {"net/http.Get", "net/http.Post", "net/http.PostForm", "net/http.Client.Do", "net/http.Client.Get", "net/http.Client.Post", "net/http.Client.PostForm", "github.com/hashicorp/go-retryablehttp.Client.Do"}
ROWS = re.compile(r"(database/sql\.\w+|github\.com/jmoiron/sqlx\.\w+|github\.com/jackc/pgx(/pgxpool)?\.\w+)\.(Query|QueryContext|Queryx|QueryxContext|NamedQuery)$")
STMT = re.compile(r"(database/sql|github\.com/jmoiron/sqlx)\.\w+\.(Prepare|PrepareContext|Preparex)$")
BEGIN = re.compile(r"(database/sql\.\w+\.(Begin|BeginTx)|github\.com/jmoiron/sqlx\.\w+\.Beginx|github\.com/jackc/pgx(/pgxpool)?\.\w+\.Begin|gorm\.io/gorm\.DB\.Begin)$")


def resources(r, f, p):
    for s in nodes(f, "Assign"):
        if len(s.rhs) != 1:
            continue
        c = plain(s.rhs[0])
        if c.k != "Call":
            continue
        n = c.callee
        rule, end, what = (("GO-RES-02", "Close", OPENED[n]) if n in OPENED else ("GO-RES-01", "Close", "Body") if n in BODY else ("GO-RES-03", "Close", "rows") if ROWS.search(n) else ("GO-RES-03", "Close", "statement") if STMT.search(n)
                           else ("GO-RES-04", "Rollback|Commit", "transaction") if BEGIN.search(n) else (None, None, None))
        x = plain(s.lhs[0])
        if rule is None:
            continue
        if x.k == "Name" and x.name == "_":
            if rule == "GO-RES-01":
                r.hit(rule, c.line, f, show(c)[:90])
            continue
        if x.k != "Name" or x.var is None or x.var.kind not in ("local", "result") or x.var.func is not f:
            continue
        v = x.var
        early(r, f, s, v)
        if handed_on(f, v, s, what):
            continue
        released(r, f, s, c, v, rule, end)
    for c in calls(f, "os.CreateTemp", "os.MkdirTemp", "io/ioutil.TempFile", "io/ioutil.TempDir"):
        whole = "\n".join(f.unit.lines[f.line - 1:f.end])
        s, _ = statement(c)
        x = plain(s.lhs[0]) if s is not None and s.k == "Assign" else None
        if not re.search(r"\.(Remove|RemoveAll|Rename)\(|(?i:remove|cleanup)", whole) and x is not None and x.k == "Name" and x.var is not None and not handed_on(f, x.var, s, "path"):
            if not any(re.search(r"\b" + re.escape(x.name) + r"\b(?!\.Close)", show(v)) for q in nodes(f, "Return") for v in q.values):
                r.hit("GO-RES-06", c.line, f, show(c)[:90])
    for x in nodes(f, "CompositeLit"):
        if tname(x.t) == "net/http.Transport" and handler_or_loop(f, x) and "DisableKeepAlives" not in show(x):
            r.hit("GO-RES-07", x.line, f, "http.Transport is made for each call")
    for c in calls(f, "runtime.SetFinalizer"):
        if any(re.search(r"(?i)output|valve|motor|relay|commit|flush|sync", "\n".join(f.unit.lines[c.line - 1:c.end]) + str(a.t)) for a in c.args):
            r.hit("GO-RES-09", c.line, f, show(c)[:90])
    for s in nodes(f, "Assign"):
        for x, y in zip(s.lhs, s.rhs):
            y = plain(y)
            if y.k == "Slice" and plain(y.x).k == "Name" and plain(y.x).var is not None and plain(y.x).var.kind == "local" and isinstance(getattr(y.hi, "c", None), int) and y.hi.c <= 64 and plain(x).k in ("Sel", "Index"):
                v = plain(y.x).var
                i = plain(v.init) if v.init is not None else plain(v.sets[0].rhs[0]) if v.sets and v.sets[0].k == "Assign" and len(v.sets[0].rhs) == 1 else None
                if i is not None and i.k == "Call" and i.callee in ("os.ReadFile", "io.ReadAll", "io/ioutil.ReadAll", "io/ioutil.ReadFile"):
                    r.hit("GO-RES-08", s.line, f, f"{show(x)} keeps all of {v.name}")
    del p


def handler_or_loop(f, x):
    return serves(f) or inside(x, "For", "Range") is not None


def early(r, f, s, v):
    """defer x.Close() stands before the check for an error."""
    rest = after(s)
    err = plain(s.lhs[-1])
    if len(s.lhs) < 2 or err.k != "Name" or err.var is None or not is_error(err.t):
        return
    for t in rest[:2]:
        if t.k == "If" and uses(t.cond, err.var):
            return
        if t.k == "Defer" and uses(t, v) and re.search(r"\.Close\(\)", show(t.call)):
            r.hit("GO-RES-05", t.line, f, f"{show(t.call)} before {err.name} is checked")
            return


def handed_on(f, v, s, what):
    """Somebody else gets the value and closes it."""
    for n in below(f.body):
        if n.k != "Name" or n.var is not v:
            continue
        up = getattr(n, "up", None)
        while up is not None and up.k in ("Paren", "Unary", "Star"):
            up = up.up
        if up is None:
            continue
        if up.k == "Sel":
            q = up.up
            if up.name == "Body" and q is not None and (q.k in ("Return", "Assign", "CompositeLit", "KeyValue") and not (q.k == "Assign" and any(plain(z) is up for z in q.lhs)) or q.k == "Call" and isinstance(q.to, Func)):
                return True
            if up.name in ("Close", "Rollback", "Commit") and not (q is not None and q.k == "Call" and plain(q.fn) is up):
                return True                             # the method itself is handed on
            continue
        if up.k in ("Return", "CompositeLit", "Send", "KeyValue") or up.k == "Assign" and up is not s and any(uses(y, v) for y in up.rhs):
            return True
        if up.k == "Call" and any(uses(a, v) for a in up.args):
            if what == "Body" and isinstance(up.to, Func) or what != "Body" and (isinstance(up.to, Func) or re.search(r"(New\w*|Serve\w*|Client|Server|append|Collect\w*|ForEach\w*|AppendRows|ScanAll\w*|StructScan|WithInstance|SetOutput|Fd|Handle\w*|Tee\w*|Multi\w*)$", up.callee or show(up.fn)) or up.callee == ""):
                return True
        if up.k in ("Go", "Defer"):
            return True
        if getattr(n, "home", None) is not None and False:
            return True
    return any(v is q for g in f.inner for q in [w for w in v.inner if not isinstance(w, Func)]) or any(isinstance(g, Func) and not deferred_or_go(g) for g in v.inner)


def deferred_or_go(g):
    up = getattr(g.node, "up", None)
    return up is not None and up.k == "Call" and getattr(up, "up", None) is not None and up.up.k in ("Defer", "Go")


def released(r, f, s, c, v, rule, end):
    pat = re.compile(r"^(\w+)(\.Body|\.Response\.Body)?\.(" + end + r")\w*$")

    def done(n):
        return n.k == "Call" and plain(n.fn).k == "Sel" and pat.match(show(n.fn)) is not None and uses(n.fn, v) or n.k == "Return" and any(itself_given(x, v) for x in n.values)
    err = plain(s.lhs[-1])

    def skip(q):
        """On the way where the call failed there is nothing to close."""
        x, bad = error_test(q.cond)
        if err.k == "Name" and x is err.var and x is not None and not changed(s, q, x):
            return "then" if bad else None
        t = plain(q.cond)
        if t.k == "Binary" and t.op == "==" and is_nil(t.r) and plain(t.l).k == "Name" and plain(t.l).var is v:
            return "then"
        if err.k == "Name" and err.var is not None and uses(q.cond, err.var) and not changed(s, q, err.var) and ends_way(q.then):
            return "then"
        return None
    rest = after(s)
    if not rest and inside(s, "If") is None:
        return
    if any(done(n) for d in nodes(f, "Defer") for n in below(d)):
        d = next(d for d in nodes(f, "Defer") if any(done(n) for n in below(d)))
        w = Ways(done, skip)
        w.run(rest, False)
        w.open = [x for x in w.open if x < d.line]
    else:
        w = Ways(done, skip)
        got = w.run(rest, False)
        whole = any(done(n) for n in below(f.body))
        if not w.open and not whole and False in got:
            w.open = [c.line]
        elif not whole and w.open:
            w.open = [c.line]
    if w.open and not in_main(f):
        ln = w.open[0]
        r.hit(rule, c.line if ln == c.line else ln, f, f"{v.name} from line {c.line} stays open" if ln != c.line else f"{show(c)[:80]} is never closed")


def itself_given(x, v):
    """The value itself is given back, not only a part of it."""
    for n in below(x):
        if n.k == "Name" and n.var is v:
            up = n.up
            if not (up is not None and up.k == "Sel") or up.name in ("Body", "Close", "Commit"):
                return True
    return False


def changed(s, q, x):
    """The error variable got another value between the two."""
    return any(t.k in ("Assign",) and t is not s and s.line < t.line < q.line and any(plain(y).k == "Name" and plain(y).var is x for y in t.lhs) for t in x.sets if hasattr(t, "k"))


# ---- unsafe and C

def memory(r, f, p):
    for c in nodes(f, "Call"):
        if c.callee == "conversion" and str(c.conv) == "unsafe.Pointer" and c.args:
            a = plain(c.args[0])
            if a.k in ("Name", "Sel") and str(a.t) == "uintptr" and a.k == "Name" and a.var is not None and a.var.kind in ("local",) and a.var.init is not None and "unsafe.Pointer" in show(a.var.init):
                r.hit("GO-UNS-01", c.line, f, show(c))
        if c.callee in ("unsafe.Slice", "unsafe.String") and len(c.args) == 2 and c.args[1].c is None:
            n = show(c.args[1])
            before = "\n".join(f.unit.lines[f.line - 1:c.line])
            if not re.search(r"\blen\(|\bcap\(|Sizeof", n) and not re.search(re.escape(n) + r"\s*[<>=!]=?|[<>=]=?\s*" + re.escape(n), before):
                r.hit("GO-UNS-02", c.line, f, show(c))
            elif c.callee == "unsafe.String" and False:
                r.hit("GO-UNS-04", c.line, f, show(c))
    for x in nodes(f, "Star"):
        q = plain(x.x)
        if q.k == "Call" and q.callee == "conversion" and q.args and q.conv is not None and q.conv.k == "ptr":
            a = plain(q.args[0])
            if a.k == "Call" and a.callee == "conversion" and str(a.conv) == "unsafe.Pointer" and a.args:
                b = plain(a.args[0])
                to = str(q.conv.elem)
                if b.k == "Unary" and b.op == "&":
                    y = plain(b.x)
                    if to == "string" and y.t is not None and str(y.t) in ("[]byte", "[]uint8"):
                        r.hit("GO-UNS-04", x.line, f, show(x))
                    elif y.k == "Index" and to in ("uint16", "uint32", "uint64", "int16", "int32", "int64", "float32", "float64", "int", "uint"):
                        r.hit("GO-UNS-03", x.line, f, show(x))
    for x in nodes(f, "Slice"):
        if "unsafe.Pointer" in show(x.x) and re.search(r"\[1 ?<<|\[(\d{6,}|0x7f)", show(x.x)) and x.max is None:
            r.hit("GO-UNS-02", x.line, f, show(x)[:90])
    del p


def with_c(r, f, p):
    if "C" not in (f.unit.imports.values() if isinstance(f.unit.imports, dict) else f.unit.imports):
        return
    whole = "\n".join(f.unit.lines[f.line - 1:f.end])
    for c in nodes(f, "Call"):
        n = show(c.fn)
        if n in ("C.CString", "C.CBytes", "C.malloc", "C.calloc", "C.strdup"):
            s, _ = statement(c)
            if s is not None and s.k == "Assign" and plain(s.lhs[0]).k == "Name":
                v = plain(s.lhs[0])
                if not re.search(r"C\.\w*[fF]ree\w*\([^\n]*\b" + re.escape(v.name) + r"\b", whole) and v.var is not None and not handed(f, v.var):
                    r.hit("GO-CGO-01", c.line, f, show(c)[:90])
            elif s is not None and s.k == "ExprS" and "ree" not in show(s.x):
                r.hit("GO-CGO-01", c.line, f, f"{show(c)[:60]} inside of another call; nobody has the address to free it")
        elif n == "C.free" and c.args:
            for t in after(c):
                a = plain(c.args[0])
                a = plain(a.args[0]) if a.k == "Call" and a.args else a
                if a.k == "Name" and a.var is not None and statement(c)[0].k == "ExprS" and uses(t, a.var) and not (t.k == "Assign" and not any(uses(y, a.var) for y in t.rhs)):
                    r.hit("GO-CGO-05", t.line, f, f"{a.name} was freed in line {c.line}")
                    break
        elif n in ("C.GoBytes", "C.GoStringN") and len(c.args) == 2 and plain(c.args[1]).k in ("Name", "Sel", "Call") and c.args[1].c is None:
            m = show(c.args[1])
            m = m[6:-1] if m.startswith("C.int(") else m
            if not re.search(re.escape(m) + r"\s*[<>]|[<>]=?\s*" + re.escape(m), whole) and re.search(r"(?i)req|user|hdr|header|msg|packet", m):
                r.hit("GO-CGO-02", c.line, f, show(c))
        elif n.startswith("C.") and any(plain(a).k == "Unary" and plain(a).op == "&" and holds_go(plain(a).x, p) or "unsafe.Pointer(&" in show(a) and holds_go(inner_and(a), p) for a in c.args):
            r.hit("GO-CGO-03", c.line, f, show(c)[:90])
    for s in nodes(f, "ExprS"):
        c = plain(s.x)
        if c.k == "Call" and re.match(r"C\.\w*(open|init|connect|write|read|set|send|config|start|create|bind)\w*$", show(c.fn), re.I) and not re.search(r"(?i)//.*(void|no error|never fails)", f.unit.lines[s.line - 1]):
            if returns_int(f.unit, show(c.fn)[2:]):
                r.hit("GO-CGO-04", s.line, f, show(c)[:90])


def handed(f, v):
    for n in below(f.body):
        if n.k == "Name" and n.var is v and n.up is not None and n.up.k in ("Return", "CompositeLit", "Send") or n.k == "Assign" and any(uses(y, v) for y in n.rhs) and any(plain(x).k in ("Sel", "Index") for x in n.lhs):
            return True
    return False


def inner_and(a):
    return next((plain(n.x) for n in below(a) if n.k == "Unary" and n.op == "&"), None)


def holds_go(x, p, depth=0):
    if x is None or x.t is None:
        return False

    def has(t, d=0):
        if t is None or d > 4:
            return False
        if t.k in ("slice", "map", "chan", "iface") or t.k in ("basic",) and t.name == "string":
            return True
        if t.k == "ptr":
            return not str(t).startswith("*C.") and "C." not in str(t)
        if t.k in ("named", "struct") and "C." not in str(t):
            return any(has(v[0], d + 1) for v in p.fields(t).values())
        return False
    del depth
    return x.t.k in ("named", "struct") and has(x.t)


def returns_int(u, name):
    head = "\n".join(c for _, c in u.comments)
    return re.search(r"\b(int|bool|ssize_t|HRESULT|BOOL|\w+_status_t|\w+_err_t)\s+" + re.escape(name) + r"\s*\(", head) is not None


# ---- the package as a whole

def package(r, u, p):
    for n, c in u.comments:
        m = re.match(r"//go:linkname\s+(\w+)\s+(\S+)", c)
        if m and "." in m[2]:
            r.hit("GO-UNS-05", n, None, c[2:90])
    for d in u.decls:
        if d.k == "FuncDecl" and d.body is None and not any(re.match(r"//go:(linkname|wasmimport|noescape)", c) and d.line - 2 <= n <= d.line for n, c in u.comments):
            if not any(re.search(r"purego|generic|noasm", q.build + q.path) for q in u.pkg.units):
                r.hit("GO-UNS-06", d.line, None, d.name)
        if d.k == "TypeDecl" and d.type.k == "StructT":
            for x in d.type.fields:
                if show(x.type) == "context.Context" and not any(show(y.type) in ("context.CancelFunc", "context.CancelCauseFunc") for y in d.type.fields) and not re.search(r"(?i)request|req$|call|job|task|op$|operation|event|msg|message|test", d.name):
                    r.hit("GO-CTX-03", x.line, None, f"{d.name}.{(x.names or ['context'])[0]}")
            aligned(r, u, d)
    if u is not next((q for q in u.pkg.units if not is_test(q.path)), None):
        return
    order(r, u.pkg)
    shared(r, u.pkg, p)
    guarded(r, u.pkg, p)
    guarded_globals(r, u.pkg, p)


def aligned(r, u, d):
    """A 64-bit field that is used with sync/atomic lies on an odd word on 32-bit computers."""
    used = getattr(u.pkg, "atomic64", None)
    if used is None:
        used = u.pkg.atomic64 = set()
        for q in u.pkg.units:
            used |= set(re.findall(r"atomic\.(?:Add|Load|Store|Swap|CompareAndSwap)(?:Int|Uint)64\(&[\w.\[\]]*\.(\w+)", q.source))
    at = 0
    for x in d.type.fields:
        t = show(x.type)
        size = {"bool": 1, "byte": 1, "int8": 1, "uint8": 1, "int16": 2, "uint16": 2, "int32": 4, "uint32": 4, "float32": 4, "int": 4, "uint": 4, "uintptr": 4, "string": 8, "int64": 8, "uint64": 8, "float64": 8, "error": 8, "sync.Mutex": 8, "sync.RWMutex": 24, "sync.WaitGroup": 12, "sync.Once": 12}.get(t)
        if x.type.k in ("Star", "MapT", "ChanT", "FuncT"):
            size = 4
        elif x.type.k == "ArrayT" and x.type.n is None:
            size = 12
        if size is None:
            return
        for n in x.names:
            step = min(size, 4)
            at = (at + step - 1) // step * step
            if n in used and t in ("int64", "uint64") and at % 8:
                r.hit("GO-CON-08", x.line, None, f"{d.name}.{n} lies at byte {at} on a 32-bit computer")
            at += size


def order(r, pkg):
    """Two locks are taken in both orders."""
    pairs = {}
    for u in pkg.units:
        if is_test(u.path):
            continue
        for f in u.funcs:
            if f.body is None:
                continue
            for _c, what, _how, part, _whole in held_parts(f):
                for t in part:
                    for n in below(t, False):
                        if is_lock(n, "R?Lock"):
                            a, b = typed(f, what), typed(f, lock_name(n))
                            if a and b and a != b:
                                pairs.setdefault((a, b), (u, f, n))
    for (a, b), (u, f, n) in pairs.items():
        if (b, a) in pairs and a < b:
            o = pairs[b, a]
            if r.unit is u:
                r.hit("GO-CON-11", n.line, f, f"{a} then {b}; {o[1].scope} in {o[0].path.split('/')[-1]}:{o[2].line} takes them the other way round")
            else:
                other = r.others(u.path)
                if other is not None:
                    other.hit("GO-CON-11", n.line, f, f"{a} then {b}; {o[1].scope} in {o[0].path.split('/')[-1]}:{o[2].line} takes them the other way round")


def typed(f, what):
    """The lock with the type that it belongs to: Server.mu."""
    root, _, rest = what.partition(".")
    if f.recv_var is not None and root == f.recv_var.name:
        return f"{f.recv_type}.{rest}"
    for v in f.params:
        if v.name == root and v.t is not None and tname(v.t):
            return tname(v.t).rsplit(".", 1)[-1] + "." + rest
    return what if "." not in what and f.unit.pkg.scope.get(what) is not None else None


def shared(r, pkg, p):
    """Package variables and fields that several goroutines use, and one of them writes without a lock."""
    rows, atomics = {}, {}
    for u in pkg.units:
        if is_test(u.path):
            continue
        for f in u.funcs:
            if f.body is None:
                continue
            many = handler(f) or started(f) or any(started(g) or handler(g) for g in chain(f)) or f.outer is None and in_go(f, pkg)
            held = [(part, what, how) for _c, what, how, part, _w in held_parts(f)]
            for n in nodes(f, "Name"):
                v = n.var
                if v is None or v.kind != "global" or v.pkg is not None and v.pkg is not pkg:
                    continue
                t = str(v.t)
                if re.search(r"sync|atomic|chan|regexp|template|\*?log|error|prometheus|flag\.|embed|\*sql\.DB|database/sql\.DB|http\.Client", t) or v.t is not None and v.t.k == "chan":
                    continue
                w = write_of(n)
                locked = any(any(x is n for x in below(s)) for part, _what, _how in held for s in part)
                rows.setdefault(v, []).append((u, f, n, w, many, locked))
                up = n.up
                if up is not None and up.k == "Unary" and up.op == "&" and up.up is not None and up.up.k == "Call" and up.up.callee.startswith("sync/atomic."):
                    atomics.setdefault(v, []).append(n)
    for v, got in rows.items():
        writers = [x for x in got if x[3] and outermost(x[1]).name not in ("init", "main") and x[4] and not x[5] and not re.search(r"\bOnce\b|\.Do\(", text(outermost(x[1])))]
        if v in atomics:
            direct = [x for x in got if x[2] not in atomics[v] and outermost(x[1]).name not in ("init",)]
            if direct:
                report(r, "GO-CON-07", direct[0], f"{v.name} is used with sync/atomic in line {atomics[v][0].line}")
            continue
        if not writers:
            continue
        one = writers[0]
        is_map = v.t is not None and (v.t.k == "map" or v.t.k == "named" and (p.under(v.t) or v.t).k == "map")
        others = [x for x in got if x[2] is not one[2] and outermost(x[1]).name != "init"]
        if one[3] == "entry" and is_map and (others or serves(one[1])):
            report(r, "GO-CON-02", one, f"{v.name} is written without a lock")
        elif one[3] in ("whole", "count") and (others or one[3] == "count"):
            report(r, "GO-CON-01", one, f"{v.name} is written without a lock")


EARLY = re.compile(r"(?i)^(new|init|start|setup|open|configure|config|load|with|provision|validate|make|create|reset|build|parse|recover|restore|migrat|unmarshal|string|gostring|run|main|connect)|init$|locked|unsafe|nolock|unguarded")


UNDER = re.compile(r"(?i)\block|\bheld|\bhold|not safe|single.?thread|only (called|used|ones?)|free to|race|mutex|internal use")
LAST = re.compile(r"(?i)^(finali[sz]e|close|stop|shutdown|halt|destroy|dispose|cleanup|teardown|disconnect)")


def guarded(r, pkg, p):
    """Fields that most methods use under the lock of their struct, and one method without it."""
    for u in pkg.units:
        for d in u.decls:
            if d.k != "TypeDecl" or d.type.k != "StructT" or is_test(u.path):
                continue
            own = [n for x in d.type.fields if re.fullmatch(r"\*?sync\.(RW)?Mutex", show(x.type)) for n in (x.names or [""])]
            if len(own) != 1:                           # with two locks, nobody can say which one belongs to which field
                continue
            kinds = {n: show(x.type) for x in d.type.fields for n in x.names}
            rows, inner = {}, {}
            methods = [f for q in pkg.units if not is_test(q.path) for f in q.funcs if f.recv_type == d.name and f.body is not None and f.recv_var is not None]
            for m in methods:
                name = m.recv_var.name + ("." + own[0] if own[0] else "")
                parts = [t for f in [m, *all_inner(m)] for _c, what, _how, part, _w in held_parts(f) if what == name for t in part]
                locked = {id(n) for t in parts for n in below(t)}
                inner[m] = locked
                for n in below(m.body):
                    if n.k == "Sel" and plain(n.x).k == "Name" and plain(n.x).var is m.recv_var and n.name in kinds and n.name not in own:
                        rows.setdefault(n.name, []).append((m, n, write_of(n), id(n) in locked))
            behind = called_with_lock(pkg, methods, inner, own[0])
            first = before_all(pkg, methods)
            for name, got in rows.items():
                if re.search(r"^chan |<-|sync\.|atomic|[lL]og|^func|context\.|[cC]onfig|[oO]ptions?$", kinds[name]):
                    continue
                late = [x for x in got if not EARLY.search(x[0].name) and x[0] not in first]
                safe = [x for x in late if x[3] or x[0] in behind]
                if not any(x[2] for x in safe) or len({x[0] for x in safe}) < 2:
                    continue
                bare = [x for x in late if not x[3] and x[0] not in behind and (x[1].home is x[0] or x[1].home is None) and not UNDER.search(said_before(x[0]) + near(x[0], x[1].line))]
                if not kinds[name].startswith(("map[", "[]")):
                    bare = [x for x in bare if not LAST.search(x[0].name)]
                many = len({x[0] for x in bare})
                if not bare or many * (1 if kinds[name].startswith("map[") else 2) > len({x[0] for x in safe}) or is_example(pkg.path):
                    continue
                m, n, w, _ = min(bare, key=lambda x: (not x[2], x[0].line, x[1].line))
                is_map = kinds[name].startswith("map[")
                if not w and not is_map and not kinds[name].startswith("[]") and any(x[0] is m and x[3] for x in got):
                    continue                            # a quick look before the lock, and a second one under it
                report(r, "GO-CON-02" if is_map else "GO-CON-01", (m.unit, m, n), f"{d.name}.{name} is used without {own[0] or 'the lock'} here; {len({x[0] for x in safe})} other methods hold it")


def all_inner(f):
    out = []
    for g in f.inner:
        out += [g, *all_inner(g)]
    return out


def guarded_globals(r, pkg, p):
    """The same for variables of the package and a lock of the package."""
    rows = {}
    for u in pkg.units:
        for f in u.funcs if not is_test(u.path) else ():
            if f.body is None or EARLY.search(outermost(f).name) or outermost(f).name in ("main", "init"):
                continue
            parts = [(what, {id(n) for t in part for n in below(t)}) for g in ups_of(f) for _c, what, _how, part, _w in held_parts(g) if "." not in what]
            for n in nodes(f, "Name"):
                v = n.var
                if v is not None and v.kind == "global" and v.pkg in (None, pkg) and not re.search(r"sync|atomic|chan |[lL]og|error$|^func", str(v.t)):
                    rows.setdefault(v, []).append((u, f, n, write_of(n), next((what for what, ids in parts if id(n) in ids), "")))
    for v, got in rows.items():
        safe = [x for x in got if x[4]]
        locks_ = {x[4] for x in safe}
        bare = [x for x in got if not x[4] and not UNDER.search(said_before(outermost(x[1])) + near(x[1], x[2].line))]
        if len(locks_) != 1 or not any(x[3] for x in safe) or len({outermost(x[1]) for x in safe}) < 2 or not bare:
            continue
        what = next(iter(locks_))
        called = {n.to for u in pkg.units for f in u.funcs if f.body is not None for _c, w, _h, part, _w in held_parts(f) if w == what for t in part for n in below(t) if n.k == "Call" and isinstance(n.to, Func)}
        bare = [x for x in bare if outermost(x[1]) not in called]
        if bare and len({outermost(x[1]) for x in bare}) * 2 <= len({outermost(x[1]) for x in safe}) and not is_example(pkg.path):
            one = min(bare, key=lambda x: (not x[3], x[2].line))
            is_map = v.t is not None and (v.t.k == "map" or v.t.k == "named" and (p.under(v.t) or v.t).k == "map")
            report(r, "GO-CON-02" if is_map else "GO-CON-01", one, f"{v.name} is used without {what} here; {len({outermost(x[1]) for x in safe})} other functions hold it")


def ups_of(f):
    out = []
    while f is not None:
        out.append(f)
        f = f.outer
    return out


def near(f, line):
    """Comments in this function, up to the line."""
    return "\n".join(c for n, c in f.unit.comments if f.line <= n <= line)


def before_all(pkg, methods):
    """Methods that are only called while the object is being made."""
    got = getattr(pkg, "called_by", None)
    if got is None:
        got = pkg.called_by = {}
        for u in pkg.units:
            for f in u.funcs if not is_test(u.path) else ():
                for c in nodes(f, "Call") if f.body is not None else ():
                    if isinstance(c.to, Func):
                        got.setdefault(c.to, set()).add(outermost(f))
    out, turn = set(), True
    while turn:
        turn = False
        for m in methods:
            by = got.get(m)
            if m not in out and by and not m.name[:1].isupper() and all(EARLY.search(g.name) or g in out for g in by):
                out.add(m)
                turn = True
    return out


def said_before(f):
    """The comment above a function."""
    known, out, n = dict(f.unit.comments), [], f.line - 1
    while n in known:
        out.append(known[n])
        n -= 1
    return "\n".join(out)


def called_with_lock(pkg, methods, inner, own):
    """Methods that are only for callers who already hold the lock: some call of them stands under it, or in another one of them."""
    out, names = set(), {m: m for m in methods}
    for u in pkg.units:                                 # other.mu.Lock(); other.count()
        for f in u.funcs if not is_test(u.path) else ():
            for _c, what, _how, part, _w in held_parts(f) if f.body is not None else ():
                root, _, field = what.rpartition(".") if own else (what, "", "")
                if field == own:
                    for t in part:
                        for n in below(t):
                            g = n.to if n.k == "Call" else n.member[1] if n.k == "Sel" and n.member and n.member[0] == "method" else None
                            x = n.recv if n.k == "Call" else n.x if n.k == "Sel" else None
                            if isinstance(g, Func) and g in names and x is not None and show(x) == root:
                                out.add(g)
    turn = True
    while turn:
        turn = False
        for m in methods:
            for g in [m, *all_inner(m)]:
                for c in nodes(g, "Call", "Sel"):
                    to = c.to if c.k == "Call" else c.member[1] if c.member and c.member[0] == "method" else None
                    if isinstance(to, Func) and to in names and to not in out and (id(c) in inner[m] or m in out):
                        out.add(to)
                        turn = True
    return out


def report(r, rule, row, note):
    u, f, n = row[:3]
    to = r if r.unit is u else r.others(u.path)
    if to is not None:
        to.hit(rule, n.line, f, note, [n.name])


def write_of(n):
    """'whole', 'entry', 'count' or '' for a use of a name."""
    up, x = n.up, n
    kind = "whole"
    while up is not None and up.k in ("Paren", "Index", "Star"):
        if up.k == "Index":
            if any(q is x for q in up.idx):
                return ""
            kind = "entry"
        x, up = up, up.up
    if up is None:
        return ""
    if up.k == "Assign" and any(q is x for q in up.lhs) and up.op != ":=":
        return kind if up.op == "=" else "count" if kind == "whole" else kind
    if up.k == "IncDec":
        return "count" if kind == "whole" else kind
    if up.k == "Call" and up.callee == "delete" and up.args and up.args[0] is x:
        return "entry"
    return ""


def in_go(f, pkg):
    """The function is started with go, or called by a handler or goroutine in this package."""
    table = getattr(pkg, "gone", None)
    if table is None:
        table = pkg.gone = set()
        todo = []
        for u in pkg.units:
            if is_test(u.path):
                continue
            for g in u.funcs:
                if g.body is None:
                    continue
                for s in nodes(g, "Go"):
                    to = plain(s.call).to
                    if isinstance(to, Func) and inside(s, "For", "Range") is not None:
                        todo.append(to)
                if handler(g):
                    todo.append(g)
        while todo:
            g = todo.pop()
            if g in table or g.body is None:
                continue
            table.add(g)
            for c in everything(g, "Call"):
                if isinstance(c.to, Func) and c.to.unit.pkg is pkg:
                    todo.append(c.to)
    return f in table


__all__ = ["run", "CONTROL", "WRITES", "names_in"]
