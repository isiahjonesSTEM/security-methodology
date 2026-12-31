"""Checks of the language: null, exceptions, numbers, texts, times, lists, classes, control flow and stored data."""
import re

from ktapi import EQUIPMENT, PLANTWORD, SECRETWORD, SENSOR, SETPOINT
from ktlook import (after, arg, around, before, below, bits, calls, ends_way, everything, fixed_text, in_loop, inside, is_example, is_null, is_test, kinds_of, lambdas, name_of, names_in, nodes, null_test, outermost, plain, recv_of, rtype, statement,
                    taker, text, text_parts, tname, unused, ups, uses, value)
from ktmodel import Func, show, type_text
from kttypes import ARRAYS, FLOAT, INT, NOTHING, RANK, Member

NUMBER = set(INT) | FLOAT
LOG = re.compile(r"(?i)^\w*(?<![a-z])(log|logger|timber|slf4j|napier|kermit|crashlytics|sentry)\b|\.(log|logger)\b|^(println|print|printStackTrace|e\.printStackTrace)|(^|\.)(debug|info|warn|error|trace|recordException|logError|logException|captureException|printStackTrace)$")
MUTABLE = re.compile(r"kotlin\.collections\.Mutable|java\.util\.(ArrayList|LinkedList|HashMap|LinkedHashMap|TreeMap|HashSet|LinkedHashSet|TreeSet|Vector|ArrayDeque)$|kotlin\.collections\.ArrayDeque")


def run(r, u, p):
    if is_test(u.path):
        return
    for f in u.funcs:
        if f.body is None:
            continue
        null(r, f, p)
        exceptions(r, f, p)
        numbers(r, f, p)
        texts(r, f, p)
        times(r, f, p)
        lists(r, f, p)
        control(r, f, p)
        stored(r, f, p)
    for c in u.classes:
        classes(r, u, c, p)
        data(r, u, c, p)
    for f in u.funcs:
        functions(r, f, p)


def hit(r, rule, node, f, note="", names=(), **kw):
    r.hit("KT-" + rule, getattr(node, "at", None) or node.line, f, note, names, **kw)


def logs(c):
    """The call writes to a log or the console."""
    if name_of(c)[:1].isupper():
        return False                                # Message.Error(...) makes an object
    return LOG.search(show(c.fn)) is not None or re.search(r"(?i)(^|\.)(log|logger|logging|logback|slf4j|timber|kermit|napier)\.", c.callee) is not None or c.callee.startswith(("kotlin.io.print", "android.util.Log."))


# ---- null

def made_from(x, name):
    """val spots = place(loaded): both have the same length, or somebody thought about it."""
    v = x.var if x.k in ("Name", "Sel") else None
    return v is not None and v.init is not None and not v.mut and re.search(r"\b" + re.escape(name.split(".")[-1]) + r"\b", show(v.init)) is not None


def may_be_taken(v, f, x):
    """Somebody sets the field to null, and more than one thread is at work here."""
    away = any(w.k == "Assign" and is_null(w.r) or w.k == "Assign" and w.r is not None and w.r.t is not None and w.r.t.null == "?" for w in v.writes if getattr(getattr(w, "home", None), "kind", "") not in ("init", "prop"))
    several = re.search(r"\blaunch\b|\basync\b|Thread|Executor|Volatile|Dispatchers|synchronized|withLock|\bTimer\b|suspend fun|Handler\(|BluetoothGatt|Listener\b|Callback\b", f.unit.source)
    return bool(away and several) and not any(u.k == "Call" and re.match(r"(?i)with(Queue|Lock|Permit)\w*$|synchronized$|runOnUiThread$", name_of(u)) for u in ups(x))


def null(r, f, p):
    for x in nodes(f, "Sure"):
        y = plain(x.x)
        v = y.var if y.k in ("Name", "Sel") else None
        if v is not None and v.kind == "prop" and v.mut and x.was is not None and x.was.null == "?":
            for u in ups(x):
                if u.k == "If" and any(show(null_test(b)[0]) == show(y) and not null_test(b)[1] for b in below(u.cond) if b.k == "Binary" and null_test(b)[0] is not None):
                    if not may_be_taken(v, f, x):
                        break
                    if y.k == "Name" or plain(y.x).k == "This" or plain(y.x).k == "Name" and plain(y.x).var is not None and plain(y.x).var.kind == "prop":        # an object that others can have too
                        hit(r, "NUL-09", x, f, show(y), [v.name], once=("NUL-09", f.scope, v.name))
                    break
    for d in nodes(f, "Prop"):                          # val host: String = something of Java that can be null: with the flow
        pass
    for x in nodes(f, "Binary"):
        if x.op != "?:":
            continue
        y = plain(x.r)
        n = value(y)
        if (n in (0, 0.0, "") or n is False) and not isinstance(n, type(None)):
            place = name_given(x)
            left = show(x.l)
            if place and (SETPOINT.search(place) or SENSOR.search(place) and not re.search(r"(?i)count|size|index|offset|padding|width|height|version|scroll|zoom|text_?size", place)) and x.t is not None and (x.t.name in FLOAT or x.t.name in INT):
                hit(r, "NUL-06", x, f, f"{place} becomes {show(y)} when {left} is missing", [place])
            elif place and n is False and re.search(r"(?i)^is_?(open|running|closed|on|active|alarm|tripped|locked|safe)$|permi|allowed|interlock|authori[sz]ed", place):
                hit(r, "NUL-06", x, f, f"{place} becomes false when {left} is missing", [place])
    for c in nodes(f, "Call"):
        fn = c.fn
        if fn.k == "Sel" and fn.safe and fn.x.t is not None and fn.x.t.null == "?" and unused(c) and not has_elvis(c):
            words = name_of(c) + " " + " ".join(fixed_text(a.x) for a in c.args if a.x.k in ("Lit", "Str"))
            v = plain(fn.x).var if plain(fn.x).k in ("Name", "Sel") else None
            if re.match(r"(?i)(send|write|publish|set|open|close|start|stop|execute|command|turn|switch|trip|reset|enqueue)", name_of(c)) and (EQUIPMENT.search(words) or re.search(r"(?i)command|setpoint|coil|register|characteristic|relay", words) or re.match(r"(write|publish)(Characteristic|Register|Coil|Command|Value)?$", name_of(c)) and v is not None and re.search(r"(?i)gatt|mqtt|modbus|connection|client|port|socket", v.name)):
                if not logs(c) and not tname(fn.x).startswith(("android.view", "android.widget", "androidx", "kotlinx.coroutines")) and not re.search(r"(?i)anim|sound|player|dialog|menu|listener|callback|timer|job|group", show(fn.x)) and not (name_of(c).startswith("reset") and not EQUIPMENT.search(words)):
                    hit(r, "NUL-07", c, f, f"nothing happens when {show(fn.x)} is null", [show(fn.x)])
    for s in nodes(f, "Str"):
        for q in s.parts:
            if q.k in ("Name", "Sel", "Call") and q.t is not None and q.t.null == "?" and not re.search(r"(^|\.)(message|localizedMessage|cause)$", show(q)) and shown(s) and not logged(s) and q.t.name != "kotlin.Throwable":
                hit(r, "NUL-08", s, f, f"{show(q)} can be null", [show(q)], once=("NUL-08", s.line))
    c = f.cls
    if f.kind in ("prop", "init") and c is not None and f.outer is None:
        order(r, f, c)
    if f.kind == "init" and c is not None and ("open" in c.mods or "abstract" in c.mods or "sealed" in c.mods):
        for x in nodes(f, "Call"):
            g = x.to
            if isinstance(g, Func) and g.cls is c and x.fn.k == "Name" and ("open" in g.mods or "abstract" in g.mods or "override" in g.mods and "final" not in g.mods):
                hit(r, "NUL-12", x, f, f"{g.name} can be replaced below", [g.name])


def has_elvis(c):
    u = getattr(c, "up", None)
    return u is not None and u.k == "Binary" and u.op == "?:"


def name_given(x):
    """The name that a value gets: of the variable, the property or the parameter."""
    u = getattr(x, "up", None)
    n = x
    while u is not None and (u.k in ("Paren",) or u.k == "Call" and u.fn.k == "Sel" and name_of(u) in ("toDouble", "toFloat", "toInt", "toLong", "coerceIn") or u.k == "Sel" and u.x is n):
        n, u = u, u.up
    if u is None:
        return ""
    if u.k == "Prop" and u.names is None:
        return u.name
    if u.k == "Assign" and u.r is n and u.l.k in ("Name", "Sel"):
        return u.l.name
    if u.k == "Arg":
        if u.name:
            return u.name
        c = u.up
        if c is not None and c.k == "Call" and c.to is not None and getattr(c, "places", None):
            i = next((i for i, a in enumerate(c.args) if a is u), -1)
            q = c.places[i] if 0 <= i < len(c.places) else None
            ps = c.to.params
            if q is not None and q < len(ps):
                return ps[q][0] if isinstance(ps[q], tuple) else ps[q].name
    return ""


def shown(s):
    """The text goes to a person or into a store: not only into a log or an exception."""
    f = s.home
    u = s
    while u is not None:
        if u.k == "Throw":
            return False
        if u.k == "Call" and (logs(u) or re.search(r"(Exception|Error)$", name_of(u)) or name_of(u) in ("error", "require", "check", "requireNotNull", "checkNotNull", "TODO")):
            return False
        if u.k == "Arg" and u.name in ("text", "title", "label", "message", "subtitle", "contentText"):
            return True
        if u.k == "Call" and name_of(u) in ("Text", "setText", "setContentTitle", "setContentText", "makeText", "appendLine", "writeText", "respondText"):
            return True
        if u.k == "Assign" and u.l.k in ("Name", "Sel") and u.l.name in ("text", "title", "subtitle", "label", "summary"):
            return True
        if u.k in ("Prop",):
            return re.search(r"(?i)label|title|caption|display|(?<![a-z])row(?![a-z])", u.name or "") is not None
        if u.k in ("Lambda",) or u.k == "Fun":
            break
        u = getattr(u, "up", None)
    return f is not None and re.match(r"(?i)(label|caption|display\w*|title|toCsv\w*|to_?row|format(Value|Tag|Level)\w*)$", f.name) is not None


def logged(s):
    return any(u.k == "Call" and logs(u) for u in ups(s))


def order(r, f, c):
    """A property is read above the line where it gets its value."""
    at = f.node.line
    for x in nodes(f, "Name"):
        v = x.var
        if v is None or v.cls is not c or v.kind != "prop" or v.param is not None or v.node.k != "Prop" or v.by is not None or v.lateinit or v.node.line <= at:
            continue
        if v.node.init is None and v.node.getter is None and v.t is not None and not v.t.null or v.node.init is not None and v.node.getter is None and "const" not in v.node.mods:
            if x.up is not None and x.up.k == "Assign" and x.up.l is x:
                continue
            hit(r, "NUL-11", x, f, f"{x.name} gets its value in line {v.node.line}", [x.name])
    for x in nodes(f, "Call"):                      # the compiler sees the direct use; through a function of the class it says nothing
        got = later(x.to, c, at, 3) if own(x) else None
        if got is not None:
            hit(r, "NUL-11", x, f, f"{show(x.fn)} reads {got.node.name}, which gets its value in line {got.node.line}", [got.node.name])


def own(x):
    """Is this a call of a function of the same object?"""
    return x.to is not None and getattr(x.to, "body", None) is not None and (x.fn.k == "Name" or x.fn.k == "Sel" and plain(x.fn.x).k == "This")


def later(g, c, at, deep):
    """The property below this line that a function of the class reads."""
    if g is None or g.cls is not c or g.body is None or not deep:
        return None
    for x in nodes(g, "Name"):
        v = x.var
        if v is not None and v.cls is c and v.kind == "prop" and v.param is None and v.node.k == "Prop" and v.by is None and not v.lateinit and v.node.line > at and v.node.init is not None and v.node.getter is None and "const" not in v.node.mods \
                and plain(v.node.init).k not in ("Lit",) and not (x.up is not None and (x.up.k == "Assign" and x.up.l is x or x.up.k == "Safe")):
            return v
    return next((v for v in (later(x.to, c, at, deep - 1) for x in nodes(g, "Call") if own(x)) if v is not None), None)


# ---- exceptions

def does_nothing(b):
    return not b.body or all(s.k == "Lit" and s.kind in ("null", "bool", "num") or s.k == "Name" and s.name == "Unit" or s.k == "Sel" and s.name == "Unit" for s in b.body)


QUIET_CATCH = {"InterruptedException", "NumberFormatException", "CancellationException", "TimeoutCancellationException", "ActivityNotFoundException", "NoSuchElementException", "ClosedReceiveChannelException", "ClosedSendChannelException"}


def exceptions(r, f, p):
    for t in nodes(f, "Try"):
        for c in t.catches:
            what = c.type.name.rsplit(".", 1)[-1] if c.type.k == "TName" else ""
            body = c.body
            said = c.name in ("_", "ignored", "ignore", "expected") or any(c.line <= ln <= (c.end or c.line) for ln, _ in f.unit.comments)
            only_log = bool(body.body) and all(s.k == "Call" and logs(s) for s in body.body)
            wide = what in ("Exception", "Throwable", "Error", "RuntimeException", "IllegalStateException")
            slept = any(name_of(x) in ("sleep", "close", "delay", "unregisterReceiver", "unbindService", "cancel", "disconnect") for x in below(t.body) if x.k == "Call") and len(t.body.body) == 1
            if wide and takes_cancel(f, t, c, what):
                hit(r, "EXC-04", c, f, f"{what} also takes CancellationException")
                continue
            if what in ("Throwable", "Error", "OutOfMemoryError", "StackOverflowError") and not any(x.k == "Throw" and plain(x.x).k == "Name" and plain(x.x).name == c.name for x in below(body)) and not (body.body and body.body[-1].k == "Throw" and plain(body.body[-1].x).k in ("If", "When") and uses(body.body[-1], c.var)) and not top_level(f) and not is_example(f.unit.path):
                hit(r, "EXC-03", c, f, what, once="EXC-03")
                continue
            if does_nothing(body) and what not in QUIET_CATCH and not slept and not (not wide and what != "IOException" and body.body):
                asks = body.body and any(name_of(x) in ("Socket", "ServerSocket", "connect", "isReachable") for x in below(t.body) if x.k == "Call") and t.up is not None and t.up.k in ("Prop", "Return", "Assign")
                if not (said and c.name in ("ignored", "ignore", "_", "expected")) and not asks:         # val busy = try { Socket(...); true } catch { false }: the exception is the answer
                    hit(r, "EXC-01", c, f, what)
            elif (wide or re.search(r"IO|SQL|Timeout|Socket|Modbus|Mqtt|Uamp|Uao|Ua|Remote|Http|Connect|Parse|Serial", what)) and what not in QUIET_CATCH and lost_value(t, c, f):
                hit(r, "EXC-06", c, f, what)
            elif only_log and what not in QUIET_CATCH and goes_on(t, f) and not slept:
                hit(r, "EXC-02", c, f, what)
            if what == "InterruptedException":
                continue
            for x in below(body):
                if x.k == "Throw":
                    y = plain(x.x)
                    if y.k == "Call" and re.search(r"(Exception|Error)$", name_of(y)) and not uses(y, c.var) and not (y.args and any(z.name == "cause" or plain(z.x).k == "Name" and any(k.k == "Catch" and k.var is plain(z.x).var for k in ups(x)) for z in y.args)) and not name_of(y).startswith(("ResponseStatus", "NotFound", "BadRequest")):
                        if not any(z.k == "Call" and uses(z, c.var) for s in before(x) for z in below(s)) and what != "NumberFormatException" and what != "NoSuchElementException":
                            hit(r, "EXC-07", x, f, name_of(y))
        if t.fin is not None:
            for x in below(t.fin, False):
                if x.k in ("Return", "Throw") and not (x.k == "Return" and x.label):
                    if x.k == "Return" or "addSuppressed" not in " ".join(show(s) for s in t.fin.body):
                        hit(r, "EXC-08", x, f, x.k.lower())
    for c in nodes(f, "Call"):
        n = name_of(c)
        if c.callee in ("kotlin.runCatching",) or n == "runCatching" and not c.callee.startswith("?"):
            result(r, f, c, p)
        elif n == "assert" and c.callee in ("kotlin.assert",) and len(c.args) >= 1:
            hit(r, "EXC-10", c, f)
        elif c.callee == "kotlin.TODO" or n == "TODO" and c.fn.k == "Name" and not c.to:
            if not (isinstance(f, Func) and f.kind == "fun" and overrides_unused(f)):
                hit(r, "EXC-11", c, f)
        elif c.callee in ("kotlin.system.exitProcess", "java.lang.System.exit", "android.os.Process.killProcess", "java.lang.Runtime.halt", "java.lang.Runtime.exit"):
            if not in_main(f) and not re.search(r"(?i)restart|quit|exit|kill|relaunch|shutdown", outermost(f).name + (f.cls.name if f.cls is not None else "")):
                hit(r, "EXC-12", c, f, n)
        elif c.callee in IGNORED and unused(c):
            if not (n in ("delete", "deleteRecursively") and re.search(r"(?i)te?mp|cache", show(c.fn))) and not (n in ("mkdirs", "mkdir") and any(re.search(r"\.(exists|isDirectory|canWrite)", show(x)) for s in after(c) for x in [s])):
                if not in_finally(c) and not is_example(f.unit.path) and not (n in ("mkdirs", "mkdir", "createNewFile") and used_after(c, f)):
                    if not (n == "await" and not c.args):
                        hit(r, "EXC-15", c, f, f"{show(c.fn)}() says whether it worked", once=("EXC-15", n) if re.match(r"delete|mkdir", n) else None)
        elif n == "setDefaultUncaughtExceptionHandler" and c.args:
            for l in lambdas(c):
                if not any(x.k == "Call" and (re.search(r"(?i)exit|kill|halt|uncaughtException|default|previous|old", show(x.fn))) for x in below(l.body)):
                    hit(r, "EXC-18", c, f)
    for s in nodes(f, "While"):
        endless(r, f, s)
    half_done(r, f)
    if f.kind == "fun" and f.anno("JvmStatic", "JvmOverloads", "JvmName") and not f.anno("Throws"):
        for x in nodes(f, "Throw"):
            y = plain(x.x)
            if y.k == "Call" and tname(y) and p.is_a(y.t, "java.io.IOException", "java.lang.InterruptedException", "java.util.concurrent.TimeoutException", "java.sql.SQLException", "java.security.GeneralSecurityException") and inside(x, "Try") is None:
                hit(r, "EXC-13", f.node, f, f"{name_of(y)}, and @Throws is missing", [f.name])
                break


IGNORED = {"java.io.File.delete", "java.io.File.mkdirs", "java.io.File.mkdir", "java.io.File.renameTo", "java.io.File.setReadOnly", "java.io.File.setWritable", "java.io.File.createNewFile", "kotlin.io.deleteRecursively", "java.util.concurrent.locks.Lock.tryLock", "java.util.concurrent.locks.ReentrantLock.tryLock",
           "java.util.concurrent.CountDownLatch.await", "java.util.concurrent.ExecutorService.awaitTermination", "java.util.concurrent.Semaphore.tryAcquire", "java.util.concurrent.BlockingQueue.offer", "java.util.concurrent.LinkedBlockingQueue.offer", "java.util.concurrent.ArrayBlockingQueue.offer", "java.util.concurrent.Process.waitFor",
           "kotlinx.coroutines.sync.Mutex.tryLock", "android.bluetooth.BluetoothGatt.setCharacteristicNotification", "android.bluetooth.BluetoothGatt.discoverServices", "android.bluetooth.BluetoothGatt.requestMtu", "java.sql.PreparedStatement.execute0"}


def top_level(f):
    """A frame at the outside of the program, where everything has to be caught."""
    g = outermost(f)
    return g.name in ("main", "uncaughtException", "doWork") or g.kind == "script"


def in_main(f):
    g = outermost(f)
    return g.name == "main" and g.cls is None or g.kind == "script" or re.search(r"(?i)(^|[a-z])(main|cli|command)$", g.cls.name if g.cls is not None else "") is not None and g.name in ("run", "main", "call")


def overrides_unused(f):
    return False


def in_finally(c):
    for u in ups(c):
        if u.k == "Try":
            return u.fin is not None and any(x is c for x in below(u.fin)) or any(any(x is c for x in below(k.body)) for k in u.catches)
        if u.k in ("Fun",):
            return False
    return False


def waits(f, x):
    """The part calls something that can be cancelled."""
    for c in below(x):
        if c.k != "Call":
            continue
        t = c.to
        if t is not None and getattr(t, "suspend", False):
            return True
        if name_of(c) in ("delay", "withContext", "await", "join", "receive", "withTimeout", "emit") and c.callee.startswith("kotlinx.coroutines"):
            return True
        if c.k == "Call" and c.callee.startswith("kotlinx.coroutines.flow") and name_of(c) in ("collect", "first", "collectLatest", "toList", "single"):
            return True
    return False


def in_coroutine(f):
    g = f
    while g is not None:
        if g.suspend or getattr(g.node, "suspend", False):
            return True
        c = taker(g)
        if c is not None and name_of(c) in ("launch", "async", "runBlocking", "withContext", "coroutineScope", "supervisorScope", "collect", "flow", "callbackFlow", "channelFlow"):
            return True
        if g.kind != "lambda":
            return False
        g = g.outer
    return False


def takes_cancel(f, t, c, what):
    """catch (e: Exception) around a call that waits: the order to stop is taken as an error."""
    if what in ("IllegalStateException",) or not waits(f, t.body) or not in_coroutine(f):
        return False
    for k in t.catches:
        if k is c:
            break
        if type_text(k.type).endswith("CancellationException"):
            return False
    body = "\n".join(f.unit.lines[c.line - 1:c.end])
    if re.search(r"CancellationException|ensureActive|coroutineContext\.|isActive|currentCoroutineContext", body):
        return False
    if any(x.k == "Throw" and plain(x.x).k == "Name" and plain(x.x).name == c.name for x in below(c.body)):
        return False
    loop = inside(t, "While", "For", "Do")
    if loop is not None and not c.body.ends:
        return True
    return not c.body.ends and (len(after(t)) > 0 or what == "Throwable") and any(waits(f, s) for s in after(t))


EMPTYISH = re.compile(r"^(null|false|-1|0|0\.0|0L|\"\"|emptyList\(\)|listOf\(\)|emptyMap\(\)|mapOf\(\)|emptySet\(\)|setOf\(\)|mutableListOf\(\)|arrayOf\(\)|ByteArray\(0\)|byteArrayOf\(\)|String\(\))$")


def lost_value(t, c, f):
    """The failure becomes an empty answer, and nothing else tells that it was one."""
    body = c.body.body
    if not body:
        return False
    last = plain(body[-1])
    rest = body[:-1]
    if any(not (s.k == "Call" and logs(s)) for s in rest):
        return False
    if last.k == "Return" and last.x is not None:
        got = plain(last.x)
    elif t.up is not None and t.up.k in ("Return", "Prop", "Assign") or t.up is not None and t.up.k == "Block" and t.up.body and t.up.body[-1] is t and not unused(t):
        got = last
    else:
        return False
    s = show(got).replace(" ", "")
    if s in ("null", "false") or not EMPTYISH.match(s):
        return False                            # null and false can at least be seen in the type
    ok = any(show(plain(x.x)).replace(" ", "") == s for x in below(t.body) if x.k == "Return" and x.x is not None)
    return not ok


def goes_on(t, f):
    """After the try the function uses what the try was to make."""
    made = {x.l.var for x in below(t.body) if x.k == "Assign" and x.l.k == "Name" and x.l.var is not None and x.l.var.kind == "local"}
    if not made:
        return False
    return any(names_in(s) & made for s in after(t))


def result(r, f, c, p):
    """runCatching: is the failure looked at, and does it take the order to stop?"""
    chain, x = [], c
    while x.up is not None and (x.up.k == "Sel" and x.up.x is x or x.up.k == "Call" and x.up.fn is x or x.up.k == "Paren"):
        x = x.up
        if x.k == "Sel":
            chain.append(x.name)
    l = lambdas(c)
    if l and waits(f, l[-1].body) and in_coroutine(f) and "onFailure" not in chain and not ({"getOrThrow", "exceptionOrNull"} & set(chain)):
        if not re.search(r"CancellationException|ensureActive", "\n".join(f.unit.lines[c.line - 1:getattr(x, "end", c.line) + 1])):
            hit(r, "EXC-04", c, f, "runCatching also takes CancellationException")
            return
    if not chain and unused(x) and l:
        done = [name_of(y) for y in below(l[-1].body) if y.k == "Call"]
        if len(l[-1].body.body) == 1 and done and done[0] in ("close", "cancel", "disconnect", "delete", "unregisterReceiver", "stop", "release", "shutdown", "join", "dismiss", "unbindService", "interrupt", "destroy"):
            return
        hit(r, "EXC-05", c, f, "nobody looks at the result")
    elif chain in (["onSuccess"], ["getOrNull"]) and unused(x):
        hit(r, "EXC-05", c, f, "only success is handled" if chain == ["onSuccess"] else "getOrNull, and nobody looks at it")


def endless(r, f, s):
    """while (true) { try { ... return } catch { } } without a pause."""
    if not (plain(s.cond).k == "Lit" and plain(s.cond).value is True or re.search(r"(?i)^(isActive|running|!stopped|!connected|!isInterrupted)", show(s.cond))):
        return
    for t in s.body.body:
        if t.k == "Try" and t.catches and any(x.k in ("Return",) or x.k == "Branch" and x.how == "break" for x in below(t.body, False)):
            for c in t.catches:
                if c.body.ends or type_text(c.type).endswith(("InterruptedException", "CancellationException")):
                    continue
                slow = [x for x in below(s.body) if x.k == "Call" and re.search(r"(?i)delay|sleep|await|wait|backoff|poll|take$|accept", name_of(x))]
                if not slow:
                    hit(r, "EXC-16", s, f)
                    return


def half_done(r, f):
    """running = true, then a call that can fail, and nobody sets it back."""
    if f.kind not in ("fun",) or f.body is None or getattr(f.node, "short", False):
        return
    body = f.body.body
    for i, s in enumerate(body[:-1]):
        if s.k == "Assign" and s.op == "=" and s.l.k == "Name" and s.l.var is not None and s.l.var.kind == "prop" and isinstance(value(s.r), bool) and re.search(r"(?i)^(is)?_?(running|started|busy|loading|connecting|sending|active|in_?progress|open(ed)?|locked)$", s.l.name):
            v, val = s.l.var, value(s.r)
            back = [q for q in body[i + 1:] if q.k == "Assign" and q.l.k == "Name" and q.l.var is v and value(q.r) is not None and value(q.r) != val]
            risky = [c for q in body[i + 1:i + 3] for c in below(q, False) if c.k == "Call" and re.match(r"(read|write|connect|open|send|load|download|execute|request|transceive)", name_of(c)) and not logs(c)]
            if val is True and risky and not any(q.k == "Try" for q in body) and not ends_way(f.body) and (back or q_uses(body[i + 1:i + 2], risky)):
                hit(r, "EXC-14", s, f, f"{s.l.name} stays {show(s.r)} when {name_of(risky[0])} fails", [s.l.name])
                return


def q_uses(stmts, risky):
    return bool(stmts) and any(x is risky[0] for x in below(stmts[0]))


# ---- numbers

def numeric(x):
    return x is not None and x.t is not None and (x.t.name in INT or x.t.name in FLOAT)


def used_after(c, f):
    """The folder or file is used right after it; when it is missing, that use throws."""
    if around(c, "also", "apply", "let") is not None:
        return True
    return any(q.k in ("Call", "Return") and q.line > c.line and (q.k == "Return" or re.search(r"(?i)write|stream|copy|file|create|open|save|extract|unzip|resolve|download", show(q))) for q in everything(outermost(f), "Call", "Return"))


def numbers(r, f, p):
    for c in nodes(f, "Call"):
        n, y = name_of(c), recv_of(c)
        if n in ("toLong", "toDouble", "toFloat", "toBigDecimal") and y is not None:
            z = plain(y)
            if z.k == "Binary" and z.op == "*" and tname(z) == "kotlin.Int" and n == "toLong":
                a, b = value(z.l), value(z.r)
                big = max((abs(v) for v in (a, b, *[value(q) for q in (z.l, z.r) if q.k == "Binary"]) if isinstance(v, int)), default=0)
                if not isinstance(value(z), int) and (big >= 1000 or a is None and b is None) or isinstance(value(z), int) and abs(value(z)) > 2 ** 31 - 1:
                    hit(r, "NUM-03", c, f, show(z))
            elif n != "toLong" and int_divided(z) and not of_a_picture(z):
                hit(r, "NUM-05", c, f, show(z))
        elif n == "toInt" and y is not None and tname(y) in FLOAT:
            z = plain(y)
            if z.k == "Binary" and z.op in "+-*/" and not re.search(r"(?i)density|width|height|(?<![a-z])[xy](?![a-z])|size|padding|px|dp|scale|progress|pixel|radius|offset|canvas|bitmap|alpha|color|random|index|position|percent|(?<![a-z])eta|played|days|hours|minutes|seconds|bytes", show(z) + " " + name_given(c) + " " + next((u.name or "" for u in ups(c) if u.k == "Prop"), "")) and re.search(r"(?i)temp|average|mean|round|sum|total|price|percent|setpoint|level|pressure|1\.8", show(z) + " " + name_given(c) + " " + f.name):
                hit(r, "NUM-12", c, f, show(z))
        elif c.callee == "java.math.BigDecimal.new" and c.args and tname(c.args[0].x) in FLOAT:
            hit(r, "NUM-14", c, f, "made from a Double")
        elif c.callee == "java.math.BigDecimal.divide" and len(c.args) == 1:
            hit(r, "NUM-14", c, f, "divide without a rule for rounding throws when the result has no end")
    for x in nodes(f, "Binary", "Infix"):
        if x.k == "Infix":
            a, b = plain(x.l), plain(x.r)
            if x.name in ("shl", "shr", "ushr") and tname(x.l) in INT:
                n, w = value(x.r), max(32, bits(x.l.t))
                if isinstance(n, int) and n >= w:
                    hit(r, "NUM-15", x, f, f"{show(x)} moves by {n} of {w} bits")
                if b.k == "Binary" and b.op in ("+", "-") and x.r.k != "Paren" and value(x.r) is None and isinstance(value(b.l), int):
                    hit(r, "NUM-10", x, f, f"calculated as {show(x.l)} {x.name} ({show(b)})")
            for side in (x.l, x.r):
                byte_used(r, f, x, side)
            continue
        op = x.op
        if op in ("==", "!="):
            for a, b in ((x.l, x.r), (x.r, x.l)):
                if re.search(r"\bNaN$", show(b)):
                    hit(r, "NUM-08", x, f, show(x))
                    break
            else:
                if (calculated(x.l) or calculated(x.r)) and tname(x.l) in FLOAT and tname(x.r) in FLOAT and not is_null(x.l) and not is_null(x.r) and value(x.l) is None and value(x.r) is None and not re.search(r"(?i)infinity|(min|max)_?value|(last|old|prev|current|new|saved)|zero|unspecified|same|equals|hash", show(x) + " " + f.name.replace("same", "") if f.name in ("equals", "hashCode") else show(x)):
                    if not (f.cls is not None and "data" in f.cls.mods and f.name == "equals") and not re.search(r"(?i)compose|\.ui\.|/ui/|view|canvas|draw", f.unit.package + f.unit.path):
                        hit(r, "NUM-06", x, f, show(x))
        elif op in ("===", "!=="):
            if tname(x.l) in NUMBER and tname(x.r) in NUMBER:
                hit(r, "NUM-19", x, f, show(x))
        elif op == "+" or op == "-":
            for a, b in ((x.l, x.r), (x.r, x.l)):
                pass
            byte_used(r, f, x, x.l)
            byte_used(r, f, x, x.r)
            if op == "-" and tname(x.l) in ("kotlin.UInt", "kotlin.ULong", "kotlin.UByte", "kotlin.UShort") and not compared_before(f, x):
                hit(r, "NUM-16", x, f, show(x))
        elif op in ("*",):
            byte_used(r, f, x, x.l)
            u = x.up
            while u is not None and u.k == "Paren":
                u = u.up
            if tname(x) == "kotlin.Int" and u is not None and (u.k == "Prop" and u.names is None and u.type is not None and type_text(u.type) == "Long"):
                hit(r, "NUM-03", x, f, show(x))
        elif op == "/":
            u = x.up
            if int_divided(x) and not of_a_picture(x) and u is not None and u.k == "Binary" and u.op in "+-*/" and (tname(u.l) in FLOAT or tname(u.r) in FLOAT):
                hit(r, "NUM-05", x, f, show(x))
        if op in ("<", ">=") and value(x.r) == 0 or op in (">", "<=") and value(x.l) == 0:
            y = plain(x.l if value(x.r) == 0 else x.r)
            if y.k == "Sel" and y.name in ("size", "length", "ordinal") or y.t is not None and y.t.name in ("kotlin.UInt", "kotlin.ULong", "kotlin.UByte", "kotlin.UShort"):
                hit(r, "NUM-17", x, f, show(x))
        if op == "%":
            a = plain(x.l)
            t = show(a)
            if "hashCode()" in t and not re.search(r"abs|and 0x7|floorMod|absoluteValue", t) or re.search(r"(?i)^(kotlin\.math\.|Math\.)?abs\(.*hashCode\(\)", t):
                u = x.up
                while u is not None and u.k == "Paren":
                    u = u.up
                if u is not None and (u.k == "Index" or u.k == "Call" or u.k == "Arg" or u.k == "Return"):
                    hit(r, "NUM-18", x, f, show(x))
    for d in nodes(f, "Prop"):
        money(r, f, d.name, d.type, getattr(d, "vars", {}).get(d.name), d, p)


MONEY = re.compile(r"(?i)^(price|amount|cost|total_?price|invoice\w*|balance|salary|fee|tariff_?price|money|total_?cost|net_?price|gross|tax_?amount)$|(Price|Cost|Balance|Invoice|Fee)$")


def money(r, f, name, typ, v, node, p):
    t = v.t.name if v is not None and v.t is not None else ""
    if name == "amount" and not re.search(r"(?i)price|currency|cents|invoice|payment|(?<![a-z])tax|billing|wallet|€|\\$\s?\d", f.unit.source):
        return                                      # an amount of insulin, water or salt
    if name and t in FLOAT and MONEY.search(name) and not re.search(r"(?i)compute|cpu|path|edge|step|gas|distance|heuristic", name):
        hit(r, "NUM-13", node, f, f"{name}: {t.rsplit('.', 1)[-1]}", [name], once="NUM-13")


def int_divided(z):
    """a / b with whole numbers, somewhere in a product."""
    z = plain(z)
    if z.k != "Binary":
        return False
    if z.op == "/":
        if tname(z.l) in INT and tname(z.r) in INT:
            a, b = value(z.l), value(z.r)
            return not (isinstance(a, int) and isinstance(b, int) and b and a % b == 0)
        return False
    return z.op in ("*", "+", "-") and (int_divided(z.l) or int_divided(z.r))


def made_safe(q):
    """The value was escaped before: val name = title.replace("<", "&lt;")."""
    q = plain(q)
    i = q.var.init if q.k == "Name" and q.var is not None and q.var.kind == "local" else q
    return i is not None and any(x.k == "Call" and (re.search(r"(?i)escape|encodeToString|toJson|quote", name_of(x)) or name_of(x) == "replace" and any(fixed_text(a.x) in ("&lt;", "&amp;", "&quot;", '\\"') for a in x.args)) for x in below(i))


def of_a_picture(z):
    """Rows, columns and halves of a screen are meant to be whole numbers."""
    for q in below(z):
        if q.k == "Binary" and q.op == "/":
            if re.search(r"(?i)width|height|(?<![a-z])(columns?|cols|rows?|stride|x|y|w|h)(?![a-z])|pixel|canvas|bitmap|radius|center|tile|cell", show(q)):
                return True
    return False


def byte_used(r, f, x, side):
    """bytes[1].toInt() beside another part of a number: the sign goes with it."""
    y = plain(side)
    if y.k == "Call" and name_of(y) in ("toInt", "toLong") and tname(recv_of(y)) == "kotlin.Byte":
        z = plain(recv_of(y))
        if x.k == "Infix" and x.name == "and":
            return
        u = x
        while u.up is not None and u.up.k in ("Paren",):
            u = u.up
        if u.up is not None and u.up.k == "Infix" and u.up.name == "and" and x.k == "Infix" and (x.name in ("shl", "shr") or x.name in ("xor", "or") and value(u.up.r if u.up.l is u else u.up.l) == 0xFF):
            return
        if u.up is not None and u.up.k == "Sel" and u.up.x is u and u.up.name == "toByte":
            return                                  # it becomes a byte again, and the sign falls off
        if x.k == "Infix" and x.name in ("shl", "or", "shr", "ushr", "xor") or x.k == "Binary" and (x.op in "+-*") and any(q.k == "Infix" and q.name == "shl" or q.k == "Binary" and q.op == "*" and value(q.r) == 256 for q in below(x)):
            if z.k in ("Index", "Name", "Call", "Sel") and not (x.k == "Infix" and x.name == "shl" and value(x.r) == 24) and not re.search(r"(?i)char|0x7f", show(x)):
                hit(r, "NUM-09", x, f, show(y), once=("NUM-09", x.line))


def compared_before(f, x):
    a, b = show(plain(x.l)), show(plain(x.r))
    for n in everything(outermost(f), "Binary"):
        if n.op in ("<", ">", "<=", ">=") and n.line <= x.line and {show(plain(n.l)), show(plain(n.r))} == {a, b}:
            return True
    return any(name_of(c) in ("coerceAtMost", "coerceAtLeast", "minOf", "maxOf") for c in below(x) if c.k == "Call") or isinstance(value(x.r), int) and value(x.r) <= 1


# ---- texts

def regex_of(x):
    """The pattern of a regular expression, when it is written there."""
    x = plain(x)
    if x is None:
        return None
    if x.k in ("Name", "Sel") and x.var is not None and x.var.init is not None and not x.var.mut:
        return regex_of(x.var.init)
    if x.k == "Call":
        n = name_of(x)
        if x.callee in ("kotlin.text.Regex.new", "java.util.regex.Pattern.compile") and x.args:
            v = value(x.args[0].x)
            return v if isinstance(v, str) else None
        if n in ("toRegex", "toPattern") and x.fn.k == "Sel":
            v = value(x.fn.x)
            return v if isinstance(v, str) else None
    return None


CHECKING = re.compile(r"(?i)^(is|has|valid|check|verify|allowed|matches|accept)|valid|allowed|safe|name$|tag|ip$|host")
PLACES = re.compile(r"%(?:\d+\$)?[-#+ 0,(]*\d*(?:\.\d+)?([a-zA-Z%])")


def texts(r, f, p):
    for c in nodes(f, "Call"):
        n, y, name = name_of(c), recv_of(c), c.callee
        if n in ("containsMatchIn", "find") and tname(y) == "kotlin.text.Regex":
            pat = regex_of(y)
            u = c.up
            asked = n == "containsMatchIn" or u is not None and u.k == "Binary" and is_null(u.r)
            if pat and asked and not pat.startswith("[^") and not (pat.startswith("^") and pat.endswith(("$", "\\z"))) and guard_use(c, f) and re.search(r"\[[^\]]*\][+*{]|\\[dw][+*{]", pat):
                hit(r, "STR-05", c, f, pat[:60])
        elif n == "find" and rtype(c) == "java.util.regex.Matcher" and guard_use(c, f):
            pat = matcher_pattern(y)
            if pat and re.search(r"(?i)valid|allow|accept|safe|permit|legal|whitelist", f.name + show(y)) and not pat.startswith("[^") and not (pat.startswith("^") and pat.endswith("$")):
                hit(r, "STR-05", c, f, pat[:60])
        elif name in ("kotlin.text.Regex.new", "java.util.regex.Pattern.compile") or n in ("toRegex", "toPattern") and name.startswith("kotlin.text"):
            again = in_loop(c) if value(c.args[0].x if c.args else y) is not None or (c.args or n in ("toRegex", "toPattern")) else None
            if again is not None and not any(uses_loop(x, again) for x in ([c.args[0].x] if c.args and n not in ("toRegex", "toPattern") else [y] if y is not None else [])):
                hit(r, "STR-08", c, f)
        elif name in ("kotlin.text.format", "java.lang.String.format") or n == "format" and tname(y) == "kotlin.String":
            formatted(r, f, c, n, y)
        elif name in ("java.lang.String.getBytes", "kotlin.String.getBytes") and not c.args:
            hit(r, "STR-09", c, f, "getBytes without a character set")
        elif name in ("java.io.InputStreamReader.new", "java.io.OutputStreamWriter.new", "java.util.Scanner.new", "java.io.PrintStream.new") and len(c.args) == 1 and not re.search(r"System\.`?(in|out)", show(c.args[0].x)) and old_java(p):
            hit(r, "STR-09", c, f, f"{n} without a character set")
        elif name in ("java.io.FileReader.new", "java.io.FileWriter.new") and len(c.args) <= 2 and not any("Charset" in show(a.x) for a in c.args) and old_java(p):
            hit(r, "STR-09", c, f, f"{n} without a character set")
        elif name == "kotlin.String.new" and c.args and tname(c.args[0].x) == "kotlin.ByteArray":
            t = show(c.args[0].x)
            if binary(c.args[0].x):
                hit(r, "STR-10", c, f, t)
        elif n in ("decodeToString", "toString") and tname(y) == "kotlin.ByteArray" and binary(y):
            hit(r, "STR-10", c, f, show(y))
        elif n in ("toInt", "toLong") and tname(y) == "kotlin.Char":
            digit(r, f, c, y)
        elif name in PURE and unused(c):
            hit(r, "STR-15", c, f, f"{show(c.fn)}()")
    for s in nodes(f, "Assign"):
        if s.op == "+=" and tname(s.l) == "kotlin.String" and s.l.k == "Name" and s.l.var is not None and s.l.var.kind == "local":
            lo = in_loop(s)
            if lo is not None and lo.k in ("For", "While", "Do", "Call") and declared_outside(s.l.var, lo) and not small_loop(lo):
                hit(r, "STR-11", s, f, s.l.name, once=("STR-11", f.scope, s.l.name))
    for x in nodes(f, "Sel"):
        if x.name == "code" and tname(x.x) == "kotlin.Char" and x.up is not None and x.up.k != "Call":
            digit(r, f, x, x.x)
    for s in nodes(f, "Str"):
        for i, q in enumerate(s.parts[:-1]):
            nxt = s.parts[i + 1]
            if q.k == "Name" and nxt.k == "Lit" and nxt.kind == "str" and s.text[(q.pos - s.pos) - 1:q.pos - s.pos] == "$" and q.t is not None:
                m = re.match(r"\.([a-zA-Z]\w*)", nxt.value)
                c = p.classes.get(q.t.name)
                if m and c is not None and (m.group(1) in getattr(c, "members", {}) or m.group(1) in getattr(c, "funs", {})):
                    hit(r, "STR-16", s, f, f"${q.name}{m.group(0)}")
    for x in nodes(f, "Lit"):
        if x.kind == "str" and re.search(r"(?<![$\w{\"])\{(\w+)\}(?!\})", x.value or "") and not logs_or_template(x):
            m = re.search(r"\{([a-z]\w*)\}", x.value)
            if m and any(v.name == m.group(1) for g in chain(f) for v in g.vars) and not re.search(r"[/<=]|MessageFormat|%", x.value):
                hit(r, "STR-16", x, f, m.group(0))


def chain(f):
    while f is not None:
        yield f
        f = f.outer


def old_java(p):
    """Before Java 18 the character set of the machine was the default."""
    return not p.settings.get("android") and p.settings.get("jvm", 8) < 18


def matcher_pattern(y):
    y = plain(y)
    if y is not None and y.k == "Name" and y.var is not None and y.var.init is not None:
        y = plain(y.var.init)
    if y is not None and y.k == "Call" and name_of(y) == "matcher":
        return regex_of(recv_of(y))
    return None


def around_of(f, c):
    s = statement(c)[0]
    return f.unit.source[s.pos:s.stop] if s is not None else "\n".join(f.unit.lines[c.line - 1:c.line + 4])


def guard_use(c, f):
    """The answer decides whether something is allowed."""
    if CHECKING.search(f.name) and tname_of_ret(f) == "kotlin.Boolean":
        return True
    for u in ups(c):
        if u.k == "If":
            return any(x is c for x in below(u.cond)) and (u.then.ends or any(x.k == "Throw" for x in below(u.then)))
        if u.k == "Call" and name_of(u) in ("require", "check"):
            return True
        if u.k in ("Block", "Lambda"):
            return False
    return False


def tname_of_ret(f):
    t = getattr(f, "ret_t", None)
    return t.name if t is not None else ""


def uses_loop(x, loop):
    vs = {n.var for n in getattr(loop, "names", [])} if loop.k == "For" else set()
    if loop.k == "Call":
        for l in lambdas(loop):
            vs |= {q.var for q in l.params if q.var is not None} | ({l.func.it} if getattr(l.func, "it", None) is not None else set())
    if loop.k in ("While", "Do"):
        return bool({q.var for q in below(x) if q.k == "Name" and q.var is not None and q.var.mut})
    return bool(names_in(x) & vs) or any(q.k == "Name" and q.var is not None and q.var.kind == "local" and q.var.node.line >= loop.line for q in below(x))


def declared_outside(v, loop):
    return v.line < loop.line


def small_loop(lo):
    """for (i in 0..5)"""
    if lo.k == "For":
        x = plain(lo.x)
        if x.k in ("Binary", "Infix"):
            a, b = value(x.l), value(x.r)
            return isinstance(a, int) and isinstance(b, int) and abs(b - a) <= 64
    if lo.k == "Call" and name_of(lo) == "repeat" and lo.args:
        n = value(lo.args[0].x)
        return isinstance(n, int) and n <= 64
    return False


BINARY = re.compile(r"(?i)(secret|key|hash|digest|signature|cipher|encrypted|salt|(?<![a-z])iv|(?<![a-z])mac|nonce|hmac|random)(_?bytes)?$")


def binary(x):
    """Bytes that are no text."""
    y = plain(x)
    if y.k in ("Name", "Sel") and BINARY.search(y.name):
        return True
    while y is not None and y.k == "Call":
        if y.callee in ("java.security.MessageDigest.digest", "javax.crypto.Mac.doFinal", "java.security.Signature.sign", "java.security.Key.getEncoded") or y.callee == "javax.crypto.Cipher.doFinal" and encrypts(y):
            return True
        return False
    if y is not None and y.k in ("Name",) and y.var is not None and y.var.init is not None:
        z = plain(y.var.init)
        return z.k == "Call" and binary(z)
    return False


def encrypts(c):
    return re.search(r"ENCRYPT_MODE", "\n".join(c.home.unit.lines[max(0, c.line - 12):c.line])) is not None


def digit(r, f, c, y):
    """'7'.code is 55."""
    u = c.up
    while u is not None and u.k == "Paren":
        u = u.up
    if u is not None and u.k == "Binary" and u.op == "-" and show(plain(u.r)) in ("'0'.code", "48", "'0'", "'0'.toInt()", "'A'.code", "'a'.code"):
        return
    place = name_given(c) or (f.name if u is not None and u.k in ("Return", "Block") else "")
    if re.search(r"(?i)digit|number|count|value|index|position|day|month|year|channel|unit|address|slot", place) and not re.search(r"(?i)code|byte|hash|ascii|char", place):
        hit(r, "STR-14", c, f, show(c))


PURE = {f"kotlin.text.{n}" for n in "trim trimStart trimEnd replace replaceFirst removePrefix removeSuffix lowercase uppercase substring padStart padEnd plus reversed trimIndent substringAfter substringBefore take drop".split()} | \
       {f"java.time.{t}.{n}" for t in ("Instant", "LocalDate", "LocalDateTime", "ZonedDateTime", "OffsetDateTime", "Duration", "LocalTime") for n in "plus minus plusSeconds plusMinutes plusHours plusDays plusMonths plusYears minusSeconds minusMinutes minusHours minusDays minusMonths withHour withMinute withSecond withDayOfMonth truncatedTo atZone".split()} | \
       {f"java.math.BigDecimal.{n}" for n in "add subtract multiply divide setScale negate".split()} | {"kotlin.String.plus", "kotlin.ranges.coerceIn", "kotlin.ranges.coerceAtMost", "kotlin.ranges.coerceAtLeast"}


def logs_or_template(x):
    return any(u.k in ("Call", "Anno") and (u.k == "Anno" or logs(u) or re.search(r"(?i)path|url|get|post|route|format|replace|template", name_of(u))) for u in ups(x))


MACHINE = re.compile(r"(?i)json|csv|xml|url|uri|sql|payload|(?<![a-z])wire|protocol|frame|command|header|topic|query|serialize|key|toByteArray|send|write|publish|request|encode|nmea|file")


def formatted(r, f, c, n, y):
    """String.format and "...".format(...)."""
    static = c.fn.k == "Sel" and getattr(c.fn.x, "names", None) is not None
    args = [a.x for a in c.args]
    if not static:
        fmt = y
        loc = args[0] if args and re.search(r"Locale", tname(args[0]) + show(args[0])) else None
        vals = args[1:] if loc is not None else args
    else:
        loc = args[0] if args and (tname(args[0]) == "java.util.Locale" or "Locale" in show(args[0])) else None
        rest = args[1:] if loc is not None else args
        fmt, vals = (rest[0], rest[1:]) if rest else (None, [])
    if fmt is None:
        return
    t = value(fmt)
    if isinstance(t, str):
        kinds = [k for k in PLACES.findall(t) if k not in "%n"]
        spread = any(a.spread for a in c.args)
        if not re.search(r"%\d+\$", t) and not spread and len(vals) < len(kinds):
            hit(r, "STR-12", c, f, f"{len(kinds)} places, {len(vals)} values")
            return
        if not spread and not re.search(r"%\d+\$|%[-#+ 0,(\d.]*\*", t):
            for k, v in zip(kinds, vals):
                tv = tname(v)
                if k in "dxXo" and (tv in FLOAT or tv == "kotlin.String") or k in "feEgG" and (tv in INT or tv == "kotlin.String"):
                    hit(r, "STR-12", c, f, f"%{k} with {show(v)}")
                    return
        if loc is None and re.search(r"%[-+ 0,(\d.]*[dfeEgG]", t):
            around = " ".join([f.name, name_given(c), *[name_of(u) for u in ups(c) if u.k == "Call"][:3]])
            if MACHINE.search(around) or re.search(r"[{\"]\w+\"?:|;%|,%|^\$", t):
                hit(r, "STR-04", c, f, t[:50])


# ---- times

SECONDS = re.compile(r"(?i)(sec(ond)?s?|(?<![a-z])s)$")
MILLIS = re.compile(r"(?i)(ms|milli(s|seconds?)?)$")


def times(r, f, p):
    for x in nodes(f, "Binary"):
        if x.op == "-" and x.t is not None and x.t.name in ("kotlin.Long",):
            for a, b in ((x.l, x.r),):
                if wall(a) and (wall(b) or stored_time(b)):
                    cmp = x.up
                    while cmp is not None and cmp.k in ("Paren",):
                        cmp = cmp.up
                    if not shown_time(x, f):
                        hit(r, "TIM-01", x, f, show(x))
        elif x.op in ("<", ">", "<=", ">=") and (wall(x.l) or wall(x.r)):
            o = plain(x.r if wall(x.l) else x.l)
            if o.k == "Name" and o.var is not None and o.var.init is not None and wall_sum(o.var.init):
                hit(r, "TIM-01", x, f, show(x))
        if x.op in ("*",) and (value(x.r) in (24, 86400, 86400000) or value(x.l) in (24, 86400, 86400000)):
            pass
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if name in ("kotlinx.coroutines.delay", "java.lang.Thread.sleep", "kotlinx.coroutines.withTimeout", "kotlinx.coroutines.withTimeoutOrNull", "java.net.Socket.setSoTimeout", "android.os.Handler.postDelayed", "android.os.SystemClock.sleep") and c.args:
            a = c.args[1].x if n == "postDelayed" and len(c.args) > 1 else c.args[0].x
            y = plain(a)
            t = show(y)
            if y.k in ("Name", "Sel") and tname(y) in ("kotlin.Long", "kotlin.Int") and SECONDS.search(y.name) and not MILLIS.search(y.name):
                hit(r, "TIM-02", c, f, f"{t} is taken as milliseconds")
        elif re.search(r"\.(setTimeInMillis)$|java\.util\.Date\.new$|java\.time\.Instant\.ofEpochMilli$", name) and c.args:
            y = plain(c.args[0].x)
            if y.k in ("Name", "Sel") and re.search(r"(?i)(epoch|unix|time|stamp)_?sec(ond)?s?$|unix_?time$", y.name):
                hit(r, "TIM-02", c, f, f"{show(y)} is taken as milliseconds")
        elif name in ("java.time.LocalDateTime.now", "java.time.LocalTime.now") and not c.args and leaves_device(c, f) and not re.search(r"(?i)^(name|file_?name|title|label|tab|log\w*)$", name_given(c) or next((u.name for u in ups(c) if u.k == "Prop" and u.names is None), "") or next((u.l.name for u in ups(c) if u.k == "Assign" and u.l.k in ("Name", "Sel")), "")):
            hit(r, "TIM-03", c, f, "a time without its zone")
        elif name in ("java.text.SimpleDateFormat.new", "java.time.format.DateTimeFormatter.ofPattern") and c.args:
            t = value(c.args[0].x)
            if isinstance(t, str):
                q = re.sub(r"'[^']*'", "", t)
                bad = "Y" in q and "ww" not in q and "YYYY is the year of the week" or re.search(r"hh|(?<!h)h(?!h)", q) and not re.search(r"a|B", q) and "hh counts only to 12" or re.search(r"DD", q) and "DD is the day of the year" or re.search(r"([hH]{2}|kk):?MM", q) and "MM is the month" or re.search(r"yyyy-mm-dd", q) and "mm is the minute"
                if bad:
                    hit(r, "TIM-04", c, f, f"{t}: {bad}")
                    continue
                if len(c.args) == 1 and re.search(r"MMM|EEE|a", q) and not shown_only(f) and not re.search(r"withLocale", around_of(f, c)):
                    hit(r, "TIM-07", c, f, t)
        elif name == "java.time.Duration.ofHours" and c.args and value(c.args[0].x) == 24 or name in ("java.time.Instant.plusSeconds", "java.time.Instant.minusSeconds") and c.args and value(c.args[0].x) == 86400:
            if any(u.k == "Call" and re.match(r"(plus|minus|add)", name_of(u)) for u in [c, *list(ups(c))[:3]]):
                hit(r, "TIM-06", c, f, show(c))
        elif name in ("java.util.Calendar.add",) and len(c.args) == 2 and value(c.args[1].x) == 24 and "HOUR" in show(c.args[0].x):
            hit(r, "TIM-06", c, f, show(c))
    c = f.cls
    if f.kind == "prop" and f.prop_node is not None if hasattr(f, "prop_node") else f.kind == "prop":
        d = getattr(f, "prop", None)
        if d is not None and d.init is not None and (c is None or c.kind in ("companion", "object")):
            y = plain(d.init)
            if y.k == "Call" and y.callee in ("java.text.SimpleDateFormat.new", "java.text.DecimalFormat.new", "java.util.Calendar.getInstance", "java.text.NumberFormat.getInstance"):
                hit(r, "TIM-05", d, f, name_of(y), [d.name])


def wall(x):
    x = plain(x)
    return x is not None and x.k == "Call" and x.callee in ("java.lang.System.currentTimeMillis",)


def wall_sum(x):
    return any(wall(y) for y in below(x)) and plain(x).k == "Binary"


def stored_time(x):
    x = plain(x)
    if x.k not in ("Name", "Sel"):
        return False
    v = x.var
    if v is None:
        return False
    if v.init is not None and wall(v.init):
        return True
    return any(w.k == "Assign" and wall(w.r) for w in v.writes) and not re.search(r"(?i)stored|saved|file|modified|created|published|issued", v.name)


def shown_time(x, f):
    return any(u.k == "Call" and logs(u) or u.k == "Str" for u in ups(x)) or re.search(r"(?i)age|ago|elapsed_?text|label", f.name) is not None or any(u.k == "Prop" and re.search(r"(?i)duration|took|elapsed", u.name or "") and all(logged(z) for z in next(iter(u.vars.values())).reads) for u in ups(x))


def shown_only(f):
    return re.search(r"(?i)(^|[./])(ui|view|screen|compose|widget)", f.unit.package + "/" + f.unit.path) is not None and not MACHINE.search(f.name)


def leaves_device(c, f):
    """The time is made into a text or stored."""
    for u in ups(c):
        if u.k == "Call" and name_of(u) == "toString" or u.k == "Str":
            return not any(u2.k == "Call" and logs(u2) for u2 in ups(u))
        if u.k == "Call" and re.search(r"(?i)insert|save|send|publish|post|put|write|encode", name_of(u)):
            return True
        if u.k == "Arg" and re.search(r"(?i)time_?stamp|created|updated|sent|recorded", u.name or ""):
            return True
        if u.k in ("Block", "Lambda"):
            return False
    return False


# ---- lists

NEW_LIST = {f"kotlin.collections.{n}" for n in "map filter filterNot filterNotNull sorted sortedBy sortedByDescending sortedDescending sortedWith plus minus reversed distinct distinctBy take drop takeLast dropLast flatten flatMap mapNotNull associate associateBy associateWith groupBy partition zip toList toSet toMutableList shuffled chunked union intersect subtract mapIndexed mapValues filterKeys filterValues".split()}
LAZY = re.compile(r"^kotlin\.sequences\.(map|filter|filterNot|mapNotNull|flatMap|onEach|onEachIndexed|sortedBy|distinct|take|drop|mapIndexed)$|^kotlin\.collections\.asSequence$")


def lists(r, f, p):
    for c in nodes(f, "Call"):
        n, y, name = name_of(c), recv_of(c), c.callee
        if name in NEW_LIST and unused(c) and y is not None and n not in ("toList", "toSet") and c.up is not None and c.up.k == "Block" and not (c.up.body[-1] is c and f.kind in ("lambda", "prop")):
            if n in ("map", "mapIndexed", "mapNotNull", "flatMap") and lambdas(c) and any(q.k in ("Call", "Assign") for q in lambdas(c)[0].body.body):
                continue                                    # works like forEach: only not pretty
            hit(r, "COL-07", c, f, f"{n} gives a new list")
        elif LAZY.match(name) and unused(c):
            hit(r, "COL-08", c, f, f"{n} of a sequence waits for a last step")
        elif re.match(r"(remove|add|put|removeAt|addAll|removeAll|clear)$", n) and y is not None:
            z = plain(y)
            for u in ups(c):
                if u.k == "For":
                    x = plain(u.x)
                    if x.k == "Sel" and x.name in ("keys", "values", "entries", "indices"):
                        x = plain(x.x) if x.name != "indices" else x
                    if show(x) == show(z) and not always_leaves(c, u):
                        hit(r, "COL-05", c, f, show(z), [show(z)])
                    break
                if u.k == "Lambda":
                    t = getattr(u.func, "taker", None)
                    if t is not None and name_of(t) in ("forEach", "forEachIndexed") and recv_of(t) is not None and show(plain(recv_of(t))) == show(z) and not always_leaves(c, u):
                        hit(r, "COL-05", c, f, show(z), [show(z)])
                    if t is None or name_of(t) not in ("let", "run", "also", "apply"):
                        break
                if u.k in ("Fun",):
                    break
        elif n == "zip" and name.startswith("kotlin.collections.zip") and len(c.args) >= 1:
            a, b = show(plain(y)), show(plain(c.args[0].x))
            src = text(outermost(f))
            if plain(y).k in ("Name", "Sel") and plain(c.args[0].x).k in ("Name", "Sel") and not re.search(re.escape(a) + r"\.size\b[^\n]*" + re.escape(b) + r"|" + re.escape(b) + r"\.size\b[^\n]*" + re.escape(a), src) and a.split(".")[0] != b.split(".")[0] and not made_from(plain(y), b) and not made_from(plain(c.args[0].x), a):
                hit(r, "COL-11", c, f, f"{a} and {b}")
        elif n in ("associateBy",) and lambdas(c) and name.startswith("kotlin."):
            b = lambdas(c)[0].body.body
            t = show(b[-1]) if b else ""
            if not re.search(r"(?i)\bid\b|\w(Id|ID|Uuid|Key|Address|Mac|Code|Uri|Path)\b|::|uuid|key$|class|index|ordinal|hash", t) and re.search(r"(?i)name|title|label|tag|unit|location", t):
                hit(r, "COL-12", c, f, t)
        elif n in ("contains", "indexOf", "remove") and c.args and y is not None and n == "contains":
            s = p.as_a(y.t, "kotlin.collections.Collection") if y.t is not None else None
            a = c.args[0].x.t
            wide = c.targs or plain(y).k == "As"
            if s is not None and s.args and s.args[0] is not None and a is not None and a.name[0] != "#":
                e = s.args[0]
                if plain(y).k == "As" and plain(plain(y).x).t is not None and p.as_a(plain(plain(y).x).t, "kotlin.collections.Collection") is not None:
                    e = (p.as_a(plain(plain(y).x).t, "kotlin.collections.Collection").args or [None])[0]
                simple = RANK.keys() | {"kotlin.String", "kotlin.Char", "kotlin.Boolean"}
                if e is not None and e.name in simple and a.name in simple and e.name != a.name and (wide or n == "contains") and not a.null:
                    hit(r, "COL-14", c, f, f"a list of {e.short} never holds a {a.short}")
            lo = in_loop(c)
            if s is not None and (n == "contains") and lo is not None and lo.k in ("For", "While") and y.k in ("Name", "Sel") and p.is_a(y.t, "kotlin.collections.List") and y.var is not None and y.var.line < lo.line and not small_loop(lo) and not short_list(y) and f.kind != "script":
                hit(r, "COL-16", c, f, show(c))
        elif name in ("kotlin.collections.last", "kotlin.collections.first", "kotlin.collections.single", "kotlin.collections.max", "kotlin.collections.min", "kotlin.collections.maxBy", "kotlin.collections.minBy", "kotlin.collections.average", "kotlin.collections.reduce", "kotlin.collections.maxOf", "kotlin.collections.minOf", "kotlin.collections.random") and y is not None:
            z = plain(y)
            if not lambdas(c) or n not in ("first", "last", "single"):
                if z.k in ("Name", "Sel") and may_be_empty(z, n) and not known_filled(f, c, z, n):
                    hit(r, "COL-02", c, f, show(c.fn) + "()", [show(z)], once=("COL-02", f.scope, show(z)))
    for s in nodes(f, "For"):
        x = plain(s.x)
        if x.k in ("Binary",) and x.op == "..":
            b = plain(x.r)
            if b.k == "Sel" and b.name in ("size", "length") and value(x.l) == 0 or b.k == "Call" and name_of(b) in ("count", "length") and not b.args and value(x.l) == 0:
                i = s.names[0].var
                if any(q.k == "Index" and any(plain(j).k == "Name" and plain(j).var is i for j in q.idx) or q.k == "Call" and name_of(q) in ("get", "elementAt") and q.args and plain(q.args[0].x).k == "Name" and plain(q.args[0].x).var is i for q in below(s.body)):
                    hit(r, "COL-03", s, f, show(x))
            a, e = value(x.l), value(x.r)
            if isinstance(a, int) and isinstance(e, int) and a > e or b.k == "Lit" and value(b) == 0 and plain(x.l).k in ("Sel", "Name", "Binary") and re.search(r"(size|length|lastIndex|count)", show(x.l)):
                hit(r, "COL-04", s, f, show(x))
    for x in nodes(f, "Binary"):
        if x.op in ("==", "!=") and (tname(x.l) in ARRAYS or tname(x.l) == "kotlin.Array") and (tname(x.r) in ARRAYS or tname(x.r) == "kotlin.Array"):
            hit(r, "COL-13", x, f, show(x))


def short_list(y):
    v = y.var
    i = plain(v.init) if v is not None and v.init is not None else None
    return i is not None and i.k == "Call" and name_of(i) in ("listOf", "setOf") and len(i.args) <= 20


def always_leaves(c, u):
    """After the change the loop is left at once."""
    s, body = statement(c)
    i = next((i for i, x in enumerate(body) if x is s), len(body))
    return any(x.k == "Return" or x.k == "Branch" and x.how == "break" for x in body[i + 1:i + 3])


DATA = re.compile(r"(?i)(readings?|samples|values|measure(ment)?s|results?|rows|records|events|history|devices|responses|answers|points|matches|found|filtered|alarms|telemetry|data|temperatures|levels|files|lines)$")


def may_be_empty(z, n):
    """A list that was looked for or filtered, or data that others deliver. A list that the program itself made is not meant."""
    i = plain(z.var.init) if z.var is not None and z.var.init is not None else None
    if i is not None and i.k == "Call":
        return name_of(i) in ("filter", "filterNot", "filterNotNull", "filterIsInstance", "mapNotNull", "listFiles", "query", "findAll", "takeWhile", "dropWhile", "drop", "minus", "intersect", "subtract", "orEmpty") or re.match(r"(?i)(find|search|query|select|load|fetch|read|get)\w*(s|List|All|By\w+)$", name_of(i)) is not None
    return DATA.search(z.name or "") is not None and (z.var is None or z.var.kind in ("param", "local") or n in ("average", "max", "min", "maxOf", "minOf", "maxBy", "minBy", "reduce"))


def known_filled(f, c, z, n):
    """The list was asked before, or it is written out with entries."""
    t = show(z)
    src = "\n".join(f.unit.lines[max(0, outermost(f).line - 1):c.line])
    if re.search(r"(!\s*" + re.escape(t) + r"\??\.(isEmpty|isNullOrEmpty)\(\)|" + re.escape(t) + r"\??\.(isEmpty\(\)|isNullOrEmpty\(\)|isNotEmpty\(\)|size\b|any\(|count\b|add\())", src):
        return True
    v = z.var if z.k in ("Name", "Sel") else None
    i = plain(v.init) if v is not None and v.init is not None and not v.mut else None
    if i is not None and i.k == "Call" and (name_of(i) in ("listOf", "arrayOf", "mutableListOf", "setOf") and i.args or name_of(i) in ("split", "lines", "groupBy", "chunked", "toList", "entries", "values") and name_of(i) in ("split", "lines")):
        return True
    if z.t is not None and (z.t.name.startswith("kotlinx.coroutines") or z.t.name.startswith("kotlin.enums") or not z.t.name.startswith(("kotlin.collections", "java.util", "kotlin.Array"))):
        return True
    if any(u.k == "Try" for u in ups(c)):
        return True
    return v is not None and v.kind == "prop" and v.mut is False and v.cls is not None and any(name_of(q) == "require" and v.name in show(q.args[0].x) for g in v.cls.funcs if g.kind == "init" for q in nodes(g, "Call") if q.args)


# ---- control flow

def outside_like(x):
    """A text or number that comes from people, files or devices: its possible values are not known to the compiler."""
    return tname(x) in ("kotlin.String", "kotlin.Int", "kotlin.Byte", "kotlin.Short", "kotlin.Char", "kotlin.Long", "kotlin.UByte")


def control(r, f, p):
    for w in nodes(f, "When"):
        when(r, f, w, p)
    for i in nodes(f, "If"):
        same_ways(r, f, i)
    for l in nodes(f, "While"):
        never_ends(r, f, l)
    for x in nodes(f, "Lambda"):
        u = x.up
        if u is not None and u.k == "Block" and (u.body[-1] is not x or statement_of_unit(u)) and not (u.up is not None and u.up.k == "Block"):
            hit(r, "CTL-03", x, f, "the { ... } is made, but not run")
    if f.kind == "fun" and getattr(f.node, "short", False) and f.node.ret is None and f.body.body[0].x.k == "Lambda" and not f.body.body[0].x.params:
        hit(r, "CTL-03", f.node, f, "= { ... } gives back a function; nothing runs", [f.name])
    for x in nodes(f, "Return"):
        if f.kind == "lambda" and not x.label and not getattr(x, "made", False):
            c = taker(f)
            if c is not None and name_of(c) in ("forEach", "forEachIndexed", "onEach") and isinstance(value(x.x) if x.x is not None else None, bool):
                g = f.outer
                while g is not None and g.kind == "lambda":
                    g = g.outer
                val = value(x.x)
                rest = after_all(c)
                other = [q for q in rest if q.k == "Return" and q.x is not None and value(q.x) is not None]
                cond = inside(x, "If")
                if other and value(other[-1].x) != val and cond is not None and plain(cond.cond).k == "Binary" and plain(cond.cond).op == "!=" and len(cond.then.body) == 1 and re.match(r"(?i)(search|find|has|contains|exists|is_?known)", g.name if g is not None else ""):
                    hit(r, "CTL-04", x, f, "the first entry that differs ends the whole search")
        elif f.kind == "lambda" and x.label and taker(f) is not None and name_of(taker(f)) in ("forEach", "forEachIndexed") and x.label == name_of(taker(f)) and re.search(r"(?i)//.*\b(stop|abort|leave|exit)\b", f.unit.lines[x.line - 1] if x.line <= len(f.unit.lines) else ""):
            hit(r, "CTL-04", x, f, "return@forEach only goes to the next entry")
    for x in nodes(f, "Binary"):
        if x.op == "?:":
            l = plain(x.l)
            if l.k == "Call" and name_of(l) == "let" and l.fn.k == "Sel" and l.fn.safe and lambdas(l):
                b = lambdas(l)[0].body.body
                last = plain(b[-1]) if b else None
                t = last.t if last is not None else None
                if t is not None and t.null == "?" and unused(x) and last.k == "Call" and not (x.r.t is NOTHING):
                    hit(r, "CTL-05", x, f, f"{show(last)} can give null, and then both parts run")
            if l.k == "Call" and name_of(l) in ("takeIf", "takeUnless") and lambdas(l):
                b = lambdas(l)[0].body.body
                q = plain(b[0]) if len(b) == 1 else None
                says = " ".join(y.value for y in below(x.r) if y.k == "Lit" and isinstance(y.value, str))
                if q is not None and q.k == "Binary" and q.op in (">", "<", ">=", "<=") and re.search(r"(?i)too (high|hot|large|fast)|above", says) and (q.op[0] == ">") == (name_of(l) == "takeIf"):
                    hit(r, "CTL-13", x, f, show(q))
        elif x.op == "||":
            a, b = plain(x.l), plain(x.r)
            if a.k == b.k == "Binary" and a.op == b.op == "!=" and show(a.l) == show(b.l) and show(a.r) != show(b.r) and (value(a.r) is not None or const_name(a.r)) and (value(b.r) is not None or const_name(b.r)) and not is_null(a.r) and not is_null(b.r):
                hit(r, "CTL-12", x, f, f"{show(x)} is always true")
        elif x.op == "&&":
            a, b = plain(x.l), plain(x.r)
            if a.k == b.k == "Binary" and a.op == b.op == "==" and show(a.l) == show(b.l) and show(a.r) != show(b.r) and (value(a.r) is not None or const_name(a.r)) and (value(b.r) is not None or const_name(b.r)):
                hit(r, "CTL-12", x, f, f"{show(x)} is never true")
    for x in nodes(f, "Infix"):
        if x.name in ("and", "or") and tname(x.l) == "kotlin.Boolean" and tname(x.r) == "kotlin.Boolean":
            v, _ = null_test(plain(x.l))
            if v is not None and any(q.k in ("Sure",) or q.k == "Sel" and show(q.x) == show(v) for q in below(x.r)):
                hit(r, "CTL-10", x, f, show(x))
    for b in nodes(f, "Block"):
        for i, s in enumerate(b.body[:-1]):
            if s.k in ("Return", "Throw", "Branch") and not getattr(s, "made", False) or s.k == "Call" and s.t is NOTHING and s.callee in ("kotlin.error", "kotlin.system.exitProcess"):
                nxt = b.body[i + 1]
                if nxt.k not in ("Fun", "Class"):
                    hit(r, "CTL-11", nxt, f, f"stands behind {s.k.lower() if s.k != 'Call' else name_of(s)}")
                break
    if f.kind in ("fun", "local"):
        for c in everything(f, "Call"):
            if c.to is f and same_call(f, c, p) and not guarded_depth(f, c):
                if every_way(f, c):
                    hit(r, "CTL-08", c, f, f"{f.name} calls itself without an end")
                    break
    scope(r, f, p)


def const_name(x):
    x = plain(x)
    return x.k == "Sel" and (x.t is not None and x.name[:1].isupper()) or x.k == "Name" and x.name.isupper() and len(x.name) > 1


def after_all(c):
    out = []
    n = c
    for _ in range(3):
        s, body = statement(n)
        if s is None:
            break
        out += after(n)
        n = s.up if s is not None else None
        if n is None or n.up is None or n.up.k in ("Fun", "Lambda"):
            break
    return out


def statement_of_unit(b):
    """The last value of the block is not used by anybody."""
    w = b.up
    if w is None or w.k != "Lambda":
        return w is not None and (w.k in ("For", "While", "Do") or w.k == "Fun" and not getattr(w, "short", False))
    t = getattr(w.func, "want", None)
    return t is not None and t.ret is not None and t.ret.name == "kotlin.Unit"


def every_way(f, c):
    """The call is reached on every way through the function."""
    n = c
    while n is not None and n is not f.node:
        u = getattr(n, "up", None)
        if u is None:
            return False
        if u.k in ("If", "When", "Case", "Lambda", "For", "While", "Try", "Catch") and not (u.k == "If" and any(x is c for x in below(u.cond))) and not (u.k == "When" and u.subject is not None and any(x is c for x in below(u.subject))):
            return False
        if u.k == "Binary" and u.op in ("?:", "&&", "||") and u.r is n:
            return False
        if u.k == "Sel" and u.safe or u.k == "Call" and u.fn.k == "Sel" and u.fn.safe and n is not u.fn:
            return False
        n = u
    s = statement(c)[0]
    return not any(x.k in ("Return", "Throw") or x.k == "Binary" and x.op == "?:" and x.r.t is NOTHING for q in f.body.body if q.line < (s.line if s is not None else 0) for x in below(q, False)) and not getattr(f.node, "tailrec", False)


def calculated(x):
    """A decimal number that comes out of a calculation, so its last digits can differ."""
    x = plain(x)
    if x.k == "Name" and x.var is not None and x.var.kind == "local" and x.var.init is not None:
        x = plain(x.var.init)
    return any(q.k == "Binary" and q.op in ("+", "-", "*", "/") for q in below(x)) or x.k == "Call" and re.search(r"(?i)sum|average|sqrt|pow|sin|cos|calc|interpol|convert|scale|div", name_of(x)) is not None


def same_call(f, c, p):
    """Is it really this function? Several with the same name, another receiver or a class with this name can be meant."""
    y = recv_of(c)
    if y is not None and plain(y).k not in ("This",) and f.recv_type is None or y is not None and plain(y).k == "Name" and plain(y).var is not None and plain(y).var.kind == "prop":
        return False
    others = {g for g in p.funcs.get((f.unit.package + "." if f.unit.package else "") + f.name, ()) if g is not f} | {g for g in (f.cls.funcs if f.cls is not None else ()) if g is not f and g.name == f.name}
    need = sum(q.default is None and not getattr(q, "vararg", False) for q in f.params)
    if others or not need <= len(c.args) <= (99 if any(getattr(q, "vararg", False) for q in f.params) else len(f.params)) or any(k.rsplit(".", 1)[-1] == f.name for k in p.classes) or "override" in f.mods or f.recv_type is not None and y is None and not c.args:
        return False
    for a, q in zip(c.args, f.params):              # path(ID to value) is another path than path(value: String)
        t, want = getattr(a.x, "t", None), q.var.t if q.var is not None else None
        if a.x.k in ("Lambda", "FunLit"):
            if f.name == "invoke" or want is None or want.name != "fun" or a.x.k == "Lambda" and a.x.params and len(a.x.params) != len(want.params):
                return False                        # another function with this name takes a { ... } of this kind
            continue
        same = t is not None and want is not None and (t.name == want.name or t.name in INT and want.name in INT or t is NOTHING or want.name in ("kotlin.Any", "kotlin.CharSequence", "kotlin.Comparable", "kotlin.Number"))
        if a.name and a.name not in {z.name for z in f.params} or not a.name and not same and (t is not None and want is not None and (t.name.startswith("kotlin.") or want.name.startswith("kotlin.")) or t is None and (f.recv_type is not None or f.cls is not None and f.cls.node.supers) or plain(a.x).k == "Infix" and plain(a.x).name == "to"):
            return False
    return f.recv_type is None or y is None or show(plain(y)) == "this"


def key_types(p):
    """Classes that a map or a set of the project uses as a key."""
    got = p.settings.get("keys")
    if got is None:
        got = p.settings["keys"] = {m for u in p.units for m in re.findall(r"\b(?:\w*Map|\w*Set)<\s*(\w+)|\b\w*[sS]etOf<\s*(\w+)", u.source) for m in m if m}
    return got


def guarded_depth(f, c):
    """Another function with the same name, for another object."""
    if c.fn.k == "Sel" and c.fn.x.k not in ("This",) and f.cls is not None and not re.match(r"\w+$", "x"):
        return True
    return c.fn.k == "Sel" and c.fn.x.k not in ("This",) and f.recv_type is None and f.cls is not None


def when(r, f, w, p):
    els = next((c for c in w.cases if c.conds is None), None)
    if w.subject is not None:
        t = w.subject.t
        c = p.classes.get(t.name) if t is not None else None
        sealed = c is not None and (c.kind == "enum" or "sealed" in c.mods)
        if els is None and outside_like(w.subject) and (unused(w) or f.kind == "script") and all(q.k in ("Lit", "Name", "Sel", "Str") for k in w.cases for q in k.conds or ()) and len(w.cases) >= 2:
            if not (w.subject.k == "Sel" and w.subject.name in ("size", "length", "id", "itemId")) and not re.search(r"(?i)item_?id|request_?code|view_?type|key_?code|\bv\.id|motion|\.what$|action_?id|\bevent\??\.(action|keyCode|unicodeChar|type|sensor)", show(w.subject)):
                if re.search(r"(?i)command|(?<![a-z])cmd|state|status|mode|function_?code|op_?code|message_?type|fault|alarm|event|phase", show(w.subject)) or f.kind == "script":
                    hit(r, "CTL-01", w, f, show(w.subject))
        elif els is not None and does_nothing(els.body) and outside_like(w.subject) and re.search(r"(?i)command|(?<![a-z])cmd|state|status|mode|function_?code|opcode|message_?type|fault|alarm", show(w.subject)) and (unused(w)) and len(w.cases) >= 3 and not re.search(r"(?i)scroll|request_?code|item", show(w.subject)):
            hit(r, "CTL-01", w, f, f"{show(w.subject)}: else does nothing")
        if els is not None and sealed and len(w.cases) >= 2 and not (els.body.ends and any(x.k == "Throw" or x.k == "Call" and x.t is NOTHING for x in below(els.body))):
            n = len(c.entries) if c.kind == "enum" else len([1 for u in p.units for k in u.classes if c.name in k.super_names()])
            named = sum(len(k.conds or ()) for k in w.cases)
            left = n - named
            if 0 < left <= 3 and re.search(r"(?i)state|status|mode|fault|alarm|phase|quality|result|event|command", c.name) and not does_nothing(els.body) and c.unit.package.split(".")[:2] == f.unit.package.split(".")[:2]:
                hit(r, "CTL-02", els, f, f"{left} other of {c.name}")
    seen = {}
    for c in w.cases:
        for q in c.conds or ():
            k = " ".join(f.unit.source[q.pos:q.stop].split()) if q.k not in ("InTest", "IsTest") else show(q)
            if c.guard is None and len(k) < 200 and q.k != "Str" and k:
                if k in seen:
                    hit(r, "CTL-06", c, f, k)
                seen[k] = c


def same_ways(r, f, i):
    """if (a) x else if (a) y, and two ways that do the same."""
    seen, n = {" ".join(f.unit.source[i.cond.pos:i.cond.stop].split())}, i
    if getattr(i, "up", None) is not None and i.up.k == "Block" and i.up.up is not None and i.up.up.k == "If" and i.up.up.els is i.up:
        return
    while n.els is not None and len(n.els.body) == 1 and n.els.body[0].k == "If":
        n = n.els.body[0]
        k = " ".join(f.unit.source[n.cond.pos:n.cond.stop].split())
        if k in seen and len(k) < 200:
            hit(r, "CTL-06", n, f, k)
        seen.add(k)
    if n is i and i.els is not None and i.then.body and i.els.body and source_of(f, i.then) == source_of(f, i.els) and len(source_of(f, i.then)) > 8:
        hit(r, "CTL-06", i, f, "both ways do the same")


def source_of(f, b):
    s = f.unit.source
    return re.sub(r"\s+", " ", s[b.body[0].pos:b.body[-1].stop]).strip() if b.body and s else ""


def never_ends(r, f, l):
    c = l.cond
    vs = names_in(c)
    if not vs or any(x.k in ("Call",) for x in below(c)) or any(x.k in ("Return", "Throw") or x.k == "Branch" and x.how == "break" for x in below(l.body)):
        return
    if any(v.kind not in ("local", "param") or v.captured for v in vs) or any(x.k in ("Sel", "Index") for x in below(c)):
        return
    if all(not any(s.line >= l.line and s.line <= l.end for s in v.writes) for v in vs):
        hit(r, "CTL-07", l, f, show(c), [v.name for v in vs])


def scope(r, f, p):
    """apply inside of apply: which of the two is meant?"""
    if f.kind != "lambda" or f.outer is None:
        return
    c = taker(f)
    if c is None or name_of(c) not in ("apply", "run", "with"):
        return
    g = f.outer
    while g is not None and g.kind == "lambda":
        k = taker(g)
        if k is not None and name_of(k) in ("apply", "run", "with", "buildString") and getattr(f, "recv_t", None) is not None and getattr(g, "recv_t", None) is not None and f.recv_t.name == g.recv_t.name:
            for x in nodes(f, "Call", "Name"):
                rv = x.fn.recv if x.k == "Call" and x.fn.k == "Name" else x.recv if x.k == "Name" else None
                if rv is not None and rv is getattr(f, "here", None):
                    hit(r, "CTL-09", x, f, f"{show(x.fn if x.k == 'Call' else x)} belongs to the inner {f.recv_t.short}", once=("CTL-09", f.scope))
                    return
        g = g.outer


# ---- classes

def classes(r, u, c, p):
    names = set(getattr(c, "funs", {}))
    p.fill(c)
    names = set(c.funs)
    late(r, u, c)
    for q in c.node.params or []:
        if q.kind:
            p_t = p.type_of(q.type, u, c)
            q.var.t = q.var.t or p_t
            money(r, c.primary, q.name, q.type, q.var, q, p)
    if ("equals" in names) != ("hashCode" in names) and c.kind in ("class", "object") and any("override" in g.mods for g in c.funs.get("equals", c.funs.get("hashCode", []))) and c.node.k == "Class":
        g = (c.funs.get("equals") or c.funs.get("hashCode"))[0]
        hit(r, "CLS-01", g.node, g, f"{c.name} has {g.name} without {'hashCode' if g.name == 'equals' else 'equals'}", [c.name])
    if "data" in c.mods:
        ps = [q for q in c.node.params or [] if q.kind]
        for d in c.props.values():
            if d.k == "Prop" and d.kind == "var" and d.recv_type is None and d.getter is None and "Transient" not in " ".join(a.name for a in d.annos) and "equals" not in names:
                hit(r, "CLS-02", d, c.primary, d.name, [c.name, d.name], once=("CLS-02", c.full))
        arrays = [q for q in ps if q.var.t is not None or p.type_of(q.type, u, c) is not None]
        entity = c.anno("Entity", "Table", "Document", "ConfigurationProperties", "Embeddable")
        for q in arrays:
            t = p.type_of(q.type, u, c)
            if t is not None and (t.name in ARRAYS or t.name == "kotlin.Array") and "equals" not in names:
                hit(r, "COL-13", q, c.primary, f"{q.name}: equals of {c.name} asks for the same array", [c.name, q.name], once=("COL-13", c.full))
            if not entity and c.name in key_types(p) and (q.kind == "var" or t is not None and MUTABLE.match(t.name)) and not re.search(r"(?i)(state|entity|dto|config|settings|options|request|response|builder|params?)$", c.name):
                hit(r, "CLS-03", q, c.primary, f"{'var ' if q.kind == 'var' else ''}{q.name}", [c.name, q.name], once=("CLS-03", c.full))
            if re.search(r"(?i)^(user_?|db_?|admin_?|wifi_?)?(password|passwd|pwd|secret|private_?key|api_?key|client_?secret|access_?token|refresh_?token|auth_?token|bearer_?token|psk|passphrase)$", q.name) and t is not None and t.name in ("kotlin.String", "kotlin.ByteArray", "kotlin.CharArray") and "toString" not in names and not any(re.search(r"(?i)redact|sensitive|mask|ToString", a.name) for a in q.annos):
                hit(r, "CLS-04", q, c.primary, q.name, [c.name, q.name], once=("CLS-04", c.full))
    for d in c.props.values():
        for g in (d.getter, d.setter):
            h = getattr(g, "func", None) if g is not None else None
            if h is None or g.body is None:
                continue
            for x in nodes(h, "Name", "Sel"):
                own = x.var is not None and hasattr(d, "vars") and x.var in d.vars.values() and (x.k == "Name" or x.x.k == "This")
                if own and not (x.up is not None and x.up.k == "Call" and x.up.fn is x) and not (x.up is not None and x.up.k == "Sel" and x.up.x is x and x.up.safe and "?" not in type_text(d.type or x) and d.type is not None) and (g.name == "get" and not (x.up.k == "Assign" and x.up.l is x) or g.name == "set" and x.up.k == "Assign" and x.up.l is x):
                    hit(r, "CLS-07", g, h, f"{d.name} {'reads' if g.name == 'get' else 'sets'} itself", [d.name])
                    break
        if d.init is not None and c.kind in ("companion", "object") and "private" not in d.mods and d.kind == "val":
            t = next(iter(d.vars.values())).t if hasattr(d, "vars") and d.vars else None
            y = plain(d.init)
            if t is not None and (t.name in ARRAYS or t.name == "kotlin.Array" or MUTABLE.match(t.name)) and y.k == "Call" and (y.args or t.name in ARRAYS) and re.match(r"[A-Z_0-9]+$|(?i:default)", d.name) and "private" not in c.mods and "const" not in d.mods:
                hit(r, "CLS-11", d, c.primary, d.name, [d.name])
    if c.kind in ("companion", "object") and c.node.k == "Class":
        for d in c.props.values():
            if d.kind == "var" and hasattr(d, "vars") and d.vars and "private" not in d.mods and not any(a.name == "Volatile" for a in d.annos):
                t = next(iter(d.vars.values())).t
                if t is not None and p.is_a(t, "java.io.Closeable", "java.lang.AutoCloseable", "java.net.Socket", "java.sql.Connection", "android.database.sqlite.SQLiteDatabase", "android.bluetooth.BluetoothGatt"):
                    hit(r, "CLS-08", c.node, c.primary, f"{d.name}: {t.short}", [c.name, d.name])
                    break
    for g in c.funs.get("compareTo", []) + c.funs.get("compare", []):
        if g.body is None:
            continue
        for x in nodes(g, "Return"):
            y = plain(x.x)
            if y is not None and y.k == "Binary" and y.op == "-" and tname(y.l) in INT:
                hit(r, "CLS-12", x, g, show(y))


BEGIN = re.compile(r"^(onCreate\w*|onView\w*|onAttach\w*|onStart\w*|onResume|onBind\w*|onPrepare\w*|setUp\w*|setup\w*|init\w*|constructor|before\w*|configure\w*|onFinishInflate|main|script|inject\w*|bind\w*)$")


def late(r, u, c):
    """A lateinit value that only one function sets, which somebody has to call first."""
    for d in c.props.values():
        if "lateinit" not in d.mods or not hasattr(d, "vars") or d.annos or "isInitialized" in u.source and f"::{d.name}.isInitialized" in u.source.replace("this", ""):
            continue
        v = d.vars[d.name]
        ws = [w.home for w in v.writes if hasattr(w, "home") and w.home is not None]
        if not ws or not all(outermost(g).cls is c and outermost(g).kind == "fun" for g in ws):
            continue
        ws = {outermost(g) for g in ws}
        if any(BEGIN.match(g.name) or "override" in g.mods or g.annos for g in ws):
            continue
        for x in v.reads:
            g = outermost(x.home) if getattr(x, "home", None) is not None else None
            if g is None or g.cls is not c or g.kind != "fun" or g in ws or "private" in g.mods or "override" in g.mods:
                continue
            if any(y.to in ws for y in everything(g, "Call")) or any(y.to is not None and y.to in ws for f2 in c.funcs if f2.kind in ("init", "ctor", "prop") or BEGIN.match(f2.name) for y in everything(f2, "Call")):
                continue
            hit(r, "NUL-04", x, g, f"only {', '.join(sorted(w.name for w in ws))} sets {d.name}", [d.name], once=("NUL-04", c.full, d.name))


def functions(r, f, p):
    """Values given in the wrong order, and values set to themselves."""
    if f.body is None:
        return
    for c in nodes(f, "Call"):
        g = c.to
        if not isinstance(g, Func) or len(c.args) < 2:
            continue
        ps = g.params
        given = [(a.x, c.places[i]) for i, a in enumerate(c.args) if not a.name and c.places and c.places[i] is not None and a.x.k == "Name"]
        for i, (a, qa) in enumerate(given):
            for b, qb in given[i + 1:]:
                if re.search(r"(?i)revers|invert|inverse|opposite|flip|mirror|undo|transpose", f.name + name_of(c)) or set(re.split(r"2|To", a.name)) == set(re.split(r"2|To", b.name)) or sorted(re.sub(r"\d$", "", w).lower() for w in re.split(r"(?<=\w)(?:2|To)(?=[A-Z])", a.name)) == sorted(re.sub(r"\d$", "", w).lower() for w in re.split(r"(?<=\w)(?:2|To)(?=[A-Z])", b.name)):
                    continue
                if qa < len(ps) and qb < len(ps) and a.name != b.name and ps[qa].name == b.name and ps[qb].name == a.name and tname(a) == tname(b):
                    hit(r, "CLS-06", c, f, f"{a.name} is given for {b.name}, and {b.name} for {a.name}", [a.name, b.name])
    for d in nodes(f, "Prop"):
        if d.names is not None and d.init is not None and d.init.t is not None and not re.match(r"\s*\(\s*va[lr]\b", f.unit.lines[d.line - 1]):        # (val a, val b) = x goes by the names
            c = p.classes.get(d.init.t.name)
            if c is not None and "data" in c.mods and c.node.params:
                ps = [q.name for q in c.node.params]
                for i, n in enumerate(d.names):
                    if n.of or n.name in ("_",):
                        continue
                    if n.name in ps and i < len(ps) and ps.index(n.name) != i:
                        hit(r, "CLS-05", d, f, f"{n.name} gets {ps[i]}", [n.name, ps[i]])
                        break
    for s in nodes(f, "Assign"):
        if s.op == "=" and show(s.l) == show(s.r) and s.l.k in ("Name", "Sel") and not (s.l.k == "Sel" and s.l.var is None and s.l.to is None and s.l.t is None):
            hit(r, "CLS-09", s, f, show(s))
    for x in nodes(f, "Binary"):
        if x.op in ("==", "!=", "<", ">", "<=", ">=") and show(x.l) == show(x.r) and x.l.k in ("Name", "Sel", "Index") and not re.search(r"NaN", text(f)[:0]):
            hit(r, "CLS-09", x, f, show(x))
        elif x.op in ("===", "!==") and tname(x.l) == "kotlin.String" == tname(x.r) and not is_null(x.r) and not is_null(x.l):
            hit(r, "CLS-10", x, f, show(x))
        elif x.op in ("===", "!==") and x.l.t is not None and x.r.t is not None and x.l.t.name == x.r.t.name:
            c = p.classes.get(x.l.t.name)
            if x.l.t.name in ("java.math.BigDecimal", "java.math.BigInteger", "java.time.LocalDate", "java.time.Instant", "java.time.LocalDateTime", "java.util.UUID", "kotlin.time.Duration") or c is not None and "data" in c.mods and "object" not in c.kind and "This" not in (x.l.k, x.r.k) and f.name != "equals" and x.l.k != "Name" and x.r.k != "Name":
                hit(r, "CLS-10", x, f, show(x))


# ---- data that is read and written

SERIAL = ("Serializable", "JsonClass", "JsonProperty")


def data(r, u, c, p):
    """Classes that are filled from JSON."""
    if c.anno("JsonTypeInfo"):
        poly(r, c)
    grows(r, u, c.props.values(), c.primary, c)
    if "data" not in c.mods or not c.node.params:
        return
    serial = c.anno("Serializable", "JsonClass")
    if serial and not ("private" in c.mods and re.search(r"androidx\.navigation", u.source)):      # the address of a screen in the own app
        for q in c.node.params:
            t = p.type_of(q.type, u, c)
            n = value(q.default) if q.default is not None else None
            if t is not None and not t.null and q.default is not None and (t.name in FLOAT or t.name in INT) and n == 0 and (SETPOINT.search(q.name) or SENSOR.search(q.name) and not re.search(r"(?i)count|size|index|version", q.name)):
                hit(r, "JSN-02", q, c.primary, f"{q.name} is 0 when nobody sent it", [c.name, q.name], once=("JSN-02", c.full))
            elif t is not None and not t.null and n is False and re.search(r"(?i)permission|allowed|interlock|safe|enable|running|open", q.name):
                hit(r, "JSN-02", q, c.primary, f"{q.name} is false when nobody sent it", [c.name, q.name], once=("JSN-02", c.full))
            e = p.classes.get(t.name) if t is not None else None
            if e is not None and e.kind == "enum" and not any(re.search(r"(?i)unknown|other|undefined|unspecified|none|invalid", x.name) for x in e.entries) and q.default is None and not t.null and "coerceInputValues" not in u.source and not any(a.name == "Serializable" and a.args for a in e.annos):
                hit(r, "JSN-13", q, c.primary, f"{e.name} has no entry for an unknown name", [c.name, e.name], once=("JSN-13", c.full))


def grows(r, u, props, f, c=None):
    """A list or map that lives as long as the program, and to which things are only added."""
    for d in props:
        if d.k != "Prop" or d.kind != "val" or d.init is None or not hasattr(d, "vars") or not d.vars or c is not None and c.kind not in ("object", "companion"):
            continue
        v = next(iter(d.vars.values()))
        if v.t is None or not (MUTABLE.match(v.t.name) or v.t.name.startswith("java.util.concurrent.Concurrent")) or "private" not in d.mods and c is None:
            continue
        added = [x for x in v.reads if x.up is not None and (x.up.k == "Index" and x.up.up.k == "Assign" and x.up.up.l is x.up or x.up.k == "Sel" and x.up.name in ("put", "add", "getOrPut", "computeIfAbsent", "putIfAbsent", "offer") or x.up.k == "Assign" and x.up.op == "+=" and x.up.l is x)]
        less = [x for x in v.reads if x.up is not None and (x.up.k == "Sel" and re.match(r"(remove\w*|clear|poll\w*|size|retainAll|evict\w*|trim\w*|drain\w*|pop\w*|iterator|entries|keys|values|compute|computeIfPresent|count)$", x.up.name) or x.up.k in ("Arg", "Return", "Prop"))]
        asked = [x for x in v.reads if x.up is not None and x.up.k == "Binary" and x.up.op in ("in", "!in")]
        if added and not less and not asked and all(getattr(x, "home", None) is not None and x.home.kind not in ("init", "prop", "primary") for x in added) and not re.search(r"(?i)registry|handlers|listeners|types|factories|adapters|modules|routes|converters|provider|singleton|instances|interceptors|metadata|plugins|dialects|formatters?$|patterns", d.name) and not const_key(added[0]):
            hit(r, "COL-10", d, f, f"{d.name} is only filled", [d.name])


def const_key(x):
    u = x.up
    if u.k == "Index":
        return value(u.idx[0]) is not None or tname(u.idx[0]) in ("java.lang.Class", "kotlin.reflect.KClass")
    a = u.up.args[0].x if u.k == "Sel" and u.up is not None and u.up.k == "Call" and u.up.args else None
    return a is not None and (value(a) is not None or tname(a) in ("java.lang.Class", "kotlin.reflect.KClass"))


def poly(r, c):
    for a in c.annos:
        if a.name.endswith("JsonTypeInfo") and re.search(r"Id\.(CLASS|MINIMAL_CLASS)", " ".join(show(x.x) for x in a.args)):
            hit(r, "JSN-06", a, c.primary, "the name of the class stands in the data", [c.name])


JSON_TEXT = re.compile(r"[{\[,]\s*\"[\w\-. ]+\"\s*:\s*\"?\0|\"\s*:\s*\"\0\"|<([a-zA-Z][\w:-]*)>\0</\1>")


def stored(r, f, p):
    for c in nodes(f, "Call"):
        n, y, name = name_of(c), recv_of(c), c.callee
        if name in ("com.google.gson.Gson.fromJson",) and c.t is not None:
            k = p.classes.get(c.t.name)
            if k is not None and k.node.params and any((q.default is not None or not (q.type is not None and q.type.null)) for q in k.node.params):
                hit(r, "JSN-01", c, f, f"{k.name} has defaults or values without ?; Gson sets them to null or 0", [k.name])
                if not any(a.name.endswith("SerializedName") for q in k.node.params for a in q.annos) and not re.search(r"@Keep", k.unit.text(max(1, k.line - 3), k.line)):
                    hit(r, "JSN-10", c, f, f"the names of {k.name} change when the app is shrunk", [k.name])
        elif name == "com.squareup.moshi.Moshi.Builder.build":
            if "KotlinJsonAdapterFactory" not in f.unit.source and "generateAdapter" not in " ".join(u.source for u in p.units if "@JsonClass" in u.source):
                hit(r, "JSN-01", c, f, "Moshi without KotlinJsonAdapterFactory or generated adapters")
        elif n in ("enableDefaultTyping", "activateDefaultTyping", "activateDefaultTypingAsProperty") and (tname(y).startswith("com.fasterxml") or name.startswith("com.fasterxml")):
            if not (n.startswith("activate") and re.search(r"allowIfSubType|BasicPolymorphicTypeValidator", f.unit.source) and not re.search(r"allowIfSubType\(\s*(Any|Object)", f.unit.source)):
                hit(r, "JSN-06", c, f, n)
        elif re.search(r"\.(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|SAXBuilder|TransformerFactory)\.(newInstance|newFactory|new|newDefaultInstance)$", name):
            around = text(outermost(f)) + (f.cls.unit.text(f.cls.line, f.cls.end) if f.cls is not None else "")
            if not re.search(r"disallow-doctype-decl|external-general-entities|SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES|FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_DTD", around) and not p.settings.get("android"):
                use = next((q for g in chain(f) for q in everything(outermost(g), "Call") if name_of(q) in ("parse", "newDocumentBuilder", "createXMLStreamReader", "createXMLEventReader", "read", "build", "newSAXParser", "newTransformer") and q.line >= c.line), None)
                if "Transformer" not in name or re.search(r"StreamSource|SAXSource", around):
                    hit(r, "JSN-08", use if use is not None and "parse" in show(use) else c, f, name.split(".")[-2])
        elif name == "kotlinx.serialization.json.Json.decodeFromString" or n in ("decodeFromString", "decodeFromStream", "decodeFromJsonElement"):
            k = p.classes.get(c.t.name) if c.t is not None else None
            i = plain(y).var.init if y is not None and plain(y).k in ("Name", "Sel") and plain(y).var is not None else None
            if k is not None and i is not None and re.search(r"(?i)command|setpoint|control|write|order|limit|recipe", k.name) and re.search(r"(ignoreUnknownKeys|isLenient|coerceInputValues)\s*=\s*true", f.unit.source[i.pos:i.stop] if i.k != "Prop" else ""):
                hit(r, "JSN-03", c, f, f"{k.name} commands something, and unknown names pass", [k.name])
        elif n in ("toLong", "toInt") and y is not None and plain(y).k == "As" and tname(y) in FLOAT and re.search(r"(?i)[\"']\w*id[\"']|number|serial", show(y)):
            hit(r, "JSN-11", c, f, show(y))
        elif n in ("getDouble", "optDouble") and name.startswith("org.json") and any(isinstance(value(a.x), str) and re.search(r"(?i)(^|_)id$|serial", value(a.x)) for a in c.args):
            hit(r, "JSN-11", c, f, show(c))
    for x in nodes(f, "Str", "Binary"):
        if x.k == "Binary" and (x.op != "+" or tname(x) != "kotlin.String" or x.up is not None and x.up.k == "Binary" and x.up.op == "+"):
            continue
        if x.k == "Str" and any(u.k == "Binary" and u.op == "+" for u in [x.up] if u is not None):
            continue
        fixed, free = text_parts(x)
        s = "".join(fixed)
        free = [q for q in free if tname(q) not in NUMBER and not made_safe(q)]
        if free and JSON_TEXT.search(s) and not logged(x) and any(tname(q) not in NUMBER and tname(q) != "kotlin.Boolean" for q in free) and not re.search(r"(?i)test|mock|graphql", f.unit.path):
            kind = "XML or HTML" if re.search(r"<\w", s) and not re.search(r"\"\s*:", s) else "JSON"
            if kind == "JSON" or not re.search(r"(?i)<(html|body|div|span|p|b|a|td|tr|h\d|li|br|font|i|strong|em|script|title)\b", s):
                if not all(re.search(r"(?i)encodeToString|toJson|quote|escape", show(q)) for q in free):
                    hit(r, "JSN-07", x, f, f"{kind} with {', '.join(show(q) for q in free[:3])}", once=("JSN-07", x.line))


__all__ = ["Member", "PLANTWORD", "SECRETWORD", "arg", "calls", "kinds_of", "inside"]
