"""Checks of parallel work and resources: coroutines, flows, channels, threads, locks, files, connections and listeners."""
import re

from checks_lang import hit, in_coroutine, in_main, logs, name_given, waits
from ktapi import EQUIPMENT
from ktlook import (after, arg, around, below, chain_up, composable, ends_way, everything, in_loop, inside, is_example, is_null, is_test, kinds_of, lambdas, name_of, names_in, nodes, null_test, outermost, plain, recv_of, rtype, statement, taker, text, tname, unused,
                    ups, uses, value)
from ktmodel import Func, show, type_text
from kttypes import FLOAT

BUILD = ("launch", "async")
RUNS_AWAY = {"kotlin.concurrent.thread", "java.lang.Thread.new", "java.util.concurrent.ExecutorService.submit", "java.util.concurrent.Executor.execute", "java.util.concurrent.ExecutorService.execute", "java.util.concurrent.ScheduledExecutorService.scheduleAtFixedRate",
             "java.util.concurrent.ScheduledExecutorService.scheduleWithFixedDelay", "java.util.concurrent.ScheduledExecutorService.schedule", "java.util.concurrent.CompletableFuture.runAsync", "java.util.concurrent.CompletableFuture.supplyAsync", "kotlin.concurrent.fixedRateTimer", "kotlin.concurrent.timer",
             "kotlin.concurrent.schedule", "kotlin.concurrent.scheduleAtFixedRate"}
STOPS = {"java.lang.Thread.sleep", "android.os.SystemClock.sleep", "java.net.Socket.connect", "java.net.URL.openStream", "java.net.URL.readText", "okhttp3.Call.execute", "retrofit2.Call.execute", "java.util.concurrent.Future.get", "java.util.concurrent.CountDownLatch.await", "java.lang.Process.waitFor",
         "java.util.concurrent.BlockingQueue.take", "java.io.BufferedReader.readLine", "java.sql.PreparedStatement.executeQuery", "java.sql.Statement.executeQuery", "java.sql.PreparedStatement.executeUpdate", "java.sql.DriverManager.getConnection", "java.net.HttpURLConnection.getInputStream", "java.net.URLConnection.getInputStream",
         "kotlin.io.readText", "kotlin.io.readBytes", "kotlin.io.readLines", "kotlin.io.writeText", "kotlin.io.writeBytes", "kotlin.io.appendText", "kotlin.io.copyTo", "kotlin.io.forEachLine", "java.nio.file.Files.readAllBytes", "java.nio.file.Files.write", "java.nio.file.Files.copy", "java.nio.file.Files.readString",
         "android.bluetooth.BluetoothSocket.connect", "java.io.InputStream.read", "java.io.OutputStream.write", "java.net.InetAddress.getByName", "java.net.InetAddress.isReachable", "com.hoho.android.usbserial.driver.UsbSerialPort.read", "com.hoho.android.usbserial.driver.UsbSerialPort.write"}
BUS = re.compile(r"^(com\.ghgande|com\.digitalpetri|org\.eclipse\.(paho|milo)|com\.fazecast)\S*\.(read|write|connect|publish|subscribe|open)\w*$")


def run(r, u, p):
    if is_test(u.path):
        return
    for f in u.funcs:
        if f.body is None:
            continue
        coroutines(r, f, p)
        flows(r, f, p)
        twice_started(r, f)
        locks(r, f, p)
        threads(r, f, p)
        resources(r, f, p)
    for c in u.classes:
        crossed(r, c)
        shared(r, u, c, p)
        holds(r, u, c, p)


# ---- where does this run?

def dispatcher(c):
    """The thread that launch, withContext or a scope names: Main, IO, Default, ''."""
    for a in c.args:
        if a.behind:
            continue
        m = re.search(r"Dispatchers\.(\w+)(\.immediate)?|\b(io|default|main|background|cpu|computation|ui)_?(Dispatcher|Context)\b|(?i:dispatchers?\.(io|default|main|computation))", show(a.x))
        if m:
            w = (m.group(1) or m.group(3) or m.group(5) or "").lower()
            return {"io": "IO", "default": "Default", "main": "Main", "background": "IO", "cpu": "Default", "computation": "Default", "ui": "Main", "unconfined": "Unconfined"}.get(w, "")
        if plain(a.x).k == "Name" and re.search(r"(?i)dispatcher|context", plain(a.x).name):
            return "?"
    return ""


MAIN_SCOPE = re.compile(r"(viewModelScope|lifecycleScope|viewLifecycleOwner\.lifecycleScope|MainScope\(\)|coroutineScope|rememberCoroutineScope\(\))$")


def runs_on(f, x=None):
    """The kind of thread on which a part of a function runs: Main, IO, Default, own thread, or ''."""
    g = f
    while g is not None:
        c = taker(g)
        if c is not None:
            n = name_of(c)
            if n in ("withContext", "launch", "async", "runBlocking", "flowOn"):
                d = dispatcher(c)
                if d:
                    return d
                y = recv_of(c)
                if n in BUILD and y is not None:
                    if MAIN_SCOPE.search(show(y)):
                        return "Main"
                    if show(y) == "GlobalScope":
                        return "Default"
                    v = plain(y).var if plain(y).k in ("Name", "Sel") else None
                    if v is not None and v.init is not None:
                        m = re.search(r"Dispatchers\.(\w+)", show(v.init)) or re.search(r"Dispatchers\.(\w+)", f.unit.source[v.init.pos:v.init.stop])
                        if m:
                            return m.group(1)
                if n == "runBlocking" or n == "async" and y is None:
                    pass
                elif n in BUILD and y is not None:
                    return "?"
            elif c.callee in RUNS_AWAY or n in ("thread", "execute", "submit") and re.search(r"(?i)thread|execut|pool", show(c.fn)):
                return "thread"
            elif n in ("runOnUiThread", "post", "postDelayed"):
                return "Main"
        g = g.outer
    o = outermost(f)
    if o.anno("WorkerThread"):
        return "IO"
    if o.anno("MainThread", "UiThread"):
        return "Main"
    return ""


UI_CODE = re.compile(r"^(on(Create|Start|Resume|Pause|Stop|Destroy|Click|ViewCreated|CreateView|OptionsItemSelected|NewIntent|BackPressed|Touch|Draw|Bind|BindViewHolder|ItemClick|CheckedChanged|PreferenceChange|CreateOptionsMenu)\w*)$")


def on_screen(f, p):
    """The function is called by Android on the main thread."""
    g = outermost(f)
    c = g.cls
    if g.anno("Composable"):
        return True
    return c is not None and UI_CODE.match(g.name) is not None and "override" in g.mods and bool(kinds_of(c, p) & {"Activity", "Fragment", "AppCompatActivity", "ComponentActivity", "FragmentActivity", "Service", "View", "BroadcastReceiver", "DialogFragment", "LifecycleService", "BottomSheetDialogFragment", "RecyclerView.Adapter", "PreferenceFragmentCompat"})


# ---- coroutines

def coroutines(r, f, p):
    for c in nodes(f, "Call"):
        n, y, name = name_of(c), recv_of(c), c.callee
        ls = lambdas(c)
        if name == "kotlinx.coroutines.runBlocking" or n == "runBlocking" and name.startswith("?"):
            if not in_main(f) and (in_coroutine(f.outer if f.kind == "lambda" and taker(f) is c else f) or on_screen(f, p) or request_part(f)):
                hit(r, "COR-01", c, f, "inside of a coroutine" if in_coroutine(f) else "on the main thread" if on_screen(f, p) else "while a request waits")
        elif n in BUILD and (name.startswith("kotlinx.coroutines") or name.startswith("?")):
            started(r, f, c, n, y, ls, p)
        elif name == "kotlinx.coroutines.CoroutineScope.new" or name in ("kotlinx.coroutines.CoroutineScope", "kotlinx.coroutines.MainScope"):
            scopes(r, f, c, p)
        elif n == "withTimeout" and name.startswith("kotlinx.coroutines"):
            if not caught_above(c, f) and not re.search(r"TimeoutCancellationException", f.unit.source):
                hit(r, "COR-12", c, f, "nobody catches TimeoutCancellationException")
        elif n in ("suspendCoroutine",) and name.startswith("kotlin.coroutines"):
            hit(r, "COR-15", c, f, "suspendCoroutine cannot be cancelled", once="COR-15")
        elif n == "suspendCancellableCoroutine" and ls:
            body = text_of(f, c)
            if "invokeOnCancellation" not in body and re.search(r"(?i)(register|add|set|request|subscribe)\w*(Listener|Callback|Receiver|Updates?|Observer)?\(", body):
                hit(r, "COR-15", c, f, "no invokeOnCancellation, so the callback stays")
        elif name in STOPS and waits_wrong(f, c, p):
            hit(r, "COR-03", c, f, f"{show(c.fn)}() on {runs_on(f) or 'the thread of the caller'}")
        elif n in ("receive", "await", "first", "join", "readFrame") and name.startswith(("kotlinx.coroutines.channels.ReceiveChannel.receive", "kotlinx.coroutines.CompletableDeferred", "kotlinx.coroutines.Deferred.await")) and (n == "receive" or "CompletableDeferred" in tname(y)):
            if not around(c, "withTimeout", "withTimeoutOrNull", "select") and not any(u.k in ("While", "For") for g in chain_up(f) for u in ups(c)) and in_coroutine(f) and answerish(f, c):
                hit(r, "COR-16", c, f, show(c.fn))
        elif n in ("withLock", "lock") and name.startswith("kotlinx.coroutines.sync"):
            again(r, f, c, y, ls, p)
        if name in ("android.widget.TextView.setText",) or n in ("setText", "setVisibility", "setImageBitmap", "notifyDataSetChanged", "addView") and name.startswith(("android.", "androidx.recyclerview")):
            if runs_on(f) in ("IO", "Default", "thread"):
                hit(r, "COR-14", c, f, f"{show(c.fn)} on {runs_on(f)}")
    for s in nodes(f, "Assign"):
        l = plain(s.l)
        if l.k in ("Sel", "Name") and s.op == "=" and l.callee.startswith(("android.widget.", "android.view.")) and re.search(r"\.(get|is)(Text|Visibility|Enabled|Alpha|Progress|Checked|Title|Background\w*|BackgroundColor|ImageResource)$", l.callee) and runs_on(f) in ("IO", "Default", "thread"):
            hit(r, "COR-14", s, f, f"{show(l)} on {runs_on(f)}")
    for l in nodes(f, "While"):
        if in_coroutine(f) and runs_on(f) in ("Default", "IO", "?") and not waits(f, l) and not re.search(r"isActive|ensureActive|yield|coroutineContext", text_of(f, l)):
            if not short_loop(l):
                hit(r, "COR-08", l, f, show(l.cond))
    for t in nodes(f, "Try"):
        if t.fin is not None and in_coroutine(f):
            for x in below(t.fin, False):
                if x.k == "Call" and x.to is not None and getattr(x.to, "suspend", False) and not (name_of(x) == "withContext" and "NonCancellable" in show(x.args[0].x if x.args else None)) and not around(x, "withContext"):
                    if name_of(x) in ("withLock", "lock", "unlock", "currentCoroutineContext"):
                        continue
                    hit(r, "COR-09", x, f, show(x.fn))
                    break
    pulses(r, f, p)


def ends_once(c, p):
    """The object lives shorter than the program: a screen, a service, or something that is closed."""
    if any(re.search(r"(Activity|Fragment|ViewModel|Service|Receiver|View|Closeable|AutoCloseable|Lifecycle\w*|Presenter|Session|Connection|Dialog|Plugin|Worker)$", k) for k in kinds_of(c, p)):
        return True
    return re.search(r"(Activity|Fragment|ViewModel|Service|Session|Connection|Client|Dialog|Screen|View|Presenter|Peripheral|Device)$", c.name) is not None or any(re.match(r"(close|stop|disconnect|shutdown|dispose|destroy|release|onDestroy|onCleared|onStop|tearDown)$", g.name) for g in c.funcs)


def text_of(f, n):
    return "\n".join(f.unit.lines[n.line - 1:getattr(n, "end", n.line)])


def answerish(f, c):
    """The function waits for one answer."""
    return re.search(r"(?i)answer|response|reply|result|ack|value|deferred|status", show(c.fn) + f.name) is not None


def request_part(f):
    g = f
    while g is not None:
        c = taker(g)
        if c is not None and name_of(c) in ("get", "post", "put", "delete", "patch", "route", "webSocket") and c.callee.startswith("io.ktor"):
            return True
        if g.anno("GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "RequestMapping"):
            return True
        g = g.outer
    return False


def short_loop(l):
    return any(x.k == "Return" or x.k == "Branch" and x.how == "break" for x in below(l.body, False)) or any(x.k == "Call" and re.match(r"(read\w*|next\w*|remove\w*|poll\w*|take|skip\w*|pop\w*)$", name_of(x)) for x in below(l.body, False)) or re.search(r"(?i)hasNext|moveToNext|next\(\)|\bread|index|\bi\b|\bpos|offset|size|length|remaining|end\b|start|count|left", show(l.cond)) is not None


def caught_above(c, f):
    g = f
    n = c
    while g is not None:
        for u in ups(n):
            if u.k == "Try" and any(re.search(r"Timeout|Cancellation|^Exception$|Throwable", type_text(k.type)) for k in u.catches) and any(x is n for x in below(u.body)):
                return True
            if u.k == "Lambda" and u.func is g:
                break
        k = taker(g)
        if k is not None and name_of(k) == "runCatching":
            return True
        if g.kind != "lambda" or k is None:
            return False
        n, g = g.node, g.outer
    return False


def started(r, f, c, n, y, ls, p):
    if y is not None and show(y).endswith("GlobalScope") and not in_main(f) and not is_example(f.unit.path):
        hit(r, "COR-02", c, f, "GlobalScope")
    for a in c.args:
        if not a.behind and re.search(r"\b(Supervisor)?Job\(\)", show(a.x)):
            hit(r, "COR-07", c, f, show(a.x))
    if n == "async":
        if unused(c):
            hit(r, "COR-04", c, f, "nobody waits for the result")
    u = c
    t = inside(c, "Try")
    if t is not None and t.catches and any(x is c for x in below(t.body)) and not around(c, "coroutineScope", "supervisorScope", "runBlocking") and n == "launch" and unused(c) and all(q.k == "Prop" or q.k == "Call" and (q is c or name_of(q) in ("launch", "async") or logs(q)) for q in t.body.body):
        hit(r, "COR-05", c, f, "launch returns at once; its exception does not come to this catch")
    if ls and unused(c) and n == "launch":
        lo = in_loop(c)
        if lo is not None and (lo.k in ("While", "Do") and not waits_first(lo) or lo.k == "For" and re.search(r"(?i)incoming|channel|messages|socket", show(lo.x)) or lo.k == "Call" and name_of(lo) == "collect" and re.search(r"(?i)message|event|packet|request", show(lo.fn))) and not re.search(r"limitedParallelism|Semaphore|withPermit", f.unit.source):
            hit(r, "COR-13", c, f, f"in the loop of line {lo.line}")
    g = f.outer or f
    del u, g


def waits_first(lo):
    """Each round waits for the one before."""
    return any(q.k == "Call" and name_of(q) in ("join", "joinAll", "delay") for q in below(lo.body, False))


def scopes(r, f, c, p):
    """A scope of the class: who ends it, and does one failure stop all?"""
    u = c.up
    while u is not None and u.k in ("Paren",):
        u = u.up
    src = f.unit.source
    args = " ".join(show(a.x) for a in c.args)
    if u is not None and u.k == "Prop" and f.kind in ("prop",):
        name = u.name
        n_children = len(re.findall(r"\b" + re.escape(name) + r"\s*\??\.\s*(launch|async)\b|launchIn\(\s*" + re.escape(name) + r"\s*\)", src))
        if n_children > 1 and c.callee.endswith("CoroutineScope") or n_children > 1 and "CoroutineScope" in c.callee:
            sup = args
            for a in c.args:
                for q in below(a.x):
                    if q.k == "Name" and q.var is not None and q.var.init is not None:
                        sup += " " + show(q.var.init)
            if not re.search(r"SupervisorJob|supervisor", sup) and not re.search(r"CoroutineExceptionHandler|exceptionHandler", src):
                hit(r, "COR-06", c, f, f"{name} starts {n_children} pieces of work", [name])
                return
        cl = f.cls
        if cl is not None and cl.kind in ("class",) and ends_once(cl, p) and not re.search(r"\b" + re.escape(name) + r"\s*\.\s*(cancel|coroutineContext)|\bjob\s*\??\.\s*cancel|Job\s*\??\.\s*cancel", src) and not cl.anno("Singleton", "Component", "Service") and not kinds_of(cl, p) & {"Application"} and n_children:
            hit(r, "COR-02", c, f, f"nobody cancels {name}", [name])
    elif u is not None and u.k == "Sel" and u.name in BUILD:
        if in_main(f):
            if not re.search(r"\.(join|get)\(|runBlocking|Thread\.sleep|readln|readLine|awaitCancellation|await\(|start\(wait", text(outermost(f))):
                hit(r, "COR-19", c, f, "main ends, and the work with it")
        elif not is_example(f.unit.path) and "SupervisorJob" not in args and (u.up is None or unused(u.up) if u.up is None or u.up.k == "Call" else True):
            hit(r, "COR-02", c, f, "a new scope that nobody can cancel")


def waits_wrong(f, c, p):
    if not in_coroutine(f):
        return False
    w = runs_on(f)
    if w in ("IO", "thread", "?", "Unconfined"):
        return False
    if w in ("Main", "Default"):
        return not re.search(r"(?i)StringReader|ByteArray", show(c.fn))
    g = outermost(f)
    if g.suspend and f is g and f.kind == "fun":        # a suspend function may be called from everywhere
        return not re.search(r"withContext|Dispatchers", text(g)) and c.callee in ("java.lang.Thread.sleep", "okhttp3.Call.execute", "retrofit2.Call.execute", "java.net.URL.readText", "java.net.Socket.connect", "java.sql.DriverManager.getConnection")
    return False


def again(r, f, c, y, ls, p):
    """withLock around a function that locks the same Mutex."""
    v = plain(y).var if y is not None and plain(y).k in ("Name", "Sel") else None
    if v is None or not ls:
        return
    for q in everything(ls[-1].func, "Call"):
        g = q.to
        if isinstance(g, Func) and g.body is not None and g is not outermost(f):
            for z in everything(g, "Call"):
                if name_of(z) in ("withLock", "lock") and not started_apart(z, g) and not started_apart(q, ls[-1].func) and recv_of(z) is not None and plain(recv_of(z)).k in ("Name", "Sel") and plain(recv_of(z)).var is v:
                    hit(r, "COR-18", q, ls[-1].func, f"{g.name} locks {v.name} too", [g.name, v.name])
                    return


ON = re.compile(r"(?i)(true|on|open|start|run|1)\b")


def output(c):
    """(name, on or off) of a call that switches something."""
    n = name_of(c)
    y = c
    words = n + " " + " ".join(show(a.x) for a in c.args)
    if y.callee.startswith(("kotlin.", "java.", "androidx.compose")) or logs(c) or not (EQUIPMENT.search(words) or re.search(r"(?i)relay|coil|output|gpio|pin\b|led\b(?!g)|write(Single)?Coil|vibrat|unlock", words)):
        return None
    last = plain(c.args[-1].x) if c.args else None
    if last is not None and isinstance(value(last), bool):
        return re.sub(r"(true|false)$", "", show(c.fn) + ",".join(show(a.x) for a in c.args[:-1])), value(last)
    m = re.match(r"(?i)(open|start|switchOn|turnOn|enable|run|energi[sz]e|unlock)(\w*)$", n)
    if m:
        return m.group(2).lower() + ",".join(show(a.x) for a in c.args), True
    m = re.match(r"(?i)(close|stop|switchOff|turnOff|disable|halt|deenergi[sz]e|lock)(\w*)$", n)
    if m:
        return m.group(2).lower() + ",".join(show(a.x) for a in c.args), False
    return None


def pulses(r, f, p):
    """on, delay, off: a cancel or a lost app in between leaves it on."""
    if f.body is None:
        return
    for b in nodes(f, "Block"):
        for i, s in enumerate(b.body):
            c = plain(s)
            if c.k == "Sel":
                continue
            a = output(c) if c.k == "Call" else None
            if not a or a[1] is not True:
                continue
            for j in range(i + 1, min(i + 6, len(b.body))):
                q = plain(b.body[j])
                if q.k == "Call" and output(q) and output(q) == (a[0], False):
                    mid = [z for x in b.body[i + 1:j] for z in below(x) if z.k == "Call" and name_of(z) in ("delay", "sleep", "await", "join", "withTimeout")]
                    if mid:
                        if in_coroutine(f) and getattr(mid[0].to, "suspend", True) and name_of(mid[0]) != "sleep":
                            hit(r, "COR-11", mid[0], f, f"a cancel here leaves {show(c)}")
                        hit(r, "SAF-06", mid[0], f, f"{show(c)} ends only when this program goes on")
                        return
                    break


def twice_started(r, f):
    """job = scope.launch { while (...) } in a function that can be called twice."""
    if f.kind != "fun" or re.match(r"on[A-Z]|main$", f.name) or f.cls is None:
        return
    for s in nodes(f, "Assign"):
        c, l = plain(s.r), plain(s.l)
        if s.op != "=" or c is None or c.k != "Call" or name_of(c) != "launch" or not lambdas(c) or l.k not in ("Name", "Sel") or l.var is None or l.var.kind != "prop":
            continue
        endless = any(q.k in ("While", "Do") and re.search(r"^\s*true|isActive", show(q.cond)) or q.k == "Call" and name_of(q) in ("collect", "collectLatest") for q in below(lambdas(c)[-1].body))
        t = text(f)
        whole = f.unit.text(f.cls.line, f.cls.end)
        if any(q.k == "If" and q.line < s.line and any(z.k == "Return" for z in below(q)) for q in nodes(f, "If")) or re.search(r"\b" + re.escape(l.name) + r"(\?|!!)?\.cancel", whole):
            continue                                # somebody thought about it
        if endless and not re.search(re.escape(l.name) + r"(\?|!!)?\.(cancel|join|isActive|isCompleted)|" + re.escape(l.name) + r"\s*(==|!=)\s*null|cancelAndJoin|cancelChildren|\b(stop|cancel|clear|reset|close|dispose|shutdown)\w*\(|compareAndSet|getAndSet|\b(is|has|already)_?(Running|Started|Polling|Scanning|Observing|Connected)", t):
            hit(r, "COR-20", s, f, f"{l.name} is replaced, and the one before goes on", [l.name], once=("COR-20", l.name))


# ---- flows and channels

FLOW_OPS = {"map", "filter", "onEach", "combine", "flatMapLatest", "catch", "onStart", "debounce", "distinctUntilChanged", "flowOn", "conflate", "buffer", "transform", "mapLatest", "onCompletion", "sample", "retry", "retryWhen", "filterNotNull", "mapNotNull", "merge", "zip"}
WHAT = re.compile(r"(?i)alarm|command|event|fault|trip|order|message")


def flows(r, f, p):
    for c in nodes(f, "Call"):
        n, y, name = name_of(c), recv_of(c), c.callee
        if name.startswith("kotlinx.coroutines.flow") and n != "callbackFlow":
            if n in FLOW_OPS and unused(c):
                hit(r, "FLW-01", c, f, f"{n} alone runs nothing")
            elif n in ("collectLatest", "conflate", "mapLatest") and re.search(r"(?i)alarm|command|(?<![a-z])cmd|fault|(?<![a-z])trip|events?\b|measurement|readings?\b", show(y)) and not re.search(r"(?i)state|text|count|list|ui|query|debounce|combine", show(y)):
                hit(r, "FLW-02", c, f, f"{n} skips what comes too quickly from {show(y)}")
            elif n == "tryEmit" and unused(c) and "replay" not in declared_as(y) and "extraBuffer" not in declared_as(y) and "MutableStateFlow" not in declared_as(y):
                hit(r, "FLW-03", c, f, f"nobody looks whether {show(y)} took it", once="FLW-03")
            elif n in ("launchIn", "collect") and unused(c):
                risky(r, f, c, y)
            if n in ("collect", "collectLatest") and unused(c):
                never(r, f, c, y, p)
                if not around(c, "repeatOnLifecycle", "flowWithLifecycle", "launchWhenStarted", "launchWhenResumed", "LaunchedEffect") and re.search(r"lifecycleScope", scope_of(f)) and "flowWithLifecycle" not in show(y) and f.cls is not None and kinds_of(outermost(f).cls or f.cls, p) & {"Activity", "Fragment", "AppCompatActivity", "ComponentActivity", "DialogFragment", "FragmentActivity"}:
                    hit(r, "FLW-09", c, f, show(y))
        elif n == "callbackFlow":
            b = text_of(f, c)
            m = re.search(r"awaitClose\s*(\(\s*\))?\s*\{([^}]*)\}", b)
            adds = re.search(r"(?i)\b(register|add|set|listen|subscribe|request|start|on)\w*(Listener|Callback|Receiver|Updates?|Observer)?\s*[({]", re.sub(r"awaitClose.*", "", b, flags=re.S))
            if "awaitClose" not in b:
                hit(r, "FLW-04", c, f, "awaitClose is missing")
            elif adds and (m and not re.sub(r"//.*", "", m.group(2)).strip() or re.search(r"awaitClose\s*\(\s*\)(?!\s*\{)", b)):
                hit(r, "FLW-04", c, f, "awaitClose does not take the listener away")
        elif name in ("kotlinx.coroutines.channels.Channel", "kotlinx.coroutines.channels.Channel.new") and "UNLIMITED" in show(c):
            hit(r, "FLW-11", c, f, "Channel.UNLIMITED")
        elif n == "close" and name.startswith("kotlinx.coroutines.channels.SendChannel") and y is not None:
            v = plain(y).var if plain(y).k in ("Name", "Sel") else None
            if v is not None and v.kind == "prop":
                others = {outermost(x.home) for x in v.reads if getattr(x, "home", None) is not None and x.up is not None and x.up.k == "Sel" and x.up.name in ("send", "trySend")}
                if len(others - {outermost(f)}) >= 1 and outermost(f) in others:
                    hit(r, "FLW-12", c, f, f"{v.name} is closed here, and {', '.join(sorted(g.name for g in others - {outermost(f)}))} can still send", [v.name])
        elif n in ("add", "remove", "put", "clear", "removeAt", "set", "addAll") and y is not None and plain(y).k == "Sel" and plain(y).name == "value" and tname(plain(y).x).startswith(("kotlinx.coroutines.flow.", "androidx.lifecycle.")):
            hit(r, "FLW-07", c, f, f"{show(c.fn)} changes the object inside; nobody is told")
        elif n == "trySend" and unused(c) and WHAT.search(show(c)) and not around(c, "callbackFlow", "channelFlow"):
            hit(r, "FLW-03", c, f, "the result of trySend is not read", once="FLW-03")
    for s in nodes(f, "Assign"):
        l = plain(s.l)
        if l.k == "Sel" and l.name == "value" and tname(l.x).startswith("kotlinx.coroutines.flow."):
            own = show(l)
            if s.op != "=" or any(show(q) == own for q in below(s.r) if q.k == "Sel"):
                if (f.suspend or runs_on(f) in ("IO", "Default", "?") or outermost(f).suspend) and not around(s, "withLock", "synchronized", "update"):
                    hit(r, "FLW-08", s, f, own)
            elif WHAT.search(show(l.x)) and re.search(r"(?i)alarm|command|event", show(s.r)) and not re.search(r"(?i)list|state|count|emptyList|null$|filter", show(s.r) + show(l.x)) and not is_null(s.r) and tname(s.r) not in ("kotlin.Boolean", "kotlin.Int"):
                hit(r, "FLW-02", s, f, f"{show(l.x)} keeps only the last one")


def declared_as(y):
    y = plain(y) if y is not None else None
    v = y.var if y is not None and y.k in ("Name", "Sel") else None
    return show(v.init) + (v.unit.source[v.init.pos:v.init.stop] if v.unit is not None and getattr(v.init, "stop", 0) else "") if v is not None and v.init is not None else ""


def scope_of(f):
    out = []
    for g in chain_up(f):
        c = taker(g)
        if c is not None:
            out.append(show(c.fn))
    return " ".join(out)


def risky(r, f, c, y):
    """A step that can fail in a flow that is to run for ever."""
    x, ops, danger = y, [], None
    while x is not None:
        x = plain(x)
        if x.k != "Call":
            break
        ops.append(name_of(x))
        for l in lambdas(x):
            for q in below(l.body):
                if q.k == "Binary" and q.op in ("/", "%") and tname(q.r) in ("kotlin.Int", "kotlin.Long") and tname(q.l) not in FLOAT and value(q.r) is None and not re.search(re.escape(show(plain(q.r))) + r"\s*(==|<=|>|!=)\s*0", text(outermost(f))) or q.k == "Sure" or q.k == "Call" and q.callee in ("kotlin.text.toInt", "kotlin.text.toDouble", "kotlin.text.toFloat", "kotlinx.serialization.json.Json.decodeFromString") or q.k == "Call" and q.callee.startswith("enum.valueOf"):
                    danger = danger or q
        x = recv_of(x)
    if danger is not None and "catch" not in ops and "retry" not in ops and "retryWhen" not in ops and not any(q.k == "Try" and any(z is danger for z in below(q)) for q in ups(danger)):
        hit(r, "FLW-05", c, f, f"{show(danger)} can fail, and then nothing comes any more")


def never(r, f, c, y, p):
    """Lines behind collect of a StateFlow, SharedFlow or a flow of the database."""
    t = tname(y)
    if t in ("kotlinx.coroutines.flow.StateFlow", "kotlinx.coroutines.flow.SharedFlow", "kotlinx.coroutines.flow.MutableStateFlow", "kotlinx.coroutines.flow.MutableSharedFlow"):
        rest = after(c)
        if rest and f.body is not None and f.kind == "lambda" and rest[0].k != "Return":
            hit(r, "FLW-10", rest[0], f, f"{show(y)} never ends")


# ---- locks

def lock_blocks(f):
    """(name of the lock, call, function inside) for each synchronized and withLock below."""
    out = []
    for c in nodes(f, "Call"):
        n = name_of(c)
        if n == "synchronized" and c.args and lambdas(c):
            out.append((show(c.args[0].x), c, lambdas(c)[-1].func))
        elif n in ("withLock", "read", "write") and lambdas(c) and recv_of(c) is not None and (tname(recv_of(c)).startswith("java.util.concurrent.locks") or n == "withLock"):
            out.append((show(recv_of(c)), c, lambdas(c)[-1].func))
    return out


def started_apart(q, g):
    """Between the lock and this call stands launch { ... }: it runs later, and without the lock."""
    h = q.home
    while h is not None and h is not g:
        c = taker(h)
        if c is not None and name_of(c) in (*BUILD, "thread", "submit", "execute", "post", "postDelayed", "async", "future", "produce", "flow", "channelFlow", "callbackFlow", "invokeOnCompletion", "lazy"):
            return True
        h = h.outer
    return False


def locks(r, f, p):
    for name, c, g in lock_blocks(f):
        mutex = c.callee.startswith("kotlinx.coroutines")
        if name_of(c) == "synchronized":
            a = plain(c.args[0].x)
            t = tname(a)
            v = a.var if a.k in ("Name", "Sel") else None
            if t in ("kotlin.String", "kotlin.Int", "kotlin.Long", "kotlin.Boolean") or v is not None and v.kind == "prop" and v.mut:
                hit(r, "THR-07", c, f, f"{name} {'can change' if v is not None and v.mut else 'can be shared with others'}")
        for q in everything(g, "Call"):
            if not mutex and q.to is not None and getattr(q.to, "suspend", False) and q.home.kind == "lambda" and not started_apart(q, g):
                hit(r, "COR-17", q, f, f"{name} is held while {name_of(q)} waits")
                break
            if (q.callee in STOPS and q.callee not in ("java.io.OutputStream.write", "java.io.InputStream.read") or BUS.match(q.callee) or mutex and q.callee == "kotlinx.coroutines.delay") and name_of(q) not in ("wait", "await"):
                if q.callee.startswith("kotlin.io.") or q.callee.startswith("java.nio.file") or q.callee.startswith("java.sql"):
                    continue
                if mutex and (BUS.match(q.callee) or q.callee in STOPS):
                    continue
                if BUS.match(q.callee) and guards_bus(name, f) or started_apart(q, g):
                    continue
                hit(r, "THR-04", q, g, f"{name} is held")
                break
    if f.kind in ("fun", "local", "lambda"):
        by_hand(r, f, p)
    for c in nodes(f, "Call"):
        n = name_of(c)
        if n in ("wait", "await") and (c.callee in ("java.lang.Object.wait", "kotlin.Any.wait", "java.util.concurrent.locks.Condition.await") or n == "wait" and re.search(r"(?i)lock|monitor|mutex", show(c.fn)) or n == "wait" and tname(recv_of(c)) in ("java.lang.Object", "kotlin.Any")):
            if inside(c, "While", "Do") is None or not any(True for _ in [0]):
                hit(r, "THR-08", c, f, "no loop around it")
    order(r, f, p)


def guards_bus(name, f):
    """The lock is there so that only one thread uses the bus."""
    return re.search(r"(?i)bus|port|serial|modbus|connection|client|master|io_?lock|socket", name) is not None


def by_hand(r, f, p):
    """lock.lock() ... lock.unlock()"""
    for c in nodes(f, "Call"):
        if name_of(c) not in ("lock", "acquire", "lockInterruptibly") or c.args and name_of(c) != "acquire" or recv_of(c) is None:
            continue
        t = tname(recv_of(c))
        if not (t.startswith(("java.util.concurrent.locks", "kotlinx.coroutines.sync", "java.util.concurrent.Semaphore"))):
            continue
        name, back = show(recv_of(c)), {"lock": "unlock", "acquire": "release", "lockInterruptibly": "unlock"}[name_of(c)]
        gives = [q for q in nodes(f, "Call") if name_of(q) == back and recv_of(q) is not None and show(recv_of(q)) == name]
        safe = any(q.k == "Try" and q.fin is not None and any(g is z for z in below(q.fin)) for q in nodes(f, "Try") for g in gives)
        if safe:
            for t2 in nodes(f, "Try"):
                if t2.fin is not None and any(g is z for z in below(t2.fin) for g in gives):
                    for q in below(t2.body):
                        if q.k == "Call" and q.to is not None and getattr(q.to, "suspend", False) and t.startswith("java.util") and in_coroutine(f):
                            hit(r, "COR-17", q, f, f"{name} is held while {name_of(q)} waits")
                            return
            continue
        if not gives:
            if not any(name_of(q) == back and recv_of(q) is not None and show(recv_of(q)) == name for g in (f.cls.funcs if f.cls is not None else []) for q in everything(g, "Call")):
                hit(r, "THR-03", c, f, f"{name} is never given back")
            continue
        rest = after(c)
        for s in rest:
            if any(g is z for g in gives for z in below(s)):
                break
            for q in below(s, False):
                if q.k in ("Return", "Throw") or q.k == "Binary" and q.op == "?:" and q.r.k in ("Return", "Throw"):
                    hit(r, "THR-03", q, f, f"{name} stays locked")
                    return
        for s in rest:
            if any(g is z for g in gives for z in below(s)):
                break
            for q in below(s, False):
                if q.k == "Call" and not logs(q) and not q.callee.startswith("kotlin.") or q.k in ("Sure", "Index"):
                    hit(r, "EXC-17", s, f, f"{name} stays locked when {show(q)[:40]} fails")
                    return


def order(r, f, p):
    """Two locks, once in this order and once in the other."""
    if f.cls is None or f.kind == "lambda":
        return
    table = f.cls.__dict__.setdefault("lock_orders", {})
    for name, c, g in lock_blocks(f):
        todo = [g]
        while todo:
            h = todo.pop()
            for n2, c2, g2 in lock_blocks(h):
                if n2 != name:
                    table.setdefault((name, n2), (c2, f))
                    todo.append(g2)


def crossed(r, c):
    table = c.__dict__.get("lock_orders", {})
    for (a, b), (x, g) in table.items():
        if (b, a) in table and a < b:
            hit(r, "THR-05", x, g, f"{a} and then {b} here, the other way round in {table[(b, a)][1].name}")


# ---- threads

def threads(r, f, p):
    for c in nodes(f, "Call"):
        n, y, name = name_of(c), recv_of(c), c.callee
        if name in RUNS_AWAY or name == "java.lang.Thread.start":
            if name in ("kotlin.concurrent.thread", "java.lang.Thread.new") and not (name == "java.lang.Thread.new" and not lambdas(c)):
                lo = in_loop(c)
                if lo is not None and not (lo.k == "For" and small(lo)) and not (lo.k == "Call" and name_of(lo) == "repeat"):
                    hit(r, "THR-11", c, f, f"in the loop of line {lo.line}")
            if name.endswith(("scheduleAtFixedRate", "scheduleWithFixedDelay")) and lambdas(c):
                b = lambdas(c)[0].body
                if b.body and not any(q.k == "Try" for q in b.body) and not any(name_of(q) == "runCatching" for q in below(b) if q.k == "Call") and any(q.k == "Call" and not logs(q) for q in below(b)) and "Timer" not in name:
                    hit(r, "THR-12", c, f, "after the first exception it never runs again")
        elif name in ("java.lang.Thread.run",) and not (y is not None and y.k == "Super1"):
            hit(r, "THR-13", c, f, "run() works in this thread")
        elif name in ("java.lang.Thread.stop", "java.lang.Thread.suspend", "java.lang.Thread.resume"):
            hit(r, "THR-13", c, f, n)
        elif name in ("java.util.concurrent.Executors.newCachedThreadPool",) and not is_example(f.unit.path):
            hit(r, "THR-11", c, f, "newCachedThreadPool has no upper limit")
        elif name == "java.util.concurrent.ExecutorService.submit" and unused(c) and lambdas(c):
            b = lambdas(c)[0].body
            if not any(q.k == "Try" for q in b.body):
                hit(r, "THR-12", c, f, "submit keeps the exception, and nobody asks for it")
        if n == "set" and name.startswith("java.util.concurrent.atomic.Atomic") and y is not None and c.args and any(q.k == "Call" and name_of(q) == "get" and recv_of(q) is not None and show(recv_of(q)) == show(y) for q in below(c.args[0].x)):
            hit(r, "THR-06", c, f, show(c))
    for x in nodes(f, "Post", "Unary", "Assign"):
        if x.k == "Assign" and x.op == "=" or x.k == "Unary" and x.op not in ("++", "--") or x.k == "Post" and x.op not in ("++", "--"):
            continue
        y = plain(x.l if x.k == "Assign" else x.x)
        v = y.var if y.k in ("Name", "Sel") else None
        if v is not None and v.kind == "prop" and any(a.name.endswith("Volatile") for a in getattr(v.node, "annos", ())) and not around(x, "synchronized", "withLock") and not outermost(f).anno("Synchronized"):
            if (len([w for w in v.writes]) > 1 or runs_on(f) in ("IO", "Default", "thread")):
                hit(r, "THR-06", x, f, f"{show(y)} is @Volatile, but this is three steps", [v.name])
        elif v is not None and v.kind == "prop" and v.t is not None and v.t.name in ("kotlin.Int", "kotlin.Long") and f.kind == "lambda" and taker(f) is not None and name_of(taker(f)) in BUILD and runs_on(f) in ("IO", "Default") and in_loop(taker(f)) is not None and not around(x, "synchronized", "withLock"):
            hit(r, "COR-10", x, f, f"{show(y)} from many coroutines", [v.name])
        elif v is not None and v.kind == "local" and v.captured and f.kind == "lambda" and taker(f) is not None and name_of(taker(f)) in BUILD and runs_on(f) in ("IO", "Default") and in_loop(taker(f)) is not None and not around(x, "synchronized", "withLock"):
            hit(r, "COR-10", x, f, f"{show(y)} from many coroutines", [v.name])
    for t in nodes(f, "Try"):
        for c in t.catches:
            if type_text(c.type).endswith("InterruptedException") and not c.body.ends and not any(q.k == "Call" and name_of(q) == "interrupt" for q in below(c.body)) and not in_main(f) and not ends_there(t, f):
                hit(r, "THR-10", c, f, "the wish to end is gone")
    lazily(r, f, p)


def ends_there(t, f):
    """The thread itself catches it, and there is nothing behind it: it ends, as it was told."""
    s, body = statement(t)
    own = f.name == "run" or f.kind == "lambda" and taker(f) is not None and name_of(taker(f)) in ("thread", "Thread", "submit", "execute")
    return own and in_loop(t) is None and s is not None and body and body[-1] is s


def small(lo):
    x = plain(lo.x)
    if x.k in ("Binary", "Infix"):
        return value(x.r) is not None
    return False


def lazily(r, f, p):
    """if (x == null) x = make()"""
    if f.cls is None or f.kind != "fun":
        return
    for i in nodes(f, "If"):
        x, isnull = null_test(i.cond)
        if x is None or not isnull or x.k != "Name" or x.var is None or x.var.kind != "prop" or not x.var.mut:
            continue
        sets = [s for s in i.then.body if s.k == "Assign" and plain(s.l).k == "Name" and plain(s.l).var is x.var]
        if not sets or around(i, "synchronized", "withLock"):
            continue
        v = x.var
        many = f.cls.kind in ("object", "companion") or any(runs_on(h) in ("IO", "Default", "thread") for h in f.unit.funcs if h.cls is f.cls)
        vol = any(a.name.endswith("Volatile") for a in getattr(v.node, "annos", ()))
        if many and any(q.k == "Call" for q in below(sets[0].r)) and not (vol and re.search(r"synchronized", text(f))) and not f.anno("Synchronized"):
            hit(r, "THR-09", i, f, v.name, [v.name])


NOT_SAFE = re.compile(r"kotlin\.collections\.Mutable(List|Map|Set|Collection)|java\.util\.(HashMap|ArrayList|LinkedList|LinkedHashMap|TreeMap|HashSet|LinkedHashSet)$|kotlin\.collections\.ArrayDeque$")


def within(k, c, p):
    """The class k is c, stands inside of c, or inherits from it."""
    while k is not None:
        if k is c or c.name in kinds_of(k, p):
            return True
        k = getattr(k, "outer", None) or (k.func.cls if getattr(k, "func", None) is not None else None)
    return False


def shared(r, u, c, p):
    """Properties that one thread writes and another one uses, without protection."""
    if c.kind == "interface":
        return
    for d in c.props.values():
        if d.k != "Prop" or not hasattr(d, "vars") or d.names is not None or d.by is not None and not re.search(r"LazyThreadSafetyMode\.NONE", show(d.by)):
            continue
        v = d.vars.get(d.name)
        if v is None:
            continue
        if d.by is not None:
            homes = {runs_on(x.home) for x in v.reads if getattr(x, "home", None) is not None}
            if homes & {"IO", "Default", "thread"}:
                hit(r, "THR-14", d, c.primary, d.name, [d.name])
            continue
        if any(a.name.rsplit(".", 1)[-1] in ("Volatile", "Inject", "GuardedBy", "BindView", "Autowired", "PersistenceContext", "Mock") for a in d.annos) or "lateinit" in d.mods or v.t is None or d.getter is not None and re.search(r"withLock|synchronized", c.unit.text(d.line, d.end + 3)):
            continue
        t = v.t.name
        if re.search(r"\.Mutable(StateFlow|SharedFlow|LiveData|State)$", t) and "private" not in d.mods and "internal" not in d.mods and "protected" not in d.mods and "data" not in c.mods and c.func is None and d.recv_type is None and "private" not in c.mods and "override" not in d.mods:
            hit(r, "FLW-06", d, c.primary, d.name, [d.name], once=("FLW-06", c.full))
        safe = re.search(r"Concurrent|Atomic|CopyOnWrite|Synchronized|Channel|Flow|Mutex|Lock|LiveData|State$", t) or re.search(r"synchronized(List|Map|Set)|Concurrent|CopyOnWrite", show(d.init))
        if safe:
            continue
        table = NOT_SAFE.match(t) is not None
        writes, reads = [], []
        def mine(x, h):
            """A use of this object itself, not of one that a function has just made, and not in a test."""
            y = plain(x.l) if x.k == "Assign" else plain(x.x) if x.k in ("Post", "Unary") else x
            if y.k == "Name" and c.kind not in ("object", "companion") and not within(outermost(h).cls, c, p):
                return False                        # Params().apply { name = "..." }: another object each time
            return (y.k != "Sel" or plain(y.x).k == "This" or c.kind in ("object", "companion")) and not is_test(h.unit.path)
        for w in v.writes:
            h = getattr(w, "home", None)
            if h is not None and h.kind not in ("init", "prop", "primary", "ctor") and mine(w, h):
                writes.append((w, h))
        for x in v.reads:
            h = getattr(x, "home", None)
            if h is None or h.kind in ("init", "prop", "primary", "ctor") or not mine(x, h):
                continue
            up = x.up
            if table and up is not None and (up.k == "Index" and up.x is x and up.up is not None and up.up.k == "Assign" and up.up.l is up or up.k == "Sel" and up.x is x and re.match(r"(add|put|remove|clear|set|addAll|putAll|getOrPut|removeIf|poll|offer|push|pop)\w*$", up.name)):
                writes.append((x, h))
            else:
                reads.append((x, h))
        if not d.kind == "var" and not table or not writes:
            continue
        def away(h, x):
            g = outermost(h)
            w = runs_on(h)
            if w in ("IO", "Default", "thread"):
                return "away"
            if g.name == "run" and "override" in g.mods and g.cls is not None and kinds_of(g.cls, p) & {"Thread", "Runnable"}:
                return "" if "Thread" not in kinds_of(g.cls, p) and re.search(r"\bpost(Delayed|AtTime|OnAnimation)?\(|runOnUiThread|removeCallbacks", c.unit.source) else "away"
            if re.match(r"on(Characteristic|Connection|Services|Descriptor|Mtu)\w+$", g.name) and "override" in g.mods:
                return "away"
            return "here" if w in ("", "Main") else w
        def held(x, h):
            return around(x, "synchronized", "withLock", "read", "write") is not None or outermost(h).anno("Synchronized") or locked_by_hand(x, h) or v.kind == "prop" and any(name_of(q) == "newSingleThreadExecutor" for q in ())
        ws = [(x, h, away(h, x)) for x, h in writes if not held(x, h)]
        rs = [(x, h, away(h, x)) for x, h in reads + writes if not held(x, h)]
        out = [w for w in ws if w[2] == "away"]
        here = [q for q in rs if q[2] == "here" and outermost(q[1]) is not outermost(out[0][1])] if out else []
        if not out:
            out2 = [q for q in rs if q[2] == "away"]
            here = [w for w in ws if w[2] == "here" and out2 and outermost(w[1]) is not outermost(out2[0][1])]
            out = out2 if here else []
        if out and here:
            hit(r, "THR-02" if table else "THR-01", d, c.primary, f"{d.name} is used in {outermost(out[0][1]).name} on another thread, and in {outermost(here[0][1]).name}", [d.name])


def locked_by_hand(x, h):
    """The use stands between lock() and unlock()."""
    s, body = statement(x)
    for u in [x, *ups(x)]:
        if u.k == "Try" and u.fin is not None and re.search(r"unlock\(\)|release\(\)", "\n".join(h.unit.lines[u.fin.line - 1:u.fin.end])):
            return True
    return any(q.k == "Call" and name_of(q) in ("lock", "acquire") for q in body if s is not None and q.line < s.line)


# ---- files, connections, listeners

CLOSES = {"java.io.FileInputStream.new", "java.io.FileOutputStream.new", "java.io.FileReader.new", "java.io.FileWriter.new", "java.io.BufferedReader.new", "java.io.RandomAccessFile.new", "java.util.Scanner.new", "java.net.Socket.new", "java.net.ServerSocket.new", "java.net.DatagramSocket.new", "java.io.PrintWriter.new",
          "java.util.zip.ZipInputStream.new", "java.util.zip.ZipFile.new", "java.util.zip.ZipOutputStream.new", "kotlin.io.inputStream", "kotlin.io.outputStream", "kotlin.io.bufferedReader", "kotlin.io.bufferedWriter", "kotlin.io.printWriter", "java.nio.file.Files.newInputStream", "java.nio.file.Files.newBufferedReader",
          "java.nio.file.Files.lines", "java.nio.file.Files.list", "java.nio.file.Files.walk", "java.net.URL.openStream", "android.content.ContentResolver.openInputStream", "android.content.ContentResolver.openOutputStream", "android.content.ContentResolver.query", "android.content.ContentResolver.openFileDescriptor",
          "android.database.sqlite.SQLiteDatabase.rawQuery", "android.database.sqlite.SQLiteDatabase.query", "android.content.res.AssetManager.open", "android.content.Context.openFileInput", "android.content.Context.openFileOutput", "android.content.ContextWrapper.openFileInput", "android.content.ContextWrapper.openFileOutput"}
DATABASE = {"java.sql.Connection.prepareStatement", "java.sql.Connection.createStatement", "java.sql.Connection.prepareCall", "java.sql.PreparedStatement.executeQuery", "java.sql.Statement.executeQuery", "java.sql.DriverManager.getConnection", "javax.sql.DataSource.getConnection"}
ANSWERS = {"okhttp3.Call.execute", "java.net.http.HttpClient.send0"}


def closed_later(f, c, p):
    """(is the thing closed, handed on or kept?, the variable, the first statement that can fail before close)"""
    x = c
    u = c.up
    while u is not None and (u.k in ("Paren", "Sure") or u.k == "Sel" and u.x is x and u.name in ("buffered", "bufferedReader", "reader", "source", "sink", "buffer", "asSource") or u.k == "Call" and u.fn is x):
        x, u = u, u.up
    if u is None:
        return True, None, None
    if u.k == "Sel" and u.x is x:
        n = u.name
        if n in ("use", "useLines", "close", "let", "also", "apply", "run", "readText", "readLines", "forEachLine", "closeQuietly"):
            if n in ("use", "useLines", "close", "readLines") or n in ("forEachLine",):
                return True, None, None
            if n in ("let", "also", "apply", "run"):
                ls = lambdas(u.up) if u.up is not None and u.up.k == "Call" else []
                return any(q.k in ("Sel", "Name") and q.name in ("close", "use") for l in ls for q in below(l)) or bool(ls), None, None
            return False, None, None
        return False, None, None
    if u.k == "Arg":
        w = u.up
        if w is not None and w.k == "Call" and (w.callee in CLOSES or re.search(r"\.(new)$", w.callee) and re.search(r"(Reader|Stream|Scanner|Writer|Source|Sink)\.new$", w.callee)):
            return closed_later(f, w, p)
        return True, None, None
    if u.k in ("Return", "Assign", "Binary", "If", "When", "Case", "Str", "List", "Index", "As"):
        return True, None, None
    if u.k == "Block":
        if not unused(x) or u.up is not None and u.up.k in ("Lambda", "Try", "If", "Case"):
            return not unused(x), None, None
        return False, None, None
    if u.k != "Prop" or u.names is not None or not hasattr(u, "vars") or u.home is None or u.home.kind == "prop":
        return True, None, None
    v = u.vars[u.name]
    first = None
    for q in v.reads:
        w = q.up
        while w is not None and w.k in ("Paren", "Sure"):
            w = w.up
        if w is None:
            continue
        if w.k == "Sel" and w.name in ("use", "useLines"):
            return True, None, None
        if w.k == "Sel" and w.name in ("close", "disconnect", "closeQuietly", "shutdown"):
            t = inside(w, "Try", stop=("Lambda", "Fun"))
            if t is not None and t.fin is not None and any(z is w for z in below(t.fin)):
                return True, None, None
            if q.home is not v.func:
                return True, None, None
            first = w
        elif w.k in ("Return", "Assign") and (w.k == "Return" or w.r is q) or w.k == "Arg" and w.up is not None and w.up.k == "Call" and not w.up.callee.startswith(("kotlin.io.print", "java.io.PrintStream")):
            k = w.up
            if w.k != "Arg":
                return True, None, None
            if re.search(r"(Reader|Stream|Scanner|Writer|Source|Sink)\.new$", k.callee):
                ok, _, f2 = closed_later(f, k, p)
                if ok:
                    return True, None, None
                first = first or f2
                continue
            return True, None, None
        elif w.k == "Block" or q.home is not v.func:
            return True, None, None
    return False, v, first


def around_last(f, c):
    return f.unit.source[c.stop:c.stop + 40].split("\n")[0]


def resources(r, f, p):
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        rule = "RES-01" if name in CLOSES else "RES-03" if name in DATABASE else "RES-02" if name in ANSWERS else ""
        if rule == "RES-01" and any(re.search(r"(Socket|Process|Connection|SerialPort)\.(getInputStream|getOutputStream|getErrorStream|inputStream|outputStream)$", q.callee or "") for q in below(c) if q is not c and q.k in ("Sel", "Call")):
            continue                                # closes together with its connection or program
        if rule and re.search(r"\.(asSource|asSink|asStream)\(", around_last(f, c)):
            continue                                # another object takes it over
        if rule and f.kind != "script":
            ok, v, end = closed_later(f, c, p)
            if ok:
                pass
            elif end is not None:
                s = after(statement(c)[0])
                bad = next((q for q in s if not any(z is end for z in below(q)) and any(z.k in ("Call", "Sure", "Index") and not (z.k == "Call" and logs(z)) for z in below(q))), None)
                if bad is not None and bad.line < end.line:
                    hit(r, "EXC-17", bad, f, f"{v.name} stays open when this fails", [v.name], once=("EXC-17", f.scope, v.name))
            elif not (rule == "RES-03" and n == "executeQuery") and not (n == "executeQuery"):
                hit(r, rule, c, f, show(c.fn), [v.name] if v is not None else ())
        if name in ("okhttp3.OkHttpClient.new", "okhttp3.OkHttpClient.Builder.new", "io.ktor.client.HttpClient", "java.net.http.HttpClient.newHttpClient", "java.net.http.HttpClient.newBuilder", "com.zaxxer.hikari.HikariDataSource.new", "java.util.concurrent.Executors.newFixedThreadPool", "java.util.concurrent.Executors.newSingleThreadExecutor", "retrofit2.Retrofit.Builder.new"):
            g = outermost(f)
            if g.kind == "fun" and f is g and not re.match(r"(?i)(provide|create|build|make|new|get|setup|init|configure|main|on(Create|Start))\w*|\w*(client|retrofit|api|service|module|executor|datasource)$", g.name) and not g.anno("Provides", "Bean", "Singleton", "Test") and not kept(c) and g.kind != "script" and not is_example(f.unit.path):
                hit(r, "RES-05", c, f, f"{show(c.fn)} in each call of {g.name}")
        if name in ("java.io.File.createTempFile", "kotlin.io.createTempFile", "java.nio.file.Files.createTempFile", "kotlin.io.path.createTempFile", "java.nio.file.Files.createTempDirectory"):
            u = c.up
            while u is not None and u.k in ("Paren", "Sel", "Call"):
                u = u.up
            v = u.vars[u.name] if u is not None and u.k == "Prop" and hasattr(u, "vars") and u.names is None and u.home is not None and u.home.kind != "prop" else None
            if v is not None and not any(q.up is not None and (q.up.k == "Sel" and re.match(r"delete|deleteOnExit|renameTo|deleteRecursively|deleteIfExists", q.up.name) or q.up.k in ("Return", "Assign") or q.up.k == "Arg" and not re.search(r"(Stream|Writer|Reader)\.new$", q.up.up.callee) or q.up.k == "Block" and q.home is not None) for q in v.reads):
                hit(r, "RES-06", c, f, v.name, [v.name])
        if n in ("use",) and lambdas(c) and name == "kotlin.use" or n == "use" and name == "kotlin.io.use":
            b = lambdas(c)[-1].body.body
            last = plain(b[-1]) if b else None
            if last is not None and not unused(c) and last.t is not None and (last.t.name == "kotlin.sequences.Sequence" or last.t.name.startswith("java.util.stream.") and last.t.name.endswith("Stream")):
                hit(r, "RES-09", c, f, f"{show(last)} is read only after the end")
        if n == "write" and name in ("java.io.FileOutputStream.write", "java.io.OutputStream.write", "java.io.BufferedOutputStream.write"):
            durable(r, f, c)
    for s in nodes(f, "Assign"):
        if s.l.k == "Sel" and s.l.name == "autoCommit" and value(s.r) is False and "rollback" not in text(outermost(f)):
            hit(r, "RES-04", s, f, "rollback is missing")
    for c in nodes(f, "Call"):
        if c.callee in ("java.sql.Connection.setAutoCommit", "android.database.sqlite.SQLiteDatabase.beginTransaction") and (value(c.args[0].x) is False if c.args else True):
            back = "rollback" if c.args else "endTransaction"
            if back not in text(outermost(f)):
                hit(r, "RES-04", c, f, f"{back} is missing")
            elif not c.args and not any(t.fin is not None and "endTransaction" in text_of(f, t.fin) for t in nodes(f, "Try")):
                hit(r, "RES-04", c, f, "endTransaction does not stand in finally")


def kept(c):
    """The new object goes into a property."""
    s = statement(c)[0]
    return s is not None and (s.k == "Assign" and plain(s.l).k in ("Name", "Sel") and plain(s.l).var is not None and plain(s.l).var.kind == "prop" or s.k == "Return") or any(u.k == "Binary" and u.op == "?:" for u in ups(c)) or c.home.kind != "fun" and taker(c.home) is not None and name_of(taker(c.home)) == "lazy"


def durable(r, f, c):
    """State that must survive a loss of power."""
    g = outermost(f)
    if re.search(r"(?i)save|persist|store|checkpoint|commit", g.name) and re.search(r"(?i)state|setpoint|config|checkpoint|settings|counter|total|recipe", text(g)) and not re.search(r"\.sync\(\)|fd\.sync|force\(true\)|AtomicFile", text(g)):
        hit(r, "RES-10", c, f, "without fd.sync() the bytes can still be in memory")


PAIRS = {"registerReceiver": "unregisterReceiver", "registerListener": "unregisterListener", "requestLocationUpdates": "removeUpdates|removeLocationUpdates", "registerOnSharedPreferenceChangeListener": "unregisterOnSharedPreferenceChangeListener", "registerNetworkCallback": "unregisterNetworkCallback",
         "registerDefaultNetworkCallback": "unregisterNetworkCallback", "bindService": "unbindService", "registerContentObserver": "unregisterContentObserver", "registerCallback": "unregisterCallback", "startScan": "stopScan", "addOnGlobalLayoutListener": "removeOnGlobalLayoutListener"}


def holds(r, u, c, p):
    """Listeners that nobody takes away, and work that is left to finalize."""
    src = u.text(c.line, c.end)
    for f in c.funcs:
        for q in everything(f, "Call"):
            n = name_of(q)
            if n == "startScan" and "android.bluetooth" not in u.source or n == "registerReceiver" and "BroadcastReceiver" not in u.source and not q.callee.startswith(("android.", "androidx.")):
                continue
            if n in PAIRS and (q.callee.startswith(("android.", "androidx.", "com.google.android")) or q.callee.startswith("?") or q.callee == n) and not re.search(PAIRS[n], src) and not re.search(PAIRS[n], u.source):
                if n == "registerReceiver" and q.args and is_null(q.args[0].x) or kinds_of(c, p) & {"Application"} or c.kind == "object" and n not in ("startScan",):
                    continue
                if around(q, "callbackFlow", "DisposableEffect", "suspendCancellableCoroutine") or not ends_once(c, p) and n != "startScan" and outermost(f).kind != "fun":
                    continue
                hit(r, "BLE-10" if n == "startScan" else "RES-07", q, f, f"{PAIRS[n].split('|')[0]} is missing", once=("RES-07", c.full, n))
        if f.name == "finalize" and not f.params and f.body is not None and f.body.body and any(x.k == "Call" and (not logs(x) or re.search(r"(?i)close|stop|valve|save", show(x))) for x in below(f.body)):
            hit(r, "RES-08", f.node, f, "finalize may never run")


__all__ = ["arg", "composable", "ends_way", "names_in", "rtype", "uses", "name_given"]
