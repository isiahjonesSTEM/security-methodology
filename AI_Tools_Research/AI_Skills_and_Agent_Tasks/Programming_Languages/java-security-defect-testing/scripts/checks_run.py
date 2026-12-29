"""Checks on threads and locks, on files, connections and memory, and on quality and maintainability."""
import re

from flow import INTS, NUMBERS
from jlook import annos, body_text, calls, code_of, const, inside, is_null, key, kind, link, news, nodes, returned, same, short, stmts, taint, text_of, ups
from jmodel import dotted, show

PLAIN = {"HashMap", "ArrayList", "LinkedList", "HashSet", "TreeMap", "TreeSet", "LinkedHashMap", "LinkedHashSet", "ArrayDeque", "PriorityQueue", "StringBuilder", "WeakHashMap", "BitSet", "IdentityHashMap", "EnumMap"}
BOXES = PLAIN | {"Map", "List", "Set", "Collection", "Queue", "Deque", "ConcurrentHashMap", "ConcurrentMap", "Vector", "Hashtable", "CopyOnWriteArrayList", "ConcurrentLinkedQueue"}
UNSAFE_TIME = {"SimpleDateFormat", "DateFormat", "Calendar", "GregorianCalendar", "NumberFormat", "DecimalFormat", "MessageFormat"}
ATOMIC = re.compile(r"^(Atomic\w+|LongAdder|DoubleAdder|\w*Lock|Semaphore|CountDownLatch|CyclicBarrier|Phaser|ThreadLocal\w*|Concurrent\w+|CopyOnWrite\w+|\w*BlockingQueue|\w*BlockingDeque|ExecutorService|ScheduledExecutorService|Executor|Logger|Log|Object|Thread|Condition|ReadWriteLock|VarHandle)$")
SERVLET = {"HttpServlet", "GenericServlet", "Servlet", "Filter", "HttpFilter", "HttpServletRequestWrapper"}
SHARED_ANNO = {"Controller", "RestController", "Service", "Component", "Repository", "Singleton", "ApplicationScoped", "WebServlet", "WebFilter", "Path", "Configuration", "ServerEndpoint", "Startup"}
REQUEST = re.compile(r"^(do(Get|Post|Put|Delete|Head|Options|Trace|Patch|Filter)|service|handle|onMessage)$")
MAPPING = re.compile(r"^(Request|Get|Post|Put|Delete|Patch|Message)Mapping$|^(GET|POST|PUT|DELETE|PATCH|HEAD|Scheduled|Async|EventListener|KafkaListener|JmsListener|OnMessage)$")
WAITS = {"Future": {"get"}, "CompletableFuture": {"get", "join"}, "Thread": {"join"}, "CountDownLatch": {"await"}, "BlockingQueue": {"take", "put"}, "LinkedBlockingQueue": {"take", "put"}, "ArrayBlockingQueue": {"take", "put"}, "Semaphore": {"acquire"}, "CyclicBarrier": {"await"}, "Process": {"waitFor"}, "Exchanger": {"exchange"}, "Condition": {"await"}}
SLOW = {"sleep", "accept", "connect", "executeQuery", "executeUpdate", "readLine", "send", "receive", "waitFor", "join", "readAllBytes", "getInputStream", "openStream", "getResponseCode", "readHoldingRegisters", "readCoils", "writeRegister", "copy"}
OPEN_NEW = re.compile(r"^(File|Buffered|Data|Object|Zip|Jar|GZIP|Print|Input|Output|Random|Audio|Cipher|Checked|Pushback|LineNumber|Sequence|Deflater|Inflater|Digest)\w*(Stream|Reader|Writer|File)$|^(PrintWriter|Scanner|Socket|ServerSocket|DatagramSocket|MulticastSocket|SSLSocket|ZipFile|JarFile|RandomAccessFile|Formatter|URLClassLoader|FileHandler|SerialPort|Jedis|CSVReader|CSVWriter|InitialContext|InitialDirContext|InitialLdapContext)$")
MEMORY = re.compile(r"^(String|ByteArray|CharArray|StringBuffer|Piped)\w*")
OPEN_CALL = {"DriverManager": {"getConnection"}, "DataSource": {"getConnection"}, "Connection": {"createStatement", "prepareStatement", "prepareCall"}, "Statement": {"executeQuery"}, "PreparedStatement": {"executeQuery"}, "URL": {"openStream"}, "Files": {"newInputStream", "newOutputStream", "newBufferedReader", "newBufferedWriter", "newByteChannel", "newDirectoryStream"}, "FileChannel": {"open"}, "SocketChannel": {"open"}, "ServerSocketChannel": {"open"}, "DatagramChannel": {"open"}, "Selector": {"open"},
             "ServerSocket": {"accept"}, "SessionFactory": {"openSession"}, "EntityManagerFactory": {"createEntityManager"}, "IO": {"getDBConnection"}, "SSLSocketFactory": {"createSocket"}, "SocketFactory": {"createSocket"}, "Socket": set(), "SQLiteOpenHelper": {"getReadableDatabase", "getWritableDatabase"}, "SQLiteDatabase": {"rawQuery", "query"}, "ContentResolver": {"query"}, "AssetManager": {"open"}, "Context": {"openFileInput", "openFileOutput"}}
CLOSE = {"close", "disconnect", "shutdown", "release", "closeQuietly", "safeClose", "dispose", "destroy"}


def run(r, u, project):
    link(u)
    for c in u.all_types:
        klass(r, u, c, project)
        for m in c.methods:
            if m.body is not None:
                for part in (threads, locks, resources, quality, unused, flow_quality):
                    part(r, u, c, m, project)
    whole_file(r, u, project)


JDBC = {"getConnection", "createStatement", "prepareStatement", "prepareCall", "executeQuery", "getDBConnection", "openSession", "createEntityManager"}


def hit(r, rule, node, m, note="", names=(), once=None):
    r.hit("JAVA-" + rule, node if isinstance(node, int) else getattr(node, "at", None) or node.line, m, note, names, once=once)


def supers(project, u, c):
    out = {s.short for s in c.supers()}
    for a in project.ancestors(c):
        a = a.full if hasattr(a, "full") else a
        out.add(a.rsplit(".", 1)[-1])
    return out


def why_shared(project, u, c):
    """Why objects of this class are used by several threads, or None."""
    got = getattr(c, "shared_", 0)
    if got != 0:
        return got
    s, a = supers(project, u, c), set(annos(c))
    out = None
    if s & SERVLET:
        out = "a servlet or filter serves many requests at once"
    elif a & SHARED_ANNO and not any(x.short == "Scope" or x.short.endswith(("RequestScoped", "SessionScoped")) for x in c.annos):
        out = "one object serves all requests"
    c.shared_ = out
    return out


def in_thread(project, u, c):
    """Methods and code blocks of this class that run in a thread of their own: (methods, lambda and anonymous bodies)."""
    got = getattr(c, "threaded_", None)
    if got is not None:
        return got
    names, blocks = set(), []
    s = supers(project, u, c)
    if s & {"Runnable", "Thread", "TimerTask", "Callable", "SwingWorker", "Service", "AsyncTask"}:
        names |= {"run", "call", "doInBackground"}
    for m in c.methods:
        if annos(m).keys() & {"Scheduled", "Async"}:
            names.add(m.name)
        if m.body is None:
            continue
        for e in nodes(m, "New", "Call"):
            who = e.type.short if e.k == "New" else e.name
            if who in ("Thread", "submit", "execute", "schedule", "scheduleAtFixedRate", "scheduleWithFixedDelay", "supplyAsync", "runAsync", "startVirtualThread", "start"):
                for x in e.args:
                    if x.k == "Lambda":
                        blocks.append(x)
                    elif x.k == "Ref" and dotted(x.target) in ("this", c.name):
                        names.add(x.name)
    calls_of = {m.name: {n.name for n in nodes(m, "Call") if n.target is None or n.target.k == "This"} for m in c.methods if m.body is not None}
    for x in blocks:
        names |= {n.name for n in x.walk() if n.k == "Call" and (n.target is None or n.target.k == "This")} & {m.name for m in c.methods if "private" in m.mods}
    for _ in range(4):
        more = {n for a in names for n in calls_of.get(a, ())} & {m.name for m in c.methods if "private" in m.mods}
        if more <= names:
            break
        names |= more
    c.threaded_ = ({n for n in names if n in calls_of}, blocks)
    return c.threaded_


def held(m, seen=()):
    """Is a lock held whenever this method runs? True when each call inside the file holds one."""
    got = getattr(m, "held_", None)
    if got is None:
        if m in seen or "public" in m.mods or m.name in ("<init>", "<clinit>", "run", "call"):
            return False
        at = [(e, x) for x in m.cls.unit.methods if x.body is not None and x is not m for e in calls(x, m.name) if len(e.args) == len(m.params)]
        got = bool(at) and all(guarded(e, x, seen + (m,)) for e, x in at)
        if not seen:
            m.held_ = got
    return got


def guarded(n, m, seen=()):
    """Is a lock held here?"""
    if m is not None and "synchronized" in m.mods or inside(n, "Sync") is not None or m is not None and held(m, seen):
        return True
    if m is None or m.body is None:
        return False
    locked = [e for e in calls(m, "lock", "lockInterruptibly", "tryLock", "writeLock", "readLock") if e.line <= n.line]
    done = [e for e in calls(m, "unlock") if e.line >= n.line]
    return bool(locked and done)


def field_uses(c, name, m):
    """(node, is this a write) for a field in a method."""
    local = {p.name for p in m.params} | {v.name for l in m.body.walk() if l.k == "Local" for v in l.vars}
    out = []
    for n in m.body.walk():
        if n.k == "Name" and n.name == name and name not in local or n.k == "Field" and n.name == name and (n.target.k == "This" or dotted(n.target) in (c.name, c.name + ".this")):
            up = n.up
            if n.k == "Name" and up is not None and up.k == "Field":
                pass
            write = up is not None and (up.k == "Assign" and up.left is n or up.k == "Unary" and up.op in ("++", "--"))
            out.append((n, write))
    return out


def klass(r, u, c, project):
    shared = why_shared(project, u, c)
    names, blocks = in_thread(project, u, c)
    methods = [m for m in c.methods if m.body is not None]
    lockable = any("synchronized" in m.mods or any(True for _ in nodes(m, "Sync")) for m in methods)
    for f in c.fields:
        t = f.type.short
        shared_field = "static" in f.mods and c.kind in ("class", "enum") or shared
        if t in UNSAFE_TIME and not f.type.dims and shared_field:
            uses = [(m, n) for m in methods for n, w in field_uses(c, f.name, m)]
            if any(not guarded(n, m) for m, n in uses) or not uses and "private" not in f.mods:
                r.hit("JAVA-TIM-01", f.line, None, f"{c.name}.{f.name}" + (f"; {shared}" if shared else "; static"), [f.name])
        made = f.init.type.short if f.init is not None and f.init.k == "New" else None
        if made in PLAIN and not f.type.dims and (names or blocks or shared):
            writes = [(m, e) for m in methods if m.name != "<init>" for e in nodes(m, "Call") if e.target is not None and dotted(e.target) in (f.name, "this." + f.name) and e.name in ("put", "add", "remove", "clear", "append", "push", "pop", "poll", "offer", "putAll", "addAll", "set")]
            bare = [(m, e) for m, e in writes if not guarded(e, m)]
            if bare and (shared or len({m.name for m, _ in writes} | {m.name for m in methods if field_uses(c, f.name, m)}) > 1):
                hit(r, "COL-05", bare[0][1], bare[0][0], f"{f.name} is a {made}; {shared or 'used by several threads'}", [f.name])
        if ("static" in f.mods or shared) and made in BOXES and "private" in f.mods | {"private"}:
            adds = [(m, e) for m in methods if m.name not in ("<init>", "<clinit>") for e in calls(m, "put", "add", "putIfAbsent", "computeIfAbsent", "offer", "addLast") if e.target is not None and dotted(e.target) in (f.name, "this." + f.name, c.name + "." + f.name)]
            if adds and not re.search(rf"\b{re.escape(f.name)}\s*\.\s*(remove|clear|poll|evict|removeIf|pop|take|retainAll|size)\w*\s*\(", u.source) and f.type.short not in ("Properties",):
                hit(r, "COL-12", adds[0][1], adds[0][0], f"{c.name}.{f.name} is filled here and never emptied", [f.name])
        if f.mods & {"final", "volatile"} or "enum" in f.mods or ATOMIC.match(t):
            for m in methods:
                for n, w in field_uses(c, f.name, m) if "volatile" in f.mods else ():
                    if w and (n.up.k == "Unary" or n.up.k == "Assign" and (n.up.op != "=" or any(x.k == "Name" and x.name == f.name for x in n.up.right.walk()))) and not guarded(n, m) and (t in NUMBERS or t in INTS):
                        hit(r, "CON-04", n, m, f"volatile {f.name}", [f.name])
            continue
        # a plain field with several threads
        if shared and "Autowired" not in annos(f) and "Inject" not in annos(f) and "Value" not in annos(f) and "Resource" not in annos(f):
            for m in methods:
                if m.name in ("<init>", "init", "destroy", "afterPropertiesSet") or annos(m).keys() & {"PostConstruct", "Autowired", "Inject", "PreDestroy", "Bean", "Activate", "Deactivate", "Modified", "Reference"} or re.match(r"(set|unset|bind|unbind)[A-Z]|(de)?activate$|modified$|updated?$", m.name):
                    continue
                w = [n for n, w in field_uses(c, f.name, m) if w and not guarded(n, m)]
                if w:
                    request = REQUEST.match(m.name) or any(MAPPING.match(a) for a in annos(m)) or any(p.type.short in ("HttpServletRequest", "ServletRequest") for p in m.params)
                    step = w[0].up.k == "Unary" or w[0].up.k == "Assign" and w[0].up.op != "="
                    if step:
                        hit(r, "CON-04", w[0], m, f"{f.name}; {shared}", [f.name])
                    elif request:
                        hit(r, "WEB-16", w[0], m, f"{f.name}; {shared}", [f.name])
                    else:
                        hit(r, "CON-03", w[0], m, f"{f.name}; {shared}", [f.name], once=(c.full, "shared"))
                    break
        elif names or blocks:
            here, there = [], []
            for m in methods:
                if m.name in ("<init>", "<clinit>"):
                    continue
                for n, w in field_uses(c, f.name, m):
                    block = next((b for b in blocks if any(x is b for x in ups(n))), None)
                    (here if block is not None or m.name in names else there).append((m, n, w))
            if here and there and any(w for _, _, w in here + there):
                bare = [(m, n, w) for m, n, w in here + there if not guarded(n, m)]
                if bare:
                    m, n, w = sorted(bare, key=lambda x: (not x[2], x[1].line))[0]
                    step = w and (n.up.k == "Unary" or n.up.k == "Assign" and n.up.op != "=")
                    hit(r, "CON-04" if step else "CON-03", n, m, f"{f.name} is used in {here[0][0].name}() of the thread and in {there[0][0].name}()", [f.name])
            elif here and "static" in f.mods:
                w = [(m, n) for m, n, w in here if w and not guarded(n, m)]
                if w:
                    step = w[0][1].up.k == "Unary" or w[0][1].up.k == "Assign" and w[0][1].up.op != "="
                    hit(r, "CON-04" if step else "CON-03", w[0][1], w[0][0], f"static {f.name}, changed by each thread", [f.name])
        if lockable and not ("static" in f.mods and f.type.short == c.name) and not shared and not (f.mods & {"final", "volatile"}):
            safe = [(m, n, w) for m in methods if m.name != "<init>" for n, w in field_uses(c, f.name, m) if guarded(n, m)]
            bare = [(m, n, w) for m in methods if m.name not in ("<init>", "<clinit>") for n, w in field_uses(c, f.name, m) if not guarded(n, m)]
            if any(w for _, _, w in safe) and bare:
                m, n, w = sorted(bare, key=lambda x: (not x[2], x[1].line))[0]
                pair = re.match(r"(get|is|set)[A-Z]", m.name) and any(re.match(r"(get|is|set)[A-Z]", x[0].name) for x in safe)
                hit(r, "CON-23" if pair else "CON-03", n, m, f"{f.name} is set under a lock in {next(x for x in safe if x[2])[0].name}(), and used here without it", [f.name], once=(c.full, "unlocked"))
    # listeners that stay
    for m in methods:
        if m.name in ("<init>", "onCreate", "onResume", "onStart", "init", "start"):
            for e in calls(m):
                if re.match(r"(add|register)\w*(Listener|Observer|Receiver|Callback|Handler)$", e.name) and e.args and e.target is not None:
                    off = "remove" + e.name[3:] if e.name.startswith("add") else "un" + e.name
                    root = dotted(e.target) or show(e.target)
                    far = re.search(r"getInstance|[Mm]anager|[Bb]us|[Ss]ystem|[Rr]egistry|static", root) or root and root[:1].isupper() or e.target.k == "Name" and e.target.name in {p.name for p in m.params} and m.name == "<init>"
                    if far and off not in u.source:
                        hit(r, "RES-09", e, m, f"{off} is never called", [root if root.isidentifier() else ""])
    if "Activity" in " ".join(supers(project, u, c)):
        for k in c.types if hasattr(c, "types") else ():
            if "static" not in k.mods and supers(project, u, k) & {"Handler", "AsyncTask", "Thread", "Runnable"}:
                r.hit("JAVA-RES-09", k.line, None, f"{k.name} keeps {c.name} alive", [k.name])
    for f in c.fields:
        if "static" in f.mods and re.search(r"(Activity|Context|View|Fragment)$", f.type.short) and "android" in u.source:
            r.hit("JAVA-RES-09", f.line, None, f"static {f.name} keeps a screen alive", [f.name])
    # executors and timers
    for f in c.fields:
        x = f.init
        if x is not None and (x.k == "Call" and show(x.target).endswith("Executors") or x.k == "New" and x.type.short in ("Timer", "ThreadPoolExecutor", "ScheduledThreadPoolExecutor")):
            if not re.search(rf"\b{re.escape(f.name)}\s*\.\s*(shutdown|shutdownNow|close|cancel)\s*\(", u.source) and not (x.k == "New" and x.args and const(x.args[-1]) is True) and "Bean" not in u.source:
                r.hit("JAVA-CON-21", f.line, None, f"{f.name} is never stopped", [f.name])
    # quality of the class
    if c.end - c.line > 2000 or len(c.methods) > 100:
        r.hit("JAVA-QLT-02", c.line, None, f"{c.name}: {c.end - c.line + 1} lines, {len(c.methods)} methods")
    if not c.local and c.kind == "class":
        text = u.source
        for m in methods:
            if "private" in m.mods and m.name not in ("<init>", "readObject", "writeObject", "readResolve", "writeReplace", "readObjectNoData", "$jacocoInit") and not m.annos:
                if len(re.findall(rf"(?<![\w$]){re.escape(m.name)}(?![\w$])", code_of(u))) < 2 and m.name not in re.findall(r'"(\w+)"', text):
                    hit(r, "QLT-03", m.line, m, f"nobody calls {m.name}()", [m.name])
    for f in c.fields:
        if "private" in f.mods and not f.annos and c.kind != "record" and not annos(c).keys() & {"Data", "Getter", "Value", "Builder", "SuperBuilder", "XmlRootElement", "XmlAccessorType", "Entity", "ToString", "EqualsAndHashCode"} and f.name not in ("serialVersionUID", "serialPersistentFields") and "enum" not in f.mods and len(re.findall(rf"(?<![\w$]){re.escape(f.name)}(?![\w$])", code_of(u))) < 2:
            r.hit("JAVA-QLT-04", f.line, None, f"field {f.name} is never read", [f.name])
    for x in [c] + c.methods:
        a = annos(x).get("SuppressWarnings")
        if a is not None and "all" in re.findall(r'"([\w-]+)"', text_of(u, a.line, a.line + 1)):
            r.hit("JAVA-QLT-13", a.line, x if x is not c else None, '@SuppressWarnings("all")')


def threads(r, u, c, m, project):
    src = body_text(m)
    shared = why_shared(project, u, c)
    for e in calls(m, "run"):
        k = short(e)
        own = project.look(k, u) if k else None
        if not e.args and e.target is not None and e.target.k not in ("Super", "This") and (k == "Thread" or own is not None and "Thread" in supers(project, u, own)) and m.name != "run":
            hit(r, "CON-01", e, m, show(e), [dotted(e.target) or ""])
    for s in nodes(m, "If"):
        x = s.cond
        if x.k == "Binary" and x.op == "==" and (is_null(x.right) or is_null(x.left)):
            who = dotted(x.left if is_null(x.right) else x.right)
            for y in s.then.walk(into_classes=False):
                if y.k == "Sync" and any(z.k == "If" and z.cond.k == "Binary" and z.cond.op == "==" and who in (dotted(z.cond.left), dotted(z.cond.right)) for z in y.body.walk()):
                    f = c.field((who or "").split(".")[-1])
                    if f is not None and "volatile" not in f.mods and "final" not in f.mods:
                        hit(r, "CON-02", s, m, f"{who} is not volatile", [who])
            f = c.field((who or "").split(".")[-1])
            if f is not None and "static" in f.mods and "final" not in f.mods and not guarded(s, m) and any(n.k == "Assign" and dotted(n.left) == who and n.right.k in ("New", "Call") for n in s.then.walk(into_classes=False)) and not any(n.k == "Sync" for n in s.then.walk()):
                hit(r, "CON-20", s, m, f"{who} can be made twice", [who])
    for e in calls(m, "stop", "suspend", "resume", "destroy", "countStackFrames"):
        if short(e) in ("Thread", "ThreadGroup"):
            hit(r, "CON-12", e, m, show(e), [dotted(e.target) or ""])
    request = REQUEST.match(m.name) and (shared or any("Request" in p.type.short for p in m.params)) or any(MAPPING.match(a) for a in annos(m))
    ejb = set(annos(c)) & {"Stateless", "Stateful", "MessageDriven", "Singleton"} and "ejb" in u.source
    for e in news(m, "Thread", "Timer") + calls(m, "newCachedThreadPool", "startVirtualThread"):
        if request or ejb or shared and "servlet" in shared:
            hit(r, "CON-25", e, m, show(e))
        if (request or inside(e, "While", "For") is not None and re.search(r"\.accept\s*\(|\.receive\s*\(|\.take\s*\(|readLine", src)) and not (ejb or shared and "servlet" in shared):
            hit(r, "CON-13", e, m, show(e))
        elif e.k == "Call" and e.name == "newCachedThreadPool" and re.search(r"accept\s*\(|[Rr]equest|[Cc]lient", u.source):
            hit(r, "CON-13", e, m, "a new thread for each task, without a limit")
    if ejb:
        for s in nodes(m, "Sync"):
            hit(r, "CON-25", s, m, "synchronized in an EJB")
    for e in calls(m, "set"):
        f = c.field((dotted(e.target) or "").split(".")[-1]) if e.target is not None else None
        if f is not None and f.type.short.endswith("ThreadLocal") and (shared or re.search(r"Executor|Servlet|@(Async|Scheduled)|Filter", u.source)) and not re.search(rf"\b{f.name}\s*\.\s*(remove|unset)\s*\(", u.source):
            hit(r, "CON-16", e, m, f"{f.name}.remove() is never called", [f.name])
    for e in calls(m, "get", "join", "await", "take", "acquire", "waitFor", "put", "wait", "exchange"):
        k = short(e)
        want = WAITS.get(k) or (WAITS["Future"] if k.endswith("Future") else ())
        few = len(e.args) == (1 if e.name in ("put", "exchange") else 0)
        if e.name in ("take", "put") and inside(e, "While", "For", "Do") is not None or k == "Condition" and inside(e, "While", "Do", "For") is not None:
            continue                          # a worker that waits for work, or a wait that checks its condition
        if e.name in want and few and not (e.name == "acquire" and e.args):
            hit(r, "CMD-05" if k == "Process" else "CON-17", e, m, show(e), [dotted(e.target) or ""])
            if e.name in ("get", "join", "take") and k in ("Future", "CompletableFuture") and pool_inside(e, m):
                hit(r, "CON-15", e, m, show(e))
    for e in calls(m, "sleep"):
        if show(e.target) in ("Thread", "TimeUnit.SECONDS", "TimeUnit.MILLISECONDS") and inside(e, "While", "For", "Do") is None:
            block = next((b for b in ups(e) if b.k == "Block"), None)
            before = [s for s in block.stmts if s.line < e.line] if block else []
            outer = inside(block, "Try") if block is not None else None
            if outer is not None and not before:
                b2 = next((b for b in ups(outer) if b.k == "Block"), None)
                before = [s for s in b2.stmts if s.line < outer.line] if b2 else []
            if before and any(n.k == "Call" and n.name in ("start", "submit", "execute", "runAsync") for n in before[-1].walk()):
                hit(r, "CON-18", e, m, show(e))
    for e in calls(m, "scheduleAtFixedRate", "scheduleWithFixedDelay", "schedule"):
        x = e.args[0] if e.args else None
        if e.name != "schedule" or short(e) == "Timer" and len(e.args) == 3:
            body = x.body if x is not None and x.k == "Lambda" else None
            if x is not None and x.k == "Ref" and dotted(x.target) == "this":
                g = next((y for y in c.methods if y.name == x.name and y.body is not None), None)
                body = g.body if g else None
            elif x is not None and x.k in ("New", "Name"):
                t = x.type if x.k == "New" else getattr(getattr(x, "v", None), "t", None)
                own = project.look(t.name, u) if t is not None else None
                if x.k == "New" and x.body is not None:
                    own = x.body if hasattr(x.body, "methods") else None
                g = next((y for y in own.methods if y.name == "run" and y.body is not None), None) if own is not None else None
                body = g.body if g else None
            if body is not None and not any(n.k == "Try" and any({"Exception", "Throwable", "RuntimeException"} & {t.short for t in k.types} for k in n.catches) for n in body.walk()) and any(n.k == "Call" for n in body.walk()):
                hit(r, "CON-24", e, m, show(e))
    # containsKey, get, put
    for e in calls(m, "containsKey", "get"):
        box = dotted(e.target) if e.target is not None else None
        f = c.field((box or "").split(".")[-1])
        cond = inside(e, "If")
        if f is None or cond is None or not any(x is e for x in cond.cond.walk()) or f.type.short not in BOXES or guarded(e, m):
            continue
        many = shared or f.type.short.startswith("Concurrent") or (f.init is not None and f.init.k in ("New", "Call") and re.search("Concurrent|synchronizedMap", show(f.init))) or in_thread(project, u, c) != (set(), [])
        neg = any(n.k == "Call" and n.name in ("put", "remove") and dotted(n.target) == box for n in cond.walk(into_classes=False))
        if many and neg:
            hit(r, "COL-06", e, m, f"{show(e)} and then a change of {box}", [box])


def pool_inside(e, m):
    """Is this wait inside a task given to the same pool as the task it waits for?"""
    lam = next((x for x in ups(e) if x.k == "Lambda" and x.up is not None and x.up.k == "Call" and x.up.name in ("submit", "execute", "invokeAll")), None)
    if lam is None:
        return False
    pool = dotted(lam.up.target)
    return any(n.k == "Call" and n.name == "submit" and dotted(n.target) == pool for n in lam.walk())


LOCKS = {"Lock", "ReentrantLock", "StampedLock", "ReadLock", "WriteLock", "ReentrantReadWriteLock", "ReadWriteLock"}


def locks(r, u, c, m, project):
    # synchronized blocks
    for s in nodes(m, "Sync"):
        what = s.lock if hasattr(s, "lock") else getattr(s, "e", None)
        name = dotted(what) if what is not None else None
        if not s.body.stmts:
            hit(r, "CON-19", s, m)
        f = c.field((name or "").split(".")[-1]) if name else None
        t = kind(what) if what is not None else ""
        if t in ("String", "Integer", "Long", "Boolean", "Double", "Short", "Byte", "Character") or what is not None and what.k == "Lit" or what is not None and what.k == "Call" and what.name in ("getClass", "intern") or f is not None and f.mods & {"public", "protected"} or what is not None and what.k == "ClassLit" and show(what).split(".")[0] != c.name:
            hit(r, "CON-09", s, m, f"lock on {show(what)}", [name or ""])
        if f is not None and "final" not in f.mods and any(n.k == "Assign" and (dotted(n.left) or "").split(".")[-1] == f.name for x in c.methods if x.body is not None and x.name != "<init>" for n in nodes(x, "Assign")):
            hit(r, "CON-10", s, m, f"{name} gets a new object", [name])
        if what is not None and what.k == "Name" and f is None and any(v.name == what.name and v.init is not None and v.init.k == "New" for l in nodes(m, "Local") for v in l.vars):
            hit(r, "CON-10", s, m, f"{name} is new in each call, so nobody waits", [name])
        slow(r, m, s.body, s.line, "synchronized")
    if "synchronized" in m.mods:
        slow(r, m, m.body, m.line, "synchronized method")
    for e in calls(m, "wait"):
        if (e.target is None or short(e) in ("Object", "") or True) and len(e.args) <= 2 and (e.target is None or kind(e.target) not in ("Process", "Future")):
            loop = inside(e, "While", "Do", "For")
            if loop is None:
                hit(r, "CON-07", e, m, show(e))
            if not e.args and loop is not None and False:
                hit(r, "CON-17", e, m)
    for e in calls(m, "notify", "notifyAll", "wait"):
        if e.target is None and "synchronized" not in m.mods and inside(e, "Sync") is None and not c.method(e.name) if hasattr(c, "method") else False:
            hit(r, "CON-14", e, m, f"{e.name}() without the lock")
        elif e.target is not None and e.target.k in ("Name", "Field") and not e.args and inside(e, "Sync") is None and e.name != "wait" and short(e) == "Object":
            hit(r, "CON-14", e, m, f"{show(e)} without the lock")
        if e.name == "notify" and not e.args:
            hit(r, "CON-08", e, m, show(e))
    # Lock objects
    held = {}
    for e in calls(m, "lock", "lockInterruptibly", "unlock", "tryLock"):
        box = show(e.target) if e.target is not None else ""
        if short(e) in LOCKS or e.target is not None and e.target.k == "Call" and e.target.name in ("readLock", "writeLock"):
            held.setdefault(box, []).append(e)
    for box, es in held.items():
        take = [e for e in es if e.name in ("lock", "lockInterruptibly", "tryLock") and inside_closure(e, m)]
        give = [e for e in es if e.name == "unlock" and inside_closure(e, m)]
        fin = [e for e in give if in_finally(e)]
        if take and not fin and not re.search(r"^(try|read|write|fully)?[lL]ock([A-Z_]|$)|[aA]cquire|Lock$", m.name):
            if give and take[0].line < give[0].line:
                hit(r, "CON-06", take[0], m, f"{box}.unlock() is not in finally", [box])
            elif not give and not any(x is not m and x.body is not None and re.search(rf"{re.escape(box)}\s*\.\s*unlock\s*\(", body_text(x)) for x in c.methods):
                hit(r, "CON-06", take[0], m, f"{box}.unlock() is missing here", [box])
        if give and not take and not re.search(r"(?i)unlock|release", m.name) and not any(e.name in ("isHeldByCurrentThread",) for e in calls(m)):
            hit(r, "CON-14", give[0], m, f"{box} is not locked in this method", [box])
        flat = lambda xs: [e for e in xs if inside(e, "If", "Case", "While", "For") is None or e.name == "tryLock"]
        plain = [e for e in take if e.name != "tryLock"]
        if len(flat(plain)) >= 2 and not any(plain[0].line < g.line < plain[-1].line for g in give):
            hit(r, "CON-14", plain[1], m, f"{box} is locked twice", [box])
        if len(give) >= 2 and len(flat(give)) >= 2 and len(take) < len(flat(give)):
            hit(r, "CON-14", flat(give)[1], m, f"{box} is unlocked twice", [box])
        for a in plain:
            b = next((g for g in give if g.line > a.line), None)
            if b is not None:
                for n in nodes(m, "Call"):
                    if a.line < n.line < b.line and is_slow(n):
                        hit(r, "CON-11", n, m, f"{show(n)} while {box} is held", [box])
                        break
    order(r, u, c, m, project)


def inside_closure(e, m):
    return next((x for x in ups(e) if x.k == "Lambda"), None) is None


def in_finally(e):
    x = e
    for up in ups(e):
        if up.k == "Try" and up.fin is not None and (x is up.fin or any(y is e for y in up.fin.walk())):
            return True
        x = up
    return False


def is_slow(n):
    k = short(n)
    return n.name in SLOW and (n.name == "sleep" and show(n.target) in ("Thread", "TimeUnit.SECONDS", "TimeUnit.MILLISECONDS") or k in ("Socket", "ServerSocket", "BufferedReader", "Statement", "PreparedStatement", "URL", "HttpURLConnection", "HttpClient", "InputStream", "Process", "Thread", "RestTemplate", "ModbusClient", "OpcUaClient", "MqttClient", "DatagramSocket", "Files", "URLConnection", "ModbusMaster"))


def slow(r, m, body, line, how):
    for n in body.walk(into_classes=False, into_lambdas=False):
        if n.k == "Call" and is_slow(n) and not (n.name == "sleep" and m.name == "main"):
            hit(r, "CON-11", n, m, f"{show(n)} in {how}")
            if re.search(r"ofVirtual|newVirtualThreadPerTaskExecutor|startVirtualThread", "\n".join(m.cls.unit.lines[m.cls.line - 1:m.cls.end])):
                hit(r, "CON-22", n, m, f"{show(n)} in {how}")
            return


def lock_steps(m, c, project, depth=0):
    """Pairs of locks where the second is taken while the first is held, with the line."""
    out = []

    def go(n, have):
        for x in ([n] if n.k == "Sync" else []):
            what = x.lock if hasattr(x, "lock") else x.e
            name = lock_name(what, m, c)
            for h in have:
                if h != name:
                    out.append((h, name, x.line))
            for s in x.body.stmts:
                go(s, have + [name])
            return
        for y in n.children():
            if y.k in ("Lambda", "LocalType"):
                continue
            go(y, have)
    go(m.body, [c.name + ("" if "static" not in m.mods else ".class")] if "synchronized" in m.mods else [])
    es = sorted((e for e in calls(m, "lock", "unlock") if inside_closure(e, m) and e.target is not None), key=lambda e: (e.line, e.name))
    have = []
    for e in es:
        if in_finally(e) and e.name == "unlock":
            continue
        name = lock_name(e.target, m, c)
        if e.name == "lock":
            out += [(h, name, e.line) for h in have if h != name]
            have.append(name)
        elif name in have:
            have.remove(name)
    if "synchronized" in m.mods:
        for e in calls(m):
            g = getattr(e, "goes", None)
            if g is not None and "synchronized" in g.mods and e.target is not None and e.target.k not in ("This",) and dotted(e.target) and any(p.name == dotted(e.target) and p.type.short == c.name for p in m.params):
                out.append((c.name + ": this", c.name + ": the other one", e.line))
    return out


def lock_name(e, m, c):
    n = dotted(e) or show(e)
    n = n.replace("this.", "") if n != "this" else c.name
    f = c.field(n.split(".")[0])
    return f"{c.name}.{n}" if f is not None else n


def order(r, u, c, m, project):
    steps = getattr(c, "lock_steps_", None)
    if steps is None:
        steps = c.lock_steps_ = [(a, b, line, x) for x in c.methods if x.body is not None for a, b, line in lock_steps(x, c, project)]
    for a, b, line, x in steps:
        if x is m:
            if a.endswith(": this") and b.endswith("the other one"):
                hit(r, "CON-05", line, m, "two objects can lock each other")
                continue
            other = next((s for s in steps if s[0] == b and s[1] == a), None)
            if other is not None:
                hit(r, "CON-05", line, m, f"{a} before {b} here, the other way round in {other[3].name}() at line {other[2]}", [a.split(".")[-1], b.split(".")[-1]])


def opens(x, short_of):
    """Does this expression open something that has to be closed? Gives its kind."""
    if x is None:
        return None
    if x.k == "Cast":
        return opens(x.e, short_of)
    if x.k == "New" and x.body is None:
        t = x.type.short
        if OPEN_NEW.match(t) and not MEMORY.match(t):
            inner = [a for a in x.args if a.k == "New"]
            if re.search(r"(Stream|Reader|Writer)$|^(Scanner|Formatter)$", t) and x.args and kind(x.args[0]) not in ("String", "File", "FileDescriptor", "") and not (x.args[0].k in ("New", "Call") and opens(x.args[0], short_of)):
                return None                   # wrapped around something that somebody else opened
            if any(MEMORY.match(a.type.short) for a in inner) or any(MEMORY.match(kind(a)) for a in x.args if kind(a) != "String") or t == "Scanner" and x.args and kind(x.args[0]) == "String" or t in ("InputStreamReader", "Scanner", "BufferedReader") and x.args and ("System.in" in show(x.args[0])):
                return None
            return t
    if x.k == "Call" and x.name in OPEN_CALL.get(short_of(x), ()):
        return x.name
    return None


def resources(r, u, c, m, project):
    src = body_text(m)
    spots = []
    for s in nodes(m, "Local", "Assign"):
        for name, x, line in [(v.name, v.init, v.line) for v in s.vars] if s.k == "Local" else [(dotted(s.left), s.right, s.line)]:
            if name and x is not None:
                k = opens(x, short)
                t = inside(s, "Try")
                res = False
                while t is not None and not res:
                    res = any(q is s or any(z is s for z in q.walk()) for q in t.res)
                    t = inside(t, "Try")
                if k and not res:
                    spots.append((name, x, line, s, k))
    local = {v.name for l in nodes(m, "Local") for v in l.vars}
    for name, x, line, s, k in spots:
        if name not in local:
            f = c.field(name.replace("this.", ""))
            if f is not None and "." not in name.replace("this.", "") and not re.search(rf"\b{re.escape(f.name)}\s*\.\s*(close|disconnect|shutdown|release)\s*\(|[cC]lose\w*\([^)]*\b{re.escape(f.name)}\b", u.source) and "AutoCloseable" not in {q.short for q in c.implements} and k not in ("SerialPort",):
                hit(r, "RES-01", line, m, f"{f.name} is opened here and never closed in this class", [f.name], once=(c.full, f.name))
            continue
        # who closes it: itself, or something wrapped around it
        group, grown = {name}, True
        while grown:
            grown = False
            for n2, x2, *_ in [(v.name, v.init) for l in nodes(m, "Local") for v in l.vars if v.init is not None] + [(dotted(a.left), a.right) for a in nodes(m, "Assign")]:
                if n2 and n2 not in group and x2.k == "New" and re.search(r"(Stream|Reader|Writer|Scanner)$", x2.type.short) and any(y.k == "Name" and y.name in group for a in x2.args for y in a.walk()):
                    group.add(n2)
                    grown = True
        gone = escapes(name, group, m, c, line)
        if gone:
            continue
        ends = [e for e in calls(m) if e.name in CLOSE and (dotted(e.target) in group or any(a.k == "Name" and a.name in group for a in e.args))]
        if any(re.search(rf"\b(try)\s*\([^{{]*\b{re.escape(g)}\b", src) for g in group):
            continue
        fin = [e for e in ends if in_finally(e)]
        rule = "SQL-08" if k in JDBC else "RES-01"
        if not ends:
            hit(r, rule, line, m, f"{name} is never closed", [name])
        elif not fin and any(e.k in ("Call", "New") and e.line > line and e.line <= ends[-1].line and e not in ends and not inside_catch(e) for e in nodes(m, "Call", "New")):
            hit(r, rule, line, m, f"{name} is closed only when nothing goes wrong", [name])
    for e in news(m, "BufferedReader", "Scanner", "InputStreamReader"):
        if any(dotted(n) == "System.in" for n in e.walk()) and not in_new(e):
            name = next((v.name for l in nodes(m, "Local") for v in l.vars if v.init is e), None) or next((dotted(a.left) for a in nodes(m, "Assign") if a.right is e), None)
            if name and re.search(rf"\b{re.escape(name)}\s*\.\s*close\s*\(", src):
                at = next((x for x in calls(m, "close") if dotted(x.target) == name), e)
                hit(r, "RES-11", at, m, f"{name}.close() closes System.in for the whole program", [name])
    # things opened inside another call and never named
    for e in nodes(m, "New", "Call"):
        k = opens(e, short)
        if k and e.up is not None and e.up.k == "Call" and e.up.target is e and e.up.name not in CLOSE and e.up.name not in ("getChannel", "getFD", "lines"):
            hit(r, "SQL-08" if k in JDBC else "RES-01", e, m, f"{show(e)} has no name, so nobody can close it")
        elif k and e.k == "New" and e.up is not None and e.up.k == "Call" and any(a is e for a in e.up.args) and e.up.name in ("load", "read", "parse", "store", "copy", "loadFromXML", "readValue", "fromJson"):
            hit(r, "RES-01", e, m, f"{show(e)} has no name, so nobody can close it")
    # temporary files
    for e in calls(m, "createTempFile", "createTempDirectory"):
        name = named(e, m)
        if not re.search(r"deleteOnExit|\.delete\s*\(|deleteIfExists|Files\.delete|DELETE_ON_CLOSE|deleteRecursively|forceDelete", src) and not returned(e) and not (name and re.search(rf"return\s+{re.escape(name)}\b|this\.\w+\s*=\s*{re.escape(name)}\b", src)):
            hit(r, "RES-02", e, m, show(e), [name or ""])
        elif re.search(r"deleteOnExit", src) and not re.search(r"\.delete\s*\(|deleteIfExists|Files\.delete", src) and (REQUEST.match(m.name) or why_shared(project, u, c)):
            hit(r, "RES-02", e, m, "deleteOnExit waits for the end of the server", [name or ""])
        d = dotted(e.args[2]) if len(e.args) == 3 else None
        if d and any(dotted(x.target) == d for x in calls(m, "mkdir", "mkdirs")) and not re.search(rf"\b{re.escape(d)}\s*\.\s*set(Readable|Writable|Executable)|osixFilePermission", src):
            hit(r, "RES-03", e, m, f"{d} is made here with the usual rights, so others can write there", [d])
        if short(e) == "File" and not re.search(r"setReadable|setPosixFilePermissions|PosixFilePermission", src):
            hit(r, "RES-04", e, m, "File.createTempFile gives the usual rights, which others may read")
    for e in news(m, "File", "FileOutputStream", "FileWriter", "RandomAccessFile") + calls(m, "of", "get"):
        t = show(e, 200)
        p = next((v for a in e.args for x in a.walk() for v in [const(x)] if isinstance(v, str) and re.match(r"(?i)^(/tmp(/|$)|/var/tmp|c:[\\/]+(windows[\\/]+)?temp\b)", v)), None)
        if p and (e.k == "New" or short(e) in ("Path", "Paths")):
            hit(r, "RES-03", e, m, p)
        elif e.k == "New" and "java.io.tmpdir" in t and e.args and e.args[-1].k == "Lit":
            hit(r, "RES-03", e, m, t)
    for e in calls(m, "setReadable", "setWritable", "setExecutable"):
        if len(e.args) == 2 and const(e.args[0]) is True and const(e.args[1]) is False:
            hit(r, "RES-04", e, m, show(e), [dotted(e.target) or ""])
    for n in nodes(m, "Lit"):
        if n.type == "String" and re.fullmatch(r"[r-][w-][x-][r-][w-][x-][r-]w[x-]", n.value):
            hit(r, "RES-04", n, m, n.value)
    for e in calls(m, "openFileOutput", "getSharedPreferences", "openOrCreateDatabase"):
        if re.search(r"MODE_WORLD_(READ|WRITE)ABLE", show(e, 300)):
            hit(r, "RES-04", e, m, show(e))
    # read()
    for s in nodes(m, "Expr"):
        e = s.e
        if e.k == "Call" and e.name in ("read",) and e.args and (re.search(r"(Stream|Reader|File|Channel|Cipher\w*)$", short(e))) and short(e) != "DataInputStream" or e.k == "Call" and e.name == "read" and e.args and short(e) == "DataInputStream":
            hit(r, "RES-05", s, m, show(e), [dotted(e.args[0]) or ""])
    for s in nodes(m, "Local", "Assign", "Cast"):
        if s.k == "Cast" and s.type.name in ("byte", "char") and s.e.k == "Call" and s.e.name == "read" and not s.e.args and re.search(r"Stream|Reader|File", short(s.e)):
            name = named(s, m)
            if name and re.search(rf"\b{re.escape(name)}\s*(!=|==|>|>=)\s*-?\s*[01]\b", src) or any(y.k == "Binary" for y in ups(s)):
                hit(r, "RES-06", s, m, show(s), [name or ""])
    # check and use
    for e in calls(m, "exists", "isFile", "canRead", "canWrite", "notExists", "isDirectory", "length"):
        cond = inside(e, "If")
        name = dotted(e.target) if e.target is not None and short(e) == "File" else dotted(e.args[0]) if e.args and short(e) == "Files" else None
        if name and cond is not None and any(x is e for x in cond.cond.walk()):
            for x in m.body.walk(into_classes=False):
                if x.line >= cond.line and (x.k == "New" and x.type.short in ("FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile", "PrintWriter") and any(dotted(a) == name for a in x.args) or x.k == "Call" and x.name in ("delete", "renameTo", "createNewFile", "mkdir", "newInputStream", "newOutputStream", "readAllBytes", "write", "copy", "move", "createFile", "createDirectory") and (dotted(x.target) == name or any((dotted(a) or dotted(getattr(a, "target", None)) if a.k == "Call" and a.name in ("toPath", "getPath") else dotted(a)) == name for a in x.args))):
                    hit(r, "RES-08", e, m, f"{show(e)}, used at line {x.line}", [name])
                    break
    for t in nodes(m, "Try"):
        if t.fin is not None:
            cl = [n for n in t.fin.walk(into_classes=False) if n.k == "Call" and n.name == "close" and not n.args and n.target is not None and in_plain(n, t.fin)]
            if len(cl) > 1:
                hit(r, "RES-10", cl[1], m, f"skipped when {show(cl[0])} fails", [dotted(cl[1].target) or ""])
            elif cl and any(n.k in ("Return",) for n in t.body.walk()) and not t.catches:
                pass
    for e in calls(m, "renameTo", "move"):
        w = [v.name for l in nodes(m, "Local") for v in l.vars if re.search(r"Writer|OutputStream", v.type.short)]
        for name in w:
            closed = [x for x in calls(m, "close") if dotted(x.target) == name and x.line < e.line]
            if not closed and not re.search(rf"try\s*\([^{{]*\b{re.escape(name)}\b", src) and any(x.line < e.line and dotted(x.target) == name for x in calls(m, "write", "println", "print", "append")):
                hit(r, "RES-12", e, m, f"{name} is still open", [name])
    for e in calls(m, "halt"):
        if re.search(r"Runtime\.getRuntime\(\)", show(e.target)):
            hit(r, "RES-12", e, m, "halt() skips every buffer and shutdown hook")
    # everything into memory
    for e in calls(m, "readAllBytes", "toByteArray", "readAllLines", "readString", "toString", "readFully", "readLines"):
        k = short(e)
        if k in ("InputStream", "ServletInputStream", "Files", "IOUtils", "StreamUtils", "EntityUtils", "CharStreams", "ByteStreams", "HttpServletRequest") and not (k == "Files" and not any(taint(a) for a in e.args)):
            x = e.target if e.target is not None and e.k == "Call" and k in ("InputStream", "ServletInputStream") else e.args[0] if e.args else None
            t = show(x, 200) if x is not None else ""
            if k == "Files" or taint(x) or re.search(r"(?i)socket|request|connection|url|http|openStream|getInputStream|getEntity|response|upload|part\.", t):
                hit(r, "RES-07", e, m, show(e), [dotted(x) or ""])


def in_new(e):
    return e.up is not None and e.up.k == "New"


def inside_catch(e):
    for x in ups(e):
        if x.k == "Try" and any(any(y is e for y in k.body.walk()) for k in x.catches):
            return True
    return False


def in_plain(n, fin):
    return not any(x.k == "Try" and x.line > fin.line and x.catches for x in ups(n) if x is not fin and x.line >= fin.line)


def named(e, m):
    for up in ups(e):
        if up.k == "Local":
            return next((v.name for v in up.vars if v.init is not None and any(y is e for y in v.init.walk())), None)
        if up.k == "Assign":
            return dotted(up.left)
        if up.k in ("Block", "Return", "If"):
            return None
    return None


def escapes(name, group, m, c, line):
    """Does this method hand the resource to somebody else, who then has to close it?"""
    for n in m.body.walk():
        if n.k == "Return" and n.value is not None and (n.value.k == "Name" and n.value.name in group or n.value.k in ("New", "Cond", "Cast") and any(y.k == "Name" and y.name in group and not (y.up.k == "Call" and y.up.target is y) for y in n.value.walk())):
            return True
        if n.k == "Assign" and n.left.k in ("Field", "Index") and any(y.k == "Name" and y.name in group for y in [n.right] + [a for a in getattr(n.right, "args", [])]) or n.k == "Assign" and n.left.k == "Name" and c.field(n.left.name) and n.left.name not in {v.name for l in nodes(m, "Local") for v in l.vars} and any(y.k == "Name" and y.name in group for y in n.right.walk()):
            return True
        if n.k == "New" and n.line >= line and not re.search(r"(Stream|Reader|Writer|Scanner|InputSource|StreamSource|StreamResult|Exception|Error)$", n.type.short) and any(a.k == "Name" and a.name in group for a in n.args):
            return True
        if n.k == "Call" and n.line >= line and any(a.k == "Name" and a.name in group for a in n.args) and n.name not in CLOSE:
            g = getattr(n, "goes", None)
            if n.name in ("add", "put", "submit", "execute", "register", "setInputStream", "setSocket", "offer", "accept") or n.target is None and g is None:
                return True
            if g is not None and g.body is not None and g.params:
                i = next(i for i, a in enumerate(n.args) if a.k == "Name" and a.name in group)
                if i < len(g.params) and re.search(rf"\b{re.escape(g.params[i].name)}\s*\.\s*close\s*\(|try\s*\([^{{]*\b{re.escape(g.params[i].name)}\b|this\.\w+\s*=\s*{re.escape(g.params[i].name)}\b", body_text(g)):
                    return True
        if n.k == "Lambda" and any(y.k == "Name" and y.name in group for y in n.walk()) and n.line >= line and n.up is not None and n.up.k in ("Call", "New"):
            return True
    return False


# quality

def complexity(m):
    n = 1
    for x in m.body.walk(into_classes=False):
        if x.k in ("If", "While", "Do", "For", "ForEach", "Cond") or x.k == "Binary" and x.op in ("&&", "||") or x.k == "Case" and not x.default:
            n += 1
        elif x.k == "Try":
            n += len(x.catches)
    return n


def quality(r, u, c, m, project):
    n = complexity(m)
    if n > 25:
        hit(r, "QLT-01", m.line, m, f"{n} independent paths")
    if m.end - m.line > 200:
        hit(r, "QLT-02", m.line, m, f"{m.end - m.line + 1} lines")
    # code after the end
    for b in nodes(m, "Block") + nodes(m, "Case"):
        for a, z in zip(b.stmts, b.stmts[1:]):
            if a.k in ("Return", "Throw", "Break", "Continue") and z.k not in ("LocalType", "Empty") and b.k == "Block":
                hit(r, "QLT-03", z, m, f"after {a.k.lower()} at line {a.line}")
    # conditions
    for s in nodes(m, "If", "While", "Do", "For", "Cond"):
        x = s.cond
        if x is None:
            continue
        if x.k == "Assign":
            t = kind(x.left)
            if x.op == "=" and (t in ("boolean", "Boolean") or x.right.k == "Lit" and x.right.type == "boolean"):
                hit(r, "QLT-06", x, m, show(x), [dotted(x.left) or ""])
        else:
            for y in x.walk(into_lambdas=False):
                if y.k == "Assign" and y.op == "=" and y.up is not None and (y.up.k == "Binary" and y.up.op in ("&&", "||") or y.up.k == "Unary" and y.up.op == "!") and kind(y.left) in ("boolean",):
                    hit(r, "QLT-06", y, m, show(y), [dotted(y.left) or ""])
    # empty blocks
    for s in nodes(m, "If"):
        for b, what in ((s.then, "if"), (s.other, "else")):
            if b is not None and (b.k == "Block" and not b.stmts and not re.search(r"//|/\*", "\n".join(u.lines[b.line - 1:b.end]) if hasattr(b, "end") else "") or b.k == "Empty"):
                if b.k == "Empty":
                    hit(r, "QLT-07", s, m, f"semicolon ends the {what}")
                else:
                    hit(r, "QLT-12", b, m, f"empty {what}")
        if s.other is not None and same_code(u, s.then, s.other):
            hit(r, "QLT-10", s, m, "both ways do the same")
        seen, x = [s.cond], s.other
        while x is not None and x.k == "If":
            if any(same(x.cond, y) for y in seen) and not any(n.k in ("Call",) and n.name in ("next", "read", "nextInt", "poll") or n.k in ("Assign",) for n in x.cond.walk()):
                hit(r, "QLT-10", x, m, f"{show(x.cond)} was asked before")
            seen.append(x.cond)
            x = x.other
        for b, what in ((s.then, "if"), (s.other, "else")):
            if b is not None and b.k not in ("Block", "Empty", "If"):
                dangling(r, u, m, s, b, what)
    for s in nodes(m, "While", "For", "ForEach"):
        if s.body.k == "Empty" and s.k == "While" and not (any(n.k in ("Call", "Assign") for n in s.cond.walk())) or s.body.k == "Empty" and next_block(s) and s.k != "Do":
            hit(r, "QLT-07", s, m, f"semicolon ends the {s.k.lower()}")
        elif s.body.k == "Block" and not s.body.stmts and s.k != "While" or s.body.k == "Block" and not s.body.stmts and not any(n.k in ("Call", "Assign", "Unary") for n in s.cond.walk()):
            hit(r, "QLT-12", s, m, f"empty {s.k.lower()}")
        elif s.body.k not in ("Block", "Empty"):
            dangling(r, u, m, s, s.body, s.k.lower())
    for b in nodes(m, "Block"):
        up = b.up
        if up is not None and up.k == "Block" and not any(x.k == "Local" or x.k == "LocalType" for x in b.stmts) and b is not getattr(up, "body", None):
            hit(r, "QLT-12", b, m, "block without a purpose" if b.stmts else "empty block")
        for x in b.stmts:
            if x.k == "Empty" and b.stmts.index(x) and u.lines[x.line - 1].strip() == ";":
                hit(r, "QLT-12", x, m, "stray semicolon")
    for t in nodes(m, "Try"):
        if not t.body.stmts and not t.res:
            hit(r, "QLT-12", t, m, "empty try")
        elif t.fin is not None and not t.fin.stmts:
            hit(r, "QLT-12", t.fin, m, "empty finally")
    for s in nodes(m, "Switch"):
        if not s.cases:
            hit(r, "QLT-12", s, m, "empty switch")
    if not m.body.stmts and m.name != "<init>" and "Override" not in annos(m) and m.mods & {"private", "static"} and c.kind == "class" and not re.search(r"//|/\*", "\n".join(u.lines[m.line - 1:m.end])):
        hit(r, "QLT-12", m.line, m, f"{m.name}() does nothing")
    for s in nodes(m, "Expr"):
        e = s.e
        if s.up is not None and s.up.k in ("Try", "For"):
            continue
        if e.k == "Binary" or e.k in ("Name", "Field", "Lit", "Cond"):
            hit(r, "QLT-06" if e.k == "Binary" and e.op == "==" else "QLT-12", s, m, f"{show(e)} has no effect")
        elif e.k == "Call" and e.name in ("equals", "isEmpty", "contains", "hashCode", "equalsIgnoreCase") and short(e) in ("String", "Object", "Integer", "List", "Map", "Set") and e.target is not None:
            hit(r, "QLT-12", s, m, f"{show(e)} has no effect", [dotted(e.target) or ""])
    for e in nodes(m, "Binary"):
        if e.op == "==" and e.up is not None and e.up.k == "Expr":
            continue
        if e.op in ("&", "|") and kind(e.left) == "boolean" and kind(e.right) == "boolean" and any(n.k in ("Call", "Index", "Assign") for n in e.right.walk()) and inside_cond(e):
            hit(r, "QLT-11", e, m, show(e))
        if e.op in ("&&", "||", "-", "/", "&", "|", "<", ">", "<=", ">=") and same(e.left, e.right) and e.left.k not in ("Lit",) and not any(n.k == "Call" for n in e.left.walk()):
            hit(r, "QLT-10", e, m, show(e), [dotted(e.left) or ""])
    for s in nodes(m, "While"):
        if s.cond.k == "Assign" and s.cond.right.k == "Lit" and s.cond.right.value is True:
            hit(r, "QLT-06", s, m, show(s.cond))
    for s in nodes(m, "If"):
        x = s.cond
        if x.k == "Binary" and x.op == "==" and const(x.right) is True and x.left.k == "Binary" and x.left.op == "==" and x.left.left.k == "Name" and isinstance(const(x.left.left), bool) and x.left.right.k == "Binary":
            hit(r, "QLT-06", s, m, f"{show(x.left)}: {x.left.left.name} is always {str(const(x.left.left)).lower()} here", [x.left.left.name])
    # recursion
    for e in calls(m, m.name):
        if (e.target is None or show(e.target) == "this" and u.lines[e.line - 1].count(".this.") == 0 or dotted(e.target) == c.name) and len(e.args) == len(m.params) and getattr(e, "goes", None) in (m, None):
            if inside(e, "If", "Cond", "Case", "Switch", "SwitchExpr", "While", "For", "ForEach", "Try") is None and not any(x.k == "Binary" and x.op in ("&&", "||") for x in ups(e)) and not earlier_exit(m, e) and getattr(e, "goes", None) is m:
                hit(r, "QLT-09", e, m, f"{m.name}() always calls itself")
            elif getattr(e, "goes", None) is m and m.params and all(same_param(a, p) for a, p in zip(e.args, m.params)) and not any(n.k in ("Assign", "Call") and n.line < e.line and n is not e for n in m.body.walk()):
                hit(r, "QLT-09", e, m, f"{m.name}() calls itself with the same values")
            elif any(re.search(r"(?i)depth|level", p.name) for p in m.params) is False and any(p.type.short in ("JsonNode", "JSONObject", "JsonObject", "JsonElement", "File", "Path") or p.type.short in ("Node", "Element") and re.search(r"org\.w3c|dom4j|jdom", u.source) for p in m.params) and getattr(e, "goes", None) is m:
                hit(r, "QLT-09", e, m, "as deep as the input is")


def same_param(a, p):
    return a.k == "Name" and a.name == p.name and not getattr(a, "changed", False) and not any(n.k in ("Assign", "Unary") and (dotted(n.left) if n.k == "Assign" else dotted(n.e) if n.op in ("++", "--") else None) == p.name for n in p_home(a).walk())


def p_home(a):
    return a.home.body


def inside_cond(e):
    for up in ups(e):
        if up.k in ("If", "While", "Cond"):
            return any(y is e for y in up.cond.walk())
        if up.k in ("Block", "Expr", "Local", "Return"):
            return False
    return False


def earlier_exit(m, e):
    return any(s.line < e.line and s.k in ("If", "Switch", "Try", "While", "For") and any(x.k in ("Return", "Throw") for x in s.walk(into_classes=False, into_lambdas=False)) for s in m.body.stmts)


def same_code(u, a, b):
    x, y = stmts(a), stmts(b)
    return bool(x) and len(x) == len(y) and all(key(i) == key(j) for i, j in zip(x, y))


def next_block(s):
    up = s.up
    if up is None or up.k != "Block":
        return False
    i = next((i for i, x in enumerate(up.stmts) if x is s), None)
    return i is not None and i + 1 < len(up.stmts) and up.stmts[i + 1].k == "Block"


def dangling(r, u, m, s, b, what):
    """A line that is indented as if it belonged to the if or loop above."""
    up = s.up
    if up is None or up.k != "Block" or b.line == s.line and what != "else":
        if up is None or up.k != "Block":
            return
    i = next((i for i, x in enumerate(up.stmts) if x is s), None)
    if i is None or i + 1 >= len(up.stmts):
        return
    z = up.stmts[i + 1]
    ind = lambda n: len(u.lines[n - 1].expandtabs(4)) - len(u.lines[n - 1].expandtabs(4).lstrip())
    first = b.line if b.line > s.line else None
    if first and z.line > first and ind(z.line) == ind(first) and ind(z.line) > ind(s.line) or not first and ind(z.line) > ind(s.line):
        hit(r, "QLT-07", z, m, f"this line runs always, not only in the {what} at line {s.line}")


# values that are stored and never read, found by going backwards through the method

def unused(r, u, c, m, project):
    # a name can exist twice in blocks beside each other: each declaration counts for itself
    declared = {}
    for l in m.body.walk(into_classes=False):
        if l.k == "Local":
            for v in l.vars:
                declared.setdefault(v.name, []).append(v)
    caught = {n.name for t in m.body.walk() if t.k == "Lambda" for n in t.walk() if n.k == "Name"} | {n.name for t in m.body.walk(into_classes=True) if t.k in ("LocalType",) for n in t.walk() if n.k == "Name"}
    reads = {n.name for n in m.body.walk() if n.k == "Name" and not (n.up is not None and n.up.k == "Assign" and n.up.left is n and n.up.op == "=")}
    inner = {n for t in nodes(m, "New") if t.body is not None for n in re.findall(r"\w+", "\n".join(u.lines[t.line - 1:getattr(t, "end", t.line)]))}
    dead = []

    def exp(e, live):
        """Names read by an expression, last one first; returns what is live before it."""
        if e is None:
            return live
        if e.k == "Assign" and e.left.k == "Name":
            name = e.left.name
            if e.op == "=":
                if name in declared and name not in live:
                    dead.append((e, name, e.right))
                return exp(e.right, live - {name})
            return exp(e.right, live | {name})
        if e.k == "Unary" and e.op in ("++", "--") and e.e.k == "Name":
            if e.e.name in declared and e.e.name not in live and e.up is not None and e.up.k == "Expr":
                dead.append((e, e.e.name, None))
            return live | {e.e.name}
        if e.k == "Name":
            return live | {e.name}
        if e.k == "Lambda" or e.k == "New" and e.body is not None:
            return live | {n.name for n in e.walk() if n.k == "Name"} | inner
        if e.k == "Cond":
            return exp(e.cond, exp(e.then, live) | exp(e.other, live))
        if e.k == "Binary" and e.op in ("&&", "||"):
            return exp(e.left, exp(e.right, live) | live)
        if e.k == "SwitchExpr":
            return exp(e.sel, live | {n.name for x in e.cases for n in x.walk() if n.k == "Name"})
        for x in reversed(list(e.children())):
            live = exp(x, live)
        return live

    def seq(ss, live, brk, cont):
        for s in reversed(ss):
            live = st(s, live, brk, cont)
        return live

    def st(s, live, brk, cont):
        k = s.k
        if k == "Block":
            return seq(s.stmts, live, brk, cont)
        if k == "Expr":
            return exp(s.e, live)
        if k == "Local":
            for v in reversed(s.vars):
                if v.init is not None and v.name not in live:
                    dead.append((v, v.name, v.init))
                live = exp(v.init, live - {v.name})
            return live
        if k == "If":
            return exp(s.cond, st(s.then, live, brk, cont) | (st(s.other, live, brk, cont) if s.other is not None else live))
        if k in ("Return", "Throw", "Yield"):
            return exp(s.value, catch[-1] if catch else frozenset())
        if k == "Break":
            return (labels.get(s.label, live | brk) if s.label else brk) | (catch[-1] if catch else frozenset())
        if k == "Continue":
            return (labels.get(s.label, live | cont) if s.label else cont) | (catch[-1] if catch else frozenset())
        if k in ("While", "Do", "For", "ForEach"):
            head = live
            for _ in range(3):
                mark = len(dead)
                if k == "While":
                    new = exp(s.cond, st(s.body, head, live, head) | live)
                elif k == "Do":
                    c0 = exp(s.cond, head | live)
                    new = st(s.body, c0, live, c0)
                elif k == "For":
                    up_ = head
                    for x in reversed(s.upd):
                        up_ = exp(x.e if x.k == "Expr" else x, up_)
                    new = exp(s.cond, st(s.body, up_, live, up_) | (live if s.cond is not None else frozenset()))
                else:
                    new = (st(s.body, head, live, head) - {s.var.name}) | live
                if new | head == head:
                    break
                head = head | new
                del dead[mark:]
            if k == "For":
                for x in reversed(s.init):
                    new = st(x, new, brk, cont) if x.k in ("Local", "Expr") else exp(x, new)
                return new
            if k == "ForEach":
                return exp(s.source, head)
            return new
        if k in ("Switch",):
            out, nxt = live, live
            for x in reversed(s.cases):
                inn = seq(x.stmts, nxt if not x.arrow else live, live, cont)
                nxt = inn
                out = out | inn
            return exp(s.sel, out)
        if k == "Labeled":
            labels[s.label] = live | {n.name for n in s.walk() if n.k == "Name"}
            return st(s.body if hasattr(s, "body") else s.stmt, live, brk, cont)
        if k == "Try":
            after = seq(s.fin.stmts, live, brk, cont) if s.fin is not None else live
            handlers = frozenset()
            for x in s.catches:
                handlers = handlers | seq(x.body.stmts, after, brk, cont)
            if s.fin is not None:
                handlers = handlers | after | {n.name for n in s.fin.walk() if n.k == "Name"}
            catch.append(handlers | (catch[-1] if catch else frozenset()))
            # inside the body an exception can jump to the handlers from every line
            out = after
            for x in reversed(s.body.stmts):
                out = st(x, out | catch[-1], brk | handlers, cont | handlers)
            catch.pop()
            for x in reversed(s.res):
                if x.k == "Local":
                    for v in x.vars:
                        out = exp(v.init, out - {v.name})
                else:
                    out = exp(x.e if x.k == "Expr" else x, out)
            return out | handlers
        if k == "Sync":
            return exp(s.lock if hasattr(s, "lock") else s.e, st(s.body, live, brk, cont))
        if k in ("Empty", "LocalType"):
            return live | ({n.name for n in s.walk() if n.k == "Name"} if k == "LocalType" else frozenset())
        if k == "Assert":
            return live | {n.name for n in s.walk() if n.k == "Name"}
        return live | {n.name for n in s.walk() if n.k == "Name"}
    catch, labels = [], {}
    try:
        st(m.body, frozenset(), frozenset(), frozenset())
    except RecursionError:
        return
    for node, name, value in dead:
        if name in caught or name in inner:
            continue
        if value is not None and is_null(value) and name in reads:
            continue                      # let go of the object
        if value is not None and value.k == "Lit" and (value.type == "null" or value.value in (0, "", False, -1, 0.0)) and name in reads and node.__class__.__name__ == "Var":
            continue                      # a harmless first value
        plain = value is None or value.k in ("Lit", "Name", "Field", "Binary", "Unary", "Cast", "Cond", "New", "NewArray", "ArrayInit")
        if name not in reads:
            if node.__class__.__name__ == "Var" or plain or True:
                hit(r, "QLT-04", node.line, m, f"{name} is never read", [name], once=("unread", m.scope, name))
        else:
            hit(r, "QLT-04", node.line, m, f"this value of {name} is never read", [name])
    for name, vs in declared.items():
        for v in vs:
            if v.init is None and name not in reads and not any(d[1] == name for d in dead) and name not in inner:
                hit(r, "QLT-04", v.line, m, f"{name} is never used", [name])


def flow_quality(r, u, c, m, project):
    """Conditions with a fixed result, and loops that never end."""
    for s in nodes(m, "If", "While", "Do", "For", "Cond"):
        x = s.cond
        if x is None or x.k == "Lit":
            if x is not None and s.k in ("If", "Cond"):
                hit(r, "QLT-05", s, m, f"always {x.text if hasattr(x, 'text') else show(x)}")
            if x is None or x.value is True:
                if s.k != "Cond" and s.k != "If" and not way_out(s) and not server(s, m, c, project, u):
                    hit(r, "QLT-08", s, m, "no way out")
            continue
        v = const(x)
        if s.k in ("If", "Cond"):
            if fixed(x):
                hit(r, "QLT-05", s, m, f"{show(x)} is always {'true' if fixed(x) == 1 else 'false'}")
            elif isinstance(v, bool) and x.k in ("Binary",) and known_here(x, m, c):
                hit(r, "QLT-05", s, m, f"{show(x)} is always {str(v).lower()}")
        else:
            if fixed(x) == 1 or v is True and x.k == "Binary" and known_here(x, m, c):
                if not way_out(s):
                    hit(r, "QLT-08", s, m, f"{show(x)} stays true")
            elif not way_out(s) and x.k == "Binary" and x.op in ("<", "<=", ">", ">=", "!=", "=="):
                locals_ = [n.name for n in x.walk() if n.k == "Name"]
                sets = [n for n in s.walk(into_classes=False) if n.k == "Assign" and n.op == "=" and dotted(n.left) == dotted(x.left)]
                if x.op == ">=" and const(x.right) == 0 and x.left.k == "Name" and sets and all(n.right.k == "Binary" and n.right.op == "%" and n.right.left.k == "Binary" and n.right.left.op == "+" for n in sets) and not any(n.k == "Unary" and dotted(n.e) == x.left.name for n in s.walk()):
                    hit(r, "QLT-08", s, m, f"{x.left.name} never gets below 0", [x.left.name])
                if locals_ and not any(n.k in ("Call", "Field", "Index", "Assign", "Unary") and not (n.k == "Unary" and n.op == "-") for n in x.walk()):
                    changed = {dotted(n.left) if n.k == "Assign" else dotted(n.e) for n in s.walk(into_classes=False) if n.k == "Assign" or n.k == "Unary" and n.op in ("++", "--")}
                    own = {v2.name for l in nodes(m, "Local") for v2 in l.vars} | {p.name for p in m.params}
                    if not set(locals_) & changed and set(locals_) <= own:
                        hit(r, "QLT-08", s, m, f"nothing in the loop changes {', '.join(sorted(set(locals_)))}", locals_)
            if s.k == "While" and not any(n.k in ("Call",) for n in s.walk()) and x.k in ("Name", "Field", "Unary"):
                y = x.e if x.k == "Unary" else x
                f = c.field((dotted(y) or "").split(".")[-1])
                if f is not None and not f.mods & {"volatile", "final"}:
                    hit(r, "QLT-08", s, m, f"{dotted(y)} is not volatile, so the change may never be seen", [dotted(y)])
        if s.k == "For" and x.k == "Binary" and s.upd and x.left.k == "Name":
            e = s.upd[0].e if s.upd[0].k == "Expr" else s.upd[0]
            if e.k == "Unary" and dotted(e.e) == x.left.name and (e.op == "--" and x.op in ("<", "<=") and not s_changes(s, x.left.name, "+") or e.op == "++" and x.op in (">", ">=") and not s_changes(s, x.left.name, "-")) and const(x.right) is not None:
                hit(r, "QLT-08", s, m, f"{x.left.name}{e.op} moves away from the end", [x.left.name])


def s_changes(s, name, op):
    return any(n.k == "Assign" and dotted(n.left) == name for n in s.body.walk())


def fixed(x):
    """1 when always true, 2 when always false, 0 when it depends."""
    if x.k == "Binary":
        if x.op == "||" and (x.right.k == "Unary" and x.right.op == "!" and same(x.right.e, x.left) or x.left.k == "Unary" and x.left.op == "!" and same(x.left.e, x.right)):
            return 1
        if x.op == "&&" and (x.right.k == "Unary" and x.right.op == "!" and same(x.right.e, x.left) or x.left.k == "Unary" and x.left.op == "!" and same(x.left.e, x.right)):
            return 2
        if same(x.left, x.right) and x.left.k in ("Name", "Field") and kind(x.left) not in ("double", "float", ""):
            return 1 if x.op in ("==", "<=", ">=") else 2 if x.op in ("!=", "<", ">") else 0
        if x.op in ("||", "&&") and all(y.k == "Binary" and y.op in ("==", "!=") for y in (x.left, x.right)) and same(x.left.left, x.right.left) and x.left.left.k in ("Name", "Field"):
            a, b = const(x.left.right), const(x.right.right)
            if a is not None and b is not None and a != b:
                if x.op == "||" and x.left.op == x.right.op == "!=":
                    return 1
                if x.op == "&&" and x.left.op == x.right.op == "==":
                    return 2
        if kind(x.left) in ("int", "long") and x.op in ("<", ">=", ">", "<=") and x.right.k == "Field" and dotted(x.right) == {"int": "Integer", "long": "Long"}[kind(x.left)] + (".MIN_VALUE" if x.op in ("<", ">=") else ".MAX_VALUE"):
            return 2 if x.op in ("<", ">") else 1
        lens = x.left.k == "Call" and x.left.name in ("size", "length") and not x.left.args or x.left.k == "Field" and x.left.name == "length"
        k = const(x.right)
        if lens and k == 0 and x.op in (">=", "<"):
            return 1 if x.op == ">=" else 2
    if x.k == "Unary" and x.op == "!":
        f = fixed(x.e)
        return 3 - f if f else 0
    return 0


def known_here(x, m, c):
    """The result is fixed by values set in this same method, or by the kind of the numbers."""
    own = {v.name for l in nodes(m, "Local") for v in l.vars}
    loops = {dotted(n.left) if n.k == "Assign" else dotted(n.e) for s in nodes(m, "While", "For", "Do", "ForEach") for n in s.walk(into_classes=False) if n.k == "Assign" or n.k == "Unary" and n.op in ("++", "--")}
    ns = [n for n in x.walk() if n.k in ("Name", "Field", "Call")]
    if any(is_null(n) for n in x.walk()):
        return False
    f = next((c.field(n.name) for n in ns if n.k == "Name" and c.field(n.name) is not None and not any(v.name == n.name for l in nodes(m, "Local") for v in l.vars) and not any(p.name == n.name for p in m.params)), None)
    if f is not None:
        return "private" in f.mods and not f.mods & {"final", "static"} and len(ns) == 1 and f.init is not None and not any(dotted(n.left if n.k == "Assign" else n.e) in (f.name, "this." + f.name, c.name + "." + f.name) for y in c.unit.methods if y.body is not None for n in y.body.walk() if n.k == "Assign" or n.k == "Unary" and n.op in ("++", "--"))
    if not ns and all(n.k in ("Lit", "Binary") for n in x.walk()):
        return True
    if any(n.k in ("Field", "Call") and not (n.k == "Field" and isinstance(n.target, object) and dotted(n) and re.search(r"MAX_VALUE|MIN_VALUE", dotted(n))) for n in ns):
        return False
    if any(is_null(n) for n in x.walk()):
        return False
    names = {n.name for n in ns if n.k == "Name"} - {"Integer", "Long"}
    return bool(names) and names <= own and not names & loops


def way_out(s):
    for n in s.body.walk(into_classes=False, into_lambdas=False):
        if n.k in ("Return", "Throw", "Yield"):
            return True
        if n.k == "Break":
            home = next((x for x in ups(n) if x.k in ("While", "Do", "For", "ForEach", "Switch")), None)
            if n.label or home is s:
                return True
        if n.k == "Call" and n.name in ("exit", "halt", "stopSelf"):
            return True
    return False


def server(s, m, c, project, u):
    """An endless loop that is meant to be one: a service that waits for work."""
    return m.name in ("run", "main", "loop") or m.name in in_thread(project, u, c)[0] or any(n.k == "Call" and n.name in ("accept", "receive", "take", "poll", "sleep", "await", "select", "readLine", "next", "read", "wait", "readObject") for n in s.body.walk()) or any(x.k == "Lambda" for x in ups(s))


def whole_file(r, u, project):
    if len(u.lines) > 3000:
        r.hit("JAVA-QLT-02", 1, None, f"{len(u.lines)} lines in one file")
