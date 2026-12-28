"""Exceptions, threads, files and streams, messages, commands, databases, cryptography, secrets, network and access."""
import re

from checks_safety import OUTPUT, endless
from checks_system import kept_inside
from cmodel import ids, split, text
from view import ID, IS, plain, short

MAY_THROW = re.compile(r"^(->)?(at|value|push_back|emplace_back|resize|reserve|append|insert|substr|stoi|stod)$|^std::(stoi|stod|stol|stoul|make_unique<.*|make_shared<.*|get<.*|any_cast<.*|to_string|vector<.*|string|function<.*)$")
PARENTS = {"std::exception": 0, "std::runtime_error": 1, "std::logic_error": 1, "std::bad_alloc": 1, "std::bad_cast": 1, "std::out_of_range": 2, "std::invalid_argument": 2, "std::overflow_error": 2, "std::range_error": 2, "std::system_error": 2, "std::length_error": 2, "std::domain_error": 2, "std::ios_base::failure": 3,
           "std::filesystem::filesystem_error": 3, "std::bad_optional_access": 2, "std::bad_variant_access": 2, "std::bad_function_call": 2, "std::bad_weak_ptr": 2, "std::underflow_error": 2, "std::future_error": 2}
LOGIC = {"std::out_of_range", "std::invalid_argument", "std::length_error", "std::domain_error"}
SAFE = re.compile(r"(?i)safe|off|stop|disable|shutdown|reset|trip|de_?energi|abort|kill")
LOCKS = re.compile(r"\b(lock_guard|unique_lock|scoped_lock|shared_lock|QMutexLocker|CSingleLock)\b")
CRYPTO_USE = re.compile(r"(?i)(^|_)(password|passwd|secret|token|key|session|nonce|salt|otp|iv|challenge)(_|$|s$|\d)|_id$")
SQL = re.compile(r'(?i)"\s*(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s|alter\s|exec(ute)?\s|create\s+(table|user)|merge\s+into)')
RUN_SQL = r"(?:->)?(?:exec|execute|query|prepare|ExecuteSQL|Open|execDirect|executeQuery|executeUpdate|execute_batch|exec_params|setQuery|once|Execute)|sqlite3_exec|sqlite3_prepare(?:_v2|_v3)?|mysql_query|mysql_real_query|PQexec|SQLExecDirect[AW]?|OCIStmtPrepare2?|SQLPrepare[AW]?"
ASIO = re.compile(r"\b(asio|ip::tcp|ip::udp)\b")


def run(r, u, project, views):
    for x in views:
        for part in (exceptions, threads, files, messages, databases, cryptography, network, access):
            part(r, u, x, project)
    for c in u.classes:
        class_threads(r, u, c, project)
    whole(r, u, project, views)


def entries(project):
    """Functions that a thread, task or interrupt starts, by name."""
    if not hasattr(project, "entries"):
        out = set()
        for u in project.units:
            for f in u.functions:
                for c in f.calls:
                    if re.search(r"(^|::)(thread|jthread|async|pthread_create|xTaskCreate\w*|CreateThread|_beginthreadex?|AfxBeginThread|osThreadNew|k_thread_create|QtConcurrent::run)$", c.name):
                        out |= {short(n) for a in (c.args if "Task" in c.name or "pthread" in c.name or "k_thread" in c.name else c.args[:2] if "async" in c.name else c.args[:1] if "thread" in c.name[-6:] else c.args) if not (a and a[0].text == "[") for n in ids(a) if short(n) in project.members or n in project.functions}
                for v in f.every:
                    if re.search(r"\b(std|boost)::j?thread$", v.type) and v.init and v.init[0].text != "[":
                        out |= {short(n) for n in ids(split(v.init)[0]) if short(n) in project.members or n in project.functions}
                for i, m in ((i, q) for i, q in enumerate(f.t) if q.text in ("std::thread", "std::jthread")):
                    e = f.match.get(i + 1)
                    first = split(f.t[i + 2:e])[0] if e and e > i + 2 else []
                    out |= {short(q.text) for q in ([] if first and first[0].text == "[" else first) if q.kind == "id" and (short(q.text) in project.members or q.text in project.functions)}
        project.entries = out - {"std", "this"}
    return project.entries


def guarded(x, a=0, b=None):
    """Lock objects alive: (variable, mutex names, start, end of life)"""
    out = []
    for v in x.f.every:
        if v.pos >= 0 and LOCKS.search(v.type) and v.init:
            out.append((v, [n for n in ids(v.init) if not n.startswith("std::")], v.pos, x.block(v.pos)))
    return out


def tries(f):
    """[(start of try, end of try, [(parameter tokens, body start, body end)])]"""
    t, out = f.t, []
    for i, q in enumerate(t):
        if q.text == "try" and q.kind == "id" and i + 1 in f.match:
            e, hands = f.match[i + 1], []
            while e + 1 < len(t) and t[e + 1].text == "catch" and e + 2 in f.match:
                a, b = e + 2, f.match[e + 2]
                hands.append((t[a + 1:b], b + 1, f.match.get(b + 1, b + 1)))
                e = f.match.get(b + 1, b + 1)
            out.append((i, f.match[i + 1], hands))
    return out


def rank(name, project):
    c = project.classes.get(short(name))
    if c is not None:
        up = [b[2] for b in c.bases]
        return 1 + max([rank(b, project) for b in up] or [0])
    return PARENTS.get(name if name.startswith("std::") else "std::" + name, None) if name else None


def exceptions(r, u, x, project):
    f, t = x.f, x.t
    throws = [i for i, q in enumerate(t) if q.text == "throw" and q.kind == "id"]
    loud = [c for c in f.calls if MAY_THROW.search(c.name)]
    free = lambda i: not x.in_try(i) and not x.lambda_at(i)
    if f.dtor and "noexcept(false)" not in f.tail or f.noexcept and not f.cls or f.noexcept:
        bad = next((i for i in throws if free(i) and t[i + 1].text != ";"), None)
        risky = next((c for c in loud if free(c.pos) and re.search(r"stoi|stod|stol|->at$|->value$", c.name)), None)
        if bad is not None or risky is not None:
            r.hit("CPP-EXC-01", x.line(bad) if bad is not None else risky.line, f, "the destructor" if f.dtor else "noexcept" + ("" if bad is not None else f", and {risky.name.replace('->', '')} throws"))
    if (f.short in entries(project) or f.name in project.interrupts) and not tries(f) and not f.noexcept:
        bad = next((x.line(i) for i in throws), None) or next((c.line for c in loud), None)
        if bad:
            r.hit("CPP-EXC-02", bad, f, f"{f.short} is started as a thread, task or interrupt")
    for v in f.every:
        if v.pos >= 0 and re.search(r"\b(std|boost)::j?thread$", v.type):
            lam = next((l for l in f.lambdas if v.pos < l.start <= v.end), None)
            if lam and not any(q.text == "try" for q in t[lam.body:lam.end]) and any(lam.body < i < lam.end for i in throws + [c.pos for c in loud]):
                r.hit("CPP-EXC-02", lam.line, f, f"nothing catches in thread {v.name}")
    in_c = not f.cls and not f.static and any(a < f.line < b for a, b in u.externs) or "extern" in f.words and '"C"' in " ".join(f.words)
    given = getattr(project, "given", None)
    if given is None:
        project.given = given = {n: c.name for w in project.units for g in w.functions for c in g.calls if c.name in ("qsort", "bsearch", "sqlite3_exec", "curl_easy_setopt", "EnumWindows", "SetTimer", "sqlite3_create_function", "SSL_CTX_set_verify", "png_set_read_fn", "XML_SetElementHandler", "lua_pushcfunction", "mosquitto_message_callback_set", "Cli_SetAsCallback", "SetWindowsHookEx", "glfwSetKeyCallback") for a in c.args for n in ids(a) if n in project.functions}
    naked = next((i for i in throws if free(i)), None)
    soft = next((c.pos for c in loud if free(c.pos)), None)
    if in_c and (naked is not None or soft is not None) and not tries(f):
        r.hit("CPP-FFI-02", x.line(naked if naked is not None else soft), f, f"{f.name} is offered to other languages")
    elif f.name in given and naked is not None:
        r.hit("CPP-EXC-03", x.line(naked), f, f"{given[f.name]} calls it, and that is C code")
    for a, b, hands in tries(f):
        best = []
        for n, (param, s, e) in enumerate(hands):
            word = text(param)
            body = [q.text for q in t[s + 1:e]]
            if not [w for w in body if w != ";"] and (word == "..." or re.search(r"\bexception\b", word) or not re.search(r"//|/\*", "\n".join(u.lines[x.line(s) - 1:x.line(e)]))):
                r.hit("CPP-EXC-04", x.line(s), f, f"catch ({word})")
            kind = next((q.text for q in param if q.kind == "id" and q.text not in ("const", "class")), "")
            if word != "..." and "&" not in word and "*" not in word and kind and (kind.startswith("std::") or project.classes.get(short(kind)) is not None):
                r.hit("CPP-EXC-05", x.line(s), f, f"catch ({word})")
            here = rank(kind, project)
            for other, level in best:
                if here is not None and level is not None and level < here and (level == 0 or other in ("std::runtime_error",) and kind not in LOGIC and here == 2 or other == "std::logic_error" and kind in LOGIC or short(other) in {k.short for k in project.ancestors(project.classes[short(kind)])} if short(kind) in project.classes else level == 0 or other == "std::logic_error" and kind in LOGIC):
                    r.hit("CPP-EXC-06", x.line(s), f, f"{other} already takes every {kind}")
                    break
            best.append((kind, here))
            name = param[-1].text if len(param) > 1 and param[-1].kind == "id" else ""
            if name:
                k = next((k for k in range(s, e) if t[k].text == "throw" and t[k + 1].text == name and t[k + 2].text == ";"), None)
                if k is not None:
                    r.hit("CPP-EXC-07", x.line(k), f, f"throw {name};", [name])
                out = next((c for c in f.calls if s < c.pos < e and re.search(r"(?i)send|respon|reply|write|set_content|body|emit", c.name) and not re.search(r"(?i)log|stderr", c.name + c.obj) and f"{name}.what()" in " ".join(text(z) for z in c.args)), None)
                if out is not None:
                    r.hit("CPP-EXC-14", out.line, f, f"{out.name.replace('->', '')} sends {name}.what()", [name])
            if any(OUTPUT.search(plain(c.name)) for c in f.calls if a < c.pos < b) and not any(SAFE.search(plain(w)) or w in ("throw", "return") for w in body if re.match(ID, w)) and [w for w in body if w != ";"]:
                r.hit("CPP-SAF-01", x.line(s), f, "outputs are driven here, and this handler leaves them as they are")
    for i, m in x.find(rf"delete (?:\[ \] )?({ID}) ; \1 = new "):
        if m[1] not in f.vars:
            r.hit("CPP-EXC-08", x.line(i), f, f"when new fails, {m[1]} points to memory that is gone", [m[1]])
    for c in f.calls:
        if c.member == "lock" and not c.args and re.search(r"(mutex|QMutex|CCriticalSection|SpinLock|Mutex)$", x.type(c.obj).replace("*", "").strip()):
            end = next((d for d in f.calls if d.member == "unlock" and d.obj == c.obj and d.pos > c.pos), None)
            if end is not None and (any(c.pos < i < end.pos for i in throws) or any(c.end < d.pos < end.pos and (MAY_THROW.search(d.name) or d.name in project.functions) for d in f.calls)):
                r.hit("CPP-EXC-09", c.line, f, f"{c.obj} stays locked", [c.obj])
        if c.name in ("exit", "abort", "quick_exit", "_exit", "std::exit", "std::abort", "std::quick_exit", "std::terminate", "std::_Exit", "ExitProcess", "TerminateProcess") and f.name not in ("main", "WinMain") and not re.search(r"(?i)terminate|fatal|usage|panic|abort|crash|on_?exit|handler", f.short) and "noreturn" not in f.mark:
            r.hit("CPP-EXC-16", c.line, f, c.name)
        if c.name in ("setjmp", "longjmp", "_setjmp", "sigsetjmp", "siglongjmp"):
            r.hit("CPP-EXC-17", c.line, f, c.name)
        g = project.look(c.name, u) if c.alone and not c.void_cast else None
        if g is not None and ("nodiscard" in g.mark or re.search(r"\b(expected|optional|error_code|Status|Result)\b", g.ret)):
            r.hit("CPP-EXC-10", c.line, f, f"{c.name.replace('->', '')} gives back {g.ret[:40]}")
        if c.name in ("assert", "contract_assert", "Q_ASSERT", "ASSERT", "BOOST_ASSERT") and c.args and project.message_value(f, c.args[0]):
            r.hit("CPP-EXC-13", c.line, f, text(c.args[0])[:60])
    for v in f.vars.values():
        if v.pos >= 0 and re.search(r"\berror_code$", v.type) and not v.ref and not x.tested(v.name, v.pos + 1) and any(any(v.name in ids(a) for a in c.args) for c in f.calls) and not x.has(rf"{v.name} \. (?:message|value|clear) \(|return [^;]*{v.name} ", v.pos):
            r.hit("CPP-EXC-10", v.line, f, f"{v.name} is filled and never looked at", [v.name])
    if f.ctor:
        raw = [(i, m) for i, m in x.find(rf"({ID}) = (?:new |fopen \( |open \( |CreateFile\w* \( )") if project.field(f.cls, m[1]) is not None and project.field(f.cls, m[1]).ptr] + [(-1, n) for n, q, _ in f.inits if q and q[0].text == "new" and project.field(f.cls, n) is not None and project.field(f.cls, n).ptr]
        first = min((i for i, _ in raw), default=None)
        later = next((i for i in throws if first is not None and i > first and free(i)), None)
        if len(raw) > 1 and not tries(f) or later is not None:
            r.hit("CPP-EXC-15", x.line(later) if later is not None else f.line, f, "what was taken before is lost, because the destructor does not run")
    if "noreturn" in f.mark and f.t:
        from cpp_types import ends
        if not ends(f, 0, len(t)):
            r.hit("CPP-EXC-20", f.line, f)
    if re.match(r"\s*(const )?throw\((?!\))", f.tail.replace(" ", "")) or re.search(r"\bthrow\((?!\))", f.tail):
        r.hit("CPP-EXC-12", f.line, f, f.tail[:60])


# ---------------------------------------------------------------- threads
def near(x):
    """The text of this function and of its class, for words that show a protection."""
    c = x.cls
    return " ".join(q.text for q in x.t) + " " + ("\n".join(c.unit.lines[c.line - 1:c.end_line]) if c is not None else "") + " " + " ".join(q.text for d in x.f.calls for g in (x.project.functions.get(d.name, [])[:1] + (x.project.bodies(c, short(d.name))[:1] if c is not None else [])) for q in g.t)


def threads(r, u, x, project):
    f, t = x.f, x.t
    if f.name in project.signals:
        bad = next((q for q in t if re.search(r"^(std::)?(cout|cerr|clog|string|vector<.*|ostringstream|format)$", q.text) or q.text in ("new", "throw")), None) or next((q for q in f.calls if q.member in ("lock", "push_back", "append", "notify_one", "notify_all", "store_later")), None)
        if bad is not None:
            r.hit("CPP-CON-15", bad.line, f, f"{getattr(bad, 'text', None) or bad.name.replace('->', '')} in a signal handler")
    held = guarded(x)
    for v in f.every:
        if v.pos >= 0 and IS["thread"].search(v.base) and not v.ref and not v.ptr:
            if not x.has(rf"{v.name} \. (?:join|detach|swap) \( ", v.pos) and not x.has(rf"(?:std::move \( {v.name} \)|return {v.name} )", v.pos) and v.init:
                r.hit("CPP-CON-02", v.line, f, f"{v.name} is neither joined nor detached", [v.name])
            elif x.has(rf"{v.name} \. join \( ", v.pos):
                j = next(i for i, _ in x.find(rf"{v.name} \. join \( ", v.pos))
                early = next((i for i in range(v.end, j) if t[i].text in ("return", "throw") and x.lambda_at(i) is None), None)
                if early is not None:
                    r.hit("CPP-CON-02", x.line(early), f, f"leaves before {v.name} is joined", [v.name])
        if v.pos >= 0 and v.how in ("(", "{") and not v.init and re.search(r"unique_lock<|lock_guard<", v.type):
            r.hit("CPP-CON-05", v.line, f, f"{v.name} holds no mutex", [v.name])
        if v.pos >= 0 and "thread_local" in v.type and (any(q.text == "co_await" for q in t) or u.has(r"\b(post|submit|enqueue|QThreadPool|thread_pool)\b")):
            r.hit("CPP-CON-22", v.line, f, f"{v.name} stays with the thread, and the task moves on", [v.name])
    for c in f.calls:
        if re.fullmatch(r"(std::)?(lock_guard|unique_lock|scoped_lock|shared_lock)(<.*>)?", c.name) and c.alone and c.args or c.name.startswith("QMutexLocker") and c.alone:
            r.hit("CPP-CON-05", c.line, f, "the lock is released at the end of this line")
        if c.member == "detach":
            v = f.vars.get(c.obj)
            source = t[v.pos:v.end] if v is not None and v.pos >= 0 else t[f.chain(c.pos):c.pos]
            a, b = (v.pos, v.end) if v is not None and v.pos >= 0 else (f.chain(c.pos), c.pos)
            lam = next((l for l in f.lambdas if a <= l.start <= b), None)
            refs, this = x.captures(lam) if lam else (any(q.text == "std::ref" for q in source), any(q.text == "this" for q in source))
            if refs or this:
                r.hit("CPP-CON-03", c.line, f, "the thread uses " + ("this" if this else "local variables by reference"))
        if c.member in ("wait", "wait_for", "wait_until") and re.search(r"condition_variable", x.type(c.obj)) and len(c.args) == (1 if c.member == "wait" else 2):
            if not any(w == "while" for *_, w in x.loops(c.pos)):
                r.hit("CPP-CON-06", c.line, f, f"{c.obj}.{c.member} has no condition and is not in a loop", [c.obj])
        if c.name in ("std::async", "boost::async") and c.alone:
            r.hit("CPP-CON-13", c.line, f, "the future dies at the end of this line, and waits for the work")
        for v, names, a, b in held:
            if a < c.pos < b and not x.has(rf"{v.name} \. unlock \( ", a, c.pos) and x.lambda_at(c.pos) is None:
                how = x.type(c.name) if not c.name.startswith("->") else ""
                if IS["function"].search(how) or re.fullmatch(r"(->)?(on|On)[A-Z_]\w*|(->)?(notify|invoke|fire|emit)[A-Z_]?\w*(Listener|Observer|Callback|Handler)s?|(->)?(?!set|add|get|register|remove|clear|has|on_?set)\w*([cC]allback|[lL]istener|[hH]andler)_?", c.name) or t[f.chain(c.pos) - 1].text in ("emit", "Q_EMIT"):
                    r.hit("CPP-CON-12", c.line, f, f"{c.name.replace('->', '')} runs while {', '.join(names)[:40]} is held", names[:2])
                    break
        if f.cls and held and not c.name.startswith("->"):
            for g in project.bodies(x.cls, c.name) if x.cls is not None else []:
                mine = {n for _, names, a, b in held if a < c.pos < b for n in names}
                theirs = {n for v in g.every if v.pos >= 0 and LOCKS.search(v.type) and "shared" not in v.type for n in ids(v.init)}
                same = {n for n in mine & theirs if not re.search("recursive", x.type(n))}
                if same and g is not f:
                    r.hit("CPP-CON-16", c.line, f, f"{c.name} takes {sorted(same)[0]} again", sorted(same))
        if c.member in ("compare_exchange_weak", "compare_exchange_strong") and re.search(r"atomic<[^>]*\*>", x.type(c.obj)) and re.search(r"(->|\.)next", x.s.replace(" ", "")) and c.args and not re.search(r"hazard|epoch|tag|counter|generation", near(x), re.I) and re.search(r"(?i)pop|remove|take|dequeue", f.short):
            r.hit("CPP-CON-17", c.line, f, f"{c.obj} can point to the same address again after it was freed", [c.obj])
    orders = lock_orders(project)
    for v, names, a, b in held:
        for w, more, c, d in held:
            if a < c < b and names and more and names[0] != more[0] and (more[0], names[0]) in orders and not re.search("scoped_lock", v.type) and len(names) == 1:
                other = orders[(more[0], names[0])]
                if (u.path, f.line) != other[:2]:
                    r.hit("CPP-CON-04", w.line, f, f"{names[0]} then {more[0]} here, the other way round in {other[2]}", [names[0], more[0]])
    for k, a, b, word in f.conds:
        s = " ".join(q.text for q in t[a:b])
        m = re.fullmatch(rf"! ({ID})|({ID}) == (?:nullptr|NULL)|(?:nullptr|NULL) == ({ID})", s)
        if word == "if" and m:
            n = next(g for g in m.groups() if g)
            x1, y1 = f.after(b)
            inner = next((q for q in f.conds if x1 < q[0] < y1 and n in [z.text for z in t[q[1]:q[2]]]), None)
            v = x.var(n)
            if v is not None and not IS["atomic"].search(v.type) and n not in [p.name for p in f.params]:
                if inner and any(x1 < h[2] < inner[0] for h in held):
                    r.hit("CPP-CON-07", t[k].line, f, f"{n} is read without the lock first", [n])
                elif project.threaded and v.ptr and ("static" in v.type or n in u.globals or "static" in x.row(v)) and x.has(rf"{n} = new ", x1, y1 + 1) and not any(h[2] < k for h in held):
                    r.hit("CPP-CON-07", t[k].line, f, f"two threads can both make {n}", [n])
        if word in ("if", "while"):
            for m in re.finditer(rf"\b({ID}) (?:\. load \( [^)]*\) )?(==|!=|<|>|<=|>=|$)", s):
                if IS["atomic"].search(x.type(m[1])) and word == "if":
                    x1, y1 = f.after(b)
                    if x.has(rf"(?:{m[1]} (?:=|\+=|-=|\+\+|--|\. store \( |\. fetch_\w+ \( )|(?:\+\+|--) {m[1]} )", x1, y1 + 1) and not held and "compare_exchange" not in x.s:
                        r.hit("CPP-CON-08", t[k].line, f, f"{m[1]} can change between the test and the change", [m[1]])
    for i, m in x.find(rf"({ID}) = \1 (?:\+|-|\*|\||&) "):
        if IS["atomic"].search(x.type(m[1])):
            r.hit("CPP-CON-08", x.line(i), f, f"{m[1]} is read and written in two steps", [m[1]])
    for i, m in x.find(r"(?:std::)?memory_order(?:_|::)(relaxed|consume) "):
        call = next((c for c in reversed(f.calls) if c.pos < i < c.end), None)
        if call is not None and not call.name.startswith("->fetch_") and not re.search(r"(?i)count|stat|metric|hits|seq", call.obj):
            r.hit("CPP-CON-09", x.line(i), f, f"{call.obj}{call.name.replace('->', '.')} with {m[1]} order", [call.obj] if re.fullmatch(ID, call.obj) else [])
    if f.short in entries(project):
        for a, b in endless(f):
            if not re.search(r" (break|return|co_return|throw) |stop|quit|exit|running|shutdown|cancel|terminate|interruption", " " + " ".join(q.text for q in t[a:b]) + " "):
                r.hit("CPP-CON-18", x.line(a), f, "nothing ends this loop")
    for a, b in endless(f):
        spawn = next((c for c in f.calls if a < c.pos < b and re.search(r"(std|boost)::thread$|pthread_create$|_beginthreadex$|CreateThread$", c.name)), None) or next((v for v in f.every if a < v.pos < b and IS["thread"].search(v.base) and v.init), None)
        if spawn is not None and re.search(r"accept|recv|receive|get_request|wait", " ".join(c.name for c in f.calls)):
            r.hit("CPP-CON-14", spawn.line, f, "one thread for each request, and no limit")
    for lam in f.lambdas:
        for i, m in x.find(rf"({ID}) \[ [^\]]+ \] (?:=|\+=|\|=) ", lam.body, lam.end):
            if re.search(r"vector<bool", x.type(m[1])) and x.captures(lam)[0] and any(re.search(r"thread|async|emplace_back|parallel", c.name) and c.pos < lam.start < c.end for c in f.calls):
                r.hit("CPP-CON-20", x.line(i), f, f"elements of {m[1]} share one byte", [m[1]])


def lock_orders(project):
    if not hasattr(project, "orders"):
        project.orders = {}
        for u in project.units:
            for f in u.functions:
                locks = [(v.pos, next((b for a, b in sorted(f.match.items(), key=lambda z: z[1] - z[0]) if f.t[a].text == "{" and a < v.pos < b), len(f.t)), [n for n in ids(v.init) if not n.startswith("std::")]) for v in f.every if v.pos >= 0 and LOCKS.search(v.type) and v.init and "scoped_lock" not in v.type]
                for p, e, a in locks:
                    for q, _, b in locks:
                        if p < q < e and a and b and a[0] != b[0]:
                            project.orders.setdefault((a[0], b[0]), (u.path, f.line, f.name))
    return project.orders


def class_threads(r, u, c, project):
    hit = lambda rule, line, f=None, note="", names=(): r.hit(rule, line, f, note, names)
    bodies = [f for f in u.functions if short(f.cls) == c.short]
    locks = [v.name for v in c.members if IS["mutex"].search(v.type.replace("mutable ", ""))]
    thread = next((v for v in c.members if re.search(r"\b(std|boost)::(j?)thread$", v.type)), None)
    every = project.bodies(c)
    if thread is not None and (bodies or u is c.unit):
        end = next((f for f in every if f.dtor), None)
        s = " ".join(q.text for q in end.t) if end is not None else ""
        if "jthread" not in thread.type and not re.search(rf"{thread.name} \. (join|detach)", s) and not (end is not None and any(re.search(rf"{thread.name} \. (join|detach)", " ".join(q.text for q in g.t)) for d in end.calls for g in project.bodies(c, d.name))) and u is c.unit:
            hit("CPP-CON-02", thread.line, None, f"the destructor of {c.short} does not join {thread.name}", [thread.name])
        order = [v.name for v in c.members]
        late = next((v for v in c.members if order.index(v.name) > order.index(thread.name) and re.search(r"mutex$|condition_variable|atomic|queue<|vector<|barrier|latch", v.type)), None)
        if late is not None and u is c.unit and ("jthread" in thread.type or end is None):
            hit("CPP-CON-19", thread.line, None, f"{late.name} is declared after {thread.name}, so it is destroyed while the thread still runs", [thread.name, late.name])
    if locks:
        kept = {}
        for f in every:
            if f.ctor or f.dtor:
                continue
            f.held = [(v.pos, next((b for a, b in sorted(f.match.items(), key=lambda z: z[1] - z[0]) if f.t[a].text == "{" and a < v.pos < b), len(f.t))) for v in f.every if v.pos >= 0 and LOCKS.search(v.type) and any(n in locks for n in ids(v.init))] + \
                [(q.pos, next((d.pos for d in f.calls if d.member == "unlock" and d.obj == q.obj and d.pos > q.pos), len(f.t))) for q in f.calls if q.member == "lock" and q.obj in locks]
            for v in c.members:
                if v.name in locks or re.search(r"atomic|mutex|condition_variable|thread|const\b|static|future|once_flag", v.type):
                    continue
                for i, q in enumerate(f.t):
                    if q.text == v.name and q.kind == "id" and v.name not in f.vars and not (i and f.t[i - 1].text in (".", "->")):
                        write = i + 1 < len(f.t) and (f.t[i + 1].text in ("=", "+=", "-=", "++", "--", "[") and f.t[i + 1].text != "[" or f.t[i + 1].text == "." and f.t[i + 2].text in ("push_back", "insert", "erase", "clear", "emplace", "emplace_back", "pop", "push", "pop_front", "assign", "resize")) or i and f.t[i - 1].text in ("++", "--")
                        kept.setdefault(v.name, []).append((f, i, any(a < i < b for a, b in f.held), write))
        for n, rows in kept.items():
            if any(inside and write for _, _, inside, write in rows) or sum(inside for _, _, inside, _ in rows) > 1 and any(write for *_, write in rows):
                loose = next(((f, i) for f, i, inside, write in rows if not inside and f.unit is u and f.access in ("public", "") and not re.search(r"(?i)unlocked|locked|nolock|_l$", f.short) and (write or any(w for _, _, z, w in rows if z))), None)
                if loose:
                    hit("CPP-CON-01", loose[0].t[loose[1]].line, loose[0], f"{n} is used with {locks[0]} held elsewhere, and without it here", [n, locks[0]])
    share = [v for v in c.members if re.search(r"\bshared_ptr<", v.type) and "atomic" not in v.type]
    if share and not locks and (thread is not None or any(f.short in entries(project) for f in every)):
        for v in share:
            sets = [(f, i) for f in every for i, q in enumerate(f.t) if q.text == v.name and i + 1 < len(f.t) and (f.t[i + 1].text == "=" or f.t[i + 1].text == "." and f.t[i + 2].text in ("reset", "swap")) and not f.ctor and v.name not in f.vars]
            reads = [f for f in every if any(q.text == v.name for q in f.t) and not f.ctor]
            if sets and len({id(f) for f in reads}) > 1 and sets[0][0].unit is u:
                hit("CPP-CON-11", sets[0][0].t[sets[0][1]].line, sets[0][0], f"{v.name} is replaced here and read in another thread", [v.name])
    cvs = [v.name for v in c.members if "condition_variable" in v.type]
    for n in cvs:
        waits = {" ".join(text(a) for a in q.args[1:]) for f in every for q in f.calls if q.member and q.member.startswith("wait") and q.obj == n and len(q.args) > 1}
        one = next(((f, q) for f in every for q in f.calls if q.member == "notify_one" and q.obj == n and f.unit is u), None)
        if len(waits) > 1 and one:
            hit("CPP-CON-21", one[1].line, one[0], f"{len(waits)} different conditions wait for {n}", [n])


# ---------------------------------------------------------------- files and streams
def files(r, u, x, project):
    f, t = x.f, x.t
    for v in f.vars.values():
        if v.pos < 0 or v.param or v.ref or v.ptr:
            continue
        kind, n = v.type, v.name
        if re.search(r"\b(ifstream|ofstream|fstream|wifstream|wofstream|QFile)$", kind) and "string" not in kind:
            checked = x.tested(n, v.pos) or x.has(rf"(?:{n} \. (?:is_open|good|fail|bad|exceptions|rdstate|isOpen|error) \( |(?:return|!|&&|\|\||\() {n} (?:;|\)|&&|\|\|)|(?:while|if) \( {n} (?:>>|\. read|\. get|<<)|std::getline \( {n} )", v.pos)
            if not checked and (v.init or x.has(rf"{n} \. open \( ")):
                r.hit("CPP-IOS-01", v.line, f, f"{n} is used without looking whether it opened", [n])
            places = [(v.pos, split(v.init, ",")[0], v.line)] if v.init else []
            places += [(c.pos, c.args[0], c.line) for c in f.calls if c.member == "open" and c.obj == n and c.args]
            for pos, path, line in places:
                why = x.outside(path)
                if why and not why.startswith("command line") and not re.search(r"canonical|realpath|lexically_|GetFullPathName", x.s) and not kept_inside(f, path, pos):
                    r.hit("CPP-IOS-04", line, f, f"path from {why}", ids(path))
            if x.has(rf"while \( ! {n} \. eof \( \) \)"):
                r.hit("CPP-IOS-02", x.line(next(i for i, _ in x.find(rf"while \( ! {n} \. eof \( \) \)"))), f, n, [n])
        if re.search(r"\b(ofstream|wofstream)$", kind) and v.init:
            name = text(v.init)
            moves = next((c for c in f.calls if re.search(r"(^|::)rename$|MoveFileEx|ReplaceFile", c.name) and c.pos > v.pos), None)
            if re.search(r"(?i)config|recipe|settings|calib|state|setpoint|param", name) and not moves and not re.search(r"(?i)tmp|temp|\.new|\.part|app\b", name):
                r.hit("CPP-IOS-06", v.line, f, f"{name[:50]} is written in place", [n])
            last = max([i for i, _ in x.find(rf"{n} (?:<<|\. write \( )", v.pos, moves.pos)] or [v.pos]) if moves else 0
            if moves and not x.has(rf"(?:{n} \. (?:good|fail|bad) \( |! {n} |if \( {n} \))", last, moves.pos):
                r.hit("CPP-IOS-12", moves.line, f, f"nobody looked whether {n} took everything before the rename", [n])
            if re.search(r"(?i)key|secret|passw|credential|token|\.pem", name) and not u.has(r"permissions\s*\(|chmod|umask|fchmod"):
                r.hit("CPP-IOS-05", v.line, f, f"{name[:50]} gets the default rights", [n])
        if re.search(r"\bfstream$", kind) and not re.search("[io]fstream$", kind):
            order = [(i, m) for i, m in x.find(rf"{n} (<<|>>|\. write \( |\. read \( |\. seekg \( |\. seekp \( |\. flush \( |\. sync \( )", v.pos)]
            for (a, p), (b, q) in zip(order, order[1:]):
                if {p[1][:2], q[1][:2]} == {"<<", ">>"} or {p[1][:7], q[1][:7]} == {". write", ". read "} or {p[1][:2], q[1][:2]} in ({"<<", ". "},) and "read" in p[1] + q[1]:
                    r.hit("CPP-IOS-11", x.line(b), f, f"{n} changes direction without a seek", [n])
                    break
    for c in f.calls:
        n = c.name
        if c.member == "read" and re.search(r"\b(ifstream|istream|fstream)$", x.type(c.obj)) and len(c.args) == 2 and c.alone and not x.has(rf"{re.escape(c.obj)} \. gcount \( ") and not x.tested(c.obj, c.end):
            r.hit("CPP-IOS-08", c.line, f, f"{c.obj} may have given fewer bytes", [c.obj])
        if re.search(r"(^|::)(exists|is_regular_file|is_directory|is_symlink|file_size)$", n) and re.search(r"fs::|filesystem::", n) and c.args and any(a <= c.pos < b for _, a, b, _ in f.conds):
            who = text(c.args[0])
            use = next((d for d in f.calls if d.pos > c.end and any(text(a) in (who, who + ".c_str()", who + ".string()") for a in d.args) and re.search(r"open|remove|rename|copy|create|stream|resize", d.name)), None) or next((v for v in f.every if v.pos > c.end and re.search("stream$", v.type) and v.init and text(v.init).startswith(who)), None)
            if use is not None:
                r.hit("CPP-IOS-03", c.line, f, f"{who[:40]} is used on line {use.line}", ids(c.args[0]))
        if re.search(r"(^|::)(remove_all|copy|recursive_directory_iterator)$", n) and re.search(r"fs::|filesystem::", n) and c.args:
            outside = x.outside(c.args[0]) or next((p.name for p in f.params if p.name in ids(c.args[0])), None)
            follow = any("follow_directory_symlink" in text(a) for a in c.args)
            if follow or n.endswith("remove_all") and outside and not re.search(r"is_symlink|canonical|starts_with|mismatch", x.s):
                r.hit("CPP-IOS-10", c.line, f, "links are followed on purpose" if follow else f"{text(c.args[0])[:40]} can lead out of the folder", ids(c.args[0]))
        if re.search(r"perms::(all|others_write|others_all)|set_unrestricted", " ".join(text(a) for a in c.args) + n):
            r.hit("CPP-IOS-05", c.line, f, "everybody can change it")
    for i, m in x.find(rf"(?:({ID}) = )?({ID}) / (?:std::filesystem::path \( |fs::path \( )?({ID}) "):
        if re.search(r"path|string", x.type(m[2])) and re.search(r"path|string", x.type(m[3])) and not re.search(r"canonical|lexically_|starts_with|is_absolute|mismatch|filename \( \)|find \( \"\.\.", x.s):
            v = f.vars.get(m[3])
            if m[3] in project.taint[id(f)] or v is not None and v.param:
                r.hit("CPP-IOS-04", x.line(i), f, f"{m[3]} can be an absolute path or contain ..", [m[3]])
    for i, m in x.find(r"<< std::(hex|oct|scientific|fixed|setprecision \( [^)]*\)|showbase|uppercase|boolalpha) "):
        a = f.statement(i)[0]
        who = next((q.text for q in t[a:i] if q.kind == "id"), "")
        v = f.vars.get(who)
        if (who in ("std::cout", "std::cerr", "std::clog", "cout", "cerr") or v is not None and v.ref) and not re.search(r"std::dec|\. flags \(|copyfmt|defaultfloat|ios_flags_saver|noshowbase|\. precision \(", x.s) and m[1] in ("hex", "oct"):
            r.hit("CPP-IOS-09", x.line(i), f, f"{who} keeps printing in {m[1]}")
            break


# ---------------------------------------------------------------- messages and stored objects
def messages(r, u, x, project):
    f, t = x.f, x.t
    for v in f.every:
        if v.pos >= 0 and re.search(r"boost::archive::(polymorphic_)?(text|binary|xml)_iarchive|cereal::(Binary|JSON|XML|Portable\w*)InputArchive", v.type):
            into = next((q for i, m in x.find(rf"{v.name} (?:>>|\() ({ID}) ", v.end) for q in [x.var(m[1])] if q is not None), None)
            if into is not None and (into.ptr or IS["smart"].search(into.type)):
                r.hit("CPP-SER-01", v.line, f, f"{into.name} is a pointer, so the data chooses the class", [into.name])
        k = project.classes.get(short(v.base))
        if v.pos >= 0 and k is not None and not v.init and not v.how and not v.ptr and not v.ref and k.kind == "struct" and not k.has("ctor") and not any(q.init for q in k.members):
            out = next((c for c in f.calls if re.search(r"(^|->|::)(write|send|sendto|fwrite|async_write|writeDatagram|Send)$", c.name) and re.search(rf"&{v.name}\b", " ".join(text(a) for a in c.args)) and c.pos > v.pos), None)
            if out is not None and not x.has(rf"(?:memset \( & {v.name} |{v.name} = \{{)", v.pos, out.pos):
                r.hit("CPP-SER-08", out.line, f, f"{v.name} was never cleared, and its unused bytes go out", [v.name])
    for c in f.calls:
        n = c.name
        if c.member in ("ReadObject", "ReadClass") or c.member == "operator>>" or n.startswith("CRuntimeClass::"):
            r.hit("CPP-SER-01", c.line, f, "the file names the class that is made")
        if c.member in ("resize", "reserve", "setSize") and c.args:
            value = project.message_value(f, c.args[0])
            if value and not f.limited(value, c.pos) and not f.limited_text(c.args[0], c.pos):
                r.hit("CPP-SER-02", c.line, f, f"{value} from {project.taint[id(f)][value]}", [value])
        if c.member in ("ParseFromArray", "ParseFromString", "ParseFromIstream", "ParsePartialFromArray", "Parse", "ParseInsitu", "MergeFromString") and c.alone and not re.search(r"HasParseError|IsInitialized", x.s):
            r.hit("CPP-SER-04", c.line, f, f"{c.obj}.{c.member} result is not looked at", [c.obj] if re.fullmatch(ID, c.obj) else [])
        if re.match(r"(flatbuffers::)?GetRoot<|flatbuffers::GetMutableRoot<", n) and "Verifier" not in u.source:
            r.hit("CPP-SER-04", c.line, f, "no flatbuffers::Verifier in this file")
        if n in ("uncompress", "inflate", "LZ4_decompress_safe", "ZSTD_decompress", "BZ2_bzDecompress") or c.member in ("decompress", "qUncompress"):
            if x.loops(c.pos) and re.search(r"\. (append|insert|write|push_back) \(", x.s) and not re.search(r"(?i)max|limit|ratio", x.s):
                r.hit("CPP-SER-06", c.line, f, "nothing limits what comes out")
        if re.fullmatch(r"(?i)parse\w*|read_?(value|node|object|array|element|item)\w*", f.short) and n in (f.short, f.name) and len(c.args) == len(f.params) and not re.search(r"(?i)depth|level|nest", x.s + " ".join(p.name for p in f.params)):
            r.hit("CPP-SER-06", c.line, f, "nothing counts how deep it goes")
    for i, m in x.find(rf"({ID}) >> ({ID}) "):
        if re.search(r"QDataStream$", x.type(m[1])) and re.search(r"QVariant", x.type(m[2])):
            r.hit("CPP-SER-01", x.line(i), f, f"{m[2]} takes any type that the data names", [m[2]])
        if re.search(r"CArchive", x.type(m[1])) and x.var(m[2]) is not None and x.var(m[2]).ptr:
            r.hit("CPP-SER-01", x.line(i), f, f"{m[2]} is a pointer, so the file chooses the class", [m[2]])
    for v in f.every:
        if v.pos >= 0 and v.how == "(" and re.search(r"\b(vector<|string$|QByteArray$)", v.type) and v.init:
            first = t[v.pos + 2:v.pos + 2 + next((k for k, q in enumerate(v.init) if q.text == ","), len(v.init))]
            value = project.message_value(f, first)
            if value and not f.limited(value, v.pos) and not f.limited_text(first, v.pos) and not (x.var(value) is not None and (x.var(value).ptr or IS["container"].search(x.type(value)))):
                r.hit("CPP-SER-02", v.line, f, f"{value} from {project.taint[id(f)][value]}", [value])
    if re.search(r"XercesDOMParser|SAX2XMLReader|SAXParser\b|DOMLSParser", x.s) and not u.has(r"setDisableDefaultEntityResolution|setLoadExternalDTD|setSecurityManager|fgXercesDisableDefaultEntityResolution"):
        i = next((i for i, _ in x.find(r"[^ ]*(?:XercesDOMParser|SAX2XMLReader|SAXParser|DOMLSParser)")), 0)
        r.hit("CPP-SER-05", x.line(i), f, "outside entities are not turned off")
    for i, m in x.find(r"[^ ]*(?:->|\.)? ?(?:put_)?(resolveExternals|ProhibitDTD|setEntityResolver)\b ?(?:=|\() (VARIANT_TRUE|true|VARIANT_FALSE|false)"):
        if (m[1] == "resolveExternals") == (m[2] in ("VARIANT_TRUE", "true")):
            r.hit("CPP-SER-05", x.line(i), f, f"{m[1]} {m[2]}")
    if re.search(r"(?i)^(load|import|restore|read|open)_?\w*(recipe|config|project|state|settings|program|calibration|model|weights)", plain(f.short)) and re.search(r"ifstream|fopen|QFile|CreateFile", x.s) and not re.search(r"(?i)crc|checksum|hash|sha\d|hmac|signature|verify|digest", near(x)):
        r.hit("CPP-SER-09", f.line, f, "nothing in this file checks that it is whole or from the right source")


def databases(r, u, x, project):
    f, t = x.f, x.t
    glued = {}
    for i, q in enumerate(t):
        if q.kind == "str" and SQL.search(q.text):
            a, b = f.statement(i)
            part = t[a:b]
            s = " ".join(z.text for z in part)
            if re.search(r'" (\+|<<) (?!")\S|(?<!") (\+|<<) "|std::format|fmt::format|\. arg \(|Format \(|sprintf|QString \( ', s) and any(z.kind == "id" and x.var(z.text) is not None and not IS["outstream"].search(x.type(z.text)) for z in part[1:]):
                m = re.search(rf"({ID}) (?:=|\+=|<<|\(|\. (?:Format|sprintf|append) \() ", s)
                glued[m[1] if m else ""] = (i, a, b)
    for c in f.calls:
        if re.fullmatch(RUN_SQL, c.name) and c.args:
            said = " ".join(text(a) for a in c.args)
            hit = next((k for k, (i, a, b) in glued.items() if a <= c.pos <= b and c.pos < i or k and re.search(rf"\b{re.escape(k)}\b", said)), None)
            if hit is not None and not re.search(r"bindValue|addBindValue|bind_text|exec_params|setString\(", said):
                r.hit("CPP-SQL-01", c.line, f, f"the text is put together on line {x.line(glued[hit][0])}", [hit] if hit else [])
    begin = next((c for c in f.calls if c.member in ("BeginTrans", "transaction", "begin", "beginTransaction", "BeginTransaction", "setAutoCommit") and re.search(r"(?i)db|conn|sess|database|sql", c.obj)), None)
    if begin is not None and any(c.member in ("CommitTrans", "commit", "Commit") for c in f.calls) and not re.search(r"(?i)rollback", x.s):
        r.hit("CPP-SQL-02", begin.line, f, "nothing rolls back when a step in between fails")


# ---------------------------------------------------------------- cryptography, secrets, TLS
def cryptography(r, u, x, project):
    f, t = x.f, x.t
    names = [v.name for v in f.vars.values()] + [f.short]
    makes = next((n for n in names if CRYPTO_USE.search(plain(n)) and not re.search(r"(?i)^key(board|_?code|_?event)|map_key", n)), None)
    for v in f.every:
        if v.pos < 0:
            continue
        if re.search(r"\b(mt19937(_64)?|default_random_engine|minstd_rand0?|ranlux\w+|knuth_b|QRandomGenerator)$", v.type) and makes:
            r.hit("CPP-CRY-01", v.line, f, f"{makes} is made with {v.base}", [makes])
        elif re.search(r"\brandom_device$", v.type) and makes and not any(re.search(r"mt19937|random_engine", w.type) for w in f.every):
            r.hit("CPP-CRY-02", v.line, f, f"{makes} is made with it", [makes])
        if re.search(r"(?i)(^|_)(nonce|iv|init_?vector)(_|$)", plain(v.name)) and (re.search(r"^(\{?0?\}?|\d+(,0)?|\"[^\"]*\")$", text(v.init)) and v.init is not None and (v.how or v.init)) and "const" not in v.type[:0] and re.search(r"(?i)encrypt|seal|cipher|gcm|aead", x.s):
            r.hit("CPP-CRY-07", v.line, f, f"{v.name} starts with the same value each time", [v.name])
    for i, m in x.find(r"[^ ]*(CryptoPP::Weak\w*::\w+|Weak1::\w+|QCryptographicHash::(?:Md5|Md4|Sha1)|\w*ECB_Mode<[^ ]*|(?:CryptoPP::)?(?:DES|DES_EDE2|ARC4|MD5|SHA1)(?:::\w+)?)(?= )"):
        if re.search(r"CryptoPP|QCrypto|Weak|ECB_Mode", m[0] + u.source[:0]) or "CryptoPP" in u.source:
            r.hit("CPP-CRY-03", x.line(i), f, m[1])
    for c in f.calls:
        said = [text(a) for a in c.args]
        if re.search(r"(Botan::)?(HashFunction|BlockCipher|Cipher_Mode|MessageAuthenticationCode)::create", c.name) and re.search(r'(?i)"(md5|sha-?1\b|sha-?160|des|rc4|.*/ecb)', " ".join(said)):
            r.hit("CPP-CRY-03", c.line, f, said[0])
        if c.name.startswith("->set_verify_mode") and "verify_none" in said[0] or c.member in ("ignoreSslErrors",) or c.member == "setPeerVerifyMode" and re.search(r"VerifyNone|QueryPeer", " ".join(said)) or c.member == "set_validate_certificates" and said[:1] == ["false"] or \
                c.name in ("grpc::InsecureChannelCredentials", "grpc::InsecureServerCredentials") or c.name in ("WinHttpSetOption", "InternetSetOptionA", "InternetSetOption") and re.search(r"SECURITY_FLAGS", " ".join(said)) and re.search(r"IGNORE_", x.s) or c.member == "enable_server_certificate_verification" and said[:1] == ["false"]:
            r.hit("CPP-TLS-01", c.line, f, f"{c.name.replace('->', '')}({', '.join(said)[:50]})")
        if c.member in ("setProtocol",) and re.search(r"TlsV1_0|TlsV1_1|SslV2|SslV3|AnyProtocol", " ".join(said)):
            r.hit("CPP-TLS-03", c.line, f, said[0])
        if c.member == "setValue" and len(said) > 1 and re.search(r'(?i)"[^"]*(passw|secret|token|api_?key)', said[0]) and not re.search(r"(?i)encrypt|protect|hash|cipher", " ".join(said) + x.s):
            r.hit("CPP-SEC-03", c.line, f, f"{said[0]} goes into the settings file")
        if c.name in ("RegSetValueExA", "RegSetValueEx", "RegSetValueExW", "WritePrivateProfileStringA", "WritePrivateProfileString", "WriteProfileString") or c.member in ("WriteProfileString", "WriteString", "SetStringValue"):
            if re.search(r'(?i)"[^"]*(passw|pwd|secret|token|api_?key)', " ".join(said)) and not re.search(r"CryptProtectData|(?i:encrypt)", x.s):
                r.hit("CPP-SEC-03", c.line, f, c.name.replace("->", ""))
    for i, m in x.find(r"[^ ]*ssl::context(?:_base)?::(sslv2|sslv3|tlsv1|tlsv11|tlsv1_client|tlsv11_client|tlsv1_server|sslv3_client)(?= )"):
        r.hit("CPP-TLS-03", x.line(i), f, m[1])
    if u.has(r"ssl::stream<|ssl::stream |SslStream") and re.search(r"(async_)?(connect|handshake) \(", x.s) and "client" in x.s and not u.has(r"host_name_verification|rfc2818_verification|SSL_set1_host|set_verify_callback|SSL_set_hostflags"):
        c = next((c for c in f.calls if c.member in ("handshake", "async_handshake")), None)
        if c is not None:
            r.hit("CPP-TLS-02", c.line, f, "no check of the name in this file")
    for i, q in enumerate(t):
        if q.text in ("==", "!=") and q.kind == "op" and i and i + 1 < len(t):
            a, b = t[i - 1], t[i + 1]
            for n in (a, b):
                if n.kind == "id" and re.search(r"(?i)(^|_)(hmac|mac|digest|signature|token|tag|password_?hash|secret|api_?key)(_|$)", plain(n.text)) and (IS["string"].search(x.type(n.text)) or IS["container"].search(x.type(n.text)) or IS["view"].search(x.type(n.text))) and (b if n is a else a).text not in ('""', "nullptr", "end") and (b if n is a else a).kind == "id":
                    r.hit("CPP-CRY-05", q.line, f, f"{n.text} is compared with {q.text}", [n.text])
                    break
    for v in f.every:
        if v.pos >= 0:
            secret_text(r, v, f)
    for i, m in x.find(r"(?:<<) ({})".format(ID)):
        if re.search(r"(?i)(^|_)(password|passwd|passphrase|secret|private_?key|api_?key|token)(_|$)", plain(m[1])) and x.var(m[1]) is not None:
            a = f.statement(i)[0]
            if re.search(r"(?i)cout|cerr|clog|log|qDebug|qInfo|LOG|TRACE", " ".join(q.text for q in t[a:i])):
                r.hit("CPP-DIS-02", x.line(i), f, m[1], [m[1]])


def random_like(s):
    """Letters and digits mixed as in a key, not a word."""
    w = re.sub(r'^\W*(u8|L|R|_T|TEXT|QStringLiteral)?\W*|\W+$', "", s)
    return len(w) >= 8 and " " not in w and (bool(re.search(r"\d", w)) and bool(re.search(r"[A-Za-z]", w)) or bool(re.search(r"[a-z][A-Z]+[a-z]", w)) or bool(re.search(r"[^\w.]", w)) or bool(re.fullmatch(r"\d{8,}", w)))


def secret_text(r, v, f):
    s = text(v.init) if v.init else ""
    if re.search(r"stream|File$|path$", v.type):
        return
    if not re.search(r'^\{?(u8)?"[^"\s]{4,}"\}?s?$|^(QStringLiteral|QByteArrayLiteral|_T|L|TEXT)\("[^"]{4,}"\)$', s) and not (re.search(r"array<|vector<", v.type) and re.fullmatch(r"\{?(0x[0-9a-fA-F]+,?|\d+,?){8,}\}?", s)):
        return
    n = plain(v.name)
    if re.search(r"(?i)(^|_)(aes_?|enc\w*_?|crypto_?|master_?|private_?|hmac_?|signing_?)?(key|iv|salt)(_|$)", n) and not re.search(r"(?i)name|path|file|id$|label|reg_?key|key_?(word|board)|map|json|header|store|persist", n) and (random_like(s) or not s.startswith(('"', '{"', 'u8"', "{u8"))):
        r.hit("CPP-CRY-04", v.line, f, v.name, [v.name])
    elif re.search(r"(?i)(^|_)(password|passwd|pwd|passphrase|secret|token|api_?key|credentials?)(_|$)", n) and not re.search(r"(?i)name|path|file|label|prompt|field|header|url|param|hint|type|unknown|invalid|error|bad_|msg|message", n) and " " not in s.strip('" ') and not re.search(r'(?i)"(password|token|secret|<|\$|%)', s):
        r.hit("CPP-SEC-01", v.line, f, v.name, [v.name])


# ---------------------------------------------------------------- network and access
def network(r, u, x, project):
    f = x.f
    for c in f.calls:
        if re.fullmatch(r"(system|popen|_popen|wsystem|_wsystem|boost::process::system|bp::system|QProcess::startDetached|ShellExecuteA?|WinExec)", c.name) and c.args:
            part = c.args[2] if c.name.startswith("ShellExecute") and len(c.args) > 2 else c.args[0]
            names = [n for n in ids(part) if x.var(n) is not None]
            glued = any(q.text == "+" for q in part) or any(q.text in ("std::format", "fmt::format") for q in part)
            v = f.vars.get(names[0]) if names else None
            made = v is not None and v.init and (any(q.text == "+" for q in v.init) or re.match(r"(std|fmt)::format", text(v.init))) or v is not None and x.has(rf"{names[0]} (?:\+=|<<) (?!\")", 0, c.pos)
            if names and (glued or made or v is not None and v.param and IS["string"].search(x.type(names[0]))):
                r.hit("CPP-CMD-01", c.line, f, f"{names[0]} becomes a part of the command", names[:2])
    for c in f.calls:
        if c.member in ("async_read_some", "async_receive", "async_write_some", "async_send") or re.search(r"(^|::)async_(read|write|read_until|connect)$", c.name):
            local = next((n for a in c.args for i, q in enumerate(a) if re.search(r"(asio::)?(buffer|dynamic_buffer)$", q.text) for n in ids(a[i:i + 4]) if x.local(n) is not None and not IS["smart"].search(x.type(n))), None)
            lam = next((l for l in f.lambdas if c.pos < l.start < c.end), None)
            if local:
                r.hit("CPP-NET-05", c.line, f, f"{local} is a local variable, and the work goes on after this function", [local])
            elif lam and x.captures(lam)[1] and not re.search(r"self|shared_from_this|weak", " ".join(lam.captures)):
                r.hit("CPP-NET-05", c.line, f, "the handler uses this, and nothing keeps the object alive")
        if c.member in ("read_some", "receive") and ASIO.search(u.source) and not x.loops(c.pos) and not re.search(r"(?i)transfer_|total|remaining|expected", x.s):
            r.hit("CPP-NET-03", c.line, f, f"{c.member} may give only a part of the message", [c.obj] if re.fullmatch(ID, c.obj) else [])
    if ASIO.search(u.source) and any(c.member in ("async_accept", "accept") for c in f.calls) and not u.has(r"steady_timer|deadline_timer|expires_(after|from_now|at)|SO_RCVTIMEO"):
        c = next(c for c in f.calls if c.member in ("async_accept", "accept"))
        r.hit("CPP-NET-04", c.line, f, "no timer in this file")
    if re.search(r"(?i)verify_?(hmac|mac|signature|tag)|check_?(hmac|mac|signature)|hmac_?verify", x.s) and any(c.name.startswith(("recv", "->recv", "->read", "->receive")) or ASIO.search(c.name) for g in u.functions for c in g.calls) and not re.search(r"(?i)nonce|counter|sequence|seq_?n|timestamp|replay|freshness", near(x)):
        c = next((c for c in f.calls if re.search(r"(?i)verify|check", c.name)), None)
        if c is not None:
            r.hit("CPP-NET-07", c.line, f, "nothing in this file counts or dates the messages")


def access(r, u, x, project):
    f, t = x.f, x.t
    for i, q in enumerate(t):
        if q.text in ("==", "!=") and q.kind == "op" and i:
            a, b = t[i - 1], t[i + 1]
            for one, two in ((a, b), (b, a)):
                if one.kind != "id" or not re.search(r"(?i)(^|_)(password|passwd|pwd|pin|pin_?code|passcode|secret|user|user_?name|login)(_|$)", plain(one.text)):
                    continue
                if two.kind == "str" and len(two.text) > 4 and re.search(r"(?i)pass|pwd|pin|secret|code", one.text):
                    r.hit("CPP-SEC-02", q.line, f, one.text, [one.text])
                    break
                if two.kind == "id" and re.search(r"(?i)pass|pwd|pin|code", one.text) and (one.text in project.taint[id(f)] or two.text in project.taint[id(f)] or any(p.name in (one.text, two.text) for p in f.params)) and re.search(r"string|int|char|auto", x.type(one.text)) and not re.search(r"(?i)attempt|tries|lock_?out|locked|fail_?count|failures|back_?off|throttl|sleep|delay", near(x)) and re.search(r"(?i)login|auth|check|verify|unlock|enter", plain(f.name) + (f.cls or "")):
                    r.hit("CPP-ACC-03", q.line, f, f"nothing counts wrong values of {one.text}", [one.text])
                    break
    for c in f.calls:
        said = " ".join(text(a) for a in c.args)
        if c.member in ("setEnabled", "setVisible", "EnableWindow", "ShowWindow", "setDisabled", "Enable", "setHidden") or c.name in ("EnableWindow", "ShowWindow"):
            cond = next((" ".join(q.text for q in t[a:b]) for _, a, b, _ in f.conds if x.f.after(b)[0] <= c.pos <= x.f.after(b)[1]), "")
            if re.search(r"(?i)admin|role|permission|logged|isuser|operator_?level|access", said + cond) and re.search(r"(?i)btn|button|action|menu|start|stop|write|apply|save", c.obj + said):
                target = re.sub(r"(?i)btn|button|action|_|ui->|ui\.", "", c.obj.split("->")[-1].split(".")[-1]).lower()
                slots = [g for w in project.units for g in w.functions if re.search(r"(?i)^on_?|clicked|triggered|slot", g.short) and target and target in g.short.lower().replace("_", "")]
                if not any(re.search(r"(?i)admin|role|permission|authori[sz]|logged", " ".join(q.text for q in g.t)) for g in slots) and slots:
                    r.hit("CPP-ACC-02", c.line, f, f"{slots[0].short} does the work and does not ask again")
    if f.cls and f.access == "public" and re.search(r"(?i)^(debug|raw|force|test|direct|unsafe|backdoor|service)_?\w*(set|write|output|valve|command|cmd|reset|enable|start|stop|open|close)|(set|write|command|output|start|stop|open|close)\w*_?(debug|raw|forced?|direct|unchecked|noauth|no_?check)$", plain(f.short)):
        others = [g for g in project.bodies(x.cls) if g is not f and re.search(r"(?i)check_?(access|auth|role|perm)|authori[sz]|require_?(role|login)|is_?(admin|allowed|authorized)", " ".join(q.text for q in g.t))] if x.cls is not None else []
        if others and not re.search(r"(?i)check|authori[sz]|require|allowed|admin", x.s):
            r.hit("CPP-ACC-04", f.line, f, f"{others[0].short} asks for rights, this one does not")


def whole(r, u, project, views):
    for v in u.globals.values():
        secret_text(r, v, None)
        s = text(v.init) if v.init else ""
        if v.init and "constexpr" not in v.type:
            bad = re.search(r"\b(std::)?(stoi|stod|stol|ifstream|regex)\(|\bnew |\.at\(", s) or re.fullmatch(r"(std::)?(ifstream|regex|fstream)", v.type) and v.how in ("(", "{")
            g = next((project.functions[n.text][0] for n in v.init if n.kind == "id" and n.text in project.functions and any(q.text == "throw" for q in project.functions[n.text][0].t)), None)
            if (bad or g is not None) and "static" not in v.type.split()[:0]:
                r.hit("CPP-EXC-18", v.line, None, f"{g.name} can throw" if g is not None else s[:60] or v.type, [v.name])
    for c in u.classes:
        for v in c.members:
            secret_text(r, v, None)
        if any(re.search(r"\b(exception|runtime_error|logic_error)$", b[2]) for b in c.bases):
            v = next((v for v in c.members if re.search(r"\b(string|vector<|map<)", v.type) and not v.ref and "shared_ptr" not in v.type), None)
            if v is not None and not c.has("copy"):
                r.hit("CPP-EXC-19", v.line, None, f"copying {c.short} copies {v.name}, and that can throw", [v.name])
        for f in c.friends:
            if re.search(r"(?i)\bclass \w*(debug|test|tool|service|backdoor)\w*", f[1]) and re.search(r"(?i)auth|access|session|control|safety|user", c.short + " ".join(m.name for m in c.methods)):
                r.hit("CPP-ACC-04", f[0], None, f"{f[1]} reaches everything in {c.short}")
        for m in c.methods:
            if re.search(r"\bthrow ?\((?!\))", m.tail) and m.func is None:
                r.hit("CPP-EXC-12", m.line, None, f"{m.name} {m.tail[:50]}")
    for d in u.declared:
        if re.search(r"\bthrow ?\((?!\))", d.tail):
            r.hit("CPP-EXC-12", d.line, None, f"{d.name} {d.tail[:50]}")
