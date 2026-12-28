"""Checks on control behavior, access to functions, and quality. They read names as well as code, so a result is a
question to test, not a verdict. A safety function still needs the analysis and tests its safety standard asks for."""
import re

from cmodel import ids, text
from view import plain, short

OUTPUT = re.compile(r"(?i)(^|_)(set|write|drive|apply|update|open|close|start|stop|enable|energi[sz]e|command)_?(\w*_)?(valve|output|outputs|pwm|dac|relay|motor|pump|heater|speed|duty|actuator|contactor|breaker|burner|brake|damper|coil|coils)s?($|_)|(^|_)(valve|relay|motor|pump|heater|pwm|dac|actuator|breaker|brake|coil|do)_(set|write|open|close|start|stop|on|off|enable|drive|update)($|_)|^(HAL_DAC_SetValue|HAL_GPIO_WritePin|gpio_put|digitalWrite|analogWrite|gpio_set_level|ledcWrite)$")
SENSOR = re.compile(r"(?i)(^|_)(read|get|sample|measure)_?(\w*_)?(adc|sensor|temp|temperature|pressure|level|flow|analog|position|speed|voltage|current)($|_)|^(HAL_ADC_GetValue|analogRead|adc_read|adc1_get_raw|ADC_GetConversionValue)$|(^|_)(adc|sensor|temp|temperature|pressure|level|flow)_(read|get|sample)")
FAULT = re.compile(r"(?i)^(HardFault|BusFault|MemManage|UsageFault|NMI|SecureFault)_Handler$|^Error_Handler$|(^|_)(fault|panic|fatal_error|failsafe|fail_safe|safety_trip)(_handler|_isr|_hook)?$|^vApplication(StackOverflow|MallocFailed)Hook$")
SAFE = re.compile(r"(?i)safe|off|stop|disable|shutdown|reset|reboot|trip|de_?energi|halt_out|_exit|\babort\b|restart|kill")
INTEGRITY = re.compile(r"(?i)crc|checksum|check_sum|lrc|hmac|cmac|gcm|poly1305|signature|verify|integrity|fletcher|adler|parity|\bmac\b|TLS|SSL")
FRESH = re.compile(r"(?i)^(\w*_)?(timestamp|time_stamp|last_update|last_updated|last_rx|updated_at|age|age_ms|quality|validity|is_valid|stale|sequence|seq_no|heartbeat)$")
MOVES = re.compile(r"(?i)(erase(?!$)|flash_?write|write_?flash|program_?flash|reboot|system_?reset|factory_?reset|write_?config|set_?config|save_?config|update_?firmware|firmware_?(write|update|begin)|write_?(coil|register|setpoint|param)s?|set_?(setpoint|mode|param|password|output)|(start|stop|open|close|trip)_?(pump|motor|valve|breaker|process|plc|cpu|drive))")
ACCESS = re.compile(r"(?i)auth|login|logged|session|permission|allowed|role|privilege|credential|token|signature|verify|unlock|is_admin|access_level|passw|certificate|hmac|SSL_|tls|key_switch|local_mode|write_protect|read_only")
LIMITED_TRIES = re.compile(r"(?i)attempt|tries|retry|retries|lockout|locked|fail_?count|failures|back_?off|throttl|sleep|delay")
FLOAT_IN = {"atof", "strtod", "strtof", "strtold", "wcstod"}
FINITE = re.compile(r"\b(isnan|isinf|isfinite|isnormal|fpclassify|__isnan|__isfinite|_finite|isnanf)\b")
UNITS = [("time", {"us", "usec", "micros", "ms", "msec", "millis", "s", "sec", "secs", "seconds", "min", "minutes", "hours", "ticks"}), ("temperature", {"degc", "celsius", "degf", "fahrenheit", "kelvin"}),
         ("pressure", {"pa", "kpa", "mpa", "psi", "bar", "mbar"}), ("length", {"mm", "cm", "meters", "inch", "inches", "feet", "ft"}), ("speed", {"rpm", "rps", "hz", "khz", "rad_s"}), ("voltage", {"mv", "volts", "uv"}), ("current", {"ma", "amps", "ua"}), ("mass", {"kg", "lb", "lbs", "grams"})]
SAME = [{"us", "usec", "micros"}, {"ms", "msec", "millis"}, {"s", "sec", "secs", "seconds"}, {"min", "minutes"}, {"degc", "celsius"}, {"degf", "fahrenheit"}, {"inch", "inches"}, {"feet", "ft"}, {"lb", "lbs"}]
LOCK = {"pthread_mutex_lock": "pthread_mutex_unlock", "mtx_lock": "mtx_unlock", "xSemaphoreTake": "xSemaphoreGive", "EnterCriticalSection": "LeaveCriticalSection", "AcquireSRWLockExclusive": "ReleaseSRWLockExclusive", "mutex_lock": "mutex_unlock", "spin_lock": "spin_unlock", "osMutexAcquire": "osMutexRelease", "k_mutex_lock": "k_mutex_unlock"}
WATCHDOG = re.compile(r"(?i)^(HAL_I?WWDG_Refresh|HAL_IWDG_Refresh|IWDG_ReloadCounter|wdt_reset|esp_task_wdt_reset|watchdog_(update|feed|kick|refresh)|(feed|kick|pet|refresh)_(the_)?(watchdog|wdt|dog)|wdt_feed|__watchdog_reset|CLRWDT)$")
RELATIVE = {"sleep_for", "msleep", "vTaskDelay", "osDelay", "usleep", "sleep", "nanosleep", "HAL_Delay", "k_msleep", "k_sleep", "delay", "Sleep", "delay_ms", "tx_thread_sleep"}
CYCLE = re.compile(r"(?i)(^|_)(pid|control|regulat\w*|setpoint|cycle)($|_)")
BYPASS = re.compile(r"(?i)^(\w*_)?(bypass|override|inhibit|defeat|disable|jumper|mask|suppress)(ed)?_(\w*_)?(safety|interlock|interlocks|alarm|alarms|trip|estop|e_stop|sis|guard|permissive|permissives|failsafe)(_\w+)?$|^(\w*_)?(safety|interlock|interlocks|alarm|alarms|trip|estop|e_stop|sis|guard|permissive|permissives)_(\w*_)?(bypass|override|inhibit|defeat|disable|suppress)(ed)?$")
NOTE = re.compile(r"(?:/\*|//)[^\n]{0,40}?\b(FIXME|TODO|XXX|HACK|BUG|KLUDGE|TBD)\b")
IS_TEST = re.compile(r"(?i)(^|/)(tests?|testing|unit_?tests?|unity|mocks?|examples?|samples?|contrib|demos?|fuzz\w*)(/|$)|(^|/)(test_[^/]*|[^/]*_tests?|[^/]*Tests?)\.(cpp|cc|cxx|c|mm)$")
DECIDES = {"if", "for", "while"}


def run(r, u, project):
    words = {x.text for x in u.tokens if x.kind == "id"}
    shared = facts(project)
    test = bool(IS_TEST.search(u.path))
    for f in u.functions:
        control(r, u, f, project, words)
        units(r, u, f)
        locks(r, u, f, shared, words)
        access(r, u, f, project, shared, words)
        if not test:
            quality(r, u, f, shared)
    if not test:
        notes = [(n, m[1]) for n, line in enumerate(u.lines, 1) for m in [NOTE.search(line)] if m]
        if notes:
            r.hit("C-QLT-06", notes[0][0], None, f"{notes[0][1]}; {len(notes)} in this file, on lines {', '.join(str(n) for n, _ in notes[:12])}{' ...' if len(notes) > 12 else ''}")
        bare = [f for f in u.functions if not f.static and f.name != "main" and f.name not in shared["tested"] and len(f.t) > 15]
        if shared["has_tests"] and bare:
            r.hit("C-QLT-05", bare[0].line, None, f"{len(bare)} in this file: {', '.join(f.name for f in bare[:8])}{' ...' if len(bare) > 8 else ''}")
        fields(r, u, shared)


def facts(project):
    """Things that need every file: who uses a name, the order of locks, and which names the tests mention."""
    if hasattr(project, "safety"):
        return project.safety
    uses, order, tested, callers, reads, has_tests = {}, {}, set(), {}, set(), False
    pasted = {w for u in project.units for m in u.macros.values() for pair in re.findall(r"(\w*)\s*##\s*(\w*)", str(m[2] or "")) for w in pair if len(w) > 2}
    for u in project.units:
        test = bool(IS_TEST.search(u.path))
        has_tests |= test and any(re.search(r"(?i)test|assert", f.name) or any("assert" in c.name.lower() for c in f.calls) for f in u.functions)
        t = u.tokens
        for i, x in enumerate(t):
            if x.kind == "id":
                uses[x.text] = uses.get(x.text, 0) + 1
                if test:
                    tested.add(x.text)
                if FRESH.match(x.text) and i and t[i - 1].text in (".", "->") and i + 1 < len(t) and t[i + 1].text not in ("=", "++", "+="):
                    reads.add(x.text)
        for m in u.macros.values():
            for w in re.findall(r"[A-Za-z_]\w*", str(m[2] or "")):
                uses[w] = uses.get(w, 0) + 1
        for f in u.functions:
            for c in f.calls:
                callers.setdefault(c.name, []).append(f)
            held = []
            for c in f.calls:
                if c.name in LOCK and c.args:
                    name = text(c.args[0])
                    for h in held:
                        if h != name:
                            order.setdefault((h, name), []).append((u, f, c))
                    held.append(name)
                elif c.name in LOCK.values() and c.args and text(c.args[0]) in held:
                    held.remove(text(c.args[0]))
    project.safety = {"uses": uses, "order": order, "tested": tested, "callers": callers, "has_tests": has_tests, "reads": reads, "pasted": tuple(pasted)}
    return project.safety


def endless(f):
    """Token ranges of loops that never end by themselves."""
    out = []
    for k, a, b, word in f.conds:
        cond = text(f.t[a:b])
        if word == "while" and cond in ("1", "true", "TRUE") or word == "for" and re.fullmatch(r"(int \w+=0)?;;", cond.replace(" ", "")):
            start, end = f.after(b)
            if end > start + 1:
                out.append((start, end))
    return out


def control(r, u, f, project, words):
    t = f.t
    if FAULT.search(f.name) and not any(SAFE.search(x.text) for x in t if x.kind == "id") and not any(c.name in project.functions for c in f.calls):
        r.hit("C-SAF-01", f.line, f, "nothing here stops an output or restarts the device")
    outputs = [c for c in f.calls if OUTPUT.search(plain(c.name))]
    for s in f.calls:
        got = f.assigned(s) if SENSOR.search(plain(s.name)) and not OUTPUT.search(plain(s.name)) else None
        if not got:
            continue
        names, use = {got}, None
        for who, at, right in f.assignments():
            if at > s.pos and names & {x.text for x in right} and not any(x.text in ("?", "<", ">") for x in right):
                names.add(who)
        use = next((c for c in outputs if c.pos > s.pos and any(n in ids(a) for a in c.args for n in names)), None)
        if use and not any(f.limited(n, use.pos) or f.limited(n, use.pos, upper=False) for n in names) and not any(re.search(r"(?i)limit|clamp|range|valid|plausib|check|sat", c.name) for c in f.calls if s.pos <= c.pos <= use.pos):
            r.hit("C-SAF-02", use.line, f, f"{got} was read on line {s.line}", [got])
    for c in f.calls:
        got = f.assigned(c) if c.name in FLOAT_IN else None
        if got and not FINITE.search(" ".join(x.text for x in t)):
            hit = next((a for _, a, b, _ in f.conds if a > c.pos and any(t[i].text == got and (t[i + 1].text in ("<", ">", "<=", ">=") or t[i - 1].text in ("<", ">", "<=", ">=")) for i in range(a, b))), None)
            if hit:
                r.hit("C-SAF-03", t[hit].line, f, f"{got} comes from {c.name}", [got])
    known = project.taint[id(f)]
    if known and outputs and not any(INTEGRITY.search(w) for w in words) and any("command line" not in v and "getenv" not in v for v in known.values()):
        hit = next((c for c in outputs if any(project.message_value(f, a) for a in c.args)), None)
        if hit:
            r.hit("C-SAF-04", hit.line, f, "no CRC, checksum or signature is named in this file")
    if f.name in project.interrupts and not re.search(r"(?i)setup|init|config", f.name):
        for c in f.calls:
            if WATCHDOG.search(plain(c.name)):
                r.hit("C-SAF-10", c.line, f, c.name)
    for a, b in endless(f):
        inside = [c for c in f.calls if a < c.pos < b]
        wait = next((c for c in inside if short(c.name) in RELATIVE), None)
        if wait and any(OUTPUT.search(plain(c.name)) or CYCLE.search(plain(c.name)) for c in inside) and any(SENSOR.search(plain(c.name)) or CYCLE.search(plain(c.name)) for c in inside):
            r.hit("C-SAF-09", wait.line, f, wait.name)
        for c in inside if any(short(d.name) in RELATIVE or re.search(r"(?i)receive|recv|wait|take|poll|select", d.name) for d in inside) else ():
            if c.name in ("malloc", "calloc", "pvPortMalloc", "k_malloc"):
                r.hit("C-SAF-12", c.line, f, c.name)
    for i in range(len(t) - 2):
        if t[i].kind == "id" and BYPASS.match(plain(t[i].text)) and t[i + 1].text == "=" and t[i + 2].text not in ("0", "false", "FALSE", "NULL"):
            r.hit("C-SAF-11", t[i].line, f, t[i].text, [t[i].text])
    for c in f.calls:
        if BYPASS.match(plain(c.name)) and c.name not in (f.name,) and not (c.args and text(c.args[-1]) in ("0", "false", "FALSE")):
            r.hit("C-SAF-11", c.line, f, c.name)


def unit_of(name):
    name = name.rstrip("_")
    parts = re.sub(r"([a-z])([A-Z])", r"\1_\2", name).lower().split("_")
    if len(parts) < 2:
        return None
    for kind, known in UNITS:
        if parts[-1] in known:
            return kind, next((min(g) for g in SAME if parts[-1] in g), parts[-1])
    return None


def units(r, u, f):
    """a_ms = b_s, a_ms + b_s, a_ms < b_s, with nothing that converts."""
    t = f.t
    for i in range(1, len(t) - 1):
        if t[i].text not in ("=", "+", "-", "<", ">", "<=", ">=", "==", "!=", "+=", "-=") or t[i].kind != "op" or t[i - 1].kind != "id" or t[i + 1].kind != "id":
            continue
        if t[i - 1].text.isupper() or t[i + 1].text.isupper() or t[i - 1].text.startswith(("tv_", "tm_")) or any(q.text.startswith(("tv_", "tm_")) for q in t[i + 1:i + 6]):
            continue
        one, k = unit_of(t[i - 1].text), i + 1
        while k + 2 < len(t) and t[k + 1].text in (".", "->"):
            k += 2
        two = unit_of(t[k].text)
        after, before = t[k + 1].text if k + 1 < len(t) else "", t[i - 2].text if i > 1 else ""
        if one and two and after != "=" and not t[k].text.isupper() and one[0] == two[0] and one[1] != two[1] and after not in ("*", "/", "(", "<<", ">>") and (before not in ("*", "/") or t[i].text == "="):
            r.hit("C-SAF-06", t[i].line, f, f"{t[i - 1].text} and {t[k].text}", [t[i - 1].text, t[k].text])


def locks(r, u, f, shared, words):
    for (one, two), places in shared["order"].items():
        if one < two and (two, one) in shared["order"]:
            for v, g, c in places + shared["order"][(two, one)]:
                if g is f:
                    r.hit("C-SAF-07", c.line, f, f"{one} and {two}")
    names = {text(c.args[0]) for c in f.calls if c.name == "xSemaphoreTake" and c.args} & {text(c.args[0]) for c in f.calls if c.name == "xSemaphoreGive" and c.args}
    for c in u_calls(u, "xSemaphoreCreateBinary"):
        got = c[0].assigned(c[1])
        if got in names and c[0] is not None:
            r.hit("C-SAF-08", c[1].line, c[0], f"{got} protects data in {f.name}", [got])
    if words & {"SCHED_FIFO", "SCHED_RR"} and "PTHREAD_PRIO_INHERIT" not in words and "PTHREAD_PRIO_PROTECT" not in words:
        for c in f.calls:
            if c.name == "pthread_mutex_init":
                r.hit("C-SAF-08", c.line, f, "threads here use fixed priorities")


def u_calls(u, name):
    return [(f, c) for f in u.functions for c in f.calls if c.name == name]


def access(r, u, f, project, shared, words):
    known = project.taint[id(f)]
    named = lambda g: any(ACCESS.search(x.text) for x in g.t if x.kind == "id") or ACCESS.search(g.name)
    if known and any("command line" not in v and "getenv" not in v and "file" not in v for v in known.values()) and not named(f):
        above = shared["callers"].get(f.name, [])
        inner = next((c for c in f.calls if MOVES.search(plain(c.name)) and any(c.pos > a for _, a, _, w in f.conds if w in ("if", "switch"))), None)
        if inner and not any(named(g) for g in above) and not any(named(g) for c in f.calls for g in project.functions.get(c.name, [])[:1]):
            r.hit("C-ACC-01", inner.line, f, inner.name)
    for c in f.calls:
        if c.name in ("strcmp", "strncmp", "memcmp", "CRYPTO_memcmp", "timingsafe_bcmp", "crypto_verify_32") and any(re.search(r"(?i)passw|passcode|(^|_)pin(_|$)", n) for a in c.args for n in ids(a)) and project.why(f, [x for a in c.args for x in a]):
            around = [f] + shared["callers"].get(f.name, [])
            if not any(LIMITED_TRIES.search(x.text) for g in around for x in g.t if x.kind == "id"):
                r.hit("C-ACC-02", c.line, f)


def quality(r, u, f, shared):
    t, paths = f.t, 1
    for x in t:
        paths += x.text in ("case", "&&", "||", "?") or x.kind == "id" and x.text in DECIDES
    if paths > 20:
        r.hit("C-QLT-01", f.line, f, f"about {paths} paths")
    deep, worst = 0, None
    for i, x in enumerate(t):
        if x.kind != "op":
            continue
        if x.text == "{" and i and t[i - 1].text in (")", "else", "do"):
            deep += 1
            if deep == 6 and not worst:
                worst = x
        elif x.text == "}" and any(b == i and a and t[a - 1].text in (")", "else", "do") for a, b in f.match.items() if t[a].text == "{"):
            deep -= 1
    if worst:
        r.hit("C-QLT-02", worst.line, f)
    if f.static and not any(x.text in ("inline", "__attribute__", "__inline", "__used", "__init", "__exit") or "INLINE" in x.text for x in f.head) and not f.name.startswith(shared["pasted"]) and not f.name.endswith(shared["pasted"]) and shared["uses"].get(f.name, 0) < 2 and not any(f.name in d[1] if isinstance(d, tuple) else f.name in str(d) for d in u.directives):
        r.hit("C-QLT-03", f.line, f, f.name)
    counts = {}
    for i, x in enumerate(t):
        if x.kind == "id" and not (i and t[i - 1].text in (".", "->")):
            counts.setdefault(x.text, []).append(i)
    for v in f.vars.values():
        if v.param or v.ptr or v.ref or v.array or v.pos < 0 or re.search(r"static|extern|volatile|register|struct|union|\bunused\b", v.type) or v.name in f.twice or any(re.search(rf"\b{re.escape(v.name)}\b", str(m[2] or "")) for w in counts for m in [u.macros.get(w)] if m):
            continue
        sets = [at for who, at, _ in f.assignments(v.name)]
        if any(any(a <= at < b for _, a, b, _ in f.conds) or at and t[at - 1].text in ("(", "=", ",") for at in sets):
            continue            # its value is used where it is set
        seen = [i for i in counts.get(v.name, []) if i not in sets and i != v.pos]
        if sets and not seen and any(a < c.pos for c in f.calls for a in sets):
            r.hit("C-QLT-04", t[sets[-1]].line, f, v.name, [v.name])


def fields(r, u, shared):
    """timestamp or quality fields that are written somewhere and read nowhere."""
    done = set()
    for f in u.functions:
        t = f.t
        for i in range(1, len(t) - 1):
            if t[i].kind == "id" and FRESH.match(t[i].text) and t[i - 1].text in (".", "->") and t[i + 1].text == "=" and t[i].text not in shared["reads"] and t[i].text not in done:
                done.add(t[i].text)
                r.hit("C-SAF-05", t[i].line, f, t[i].text, [t[i].text])
