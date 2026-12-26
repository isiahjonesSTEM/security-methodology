"""Checks on control behavior, access, quality, and what changes between Windows, macOS and Linux. They read names as well
as code, so a result is a question to test, not a verdict. A safety function still needs the analysis and tests its safety
standard asks for. Called by scan.py. Read-only."""
import ast
import re

RULES = {
    "PY-SAF-01": ("CWE-636", "Error while an output is driven is caught, and nothing brings the output to a safe state"),
    "PY-SAF-02": ("CWE-1284", "Sensor value drives an output without a plausibility check"),
    "PY-SAF-03": ("CWE-754", "Number from outside compared without a check for NaN or infinity"),
    "PY-SAF-04": ("CWE-672", "Age or quality of a value is stored but never checked in this file"),
    "PY-SAF-05": ("CWE-682", "Values in different units are mixed without a conversion"),
    "PY-SAF-06": ("CWE-833", "Two locks are taken in opposite order, so two threads can stop each other"),
    "PY-SAF-07": ("CWE-691", "Control loop waits a fixed time after its work, so its period drifts"),
    "PY-SAF-08": ("CWE-693", "Safety function, interlock or alarm can be bypassed in code"),
    "PY-SAF-09": ("CWE-672", "Wall clock used to measure a time limit; it can jump"),
    "PY-ACC-01": ("CWE-306", "Received data changes a device or its state with no sign of a login or permission check"),
    "PY-ACC-02": ("CWE-307", "Password check with no limit on attempts"),
    "PY-QLT-01": ("CWE-1121", "Function has too many paths to test well (complexity above 20)"),
    "PY-QLT-02": ("CWE-1124", "Blocks nested more than five deep"),
    "PY-QLT-03": ("CWE-561", "Code after return, raise, break or continue can never run"),
    "PY-QLT-04": ("CWE-563", "Result is stored but never used"),
    "PY-QLT-05": ("CWE-1076", "Project has tests, but none of them names these public functions"),
    "PY-QLT-06": ("CWE-546", "Note in the code says that work or a fix is missing"),
    "PY-PLT-01": ("CWE-758", "Module that exists on one system only, imported without a fallback"),
    "PY-PLT-02": ("CWE-1076", "Text file opened without an encoding, so the result depends on the computer"),
    "PY-PLT-03": ("CWE-732", "File permissions set with chmod in code that also runs on Windows, where they have no such effect"),
    "PY-PLT-04": ("CWE-428", "Windows program started from one text with a space in an unquoted path"),
    "PY-PLT-05": ("CWE-250", "Windows registry key opened with every right"),
    "PY-PLT-06": ("CWE-78", "AppleScript or a Windows document started from variable text"),
    "PY-PLT-07": ("CWE-214", "Password passed on a command line, where other programs can read it"),
}
INSPECTION = {"PY-SAF-08", "PY-QLT-01", "PY-QLT-02", "PY-QLT-03", "PY-QLT-04", "PY-QLT-05", "PY-QLT-06", "PY-PLT-01", "PY-PLT-02", "PY-PLT-05", "PY-PLT-07"}
HOW = {
    "PY-SAF-01": ("Raise the error with a stand-in for the output, and read the output afterward", "Set the safe value in the handler, record the fault, and raise it again"),
    "PY-SAF-02": ("Feed the lowest, highest and a stuck value to a stand-in output", "Compare with the physical range and the last value, and go to a safe state when it does not fit"),
    "PY-SAF-03": ("Pass \"nan\" and \"inf\"; every comparison with NaN is false", "math.isfinite() first, and treat a bad number as a fault"),
    "PY-SAF-04": ("Stop updating the value and see whether it is still used", "Refuse values that are too old or marked bad"),
    "PY-SAF-05": ("Compute one known case by hand and compare", "Convert once at the input, and keep the unit in every name"),
    "PY-SAF-06": ("Run both paths in two threads with a time limit", "One fixed order for all locks"),
    "PY-SAF-07": ("Measure the period with slow work in the loop", "Wait until a fixed next time from time.monotonic(), and report a missed one"),
    "PY-SAF-08": ("Read who can set it, how long it lasts and who is told", "A permission, a time limit, an alarm while active, and a record"),
    "PY-SAF-09": ("Replace time.time with a clock that jumps back and forward", "time.monotonic()"),
    "PY-ACC-01": ("Send the data without logging in, to a stand-in device", "Check who sent it and whether they may do this, before acting"),
    "PY-ACC-02": ("Send wrong passwords quickly and count them", "Count failures, slow down, and lock for a time"),
    "PY-QLT-01": ("Read the count in the note", "Split it by task, and test each part"),
    "PY-QLT-02": ("Read the line", "Return early, or move inner blocks to functions"),
    "PY-QLT-03": ("Read the line", "Remove it, or correct the jump before it"),
    "PY-QLT-04": ("Read what should happen with it", "Use it, or remove it"),
    "PY-QLT-05": ("Read the coverage report of your tests", "Add a test for normal, limit and wrong input"),
    "PY-QLT-06": ("Read the note", "Finish it, or track it on the POA&M"),
    "PY-PLT-01": ("Import the module on the other system", "try and except ImportError with another way, or state the supported systems"),
    "PY-PLT-02": ("Write and read a letter with an accent on Windows", "encoding=\"utf-8\""),
    "PY-PLT-03": ("Read the access list of the file on a Windows test machine", "Set the access list with icacls or pywin32 on Windows"),
    "PY-PLT-04": ("Put a marker program at the first part of the path on a test machine", "Pass a list, with the full path as its first entry"),
    "PY-PLT-05": ("Read what the key is used for", "Ask only for KEY_READ or KEY_SET_VALUE"),
    "PY-PLT-06": ("Pass text that starts a harmless marker program", "A fixed script with values passed as arguments"),
    "PY-PLT-07": ("List the running programs while it works", "Standard input, a protected file or the system's key store"),
}
WORDS = lambda *w: re.compile(r"(?i)(^|_)(" + "|".join(w) + r")(_|$)")
OUTPUT = re.compile(r"(?i)^(set|write|drive|apply|update|open|close|start|stop|enable|energi[sz]e|command)_(\w+_)?(valve|output|outputs|pwm|dac|relay|motor|pump|heater|speed|duty|actuator|contactor|breaker|burner|brake|damper|coil|coils)s?$|^write_(coil|coils|register|registers|tag|tags|node)$|^(valve|relay|motor|pump|heater|pwm|breaker|actuator)_(set|on|off|open|close|start|stop)$|^ChangeDutyCycle$")
SENSOR = re.compile(r"(?i)^(read|get|sample|measure)_(\w+_)?(adc|sensor|temp|temperature|pressure|level|flow|analog|position|voltage|current)$|^(adc|sensor|temperature|pressure|level|flow)_(read|get|value)$|^read_(holding|input)_registers$")
SAFE = re.compile(r"(?i)safe|off|stop|disable|shutdown|close|reset|trip|abort|exit|cleanup|terminate")
FRESH = re.compile(r"(?i)^(\w*_)?(timestamp|last_update|last_updated|updated_at|age|quality|validity|is_valid|stale|sequence|heartbeat)$")
UNITS = [("time", {"us", "ms", "msec", "millis", "s", "sec", "secs", "seconds", "min", "minutes", "hours"}), ("temperature", {"degc", "celsius", "degf", "fahrenheit", "kelvin"}), ("pressure", {"pa", "kpa", "mpa", "psi", "bar", "mbar"}),
         ("length", {"mm", "cm", "meters", "inch", "inches", "feet", "ft"}), ("speed", {"rpm", "rps", "hz", "khz"}), ("voltage", {"mv", "volts"}), ("current", {"ma", "amps"}), ("mass", {"kg", "lb", "lbs", "grams"})]
SAME = [{"ms", "msec", "millis"}, {"s", "sec", "secs", "seconds"}, {"min", "minutes"}, {"degc", "celsius"}, {"degf", "fahrenheit"}, {"inch", "inches"}, {"feet", "ft"}, {"lb", "lbs"}]
CYCLE = re.compile(r"(?i)(^|_)(pid|control|regulat\w*|setpoint)($|_)")
BYPASS = re.compile(r"(?i)^(\w*_)?(bypass|override|inhibit|defeat|disable|mask|suppress)(ed)?_(\w*_)?(safety|interlock|interlocks|alarm|alarms|trip|estop|e_stop|sis|permissive|permissives)(_\w+)?$|^(\w*_)?(safety|interlock|interlocks|alarm|alarms|trip|estop|e_stop|sis|permissive|permissives)_(\w*_)?(bypass|override|inhibit|defeat|disable|suppress)(ed)?$")
MOVES = re.compile(r"(?i)^(write_(coil|coils|register|registers|tag|node|setpoint|config)|set_(setpoint|mode|config|password|output)|factory_reset|reboot|restart_(plc|device|cpu)|update_firmware|(start|stop|open|close|trip)_(pump|motor|valve|breaker|process|plc|cpu|drive))$")
ACCESS = re.compile(r"(?i)auth|login|logged|session|permission|allowed|role|privilege|credential|token|signature|verify|is_admin|access|passw|certificate|hmac|ssl|tls|current_user|depends")
TRIES = re.compile(r"(?i)attempt|tries|retry|lockout|locked|fail|back_?off|throttl|limiter|ratelimit|rate_limit|sleep")
RECEIVES = {"recv", "recvfrom", "get_json", "receive", "receive_json", "receive_text", "consume", "poll"}
ONE_SYSTEM = {"fcntl": "Linux and macOS", "termios": "Linux and macOS", "pwd": "Linux and macOS", "grp": "Linux and macOS", "resource": "Linux and macOS", "pty": "Linux and macOS", "syslog": "Linux and macOS", "winreg": "Windows", "msvcrt": "Windows", "winsound": "Windows", "win32api": "Windows", "win32con": "Windows", "win32security": "Windows", "_winreg": "Windows", "Foundation": "macOS", "AppKit": "macOS"}
NOTE = re.compile(r"#[^\n]{0,40}?\b(FIXME|TODO|XXX|HACK|BUG|KLUDGE|TBD)\b")
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
JUMPS = (ast.Return, ast.Raise, ast.Break, ast.Continue)
BLOCKS = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)


def word(node):
    """The last name of what is called or read: a.b.c() gives c."""
    if isinstance(node, ast.Call):
        node = node.func
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def own(node):
    """Everything inside a function except other functions."""
    queue = list(ast.iter_child_nodes(node))
    while queue:
        n = queue.pop(0)
        yield n
        if not isinstance(n, FUNCTIONS + (ast.Lambda, ast.ClassDef)):
            queue.extend(ast.iter_child_nodes(n))


names = lambda node: {n.id if isinstance(n, ast.Name) else n.attr for n in ast.walk(node) if isinstance(n, (ast.Name, ast.Attribute))}


def is_test(path):
    parts = path.lower().split("/")
    return any(x in ("test", "tests", "testing", "examples", "docs") for x in parts[:-1]) or parts[-1].startswith("test_") or parts[-1].endswith("_test.py") or parts[-1] == "conftest.py"


def run(s, tree, add):
    test = is_test(s.path)
    every = [n for n in ast.walk(tree) if isinstance(n, FUNCTIONS)]
    source = "\n".join(s.lines)
    stated, read = {}, set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and FRESH.match(n.attr):
            stated.setdefault(n.attr, n) if isinstance(n.ctx, ast.Store) else read.add(n.attr)
        elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and FRESH.match(str(n.slice.value)):
            stated.setdefault(n.slice.value, n) if isinstance(n.ctx, ast.Store) else read.add(n.slice.value)
    for k, n in stated.items():
        if k not in read and not test and not k.startswith("_"):
            add("PY-SAF-04", n)
    orders = {}
    for f in every:
        pairs = lock_pairs(f)
        for one, two, at in pairs:
            orders.setdefault((one, two), []).append(at)
    for (one, two), places in orders.items():
        if (two, one) in orders:
            for at in places:
                add("PY-SAF-06", at)
    for f in every:
        function(s, f, add, test, every, tree)
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and not (isinstance(n.value, ast.Constant) and not n.value.value):
            if any(BYPASS.match(word(t)) for t in n.targets):
                add("PY-SAF-08", n)
        elif isinstance(n, ast.Call):
            call(s, n, add, source, test)
            if BYPASS.match(word(n)) and not any(isinstance(a, ast.Constant) and a.value is False for a in n.args):
                add("PY-SAF-08", n)
        units(n, add)
        for field in ("body", "orelse", "finalbody"):
            rows = getattr(n, field, None)
            if isinstance(rows, list):
                k = next((i for i, x in enumerate(rows[:-1]) if isinstance(x, JUMPS)), None)
                if k is not None and not (isinstance(rows[k + 1], ast.Expr) and isinstance(rows[k + 1].value, (ast.Yield, ast.Constant))):
                    add("PY-QLT-03", rows[k + 1])
    guarded = {id(x) for t in ast.walk(tree) if isinstance(t, (ast.Try, ast.If)) or isinstance(t, FUNCTIONS) for x in ast.walk(t)}
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)) and id(n) not in guarded and not test:
            for m in ([a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""]):
                if m.split(".")[0] in ONE_SYSTEM and not re.search(r"(?i)(posix|unix|linux|win32|windows|darwin|macos)", s.path):
                    add("PY-PLT-01", n, note=f"{m} exists on {ONE_SYSTEM[m.split('.')[0]]} only")
    notes = [i for i, line in enumerate(s.lines, 1) if NOTE.search(line)]
    if notes and not test:
        at = ast.Pass(lineno=notes[0], col_offset=0, end_lineno=notes[0], end_col_offset=0)
        add("PY-QLT-06", at, note=f"{len(notes)} in this file, on lines {', '.join(map(str, notes[:12]))}{' ...' if len(notes) > 12 else ''}")


def lock_pairs(f):
    out = []

    def walk(rows, held):
        for n in rows:
            if isinstance(n, FUNCTIONS + (ast.ClassDef,)):
                continue
            now = held
            if isinstance(n, (ast.With, ast.AsyncWith)):
                for item in n.items:
                    name = ast.unparse(item.context_expr)
                    if re.search(r"(?i)lock|mutex", name) and "(" not in name:
                        out.extend((h, name, item.context_expr) for h in now if h != name)
                        now = now + [name]
            for field in ("body", "orelse", "finalbody"):
                walk(getattr(n, field, None) or [] if isinstance(getattr(n, field, None), list) else [], now)
            for h in getattr(n, "handlers", []):
                walk(h.body, now)
    walk(f.body, [])
    return out


def function(s, f, add, test, every, tree):
    inside = list(own(f))
    calls = [n for n in inside if isinstance(n, ast.Call)]
    text = names(f) | {a.arg for a in f.args.args + f.args.kwonlyargs}
    outputs = [c for c in calls if OUTPUT.match(word(c))]
    for t in inside:
        if isinstance(t, ast.Try) and any(OUTPUT.match(word(c)) for b in t.body for c in ast.walk(b) if isinstance(c, ast.Call)):
            for h in t.handlers:
                broad = h.type is None or any(x in ("Exception", "BaseException", "OSError", "IOError") for x in names(h.type))
                acts = [c for b in h.body for c in ast.walk(b) if isinstance(c, ast.Call)]
                if broad and not any(isinstance(x, ast.Raise) for b in h.body for x in ast.walk(b)) and not any(SAFE.search(word(c)) for c in acts) and \
                        not any(SAFE.search(word(c)) for b in t.finalbody for c in ast.walk(b) if isinstance(c, ast.Call)):
                    add("PY-SAF-01", h.body[0])
    limits = {x for n in inside if isinstance(n, ast.Compare) for x in names(n)} | {x for c in calls if re.search(r"(?i)^(min|max|clamp|clip|limit\w*|check\w*|valid\w*|plausib\w*|in_range)$", word(c)) for a in c.args for x in names(a)}
    refused = {id(n.operand) for n in inside if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not) and isinstance(n.operand, ast.Compare) and len(n.operand.ops) > 1}      # not low <= x <= high also refuses NaN
    carried = {}
    for n in sorted((n for n in inside if isinstance(n, ast.Assign)), key=lambda n: n.lineno):
        got = [t.id for t in n.targets if isinstance(t, ast.Name)]
        if isinstance(n.value, ast.Call) and SENSOR.match(word(n.value)):
            carried.update({g: g for g in got})
        elif names(n.value) & set(carried):
            carried.update({g: carried[next(iter(names(n.value) & set(carried)))] for g in got})
        if isinstance(n.value, ast.Call) and word(n.value) == "float" and n.value.args and not isinstance(n.value.args[0], ast.Constant) and not text & {"isfinite", "isnan", "isinf"}:
            for g in got:
                hit = next((c for c in inside if isinstance(c, ast.Compare) and id(c) not in refused and c.lineno >= n.lineno and any(isinstance(o, (ast.Lt, ast.Gt, ast.LtE, ast.GtE)) for o in c.ops) and any(isinstance(x, ast.Name) and x.id == g for x in [c.left] + c.comparators)), None)
                if hit:
                    add("PY-SAF-03", hit)
    for c in outputs:
        used = {x for a in list(c.args) + [k.value for k in c.keywords] for x in names(a)} & set(carried)
        direct = any(isinstance(x, ast.Call) and SENSOR.match(word(x)) for a in c.args for x in ast.walk(a))
        if (used or direct) and not (used | {carried[u] for u in used}) & limits:
            add("PY-SAF-02", c)
    for loop in inside:
        if isinstance(loop, ast.While) and isinstance(loop.test, ast.Constant) and loop.test.value:
            here = [c for b in loop.body for c in ast.walk(b) if isinstance(c, ast.Call)]
            wait = next((c for c in here if s.dotted(c.func) in ("time.sleep", "asyncio.sleep") and c.args and isinstance(c.args[0], (ast.Constant, ast.Name))), None)
            if wait and any(OUTPUT.match(word(c)) or CYCLE.search(word(c)) for c in here) and any(SENSOR.match(word(c)) or CYCLE.search(word(c)) for c in here):
                add("PY-SAF-07", wait)
    clock = {t.id: n for n in inside if isinstance(n, ast.Assign) and any(isinstance(c, ast.Call) and s.dotted(c.func) == "time.time" for c in ast.walk(n.value)) for t in n.targets if isinstance(t, ast.Name)}
    for c in inside:
        if isinstance(c, ast.Compare) and any(isinstance(x, ast.Call) and s.dotted(x.func) == "time.time" for x in ast.walk(c)) and names(c) & set(clock) and any(isinstance(o, (ast.Lt, ast.Gt, ast.LtE, ast.GtE)) for o in c.ops):
            add("PY-SAF-09", c)
    marks = {word(d) or ast.unparse(d) for d in f.decorator_list}
    known = any(ACCESS.search(w) for w in text | marks | {f.name}) or any(ACCESS.search(ast.unparse(d)) for d in list(f.decorator_list) + [x for x in f.args.defaults + f.args.kw_defaults if x])
    incoming = {t.id for n in inside if isinstance(n, ast.Assign) and any(isinstance(c, ast.Call) and word(c) in RECEIVES for c in ast.walk(n.value)) for t in n.targets if isinstance(t, ast.Name)}
    if not test and not known and incoming:
        callers = [g for g in every if g is not f and any(isinstance(c, ast.Call) and word(c) == f.name for c in ast.walk(g))]
        if not any(ACCESS.search(w) for g in callers for w in names(g)):
            hit = next((c for c in calls if MOVES.match(word(c))), None)
            if hit:
                add("PY-ACC-01", hit)
    if not test:
        for c in calls:
            if (s.dotted(c.func) or "").split(".")[-1] in ("check_password_hash", "checkpw", "compare_digest", "check_password") and any("pass" in x.lower() or "pin" == x.lower() for a in c.args for x in names(a)) \
                    and not any(TRIES.search(w) for w in text | marks) and re.search(r"(?i)login|log_in|sign_?in|authenticate|unlock|token", f.name):
                add("PY-ACC-02", c)
        paths = 1 + sum(isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler, ast.comprehension)) + (len(n.values) - 1 if isinstance(n, ast.BoolOp) else 0) for n in inside)
        if paths > 20:
            add("PY-QLT-01", f, True, note=f"about {paths} paths")
        deep = deepest(f.body, 0)
        if deep:
            add("PY-QLT-02", first_line(deep))
        stored = {}
        for n in inside:
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and isinstance(n.value, (ast.Call, ast.Await)) and not n.targets[0].id.startswith("_"):
                stored.setdefault(n.targets[0].id, n)
        used = {n.id for n in ast.walk(f) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Store)} | {x for n in ast.walk(f) if isinstance(n, (ast.Global, ast.Nonlocal)) for x in n.names} | \
            {n.target.id for n in ast.walk(f) if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name)}
        for k, n in stored.items():
            if k not in used and "locals" not in text:
                add("PY-QLT-04", n)


def first_line(node):
    return ast.Pass(lineno=node.lineno, col_offset=node.col_offset, end_lineno=node.lineno, end_col_offset=node.col_offset)


def deepest(rows, level):
    for n in rows:
        if isinstance(n, FUNCTIONS + (ast.ClassDef,)):
            continue
        at = level + isinstance(n, BLOCKS)
        if at > 5:
            return n
        for field in ("body", "orelse", "finalbody"):
            inner = getattr(n, field, None)
            if isinstance(inner, list):
                chain = field == "orelse" and len(inner) == 1 and isinstance(inner[0], ast.If) and isinstance(n, ast.If)
                got = deepest(inner, level if chain else at)
                if got:
                    return got
        for h in getattr(n, "handlers", []):
            got = deepest(h.body, at)
            if got:
                return got
    return None


def unit_of(node):
    name = word(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""
    parts = name.lower().split("_")
    if len(parts) > 1 and not name.isupper() and not name.startswith("tm_"):
        for kind, known in UNITS:
            if parts[-1] in known:
                return kind, next((min(g) for g in SAME if parts[-1] in g), parts[-1])
    return None


def units(n, add):
    sides = [(n.targets[0], n.value)] if isinstance(n, ast.Assign) else [(n.left, n.right)] if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Sub)) else \
        [(n.left, n.comparators[0])] if isinstance(n, ast.Compare) else [(ast.Name(k.arg or "", ast.Load()), k.value) for k in n.keywords] if isinstance(n, ast.Call) else []
    for a, b in sides:
        one, two = unit_of(a), unit_of(b)
        if one and two and one[0] == two[0] and one[1] != two[1]:
            add("PY-SAF-05", n)
            return


def call(s, n, add, source, test):
    name, method = s.dotted(n.func) or "", word(n)
    kw = {k.arg: k.value for k in n.keywords if k.arg}
    windows = bool(re.search(r"\bwinreg\b|os\.name\s*==\s*[\"']nt|sys\.platform\s*(==|\.startswith\()\s*[\"']win|platform\.system\(\)\s*==\s*[\"']Windows|\bwin32\w+\b", source))
    first = n.args[0] if n.args else None
    if (name == "open" or method in ("read_text", "write_text")) and "encoding" not in kw and not test:
        mode = s.constant(n.args[1]) if name == "open" and len(n.args) > 1 else s.constant(kw["mode"]) if "mode" in kw else "r"
        if isinstance(mode, str) and "b" not in mode and not (name == "open" and len(n.args) > 3) and windows:
            add("PY-PLT-02", n)
    if name == "os.chmod" and windows and len(n.args) > 1:
        add("PY-PLT-03", n)
    if name.split(".")[0] in ("subprocess", "os") and isinstance(first, ast.Constant) and isinstance(first.value, str) and re.match(r"(?i)[a-z]:\\[^\"]* [^\"]*\.exe", first.value) and name != "os.path.exists" and method in ("run", "Popen", "call", "check_call", "check_output", "system"):
        add("PY-PLT-04", n)
    if name in ("winreg.OpenKey", "winreg.CreateKeyEx", "winreg.OpenKeyEx") and any("KEY_ALL_ACCESS" in names(a) for a in list(n.args) + list(kw.values())):
        add("PY-PLT-05", n)
    if name == "os.startfile" and first is not None and not s.all_literal(first):
        add("PY-PLT-06", n)
    if name.split(".")[0] == "subprocess" and isinstance(first, (ast.List, ast.Tuple)) and first.elts:
        program = str(s.constant(first.elts[0]))
        if program.split("/")[-1] == "osascript" and any(s.built_text(x) for x in first.elts[1:]):
            add("PY-PLT-06", n)
        for one, two in zip(first.elts, first.elts[1:]):
            flag = s.constant(one)
            if isinstance(flag, str) and re.fullmatch(r"(?i)--?(p|pw|pass|passwd|password|secret|token|w)", flag) and re.search(r"(?i)passw|secret|token|(^|_)pwd$", word(two)) and not s.all_literal(two):
                add("PY-PLT-07", n)
                break
        if any(isinstance(x, ast.JoinedStr) and re.search(r"(?i)--?(p|pw|password|secret|token)=?$", str(getattr(x.values[0], "value", ""))) for x in first.elts if getattr(x, "values", None)):
            add("PY-PLT-07", n)


def project(trees):
    """Public functions that no test names. trees: [(path, tree, lines)]"""
    tests = [(p, t) for p, t, _ in trees if is_test(p) and any(isinstance(n, FUNCTIONS) and n.name.startswith("test") for n in ast.walk(t))]
    if not tests:
        return []
    said = {w for _, t in tests for w in names(t)} | {a.name.split(".")[-1] for _, t in tests for n in ast.walk(t) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    out = []
    for path, tree, lines in trees:
        bare = [n for n in tree.body if isinstance(n, FUNCTIONS) and not n.name.startswith("_") and n.name not in said and n.name != "main"] if not is_test(path) and not path.endswith("setup.py") else []
        if bare:
            cwe, title = RULES["PY-QLT-05"]
            f = bare[0]
            out.append({"rule": "PY-QLT-05", "cwe": cwe, "title": title, "file": path, "line": f.lineno, "end_line": f.lineno, "column": 1, "scope": "<module>", "scope_lines": None,
                        "code": lines[f.lineno - 1].strip(), "only_when": [], "names": [], "note": f"{len(bare)} in this file: {', '.join(x.name for x in bare[:8])}{' ...' if len(bare) > 8 else ''}"})
    return out


def page():
    """The part of references/checks.md that this file owns."""
    out, group = [], None
    title = {"SAF": "Functional safety and control behavior", "ACC": "Access to functions", "QLT": "Quality and maintainability", "PLT": "Windows, macOS and Linux differences"}
    for r, (cwe, text) in RULES.items():
        if r[3:6] != group:
            group = r[3:6]
            out += ["", f"## {title[group]}", "", "| Check | Defect | How to prove it | Repair direction |", "|---|---|---|---|"]
        out.append(f"| {r} | {text} ({cwe}) | {'Inspection. ' if r in INSPECTION else ''}{HOW[r][0]} | {HOW[r][1]} |")
    return "\n".join(out).strip() + "\n"
