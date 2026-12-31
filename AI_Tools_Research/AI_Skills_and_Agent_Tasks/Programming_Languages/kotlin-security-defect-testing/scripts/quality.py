"""Checks of quality, of old Kotlin and Android, and of switched-off checks in the source."""
import hashlib
import re

from checks_lang import hit, logs
from ktapi import PLANTWORD
from ktlook import (after, below, inside, is_example, is_generated, is_test, lambdas, name_of, nodes, plain, recv_of, tname, unused, value)
from ktmodel import show

HIDDEN = re.compile("[\u202a-\u202e\u2066-\u2069\u200b\u200e\u200f\u2060\ufeff]")
# function or type of Kotlin -> (what changed, what to use)
KOTLIN = {"kotlin.text.toLowerCase": "depends on the language of the device; lowercase()", "kotlin.text.toUpperCase": "depends on the language of the device; uppercase()", "kotlin.text.capitalize": "replaceFirstChar { }", "kotlin.text.decapitalize": "replaceFirstChar { }", "kotlin.text.appendln": "appendLine",
          "kotlin.collections.sumBy": "sumOf", "kotlin.collections.sumByDouble": "sumOf", "kotlin.text.sumBy": "sumOf", "kotlin.Char.toInt": "code for the number of the letter, digitToInt for the digit", "kotlin.Char.toByte": "code.toByte()", "kotlin.Char.toShort": "code.toShort()", "kotlin.Char.toLong": "code.toLong()", "kotlin.Char.toDouble": "code.toDouble()",
          "kotlin.Int.toChar0": "", "kotlin.Long.toChar": "toInt().toChar()", "kotlin.Double.toChar": "toInt().toChar()", "kotlin.Double.toShort": "toInt().toShort()", "kotlin.Double.toByte": "toInt().toByte()", "kotlin.Float.toShort": "toInt().toShort()", "kotlin.Float.toByte": "toInt().toByte()",
          "kotlin.native.concurrent.freeze": "the new memory needs no freeze", "kotlin.native.concurrent.isFrozen": "the new memory needs no freeze", "kotlin.native.concurrent.ensureNeverFrozen": "the new memory needs no freeze", "kotlin.jvm.javaClass<T>": "T::class.java", "kotlin.io.createTempFile": "kotlin.io.path.createTempFile, or java.nio.file.Files; the old one gives everybody the right to read",
          "kotlin.io.createTempDir": "kotlin.io.path.createTempDirectory; the old one gives everybody the right to read", "kotlin.collections.mapTo0": ""}
KOTLIN = {k: v for k, v in KOTLIN.items() if v}
MARKS = {"UseExperimental": "OptIn", "Experimental": "RequiresOptIn", "JvmDefault": "-jvm-default", "ExperimentalContextReceivers": "context parameters", "SharedImmutable": "not needed with the new memory", "Parcelize0": ""}
OLD_IMPORT = [(r"kotlin\.coroutines\.experimental|kotlinx\.coroutines\.experimental", "OLD-05", "coroutines from the time of experiments; kotlinx.coroutines 1.x"), (r"kotlinx\.android\.synthetic", "OLD-04", "removed in Kotlin 1.8; view binding"), (r"kotlinx\.android\.parcel\.", "OLD-04", "kotlinx.parcelize"), (r"org\.jetbrains\.anko", "OLD-04", "Anko ended 2020"),
              (r"kotlinx\.coroutines\.test\.(TestCoroutineDispatcher|TestCoroutineScope|runBlockingTest)", "OLD-05", "runTest"), (r"android\.support\.(?!v4\.(media|os\.ResultReceiver))", "OLD-06", "the old support library; androidx"), (r"android\.preference\.", "OLD-06", "androidx.preference"), (r"android\.app\.Fragment(Manager)?$", "OLD-06", "androidx.fragment"),
              (r"com\.google\.android\.gms\.gcm", "OLD-08", "GCM was switched off in 2019; Firebase Cloud Messaging"), (r"com\.google\.android\.gms\.safetynet", "OLD-08", "SafetyNet was switched off; Play Integrity"), (r"com\.google\.firebase\.dynamiclinks", "OLD-08", "Dynamic Links were switched off in August 2025; App Links"), (r"com\.crashlytics\.|io\.fabric\.", "OLD-08", "Fabric was switched off in 2020"),
              (r"com\.google\.firebase\.iid", "OLD-08", "firebase-iid ended; FirebaseMessaging and FirebaseInstallations"), (r"io\.realm\.", "OLD-08", "Realm ended in September 2025; Room"), (r"com\.google\.android\.things", "OLD-08", "Android Things ended in 2022")]
CHANNEL = re.compile(r"^kotlinx\.coroutines\.channels\.(SendChannel\.offer|ReceiveChannel\.(poll|receiveOrNull)|Channel\.(offer|poll|receiveOrNull)|BroadcastChannel|ConflatedBroadcastChannel|sendBlocking|broadcast|SendChannel\.sendBlocking)(\.new)?$")
ANDROID = {"android.os.AsyncTask": "coroutines", "android.app.IntentService": "WorkManager, or a coroutine", "androidx.core.app.JobIntentService": "WorkManager", "android.app.ProgressDialog": "a progress bar in the screen", "android.hardware.fingerprint.FingerprintManager": "BiometricPrompt", "android.hardware.Camera": "CameraX", "android.net.NetworkInfo": "NetworkCapabilities",
           "androidx.localbroadcastmanager.content.LocalBroadcastManager": "a Flow", "androidx.fragment.app.FragmentPagerAdapter": "ViewPager2", "androidx.fragment.app.FragmentStatePagerAdapter": "ViewPager2", "android.support.v4.content.WakefulBroadcastReceiver": "WorkManager"}
CALLS = {"startActivityForResult": ("android.app.Activity", "registerForActivityResult"), "startLeScan": ("android.bluetooth.BluetoothAdapter", "BluetoothLeScanner"), "getExternalStorageDirectory": ("android.os.Environment", "the folder of the app, or MediaStore"), "setRetainInstance": ("androidx.fragment.app.Fragment", "ViewModel"),
         "getRunningServices": ("android.app.ActivityManager", "a state of its own"), "overridePendingTransition": ("android.app.Activity", "overrideActivityTransition"), "getDefaultAdapter": ("android.bluetooth.BluetoothAdapter", "BluetoothManager.adapter")}


def run(r, u, p):
    if is_test(u.path):
        tests(r, u)
        return
    if is_generated(u):
        return
    for x in u.problems[:1]:
        m = re.search(r"line (\d+)", str(x))
        r.hit("KT-QLT-08", int(m[1]) if m else 1, None, str(x)[:160])
    for f in u.funcs:
        if f.body is not None:
            size(r, f)
            dead(r, f, p)
            old(r, f)
            numbers(r, f, p)
    classes(r, u)
    imports(r, u, p)
    notes(r, u)
    same(r, u, p)


# ---- size

def ways(f):
    n = 1
    for x in below(f.body, False):
        if x.k in ("If", "For", "While", "Do", "Catch") or x.k == "Case" and x.conds or x.k == "Binary" and x.op in ("&&", "||", "?:"):
            n += 1
    return n


def deep(f):
    best = 0
    for x in nodes(f, "If", "For", "While", "Do", "When", "Try"):
        n, y = 1, x
        while getattr(y, "up", None) is not None and y.up is not f.node:
            up = y.up
            if up.k in ("For", "While", "Do", "When", "Try") or up.k == "If" and up.els is not y:
                n += 1
            y = up
        best = max(best, n)
    return best


def size(r, f):
    if f.kind in ("prop", "script") or f.outer is not None and f.kind == "lambda" or f.anno("Composable"):
        return
    n, lines = ways(f), f.end - f.line + 1
    flat = any(x.k == "When" for x in f.body.body) and len(f.body.body) <= 3 or len(f.body.body) == 1
    d = deep(f)
    if n > 30 and not flat:
        hit(r, "QLT-01", f.node, f, f"{n} ways through {f.name}")
    elif lines > 200 and not flat:
        hit(r, "QLT-01", f.node, f, f"{lines} lines")
    elif d > 6:
        hit(r, "QLT-01", f.node, f, f"{d} levels deep")
    elif len(f.params) > 10 and f.kind == "fun" and sum(q.default is None for q in f.params) > 8:
        hit(r, "QLT-01", f.node, f, f"{len(f.params)} parameters")


def classes(r, u):
    for c in u.classes:
        if c.kind in ("interface", "annotation", "enum") or c.node.k != "Class":
            continue
        state = [d for d in c.props.values() if getattr(d, "kind", "") == "var" or getattr(d, "init", None) is not None and re.match(r"(mutable(StateOf|StateFlow|SharedFlow|ListOf|MapOf|SetOf|LiveData)|Mutable\w+|HashMap|ArrayList|ConcurrentHashMap)\b", show(d.init))] if isinstance(c.props, dict) else []
        funcs = [f for f in c.funcs if f.kind == "fun"]
        n = c.end - c.line + 1
        if len(state) >= 15 and len(funcs) >= 25 or n > 1500 and len(funcs) >= 40:
            r.hit("KT-QLT-10", c.line, None, f"{c.name}: {n} lines, {len(funcs)} functions, {len(state)} values that change", [c.name])
        elif c.kind == "object" and len([d for d in state if "private" not in (getattr(d, "mods", ()) or ())]) >= 6:
            r.hit("KT-QLT-10", c.line, None, f"object {c.name}: {len(state)} values that everybody can change", [c.name])


# ---- code that never runs

def dead(r, f, p):
    if f.kind == "fun" and "private" in f.mods and not p.used.get(f) and not f.annos and f.cls is not None and "override" not in f.mods and "operator" not in f.mods and not re.match(r"(readObject|writeObject|readResolve|writeReplace|component\d+)$", f.name):
        if len(re.findall(r"(?<![\w.])" + re.escape(f.name) + r"\b|\." + re.escape(f.name) + r"\b", f.unit.source)) < 2:
            hit(r, "QLT-02", f.node, f, f"nobody calls {f.name}", [f.name])
    for i in nodes(f, "If"):
        v = plain(i.cond)
        if v.k == "Lit" and v.kind == "bool" or v.k == "Lit" and v.text in ("true", "false"):
            hit(r, "QLT-02", i, f, f"if ({show(v)})")


NOTE = re.compile(r"(?i)\b(todo|fixme|hack|xxx)\b")
WEIGHTY = re.compile(r"(?i)secur|unsafe|insecure|auth|passw|secret|token|encrypt|tls|cert|valid|sanit|escap|inject|permission|race|deadlock|lock|leak|overflow|crash|corrupt|data loss|lose|lost|safety|interlock|timeout|alarm|bounds|retry|reconnect|thread")
CODE = re.compile(r"^\s*//\s*(val |var |fun |if ?\(|for ?\(|return\b|\}|\w+(\.\w+)*\(.*\)\s*(\{)?$|\w+(\.\w+)* = .+)")


def notes(r, u):
    for i, row in enumerate(u.lines, 1):
        m = re.search(r"(//|/\*|^\s*\*)\s*(?:@)?((?i:todo|fixme|hack|xxx))\b(.*)", row)
        if m and WEIGHTY.search(m[3]):
            r.hit("KT-QLT-04", i, None, " ".join(m[0].split())[:100])
        if HIDDEN.search(row) and not (i == 1 and row.startswith("\ufeff")):
            r.hit("KT-QLT-05", i, None, "U+" + f"{ord(HIDDEN.search(row)[0]):04X}")
    run_ = 0
    for i, row in enumerate(u.lines + [""], 1):
        if CODE.match(row):
            run_ += 1
        else:
            if run_ >= 8:
                r.hit("KT-QLT-02", i - run_, None, f"{run_} lines of code as a comment")
            run_ = 0
    for a in u.annos if hasattr(u, "annos") else ():
        if a.name.rsplit(".", 1)[-1] in ("Suppress", "SuppressLint"):
            words = [str(value(x.x)) for x in a.args if isinstance(value(x.x), str)]
            bad = [w for w in words if re.search(r"(?i)^(all|detekt|detekt[.:]all|unused|unchecked_cast|deprecation|warnings|TooGenericExceptionCaught|SwallowedException|UNCHECKED_CAST|UnsafeCallOnNullableType|LongMethod|ComplexMethod)$", w) and not re.match(r"(?i)unused$", w)]
            if bad:
                r.hit("KT-QLT-09", a.line, None, "for the whole file: " + ", ".join(bad))
    for i, row in enumerate(u.lines[:40], 1):
        if re.match(r"\s*(//|/\*)\s*(ktlint-disable\s*(\*/)?$|noinspection\s+ALL)", row):
            r.hit("KT-QLT-09", i, None, "for the whole file", once="ktlint")


def numbers(r, f, p):
    """A bare number is a limit, time or address of the plant."""
    if not PLANTWORD.search(f.unit.package + " " + f.name + " " + (f.cls.name if f.cls is not None else "")) or is_example(f.unit.path):
        return
    for b in nodes(f, "Binary"):
        if b.op in ("<", ">", "<=", ">="):
            for x, y in ((b.l, b.r), (b.r, b.l)):
                v = value(y)
                if plain(y).k == "Lit" and isinstance(v, (int, float)) and not isinstance(v, bool) and v not in (0, 1, 2, 8, 16, 32, 64, 100, 127, 128, 255, 256, 1000, 1024, 65535, 65536) and re.search(r"(?i)(pressure|temp(erature)?|level|speed|flow|voltage|current|rpm|torque|position|setpoint)$", show(plain(x)).split(".")[-1]):
                    hit(r, "QLT-06", b, f, show(b))


# ---- old Kotlin and Android

def old(r, f):
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        why = KOTLIN.get(name)
        if why and not (n in ("toLowerCase", "toUpperCase") and c.args):
            hit(r, "OLD-03", c, f, f"{n}(): {why}", once=("OLD-03", name))
        elif CHANNEL.match(name) or n in ("offer",) and "SendChannel" in tname(recv_of(c)):
            hit(r, "OLD-05", c, f, f"{n}: gone in kotlinx.coroutines 1.7 and later; trySend, tryReceive, a Flow", once=("OLD-05", n))
        elif n in CALLS and n != "getDefaultAdapter" and (name.startswith((CALLS[n][0], "androidx.", "android.")) or n == "getDefaultAdapter" and name.startswith(CALLS[n][0]) or c.to is None and n in ("startActivityForResult",) and "android" in f.unit.source):
            hit(r, "OLD-06", c, f, f"{n}: {CALLS[n][1]}", once=("OLD-06", n))
        elif name == "android.os.Handler.new" and not c.args:
            hit(r, "OLD-06", c, f, "Handler() without a Looper", once=("OLD-06", "Handler"))
        elif name == "android.bluetooth.BluetoothGatt.writeCharacteristic" and len(c.args) == 1:
            hit(r, "OLD-06", c, f, "writeCharacteristic(characteristic): the value can change under it; the form with value and type since Android 13", once=("OLD-06", n))
    for x in nodes(f, "Lit"):
        if x.kind == "str" and isinstance(x.value, str) and re.search(r"fcm\.googleapis\.com/fcm/send|gcm-http\.googleapis\.com|android\.googleapis\.com/gcm|api\.twitter\.com/1\.0", x.value):
            hit(r, "OLD-08", x, f, x.value[:60] + ": switched off")
    if f.kind == "fun" and f.name == "onBackPressed" and "override" in f.mods:
        hit(r, "OLD-06", f.node, f, "onBackPressed: not called any more with the new way back; OnBackPressedCallback", [f.name])


def imports(r, u, p):
    seen = p.settings.setdefault("old_imports", set())
    for i, row in enumerate(u.lines, 1):
        m = re.match(r"\s*import\s+([\w.]+)", row)
        if not m:
            if i > 400:
                break
            continue
        for pat, rule, why in OLD_IMPORT:
            if re.match(pat, m[1]):
                if rule == "OLD-08":
                    if pat in seen:
                        continue
                    seen.add(pat)                   # once for the whole project
                r.hit("KT-" + rule, i, None, f"{m[1]}: {why}", once=(rule, pat))
        w = ANDROID.get(m[1])
        if w:
            r.hit("KT-OLD-06", i, None, f"{m[1].rsplit('.', 1)[-1]}: {w}", once=("OLD-06", m[1]))
    for f in u.funcs:
        for a in f.annos:
            if MARKS.get(a.name):
                hit(r, "OLD-03", a, f, f"@{a.name}: {MARKS[a.name]}", once=("OLD-03", a.name))
    for c in u.classes:
        if "inline" in getattr(c.node, "mods", ()) and c.node.k == "Class":
            r.hit("KT-OLD-03", c.line, None, f"inline class {c.name}: value class with @JvmInline", [c.name])


# ---- the same code twice

def same(r, u, p):
    table = p.settings.get("twins")
    if table is None:
        table = p.settings["twins"] = {}
        for q in p.units:
            if is_test(q.path) or is_generated(q) or is_example(q.path):
                continue
            for f in q.funcs:
                if f.body is None or f.outer is not None or f.kind != "fun" or f.end - f.line < 25:
                    continue
                body = [re.sub(r"\s+", " ", x.split("//")[0]).strip() for x in q.lines[f.line:f.end - 1]]
                body = [x for x in body if x]
                if len(body) >= 22:
                    table.setdefault(hashlib.sha256("\n".join(body).encode()).hexdigest(), []).append(f)
    for got in table.values():
        if len(got) > 1:
            for f in got[1:]:
                if f.unit is u:
                    hit(r, "QLT-03", f.node, f, f"the same as {got[0].scope} in {got[0].unit.path}:{got[0].line}")


# ---- tests

CHECKING = re.compile(r"(?i)assert|expect|verify|should|check|fail|require|confirm|throws|test\w*\(|await|onNode|matcher|snapshot|turbine|perform|validate|golden|ensure|must|compare")


def tests(r, u):
    for f in u.funcs:
        if f.body is None or f.kind != "fun":
            continue
        off = f.anno("Ignore", "Disabled", "Ignored")
        if off is not None and off is not False:
            a = next((a for a in f.annos if a.name in ("Ignore", "Disabled", "Ignored")), None)
            r.hit("KT-QLT-07", a.line if a is not None else f.line, f, "switched off" + ("" if a is not None and a.args else ", and nobody says why"), once="off")
        if not f.anno("Test", "ParameterizedTest", "RepeatedTest"):
            continue
        body = u.text(f.line, f.end)
        if not f.body.body:
            r.hit("KT-QLT-07", f.line, f, "the test is empty", once="empty")
        elif not CHECKING.search(body.split("{", 1)[-1] if "{" in body else body) and not re.search(r"(?i)not[ _]?throw|n.t[ _]?throw|not[ _]?crash|no[ _]?(exception|crash|error)|is[ _]?safe|noop|no[ _]op|nothing", f.name) and "expected" not in " ".join(show(a) for a in f.annos) and not any(c for c in nodes(f, "Call") if c.to is not None and hasattr(c.to, "scope")):
            r.hit("KT-QLT-07", f.line, f, "the test checks nothing", once="nothing")
        for c in nodes(f, "Call"):
            if c.callee == "java.lang.Thread.sleep" and c.args and (value(c.args[0].x) or 0) >= 200:
                r.hit("KT-QLT-07", c.line, f, "waits by the clock", once="clock")


__all__ = ["after", "inside", "lambdas", "logs", "unused"]
