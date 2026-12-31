"""Checks of apps for Android: open parts, messages, rights, screens, web views, storage, Bluetooth and work in the background."""
import re

from checks_lang import hit, in_coroutine, logs, name_given, waits
from checks_run import STOPS, on_screen, runs_on
from ktapi import EQUIPMENT, SECRETWORD, WRITES, writes_plant
from ktlook import (after, arg, around, below, chain_up, composable, everything, handler_name, in_loop, inside, is_example, is_test, kinds_of, lambdas, name_of, names_in, nodes, outermost, plain, recv_of, statement, taker, text, text_parts, tname, unused, ups, uses, value)
from ktmodel import show, type_text

ACT = {"Activity", "AppCompatActivity", "ComponentActivity", "FragmentActivity"}
PART = ACT | {"Fragment", "DialogFragment", "BottomSheetDialogFragment", "PreferenceFragmentCompat"}
SECRET_KEY = re.compile(r"(?i)password|passwd|(?<![a-z])pwd|secret|token|api_?key|private_?key|(?<![a-z])pin(?![a-z])|credential|passphrase|(?<![a-z])psk")
NOT_SECRET = re.compile(r"(?i)token_?(type|count|name|expir)|password_?(visible|length|hint|error|changed|required|enabled|reset)|(show|has|is|use|remember|forgot|enable)_?\w*(password|token|pin)|pinned|pin_?(tab|code_?enabled|length)|fcm|push_?token|csrf|page_?token|continuation")


def run(r, u, p):
    if is_test(u.path) or not (p.settings.get("android") or p.settings.get("app")):
        return
    for f in u.funcs:
        if f.body is None:
            continue
        intents(r, f, p)
        screens(r, f, p)
        compose(r, f, p)
        web(r, f, p)
        storage(r, f, p)
        radio(r, f, p)
        background(r, f, p)
    for c in u.classes:
        parts(r, u, c, p)


# ---- open parts and messages

def given_back(c, f):
    """The caller gets it, so the caller has to close it."""
    for u in ups(c):
        if u.k == "Return":
            return True
        if u.k in ("Prop", "Assign", "Arg"):
            return False
    return f.kind == "fun" and f.recv_type is not None


def explicit(x):
    """The Intent names a class or a package."""
    x = plain(x)
    if x is None:
        return True
    if x.k == "Call" and x.callee == "android.content.Intent.new":
        return len(x.args) >= 2 and ("::class" in " ".join(show(a.x) for a in x.args) or tname(x.args[-1].x) == "java.lang.Class" or re.search(r"(?i)class(\.java)?$", show(x.args[-1].x)) is not None) or not x.args
    if x.k == "Call" and x.fn.k == "Sel":
        if name_of(x) in ("setClass", "setPackage", "setComponent", "setClassName"):
            return True
        if name_of(x) == "apply" and lambdas(x) and re.search(r"setPackage|setClass|`?package`?\s*=|component\s*=|setComponent", x.home.unit.source[x.pos:x.stop]):
            return True
        return explicit(x.fn.x)
    if x.k == "Name" and x.var is not None and x.var.init is not None and not x.var.mut:
        v = x.var
        for q in v.reads:
            w = q.up
            if w is not None and w.k == "Sel" and w.name in ("setPackage", "setClass", "setComponent", "setClassName", "package", "component", "`package`"):
                return True
        return explicit(v.init)
    return True                                 # not known: no finding


def intents(r, f, p):
    src = f.unit.source
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if name in ("android.app.PendingIntent.getActivity", "android.app.PendingIntent.getBroadcast", "android.app.PendingIntent.getService", "android.app.PendingIntent.getForegroundService", "android.app.PendingIntent.getActivities"):
            flags = show(c.args[3].x) if len(c.args) > 3 else ""
            v = plain(c.args[3].x).var if len(c.args) > 3 and plain(c.args[3].x).k == "Name" else None
            if v is not None and v.init is not None:
                flags += src[v.init.pos:v.init.stop]
            if flags and "FLAG_MUTABLE" in flags and "FLAG_IMMUTABLE" not in flags:
                if not explicit(c.args[2].x) or not re.search(r"RemoteInput|Bubble|bubble|CarApp|geofence|Geofence|nfc|LocationUpdates|requestLocation|ActivityRecognition", src):
                    hit(r, "AND-04", c, f, "FLAG_MUTABLE" + ("" if explicit(c.args[2].x) else ", and the Intent has no target"))
            elif flags and "IMMUTABLE" not in flags and "Flag" not in flags and "flag" not in flags.replace("FLAG", "") and re.search(r"FLAG_|^0$", flags):
                hit(r, "AND-04", c, f, "without FLAG_IMMUTABLE")
        elif n in ("sendBroadcast", "sendOrderedBroadcast", "sendStickyBroadcast") and not name.startswith("androidx.localbroadcast") and "LocalBroadcastManager" not in show(c.fn) + tname(recv_of(c)) and not ("LocalBroadcastManager" in src and re.search(r"(?i)broadcast", show(recv_of(c)))):
            a = c.args[0].x if c.args else None
            if n == "sendStickyBroadcast" or a is not None and not explicit(a) and len(c.args) < 2 and extras(a, f):
                hit(r, "AND-05", c, f, "sticky" if n == "sendStickyBroadcast" else "every app can read it")
        elif n == "registerReceiver" and len(c.args) in (2, 4) and not name.startswith("androidx.localbroadcast") and "LocalBroadcastManager" not in show(c.fn) and "null" not in show(c.args[0].x):
            flt = c.args[1].x
            t = flt_text(flt, f)
            if len(c.args) == 2 and custom(t):
                hit(r, "AND-06", c, f, custom(t))
        elif n == "requestPermissions" and name.startswith(("androidx.", "android.")):
            if "onRequestPermissionsResult" not in src and "ActivityResultContracts" not in src:
                hit(r, "AND-08", c, f, "onRequestPermissionsResult is missing")
        elif n in ("addAction",) and name.startswith(("androidx.core.app.NotificationCompat", "android.app.Notification")):
            words = " ".join(show(a.x) for a in c.args)
            if EQUIPMENT.search(words) and re.search(r"(?i)\b(stop|start|open|close|reset|on|off|run)\b", words) and "setAuthenticationRequired" not in src:
                hit(r, "AND-16", c, f, words[:80])


def extras(a, f):
    """The message carries data or a command."""
    a = plain(a)
    s = f.unit.source[a.pos:a.stop] if a.k == "Call" else ""
    if a.k == "Name" and a.var is not None:
        s = " ".join(f.unit.lines[q.line - 1] for q in a.var.reads) + show(a.var.init)
    return re.search(r"putExtra|putExtras", s) is not None or EQUIPMENT.search(s) is not None


def flt_text(x, f):
    x = plain(x)
    s = f.unit.source[x.pos:x.stop] if getattr(x, "stop", 0) else show(x)
    if x.k == "Name" and x.var is not None and x.var.init is not None:
        s += f.unit.source[x.var.init.pos:x.var.init.stop] + " ".join(f.unit.lines[q.line - 1] for q in x.var.reads)
    return s


def custom(t):
    """An action of the app itself, which every other app could send."""
    if re.search(r"android\.intent|Intent\.ACTION_|ConnectivityManager|BluetoothAdapter|BluetoothDevice|WifiManager|AudioManager|BatteryManager|LocationManager|TelephonyManager|NfcAdapter|UsbManager|PowerManager|DownloadManager|SmsRetriever|NotificationManager|AlarmManager", t):
        return ""
    m = re.search(r'IntentFilter\(\s*("[^"]+"|[A-Z]\w*(?:\.\w+)*)', t) or re.search(r'addAction\(\s*("[^"]+"|[A-Z]\w*(?:\.\w+)*)', t)
    return m.group(1) if m else ""


def parts(r, u, c, p):
    kinds = kinds_of(c, p)
    src = u.text(c.line, c.end)
    if "Binder" in kinds and c.node.k in ("Class", "Object") and re.search(r"\bfun\b", src) and not re.search(r"checkCallingPermission|enforceCallingPermission|getCallingUid|callingUid|checkCallingOrSelf", src):
        fs = [f for f in c.funcs if f.kind == "fun" and "private" not in f.mods and "override" not in f.mods]
        if any(writes_plant(q, name_of(q)) for f in fs for q in everything(f, "Call")) or any(k.endswith("Stub") for k in kinds):
            hit(r, "AND-11", c.node, c.primary, c.name, [c.name])
    screen = kinds & PART
    if screen and c.node.k == "Class":
        kept(r, u, c, p, src)
        if re.search(r"(?i)(login|password|pin|credential|secret|payment|unlock|auth)(activity|screen|fragment|dialog)$", c.name) and re.search(r"(?i)password|passcode|\bpin\b", src) and not re.search(r"FLAG_SECURE|\bsecure\s*=\s*true", u.source) and not p.settings.get("secure_flag"):
            hit(r, "UIS-11", c.node, c.primary, c.name, [c.name])
    for k in [c] if c.kind in ("companion", "object") and c.node.k == "Class" else []:
        for d in k.props.values():
            v = next(iter(d.vars.values())) if hasattr(d, "vars") and d.vars else None
            if v is None or d.kind != "var" and "lateinit" not in d.mods:
                continue
            t = v.t or (p.type_of(d.type, u, k) if d.type is not None else None)
            if t is None:
                continue
            ks = p.parents(t.name)
            if {"android.app.Activity", "android.view.View", "androidx.fragment.app.Fragment"} & ks or p.classes.get(t.name) is not None and kinds_of(p.classes[t.name], p) & PART or t.name == "android.content.Context" and not re.search(re.escape(d.name) + r"\s*=\s*[\w.()]*applicationContext", u.source) and not re.search(r"(?i)app", d.name) and "Application" not in {x for q in u.classes for x in kinds_of(q, p)}:
                hit(r, "UIS-01", d, k.primary, f"{d.name}: {t.short}", [d.name])


def kept(r, u, c, p, src):
    """What the screen knows and loses when the device is turned."""
    if not (kinds_of(c, p) & PART) or re.search(r"onSaveInstanceState|SavedStateHandle|rememberSaveable|viewModels|by viewModel|ViewModelProvider|configChanges|retainInstance", src):
        return
    for d in c.props.values():
        if d.kind != "var" or d.init is None or not hasattr(d, "vars") or not d.vars or "override" in d.mods:
            continue
        v = next(iter(d.vars.values()))
        if v.t is None or v.t.name not in ("kotlin.Int", "kotlin.String", "kotlin.Double", "kotlin.Long", "kotlin.Float") or value(d.init) is None:
            continue
        if not re.search(r"(?i)select|chosen|current|setpoint|target|device|address|value|mode|pump|valve|unit|tag", d.name) or re.search(r"(?i)count|index|page|scroll|color|request|height|width", d.name):
            continue
        out = [x for x in v.reads if getattr(x, "home", None) is not None and any(q.k == "Call" and writes_plant(q, name_of(q)) for q in ups(x))]
        if v.writes and out:
            hit(r, "UIS-02", d, c.primary, f"{d.name} is {show(d.init)} again after the device was turned", [d.name])


# ---- screens

def plant_calls(f):
    return [q for q in everything(f, "Call") if writes_plant(q, name_of(q))]


ASKS = re.compile(r"(?i)AlertDialog|MaterialAlertDialog|confirm|are you sure|showDialog|DialogFragment|askUser|setPositiveButton|dialog")
ONCE = re.compile(r"(?i)isEnabled\s*=\s*false|enabled\s*=\s*!|isLoading|busy|inProgress|sending|isSending|debounce|throttle|setEnabled\(false|pending|isRunning|clickable")


def screens(r, f, p):
    src = f.unit.source
    handler = handler_name(f) if f.kind == "lambda" else ""
    if handler and not p.settings.get("covered") and "AND-10" not in p.settings:
        w = next((c for c in everything(f, "Call") if writes_plant(c, name_of(c))), None)
        if w is not None:
            p.settings["AND-10"] = True             # once for the whole app
            hit(r, "AND-10", w, w.home, f"{name_of(w)}: nothing in this app refuses a touch through a window that lies above it")
    if handler and re.match(r"(?i)(on(Click|LongClick|Checked\w*|ValueChange\w*|Submit|Editor\w*)|setOn(Click|LongClick)Listener|setPositiveButton)", handler):
        ws = plant_calls(f)
        if ws and re.match(r"(?i)(onClick|setOnClickListener|onLongClick|onSubmit)", handler):
            t = "\n".join(f.unit.lines[max(0, f.line - 6):f.end + 6])
            if not ONCE.search(t):
                hit(r, "UIS-07", ws[0], ws[0].home, name_of(ws[0]))
            if not ASKS.search(t) and not ASKS.search(outermost(f).name) and re.search(r"(?i)start|open|run|setpoint|speed|dose|unlock|reset|write|on\b", name_of(ws[0])):
                hit(r, "UIS-08", ws[0], ws[0].home, name_of(ws[0]))
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if name in STOPS and on_screen(f, p) and not in_coroutine(f) and runs_on(f) in ("", "Main") and not re.search(r"(?i)StringReader|ByteArray", show(c.fn)) and name not in ("java.io.BufferedReader.readLine", "java.io.InputStream.read", "java.io.OutputStream.write"):
            hit(r, "UIS-06", c, f, f"{show(c.fn)}() on the main thread")
        elif writes_plant(c, n):
            for a in c.args:
                if any(q.k == "Call" and q.callee in ("kotlin.text.toDouble", "kotlin.text.toInt", "kotlin.text.toFloat", "kotlin.text.toDoubleOrNull", "kotlin.text.toFloatOrNull", "kotlin.text.toIntOrNull") and re.search(r"(?i)text|input|entry|field|value", show(recv_of(q))) for q in below(a.x)) and re.search(r"\.text\b|EditText|TextField", show(a.x) + type_near(a.x)):
                    hit(r, "UIS-10", c, f, show(a.x))
                    break
        elif name == "android.content.ClipData.newPlainText" and len(c.args) > 1:
            s = show(c.args[1].x) + " " + show(c.args[0].x)
            if (SECRETWORD.search(s) or SECRET_KEY.search(s)) and "EXTRA_IS_SENSITIVE" not in src and not NOT_SECRET.search(s):
                hit(r, "UIS-12", c, f, show(c.args[1].x))
    if f.kind == "lambda" and handler and re.match(r"(?i)(setOnCheckedChange|onChecked)", handler):
        for s in nodes(f, "Assign"):
            l = plain(s.l)
            if l.k == "Sel" and l.name in ("text", "isChecked", "value") and re.search(r"(?i)\b(runs|running|open|closed|stopped|started|on|off|stands|active)\b", show(s.r)) and plant_calls(f) and not re.search(r"(?i)sent|request|wait|pending", show(s.r)):
                hit(r, "UIS-09", s, f, f"{show(l)} says it before the device has answered")
                break
    if f.kind == "lambda" and in_coroutine(f) and f.cls is not None and kinds_of(f.cls, p) & {"Fragment", "DialogFragment", "BottomSheetDialogFragment"}:
        t = scope_text(f)
        if re.search(r"(?<!viewLifecycleOwner\.)\blifecycleScope|GlobalScope|CoroutineScope", t):
            seen = False
            for s in f.body.body:
                for x in below(s, False):
                    if seen and (x.k == "Sure" and re.search(r"^(view|binding|_binding|context|activity|getView\(\)|getContext\(\)|getActivity\(\))$", show(x.x)) or x.k == "Call" and name_of(x) in ("requireContext", "requireView", "requireActivity") and x.fn.k == "Name"):
                        hit(r, "UIS-03", x, f, show(x))
                        return
                seen = seen or waits(f, s)


def type_near(x):
    return " ".join(tname(q) for q in below(x))


def scope_text(f):
    return " ".join(show(taker(g).fn) for g in chain_up(f) if taker(g) is not None)


STATE_MAKERS = {"mutableStateOf", "remember", "rememberSaveable", "derivedStateOf", "collectAsState", "collectAsStateWithLifecycle", "observeAsState", "mutableStateListOf", "mutableIntStateOf", "mutableFloatStateOf", "stringResource", "viewModel", "hiltViewModel"}


def compose(r, f, p):
    if composable(f) is not None:
        for c in nodes(f, "Call"):
            g = c.to
            own = g is not None and hasattr(g, "scope") and not g.anno("Composable")
            if (writes_plant(c, name_of(c)) or c.callee in STOPS or own and g.body is None and g.cls is not None and g.cls.kind == "interface" and re.match(r"(read|load|fetch|write|send|save|connect)([A-Z]|$)", name_of(c)) and c.args is not None and not re.match(r"get[A-Z]\w*(Color|Text|String|Name|Icon|Label)", name_of(c))) and not handler_name(f) and not any(re.search(r"Effect\w*$", name_of(taker(g))) for g in chain_up(f) if taker(g) is not None) and not around(c, "remember", "LaunchedEffect", "SideEffect", "DisposableEffect", "rememberSaveable", "derivedStateOf"):
                hit(r, "UIS-04", c, f, f"{show(c.fn)} runs each time the screen is drawn")
            elif name_of(c) in ("mutableStateOf", "mutableStateListOf", "mutableIntStateOf", "mutableDoubleStateOf") and c.callee.startswith("androidx.compose") and f.anno("Composable") and not around(c, "remember", "rememberSaveable"):
                hit(r, "UIS-04", c, f, "the state is new each time, because remember is missing")
        for c in nodes(f, "Call"):
            n = name_of(c)
            if n in ("remember", "LaunchedEffect", "rememberSaveable") and c.callee.startswith("androidx.compose") and lambdas(c):
                keys = " ".join(show(a.x) for a in c.args if not a.behind)
                if keys and n == "remember" and keys not in ("Unit", "true") or n == "LaunchedEffect" and keys not in ("Unit", "true", "key1 = Unit", "Unit, Unit"):
                    continue
                ps = {v for v in outermost(f).vars if v.kind == "param" and v.t is not None and v.t.name != "fun" and re.search(r"(?i)(^|[a-z_])(id|device|tag|address|name|url|unit|pump|valve|asset|key|key_?|index)$|Id$", v.name)}
                got = {v.name for v in names_in(lambdas(c)[-1].body) & ps}
                if got:
                    hit(r, "UIS-05", c, f, f"{', '.join(sorted(got))} can change", sorted(got))
            elif n in ("Text", "Icon", "Box", "Surface", "Card", "Canvas", "Badge") and composable(f) is not None:
                for a in c.args:
                    if a.name in ("color", "tint", "backgroundColor", "containerColor"):
                        x = plain(a.x)
                        if x.k in ("If", "When") and re.search(r"Color\.(Red|Green|Yellow)|0xFF(F{2}|0{2})", f.unit.source[x.pos:x.stop]) and not re.search(r"(?i)alarm|high|low|fault|bad|stale|old|ok\b|state", " ".join(show(b.x) for b in c.args if b is not a) + (f.unit.source[c.pos:a.pos])):
                            hit(r, "UIS-13", c, f, "only the color changes")


# ---- web views and links

def web(r, f, p):
    for s in nodes(f, "Assign"):
        l = plain(s.l)
        if l.k in ("Sel", "Name") and value(s.r) is True and (l.callee.startswith("android.webkit.WebSettings") or l.k == "Sel" and "settings" in show(l)):
            if l.name == "javaScriptEnabled" and foreign_pages(f):
                hit(r, "WVW-03", s, f, show(l))
            elif l.name in ("allowFileAccess", "allowUniversalAccessFromFileURLs", "allowFileAccessFromFileURLs"):
                hit(r, "WVW-04", s, f, l.name)
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if n == "setJavaScriptEnabled" and c.args and value(c.args[0].x) is True and foreign_pages(f):
            hit(r, "WVW-03", c, f)
        elif n in ("setAllowFileAccess", "setAllowUniversalAccessFromFileURLs", "setAllowFileAccessFromFileURLs") and c.args and value(c.args[0].x) is True:
            hit(r, "WVW-04", c, f, n)
        elif n == "addJavascriptInterface" and name.startswith("android.webkit") and foreign_pages(f):
            hit(r, "WVW-02", c, f, show(c.args[0].x) if c.args else "")
        elif n == "proceed" and (name.startswith("android.webkit.SslErrorHandler") or f.name == "onReceivedSslError"):
            hit(r, "WVW-05", c, f)
        elif n == "setWebContentsDebuggingEnabled" and c.args and value(c.args[0].x) is True and not re.search(r"BuildConfig\.DEBUG|isDebug|DEBUGGABLE", "\n".join(f.unit.lines[max(0, c.line - 4):c.line])):
            hit(r, "WVW-09", c, f)
        elif n == "loadUrl" and name.startswith("android.webkit") and c.args:
            fixed, _ = text_parts(c.args[0].x)
            if "".join(fixed).startswith("http://") and not re.search(r"http://(localhost|127\.|10\.0\.2\.2)", "".join(fixed)):
                hit(r, "WVW-01", c, f, "over http")
        elif n in ("contains", "startsWith", "endsWith") and c.args and isinstance(value(c.args[0].x), str) and (f.name in ("shouldOverrideUrlLoading", "shouldInterceptRequest") or re.search(r"(?i)(allowed|trusted|valid|safe)\w*(url|host|origin|domain)|is(own|our)\w*(url|host)", f.name)):
            t = value(c.args[0].x)
            y = show(recv_of(c))
            if re.search(r"[a-z0-9-]+\.[a-z]{2,}", t) and re.search(r"(?i)url|uri|host|origin|link|authority", y) and not (n == "startsWith" and re.match(r"https?://[^/]+/", t)) and not (n == "endsWith" and t.startswith(".")):
                hit(r, "WVW-08", c, f, show(c))


def foreign_pages(f):
    """The web view shows pages that are not only its own files."""
    src = f.unit.source
    urls = re.findall(r"loadUrl\(\s*([^)\n]*)", src)
    return not urls or not all(re.match(r'"(file:///android_asset|https://appassets|about:blank|javascript:)', x) for x in urls)


# ---- storage

def storage(r, f, p):
    src = f.unit.source
    enc = re.search(r"(?i:encrypt)|Cipher|KeyStore|Tink|Aead", text(outermost(f)) + (" ".join(show(e) for d in f.cls.props.values() for e in (d.init, d.by) if e is not None) if f.cls is not None else "")) is not None
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if n in ("putString", "putStringSet", "set") and (name.startswith(("android.content.SharedPreferences", "androidx.core.content", "androidx.datastore")) or name == "?.putString" and "edit" in show(c.fn)) and len(c.args) >= 1:
            k = value(c.args[0].x)
            k = k if isinstance(k, str) else show(c.args[0].x)
            v = show(c.args[1].x) if len(c.args) > 1 else ""
            if SECRET_KEY.search(k) and not NOT_SECRET.search(k) and not enc and not re.search(r"(?i)secure|crypt", show(c.fn)) and not re.search(r"(?i)encrypt|cipher|hash|sealed", v) and not (len(c.args) > 1 and value(c.args[1].x) in ("", None) and plain(c.args[1].x).k == "Lit"):
                hit(r, "STO-01", c, f, k)
        elif name in ("android.os.Environment.getExternalStorageDirectory", "android.os.Environment.getExternalStoragePublicDirectory"):
            use = next((q for q in everything(outermost(f), "Call") if name_of(q) in ("writeText", "writeBytes", "copyTo", "outputStream", "appendText", "bufferedWriter", "printWriter") or q.callee in ("java.io.FileOutputStream.new", "java.io.FileWriter.new")), None)
            hit(r, "STO-02", use if use is not None and use.line >= c.line else c, f, show(c))
        elif n in ("getSharedPreferences", "openFileOutput") and len(c.args) > 1 and "MODE_WORLD" in show(c.args[1].x):
            hit(r, "STO-02", c, f, show(c.args[1].x))
        elif n == "fallbackToDestructiveMigration" and name.startswith(("androidx.room", "?")):
            hit(r, "STO-08", c, f)
        elif name.startswith("androidx.security.crypto.EncryptedSharedPreferences") and n in ("create", "new") or name.startswith("androidx.security.crypto.EncryptedFile.Builder.new"):
            hit(r, "STO-09", c, f, "security-crypto gets no further versions", once="STO-09")
        elif name == "android.security.keystore.KeyGenParameterSpec.Builder.new" and c.args:
            whole = "\n".join(f.unit.lines[c.line - 1:c.line + 16])
            if "setUserAuthenticationRequired(true" not in whole and re.search(r"(?i)command|sign|login|auth|secret|token|password|unlock", show(c.args[0].x) + show(c.args[1].x if len(c.args) > 1 else None)):
                hit(r, "STO-05", c, f, "the key works without asking the person")
            elif "setInvalidatedByBiometricEnrollment(false" in whole:
                hit(r, "STO-05", c, f, "stays valid after a new fingerprint")
        elif n == "authenticate" and name.startswith(("androidx.biometric", "android.hardware.biometrics")) and len(c.args) == 1 and "CryptoObject" not in src:
            hit(r, "STO-06", c, f, "without a CryptoObject")
        elif n == "apply" and name.startswith("android.content.SharedPreferences.Editor"):
            if any(q.k == "Call" and q.callee in ("kotlin.system.exitProcess", "java.lang.System.exit", "android.os.Process.killProcess", "java.lang.Runtime.exit") for s in after(c)[:3] for q in below(s)):
                hit(r, "STO-07", c, f, "the program ends right after apply")
    if f.kind == "fun" and re.fullmatch(r"(?i)(on)?(log_?out|sign_?out|end_?shift)", f.name) and f.cls is not None and not in_screen_class(f, p):
        t = text(f)
        c = f.cls
        whole = f.unit.text(c.line, c.end)
        if re.search(r"SharedPreferences|DataStore|Room|RoomDatabase|filesDir", whole) and not re.search(r"(?i)sign_?outs?\w*(use_?case|\.)|session\w*\.|clear|delete|remove|wipe|invalidate|reset|revoke|null|=\s*\"\"", t) and len(f.body.body) <= 6:
            hit(r, "STO-10", f.node, f, "nothing is cleared", [f.name])


def in_screen_class(f, p):
    return bool(kinds_of(f.cls, p) & PART)


# ---- Bluetooth, NFC, USB

CALLBACKS = {"onConnectionStateChange": 1, "onServicesDiscovered": 1, "onCharacteristicRead": None, "onCharacteristicWrite": 2, "onDescriptorWrite": 2, "onMtuChanged": 2}


def radio(r, f, p):
    src = f.unit.source
    if f.kind == "fun" and f.name in CALLBACKS and "override" in f.mods and f.cls is not None and kinds_of(f.cls, p) & {"BluetoothGattCallback"}:
        st = next((q for q in f.params if q.type is not None and type_text(q.type) == "Int" and re.search(r"(?i)status", q.name)), None)
        if st is not None and st.var is not None and not any(getattr(x, "home", None) is not None and not any(u.k == "Call" and logs(u) or u.k == "Str" for u in ups(x)) for x in st.var.reads) and f.body.body:
            hit(r, "BLE-03", f.node, f, f"{st.name} is not looked at", [f.name])
    ws = [c for c in nodes(f, "Call") if name_of(c) in ("writeCharacteristic", "readCharacteristic", "writeDescriptor", "readDescriptor") and c.callee.startswith("android.bluetooth.BluetoothGatt.")]
    for a, b in zip(ws, ws[1:]):
        sa, sb = statement(a), statement(b)
        if sa[1] and sa[1] is sb[1]:
            hit(r, "BLE-04", b, f, f"right after {name_of(a)} in line {a.line}")
            break
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if WRITES.get(name) == "ble" and name.startswith("android.bluetooth") and len(c.args) >= 1:
            whole = f.unit.text(f.cls.line, f.cls.end) if f.cls is not None else src
            if (EQUIPMENT.search(f.name) or re.search(r"(?i)command|unlock|setpoint|(?<![a-z])(open|start|stop)[A-Z]", f.name)) and not re.search(r"(?i)hmac|(?<![a-z])mac\b|cipher|encrypt|sign(ature|ed)|nonce|challenge|session_?key|BOND_BONDED|createBond|auth", whole):
                hit(r, "BLE-01", c, f, f"{f.name} sends the bytes as they are", once=("BLE-01", f.scope))
        elif n == "connectGatt" and name.startswith("android.bluetooth"):
            if not re.search(r"\.close\(\)|disconnect\(\)", src) and not given_back(c, f) and not any(re.search(r"(?i)gatt\w*(\?|!!)?\.close\(\)", q.source) for q in p.units):
                hit(r, "BLE-05", c, f, "close() is missing")
        elif n == "startScan" and name.startswith("android.bluetooth") and len(c.args) == 1:
            if not re.search(r"stopScan", src):
                hit(r, "BLE-10", c, f, "no filter, and stopScan is missing")
    for s in nodes(f, "Assign"):
        if s.l.k == "Sel" and s.l.name == "writeType" and "NO_RESPONSE" in show(s.r) and re.search(r"(?i)command|open|close|start|stop|valve|pump|setpoint|unlock", f.name):
            hit(r, "BLE-07", s, f, show(s.r))
    for x in nodes(f, "Binary"):
        if x.op in ("==", "!=") and isinstance(value(x.r), str) and value(x.r):
            y = plain(x.l)
            if y.k in ("Sel", "Name") and (y.callee in ("android.bluetooth.BluetoothDevice.getName", "android.bluetooth.BluetoothDevice.getAddress", "android.bluetooth.le.ScanRecord.getDeviceName") or tname(getattr(y, "x", None)) == "android.bluetooth.BluetoothDevice"):
                hit(r, "BLE-02", x, f, show(x))
    for c in nodes(f, "Call"):
        if name_of(c) in ("startsWith", "contains", "equals") and c.fn.k == "Sel" and plain(c.fn.x).k == "Sel" and plain(c.fn.x).callee in ("android.bluetooth.BluetoothDevice.getName", "android.bluetooth.le.ScanRecord.getDeviceName") and any(q.k == "Call" and name_of(q) in ("connect", "connectGatt", "createBond") for q in everything(outermost(f), "Call")):
            hit(r, "BLE-02", c, f, show(c))
    for x in nodes(f, "Index"):
        if isinstance(value(x.idx[0]), int) and tname(x.x) != "" and re.search(r"\.(services|characteristics|getServices\(\)|getCharacteristics\(\))$", show(x.x)):
            hit(r, "BLE-09", x, f, show(x), once=("BLE-09", x.line))


# ---- work in the background

def background(r, f, p):
    src = f.unit.source
    c0 = f.cls
    kinds = kinds_of(c0, p) if c0 is not None else set()
    if f.name == "doWork" and kinds & {"Worker", "CoroutineWorker", "ListenableWorker", "RxWorker"} and f.kind == "fun":
        if "Result.retry()" in text(f):
            w = next((q for q in everything(f, "Call") if writes_plant(q, name_of(q))), None)
            if w is not None and not re.search(r"(?i)command_?id|idempot|uuid|sequence|request_?id|expires", text(f)):
                hit(r, "BGW-04", w, f, f"{show(w.fn)} runs again after Result.retry()")
            elif "runAttemptCount" not in text(f) and re.search(r"catch \(\w+: (Exception|Throwable)\)", text(f)):
                x = next((q for q in everything(f, "Call") if name_of(q) == "retry"), f.node)
                hit(r, "BGW-05", x, f, "retries without an end")
        for t in everything(f, "Try"):
            for k in t.catches:
                for q in below(k.body):
                    if q.k == "Call" and name_of(q) == "success" and "Result" in show(q.fn):
                        hit(r, "BGW-05", q, f, "success after an exception")
    for c in nodes(f, "Call"):
        n, name = name_of(c), c.callee
        if n == "PeriodicWorkRequestBuilder" or name == "androidx.work.PeriodicWorkRequest.Builder.new":
            t = " ".join([show(c), *[type_text(a) for a in c.targs], f.name, src[c.pos:c.pos + 120]])
            if re.search(r"(?i)alarm|poll|watch|monitor|limit|level|safety|control|setpoint", t):
                hit(r, "BGW-01", c, f, "Android runs it at the earliest every 15 minutes, and later in Doze")
        elif n == "enqueue" and name.startswith("androidx.work") and not re.search(r"enqueueUnique", src):
            if not re.search(r"(?i)on(Create|Receive|Boot)", "") and c.args:
                hit(r, "BGW-06", c, f, show(c.args[0].x))
        elif n == "notify" and re.search(r"NotificationManager", name) and (re.search(r"(?i)alarm|trip|fault|emergency", f.name + show(c) + src[max(0, c.pos - 300):c.pos + 200])):
            if not re.search(r"areNotificationsEnabled|POST_NOTIFICATIONS|setFullScreenIntent|notificationsEnabled|acknowledg", src):
                hit(r, "BGW-02", c, f, "nobody asks whether notifications are on, and nobody confirms")
        elif n in ("insert", "add", "save", "enqueue", "put", "offer") and c.fn.k == "Sel" and re.search(r"(?i)outbox|queue|pending|offline", show(c.fn.x)) and re.search(r"(?i)command|setpoint|order|write", show(c) + " ".join(tname(a.x) for a in c.args)):
            around_t = "\n".join(f.unit.lines[max(0, c.line - 5):c.line + 3])
            k = next((p.classes.get(tname(a.x)) for a in c.args if tname(a.x) in p.classes), None)
            fields = " ".join(q.name for q in k.node.params or []) if k is not None else ""
            if re.search(r"(?i)online|connected|offline|reachable|catch|network", around_t) and not re.search(r"(?i)expir|valid_?until|deadline|ttl|max_?age", around_t + fields):
                hit(r, "BGW-03", c, f, "no time after which it must not be sent any more")
        elif n in ("startService", "startForegroundService") and (kinds & {"Service", "BroadcastReceiver", "Worker", "CoroutineWorker", "FirebaseMessagingService", "LifecycleService", "Application"}) and n == "startService":
            hit(r, "BGW-08", c, f, "startService from the background throws since Android 8")
        elif n == "startForeground" and len(c.args) == 2 and name.startswith("android.app"):
            if p.settings.get("fgs_type") is False:
                hit(r, "BGW-08", c, f, "without a type")
    for x in nodes(f, "Sel"):
        if x.name in ("isConnected", "isConnectedOrConnecting") and x.callee.startswith("android.net.NetworkInfo") and not re.search(r"NetworkCallback|registerDefaultNetworkCallback", src):
            hit(r, "BGW-07", x, f, show(x))
    if f.name == "onStartCommand" and "override" in f.mods:
        rets = [plain(x.x) for x in nodes(f, "Return") if x.x is not None]
        if any(re.search(r"START_STICKY\b|super\.onStartCommand", show(x)) for x in rets):
            q0 = f.params[0].var if f.params else None
            for x in nodes(f, "Sure"):
                y = plain(x.x)
                if y.k == "Name" and y.var is q0 and q0 is not None:
                    hit(r, "BGW-09", x, f, show(x))
                    break


__all__ = ["arg", "in_loop", "inside", "is_example", "name_given", "unused", "uses"]
