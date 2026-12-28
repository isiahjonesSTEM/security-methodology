"""Windows and COM, macOS, Qt, libraries, embedded C++, drivers, borders to other languages, controllers and models."""
import re

from checks_safety import OUTPUT, endless
from cmodel import ids, text
from cpp_work import near
from view import ID, IS, plain, short

COM_OUT = {"QueryInterface", "CoCreateInstance", "GetActiveObject", "get_Item", "Next", "GetItem", "CreateInstance", "Clone", "Advise", "FindConnectionPoint", "QueryService"}
CALLED = re.compile(r"\b(STDMETHODIMP(_)?|STDMETHODCALLTYPE|STDAPI|LRESULT|CALLBACK|WINAPI|HRESULT __stdcall|BOOL CALLBACK)\b")
BLOCKS = re.compile(r"(^|::|->)(sleep_for|sleep_until|this_thread::sleep_for|Sleep|usleep|nanosleep|connect|recv|send|accept|fopen|fwrite|fprintf|printf|system|malloc|calloc|join|getline|WaitForSingleObject)$")
MAKES = re.compile(r"^(std::)?(make_unique<|make_shared<|to_string$|string$|vector<|function<|ostringstream$|format$)|^->(push_back|emplace_back|insert|emplace|resize|reserve|append)$")
RTOS = r"FreeRTOS|(?<=[\"<])task\.h|configUSE_PREEMPTION|cmsis_os|zephyr|tx_api|rtos|vxWorks|semLib|ucos|embOS|SafeRTOS|nuttx"
RUNTIME = re.compile(r"ITcCyclic|TcCOM|CycleUpdate|ITComObject|Tc2_|TcBase\.h|Arp/|Arp::|IProgram|ProgramBase|ComponentBase|PLCNEXT|CmpIecTask|CMP_|CmpErrors|SysTask|ctrlx|comm::datalayer|IDiagnosisHandler|common::scheduler|IRunnable|WinLC|ODK_|CPU_ODK")
CYCLE = re.compile(r"^(CycleUpdate|Execute|execute|OnCycle|cyclic\w*|Cyclic\w*|run_cycle|RunCycle|\w*_cycle|OnReadInputs|OnWriteOutputs|UpdateInputs|UpdateOutputs|on_read_inputs|on_write_outputs)$")


def device(u, project):
    """Is this program for a controller without a desktop system?"""
    if not hasattr(project, "device"):
        words = "\n".join(rest for w in project.units for _, n, rest in w.directives if n == "include" or n == "define" and rest.startswith("config"))
        names = any(re.search(r"\.(ld|icf|scat|sct)$", w.path) for w in project.units)
        project.device = bool(re.search(rf"stm32|core_cm|cmsis|{RTOS}|avr/|msp430|xc\.h|Arduino|esp_|driver/gpio|nrf\d|hal\.h|fsl_|LPC\d|sam[de]\d|rp2040|pico/|mbed|etl/|ti/devices|DSP28|F28x|xil_", words, re.I)) or bool(project.interrupts) or names
    return project.device


def run(r, u, project, views):
    for x in views:
        for part in (windows, qt, libraries, embedded, borders, controllers, models, kernel):
            part(r, u, x, project)
    classes(r, u, project)
    apple(r, u, project, views)


# ---------------------------------------------------------------- Windows, COM, ATL, MFC, WinRT
def windows(r, u, x, project):
    f, t, s = x.f, x.t, x.s
    com = lambda n: bool(re.match(r"^I[A-Z]\w+$", x.type(n).replace(" *", "").replace("const ", ""))) and x.type(n).endswith("*")
    for v in f.vars.values():
        if v.pos < 0 and not v.param:
            continue
        if com(v.name) and not v.param and (project.classes.get(short(v.base)) is None or any("IUnknown" == b[2] for b in project.classes[short(v.base)].bases)):
            got = next((c for c in f.calls if (c.member or short(c.name)) in COM_OUT and any(re.search(rf"&{v.name}\b", text(a)) for a in c.args)), None)
            if got is not None and not x.has(rf"(?:{v.name} -> Release \( |SafeRelease \( (?:& )?{v.name} |SAFE_RELEASE \( {v.name} |\. Attach \( {v.name} |return {v.name} ;|= {v.name} ;|-> Detach)", got.pos):
                r.hit("CPP-WIN-01", v.line, f, f"{v.name} comes from {got.name.replace('->', '')} and is never released", [v.name])
        if com(v.name):
            free = [i for i, _ in x.find(rf"{v.name} -> Release \( ")]
            if free:
                use = next((i for i, _ in x.find(rf"{v.name} -> (?!Release|AddRef)", free[0] + 4)), None)
                if use is not None and x.assigned(v.name, free[0], use) is None and x.block(free[0]) >= use and not any(q.text in ("return", "throw", "goto") for q in t[free[0]:use]):
                    r.hit("CPP-WIN-01", x.line(use), f, f"{v.name} was released on line {x.line(free[0])}", [v.name])
        if re.search(r"^(BSTR)$", v.base) and not v.ptr:
            bad = next((c for c in f.calls if c.name in ("free", "CoTaskMemFree", "LocalFree", "HeapFree", "delete") and any(text(a) == v.name for a in c.args)), None)
            wipe = next((i for i, _ in x.find(rf"delete (?:\[ \] )?{v.name} ;")), None)
            if bad is not None or wipe is not None:
                r.hit("CPP-WIN-04", bad.line if bad else x.line(wipe), f, f"{v.name} belongs to SysFreeString", [v.name])
            if v.init and text(v.init).startswith("SysAllocString") and not x.has(rf"(?:SysFreeString \( {v.name} |\. Attach \( {v.name} |return {v.name} |= {v.name} ;)", v.end):
                r.hit("CPP-WIN-04", v.line, f, f"{v.name} is never freed", [v.name])
            if v.init and re.match(r'^L?"', text(v.init)):
                r.hit("CPP-WIN-04", v.line, f, f"{v.name} is a plain text without the length in front", [v.name])
            put = next((i for i, m in x.find(rf"({ID}) \. bstrVal = {v.name} ;")), None)
            if put is not None and x.has(rf"SysFreeString \( {v.name} ") and x.has(r"VariantClear \( "):
                r.hit("CPP-WIN-04", x.line(put), f, f"{v.name} is freed by the VARIANT and here again", [v.name])
        if v.base == "VARIANT" or v.base in ("CComVariant", "_variant_t", "VARIANTARG", "PROPVARIANT"):
            n = v.name
            use = next(((i, m) for i, m in x.find(rf"(?:{n} (?:\.|->) (?:\w+ \( \) (?:\.|->) )?(lVal|dblVal|fltVal|bstrVal|punkVal|pdispVal|parray|boolVal|iVal|ulVal|intVal|cyVal|llVal|pvarVal)|V_(BSTR|I4|R8|R4|UNKNOWN|DISPATCH|ARRAY|BOOL|I2|UI4) \( (?:& )?{n} \)) (?!=(?!=))")), None)
            if use is not None and not re.search(rf"\b{n} (\.|->) vt\b|V_VT \( (& )?{n} |VariantChangeType|{n} \. ChangeType", " ".join(q.text for q in t[:use[0]])) and (v.param or x.has(rf"& {n} ")):
                r.hit("CPP-WIN-05", x.line(use[0]), f, f"{n} may hold another type", [n])
        if re.fullmatch(r"H(ANDLE|DC|BITMAP|BRUSH|PEN|FONT|RGN|ICON|KEY|MODULE|GDIOBJ|INTERNET)", v.base) and not v.ptr and v.init and re.match(r"^(\(\w+\))?(Create(File|Event|Mutex|Semaphore|FileMapping|Solid|Compatible|Pen|Font|Rect|Bitmap|DIB)\w*|OpenProcess\w*|GetDC|OpenMutex\w*|Internet(Open|Connect)\w*)\(", text(v.init)):
            if not x.has(rf"(?:\w*(?:CloseHandle|DeleteObject|DeleteDC|ReleaseDC|RegCloseKey|FreeLibrary|InternetCloseHandle|DestroyIcon) \( [^;]*{v.name} |return {v.name} |(?:= |\. Attach \( |\. reset \( ){v.name} |\. push_back \( {v.name} )", v.end) and not any(q.kind == "id" and re.search("(?i)attach|adopt|handle", q.text) for q in t[v.end:v.end + 1]):
                r.hit("CPP-WIN-18", v.line, f, f"{v.name} is never given back", [v.name])
        if re.search(r"\bpin_ptr<|gcroot<", v.type) and re.search(r"static|thread_local", v.type):
            r.hit("CPP-WIN-17", v.line, f, f"{v.name} holds a .NET object in place for ever", [v.name])
    for i, m in x.find(rf"(?:\( (I[A-Z]\w+) \* \)|(?:static|reinterpret)_cast<(I[A-Z]\w+)\*> \() ({ID}) "):
        to, n = m[1] or m[2], m[3]
        if com(n) and to not in x.type(n) and to not in ("IUnknown", "IDispatch") and n != "this":
            r.hit("CPP-WIN-02", x.line(i), f, f"{n} is {x.type(n).replace(' *', '')}, and nobody asked whether it is also {to}", [n])
    for v in f.every:
        if v.pos >= 0 and v.base == "HRESULT":
            i = next((i for i, _ in x.find(rf"if \( (?:! )?{v.name} (?:\)|&&|\|\|)")), None)
            if i is not None:
                r.hit("CPP-WIN-03", x.line(i), f, f"{v.name} is 0 for success, and errors are not 0", [v.name])
            i = next((i for i, _ in x.find(rf"{v.name} == (?:S_OK|TRUE) ")), None)
            nxt = next((c for c in f.calls if c.member in ("Next", "Skip") and v.pos - 1 <= c.pos <= v.end + 1), None)
            if nxt is not None and x.has(rf"SUCCEEDED \( {v.name} "):
                r.hit("CPP-WIN-03", nxt.line, f, f"{nxt.member} gives S_FALSE at the end, and SUCCEEDED takes that as success", [v.name])
    for i, m in x.find(rf"while \( SUCCEEDED \( ({ID}) (?:->|\.) (Next) \( "):
        r.hit("CPP-WIN-03", x.line(i), f, "Next gives S_FALSE at the end, and SUCCEEDED takes that as success", [m[1]])
    for c in f.calls:
        n, said = c.name, [text(a) for a in c.args]
        if n in ("CoInitializeSecurity", "CoSetProxyBlanket") and re.search(r"RPC_C_AUTHN_LEVEL_(NONE|CONNECT|DEFAULT)", " ".join(said)):
            r.hit("CPP-WIN-07", c.line, f, "calls are not signed; servers with the 2021 hardening refuse this level")
        if n == "CoInitializeSecurity" and said and said[0] in ("NULL", "nullptr", "0") and "EOAC_NONE" in " ".join(said) and "AUTHN_LEVEL_PKT" not in " ".join(said):
            r.hit("CPP-WIN-07", c.line, f, "no list of who may connect")
        if n in ("OleLoadFromStream", "CoUnmarshalInterface", "OleLoadPicture", "OleLoad", "AtlIPersistStreamInit_Load", "ReadClassStm"):
            r.hit("CPP-WIN-10", c.line, f, "the stream names the class that is made")
        if c.member == "GetBuffer" and re.search(r"CString", x.type(c.obj)):
            if not x.has(rf"{re.escape(c.obj)} \. ReleaseBuffer", c.end):
                r.hit("CPP-WIN-11", c.line, f, f"{c.obj} does not learn its new length", [c.obj])
            elif not c.args and x.has(r"(?:_tcscpy|strcpy|wcscpy|sprintf|GetWindowText|memcpy) \( ", c.pos):
                r.hit("CPP-WIN-11", c.line, f, "no room was asked for", [c.obj])
        for k, a in enumerate(said):
            m = re.fullmatch(rf"sizeof\(?({ID})\)?", a)
            v = x.var(m[1]) if m else None
            if v is not None and v.array and re.search(r"\b(TCHAR|WCHAR|wchar_t)\b", v.type) and re.match(r"^(GetWindowText|GetModuleFileName|LoadString|GetPrivateProfileString|GetComputerName|_snwprintf|_sntprintf|swprintf|_stprintf_s|_tcscpy_s|StringCch\w+|MultiByteToWideChar|wcsncpy|GetTempPath|GetDlgItemText|GetClassName|GetEnvironmentVariable)[AW]?$", n):
                r.hit("CPP-WIN-13", c.line, f, f"{m[1]} has half as many characters as bytes", [m[1]])
        if n in ("LoadLibraryA", "LoadLibraryW", "LoadLibrary", "LoadLibraryEx", "LoadLibraryExA", "LoadLibraryExW", "AfxLoadLibrary", "CoLoadLibrary") and re.search(r"(?i)programdata|temp|appdata|public|plugins?\b|\\\\\\\\", " ".join(said)) and not u.has(r"WinVerifyTrust|LOAD_LIBRARY_REQUIRE_SIGNED"):
            r.hit("CPP-WIN-14", c.line, f, "others can put a file there, and nothing checks its signature")
        if re.match(r"^(CreateNamedPipe|CreateFileMapping|CreateMutex|CreateEvent|CreateService)[AW]?$", n) and re.search(r"SetSecurityDescriptorDacl \( [^;]*(TRUE|true) , (NULL|nullptr|0) ", s):
            r.hit("CPP-WIN-16", c.line, f, "an empty access list lets everyone in")
    for i, q in enumerate(t):
        if q.text == "__except" and i + 1 in f.match:
            word = text(t[i + 2:f.match[i + 1]])
            body = t[f.match[i + 1] + 2:f.match.get(f.match[i + 1] + 1, i)]
            if word in ("EXCEPTION_EXECUTE_HANDLER", "1") and not any(re.search(r"(?i)terminate|exit|abort|minidump|fatal|crash", z.text) for z in body):
                r.hit("CPP-WIN-15", q.line, f, "every error of the processor is swallowed, and the program goes on")
    if CALLED.search(f.ret + " " + f.name) or re.search(r"^(STDMETHODIMP|LRESULT|HRESULT)", f.ret):
        loose = next((i for i, q in enumerate(t) if q.text == "throw" and not x.in_try(i)), None)
        risky = next((c for c in f.calls if not x.in_try(c.pos) and re.search(r"^std::(stoi|stod|make_unique|make_shared|vector|string$)|^->(at|push_back|resize|value)$", c.name)), None)
        if (loose is not None or risky is not None and re.search("STDMETHOD|HRESULT", f.ret)) and "noexcept" not in f.tail:
            r.hit("CPP-WIN-09", x.line(loose) if loose is not None else risky.line, f, "Windows calls this and cannot catch it" if loose is not None else f"{risky.name.replace('->', '')} can throw, and Windows calls this")
    if re.search(r"std::(thread|jthread|async)|CreateThread|_beginthreadex|AfxBeginThread", s) and "CoMarshalInterThread" not in u.source and "IGlobalInterfaceTable" not in u.source and "RoGetAgileReference" not in u.source:
        for lam in f.lambdas:
            i = next((i for i in range(lam.body, lam.end) if t[i].kind == "id" and com(t[i].text) and x.local(t[i].text) is not None and i + 1 < len(t) and t[i + 1].text == "->" and f.vars[t[i].text].pos < lam.start), None)
            if i is not None:
                r.hit("CPP-WIN-06", x.line(i), f, f"{t[i].text} was made in another thread", [t[i].text])


def classes(r, u, project):
    src = u.source
    if u.has(r"INTERFACESAFE_FOR_UNTRUSTED_(DATA|CALLER)|CATID_SafeForScripting"):
        for f in u.functions:
            bad = next((c for c in f.calls if re.search(r"^(CreateProcess\w*|ShellExecute\w*|system|WinExec|CreateFile\w*|DeleteFile\w*|RegSetValueEx\w*|fopen|std::ofstream|URLDownloadToFile\w*)$", c.name)), None) or next((v for v in f.every if "ofstream" in v.type), None)
            if bad is not None:
                r.hit("CPP-WIN-08", bad.line, f, "web pages may call this control")
                break
    for m in re.finditer(r"\b(ON_MESSAGE|ON_REGISTERED_MESSAGE|ON_THREAD_MESSAGE)\s*\(\s*[^,]+,\s*&?(?:\w+::)?(\w+)\s*\)", src):
        g = next((g for w in project.units for g in w.functions if g.short == m[2]), None)
        want = "void" if m[1] == "ON_THREAD_MESSAGE" else "LRESULT"
        if g is not None and (len(g.params) != 2 or want not in g.ret):
            r.hit("CPP-WIN-12", src.count("\n", 0, m.start()) + 1, None, f"{m[2]} is '{g.ret} ({', '.join(p.type for p in g.params)})', and {m[1]} calls it with WPARAM and LPARAM")
    for m in re.finditer(r"~(\w+)\s*\(\s*\)\s*\{", src):
        body = src[m.end():m.end() + 1500].split("\n}")[0]
        if u.has(rf"\b(ref|value)\s+class\s+{m[1]}\b") and re.search(r"\bdelete\s+\w+", body) and not u.has(rf"!{m[1]}\s*\("):
            r.hit("CPP-WIN-17", src.count("\n", 0, m.start()) + 1, None, f"{m[1]} has no finalizer, so the C++ object leaks when nobody disposes of it")
    for f in u.functions:
        if f.dtor and re.search(r"\bpin_ptr<", " ".join(v.type for v in f.every)):
            r.hit("CPP-WIN-17", f.line, f, "")
        # controllers and models: classes that others call from the network
    for c in u.classes:
        # Qt: what a page may call
        body = "\n".join(u.lines[c.line - 1:c.end_line])
        offers = re.findall(r"Q_INVOKABLE\s+[^;({]*?\b(\w+)\s*\(", body) + [m.name for m in c.methods if "slots" in " ".join(getattr(m, "words", []))]
        if re.search(r"Q_OBJECT|QObject", body):
            risky = [n for n in offers if re.search(r"(?i)write|exec|run|delete|remove|command|shell|password|file|force|output", n)]
            used = any(w.has(r"QWebChannel|setContextProperty|registerObject") for w in project.units)
            if risky and used:
                r.hit("CPP-QTF-06", c.line, None, f"{', '.join(risky[:3])} can be called by the page")
        for v in c.members:
            if re.search(r"^(TaskHandle_t|SemaphoreHandle_t|QueueHandle_t|osMutexId_t|osSemaphoreId_t|TX_MUTEX|TX_SEMAPHORE|TX_QUEUE|k_mutex|k_sem|SEM_ID|MSG_Q_ID|OS_MUTEX|OS_SEM|StaticSemaphore_t|TimerHandle_t|EventGroupHandle_t)$", v.base):
                locked = c.has("copy") or re.search(r"(?i)noncopyable|DISALLOW_COPY", body)
                if not locked:
                    r.hit("CPP-EMB-12", c.line, None, f"a copy of {c.short} shares {v.name}, and the first one that ends deletes it", [v.name])
                    break


# ---------------------------------------------------------------- Apple
def apple(r, u, project, views):
    src = u.source
    if u.has(r"xpc_connection_create_mach_service\s*\(|bootstrap_check_in\s*\(|NSXPCListener") and not u.has(r"xpc_connection_set_peer_code_signing_requirement|SecCodeCopyGuestWithAttributes|SecTaskCopyValueForEntitlement|audit_token|setCodeSigningRequirement|xpc_connection_copy_entitlement_value|SecCodeCheckValidity"):
        m = u.has(r"xpc_connection_create_mach_service\s*\(|bootstrap_check_in\s*\(|NSXPCListener")
        if "LISTENER" in src or not m[0].startswith("xpc"):
            r.hit("CPP-MAC-01", src.count("\n", 0, m.start()) + 1, None, "nothing asks who the client is")
    for x in views:
        f = x.f
        if re.search(r"IOExternalMethodArguments|IOUserClientMethodArguments", " ".join(p.type for p in f.params)):
            use = next((i for i, m in x.find(rf"{ID} -> (scalarInput|structureInput|scalarOutput|structureOutput) ")), None)
            if use is not None and not re.search(r"(scalarInputCount|structureInputSize|scalarOutputCount|structureOutputSize|getLength|checkScalarInputCount)", x.s) and not u.has(r"IOExternalMethodDispatch"):
                r.hit("CPP-MAC-02", x.line(use), f, "the client chooses how much it sends")
            i = next(((i, m) for i, m in x.find(rf"{ID} \[ ({ID}) \] ") if "scalarInput" in text((x.var(m[1]).init or []) if x.var(m[1]) is not None else []) and not f.limited(m[1], i)), None)
            if i:
                r.hit("CPP-MAC-02", x.line(i[0]), f, f"{i[1][1]} comes from the client", [i[1][1]])
        if u.path.endswith(".mm"):
            for i, m in x.find(r"\( (?:__bridge) (?:void|const void) \* \) (\w+) "):
                if not u.has(r"__bridge_retained|CFBridgingRetain"):
                    r.hit("CPP-MAC-03", x.line(i), f, f"C++ keeps {m[1]}, and ARC does not know", [m[1]])
                    break


# ---------------------------------------------------------------- Qt
def qt(r, u, x, project):
    f, t, s = x.f, x.t, x.s
    if not u.has(r"\bQ[A-Z]\w+"):
        return
    widget = lambda n: bool(re.search(r"\b(Q\w*(Widget|Label|Button|Edit|Dialog|Window|View|Object|Timer|Socket|Thread|Reply|Device|Bar|Box)|\w*Widget|\w*Window|\w*Dialog)\b", x.type(n)))
    for v in f.every:
        if v.pos >= 0 and IS["smart"].search(v.type) and v.init and not IS["shared"].search("") and re.search(r"\bnew \w+\(this\)|make_(unique|shared)<Q?\w+>\((this|parent)\)|\(this\)$", text(v.init)) and re.search(r"<Q[A-Z]|<\w*(Widget|Dialog|Window)", v.type):
            r.hit("CPP-QTF-02", v.line, f, f"the parent and {v.name} both delete it", [v.name])
        if v.pos >= 0 and not v.ptr and not v.ref and re.fullmatch(r"Q(Label|PushButton|Widget|LineEdit|Timer|CheckBox|ComboBox|GroupBox)", v.base) and v.init and re.fullmatch(r"&?\w+", text(v.init)) and x.var(text(v.init).lstrip("&")) is not None and x.local(text(v.init).lstrip("&")) is not None:
            p = text(v.init).lstrip("&")
            if f.vars[p].pos > v.pos:
                r.hit("CPP-QTF-02", v.line, f, f"{p} is destroyed first and deletes {v.name}", [v.name])
    for m_ in x.find(rf"({ID}) = (?:std::)?(?:make_unique|make_shared)<(Q\w+)> \( this \)"):
        r.hit("CPP-QTF-02", x.line(m_[0]), f, f"this and {m_[1][1]} both delete it", [m_[1][1]])
    for i, m in x.find(rf"delete ({ID}) ;"):
        n = m[1]
        if widget(n) and (f.short.startswith("on") or n in ("sender",) or x.has(r"sender \( \)")):
            r.hit("CPP-QTF-01", x.line(i), f, f"signals for {n} may still wait; deleteLater() is for this", [n])
    for c in f.calls:
        said = [text(a) for a in c.args]
        if short(c.name.replace("->", "")) == "connect" and len(c.args) >= 3 and re.search(r"^(QObject::)?connect$|^->connect$", c.name):
            lam = next((l for l in f.lambdas if c.pos < l.start < c.end), None)
            if lam and len(c.args) == 3:
                refs, this = x.captures(lam)
                if this or refs:
                    r.hit("CPP-QTF-01", c.line, f, "connect has no receiver, so the function runs after " + ("this object" if this else "the local variables") + " is gone")
            if any("DirectConnection" in a for a in said):
                r.hit("CPP-QTF-03", c.line, f, "the slot runs in the thread of the sender")
        if c.name in ("QTimer::singleShot",) and len(c.args) == 2:
            lam = next((l for l in f.lambdas if c.pos < l.start < c.end), None)
            if lam and any(x.captures(lam)):
                r.hit("CPP-QTF-01", c.line, f, "singleShot has no receiver, so it runs after the object is gone")
        if c.member in ("load", "setSource", "loadUrl") and re.search(r"QQml|QQuick|QDeclarative", x.type(c.obj)) and re.search(r'"https?:|QUrl\("http|QUrl::fromLocalFile\("(/tmp|/var/tmp)|programdata|arg\(', " ".join(said), re.I):
            r.hit("CPP-QTF-04", c.line, f, said[0][:60], [c.obj])
        if c.member in ("addLibraryPath", "addImportPath", "addPluginPath") or c.name.endswith("::addLibraryPath"):
            if re.search(r"/tmp|/home|QDir::temp|currentPath|programdata|\"\.\"", " ".join(said), re.I):
                r.hit("CPP-QTF-04", c.line, f, said[0][:60])
        if c.member == "evaluate" and re.search(r"QJSEngine|QScriptEngine|QQmlEngine", x.type(c.obj)) and x.outside(c.args[0]):
            r.hit("CPP-QTF-04", c.line, f, f"{said[0][:40]} comes from outside")
        if c.member in ("setText", "setHtml", "appendHtml", "insertHtml", "setToolTip", "append", "runJavaScript", "setWhatsThis") and c.args and re.search(r"QLabel|QTextEdit|QTextBrowser|QWeb\w+|QMessageBox|QTextDocument|QTextCursor|QToolTip|QPlainTextEdit", x.type(c.obj)):
            if (x.outside(c.args[0]) or any(n in project.taint[id(f)] or f.vars.get(n) is not None and f.vars[n].param and IS["string"].search(x.type(n)) and c.member != "setText" for n in ids(c.args[0]))) and "toHtmlEscaped" not in " ".join(said) and "QPlainTextEdit" not in x.type(c.obj):
                if c.member != "setText" or not re.search(r"setTextFormat \( Qt::PlainText|PlainText", s + u.source):
                    r.hit("CPP-QTF-05", c.line, f, f"{said[0][:40]} can bring its own links and pictures", ids(c.args[0]))
    for i, m in x.find(r"(qobject_cast<[^ ]*>|sender) \( (?:\w+ (?:\( \) )?)?\) -> "):
        r.hit("CPP-QTF-07", x.line(i), f, f"{m[1].split('<')[0]} can give NULL")
    for v in f.vars.values():
        if v.pos >= 0 and v.init and re.match(r"^(qobject_cast<|sender\()", text(v.init)):
            use = next((i for i, _ in x.find(rf"{v.name} -> ", v.end)), None)
            if use is not None and not x.tested(v.name, v.pos, use):
                r.hit("CPP-QTF-07", x.line(use), f, f"{v.name} is NULL when the sender is something else", [v.name])
        if re.search(r"\bQPointer<", x.type(v.name)):
            use = next((i for i, _ in x.find(rf"{v.name} -> ", max(0, v.end))), None)
            if use is not None and not x.tested(v.name, 0, use) and not x.has(rf"{v.name} \. isNull \( \)", 0, use) and not v.init:
                r.hit("CPP-QTF-07", x.line(use), f, f"{v.name} becomes NULL when the object is deleted", [v.name])
    for lam in f.lambdas:
        owner = next((c for c in reversed(f.calls) if c.pos < lam.start < c.end), None)
        v = next((v for v in f.every if v.pos >= 0 and v.pos < lam.start <= v.end and IS["thread"].search(v.base)), None)
        if owner is not None and re.search(r"(^|::)(QtConcurrent::run|run|std::thread|thread|async|QThread::create)$", owner.name) or v is not None:
            i = next((i for i, m in x.find(rf"({ID}) (?:->|\.) (?:ui -> \w+ -> )?(setText|setValue|append|show|hide|update|repaint|setEnabled|addItem|setPixmap|clear|close) \( ", lam.body, lam.end) if (widget(m[1]) or m[1] == "ui")), None)
            if i is not None:
                r.hit("CPP-QTF-03", x.line(i), f, f"{t[i].text} belongs to the window thread", [t[i].text])


# ---------------------------------------------------------------- libraries
def libraries(r, u, x, project):
    f, t, s = x.f, x.t, x.s
    for v in f.every:
        if v.pos < 0:
            continue
        if re.search(r"^(const )?auto$", v.type) and v.init and u.has(r"\bEigen\b|<Eigen/|xtensor|blaze/"):
            word = text(v.init)
            mats = [n for n in ids(v.init) if re.search(r"\b(Matrix|Vector|Array|Quaternion)\w*\b", x.type(n))]
            if mats and re.search(r"[-+*]|\.transpose\(\)|\.array\(\)|\.block\(", word) and not re.search(r"\.eval\(\)|\.(sum|norm|dot|trace|determinant|maxCoeff|minCoeff|rows|cols|size)\(\)", word):
                r.hit("CPP-LIB-02", v.line, f, f"{v.name} is a formula over {mats[0]}, not its result", [v.name] + mats[:2])
        if re.search(r"\b(vector|map)<", v.type) and re.search(r"(Vector4f|Vector2d|Matrix4f|Matrix2d|Vector4d|Matrix4d|Quaternionf|Quaterniond|Isometry3d|Affine3d)[>,]", v.type) and "aligned_allocator" not in v.type:
            r.hit("CPP-LIB-02", v.line, f, f"{v.name} needs aligned storage before C++17", [v.name])
    for c in f.calls:
        n = c.name
        if n in ("cv::imread", "cv::imdecode", "imread", "imdecode"):
            a, b = f.statement(c.pos)
            v = next((v for v in f.every if v.pos >= 0 and v.pos <= c.pos <= v.end), None)
            name = v.name if v is not None else next((q.text for q in t[a:c.pos] if q.kind == "id"), "")
            if name and not x.has(rf"(?:{name} \. (?:empty|data|total) |! {name} )", c.end) and u.has("cv::|opencv"):
                r.hit("CPP-LIB-01", c.line, f, f"{name} is empty when the picture cannot be read", [name])
        if re.match(r"^boost::(lexical_cast|numeric_cast)<", n) and not x.in_try(c.pos) and c.args and (x.outside(c.args[0]) or any(f.vars.get(q) is not None and f.vars[q].param for q in ids(c.args[0]))):
            r.hit("CPP-LIB-01", c.line, f, "it throws on a bad value, and nothing catches here")
        if c.member in ("Extract", "extract", "convert") and re.search(r"Dynamic::Var|^Var$", x.type(c.obj)) and not x.in_try(c.pos):
            r.hit("CPP-LIB-01", c.line, f, "it throws when the type is another one, and nothing catches here")
    for i, m in x.find(rf"({ID}) \. (ptr<[^ ]*>|at<[^ ]*>) \( ({ID}) (?:\)|,)"):
        if re.search(r"cv::Mat|^Mat$", x.type(m[1])) and m[2].startswith("at<") and not re.search(rf"{m[1]} \. type \( \)|CV_\d", s):
            r.hit("CPP-LIB-01", x.line(i), f, f"nobody looked whether {m[1]} holds this type", [m[1]])
    if u.has(r"grpc::|GOOGLE_CHECK|\bCHECK\s*\(|LOG\s*\(\s*FATAL|BOOST_NO_EXCEPTIONS|JSON_NOEXCEPTION|spdlog::set_error_handler"):
        i = next((i for i, m in x.find(r"(?:CHECK|CHECK_\w+|LOG) \( (?:FATAL )?")), None)
        if i is not None and u.has(r"glog|absl/log|google/protobuf/stubs") and t[i].text != "LOG" or i is not None and t[i].text == "LOG" and t[i + 2].text == "FATAL":
            r.hit("CPP-LIB-03", x.line(i), f, f"{t[i].text} ends the whole process")


# ---------------------------------------------------------------- embedded
def embedded(r, u, x, project):
    f, t, s = x.f, x.t, x.s
    small = device(u, project)
    isr = f.name in project.interrupts or bool(re.search(r"\b(ISR|__interrupt|IRQHandler)\b|_IRQHandler$|_isr$|Isr$", f.ret + " " + f.name))
    loops = endless(f) if small else []
    cyc = isr or bool(re.search(r"(?i)(control|cycle|loop|tick|step|sample|process|update)", plain(f.short)))
    if small and (loops or cyc) and not re.search(r"(?i)init|setup|config|create|test", f.short):
        made = next((c for c in f.calls if MAKES.search(c.name) and (cyc or any(a < c.pos < b for a, b in loops)) and "etl" not in x.type(c.obj)), None)
        new = next((i for i, q in enumerate(t) if q.text == "new" and t[min(i + 1, len(t) - 1)].text != "(" and (cyc or any(a < i < b for a, b in loops))), None)
        local = next((v for v in f.every if v.pos >= 0 and not v.ref and not v.ptr and re.search(r"\bstd::(string|vector<|map<|function<|deque<|ostringstream)", v.type) and (cyc or any(a < v.pos < b for a, b in loops)) and "static" not in v.type and "pmr" not in v.type), None)
        spot = new is not None and x.line(new) or made is not None and made.line or local is not None and local.line
        if spot:
            what = "new" if new is not None else made.name.replace("->", "") if made is not None else local.type
            if isr:
                r.hit("CPP-EMB-04", spot, f, f"{what[:40]} takes memory in an interrupt")
            else:
                r.hit("CPP-EMB-01", spot, f, f"{what[:40]} takes memory in every cycle")
    if isr:
        bad = next((c for c in f.calls if BLOCKS.search(c.name) or re.search(r"->(lock|wait|join|get)$", c.name) and not c.args), None) or next((v for v in f.every if v.pos >= 0 and IS["lock"].search(v.type)), None)
        if bad is not None:
            r.hit("CPP-EMB-04", bad.line, f, f"{getattr(bad, 'name', '').replace('->', '')} can wait")
        i = next((i for i, q in enumerate(t) if q.text == "throw"), None)
        if i is not None:
            r.hit("CPP-EMB-04", x.line(i), f, "an exception cannot leave an interrupt")
        for v in f.every:
            if v.pos >= 0 and "static" in v.type.split() and "constexpr" not in v.type and "constinit" not in v.type and (v.how in ("(", "{") and v.init or v.init and any(q.text == "(" for q in v.init) or project.classes.get(short(v.base)) is not None and project.classes[short(v.base)].has("ctor")):
                r.hit("CPP-EMB-03", v.line, f, f"{v.name} is made on the first interrupt, behind a lock of the C++ runtime", [v.name])
    if small:
        for v in f.every:
            if v.pos >= 0 and v.array and not v.param and "static" not in v.type and v.array[0:1] and v.array[0] and v.array[0][0].text.isdigit() and int(v.array[0][0].text) >= 1024 and (f.short in task_names(project) or cyc):
                r.hit("CPP-EMB-07", v.line, f, f"{v.name} takes {v.array[0][0].text} elements of the stack of a task", [v.name])
            m = re.search(r"\bstd::array<[^,]+,(\d{4,})>", v.type.replace(" ", ""))
            if v.pos >= 0 and m and not v.param and not v.ref and "static" not in v.type:
                r.hit("CPP-EMB-07", v.line, f, f"{v.name} takes {m[1]} elements of the stack", [v.name])
        me = next((c for c in f.calls if not c.obj and (c.name == f.name or f.cls and c.name == f.short)), None)
        if me is not None and f.short in task_names(project) | {f.short} and len(me.args) == len(f.params):
            r.hit("CPP-EMB-07", me.line, f, f"{f.short} calls itself on a small stack")
        if (cyc or loops) and re.search(r"dynamic_cast<|typeid \( |\btry \{", s) and not u.has(r"(?i)DWT|CYCCNT|deadline|wcet|cycle_?count|micros|getCycle"):
            i = next((i for i, _ in x.find(r"(?:dynamic_cast<[^ ]*> |typeid \( |try \{ )")), 0)
            r.hit("CPP-EMB-11", x.line(i), f, f"nobody measures how long {t[i].text.split('<')[0]} takes here")
    for v in f.every:
        if v.pos >= 0 and v.ref and v.init and "volatile" not in v.type and re.search(r"(reinterpret_cast<|\()[^()]*\*[^()]*(>\(|\))0x[0-9a-fA-F]{5,}|\*reinterpret_cast<", text(v.init)) and re.search(r"0x[0-9a-fA-F]{7,}", text(v.init)) and "volatile" not in text(v.init):
            r.hit("CPP-EMB-05", v.line, f, f"{v.name} is a register, and the compiler may skip or join its accesses", [v.name])
    if re.search(r"(?i)firmware|image|update|bootload|ota", f.short) and re.search(r"(?i)flash(_?write|_?program)|->(write|program)Flash|writeImage|esp_ota_write|Flash::", s) and not u.has(r"(?i)verify|signature|ecdsa|ed25519|rsa|sha256|mbedtls_pk|cose|mcuboot"):
        c = next((c for c in f.calls if re.search(r"(?i)flash|write", c.name)), None)
        if c is not None:
            r.hit("CPP-EMB-09", c.line, f, "no signature check in this file")
    if f.name in ("__cxa_pure_virtual", "HardFault_Handler", "std::terminate", "__assert_func", "vApplicationMallocFailedHook", "vApplicationStackOverflowHook", "__throw_bad_alloc", "abort", "_exit", "assert_failed") and t:
        if re.search(r"(while \( (1|true) \)|for \( ; ; \)) (\{ \}|;|\{ ; \})", s) and not re.search(r"(?i)reset|safe|off|watchdog|trip|output", s):
            r.hit("CPP-EMB-10", f.line, f, "it loops for ever, and the outputs stay as they were")
    if f.name == "operator new" and small and re.search(r"malloc \( ", s) and not re.search(r"(?i)nullptr|NULL|== 0|! p|reset|panic|fault|terminate", s):
        r.hit("CPP-EMB-10", f.line, f, "when memory runs out it gives back NULL, and new does not expect that")


def task_names(project):
    if not hasattr(project, "tasks"):
        project.tasks = {n for u in project.units for f in u.functions for c in f.calls if re.search(r"xTaskCreate|osThreadNew|k_thread_create|tx_thread_create|taskSpawn|OSTaskCreate|osThreadCreate", c.name) for a in c.args for n in [short(text(a).lstrip("&"))] if re.fullmatch(ID, n)}
    return project.tasks


# ---------------------------------------------------------------- kernel
def kernel(r, u, x, project):
    f, t = x.f, x.t
    driver = u.has(r"#\s*include\s*[<\"](ntddk|wdm|ntifs|wdf|linux/module|linux/kernel|sys/systm|IOKit/IOService|DriverKit/)")
    if not driver:
        return
    for i, q in enumerate(t):
        if q.text in ("throw", "try") or q.text.startswith(("dynamic_cast<", "typeid")):
            r.hit("CPP-KRN-02", q.line, f, f"{q.text.split('<')[0]} needs a runtime that the kernel does not have")
            break
    irql = [c for c in f.calls if c.name in ("KeAcquireSpinLock", "KeRaiseIrql", "KeAcquireSpinLockRaiseToDpc", "WdfSpinLockAcquire", "spin_lock_irqsave", "ExAcquireFastMutex")]
    for c in irql:
        end = next((d.pos for d in f.calls if d.pos > c.pos and re.search(r"KeReleaseSpinLock|KeLowerIrql|WdfSpinLockRelease|spin_unlock|ExReleaseFastMutex", d.name)), len(t))
        for v in f.every:
            if v.pos >= 0 and c.pos < v.pos < end and not v.ptr and not v.ref and project.classes.get(short(v.base)) is not None and project.classes[short(v.base)].has("dtor") and x.block(v.pos) < end:
                r.hit("CPP-KRN-04", v.line, f, f"the destructor of {v.name} runs while the lock is held", [v.name])
    double = {}
    for i, m in x.find(rf"({ID}) -> ({ID}) "):
        v = f.vars.get(m[1])
        if v is not None and v.init and re.search(r"Type3InputBuffer|UserBuffer|user_ptr|__user", text(v.init) + v.type):
            double.setdefault((m[1], m[2]), []).append(i)
    for (a, b), rows in double.items():
        if len(rows) > 1:
            r.hit("CPP-KRN-03", x.line(rows[1]), f, f"{a}->{b} can change between line {x.line(rows[0])} and here", [a, b])


# ---------------------------------------------------------------- borders to other languages
def borders(r, u, x, project):
    f, s = x.f, x.s
    out = any(a < f.line < b for a, b in u.externs) or 'extern "C"' in u.lines[f.line - 1] or re.search(r"JNIEXPORT|__declspec\s*\(\s*dllexport|EXPORT_API|_declspec", u.lines[f.line - 1])
    if out and f.params:
        for p in f.params:
            if p.ptr and project.classes.get(short(p.base)) is not None or p.ptr and p.base in ("void", "std::byte") and re.search(r"(?i)handle|ctx|self|obj|instance", p.name):
                use = next((i for i, _ in x.find(rf"(?:{p.name} -> |static_cast<[^ ]*> \( {p.name} \) -> |\( \w+ \* \) {p.name} \) -> )")), None)
                if use is not None and not x.tested(p.name, 0, use):
                    r.hit("CPP-FFI-01", x.line(use), f, f"{p.name} comes from another language and can be NULL or old", [p.name])
                    break
        if not f.cls and not f.static and re.search(r"std::(string|vector|map|function|shared_ptr|optional)", f.ret + " ".join(p.type for p in f.params if not p.type.startswith("std::byte"))) and re.search(r"dllexport|EXPORT_API|extern", u.lines[f.line - 1] + (" extern" if out else "")):
            r.hit("CPP-FFI-05", f.line, f, "the other side must be built with the same compiler, library and settings")
    for c in f.calls:
        n = c.name
        if re.search(r"(reinterpret_borrow|reinterpret_steal)<", n) and c.args:
            word = text(c.args[0])
            new = re.search(r"^Py\w+_(New|From\w+|BuildValue|Call\w*|GetAttr\w*)\(|^PyObject_(Call|GetAttr)|^PyLong_From|^PyList_New|^PyUnicode_From", word)
            loan = re.search(r"^Py(List_GetItem|Tuple_GetItem|Dict_GetItem\w*|Tuple_GET_ITEM|List_GET_ITEM)\(", word)
            if new and "borrow" in n or loan and "steal" in n:
                r.hit("CPP-FFI-03", c.line, f, "one reference too many" if new else "a reference that is not ours is given back")
        if c.member in ("release",) and re.search(r"py::(object|str|list|dict|bytes)", x.type(c.obj)) and c.alone:
            r.hit("CPP-FFI-03", c.line, f, f"nobody gives {c.obj} back", [c.obj])
        if c.member in ("GetByteArrayElements", "GetStringUTFChars", "GetPrimitiveArrayCritical", "GetIntArrayElements", "GetDoubleArrayElements"):
            end = {"GetByteArrayElements": "ReleaseByteArrayElements", "GetStringUTFChars": "ReleaseStringUTFChars", "GetPrimitiveArrayCritical": "ReleasePrimitiveArrayCritical"}.get(c.member, c.member.replace("Get", "Release"))
            if end not in s:
                r.hit("CPP-FFI-03", c.line, f, f"{end} is missing")
    rel = next((v for v in f.every if v.pos >= 0 and "gil_scoped_release" in v.type), None)
    if rel is not None:
        i = next((i for i, _ in x.find(r"(?:py::\w+ |py::cast<|\w+ \. attr \( )", rel.end + 1, x.block(rel.pos))), None)
        if i is not None and "gil_scoped_acquire" not in s:
            r.hit("CPP-FFI-03", x.line(i), f, "Python objects are used without its lock")
    lend = [(v.name, "Python") for v in f.params if re.search(r"py::(buffer|array_t<|bytes)|PyObject$", v.type)]
    for i, m in x.find(rf"({ID}) = ({ID}) (?:\. (?:request|data|mutable_data) \( (?:\) (?:\. ptr |\. data \( )?)?)"):
        if m[2] in dict(lend) and project.field(f.cls, m[1]) is not None and m[1] not in f.vars and not re.search(r"py::object|keep_alive", near(x)):
            r.hit("CPP-FFI-04", x.line(i), f, f"{m[1]} still points there after the call, and {m[2]} belongs to Python", [m[1], m[2]])
    for i, m in x.find(rf"({ID}) = ({ID}) ;"):
        p = f.vars.get(m[2])
        if out and p is not None and p.param and p.ptr and re.search(r"char|uint8_t|void|float|double|int", p.base) and m[1] not in f.vars and (m[1] in u.globals or project.field(f.cls, m[1]) is not None):
            r.hit("CPP-FFI-04", x.line(i), f, f"{m[1]} keeps {p.name} after the call", [m[1], p.name])


# ---------------------------------------------------------------- controllers with C++ modules, ROS 2, gateways
def controllers(r, u, x, project):
    f, t, s = x.f, x.t, x.s
    src = u.source
    host = RUNTIME.search(src)
    if host and CYCLE.match(f.short):
        for c in f.calls:
            if BLOCKS.search(c.name) or MAKES.search(c.name):
                r.hit("CPP-CTL-01", c.line, f, f"{c.name.replace('->', '')} in the cycle of the controller")
                break
        else:
            i = next((i for i, q in enumerate(t) if q.text in ("throw", "new") and not x.in_try(i)), None)
            v = next((v for v in f.every if v.pos >= 0 and IS["lock"].search(v.type)), None)
            if i is not None or v is not None:
                r.hit("CPP-CTL-01", x.line(i) if i is not None else v.line, f, f"{t[i].text if i is not None else 'a lock'} in the cycle of the controller")
    if host and u.has(r"(?i)shared|gds|process_?image|exchange|datalayer|shm") and CYCLE.match(f.short) is None:
        fields = {}
        for i, m in x.find(rf"({ID}) -> ({ID}) "):
            v = x.var(m[1])
            if v is not None and re.search(r"(?i)shared|gds|image|exchange|shm|plc", m[1] + v.base):
                fields.setdefault(m[1], set()).add(m[2])
        for n, names in fields.items():
            if len(names) > 1 and not re.search(r"(?i)lock|mutex|BeginRead|beginAccess|critical|sequence|TryLock|snapshot|memcpy|copy", s):
                i = next(i for i, _ in x.find(rf"{n} -> "))
                r.hit("CPP-CTL-02", x.line(i), f, f"{', '.join(sorted(names)[:3])} of {n} are read one after the other", [n])
    if u.has(r"rclcpp|DDS::|dds/|ros/ros\.h"):
        sub = next(((i, m) for i, m in x.find(r"(?:\w+ (?:->|\.) |this -> )?create_(?:subscription|service)<([^ ]*)> \( ")), None)
        if sub and re.search(r"(?i)cmd|command|set|control|twist|valve|motor|trigger|joint|start|stop|estop", sub[1][1] + " ".join(q.text for q in t[sub[0]:sub[0] + 12])) and not any(w.has(r"ROS_SECURITY_ENABLE|sros2|governance\.xml|permissions\.xml|ROS_SECURITY_STRATEGY") for w in project.units) and not getattr(project, "sros", False):
            r.hit("CPP-CTL-07", x.line(sub[0]), f, f"{sub[1][1].split('::')[-1]} is taken from every participant; no security settings in this project")
    if re.search(r"(?i)(read|poll|update|get|refresh)", f.short) and re.search(r"(?i)driver|channel|tag|gateway|opc|modbus|device|item", (f.cls or "") + src[:3000] + f.short):
        for k, a, b, word in f.conds:
            cond = text(t[a:b])
            if word == "if" and re.search(r"(?i)(![\w.>-]*(ok|read|connected|success)|<0|==-1|FAILED\(|!=(OK|0|S_OK|kOk))", cond):
                x1, y1 = f.after(b)
                body = " ".join(q.text for q in t[x1:y1 + 1])
                if re.search(r"return (\w*[lL]ast\w*|\w*[cC]ache\w*|value_|\w*_?prev\w*) ;", body) and not re.search(r"(?i)quality|bad|stale|valid|status|error|nan|nullopt|age", body):
                    r.hit("CPP-CTL-08", t[k].line, f, "after an error the old value goes on as if it were new")
    if host and re.search(r"(?i)(add_?method|registerMethod|RegisterFunction|addNode|register_node|PublishMethod|create_?rpc|AddService)", s) and not re.search(r"(?i)role|permission|access|right|auth|scope", s):
        c = next((c for c in f.calls if re.search(r"(?i)method|function|node|rpc|service", c.name)), None)
        if c is not None:
            r.hit("CPP-CTL-05", c.line, f, "the network can call it, and no rights are named")


# ---------------------------------------------------------------- models at the plant
def models(r, u, x, project):
    f, t, s = x.f, x.t, x.s
    if not u.has(r"onnxruntime|Ort::|tflite|tensorflow|torch::|openvino|ov::|cuda|sycl|CL/|cl::|TensorRT|ncnn|llama\.h|ggml|Eigen::Tensor|__global__"):
        return
    for c in f.calls:
        if c.member in ("typed_input_tensor", "typed_output_tensor", "GetTensorMutableData", "GetTensorData", "data") or re.search(r"typed_(input|output)_tensor<|GetTensorMutableData<|GetTensorData<", c.name):
            if re.search(r"tensor|Tensor", c.name) and not re.search(r"(?i)shape|dims|bytes|ElementCount|NumElements|numel|size \( \)", s):
                r.hit("CPP-AIR-01", c.line, f, "nothing compares the size of the tensor with the data")
                break
        if re.search(r"^(Ort::Session|torch::jit::load|cv::dnn::readNet\w*|llama_load_model_from_file|llama_model_load_from_file|tflite::FlatBufferModel::BuildFromFile|tflite::FlatBufferModel::VerifyAndBuildFromFile)$", c.name) and "Verify" not in c.name and not u.has(r"(?i)sha256|signature|verify|hash"):
            r.hit("CPP-AIR-01", c.line, f, "the model file is taken as it is")
        if re.search(r"RegisterCustomOpsLibrary|register_custom_ops_library|torch::ops::load|load_library|dlopen|LoadLibrary|TfLiteLoadDelegate|ModifyGraphWithDelegate", c.name) and re.search(r"(?i)path|argv|getenv|/tmp|plugin", " ".join(text(a) for a in c.args)) and not u.has(r"(?i)signature|verify|sha256"):
            r.hit("CPP-AIR-05", c.line, f, "nothing checks the file that brings the operators")
    if re.search(r"\b(__global__|__device__|kernel)\b", f.ret + " " + u.lines[f.line - 1] + " " + f.mark):
        for i, m in x.find(rf"({ID}) \[ (.{{1,60}}?) \] = "):
            v = f.vars.get(m[1])
            if v is not None and v.param and v.ptr and not re.search(r"if \( [^;{]*(<|>=|<=|>) ", s):
                r.hit("CPP-AIR-02", x.line(i), f, f"nothing stops the index before the end of {m[1]}", [m[1]])
                break
    if re.search(r"Compute|Invoke|forward|Eval", f.short) and re.search(r"(?i)output", s):
        for i, m in x.find(rf"(\w*out\w*) \[ ({ID}) \] = "):
            bound = next((text(t[a:b]) for _, a, b, w in f.conds if w == "for" and re.search(rf"\b{m[2]}\b", text(t[a:b]))), "")
            if re.search(r"(?i)input|in_size|in_shape|x\.", bound) and not re.search(r"(?i)out\w*(shape|size|dims|count)", s):
                r.hit("CPP-AIR-02", x.line(i), f, f"{m[1]} is filled for as many values as the input has", [m[1]])
                break
    for c in f.calls:
        if re.search(r"^(cudaMemcpyAsync|clEnqueueReadBuffer|->memcpy|->enqueueReadBuffer|cudaLaunchKernel|clEnqueueNDRangeKernel|->parallel_for|->submit)$", c.name):
            if c.name == "clEnqueueReadBuffer" and len(c.args) > 2 and "CL_TRUE" in text(c.args[2]):
                continue
            if not re.search(r"cudaStreamSynchronize|cudaDeviceSynchronize|cudaEventSynchronize|clFinish|clWaitForEvents|\. wait \(|\. wait_and_throw \(|\. finish \(|depends_on|cudaStreamWaitEvent", " ".join(q.text for q in t[c.pos:])):
                target = next((n for n in ids(c.args[0]) if n in f.vars), None) if c.args else None
                use = next((i for i, _ in x.find(rf"{target} \[ ", c.end)), None) if target else None
                if use is not None or c.name in ("cudaMemcpyAsync",) and any(q.text == "return" for q in t[c.end:]):
                    r.hit("CPP-AIR-03", x.line(use) if use is not None else c.line, f, f"{c.name.replace('->', '')} may still be running")
                    break
    guess = [v for v in f.every if v.pos >= 0 and v.init and re.search(r"(?i)(predict|infer|invoke|forward|session\w*\.run|model\w*\.run|output_tensor|GetTensor)", text(v.init))]
    for v in guess:
        d = next((c for c in f.calls if c.pos > v.end and OUTPUT.search(plain(c.name)) and any(v.name in ids(a) for a in c.args)), None)
        if d is not None and not f.limited(v.name, d.pos) and not re.search(rf"clamp|isfinite|{v.name} (<|>)", s):
            r.hit("CPP-AIR-04", d.line, f, f"{v.name} goes from the model to {d.name.replace('->', '')}", [v.name])
