"""Follow outside data through a C++ project: which variables, parameters and results carry it."""
import functools
import re

import cmodel
import sizes
from cmodel import ids, split, text

# function -> positions of the arguments it fills with outside data ("ret" = its result)
PUTS = {"push_back", "push", "push_front", "emplace_back", "insert", "append", "assign", "enqueue"}
SOURCES = {"->recv": (1,), "->read": (1,), "read": (1,), "pread": (1,), "recv": (1,), "recvfrom": (1,), "recvmsg": (1,), "fread": (0,), "fgets": (0,), "gets": (0, "ret"), "getdelim": (0,), "getenv": ("ret",),
           "secure_getenv": ("ret",), "getchar": ("ret",), "fgetc": ("ret",), "getc": ("ret",), "getopt": (), "mq_receive": (1,), "msgrcv": (1,), "SSL_read": (1,), "SSL_read_ex": (1,), "BIO_read": (1,), "mbedtls_ssl_read": (1,),
           "wolfSSL_read": (1,), "gnutls_record_recv": (1,), "copy_from_user": (0,), "__copy_from_user": (0,), "get_user": (0,), "strncpy_from_user": (0,), "readlink": (1,), "readline": ("ret",), "ReadFile": (1,), "WSARecv": (1,), "InternetReadFile": (1,),
           "HAL_UART_Receive": (1,), "HAL_UART_Receive_IT": (1,), "HAL_UART_Receive_DMA": (1,), "HAL_SPI_Receive": (1,), "HAL_I2C_Master_Receive": (2,), "HAL_CAN_GetRxMessage": (3,), "lwip_recv": (1,), "netconn_recv": (1,),
           "pbuf_copy_partial": (1,), "libusb_bulk_transfer": (3,), "libusb_control_transfer": (5,), "XBee_receive": (0,), "PyBytes_AsStringAndSize": (1, 2), "GetStringUTFChars": ("ret",), "fscanf": range(2, 12), "scanf": range(1, 12), "sscanf": (),
           "std::getline": (1,), "getline": (0, 1), "->getline": (0,), "->read_some": (0,), "->receive": (0, 1), "->receive_from": (0,), "->async_read_some": (0,), "->async_receive": (0,), "->async_receive_from": (0,), "boost::asio::read": (1,), "asio::read": (1,), "boost::asio::async_read": (1,), "asio::async_read": (1,),
           "boost::asio::read_until": (1,), "asio::read_until": (1,), "->readAll": ("ret",), "->readLine": ("ret",), "->readDatagram": (0,), "->Receive": (0,), "->Read": (0,), "->ReceiveFrom": (0,), "->text": ("ret",), "->toPlainText": ("ret",), "->GetWindowText": (0,), "GetDlgItemText": (2,), "->body": ("ret",),
           "->query_param": ("ret",), "->param": ("ret",), "->get_param_value": ("ret",), "->payload": ("ret",), "->get_payload": ("ret",), "zmq_recv": (1,), "->qgetenv": ("ret",), "qgetenv": ("ret",), "qEnvironmentVariable": ("ret",), "->GetProfileString": ("ret",), "std::getenv": ("ret",),
           "fgetws": (0,), "_getws": (0,), "_getts": (0,), "_fgetts": (0,), "_wgetenv": ("ret",), "_tgetenv": ("ret",), "fwscanf": range(2, 12), "wscanf": range(1, 12), "fgetwc": ("ret",), "getwchar": ("ret",)}
LENGTH_RESULT = {"->recv", "->read", "read", "pread", "recv", "recvfrom", "fread", "SSL_read", "BIO_read", "mbedtls_ssl_read", "wolfSSL_read", "readlink", "gnutls_record_recv", "->read_some", "->receive", "->receive_from", "->Receive", "->readDatagram"}
CARRIES = {"ntohs", "ntohl", "htons", "htonl", "be16toh", "be32toh", "le16toh", "le32toh", "atoi", "atol", "atoll", "atof", "strtol", "strtoul", "strtoll", "strtoull", "strtod", "strdup", "strndup", "strchr", "strrchr", "strstr", "strtok", "strtok_r", "wcsdup", "_wcsdup", "wcschr", "wcsstr", "wcstol", "wcstoul", "_wtoi", "_strdup",
           "MODBUS_GET_INT16_FROM_INT8", "PP_NTOHS", "PP_NTOHL", "lwip_ntohs", "lwip_ntohl", "lwip_htons", "lwip_htonl", "__bswap_16", "__bswap_32", "bswap_16", "bswap_32", "std::stoi", "std::stol", "std::stoul", "std::stoull", "std::stod", "std::stof", "stoi", "stol", "stoul", "stod", "std::move", "std::string", "std::byteswap", "std::string_view", "QString", "QString::fromUtf8", "QString::fromLatin1", "std::vector<uint8_t>", "->toInt", "->toDouble", "->toUInt", "->str", "->data", "->c_str",
           "->substr", "->trimmed", "->toStdString", "->front", "->back", "->at", "->mid", "->left"}
COPIES = {"memcpy": (0, 1), "memmove": (0, 1), "strcpy": (0, 1), "strncpy": (0, 1), "strcat": (0, 1), "strncat": (0, 1), "bcopy": (1, 0), "stpcpy": (0, 1), "strlcpy": (0, 1), "strlcat": (0, 1), "MEMCPY": (0, 1), "SMEMCPY": (0, 1),
          "wcscpy": (0, 1), "wcsncpy": (0, 1), "wcscat": (0, 1), "wcsncat": (0, 1), "wmemcpy": (0, 1), "wmemmove": (0, 1), "strcpy_s": (0, 2), "strcat_s": (0, 2), "lstrcpy": (0, 1), "lstrcat": (0, 1), "_tcscpy": (0, 1), "_tcscat": (0, 1),
          "std::memcpy": (0, 1), "std::memmove": (0, 1), "std::strcpy": (0, 1), "std::strcat": (0, 1), "std::strncpy": (0, 1), "std::strncat": (0, 1)}
PACKET = re.compile(r"^(buf|buffer|pkt|packet|frame|msg|message|payload|req|request|pdu|adu|rx_?buf|rx_?data|inbuf|telegram|apdu|asdu|wire|input)$", re.I)
HANDLER = re.compile(r"(?<![a-z])(parse|decode|handle|process|dissect|on_?(recv|receive|message|data|packet)|recv|receive|input|_rx|rx_|unpack|deserial)", re.I)
INTERRUPT = re.compile(r"(_IRQHandler$|_Handler$|^ISR$|_ISR$|_isr$|^isr_|^USER_ISR)")


class Project:
    def __init__(self, units):
        self.units = units
        self.macros = {n for u in units for n in u.macros}
        for u in units:
            u.known_macros = self.macros
        self.functions, self.members, self.classes, self.enums, self.derived = {}, {}, {}, {}, {}
        for u in units:
            for f in u.functions:
                self.functions.setdefault(f.name, []).append(f)
                if f.cls:
                    self.members.setdefault(f.short, []).append(f)
            for c in u.classes:
                old = self.classes.get(c.short)
                if c.short and (old is None or len(c.members) + len(c.methods) > len(old.members) + len(old.methods)):
                    self.classes[c.short] = c
            self.enums.update({k: v for k, v in u.enums.items() if k})
        self.globals = {n: (u, v) for u in units for n, v in u.globals.items()}
        for c in self.classes.values():
            for _, _, b in c.bases:
                self.derived.setdefault(plain_name(b), []).append(c)
        self.taint = {}             # id(function) -> {variable: why}
        self.returns = {}           # function name -> why its result is outside data
        self.kept = {}              # class -> {member variable: why it holds outside data}
        self.length_of = {}         # id(function) -> variables that hold a received length
        self.handlers = set()       # signal handlers and interrupt handlers by name
        self.interrupts, self.signals, self.threaded = set(), set(), False
        self._roles()
        for u in units:
            for f in u.functions:
                self.taint[id(f)] = self._start(f)
        for _ in range(6):
            if not self._round():
                break
        self.rooms = {}             # (id(function), parameter) -> size of the buffer every caller passes
        sizes.STRUCTS.clear()
        for u in units:
            for name, body in u.structs.items():
                sizes.STRUCTS.setdefault(name, body)
        for _ in range(3):
            self._rooms()

    def _rooms(self):
        """Buffer sizes that every caller agrees on follow the pointer into the function."""
        seen = {}

        def note(g, args, pos, f, u):
            for a, p in zip(args, g.params):
                if p.ptr:
                    seen.setdefault((id(g), p.name), set()).add(sizes.room(a[0].text, pos, f, u, self) if len(a) == 1 and a[0].kind == "id" else None)
        for u in self.units:
            for f in u.functions:
                for c in f.calls:
                    for g in self.reach(f, c):
                        if g is not f:
                            note(g, c.args, c.pos, f, u)
                for v in f.every:               # Type x(buffer) runs a constructor
                    k = self.classes.get(plain_name(v.base)) if v.init and v.how in ("(", "{") else None
                    args = split(v.init) if k is not None else []
                    for g in self.bodies(k, k.short) if k is not None else ():
                        if len(args) == len(g.params):
                            note(g, args, v.pos, f, u)
                for i, x in enumerate(f.t[:-2]):
                    if x.text == "new" and f.t[i + 1].kind == "id" and f.t[i + 2].text == "(" and i + 2 in f.match and (k := self.classes.get(plain_name(f.t[i + 1].text))) is not None:
                        args = split(f.t[i + 3:f.match[i + 2]])
                        for g in self.bodies(k, k.short):
                            if len(args) == len(g.params):
                                note(g, args, i, f, u)
        self.rooms = {k: next(iter(v)) for k, v in seen.items() if len(v) == 1 and None not in v}

    def field(self, cls, name, deep=0):
        """A member variable of a class or of one of its bases."""
        c = self.classes.get(plain_name(cls))
        if c is None or deep > 6:
            return None
        return c.member(name) or next((v for _, _, b in c.bases for v in [self.field(b, name, deep + 1)] if v), None)

    def ancestors(self, c, deep=0):
        out = []
        for _, _, b in c.bases if deep < 8 else ():
            x = self.classes.get(plain_name(b))
            if x is not None and x is not c:
                out += [x] + self.ancestors(x, deep + 1)
        return out

    def method(self, cls, name):
        """How a class, or one of its bases, declares a member function."""
        c = self.classes.get(plain_name(cls))
        if c is None:
            return None
        return c.method(name) or next((m for b in self.ancestors(c) for m in [b.method(name)] if m), None)

    def bodies(self, c, name=None):
        """The member functions of a class that have a body in the project."""
        if not hasattr(self, "of_class"):
            self.of_class = {}
            for fs in self.members.values():
                for f in fs:
                    self.of_class.setdefault(plain_name(f.cls), []).append(f)
        return [f for f in self.of_class.get(c.short, ()) if not name or f.short == name]

    def look(self, name, unit):
        """The function a call reaches: the one in the same file first. A member function only when its name is used once."""
        if name.startswith("->") or name not in self.functions and name in self.members:
            fs = self.members.get(name.replace("->", ""), [])
            return fs[0] if len(fs) == 1 else None
        fs = self.functions.get(name, [])
        return next((f for f in fs if f.unit is unit), fs[0] if len(fs) == 1 else None)

    def owner(self, cls, name):
        """The class, or base class, that declares a member variable."""
        c = self.classes.get(plain_name(cls)) if cls else None
        return next((k for k in ([c] + self.ancestors(c) if c is not None else []) if k.member(name) is not None), None)

    def reach(self, f, c):
        """The functions with a body that a call can run. A virtual one: those of the class the object was made from, or of all below."""
        m = re.fullmatch(r"(\w+)", c.obj or "")
        if not m or not c.member:
            g = self.look(c.name, f.unit)
            return [g] if g is not None else []
        v = f.vars.get(m[1]) or (self.field(f.cls, m[1]) if f.cls else None) or f.unit.globals.get(m[1])
        kind = self.classes.get(plain_name(re.sub(r".*_(?:ptr|cast)<([^<>]*)>.*", r"\1", v.type).replace("const ", "").strip(" *&"))) if v is not None else None
        made = re.match(r"^(?:new )?([\w:]+)(?=[({]|$)", text(v.init)) if v is not None and v.init else None
        exact = self.classes.get(plain_name(made[1])) if made else None
        if exact is None and kind is None:
            g = self.look(c.name, f.unit)
            return [g] if g is not None else []
        top = exact or kind
        out = self.bodies(top, c.member) or next((b for k in self.ancestors(top) for b in [self.bodies(k, c.member)] if b), [])
        if exact is None:
            below, seen = list(self.derived.get(top.short, [])), set()
            while below and len(seen) < 30:
                k = below.pop()
                if k.short not in seen:
                    seen.add(k.short)
                    out = out + self.bodies(k, c.member)
                    below += self.derived.get(k.short, [])
        return out[:12]

    def told(self, name):
        """What a function without a body here says it returns. Empty when nobody says it, or two say different things."""
        if not hasattr(self, "says"):
            self.says = {}
            for u in self.units:
                for d in u.declared:
                    self.says.setdefault(d.name, set()).add(d.ret)
        rets = self.says.get(name, ())
        return next(iter(rets)) if len(rets) == 1 else ""

    def _roles(self):
        for u in self.units:
            for f in u.functions:
                if INTERRUPT.search(f.name) or any(x.text in ("__interrupt", "interrupt", "__irq", "IRAM_ATTR", "ISR") for x in f.head) or f.name == "ISR":
                    self.interrupts.add(f.name)
                self.threaded |= any(re.search(r"\b(std|boost)::j?thread\b|QThread$", v.type) for v in f.every)
                for c in f.calls:
                    if c.name in ("pthread_create", "thrd_create", "xTaskCreate", "xTaskCreateStatic", "CreateThread", "_beginthreadex", "AfxBeginThread", "std::async", "osThreadNew", "sys_thread_new", "kthread_run"):
                        self.threaded = True
                    if c.name == "signal" and len(c.args) > 1:
                        self.signals |= set(ids(c.args[1]))
                    if c.name in ("request_irq", "devm_request_irq", "attachInterrupt", "esp_intr_alloc", "gpio_isr_handler_add") and len(c.args) > 1:
                        self.interrupts |= {x for a in c.args for x in ids(a) if x in self.functions}
                for i, x in enumerate(f.t[:-2]):
                    if x.text in ("sa_handler", "sa_sigaction") and f.t[i + 1].text == "=":
                        k = i + 2 + (f.t[i + 2].text == "&")
                        self.signals.add(f.t[k].text)
        self.threaded |= any(re.search(r"\b(std|boost)::j?thread\b|QThread$", v.type) for u in self.units for c in u.classes for v in c.members)
        self.signals -= {"SIG_IGN", "SIG_DFL", "SIG_ERR", "NULL"}

    def _start(self, f):
        out = {}
        if f.name in ("main", "WinMain", "wWinMain", "wmain", "_tmain") and len(f.params) > 1:
            out[f.params[1].name] = "command line"
        if f.name == "LLVMFuzzerTestOneInput":
            out.update({p.name: "test input" for p in f.params})
        if HANDLER.search(f.short):
            for i, p in enumerate(f.params):
                if (p.ptr or re.search(r"span<|vector<|string|QByteArray", p.type)) and PACKET.match(p.name):
                    out[p.name] = "message given to a handler (assumed from its name)"
                    if i + 1 < len(f.params) and not f.params[i + 1].ptr and re.search(r"len|size|count", f.params[i + 1].name, re.I):
                        self.length_of.setdefault(id(f), set()).add(f.params[i + 1].name)
        return out

    def why(self, f, tokens):
        """Why an expression carries outside data, or None."""
        known = self.taint[id(f)]
        for i, x in enumerate(tokens):
            if x.kind != "id":
                continue
            if x.text in known and not (i and tokens[i - 1].text in (".", "->")):
                if i + 1 < len(tokens) and tokens[i + 1].text == "->" and "(field)" in known[x.text]:
                    continue
                return known[x.text]
            if i + 1 < len(tokens) and tokens[i + 1].text == "(":
                alias = f.unit.macros.get(x.text) if getattr(f, "unit", None) is not None else None       # #define GETENV _wgetenv
                if alias and alias[1] is None and "ret" in SOURCES.get(alias[2], ()):
                    return alias[2]
                if "ret" in SOURCES.get(x.text, ()) or i and tokens[i - 1].text in (".", "->") and "ret" in SOURCES.get("->" + x.text, ()):
                    return x.text
                if x.text in self.returns:
                    return self.returns[x.text]
        return None

    def _pass(self, f, args, g, mark):
        """Outside data goes in with an argument, and comes back through a reference."""
        changed = False
        for a, p in zip(args, g.params):
            why = self.why(f, a)
            if why and p.name not in self.taint[id(g)]:
                self.taint[id(g)][p.name] = why if " from " in why else f"{why} from {f.name}"
                changed = True
            elif not why and p.ref == "&" and not p.const and p.name in self.taint[id(g)] and len(a) == 1 and a[0].kind == "id" and a[0].text in f.vars and not g.limited(p.name, len(g.t)):
                mark(a[0].text, self.taint[id(g)][p.name])
        return changed

    def _round(self):
        changed = False
        for u in self.units:
            for f in u.functions:
                known = self.taint[id(f)]
                if f.cls:
                    for n, why in self.kept.get(plain_name(f.cls), {}).items():
                        if n not in f.vars and n not in known:
                            known[n] = why

                def mark(name, why):
                    nonlocal changed
                    if name and why and name not in known and name not in cmodel.TYPES:
                        known[name] = why
                        changed = True
                for i, x in enumerate(f.t[:-2]):     # std::cin >> a >> b, and file or socket >> a
                    if x.text == ">>" and f.t[i + 1].kind == "id" and f.t[i - 1].kind == "id":
                        who = f.t[i - 1].text
                        v = f.vars.get(who)
                        if who in ("std::cin", "cin", "std::wcin") or v is not None and re.search(r"(stream|QDataStream|QTextStream|CArchive)$", v.type) and "string" not in v.type:
                            k = i
                            while k + 1 < len(f.t) and f.t[k].text == ">>" and f.t[k + 1].kind == "id":
                                mark(f.t[k + 1].text, who)
                                k += 2
                for c in f.calls:
                    for pos in SOURCES.get(c.name, ()):
                        if pos != "ret" and pos < len(c.args):
                            names = ids(c.args[pos])
                            if names and not (len(c.args[pos]) > 2 and any(x.text == "->" for x in c.args[pos])):
                                mark(names[0], c.name)
                    if c.name == "sscanf" and c.args and self.why(f, c.args[0]):
                        for a in c.args[2:]:
                            for n in ids(a)[:1]:
                                mark(n, "sscanf of outside data")
                    if c.name in COPIES and len(c.args) > 1:
                        to, frm = COPIES[c.name]
                        why = self.why(f, c.args[frm])
                        if why and ids(c.args[to]) and not any(x.text in ("->", ".") for x in c.args[to]):
                            mark(ids(c.args[to])[0], why)
                    if c.name in LENGTH_RESULT:
                        self.length_of.setdefault(id(f), set()).add(f.assigned(c))
                    if c.member in PUTS and re.fullmatch(r"\w+", c.obj) and c.args:
                        why = self.why(f, c.args[-1])
                        if why and f.vars.get(c.obj) is not None:
                            mark(c.obj, why)
                    for g in self.reach(f, c):
                        if g is not f:
                            changed |= self._pass(f, c.args, g, mark)
                for v in f.every:           # Type x(value) and Type x{value}, and for (auto& x : values)
                    if v.init and v.how != "=" and v.name not in known:
                        calls = [x.text for k, x in enumerate(v.init) if x.kind == "id" and k + 1 < len(v.init) and v.init[k + 1].text == "("]
                        if all(n in CARRIES or "->" + n in CARRIES or n in SOURCES or n in self.returns for n in calls) and not re.search(r"lock|thread|stream|path", v.type):
                            mark(v.name, self.why(f, v.init))
                for name, at, right in f.assignments():
                    passes = lambda n: n in CARRIES or "->" + n in CARRIES or n in SOURCES or "->" + n in SOURCES or n in self.returns or f.unit.macros.get(n, (0, 0, ""))[2] in SOURCES
                    plain = [x for k, x in enumerate(right) if not (x.kind == "id" and k + 1 < len(right) and right[k + 1].text == "(" and not passes(x.text))]
                    if any(c.name in LENGTH_RESULT and at < c.pos < at + len(right) + 3 for c in f.calls):
                        self.length_of.setdefault(id(f), set()).add(name)
                        continue
                    calls = [x.text for k, x in enumerate(right) if x.kind == "id" and k + 1 < len(right) and right[k + 1].text == "("]
                    if all(passes(n) or n in cmodel.KEYWORDS or n in cmodel.TYPES or n.isupper() for n in calls):
                        why = self.why(f, plain)
                        if why and not (calls and calls[0] == "sizeof"):
                            mark(name, why)
                for v in f.every:           # Type x(data) runs a constructor
                    k = self.classes.get(plain_name(v.base)) if v.init and v.how in ("(", "{") else None
                    for g in self.bodies(k, k.short) if k is not None else ():
                        args = split(v.init)
                        if len(args) == len(g.params):
                            changed |= self._pass(f, args, g, mark)
                for i, x in enumerate(f.t[:-2]):
                    if x.text == "new" and f.t[i + 1].kind == "id" and f.t[i + 2].text == "(" and i + 2 in f.match:
                        k = self.classes.get(plain_name(f.t[i + 1].text))
                        args = split(f.t[i + 3:f.match[i + 2]])
                        for g in self.bodies(k, k.short) if k is not None else ():
                            if len(args) == len(g.params):
                                changed |= self._pass(f, args, g, mark)
                if f.cls:                   # what is put in a member can be read by every function of the class
                    for n, q, _ in f.inits:
                        why = self.why(f, q)
                        if why and not any(f.limited(w, len(f.t)) for w in ids(q)):
                            mark(n, why)
                    for n in [n for n in known if n not in f.vars]:
                        k = self.owner(f.cls, n)
                        if k is not None and n not in self.kept.setdefault(k.short, {}) and not f.limited(n, len(f.t)):
                            for b in [k.short] + [d.short for d in self.derived.get(k.short, [])]:
                                self.kept.setdefault(b, {})[n] = known[n]
                            changed = True
                if f.name not in self.returns:
                    for i, x in enumerate(f.t):
                        if x.text == "return" and x.kind == "id":
                            _, b = f.statement(i)
                            part = f.t[i + 1:b]
                            if part and not any(y.text in ("==", "!=", "<", ">", "&&", "||", "?") for y in part) and self.why(f, part) and \
                                    not any(y.text == "(" for y in part):
                                self.returns[f.name] = self.why(f, part)
                                changed = True
                                break
        return changed

    def message_value(self, f, tokens):
        """Is this expression a value read out of outside data, such as buf[3] or a field, and not only a pointer to it?"""
        known = self.taint[id(f)]
        for i, x in enumerate(tokens):
            if x.kind != "id" or x.text not in known or i and tokens[i - 1].text in (".", "->"):
                continue
            v = f.vars.get(x.text)
            follow = tokens[i + 1].text if i + 1 < len(tokens) else ""
            if v is not None and follow == "." and i + 2 < len(tokens) and tokens[i + 2].text in ("size", "length", "empty", "begin", "end", "data", "c_str"):
                continue
            if v is not None and follow != "[" and re.search(r"string|vector|span|QByteArray|array<", v.type):
                continue            # the whole text, not a number out of it
            if v is None or not v.ptr and not v.array or i + 1 < len(tokens) and tokens[i + 1].text in ("[", "->") or i and tokens[i - 1].text == "*":
                if x.text in self.length_of.get(id(f), ()):
                    continue        # a received length is limited by the read that made it
                return x.text
        return None


@functools.lru_cache(maxsize=None)
def plain_name(name):
    return re.sub(r"<.*", "", name or "").rsplit("::", 1)[-1]
