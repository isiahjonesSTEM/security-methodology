"""Follow outside data through a C project: which variables, parameters and results carry it."""
import re

import cmodel
import sizes
from cmodel import ids, text

# function -> positions of the arguments it fills with outside data ("ret" = its result)
SOURCES = {"->recv": (1,), "->read": (1,), "read": (1,), "pread": (1,), "recv": (1,), "recvfrom": (1,), "recvmsg": (1,), "fread": (0,), "fgets": (0,), "gets": (0, "ret"), "getline": (0,), "getdelim": (0,), "getenv": ("ret",),
           "secure_getenv": ("ret",), "getchar": ("ret",), "fgetc": ("ret",), "getc": ("ret",), "getopt": (), "mq_receive": (1,), "msgrcv": (1,), "SSL_read": (1,), "SSL_read_ex": (1,), "BIO_read": (1,), "mbedtls_ssl_read": (1,),
           "wolfSSL_read": (1,), "gnutls_record_recv": (1,), "copy_from_user": (0,), "__copy_from_user": (0,), "get_user": (0,), "strncpy_from_user": (0,), "readlink": (1,), "readline": ("ret",), "ReadFile": (1,), "WSARecv": (1,), "InternetReadFile": (1,),
           "HAL_UART_Receive": (1,), "HAL_UART_Receive_IT": (1,), "HAL_UART_Receive_DMA": (1,), "HAL_SPI_Receive": (1,), "HAL_I2C_Master_Receive": (2,), "HAL_CAN_GetRxMessage": (3,), "lwip_recv": (1,), "netconn_recv": (1,),
           "pbuf_copy_partial": (1,), "libusb_bulk_transfer": (3,), "libusb_control_transfer": (5,), "XBee_receive": (0,), "PyBytes_AsStringAndSize": (1, 2), "GetStringUTFChars": ("ret",), "fscanf": range(2, 12), "scanf": range(1, 12), "sscanf": ()}
LENGTH_RESULT = {"->recv", "->read", "read", "pread", "recv", "recvfrom", "fread", "SSL_read", "BIO_read", "mbedtls_ssl_read", "wolfSSL_read", "readlink", "gnutls_record_recv"}
CARRIES = {"ntohs", "ntohl", "htons", "htonl", "be16toh", "be32toh", "le16toh", "le32toh", "atoi", "atol", "atoll", "atof", "strtol", "strtoul", "strtoll", "strtoull", "strtod", "strdup", "strndup", "strchr", "strrchr", "strstr", "strtok", "strtok_r",
           "MODBUS_GET_INT16_FROM_INT8", "PP_NTOHS", "PP_NTOHL", "lwip_ntohs", "lwip_ntohl", "lwip_htons", "lwip_htonl", "__bswap_16", "__bswap_32", "bswap_16", "bswap_32"}
COPIES = {"memcpy": (0, 1), "memmove": (0, 1), "strcpy": (0, 1), "strncpy": (0, 1), "strcat": (0, 1), "strncat": (0, 1), "bcopy": (1, 0), "stpcpy": (0, 1), "strlcpy": (0, 1), "strlcat": (0, 1), "MEMCPY": (0, 1), "SMEMCPY": (0, 1)}
PACKET = re.compile(r"^(buf|buffer|pkt|packet|frame|msg|message|payload|req|request|pdu|adu|rx_?buf|rx_?data|inbuf|telegram|apdu|asdu|wire|input)$", re.I)
HANDLER = re.compile(r"(parse|decode|handle|process|dissect|on_?(recv|receive|message|data|packet)|recv|receive|input|_rx|rx_|unpack|deserial)", re.I)
INTERRUPT = re.compile(r"(_IRQHandler$|_Handler$|^ISR$|_ISR$|_isr$|^isr_|^USER_ISR)")


class Project:
    def __init__(self, units):
        self.units = units
        self.macros = {n for u in units for n in u.macros}
        for u in units:
            u.known_macros = self.macros
        self.functions = {}
        for u in units:
            for f in u.functions:
                self.functions.setdefault(f.name, []).append(f)
        self.taint = {}             # id(function) -> {variable: why}
        self.returns = {}           # function name -> why its result is outside data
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
        for u in self.units:
            for f in u.functions:
                for c in f.calls:
                    g = self.look(c.name, u)
                    if g and g is not f:
                        for a, p in zip(c.args, g.params):
                            if p.ptr:
                                r = sizes.room(a[0].text, c.pos, f, u, self) if len(a) == 1 and a[0].kind == "id" else None
                                seen.setdefault((id(g), p.name), set()).add(r)
        self.rooms = {k: next(iter(v)) for k, v in seen.items() if len(v) == 1 and None not in v}

    def look(self, name, unit):
        """The function a call reaches: the one in the same file first."""
        fs = self.functions.get(name, [])
        return next((f for f in fs if f.unit is unit), fs[0] if len(fs) == 1 else None)

    def _roles(self):
        for u in self.units:
            for f in u.functions:
                if INTERRUPT.search(f.name) or any(x.text in ("__interrupt", "interrupt", "__irq", "IRAM_ATTR", "ISR") for x in f.head) or f.name == "ISR":
                    self.interrupts.add(f.name)
                for c in f.calls:
                    if c.name in ("pthread_create", "thrd_create", "xTaskCreate", "xTaskCreateStatic", "CreateThread", "_beginthreadex", "osThreadNew", "sys_thread_new", "kthread_run"):
                        self.threaded = True
                    if c.name == "signal" and len(c.args) > 1:
                        self.signals |= set(ids(c.args[1]))
                    if c.name in ("request_irq", "devm_request_irq", "attachInterrupt", "esp_intr_alloc", "gpio_isr_handler_add") and len(c.args) > 1:
                        self.interrupts |= {x for a in c.args for x in ids(a) if x in self.functions}
                for i, x in enumerate(f.t[:-2]):
                    if x.text in ("sa_handler", "sa_sigaction") and f.t[i + 1].text == "=":
                        k = i + 2 + (f.t[i + 2].text == "&")
                        self.signals.add(f.t[k].text)
        self.signals -= {"SIG_IGN", "SIG_DFL", "SIG_ERR", "NULL"}

    def _start(self, f):
        out = {}
        if f.name in ("main", "wmain", "_tmain") and len(f.params) > 1:
            out[f.params[1].name] = "command line"
        if f.name == "LLVMFuzzerTestOneInput":
            out.update({p.name: "test input" for p in f.params})
        if HANDLER.search(f.name):
            for i, p in enumerate(f.params):
                if p.ptr and PACKET.match(p.name) and "const" not in p.name:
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
                if "ret" in SOURCES.get(x.text, ()):
                    return x.text
                if x.text in self.returns:
                    return self.returns[x.text]
        return None

    def _round(self):
        changed = False
        for u in self.units:
            for f in u.functions:
                known = self.taint[id(f)]

                def mark(name, why):
                    nonlocal changed
                    if name and name not in known and name not in cmodel.TYPES:
                        known[name] = why
                        changed = True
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
                    g = self.look(c.name, u)
                    if g and g is not f:
                        for a, p in zip(c.args, g.params):
                            why = self.why(f, a)
                            if why and p.name not in self.taint[id(g)]:
                                self.taint[id(g)][p.name] = why if " from " in why else f"{why} from {f.name}"
                                changed = True
                for name, at, right in f.assignments():
                    plain = [x for k, x in enumerate(right) if not (x.kind == "id" and k + 1 < len(right) and right[k + 1].text == "(" and x.text not in CARRIES and x.text not in SOURCES and x.text not in self.returns)]
                    if any(c.name in LENGTH_RESULT and at < c.pos < at + len(right) + 3 for c in f.calls):
                        self.length_of.setdefault(id(f), set()).add(name)
                        continue
                    calls = [x.text for k, x in enumerate(right) if x.kind == "id" and k + 1 < len(right) and right[k + 1].text == "("]
                    if all(n in CARRIES or n in SOURCES or n in self.returns or n in cmodel.KEYWORDS or n in cmodel.TYPES or n.isupper() for n in calls):
                        why = self.why(f, plain)
                        if why and not (calls and calls[0] == "sizeof"):
                            mark(name, why)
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
            if v is None or not v.ptr and not v.array or i + 1 < len(tokens) and tokens[i + 1].text in ("[", "->") or i and tokens[i - 1].text == "*":
                if x.text in self.length_of.get(id(f), ()):
                    continue        # a received length is limited by the read that made it
                return x.text
        return None


def argument_text(call, n):
    return text(call.args[n]) if n < len(call.args) else ""
