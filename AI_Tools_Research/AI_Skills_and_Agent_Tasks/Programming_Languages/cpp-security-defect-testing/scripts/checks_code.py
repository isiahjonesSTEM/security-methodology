"""Checks on the code itself: memory, integers, format strings, errors, logic, resources and undefined behavior."""
import re

import sizes
from cmodel import RELATIONAL, ids, split, text
from flow import LENGTH_RESULT, SOURCES

ALLOC = {"malloc": 0, "calloc": 1, "realloc": 1, "xmalloc": 0, "kmalloc": 0, "kzalloc": 0, "vmalloc": 0, "pvPortMalloc": 0, "mem_malloc": 0, "aligned_alloc": 1, "reallocarray": 2, "strdup": None, "strndup": None, "valloc": 0, "mbedtls_calloc": 1}
QUIET = {"memset", "memcpy", "memmove", "strcpy", "strcat", "strncpy", "strncat", "sprintf", "snprintf", "printf", "puts", "fprintf", "strlen", "strcmp", "strncmp", "memcmp", "strchr", "strstr", "fgets", "fread", "wcscpy", "wcslen", "wprintf", "atoi", "sizeof", "fputs", "assert"}
FREE = {"free", "kfree", "vfree", "vPortFree", "mem_free", "mbedtls_free"}
COPY = {"memcpy": 2, "memmove": 2, "strncpy": 2, "bcopy": 2, "MEMCPY": 2, "SMEMCPY": 2, "memccpy": 3, "wmemcpy": 2, "stpncpy": 2, "memset": 2}
STRINGS = {"strlen": 0, "strcpy": 1, "strcat": 1, "strchr": 0, "strstr": 0, "strtok": 0, "strcmp": None, "strtol": 0, "strtoul": 0, "atoi": 0, "sscanf": 0, "strdup": 0, "puts": 0, "strrchr": 0}
FORMATS = {"printf": 0, "fprintf": 1, "sprintf": 1, "snprintf": 2, "dprintf": 1, "vprintf": 0, "vfprintf": 1, "vsprintf": 1, "vsnprintf": 2, "syslog": 1, "vsyslog": 1, "err": 1, "errx": 1, "warn": 0, "warnx": 0, "printk": 0, "asprintf": 1,
           "ESP_LOGI": 1, "ESP_LOGE": 1, "wprintf": 0, "swprintf": 2}
LOGGERS = {"syslog", "vsyslog", "err", "errx", "warn", "warnx", "printk"}
CAN_FAIL = {"fread", "read", "write", "pwrite", "ftruncate", "truncate", "chdir", "chown", "fchown", "chmod", "fchmod", "rename", "fwrite", "lseek", "fseek", "pipe", "dup2", "fsync", "scanf", "fscanf", "sscanf", "system", "symlink", "nice", "setrlimit",
            "HAL_FLASH_Program", "HAL_FLASH_Unlock", "HAL_UART_Transmit", "HAL_UART_Receive", "HAL_SPI_Transmit", "HAL_I2C_Master_Transmit", "xQueueSend", "xSemaphoreTake", "tcsetattr", "ioctl", "fcntl", "setsockopt", "bind", "listen", "sigaction", "mlock", "fgets", "fgetws", "remove", "fputs", "fputc", "fputws"}
RETURNS_POINTER = {"fopen", "fdopen", "freopen", "popen", "opendir", "getenv", "strchr", "strrchr", "strstr", "strtok", "localtime", "gmtime", "gethostbyname", "getpwnam", "getpwuid", "dlopen", "dlsym", "tmpfile", "fgets", "strpbrk", "memchr", "bsearch",
                   "SSL_new", "SSL_CTX_new", "BIO_new", "EVP_CIPHER_CTX_new", "EVP_MD_CTX_new", "cJSON_Parse", "cJSON_GetObjectItem", "ioremap", "xQueueCreate", "xSemaphoreCreateMutex", "readdir"}
CTYPE = {"isalpha", "isdigit", "isalnum", "isspace", "isupper", "islower", "isprint", "ispunct", "isxdigit", "iscntrl", "isgraph", "toupper", "tolower"}
NUMBERS = {"atoi", "atol", "atoll", "atof"}


def gives_away(tokens, name):
    """True when `return tokens` hands the pointer itself to the caller, not a value read through it."""
    if "(" in [x.text for x in tokens]:
        return False
    return any(x.text == name and not (n + 1 < len(tokens) and tokens[n + 1].text in ("[", "->")) and not (n and tokens[n - 1].text in ("*", "!")) for n, x in enumerate(tokens))


def literal(tokens):
    return bool(tokens) and all(x.kind in ("str",) or x.text in ("(", ")") or x.kind == "id" and x.text.startswith("PRI") for x in tokens) and any(x.kind == "str" for x in tokens)


def macro(name, unit):
    return name.isupper() or name in unit.known_macros or bool(re.match(r"config[A-Z]|CONFIG_", name))


def constant(tokens, unit):
    """A number, sizeof or upper-case macro expression."""
    if len(tokens) > 2 and tokens[0].text.isupper() and tokens[1].text == "(" and tokens[-1].text == ")":
        return True
    names = ids(tokens)
    return bool(tokens) and not any(x.text == "(" and i and tokens[i - 1].kind == "id" and tokens[i - 1].text not in ("sizeof",) and not tokens[i - 1].text.isupper() for i, x in enumerate(tokens)) and \
        (all(macro(n, unit) for n in names) or any(x.text == "sizeof" for x in tokens) and not re.search(r"\)\s*[*+]\s*[a-z]|[a-z]\w*\s*[*+]\s*sizeof", text(tokens)))


def fixed_array(f, u, tokens):
    """The array variable if the expression is a plain local or global array."""
    if len(tokens) == 1 and tokens[0].kind == "id":
        v = f.vars.get(tokens[0].text) or u.globals.get(tokens[0].text)
        if v and v.array:
            return v
    return None


def pieces(fmt):
    """Conversions in a format string: [(whole, width, precision, letter)] with the number of values used."""
    out = []
    for m in re.finditer(r"%(%|[-+ #0']*(\*|\d+)?(?:\.(\*|\d*))?(hh|h|ll|l|L|q|j|z|t|I64|I32)?([a-zA-Z\[]))", fmt):
        if m[1] != "%":
            out.append((m[0], m[2], m[3], m[5]))
    return out


def string_of(tokens):
    return "".join(re.sub(r'^[uUL8]*"|"$', "", x.text) for x in tokens if x.kind == "str")


def run(r, u, project):
    macros(r, u)
    for f in u.functions:
        for part in (memory, fixed_sizes, values, lifetime, integers, formats, errors, logic, resources, undefined):
            part(r, u, f, project)


def memory(r, u, f, project):
    t = f.t
    outside = lambda tokens: project.why(f, tokens)
    words = lambda x: literal(x) or len(x) == 1 and u.macros.get(x[0].text, (0, 0, ""))[2].startswith('"')
    for c in f.calls:
        a, n = c.args, c.name
        hit = lambda rule, note="", names=(): r.hit(rule, c.line, f, note, names)
        if n in ("gets", "_getws"):
            hit("C-MEM-01")
        if n in ("strcpy", "stpcpy", "wcscpy", "lstrcpy", "_tcscpy", "lstrcpyA", "StrCpy") and len(a) == 2 and not words(a[1]):
            if not measured(f, a[1], c.pos) and not sized_for(f, u, a[0], a[1], c.pos):
                hit("C-MEM-02", f"source: {outside(a[1])}" if outside(a[1]) else "", ids(a[0]))
        if n in ("strcat", "wcscat", "lstrcat", "_tcscat") and len(a) == 2 and not (literal(a[1]) and not in_loop(f, c.pos)):
            if not measured(f, a[1], c.pos):
                hit("C-MEM-03", "", ids(a[0]))
        if n in ("sprintf", "vsprintf", "wsprintf", "wsprintfA") and len(a) > 1:
            if n.startswith("v") or any(p[3] in "sS[" and not p[2] for p in pieces(string_of(a[1]))) and any(not literal(x) for x in a[2:]):
                hit("C-MEM-04", "", ids(a[0]))
        if n in ("scanf", "fscanf", "sscanf", "vscanf", "wscanf"):
            fmt = string_of(a[0 if n in ("scanf", "wscanf") else 1]) if len(a) > (n not in ("scanf", "wscanf")) else ""
            if any(p[3] in "s[" and not p[1] and "m" not in p[0] for p in pieces(fmt.replace("%*", "%0"))) and "%" in fmt and not all("%*" in x for x in re.findall(r"%\*?\d*[s\[]", fmt)):
                if re.search(r"%(?!\*)(?:l?)[s\[]", fmt):
                    hit("C-MEM-05")
        if n in COPY and n != "memset" and len(a) > COPY[n]:
            size, to = a[COPY[n]], a[1] if n == "bcopy" else a[0]
            frm = a[0] if n == "bcopy" else a[1]
            if n == "strncpy":
                v = fixed_array(f, u, to)
                if v and (text(size) in (f"sizeof({v.name})", f"sizeof {v.name}") or text(size) == text(v.array[0])) and not terminated(f, v.name, c.end) and not literal(frm):
                    hit("C-MEM-08", "", [v.name])
            m = re.match(r"^sizeof\(?\*?(\w+)\)?$", text(size))
            src = ids(frm)[-1:] if frm else []
            if m and src == [m[1]] and ids(to) != [m[1]]:
                dst, s = fixed_array(f, u, to), f.vars.get(m[1])
                if s and s.array and dst and text(dst.array[0]) != text(s.array[0]) and smaller(dst.array[0], s.array[0]):
                    hit("C-MEM-28", "", [dst.name])
            names = [x for x in ids(size) if not macro(x, u)]
            simple = names and not any(x.text == "sizeof" for x in size)
            if simple or names and any(x.text == "*" for x in size) and any(x.text == "sizeof" for x in size):
                for name in names:
                    v = f.vars.get(name)
                    if v and v.ptr and not any(x.text in ("->", "[") for x in size):
                        continue
                    value = project.message_value(f, size)
                    if f.limited(name, c.pos) or f.limited_text(size, c.pos) or sized_for(f, u, to, size, c.pos):
                        break
                    if value:
                        r.hit("C-NET-06", c.line, f, f"length from {project.taint[id(f)][value]}", names)
                    elif fixed_array(f, u, to) or v and v.param:
                        if fixed_array(f, u, to) and name not in project.length_of.get(id(f), ()):
                            r.hit("C-MEM-06", c.line, f, f"{name} is not compared with the size of {text(to)}", names)
                    break
                else:
                    pass
        if n == "strncat" and len(a) == 3 and re.match(r"^sizeof", text(a[2])) and "strlen" not in text(a[2]) and "-" not in text(a[2]):
            hit("C-MEM-07", "", ids(a[0]))
        if n in COPY and len(a) > COPY[n] and re.match(r"^sizeof\(?\w+\)?$", text(a[COPY[n]])):
            name = re.sub(r"^sizeof\(?|\)$", "", text(a[COPY[n]]))
            v = f.vars.get(name) or u.globals.get(name)
            if v and v.ptr and not v.array and any(name in ids(x) for x in a[:2]) and not any(x.text == "&" for y in a[:2] for x in y):
                hit("C-MEM-09", "", [name])
        if n in ("alloca", "_alloca", "__builtin_alloca") and a and not constant(a[0], u):
            hit("C-MEM-10", "", ids(a[0]))
        if n == "memset" and len(a) == 3 and text(a[2]) == "0" and text(a[1]) != "0":
            hit("C-MEM-22", "", ids(a[0]))
        if n in ALLOC and a:
            size = a[ALLOC[n]] if ALLOC[n] is not None and ALLOC[n] < len(a) else []
            s = text(size)
            if re.fullmatch(r"strlen\([^()]*\)", s) and n in ("malloc", "xmalloc", "pvPortMalloc", "kmalloc", "mem_malloc"):
                hit("C-MEM-17", "", ids(size))
            if n not in ("calloc", "mbedtls_calloc", "reallocarray") and any(x.text == "*" for x in size):
                for name in ids(size):
                    if re.search(rf"sizeof\(?(struct|union|enum) {re.escape(name)}\b", s):
                        continue
                    v = f.vars.get(name)
                    if not macro(name, u) and not (v and v.ptr) and not f.limited(name, c.pos) and not re.search(rf"sizeof\(?\*?{re.escape(name)}\)?$", s) and \
                            f"sizeof(*{name})" not in s and f"sizeof({name})" not in s and f"sizeof*{name}" not in s:
                        hit("C-MEM-18", f"{name} from {outside(size)}" if outside(size) else "", [name])
                        break
            who = f.assigned(c)
            v = f.vars.get(who) if who else None
            m = re.search(r"sizeof\(?(\w+)\)?", s)
            if v and v.ptr == 1 and (m and m[1] == who or re.search(rf"sizeof\((?:struct )?{re.escape(re.sub(r'^(const |struct |static )+', '', v.type))}\*\)", s)):
                hit("C-MEM-19", "", [who])
            value = project.message_value(f, size)
            w = f.vars.get(value)
            if value and not f.limited(value, c.pos) and not f.limited_text(size, c.pos) and not (w and 0 < w.bits <= 16) and value not in project.length_of.get(id(f), ()):
                r.hit("C-RES-03", c.line, f, f"size from {project.taint[id(f)][value]}", [value])
        if n in STRINGS and STRINGS[n] is not None and len(a) > STRINGS[n]:
            for name in ids(a[STRINGS[n]])[:1]:
                for s in f.calls:
                    if s.name in LENGTH_RESULT and s.end < c.pos and s.args and len(s.args) > 1 and ids(s.args[SOURCES[s.name][0]])[:1] == [name] and not terminated(f, name, s.end, c.pos) and \
                            not re.search(r"-1$", text(s.args[2])) and not zeroed(f, name, s.pos):
                        hit("C-MEM-26", f"filled by {s.name}", [name])
                        break
    for v in f.vars.values():
        if v.array and v.array[0] and not constant(v.array[0], u) and not v.param and ids(v.array[0]) and "static" not in v.type:
            names = [x for x in ids(v.array[0]) if x in f.vars and not re.search(r"\bconst(expr)?\b", f.vars[x].type)]
            if names:
                r.hit("C-MEM-10", v.line, f, f"length {text(v.array[0])}" + (", limited before use" if all(f.limited(x, v.pos) for x in names) else ""), names)
    for i, x in enumerate(t):       # indexes
        if x.text == "[" and x.kind == "op" and i in f.match and i and t[i - 1].kind == "id":
            inner, name = t[i + 1:f.match[i]], t[i - 1].text
            v = f.vars.get(name) or u.globals.get(name)
            if not inner or v and v.pos == i - 1 and v.line == x.line and name in f.vars:
                continue
            value = project.message_value(f, inner)
            if value and not (f.vars.get(value) and f.vars[value].bits == 8 and v and v.array and text(v.array[0]) in ("256", "0x100", "UCHAR_MAX+1")) and \
                    not f.limited(value, i) and not f.limited_text(inner, i) and not any(y.text in ("%", "&") for y in inner) and name not in project.taint[id(f)] and value != name:
                r.hit("C-MEM-20", x.line, f, f"index from {project.taint[id(f)][value]}", [value, name])
            if v and v.array and i + 1 < len(t):        # buf[n] = 0 after reading sizeof buf bytes
                j = f.match[i]
                if j + 2 < len(t) and t[j + 1].text == "=" and t[j + 2].text in ("0", "'\\0'", "'\\x00'") and len(inner) == 1 and inner[0].kind == "id":
                    for s in f.calls:
                        if s.name in LENGTH_RESULT and s.end < i and f.assigned(s) == inner[0].text and len(s.args) > 2 and text(s.args[2 if s.name != "fread" else 2]) in (f"sizeof({name})", f"sizeof {name}", text(v.array[0])) and \
                                ids(s.args[SOURCES[s.name][0]])[:1] == [name]:
                            r.hit("C-MEM-25", x.line, f, f"{s.name} can return {text(s.args[2])}", [name])
    for k, a, b, word in f.conds:       # off by one
        if word == "for":
            parts = split(t[a:b], ";")
            m = re.fullmatch(r"(\w+)<=(\w+|sizeof\(?\w+\)?|sizeof\(?\w+\)?/sizeof\(?.*)", text(parts[1])) if len(parts) == 3 else None
            if m:
                _, end = body(f, b)
                for j in range(b, end):
                    if t[j].text == "[" and j in f.match and text(t[j + 1:f.match[j]]) == m[1]:
                        v = f.vars.get(t[j - 1].text) or u.globals.get(t[j - 1].text)
                        if v and v.array and v.array[0] and (text(v.array[0]) == m[2] or m[2].startswith("sizeof") and v.name in m[2]):
                            r.hit("C-MEM-21", t[a].line, f, f"{v.name} has {text(v.array[0])} elements", [v.name], end_line=t[j].line)
                            break
    for i, x in enumerate(t):       # pointer moved by sizeof
        if x.text in ("+", "+=") and i and t[i - 1].kind == "id" and i + 1 < len(t) and t[i + 1].text == "sizeof":
            v = f.vars.get(t[i - 1].text)
            before = t[i - 2].text if i > 1 else ""
            if v and v.ptr == 1 and not v.array and v.bits != 8 and not re.search(r"\b(void|char|uint8_t|int8_t|u8|u8_t|BYTE|byte|u_char)\b", v.type) and before not in (")", ".", "->", "*"):
                r.hit("C-MEM-27", x.line, f, "", [v.name])
        if x.text == "return" and x.kind == "id" and i + 2 < len(t):
            k = i + 1 + (t[i + 1].text == "&")
            v = f.vars.get(t[k].text)
            if v and not v.param and "static" not in v.type and not any("static" in u.macros.get(w, (0, 0, ""))[2] or re.search("STATIC|STORAGE", w) for w in v.words) and t[k + 1].text == ";" and (v.array if k == i + 1 else True) and "extern" not in v.type:
                r.hit("C-MEM-11", x.line, f, "", [v.name])
    for c in f.calls:       # snprintf result used as a position
        if c.name in ("snprintf", "vsnprintf"):
            a, b = f.statement(c.pos)
            s = text(t[a:c.pos])
            m = re.search(r"(\w+)\s*(\+?=)$", s)
            if m and not f.tested(m[1], c.end + 1):
                late = [y for y in f.calls if y.pos > c.end and any(m[1] in ids(z) for z in y.args)]
                late = [y for y in late if y.name in ("memcpy", "write", "send", "fwrite", "memset", "snprintf", "sendto")]
                used = any(t[j].text == "[" and j in f.match and m[1] in ids(t[j + 1:f.match[j]]) for j in range(c.end, len(t))) or late or m[2] == "+=" and in_loop(f, c.pos)
                if used:
                    r.hit("C-MEM-24", c.line, f, "", [m[1]])
    if f.params:                    # fields read before the length is looked at
        for p in f.params:
            if p.name in project.taint[id(f)] and p.ptr and project.taint[id(f)][p.name].endswith("(assumed from its name)") and not any(q.ptr and re.search(r"end|limit|last|max", q.name, re.I) for q in f.params):
                lengths = [q.name for q in f.params if re.search(r"len|size|count|^n$", q.name, re.I) and not q.ptr]
                for i, x in enumerate(t):
                    if x.text == p.name and i + 1 < len(t) and t[i + 1].text == "[":
                        if not lengths:
                            r.hit("C-MEM-30", x.line, f, "the function is not told how long the message is", [p.name])
                        elif not any(f.limited(n, i, upper=False) for n in lengths) and not any(a <= i < b and any(n in ids(t[a:b]) for n in lengths) for _, a, b, _ in f.conds):
                            r.hit("C-MEM-30", x.line, f, f"{lengths[0]} is not checked before this", [p.name, lengths[0]])
                        break


def fixed_sizes(r, u, f, project):
    """Copies, indexes and loops whose sizes are fixed in the source."""
    t = f.t
    room = lambda tokens, pos: sizes.room(tokens[0].text, pos, f, u, project) if len(tokens) == 1 and tokens[0].kind == "id" else \
        sizes.held(tokens[0].text, pos, f, u) if [x.text for x in tokens[1:]] == [".", "data", "(", ")"] else None
    unit_of = lambda name: next((sizes.width(v.type, max(0, v.ptr - (0 if v.array else 1))) for v in [f.vars.get(name) or u.globals.get(name)] if v), None)

    def write(line, to, need, pos, what):
        have = room(to, pos)
        if have and (have[0] is not None or have[1] < 0) and need is not None:
            if have[1] < 0:
                r.hit("C-MEM-31", line, f, f"{what} starts {-have[1]} bytes before the buffer", ids(to))
            elif need > have[0]:
                r.hit("C-MEM-31", line, f, f"{what} writes {need} bytes into {max(0, have[0])}", ids(to))
            elif what in ("strcpy", "wcscpy", "stpcpy"):
                r.fits.add(line)

    def read(line, frm, need, pos, what):
        have = room(frm, pos)
        if have and (have[0] is not None or have[1] < 0) and need is not None:
            if have[1] < 0:
                r.hit("C-MEM-35", line, f, f"{what} starts {-have[1]} bytes before the buffer", ids(frm))
            elif need > have[0]:
                r.hit("C-MEM-35", line, f, f"{what} reads {need} bytes of {max(0, have[0])}", ids(frm))
    for c in f.calls:
        a, n = c.args, c.name
        wide = 4 if n.startswith("w") else 1

        def count(tokens):
            m = re.fullmatch(r"\(?(?:strlen|wcslen)\((\w+)\)(\+1)?\)?(?:\*(sizeof\(\w+\)))?", text(tokens))
            if m:
                k = sizes.text_length(m[1], c.pos, f, u, project)
                return (k + (1 if m[2] else 0)) * (4 if m[3] and "wchar" in m[3] else 1) if k is not None else None
            return sizes.number(tokens, f, u)
        if n in ("memcpy", "memmove", "MEMCPY") and len(a) > 2:
            m = re.fullmatch(r"(\w+)(\.|->)(\w+)", text(a[0]))
            if m and text(a[2]) in (f"sizeof({m[1]})", f"sizeof(*{m[1]})", f"sizeof {m[1]}", f"sizeof*{m[1]}"):
                r.hit("C-MEM-31", c.line, f, f"the size is that of all of {m[1]}, not of {m[3]}", [m[1]])
        if n in ("memcpy", "memmove", "wmemcpy", "wmemmove", "MEMCPY") and len(a) > 2:
            need = count(a[2])
            need = need * wide if need is not None else None
            write(c.line, a[0], need, c.pos, n)
            read(c.line, a[1], need, c.pos, n)
        elif n in ("memset", "wmemset") and len(a) > 2:
            need = count(a[2])
            write(c.line, a[0], need * wide if need is not None else None, c.pos, n)
        elif n in ("strncpy", "wcsncpy", "strncat", "wcsncat") and len(a) > 2:
            need = count(a[2])
            long = sizes.text_length(a[1][0].text, c.pos, f, u, project) if len(a[1]) == 1 and a[1][0].kind == "id" else None
            if need is not None and "ncat" in n:
                need = min(need, long if long is not None else need) + 1
            write(c.line, a[0], need * wide if need is not None else None, c.pos, n)
            read(c.line, a[1], 0, c.pos, n)
        elif n in ("strcpy", "wcscpy", "strcat", "wcscat", "stpcpy") and len(a) > 1 and len(a[1]) == 1:
            read(c.line, a[1], 0, c.pos, n)
            said = u.expand(a[1])
            k = sizes.length(said[0].text) if len(said) == 1 and said[0].kind == "str" else sizes.text_length(a[1][0].text, c.pos, f, u, project)
            write(c.line, a[0], (k + 1) * wide if k is not None else None, c.pos, n)
        elif n in ("snprintf", "swprintf", "vsnprintf", "fgets", "fgetws") and len(a) > 1:
            need = count(a[1])
            write(c.line, a[0], need * (4 if n in ("swprintf", "fgetws") else 1) if need is not None else None, c.pos, n)
        elif n in ("read", "recv", "pread", "recvfrom") and len(a) > 2:
            write(c.line, a[1], count(a[2]), c.pos, n)
        elif n in FREE and a and len(a[0]) == 1:
            have = room(a[0], c.pos)
            v = f.vars.get(a[0][0].text)
            if have and have[2] in ("stack", "static", "literal") and v and v.ptr and not (v.name in [w for w, _, _ in f.assignments()] and sizes.owned(v.name, c.pos, f, u, project)):
                r.hit("C-MEM-14", c.line, f, f"it points to {have[2]} memory", ids(a[0]))
            moved = next((i for i in range(c.pos) if t[i].text == a[0][0].text and (t[i + 1].text in ("++", "+=") or i and t[i - 1].text == "++") and not (i and t[i - 1].text in (".", "->"))), None) if v and v.ptr and not v.param else None
            if moved and any(f.assigned(d) == v.name and d.name in ALLOC and d.pos < moved for d in f.calls) and not any(who == v.name and at > moved and at < c.pos for who, at, _ in f.assignments(v.name)):
                r.hit("C-MEM-14", c.line, f, f"the pointer was moved on line {t[moved].line}", [v.name])
    for i in range(1, len(t) - 1):              # fixed index
        if t[i].text == "[" and i in f.match and t[i - 1].kind == "id" and not (i > 1 and t[i - 2].text in (".", "->")):
            name = t[i - 1].text
            v = f.vars.get(name)
            if v and v.pos == i - 1 or name not in f.vars and name not in u.globals:
                continue
            k, size, have = sizes.number(t[i + 1:f.match[i]], f, u), unit_of(name), room([t[i - 1]], i)
            if k is not None and size and have and have[0] is not None and (k < 0 and -k * size > have[1] or (k + 1) * size > have[0]) and t[i - 2].text not in ("&", "sizeof") and "[" not in t[min(f.match[i] + 1, len(t) - 1)].text and not (t[i - 2].kind == "id" and t[i - 2].text not in ("return", "else", "case")):
                late = f.match[i] + 1 < len(t) and t[f.match[i] + 1].text in ("=", "+=", "-=", "|=", "++")
                r.hit("C-MEM-31" if late else "C-MEM-35", t[i].line, f, f"element {k} of {max(0, have[0]) // size}", [name])
    for k, a, b, word in f.conds:               # loop with a fixed count
        parts = split(t[a:b], ";") if word == "for" else []
        m = re.fullmatch(r"(\w+)(<=?)(.+)", text(parts[1])) if len(parts) == 3 else None
        if m:
            at = next((i for i, x in enumerate(parts[1]) if x.text in ("<", "<=")), 0)
            top_ = sizes.number(parts[1][at + 1:], f, u)
            if top_ is None:
                got = re.fullmatch(r"(\w+)", text(parts[1][at + 1:]))
                before = sizes.assigned_before(f, got[1], a) if got else None
                if before:
                    top_ = sizes.number(before[1], f, u)
                    inner = re.fullmatch(r"(?:strlen|wcslen)\((\w+)\)", text(before[1]))
                    if inner:
                        top_ = sizes.text_length(inner[1], before[0], f, u, project)
            if top_ is None:
                continue
            last = top_ - (m[2] == "<")
            start, end = f.after(b)
            for i in range(start, min(end, len(t) - 1)):
                if t[i].text == "[" and i in f.match and text(t[i + 1:f.match[i]]) == m[1] and t[i - 1].kind == "id" and t[i - 2].text not in (".", "->"):
                    size, have = unit_of(t[i - 1].text), room([t[i - 1]], i)
                    if size and have and have[0] is not None and ((last + 1) * size > have[0] or have[1] < 0) and not any(m[1] in ids(t[x:y]) and start < x < end for _, x, y, _ in f.conds):
                        late = t[f.match[i] + 1].text == "="
                        r.hit("C-MEM-31" if late else "C-MEM-35", t[i].line, f, f"the loop reaches element {last}; the buffer " + (f"starts {-have[1]} bytes later" if have[1] < 0 else f"has {max(0, have[0]) // size}"), [t[i - 1].text])
    for name, at, right in f.assignments():     # a pointer placed outside its buffer is reported where it is used
        pass


def values(r, u, f, project):
    """Variables read before they have a value, pointers known to be NULL, and arithmetic on outside values."""
    t = f.t
    known = project.taint[id(f)]
    for v in f.vars.values():
        if v.param or v.init or v.array or "static" in v.type or "extern" in v.type or "(*)" in v.type or v.pos < 0 or re.search(r"\bstruct\b|\bunion\b|va_list", v.type) and not v.ptr:
            continue
        simple = sizes.width(v.type, v.ptr) is not None
        for i in range(v.pos + 1, len(t) - 1):
            if t[i].text != v.name or t[i - 1].text in (".", "->") or t[i].kind != "id":
                continue
            before, after = t[i - 1].text, t[i + 1].text
            if before == ">>" or before == "," and t[i - 2].text == ">>":
                break               # a stream puts a value there
            if after in ("=",) or before == "&" or before in ("sizeof",) or t[i - 2].text == "sizeof" or t[i - 1].text == "goto" or after == ":" or before == ")" and t[i - 2].text == "void":
                break
            call = next((c for c in f.calls if c.pos < i < c.end and i - c.pos > 1), None)
            if any(a <= i and w in ("for", "while", "switch") for _, a, b, w in f.conds) or any(x.text in ("goto", "asm", "__asm__", "__asm", "_asm", "do", "va_start", "case") for x in t[v.pos:i]) or any(v.pos < d.pos < i and (d.name.isupper() or d.name in project.macros) for d in f.calls) or call and (call.name.isupper() or call.name in u.macros or call.name in project.macros):
                break
            if any(y.text == v.name for d in u.directives for y in []) or not simple:
                break
            if any(t[j].branch and t[j].branch != t[i].branch for j in range(v.pos, i)):
                break
            if after in ("->", "[") and v.ptr or call or after in (")", ";", ",", "+", "-", "*", "/", "%", "==", "!=", "<", ">", "<=", ">=", "&&", "||", "+=", "-=", "++", "--", "]", "&", "|", "<<", ">>", "?"):
                g = project.look(call.name, u) if call else None
                if call and (g is None or any(p.ref for p in g.params)) and call.name not in ("printf", "fprintf", "sprintf", "snprintf", "memcpy", "malloc", "write", "send", "abs", "std::to_string"):
                    break                   # C++: the function may take it by reference
                if not (v.ptr and after in ("->", "[")):
                    r.hit("C-MEM-32", t[i].line, f, f"declared on line {v.line}", [v.name])
            break
    for v in f.vars.values():                   # array or fresh memory read before anything was put there
        if v.param or "static" in v.type or v.name in f.twice:
            continue
        start = v.pos if v.array and not v.init else next((c.end for c in f.calls if f.assigned(c) == v.name and c.name in ("malloc", "alloca", "ALLOCA", "pvPortMalloc")), None) if v.ptr else None
        if start is None or start < 0:
            continue
        for i in range(start + 1, len(t) - 1):
            if t[i].text != v.name or t[i - 1].text in (".", "->") or t[i].kind != "id":
                continue
            if t[i + 1].text in ("==", "!=", ")") and any(a <= i < b for _, a, b, _ in f.conds):
                continue            # the check for NULL
            k = f.match.get(i + 1) if t[i + 1].text == "[" else None
            while k and k + 1 < len(t) and (t[k + 1].text == "[" or t[k + 1].text in (".", "->")):
                k = f.match.get(k + 1) if t[k + 1].text == "[" else k + 2
            if k and i > v.pos + 1 and k + 1 < len(t) and t[k + 1].text not in ("=", "++", "--") and t[i - 1].text not in ("&", "++", "--", "sizeof", "(") and not any(d.pos < i < d.end and (d.name.isupper() or d.name in project.macros) for d in f.calls) \
                    and not any(a <= i and w in ("while", "switch") for _, a, b, w in f.conds) and not any(x.text in ("asm", "__asm__", "__asm", "_asm", "goto", "do") for x in t[start:i]) and not any(start < d.pos < i and d.name in project.macros for d in f.calls):
                r.hit("C-MEM-32", t[i].line, f, f"nothing was stored since line {t[start].line}", [v.name])
            break
    for name, at, right in f.assignments():
        v = f.vars.get(name)
        if v and v.ptr and text(right) in ("NULL", "0", "(void*)0", "nullptr") and at > v.pos - 1:
            home = next((a for a, b in sorted(f.match.items(), key=lambda x: x[1] - x[0]) if t[a].text == "{" and a < at < b), -1)
            for i in range(at + 2, len(t) - 1):
                if t[i].text in ("else", "case", "goto", "}") and home >= 0:
                    break
                if t[i].text == name and t[i - 1].text not in (".", "->"):
                    if t[i + 1].text in ("->", "[") or t[i - 1].text == "*" and t[i - 2].text in ("(", "=", ";", "{", "}", ",", "return") and t[i - 3].text != "sizeof" and t[i - 2].text != "sizeof":
                        if not any(w in ("for", "while", "switch", "if") and a - 2 > at and a <= i for _, a, b, w in f.conds):
                            r.hit("C-MEM-33", t[i].line, f, f"set to NULL on line {t[at].line}", [name])
                    break
    for k, a, b, w in f.conds:                  # used first, checked later
        s = text(t[a:b])
        m = re.fullmatch(r"!?(\w+)|(\w+)(?:==|!=)NULL|NULL(?:==|!=)(\w+)", s)
        name = next((x for x in m.groups() if x), None) if m and w == "if" else None
        v = f.vars.get(name)
        if v and v.ptr:
            i, end = next(((x, y) for x, y in f.match.items() if t[x].text == "{" and y == k - 1), (None, None))
            lo = max([x for x, y in f.match.items() if t[x].text == "{" and x < k < y] or [-1])
            used = next((i for i in range(k - 1, lo, -1) if t[i].text == name and t[i - 1].text not in (".", "->") and (t[i + 1].text == "->" or t[i - 1].text == "*" and t[i - 2].text in ("=", ";", "(") and i > 2 and t[i - 2].text != "sizeof")), None)
            changed = used is not None and any(who == name and f.statement(used)[0] <= at < k for who, at, _ in f.assignments(name))
            if used is not None and not changed and not any(t[j].text in ("else", "case", ":", "}") for j in range(used, k)) and not any(a2 <= used < b2 for _, a2, b2, _ in f.conds) and "sizeof" not in [x.text for x in t[max(0, used - 3):used]] and not any(d.pos < used < d.end and d.name.isupper() for d in f.calls):
                r.hit("C-MEM-33", t[used].line, f, f"checked only on line {t[k].line}", [name])
    for i in range(1, len(t) - 1):              # arithmetic on outside values
        x = t[i]
        if x.kind != "op" or x.text not in ("+", "*", "-", "++", "--"):
            continue
        side = t[i - 1] if t[i - 1].kind == "id" else t[i + 1] if t[i + 1].kind == "id" else None
        v = f.vars.get(side.text) if side else None
        if v is None or side.text not in known or v.ptr or v.array or re.search("float|double", v.type) or not re.search(r"\b(char|short|int|long|int(8|16|32|64)_t|unsigned)\b", v.type):
            continue
        if known[side.text].startswith("command line"):
            continue
        if x.text in ("+", "-") and i > 1 and t[i - 1].kind == "op" and t[i - 1].text not in (")", "]"):
            continue
        if any(a <= i < b and w == "for" for _, a, b, w in f.conds) or not project.message_value(f, [side]) or f.limited(side.text, i) or f.limited(side.text, i, upper=False) and x.text in ("-", "--") or side.text in project.length_of.get(id(f), ()):
            continue
        if x.text == "*" and any(t[n].text == side.text and t[n + 1].text in (">", ">=") and t[n + 2].text not in ("0", "1") and body(f, b2)[0] <= i < body(f, b2)[1] for _, a2, b2, _ in f.conds for n in range(a2, b2)) and any(a2 <= n < b2 and t[n].text == side.text and t[n + 1].text == "<" and t[n + 2].text == "0" and body(f, b2)[0] <= i < body(f, b2)[1] for _, a2, b2, _ in f.conds for n in range(a2, b2)):
            continue        # negative values with a lower limit
        if v.bits and v.bits < 32 and x.text in ("+", "-", "*") and "->" not in known[side.text]:
            target = next((w for w in f.vars.values() if any(at < i < at + 2 + len(right) for who, at, right in f.assignments(w.name))), None)
            if not target or not target.bits or target.bits > v.bits:
                continue
        r.hit("C-INT-14", x.line, f, f"{side.text} from {known[side.text]}", [side.text])


def smaller(a, b):
    try:
        return int(text(a), 0) < int(text(b), 0)
    except ValueError:
        return False


def sized_for(f, u, to, size, pos):
    """Was the destination allocated with this same length?"""
    names = set(ids(size))
    target = text(to).split("[")[0]
    for c in f.calls:
        if c.name in ALLOC and c.pos < pos and f.target(c) and (f.target(c) == target or ids(to) and f.target(c).endswith(ids(to)[0])) and names & {x for a in c.args for x in ids(a)}:
            return True
    return False


def measured(f, source, pos):
    """Is the length of this string looked at before the copy?"""
    for name in ids(source)[:1]:
        for c in f.calls:
            if c.name in ("strlen", "strnlen", "wcslen") and c.pos < pos and c.args and name in ids(c.args[0]):
                got = f.assigned(c)
                if any(a <= c.pos < b for _, a, b, _ in f.conds) or got and (f.limited(got, pos) or any(got in ids(x) for y in f.calls if y.name in ALLOC and y.pos < pos for x in y.args)):
                    return True
                if any(y.name in ALLOC and y.pos < c.pos < y.end for y in f.calls):
                    return True
    return False


def terminated(f, name, start, end=None):
    t = f.t
    for j in range(start, min(end or len(t), len(t) - 2)):
        if t[j].text == name and t[j + 1].text == "[" and j + 1 in f.match:
            k = f.match[j + 1]
            if k + 2 < len(t) and t[k + 1].text == "=" and t[k + 2].text in ("0", "'\\0'", "'\\x00'", "'\\000'", "NUL", "0x00"):
                return True
    return False


def zeroed(f, name, pos):
    v = f.vars.get(name)
    return bool(v and v.init and text(v.init) in ("{0}", "{}", "{'\\0'}", '""')) or any(c.name in ("memset", "bzero") and c.pos < pos and c.args and name in ids(c.args[0]) for c in f.calls)


def in_loop(f, pos):
    return any(word in ("for", "while") and b < pos < body(f, b)[1] for _, a, b, word in f.conds)


def body(f, close):
    """Token range of the block or statement that follows a condition."""
    i = close + 1
    if i < len(f.t) and f.t[i].text == "{" and i in f.match:
        return i, f.match[i]
    j, depth = i, 0
    while j < len(f.t) and not (f.t[j].text == ";" and depth == 0):
        if f.t[j].text in "([{" and f.t[j].kind == "op" and j in f.match:
            j = f.match[j]
        j += 1
    return i, j


def block_end(f, pos):
    """End of the innermost braces around a position."""
    best = len(f.t)
    for a, b in f.match.items():
        if f.t[a].text == "{" and a < pos < b and b < best:
            best = b
    return best


def leaves(f, start, end):
    """Does the code between start and end always go somewhere else?"""
    return any(x.text in ("return", "goto", "break", "continue", "exit", "abort", "_exit") for x in f.t[start:end])


def lifetime(r, u, f, project):
    t = f.t
    frees = [c for c in f.calls if c.name in FREE and c.args]
    for n, c in enumerate(frees):
        what = text(c.args[0])
        v = f.vars.get(what)
        if v and (v.array and not v.ptr) or c.args[0][0].text == "&" and len(c.args[0]) == 2:
            r.hit("C-MEM-14", c.line, f, "", ids(c.args[0]))
        if not re.fullmatch(r"[\w.>\-\[\]]+", what):
            continue
        stop = block_end(f, c.pos)
        leaving = leaves(f, c.end, stop)
        end = stop if leaving else len(t)
        j = c.end + 1
        parts = c.args[0]
        while j < end:
            if t[j].text in ("return", "goto", "break", "continue") and block_end(f, j) == block_end(f, c.pos) and not any(what == text(t[k:k + len(parts)]) for k in range(j, f.statement(j)[1])):
                break
            if t[j].kind == parts[0].kind and t[j].text == parts[0].text and text(t[j:j + len(parts)]) == what and not (j and t[j - 1].text in (".", "->")):
                after = t[j + len(parts)].text if j + len(parts) < len(t) else ""
                if after == "=" or t[j - 1].text == "&" and t[j - 2].text in ("(", ","):
                    break
                again = next((d for d in frees if d.pos < j < d.end), None)
                if again and text(again.args[0]) == what:
                    if not exclusive(f, c.pos, again.pos):
                        r.hit("C-MEM-13", again.line, f, f"first freed on line {c.line}", ids(c.args[0]))
                elif not (after in ("==", "!=", ")") and any(a <= j < b for _, a, b, _ in f.conds)) and not exclusive(f, c.pos, j) and not any(re.search(r"(?i)assert|^trace", d.name) and d.pos < j < d.end for d in f.calls) and not any(d.name in ("printf", "sizeof") and "%p" in string_of([y for z in d.args for y in z]) and d.pos < j < d.end for d in f.calls):
                    r.hit("C-MEM-12", t[j].line, f, f"freed on line {c.line}", ids(c.args[0]))
                break
            j += 1
    for c in f.calls:
        who = f.target(c)
        if c.name in ("realloc", "reallocarray", "reallocf") and c.args and who and who == text(c.args[0]) and c.name != "reallocf":
            r.hit("C-MEM-15", c.line, f, "", ids(c.args[0]))
        if c.name in ALLOC and c.name not in ("xmalloc",) or c.name in RETURNS_POINTER:
            got = f.assigned(c)
            v = f.vars.get(got)
            rule = "C-MEM-16" if c.name in ALLOC else "C-ERR-02"
            if any(a <= c.pos < b for _, a, b, _ in f.conds):
                continue
            if c.end + 1 < len(t) and t[c.end + 1].text == "->":
                r.hit(rule, c.line, f, f"{c.name} result is used at once")
                continue
            if not got:         # used directly as an argument that must not be NULL
                outer = next((d for d in f.calls if d.pos < c.pos < d.end and d.name in ("strcpy", "strlen", "atoi", "strcat", "memcpy", "strtol", "fgets", "fclose", "strcmp", "strdup", "atol")), None)
                if outer and c.name != "strdup":
                    r.hit(rule, c.line, f, f"{c.name} result goes straight into {outer.name}")
                continue
            if t[c.pos - 1].text == "]" or not v or t[c.pos - 2].text in ("]",):
                continue
            use = first_use(f, got, c.end + 1)
            if use is not None:
                check = f.tested(got, c.end + 1)
                if check is None or check > use:
                    r.hit(rule, c.line, f, f"used on line {t[use].line}", [got])
    owned = {}
    for c in f.calls:           # early return that leaves memory behind
        got = f.assigned(c) if c.name in ("malloc", "calloc", "strdup", "kmalloc", "pvPortMalloc", "mem_malloc") else None
        if got and got in f.vars and not f.vars[got].param and "static" not in f.vars[got].type:
            owned[got] = c
    for got, c in owned.items():
        first = next((d for d in frees if text(d.args[0]) == got), None)
        if not first:
            continue
        for i in range(c.end, first.pos):
            if t[i].text == "return" and t[i].kind == "id" and not any(got in ids(t[i:f.statement(i)[1]]) for _ in (0,)):
                cond = [(a, b) for _, a, b, w in f.conds if b < i <= body(f, b)[1]]
                if cond and not any(got in [x.text for x in t[a:b]] for a, b in cond) and not any(d.pos < i and block_end(f, d.pos) == block_end(f, i) for d in frees if text(d.args[0]) == got) and \
                        not escapes(f, got, c.end, i):
                    r.hit("C-MEM-29", t[i].line, f, f"{got} was allocated on line {c.line}", [got])
                    break
    blocks = [(w, *body(f, b)) for _, a, b, w in f.conds]
    for c in f.calls:           # memory nobody releases or passes on
        got = f.assigned(c) if c.name in ("malloc", "calloc", "strdup", "wcsdup", "strndup", "realloc", "pvPortMalloc", "kmalloc") else None
        v = f.vars.get(got)
        if not v or v.param or "static" in v.type or t[c.pos - 1].text in ("]",):
            continue
        rest = range(c.end + 1, len(t))
        released = any(d.pos > c.pos and any(any(y.text == got and not (n + 1 < len(x) and x[n + 1].text in ("[", "->")) and not (n and x[n - 1].text == "*") for n, y in enumerate(x)) for x in d.args) and d.name not in QUIET and d.name not in ("realloc",) and takes(project, u, d, got) for d in f.calls)
        handed = any(t[i].text == "return" and gives_away(t[i + 1:f.statement(i)[1]], got) for i in rest) or escapes(f, got, c.end, len(t)) or any(who != got and got in [x.text for x in right] and len(right) <= 4 for who, at, right in f.assignments() if at > c.pos)
        ends = f.name in ("main",) or any(d.name in ("exit", "abort", "_exit") and not any(a <= d.pos < b for _, a, b in blocks) for d in f.calls)
        if not released and not handed and not ends:
            r.hit("C-MEM-34", c.line, f, "", [got])
    for v in f.vars.values():       # pointer without a value
        if v.ptr and not v.array and not v.param and not v.init and "(*)" not in v.type and "static" not in v.type and "extern" not in v.type:
            j = v.pos + 1
            while j < len(t):
                if t[j].text == v.name and t[j - 1].text not in (".", "->") and "sizeof" not in [y.text for y in t[max(0, j - 3):j]]:
                    nxt = t[j + 1].text if j + 1 < len(t) else ""
                    if nxt == "->" or nxt == "[" or t[j - 1].text == "*" and t[j - 2].text in (";", "{", "}", "=", "(", ")") and nxt != "=" or t[j - 1].text == "*" and t[j - 2].text in (";", "{", "}") and nxt == "=":
                        if not any(k < j and w in ("for", "while", "switch") for k, a, b, w in f.conds):
                            r.hit("C-MEM-23", t[j].line, f, f"declared on line {v.line}", [v.name])
                    break
                j += 1


def takes(project, unit, call, name, depth=0):
    """Could this call release or keep the pointer? Functions in the project are read; for others the answer is yes."""
    g = project.look(call.name, unit) if hasattr(project, "look") else None
    if call.name in FREE or not g or depth > 4:
        return True
    where = [n for n, a in enumerate(call.args) if name in [x.text for x in a]]
    params = [v.name for v in g.vars.values() if v.param]
    for n in where:
        if n >= len(params):
            return True
        p = params[n]
        if escapes(g, p, -1, len(g.t)) or any(len(right) <= 5 and p in [x.text for x in right] for _, _, right in g.assignments()) or any(x.text == "return" and gives_away(g.t[i + 1:g.statement(i)[1]], p) for i, x in enumerate(g.t)):
            return True
        if any(d.name not in QUIET and any(p in [x.text for x in a] for a in d.args) and takes(project, g.unit, d, p, depth + 1) for d in g.calls):
            return True
    return False


def escapes(f, name, start, end):
    """Is the memory handed to someone else in this range?"""
    for n, at, right in f.assignments():
        if start < at < end and len(right) == 1 and right[0].text == name:
            return True
    t = f.t
    for j in range(start, end - 1):
        if t[j].text == "=" and t[j + 1].text == name and t[j - 1].text in ("]",) or t[j].text == "=" and t[j + 1].text == name and j > 1 and t[j - 2].text in (".", "->", "*"):
            return True
    return False


def exclusive(f, a, b):
    """Are the two positions in different branches of the same if, switch or #if?"""
    t = f.t
    one, two = dict(t[a].branch), dict(t[b].branch)
    if any(k in two and two[k] != v for k, v in one.items()):
        return True
    for x, y in f.match.items():
        if t[x].text == "{" and x < a < y and not x < b < y:
            k = y + 1
            while k < len(t) and t[k].text == "else" and b > y:      # any later part of the same if and else chain
                while k < len(t) and t[k].text not in ("{", ";"):
                    k += 1
                end = f.match.get(k, k)
                if b < end:
                    return True
                k = end + 1
    for j in range(a, b):
        if t[j].text in ("case", "default") and t[j].kind == "id" and any(z.text in ("break", "return", "goto") for z in t[a:j]):
            return True
    return False


def first_use(f, name, start):
    t = f.t
    for j in range(start, len(t) - 1):
        if t[j].text != name or t[j - 1].text in (".", "->"):
            continue
        if t[j + 1].text == "=":
            return None
        if t[j + 1].text in ("->", "[") or t[j - 1].text == "*" and (t[j - 2].text in ("(", "=", ";", "{", "}", ",", "return") or t[j - 2].kind == "op" and t[j - 2].text not in (")", "]")):
            return j
        for c in f.calls:
            if c.pos < j < c.end and c.name in ("strcpy", "memcpy", "memset", "strcat", "strncpy", "sprintf", "snprintf", "fgets", "fread", "fwrite", "fprintf", "fclose", "fputs", "strlen", "memmove", "fgetc", "getc", "fscanf", "pclose", "atoi", "strcmp") and \
                    any(ids(x)[:1] == [name] and len(x) == 1 for x in c.args):
                return j
    return None


def integers(r, u, f, project):
    t = f.t
    known = project.taint[id(f)]
    for c in f.calls:
        a = c.args
        if c.name in NUMBERS:
            r.hit("C-INT-01", c.line, f, f"input from {project.why(f, a[0])}" if a and project.why(f, a[0]) else "")
        if c.name in CTYPE and a:
            v = f.vars.get(text(a[0]))
            plain = v and v.type.split()[-1:] == ["char"] and "unsigned" not in v.type and not v.ptr and not v.array
            m = re.fullmatch(r"\*?(\w+)(\[[^\]]*\]|\+\+)?", text(a[0]))
            w = f.vars.get(m[1]) if m else None
            if plain or w and (w.ptr == 1 or w.array) and re.search(r"\bchar\b", w.type) and "unsigned" not in w.type and (text(a[0]).startswith("*") or m[2] and "[" in m[2]):
                r.hit("C-INT-08", c.line, f)
        if c.name in ("getchar", "fgetc", "getc"):
            v = f.vars.get(f.assigned(c))
            if v and re.search(r"\bchar\b", v.type) and not v.ptr:
                r.hit("C-INT-09", c.line, f, "", [v.name])
        if c.name in ("strlen", "strnlen", "recv", "read", "ntohl", "wcslen", "fread"):
            v = f.vars.get(f.assigned(c))
            if v and 0 < v.bits <= (16 if c.name != "ntohl" else 16) and t[c.pos - 1].text == "=":
                r.hit("C-INT-04", c.line, f, f"{v.name} holds {v.bits} bits", [v.name])
    for name, at, right in f.assignments():
        v = f.vars.get(name)
        s = right
        if v and 0 < v.bits <= 16 and len(s) == 1 and s[0].kind == "id":
            w = f.vars.get(s[0].text)
            if w and re.search(r"len|size|count", w.name, re.I) and (w.bits > v.bits or re.search(r"size_t|long", w.type)) and not w.ptr and not f.limited(w.name, at):
                r.hit("C-INT-04", t[at].line, f, f"{v.name} holds {v.bits} bits", [v.name, w.name])
    for name, at, right in f.assignments():
        v = f.vars.get(name)
        k = next((i for i, x in enumerate(right) if x.text == ")"), -1) if right and right[0].text == "(" else -1
        s = right[k + 1:]
        w = f.vars.get(s[0].text) if len(s) == 1 and s[0].kind == "id" else None
        if v and w and 0 < v.bits < w.bits and v.bits <= 16 and not v.ptr and project.message_value(f, s) and not f.limited(w.name, at):
            r.hit("C-INT-04", t[at].line, f, f"{w.name} from {known[w.name]}; {v.name} holds {v.bits} bits", [v.name, w.name])
    for name, v in f.vars.items():
        if v.ptr or v.array or v.unsigned or not re.search(r"\b(int|short|long|ssize_t|int(8|16|32|64)_t|s(8|16|32)(_t)?)\b", v.type):
            continue
        if not (name in known and project.message_value(f, [t[v.pos]] if v.pos >= 0 else []) or v.param and re.search(r"len|size|count|num|idx|index|off|^n$|bytes", name, re.I)):
            continue
        low = any(w != "for" and re.search(rf"\b{name}\b\s*(<\s*(\d+|[A-Z_]{{3,}})\b(?!\))|<\s*[01]\b|<=\s*(0|-1)\b|>\s*(0|-1)\b|>=\s*[01]\b|==-1)|\(size_t\)\s*{name}|\(unsigned\)\s*{name}", text(t[a:b])) and (not re.search(rf"\b{name}<(?![01]\b)", text(t[a:b])) or leaves(f, *f.after(b))) for _, a, b, w in f.conds)
        if low:
            continue
        for c in f.calls:
            if c.name in ("memcpy", "memmove", "read", "recv", "malloc", "strncpy", "memset", "fread", "write", "send", "alloca", "wcsncpy", "wmemcpy") and any(name in ids(x) for x in (c.args[-1:] if c.name != "recv" else c.args[-2:])) and f.limited(name, c.pos):
                k, a, b = next(((k, a, b) for k, a, b, w in f.conds if a < c.pos and w != "for" and name in ids(t[a:b]) and any(x.text in RELATIONAL for x in t[a:b])), (None, None, None))
                if k is not None:
                    r.hit("C-INT-02", t[k].line, f, f"used by {c.name} on line {c.line}", [name], end_line=t[b].line)
                    break
    for i, x in enumerate(t):
        if x.kind != "op":
            continue
        if x.text == "<<" and i and i + 1 < len(t):
            if t[i - 1].text == "1" and t[i + 1].text in ("31", "32") and t[i - 2].text != "<<":
                r.hit("C-INT-03", x.line, f, "1U << 31 is defined, 1 << 31 is not")
            elif t[i + 1].kind == "id" and (t[i - 1].kind == "num" or t[i - 1].text in f.vars and not re.search(r"stream|Stream|Debug|Archive|[lL]og", f.vars[t[i - 1].text].type) and f.vars[t[i - 1].text].bits) and project.message_value(f, [t[i + 1]]) and not f.limited(t[i + 1].text, i):
                r.hit("C-INT-03", x.line, f, f"amount from {known[t[i + 1].text]}", [t[i + 1].text])
        if x.text in ("/", "%", "/=", "%=") and i + 1 < len(t) and t[i + 1].kind == "id" and (i + 2 >= len(t) or t[i + 2].text not in (".", "->", "[", "(")):
            n = t[i + 1].text
            v = f.vars.get(n)
            if n in known and project.message_value(f, [t[i + 1]]) and not any(a < i and n in ids(f.bare(a, b)) for _, a, b, _ in f.conds) and not f.limited(n, i) and not (v and re.search("float|double", v.type)):
                r.hit("C-INT-07", x.line, f, f"divisor from {known[n]}", [n])
        if x.text in ("==", "!=") and i and i + 1 < len(t):
            for s in (t[i - 1], t[i + 1]):
                v = f.vars.get(s.text)
                other = t[i + 1] if s is t[i - 1] else t[i - 1]
                if v and re.search(r"\b(float|double)\b", v.type) and not v.ptr and not v.array and other.text not in ("0", "0.0", "0.0f", "NULL", s.text) and t[i - 2].text not in (".", "->"):
                    r.hit("C-INT-12", x.line, f, "", [v.name])
                    break
        if x.text == "-" and i and i + 1 < len(t) and t[i - 1].kind == "id" and t[i - 2].text not in (".", "->") and t[i + 1].text not in ("1",):
            n = t[i - 1].text
            v = f.vars.get(n)
            if n in known and v and v.unsigned and re.search(r"len|size|count|cnt|num|off|rem|left|bytes|total|^n$", n, re.I) and not f.limited(n, i, upper=False) and not f.limited(n, i) and project.message_value(f, [t[i - 1]]) and not any(a <= i < b for _, a, b, _ in f.conds):
                r.hit("C-INT-10", x.line, f, f"length from {known[n]}", [n])
        if x.text == "*" and i + 4 < len(t) and t[i + 1].text == "(" and i + 1 in f.match:
            k = f.match[i + 1]
            inner = t[i + 2:k]
            if inner and inner[-1].text == "*" and re.search(r"(int|uint|u|s)(16|32|64)(_t)?|\b(short|int|long|float|double|WORD|DWORD|unsigned)\b", text(inner)) and "char" not in text(inner) and (i == 0 or t[i - 1].kind == "op" and t[i - 1].text not in (")", "]") or t[i - 1].text == "return") and k + 1 < len(t):
                j = k + 1 + (t[k + 1].text in ("&", "("))
                v = f.vars.get(t[j].text) if j < len(t) else None
                if v and (v.ptr == 1 or v.array) and (re.search(r"\b(char|uint8_t|u8|u8_t|BYTE|byte|u_char|int8_t)\b", v.type)):
                    r.hit("C-INT-11", x.line, f, "", [v.name])
    for k, a, b, w in f.conds:
        s = text(t[a:b])
        for name, v in f.vars.items():
            if not v.unsigned or name not in s:
                continue
            if w != "for" and re.search(rf"(?<![\w.>)]){name}\s*<\s*0(?![\w.])", s) or re.search(rf"(?<![\w.>)]){name}\s*>=\s*0(?![\w.])", s) and w != "for":
                r.hit("C-INT-05", t[a].line, f, "", [name])
            if w == "for" and re.search(rf"(?<![\w.>]){name}\s*>=\s*0;", s) and "--" in s:
                r.hit("C-INT-06", t[a].line, f, "", [name], end_line=t[min(body(f, b)[1], len(t) - 1)].line)
        m = re.search(r"(?<![\w.>\]])(\w+)\+(\w+|sizeof\([^)]*\))\s*(?:>|>=|<|<=)", s)
        if m and w == "if":
            for n in m.groups():
                v = f.vars.get(n)
                if v and v.unsigned and n in known and project.message_value(f, [x for x in t[a:b] if x.text == n][:1]) and (v.bits in (0, 32, 64)) and not f.limited(n, a) and not re.search(rf"\b{n}\s*>=?[^|&]*\|\|", s[:m.start()]):
                    r.hit("C-INT-13", t[a].line, f, f"{n} from {known[n]}", [n])
                    break


def formats(r, u, f, project):
    for c in f.calls:
        if c.name not in FORMATS or len(c.args) <= FORMATS[c.name]:
            continue
        k = FORMATS[c.name]
        fmt = c.args[k]
        if not any(x.kind == "str" for x in fmt):
            names = ids(fmt)
            v = f.vars.get(names[0]) if names else None
            shouting = all(macro(n, u) for n in names) and names or len(fmt) > 1 and fmt[1].text == "(" and macro(fmt[0].text, u)
            forwarder = c.name.startswith("v") and v and v.param and not project.why(f, fmt)
            table = v and v.array and "const" in v.type
            fixed = v and any(literal(right) for n, at, right in f.assignments(names[0])) and all(literal(right) or "?" in text(right) for n, at, right in f.assignments(names[0])) if names else False
            if names and not project.why(f, fmt) and [c2 for c2 in f.calls if c2.pos < c.pos and c2.args and ids(c2.args[0])[:1] == names[:1]] and all(c2.name in ("strcpy", "wcscpy") and literal(c2.args[1]) or c2.name == "memset" for c2 in f.calls if c2.pos < c.pos and c2.args and ids(c2.args[0])[:1] == names[:1]):
                fixed = True
            if not shouting and not forwarder and not table and not fixed and fmt and not (len(fmt) == 1 and fmt[0].kind == "num") and not any(x.text in ("_", "gettext", "N_") for x in fmt):
                r.hit("C-FMT-02" if c.name in LOGGERS else "C-FMT-01", c.line, f, f"from {project.why(f, fmt)}" if project.why(f, fmt) else "", names)
            continue
        if not literal(fmt) or c.name.startswith("v") or c.name.startswith("ESP"):
            continue
        parts = pieces(string_of(fmt))
        need = len(parts) + sum((p[1] == "*") + (p[2] == "*") for p in parts)
        given = len(c.args) - k - 1
        if any(x.kind == "id" and x.text.startswith("PRI") for x in fmt):
            continue
        if any(p[3] == "n" for p in parts):
            r.hit("C-FMT-04", c.line, f)
        if need != given and not any("$" in x.text for x in fmt) and not any(text(a) in ("__VA_ARGS__", "##__VA_ARGS__") for a in c.args):
            r.hit("C-FMT-03", c.line, f, f"{need} expected, {given} given")
        if any(p[3] == "p" for p in parts):
            r.hit("C-DIS-01", c.line, f, "prints a pointer")


def errors(r, u, f, project):
    t = f.t
    for c in f.calls:
        if c.alone and not c.void_cast and c.name in CAN_FAIL:
            r.hit("C-ERR-01", c.line, f, c.name, column=c.pos)
        if c.name in ("assert", "configASSERT") and c.args:
            inner = [x for a in c.args for x in a]
            value = project.message_value(f, inner)
            if value:
                r.hit("C-ERR-03", c.line, f, f"{value} from {project.taint[id(f)][value]}", [value])
            if any(x.text in ("=", "++", "--", "+=", "-=") and x.kind == "op" for x in inner):
                r.hit("C-ERR-04", c.line, f)
        if c.name in ("strtol", "strtoul", "strtoll", "strtoull", "strtod"):
            if len(c.args) > 1 and text(c.args[1]) in ("NULL", "0", "(char**)NULL") and not any(x.text == "errno" for x in t):
                r.hit("C-ERR-06", c.line, f)
    for k, a, b, w in f.conds:       # used inside the branch where it is NULL
        m = re.fullmatch(r"!(\w+)|(\w+)==NULL|NULL==(\w+)", text(t[a:b])) if w == "if" else None
        name = next((x for x in m.groups() if x), None) if m else None
        v = f.vars.get(name)
        if v and v.ptr:
            i, j = f.after(b)
            for q in range(i, min(j, len(t) - 1)):
                if t[q].text == name and t[q + 1].text == "=":
                    break
                if t[q].text == name and (t[q + 1].text == "->" or t[q - 1].text == "*" and t[q - 2].kind == "op" and t[q - 2].text not in (")", "]")):
                    r.hit("C-MEM-33", t[q].line, f, f"line {t[k].line} says it is NULL here", [name])
                    break
    for c in f.calls:           # compared with something it never returns
        if c.end + 2 < len(t) and t[c.end + 1].text in ("<", "==", "!=", ">", "<=", ">="):
            op, value = t[c.end + 1].text, text(t[c.end + 2:c.end + 4]) if t[c.end + 2].text == "-" else t[c.end + 2].text
            wrong = c.name in ("fread", "fwrite", "strlen") and (op == "<" and value == "0" or value == "-1" or op == ">=" and value == "0") or c.name in ("fgets", "malloc", "calloc", "realloc", "fopen", "strdup", "fgetws") and (op in ("<", ">", "<=", ">=") or value == "-1") or \
                c.name in ("snprintf", "printf", "fprintf", "puts", "fputs", "putchar", "putc", "sprintf", "fputc", "fputws", "fwprintf") and (op in ("==", "!=") and value == "0") or c.name in ("scanf", "fscanf", "sscanf") and op == "==" and value == "0" or \
                c.name in ("remove", "rename", "chmod", "setuid", "close", "fclose", "stat", "mkdir", "seteuid", "setgid") and op == "==" and value == "1"
            if wrong:
                r.hit("C-ERR-07", c.line, f, f"{c.name} {op} {value}")
    for k, a, b, w in f.conds:
        if w == "if" and b + 2 < len(t) and t[b + 1].text == "{" and f.match.get(b + 1) == b + 2:
            if not any(n in u.comments and "EXPECT" not in u.comments[n] for n in range(t[b + 1].line, t[b + 2].line + 1)):
                s = text(t[a:b])
                if re.search(r"<0|==-1|!=0|==NULL|^!|errno|ERR|!=\w*OK|FAIL", s):
                    r.hit("C-ERR-05", t[k].line, f)


def logic(r, u, f, project):
    t = f.t
    for k, a, b, w in f.conds:
        part = t[a:b]
        if w in ("if", "while"):
            depth = 0
            for j, x in enumerate(part):
                if x.kind == "op" and x.text in "([":
                    depth += 1
                elif x.kind == "op" and x.text in ")]":
                    depth -= 1
                if x.text == "=" and x.kind == "op" and depth == 0 and j + 1 < len(part):
                    right = part[j + 1:]
                    if j >= 2 and part[0].kind == "id" and all(y.kind == "id" or y.text in ("*", "&", "const", "::") for y in part[:j]) and part[j - 2].text not in (".", "->"):
                        break               # if (Type* x = ...) declares x
                    if not any(y.text in ("==", "!=", "<", ">", "<=", ">=") for y in part) and (len(right) == 1 or right[0].kind == "num") and not any(y.text == "(" for y in right):
                        r.hit("C-LOG-01", x.line, f, "", ids(part[:j])[-1:])
                if x.text in ("&", "|") and j and part[j - 1].kind in ("id", "num") or x.text in ("&", "|") and j and part[j - 1].text in (")", "]") and not (j > 1 and part[j - 2].text == "*"):
                    m, dep = j + 1, 0
                    while m < len(part) and not (dep == 0 and part[m].text in ("&&", "||", ")", ",", "?")):
                        dep += {"(": 1, ")": -1}.get(part[m].text, 0) if part[m].kind == "op" else 0
                        if dep == 0 and part[m].text in ("==", "!=", "<", ">", "<=", ">="):
                            r.hit("C-LOG-07", x.line, f)
                            break
                        m += 1
            m = re.search(r"(?:^|&&|\|\||\()!(\w+)(==|!=|&(?!&)|<|>)(?!=?0\b)(\w+)", text(part))
            if m and m[2] == "<" and re.search(rf"!{re.escape(m[1])}<[^()]*>[(:]", text(part)):
                m = None                    # a template: !name<T>(x)
            if m and not (m[2] in ("==", "!=") and (m[3].startswith("!") or m[3] in ("true", "false", "0", "1", "NULL"))) and f"!{m[1]}{m[2]}!" not in text(part) and not boolean(f, u, m[3]):
                r.hit("C-LOG-11", t[a].line, f, "", [m[1]])
        if w in ("if", "for", "while") and b + 1 < len(t) and t[b + 1].text == ";" and t[b + 1].line == t[b].line and (w == "if" or b + 2 < len(t) and t[b + 2].text == "{"):
            if not (w == "while" and k and t[k - 1].text == "}"):
                r.hit("C-LOG-03", t[b].line, f)
        if w in ("if", "for", "while") and b + 1 < len(t) and t[b + 1].text != "{" and t[b + 1].line > t[b].line and t[b + 1].text not in (";", "if", "for", "while", "switch", "do"):
            _, end = body(f, b)
            if end + 1 < len(t) and t[end + 1].text not in ("}", "else") and t[end + 1].line == t[end].line + 1:
                one, two = indent(u, t[b + 1].line), indent(u, t[end + 1].line)
                if one is not None and one == two and one > (indent(u, t[k].line) or 0) and first_on_line(f, end + 1) and first_on_line(f, b + 1):
                    r.hit("C-LOG-04", t[end + 1].line, f, f"only line {t[b + 1].line} is guarded by the {w}")
        if w == "switch" and b + 1 in f.match:
            open_, close = b + 1, f.match[b + 1]
            level, labels = 0, []
            for j in range(open_, close + 1):
                if t[j].kind == "op" and t[j].text in "{}":
                    level += 1 if t[j].text == "{" else -1
                if level == 1 and t[j].kind == "id" and t[j].text in ("case", "default"):
                    labels.append(j)
            if not any(t[j].text == "default" for j in labels) and labels and project.message_value(f, t[a:b]):
                r.hit("C-LOG-06", t[k].line, f, f"value from {project.why(f, t[a:b])}", ids(t[a:b]))
            for one, two in zip(labels, labels[1:]):
                colon = next((j for j in range(one, two) if t[j].text == ":"), one)
                block = t[colon + 1:two]
                if block and not jumps(block) and block[-1].text in (";", "}"):
                    note = " ".join(q.text + q.mark for q in t[colon + 1:two + 1] if q.kind == "id" or q.mark) + " ".join(u.comments.get(n, "") for n in range(block[-1].line - 1, t[two].line + 1))
                    if not re.search(r"fall|thr(ough|u)|no break|FALL", note, re.I):
                        r.hit("C-LOG-05", t[two].line, f, f"from the case on line {t[one].line}")
    for i, x in enumerate(t):
        if x.text == "==" and x.kind == "op":
            a, b = f.statement(i)
            if a < i and t[a].kind == "id" and t[a].text not in ("return", "if", "while", "for", "assert", "case", "else", "do") and i == a + 1 and t[b].text == ";":
                r.hit("C-LOG-02", x.line, f, "", [t[a].text])
            for s, o in ((t[i - 1], t[i + 1] if i + 1 < len(t) else x), (t[i + 1] if i + 1 < len(t) else x, t[i - 1])):
                v = f.vars.get(o.text)
                if s.kind == "str" and v and (v.ptr or v.array):
                    r.hit("C-LOG-08", x.line, f, "", [o.text])
        if x.kind == "id" and x.text in ("return", "break", "goto", "continue") and f.starts(i):
            guarded = i and (t[i - 1].text in (")", "else")) or any(t[p].text == "(" and p < i < q for p, q in f.match.items())
            _, b = f.statement(i)
            nxt = t[b + 1] if b + 1 < len(t) else None
            if not guarded and nxt and t[b].text == ";" and nxt.text not in ("}", "case", "default", ";", "#", ")", "break") and not (b + 2 < len(t) and t[b + 2].text == ":") and nxt.kind in ("id", "op") and \
                    not any(t[b].line <= d[0] <= nxt.line for d in u.directives):
                r.hit("C-LOG-10", nxt.line, f, f"after {x.text} on line {x.line}")


def jumps(block):
    """Does the last statement of a case leave it? The last statement can be inside braces or an if and else."""
    last = []
    for x in reversed(block):
        if x.text in (";", "{", "}") and last and any(y.kind == "id" for y in last):
            break
        last.insert(0, x)
    if any(x.text in ("break", "return", "goto", "continue", "exit", "abort", "_exit", "fallthrough", "__fallthrough__", "FALLTHROUGH", "__fallthrough", "FALL_THROUGH", "panic", "reboot") for x in last):
        return True
    return any(x.text in ("break", "return") for x in block[-12:])


def boolean(f, u, name):
    v = f.vars.get(name) or u.globals.get(name)
    return bool(v and re.search(r"\b(bool|_Bool|BOOL)\b", v.type))


def indent(u, line):
    s = u.lines[line - 1] if 0 < line <= len(u.lines) else ""
    return len(s.expandtabs(8)) - len(s.expandtabs(8).lstrip()) if s.strip() else None


def first_on_line(f, i):
    return i == 0 or f.t[i - 1].line < f.t[i].line


def macros(r, u):
    for name, (line, args, value) in u.macros.items():
        if args is None:
            if re.fullmatch(r"-?[\w.]+\s*(<<|[-+*/|])\s*[\w.]+", value) and not value.startswith("-") and not re.search(r"^\w+\s*\(", value):
                r.hit("C-LOG-09", line, None, f"{name} has no outer brackets")
            continue
        clean = re.sub(r'"(?:\\.|[^"])*"', '""', value)
        for a in args:
            if a == "...":
                continue
            for m in re.finditer(rf"(?<![\w#]){re.escape(a)}(?!\w)", clean):
                left, right = clean[:m.start()].rstrip(), clean[m.end():].lstrip()
                if (re.search(r"(?<![+*/%<>&|=!-])[-*/%+]$|<<$|>>$", left) or re.match(r"[*/%](?!=)|[-+](?![-+=>])|<<|>>", right)) and not left.endswith(("##", "->", ".", "(*", ",*", "= *", "&")) and not right.startswith("##") and not left.endswith("*)") and not re.search(r"(\b(void|char|int|long|short|unsigned|signed|float|double|const|volatile)|_t|struct \w+|\bT\w*)\s*\*$", left):
                    r.hit("C-LOG-09", line, None, f"argument {a} of {name}", [name])
                    break
        parts = split_text(clean)
        if parts > 1 and re.search(r"[(=]", clean) and not re.match(r"do\b|\{|\(\{|if\b|for\b|static|struct|typedef|extern|case|switch", clean) and "##" not in clean:
            r.hit("C-LOG-12", line, None, name, [name])


def split_text(s):
    depth, n = 0, 0
    for i, ch in enumerate(s):
        depth += {"(": 1, "{": 1, "[": 1, ")": -1, "}": -1, "]": -1}.get(ch, 0)
        if ch == ";" and depth == 0 and s[i + 1:].strip():
            n += 1
    return n + 1


def resources(r, u, f, project):
    t = f.t
    openers = {"fopen": {"fclose"}, "fdopen": {"fclose"}, "popen": {"pclose"}, "open": {"close"}, "socket": {"close", "closesocket", "shutdown"}, "accept": {"close", "closesocket"}, "opendir": {"closedir"}, "tmpfile": {"fclose"}, "dlopen": {"dlclose"}, "creat": {"close"}}
    for c in f.calls:
        got = f.assigned(c) if c.name in openers else None
        v = f.vars.get(got)
        if v and not v.param and "static" not in v.type and t[c.pos - 1].text == "=" and f.name != "main":
            closed = any(d.name in openers[c.name] | {"cleanup", "fdopen"} and any(got in ids(a) for a in d.args) for d in f.calls)
            returned = any(x.text == "return" and ids(t[i + 1:f.statement(i)[1]]) == [got] and not any(y.text == "(" and z.kind == "id" for z, y in zip(t[i + 1:], t[i + 2:f.statement(i)[1]])) for i, x in enumerate(t))
            passed = any(d.pos > c.end and any(ids(a) == [got] for a in d.args) and project.look(d.name, u) for d in f.calls)
            if not closed and not returned and not escapes(f, got, c.end, len(t)) and not passed:
                r.hit("C-RES-01", c.line, f, "", [got])
    if any(c.name == f.name for c in f.calls) and project.look(f.name, u) is f:
        limit = any(re.search(r"depth|level|nest|recurs|limit", x.text, re.I) for x in t) or any(re.search(r"depth|level|nest", p.name, re.I) for p in f.params)
        if not limit:
            r.hit("C-RES-02", next(c.line for c in f.calls if c.name == f.name), f, "outside data reaches it" if project.taint[id(f)] else "")
    for k, a, b, w in f.conds:
        if w in ("for", "while"):
            m = re.search(r"(?<=[~(&|])\w+\s*<=?\s*(\w+)(?![\w(\[.-])", "~" + text(split(t[a:b], ";")[1] if w == "for" and len(split(t[a:b], ";")) == 3 else t[a:b]))
            n = m[1] if m else None
            if n and n in project.taint[id(f)] and project.message_value(f, [x for x in t[a:b] if x.text == n][:1]) and not f.limited(n, k) and n not in project.length_of.get(id(f), ()):
                v = f.vars.get(n)
                if not (v and (v.bits == 8 or v.param and re.search(r"len|size", n, re.I))):
                    r.hit("C-RES-04", t[k].line, f, f"count from {project.taint[id(f)][n]}", [n], end_line=t[min(body(f, b)[1], len(t) - 1)].line)


def undefined(r, u, f, project):
    t = f.t
    for i, x in enumerate(t):
        if x.text in ("++", "--") and x.kind == "op":
            a, b = f.statement(i)
            name = t[i - 1].text if i and t[i - 1].kind == "id" else t[i + 1].text if i + 1 < len(t) else ""
            s = text(t[a:b])
            if name and (re.match(rf"{re.escape(name)}\s*=[^=]", s) or re.search(rf"(?<![\w.>]){re.escape(name)}(\+\+|--)[^;,&|?]*(?<![\w.>]){re.escape(name)}(\+\+|--)", s)) and "for" not in [y.text for y in t[a:b]]:
                r.hit("C-UND-01", x.line, f, "", [name])
    for v in f.vars.values():
        if v.ptr == 1 and not v.array and re.search(r"\bchar\b", v.type) and "const" not in v.type and literal(v.init):
            for j in range(v.pos + 1, len(t) - 1):
                if t[j].text == v.name and t[j + 1].text == "=":
                    break
                if t[j].text == v.name and t[j + 1].text == "[" and j + 1 in f.match and t[min(f.match[j + 1] + 1, len(t) - 1)].text == "=" or \
                        any(c.name in ("strcpy", "strcat", "memcpy", "strtok", "sprintf", "memset") and c.pos < j < c.end and c.args and ids(c.args[0]) == [v.name] for c in f.calls):
                    r.hit("C-UND-02", t[j].line, f, f"literal on line {v.line}", [v.name])
                    break
    for k, a, b, w in f.conds:
        m = re.search(r"(?<![\w.>])(\w+)\+(\w+)<(\w+)(?!\w)", text(t[a:b]))
        if m and m[3] in (m[1], m[2]):
            v = f.vars.get(m[1])
            if v and (v.ptr or not v.unsigned and re.search(r"\b(int|long|short)\b", v.type)):
                r.hit("C-UND-03", t[a].line, f, "", [m[1]])
