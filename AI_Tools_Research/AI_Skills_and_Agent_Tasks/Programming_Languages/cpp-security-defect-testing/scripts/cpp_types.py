"""Text, classes, inheritance and casts, union and variant, templates, undefined behavior, and numbers."""
import re

from cmodel import ids, text
from cpp_objects import old_standard, project_owners
from view import ID, IS, plain, short

BYTES = r"(char|unsigned char|uint8_t|std::byte|byte|BYTE|void|int8_t|u8|quint8|std::uint8_t|signed char)"
SCALAR = re.compile(r"^(const )?(unsigned |signed )?(bool|char|short|int|long|long long|unsigned|float|double|size_t|ssize_t|u?int(8|16|32|64)_t|std::u?int(8|16|32|64)_t|std::size_t|DWORD|WORD|BYTE|BOOL|UINT|HANDLE|qint\d+|quint\d+)( int)?$")
MAY_BE_NULL = r"(?:std::)?(?:getenv|strchr|strrchr|strstr|sqlite3_column_text|PQgetvalue|mysql_error|dlerror|strtok|cJSON_GetStringValue|xmlGetProp|XMLString::transcode|SSL_get_cipher|curl_easy_escape|GetCommandLineA|setlocale|inet_ntop|attribute)"
C_TEXT = {"strlen", "atoi", "atof", "atol", "strtol", "strtod", "strtoul", "strcmp", "strcpy", "fopen", "puts", "printf", "open", "system", "strstr", "strchr", "sscanf", "CreateFileA", "OutputDebugStringA", "getaddrinfo", "inet_pton", "setenv", "getenv", "sqlite3_exec", "strcat", "strncmp", "strdup", "std::ifstream", "std::ofstream"}
FIELD = re.compile(r"(?i)(limit|max|min|enable|verify|require|timeout|auth|safe|interlock|check|allow|trip)")
SMALL = re.compile(r"\b(char|short|u?int8_t|u?int16_t|BYTE|WORD|byte|quint8|quint16|qint16)\b")


def run(r, u, project, views):
    for x in views:
        for part in (strings, casts, variants, templates, undefined, numbers, special):
            part(r, u, x, project)
    for c in u.classes:
        shape(r, u, c, project)
        family(r, u, c, project)
    file_level(r, u, project, views)


def strings(r, u, x, project):
    f, t = x.f, x.t
    for c in f.calls:
        for a in c.args:
            m = re.fullmatch(rf"({ID})\.data\(\)", text(a))
            if m and c.name in C_TEXT and IS["view"].search(x.type(m[1])) and not (c.name == "printf" and ".*" in text(c.args[0])):
                r.hit("CPP-STR-01", c.line, f, f"{m[1]} is a view, and {c.name} reads up to a zero byte", [m[1]])
        n = c.name
        if n in ("read", "recv", "strcpy", "memcpy", "strcat", "fread", "GetWindowTextA", "->read", "->recv", "sprintf", "snprintf") and c.args:
            to = text(c.args[1] if n in ("read", "recv") and len(c.args) > 1 else c.args[0])
            m = re.fullmatch(rf"(?:\(char\*\)|const_cast<char ?\*>\()({ID})\.(c_str|data)\(\)\)?|&({ID})\[0\]|({ID})\.data\(\)", to)
            who = m and (m[1] or m[3] or m[4])
            v = f.vars.get(who) if who else None
            if who and IS["string"].search(x.type(who)) and (m[2] == "c_str" or v is not None and not v.param and not v.init and not x.has(rf"{who} \. (?:resize|assign|append) \( ", 0, c.pos) and x.assigned(who, 0, c.pos) is None):
                r.hit("CPP-STR-03", c.line, f, f"{who} has no room of its own yet" if m[2] != "c_str" else "the text of a std::string is changed through c_str()", [who])
        if re.fullmatch(r"(->|\w+::)*(regex_match|regex_search|regex_replace)", n) and c.args:
            m = re.match(rf"^({ID})", text(c.args[0]))
            v = x.var(m[1]) if m else None
            if v is not None and (v.param or m[1] in project.taint[id(f)]) and not x.has(rf"{m[1]} \. (?:size|length) \( \) (?:>|<|>=|<=) ", 0, c.pos):
                r.hit("CPP-STR-10", c.line, f, f"nothing limits the length of {m[1]}", [m[1]])
        if n in ("std::stoi", "std::stol", "std::stoul", "std::stoll", "std::stoull", "std::stod", "std::stof", "stoi", "stod") and len(c.args) == 1:
            m = re.match(rf"^({ID})", text(c.args[0]))
            v = x.var(m[1]) if m else None
            if x.outside(c.args[0]) or v is not None and v.param:
                r.hit("CPP-STR-07", c.line, f, f"{n} stops at the first odd character and says nothing", [m[1]] if m else [])
        if n in ("std::vformat", "fmt::vformat", "fmt::runtime", "boost::format", "wxString::Format") and c.args and len(c.args[0]) == 1 and c.args[0][0].kind == "id" and re.search(r"string|view|char|auto|CStr", x.type(c.args[0][0].text)):
            r.hit("CPP-STR-09", c.line, f, f"{n} gets its format from {text(c.args[0])[:40]}", ids(c.args[0]))
        if c.member in ("Format", "AppendFormat", "sprintf", "asprintf", "Printf") and c.args and c.args[0] and c.args[0][0].kind == "id" and not re.match(r"^(_T|L|TEXT|_|IDS_|tr|wxT)\b", c.args[0][0].text) and IS["string"].search(x.type(c.obj)):
            r.hit("CPP-STR-09", c.line, f, f"{c.obj}.{c.member} gets its format from {text(c.args[0])[:40]}", ids(c.args[0]))
        if n == "MultiByteToWideChar" and len(c.args) > 1 and text(c.args[1]) == "0":
            r.hit("CPP-STR-08", c.line, f, "broken text is accepted: MB_ERR_INVALID_CHARS is not set")
        if c.member in ("toLatin1", "toAscii", "toLocal8Bit") and re.search(r"(?i)file|path|user|name|send|write|passw", " ".join(q.text for q in t[f.statement(c.pos)[0]:f.statement(c.pos)[1]])):
            r.hit("CPP-STR-08", c.line, f, f"{c.member} replaces what it cannot show")
        if n in ("fopen", "open", "system", "CreateFileA", "connect", "execl", "opendir", "remove", "stat", "std::ifstream", "std::ofstream") and c.args:
            m = re.fullmatch(rf"({ID})\.c_str\(\)", text(c.args[0]))
            if m and x.outside(c.args[0]) and x.has(rf"{m[1]} \. (?:ends_with|starts_with|find|rfind|substr|compare|size|length) \( ", 0, c.pos) and "'\\0'" not in u.source:
                r.hit("CPP-STR-04", c.line, f, f"{m[1]} was checked as a whole, and {n} sees it only up to the first zero byte", [m[1]])
    for i, m in x.find(rf"(?:std::)?(?:string|string_view|wstring)(?: {ID})? [({{=] ({MAY_BE_NULL}) \( "):
        r.hit("CPP-STR-02", x.line(i), f, f"{m[1].replace('std::', '')} can return NULL")
    for v in f.every:
        if v.pos >= 0 and v.init and re.fullmatch(r"(std::)?(string|string_view|wstring)", v.base) and text(v.init) in ("nullptr", "NULL", "0"):
            r.hit("CPP-STR-02", v.line, f, f"{v.name} is made from {text(v.init)}", [v.name])
        m = re.fullmatch(rf"({ID})\.begin\(\),\1\.end\(\)", text(v.init)) if v.init else None
        if m and re.fullmatch(r"(std::)?string", v.base) and re.search(r"wstring|u16string|u32string", x.type(m[1])):
            r.hit("CPP-STR-08", v.line, f, f"each character of {m[1]} is cut to one byte", [v.name, m[1]])
    for i, m in x.find(rf"(?:std::)?cin >> ({ID}) "):
        v = x.var(m[1])
        if v is not None and v.array and "char" in v.type and not u.has(r"setw|\. width"):
            r.hit("CPP-STR-05", x.line(i), f, f"{m[1]} has {text(v.array[0])} characters" + (", checked only from C++20 on" if old_standard(project, 20) else ""), [m[1]])
    for i, m in x.find(rf"({ID}) = ({ID}) (?:\.|->) (?:find|rfind|find_first_of|find_last_of|find_first_not_of|find_last_not_of) \( "):
        n = m[1]
        if IS["string"].search(x.type(m[2])) or IS["view"].search(x.type(m[2])):
            end = f.statement(i)[1]
            use = next((j for j, _ in x.find(rf"(?:{m[2]} \. (?:substr|erase|insert|replace) \( [^;]*?{n} |{m[2]} \[ {n} )", end)), None)
            if use is not None and not x.tested(n, end, use):
                r.hit("CPP-STR-06", x.line(use), f, f"{n} is npos when nothing was found", [n, m[2]])
    for i, m in x.find(rf"({ID}) \. substr \( (?:[^;()]*, )?{ID} \. (?:find|rfind|find_first_of|find_last_of) \( "):
        r.hit("CPP-STR-06", x.line(i), f, "the result of the search is used at once", [m[1]])
    for i, m in x.find(rf"({ID}) (=|\+=) (\d+|{ID}) ;"):
        if IS["string"].search(x.type(m[1])) and "QString" not in x.type(m[1]):
            v = x.var(m[3]) if not m[3].isdigit() else None
            if m[3].isdigit() or v is not None and not v.ptr and not v.array and re.search(r"^(const )?(unsigned |signed )?(int|short|long|size_t|u?int(8|16|32|64)_t|double|float|unsigned)$", x.type(m[3])):
                r.hit("CPP-STR-11", x.line(i), f, f"{m[3]} is a number, and {m[1]} gets one character", [m[1]])
    for i, m in x.find(r'(?:setlocale \( LC_ALL|std::locale::global \( std::locale|std::locale::global) .{0,4}""'):
        r.hit("CPP-STR-12", x.line(i), f, "numbers, order and letters now depend on the settings of the computer")
    for i, m in x.find(r"(?:strcoll|localeAwareCompare|CompareStringA?) \( "):
        if any(a <= i < b for _, a, b, _ in f.conds) or re.search(r"sort|operator<|less", f.name):
            r.hit("CPP-STR-12", x.line(i), f, "the order changes with the language of the computer")


# ---------------------------------------------------------------- casts and virtual functions
def casts(r, u, x, project):
    f, t = x.f, x.t
    for i, m in x.find(rf"(?:(static_cast|dynamic_cast|reinterpret_cast|const_cast)<([^ ]*)> \( |\( ((?:const )?(?:struct )?[\w:]+(?: const)?) \* \) (?=& |{ID} ))"):
        kind, to = m[1] or "C cast", (m[2] or m[3] + "*").replace("\1", " ").strip()
        a = i + 1 if m[1] else None
        inner = t[i + 2:f.match.get(i + 1, i + 2)] if a else t[f.match.get(i, i) + 1:f.match.get(i, i) + 2 + (t[min(f.match.get(i, i) + 1, len(t) - 1)].text == "&")]
        s = text(inner)
        goal = project.classes.get(short(re.sub(r"[*&]|\bconst\b|\bstruct\b", "", to).strip()))
        root = re.match(rf"^&?({ID})", s)
        v = x.var(root[1]) if root else None
        from_ = short(x.type(root[1]).replace(" *", "")) if root else ""
        ptr = to.endswith(("*", "&"))
        if kind in ("static_cast", "C cast") and goal is not None and ptr and v is not None and re.fullmatch(rf"&?{ID}|\*{ID}", s) and from_ in {b.short for b in project.ancestors(goal)}:
            if not x.has(r"(?:dynamic_cast|typeid|type|kind|Type|getType|classof|isa|is\w*)\b", max(0, i - 40), i) and f.short != "operator=":
                r.hit("CPP-POL-02", x.line(i), f, f"nothing here shows that the {from_} is a {goal.short}", [root[1]])
        if kind == "dynamic_cast" and to.endswith("*") and not s.startswith("&"):
            e = f.match.get(i + 1, i)
            if e + 1 < len(t) and t[e + 1].text == "->":
                r.hit("CPP-POL-03", x.line(i), f, "the result is used at once")
            else:
                got = re.search(rf"({ID}) = $", x.s[:m.start()])
                if got:
                    use = next((j for j, _ in x.find(rf"(?:{got[1]} ->|\* {got[1]}) ", e)), None)
                    if use is not None and not x.tested(got[1], x.index.get(got.start(1), i), use):
                        r.hit("CPP-POL-03", x.line(use), f, f"{got[1]} is NULL when the object is another class", [got[1]])
        if kind in ("reinterpret_cast", "C cast") and ptr:
            source = x.type(root[1]) if root else ""
            byte = bool(re.search(rf"\b{BYTES}\b", source)) and "*" in source or v is not None and bool(v.array) and bool(re.search(rf"\b{BYTES}\b", v.type)) or bool(re.search(r"(vector|span|array|string|QByteArray)", source)) and ".data()" in s
            if re.search(r"^(const )?void \*$", source) and not any(re.search(r"(?i)len|size|count|^n$|bytes", p.name) for p in f.params):
                byte = False        # the argument of a callback, not bytes from outside
            aim = re.sub(r"[*&]|\bconst\b|\bvolatile\b", "", to).strip()
            if re.match(r"^\(?0x[0-9a-fA-F]{5,}", s) or re.fullmatch(r"[A-Z][A-Z0-9_]*(_BASE|_ADDR|_REG)(\+\w+)?", s):
                if "volatile" not in to:
                    r.hit("CPP-EMB-05", x.line(i), f, f"{s[:40]} is read as {to}")
            elif byte and goal is not None or byte and kind == "reinterpret_cast" and re.search(r"(Header|Hdr|Frame|Packet|Message|Msg|Pdu|_t|int|short|long|float|double)$", aim) and not re.fullmatch(BYTES, aim):
                near = [n for n in ids(inner)] + [p.name for p in f.params if re.search(r"(?i)len|size|count|^n$|bytes", p.name)]
                before = " ".join(q.text for k, a2, b2, _ in f.conds if a2 < i for q in t[a2:b2])
                if not re.search(rf"sizeof \( ?(\w+::)*{re.escape(short(aim))}|sizeof \( \* ", before) and not any(re.search(rf"\b{re.escape(n)}\b[^&|]*(<|>)", before) for n in near):
                    r.hit("CPP-SER-03", x.line(i), f, f"nothing compares the number of bytes with sizeof({aim})", [root[1]] if root else [])
            elif kind == "reinterpret_cast" and not re.fullmatch(rf"{BYTES}|sockaddr\w*|FARPROC|.*\(\*?\).*|HMENU|LPARAM|WPARAM|LPVOID|uintptr_t|intptr_t", aim) and source and not re.search(r"^(void|LPVOID|PVOID|LPCVOID|FARPROC|u?intptr_t|LPARAM|WPARAM|LRESULT)\b", source) and "&" not in s[:1] + "x" and re.fullmatch(ID, s) and short(aim) != from_ and from_ not in project.enums:
                r.hit("CPP-POL-04", x.line(i), f, f"from {source.replace(' *', '*')} to {to}", [root[1]])
        if kind == "const_cast" and "const" not in to:
            if re.search(r"\.(c_str|data)\(\)$", s) or "->first" in s or re.match(r"^\*\w+$", s) and "iterator" in x.type(s[1:]):
                pass
            elif s == "this":
                r.hit("CPP-CLS-13", x.line(i), f, "const is removed from this")
            else:
                r.hit("CPP-POL-05", x.line(i), f, s[:60], [root[1]] if root else [])
        if kind in ("static_cast", "C cast") and "*" not in to and "&" not in to and short(to) in project.enums:
            n = root[1] if root and re.fullmatch(rf"{ID}(\[.*\])?|{ID}(\.|->){ID}", s) else None
            if n and v is not None and (v.param or n in project.taint[id(f)]) and not f.limited(n, i) and not f.limited_text(inner, i) and v.base != short(to) and short(v.base) not in project.enums:
                r.hit("CPP-UNI-05", x.line(i), f, f"{s[:40]} becomes a {short(to)}", [n])
    for i, m in x.find(r"\( ([\w:]+) \) (\w+) (?:\[|\.|->|;|\)|,)"):
        if short(m[1]) in project.enums and m[2] in f.vars:
            v = f.vars[m[2]]
            if (v.param or m[2] in project.taint[id(f)]) and not f.limited(m[2], i) and short(v.base) not in project.enums:
                r.hit("CPP-UNI-05", x.line(i), f, f"{m[2]} becomes a {short(m[1])}", [m[2]])
    c = x.cls
    if (f.ctor or f.dtor) and c is not None and not c.final:
        helpers = [(d, project.bodies(c, d.name)) for d in f.calls if not d.name.startswith("->")]
        for d in f.calls:
            if "::" in d.name or d.name.startswith("->") or any(l.body < d.pos < l.end for l in f.lambdas):
                continue
            how = project.method(c.short, d.name)
            if how is not None and how.virtual:
                r.hit("CPP-POL-12" if how.pure else "CPP-POL-06", d.line, f, f"{d.name} is {'pure virtual' if how.pure else 'virtual'} in {c.short}")
        for d, bodies in helpers:
            for g in bodies[:1]:
                deep = next((e for e in g.calls if not e.name.startswith("->") and (h := project.method(c.short, e.name)) is not None and h.pure), None)
                if deep is not None:
                    r.hit("CPP-POL-12", d.line, f, f"{d.name} calls {deep.name}, which has no body in {c.short}")
    for p in f.params:
        k = project.classes.get(short(p.base))
        if k is not None and not p.ref and not p.ptr and "<" not in p.type and any(m.virtual for m in k.methods) and project.derived.get(k.short) and f.short not in ("operator=",):
            r.hit("CPP-POL-07", p.line, f, f"{p.name} is a copy of the {k.short} part only", [p.name])
        if re.search(rf"\b(typename|class)( \.\.\.)? {re.escape(short(p.base))}\b", f.mark + (c.mark if c is not None else "")):
            continue
        if k is not None and p.ptr == 1 and project.derived.get(k.short) and not k.final and x.has(rf"(?:{p.name} \[ |{p.name} \+ |\+\+ {p.name} |{p.name} \+\+ )"):
            r.hit("CPP-POL-08", p.line, f, f"{p.name} walks in steps of {k.short}, and its derived classes may be larger", [p.name])
    for v in f.every:
        if v.pos < 0:
            continue
        m = re.search(r"\b(?:vector|list|deque|array)<([\w:]+)[,>]", v.type)
        k = project.classes.get(short(m[1])) if m else None
        if k is not None and any(q.virtual for q in k.methods) and project.derived.get(k.short):
            r.hit("CPP-POL-07", v.line, f, f"{v.name} keeps only the {k.short} part of each object", [v.name])
        n = re.match(r"^new ([\w:]+)\[", text(v.init)) if v.init else None
        k = project.classes.get(short(v.base))
        if n and k is not None and short(n[1]) != k.short and v.ptr:
            r.hit("CPP-POL-08", v.line, f, f"an array of {short(n[1])} behind a pointer to {k.short}", [v.name])
        k = project.classes.get(short(v.base))
        if k is not None and not v.ptr and not v.ref and v.init and len(v.init) == 1 and k.short in {b.short for b in project.ancestors(project.classes[short(x.type(v.init[0].text))])} if v.init and len(v.init) == 1 and short(x.type(v.init[0].text)) in project.classes else False:
            r.hit("CPP-POL-07", v.line, f, f"{v.name} keeps only the {k.short} part of {v.init[0].text}", [v.name])
    for i, m in x.find(rf"({ID}) \[ (.{{1,80}}?) \] \( "):
        part = t[i + 2:f.match.get(i + 1, i + 2)]
        value = project.message_value(f, part) or next((n for n in ids(part) if n in project.taint[id(f)]), None)
        if value and not f.limited(value, i) and not f.limited_text(part, i) and not IS["map"].search(x.type(m[1])) and t[i - 1].text not in ("new",):
            r.hit("CPP-POL-15", x.line(i), f, f"{text(part)[:40]} chooses the function", [m[1], value])
    for i, m in x.find(r"reinterpret_cast<([^ ]*)> \( (.{{1,60}}?) \)"):
        part = t[i + 2:f.match.get(i + 1, i + 2)]
        value = project.message_value(f, part)
        v = x.var(value) if value else None
        if value and v is not None and not v.ptr and not v.array and m[1].endswith("*") and "&" not in text(part) and re.search(r"int|long|size_t|DWORD", v.type):
            r.hit("CPP-POL-15", x.line(i), f, f"{value} from a message becomes a pointer", [value])
    for i, m in x.find(r"(?:static_cast<|reinterpret_cast<)[^ ]*::\*[^ ]*> \( & ([\w:]+) \)"):
        r.hit("CPP-POL-16", x.line(i), f, f"&{m[1]} is used as a member of another class")
    for d in f.calls:
        if d.name == "offsetof" and d.args and project.classes.get(short(text(d.args[0]))) is not None:
            k = project.classes[short(text(d.args[0]))]
            if k.bases or any(q.virtual for q in k.methods):
                r.hit("CPP-POL-16", d.line, f, f"offsetof is not defined for {k.short}, which has bases or virtual functions")


def variants(r, u, x, project):
    f, t = x.f, x.t
    wrote = {}
    for i, m in x.find(rf"({ID}) \. ({ID}) (=|.) "):
        v = x.var(m[1])
        k = project.classes.get(short(v.base)) if v is not None else None
        if k is None or k.kind != "union" or k.member(m[2]) is None:
            continue
        if m[3] == "=":
            wrote[m[1]] = (m[2], i)
        elif m[1] in wrote and wrote[m[1]][0] != m[2]:
            r.hit("CPP-UNI-01", x.line(i), f, f"{wrote[m[1]][0]} was written on line {x.line(wrote[m[1]][1])}, {m[2]} is read", [m[1]])
    for c in f.calls:
        m = re.match(r"^(?:std::)?(get|any_cast)<(.+)>$", c.name)
        if m and c.args and len(c.args[0]) == 1:
            n = c.args[0][0].text
            kind = x.type(n)
            if (IS["variant"].search(kind) or m[1] == "any_cast") and "&" not in text(c.args[0]) and not x.has(rf"(?:std::)?holds_alternative<[^ ]*> \( {n} \)|{n} \. (?:index|has_value|type) \( \)", 0, c.pos) and not x.in_try(c.pos):
                r.hit("CPP-UNI-02", c.line, f, f"{n} can hold something else", [n])
        if c.member == "value" and not c.args and IS["optional"].search(x.type(c.obj)) and not x.tested(c.obj, 0, c.pos) and not x.in_try(c.pos) and not x.has(rf"{re.escape(c.obj)} \. has_value \( \)", 0, c.pos):
            r.hit("CPP-UNI-02", c.line, f, f"{c.obj}.value() throws when it is empty", [c.obj])
    for v in list(f.vars.values()):
        kind = x.type(v.name)
        if IS["optional"].search(kind) and not v.ptr:
            use = next((i for i, _ in x.find(rf"(?:{v.name} ->|\* {v.name}) ", max(0, v.end if v.pos >= 0 else 0)) if not (t[i].text == "*" and i and (t[i - 1].kind in ("id", "num") and t[i - 1].text not in ("return", "co_return") or t[i - 1].text in (")", "]")))), None)
            if use is not None and not x.tested(v.name, 0, use) and not x.has(rf"{v.name} \. has_value \( \)", 0, use) and x.assigned(v.name, max(0, v.pos + 1), use) is None and not (v.init and v.how != "=" ):
                r.hit("CPP-UNI-03", x.line(use), f, f"{v.name} can be empty", [v.name])
        if IS["variant"].search(kind) and not v.ptr and "valueless_by_exception" not in u.source:
            into = next((i for i, _ in x.find(rf"{v.name} (?:= |\. emplace)") if x.in_try(i) and i > v.pos + 1), None)
            if into is not None:
                end = next((b for a, b in f.match.items() if t[a].text == "{" and a < into < b and a and t[a - 1].text == "try"), None)
                use = next((j for j in x.uses(v.name, end)), None) if end else None
                if use is not None:
                    r.hit("CPP-UNI-04", x.line(use), f, f"{v.name} has no value at all when line {x.line(into)} throws", [v.name])


def templates(r, u, x, project):
    f, t = x.f, x.t
    if f.ctor and "template" in f.mark and len(f.params) == 1 and f.params[0].ref == "&&" and re.search(rf"\b(typename|class)( \.\.\.| ?\.\.\.)? ?{re.escape(short(f.params[0].base))}\b", f.mark) and not re.search(r"requires|enable_if", f.mark + f.tail):
        r.hit("CPP-TMP-01", f.line, f, f"it also takes a {f.short} that is not const", [f.params[0].name])
    if "template<>" in f.mark.replace(" ", "") and not u.path.lower().endswith((".h", ".hpp", ".hh", ".hxx", ".inl", ".ipp", ".tpp")):
        base = re.sub(r"<.*?>", "", f.name)
        home = next((g for g in project.functions.get(base, []) + project.members.get(f.short, []) if g is not f and "template" in g.mark and g.unit.path != u.path), None)
        if home is not None and not any(w.has(rf"template\s*<>[^;{{]*\b{re.escape(re.sub(r'<.*', '', f.short))}\b[^;{{]*;") for w in project.units if w.path != u.path):
            r.hit("CPP-TMP-02", f.line, f, f"{home.unit.path} does not mention it, so other files use the general one")
    for c in f.calls:
        if c.name in ("move", "forward") or re.match(r"^forward<", c.name):
            if not u.has(r"\b(void|auto|int|bool)\s+(move|forward)\s*\(") and not f.cls:
                r.hit("CPP-TMP-04", c.line, f, f"{c.name.split('<')[0]} without std:: takes whatever the types bring along")
        if c.name in ("printf", "fprintf", "sprintf", "snprintf", "syslog", "Log", "TRACE", "wprintf") or c.member in ("Format", "printf", "sprintf"):
            for a in c.args[1:]:
                if len(a) == 1 and a[0].kind == "id" and re.fullmatch(r"(const )?(std::)?(string|wstring|string_view|vector<.*|optional<.*)|QString", x.type(a[0].text)):
                    r.hit("CPP-TMP-05", c.line, f, f"{a[0].text} is an object, not a character pointer", [a[0].text])
                    break
    if f.t and re.search(rf"\b{re.escape(f.short)}\s*\([^;{{}}()]*\.\.\.\s*\)", u.lines[f.line - 1]) and "template" not in f.mark and not any(a < f.line < b for a, b in u.externs):
        r.hit("CPP-TMP-05", f.line, f, "it takes any number of values of any type")
    tail = [(i, m) for i, m in x.find(r"else if constexpr \( ")]
    if tail or x.has(r"if constexpr \( "):
        for i, m in tail[-1:]:
            e = f.after(f.match.get(i + 3, i))[1]
            if e + 1 >= len(t) or t[e + 1].text != "else":
                r.hit("CPP-TMP-09", x.line(i), f, "a type that is not listed goes through and nothing happens")


def ends(f, a, b):
    """Does this block always leave with return, throw or a call that never comes back?"""
    t, i = f.t, a
    while i < b:
        w = t[i].text
        if w == "{" and i in f.match:
            if ends(f, i + 1, f.match[i]):
                return True
            i = f.match[i] + 1
            continue
        if w == "if":
            k = i + 1 + (t[i + 1].text == "constexpr")
            x, y = f.after(f.match.get(k, k))
            one = ends(f, x + (t[min(x, len(t) - 1)].text == "{"), y + (t[min(x, len(t) - 1)].text != "{"))
            i = y + 1
            if i < b and t[i].text == "else":
                j = i + 1
                if t[j].text == "if":
                    e = chain_end(f, j)
                    two = ends(f, j, e + 1)
                    i = e + 1
                elif t[j].text == "{":
                    two, i = ends(f, j + 1, f.match[j]), f.match[j] + 1
                else:
                    e = f.statement(j)[1]
                    two, i = ends(f, j, e + 1), e + 1
                if one and two:
                    return True
            continue
        if w in ("for", "while", "switch", "do", "try", "asm", "__asm", "goto", "__try") or t[i].kind == "id" and (w.isupper() or w.startswith(("Q_", "BOOST_", "__", "asm"))):
            if w in ("while", "for"):
                k = i + 1
                s = text(t[k + 1:f.match.get(k, k)])
                if s in ("true", "1") or w == "for" and re.fullmatch(r"[^;]*;;[^;]*", s):
                    return True
                i = f.after(f.match.get(k, k))[1] + 1
                continue
            return True         # not judged
        e = i
        while e < b and t[e].text != ";":
            e = f.match.get(e, e) + 1
        if w in ("return", "throw", "co_return", "co_await", "co_yield") or re.search(r"(?i)abort|exit|terminate|unreachable|fatal|panic|rethrow|throw|raise|fail|longjmp|assert", w):
            return True
        if any(q.text in ("co_await", "co_yield") for q in t[i:e]):
            return True
        i = e + 1
    return False


def chain_end(f, i):
    k = i + 1 + (f.t[i + 1].text == "constexpr")
    e = f.after(f.match.get(k, k))[1]
    if e + 1 < len(f.t) and f.t[e + 1].text == "else":
        j = e + 2
        return chain_end(f, j) if f.t[j].text == "if" else f.match[j] if f.t[j].text == "{" else f.statement(j)[1]
    return e


def undefined(r, u, x, project):
    f, t = x.f, x.t
    kind = f.ret.strip()
    if kind and "!" not in f.name + kind and not re.search(r"^(static |inline |constexpr |extern )*void\b(?! ?\*)|^auto$|^$|^decltype|enable_if|void_t|friend void|[A-Z_]{4,}|\boperator\b", kind) and not f.ctor and not f.dtor and "operator " not in f.name and f.short != "main" and t and not getattr(f, "handlers", None) and not ends(f, 0, len(t)):
        r.hit("CPP-UND-05", f.end_line, f, f"{f.name} should return {kind[:40]}")
    for k, a, b, word in f.conds:
        s = text(t[a:b])
        if word == "while" and k and t[k - 1].text == "}" and any(b2 == k - 1 and a2 and t[a2 - 1].text == "do" for a2, b2 in f.match.items()):
            continue
        if word == "while" and re.fullmatch(rf"!?{ID}(==\w+|!=\w+)?", s):
            n = ids(t[a:b])[:1]
            v = x.var(n[0]) if n else None
            start, end = f.after(b)
            empty = end - start <= 1 and t[min(start, len(t) - 1)].text in ("{", ";")
            if v is not None and empty and not re.search(r"volatile|atomic", v.type) and not v.ptr:
                r.hit("CPP-UND-07", t[k].line, f, f"{n[0]} is not volatile or atomic, so it may be read only once", n)
        if word == "if" and (re.fullmatch(r"!this|this(==|!=)(nullptr|NULL|0)|(nullptr|NULL)(==|!=)this", s) or re.fullmatch(rf"!?&{ID}((==|!=)(nullptr|NULL|0))?", s) and (v := x.var(re.search(ID, s)[0])) is not None and v.ref):
            r.hit("CPP-UND-09", t[k].line, f, s)
    for c in f.calls:
        if c.name in ("std::unreachable", "__builtin_unreachable", "__assume", "unreachable", "__builtin_assume", "Q_UNREACHABLE", "llvm_unreachable"):
            r.hit("CPP-UND-08", c.line, f, c.name)
        if c.name.startswith(("std::launder", "std::start_lifetime_as", "launder<")):
            r.hit("CPP-UND-10", c.line, f, c.name)
        if c.name == "va_start" and len(c.args) == 2:
            v = f.vars.get(text(c.args[1]))
            if v is not None and (v.ref or re.search(r"^(const )?(char|short|float|bool|u?int(8|16)_t)$", v.type) and not v.ptr):
                r.hit("CPP-UND-14", c.line, f, f"{v.name} is {'a reference' if v.ref else 'a ' + v.type}, which va_start cannot take", [v.name])
        if c.name in ("qsort", "bsearch", "pthread_create", "atexit", "signal", "sigaction", "CreateThread") and any(re.fullmatch(r"&?\w+(::\w+)+", text(a)) and not text(a).startswith("std::") for a in c.args):
            r.hit("CPP-UND-14", c.line, f, f"{next(text(a) for a in c.args if '::' in text(a))} has C++ linkage")
    for i, q in enumerate(t):
        if "[[assume" in q.mark:
            r.hit("CPP-UND-08", q.line, f, "[[assume]]")
        if q.text in ("sizeof", "typeid") and i + 1 in f.match and any(z.text in ("++", "--", "=", "+=") for z in t[i + 2:f.match[i + 1]]) or q.text.startswith(("decltype(", "noexcept(")) and re.search(r"\+\+|--|[^=!<>]=[^=]", q.text):
            r.hit("CPP-UND-13", q.line, f, text(t[i:f.match.get(i + 1, i) + 1])[:60])
    for i, m in x.find(rf"((?:std::|[A-Z])[\w:<>,]*) ({ID}) \( (\) ;|(?:std::|[A-Z])[\w:<>,]* \( \) \) ;)"):
        if f.starts(i) and (m[1].startswith("std::") or short(m[1]) in project.classes) and (m[3].startswith(")") or re.match(r"std::(?!move|forward|make_|to_)", m[3]) or m[3].split(" ")[0] in project.classes):
            r.hit("CPP-UND-11", x.line(i), f, f"{m[2]} is a function here, not an object", [m[2]])


def bare(k):
    """A class whose objects hold nothing after T x; or new T: no constructor, no first values, only numbers and pointers."""
    return k is not None and k.kind in ("struct", "class") and not k.has("ctor") and not k.bases and bool(k.members) and not any(v.init or v.how for v in k.members) and all(SCALAR.match(v.type) or v.ptr for v in k.members)


def fresh(r, x, project):
    """new int[8] holds nothing yet; new int[8]() holds zeros."""
    f, t = x.f, x.t
    for v in f.vars.values():           # T x; without braces
        if v.param or v.ref or v.ptr or v.init or v.how or v.pos < 0 or v.name in f.twice or re.search(r"\b(static|extern|auto|thread_local)\b", v.type) or not bare(project.classes.get(short(v.base))):
            continue
        for j in x.uses(v.name, v.pos):
            if v.array and t[j + 1].text == "[":
                e = f.match.get(j + 1, j) + 1
            else:
                e = j + 1
            if t[e].text == "." and t[e + 1].kind == "id" and t[e + 2].text not in ("=", ".", "[", "(", "->") and t[j - 1].text not in ("&", ">>", "++", "--") and not any(a <= j and w in ("while", "switch") for _, a, b, w in f.conds):
                call = next((c for c in f.calls if c.pos < j < c.end), None)
                g = project.look(call.name, x.u) if call else None
                if not (call and g is not None and any(p.ref for p in g.params)):
                    r.hit("CPP-UND-06", x.line(j), f, f"nothing was stored in {v.name} since line {v.line}", [v.name])
            break
    for i, m in x.find(rf"({ID}) = new ([\w:]+(?: (?:int|long|char|short))*)( \* ?)? ?(\[ [^;]*? \] )?;"):
        if not (m[3] or SCALAR.match(m[2]) or m[2] == "wchar_t" or bare(project.classes.get(short(m[2])))):
            continue
        n, half = m[1], False
        for j in x.uses(n, f.statement(i)[1]):
            before, nxt = t[j - 1].text, t[j + 1].text
            if x.exclusive(i, j):
                continue
            e = f.match.get(j + 1, j) + 1 if nxt == "[" else j + 1
            while t[e].text in (".", "->"):
                e += 2
            reads = (nxt in ("[", "->") or before == "*" and t[j - 2].text not in ("(", ",")) and t[e].text not in ("=", ">>") and before not in ("&", ">>", "++", "--") or before == "*" and t[j - 2].text in ("(", ",") and t[j + 1].text in (")", ",")
            part = nxt in ("[", "->") and t[e].text == "=" and any(w == "for" and f.after(b)[0] <= j <= f.after(b)[1] and re.search(r"/ ?2", text(t[a:b])) for _, a, b, w in f.conds)
            if part:
                half = True
                continue
            if reads:
                r.hit("CPP-UND-06", x.line(j), f, f"{n} was made with new on line {x.line(i)}, and nothing was stored" + (" in its second half" if half else ""), [n])
            break


def numbers(r, u, x, project):
    fresh(r, x, project)
    f, t = x.f, x.t
    floats = {v.name for v in f.vars.values() if re.fullmatch(r"(const )?(auto|double|float)", v.type) and v.init and re.search(r"\b(std::)?(stod|stof|strtod|atof|toDouble|from_chars|ntohf)\(", text(v.init))} | {n for n in project.taint[id(f)] if n in f.vars and re.fullmatch(r"(double|float)", f.vars[n].type)}
    finite = re.search(r"isfinite|isnan|isinf|qIsNaN|qIsFinite|_finite|fpclassify", x.s)
    for v in f.every:
        if v.pos < 0 or not v.init:
            continue
        s, kind = text(v.init), v.type
        if SMALL.search(kind) and "<" not in kind and not v.ptr and not v.array and re.search(r"(\.|->)(size|length|count)\(\)", s) and not re.search(r"<|>|\?|==", s) and v.how != "{":
            r.hit("CPP-NUM-01", v.line, f, f"a size goes into {v.base}", [v.name])
        if re.search(r"\b(double|float)\b", kind) and not v.ptr and re.fullmatch(r"\w+/\w+|\(\w+/\w+\).*", s):
            a, b = [w.strip("()") for w in re.split(r"/", s)][:2]
            whole = lambda w: w.isdigit() or re.search(r"^(const )?(unsigned |signed )?(int|long|short|size_t|u?int\d+_t|unsigned)$", x.type(w)) is not None
            if whole(a) and whole(re.sub(r"\W.*", "", b)):
                r.hit("CPP-NUM-08", v.line, f, "the rest is cut off before it becomes a real number", [v.name])
        if re.search(r"\b(u?int64_t|long long|size_t|std::size_t|quint64|qint64)\b", kind) and not v.ptr and re.fullmatch(r"\w+\*\w+(\*\w+)?", s):
            parts = s.split("*")
            if all(p.isdigit() or re.search(r"^(const )?(unsigned |signed )?(int|short|u?int32_t|unsigned|u?int16_t)$", x.type(p)) for p in parts) and not all(p.isdigit() for p in parts):
                r.hit("CPP-NUM-08", v.line, f, "the product is made with 32 bits and widened afterward", [v.name])
    for i, m in x.find(r"static_cast<([^ ]*)> \( (.{1,80}?) \)"):
        s = text(t[i + 2:f.match.get(i + 1, i + 2)])
        if SMALL.fullmatch(m[1].replace("\1", " ").replace("std::", "").replace("unsigned ", "").replace("const ", "")) and re.search(r"(\.|->)(size|length|count)\(\)$", s) and not re.search(r"size \( \) (>|<|<=|>=) ", x.s[:m.start()]):
            r.hit("CPP-NUM-01", x.line(i), f, f"{s} is cut to {m[1]}")
    for k, a, b, word in f.conds:
        s = text(t[a:b])
        m = re.search(rf"(\w+)(?:\.|->)size\(\)-({ID})(>|>=|<)[01](?!\d)", s)
        if m and x.var(m[2]) is not None:
            r.hit("CPP-NUM-02", t[a].line, f, f"{m[1]}.size() - {m[2]} is never negative; it wraps to a huge number", [m[1], m[2]])
        m = re.search(rf"\b({ID})(<|<=)(\w+)(?:\.|->)size\(\)", s)
        if word == "for":
            m = re.match(r"^(double|float) (\w+)=.*;.*;.*(\+=|-=)", s)
            if m:
                r.hit("CPP-NUM-07", t[a].line, f, f"{m[2]} counts in steps that cannot be stored exactly", [m[2]])
    for v in list(f.vars.values()):
        if re.search(r"\b(map|unordered_map|set)<(double|float)\b", v.type):
            r.hit("CPP-NUM-07", v.line, f, f"{v.name} uses a real number as its key", [v.name])
    for c in f.calls:
        n = c.name.replace("std::ranges::", "std::")
        if n in ("std::clamp", "std::min", "std::max", "qBound", "fmin", "fmax", "std::fmin") and not finite:
            hit = next((q for a in c.args for q in ids(a) if q in floats), None)
            if hit:
                r.hit("CPP-NUM-06", c.line, f, f"{hit} comes from outside and can be NaN", [hit])
        if c.member in ("resize", "reserve", "allocate") and c.args and re.fullmatch(rf"({ID})\*({ID})(\*\w+)?", text(c.args[0])):
            a, b = re.split(r"\*", text(c.args[0]))[:2]
            if all(x.var(w) is not None and x.var(w).param and re.search(r"\b(int|unsigned|u?int(16|32)_t|short|long)\b", x.var(w).type) for w in (a, b)) and not f.limited(a, c.pos):
                r.hit("CPP-NUM-03", c.line, f, f"{a} * {b} can wrap before it is used as a size", [a, b])
        if n == "memcpy" and len(c.args) == 3:
            m = re.fullmatch(rf"&({ID})", text(c.args[0]))
            v = f.vars.get(m[1]) if m else None
            if v is not None and re.search(r"\bu?int(16|32|64)_t$|^(int|long|short|unsigned)$", v.type) and x.outside(c.args[1]) and not u.has(r"(?i)ntoh|bswap|byteswap|endian|be(16|32|64)|le(16|32|64)|_be\b|_le\b|to_host|swap(16|32)"):
                r.hit("CPP-NUM-11", c.line, f, f"{v.name} is taken in the order of this processor", [v.name])
    for i, m in x.find(rf"new [\w:<>]+ \[ ({ID}) \* ({ID}) "):
        if all(x.var(w) is not None and x.var(w).param for w in (m[1], m[2])) and not f.limited(m[1], i):
            r.hit("CPP-NUM-03", x.line(i), f, f"{m[1]} * {m[2]} can wrap before it is used as a size", [m[1], m[2]])
    for i, m in x.find(r"(?:std::chrono::)?system_clock::now \( \)"):
        a, b = f.statement(i)
        s = " ".join(q.text for q in t[a:b + 1])
        saved = [v.name for v in f.vars.values() if v.init and "system_clock::now" in text(v.init)]
        if re.search(r"system_clock::now \( \) [-+] |wait_until|sleep_until|[-<>] (std::chrono::)?system_clock::now", s) or any(re.search(rf"\b\w+ - {n}\b", x.s) for n in saved):
            r.hit("CPP-NUM-09", x.line(i), f, "someone, or the time service, can set this clock back or forward")
            break
    for i, m in x.find(rf"({ID}) \. count \( \) [-+<>] ({ID}) \. count \( \)"):
        a, b = x.type(m[1]), x.type(m[2])
        if a and b and a != b and "chrono" in a + b:
            r.hit("CPP-NUM-09", x.line(i), f, f"{a} and {b}", [m[1], m[2]])


# ---------------------------------------------------------------- the special functions of a class
def special(r, u, x, project):
    f, t, c = x.f, x.t, x.cls
    for d in f.calls:
        if d.name in ("memset", "memcpy", "memmove", "ZeroMemory", "bzero", "RtlZeroMemory", "SecureZeroMemory") and d.args:
            to = text(d.args[0])
            k = c if to == "this" else None
            m = re.fullmatch(rf"&?({ID})", to)
            if k is None and m and (to.startswith("&") or (x.var(m[1]) is not None and x.var(m[1]).ptr)):
                k = project.classes.get(short(x.type(m[1]).replace(" *", "")))
            if k is not None and nontrivial(k, project):
                r.hit("CPP-CLS-07", d.line, f, f"{k.short} has {nontrivial(k, project)}", [m[1]] if m else [])
        if d.name == "memcmp" and len(d.args) == 3 and re.search(r"^sizeof\(?", text(d.args[2])):
            m = re.fullmatch(rf"&?({ID})", text(d.args[0]))
            k = project.classes.get(short(x.type(m[1]).replace(" *", ""))) if m else None
            if k is not None:
                r.hit("CPP-CLS-08", d.line, f, f"{k.short} may have unused bytes between its members", [m[1]])
    if c is None:
        return
    members = [v for v in c.members if "static" not in v.type]
    names = [v.name for v in members]
    said = " ".join([text(q) for _, q, _ in f.inits] + [n for n, _, _ in f.inits]) + " " + x.s
    if f.ctor:
        inits = {n: (q, line) for n, q, line in f.inits}
        delegates = any(short(n) == c.short for n in inits)
        copying = f.params and short(f.params[0].base) == c.short and f.params[0].ref
        init_calls = [d for d in f.calls if not d.name.startswith("->") and project.bodies(c, d.name)]
        reached = said + " ".join(" ".join(q.text for q in g.t) for d in init_calls for g in project.bodies(c, d.name))
        if not delegates and not re.search(r"(memset|ZeroMemory) \( (this|&)|\* this = ", x.s):
            for v in members:
                if not v.init and not v.how and (SCALAR.match(v.type.replace("mutable ", "")) or v.ptr) and not v.array and not v.ref and v.name not in inits and not re.search(rf"\b{re.escape(v.name)} (=|\. store|\[|>>)|>> {re.escape(v.name)}\b|& {re.escape(v.name)}\b", reached):
                    r.hit("CPP-CLS-04", f.line, f, f"{v.name} has no value after this constructor", [v.name])
        order = [n for n in inits if n in names]
        if order != sorted(order, key=names.index):
            for n, (q, line) in inits.items():
                if n in names:
                    late = next((w for w in ids(q) if w in names and names.index(w) > names.index(n) and w not in f.vars), None)
                    if late:
                        r.hit("CPP-CLS-05", line, f, f"{n} is made first, from {late}, which has no value yet", [n, late])
        else:
            for n, (q, line) in inits.items():
                late = next((w for w in ids(q) if n in names and w in names and names.index(w) > names.index(n) and w not in f.vars), None)
                if late:
                    r.hit("CPP-CLS-05", line, f, f"{n} is made before {late}", [n, late])
        for v in c.members:
            if "static" in v.type and "const" not in v.type and x.assigned(v.name, 0, len(t)) is not None and v.name not in f.vars:
                r.hit("CPP-CLS-15", x.line(x.assigned(v.name, 0, len(t))), f, f"every new {c.short} sets {v.name} again for all others", [v.name])
        if copying and f.params[0].ref == "&" and not f.params[0].const:
            r.hit("CPP-CLS-14", f.line, f, "", [f.params[0].name])
        missing(r, f, c, members, said, "copied" if f.params and copying and f.params[0].ref == "&" else "moved" if copying else None, delegates)
        self_ptr = next((v for v in members if (v.ptr or IS["view"].search(v.type) or "iterator" in v.type) and re.search(rf"\b{re.escape(v.name)} ?(=|\(|\{{) ?&? ?({'|'.join(re.escape(w.name) for w in members if w is not v and not w.ptr) or 'x^'})\b( \[ 0 \]| \. (data|begin|c_str) \( \)|\.(data|begin|c_str)\(\))?", x.s + " ".join(f"{n} ( {text(q)} )" for n, q, _ in f.inits))), None)
        if self_ptr is not None and not c.has("copy") and not c.has("move") and not any(re.search(r"(?i)noncopyable", b[2]) for b in c.bases):
            r.hit("CPP-LIF-10", self_ptr.line, None if u is not c.unit else None, f"{self_ptr.name} points into the object itself, and a copy points into the old one", [self_ptr.name]) if c.unit is u else None
    if f.short == "operator=" and f.params and short(f.params[0].base) == c.short:
        o = f.params[0].name
        gone = next((i for i, _ in x.find(r"(?:delete (?:\[ \] )?|free \( |CloseHandle \( |close \( )")), None)
        if gone is not None and f.params[0].ref == "&" and not re.search(rf"this (==|!=) (& {o}|std::addressof)|& {o} (==|!=) this|swap|if \( \w+ (==|!=) {o} \. \w+ \)", x.s):
            r.hit("CPP-CLS-03", x.line(gone), f, "assigning the object to itself releases what is then copied", [o])
        missing(r, f, c, members, said, "assigned", False)
    if f.short == "operator==" and f.params and (f.cls or len(f.params) == 2):
        missing(r, f, c, members, said, "compared", False)
    if f.short == "swap" and f.params:
        missing(r, f, c, members, said, "swapped", False)
    how = c.method(f.short) if not f.ctor else None
    if "const" in f.tail.split() and how is not None:
        loose = [v.name for v in c.members if "mutable" in v.type and not re.search(r"mutex|atomic|once_flag|CriticalSection", v.type)]
        for n in loose:
            i = next((i for i, _ in x.find(rf"(?:{n} (?:=|\+=|\+\+|--|\. (?:push_back|insert|clear|emplace|reset)|\[ [^\]]* \] =)|\+\+ {n}) ")), None)
            if i is not None and not re.search(r"lock_guard|scoped_lock|unique_lock|call_once|\. lock \(", x.s):
                r.hit("CPP-CLS-13", x.line(i), f, f"{n} is mutable and changed without a lock", [n])
    if f.access == "public" and re.search(r"[&*]\s*$", f.ret) and "const" not in f.ret and not f.name.startswith("operator") and "operator" not in f.short:
        m = re.fullmatch(rf" return (?:& )?({ID}) (?:\. (?:data|get) \( \) )?; ", x.s)
        v = c.member(m[1]) if m else None
        if v is not None and v.access in ("private", "protected") and not (v.ptr and "*" in f.ret and "&" not in f.ret) and not v.ref and not IS["smart"].search(v.type):
            r.hit("CPP-CLS-11", f.line, f, f"{v.name} is {v.access}", [v.name])
    for q in getattr(f, "handlers", []):
        if (f.ctor or f.dtor) and any(z.text in names for z in q):
            r.hit("CPP-CLS-17", q[0].line, f, next(z.text for z in q if z.text in names))


def missing(r, f, c, members, said, word, delegates):
    if word is None or delegates or re.search(r"\* this = |= default|swap \( (\* this|other|tmp)", said):
        return
    names = [v.name for v in members if not re.search(r"mutex|atomic|once_flag", v.type)]
    absent = [n for n in names if not re.search(rf"\b{re.escape(n)}\b", said)]
    if absent and len(absent) * 2 <= len(names) and not re.search(r"(?i)cache|debug|id|count|log", absent[0]):
        r.hit("CPP-CLS-06", f.line, f, f"{', '.join(absent[:4])} not {word}", absent[:4])


def nontrivial(c, project, deep=0):
    """What would be destroyed by writing zeros over the object, or an empty text."""
    if any(m.virtual for m in c.methods):
        return "virtual functions"
    v = next((v for v in c.members if not v.ptr and re.search(r"\b(string|wstring|vector<|map<|set<|list<|deque<|_ptr<|mutex|function<|QString|CString|optional<|thread)", v.type)), None)
    if v is not None:
        return f"the member {v.name} of type {v.base}"
    if deep < 4:
        for b in project.ancestors(c) + [project.classes[short(v.base)] for v in c.members if not v.ptr and short(v.base) in project.classes and short(v.base) != c.short]:
            got = nontrivial(b, project, deep + 1)
            if got:
                return f"{b.short} with {got}"
    return ""


def shape(r, u, c, project):
    hit = lambda rule, line, note="", names=(): r.hit(rule, line, None, note, names)
    has = {k: c.has(k) for k in ("ctor", "dtor", "copy", "copy=", "move", "move=")}
    if re.search(r"\b(ref|value)\s+(class|struct)\b", u.lines[c.line - 1]):
        return          # C++/CLI: .NET rules, see the Windows checks
    locked = any(re.search(r"(?i)noncopyable|Uncopyable|QObject|boost::noncopyable", b[2]) for b in c.bases) or bool(re.search(r"DISALLOW_COPY|Q_DISABLE_COPY|DISABLE_COPY|NONCOPYABLE", "\n".join(u.lines[c.line - 1:c.end_line])))
    raw = [v for v in c.members if v.ptr and "static" not in v.type]
    ending = next((g for g in project.bodies(c) if g.dtor), None)
    freed = []
    if ending is not None:
        s = " " + " ".join(q.text for q in ending.t) + " "
        freed = [v for v in c.members if re.search(rf" (delete (\[ \] )?|free \( |fclose \( |close \( |CloseHandle \( |RegCloseKey \( |closesocket \( |dlclose \( |SSL_free \( |\w+_destroy \( &? ?|\w+_close \( |\w+_free \( ){re.escape(v.name)} ", s)]
    if freed and not locked and not any(has[k] for k in ("copy", "copy=", "move", "move=")):
        hit("CPP-CLS-01", c.line, f"the destructor releases {freed[0].name}, and a copy releases it again", [v.name for v in freed])
    elif not locked and (raw or freed):
        lone = [a for a, b in (("copy", "copy="), ("copy=", "copy"), ("move", "move="), ("move=", "move")) if has[a] and not has[b]]
        if lone or freed and (not has["copy"]) != (not has["copy="]) or (has["copy"] or has["copy="]) and not has["dtor"] and freed == [] and raw and project_owners(project, c.short):
            word = {"copy": "a copy constructor without a copy assignment", "copy=": "a copy assignment without a copy constructor", "move": "a move constructor without a move assignment", "move=": "a move assignment without a move constructor"}
            hit("CPP-CLS-02", c.line, word[lone[0]] if lone else "copy operations without a destructor")
    for m in has["ctor"]:
        need = [p for p in m.params if not p.init]
        if len(m.params) >= 1 and len(need) <= 1 and "explicit" not in m.words and not any(w.startswith("explicit(") for w in m.words) and not m.deleted:
            p = m.params[0]
            if (SCALAR.match(p.type) or p.ptr and "char" not in p.type) and not p.ref:
                hit("CPP-CLS-09", m.line, f"every {p.base}{'*' if p.ptr else ''} turns into a {c.short} without a word")
    for m in c.methods:
        if re.match(r"^operator (bool|int|double|float|long|unsigned|short|char|size_t|HANDLE|void)\b", m.name) and "explicit" not in m.words and not any(w.startswith("explicit") for w in m.words):
            hit("CPP-CLS-10", m.line, m.name)
        if m.name in ("operator&&", "operator||", "operator,"):
            hit("CPP-CLS-12", m.line, m.name)
        if m.name == c.short and m.params and short(m.params[0].base) == c.short and m.params[0].ref == "&" and not m.params[0].const and m.func is None and not m.deleted:
            hit("CPP-CLS-14", m.line, "", [m.params[0].name])
        if m in has["move"] + has["move="] and m.func is None and not m.noexcept and not m.deleted and not m.defaulted and not any(g.short == m.name and g.params and g.params[0].ref == "&&" for g in project.bodies(c)):
            hit("CPP-MOV-03", m.line, m.name)
    for v in c.members:
        if IS["view"].search(v.type) and not v.ptr and "static" not in v.type and "constexpr" not in v.type:
            hit("CPP-LIF-04", v.line, f"{c.short}::{v.name} does not keep its source alive", [v.name])
        elif v.ref and v.const and any(p.ref == "&" and p.const and re.sub(r"\W", "", p.base) == re.sub(r"\W", "", v.base) for m in has["ctor"] for p in m.params):
            hit("CPP-LIF-04", v.line, f"{c.short}::{v.name} can be bound to a temporary by its constructor", [v.name])
        if re.search(r"\binitializer_list<", v.type):
            hit("CPP-LIF-08", v.line, f"{v.name} points to values that are gone after the constructor", [v.name])
    order = next((g for g in project.members.get("operator<", []) + project.functions.get("operator<", []) if short(g.cls) == c.short or g.params and short(g.params[0].base) == c.short), None)
    if order is not None:
        for v in c.members:
            if "mutable" in v.type and any(q.text == v.name for q in order.t):
                hit("CPP-ITR-16", v.line, f"{v.name} is part of the order and can be changed while the object is a key", [v.name])


def family(r, u, c, project):
    """The class in its tree of bases and derived classes."""
    hit = lambda rule, line, note="", names=(): r.hit(rule, line, None, note, names)
    if any(short(b[2]) == c.short for b in c.bases):
        return              # the base has the same name in another namespace, or is another version of the same template
    below, above = project.derived.get(c.short, []), project.ancestors(c)
    virtual = [m for m in c.methods if m.virtual and not m.name.startswith("~")]
    ends_ = c.has("dtor")
    if virtual and not any(b.has("dtor") and any(m.virtual for m in b.has("dtor")) for b in above):
        open_ = not ends_ or not any(m.virtual for m in ends_) and not all(m.access in ("protected", "private") for m in ends_)
        if open_ and not c.final and (below or u.has(rf"(unique_ptr|shared_ptr)<{re.escape(c.short)}>|delete \w+")) and not any(short(b[2]) in ("IUnknown", "IDispatch") or not project.classes.get(short(b[2])) for b in c.bases):
            hit("CPP-POL-01", c.line, f"{c.short} has virtual functions" + (f", and {below[0].short} is derived from it" if below else ""))
    if len(c.bases) > 1:
        if any(v or short(b) == c.short for _, v, b in c.bases):
            c_bases = []
        else:
            c_bases = c.bases
        roots = [{a.short for a in [project.classes[short(b[2])]] + project.ancestors(project.classes[short(b[2])])} if short(b[2]) in project.classes else set() for b in c_bases]
        twice = set.intersection(*roots[:2]) if len(roots) > 1 and all(roots[:2]) else set()
        if twice and not any(v for k in above for _, v, _ in k.bases):
            hit("CPP-POL-13", c.line, f"{c.short} contains {sorted(twice)[-1]} twice")
    for m in c.methods:
        if m.name.startswith("~") or m.name == c.short or m.name.startswith("operator"):
            continue
        for b in above:
            same = [k for k in b.methods if k.name == m.name]
            alike = lambda z: ([(re.sub(r"\bconst\b", "", p.type).strip(), p.ptr, p.ref) for p in z.params], z.const)
            if same and "static" in m.words | same[0].words:
                break
            if same and alike(m) not in [alike(k) for k in same] and any(alike(q) == alike(k) for q in c.methods if q.name == m.name and q is not m for k in same):
                break               # another function of this class replaces it; this one is an overload
            same.sort(key=lambda k: alike(k) != alike(m))
            if not same:
                continue
            k = next((k for k in same if k.virtual), None)
            shape_ = lambda z: [(re.sub(r"\bconst\b", "", p.type).strip(), p.ptr, p.ref) for p in z.params]
            if k is not None:
                differs = [w for w, no in (("its parameters", shape_(k) != shape_(m)), ("const", k.const != m.const)) if no]
                if not m.override:
                    hit("CPP-POL-09", m.line, f"{c.short}::{m.name} " + (f"differs from {b.short} in {' and '.join(differs)}, so it is another function" if differs else f"replaces the one of {b.short} without saying override"))
                late = next(((p, q) for p, q in zip(k.params, m.params) if p.init and text(p.init) != text(q.init) or q.init and not p.init), None)
                if late:
                    hit("CPP-POL-10", m.line, f"{text(late[0].init) or 'nothing'} in {b.short}, {text(late[1].init) or 'nothing'} in {c.short}", [late[1].name])
            elif shape_(same[0]) != shape_(m) and all(q.access == "public" for q in same) and not any(m.name in line for _, line in c.usings):
                hit("CPP-POL-11", m.line, f"{b.short}::{m.name} cannot be reached any more through {c.short}")
            break


# ---------------------------------------------------------------- the file as a whole
def file_level(r, u, project, views):
    taken, homes = [], []
    header = u.path.lower().endswith((".h", ".hpp", ".hh", ".hxx", ".h++", ".inl", ".ipp", ".tpp"))
    for line, name, rest in u.directives:
        if name == "define":
            m = re.match(r"(\w+)\(([^)]*)\)\s*(.+)", rest, re.S)
            if m and m[2].strip() and not re.search(r"#", m[3]):
                twice = next((p.strip() for p in m[2].split(",") if p.strip() and len(re.findall(rf"\b{re.escape(p.strip())}\b", m[3])) > 1 and re.search(r"[?<>*+]", m[3])), None)
                if twice and "do" not in m[3][:4] and "{" not in m[3]:
                    r.hit("CPP-TMP-06", line, None, f"{twice} is worked out twice in {m[1]}")
            m = re.match(r"(__(?!has_|builtin_)\w+|_[A-Z]\w*)\b(?!\s*$)", rest)
            if m and not re.search(r"(_H|_HPP|_H_|_HPP_|_H__|_INCLUDED|_HH|_HXX)_*$", m[1]) and not re.match(r"_(CRT|SCL|WIN32|GNU|POSIX|XOPEN|FILE|LARGEFILE|FORTIFY|GLIBCXX|LIBCPP|ITERATOR|HAS|SILENCE|AFX|ATL|USE_MATH|UNICODE|DEFAULT|BSD|DARWIN|MSVC|WINSOCK|ENABLE|RTL)|__(STDC|USE|EXTENSIONS|STDCPP)", m[1]):
                taken.append((line, m[1]))
    std = [m.start() for m in re.finditer(r"^\s*namespace\s+std\s*\{", u.source, re.M)]
    for at in std:
        line = u.source.count("\n", 0, at) + 1 + u.source[at:].index("n") * 0
        inside = [f for f in u.functions if getattr(f, "space", "") == "std" and not f.cls and "template<>" not in f.mark.replace(" ", "")] + [c for c in u.classes if getattr(c, "space", "") == "std" and "template<>" not in c.mark.replace(" ", "") and not re.match(r"(hash|formatter|less|equal_to|tuple_size|tuple_element|numeric_limits|common_type|is_error_code_enum|coroutine_traits)<", c.name)]
        if inside:
            r.hit("CPP-TMP-03", inside[0].line, None, inside[0].name)
            break
    for m in re.finditer(r"\bconcept\s+(\w+)\s*=\s*(true\b|requires\s*(\([^)]*\))?\s*\{\s*\}|requires\s*(\([^)]*\))?\s*\{\s*true\s*;\s*\})", u.source):
        r.hit("CPP-TMP-07", u.source.count("\n", 0, m.start()) + 1, None, m[1])
    for c in u.classes:
        m = re.search(r"template\s*<\s*(?:int|unsigned|size_t|std::size_t|long)\s+(\w+)", c.mark)
        if m:
            body = "\n".join(u.lines[c.line - 1:c.end_line])
            if re.search(rf"\b{re.escape(c.short)}\s*<\s*{m[1]}\s*-\s*1\s*>", body):
                big = [int(n) for w in project.units for n in re.findall(rf"\b{re.escape(c.short)}\s*<\s*(\d+)\s*>", w.source)]
                r.hit("CPP-TMP-08", c.line, None, "one class for each number" + (f", up to {max(big)}" if big else ""))
    for f in u.functions:
        for name in {f.short} | {v.name for v in f.vars.values()}:
            if re.match(r"_[A-Z]\w*$", name) and not f.short.startswith("operator"):
                taken.append((f.line, name))
                break
        for c in f.calls:
            m = project.enums.get(c.name)
    if header:
        for a, b in u.unnamed:
            r.hit("CPP-UND-12", a, None, "unnamed namespace: each file that includes this has its own copy")
        for v in u.globals.values():
            if any(a <= v.line <= b for a, b in u.unnamed):
                continue
            if v.how == "(" and "static" not in v.type and not (v.init and all(q.kind in ("num", "str") for q in v.init)):
                continue            # a function with values for its parameters
            if "static" in v.type and "const" not in v.type and "inline" not in v.type and "constexpr" not in v.type and "extern" not in v.type:
                homes.append((v.line, v.name, "each file that includes this has its own"))
            elif not re.search(r"\b(static|const|constexpr|inline|extern|constinit)\b", v.type) and "template" not in u.lines[v.line - 1]:
                homes.append((v.line, v.name, "is defined in a header"))
    if taken:
        taken.sort()
        r.hit("CPP-UND-10", taken[0][0], None, f"{taken[0][1]} belongs to the compiler and its library" + (f"; {len({n for _, n in taken})} such names in this file" if len({n for _, n in taken}) > 1 else ""), [taken[0][1]])
    for why in sorted({w for *_, w in homes}):
        rows = sorted((line, n) for line, n, w in homes if w == why)
        r.hit("CPP-UND-12", rows[0][0], None, f"{', '.join(n for _, n in rows[:4])}: {why}" + (f"; {len(rows)} in this file" if len(rows) > 4 else ""), [n for _, n in rows[:4]])
    for v in u.globals.values():
        if v.init and not re.search(r"constexpr|constinit|extern", v.type):
            for n in ids(v.init):
                home = project.globals.get(n) if n not in u.globals else None
                if home is not None and home[0] is not u and not re.search(r"constexpr|constinit", home[1].type) and (home[1].init and not all(q.kind in ("num", "str") for q in home[1].init) or re.search(r"string|vector|map|[A-Z]\w+$", home[1].type)):
                    r.hit("CPP-UND-01", v.line, None, f"{v.name} needs {n} from {home[0].path}", [v.name, n])
                    break
    single = [f for f in u.functions if f.dtor and any(re.search(r"(?i)::(get_?instance|instance|shared|self)$", c.name) or c.name in project.functions and any("static" in q.type.split() and short(q.type.split()[-1]) in project.classes for g in project.functions[c.name] for q in g.vars.values()) for c in f.calls)]
    for f in single:
        c = next(c for c in f.calls if re.search(r"(?i)instance|shared|self", c.name) or c.name in project.functions)
        r.hit("CPP-UND-02", c.line, f, f"{c.name} may already be gone at the end of the program")
    if not header:
        for c in u.classes:
            if c.short and getattr(c, "outer", None) is None and not any(a <= c.line <= b for a, b in u.unnamed) and "<" not in c.name and "template" not in c.mark:
                own = any(f.name == "main" for f in u.functions)
                if not hasattr(project, "homes"):
                    project.homes = {}
                    for w in project.units:
                        for k in {k.name for k in w.classes}:
                            project.homes.setdefault(k, []).append(w)
                where = project.homes
                twin = next((k for w in where.get(c.name, ()) if w.path < u.path and not (own and any(f.name == "main" for f in w.functions)) and not w.path.lower().endswith((".h", ".hpp", ".hh", ".hxx")) for k in w.classes if k.name == c.name and getattr(k, "space", "") == getattr(c, "space", "") and getattr(k, "outer", None) is None and not any(a <= k.line <= b for a, b in w.unnamed) and [(v.type, v.name) for v in k.members] + [m.name for m in k.methods] != [(v.type, v.name) for v in c.members] + [m.name for m in c.methods]), None)
                if twin is not None:
                    r.hit("CPP-UND-03", c.line, None, f"{twin.unit.path} has another {c.short}")
    for c in u.classes:
        packed = re.search(r"\w+\s+\w+\s*:\s*\d+\s*;", "\n".join(u.lines[c.line - 1:c.end_line]))
        if packed:
            for w in project.units:
                if c.short not in w.source:
                    continue
                known = set(re.findall(rf"\b{re.escape(c.short)}\s*[&*]?\s*(\w+)\s*[;={{),]", w.source)) | {c.short}
                if w.has(rf"\b(write|send|recv|read|memcpy|fwrite|sendto|fread|async_write)\w*\s*\([^;]*sizeof\s*\(?\s*(\*\s*)?({'|'.join(map(re.escape, known))})\b") or w.has(rf"reinterpret_cast<\s*(const )?{re.escape(c.short)}\s*\*"):
                    r.hit("CPP-NUM-10", c.line, None, f"the bit fields of {c.short} go out, or come in, as they lie in memory")
                    break
    lim = {c.short: [v for v in c.members if FIELD.search(plain(v.name)) and not v.init and not v.how and not v.ptr and SCALAR.match(v.type)] for c in project.classes.values() if not c.has("ctor")}
    for x in views:
        for v in x.f.every:
            k = short(v.base)
            if v.pos >= 0 and v.how in ("{", "=") and lim.get(k) and re.search(r"^\{?\.\w+=", text(v.init)):
                forgot = [w.name for w in lim[k] if not re.search(rf"\.{re.escape(w.name)}=", text(v.init))]
                if forgot:
                    r.hit("CPP-CLS-16", v.line, x.f, f"{', '.join(forgot[:4])} become{'s' if len(forgot) == 1 else ''} zero", [v.name] + forgot[:3])
