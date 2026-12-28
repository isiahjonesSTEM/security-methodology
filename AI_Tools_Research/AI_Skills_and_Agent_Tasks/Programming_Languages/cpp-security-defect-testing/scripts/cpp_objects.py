"""Ownership, lifetime, lambdas, coroutines, containers, algorithms and moving."""
import re

import origins
from checks_code import QUIET, in_loop
from cmodel import ids, text
from view import ID, IS, short

GROWS = r"(push_back|emplace_back|push_front|emplace_front|insert|emplace|erase|clear|resize|reserve|shrink_to_fit|assign|pop_back|append|swap|remove|Add|RemoveAll|SetSize)"
LATER = r"(?:std::async|post|dispatch|defer|enqueue|submit|push_back|emplace_back|schedule|addTask|add_task|run_later|QTimer::singleShot|singleShot|invokeMethod|setCallback|set_callback|SetCallback|on\w*|On[A-Z]\w*|subscribe|Subscribe|register\w*|Register\w*|async_\w+|connect|then|SetTimer|set_handler|addListener|add_listener|QtConcurrent::run)"
REGISTER = re.compile(r"(?i)^(->)?(\w+::)*(register|subscribe|add_?(listener|observer|handler|callback)|set_?(callback|handler)|on_?(message|data|event|change|timer|receive)|attach|start_?timer|set_?timer|add_?timer)\w*$")
UNREGISTER = re.compile(r"(?i)unregister|unsubscribe|remove|disconnect|cancel|detach|stop|kill_?timer|clear_?(callback|handler)|reset|deregister|off$")
SECRET = re.compile(r"(?i)(^|_)(password|passwd|passphrase|private_?key|secret|api_?key|pin_code|token)(_|$)")


def run(r, u, project, views):
    for x in views:
        for part in (ownership, lifetime, lambdas, coroutines, iterators, algorithms, moves):
            part(r, u, x, project)
    for c in u.classes:
        class_owners(r, u, c, project)


def ownership(r, u, x, project):
    f, t = x.f, x.t
    made = {}
    for i, m in x.find(rf"({ID}) = (?:\( [^()]* \) |static_cast<[^ ]*> \( )?(new|malloc|calloc|realloc|strdup) (.{{0,60}})"):
        array = m[2] == "new" and bool(re.match(r"(?:\( std::nothrow \) )?[^ ;(]+ (?:\* )*\[", m[3]))
        if not (i and t[i - 1].text in (".", "->")):
            made[m[1]] = ("new[]" if array else "new" if m[2] == "new" else "malloc", i)
    owners = made if not f.cls else dict(project_owners(project, f.cls), **made)
    ends = []
    for i, m in x.find(rf"delete (\[ \] )?({ID}) ;"):
        ends.append((i, m[2], "delete[]" if m[1] else "delete"))
    for c in f.calls:
        if c.name == "free" and c.args and len(c.args[0]) == 1:
            ends.append((c.pos, c.args[0][0].text, "free"))
    if not hasattr(project, "origins"):
        project.origins = origins.Origins(project)
    for i, name, how in ends:
        wrong = lambda k: k == "new" and how in ("free", "delete[]") or k == "new[]" and how in ("free", "delete") or k == "malloc" and how != "free" or k in ("a variable", "an array", "alloca") and how != "free"
        found = project.origins.all(f, name, i)
        kind, where, who = next((z for z in found if wrong(z[0])), found[0] if found else (owners.get(name, ("", 0))[0], 0, f.name))
        far = f" on line {where}" + (f" in {who}" if who != f.name else "") if where else ""
        if kind == "new" and how == "free" or kind == "new[]" and how == "free" or kind == "malloc" and how.startswith("delete"):
            r.hit("CPP-OWN-01", x.line(i), f, f"{kind}{far} and {how}", [name])
        elif kind == "new[]" and how == "delete" or kind == "new" and how == "delete[]":
            r.hit("CPP-OWN-02", x.line(i), f, f"{kind}{far} and {how}", [name])
        elif kind in ("a variable", "an array", "alloca") and how != "free":
            r.hit("C-MEM-14", x.line(i), f, f"{name} points to {kind.replace('alloca', 'the stack')}, not to memory from new", [name])
        elif kind == "deleted" and who != f.name:
            r.hit("CPP-OWN-04", x.line(i), f, f"first released{far}", [name])
        v = x.var(name)
        if how != "free" and v is not None and v.ptr == 1:
            word = v.base
            if word == "void" or word in forward_only(u, project):
                r.hit("CPP-OWN-22", x.line(i), f, f"{name} is {'void *' if word == 'void' else word + ' *, and ' + word + ' is only declared here'}", [name])
        if how != "free":
            stop = x.block(i)
            left = re.search(r" (return|break|continue|throw|goto) ", " " + " ".join(q.text for q in t[i:stop]) + " ")
            for after in x.uses(name, i + 3 + (how == "delete[]") * 2):
                nxt, before = t[after + 1].text, [q.text for q in t[max(0, after - 3):after]]
                if x.exclusive(i, after) or x.lambda_at(i) is not x.lambda_at(after):
                    continue
                if after > stop and left or nxt == "=" or t[after - 1].text == "&":
                    break
                if before[-1:] == ["delete"] or before[-3:] == ["delete", "[", "]"]:
                    r.hit("CPP-OWN-04", x.line(after), f, f"first deleted on line {x.line(i)}", [name])
                elif not (nxt in ("==", "!=", ")") and any(a <= after < b for _, a, b, _ in f.conds)):
                    r.hit("CPP-OWN-03", x.line(after), f, f"deleted on line {x.line(i)}", [name])
                else:
                    continue
                break
    for c in f.calls:               # a function released what its reference parameter points to, and it is used here
        for a in c.args:
            if len(a) == 1 and a[0].kind == "id" and a[0].text in f.vars and f.vars[a[0].text].ptr:
                now = project.origins.of(f, a[0].text, c.pos + 1)
                if now and now[0] == "deleted" and now[2] != f.name:
                    use = next((j for j in x.uses(a[0].text, c.end)), None)
                    if use is not None and t[use + 1].text != "=" and t[use - 1].text not in ("delete", "]", "&"):
                        r.hit("CPP-OWN-03", x.line(use), f, f"deleted on line {now[1]} in {now[2]}", [a[0].text])
    for i, m in x.find(r"delete (?:\[ \] )?(?:\( void \* \)|static_cast<void ?\*> \() "):
        r.hit("CPP-OWN-22", x.line(i), f, "the pointer is turned into void *")
    raw = {}
    for i, m in x.find(rf"(?:std::|boost::)?(?:shared_ptr|unique_ptr|auto_ptr|scoped_ptr)<[^ ]*> (?:{ID} )?[({{] (&|\*)? ?({ID}) [)}}]"):
        v = x.var(m[2]) if m[2] != "this" else None
        if m[2] == "this" or m[1] == "&" and v is not None:
            r.hit("CPP-OWN-06", x.line(i), f, "this" if m[2] == "this" else f"the address of {m[2]}", [m[2]] if v else [])
        elif not m[1] and v is not None and v.ptr:
            if m[2] in raw and not x.exclusive(raw[m[2]], i) and x.assigned(m[2], raw[m[2]], i) is None:
                r.hit("CPP-OWN-05", x.line(i), f, f"the first one takes {m[2]} on line {x.line(raw[m[2]])}", [m[2]])
            raw.setdefault(m[2], i)
    for i, m in x.find(rf"({ID}) (?:\.|->) reset \( (?:(this)|& ({ID})) \)"):
        if x.isa(m[1], "smart"):
            r.hit("CPP-OWN-06", x.line(i), f, m[2] or f"the address of {m[3]}", [m[1]])
    for name, (kind, i) in made.items():
        v = x.local(name)
        if v is None or not v.ptr or kind == "malloc" or i + 1 < len(t) and re.search(r"new \( (?!std::nothrow)", " ".join(q.text for q in t[i:i + 5])):
            continue
        gone = next((j for j, n, _ in ends if n == name and j > i), None)
        quiet = [(c.pos, c.end) for c in f.calls if c.name in QUIET]
        given = [j for j in x.uses(name, i + 3) if not any(a < j < b for a, b in quiet) and t[j - 1].text in ("(", ",", "=", "return", "{", "+", ":") and (j + 1 >= len(t) or t[j + 1].text not in (".", "->", "["))]
        if given:
            continue
        way = next((j for j in range(i + 3, gone if gone is not None else len(t)) if t[j].text in ("return", "throw", "co_return") and not any(l.body <= j <= l.end and not l.body <= i <= l.end for l in f.lambdas) and not nullcheck(x, name, j)), None)
        if way is not None:
            r.hit("CPP-OWN-07", x.line(way), f, f"{name} was allocated on line {x.line(i)}", [name])
        elif gone is None:
            r.hit("CPP-OWN-07", x.line(i), f, f"{name} is never deleted or handed on in this function", [name])
    for c in f.calls:
        if c.member == "release" and c.alone and not c.args and x.isa(c.obj, "smart") and not re.search(r"unique_ptr<.*,", x.type(c.obj)) and not (x.var(c.obj) is not None and re.search(r"unique_ptr<[^(]*,", text(x.var(c.obj).init or []))):
            r.hit("CPP-OWN-08", c.line, f, f"{c.obj}.release()", [c.obj])
        if c.member == "expired" and any(d.member == "lock" and d.obj == c.obj and d.pos > c.pos for d in f.calls):
            r.hit("CPP-OWN-12", c.line, f, c.obj, [c.obj])
        if c.name in ("shared_from_this", "weak_from_this", "->shared_from_this") and f.ctor:
            r.hit("CPP-OWN-13", c.line, f)
        if c.member == "lock" and x.isa(c.obj, "weak") and c.end + 1 < len(t) and t[c.end + 1].text == "->":
            r.hit("CPP-OWN-11", c.line, f, "the result is used at once", [c.obj])
    for v in f.every:
        if v.how and v.init and v.pos >= 0:
            m = re.fullmatch(rf"({ID})(?:\.|->)lock\(\)", text(v.init))
            if m and x.isa(m[1], "weak"):
                use = next((i for i, _ in x.find(rf"(?:{v.name} ->|\* {v.name}) ", v.end)), None)
                if use is not None and not x.tested(v.name, v.pos + 1, use):
                    r.hit("CPP-OWN-11", x.line(use), f, f"{v.name} can be empty", [v.name])
            m = re.fullmatch(rf"({ID})(?:\.|->)get\(\)", text(v.init))
            if m and x.isa(m[1], "smart"):
                n = re.escape(m[1])
                gone = next((i for i, _ in x.find(rf"(?:{n} (?:\.|->) reset \( |{n} = )", v.end)), None)
                use = next((j for j in x.uses(v.name, gone)), None) if gone is not None else None
                back = next((i for i, _ in x.find(rf"return {v.name} ;", v.end)), None) if x.local(m[1]) is not None else None
                if use is not None and t[min(use + 1, len(t) - 1)].text != "=":
                    r.hit("CPP-OWN-09", x.line(use), f, f"{m[1]} was replaced on line {x.line(gone)}", [v.name])
                elif back is not None and v.ptr | ("auto" in v.type):
                    r.hit("CPP-OWN-09", x.line(back), f, f"{m[1]} dies at the end of this function", [v.name])
        own = re.search(r"(shared_ptr|unique_ptr)<(.*)>$", v.type)
        if own and v.init:
            wrong_deleter(r, f, v.line, own[1], own[2], text(v.init), v.name)
    for i, m in x.find(r"(?:std::)?(shared_ptr|unique_ptr)<([^ ]*)> [({] (.{0,80})"):
        wrong_deleter(r, f, x.line(i), m[1], m[2].replace("\1", " "), m[3].replace(" ", ""), "")
    if ("dllexport" in f.mark or any(re.search(r"(_API|_EXPORT|EXPORT)$", w) for w in f.words) or any(a < f.line < b for a, b in u.externs)) and "*" in f.ret:
        for i, m in x.find(rf"return (new|{ID}) "):
            if m[1] == "new" or made.get(m[1], ("",))[0].startswith("new"):
                r.hit("CPP-OWN-15", x.line(i), f, "the caller, built with its own runtime, has to delete it")
                break
    for i, m in x.find(r"new ([\w:<>,]+) \[ "):
        size = t[x.tok(m, 1) + 2:f.match.get(x.tok(m, 1) + 1, i)]
        value = project.message_value(f, size) or next((n for n in ids(size) if n in project.taint[id(f)] and not (x.var(n) and x.var(n).ptr)), None)
        if value and not f.limited(value, i):
            r.hit("CPP-OWN-16", x.line(i), f, f"count from {project.taint[id(f)][value]}", [value])
    for i, m in x.find(rf"({ID}) = new (\( std::nothrow \) )?"):
        n, stop = m[1], x.block(i)
        a = f.statement(i)[1]
        check = next((j for j, _ in x.find(rf"(?:if|while) \( (?:! {n} \)|{n} == (?:NULL|nullptr|0) |(?:NULL|nullptr|0) == {n} )", a, min(a + 12, len(t)))), None)
        if not m[2] and check is not None:
            r.hit("CPP-OWN-17", x.line(check), f, f"{n} was made with plain new on line {x.line(i)}", [n])
        if m[2]:
            use = next((j for j in x.uses(n, a, stop)), None)
            if use is not None and not x.tested(n, a, use + 2):
                r.hit("CPP-OWN-18", x.line(use), f, "", [n])
    for i, m in x.find(rf"new \( (?:& )?({ID})(?: \[ 0 \])? \) ([\w:<>,]+)"):
        v = x.var(m[1])
        if m[1] in ("std", "nothrow") or v is None:
            continue
        row = x.row(v)
        if v.array and re.search(r"\b(char|byte|uint8_t|BYTE)\b", v.type) and "alignas" not in row and "aligned" not in row:
            r.hit("CPP-OWN-19", x.line(i), f, f"{m[1]} is an array of {v.base} with no alignment of its own", [m[1]])
        got = re.search(rf"({ID}) = $", x.s[:m.start()])
        if not u.has(r"(->|\.)\s*~|destroy_at|destroy_n|std::destroy\s*\("):
            r.hit("CPP-OWN-20", x.line(i), f, "nothing in this file calls the destructor", [got[1]] if got else [])
    for i, m in x.find(r"new ([\w:]+) "):
        c = project.classes.get(short(m[1]))
        if c is not None and c.unit is not None and re.search(r"alignas\s*\(\s*(32|64|128|256)\s*\)", "\n".join(c.unit.lines[c.line - 1:c.line + 1])) and old_standard(project, 17):
            r.hit("CPP-OWN-26", x.line(i), f, f"{m[1]} asks for more than plain new promises before C++17")
    for c in f.calls:
        if c.name in ("std::set_new_handler", "set_new_handler", "std::set_terminate", "set_terminate", "_set_new_handler") and c.args and len(c.args[0]) == 1:
            g = project.look(c.args[0][0].text, u)
            if g is not None:
                body = " " + " ".join(q.text for q in g.t) + " "
                ends_ = re.search(r" (abort|exit|_exit|std::abort|std::exit|std::_Exit|std::quick_exit|quick_exit|ExitProcess|TerminateProcess|NVIC_SystemReset|std::terminate|throw) |while \( (true|1) \)|for \( ; ; \)", body)
                if not ends_:
                    r.hit("CPP-OWN-27", g.line, g, "the terminate handler returns" if "terminate" in c.name else "the handler frees nothing, throws nothing and does not end the program")
    for i, m in x.find(rf"(?:std::pmr::)[^ ]* ({ID}) [({{] & ({ID}) [)}}]"):
        a, b = x.var(m[1]), x.var(m[2])
        if a is not None and b is not None and m[1] in f.vars and m[2] in f.vars and x.has(rf"return (?:std::move \( )?{m[1]} ", i):
            r.hit("CPP-OWN-24", x.line(i), f, f"{m[1]} is returned, and {m[2]} dies here", [m[1], m[2]])
    for v in f.vars.values():
        if SECRET.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", v.name)) and not v.ptr and IS["string"].search(v.base) and v.pos >= 0 and "const" not in v.type and not u.has(r"(?i)cleanse|memzero|SecureZero|explicit_bzero|memset_s|secure_?(erase|clear|wipe|string)"):
            r.hit("CPP-OWN-25", v.line, f, v.name, [v.name])


def nullcheck(x, name, j):
    """Is this return only the answer to a failed allocation?"""
    return any(a < j <= x.f.after(b)[1] and x.f.after(b)[0] <= j and re.search(rf"! {name} |{name} == (NULL|nullptr|0) ", " ".join(q.text for q in x.t[a:b]) + " ") for _, a, b, w in x.f.conds if w == "if")


def wrong_deleter(r, f, line, kind, inner, init, name):
    parts = split_type(inner)
    if len(parts) > 1 and kind == "unique_ptr" or "," in init and kind == "shared_ptr" and not init.startswith("new"):
        return
    if re.match(r"new [\w:<>]+ ?\[", init) or re.match(r"new[\w:<>]+\[", init) and re.match(r"new ?[A-Za-z_:<>0-9]+\[", init):
        if not parts[0].endswith("[]"):
            r.hit("CPP-OWN-14", line, f, "an array is released with delete", [name] if name else [])
    elif re.match(r"(static_cast<.*?>\(|\(\w+\*\))?(malloc|calloc|fopen|popen|strdup|opendir|CreateFile|SSL_new|EVP_\w+_new|dlopen|sqlite3_open)\(", init):
        maker = re.search(r"(\w+)\($", re.match(r".*?(\w+\()", init.split("*)")[-1])[1])[1]
        r.hit("CPP-OWN-14", line, f, f"the value of {maker} is released with delete", [name] if name else [])


def split_type(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += (ch == "<") - (ch == ">")
        if ch == "," and not depth:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    return out + [cur]


def project_owners(project, cls):
    """Member pointers and how any function of the class allocates them."""
    c = project.classes.get(short(cls))
    if c is None:
        return {}
    if not hasattr(c, "owners"):
        c.owners = {}
        for g in project.bodies(c):
            s = " " + " ".join(q.text.replace(" ", "\1") for q in g.t) + " "
            pairs = [(m[1], m[2], m[3]) for m in re.finditer(rf" ({ID}) = (?:\( [^()]* \) |static_cast<[^ ]*> \( )?(new|malloc|calloc|strdup) (.{{0,40}})", s)] + \
                [(n, "new" if q and q[0].text == "new" else "malloc" if q and q[0].text in ("malloc", "calloc") else "", " ".join(z.text for z in q[1:6])) for n, q, _ in g.inits]
            for n, word, rest in pairs:
                if word and n not in g.vars and project.field(cls, n) is not None:
                    c.owners[n] = ("new[]" if word == "new" and re.match(r"[^ ;(]+ (?:\* )*\[", rest) else "new" if word == "new" else "malloc", 0)
    return c.owners


def forward_only(u, project):
    if not hasattr(u, "forward"):
        u.forward = {m for m in re.findall(r"^\s*(?:class|struct)\s+(\w+)\s*;", u.source, re.M) if m not in project.classes}
    return u.forward


def old_standard(project, n):
    """Is the project built with an older standard than this, or is that not known?"""
    std = getattr(project, "standard", None)
    return std is None or std < n


def class_owners(r, u, c, project):
    names = {x.name for x in c.methods}
    shared = [v for v in c.members if re.search(r"\bshared_ptr<", v.type)]
    for v in shared:
        inner = short(re.search(r"shared_ptr<(?:const )?([\w:]+)", v.type)[1]) if re.search(r"shared_ptr<(?:const )?([\w:]+)", v.type) else ""
        other = project.classes.get(inner)
        if other is c and re.search(r"(?i)prev|parent|back|owner|up", v.name) and len([w for w in shared if inner in w.type]) > 1:
            r.hit("CPP-OWN-10", v.line, None, f"{c.short} holds the next and the one before with shared_ptr", [v.name])
        elif other is not None and other is not c and any(re.search(rf"\bshared_ptr<(?:const )?([\w:]*::)?{c.short}>", w.type) for w in other.members) and c.short < other.short:
            r.hit("CPP-OWN-10", v.line, None, f"{c.short} and {other.short} hold each other", [v.name])
    if "operator new" in names and "operator delete" not in names or "operator new[]" in names and "operator delete[]" not in names:
        r.hit("CPP-OWN-21", c.method("operator new").line if "operator new" in names else c.line, None, c.short)
    if "allocate" in names and "deallocate" in names and not u.has(rf"operator==\s*\([^)]*{c.short}|is_always_equal"):
        r.hit("CPP-OWN-23", c.line, None, f"{c.short} says nothing about equality, so a container may release memory with another allocator")
    order = [v.name for v in c.members]
    for v in c.members:
        if re.search(r"(monotonic_buffer_resource|(un)?synchronized_pool_resource)$", v.type):
            late = [w.name for w in c.members if "pmr::" in w.type and "resource" not in w.type and order.index(w.name) < order.index(v.name)]
            if late:
                r.hit("CPP-OWN-24", v.line, None, f"{late[0]} is declared first, so it is destroyed after its memory", [v.name, late[0]])


# ---------------------------------------------------------------- lifetime
def returns_view(ret):
    return IS["view"].search(ret) or re.search(r"&\s*$", ret) or re.search(r"\bchar ?\*\s*$", ret)


def lifetime(r, u, x, project):
    f, t = x.f, x.t
    ret = f.ret
    if returns_view(ret) and not f.ctor:
        for i, m in x.find(rf"return ({ID})(?: \. (c_str|data) \( \))? ;"):
            v = x.local(m[1])
            if v is None or v.ref or v.ptr or x.lambda_at(i):
                continue
            kind = x.type(m[1])
            if re.search(r"&\s*$", ret) or m[2] or IS["view"].search(ret) and (IS["string"].search(kind) or IS["container"].search(kind) or v.array):
                if not (IS["view"].search(kind)):
                    r.hit("CPP-LIF-01", x.line(i), f, f"{m[1]} is a local object", [m[1]])
        for i, m in x.find(r"return (.{{1,200}}?) ;"):
            part = t[x.tok(m, 1):f.statement(i)[1]]
            if (IS["view"].search(ret) or "*" in ret) and (x.temporary(part) and re.search(r"\.(c_str|data)\(\)$", text(part)) or IS["view"].search(ret) and x.temporary(part) and re.search(r"^[\w:<>,]+\(.*\)$", text(part)) and not IS["view"].search(x.of(part)) and re.search(r"string|vector", x.of(part) or text(part))):
                r.hit("CPP-LIF-01", x.line(i), f, "the text is made in this line and dies with it")
    for v in f.every:
        if v.pos < 0 or not v.init:
            continue
        s, kind = text(v.init), v.base
        fresh = x.temporary(v.init) or bool(re.search(r"\.str\(\)$|\.substr\([^()]*\)$|\.toStdString\(\)$", s) and not re.match(r"^\w+\.substr", s)) or bool(re.search(r'\w\+"|"\+\w', re.sub(r'"[^"]*"', '""', s))) and any(IS["string"].search(x.type(n)) for n in ids(v.init))
        sub = re.match(rf"^({ID})\.substr\(", s)
        if IS["view"].search(kind) and (fresh and not IS["view"].search(x.of(v.init)) or sub and IS["string"].search(x.type(sub[1]))):
            r.hit("CPP-LIF-02", v.line, f, f"{v.name} points into text or data that dies at the end of this line", [v.name])
        if v.ptr or "auto" in v.type:
            m = re.search(r"\.(c_str|data|toLatin1|constData|toUtf8)\(\)$", s)
            if m and (x.temporary(v.init) or re.search(r"\)\.(c_str|data|constData)\(\)$", s) and re.search(r"\.(str|substr|toStdString|toUtf8|toLatin1|toLocal8Bit)\([^()]*\)\.\w+\(\)$", s) or s.startswith("(") and fresh):
                r.hit("CPP-LIF-03", v.line, f, "", [v.name])
        if v.ref and v.how == "=":
            if re.match(r"^(std::)?(min|max|clamp)\(", s):
                args = next((c.args for c in f.calls if c.pos > v.pos and c.end <= v.end and re.search(r"(min|max|clamp)$", c.name)), [])
                if any(a and (a[0].kind in ("num", "str") or x.temporary(a) or any(q.text in ("+", "-", "*") for q in a) or re.search(r"\.(size|length|count)\(\)$", text(a))) for a in args):
                    r.hit("CPP-LIF-07", v.line, f, "", [v.name])
            elif x.temporary(v.init) and re.search(r"\)(\.\w+\([^()]*\)|\[[^\[\]]*\])$", s):
                r.hit("CPP-LIF-05", v.line, f, s[:80], [v.name])
        if v.how == ":" and x.temporary(v.init) and re.search(r"\)(\.|->)\w+\([^()]*\)$|\)\.\w+$", s) and old_standard(project, 23):
            r.hit("CPP-LIF-06", v.line, f, f"{s[:80]}: correct only from C++23 on", [v.name])
        m = re.match(rf"^({ID})\[", s)
        if "auto" in v.type and not v.ref and m and re.search(r"vector<bool", x.type(m[1])):
            r.hit("CPP-LIF-09", v.line, f, f"{m[1]} is a vector<bool>", [v.name])
        m = re.match(rf"^({ID})\|", s)
        if m and "auto" in v.type and re.search(r"views::", s):
            change = next((c for c in f.calls if c.obj == m[1] and re.fullmatch(GROWS, c.member) and c.pos > v.pos), None)
            if change is not None and x.uses(v.name, change.end):
                r.hit("CPP-LIF-15", x.line(x.uses(v.name, change.end)[0]), f, f"{m[1]} was changed on line {change.line}", [v.name, m[1]])
            back = next((i for i, _ in x.find(rf"return {v.name} ;", v.pos)), None)
            if back is not None and x.local(m[1]) is not None and not x.local(m[1]).ref:
                r.hit("CPP-LIF-15", x.line(back), f, f"{m[1]} dies here", [v.name, m[1]])
        m = re.match(r"^(?:static_cast<|reinterpret_cast<|\()([\w:]+) ?\*[>)]\(?(malloc|calloc)\(", s)
        c = project.classes.get(short(m[1])) if m else None
        if c is not None and complex_class(c, project) and not x.has(rf"new \( {v.name} \)"):
            r.hit("CPP-LIF-11", v.line, f, f"{c.short} has a constructor or virtual functions, and {m[2]} does not run them", [v.name])
    for i, m in x.find(rf"({ID}) (?:\.|->) ~{ID} \( \) ;"):
        use = next((j for j in x.uses(m[1], i + 5)), None)
        if use is not None and not x.has(rf"new \( &? ?{m[1]} \)", i, use) and not (t[use - 1].text in ("&", "(") and t[use - 2].text in ("new", "(", "free")):
            r.hit("CPP-LIF-11", x.line(use), f, f"destroyed on line {x.line(i)}", [m[1]])
    if re.search(r"^const .*&\s*$", ret):
        for p in f.params:
            if p.ref == "&" and p.const and x.has(rf"(?:return|\?|:) (?:[^;]{{0,60}} (?:\?|:) )?{p.name} [;:]") and re.sub(r"\W|const|std", "", p.base) == re.sub(r"\W|const|std", "", ret):
                r.hit("CPP-LIF-13", f.line, f, f"{p.name} can be a temporary", [p.name])
                break
    for i, m in x.find(r"delete this ;"):
        rest = [q.text for q in t[i + 3:f.statement(i + 3)[1]]] if i + 3 < len(t) else []
        if i + 3 < len(t) and t[i + 3].text not in ("}", "return") or rest[:1] == ["return"] and any(project.field(f.cls or "", w) for w in rest):
            r.hit("CPP-LIF-14", x.line(i + 3), f, f"the object deletes itself on line {x.line(i)}")
    if f.cls and not f.dtor:
        c = x.cls
        for k in f.calls:
            here = [a for a in k.args if text(a) == "this" or any(l.start >= k.pos and l.end <= k.end and x.captures(l)[1] for l in f.lambdas)]
            if REGISTER.search(k.name) and here and c is not None and not k.name.endswith("::connect"):
                ends = [g for g in project.bodies(c) if g.dtor]
                alive = re.search(r"weak_ptr|weak_from_this|shared_from_this", " ".join(q.text for q in t[k.pos:k.end]))
                if not alive and not any(UNREGISTER.search(d.name) for g in ends for d in g.calls) and not any(re.search(r"(?i)connection|subscription|token|guard|registration", v.type) for v in c.members) and not project.derived.get("QObject") and not any(b[2].startswith("Q") for b in c.bases):
                    r.hit("CPP-LIF-12", k.line, f, f"the destructor of {c.short} does not take it back" if ends else f"{c.short} has no destructor that takes it back")
    if f.line == min([g.line for g in u.functions] or [0]):
        for line, name, rest in u.directives:
            if name == "pragma" and re.search(r'ignored\s+"-W(dangling|return-local-addr|return-stack-address)|disable\s*:\s*4172\b', rest):
                r.hit("CPP-LIF-16", line, None, rest[:80])


def complex_class(c, project):
    return bool(c.has("ctor") or any(m.virtual for m in c.methods) or any(re.search(r"string|vector|map|_ptr<|mutex", v.type) for v in c.members) or any(complex_class(b, project) for b in project.ancestors(c)))


# ---------------------------------------------------------------- lambdas and coroutines
def fate(x, lam):
    """Where a lambda goes: returned, stored in a member, given to something that runs it later, a thread, or None."""
    f, t, i = x.f, x.t, lam.start
    before = x.words_before(i, 3)
    if re.search(r"(^| )return$", before):
        return "returned"
    call = next((c for c in reversed(f.calls) if c.pos < i < c.end), None)
    if call is not None and (re.search(r"^(std|boost)::async$", call.name) and not call.alone or call.member in ("emplace_back", "push_back") and re.search(r"thread|future", x.type(call.obj)) and x.has(r"\w+ \. (?:join|get|wait) \( \)", lam.end)):
        return None                 # finished before this function returns
    if call is not None and re.fullmatch(rf"(->)?(\w+::)*{LATER}", call.name):
        return f"given to {call.name.replace('->', '')}"
    m = re.search(rf"(?:^| )({ID}) =$", before)
    if m and f.cls and m[1] not in f.vars and x.project.field(f.cls, m[1]) is not None:
        return f"stored in {m[1]}"
    v = next((v for v in f.every if v.pos >= 0 and v.pos < i <= v.end and re.search(r"\b(std|boost)::j?thread$", v.type)), None)
    if v is not None:
        return f"run by thread {v.name}" if not x.has(rf"{v.name} \. join \( ") and "jthread" not in v.type else None
    if call is not None and re.fullmatch(r"(std|boost)::thread", call.name):
        return "run by a detached thread" if x.t[min(call.end + 2, len(t) - 1)].text == "detach" else None
    if v is None and m:         # auto fn = [&]{...}; return fn; or member = fn
        n = m[1]
        if x.has(rf"return {n} ;", lam.end) or any(re.fullmatch(rf"(->)?(\w+::)*{LATER}", c.name) and any(n in ids(a) for a in c.args) for c in f.calls if c.pos > lam.end):
            return "kept after this function"
    return None


def lambdas(r, u, x, project):
    f, t = x.f, x.t
    for lam in f.lambdas:
        refs, this = x.captures(lam)
        goes = fate(x, lam)
        body = " " + " ".join(q.text for q in t[lam.body:lam.end + 1]) + " "
        local = [n for n in set(q.text for q in t[lam.body:lam.end] if q.kind == "id") if n in f.vars and f.vars[n].pos < lam.start and "static" not in f.vars[n].type]
        if goes and refs and (any(re.match(r"&\w", c) for c in lam.captures) or local):
            r.hit("CPP-LAM-01", lam.line, f, goes, local[:4])
        elif goes and this and not re.search(r"weak_|shared_from_this|self", " ".join(lam.captures)) and not goes.startswith("stored in") and not re.search(r" (self|weak\w*) ", body):
            r.hit("CPP-LAM-02", lam.line, f, goes)
        if "=" in lam.captures and this and "this" not in lam.captures and "*this" not in lam.captures:
            used = next((q.text for q in t[lam.body:lam.end] if q.kind == "id" and q.text not in f.vars and f.cls and project.field(f.cls, q.text)), "")
            r.hit("CPP-LAM-03", lam.line, f, f"{used} is a member", [used] if used else [])
        elif goes and ("=" in lam.captures or "&" in lam.captures):
            r.hit("CPP-LAM-04", lam.line, f, goes)
        if refs:
            call = next((c for c in reversed(f.calls) if c.pos < lam.start < c.end), None)
            threads = call is not None and (re.search(r"thread$|std::async$|QtConcurrent", call.name) or call.member in ("emplace_back", "push_back") and re.search(r"thread|future", x.type(call.obj)) or call.member in ("parallel_for", "submit"))
            many = in_loop(f, lam.start) or sum(1 for c in f.calls if call is not None and c.name == call.name and c.obj == call.obj) > 1
            if threads and many and not re.search(r"lock_guard|scoped_lock|unique_lock|atomic_ref|\. lock \(", body):
                m = next((m for m in re.finditer(rf" ({ID}) (\+=|-=|\+\+|--|\. push_back|\. insert|\[ [^\]]* \] =|=) |(?:\+\+|--) ({ID}) ", body) if (m[1] or m[3]) in local and not any(v.name == (m[1] or m[3]) and lam.body < v.pos < lam.end for v in f.every) and not x.isa(m[1] or m[3], "atomic") and "[" not in (m[2] or "")), None)
                if m:
                    r.hit("CPP-LAM-05", lam.line, f, f"{m[1] or m[3]} is changed by every thread", [m[1] or m[3]])
    for c in f.calls:
        if not c.name.startswith("->") and "::" not in c.name and c.name not in project.functions:
            v = x.var(c.name)
            if v is not None and (IS["function"].search(v.type) or "(*)" in v.type) and c.name not in f.vars and not v.init and not x.tested(c.name, 0, c.pos + 1) and not x.has(rf"{c.name} = ", 0, c.pos):
                r.hit("CPP-LAM-06", c.line, f, f"{c.name} can be empty", [c.name])


def coroutines(r, u, x, project):
    f, t = x.f, x.t
    spots = [i for i, q in enumerate(t) if q.kind == "id" and q.text in ("co_await", "co_yield", "co_return")]
    own = [i for i in spots if not x.lambda_at(i)]
    if own:
        bad = [p for p in f.params if p.ref or IS["view"].search(p.type) or p.ptr and re.search(r"\bchar\b", p.type)]
        if bad and any(t[i].text != "co_return" for i in own):
            first = next(i for i in own if t[i].text != "co_return")
            used = [p for p in bad if any(j > first for j in x.uses(p.name, first))]
            if used:
                r.hit("CPP-COR-01", f.line, f, ", ".join(p.name for p in used), [p.name for p in used])
        for i in own:
            if t[i].text == "co_await":
                held = next((v for v in f.every if v.pos >= 0 and v.pos < i < x.block(v.pos) and IS["lock"].search(v.type) and not x.has(rf"{v.name} \. unlock \( ", v.pos, i)), None)
                if held is not None:
                    r.hit("CPP-COR-04", x.line(i), f, f"{held.name} is held since line {held.line}", [held.name])
    for v in f.every:
        if "coroutine_handle" in v.type:
            dead = next((c for c in f.calls if c.obj == v.name and c.member == "destroy"), None)
            again = next((c for c in f.calls if dead is not None and c.obj == v.name and c.pos > dead.pos and c.member in ("resume", "destroy", "done", "promise") and not x.exclusive(dead.pos, c.pos)), None)
            if again is not None and x.assigned(v.name, dead.pos, again.pos) is None:
                r.hit("CPP-COR-03", again.line, f, f"{v.name} was destroyed on line {dead.line}", [v.name])
    for lam in f.lambdas:
        if lam.captures and any(lam.body < i < lam.end for i in spots):
            r.hit("CPP-COR-02", lam.line, f, f"captures {', '.join(lam.captures)[:60]}")
    if f.short == "unhandled_exception" and not [q for q in t if q.text != ";"]:
        r.hit("CPP-COR-05", f.line, f)
    if f.line == min([g.line for g in u.functions] or [0]):
        for c in u.classes:
            h = next((v for v in c.members if "coroutine_handle" in v.type), None)
            if h is not None and not any(m.name == "promise_type" for m in c.methods):
                ends = next((g for g in project.bodies(c) if g.dtor), None)
                kills = ends is not None and any(d.member == "destroy" for d in ends.calls)
                if not kills or not any(m.deleted for m in c.has("copy")) and not c.has("move"):
                    r.hit("CPP-COR-03", h.line, None, "never destroyed" if not kills else "a copy destroys it a second time", [h.name])


# ---------------------------------------------------------------- containers
def iterators(r, u, x, project):
    f, t = x.f, x.t
    checked = lambda n, a, b: x.has(rf"(?:! )?{re.escape(n)} (?:\.|->) (?:empty|size|isEmpty|count|length) \( \)", a, b) or x.has(rf"(?:std::)?(?:empty|size|ssize) \( {re.escape(n)} \)", a, b)
    for v in f.every:
        if v.pos < 0 or not v.init:
            continue
        s = text(v.init)
        m = re.match(rf"^&?({ID})(?:\.|->)(begin|end|find|lower_bound|upper_bound|front|back|data|at)\(|^&?({ID})\[", s)
        box = (m[1] or m[3]) if m else None
        held = box and (m[2] in ("begin", "end", "find", "lower_bound", "upper_bound", "data") or v.ref or s.startswith("&"))
        if held and v.how != ":" and IS["grows"].search(x.type(box)) and not re.search(r"\)\.|\)->|\]\.|\]->", s) and not re.search(r"\)[-+*/<>=]", s.replace("->", ".")) and (v.ref or x.type(v.name) not in ("size_t", "int")):
            change = next((c for c in f.calls if c.obj == box and re.fullmatch(GROWS, c.member) and c.pos > v.end and not any(text(a).startswith(v.name) for a in c.args) and not re.search(rf"\b{v.name} = $", x.s[:x.at[max(0, f.chain(c.pos))]])), None)
            if change is not None:
                use = next((j for j in x.uses(v.name, change.end)), None)
                if use is not None and (v.ref or t[use + 1].text != "=") and not x.exclusive(change.pos, use) and x.assigned(v.name, change.end, use) is None:
                    r.hit("CPP-ITR-01", x.line(use), f, f"{box}.{change.member} on line {change.line} can move the elements", [v.name, box])
        m = re.match(rf"^({ID})(?:\.|->)find\(|^(?:std::(?:ranges::)?)?(?:find|find_if|search|max_element|min_element|lower_bound)\((\w+)", s)
        if m and "auto" in v.type + "auto" and not IS["string"].search(x.type(m[1] or m[2])) and re.search(r"\)$", s) and v.how == "=" and not IS["view"].search(x.type(m[1] or m[2])):
            use = next((i for i, _ in x.find(rf"(?:{v.name} ->|\* {v.name}) ", v.end)), None)
            if use is not None and not x.tested(v.name, v.pos + 1, use) and (IS["container"].search(x.type(m[1] or m[2])) or "auto" in v.type or "iterator" in v.type):
                r.hit("CPP-ITR-04", x.line(use), f, f"{v.name} can be the end", [v.name])
        if v.how == ":" and len(v.init) == 1:
            box = v.init[0].text
            a, b = f.after(v.end)
            for c in f.calls:
                if a < c.pos < b and c.obj == box and re.fullmatch(GROWS, c.member):
                    e = f.statement(c.end)[1]
                    if t[e + 1].text not in ("break", "return"):
                        r.hit("CPP-ITR-03", c.line, f, f"{box} is changed while the loop on line {v.line} walks it", [box])
        m = re.match(rf"^({ID})\.(begin|data)\(\)\+(.+)$", s)
        if m and not re.fullmatch(r"\d+|\w+\.size\(\)(-\d+)?|\w+\.size\(\)/2", m[3]):
            n = [w for w in ids(v.init) if w not in (m[1],)]
            if n and not f.limited(n[0], v.pos) and x.var(n[0]) is not None:
                r.hit("CPP-ITR-15", v.line, f, f"{n[0]} is not compared with the size of {m[1]}", n[:1])
    for c in f.calls:
        if c.member == "erase" and c.args and len(c.args[0]) == 1 and "iterator" in x.type(c.args[0][0].text) + "iterator" * bool(re.search("iterator", str(getattr(x.var(c.args[0][0].text), "type", "")))):
            it = c.args[0][0].text
            loop = next((q for q in x.loops(c.pos) if re.search(rf"(\+\+ ?{it}|{it} ?\+\+)", " ".join(z.text for z in t[q[1]:q[2]]))), None)
            if loop and t[max(0, f.chain(c.pos) - 1)].text != "=" and t[f.statement(c.end)[1] + 1].text not in ("break", "return"):
                r.hit("CPP-ITR-02", c.line, f, f"the loop moves {it} on after it was erased", [it, c.obj])
        if c.name in ("std::advance", "advance") and len(c.args) == 2 and len(c.args[1]) == 1 and c.args[1][0].kind == "id" and not f.limited(c.args[1][0].text, c.pos):
            r.hit("CPP-ITR-15", c.line, f, f"{c.args[1][0].text} is not compared with the distance to the end", [c.args[1][0].text])
        if c.member in ("front", "back", "pop", "top", "pop_back", "pop_front", "takeFirst", "first", "last") and not c.args and re.fullmatch(ID, c.obj) and (IS["container"].search(x.type(c.obj)) or IS["string"].search(x.type(c.obj))) and not re.search(r"\barray<", x.type(c.obj)):
            v = f.vars.get(c.obj)
            filled = v is not None and v.init and v.how in ("{", "=", "(") or x.has(rf"{c.obj} (?:\.|->) (?:push|push_back|emplace|emplace_back|push_front|insert|append|resize) \( ", 0, c.pos)
            if not filled and not checked(c.obj, 0, c.pos + 1) and not any(q.obj == c.obj and q.member in ("front", "back", "pop", "top", "pop_back") and q.pos < c.pos for q in f.calls):
                r.hit("CPP-ITR-09", c.line, f, f"{c.obj} can be empty", [c.obj])
        if c.member in ("insert", "assign") and len(c.args) >= 2 and re.match(rf"^{re.escape(c.obj)}(\.|->)c?begin\(\)", text(c.args[-2])) and re.match(rf"^{re.escape(c.obj)}(\.|->)c?end\(\)", text(c.args[-1])):
            r.hit("CPP-ITR-13", c.line, f, "", [c.obj] if re.fullmatch(ID, c.obj) else [])
        n = c.name.replace("std::ranges::", "std::")
        ends = [re.match(rf"^({ID})(?:\.|->)c?(r?)(begin|end)\(\)", text(a)) for a in c.args]
        pairs = [(a, b) for a, b in zip(ends, ends[1:]) if a and b and a[3] == "begin" and b[3] == "end"]
        if n.startswith("std::") and pairs and pairs[0][0][1] != pairs[0][1][1]:
            r.hit("CPP-ITR-06", c.line, f, f"{pairs[0][0][1]} and {pairs[0][1][1]}", [pairs[0][0][1], pairs[0][1][1]])
        if n in ("std::copy", "std::copy_if", "std::transform", "std::merge", "std::copy_n", "std::set_union", "std::set_difference", "std::move", "std::replace_copy", "std::partial_sum") and len(c.args) >= 3:
            at = {"std::transform": 2 if len(c.args) == 4 else 3, "std::merge": 4, "std::set_union": 4, "std::set_difference": 4}.get(n, 2)
            to = c.args[at] if at < len(c.args) else []
            m = re.fullmatch(rf"({ID})(?:\.|->)begin\(\)", text(to))
            v = f.vars.get(m[1]) if m else None
            if v is not None and not v.init and not v.array and not v.param and IS["container"].search(v.type) and "array<" not in v.type and not x.has(rf"{m[1]} \. (?:resize|assign|insert|push_back) \( ", 0, c.pos) and x.assigned(m[1], 0, c.pos) is None:
                r.hit("CPP-ITR-07", c.line, f, f"{m[1]} is empty" + (", reserve() does not add elements" if x.has(rf"{m[1]} \. reserve \( ") else ""), [m[1]])
        if n in ("std::equal", "std::mismatch", "std::is_permutation") and len(c.args) in (3, 4) and ends[0] and ends[1] and ends[2] and ends[2][3] == "begin" and not (len(c.args) == 4 and ends[3]) and not x.has(rf"{ends[0][1]} (?:\.|->) size \( \) (?:==|!=|<|<=|>) {ends[2][1]} "):
            r.hit("CPP-ITR-10", c.line, f, f"{ends[2][1]} may be shorter than {ends[0][1]}", [ends[0][1], ends[2][1]])
        if n in ("std::remove", "std::remove_if", "std::unique") and c.alone and ends and ends[0]:
            r.hit("CPP-ITR-12", c.line, f, "the result is not used", [ends[0][1]])
    for i, m in x.find(rf"\* (?:(?:std::(?:ranges::)?(?:find|find_if|max_element|min_element|lower_bound|search) \( )|{ID} (?:\.|->) (?:end|find|cend) \( )"):
        if t[i - 1].kind != "id" or t[i - 1].text in ("return",):
            at = next((c for c in f.calls if c.pos in (i + 1, i + 3)), None)
            box = (ids(at.args[0]) or [""])[0] if at is not None and at.args and at.name.startswith("std::") else ""
            if not (box and (checked(box, 0, i) or re.search(r"array<", x.type(box)) or x.var(box) is not None and x.var(box).init)):
                r.hit("CPP-ITR-04", x.line(i), f, "the result is read at once")
    for i, m in x.find(rf"({ID}) (?:\.|->) find \( "):
        e = f.match.get(i + 3)
        if e and e + 1 < len(t) and t[e + 1].text == "->" and IS["container"].search(x.type(m[1])):
            r.hit("CPP-ITR-04", x.line(i), f, "the result is read at once", [m[1]])
    for i, m in x.find(rf"({ID}) \. reserve \( "):
        v = m[1]
        w = next((j for j, _ in x.find(rf"{v} \[ [^\]]{{1,60}} \] (?:=|\+=|\.) ", i)), None)
        if w is not None and IS["container"].search(x.type(v)) and not IS["map"].search(x.type(v)) and not x.has(rf"{v} \. (?:resize|push_back|emplace_back|assign|insert) \( ", 0, w) and not (x.var(v) is not None and (x.var(v).init or x.var(v).param or v not in f.vars)):
            r.hit("CPP-ITR-08", x.line(w), f, f"only reserved on line {x.line(i)}", [v])
    for k, a, b, word in f.conds:
        s = " " + " ".join(q.text.replace(" ", "\1") for q in t[a:b]) + " "
        if word in ("if", "while"):
            for m in re.finditer(rf" ({ID}) \[ (?:[^\[\]]*) \] ", s):
                if IS["map"].search(x.type(m[1])) and not x.has(rf"{m[1]} \. (?:find|count|contains) \( ", 0, a):
                    r.hit("CPP-ITR-11", t[a].line, f, m[1], [m[1]])
        for m in re.finditer(rf" (?:<|<=) ({ID}) (?:\.|->) size \( \) - (\w+) ", s):
            if word in ("for", "while") and not checked(m[1], 0, k) and (IS["container"].search(x.type(m[1])) or IS["string"].search(x.type(m[1]))):
                r.hit("CPP-ITR-14", t[a].line, f, f"{m[1]} can be empty", [m[1]])
    for i, m in x.find(r"const_cast<([^ ]*)> \( (?:\* (\w+)|(\w+) -> first|(\w+)) \)"):
        who = m[2] or m[3] or m[4]
        box = re.sub("iterator of ", "", x.type(who))
        v = x.var(who)
        source = v.init[0].text if v is not None and v.how == ":" and v.init else box
        if re.search(r"\b(set|multiset|unordered_set)<", x.type(source)) or m[3]:
            r.hit("CPP-ITR-16", x.line(i), f, f"the key {who} is changed inside of its container", [who])


def algorithms(r, u, x, project):
    f, t = x.f, x.t
    names = "|".join(("std::sort", "std::stable_sort", "std::partial_sort", "std::nth_element", "std::ranges::sort", "std::make_heap", "std::max_element", "std::min_element", "std::priority_queue"))
    for c in f.calls:
        n = c.name.replace("std::ranges::", "std::")
        lam = next((l for l in f.lambdas if c.pos < l.start < c.end), None)
        body = t[lam.body:lam.end + 1] if lam else []
        if re.fullmatch(names, c.name) or c.member == "sort" or re.match(r"std::(set|map|priority_queue)<", c.name):
            if lam and len(lam.params) == 2 and any(q.text in ("<=", ">=") for q in body) and not any(q.text in ("&&", "||", "if", "?") for q in body):
                r.hit("CPP-ALG-01", lam.line, f, "<= says that equal values come before each other")
        if n in ("std::binary_search", "std::lower_bound", "std::upper_bound", "std::merge", "std::set_union", "std::set_difference", "std::set_intersection", "std::includes", "std::equal_range") and c.args:
            m = re.match(rf"^({ID})(?:\.|->)c?begin", text(c.args[0])) or re.match(rf"^({ID})$", text(c.args[0]))
            put = m and x.has(rf"{m[1]} \. (?:push_back|emplace_back|insert) \( ", 0, c.pos) and not re.search(r"sort|upper_bound|lower_bound", x.s[:x.at[c.pos]])
            if m and not re.search(r"\b(set|map|multiset|multimap)<", x.type(m[1])) and (put or not u.has(r"\bsort|[Ss]orted|std::is_sorted|make_heap")):
                r.hit("CPP-ALG-03", c.line, f, f"{m[1]} got new elements at its end" if put else f"nothing in this file sorts {m[1]}", [m[1]])
        if n in ("std::accumulate", "std::reduce", "std::inner_product") and len(c.args) >= 3:
            m = re.match(rf"^({ID})(?:\.|->)c?begin", text(c.args[0]))
            start = text(c.args[3 if n == "std::inner_product" and len(c.args) > 3 else 2])
            if m and re.fullmatch(r"-?\d+", start) and re.search(r"<(double|float|u?int64_t|long|size_t|uint32_t|unsigned)\b", x.type(m[1])):
                r.hit("CPP-ALG-04", c.line, f, f"the sum is an int, the values are {re.search(r'<([^<>]*)>', x.type(m[1]) + '<>')[1]}", [m[1]])
        if any(re.match(r"^std::execution::(par|par_unseq|parallel_policy)", text(a)) for a in c.args) and lam:
            refs, _ = x.captures(lam)
            m = re.search(rf" ({ID}) (\+=|-=|\+\+|=|\. push_back|\. insert) |(?:\+\+) ({ID}) ", " " + " ".join(q.text for q in body) + " ")
            who = (m[1] or m[3]) if m else ""
            if refs and who in f.vars and f.vars[who].pos < lam.start and not x.isa(who, "atomic") and "lock" not in " ".join(q.text for q in body):
                r.hit("CPP-ALG-05", lam.line, f, f"{who} is changed by several threads", [who])
        if re.fullmatch(r"std::(remove_if|partition|find_if|count_if|sort|stable_sort|copy_if|all_of|any_of|stable_partition|unique|remove_copy_if)", n):
            made = next((project.classes.get(short(q.text)) for a in c.args for q in a if q.kind == "id" and project.classes.get(short(q.text)) is not None), None)
            call = made.method("operator()") if made is not None else None
            if lam and lam.mutable or call is not None and not call.const:
                r.hit("CPP-ALG-06", c.line, f, "the algorithm may copy it, so the count or state is not one")
    if f.short in ("operator<", "operator()") and len(f.params) + (f.short == "operator<" and bool(f.cls)) == 2 and "bool" in f.ret and any(q.text in ("<=", ">=") for q in t) and not any(q.text in ("&&", "||", "if", "?") for q in t):
        r.hit("CPP-ALG-01", f.line, f, "<= says that equal values come before each other")
    if f.short == "operator()" and re.search(r"\bhash<", f.cls or "") or f.short == "operator()" and re.search(r"(?i)hash", short(f.cls)):
        p = f.params[0] if f.params else None
        kind = short(p.base) if p is not None else ""
        eq = next((g for g in project.members.get("operator==", []) + [h for h in project.functions.get("operator==", [])] if short(g.cls) == kind or g.params and short(g.params[0].base) == kind), None)
        if p is not None and eq is not None:
            part = lambda g, n: {g.t[i + 2].text for i in range(len(g.t) - 2) if g.t[i].text == n and g.t[i + 1].text == "."}
            mine, theirs = part(f, p.name), set().union(*[part(eq, q.name) for q in eq.params]) if eq.params else set()
            extra = mine - theirs
            if mine and theirs and extra:
                r.hit("CPP-ALG-02", f.line, f, f"the hash uses {', '.join(sorted(extra))}, and == does not")


# ---------------------------------------------------------------- moving
def moves(r, u, x, project):
    f, t = x.f, x.t
    seen = set()
    for c in f.calls:
        if c.name in ("std::move", "move") and len(c.args) == 1 and len(c.args[0]) == 1:
            n = c.args[0][0].text
            v = f.vars.get(n)
            if v is None:
                continue
            outer = next((d for d in reversed(f.calls) if d.pos < c.pos < d.end), None)
            first = t[f.statement(c.pos)[0]].text
            if v.const and not v.ptr:
                r.hit("CPP-MOV-05", c.line, f, f"{n} is const, so it is copied", [n])
                continue
            if first == "return" and t[c.pos - 1].text == "return":
                if not v.param and not v.ref and t[c.end + 1].text == ";":
                    r.hit("CPP-MOV-05", c.line, f, f"return {n}; is moved, or not copied at all", [n])
                continue
            if first in ("return", "co_return", "throw"):
                continue
            if outer is not None and sum(1 for a in outer.args for q in a if q.text == n and q.kind == "id") > 1 and "::" not in outer.name.replace("std::move", ""):
                where = [k for k, a in enumerate(outer.args) if any(q.text == n and q.kind == "id" for q in a)]
                if len(where) > 1:
                    r.hit("CPP-MOV-06", c.line, f, f"{n} is moved and read in the same call", [n])
            stop = f.statement(c.end)[1]
            for j in x.uses(n, stop):
                nxt = t[j + 1].text if j + 1 < len(t) else ""
                after = t[j + 2].text if j + 2 < len(t) else ""
                if nxt == "=" or nxt in (".", "->") and after in ("clear", "reset", "assign", "swap", "resize") or x.exclusive(c.pos, j) or x.lambda_at(j) is not x.lambda_at(c.pos):
                    break
                if n in f.twice or any(w.name == n and w.pos == j for w in f.every):
                    break
                if (f.ctor or f.short == "operator=") and v.param and nxt == "." and t[j + 2].kind == "id":
                    break               # the base takes its part of the object, then the members follow
                if re.match(r"\s*(EXPECT|ASSERT|REQUIRE|CHECK|BOOST_(TEST|CHECK)|benchmark::DoNotOptimize)", u.lines[x.line(j) - 1]):
                    break               # a test of the moved object
                if (n, j) not in seen and not (IS["unique"].search(v.type) and any(a <= j < b for _, a, b, _ in f.conds)):
                    r.hit("CPP-MOV-01", x.line(j), f, f"moved away on line {c.line}", [n])
                    seen.add((n, j))
                break
            else:
                loop = x.loops(c.pos)
                if loop and v.pos < loop[0][0] and x.assigned(n, loop[-1][3], loop[-1][4]) is None and not re.search(r" (break|return) ", " ".join(q.text for q in t[c.end:x.block(c.pos)]) + " ") and v.how != ":":
                    r.hit("CPP-MOV-04", c.line, f, f"{n} is moved again in the next round", [n])
    sent = {}
    for c in f.calls:
        m = re.match(r"^(?:std::)?forward<", c.name)
        if m and c.args and len(c.args[0]) == 1:
            n = c.args[0][0].text
            if n in sent and not x.exclusive(sent[n], c.pos) and "..." not in [q.text for q in t[c.end:c.end + 3]]:
                r.hit("CPP-MOV-04", c.line, f, f"{n} was already handed on in line {x.line(sent[n])}", [n])
            sent.setdefault(n, c.pos)
    if f.cls and f.params and f.params[0].ref == "&&" and short(f.params[0].base) == short(f.cls) and (f.ctor or f.short == "operator="):
        if not f.noexcept:
            r.hit("CPP-MOV-03", f.line, f)
        o = f.params[0].name
        ends = " ".join(q.text for g in project.bodies(x.cls) if g.dtor for q in g.t) if x.cls is not None else ""
        owners = set(project_owners(project, f.cls)) | set(re.findall(r"(?:delete(?: \[ \])?|free \(|close \(|CloseHandle \() (\w+)", ends))
        both = x.s + " ".join(text(q) + " " for _, q, _ in f.inits)
        for n in owners:
            left = rf"{o} \. {n}"
            if re.search(rf"\b{o} ?\. ?{n}\b", both) and not re.search(rf"{left} = |exchange ?\( ?{o} ?\. ?{n}|swap", both):
                r.hit("CPP-MOV-02", f.line, f, f"{o}.{n} still points at what was given away", [n])
                break
