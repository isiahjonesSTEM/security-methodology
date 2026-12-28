"""Work out sizes that the source fixes: how big a buffer is, how much is copied, and how long a text is."""
import re

import cmodel
from cmodel import ids, split, text

WIDTH = {"char": 1, "bool": 1, "_Bool": 1, "short": 2, "int": 4, "unsigned": 4, "signed": 4, "long": 8, "float": 4, "double": 8, "wchar_t": 4, "size_t": 8, "ssize_t": 8, "void": 1, "BYTE": 1, "WORD": 2, "DWORD": 4, "u8": 1, "u16": 2, "u32": 4, "u64": 8, "u8_t": 1, "u16_t": 2, "u32_t": 4}
GETS_MEMORY = {"malloc": 0, "alloca": 0, "ALLOCA": 0, "_alloca": 0, "__builtin_alloca": 0, "pvPortMalloc": 0, "kmalloc": 0, "kzalloc": 0, "mem_malloc": 0, "realloc": 1, "calloc": -1}


STRUCTS = {}        # name -> (tokens between the braces, is it a union); filled for each project


def layout(name, deep=0):
    """Bytes in a structure with ordinary alignment, or None when a member is not known."""
    if name not in STRUCTS or deep > 4:
        return None
    body, union = STRUCTS[name]
    total, most, i = 0, 1, 0
    pairs = cmodel.pairs(body)
    while i < len(body):
        got = cmodel.declaration(body, i, pairs)
        if not got or not got[0]:
            return None
        for v in got[0]:
            one = width(v.type, v.ptr, deep + 1)
            count = 1
            for d in v.array:
                count = count * int(d[0].text) if len(d) == 1 and d[0].text.isdigit() else None
                if count is None:
                    return None
            if one is None:
                return None
            step = min(one, 8) if v.ptr or v.type.split()[-1] not in STRUCTS else 8
            step = step if step in (1, 2, 4, 8) else 8
            most = max(most, step)
            total = max(total, one * count) if union else (total + step - 1) // step * step + one * count
        i = got[1] + 1
    return (total + most - 1) // most * most


def width(type_, ptr=0, deep=0):
    """Bytes in one element of this type, or None."""
    if ptr:
        return 8
    m = re.search(r"\bu?int(8|16|32|64)_t\b", type_)
    if m:
        return int(m[1]) // 8
    words = [w for w in type_.split() if w not in cmodel.QUALIFIERS]
    if words and words[-1] in STRUCTS:
        return layout(words[-1], deep)
    if not words or "struct" in words or "union" in words:
        return None
    if words.count("long") and "double" in words:
        return 16
    for w in ("wchar_t", "char", "short", "long", "double", "float"):
        if w in words:
            return WIDTH[w]
    return WIDTH.get(words[-1])


def number(tokens, f, u, deep=0):
    """The value of an expression made only of numbers, sizeof and numeric macros, or None."""
    if not tokens or deep > 6:
        return None
    out, i = "", 0
    while i < len(tokens):
        x = tokens[i]
        if x.text == "sizeof":
            if i + 1 < len(tokens) and tokens[i + 1].text == "(":
                depth, j = 1, i + 2
                while j < len(tokens) and depth:
                    depth += {"(": 1, ")": -1}.get(tokens[j].text, 0)
                    j += 1
                inner, i = tokens[i + 2:j - 1], j
            else:
                inner, i = tokens[i + 1:i + 2], i + 2
            v = f.vars.get(inner[0].text) or u.globals.get(inner[0].text) if len(inner) == 1 else None
            if v:
                n = whole(v, f, u, deep + 1) if v.array else width(v.type, v.ptr)
            else:
                n = width(" ".join(t.text for t in inner if t.text != "*"), sum(t.text == "*" for t in inner))
            if n is None:
                return None
            out += f" {n} "
            continue
        if x.kind == "num":
            m = re.fullmatch(r"(0[xX][0-9a-fA-F]+|0[0-7]*|\d+)[uUlL]*", x.text)
            if not m:
                return None
            out += f" {int(m[1], 16) if m[1].lower().startswith('0x') else int(m[1], 8) if m[1].startswith('0') and len(m[1]) > 1 else int(m[1])} "
        elif x.kind == "id" and x.text in u.macros and u.macros[x.text][1] is None:
            n = number(cmodel.Unit("m", "int m = " + u.macros[x.text][2] + ";").globals.get("m", cmodel.Var("m", "", 0, [], [], 0, 0)).init, f, u, deep + 1)
            if n is None:
                return None
            out += f" {n} "
        elif x.kind == "id" and any(v is not None and v.init and v.how in ("=", "{") and not v.ptr and not v.array and re.search(r"\bconst(expr|init)?\b", v.type) for v in (f.vars.get(x.text), u.globals.get(x.text))):
            v = f.vars.get(x.text) or u.globals.get(x.text)
            n = number(v.init, f, u, deep + 1)          # constexpr int N = 10
            if n is None:
                return None
            out += f" {n} "
        elif x.text in ("+", "-", "*", "/", "(", ")", "%", "<<", ">>"):
            out += x.text if x.text != "/" else "//"
        elif x.kind == "id" and (x.text in WIDTH or x.text in ("const",)) and i and tokens[i - 1].text == "(":     # a cast such as (size_t)
            out = out[:-1]
            while i < len(tokens) and tokens[i].text != ")":
                i += 1
        else:
            return None
        i += 1
    try:
        return int(eval(out, {"__builtins__": {}})) if out.strip() and len(out) < 300 and "**" not in out.replace(" ", "") else None      # digits and operators only, checked above
    except (SyntaxError, ZeroDivisionError, ValueError, TypeError, MemoryError):
        return None


def whole(v, f, u, deep=0):
    """Bytes in an array."""
    total = width(v.type, v.ptr)
    for d in v.array:
        n = number(d, f, u, deep) if d else None
        if n is None and not d and v.init and len(v.init) == 1 and v.init[0].kind == "str":
            n = length(v.init[0].text) + 1
        total = total * n if total is not None and n is not None else None
    return total


def length(literal):
    return len(re.sub(r"\\(x[0-9a-fA-F]+|[0-7]{1,3}|.)", "_", re.sub(r'^[uUL8]*"|"$', "", literal)))


def assigned_before(f, name, pos):
    """The last value given to a variable before a position, and where, unless two branches disagree."""
    best = None
    v = f.vars.get(name)
    if v and v.init:
        best = (v.pos, v.init)
    for who, at, right in f.assignments(name):
        if at < pos:
            best = (at, right)
    if best is None:
        return None
    depth = [a for a, b in f.match.items() if f.t[a].text == "{" and a < best[0] < b and not a < pos < b and a and f.t[a - 1].text in (")", "else", "do", ":")]
    return None if depth else best


def reaching(f, name, pos):
    """Every value the variable can hold at a position: the last certain one, and later ones set under a condition."""
    v, out = f.vars.get(name), []
    if v and v.init:
        out = [(v.pos, v.init)]
    for who, at, right in f.assignments(name):
        if at >= pos:
            break
        blocks = [(a, b) for a, b in f.match.items() if f.t[a].text == "{" and a < at < b and not a < pos < b]
        if any(b + 1 < pos and f.t[b + 1].text == "else" and b + 1 < pos < f.after(b + 1)[1] for a, b in blocks):
            continue                    # the use is in the other branch
        lone = at and f.t[at - 1].text in (")", "else")     # if (x) p = q;
        if blocks or lone:
            out.append((at, right))
        else:
            out = [(at, right)]
    return out


def room(name, pos, f, u, project, deep=0):
    """(bytes available from where the pointer stands, bytes before it, kind of memory) or None."""
    v = f.vars.get(name) or u.globals.get(name)
    if v is None and f.cls and deep < 6:
        return kept(name, f, u, project, deep)
    if v is None or deep > 5 or name in f.twice:
        return None
    if v.array and not v.param:
        n = whole(v, f, u)
        return (n, 0, "static" if "static" in v.type or name in u.globals and name not in f.vars else "stack")
    if not v.ptr:
        return None
    values = reaching(f, name, pos)
    last = max((at for at, _ in values), default=-1)
    for c in reversed(f.calls):                     # fill(data) sets the pointer through a reference
        if last < c.pos and c.end < pos:
            for k, a in enumerate(c.args):
                if len(a) == 1 and a[0].text == name:
                    for g in project.reach(f, c):
                        if g is not f and k < len(g.params) and g.params[k].ref == "&" and any(g.assignments(g.params[k].name)):
                            return room(g.params[k].name, len(g.t), g, g.unit, project, deep + 1)
    if not values:
        return project.rooms.get((id(f), name)) if v.param else None
    seen = [x for at, right in values for x in [follow(at, right, f, u, project, deep)] if x and x[0] is not None]
    return next((x for x in seen if x[1] < 0), None) or min(seen, default=None)


def kept(name, f, u, project, deep):
    """The room of a member variable: its array, or what the functions of the class put in it."""
    v = project.field(f.cls, name)
    if v is None:
        return None
    home = project.classes.get(f.cls.split("<")[0].split("::")[-1])
    if v.array:
        return whole(v, f, u), 0, "static" if "static" in v.type else "member"
    if not v.ptr or home is None:
        return None
    seen = []
    for g in project.bodies(home):
        for at, right in [(0, q) for n, q, _ in g.inits if n == name] + [(at, right) for n, at, right in g.assignments(name)]:
            if text(right) in ("0", "NULL", "nullptr", ""):
                continue
            seen.append(follow(at or len(g.t), right, g, g.unit, project, deep + 1))
    return min(seen) if seen and all(x and x[0] is not None for x in seen) else None


def owned(name, pos, f, u, project):
    """Could the pointer hold allocated memory here on some path?"""
    kinds = [x[2] if x else None for at, right in reaching(f, name, pos) for x in [follow(at, right, f, u, project, 0)] if text(right) not in ("NULL", "0")]
    return any(k in (None, "heap") for k in kinds)


def follow(at, right, f, u, project, deep):
    """The room behind the right side of one assignment."""
    while right and right[0].text == "(" and len(right) > 2:      # casts and brackets around the value
        close = next((k for k in range(1, len(right)) if right[k].text == ")" and sum({"(": 1, ")": -1}.get(x.text, 0) for x in right[:k + 1]) == 0), None)
        if close is None:
            break
        inner = right[1:close]
        right = right[close + 1:] if close < len(right) - 1 and all(x.kind == "id" or x.text == "*" for x in inner) else inner if close == len(right) - 1 else right[close + 1:]
    if not right:
        return None
    if right[0].kind == "id" and len(right) > 1 and right[1].text == "(" and right[0].text in GETS_MEMORY and right[-1].text == ")":
        args, k = split(right[2:-1]), GETS_MEMORY[right[0].text]
        n = number(args[0], f, u) if k <= 0 else number(args[k], f, u) if k < len(args) else None
        if k == -1 and n is not None and len(args) > 1:
            m = number(args[1], f, u)
            n = n * m if m is not None else None
        return n, 0, "stack" if "alloca" in right[0].text.lower() else "heap"
    if right[0].kind == "id" and len(right) > 2 and right[1].text == "(" and right[-1].text == ")" and (g := project.look(right[0].text, u)) is not None and g is not f and deep < 4:
        ends = [k for k, x in enumerate(g.t) if x.text == "return" and x.kind == "id"]
        seen = [follow(k, g.t[k + 1:next((j for j in range(k, len(g.t)) if g.t[j].text == ";"), len(g.t))], g, g.unit, project, deep + 1) for k in ends]
        seen = [x for k, x in zip(ends, seen) if text(g.t[k + 1:k + 2]) not in ("0", "NULL", "nullptr")]
        return min(seen) if seen and all(x and x[0] is not None for x in seen) else None
    if m := re.match(r"(?:static|reinterpret|const)_cast<", right[0].text):
        return follow(at, right[2:-1], f, u, project, deep) if len(right) > 3 and right[1].text == "(" and right[-1].text == ")" else None
    if right[0].text == "new" or [x.text for x in right[:2]] == ["::", "new"]:
        return made(right[right[0].text != "new" and 2 or 1:], f, u)
    if right[0].kind == "id" and (len(right) == 1 or right[1].text in ("+", "-")):
        base = room(right[0].text, at, f, u, project, deep + 1)
        if not base:
            return None
        if len(right) == 1:
            return base
        w = f.vars.get(right[0].text) or u.globals.get(right[0].text)
        n, size = number(right[2:], f, u), width(w.type, max(0, w.ptr - (0 if w.array else 1)))
        if n is None or size is None or base[0] is None:
            return None
        step = n * size * (1 if right[1].text == "+" else -1)
        return base[0] - step, base[1] + step, base[2]
    if len(right) == 1 and u.expand(right)[:1] and u.expand(right)[0].kind == "str":
        return length(u.expand(right)[0].text) + 1, 0, "literal"
    return None


def held(name, pos, f, u):
    """Bytes behind x.data() of a std::array, or of a vector or string whose size was fixed when it was made."""
    v = f.vars.get(name) or u.globals.get(name)
    if v is None or v.ptr or v.param or name in f.twice:
        return None
    if m := re.search(r"\barray<(.+),([^,<>]+)>$", v.type):
        count, kind = cmodel.Unit("m", f"int m = {m[2]};").globals["m"].init, m[1]
    elif (m := re.search(r"\bvector<(.+)>$", v.type)) and v.how == "(" and name in f.vars and not any(c.pos < pos and c.obj == name and c.member not in ("data", "size", "at", "begin", "end", "empty") for c in f.calls):
        count, kind = split(v.init)[0] if v.init and len(split(v.init)) < 3 else [], m[1]
    else:
        return None
    n, size = number(count, f, u) if count else None, width(kind.replace("std::", ""), kind.count("*"))
    return (n * size, 0, "stack" if "array<" in v.type else "heap") if n is not None and size is not None else None


def made(rest, f, u):
    """The room that new T or new T[n] gives."""
    if rest and rest[0].text == "(":                # new (std::nothrow) T; a place to build in is not new memory
        close = next((k for k, x in enumerate(rest) if x.text == ")"), 0)
        if not any("nothrow" in x.text or "align_val_t" in x.text for x in rest[:close]):
            return None
        rest = rest[close + 1:]
    cut = next((k for k, x in enumerate(rest) if x.text in ("[", "(", "{")), len(rest))
    size = width(" ".join(x.text for x in rest[:cut] if x.text != "*"), sum(x.text == "*" for x in rest[:cut]))
    if size is None or not rest:
        return None
    count = 1
    if cut < len(rest) and rest[cut].text == "[":
        end = next((k for k in range(cut, len(rest)) if rest[k].text == "]" and sum({"[": 1, "]": -1}.get(x.text, 0) for x in rest[cut:k + 1]) == 0), None)
        count = number(rest[cut + 1:end], f, u) if end else None
    return (size * count, 0, "heap") if count is not None else None


def text_length(name, pos, f, u, project, deep=0):
    """Number of characters in a text buffer, when the source fixes it."""
    v = f.vars.get(name) or u.globals.get(name)
    best = None
    said = u.expand(v.init) if v and len(v.init) == 1 else []
    if v and v.array and len(said) == 1 and said[0].kind == "str":
        best = (v.pos if name in f.vars else -1, length(said[0].text))
    elif v and v.array and v.init and name not in f.vars:
        return None
    for c in f.calls:
        if c.pos < pos and c.args and ids(c.args[0])[:1] == [name] and len(c.args[0]) == 1:
            if c.name in ("strcpy", "wcscpy") and len(c.args) > 1 and len(c.args[1]) == 1 and [x.kind for x in u.expand(c.args[1])] == ["str"]:
                best = (c.pos, length(u.expand(c.args[1])[0].text))
            elif c.name in ("memset", "wmemset") and len(c.args) > 2 and text(c.args[1]) not in ("0", "'\\0'"):
                n = number(c.args[2], f, u)
                if n is not None:
                    best = (c.pos, n)
            elif c.name not in ("strlen", "wcslen", "printf", "puts", "printLine", "free", "memcmp", "strcmp"):
                best = (c.pos, None)
    if best and best[1] is not None:
        for i in range(pos):            # name[k] = 0 cuts the text
            t = f.t
            if t[i].text == name and i + 1 in f.match and t[i + 1].text == "[" and f.match[i + 1] + 2 < len(t) and t[f.match[i + 1] + 1].text == "=" and t[f.match[i + 1] + 2].text in ("0", "'\\0'", "L'\\0'"):
                k = number(t[i + 2:f.match[i + 1]], f, u)
                if k is not None and i > best[0]:
                    best = (i, min(best[1], k))
        return best[1]
    if v and v.ptr and deep < 4:
        got = assigned_before(f, name, pos)
        if got and len(got[1]) == 1 and got[1][0].kind == "id":
            return text_length(got[1][0].text, pos, f, u, project, deep + 1)
        if got and len(got[1]) == 1 and got[1][0].kind == "str":
            return length(got[1][0].text)
    return None
