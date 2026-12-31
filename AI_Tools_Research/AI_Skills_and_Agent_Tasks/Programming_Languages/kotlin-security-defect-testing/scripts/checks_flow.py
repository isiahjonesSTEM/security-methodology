"""Checks that depend on where a value comes from and what is known about it: injection, paths, numbers, sizes, null."""
import re

import sinks
from flow import MANY, Quiet
from ktapi import FAR, PEOPLE, PLANTWORD, SECRETWORD, SENSOR, SETPOINT, WIDE, writes_plant
from ktlook import (after, below, bits, everything, fixed_text, in_loop, inside, is_test, name_of, nodes, null_test, outermost, plain, recv_of, rtype, show, statement, text, text_parts, tname, ups, uses, value)
from ktmodel import type_text
from kttypes import ARRAYS, FLOAT, INT


def filled(x):
    """AtomicReference(value): there is a value from the start."""
    x = plain(x)
    if x.k == "Name" and x.var is not None and x.var.init is not None:
        x = plain(x.var.init)
    y = plain(recv_of(x)) if x.k == "Call" and recv_of(x) is not None else plain(x.x) if x.k == "Sel" else None
    v = y.var if y is not None and y.k in ("Name", "Sel") else None
    c = plain(v.init) if v is not None and v.init is not None else None
    return c is not None and c.k == "Call" and bool(c.args) and value(c.args[0].x) is None and plain(c.args[0].x).k in ("Call", "Str")


def names_of(node):
    return [n.name for n in below(node) if n.k in ("Name", "Sel") and n.name][:6]


class FlowChecks(Quiet):
    def __init__(self, reports, project, limited):
        self.reports, self.p, self.limited = reports, project, limited

    def hit(self, rule, node, e, note="", v=None, line=None, known=False, **kw):
        f = e.func or getattr(node, "home", None)
        if not known and v is not None and v.taint and v.src and rule in ("NUM-01", "NUM-02", "NUM-04", "NUM-11", "COL-01", "COL-02", "COL-09", "COL-15"):
            words = re.findall(r"[A-Za-z_]\w*", v.src)       # a number that came in somewhere else has gone through too many hands to say something about this line
            if words and f is not None and not any(w in f.unit.source for w in words[-1:]):
                return
        if f is None or v is not None and v.taint and v.hops > (3 if known else 0 if rule in ("NUM-01", "NUM-02", "NUM-04", "NUM-11", "COL-09", "COL-15") else 1 if rule[:3] in ("COL", "NUM", "STR", "EXC") else 3):
            return                                  # it went through so many objects that nobody can say it is still the same value
        r = self.reports.get(f.unit.path)
        if r is None or is_test(f.unit.path):
            return
        told = re.sub(r"^(split )+", "", v.src) if v is not None else ""
        src = f"from {told}" if told else ""
        r.hit("KT-" + rule, line or getattr(node, "at", node.line), f, "; ".join(x for x in (note, src) if x), names_of(node), outside=bool(v is not None and v.taint), **kw)

    # ---- null

    def sure(self, e, x, v, env):
        y = plain(x.x)
        t = getattr(x, "was", None)
        if t is not None and t.null == "" or v.null == "no":
            return
        var = y.var if y.k in ("Name", "Sel") else None
        why = v.why
        if v.null == "maybe" and re.search(r"entry of a map|finds nothing|can give null|leave out|takeIf|another type", why) or v.null == "yes" and why in ("null", "checked above"):
            if any(q.k == "Binary" and null_test(q)[0] is not None and show(null_test(q)[0]) == show(y) for q in everything(outermost(e.func), "Binary") if q.line <= x.line and q.op in ("==", "!=")):
                return
            special = re.search(r"getSystemService|getStringExtra|getIntExtra|getExtras|getParcelableExtra|getSerializableExtra|getByteArrayExtra|getDefaultAdapter", why + show(y))
            if e.func.unit.path.endswith(".kts"):
                return
            if y.k == "Call" and name_of(y) == "getDrawable" and re.search(r"\bR\.drawable\.|\bIcons\.", show(y)):
                return                              # it is part of the app
            if y.k == "Call" and y.args and re.search(r"\b(has|contains)\w*\(\s*" + re.escape(show(y.args[0].x)) + r"\s*\)", e.func.unit.text(max(1, outermost(e.func).line), x.line)):
                return                              # it was asked for just before
            if y.k == "Index" and len(y.idx) == 1:          # the key was asked for first
                m, k, src = show(y.x), show(y.idx[0]), text(outermost(e.func))
                if f"{m}.containsKey({k})" in src or f"{k} in {m}" in src or re.search(rf"\bin\s+{re.escape(m)}\.keys|{re.escape(m)}\.keys\.(for|map|filter|sort|associate)", src):
                    return
            self.hit("NUL-10" if special else "WEB-12" if "web" in v.taint and re.search("leave out|getParameter", why) else "NUL-01", x, e, f"{show(y)}: {why}", v if v.taint else None)
        elif var is not None and var.kind == "local" and var.init is not None and re.search(r"getSystemService|as \w+Manager\?", show(var.init)):
            self.hit("NUL-10", x, e, show(y))

    def null(self, e, node, x, v, env):
        """A value that can be null is used as if it were there."""
        if v.null == "yes" and v.why == "null" or not v.why or v.why in ("checked above", "another type"):
            return
        if x.t is None or x.t.null != "!":
            return
        if node.k == "Sel" and node.name in ("isNullOrEmpty", "isNullOrBlank", "orEmpty", "toString", "let", "also", "apply", "run"):
            return
        if re.search(r"getenv|getProperty", show(x)) and e.func.kind == "script":
            return
        if "nobody has set it yet" in v.why and filled(x):
            return
        if "not in the store" in v.why and "aliases()" in text(outermost(e.func)):
            return
        if any(u.k == "Call" and u.fn.k == "Sel" and u.fn.safe and show(plain(u.fn.x)) == show(plain(x)) for u in ups(x)):
            return                                  # value?.let { value.use() }
        self.hit("NUL-02", node, e, f"{show(x)}: {v.why}", once=("NUL-02", e.func.scope, show(x)))

    def cast(self, e, x, v, env):
        if x.safe or x.type.k == "TName" and x.type.null:
            return
        y, t = plain(x.x), x.type.t if hasattr(x.type, "t") else None
        have = y.t
        if t is None or have is None or t.name[0] == "#":
            return
        plc = have.name == "kotlin.Any" and re.search(r"org\.eclipse\.milo|plc4x", callee_of(y))
        if (have.null == "?" or plc) and (y.k in ("Name", "Sel", "Call", "Index")) and not (v.null == "no"):
            if plc:
                if not re.search(r"\bis\s|dataType|getDataType", text(outermost(e.func))):
                    self.hit("NUL-05", x, e, f"{show(y)} can be null or another type")
            elif have.name == "kotlin.Any" or re.search(r"entry of a map|can give null", v.why):
                if any(q.k == "Is" and show(plain(q.x)) == show(y) for q in everything(outermost(e.func), "Is")) or any(k.k == "IsTest" for u in ups(x) if u.k == "Case" for k in u.conds or ()):
                    return
                if y.k == "Index" and plain(y.x).k == "Name" and plain(y.x).name == "it" and y.idx and value(y.idx[0]) is not None and len(re.findall(r"\bit\[[^\]]+\]!? as ", text(outermost(e.func)))) >= 2:
                    return                          # a frame gives the values of a list that stands beside it
                if y.k == "Call" and name_of(y) == "newInstance" and re.search(r"(?i)constructor", show(y)) and "Throwable" in type_text(x.type):
                    return
                if show(y) == "value" and re.search(r"(?i)non_?null", outermost(e.func).name):
                    return
                if y.k == "Call" and re.search(r"Fragment", name_of(y)):
                    return
                if name_of(y) in ("getSystemService", "findViewById", "newProxyInstance", "getTag") if y.k == "Call" else False:
                    return
                if e.func.unit.path.endswith(".kts") or re.search(r"(?i)hilt|dagger|viewmodel_?factory", text(e.func)) or e.func.name == "equals":
                    return
                self.hit("NUL-05", x, e, f"{show(y)} can be {'null or ' if have.null else ''}another type")

    def stored(self, e, s, w, v, env):
        """val host: String = something of Java that can be null"""
        if s.type is not None and not s.type.null and v.null == "maybe" and s.init is not None and s.init.t is not None and s.init.t.null == "!" and v.why:
            self.hit("NUL-03", s, e, f"{show(s.init)}: {v.why}")

    # ---- positions and sizes

    def index(self, e, x, v, its, env):
        i = its[0] if its else None
        t = tname(x.x)
        if i is None or "Map" in t or t == "" and tname(x.idx[0]) not in INT:
            return
        n = value(x.idx[0])
        y = plain(x.x)
        at = plain(x.idx[0])
        if at.k == "Name" and at.name == "it" and any(u.k == "Lambda" and getattr(getattr(u, "func", None), "taker", None) is not None and re.search(r"Array$|^(Mutable)?List$|^repeat$", name_of(u.func.taker)) for u in ups(x)):
            return                                  # FloatArray(count) { heights[it] } counts from 0 up to count
        if i.bad("index", FAR | {"user"}) and not (i.lo and i.hi):
            if i.lo or i.hi:
                miss = "above" if i.lo else "below"
                self.hit("COL-01", x, e, f"{show(x.idx[0])} is not checked {miss}", i)
            else:
                self.hit("COL-01", x, e, show(x.idx[0]), i)
            return
        if i.taint & FAR and i.lo and i.hi and "index" not in i.clean:
            low, high = reach(x.idx[0]) or (0, 0)
            room = places(y)
            if room and (high >= room or low < 0) and not compared(e, x.idx[0]):
                self.hit("COL-01", x, e, f"{show(x.idx[0])} is {low} to {high}, and there are {room} places", i, known=True)
                return
        if isinstance(n, int) and n >= 0 and v.size <= n:
            if v.src.startswith("split ") and n >= 1:
                self.hit("STR-02", x, e, show(x), v if v.taint else None)
            elif y.k == "Call" and name_of(y) in ("split", "lines") and n >= 1:
                self.hit("STR-02", x, e, show(x))
            elif getattr(x.up, "k", "") == "Assign" and x.up.l is x:
                return                              # it is written, not read
            elif v.taint & {"device", "net", "msg", "app"} and tname(y) in ("kotlin.ByteArray",) and v.size < MANY and not size_seen(e, x, y):
                self.hit("PRT-05" if not is_radio(e) else "BLE-06", x, e, f"{show(x)} without asking how many bytes there are", v, once=("PRT-05", e.func.scope, show(y)))
            elif y.k == "Name" and y.var is not None and re.match(r"(?i)args$", y.name) and tname(y) == "kotlin.Array" and [q.name for q in outermost(e.func).params] == ["args"] and "Array<" in e.func.unit.lines[outermost(e.func).line - 1] and not size_seen(e, x, y):
                self.hit("COL-01", x, e, f"{show(x)} without asking how many there are")
            elif y.k == "Name" and y.var is not None and y.var.init is not None and plain(y.var.init).k == "Call" and name_of(plain(y.var.init)) == "split" and n >= 1 and not size_seen(e, x, y):
                self.hit("STR-02", x, e, show(x))

    # ---- calculations

    def calculated(self, e, node, op, a, b, l, r):
        t = tname(l)
        if op in ("/", "%") and tname(r) in INT and t in INT:
            if b.bad("zero", FAR | {"user"}) and not b.nz and value(r) is None:
                self.hit("NUM-04", node, e, show(r), b)
        if op in ("*", "+") and t in INT and "hash" not in e.func.name.lower() and bits(l.t) <= 32 and tname(node) in ("kotlin.Int",):
            for v, o, x in ((a, b, l), (b, a, r)):
                if v.bad("big") and not v.hi and tname(x) == "kotlin.Int" and not placed(node) and not (plain(x).k == "Binary" and plain(x).op == "/" and value(plain(x).r) == value(r if x is l else l)) and (op == "*" and (value(r if x is l else l) or 0) not in (0, 1)) and wide_source(x):
                    self.hit("NUM-01", node, e, show(node), v)
                    break

    def called(self, e, x, name, recv, args, env):
        n = name_of(x)
        y = recv_of(x)
        self.convert(e, x, name, n, recv, args, y)
        self.sizes(e, x, name, n, recv, args, y, env)
        sinks.look(self, e, x, name, n, recv, args, y, env)
        sinks.table(self, e, x, name, n, recv, args, y, env)
        self.text_of_place(e, x, name, n, recv, args, y)

    def plus(self, e, x, v, env):
        """unsafe { +text }"""
        if v.bad("html") and "number" not in v.clean and any(u.k == "Lambda" and getattr(u.func, "taker", None) is not None and name_of(u.func.taker) in ("unsafe", "script", "style") for u in ups(x)):
            self.hit("INJ-01", x, e, show(x.x), v)

    def convert(self, e, x, name, n, recv, args, y):
        """Texts and numbers that become smaller numbers."""
        if y is None:
            return
        t = tname(y)
        if n in ("toInt", "toLong", "toDouble", "toFloat", "toShort", "toByte") and t == "kotlin.String" and x.callee.startswith("kotlin.text"):
            if recv.bad("number", WIDE | {"db"} - {"file"}) and not e.func.unit.path.endswith(".gradle.kts") and "all" not in recv.clean and not in_try(x) and "db" not in recv.taint:
                self.hit("WEB-12" if "web" in recv.taint else "EXC-09", x, e, show(y), recv)
        elif n in ("valueOf", "enumValueOf") and args and (x.callee.startswith("enum.") or n == "enumValueOf"):
            v = args[0]
            if v.bad("name", WIDE) and not in_try(x):
                self.hit("WEB-12" if "web" in v.taint else "EXC-09", x, e, show(x.args[0].x), v)
            elif not v.taint and not in_try(x) and plain(x.args[0].x).k in ("Index", "Name") and re.match(r"args\b", show(x.args[0].x)):
                self.hit("EXC-09", x, e, show(x.args[0].x))
        elif y.k == "Call" and name_of(y) in ("read", "hashCode"):
            return
        elif n in ("toShort", "toByte") and t in ("kotlin.Int", "kotlin.Long") or n == "toInt" and t == "kotlin.Long":
            if recv.bad("small") and not (recv.lo and recv.hi) and not masked(y) and not kept_in(y) and not one_byte(y) and not any(u.k == "Call" and name_of(u) in ("toByteArray", "byteArrayOf") for u in ups(x)):
                self.hit("NUM-02", x, e, show(y), recv)
        elif n in ("toInt", "toLong") and t in FLOAT:
            if recv.bad("small") and not (recv.lo and recv.hi) and not kept_in(y):
                if not re.search(r"[/%]\s*(60|3600|86400)\b", text(outermost(e.func))):       # seconds for a person to read
                    self.hit("NUM-11", x, e, show(y), recv)
        if n in ("parse",) and name.startswith("java.time.") and args and args[0].bad("time", WIDE | {"stdin"}) and not in_try(x):
            self.hit("WEB-12" if "web" in args[0].taint else "TIM-09", x, e, show(x.args[0].x), args[0])

    def sizes(self, e, x, name, n, recv, args, y, env):
        """Lengths from outside, texts that are cut, and lists that may be empty."""
        if (name.endswith("Array.new") or name in ("java.nio.ByteBuffer.allocate", "java.nio.ByteBuffer.allocateDirect", "java.util.ArrayList.new", "kotlin.arrayOfNulls")) and args and tname(x.args[0].x) in INT:
            v = args[0]
            if v.bad("size") and not v.hi:
                self.hit("COL-15", x, e, show(x.args[0].x), v)
        elif n in ("substring", "subSequence") and name.startswith(("kotlin.text", "java.lang", "kotlin.String")) and y is not None:
            for a in x.args:
                z = plain(a.x)
                if z.k == "Binary" and z.op == "+" and value(z.r) == 1 and plain(z.l).k == "Call" and a is x.args[0]:
                    return                          # nothing found is -1, and -1 + 1 is the whole text
                if any(q.k == "Call" and name_of(q) in ("indexOf", "lastIndexOf", "indexOfFirst") for q in below(z)):
                    self.hit("STR-03", x, e, show(z))
                    return
                if z.k == "Name" and z.var is not None and z.var.init is not None and plain(z.var.init).k == "Call" and name_of(plain(z.var.init)) in ("indexOf", "lastIndexOf") and not asked(e, z):
                    self.hit("STR-03", x, e, f"{z.name} from {show(z.var.init)}")
                    return
            ks = [value(a.x) for a in x.args]
            top = max((k for k in ks if isinstance(k, int)), default=0)
            if top > recv.size and top > 0 and not size_seen(e, x, y, top) and not in_try(x) and not recv.clean & {"all"} and value(y) is None:
                self.hit("STR-01", x, e, show(x), recv if recv.taint else None)
        elif n in ("getValue",) and args and name.startswith("kotlin.collections") and args[0].bad("key", WIDE):
            self.hit("COL-09", x, e, show(x.args[0].x), args[0])
        elif n in ("copyOfRange", "sliceArray") and args and any(a.bad("size") and not a.hi for a in args):
            self.hit("COL-01", x, e, ", ".join(show(a.x) for a in x.args), next(a for a in args if a.taint))
        elif name == "kotlin.String.new" and len(args) >= 3 and any(a.bad("size") and not a.hi for a in args[1:]):
            self.hit("COL-01", x, e, show(x), next(a for a in args[1:] if a.taint))
        elif n in ("readText", "readBytes", "readAllBytes", "readRemaining") and recv.taint & {"net"} and "size" not in recv.clean and name.startswith(("kotlin.io", "java.io", "kotlin.")):
            self.hit("JSN-09", x, e, f"{show(x.fn)}() reads until the other side ends", recv)
        if name in ("kotlin.text.Regex.new", "java.util.regex.Pattern.compile") or n in ("toRegex", "toPattern") and name.startswith("kotlin.text"):
            v = args[0] if args and n not in ("toRegex", "toPattern") else recv
            if v.bad("regex"):
                self.hit("STR-07", x, e, show(x.args[0].x if x.args else y), v)
        elif n in ("matches", "containsMatchIn", "matchEntire", "find", "findAll", "replace", "split") and (args and args[0].taint or recv.taint):
            from checks_lang import regex_of
            k = y if tname(y) == "kotlin.text.Regex" else x.args[0].x if x.args else None
            pat = regex_of(k) if k is not None else None
            v = args[0] if args and args[0].taint else recv
            if pat and re.search(r"\((?:[^()\\]|\\.)*[+*}]\s*\??(?:\\s\??\*?)?\)[+*]|\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*]\$?", pat) and v.bad("size") and v.taint & FAR:
                self.hit("STR-06", x, e, pat[:60], v)

    def text_of_place(self, e, x, name, n, recv, args, y):
        """Formats, stored objects and other places."""
        if name in ("kotlin.text.format", "java.lang.String.format"):
            static = x.fn.k == "Sel" and getattr(x.fn.x, "names", None) is not None
            i = 1 if static and x.args and "Locale" in show(x.args[0].x) + tname(x.args[0].x) else 0
            v = (args[i] if i < len(args) else None) if static else recv
            a = (x.args[i].x if i < len(x.args) else None) if static else y
            if v is not None and v.bad("format") and value(a) is None:
                self.hit("STR-13", x, e, show(a), v)
        if name in ("java.io.ObjectInputStream.readObject", "java.beans.XMLDecoder.readObject") or n == "readObject" and tname(y).endswith(("ObjectInputStream", "XMLDecoder")):
            if not re.search(r"ObjectInputFilter|resolveClass|setObjectInputFilter", e.func.unit.source):
                self.hit("JSN-05", x, e, "objects of any class", recv if recv.taint else None)
        elif re.search(r"(XStream\.fromXML|Kryo\.readClassAndObject|org\.yaml\.snakeyaml\.Yaml\.(load|loadAs|loadAll))$", name) and args and (args[0].taint & (FAR | {"file"}) or "XStream" in name):
            if not re.search(r"SafeConstructor|allowTypes|setRegistrationRequired\(true", e.func.unit.source):
                self.hit("JSN-05", x, e, name.rsplit(".", 2)[-2], args[0])
        elif n in ("decodeFromString", "decodeFromStream", "fromJson", "readValue") and x.t is not None and any(a.bad("range") for a in args):
            c = self.p.classes.get(x.t.name)
            v = next(a for a in args if a.taint)
            if c is not None and c.node.params and not any(g.kind == "init" for g in c.funcs) and not re.search(r"(?i)\.(validate|check|isValid)\w*\(", text(outermost(e.func))):
                risky = [q.name for q in c.node.params if q.var is not None and self.p.type_of(q.type, c.unit, c) is not None and self.p.type_of(q.type, c.unit, c).name in (INT.keys() | FLOAT) and (SETPOINT.search(q.name) or SETPOINT.search(c.name))]
                if risky:
                    self.hit("JSN-04", x, e, f"nobody checks the range of {', '.join(risky[:4])} of {c.name}", v)
        elif n in ("save", "saveAll", "insert", "merge", "persist") and args and args[0].bad("record", frozenset({"web"})):
            a = plain(x.args[0].x)
            c = self.p.classes.get(tname(a))
            if c is not None and a.k == "Name" and a.var is not None and a.var.kind == "param" and re.search(r"(?i)repo|dao|accounts|store|entityManager|users|crud", show(y) + rtype(x)):
                risky = [q.name for q in c.node.params or [] if re.search(r"(?i)^(is_?)?(admin|role|roles|permission|enabled|verified|owner|price|balance|status|id)$|role|admin", q.name)]
                if risky:
                    self.hit("JSN-12", x, e, f"the caller can also set {', '.join(risky[:4])}", args[0])

    def compared(self, e, x, a, b, env):
        if x.op in ("==", "!="):
            for v, s, o in ((a, x.l, x.r), (b, x.r, x.l)):
                w = value(o)
                if "web" in v.taint and re.search(r"(?i)(?<![a-z])(roles?|is_?admin|user_?(type|role|level)|permissions?|access_?level)(?![a-z])", show(plain(s)) + " " + v.src) and (isinstance(w, (str, bool)) or re.search(r"(?i)role|admin", show(o))) and inside(x, "If", "When") is not None:
                    self.hit("ACC-08", x, e, show(x), v)
                    return
                if v.taint & {"stdin", "user"} and tname(s) == "kotlin.String" and isinstance(w, str) and re.fullmatch(r"[A-Za-z][A-Za-z ]+", w) and plain(s).k == "Name":
                    if not re.search(r"(?i)lowercase|uppercase|trim|ignoreCase", show(getattr(plain(s).var, "init", None)) if plain(s).var is not None else ""):
                        self.hit("STR-17", x, e, show(x), v)
                    return

    def returned(self, e, x, v, env):
        """A list of the class goes out although others can change it."""
        sinks.returned(self, e, x, v, env)
        f = e.func
        if x.x is None or f.kind != "fun" or f.cls is None or f.recv_type is not None or "private" in f.mods:
            return
        y = plain(x.x)
        t = getattr(f, "ret_t", None)
        if y.k == "Name" and y.var is not None and y.var.kind == "prop" and y.var.t is not None and t is not None:
            from checks_lang import MUTABLE
            if MUTABLE.match(y.var.t.name) and not MUTABLE.match(t.name) and t.name.startswith("kotlin.collections") and "private" in getattr(y.var.node, "mods", ()):
                self.hit("COL-06", x, e, f"{y.name} is a {y.var.t.short}")

    def written(self, e, x, v, env, node):
        sinks.written(self, e, x, v, env, node)

    def switched(self, e, s, v, env):
        pass


def callee_of(y):
    return getattr(y, "callee", "") or ""


def in_try(x):
    """An exception here is caught nearby."""
    n = x
    for u in ups(x):
        if u.k == "Try" and any(q is n for q in below(u.body)):
            return bool(u.catches)
        if u.k == "Lambda":
            c = getattr(u.func, "taker", None)
            if c is not None and name_of(c) == "runCatching":
                return True
    return False


def wide_source(x):
    """The number had the whole range: read as Int, not as a byte."""
    return not re.search(r"(?i)readByte|readUnsigned|toUByte|and 0xff", show(plain(x)) + show(getattr(plain(x).var, "init", None) if plain(x).k == "Name" and plain(x).var is not None else None))


def masked(y):
    y = plain(y)
    return y.k == "Infix" and y.name == "and" or any(q.k == "Infix" and q.name in ("and", "shr", "ushr") for q in below(y))


def asked(e, z):
    """The position was compared with -1 or 0."""
    return any(b.op in ("<", ">", "<=", ">=", "==", "!=") and (show(plain(b.l)) == z.name or show(plain(b.r)) == z.name) for b in everything(outermost(e.func), "Binary"))


def size_seen(e, x, y, top=0):
    """Somewhere before, the function asked for the size of this value."""
    t = re.escape(show(y))
    lines = e.func.unit.lines[max(0, outermost(e.func).line - 1):x.line]
    return top == 1 and re.search(t + r"\[0\]", "\n".join(lines[:-1] + [lines[-1].split(".substring")[0]])) is not None or re.search(t + r"\??\.(size|length|count|remaining|isEmpty|isNotEmpty|startsWith|lastIndex|indices)\b", "\n".join(lines)) is not None


def is_radio(e):
    return re.search(r"android\.(bluetooth|nfc)|no\.nordicsemi|juul\.kable", e.func.unit.source) is not None


__all__ = ["ARRAYS", "PEOPLE", "PLANTWORD", "SECRETWORD", "SENSOR", "SETPOINT", "after", "fixed_text", "in_loop", "inside", "nodes", "statement", "text", "text_parts", "uses", "writes_plant"]


def placed(n):
    """The number is a place in a list; a wrong one throws, and nothing goes on with it."""
    for u in ups(n):
        if u.k == "Index":
            return True
        if u.k not in ("Paren", "Binary"):
            return False
    return False


def kept_in(x):
    """coerceIn, or a remainder, somewhere in the calculation."""
    return any(q.k == "Call" and name_of(q) in ("coerceIn", "coerceAtMost", "clamp", "minOf", "min") or q.k == "Binary" and q.op == "%" for q in below(x))


def reach(x, deep=0):
    """The smallest and the largest number that a byte from a message can become here."""
    x = plain(x)
    if deep > 6 or x is None:
        return None
    n = value(x)
    if isinstance(n, int) and not isinstance(n, bool):
        return n, n
    if x.k in ("Index",) or x.k == "Call" and name_of(x) in ("get", "readByte"):
        return {"kotlin.Byte": (-128, 127), "kotlin.UByte": (0, 255)}.get(tname(x))
    if x.k == "Call" and name_of(x) in ("toInt", "toUInt", "toShort", "toLong", "toUByte") and not x.args and recv_of(x) is not None:
        r = reach(recv_of(x), deep + 1)
        return (0, 255) if r == (-128, 127) and name_of(x) == "toUByte" else r if r and (r[0] >= 0 or name_of(x) != "toUInt") else None
    if x.k == "Name" and x.var is not None and not x.var.mut and x.var.kind == "local" and x.var.init is not None:
        return reach(x.var.init, deep + 1)
    if x.k == "Infix" and x.name == "and":
        mask = value(x.r) if isinstance(value(x.r), int) else value(x.l)
        r = reach(x.l if mask == value(x.r) else x.r, deep + 1)
        return (0, min(mask, 255 if r[0] < 0 else r[1])) if isinstance(mask, int) and mask >= 0 and r else None
    if x.k == "Infix" and x.name in ("shr", "ushr") and isinstance(value(x.r), int):
        r = reach(x.l, deep + 1)
        return (0, r[1] >> value(x.r)) if r and r[0] >= 0 else None
    return None


def places(y):
    """How many places a table has that is made in the same file and never gets longer, or None."""
    s = y.var if y.k in ("Name", "Sel") else None
    if s is None or s.mut or s.init is None or s.by is not None or s.kind not in ("prop", "local"):
        return None
    c = plain(s.init)
    if c.k != "Call" or lambda_of(c):
        return None
    n = name_of(c)
    if re.fullmatch(r"(Byte|Short|Int|Long|Float|Double|Boolean|Char|UByte|UInt)Array", n) and len(c.args) == 1:
        return value(c.args[0].x) if isinstance(value(c.args[0].x), int) else None
    if re.fullmatch(r"((byte|short|int|long|float|double|boolean|char|ubyte|uint)A|a)rrayOf|listOf", n) and c.args and not any(getattr(a, "spread", False) for a in c.args):
        return len(c.args)
    return None


def lambda_of(c):
    return any(q.k == "Lambda" for q in below(c, False) if q.up is c or getattr(q.up, "up", None) is c)


def compared(e, x):
    """The function looks at the number before."""
    t = [show(q) for q in below(x) if q.k == "Index" or q.k == "Name" and tname(q) in INT]
    before = "\n".join(e.func.unit.lines[max(0, outermost(e.func).line - 1):x.line])
    return any(re.search(re.escape(w) + r"[\w.()& ]{0,30}\s*(<|>|==|!=|!?\bin\b)|(require|check|when)\s*\([^)\n]*" + re.escape(w), before) for w in t)


def one_byte(x):
    """val next = input.read(): the number is 0 to 255, or -1."""
    x = plain(x)
    i = x.var.init if x.k == "Name" and x.var is not None else None
    return i is not None and plain(i).k == "Call" and name_of(plain(i)) == "read" and not plain(i).args
