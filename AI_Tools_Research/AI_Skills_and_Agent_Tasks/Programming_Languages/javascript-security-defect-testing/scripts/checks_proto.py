#!/usr/bin/env python3
"""Functions that set a value deep inside an object, or merge one object into another, by keys that are not their own.

With the key __proto__, or constructor and then prototype, such a function leaves its object and changes every object of the
program. The shape of the function shows it, whoever calls it: a cursor that moves one key deeper and is then written to, or a
function that calls itself with the child that already exists."""
import re

from jslook import fixed, strip, walk

EACH = {"forEach", "map", "reduce", "some", "every", "filter", "each", "forOwn", "forIn", "reduceRight", "find", "eachProp", "objectEach", "mapValues", "keys", "eachKey"}
NUMS = re.compile(r"(^|\.)(index|indices|idx|coords?|shape|size|dims?|dimensions)$", re.I)
INDEX = re.compile(r"^(i{1,3}|j|n|m|x|idx|ii|len|l|last|index|count|pos|offset|length|num)$")
SELF = re.compile(r"__proto__|['\"]prototype['\"]|isPrototypePolluted|isUnsafe\w*|isSafe\w*|unsafeKeys?|dangerousKeys?|\b\w*PROTO\b|isPrototype|[pP]rototypePollution")


def run(r, u, project):
    taken = {f["line"] for f in r.items if f["rule"].startswith("JS-PRO-0")}
    for f in u.functions:
        if inner(f):
            continue
        s = Shape(f, u, project)
        for rule, n, note in s.path() or s.merge() or s.parsed() or ():
            at = getattr(n, "at", None) or n.line
            if at in taken:
                continue
            taken.add(at)
            r.hit(rule, at, n.fn, note, (), None)


def inner(f):
    """A callback of a loop belongs to the function around it."""
    c = f.up
    return c is not None and c.k == "Call" and f in [strip(a) for a in c.args] and verb(c) in EACH and f.fn is not None


def verb(c):
    """The name of the loop: x.forEach(f), _.each(x, f), forOwn(x, f), each.call(x, f)."""
    d = strip(c.f)
    if d.k == "Mem" and not d.computed:
        if d.prop in ("call", "apply"):
            d = strip(d.obj)
        if d.k == "Mem":
            return d.prop
    if d.k == "Id":
        got = re.sub(r"^_|_?Deep$", "", d.name)
        return next((x for x in EACH if x != "keys" and x.lower() == got.lower()), {"foreachkey": "eachKey", "eachown": "forOwn", "iterate": "each", "arrayeach": "forEach", "objecteach": "objectEach", "baseforown": "forOwn"}.get(got.lower(), ""))
    return ""


def names_of(f):
    """Every name the function is given: var a = module.exports = function b () {}"""
    out, n = {f.name, f.label}, f
    while n.up is not None and n.up.k in ("Asg", "Dtor", "As", "Var"):
        n = n.up
        l = strip(n.left) if n.k == "Asg" else strip(n.id) if n.k == "Dtor" else None
        if l is not None:
            out.add(l.name if l.k == "Id" else l.prop if l.k == "Mem" and not l.computed else None)
    return out - {None, "", "exports", "prototype"}


def ids(e):
    return {x.bind for x in walk(e, "Id") if getattr(x, "bind", None) is not None} if e is not None else set()


def bind(e):
    e = strip(e)
    return getattr(e, "bind", None) if e.k == "Id" else None


class Shape:
    def __init__(self, f, u, project):
        self.f, self.u, self.p = f, u, project
        self.nodes, self.sets = [], []                    # sets: (binding, value) of every plain assignment
        for n in () if f.body is None else walk(f.body, "Asg", "Var", "Call", "ForIn", "ForOf", "For", "Ret", "Fn", "Upd"):
            g = n.fn if n.k != "Fn" else n
            while g is not None and g is not f and (inner(g) or False):
                g = g.fn
            if g is f:
                self.nodes.append(n)
        for n in self.nodes:
            if n.k == "Asg":
                b = bind(n.left)
                if b is not None:
                    self.sets.append((b, n.right))
            elif n.k == "Var":
                for d in n.decls:
                    if d.init is not None and strip(d.id).k == "Id":
                        self.sets.append((getattr(strip(d.id), "bind", None), d.init))
        self.numbers = {bind(n.e) for n in self.nodes if n.k == "Upd"} | {b for b, v in self.sets if strip(v).k == "Num" or strip(v).k == "Mem" and strip(v).computed and NUMS.search(u.text_of(strip(v).obj)) or re.match(r"(parseInt|Number)\(", u.text_of(v))}
        for n in self.nodes:
            if n.k == "Fn" and inner(n) and verb(n.up) not in ("reduce", "reduceRight", "each", "forOwn", "forIn", "eachProp", "objectEach", "mapValues") and len(n.params) > 1:
                self.numbers |= {x.bind for x in [strip(n.params[1].id)] if x.k == "Id" and hasattr(x, "bind")}

    def key(self, k):
        """The key can be any text."""
        k = strip(k)
        if k.k in ("Num", "Str", "Upd") or fixed(k) is not None and k.k != "Id":
            return False
        if k.k == "Bin":
            return k.op == "+" and not any(strip(x).k == "Num" for x in (k.a, k.b))
        if k.k == "Id":
            b = getattr(k, "bind", None)
            return not INDEX.match(k.name) and b not in self.numbers
        if k.k == "Mem":
            return k.computed and not NUMS.search(self.u.text_of(k.obj)) or not k.computed and re.match(r"(p|k|key|prop|property|name|field|path|segment|token|attr)$", k.prop) is not None
        return k.k in ("Call", "Asg", "Tpl", "Seq", "Log", "Cond")

    def child(self, e, b=None):
        """The members with a free key in e (of the binding b)."""
        out = [m for m in walk(e, "Mem", into=False) if m.computed and self.key(m.prop) and strip(m.obj).k == "Id" and (b is None or bind(m.obj) is b)]
        if not out and b is not None:                    # at = getChild(at, key)
            out = [c for c in walk(e, "Call", into=False) if len(c.args) > 1 and bind(c.args[0]) is b and strip(c.args[1]).k == "Id" and self.key(c.args[1]) and re.search(r"get|child|step|deep|resolve|next|ensure|descend", self.u.text_of(c.f), re.I)]
        return out

    def guarded(self, key, obj):
        """True when __proto__ cannot pass; a text when only a part is kept out."""
        t = self.u.text[self.f.start:self.f.end]
        for n in self.nodes:
            if n.k == "Call":
                g = self.p.goes(n)
                if g is not None and g is not self.f:
                    gu = next((x for x in self.p.units if x.look is self.p.look_of(g)), None)
                    t += gu.text[g.start:g.end] if gu else ""
        names = set(re.findall(r"\b[A-Za-z_$][\w$]*", t))
        whole = "\n".join(s for s in self.u.lines if "__proto__" in s and (s.strip().startswith(("if", "return", "case", "&&", "||")) or names & set(re.findall(r"\b[A-Za-z_$][\w$]*", s.split("=")[0]))) and not s.strip().startswith(("//", "*")))
        for m in re.finditer(r"(?:hasOwnProperty|hasOwn|\bhas|\bown|owns)(?:\.call)?\(\s*([\w$.]+)\s*,\s*([^)]+)\)|([\w$.]+)\.hasOwnProperty\(\s*([^)]+)\)", t):
            o, k = m[1] or m[3], (m[2] or m[4]).strip()
            if o == obj and k == key:
                return True
        if re.search(r"getOwnPropertyNames\(\s*" + re.escape(obj) + r"\s*\)\s*\.(indexOf|includes)", t):
            return True
        if re.search(r"Object\.create\(\s*null\s*\)", t) and not SELF.search(t):
            return True
        if not SELF.search(t) and not whole:
            return False
        t += whole
        if re.search(r"constructor|\bprototype['\"|)$/]|unsafe|dangerous|isSafe|pollut|\bin\s+Object\.prototype|Object\.prototype\s*[=!]==|[=!]==\s*Object\.prototype", t, re.I):
            return True
        return "only"

    def path(self):
        """A cursor that goes one key deeper, and a write at the cursor."""
        far = {}
        for b, v in self.sets:
            if b is None:
                continue
            m = self.child(v, b)
            if not m:                                    # next = at[key]; at = next
                for x in ids(v):
                    for c, w in self.sets:
                        if c is x and c is not b:
                            m = m or self.child(w, b)
            if m:
                far[b] = m[0]
        for n in self.nodes:
            if n.k == "Fn" and inner(n) and verb(n.up) in ("reduce", "reduceRight") and n.params and strip(n.params[0].id).k == "Id":
                b = getattr(strip(n.params[0].id), "bind", None)
                back = [n.body] if n.body.k != "Block" else [x.e for x in walk(n.body, "Ret") if x.e is not None and x.fn is n]
                back = [strip(e).items[-1] if strip(e).k == "Seq" else e for e in back]
                m = [c for e in back for c in self.child(e, b)] if b is not None else []
                if m:
                    far[b] = m[0]
        for c in self.calls():                            # set(at[key], rest, value)
            for i, a in enumerate(c.args):
                b = getattr(strip(self.f.params[i].id), "bind", None) if i < len(self.f.params) else None
                m = self.child(a, b) if b is not None else []
                for x in ids(a) if b is not None and not m else ():
                    for y, w in self.sets:
                        if y is x:
                            m = m or self.child(w, b)
                rest = any(re.search(r"\.(slice|shift|splice|substr|substring|join|replace)\(|\+\s*1|rest|tail|remain|path|keys", self.u.text_of(z)) for j, z in enumerate(c.args) if j != i)
                if m and rest and not self.loop_keys():
                    far[b] = m[0]
        for b, v in self.sets:                            # at = keys.reduce(step, object)
            w = strip(v)
            if b is not None and w.k == "Call" and verb(w) in ("reduce", "reduceRight") and len(w.args) > 1 and strip(w.args[0]).k == "Id":
                far[b] = w
        if not far:
            return None
        for _ in range(2):
            for b, v in self.sets:                        # parent = at
                x = bind(v)
                if x in far and b is not None and b not in far:
                    far[b] = far[x]
        put = [(n, n.left) for n in self.nodes if n.k == "Asg" and strip(n.left).k == "Mem" and strip(n.left).computed and self.key(strip(n.left).prop) and bind(strip(n.left).obj) in far]
        if not put:
            return None
        whole = self.u.text[self.f.start:self.f.end]
        if re.search(r"\btrie|charAt|letter|\bchars?\b|codePoint", whole, re.I):    # a tree of letters, not of names
            return None
        last = next((x for x in reversed(put) if strip(x[0].right).k not in ("Obj", "Arr") and not re.search(r"\|\|\s*(\{\s*\}|\[\])|\{\s*\}|\[\s*\]", self.u.text_of(x[0].right))), None)
        if last is None:                                  # only empty objects are made on the way
            return None
        l = strip(last[1])
        g = self.guarded(self.u.text_of(l.prop).strip(), self.u.text_of(l.obj).strip())
        if g is True:
            return None
        note = "only __proto__ is refused; constructor and then prototype is the other way" if g else "a path with __proto__ or constructor.prototype leaves the object"
        return [("JS-PRO-03", last[0], note)]

    def calls(self):
        """Calls of itself, also over one other function."""
        me = names_of(self.f)
        for n in self.nodes:
            if n.k != "Call":
                continue
            d = strip(n.f)
            nm = d.name if d.k == "Id" else d.prop if d.k == "Mem" and not d.computed else None
            if nm == "callee" or nm in ("call", "apply") and d.k == "Mem" and self.u.text_of(d.obj).split(".")[-1] in me | {"callee"} or nm in me:
                yield n
                continue
            g = self.p.goes(n)
            if g is self.f or g is None and nm and re.search(r"merge|extend|assign|defaults|deep|mixin|combine|override", nm, re.I) and len(n.args) > 1 and not re.match(r"(Object|_|lodash|\$|jQuery)$", self.u.text_of(d.obj) if d.k == "Mem" else ""):
                yield n
            elif g is not None and g.body is not None and any(self.p.goes(c) is self.f for c in walk(g.body, "Call")):
                yield n

    def loop_keys(self):
        """Names that hold a key of the object that is merged in."""
        if hasattr(self, "keys_"):
            return self.keys_
        out, lists = set(), set()
        names = re.compile(r"(Object|Reflect|_|lodash)\.(keys|getOwnPropertyNames|ownKeys|entries|keysIn)\(|\bkeys\(|getKeys|allKeys|ownKeys")
        for b, v in self.sets:
            if names.search(self.u.text_of(v)):
                lists.add(b)
        for n in self.nodes:
            if n.k == "ForIn" or n.k == "ForOf" and (names.search(self.u.text_of(n.right)) or ids(n.right) & lists):
                out |= ids(n.left) | {getattr(x, "bind", None) for x in walk(n.left, "Id")}
            if n.k == "Fn" and inner(n):
                c = n.up
                o = strip(c.f).obj if strip(c.f).k == "Mem" and strip(c.f).prop not in ("call", "apply") else c.args[0]
                named = names.search(self.u.text_of(o)) or ids(o) & lists
                ps = [strip(p.id) for p in n.params]
                if named and ps:
                    out |= {getattr(x, "bind", None) for x in walk(ps[1 if verb(c).startswith("reduce") and len(ps) > 1 else 0], "Id")}
                elif verb(c) in ("each", "forOwn", "forIn", "eachProp", "objectEach", "forEach", "eachKey") and len(c.args) > 1 and ps:
                    out |= {getattr(x, "bind", None) for p in ps[:2] for x in walk(p, "Id")}
        for b, v in self.sets:
            m = strip(v)
            if m.k == "Mem" and m.computed and (ids(m.obj) & lists or names.search(self.u.text_of(m.obj))) or m.k == "Call" and m.f.k == "Mem" and m.f.prop in ("shift", "pop") and ids(m.f.obj) & lists:
                out.add(b)
        out.discard(None)
        self.keys_ = out
        return out

    def own_keys(self, l):
        """Object.keys(x).forEach(k => { x[k] = clean(x[k]) }): the keys are its own."""
        o = re.escape(self.u.text_of(l.obj).strip())
        k = self.u.text_of(l.prop).strip()
        t = self.u.text[self.f.start:self.f.end]
        return re.search(rf"(Object|Reflect)\.(keys|entries|ownKeys)\(\s*{o}\s*\)", t) is not None and len(set(re.findall(r"(?:Object|Reflect)\.(?:keys|entries|ownKeys)\(\s*([^()]+)\)", t))) == 1 or re.search(rf"\b{re.escape(k)}\s+in\s+{o}\s*\)", t) is not None and len(set(re.findall(r"\bin\s+([\w$.]+)\s*\)", t))) == 1 and re.fullmatch(r"[\w$]+", k) is not None

    def merge(self):
        """Child and child are merged by the function itself, and the result is written under a key of the other object."""
        keys = self.loop_keys()
        if not inner(self.f):                             # one step of a merge in a function of its own: (target, value, key)
            keys = keys | {getattr(strip(p.id), "bind", None) for p in self.f.params if strip(p.id).k == "Id" and re.match(r"(k|key|prop|property|name|field|attr|p)$", strip(p.id).name)}
        lists = [n for n in self.nodes if n.k == "Asg" and strip(n.left).k == "Mem" and strip(n.left).computed and (ids(strip(n.left).prop) & keys or strip(strip(n.left).prop).k == "Mem" and self.key(strip(n.left).prop))]
        if not lists:
            return None
        again = list(self.calls()) + [n for n in self.nodes if n.k == "Call" and n.f.k == "Mem" and n.f.prop in ("push", "unshift") and any(strip(a).k in ("Obj", "Arr") for a in n.args)]
        for n in reversed(lists):
            l = strip(n.left)
            if self.own_keys(l):
                continue
            o, k = self.u.text_of(l.obj).strip(), self.u.text_of(l.prop).strip()

            def held(e):
                return any(self.u.text_of(m.obj).strip() == o and self.u.text_of(m.prop).strip() == k for m in walk(e, "Mem") if m.computed)
            also = {b for b, v in self.sets if b is not None and held(v)}
            for _ in range(2):
                also |= {b for b, v in self.sets if b is not None and strip(v).k in ("Id", "Cond", "Log", "Call") and ids(v) & also}
            if any(held(a) or ids(a) & also for c in again for a in c.args):
                g = self.guarded(k, o)
                t = self.u.text[self.f.start:self.f.end]
                if g is True or g and re.search(r"typeof[^=]+===?\s*['\"]object|[pP]lain|constructor\s*===?\s*Object", t):
                    return None
                best = next((x for x in lists if strip(x.right).k not in ("Obj", "Arr") and self.u.text_of(strip(x.left).obj).strip() == o), n)
                return [("JS-PRO-02", best, "only __proto__ is refused; constructor and then prototype is the other way" if g else "the key __proto__ of the second object reaches the prototype of all objects")]
        return None

    def parsed(self):
        """Two keys that were cut out of a text: section and name of a settings file."""
        cut = {b for b, v in self.sets if b is not None and re.search(r"\.(match|exec|split|slice|substring|substr|trim|replace)\(|\bmatch\[|\bm\[\d", self.u.text_of(v)) and strip(v).k in ("Call", "Mem", "Log")}
        for n in self.nodes:
            l = strip(n.left) if n.k == "Asg" else None
            if l is None or l.k != "Mem" or not l.computed or not self.key(l.prop):
                continue
            o = strip(l.obj)
            if o.k == "Mem" and o.computed and self.key(o.prop) and (ids(l.prop) & cut) and (ids(o.prop) & cut or strip(o.prop).k == "Mem"):
                if self.guarded(self.u.text_of(l.prop).strip(), self.u.text_of(o).strip()) is False and self.guarded(self.u.text_of(o.prop).strip(), self.u.text_of(o.obj).strip()) is False:
                    return [("JS-PRO-01", n, "both keys come out of the text: with __proto__ as the first, every object gets the second")]
        return None


def safe(n, key, base, engine):
    """The function around n refuses the dangerous keys."""
    f = n.fn
    if f is None:
        return False
    while inner(f):
        f = f.fn
    s = Shape(f, engine.u, engine.p)
    return s.guarded(engine.u.text_of(key).strip(), engine.u.text_of(base).strip()) is True
