#!/usr/bin/env python3
"""What every name in a file refers to, and helpers to look at the tree.

A name gets a canonical form, such as  child_process.exec ,  express().get  or  http.req.body , so that the checks do not
depend on how a team names its variables.
"""
import re

from jsmodel import N, kids

WEB_VERBS = {"get", "post", "put", "patch", "delete", "del", "all", "use", "head", "options", "route", "param", "ws", "copy", "search"}
ALIAS = {"node:": "", "fs-extra": "fs", "graceful-fs": "fs", "fs/promises": "fs.promises", "stream/promises": "stream.promises", "timers/promises": "timers.promises", "dns/promises": "dns.promises", "util/types": "util.types", "mysql2/promise": "mysql2", "path/posix": "path", "path/win32": "path", "bluebird": "Promise", "electron/main": "electron", "electron/renderer": "electron"}
GLOBAL = {"window", "globalThis", "self", "global", "top", "parent", "frames"}


def is_test(path):
    return re.search(r"(^|/)(tests?|__tests__|__mocks__|spec|specs|e2e|cypress|fixtures?|mocks?)/|[._-](test|spec|stories|mock|cy)\.[cm]?[jt]sx?$", path, re.I) is not None


def is_example(path):
    return re.search(r"(^|/)(examples?|samples?|demos?|bench(marks?)?|docs?)/|\.examples?\.\w+$", path, re.I) is not None


def walk(n, *kinds, into=True):
    """Every node under n, in the order of the text. into=False stays out of functions inside."""
    stack = [n]
    while stack:
        x = stack.pop()
        if not kinds or x.k in kinds:
            yield x
        if not into and x is not n and x.k == "Fn":
            continue
        stack.extend(reversed(kids(x)))


def own(fn, *kinds):
    """Nodes of this function, without the functions inside it."""
    return walk(fn, *kinds, into=False) if fn.k != "Program" else (x for x in walk(fn, *kinds, into=False))


def strip(e):
    while e is not None and e.k in ("As", "NonNull"):
        e = e.e
    return e


class Bind:
    """One declared name."""
    __slots__ = ("name", "kind", "node", "scope", "init", "key", "reads", "writes", "role", "fn", "cache", "exported", "param", "rest")

    def __init__(self, name, kind, node, scope, init=None, key=None):
        self.name, self.kind, self.node, self.scope, self.init, self.key = name, kind, node, scope, init, key
        self.reads, self.writes, self.role, self.fn, self.cache, self.exported, self.param, self.rest = [], [], None, None, None, False, None, False

    def __repr__(self):
        return f"<{self.kind} {self.name}>"


class Scope:
    def __init__(self, up, node, is_fn):
        self.up, self.node, self.is_fn, self.names = up, node, is_fn, {}

    def find(self, name):
        s = self
        while s is not None:
            b = s.names.get(name)
            if b is not None:
                return b
            s = s.up
        return None

    def home(self):
        s = self
        while not s.is_fn:
            s = s.up
        return s


def targets(p, path=()):
    """(Id node, way to it, default) for each name in a pattern. The way is a tuple of keys, None for a computed one."""
    if p is None:
        return
    if p.k == "Id":
        yield p, path, None
    elif p.k == "ObjP":
        for x in p.props:
            step = path + (("...",) if x.rest else (x.key if isinstance(x.key, str) else None,))
            for t, w, d in targets(x.value, step):
                yield t, w, x.init if d is None else d
    elif p.k == "ArrP":
        for i, x in enumerate(p.items):
            if x is not None:
                for t, w, d in targets(x.value, path + ("..." if x.rest else i,)):
                    yield t, w, x.init if d is None else d
    elif p.k in ("Obj", "Arr"):                                # a pattern on the left of =
        for i, x in enumerate(p.props if p.k == "Obj" else p.items):
            if x is None:
                continue
            if x.k == "Spread":
                yield from targets(x.e, path + ("...",))
            elif x.k == "Prop":
                yield from targets(x.value, path + (x.key if isinstance(x.key, str) else None,))
            else:
                yield from targets(x, path + (i,))
    elif p.k == "Asg":
        for t, w, d in targets(p.left, path):
            yield t, w, p.right
    elif p.k == "Mem":
        yield p, path, None


class Look:
    """Scopes and canonical names of one unit."""

    def __init__(self, unit):
        self.unit, self.unknown, self.binds = unit, [], []
        self.top = Scope(None, unit.tree, True)
        self.fields = {}                                   # class node -> field name -> [values]
        self.exports = {}                                  # name -> node or Bind
        self.hoist(unit.tree, self.top)
        self.visit_all(unit.tree, self.top)
        for n in walk(unit.tree, "Asg"):
            l = n.left
            if l.k == "Mem" and not l.computed and l.obj.k == "This":
                c = self.klass(l)
                if c is not None:
                    self.fields.setdefault(c, {}).setdefault(l.prop, []).append(n.right)
        for c in walk(unit.tree, "Class"):
            for m in c.members:
                if m.kind == "field" and m.value is not None and isinstance(m.key, str):
                    self.fields.setdefault(c, {}).setdefault(m.key.lstrip("#"), []).append(m.value)
        self.find_exports()

    @staticmethod
    def klass(n):
        p = n
        while p is not None and p.k != "Class":
            p = p.up
        return p

    # ---- declarations
    def declare(self, scope, name, kind, node, init=None, key=None):
        old = scope.names.get(name)
        if old is not None and kind == "var" and old.kind in ("var", "param", "function"):
            if init is not None:
                old.writes.append((node, init, key))
            return old
        b = scope.names[name] = Bind(name, kind, node, scope, init, key)
        self.binds.append(b)
        return b

    def hoist(self, fn, scope):
        """var and function names belong to the whole function."""
        for n in walk(fn, "Var", into=False):
            if n.kind == "var" and (n.fn is fn or fn.k == "Program" and n.fn is None):
                for d in n.decls:
                    for t, way, dflt in targets(d.id):
                        b = self.declare(scope, t.name, "var", t, None, way or None)
                        t.bind = b

    def visit_all(self, n, scope):
        stack = [(n, scope)]
        while stack:
            n, s = stack.pop()
            f = getattr(self, "v_" + n.k, None)
            if f is not None:
                got = f(n, s)
                if got is not None:
                    stack.extend(reversed(got))
                    continue
            stack.extend((c, s) for c in reversed(kids(n)))

    def block_names(self, body, s):
        for x in body:
            y = x.decl if x.k == "Export" and isinstance(getattr(x, "decl", None), N) else x
            if y.k == "Var" and y.kind != "var":
                for d in y.decls:
                    for t, way, dflt in targets(d.id):
                        t.bind = self.declare(s, t.name, y.kind, t, None, way or None)
            elif y.k == "Fn" and y.decl and y.name:
                b = self.declare(s, y.name, "function", y)
                b.fn = y
            elif y.k == "Class" and y.decl and y.name:
                self.declare(s, y.name, "class", y)
            elif y.k == "Import":
                for a, b in y.names:
                    self.declare(s, b, "import", y, None, (y.source, a))
            elif y.k == "Enum":
                self.declare(s, y.name, "enum", y)
            elif y.k == "Space" and isinstance(y.name, str):
                self.declare(s, y.name, "namespace", y)
            elif y.k == "Label":
                self.block_names([y.body], s)

    def v_Program(self, n, s):
        self.block_names(n.body, s)
        return [(c, s) for c in kids(n)]

    def v_Block(self, n, s):
        inner = Scope(s, n, False)
        self.block_names(n.body, inner)
        return [(c, inner) for c in kids(n)]

    def v_Switch(self, n, s):
        inner = Scope(s, n, False)
        for c in n.cases:
            self.block_names(c.body, inner)
        return [(n.e, s)] + [(c, inner) for c in n.cases]

    def v_For(self, n, s):
        inner = Scope(s, n, False)
        first = getattr(n, "init", None) or getattr(n, "left", None)
        if first is not None and first.k == "Var":
            self.block_names([first], inner)
        return [(c, inner) for c in kids(n)]

    v_ForIn = v_ForOf = v_For

    def v_Try(self, n, s):
        out = [(n.body, s)]
        if n.handler is not None:
            inner = Scope(s, n, False)
            for t, way, d in targets(n.param):
                t.bind = self.declare(inner, t.name, "catch", t, None, way or None)
            out.append((n.handler, inner))
        if n.final is not None:
            out.append((n.final, s))
        return out

    def v_Fn(self, n, s):
        if n.name and not n.decl and n.method is None:
            s = Scope(s, n, False)
            self.declare(s, n.name, "function", n).fn = n
        inner = Scope(s, n, True)
        n.scope_ = inner
        n.pbinds = []
        for i, p in enumerate(n.params):
            for t, way, d in targets(p.id):
                b = self.declare(inner, t.name, "param", t, None, way or None)
                b.param, b.rest = (n, i), p.rest
                t.bind = b
                n.pbinds.append(b)
        if n.body is None:
            return [(p, inner) for p in n.params]
        self.hoist(n, inner)
        if n.body.k == "Block":
            self.block_names(n.body.body, inner)
            return [(p, inner) for p in n.params] + [(m, s) for m in getattr(n, "marks", [])] + [(c, inner) for c in n.body.body]
        return [(p, inner) for p in n.params] + [(n.body, inner)]

    def v_Class(self, n, s):
        if n.name and not n.decl:
            s = Scope(s, n, False)
            self.declare(s, n.name, "class", n)
        return [(c, s) for c in kids(n)]

    def v_Dtor(self, n, s):
        for t, way, dflt in targets(n.id):
            b = getattr(t, "bind", None) or s.find(t.name)
            t.bind = b
            if b is not None:
                src = n.init if n.init is not None else None
                if n.up is not None and n.up.up is not None and n.up.up.k in ("ForOf", "ForIn") and n.up.up.left is n.up:
                    b.writes.append((n, n.up.up, "each"))
                elif src is not None:
                    if b.init is None and not b.writes:
                        b.init, b.key = src, way or None
                    else:
                        b.writes.append((n, src, way or None))
        return [(c, s) for c in kids(n) if c is not n.id] + [(x, s) for x in self.inner_values(n.id)]

    def inner_values(self, p):
        """Computed keys and defaults inside a pattern."""
        if p.k == "ObjP":
            for x in p.props:
                if isinstance(x.key, N):
                    yield x.key
                if x.init is not None:
                    yield x.init
                yield from self.inner_values(x.value)
        elif p.k == "ArrP":
            for x in p.items:
                if x is not None:
                    if x.init is not None:
                        yield x.init
                    yield from self.inner_values(x.value)

    def v_Param(self, n, s):
        return [(x, s) for x in [n.init, *n.marks] if x is not None] + [(x, s) for x in self.inner_values(n.id)]

    def v_Asg(self, n, s):
        for t, way, d in targets(n.left):
            if t.k == "Id":
                b = s.find(t.name)
                t.bind, t.scope_ = b, s
                if b is not None:
                    b.writes.append((n, n.right if n.op == "=" else None, way or None))
                    if n.op != "=":
                        b.reads.append(t)
                elif n.op == "=":
                    self.unknown.append((t, "write"))
        return [(c, s) for c in ([n.right] if n.left.k == "Id" else kids(n))]

    def v_Upd(self, n, s):
        if n.e.k == "Id":
            b = s.find(n.e.name)
            n.e.bind = b
            if b is not None:
                b.writes.append((n, None, None))
            return []
        return None

    def v_Id(self, n, s):
        if getattr(n, "bind", None) is None:
            n.bind = s.find(n.name)
            if n.bind is None:
                self.unknown.append((n, "read"))
        if n.bind is not None and n is not n.bind.node:
            n.bind.reads.append(n)
        n.scope_ = s
        return []

    def v_Jsx(self, n, s):
        if n.tag and (n.tag[0].isupper() or "." in n.tag):
            b = s.find(n.tag.split(".")[0])
            if b is not None:
                b.reads.append(n)
        return None

    # ---- what a module gives out
    def find_exports(self):
        for n in self.unit.tree.body:
            if n.k == "Export":
                if n.default:
                    self.exports["default"] = n.decl
                    name = getattr(n.decl, "name", None)
                    if name and n.decl.k in ("Fn", "Class") and self.top.names.get(name) is not None:
                        self.top.names[name].exported = True
                elif n.decl is not None:
                    d = n.decl
                    if d.k == "Var":
                        for x in d.decls:
                            for t, w, _ in targets(x.id):
                                self.exports[t.name] = getattr(t, "bind", None)
                    elif getattr(d, "name", None):
                        self.exports[d.name] = d
                        if self.top.names.get(d.name) is not None:
                            self.top.names[d.name].exported = True
                elif n.source is None:
                    for a, b in n.names:
                        self.exports[b] = self.top.find(a)
        for n in walk(self.unit.tree, "Asg"):
            l = n.left
            if l.k != "Mem" or l.computed:
                continue
            t = dotted(l)
            if t in ("module.exports", "exports", "exports.default"):
                r = strip(n.right)
                while r.k == "Asg":
                    r = strip(r.right)
                self.exports.setdefault("default", r)
                if r.k == "Obj":
                    for p in r.props:
                        if p.k == "Prop" and isinstance(p.key, str):
                            self.exports[p.key] = p.value
            elif t and (t.startswith("module.exports.") or t.startswith("exports.")):
                self.exports[l.prop] = strip(n.right)
        for n in walk(self.unit.tree, "Space"):              # what a namespace gives out
            for e in getattr(getattr(n, "body", None), "body", None) or ():
                d = getattr(e, "decl", None) if getattr(e, "k", "") == "Export" else None
                for x in [y.id for y in d.decls] if d is not None and d.k == "Var" else [d] if d is not None else ():
                    b = getattr(x, "bind", None) or n.scope_.names.get(getattr(x, "name", None)) if hasattr(n, "scope_") else getattr(x, "bind", None)
                    if isinstance(b, Bind):
                        b.exported = True
        for v in self.exports.values():
            b = v if isinstance(v, Bind) else getattr(v, "bind", None) if isinstance(v, N) else None
            if b is not None:
                b.exported = True

    # ---- canonical names
    def cname(self, n, deep=0):
        """child_process.exec and the like, or '' when nothing is known."""
        got = getattr(n, "cn", None)
        if got is not None:
            return got
        if deep > 24:
            return ""
        n.cn = ""
        n.cn = self._cname(n, deep + 1)[:300]
        return n.cn

    def _cname(self, n, d):
        k = n.k
        if k == "Id":
            b = getattr(n, "bind", None)
            return n.name if b is None else self.bname(b, d)
        if k == "Mem":
            base = self.cname(n.obj, d)
            if n.obj.k == "This":
                c = self.klass(n)
                if c is not None and not n.computed:
                    for v in self.fields.get(c, {}).get(n.prop.lstrip("#"), ()):
                        got = self.cname(v, d)
                        if got and not re.fullmatch(r"\??\w+", got):
                            return got
                    t = self.typed(c, n.prop.lstrip("#"))
                    if t:
                        return t
                return "this." + (n.prop if not n.computed else "[]")
            key = n.prop if not n.computed else str(n.prop.v) if n.prop.k == "Str" else "[]"
            if base in GLOBAL and key not in ("[]", "postMessage"):
                return key
            if key == "default" and base:
                return base
            return f"{base}.{key}" if base else f"?.{key}"
        if k == "Call":
            f = self.cname(n.f, d)
            if f in ("require", "require.default", "module.require", "__non_webpack_require__") and n.args and n.args[0].k == "Str":
                return module(n.args[0].v)
            if f.endswith((".bind", ".promisify", "promisifyAll", "util.promisify", "__importDefault", "__importStar", "__toESM", "_interopRequireDefault", "_interopRequireWildcard", "tslib.__importStar", "tslib.__importDefault")) or f in ("promisify", "Object.freeze", "Object.assign") and n.args:
                if f.endswith(".bind"):
                    return f[:-5]
                return self.cname(n.args[0], d) if n.args else f
            return f + "()" if f else ""
        if k == "New":
            f = self.cname(n.f, d)
            return f + "()" if f else ""
        if k == "Imp":
            return module(n.args[0].v) if n.args and n.args[0].k == "Str" else "import()"
        if k in ("As", "NonNull"):
            if k == "As" and n.type and re.fullmatch(r"[A-Z]\w+(\.\w+)?", n.type) and not self.cname(n.e, d):
                return self.by_type(n.type)
            return self.cname(n.e, d)
        if k == "Await":
            return self.cname(n.e, d)
        if k == "Asg":
            return self.cname(n.right, d)
        if k == "Seq":
            return self.cname(n.items[-1], d)
        if k == "Log" and n.op in ("||", "??"):
            a = self.cname(n.a, d)
            return a if a and "." in a else self.cname(n.b, d) or a
        if k == "This":
            return "this"
        if k == "Fn" or k == "Class":
            return ""
        return ""

    def bname(self, b, d):
        if b.cache is not None:
            return b.cache
        b.cache = "?" + b.name
        b.cache = self._bname(b, d) or "?" + b.name
        return b.cache

    def _bname(self, b, d):
        if b.role:
            return b.role + ("." + ".".join(str(x) if x is not None else "[]" for x in b.key) if b.key else "")
        if b.kind == "import":
            source, name = b.key
            m = module(source)
            return m if name in ("default", "*") else f"{m}.{name}"
        if b.kind == "param":
            t = b.param[0].params[b.param[1]].type if b.param else None
            if t:
                got = self.by_type(t)
                if got:
                    return got + ("." + ".".join(str(x) if x is not None else "[]" for x in b.key) if b.key else "")
            return ""
        values = ([(b.init, b.key)] if b.init is not None else []) + [(v, w) for _, v, w in b.writes if isinstance(v, N) and w != "each"]
        for v, way in values:
            if v.k in ("Null", "Un", "Num", "Str", "Bool"):
                continue
            got = self.cname(v, d)
            if got and got != "?" + b.name:
                return got + ("." + ".".join(str(x) if x is not None else "[]" for x in way if x != "...") if way and got else "")
        if values and all(w != "each" for _, _, w in b.writes):
            return ""
        return ""

    def typed(self, c, field):
        """The type of a field, also when a constructor parameter makes it (TypeScript, Angular, NestJS)."""
        for m in c.members:
            if m.kind == "field" and m.key == field and m.type:
                return self.by_type(m.type)
            if m.kind == "constructor" and m.value is not None:
                for p in m.value.params:
                    if p.mods and p.id.k == "Id" and p.id.name == field and p.type:
                        return self.by_type(p.type)
        return ""

    def by_type(self, t):
        """Canonical name of a value from its TypeScript type."""
        t = re.sub(r"\s*\|\s*(undefined|null)\b", "", t).strip()
        m = re.match(r"([\w$.]+)(<.*)?$", t)
        if not m:
            return ""
        name = m[1]
        first, _, rest = name.partition(".")
        b = self.top.names.get(first)
        source = ""
        if b is not None and b.kind == "import":
            source = module(b.key[0]) + ("" if b.key[1] in ("*", "default") else "." + b.key[1]) + ("." + rest if rest else "")
        else:
            for n in self.unit.tree.body:                      # import type is not a binding
                if n.k == "Import" and re.search(rf"\b{re.escape(first)}\b", self.unit.text[n.start:n.end]):
                    source = module(n.source or "") + "." + (rest or first)
        return TYPES.get(source) or TYPES.get(name) or (source + "()" if source and name[0].isupper() else "")


TYPES = {"express.Request": "http.req", "express.Response": "http.res", "Request": "http.req", "Response": "http.res", "http.IncomingMessage": "http.req", "http.ServerResponse": "http.res", "IncomingMessage": "http.req", "ServerResponse": "http.res", "fastify.FastifyRequest": "http.req", "fastify.FastifyReply": "http.res", "next.NextApiRequest": "http.req", "next.NextApiResponse": "http.res",
         "next/server.NextRequest": "http.req", "koa.Context": "koa.ctx", "express.Express": "express()", "express.Application": "express()", "express.Router": "express.Router()", "net.Socket": "net.Socket()", "mqtt.MqttClient": "mqtt.connect()", "MessageEvent": "dom.message", "@angular/platform-browser.DomSanitizer": "ng.sanitizer", "@angular/common/http.HttpClient": "ng.http",
         "Buffer": "Buffer()", "Date": "Date()", "@nestjs/common.Request": "http.req", "electron.IpcMainEvent": "ipc.event", "electron.IpcMainInvokeEvent": "ipc.event", "socket.io.Socket": "io.socket", "electron.BrowserWindow": "electron.BrowserWindow()"}


def module(name):
    n = name[5:] if name.startswith("node:") else name
    return ALIAS.get(n, n)


def dotted(n):
    """The plain text of a.b.c, or None."""
    if n.k == "Id":
        return n.name
    if n.k == "This":
        return "this"
    if n.k == "Meta":
        return n.what
    if n.k == "Mem" and not n.computed:
        b = dotted(n.obj)
        return f"{b}.{n.prop}" if b else None
    if n.k in ("As", "NonNull"):
        return dotted(n.e)
    return None


def text(n):
    """The value of a fixed text, also joined ones; None when a part is not fixed."""
    n = strip(n)
    if n is None:
        return None
    if n.k == "Str":
        return n.v
    if n.k == "Tpl":
        parts = [text(x) for x in n.items]
        if any(p is None for p in parts):
            return None
        return "".join(a + b for a, b in zip(n.texts, parts + [""]))
    if n.k == "Num":
        return n.text
    if n.k == "Bin" and n.op == "+":
        a, b = text(n.a), text(n.b)
        return None if a is None or b is None else a + b
    if n.k == "Id" and getattr(n, "bind", None) is not None and n.bind.kind == "const" and n.bind.init is not None and not n.bind.key and n.bind.init.k in ("Str", "Tpl", "Num"):
        return text(n.bind.init)
    return None


def begins(n):
    """The fixed text at the beginning, as far as it is known."""
    n = strip(n)
    if n.k == "Tpl":
        out = n.texts[0]
        for i, x in enumerate(n.items):
            t = text(x)
            if t is None:
                return out
            out += t + n.texts[i + 1]
        return out
    if n.k == "Bin" and n.op == "+":
        a = text(n.a)
        return begins(n.a) if a is None else a + begins(n.b)
    return text(n) or ""


def prop(obj, *names):
    """Value of a key in an object that is written out; None when it is missing."""
    obj = value(obj)
    if obj is None or obj.k != "Obj":
        return None
    for p in reversed(obj.props):
        if p.k == "Prop" and p.key in names:
            return p.value
    return None


def value(n):
    """The expression behind a name that is set once."""
    for _ in range(6):
        n = strip(n)
        if n is None:
            return None
        if n.k == "Id":
            b = getattr(n, "bind", None)
            if b is not None and b.init is not None and not b.key and (b.kind == "const" or not b.writes):
                n = b.init
                continue
        return n
    return n


def fixed(n):
    """True, False, number, text or None."""
    n = value(n)
    if n is None:
        return None
    if n.k == "Bool":
        return n.v
    if n.k == "Num":
        return n.v
    if n.k == "Un" and n.op == "!" and n.e.k == "Num":
        return not n.e.v
    if n.k == "Un" and n.op == "-" and n.e.k == "Num" and n.e.v is not None:
        return -n.e.v
    if n.k == "Bin" and n.op in "*+-/":
        a, b = fixed(n.a), fixed(n.b)
        if type(a) in (int, float) and type(b) in (int, float):
            try:
                return a * b if n.op == "*" else a + b if n.op == "+" else a - b if n.op == "-" else a / b
            except ZeroDivisionError:
                return None
    return text(n)


def callback(e):
    """The function behind an argument: written there, or by name."""
    e = strip(e)
    if e is None:
        return None
    if e.k == "Fn":
        return e
    if e.k == "Id" and getattr(e, "bind", None) is not None:
        b = e.bind
        if b.fn is not None:
            return b.fn
        if b.init is not None and not b.key and not b.writes:
            return callback(b.init)
    if e.k == "Call" and e.f.k == "Mem" and e.f.prop == "bind":
        return callback(e.f.obj)
    if e.k == "Call" and e.args and (getattr(e, "cn", None) or "").rsplit(".", 1)[-1] in ("asyncHandler()", "wrap()", "wrapAsync()", "catchAsync()", "expressAsyncHandler()", "useCallback()", "debounce()", "throttle()"):
        return callback(e.args[0])
    if e.k == "Mem" and not e.computed and e.obj.k == "This":
        c = Look.klass(e)
        for m in c.members if c is not None else ():
            if m.key == e.prop and m.value is not None and m.value.k == "Fn":
                return m.value
    return None


def ends(n):
    """True when this statement always leaves the block."""
    if n is None:
        return False
    if n.k in ("Ret", "Throw", "Break", "Cont"):
        return True
    if n.k == "Block":
        return any(ends(x) for x in n.body)
    if n.k == "If":
        return ends(n.then) and ends(n.other)
    if n.k == "Expr" and n.e.k == "Call":
        t = dotted(n.e.f) or ""
        return t in ("process.exit", "process.abort")
    if n.k == "Try":
        return ends(n.final) if n.final is not None and ends(n.final) else ends(n.body) and (n.handler is None or ends(n.handler))
    if n.k == "Switch":
        return bool(n.cases) and any(c.test is None for c in n.cases) and all(ends(c) or not c.body for c in n.cases[:-1]) and ends(n.cases[-1])
    if n.k == "Case":
        return any(ends(x) for x in n.body) and not any(x.k == "Break" for x in n.body)
    return False


def inside(n, *kinds, stop=("Fn",)):
    """The nearest node of a kind around n, without leaving the function."""
    p = n.up
    while p is not None:
        if p.k in kinds:
            return p
        if p.k in stop:
            return None
        p = p.up
    return None


def caught(n):
    """True when an error at n is caught in the same function."""
    x, p = n, n.up
    while p is not None and p.k != "Fn":
        if p.k == "Try" and x is p.body and p.handler is not None:
            return True
        x, p = p, p.up
    return False
