#!/usr/bin/env python3
"""Follow values through JavaScript and TypeScript: where they come from, what they can be, and what was checked.

It reads the source only. Every function is walked with what is known about its parameters, and again with the values of the
places that call it. The checks listen to calls, writes and results.
"""
import os
import re
import warnings

from jslook import Look, WEB_VERBS, callback, fixed, kids, prop, strip, targets, text, value, walk
from jsmodel import N

NO = object()
INHERITED = {"hasOwnProperty", "toString", "valueOf", "constructor", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString", "__proto__"}
EMPTY = frozenset()
# where outside data comes in: canonical name -> (kind, what it is)
SOURCES = [
    (r"http\.req\.(body|payload)$", "web", "any"), (r"http\.req\.(query|searchParams)$", "web", "any"), (r"http\.req\.params$", "web", "strings"), (r"http\.req\.(headers|cookies|signedCookies|rawHeaders)$", "web", "strings"),
    (r"http\.req\.(url|originalUrl|path|hostname|host|ip|rawBody|subdomains|protocol|baseUrl)$", "web", "string"), (r"http\.req\.(files?|formData\(\)|json\(\)|nextUrl)$", "web", "any"), (r"http\.req\.(text\(\)|get\(\)|header\(\)|param\(\)|arrayBuffer\(\)|blob\(\))$", "web", "string"),
    (r"http\.req\.nextUrl\.searchParams\.get\(\)$|(new )?URL\(\)\.searchParams\.get\(\)$", "web", "string"), (r"koa\.ctx\.(request\.)?(body|query|files)$", "web", "any"), (r"koa\.ctx\.(request\.)?(params|headers|header)$", "web", "strings"), (r"koa\.ctx\.(request\.)?(url|path|host|hostname|querystring|get\(\)|originalUrl)$", "web", "string"), (r"koa\.ctx\.cookies\.get\(\)$", "web", "string"),
    (r"msg\.(web|ws|tool|ipc|ext|event|native)$", "web", "any"), (r"msg\.net$", "net", "bytes"), (r"msg\.serial$", "bus", "bytes"), (r"msg\.mqtt$", "net", "bytes"), (r"msg\.topic$", "net", "string"), (r"msg\.answer$", "answer", "bytes"), (r"red\.msg(\.(payload|topic|req|filename|url|query))?$", "web", "any"),
    (r"(dom\.message|ws\.event)\.data$", "page", "any"), (r"(document\.)?location(\.(href|hash|search|pathname))?$|document\.(URL|documentURI|referrer|cookie|baseURI)$|window\.name$", "page", "string"), (r"(URLSearchParams|URL\(\)\.searchParams)(\(\))?\.get\(\)$", "page", "string"), (r"(useParams|useSearchParams|useLocalSearchParams|useRoute)\(\)$", "page", "strings"), (r"(router|\$route|useRouter\(\)|route|ng\.route)\.(query|params|snapshot\.(params|queryParams))$", "page", "strings"),
    (r"(local|session)Storage\.getItem\(\)$", "page", "string"), (r"prompt\(\)$", "user", "string"), (r"clipboard\.readText\(\)$", "page", "string"), (r"process\.argv$|Deno\.args$|Bun\.argv$", "args", "strings"), (r"process\.env\.\w+$|Deno\.env\.get\(\)$", "env", "string"), (r"process\.stdin$", "args", "string"), (r"(yargs|minimist|commander|yargs/yargs).*\.(argv|opts\(\)|parse\(\))$|minimist\(\)$", "args", "any"),
    (r"fs\.(promises\.)?(readFile|readFileSync)\(\)$|file\.data$|Deno\.readTextFile\(\)$", "file", "bytes"), (r"fetch\(\)\.(json|text)\(\)$|(axios|got|superagent|ky|node-fetch|request|request-promise|needle|undici)(\.\w+)?\(\)(\.(data|body|json\(\)|text\(\)))$|XMLHttpRequest\(\)\.(responseText|response)$", "answer", "any"), (r"answer\.data$", "answer", "any"), (r"dom\.input$", "user", "string"), (r"dev\.data$", "bus", "any"), (r"cmd\.out$", "file", "string"), (r"caller$", "caller", "any"),
]
SOURCES = [(re.compile(r"(^|[.)])(?:" + a + ")"), b, c) for a, b, c in SOURCES]
WORDS = {"web": "a request", "net": "the network", "bus": "a device", "page": "the address, a message or the page", "user": "an input field", "args": "the command line", "env": "the environment", "file": "a file", "answer": "the answer of another server", "caller": "the caller of this module"}
STRONG = {"web", "net", "page", "args", "caller", "answer", "bus", "user"}
TEXTY = {"trim", "toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase", "slice", "substring", "substr", "concat", "padStart", "padEnd", "normalize", "trimStart", "trimEnd", "repeat", "charAt", "replace", "replaceAll", "toString", "at", "toWellFormed"}
SAFE_CALLS = [(r"(^|\.)(encodeURIComponent|encodeURI|querystring\.escape|qs\.stringify|URLSearchParams\(\)\.toString)$", {"html", "path", "url", "cmdarg", "hdr", "sql", "log", "ldap"}), (r"(^|\.)(escapeHtml|escapeHTML|htmlEscape|escape-html|he\.(encode|escape)|lodash\.escape|_\.escape|entities\.\w+|validator\.escape|Handlebars\.escapeExpression|handlebars\.escapeExpression|escapeXml|xmlescape|encodeHTML|encodeXML|encode)$", {"html"}), (r"(DOMPurify|dompurify|purify|createDOMPurify|sanitize-html|sanitizeHtml|xss|filterXSS|insane)(\(\))?(\.sanitize)?$|(^|\.)(sanitizeHtml|sanitizeHTML|sanitize_html|domSanitize)$|ng\.sanitizer\.sanitize$", {"html"}),
              (r"(^|\.)path\.basename$|^basename$", {"path"}), (r"sanitize-filename$|sanitizeFilename$|filenamify$", {"path"}), (r"\.(escape|escapeId|escapeLiteral|escapeIdentifier)$|^(sqlstring|mysql|mysql2|pg-escape|SqlString)(\.\w+)*$", {"sql"}), (r"^(shell-quote\.quote|shellescape|shell-escape|shlex\.quote)$", {"cmd"}), (r"(^|\.)RegExp\.escape$|escape-string-regexp$|escapeRegExp$|escapeStringRegexp$|escapeRegex$", {"regex"}), (r"ldap-?escape.*|ldapjs?\.escape.*|\.filterEscape$", {"ldap"}),
              (r"(^|\.)(createHash|createHmac)\(\).*|(^|\.)randomUUID$", {"html", "path", "url", "cmd", "sql", "hdr", "key"}), (r"structuredClone$", set())]
SAFE_CALLS = [(re.compile(a), frozenset(b)) for a, b in SAFE_CALLS]
SCHEMA = re.compile(r"(\.(parse|parseAsync|safeParse|validate|validateSync|validateAsync|cast|assert|check|decode|validateUser|attempt|Parse|Check)$)")
GLOBAL_NUM = re.compile(r"^(Number|parseInt|parseFloat|Number\.(parseInt|parseFloat)|Math\.\w+|Date\.now|performance\.now|BigInt)$")


def in_class(cls, ch):
    """Is this character in the [..] of a pattern?"""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return re.match("[" + cls + "]", ch)


class Val:
    """What is known about one value."""
    __slots__ = ("t", "why", "c", "ty", "ok", "miss", "props", "fn", "any", "inner", "cls", "elt", "low", "high", "from_", "txt")

    def __init__(self, t=EMPTY, why="", c=NO, ty=None, ok=EMPTY, miss=EMPTY, props=None, fn=None, any=False, inner=None, cls=None, elt=None, low=False, high=False, from_=None, txt=""):
        self.t, self.why, self.c, self.ty, self.ok, self.miss, self.props, self.fn, self.any, self.inner, self.cls, self.elt, self.low, self.high, self.from_, self.txt = t, why, c, ty, ok, miss, props, fn, any, inner, cls, elt, low, high, from_, txt

    def but(self, **kw):
        v = Val.__new__(Val)
        for s in Val.__slots__:
            setattr(v, s, kw[s] if s in kw else getattr(self, s))
        return v

    @property
    def out(self):
        """Comes from outside."""
        return bool(self.t & STRONG)

    def may(self, where):
        """Outside text that nothing made safe for this place."""
        return self.out and where not in self.ok and self.ty not in ("number", "boolean", "bigint", "function")

    def __repr__(self):
        return f"Val({','.join(self.t)} {self.ty} {'' if self.c is NO else repr(self.c)} ok={','.join(self.ok)} miss={','.join(self.miss)})"


UNKNOWN = Val()


def join(a, b):
    if a is b or b is None:
        return a
    if a is None:
        return b
    ok = a.ok & b.ok if a.t and b.t else a.ok if a.t else b.ok
    props = None
    if a.props is not None and b.props is not None:
        props = dict(a.props)
        for k, v in b.props.items():
            props[k] = join(props.get(k), v)
    elif a.props is not None and b.ty in ("null", "undefined") or b.props is not None and a.ty in ("null", "undefined"):
        props = a.props or b.props
    ty = a.ty if a.ty == b.ty else a.ty if b.ty in ("null", "undefined") else b.ty if a.ty in ("null", "undefined") else None
    miss = a.miss | b.miss | ({a.ty} if a.ty in ("null", "undefined") else set()) | ({b.ty} if b.ty in ("null", "undefined") else set())
    if a.ty in ("null", "undefined") and b.ty == a.ty:
        miss = a.miss | b.miss
    return Val(a.t | b.t, a.why or b.why, a.c if a.c is not NO and b.c is not NO and a.c == b.c and type(a.c) is type(b.c) else NO, ty, ok, frozenset(miss), props, a.fn if a.fn is b.fn else a.fn or b.fn, a.any or b.any, a.inner or b.inner, a.cls if a.cls is b.cls else None, join(a.elt, b.elt) if a.elt and b.elt else a.elt or b.elt,
               a.low and b.low, a.high and b.high, a.from_ or b.from_, a.txt if a.txt == b.txt else "")


class Env:
    __slots__ = ("v", "f", "dead")

    def __init__(self, v=None, f=None):
        self.v, self.f, self.dead = v or {}, f or {}, False

    def copy(self):
        return Env(dict(self.v), dict(self.f))


def merge(a, b):
    if a.dead:
        return b
    if b.dead:
        return a
    v = dict(a.v)
    for k, x in b.v.items():
        y = v.get(k)
        v[k] = x if y is None else y if y is x else join(y, x)
    for k in list(v):
        if k not in b.v and v[k].miss and not a.v[k].t:
            pass
    f = {k: join(x, b.f[k]) for k, x in a.f.items() if k in b.f}
    return Env(v, f)


def path_of(n):
    """a.b.c or a['b'] as text, for facts about a place; None for everything else."""
    if n.k == "Id":
        return n.name
    if n.k == "This":
        return "this"
    if n.k == "Mem":
        b = path_of(n.obj)
        if b is None:
            return None
        if not n.computed:
            return f"{b}.{n.prop}"
        if n.prop.k in ("Str", "Num"):
            return f"{b}.{n.prop.v}"
        p = path_of(n.prop)
        return f"{b}[{p}]" if p else None
    if n.k in ("As", "NonNull"):
        return path_of(n.e)
    if getter(n):
        b = path_of(n.f.obj)
        return f"{b}.{n.f.prop}()" if b else None
    return None


def getter(n):
    """m.getName() asked twice gives the same text."""
    return n.k == "Call" and not n.args and n.f.k == "Mem" and not n.f.computed and re.match(r"get[A-Z]\w*$", n.f.prop) is not None


def is_place(n):
    return n.k in ("Id", "Mem") or getter(n)


class Project:
    """All files together: who imports whom, and which function a call reaches."""

    def __init__(self, units):
        self.units, self.by_path = units, {u.path: u for u in units}
        for u in units:
            u.look = Look(u)
            u.look.project = self
        self._goes, self.library, self.files = {}, False, {}
        self.resolved = {}
        self.link()
        for _ in range(4):
            if not sum(self.roles(u) for u in units):
                break
            self.forget()
        for u in units:
            for c in walk(u.tree, "Call", "New"):
                u.look.cname(c)

    def forget(self):
        for u in self.units:
            for n in walk(u.tree):
                if hasattr(n, "cn"):
                    n.cn = None
            for b in u.look.binds:
                b.cache = None

    # ---- modules
    def find(self, unit, source):
        """The unit that a relative import names."""
        key = (unit.path, source)
        if key not in self.resolved:
            got, tries = None, []
            if source and source.startswith("."):
                tries = [os.path.normpath(os.path.join(os.path.dirname(unit.path), source)).replace(os.sep, "/")]
            elif source:
                info = getattr(unit, "info", None)
                rest = re.sub(r"^(@|~|#)/", "", source)
                tries = (info.places(source) if info is not None else []) + ([rest, "src/" + rest] if rest != source or source.startswith("src/") else [])
            for b in tries:
                stem = re.sub(r"\.[cm]?js$", "", b)
                for t in (b, *(x + e for x in dict.fromkeys((b, stem)) for e in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", "/index.ts", "/index.js", "/index.tsx", "/index.mjs"))):
                    if t in self.by_path:
                        got = self.by_path[t]
                        break
                if got:
                    break
            self.resolved[key] = got
        return self.resolved[key]

    def link(self):
        """Imports of the project's own files take the name of what they import."""
        from jslook import Bind
        for u in self.units:
            for b in u.look.binds:
                if b.kind == "import":
                    other = self.find(u, b.key[0])
                    if other is not None:
                        b.fn = None
                        b.role = None
                        got = other.look.exports.get(b.key[1])
                        if b.key[1] == "*" or got is None and b.key[1] == "default":
                            b.init = ("module", other)
                        elif got is not None:
                            b.init = got if isinstance(got, N) else got
        look_name = Look._bname

        def named(self_, b, d):
            if b.kind == "import" and b.init is not None and not b.role:
                got = b.init
                if type(got) is tuple:
                    return ""
                if isinstance(got, Bind):
                    return self_.project.look_of(got.node).bname(got, d) if got.cache is None else got.cache
                return self_.project.look_of(got).cname(got, d)
            return look_name(self_, b, d)
        for u in self.units:
            u.look._bname = named.__get__(u.look)
            for n in u.tree.body:
                n.unit = u

    def look_of(self, n):
        while n.up is not None:
            n = n.up
        for u in self.units:
            if u.tree is n:
                return u.look
        return self.units[0].look

    def exported(self, unit, name):
        """Node or Bind behind an exported name."""
        got = unit.look.exports.get(name)
        if got is None:
            for n in unit.tree.body:
                if n.k == "Export" and n.source is not None:
                    for a, b in n.names:
                        if b == name or b == "*":
                            other = self.find(unit, n.source)
                            if other is not None and other is not unit:
                                return self.exported(other, a if a != "*" else name)
        return got

    # ---- which function a call reaches
    def fn_of(self, x, deep=0):
        """Function or class behind an expression, a Bind or an export."""
        from jslook import Bind
        if x is None or deep > 8:
            return None
        if isinstance(x, Bind):
            if x.fn is not None:
                return x.fn
            if x.kind == "class":
                return x.node
            if x.kind == "import":
                if type(x.init) is tuple:
                    return None
                return self.fn_of(x.init, deep + 1)
            if x.init is not None and not x.key and isinstance(x.init, N):
                return self.fn_of(x.init, deep + 1)
            if x.init is not None and x.key and len(x.key) == 1 and isinstance(x.key[0], str):
                return self.member_fn(x.init, x.key[0], deep + 1)
            if len(x.writes) == 1 and isinstance(x.writes[0][1], N) and not x.writes[0][2]:
                return self.fn_of(x.writes[0][1], deep + 1)
            return None
        x = strip(x)
        if x.k in ("Fn", "Class"):
            return x
        if x.k == "Id":
            return self.fn_of(getattr(x, "bind", None), deep + 1)
        if x.k == "Mem" and not x.computed:
            return self.member_fn(x.obj, x.prop, deep + 1)
        if x.k == "Call" and x.f.k == "Id" and x.f.name == "require" and x.args and x.args[0].k == "Str":
            other = self.find(self.look_of(x).unit, x.args[0].v)
            return self.fn_of(self.exported(other, "default"), deep + 1) if other is not None else None
        if x.k == "Call" and x.f.k == "Mem" and x.f.prop == "bind":
            return self.fn_of(x.f.obj, deep + 1)
        if x.k == "Call" and x.args and strip(x.args[0]).k == "Fn" and re.search(r"(wrap|async|handler|memo|debounce|throttle|callback|promisify|catch)", getattr(x, "cn", "") or "", re.I):
            return strip(x.args[0])
        return None

    def class_of(self, obj, deep=0):
        """Class that an object is made from."""
        from jslook import Bind
        obj = strip(obj)
        if obj is None or deep > 6:
            return None
        if obj.k == "This":
            return Look.klass(obj)
        if obj.k == "New":
            c = self.fn_of(obj.f, deep + 1)
            return c
        if obj.k == "Id":
            b = getattr(obj, "bind", None)
            if b is None:
                return None
            if b.kind == "class":
                return b.node
            src = b.init
            if isinstance(src, Bind):
                src = src.init
            if isinstance(src, N) and not b.key:
                return self.class_of(src, deep + 1)
            if len(b.writes) == 1 and isinstance(b.writes[0][1], N) and not b.writes[0][2]:
                return self.class_of(b.writes[0][1], deep + 1)
            if b.param is not None and not b.key:
                t = b.param[0].params[b.param[1]].type
                return self.class_named(t, b.scope) if t else None
        if obj.k == "Mem" and not obj.computed and obj.obj.k == "This":
            c = Look.klass(obj)
            if c is None:
                return None
            look = self.look_of(c)
            for v in look.fields.get(c, {}).get(obj.prop.lstrip("#"), ()):
                got = self.class_of(v, deep + 1)
                if got is not None:
                    return got
            for m in c.members:
                if m.kind == "field" and m.key == obj.prop and m.type:
                    return self.class_named(m.type, look.top)
                if m.kind == "constructor" and m.value is not None:
                    for p in m.value.params:
                        if p.mods and p.id.k == "Id" and p.id.name == obj.prop and p.type:
                            return self.class_named(p.type, look.top)
        return None

    def class_named(self, t, scope):
        m = re.match(r"[\w$]+$", t.strip())
        b = scope.find(m[0]) if m else None
        got = self.fn_of(b) if b is not None else None
        return got if got is not None and got.k == "Class" else None

    def method(self, c, name, deep=0):
        """The method of a class or of what it is built on."""
        if c is not None and c.k == "Class":
            for _ in range(5):
                for m in c.members:
                    if m.key == name and m.value is not None and m.value.k == "Fn":
                        return m.value
                    if m.key == name and m.kind == "field" and m.value is not None:
                        return self.fn_of(m.value, deep + 1)
                c = self.fn_of(c.base, deep + 1) if c.base is not None else None
                if c is None or c.k != "Class":
                    break
        return None

    def member_fn(self, obj, name, deep=0):
        from jslook import Bind
        obj = strip(obj)
        if obj is None or deep > 8:
            return None
        if obj.k == "Obj":
            for p in obj.props:
                if p.k == "Prop" and p.key == name:
                    return self.fn_of(p.value, deep + 1)
            return None
        if obj.k == "Call":
            if getattr(obj, "cn", None) is None:
                self.look_of(obj).cname(obj)
            m = obj.args[0] if obj.f.k == "Id" and obj.f.name == "require" and obj.args and obj.args[0].k == "Str" else None
            if m is not None:
                other = self.find(self.look_of(obj).unit, m.v)
                if other is not None:
                    return self.fn_of(self.exported(other, name), deep + 1)
        c = self.class_of(obj)
        if c is not None and c.k == "Class":
            return self.method(c, name, deep)
        if obj.k == "Id":
            b = getattr(obj, "bind", None)
            if b is None:
                return None
            if type(b.init) is tuple:
                return self.fn_of(self.exported(b.init[1], name), deep + 1)
            if isinstance(b.init, Bind):
                b = b.init
            if isinstance(b.init, N) and not b.key and b.init.k != "Id":
                return self.member_fn(b.init, name, deep + 1)
            for n in self.assigned(b).get(name, ()):
                got = self.fn_of(n, deep + 1)
                if got is not None:
                    return got
        return None

    def assigned(self, b):
        """b.name = value anywhere in the file."""
        look = self.look_of(b.node)
        if not hasattr(look, "assigned"):
            look.assigned = {}
            for a in walk(look.unit.tree, "Asg"):
                l = a.left
                if l.k == "Mem" and not l.computed and l.obj.k == "Id" and getattr(l.obj, "bind", None) is not None:
                    look.assigned.setdefault(l.obj.bind, {}).setdefault(l.prop, []).append(a.right)
        return look.assigned.get(b, {})

    def goes(self, call):
        """The function of this project that a call or new runs, or None."""
        got = self._goes.get(id(call), 0)
        if got == 0:
            got = self.fn_of(call.f) if call.k in ("Call", "New") else None
            if got is not None and got.k == "Class":
                got = next((m.value for m in got.members if m.kind == "constructor"), None) if call.k == "New" else None
            self._goes[id(call)] = got
        return got

    # ---- who calls a handler, and with what
    def roles(self, u):
        n = 0
        look = u.look
        for f in u.functions:
            n += self.fn_roles(f, look)
        for c in walk(u.tree, "Call", "New"):
            n += self.call_roles(c, look, u)
        for a in walk(u.tree, "Asg"):
            l = a.left
            if l.k == "Mem" and not l.computed and l.prop in ("onmessage", "onData") and strip(a.right).k == "Fn":
                base = look.cname(l.obj)
                n += give(strip(a.right), ["ws.event" if "WebSocket" in base else "dom.message"])
            if l.k == "Id" and l.name == "onmessage" and strip(a.right).k == "Fn":
                n += give(strip(a.right), ["dom.message"])
            if l.k == "Mem" and re.fullmatch(r"(module\.)?exports\.\w*[hH]andler\w*", ".".join(filter(None, [look.cname(l.obj), l.prop if not l.computed else ""]))) and callback(a.right):
                n += give(callback(a.right), ["msg.event", "cloud.context", "cloud.done"])
        for e in u.tree.body:
            if e.k == "Export" and e.decl is not None:
                d = e.decl
                fns = [(d.name, d)] if d.k == "Fn" else [(x.id.name, callback(x.init)) for x in d.decls if x.id.k == "Id" and x.init is not None and callback(x.init)] if d.k == "Var" else [(None, callback(d))] if d.k in ("Id",) and callback(d) else []
                for name, f in fns:
                    if f is None:
                        continue
                    if name in ("GET", "POST", "PUT", "PATCH", "DELETE") and re.search(r"route\.[jt]sx?$|\+server\.[jt]s$|/api/", u.path):
                        n += give(f, ["http.req", "http.route"]) if not u.path.endswith(("+server.ts", "+server.js")) else self.fields_role(f, {"request": "http.req", "params": "http.req.params", "url": "URL()"})
                    elif name in ("loader", "action", "getServerSideProps", "getStaticProps", "load", "actions"):
                        n += self.fields_role(f, {"request": "http.req", "params": "http.req.params", "req": "http.req", "query": "http.req.query", "res": "http.res"})
                    elif name in ("handler", "lambdaHandler") and f.params:
                        n += give(f, ["http.req" if re.search(r"(^|/)(pages/api|api)/", u.path) else "msg.event", "http.res" if re.search(r"(^|/)(pages/api|api)/", u.path) else "cloud.context", "cloud.done"])
                    elif e.default and re.search(r"(^|/)pages/api/", u.path):
                        n += give(f, ["http.req", "http.res"])
                    elif name == "fetch" or e.default and f.params and u.host is None and re.search(r"worker", u.path):
                        n += give(f, ["http.req"])
                if e.default and d.k == "Obj":
                    f = callback(prop(d, "fetch")) if prop(d, "fetch") is not None else None
                    if f is not None:
                        n += give(f, ["http.req"])
        server = any(x.k == "Expr" and x.e.k == "Str" and x.e.v == "use server" for x in u.tree.body[:3])
        for f in u.functions:
            if f.body is not None and f.body.k == "Block" and (server and f.fn is None and f.asyn or f.body.body and f.body.body[0].k == "Expr" and f.body.body[0].e.k == "Str" and f.body.body[0].e.v == "use server"):
                f.action = True
                for i in range(len(f.params)):
                    n += give(f, [None] * i + ["msg.web"])
        return n

    def fields_role(self, f, names):
        n = 0
        for b in getattr(f, "pbinds", ()):
            if b.param[1] == 0:
                if b.key and b.key[0] in names and b.role is None:
                    b.role, b.key = names[b.key[0]], b.key[1:] or None
                    n += 1
                elif not b.key and b.role is None:
                    b.role = "load.args"
                    n += 1
        return n

    def fn_roles(self, f, look):
        names = [p.id.name if p.id.k == "Id" else None for p in f.params]
        n = 0
        low = [x.lower().lstrip("_") if x else None for x in names]
        if low[:2] in (["req", "res"], ["request", "response"], ["request", "reply"], ["req", "reply"], ["rq", "rs"], ["request", "res"], ["req", "response"]) or len(low) == 1 and low == ["req"] and f.method is None and f.arrow and not f.params[0].type:
            n += give(f, ["http.req", "http.res", "http.next"])
        elif low[:3] in (["err", "req", "res"], ["error", "req", "res"], ["error", "request", "response"], ["err", "request", "response"]):
            n += give(f, ["err", "http.req", "http.res", "http.next"])
        elif set(low[:2]) & {"req", "request"} and re.search(r"\breq(uest)?\.(query|body|params|headers|cookies|files?)\b", look.unit.text[f.start:f.end]):
            n += give(f, ["http.req" if x in ("req", "request") else None for x in low[:2]])      # a helper that gets the request
        elif low[:1] == ["ctx"] and (low[1:2] == ["next"] or f.asyn and re.search(r"\bctx\.(body|request|query|params|status)\b", look.unit.text[f.start:f.end])):
            n += give(f, ["koa.ctx"])
        elif low[:2] == ["request", "h"]:
            n += give(f, ["http.req", "hapi.h"])
        for p, i in zip(f.params, range(len(f.params))):          # NestJS and similar
            for m in p.marks:
                e = m.e.f if m.e.k == "Call" else m.e
                role = {"Body": "http.req.body", "Query": "http.req.query", "Param": "http.req.params", "Headers": "http.req.headers", "Req": "http.req", "Request": "http.req", "Res": "http.res", "Response": "http.res", "UploadedFile": "http.req.file", "MessageBody": "msg.web", "Args": "http.req.body", "Payload": "msg.web", "ConnectedSocket": "io.socket", "Cookies": "http.req.cookies"}.get(getattr(e, "name", None))
                if role:
                    if m.e.k == "Call" and m.e.args and m.e.args[0].k == "Str" and role.startswith("http.req."):
                        role += "." + m.e.args[0].v
                    for b in f.pbinds:
                        if b.param[1] == i and b.role is None:
                            b.role = role
                            n += 1
        up = f.up
        if up is not None and up.k == "Prop" and len(f.params) >= 2:            # GraphQL resolvers
            o = up.up.up if up.up is not None else None
            if o is not None and o.k == "Prop" and o.key in ("Query", "Mutation", "Subscription"):
                n += give(f, [None, "http.req.body", "gql.context"])
        return n

    def call_roles(self, c, look, u):
        cn = look.cname(c.f)
        last = cn.rsplit(".", 1)[-1]
        fns = [callback(a) for a in c.args]
        f = next((x for x in reversed(fns) if x is not None), None)
        if f is None:
            if last in ("serve",) and c.args and prop(c.args[-1], "fetch") is not None and callback(prop(c.args[-1], "fetch")):
                return give(callback(prop(c.args[-1], "fetch")), ["http.req"])
            if last == "route" and c.args and prop(c.args[-1], "handler") is not None and callback(prop(c.args[-1], "handler")):
                return give(callback(prop(c.args[-1], "handler")), ["http.req", "http.res"])
            return 0
        first = text(c.args[0]) if c.args else None
        n = 0
        base = cn[:-len(last) - 1] if "." in cn else ""
        if cn in ("net.createServer", "tls.createServer", "net.Server"):
            return give(f, ["net.Socket()"])
        if cn in ("http.createServer", "https.createServer", "http2.createServer", "http2.createSecureServer", "Deno.serve", "Bun.serve") or last in ("onRequest", "onCall") and "functions" in cn:
            return give(f, ["http.req", "http.res"] if last != "onCall" else ["msg.web"])
        if last in WEB_VERBS and (re.search(r"express|fastify|router|restify|polka|hono|koa|connect\(\)|browser-sync", base, re.I) or first is not None and first.startswith(("/", "*")) and base and not re.search(r"axios|request|http|fetch|supertest|agent", base) or base in ("?app", "?server", "?router", "http.req")):
            for x in fns:
                if x is not None and x.params:
                    koa = "koa" in base
                    hono = "hono" in base.lower()
                    if len(x.params) == 4:
                        n += give(x, ["err", "http.req", "http.res", "http.next"])
                    elif last == "param":
                        n += give(x, ["http.req", "http.res", "http.next", "http.req.params.id"])
                    elif last == "ws":
                        n += give(x, ["ws.socket", "http.req"])
                    elif koa:
                        n += give(x, ["koa.ctx", "http.next"])
                    elif hono:
                        n += give(x, ["hono.c", "http.next"])
                    else:
                        n += give(x, ["http.req", "http.res", "http.next"])
            return n
        if last in ("on", "once", "addListener", "addEventListener", "handle", "handleOnce") and first is not None or last in ("on", "addEventListener") and c.args:
            ev = first or ""
            if re.search(r"ipcMain", base):
                return give(f, ["ipc.event", "msg.ipc", "msg.ipc", "msg.ipc", "msg.ipc"])
            if re.search(r"ipcRenderer", base):
                return give(f, ["ipc.event", "msg.main"])
            if ev == "connection" or ev == "connect" and "io" in base:
                if re.search(r"ws|WebSocket|wss", base) and "socket.io" not in base:
                    return give(f, ["ws.socket", "http.req"])
                if re.search(r"socket\.io|\?io|Server\(\)", base):
                    return give(f, ["io.socket"])
                return give(f, ["net.Socket()"])
            if ev == "message" and (base in ("", "window", "?window") or last == "addEventListener" and not re.search(r"Worker|WebSocket|EventSource|port", base)):
                return give(f, ["dom.message"])
            if ev == "message" and re.search(r"WebSocket|EventSource", base):
                return give(f, ["ws.event"]) if last == "addEventListener" else give(f, ["msg.ws"])
            if ev == "message" and re.search(r"mqtt|\?client|\?mq", base):
                return give(f, ["msg.topic", "msg.mqtt", "mqtt.packet"])
            if ev == "message" and re.search(r"dgram", base):
                return give(f, ["msg.net", "net.sender"])
            if ev == "message" and re.search(r"ws\.socket|\?ws|\?socket", base):
                return give(f, ["msg.ws"])
            if ev in ("data", "readable", "line"):
                if re.search(r"net\.|tls\.|ws\.socket|Socket", base):
                    return give(f, ["msg.net"])
                if re.search(r"serialport|SerialPort|\?port|\?serial|parser", base, re.I):
                    return give(f, ["msg.serial"])
                if re.search(r"http\.req", base):
                    return give(f, ["http.req.body"])
                if re.search(r"(res|response|answer)\b", base):
                    return give(f, ["msg.answer"])
                if "stdin" in base or "readline" in base:
                    return give(f, ["process.stdin"])
                if "stdout" in base or "stderr" in base:
                    return give(f, ["cmd.out"])
            if re.search(r"io\.socket|\?socket", base) and ev not in ("disconnect", "error", "close", "end", "timeout", "connect", "drain", "lookup", "ready"):
                return give(f, ["msg.web", "msg.web", "msg.web"])
            if ev == "input" and re.search(r"this|\?node|RED", base):
                return give(f, ["red.msg", "red.send", "red.done"])
            if ev in ("unhandledRejection", "uncaughtException", "error"):
                return give(f, ["err"])
            if ev in ("input", "change", "keyup", "keydown", "submit"):
                return give(f, ["dom.event"])
        if last == "addListener" and re.search(r"(runtime|extension)\.onMessage(External)?|onConnect", base):
            return give(f, ["msg.ext", "ext.sender", "ext.reply"])
        if last in ("tool", "registerTool", "addTool") and (re.search(r"mcp|McpServer|\?server|FastMCP", base, re.I)):
            return give(f, ["msg.tool", "mcp.extra"])
        if last == "setRequestHandler":
            return give(f, ["msg.tool.request", "mcp.extra"])
        if last == "request" and re.search(r"modbus", base, re.I):
            return give(f, ["err", "dev.data"])
        if re.search(r"modbus|nodes7|nodeS7|ethernet-ip|st-ethernet-ip|bacnet|snmp|ads-client|omron|mc-protocol|opcua", base, re.I) and f.params and len(f.params) >= 2:
            return give(f, ["err", "dev.data"])
        if re.search(r"modbus|nodes7|ads-client|bacnet|ethernet-ip", base, re.I) and last == "then":
            return give(f, ["dev.data"])
        if cn in ("fs.readFile", "fs.readdir", "fs.stat"):
            return give(f, ["err", "file.data" if cn == "fs.readFile" else None])
        if cn in ("http.get", "https.get", "http.request", "https.request"):
            return give(f, ["answer.res"])
        if re.match(r"child_process\.(exec|execFile)$", cn):
            return give(f, ["err", "cmd.out", "cmd.out"])
        if last == "then" and re.search(r"(fetch|axios|got|ky|superagent)(\.\w+)?\(\)$", base):
            return give(f, [base])
        if last == "then" and re.search(r"(\.json|\.text)\(\)$", base):
            return give(f, ["answer.data"])
        if last == "then" and re.search(r"answer|fetch\(\)", base):
            return give(f, ["answer.data"])
        if last == "catch" or last in ("then",) and len(fns) == 2 and fns[1] is not None:
            return give(fns[-1], ["err"])
        if cn in ("Papa.parse",):
            return 0
        if last == "question" and "readline" in base:
            return give(f, ["process.stdin"])
        if last == "subscribe" and re.search(r"(route|activatedRoute)\.(params|queryParams|paramMap|queryParamMap)", base):
            return give(f, ["ng.route.params"])
        if last == "registerType" and base == "RED.nodes":
            return 0
        return 0


def give(f, roles):
    """Name the parameters of a function by what the caller passes."""
    n = 0
    for b in getattr(f, "pbinds", ()):
        i = b.param[1]
        if i < len(roles) and roles[i] and b.role is None:
            b.role = roles[i]
            n += 1
    return n


def source(cn):
    for rx, tag, what in SOURCES:
        if rx.search(cn):
            return tag, what
    return None


class Engine:
    """Walks functions with values. listen gets on_call, on_new, on_write, on_member, on_bin, on_return and others."""

    def __init__(self, project, listen):
        self.p, self.listen, self.u = project, listen, None
        self.fields, self.globals, self.found, self.this = {}, {}, False, None
        self.memo, self.stack, self.steps, self.returns = {}, [], 0, []
        self.fn = None
        self.outside_call = False
        listen.engine = self

    def run_unit(self, u, tests=False):
        self.u = u
        env = Env()
        self.fn, self.steps, self.returns = None, 0, []
        self.stack = []
        self.body(u.tree.body, env)
        self.globals[u.path] = env
        for f in u.functions:
            if f.body is None:
                continue
            self.entry(f, env)

    def entry(self, f, top):
        """One function as it is, with nothing known about its parameters but their role."""
        env = Env({b: v for b, v in top.v.items()}, {})
        up = f.fn
        while up is not None:                                 # values of the functions around it, as far as they are fixed
            for b, v in getattr(up, "last_env", {}).items():
                env.v.setdefault(b, v)
            up = up.fn
        for b in list(env.v):
            if b.kind not in ("const", "import", "function", "class", "param") and b.writes:
                v = env.v[b]
                env.v[b] = v.but(c=NO, miss=EMPTY, ty=None if v.ty in ("null", "undefined") else v.ty, low=False, high=False, props=None if v.props is not None and b.writes else v.props)
        args = []
        for i, p in enumerate(f.params):
            args.append(None)
        self.steps, self.stack = 0, [f]
        self.call_body(f, args, env, top=True)

    def param_val(self, b, arg, given):
        """Value of one name of a parameter."""
        role = b.role
        if role:
            name = role + ("." + ".".join(str(x) if x is not None else "[]" for x in b.key) if b.key else "")
            s = self.from_source(name)
            for i in range(len(b.key or ()) - 1, -1, -1):          # ({ host }) where the whole argument is the source
                if s is None:
                    s = self.from_source(".".join([role, *(str(x) if x is not None else "[]" for x in b.key[:i])]))
                    if s is not None:
                        for k in b.key[i:]:
                            s = self.member(s, k)
            if s is not None:
                return s if arg is None or not arg.t else arg
        p = b.param[0].params[b.param[1]]
        if arg is None:
            v = UNKNOWN
            t = p.type
            if self.p.library and self.open_fn(b.param[0]) and not role:
                v = Val(frozenset({"caller"}), f"{WORDS['caller']} (`{b.name}`)", any=True)
            if t and not b.key:
                v = typed(v, t)
                if p.opt and p.init is None and not v.miss:
                    v = v.but(miss=frozenset({"undefined"}))
            return v
        for k in b.key or ():
            arg = self.member(arg, k)
        return arg

    def unused(self, f):
        """Nobody in the project calls it, and it has a name that others can use: a method of what a factory gives back."""
        called = getattr(self.p, "called", None)
        if called is None:
            called = self.p.called = {id(g) for u in self.p.units for c in walk(u.tree, "Call", "New") for g in [self.p.goes(c)] if g is not None}
        up = f.up
        if id(f) in called or up is None or f.body is None:
            return False
        b = getattr(getattr(up, "id", None), "bind", None) if up.k == "Dtor" else getattr(f, "own_bind", None) if f.decl else None
        if f.decl and b is None and f.name:
            look = self.p.look_of(f)
            b = next((x for x in look.binds if x.fn is f or x.node is f), None)
        if b is not None:                                    # { upload } or return upload: it is handed on
            return any(r.up is not None and (r.up.k == "Prop" and r.up.value is r or r.up.k in ("Ret", "Arr") or r.up.k == "Asg" and r.up.right is r) for r in b.reads)
        name = up.key if up.k in ("Prop", "Member") else up.left.prop if up.k == "Asg" and up.left.k == "Mem" and not up.left.computed else None
        return isinstance(name, str) and not name.startswith(("_", "#", "on")) and "private" not in (getattr(up, "mods", None) or ())

    def open_fn(self, f):
        """A function that the module gives to its users."""
        got = getattr(f, "open_", None)
        if got is None:
            got = False
            look = self.p.look_of(f)
            for v in look.exports.values():
                g = self.p.fn_of(v) if v is not None else None
                if g is f or g is not None and g.k == "Class" and any(m.value is f and not (isinstance(m.key, str) and m.key.startswith(("_", "#"))) and "private" not in m.mods for m in g.members):
                    got = True
                    break
                if g is not None and g.k == "Fn" and f.up is not None and f.up.k == "Asg" and f.up.left.k == "Mem":
                    l = f.up.left                              # Thing.prototype.f = function, Thing.f = function
                    o = l.obj.obj if l.obj.k == "Mem" and l.obj.prop == "prototype" else l.obj
                    if o.k == "Id" and self.p.fn_of(o) is g:
                        got = True
                        break
                if isinstance(v, N) and strip(v).k == "Id" and f.up is not None and f.up.k == "Asg" and f.up.left.k == "Mem" and f.up.left.obj.k == "Id" and getattr(f.up.left.obj, "bind", 1) is getattr(strip(v), "bind", 2):
                    got = True
                    break
                w = strip(v) if isinstance(v, N) else None
                if w is not None and w.k == "Obj" and any(p.k == "Prop" and p.value is f for p in w.props):
                    got = True
                    break
            f.open_ = got = got or self.unused(f)
        return got

    def call_body(self, f, args, env, top=False, this=None):
        old = self.fn, self.returns
        self.fn, self.returns = f, []
        for b in f.pbinds:
            i = b.param[1]
            if b.rest and not b.key:
                rest = args[i:] if i < len(args) else []
                v = Val(ty="array")
                for a in rest:
                    if a is not None and a.t:
                        v = v.but(t=v.t | a.t, why=v.why or a.why, any=True, ok=a.ok)
                if top:
                    x = self.param_val(b, None, False)
                    v = x if x.t else v
                env.v[b] = v
                continue
            arg = args[i] if i < len(args) else None if top else Val(ty="undefined", c=None)
            p = f.params[i]
            if p.init is not None:
                if arg is not None and arg.ty == "undefined":
                    arg = self.ev(p.init, env)
                    for k in b.key or ():
                        arg = self.member(arg, k)
                    env.v[b] = arg
                    continue
                self.ev(p.init, env)
            env.v[b] = self.param_val(b, arg, i < len(args))
        self.listen.on_enter(f, env, top)
        if f.body.k == "Block":
            self.body(f.body.body, env)
            if not env.dead and not f.gen:
                self.returns.append((None, Val(ty="undefined", c=None)))
        else:
            v = self.ev(f.body, env)
            self.returns.append((f.body, v))
            self.listen.on_return(f, f.body, v)
        out = None
        for _, v in self.returns:
            out = v if out is None else join(out, v)
        if top:
            f.last_env = env.v
        self.fn, self.returns = old
        out = out or Val()
        if f.asyn:
            return Val(ty="promise", inner=out)
        return out

    def inline(self, f, args, call, this=None, around=None):
        """Walk a function of the project with the values of this call."""
        if f.body is None or f in self.stack or len(self.stack) > 4 or self.steps > 60000:
            return Val(ty="promise") if f.asyn else Val()
        sig = (id(f), tuple((a.t, a.ty, a.ok, a.c if type(a.c) in (int, str, bool, float) else None, a.miss, a.any, a.low, a.high, id(a.cls) if a.cls is not None else 0, tuple((k, x.t) for k, x in a.props.items() if x.t) if a.props else ()) if a is not None else None for a in args), id(self.this))
        if sig in self.memo:
            return self.memo[sig]
        self.memo[sig] = Val()
        unit, self.u = self.u, self.p.look_of(f).unit
        top = self.globals.get(self.u.path)
        env = Env(dict(top.v) if top else {}, {})
        up = f.fn
        while up is not None:
            for b, v in getattr(up, "last_env", {}).items():
                env.v.setdefault(b, v)
            up = up.fn
        up, lies = call.fn if call is not None else None, False
        while up is not None and not lies:
            lies, up = up is f.fn, up.fn
        if lies and around is not None:                       # a function inside this one sees the values of now
            env.v.update(around.v)
        self.stack.append(f)
        old, self.outside_call = self.outside_call, True
        try:
            out = self.call_body(f, args, env)
        finally:
            self.stack.pop()
            self.u, self.outside_call = unit, old
        self.memo[sig] = out
        return out

    # ------------------------------------------------ statements
    def body(self, items, env):
        for x in items:
            if x.k == "Fn" and x.decl:
                b = self.bind_of(x)
                if b is not None:
                    env.v[b] = Val(ty="function", fn=x)
        for x in items:
            if env.dead:
                return
            self.st(x, env)

    def bind_of(self, n):
        s = getattr(n, "scope_", None)
        s = s.up if s is not None else None
        while s is not None:
            b = s.names.get(n.name)
            if b is not None and b.node is n:
                return b
            s = s.up
        return None

    def st(self, n, env):
        self.steps += 1
        if self.steps > 120000:
            env.dead = True
            return
        f = getattr(self, "st_" + n.k, None)
        if f is not None:
            f(n, env)

    def st_Expr(self, n, env):
        v = self.ev(n.e, env)
        self.listen.on_drop(n, v)
        t = getattr(n.e, "cn", None)
        if n.e.k == "Call" and t in ("process.exit()", "process.abort()"):
            env.dead = True

    def st_Var(self, n, env):
        for d in n.decls:
            v = self.ev(d.init, env) if d.init is not None else None
            if v is None:
                if n.kind != "var" and d.id.k == "Id" and getattr(d.id, "bind", None) is not None:
                    env.v[d.id.bind] = UNKNOWN if getattr(n, "declared", False) or getattr(d, "declared", False) else Val(ty="undefined", c=None)
                continue
            self.bind(d.id, v, env, d)

    def bind(self, p, v, env, node, declared=True):
        """Give the value to every name of a pattern."""
        if p.k == "Id":
            b = getattr(p, "bind", None)
            if b is not None:
                env.v[b] = v if v is not None else UNKNOWN
                self.drop(p.name, env)
            return
        if p.k in ("ObjP", "ArrP", "Obj", "Arr"):
            self.listen.on_unpack(p, v, node)
            for t, way, dflt in targets(p):
                x = v
                for k in way:
                    x = self.member(x, k) if k != "..." else x.but(miss=EMPTY)
                if dflt is not None:
                    d = self.ev(dflt, env)
                    x = join(x.but(miss=EMPTY, ty=None if x.ty == "undefined" else x.ty), d) if x.ty != "undefined" else d
                if t.k == "Id":
                    b = getattr(t, "bind", None)
                    if b is not None:
                        env.v[b] = x
                        self.drop(t.name, env)
                else:
                    self.write(t, x, env, node)
            return
        if p.k == "Mem":
            self.write(p, v, env, node)

    @staticmethod
    def drop(name, env):
        for k in [k for k in env.f if k == name or k.startswith((name + ".", name + "[")) or f"[{name}]" in k]:
            del env.f[k]

    def st_Block(self, n, env):
        self.body(n.body, env)

    def st_If(self, n, env):
        self.ev(n.test, env)
        a, b = env.copy(), env.copy()
        self.assume(n.test, True, a)
        self.assume(n.test, False, b)
        c = self.const(n.test, env)
        if c is True and not self.outside_call or c is not False:
            self.st(n.then, a)
        else:
            a.dead = True
        if n.other is not None:
            if c is not True:
                self.st(n.other, b)
            else:
                b.dead = True
        elif c is True:
            b.dead = True
        self.back(env, merge(a, b) if not (a.dead and b.dead) else None)

    @staticmethod
    def back(env, m):
        if m is None:
            env.dead = True
        else:
            env.v, env.f, env.dead = m.v, m.f, m.dead

    def const(self, e, env):
        e = strip(e)
        if e.k == "Bool":
            return e.v
        return None

    def loop(self, n, env, before=None, each=None, after=None, once=False):
        start = env.copy()
        test = getattr(n, "test", None)
        for turn in range(2):
            x = env.copy()
            if test is not None and not once:
                self.ev(test, x)
                self.assume(test, True, x)
            if before:
                before(x)
            self.st(n.body, x)
            x.dead = False
            if after is not None:
                self.ev(after, x)
            if once and test is not None:
                self.ev(test, x)
            m = merge(env, x)
            env.v, env.f = m.v, m.f
        if test is not None:
            self.assume(test, False, env)
            if self.const(test, env) is True and not any(b.k == "Break" for b in walk(n.body, "Break", "Ret", into=False)):
                env.dead = True
        elif n.k == "For" and not any(True for _ in walk(n.body, "Break", into=False)):
            env.dead = True
        return start

    def st_While(self, n, env):
        self.loop(n, env)

    def st_Do(self, n, env):
        self.loop(n, env, once=True)

    def st_For(self, n, env):
        if n.init is not None:
            (self.st if n.init.k == "Var" else self.ev)(n.init, env)
        self.loop(n, env, after=n.step)

    def st_ForOf(self, n, env):
        v = self.ev(n.right, env)
        self.listen.on_loop(n, v)
        item = self.element(v)

        def give_(x):
            self.each(n.left, item, x, n)
        self.loop(n, env, before=give_)

    def st_ForIn(self, n, env):
        v = self.ev(n.right, env)
        self.listen.on_loop(n, v)
        key = Val(v.t, v.why, ty="string", from_="keys") if v.t and v.ty != "string" else Val(ty="string", from_="keys")

        def give_(x):
            self.each(n.left, key, x, n)
        self.loop(n, env, before=give_)

    def each(self, left, v, env, n):
        if left.k == "Var":
            for d in left.decls:
                self.bind(d.id, v, env, n)
        else:
            self.bind(left, v, env, n)

    def st_Ret(self, n, env):
        v = self.ev(n.e, env) if n.e is not None else Val(ty="undefined", c=None)
        self.returns.append((n, v))
        if self.fn is not None:
            self.listen.on_return(self.fn, n, v)
        env.dead = True

    def st_Throw(self, n, env):
        v = self.ev(n.e, env)
        self.listen.on_throw(n, v)
        env.dead = True

    def st_Break(self, n, env):
        env.dead = True

    st_Cont = st_Break

    def st_Label(self, n, env):
        self.st(n.body, env)
        env.dead = False

    def st_Try(self, n, env):
        before = env.copy()
        self.body(n.body.body, env)
        if n.handler is not None:
            m = merge(before, env) if not env.dead else merge(before, Env(dict(env.v), {}))
            m = Env(dict(m.v), {})
            if n.param is not None:
                self.bind(n.param, Val(ty="error"), m, n)
            self.body(n.handler.body, m)
            self.back(env, merge(env, m) if not (env.dead and m.dead) else None)
        if n.final is not None:
            dead, env.dead = env.dead, False
            self.body(n.final.body, env)
            env.dead = env.dead or dead

    def st_Switch(self, n, env):
        self.ev(n.e, env)
        out, fall = None, None
        p = path_of(strip(n.e))
        full = any(c.test is None for c in n.cases)
        for c in n.cases:
            x = env.copy()
            if c.test is not None:
                w = self.ev(c.test, x)
                if w.c is not NO and strip(n.e).k in ("Id", "Mem") and p:
                    self.set_fact(strip(n.e), p, Val(c=w.c, ty=w.ty), x)
                elif w.c is True:
                    self.assume(c.test, True, x)
            if fall is not None:
                x = merge(x, fall)
            for s in c.body:
                if x.dead:
                    break
                self.st(s, x)
            broke = any(b.k == "Break" for s in c.body for b in ([s] if s.k == "Break" else walk(s, "Break", into=False)))
            if broke or not x.dead:
                y = Env(x.v, x.f)
                out = y if out is None else merge(out, y)
            fall = None if x.dead else x
        if not full or out is None and not n.cases:
            out = env.copy() if out is None else merge(out, env)
        self.back(env, out)

    def st_Class(self, n, env):
        self.klass(n, env)

    def klass(self, n, env):
        for m in n.members:
            if m.kind == "field" and m.value is not None:
                v = self.ev(m.value, env)
                if isinstance(m.key, str):
                    self.field(n, m.key.lstrip("#"), v)
            elif m.kind == "block":
                self.st(m.value, env.copy())
            if m.computed and isinstance(m.key, N):
                self.ev(m.key, env)

    def field(self, c, name, v):
        old = self.fields.setdefault(c, {}).get(name)
        new = v if old is None else join(old, v)
        if old is None or new.t != old.t:
            self.found = True
        self.fields[c][name] = new

    def st_Export(self, n, env):
        d = n.decl
        if d is None:
            return
        if d.k in ("Var", "Class", "Fn", "Enum", "Space"):
            self.st(d, env)
        elif d.k not in ("Iface", "Alias"):
            self.ev(d, env)

    def st_Space(self, n, env):
        if n.body is not None and not getattr(n, "declared", False):
            self.body(n.body.body, env)

    def st_With(self, n, env):
        self.ev(n.obj, env)
        self.st(n.body, env)

    # ------------------------------------------------ what a condition says
    def set_fact(self, e, p, v, env):
        e = strip(e)
        if e.k == "Id":
            b = getattr(e, "bind", None)
            if b is not None:
                env.v[b] = v
                return
        env.f[p] = v

    def assume(self, e, yes, env):
        e = strip(e)
        k = e.k
        if k == "Un" and e.op == "!":
            return self.assume(e.e, not yes, env)
        if k == "Log" and e.op in ("&&", "||"):
            if (e.op == "&&") == yes:
                self.assume(e.a, yes, env)
                self.assume(e.b, yes, env)
            else:                                              # one of the two; what both say stays
                x, y = env.copy(), env.copy()
                self.assume(e.a, yes, x)
                self.assume(e.a, not yes, y)
                self.assume(e.b, yes, y)
                self.back(env, merge(x, y))
            return
        if k == "Asg":
            return self.assume(e.left, yes, env) if is_place(e.left) else None
        if k == "Call" and e.f.k == "Id" and e.f.name == "Boolean" and e.args:
            return self.assume(e.args[0], yes, env)
        if k in ("Id", "Mem") or getter(e):
            p = path_of(e)
            if p is None:
                return
            v = self.peek(e, env)
            if yes:
                for q, x in chain(e):                          # a?.b is there, so a is there as well
                    w = self.peek(x, env)
                    self.set_fact(x, q, w.but(miss=EMPTY, ty=None if w.ty in ("undefined", "null") else w.ty, c=w.c if w.c not in (None, False, 0, "") else NO), env)
            elif v.miss or v.ty in ("undefined", "null"):
                self.set_fact(e, p, v, env)
            return
        if k == "Bin" and e.op in ("===", "!==", "==", "!="):
            return self.assume_equal(e, yes == (e.op in ("===", "==")), env)
        if k == "Bin" and e.op in ("<", ">", "<=", ">="):
            for x, y, small in ((e.a, e.b, e.op in ("<", "<=")), (e.b, e.a, e.op in (">", ">="))):
                x = strip(x)
                size = None
                if yes:
                    self.there(x, env)
                if x.k == "Mem" and x.prop in ("length", "size", "byteLength"):
                    size, x = x, strip(x.obj)
                p = path_of(x)
                if p is None:
                    continue
                v = self.peek(x, env)
                if size is not None:
                    if small == yes:
                        self.set_fact(x, p, v.but(ok=v.ok | {"len"}), env)
                    if small != yes:
                        self.set_fact(x, p, v.but(ok=v.ok | {"min"}), env)
                elif small == yes:
                    self.set_fact(x, p, v.but(high=True, miss=EMPTY if yes else v.miss, ok=v.ok | ({"nan"} if yes else set())), env)
                else:
                    self.set_fact(x, p, v.but(low=True, miss=EMPTY if yes else v.miss, ok=v.ok | ({"nan"} if yes else set())), env)
            return
        if k == "Bin" and e.op == "instanceof":
            p = path_of(strip(e.a))
            if p and yes:
                v = self.peek(e.a, env)
                self.set_fact(e.a, p, v.but(miss=EMPTY, any=False), env)
            return
        if k == "Bin" and e.op == "in":
            p = path_of(strip(e.a))
            if p and yes:
                v = self.peek(e.a, env)
                self.set_fact(e.a, p, v.but(ok=v.ok | {"in"}), env)
            return
        if k == "Call":
            if yes:
                self.there(e, env)
            self.assume_call(e, yes, env)

    def there(self, e, env):
        """a?.b has a value, so a is there as well."""
        e = strip(e)
        while e.k in ("Mem", "Call"):
            o = e.obj if e.k == "Mem" else e.f
            if e.opt:
                q = path_of(o)
                if q is not None:
                    w = self.peek(o, env)
                    self.set_fact(o, q, w.but(miss=EMPTY, ty=None if w.ty in ("undefined", "null") else w.ty), env)
            e = strip(o)

    def assume_equal(self, e, same, env):
        a, b = strip(e.a), strip(e.b)
        if a.k == "Asg":                                   # while ((m = rx.exec(text)) !== null)
            a = strip(a.left)
        if a.k in ("Null", "Str", "Num", "Bool") or a.k == "Id" and a.name == "undefined":
            a, b = b, a
        if a.k == "Un" and a.op == "typeof" and b.k == "Str":
            p = path_of(strip(a.e))
            if p is None:
                return
            v = self.peek(a.e, env)
            if same:
                self.set_fact(a.e, p, v.but(ty=b.v if b.v != "object" else v.ty, any=False if b.v != "object" else v.any, miss=EMPTY if b.v != "undefined" else frozenset({"undefined"}), ok=v.ok | {"type"}), env)
            elif b.v == "undefined":
                self.set_fact(a.e, p, v.but(miss=EMPTY), env)
            elif b.v == "string" and v.t:
                self.set_fact(a.e, p, v.but(ty="object"), env)
            return
        empty = b.k == "Null" and e.op in ("==", "!=", "!==", "===") or b.k == "Id" and b.name == "undefined"
        if empty and not same and not (b.k == "Null" and e.op == "!==") or same and not empty and (fixed(b) is not None or b.k == "Str"):
            self.there(a, env)
        p = path_of(a)
        if p is None:
            if a.k == "Call" and b.k in ("Num", "Un") and a.f.k == "Mem" and a.f.prop in ("indexOf", "findIndex", "search") and fixed(b) == -1:
                self.assume_call(N("Call", a.start, a.line, f=N("Mem", a.f.start, a.line, obj=a.f.obj, prop="includes", computed=False, opt=False, end=a.f.end), args=a.args, opt=False), not same, env)
            return
        v = self.peek(a, env)
        nothing = b.k == "Null" or b.k == "Id" and b.name == "undefined"
        if nothing:
            kinds = {"null", "undefined"} if e.op in ("==", "!=") else {"null"} if b.k == "Null" else {"undefined"}
            if same:
                self.set_fact(a, p, v.but(miss=frozenset(kinds), ty="null" if b.k == "Null" else "undefined", t=EMPTY), env)
            else:
                self.set_fact(a, p, v.but(miss=v.miss - kinds, ty=None if v.ty in kinds else v.ty), env)
            return
        c = fixed(b)
        if same and c is not None:
            self.set_fact(a, p, Val(c=c, ty=v.ty or {str: "string", bool: "boolean"}.get(type(c), "number")), env)
        elif same:
            w = self.peek(b, env)
            if not w.t and v.t:
                self.set_fact(a, p, w.but(miss=EMPTY) if w.ty else Val(ty=v.ty), env)
            else:
                self.set_fact(a, p, v.but(miss=EMPTY), env)

    def assume_call(self, e, yes, env):
        f = strip(e.f)
        cn = self.u.look.cname(f)
        name = f.prop if f.k == "Mem" and not f.computed else f.name if f.k == "Id" else ""
        arg = strip(e.args[0]) if e.args else None
        if arg is not None and is_place(arg) and yes:
            p, v = path_of(arg), self.peek(arg, env)
            if p:
                if name in ("has", "includes", "indexOf") and f.k == "Mem":
                    base = self.peek(f.obj, env)
                    lit = value(f.obj)
                    if not base.t and base.ty != "string" and not (lit is not None and lit.k in ("Str", "Tpl")):
                        self.set_fact(arg, p, Val(ty=v.ty or "string", c=NO, ok=v.ok), env)
                        return
                if name == "isArray":
                    self.set_fact(arg, p, v.but(ty="array", any=False, miss=EMPTY), env)
                elif cn in ("Number.isFinite", "Number.isInteger", "Number.isSafeInteger", "isFinite"):
                    self.set_fact(arg, p, v.but(ok=v.ok | {"nan"}, miss=EMPTY, ty="number" if cn != "isFinite" else v.ty), env)
                elif name in ("hasOwn", "hasOwnProperty") and len(e.args) == 2:
                    q = path_of(strip(e.args[1]))
                    if q:
                        w = self.peek(e.args[1], env)
                        self.set_fact(e.args[1], q, w.but(ok=w.ok | {"own", "key"}), env)
                elif name in ("hasOwnProperty",):
                    self.set_fact(arg, p, v.but(ok=v.ok | {"own", "key"}), env)
                elif name == "test" and f.k == "Mem":
                    self.pattern_fact(f.obj, arg, p, v, env)
                elif re.search(r"^(is|not)_?(Defined|NotNull|NotEmpty|NotNil|NonNull|Present|NonNullable|DefinedAndNotNull|Truthy|Some)|^(exists|defined|present|notNull|notEmpty)$", name):
                    self.set_fact(arg, p, v.but(miss=EMPTY), env)
                elif re.search(r"^is(Alphanumeric|Alpha|Int|Numeric|UUID|MongoId|Hexadecimal|Email|Slug|ISO8601|Port|Boolean|Decimal|JWT|Base64|IP|IPv4|IPv6|V4Format|V6Format|IPAddress)$", name):
                    self.set_fact(arg, p, v.but(t=EMPTY if name != "Email" else v.t, any=False, ok=v.ok | ({"cmd"} if name != "Email" else EMPTY)), env)
                elif re.search(r"(^|[a-z])(valid|allow|safe|check|verify|assert|is_?ok|whitelist|permitted|authorized)", name, re.I) and not re.search(r"^(JSON|console)", cn):
                    g = self.p.goes(e)
                    if g is None or not self.weak(g):
                        self.set_fact(arg, p, v.but(ok=v.ok | {"checked", "path", "url", "key", "cmd", "len", "own", "shape", "host"} if g is None or g is not None else v.ok), env)
                g = self.p.goes(e)
                if g is not None and not g.asyn:
                    self.learn(g, arg, p, env)
        if arg is not None and not yes and re.search(r"^is_?(Undefined|Null|Nil|Nullish|UndefinedOrNull|NullOrUndefined|Empty|Blank|Missing)|^(isNil|missing)$", name) and is_place(arg):
            p, v = path_of(arg), self.peek(arg, env)
            if p:
                self.set_fact(arg, p, v.but(miss=EMPTY), env)
        if arg is not None and not yes and name in ("isNaN",) and is_place(arg):
            p, v = path_of(arg), self.peek(arg, env)
            if p:
                self.set_fact(arg, p, v.but(ok=v.ok | {"nan"}), env)
        if f.k == "Mem" and yes and name in ("startsWith", "match") and is_place(strip(f.obj)):
            p, v = path_of(strip(f.obj)), self.peek(f.obj, env)
            if p and name == "startsWith" and arg is not None:
                w = text(arg)
                end = begins_end(arg)
                add = set()
                if "resolved" in v.ok and (end in ("/", "sep") or w and w.endswith("/")):
                    add = {"path"}
                elif w is not None and w.startswith("/") and not w.startswith("//"):
                    add = {"rel"}
                elif w is not None and re.match(r"https?://[^/]+/", w):
                    add = {"url", "host"}
                self.set_fact(f.obj, p, v.but(ok=v.ok | add | {"starts"}), env)
            elif p and name == "match" and arg is not None:
                self.pattern_fact(arg, strip(f.obj), p, v, env)
        if f.k == "Mem" and not yes and name in ("startsWith", "includes") and is_place(strip(f.obj)) and arg is not None:
            p, v, w = path_of(strip(f.obj)), self.peek(f.obj, env), text(arg)
            if p and w is not None:
                add = set()
                if w in ("..", "../") and ("resolved" in v.ok or "relative" in v.ok):
                    add = {"path"}
                elif w == ".." and name == "includes":
                    add = {"dots"}
                elif w == "\0":
                    add = {"nul"}
                elif re.search(r"^(https?://)?(127\.|localhost|169\.254|10\.|192\.168|::1|0\.0\.0\.0|\[|metadata|internal)", w):
                    add = {"tested"}
                self.set_fact(f.obj, p, v.but(ok=v.ok | add), env)

    def weak(self, g):
        """A check of the project that only looks at a beginning or a part."""
        return False

    def learn(self, g, arg, p, env):
        """What a function that answers yes has checked about its first parameter."""
        if len(self.stack) > 3 or g.body is None or not g.pbinds:
            return
        b = g.pbinds[0]
        if g.body.k != "Block":
            e = g.body
        else:
            rets = [r for r in walk(g.body, "Ret", into=False)]
            if len(rets) != 1 or rets[0].e is None:
                return
            e = rets[0].e
        x = Env({b: self.peek(arg, env)}, {})
        u, self.u = self.u, self.p.look_of(g).unit
        self.stack.append(g)
        try:
            self.assume(e, True, x)
        finally:
            self.stack.pop()
            self.u = u
        self.set_fact(arg, p, x.v[b], env)

    def pattern_fact(self, rx, arg, p, v, env):
        r = value(rx)
        if r is None or r.k != "Re":
            if r is not None and r.k == "New" and r.args and text(r.args[0]) is not None:
                src, flags = text(r.args[0]), text(r.args[1]) or "" if len(r.args) > 1 else ""
            else:
                self.set_fact(arg, p, v.but(ok=v.ok | {"checked"}), env)
                return
        else:
            src, flags = r.v, r.flags
        good = allowed(src, flags)
        self.set_fact(arg, p, v.but(ok=v.ok | good | {"tested"}, any=v.any), env)

    # ------------------------------------------------ expressions
    def peek(self, e, env):
        """Value of a place, without telling the checks."""
        e = strip(e)
        if e.k == "Id":
            b = getattr(e, "bind", None)
            if b is None:
                return Val(ty="undefined", c=None) if e.name == "undefined" else self.named(e, env) or UNKNOWN
            v = env.v.get(b)
            if v is None:
                return self.named(e, env) or (Val(ty="function", fn=b.fn) if b.fn is not None else UNKNOWN)
            return v
        if e.k == "Mem":
            p = path_of(e)
            if p in env.f:
                return env.f[p]
            s = self.from_source(self.u.look.cname(e))
            if s is not None:
                return s
            base = self.peek(e.obj, env)
            key = e.prop if not e.computed else fixed(e.prop)
            return self.member(base, key)
        if getter(e):
            p = path_of(e)
            return env.f[p] if p in env.f else self.quiet(e, env)
        if e.k in ("Str", "Num", "Bool", "Null", "Tpl"):
            return self.quiet(e, env)
        return UNKNOWN

    def quiet(self, e, env):
        old, self.listen = self.listen, Silent()
        try:
            return self.ev(e, env)
        finally:
            self.listen = old

    def named(self, e, env):
        b = getattr(e, "bind", None)
        if b is not None and b.kind == "import" and isinstance(b.init, N):
            return None
        return self.from_source(self.u.look.cname(e))

    def from_source(self, cn):
        s = source(cn)
        if s is None:
            return None
        tag, what = s
        return Val(frozenset({tag}), f"{WORDS[tag]} (`{plain(cn)}`)", any=what == "any", ty="string" if what == "string" else "buffer" if what == "bytes" else None, elt=None, from_="source")

    def member(self, v, key):
        """Value of a field."""
        if v is None:
            return UNKNOWN
        if v.inner is not None and v.ty == "promise":
            return UNKNOWN
        if v.props is not None and key in v.props:
            return v.props[key]
        if v.cls is not None and isinstance(key, str) and not v.t:
            got = self.fields.get(v.cls, {}).get(key)
            if got is not None:
                return got.but(miss=EMPTY, c=NO, ty=None if got.ty in ("null", "undefined") else got.ty)
        if v.c is not NO and isinstance(v.c, str) and key == "length":
            return Val(c=len(v.c), ty="number")
        if key in ("length", "byteLength") or key == "size" and not (v.from_ == "source" and v.t & {"web", "page", "args", "caller"}):
            return Val(v.t, v.why, ty="number", low=True, high=True) if v.t else Val(ty="number", low=True)
        if v.t and v.ty not in ("number", "boolean"):
            if v.from_ == "source" and v.ty is None and not v.any:       # params, headers: the fields are text, or missing
                return Val(v.t, v.why, ty="string", miss=EMPTY)
            return Val(v.t, v.why, any=v.any, ok=v.ok & {"shape", "len", "checked"}, ty="string" if v.ty == "string" else None, elt=None)
        if v.props is not None and v.ty == "object" and v.from_ == "literal" and isinstance(key, str):
            return UNKNOWN if key in INHERITED else Val(ty="undefined", c=None)
        if v.ty == "array" and v.elt is not None and (type(key) is int or key is None):
            return v.elt
        return UNKNOWN

    def element(self, v):
        if v.elt is not None:
            return v.elt
        if v.t:
            if v.from_ == "source" and not v.any:
                return Val(v.t, v.why, ty="string")
            return Val(v.t, v.why, any=v.any, ok=v.ok & {"shape", "checked"}, ty="string" if v.ty in ("string",) else None)
        return UNKNOWN

    def ev(self, n, env):
        if n is None:
            return UNKNOWN
        self.steps += 1
        if self.steps > 200000:
            return UNKNOWN
        v = getattr(self, "ev_" + n.k, self.ev_other)(n, env)
        return v if v is not None else UNKNOWN

    def ev_other(self, n, env):
        for c in kids(n):
            self.ev(c, env)
        return UNKNOWN

    def ev_Id(self, n, env):
        b = getattr(n, "bind", None)
        if b is None:
            if n.name == "undefined":
                return Val(ty="undefined", c=None)
            if n.name in ("NaN", "Infinity"):
                return Val(ty="number")
            return self.named(n, env) or env.f.get(n.name) or UNKNOWN
        v = env.v.get(b)
        if v is None:
            if b.fn is not None:
                return Val(ty="function", fn=b.fn)
            v = self.named(n, env)
            if v is None and b.kind == "import":
                g = self.p.fn_of(b)
                if g is not None:
                    return Val(ty="function", fn=g)
        self.listen.on_name(n, v, env)
        return v

    def ev_Num(self, n, env):
        return Val(c=n.v, ty="bigint" if n.text.endswith("n") and not n.text.lower().startswith("0x") else "number")

    def ev_Str(self, n, env):
        return Val(c=n.v, ty="string", txt=n.v)

    def ev_Bool(self, n, env):
        return Val(c=n.v, ty="boolean")

    def ev_Null(self, n, env):
        return Val(c=None, ty="null")

    def ev_Re(self, n, env):
        return Val(ty="regex", c=(n.v, n.flags))

    def ev_This(self, n, env):
        return Val(ty="this", cls=Look.klass(n))

    def ev_Fn(self, n, env):
        n.seen_env = env.v
        return Val(ty="function", fn=n)

    def ev_Class(self, n, env):
        self.klass(n, env)
        return Val(ty="function", cls=n)

    def ev_Tpl(self, n, env):
        t, why, ok, c = EMPTY, "", None, ""
        for i, x in enumerate(n.items):
            v = self.ev(x, env)
            if v.t and v.ty not in ("number", "boolean"):
                why = v.why if not t or strongest([Val(t), Val(v.t)]).t == v.t else why
                t = t | v.t
                ok = v.ok if ok is None else ok & v.ok
            c = c + n.texts[i] + str(v.c) if c is not None and v.c is not NO and type(v.c) in (str, int) else None
        v = Val(t, why, ty="string", ok=(ok or EMPTY) - {"resolved"}, c=c + n.texts[-1] if c is not None else NO, txt=n.texts[0])
        base = n.texts[0] if n.texts else ""
        if not base and len(n.items) > 1 and not self.quiet(n.items[0], env).out and n.texts[1][:1] == "/" or re.match(r"(https?|wss?)://[^/?#]+[/?#]", base):
            v = v.but(ok=v.ok | {"host"})                 # ${SERVER}/tags/${name}: the server stays the same
        if n.texts and re.match(r"\w", n.texts[0]):       # t${name} can never be __proto__
            v = v.but(ok=v.ok | {"key"})
        self.listen.on_text(n, v)
        return v

    def ev_Tag(self, n, env):
        self.ev(n.tag, env)
        cn = self.u.look.cname(n.tag)
        vals = [self.ev(x, env) for x in n.quasi.items]
        self.listen.on_tag(n, cn, vals)
        return Val(ty=None)

    def ev_Arr(self, n, env):
        elt, t, why, any_, ok = None, EMPTY, "", False, None
        for x in n.items:
            if x is None:
                continue
            v = self.ev(x.e if x.k == "Spread" else x, env)
            if v.t:
                t, why, any_ = t | v.t, why or v.why, any_ or v.any
                ok = v.ok if ok is None else ok & v.ok
            e = v.elt if x.k == "Spread" else v
            elt = e if elt is None else join(elt, e) if e is not None else elt
        return Val(t, why, ty="array", elt=elt, any=any_, ok=ok or EMPTY)

    def ev_Obj(self, n, env):
        props, t, why, open_ = {}, EMPTY, "", False
        for p in n.props:
            if p.k == "Spread":
                v = self.ev(p.e, env)
                if v.props is not None:
                    props.update(v.props)
                if v.t:
                    t, why = t | v.t, why or v.why
                open_ = open_ or v.props is None
                continue
            if p.computed:
                k = self.ev(p.key, env)
                self.listen.on_key(p, k)
                open_ = True
            v = self.ev(p.value, env) if p.value is not None else UNKNOWN
            if isinstance(p.key, str) and p.kind in ("value", "method"):
                props[p.key] = v
        return Val(t, why, ty="object", props=props, any=bool(t), from_=None if open_ or t else "literal")

    def ev_Mem(self, n, env):
        base = self.ev(n.obj, env)
        key = self.ev(n.prop, env) if n.computed else Val(c=n.prop, ty="string")
        self.listen.on_member(n, base, key, env)
        p = path_of(n)
        if p is not None and p in env.f:
            return env.f[p]
        s = self.from_source(self.u.look.cname(n))
        if s is not None:
            return s if not (base.t and "shape" in base.ok) else s.but(ok=s.ok | {"shape"}, any=False)
        if n.obj.k == "This":
            c = Look.klass(n)
            if c is None and self.this is not None and not n.computed and n.prop in (self.this.props or ()):
                return self.this.props[n.prop]
            if c is not None and not n.computed:
                got = self.fields.get(c, {}).get(n.prop.lstrip("#"))
                if got is not None:
                    return got.but(miss=EMPTY, c=NO, ty=None if got.ty in ("null", "undefined") else got.ty)
        k = key.c if key.c is not NO else None
        v = self.member(base, k if not (n.computed and k is None) else None)
        if n.opt and (base.miss or base.ty in ("undefined", "null")):
            v = v.but(miss=v.miss | {"undefined"})
        if n.computed and key.out and not base.t and v is UNKNOWN:
            table = base.props is not None and base.from_ == "literal" and not key.ok & {"shape", "checked", "list", "own", "key"}
            v = Val(from_="picked", why=key.why, miss=frozenset({"undefined"}) if table else EMPTY)
        return v

    def ev_Un(self, n, env):
        v = self.ev(n.e, env)
        self.listen.on_unary(n, v)
        if n.op == "!":
            return Val(ty="boolean", c=not v.c if v.c is not NO and v.c.__class__ in (bool, int, str) else NO)
        if n.op == "typeof":
            return Val(ty="string")
        if n.op == "void":
            return Val(ty="undefined", c=None)
        if n.op == "delete":
            p = path_of(n.e)
            if p:
                self.drop(p, env)
            return Val(ty="boolean")
        if v.c is not NO and type(v.c) in (int, float) and n.op in "+-":
            return Val(c=v.c if n.op == "+" else -v.c, ty=v.ty)
        return Val(v.t, v.why, ty="number", ok=v.ok & {"nan", "checked"}, low=v.low, high=v.high, from_="convert" if v.ty != "number" else v.from_)

    def ev_Upd(self, n, env):
        v = self.ev(n.e, env)
        self.listen.on_update(n, v)
        out = Val(v.t, v.why, ty="number", low=v.low and n.op == "++")
        if n.e.k == "Id" and getattr(n.e, "bind", None) is not None:
            env.v[n.e.bind] = out
            self.drop(n.e.name, env)
        else:
            p = path_of(n.e)
            if p:
                self.drop(p, env)
        return out

    def ev_Bin(self, n, env):
        a, b = self.ev(n.a, env), self.ev(n.b, env)
        self.listen.on_bin(n, a, b, env)
        op = n.op
        if op in ("==", "!=", "===", "!==", "<", ">", "<=", ">=", "in", "instanceof"):
            return Val(ty="boolean")
        num = lambda v: v.ty in ("number", "bigint", "boolean")
        if a.c is not NO and b.c is not NO and type(a.c) in (int, float, str) and type(b.c) is type(a.c) and op == "+":
            return Val(c=a.c + b.c if type(a.c) is not str or len(a.c) < 5000 else NO, ty=a.ty, txt=a.c if type(a.c) is str else "")
        if type(a.c) in (int, float) and type(b.c) in (int, float) and op in "-*/%" and (b.c or op in "-*"):
            try:
                return Val(c={"-": lambda: a.c - b.c, "*": lambda: a.c * b.c, "/": lambda: a.c / b.c, "%": lambda: a.c % b.c}[op](), ty="number")
            except (OverflowError, ZeroDivisionError):
                return Val(ty="number")
        if op == "+" and not (num(a) and num(b)):
            texty = a.ty == "string" or b.ty == "string"
            parts = [v for v in (a, b) if v.t and not num(v)]
            ok = None
            for v in parts:
                ok = v.ok if ok is None else ok & v.ok
            out = Val(a.t | b.t if parts else EMPTY, strongest([a, b]).why, ty="string" if texty else None, ok=(ok or EMPTY) - {"resolved"}, txt=a.c if type(a.c) is str else a.txt)
            self.listen.on_text(n, out)
            return out
        ends = lambda v, x: x or not v.out                 # only what comes from outside can be anything
        both = (ends(a, a.low) and ends(b, b.low), ends(a, a.high) and ends(b, b.high))
        t = a.t | b.t
        low, high = both if op != "%" else (a.low, b.c is not NO or b.high)
        if op == "&" and (b.c is not NO and type(b.c) is int and b.c >= 0 or type(a.c) is int and a.c >= 0):
            low = high = True
        if op == ">>>":
            low = True
        return Val(t, a.why or b.why, ty="bigint" if a.ty == "bigint" else "number", low=low, high=high, ok=(a.ok & b.ok if a.t and b.t else a.ok | b.ok) & {"nan", "checked"} | ({"nan"} if op in ("|", "&", "^", ">>", "<<", ">>>") else set()))

    def ev_Log(self, n, env):
        a = self.ev(n.a, env)
        x = env.copy()
        self.assume(n.a, n.op == "&&", x)
        if n.op == "??":
            x = env.copy()
        b = self.ev(n.b, x)
        self.listen.on_logic(n, a, b)
        if x.v != env.v:
            m = merge(env, x)
            env.v = m.v
        if n.op == "&&":
            if a.ty in ("undefined", "null") or a.miss:
                return b.but(miss=b.miss | a.miss)
            return b
        clear = a.but(miss=EMPTY, ty=None if a.ty in ("undefined", "null") else a.ty)
        if a.ty in ("undefined", "null") and not a.t:
            return b
        out = join(clear, b)
        return out

    def ev_Cond(self, n, env):
        self.ev(n.test, env)
        a, b = env.copy(), env.copy()
        self.assume(n.test, True, a)
        self.assume(n.test, False, b)
        x, y = self.ev(n.a, a), self.ev(n.b, b)
        self.listen.on_cond(n, x, y)
        return join(x, y)

    def ev_Seq(self, n, env):
        v = UNKNOWN
        for x in n.items:
            v = self.ev(x, env)
        return v

    def ev_Spread(self, n, env):
        return self.ev(n.e, env)

    def ev_As(self, n, env):
        v = self.ev(n.e, env)
        self.listen.on_cast(n, v)
        return v

    def ev_NonNull(self, n, env):
        v = self.ev(n.e, env)
        self.listen.on_bang(n, v)
        return v.but(miss=EMPTY)

    def ev_Await(self, n, env):
        v = self.ev(n.e, env)
        self.listen.on_await(n, v, env)
        if v.ty == "promise":
            return v.inner or UNKNOWN
        return v

    def ev_Yield(self, n, env):
        if n.e is not None:
            v = self.ev(n.e, env)
            return v.inner if v.ty == "promise" and v.inner is not None else UNKNOWN
        return UNKNOWN

    def ev_Imp(self, n, env):
        v = [self.ev(a, env) for a in n.args]
        self.listen.on_call(n, "import", v, UNKNOWN, env)
        return Val(ty="promise")

    def ev_Jsx(self, n, env):
        for a in n.attrs:
            if a.k == "Spread":
                self.ev(a.e, env)
            else:
                v = self.ev(a.value, env) if a.value is not None else Val(c=True, ty="boolean")
                self.listen.on_attr(n, a, v)
        for c in n.kids:
            if c.k != "Text":
                self.ev(c, env)
        return Val(ty="object")

    def ev_Asg(self, n, env):
        if n.op == "=":
            v = self.ev(n.right, env)
            if n.left.k in ("Obj", "Arr"):
                self.bind(n.left, v, env, n)
            else:
                self.write(n.left, v, env, n)
            return v
        old = self.ev(n.left, env)
        if n.op in ("||=", "??=", "&&="):
            r = self.ev(n.right, env)
            v = join(old.but(miss=EMPTY, ty=None if old.ty in ("undefined", "null") else old.ty), r) if n.op != "&&=" else join(old, r)
        else:
            r = self.ev(n.right, env)
            fake = N("Bin", n.start, n.line, op=n.op[:-1], a=n.left, b=n.right, assigned=True)
            fake.end, fake.end_line, fake.up, fake.fn = n.end, n.end_line, n.up, n.fn
            self.listen.on_bin(fake, old, r, env)
            if n.op == "+=" and not (old.ty == "number" and r.ty == "number"):
                parts = [x for x in (old, r) if x.t and x.ty not in ("number", "boolean")]
                ok = None
                for x in parts:
                    ok = x.ok if ok is None else ok & x.ok
                v = Val(old.t | r.t if parts else EMPTY, old.why or r.why, ty="string" if "string" in (old.ty, r.ty) else None, ok=ok or EMPTY, txt=old.c if type(old.c) is str else old.txt)
                self.listen.on_text(fake, v)
            else:
                v = Val(old.t | r.t, old.why or r.why, ty="number")
        self.write(n.left, v, env, n)
        return v

    def write(self, target, v, env, node):
        target = strip(target)
        if target.k == "Id":
            b = getattr(target, "bind", None)
            if b is not None:
                env.v[b] = v
                self.drop(target.name, env)
            else:                                           # a name without a declaration belongs to everybody
                self.drop(target.name, env)
                env.f[target.name] = v
            self.listen.on_assign(node, target, v, env)
            return
        if target.k != "Mem":
            return
        base = self.ev(target.obj, env)
        key = self.ev(target.prop, env) if target.computed else Val(c=target.prop, ty="string")
        self.listen.on_write(node, target, base, key, v, env)
        if target.obj.k == "This" and not target.computed:
            c = Look.klass(target)
            if c is not None:
                self.field(c, target.prop.lstrip("#"), v)
        p = path_of(target)
        if p is not None:
            self.drop(p, env)
            env.f[p] = v.but(props=v.props)
        o = strip(target.obj)
        if o.k == "Id" and getattr(o, "bind", None) is not None and key.c is not NO:
            old = env.v.get(o.bind)
            if old is not None and old.props is not None:
                env.v[o.bind] = old.but(props={**old.props, key.c: v})

    def ev_New(self, n, env):
        cn = self.u.look.cname(n.f)
        self.ev(n.f, env)
        args = [self.ev(a, env) for a in n.args]
        self.listen.on_new(n, cn, args, env)
        g = self.p.goes(n)
        cls = self.p.fn_of(n.f)
        if g is not None and any(a.t or a.miss for a in args):
            self.inline(g, args, n)
        for a in n.args:
            self.enter_callback(a, n, cn, env)
        if cn in ("Promise", "Function"):
            return Val(ty="promise" if cn == "Promise" else "function")
        if cn == "Date":
            return Val(args[0].t if args else EMPTY, args[0].why if args else "", ty="date", from_="outside" if args and args[0].t else None)
        if cn == "URL":
            a = args[0] if args else UNKNOWN
            if len(args) > 1 and args[1].t and not a.t:
                a = args[1]
            return Val(a.t, a.why, ty="url", ok=a.ok)
        if cn in ("URLSearchParams", "Headers", "Uint8Array", "String", "TextEncoder", "RegExp"):
            a = args[0] if args else UNKNOWN
            return Val(a.t, a.why, ty={"Uint8Array": "buffer", "String": "string"}.get(cn), ok=a.ok) if a.ty != "number" else Val(ty="buffer")
        if cn == "Error" or cn.endswith("Error"):
            return Val(ty="error", props={"message": args[0]} if args else None)
        return Val(ty="object", cls=cls if cls is not None and cls.k == "Class" else None)

    def enter_callback(self, a, call, cn, env):
        """A function written as an argument sees the values around it as they are now."""
        a = strip(a)
        if a.k == "Fn":
            a.seen_env = env.v
            if len(self.stack) > 1 and len(self.stack) < 6 and a not in self.stack and a.body is not None and self.steps < 60000:
                free = getattr(a, "free", None)
                if free is None:
                    free = a.free = {x.bind for x in walk(a, "Id") if getattr(x, "bind", None) is not None}
                if any(b in free and v.t for b, v in env.v.items()):      # what the call brought in goes on inside
                    self.stack.append(a)
                    try:
                        self.call_body(a, [None] * len(a.params), Env(dict(env.v), {}))
                    finally:
                        self.stack.pop()

    def ev_Call(self, n, env):
        look = self.u.look
        if env.f and getter(n) and path_of(n) in env.f:
            return env.f[path_of(n)]
        f = strip(n.f)
        cn = look.cname(n.f)
        base, name = UNKNOWN, ""
        if f.k == "Mem":
            base = self.ev(f.obj, env)
            if f.computed:
                key = self.ev(f.prop, env)
                name = key.c if type(key.c) is str else ""
                self.listen.on_pick(n, f, base, key, env)
            else:
                name = f.prop
            self.listen.on_member(f, base, Val(c=name, ty="string"), env)
        else:
            v = self.ev(f, env)
            if v.miss and f.k == "Id" and not n.opt:
                self.listen.on_member(N("Mem", n.start, n.line, obj=f, prop="()", computed=False, opt=n.opt, up=n.up, fn=n.fn), v, Val(), env)
            name = f.name if f.k == "Id" else ""
        args = []
        for a in n.args:
            v = self.ev(a.e if a.k == "Spread" else a, env)
            args.append(v)
        self.listen.on_call(n, cn, args, base, env)
        g = self.p.goes(n)
        out = None
        if g is None and f.k == "Mem" and name:                # the class came in with the value
            g = self.p.method(base.cls, name) if base.cls is not None else getattr((base.props or {}).get(name), "fn", None)
            if g is not None and (g.k != "Fn" or g.body is None):
                g = None
        if g is not None:
            old, self.this = self.this, base if base.props else None
            if any(a.t or a.miss or a.c is not NO or a.ty for a in args) or g.asyn or not g.params:
                call = [a if x.k != "Spread" else None for a, x in zip(args, n.args)]
                out = self.inline(g, [a if a is not None else UNKNOWN for a in call], n, around=env)
            self.this = old
            for a in n.args:
                self.enter_callback(a, n, cn, env)
            if out is not None and (out.t or out.ty or out.miss or out.props):
                return out
        s = self.result(n, f, cn, name, base, args, env)
        return s if s is not None else out or UNKNOWN

    def callback_with(self, a, args):
        """Walk a function given to map, filter, then and so on with the values it gets."""
        f = callback(a)
        if f is None or f.body is None:
            return None
        if any(x.t for x in args) and f not in self.stack and len(self.stack) < 5:
            env = Env(dict(getattr(f, "seen_env", {})), {})
            self.stack.append(f)
            try:
                return self.call_body(f, args + [UNKNOWN] * 3, env)
            finally:
                self.stack.pop()
        return None

    def result(self, n, f, cn, name, base, args, env):
        """What a call of the language or a library gives back."""
        a = args[0] if args else UNKNOWN
        s = self.from_source(cn + "()")
        if s is not None and not re.search(r"^(URLSearchParams|URL)\(\)", cn):
            return s
        for rx, ok in SAFE_CALLS:
            if rx.search(cn):
                src = a if a.t else base if base.t else a
                return Val(src.t, src.why, ty="string" if a.ty != "object" else None, ok=src.ok | ok)
        if GLOBAL_NUM.match(cn):
            x = next((v for v in args if v.t), a)
            low = high = False
            if cn in ("Math.min", "Math.max") and len(args) > 1:
                lit = [v for v in args if not v.t]
                low = cn == "Math.max" and bool(lit) or any(v.low for v in args if v.t)
                high = cn == "Math.min" and bool(lit) or any(v.high for v in args if v.t)
            elif cn.startswith("Math."):
                low, high = x.low or cn == "Math.abs", x.high
            else:
                low, high = x.low, x.high
            return Val(x.t, x.why, c=NO, ty="bigint" if cn == "BigInt" else "number", ok=x.ok & {"nan", "checked"}, low=low, high=high, from_="convert" if not cn.startswith("Math.") else x.from_)
        if cn in ("String", "JSON.stringify", "util.inspect", "util.format", "decodeURIComponent", "decodeURI", "atob", "btoa", "unescape", "escape"):
            x = next((v for v in args if v.t), a)
            if cn == "JSON.stringify" and not x.t and x.props:
                y = next((p for p in x.props.values() if p.t), None)
                if y is not None:
                    x = Val(y.t, y.why)
            return Val(x.t, x.why, ty="string", ok=(x.ok | ({"log", "json"} if cn == "JSON.stringify" else set())) if cn in ("String", "JSON.stringify", "btoa") else x.ok & {"len"}, from_="decoded" if cn.startswith("decode") or cn in ("unescape", "atob") else None, txt=a.txt if cn == "String" else "")
        if cn in ("JSON.parse", "structuredClone", "qs.parse", "querystring.parse") or re.search(r"(^|\.)(yaml|js-yaml|toml|ini|json5|JSON5)\.(load|parse|safeLoad)$", cn):
            return Val(a.t, a.why, any=bool(a.t), ok=a.ok & {"shape", "len"}, props=a.props, from_="parsed" if a.t else None)
        if cn in ("Object.keys", "Object.getOwnPropertyNames", "Reflect.ownKeys"):
            return Val(a.t, a.why, ty="array", elt=Val(a.t, a.why, ty="string", from_="keys"))
        if cn == "Object.entries":
            return Val(a.t, a.why, ty="array", elt=Val(a.t, a.why, ty="array", props={0: Val(a.t, a.why, ty="string", from_="keys"), 1: Val(a.t, a.why, any=a.any)}) if a.t else None)
        if cn == "Object.values":
            return Val(a.t, a.why, ty="array", any=a.any)
        if cn in ("Object.assign", "Object.freeze", "Object.seal", "lodash.merge", "lodash.assign", "lodash.defaults", "lodash.cloneDeep", "lodash.pick", "lodash.omit", "_.merge", "_.pick", "_.cloneDeep"):
            x = next((v for v in args if v.t), a)
            keep = cn.endswith("pick") and len(args) > 1 and not args[1].t
            return x.but(ok=x.ok | {"shape"}, any=x.any) if keep else x
        if cn in ("Object.create",):
            return Val(ty="object", from_="bare" if n.args and strip(n.args[0]).k == "Null" else None)
        if re.match(r"path\.(join|resolve|normalize)$", cn) or cn in ("fs.realpathSync", "fs.promises.realpath", "fs.realpath", "url.fileURLToPath", "path.dirname"):
            hot = [v for v in args if v.t and v.ty != "number"]
            if not hot:
                return Val(ty="string", txt=a.txt)
            x = strongest(hot)
            if len(hot) > 1:
                x = x.but(t=frozenset().union(*(v.t for v in hot)), ok=frozenset.intersection(*(v.ok for v in hot if v.t & x.t) or [x.ok]))
            fixed_dots = "dots" in x.ok
            return Val(x.t, x.why, ty="string", ok=x.ok & {"path", "len", "checked"} | {"resolved"} | ({"real"} if "realpath" in cn else set()) | ({"path"} if fixed_dots or "rooted" in x.ok else set()))
        if cn == "path.relative":
            x = next((v for v in args if v.t), a)
            return Val(x.t, x.why, ty="string", ok=x.ok | {"relative"})
        if cn == "path.extname":
            return Val(a.t, a.why, ty="string", ok=a.ok | {"path"})
        if cn in ("Buffer.from", "Buffer.concat", "Buffer.alloc"):
            return Val(a.t, a.why, ty="buffer", ok=a.ok) if a.ty != "number" else Val(ty="buffer")
        if cn in ("Array.from", "Array.of", "Array"):
            r = a
            return Val(r.t, r.why, ty="array", elt=r.elt, any=r.any, ok=r.ok)
        if cn in ("url.parse", "parseurl", "url-parse", "urllib.parse", "legacy-url.parse") and a.t:      # does not take ../ away, unlike new URL
            return Val(a.t, a.why, any=len(args) > 1 and args[1].c is True)
        if SCHEMA.search(cn) and not re.match(r"(JSON|Date|path|url|querystring|qs|URL|yaml|acorn|css|Papa|csv)\b", cn) and a.t:
            got = a.but(ok=a.ok | {"shape", "type"}, any=False)
            if name in ("safeParse", "validate"):
                return Val(props={"data": got, "value": got, "success": Val(ty="boolean"), "error": Val()}, ty="object") if name == "safeParse" or "oi" in cn else Val(ty="boolean")
            return Val(ty="promise", inner=got) if name.endswith("Async") else got
        if cn in ("Promise.all", "Promise.allSettled", "Promise.any", "Promise.race", "Promise.resolve"):
            return Val(ty="promise", inner=Val(a.t, a.why, ty="array" if "all" in cn else None, any=a.any))
        if f.k == "Mem":
            if base.ty == "promise":
                if name == "then":
                    got = self.callback_with(n.args[0], [base.inner or UNKNOWN]) if n.args else None
                    return Val(ty="promise", inner=got.inner if got is not None and got.ty == "promise" else got)
                if name in ("catch", "finally"):
                    return base
            if name in TEXTY and (base.t or base.ty in ("string",)):
                ok = base.ok
                if name in ("replace", "replaceAll"):
                    ok = ok | cleaned(n, name) if len(n.args) > 1 else ok
                    for x in args[1:]:
                        if x.t:
                            return Val(x.t, x.why, ty="string", ok=x.ok)
                if name in ("toLowerCase", "toUpperCase"):
                    ok = ok | {"case"}
                if name == "normalize":
                    ok = ok | {"unicode"}
                if name in ("slice", "substring", "substr") and len(args) > 1:
                    ok = ok | {"len"}
                if name == "concat" and base.ty == "array":
                    return base
                return Val(base.t, base.why, ty="string", ok=ok, from_="changed", txt=base.txt)
            if name == "toString" or name in ("toFixed", "toISOString", "toPrecision"):
                return Val(ty="string", from_="tofixed" if name == "toFixed" else None)
            if name in ("split", "match", "matchAll") and base.t:
                miss = frozenset({"null"}) if name == "match" else EMPTY
                return Val(base.t, base.why, ty="array", elt=Val(base.t, base.why, ty="string", ok=base.ok), miss=miss, ok=base.ok, from_="find" if miss else None)
            if name in ("match", "exec") and (base.ty in ("string", "regex") or n.args and strip(n.args[0]).k == "Re" or strip(f.obj).k == "Re"):
                src = base if base.t else a
                return Val(src.t, src.why, ty="array", miss=frozenset({"null"}), elt=Val(src.t, src.why, ty="string") if src.t else None, from_="find")
            if name in ("map", "filter", "forEach", "flatMap", "some", "every", "find", "findLast", "reduce", "sort", "findIndex", "toSorted") and n.args and callback(n.args[0]) is not None:
                x = self.element(base) if base.t or base.elt else UNKNOWN
                got = self.callback_with(n.args[0], [x] if name != "reduce" else [args[1] if len(args) > 1 else UNKNOWN, x])
                if name in ("map", "flatMap"):
                    got = got.inner if got is not None and got.ty == "promise" else got
                    return Val(got.t if got else base.t & EMPTY, got.why if got else "", ty="array", elt=got, ok=got.ok if got else EMPTY, any=bool(got and got.any))
                if name in ("find", "findLast"):
                    return (x if x is not UNKNOWN else Val()).but(miss=frozenset({"undefined"}), from_="find")
                if name in ("some", "every"):
                    return Val(ty="boolean")
                if name in ("filter", "sort", "toSorted"):
                    return base.but(ty="array") if base.t else Val(ty="array", elt=base.elt)
                if name == "reduce":
                    return got or Val(base.t, base.why, any=base.any)
                return Val(ty="undefined", c=None) if name == "forEach" else Val(ty="number")
            if name == "join" and (base.ty == "array" or base.t):
                e = base.elt if base.elt is not None and not base.t else base
                return Val(e.t, e.why, ty="string", ok=e.ok)
            if name == "get" and re.search(r"(^|\.)(Map|WeakMap)\(\)$", self.u.look.cname(f.obj)):
                return Val(miss=frozenset({"undefined"}), from_="find")
            if name in ("getElementById", "querySelector", "closest"):
                return Val(miss=frozenset({"null"}), from_="find", ty=None)
            if name in ("pop", "shift") and base.ty == "array":
                return (base.elt or UNKNOWN).but(miss=frozenset({"undefined"}), from_="find")
            if name in ("push", "unshift", "add") and args:
                x = next((v for v in args if v.t), None)
                o = strip(f.obj)
                if x is not None and o.k == "Id" and getattr(o, "bind", None) is not None:
                    old = env.v.get(o.bind, UNKNOWN)
                    env.v[o.bind] = Val(old.t | x.t, old.why or x.why, ty="array", elt=join(old.elt, x) if old.elt else x, any=old.any or x.any, ok=x.ok if not old.t else x.ok & old.ok)
                return Val(ty="number")
            if name == "set" and re.search(r"Map\(\)$", self.u.look.cname(f.obj)):
                return base
            if name in ("indexOf", "lastIndexOf", "findIndex", "search", "charCodeAt", "codePointAt", "getTime", "localeCompare") or re.match(r"(read|get)(U?Int|Float|Double|Big)", name):
                return Val(base.t if name.startswith(("read", "get")) else EMPTY, base.why, ty="number", from_="index" if "ndex" in name or name == "search" else None)
            if name in ("includes", "startsWith", "endsWith", "test", "has", "isArray", "equals", "every"):
                return Val(ty="boolean")
            if name in ("subarray", "slice") and base.ty in ("buffer", "array"):
                return base
            if name in ("json", "text", "arrayBuffer") and base.t:
                return Val(ty="promise", inner=Val(base.t, base.why, any=name == "json"))
            if name in ("call", "apply") and base.fn is not None:
                return None
            if base.t and name in ("at", "keys", "values", "entries", "getAll", "get", "toArray", "clone", "flat", "reverse", "splice", "concat", "toJSON"):
                return Val(base.t, base.why, any=base.any, ok=base.ok, ty="string" if name == "get" else None)
        return None


class Silent:
    def __getattr__(self, name):
        return lambda *a, **k: None


def strongest(vals):
    """The value that comes from farthest away."""
    order = ("web", "net", "page", "answer", "bus", "user", "args", "caller", "file", "env")
    return min(vals, key=lambda v: min((order.index(x) for x in v.t if x in order), default=99))


def chain(e):
    """(path, node) of e and, for optional chains, of what it hangs on."""
    e = strip(e)
    p = path_of(e)
    if p is not None:
        yield p, e
    while e.k == "Mem":
        if e.opt:
            q = path_of(e.obj)
            if q is not None:
                yield q, strip(e.obj)
        e = strip(e.obj)


def typed(v, t):
    t = t.strip()
    bare = re.sub(r"\s*\|\s*(undefined|null)\b|\b(undefined|null)\s*\|\s*", "", t)
    miss = frozenset(x for x in ("undefined", "null") if re.search(rf"(^|\|)\s*{x}\s*(\||$)", t))
    ty = {"string": "string", "number": "number", "boolean": "boolean", "bigint": "bigint", "Date": "date", "Buffer": "buffer"}.get(bare) or ("array" if bare.endswith("[]") or bare.startswith("Array<") else "promise" if bare.startswith("Promise<") else None)
    return v.but(ty=ty, miss=miss, any=v.any and ty not in ("string", "number"), from_="typed" if miss else v.from_)


def plain(cn):
    """A canonical name as a person would write it."""
    x = re.sub(r"^http\.", "", cn).replace("msg.web", "message").replace("msg.tool", "tool arguments").replace("red.msg", "msg").replace("dom.message", "message event").replace("msg.mqtt", "MQTT message").replace("msg.topic", "MQTT topic").replace("msg.net", "received data").replace("msg.serial", "serial data")
    return re.sub(r"^msg\.(\w+)", r"\1 message", x).replace("?", "").replace("koa.ctx", "ctx").strip(".")


def begins_end(e):
    """'/' or 'sep' when a text ends with a path separator."""
    e = strip(e)
    if e.k == "Bin" and e.op == "+":
        return begins_end(e.b)
    if e.k == "Mem" and e.prop == "sep":
        return "sep"
    if e.k == "Tpl":
        return "/" if e.texts[-1].endswith("/") else "sep" if e.items and not e.texts[-1] and begins_end(e.items[-1]) == "sep" else ""
    if e.k == "Id":
        t = value(e)
        return begins_end(t) if t is not None and t is not e else ""
    if e.k == "Str":
        return "/" if e.v.endswith("/") else ""
    return ""


DANGER = {"path": "./\\", "cmd": ";&|`$><\n \"'()", "html": "<>\"'&", "sql": "'\"\\;", "url": ":/@", "key": "_", "regex": "*+?.([{|", "hdr": "\r\n", "log": "\r\n", "ldap": "*()\\", "cmdarg": "-"}


def allowed(src, flags):
    """Contexts a pattern makes safe: it covers the whole text and lets no dangerous character through."""
    if not src.startswith("^") or not src.endswith("$") or src.endswith("\\$") or "m" in flags:
        return EMPTY
    if re.search(r"(?<!\\)\|", re.sub(r"\([^)]*\)|\[[^\]]*\]", "", src)):
        return EMPTY
    body = src[1:-1]
    if re.search(r"(?<!\\)\.", re.sub(r"\[[^\]]*\]", "", body)) or "[^" in body or re.search(r"\\[SDW]", body):
        if "[^" not in body:
            return EMPTY
    out = set()
    for ctx, bad in DANGER.items():
        hit = False
        for ch in bad:
            for cls in re.findall(r"\[((?:\\.|[^\]\\])*)\]", body):
                try:
                    if in_class(cls, ch):
                        hit = True
                except re.error:
                    hit = True
            rest = re.sub(r"\[(?:\\.|[^\]\\])*\]", "", body)
            if ch in "\n \t\r" and "\\s" in rest or ch == "_" and "\\w" in rest or re.search(r"(?<!\\)\.", rest):
                hit = True
            if ch in rest.replace("\\", "") and ch in "/@:&;'\"<>=" and ctx not in ("url",):
                hit = True
        if not hit:
            out.add(ctx)
    if "path" not in out and "/" not in re.sub(r"\\/", "/", body) and "\\\\" not in body:
        out.add("path1")                                       # one name; '..' may still pass
    return frozenset(out | {"len"} if re.search(r"\{\d*,?\d+\}", body) and "+" not in body and "*" not in body else out)


def cleaned(n, name):
    """What replace(pattern, '') takes away for good."""
    p = value(n.args[0])
    if p is None or p.k != "Re" or "g" not in p.flags:
        return EMPTY
    m = re.fullmatch(r"\[\^((?:\\.|[^\]\\])*)\][+*]?", p.v)
    if m:
        out = set()
        for ctx, bad in DANGER.items():
            if ctx == "path":
                bad = "/\\"
            try:
                if not any(re.match("[" + m[1] + "]", ch) for ch in bad):
                    out.add(ctx)
            except re.error:
                return EMPTY
        return frozenset(out)
    if re.fullmatch(r"(\\\.){2}\+?|\\\.\{2,?\}", p.v) and fixed(n.args[1]) == "":        # two points, everywhere
        return frozenset({"dots"})
    m = re.fullmatch(r"\[((?:\\.|[^\]\\])*)\][+*]?", p.v) or re.fullmatch(r"((?:\\[rntfv]|\|)+)", p.v)
    if m or len(p.v.replace("\\", "")) == 1:
        cls = m[1].replace("|", "") if m else p.v
        out = set()
        for ctx, bad in {"html": "<", "hdr": "\r\n", "log": "\n", "sql": "'", "path": "/\\"}.items():
            try:
                if all(in_class(cls, ch) for ch in bad):
                    out.add(ctx)
            except re.error:
                pass
        return frozenset(out)
    return EMPTY
