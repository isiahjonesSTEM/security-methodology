"""Follows values through procedures: what is known about each expression, where outside data goes, what can be Nothing, Null or not set, and which error mode is on.

Runs every procedure on what is known, without executing anything. Results are written to the tree: e.v on expressions, s.modes on statements.
"""
import re

from vbmodel import N, Proc, dotted, show

NO = object()
OLD_INTS = {"byte": (0, 255), "integer": (-32768, 32767), "long": (-2 ** 31, 2 ** 31 - 1), "longlong": (-2 ** 63, 2 ** 63 - 1), "longptr": (-2 ** 31, 2 ** 31 - 1)}
NET_INTS = {"byte": (0, 255), "sbyte": (-128, 127), "short": (-32768, 32767), "ushort": (0, 65535), "integer": (-2 ** 31, 2 ** 31 - 1), "uinteger": (0, 2 ** 32 - 1), "long": (-2 ** 63, 2 ** 63 - 1), "ulong": (0, 2 ** 64 - 1),
            "int16": (-32768, 32767), "int32": (-2 ** 31, 2 ** 31 - 1), "int64": (-2 ** 63, 2 ** 63 - 1), "uint16": (0, 65535), "uint32": (0, 2 ** 32 - 1)}
FLOATS = {"single", "double", "currency", "decimal"}
NUMERIC = set(OLD_INTS) | set(NET_INTS) | FLOATS
PLAIN = NUMERIC | {"boolean", "string", "date", "char", "datetime", "timespan"}
WEB, HAND, ARGS, FILE, NET_, BASE, CELL, REG, TAG, PARAM, ENV_ = "a web request", "a person", "the command line", "a file", "the network", "a database", "a cell", "the registry", "a tag", "an argument", "the environment"
QUIET = frozenset({PARAM, TAG})
CONTROL = {"textbox": "vb.textbox", "combobox": "vb.combobox", "inputbox": "", "maskedtextbox": "vb.textbox", "richtextbox": "vb.textbox", "numericupdown": "vb.number"}
MAYBE = {"find", "findnext", "findprevious", "selectsinglenode", "getobject", "intersect", "getelementbyid", "firstordefault", "singleordefault", "lastordefault", "elementatordefault", "trycast", "getprocaddress0", "findcontrol", "queryselector", "opensubkey", "gettype0", "findform", "item0"}
# class and member -> class of the result
RESULT = {("adodb.connection", "execute"): "adodb.recordset", ("adodb.command", "execute"): "adodb.recordset", ("dao.database", "openrecordset"): "dao.recordset", ("scripting.filesystemobject", "opentextfile"): "textstream",
          ("scripting.filesystemobject", "createtextfile"): "textstream", ("scripting.filesystemobject", "getfile"): "file", ("scripting.filesystemobject", "getfolder"): "folder", ("wscript.shell", "exec"): "wshexec",
          ("sqlconnection", "createcommand"): "sqlcommand", ("sqlcommand", "executereader"): "sqldatareader", ("oledbcommand", "executereader"): "oledbdatareader", ("odbccommand", "executereader"): "odbcdatareader",
          ("file", "openastextstream"): "textstream", ("wshexec", "stdout"): "textstream", ("wshexec", "stderr"): "textstream", ("currentdb", "openrecordset"): "dao.recordset"}
RECORDS = {"adodb.recordset", "dao.recordset", "sqldatareader", "oledbdatareader", "odbcdatareader", "idatareader", "datarow", "recordset"}
CARRY = re.compile(r"value|text|name|content|data|body|message|line|item|field|caption|string|html|title|descr|comment|formula|result|param|query|^files?$|path|url|argument")
CALLS = {"currentdb": "dao.database", "createobject": ""}


class Val:
    """What is known about a value."""
    __slots__ = ("t", "const", "lo", "hi", "nul", "null", "taint", "pat", "flags", "arr", "size")

    def __init__(self, t="", const=NO, lo=None, hi=None, nul=None, null=False, taint=frozenset(), pat=None, flags=frozenset(), arr=None, size=None):
        self.t, self.const, self.lo, self.hi, self.nul, self.null, self.taint, self.pat, self.flags, self.arr, self.size = t, const, lo, hi, nul, null, taint, pat, flags, arr, size
        if const is not NO and isinstance(const, (int, float)) and not isinstance(const, bool):
            self.lo = self.hi = const

    def but(self, **kw):
        v = Val(self.t, self.const, self.lo, self.hi, self.nul, self.null, self.taint, self.pat, self.flags, self.arr, self.size)
        for k, x in kw.items():
            setattr(v, k, x)
        return v

    def __repr__(self):
        return f"Val({self.t}{'' if self.const is NO else '=' + repr(self.const)} {self.lo}..{self.hi} nul={self.nul} {'null ' if self.null else ''}{set(self.taint) or ''} {set(self.flags) or ''} {self.arr or ''})"

    @property
    def outside(self):
        return self.taint - QUIET

    @property
    def number(self):
        return self.t in NUMERIC or self.t in ("boolean", "date")


def join(a, b):
    if a is None or a is b:
        return b
    if b is None:
        return a
    v = Val(a.t if a.t == b.t else a.t if b.nul == "yes" and not b.t else b.t if a.nul == "yes" and not a.t else "")
    if a.const is not NO and b.const is not NO and type(a.const) is type(b.const) and a.const == b.const:
        v.const = a.const
    v.lo = min(a.lo, b.lo) if a.lo is not None and b.lo is not None else None
    v.hi = max(a.hi, b.hi) if a.hi is not None and b.hi is not None else None
    v.nul = a.nul if a.nul == b.nul else "maybe" if {a.nul, b.nul} & {"yes", "maybe"} and None not in (a.nul, b.nul) else None
    v.null = a.null or b.null
    v.taint = a.taint | b.taint
    v.pat = a.pat if a.pat == b.pat else longer(a.pat, b.pat)
    v.flags = a.flags & b.flags if a.taint and b.taint else a.flags if a.taint else b.flags if b.taint else a.flags & b.flags
    v.arr = a.arr if a.arr == b.arr else "maybe" if {a.arr, b.arr} & {"none", "maybe"} and None not in (a.arr, b.arr) else None
    v.size = a.size if a.size == b.size else None
    return v


def longer(a, b):
    """Of two texts, the one that says more; both are possible."""
    return a if len(a or "") >= len(b or "") else b


class Env:
    """The variables at one place, and the error modes that can be on."""
    __slots__ = ("vars", "modes")

    def __init__(self, vars=None, modes=frozenset({"none"})):
        self.vars, self.modes = vars or {}, modes

    def copy(self):
        return Env(dict(self.vars), self.modes)

    def meet(self, o):
        if o is None:
            return self
        out = {}
        for k in self.vars.keys() | o.vars.keys():
            a, b = self.vars.get(k), o.vars.get(k)
            if a is None or b is None:
                x = a or b
                if "." not in k:
                    out[k] = x
                continue
            out[k] = a if a is b else join(a, b)
        return Env(out, self.modes | o.modes)


COM = {"adodb", "adox", "dao", "scripting", "wscript", "wshom", "vbscript", "msxml", "msxml2", "microsoft", "winhttp", "cdo", "capicom", "msscriptcontrol", "shell", "internetexplorer", "mscommlib", "mswinsocklib", "outlook", "mapi", "opc"}


def base_type(name):
    """The name of a type, in one spelling."""
    s = (name or "").lower().rstrip("?")
    s = re.sub(r"\(of .*", "", s)
    first, dot, last = s.partition(".")
    if dot and first not in COM:                    # System.IO.StreamReader and IO.StreamReader are the same
        s = last.rsplit(".", 1)[-1]
        s = "vb." + s if s in ("textbox", "combobox") and first in ("vb", "msforms") else s
    if s in ("filesystemobject", "scripting.filesystemobject"):
        return "scripting.filesystemobject"
    if s in ("connection", "recordset", "command", "stream"):
        return "adodb." + s
    if s in ("scripting.textstream",):
        return "textstream"
    if s in ("iwshrunpty_class", "wshshell", "iwshruntimelibrary.wshshell", "wscript.shell"):
        return "wscript.shell"
    if s in ("dao.database", "database"):
        return "dao.database"
    if s == "variant" or s == "object":
        return s
    return s


class Project:
    """All files together: who is who."""
    def __init__(self, units):
        self.units = units
        self.far = set()            # members that somebody sets from outside of the object
        self.replaced = None        # classes that others implement
        self.tops = {}
        for u in units:
            self.tops.setdefault(u.top.low, u.top)
        self.types, self.public, self.fields, self.declares, self.consts = {}, {}, {}, {}, {}
        for u in units:
            for t in u.types:
                t.unit = u
                if t.name and t.kind != "module" or t is not u.top:
                    self.types.setdefault(t.low, t)
                elif t.kind in ("class", "form", "document"):
                    self.types.setdefault(t.low, t)
                shared = t.kind in ("module", "namespace") or t is u.top and t.kind not in ("class", "form", "document")
                for p in t.procs:
                    p.args_seen, p.ret_val, p.called = {}, None, False
                    if shared:
                        self.public.setdefault(p.low, []).append(p)
                for d in t.declares:
                    self.declares.setdefault(d.low, []).append((d, t))
                for f in t.fields:
                    f.val, f.sets, f.owner = None, 0, t
                    if t.kind == "enum":
                        self.fields.setdefault(f.low, f)
                    elif shared and ("public" in f.mods or "global" in f.mods or u.dialect == "vbs"):
                        self.fields.setdefault(f.low, f)

    def proc(self, name, owner=None):
        """The procedure behind a bare name."""
        low = name.lower()
        t = owner
        while t is not None:
            p = t.proc(low)
            if p is not None:
                return p
            t = t.outer
        if owner is not None and getattr(owner.unit, "book", None):
            same = [p for p in self.public.get(low, ()) if getattr(p.owner.unit, "book", None) == owner.unit.book]
            return same[0] if same else None
        got = [p for p in self.public.get(low, ()) if p.public or p.owner is owner]
        return got[0] if len(got) >= 1 else None

    def method(self, type_name, name):
        t = self.types.get(type_name)
        seen = set()
        while t is not None and t.low not in seen:
            seen.add(t.low)
            p = t.proc(name)
            if p is not None:
                return p
            t = self.types.get(t.inherits[0].lower()) if t.inherits else None
        return None

    def declare(self, name):
        got = self.declares.get(name.lower())
        return got[0][0] if got else None


def harmless(pattern, matched, like):
    """The signs that a text can still hold after a comparison with a pattern, when none of them can turn it into a command, a path or a query. Else None."""
    if like:
        m = re.fullmatch(r"\*\[!([^\]]+)\]\*", pattern)
        if m and not matched:
            pieces = [m[1]]
        elif matched and not re.search(r"[*?]", re.sub(r"\[[^\]]*\]", "", pattern)) and "[!" not in pattern:
            pieces = re.findall(r"\[([^\]]*)\]", pattern) + [re.sub(r"\[[^\]]*\]", "", pattern).replace("#", "0")]
        else:
            return None
    else:
        m = re.fullmatch(r"(?:\^|\\A)((?:(?:\[[^\]^][^\]]*\]|\\d|\\w|\\\.|[\w-])(?:[+*?]|\{\d+(?:,\d*)?\})?)+)(?:\$|\\z|\\Z)", pattern)
        if not m or not matched:
            return None
        pieces = [x.replace("\\d", "0-9").replace("\\w", "A-Za-z_").replace("\\.", ".").replace("\\-", "-") for x in re.findall(r"\[([^\]]*)\]|(\\[dw.])|([\w-])(?![^{]*\})", m[1]) for x in x if x]
    signs = "".join(pieces)
    if re.search(r"[^\w .,:+-]", signs) or re.search(r"[ -,.:]-|-[ -,.:]", signs.strip("-").replace("a-z", "").replace("A-Z", "").replace("0-9", "")):
        return None
    return "0" if re.fullmatch(r"[0-9-]*", signs) else signs or "a"


class Engine:
    STEPS = 60000

    def bt(self, name):
        """The type behind a name; a class of the project comes before a well-known one."""
        low = (name or "").lower()
        return low if low in self.pr.types else base_type(name)

    def __init__(self, project):
        self.pr, self.record, self.steps = project, False, 0
        self.p = self.o = self.u = None
        self.trouble = []

    # everything
    def run(self):
        procs = [(u, t, p) for u in self.pr.units for t in u.types for p in t.procs if p.body is not None]
        for turn in range(3):
            self.changed = False
            for u, t, p in procs:
                self.record = turn == 2
                try:
                    self.procedure(u, t, p)
                except (RecursionError, ValueError, KeyError, AttributeError, TypeError, IndexError, OverflowError) as exc:
                    if turn == 2:
                        self.trouble.append((u.path, p.scope, f"{type(exc).__name__}: {exc}"))
            if not self.changed and turn == 0:
                pass
        return self

    def default(self, v, what="local"):
        """What a variable holds before anything is written to it."""
        t = self.bt(v.type)
        net = self.u.net
        if v.dims is not None:
            fixed = [d for d in v.dims if d is not None]
            size = None
            if fixed:
                hi = self.quick(fixed[0][1])
                lo = self.quick(fixed[0][0]) if fixed[0][0] is not None else (1 if self.u.options.get("base") == "1" else 0)
                size = (lo, hi) if isinstance(hi, (int, float)) and isinstance(lo, (int, float)) else None
            if v.init is not None:
                fixed, size = True, None
            if size is not None and size[1] < size[0]:
                size = None                         # Y(-1) in .NET: empty, until a ReDim
            return Val(t or "variant", arr="ok" if fixed else "none", size=size, nul="yes" if net and not fixed else None)
        if v.new:
            return Val(t, nul="no", flags=frozenset({"new"}))
        ints = self.ints()
        if t in ints or t in FLOATS:
            return Val(t, const=0, flags=frozenset({"unset"}))
        if t == "string":
            return Val(t, const="", pat="", flags=frozenset({"unset"}), nul="yes" if net else None)
        if t == "boolean":
            return Val(t, const=False, flags=frozenset({"unset"}))
        if t in ("date", "datetime"):
            return Val(t, flags=frozenset({"unset"}))
        if t in ("", "variant"):
            return Val("" if net else "", flags=frozenset({"unset"}))
        k = self.pr.types.get(t)
        if k is not None and k.kind in ("structure", "enum"):
            return Val(t)
        if net and re.search(r"^(guid|intptr|point|size|color|cancellationtoken|rect\w*|keyvaluepair|datetimeoffset|timespan|t\w*key|t)$", t) or v.type and v.type.endswith("?"):
            return Val(t)
        if net and k is None and v.type and not re.search(r"(?i)^i[a-z]|connection|command|reader|writer|stream|client|table|adapter|list|dictionary|collection|form|control|thread|process|timer|exception|request|response|document|node|element|regex|match|object|builder|port|socket|font|brush|pen|bitmap|image|graphics|array|string", t):
            return Val(t, flags=frozenset({"unset"}))         # a type of a library can be a Structure, which is never Nothing
        return Val(t, nul="yes", flags=frozenset({"unset"}))

    def ints(self):
        return NET_INTS if self.u.net else OLD_INTS

    def quick(self, e):
        """A number that can be worked out without running anything."""
        if e is None:
            return None
        if e.k == "Lit":
            return e.value
        if e.k == "Name":
            f = self.o.field(e.low) if self.o else None
            f = f or self.pr.fields.get(e.low)
            if f is not None and "const" in f.mods and f.init is not None and f.init.k == "Lit":
                return f.init.value
        if e.k == "Bin":
            a, b = self.quick(e.l), self.quick(e.r)
            if isinstance(a, (int, float)) and isinstance(b, (int, float)) and e.op in "+-*":
                return a + b if e.op == "+" else a - b if e.op == "-" else a * b
        return None

    def procedure(self, u, t, p):
        self.u, self.o, self.p, self.steps = u, t, p, 0
        env = Env()
        for k, v in enumerate(p.params):
            typ = self.bt(v.type)
            seen = p.args_seen.get(k)
            if v.dims is not None:
                x = Val(typ, taint=seen.taint if seen else frozenset(), arr="ok")
            elif seen is not None and not (p.public and self.library(u, p)):
                x = seen.but(t=typ if typ and typ not in ("variant", "object") else seen.t, flags=seen.flags - {"unset"})
                if typ and typ not in ("variant", "object", seen.t):
                    x = self.convert(x, typ)
            else:
                x = Val(typ, taint=frozenset({PARAM}) | (seen.taint if seen else frozenset()))
            if v.optional and v.init is None and not typ:
                x.nul = None
            env.vars[v.low] = x
        self.entry(p, env)
        if p.kind.startswith("function") or p.kind == "property get":
            env.vars.setdefault(p.low, self.default(as_var(p)))
        self.pending, self.handlers, self.goes, self.loops = {}, {}, False, []
        self.returns = None
        record = self.record
        if any(n.k == "Goto" and p.labels.get(n.low) is not None and p.labels[n.low].line <= n.line or n.k in ("Resume", "OnGoto", "GoSub") for n in p.body.walk()):
            self.record = False                     # jumps back: one round to see what arrives at the labels
            self.block(p.body, env.copy())
            self.record = record
        end = self.block(p.body, env)
        if self.record and end is not None and p.low in end.vars and ("unset" in end.vars[p.low].flags or end.vars[p.low].nul == "maybe"):
            p.unset_end = True
        if not u.net or p.kind.startswith(("function", "property get")):
            if end is not None and p.low in end.vars:
                self.returns = join(self.returns, end.vars[p.low]) if self.returns is not None else end.vars[p.low]
        got = self.returns
        if got is not None:
            r = self.bt(p.ret)
            if r and r not in ("variant", "object", got.t):
                got = self.convert(got, r)
            old = p.ret_val
            p.ret_val = got if old is None else join(old, got) if self.steps < 0 else got
            if old is None or old.taint != got.taint or old.nul != got.nul or old.t != got.t:
                self.changed = True

    def library(self, u, p):
        return False

    def entry(self, p, env):
        """What arrives from outside in special procedures."""
        for v in p.params:
            if p.owner.kind == "document" and v.low == "target" and p.low.startswith(("worksheet_", "workbook_")):
                env.vars[v.low] = Val("range", nul="no", taint=frozenset({CELL}))
        if re.search(r"_dataarrival$", p.low) or re.search(r"_(keypress|keydown|keyup)$", p.low):
            pass

    # statements
    def block(self, b, env):
        for s in b.stmts:
            if s.k == "Label":
                got = self.pending.get(s.low)
                if got is not None:
                    env = got.copy() if env is None else env.meet(got)
                if s.low in self.handlers:
                    h = self.handlers[s.low]
                    env = h.copy() if env is None else env.meet(h)
                    s.handler = True
                if env is None:
                    env = None
                s.reached = env is not None
                continue
            if env is None:
                if self.record and not hasattr(s, "reached"):
                    s.reached = False
                continue
            env = self.stmt(s, env)
        return env

    def stmt(self, s, env):
        self.steps += 1
        if self.steps > self.STEPS:
            raise ValueError("too many steps")
        if self.record:
            s.modes = getattr(s, "modes", frozenset()) | env.modes
            s.reached = True
        for m in env.modes:                         # an error can happen here: the handler starts with this state
            if m not in ("none", "next"):
                h = self.handlers.get(m)
                x = Env(env.vars, frozenset({"handler"}))
                self.handlers[m] = x.copy() if h is None else h if self.steps > 4000 else h.meet(x)
        f = getattr(self, "x_" + s.k.lower(), None)
        return f(s, env) if f else env

    def x_unread(self, s, env):
        return env

    def x_dim(self, s, env):
        for v in s.vars:
            if v.dims:
                for a, b in [d for d in v.dims if d]:
                    if a is not None:
                        self.ev(a, env)
                    self.ev(b, env)
            if v.init is not None:
                x = self.ev(v.init, env)
                t = self.bt(v.type)
                if v.dims is not None:
                    x = x.but(arr=x.arr or "ok")
                elif t and t not in ("variant", "object"):
                    x = self.convert(x, t)
                env.vars[v.low] = x
                v.val = x
            else:
                if "static" in v.mods:
                    env.vars[v.low] = Val(self.bt(v.type))
                elif not self.u.net and v.low in env.vars and self.steps > 0 and env.vars[v.low].flags.isdisjoint({"unset"}) and getattr(s, "seen", False):
                    pass                            # before .NET, Dim in a loop does not reset the variable
                else:
                    env.vars[v.low] = self.default(v)
                s.seen = True
        return env

    def x_redim(self, s, env):
        for z in s.items:
            e = z.e
            if e.k in ("Call", "Index"):
                name = dotted(e.target) + "." + e.name if e.k == "Call" and e.target is not None else e.name if e.k == "Call" else dotted(e.a)
                args = [self.ev(a.b if a.k == "Range" else a, env) for a in e.args]
                size = None
                if args:
                    a0 = e.args[0]
                    lo = self.ev(a0.a, env).const if a0.k == "Range" else 1 if self.u.options.get("base") == "1" else 0
                    hi = args[0].const
                    size = (lo, hi) if isinstance(lo, (int, float)) and isinstance(hi, (int, float)) else None
                old = env.vars.get(name.lower())
                z.v = args[0] if args else None
                env.vars[name.lower()] = Val(old.t if old else self.bt(z.tname), arr="ok", size=size, taint=old.taint if s.keep and old else frozenset())
                self.field_set(name.lower(), env.vars[name.lower()])
        return env

    def x_erase(self, s, env):
        for e in s.items:
            name = dotted(e).lower()
            if name in env.vars and not env.vars[name].size:
                env.vars[name] = env.vars[name].but(arr="none")
        return env

    def x_assign(self, s, env):
        v = self.ev(s.right, env)
        if s.op not in ("=", "lset", "mid"):
            old = self.ev(s.left, env)
            v = self.binary(s, s.op[:-1], old, v)
        s.value = v if self.record else None
        self.store(s.left, v, env, s)
        return env

    def store(self, left, v, env, s=None):
        if left.k in ("Call", "Index"):             # a(i) = v, x.y(i) = v
            for a in left.args:
                self.ev(a, env)
            if left.k == "Call" and left.target is not None:
                self.ev(left.target, env)
            if left.k == "Call" and left.target is None and not left.args:
                env.vars[left.low] = v.but(arr="ok", const=NO)
                self.field_set(left.low, env.vars[left.low])
                return
            if left.k == "Call" and left.target is None:
                name = left.low
                old = env.vars.get(name)
                if old is not None:
                    left.arr = old
                    if v.taint - old.taint:
                        env.vars[name] = old.but(taint=old.taint | v.taint, flags=old.flags - {"unset"})
                else:
                    f = self.find_field(name)
                    if f is not None and v.taint:
                        self.field_set(name, v, element=True)
            if self.record:
                left.v = v
            return
        name = dotted(left).lower()
        if left.k == "Field":
            self.ev(left.target, env)
            if name != "me." + left.low:
                self.pr.far.add(left.low)
        t = self.type_of_place(left, env)
        if self.record:
            left.into = t
        x = self.convert(v, t) if t and t not in ("variant", "object") else v.but(flags=v.flags - {"unset"}) if v.flags & {"unset"} and v.const is NO and v.nul != "yes" else v
        if not name:
            return
        if left.k == "Name" and x.t == "string" and s is not None:      # bytes() = a text: the elements stay numbers
            f = self.var_of(left.low)
            if f is not None and f.dims is not None and self.bt(f.type) in NUMERIC:
                x = Val(self.bt(f.type), taint=x.taint, arr="ok")
        for k in [k for k in env.vars if k.startswith(name + ".")]:
            del env.vars[k]
        env.vars[name] = x
        if left.k == "Name" and name in self.locals():
            return
        self.field_set(name[3:] if name.startswith("me.") else name, x)

    def locals(self):
        got = getattr(self.p, "own_names", None)
        if got is None:
            got = self.p.own_names = {v.low for v in self.p.params} | {v.low for n in self.p.body.walk() if n.k in ("Dim", "Using") for v in n.vars} | {self.p.low}
            if self.p.kind == "script":
                got = self.p.own_names = set()
        return got

    def type_of_place(self, left, env):
        if left.k == "Name":
            if left.low == self.p.low and self.p.ret:
                return self.bt(self.p.ret)
            f = self.var_of(left.low)
            if f is not None:
                return self.bt(f.type) if f.dims is None else ""
            if self.u.controls.get(left.low):
                return ""
            return ""
        if left.k == "Field":
            tv = left.target.v if getattr(left.target, "v", None) is not None else None
            if dotted(left.target).lower() == "me":
                f = self.o.field(left.low)
                return self.bt(f.type) if f is not None and f.dims is None else ""
            if tv is not None and tv.t in self.pr.types:
                f = self.pr.types[tv.t].field(left.low)
                return self.bt(f.type) if f is not None and f.dims is None else ""
        return ""

    def var_of(self, low):
        """The declaration behind a name here."""
        got = getattr(self.p, "decls", None)
        if got is None:
            got = self.p.decls = {v.low: v for v in self.p.params}
            for n in self.p.body.walk():
                if n.k in ("Dim", "Using"):
                    for v in n.vars:
                        got.setdefault(v.low, v)
                elif n.k in ("For", "ForEach") and n.vtype and n.var.k == "Name":
                    got.setdefault(n.var.low, loop_as_var(n))
        return got.get(low) or self.find_field(low)

    def find_field(self, low):
        t = self.o
        while t is not None:
            f = t.field(low)
            if f is not None:
                return f
            t = t.outer
        return self.pr.fields.get(low)

    def field_set(self, name, v, element=False):
        f = self.find_field(name) if "." not in name else None
        if f is None:
            return
        f.sets += 1
        old = f.val
        x = v.but(flags=v.flags - {"unset"}) if not element else (old or Val()).but(taint=(old.taint if old else frozenset()) | v.taint)
        f.val = x if old is None else join(old, x)
        if old is None or old.taint != f.val.taint or old.nul != f.val.nul or old.t != f.val.t:
            self.changed = True

    def x_expr(self, s, env):
        e = s.e
        low = getattr(e, "low", "")
        if e.k == "Call" and e.target is None and low == "end" or low == "exitprocess":
            return None
        self.ev(e, env)
        if e.k == "Call" and (low == "raise" and dotted(e.target).lower() == "err" or low == "error" and e.target is None):
            return env if "next" in env.modes else self.to_handler(env)
        if e.k == "Call" and low in ("quit", "end") and dotted(e.target).lower() in ("wscript", "response"):
            return None
        if e.k == "Call" and low in ("exit", "failfast") and dotted(e.target).lower().endswith("environment"):
            return None
        return env

    def to_handler(self, env):
        return None

    def x_file(self, s, env):
        for k in ("path", "num", "size"):
            x = getattr(s, k, None)
            if x is not None:
                self.ev(x, env)
        if s.name in ("input", "line input", "get"):
            for a in s.args[1 if s.name == "get" else 0:]:
                if a.k != "Missing":
                    if a.k in ("Name", "Field", "Call", "Index"):
                        t = self.type_of_place(a, env)
                        old = env.vars.get(dotted(a).lower())
                        self.store(a, Val(t or (old.t if old else "string"), taint=frozenset({FILE}), arr=old.arr if old else None, size=old.size if old else None), env)
        else:
            for a in getattr(s, "args", ()):
                self.ev(a, env)
        for a in getattr(s, "nums", ()):
            self.ev(a, env)
        return env

    def x_if(self, s, env):
        self.ev(s.cond, env)
        a, b = self.refine(s.cond, env.copy(), True), self.refine(s.cond, env.copy(), False)
        a = self.block(s.then, a) if a is not None else self.dead(s.then)
        b = self.block(s.other, b) if s.other is not None and b is not None else self.dead(s.other) if b is None and s.other is not None else b
        return a.meet(b) if a is not None else b

    def dead(self, b):
        if b is not None:
            for n in b.stmts:
                if n.k == "Label" and (n.low in self.pending or n.low in self.handlers):
                    return self.block(b, None)
                if self.record and not hasattr(n, "reached"):
                    n.reached = False
        return None

    def x_select(self, s, env):
        self.ev(s.sel, env)
        out, rest = None, env
        name = dotted(s.sel).lower()
        full = False
        for c in s.cases:
            for t in c.tests:
                if t.k == "Is":
                    self.ev(t.e, rest)
                elif t.k == "Range":
                    self.ev(t.a, rest)
                    self.ev(t.b, rest)
                else:
                    self.ev(t, rest)
            here = rest.copy()
            if c.other:
                full = True
            elif name and name in here.vars and len(c.tests) >= 1:
                x = None
                for t in c.tests:
                    lit = t.e if t.k == "Is" else t if t.k not in ("Range",) else None
                    if t.k == "Range":
                        lo, hi = getattr(t.a, "v", None), getattr(t.b, "v", None)
                        y = here.vars[name].but(const=NO, lo=lo.lo if lo else None, hi=hi.hi if hi else None)
                    elif t.k != "Is" and getattr(lit, "v", None) is not None and lit.v.const is not NO:
                        y = Val(here.vars[name].t or lit.v.t, const=lit.v.const, pat=lit.v.pat)
                    else:
                        y = here.vars[name]
                    x = y if x is None else join(x, y)
                if x is not None:
                    here.vars[name] = x
            got = self.block(c.body, here)
            if got is not None:
                out = got if out is None else out.meet(got)
        if not full:
            out = rest if out is None else out.meet(rest)
        return out

    def loop(self, s, env, first, body, always=False):
        """Body twice: once to see what changes, once with what is then known."""
        record, self.record = self.record, False
        self.loops.append([None, None])
        one = body(first(env.copy()))
        brk = self.loops.pop()
        self.record = record
        back = one if brk[1] is None else brk[1] if one is None else one.meet(brk[1])
        start = env if back is None else self.widen(env, env.meet(back))
        start = first(start.copy())
        self.loops.append([None, None])
        two = body(start)
        brk = self.loops.pop()
        end = two if brk[1] is None else brk[1] if two is None else two.meet(brk[1])
        return start, end, brk[0]

    def widen(self, old, new):
        for k, v in new.vars.items():
            o = old.vars.get(k)
            if o is None or v is o:
                continue
            if v.lo is not None and o.lo is not None and v.lo < o.lo or v.hi is not None and o.hi is not None and v.hi > o.hi:
                r = self.ints().get(v.t)
                new.vars[k] = v.but(lo=o.lo if v.lo is not None and o.lo is not None and v.lo >= o.lo else r[0] if r else None, hi=o.hi if v.hi is not None and o.hi is not None and v.hi <= o.hi else r[1] if r else None, const=NO,
                                    flags=v.flags | {"grows"})
        return new

    def x_for(self, s, env):
        a, b = self.ev(s.start, env), self.ev(s.stop, env)
        c = self.ev(s.step, env) if s.step is not None else Val("integer", const=1)
        name = dotted(s.var).lower()
        t = self.bt(s.vtype) or self.type_of_place(s.var, env) or (a.t if a.t in NUMERIC else "")
        up = not (c.hi is not None and c.hi < 0)
        v = Val(t, lo=a.lo if up else b.lo, hi=b.hi if up else a.hi, taint=a.taint | b.taint, flags=frozenset({"counter"}))
        if self.record:
            s.v = v

        def first(e):
            e.vars[name] = v
            return e
        start, end, brk = self.loop(s, env, first, lambda e: self.block(s.body, e))
        out = env.copy() if end is None else env.meet(end)
        out.vars[name] = Val(t, lo=v.lo, hi=v.hi + 1 if v.hi is not None else None, taint=v.taint)
        return out if brk is None else out.meet(brk)

    def x_foreach(self, s, env):
        c = self.ev(s.coll, env)
        name = dotted(s.var).lower()
        t = self.bt(s.vtype) or self.type_of_place(s.var, env)

        def first(e):
            e.vars[name] = Val(t, taint=c.taint, nul="no" if t and t not in PLAIN else None)
            return e
        start, end, brk = self.loop(s, env, first, lambda e: self.block(s.body, e))
        out = env if end is None else env.meet(end)
        return out if brk is None else out.meet(brk)

    def x_do(self, s, env):
        endless = s.cond is None or s.cond.k == "Lit" and bool(s.cond.value) != s.until

        def first(e):
            return e

        def body(e):
            if s.cond is not None and not s.post:
                self.ev(s.cond, e)
                e = self.refine(s.cond, e, not s.until)
            e = self.block(s.body, e) if e is not None else None
            if s.cond is not None and s.post and e is not None:
                self.ev(s.cond, e)
            return e
        start, end, brk = self.loop(s, env, first, body)
        if endless:
            return brk
        out = start if not s.post else end if end is not None else start
        if s.post and end is not None:
            out = end
        else:
            out = env.meet(end) if end is not None else env
        got = self.refine(s.cond, out.copy(), s.until)
        out = got if got is not None else out if brk is None else None
        if out is None:
            return brk
        return out if brk is None else out.meet(brk)

    def x_exit(self, s, env):
        if s.what in ("for", "do", "while"):
            if self.loops:
                x = self.loops[-1]
                x[0] = env if x[0] is None else x[0].meet(env)
            return None
        if s.what in ("sub", "function", "property"):
            self.returned(env)
            return None
        return None if s.what == "try" else env

    def x_continue(self, s, env):
        if self.loops:
            x = self.loops[-1]
            x[1] = env if x[1] is None else x[1].meet(env)
        return None

    def returned(self, env):
        x = env.vars.get(self.p.low)
        if x is not None and ("unset" in x.flags or x.nul == "maybe") and self.record:
            self.p.unset_exit = True
        if x is not None:
            self.returns = x if self.returns is None else join(self.returns, x)

    def x_return(self, s, env):
        if s.value is not None:
            v = self.ev(s.value, env)
            self.returns = v if self.returns is None else join(self.returns, v)
        elif self.u.net:
            self.returned(env)
        return env if getattr(s, "yields", False) else None

    def x_end(self, s, env):
        return None

    def x_stop(self, s, env):
        return env

    def x_goto(self, s, env):
        got = self.pending.get(s.low)
        self.pending[s.low] = env if got is None else got.meet(env)
        return None

    def x_gosub(self, s, env):
        got = self.pending.get(s.low)
        self.pending[s.low] = env.copy() if got is None else got.meet(env)
        return Env({k: v.but(const=NO, lo=None, hi=None, nul=None, arr=None) for k, v in env.vars.items()}, env.modes)

    def x_ongoto(self, s, env):
        self.ev(s.e, env)
        for n in s.names:
            got = self.pending.get(n.lower())
            self.pending[n.lower()] = env.copy() if got is None else got.meet(env)
        return env

    def x_onerror(self, s, env):
        env = env.copy()
        env.modes = frozenset({"none" if s.what in ("none",) else "next" if s.what == "next" else s.low if s.what == "goto" else "none"}) if s.what != "clear" else env.modes
        return env

    def x_resume(self, s, env):
        if s.what == "label":
            got = self.pending.get(s.low)
            self.pending[s.low] = env.copy() if got is None else got.meet(env)
        return None

    def x_with(self, s, env):
        self.ev(s.e, env)
        return self.block(s.body, env)

    def x_try(self, s, env):
        start = env.copy()
        got = self.block(s.body, env)
        out = got
        loose = start if got is None else start.meet(got)
        loose = Env({k: v.but(const=NO, lo=None, hi=None) if got is not None and got.vars.get(k) is not start.vars.get(k) else v for k, v in loose.vars.items()}, loose.modes)
        for c in s.catches:
            e = loose.copy()
            if c.var:
                e.vars[c.var.lower()] = Val(self.bt(c.type) or "exception", nul="no")
            if c.when is not None:
                self.ev(c.when, e)
            r = self.block(c.body, e)
            if r is not None:
                out = r if out is None else out.meet(r)
        if s.fin is not None:
            e = self.block(s.fin, (loose if out is None else out.meet(loose)).copy())
            if out is not None:
                out = self.block(s.fin, out) if e is not None else None
        return out

    def x_throw(self, s, env):
        if s.e is not None:
            self.ev(s.e, env)
        return None

    def x_using(self, s, env):
        if s.vars:
            self.x_dim(s, env)
        if s.e is not None:
            self.ev(s.e, env)
        return self.block(s.body, env)

    def x_synclock(self, s, env):
        self.ev(s.e, env)
        return self.block(s.body, env)

    def x_raiseevent(self, s, env):
        for a in s.args:
            self.ev(a, env)
        return env

    def x_handler(self, s, env):
        self.ev(s.e, env)
        return env

    # conditions
    def refine(self, c, env, truth):
        """The state in which this condition has this answer, or None when that cannot be."""
        if c is None or env is None:
            return env
        v = getattr(c, "now", None)
        if v is not None and v.const is not NO and isinstance(v.const, bool) and v.const != truth and not v.flags & {"soft"}:
            return None
        if c.k == "Un" and c.op == "not":
            return self.refine(c.e, env, not truth)
        if c.k == "Bin" and c.op in ("and", "andalso"):
            if truth:
                env = self.refine(c.l, env, True)
                return self.refine(c.r, env, True) if env is not None else None
            return env
        if c.k == "Bin" and c.op in ("or", "orelse"):
            if not truth:
                env = self.refine(c.l, env, False)
                return self.refine(c.r, env, False) if env is not None else None
            return env
        if c.k == "Bin" and c.op == "like" or c.k == "Call" and c.low == "ismatch" and len(c.args) > 1 and dotted(c.target).lower().endswith("regex"):
            x, p = (c.l, c.r) if c.k == "Bin" else (c.args[0], c.args[1])
            k, p = dotted(x).lower(), getattr(p, "now", None)
            only = harmless(p.const, truth, c.k == "Bin") if p is not None and isinstance(p.const, str) else None
            if k and only is not None:
                old = env.vars.get(k) or getattr(x, "now", None) or Val()
                env.vars[k] = old.but(taint=frozenset(), null=False, flags=old.flags | {"checked"} | ({"numeric"} if only.isdigit() else set()))
            return env
        if c.k == "Bin" and c.op in ("is", "isnot"):
            same = (c.op == "is") == truth
            a, b = c.l, c.r
            if b.k == "Lit" and b.type == "nothing":
                k = dotted(a).lower()
                if k:
                    old = env.vars.get(k) or getattr(a, "now", None) or Val()
                    if same and old.nul == "no" and "new" not in old.flags and old.t in PLAIN:
                        return env
                    env.vars[k] = old.but(nul="yes" if same else "no", flags=old.flags - {"unset"})
                x = a.target if a.k in ("Field", "Call") else None
                while x is not None and not same and self.u.net:       # a?.B Is Nothing: when it is not, a is there, too
                    y = env.vars.get(dotted(x).lower())
                    if y is not None and y.nul in ("yes", "maybe"):
                        env.vars[dotted(x).lower()] = y.but(nul="no")
                    x = getattr(x, "target", None)
            return env
        if c.k == "Call" and c.target is None and len(c.args) == 1:
            k = dotted(c.args[0]).lower()
            old = env.vars.get(k) or getattr(c.args[0], "now", None) or Val()
            if k and c.low == "isnull":
                env.vars[k] = old.but(null=truth)
            elif k and c.low in ("isnothing",):
                env.vars[k] = old.but(nul="yes" if truth else "no")
            elif k and c.low == "isnumeric" and truth:
                env.vars[k] = old.but(null=False, flags=old.flags | {"numeric"})
            elif k and c.low in ("isempty", "isarray", "isdate", "isobject", "ismissing"):
                env.vars[k] = old.but(flags=old.flags | {c.low}, null=False if truth else old.null, nul=None if c.low == "ismissing" else old.nul)
            return env
        if c.k == "Call" and c.low in ("isnullorempty", "isnullorwhitespace") and c.args and not truth:
            k = dotted(c.args[0]).lower()
            if k:
                env.vars[k] = (env.vars.get(k) or Val("string")).but(nul="no", null=False)
            return env
        if c.k == "Bin" and c.op in ("=", "<>", "<", ">", "<=", ">="):
            op = c.op if truth else {"=": "<>", "<>": "=", "<": ">=", ">": "<=", "<=": ">", ">=": "<"}[c.op]
            for a, b, o in ((c.l, c.r, op), (c.r, c.l, {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(op, op))):
                k, y = dotted(a).lower(), getattr(b, "now", None)
                if not k or a.k == "Lit" or y is None:
                    continue
                old = env.vars.get(k) or getattr(a, "now", None) or Val()
                new = old.but(null=False, flags=old.flags | {"checked"} - {"unset"})
                whole = old.t in self.ints() and (y.lo is None or isinstance(y.lo, int)) and (y.hi is None or isinstance(y.hi, int))
                if o == "=" and y.const is not NO and y.const is not None:
                    new = new.but(const=y.const, lo=y.lo, hi=y.hi, pat=y.pat, nul="no" if y.const != "" else old.nul)
                    if y.pat is not None:
                        new.taint = frozenset()
                elif o == "<>" and y.const == 0 and not isinstance(y.const, (bool, str)):
                    new.flags |= {"not zero"}
                elif o == "<>" and y.const == "":
                    new.flags |= {"not empty"}
                elif o in ("<", "<=") and y.hi is not None:
                    h = y.hi - (1 if o == "<" and whole else 0)
                    new.hi = h if new.hi is None else min(new.hi, h)
                    if o == "<" and y.hi <= 0:
                        new.flags |= {"not zero"}
                elif o in (">", ">=") and y.lo is not None:
                    h = y.lo + (1 if o == ">" and whole else 0)
                    new.lo = h if new.lo is None else max(new.lo, h)
                    if o == ">" and y.lo >= 0:
                        new.flags |= {"not zero"}
                if o in ("<", "<=", ">", ">="):
                    new.flags |= {"upper" if o in ("<", "<=") else "lower"}
                if new.lo is not None and new.hi is not None and new.lo > new.hi:
                    return None if old.lo is not None and old.hi is not None and "grows" not in old.flags else env
                if new.const is not NO and o not in ("=",) and new.lo is None:
                    pass
                env.vars[k] = new
            return env
        if c.k in ("Name", "Field", "Call"):
            k = dotted(c).lower()
            if k and k in env.vars and env.vars[k].t == "boolean":
                env.vars[k] = env.vars[k].but(const=truth)
        return env

    # expressions
    def ev(self, e, env):
        self.steps += 1
        if self.steps > self.STEPS:
            raise ValueError("too many steps")
        f = getattr(self, "e_" + e.k.lower(), None)
        v = f(e, env) if f else self.rest(e, env)
        e.now = v
        if self.record:
            old = getattr(e, "v", None)
            e.v = v if old is None or not getattr(e, "met", False) else join(old, v)
            e.met = True
        elif not hasattr(e, "v"):
            e.v = v
        return v

    def rest(self, e, env):
        t = frozenset()
        for c in e.children():
            if c.k not in ("Block",):
                t |= self.ev(c, env).taint
        return Val(taint=t)

    def e_lit(self, e, env):
        t = e.type.lower()
        if e.value is None:
            return Val("", nul="yes" if t == "nothing" else None, null=t == "null")
        if t == "date":
            return Val("date")
        return Val(t, const=e.value, pat=e.value if isinstance(e.value, str) else str(e.value))

    def e_interp(self, e, env):
        vs = [self.ev(p, env) for p in e.parts]
        return self.concat(vs)

    def concat(self, vs):
        bad = [v for v in vs if v.taint and not v.number]
        flags = frozenset.intersection(*[v.flags for v in bad]) if bad else frozenset()
        pat = "".join(v.pat if v.pat is not None else "\0" for v in vs)[:1500]
        const = NO
        if all(v.const is not NO and isinstance(v.const, (str, int)) and not isinstance(v.const, bool) for v in vs):
            const = "".join(str(v.const) for v in vs)
        return Val("string", const=const, pat=pat, taint=frozenset().union(*[v.taint for v in vs]) if bad else frozenset(), flags=flags & {"sql", "html", "path", "url", "arg"}, nul="no")

    def e_withref(self, e, env):
        if e.of is None:
            return Val()
        k = dotted(e.of).lower()
        return env.vars.get(k) or getattr(e.of, "now", None) or Val()

    def e_name(self, e, env):
        low = e.low
        v = env.vars.get(low)
        if v is not None:
            return v
        if low in ("me", "myclass", "mybase"):
            return Val(self.o.low if self.o.kind in ("class", "form") else "", nul="no")
        d = self.var_of(low)
        if d is not None:
            if d.what == "enum":
                return Val("long" if not self.u.net else "integer", const=self.enum(d))
            if "const" in d.mods and d.init is not None:
                e2 = d.init
                if e2.k == "Lit":
                    return self.e_lit(e2, env)
                if getattr(d, "busy", False):
                    return Val(self.bt(d.type))
                d.busy = True
                try:
                    return self.ev(e2, Env())
                finally:
                    d.busy = False
            t = self.bt(d.type)
            if d.dims is not None:
                x, fv = self.default(d), getattr(d, "val", None)
                return x.but(arr=None if x.arr == "none" and getattr(d, "sets", 1) else x.arr, taint=fv.taint if fv else frozenset())
            if d.new:
                return Val(t, nul="no", flags=frozenset({"new"}))
            fv = getattr(d, "val", None)
            if d.what in ("field", "property") and fv is not None:
                only = getattr(d, "sets", 0) > 0
                x = Val(t if t and t not in ("variant", "object") else fv.t, taint=fv.taint, flags=fv.flags & {"sql", "html"})
                if fv.nul == "yes" and only and t not in PLAIN and low not in self.pr.far:
                    x.nul = "yes"
                return x
            if d.what == "field" and t and t not in PLAIN and t not in ("variant", "object") and not self.u.net:
                k = self.pr.types.get(t)
                return Val(t, nul=None if k is not None and k.kind in ("structure", "enum") else None)
            return Val(t)
        if low in self.u.controls:
            c = self.u.controls[low][0].lower()
            return Val("vb." + c.rsplit(".", 1)[-1] if "textbox" in c or "combobox" in c else c, nul="no")
        p = self.pr.proc(e.name, self.o)
        if p is not None and p is not self.p and not self.u.net:
            return self.call_own(e, p, [], env)
        g = self.known_call(e, low, None, [], env)
        if g is not None:
            return g
        return Val(taint=self.source_name(low))

    def source_name(self, low):
        return frozenset()

    def enum(self, d):
        """The value of a member of an Enum."""
        if d.init is not None:
            return self.quick(d.init) if self.quick(d.init) is not None else NO
        rows, at = d.owner.fields, 0
        for f in rows:
            if f.init is not None:
                q = self.quick(f.init)
                if not isinstance(q, int):
                    return NO
                at = q
            if f is d:
                return at
            at += 1
        return NO

    def e_field(self, e, env):
        k = dotted(e).lower()
        tv = self.ev(e.target, env)
        v = env.vars.get(k)
        if v is not None:
            return v
        return self.member(e, tv, e.low, [], env)

    def member(self, e, tv, low, args, env):
        """x.name or x.name(args)"""
        td = dotted(e.target).lower() if e.k in ("Field", "Call") and e.target is not None else ""
        if td == "me":
            f = self.o.field(low)
            if f is not None:
                return self.e_name(N("Name", e.line, name=f.name), env)
            p = self.o.proc(low)
            if p is not None and p is not self.p:
                return self.call_own(e, p, args, env)
        t = self.pr.types.get(tv.t) or (self.pr.types.get(td) if td and td not in env.vars else None)
        if t is None and td and "." not in td:
            m = self.pr.tops.get(td)
            t = m
        if t is not None:
            p = self.pr.method(t.low, low) if t.low in self.pr.types else t.proc(low)
            if p is not None:
                if p is not self.p:
                    return self.call_own(e, p, args, env)
                return Val(self.bt(p.ret))
            f = t.field(low)
            if f is not None:
                if f.what == "enum":
                    return Val("long", const=self.enum(f))
                fv = getattr(f, "val", None)
                ft = self.bt(f.type)
                return Val(ft if ft and ft not in ("variant", "object") else fv.t if fv else "", taint=fv.taint if fv else frozenset(), nul="no" if f.new else None)
        g = self.known_call(e, low, tv, args, env)
        if g is not None:
            return g
        got = tv.taint
        for a in args:
            got |= a.taint
        r = RESULT.get((tv.t, low))
        if low in ("count", "length", "ubound", "lbound", "row", "column", "eof", "bof", "size", "hwnd", "index", "listcount", "listindex"):
            return Val("long", taint=got & QUIET, lo=0 if low in ("count", "length", "size", "listcount") else None)
        if e.k == "Field" and not r and not CARRY.search(low):
            got = frozenset()                       # a property of an object that came from outside is not itself the text from outside
        return Val(r or "", taint=got, nul="no" if r else None)

    def known_call(self, e, low, tv, args, env):
        import vbapi
        return vbapi.call(self, e, low, tv, args, env)

    def e_call(self, e, env):
        low = e.low
        if e.target is None:
            v = env.vars.get(low)
            if v is not None and (e.args or getattr(e, "bare", False)) and not (low == self.p.low and self.p.kind.startswith(("function", "property"))):
                if not e.args:
                    return v
                for a in e.args:                    # an element of an array, or a default property
                    self.ev(a, env)
                e.arr = v
                return self.element(e, v, env)
            args = [self.ev(a, env) for a in e.args]
            p = self.pr.proc(e.name, self.o)
            if p is not None:
                return self.call_own(e, p, args, env) if p is not self.p else self.again(e, p, args, env)
            d = self.var_of(low)
            if d is not None and d.what != "enum":
                x = self.e_name(e, env)
                e.arr = x
                return self.element(e, x, env) if e.args else x
            decl = self.pr.declare(e.name)
            if decl is not None:
                e.declare = decl
                self.filled(e, env, decl.params)
                return Val(self.bt(decl.ret) if decl.ret else "", taint=frozenset().union(*[a.taint for a in args]) if args else frozenset())
            g = self.known_call(e, low, None, args, env)
            if g is not None:
                return g
            t = frozenset().union(*[a.taint for a in args]) if args else frozenset()
            self.filled(e, env, None)
            return Val(taint=t)
        tv = self.ev(e.target, env)
        args = [self.ev(a, env) for a in e.args]
        k = dotted(e).lower() if not e.args else ""
        if k and k in env.vars:
            return env.vars[k]
        v = self.member(e, tv, low, args, env)
        self.filled(e, env, None)
        return v

    def again(self, e, p, args, env):
        for k, a in enumerate(args[:len(p.params)]):
            self.seen(p, k, a)
        return p.ret_val or Val(self.bt(p.ret))

    def element(self, e, v, env):
        if v.t == "vb.textbox" or v.arr == "none" and False:
            return v
        if v.t in RECORDS or v.t in ("collection", "scripting.dictionary", "dictionary", "list", "arraylist", "hashtable"):
            return self.known_call(e, "item", v, [], env) or Val(taint=v.taint)
        return Val(v.t if v.arr is not None or v.t in PLAIN else "", taint=v.taint, flags=v.flags & {"sql", "html"})

    def filled(self, e, env, params):
        """A call to code that is not here may fill in the variables it gets."""
        for k, a in enumerate(e.args):
            x = a.e if a.k in ("Arg",) else a
            if x.k == "Name" and x.low in env.vars and not getattr(x, "paren", False):
                old = env.vars[x.low]
                by_value = params is not None and k < len(params) and params[k].byval or params is None and (self.u.net or e.target is None)
                if by_value and not (self.u.net and params is None and (old.nul == "yes" or "unset" in old.flags)):       # TryGetValue(key, x) fills x
                    continue
                if old.nul in ("yes", "maybe") or old.arr in ("none", "maybe") or old.const is not NO or "unset" in old.flags:
                    env.vars[x.low] = old.but(nul=None, arr=None if old.arr in ("none", "maybe") else old.arr, const=NO, lo=None, hi=None, pat=None, flags=old.flags - {"unset"})

    def seen(self, p, k, a):
        a = a.but(null=False) if a.null else a
        old = p.args_seen.get(k)
        new = a if old is None else join(old, a)
        p.args_seen[k] = new
        if old is None or old.taint != new.taint or old.nul != new.nul or old.t != new.t:
            self.changed = True

    def call_own(self, e, p, args, env):
        e.goes = p
        p.called = True
        own = self.locals()
        for k, v in list(env.vars.items()):         # it can change what belongs to the module
            if k.split(".")[0] not in own and (v.const is not NO or v.nul or v.lo is not None or v.arr):
                env.vars[k] = v.but(const=NO, lo=None, hi=None, nul=None, arr=None, pat=None)
        names = {v.low: k for k, v in enumerate(p.params)}
        exprs = getattr(e, "args", [])
        for k, a in enumerate(args):
            x = exprs[k] if k < len(exprs) else None
            at = names.get(x.low, k) if x is not None and x.k == "Arg" else k
            if at < len(p.params) and not (x is not None and x.k == "Missing"):
                self.seen(p, at, a)
                v = p.params[at]
                y = x.e if x is not None and x.k == "Arg" else x
                if y is not None and y.k in ("Name", "Field") and not getattr(y, "paren", False) and not v.byval and (not self.u.net or v.byref) and self.writes(p, v.low):
                    name = dotted(y).lower()
                    if name:
                        old = env.vars.get(name)
                        env.vars[name] = Val(old.t if old and old.t else self.bt(v.type), taint=self.out_taint(p, v.low) | (old.taint if old else frozenset()))
        r = p.ret_val
        if r is None or r.nul in ("yes", "maybe") and self.stand_in(p):
            return Val(self.bt(p.ret))
        t = self.bt(p.ret)
        return r.but(const=NO, lo=None, hi=None, pat=None if r.const is NO else r.pat, null=False, t=t if t and t not in ("variant", "object") else r.t, taint=r.taint - {PARAM} | (frozenset().union(*[a.taint for a in args]) if PARAM in r.taint and args else frozenset()), flags=r.flags - {"unset"})

    def stand_in(self, p):
        """An empty procedure, or one that another class replaces: its own result says nothing."""
        if p.body is None or not p.body.stmts or p.mods & {"overridable", "mustoverride"}:
            return True
        if self.pr.replaced is None:
            self.pr.replaced = {self.bt(x) for u in self.pr.units for t in u.types for x in t.implements}
        return bool(p.owner is not None and p.owner.low and p.owner.low in self.pr.replaced)

    def writes(self, p, low):
        got = getattr(p, "written", None)
        if got is None:
            got = p.written = set()
            for n in p.body.walk() if p.body is not None else ():
                if n.k == "Assign":
                    x = n.left
                    got.add(dotted(x).lower() or getattr(x, "low", ""))
                    if x.k == "Call":
                        got.add(x.low)
                elif n.k == "File" and n.name in ("input", "line input", "get"):
                    got |= {dotted(a).lower() for a in n.args}
                elif n.k == "ReDim":
                    got |= {getattr(z.e, "low", "") for z in n.items}
                elif n.k == "Call":
                    got |= {dotted(a).lower() for a in n.args if a.k == "Name"} if n.target is not None or self.pr.declare(n.name) else set()
                elif n.k == "For":
                    got.add(dotted(n.var).lower())
        return low in got

    def out_taint(self, p, low):
        t = frozenset()
        for n in p.body.walk():
            if n.k == "Assign" and dotted(n.left).lower() == low and getattr(n.right, "v", None) is not None:
                t |= n.right.v.taint - {PARAM}
            elif n.k == "File" and n.name in ("input", "line input", "get") and any(dotted(a).lower() == low for a in n.args):
                t |= {FILE}
        return t

    def e_index(self, e, env):
        a = self.ev(e.a, env)
        for x in e.args:
            self.ev(x, env)
        return Val("", taint=a.taint)

    def e_arg(self, e, env):
        return self.ev(e.e, env)

    e_how = e_arg
    e_await = e_arg

    def e_missing(self, e, env):
        return Val()

    def e_member(self, e, env):
        return self.ev(e.e, env)

    def e_addressof(self, e, env):
        return Val("addressof", nul="no")

    def e_typeof(self, e, env):
        self.ev(e.e, env)
        return Val("boolean")

    def e_gettype(self, e, env):
        return Val("type", nul="no")

    def e_cast(self, e, env):
        v = self.ev(e.e, env)
        t = self.bt(e.tname)
        if e.how == "trycast":
            return Val(t, nul="maybe", taint=v.taint)
        return self.convert(v, t)

    def e_lambda(self, e, env):
        inner = env.copy()
        for k, v in list(inner.vars.items()):       # it runs later, when these can hold something else
            if v.nul in ("yes", "maybe") or v.const is not NO or "unset" in v.flags or v.arr in ("none", "maybe"):
                inner.vars[k] = v.but(nul=None, const=NO, lo=None, hi=None, pat=None, arr=None if v.arr in ("none", "maybe") else v.arr, flags=v.flags - {"unset"})
        for v in e.params:
            inner.vars[v.low] = Val(self.bt(v.type))
        rec = self.returns, self.loops
        self.loops = []
        if e.body.k == "Block":
            inner.modes = frozenset({"none"})
            self.block(e.body, inner)
        else:
            self.ev(e.body, inner)
        self.returns, self.loops = rec
        return Val("lambda", nul="no")

    def e_new(self, e, env):
        t = self.bt(e.tname)
        got = frozenset()
        for a in e.args:
            got |= self.ev(a, env).taint
        e.argv = [getattr(a, "now", None) for a in e.args]
        if e.init is not None:
            inits = self.ev(e.init, env)
            got |= inits.taint if getattr(e, "array", False) or e.init.k == "Array" else frozenset()
        if t in self.pr.types:
            p = self.pr.types[t].proc("new")
            if p is not None and p.body is not None:
                for k, a in enumerate(e.args[:len(p.params)]):
                    self.seen(p, k, a.now)
        return Val(t, nul="no", taint=got, arr="ok" if getattr(e, "array", False) else None)

    def e_array(self, e, env):
        got = frozenset()
        for x in e.items:
            got |= self.ev(x, env).taint
        return Val("", taint=got, arr="ok", nul="no", size=(0, len(e.items) - 1))

    def e_tuple(self, e, env):
        return self.rest(e, env)

    def e_query(self, e, env):
        inner = env.copy()
        for n in e.names:
            inner.vars.setdefault(n.lower(), Val())
        t = frozenset()
        for x in e.parts:
            t |= self.ev(x, inner).taint
        return Val("ienumerable", nul="no", taint=t)

    def e_xml(self, e, env):
        return Val("xelement", nul="no")

    def e_un(self, e, env):
        v = self.ev(e.e, env)
        if e.op == "not":
            return Val(v.t or "boolean", const=not v.const if isinstance(v.const, bool) else NO, null=v.null)
        if e.op == "-" and v.lo is not None and v.hi is not None:
            return Val(v.t, const=-v.const if isinstance(v.const, (int, float)) and not isinstance(v.const, bool) else NO, lo=-v.hi, hi=-v.lo, taint=v.taint)
        return v.but(const=NO, lo=None, hi=None)

    def e_bin(self, e, env):
        a = self.ev(e.l, env)
        if e.op in ("andalso", "orelse"):
            inner = self.refine(e.l, env.copy(), e.op == "andalso")
            b = self.ev(e.r, inner if inner is not None else env.copy())
        else:
            b = self.ev(e.r, env)
        return self.binary(e, e.op, a, b)

    def variant(self, e):
        """Is the value kept in a Variant? Then a whole number that gets too large becomes a larger type, and there is no overflow."""
        if self.u.net:
            return False
        if self.u.dialect == "vbs":
            return True
        if e.k == "Bin":
            return self.variant(e.l) or self.variant(e.r)
        if e.k == "Un":
            return self.variant(e.e)
        if e.k == "Name":
            d = self.var_of(e.low)
            return d is not None and d.what != "const" and d.tlow in ("", "variant")
        return e.k == "Call" and getattr(e, "goes", None) is not None and not getattr(e.goes, "ret", None)

    def binary(self, e, op, a, b):
        if op == "&":
            v = self.concat([a, b])
            v.null = False if not (a.null and b.null) else True
            return v
        if op in ("=", "<>", "<", ">", "<=", ">=", "like", "is", "isnot"):
            c = NO
            if a.const is not NO and b.const is not NO and type(a.const) is type(b.const) and op in ("=", "<>") and "grows" not in a.flags:
                c = (a.const == b.const) == (op == "=")
                if isinstance(a.const, str) and a.const.lower() == b.const.lower() and a.const != b.const:
                    c = NO
            elif a.lo is not None and a.hi is not None and b.lo is not None and b.hi is not None and op in ("<", ">", "<=", ">=") and not (a.flags | b.flags) & {"grows"}:
                if op in ("<", "<="):
                    c = True if a.hi < b.lo or op == "<=" and a.hi <= b.lo else False if a.lo > b.hi or op == "<" and a.lo >= b.hi else NO
                else:
                    c = True if a.lo > b.hi or op == ">=" and a.lo >= b.hi else False if a.hi < b.lo or op == ">" and a.hi <= b.lo else NO
            return Val("boolean", const=c, null=a.null or b.null, flags=frozenset({"soft"}) if (a.flags | b.flags) & {"unset"} else frozenset())
        if op in ("and", "or", "xor", "andalso", "orelse", "eqv", "imp"):
            t = "boolean" if a.t == b.t == "boolean" else a.t if a.t in self.ints() else ""
            c = NO
            if isinstance(a.const, bool) and isinstance(b.const, bool) and op in ("and", "or", "andalso", "orelse"):
                c = a.const and b.const if op.startswith("and") else a.const or b.const
            v = Val(t, const=c, null=a.null or b.null, flags=(a.flags | b.flags) & {"soft"})
            if op == "and" and t in self.ints() and b.const is not NO and isinstance(b.const, int) and b.const >= 0:
                v.lo, v.hi = 0, b.const
            return v
        if op == "+" and (a.t == "string" or b.t == "string") and not (a.t in NUMERIC or b.t in NUMERIC):
            v = self.concat([a, b])
            v.null = a.null or b.null
            v.flags = v.flags | {"plus"}
            return v
        # numbers
        ints = self.ints()
        t = ""
        order = ["byte", "integer", "long", "longptr", "longlong", "single", "double", "currency"] if not self.u.net else ["byte", "short", "integer", "uinteger", "long", "ulong", "decimal", "single", "double"]
        ta, tb = (x.t if x.t in order else "integer" if x.t == "boolean" else "" for x in (a, b))
        if op in ("/", "^"):
            t = "double"
        elif ta and tb:
            t = order[max(order.index(ta), order.index(tb))]
        elif "date" in (a.t, b.t):
            t = "date"
        v = Val(t, taint=a.taint | b.taint, null=a.null or b.null)
        if a.lo is not None and a.hi is not None and b.lo is not None and b.hi is not None and op in ("+", "-", "*"):
            f = {"+": lambda x, y: x + y, "-": lambda x, y: x - y, "*": lambda x, y: x * y}[op]
            four = [f(x, y) for x in (a.lo, a.hi) for y in (b.lo, b.hi)]
            v.lo, v.hi = min(four), max(four)
            if a.const is not NO and b.const is not NO and v.lo == v.hi:
                v.const = v.lo
            r = ints.get(t)
            if r and self.record and isinstance(e, N):
                typed = "variant" not in (a.t, b.t) and a.t and b.t
                edge = any(x.hi >= ints[x.t][1] and x.const is NO for x in (a, b) if x.t in ints)      # the end of the type, so nothing is known
                if typed and not edge and not self.variant(e) and (v.lo < r[0] or v.hi > r[1]) and "grows" not in a.flags | b.flags:
                    e.over = (t, v.lo, v.hi, a.const is not NO and b.const is not NO)
            if r and (v.lo < r[0] or v.hi > r[1]):
                v.lo, v.hi, v.const = max(v.lo, r[0]), min(v.hi, r[1]), NO
        elif op == "mod" and b.const is not NO and isinstance(b.const, (int, float)) and b.const:
            v.lo, v.hi = (0 if a.lo is not None and a.lo >= 0 else -abs(b.const) + 1), abs(b.const) - 1
        elif op in ("/", "\\") and b.const is not NO and isinstance(b.const, (int, float)) and not isinstance(b.const, bool) and b.const and a.lo is not None and a.hi is not None:
            x, y = a.lo / b.const, a.hi / b.const
            if op == "\\":
                x, y = int(x), int(y)
            v.lo, v.hi = min(x, y), max(x, y)
        return v

    def convert(self, v, t):
        """The value after it is written to a variable of this type."""
        if not t or t == v.t:
            return v
        ints = self.ints()
        if t in ints or t in FLOATS:
            r = ints.get(t)
            x = Val(t, taint=v.taint, flags=v.flags & {"counter", "checked", "upper", "lower", "not zero", "numeric", "grows"})
            if v.lo is not None and v.hi is not None:
                x.lo, x.hi = v.lo, v.hi
                if r and isinstance(v.lo, float) and not float(v.lo).is_integer() or r and isinstance(v.hi, float) and not float(v.hi).is_integer():
                    x.lo, x.hi = round(v.lo), round(v.hi)
                elif v.const is not NO and isinstance(v.const, (int, float)) and not isinstance(v.const, bool):
                    x.const = v.const
                if r:
                    x.lo, x.hi = max(x.lo, r[0]), min(x.hi, r[1])
                    if x.lo > x.hi:
                        x.lo, x.hi, x.const = *r, NO
            elif isinstance(v.const, bool):
                x.const = NO
            return x
        if t == "string":
            return Val(t, const=v.const if isinstance(v.const, str) else NO, taint=v.taint if not v.number else frozenset(), pat=v.pat, flags=v.flags - {"unset"}, nul=v.nul if v.nul != "yes" or self.u.net else None)
        if t == "boolean":
            return Val(t, const=v.const if isinstance(v.const, bool) else bool(v.const) if isinstance(v.const, (int, float)) else NO)
        if t == "date":
            return Val(t, taint=v.taint)
        return v.but(t=t if t not in ("control", "object", "variant") else v.t or t)


def as_var(p):
    from vbmodel import Var
    typ, dims = p.ret, None
    if typ and typ.endswith(")") and "(of" not in typ.lower():
        typ, dims = typ[:typ.index("(")], []
    return Var(p.name, typ, p.line, dims=dims)


def loop_as_var(n):
    from vbmodel import Var
    return Var(n.var.name, n.vtype, n.line)


assert Proc and show
