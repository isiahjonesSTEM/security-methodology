"""Checks on Visual Basic .NET: the language, the runtime, stored objects, threads, services and web pages."""
import re

from checks_lang import SQLISH, assigns, hit, joined, loops, name_of, top
from look import after, calls, const, handled, inside, kind, nodes, outside, pat, show, statement, stmts, text_of, ups, val, whole
from vbflow import BASE, FILE, NET_, NUMERIC, WEB, base_type

FORMATTERS = {"binaryformatter", "soapformatter", "losformatter", "objectstateformatter", "netdatacontractserializer"}
SAME = {"replace", "trim", "toupper", "tolower", "substring", "insert", "remove", "padleft", "padright", "trimstart", "trimend", "adddays", "addhours", "addminutes", "addseconds", "addmonths", "addyears"}
DISPOSE = {"serialport", "tcpclient", "sqlconnection", "filestream", "streamwriter", "streamreader", "udpclient", "timer0", "httpclient", "oledbconnection", "networkstream"}


def run(r, u, project):
    if not u.net:
        return
    raw = "\n".join(u.lines)
    if u.options.get("strict") == "off":
        hit(r, "DOT-01", next(n for n, s in enumerate(u.lines, 1) if re.match(r"(?i)\s*option\s+strict\s+off", s)), note="in the file")
    if u.page in ("page", "inline"):
        m = re.search(r"(?i)(validaterequest|enableviewstatemac)\s*=\s*\"false\"|\bdebug\s*=\s*\"true\"", raw)
        if m:
            hit(r, "DOT-16", raw[:m.start()].count("\n") + 1, note=m[0], once="page")
    for t in u.types:
        klass(r, u, t, project)
        for p in t.procs:
            if p.body is not None:
                proc(r, u, t, p, project)


def dll(p):
    return next((a for a, _ in p.annos if re.match(r"(?i)(system\s*\.\s*runtime\s*\.\s*interopservices\s*\.\s*)?dllimport\b", a)), None)


def klass(r, u, t, project):
    if t.kind not in ("class", "module", "structure"):
        return
    names = {p.low for p in t.procs}
    lines = "\n".join(u.lines[t.line - 1:t.end])
    form = re.search(r"(?i)\b(form|usercontrol|page|component)\b", " ".join(t.inherits))
    for p in t.procs:
        a = dll(p)
        if a:
            text = [v for v in p.params if base_type(v.type) in ("string", "stringbuilder")]
            if text and not re.search(r"(?i)charset", a):
                hit(r, "DOT-20", p.line, p, f"{p.name} without CharSet")
            elif re.search(r"(?i)getlastwin32error", whole(u)) and not re.search(r"(?i)setlasterror\s*:\s*=\s*true", a):
                hit(r, "DOT-20", p.line, p, f"{p.name} without SetLastError")
            else:
                for v in p.params:
                    k = project.types.get(base_type(v.type))
                    if k is not None and k.kind == "structure" and not any("structlayout" in x.lower() for x, _ in k.annos):
                        hit(r, "DOT-20", p.line, p, f"{k.name} without StructLayout")
    if "equals" in names and any(p.low == "equals" and "overrides" in p.mods for p in t.procs) and "gethashcode" not in names:
        p = t.proc("equals")
        hit(r, "DOT-30", p.line, p)
    new = [p for p in t.procs if p.low == "new" and p.body is not None]
    for p in new:
        for e in nodes(p, "Call"):
            q = t.proc(e.low)
            if e.target is None and q is not None and q.mods & {"overridable", "mustoverride"}:
                hit(r, "DOT-31", e, p, show(e))
    owned = [f for f in t.fields if base_type(f.type) in DISPOSE and "shared" not in f.mods and (f.new or f.init is not None and f.init.k == "New")]
    if owned and t.kind == "class" and not form and "dispose" not in names and not any("idisposable" in x.lower() for x in t.implements):
        hit(r, "DOT-28", owned[0].line, None, f"{owned[0].name} As {owned[0].type}")
    if re.search(r"(?i)\bservicebase\b", " ".join(t.inherits)):
        p = t.proc("onstart")
        if p is not None and p.body is not None:
            slow = [n for n in nodes(p, "Do")] + calls(p, "sleep", "wait", "join")
            if slow:
                hit(r, "DOT-26", slow[0], p, "OnStart must come back at once")
            elif "onstop" not in names:
                hit(r, "DOT-26", p.line, p, "no OnStop")
    threads = re.search(r"(?i)new\s+(system\.threading\.)?thread\(|task\.(run|factory)|parallel\.|backgroundworker|queueuserworkitem", whole(u))
    if threads:
        for f in t.fields:
            if ("shared" in f.mods or t.kind == "module") and re.match(r"(?i)(list|dictionary|queue|hashset|arraylist|hashtable|sortedlist|stack)\b", base_type(f.type)) or t.kind == "class" and re.match(r"(?i)(list|dictionary|queue|hashset)$", base_type(f.type)) and re.search(r"(?i)thread|task\.", lines) and "shared" in f.mods:
                for p in t.procs:
                    if p.body is None:
                        continue
                    for e in calls(p, "add", "remove", "enqueue", "dequeue", "clear", "removeat", "push", "pop"):
                        if name_of(e.target) in (f.low, "me." + f.low) and inside(e, "SyncLock") is None:
                            hit(r, "DOT-23", e, p, show(e), once=("shared", f.low))
    if re.search(r"(?i)\bpage\b|httpapplication|webservice|controller", " ".join(t.inherits)):
        for p in t.procs:
            if p.body is None:
                continue
            for s in nodes(p, "Assign"):
                f = t.field(s.left.low) if s.left.k == "Name" else None
                if f is not None and "shared" in f.mods and "readonly" not in f.mods and re.search(r"(?i)\b(request|session|user|txt\w*|cookies)\b", show(s.right, 200)):
                    hit(r, "DOT-17", s, p, f"{f.name} is the same for all users")


def proc(r, u, t, p, project):
    text = text_of(p)
    dims = {v.low: v for d in nodes(p, "Dim", "Using") for v in d.vars}
    nullable = {v.low for v in list(dims.values()) + p.params + t.fields if v.type and (v.type.endswith("?") or v.type.lower().startswith("nullable("))}
    for b in nodes(p, "Bin"):
        if b.op in ("=", "<>") and b.r.k == "Lit" and b.r.type == "nothing":
            hit(r, "DOT-03", b, p, show(b))
        elif b.op in ("=", "<>") and any(name_of(x) in nullable for x in (b.l, b.r)) and not re.search(r"(?i)hasvalue|getvalueordefault", text):
            hit(r, "DOT-04", b, p, show(b))
    for e in nodes(p, "New"):
        k = base_type(e.tname)
        if k in FORMATTERS:
            hit(r, "DOT-05", e, p, e.tname)
        if k == "javascriptserializer" and e.args:
            hit(r, "DOT-06", e, p, show(e))
        if k == "xmltextreader" and not re.search(r"(?i)dtdprocessing|prohibitdtd", text):
            hit(r, "DOT-07", e, p, show(e))
        if k in ("tcpchannel", "httpchannel", "tcpserverchannel", "httpserverchannel") or k in ("basichttpbinding", "nettcpbinding", "wshttpbinding") and (re.search(r"(?i)securitymode\.none", show(e, 300)) or k == "basichttpbinding" and not re.search(r"(?i)security", text)):
            hit(r, "DOT-18", e, p, show(e))
        if k == "httpclient" and p.low != "new" and not (statement(e).k == "Assign" and t.field(name_of(statement(e).left))):
            hit(r, "DOT-19", e, p)
        if k == "random" and (loops(e) or p.kind == "function" and re.search(r"(?i)return\s+[^\n]*\.next", text)):
            hit(r, "DOT-21", e, p, show(e))
        if k == "securityidentifier" and re.search(r"(?i)worldsid", show(e, 300)):
            hit(r, "DOT-27", e, p)
        if k in ("filesystemaccessrule", "registryaccessrule", "pipeaccessrule", "mutexaccessrule") and e.args and isinstance(const(e.args[0]), str) and const(e.args[0]).lower() == "everyone":
            hit(r, "DOT-27", e, p, show(e))
    for s in nodes(p, "Assign", "Member"):
        x, name = (s.right, s.left.low if s.left.k in ("Field", "Name") else "") if s.k == "Assign" else (s.e, s.low)
        if name == "typenamehandling" and not re.search(r"(?i)\.none$", show(x)):
            hit(r, "DOT-06", s, p, show(x))
        if name == "dtdprocessing" and re.search(r"(?i)\.parse$", show(x)) or name == "xmlresolver" and re.search(r"(?i)new xmlurlresolver", show(x)):
            hit(r, "DOT-07", s, p, show(x))
        if s.k == "Assign" and s.left.k == "Field" and s.left.target is not None and s.left.target.k in ("Call", "Index"):
            c = s.left.target
            v = getattr(c, "arr", None)
            decl = dims.get(getattr(c, "low", "")) or t.field(getattr(c, "low", "")) if c.k == "Call" and c.target is None else None
            m = re.match(r"(?i)list\s*\(\s*of\s+(\w+)", (decl.type or "") if decl is not None else "")
            k = project.types.get(m[1].lower()) if m else None
            if k is not None and k.kind == "structure":
                hit(r, "DOT-14", s, p, show(s.left))
            del v
    for e in nodes(p, "Call"):
        tk = kind(e.target) if e.target is not None else ""
        tn = name_of(e.target) if e.target is not None else ""
        if e.up is not None and e.up.k == "Expr" and e.low in SAME and tk in ("string", "date", "datetime") and e.target is not None and getattr(e.target, "low", "") != "string":
            hit(r, "DOT-09", e, p, show(e))
        if e.low in ("tostring",) and tk in ("single", "double", "decimal", "date", "datetime") and not re.search(r"(?i)culture|invariant", show(e, 300)) and (len(e.args) == 0 or len(e.args) == 1 and re.fullmatch(r"[NFG]\d?", str(const(e.args[0])) or "")):
            w = top(e)
            goal = w.up
            if SQLISH.search(pat(w)) or goal is not None and goal.k == "Call" and goal.low in ("writeline", "write", "appendalltext", "writealltext", "send", "publish"):
                hit(r, "DOT-08", e, p, show(e))
        if e.low == "parse" and tn.rsplit(".", 1)[-1] in ("double", "decimal", "single") and len(e.args) == 1 and outside(e.args[0]) & {FILE, NET_, BASE}:
            hit(r, "DOT-08", e, p, show(e))
        if e.low in ("abort", "suspend", "resume") and (tk == "thread" or re.search(r"(?i)thread", tn)):
            hit(r, "DOT-24", e, p, show(e))
        if e.low in ("extracttofile", "create", "openwrite") and re.search(r"(?i)\.fullname", show(e, 300) + "".join(show(s.right, 300) for a in e.args for s in assigns(p, name_of(a)) if name_of(a)) + "".join(show(v.init, 300) for a in e.args for v in [dims.get(name_of(a))] if v is not None and v.init is not None)) and re.search(r"(?i)zip|archive|entry", text) and not re.search(r"(?i)startswith|getfullpath", text):
            hit(r, "DOT-25", e, p, show(e))
    for n in nodes(p, "Field"):
        if name_of(n.target) == "my.settings" and re.search(r"(?i)passw|pwd|secret|token|apikey|connection", n.name):
            hit(r, "DOT-10", n, p, show(n))
    for n in nodes(p, "Cast"):
        if n.how in ("ctype", "directcast") and outside(n.e, False) & {WEB, FILE, NET_, BASE} and inside(n, "Try") is None and base_type(n.tname) not in NUMERIC | {"string", "object"} and not re.search(r"(?i)typeof", text):
            hit(r, "DOT-15", n, p, show(n))
    far = any(re.search(r"(?i)\.(datareceived|dowork|elapsed)$", h) for h in p.handles) or any(a.k == "AddressOf" and getattr(a.e, "low", "") == p.low for q in t.procs if q.body is not None for n in nodes(q, "New") if re.search(r"(?i)thread|timer", n.tname) for a in n.args)
    if far:
        for n in nodes(p, "Field", "Call"):
            if n.target is not None and n.target.k == "Name":
                k = project.types.get(n.target.low)
                if k is not None and k is not t and re.search(r"(?i)\bform\b", " ".join(k.inherits)) and n.target.low not in dims:
                    hit(r, "DOT-12", n, p, show(n), once=("default", p.low))
    for low, v in dims.items():
        q = v.init
        if q is not None and (q.k == "Query" or q.k == "Call" and q.low in ("where", "select", "orderby", "selectmany")):
            uses = [n for n in nodes(p, "Name") if n.low == low]
            runs = [n for n in uses if n.up is not None and (n.up.k == "ForEach" or n.up.k in ("Field", "Call") and n.up.low in ("count", "first", "firstordefault", "any", "sum", "tolist", "last", "max", "min"))]
            if len(runs) > 1:
                hit(r, "DOT-13", runs[1], p, f"{v.name} runs again here", [v.name])
    for s in nodes(p, "SyncLock"):
        if name_of(s.e) == "me" or s.e.k in ("GetType", "Lit") or re.search(r"(?i)gettype", show(s.e)) or kind(s.e) == "string":
            hit(r, "DOT-22", s, p, show(s.e))
    if p.kind in ("function", "property get") and p.ret and (p.ret.endswith(")") and re.search(r"\(,*\)$", p.ret) or re.match(r"(?i)(list|ienumerable|ilist|icollection|dictionary)\s*\(", p.ret)):
        for s in nodes(p, "Return"):
            if s.value is not None and s.value.k == "Lit" and s.value.type == "nothing":
                hit(r, "DOT-29", s, p)
    for n in nodes(p, "Lambda"):
        for lp in loops(n):
            if lp.k == "For" and any(x.k == "Name" and x.low == name_of(lp.var) for x in n.body.walk()) and any(x.k == "Handler" or x.k == "Call" and x.low in ("add", "run", "startnew", "queueuserworkitem") or x.k == "New" and "thread" in x.tname.lower() for x in ups(n)):
                hit(r, "DOT-32", n, p, show(lp.var))
                break
    if any(re.match(r"(?i)[\w. ]*\b(webmethod|httppost|httpget)\b", a) for a, _ in p.annos):
        change = [e for e in calls(p, "executenonquery", "delete", "writealltext", "write", "start", "kill")] + [x for x in nodes(p, "New", "Call") for a in x.args[:1] if re.match(r"(?i)\s*(insert|update|delete)\b", pat(a))]
        if change and not re.search(r"(?i)isauthenticated|isinrole|session|\buser\b|authori", text + " ".join(a for a, _ in p.annos)):
            hit(r, "DOT-33", p.line, p)


assert after and handled and stmts and val and joined
