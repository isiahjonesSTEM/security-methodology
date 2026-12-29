"""Checks on the language: values, numbers, time, text, arrays, errors, COM objects, files, events and threads."""
import re

from look import after, bare, calls, const, handled, in_part, inside, kind, leaves, link, members, news, nodes, outside, pat, reached, same, silent, statement, stmts, text_of, unknown, ups, val, whole, words
from vbflow import ARGS, BASE, CELL, FILE, FLOATS, HAND, NUMERIC, PARAM, PLAIN, REG, WEB, base_type
from vbmodel import dotted, show

SQLISH = re.compile(r"(?is)\b(select\b.*\bfrom|insert\s+into|update\b.*\bset\b|delete\s+from|exec(ute)?\s+\w|where\b|order\s+by|values\s*\()")
EVENTS = r"click|dblclick|change|load|unload|initialize|terminate|activate|deactivate|open|beforeclose|beforesave|timer|tick|keydown|keypress|keyup|mousedown|mouseup|mousemove|gotfocus|lostfocus|enter|exit|afterupdate|beforeupdate|current|queryunload|resize|paint|dataarrival|oncomm|validate|scroll|selectionchange|calculate|sheetchange|error|connect|connectionrequest"
TYPED = {HAND, ARGS, WEB, REG}
HOST = re.compile(r"(?i)^(vb|xl|wd|ad|mso|ac|pp|ol|db|dao|rtf|cdl|fm|msg)[A-Z]\w+$")
OBJECTS = {"collection", "scripting.dictionary", "adodb.connection", "adodb.recordset", "adodb.command", "scripting.filesystemobject", "textstream", "excel.application", "application", "workbook", "worksheet", "range", "wscript.shell", "dao.database", "dao.recordset", "form", "msxml2.xmlhttp",
           "msxml2.domdocument", "vbscript.regexp", "word.application", "outlook.application"}
TICKS = {"gettickcount", "tickcount", "timegettime", "gettickcount64x"}
MEMBERS = {
    "scripting.filesystemobject": "buildpath copyfile copyfolder createfolder createtextfile deletefile deletefolder driveexists drives fileexists folderexists getabsolutepathname getbasename getdrive getdrivename getextensionname getfile getfileversion getfilename getfolder getparentfoldername getspecialfolder getstandardstream gettempname movefile movefolder opentextfile",
    "scripting.dictionary": "add comparemode count exists item items key keys remove removeall hashval",
    "wscript.shell": "appactivate createshortcut currentdirectory environment exec expandenvironmentstrings logevent popup regdelete regread regwrite run sendkeys specialfolders",
    "textstream": "atendofline atendofstream close column line read readall readline skip skipline write writeblanklines writeline",
    "vbscript.regexp": "execute global ignorecase multiline pattern replace test",
    "adodb.connection": "attributes begintrans cancel close commandtimeout committrans connectionstring connectiontimeout cursorlocation defaultdatabase errors execute isolationlevel mode open openschema properties provider rollbacktrans state version",
    "adodb.recordset": "absolutepage absoluteposition activecommand activeconnection addnew bof bookmark cachesize cancel cancelbatch cancelupdate clone close comparebookmarks cursorlocation cursortype datamember datasource delete editmode eof fields filter find getrows getstring index locktype marshaloptions maxrecords move movefirst movelast movenext moveprevious nextrecordset open pagecount pagesize properties recordcount requery resync save seek sort source state status stayinsync supports update updatebatch collect",
    "adodb.command": "activeconnection cancel commandstream commandtext commandtimeout commandtype createparameter dialect execute name namedparameters parameters prepared properties state",
}
MEMBERS = {k: set(v.split()) for k, v in MEMBERS.items()}
DISPOSE = {"streamreader", "streamwriter", "filestream", "sqlconnection", "sqlcommand", "sqldatareader", "oledbconnection", "odbcconnection", "tcpclient", "udpclient", "webclient", "serialport", "bitmap", "graphics", "pen", "solidbrush", "font", "process", "binaryreader", "binarywriter", "ziparchive", "memorystream0",
           "networkstream", "mailmessage", "smtpclient", "sqldataadapter", "oledbdataadapter", "oledbcommand", "openfiledialog", "savefiledialog"}
RELEASE = {"createpen": "deleteobject", "createsolidbrush": "deleteobject", "createfont": "deleteobject", "createfontindirect": "deleteobject", "createcompatiblebitmap": "deleteobject", "createcompatibledc": "deletedc", "getdc": "releasedc", "getwindowdc": "releasedc", "createfile": "closehandle",
           "openprocess": "closehandle", "createmutex0": "closehandle", "regopenkeyex": "regclosekey", "regcreatekeyex": "regclosekey", "loadlibrary": "freelibrary", "findfirstfile": "findclose", "internetopen": "internetclosehandle", "openclipboard": "closeclipboard", "createtoolhelp32snapshot": "closehandle",
           "openscmanager": "closeservicehandle", "beginpaint": "endpaint"}


def run(r, u, project):
    link(u)
    unit(r, u, project)
    for t in u.types:
        for p in t.procs:
            if p.body is None:
                continue
            for part in (values, numbers, times, texts, arrays, errors, objects, resources, events):
                part(r, u, t, p, project)


def hit(r, rule, n, p=None, note="", names=(), once=None):
    r.hit("VB-" + rule, n if isinstance(n, int) else n.line, p, note, names, once=once)


def is_event(p):
    """Is this started by a person, a control or the program around it?"""
    if p.handles or getattr(p, "implements", None) and False:
        return True
    if len(p.params) == 2 and (p.params[1].type or "").lower().endswith("eventargs"):
        return True
    if p.kind != "sub" or p.owner.kind not in ("form", "document", "class", "module"):
        return False
    return p.owner.kind in ("form", "document") and bool(re.search(rf"_({EVENTS})\w*$", p.low)) or p.low in ("auto_open", "autoexec", "autoopen", "auto_close") or bool(re.match(r"(on)?(click|open|loaded|press|release|lbuttondown|lbuttonup|mouseclick)\w*$", p.low)) and p.owner.unit.dialect == "vbs"


def top(e):
    """The whole joined text that this is a part of."""
    x = e
    for up in ups(e):
        if up.k == "Bin" and up.op in ("&", "+") or up.k == "Interp":
            x = up
            continue
        break
    return x


def name_of(e):
    return dotted(e).lower()


def used(p, low, *kinds):
    return [n for n in nodes(p, "Name", "Call") if n.low == low and (n.k == "Name" or n.target is None)]


def assigns(p, low):
    return [s for s in nodes(p, "Assign") if name_of(s.left) == low]


def compared(p, low):
    """Is this name compared with something anywhere in the procedure?"""
    for b in nodes(p, "Bin"):
        if b.op in ("<", ">", "<=", ">=", "=", "<>") and (name_of(b.l) == low or name_of(b.r) == low):
            return True
    return any(name_of(s.sel) == low for s in nodes(p, "Select"))


def loops(n):
    return [u for u in ups(n) if u.k in ("For", "ForEach", "Do")]


def region(p, label):
    """The statements behind a label up to the end of its block or the next label."""
    b = label.up
    if b is None or b.k != "Block":
        return []
    k = next(i for i, x in enumerate(b.stmts) if x is label)
    out = []
    for s in b.stmts[k + 1:]:
        if s.k == "Label" and getattr(s, "handler", False):
            break
        out.append(s)
    return out


def walk(ss):
    for s in ss:
        yield from s.walk()


def similar(a, b):
    """Do two names differ by one mistake in typing?"""
    if a == b or min(len(a), len(b)) < 4 or abs(len(a) - len(b)) > 1 or re.sub(r"\d", "", a) == re.sub(r"\d", "", b):
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 and len(a) > 4 or len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]]
    if len(a) > len(b):
        a, b = b, a
    return any(b[:i] + b[i + 1:] == a for i in range(len(b))) and not b.endswith("s") and len(b) > 4


def unit(r, u, project):
    has_code = sum(len(stmts(p)) for p in u.procs)
    if not u.net and u.dialect != "basic" and "explicit" not in u.options and has_code >= 4 and getattr(u, "page", "") not in ("browser", "inline"):
        first = next((n for n, s in enumerate(u.lines, 1) if n > u.header and s.strip() and not re.match(r"(?i)\s*(attribute\b|'|rem\b|<|version\b)", s)), 1)
        hit(r, "VAL-01", first)
    for t in u.types if not u.net else ():
        for f in t.fields:
            if "const" in f.mods and f.init is not None and base_type(f.type) in ("long", "longptr", "double") and any(n.k == "Lit" and getattr(n, "text", "")[:2].lower() == "&h" and isinstance(n.value, int) and n.value < 0 and n.type == "Integer" for n in f.init.walk()):
                hit(r, "NUM-08", f.line, None, f"{show(f.init)} in {f.name} begins with a negative number")
    texts = whole(u)
    if re.search(r"(?i)\brnd\b", texts) and not any(re.search(r"(?i)^\s*(.*:\s*)?randomize\b", whole(x), re.M) for x in project.units):
        for p in u.procs:
            for n in nodes(p, "Call", "Name"):
                if n.low == "rnd" and getattr(n, "target", None) is None and not any(v.low == "rnd" for d in nodes(p, "Dim") for v in d.vars):
                    hit(r, "NUM-15", n, p, once="rnd")
    timers = [n for p in u.procs for n in calls(p, "ontime")]
    if timers and not any(re.search(r"(?i)\.OnTime\b.*\bFalse\b", whole(x)) for x in project.units):
        hit(r, "EVT-05", timers[0], timers[0].home)
    mains = [p for p in u.procs if p.low == "main" and p.kind == "sub"]
    if mains and u.dialect in ("vb6", "vbnet") and not any(re.search(r"(?i)previnstance|\bmutex\b|createmutex|singleinstance|getprocessesbyname", whole(x)) for x in project.units) and any(re.search(r"(?i)\bmscomm|serialport|\.commport\b|winsock|\bopen\b.+\bfor\s+(random|output|append)", whole(x)) for x in project.units):
        hit(r, "EVT-11", mains[0].line, mains[0])


# values and Variant
def values(r, u, t, p, project):
    net, vbs = u.net, u.dialect == "vbs"
    known = {v.low for v in p.params} | {v.low for n in nodes(p, "Dim", "Using") for v in n.vars}
    if "explicit" not in u.options and not net:
        fields = known | {f.low for x in u.types if x.kind != "structure" for f in x.fields} | set(project.fields)
        written = {name_of(s.left) for s in nodes(p, "Assign")} | {name_of(n.var) for n in nodes(p, "For", "ForEach")}
        for n in nodes(p, "Name"):
            if n.low in fields or n.low in written or HOST.match(n.name) or project.proc(n.name, t) or n.low in u.controls or n.low == p.low or getattr(val(n), "t", "") or project.types.get(n.low):
                continue
            near = next((x for x in sorted(known | {w for w in written if "." not in w} | {f.low for f in t.fields}) if similar(n.low, x)), None)
            if not near:                            # This.Mapper is there, and somebody wrote Mapper
                member = next((f"{x.name}.{f.name}" for x in u.types if x.kind == "structure" and "private" in x.mods for f in x.fields if f.low == n.low), None)
                near = member and "a member " + member
            if near:
                hit(r, "VAL-02", n, p, f"{n.name}, and there is {near}", [n.name], once=("name", n.low))
    for e in nodes(p, "Field", "Call"):
        x = e.target
        if x is None or x.k in ("Lit",) or not reached(e):
            continue
        v = val(x)
        if net and x.k == "Name" and (x.low in project.types or v is not None and v.t == x.low):
            continue                                # Property Color As Color: this is the type
        if v is None or name_of(x) in ("me", "err", "debug") or getattr(e, "maybe", False) or getattr(x, "maybe", False):
            continue
        if x.k == "WithRef":
            continue
        if v.nul == "yes" and v.t not in NUMERIC and (v.t != "string" or net and e.low not in ("tostring",)) and "new" not in v.flags and x.k in ("Name", "Field") and not (net and v.t == "string" and "unset" not in v.flags and False):
            hit(r, "VAL-03", e, p, f"{show(x)} is Nothing here", [name_of(x)], once=("nothing", name_of(x)))
        elif v.nul == "maybe" and not (net and re.search(r"(?i)^(is)?(nothing|null)or|^isnothing$|^isnull", e.name)) and x.k in ("Call", "Name", "Field") and v.t not in PLAIN and source_of(p, x):
            hit(r, "VAL-04", e, p, show(x), [name_of(x)], once=("maybe", show(x)))
    for w in nodes(p, "With"):
        v = val(w.e)
        if v is not None and v.nul == "maybe" and source_of(p, w.e):
            hit(r, "VAL-04", w, p, show(w.e), once=("maybe", show(w.e)))
    for b in nodes(p, "Bin"):
        if b.op in ("and", "or"):
            both_sides(r, b, p)
        if b.op in ("=", "<>", "<", ">", "<=", ">="):
            for a, c in ((b.l, b.r), (b.r, b.l)):
                if c.k == "Lit" and c.type == "null":
                    hit(r, "VAL-07", b, p, show(b))
                if isinstance(const(c), int) and not isinstance(const(c), bool) and const(c) == 1 and kind(a) == "boolean" and b.op in ("=", "<>"):
                    hit(r, "VAL-15", b, p, show(b))
                if c.k == "Lit" and c.value is True and b.op in ("=", "<>") and (kind(a) in NUMERIC or val(a) is not None and "a tag" in val(a).taint and re.search(r"(?i)holding|register|coil|modbus|plc", show(a))):
                    hit(r, "VAL-15", b, p, show(b))
            if b.l.k == "Bin" and b.l.op in ("=", "<>", "<", ">", "<=", ">=") and not getattr(b.l, "paren", False):
                hit(r, "VAL-18", b, p, show(b))
            tl, tr = kind(b.l), kind(b.r)
            if b.op in ("<", ">", "<=", ">=") and tl == tr == "string":
                cs = [const(b.l), const(b.r)]
                typed = [x for x in (b.l, b.r) if val(x) is not None and ("typed" in val(x).flags or HAND in val(x).taint)]
                if any(isinstance(c, str) and re.fullmatch(r"\s*-?\d+([.,]\d+)?\s*", c) for c in cs) or len(typed) == 2:
                    hit(r, "VAL-12", b, p, show(b))
            if not net and b.op in ("<", ">", "<=", ">=") and any(re.fullmatch(r"(?i)application\.version", show(x)) for x in (b.l, b.r)) and any(isinstance(const(x), (int, float)) for x in (b.l, b.r)):
                hit(r, "VAL-12", b, p, f"{show(b)}: the version is a text with a point, which is another number, or none, with a decimal comma")
            if b.op in ("=", "<>") and b.l.k != "Lit" and b.r.k != "Lit" and all(k in OBJECTS or project.types.get(k) is not None and project.types[k].kind == "class" for k in (tl, tr)) and not (tl == "range" or tr == "range"):
                hit(r, "VAL-23", b, p, show(b))
        if b.op == "+":
            a, c = val(b.l), val(b.r)
            if a is not None and c is not None:
                texts = [x.t == "string" for x in (a, c)]
                typed = "typed" in a.flags and "typed" in c.flags
                other = c if texts[0] else a
                if typed or sum(texts) == 1 and (other.t in NUMERIC or other.null or other.t == "dbfield") and not net or sum(texts) == 1 and other.null:
                    hit(r, "VAL-13", b, p, show(b))
    for n in nodes(p, "Un"):
        if n.op == "not" and (kind(n.e) in NUMERIC and kind(n.e) != "boolean" or n.e.k == "Call" and n.e.low in ("instr", "len", "strcomp", "shellexecute")):
            up = n.up
            if up is not None and (up.k in ("If", "Do") or up.k == "Bin" and up.op in ("and", "or", "andalso", "orelse")) and not (n.e.k == "Bin"):
                hit(r, "VAL-14", n, p, show(n))
        if n.op == "-" and n.e.k == "Bin" and n.e.op == "^" and not getattr(n.e, "paren", False):
            hit(r, "NUM-13", n, p, show(n))
    for b in nodes(p, "Bin"):
        if b.op in ("and", "or") and b.r.k == "Bin" and b.r.op == "=" and not getattr(b.r, "paren", False) and b.r.l.k == "Lit" and b.r.r.k == "Lit" and isinstance(b.r.l.value, int) and not isinstance(b.r.l.value, bool):
            hit(r, "NUM-13", b, p, show(b))
    for s in nodes(p, "Assign"):
        assign_values(r, u, t, p, project, s)
    for e in nodes(p, "Call"):
        if e.target is None and e.low == "ismissing" and e.args and not u.star:
            v = next((v for v in p.params if v.low == name_of(e.args[0])), None)
            if v is not None and v.given and v.tlow != "variant" and not v.varargs:
                hit(r, "VAL-16", e, p, f"{v.name} As {v.type}")
        if e.target is None and e.low in ("isempty", "isnull") and e.args and e.args[0].k == "Name":
            d = next((v for n in nodes(p, "Dim") for v in n.vars if v.low == e.args[0].low), None) or next((v for v in p.params if v.low == e.args[0].low), None) or t.field(e.args[0].low)
            if d is not None and d.given and base_type(d.type) in PLAIN and d.dims is None:
                hit(r, "VAL-24", e, p, f"{d.name} As {d.type}")
        if e.target is None and e.low in ("iif", "choose") and len(e.args) >= 3:
            names = {name_of(n) for n in e.args[0].walk() if n.k in ("Name", "Field")} - {""}
            for part in e.args[1:]:
                bad = [n for n in part.walk() if n.k == "Bin" and n.op in ("/", "\\", "mod") and any(name_of(x) in names for x in n.r.walk())] + [n for n in part.walk() if n.k in ("Field", "Call") and n.target is not None and name_of(n.target) in names and re.search(r"(?i)nothing", show(e.args[0]))]
                if bad:
                    hit(r, "VAL-20", e, p, show(e))
                    break
    if not net:
        for s in nodes(p, "Dim"):
            if len(s.vars) > 1 and s.vars[-1].given and not vbs and any(not v.given for v in s.vars[:-1]):
                hit(r, "VAL-11", s, p, ", ".join(v.name for v in s.vars[:-1] if not v.given) + " is a Variant")
            if loops(s) and not vbs and "const" not in s.mods:
                for v in s.vars:
                    grow = [a for a in nodes(p, "Assign") if name_of(a.left) == v.low and any(name_of(x) == v.low for x in a.right.walk()) and loops(a) and loops(a)[-1] is loops(s)[-1]]
                    first = [a for a in nodes(p, "Assign") if name_of(a.left) == v.low and a not in grow and a.line <= (grow[0].line if grow else 0) and loops(a)]
                    if grow and not first and v.init is None and v.dims is None:
                        hit(r, "VAL-21", s, p, f"{v.name} keeps its value in the next round", [v.name])
        for s in nodes(p, "Expr"):
            e = s.e
            if e.k == "Call" and getattr(e, "spaced", False) and len(e.args) == 1 and e.args[0].k in ("Name", "Field") and not getattr(e, "goes", None) is p:
                v, goes = val(e.args[0]), getattr(e, "goes", None)
                changes = goes is not None and goes.params and not goes.params[0].byval and assigns(goes, goes.params[0].low)
                if v is not None and (v.t in OBJECTS and v.nul != "yes" or changes):
                    hit(r, "VAL-25", e, p, show(e))
        for f in t.fields if p is next((x for x in t.procs if x.body is not None), None) else ():
            same_line = [g for g in t.fields if g.line == f.line]
            if len(same_line) > 1 and same_line[-1].given and f is same_line[0] and any(not g.given for g in same_line[:-1]) and not vbs and "const" not in f.mods:
                hit(r, "VAL-11", f.line, None, ", ".join(g.name for g in same_line[:-1] if not g.given) + " is a Variant")
    if p.kind.startswith("function") and not net:
        sets = assigns(p, p.low) + [s for s in nodes(p, "ReDim") if any(getattr(z.e, "low", "") == p.low for z in s.items)] + [n for n in nodes(p, "File") if any(name_of(a) == p.low for a in getattr(n, "args", ()))] + [n for n in nodes(p, "Assign") if n.left.k == "Call" and n.left.low == p.low]
        sets += [w for w in nodes(p, "With") if name_of(w.e) == p.low]
        if not sets and stmts(p) and not any(x.low == p.low for x in calls(p) for x in x.args if x.k == "Name"):
            if len(stmts(p)) > 1 and p.ret:
                hit(r, "VAL-10", p.line, p, f"{p.name} is never set")
        elif sets and (getattr(p, "unset_end", False) or getattr(p, "unset_exit", False)) and base_type(p.ret) not in PLAIN and base_type(p.ret) not in ("", "variant") and not any(s.k == "Assign" and (s.right.k == "Lit" or source_of(p, s.right)) for s in sets):
            hit(r, "VAL-10", p.line, p, f"{p.name} stays Nothing on one path")
    for s in nodes(p, "Select"):
        v = val(s.sel)
        if v is not None and v.taint - {PARAM, CELL} and len(s.cases) >= 2 and getattr(project.types.get(kind(s.sel)), "kind", "") != "enum" and not any(c.other for c in s.cases):
            hit(r, "VAL-22", s, p, show(s.sel))
    if not net:
        for k, v in enumerate(p.params):
            if v.byval or v.byref or v.dims is not None or v.varargs or base_type(v.type) not in PLAIN | {"", "variant"}:
                continue
            own = [s for s in assigns(p, v.low) if any(name_of(x) == v.low for x in s.right.walk())]
            if own:
                for q in (q for x in project.units for q in x.procs if q.body is not None):
                    for c in calls(q):
                        if getattr(c, "goes", None) is p and len(c.args) > k and c.args[k].k == "Name" and not getattr(c.args[k], "paren", False) and any(n.low == c.args[k].low and n.line > c.line for n in nodes(q, "Name")):
                            hit(r, "VAL-17", own[0], p, f"{v.name} belongs to the caller", [v.name], once=("byref", p.low, v.low))
                            break


def source_of(p, x, deep=0):
    """Does the Nothing of this value come from a call that is known for it?"""
    from vbflow import MAYBE
    if x.k == "Call":
        return x.low in MAYBE
    if x.k == "Cast":
        return x.how == "trycast"
    low = name_of(x)
    found = [s.right for s in assigns(p, low)] + [v.init for d in nodes(p, "Dim") for v in d.vars if v.low == low and v.init is not None]
    return any(f.k == "Call" and f.low in MAYBE or f.k == "Cast" and f.how == "trycast" or f.k == "Name" and deep < 3 and f.low != low and source_of(p, f, deep + 1) for f in found)


def both_sides(r, b, p):
    """If Not x Is Nothing And x.Count > 0"""
    def asked(e, good):
        """Names that are known to be there when e has the answer that lets the other side matter."""
        if e.k == "Un" and e.op == "not":
            return asked(e.e, not good)
        if e.k == "Bin" and e.op in ("is", "isnot") and e.r.k == "Lit" and e.r.type == "nothing":
            return {name_of(e.l)} if (e.op == "isnot") == good else set()
        if e.k == "Call" and e.low in ("isnothing", "isnull") and e.args:
            return {name_of(e.args[0])} if not good else set()
        if e.k == "Bin" and e.op in ("and", "or"):
            return asked(e.l, good) | asked(e.r, good)
        if e.k == "Bin" and e.op in ("<=", "<") and e.r.k == "Call" and e.r.low == "ubound":
            return {"#" + name_of(e.l)} if good else set()
        return set()
    names = asked(b.l, b.op == "and") - {"", "#"}
    if not names:
        return
    for n in b.r.walk():
        if n.k in ("Field", "Call") and n.target is not None and name_of(n.target) in names:
            hit(r, "VAL-05", b, p, show(b))
            return
        if n.k == "Call" and n.args and any("#" + name_of(a) in names for a in n.args) and n.low not in ("ubound", "lbound"):
            hit(r, "VAL-05", b, p, show(b))
            return


def old_office(u):
    return u.dialect == "vba"


def assign_values(r, u, t, p, project, s):
    e, v, into = s.right, val(s.right), getattr(s.left, "into", "")
    if v is None or not reached(s):
        return
    if not u.net and not u.star:
        made = e.k == "New" or e.k == "Call" and e.low in ("createobject", "getobject") and e.target is None or e.k == "Lit" and e.type == "nothing"
        obj = v.t in OBJECTS and v.nul == "no" and into and into not in PLAIN and into != "variant"
        if s.op == "=" and not s.set and (made or obj):
            hit(r, "VAL-08", s, p, show(s.left))
        if s.set and not (e.k == "Call" and e.low in ("getobject", "createobject")) and (e.k == "Lit" and e.type != "nothing" or v.t in PLAIN and v.t != "" and (v.t in NUMERIC or v.t in ("string", "boolean")) and e.k in ("Call", "Bin") and not getattr(e, "goes", None) and v.nul != "maybe" and "typed" not in v.flags):
            hit(r, "VAL-09", s, p, show(e))
    if s.op == "=" and not s.set and into in PLAIN and v.null and e.k != "Lit":
        hit(r, "VAL-06", s, p, show(e))
    if s.op == "=" and not s.set and into in PLAIN and old_office(u) and e.k == "Field" and e.low in ("color", "colorindex", "bold", "italic", "underline", "size", "name", "numberformat", "horizontalalignment", "wraptext", "mergecells", "rowheight", "columnwidth", "locked", "hasformula") and re.search(r"(?i)\bselection\b|usedrange|currentregion|:[A-Z$]+\d*\"|\.(rows|columns|entirerow|entirecolumn)\b", show(e, 300)) and not re.search(r"(?i)rows\(|columns\(", show(e, 300)):
        hit(r, "VAL-06", s, p, f"{show(e)} is Null when the cells differ")
    if s.op == "=" and not s.set and into == "date" and v.t == "string" and e.k != "Lit":
        hit(r, "VAL-19", s, p, show(e))
    if e.k == "Bin" and e.op == "=" and s.op == "=" and not s.set and not getattr(e, "paren", False) and (into in NUMERIC or into == "string" or kind(e.l) in NUMERIC and kind(e.r) in NUMERIC and into not in ("boolean",) and not into and const(e.r) is not None and const(e.r) == 0 and name_of(e.l)):
        hit(r, "VAL-18", s, p, show(e))


# numbers
def numbers(r, u, t, p, project):
    old = not u.net
    for b in nodes(p, "Bin"):
        over = getattr(b, "over", None)
        if over and not (isinstance(getattr(b.up, "over", None), tuple)):
            hit(r, "NUM-01", b, p, f"{show(b)} is calculated as {over[0].capitalize()} and can reach {over[2]:g}" if over[2] > 0 else f"{show(b)} is calculated as {over[0].capitalize()}")
        if b.op in ("/", "\\", "mod"):
            v = val(b.r)
            if v is not None and b.r.k != "Lit" and "not zero" not in v.flags and not (v.lo is not None and v.lo > 0) and not (v.hi is not None and v.hi < 0):
                rate = v.taint - {PARAM, CELL} or v.const == 0 and "unset" not in v.flags and v.const is not False or v.lo is not None and v.hi is not None and v.lo <= 0 <= v.hi and "counter" not in v.flags and not v.const == 0 or b.r.k in ("Call", "Field") and b.r.low in ("count", "recordcount", "length", "listcount", "len")
                if rate and not guarded_zero(b, p):
                    hit(r, "NUM-03", b, p, show(b))
            if (b.op == "\\" or b.op == "mod" and old) and any(kind(x) in ("single", "double", "currency", "decimal") or isinstance(const(x), float) and not float(const(x)).is_integer() for x in (b.l, b.r)):
                hit(r, "NUM-07", b, p, show(b))
        if b.op in ("=", "<>") and any(kind(x) in ("single", "double") for x in (b.l, b.r)):
            cs = [const(x) for x in (b.l, b.r)]
            if not any(isinstance(c, (int, str, bool)) or isinstance(c, float) and float(c).is_integer() and c in (0.0, -1.0) for c in cs) and not any("Err" in show(x) for x in (b.l, b.r)):
                hit(r, "NUM-05", b, p, show(b))
        if b.op in ("+", "-", "*") and {kind(b.l), kind(b.r)} & {"currency"} and {kind(b.l), kind(b.r)} & {"single", "double"} and not any(x.k == "Lit" for x in (b.l, b.r)):
            hit(r, "NUM-14", b, p, show(b))
        for x in (b.l, b.r):
            if old and x.k == "Lit" and getattr(x, "text", "")[:2].lower() == "&h" and isinstance(x.value, int) and x.value < 0 and x.type == "Integer" and b.op in ("and", "or", "=", "<>", "+", "-", "<", ">", "xor") and kind(b.r if x is b.l else b.l) != "integer":
                hit(r, "NUM-08", b, p, show(b))
    for s in nodes(p, "Assign"):
        e, v, into = s.right, val(s.right), getattr(s.left, "into", "")
        if v is None:
            continue
        if old and e.k == "Lit" and getattr(e, "text", "")[:2].lower() == "&h" and isinstance(e.value, int) and e.value < 0 and e.type == "Integer" and into in ("long", "longptr", "double"):
            hit(r, "NUM-08", s, p, f"{e.text} is {e.value}")
        lims = {"integer": (-32768, 32767), "byte": (0, 255)} if old else {"byte": (0, 255), "short": (-32768, 32767)}
        if into in lims and v.const is not None and isinstance(const(e), int) and not isinstance(const(e), bool) and not lims[into][0] <= const(e) <= lims[into][1]:
            hit(r, "NUM-01", s, p, f"{const(e)} does not fit into {into.capitalize()}")
        if old and into == "integer":
            big = [n for n in e.walk() if n.k in ("Call", "Field", "Name") and (n.low in ("filelen", "lof", "gettickcount", "timegettime", "recordcount", "timer") or n.low in ("row", "count") and (val(n) is not None and "rows" in val(n).flags or re.search(r"(?i)\b(rows|cells|range|usedrange)\b", show(n))))]
            if big and not (e.k == "Bin" and e.op in ("mod",)):
                hit(r, "NUM-02", s, p, show(e))
            step = e.k == "Bin" and e.op == "+" and name_of(e.l) == name_of(s.left) and const(e.r) == 1
            if step and any(lp.k == "Do" and lp.cond is not None and re.search(r"(?i)\beof\b|atendofstream|movenext", show(lp.cond)) for lp in loops(s)):
                hit(r, "NUM-02", s, p, f"{show(s.left)} counts every record")
        if not old and into in ("integer", "short") and s.op in ("=", "+=") and any(n.k in ("Call", "Field") and (n.low in ("filelen", "getfilesize") or n.low == "length" and re.search(r"(?i)fileinfo|(^|\.)(fi|file|finfo|fileinfo)$", kind(n.target) + " " + show(n.target, 200))) for n in e.walk()):
            hit(r, "NUM-02", s, p, f"{show(e)} in 32 bit; it ends at 2 GB")
        if into in ({"byte", "integer", "long"} if old else {"byte", "integer", "long", "short"}) and e.k == "Bin" and e.op == "/" and const(e) is None and not any(x.k == "If" and re.search(rf"(?i){re.escape(show(e.l))}\s+mod\s+{re.escape(show(e.r))}\)?\s*=\s*0", show(x.cond, 300)) for x in ups(s)):
            hit(r, "NUM-16", s, p, show(e))
        elif into in NUMERIC and not s.set and not (e.k == "Bin" and e.op in ("-", "*", "/", "\\", "mod", "^")) and not (e.k == "Call" and e.target is not None and not getattr(e, "goes", None) and e.args and any(outside(a) for a in e.args) and not outside(e.target) and e.low not in ("item", "getvalue", "getstring", "getsetting", "substring", "trim", "replace", "readline", "fields", "inputbox")) and outside(e) - {CELL, BASE} and v.t in ("string", "") and "numeric" not in v.flags and not handled(s) and e.k != "Lit" and not asked_number(p, e) and not (old and v.flags & {"env"}):
            hit(r, "NUM-09", s, p, show(e))
        if into == "byte" and not small_part(e) and not const(e) and v.t in NUMERIC - {"byte"} and (v.lo is None or v.hi is None) and not v.flags & {"upper", "checked"} and not re.search(r"(?i)\bmod\b|\band\b|asc", show(e)) and not handled(s):
            hit(r, "NUM-12", s, p, show(e))
    for e in nodes(p, "Call"):
        a = e.args[0] if e.args else None
        if a is None:
            continue
        v = val(a)
        plain = e.target is None or name_of(e.target) in ("convert", "vba", "math", "conversion")
        if plain and e.low in ("round", "cint", "clng") and v is not None and not (len(e.args) > 1 and re.search(r"(?i)awayfromzero", show(e))) and "worksheetfunction" not in name_of(e.target):
            half = a.k == "Bin" and a.op == "+" and const(a.r) in (0.5, 0.49)
            if (e.low == "round" and (v.t in ("single", "double", "currency", "decimal")) or a.k == "Bin" and a.op == "/" or a.k == "Bin" and a.op == "*" and any(isinstance(const(x), float) for x in (a.l, a.r))) and not half and const(a) is None:
                hit(r, "NUM-04", e, p, show(e))
        number = plain and e.low in ("cint", "clng", "cdbl", "csng", "ccur", "cdec", "cbyte", "cshort", "culng", "cuint", "toint32", "todouble", "toint16", "todecimal", "toint64", "tobyte", "clngptr") or e.low == "parse" and name_of(e.target).rsplit(".", 1)[-1] in ("integer", "double", "long", "single", "decimal", "short", "byte", "int32", "int16")
        if number and v is not None and outside(a) - {CELL} and v.t in ("string", "", "dbfield") and "numeric" not in v.flags and not handled(e) and not silent(e) and not asked_number(p, a) and not v.flags & {"tried"} and BASE not in v.taint:
            hit(r, "NUM-09", e, p, show(e))
        if number and e.low in ("cbyte", "tobyte") and v is not None and v.t in NUMERIC - {"byte"} and (v.lo is None or v.hi is None or v.hi > 255) and not v.flags & {"upper", "checked"} and not re.search(r"(?i)\bmod\b|\band\b|asc", show(a)) and not handled(e):
            hit(r, "NUM-12", e, p, show(e))
        if e.low == "val" and plain and v is not None and outside(a) and v.t not in NUMERIC:
            hit(r, "NUM-10", e, p, show(e))
        if e.low == "isnumeric" and v is not None and outside(a) - {CELL, BASE}:
            low = name_of(a)
            text = text_of(p)
            names = {low} | {name_of(s.left) for s in nodes(p, "Assign") if any(name_of(x) == low and low for x in s.right.walk())} - {""}
            if not any(compared_order(p, n) for n in names) and low and re.search(r"(?i)\b(cint|clng|cdbl|csng|val)\b", text):
                hit(r, "NUM-11", e, p, show(e))
    for f in nodes(p, "For"):
        a, b, c = const(f.start), const(f.stop), const(f.step) if f.step is not None else 1
        if any(isinstance(x, float) and not float(x).is_integer() for x in (a, c)):
            hit(r, "NUM-06", f, p, f"step {c}")
        typ = f.v.t if hasattr(f, "v") else ""
        top_ = {"byte": 255, "integer": 32767 if old else 2 ** 31 - 1}.get(typ)
        if top_ and isinstance(b, int) and (c or 1) > 0 and b >= top_:
            hit(r, "NUM-18", f, p, f"{show(f.var)} is {typ.capitalize()}")
        if old and typ == "integer" and any(n.k in ("Call", "Field") and (n.low in ("recordcount", "filelen", "lof") or n.low in ("row", "count") and re.search(r"(?i)\b(rows|cells|range|usedrange|end)\b", show(n))) for n in f.stop.walk()):
            hit(r, "NUM-02", f, p, f"{show(f.var)} counts rows")
        low = name_of(f.var)
        exits = any(n.k == "Exit" and n.what == "for" and loops(n) and loops(n)[0] is f for n in f.body.walk())
        if low and exits:
            for s in after(p, f):
                if s.k in ("For", "ForEach") and name_of(s.var) == low or s.k == "Assign" and name_of(s.left) == low:
                    break
                if s.k in ("Label", "OnError"):
                    break
                if s.k == "If" and any(name_of(n) == low for n in s.cond.walk()):
                    break
                own = [x for x in s.walk() if x.k in ("For", "ForEach") and name_of(x.var) == low]      # another loop with this variable
                got = [n for n in s.walk() if n.k == "Name" and n.low == low and not any(x is n.up or x in ups(n) for x in own)]
                if got:
                    hit(r, "NUM-17", got[0], p, f"{f.var.name} after the loop", [f.var.name])
                if got or own:
                    break


def small_part(e):
    """A Byte divided by a whole number, or 255 and less: this fits into a Byte."""
    if e.k != "Bin" or e.op not in ("\\", "/", ">>"):
        return False
    a = const(e.l)
    return kind(e.l) == "byte" and (isinstance(const(e.r), int) and const(e.r) >= 1 or e.op == ">>") or isinstance(a, int) and 0 <= a <= 255 and e.r.k == "Bin" and e.r.op == "^"


def one_way(pattern):
    """Is there only one way to read each repeat, because every round begins with a sign that the rest of it cannot be?"""
    for m in re.finditer(r"\((?:\?:)?([^()]*[+*][^()]*)\)[+*]", pattern):
        w = re.match(r"(\\[^\w\s]|[,;:/_@#=&-])(?![+*?{])", m[1])
        rest = m[1][w.end():] if w else ""
        if not w or re.search(r"(?<!\\)\.|\[\^|\\[SWD]", rest) or w[1][-1] in re.sub(r"\\[wds]", "", rest):
            return False
    return True


def year_first(e):
    """A date put together with four digits of the year in front is read the same everywhere."""
    x = joined(e)[0] if e.k == "Bin" else e
    return e.k == "Bin" and x.k == "Call" and (x.low in ("left", "mid", "right") and const(x.args[-1]) == 4 or x.low == "year")


def asked_number(p, e):
    s = re.escape(show(e))
    return bool(re.search(rf"(?i)\b(isnumeric|tryparse|isdate)\s*\(\s*{s}", text_of(p)))


def compared_order(p, low):
    return any(b.op in ("<", ">", "<=", ">=") and any(name_of(x) == low for y in (b.l, b.r) for x in y.walk()) for b in nodes(p, "Bin")) or any(n.k == "Range" for s in nodes(p, "Select") if name_of(s.sel) == low for c in s.cases for n in c.tests)


def guarded_zero(b, p):
    """Is the divisor asked about in a way that the values do not show?"""
    low = show(b.r).lower()
    for u in ups(b):
        if u.k == "For" and re.search(rf"(^|\W){re.escape(low)}(\W|$)", show(u.stop, 300).lower()) and const(u.start) in (0, 1):
            return True                             # the loop does not run when this is 0
        if u.k == "If":
            c = show(u.cond, 300).lower()
            if low and low in c:
                return True
    return False


# time
def times(r, u, t, p, project):
    old = not u.net
    for lp in nodes(p, "Do"):
        c = show(lp.cond, 300).lower() if lp.cond is not None else ""
        body = [n for n in lp.body.walk() if n.k == "Call"]
        if re.search(r"\btimer\b(?!\.)", c) and not re.search(r"86400|24\s*\*|timer\s*(<|>=)\s*\w*(start|begin|t0)\w*\s*(or|and)", c + text_of(p).lower()):
            hit(r, "TIM-01", lp, p, show(lp.cond))
        else:
            inner = [n for n in lp.body.walk() if n.k == "If" and re.search(r"(?i)\btimer\b\s*(>|-)", show(n.cond)) and leaves(n.then)]
            if inner and "86400" not in text_of(p):
                hit(r, "TIM-01", inner[0], p, show(inner[0].cond))
        idle = {n.low for n in body}
        if lp.cond is not None and not idle - {"timer", "now"} and re.search(r"\btimer\b|\bnow\b|busy|readystate|gettickcount|tickcount|\.state\b", c) and not any(n.k in ("Assign",) for n in lp.body.walk()):
            hit(r, "TIM-04", lp, p, show(lp.cond))
    for e in nodes(p, "Call"):
        a = e.args[0] if e.args else None
        v = val(a) if a is not None else None
        if e.target is None and e.low in ("cdate", "datevalue", "cvdate") and v is not None and (outside(a) - {CELL, BASE} or isinstance(const(a), str) and re.fullmatch(r"(0?[1-9]|1[0-2])[/.-](0?[1-9]|1[0-2])[/.-]\d{2,4}", const(a))) and not year_first(a):
            hit(r, "TIM-02", e, p, show(e))
        if u.net and e.low == "parse" and name_of(e.target).rsplit(".", 1)[-1] in ("date", "datetime") and len(e.args) == 1:
            hit(r, "TIM-02", e, p, show(e))
        form = const(e.args[1]) if e.target is None and e.low == "format" and len(e.args) > 1 else const(e.args[-1]) if e.low == "tostring" and e.args and kind(e.target) == "date" else None
        if isinstance(form, str):
            if old and re.search(r"(?i)(?<![hm])(?<!h:)(?<!h)m{1,2}:s", form) and not re.search(r"(?i)h", form) or re.search(r"(?i)y{2,4}[-/. ]?n{1,2}", form) and old or not old and (re.search(r"yy(yy)?[-/. ]?mm|dd[-/. ]?mm[-/. ]?yy", form) or re.search(r"HH:MM", form)) or not old and re.search(r"hh:mm", form) and "tt" not in form:
                hit(r, "TIM-06", e, p, form)
            if re.search(r"(?i)(?<!y)y{2}(?!y)", form):
                hit(r, "TIM-09", e, p, form)
        if e.low == "datediff" and len(e.args) >= 3:
            what = str(const(a) or "").lower() or name_of(a).rsplit(".", 1)[-1]
            clock = any(val(x) is not None and "clock" in val(x).flags for x in e.args[1:])
            if what in ("yyyy", "m", "h", "q", "ww", "year", "month", "hour"):
                hit(r, "TIM-07", e, p, show(e))
            elif what in ("s", "n", "second", "minute") and clock:
                hit(r, "TIM-08", e, p, show(e))
        if e.low == "sleep" and v is not None and (is_event(p) or t.kind in ("form", "document")) and (const(a) is None or isinstance(const(a), (int, float)) and const(a) >= 500):
            hit(r, "TIM-11", e, p, show(e))
        if e.low == "wait" and name_of(e.target) == "application":
            hit(r, "TIM-11", e, p, show(e))
        if e.low == "dateserial" and isinstance(const(a), int) and 0 <= const(a) < 100:
            hit(r, "TIM-09", e, p, show(e))
    for b in nodes(p, "Bin"):
        if b.op == "&" or b.op == "+" and kind(b) == "string":
            whole_ = top(b)
            if whole_ is not b:
                continue
            text = pat(b)
            parts = joined(b)
            dates = [x for x in parts if kind(x) == "date" and getattr(x, "suffix", None) != "String"]        # Date$ is the same everywhere
            if dates and (SQLISH.search(text) or "#" in text or file_name(b)) and not re.search(r"(?i)debug", show(getattr(b.up, "target", None))):
                hit(r, "TIM-03", b, p, show(dates[0]))
        if b.op in ("<", ">", "<=", ">=") and any(x.k in ("Call", "Name", "Field") and x.low in TICKS and not (x.k == "Name" and (t.field(x.low) is not None or any(v.low == x.low for d in nodes(p, "Dim") for v in d.vars))) for x in (b.l, b.r)):
            hit(r, "TIM-10", b, p, show(b))
        if b.op == "-" and any(val(x) is not None and "clock" in val(x).flags and x.k in ("Name", "Call", "Field") and x.low in ("now", "time") for x in (b.l, b.r)) and not isinstance(const(b.r), (int, float)) and all(kind(x) in ("date", "", "variant") for x in (b.l, b.r)):
            hit(r, "TIM-08", b, p, show(b))
    for s in stmts(p):
        if s.k in ("Assign", "Expr", "File"):
            here = s.right if s.k == "Assign" else s
            names = [n.low for n in here.walk() if n.k in ("Name", "Call") and n.low in ("now", "date", "time") and (n.k == "Name" or n.target is None and not n.args)]
            if "date" in names and "time" in names or names.count("now") > 1:
                hit(r, "TIM-05", s, p)


def joined(e):
    """The parts of a joined text."""
    if e.k == "Bin" and e.op in ("&", "+"):
        return joined(e.l) + joined(e.r)
    if e.k == "Interp":
        return [x for x in e.parts if x.k != "Lit"]
    return [e]


def file_name(b):
    up = b.up
    if up is None:
        return False
    if up.k == "File" and getattr(up, "path", None) is b:
        return True
    if up.k == "Call" and up.low in ("saveas", "opentextfile", "createtextfile", "filecopy", "savecopyas", "copyfile", "name", "exportasfixedformat"):
        return True
    return up.k == "Assign" and bool(re.search(r"(?i)(file|path|datei|fname)", name_of(up.left)))


def from_list(a):
    """The text of a list or drop-down field, which offers the texts itself."""
    return a.k in ("Field", "Call") and a.target is not None and bool(re.search(r"(?i)(^|\.)(cb|cbo|cbox|cmb|cmbx|combo|combobox|lst|list|listbox|dd|ddl)(_|[A-Z0-9]|$)", show(a.target)) or re.search(r"(?i)(combo|list)(box)?$", name_of(a.target)))


# text
def texts(r, u, t, p, project):
    text = text_of(p)
    writes = {"writeline", "write", "print", "appendalltext", "writealltext"}
    for b in nodes(p, "Bin", "Interp"):
        if b.k == "Interp" or b.op in ("&", "+"):
            if top(b) is not b:
                continue
            nums = [x for x in joined(b) if kind(x) in FLOATS and x.k != "Lit" and const(x) is None]
            goes = b.up is not None and name_of(getattr(b.up, "target", None)) != "debug" and (b.up.k == "File" and b.up.name in ("print",) or b.up.k == "Call" and b.up.low in writes)
            if nums and (SQLISH.search(pat(b)) or goes and re.search(r"[,;]\s*\0|\0\s*[,;]", pat(b))) and not re.search(r"(?i)\bstr\$?\(|format|invariant|replace", show(b, 400)):
                hit(r, "TXT-01", b, p, show(nums[0]))
        if b.k == "Bin" and b.op == "like" and unknown(b.r) and val(b.r) is not None and (outside(b.r) or any(outside(x) for x in joined(b.r))):
            hit(r, "TXT-03", b, p, show(b.r))
        if b.k == "Bin" and b.op in ("=", "<>") and u.options.get("compare") != "text":
            for a, c in ((b.l, b.r), (b.r, b.l)):
                k = const(c)
                if isinstance(k, str) and re.search(r"[A-Za-z]{2}", k) and not from_list(a) and outside(a) & TYPED and kind(a) in ("string", "") and not re.search(r"(?i)\b(ucase|lcase|toupper|tolower)", show(a) + src_of(p, a)) and not re.search(r"(?i)pass|pwd|pin\b", show(b)):
                    hit(r, "TXT-02", b, p, show(b))
    for s in nodes(p, "Select"):
        if not from_list(s.sel) and outside(s.sel) & TYPED and kind(s.sel) in ("string", "") and u.options.get("compare") != "text" and not re.search(r"(?i)\b(ucase|lcase|toupper|tolower)", show(s.sel) + src_of(p, s.sel)) and any(isinstance(const(x), str) and re.search(r"[A-Za-z]{2}", const(x)) for c in s.cases for x in c.tests if x.k not in ("Is", "Range")):
            hit(r, "TXT-02", s, p, show(s.sel))
    for e in nodes(p, "Call"):
        if e.target is None and e.low in ("left", "mid", "right") or e.low == "substring" and e.target is not None:
            for a in e.args[1 if e.low != "substring" else 0:]:
                if a.k == "Bin" and a.op == "-" and val(a.l) is not None:
                    v = val(a.l)
                    if v.lo == 0 and v.t in NUMERIC and not v.flags & {"not zero", "lower"} and (a.l.k == "Call" and a.l.low in ("instr", "instrrev", "indexof") or a.l.k == "Name" and any(s.right.k == "Call" and s.right.low in ("instr", "instrrev") for s in assigns(p, a.l.low))):
                        hit(r, "TXT-04", e, p, show(e))
                if a.k == "Call" and a.low == "indexof":
                    hit(r, "TXT-04", e, p, show(e))
        if e.target is None and e.low == "chr" and e.args and isinstance(const(e.args[0]), int) and 127 < const(e.args[0]) < 256:
            hit(r, "TXT-05", e, p, show(e))
        if e.low == "asc" and e.args and outside(e.args[0]) and e.target is None:
            hit(r, "TXT-05", e, p, show(e))
        if e.low == "split" and e.target is None and len(e.args) > 1 and const(e.args[1]) in (",", ";") and val(e.args[0]) is not None and FILE in val(e.args[0]).taint and '""""' not in text:
            hit(r, "TXT-07", e, p, show(e))
        if e.low == "split" and len(e.args) == 1 and e.target is not None and u.net and val(e.target) is not None and FILE in val(e.target).taint:
            hit(r, "TXT-07", e, p, show(e))
        for x in [e.args[-1]] if e.low in ("ismatch", "match", "matches", "replace") and "regex" in name_of(e.target) and e.args else []:
            pass
    for n in nodes(p, "Field", "Call"):
        if n.target is not None and name_of(n.target).rsplit(".", 1)[-1] == "encoding" and n.low in ("default", "ascii"):
            hit(r, "TXT-05", n, p, show(n))
    pats = [(s, const(s.right)) for s in nodes(p, "Assign") if s.left.k == "Field" and s.left.low == "pattern"] + [(n, const(n.args[0])) for n, k in news(p, "regex", "regularexpressions.regex") if n.k == "New" and n.args] + [(e, const(a)) for e in calls(p, "ismatch", "match", "matches") if "regex" in name_of(e.target) for a in e.args[1:2]]
    for n, k in pats:
        if isinstance(k, str) and re.search(r"\((?:\?:)?[^()]*[+*][^()]*\)[+*]|\((?:\?:)?(\w)\|\1\)[+*]", k) and not one_way(k) and not re.search(r"(?i)matchtimeout|TimeSpan", show(n, 300)):
            hit(r, "TXT-09", n, p, k)
    for s in nodes(p, "Assign"):
        low = name_of(s.left)
        e = s.right
        if low and (s.op in ("&=",) or s.op == "=" and e.k == "Bin" and e.op in ("&", "+") and name_of(joined(e)[0]) == low and kind(s.right) == "string"):
            lp = loops(s)
            if lp and any(big_loop(x) for x in lp) and low in {v.low for d in nodes(p, "Dim") for v in d.vars} | {p.low} and not resets(lp[0], low):
                hit(r, "TXT-08", s, p, show(s.left), [low], once=("grow", p.low, low))
    fixed = {v.low: v for d in nodes(p, "Dim") for v in d.vars if v.fixed}
    for low, v in fixed.items():
        for b in nodes(p, "Bin"):
            if b.op in ("=", "&", "<>") and any(x.k == "Name" and x.low == low for x in (b.l, b.r)):
                hit(r, "TXT-06", b, p, f"{v.name} always has {v.fixed} letters", [v.name], once=("fixed", p.low, low))
    for s in nodes(p, "Assign"):
        e = s.right
        if e.k == "Call" and e.target is None and e.low in ("space", "string") and e.args:
            low = name_of(s.left)
            given = [c for c in calls(p) if getattr(c, "declare", None) is not None and any(name_of(a.e if a.k == "How" else a) == low for a in c.args)]
            if given and low:
                for n in nodes(p, "Name"):
                    up = n.up
                    if n.low != low or n.line <= given[0].line or up is None:
                        continue
                    if up.k == "Call" and up.low in ("left", "mid", "instr", "trim", "rtrim", "len", "replace", "split", "strconv", "right", "trimnull", "stripnulls") or up.k == "Assign" and up.left is n or up.k == "How" or up.k == "Call" and getattr(up, "declare", None) is not None:
                        break
                    hit(r, "TXT-06", n, p, f"{n.name} still has the end sign and the rest", [n.name], once=("buffer", p.low, low))
                    break


def src_of(p, e):
    """The code that filled this variable, as a text."""
    low = name_of(e)
    return " ".join([show(s.right) for s in assigns(p, low)] + [show(v.init) for d in nodes(p, "Dim") for v in d.vars if v.low == low and v.init is not None]) if low else ""


def big_loop(lp):
    if lp.k == "Do":
        return lp.cond is not None and bool(re.search(r"(?i)\beof\b|atendofstream|\.read\b|peek|movenext", show(lp.cond)))
    if lp.k == "For":
        c = const(lp.stop)
        return c is None and bool(re.search(r"(?i)rows|row\b|count|ubound|last|length", show(lp.stop))) or isinstance(c, (int, float)) and c > 1000
    return lp.k == "ForEach" and bool(re.search(r"(?i)rows|cells|records|lines|range", show(lp.coll)))


def resets(lp, low):
    return any(s.k == "Assign" and name_of(s.left) == low and not any(name_of(x) == low for x in s.right.walk()) for s in lp.body.walk())


def made_for(p, e):
    """Dim a(n - 1) and For i = 0 To n - 1: the loop and the array have the same end."""
    i = name_of(e.args[0])
    ends = [show(d[1]) for x in nodes(p, "Dim") for v in x.vars if v.low == e.low for d in v.dims or []] + [show(a) for s in nodes(p, "ReDim") for z in s.items if name_of(z.e) == e.low for a in getattr(z.e, "args", ())]
    ends = [re.sub(r"^.* to ", "", x.lower()) for x in ends]
    return bool(i) and any(f.k == "For" and name_of(f.var) == i and (show(f.stop).lower() in ends or any(re.search(rf"(?i)\b{re.escape(e.name)}\b", show(x.right, 200)) and name_of(x.left) and name_of(x.left) in show(f.stop).lower() for x in nodes(p, "Assign") if x.right.k in ("Call", "Field", "Bin")) or any(v.init is not None and re.search(rf"(?i)\b{re.escape(e.name)}\b", show(v.init, 200)) and re.search(rf"\b{re.escape(v.low)}\b", show(f.stop).lower()) for x in nodes(p, "Dim") for v in x.vars)) for f in ups(e))


def asked_empty(p, low):
    """(Not a) = -1 and (Not Not a) ask whether an array has a size."""
    return bool(re.search(rf"(?i)\(\s*not\s+(not\s+)?{re.escape(low)}\s*\)", text_of(p)))


def filled_elsewhere(e, t, project):
    """A field that others can fill: some other code writes x.Data = ..."""
    f = t.field(e.low)
    return f is not None and "private" not in f.mods and any(re.search(rf"(?im)\.{re.escape(f.name)}\s*=", whole(x)) for x in project.units)


# arrays and collections
def arrays(r, u, t, p, project):
    old = not u.net
    text = text_of(p)
    for e in nodes(p, "Call"):
        a = getattr(e, "arr", None)
        if a is not None and a.arr is not None and e.args and e.target is None:
            if a.arr == "none" and reached(e) and not silent(e) and not filled_elsewhere(e, t, project) and not asked_empty(p, e.low):
                hit(r, "COL-03", e, p, show(e), [e.name], once=("unset", p.low, e.low))
            v = val(e.args[0])
            c = const(e.args[0])
            if a.size and isinstance(c, int) and not a.size[0] <= c <= a.size[1]:
                hit(r, "COL-01", e, p, f"{show(e)}; it goes from {a.size[0]} to {a.size[1]}")
            elif v is not None and v.taint - {PARAM, CELL, BASE} and not v.flags & {"upper", "lower", "checked"} and v.t not in ("string", "boolean") and not (v.lo is not None and v.hi is not None) and not silent(e) and not made_for(p, e):
                hit(r, "COL-01", e, p, show(e))
        if e.low in ("ubound", "lbound") and e.args and e.target is None:
            v = val(e.args[0])
            if v is not None and v.arr == "none" and not silent(e) and not handled(e) and not asked_empty(p, name_of(e.args[0])):
                hit(r, "COL-03", e, p, show(e), once=("unset", p.low, name_of(e.args[0])))
    for n in nodes(p, "Index"):                     # Split(...)(2)
        if n.a.k == "Call" and n.a.low == "split" and n.args and isinstance(const(n.args[0]), int) and const(n.args[0]) >= 1:
            hit(r, "COL-07", n, p, show(n))
    from_split = {name_of(s.left) for s in nodes(p, "Assign") if s.right.k == "Call" and s.right.low == "split"} | {v.low for d in nodes(p, "Dim") for v in d.vars if v.init is not None and v.init.k == "Call" and v.init.low == "split"}
    from_range = {name_of(s.left) for s in nodes(p, "Assign") if s.right.k == "Field" and s.right.low in ("value", "value2") and re.search(r"(?i):|resize|usedrange|currentregion|databodyrange|range\(.*,", show(s.right))}
    for low in from_split - {""}:
        if re.search(rf"(?i)\bubound\s*\(\s*{re.escape(low)}\b|\b{re.escape(low)}\.length", text):
            continue
        got = [e for e in calls(p) if e.target is None and e.low == low and e.args and isinstance(const(e.args[0]), int) and const(e.args[0]) >= 1]
        if got and not silent(got[0]) and not handled(got[0]):
            hit(r, "COL-07", got[0], p, show(got[0]), once=("split", p.low, low))
    for f in nodes(p, "For"):
        a = const(f.start)
        ub = next((n for n in f.stop.walk() if n.k == "Call" and n.low == "ubound" and n.args), None)
        if ub is not None and isinstance(a, int):
            x = name_of(ub.args[0])
            if x in from_split and a == 1 and "header" not in text.lower() and not re.search(rf"(?i)\b{re.escape(x)}\s*\(\s*0\s*\)", text) or x in from_range and a == 0 or old and u.options.get("base") == "1" and a == 0 and x in {v.low for d in nodes(p, "Dim") for v in d.vars if v.dims and v.dims[0][0] is None}:
                hit(r, "COL-02", f, p, f"{show(f.start)} To {show(f.stop)}")
        stop = f.stop
        less = stop.k == "Bin" and stop.op == "-" and const(stop.r) == 1
        core = stop.l if less else stop
        if core.k in ("Field", "Call") and core.low in ("count", "listcount", "length") and core.target is not None and (f.step is None or const(f.step) == 1):
            tk, name = kind(core.target), show(core.target).lower()
            from_one = old and core.low == "count" and (tk in ("collection", "worksheet", "range", "workbook") or re.search(r"(?i)\b(worksheets|sheets|workbooks|rows|columns|areas|charts|shapes|selecteditems|listrows)$", name.split("(")[0]))
            from_zero = core.low == "listcount" or core.low == "length" or u.net and core.low == "count"
            if from_one and (a == 0 or a == 1 and less) or from_zero and (a == 0 and not less) or from_zero and a == 1 and core.low == "listcount":
                hit(r, "COL-08", f, p, f"{show(f.start)} To {show(stop)}")
        if (f.step is None or isinstance(const(f.step), int) and const(f.step) > 0) and core.k in ("Field", "Call", "Bin") and re.search(r"(?i)count|\.row\b|ubound|last|length", show(stop)):
            i = name_of(f.var)
            gone = [n for n in f.body.walk() if n.k == "Call" and n.low in ("remove", "removeat", "removeitem", "delete") and n.target is not None and (any(name_of(x) == i for y in n.args for x in y.walk()) or n.low == "delete" and any(name_of(x) == i for x in n.target.walk()))]
            if gone and not any(s.k == "Exit" for s in after(p, statement(gone[0]))) and not any(name_of(s.left) == i for s in f.body.walk() if s.k == "Assign"):
                hit(r, "COL-05", gone[0], p, show(gone[0]))
    for s in nodes(p, "ReDim"):
        lp = loops(s)
        for z in s.items:
            if not s.keep and getattr(z.e, "args", None) and any(x.k == "Call" and x.low == "ubound" and x.args and name_of(x.args[0]) == getattr(z.e, "low", "?") for a in z.e.args for x in a.walk()) and re.search(r"\+\s*\d", show(z.e)):
                hit(r, "COL-04", s, p, f"{show(z.e)} grows, and what was in it is gone")
            elif lp and not s.keep and getattr(z.e, "args", None):
                names = {name_of(x) for x in z.e.args[0].walk() if x.k == "Name"}
                moving = {name_of(x.var) for x in lp if x.k in ("For",)} | {name_of(a.left) for a in lp[0].body.walk() if a.k == "Assign" and any(name_of(y) == name_of(a.left) for y in a.right.walk())}
                if names & moving - {""}:
                    hit(r, "COL-04", s, p, show(z.e))
            v = getattr(z, "v", None)
            if v is not None and v.taint - {PARAM, CELL, BASE} and not v.flags & {"upper", "checked"} and not (v.hi is not None and v.lo is not None):
                hit(r, "COL-09", s, p, show(z.e))
    for f in nodes(p, "ForEach"):
        low = show(f.coll).lower()
        for n in f.body.walk():
            if n.k == "Call" and n.low in ("add", "remove", "removeat", "clear", "insert") and n.target is not None and show(n.target).lower() == low and not any(s.k in ("Exit", "Return") for s in after(p, statement(n))):
                hit(r, "COL-10", n, p, show(n))
    for e in nodes(p, "Call"):
        v = getattr(e, "arr", None)
        k = v.t if v is not None else ""
        if e.args and (k in ("scripting.dictionary", "collection", "dictionary", "hashtable") and e.target is None or e.low == "item" and kind(e.target) in ("scripting.dictionary", "collection", "dictionary")):
            a = e.args[0]
            if kind(a) in NUMERIC or handled(e) or silent(e) or e.up is not None and e.up.k == "Assign" and e.up.left is e:
                continue
            asked = re.search(r"(?i)\.(exists|containskey|contains|trygetvalue)\b", text) or any(re.search(r"(?i)keys", show(f.coll)) for f in nodes(p, "ForEach"))
            if not asked and (outside(a) or kind(a) == "string") and not isinstance(const(a), str):
                hit(r, "COL-06", e, p, show(e))
    for e in calls(p, "add"):                       # the same key a second time is error 457, or an ArgumentException
        k = kind(e.target)
        if len(e.args) < 2 or not loops(e) or handled(e) or silent(e) or not (k in ("scripting.dictionary", "dictionary") or k == "collection" and old):
            continue
        a = e.args[0] if k != "collection" else e.args[1]
        a = a.e if a.k == "Arg" else a
        if (outside(a) - {CELL} or CELL in (val(a).taint if val(a) is not None else ())) and not re.search(r"(?i)\.(exists|containskey|contains|tryadd)\b", text):
            hit(r, "COL-06", e, p, f"{show(a)} can come twice")


# errors
def can_fail(s):
    """Does this statement do something that can go wrong?"""
    if s.k == "File":
        return s.name != "close"
    for n in s.walk():
        if n.k == "Call" and n.low not in ("clear", "close", "quit", "doevents", "msgbox", "isnull", "isempty", "len", "trim", "ucase", "lcase", "cstr", "beep", "print", "isobject", "unload", "vbcrlf", "err", "number", "description", "eof", "echo"):
            return True
        if n.k == "Bin" and n.op in ("/", "\\"):
            return True
    return False


def cleanup(s):
    if s.k in ("OnError", "Exit", "Resume", "End", "Label", "Goto", "Return"):
        return True
    if s.k == "Assign":
        return s.right.k == "Lit" or s.set and s.right.k == "Lit"
    if s.k == "Expr" and s.e.k == "Call":
        return s.e.low in ("close", "quit", "unload", "kill", "clear", "release", "dispose", "deletefile", "rollbacktrans", "msgbox", "killtimer", "removeall", "cancel", "abort", "disconnect", "delete0", "doevents")
    if s.k == "File":
        return s.name == "close"
    if s.k == "If":
        return all(cleanup(x) for x in s.then.stmts) and (s.other is None or all(cleanup(x) for x in s.other.stmts))
    return False


ERRISH = re.compile(r"(?i)\berr\b(?!or)|\berr\.(number|description|lastdllerror)")


def errors(r, u, t, p, project):
    old = not u.net
    ss = stmts(p)
    for s in ss:
        if s.k == "OnError" and u.net:
            hit(r, "DOT-11", s, p)
            continue
        if s.k == "OnError" and s.what == "next":
            rest = after(p, s)
            stop = next((k for k, x in enumerate(rest) if x.k == "OnError"), None)
            part = rest[:stop] if stop is not None else rest
            risky = [x for x in part if can_fail(x) and not cleanup(x)]
            if inside(s, "Case", "If", "For", "Do", "With", "ForEach") and stop is None:
                up = [x for x in ss if x.line > s.line and x not in part and "next" in getattr(x, "modes", ())]
                risky += [x for x in up if can_fail(x) and not cleanup(x)][:5]
            if not risky:
                continue
            code = "\n".join(bare(u)[s.line - 1:(rest[stop].line + 3 if stop is not None else p.end)])
            asks = ERRISH.search(code) or stop is not None and len(risky) <= 1 and re.search(r"(?i)\bis\s+nothing\b|isobject|iserror|isempty|\blen\b", code)
            if not asks:
                hit(r, "ERR-02", s, p, f"{len(risky)} lines can fail behind it")
            elif stop is None and len(risky) > 2:
                hit(r, "ERR-01", s, p, f"it stays on for {len(risky)} more lines that can fail")
        if s.k == "Label" and getattr(s, "handler", False):
            part = region(p, s)
            work = [x for x in part if x.k not in ("Resume", "Exit", "Label", "OnError", "Return") and not (x.k == "Expr" and x.e.k == "Call" and x.e.low == "clear")]
            if not work:
                hit(r, "ERR-03", s, p, "nothing is done in the handler")
            b = s.up
            k = next(i for i, x in enumerate(b.stmts) if x is s)
            prev = b.stmts[k - 1] if k else None
            hot = any(x.k == "Resume" for x in walk(part)) or any(x.k == "Call" and x.low in ("msgbox", "raise") for x in walk(part)) and re.search(ERRISH, "\n".join(bare(u)[s.line - 1:p.end]))
            if prev is not None and prev.k not in ("Exit", "Goto", "End", "Return", "Resume", "Throw", "Label") and not leaves(one(prev)) and hot and not any(x.k == "If" and re.search(r"(?i)\berr\b", show(x.cond)) for x in part) and b is p.body:
                hit(r, "ERR-04", s, p, f"line {prev.line} runs on into it")
            for x in walk(part):
                if x.k == "Goto" and x.low in p.labels and p.labels[x.low].line < s.line and "handler" in getattr(x, "modes", ()) and not re.search(r"(?i)exit|end|done|finally|clean|quit|leave|close|catch", x.name) and any(can_fail(y) and not cleanup(y) for y in region(p, p.labels[x.low])):
                    hit(r, "ERR-18", x, p, f"GoTo {x.name}")
                if x.k == "Resume" and (x.what == "same" or x.what == "label" and x.low in p.labels and p.labels[x.low].line < s.line and re.search(r"(?i)retry|again|try|nochmal", x.name)):
                    count = re.search(r"(?i)\b(\w*(try|tries|retr|attempt|count|versuch)\w*|n|i)\s*=\s*\1\s*\+\s*1", "\n".join(bare(u)[s.line - 1:p.end]))
                    asks = any(n.k == "Call" and n.low == "msgbox" for n in walk(part)) and any(n.k == "If" for n in walk(part))
                    other = x.what == "label" and re.search(rf"(?i)on\s+error\s+(goto\s+(?!{re.escape(s.name)}\b)|resume)", "\n".join(bare(u)[p.labels[x.low].line - 1:p.labels[x.low].line + 4]))      # the next try has another handler
                    if not count and not asks and not other and not any(y.k == "Resume" and y.line == x.line - 1 for y in walk(part)):       # a second Resume is only there for the debugger
                        hit(r, "ERR-05", x, p)
                if x.k == "File" and x.name == "open" or x.k == "Call" and x.low in ("execute", "kill", "filecopy", "saveas", "opentextfile", "createtextfile", "update", "send") and not getattr(x, "goes", None):
                    if "handler" in getattr(statement(x) if x.k == "Call" else x, "modes", ()):
                        hit(r, "ERR-06", x, p, once=("handler", p.low))
        if s.k in ("End", "Stop") and p.kind != "script":
            hit(r, "ERR-15", s, p)
        if s.k == "Goto" and s.low in p.labels and s.line - p.labels[s.low].line > 15 and "handler" not in getattr(s, "modes", ()) and not re.search(r"(?i)exit|end|done|finally|clean|quit|leave|close|catch", s.name):
            hit(r, "ERR-16", s, p, f"back to line {p.labels[s.low].line}")
        if s.k == "GoSub" and not any(x.k == "Return" for x in ss):
            hit(r, "ERR-16", s, p, "no Return")
        if s.k == "If":
            c = show(s.cond, 300)
            m = re.fullmatch(r"(?i)err(\.number)?\s*=\s*(-?\d+)", c.strip())
            if m and int(m[2]) != 0 and s.other is None and not re.search(r"(?i)\berr\b", "\n".join(bare(u)[s.end:p.end])) and not leaves(s.then):
                hit(r, "ERR-17", s, p, c)
            elif m and int(m[2]) != 0 and s.other is None and leaves(s.then) and not re.search(r"(?i)\berr\b|msgbox|raise|log", "\n".join(bare(u)[s.end:p.end])):
                hit(r, "ERR-17", s, p, c)
            if silent(s) and old and not re.search(r"(?i)\berr\b|\bis nothing\b|^is\w+\(|^not is\w+\(", c) and not leaves(s.then):
                bad = [n for n in s.cond.walk() if n.k == "Call" and (n.low in ("cint", "clng", "cdbl", "cdate", "filelen", "getattr", "ubound") or n.target is not None and n.low not in ("fileexists", "folderexists", "exists") and n.args)]
                if bad:
                    hit(r, "ERR-08", s, p, c[:90])
            if re.search(r"(?i)\berr\b", c):
                b = s.up
                k = next((i for i, x in enumerate(b.stmts) if x is s), 0) if b is not None and b.k == "Block" else 0
                if k and b.stmts[k - 1].k == "OnError" and k > 1 and can_fail(b.stmts[k - 2]) or k and b.stmts[k - 1].k == "Expr" and b.stmts[k - 1].e.k == "Call" and b.stmts[k - 1].e.low == "clear" and name_of(b.stmts[k - 1].e.target) == "err":
                    hit(r, "ERR-09", s, p, f"line {b.stmts[k - 1].line} has cleared it")
    for e in nodes(p, "Call"):
        if e.low == "raise" and name_of(e.target) == "err" and e.args and isinstance(const(e.args[0]), int) and 0 < const(e.args[0]) <= 512:
            hit(r, "ERR-13", e, p, show(e))
        if e.low in ("msgbox", "show") and (e.target is None or "messagebox" in name_of(e.target)) and e.args and re.search(r"(?i)\bex\w*\.(tostring|stacktrace)|strsql|\bsql\b", show(e.args[0], 300)):
            hit(r, "ERR-10", e, p, show(e))
    for n in nodes(p, "Try"):
        for c in n.catches:
            if (c.type or "exception").lower().rsplit(".", 1)[-1] == "exception" and not c.body.stmts and c.when is None:
                hit(r, "ERR-12", c, p)
            for x in c.body.walk():
                if x.k == "Throw" and x.e is not None and c.var and (name_of(x.e) == c.var.lower() or x.e.k == "New" and x.e.args and not any(name_of(a) == c.var.lower() for a in x.e.args) and "exception" in x.e.tname.lower()):
                    hit(r, "ERR-14", x, p, show(x.e))
        if n.fin is not None:
            for x in n.fin.walk():
                if x.k == "Throw":
                    hit(r, "ERR-14", x, p, "Throw in Finally")
    if True:
        for s in nodes(p, "Assign"):
            if s.left.k != "Field" and s.left.k != "Name":
                continue
            low, c = s.left.low, const(s.right)
            off = low in ("enableevents", "interactive") and c is False or low == "calculation" and (re.search(r"(?i)manual", show(s.right)) or c == -4135) or low in ("mousepointer", "cursor", "screen.mousepointer") and (re.search(r"(?i)hourglass|wait", show(s.right)) or c == 11)
            if not off:
                continue
            back = [x for x in nodes(p, "Assign") if x.left.k == s.left.k and x.left.low == low and x.line > s.line and not same(x.right, s.right)]
            risky = [x for x in ss if x.line > s.line and (not back or x.line < back[-1].line) and can_fail(x)]
            safe = back and (any("goto" in x.what for x in ss if x.k == "OnError") or any(x.k == "Try" and x.fin is not None and any(b is y for b in back for y in x.fin.walk()) for x in ss)) or inside(s, "Try") is not None and back
            if not safe and (risky or not back):
                hit(r, "ERR-11", s, p, f"{s.left.name} is " + ("never put back" if not back else f"put back in line {back[-1].line}, and not after an error"))
    if is_event(p) and p.owner.unit.dialect in ("vb6", "vba", "vbnet"):
        risky = []
        for x in ss:
            for n in x.walk() if x.k in ("Expr", "Assign", "Dim") else [x]:
                if n.k == "File" and n.name == "open" or n.k == "Call" and (n.low in ("execute", "executenonquery", "executereader", "executescalar", "fill", "kill", "filecopy", "opentextfile", "readalltext", "downloadstring", "senddata", "opendatabase", "openrecordset") or n.low in ("open", "send", "connect") and n.target is not None):
                    if getattr(x, "modes", frozenset({"none"})) == {"none"} and inside(n, "Try") is None and not getattr(n, "goes", None):
                        risky.append(n)
        if risky:
            hit(r, "ERR-07", risky[0], p, show(risky[0]) if risky[0].k == "Call" else "Open", once=("event", p.low))


def one(s):
    from vbmodel import N
    return N("Block", s.line, stmts=[s])


# COM objects
def objects(r, u, t, p, project):
    old, text = not u.net, text_of(p)
    own = {v.low for d in nodes(p, "Dim", "Using") for v in d.vars}
    made = [(name_of(s.left), s, s.right) for s in nodes(p, "Assign") if s.set or u.net] + [(v.low, d, v.init) for d in nodes(p, "Dim") for v in d.vars if v.init is not None]
    for low, s, e in made:
        v = val(e)
        k = v.t if v is not None else ""
        if not low or low not in own and p.kind != "script":
            continue
        rx = re.escape(low)
        leaves_here = re.search(rf"(?i)\bset\s+{p.low}\s*=\s*{rx}\b|\breturn\s+{rx}\b", text)
        if re.fullmatch(r"(excel|word|powerpoint|outlook0|access|visio)\.application|application", k) and e.k in ("New", "Call") and getattr(e, "low", "") != "getobject" and not re.search(rf"(?i)\b{rx}\.quit\b", text) and not leaves_here:
            hit(r, "OBJ-01", s, p, f"{low} is never told to quit", [low])
        opened = k in ("adodb.connection", "adodb.recordset", "dao.recordset", "dao.database") and (e.k == "Call" and e.low in ("execute", "openrecordset", "opendatabase") and re.search(r"(?i)\bselect\b|openrecordset|opendatabase|\bopen\b", show(e, 300) + pat(e.args[0]) if e.args else show(e)) or re.search(rf"(?i)\b{rx}\.open\b", text))
        if opened and not leaves_here:
            shut = [n for n in calls(p, "close") if name_of(n.target) == low]
            if not shut:
                hit(r, "OBJ-02", s, p, f"{low} is never closed", [low])
            else:
                start = min([n.line for n in calls(p, "open") if name_of(n.target) == low] or [s.line])
                out = [x for x in stmts(p) if x.k == "Exit" and x.what in ("sub", "function") and start < x.line < shut[-1].line and "handler" not in getattr(x, "modes", ())]
                bad = [x for x in out if not any(start < c.line <= x.line for c in shut)]
                if bad:
                    hit(r, "OBJ-02", bad[0], p, f"{low} stays open here", [low])
    if old:
        news_ = [v for d in nodes(p, "Dim") for v in d.vars if v.new] + ([f for f in t.fields if f.new] if p is t.procs[0] else [])
        for v in news_:
            where = [b for q in (t.procs if v in t.fields else [p]) if q.body is not None for b in nodes(q, "Bin") if b.op == "is" and name_of(b.l) == v.low and b.r.k == "Lit"]
            if where:
                hit(r, "OBJ-04", where[0], where[0].home, f"{v.name} is declared As New", [v.name])
        for s in nodes(p, "Assign"):
            if s.set and s.left.k == "Field" and s.right.k == "Name" and s.right.low == "me" and not re.search(rf"(?i)set\s+\S*\.{s.left.low}\s*=\s*nothing", whole(u)) and t.kind == "class" and re.search(r"(?i)parent|owner|container|manager", s.left.name):
                hit(r, "OBJ-03", s, p, show(s.left))
    for e in nodes(p, "Call", "Field"):
        if e.target is None:
            continue
        k = kind(e.target)
        if k in MEMBERS and not (u.net and name_of(e.target) in ("file", "io.file", "system.io.file", "directory")) and e.low not in MEMBERS[k] and e.target.k in ("Name", "Field") and not getattr(e, "bang", False) and not (u.net and e.low in ("dispose", "gettype", "tostring")):
            hit(r, "OBJ-05", e, p, f"{k} has no {e.name}")
    for e in nodes(p, "Call"):
        if e.low == "add" and kind(e.target) in ("scripting.dictionary", "dictionary", "collection") and old:
            for a in e.args:
                if (kind(a) == "dbfield" or kind(a) == "range" and "dictionary" in kind(e.target)) and not re.search(r"(?i)\.(value2?|text)$", show(a)):
                    hit(r, "OBJ-06", e, p, show(a))
                    break
    if u.net and re.search(r"(?i)interop\.excel|excel\.application", whole(u)):
        for e in nodes(p, "Call", "Field"):
            chain = dotted(e) if e.k == "Field" else dotted(e.target) + "." + e.name if e.target is not None else ""
            if re.match(r"(?i)\w+\.(workbooks|worksheets|sheets|activesheet|activeworkbook)\.\w+", chain) and (kind_root(e) in ("application", "excel.application", "workbook")):
                hit(r, "OBJ-07", e, p, chain, once=("dots", p.low))
    for s in nodes(p, "Expr"):
        e = s.e
        if e.k == "Call" and e.low in ("quit", "close", "dispose") and e.target is not None and e.target.k == "Name" and not e.args:
            low = e.target.low
            for x in after(p, s):
                if x.k == "Label" or x.k == "OnError":
                    break
                if x.k == "Assign" and name_of(x.left) == low:
                    break
                uses = [n for n in x.walk() if n.k in ("Call", "Field") and n.target is not None and name_of(n.target) == low]
                if uses and uses[0].low in ("open", "connect", "state", "connectionstring", "isopen", "dispose", "quit", "close", "commport", "settings", "localport", "listen", "portname", "remotehost", "source", "bind", "filename"):
                    break
                if uses:
                    hit(r, "OBJ-08", uses[0], p, f"{show(uses[0])} after {e.name}", [low])
                    break


def kind_root(e):
    x = e
    while getattr(x, "target", None) is not None:
        x = x.target
    return kind(x)


# files, handles, memory
def resources(r, u, t, p, project):
    old, text = not u.net, text_of(p)
    fs = nodes(p, "File")
    opens = [f for f in fs if f.name == "open"]
    shut = [f for f in fs if f.name == "close"]
    for f in opens:
        if f.num.k == "Lit":
            hit(r, "RES-02", f, p, f"As #{f.num.value}")
        n = show(f.num).lower()
        mine = [c for c in shut if not c.nums or any(show(x).lower() == n for x in c.nums)]
        local = f.num.k == "Lit" or f.num.k == "Name" and f.num.low in {v.low for d in nodes(p, "Dim") for v in d.vars}
        if not mine and local and not re.search(rf"(?i)\b{p.low}\s*=\s*{re.escape(n)}\b", text):
            hit(r, "RES-01", f, p, f"#{n} is not closed here")
        elif mine and local:
            out = [x for x in stmts(p) if x.k == "Exit" and x.what in ("sub", "function") and f.line < x.line < mine[-1].line and not any(f.line < c.line <= x.line for c in mine) and "handler" not in getattr(x, "modes", ())]
            if out:
                hit(r, "RES-01", out[0], p, f"#{n} stays open here")
        path = pat(f.path)
        if f.open in ("output", "append", "random", "binary") and path.startswith("\\\\") and "lock" not in f.lock and "write" not in f.lock:
            hit(r, "RES-10", f, p, path.replace("\0", "...")[:80])
        if f.open == "random" and f.size is None:
            hit(r, "RES-09", f, p, "no Len")
        if f.open in ("output", "binary") and temp_name(path):
            hit(r, "RES-08", f, p, path.replace("\0", "...")[:80])
    for f in shut:
        if not f.nums:
            hit(r, "RES-03", f, p)
    for e in calls(p, "reset"):
        if e.target is None and not e.args and not getattr(e, "goes", None):
            hit(r, "RES-03", e, p, "Reset")
    for f in fs:
        if f.name in ("put", "get") and len(f.args) >= 2:
            k = project.types.get(kind(f.args[-1])) or next((project.types.get(base_type(v.type)) for d in nodes(p, "Dim") for v in d.vars if v.low == name_of(f.args[-1])), None)
            if k is not None and k.kind == "structure" and any(base_type(x.type) == "string" and not x.fixed for x in k.fields):
                hit(r, "RES-09", f, p, f"{k.name} has a String without a length")
    for s in nodes(p, "Assign"):
        e = s.right
        if s.set and e.k == "Call" and e.low in ("opentextfile", "createtextfile", "openastextstream") and s.left.k == "Name":
            low = s.left.low
            if s.left.low in {v.low for d in nodes(p, "Dim") for v in d.vars} | ({low} if p.kind == "script" else set()) and not re.search(rf"(?i)\b{re.escape(low)}\.close\b", text) and not re.search(rf"(?i)set\s+{p.low}\s*=\s*{re.escape(low)}", text):
                hit(r, "RES-01", s, p, f"{low} is not closed here", [low])
            if e.low == "createtextfile" and e.args and temp_name(pat(e.args[0])):
                hit(r, "RES-08", s, p, pat(e.args[0]).replace("\0", "...")[:80])
    for e in calls(p, "gettempfilename", "gettempname"):
        if not re.search(r"(?i)\bkill\b|delete", text):
            hit(r, "RES-08", e, p, show(e))
    cyclic = re.search(r"_(timer|tick|dataarrival|oncomm|datareceived|calculate)$", p.low) or any(re.search(r"(?i)\.(tick|datareceived|elapsed|timer)$", h) for h in p.handles)
    if cyclic:
        for e in calls(p, "add", "additem", "appendtext"):
            if e.target is not None and not re.search(r"(?i)\.(remove\w*|clear|removeat)\b|listcount|\.count\s*>", whole(u)) and e.target.k in ("Name", "Field"):
                hit(r, "RES-04", e, p, show(e))
    for s in nodes(p, "ReDim"):
        if s.keep and cyclic and not re.search(r"(?i)\berase\b", whole(u)):
            hit(r, "RES-04", s, p, show(s.items[0].e))
    for e in calls(p):
        d = getattr(e, "declare", None)
        if d is not None:
            real = re.sub(r"[AW]$", "", (d.alias or d.name)).lower()
            need = RELEASE.get(real)
            if need and not re.search(rf"(?i)\b\w*{need}", text):
                target = statement(e)
                kept = target.k == "Assign" and target.left.k in ("Name", "Field") and name_of(target.left) not in {v.low for x in nodes(p, "Dim") for v in x.vars} and re.search(rf"(?i)\b{need}", whole(u))
                if not kept and not (re.match(r"(?i)(open|create|get|begin|load)", p.name) and re.search(rf"(?i)\b\w*{need}", whole(u))):       # another procedure here gives it back
                    hit(r, "RES-06", e, p, f"{d.name} needs {need}")
    if old:
        for f in [n for n in nodes(p, "Assign") if n.set and n.right.k == "New" and loops(n) and re.match(r"(?i)(frm|form|dlg)", n.right.tname)]:
            if not re.search(rf"(?i)\bunload\s+{re.escape(name_of(f.left))}\b", text):
                hit(r, "RES-05", f, p, show(f.right))
        for e in calls(p, "load"):
            if e.target is None and loops(e) and not re.search(r"(?i)\bunload\b", whole(u)):
                hit(r, "RES-05", e, p, show(e))
    if u.net:
        for d in nodes(p, "Dim"):
            for v in d.vars:
                if v.init is not None and (v.init.k == "New" or v.init.k == "Call" and v.init.low in ("opentext", "createtext", "openread", "openwrite", "creategraphics")) and (base_type(v.type) if v.type else kind(v.init)) in DISPOSE | {""} and (v.init.k == "Call" or base_type(v.init.tname) in DISPOSE):
                    rx = re.escape(v.name)
                    if not re.search(rf"(?i)\b{rx}\.(close|dispose)\b|\breturn\s+{rx}(?![.\w])|\busing\s+{rx}\b|\badd\w*\([^)]*\b{rx}\b|=\s*{rx}\s*$", text, re.M):
                        dialog = "dialog" in v.init.tname.lower() if v.init.k == "New" else False
                        if not dialog:
                            hit(r, "RES-07", d, p, v.name, [v.name])
        for e in calls(p, "showdialog"):
            low = name_of(e.target)
            s = next((d for d in nodes(p, "Dim") for v in d.vars if v.low == low and v.init is not None and v.init.k == "New"), None)
            if s is not None and not any(v.low == low and v.init is not None and v.init.k == "New" and re.fullmatch(r"(?i)(.*\.)?(openfile|savefile|folderbrowser|color|font|print|pagesetup)dialog", v.init.tname) for v in s.vars) and not re.search(rf"(?i)\b{re.escape(low)}\.dispose\b", text):
                hit(r, "RES-05", e, p, show(e))


def temp_name(path):
    """A fixed file name in a folder for temporary files."""
    return bool(re.search(r"(?i)^(.*[\\/])?te?mp[\\/][\w. -]+\.\w+$", path) and "\0" not in path) or bool(re.fullmatch(r"\0\\?[\w. -]+\.(tmp|temp|bat|vbs|cmd|ps1)", path))


# events, timers and threads
def events(r, u, t, p, project):
    old, text = not u.net, text_of(p)
    ev = is_event(p)
    if ev:
        waits = [e for e in calls(p, "doevents")]
        flag = re.search(r"(?i)enabled\s*=\s*false|\bstatic\b|\bif\s+(not\s+)?m?_?\w*(busy|running|inuse|working|flag|active|locked)\w*\b", text)
        if waits and not flag and not re.search(r"_(timer|tick)$", p.low):
            hit(r, "EVT-01", waits[0], p)
    if old and re.search(r"_(change|sheetchange|calculate)$", p.low) and not re.search(r"(?i)enableevents\s*=\s*false|\bif\s+\w*(busy|flag|lock)\w*", text):
        control = p.low.rsplit("_", 1)[0]
        for s in nodes(p, "Assign"):
            x = s.left
            root = re.match(r"(?:me\.)?(\w*)", show(x).lower())[1]
            if control in ("worksheet", "workbook") and (root in ("range", "cells", "target", "sheets", "worksheets", "activecell") or kind(x.target if getattr(x, "target", None) is not None else x) == "range") or root == control:
                hit(r, "EVT-02", s, p, show(x), once=("change", p.low))
    timer = re.search(r"_(timer|tick)$", p.low) or any(re.search(r"(?i)\.(tick|elapsed)$", h) for h in p.handles)
    if timer:
        slow = [n for n in calls(p, "execute", "open", "send", "openrecordset", "executenonquery", "executereader", "fill", "sleep", "downloadstring", "msgbox", "readholdingregisters", "refresh0", "filecopy")]
        if slow and not re.search(r"(?i)enabled\s*=\s*false|\.stop\b|interval\s*=\s*0", text):
            hit(r, "EVT-03", slow[0], p, show(slow[0]))
    for s in nodes(p, "Assign"):
        if s.left.k == "Field" and s.left.low == "interval" and u.dialect == "vb6" and isinstance(const(s.right), int) and const(s.right) > 65535:
            hit(r, "EVT-04", s, p, show(s.right))
    for e in calls(p, "sendkeys", "appactivate"):
        hit(r, "EVT-12", e, p, show(e), once=("keys", p.low))
    if not u.net:
        return
    other = any(re.search(r"(?i)\.(datareceived|dowork|elapsed)$", h) for h in p.handles) or any(e.low == p.low for q in t.procs if q.body is not None for n in nodes(q, "New", "Call") if (n.k == "New" and re.search(r"(?i)thread|timer", n.tname) or n.k == "Call" and n.low in ("run", "startnew", "queueuserworkitem", "begininvoke0")) for a in n.args if a.k == "AddressOf" for e in [a.e] if hasattr(e, "low"))
    parts = [(p.body, other)] + [(n.body, True) for n in nodes(p, "Lambda") if n.up is not None and (n.up.k == "New" and re.search(r"(?i)thread", n.up.tname) or n.up.k == "Call" and n.up.low in ("run", "startnew", "queueuserworkitem"))]
    for body, far in parts:
        if far and not re.search(r"(?i)\binvoke(required)?\b|begininvoke", text):
            for n in body.walk():
                if n.k == "Assign" and n.left.k == "Field" and re.match(r"(?i)(me\.)?(lbl|txt|btn|lst|cmb|pb|chk|dgv|label|textbox|progressbar|statuslabel)\w*\.(text|value|enabled|visible|backcolor|datasource)$", dotted(n.left)):
                    hit(r, "EVT-06", n, p, show(n.left), once=("thread", p.low))
    screen = ev or bool(re.search(r"(?i)\bform\b", " ".join(t.inherits)))
    if screen:
        for n in nodes(p, "Field", "Call"):
            if n.low == "result" and n.target is not None and n.target.k in ("Call", "Name") and (re.search(r"(?i)async$", getattr(n.target, "name", "")) or kind(n.target).startswith("task")) or n.low == "wait" and n.target is not None and (re.search(r"(?i)async\(", show(n.target)) or kind(n.target).startswith("task")) or n.low == "getresult":
                hit(r, "EVT-07", n, p, show(n))
    if "async" in p.mods and p.kind == "sub" and not p.handles and not (len(p.params) == 2 and (p.params[1].type or "").lower().endswith("eventargs")):
        hit(r, "EVT-08", p.line, p)
    for s in nodes(p, "Expr"):
        e = s.e
        if e.k == "Call" and (getattr(e, "goes", None) is not None and "async" in e.goes.mods and e.goes.kind == "function" or e.low in ("run", "startnew") and name_of(e.target) in ("task", "task.factory") or re.search(r"(?i)async$", e.name) and e.target is not None and not getattr(e, "goes", None) and e.low not in ("runworkerasync", "cancelasync", "loadasync", "sendasync0", "downloadfileasync")):
            if inside(e, "Await") is None:
                hit(r, "EVT-09", e, p, show(e))
    for s in nodes(p, "Handler"):
        if s.what == "addhandler" and s.e.k == "Field":
            root = re.match(r"\w*", show(s.e).lower())[0]
            far = root in ("systemevents", "application", "appdomain", "my") or project.types.get(root) is not None or any(x.top.low == root or any(y.kind == "module" and (y.low == root or y.field(root)) for y in x.types) for x in project.units if x is not u)
            if far and not re.search(rf"(?i)removehandler\s+{re.escape(show(s.e))}", whole(u)):
                hit(r, "EVT-10", s, p, show(s.e))


assert in_part and members and words
