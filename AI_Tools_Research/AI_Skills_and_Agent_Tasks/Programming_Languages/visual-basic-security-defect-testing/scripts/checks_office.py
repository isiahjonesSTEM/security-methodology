"""Checks on macros of Office. What a workbook holds besides its macros is checked in project.py."""
import re

from checks_lang import can_fail, hit, loops, top
from look import calls, const, handled, kind, nodes, outside, pat, same, show, silent, stmts, text_of, unknown, ups, val, whole
from vbflow import BASE, CELL, FILE, HAND, NET_, NUMERIC, WEB

AUTO = {"workbook_open", "auto_open", "autoopen", "autoexec", "document_open", "autonew", "document_new", "autoclose", "auto_close", "workbook_activate", "workbook_beforeclose", "document_close", "autoexit", "app_workbookopen", "workbook_addininstall"}
BARE = {"range", "cells", "activecell", "columns"}


def run(r, u, project):
    if u.dialect not in ("vba", "vb6", "vbs") or u.star:
        return
    code = whole(u)
    m = re.search(r"(?i)\"[^\"\n]*(c:\\(users|documents and settings)\\(?!public|all users|default)[^\\\"]+\\|[\w.+-]+@[\w-]+\.[a-z]{2,})[^\"\n]*\"", code)
    if m and u.dialect != "vbs" and not re.search(r"(?i)@(example|test|domain)\.", m[0]):
        hit(r, "OFF-23", code[:m.start()].count("\n") + 1, note="a private path or address")
    for t in u.types:
        for p in t.procs:
            if p.body is not None:
                macro(r, u, t, p, project)


def excel(u):
    return u.dialect == "vba" or re.search(r"(?i)excel\.application|excel\.worksheet", whole(u))


def macro(r, u, t, p, project):
    text = text_of(p)
    if p.low in AUTO and u.dialect == "vba" and stmts(p) and p.low not in ("workbook_beforeclose", "document_close", "auto_close", "autoclose"):
        hit(r, "OFF-01", p.line, p, p.name)
    for s in nodes(p, "Assign"):
        left = show(s.left).lower()
        if left.endswith(".automationsecurity") and (const(s.right) == 1 or re.search(r"(?i)securitylow", show(s.right))):
            hit(r, "OFF-07", s, p, show(s.right))
    for e in calls(p, "regwrite", "savesetting"):
        if e.args and re.search(r"(?i)vbawarnings|accessvbom|trusted locations", pat(e.args[0])):
            hit(r, "OFF-07", e, p, pat(e.args[0]).replace("\0", "...")[-60:])
    for e in calls(p, "protect", "unprotect"):
        a = next((x.e for x in e.args if x.k == "Arg" and x.low == "password"), e.args[0] if e.args and e.args[0].k != "Arg" else None)
        if a is not None and isinstance(const(a), str) and const(a):
            hit(r, "OFF-20", e, p)
    for e in calls(p, "send", "sendmail"):
        if e.target is not None and re.search(r"(?i)createitem|outlook|cdo\.message|sendmail", text + e.name) and not re.search(r"(?i)\.display\b|msgbox", text):
            hit(r, "OFF-22", e, p, show(e))
    if not excel(u):
        return
    more = re.search(r"(?i)workbooks\.(open|add)", text)
    done = False
    for n in nodes(p, "Call", "Name"):
        if done or getattr(n, "target", None) is not None:
            continue
        if n.low in BARE and (n.k == "Call" and n.args or n.low in ("activecell",)) and not getattr(n, "goes", None) and val(n) is not None and val(n).t == "range":
            if t.kind == "document" and not (n.up is not None and any(x.k == "Call" and x.target is not None and x.low == "range" for x in ups(n))):
                continue
            hit(r, "OFF-10", n, p, show(n))
            done = True
        elif n.low in ("worksheets", "sheets") and more and u.dialect == "vba" and not getattr(n, "goes", None):
            hit(r, "OFF-10", n, p, show(n) + "; another workbook is opened here")
            done = True
    own = {v.low for d in nodes(p, "Dim") for v in d.vars} | {v.low for v in p.params}
    acts = [e for e in calls(p, "select", "activate") if e.target is not None and "screen" not in show(e.target).lower()] + [s for s in nodes(p, "Assign") if (w := re.match(r"(?i)(selection|activesheet|activeworkbook|activecell)\b", show(s.left))) and w[1].lower() not in own]
    if acts:
        acts.sort(key=lambda n: n.line)
        hit(r, "OFF-11", acts[0], p, show(acts[0]) if acts[0].k == "Call" else show(acts[0].left))
    for e in nodes(p, "Call", "Field"):
        if e.low == "end" and e.k == "Call" and e.args and (re.search(r"(?i)xldown|xltoright", show(e.args[0])) or const(e.args[0]) in (-4121, -4161)):
            hit(r, "OFF-12", e, p, show(e))
        if e.low == "count" and re.search(r"(?i)usedrange\.(rows|columns)", show(e, 200)):
            hit(r, "OFF-12", e, p, show(e))
        if e.k == "Call" and e.low in ("range", "cells") and e.args and re.search(r"\b(65536|65535)\b", show(e, 200)):
            hit(r, "OFF-12", e, p, show(e))
        if e.k != "Call":
            continue
        if e.low == "find" and kind(e.target) == "range" or e.low == "find" and re.search(r"(?i)(cells|columns\(.*\)|rows\(.*\)|range\(.*\)|usedrange)$", show(e.target, 200)):
            named = {a.low for a in e.args if a.k == "Arg"}
            if not {"lookin", "lookat"} <= named and len([a for a in e.args if a.k not in ("Arg", "Missing")]) < 4:
                hit(r, "OFF-13", e, p, show(e))
        fn = e.target is not None and re.search(r"(?i)(worksheetfunction|application|wsf)$", show(e.target))
        if fn and re.search(r"(?i)worksheetfunction", show(e.target)) and e.low in ("vlookup", "hlookup", "match", "index", "find", "search", "lookup", "averageif", "xlookup"):
            if not handled(e) and not silent(e):
                hit(r, "OFF-14", e, p, show(e))
        if fn and (e.low in ("vlookup", "hlookup") and (len(e.args) < 4 or const(e.args[3]) in (True, 1, -1)) or e.low == "match" and (len(e.args) < 3 or const(e.args[2]) in (1, -1))):
            hit(r, "OFF-15", e, p, show(e))
        if e.low == "open" and re.search(r"(?i)workbooks$", show(e.target) if e.target is not None else "") and e.args and not re.search(r"(?i)\.(csv|txt)", pat(e.args[0])):
            named = {a.low for a in e.args if a.k == "Arg"}
            if not named & {"readonly", "updatelinks"} and len(e.args) < 3 and not re.search(r"(?i)automationsecurity", text):
                hit(r, "OFF-19", e, p, show(e))
        if e.low == "saveas" and (kind(e.target) == "workbook" or re.search(r"(?i)workbook|\bwb\b", show(e.target))) and len(e.args) < 2 and not any(a.k == "Arg" and a.low == "fileformat" for a in e.args):
            hit(r, "OFF-27", e, p, show(e))
    for s in nodes(p, "Assign"):
        if show(s.left).lower().endswith("displayalerts") and const(s.right) is False:
            gone = [e for e in calls(p, "delete", "saveas", "close") if e.line > s.line]
            back = [x for x in nodes(p, "Assign") if show(x.left).lower().endswith("displayalerts") and const(x.right) is True and x.line > s.line]
            if gone or not back:
                hit(r, "OFF-16", s, p, show(gone[0]) if gone else "never switched on again")
    if not re.search(r"(?i)isnumeric|iserror|typename|vartype", text):
        for b in nodes(p, "Bin"):
            if b.op in ("+", "-", "*", "/", "^"):
                got = [x for x in (b.l, b.r) if val(x) is not None and CELL in val(x).taint and val(x).t in ("", "range") and x.k in ("Call", "Field")]
                if got and not handled(b) and not silent(b) and not re.search(r"(?i)\.(row|column|count)\b", show(got[0])):
                    hit(r, "OFF-17", b, p, show(got[0]), once=("cell", p.low))
    for s in nodes(p, "Assign"):
        place = s.left
        cell = place.k == "Call" and place.low in ("range", "cells", "offset") or place.k == "Field" and place.low in ("value", "value2", "formula") and re.search(r"(?i)\b(range|cells|offset|activecell|target)\b", show(place.target, 200))
        if cell and outside(s.right) & {HAND, FILE, NET_, WEB, BASE} and val(s.right).t in ("string", "", "dbfield") and not re.search(r"(?i)numberformat\s*=\s*\"@\"", text) and not pat(s.right).startswith("'"):
            hit(r, "OFF-18", s, p, show(s.right))
    for e in calls(p, "unprotect"):
        back = [x for x in calls(p, "protect") if x.line > e.line]
        risky = [s for s in stmts(p) if s.line > e.line and (not back or s.line < back[-1].line) and can_fail(s)]
        if not back or risky and not handled(e) and not any(x.k == "OnError" for x in stmts(p)):
            hit(r, "OFF-24", e, p, show(e))
    paste = [e for e in calls(p, "paste", "pastespecial")]
    if paste and any(not e.args for e in calls(p, "copy") if e.target is not None):
        hit(r, "OFF-25", paste[0], p, show(paste[0]))
    for f in nodes(p, "For"):
        if not loops(f):
            inner = [x for x in f.body.walk() if x.k == "For"]
            many = isinstance(const(f.stop), int) and const(f.stop) >= 5000
            cells = [x for x in f.body.walk() if x.k == "Call" and x.low == "cells" and len(x.args) == 2 and any(unknown(a) for a in x.args)]
            deep = [x for x in cells if len(loops(x)) > 1 and unknown(x.args[0]) and unknown(x.args[1])] if inner else []
            if many and cells or deep:
                hit(r, "OFF-26", (deep or cells)[0], p, show((deep or cells)[0]), once=("slow", p.low))


assert NUMERIC and same and top
