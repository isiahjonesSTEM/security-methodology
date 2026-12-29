"""Old versions, functions and parts, and quality of the code."""
import re

import look
from checks_lang import hit, is_event, loops, name_of
from look import calls, const, kind, leaves, nodes, pat, reached, same, show, statement, stmts, text_of, ups, val, whole

PARTS = [(r"mscomctl\.ocx", "MSCOMCTL.OCX", r"#2\.[01]#"), (r"mscomct2\.ocx", "MSCOMCT2.OCX", None), (r"mswinsck\.ocx", "MSWINSCK.OCX", None), (r"mscomm32\.ocx", "MSCOMM32.OCX", None), (r"msflxgrd\.ocx", "MSFLXGRD.OCX", None), (r"mshflxgd\.ocx", "MSHFLXGD.OCX", None),
         (r"comctl32\.ocx", "COMCTL32.OCX", None), (r"comct232\.ocx", "COMCT232.OCX", None), (r"mscal\.ocx", "MSCAL.OCX", None), (r"crystl32\.ocx", "CRYSTL32.OCX", None), (r"dbgrid32\.ocx", "DBGRID32.OCX", None), (r"threed32\.ocx", "THREED32.OCX", None), (r"msinet\.ocx", "MSINET.OCX", None),
         (r"dao(2535|350|360)\.(tlb|dll)", "DAO", None)]
BUILTIN = {"date", "time", "now", "left", "right", "mid", "len", "format", "timer", "val", "str", "string", "array", "replace", "split", "join", "trim", "dir", "round", "int", "fix", "chr", "asc", "instr", "month", "year", "day", "hour", "second", "minute", "ucase", "lcase", "shell", "hex", "typename", "environ", "rnd", "abs"}


def run(r, u, project):
    code = whole(u)
    old(r, u, project, code)
    quality(r, u, project, code)


def old(r, u, project, code):
    for n, s in enumerate(u.lines, 1):
        if re.match(r"(?i)\s*Object\s*=", s) and n <= max(u.header, 40):
            for rx, name, only in PARTS:
                if re.search(rx, s, re.I) and (only is None or re.search(only, s)):
                    hit(r, "OLD-02", n, note=name)
    if u.dialect in ("vb6", "vba"):
        first = next(((p, s) for p in u.procs if p.body is not None for s in stmts(p) if s.k == "GoSub"), None)
        if first:
            hit(r, "OLD-03", first[1], first[0], "GoSub", once="old")
        for k in u.options:
            if k.startswith("def"):
                n = next((n for n, s in enumerate(u.lines, 1) if re.match(rf"(?i)\s*{k}\b", s)), 1)
                hit(r, "OLD-03", n, note=k.capitalize(), once="old")
        for n, s in enumerate(u.lines, 1):
            if n > u.header and re.match(r"(?i)\s*(rem\s|wend\b)", s):
                hit(r, "OLD-03", n, note=s.split()[0], once="old")
        for t in u.types:
            for f in t.fields:
                if re.search(rf"(?i)\b{re.escape(f.name)}[%&!#@$]", u.lines[f.line - 1]):
                    hit(r, "OLD-03", f.line, note="type sign", once="old")
    asp = next((x for x in project.units if x.page == "asp"), None)
    if u is asp:
        hit(r, "OLD-08", next((s.line for p in u.procs for s in stmts(p)), 1), note="classic ASP")
    for p in u.procs:
        if p.body is None:
            continue
        for e in nodes(p, "Call"):
            c = pat(e.args[0]) if e.args else ""
            if e.low in ("createobject", "getobject"):
                if re.search(r"(?i)^internetexplorer\.application", c):
                    hit(r, "OLD-08", e, p, c)
                if re.search(r"(?i)^(msscriptcontrol\.|dao\.dbengine\.3[56]|mscomdlg\.|mswinsock\.|mscommlib\.|opc\.automation|msmask\.)", c):
                    hit(r, "OLD-05", e, p, c)
                if re.search(r"(?i)^(msxml2?\.(server)?(xmlhttp|domdocument)(\.[345]\.0)?|microsoft\.xml(http|dom)|msxml\.\w+|winhttp\.winhttprequest\.5|adodb\.\w+\.2\.\d)$", c) and not re.search(r"(?i)\.6\.0$|5\.1$", c):
                    hit(r, "OLD-09", e, p, c)
            if e.low == "sendkeys":
                hit(r, "OLD-04", e, p, "SendKeys", once="sendkeys")
        for n in nodes(p, "Field", "Call"):
            if n.target is not None and n.low in ("filesearch", "assistant", "commandbars") and name_of(n.target) in ("application", "excel", ""):
                hit(r, "OLD-04", n, p, show(n), once=n.low)
        for n in nodes(p, "Lit"):
            if n.type == "String" and re.search(r"(?i)microsoft\.jet\.oledb\.4\.0", n.value):
                hit(r, "OLD-05", n, p, "Jet 4.0", once="jet")
            if n.type == "String" and re.search(r"(?i)\bwindows\s*(95|98|me|nt|2000|xp|vista|7)\b|v(1\.[01]|2\.0)\.\d{4,5}", n.value):
                hit(r, "OLD-06", n, p, n.value[:60])
        for b in nodes(p, "Bin"):
            if b.op in ("<", "<=", "=", ">=", ">") and re.search(r"(?i)application\.version|osversion", show(b.l)) and isinstance(const(b.r), (int, float)) and const(b.r) < 16:
                hit(r, "OLD-06", b, p, show(b))
    for t in u.types:
        for f in t.fields:
            if f.init is not None and f.init.k == "Lit" and isinstance(f.init.value, str) and re.search(r"(?i)microsoft\.jet\.oledb\.4\.0", f.init.value):
                hit(r, "OLD-05", f.line, note="Jet 4.0", once="jet")
    for n, c in sorted(u.comments.items()):
        if re.search(r"UPGRADE_(ISSUE|WARNING|TODO)", c):
            hit(r, "OLD-07", n, note=c.strip()[:80], once="upgrade")
    if u.net:
        m = re.search(r"(?i)microsoft\.visualbasic\.compatibility|imports\s+vb\s*=|\bvb6\.\w+\(", code)
        if m:
            hit(r, "OLD-07", code[:m.start()].count("\n") + 1, note="library for old code", once="upgrade")


def branches(p):
    return 1 + len(nodes(p, "If", "For", "ForEach", "Do", "Catch")) + sum(max(0, len(s.cases) - 1) for s in nodes(p, "Select"))


def shape(s):
    try:
        return look.key(s)
    except RecursionError:
        return object()


def quality(r, u, project, code):
    if len(u.lines) > 3000:
        hit(r, "QLT-02", 1, note=f"{len(u.lines)} lines")
    for n, c in sorted(u.comments.items()):
        if re.search(r"(?i)\b(todo|fixme|hack|xxx)\b", c) and re.search(r"(?i)secur|passw|safe|login|check|limit|trip|interlock|encrypt|right|valid|remove before|error|data", c):
            hit(r, "QLT-07", n, note=c.strip()[:100])
    run_ = []
    for n in range(1, len(u.lines) + 2):
        c = u.comments.get(n) if u.lines[n - 1:n] and re.match(r"\s*'", u.lines[n - 1]) else None
        if c is not None and re.search(r"(?i)^\s*(dim|if|end\s+(if|sub|with)|for|next|set|call|else|loop|do|wend|exit|\w[\w.]*(\([^)]*\))?\s*=\s*\S|\w+\.\w+)", c) and not re.search(r"(?i)\b(the|this|is|are|and the|der|die)\b", c):
            run_.append(n)
            continue
        if len(run_) >= 8:
            hit(r, "QLT-14", run_[0], note=f"{len(run_)} lines")
        run_ = []
    if u.net and getattr(project, "whole_", None) is None:
        project.whole_ = "\n".join(whole(x) for x in project.units)
    every = project.whole_ if u.net else ""
    blocks = {}
    for t in u.types:
        for p in t.procs:
            if p.body is None:
                continue
            text = text_of(p)
            ways = branches(p)
            if ways > 25:
                hit(r, "QLT-01", p.line, p, f"{ways} ways")
            if p.end - p.line > 200 and p.kind != "script":
                hit(r, "QLT-02", p.line, p, f"{p.end - p.line} lines")
            if "private" in p.mods and p.kind in ("sub", "function") and not is_event(p) and not p.handles and not p.implements and len(re.findall(rf"(?i)\b{re.escape(p.name)}\b", every if u.net else code)) < 2 and not re.search(r"(?i)_\w*$", p.name[1:]) and "async" not in p.mods:
                hit(r, "QLT-03", p.line, p, f"{p.name} is never called")
            dead = next((s for s in stmts(p) if getattr(s, "reached", True) is False and s.k not in ("Label", "Exit", "Dim", "Resume", "Goto")), None)
            if dead is not None and p.kind != "script":
                hit(r, "QLT-03", dead, p)
            if not stmts(p) and is_event(p) and p.kind == "sub" and not any(p.line <= n <= p.end for n in u.comments):
                hit(r, "QLT-06", p.line, p)
            variables(r, u, t, p, text)
            for s in stmts(p):
                statement_quality(r, u, p, s, text)
            calls_itself(r, u, t, p)
            plain = [s for s in p.body.stmts if s.k not in ("Dim", "OnError", "Label", "Exit")]
            for k in range(len(plain) - 5):
                part = tuple(shape(x) for x in plain[k:k + 6])
                if part in blocks and blocks[part][0] is not p:
                    hit(r, "QLT-05", plain[k], p, f"the same 6 lines as in {blocks[part][0].name}", once=("copy", p.low))
                    break
                blocks.setdefault(part, (p, plain[k].line))
            numbers = [n for n in nodes(p, "Call") if n.low == "cells" and len(n.args) == 2 and n.args[1].k == "Lit" and isinstance(n.args[1].value, int) and n.args[1].value > 2]
            if len({n.args[1].value for n in numbers}) >= 4:
                hit(r, "QLT-13", numbers[0], p, "columns " + ", ".join(str(x) for x in sorted({n.args[1].value for n in numbers})[:6]))
            if getattr(u, "plant", False):
                for b in nodes(p, "Bin"):
                    if b.op in ("<", ">", "<=", ">=") and b.r.k == "Lit" and isinstance(b.r.value, (int, float)) and not isinstance(b.r.value, bool) and abs(b.r.value) > 20 and re.search(r"(?i)press|temp|level|speed|flow|current|voltage|torque", show(b.l)) and not (b.up is not None and b.up.k == "If" and any(f["line"] == b.line and f["rule"] == "VB-SAF-02" for f in r.items)):
                        hit(r, "QLT-13", b, p, show(b))


def variables(r, u, t, p, text):
    for d in nodes(p, "Dim"):
        for v in d.vars:
            if "static" in v.mods or v.low.startswith("_"):
                continue
            uses = [n for n in nodes(p, "Name", "Call") if n.low == v.low and (n.k == "Name" or n.target is None)]
            loop = any(name_of(x.var) == v.low for x in nodes(p, "For", "ForEach"))
            read = [n for n in uses if not (n.up is not None and n.up.k == "Assign" and n.up.left is n and n.up.op == "=")]
            others = re.findall(rf"(?i)\b{re.escape(v.name)}\b", text)
            if v.low in BUILTIN and not u.net:
                hit(r, "QLT-12", d, p, f"{v.name} is also a function of the language", [v.name])
            if not read and not loop and len(others) <= 1 + len(uses) and not v.new and "withevents" not in v.mods and not (v.init is not None and (v.init.k in ("New", "Call", "Await"))):
                hit(r, "QLT-04", d if not uses else uses[-1], p, f"{v.name} is never read", [v.name])


def statement_quality(r, u, p, s, text):
    if s.k == "If":
        v = val(s.cond)
        if v is not None and isinstance(v.const, bool) and s.cond.k != "Lit" and not v.flags & {"soft"} and all(n.k in ("Bin", "Un", "Lit") or n.k == "Name" and n.low in {v.low for d in nodes(p, "Dim") for v in d.vars} for n in s.cond.walk()) and reached(s) and not loops(s):
            hit(r, "QLT-08", s, p, f"{show(s.cond)} is always {v.const}")
        if not s.then.stmts and s.other is None and not s.single and not any(s.line < n < s.end for n in u.comments):
            hit(r, "QLT-06", s, p)
        if s.other is not None and s.then.stmts and same(s.then, s.other):
            hit(r, "QLT-11", s, p, "both parts do the same")
        seen, x = [s.cond], s
        while x.other is not None and len(x.other.stmts) == 1 and x.other.stmts[0].k == "If" and getattr(x.other.stmts[0], "chained", False):
            x = x.other.stmts[0]
            if any(same(x.cond, c) for c in seen):
                hit(r, "QLT-11", x, p, f"{show(x.cond)} was asked before")
            seen.append(x.cond)
        c = s.cond
        if c.k == "Bin" and c.op in ("and", "or", "andalso", "orelse", "=", "<", ">", "<=", ">=", "<>") and same(c.l, c.r) and not any(n.k == "Call" for n in c.walk()):
            hit(r, "QLT-08", s, p, show(c))
    if s.k == "Select":
        seen = []
        for c in s.cases:
            for x in c.tests:
                if any(same(x, y) for y in seen):
                    hit(r, "QLT-11", c, p, f"Case {show(x)} is there twice")
                seen.append(x)
    if s.k in ("For", "ForEach", "Do") and not s.body.stmts and not (s.k == "Do" and s.cond is not None) and not any(s.line < n < s.end for n in u.comments):
        hit(r, "QLT-06", s, p)
    if s.k == "Do":
        inner = list(s.body.walk())
        out = any(n.k in ("Exit", "Return", "Goto", "Throw", "End", "Continue0") for n in inner) or any(n.k == "Call" and n.low in ("quit", "end", "exit", "raise") for n in inner)
        if (s.cond is None or s.cond.k == "Lit" and bool(s.cond.value) != s.until) and not out:
            hit(r, "QLT-09", s, p)
        elif s.cond is not None and not out:
            names = {name_of(n) for n in s.cond.walk() if n.k in ("Name", "Field")} - {""}
            if names and all(n.k in ("Name", "Lit", "Bin", "Un") for n in s.cond.walk()):
                own = {v.low for d in nodes(p, "Dim") for v in d.vars}
                changed = {name_of(n.left) for n in inner if n.k == "Assign"} | {name_of(a) for n in inner if n.k == "Call" and n.low not in ("print", "write", "writeline", "msgbox") or n.k == "File" and n.name not in ("print", "write") for a in getattr(n, "args", ())} | {name_of(n.var) for n in inner if n.k in ("For", "ForEach")}
                if names <= own and not names & changed:
                    hit(r, "QLT-09", s, p, f"{', '.join(sorted(names))} never changes")


def calls_itself(r, u, t, p):
    for s in p.body.stmts:
        if s.k in ("If", "Select", "OnError", "Try", "Exit", "Return") or leaves(look.N("Block", s.line, stmts=[s])):
            if s.k in ("OnError",):
                continue
            break
        for e in s.walk():
            if e.k == "Call" and e.low == p.low and e.target is None and getattr(e, "goes", None) is p and p.kind in ("sub", "function"):
                hit(r, "QLT-10", e, p)
                return
        if s.k == "Assign" and p.kind in ("property let", "property set") and (name_of(s.left) in (p.low, "me." + p.low)):
            hit(r, "QLT-10", s, p)
            return


assert calls and kind and statement and ups and loops
