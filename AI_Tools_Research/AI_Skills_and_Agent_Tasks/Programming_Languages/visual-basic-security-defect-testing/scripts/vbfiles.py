"""Finds Visual Basic wherever it is kept: source files, forms, pages, script files, Office files and HMI files, and prepares each for the reader."""
import os
import re

import office
import vbmodel

SOURCE = {".bas", ".cls", ".frm", ".ctl", ".dob", ".dsr", ".pag", ".vb", ".vbs", ".vba", ".bcl", ".xba", ".bmo", ".bac", ".wsf", ".wsc", ".hta", ".asp", ".asa", ".aspx", ".ascx", ".asmx", ".ashx", ".master", ".inc", ".svb", ".mcl", ".rvb"}
WEB = {".html", ".htm"}
OFFICE = {".xls", ".xlsm", ".xlsb", ".xlam", ".xla", ".xlt", ".xltm", ".xlsx", ".xltx", ".doc", ".docm", ".dotm", ".dot", ".docx", ".dotx", ".ppt", ".pptm", ".potm", ".ppam", ".ppsm", ".ppa", ".otm", ".vsdm", ".vssm", ".vstm", ".vsd", ".dvb", ".swp", ".grf", ".gfx", ".pdl", ".mpp", ".mpt", ".pub"}
WORKBOOK = {".xls", ".xlsm", ".xlsb", ".xlam", ".xla", ".xlt", ".xltm", ".xlsx", ".xltx"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".vs", ".idea", "obj"}
OTHER_BASIC = re.compile(r"(?im)^\s*'?\$(include|dynamic|static|exeicon|versioninfo|unstable|resize|console)\s*:?|^\s*declare\s+(sub|function)\s+\w+[$%&!#]?\s*(\(|$)|^\s*_(title|delay|limit|dest|display|font|screenmove)\b")
BIG = 60_000_000


def text_of(raw):
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        s = raw.decode("utf-16", "replace")
    elif raw[:40].count(0) > 10 and raw[1:2] == b"\0":
        s = raw.decode("utf-16-le", "replace")
    else:
        try:
            s = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            s = raw.decode("cp1252", "replace")
    return s.replace("\r\n", "\n").replace("\r", "\n")


def header(unit):
    """What stands before the code in a form or class file: read the controls, and leave the lines out of the code."""
    lines = unit.lines
    k = 0
    while k < len(lines) and (not lines[k].strip() or re.match(r"(?i)\s*(VERSION\s+\d|Object\s*=|Class\s*$)", lines[k])):
        k += 1
    if k < len(lines) and re.match(r"(?i)\s*BEGIN\b", lines[k]) and unit.dialect in ("vb6", "vba"):
        deep, stack = 0, []
        while k < len(lines):
            s = lines[k].strip()
            m = re.match(r"(?i)Begin(?!Property)\s*(?:(\{[0-9A-F-]+\})|([\w.]+))?\s*(\w+)?", s)
            if re.match(r"(?i)BeginProperty\b", s):
                deep += 1
                stack.append(None)
            elif m and re.match(r"(?i)begin(\s|$)", s):
                deep += 1
                name = m[3] or ""
                row = (m[2] or m[1] or "class", {}, k + 1, next((x for x in reversed(stack) if x), ""))
                if name:
                    key = name.lower()
                    n = 1
                    while key in unit.controls:
                        n += 1
                        key = f"{name.lower()}#{n}"
                    unit.controls[key] = row
                stack.append(name.lower() or None)
            elif re.match(r"(?i)End(Property)?\s*$", s):
                deep -= 1
                if stack:
                    stack.pop()
                if deep <= 0:
                    k += 1
                    break
            elif "=" in s:
                a, _, b = s.partition("=")
                last = next((x for x in reversed(stack) if x), None)
                if last and stack and stack[-1] is not None and last in unit.controls:
                    unit.controls[last][1][a.strip().lower()] = re.sub(r"\s+'.*$", "", b.strip()).strip('"')
            k += 1
        unit.header = k
    elif k and re.match(r"(?i)\s*VERSION\s", "\n".join(lines[:k]) or " "):
        unit.header = k
    ext = os.path.splitext(unit.path)[1].lower()
    if unit.controls or ext in (".frm", ".ctl", ".dob", ".pag"):
        unit.top.kind = "form"
    elif ext == ".cls" or re.search(r"(?im)^VERSION 1\.0 CLASS", unit.source[:300]):
        unit.top.kind = "class"
    m = re.search(r'(?im)^Attribute\s+VB_Name\s*=\s*"([^"]+)"', unit.source)
    if m:
        unit.top.name = m[1]
        unit.top.low = m[1].lower()
    if unit.net:
        unit.top.name = ""


def pages(path, source, ext):
    """(source with the same line numbers and only the Visual Basic code, dialect, what kind of page), one for each side: server and browser."""
    out = []

    def keep(spans, dialect, kind, shown=()):
        rows, pos = [], 0
        for a, b, before, after in sorted(spans):
            if a < pos:
                continue
            rows.append(re.sub(r"[^\n]", "", source[pos:a]))
            rows.append(before + source[a:b] + after)
            pos = b
        rows.append(re.sub(r"[^\n]", "", source[pos:]))
        s = "".join(rows)
        if s.strip():
            out.append((s, dialect, kind))
    low = source.lower()
    if ext in (".asp", ".asa", ".inc"):
        lang = re.search(r'<%@[^%]*language\s*=\s*"?(\w+)', low)
        if lang and lang[1] in ("jscript", "javascript"):
            return []
        spans = []
        for m in re.finditer(r"<%(@|=)?(.*?)%>", source, re.S):
            if m[1] == "@":
                continue
            a, b = m.span(2)
            spans.append((a, b, "Response.Write (" if m[1] == "=" else "", "):" if m[1] == "=" else ":"))
        for m in re.finditer(r"(?is)<script\b([^>]*)>(.*?)</script>", source):
            if re.search(r"(?i)runat\s*=\s*[\"']?server", m[1]) and not re.search(r"(?i)javascript|jscript", m[1]):
                spans.append((*m.span(2), "", ""))
        keep(spans, "vbs", "asp")
    if ext in (".aspx", ".ascx", ".master", ".asmx", ".ashx"):
        head = re.search(r'<%@\s*(page|control|master|webservice|webhandler)\b[^%]*', low)
        if head and re.search(r'language\s*=\s*"(c#|cs|csharp)"', head[0]) or not head and "c#" in low[:400]:
            return []
        if not re.search(r"(?i)language\s*=\s*[\"']?(vb|visualbasic)", source) and re.search(r";\s*%>|\{\s*%>", source):
            return []
        if ext in (".asmx", ".ashx"):
            m = re.match(r"(?s)\s*<%@.*?%>", source)
            return [(re.sub(r"[^\n]", "", source[:m.end()]) + source[m.end():], "vbnet", "page")] if m and source[m.end():].strip() else []
        body = [(*m.span(1), "", "") for m in re.finditer(r"(?is)<script\b[^>]*runat\s*=\s*[\"']?server[^>]*>(.*?)</script>", source)]
        keep(body, "vbnet", "page")
        inline = [(*m.span(2), "Response.Write(" if m[1] == "=" else "Response.Write(Server.HtmlEncode(" if m[1] == ":" else "Response.Write(" if m[1] == "#" else "", ")) :" if m[1] == ":" else ") :" if m[1] else " :")
                  for m in re.finditer(r"(?s)<%(=|:|#)?(?![@$\-=:#])(.*?)%>", source)]
        keep(inline, "vbnet", "inline")
    if ext in (".wsf", ".wsc", ".hta", ".html", ".htm", ".asp", ".aspx", ".inc"):
        spans = []
        for m in re.finditer(r"(?is)<script\b([^>]*)>(.*?)</script>", source):
            if re.search(r"(?i)vbs(cript)?\b", m[1]) and not re.search(r"(?i)runat", m[1]):
                a, b = m.span(2)
                body = source[a:b]
                w = re.match(r"\s*(<!\[CDATA\[|<!--)", body)
                a += w.end() if w else 0
                w = re.search(r"(\]\]>|'?\s*-->)\s*$", body)
                b -= len(body) - w.start() if w else 0
                spans.append((a, b, "", ""))
        keep(spans, "vbs", "hta" if ext == ".hta" else "script file" if ext in (".wsf", ".wsc") else "browser")
    return out


def dialect_of(path, source, folder_is_vb6=False):
    ext = os.path.splitext(path)[1].lower()
    if ext in (".vb",):
        if not re.search(r"(?im)^\s*(imports|namespace|public|private|friend|partial|module|class|option|<|#region)\b", source) and re.search(r"(?i)hmiruntime|smarttags|item\.|createobject", source):
            return "vbs"
        return "vbnet"
    if ext in (".vbs", ".bmo", ".bac", ".rvb", ".mcl"):
        return "vbs"
    if ext in (".frm", ".ctl", ".dob", ".dsr", ".pag"):
        return "vba" if re.search(r"(?i)Begin\s+\{C62A69F0", source[:600]) else "vb6"
    if ext in (".bas", ".cls", ".vba", ".bcl", ".xba", ".svb"):
        if re.search(r"(?im)^\s*(Imports\s+\w|Namespace\s+\w|Public\s+(Class|Module)\s+\w)", source):
            return "vbnet"
        return "vb6" if folder_is_vb6 and ext != ".vba" else "vba"
    return "vbs"


def macro_xml(source):
    """A LibreOffice module (.xba): the code inside of the XML, with the same line numbers."""
    m = re.search(r"(?s)<script:module[^>]*>(.*)</script:module>", source)
    if not m:
        return source
    code = m[1]
    for a, b in (("&quot;", '"'), ("&apos;", "'"), ("&lt;", "<"), ("&gt;", ">"), ("&amp;", "&")):
        code = code.replace(a, b)
    return "\n" * source[:m.start(1)].count("\n") + code


def again(u):
    """The same file with the other branch of each #If."""
    x = vbmodel.parse(u.path, u.source, u.dialect, other=True)
    x.lines, x.page = u.lines, u.page
    for name in ("book", "module"):
        if hasattr(u, name):
            setattr(x, name, getattr(u, name))
    x.top.kind = u.top.kind
    return x


class Found:
    """What a folder holds."""
    def __init__(self):
        self.units, self.books, self.problems, self.binary = [], {}, [], []


def files(root):
    if os.path.isfile(root):
        yield root
        return
    for base, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for n in sorted(names):
            yield os.path.join(base, n)


def read(root):
    base = root if os.path.isdir(root) else os.path.dirname(root)
    f = Found()
    old = {os.path.dirname(p) for p in files(root) if p.lower().endswith((".vbp", ".vbg"))}

    def add(rel, source, dialect, kind=""):
        try:
            u = vbmodel.parse(rel, source, dialect)
        except (ValueError, RecursionError, IndexError, vbmodel.Bad) as exc:
            f.problems.append({"file": rel, "reason": f"{type(exc).__name__}: {exc}"})
            return None
        u.page = kind
        f.units.append(u)
        if u.problems:
            f.problems.append({"file": rel, "reason": f"read in part: {u.problems[0]}" + (f" and {len(u.problems) - 1} more" if len(u.problems) > 1 else "")})
        return u
    for path in files(root):
        ext = os.path.splitext(path)[1].lower()
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        try:
            size = os.path.getsize(path)
            if ext in OFFICE:
                if size > BIG:
                    f.problems.append({"file": rel, "reason": "larger than 60 MB"})
                    continue
                with open(path, "rb") as fh:
                    data = fh.read()
                try:
                    book = office.open_book(data)
                except Exception as exc:         # a damaged file must not stop the rest
                    f.problems.append({"file": rel, "reason": f"{type(exc).__name__}: {exc}"})
                    continue
                f.books[rel] = book
                for p in book.problems:
                    f.problems.append({"file": rel, "reason": p})
                if book.encrypted:
                    f.problems.append({"file": rel, "reason": "encrypted: open it with its password and save an unprotected copy in a private place"})
                for v in book.vba:
                    for p in v.problems:
                        f.problems.append({"file": rel, "reason": p})
                    for m in v.modules:
                        if re.search(r"(?m)^(?!Attribute\b)\s*\S", m["source"]):
                            u = add(f"{rel}!/{m['name']}.{'cls' if m['kind'] in ('class', 'document') else 'frm' if m['kind'] == 'form' else 'bas'}", m["source"], "vba")
                            if u is not None:
                                u.book, u.module = rel, m
                                u.top.kind = {"document": "document", "class": "class", "form": "form"}.get(m["kind"], "module")
                continue
            if ext not in SOURCE and ext not in WEB:
                if ext in (".exe", ".dll", ".ocx") and size < BIG:
                    f.binary.append(rel)
                elif ext == ".vbe" or ext == ".jse":
                    f.binary.append(rel)
                continue
            if size > 20_000_000:
                f.problems.append({"file": rel, "reason": "larger than 20 MB"})
                continue
            with open(path, "rb") as fh:
                raw = fh.read()
            if ext in WEB and not re.search(rb"(?i)<script[^>]*vbs", raw):
                continue
            s = text_of(raw)
            if s.count("\0") > 3:
                f.problems.append({"file": rel, "reason": "binary content"})
                continue
            if ext in (".asp", ".asa", ".inc", ".aspx", ".ascx", ".master", ".asmx", ".ashx", ".wsf", ".wsc", ".hta") or ext in WEB:
                for source, dialect, kind in pages(rel, s, ext):
                    if kind in ("page", "inline") and dialect == "vbnet":
                        source = "Partial Class Page_ : Inherits System.Web.UI.Page : " + source + "\nEnd Class" if kind == "page" and ext not in (".asmx", ".ashx") else source
                    u = add(rel, source, dialect, kind)
                    if u is not None:
                        u.lines = s.split("\n")
                continue
            if ext == ".xba":
                s = macro_xml(s)
            if ext == ".bas" and OTHER_BASIC.search(s):
                f.problems.append({"file": rel, "reason": "QuickBASIC or QB64, which is another language than Visual Basic; a person has to look"})
                continue
            add(rel, s, dialect_of(rel, s, os.path.dirname(path) in old))
        except OSError as exc:
            f.problems.append({"file": rel, "reason": f"{type(exc).__name__}: {exc}"})
    return base, f
