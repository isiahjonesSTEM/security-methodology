"""Checks on everything beside the source: workbooks and other Office files, Visual Basic projects, setup files, web folders and compiled programs."""
import os
import re

import binaries
import office
import vbfiles
from checks_sys import KEYLIKE, NOT_SECRET, OPEN_PLACES

ROUND = {0, 1, 2, 3, 4, 5, 10, 12, 24, 30, 31, 60, 100, 180, 360, 365, 1000, 3600, 86400, 1440, 0.5, 1000000, 90, 45, 7, 52, 16, 8, 6}
UNIT = re.compile(r"(?i)[\[(]\s*(mbar|bar|psi|kpa|mpa|°?\s?c|°?\s?f|k|mm|cm|m|in|ft|l/h|m3/h|gpm|l/min|kg/h|lb/h|kw|hp|w|a|ma|v|mv|s|ms|min|h)\s*[\])]")
GROUPS = [{"mbar", "bar", "psi", "kpa", "mpa"}, {"c", "f", "k"}, {"mm", "cm", "m", "in", "ft"}, {"l/h", "m3/h", "gpm", "l/min"}, {"kg/h", "lb/h"}, {"kw", "hp", "w"}, {"a", "ma"}, {"v", "mv"}, {"s", "ms", "min", "h"}]


def run(root, base, here, project, today):
    out = []

    def add(rule, file, line, code, note="", names=()):
        if not any(f["rule"] == rule and f["file"] == file and f["line"] == line and f["code"] == code[:300] for f in out):
            out.append({"rule": "VB-" + rule, "file": file, "line": line, "code": code[:300], "note": note[:400], "names": list(names)})
    for rel, b in here.books.items():
        container(add, rel, b)
        if any(s.cells for s in b.sheets):
            workbook(add, rel, b)
    if os.path.isdir(root):
        names = {os.path.relpath(p, base).replace(os.sep, "/"): p for p in vbfiles.files(root)}
        projects(add, base, names, here)
        for rel in here.binary:
            compiled(add, names[rel], rel, names)
        for u in here.units:
            if u.path.lower().endswith(".inc") and u.page == "asp":
                add("WEB-08", u.path, 1, u.path.rsplit("/", 1)[-1], "the server gives out .inc as text")
    elif root.lower().endswith((".exe", ".dll", ".ocx", ".vbe")):
        compiled(add, root, os.path.basename(root), {})
    elif root.lower().endswith((".vbp", ".vbproj")):
        projects(add, base, {os.path.basename(root): root}, here)
    return out


# Office files as such
def container(add, rel, b):
    for v in b.vba:
        for m in v.modules:
            body = "\n".join(s for s in m["source"].split("\n") if not re.match(r"\s*Attribute\b", s))
            low = m["source"].lower()
            odd = [t for t in m["cache_text"] if re.search(r"(?i)https?://|\.exe\b|powershell|cmd(\.exe)?\s|wscript|createobject|\.vbs\b|urldownload|\bshell\b", t) and t.strip().lower() not in low]
            if odd and (not body.strip() or len(odd) > 1):
                add("OFF-02", rel, 1, f"module {m['name']}", "the stored code has texts that the source does not have: " + "; ".join(x[:40] for x in odd[:2]))
        for n in v.hidden + v.stray:
            add("OFF-03", rel, 1, f"module {n}", "not listed in the project, so the editor does not show it")
        if v.has_password:
            add("OFF-05", rel, 1, "password of the VBA project", "the source is readable without it")
        for x in v.refs:
            m = re.search(r"#([^#]*\.(?:dll|tlb|olb|ocx|xla|xlam|xlsm|dotm?|exe))(?:#|$)", x, re.I) or re.search(r"\*\\[A-Z](.*\.(?:xla|xlam|xlsm|xls|dotm?))$", x, re.I)
            if m and re.search(r"(?i)\\users\\|\\documents and settings\\|^\\\\|desktop|\\temp\\", m[1]):
                add("OFF-21", rel, 1, m[1], "reference on a private path")
    if any(m["source"].strip() for v in b.vba for m in v.modules if re.search(r"(?mi)^\s*(public |private )?(sub|function)\b", m["source"])) and not b.signed:
        add("OFF-06", rel, 1, os.path.basename(rel), "no signature")
    for s in b.sheets:
        if s.kind == "macro":
            add("OFF-04", rel, 1, f"sheet {s.name}", s.state)
    for part, kind, to in b.templates:
        if re.match(r"(?i)(https?:|file://[^/]|\\\\|file:\\\\)", to) and kind != "image" or kind == "oleObject":
            add("OFF-08", rel, 1, to, kind)
    for part in b.ole:
        if not re.search(r"(?i)\.(xlsx|docx|pptx|vsdx|xls|doc)$", part):
            add("OFF-09", rel, 1, part)
    for part, text in b.custom:
        m = re.search(r"onLoad\s*=\s*\"([^\"]+)\"", text)
        if m:
            add("OFF-01", rel, 1, f"onLoad={m[1]}", "the ribbon starts this macro")


def args_of(formula, start):
    """The arguments of the function whose bracket opens at start."""
    out, deep, quoted, now = [], 0, False, start + 1
    for k in range(start, len(formula)):
        c = formula[k]
        if c == '"':
            quoted = not quoted
        if quoted:
            continue
        if c in "({":
            deep += 1
        elif c in ")}":
            deep -= 1
            if deep == 0:
                out.append(formula[now:k])
                return out
        elif c == "," and deep == 1:
            out.append(formula[now:k])
            now = k + 1
    return out


def bare(formula):
    return re.sub(r"\"(?:[^\"]|\"\")*\"", '""', formula)


def workbook(add, rel, b):
    def at(rule, s, c, note="", code=None):
        add(rule, rel, c.row if c is not None else 1, code or (f"{s.name}!{c.ref} ={c.formula}" if c is not None and c.formula is not None else f"{s.name}!{c.ref} {c.value}" if c is not None else s.name), note)
    if b.calc.get("calcMode") == "manual":
        add("XLS-09", rel, 1, "calcMode=manual", "calculation by hand")
    if b.calc.get("iterate") in ("1", "true"):
        add("XLS-09", rel, 1, "iterate=1", "iteration is on, so a circle is not reported")
    if b.calc.get("fullPrecision") in ("0", "false"):
        add("XLS-10", rel, 1, "fullPrecision=0")
    if b.calc.get("date1904"):
        add("XLS-19", rel, 1, "date1904=1")
    for n, to in b.external:
        add("XLS-05", rel, 1, to)
    for name, text, load, saved, every in b.connections:
        secret = re.search(r"(?i)(?:password|pwd)\s*=\s*([^;\s]+)", text)
        if secret and not NOT_SECRET.match(secret[1]) or saved:
            add("XLS-15", rel, 1, f"connection {name}", "with a password")
        elif load:
            add("XLS-15", rel, 1, f"connection {name}", "refreshes when the file opens")
    for name, (text, hidden) in b.names.items():
        if name.startswith("_xlnm."):
            continue
        if "#REF!" in text:
            add("XLS-16", rel, 1, f"{name} = {text}", "points to nothing")
        elif hidden and not name.startswith("_"):
            add("XLS-16", rel, 1, f"{name} = {text}", "hidden name")
        elif re.search(r"\[\d+\]|\.xls", text):
            add("XLS-16", rel, 1, f"{name} = {text}", "points to another file")
    formulas = [(s, c) for s in b.sheets for c in s.cells.values() if c.formula is not None]
    every = " ".join(bare(c.formula) for _, c in formulas)
    words = " ".join(str(c.value) for s in b.sheets for c in s.cells.values() if c.kind == "text") + " " + " ".join(s.name for s in b.sheets) + " " + rel
    for s in b.sheets:
        if s.kind != "sheet":
            continue
        used = re.search(rf"(?i)(?:'{re.escape(s.name)}'|\b{re.escape(s.name)})!", " ".join(c.formula for x, c in formulas if x is not s))
        if s.state != "visible" and (used or s.state == "veryHidden"):
            at("XLS-06", s, None, "very hidden" if s.state == "veryHidden" else "hidden, and other sheets use it")
        elif any(re.search(rf"(?<![\w!]){office.col_letters(k)}\$?\d", every) for k in s.hidden_cols[:20]):
            at("XLS-06", s, None, f"hidden column {office.col_letters(s.hidden_cols[0])} is used")
        sheet(at, s, b)
    many = [c for _, c in formulas]
    if len(many) >= 20 and not re.search(r"(?i)\b(version|revision|rev\.?\s*\d|change log|changes|änderung)\b", words):
        add("XLS-20", rel, 1, os.path.basename(rel), f"{len(many)} formulas")
    if re.search(r"(?i)\bsil\s?[1-4]?\b|trip point|safety limit|proof test|\blopa\b|\bpfd\b|safety function", words) and many:
        locked = b.protection is not None or all(s.protected for s in b.sheets if s.cells)
        if not locked or not re.search(r"(?i)checked by|verified by|reviewed by|approved by|geprüft", words):
            add("SAF-12", rel, 1, os.path.basename(rel), "no lock" if not locked else "no name of a second person")


def sheet(at, s, b):
    cells = s.cells
    form = {k: office.relative(c.formula, c.row, c.col) for k, c in cells.items() if c.formula is not None}
    errors = [c for c in cells.values() if c.kind == "error"]
    for c in errors[:5]:
        at("XLS-01", s, c, str(c.value) + (f"; {len(errors)} cells in this sheet" if len(errors) > 1 else ""))
    seen_literal, seen_volatile, texted = set(), set(), 0
    head = {}
    for (r, k), c in cells.items():
        if c.kind == "text" and k not in head or c.kind == "text" and r < head[k][0]:
            m = UNIT.search(str(c.value))
            if m:
                head[k] = (r, re.sub(r"[°\s]", "", m[1].lower()))
    numbers = {k for k, c in cells.items() if c.kind == "number" and c.value is not None}
    referred = set()
    for (r, k), c in cells.items():
        f = c.formula
        if f is None:
            if c.kind == "text" and re.fullmatch(r"\s*-?\d+([.,]\d+)?\s*", str(c.value)) and texted < 3 and ((r - 1, k) in numbers or (r + 1, k) in numbers):
                texted += 1
                at("XLS-12", s, c)
            if c.kind == "number":
                for a, d in (((r - 1, k), (r + 1, k)), ((r, k - 1), (r, k + 1))):
                    if a in form and form.get(a) == form.get(d):
                        at("XLS-03", s, c, f"the cells beside it calculate ={cells[a].formula}")
                        break
            continue
        plain = bare(f)
        mine = form[r, k]
        for a, d, e in (((r - 1, k), (r + 1, k), ((r - 2, k), (r + 2, k))), ((r, k - 1), (r, k + 1), ((r, k - 2), (r, k + 2)))):
            if form.get(a) is not None and form.get(a) == form.get(d) != mine and any(form.get(x) == form[a] for x in e):
                at("XLS-02", s, c, f"its neighbor calculates ={cells[a].formula}")
                break
        nums = [float(x) for x in re.findall(r"(?<![\w.$:])(\d+(?:\.\d+)?)(?![\w.:!(])", re.sub(r"(?i)\b(round\w*|vlookup|hlookup|index|match|offset|left|right|mid|choose|text|date|time|small|large|substitute|address|mround|ceiling\w*|floor\w*)\((?:[^()]|\([^()]*\))*\)", "", re.sub(r"'[^']*'!|\w+!", "", plain)))]
        odd = [x for x in nums if x not in ROUND]
        if odd and (tuple(odd), mine) not in seen_literal and re.search(r"[-+*/<>=^]", plain):
            seen_literal.add((tuple(odd), mine))
            at("XLS-04", s, c, ", ".join(f"{x:g}" for x in odd[:4]))
        if re.search(r"\[[^\]]+\.xls\w?\]|\[\d+\]", plain):
            at("XLS-05", s, c)
        for m in re.finditer(r"(?i)\b(vlookup|hlookup|match)\(", plain):
            a = args_of(plain, m.end() - 1)
            exact = len(a) > (3 if "lookup" in m[1].lower() else 2) and a[-1].strip().upper() in ("FALSE", "0", "FALSE()")
            if not exact:
                at("XLS-11", s, c)
        if re.search(r"(?i)\b(webservice|rtd|call|register\.id|filterxml)\(|\w+\|[^|!]*!|\bhyperlink\(\s*\"\"", plain) and not re.search(r"(?i)hyperlink\(\s*\"#", f):
            at("XLS-14", s, c)
        m = re.search(r"(?i)\b(now|today|rand|randbetween|offset|indirect)\(", plain)
        if m and re.search(r"[-+*/<>]|sum|average|max|min|indirect|offset|rand", plain, re.I) and (m[1].lower(), mine) not in seen_volatile:
            seen_volatile.add((m[1].lower(), mine))
            at("XLS-21", s, c, m[1].upper())
        for m in re.finditer(r"(?i)\b(sum|average|max|min|count)\(\s*([A-Z]{1,3})\$?(\d+):([A-Z]{1,3})\$?(\d+)\s*\)", plain):
            a, top, d, low = office.col_number(m[2].upper()), int(m[3]), office.col_number(m[4].upper()), int(m[5])
            if a == d == k and r > low:
                left = [x for x in range(low + 1, r) if (x, a) in numbers]
                if left and len(left) == r - low - 1 or (top - 1, a) in numbers and (top - 2, a) in numbers:
                    at("XLS-17", s, c, f"row {left[0] if left else top - 1} is left out")
        if len(re.findall(r"(?i)\bif\(", plain)) >= 5 or re.search(r"(?i)\biferror\(.*,\s*(0|\"\")\s*\)", plain):
            at("XLS-18", s, c)
        cols = {office.col_number(x.upper()) for x in re.findall(r"(?<![A-Za-z!$'])\$?([A-Z]{1,3})\$?\d+", plain)}
        units = {head[x][1] for x in cols if x in head}
        for g in GROUPS:
            both = units & g
            if len(both) > 1 and re.search(r"[-+<>=]|max|min|sum|average", plain, re.I) and not nums:
                at("XLS-13", s, c, " and ".join(sorted(both)))
        for m in office.REF.finditer(plain):
            if "!" not in plain[:m.start()][-1:]:
                referred.add((int(m[4]), office.col_number(m[2])))
    inputs = [cells[x] for x in sorted(referred) if x in cells and cells[x].formula is None and cells[x].kind == "number"]
    if inputs and not s.validated and len(form) >= 3:
        at("XLS-08", s, inputs[0], f"{len(inputs)} input cells")
    if s.protected is None and form and re.search(r"(?i)set\s?point|limit|trip|calc|alarm|parameter|recipe|sil\b", s.name + " " + " ".join(str(c.value) for c in list(cells.values())[:60] if c.kind == "text")):
        at("XLS-07", s, None, f"{len(form)} formulas")


# Visual Basic projects, setup files and web folders
def lines_of(path):
    with open(path, "rb") as fh:
        return vbfiles.text_of(fh.read(3_000_000)).split("\n")


def projects(add, base, names, here):
    from legacy import PARTS
    lower = {n.lower() for n in names}
    pages = [n for n in lower if n.endswith((".asp", ".aspx"))]
    for rel, path in names.items():
        low = rel.lower()
        ext = os.path.splitext(low)[1]
        if ext == ".vbp":
            rows = lines_of(path)
            data = {}
            for n, s in enumerate(rows, 1):
                k, _, v = s.partition("=")
                data.setdefault(k.strip().lower(), (v.strip().strip('"'), n, s))
                if k.strip().lower() in ("reference", "object"):
                    for rx, name, only in PARTS:
                        if re.search(rx, s, re.I) and (only is None or re.search(only, s)):
                            add("OLD-02", rel, n, s, name)
                    m = re.search(r"#([^#]*\.(?:dll|tlb|olb|ocx))", s, re.I)
                    if m and re.search(r"(?i)\\users\\|\\documents and settings\\|^\\\\|desktop|\\temp\\", m[1]):
                        add("BLD-02", rel, n, s, "private path")
                if re.search(r"(?i)(password|pwd)\s*=\s*[^;\s\"]{3,}|/user:\S+\s+\S+", s) or re.search(r"(?i)\\(users|documents and settings)\\(?!public|all users)\w+", s) and k.strip().lower() not in ("reference", "object"):
                    add("BLD-03", rel, n, re.sub(r"(?i)((?:password|pwd)\s*=\s*|/user:\S+\s+)[^;\s\"]+", r"\1<hidden>", s))
            add("OLD-01", rel, 1, rows[0], data.get("type", ("",))[0])
            for key, what in (("boundscheck", "array borders"), ("overflowcheck", "overflow"), ("flpointcheck", "floating point")):
                if key in data and data[key][0] not in ("0", ""):
                    add("BLD-01", rel, data[key][1], data[key][2], what)
            kind = data.get("type", ("",))[0].lower()
            if kind in ("oledll", "oleexe", "control") and data.get("compatiblemode", ("0", 0, ""))[0] != "2":
                add("BLD-05", rel, data.get("compatiblemode", ("", 1, ""))[1] or 1, data.get("compatiblemode", ("", 1, "CompatibleMode is missing"))[2] or "CompatibleMode is missing")
            version = [data.get(k, ("0",))[0] for k in ("majorver", "minorver", "revisionver")]
            if version in (["1", "0", "0"], ["0", "0", "0"]) and data.get("autoincrementver", ("0",))[0] == "0":
                add("BLD-06", rel, data.get("majorver", ("", 1))[1], "version " + ".".join(version))
        elif ext == ".vbproj":
            text = "\n".join(lines_of(path))

            def where(rx):
                m = re.search(rx, text)
                return text[:m.start()].count("\n") + 1 if m else None
            m = where(r"(?i)<OptionStrict>\s*Off")
            if m or not where(r"(?i)<OptionStrict>\s*On"):
                add("DOT-01", rel, m or 1, "OptionStrict", "off" if m else "not set, so it is off")
            m = where(r"(?i)<RemoveIntegerChecks>\s*true")
            if m:
                add("DOT-02", rel, m, "RemoveIntegerChecks")
        elif ext in (".bat", ".cmd", ".lst", ".iss", ".nsi"):
            for n, s in enumerate(lines_of(path), 1):
                m = re.search(r"(?i)regsvr32(?:\.exe)?\s+(?:/\w+\s+)*\"?([^\"\s]+)", s)
                if m and (OPEN_PLACES.match(m[1]) or not re.match(r"[A-Za-z]:|%|\{", m[1])):
                    add("BLD-04", rel, n, s.strip())
        elif ext in (".bak", ".old", ".mdb", ".accdb", ".orig", ".sql", ".udl") and any(p.rsplit("/", 1)[0] == low.rsplit("/", 1)[0] or low.startswith(p.rsplit("/", 1)[0] + "/") if "/" in p else True for p in pages):
            add("WEB-08", rel, 1, os.path.basename(rel), "in a web folder")
        elif ext in (".pdb", ".dbg") and any(n.endswith((".exe", ".dll")) and os.path.dirname(n) == os.path.dirname(low) for n in lower):
            add("BLD-07", rel, 1, os.path.basename(rel), "symbols beside the program")
        elif ext in (".log", ".vbw", ".ini") and ext != ".vbw":
            for n, s in enumerate(lines_of(path)[:3000], 1):
                m = re.search(r"(?i)\b(password|pwd|kennwort)\s*[=:]\s*(\S{3,})", s)
                if m and not NOT_SECRET.match(m[2]):
                    add("BLD-03", rel, n, s[:m.start(2)] + "<hidden>")
                    break


def compiled(add, path, rel, names):
    with open(path, "rb") as fh:
        data = fh.read(vbfiles.BIG)
    if rel.lower().endswith((".vbe", ".jse")):
        add("WSH-02", rel, 1, os.path.basename(rel), "encoded script; its source is not visible")
        return
    try:
        pe = binaries.Pe(data)
    except (ValueError, IndexError, binaries.struct.error):
        return
    made = pe.basic
    if not made:
        return
    stem = os.path.splitext(os.path.basename(rel))[0].lower()
    source = any(n.lower().endswith((".vbp", ".vbproj")) for n in names)
    if not source:
        add("BIN-01", rel, 1, stem, made)
    if made != "Visual Basic .NET":
        if not pe.flags & 0x40 or not pe.flags & 0x100:
            add("BIN-02", rel, 1, stem, ", ".join(x for x, bit in (("no ASLR", 0x40), ("no DEP", 0x100)) if not pe.flags & bit))
        add("BIN-04", rel, 1, stem, made + (", 16 bit" if pe.bits == 16 else ""))
    if not pe.signed:
        add("BLD-04", rel, 1, stem, "no signature")
    for t in pe.texts():
        m = re.search(r"(?i)\b(?:password|pwd)\s*=\s*([^;\s]{3,})", t)
        if m and not NOT_SECRET.match(m[1]) or KEYLIKE.search(t):
            add("BIN-03", rel, 1, stem, "password or key inside of a text")
            break
