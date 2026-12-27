"""Reads the exports of PLC platforms, and says what to export where a project file cannot be read. Used by never_list.py.

It opens files only. It needs no engineering software and never connects to a controller. What it does not know is refused or named, never guessed.
"""
import json
import os
import re
import xml.etree.ElementTree as ET

import drawings as D
import makers as M

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "..", "assets", "platforms.json"), encoding="utf-8") as _fh:
    TABLE = json.load(_fh)
BOOK, LANGUAGES = TABLE["platforms"], {"LD": "Ladder", "FBD": "Function blocks", "SFC": "Charts (SFC)", "ST": "Structured Text", "IL": "Instruction List"}
CLOSED = {x: p for p in BOOK for x in p["project_files"]}


class Closed(Exception):
    """A file that cannot be read here. The text says what to export instead."""


tag = lambda e: e.tag.rpartition("}")[2]
kids = lambda e, *names: [x for x in e if tag(x) in names]
under = lambda e, *names: [x for x in e.iter() if tag(x) in names]
END = {"PROGRAM": "END_PROGRAM", "FUNCTION_BLOCK": "END_FUNCTION_BLOCK", "FUNCTION": "END_FUNCTION", "METHOD": "END_METHOD", "ORGANIZATION_BLOCK": "END_ORGANIZATION_BLOCK"}


def coil(name, storage="none"):
    return json.dumps({"name": name, "storage": storage})


def head(text):
    m = re.search(r"^\s*(PROGRAM|FUNCTION_BLOCK|FUNCTION|METHOD)\b", re.sub(r"\(\*.*?\*\)|//[^\n]*", lambda m: re.sub(r"[^\n]", " ", m[0]), text, flags=re.S), re.M | re.I)
    return m[1].upper() if m else None


# ---------- TwinCAT: a POU for each file, declaration and code apart
def twincat(root):
    out = []
    for p in under(root, "POU", "GVL", "DUT"):
        for o in [p] + under(p, "Method", "Action", "Transition", "Get", "Set"):
            decl = next((x.text or "" for x in kids(o, "Declaration")), "")
            body = next(iter(kids(o, "Implementation")), None)
            place = p.get("Name") + ("" if o is p else "." + (o.get("Name") or tag(o)))
            if body is None:
                continue
            st = next(iter(kids(body, "ST")), None)
            if st is None:
                out.append(("unread", place, f"{', '.join(tag(x) for x in body) or 'nothing'} of TwinCAT. Export it as PLCopen XML"))
            elif (st.text or "").strip() or o is p:
                h = head(decl)
                out.append(("st", place, decl + "\n" + (st.text or "") + (f"\n{END[h]}" if h else "")))
    return out


# ---------- PLCopen XML: CODESYS and its family, OpenPLC, and others
def plcopen(root):
    out = []
    for p in under(root, "pou"):
        for e in p.iter():
            if tag(e) in ("coil", "outVariable", "step", "transition", "selectionDivergence", "simultaneousDivergence", "simultaneousConvergence", "jumpStep", "action"):
                name = next(((x.text or "").strip() for x in e.iter() if tag(x) in ("variable", "expression") and x.text), "") or e.get("name") or e.get("targetName") or ""
                out.append((tag(e), p.get("name"), json.dumps({"name": name, "storage": e.get("storage", "none"), "id": e.get("localId"), "from": [x.get("refLocalId") for x in e.iter() if tag(x) == "connection"]})))
            elif tag(e) == "ST":
                out.append(("st", p.get("name"), "".join(e.itertext())))
            elif tag(e) == "IL":
                out.append(("il", p.get("name"), "".join(e.itertext())))
    return out


def iec10(root):
    """IEC 61131-10, which is not compatible with the older PLCopen XML. What is not fully understood is named as not read."""
    out = []
    kind = lambda e: next((v for k, v in e.attrib.items() if k.rpartition("}")[2] == "type"), "")
    for p in under(root, "Program", "FunctionBlock", "Function", "Method", "Action"):
        name = p.get("name") or tag(p)
        for body in [b for k in p if tag(k) in ("MainBody", "Body") for b in ([k] + list(k)) if tag(b) == "BodyContent"]:
            lang, found = kind(body).rpartition(":")[2] or "a language", False
            for st in kids(body, "ST"):
                out, found = out + [("st", name, "".join(st.itertext()))], True
            for t in kids(body, "IL"):
                out, found = out + [("il", name, "".join(t.itertext()))], True
            if lang == "LD":
                for n, r in enumerate(under(body, "Rung"), 1):
                    for c in [x for x in under(r, "LdObject") if kind(x).rpartition(":")[2] == "Coil"]:
                        if c.get("operand") and c.get("latch", "none") in ("none", "set", "reset"):
                            out, found = out + [("coil", f"{name} rung {n}", coil(c.get("operand"), c.get("latch", "none")))], True
                        else:
                            out.append(("unread", f"{name} rung {n}", "a coil in a form that this reader does not know"))
            if not found:
                out.append(("unread", name, f"{lang} in IEC 61131-10"))
    return out


# ---------- Rockwell
def l5x(root):
    out = []
    for r in root.iter("Routine"):
        for n, rung in enumerate(r.iter("Rung")):
            out.append(("rung", f"{r.get('Name')} rung {rung.get('Number', n)}", (rung.findtext("Text") or "").strip()))
        st = "\n".join((x.text or "") for x in r.iter("Line"))
        if st.strip():
            out.append(("st", r.get("Name"), st))
        for e in under(r, "ORef"):
            out.append(("outVariable", r.get("Name"), coil(e.get("Operand"))))
        if r.get("Type") == "SFC":
            out += [("step", r.get("Name"), json.dumps({"name": e.get("Operand"), "storage": "none", "id": e.get("ID"), "from": []})) for e in under(r, "Step")]
            out += [("transition", r.get("Name"), json.dumps({"name": "", "storage": "none", "id": None, "from": [e.get("FromID")]})) for e in under(r, "DirectedLink")]
            out += [("st", r.get("Name"), "\n".join(x.text or "" for x in under(a, "Line"))) for a in under(r, "Action")]
    return out


def l5k(text):
    out = []
    for m in re.finditer(r"^\s*(ST_|FBD_|SFC_)?ROUTINE\s+(\w+)(.*?)^\s*END_(?:ST_|FBD_|SFC_)?ROUTINE\b", text, re.S | re.M):
        if m[1] == "ST_":
            out.append(("st", m[2], "\n".join(x.strip()[1:] for x in m[3].splitlines() if x.strip().startswith("'"))))
        elif m[1]:
            out.append(("unread", m[2], f"{m[1][:3]} of Rockwell"))
        else:
            out += [("rung", f"{m[2]} rung {n}", x.strip()) for n, x in enumerate(re.findall(r"^\s*N:\s*(.*?;)\s*$", m[3], re.S | re.M))]
    return out


# ---------- Siemens
def operand(a):
    s = next(iter(kids(a, "Symbol")), None)
    if s is not None:
        return ".".join(x.get("Name") + ("[" + ",".join(operand(i) for i in kids(x, "Access")) + "]" if kids(x, "Access") else "") for x in kids(s, "Component"))
    for d in kids(a, "Address"):
        n = int(d.get("BitOffset", 0))
        return f"%{ {'Input': 'I', 'Output': 'Q', 'Memory': 'M'}.get(d.get('Area'), d.get('Area'))}{n // 8}.{n % 8}"
    for c in kids(a, "Constant"):
        return next((x.text or "" for x in kids(c, "ConstantValue")), c.get("Name") or "")
    return ""


def scl_text(e):
    out = []
    for x in e:
        t = tag(x)
        if t == "Token":
            out.append(x.get("Text", ""))
        elif t == "Text":
            out.append(x.text or "")
        elif t == "Blank":
            out.append(" " * int(x.get("Num", 1)))
        elif t == "NewLine":
            out.append("\n" * int(x.get("Num", 1)))
        elif t == "Access":
            deep = kids(x, "Instruction", "CallInfo")
            out.append((deep[0].get("Name") or "") + scl_text(deep[0]) if deep else operand(x))
        elif t == "Parameter":
            out.append((x.get("Name") or "") + scl_text(x))
        elif t in ("Instance",):
            out.append(".".join(c.get("Name") for c in kids(x, "Component")))
    return "".join(out)


def simatic(root):
    out = []
    for b in [x for x in root.iter() if re.match(r"SW\.Blocks\.(FB|FC|OB)$", tag(x))]:
        name = next((x.text for x in under(b, "Name") if x.text), "block")
        for n, u in enumerate(under(b, "SW.Blocks.CompileUnit"), 1):
            place = f"{name} network {n}"
            for st in under(u, "StructuredText"):
                out.append(("st", place, scl_text(st)))
            for g in under(u, "Graph"):
                out += [("step", place, json.dumps({"name": x.get("Name"), "storage": "none", "id": x.get("Number"), "from": []})) for x in under(g, "Step")]
                out += [("transition", place, json.dumps({"name": "", "storage": "none", "id": None, "from": [y.get("Number")]})) for x in under(g, "NodeFrom") for y in under(x, "StepRef")]
            for st in under(u, "StatementList", "Graph"):
                out.append(("unread", place, ("the actions and conditions of GRAPH" if tag(st) == "Graph" else "STL of TIA Portal") + (". Export the block as an .awl source" if tag(st) == "StatementList" else "")))
            for net in under(u, "FlgNet"):
                name_of = {a.get("UId"): a for a in under(net, "Access")}
                parts = {p.get("UId"): p for p in under(net, "Part", "Call")}
                pins, rail = {}, set()
                for w in under(net, "Wire"):
                    ends = [("rail",) if tag(x) == "Powerrail" else ("id", x.get("UId")) if tag(x) == "IdentCon" else ("pin", x.get("UId"), x.get("Name")) for x in w]
                    ids = [x[1] for x in ends if x[0] == "id" and x[1] in name_of]
                    for x in ends:
                        if x[0] == "pin":
                            if ids:
                                pins[x[1], x[2].lower()] = ids[0]
                            if ("rail",) in ends:
                                rail.add((x[1], x[2].lower()))
                for uid, p in parts.items():
                    kind, to = p.get("Name"), pins.get((uid, "operand"))
                    target = operand(name_of[to]) if to else ""
                    if tag(p) == "Call":
                        what = next((c.get("Name") for c in kids(p, "CallInfo")), "block")
                        if (uid, "en") not in rail and any(x.get("UId") == uid and (x.get("Name") or "").lower() == "en" for x in under(net, "NameCon")):
                            out.append(("ask", place, json.dumps(["WRITE-03", f"{what} is only called sometimes. What do its outputs do in between?"])))
                    elif kind in ("Coil", "SCoil", "RCoil") and target:
                        out.append(("coil", place, coil(target, {"SCoil": "set", "RCoil": "reset"}.get(kind, "none"))))
                    elif kind in ("Sr", "Rs") and target:
                        out += [("coil", place, coil(target, "set")), ("coil", place, coil(target, "reset"))]
                    elif kind == "Div":
                        d = pins.get((uid, "in2"))
                        if d and not kids(name_of[d], "Constant"):
                            out.append(("ask", place, json.dumps(["VALUE-08", f"DIV by {operand(name_of[d])}: what if it is zero?"])))
    return out


M.ST_of = lambda e: scl(scl_text(e))


def scl(text):
    """SCL sources as plain Structured Text, line for line. Timers with an instance of their own get the form of the standard."""
    text = text.replace("\r", "")
    keep = re.split(r"('(?:[^'\n])*'|//[^\n]*|\(\*.*?\*\))", text, flags=re.S)
    for i in range(0, len(keep), 2):
        x = re.sub(r'"([^"\n]+)"', lambda m: re.sub(r"\W", "_", m[1]), keep[i])
        x = re.sub(r"(?<!\w)#(?=[A-Za-z_])", "", x)
        x = re.sub(r"([\w.]+)\s*([-+*/])=\s*([^;]+);", r"\1 := \1 \2 (\3);", x)
        x = re.sub(r"^[ \t]*(?:VERSION|TITLE|AUTHOR|FAMILY|NAME)[ \t]*[:=][^\n]*$|^[ \t]*(?:BEGIN|NON_RETAIN|KNOW_HOW_PROTECT|(?:END_)?REGION\b[^\n]*)[ \t]*$", "", x, flags=re.M | re.I)
        x = re.sub(r"\b(TON|TOF|TP)_TIME\b", r"\1", x)
        for n, t in re.findall(r"(\w+)\.(TON|TOF|TP)\s*\(", x):
            x = re.sub(rf"\b{n}\.{t}\s*\(", f"{n}(", x)
            x = re.sub(rf"(\b{n}\s*(?:\{{[^}}]*\}})?\s*:\s*)IEC_TIMER\b", rf"\1{t}", x)
        keep[i] = re.sub(r"\b(END_)?ORGANIZATION_BLOCK\b", lambda m: (m[1] or "") + "PROGRAM", x, flags=re.I)
    return "".join(keep)


def awl(text):
    """Statement lists of STEP 7, in German or international mnemonics. L is local data, so it is no output."""
    out, n, place = [], 0, "start"
    code = re.split(r"^\s*(?:AWL-Code|BEGIN)\s*$", text, maxsplit=1, flags=re.M)[-1]
    for line in code.splitlines():
        line = line.split("//")[0].strip().rstrip(";").strip()
        if re.match(r"(NETWORK|Netzwerk)\b", line, re.I):
            n += 1
            place = f"network {n}"
            continue
        m = re.match(r"(?:\w+\s*:\s*)?(=|S|R|/I|/D|/R|CC)(?:\s+(.+)|$)", line)
        if not m:
            continue
        op, to = m[1], re.sub(r"\s+", " ", (m[2] or "").strip().strip('"').lstrip("#"))
        bit = re.match(r"(?:[AEIQM]|DBX|DB\d+\.DBX)\s?\d+\.\d+$", to)
        if "[" in to or re.match(r"L\s?\d", to):       # an address that is only known at run time, or local data
            continue
        if op == "=" and to:
            out.append(("coil", place, coil(to)))
        elif op in "SR" and to and (bit or re.match(r"[A-Za-z_][\w. ]*$", to) and not re.match(r"[TZC]\s?\d+$", to)):
            out.append(("coil", place, coil(to, "set" if op == "S" else "reset")))
        elif op.startswith("/"):
            out.append(("ask", place, json.dumps(["VALUE-08", f"{op}: a division. What if the divisor is zero?"])))
        elif op == "CC":
            out.append(("ask", place, json.dumps(["WRITE-03", f"{to} is only called sometimes. What do its outputs do in between?"])))
    return out


# ---------- Instruction List, OpenPLC Editor, and the mnemonics of AutomationDirect
def il(place, text):
    out = []
    for line in re.sub(r"\(\*.*?\*\)", " ", text, flags=re.S).splitlines():
        m = re.match(r"\s*(?:\w+\s*:\s*)?(STN?|S|R|DIV)\s+([\w.%]+)\s*$", line)
        if m and m[1] == "DIV":
            if not re.match(r"[\d.]+$", m[2]):
                out.append(("ask", place, json.dumps(["VALUE-08", f"DIV {m[2]}: what if it is zero?"])))
        elif m:
            out.append(("coil", place, coil(m[2], {"S": "set", "R": "reset"}.get(m[1], "none"))))
    return out


def openplc(place, text):
    """Ladder and FBD of OpenPLC Editor 4: declarations, and then the drawing as JSON."""
    start = re.search(r"^\{", text, re.M)
    if not start:
        raise Closed("no drawing was found in it")
    drawing, _ = json.JSONDecoder().raw_decode(text[start.start():])
    out = []

    def walk(x, at):
        if isinstance(x, list):
            for y in x:
                walk(y, at)
        elif isinstance(x, dict):
            d = x.get("data") if isinstance(x.get("data"), dict) else {}
            name = (d.get("variable") or {}).get("name") if isinstance(d.get("variable"), dict) else None
            if name and x.get("type") == "coil":
                out.append(("coil", at, coil(name, {"set": "set", "reset": "reset"}.get(d.get("variant"), "none"))))
            elif name and x.get("type") in ("output-variable", "inout-variable"):
                out.append(("outVariable", at, coil(name)))
            for y in x.values():
                walk(y, at)
    for n, r in enumerate(drawing.get("rungs", [drawing]), 1):
        walk(r, f"{place} rung {n}" if "rungs" in drawing else place)
    return out


MNEMONIC = re.compile(r"^\s*STR(?:N|NOT|PD|ND|DLT|E|NE|GT|GE|LT|LE)?\s+\S+", re.M)


def mnemonic(text):
    out, n = [], 0
    for line in text.splitlines():
        line = line.split("//")[0].strip()
        if re.match(r"STR", line):
            n += 1
        m = re.match(r"(OUT|SET|RST|DIV\w*)\s+(\S+)(?:\s+(\S+))?", line)
        if m and m[1].startswith("DIV"):
            out.append(("ask", f"block {n}", json.dumps(["VALUE-08", f"{line}: what if the divisor is zero?"])))
        elif m:
            a, b = re.match(r"([A-Z]+)(\d+)$", m[2]), re.match(r"([A-Z]+)(\d+)$", m[3] or "")
            many = [f"{a[1]}{i}" for i in range(int(a[2]), int(b[2]) + 1)] if m[1] != "OUT" and a and b and a[1] == b[1] and int(b[2]) - int(a[2]) < 2000 else [m[2]]
            out += [("coil", f"block {n}", coil(x, {"SET": "set", "RST": "reset"}.get(m[1], "none"))) for x in many]
    return out


def click_look(place, text):
    out = []
    for n, rung in enumerate(M.grid(text), 1):
        for row in rung:
            op, a, _ = M.token(row[31])
            if op in ("out", "latch", "reset", "toggle") and a:
                out += [("coil", f"{place} rung {n}", coil(x, {"latch": "set", "reset": "reset"}.get(op, "none"))) for x in M.spread(a[0]) or [a[0]]]
            if op == "math" and re.search(r"/|\bMOD\b", a[0]):
                out.append(("ask", f"{place} rung {n}", json.dumps(["VALUE-08", f"math {a[0]}: what if the divisor is zero? CLICK gives 0 and goes on"])))
            if re.search(r"[A-Z]+\[", row[31]):
                out.append(("ask", f"{place} rung {n}", json.dumps(["VALUE-16", f"{row[31]}: what if the pointer is outside the range?"])))
    return out


def click_files(path, text):
    """The main program and its subroutines, which stand in the folder `subroutines` beside it."""
    name, folder, out = os.path.splitext(os.path.basename(path))[0], os.path.join(os.path.dirname(path), "subroutines"), {}
    out[name] = text
    for f in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if f.lower().endswith(".csv") and os.path.isfile(os.path.join(folder, f)):
            with open(os.path.join(folder, f), "rb") as fh:
                out[f[:-4]] = decode(fh.read(20_000_000))
    return out


# ---------- which reader
def decode(raw):
    for mark, code in ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if raw.startswith(mark):
            return raw.decode(code, errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def advice(path):
    p = CLOSED.get(os.path.splitext(path)[1].lower())
    if not p:
        return "this file is not text and not an export that this reader knows. `never_list.py platforms` lists them"
    ways = list(dict.fromkeys(f"{x['pull']}" for x in p["languages"].values() if x["check"] != "not checked"))
    return f"{p['name']}: this project file cannot be read here. {ways[0]}. `never_list.py platforms` says it for each language"


def read(path, raw, xml):
    """[(kind, place, code)]: st, il, rung, coil, step, ask (a question that is already clear) and unread."""
    ext, base = os.path.splitext(path)[1].lower(), os.path.basename(path)
    if ext in CLOSED or b"\0" in raw[:4000] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise Closed(advice(path))
    text = decode(raw)
    if text.lstrip().startswith("<"):
        root = xml(raw)
        got = {"RSLogix5000Content": l5x, "TcPlcObject": twincat, "Document": simatic, "project": plcopen, "Project": iec10, "plcProject": logiclab}.get(tag(root))
        if not got:
            raise Closed(f"XML with <{tag(root)}> is not an export that this reader knows. `never_list.py platforms` lists them")
        out = got(root)
    elif ext == ".l5k":
        out = l5k(text)
    elif ext == ".awl" or ext == ".stl":
        out = awl(text)
    elif ext in (".ld", ".fbd"):
        out = openplc(base, text)
    elif ext == ".il":
        out = [("il", base, text)]
    elif ext == ".scl":
        out = [("st", base, scl(text))]
    elif ext == ".txt" and MNEMONIC.search(text):
        out = mnemonic(text)
    elif ext == ".csv":
        try:
            out = click_look(os.path.splitext(base)[0], text)
        except M.Cannot as exc:
            raise Closed(f"{exc}. A CSV file is read here only as the ladder of AutomationDirect CLICK") from exc
    else:
        out = [("st", base, text)]
    return [y for x in out for y in (il(x[1], x[2]) if x[0] == "il" else [x])]


def searchable(path, raw, xml):
    """What the search needs from a file: {"ways": [(name, text, units)], "left": {program: why not}}.

    `ways` has two entries for a chart, because platforms do not run charts alike. `units` is None for plain Structured Text.
    """
    ext, name = os.path.splitext(path)[1].lower(), os.path.splitext(os.path.basename(path))[0]
    if ext in CLOSED or b"\0" in raw[:4000] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise Closed(advice(path))
    text = decode(raw)

    def ready(good, left, label=""):
        if not good:
            raise Closed("nothing in it can be searched. " + "; ".join(f"{k}: {v}" for k, v in left.items()))
        return (label, *D.together(good))
    if text.lstrip().startswith("<"):
        root = xml(raw)
        t = tag(root)
        if t == "TcPlcObject":
            got = twincat(root)
            left = {p: c for k, p, c in got if k != "st"} | {p: "a method, action or property" for k, p, _ in got if k == "st" and "." in p}
            code = "\n".join(c for k, p, c in got if k == "st" and "." not in p)
            if not code.strip():
                raise Closed("nothing in it can be searched. " + "; ".join(f"{k}: {v}" for k, v in left.items()))
            return {"ways": [("", code, None)], "left": left}
        if t == "project":
            good, left = D.plcopen(root)
            ways = [ready(good, left)]
            if any(u.chart for u in good.values()):
                more, _ = D.plcopen(root, False)
                ways = [("by the standard", *ways[0][1:]), ready(more, left, "as OpenPLC and Beremiz run charts")]
            return {"ways": ways, "left": left}
        make = {"RSLogix5000Content": M.rockwell, "Document": lambda r: M.simatic(r, operand), "plcProject": M.logiclab}.get(t)
        if not make:
            raise Closed(f"XML with <{t}> cannot be searched" + (". Export PLCopen XML if the platform has it" if t == "Project" else ". `never_list.py platforms` lists what can"))
        good, left = make(root)
        return {"ways": [ready(good, left)], "left": left}
    if ext == ".scl":
        return {"ways": [("", scl(text), None)], "left": {}}
    if ext == ".l5k":
        good, left = M.rockwell(l5k_xml(text))
        return {"ways": [ready(good, left)], "left": left}
    if ext == ".txt" and MNEMONIC.search(text) or ext in (".il", ".csv"):
        try:
            if ext == ".csv":
                if os.path.basename(os.path.dirname(os.path.abspath(path))).lower() == "subroutines":
                    raise D.Cannot("a subroutine depends on the program that calls it. Search main.csv in the folder above")
                good, left = M.click(name, click_files(path, text))
            elif ext == ".il":
                u = D.Unit(name)
                D.il(u, text)
                good, left = {u.name: u}, {}
            else:
                good, left = M.mnemonics(name, text)
        except (D.Cannot, D.X.Unknown) as exc:
            raise Closed(f"it cannot be searched: {exc}") from exc
        return {"ways": [ready(good, left)], "left": left}
    if ext in (".ld", ".fbd"):
        raise Closed("this file of OpenPLC Editor is only looked through. For the search, export PLCopen XML in the editor")
    if ext in (".awl", ".stl"):
        raise Closed("STL has rules of its own and is only looked through. Export the block as SCL, ladder or FBD")
    return {"ways": [("", text, None)], "left": {}}


def l5k_xml(text):
    """The ladder and Structured Text of an L5K file in the shape of L5X. Presets of timers are not in it."""
    root = ET.Element("RSLogix5000Content")
    for m in re.finditer(r"^\s*PROGRAM\s+(\w+)(.*?)^\s*END_PROGRAM\b", text, re.S | re.M):
        first = re.search(r'\bMAIN\s*:=\s*"?(\w+)', m[2])
        p = ET.SubElement(root, "Program", {"Name": m[1], **({"MainRoutineName": first[1]} if first else {})})
        for kind, place, code in l5k(m[2]):
            name = place.split(" rung ")[0]
            r = next((x for x in p.iter("Routine") if x.get("Name") == name), None)
            if r is None:
                r = ET.SubElement(p, "Routine", {"Name": name, "Type": {"rung": "RLL", "st": "ST"}.get(kind, "SFC")})
            for line in [code] if kind == "rung" else code.splitlines() if kind == "st" else []:
                if kind == "rung":
                    ET.SubElement(ET.SubElement(r, "Rung"), "Text").text = line
                else:
                    ET.SubElement(r, "Line").text = line
    return root


# ---------- Arduino PLC IDE and other LogicLab platforms, for a look
def logiclab(root):
    out = []
    main = next(iter(under(root, "main")), root)
    for p in under(main, "program", "functionBlock", "function"):
        for c in kids(p, "sourceCode"):
            name, t = p.get("name"), c.get("type")
            if t in ("ST", "IL"):
                out.append((t.lower(), name, c.text or ""))
            elif t in ("LD2", "FBD"):
                for n, net in enumerate(under(c, "network"), 1):
                    out += [("coil", f"{name} network {n}", coil(x.get("name"), {"Set": "set", "Reset": "reset"}.get(x.get("type"), "none"))) for x in under(net, "coil")]
                    out += [("outVariable", f"{name} network {n}", coil(x.get("name"))) for x in kids(net, "var") if x.get("type") == "Output"]
            else:
                out.append(("unread", name, f"{t} of LogicLab"))
    return out


def listing(what=None):
    """Each platform and language: how it is checked, why not, and what to pull."""
    rows, c = [p for p in BOOK if not what or what.lower() in json.dumps([p["name"], p["for"]], ensure_ascii=False).lower()], TABLE["common"]
    if not rows:
        return f"{what} is not in the list, because no language of it can be checked here yet. Export PLCopen XML if it has that, or write the logic that matters as Structured Text, and let somebody compare both"
    out = []
    for p in rows:
        out += [f"{p['name']} ({p['for']})"]
        for k, x in p["languages"].items():
            out += [f"  {LANGUAGES[k]}: {x['check'].upper()}" + (f". {x['why']}" if x["why"] else ""), f"      Pull: {x['pull']}"]
        out += [f"  Tested with: {p['tested']}", f"  Known from: {p['source']}", ""]
    return "\n".join(out + ["WHAT TO PULL FOR EVERY PLATFORM", c["why_not_from_the_device"], *[f"  - {x}" for x in c["pull"]], c["who"], c["if_no_project"]])
