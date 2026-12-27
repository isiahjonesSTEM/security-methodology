"""Reads the exports of PLC platforms, and says what to export where a project file cannot be read. Used by never_list.py.

It opens files only. It needs no engineering software and never connects to a controller. What it does not know is refused or named, never guessed.
"""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "..", "assets", "platforms.json"), encoding="utf-8") as _fh:
    BOOK = json.load(_fh)["platforms"]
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
def plcopen_type(t):
    x = next(iter(t), None)
    if x is None:
        return None
    if tag(x) == "derived":
        return x.get("name")
    if tag(x) == "array":
        d, b = under(x, "dimension"), kids(x, "baseType")
        return f"ARRAY[{d[0].get('lower')}..{d[0].get('upper')}] OF {plcopen_type(b[0])}" if len(d) == 1 and b else None
    return "STRING" if tag(x).lower() in ("string", "wstring") else tag(x)


def plcopen_unit(root, p):
    """A POU with Structured Text, written as plain Structured Text again."""
    shared = {v.get("name"): v for g in under(root, "globalVars") for v in under(g, "variable")}
    kind = {"program": "PROGRAM", "functionBlock": "FUNCTION_BLOCK", "function": "FUNCTION"}.get(p.get("pouType"))
    out = [f"{kind} {p.get('name')}"]
    for face in kids(p, "interface"):
        for block, word in (("inputVars", "VAR_INPUT"), ("outputVars", "VAR_OUTPUT"), ("inOutVars", "VAR_IN_OUT"), ("localVars", "VAR"), ("externalVars", "VAR"), ("tempVars", "VAR_TEMP")):
            for b in kids(face, block):
                out.append(word + (" CONSTANT" if b.get("constant") == "true" else "") + (" RETAIN" if b.get("retain") == "true" else ""))
                for v in kids(b, "variable"):
                    v = shared.get(v.get("name"), v) if block == "externalVars" else v
                    t = plcopen_type(kids(v, "type")[0])
                    start = [x.get("value") for i in kids(v, "initialValue") for x in kids(i, "simpleValue")]
                    out.append(f"  {v.get('name')}{' AT ' + v.get('address') if v.get('address') else ''} : {t}{' := ' + start[0] if start and start[0] else ''};")
                out.append("END_VAR")
    text = "".join("".join(s.itertext()) for b in kids(p, "body") for s in kids(b, "ST"))
    return "\n".join(out + [text, END[kind]])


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
        if r.get("Type") in ("FBD", "SFC"):
            out.append(("unread", r.get("Name"), f"{r.get('Type')} of Rockwell"))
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
            for st in under(u, "StatementList", "Graph"):
                out.append(("unread", place, f"{tag(st)} of TIA Portal" + (". Export the block as an .awl source" if tag(st) == "StatementList" else "")))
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


def scl(text):
    """SCL sources as plain Structured Text, line for line. Timers of STEP 7 keep their own form, so the search refuses them."""
    text = text.replace("\r", "")
    keep = re.split(r"('(?:[^'\n])*'|//[^\n]*|\(\*.*?\*\))", text, flags=re.S)
    for i in range(0, len(keep), 2):
        x = re.sub(r'"([^"\n]+)"', lambda m: re.sub(r"\W", "_", m[1]), keep[i])
        x = re.sub(r"(?<!\w)#(?=[A-Za-z_])", "", x)
        x = re.sub(r"^[ \t]*(?:VERSION|TITLE|AUTHOR|FAMILY|NAME)[ \t]*[:=][^\n]*$|^[ \t]*(?:BEGIN|NON_RETAIN|KNOW_HOW_PROTECT|(?:END_)?REGION\b[^\n]*)[ \t]*$", "", x, flags=re.M | re.I)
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
    return f"{p['name']}: this project file cannot be read here. {p['export']}" if p else "this file is not text and not an export that this reader knows. `never_list.py platforms` lists them"


def read(path, raw, xml):
    """[(kind, place, code)]: st, il, rung, coil, step, ask (a question that is already clear) and unread."""
    ext, base = os.path.splitext(path)[1].lower(), os.path.basename(path)
    if ext in CLOSED or b"\0" in raw[:4000] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise Closed(advice(path))
    text = decode(raw)
    if text.lstrip().startswith("<"):
        root = xml(raw)
        got = {"RSLogix5000Content": l5x, "TcPlcObject": twincat, "Document": simatic, "project": plcopen, "Project": iec10}.get(tag(root))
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
    else:
        out = [("st", base, text)]
    return [y for x in out for y in (il(x[1], x[2]) if x[0] == "il" else [x])]


def searchable(path, raw, xml):
    """(Structured Text for the search, what is left out). Only whole programs with their declarations."""
    ext, text = os.path.splitext(path)[1].lower(), None
    if ext in CLOSED or b"\0" in raw[:4000] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise Closed(advice(path))
    text = decode(raw)
    if ext == ".scl":
        return scl(text), []
    if not text.lstrip().startswith("<"):
        if ext in (".l5k", ".awl", ".stl", ".ld", ".fbd", ".il") or ext == ".txt" and MNEMONIC.search(text):
            raise Closed("the search needs Structured Text. Use look for this file, and write the rungs that matter as Structured Text")
        return text, []
    root = xml(raw)
    if tag(root) == "TcPlcObject":
        got = twincat(root)
        return "\n".join(c for k, p, c in got if k == "st" and "." not in p), [p for k, p, _ in got if k != "st" or "." in p]
    if tag(root) == "project":
        good = [p for p in under(root, "pou") if any(kids(b, "ST") for b in kids(p, "body"))]
        left = [f"{p.get('name')} ({', '.join(tag(x) for b in kids(p, 'body') for x in b if tag(x) in ('LD', 'FBD', 'SFC', 'IL'))})" for p in under(root, "pou") if p not in good]
        if good:
            return "\n".join(plcopen_unit(root, p) for p in good), left
        raise Closed(f"no program in Structured Text: {', '.join(left)}. Use look for this file, and write the rungs that matter as Structured Text")
    raise Closed("the search needs whole programs in Structured Text with their declarations. Copy the routine into an .st file")


def listing(what=None):
    rows = [p for p in BOOK if not what or what.lower() in json.dumps(p).lower()]
    out = []
    for p in rows:
        out += [f"{p['name']} ({p['for']})", f"  Export:  {p['export']}", f"  Read:    {p['read']}", f"  Tested:  {p['tested']}", f"  Known from: {p['source']}", ""]
    return "\n".join(out).strip() or f"nothing about {what}. Export PLCopen XML or Structured Text, or write the rungs that matter as Structured Text"
