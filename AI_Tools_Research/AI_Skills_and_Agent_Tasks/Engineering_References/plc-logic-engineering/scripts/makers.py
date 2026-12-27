"""Writes the ladder and FBD of single makers as plain Structured Text, with drawings.py: TIA Portal, Rockwell, Arduino PLC IDE and AutomationDirect.

What is not known is marked as not understood, as in drawings.py. It only reads files.
"""
import re

import logic as X
from drawings import BAD, COMPARE, MATH, NUMBER, SMALL, Cannot, Unit, add_text, both, flat, function, il, kids, no, tag, under

STANDARD = {"BOOL": "BOOL", "BYTE": "BYTE", "WORD": "WORD", "DWORD": "DWORD", "S5TIME": "TIME", "BIT": "BOOL"}


def simple(t):
    t = (t or "").strip('"').upper()
    if t.startswith("ARRAY"):
        m = re.match(r"ARRAY\s*\[(-?\d+\.\.-?\d+)\]\s*OF\s*(\w+)$", t)
        return f"ARRAY[{m[1]}] OF {STANDARD.get(m[2], m[2])}" if m and STANDARD.get(m[2], m[2]) in SMALL else "UNKNOWN"
    return STANDARD.get(t, t)


# ---------- TIA Portal: ladder and FBD as a list of parts and wires
TIMER = {"TON_TIME": "TON", "TOF_TIME": "TOF", "TP_TIME": "TP", "TON": "TON", "TOF": "TOF", "TP": "TP", "R_TRIG": "R_TRIG", "F_TRIG": "F_TRIG"}
TIA_OPS = {"Add": "ADD", "Sub": "SUB", "Mul": "MUL", "Div": "DIV", "Mod": "MOD", "Min": "MIN", "Max": "MAX", "Limit": "LIMIT", "Abs": "ABS", "Move": "MOVE", "Sel": "SEL"}
TIA_CMP = {"Eq": "EQ", "Ne": "NE", "Gt": "GT", "Ge": "GE", "Lt": "LT", "Le": "LE"}


class Net:
    def __init__(self, u, net, name_of):
        self.u, self.name_of = u, name_of
        self.access = {a.get("UId"): a for a in under(net, "Access")}
        self.parts = {p.get("UId"): p for g in kids(net, "Parts") for p in kids(g, "Part", "Call")}
        self.source, self.to, self.uses, self.done, self.busy = {}, {}, {}, {}, set()
        for w in under(net, "Wire"):
            ends = [("rail", "", "") if tag(x) == "Powerrail" else ("id", x.get("UId"), "") if tag(x) == "IdentCon" else ("pin", x.get("UId"), x.get("Name").lower()) if tag(x) == "NameCon" else ("open", "", "") for x in w]
            first, rest = ends[0], ends[1:]
            for x in rest:
                if x[0] == "pin":
                    self.source[x[1], x[2]] = first
                    self.uses[first] = self.uses.get(first, 0) + 1
                elif x[0] == "id" and first[0] == "pin":
                    self.to.setdefault((first[1], first[2]), []).append(x[1])

    def operand(self, uid, type_="BOOL"):
        return self.name_of(self.access[uid], type_) if uid in self.access else BAD

    def negated(self, p, pin):
        return any(x.get("Name", "").lower() == pin for x in kids(p, "Negated"))

    def pin(self, uid, pin, type_="BOOL"):
        """What arrives at an input. None if nothing is connected."""
        s = self.source.get((uid, pin))
        if s is None or s[0] == "open":
            return None
        x = "TRUE" if s[0] == "rail" else self.operand(s[1], type_) if s[0] == "id" else self.out(s[1], s[2])
        return no(x) if self.negated(self.parts[uid], pin) else x

    def inputs(self, uid, type_="BOOL"):
        ps = sorted((p for (i, p) in self.source if i == uid and re.match(r"in\d*$", p)), key=lambda p: int(p[2:] or 0))
        return [x for x in (self.pin(uid, p, type_) for p in ps) if x is not None]

    def out(self, uid, pin):
        if uid not in self.done:
            if uid in self.busy:
                return BAD
            self.busy.add(uid)
            self.done[uid] = self.part(uid)
            self.busy.discard(uid)
        got = self.done[uid]
        x = got.get(pin, BAD)
        many = self.uses.get(("pin", uid, pin), 0) + len(self.to.get((uid, pin), ())) > 1
        if many and x not in ("TRUE", "FALSE", BAD) and not re.match(r"Z\d+_$", x) and not x.endswith(".Q"):
            t = self.u.temp()
            self.u.set(t, x)
            got[pin] = x = t
        return no(x) if self.negated(self.parts[uid], pin) else x

    def write(self, uid, pin, value, en=None):
        for i in self.to.get((uid, pin), ()):
            self.u.set(self.operand(i, self.u.type(value) or "BOOL") if value != BAD else self.operand(i), value, en)

    def part(self, uid):
        p, u = self.parts[uid], self.u
        k = p.get("Name")
        if tag(p) == "Call":
            info = next(iter(kids(p, "CallInfo")), None)
            u.why.append(f"block {info.get('Name') if info is not None else '?'} is in another file")
            for pin in {q for (i, q) in self.to if i == uid} | {q for (i, q), s in self.source.items() if i == uid and s[0] == "id"}:
                for i in self.to.get((uid, pin), ()):
                    self.u.set(self.operand(i), BAD)
                way = next((x.get("Section") for x in under(p, "Parameter") if (x.get("Name") or "").lower() == pin), "")
                if way in ("InOut", "Output") and self.source.get((uid, pin), ("",))[0] == "id":
                    self.u.set(self.operand(self.source[uid, pin][1]), BAD)
            return {"eno": self.pin(uid, "en") or "TRUE"}
        if k == "Contact":
            return {"out": both("AND", self.pin(uid, "in"), self.pin(uid, "operand"))}
        if k == "O":
            return {"out": both("OR", *self.inputs(uid))}
        if k == "A":
            return {"out": both("AND", *self.inputs(uid))}
        if k == "X":
            return {"out": both("XOR", *self.inputs(uid))}
        if k == "Not":
            return {"out": no(self.pin(uid, "in") or BAD)}
        if k in ("Coil", "SCoil", "RCoil"):
            x, to = self.pin(uid, "in"), self.source.get((uid, "operand"))
            x = "TRUE" if x is None else x
            name = self.operand(to[1]) if to and to[0] == "id" else BAD
            v = no(x) if self.negated(p, "operand") else x
            u.set(name, v) if k == "Coil" else u.set(name, "TRUE" if k == "SCoil" else "FALSE", x)
            return {"out": x}
        if k in ("Sr", "Rs"):                # Sr: reset wins. Rs: set wins
            to = self.source.get((uid, "operand"))
            name = self.operand(to[1]) if to and to[0] == "id" else BAD
            s, r = (self.pin(uid, "s"), self.pin(uid, "r1")) if k == "Sr" else (self.pin(uid, "s1"), self.pin(uid, "r"))
            for x, v in ((s, "TRUE"), (r, "FALSE")) if k == "Sr" else ((r, "FALSE"), (s, "TRUE")):
                u.set(name, v, "FALSE" if x is None else x)
            self.write(uid, "q", name)
            return {"q": name}
        if k in ("PContact", "NContact", "PBox", "NBox"):
            bit = self.source.get((uid, "bit"))
            bit = self.operand(bit[1]) if bit and bit[0] == "id" else BAD
            v = self.pin(uid, "operand") if "Contact" in k else self.pin(uid, "in")
            t = u.temp()
            u.set(t, both("AND", self.pin(uid, "pre") if "Contact" in k else None, *((v, no(bit)) if k[0] == "P" else (no(v or BAD), bit))))
            u.set(bit, v or BAD)
            return {"out": t}
        if k in TIA_CMP:
            x, _ = function(u, TIA_CMP[k], self.inputs(uid, "DINT"))
            return {"out": both("AND", self.pin(uid, "pre"), x)}
        en = self.pin(uid, "en")
        if k in TIA_OPS:
            args = self.inputs(uid, "DINT")
            if k == "Limit":
                args = [self.pin(uid, q, "DINT") for q in ("mn", "in", "mx")]
            if k == "Sel":
                args = [self.pin(uid, "g"), self.pin(uid, "in0", "DINT"), self.pin(uid, "in1", "DINT")]
            x, _ = function(u, TIA_OPS[k], args)
            for q in [q for (i, q) in self.to if i == uid and q != "eno"]:
                self.write(uid, q, x, en)
            return {"eno": en or "TRUE", "out": x, "out1": x}
        if k in ("Inc", "Dec"):
            to = self.source.get((uid, "operand"))
            name = self.operand(to[1], "DINT") if to and to[0] == "id" else BAD
            u.set(name, BAD if name == BAD else f"({name} {'+' if k == 'Inc' else '-'} 1)", en)
            return {"eno": en or "TRUE"}
        if k in ("TON", "TOF", "TP", "R_TRIG", "F_TRIG"):
            i = next(iter(kids(p, "Instance")), None)
            path = ".".join(c.get("Name") for c in kids(i, "Component")) if i is not None else f"Block{uid}"
            n = flat(path)
            if n not in u.vars or u.vars[n].get("other"):
                u.declare(path, k)
            if "TRIG" in k:
                x = self.pin(uid, "clk")
                u.call(n, {"CLK": x or "FALSE"}, en)
            else:
                pt = self.pin(uid, "pt", "TIME")
                u.call(n, {"IN": self.pin(uid, "in") or "FALSE", "PT": BAD if pt is None else pt}, en)
            q = BAD if n in u.dirty else f"{n}.Q"
            self.write(uid, "q", q)
            self.write(uid, "et", BAD if q == BAD else f"{n}.ET")
            return {"q": q, "et": BAD if q == BAD else f"{n}.ET", "eno": en or "TRUE"}
        u.why.append(f"part {k} is not known")
        for (i, q), s in list(self.source.items()):      # what it is connected to may be changed by it
            if i == uid and s[0] == "id" and q in ("operand", "bit"):
                u.set(self.operand(s[1]), BAD)
        for (i, q) in list(self.to):
            if i == uid:
                self.write(uid, q, BAD)
        return {}

    def run(self):
        if any(kids(x, "Label") for x in self.access.values()) or any(p.get("Name") in ("Jump", "JumpNot", "Jmp", "JmpN", "Return", "Ret", "Label") for p in self.parts.values()):
            raise Cannot("it has jumps or returns between networks")
        for uid, p in self.parts.items():
            if tag(p) == "Call" or p.get("Name") not in ("Contact", "O", "A", "X", "Not", *TIA_CMP) and uid not in self.done:
                self.out(uid, "")


def simatic(root, text_of):
    good, left = {}, {}
    for b in [x for x in root.iter() if re.match(r"SW\.Blocks\.(FB|FC|OB)$", tag(x))]:
        name = next((x.text for a in kids(b, "AttributeList") for x in kids(a, "Name") if x.text), "block")
        u = Unit(name, "PROGRAM")
        constants = {}

        def member(m, path, where, keep):
            raw = f"{path}{m.get('Name')}"
            t = simple(m.get("Datatype"))
            start = next((x.text for x in kids(m, "StartValue")), None)
            keep = m.get("Remanence", "") == "Retain" or keep
            inner = kids(m, "Member") + [y for s in kids(m, "Sections") for z in kids(s, "Section") for y in kids(z, "Member")]
            if t in TIMER:
                u.declare(raw, TIMER[t])
            elif t in SMALL:
                init = literal(start) if start else None
                if where == "CONSTANT":
                    constants[raw.upper()] = init
                u.declare(raw, t, None if init == BAD else init, where if where != "CONSTANT" else "VAR", keep)
            else:
                for x in inner:
                    member(x, raw + ".", where, keep)
                if not inner:
                    u.declare(raw, t or "UNKNOWN", None, where)
        for s in under(b, "Section"):
            word = {"Input": "VAR_INPUT", "Output": "VAR_OUTPUT", "InOut": "VAR_INPUT", "Static": "VAR", "Temp": "VAR", "Constant": "CONSTANT", "Return": "VAR"}.get(s.get("Name"))
            for m in kids(s, "Member") if word else []:
                if m.get("Name") != "Ret_Val" or simple(m.get("Datatype")) in SMALL:
                    member(m, "", word, False)

        def name_of(a, type_):
            for c in kids(a, "Constant"):
                v = next((x.text for x in kids(c, "ConstantValue")), None)
                return literal(v) if v else constants.get((c.get("Name") or "").upper()) or BAD
            path = text_of(a)
            if not path or path.startswith("%") and not re.match(r"%[A-Z]\d+\.\d+$", path):
                return BAD
            head, _, last = path.rpartition(".")
            n = flat(head)
            if head and n in u.vars and u.vars[n]["type"] in X.KNOWN and last.upper() in X.KNOWN[u.vars[n]["type"]]:
                return f"{n}.{last.upper()}"
            return u.use(path, type_)
        try:
            found = False
            for c in under(b, "SW.Blocks.CompileUnit"):
                for n in under(c, "FlgNet"):
                    found = True
                    Net(u, n, name_of).run()
                for st in under(c, "StructuredText"):
                    found = True
                    add_text(u, ST_of(st))
                if under(c, "StatementList"):
                    raise Cannot("a network is in STL")
            if under(b, "Graph"):
                raise Cannot("it is written in GRAPH")
            if not found:
                raise Cannot("it has no networks")
            good[u.name] = u
        except (Cannot, X.Unknown) as exc:
            left[name] = str(exc)
    return good, left


ST_of = None        # platforms.py knows how SCL looks in the export


def literal(v):
    v = (v or "").strip()
    m = re.match(r"(?:S5T|LT|S5TIME)#(.*)$", v, re.I)
    v = "T#" + m[1] if m else v
    if NUMBER.match(v) or v.upper() in ("TRUE", "FALSE") or re.match(r"T(IME)?#[-\d.a-z_]+$", v, re.I) or re.match(r"(2|8|16)#[\dA-F_]+$", v, re.I):
        return v.upper()
    return BAD


# ---------- Rockwell: neutral text of ladder
def split_args(text):
    out, deep, now = [], 0, ""
    for c in text:
        deep += (c in "([") - (c in ")]")
        if c == "," and not deep:
            out.append(now.strip())
            now = ""
        else:
            now += c
    return out + [now.strip()]


def rung(text):
    """A rung as a list: ("do", name, args) or ("branch", [list, list])."""
    i = 0

    def sequence(stop):
        nonlocal i
        out = []
        while i < len(text):
            c = text[i]
            if c.isspace():
                i += 1
            elif c in stop:
                return out
            elif c == "[":
                legs = []
                while text[i] in "[,":
                    i += 1
                    legs.append(sequence(",]"))
                    if i >= len(text):
                        raise Cannot("a branch does not end")
                i += 1
                out.append(("branch", legs))
            else:
                m = re.compile(r"(\w+)\(").match(text, i)
                if not m:
                    raise Cannot(f"the rung {text[i:i + 30]}")
                j, deep = m.end(), 1
                while deep:
                    if j >= len(text):
                        raise Cannot("a bracket does not end")
                    deep += (text[j] == "(") - (text[j] == ")")
                    j += 1
                out.append(("do", m[1].upper(), split_args(text[m.end():j - 1])))
                i = j
        return out
    out = sequence(";")
    return out


LOGIX = {"EQU": "EQ", "NEQ": "NE", "GRT": "GT", "GEQ": "GE", "LES": "LT", "LEQ": "LE", "EQ": "EQ", "NE": "NE", "GT": "GT", "GE": "GE", "LT": "LT", "LE": "LE"}
QUIET = ("NOP",)


class Ladder:
    def __init__(self, u, routines, presets):
        self.u, self.routines, self.presets, self.busy = u, routines, presets, []

    def value(self, x, type_="DINT"):
        x = x.strip()
        if NUMBER.match(x) or re.match(r"(2|8|16)#", x):
            return x.upper()
        t, _, part = x.rpartition(".")
        n = flat(t)
        if t and n in self.u.vars and self.u.vars[n]["type"] in ("TON", "TOF"):
            return {"DN": f"{n}.Q", "EN": f"{n}.IN", "TT": f"({n}.IN AND (NOT {n}.Q))" if self.u.vars[n]["type"] == "TON" else f"((NOT {n}.IN) AND {n}.Q)", "ACC": f"{n}.ET", "PRE": f"{n}.PT"}.get(part.upper(), BAD)
        new = flat(x) not in self.u.vars
        n = self.u.use(x, type_)
        if new and n != BAD:
            self.u.vars[n]["keep"] = True           # tags of Logix survive a power loss
        return n

    def edge_memory(self, n):
        """The start of the program sets the memory of an edge, so that a signal that is on does not count as new."""
        if n in self.u.vars:
            self.u.vars[n].update(init="TRUE", keep=False)

    def keep(self, cond):
        """The condition of the rung, fixed before something is written."""
        if cond in ("TRUE", "FALSE", BAD) or re.match(r"Z\d+_$", cond):
            return cond
        t = self.u.temp()
        self.u.set(t, cond)
        return t

    def run(self, items, cond):
        u = self.u
        for x in items:
            if x[0] == "branch":
                cond = self.keep(cond)
                ends = [self.keep(self.run(leg, cond)) for leg in x[1]]
                cond = both("OR", *ends)
                continue
            _, op, a = x
            if op in ("XIC", "XIO"):
                v = self.value(a[0], "BOOL")
                cond = both("AND", cond, v if op == "XIC" else no(v))
            elif op == "AFI":
                cond = "FALSE"
            elif op in LOGIX:
                cond = both("AND", cond, function(u, LOGIX[op], [self.value(y) for y in a[:2]])[0])
            elif op in ("LIM", "LIMIT") and len(a) == 3:
                lo, v, hi = (self.value(y) for y in a)
                cond = both("AND", cond, BAD if BAD in (lo, v, hi) else f"((({lo} <= {hi}) AND ({v} >= {lo}) AND ({v} <= {hi})) OR (({lo} > {hi}) AND (({v} >= {lo}) OR ({v} <= {hi}))))")
            elif op in QUIET:
                pass
            elif op in ("OTE", "OTL", "OTU"):
                cond = self.keep(cond)
                to = self.value(a[0], "BOOL")
                to = BAD if "." in to else to
                if op == "OTE":
                    u.set(to, cond)
                    if to in u.vars:
                        u.vars[to]["keep"] = False
                else:
                    u.set(to, "TRUE" if op == "OTL" else "FALSE", cond)
            elif op == "ONS":
                bit, cond = self.value(a[0], "BOOL"), self.keep(cond)
                t = u.temp()
                u.set(t, both("AND", cond, no(bit)))
                u.set(bit, cond)
                self.edge_memory(bit)
                cond = t
            elif op in ("OSR", "OSF"):
                bit, to, cond = self.value(a[0], "BOOL"), self.value(a[1], "BOOL"), self.keep(cond)
                u.set(to, both("AND", cond, no(bit)) if op == "OSR" else both("AND", no(cond), bit))
                u.set(bit, cond)
                if op == "OSR":
                    self.edge_memory(bit)
            elif op in ("TON", "TOF"):
                cond, n = self.keep(cond), flat(a[0])
                pt = self.presets.get(a[0].upper()) if a[1] == "?" else a[1]
                if pt is None or not re.match(r"-?\d+$", str(pt)) or "[" in a[0]:
                    u.why.append(f"the preset of {a[0]} is not in the file")
                    pt = BAD
                if n not in u.vars or u.vars[n]["type"] != op:
                    u.declare(a[0], op)
                u.call(n, {"IN": cond, "PT": BAD if pt == BAD else f"T#{pt}ms"})
            elif op in ("CTU", "CTD"):
                cond, n = self.keep(cond), a[0]
                pre = self.presets.get(n.upper()) if a[1] == "?" else a[1]
                was, acc, dn = self.value(n + ("._CU" if op == "CTU" else "._CD"), "BOOL"), self.value(n + ".ACC"), self.value(n + ".DN", "BOOL")
                self.edge_memory(was)
                if pre is None:
                    u.why.append(f"the preset of {n} is not in the file")
                u.set(acc, f"({acc} {'+' if op == 'CTU' else '-'} 1)", both("AND", cond, no(was)))
                u.set(was, cond)
                u.set(dn, BAD if pre is None else f"({acc} >= {pre})")
            elif op == "RES":
                n = flat(a[0])
                if n in u.vars and u.vars[n]["type"] in ("TON", "TOF"):
                    u.dirty.add(n)
                    u.why.append(f"RES of the timer {a[0]}")
                else:
                    cond = self.keep(cond)
                    u.set(u.use(a[0] + ".ACC", "DINT"), "0", cond)
                    u.set(u.use(a[0] + ".DN"), "FALSE", cond)
            elif op in ("MOV", "MOVE") and len(a) == 2 or op in ("ADD", "SUB", "MUL", "DIV", "MOD") and len(a) == 3 or op in ("CLR", "ABS"):
                cond = self.keep(cond)
                v = "0" if op == "CLR" else function(u, "MOVE" if op == "MOV" else op, [self.value(y) for y in a[:-1]])[0]
                to = self.value(a[-1], u.type(v) or "DINT") if v != BAD else self.value(a[-1])
                u.set(BAD if "." in to else to, v, cond)
            elif op == "JSR":
                name = a[0].upper()
                if name in self.busy:
                    raise Cannot(f"{a[0]} calls itself")
                if name not in self.routines or len(a) > 1 and any(y not in ("", "0") for y in a[1:]):
                    raise Cannot(f"it calls {a[0]}, which is not here, is in FBD or SFC, or takes values with it")
                cond = self.keep(cond)
                before = len(u.body)
                self.routine(name)
                inside = u.body[before:]
                if cond == BAD:
                    raise Cannot(f"it is not clear when {a[0]} is called")
                u.body[before:] = inside if cond == "TRUE" else [f"IF {cond} THEN", *inside, "END_IF;"]
            elif op in ("JMP", "LBL", "RET", "SBR", "TND", "MCR", "FOR", "BRK", "EOT", "SFR", "SFP"):
                raise Cannot(f"it has {op}, which changes the order of the rungs")
            else:
                u.why.append(f"instruction {op} is not known")
                for y in a:
                    if re.match(r"[A-Za-z_]", y) and not re.search(r"\[[^\]]*[A-Za-z_]", y):
                        n = flat(y)
                        for v in [v for v in list(u.vars) if v == n or v.startswith(n + "_")] or [u.use(y, "DINT")]:
                            u.written.add(v)
                            u.dirty.add(v)
        return cond

    def routine(self, name):
        self.busy.append(name)
        kind, body = self.routines[name]
        if kind == "ST":
            add_text(self.u, body)
        elif kind == "FBD":
            logix_fbd(self.u, body, self.value)
        else:
            for t in body:
                if t.strip(" ;"):
                    self.run(rung(t), "TRUE")
        self.busy.pop()


def rockwell(root):
    """Every program from its main routine on. A single routine or rung is a program of its own."""
    good, left = {}, {}
    tags = lambda e: [t for g in kids(e, "Tags") for t in kids(g, "Tag")]
    control = next(iter(under(root, "Controller")), root)
    for p in under(root, "Program", "AddOnInstructionDefinition"):
        rs = {}
        for r in under(p, "Routine"):
            k = r.get("Type") or ("RLL" if under(r, "Rung") else "ST" if under(r, "Line") else "")
            rs[r.get("Name").upper()] = (k, [(x.findtext("Text") or "") for x in under(r, "Rung")]) if k == "RLL" else (k, "\n".join(x.text or "" for x in under(r, "Line"))) if k == "ST" else (k, r)
        first = (p.get("MainRoutineName") or "").upper()
        starts = [first] if first in rs else list(rs)
        if tag(p) != "Program":
            starts = [s for s in starts if s == "LOGIC"] or starts[:1]
        for s in starts:
            u = Unit(p.get("Name") if s == first else f"{p.get('Name')}_{s}")
            presets = {}
            for t in tags(control) + tags(p):
                k = simple(t.get("DataType"))
                if k in ("TIMER", "COUNTER"):
                    presets[t.get("Name").upper()] = next((v.get("Value") for v in under(t, "DataValueMember") if v.get("Name") == "PRE"), None)
                elif k in SMALL and not t.get("Dimensions"):
                    v = next((x.get("Value") for x in under(t, "DataValue")), None)
                    u.declare(t.get("Name"), k, ("TRUE" if v == "1" else "FALSE") if k == "BOOL" and v else literal(v) if v and literal(v) != BAD else None, "VAR_EXTERNAL" if t in tags(control) else "VAR", True)
                    u.vars[flat(t.get("Name"))]["auto"] = True         # what nothing here writes comes from outside
                if t.get("AliasFor"):
                    u.why.append(f"{t.get('Name')} is another name for {t.get('AliasFor')}")
                    u.dirty.add(flat(t.get("Name")))
            for x in under(p, "Parameter", "LocalTag") if tag(p) != "Program" else []:
                k = simple(x.get("DataType"))
                if k in SMALL and not x.get("Dimensions", "0").strip("0 "):
                    u.declare(x.get("Name"), k, None, "VAR_INPUT" if x.get("Usage") == "Input" else "VAR_OUTPUT" if x.get("Usage") == "Output" else "VAR")
            try:
                if rs[s][0] == "SFC":
                    raise Cannot("it is a chart of Rockwell")
                Ladder(u, rs, presets).routine(s)
                good[u.name] = u
            except (Cannot, X.Unknown, KeyError) as exc:
                left[f"{p.get('Name')}, {s}"] = str(exc)
    return good, left


LOGIX_FBD = {"BAND": "AND", "BOR": "OR", "BXOR": "XOR", "BNOT": "NOT", **LOGIX, **{k: k for k in MATH}, "ABS": "ABS"}


def logix_fbd(u, routine, value):
    for sheet in under(routine, "Sheet"):
        el = {e.get("ID"): e for e in sheet if e.get("ID")}
        wires = {(w.get("ToID"), (w.get("ToParam") or "").upper()): (w.get("FromID"), (w.get("FromParam") or "").upper()) for w in kids(sheet, "Wire", "FeedbackWire")}
        if kids(sheet, "FeedbackWire"):
            raise Cannot("its FBD has a loop")
        lines, done = {e.get("Name"): i for i, e in el.items() if tag(e) == "OCon"}, {}

        def out(i, busy=()):
            if i in busy:
                raise Cannot("its FBD has a loop")
            if i not in done:
                e, k = el[i], tag(el[i])
                if k == "IRef":
                    done[i] = value(e.get("Operand"), "BOOL" if any(tag(el[t]) in ("Function", "Block") and re.match("B(AND|OR|XOR|NOT)", el[t].get("Type", "")) for (t, _), (f, _) in wires.items() if f == i) else "DINT")
                elif k in ("ICon",):
                    c = lines.get(e.get("Name"))
                    done[i] = out(wires[c, ""][0], (*busy, i)) if c and (c, "") in wires else BAD
                elif k in ("Block", "Function"):
                    name = re.sub(r"__F$", "", e.get("Type") or "")
                    ins = sorted((p for (t, p) in wires if t == i), key=lambda p: (p != "SOURCEA", p))
                    x = function(u, LOGIX_FBD.get(name, "?"), [out(wires[i, p][0], (*busy, i)) for p in ins])[0]
                    if x == BAD:
                        u.why.append(f"FBD block {name} is not known, or gets a value that is not")
                    done[i] = x
                else:
                    done[i] = BAD
            return done[i]
        for i, e in el.items():
            if tag(e) == "ORef" and (i, "") in wires:
                x = out(wires[i, ""][0])
                u.set(value(e.get("Operand"), u.type(x) or "BOOL"), x)


# ---------- Arduino PLC IDE and other LogicLab platforms
def logiclab(root):
    main = next(iter(under(root, "main")), root)
    good, left, kinds = {}, {}, {}
    globals_ = [v for g in kids(main, "globalVars", "retainVars", "constantVars") for v in under(g, "var", "const")]
    blocks = [b for g in kids(main, "functionBlocks") for b in kids(g, "functionBlock")]
    progs = [b for g in kids(main, "programs") for b in kids(g, "program")]
    for b in blocks:
        kinds[b.get("name").upper()] = b

    def one(b, kind):
        n = b.get("name")
        u = Unit(n, kind)
        u.blocks = {g for g in good if good[g].kind == "FUNCTION_BLOCK"}

        def names(v, where):
            t = simple(v.get("type"))
            size = v.get("dim") or v.get("size")
            start = next((x.text for x in kids(v, "initValue")), None)
            u.declare(v.get("name"), "UNKNOWN" if size else "FB:" + t if t in u.blocks else t, literal(start) if start and literal(start) != BAD else None, where)
        for g in kids(b, "vars"):
            for s in g:
                where = {"inputVars": "VAR_INPUT", "outputVars": "VAR_OUTPUT", "inoutVars": "VAR_IN_OUT", "inOutVars": "VAR_IN_OUT"}.get(tag(s), "VAR")
                for v in kids(s, "var", "const"):
                    names(v, where)
        for v in globals_:
            if flat(v.get("name")) not in u.vars:
                names(v, "VAR_EXTERNAL")
        if any(d.get("active") == "TRUE" for d in kids(b, "iecDeclaration")):
            raise Cannot("its variables are declared as text")
        for c in kids(b, "sourceCode"):
            t = c.get("type")
            if t == "ST":
                add_text(u, c.text or "")
            elif t == "IL":
                il(u, c.text or "")
            elif t == "LD2":
                for net in under(c, "network"):
                    if net.get("disabled") != "true":
                        ld2(u, net)
            elif t == "FBD":
                for net in under(c, "network"):
                    if net.get("disabled") != "true":
                        lab_fbd(u, net)
            else:
                raise Cannot(f"it is written in {t}")
        for d, v in list(u.vars.items()):
            if v["type"].startswith("FB:") and good[v["type"][3:]].dirty:
                u.dirty.add(d)
        return u
    todo = [(b, "FUNCTION_BLOCK") for b in blocks]
    while todo:             # blocks first that need no other
        ready = [(b, k) for b, k in todo if not any(simple(v.get("type")) in {x.get("name").upper() for x, _ in todo} for v in under(b, "var"))]
        if not ready:
            left.update({b.get("name"): "blocks that contain each other" for b, _ in todo})
            break
        for b, k in ready:
            todo.remove((b, k))
            try:
                good[flat(b.get("name"))] = one(b, k)
            except (Cannot, X.Unknown) as exc:
                left[b.get("name")] = str(exc)
    for b in progs:
        try:
            good[flat(b.get("name"))] = one(b, "PROGRAM")
        except (Cannot, X.Unknown) as exc:
            left[b.get("name")] = str(exc)
    return good, left


def atom(u, x, type_="BOOL"):
    x = (x or "").strip()
    if literal(x) != BAD:
        return literal(x)
    v = u.vars.get(flat(x.split(".")[0]))
    return x.upper() if "." in x and v and (v["type"] in X.KNOWN or v["type"].startswith("FB:")) else u.use(x, type_)


def lab_call(u, inst, name, args, en=None):
    n = flat(inst)
    if n not in u.vars or u.vars[n].get("other") and not u.vars[n]["type"].startswith("FB:"):
        u.why.append(f"block {name} is not known")
        return None
    pt = args.get("PT")
    if pt and pt != BAD and u.type(pt) not in ("TIME", None) and u.vars[n]["type"] in ("TON", "TOF", "TP"):
        pass            # here the time is a number of milliseconds
    u.call(n, args, en)
    return n


def ld2(u, net):
    if net.get("label"):
        raise Cannot("it has jumps between networks")
    memo = {}

    def value(e, line="TRUE"):
        k = tag(e)
        if k in ("and", "or", "xor"):
            return both(k.upper(), *[value(x, line) for x in e])
        if k == "contact":
            t, v = e.get("type"), atom(u, e.get("name"))
            if t in ("Rising", "Falling", "RisingEdge", "FallingEdge", "Positive", "Negative"):
                i = u.temp("R_TRIG" if t[0] in "RP" else "F_TRIG")
                u.call(i, {"CLK": v})
                return f"{i}.Q"
            return v if t == "Normal" else no(v) if t in ("Closed", "Negated") else BAD
        if k in ("var", "const"):
            return atom(u, e.get("name"), "DINT")
        if k in ("funcBlock", "function", "func"):
            args = {}
            for g in kids(e, "inputs"):
                for p in kids(g, "pin"):
                    if len(p):
                        x = value(p[0])
                        args[p.get("name").upper()] = no(x) if p.get("neg") == "true" else x
            pin = next((p for g in kids(e, "outputs") for p in kids(g, "pin") if kids(p, "outputLine")), None)
            if k == "funcBlock":
                n = lab_call(u, e.get("instance"), e.get("name"), args)
                for g in kids(e, "outputs"):
                    for p in kids(g, "pin"):
                        for v in kids(p, "var"):
                            u.set(atom(u, v.get("name")), BAD if n is None else f"{n}.{p.get('name').upper()}")
                return BAD if n is None or pin is None else no(f"{n}.{pin.get('name').upper()}") if pin.get("neg") == "true" else f"{n}.{pin.get('name').upper()}"
            args.pop("EN", None)
            return function(u, e.get("name"), list(args.values()))[0]
        u.why.append(f"{k} is not known")
        return BAD
    for a in net:
        if tag(a) != "assignment":
            raise Cannot(f"{tag(a)} in a network")
        x = both("AND", *[value(y) for g in kids(a, "input") for y in g])
        if a.get("fromTmpVar"):
            x = memo.get(a.get("fromTmpVar"), BAD)
        outs = [y for g in kids(a, "outputs") for y in g]
        if len(outs) > 1 and x not in ("TRUE", "FALSE", BAD):
            t = u.temp()
            u.set(t, x)
            x = t
        for c in outs:
            to, t = atom(u, c.get("name")), c.get("type")
            if tag(c) != "coil" or t not in ("Normal", "Negated", "Closed", "Set", "Reset"):
                u.why.append(f"{tag(c)} {t} is not known")
                u.set(to, BAD)
            elif t in ("Set", "Reset"):
                u.set(to, "TRUE" if t == "Set" else "FALSE", x)
            else:
                u.set(to, x if t == "Normal" else no(x))


def lab_fbd(u, net):
    el = {e.get("id"): e for e in net if e.get("id")}
    from_ = {}
    for c in kids(net, "conn"):
        a, b = next((x.text for x in kids(c, "startPin")), ""), next((x.text for x in kids(c, "endPin")), "")
        from_[b] = a
    done, busy = {}, set()

    def split(p):
        i, _, q = p.rpartition(".")
        return (i, q) if i in el else (p, "")

    def out(p):
        i, q = split(p)
        e = el.get(i)
        if e is None:
            return BAD
        k = tag(e)
        if k == "var":
            return atom(u, e.get("name"), "BOOL")
        if i in busy:
            return f"{flat(i[3:])}.{q}" if k == "funBlock" else BAD
        neg = any(x.get("name") == q and x.get("negated") == "true" for x in kids(e, "outputPin"))
        if i not in done:
            busy.add(i)
            args = {}
            for x in kids(e, "inputPin"):
                s = from_.get(f"{i}.{x.get('name')}")
                if s:
                    v = out(s)
                    args[x.get("name").upper()] = no(v) if x.get("negated") == "true" else v
            busy.discard(i)
            done[i] = lab_call(u, i[3:], e.get("name"), args) if k == "funBlock" else function(u, e.get("name"), list(args.values()))[0] if k == "fun" else None
        x = BAD if done[i] is None else f"{done[i]}.{q.upper()}" if k == "funBlock" else done[i]
        return no(x) if neg else x
    for i, e in sorted(el.items(), key=lambda z: (int(z[1].get("y") or 0), int(z[1].get("x") or 0))):
        if tag(e) == "var" and e.get("type") == "Output" and i in from_:
            u.set(atom(u, e.get("name")), out(from_[i]))
        elif tag(e) == "funBlock" and i not in done:
            out(i + ".Q")
        elif tag(e) not in ("var", "fun", "funBlock", "conn"):
            raise Cannot(f"{tag(e)} in a network")


# ---------- AutomationDirect: mnemonics with a stack
def mnemonics(name, text):
    u, stack, ended = Unit(name), [], False
    for line in text.splitlines():
        line = re.split(r"//|;", line)[0].strip().upper()
        if not line:
            continue
        op, *a = line.split()
        m = re.match(r"(STR|AND|OR)(NOT|N|PD|ND|E|NE|GT|GE|LT|LE)?$", op)
        if op in ("ANDSTR", "ORSTR"):
            if len(stack) < 2:
                raise Cannot(f"{op} without two branches")
            b, x = stack.pop(), stack.pop()
            stack.append(both(op[:-3], x, b))
        elif m and len(a) == (2 if (m[2] or "") in COMPARE or m[2] == "E" else 1):
            k = m[2] or ""
            v = u.use(a[0]) if len(a) == 1 else function(u, "EQ" if k == "E" else k, [literal(y) if literal(y) != BAD else u.use(y, "DINT") for y in a])[0]
            if k in ("PD", "ND"):
                i = u.temp("R_TRIG" if k == "PD" else "F_TRIG")
                u.call(i, {"CLK": v})
                v = f"{i}.Q"
            v = no(v) if k in ("NOT", "N") else v
            if m[1] == "STR":
                stack.append(v)
            elif not stack:
                raise Cannot(f"{op} without STR before it")
            else:
                stack.append(both(m[1], stack.pop(), v))
        elif op in ("OUT", "SET", "RST") and a:
            x = stack[-1] if stack else "TRUE"
            if len(stack) > 1:
                raise Cannot(f"a branch is open at {line}")
            lo, hi = re.match(r"([A-Z]+)(\d+)$", a[0]), re.match(r"([A-Z]+)(\d+)$", a[-1])
            names = [f"{lo[1]}{i}" for i in range(int(lo[2]), int(hi[2]) + 1)] if op != "OUT" and len(a) == 2 and lo and hi and lo[1] == hi[1] and int(hi[2]) - int(lo[2]) < 500 else a[:1]
            if x not in ("TRUE", "FALSE", BAD) and not re.match(r"Z\d+_$", x):
                t = u.temp()
                u.set(t, x)
                x = t
                if stack:
                    stack[-1] = t
            for n in names:
                u.set(u.use(n), x) if op == "OUT" else u.set(u.use(n), "TRUE" if op == "SET" else "FALSE", x)
        elif op in ("END", "NOP"):
            pass
        elif op[0] in "$#":
            raise Cannot("it has more than one block of code")
        else:
            u.why.append(f"instruction {op} is not known")
            for n in a:
                if re.match(r"[A-Z_]\w*$", n):
                    u.written.add(u.use(n, "DINT")); u.dirty.add(flat(n))
        if m and m[1] == "STR" and ended:        # the first STR after an output begins a new rung
            stack[:] = stack[-1:]
        ended = op in ("OUT", "SET", "RST") or ended and not m
    return {u.name: u}, {}
