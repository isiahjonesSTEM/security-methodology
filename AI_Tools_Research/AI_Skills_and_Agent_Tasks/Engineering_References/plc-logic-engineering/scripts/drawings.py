"""Writes ladder, FBD, SFC and Instruction List as plain Structured Text, so that logic.py can search them. Used by platforms.py.

Everything here only reads files. A block or instruction that is not known is not guessed: what it writes is marked as not understood,
and the search gives no answer for a condition that depends on it.
"""
import re

import logic as X

BAD = "?"        # the value of something that is not understood
NUMBER = re.compile(r"[-+]?\d[\d_]*(?:\.\d+)?(?:E[-+]?\d+)?$", re.I)
NUMERIC = {*X.RANGE, "REAL", "LREAL", "TIME", "LTIME"} - {"BOOL"}
SMALL = {"BOOL", "STRING", *NUMERIC}
tag = lambda e: e.tag.rpartition("}")[2]
kids = lambda e, *names: [x for x in e if tag(x) in names]
under = lambda e, *names: [x for x in e.iter() if tag(x) in names]


class Cannot(Exception):
    """This program cannot be searched. The text says why."""


def flat(name):
    n = re.sub(r"\W", "_", name.strip().strip('"').replace('"', ""))
    return ("N" + n if n[:1].isdigit() else n).upper()


def both(op, *xs):
    xs = [x for x in xs if x is not None]
    if BAD in xs:
        return BAD
    if op == "AND":
        xs = [x for x in xs if x != "TRUE"]
    if op == "OR" and "TRUE" in xs:
        return "TRUE"
    return "TRUE" if not xs and op == "AND" else "FALSE" if not xs else xs[0] if len(xs) == 1 else "(" + f" {op} ".join(xs) + ")"


def no(x):
    return BAD if x == BAD else "FALSE" if x == "TRUE" else "TRUE" if x == "FALSE" else f"(NOT {x})"


class Unit:
    """One program that is being written as Structured Text."""

    def __init__(self, name, kind="PROGRAM", result=None):
        self.name, self.kind, self.result = flat(name), kind, result
        self.vars, self.body, self.raw, self.dirty, self.bad, self.written, self.n, self.why = {}, [], {}, set(), set(), set(), 0, []
        self.chart = False

    def declare(self, raw, type_, init=None, where="VAR", keep=False, auto=False):
        n, t = flat(raw), (type_ or "").upper()
        if n in self.raw and self.raw[n].upper() != raw.upper():
            self.dirty.add(n)
            self.why.append(f"{raw} and {self.raw[n]} look the same here")
        self.raw[n] = raw
        self.vars[n] = {"type": t, "init": init, "where": where, "keep": keep, "auto": auto}
        if t not in SMALL and t not in X.KNOWN and not t.startswith(("ARRAY", "STRING(")):
            self.vars[n]["other"] = True
        return n

    def use(self, raw, type_="BOOL"):
        """A name that is read or written. If nobody declared it, its use says what it is."""
        raw = raw.strip()
        if re.search(r"\[[^\]]*[A-Za-z_]", raw):
            self.why.append(f"{raw}: the index is only known at run time")
            return BAD
        n = flat(raw)
        if n not in self.vars:
            self.declare(raw, type_, auto=True)
        elif self.vars[n]["auto"] and self.vars[n]["type"] == "BOOL" and type_ in NUMERIC:
            self.vars[n]["type"] = type_
        self.raw.setdefault(n, raw)
        return BAD if self.vars[n].get("other") else n

    def type(self, x):
        x = x.strip("()")
        return self.vars[x]["type"] if x in self.vars else "BOOL" if x in ("TRUE", "FALSE") else "TIME" if "#" in x and x[:1] == "T" else "REAL" if NUMBER.match(x) and "." in x else "INT" if NUMBER.match(x) else None

    def temp(self, type_="BOOL"):
        self.n += 1
        n = f"Z{self.n}_"
        self.vars[n] = {"type": type_, "init": None, "where": "VAR", "keep": False, "auto": False}
        return n

    def say(self, line):
        self.body.append(line)

    def set(self, target, value, only_if=None):
        if target == BAD:
            return
        self.written.add(target)
        if value == BAD or only_if == BAD:
            self.dirty.add(target)
        elif only_if in (None, "TRUE"):
            self.say(f"{target} := {value};")
        elif only_if != "FALSE":
            self.say(f"IF {only_if} THEN {target} := {value}; END_IF;")

    def call(self, inst, args, only_if=None):
        self.written.add(inst)
        if BAD in args.values() or only_if == BAD:
            self.dirty.add(inst)
            return
        line = f"{inst}({', '.join(f'{k} := {v}' for k, v in args.items())});"
        self.say(line if only_if in (None, "TRUE") else f"IF {only_if} THEN {line} END_IF;")

    def text(self):
        out = [f"{self.kind} {self.name}" + (f" : {self.result}" if self.result else "")]
        for n, v in self.vars.items():
            if v.get("other") and not v["type"].startswith("FB:"):
                continue
            t = v["type"][3:] if v["type"].startswith("FB:") else v["type"]
            where = "VAR_INPUT" if v["auto"] and n not in self.written and v["type"] in SMALL else v["where"]
            out.append(f"{where}{' RETAIN' if v['keep'] and where != 'VAR_INPUT' else ''}\n  {n} : {t}{' := ' + str(v['init']) if v['init'] not in (None, '') else ''};\nEND_VAR")
        return "\n".join(out + self.body + ["END_" + self.kind])


# ---------- functions that every platform has, under some name
COMPARE = {"GT": ">", "GE": ">=", "EQ": "=", "LE": "<=", "LT": "<", "NE": "<>"}
MATH = {"ADD": "+", "SUB": "-", "MUL": "*", "DIV": "/", "MOD": "MOD"}


def function(u, name, args):
    """(expression, type) of a standard function, or (BAD, None)."""
    n = name.upper()
    n = re.sub(r"^(ADD|SUB|MUL|DIV|MOD|GT|GE|EQ|LE|LT|NE|AND|OR|XOR|MAX|MIN|SEL|LIMIT|MOVE)_(\w+)$", lambda m: m[1] if m[2] in SMALL else m[0], n)
    if not args or any(a in (BAD, None) for a in args):
        return BAD, None
    types = [u.type(a) for a in args]
    wide = next((t for t in ("LREAL", "REAL", "TIME") if t in types), next((t for t in types if t in NUMERIC and t != "INT"), next((t for t in types if t), None)))
    if n in ("AND", "OR", "XOR"):
        return both(n, *args), types[0] or "BOOL"
    if n == "NOT" and len(args) == 1:
        return no(args[0]), types[0] or "BOOL"
    if n in COMPARE and len(args) > 1:
        return both("AND", *[f"({a} {COMPARE[n]} {b})" for a, b in zip(args, args[1:])]), "BOOL"
    if n in MATH and len(args) > 1:
        return "(" + f" {MATH[n]} ".join(args) + ")", wide or "INT"
    if n == "MOVE":
        return args[0], types[0]
    if n in ("MAX", "MIN") and len(args) > 1:
        x = args[0]
        for y in args[1:]:
            x = f"{n}({x}, {y})"
        return x, wide or "INT"
    if n in ("SEL", "LIMIT") and len(args) == 3:
        return f"{n}({', '.join(args)})", (types[1] or types[2] if n == "SEL" else wide) or "INT"
    if n == "ABS" and len(args) == 1:
        return f"ABS({args[0]})", wide or "INT"
    m = re.match(r"TO_(\w+)$", n)
    if m and m[1] in SMALL and m[1] != "STRING" and len(args) == 1 and types[0] != "STRING":
        return f"{n}({args[0]})", m[1]
    m = re.match(r"(\w+)_TO_(\w+)$", n)
    if m and m[1] in SMALL and m[2] in SMALL and "STRING" not in (m[1], m[2]) and len(args) == 1:
        return f"{n}({args[0]})", m[2]
    return BAD, None


# ---------- Structured Text with names that this reader has to make plain
def dotted(u, text, known=()):
    """Names with dots become plain names. Outputs of timers and other blocks stay."""
    keep = re.split(r"('(?:[^'\n])*'|//[^\n]*|\(\*.*?\*\))", text, flags=re.S)

    def one(m):
        first = flat(m[0].split(".")[0])
        v = u.vars.get(first)
        if v and (v["type"] in X.KNOWN or v["type"].startswith("FB:")) or first in known:
            return m[0]
        return flat(m[0])
    for i in range(0, len(keep), 2):
        keep[i] = re.sub(r"(?<![\w#.])[A-Za-z_]\w*(?:\[\d+\])?(?:\.\w+(?:\[\d+\])?)+(?!\s*\()", one, keep[i])
    return "".join(keep)


def add_text(u, text):
    """Puts Structured Text into a unit. Names that nobody declared get the type that their use shows."""
    text = dotted(u, text)
    try:
        body = X.Reader(f"PROGRAM P\n{text}\nEND_PROGRAM").units()["P"]["body"]
    except X.Unknown as exc:
        raise Cannot(f"Structured Text that this reader does not know ({exc})") from exc
    types = {}

    def see(e, want):
        k = e[0]
        if k == "var":
            if want and types.get(e[1], "BOOL") == "BOOL":
                types[e[1]] = want
            types.setdefault(e[1], None)
        elif k == "not":
            see(e[1], "BOOL")
        elif k == "op":
            t = "BOOL" if e[1] in ("AND", "OR", "XOR") else None
            if e[1] in COMPARE.values() or e[1] in MATH.values():
                t = "REAL" if any(x[0] == "num" and isinstance(x[1], float) for x in e[2:4]) else "BOOL" if any(x[0] == "num" and isinstance(x[1], bool) or x[0] == "not" for x in e[2:4]) else "DINT"
                t = next((u.vars[x[1]]["type"] for x in e[2:4] if x[0] == "var" and x[1] in u.vars), "STRING" if any(x[0] == "num" and isinstance(x[1], str) for x in e[2:4]) else t)
            see(e[2], t); see(e[3], t)
        elif k in (".", "[]", "neg"):
            for x in e[1:]:
                if isinstance(x, tuple):
                    see(x, None)
        elif k == "call":
            for x in e[2]:
                see(x[2] if x[0] == "arg" else x, None)

    def kind(e):
        return "BOOL" if e[0] == "not" or e[0] == "num" and isinstance(e[1], bool) or e[0] == "op" and e[1] in ("AND", "OR", "XOR", *COMPARE.values()) or e[0] == "." and e[2] in ("Q", "Q1") else "REAL" if e[0] == "num" and isinstance(e[1], float) else "STRING" if e[0] == "num" and isinstance(e[1], str) else u.vars[e[1]]["type"] if e[0] == "var" and e[1] in u.vars else None

    def walk(b):
        for s in b:
            if s[0] == "set":
                u.written.add(X.root(s[1]))
                see(s[1], kind(s[2])); see(s[2], kind(s[1]))
            elif s[0] == "if":
                for c, y in s[1]:
                    see(c, "BOOL"); walk(y)
                walk(s[2])
            elif s[0] == "case":
                see(s[1], "DINT")
                for _, y in s[2]:
                    walk(y)
                walk(s[3] or [])
            elif s[0] == "for":
                types.setdefault(s[1], "DINT"); u.written.add(s[1])
                for e in s[2:5]:
                    see(e, "DINT")
                walk(s[5])
            elif s[0] in ("while", "repeat"):
                see(s[1], "BOOL"); walk(s[2])
            elif s[0] == "fb":
                u.written.add(s[1])
                for n, e in s[2]:
                    see(e, None if n in ("PT", "PV") else "BOOL" if u.vars.get(s[1], {}).get("type") in X.KNOWN else None)
                for _, e in s[3]:
                    u.written.add(X.root(e)); see(e, None)
    walk(body)
    for n, t in types.items():
        if n not in u.vars:
            u.declare(n, t or "DINT", auto=True)
        if u.vars[n].get("other") and not u.vars[n]["type"].startswith("FB:"):
            raise Cannot(f"it uses {n} of type {u.vars[n]['type'] or 'unknown'}")
    for w in re.findall(r"\b([A-Za-z_]\w*)\s*\(", text):
        if w.upper() in u.vars and u.vars[w.upper()].get("other") and not u.vars[w.upper()]["type"].startswith("FB:"):
            raise Cannot(f"it calls {w}, which is not here")
    u.say(text)


# ---------- PLCopen XML
class Network:
    """Ladder and FBD of PLCopen XML: a graph of boxes, contacts and coils with connections."""

    def __init__(self, u, body, types):
        self.u, self.types = u, types                      # types: names of the blocks in this project
        self.el = {e.get("localId"): e for e in body if e.get("localId")}
        self.done, self.busy, self.uses = {}, set(), {}
        for e in self.el.values():
            for c in under(e, "connection"):
                k = c.get("refLocalId"), c.get("formalParameter") or ""
                self.uses[k] = self.uses.get(k, 0) + 1
        self.lines = {(e.get("name") or next((x.text for x in kids(e, "name")), "")): e for e in body if tag(e) == "connector"}

    def expr(self, text, type_="BOOL"):
        text = (text or "").strip()
        if NUMBER.match(text) or text.upper() in ("TRUE", "FALSE") or re.match(r"[A-Za-z]+#", text) or re.match(r"\d+#", text):
            return text.upper()
        if re.match(r"[%A-Za-z_][\w.\[\]%]*$", text):
            v = self.u.vars.get(flat(text.split(".")[0]))
            if "." in text and v and (v["type"] in X.KNOWN or v["type"].startswith("FB:")):
                return text.upper()
            return self.u.use(text, type_)
        return BAD

    def come(self, e, type_="BOOL"):
        """What arrives at the input of an element. Several lines at one point are an OR."""
        got = [self.leave(c.get("refLocalId"), c.get("formalParameter") or "", type_) for p in ([e] if tag(e) == "connectionPointIn" else kids(e, "connectionPointIn")) for c in kids(p, "connection")]
        if tag(e) in ("contact", "coil") and any(self.u.type(x) in NUMERIC for x in got):      # a number where power flows: it is not clear which output is meant
            return BAD
        return None if not got else got[0] if len(got) == 1 else both("OR", *got)

    def edge(self, e, x, name="E"):
        k = e.get("edge", "none")
        if k in ("none", "", None) or x == BAD:
            return x
        i = self.u.temp("R_TRIG" if k == "rising" else "F_TRIG")
        self.u.call(i, {"CLK": x})
        return f"{i}.Q"

    def leave(self, id_, param="", type_="BOOL"):
        e = self.el.get(id_)
        if e is None:
            return BAD
        k = tag(e)
        if k in ("leftPowerRail",):
            return "TRUE"
        if k == "block":
            return self.block(id_, param)
        if k == "continuation":
            c = self.lines.get(e.get("name") or next((x.text for x in kids(e, "name")), ""))
            return self.come(c) if c is not None else BAD
        if (id_, param) in self.done:
            return self.done[id_, param]
        if id_ in self.busy:
            return BAD
        self.busy.add(id_)
        if k == "contact":
            x = self.come(e)
            v = self.edge(e, self.expr(next((y.text for y in kids(e, "variable")), "")))
            out = both("AND", x, no(v) if e.get("negated") == "true" else v)
        elif k in ("inVariable", "inOutVariable"):
            out = self.expr(next((y.text for y in kids(e, "expression")), ""), type_)
            out = no(out) if e.get("negated", e.get("negatedOut")) == "true" else out
        elif k == "coil":
            out = self.come(e)
        else:
            out = BAD
        self.busy.discard(id_)
        if self.uses.get((id_, param), 0) > 1 and out not in ("TRUE", "FALSE", BAD) and k != "inVariable" and not re.match(r"Z\d+_$", out):
            t = self.u.temp()
            self.u.set(t, out)
            out = t
        self.done[id_, param] = out
        return out

    def inputs(self, e):
        blank = iter({"SEL": ("G", "IN0", "IN1"), "LIMIT": ("MN", "IN", "MX")}.get((e.get("typeName") or "").upper(), [f"IN{i}" for i in range(1, 99)]))
        for v in [v for g in kids(e, "inputVariables") for v in kids(g, "variable")]:
            name = v.get("formalParameter", "").upper() or next(blank)      # CODESYS leaves the names of the inputs empty
            x = self.come(v, "DINT" if re.match(r"IN\d*$|K$|PV$|MN$|MX$", name) and not self.logic(e) else "BOOL")
            if x is not None:
                x = self.edge(v, x)
                yield name, no(x) if v.get("negated") == "true" else x

    @staticmethod
    def logic(e):
        return (e.get("typeName") or "").upper() in ("AND", "OR", "XOR", "NOT", "TON", "TOF", "TP", "SR", "RS", "SEL", "MOVE")

    def block(self, id_, param=None):
        e, u = self.el[id_], self.u
        name, inst = e.get("typeName", ""), e.get("instanceName")
        param = (param or "").upper()
        back = next((v for g in kids(e, "inOutVariables") for v in kids(g, "variable") if v.get("formalParameter", "").upper() == param), None)
        if back is not None and param:
            return self.come(back) or BAD
        if id_ not in self.done:
            if id_ in self.busy:                    # a loop in the drawing: the value of the scan before
                return f"{flat(inst)}.{param}" if inst and flat(inst) in u.vars else self.memory(id_)
            self.busy.add(id_)
            args = dict(self.inputs(e))
            en = args.pop("EN", None)
            shared = {v.get("formalParameter", "").upper(): self.come(v) for g in kids(e, "inOutVariables") for v in kids(g, "variable")}
            if inst:
                i, t = flat(inst), name.upper()
                if t in X.KNOWN or t in self.types:
                    if i not in u.vars:
                        u.declare(inst, t if t in X.KNOWN else "FB:" + t)
                    args = {{"S": "S1", "R1": "R"}.get(k, k) if t == "SR" else {"S1": "S", "R": "R1"}.get(k, k) if t == "RS" else k: x for k, x in args.items()}
                    u.call(i, {k: x for k, x in {**args, **shared}.items() if x is not None}, en)
                    for x in shared.values():
                        if x and x != BAD:
                            u.written.add(x)
                    self.done[id_] = ("fb", i, en or "TRUE")
                else:
                    u.why.append(f"block {name} is not known")
                    for x in shared.values():
                        if x and x != BAD:
                            u.written.add(x); u.dirty.add(x)
                    self.done[id_] = ("bad", None, en or "TRUE")
            else:
                order = list(args.values()) if name.upper() not in ("SEL", "LIMIT") else [args.get(k) for k in (("G", "IN0", "IN1") if name.upper() == "SEL" else ("MN", "IN", "MX"))]
                out, t = function(u, name, order)
                if out == BAD and name.upper() in self.types and BAD not in order:
                    out, t = f"{flat(name)}({', '.join(f'{k} := {x}' for k, x in args.items())})", self.types[name.upper()]
                if out == BAD:
                    u.why.append(f"function {name} is not known or gets a value that is not")
                many = sum(n for (i, p), n in self.uses.items() if i == id_ and p.upper() != "ENO") > 1
                if out != BAD and (many or en or (id_, "memory") in self.done) and not re.match(r"Z\d+_$|-?[\d.]+$", out):
                    r = self.memory(id_, t or "BOOL")
                    u.set(r, out, en)
                    out = r
                self.done[id_] = ("fun", out, en or "TRUE")
            self.busy.discard(id_)
        k, x, en = self.done[id_]
        if param == "ENO":
            return en
        neg = next((v.get("negated") == "true" for g in kids(e, "outputVariables") for v in kids(g, "variable") if v.get("formalParameter", "").upper() == param), False)
        x = BAD if k == "bad" else f"{x}.{param or 'Q'}" if k == "fb" else x
        return no(x) if neg else x

    def enabled(self, e):
        """A block that is not enabled writes nothing: what it is connected to keeps its value."""
        lines = [c for p in kids(e, "connectionPointIn") for c in kids(p, "connection")]
        got = self.done.get(lines[0].get("refLocalId")) if tag(e) != "coil" and len(lines) == 1 and (lines[0].get("formalParameter") or "").upper() != "ENO" else None
        return got[2] if isinstance(got, tuple) and got[2] != "TRUE" else None

    def memory(self, id_, type_="BOOL"):
        k = id_, "memory"
        if k not in self.done:
            self.done[k] = self.u.temp(type_)
        elif type_ != "BOOL":
            self.u.vars[self.done[k]]["type"] = type_
        return self.done[k]

    def run(self):
        """Every rung or network from top to bottom, and in it from top to bottom and left to right, or by the order that the file gives."""
        root = {i: i for i in self.el}

        def find(i):
            while root[i] != i:
                i = root[i]
            return i
        for i, e in self.el.items():
            if tag(e) == "jump" or tag(e) == "label":
                raise Cannot("it has jumps between networks")
            for c in under(e, "connection"):
                r = c.get("refLocalId")
                if r in self.el and "Rail" not in tag(self.el[r]) and "Rail" not in tag(e):
                    root[find(r)] = find(i)
        where = {}
        for n, (i, e) in enumerate(self.el.items()):
            p = next(iter(kids(e, "position")), None)
            x, y = (float(p.get("x", 0)), float(p.get("y", 0))) if p is not None else (0, 0)
            where[i] = (y, x, n)
        top = {}
        for i in self.el:
            if "Rail" not in tag(self.el[i]) and tag(self.el[i]) != "comment":
                top[find(i)] = min(top.get(find(i), (1e9, 0, 0)), where[i])
        sinks = [i for i, e in self.el.items() if tag(e) in ("coil", "outVariable", "return") or tag(e) == "inOutVariable" and kids(e, "connectionPointIn") and under(e, "connection") or tag(e) == "block" and e.get("instanceName")]
        given = lambda i: int(self.el[i].get("executionOrderId") or 0)
        for i in sorted(sinks, key=lambda i: (0, given(i), 0) if given(i) else (1, top[find(i)], (tag(self.el[i]) == "block", where[i]))):
            e = self.el[i]
            if tag(e) == "block":
                self.block(i)
                continue
            x = self.come(e, "DINT")
            if tag(e) == "return":
                if x == BAD:
                    raise Cannot("it stops at a place that depends on something unknown")
                self.u.say(f"IF {x or 'TRUE'} THEN RETURN; END_IF;")
                continue
            if x is None:
                continue
            name = next((y.text for y in kids(e, "variable", "expression")), "") or ""
            to = self.expr(name, self.u.type(x) or "BOOL")
            if to in (BAD, "") or "." in to:
                self.u.why.append(f"{name} cannot be written here")
                continue
            x = self.edge(e, no(x) if e.get("negated", e.get("negatedIn")) == "true" else x)
            s = e.get("storage", "none")
            if s in ("set", "reset"):
                self.u.set(to, "TRUE" if s == "set" else "FALSE", x)
            else:
                self.u.set(to, x, self.enabled(e))


def sfc(u, steps, transitions, actions, run_action, first_wins=True):
    """The rules of IEC 61131-3 for a chart.

    steps {name: is_first}, transitions [(from, to, condition)] by priority, actions [(step, qualifier, time, name, is_variable)].
    """
    on = {s: u.declare(f"{s}_X_", "BOOL", "TRUE" if first else None) for s, first in steps.items()}
    timers = {}

    def timer(step, time_):
        """A timer for a step and a time. It runs from the scan in which the step begins, also if the step was left in the same scan."""
        k = step, round(X.time_ms(time_))
        if k not in timers:
            timers[k] = u.declare(f"{step}_{k[1]}MS_", "TON")
        return timers[k]
    longest = max([X.time_ms(t) for _, _, c in transitions for t in re.findall(r"\bT(?:IME)?#[\d.a-z_]+", c, re.I)] or [0])

    def step_names(x):
        find = lambda n: next((s for s in steps if flat(s) == n.upper()), None)
        time_ = r"(T(?:IME)?#[\d.a-z_]+)"

        def limit(m):
            s = find(m[1])
            return m[0] if s is None else f"{timer(s, m[3])}.Q" if m[2] == ">=" else f"(NOT {timer(s, m[3])}.Q)"

        def one(m):
            s = find(m[1])
            return m[0] if s is None else on[s] if m[2].upper() == "X" else f"{timer(s, f'T#{int(longest) + 1}ms')}.ET"
        return x if x == BAD else re.sub(r"\b([A-Za-z_]\w*)\.([XT])\b", one, re.sub(rf"\b([A-Za-z_]\w*)\.T\s*(>=|<)(?!>)\s*{time_}", limit, x, flags=re.I), flags=re.I)
    conds = [step_names(c) for _, _, c in transitions]
    for s, q, t, _, _ in actions:
        if q in ("L", "D") and re.match(r"T(IME)?#[\d.a-z_]+$", t or "", re.I):
            timer(s, t)
    for (s, ms), t in timers.items():
        u.call(t, {"IN": on[s], "PT": f"T#{ms}ms"})
    fired = []
    for (a, _, _), c in zip(transitions, conds):
        t = u.temp()
        earlier = [no(f) for (b, _, _), f in zip(transitions, fired) if first_wins and set(b) & set(a)]
        u.set(t, both("AND", *[on[s] for s in a], c, *earlier))
        fired.append(t)
        if c == BAD:
            u.dirty.update(on.values())
    off = [[(s, "FALSE", t) for s in a] for (a, _, _), t in zip(transitions, fired)]
    new = [[(s, "TRUE", t) for s in b] for (_, b, _), t in zip(transitions, fired)]
    for s, x, t in [y for z in (off + new if first_wins else [q for pair in zip(off, new) for q in pair]) for y in z]:
        u.set(on[s], x, t)
    for (s, ms), t in timers.items():
        begun = both("OR", *[f for (_, b, _), f in zip(transitions, fired) if s in b])
        u.call(t, {"IN": "FALSE", "PT": f"T#{ms}ms"}, both("OR", begun, no(on[s])))
        u.call(t, {"IN": on[s], "PT": f"T#{ms}ms"}, begun)
    by = {}
    for s, q, time_, name, var in actions:
        by.setdefault((name, var), []).append((s, (q or "N").upper(), time_))
    for (name, var), uses in by.items():
        act, stored, off = [], None, []
        for s, q, time_ in uses:
            if q in ("L", "D", "SD", "DS", "SL") and not re.match(r"T(IME)?#[\d.a-z_]+$", time_ or "", re.I):
                q = BAD
            if q == "N":
                act.append(on[s])
            elif q in ("P", "P1", "P0"):
                i = u.temp("F_TRIG" if q == "P0" else "R_TRIG")
                u.call(i, {"CLK": on[s]})
                act.append(f"{i}.Q" if q != "P0" else f"({i}.Q AND {u.declare(f'{s}_WAS_', 'BOOL')})")
                if q == "P0":
                    u.set(flat(f"{s}_WAS_"), both("OR", flat(f"{s}_WAS_"), on[s]))
            elif q in ("L", "D"):
                i = timer(s, time_)
                act.append(f"({on[s]} AND {'' if q == 'D' else 'NOT '}{i}.Q)")
            elif q in ("S", "R"):
                stored = stored or u.temp()
                (off.append(on[s]) if q == "R" else u.set(stored, "TRUE", on[s]))
            else:
                act.append(BAD)
        if off and stored:
            u.set(stored, "FALSE", both("OR", *off))
        x = both("OR", *act, stored) if act or stored else "FALSE"
        x = both("AND", x, *[no(y) for y in off]) if off else x
        run_action(name, var, x)


def after(u, name, x, var):
    """A variable follows its action: on with it, and off when it ends."""
    if x == BAD:
        u.dirty.add(var); u.written.add(var)
        return
    was = u.declare(f"{name}_A_", "BOOL")
    u.set(var, "TRUE", x)
    u.set(var, "FALSE", f"({was} AND NOT {x})" if x != "FALSE" else was)
    u.set(was, x)


def plcopen_sfc(u, p, body, types, standard=True):
    el = {e.get("localId"): e for e in body if e.get("localId")}
    net = Network(u, body, types)
    place = {i: (float(next((q.get("x", 0) for q in kids(e, "position")), 0)), n) for n, (i, e) in enumerate(el.items())}
    refs = lambda e: [c.get("refLocalId") for q in kids(e, "connectionPointIn") for c in kids(q, "connection")]
    more = lambda e: [r for x in kids(e, "connectionPointIn", "selectionConvergence", "connectionPointInAction") for r in [c.get("refLocalId") for c in under(x, "connection")]]
    for e in el.values():
        if tag(e) == "step" and any((x.text or "").strip() for a in kids(e, "addData") for x in a.iter()):
            raise Cannot("its steps carry data of the maker, such as entry and exit actions")
        if tag(e) == "macroStep":
            raise Cannot("it has macro steps")

    def back(ids, want):
        out = []
        for i in ids:
            e = el.get(i)
            if e is None:
                raise Cannot("a line in the chart leads nowhere")
            if tag(e) in want:
                out.append(i)
            elif tag(e) in ("selectionDivergence", "selectionConvergence", "simultaneousDivergence", "simultaneousConvergence"):
                out += back(more(e), want)
            elif tag(e) not in ("step", "transition"):
                raise Cannot(f"{tag(e)} in the chart")
        return out
    steps = {e.get("name"): e.get("initialStep") == "true" for e in el.values() if tag(e) == "step"}
    if sum(steps.values()) != 1:
        raise Cannot("the chart needs exactly one first step")
    to = {}
    for i, e in el.items():
        if tag(e) in ("step", "jumpStep"):
            for t in back(more(e), ("transition",)):
                to.setdefault(t, []).append(e.get("name") or e.get("targetName"))
    if any(s not in steps for v in to.values() for s in v):
        raise Cannot("a jump leads to a step that is not in the chart")
    bodies = lambda what: {x.get("name"): x for g in kids(p, what) for x in kids(g, what[:-1])}
    named, acts = bodies("transitions"), bodies("actions")

    def written(b, target=None):
        """A condition or action in its own language."""
        st, net2 = next(iter(under(b, "ST")), None), next(iter(under(b, "LD", "FBD")), None)
        if st is not None:
            return "".join(st.itertext()).strip()
        if net2 is not None and target:
            n = Network(u, net2, types)
            for e in n.el.values():
                if tag(e) == "coil" and not kids(e, "variable") or tag(e) in ("outVariable", "coil") and (next((y.text for y in kids(e, "variable", "expression")), "") or "") in ("", target):
                    return n.come(e) or BAD
        return BAD

    def condition(e):
        for c in kids(e, "condition"):
            for x in kids(c, "inline"):
                return cond_text(written(x, x.get("name") or "-"))
            for x in kids(c, "reference"):
                t = named.get(x.get("name"))
                return cond_text(written(t, x.get("name"))) if t is not None else net.expr(x.get("name"))
            got = [net.leave(k.get("refLocalId"), k.get("formalParameter") or "") for k in under(c, "connection")]
            if got:
                return both("OR", *got)
        return BAD

    def cond_text(t):
        if t == BAD:
            return BAD
        t = re.sub(r"^\s*:=|;\s*$", "", t.strip())
        safe = re.sub(r"\b(\w+)\.([XxTt])\b", lambda m: m[0] if any(flat(s) == m[1].upper() for s in steps) else flat(m[0]), t)
        probe = Unit("P")
        probe.vars = dict(u.vars)
        try:
            add_text(probe, "Z_ := " + re.sub(r"\b(\w+)\.[Xx]\b", "TRUE", re.sub(r"\b(\w+)\.[Tt]\b", "T#1ms", safe)) + ";")
        except Cannot:
            return BAD
        for n, v in probe.vars.items():
            if n != "Z_":
                u.vars.setdefault(n, v)
        return f"({safe})"
    trans = []
    for i in sorted((i for i, e in el.items() if tag(e) == "transition"), key=lambda i: (int(el[i].get("priority") or 0), place[i]) if standard else (0, (0, place[i][1]))):
        trans.append(([el[s].get("name") for s in back(refs(el[i]), ("step",))], to.get(i, []), condition(el[i])))
        if not trans[-1][1]:
            raise Cannot("a transition leads nowhere")
    actions, inline = [], {}
    for e in el.values():
        if tag(e) == "actionBlock":
            at = back([c.get("refLocalId") for q in kids(e, "connectionPointIn") for c in under(q, "connection")], ("step",))
            for a in kids(e, "action"):
                ref = next((x.get("name") for x in kids(a, "reference")), None)
                body_ = next(iter(kids(a, "inline")), None)
                if ref is None and body_ is None:
                    continue
                name = ref or f"Inline{len(inline)}"
                if ref is None:
                    inline[name] = body_
                for s in at:
                    actions.append((el[s].get("name"), a.get("qualifier"), a.get("duration"), name, ref is not None and ref not in acts))

    def run_action(name, var, x):
        if var:
            v = net.expr(name)
            if v != BAD:
                after(u, name, x, v)
            return
        b = inline.get(name) if name in inline else acts[name]
        side = Unit("P")
        side.vars, side.n, side.raw = u.vars, u.n, u.raw
        st = "".join("".join(z.itertext()) for z in under(b, "ST"))
        if st.strip():
            add_text(side, st)
        else:
            for z in under(b, "LD", "FBD"):
                Network(side, z, types).run()
            if under(b, "IL"):
                il(side, "".join("".join(z.itertext()) for z in under(b, "IL")))
        u.n = side.n
        u.written |= side.written
        u.dirty |= side.dirty
        if x == BAD:
            u.dirty |= side.written
            return
        was = u.declare(f"{name}_A_", "BOOL")
        u.say(f"IF {x} OR {was} THEN" if standard else f"IF {x} THEN")           # see plcopen()
        u.body += side.body
        u.say("END_IF;")
        u.set(was, x)
    place_of = {n: k for k, n in enumerate(acts)}
    actions.sort(key=lambda a: (not a[4], place_of.get(a[3], len(place_of))))         # variables first, then the actions as the file lists them
    sfc(u, steps, trans, actions, run_action, standard)


# ---------- Instruction List
def il(u, text):
    text = re.sub(r"\(\*.*?\*\)|//[^\n]*", lambda m: re.sub(r"[^\n]", " ", m[0]), text, flags=re.S)
    cr, stack = None, []
    ops = {"AND": "AND", "&": "AND", "OR": "OR", "XOR": "XOR", **MATH, **COMPARE}

    def value(x):
        x = x.strip()
        if NUMBER.match(x) or x.upper() in ("TRUE", "FALSE") or "#" in x:
            return x.upper()
        v = u.vars.get(flat(x.split(".")[0]))
        return x.upper() if "." in x and v and (v["type"] in X.KNOWN or v["type"].startswith("FB:")) else u.use(x, "BOOL")

    def hold(x):
        nonlocal cr
        cr = x

    def mix(op, a, b):
        return BAD if BAD in (a, b) or a is None else f"({a} {op} {b})"
    lines = re.sub(r"\(\s*\n", "( ", text)
    for line in lines.splitlines():
        line = line.strip().rstrip(";").strip()
        if not line:
            continue
        m = re.match(r"(?:(\w+)\s*:(?!=)\s*)?(.*)$", line)
        if m[1]:
            raise Cannot("it has jumps between lines")
        if not m[2]:
            continue
        m = re.match(r"([A-Z&]+)(\()?\s*(.*)$", m[2], re.I)
        if line == ")":
            op, neg, old = stack.pop()
            hold(mix(op, old, no(cr) if neg else cr))
            continue
        if not m:
            raise Cannot(f"the line {line}")
        op, arg = m[1].upper(), m[3].strip()
        if m[2] and op not in ("CAL",):
            arg = "(" + arg
        neg = op.endswith("N") and op not in ("RETURN",) and op[:-1] in ("LD", "ST", "AND", "&", "OR", "XOR")
        op = op[:-1] if neg else op
        if op == "LD":
            x = value(arg)
            hold(no(x) if neg else x)
        elif op in ("ST", "S", "R"):
            to = value(arg)
            if to == BAD or "." in to:
                raise Cannot(f"it writes to {arg}")
            if op == "ST":
                if u.vars[to]["auto"] and u.type(cr or BAD) in NUMERIC:
                    u.vars[to]["type"] = u.type(cr)
                u.set(to, no(cr) if neg else cr or BAD)
                hold(to if not neg else no(to))
            else:
                u.set(to, "TRUE" if op == "S" else "FALSE", cr or BAD)
        elif op == "NOT":
            hold(no(cr))
        elif op in ops and arg.startswith("("):
            stack.append((ops[op], neg, cr))
            rest = arg[1:].strip()
            hold(value(rest) if rest else None)
        elif op in ops:
            x = value(arg)
            hold(mix(ops[op], cr, no(x) if neg else x))
        elif op == "CAL" and "(" in line:
            inst, args = re.match(r"CAL\s+(\w+)\s*\((.*)\)$", line, re.I | re.S).groups() if re.match(r"CAL\s+\w+\s*\(.*\)$", line, re.I | re.S) else (None, None)
            if not inst or flat(inst) not in u.vars or u.vars[flat(inst)]["type"] not in X.KNOWN:
                raise Cannot(f"the call {line}")
            pairs = dict(y.split(":=") for y in args.split(",") if ":=" in y)
            u.call(flat(inst), {k.strip().upper(): value(y) for k, y in pairs.items()})
        else:
            raise Cannot(f"the instruction {op}")
    if stack:
        raise Cannot("a bracket is not closed")


# ---------- a whole project of PLCopen XML
def enums(root):
    """Writes the numbers of lists such as E_Step.IDLE where the project uses their names."""
    lists, names = {}, {}
    for t in under(root, "dataType"):
        for e in under(t, "enum"):
            n, got = -1, {}
            for v in under(e, "value"):
                x = v.get("value")
                if x is not None and not re.match(r"-?\d+$", x):
                    got = {}
                    break
                n = int(x) if x is not None else n + 1
                got[v.get("name").upper()] = str(n)
            if got:
                lists[t.get("name").upper()] = got
                for k, x in got.items():
                    names.setdefault(k, set()).add(x)
    if not lists:
        return
    taken = {v.get("name", "").upper() for v in under(root, "variable")}
    alone = {k: next(iter(x)) for k, x in names.items() if len(x) == 1 and k not in taken}

    def plain(text):
        def one(m):
            if m[0][0] in "'(/":
                return m[0]
            a, _, b = m[0].upper().partition(".")
            return lists[a].get(b, m[0]) if a in lists and b else alone.get(a, m[0]) if not b else m[0]
        return re.sub(r"'[^'\n]*'|\(\*.*?\*\)|//[^\n]*|(?<![\w.#])[A-Za-z_]\w*(?:\.\w+)*", one, text, flags=re.S)
    for x in root.iter():
        if tag(x) == "derived" and (x.get("name") or "").upper() in lists:
            x.tag = "INT"
        elif tag(x) == "simpleValue" and x.get("value"):
            x.set("value", plain(x.get("value")))
        elif tag(x) in ("ST", "expression", "xhtml", "p") and x.text:
            x.text = plain(x.text)


def plcopen(root, standard=True):
    """{name: Unit}, {name: why not}. Blocks first, so that programs know them.

    Charts run differently on platforms. By the standard, the first of several transitions wins, and an action runs once more after its
    end. OpenPLC and Beremiz (matiec) take every transition that is true, and end the action at once. So a chart is searched with both.
    """
    enums(root)
    pous = {p.get("name").upper(): p for p in under(root, "pou")}
    shared = {v.get("name").upper(): (v, g) for g in under(root, "globalVars") for v in kids(g, "variable")}
    results = {}
    for n, p in pous.items():
        r = next((x for f in kids(p, "interface") for x in kids(f, "returnType")), None)
        results[n] = kind_of(r) if r is not None else "FB"
    good, left = {}, {}

    def one(n, busy):
        if n in good or n in left:
            return
        p = pous[n]
        kind = {"program": "PROGRAM", "functionBlock": "FUNCTION_BLOCK", "function": "FUNCTION"}.get(p.get("pouType"))
        u = Unit(p.get("name"), kind, results[n] if kind == "FUNCTION" else None)
        if u.result:
            u.vars[u.name] = {"type": u.result, "init": None, "where": "VAR", "keep": False, "auto": False}
        used = {(b.get("typeName") or "").upper() for b in under(p, "block")} | {(d.get("name") or "").upper() for d in under(p, "derived")}
        text = " ".join("".join(s.itertext()) for s in under(p, "ST", "IL")).upper()
        used |= {m for m in pous if re.search(rf"\b{re.escape(m)}\s*\(", text)}
        for x in used & set(pous) - {n}:
            if x in busy:
                left[n] = "blocks that call each other"
                return
            one(x, busy | {n})
        types = {x: results[x] for x in good}
        try:
            for f in kids(p, "interface"):
                for g in f:
                    word = {"inputVars": "VAR_INPUT", "outputVars": "VAR_OUTPUT", "inOutVars": "VAR_IN_OUT", "localVars": "VAR", "externalVars": "VAR_EXTERNAL", "tempVars": "VAR", "globalVars": "VAR"}.get(tag(g))
                    for v in kids(g, "variable") if word else []:
                        keep = g.get("retain") == "true" or g.get("persistent") == "true"
                        if word == "VAR_EXTERNAL" and v.get("name").upper() in shared:
                            v, g2 = shared[v.get("name").upper()]
                            keep = g2.get("retain") == "true"
                        t = kind_of(next(iter(kids(v, "type")), None))
                        start = next((x.get("value") for i in kids(v, "initialValue") for x in kids(i, "simpleValue")), None)
                        t = "FB:" + t if t in types and types[t] == "FB" else t
                        u.declare(v.get("name"), t, start if t in SMALL or t.startswith("STRING(") else None, word, keep)
            # an address with a name is an input or output of the plant
            bodies = [b for q in kids(p, "body") for b in q if tag(b) in ("ST", "IL", "LD", "FBD", "SFC")]
            for b in bodies:
                if tag(b) == "ST":
                    add_text(u, "".join(b.itertext()))
                elif tag(b) == "IL":
                    il(u, "".join(b.itertext()))
                elif tag(b) == "SFC":
                    plcopen_sfc(u, p, b, types, standard)
                    u.chart = True
                else:
                    Network(u, b, types).run()
            if not bodies:
                raise Cannot("it has no body")
            for d, v in list(u.vars.items()):
                if v["type"].startswith("FB:") and good[v["type"][3:]].dirty:
                    u.dirty.add(d)
                    u.why.append(f"block {v['type'][3:]} is only partly understood")
            used_functions = [f for f in good if good[f].kind == "FUNCTION" and re.search(rf"\b{f}\(", "\n".join(u.body))]
            if any(good[f].dirty for f in used_functions):
                raise Cannot("it calls a function that is only partly understood")
            good[n] = u
        except (Cannot, X.Unknown) as exc:
            left[n] = str(exc)
    for n in pous:
        one(n, set())
    return good, left


def kind_of(t):
    x = next(iter(t), None) if t is not None else None
    if x is None:
        return "UNKNOWN"
    if tag(x) == "derived":
        return (x.get("name") or "").upper()
    if tag(x) == "array":
        d, b = kids(x, "dimension"), kids(x, "baseType")
        return f"ARRAY[{d[0].get('lower')}..{d[0].get('upper')}] OF {kind_of(b[0])}" if len(d) == 1 and b and kind_of(b[0]) in SMALL else "UNKNOWN"
    if tag(x) in ("string", "wstring") and x.get("length", "80") != "80":
        return f"STRING({x.get('length')})"
    return "STRING" if tag(x) == "wstring" else tag(x).upper()


def together(good, main=None):
    """The text of all programs and what they need, and the names that are not understood in each program."""
    progs = [u for u in good.values() if u.kind == "PROGRAM"]
    for u in progs:             # a global variable inside a block has to be in the program too
        todo, seen = [v["type"][3:] for v in u.vars.values() if v["type"].startswith("FB:")], set()
        while todo:
            t = todo.pop()
            if t in seen:
                continue
            seen.add(t)
            for n, v in good[t].vars.items():
                if v["type"].startswith("FB:"):
                    todo.append(v["type"][3:])
                elif v["where"] == "VAR_EXTERNAL" and not v.get("other"):
                    u.vars.setdefault(n, v)
    return "\n".join(u.text() for u in good.values()), {u.name: u for u in good.values()}
