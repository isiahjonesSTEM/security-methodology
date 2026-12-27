"""Reads Structured Text and tries to make a forbidden condition happen, scan by scan. Used by never_list.py.

It knows BOOL, whole numbers, REAL, TIME, STRING, one-dimensional arrays, IF, CASE, FOR, WHILE, REPEAT, own function blocks, and
TON, TONR, TOF, TP, R_TRIG, F_TRIG, SR, RS, CTU and CTD. Anything else is refused, never guessed. It runs nothing on a controller.
"""
import collections
import itertools
import math
import random
import re
import time


class Unknown(Exception):
    """Something in the logic that this reader does not know."""


class Fault(Exception):
    """The logic itself does something that stops a controller or destroys a value."""


RANGE = {"ULINT": (0, 2**64 - 1), "LWORD": (0, 2**64 - 1), "BOOL": (0, 1), "SINT": (-128, 127), "INT": (-32768, 32767), "DINT": (-2**31, 2**31 - 1), "LINT": (-2**63, 2**63 - 1), "USINT": (0, 255), "UINT": (0, 65535), "UDINT": (0, 2**32 - 1), "BYTE": (0, 255), "WORD": (0, 65535), "DWORD": (0, 2**32 - 1)}
TOKEN = re.compile(r"""(?P<skip>\s+|//[^\n]*|\(\*.*?\*\)|\{[^}]*\})|(?P<time>(?:T|TIME)\#[-\w.]+)|(?P<typed>[A-Z_]+\#(?:(?:2|8|16)\#[0-9A-F_]+|[-\w.]+))|(?P<real>\d[\d_]*\.\d+(?:E[-+]?\d+)?)|(?P<based>(?:2|8|16)\#[0-9A-F_]+)|(?P<int>\d[\d_]*)
|(?P<name>%[A-Z]*[\d.]+|[A-Z_]\w*)|(?P<op>:=|=>|<>|<=|>=|\*\*|\.\.|[-+*/=<>()\[\],;:.&])|(?P<text>'[^']*'|"[^"]*")""", re.I | re.X | re.S)
FIRST = "FIRST()"


def time_ms(text):
    total = sum(float(n) * {"d": 864e5, "h": 36e5, "m": 6e4, "s": 1e3, "ms": 1, "us": 1e-3}[u.lower()] for n, u in re.findall(r"([\d.]+)(ms|us|d|h|m|s)", text.split("#")[1].replace("_", ""), re.I))
    return -total if "#-" in text else total


def tokens(text):
    out, at, line = [], 0, 1
    while at < len(text):
        m = TOKEN.match(text, at)
        if not m:
            raise Unknown(f"line {line}: {text[at:at + 20]!r}")
        k, x = m.lastgroup, m[0]
        if k == "based":
            b, n = x.split("#")
            out.append(("num", int(n.replace("_", ""), int(b)), line))
        elif k == "int":
            out.append(("num", int(x.replace("_", "")), line))
        elif k == "real":
            out.append(("num", float(x.replace("_", "")), line))
        elif k == "time":
            out.append(("num", time_ms(x), line))
        elif k == "typed":
            t, n = x.upper().split("#", 1)
            try:
                if t not in RANGE and t not in ("REAL", "LREAL"):
                    raise ValueError
                y = {"TRUE": True, "FALSE": False}.get(n)
                if y is None:
                    base, _, digits = n.rpartition("#")
                    y = float(n) if t in ("REAL", "LREAL") else int(digits.replace("_", ""), int(base or 10))
                    y = bool(y) if t == "BOOL" else y
            except ValueError:
                raise Unknown(f"line {line}: the constant {x}") from None
            out.append(("num", y, line))
        elif k in ("name", "op", "text"):
            out.append((k, x.upper() if k != "text" else x, line))
        at, line = m.end(), line + x.count("\n")
    return out + [("end", "", line)]


OPS = {"GT": ">", "GE": ">=", "EQ": "=", "LE": "<=", "LT": "<", "NE": "<>", "ADD": "+", "SUB": "-", "MUL": "*", "DIV": "/", "MOD": "MOD", "AND": "AND", "OR": "OR", "XOR": "XOR"}
NAMED = {"SEL": ("G", "IN0", "IN1"), "LIMIT": ("MN", "IN", "MX")}


class Reader:
    def __init__(self, text, plain=False):
        self.t, self.i, self.plain = tokens(text), 0, plain      # plain: names may hold dots, as in a tag list

    def at(self, *x):
        return self.t[self.i][0] in ("name", "op") and self.t[self.i][1] in x

    def take(self, *x):
        if x and not self.at(*x):
            raise Unknown(f"line {self.t[self.i][2]}: {self.t[self.i][1]!r} where {' or '.join(x)} is expected")
        self.i += 1
        return self.t[self.i - 1]

    def when(self, *x):
        return self.take() if self.at(*x) else None

    # ---- expressions: tuples of (kind, ...)
    def expr(self, level=0):
        ops = (("OR",), ("XOR",), ("AND", "&"), ("=", "<>"), ("<", ">", "<=", ">="), ("+", "-"), ("*", "/", "MOD"))
        if level == len(ops):
            return self.unary()
        x = self.expr(level + 1)
        while self.at(*ops[level]):
            o = self.take()
            x = ("op", "AND" if o[1] == "&" else o[1], x, self.expr(level + 1), o[2])
        return x

    def unary(self):
        if self.at("NOT", "-", "+"):
            o = self.take()[1]
            return ("not", self.unary()) if o == "NOT" else ("neg", self.unary()) if o == "-" else self.unary()
        k, x, line = self.take()
        if k == "num":
            return ("num", x)
        if k == "text":
            return ("num", x[1:-1])
        if x == "(":
            e = self.expr()
            self.take(")")
            return e
        if k != "name":
            raise Unknown(f"line {line}: {x!r}")
        if x in ("TRUE", "FALSE"):
            return ("num", x == "TRUE")
        if self.at("("):
            self.take()
            args = []
            while not self.at(")"):
                if self.t[self.i][0] == "name" and self.t[self.i + 1][1] in (":=", "=>"):
                    n, way = self.take()[1], self.take()[1]
                    args.append(("arg", n, self.expr()) if way == ":=" else ("out", n, self.place(self.take()[1], line)))
                else:
                    args.append(self.expr())
                if not self.when(","):
                    break
            self.take(")")
            return self.known(x, args, line)
        return self.place(x, line)

    def known(self, x, args, line):
        """Functions that are only another way to write an operator, such as GE(a, b)."""
        plain = [a[2] if a[0] == "arg" else a for a in args if a[0] != "out" and a[:2] != ("arg", "EN")]
        if x in OPS and len(plain) > 1 and len(plain) == len(args):
            if x in ("GT", "GE", "EQ", "LE", "LT", "NE"):
                got = [("op", OPS[x], a, b, line) for a, b in zip(plain, plain[1:])]
                op = "AND"
            else:
                got, op = plain, OPS[x]
            e = got[0]
            for y in got[1:]:
                e = ("op", op, e, y, line)
            return e
        if x == "NOT" and len(plain) == len(args) == 1:
            return ("not", plain[0])
        if x == "MOVE" and len(plain) == len(args) == 1:
            return plain[0]
        if x in NAMED and len(args) == 3 and {a[1] for a in args if a[0] == "arg"} == set(NAMED[x]):
            args = [next(a[2] for a in args if a[1] == n) for n in NAMED[x]]
        elif x in ("MIN", "MAX") and len(plain) == len(args):
            args = plain
        return ("call", x, args, line)

    def place(self, x, line):
        while self.at(".", "["):
            if self.take()[1] == ".":
                n = self.take()
                x = f"{x}.{n[1]}" if self.plain else (("." , x, str(n[1])) if isinstance(x, tuple) else ("." , ("var", x, line), str(n[1])))
            elif self.plain:
                x = f"{x}[{self.take()[1]}]"
                self.take("]")
            else:
                i = self.expr()
                self.take("]")
                x = ("[]", x if isinstance(x, tuple) else ("var", x, line), i, line)
        return x if isinstance(x, tuple) else ("var", x, line)

    # ---- statements
    def block(self, *ends):
        out = []
        while not self.at(*ends):
            if self.when(";"):
                continue
            if self.t[self.i][0] == "end":
                raise Unknown(f"line {self.t[self.i][2]}: the end of a block is missing")
            out.append(self.statement())
        return out

    def statement(self):
        k, x, line = self.take()
        if k != "name":
            raise Unknown(f"line {line}: {x!r}")
        if x == "IF":
            parts, other = [], []
            c = self.expr(); self.take("THEN")
            parts.append((c, self.block("ELSIF", "ELSE", "END_IF")))
            while self.when("ELSIF"):
                c = self.expr(); self.take("THEN")
                parts.append((c, self.block("ELSIF", "ELSE", "END_IF")))
            has = bool(self.when("ELSE"))
            if has:
                other = self.block("END_IF")
            self.take("END_IF")
            return ("if", parts, other, line, has)
        if x == "__TRY":                      # the second part runs only after a fault, so it is searched too
            body = self.block("__CATCH", "__FINALLY", "__ENDTRY")
            caught = []
            if self.when("__CATCH"):
                self.take("(")
                while not self.when(")"):
                    self.take()
                caught = self.block("__FINALLY", "__ENDTRY")
            last = self.block("__ENDTRY") if self.when("__FINALLY") else []
            self.take("__ENDTRY")
            one = ("if", [(("num", True), body)], caught, line, True, "try")
            return ("if", [(("num", True), [one, *last])], [], line, False) if last else one
        if x == "CASE":
            e, parts, other = self.expr(), [], None
            self.take("OF")
            while not self.at("ELSE", "END_CASE"):
                labels = [self.label()]
                while self.when(","):
                    labels.append(self.label())
                self.take(":")
                body = []
                while not self.at("ELSE", "END_CASE") and not self.is_label():
                    if not self.when(";"):
                        body.append(self.statement())
                parts.append((labels, body))
            if self.when("ELSE"):
                other = self.block("END_CASE")
            self.take("END_CASE")
            return ("case", e, parts, other, line)
        if x == "FOR":
            n = self.take()[1]; self.take(":=")
            a = self.expr(); self.take("TO"); b = self.expr()
            s = self.expr() if self.when("BY") else ("num", 1)
            self.take("DO")
            body = self.block("END_FOR"); self.take("END_FOR")
            return ("for", n, a, b, s, body, line)
        if x == "WHILE":
            c = self.expr(); self.take("DO")
            body = self.block("END_WHILE"); self.take("END_WHILE")
            return ("while", c, body, line)
        if x == "REPEAT":
            body = self.block("UNTIL"); self.take()
            c = self.expr(); self.when(";"); self.take("END_REPEAT")
            return ("repeat", c, body, line)
        if x in ("RETURN", "EXIT"):
            return (x.lower(), line)
        if self.at("("):
            self.take()
            ins, outs = [], []
            while not self.at(")"):
                n = self.take()[1]
                if self.when("=>"):
                    outs.append((n, self.place(self.take()[1], line)))
                else:
                    self.take(":=")
                    ins.append((n, self.expr()))
                if not self.when(","):
                    break
            self.take(")")
            return ("fb", x, ins, outs, line)
        target = self.place(x, line)
        self.take(":=")
        e = self.expr()
        if e[0] == "call" and any(a[0] == "out" or a[:2] == ("arg", "EN") for a in e[2]):      # x := F(EN := on, IN := y, ENO => ok)
            on = next((a[2] for a in e[2] if a[:2] == ("arg", "EN")), ("num", True))
            if any(a[0] == "out" and a[1] != "ENO" for a in e[2]):
                raise Unknown(f"line {line}: {e[1]} with more than one result")
            do = [("set", a[2], on, line) for a in e[2] if a[0] == "out"]
            rest = [a for a in e[2] if a[0] != "out" and a[:2] != ("arg", "EN")]
            return ("if", [(("num", True), [*do, ("if", [(on, [("set", target, self.known(e[1], rest, line), line)])], [], line, False)])], [], line, False)
        return ("set", target, e, line)

    def label(self):
        neg = bool(self.when("-"))
        k, x, line = self.take()
        if k not in ("num", "name"):
            raise Unknown(f"line {line}: {x!r} in CASE")
        x = -x if neg else x
        return (x, self.take()[1]) if self.when("..") else (x, x)

    def is_label(self):
        j = self.i
        while True:
            j += self.t[j][1] == "-"
            if self.t[j][0] not in ("num", "name"):
                return False
            j += 1
            if self.t[j][1] == ":":
                return True
            if self.t[j][1] not in (",", ".."):
                return False
            j += 1

    # ---- declarations
    def units(self):
        out = {}
        while self.t[self.i][0] != "end":
            if self.when(";"):
                continue
            k, x, line = self.take()
            if x not in ("PROGRAM", "FUNCTION_BLOCK", "FUNCTION"):
                raise Unknown(f"line {line}: {x!r}. Give programs and function blocks, with their declarations")
            name, v = self.take()[1], []
            if x == "FUNCTION":
                self.take(":")
                v.append({"name": name, "type": self.take()[1], "where": "VAR", "keep": False, "at": None, "size": None, "init": None})
            while self.at("VAR", "VAR_INPUT", "VAR_OUTPUT", "VAR_IN_OUT", "VAR_TEMP", "VAR_GLOBAL", "VAR_EXTERNAL"):
                v += self.declared(self.take()[1])
            seen = set()        # a function has its own name once as the result
            v = [y for y in v if not (y["name"] in seen or seen.add(y["name"]))]
            body = self.block("END_" + x)
            self.take()
            out[name] = {"name": name, "kind": x, "vars": v, "body": body}
        if not out:
            raise Unknown("no PROGRAM or FUNCTION_BLOCK found")
        return out

    def declared(self, where):
        keep = False
        while self.at("RETAIN", "PERSISTENT", "CONSTANT", "NON_RETAIN"):
            keep |= self.take()[1] in ("RETAIN", "PERSISTENT", "CONSTANT")
        out = []
        while not self.at("END_VAR"):
            names, at, size = [self.take()[1]], None, None
            while self.when(","):
                names.append(self.take()[1])
            if self.when("AT"):
                at = self.take()[1]
            self.take(":")
            t = self.take()[1]
            while self.when("."):
                t += "." + self.take()[1]
            if t == "ARRAY":
                self.take("["); lo = self.label()
                self.take("]", ","); self.take("OF")
                size, t = lo, self.take()[1]
            elif t in ("STRING", "WSTRING"):
                if self.when("(", "["):
                    n = self.expr()
                    self.take(")", "]")
                    if n[0] != "num":
                        raise Unknown(f"line {self.t[self.i][2]}: the length of a text")
                    size_ = f"({n[1]})"
                else:
                    size_ = ""
                t = "STRING" + (size_ if size_ != "(80)" else "")
            init = None
            if self.when(":="):
                if self.when("["):
                    init = [self.expr()]
                    while self.when(","):
                        init.append(self.expr())
                    self.take("]")
                else:
                    init = self.expr()
            self.take(";")
            if t.startswith("__SYSTEM."):          # the kind of a fault in __CATCH
                continue
            out += [{"name": n, "type": t, "where": where, "keep": keep, "at": at, "size": size, "init": init} for n in names]
        self.take("END_VAR")
        return out


# ---------- running it
KNOWN = {"TON": ("IN", "PT", "Q", "ET"), "TOF": ("IN", "PT", "Q", "ET"), "TP": ("IN", "PT", "Q", "ET"), "TONR": ("IN", "R", "PT", "Q", "ET"), "R_TRIG": ("CLK", "Q"), "F_TRIG": ("CLK", "Q"), "SR": ("S1", "R", "Q1"), "RS": ("S", "R1", "Q1"), "CTU": ("CU", "R", "PV", "Q", "CV"), "CTD": ("CD", "LD", "PV", "Q", "CV")}
def convert(name):
    """A conversion such as REAL_TO_INT, or None."""
    m = re.match(r"(?:([A-Z]+)_)?TO_([A-Z]+)$", name)
    if not m or m[2] not in RANGE and m[2] not in ("REAL", "LREAL", "TIME") or m[1] and m[1] not in RANGE and m[1] not in ("REAL", "LREAL", "TIME"):
        return None
    return bool if m[2] == "BOOL" else float if m[2] not in RANGE else lambda x: Machine.fit(None, round(x), m[2])


CALLS = {"CONCAT": lambda *x: "".join(x), "LEN": len, "ABS": abs, "MIN": min, "MAX": max, "LIMIT": lambda lo, x, hi: max(lo, min(x, hi)), "SEL": lambda g, a, b: b if g else a, "SQRT": math.sqrt, "TRUNC": int, "BOOL_TO_INT": int, "INT_TO_REAL": float, "DINT_TO_REAL": float, "REAL_TO_INT": round, "REAL_TO_DINT": round, "INT_TO_DINT": int, "DINT_TO_INT": int, "TO_REAL": float, "TO_INT": round, "TO_DINT": round, "TO_BOOL": bool, "INT_TO_BOOL": bool}


class Return(Exception):
    pass


class Exit(Exception):
    pass


def start_value(t):
    return "" if t.startswith("STRING") else False if t == "BOOL" else 0.0 if t in ("REAL", "LREAL", "TIME", "LTIME") else 0


class Machine:
    """One program, with everything that it remembers in `mem`."""

    def __init__(self, text, program=None):
        self.units, self.eno = Reader(text).units(), bool(re.search(r"\bENO\b", text, re.I))
        progs = [u for u in self.units.values() if u["kind"] == "PROGRAM"] or [u for u in self.units.values() if u["kind"] != "FUNCTION"] or list(self.units.values())
        if program and program.upper() not in self.units or not program and len(progs) > 1:
            raise Unknown("name one program with --program: " + ", ".join(u["name"] for u in progs))
        self.main = self.units[program.upper()] if program else progs[0]
        self.dt, self.first, self.fast = 0.0, True, None
        types = {x["name"]: x["type"] for x in self.main["vars"]}
        for u in self.units.values():       # what goes in by reference comes out again
            own = {x["name"]: x["type"] for x in u["vars"]}
            def back(st):
                if st[0] == "fb" and own.get(st[1]) in self.units:
                    both_ = {x["name"] for x in self.units[own[st[1]]]["vars"] if x["where"] == "VAR_IN_OUT"}
                    for n, e in st[2]:
                        if n in both_:
                            if e[0] not in ("var", ".", "[]"):
                                raise Unknown(f"line {st[4]}: {n} of {st[1]} needs a variable")
                            st[3].append((n, e))
            self.walk(u["body"], back)
        self.out = {}                       # global variables that a block uses, with those of its own blocks
        def outside(t, busy=()):
            if t not in self.out:
                if t in busy:
                    raise Unknown(f"{t} calls itself")
                u = self.units[t]
                got = {x["name"] for x in u["vars"] if x["where"] == "VAR_EXTERNAL"}
                self.out[t] = got.union(*[outside(x["type"], (*busy, t)) for x in u["vars"] if x["type"] in self.units])
            return self.out[t]
        for t in self.units:
            outside(t)
        for t in {x["type"] for x in self.main["vars"]} & set(self.units):
            lost = self.out[t] - set(types)
            if lost:
                raise Unknown(f"{t} uses {', '.join(sorted(lost))}, which this program does not declare")
        self.mem = self.fresh(self.main, {})
        self.types = {x["name"]: x for x in self.main["vars"]}
        self.written = set()
        self.walk(self.main["body"], lambda s: self.written.update(self.out.get(types.get(s[1]), ())) if s[0] == "fb" else None)
        self.walk(self.main["body"], lambda s: self.written.add(root(s[1])) if s[0] == "set" else [self.written.add(root(t)) for _, t in s[3]] if s[0] == "fb" else None)
        self.inputs = [x["name"] for x in self.main["vars"] if x["name"] not in self.written and (x["type"] in ("BOOL", "REAL", "LREAL", "TIME", *RANGE) or x["type"].startswith("STRING")) and not x["keep"] and (x["where"] in ("VAR_INPUT", "VAR_EXTERNAL", "VAR_GLOBAL") or (x["at"] or "").startswith("%I") or x["init"] is None and not x["size"])]

    def walk(self, body, see):
        for s in body:
            see(s)
            for b in ([p[1] for p in s[1]] + [s[2]] if s[0] == "if" else [p[1] for p in s[2]] + [s[3] or []] if s[0] == "case" else [s[5]] if s[0] == "for" else [s[2]] if s[0] in ("while", "repeat") else []):
                self.walk(b, see)

    def fresh(self, unit, old):
        mem = {}
        for x in unit["vars"]:
            n, t = x["name"], x["type"]
            if x["keep"] and n in old:
                mem[n] = old[n]
            elif t in KNOWN:
                mem[n] = {p: False if p not in ("PT", "ET", "PV", "CV") else 0 for p in KNOWN[t]} | {"#": t, "~": False} | ({"ENO": False} if self.eno else {})
            elif t in self.units:
                mem[n] = self.fresh(self.units[t], old.get(n, {})) | {"#": t} | ({"ENO": False} if self.eno else {})
            elif t not in RANGE and t not in ("REAL", "LREAL", "TIME", "LTIME") and not t.startswith("STRING"):
                raise Unknown(f"type {t} of {n}")
            elif x["size"]:
                lo, hi = x["size"]
                given = [self.value(e, {}) for e in x["init"] or []]
                mem[n] = {"[": lo, **{i: given[i - lo] if i - lo < len(given) else start_value(t) for i in range(lo, hi + 1)}}
            else:
                mem[n] = self.fit(self.value(x["init"], mem), t) if x["init"] else start_value(t)
        return mem

    def fit(self, v, t):
        if t == "BOOL":
            return bool(v)
        if t.startswith("STRING"):
            if not isinstance(v, str):
                raise Unknown("a number is written to a text")
            return v[:int(t[7:-1] or 80) if t[6:] else 80]
        if isinstance(v, str):
            raise Unknown("a text is written to a number")
        if t in RANGE:
            lo, hi = RANGE[t]
            v = int(v)
            return v if lo <= v <= hi else (v - lo) % (hi - lo + 1) + lo      # a controller wraps around
        return float(v)

    def value(self, e, mem):
        k = e[0]
        if k == "num":
            return e[1]
        if k == "var":
            if e[1] not in mem:
                raise Unknown(f"line {e[2]}: {e[1]} is not declared")
            return mem[e[1]]
        if k == ".":
            x = self.value(e[1], mem)
            if not isinstance(x, dict) or e[2] not in x:
                raise Unknown(f"{e[2]} of {e[1][1]}")
            return x[e[2]]
        if k == "[]":
            x, i = self.value(e[1], mem), self.value(e[2], mem)
            if i not in x or i == "[":
                raise Fault(f"line {e[3]}: index {i} is outside the list")
            return x[i]
        if k == "not":
            v = self.value(e[1], mem)
            return not v if isinstance(v, bool) else ~v
        if k == "neg":
            return -self.value(e[1], mem)
        if k == "call":
            u = self.units.get(e[1])
            if u and u["kind"] == "FUNCTION":
                own, ins = self.fresh(u, {}), [x["name"] for x in u["vars"] if x["where"] == "VAR_INPUT"]
                for i, x in enumerate(e[2]):
                    n, x = (x[1], x[2]) if x[0] == "arg" else (ins[i] if i < len(ins) else None, x)
                    if n not in ins:
                        raise Unknown(f"line {e[3]}: {e[1]} has no input {n or i + 1}")
                    self.put(("var", n, e[3]), self.value(x, mem), own, u)
                try:
                    self.run(u["body"], own, u)
                except Return:
                    pass
                return own[e[1]]
            if e[1] not in CALLS:
                if len(e[2]) == 1 and convert(e[1]):
                    x = e[2][0]
                    return convert(e[1])(self.value(x[2] if x[0] == "arg" else x, mem))
                raise Unknown(f"line {e[3]}: function {e[1]}")
            if len(e[2]) == 1 and e[2][0][0] == "arg":
                return self.value((*e[:2], [e[2][0][2]], e[3]), mem)
            if any(x[0] == "arg" for x in e[2]):
                raise Unknown(f"line {e[3]}: {e[1]} with names for its inputs")
            try:
                return CALLS[e[1]](*[self.value(x, mem) for x in e[2]])
            except ValueError as exc:
                raise Fault(f"line {e[3]}: {e[1]}: {exc}") from exc
        o, a = e[1], self.value(e[2], mem)
        b = self.value(e[3], mem)       # both sides are read, as most controllers do
        if isinstance(a, str) or isinstance(b, str):
            if type(a) is not type(b) or o not in ("=", "<>"):
                raise Unknown(f"line {e[4]}: {o} with a text")
            return (a == b) == (o == "=")
        if o in ("AND", "OR", "XOR"):
            return a & b if o == "AND" else a | b if o == "OR" else a ^ b
        if o in ("/", "MOD"):
            if b == 0:
                raise Fault(f"line {e[4]}: division by zero")
            if isinstance(a, float) or isinstance(b, float):
                return a / b if o == "/" else math.fmod(a, b)
            q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            return q if o == "/" else a - q * b
        return {"+": a + b, "-": a - b, "*": a * b, "=": a == b, "<>": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[o]

    def put(self, e, v, mem, unit):
        if e[0] == "var":
            x = next((x for x in unit["vars"] if x["name"] == e[1]), None)
            if not x:
                raise Unknown(f"line {e[2]}: {e[1]} is not declared")
            mem[e[1]] = self.fit(v, x["type"])
        elif e[0] == "[]":
            d, i = self.value(e[1], mem), self.value(e[2], mem)
            if i not in d or i == "[":
                raise Fault(f"line {e[3]}: index {i} is outside the list")
            d[i] = v
        else:
            d = self.value(e[1], mem)
            if e[2] not in d:
                raise Unknown(f"{e[2]} of {e[1][1]}")
            d[e[2]] = v

    def run(self, body, mem, unit):
        for s in body:
            k = s[0]
            if k == "set":
                self.put(s[1], self.value(s[2], mem), mem, unit)
            elif k == "if" and len(s) > 5:
                try:
                    self.run(s[1][0][1], mem, unit)
                except Fault:
                    self.run(s[2], mem, unit)
            elif k == "if":
                for c, b in s[1]:
                    if self.value(c, mem):
                        self.run(b, mem, unit)
                        break
                else:
                    self.run(s[2], mem, unit)
            elif k == "case":
                v = self.value(s[1], mem)
                low = lambda x: mem.get(x, x) if isinstance(x, str) else x
                self.run(next((b for ls, b in s[2] if any(low(a) <= v <= low(z) for a, z in ls)), s[3] or []), mem, unit)
            elif k == "fb":
                self.fb(s, mem, unit)
            elif k == "for":
                i, n, step = self.value(s[2], mem), 0, self.value(s[4], mem)
                try:
                    while step and (i <= self.value(s[3], mem) if step > 0 else i >= self.value(s[3], mem)):
                        mem[s[1]] = i
                        self.run(s[5], mem, unit)
                        i, n = mem[s[1]] + step, n + 1
                        if n > 10000:
                            raise Fault(f"line {s[6]}: the loop does not end")
                    mem[s[1]] = i
                except Exit:
                    pass
            elif k in ("while", "repeat"):
                n = 0
                try:
                    while k == "repeat" or self.value(s[1], mem):
                        self.run(s[2], mem, unit)
                        n += 1
                        if n > 10000:
                            raise Fault(f"line {s[3]}: the loop does not end")
                        if k == "repeat" and self.value(s[1], mem):
                            break
                except Exit:
                    pass
            else:
                raise Return() if k == "return" else Exit()

    def fb(self, s, mem, unit):
        x = mem.get(s[1])
        if not isinstance(x, dict) or "#" not in x:
            raise Unknown(f"line {s[4]}: {s[1]} is not a function block here")
        ins, outs = s[2], s[3]
        if "EN" not in x and (self.eno or any(n == "EN" for n, _ in ins)):      # EN and ENO belong to every block
            on = all(self.value(e, mem) for n, e in ins if n == "EN")
            if self.eno:
                x["ENO"] = bool(on)
            for n, e in outs:
                if n == "ENO":
                    self.put(e, bool(on), mem, unit)
            if not on:
                return
            ins, outs = [y for y in ins if y[0] != "EN"], [y for y in outs if y[0] != "ENO"]
        for n, e in ins:
            if n not in x:
                raise Unknown(f"line {s[4]}: {s[1]} has no {n}")
            x[n] = self.value(e, mem)
        t, was = x["#"], x.get("~")
        if t in ("TON", "TOF", "TP"):
            on = bool(x["IN"])
            if t == "TON":
                x["ET"] = min(x["ET"] + self.dt, x["PT"]) if on and was else 0.0
                x["Q"] = on and x["ET"] >= x["PT"]
            elif t == "TOF":
                x["ET"] = 0.0 if on else min(x["ET"] + (self.dt if not was else 0.0), x["PT"]) if x["Q"] or was else x["ET"]
                x["Q"] = on or (x["Q"] or bool(was)) and x["ET"] < x["PT"]
            else:
                run = x["Q"]
                if run:
                    x["ET"] = min(x["ET"] + self.dt, x["PT"])
                elif on and not was:
                    x["ET"], run = 0.0, True
                x["Q"] = run and x["ET"] < x["PT"]
            x["~"] = on
        elif t == "TONR":                 # keeps its time while IN is off, until R
            on = bool(x["IN"])
            x["ET"] = 0.0 if x["R"] else min(x["ET"] + self.dt, x["PT"]) if on and was else x["ET"]
            x["Q"], x["~"] = not x["R"] and (on or x["Q"]) and x["ET"] >= x["PT"], on
        elif t in ("R_TRIG", "F_TRIG"):
            now = bool(x["CLK"])
            x["Q"], x["~"] = (now, now) if t == "R_TRIG" and not was else (False, now) if t == "R_TRIG" else (not now and not was, not now)      # by the standard, F_TRIG gives an edge in the first scan when its input is off
        elif t == "SR":
            x["Q1"] = bool(x["S1"] or x["Q1"] and not x["R"])
        elif t == "RS":
            x["Q1"] = bool(not x["R1"] and (x["S"] or x["Q1"]))
        elif t in ("CTU", "CTD"):
            c = "CU" if t == "CTU" else "CD"
            if x["R" if t == "CTU" else "LD"]:
                x["CV"] = 0 if t == "CTU" else x["PV"]
            elif x[c] and not was:
                x["CV"] += 1 if t == "CTU" and x["CV"] < 32767 else -1 if t == "CTD" and x["CV"] > -32768 else 0
            x["Q"], x["~"] = x["CV"] >= x["PV"] if t == "CTU" else x["CV"] <= 0, bool(x[c])
        else:
            u, mine = self.units[t], unit is not self.main
            here = {y["name"] for y in unit["vars"] if y["where"] == "VAR_EXTERNAL"} if mine else ()
            for n in here:
                self.mem[n] = mem[n]
            for y in u["vars"]:
                if y["where"] == "VAR_EXTERNAL":
                    x[y["name"]] = self.mem[y["name"]]
            for y in u["vars"]:      # inputs take the type of the block
                if y["where"] in ("VAR_INPUT", "VAR_IN_OUT") and not y["size"] and y["name"] in x and not isinstance(x[y["name"]], dict):
                    x[y["name"]] = self.fit(x[y["name"]], y["type"])
            try:
                self.run(u["body"], x, u)
            except Return:
                pass
            for y in u["vars"]:
                if y["where"] == "VAR_EXTERNAL":
                    self.mem[y["name"]] = x[y["name"]]
            for n in here:
                mem[n] = self.mem[n]
        for n, e in outs:
            self.put(e, x[n], mem, unit)

    def scan(self, inputs, dt):
        self.dt = dt
        self.mem.update(inputs)
        try:
            (self.fast or self.slow)(self.mem)
        except Return:
            pass

    def slow(self, mem):
        self.run(self.main["body"], mem, self.main)

    def quick(self, keep=None):
        """The same logic as Python functions, for speed. Names and numbers come from the reader, never raw text.

        `keep` leaves out what cannot have an influence on these names. What is not simple stays with run().
        """
        types, calls = {x["name"]: x["type"] for x in self.main["vars"]}, []
        plain = lambda n: types.get(n) in RANGE or types.get(n) in ("REAL", "LREAL", "TIME", "LTIME")
        size = {x["name"] for x in self.main["vars"] if x["size"]}

        def boolean(e):
            return e[0] == "num" and isinstance(e[1], bool) or e[0] == "var" and types.get(e[1]) == "BOOL" or e[0] == "." and e[2] in ("Q", "Q1") or e[0] == "not" and boolean(e[1]) or e[0] == "op" and (e[1] in ("=", "<>", "<", ">", "<=", ">=") or e[1] in ("AND", "OR", "XOR") and boolean(e[2]) and boolean(e[3]))

        def ex(e):
            k = e[0]
            if k == "num":
                return repr(e[1])
            if k == "var" and plain(e[1]) and e[1] not in size:
                return f"m[{e[1]!r}]"
            if k == "." and e[1][0] == "var" and types.get(e[1][1]) in KNOWN and e[2] in KNOWN[types[e[1][1]]]:
                return f"m[{e[1][1]!r}][{e[2]!r}]"
            if k == "not" and boolean(e[1]):
                return f"(not {ex(e[1])})"
            if k == "neg":
                return f"(-{ex(e[1])})"
            if k == "op" and e[1] in ("AND", "OR", "XOR"):
                return f"({ex(e[2])} {dict(AND='&', OR='|', XOR='^')[e[1]]} {ex(e[3])})"
            if k == "op" and e[1] not in ("/", "MOD"):
                return f"({ex(e[2])} {({'=': '==', '<>': '!='}).get(e[1], e[1])} {ex(e[3])})"
            calls.append(e)
            return f"value(calls[{len(calls) - 1}], m)"

        def body(b, pad):
            out = []
            for x in b:
                k = x[0]
                if keep is not None and k == "set" and root(x[1]) not in keep or keep is not None and k == "fb" and x[1] not in keep and not any(root(e) in keep for _, e in x[3]):
                    continue
                if k == "set" and x[1][0] == "var" and plain(x[1][1]) and x[1][1] not in size:
                    t, n = types[x[1][1]], x[1][1]
                    out.append(f"{pad}m[{n!r}] = " + (ex(x[2]) if t == "BOOL" and boolean(x[2]) else f"fit({ex(x[2])}, {t!r})"))
                elif k == "if" and len(x) == 5:
                    for i, (c, y) in enumerate(x[1]):
                        out += [f"{pad}{'elif' if i else 'if'} {ex(c)}:"] + (body(y, pad + " ") or [pad + " pass"])
                    if x[2]:
                        out += [f"{pad}else:"] + (body(x[2], pad + " ") or [pad + " pass"])
                elif k == "fb" and types.get(x[1]) in KNOWN and all(n in KNOWN[types[x[1]]] for n, _ in x[2]):
                    calls.append(("fb", x[1], [], x[3], x[4]))
                    at = len(calls) - 1
                    out += [f"{pad}b = m[{x[1]!r}]"] + [f"{pad}b[{n!r}] = {ex(e)}" for n, e in x[2]] + [f"{pad}fb(calls[{at}], m, main)"]
                else:
                    calls.append([x])
                    out.append(f"{pad}run(calls[{len(calls) - 1}], m, main)")
            return out
        code = "def one(m):\n" + "\n".join(body(self.main["body"], " ") or [" pass"])
        space = {"value": self.value, "run": self.run, "fb": self.fb, "fit": self.fit, "calls": calls, "main": self.main}
        exec(compile(code, "logic", "exec"), space)      # noqa: S102    built above from the parsed program only
        self.fast = space["one"]

    def cone(self, names):
        """Everything that can have an influence on these names: through values, conditions around them, and blocks."""
        need = {}

        def words(e):
            if isinstance(e, tuple):
                if e and e[0] == "var":
                    yield e[1]
                for x in e:
                    yield from words(x)
            elif isinstance(e, list):
                for x in e:
                    yield from words(x)

        def walk(body, around):
            for s in body:
                k = s[0]
                if k == "set":
                    need.setdefault(root(s[1]), set()).update(around, words(s[2]), words(s[1]))
                elif k == "if":
                    inside = around | {w for c, _ in s[1] for w in words(c)}
                    for _, b in s[1]:
                        walk(b, inside)
                    walk(s[2], inside)
                elif k == "case":
                    inside = around | set(words(s[1])) | {x for ls, _ in s[2] for lo in ls for x in lo if isinstance(x, str)}
                    for _, b in s[2]:
                        walk(b, inside)
                    walk(s[3] or [], inside)
                elif k == "for":
                    inside = around | set(words([s[2], s[3], s[4]])) | {s[1]}
                    need.setdefault(s[1], set()).update(inside)
                    walk(s[5], inside)
                elif k in ("while", "repeat"):
                    walk(s[2], around | set(words(s[1])))
                elif k == "fb":
                    need.setdefault(s[1], set()).update(around, *[set(words(e)) for _, e in s[2]])
                    for n in self.out.get(self.types.get(s[1], {}).get("type"), ()):
                        need[s[1]].add(n)
                        need.setdefault(n, set()).update({s[1]}, around)
                    for _, e in s[3]:
                        need.setdefault(root(e), set()).update({s[1]}, around)
                else:       # RETURN and EXIT decide about everything that follows
                    for n in list(self.written) + list(self.mem):
                        need.setdefault(n, set()).update(around)
        walk(self.main["body"], set())
        out, todo = set(), list(names)
        while todo:
            n = todo.pop()
            if n not in out:
                out.add(n)
                todo += need.get(n, ())
        return out

    def forgets(self):
        """Names that every scan writes before it reads them. They hold nothing from one scan to the next."""
        if self.has(("return", "exit")):
            return set()
        read, sure = set(), set()

        def words(e):
            if isinstance(e, tuple):
                if e and e[0] == "var":
                    yield e[1]
                for x in e:
                    yield from words(x)
            elif isinstance(e, list):
                for x in e:
                    yield from words(x)
        for st in self.main["body"]:
            if st[0] == "set" and st[1][0] == "var":
                read |= set(words(st[2])) - sure
                if st[1][1] not in read:
                    sure.add(st[1][1])
            elif st[0] == "fb":
                read |= ({w for _, e in st[2] for w in words(e)} | set(self.out.get(self.types.get(st[1], {}).get("type"), ()))) - sure
                sure |= {e[1] for _, e in st[3] if e[0] == "var" and e[1] not in read}
            else:
                inside = set(words(st)) - sure
                self.walk([st], lambda y: inside.update({y[1]} if y[0] in ("fb", "for") else ()))
                self.walk([st], lambda y: inside.update(self.out.get(self.types.get(y[1], {}).get("type"), ())) if y[0] == "fb" else None)
                read |= inside - sure
        return sure - read

    def risky(self):
        """Names in divisors and indices, where the logic itself can fail."""
        out = set()

        def see(e):
            if isinstance(e, tuple):
                if e and e[0] == "op" and e[1] in ("/", "MOD") and e[3][0] != "num" or e and e[0] == "[]" and e[2][0] != "num":
                    out.update(Watch.words(None, e[3] if e[0] == "op" else e[2]))
                    out.add(None)
                for x in e:
                    see(x)
            elif isinstance(e, list):
                for x in e:
                    see(x)
        see(self.main["body"])
        return out

    def has(self, kinds):
        got = []
        self.walk(self.main["body"], lambda s: got.append(s[0] in kinds))
        return any(got)

    def presets(self):
        """Every fixed time in the logic."""
        out = []

        def see(e):
            if isinstance(e, tuple) and len(e) == 2 and e[0] == "PT" and e[1][0] == "num":
                out.append(float(e[1][1]))
            if isinstance(e, (tuple, list)):
                for x in e:
                    see(x)
        for u in self.units.values():
            see(u["body"])
        return out

    def waits(self, mem=None):
        """What is left on every running timer."""
        for x in (self.mem if mem is None else mem).values():
            if isinstance(x, dict) and x.get("#") in ("TON", "TOF", "TP", "TONR"):
                if x["ET"] < x["PT"] and (x["~"] if x["#"] in ("TON", "TONR") else x["Q"] and (x["#"] == "TP" or not x["~"])):
                    yield x["PT"] - x["ET"]
            elif isinstance(x, dict) and "#" in x:
                yield from self.waits(x)


def root(e):
    while e[0] in (".", "[]"):
        e = e[1]
    return e[1]


def freeze(x):
    return tuple(sorted((str(k), freeze(v)) for k, v in x.items())) if isinstance(x, dict) else round(x, 6) if isinstance(x, float) else x


def copy(x):
    return {k: copy(v) if isinstance(v, dict) else v for k, v in x.items()}


# ---------- forbidden conditions, on logic and on recordings
SPECIAL = {"RISE", "FALL", "PREV", "CHANGED", "STILL", "JUMP", "FALL_VALUE", "CHATTER", "COUNT", "ACTIVE", "FIRST"}


class Watch:
    """One forbidden condition. `names` says what stands for each word in it, also as an expression such as NOT XV1_CLOSED."""

    def __init__(self, text, names, for_s=0.0):
        self.text, self.for_ms = text, float(for_s or 0) * 1000
        self.names = {k.upper(): [Reader(x, True).expr() for x in (v if isinstance(v, (list, tuple)) else [v])] for k, v in names.items()}
        self.e = Reader(text, True).expr()
        self.window = any(c in text.upper() for c in ("CHATTER(", "COUNT("))
        self.parts = [p for p in self.pieces(self.e)]
        lost = [n for n in self.words(self.e) if n not in self.names]
        if lost:
            raise Unknown("give a signal or a limit for " + ", ".join(dict.fromkeys(n.lower() for n in lost)))
        self.signals = {n for x in self.names.values() for e in x for n in self.words(e)}
        self.used = {n for w in self.words(self.e) for e in self.names[w] for n in self.words(e)}
        self.order = sorted(self.used)
        self.reset()

    def reset(self):
        self.old, self.since, self.edges, self.seen, self.now_, self.moved = {}, None, collections.deque(), set(), 0.0, {}

    def words(self, e):
        if e[0] == "var":
            yield e[1]
        for x in e[1:]:
            for y in x if isinstance(x, list) else [x]:
                if isinstance(y, tuple):
                    yield from Watch.words(self, y)

    def pieces(self, e):
        """The single conditions that are joined by AND: each of them has to be seen true once, or the test showed nothing."""
        if e[0] == "op" and e[1] == "AND":
            return self.pieces(e[2]) + self.pieces(e[3])
        return [e]

    def get(self, e, env, old):
        k = e[0]
        if k == "num":
            return e[1]
        if k == "var":
            if e[1] in self.names and env is not None:
                return self.raw(self.names[e[1]][0], env)
            raise Unknown(e[1])
        if k == "not":
            return not self.get(e[1], env, old)
        if k == "neg":
            return -self.get(e[1], env, old)
        if k == "op":
            o, a, b = e[1], self.get(e[2], env, old), self.get(e[3], env, old)
            return {"AND": lambda: bool(a) and bool(b), "OR": lambda: bool(a) or bool(b), "XOR": lambda: bool(a) != bool(b), "=": lambda: a == b, "<>": lambda: a != b, "<": lambda: a < b, ">": lambda: a > b, "<=": lambda: a <= b, ">=": lambda: a >= b,
                    "+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b, "/": lambda: a / b if b else math.inf, "MOD": lambda: a % b if b else 0}[o]()
        f, args = e[1], e[2]
        if f not in SPECIAL:
            raise Unknown(f"function {f} in a condition")
        if f == "FIRST":
            return bool(env.get(FIRST))
        if f == "ACTIVE":
            return sum(bool(self.raw(x, env)) for x in self.names[args[0][1]])
        now, was = self.get(args[0], env, old), self.get(args[0], old, old) if old else None
        if f in ("CHATTER", "COUNT"):
            return sum(1 for _ in self.edges) >= self.get(args[1], env, old)
        if was is None:
            return bool(now) and bool(env.get(FIRST)) if f == "RISE" else False
        return {"RISE": lambda: bool(now) and not was, "FALL": lambda: bool(was) and not now, "PREV": lambda: was, "CHANGED": lambda: now != was, "STILL": lambda: now == was, "FALL_VALUE": lambda: now < was,
                "JUMP": lambda: abs(now - was) > self.get(args[1], env, old)}[f]()

    def raw(self, e, env):
        k = e[0]
        if k == "num":
            return e[1]
        if k == "var":
            if e[1] not in env:
                raise Unknown(f"signal {e[1]} is not there")
            return env[e[1]]
        if k == "not":
            return not self.raw(e[1], env)
        if k == "neg":
            return -self.raw(e[1], env)
        if k == "op":
            keep, self.names = self.names, {}
            try:
                a, b = self.raw(e[2], env), self.raw(e[3], env)
            finally:
                self.names = keep
            return {"AND": bool(a) and bool(b), "OR": bool(a) or bool(b), "XOR": bool(a) != bool(b), "=": a == b, "<>": a != b, "<": a < b if e[1] == "<" else 0, ">": a > b if e[1] == ">" else 0, "<=": a <= b if e[1] == "<=" else 0, ">=": a >= b if e[1] == ">=" else 0, "+": a + b if e[1] == "+" else 0, "-": a - b if e[1] == "-" else 0, "*": a * b if e[1] == "*" else 0, "/": a / b if e[1] == "/" and b else 0, "MOD": a % b if b else 0}[e[1]]
        raise Unknown("a signal may be a name, or names with NOT, AND, OR and comparisons")

    def step(self, env, dt):
        """True when the forbidden condition is there, after this scan or row."""
        self.now_ += dt
        old = self.old
        if self.window:
            for c in self.calls(self.e):
                a, b = self.get(c[2][0], env, old), self.get(c[2][0], old, old) if old else None
                if b is not None and (a != b if c[1] == "CHATTER" else a and not b):
                    self.edges.append(self.now_)
            while self.edges and self.now_ - self.edges[0] > self.for_ms:
                self.edges.popleft()
        hit = bool(self.get(self.e, env, old))
        for n in self.used:
            if self.moved.get(n) is not True:
                self.moved[n] = True if n in self.moved and self.moved[n] != (env[n],) else (env[n],)
        for i, p in enumerate(self.parts):
            if i not in self.seen and self.get(p, env, old):
                self.seen.add(i)
        self.old = env
        if not hit:
            self.since = None
            return False
        if self.window or not self.for_ms:
            return True
        self.since = self.now_ if self.since is None else self.since
        return self.now_ - self.since >= self.for_ms

    def calls(self, e):
        if e[0] == "call" and e[1] in ("CHATTER", "COUNT"):
            yield e
        for x in e[1:]:
            if isinstance(x, tuple):
                yield from self.calls(x)

    def left(self):
        return max(self.for_ms - (self.now_ - self.since), 0) if self.since is not None and self.for_ms and not self.window else None

    def mark(self):
        """What it remembers, as part of the state of the search."""
        return tuple([self.old.get(k) for k in self.order]) if self.old else None, None if self.since is None else round(min(self.now_ - self.since, self.for_ms), 3), tuple(round(self.now_ - t, 3) for t in self.edges)

    def save(self):
        return self.old, self.since, tuple(self.edges), self.now_

    def load(self, x):
        self.old, self.since, e, self.now_ = x
        self.edges = collections.deque(e)

    def never_near(self):
        """Why a search or record without a hit may still say nothing: a part that never came, or a signal that never moved."""
        lost = [self.show(p) for i, p in enumerate(self.parts) if i not in self.seen] if len(self.parts) > 1 else []
        return lost or [f"{n} moving" for n in sorted(self.used) if self.moved.get(n) is not True]

    def show(self, e):
        k = e[0]
        return str(e[1]) if k == "num" else e[1].lower() if k == "var" else "NOT " + self.show(e[1]) if k == "not" else "-" + self.show(e[1]) if k == "neg" else f"{self.show(e[2])} {e[1]} {self.show(e[3])}" if k == "op" else f"{e[1]}({', '.join(map(self.show, e[2]))})"


def samples(m, watches, given):
    """For each number that comes from outside: the values around every limit, and the ends of its type."""
    marks, words = {0}, {"", "?"}

    def see(e):
        if e[0] == "num" and not isinstance(e[1], bool):
            (words if isinstance(e[1], str) else marks).add(e[1])
        for x in e[1:]:
            for y in x if isinstance(x, list) else [x]:
                if isinstance(y, tuple):
                    see(y)
    m.walk(m.main["body"], lambda s: [see(x) for x in s[1:] if isinstance(x, tuple)] + ([see(c) for c, _ in s[1]] if s[0] == "if" else []))
    for w in watches:
        see(w.e)
        for x in w.names.values():
            for e in x:
                see(e)
    out = {}
    for n in m.inputs:
        t = m.types[n]["type"]
        if n in given:
            out[n] = [m.fit(x, t) for x in given[n]]
        elif t == "BOOL":
            out[n] = [False, True]
        elif t.startswith("STRING"):
            out[n] = sorted({m.fit(x, t) for x in words})
        else:
            step = 0.1 if t in ("REAL", "LREAL") else 1
            lo, hi = RANGE.get(t, (-1e9, 1e9))
            xs = sorted({m.fit(max(lo, min(hi, x + d)), t) for x in marks for d in (-step, 0, step)} | {m.fit(lo, t), m.fit(hi, t)})
            out[n] = xs if len(xs) <= 12 else xs[:2] + random.Random(1).sample(xs[2:-2], 8) + xs[-2:]
    return out


def explore(text, watches, program=None, given=None, grid=None, most=30000, seed=1, restart=True, seconds=60):
    """Tries to make each condition happen, from every state that the logic can reach.

    A scan takes no time here. Between two scans, time stands still, moves by `grid`, or jumps to where the next timer ends.
    Returns {number: scans that lead to it}, faults of the logic, whether every state was tried, and how many scans ran.
    """
    m = Machine(text, program)
    spans = set(m.presets()) | {w.for_ms for w in watches}
    grid = grid or min((x for x in spans if x > 0), default=0) / 4
    missing = {n for w in watches for n in w.used} - set(m.mem)
    if missing:
        raise Unknown("not in the logic: " + ", ".join(sorted(missing)))
    cone = m.cone({n for w in watches for n in w.used} or m.risky() - {None})      # only what can have an influence is varied
    m.inputs = [n for n in m.inputs if n in cone]
    stops = m.has(("return", "exit"))
    m.quick(None if stops or not watches else cone)
    s = samples(m, watches, {k.upper(): v for k, v in (given or {}).items()})
    size = math.prod(len(x) for x in s.values())
    rnd = random.Random(seed)
    every = sorted((dict(zip(s, x)) for x in itertools.product(*s.values())), key=lambda x: sum(v not in (False, 0) for v in x.values())) if size <= 4096 else None
    found, faults, n, whole = {}, {}, 0, every is not None
    mem = m.mem
    gone = m.forgets()
    flat = [k for k, v in mem.items() if k in cone and k not in s and k not in gone and not isinstance(v, dict)]
    known = [k for k, v in mem.items() if k in cone and isinstance(v, dict) and v.get("#") in KNOWN]
    deep = [k for k, v in mem.items() if k in cone and isinstance(v, dict) and k not in known]
    keys, looked = {k: tuple(mem[k]) for k in known}, {n for w in watches for n in w.used}

    def save():
        return [mem[k] for k in flat], [tuple(mem[k].values()) for k in known], [copy(mem[k]) for k in deep]

    def load(x):
        mem.update(zip(flat, x[0]))
        for k, y in zip(known, x[1]):
            mem[k].update(zip(keys[k], y))
        for k, y in zip(deep, x[2]):
            mem[k] = copy(y)

    def key(x):
        return tuple(x[0]), tuple(x[1]), tuple(freeze(y) for y in x[2]), m.first, tuple([w.mark() for w in watches])
    kept = {v["name"] for v in m.main["vars"] if v["keep"]}
    new = m.fresh(m.main, {})
    begin = save()
    seen, back = {key(begin): 0}, [(None, None)]         # for the way back: the state before, and the step
    todo = collections.deque([(0, begin, True, [w.save() for w in watches])])

    def way(i, last):
        out = [last]
        while back[i][0] is not None:
            out.append(back[i][1])
            i = back[i][0]
        return out[::-1]
    end = time.monotonic() + seconds
    while todo and time.monotonic() < end:
        at, was, first, saved = todo.popleft()
        load(was)
        lefts = [x for x in m.waits({k: mem[k] for k in known + deep}) if x > 0]
        for w, x in zip(watches, saved):
            w.load(x)
            if w.left():
                lefts.append(w.left())
        steps = sorted({0.0, *([min(grid, min(lefts)), min(lefts)] if lefts else [])})
        tries = every or [{k: rnd.choice(x) for k, x in s.items()} for _ in range(256)]
        lost = None
        if restart and not first:       # power was lost: only what is kept survives
            mem.update({k: (m.fresh(m.units[v['#']], mem[k]) | {'#': v['#']} if v.get('#') in m.units else copy(v)) if isinstance(v, dict) else v for k, v in new.items() if k not in kept})
            lost = save()
        for dt in ([0.0] if first else steps) + ([None] if lost else []):
            for x in tries:
                n += 1
                load(was if dt is not None else lost)
                m.first = first or dt is None
                for w, y in zip(watches, saved):
                    w.load(y)
                    if dt is None:
                        w.old, w.since, w.edges = {}, None, collections.deque()
                try:
                    m.scan(x, dt or 0.0)
                except Fault as exc:
                    if str(exc) not in faults:
                        faults[str(exc)] = way(at, {"after_ms": dt or 0.0, "restart": dt is None, "inputs": x})
                    continue
                e = {k: mem[k] for k in looked}
                e[FIRST] = m.first
                for i, w in enumerate(watches):
                    if w.step(e, dt or 0.0) and i not in found:
                        found[i] = way(at, {"after_ms": dt or 0.0, "restart": dt is None, "inputs": x, "shows": {k: e[k] for k in w.order}})
                m.first = False
                now = save()
                k = key(now)
                if k not in seen:
                    if len(seen) >= most:
                        whole = False
                        continue
                    seen[k] = len(back)
                    back.append((at, {"after_ms": dt or 0.0, "restart": dt is None, "inputs": x}))
                    todo.append((seen[k], now, False, [w.save() for w in watches]))
        if watches and len(found) == len(watches):
            break
    return {"found": found, "faults": faults, "whole": whole and not todo, "scans": n, "grid": grid, "states": len(seen), "inputs": {k: len(v) for k, v in s.items()}, "sampled": [k for k in s if m.types[k]["type"] != "BOOL"], "never_near": {i: w.never_near() for i, w in enumerate(watches) if w.never_near()}}
