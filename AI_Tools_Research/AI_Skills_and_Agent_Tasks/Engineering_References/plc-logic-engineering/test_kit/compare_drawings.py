#!/usr/bin/env python3
"""Compares the reader of ladder, FBD, SFC and Instruction List with matiec, an open-source compiler for IEC 61131-3, on random drawings.

  python3 compare_drawings.py --matiec FOLDER [--programs 60] [--seed 1]

Each drawing is made twice: as PLCopen XML, which the skill reads, and as text, which matiec compiles. Both then run with the same inputs.
Left out for charts, because matiec does not follow the standard there: one variable with N, L, D or P in several steps, R for a named action,
and D in a chart where two ways out of a step can be true together.
"""
import argparse
import os
import random
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "scripts")]
import compare_with_matiec as C      # noqa: E402
import drawings as D                 # noqa: E402
import logic as L                    # noqa: E402

VARS = "VAR_INPUT a, b, c, d : BOOL; n, m : INT; END_VAR\nVAR_OUTPUT q1, q2, q3, q4 : BOOL; k1, k2, k3 : INT; END_VAR\n"
FACE = "<interface><inputVars>" + "".join(f'<variable name="{v}"><type><{"BOOL" if v in "abcd" else "INT"}/></type></variable>' for v in "abcdnm") + "</inputVars><outputVars>" + "".join(f'<variable name="{v}"><type><{"BOOL" if v[0] == "q" else "INT"}/></type></variable>' for v in ("q1", "q2", "q3", "q4", "k1", "k2", "k3")) + "</outputVars>%s</interface>"


class Draw:
    def __init__(self, seed):
        self.r, self.id, self.xml, self.text, self.local, self.decl, self.y = random.Random(seed), 0, [], [], [], [], 0

    def add(self, kind, inner="", x=0, **a):
        self.id += 1
        self.xml.append(f'<{kind} localId="{self.id}" ' + " ".join(f'{k}="{v}"' for k, v in a.items()) + f'><position x="{x}" y="{self.y}"/>{inner}</{kind}>')
        return self.id

    @staticmethod
    def lines(ids, what="connectionPointIn"):
        return f"<{what}>" + "".join(f'<connection refLocalId="{i}"' + (f' formalParameter="{p}"' if p else "") + "/>" for i, p in ids) + f"</{what}>"

    def block(self, type_):
        n = f"b{len(self.local)}"
        self.local.append(f'<variable name="{n}"><type><derived name="{type_}"/></type></variable>')
        self.decl.append(f"{n} : {type_};")
        return n

    # ---- ladder: what arrives, what goes out, and the same as text
    def ladder(self, into, text, depth=0, x=10):
        r = self.r
        k = r.random()
        if depth > 2 or k < .5:
            v, neg = r.choice(C.BOOLS + C.OUT), r.random() < .4
            i = self.add("contact", self.lines(into) + f"<variable>{v}</variable>", x, negated=str(neg).lower())
            return [(i, "")], f"({text} AND {'NOT ' if neg else ''}{v})"
        if k < .7:
            a, t = self.ladder(into, text, depth + 1, x)
            return self.ladder(a, t, depth + 1, x + 40)
        if k < .9:
            a, t = self.ladder(into, text, depth + 1, x)
            b, s = self.ladder(into, text, depth + 1, x)
            return a + b, f"({t} OR {s})"
        t = r.choice(["TON", "TOF", "TP"])
        ms, n = r.randint(1, 9) * 50, self.block(t)
        p = self.add("inVariable", f"<expression>T#{ms}ms</expression>", x)
        i = self.add("block", f'<inputVariables><variable formalParameter="IN">{self.lines(into)}</variable><variable formalParameter="PT">{self.lines([(p, "")])}</variable></inputVariables><inOutVariables/><outputVariables><variable formalParameter="Q"/></outputVariables>', x, typeName=t, instanceName=n)
        self.text.append(f"{n}(IN := {text}, PT := T#{ms}ms);")
        return [(i, "Q")], f"{n}.Q"

    def ladder_program(self):
        for _ in range(self.r.randint(3, 6)):
            self.y += 100
            rail = self.add("leftPowerRail", "<connectionPointOut formalParameter=\"\"/>")
            out, t = self.ladder([(rail, "")], "TRUE")
            q, s, neg = self.r.choice(C.OUT), self.r.choice(["none", "none", "none", "set", "reset"]), self.r.random() < .2
            self.add("coil", self.lines(out) + f"<variable>{q}</variable>", 900, negated=str(neg and s == "none").lower(), storage=s)
            self.text.append(f"IF {t} THEN {q} := {'TRUE' if s == 'set' else 'FALSE'}; END_IF;" if s != "none" else f"{q} := {'NOT ' if neg else ''}({t});")
        return "LD", "".join(self.xml), "\n".join(self.text)

    # ---- function blocks
    def fbd(self, want, depth=0):
        r = self.r
        if depth > 2 or r.random() < .3:
            v = r.choice(C.BOOLS + C.OUT) if want == "BOOL" else r.choice(C.INTS + C.NUMS + ["3", "7", "12"])
            neg = want == "BOOL" and r.random() < .3
            return [(self.add("inVariable", f"<expression>{v}</expression>", negated=str(neg).lower()), "")], f"(NOT {v})" if neg else v

        def box(type_, ins, out, name=None):
            return self.add("block", "<inputVariables>" + "".join(f'<variable formalParameter="{p}" negated="{str(neg).lower()}">{self.lines(i)}</variable>' for p, i, neg in ins) + f'</inputVariables><inOutVariables/><outputVariables><variable formalParameter="{out}"/></outputVariables>', 100, typeName=type_, **({"instanceName": name} if name else {}))
        if want == "BOOL":
            k = r.random()
            if k < .5:
                op, parts = r.choice(["AND", "OR", "XOR"]), [self.fbd("BOOL", depth + 1) for _ in range(r.randint(2, 3))]
                neg = [r.random() < .2 for _ in parts]
                return [(box(op, [(f"IN{n + 1}", p[0], g) for n, (p, g) in enumerate(zip(parts, neg))], "OUT"), "OUT")], "(" + f" {op} ".join(f"(NOT {p[1]})" if g else p[1] for p, g in zip(parts, neg)) + ")"
            if k < .75:
                op, (a, t), (b, s) = r.choice(list(D.COMPARE)), self.fbd("INT", depth + 1), self.fbd("INT", depth + 1)
                return [(box(op, [("IN1", a, False), ("IN2", b, False)], "OUT"), "OUT")], f"({t} {D.COMPARE[op]} {s})"
            type_ = r.choice(["R_TRIG", "F_TRIG", "SR", "RS", "TON", "CTU"])
            n, (a, t), (b, s) = self.block(type_), self.fbd("BOOL", depth + 1), self.fbd("BOOL", depth + 1)
            if type_ in ("R_TRIG", "F_TRIG"):
                i, call = box(type_, [("CLK", a, False)], "Q", n), f"CLK := {t}"
            elif type_ in ("SR", "RS"):
                p = ("S1", "R") if type_ == "SR" else ("S", "R1")
                i, call = box(type_, [(p[0], a, False), (p[1], b, False)], "Q1", n), f"{p[0]} := {t}, {p[1]} := {s}"
            else:
                v = "T#150ms" if type_ == "TON" else "3"
                c = [(self.add("inVariable", f"<expression>{v}</expression>"), "")]
                i, call = (box("TON", [("IN", a, False), ("PT", c, False)], "Q", n), f"IN := {t}, PT := {v}") if type_ == "TON" else (box("CTU", [("CU", a, False), ("R", b, False), ("PV", c, False)], "Q", n), f"CU := {t}, R := {s}, PV := {v}")
            self.text.append(f"{n}({call});")
            q = "Q1" if type_ in ("SR", "RS") else "Q"
            return [(i, q)], f"{n}.{q}"
        op, (a, t), (b, s) = r.choice(["ADD", "SUB", "MUL"]), self.fbd("INT", depth + 1), self.fbd("INT", depth + 1)
        return [(box(op, [("IN1", a, False), ("IN2", b, False)], "OUT"), "OUT")], f"({t} {D.MATH[op]} {s})"

    def fbd_program(self):
        for _ in range(self.r.randint(3, 6)):
            self.y += 100
            want = self.r.choice(["BOOL", "BOOL", "INT"])
            out, t = self.fbd(want)
            v = self.r.choice(C.OUT if want == "BOOL" else C.NUMS)
            self.add("outVariable", self.lines(out) + f"<expression>{v}</expression>", 900, negated="false")
            self.text.append(f"{v} := {t};")
        return "FBD", "".join(self.xml), "\n".join(self.text)

    # ---- Instruction List: the same text for both
    def il_program(self):
        r, out = self.r, []
        bit = lambda: r.choice(C.BOOLS + C.OUT)
        for _ in range(r.randint(3, 6)):
            if r.random() < .3:
                out += [f"LD {r.choice(C.INTS + C.NUMS)}", f"{r.choice(['ADD', 'SUB', 'MUL'])} {r.choice(['3', '7', 'n', 'm'])}", f"ST {r.choice(C.NUMS)}"]
                continue
            out.append(r.choice([f"LD {bit()}", f"LDN {bit()}"]))
            for _ in range(r.randint(1, 4)):
                op = r.choice(["AND", "OR", "XOR"])
                out += r.choice([[f"{op} {bit()}"], [f"{op}N {bit()}"], [f"{op}( {bit()}", f"{r.choice(['AND', 'OR'])} {bit()}", ")"], [f"{op}N( {bit()}", f"OR {bit()}", ")"], ["NOT"]])
            out.append(f"{r.choice(['ST', 'ST', 'STN', 'S', 'R'])} {r.choice(C.OUT)}")
        return "IL", '<xhtml xmlns="http://www.w3.org/1999/xhtml"><![CDATA[' + "\n".join(out) + "\n]]></xhtml>", "\n".join(out)

    # ---- a chart: a ring of steps with choices and jumps, and all kinds of actions
    def condition(self):
        r = self.r
        x = lambda: r.choice(["", "NOT "]) + r.choice(C.BOOLS)
        return r.choice([x(), f"{x()} AND {x()}", f"{x()} OR {x()}", f"n > {r.randint(-3, 9)}"])

    def sfc_program(self):
        r, n = self.r, self.r.randint(3, 5)
        steps, text, trans = [f"S{i}" for i in range(n)], [], []
        ids = {s: self.id + i + 1 for i, s in enumerate(steps)}
        self.id += n
        ways = {s: [steps[(i + 1) % n]] + ([r.choice([x for x in steps if x not in (s, steps[(i + 1) % n])])] if r.random() < .5 else []) for i, s in enumerate(steps)}
        both = r.random() < .5 and n > 3       # the second and third step run at the same time, and end together
        if both:
            ways = {steps[0]: [(steps[1], steps[2])], (steps[1], steps[2]): [steps[3]], **{s: ways[s][:1] for s in steps[3:]}}
        into = {s: [] for s in steps}
        clear = r.random() < .6                # only one way out can be true at a time
        body = []
        for s, tos in ways.items():
            many = isinstance(s, tuple)
            source = ids[s if not many else s[0]]
            if many:
                source = self.id = self.id + 1
                body.append(f'<simultaneousConvergence localId="{source}"><position x="0" y="0"/>' + "".join(self.lines([(ids[x], "")]) for x in s) + "</simultaneousConvergence>")
            if len(tos) > 1:
                self.id += 1
                body.append(f'<selectionDivergence localId="{self.id}"><position x="0" y="0"/>{self.lines([(source, "")])}</selectionDivergence>')
                source = self.id
            for k, to in enumerate(tos):
                self.id += 1
                c = self.condition()
                c = f"NOT ({before}) AND ({c})" if k and clear else c
                before = c
                body.append(f'<transition localId="{self.id}" priority="{k}"><position x="{k * 10}" y="0"/>{self.lines([(source, "")])}<condition><inline name=""><ST><xhtml xmlns="http://www.w3.org/1999/xhtml"><![CDATA[{c}]]></xhtml></ST></inline></condition></transition>')
                trans.append((s, to, c, k))
                t = self.id
                if isinstance(to, tuple):
                    self.id += 1
                    body.append(f'<simultaneousDivergence localId="{self.id}"><position x="0" y="0"/>{self.lines([(t, "")])}</simultaneousDivergence>')
                    for x in to:
                        into[x].append(self.id)
                else:
                    into[to].append(t)
        acts, names = {s: [] for s in steps}, []
        for i in range(r.randint(2, 4)):
            names.append((f"Act{i}", f"{r.choice(C.NUMS)} := {r.randint(0, 9)} + {r.choice(C.INTS)};" if r.random() < .6 else f"k{i % 3 + 1} := k{i % 3 + 1} + 1;"))
        for i, o in enumerate(C.OUT):
            for s in r.sample(steps, 1 if i < 2 else 2):
                acts[s].append((r.choice(["N", "L", "D", "P"] if clear else ["N", "L", "P"]) if i < 2 else r.choice(["S", "R"]), f"T#{r.randint(1, 5) * 50}ms", o))
        for name, _ in names:
            acts[r.choice(steps)].append((r.choice(["N", "P", "S"]), "", name))
        for i, s in enumerate(steps):
            first = i == 0
            body.append(f'<step localId="{ids[s]}" name="{s}" initialStep="{str(first).lower()}"><position x="0" y="0"/>' + (self.lines([(x, "") for x in into[s]]) if into[s] else "") + "</step>")
            if acts[s]:
                self.id += 1
                body.append(f'<actionBlock localId="{self.id}"><position x="0" y="0"/>{self.lines([(ids[s], "")])}' + "".join(f'<action localId="0" qualifier="{q}"' + (f' duration="{t}"' if q in "LD" else "") + f'><reference name="{a}"/></action>' for q, t, a in acts[s]) + "</actionBlock>")
            text.append(f"{'INITIAL_STEP' if first else 'STEP'} {s}:\n" + "".join(f"  {a}({q}{', ' + t if q in 'LD' else ''});\n" for q, t, a in acts[s]) + "END_STEP")
        side = lambda x: "(" + ", ".join(x) + ")" if isinstance(x, tuple) else x
        for s, to, c, k in trans:
            text.append(f"TRANSITION (PRIORITY := {k + 1}) FROM {side(s)} TO {side(to)} := {c}; END_TRANSITION")
        text += [f"ACTION {a}:\n  {b}\nEND_ACTION" for a, b in names]
        self.actions = "<actions>" + "".join(f'<action name="{a}"><body><ST><xhtml xmlns="http://www.w3.org/1999/xhtml"><![CDATA[{b}]]></xhtml></ST></body></action>' for a, b in names) + "</actions>"
        return "SFC", "".join(body), "\n".join(text)


def compare(matiec, programs=60, seed=1, scans=200, kinds=("ladder", "fbd", "sfc", "il")):
    say = []
    with tempfile.TemporaryDirectory() as d:
        for kind in kinds:
            done = total = stopped = 0
            for i in range(programs):
                draw = Draw(f"{seed}-{kind}-{i}")
                draw.actions = ""
                lang, body, text = getattr(draw, kind + "_program")()
                xml = f'<project xmlns="http://www.plcopen.org/xml/tc6_0201"><types><pous><pou name="P" pouType="program">{FACE % ("<localVars>" + "".join(draw.local) + "</localVars>")}{draw.actions}<body><{lang}>{body}</{lang}></body></pou></pous></types></project>'
                want_text = "PROGRAM P\n" + VARS + (f"VAR {' '.join(draw.decl)} END_VAR\n" if draw.decl else "") + text + "\nEND_PROGRAM\n"
                good, left = D.plcopen(ET.fromstring(xml), standard=False)
                if left or good["P"].dirty:
                    return False, f"{kind} {i}: not read: {left or good['P'].why}\n{want_text}"
                with open(os.path.join(d, "p.st"), "w") as fh:
                    fh.write(want_text + C.CONF)
                with open(os.path.join(d, "main.c"), "w") as fh:
                    fh.write(C.MAIN.replace("__CURRENT_TIME.tv_nsec = 0;", "__CURRENT_TIME.tv_nsec = 0; x.__lasttick_time.value = __CURRENT_TIME;", 1) if kind == "sfc" else C.MAIN)
                for cmd in ([os.path.join(matiec, "iec2c"), "-I", os.path.join(matiec, "lib"), "-T", d, os.path.join(d, "p.st")],
                            ["gcc", "-w", "-fwrapv", "-I" + os.path.join(matiec, "lib", "C"), "-I" + d, os.path.join(d, "main.c"), "-o", os.path.join(d, "main"), "-lm"]):
                    r = subprocess.run(cmd, capture_output=True, text=True)
                    if r.returncode:
                        return False, f"{kind} {i} did not compile: {(r.stderr or r.stdout)[-600:]}\n{want_text}"
                rows = list(C.Maker(i).inputs(scans))
                rows[0][0] = 0 if kind == "sfc" else rows[0][0]        # no time passes before the first scan
                want = subprocess.run([os.path.join(d, "main")], input="\n".join(" ".join(map(str, x)) for x in rows), capture_output=True, text=True).stdout.split("\n")
                mine, _ = D.together(good)
                slow, fast = C.Careful(mine), L.Machine(mine)
                fast.quick()
                for k, (dt, a, b, c, e, n, m) in enumerate(rows):
                    x = {"A": bool(a), "B": bool(b), "C": bool(c), "D": bool(e), "N": n, "M": m}
                    try:
                        slow.scan(x, float(dt))
                    except C.TooBig:
                        stopped += 1
                        break
                    fast.scan(x, float(dt))
                    total += 1
                    for name, one in (("run", slow), ("quick", fast)):
                        got = " ".join(str(int(one.mem[v.upper()])) for v in C.OUT + C.NUMS)
                        if got != want[k]:
                            return False, f"{kind} {i}, scan {k + 1}, {name}: {got}, the compiler {want[k]}\ninputs {rows[max(0, k - 2):k + 1]}\n{want_text}\n--- as read\n{mine}"
                done += 1
            say.append(f"{kind}: {done} drawings, {total} scans, no difference" + (f", {stopped} stopped early at a number above 16 bits" if stopped else ""))
    return True, "\n".join(say)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--matiec", required=True); ap.add_argument("--programs", type=int, default=60); ap.add_argument("--seed", type=int, default=1); ap.add_argument("--kind", choices=("ladder", "fbd", "sfc", "il"), action="append")
    a = ap.parse_args()
    good_, text_ = compare(a.matiec, a.programs, a.seed, kinds=a.kind or ("ladder", "fbd", "sfc", "il"))
    print(text_)
    sys.exit(int(not good_))
