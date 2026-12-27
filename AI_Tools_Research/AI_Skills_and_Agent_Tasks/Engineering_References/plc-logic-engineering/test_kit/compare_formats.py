#!/usr/bin/env python3
"""Compares the readers of single makers with each other: one random ladder program, written in the format of each maker, has to act the same.

  python3 compare_formats.py [--programs 200] [--seed 1]

Needs nothing else. compare_drawings.py shows that the common form acts as a compiler for IEC 61131-3 does.
"""
import argparse
import os
import random
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import logic as L          # noqa: E402
import makers as M         # noqa: E402
import platforms as P      # noqa: E402

IN, OUT = ["a", "b", "c", "d"], ["q1", "q2", "q3", "q4"]


def tree(r, d=0):
    x = r.random()
    if d > 2 or x < .45:
        return "contact", r.choice(IN + OUT), r.random() < .4
    return ("and" if x < .75 else "or", *[tree(r, d + 1) for _ in range(r.randint(2, 3))])


def st(t):
    return f"{'NOT ' if t[2] else ''}{t[1]}" if t[0] == "contact" else "(" + f" {t[0].upper()} ".join(st(x) for x in t[1:]) + ")"


def rockwell(rungs):
    def one(t):
        return f"{'XIO' if t[2] else 'XIC'}({t[1]})" if t[0] == "contact" else "".join(one(x) for x in t[1:]) if t[0] == "and" else "[" + " ,".join(one(x) for x in t[1:]) + "]"
    text = "".join(f'<Rung Number="{i}"><Text><![CDATA[{one(t)}{"".join({"none": "OTE", "set": "OTL", "reset": "OTU"}[k] + f"({q})" for k, q in outs) if len(outs) == 1 else "[" + " ,".join({"none": "OTE", "set": "OTL", "reset": "OTU"}[k] + f"({q})" for k, q in outs) + "]"};]]></Text></Rung>' for i, (t, outs) in enumerate(rungs))
    return M.rockwell(ET.fromstring(f'<RSLogix5000Content><Controller><Programs><Program Name="P" MainRoutineName="Main"><Routines><Routine Name="Main" Type="RLL"><RLLContent>{text}</RLLContent></Routine></Routines></Program></Programs></Controller></RSLogix5000Content>'))


def siemens(rungs):
    units = []
    for n, (t, outs) in enumerate(rungs):
        acc, parts, wires, ids = [], [], [], iter(range(21, 9999))

        def name(v):
            i = next(ids)
            acc.append(f'<Access Scope="GlobalVariable" UId="{i}"><Symbol><Component Name="{v}"/></Symbol></Access>')
            return i

        def one(t, source, sinks):
            """Returns the ends that carry the value."""
            if t[0] == "contact":
                i = next(ids)
                neg = '<Negated Name="operand"/>'
                parts.append(f'<Part Name="Contact" UId="{i}">{neg if t[2] else ""}</Part>')
                wires.append((f'<IdentCon UId="{name(t[1])}"/>', [f'<NameCon UId="{i}" Name="operand"/>']))
                source.append(f'<NameCon UId="{i}" Name="in"/>')
                out = []
                wires.append((f'<NameCon UId="{i}" Name="out"/>', out))
                return out
            if t[0] == "and":
                for x in t[1:]:
                    source = one(x, source, None)
                return source
            ends = [one(x, source, None) for x in t[1:]]
            i = next(ids)
            parts.append(f'<Part Name="O" UId="{i}"><TemplateValue Name="Card" Type="Cardinality">{len(ends)}</TemplateValue></Part>')
            for k, e in enumerate(ends, 1):
                e.append(f'<NameCon UId="{i}" Name="in{k}"/>')
            out = []
            wires.append((f'<NameCon UId="{i}" Name="out"/>', out))
            return out
        rail = []
        wires.append(("<Powerrail/>", rail))
        end = one(t, rail, None)
        for k, q in outs:
            i = next(ids)
            parts.append(f'<Part Name="{ {"none": "Coil", "set": "SCoil", "reset": "RCoil"}[k]}" UId="{i}"/>')
            wires.append((f'<IdentCon UId="{name(q)}"/>', [f'<NameCon UId="{i}" Name="operand"/>']))
            end.append(f'<NameCon UId="{i}" Name="in"/>')
        units.append(f'<SW.Blocks.CompileUnit ID="{n + 1}"><AttributeList><NetworkSource><FlgNet xmlns="x"><Parts>{"".join(acc + parts)}</Parts><Wires>' + "".join(f'<Wire UId="{next(ids)}">{a}{"".join(b)}</Wire>' for a, b in wires) + "</Wires></FlgNet></NetworkSource></AttributeList></SW.Blocks.CompileUnit>")
    return M.simatic(ET.fromstring(f'<Document><SW.Blocks.FC ID="0"><AttributeList><Name>P</Name></AttributeList><ObjectList>{"".join(units)}</ObjectList></SW.Blocks.FC></Document>'), P.operand)


def arduino(rungs):
    def one(t):
        return f'<contact name="{t[1]}" type="{"Closed" if t[2] else "Normal"}"/>' if t[0] == "contact" else f"<{t[0]}>" + "".join(one(x) for x in t[1:]) + f"</{t[0]}>"
    nets = "".join(f'<network label="" disabled="false"><assignment fromTmpVar=""><input>{one(t)}</input><outputs>' + "".join(f'<coil name="{q}" type="{ {"none": "Normal", "set": "Set", "reset": "Reset"}[k]}"/>' for k, q in outs) + "</outputs></assignment></network>" for t, outs in rungs)
    return M.logiclab(ET.fromstring(f'<plcProject><sources><main><programs><program name="P"><vars/><sourceCode type="LD2"><LD2 version="1">{nets}</LD2></sourceCode></program></programs></main></sources></plcProject>'))


def automation_direct(rungs):
    out = []

    def one(t, op="STR"):
        if t[0] == "contact":
            out.append(f"{op}{'NOT' if t[2] else ''} {t[1]}")
            return
        word = t[0].upper()
        one(t[1])
        for x in t[2:]:
            if x[0] == "contact":
                one(x, word)
            else:
                one(x)
                out.append(word + "STR")
    for t, outs in rungs:
        one(t)
        out += [f"{ {'none': 'OUT', 'set': 'SET', 'reset': 'RST'}[k]} {q}" for k, q in outs]
    return M.mnemonics("P", "\n".join(out))


def click(rungs):
    """The grid of CLICK: contacts from the left, each OR joined in the column after its longest leg."""
    names = {**{v: f"X00{i + 1}" for i, v in enumerate(IN)}, **{q: f"Y00{i + 1}" for i, q in enumerate(OUT)}}
    lines = [",".join(M.HEAD)]

    def size(t):
        if t[0] == "contact":
            return 1, 1
        s = [size(x) for x in t[1:]]
        return (max(h for h, _ in s), sum(w for _, w in s)) if t[0] == "and" else (sum(h for h, _ in s), max(w for _, w in s) + 2)

    def draw(t, g, r, c):
        """Draws t with its input at the left edge of (r, c). Its output is at the left edge of (r, c + width)."""
        if t[0] == "contact":
            g[r][c] = ("~" if t[2] else "") + names[t[1]]
        elif t[0] == "and":
            for x in t[1:]:
                draw(x, g, r, c)
                c += size(x)[1]
        else:
            width, at = size(t)[1], r
            for k, x in enumerate(t[1:]):          # a column of T, the legs, a column of T
                last, (h, w) = k == len(t) - 2, size(x)
                g[at][c] = "-" if last else "T"
                draw(x, g, at, c + 1)
                for z in range(c + 1 + w, c + width - 1):
                    g[at][z] = "-"
                g[at][c + width - 1] = ("-" if k == 0 else "") if last else "T" if k == 0 else "|"
                if not last:
                    for z in range(at + 1, at + h):
                        g[z][c] = g[z][c + width - 1] = "|"
                at += h
    for t, outs in rungs:
        h, w = size(t)
        if w > 29:
            return None
        g = [[""] * 32 for _ in range(max(h, len(outs)))]
        draw(t, g, 0, 0)
        for r, (k, q) in enumerate(outs):
            g[r][w] = "T" if r < len(outs) - 1 else "-"
            for z in range(w + 1, 31):
                g[r][z] = "-"
            g[r][31] = f"{ {'none': 'out', 'set': 'latch', 'reset': 'reset'}[k]}({names[q]})"
        lines += [",".join(["" if i else "R", *row]) for i, row in enumerate(g)]
    good, left = M.click("P", {"main": "\n".join(lines)})
    return good, left, {names[v]: v for v in names}


def compare(programs=200, seed=1, scans=60):
    from drawings import together
    wide = 0
    for i in range(programs):
        r = random.Random(f"{seed}-{i}")
        rungs = [(tree(r), [(r.choice(["none", "none", "set", "reset"]), q) for q in r.sample(OUT, r.choice([1, 1, 2]))]) for _ in range(r.randint(2, 6))]
        body = "".join(f"z := {st(t)};\n" + "".join(f"{q} := z;\n" if k == "none" else f"IF z THEN {q} := {'TRUE' if k == 'set' else 'FALSE'}; END_IF;\n" for k, q in outs) for t, outs in rungs)
        want = L.Machine(f"PROGRAM P\nVAR_INPUT a, b, c, d : BOOL; END_VAR\nVAR q1, q2, q3, q4, z : BOOL; END_VAR\n{body}END_PROGRAM")
        rows = [{v.upper(): r.random() < .5 for v in IN} for _ in range(scans)]
        shown = []
        for x in rows:
            want.scan(x, 10.0)
            shown.append([want.mem[q.upper()] for q in OUT])
        for make in (rockwell, siemens, arduino, automation_direct, click):
            made = make(rungs)
            if made is None:             # too wide for the grid of CLICK
                wide += 1
                continue
            good, left, back = (*made, {})[:3]
            put = {v.upper(): k for k, v in back.items()}
            if left or any(u.dirty for u in good.values()):
                return False, f"{make.__name__} {i}: not read: {left or [u.why for u in good.values()]}\n{body}"
            m = L.Machine(together(good)[0])
            for k, x in enumerate(rows):
                m.scan({put.get(n, n): v for n, v in x.items() if put.get(n, n) in m.mem}, 10.0)
                got = [m.mem.get(put.get(q.upper(), q.upper()), False) for q in OUT]
                if got != shown[k]:
                    return False, f"{make.__name__} {i}, scan {k + 1}: {got}, wanted {shown[k]}\n{body}\n{together(good)[0]}"
    return True, f"{programs} programs in 5 formats, {(programs * 5 - wide) * scans} scans, no difference" + (f". {wide} were too wide for CLICK" if wide else "")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--programs", type=int, default=200); ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    good_, text_ = compare(a.programs, a.seed)
    print(text_)
    sys.exit(int(not good_))
