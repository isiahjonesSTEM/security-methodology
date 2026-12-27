#!/usr/bin/env python3
"""Compares the reader of logic with matiec, an open-source compiler for IEC 61131-3, on random programs and inputs.

  python3 compare_with_matiec.py --matiec FOLDER [--programs 100] [--seed 1]

Build matiec first: https://github.com/beremiz/matiec. It also needs gcc. Everything runs in a temporary folder on this computer.
Programs stop where a calculation passes 16 bits in the middle, because controllers differ there.
"""
import argparse
import os
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import logic as L      # noqa: E402

BOOLS, OUT, INTS, NUMS = ["a", "b", "c", "d"], ["q1", "q2", "q3", "q4"], ["n", "m"], ["k1", "k2", "k3"]
CONF = "CONFIGURATION C0\nRESOURCE R0 ON PLC\nTASK T0(INTERVAL := T#10ms, PRIORITY := 0);\nPROGRAM I0 WITH T0 : P;\nEND_RESOURCE\nEND_CONFIGURATION\n"
MAIN = """#include "iec_std_lib.h"
#include "accessor.h"
#include <stdio.h>
TIME __CURRENT_TIME; BOOL __DEBUG;
#include "POUS.h"
#include "POUS.c"
int main() {
  P_data__ x = {0}; int dt, a, b, c, d, n, m;
  P_init__(&x, 0); __CURRENT_TIME.tv_sec = 100; __CURRENT_TIME.tv_nsec = 0;
  while (scanf("%d %d %d %d %d %d %d", &dt, &a, &b, &c, &d, &n, &m) == 7) {
    long ns = __CURRENT_TIME.tv_nsec + dt * 1000000L;
    __CURRENT_TIME.tv_sec += ns / 1000000000L; __CURRENT_TIME.tv_nsec = ns % 1000000000L;
    x.A.value = a; x.B.value = b; x.C.value = c; x.D.value = d; x.N.value = n; x.M.value = m;
    P_body__(&x);
    printf("%d %d %d %d %d %d %d\\n", x.Q1.value, x.Q2.value, x.Q3.value, x.Q4.value, x.K1.value, x.K2.value, x.K3.value);
  }
  return 0;
}
"""


class TooBig(Exception):
    pass


class Careful(L.Machine):
    def value(self, e, mem):
        v = super().value(e, mem)
        if e[0] in ("op", "neg") and not isinstance(v, bool) and abs(v) > 32767:
            raise TooBig()
        return v


class Maker:
    """Random programs with everything that both sides know."""

    def __init__(self, seed):
        self.r = random.Random(seed)

    def bool_(self, d=0):
        x, r = self.r.random(), self.r
        if d > 2 or x < .35:
            return r.choice(BOOLS + OUT + ["t1.Q", "t2.Q", "t3.Q", "r1.Q", "f1.Q", "s1.Q1", "s2.Q1", "c1.Q"])
        if x < .45:
            return f"NOT ({self.bool_(d + 1)})"
        if x < .65:
            return f"({self.int_(d + 1)} {r.choice(['<', '>', '<=', '>=', '=', '<>'])} {self.int_(d + 1)})"
        return f"({self.bool_(d + 1)} {r.choice(['AND', 'OR', 'XOR'])} {self.bool_(d + 1)})"

    def int_(self, d=0):
        x, r = self.r.random(), self.r
        if d > 2 or x < .4:
            return r.choice(INTS + NUMS + [str(r.randint(0, 50))])
        if x < .5:
            return f"({self.int_(d + 1)} {r.choice(['/', 'MOD'])} {r.randint(1, 9)})"
        return f"({self.int_(d + 1)} {r.choice('+-+-*')} {self.int_(d + 1)})"

    def line(self, d=0, loop=False):
        x, r = self.r.random(), self.r
        go = lambda: self.line(d + 1, loop)
        if x < .35:
            return f"{r.choice(OUT)} := {self.bool_()};"
        if x < .6:
            return f"{r.choice(NUMS)} := {self.int_()};"
        if d < 2 and x < .75:
            return f"IF {self.bool_()} THEN {go()} ELSIF {self.bool_()} THEN {go()} ELSE {go()} END_IF;"
        if d < 2 and x < .85:
            return f"CASE {r.choice(INTS + NUMS)} OF 0,1: {go()} 2..9: {go()} ELSE {go()} END_CASE;"
        if d < 2 and x < .9 and not loop:
            return f"FOR j := 1 TO {r.randint(1, 4)} DO {self.line(d + 1, True)} END_FOR;"
        b = self.bool_
        return r.choice([f"r1(CLK := {b()});", f"f1(CLK := {b()});", f"s1(S1 := {b()}, R := {b()});", f"s2(S := {b()}, R1 := {b()});", f"c1(CU := {b()}, R := {b()}, PV := {r.randint(1, 5)});"])

    def program(self):
        body = [f"t{i}(IN := {self.bool_()}, PT := T#{self.r.randint(1, 9) * 50}ms);" for i in (1, 2, 3)] + [self.line() for _ in range(8)]
        self.r.shuffle(body)
        return ("PROGRAM P\nVAR_INPUT a, b, c, d : BOOL; n, m : INT; END_VAR\nVAR_OUTPUT q1, q2, q3, q4 : BOOL; k1, k2, k3 : INT; END_VAR\n"
                "VAR t1 : TON; t2 : TOF; t3 : TP; r1 : R_TRIG; f1 : F_TRIG; s1 : SR; s2 : RS; c1 : CTU; j : INT; END_VAR\n" + "\n".join(body) + "\nEND_PROGRAM\n")

    def inputs(self, n):
        s, r = [0] * 6, self.r
        for _ in range(n):
            s = [x ^ (r.random() < .25) for x in s[:4]] + [r.choice([0, 1, 2, 9, 10, -1, r.randint(-100, 100)]) if r.random() < .2 else x for x in s[4:]]
            yield [r.choice([10, 10, 50, 100, 250]), *map(int, s)]


def compare(matiec, programs=100, seed=1, scans=300):
    make, done, total, stopped = Maker(seed), 0, 0, 0
    with tempfile.TemporaryDirectory() as d:
        for i in range(programs):
            text = make.program()
            with open(os.path.join(d, "p.st"), "w") as fh:
                fh.write(text + CONF)
            with open(os.path.join(d, "main.c"), "w") as fh:
                fh.write(MAIN)
            for cmd in ([os.path.join(matiec, "iec2c"), "-I", os.path.join(matiec, "lib"), "-T", d, os.path.join(d, "p.st")],
                        ["gcc", "-w", "-fwrapv", "-I" + os.path.join(matiec, "lib", "C"), "-I" + d, os.path.join(d, "main.c"), "-o", os.path.join(d, "main"), "-lm"]):
                r = subprocess.run(cmd, capture_output=True, text=True)
                if r.returncode:
                    return False, f"program {i} did not compile: {(r.stderr or r.stdout)[-600:]}\n{text}"
            rows = list(make.inputs(scans))
            want = subprocess.run([os.path.join(d, "main")], input="\n".join(" ".join(map(str, x)) for x in rows), capture_output=True, text=True).stdout.split("\n")
            slow, fast = Careful(text), L.Machine(text)
            fast.quick()
            for k, (dt, a, b, c, e, n, m) in enumerate(rows):
                x = {"A": bool(a), "B": bool(b), "C": bool(c), "D": bool(e), "N": n, "M": m}
                try:
                    slow.scan(x, float(dt))
                except TooBig:
                    stopped += 1
                    break
                fast.scan(x, float(dt))
                total += 1
                for name, one in (("run", slow), ("quick", fast)):
                    got = " ".join(str(int(one.mem[v.upper()])) for v in OUT + NUMS)
                    if got != want[k]:
                        return False, f"program {i}, scan {k + 1}, {name}: {got}, the compiler {want[k]}\n{text}"
            done += 1
    return True, f"{done} programs, {total} scans, no difference. {stopped} programs stopped early, at a number above 16 bits"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--matiec", required=True); ap.add_argument("--programs", type=int, default=100); ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    good, text_ = compare(a.matiec, a.programs, a.seed)
    print(text_)
    sys.exit(int(not good))
