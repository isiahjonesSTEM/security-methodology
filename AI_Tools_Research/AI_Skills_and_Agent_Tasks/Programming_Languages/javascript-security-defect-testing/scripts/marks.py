#!/usr/bin/env python3
"""Put a small call in front of every statement of one file, so a test can say which lines ran.

The line numbers stay the same, and it works with every version of Node.js, because nothing of the engine is needed.
Used by prove.py on a private copy of the project. The project itself is never changed."""
from jslook import walk

QUIET = {"Fn", "Import", "Type", "Iface", "Empty", "Alias"}


def covered(s, inner):
    """The lines of a statement without the lines of the statements inside it."""
    lines = set(range(s.line, s.end_line + 1))
    for a, b in inner.get(id(s), ()):
        lines -= set(range(a, b + 1))
    return sorted(lines | {s.line})


def mark(unit):
    """(text with calls of __proofRan(number), {number: lines})"""
    put, lines, inner, where = [], [], {}, []

    def number(got):
        lines.append(got)
        return len(lines) - 1

    def add(pos, order, text):
        put.append((pos, order, len(put), text))
    listed = []
    for n in walk(unit.tree):
        if n.k in ("Program", "Block", "Case") and isinstance(n.body, list):
            start = 0
            if n.k == "Program" or n.up is not None and n.up.k == "Fn" and n.up.body is n:
                while start < len(n.body) and n.body[start].k == "Expr" and n.body[start].e.k == "Str":
                    start += 1                                # 'use strict' has to stay the first
            for s in n.body[start:]:
                listed.append((s, False))
        for name in ("then", "other", "body"):
            s = getattr(n, name, None)
            if n.k in ("If", "For", "ForIn", "ForOf", "While", "Do") and s is not None and not isinstance(s, list) and s.k not in ("Block", "Fn", "Empty", "Class", "Var"):
                listed.append((s, True))
        if n.k == "Fn" and n.body is not None:
            where.append(n)
    everything = [s for s, _ in listed] + [f for f in where]
    for x in everything:                                      # which statement holds which
        p = x.up
        first = x.body.line if x.k == "Fn" else x.line
        while p is not None:
            inner.setdefault(id(p), []).append((first + 1 if x.k == "Fn" and first == p.line else first, x.end_line))
            p = p.up
    for s, wrap in listed:
        if s.k in QUIET or getattr(s, "declared", False):
            continue
        k = number(covered(s, inner))
        if wrap:
            add(s.start, 2, "{__proofRan(%d);" % k)
            add(s.end, 1, "}")
        else:
            add(s.start, 2, "__proofRan(%d);" % k)
    for f in where:
        head = list(range(f.line, f.body.line + 1))
        if f.body.k == "Block":
            if f.arrow or f.body.body is not None:
                at = f.body.start + 1
                for s in f.body.body:
                    if s.k == "Expr" and s.e.k == "Str":
                        at = s.end
                    else:
                        break
                add(at, 2, "__proofRan(%d);" % number(head))
        else:
            at = unit.text.rfind("=>", 0, f.body.start)
            if at > 0:
                add(at + 2, 2, "(__proofRan(%d)," % number(sorted(set(head) | set(range(f.body.line, f.end_line + 1)) if len(inner.get(id(f), ())) == 0 else set(head))))
                add(f.end, 0, ")")
    out, last = [], 0
    for pos, _, _, text in sorted(put, key=lambda x: (x[0], x[1], x[2] if x[1] == 2 else -x[2])):
        out.append(unit.raw[last:pos])
        out.append(text)
        last = pos
    out.append(unit.raw[last:])
    return "".join(out), lines
