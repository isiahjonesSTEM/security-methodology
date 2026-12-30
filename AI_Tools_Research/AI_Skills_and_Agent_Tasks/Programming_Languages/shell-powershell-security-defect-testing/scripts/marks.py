"""Copies of a script for a test: a mark in front of each statement says that its line ran, and nothing else changes."""
import re

import batmodel
import psmodel
import shmodel
import tclmodel

LAST_CODE = re.compile(r"\$\?|\$\{\?|PIPESTATUS|pipestatus")


def lines_of(text):
    marks = [0]
    for m in re.finditer("\n", text):
        marks.append(m.end())
    return marks


def insert(text, places):
    """places: {position: text to put there}."""
    out, last = [], 0
    for pos in sorted(places):
        out += [text[last:pos], places[pos]]
        last = pos
    return "".join(out + [text[last:]])


def unix(path, text, dialect, line=1):
    """(copy, functions as {name: text}, settings at the top level)."""
    u = shmodel.parse(path, text, dialect, line)
    places = {}
    for b in u.body.walk():
        if b.k != "Block":
            continue
        for s in b.stmts:
            old = any(up.k == "cmd" and getattr(up, "old", False) for up in ups(s))
            pos = getattr(s, "pos", 0)
            if s.k in ("Unread", "Func") or old or not pos and s.line > line or inner(s) or LAST_CODE.search(text[pos:getattr(s, "stop", pos) if getattr(s, "stop", 0) > pos else pos + 200]):
                continue
            if s.k in ("Pipe", "AndOr") and LAST_CODE.search(shmodel.show(s, 400)):
                continue
            places[pos] = f"proof_at {s.line}; "
    return places, u


def ups(n):
    n = n.up
    while n is not None:
        yield n
        n = n.up


def inner(s):
    """Statements whose place in the file is not known: those in a here-document."""
    return any(up.k == "Redir" for up in ups(s))


def shell_copy(path, text, dialect, prelude, line=1):
    places, u = unix(path, text, dialect, line)
    body = insert(text, places)
    first = body.split("\n", 1)[0]
    head = f". {prelude}; "
    if first.startswith("#!"):
        rest = body[len(first) + 1:]
        return first + "\n" + head + rest, u
    return head + body, u


def shell_function(path, text, dialect, name, prelude, line=1):
    """Only the functions of a file, and what is set outside of them without running anything."""
    places, u = unix(path, text, dialect, line)
    keep = []
    for s in u.body.stmts:
        if s.k == "Func":
            keep.append((s.pos, s.stop))
        elif s.k == "Simple" and (not s.words or s.words[0].value in ("readonly", "declare", "typeset", "export")) and s.assigns and not any(p.k in ("cmd", "proc") for p in s.walk()):
            keep.append((s.pos, s.stop))
    if name not in u.funcs:
        raise ValueError(f"there is no function {name}")
    parts = [f". {prelude}"]
    for a, b in keep:
        parts.append(insert(text[a:b], {p - a: m for p, m in places.items() if a <= p < b}))
    return "\n".join(parts) + f'\n{name} "$@"\n', u


def power_copy(path, text, line=1):
    u = psmodel.parse(path, text, line)
    places = {}
    for b in u.body.walk():
        if b.k != "Block":
            continue
        for s in b.stmts:
            if s.k in ("Unread", "Func", "Using", "Class", "Enum", "Data", "Block") or getattr(s, "bg", False) or not getattr(s, "stop", 0) or re.search(r"\$\?", text[s.pos:s.stop].split("\n")[0]):
                continue
            up = b.up
            if up is not None and up.k == "Func" and up.how == "configuration":
                continue
            if re.match(r"\[[\w.]+\([^\n]*\)\]\s*(?:#|\n|$)", text[s.pos:]) or text[:s.pos].rstrip().endswith((",", ")]")):       # an attribute, what belongs to it, or a part of a list
                continue
            places[s.pos] = f"proof_at {s.line}; "
    return insert(text, places), u


def power_function(path, text, name, line=1):
    whole, u = power_copy(path, text, line)
    f = u.funcs.get(name.lower())
    if f is None:
        raise ValueError(f"there is no function {name}")
    out = []
    v = psmodel.parse(path, whole)
    for s in v.body.stmts:
        if s.k == "Func":
            out.append(whole[s.pos:s.stop])
        elif s.k == "Assign" and s.target.k == "Var" and s.value.k in ("Str", "Num", "Hash", "Array", "Bin", "List") and not any(q.k in ("Cmd", "Invoke") for q in s.value.walk()):
            out.append(whole[s.pos:s.stop])
    return "\n".join(out), u


def tcl_copy(path, text, prelude, line=1):
    u = tclmodel.parse(path, text, line)
    places = {}
    for b in u.body.walk():
        if b.k != "Block" or any(up.k == "cmd" for up in ups(b)):
            continue
        for s in b.stmts:
            if s.k in ("Cmd",) and s.name not in ("proc", "global", "variable", "upvar") and getattr(s, "stop", 0):
                places[s.pos] = f"proof_at {s.line}; "
    body = insert(text, places)
    first = body.split("\n", 1)[0]
    head = f"source {prelude}; "
    if first.startswith("#!"):
        return first + "\n" + head + body[len(first) + 1:], u
    return head + body, u


def tcl_function(path, text, name, prelude, line=1):
    copy, u = tcl_copy(path, text, prelude, line)
    if name not in u.funcs:
        raise ValueError(f"there is no proc {name}")
    v = tclmodel.parse(path, copy)
    out = [f"source {prelude}"]
    for s in v.body.stmts:
        if s.k == "Proc":
            out.append(copy[s.pos:s.stop])
        elif s.k == "Cmd" and s.name in ("set", "array", "variable") and not any(p.k == "cmd" for w in s.words for p in w.walk()):
            out.append(copy[s.pos:s.stop])
    return "\n".join(out) + f"\nputs [{name} {{*}}$argv]\n", u


def batch_copy(path, text, marks, stands, folder, label=None, line=1):
    """Marks as lines of their own, and the replaced commands as calls of their stand-in."""
    u = batmodel.parse(path, text, line)
    begin, names = set(), {}
    for n in u.body.walk():
        if n.k in ("Cmd", "If", "For", "Group"):
            begin.add(n.line)
        if n.k == "Cmd" and n.low in stands:
            names.setdefault(n.line, []).append((n.name, n.low))
    out = []
    if label:
        if label.lower() not in u.labels:
            raise ValueError(f"there is no label :{label}")
        out.append(f"@echo off\r\n@call :{label} %*\r\n@exit /b %errorlevel%")
    rows, joined = text.split("\n"), False
    for n, row in enumerate(rows, line):
        row = row.rstrip("\r")
        for name, low in names.get(n, ()):
            m = re.search(r"(?i)(^|[\s(&|@])\"?" + re.escape(name) + r"\"?(?=[\s/&|)]|$)", row)
            if m:
                row = row[:m.start()] + m[1] + f'call "{folder}{low}.cmd"' + row[m.end():]
        if n in begin and not joined and not re.match(r"\s*(\)|else\b|:|rem\b)", row, re.I):
            out.append(f'@>>"{marks}" echo {n}')
        out.append(row)
        joined = bool(re.search(r"(?<!\^)(?:\^\^)*\^$", row))
    return "\r\n".join(out) + "\r\n", u
