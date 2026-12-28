"""Where a raw pointer comes from: new, new[], malloc, or memory that is not on the heap, and whether it was already released.
It is followed through copies, functions, references, members and containers. Used by the ownership checks."""
import re

import view
from cmodel import split, text

HEAP = {"malloc", "calloc", "realloc", "strdup", "wcsdup", "_strdup", "_wcsdup", "strndup", "xmalloc"}
STACK = {"alloca", "ALLOCA", "_alloca", "__builtin_alloca"}
CAST = re.compile(r"^(?:\([\w: <>]+\*+\)|(?:static|reinterpret|const)_cast<[^()]*>\()+")
PUT = {"push_back", "push", "push_front", "emplace_back", "insert"}


class Origins:
    def __init__(self, project):
        self.project = project
        self.rows = {}          # id(function) -> {variable: [(position, kind, line)]}
        self.given = {}         # (id(function), parameter) -> {(kind, line, function name)}
        self.fields = {}        # (class, member) -> {(kind, line, function name)}
        self.boxes = {}         # (id(function), container) -> {(kind, line, function name)}
        self.views = {}
        self.back = {}          # id(function) -> {(kind, line, function name)} of what it returns
        fs = [f for u in project.units for f in u.functions]
        for _ in range(5):
            before = (len(self.given), len(self.fields), len(self.boxes), sum(map(len, self.back.values())), sum(len(r) for d in self.rows.values() for r in d.values()))
            for f in fs:
                self._read(f)
            if before == (len(self.given), len(self.fields), len(self.boxes), sum(map(len, self.back.values())), sum(len(r) for d in self.rows.values() for r in d.values())):
                break

    # ---------- questions
    def of(self, f, name, pos):
        """(kind, line, function where it happened) of a pointer at a position, or None when it is not known or not the same for all."""
        rows = [r for r in self.rows.get(id(f), {}).get(name, ()) if r[0] < pos]
        if rows:
            _, kind, line, who = max(rows, key=lambda r: r[0])
            return (kind, line, who) if kind else None
        v = f.vars.get(name)
        found = self.given.get((id(f), name)) if v is not None and v.param else None if v is not None else self.fields.get(self._field(f, name))
        if found and len({k for k, *_ in found}) == 1:
            return sorted(found, key=str)[0]
        return None

    def all(self, f, name, pos):
        """Every origin that can reach a position: the last one, and those in the other branch of the same if."""
        rows = sorted((r for r in self.rows.get(id(f), {}).get(name, ()) if r[0] < pos), key=lambda r: -r[0])
        if len(rows) < 2:
            one = self.of(f, name, pos)
            return [one] if one else []
        if id(f) not in self.views:
            self.views[id(f)] = view.View(f, f.unit, self.project)
        x, out = self.views[id(f)], [rows[0]]
        for r in rows[1:]:
            if not x.exclusive(r[0], out[-1][0]):
                break
            out.append(r)
        return [r[1:] for r in out if r[1]]

    def _field(self, f, name):
        k = self.project.owner(f.cls, name) if f.cls else None
        return (k.short, name) if k is not None else ("", name)

    def kind(self, f, right, pos):
        s = text(right)
        cut = CAST.sub("", s)
        m = re.match(r"^new\b ?(\(.*?\) ?)?([\w:<>, ]+?)[ *]*(\[|\(|\{|$)", cut)
        line = right[0].line if right else 0
        if m:
            if m[1] and "nothrow" not in m[1]:
                return None             # placement new
            return ("new[]" if m[3] == "[" else "new", line, f.name)
        m = re.match(r"^(\w+)\(", cut)
        if m and m[1] in HEAP:
            return ("malloc", line, f.name)
        if m and m[1] in STACK:
            return ("alloca", line, f.name)
        m = re.fullmatch(r"&(\w+)(\[0\])?", cut.rstrip(")") if cut.count(")") > cut.count("(") else cut)
        if m:
            v = f.vars.get(m[1]) or f.unit.globals.get(m[1])
            return ("a variable", line, f.name) if v is not None and not v.ref and not (v.ptr and m[2]) else None
        m = re.fullmatch(r"(\w+)\)*", cut)
        if m:
            v = f.vars.get(m[1]) or f.unit.globals.get(m[1])
            if v is not None and v.array and not v.param:
                return ("an array", line, f.name)
            return self.of(f, m[1], pos) if v is not None or f.cls else None
        m = re.match(r"^(\w+)(?:\[[^\]]*\]|(?:\.|->)(?:back|front|top|at)\([^()]*\))$", cut)
        if m:
            found = self.boxes.get((id(f), m[1])) or self.given.get((id(f), m[1]))
            return sorted(found, key=str)[0] if found and len({k for k, *_ in found}) == 1 else None
        m = re.match(r"^([\w:]+)\(", cut)
        g = self.project.look(m[1], f.unit) if m else None
        found = self.back.get(id(g)) if g is not None else None
        return sorted(found, key=str)[0] if found and len({k for k, *_ in found}) == 1 else None

    # ---------- reading
    def _put(self, box, key, value):
        if value is not None and len(box.setdefault(key, set())) < 6:
            box[key].add(value)

    def _read(self, f):
        p, rows = self.project, {}
        self.rows.setdefault(id(f), {})

        def row(name, pos, got):
            rows.setdefault(name, []).append((pos, *(got or ("", 0, ""))))
            self.rows[id(f)][name] = sorted(set(rows[name]))
        events = [(at, "=", name, right) for name, at, right in f.assignments()] + [(c.pos, "call", c, None) for c in f.calls]
        t = f.t
        for i, x in enumerate(t):
            if x.text == "delete" and x.kind == "id":
                j = i + 3 if t[i + 1].text == "[" else i + 1
                if t[j].kind == "id" and t[j + 1].text == ";":
                    events.append((i, "gone", t[j].text, None))
        for v in f.every:
            if v.pos >= 0 and v.init and v.how in ("(", "{") and v.ptr:
                events.append((v.pos, "=", v.name, v.init))
        for n, q, line in f.inits:
            if q and f.cls:
                got = self.kind(f, q, 0)
                if got:
                    self._put(self.fields, self._field(f, n), got)
        for pos, what, a, b in sorted(events, key=lambda e: e[0]):
            if what == "=":
                got = self.kind(f, b, pos)
                if a not in f.vars and f.cls:
                    k = self._field(f, a)
                    if k[0] and text(b) not in ("nullptr", "NULL", "0"):
                        self._put(self.fields, k, got)
                row(a, pos, got)
            elif what == "gone":
                row(a, pos, ("deleted", t[pos].line, f.name))
            else:
                self._call(f, a, row)
        for v in f.every:           # Type x(pointer) runs a constructor
            k = p.classes.get(re.sub(r"<.*", "", v.base).rsplit("::", 1)[-1]) if v.init and v.how in ("(", "{") and not v.ptr else None
            for g in p.bodies(k, k.short) if k is not None else ():
                self._into(f, split(v.init), g, v.pos, None)
        for i, x in enumerate(t):
            if x.text == "return" and x.kind == "id" and "*" in f.ret:
                got = self.kind(f, t[i + 1:f.statement(i)[1]], i)
                if got and got[0] != "deleted":
                    self._put(self.back, id(f), got)

    def _call(self, f, c, row):
        if c.name == "free" and c.args and len(c.args[0]) == 1:
            row(c.args[0][0].text, c.pos, ("deleted", c.line, f.name))
            return
        if c.member in PUT and c.args and re.fullmatch(r"\w+", c.obj):
            self._put(self.boxes, (id(f), c.obj), self.kind(f, c.args[-1], c.pos))
        for g in self.project.reach(f, c):
            if g is not f:
                self._into(f, c.args, g, c.pos, row)

    def _into(self, f, args, g, pos, row):
        for a, q in zip(args, g.params):
            if len(a) == 1 and a[0].kind == "id" and (id(f), a[0].text) in self.boxes:
                for got in list(self.boxes[(id(f), a[0].text)]):
                    self._put(self.given, (id(g), q.name), got)
                continue
            got = self.kind(f, a, pos)
            if got and q.ptr:
                self._put(self.given, (id(g), q.name), got)
            if q.ref == "&" and q.ptr and row is not None and len(a) == 1 and a[0].kind == "id":
                last = self.of(g, q.name, len(g.t) + 1) if any(r for r in self.rows.get(id(g), {}).get(q.name, ())) else None
                if last:
                    row(a[0].text, pos, last)
