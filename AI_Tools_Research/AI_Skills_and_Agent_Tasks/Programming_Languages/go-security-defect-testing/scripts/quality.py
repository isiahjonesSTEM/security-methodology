"""Checks of quality, of old Go, and of switched-off checks in the source."""
import hashlib
import re

from golook import (after, below, calls, ends_way, inside, is_example, is_generated, is_nil, is_test, nodes, plain, started, statement, text, uses)
from gomodel import Func, show
from goapi import PLANTWORD, SAFETYWORD, SECRETWORD
from gotypes import Project

HIDDEN = re.compile("[\u202a-\u202e\u2066-\u2069\u200b\u200e\u200f\u2060\ufeff]")
# behavior that changed: what is used -> (Go version of the change, what to say)
CHANGED = {"math/rand.Seed": (20, "since Go 1.20 random numbers are seeded by themselves, and since 1.24 Seed does nothing")}


def run(r, u, p):
    if is_test(u.path):
        tests(r, u)
        return
    if is_generated(u):
        return
    for f in u.funcs:
        if f.body is None:
            continue
        size(r, u, f)
        dead(r, u, f)
        unfinished(r, u, f)
        old(r, u, f, p)
        numbers(r, u, f)
    notes(r, u)
    imports(r, u, p)
    systems(r, u)
    if len(u.lines) > 3000:
        r.hit("GO-QLT-02", 1, None, f"{len(u.lines)} lines")
    same(r, u, p)


# ---- size

def ways(f):
    n = 1
    for x in below(f.body, False):
        if x.k in ("If", "For", "Range"):
            n += 1
        elif x.k in ("Case", "Comm") and (x.k == "Comm" or x.values is not None):
            n += 1
        elif x.k == "Binary" and x.op in ("&&", "||"):
            n += 1
    return n


def size(r, u, f):
    n = ways(f)
    lines = f.end - f.line + 1
    flat = all(s.k == "Switch" for s in f.body.body if s.k not in ("Return", "Assign", "DeclS", "ExprS")) and any(s.k == "Switch" for s in f.body.body)
    if n > 30 and not flat:
        r.hit("GO-QLT-01", f.line, f, f"{n} ways")
    if lines > 200 and not flat:
        r.hit("GO-QLT-02", f.line, f, f"{lines} lines")
    if len(f.params) > 8:
        r.hit("GO-QLT-08", f.line, f, f"{len(f.params)} parameters")


# ---- code that never runs, values that nobody uses

def dead(r, u, f):
    for b in nodes(f, "Block", "Case", "Comm"):
        body = b.body if b.k == "Block" else b.body.body
        for i, s in enumerate(body[:-1]):
            if ends_way(type(s)("Block", s.line, body=[s])) and body[i + 1].k != "Labeled" and not (body[i + 1].k in ("Return", "Branch") and s.k == "ExprS"):
                r.hit("GO-QLT-03", body[i + 1].line, f, f"line {s.line} has left already")
                break
    for s in nodes(f, "If"):
        if s.cond.c is False or s.cond.c is True and s.els is not None:
            if plain(s.cond).k == "Name" and plain(s.cond).name in ("true", "false"):
                r.hit("GO-QLT-03", s.line, f, f"if {show(s.cond)}")
        if not s.then.body and s.els is None and s.init is None and not commented(u, s.line, s.then.end) and "err" not in show(s.cond):
            r.hit("GO-QLT-06", s.line, f, show(s.cond)[:60])
    for s in nodes(f, "For", "Range"):
        if not s.body.body and s.k == "For" and s.cond is not None and not commented(u, s.line, s.body.end) and not any(n.k in ("Call", "Recv") for n in below(s.cond)) and s.post is None:
            r.hit("GO-QLT-06", s.line, f, show(s.cond)[:60])
    for s in nodes(f, "Assign"):
        if s.op != "=" or len(s.lhs) != 1:
            continue
        x = plain(s.lhs[0])
        if x.k != "Name" or x.var is None or x.var.kind != "local" or x.var.func is not f or x.var.taken or x.var.inner or inside(s, "For", "Range") is not None or str(x.t) == "error":
            continue
        rest = after(s)
        up = getattr(s, "up", None)
        if up is not f.body:
            continue
        nxt = next((t for t in rest if uses(t, x.var)), None)
        if nxt is None or nxt.k == "Assign" and nxt.op == "=" and any(plain(y).k == "Name" and plain(y).var is x.var for y in nxt.lhs) and not any(uses(y, x.var) for y in nxt.rhs):
            if plain(s.rhs[0]).c is None and not is_nil(s.rhs[0]) and not any(n.k == "Branch" and n.how == "goto" for n in nodes(f, "Branch")):
                r.hit("GO-QLT-04", s.line, f, x.name)


def commented(u, a, b):
    return any(a <= n <= b for n, _ in u.comments)


def unfinished(r, u, f):
    for c in calls(f, "panic"):
        v = c.args[0].c if c.args else None
        if isinstance(v, str) and re.search(r"(?i)not (yet )?(implemented|supported yet)|\btodo\b|unimplemented|implement me", v):
            r.hit("GO-QLT-09", c.line, f, v[:60])
    if len(f.body.body) == 1 and f.body.body[0].k == "Return" and f.body.body[0].values and all(is_nil(v) or v.c in (False, 0, "") for v in f.body.body[0].values):
        near = " ".join(c for n, c in u.comments if f.line - 2 <= n <= f.end)
        if re.search(r"(?i)\btodo\b|not (yet )?implemented|\bstub\b|\bfixme\b", near):
            r.hit("GO-QLT-09", f.line, f, "only returns an empty value")


NOTE = re.compile(r"(?i)\b(todo|fixme|hack|xxx)\b")
WEIGHTY = re.compile(r"(?i)secur|unsafe|insecure|auth|passw|secret|token|encrypt|tls|cert|valid|sanit|escap|inject|permission|race|deadlock|lock|leak|overflow|panic|crash|corrupt|data loss|lose|lost|safety|interlock|timeout|alarm|bounds")


def notes(r, u):
    for n, c in u.comments:
        m = NOTE.search(c)
        if m and re.match(r"(//|/\*)?\W*(todo|fixme|hack|xxx)\b", c, re.I) and WEIGHTY.search(c[m.end():]):
            r.hit("GO-QLT-07", n, None, " ".join(c.split())[:100])
        if re.match(r"//\s*nolint\s*$|//nolint:all\s*$|//\s*#nosec\s*$", c) or re.match(r"//\s*nolint:\S+\s*$", c) and re.search(r"gosec|staticcheck|errcheck|govet", c) or re.match(r"//\s*#nosec\s+G\d+(\s+G\d+)*\s*$", c):
            r.hit("GO-BLD-05", n, None, c[:60], once="BLD-05")
        m = re.match(r"//go:debug\s+(\w+)=(\S+)", c)
        if m:
            r.hit("GO-OLD-03", n, None, f"{m[1]}={m[2]}")
    for i, row in enumerate(u.lines, 1):
        if HIDDEN.search(row) and not (i == 1 and row.startswith("\ufeff")):
            r.hit("GO-QLT-12", i, None, "U+" + f"{ord(HIDDEN.search(row)[0]):04X}")


def numbers(r, u, f):
    """A bare number is a limit, time or address of the plant."""
    if not (PLANTWORD.search(u.package) or getattr(u, "plant", False)):
        return
    for b in nodes(f, "Binary"):
        if b.op in ("<", ">", "<=", ">="):
            for x, y in ((b.l, b.r), (b.r, b.l)):
                y = plain(y)
                if y.k == "Lit" and isinstance(y.c, (int, float)) and not isinstance(y.c, bool) and y.c not in (0, 1, 2, 8, 16, 32, 64, 100, 127, 128, 255, 256, 1000, 1024, 65535, 65536) and re.search(r"(?i)(pressure|temp(erature)?|level|speed|flow|voltage|current|rpm|torque|position|setpoint)$", show(plain(x)).split(".")[-1]):
                    r.hit("GO-QLT-11", b.line, f, show(b))


# ---- old Go

def old(r, u, f, p):
    lib = p.lib
    for n in nodes(f, "Call", "Sel"):
        name = n.callee if n.k == "Call" else f"{n.path}.{n.name}" if n.path else ""
        if not name or name in ("conversion",):
            continue
        if name in lib_old(lib) and not name.startswith("io/ioutil."):
            if n.k == "Call" or not (n.up is not None and n.up.k == "Call" and plain(n.up.fn) is n):
                r.hit("GO-OLD-02", n.line, f, name + (": " + lib_old(lib)[name] if lib_old(lib)[name] else ""), once=("OLD-02", name))
        at = lib_new(lib).get(name)
        if at and u.go is not None and at > u.go and not u.build and u.go >= 5:
            r.hit("GO-OLD-04", n.line, f, f"{name} came with Go 1.{at}, and go.mod says 1.{u.go}", once=("OLD-04", name))
        if name == "math/rand.Seed":
            r.hit("GO-OLD-05", n.line, f, CHANGED[name][1], once="rand.Seed")
    if u.go is not None and u.go < 22:
        for g in f.inner:
            if started(g) and inside(g.node, "For", "Range") is not None and False:
                pass


def lib_old(lib):
    got = getattr(lib, "old_names", None)
    if got is None:
        read_marks(lib)
        got = lib.old_names
    return got


def lib_new(lib):
    if getattr(lib, "new_names", None) is None:
        read_marks(lib)
    return lib.new_names


def read_marks(lib):
    """Deprecated names and the version that brought each name, from std.txt."""
    import os
    old_names, new, pkg = {}, {}, ""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "std.txt"), encoding="utf-8") as fh:
        for row in fh:
            row = row.rstrip("\n")
            if row.startswith("= "):
                pkg = row[2:].split(" ~")[0].strip()
                continue
            if row.startswith("- "):
                name, _, why = row[2:].partition(" ")
                old_names[f"{pkg}.{name}"] = why
                continue
            m = re.search(r"~(\d+)$", row)
            f = re.match(r"type (\w+) (?:struct|interface), (\w+)", row)
            q = re.match(r"(?:func|var|const|type) (?:\((\w[\w*\[\]]*)\) )?(\w+)", row)
            w = re.match(r"method \(?\*?(\w+)[^)]*\)? (\w+)", row)
            key = f"{pkg}.{f[1]}.{f[2]}" if f else f"{pkg}.{w[1]}.{w[2]}" if w else f"{pkg}.{q[1] + '.' if q[1] else ''}{q[2]}" if q else None
            if key:                                     # a name that was written again later is as old as its first line
                n = int(m[1]) if m else 0
                new[key] = min(n, new.get(key, 99))
    lib.old_names, lib.new_names = old_names, {k: v for k, v in new.items() if v}


GONE = {"golang.org/x/net/context": "context", "github.com/satori/go.uuid": "github.com/google/uuid", "github.com/dgrijalva/jwt-go": "github.com/golang-jwt/jwt/v5", "io/ioutil": "io and os"}


def imports(r, u, p):
    rows = u.imports.items() if isinstance(u.imports, dict) else [(None, m) for m in u.imports]
    for _, m in rows:
        if m == "golang.org/x/net/context":
            r.hit("GO-OLD-06", line_of(u, m), None, "golang.org/x/net/context is now context")
        elif m == "io/ioutil":
            r.hit("GO-OLD-02", line_of(u, m), None, "io/ioutil: its functions are in io and os since Go 1.16", once=("OLD-02", "io/ioutil"))
    if "+build" in u.build and "go:build" not in u.build:
        n = next((n for n, c in u.comments if re.match(r"//\s*\+build", c)), 1)
        r.hit("GO-OLD-06", n, None, "only // +build; current Go wants //go:build")
    del p


def line_of(u, m):
    return next((i for i, row in enumerate(u.lines, 1) if f'"{m}"' in row), 1)


SYSTEMS = r"(windows|linux|darwin|freebsd|netbsd|openbsd|android|ios|plan9|solaris|js|wasip1)"


def systems(r, u):
    """A file for one system, whose functions the other systems do not have."""
    m = re.search(r"_" + SYSTEMS + r"(_\w+)?\.go$", u.path) or re.search(r"//go:build " + SYSTEMS + r"\s*$", u.build)
    if not m or is_example(u.path) or u.package == "main" and False:
        return
    others = [q for q in u.pkg.units if q is not u and not is_test(q.path) and not re.search(r"_" + SYSTEMS + r"(_\w+)?\.go$", q.path) and not q.build]
    names = {f.name for f in u.funcs if f.node.k == "FuncDecl" and f.recv is None and f.name not in ("init", "main")}
    twins = [q for q in u.pkg.units if q is not u and not is_test(q.path) and q not in others and names & {f.name for f in q.funcs}]
    if not others or not names or twins:
        return
    for q in others:
        for f in q.funcs:
            if f.body is None:
                continue
            for c in nodes(f, "Call"):
                if isinstance(c.to, Func) and c.to.unit is u and c.to.name in names:
                    r.hit("GO-BLD-07", c.to.line, c.to, f"{q.path.split('/')[-1]}:{c.line} needs it on every system, and there is only one for {m[1]}")
                    return


# ---- the same code twice

def same(r, u, p):
    table = p.cache.get("twins")
    if table is None:
        table = p.cache["twins"] = {}
        for q in p.units:
            if is_test(q.path) or is_generated(q) or is_example(q.path):
                continue
            for f in q.funcs:
                if f.body is None or f.outer is not None or f.end - f.line < 25:
                    continue
                body = [re.sub(r"\s+", " ", x.split("//")[0]).strip() for x in q.lines[f.line:f.end - 1]]
                body = [x for x in body if x]
                if len(body) < 22:
                    continue
                table.setdefault(hashlib.sha256("\n".join(body).encode()).hexdigest(), []).append(f)
    for got in table.values():
        if len(got) > 1:
            mine = [f for f in got if f.unit is u and f is not got[0]]
            for f in mine:
                r.hit("GO-QLT-05", f.line, f, f"the same as {got[0].scope} in {got[0].unit.path}:{got[0].line}")


def tests(r, u):
    for f in u.funcs:
        if f.body is None or f.outer is not None or not re.match(r"Test[A-Z_]", f.name):
            continue
        first = f.body.body[0] if f.body.body else None
        c = plain(first.x) if first is not None and first.k == "ExprS" else None
        if first is None:
            r.hit("GO-QLT-10", f.line, f, "the test is empty")
        elif c is not None and c.k == "Call" and c.fn.k == "Sel" and c.fn.name in ("Skip", "Skipf", "SkipNow"):
            r.hit("GO-QLT-10", first.line, f, show(c)[:80])


__all__ = ["run", "Project", "SAFETYWORD", "SECRETWORD", "statement", "text"]
