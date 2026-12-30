"""Checks of Tcl and Expect."""
import re

from look import ARGS, FILE, HAND, NET, later, looks_secret, outer, scope, secret_name, ups

OPEN_DIRS = re.compile(r"^(/tmp|/var/tmp|/dev/shm|\.)(/|$)")


def text(w):
    return w.raw


def fixed(w):
    return w.value


def shape(w):
    return "".join(p.text if p.k == "lit" else "\0" for p in w.parts) if w.parts else (w.value or "")


def dyn(w):
    return any(p.k in ("var", "cmd") for p in w.parts)


class Ctx:
    def __init__(self, r, u):
        self.r, self.u, self.calls, self.src = r, u, u.calls, u.source
        self.name, self.nodes = {}, {}
        for c in self.calls:
            self.name.setdefault(c.name if c.name else "", []).append(c)
        for n in u.body.walk():
            self.nodes.setdefault(n.k, []).append(n)
        self.sets = {}
        for c in self.of("set"):
            if len(c.args) == 2 and c.args[0].value:
                self.sets.setdefault(c.args[0].value.lstrip(":"), []).append(c)
        self.expect = u.dialect == "expect"
        self.whole = u.facts.get("origin") in (None, "file")

    def of(self, *names):
        for x in names:
            yield from self.name.get(x, ())

    def hit(self, rule, n, note="", names=(), once=None):
        line = n if isinstance(n, int) else n.line
        self.r.hit("SH-" + rule, line, scope(self.u, n) if not isinstance(n, int) else None, note, names, once=once)

    def source_of(self, w, deep=0):
        """Where the values in a word come from."""
        out = set()
        for p in w.parts if w is not None else ():
            if p.k == "var":
                name = p.name.lstrip(":")
                if name in ("argv", "argv0", "argc"):
                    out.add(ARGS)
                if name in ("expect_out",):
                    out.add(NET)
                if deep < 4:
                    for c in self.sets.get(name, ()):
                        if not any(up is c.node for up in ups(p)):
                            out |= self.source_of(c.args[1], deep + 1)
                    for c in list(self.of("gets")) + list(self.of("lassign", "foreach", "regexp", "scan")):
                        if any(a.value == name for a in c.args):
                            if c.name == "gets":
                                out.add(HAND if c.args[0].value == "stdin" else FILE)
                            else:
                                for a in c.args:
                                    if a.value != name:
                                        out |= self.source_of(a, deep + 1)
            elif p.k == "cmd":
                for s in p.body.stmts:
                    n = s.name
                    if n in ("gets", "read"):
                        out.add(HAND if len(s.words) > 1 and s.words[1].value == "stdin" else FILE)
                    elif n in ("lindex", "string", "join", "split", "format", "regsub", "concat", "lrange", "list", "subst", "file"):
                        for a in s.words[1:]:
                            out |= self.source_of(a, deep + 1)
        return out


def run(r, u, p):
    if u.lang != "tcl":
        return
    x = Ctx(r, u)
    if x.whole:
        for why in u.problems[:1]:
            m = re.match(r"line (\d+): (.*)", why)
            if m:
                x.hit("ERR-21", int(m[1]), m[2])
    # the test suites of Tcl programs run their own command language
    for part in (code, values, dialog, files):
        part(x)


def code(x):
    for c in x.calls:
        n, a = c.name, c.args
        if n in ("eval", "uplevel", "subst", "after") and a:
            body = a[1:] if n == "uplevel" and len(a) > 1 and re.fullmatch(r"#?\d+", a[0].value or "") else a
            if n == "after":
                body = a[1:] if len(a) > 1 and not (a[0].value or "").startswith("cancel") else []
            if n == "subst" and any((w.value or "").startswith("-nocommands") for w in a):
                continue
            if body and all(not w.brace for w in body) and any(dyn(w) for w in body):
                if n in ("eval", "uplevel") and (body[0].value in ("exec", "list", "spawn") or (body[0].value or "").isidentifier() and len(body) > 1) and all(len(w.parts) == 1 for w in body[1:] if dyn(w)):
                    names = [p.name for w in body for p in w.parts if p.k == "var"]
                    if n == "eval" and body[0].value in ("exec", "spawn") and x.source_of(body[-1]):
                        x.hit("TCL-01", c, f"{n} {' '.join(text(w) for w in body)[:60]}", names, once="TCL-01")
                    elif n == "eval":
                        x.hit("TCL-01", c, f"{n} {' '.join(text(w) for w in body)[:60]}", names, once="TCL-01")
                    continue
                if any(p.k == "cmd" and p.body.stmts and p.body.stmts[0].name in ("list", "linsert", "concat", "namespace", "lreplace", "lrange") for w in body for p in w.parts) and all(not (w.q and len(w.parts) > 1) for w in body):
                    continue
                if n in ("subst",) and not x.source_of(body[-1]) or n == "after" and len(body) > 1 and not any(x.source_of(w) for w in body):
                    continue
                x.hit("TCL-01", c, f"{n} {' '.join(text(w) for w in body)[:60]}", once=f"TCL-01{n}")
        if n in ("expr", "if", "while", "for") and a:
            w = a if n == "expr" else [a[1]] if n == "for" and len(a) > 1 else [a[0]]
            if any(not z.brace and dyn(z) for z in w) and not re.fullmatch(r"\(\$[\w:]+\)", text(w[0])):
                if n == "expr" and all(z.value is not None or len(z.parts) == 1 and z.parts[0].k == "cmd" for z in w):
                    continue
                kinds = set().union(*[x.source_of(z) for z in w])
                if n in ("if", "while") and len(w[0].parts) == 1 and w[0].parts[0].k in ("cmd", "var"):
                    continue
                x.hit("TCL-02", c, f"{n} {' '.join(text(z) for z in w)[:60]}" + (f"; values from: {', '.join(sorted(kinds))}" if kinds else ""), once=None if kinds else "TCL-02")
        if n in ("exec", "spawn") and a or n == "open" and a and (shape(a[0]).startswith("|")):
            kinds = set().union(*[x.source_of(w) for w in a])
            if kinds and (n == "open" or n == "exec"):
                x.hit("TCL-03", c, f"values from: {', '.join(sorted(kinds))}")
            elif n == "exec" and a[0].value in ("sh", "bash", "cmd", "cmd.exe") and any(dyn(w) and len(w.parts) > 1 for w in a[1:]):
                x.hit("TCL-03", c, "a value stands in the text for a shell", once="TCL-03sh")
        if n in ("source", "load") and a:
            t = shape(a[0]) or ""
            if OPEN_DIRS.match(t) and not t.startswith("./lib") and (t.startswith("/") or t.startswith("./") and x.src.startswith("#!")):
                x.hit("TCL-21", c, text(a[0]))
        if n == "lappend" and a and a[0].value == "auto_path" and any(OPEN_DIRS.match(shape(w)) for w in a[1:]):
            x.hit("TCL-21", c, "auto_path")


def values(x):
    for c in x.of("catch"):
        if len(c.args) == 1 and c.node.up is not None and c.node.up.k == "Block" and c.node.up.up is not None or len(c.args) == 1 and c.node.up is not None and c.node.up.k == "Block":
            up = c.node.up.up
            if up is not None and up.k == "cmd":
                continue
            t = text(c.args[0])
            if re.match(r"\{\s*(close|wait|unset|exec kill|file delete|destroy|namespace delete|rename|package require|after cancel|fconfigure|flush|exp_close|exp_wait|kill)\b", t):
                continue
            x.hit("TCL-04", c, f"catch {t[:50]}", once="TCL-04")
        elif len(c.args) >= 2 and c.args[1].value and c.node.up is not None and c.node.up.k == "Block" and (c.node.up.up is None or c.node.up.up.k != "cmd"):
            v = c.args[1].value
            if not re.search(r"\$" + re.escape(v) + r"\b|\$\{" + re.escape(v) + r"\}", x.src):
                x.hit("TCL-04", c, f"nobody reads {v}", [v], once="TCL-04")
    glob = {}
    for p in x.nodes.get("Proc", ()):
        body = p.body
        if body is None:
            continue
        params = set(re.findall(r"[\w:]+", p.params))
        own, linked, all_ = set(params) | {"args", "errorInfo", "errorCode", "env"}, set(), False
        for n in body.walk():
            if n.k != "Cmd":
                continue
            vals = [w.value for w in n.words[1:]]
            if n.name in ("global", "variable"):
                linked |= {v.split("(")[0].lstrip(":") for v in vals if v}
                if any(v is None for v in vals):
                    all_ = True
            elif n.name in ("upvar", "namespace", "dict", "with"):
                linked |= {v for v in vals if v}
            elif n.name in ("eval", "source", "subst", "uplevel", "lassign", "scan", "regexp", "regsub", "binary", "foreach", "catch", "gets", "incr", "append", "lappend", "set", "array", "read", "vwait", "try", "for", "tailcall", "lmap", "getopts", "unset", "info", "trace", "parray", "expect", "exec", "interact", "my", "classvariable", "instvar"):
                for v in vals:
                    if v:
                        own |= set(re.findall(r"[A-Za-z_]\w*", v)) if n.name in ("foreach", "lmap") and v is vals[0] or n.name not in ("foreach", "lmap") and len(v) < 40 else set()
        if all_:
            continue
        for q in body.walk():
            if q.k == "var" and re.fullmatch(r"[A-Za-z]\w*", q.name) and q.name not in own | linked and q.name in x.sets and any(c.home is None for c in x.sets[q.name]) and not any(up.k == "Proc" and up is not p for up in ups(q)) and q.name not in ("timeout", "spawn_id", "expect_out", "argv", "argc", "argv0", "tcl_platform", "user_spawn_id"):
                x.hit("TCL-15", q, f"${q.name} is set outside of {p.fname}", [q.name], once="TCL-15" + q.name)
    for c in x.calls:
        n, a = c.name, c.args
        if n in ("if", "while", "expr") and a:
            t = " ".join(text(w) for w in a) if n == "expr" else text(a[0])
            m = re.search(r"\$\w+(\([^)]*\))?\s*(==|!=)\s*\"([^\"]*)\"|\"([^\"]*)\"\s*(==|!=)\s*\$\w+", t)
            if m:
                word = m[3] if m[3] is not None else m[4]
                if word == "" or not re.fullmatch(r"-?[\d.]+", word):
                    if word is not None and (word != "" and x.source_of(getattr(a[0], "calc", None) or a[0]) or False):
                        x.hit("TCL-16", c, m[0], once="TCL-16")
        if n == "switch" and a:
            v = [w for w in a if not ((w.value or "").startswith("-") and w is not a[-1])]
            if "--" not in [w.value for w in a] and v and dyn(v[0]) and len(v[0].parts) == 1 and x.source_of(v[0]):
                x.hit("TCL-18", c, f"{text(v[0])} comes from: {', '.join(sorted(x.source_of(v[0])))}")
        if n in ("expr", "set", "incr", "format") and re.search(r"(?<![\w.#$(-])0\d+(?![\w.:])", " ".join(text(w) for w in a)) and n == "expr":
            x.hit("TCL-20", c, "a number that begins with 0", once="TCL-20")
        if n in ("open", "file", "source", "cd", "glob") and any((shape(w) or "").startswith("~") for w in a):
            x.hit("TCL-20", c, "~ in a path means nothing in Tcl 9", once="TCL-20t")


def dialog(x):
    if not x.expect:
        return
    calls = x.calls
    default = [c for c in x.of("expect_before", "expect_after")]
    covers = any(re.search(r"\btimeout\b", text(w)) for c in default for w in c.args) and any(re.search(r"\beof\b", text(w)) for c in default for w in c.args)
    plain = []
    for c in x.of("expect"):
        t = " ".join(text(w) for w in c.args)
        if not c.args or c.args[0].value == "eof" and len(c.args) == 1:
            continue
        if not covers and not re.search(r"\btimeout\b|\bdefault\b", t):
            plain.append(c)
        for w, body in getattr(c.node, "pairs", ()):
            v = w.value
            flags = getattr(w, "flags", [])
            if v is None:
                continue
            if v in ("*", "") and "-re" not in flags and not (len(getattr(c.node, "pairs", ())) == 1 and body is None and False):
                x.hit("TCL-11", c, "* fits at once, also when nothing has come", once="TCL-11*")
            elif re.fullmatch(r"[#$>%:]\s?", v) and "-re" not in flags:
                x.hit("TCL-11", c, f"\"{v}\" also stands in many other texts", once="TCL-11" + v)
            if re.search(r"(?i)yes/no|authenticity|fingerprint", v) and body is not None and any(s.name in ("send", "exp_send") and any(re.match(r"\"?yes", text(z).strip("\"{")) for z in s.words[1:]) for s in body.walk() if s.k == "Cmd"):
                x.hit("TCL-10", c, f"\"{v[:40]}\" gets yes")
        if len(getattr(c.node, "pairs", ())) <= 1:
            v = c.args[-1].value or ""
            if re.search(r"(?i)yes/no|authenticity", v):
                nxt = next(iter(later(c.node)), None)
                if nxt is not None and nxt.k == "Cmd" and nxt.name in ("send", "exp_send") and re.match(r"\"?yes", text(nxt.words[-1]).strip("\"{")):
                    x.hit("TCL-10", c, f"\"{v[:40]}\" gets yes")
    if plain and x.whole:
        x.hit("TCL-05", plain[0], f"{len(plain)} of {len(list(x.of('expect')))} expect commands have no branch for timeout", once="TCL-05")
    for c in x.of("set"):
        if len(c.args) == 2 and c.args[0].value == "timeout" and c.args[1].value == "-1":
            x.hit("TCL-06", c, "set timeout -1", once="TCL-06")
    quiet = [c.line for c in x.of("log_user") if c.args and c.args[0].value == "0"]
    loud = [c for c in calls if c.name == "log_file" and c.args or c.name in ("exp_internal",) and c.args and c.args[-1].value == "1" or c.name == "log_user" and c.args and c.args[0].value == "1"]
    for c in x.of("send", "exp_send", "send_user"):
        if c.name == "send_user" or not c.args:
            continue
        w = c.args[-1]
        t = shape(w) if w.parts else (w.value or "")
        prev = next(iter(back(c)), None)
        asked = prev is not None and prev.k == "Cmd" and prev.name == "expect" and re.search(r"(?i)assword|asscode|passphrase|enable secret", " ".join(text(z) for z in prev.words[1:]))
        within = next((pat for up in ups(c.node) if up.k == "Cmd" and up.name == "expect" for pat, body in getattr(up, "pairs", ()) if body is not None and any(z is c.node for z in body.walk())), None)
        asked = asked or within is not None and re.search(r"(?i)assword|passphrase", text(within))
        var = next((p.name for p in w.parts if p.k == "var"), "")
        if asked and w.parts and all(p.k == "lit" for p in w.parts) and looks_secret(re.sub(r"[\r\n]|\\[rn]", "", t)):
            x.hit("TCL-07", c, "the answer to a question for a password")
        if (asked or secret_name(var)) and loud and loud[0].line < c.line and not any(loud[0].line < q <= c.line for q in quiet):
            x.hit("TCL-08", c, f"line {loud[0].line} writes down what is sent", once="TCL-08")
        kinds = x.source_of(w)
        if kinds & {ARGS, HAND, FILE} and not asked and not secret_name(var) and var and not re.search(r"(?i)regsub|string\s+(map|is)|regexp[^\n]*\$" + re.escape(var), x.src):
            x.hit("TCL-19", c, f"${var} comes from: {', '.join(sorted(kinds))}", [var], once="TCL-19" + var)
    for name, rows in x.sets.items():
        for c in rows:
            if secret_name(name) and c.args[1].value and looks_secret(c.args[1].value):
                x.hit("TCL-07", c, name, [name])
    for c in x.of("spawn"):
        prog = (c.args[0].value or "") if c.args else ""
        if prog.startswith("-") and len(c.args) > 1:
            prog = c.args[1].value or ""
        prog = prog.rsplit("/", 1)[-1]
        if prog in ("telnet", "ftp", "rsh", "rlogin"):
            x.hit("TCL-09", c, f"spawn {prog}")
        if re.search(r"StrictHostKeyChecking[= ]no|UserKnownHostsFile=/dev/null", " ".join(text(w) for w in c.args)):
            x.hit("NET-04", c, "spawn ssh")
    sends = [c for c in calls if c.name in ("send", "exp_send") and c.node.up is not None and c.node.up.k == "Block"]
    for c in sends:
        rows = c.node.up.stmts
        k = next((i for i, s in enumerate(rows) if s is c.node), 0)
        run_ = 1
        while k + run_ < len(rows) and rows[k + run_].k == "Cmd" and rows[k + run_].name in ("send", "exp_send"):
            run_ += 1
        if run_ >= 2 and (k == 0 or not (rows[k - 1].k == "Cmd" and rows[k - 1].name in ("send", "exp_send"))) and all(re.search(r"\\[rn]|\r|\n", text(s.words[-1])) for s in rows[k:k + 2]):
            x.hit("TCL-13", rows[k + 1], f"{run_} send in a row", once="TCL-13")
    change = next((c for c in x.of("send", "exp_send") if c.args and re.search(r"(?i)\b(write erase|erase (startup|nvram)|reload|configure replace|delete (flash|/force)|format flash|factory|load (factory|override)|reset saved|request system zeroize|copy tftp\S* (run|start))", text(c.args[-1]))), None)
    if change is not None and not any(re.search(r"(?i)\b(show (run|start|conf)|copy (run|start)\S* (tftp|scp|ftp|flash|usb)|backup|save config)", text(c.args[-1])) for c in x.of("send", "exp_send") if c.args and c.line < change.line):
        x.hit("TCL-14", change, text(change.args[-1])[:60])


def back(c):
    from look import earlier
    return earlier(c.node)


def files(x):
    for c in x.of("open"):
        if c.args and (shape(c.args[0]) or "").startswith("|"):
            continue
        up = c.node.up
        while up is not None and up.k in ("Block", "cmd", "Word"):
            up = up.up
        if up is None or up.k != "Cmd" or up.name != "set" or len(up.words) < 3 or not up.words[1].value:
            continue
        name = up.words[1].value
        if not re.search(r"\b(close|::close|chan close)\s+\$\{?" + re.escape(name) + r"\b", x.src) and not re.search(r"(return|dict set|set \w+\(\S*\))\s+[^\n]*\$" + re.escape(name) + r"\b", x.src) and not re.search(r"\bglobal\b[^\n]*\b" + re.escape(name) + r"\b", x.src):
            x.hit("TCL-17", c, f"${name} is never closed", [name])
