"""Reads scripts of Unix shells without running them: sh, dash, ash of BusyBox, Bash, ksh, mksh and Zsh.

parse(path, source, dialect) gives a Unit with a tree of commands. Python standard library only.
"""
import re

RESERVED = {"if", "then", "else", "elif", "fi", "do", "done", "case", "esac", "while", "until", "for", "in", "function", "select", "{", "}", "!", "[[", "]]", "time", "coproc"}
CLOSERS = {"then", "else", "elif", "fi", "do", "done", "esac", "}"}
DECLARE = {"declare", "typeset", "local", "export", "readonly", "integer"}
BLANK = " \t"
META = " \t\n;&|<>()"


class Bad(Exception):
    """This is not where the grammar expected to be."""


class N:
    """One node of the tree: k is its kind, the rest depends on the kind."""
    index = arg = None
    op = flags = ""

    def __init__(self, k, line, **kw):
        self.k, self.line, self.end, self.pos, self.up = k, line, line, 0, None
        self.__dict__.update(kw)

    def __repr__(self):
        return f"<{self.k}:{self.line}>"

    def children(self):
        for name, v in self.__dict__.items():
            if name in ("up", "unit", "home"):
                continue
            stack = [v]
            while stack:
                x = stack.pop()
                if isinstance(x, (N, W, P)):
                    yield x
                elif isinstance(x, (list, tuple)):
                    stack.extend(reversed(x))

    def walk(self):
        stack = [self]
        while stack:
            n = stack.pop()
            yield n
            stack.extend(reversed(list(n.children())))


class P(N):
    """A part of a word: lit, var, cmd, arith, proc, glob or tilde. q says whether it stands in quotes."""


class W(N):
    """A word: text as written, and its parts."""
    @property
    def value(self):
        """The text when nothing in it changes, or None."""
        return "".join(p.text for p in self.parts) if all(p.k == "lit" for p in self.parts) else None

    @property
    def quoted(self):
        return bool(self.parts) and all(p.q for p in self.parts)

    def pat(self):
        """The text with \\0 for everything that is not fixed."""
        return "".join(p.text if p.k in ("lit", "glob", "tilde") else "\0" for p in self.parts)

    def vars(self):
        return [p for p in self.walk() if p.k == "var"]


class Unit:
    def __init__(self, path, source, dialect):
        self.path, self.source, self.dialect, self.kind = path, source, dialect, "script"
        self.lines = source.split("\n")
        self.problems, self.comments, self.funcs, self.body = [], {}, {}, N("Block", 1, stmts=[])
        self.lang, self.base = "unix", 0


SPECIAL = set("@*#?$!-0123456789_")
NAME = re.compile(r"[A-Za-z_]\w*")
ASSIGN = re.compile(r"([A-Za-z_]\w*)(\[)?")


class Parser:
    def __init__(self, unit, source, line=1, start=0):
        self.u, self.s, self.i, self.n = unit, source, 0, len(source)
        self.line, self.first, self.shift = line, line, start
        self.pending, self.deep = [], 0
        self.bash = True            # forms of Bash are read everywhere; a check says when the shell does not know them
        self.zsh = unit.dialect == "zsh"
        self.braces = 0
        self.marks = [0]
        for m in re.finditer("\n", source):
            self.marks.append(m.end())
        self.at_ = 0

    # position
    def ln(self, i=None):
        import bisect
        return self.first + bisect.bisect_right(self.marks, self.i if i is None else i) - 1

    def c(self, k=0):
        j = self.i + k
        return self.s[j] if j < self.n else ""

    def has(self, text):
        return self.s.startswith(text, self.i)

    def bad(self, text):
        raise Bad(f"line {self.ln()}: {text}")

    # blanks, comments and line ends
    def blanks(self):
        while self.i < self.n:
            c = self.s[self.i]
            if c in BLANK or c == "\r" and self.c(1) in ("\n", ""):
                self.i += 1
            elif c == "\\" and (self.c(1) == "\n" or self.c(1) == "\r" and self.c(2) == "\n"):
                self.i += 2 + (self.c(1) == "\r")
            elif c == "#" and (self.i == 0 or self.s[self.i - 1] in META or self.s[self.i - 1] == "`"):
                j = self.s.find("\n", self.i)
                j = self.n if j < 0 else j
                self.u.comments[self.ln()] = self.s[self.i + 1:j]
                self.i = j
            else:
                break

    def newline(self):
        """Past one line end, and the here-documents that begin after it."""
        self.i += 1
        while self.pending:
            r = self.pending.pop(0)
            self.heredoc(r)

    def heredoc(self, r):
        end, tabs, plain = r.mark, r.op == "<<-", r.plain
        a = self.i
        rows = []
        while True:
            if self.i >= self.n:
                self.u.problems.append(f"line {r.line}: the here-document has no end {end!r}")
                break
            j = self.s.find("\n", self.i)
            j = self.n if j < 0 else j
            row = self.s[self.i:j].rstrip("\r")
            at = self.i
            self.i = min(j + 1, self.n) if j < self.n else self.n
            if (row.lstrip("\t") if tabs else row) == end:
                break
            rows.append(row)
            if self.i >= self.n and j >= self.n:
                self.u.problems.append(f"line {r.line}: the here-document has no end {end!r}")
                break
            at = at
        body = "\n".join(rows)
        r.body = body
        r.first = self.ln(a)
        if plain:
            r.parts = [P("lit", r.first, text=body, q=True)]
        else:
            r.parts = self.inside(body, r.first)
        r.end = self.ln(max(a, self.i - 1))

    def inside(self, text, line):
        """The parts of a text that expands like one in double quotes."""
        p = Parser(self.u, text, line)
        p.bash, p.zsh = self.bash, self.zsh
        out = []
        while p.i < p.n:
            if not p.expand(out, True):
                c = p.s[p.i]
                if c == "\\" and p.c(1) in ("$", "`", "\\", "\n") and p.c(1):
                    p.lit(out, p.c(1) if p.c(1) != "\n" else "", True)
                    p.i += 2
                else:
                    p.lit(out, c, True)
                    p.i += 1
        return out

    def lit(self, parts, text, q):
        if parts and parts[-1].k == "lit" and parts[-1].q == q:
            parts[-1].text += text
        else:
            parts.append(P("lit", self.ln(), text=text, q=q))

    # words
    def word(self, stop=META, pattern=False):
        """One word, or None."""
        start, line, parts = self.i, self.ln(), []
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\":
                if self.c(1) == "\n":
                    self.i += 2
                    continue
                if self.c(1) == "\r" and self.c(2) == "\n":
                    self.i += 3
                    continue
                self.lit(parts, self.c(1), True)
                self.i += 2
                continue
            if c == "'":
                j = self.s.find("'", self.i + 1)
                if j < 0:
                    self.bad("a single quote without its end")
                parts.append(P("lit", self.ln(), text=self.s[self.i + 1:j], q=True, single=True))
                self.i = j + 1
                continue
            if c == '"':
                self.double(parts)
                continue
            if c == "$" and self.c(1) == "'" and self.bash:
                j = self.i + 2
                while j < self.n and self.s[j] != "'":
                    j += 2 if self.s[j] == "\\" else 1
                parts.append(P("lit", self.ln(), text=self.s[self.i + 2:j], q=True, single=True, ansi=True))
                self.i = j + 1
                continue
            if c == "$" and self.c(1) == '"' and self.bash:
                self.i += 1
                continue
            if self.expand(parts, False):
                continue
            if c in "<>" and self.c(1) == "(" and self.bash:
                line2 = self.ln()
                self.i += 2
                body = self.until_paren()
                parts.append(P("proc", line2, text=c, q=False, body=body))
                continue
            if self.bash and c in "?*+@!" and self.c(1) == "(" and (pattern or parts or c != "!") or self.zsh and c == "(" and parts and parts[-1].k in ("glob", "var"):
                j = self.balance(self.i + (c != "("))
                parts.append(P("glob", self.ln(), text=self.s[self.i:j], q=False))
                self.i = j
                continue
            if c in stop:
                break
            if c in "*?" or c == "[" and re.match(r"\[[^\]\s]*\]", self.s[self.i:self.i + 200]):
                parts.append(P("glob", self.ln(), text=c, q=False))
                self.i += 1
                continue
            if c == "~" and not parts:
                parts.append(P("tilde", self.ln(), text="~", q=False))
                self.i += 1
                continue
            if c == "{" and self.bash and self.brace(parts):
                continue
            self.lit(parts, c, False)
            self.i += 1
        if self.i == start:
            return None
        w = W("Word", line, parts=parts, text=self.s[start:self.i])
        w.pos, w.stop = self.shift + start, self.shift + self.i
        w.end = self.ln(self.i - 1)
        return w

    def brace(self, parts):
        m = re.compile(r"\{((?:[^{}\s,;|&<>()'\"`$]|\$\w+|\$\{\w+\})*\.\.(?:[^{}\s,;|&<>()'\"`$]|\$\w+|\$\{\w+\})*)\}").match(self.s, self.i)
        if m:
            parts.append(P("lit", self.ln(), text=m[0], q=False) if "$" not in m[1] else P("range", self.ln(), text=m[0], q=False))
            self.i = m.end()
            return True
        return False

    def balance(self, i):
        """Behind the bracket that closes the one at i."""
        deep = 0
        while i < self.n:
            c = self.s[i]
            if c == "\\":
                i += 2
                continue
            if c in "'\"":
                j = i + 1
                while j < self.n and self.s[j] != c:
                    j += 2 if self.s[j] == "\\" and c == '"' else 1
                i = j + 1
                continue
            deep += (c == "(") - (c == ")")
            i += 1
            if not deep:
                return i
        self.bad("a bracket without its end")

    def double(self, parts):
        line = self.ln()
        self.i += 1
        empty = True
        while True:
            if self.i >= self.n:
                raise Bad(f"line {line}: a double quote without its end")
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                break
            if c == "\\" and self.c(1) in ('"', "$", "`", "\\", "\n"):
                self.lit(parts, "" if self.c(1) == "\n" else self.c(1), True)
                self.i += 2
                empty = False
                continue
            if self.expand(parts, True):
                empty = False
                continue
            self.lit(parts, c, True)
            self.i += 1
            empty = False
        if empty:
            parts.append(P("lit", line, text="", q=True))

    def expand(self, parts, q):
        """$x, ${x...}, $(...), $((...)), `...`. Returns whether something was read."""
        c, line = self.c(), self.ln()
        if c == "`":
            j = self.i + 1
            while j < self.n and self.s[j] != "`":
                j += 2 if self.s[j] == "\\" else 1
            if j >= self.n:
                self.bad("a backtick without its end")
            text = re.sub(r"\\([`\\$])", r"\1", self.s[self.i + 1:j])
            parts.append(P("cmd", line, q=q, body=self.sub(text, line), old=True, text=""))
            self.i = j + 1
            return True
        if c != "$":
            return False
        d = self.c(1)
        if d == "(" and self.c(2) == "(":
            j = self.arith_end(self.i + 3)
            if j:
                parts.append(P("arith", line, q=q, text=self.s[self.i + 3:j], names=self.arith_parts(self.s[self.i + 3:j], line)))
                self.i = j + 2
                return True
        if d == "(":
            self.i += 2
            body = self.until_paren()
            parts.append(P("cmd", line, q=q, body=body, old=False, text=""))
            return True
        if d == "[" and self.bash:
            j = self.s.find("]", self.i)
            if j > 0:
                parts.append(P("arith", line, q=q, text=self.s[self.i + 2:j], names=self.arith_parts(self.s[self.i + 2:j], line), old=True))
                self.i = j + 1
                return True
        if d == "{":
            self.param(parts, q, line)
            return True
        m = NAME.match(self.s, self.i + 1)
        if m:
            p = P("var", line, q=q, name=m[0], op="", arg=None, text="$" + m[0])
            p.pos, p.stop = self.shift + self.i, self.shift + m.end()
            self.i = m.end()
            if self.zsh and self.c() == "[":
                j = self.s.find("]", self.i)
                if 0 < j - self.i < 60 and "\n" not in self.s[self.i:j]:
                    p.index = self.s[self.i + 1:j]
                    self.i = j + 1
            parts.append(p)
            return True
        if d and d in SPECIAL:
            p = P("var", line, q=q, name=d, op="", arg=None, text="$" + d)
            p.pos, p.stop = self.shift + self.i, self.shift + self.i + 2
            p.ten = d.isdigit() and d != "0" and self.c(2).isdigit()
            parts.append(p)
            self.i += 2
            return True
        return False

    def arith_end(self, i):
        """Where the )) of $(( stands, or None when it is $( ( ... ) )."""
        deep = 0
        while i < self.n:
            c = self.s[i]
            if c == "\\":
                i += 2
                continue
            if c == "(":
                deep += 1
            elif c == ")":
                if deep == 0:
                    return i if self.s[i + 1:i + 2] == ")" else None
                deep -= 1
            i += 1
        return None

    def arith_parts(self, text, line):
        """Names, expansions and commands in a calculation."""
        out = self.inside(text, line) if "$" in text or "`" in text else []
        plain = re.sub(r"\$\(\(.*?\)\)|\$\{.*?\}|\$\(.*?\)|`.*?`|\$\w+|'[^']*'|\"[^\"]*\"|\b\d+#\w+|\b0[xX][0-9a-fA-F]+", lambda m: " " * len(m[0]), text)
        return out + [P("var", line, q=True, name=m[0], op="", arg=None, text=m[0], bare=True) for m in NAME.finditer(plain)]

    def param(self, parts, q, line):
        start = self.i
        self.i += 2
        flags = ""
        if self.zsh and self.c() == "(":
            j = self.s.find(")", self.i)
            flags, self.i = self.s[self.i + 1:j], j + 1
        pre = ""
        if self.c() == "#" and self.c(1) not in ("}", "") and (self.c(1).isalnum() or self.c(1) in "_@*"):
            pre = "length"
            self.i += 1
        elif self.c() == "!" and self.c(1) != "}":
            pre = "!"
            self.i += 1
        elif self.zsh and self.c() in "=^~+" and self.c(1).isalpha():
            self.i += 1
        m = NAME.match(self.s, self.i) or re.compile(r"\d+|[@*#?$!-]").match(self.s, self.i)
        if not m:
            if self.has("$") or self.zsh or self.c() in " \n|":
                j = self.close_brace(self.i)
                p = P("var", line, q=q, name="", op="", arg=None, text=self.s[start:j], odd=True)
                p.pos, p.stop = self.shift + start, self.shift + j
                parts.append(p)
                self.i = j
                return
            self.bad("a name expected in ${")
        name = m[0]
        self.i = m.end()
        index = None
        if self.c() == "[":
            j, deep = self.i, 0
            while j < self.n:
                deep += (self.s[j] == "[") - (self.s[j] == "]")
                j += 1
                if not deep:
                    break
            index = self.s[self.i + 1:j - 1]
            self.i = j
        op, arg = "", None
        if self.c() != "}":
            m = re.compile(r":[-=?+]|:|[-=?+]|##?|%%?|//?|\^\^?|,,?|@|\*|~~?").match(self.s, self.i)
            if not m:
                if self.zsh:
                    j = self.close_brace(self.i)
                    p = P("var", line, q=q, name=name, op="?", arg=None, text=self.s[start:j], odd=True)
                    parts.append(p)
                    self.i = j
                    return
                self.bad(f"{self.c()!r} is not understood in ${{{name}")
            op = m[0]
            self.i = m.end()
            a = self.i
            j = self.close_brace(self.i)
            inner = self.s[a:j - 1]
            sub = Parser(self.u, inner, self.ln(a), self.shift + a)
            sub.bash, sub.zsh = self.bash, self.zsh
            got = []
            while sub.i < sub.n:
                if sub.c() == '"' and not q or sub.c() == '"':
                    sub.double(got)
                elif sub.c() == "'" and not q:
                    k = sub.s.find("'", sub.i + 1)
                    k = sub.n if k < 0 else k
                    got.append(P("lit", sub.ln(), text=sub.s[sub.i + 1:k], q=True, single=True))
                    sub.i = k + 1
                elif sub.c() == "\\":
                    sub.lit(got, sub.c(1), True)
                    sub.i += 2
                elif not sub.expand(got, q):
                    sub.lit(got, sub.c(), q)
                    sub.i += 1
            arg = W("Word", self.ln(a), parts=got, text=inner)
            self.i = j
        else:
            self.i += 1
        p = P("var", line, q=q, name=name, op=pre + op, arg=arg, text=self.s[start:self.i], index=index, flags=flags)
        p.pos, p.stop = self.shift + start, self.shift + self.i
        parts.append(p)

    def close_brace(self, i):
        """Behind the } that ends ${ ... }."""
        deep, line = 1, self.ln()
        while i < self.n:
            c = self.s[i]
            if c == "\\":
                i += 2
                continue
            if c == "'" and self.s.find("'", i + 1) > 0 and self.s[i - 1] in "/%#=-+:}," and not self.s[i + 1:i + 2] == "}":
                i = self.s.find("'", i + 1) + 1
                continue
            if c == '"':
                j = i + 1
                while j < self.n and self.s[j] != '"':
                    if self.s[j] == "\\":
                        j += 1
                    elif self.s.startswith("$(", j):
                        j = self.balance(j + 1) - 1
                    j += 1
                i = j + 1
                continue
            if c == "$" and self.s[i + 1:i + 2] == "{":
                deep += 1
                i += 2
                continue
            if c == "$" and self.s[i + 1:i + 2] == "(":
                i = self.balance(i + 1)
                continue
            if c == "}":
                deep -= 1
                if not deep:
                    return i + 1
            i += 1
        raise Bad(f"line {line}: ${{ without its end")

    def sub(self, text, line):
        """The commands inside of backticks."""
        p = Parser(self.u, text, line)
        p.bash, p.zsh = self.bash, self.zsh
        b = p.block(())
        if p.i < p.n:
            p.bad(f"{p.c()!r} is not understood here")
        return b

    def until_paren(self):
        """The commands up to the closing bracket, which is read, too."""
        held, self.pending = self.pending, []
        b = self.block((")",))
        self.space()
        if self.c() != ")":
            self.bad("a closing bracket expected")
        self.i += 1
        self.pending = held + self.pending
        return b

    # commands
    def space(self):
        """Blanks, comments and line ends."""
        while True:
            self.blanks()
            if self.c() == "\n":
                self.newline()
                continue
            break

    def peek_word(self):
        m = re.compile(r"[^\s;&|<>()'\"`$\\]+").match(self.s, self.i)
        if not m:
            return ""
        nxt = self.s[m.end():m.end() + 1]
        return m[0] if nxt == "" or nxt in META or nxt == "\r" else ""

    def reserved(self, *words):
        return self.peek_word() in words

    def expect(self, word):
        self.space()
        if not self.reserved(word):
            self.bad(f"{word} expected, {self.s[self.i:self.i + 12].split(chr(10))[0]!r} found")
        self.i += len(word)

    def block(self, stops, top=False):
        self.braces += "}" in stops
        try:
            return self.block_(stops, top)
        finally:
            self.braces -= "}" in stops

    def block_(self, stops, top):
        b = N("Block", self.ln(), stmts=[])
        while True:
            self.space()
            if self.i >= self.n:
                break
            if self.c() in ")" and ")" in stops:
                break
            w = self.peek_word()
            if w in stops:
                break
            if self.c() == ";" and ";;" in stops and self.s[self.i:self.i + 2] in (";;", ";&"):
                break
            at = self.i
            try:
                if w in CLOSERS and not top or w in CLOSERS and w != "}":
                    if not top:
                        break
                    self.bad(f"{w} closes nothing here")
                if self.c() == ";" and (top or self.zsh):
                    self.i += 1
                    continue
                s = self.and_or()
                if s is None:
                    if not top:
                        break
                    self.bad(f"{self.c()!r} is not understood here")
                self.blanks()
                if self.c() == "&" and self.c(1) != "&":
                    self.i += 1
                    if self.zsh and self.c() in "!|":
                        self.i += 1
                    s.bg = True
                elif self.c() == ";" and self.c(1) not in (";", "&", "|"):
                    self.i += 1
                b.stmts.append(s)
            except (Bad, IndexError, RecursionError) as exc:
                if not top:
                    raise
                self.u.problems.append(str(exc) if isinstance(exc, Bad) else f"line {self.ln(at)}: not understood")
                self.pending = []
                j = self.s.find("\n", max(at, self.i if self.i - at < 400 else at))
                b.stmts.append(N("Unread", self.ln(at)))
                self.i = self.n if j < 0 else j + 1
        b.end = self.ln(max(self.i - 1, 0))
        return b

    def and_or(self):
        left = self.pipeline()
        if left is None:
            return None
        while True:
            self.blanks()
            if self.has("&&") or self.has("||"):
                op, line = self.s[self.i:self.i + 2], self.ln()
                self.i += 2
                self.space()
                right = self.pipeline()
                if right is None:
                    self.bad(f"a command expected after {op}")
                left = N("AndOr", left.line, op=op, l=left, r=right, at=line, bg=False)
                left.end, left.pos = right.end, left.l.pos
                continue
            return left

    def pipeline(self):
        line, neg, begin = self.ln(), False, self.i
        while self.reserved("!") or self.reserved("time"):
            w = self.peek_word()
            neg ^= w == "!"
            self.i += len(w)
            self.blanks()
            while w == "time" and self.peek_word() in ("-p", "--"):
                self.i += len(self.peek_word())
                self.blanks()
        first = self.command()
        if first is None:
            return None
        cmds, both = [first], False
        while True:
            self.blanks()
            if self.c() == "|" and self.c(1) != "|":
                both = both or self.c(1) == "&"
                self.i += 2 if self.c(1) == "&" else 1
                self.space()
                nxt = self.command()
                if nxt is None:
                    self.bad("a command expected after |")
                cmds.append(nxt)
                continue
            break
        if len(cmds) == 1 and not neg:
            return first
        p = N("Pipe", line, cmds=cmds, neg=neg, both=both, bg=False)
        p.end, p.pos = cmds[-1].end, self.shift + begin
        return p

    def redirects(self, into):
        """All redirections at this place."""
        while True:
            self.blanks()
            m = re.compile(r"(\d+|\{\w+\})?(<<<|<<-|<<|<>|<&|>&|>>|>\||&>>|&>|<|>)(?!\()").match(self.s, self.i)
            if not m or m[2] in ("&>", "&>>") and not self.bash and False:
                return
            line = self.ln()
            r = N("Redir", line, fd=m[1] or "", op=m[2], to=None, parts=[], body=None)
            r.pos = self.shift + self.i
            self.i = m.end()
            self.blanks()
            w = self.word()
            if w is None:
                self.bad("a file expected after " + m[2])
            r.to = w
            if m[2] in ("<<", "<<-"):
                r.mark = re.sub(r"[\\'\"]", "", w.text)
                r.plain = bool(re.search(r"[\\'\"]", w.text))
                self.pending.append(r)
            r.stop = self.shift + self.i
            into.append(r)

    def command(self):
        self.blanks()
        if self.i >= self.n or self.c() in "\n;&|)" and not self.has("&>"):
            return None
        line, begin = self.ln(), self.i
        w = self.peek_word()
        node = None
        self.deep += 1
        if self.deep > 180:
            self.bad("nested too deep")
        if w == "if":
            node = self.if_()
        elif w in ("while", "until"):
            self.i += len(w)
            cond = self.block(("do",) + (("{",) if self.zsh else ()))
            node = N("While", line, until=w == "until", cond=cond, body=self.do())
        elif w in ("for", "select"):
            node = self.for_(w)
        elif w == "case":
            node = self.case()
        elif w == "{":
            self.i += 1
            b = self.block(("}",))
            self.expect("}")
            node = N("Group", line, body=b)
        elif self.has("((") and self.bash and self.arith_end(self.i + 2):
            j = self.arith_end(self.i + 2)
            text = self.s[self.i + 2:j]
            node = N("Arith", line, text=text, names=self.arith_parts(text, line))
            self.i = j + 2
        elif self.c() == "(":
            self.i += 1
            b = self.until_paren()
            node = N("Subshell", line, body=b)
        elif w == "[[" and self.bash:
            node = self.test()
        elif w == "function":
            self.i += 8
            self.blanks()
            m = re.compile(r"[^\s(){};]+").match(self.s, self.i)
            if not m:
                self.bad("a name expected after function")
            self.i = m.end()
            self.blanks()
            if self.c() == "(":
                self.i += 1
                self.blanks()
                if self.c() == ")":
                    self.i += 1
            node = self.func(m[0], line)
        elif w == "coproc" and self.bash:
            self.i += 6
            self.blanks()
            m = re.compile(r"[A-Za-z_]\w*(?=\s*\{)").match(self.s, self.i)
            if m:
                self.i = m.end()
            node = self.command()
            node.bg = True
        else:
            m = re.compile(r"([^\s(){}$'\"`<>&|;=\\]+)[ \t]*\([ \t]*\)").match(self.s, self.i)
            if m and not m[1].startswith("#"):
                self.i = m.end()
                node = self.func(m[1], line)
        if node is None:
            node = self.simple()
        elif node.k != "Func":
            node.redirs = []
            self.redirects(node.redirs)
        self.deep -= 1
        if node is not None:
            node.end, node.pos = max(node.end, self.ln(max(self.i - 1, begin))), self.shift + begin
            node.stop = self.shift + self.i
            node.bg = getattr(node, "bg", False)
        return node

    def func(self, name, line):
        self.space()
        body = self.command()
        if body is None:
            self.bad(f"the function {name} has no body")
        f = N("Func", line, name=name, body=body)
        return f

    def do(self):
        self.space()
        if self.zsh and self.c() == ";":
            self.i += 1
            self.space()
        if self.zsh and self.c() == "{" or self.c() == "{":
            self.i += 1
            b = self.block(("}",))
            self.expect("}")
            return b
        if self.c() == ";":
            self.i += 1
        if self.zsh and not self.reserved("do"):            # for x (a b) command
            b = N("Block", self.ln(), stmts=[s for s in [self.and_or()] if s is not None])
            b.end = self.ln(max(self.i - 1, 0))
            return b
        self.expect("do")
        b = self.block(("done",))
        self.expect("done")
        return b

    def if_(self):
        line = self.ln()
        self.i += 2
        arms, other = [], None
        cond = self.block(("then",) + (("{",) if self.zsh else ()))
        if self.zsh and self.c() == "{":
            self.i += 1
            body = self.block(("}",))
            self.expect("}")
            arms.append((cond, body))
            while True:
                self.blanks()
                if self.reserved("elif"):
                    self.i += 4
                    cond = self.block(("{",))
                    self.expect("{")
                    body = self.block(("}",))
                    self.expect("}")
                    arms.append((cond, body))
                elif self.reserved("else"):
                    self.i += 4
                    self.expect("{")
                    other = self.block(("}",))
                    self.expect("}")
                    break
                else:
                    break
            return N("If", line, arms=arms, other=other)
        while True:
            self.expect("then")
            body = self.block(("elif", "else", "fi"))
            arms.append((cond, body))
            self.space()
            if self.reserved("elif"):
                self.i += 4
                cond = self.block(("then",))
                continue
            break
        if self.reserved("else"):
            self.i += 4
            other = self.block(("fi",))
        self.expect("fi")
        return N("If", line, arms=arms, other=other)

    def for_(self, what):
        line = self.ln()
        self.i += len(what)
        self.blanks()
        if self.has("((") and what == "for":
            j = self.arith_end(self.i + 2)
            if j is None:
                self.bad("for (( has no end")
            text = self.s[self.i + 2:j]
            self.i = j + 2
            self.blanks()
            if self.c() == ";":
                self.i += 1
            return N("CFor", line, text=text, names=self.arith_parts(text, line), body=self.do())
        m = re.compile(r"[A-Za-z_]\w*").match(self.s, self.i)
        if not m:
            self.bad("a name expected after " + what)
        self.i = m.end()
        self.space()
        words, given = [], False
        if self.zsh and self.c() == "(":
            self.i += 1
            given = True
            while True:
                self.space()
                w = self.word()
                if w is None:
                    break
                words.append(w)
            self.expect_char(")")
        elif self.reserved("in"):
            self.i += 2
            given = True
            while True:
                self.blanks()
                w = self.word()
                if w is None:
                    break
                words.append(w)
        self.blanks()
        if self.c() == ";":
            self.i += 1
        n = N("For", line, var=m[0], words=words, given=given, select=what == "select", body=None)
        n.body = self.do()
        return n

    def expect_char(self, c):
        self.space()
        if self.c() != c:
            self.bad(f"{c} expected")
        self.i += 1

    def case(self):
        line = self.ln()
        self.i += 4
        self.blanks()
        word = self.word()
        if word is None:
            self.bad("a word expected after case")
        self.expect("in")
        arms = []
        while True:
            self.space()
            if self.reserved("esac"):
                self.i += 4
                break
            if self.i >= self.n:
                self.bad("case without esac")
            if self.c() == "(":
                self.i += 1
            pats, at = [], self.ln()
            while True:
                self.blanks()
                w = self.word(stop=" \t\n;&|)", pattern=True) if not self.zsh else self.word(stop=" \t\n;&|)", pattern=True)
                if w is None:
                    self.bad("a pattern expected in case")
                pats.append(w)
                self.blanks()
                if self.c() == "|":
                    self.i += 1
                    continue
                break
            if self.c() != ")":
                self.bad(") expected behind the pattern of case")
            self.i += 1
            body = self.block((";;", "esac"))
            self.space()
            term = ""
            for t in (";;&", ";;", ";&", ";|"):
                if self.has(t):
                    term = t
                    self.i += len(t)
                    break
            arms.append(N("Arm", at, pats=pats, body=body, term=term))
            if not term:
                self.space()
                if not self.reserved("esac"):
                    self.bad(";; or esac expected")
        return N("Case", line, word=word, arms=arms)

    def test(self):
        """[[ ... ]]: the words and signs in order."""
        line = self.ln()
        self.i += 2
        items = []
        while True:
            self.space()
            if self.i >= self.n:
                raise Bad(f"line {line}: [[ without ]]")
            if self.has("]]") and (self.i + 2 >= self.n or self.s[self.i + 2] in META):
                self.i += 2
                break
            after = items[-1].text if items and isinstance(items[-1], W) else ""
            for t in ("&&", "||", "(", ")", "<", ">") if after not in ("=~", "=", "==", "!=") else ():
                if self.has(t):
                    items.append(t)
                    self.i += len(t)
                    break
            else:
                last = items[-1].text if items and isinstance(items[-1], W) else ""
                if last == "=~":
                    items.append(self.regex())
                    continue
                w = self.word(pattern=True) if last not in ("=", "==", "!=") else self.word(stop=" \t\n;&|" + (")" if items.count("(") > items.count(")") else ""), pattern=True)
                if w is None:
                    self.bad(f"{self.c()!r} is not understood in [[ ]]")
                items.append(w)
        return N("Test", line, items=items, new=True)

    def regex(self):
        start, line, parts, deep = self.i, self.ln(), [], 0
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\":
                self.lit(parts, self.s[self.i:self.i + 2], False)
                self.i += 2
                continue
            if c == '"':
                self.double(parts)
                continue
            if c == "'":
                j = self.s.find("'", self.i + 1)
                parts.append(P("lit", line, text=self.s[self.i + 1:j], q=True, single=True))
                self.i = j + 1
                continue
            if self.expand(parts, False):
                continue
            if c in BLANK + "\n" and deep <= 0:
                break
            deep += (c == "(") - (c == ")")
            self.lit(parts, c, False)
            self.i += 1
        w = W("Word", line, parts=parts, text=self.s[start:self.i])
        w.pos, w.stop = self.shift + start, self.shift + self.i
        return w

    def assignment(self):
        """a=x, a+=x, a[i]=x, a=(...). Returns N or None."""
        m = ASSIGN.match(self.s, self.i)
        if not m:
            return None
        j, index = m.end(), None
        if m[2]:
            deep, j = 1, m.end()
            while j < self.n and deep and self.s[j] != "\n":
                deep += (self.s[j] == "[") - (self.s[j] == "]")
                j += 1
            index = self.s[m.end():j - 1]
        op = "+=" if self.s.startswith("+=", j) else "=" if self.s.startswith("=", j) else ""
        if not op or op == "+=" and not self.bash:
            return None
        line, begin = self.ln(), self.i
        self.i = j + len(op)
        a = N("Assign", line, name=m[1], index=index, op=op, value=None, items=None)
        if self.c() == "(" and self.bash:
            self.i += 1
            a.items = []
            while True:
                self.space()
                if self.c() == ")":
                    self.i += 1
                    break
                m2 = re.compile(r"\[[^\]\n]*\]\+?=").match(self.s, self.i)
                if m2:
                    self.i = m2.end()
                w = self.word()
                if w is None:
                    if m2:
                        continue
                    if self.i >= self.n or self.c() not in "()|&;<>":
                        self.bad("a list without its end")
                    if self.c() == "(" and self.zsh:
                        self.i = self.balance(self.i)
                        continue
                    self.bad(f"{self.c()!r} is not understood in a list")
                a.items.append(w)
        else:
            a.value = self.word()
        a.pos, a.stop = self.shift + begin, self.shift + self.i
        a.end = self.ln(max(self.i - 1, begin))
        return a

    def simple(self):
        n = N("Simple", self.ln(), assigns=[], words=[], redirs=[])
        while True:
            self.redirects(n.redirs)
            self.blanks()
            if self.i >= self.n or self.c() in "\n;&|)":
                break
            if self.zsh and self.braces and self.c() == "}" and self.c(1) in " \t\n;&|)" or self.zsh and self.braces and self.c() == "}" and self.i + 1 >= self.n:
                break                                   # Zsh ends a block here without a ; in front
            if self.c() == "(":
                if n.words and (self.zsh or n.words[0].value in ("let", "eval")):
                    j, line = self.balance(self.i), self.ln()
                    w = W("Word", line, parts=self.inside(self.s[self.i:j], line), text=self.s[self.i:j])
                    w.pos, w.stop, self.i = self.shift + self.i, self.shift + j, j
                    n.words.append(w)
                    continue
                self.bad("'(' is not understood here")
            if not n.words or n.words[0].value in DECLARE | {"eval"} or n.words[0].value in ("command", "builtin") and len(n.words) == 2 and n.words[1].value in DECLARE:
                a = self.assignment()
                if a is not None:
                    n.assigns.append(a)
                    if n.words:
                        a.declared = n.words[0].value
                    continue
            w = self.word()
            if w is None:
                self.bad(f"{self.c()!r} is not understood here")
            n.words.append(w)
        if not (n.words or n.assigns or n.redirs):
            return None
        return n


def link(unit):
    """Every node gets the node above it, and functions get their home."""
    stack = [(unit.body, None, None)]
    while stack:
        n, up, home = stack.pop()
        n.up, n.home = up, home
        if n.k == "Func":
            unit.funcs.setdefault(n.name, n)
            home = n
        for x in n.children():
            stack.append((x, n, home))


def dialect_of(path, source):
    """sh, bash, ksh, mksh, zsh or csh, from the first line and the name of the file."""
    first = source[:200].split("\n")[0]
    m = re.match(r"#!\s*(?:\S*/)?(?:env\s+(?:-\S+\s+)*)?(?:busybox\s+)?([\w.+-]+)", first)
    name = m[1] if m else ""
    name = re.sub(r"[\d.]+$", "", name)
    low = path.lower()
    if name in ("bash", "rbash", "with-contenv", "bashio"):
        return "bash"
    if name in ("ksh", "pdksh", "oksh", "rksh"):
        return "ksh"
    if name in ("mksh", "lksh", "zsh"):
        return name if name != "lksh" else "mksh"
    if name in ("csh", "tcsh"):
        return "csh"
    if name in ("sh", "dash", "ash", "posh", "yash"):
        return "bash" if "bash" in first else "sh"
    if low.endswith((".zsh", ".zshrc", ".zsh-theme", "zshenv", "zprofile")):
        return "zsh"
    if low.endswith((".ksh",)):
        return "ksh"
    if low.endswith((".csh", ".tcsh", ".cshrc")):
        return "csh"
    if low.endswith((".bash", ".bashrc", "bash_profile", "bash_aliases", ".bats", ".ebuild")):
        return "bash"
    m = re.search(r"#\s*(?:shellcheck shell=|-\*-\s*(?:mode:\s*)?)(\w+)", source[:600])
    if m and m[1] in ("bash", "ksh", "zsh", "sh", "dash", "mksh"):
        return "sh" if m[1] == "dash" else m[1]
    return "sh" if re.search(r"(?m)^\s*(local\s|\[ )", source) and not re.search(r"\[\[|\bfunction\s+\w+|<<<|\w+=\(|\$\{\w+\[|&>|<\(", source) else "bash"


def parse(path, source, dialect, line=1):
    unit = Unit(path, source, dialect)
    p = Parser(unit, source, line)
    if source.startswith("#!"):
        p.i = (source + "\n").find("\n")
    unit.body = p.block((), top=True)
    link(unit)
    return unit


def show(n, limit=120):
    """A node as text, short."""
    if n is None:
        return ""
    if isinstance(n, W):
        t = n.text
    elif n.k == "Simple":
        t = " ".join([a.name + a.op + ("(...)" if a.items is not None else show(a.value)) for a in n.assigns if not getattr(a, "declared", None)] + [w.text for w in n.words] + [a.name + a.op + ("(...)" if a.items is not None else show(a.value)) for a in n.assigns if getattr(a, "declared", None)] + [f"{r.fd}{r.op}{r.to.text}" for r in n.redirs])
    elif n.k == "Pipe":
        t = ("! " if n.neg else "") + " | ".join(show(c, limit) for c in n.cmds)
    elif n.k == "AndOr":
        t = f"{show(n.l, limit)} {n.op} {show(n.r, limit)}"
    elif n.k == "Test":
        t = "[[ " + " ".join(x if isinstance(x, str) else x.text for x in n.items) + " ]]"
    elif n.k == "Arith":
        t = f"(({n.text}))"
    elif n.k == "Func":
        t = n.name + "()"
    elif isinstance(n, P):
        t = n.text or ("$(" + "; ".join(show(s, 60) for s in n.body.stmts[:2]) + ")" if n.k == "cmd" else n.k)
    else:
        t = n.k.lower()
    t = re.sub(r"\s+", " ", t)
    return t if len(t) <= limit else t[:limit - 3] + "..."
