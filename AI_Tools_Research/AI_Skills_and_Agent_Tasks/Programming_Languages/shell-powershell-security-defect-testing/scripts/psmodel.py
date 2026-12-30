"""Reads PowerShell without running it: Windows PowerShell 1.0 to 5.1, PowerShell 6 and 7, with classes, workflows and DSC configurations.

parse(path, source) gives a Unit with a tree of statements. Python standard library only.
"""
import bisect
import re

from shmodel import N, Bad


class Unit:
    def __init__(self, path, source):
        self.path, self.source, self.kind, self.lang, self.dialect = path, source, "script", "powershell", "powershell"
        self.lines = source.split("\n")
        self.problems, self.comments, self.funcs, self.body, self.param, self.requires, self.help = [], {}, {}, N("Block", 1, stmts=[]), None, [], ""
        self.base = 0


SAME = str.maketrans({"\u201c": '"', "\u201d": '"', "\u201e": '"', "\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201b": "'", "\u2013": "-", "\u2014": "-", "\u2015": "-", "\u00a0": " "})
BINARY = {}
for level, names in enumerate((
        "and or xor", "band bor bxor",
        "eq ne gt ge lt le ieq ine igt ige ilt ile ceq cne cgt cge clt cle like notlike ilike inotlike clike cnotlike match notmatch imatch inotmatch cmatch cnotmatch replace ireplace creplace split isplit csplit join contains notcontains icontains inotcontains ccontains cnotcontains in notin iin inotin cin cnotin is isnot as shl shr")):
    for name in names.split():
        BINARY[name] = level
UNARY = {"not", "bnot", "split", "isplit", "csplit", "join"}
KEYWORDS = {"if", "elseif", "else", "while", "for", "foreach", "switch", "do", "until", "try", "catch", "finally", "trap", "function", "filter", "workflow", "configuration", "return", "throw", "exit", "break", "continue", "param", "begin", "process", "end", "clean", "dynamicparam", "data", "class", "enum", "using", "parallel", "sequence", "inlinescript"}
NUMBER = re.compile(r"(?i)(?:0x[0-9a-f]+|0b[01]+|\d+\.?\d*(?:e[+-]?\d+)?|\.\d+(?:e[+-]?\d+)?)(?:u?[lysn]|d)?(?:[kmgtp]b)?(?![\w.])")
VAR = re.compile(r"\$(?:\{((?:[^}`]|`.)*)\}|((?:\w+:)?(?:\w|\?(?=[.\[\s)]|$)(?<!\$\?))+|\$|\?|\^)|)")
ASSIGN = ("=", "+=", "-=", "*=", "/=", "%=", "??=")
ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}


class Parser:
    def __init__(self, unit, source, line=1, shift=0):
        self.u, self.s, self.i, self.n, self.first, self.shift = unit, source, 0, len(source), line, shift
        self.marks = [0] + [m.end() for m in re.finditer("\n", source)]
        self.deep = 0

    def ln(self, i=None):
        return self.first + bisect.bisect_right(self.marks, self.i if i is None else i) - 1

    def c(self, k=0):
        j = self.i + k
        return self.s[j] if j < self.n else ""

    def has(self, t):
        return self.s.startswith(t, self.i)

    def bad(self, text):
        raise Bad(f"line {self.ln()}: {text}")

    def done(self, n, begin):
        n.pos, n.stop, n.end = self.shift + begin, self.shift + self.i, self.ln(max(self.i - 1, begin))
        return n

    def ws(self, nl=False):
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r\f\v" or nl and c == "\n":
                self.i += 1
            elif c == "`" and (self.c(1) == "\n" or self.c(1) == "\r" and self.c(2) == "\n"):
                self.i += 2 + (self.c(1) == "\r")
            elif c == "<" and self.c(1) == "#":
                j = self.s.find("#>", self.i + 2)
                j = self.n if j < 0 else j + 2
                text = self.s[self.i:j]
                self.u.comments.setdefault(self.ln(), text)
                if re.search(r"(?im)^\s*\.(synopsis|description|parameter|notes|example)\b", text):
                    self.u.help += text + "\n"
                self.i = j
            elif c == "#" and (self.i == 0 or self.s[self.i - 1] in " \t\r\n;(){}|,&=" or not nl and False):
                j = self.s.find("\n", self.i)
                j = self.n if j < 0 else j
                self.u.comments[self.ln()] = self.s[self.i + 1:j].rstrip("\r")
                self.i = j
            else:
                break

    def word(self):
        m = re.compile(r"[A-Za-z_][\w]*").match(self.s, self.i)
        return m[0].lower() if m and self.s[m.end():m.end() + 1] not in ("-", ".", "\\", "/", ":", "=") or m and self.s[m.end():m.end() + 1] == "" else ""

    # blocks
    def block(self, closed=True, top=False):
        """Statements up to the closing brace, which is read, too."""
        begin, line = self.i, self.ln()
        b = N("Block", line, stmts=[], param=None, named={})
        while True:
            self.ws(True)
            while self.c() == ";":
                self.i += 1
                self.ws(True)
            if self.i >= self.n:
                if closed:
                    raise Bad(f"line {line}: a block without its }}")
                break
            if self.c() == "}" and closed:
                self.i += 1
                break
            at = self.i
            try:
                w = self.word()
                if w == "param" and re.compile(r"(?i)param\s*(<#.*?#>\s*)?\(", re.S).match(self.s, self.i):
                    self.i += 5
                    self.ws(True)
                    b.param = self.params()
                    b.attrs = getattr(b, "attrs", [])
                    continue
                if w in ("begin", "process", "end", "clean", "dynamicparam") and re.compile(r"\w+\s*\{").match(self.s, self.i):
                    self.i += len(w)
                    self.ws(True)
                    self.i += 1
                    b.named[w] = self.block()
                    b.stmts.append(b.named[w])
                    continue
                if self.c() == "[":
                    save = self.i
                    attrs = self.attributes()
                    self.ws(True)
                    if attrs and self.word() == "param":
                        b.attrs = attrs
                        continue
                    self.i = save
                st = self.statement()
                if st is None:
                    self.bad(f"{self.c()!r} is not understood here")
                b.stmts.append(st)
                self.ws()
                if self.i < self.n and self.c() not in "\n;}" and not (self.c() == ")" and not closed) and self.i == at:
                    self.bad(f"{self.c()!r} is not understood here")
            except (Bad, IndexError, RecursionError) as exc:
                if not top:
                    raise
                self.u.problems.append(str(exc) if isinstance(exc, Bad) else f"line {self.ln(at)}: not understood")
                j = self.s.find("\n", max(at, self.i if self.i - at < 400 else at))
                b.stmts.append(N("Unread", self.ln(at)))
                self.i = self.n if j < 0 else j + 1
                self.deep = 0
        return self.done(b, begin)

    def body(self):
        self.ws(True)
        if self.c() != "{":
            self.bad("{ expected")
        self.i += 1
        return self.block()

    def attributes(self):
        """[Attribute(...)] and [type] in front of param or of a variable."""
        out = []
        while True:
            save = self.i
            self.ws(True)
            if self.c() != "[":
                self.i = save
                return out
            t = self.type_()
            if t is None:
                self.i = save
                return out
            out.append(t)

    def params(self):
        self.i += 1
        out = []
        while True:
            self.ws(True)
            if self.c() == ")":
                self.i += 1
                return out
            if self.c() == ",":
                self.i += 1
                continue
            begin, line = self.i, self.ln()
            attrs = self.attributes()
            self.ws(True)
            m = VAR.match(self.s, self.i)
            if not m or not m[0][1:]:
                self.bad("a parameter expected")
            self.i = m.end()
            p = N("Param", line, name=(m[1] or m[2]).split(":")[-1], attrs=attrs, default=None)
            save = self.i
            self.ws(True)
            if self.c() == "=" and self.c(1) != "=":
                self.i += 1
                self.ws(True)
                p.default = self.expression(comma=False)
            else:
                self.i = save
            out.append(self.done(p, begin))

    def statement(self):
        self.deep += 1
        if self.deep > 160:
            self.bad("nested too deep")
        try:
            return self.statement_()
        finally:
            self.deep -= 1

    def statement_(self):
        begin, line = self.i, self.ln()
        if self.c() == ":" and re.compile(r":\w+").match(self.s, self.i):
            m = re.compile(r":\w+").match(self.s, self.i)
            self.i = m.end()
            self.ws(True)
        w = self.word()
        if w in KEYWORDS:
            n = self.keyword(w, line)
            if n is not None:
                return self.done(n, begin)
        return self.chain()

    def paren(self):
        self.ws(True)
        if self.c() != "(":
            self.bad("( expected")
        self.i += 1
        self.ws(True)
        e = self.chain()
        self.ws(True)
        if self.c() != ")":
            self.bad(") expected")
        self.i += 1
        return e

    def keyword(self, w, line):
        start = self.i
        self.i += len(w)
        after = self.c()
        if w == "if":
            arms, other = [], None
            cond = self.paren()
            arms.append((cond, self.body()))
            while True:
                save = self.i
                self.ws(True)
                x = self.word()
                if x == "elseif":
                    self.i += 6
                    cond = self.paren()
                    arms.append((cond, self.body()))
                elif x == "else":
                    self.i += 4
                    other = self.body()
                    break
                else:
                    self.i = save
                    break
            return N("If", line, arms=arms, other=other)
        if w == "while":
            return N("While", line, how="while", cond=self.paren(), body=self.body())
        if w == "do":
            b = self.body()
            self.ws(True)
            x = self.word()
            if x not in ("while", "until"):
                self.bad("while or until expected after do { }")
            self.i += 5
            return N("While", line, how="do" + x, body=b, cond=self.paren())
        if w == "for":
            self.ws(True)
            self.i += 1
            parts = []
            for end in ";;)":
                self.ws(True)
                parts.append(None if self.c() == end or self.c() == ")" else self.statement())
                self.ws(True)
                if self.c() == end:
                    self.i += 1
                elif self.c() == ")":
                    if end != ")":
                        continue
                    self.i += 1
                else:
                    self.bad(f"{end} expected in for")
            return N("CFor", line, init=parts[0], cond=parts[1], step=parts[2], body=self.body())
        if w == "foreach":
            self.ws(True)
            opts = []
            while self.c() == "-":
                m = re.compile(r"-\w+").match(self.s, self.i)
                opts.append(m[0].lower())
                self.i = m.end()
                self.ws(True)
                if opts[-1] == "-throttlelimit":
                    self.expression(comma=False)
                    self.ws(True)
            if self.c() != "(":
                self.i = start
                return None
            self.i += 1
            self.ws(True)
            v = self.primary()
            self.ws(True)
            if self.word() != "in":
                self.bad("in expected")
            self.i += 2
            self.ws(True)
            e = self.chain()
            self.ws(True)
            if self.c() != ")":
                self.bad(") expected")
            self.i += 1
            return N("For", line, target=v, items=e, body=self.body(), opts=opts)
        if w == "switch":
            self.ws(True)
            opts = []
            while self.c() == "-":
                m = re.compile(r"-\w+").match(self.s, self.i)
                opts.append(m[0].lower())
                self.i = m.end()
                self.ws(True)
            word = self.argument() if self.c() != "(" and any(o.startswith("-f") for o in opts) else self.paren()
            self.ws(True)
            if self.c() != "{":
                self.bad("{ expected after switch")
            self.i += 1
            arms = []
            while True:
                self.ws(True)
                while self.c() == ";":
                    self.i += 1
                    self.ws(True)
                if self.c() == "}":
                    self.i += 1
                    break
                if self.i >= self.n:
                    self.bad("switch without its }")
                at = self.ln()
                if self.c() == "{":
                    pat = self.primary()
                else:
                    pat = self.argument()
                arms.append(N("Arm", at, pat=pat, body=self.body()))
            return N("Switch", line, word=word, arms=arms, opts=opts)
        if w == "try":
            b = self.body()
            catches, fin = [], None
            while True:
                save = self.i
                self.ws(True)
                x = self.word()
                if x == "catch":
                    at = self.ln()
                    self.i += 5
                    types = []
                    while True:
                        self.ws(True)
                        if self.c() == "[":
                            types.append(self.type_())
                        elif self.c() == ",":
                            self.i += 1
                        else:
                            break
                    catches.append(N("Catch", at, types=types, body=self.body()))
                elif x == "finally":
                    self.i += 7
                    fin = self.body()
                else:
                    self.i = save
                    break
            return N("Try", line, body=b, catches=catches, fin=fin)
        if w == "trap":
            self.ws(True)
            t = self.type_() if self.c() == "[" else None
            return N("Trap", line, type=t, body=self.body())
        if w in ("function", "filter", "workflow", "configuration"):
            self.ws(True)
            m = re.compile(r"[^\s(){};]+").match(self.s, self.i)
            if not m:
                self.i = start
                return None
            self.i = m.end()
            self.ws(True)
            ps = self.params() if self.c() == "(" else None
            b = self.body()
            name = re.sub(r"(?i)^(global|script|local|private):", "", m[0])
            return N("Func", line, name=name, how=w, params=ps if ps is not None else b.param or [], body=b)
        if w in ("return", "throw", "exit", "break", "continue"):
            self.ws()
            v = None
            if self.c() and self.c() not in "\n;}#)" and not (w in ("break", "continue") and False):
                v = self.statement() if w == "return" else self.chain()
            return N(w.capitalize(), line, value=v)
        if w == "data":
            self.ws()
            m = re.compile(r"[\w-]*(\s+-SupportedCommand\s+[^{]+)?").match(self.s, self.i)
            self.i = m.end()
            self.ws(True)
            if self.c() != "{":
                self.i = start
                return None
            return N("Data", line, body=self.body())
        if w in ("parallel", "sequence", "inlinescript"):
            self.ws(True)
            if self.c() != "{":
                self.i = start
                return None
            return N("Group", line, how=w, body=self.body())
        if w == "using":
            m = re.compile(r"(?i)\s+(module|namespace|assembly|type|command)\s+([^\n;]+)").match(self.s, self.i)
            if not m:
                self.i = start
                return None
            self.i = m.end()
            return N("Using", line, what=m[1].lower(), name=m[2].strip())
        if w == "enum":
            m = re.compile(r"\s+(\w+)(\s*:\s*\w+)?\s*\{([^}]*)\}").match(self.s, self.i)
            if not m:
                self.i = start
                return None
            self.i = m.end()
            return N("Enum", line, name=m[1], members=re.findall(r"(?m)^\s*(\w+)", m[3]))
        if w == "class":
            return self.class_(line, start)
        self.i = start
        return None

    def class_(self, line, start):
        m = re.compile(r"\s+(\w+)\s*(?::\s*([^{]+?))?\s*\{").match(self.s, self.i)
        if not m:
            self.i = start
            return None
        self.i = m.end()
        c = N("Class", line, name=m[1], bases=m[2] or "", methods=[], props=[])
        while True:
            self.ws(True)
            while self.c() == ";":
                self.i += 1
                self.ws(True)
            if self.c() == "}":
                self.i += 1
                return c
            if self.i >= self.n:
                self.bad("a class without its }")
            begin, at, attrs, static = self.i, self.ln(), [], False
            while True:
                self.ws(True)
                if self.c() == "[":
                    attrs.append(self.type_())
                    continue
                w = self.word()
                if w in ("static", "hidden") and re.compile(r"\w+\s+[\[$\w]").match(self.s, self.i):
                    static = static or w == "static"
                    self.i += 6
                    continue
                break
            if self.c() == "$":
                v = VAR.match(self.s, self.i)
                self.i = v.end()
                p = N("Prop", at, name=v[1] or v[2], attrs=attrs, default=None)
                self.ws()
                if self.c() == "=":
                    self.i += 1
                    self.ws(True)
                    p.default = self.chain()
                c.props.append(p)
                continue
            m = re.compile(r"\w+").match(self.s, self.i)
            if not m:
                self.bad(f"{self.c()!r} is not understood in a class")
            self.i = m.end()
            self.ws(True)
            if self.c() != "(":
                self.bad("( expected in a class")
            ps = self.params()
            self.ws(True)
            if self.c() == ":":
                self.i += 1
                self.ws(True)
                while re.compile(r"\w+\s*\(").match(self.s, self.i):
                    self.i = re.compile(r"\w+\s*").match(self.s, self.i).end()
                    self.arguments()
                    self.ws(True)
            f = N("Func", at, name=c.name + "." + m[0], how="method", params=ps, body=self.body())
            c.methods.append(self.done(f, begin))

    # pipelines
    def chain(self):
        left = self.pipeline()
        if left is None:
            return None
        while True:
            save = self.i
            self.ws()
            if self.has("&&") or self.has("||"):
                op, line = self.s[self.i:self.i + 2], self.ln()
                self.i += 2
                self.ws(True)
                right = self.statement_()
                if right is None:
                    self.bad("a command expected after " + op)
                left = N("AndOr", left.line, op=op, l=left, r=right, at=line)
                left.end = right.end
                continue
            if self.c() == "&" and self.c(1) != "&":
                self.i += 1
                left.bg = True
                return left
            if save != self.i and self.c() not in "\n;}":
                pass
            return left

    def pipeline(self):
        begin, line = self.i, self.ln()
        first = self.element(True)
        if first is None:
            return None
        self.ws()
        m = re.compile(r"\?\?=|[-+*/%]?=(?!=)").match(self.s, self.i)
        if not m and first.k in ("Var", "Member", "Index") and (self.has("++") or self.has("--")):
            self.i += 2
            first = self.done(N("Step", line, op=self.s[self.i - 2:self.i], x=first, before=False), begin)
        if m and first.k != "Cmd":
            self.i = m.end()
            self.ws(True)
            v = self.statement()
            if v is None:
                self.bad("a value expected after " + m[0])
            return self.done(N("Assign", line, target=first, op=m[0], value=v), begin)
        items = [first]
        while True:
            save = self.i
            self.ws()
            if self.c() == "|" and self.c(1) != "|":
                self.i += 1
                self.ws(True)
                x = self.element(False)
                if x is None:
                    self.bad("a command expected after |")
                items.append(x)
                continue
            m = re.compile(r"(?:[ \t\r]*\n(?:[ \t]*#[^\n]*\n)*)+[ \t]*\|(?!\|)").match(self.s, self.i)
            if m:
                self.i = m.end() - 1
                continue
            self.i = save
            break
        redirs = []
        if first.k != "Cmd" or len(items) > 1:
            while self.redirect(redirs):
                pass
        if len(items) == 1:
            if redirs:
                first.redirs = redirs
            return first
        return self.done(N("Pipe", line, cmds=items, redirs=redirs), begin)

    def element(self, first):
        """A command or an expression."""
        c = self.c()
        if not c or c in "\n;)}|":
            return None
        if c in "&." and re.compile(r"[&.]\s*[\s$\"'({\w\\/~]").match(self.s, self.i) and not re.compile(r"\.\d").match(self.s, self.i) and (c == "&" or self.c(1) in " \t$\"'({"):
            line, begin = self.ln(), self.i
            self.i += 1
            self.ws()
            return self.command(begin, line, c)
        if c in "$@\"'([{+,!" or c == "-" and re.compile(r"-(?:-|\d|\.\d|\$|\(|[A-Za-z]+\b(?![-.\\]))").match(self.s, self.i) or c.isdigit() and (NUMBER.match(self.s, self.i) or re.compile(r"\d+\.\.").match(self.s, self.i)) or c == "." and self.c(1).isdigit():
            if not (c == "@" and self.c(1).isalpha()):
                return self.expression()
        if c == "&":
            return None
        return self.command(self.i, self.ln(), "")

    def command(self, begin, line, call):
        n = N("Cmd", line, call=call, name=None, args=[], redirs=[], word=None, bg=False)
        w = self.argument(name=True)
        if w is None:
            self.bad("a command expected")
        n.word = w
        n.name = w.value if w.k in ("Word", "Str") and w.value is not None else None
        while True:
            self.ws()
            c = self.c()
            if not c or c in "\n;|)}" or c == "&":
                break
            if self.redirect(n.redirs):
                continue
            if self.has("--%"):
                j = self.i
                while j < self.n and self.s[j] not in "\n|":
                    j += 1
                n.args.append(N("Word", self.ln(), value=self.s[self.i + 3:j].strip(), text=self.s[self.i:j], parts=[], raw=True))
                self.i = j
                break
            m = re.compile(r"-([A-Za-z_?][\w-]*)(:)?").match(self.s, self.i)
            if m and self.s[m.end():m.end() + 1] in tuple(" \t\r\n;|)}(,&\"'$@[{") + ("",) or m and m[2]:
                p = N("ParamArg", self.ln(), name=m[1], value=None)
                at = self.i
                self.i = m.end()
                if m[2]:
                    self.ws()
                    p.value = self.argument()
                n.args.append(self.done(p, at))
                continue
            a = self.argument()
            if a is None:
                self.bad(f"{self.c()!r} is not understood in a command")
            n.args.append(a)
        return self.done(n, begin)

    def redirect(self, into):
        self.ws()
        m = re.compile(r"([1-6*])?(>>|>)(&[12])?|<(?![#\w])").match(self.s, self.i)
        if not m:
            return False
        line = self.ln()
        self.i = m.end()
        r = N("Redir", line, fd=m[1] or "", op=m[0], to=None)
        if not m[3]:
            self.ws()
            r.to = self.argument()
        into.append(r)
        return True

    def argument(self, name=False):
        """One argument of a command, with , between the members of a list."""
        begin, line, items = self.i, self.ln(), []
        while True:
            a = self.single(name)
            if a is None:
                if not items:
                    return None
                break
            items.append(a)
            save = self.i
            self.ws()
            if self.c() == "," and not name:
                self.i += 1
                self.ws(True)
                continue
            self.i = save
            break
        return items[0] if len(items) == 1 else self.done(N("List", line, items=items), begin)

    def single(self, name):
        begin, line, c = self.i, self.ln(), self.c()
        if not c or c in " \t\r\n;|)}":
            return None
        if c == "@" and re.compile(r"@[A-Za-z_]\w*").match(self.s, self.i):
            m = re.compile(r"@([A-Za-z_]\w*)").match(self.s, self.i)
            self.i = m.end()
            return self.done(N("Splat", line, name=m[1]), begin)
        first = None
        if c in "$\"'({@" or c == "[" and False:
            if c == "$" and not VAR.match(self.s, self.i)[0][1:] and self.c(1) != "(":
                pass
            else:
                first = self.primary(arg=True)
                if self.c() in " \t\r\n;|)},&" or not self.c() or c in "\"'" and self.c() not in "\\/.:=$" or c in "{(" and False:
                    return first
        parts, text = [first] if first is not None else [], ""
        fixed = first is None or first.k == "Str" and first.value is not None
        value = [first.value] if first is not None and fixed else []
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r\n;|(){}" or c == "," and not name or c == "&" and True or c in "<>" and False:
                if c in "({" and self.s[self.i - 1:self.i] == "$":
                    pass
                break
            if c == "`":
                value.append(ESCAPES.get(self.c(1), self.c(1)))
                self.i += 2
                continue
            if c in "\"'":
                p = self.string()
                parts.append(p)
                if p.value is None:
                    fixed = False
                else:
                    value.append(p.value)
                continue
            if c == "$":
                m = VAR.match(self.s, self.i)
                if self.c(1) == "(" or m and m[0][1:]:
                    parts.append(self.primary(arg=True))
                    fixed = False
                    continue
            if c == ">" and self.i > begin:
                break
            value.append(c)
            self.i += 1
        if self.i == begin:
            self.i += 1
            self.bad(f"{c!r} is not understood here")
        text = self.s[begin:self.i]
        return self.done(N("Word", line, value="".join(value) if fixed else None, text=text, parts=parts), begin)

    # expressions
    def operator(self):
        m = re.compile(r"-([A-Za-z]+)(?![\w-])").match(self.s, self.i)
        return m[1].lower() if m else ""

    def expression(self, comma=True):
        self.deep += 1
        if self.deep > 160:
            self.bad("nested too deep")
        try:
            e = self.binary(0, comma)
            save = self.i
            self.ws()
            if self.c() == "?" and self.c(1) not in ("?", ".", "["):
                line = self.ln()
                self.i += 1
                self.ws(True)
                a = self.expression(comma)
                self.ws(True)
                if self.c() != ":":
                    self.bad(": expected")
                self.i += 1
                self.ws(True)
                return N("Ternary", line, cond=e, a=a, b=self.expression(comma))
            self.i = save
            return e
        finally:
            self.deep -= 1

    def binary(self, level, comma):
        """0 logic, 1 bits, 2 comparison, 3 + -, 4 * / %, 5 -f, 6 .., 7 comma."""
        if level == 8 or level == 7 and not comma:
            return self.unary(comma)
        begin = self.i
        left = self.binary(level + 1, comma)
        while True:
            save = self.i
            self.ws()
            line, op, c = self.ln(), None, self.c()
            if level <= 2 and c == "-":
                w = self.operator()
                if BINARY.get(w) == level:
                    op = w
                    self.i += len(w) + 1
            elif level == 2 and self.has("??") and not self.has("??="):
                op = "??"
                self.i += 2
            elif level == 3 and c and c in "+-" and self.c(1) != "=" and self.c(1) != c and not (c == "-" and self.c(1).isalpha()):
                op = c
                self.i += 1
            elif level == 4 and c and c in "*/%" and self.c(1) != "=":
                op = c
                self.i += 1
            elif level == 5 and self.operator() == "f":
                op = "f"
                self.i += 2
            elif level == 6 and self.has(".."):
                op = ".."
                self.i += 2
            elif level == 7 and c == ",":
                items = [left]
                while True:
                    self.ws()
                    if self.c() != ",":
                        break
                    self.i += 1
                    self.ws(True)
                    items.append(self.binary(8, comma))
                    save = self.i
                self.i = save
                return self.done(N("List", left.line, items=items), begin)
            if op is None:
                self.i = save
                return left
            self.ws(True)
            right = self.binary(level + 1, comma)
            left = self.done(N("Bin", line, op=op, l=left, r=right), begin)

    def unary(self, comma):
        begin, line, c = self.i, self.ln(), self.c()
        if c == "," and comma:
            self.i += 1
            self.ws(True)
            return self.done(N("List", line, items=[self.unary(comma)]), begin)
        if self.has("++") or self.has("--"):
            op = self.s[self.i:self.i + 2]
            self.i += 2
            self.ws()
            return self.done(N("Step", line, op=op, x=self.unary(comma), before=True), begin)
        if c == "!" or c in "+-" and c:
            w = self.operator() if c == "-" else ""
            if w in UNARY or not w:
                self.i += len(w) + 1
                self.ws(True)
                return self.done(N("Un", line, op=w or c, x=self.unary(comma)), begin)
        if c == "[":
            t = self.type_()
            if t is not None:
                save = self.i
                if self.has("::") or self.c() == "." and self.c(1) != ".":
                    return self.postfix(t, begin)
                self.ws()
                c = self.c()
                if c and c in "$@\"'([{+-!" or c.isdigit() or c == "." and self.c(1).isdigit() or c == "\n" and False:
                    if not (c == "-" and self.operator()) or self.operator() in ("not", "bnot"):
                        return self.done(N("Cast", line, type=t, x=self.unary(comma)), begin)
                self.i = save
                return self.postfix(t, begin)
        return self.primary()

    def type_(self):
        """[name], [name[]], [name(...)]. Returns a Type node or None."""
        begin, line = self.i, self.ln()
        m = re.compile(r"\[\s*([A-Za-z_][\w.+`]*)\s*").match(self.s, self.i)
        if not m:
            return None
        j, name = m.end(), m[1]
        t = N("Type", line, name=name, args=[], named={}, full="")
        if self.s[j:j + 1] == "(":
            self.i = j
            t.args, t.named = self.attribute_args()
            self.ws(True)
            if self.c() != "]":
                self.bad("] expected")
            self.i += 1
        else:
            deep = 1
            k = j
            while k < self.n and deep:
                if self.s[k] in "\n;{(\"'$":
                    self.i = begin
                    return None
                deep += (self.s[k] == "[") - (self.s[k] == "]")
                k += 1
            self.i = k
        t.full = self.s[begin + 1:self.i - 1]
        return self.done(t, begin)

    def attribute_args(self):
        self.i += 1
        args, named = [], {}
        while True:
            self.ws(True)
            if self.c() == ")":
                self.i += 1
                return args, named
            if self.c() == ",":
                self.i += 1
                continue
            m = re.compile(r"([A-Za-z_]\w*)\s*(=(?!=))?").match(self.s, self.i)
            if m:
                self.i = m.end()
                if m[2]:
                    self.ws(True)
                    named[m[1].lower()] = self.expression(comma=False)
                else:
                    named[m[1].lower()] = None
                continue
            args.append(self.expression(comma=False))

    def arguments(self):
        self.i += 1
        out = []
        while True:
            self.ws(True)
            if self.c() == ")":
                self.i += 1
                return out
            if self.c() == ",":
                self.i += 1
                continue
            if self.i >= self.n:
                self.bad(") expected")
            m = re.compile(r"[A-Za-z_]\w*\s*:(?!:)").match(self.s, self.i)
            if m:
                self.i = m.end()
                self.ws(True)
            out.append(self.expression(comma=False))

    def primary(self, arg=False):
        begin, line, c = self.i, self.ln(), self.c()
        if c in ("\"", "'") and c or self.has('@"') or self.has("@'"):
            return self.postfix(self.string(), begin, arg)
        if c == "$":
            if self.c(1) == "(":
                self.i += 2
                b = self.inner(")")
                return self.postfix(self.done(N("Sub", line, body=b), begin), begin, arg)
            m = VAR.match(self.s, self.i)
            if not m[0][1:]:
                self.bad("a name expected after $")
            self.i = m.end()
            full = m[1] if m[1] is not None else m[2]
            scope, _, name = full.rpartition(":")
            if scope and not scope.isalnum() or m[1] is not None and ":" in full and len(scope) == 1:
                scope, name = "", full
            return self.postfix(self.done(N("Var", line, name=name, low=name.lower(), scope=scope.lower()), begin), begin, arg)
        if c == "(":
            self.i += 1
            self.ws(True)
            e = self.statement() if self.c() != ")" else None
            self.ws(True)
            if self.c() != ")":
                self.bad(") expected")
            self.i += 1
            return self.postfix(self.done(N("Paren", line, x=e), begin), begin, arg)
        if c == "@" and self.c(1) == "(":
            self.i += 2
            b = self.inner(")")
            return self.postfix(self.done(N("Array", line, body=b), begin), begin, arg)
        if c == "@" and self.c(1) == "{":
            return self.postfix(self.hash(begin, line), begin, arg)
        if c == "@" and re.compile(r"@[A-Za-z_]\w*").match(self.s, self.i):
            m = re.compile(r"@([A-Za-z_]\w*)").match(self.s, self.i)
            self.i = m.end()
            return self.done(N("Splat", line, name=m[1]), begin)
        if c == "{":
            self.i += 1
            b = self.block()
            return self.postfix(self.done(N("Script", line, body=b, params=b.param or []), begin), begin, arg)
        if c == "[":
            t = self.type_()
            if t is not None:
                return self.postfix(t, begin, arg)
        m = NUMBER.match(self.s, self.i)
        if not m:
            m = re.compile(r"\d+(?=\.\.|\.[A-Za-z])").match(self.s, self.i)
        if m:
            self.i = m.end()
            return self.postfix(self.done(N("Num", line, text=m[0]), begin), begin, arg)
        self.bad(f"{self.s[self.i:self.i + 12].split(chr(10))[0]!r} is not understood here")

    def inner(self, close):
        """Statements up to a closing bracket."""
        line, begin = self.ln(), self.i
        b = N("Block", line, stmts=[], param=None, named={})
        while True:
            self.ws(True)
            while self.c() == ";" or self.c() == ",":
                self.i += 1
                self.ws(True)
            if self.c() == close:
                self.i += 1
                return self.done(b, begin)
            if self.i >= self.n:
                raise Bad(f"line {line}: a bracket without its {close}")
            at = self.i
            s = self.statement()
            if s is None or self.i == at:
                self.bad(f"{self.c()!r} is not understood here")
            b.stmts.append(s)

    def hash(self, begin, line):
        self.i += 2
        pairs = []
        while True:
            self.ws(True)
            while self.c() in (";", ",") and self.c():
                self.i += 1
                self.ws(True)
            if self.c() == "}":
                self.i += 1
                return self.done(N("Hash", line, pairs=pairs), begin)
            if self.i >= self.n:
                self.bad("a hashtable without its }")
            m = re.compile(r"[A-Za-z_][\w-]*").match(self.s, self.i)
            at, l2 = self.i, self.ln()
            if m:
                self.i = m.end()
                key = self.done(N("Word", l2, value=m[0], text=m[0], parts=[]), at)
            else:
                key = self.unary(False)
            self.ws(True)
            if self.c() != "=":
                self.bad("= expected in a hashtable")
            self.i += 1
            self.ws(True)
            pairs.append((key, self.statement()))

    def postfix(self, e, begin, arg=False):
        while True:
            c = self.c()
            if c == "." and re.compile(r"\.\s*[A-Za-z_$\"'({]").match(self.s, self.i) and self.c(1) not in " \t" or self.has("::") or self.has("?.") and e.k in ("Var", "Member", "Invoke", "Index", "Paren"):
                static = self.has("::")
                self.i += 2 if static or c == "?" else 1
                self.ws(True)
                line = self.ln()
                m = re.compile(r"[A-Za-z_]\w*").match(self.s, self.i)
                if m:
                    name, dyn = m[0], None
                    self.i = m.end()
                else:
                    q = self.c()
                    if q == "$":
                        m = VAR.match(self.s, self.i)
                        at = self.i
                        if self.c(1) == "(":
                            self.i += 2
                            dyn = N("Sub", line, body=self.inner(")"))
                        else:
                            self.i = m.end()
                            dyn = self.done(N("Var", line, name=m[1] or m[2], low=(m[1] or m[2]).lower(), scope=""), at)
                    elif q in ("\"", "'"):
                        dyn = self.string()
                    elif q == "(":
                        self.i += 1
                        self.ws(True)
                        dyn = self.statement()
                        self.ws(True)
                        self.i += 1
                    elif q == "{":
                        dyn = self.primary()
                    else:
                        self.bad("a name expected after .")
                    name = dyn.value if dyn is not None and dyn.k == "Str" else None
                if self.c() == "[" and re.compile(r"\[[A-Za-z][\w.,\s\[\]]*\]\(").match(self.s, self.i):
                    self.i = re.compile(r"\[[A-Za-z][\w.,\s\[\]]*\]").match(self.s, self.i).end()
                if self.c() == "(":
                    args = self.arguments()
                    e = self.done(N("Invoke", line, obj=e, name=name, dyn=dyn, args=args, static=static), begin)
                elif self.c() == "{" and not arg and name and name.lower() in ("foreach", "where"):
                    e = self.done(N("Invoke", line, obj=e, name=name, dyn=dyn, args=[self.primary()], static=static), begin)
                else:
                    e = self.done(N("Member", line, obj=e, name=name, dyn=dyn, static=static), begin)
                continue
            if c == "[" or self.has("?[") and e.k == "Var":
                if e.k in ("Num",):
                    return e
                self.i += 1 + (c == "?")
                line = self.ln()
                self.ws(True)
                x = self.expression()
                self.ws(True)
                if self.c() != "]":
                    self.bad("] expected")
                self.i += 1
                e = self.done(N("Index", line, obj=e, x=x), begin)
                continue
            if (self.has("++") or self.has("--")) and not arg:
                op = self.s[self.i:self.i + 2]
                self.i += 2
                return self.done(N("Step", self.ln(), op=op, x=e, before=False), begin)
            if c == "\n" and not arg or c in " \t\r" and c and not arg:
                m = re.compile(r"[ \t\r]*\n\s*(?=\.[A-Za-z]\w*[(.\s])").match(self.s, self.i)
                if m and e.k in ("Invoke", "Member", "Paren", "Var", "Type", "Index"):
                    self.i = m.end()
                    continue
            return e

    def string(self):
        begin, line = self.i, self.ln()
        if self.c() == "@":
            q = self.c(1)
            m = re.compile(r"@" + q + r"[ \t\r]*\n").match(self.s, self.i)
            if not m:
                self.bad("a here-string begins with a new line")
            end = re.compile(r"\n" + q + "@").search(self.s, m.end() - 1)
            if not end:
                raise Bad(f"line {line}: a here-string without its end")
            a, b = m.end(), max(end.start(), m.end())
            body = self.s[a:b]
            self.i = end.end()
            parts = [body] if q == "'" else self.pieces(a, b, True)
            return self.done(N("Str", line, value=body if q == "'" else self.fixed(parts), parts=parts, q=q, here=True), begin)
        q = self.c()
        j = self.i + 1
        if q == "'":
            while True:
                j = self.s.find("'", j)
                if j < 0:
                    raise Bad(f"line {line}: a single quote without its end")
                if self.s[j + 1:j + 2] == "'":
                    j += 2
                    continue
                break
            value = self.s[self.i + 1:j].replace("''", "'")
            self.i = j + 1
            return self.done(N("Str", line, value=value, parts=[value], q=q, here=False), begin)
        while True:
            if j >= self.n:
                raise Bad(f"line {line}: a double quote without its end")
            c = self.s[j]
            if c == "`":
                j += 2
                continue
            if c == "$" and self.s[j + 1:j + 2] == "(":
                save, self.i = self.i, j + 2
                self.inner(")")
                j, self.i = self.i, save
                continue
            if c == '"':
                if self.s[j + 1:j + 2] == '"':
                    j += 2
                    continue
                break
            j += 1
        parts = self.pieces(self.i + 1, j, False)
        self.i = j + 1
        return self.done(N("Str", line, value=self.fixed(parts), parts=parts, q=q, here=False), begin)

    @staticmethod
    def fixed(parts):
        return "".join(parts) if all(isinstance(p, str) for p in parts) else None

    def pieces(self, a, b, here):
        """What stands in a text with double quotes: strings, variables and $( )."""
        out, text, save, end = [], [], self.i, self.n
        self.i = a
        while self.i < b:
            c = self.s[self.i]
            if c == "`":
                text.append(ESCAPES.get(self.c(1), self.c(1)))
                self.i += 2
            elif c == '"' and not here and self.c(1) == '"':
                text.append('"')
                self.i += 2
            elif c == "$":
                line, at = self.ln(), self.i
                if self.c(1) == "(":
                    self.i += 2
                    x = self.inner(")")
                    x = self.done(N("Sub", line, body=x), at)
                else:
                    m = re.compile(r"\$(?:\{([^}]*)\}|((?:\w+:(?=\w))?\w+|[$?^])|)").match(self.s, self.i)
                    full = m[1] if m[1] is not None else m[2]
                    if not full:
                        text.append("$")
                        self.i += 1
                        continue
                    self.i = m.end()
                    scope, _, name = full.rpartition(":")
                    x = self.done(N("Var", line, name=name, low=name.lower(), scope=scope.lower(), inside=True), at)
                    x.after = self.s[self.i:self.i + 1]
                if text:
                    out.append("".join(text))
                    text = []
                out.append(x)
            else:
                text.append(c)
                self.i += 1
        if text or not out:
            out.append("".join(text))
        self.i, self.n = save, end
        return out


def link(unit):
    stack = [(unit.body, None, None)]
    while stack:
        n, up, home = stack.pop()
        n.up, n.home = up, home
        if n.k == "Func":
            unit.funcs.setdefault(n.name.lower(), n)
            home = n
        for x in n.children():
            stack.append((x, n, home))


def parse(path, source, line=1):
    unit = Unit(path, source)
    text = source.translate(SAME)
    p = Parser(unit, text, line)
    unit.body = p.block(closed=False, top=True)
    unit.param = unit.body.param
    unit.requires = re.findall(r"(?im)^\s*#requires\s+(.+?)\s*$", source)
    link(unit)
    return unit


def show(unit, n, limit=120):
    if n is None:
        return ""
    t = re.sub(r"\s+", " ", unit.source[n.pos - 0:getattr(n, "stop", n.pos)]) if getattr(n, "stop", 0) else n.k
    return t if len(t) <= limit else t[:limit - 3] + "..."
