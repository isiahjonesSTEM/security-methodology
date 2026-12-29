#!/usr/bin/env python3
"""Read JavaScript and TypeScript source into a tree, without running it. Covers ECMAScript 3 to 2027, TypeScript, JSX,
Flow annotations, decorators and what old engines accept (HTML comments, octal numbers, with).

  python3 jsmodel.py FILE        print the tree

The tree uses short names: Id, Num, Str, Tpl, Re, Arr, Obj, Prop, Fn, Class, Member, Un, Upd, Bin, Log, Asg, Cond, Call, New, Mem,
Spread, Yield, Await, Seq, This, Super, Meta, Imp, Jsx, As, NonNull and the statements Var, Dtor, Expr, Block, If, For, ForIn, ForOf,
While, Do, Ret, Break, Cont, Throw, Try, Switch, Case, Label, Empty, Debugger, Import, Export, With, Iface, Alias, Enum, Space.
"""
import re
import sys

KEYWORDS = {"break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do", "else", "export", "extends", "finally", "for", "function", "if", "import", "in", "instanceof", "new", "return", "super", "switch", "this", "throw", "try", "typeof", "var", "void", "while", "with", "null", "true", "false", "enum"}
PUNCT = sorted(["{", "}", "(", ")", "[", "]", ";", ",", "<", ">", "<=", ">=", "==", "!=", "===", "!==", "+", "-", "*", "%", "**", "++", "--", "<<", ">>", ">>>", "&", "|", "^", "!", "~", "&&", "||", "??", "?", "?.", ":", "=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=", "??=", "=>", ".", "...", "/", "@", "#"], key=len, reverse=True)
IDENT = r"(?:[A-Za-z_$\u00aa-\U0010ffff\u200c\u200d]|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})(?:[\w$\u00aa-\U0010ffff\u200c\u200d]|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})*"
TOKEN = re.compile(rf"(?P<num>0[xX][0-9a-fA-F_]+n?|0[oO][0-7_]+n?|0[bB][01_]+n?|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d[\d_]*)?n?)|(?P<name>#?{IDENT})|(?P<str>\"(?:[^\"\\\n]|\\(?:\r\n|[\s\S]))*\"|'(?:[^'\\\n]|\\(?:\r\n|[\s\S]))*')|(?P<tpl>`)|(?P<p>{'|'.join(re.escape(x) for x in PUNCT)})")
GAP = re.compile(r"(?:[ \t\r\f\v\u00a0\ufeff\u1680\u2000-\u200a\u202f\u205f\u3000]+|[\n\u2028\u2029]|//[^\n\u2028\u2029]*|/\*[\s\S]*?\*/|<!--[^\n]*)+")
BINARY = {"??": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "===": 7, "!==": 7, "<": 8, ">": 8, "<=": 8, ">=": 8, "instanceof": 8, "in": 8, "<<": 9, ">>": 9, ">>>": 9, "+": 10, "-": 10, "*": 11, "/": 11, "%": 11, "**": 12}
ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=", "??="}
MODS = {"public", "private", "protected", "readonly", "static", "abstract", "override", "declare", "accessor", "async"}


class Wrong(ValueError):
    """The text at this place is not what was expected."""


class N:
    """One node. k is the kind; start and end are places in the text."""
    def __init__(self, k, start, line, **kw):
        self.k, self.start, self.end, self.line, self.end_line = k, start, start, line, line
        self.__dict__.update(kw)

    def __repr__(self):
        return f"{self.k}@{self.line}"


class Tok:
    __slots__ = ("t", "v", "start", "end", "nl", "line")

    def __init__(self, t, v, start, end, nl, line):
        self.t, self.v, self.start, self.end, self.nl, self.line = t, v, start, end, nl, line


ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def unescape(s):
    def one(m):
        x = m[1]
        try:
            if x[0] == "u":
                return chr(int(x[1:].strip("{}"), 16))
            if x[0] == "x" and len(x) == 3:
                return chr(int(x[1:], 16))
        except (ValueError, OverflowError):
            return x
        if re.fullmatch(r"[0-7]{1,3}", x) and x != "0":
            return chr(int(x, 8))
        return "" if x[0] in "\r\n" else ESC.get(x[0], x)
    if "\\" not in s:
        return s
    return re.sub(r"\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[0-7]{1,3}|\r\n|[\s\S])", one, s)


class Parser:
    def __init__(self, text, ts=False, jsx=True, flow=False):
        self.s, self.ts, self.jsx, self.flow = text, ts or flow, jsx, flow
        self.i, self.memo, self.problems = 0, {}, []
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.gaps = set()
        self.last_end, self.depth, self.no_in, self.no_arrow_type = 0, 0, False, 0
        self.fn = []

    # ------------------------------------------------ tokens
    def line_of(self, at):
        lo, hi = 0, len(self.starts)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.starts[mid] <= at:
                lo = mid + 1
            else:
                hi = mid
        return lo

    def tok(self, at=None):
        at = self.i if at is None else at
        got = self.memo.get(at)
        if got is not None:
            return got
        s, i, nl = self.s, at, False
        m = GAP.match(s, i)
        if m:
            if "/" in m[0] or "<!--" in m[0]:
                self.gaps.add(m.span())
            nl, i = "\n" in m[0] or "\u2028" in m[0] or "\u2029" in m[0], m.end()
        if (nl or at == 0) and s.startswith("-->", i):                # the end of an HTML comment, as browsers accept it
            e = s.find("\n", i)
            i = len(s) if e < 0 else e
            m = GAP.match(s, i)
            i, nl = (m.end() if m else i), True
        if i >= len(s):
            t = Tok("eof", "", len(s), len(s), nl, len(self.starts))
        else:
            m = TOKEN.match(s, i)
            if not m:
                t = Tok("bad", s[i], i, i + 1, nl, self.line_of(i))
            else:
                kind, v = m.lastgroup, m[0]
                if kind == "p" and v == "?." and i + 2 < len(s) and s[i + 2].isdigit():
                    v = "?"
                if kind == "name" and "\\" in v:
                    v = unescape(v)
                t = Tok("key" if kind == "name" and v in KEYWORDS else kind, v, i, i + len(m[0]) if v != "?" else i + 1, nl, self.line_of(i))
        self.memo[at] = t
        return t

    def next(self):
        t = self.tok()
        self.i = self.last_end = t.end
        return t

    def ahead(self, n=1):
        """The token n places after the current one."""
        t = self.tok()
        for _ in range(n):
            t = self.tok(t.end)
        return t

    def at(self, *vs):
        t = self.tok()
        return t.v in vs and t.t in ("p", "key", "name")

    def eat(self, v):
        t = self.tok()
        if t.v == v and t.t in ("p", "key", "name"):
            self.i = self.last_end = t.end
            return True
        return False

    def want(self, v):
        t = self.tok()
        if t.v == v and t.t in ("p", "key", "name"):
            self.i = self.last_end = t.end
            return t
        if v == ">" and t.t == "p" and t.v[0] == ">" and len(t.v) > 1:        # closing two type lists at once
            self.i = self.last_end = t.start + 1
            return t
        raise Wrong(f"line {t.line}: '{v}' expected, '{t.v[:20]}' found")

    def new(self, k, t=None, **kw):
        t = t or self.tok()
        return N(k, t.start, t.line, **kw)

    def done(self, n):
        n.end = self.last_end
        n.end_line = self.line_of(max(n.end - 1, 0)) if n.end else n.line
        return n

    def semi(self):
        t = self.tok()
        if t.t == "p" and t.v == ";":
            self.next()
        elif not (t.nl or t.t == "eof" or t.v == "}"):
            raise Wrong(f"line {t.line}: ';' expected, '{t.v[:20]}' found")

    def attempt(self, f):
        i, e = self.i, self.last_end
        try:
            return f()
        except Wrong:
            self.i, self.last_end = i, e
            return None

    # ------------------------------------------------ program
    def program(self):
        root = N("Program", 0, 1, body=[])
        if self.s.startswith("#!"):
            self.i = max(self.s.find("\n"), 0) or len(self.s)
        while self.tok().t != "eof":
            before = self.i
            try:
                root.body.append(self.statement())
            except (Wrong, RecursionError) as exc:
                self.problems.append(str(exc) if isinstance(exc, Wrong) else "too deep")
                self.recover(before)
        root.end, root.end_line = len(self.s), len(self.starts)
        return root

    def recover(self, before):
        """Go on at the next line that begins like a statement."""
        at = max(self.tok().start, before + 1)
        m = re.compile(r"\n(?=(?:export|import|function|async|class|const|let|var|if|for|while|return|module|exports|describe|\}|[A-Za-z_$][\w$.]*\s*[=(]))").search(self.s, at)
        self.i = self.last_end = m.end() if m else len(self.s)
        if self.at("}"):
            self.next()

    def block(self):
        n = self.new("Block", body=[])
        self.want("{")
        while not self.at("}"):
            if self.tok().t == "eof":
                raise Wrong(f"line {n.line}: block is never closed")
            before = self.i
            try:
                n.body.append(self.statement())
            except Wrong as exc:
                if len(self.problems) > 60:
                    raise
                self.problems.append(str(exc))
                self.i = self.last_end = max(self.i, before + 1)
                self.skip_to_line(before)
        self.want("}")
        return self.done(n)

    def skip_to_line(self, before):
        depth = 0
        while True:
            t = self.tok()
            if t.t == "eof":
                return
            if t.nl and depth <= 0 and t.start > before + 1 and t.v not in (")", "]", ",", "."):
                return
            if t.v in "([{" and t.t == "p":
                depth += 1
            elif t.v in ")]}" and t.t == "p":
                if depth <= 0 and t.v == "}":
                    return
                depth -= 1
            if t.t == "tpl":
                self.i = t.start
                try:
                    self.template()
                    continue
                except Wrong:
                    self.i = t.end
            self.next()

    def statement(self):
        t = self.tok()
        v = t.v
        if t.t == "p":
            if v == "{":
                return self.block()
            if v == ";":
                n = self.new("Empty")
                self.next()
                return self.done(n)
            if v == "@":
                marks = self.decorators()
                n = self.statement()
                (n.decl if n.k == "Export" and getattr(n, "decl", None) is not None else n).marks = marks
                return n
        elif t.t == "key":
            f = getattr(self, "s_" + v, None)
            if f and not (v == "import" and self.ahead().v in ("(", ".")):
                return f()
            if v == "const":
                if self.ahead().v == "enum" and self.ts:
                    self.next()
                    return self.enum()
                return self.var()
            if v == "enum" and self.ts:
                return self.enum()
        elif t.t == "name":
            a = self.ahead()
            if v == "let" and (a.t == "name" or a.v in ("[", "{") or a.t == "key" and a.v not in ("in", "instanceof")):
                return self.var()
            if v == "async" and a.v == "function" and not a.nl:
                return self.function(decl=True)
            if v in ("using", "await") and self.is_using():
                return self.var()
            if a.v == ":" and a.t == "p":
                n = self.new("Label", name=v)
                self.next()
                self.next()
                n.body = self.statement()
                return self.done(n)
            if self.ts and not a.nl:
                got = self.ts_statement(v, a)
                if got is not None:
                    return got
        n = self.new("Expr")
        n.e = self.expression()
        self.semi()
        return self.done(n)

    def is_using(self):
        k = 1 if self.tok().v == "await" else 0
        a = self.tok() if not k else self.ahead()
        b = self.ahead(k + 1)
        return a.v == "using" and b.t == "name" and not b.nl and b.v not in ("in", "of", "instanceof")

    def ts_statement(self, v, a):
        if v in ("type", "opaque") and a.t == "name" and self.ahead(2).v in ("=", "<"):
            n = self.new("Alias", name=a.v)
            self.next()
            self.next()
            if self.at("<"):
                self.type_params()
            self.want("=")
            n.type = self.type()
            self.semi()
            return self.done(n)
        if v == "interface" and a.t in ("name",):
            n = self.new("Iface", name=a.v)
            self.next()
            self.next()
            if self.at("<"):
                self.type_params()
            if self.eat("extends"):
                while True:
                    self.type()
                    if not self.eat(","):
                        break
            n.type = self.type()
            return self.done(n)
        if v in ("namespace", "module") and (a.t == "name" or a.t == "str") or v == "global" and a.v == "{":
            n = self.new("Space", name=a.v, body=None)
            self.next()
            if v != "global":
                self.next()
                while self.eat("."):
                    self.next()
            if self.at("{"):
                n.body = self.block()
            else:
                self.semi()
            return self.done(n)
        if v == "declare" and (a.t in ("name", "key")) and a.v not in ("in", "instanceof"):
            self.next()
            n = self.statement()
            n.declared = True
            return n
        if v == "abstract" and a.v == "class":
            self.next()
            return self.s_class()
        return None

    def decorators(self):
        out = []
        while self.at("@"):
            n = self.new("Mark")
            self.next()
            if self.at("("):
                self.next()
                n.e = self.expression()
                self.want(")")
            else:
                n.e = self.subscripts(self.primary(), no_index=True)
            out.append(self.done(n))
        return out

    # ------------------------------------------------ statements
    def var(self, in_for=False):
        n = self.new("Var", kind=self.tok().v, decls=[])
        if self.next().v == "await":
            n.kind = "await using"
            self.next()
        while True:
            d = self.new("Dtor", init=None, type=None)
            d.id = self.pattern()
            if self.ts:
                if self.eat("!"):
                    pass
                if self.eat(":"):
                    d.type = self.type()
            if self.eat("="):
                d.init = self.assign()
            n.decls.append(self.done(d))
            if not self.eat(","):
                break
        if not in_for:
            self.semi()
        return self.done(n)

    s_var = var

    def s_function(self):
        return self.function(decl=True)

    def s_class(self):
        return self.klass(decl=True)

    def s_if(self):
        n = self.new("If", other=None)
        self.next()
        self.want("(")
        n.test = self.expression()
        self.want(")")
        n.then = self.statement()
        if self.eat("else"):
            n.other = self.statement()
        return self.done(n)

    def s_for(self):
        t = self.tok()
        self.next()
        wait = self.eat("await")
        self.want("(")
        init, a = None, self.tok()
        old, self.no_in = self.no_in, True
        try:
            if a.v in ("var", "const") or a.v == "let" and (self.ahead().t == "name" and self.ahead().v != "of" or self.ahead().v in ("[", "{", "of")) or a.v in ("using", "await") and a.t == "name" and self.is_using():
                init = self.var(in_for=True)
            elif a.v != ";":
                init = self.expression()
        finally:
            self.no_in = old
        if self.at("of") and init is not None:
            self.next()
            n = N("ForOf", t.start, t.line, left=init, wait=wait)
            n.right = self.assign()
        elif self.at("in") and init is not None:
            self.next()
            n = N("ForIn", t.start, t.line, left=init)
            n.right = self.expression()
        else:
            n = N("For", t.start, t.line, init=init, test=None, step=None)
            self.want(";")
            if not self.at(";"):
                n.test = self.expression()
            self.want(";")
            if not self.at(")"):
                n.step = self.expression()
        self.want(")")
        n.body = self.statement()
        return self.done(n)

    def s_while(self):
        n = self.new("While")
        self.next()
        self.want("(")
        n.test = self.expression()
        self.want(")")
        n.body = self.statement()
        return self.done(n)

    def s_with(self):
        n = self.new("With")
        self.next()
        self.want("(")
        n.obj = self.expression()
        self.want(")")
        n.body = self.statement()
        return self.done(n)

    def s_do(self):
        n = self.new("Do")
        self.next()
        n.body = self.statement()
        self.want("while")
        self.want("(")
        n.test = self.expression()
        self.want(")")
        self.eat(";")
        return self.done(n)

    def s_return(self):
        n = self.new("Ret", e=None)
        self.next()
        t = self.tok()
        if not (t.nl or t.v in (";", "}") and t.t == "p" or t.t == "eof"):
            n.e = self.expression()
        self.semi()
        return self.done(n)

    def s_break(self):
        n = self.new("Break" if self.tok().v == "break" else "Cont", label=None)
        self.next()
        t = self.tok()
        if t.t == "name" and not t.nl:
            n.label = self.next().v
        self.semi()
        return self.done(n)

    s_continue = s_break

    def s_throw(self):
        n = self.new("Throw")
        self.next()
        n.e = self.expression()
        self.semi()
        return self.done(n)

    def s_try(self):
        n = self.new("Try", param=None, handler=None, final=None)
        self.next()
        n.body = self.block()
        if self.eat("catch"):
            if self.eat("("):
                n.param = self.pattern()
                if self.ts and self.eat(":"):
                    n.ptype = self.type()
                self.want(")")
            n.handler = self.block()
        if self.eat("finally"):
            n.final = self.block()
        if n.handler is None and n.final is None:
            raise Wrong(f"line {n.line}: try without catch")
        return self.done(n)

    def s_switch(self):
        n = self.new("Switch", cases=[])
        self.next()
        self.want("(")
        n.e = self.expression()
        self.want(")")
        self.want("{")
        while not self.eat("}"):
            c = self.new("Case", test=None, body=[])
            if self.eat("default"):
                pass
            else:
                self.want("case")
                c.test = self.expression()
            self.want(":")
            while not self.at("case", "default", "}"):
                if self.tok().t == "eof":
                    raise Wrong(f"line {n.line}: switch is never closed")
                c.body.append(self.statement())
            n.cases.append(self.done(c))
        return self.done(n)

    def s_debugger(self):
        n = self.new("Debugger")
        self.next()
        self.semi()
        return self.done(n)

    def name_or_text(self):
        t = self.next()
        if t.t == "str":
            return unescape(t.v[1:-1])
        if t.t in ("name", "key"):
            return t.v
        raise Wrong(f"line {t.line}: name expected, '{t.v[:20]}' found")

    def s_import(self):
        n = self.new("Import", names=[], source=None, type_only=False, assert_=None)
        self.next()
        t = self.tok()
        if t.t == "str":
            n.source = unescape(self.next().v[1:-1])
            return self.import_end(n)
        if t.v in ("type", "typeof") and (self.ahead().v in ("{", "*") or self.ahead().t == "name" and self.ahead().v != "from" or self.ahead().v == "from" and self.ahead(2).v == "from"):
            self.next()
            n.type_only = True
        elif t.v in ("defer", "source") and self.ahead().v != "from" and self.ahead().v != ",":
            self.next()
        if self.tok().t == "name":
            name = self.next().v
            n.names.append(("default", name))
            if self.at("=") and self.ts:                    # import fs = require("fs")
                self.next()
                e = self.assign()
                self.semi()
                v = N("Var", n.start, n.line, kind="const", decls=[N("Dtor", n.start, n.line, id=N("Id", n.start, n.line, name=name), init=e, type=None)])
                self.done(v.decls[0])
                return self.done(v)
            self.eat(",")
        if self.eat("*"):
            self.want("as")
            n.names.append(("*", self.next().v))
        elif self.eat("{"):
            while not self.eat("}"):
                kind = self.at("type") and self.ahead().v not in (",", "}", "as") or self.at("typeof")
                if kind:
                    self.next()
                a = self.name_or_text()
                b = self.name_or_text() if self.eat("as") else a
                if not kind:
                    n.names.append((a, b))
                if not self.eat(","):
                    self.want("}")
                    break
        self.want("from")
        n.source = self.name_or_text()
        return self.import_end(n)

    def import_end(self, n):
        t = self.tok()
        if t.v == "with" and self.ahead().v == "{" or t.v == "assert" and not t.nl:
            self.next()
            n.assert_ = self.primary()
        self.semi()
        return self.done(n)

    def s_export(self):
        n = self.new("Export", names=[], source=None, decl=None, default=False)
        self.next()
        if self.eat("default"):
            n.default = True
            t = self.tok()
            if t.v == "function" or t.v == "async" and self.ahead().v == "function" and not self.ahead().nl:
                n.decl = self.function(decl=True)
            elif t.v == "class" or t.v == "abstract" and self.ahead().v == "class":
                self.eat("abstract")
                n.decl = self.klass(decl=True)
            elif t.v == "@":
                marks = self.decorators()
                n.decl = self.klass(decl=True)
                n.decl.marks = marks
            elif t.v == "interface" and self.ts:
                n.decl = self.statement()
            else:
                n.decl = self.assign()
                self.semi()
            return self.done(n)
        if self.at("=") and self.ts:                        # export = x
            self.next()
            n.default, n.decl = True, self.expression()
            self.semi()
            return self.done(n)
        if self.at("as") and self.ts:
            while not self.tok().nl and not self.at(";") and self.tok().t != "eof":
                self.next()
            self.eat(";")
            return self.done(n)
        if self.at("type") and self.ahead().v in ("{", "*"):
            self.next()
            n.type_only = True
        if self.eat("*"):
            n.names.append(("*", self.name_or_text() if self.eat("as") else "*"))
            self.want("from")
            n.source = self.name_or_text()
            return self.import_end(n)
        if self.eat("{"):
            while not self.eat("}"):
                if self.at("type") and self.ahead().v not in (",", "}", "as"):
                    self.next()
                a = self.name_or_text()
                n.names.append((a, self.name_or_text() if self.eat("as") else a))
                if not self.eat(","):
                    self.want("}")
                    break
            if self.eat("from"):
                n.source = self.name_or_text()
                return self.import_end(n)
            self.semi()
            return self.done(n)
        n.decl = self.statement()
        return self.done(n)

    def enum(self):
        n = self.new("Enum", members=[])
        self.want("enum")
        n.name = self.next().v
        self.want("{")
        while not self.eat("}"):
            t = self.tok()
            if t.v == "[":
                self.next()
                key = self.next().v
                self.want("]")
            else:
                key = self.name_or_text()
            n.members.append((key, self.assign() if self.eat("=") else None))
            if not self.eat(","):
                self.want("}")
                break
        return self.done(n)

    # ------------------------------------------------ functions and classes
    def function(self, decl=False):
        n = self.new("Fn", name=None, params=[], body=None, asyn=False, gen=False, arrow=False, decl=decl, method=None, rtype=None)
        n.asyn = self.eat("async")
        self.want("function")
        n.gen = self.eat("*")
        if self.tok().t == "name" or self.tok().v in ("await", "yield"):
            n.name = self.next().v
        return self.function_rest(n)

    def function_rest(self, n):
        if self.ts and self.at("<"):
            self.type_params()
        self.want("(")
        n.params = self.params()
        if self.ts and self.eat(":"):
            n.rtype = self.type(ret=True)
        if self.at("{"):
            old, self.no_in = self.no_in, False
            n.body = self.block()
            self.no_in = old
        elif self.ts:
            self.semi() if not self.at(",") else None
        else:
            self.want("{")
        return self.done(n)

    def params(self):
        out = []
        old, self.no_in = self.no_in, False
        while not self.eat(")"):
            marks = self.decorators() if self.at("@") else []
            mods = []
            while self.ts and self.tok().v in MODS and self.tok().t == "name" and (self.ahead().t == "name" or self.ahead().v in ("{", "[")):
                mods.append(self.next().v)
            p = self.new("Param", init=None, type=None, rest=False, opt=False, marks=marks, mods=mods)
            p.rest = self.eat("...")
            if self.at("this"):
                p.id = self.new("Id", name="this")
                self.next()
                self.done(p.id)
            else:
                p.id = self.pattern()
            if self.ts:
                p.opt = self.eat("?")
                if self.eat(":"):
                    p.type = self.type()
            if self.eat("="):
                p.init = self.assign()
            out.append(self.done(p))
            if not self.eat(","):
                self.want(")")
                break
        self.no_in = old
        return out

    def pattern(self):
        t = self.tok()
        if t.v == "[" and t.t == "p":
            n = self.new("ArrP", items=[])
            self.next()
            while not self.eat("]"):
                if self.eat(","):
                    n.items.append(None)
                    continue
                n.items.append(self.pattern_item())
                if not self.eat(","):
                    self.want("]")
                    break
            return self.done(n)
        if t.v == "{" and t.t == "p":
            n = self.new("ObjP", props=[])
            self.next()
            while not self.eat("}"):
                p = self.new("PropP", key=None, computed=False, value=None, init=None, rest=False)
                if self.eat("..."):
                    p.rest, p.value = True, self.pattern()
                else:
                    if self.eat("["):
                        p.computed, p.key = True, self.assign()
                        self.want("]")
                    else:
                        k = self.next()
                        if k.t == "bad" or k.t == "p":
                            raise Wrong(f"line {k.line}: name expected, '{k.v[:20]}' found")
                        p.key = unescape(k.v[1:-1]) if k.t == "str" else k.v
                        p.value = N("Id", k.start, k.line, name=p.key)
                        self.done(p.value)
                    if self.eat(":"):
                        p.value = self.pattern()
                    elif p.computed:
                        self.want(":")
                    if self.eat("="):
                        p.init = self.assign()
                n.props.append(self.done(p))
                if not self.eat(","):
                    self.want("}")
                    break
            return self.done(n)
        if t.t == "name" or t.t == "key" and t.v in ("enum",):
            n = self.new("Id", name=self.next().v)
            n.start, n.line = t.start, t.line
            return self.done(n)
        raise Wrong(f"line {t.line}: name expected, '{t.v[:20]}' found")

    def pattern_item(self):
        rest = self.eat("...")
        p = self.new("PropP", key=None, computed=False, init=None, rest=rest)
        p.value = self.pattern()
        if self.eat("="):
            p.init = self.assign()
        return self.done(p)

    def klass(self, decl=False):
        n = self.new("Class", name=None, base=None, members=[], decl=decl, marks=[], bases=[])
        self.want("class")
        if self.tok().t == "name" and self.tok().v != "implements":
            n.name = self.next().v
        if self.ts and self.at("<"):
            self.type_params()
        if self.eat("extends"):
            n.base = self.subscripts(self.primary())
            if self.ts and self.at("<"):
                self.type_args()
        if self.ts and self.eat("implements"):
            while True:
                n.bases.append(self.type())
                if not self.eat(","):
                    break
        self.want("{")
        while not self.eat("}"):
            if self.eat(";"):
                continue
            n.members.append(self.member())
        return self.done(n)

    def member(self):
        marks = self.decorators() if self.at("@") else []
        m = self.new("Member", key=None, computed=False, static=False, kind="field", value=None, mods=set(), marks=marks, type=None)
        gen = asyn = False
        while True:
            t, a = self.tok(), self.ahead()
            if t.t in ("name", "key") and t.v in MODS | {"get", "set"} and not (a.t == "p" and a.v in ("(", "=", ";", "}", "?", "!", ":", "<", ",")) and not (a.nl and t.v not in MODS - {"async", "accessor"}):
                self.next()
                if t.v == "static" and self.at("{"):
                    m.kind, m.static, m.value = "block", True, self.block()
                    return self.done(m)
                if t.v in ("get", "set"):
                    m.kind = t.v
                elif t.v == "async":
                    asyn = True
                else:
                    m.mods.add(t.v)
                    m.static = m.static or t.v == "static"
                continue
            break
        gen = self.eat("*")
        self.key(m)
        if self.ts:
            if self.eat("?"):
                m.mods.add("optional")
            elif self.eat("!"):
                m.mods.add("definite")
        if self.at("(") or self.at("<") and self.ts:
            f = self.new("Fn", name=m.key if isinstance(m.key, str) else None, asyn=asyn, gen=gen, arrow=False, decl=False, method=m, rtype=None, body=None, params=[])
            f.start, f.line = m.start, m.line
            m.value = self.function_rest(f)
            if m.kind == "field":
                m.kind = "constructor" if m.key == "constructor" and not m.static else "method"
            return self.done(m)
        if self.ts and self.eat(":"):
            m.type = self.type()
        if self.eat("="):
            m.value = self.assign()
        self.semi()
        return self.done(m)

    def key(self, m):
        t = self.tok()
        if t.v == "[" and t.t == "p":
            self.next()
            m.computed, m.key = True, self.free(self.assign)
            if self.ts and self.eat(":"):                    # index signature
                self.type()
            self.want("]")
        elif t.t in ("name", "key", "num"):
            m.key = self.next().v
        elif t.t == "str":
            m.key = unescape(self.next().v[1:-1])
        else:
            raise Wrong(f"line {t.line}: name of a member expected, '{t.v[:20]}' found")

    # ------------------------------------------------ expressions
    def expression(self):
        e = self.assign()
        if self.at(","):
            n = N("Seq", e.start, e.line, items=[e])
            while self.eat(","):
                n.items.append(self.assign())
            return self.done(n)
        return e

    def arrow(self):
        t, a = self.tok(), self.ahead()
        asyn = t.v == "async" and t.t == "name" and not a.nl and (a.t == "name" or a.v in ("(", "<")) and a.v != "=>"
        x = a if asyn else t
        if x.t == "name" and (self.ahead(2) if asyn else a).v == "=>":
            n = self.new("Fn", name=None, asyn=asyn, gen=False, arrow=True, decl=False, method=None, rtype=None, params=[])
            if asyn:
                self.next()
            p = self.new("Param", init=None, type=None, rest=False, opt=False, marks=[], mods=[])
            p.id = self.pattern()
            n.params = [self.done(p)]
            return self.arrow_body(n)
        if x.v == "(" or x.v == "<" and self.ts:
            if x.v == "(" and not self.arrow_likely(x):
                return None

            def full():
                n = self.new("Fn", name=None, asyn=asyn, gen=False, arrow=True, decl=False, method=None, rtype=None)
                if asyn:
                    self.next()
                if self.at("<"):
                    self.type_params()
                self.want("(")
                n.params = self.params()
                if self.ts and self.eat(":"):
                    n.rtype = self.type(ret=True)
                if not self.at("=>") or self.tok().nl:
                    raise Wrong("no arrow")
                return n
            n = self.attempt(full)
            if n is not None:
                return self.arrow_body(n)
        return None

    def arrow_likely(self, x):
        """After the closing bracket there must be => or, in TypeScript, a colon."""
        got = self.memo.get(("arrow", x.start))
        if got is None:
            depth, at, got = 0, x.start, False
            for _ in range(4000):
                t = self.tok(at)
                if t.t in ("eof", "bad"):
                    break
                if t.t == "tpl":
                    i, e = self.i, self.last_end
                    self.i = t.start
                    try:
                        self.template()
                        at = self.i
                    except Wrong:
                        at = t.end
                    self.i, self.last_end = i, e
                    continue
                if t.t == "p":
                    if t.v in "([{":
                        depth += 1
                    elif t.v in ")]}":
                        depth -= 1
                        if depth == 0:
                            n = self.tok(t.end)
                            got = n.v == "=>" or self.ts and n.v == ":"
                            break
                    elif t.v in ("/", "/="):                 # a pattern may hold brackets
                        i, e = self.i, self.last_end
                        self.i = t.start
                        m = self.regex_here()
                        self.i, self.last_end = i, e
                        prev = self.s[max(0, t.start - 60):t.start].rstrip()
                        if m and (not prev or prev[-1] in "(,=:[!&|?{};+" or prev.endswith("return")):
                            at = m
                            continue
                at = t.end
            self.memo[("arrow", x.start)] = got
        return got

    def arrow_body(self, n):
        self.want("=>")
        if self.at("{"):
            old, self.no_in = self.no_in, False
            n.body = self.block()
            self.no_in = old
        else:
            n.body = self.assign()
        return self.done(n)

    def assign(self):
        self.depth += 1
        try:
            if self.depth > 900:
                raise Wrong(f"line {self.tok().line}: nested too deep")
            t = self.tok()
            if t.t == "name" or t.v in ("(", "<"):
                n = self.arrow()
                if n is not None:
                    return n
            if t.v == "yield" and self.ahead().v not in ("=", ".", ")", ":") or t.v == "yield" and self.ahead().v == ")":
                n = self.new("Yield", e=None, star=False)
                self.next()
                a = self.tok()
                if not a.nl and a.v not in (")", "]", "}", ",", ";", ":", "in", "of") and a.t != "eof":
                    n.star = self.eat("*")
                    n.e = self.assign()
                return self.done(n)
            left = self.conditional()
            o = self.tok()
            if o.t == "p" and o.v in ASSIGN:
                self.next()
                n = N("Asg", left.start, left.line, op=o.v, left=left)
                n.right = self.assign()
                return self.done(n)
            return left
        finally:
            self.depth -= 1

    def conditional(self):
        test = self.binary(0)
        if self.at("?") and self.tok().t == "p":
            self.next()
            n = N("Cond", test.start, test.line, test=test)
            old, self.no_in = self.no_in, False
            n.a = self.assign()
            self.no_in = old
            self.want(":")
            n.b = self.assign()
            return self.done(n)
        return test

    def binary(self, low):
        left = self.unary()
        while True:
            t = self.tok()
            if self.ts and t.t == "name" and t.v in ("as", "satisfies") and not t.nl and low < 8.5:
                self.next()
                n = N("As", left.start, left.line, e=left, how=t.v)
                n.type = self.type()
                left = self.done(n)
                continue
            p = BINARY.get(t.v) if t.t == "p" or t.v in ("in", "instanceof") and t.t == "key" else None
            if p is None or p <= low or t.v == "in" and self.no_in:
                return left
            self.next()
            right = self.binary(p - 1 if t.v == "**" else p)
            left = self.done(N("Log" if t.v in ("&&", "||", "??") else "Bin", left.start, left.line, op=t.v, a=left, b=right))

    def unary(self):
        t = self.tok()
        if t.t == "p" and t.v in ("!", "~", "+", "-") or t.t == "key" and t.v in ("typeof", "void", "delete"):
            n = self.new("Un", op=t.v)
            self.next()
            n.e = self.unary()
            return self.done(n)
        if t.t == "p" and t.v in ("++", "--"):
            n = self.new("Upd", op=t.v, prefix=True)
            self.next()
            n.e = self.unary()
            return self.done(n)
        if t.v == "await" and t.t == "name":
            a = self.ahead()
            if not (a.t == "p" and a.v in (")", "]", "}", ",", ";", "=", ".", ":", "=>", "?", "&&", "||") or a.t == "eof"):
                n = self.new("Await")
                self.next()
                n.e = self.unary()
                return self.done(n)
        if t.v == "<" and self.ts and not self.jsx:
            n = self.new("As", how="cast")
            self.next()
            n.type = self.type()
            self.want(">")
            n.e = self.unary()
            return self.done(n)
        e = self.subscripts(self.primary())
        t = self.tok()
        if t.t == "p" and t.v in ("++", "--") and not t.nl:
            self.next()
            return self.done(N("Upd", e.start, e.line, op=t.v, prefix=False, e=e))
        return e

    def subscripts(self, e, no_call=False, no_index=False):
        while True:
            t = self.tok()
            if t.t == "tpl":
                q = self.template()
                e = self.done(N("Tag", e.start, e.line, tag=e, quasi=q))
                continue
            if t.t != "p":
                return e
            if t.v == "." or t.v == "?.":
                self.next()
                opt, a = t.v == "?.", self.tok()
                if opt and a.v == "(":
                    self.next()
                    e = N("Call", e.start, e.line, f=e, args=self.args(), opt=True)
                elif opt and a.v == "[":
                    self.next()
                    e = N("Mem", e.start, e.line, obj=e, prop=self.free(self.expression), computed=True, opt=True)
                    self.want("]")
                elif a.t in ("name", "key"):
                    self.next()
                    e = N("Mem", e.start, e.line, obj=e, prop=a.v, computed=False, opt=opt, at=a.line)
                elif self.ts and opt and a.v == "<":
                    continue
                else:
                    raise Wrong(f"line {a.line}: name expected after '.', '{a.v[:20]}' found")
                self.done(e)
            elif t.v == "[" and not no_index:
                self.next()
                e = N("Mem", e.start, e.line, obj=e, prop=self.free(self.expression), computed=True, opt=False)
                self.want("]")
                self.done(e)
            elif t.v == "(" and not no_call:
                self.next()
                e = self.done(N("Call", e.start, e.line, f=e, args=self.args(), opt=False))
            elif t.v == "!" and self.ts and not t.nl and self.ahead().v != "=":
                self.next()
                e = self.done(N("NonNull", e.start, e.line, e=e))
            elif t.v in ("<", "<<") and self.ts:
                got = self.attempt(lambda: self.call_types(no_call))
                if got is None:
                    return e
                if got == "call":
                    e = self.done(N("Call", e.start, e.line, f=e, args=self.args(), opt=False))
            else:
                return e

    def call_types(self, no_call):
        self.type_args()
        t = self.tok()
        if t.v == "(" and not no_call:
            self.next()
            return "call"
        if t.t == "tpl" or no_call and t.v == "(":
            return "types"
        if t.t == "p" and t.v in (")", "]", "}", ",", ";", ":", ".", "?.", "==", "===", "!=", "!==", "&&", "||", "??", "=") or t.nl or t.t == "eof":
            return "types"
        raise Wrong("not type arguments")

    def free(self, f):
        """Brackets end the limits of the place around them."""
        old, self.no_in = self.no_in, False
        try:
            return f()
        finally:
            self.no_in = old

    def args(self):
        out = []
        old, self.no_in = self.no_in, False
        while not self.eat(")"):
            t = self.tok()
            if t.v == "..." and t.t == "p":
                n = self.new("Spread")
                self.next()
                n.e = self.assign()
                out.append(self.done(n))
            else:
                out.append(self.assign())
            if not self.eat(","):
                self.want(")")
                break
        self.no_in = old
        return out

    def template(self):
        n = self.new("Tpl", texts=[], items=[], raw=[])
        i = self.tok().end
        s, at = self.s, i
        while True:
            if i >= len(s):
                raise Wrong(f"line {n.line}: text in ` is never closed")
            c = s[i]
            if c == "\\":
                i += 2
            elif c == "`":
                n.texts.append(unescape(s[at:i]))
                self.i = self.last_end = i + 1
                return self.done(n)
            elif c == "$" and s.startswith("${", i):
                n.texts.append(unescape(s[at:i]))
                self.i = i + 2
                n.items.append(self.free(self.expression))
                t = self.tok()
                if t.v != "}":
                    raise Wrong(f"line {t.line}: '}}' expected in text, '{t.v[:20]}' found")
                i = at = t.end
            else:
                i += 1

    def regex_here(self):
        s, i = self.s, self.tok().start + 1
        inside = False
        while i < len(s) and s[i] != "\n":
            c = s[i]
            if c == "\\":
                i += 2
                continue
            if c == "[":
                inside = True
            elif c == "]":
                inside = False
            elif c == "/" and not inside:
                m = re.compile(r"[A-Za-z]*").match(s, i + 1)
                return m.end()
            i += 1
        return None

    def primary(self):
        t = self.tok()
        v = t.v
        if t.t == "name":
            if v == "async" and self.ahead().v == "function" and not self.ahead().nl:
                return self.function()
            self.next()
            return self.done(N("Id", t.start, t.line, name=v))
        if t.t == "num":
            self.next()
            return self.done(N("Num", t.start, t.line, text=v, v=number(v)))
        if t.t == "str":
            self.next()
            return self.done(N("Str", t.start, t.line, v=unescape(v[1:-1]), raw=v))
        if t.t == "tpl":
            return self.template()
        if t.t == "key":
            if v in ("this", "super", "null", "true", "false"):
                self.next()
                return self.done(N({"this": "This", "super": "Super", "null": "Null"}.get(v, "Bool"), t.start, t.line, **({"v": v == "true"} if v in ("true", "false") else {})))
            if v == "function":
                return self.function()
            if v == "class":
                return self.klass()
            if v == "new":
                self.next()
                if self.eat("."):
                    self.next()
                    return self.done(N("Meta", t.start, t.line, what="new.target"))
                f = self.subscripts(self.primary(), no_call=True)
                n = N("New", t.start, t.line, f=f, args=[])
                if self.eat("("):
                    n.args = self.args()
                return self.done(n)
            if v == "import":
                self.next()
                if self.eat("."):
                    w = self.next().v
                    if w == "meta":
                        return self.done(N("Meta", t.start, t.line, what="import.meta"))
                self.want("(")
                n = N("Imp", t.start, t.line, args=self.args())
                return self.done(n)
        if t.t == "p":
            if v == "(":
                self.next()
                e = self.free(self.expression)
                if self.flow and self.eat(":"):
                    self.type()
                self.want(")")
                e.paren = True
                return e
            if v == "[":
                n = self.new("Arr", items=[])
                self.next()
                old, self.no_in = self.no_in, False
                while not self.eat("]"):
                    if self.eat(","):
                        n.items.append(None)
                        continue
                    if self.at("..."):
                        x = self.new("Spread")
                        self.next()
                        x.e = self.assign()
                        n.items.append(self.done(x))
                    else:
                        n.items.append(self.assign())
                    if not self.eat(","):
                        self.want("]")
                        break
                self.no_in = old
                return self.done(n)
            if v == "{":
                return self.object()
            if v in ("/", "/="):
                e = self.regex_here()
                if e is None:
                    raise Wrong(f"line {t.line}: pattern is never closed")
                raw = self.s[t.start:e]
                cut = raw.rindex("/")
                self.i = self.last_end = e
                return self.done(N("Re", t.start, t.line, v=raw[1:cut], flags=raw[cut + 1:]))
            if v == "<" and self.jsx:
                return self.element()
            if v == "@":
                marks = self.decorators()
                n = self.klass()
                n.marks = marks
                return n
            if v == "#":
                raise Wrong(f"line {t.line}: '#' is out of place")
        raise Wrong(f"line {t.line}: value expected, '{v[:20]}' found")

    def object(self):
        n = self.new("Obj", props=[])
        self.want("{")
        old, self.no_in = self.no_in, False
        while not self.eat("}"):
            if self.at("..."):
                x = self.new("Spread")
                self.next()
                x.e = self.assign()
                n.props.append(self.done(x))
            else:
                p = self.new("Prop", key=None, computed=False, kind="value", value=None, short=False)
                asyn = gen = False
                t, a = self.tok(), self.ahead()
                if t.t == "name" and t.v in ("get", "set", "async") and not (a.t == "p" and a.v in ("(", ",", ":", "}", "=", "<")):
                    self.next()
                    if t.v == "async":
                        asyn = True
                    else:
                        p.kind = t.v
                gen = self.eat("*")
                k = self.tok()
                self.key(p)
                if self.at("(") or self.ts and self.at("<"):
                    f = self.new("Fn", name=p.key if isinstance(p.key, str) else None, asyn=asyn, gen=gen, arrow=False, decl=False, method=p, rtype=None, body=None, params=[])
                    f.start, f.line = p.start, p.line
                    p.value = self.function_rest(f)
                    p.kind = "method" if p.kind == "value" else p.kind
                elif self.eat(":"):
                    p.value = self.assign()
                else:
                    p.short = True
                    p.value = N("Id", k.start, k.line, name=k.v)
                    self.done(p.value)
                    if self.eat("="):                          # a pattern that is read as a value first
                        p.init = self.assign()
                n.props.append(self.done(p))
            if not self.eat(","):
                self.want("}")
                break
        self.no_in = old
        return self.done(n)

    # ------------------------------------------------ JSX
    def element(self):
        n = self.new("Jsx", tag=None, attrs=[], kids=[])
        self.want("<")
        if self.eat(">"):
            n.tag = ""
        else:
            n.tag = self.jsx_name()
            if self.ts and self.at("<"):
                self.type_args()
            while not self.at(">", "/"):
                if self.eat("{"):
                    self.want("...")
                    x = self.new("Spread")
                    x.e = self.assign()
                    n.attrs.append(self.done(x))
                    self.want("}")
                    continue
                a = self.new("Attr", value=None)
                a.name = self.jsx_name()
                if self.eat("="):
                    t = self.tok()
                    if t.v and t.v[0] in "\"'" or self.s[t.start:t.start + 1] in ("'", '"'):
                        q = self.s[t.start]
                        e = self.s.find(q, t.start + 1)
                        if e < 0:
                            raise Wrong(f"line {t.line}: text is never closed")
                        a.value = N("Str", t.start, t.line, v=self.s[t.start + 1:e], raw=self.s[t.start:e + 1])
                        self.i = self.last_end = e + 1
                        self.done(a.value)
                    elif t.v == "{":
                        self.next()
                        a.value = self.free(self.expression)
                        self.want("}")
                    else:
                        a.value = self.element()
                n.attrs.append(self.done(a))
            if self.eat("/"):
                self.want(">")
                return self.done(n)
            self.want(">")
        s = self.s
        while True:                                            # text and children up to the closing tag
            at = self.i
            m = re.compile(r"[<{]").search(s, at)
            if not m:
                raise Wrong(f"line {n.line}: <{n.tag}> is never closed")
            if s[at:m.start()].strip():
                n.kids.append(N("Text", at, self.line_of(at), v=s[at:m.start()].strip()))
            self.i = m.start()
            if m[0] == "{":
                self.next()
                if self.at("}"):
                    self.next()
                    continue
                if self.eat("..."):
                    pass
                n.kids.append(self.free(self.expression))
                self.want("}")
            elif re.compile(r"<\s*/").match(s, m.start()):
                self.next()
                self.next()
                if not self.at(">"):
                    self.jsx_name()
                self.want(">")
                return self.done(n)
            else:
                n.kids.append(self.element())

    def jsx_name(self):
        m = re.compile(r"\s*([\w$:.-]+)").match(self.s, self.tok().start)
        if not m:
            raise Wrong(f"line {self.tok().line}: tag expected")
        self.i = self.last_end = m.end()
        return m[1]

    # ------------------------------------------------ types: read over, only the text is kept
    def type(self, ret=False):
        t = self.tok()
        self.type_union(ret)
        return " ".join(self.s[t.start:self.last_end].split())

    def type_union(self, ret=False):
        self.depth += 1
        if self.depth > 400:
            raise Wrong("type nested too deep")
        try:
            if ret and self.tok().v == "asserts" and self.ahead().t in ("name", "key") and not self.ahead().nl:
                self.next()
            self.eat("|") or self.eat("&")
            while True:
                self.type_unary()
                t = self.tok()
                if t.v in ("|", "&") and t.t == "p":
                    self.next()
                    continue
                if t.v == "is" and ret and not t.nl:
                    self.next()
                    continue
                if t.v == "extends" and not getattr(self, "no_cond", False):
                    self.next()
                    old, self.no_cond = getattr(self, "no_cond", False), True
                    self.type_union()
                    self.no_cond = old
                    if self.eat("?"):
                        self.type_union()
                        self.want(":")
                        self.type_union()
                return
        finally:
            self.depth -= 1

    def type_unary(self):
        t = self.tok()
        if t.v in ("keyof", "unique", "readonly", "infer", "typeof") and (self.ahead().t in ("name", "key", "str", "num") or self.ahead().v in ("[", "(", "{")) and not (self.ahead().nl and t.v != "keyof"):
            self.next()
            if t.v == "infer":
                self.next()
                if self.at("extends"):
                    def limit():
                        self.next()
                        old, self.no_cond = getattr(self, "no_cond", False), True
                        self.type_union()
                        self.no_cond = old
                        if self.at("?") and not old:
                            raise Wrong("condition")
                    self.attempt(limit)
                return
            return self.type_unary()
        self.type_primary()
        while True:
            t = self.tok()
            if t.v == "[" and not t.nl:
                self.next()
                if not self.eat("]"):
                    old, self.no_cond = getattr(self, "no_cond", False), False
                    self.type_union()
                    self.no_cond = old
                    self.want("]")
            elif t.v == "!" and not t.nl and self.flow:
                self.next()
            else:
                return

    def type_primary(self):
        t = self.tok()
        if t.t == "p":
            if t.v == "<" or t.v == "(" and self.type_is_function():
                if t.v == "<":
                    self.type_params()
                self.want("(")
                self.params()
                self.want("=>")
                self.type_union(ret=True)
                return
            if t.v == "(":
                self.next()
                old, self.no_cond = getattr(self, "no_cond", False), False
                self.type_union()
                self.no_cond = old
                self.want(")")
                return
            if t.v == "[":
                self.next()
                while not self.eat("]"):
                    self.eat("...")
                    if self.tok().t in ("name", "key") and (self.ahead().v == ":" or self.ahead().v == "?" and self.ahead(2).v == ":"):
                        self.next()
                        self.eat("?")
                        self.next()
                    self.type_union()
                    self.eat("?")
                    if not self.eat(","):
                        self.want("]")
                        break
                return
            if t.v == "{":
                self.next()
                if self.flow:
                    self.eat("|")
                while not self.eat("}"):
                    self.type_member()
                return
            if t.v in ("-", "?", "*"):
                self.next()
                if t.v != "*":
                    self.type_primary()
                return
        if t.t == "tpl":
            self.type_template()
            return
        if t.t in ("str", "num"):
            self.next()
            return
        if t.t in ("name", "key"):
            if t.v == "new" or t.v == "abstract" and self.ahead().v == "new":
                self.next()
                self.eat("new")
                return self.type_primary()
            if t.v == "import":
                self.next()
                self.want("(")
                self.args()
            else:
                self.next()
                if t.v == "asserts" and self.tok().t == "name" and not self.tok().nl:
                    self.next()
            while self.at("."):
                self.next()
                self.next()
            if self.at("<", "<<") and not self.tok().nl:
                self.type_args()
            return
        raise Wrong(f"line {t.line}: type expected, '{t.v[:20]}' found")

    def type_template(self):
        self.template_types = True
        i, s = self.tok().end, self.s
        while i < len(s):
            if s[i] == "\\":
                i += 2
            elif s[i] == "`":
                self.i = self.last_end = i + 1
                return
            elif s.startswith("${", i):
                self.i = i + 2
                self.type_union()
                i = self.want("}").end
            else:
                i += 1
        raise Wrong("text type is never closed")

    def type_is_function(self):
        a, b = self.ahead(), self.ahead(2)
        if a.v == ")":
            return b.v == "=>"
        if a.v == "...":
            return True
        if a.t in ("name", "key") or a.v in ("{", "["):
            if b.v in (":", ",", "?", "=") and a.t in ("name", "key"):
                return True
            return self.arrow_likely(self.tok()) and self.tok(self.closing(self.tok().start)).v == "=>"
        return False

    def closing(self, at):
        depth = 0
        while True:
            t = self.tok(at)
            if t.t == "eof":
                return at
            if t.t == "p":
                depth += t.v in ("(", "[", "{")
                depth -= t.v in (")", "]", "}")
                if depth == 0:
                    return t.end
            at = t.end

    def type_member(self):
        if self.eat("..."):
            if not self.at("}", ","):
                self.type_union()
            self.eat(",") or self.eat(";") or self.eat("|")
            return
        while self.at("+", "-", "readonly", "get", "set", "static") and self.ahead().v not in (":", "?", "(", ",", ";", "}", "<"):
            self.next()
        t = self.tok()
        if t.v == "new" and self.ahead().v in ("(", "<"):
            self.next()
            t = self.tok()
        if t.v in ("(", "<"):
            pass
        elif t.v == "[":
            self.next()
            if self.tok().t == "name" and self.ahead().v == "in":
                self.next()
                self.next()
                self.type_union()
                if self.eat("as"):
                    self.type_union()
            else:
                self.assign()
                if self.eat(":"):
                    self.type_union()
            self.want("]")
        else:
            self.next()
        self.eat("+") or self.eat("-")
        self.eat("?")
        if self.at("<"):
            self.type_params()
        if self.eat("("):
            self.params()
        if self.eat(":"):
            self.type_union(ret=True)
        if not (self.eat(",") or self.eat(";")) and not self.at("}") and not self.tok().nl:
            if not (self.flow and self.eat("|")):
                raise Wrong(f"line {self.tok().line}: end of a type member expected, '{self.tok().v[:20]}' found")

    def type_params(self):
        self.want("<")
        while not self.at(">"):
            while self.at("const", "in", "out") and self.ahead().t in ("name", "key") and self.ahead().v not in ("extends",):
                self.next()
            self.next()
            if self.eat("extends") or self.flow and self.eat(":"):
                self.type_union()
            if self.eat("="):
                self.type_union()
            if not self.eat(","):
                break
        self.want(">")

    def type_args(self):
        t = self.tok()
        if t.v == "<<":
            self.i = self.last_end = t.start + 1
        else:
            self.want("<")
        while not self.at(">"):
            old, self.no_cond = getattr(self, "no_cond", False), False
            self.type_union()
            self.no_cond = old
            if not self.eat(","):
                break
        self.want(">")


def number(text):
    x = text.replace("_", "").rstrip("n") if not text.lower().startswith("0x") else text.replace("_", "").rstrip("n")
    try:
        if x.lower().startswith(("0x", "0o", "0b")):
            return int(x, 0)
        if re.fullmatch(r"0[0-7]+", x):
            return int(x, 8)
        return int(x) if re.fullmatch(r"\d+", x) else float(x)
    except ValueError:
        return None


def blank(text, gaps):
    """The text with spaces instead of comments, so a word in a comment never counts as code."""
    out, at = [], 0
    for a, b in sorted(gaps):
        if a >= at:
            out += [text[at:a], re.sub(r"[^\n\r]", " ", text[a:b])]
            at = b
    return "".join(out) + text[at:]


class Unit:
    """One source file, or one script inside another file, with its tree and functions."""
    def __init__(self, path, source, first=1, kind=None, **kw):
        self.path, self.source, self.first = path, source, first
        self.lines = [""] * (first - 1) + source.split("\n")
        ext = path.lower().rsplit(".", 1)[-1]
        self.kind = kind or ("ts" if ext in ("ts", "mts", "cts", "tsx") else "js")
        self.tsx = ext == "tsx"
        self.host = kw.pop("host", None)                       # what the script lives in: html, vue, flow ...
        self.__dict__.update(kw)
        body = "\n" * (first - 1) + source
        flow = self.kind == "js" and re.search(r"@flow\b", source[:2000]) is not None
        self.parser = Parser(body, ts=self.kind == "ts", jsx=self.kind == "js" or self.tsx, flow=flow)
        self.text = body
        self.tree = self.parser.program()
        if self.kind == "js" and self.parser.problems and not flow:      # types in a .js file, or a template that needs the other reading
            again = Parser(body, ts=True, jsx=True, flow=True)
            tree = again.program()
            if len(again.problems) < len(self.parser.problems):
                self.parser, self.tree, self.kind = again, tree, "ts" if ext not in ("js", "jsx", "mjs", "cjs") else "js"
        self.problems = self.parser.problems
        self.raw = body
        self.text = blank(body, self.parser.gaps)              # what the checks read: the same places, without the comments
        del self.parser.memo, self.parser.gaps
        self.functions = []
        self.prepare()

    def prepare(self):
        """Parents, functions with their names, and what every name refers to."""
        self.tree.scope = "<file>"
        stack = [(self.tree, None, None, [])]
        while stack:
            n, up, fn, path = stack.pop()
            n.up, n.fn = up, fn
            if n.k == "Fn":
                n.label = fname(n)
                full = ".".join([*path, n.label])
                n.scope = full
                self.functions.append(n)
                path, fn = [*path, n.label], n
            elif n.k == "Class":
                n.name = n.name or (fname(n) if up is not None else None)
                path = [*path, n.name or "class"]
            for c in kids(n):
                stack.append((c, n, fn, path))
        self.functions.sort(key=lambda f: f.start)

    def text_of(self, n, limit=0):
        t = self.text[n.start:n.end]
        return t[:limit] if limit else t


SKIP = {"up", "fn", "k", "start", "end", "line", "end_line", "scope", "names", "type", "rtype", "goes", "bind", "val"}


def kids(n):
    """Child nodes in the order of the text."""
    out = []
    for key, v in n.__dict__.items():
        if key in SKIP:
            continue
        if isinstance(v, N):
            if not (v.k in ("Member", "Prop") and n.k == "Fn"):
                out.append(v)
        elif type(v) is list:
            for x in v:
                if isinstance(x, N):
                    out.append(x)
                elif type(x) is tuple:
                    out.extend(y for y in x if isinstance(y, N))
    if len(out) > 1:
        out.sort(key=lambda c: c.start)
    return out


def fname(n):
    """How a person would call this function."""
    if n.name:
        m = getattr(n, "method", None)
        return n.name if m is None or m.k == "Prop" or m.kind not in ("get", "set") else f"{m.kind} {n.name}"
    p = n.up
    while p is not None and p.k in ("As", "NonNull"):
        p = p.up
    if p is None:
        return "function"
    if p.k == "Dtor" and p.id.k == "Id":
        return p.id.name
    if p.k == "Asg" and p.left.k == "Mem" and not p.left.computed:
        return p.left.prop
    if p.k == "Asg" and p.left.k == "Id":
        return p.left.name
    if p.k in ("Prop", "Member") and isinstance(p.key, str):
        return p.key
    if p.k == "Export":
        return "default"
    if p.k == "Call":
        f = p.f
        what = f.prop if f.k == "Mem" and not f.computed else f.name if f.k == "Id" else "call"
        first = p.args[0] if p.args else None
        return f"{what}({first.v[:40]!r})" if first is not None and first.k == "Str" and first is not n else f"{what} callback"
    if p.k == "New":
        return f"new {p.f.name if p.f.k == 'Id' else ''} callback".replace("  ", " ")
    if p.k == "Attr":
        return p.name
    return "function"


def show(n, deep=0):
    skip = {"up", "fn", "start", "end", "end_line", "k", "marks", "scope"}
    rest = {k: v for k, v in n.__dict__.items() if k not in skip and not isinstance(v, (N, list)) and v not in (None, False)}
    print("  " * deep + n.k, *[f"{k}={v!r}" for k, v in rest.items()])
    for c in kids(n):
        show(c, deep + 1)


if __name__ == "__main__":
    sys.setrecursionlimit(20000)
    with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
        u = Unit(sys.argv[1], fh.read())
    show(u.tree)
    print(u.problems)
