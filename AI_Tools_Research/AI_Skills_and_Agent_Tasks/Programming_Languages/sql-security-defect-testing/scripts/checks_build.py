"""Statements that are built from text: follows parameters, stored values and program values into EXEC, EXECUTE, PREPARE and drivers."""
import re

import extract
from project import bare
from sqlmodel import HOLE, NUMERIC, OP, QID, STR, TEXTUAL, VAR, WORD, Statement, close_of, inner, split, text

CLEAN = {"QUOTENAME", "QUOTE_IDENT", "QUOTE_LITERAL", "QUOTE_NULLABLE", "QUOTE", "ENQUOTE_NAME", "ENQUOTE_LITERAL", "SIMPLE_SQL_NAME", "QUALIFIED_SQL_NAME", "SQL_OBJECT_NAME", "SCHEMA_NAME", "IDENTIFIER", "TO_NUMBER", "ABS", "LEN", "LENGTH", "CHAR_LENGTH", "ROUND", "FLOOR", "COUNT", "OBJECT_ID", "HASHBYTES", "TO_REGCLASS", "ESCAPE_SINGLE_QUOTES", "SANITIZE"}
STRONG = r"\b(?:SA|DBO|SYSTEM|SYS|ROOT|POSTGRES|ADMIN\w*|DBA|SYSDBA|DB2INST1|DB2ADMIN|INFORMIX|ACCOUNTADMIN|RDSADMIN|SUPERUSER|OWNER_ADMIN|DBC)\b"


class Flow:
    """What every variable of one module holds, as parts: ("text", value) or ("hole", name, where from, line, doubled)."""
    def __init__(self, module, unit, context):
        self.m, self.u, self.c, self.value = module, unit, context, {}
        self.types = {**{k: v for k, v in module.vars.items()}, **module.params}
        self.loops = set()

    def source(self, name, line):
        t = self.types.get(name, "")
        if t and NUMERIC.match(t):
            return []
        if name in self.m.params:
            return [("hole", name, "param", line, False)]
        return None

    def parts(self, t):
        """The value of an expression."""
        out, i = [], 0
        while i < len(t):
            x = t[i]
            up = x.text.upper()
            call = i + 1 < len(t) and t[i + 1].text == "(" and x.kind in (WORD, QID)
            if x.kind == STR:
                out.append(("text", x.text))
            elif x.kind == HOLE:
                out.append(("hole", x.text, "variable", x.line, False))
            elif call:
                e = close_of(t, i + 1)
                args = split(t[i + 2:e])
                if up in CLEAN or up in ("CAST", "CONVERT", "TRY_CAST", "TRY_CONVERT") and any(y.kind == WORD and NUMERIC.match(y.text) for y in (args[0][:1] if "CONVERT" in up and args else [z for a in args for z in a[-4:]])):
                    out.append(("text", "?"))
                elif up == "REPLACE" and len(args) == 3 and args[1] and args[1][0].kind == STR and args[1][0].text == "'":
                    out += [(p[0], p[1], p[2], p[3], True) if p[0] == "hole" else p for p in self.parts(args[0])]
                elif up == "FORMAT" and args and args[0] and args[0][0].kind == STR:
                    k = 1
                    for w in re.split(r"(%(?:\d+\$)?[sIL%])", args[0][0].text):
                        if re.fullmatch(r"%(?:\d+\$)?[sIL]", w):
                            out += self.parts(args[k]) if w[-1] == "s" and k < len(args) else [("text", '"?"' if w[-1] == "I" else "'?'")]
                            k += 1
                        else:
                            out.append(("text", w))
                elif up in ("REPLACE", "SUBSTRING", "SUBSTR", "LEFT", "RIGHT") and args:
                    out += self.parts(args[0])
                else:
                    out += self.parts(t[i + 2:e])
                i = e + 1
                continue
            elif x.kind in (VAR, WORD, QID):
                if x.kind == WORD and i + 2 < len(t) and t[i + 1].text == ".":
                    if up in self.loops or up in ("NEW", "OLD", "INSERTED"):
                        out.append(("hole", f"{x.text}.{t[i + 2].text}", "stored", x.line, False))
                    i += 3
                    continue
                if up in self.value:
                    out += self.value[up]
                else:
                    out += self.source(up, x.line) or []
            i += 1
        return out

    def set(self, name, t, add=False):
        got = self.parts(t)
        t = self.types.get(name, "")
        self.value[name] = [] if t and NUMERIC.match(t) else (self.value.get(name, []) if add else []) + got

    def step(self, s):
        """Take in one statement. Returns the parts of a text that it runs, or None."""
        t, n = s.t, s.n
        if s.kind == "DECLARE":
            for p in split(t[1:]):
                k = next((i for i, x in enumerate(p) if x.text in ("=", ":=") or x.up == "DEFAULT"), None)
                if k:
                    self.set(p[0].text.upper(), p[k + 1:])
        elif m := re.match(r"(?:SET |LET )?([@\w$]+) (\+=|\|\|=|:=|=) ", n):
            k = next(i for i, x in enumerate(t) if x.text in ("+=", "||=", ":=", "="))
            if s.kind in ("SET", "LET") or m[2] == ":=" or m[1] in self.types:
                self.set(m[1], t[k + 1:], m[2] in ("+=", "||="))
        elif re.match(r"[\w$]+ [A-Z]\w*(?: \( \d+(?: , \d+)? \))? :=", n):
            k = next(i for i, x in enumerate(t) if x.text == ":=")
            self.set(t[0].text.upper(), t[k + 1:])
        elif s.kind == "SELECT" and re.match(r"SELECT (?:TOP \S+ |TOP \( \S+ \) )?@\w+ \+?=", n):
            k = next((i for i, x in enumerate(t) if x.up == "FROM"), len(t))
            for p in split(t[1:k]):
                j = next((i for i, x in enumerate(p) if x.text in ("=", "+=")), None)
                if j and p[j - 1].kind == VAR:
                    self.set(p[j - 1].text.upper(), p[j + 1:], p[j].text == "+=")
                    if k < len(t):
                        self.value[p[j - 1].text.upper()] = self.value.get(p[j - 1].text.upper(), []) + [("hole", " ".join(x.text for x in p[j + 1:][:3]), "stored", s.line, False)]
        elif s.kind in ("SELECT", "FETCH") and " INTO " in n:
            k = next(i for i, x in enumerate(t) if x.up == "INTO")
            for x in t[k + 1:]:
                if x.up in ("FROM", "USING", "WHERE"):
                    break
                if x.text.upper() in self.types and not NUMERIC.match(self.types[x.text.upper()] or ""):
                    self.value[x.text.upper()] = [("hole", x.text, "stored", s.line, False)]
        if m := re.match(r"FOR (\w+) IN\b", n):
            self.loops.add(m[1])
        return self.ran(s)

    def ran(self, s):
        t, n = s.t, s.n
        for pattern, skip in ((r"^EXEC(?:UTE)? \(", 1), (r"^EXECUTE IMMEDIATE ", 2), (r"^EXECUTE STATEMENT \(?", 2), (r"^PREPARE \S+ FROM ", 3), (r"^OPEN \S+ FOR (?!SELECT|WITH)", 3), (r"^(?:RETURN QUERY )EXECUTE ", 3)):
            m = re.search(pattern, n)
            if m:
                k = s.token_at(max(0, m.end() - 1)) + (0 if n[m.end() - 1] == "(" else 1)
                e = next((i for i, x in enumerate(t) if i > k and x.up in ("USING", "INTO", "AT", "ON")), len(t))
                return self.parts(inner(t, k) if t[k].text == "(" and close_of(t, k) >= e - 1 else t[k:e])
        if m := re.search(r"(?:^|\W)(?:SP_EXECUTESQL|SP_EXECUTE|SP_SQLEXEC|DBMS_SQL\.PARSE \(|DBMS_UTILITY\.EXEC_DDL_STATEMENT \(|SP_PREPARE)", n):
            k = s.token_at(m.end() - 1) + 1
            part = split(t[k:close_of(t, k - 1)] if n[m.end() - 1] == "(" else t[k:])
            p = part[1 if "PARSE" in m[0] and len(part) > 1 else 0] if part else []
            if len(p) > 2 and p[0].kind == VAR and p[1].text == "=":
                p = p[2:]
            return self.parts(p)
        if self.u.dialect in ("postgres", "snowflake", "cloud", "timeseries") and (m := re.match(r"^EXECUTE (?!IMMEDIATE|FUNCTION|PROCEDURE)", n)):
            e = next((i for i, x in enumerate(t) if x.up in ("USING", "INTO")), len(t))
            return self.parts(t[1:e])
        if m := re.match(r"FOR \S+ IN EXECUTE ", n):
            return self.parts(t[4:next((i for i, x in enumerate(t) if x.up in ("USING", "LOOP")), len(t))])
        return None


def sort_of(before, hole, program=False):
    """Which mistake is it? By the text that stands before the value."""
    tail = re.sub(r"\s+", " ", before[-200:]).upper()
    if re.search(r"\bORDER BY (?:[\w., \"\[\]]*)?$|\bORDER BY [\w., \"\[\]?]+ $|\b(?:TOP|LIMIT|OFFSET|ROWNUM <=?|FETCH (?:FIRST|NEXT)) ?\(? ?$", tail):
        return "INJ-04"
    if re.search(r"\bIN ?\( ?'?$", tail):
        return "INJ-08"
    if re.search(r"(?:\b(?:FROM|JOIN|INTO|UPDATE|TABLE|VIEW|INDEX|SCHEMA|DATABASE|USE|COLUMN|TRIGGER|USER|LOGIN|ROLE|GROUP BY|SELECT|SET|PROCEDURE|SEQUENCE) (?:[\w$#\"\[\]`]+\.)?[\"\[`]?|[\"\[`]|\w\.)$", tail) and "'" not in tail[-2:]:
        return "INJ-03"
    if hole[4]:
        return "INJ-06"
    if hole[2] == "stored":
        return "INJ-05"
    return "INJ-02" if program else "INJ-01"


def walk(parts):
    """(hole, the text before it)"""
    before = ""
    for p in parts:
        if p[0] == "hole":
            yield p, before
            before += "?"
        else:
            before += p[1]


OTHER = {"firebird", "db2", "informix", "sybase", "hana", "teradata", "snowflake"}


def definer(m, u):
    """(runs with the rights of somebody else, whose)"""
    n = m.head.n + (" " + Statement(m.t, u).n if m.statements and u.dialect in ("postgres", "snowflake", "hana") else "")
    if u.dialect == "postgres" and "SECURITY DEFINER" in n:
        return True, ""
    if g := re.search(r"EXECUTE AS (OWNER|SELF|'~')", n):
        return True, next((x.text for x in m.head.t if x.kind == STR), "") if g[1] == "'~'" else g[1]
    if "AUTHID DEFINER" in n or "SQL SECURITY DEFINER" in n:
        d = re.search(r"DEFINER = (\S+)", n)
        return True, "" if not d else m.head.t[next(i for i, x in enumerate(m.head.t) if x.up == "DEFINER") + 2].text
    if g := re.search(r"DEFINER = (\S+)", n):
        return "SQL SECURITY INVOKER" not in n, m.head.t[next(i for i, x in enumerate(m.head.t) if x.up == "DEFINER") + 2].text
    return False, ""


def module(r, u, m, c):
    f = Flow(m, u, c)
    strong, whose = definer(m, u)
    for s in m.statements:
        parts = f.step(s)
        n = s.n
        if parts:
            has_text = any(p[0] == "text" and p[1].strip() for p in parts)
            for hole, before in walk(parts):
                rule = sort_of(before, hole)
                note = f"{hole[1]} is a " + {"param": "parameter", "stored": "stored value", "variable": "script variable"}[hole[2]]
                if not has_text:
                    rule, note = "INJ-01", note + " that is run as a whole statement"
                if rule == "INJ-01" and strong and u.dialect not in OTHER:
                    rule, note = "DEF-03", note + ", and the code runs with other rights"
                elif rule == "INJ-01" and u.dialect in OTHER:
                    rule = "DIA-05"
                r.hit("SQL-" + rule, s.line, m, note, [hole[1]])
        if g := re.search(r"\b(?:OPENQUERY|OPENROWSET|DBLINK|DBLINK_EXEC|DBLINK_SEND_QUERY|EXECUTE_REMOTE)\b", n):       # needs text, so it is always joined
            k = s.token_at(g.start())
            if any(p[0] == "hole" for p in f.parts(inner(s.t, k + 1) if k + 1 < len(s.t) and s.t[k + 1].text == "(" else [])):
                r.hit("SQL-INJ-10", s.line, m, "text for another server")
        if parts and re.search(r"\) AT \w+|\bOPENQUERY\b", n + " " + " ".join(p[1].upper() for p in parts if p[0] == "text")) and any(p[0] == "hole" for p in parts):
            r.drop(s.line, m, ("SQL-INJ-01", "SQL-DEF-03", "SQL-INJ-06"))
            r.hit("SQL-INJ-10", s.line, m, "text for another server")
        path(r, u, m, s, f)
        like(r, m, s, f)
        short(r, m, s, f)
        web(r, m, s, f)
    if m.foreign is not None:
        lang = "python" if "PYTHON" in m.language else "js" if m.language in ("JAVASCRIPT", "PLV8") else "perl" if "PERL" in m.language else "r" if m.language in ("R", "PLR", "RLANG") else "java" if m.language in ("JAVA", "SCALA") else "lua" if "LUA" in m.language else None
        if lang:
            for body, line, end, call, how in extract.statements(m.foreign.text, lang):
                if "\x01" in body:
                    r.hit("SQL-DIA-19", m.foreign.line + line - 1, m, f"{m.language.lower()} joins text into a statement")


def path(r, u, m, s, f):
    for g in re.finditer(r"\.\s?(?:QUERY|VALUE|EXIST|MODIFY|NODES) \(|\b(?:JSON_VALUE|JSON_QUERY|JSON_EXTRACT|JSON_EXTRACT_PATH_TEXT|JSONB_PATH_QUERY\w*|XMLQUERY|XMLTABLE|EXTRACTVALUE|XPATH|EXTRACT|XMLEXISTS|OPENXML) \(", s.n):
        k = s.token_at(g.end() - 1)
        args = split(inner(s.t, k))
        use = args if g[0].lstrip(". ").startswith(("QUERY", "VALUE", "EXIST", "MODIFY", "NODES", "XMLQUERY", "XPATH", "XMLTABLE")) else args[1:]
        if g[0].startswith("EXTRACT ") and len(args) < 2:
            continue
        for a in use[:2]:
            p = f.parts(a)
            if any(x[0] == "hole" for x in p) and any(x[0] == "text" for x in p):
                r.hit("SQL-INJ-11", s.line, m, "path joined from text")


def like(r, m, s, f):
    for g in re.finditer(r"\bI?LIKE ", s.n):
        k = s.token_at(g.end())
        e = next((i for i in range(k, len(s.t)) if s.t[i].up in ("AND", "OR", "ORDER", "GROUP", "ESCAPE", "THEN", ")", "LIMIT", "UNION")), len(s.t))
        if e < len(s.t) and s.t[e].up == "ESCAPE" or any(x.up in ("REPLACE", "ESCAPE_LIKE") for x in s.t[k:e]):
            continue
        p = f.parts(s.t[k:e])
        if any(x[0] == "hole" for x in p):
            r.hit("SQL-INJ-09", s.t[k].line, m, "% and _ in the value widen the search")


def short(r, m, s, f):
    """QUOTENAME into a variable that is too short, or of a name that can be longer than 128."""
    if "QUOTENAME (" not in s.n:
        return
    for g in re.finditer(r"(?:(@\w+) = )?QUOTENAME \( (@?\w+)", s.n):
        size = re.search(r"\((\d+)\)", f.types.get(g[1] or "", ""))
        long = re.search(r"\((\d+|MAX)\)", f.types.get(g[2], ""), re.I)
        if g[1] and size and int(size[1]) < 258:
            r.hit("SQL-INJ-07", s.line, m, f"{g[1]} holds {size[1]} characters, and a quoted name can have 258")
        elif long and (long[1].upper() == "MAX" or int(long[1]) > 128):
            r.hit("SQL-INJ-07", s.line, m, f"{g[2]} can be longer than 128, and then the result is NULL")


def web(r, m, s, f):
    if g := re.search(r"\bUTL_FILE\.FOPEN \(|\bBULK INSERT \S+ FROM |\bLOAD_FILE \(|\bPG_READ_(?:BINARY_)?FILE \(|\bLO_IMPORT \(|\bATTACH (?:DATABASE )?|\bOPENROWSET \( BULK |\bCOPY \S+ (?:FROM|TO) |\bINTO (?:OUTFILE|DUMPFILE) |\bBFILENAME \(", s.n):
        k = s.token_at(g.end() - 1)
        if any(p[0] == "hole" for p in f.parts(s.t[k:k + 14])):
            r.hit("SQL-OUT-02", s.line, m, "the name of the file comes from outside")


# ---------- statements in programs
NUMBER = re.compile(r"^\s*(?:int|float|long|Number|parseInt|parseFloat|CInt|CLng|CDbl|Val|intval|floatval|Integer\.parseInt|Integer\.valueOf|Convert\.ToInt\d+|Convert\.ToDouble|int\.Parse|strconv\.Itoa|len|abs|\(int\)|count|IntToStr|to_i|\[int\])\b|\.to_i$|^\s*\d+\s*$|:[.\d]*[df]\s*$", re.I)
SAFE = re.compile(r"(?i)placeholders?|\bmarks\b|[\"']\s*,\s*[\"']\s*\.join\(\s*\[?[\"'](?:\?|%s)|join\(.*[\"'](?:\?|%s)[\"']|quote_ident|Identifier\(|escape_identifier|escapeId|quoteName|quoted?_name|^\s*nameof")
DOUBLED = re.compile(r"(?i)replace\s*\(.*[\"']{1,3}\s*,|escape_string|addslashes|escapeString|->quote\(|\.escape\(|escapeSql|real_escape")
ORM = re.compile(r"(?i)\b(?:raw|extra|RawSQL|text|literal_column|from_statement|FromSqlRaw|ExecuteSqlRaw(?:Async)?|SqlQueryRaw|createNativeQuery|createQuery|createSQLQuery|\$queryRawUnsafe|\$executeRawUnsafe|sequelize\.(?:query|literal)|knex\.raw|whereRaw|orderByRaw|selectRaw|havingRaw|DB::(?:raw|select|statement|unprepared)|find_by_sql|select_all|Arel\.sql|where|order|dbGetQuery|Sql\.raw)\s*\(\s*$")


def constant(name, text):
    """A name that gets a fixed text once in the file, and nothing else."""
    if not re.fullmatch(r"[\w$.]+", name):
        return False
    every = re.findall(rf"(?m)(?<![\w.$]){re.escape(name)}\s*(?::\s*\w+\s*)?(?::=|=)(?!=)\s*([^\n]*)", text)
    return len(every) == 1 and bool(re.match(r"[rbuf@$]*[\"'][^\"'{$]*[\"']\s*[;,)]?\s*(?:[#/].*|--.*)?$|\d", every[0].strip()))


def program(r, u, lang, call, how, c):
    source = c.files.get(u.path, "")
    ai = r.ai
    kind = lang if lang in ("report", "etl", "tool", "settings") else "program"
    emulated = IFC09.search(source)
    before, k = "", 0
    for m in re.finditer("\x01([^\x02]*)\x02", u.source):
        before += u.source[k:m.start()]
        k = m.end()
        expr, line = m[1], u.first + u.source.count("\n", 0, m.start())
        if NUMBER.search(expr) or SAFE.search(expr) or constant(expr.strip(), source):
            before += "1"
            continue
        hole = ("hole", expr, "variable", line, bool(DOUBLED.search(expr)))
        rule = sort_of(before, hole, True)
        if re.search(r"(?i)\bLIKE\s+'?%?$", before) and not DOUBLED.search(expr) and False:
            rule = "INJ-09"
        if rule in ("INJ-02",) and ORM.search(call):
            rule = "EXT-01"
        if rule in ("INJ-02",) and re.search(r"(?i)\b(?:OPENQUERY|OPENROWSET|dblink\w*)\s*\(", u.source):
            rule = "INJ-10"
        if rule in ("INJ-02", "INJ-03", "EXT-01") and re.search(r"spark\.sql|session\.sql|snowflake\.execute|client\.query", call):
            rule = "DIA-19"
        r.hit("SQL-" + rule, line, None, f"{expr[:60]} is put into the text by the {kind}", [expr[:40]])
        before += "?"
    if "\x01" not in u.source and emulated and re.search(r"\?|:\w+|%s|@\w+", u.source) and lang in ("php", "java", "go", "js", "c"):
        r.hit("SQL-IFC-09", source.count("\n", 0, emulated.start()) + 1, None, emulated[0][:80])


IFC09 = re.compile(r"(?i)ATTR_EMULATE_PREPARES\s*(?:,|=>)\s*(?:true|1)|preferQueryMode\s*=\s*simple|interpolateParams\s*=\s*true|useServerPrepStmts\s*=\s*false|client_side_prepare|prefer_simple_protocol\s*[:=]\s*true|QueryExecModeSimpleProtocol|mysqli?_real_escape_string|addslashes\s*\(")


def script(r, u, c):
    """Commands of the tools around SQL: psql, sqlcmd, SQL*Plus, mysql, and variables in scripts."""
    for line, body in u.commands:
        if re.match(r"\\g(?:exec|set)\b|\\i[r]?\s+:|\\i[r]?\s+.*`|:r\s+.*\$\(|@@?&|@@?.*&\w|\\!.*(?:curl|wget)|\\\.\s+.*\$", body, re.I):
            r.hit("SQL-INJ-12", line, None, body[:80])
        if re.match(r"\\copy\b.*\bprogram\b|\\!|!!", body, re.I) and not re.search(r"curl|wget", body):
            r.hit("SQL-OUT-01", line, None, body[:80])
    for s in u.statements:
        if s.kind in ("DEFINE", "UNDEFINE", "CONNECT", "PROMPT", "SPOOL", "ACCEPT", "REM", "CONN", "VARIABLE", "COLUMN"):
            continue                    # words of the tool, not of SQL
        if s.kind == "SOURCE" and any(x.kind in (VAR, HOLE) for x in s.t):
            r.hit("SQL-INJ-12", s.line, None, s.n[:80])
        if s.kind in ("EXEC", "EXECUTE", "PREPARE", "SET", "SELECT", "INSERT", "UPDATE", "DELETE"):
            if "\\GEXEC" in s.n:
                r.hit("SQL-INJ-12", s.end_line, None, "\\gexec runs every row as a statement")
        for x in s.t:
            hole = x.kind == HOLE or x.kind == STR and "\x01" in x.text or x.kind == VAR and x.text.startswith("&")
            if hole:
                name = x.text if x.kind == HOLE else (re.search("\x01([^\x02]*)\x02", x.text) or [0, x.text])[1]
                before = u.source[max(0, x.pos - 200):x.pos] + ("'" if x.kind == STR else "")
                rule = sort_of(before, ("hole", name, "variable", x.line, False), True)
                if re.search(r"(?i)\b(?:PASSWORD\s*=?|IDENTIFIED\s+BY|SECRET\s*=)\s*N?'?$", before) or NUMBER.search(name):
                    continue            # a secret that the person gives is better than one in the file
                if rule == "INJ-03" and re.search(r"(?i)\b(?:FROM|JOIN|INTO|DATABASE|SCHEMA|USE|TABLE)\s+[\w.]*$", before) and re.search(r"(?i)schema|database|db|env|catalog|target|this", name):
                    continue            # the name of the place in a deployment script, set by the person who runs it
                r.hit("SQL-" + rule, x.line, None, f"{name} is put in as text")


def run(r, u, c):
    if u.dialect != "stream" or u.modules:
        for m in u.modules:
            module(r, u, m, c)
    script(r, u, c)
