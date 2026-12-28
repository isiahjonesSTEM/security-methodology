"""Everything the checks look at: SQL files, SQL inside of programs, settings, database files, and the tables, rights and code in them."""
import collections
import json
import os
import re

import extract
import sqlmodel as M
from sqlmodel import HOLE, NUM, OP, QID, STR, VAR, WORD, Unit, close_of, inner, split

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox", "bin", "obj", "target", "dist"}
DATABASES = {".mdb": "Access", ".accdb": "Access", ".mde": "Access", ".accde": "Access", ".sqlite": "SQLite", ".sqlite3": "SQLite", ".db3": "SQLite", ".sdf": "SQL Server Compact", ".fdb": "Firebird", ".gdb": "InterBase", ".dbf": "dBase or FoxPro", ".mdf": "SQL Server", ".duckdb": "DuckDB", ".idb": "InfluxDB or IDA", ".btr": "Btrieve"}
MEASURED = r"(?:VALUE|VAL|PV|SP|TEMP\w*|PRESS\w*|FLOW\w*|LEVEL|SPEED|RPM|MEASURE\w*|READING|TORQUE|VOLT\w*|AMP\w*|CURRENT_A|VIBRATION|PH|DENSITY|HUMIDITY)"
CONTROL = r"(?:SETPOINTS?|SET_POINTS?|RECIPES?|RECIPE_\w+|LIMITS?|\w+_LIMITS?|\w*COMMANDS?|\w*COMMAND_QUEUE|OUTPUTS?|PARAMETERS?|\w*SETPOINTS?|INTERLOCKS?|TRIP_\w+)"
HISTORY = r"(?:\w*HISTORY\w*|\w*_LOG|LOGS?|\w*EVENTS?|\w*ALARMS?|\w*MEASUREMENTS?|\w*READINGS?|\w*TRENDS?|\w*AUDIT\w*|SAMPLES?|RAW_\w+|TELEMETRY)"
AUDIT = r"(?:\w*AUDIT\w*|\w*HISTORY|\w*JOURNAL|\w*_LOG|CHANGE_\w+)"
TIMELIKE = r"(?:\w*TIME\w*|\w*STAMP|TS|\w*_AT|\w*_TS|\w*DATE\w*)"


def bare(name):
    """The last part of a name, without schema, brackets and quotes."""
    return re.split(r"\.", re.sub(r"[\[\]\"`]", "", name or ""))[-1].upper()


class Table:
    def __init__(self, name, unit, line, temp):
        self.name, self.unit, self.line, self.temp = bare(name), unit, line, temp
        self.full, self.columns, self.pk, self.unique, self.foreign, self.checks, self.indexes = name, {}, [], [], [], [], []
        self.options, self.collate, self.strict, self.end_line = "", None, False, line

    def nullable(self, col):
        c = self.columns.get(col)
        return bool(c) and not c["notnull"] and col not in self.pk

    def leading(self, col):
        """Is there an index that begins with this column?"""
        return any(k and k[0] == col for k in [self.pk, *self.unique, *self.indexes])


def read_table(s, unit):
    """CREATE TABLE name ( columns and rules )"""
    m = re.match(r"(?:CREATE|RECREATE) (?:OR REPLACE )?((?:GLOBAL |LOCAL )?(?:TEMP|TEMPORARY|VOLATILE|TRANSIENT|COLUMN|ROW|RAW|STANDARD|EXTERNAL|FOREIGN|UNLOGGED|MULTISET|SET|FACT|DIMENSION|VIRTUAL)? ?(?:VOLATILE )?)?TABLE (?:IF NOT EXISTS )?", s.n)
    if not m or s.token_at(m.end()) >= len(s.t):
        return None
    k = s.token_at(m.end())
    name = ""
    while k < len(s.t) and s.t[k].text != "(" and s.t[k].up not in ("AS", "ON", "LIKE", "USING", "WITH", "CLUSTER"):
        name += s.t[k].text
        k += 1
    if k >= len(s.t) or s.t[k].text != "(":
        return None
    t = Table(name, unit, s.line, bool(re.search(r"TEMP|VOLATILE", m[1] or "")) or name.startswith("#"))
    t.kind = (m[1] or "").strip()
    end = close_of(s.t, k)
    t.options = M.Statement(s.t[end:], unit).n if end + 1 < len(s.t) else ""
    t.strict = "STRICT" in t.options
    t.end_line = s.t[min(end, len(s.t) - 1)].line
    for part in split(s.t[k + 1:end]):
        row = M.Statement(part, unit).n
        cols = lambda p: [x.text.upper() for x in inner(part, next((i for i, y in enumerate(part) if y.text == "(" and i >= p), 0)) if x.kind in (WORD, QID) and x.up not in ("ASC", "DESC")]
        if m2 := re.match(r"(?:CONSTRAINT \S+ )?(PRIMARY KEY|UNIQUE(?: KEY| INDEX)?|FOREIGN KEY|CHECK|INDEX|KEY|EXCLUDE|PERIOD|LIKE)\b", row):
            word = m2[1].split()[0]
            if word == "PRIMARY":
                t.pk = cols(0)
            elif word == "UNIQUE":
                t.unique.append(cols(0))
            elif word == "FOREIGN":
                t.foreign.append((cols(0), bare((re.search(r"REFERENCES ([^\s(]+)", row) or [0, ""])[1]), row, part[0].line))
            elif word == "CHECK":
                t.checks.append((row, part[0].line, unit))
            elif word in ("INDEX", "KEY"):
                t.indexes.append(cols(0))
            continue
        if part[0].kind not in (WORD, QID) or len(part) < 2 and unit.dialect != "sqlite":
            continue
        c = part[0].text.upper()
        t.columns[c] = {"type": M.type_at(part, 1) if len(part) > 1 else "", "notnull": bool(re.search(r"\bNOT NULL\b|\bPRIMARY KEY\b|\bIDENTITY\b|\bSERIAL\b", row)), "n": row, "line": part[0].line, "quoted": part[0].kind == QID, "t": part}
        if "PRIMARY KEY" in row:
            t.pk = [c]
        elif re.search(r"\bUNIQUE\b", row):
            t.unique.append([c])
        if m2 := re.search(r"\bREFERENCES ([^\s(]+)", row):
            t.foreign.append(([c], bare(m2[1]), row, part[0].line))
        if "CHECK (" in row:
            t.checks.append((row, part[0].line, unit))
        if m2 := re.search(r"\bCOLLATE (\S+)", row):
            t.columns[c]["collate"] = m2[1]
    return t


def without_rows(text):
    """A dump without most of its rows: three INSERT lines of each table stay, and what COPY reads is left out. Line numbers stay. Returns (text, rows left out)."""
    out, seen, lost, inside, last = [], collections.Counter(), 0, False, None

    def first_three(m):
        nonlocal lost
        many[m[1].upper()] += 1
        if many[m[1].upper()] <= 3:
            return m[0]
        lost += 1
        return "\n" * m[0].count("\n")
    many = collections.Counter()
    text = re.sub(r"(?im)^[ \t]*INSERT\s+(?:INTO\s+)?([\w.\"\[\]`]+)\s*(?:\([^()']*\))?\s*VALUES\s*\((?:[^';]|'(?:[^']|'')*')*\)\s*;", first_three, text)
    for row in text.split("\n"):
        if inside:
            inside = row.strip() != "\\."
            out.append("")
            lost += 1
            continue
        g = re.match(r"\s*INSERT\s+(?:INTO\s+)?([\w.\"\[\]`]+)", row, re.I)
        if g and row.rstrip().endswith((";", ")")) and row.count("'") % 2 == 0:
            seen[g[1]] += 1
            last = g[1]
            if seen[g[1]] > 3:
                out.append("")
                lost += 1
                continue
        elif re.match(r"\s*[(,]\s*\(?.*\)\s*[,;]?\s*$", row) and re.match(r"\s*,?\s*\(\s*(?:N?'|-?\d|NULL)", row, re.I) and len(text) > 200_000:
            seen["(" + str(last)] += 1
            if seen["(" + str(last)] > 3 and not row.rstrip().endswith(";"):
                out.append("")
                lost += 1
                continue
        elif re.match(r"\s*COPY\b.*\bFROM\s+stdin", row, re.I):
            inside = True
        out.append(row)
    return "\n".join(out), lost


class Context:
    """The whole project. sql: units of SQL files. host: (unit, language, call, how) of statements in programs. files: every text that was read."""
    def __init__(self, root, engine=None, facts=None):
        self.root, self.facts, self.problems = os.path.abspath(root), facts or {}, []
        self.engine = M.dialect_named(engine or (self.facts.get("server") or {}).get("engine") or "")
        if self.facts.get("server", {}).get("version") and not self.engine[1]:
            self.engine = (self.engine[0], str(self.facts["server"]["version"]))
        self.whole = os.path.isdir(self.root)
        self.sql, self.host, self.files, self.databases = [], [], {}, []
        self.read()
        self.schema()

    def paths(self):
        if not self.whole:
            yield self.root
            return
        for base, dirs, files in os.walk(self.root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for n in sorted(files):
                yield os.path.join(base, n)

    def read(self):
        base = self.root if self.whole else os.path.dirname(self.root)
        marker = os.path.join(base, "sql-project.json")
        if os.path.exists(marker) and not self.engine[0]:
            with open(marker, encoding="utf-8") as fh:
                self.engine = M.dialect_named(json.load(fh).get("database"))
        default = self.engine if self.engine[0] else None
        for path in self.paths():
            rel, ext = os.path.relpath(path, base).replace(os.sep, "/"), os.path.splitext(path)[1].lower()
            name = os.path.basename(path).lower()
            if ext in DATABASES or name in ("sqlite3.dll", "sqlite3.c", "fbembed.dll", "fbclient.dll"):
                try:
                    with open(path, "rb") as fh:
                        self.databases.append((rel, DATABASES.get(ext, "SQLite" if "sqlite" in name else "Firebird"), fh.read(2_000_000)))
                except OSError as exc:
                    self.problems.append({"file": rel, "reason": str(exc)})
                continue
            known = ext in extract.SQL_FILES or ext in extract.LANG or ext in extract.MARKUP or name in ("dockerfile", "crontab", "makefile", ".pgpass", ".my.cnf", ".env") or name.startswith("dockerfile")
            if not known:
                continue
            try:
                if os.path.getsize(path) > 60_000_000:
                    self.problems.append({"file": rel, "reason": "larger than 60 MB; give a part of it, or the dump without rows"})
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
                text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else None if b"\0" in raw[:4096] else raw.decode("utf-8-sig", "replace") if "�" not in raw[:100_000].decode("utf-8", "replace") else raw.decode("cp1252", "replace")
                if text is None:
                    self.problems.append({"file": rel, "reason": "binary content"})
                    continue
                text = text.replace("\r\n", "\n")
                if len(text) > 100_000 or re.search(r"(?im)^COPY\b.*FROM\s+stdin", text):
                    text, lost = without_rows(text)
                    self.rows_left_out = getattr(self, "rows_left_out", 0) + lost
                self.files[rel] = text
                if ext in extract.SQL_FILES or ext == ".txt" and extract.LOOKS.match(re.sub(r"^\s*(?:(?:--[^\n]*|/\*[\s\S]*?\*/)\s*)*", "", text)):
                    source = extract.template(text) if re.search(r"\{[{%]|\$[({]", text) else text
                    self.sql.append(Unit(rel, source, default=default))
                    u = self.sql[-1]
                    if u.how == "not recognized" and len(u.tokens) > 30 and u.dialect == "ansi":
                        self.problems.append({"file": rel, "reason": "database not recognized, read as standard SQL. Name it with --engine, or with a first line such as: -- database: PostgreSQL 16"})
                    continue
                lang = extract.LANG.get(ext) or ("sh" if name in ("crontab", "makefile") or name.startswith("dockerfile") else None)
                if lang == "c" and re.search(r"\bEXEC\s+SQL\b", text):
                    lang = "embedded"
                got = extract.statements(text, lang) if lang else extract.markup(text, ext)
                hint = default or self.host_dialect(text)
                for t, line, end, call, how in got:
                    v = Unit(rel, t, line=line, default=hint)
                    if not v.statements and not v.modules:
                        continue
                    v.host_end = end
                    self.host.append((v, lang or extract.MARKUP.get(ext, "tool"), call, how))
            except (OSError, ValueError, RecursionError, IndexError) as exc:
                self.problems.append({"file": rel, "reason": f"{type(exc).__name__}: {exc}"})

    @staticmethod
    def host_dialect(text):
        """Which database does this program talk to? From its driver."""
        for d, words in (("sqlite", r"sqlite3?\b|System\.Data\.SQLite|better-sqlite3"), ("postgres", r"psycopg|asyncpg|npgsql|\bpg\b.*(?:Pool|Client)|postgresql|PQexec|\bpsql\b"), ("mysql", r"mysql|mariadb|pymysql|MySqlConnection"), ("oracle", r"cx_Oracle|oracledb|OracleConnection|jdbc:oracle|sqlplus|ociexecute"),
                         ("tsql", r"pyodbc|SqlConnection|SqlCommand|mssql|sqlcmd|SQLOLEDB|SQLNCLI|MSOLEDBSQL|ODBC Driver \d+ for SQL|jdbc:sqlserver|pymssql|osql\b"), ("firebird", r"fdb\b|firebird|FbConnection|isql-fb"), ("db2", r"ibm_db|jdbc:db2"), ("access", r"Microsoft\.(?:Jet|ACE)\.OLEDB|CurrentDb|DoCmd|\.mdb|\.accdb"),
                         ("historian", r"piodbc|PIConnection|INSQL|wwRetrievalMode"), ("snowflake", r"snowflake"), ("cloud", r"bigquery|redshift|databricks|pyspark|cassandra|clickhouse"), ("timeseries", r"influxdb|taos"), ("teradata", r"teradata")):
            if re.search(words, text, re.I):
                return d, ""
        return None

    def every(self):
        """(unit, statement, module, language)"""
        for u in self.sql:
            for s in u.statements:
                yield u, s, None, None
            for m in u.modules:
                for s in m.statements:
                    yield u, s, m, None
        for u, lang, call, how in self.host:
            for s in u.statements:
                yield u, s, None, lang
            for m in u.modules:
                for s in m.statements:
                    yield u, s, m, lang

    def units(self):
        yield from self.sql
        for u, _, _, _ in self.host:
            yield u

    def schema(self):
        self.tables, self.views, self.grants, self.triggers, self.procedures = {}, {}, [], [], {}
        self.members, self.links, self.row_rules, self.forced = [], [], set(), set()
        self.enabled, self.owners = set(), {}
        late = []
        for u, s, m, lang in self.every():
            if s.kind in ("CREATE", "RECREATE") and " TABLE " in s.n[:60]:
                t = read_table(s, u)
                if t:
                    u.created.add(t.name)
                if t and (t.name not in self.tables or not self.tables[t.name].columns):
                    self.tables[t.name] = t
                    t.module = m
            elif s.kind in ("CREATE", "ALTER") and (v := re.match(r"(?:CREATE|ALTER)(?: OR (?:REPLACE|ALTER))?.{0,120}?\b(?:MATERIALIZED )?VIEW (?:IF NOT EXISTS )?([^\s(]+)", s.n)):
                self.views[bare(v[1])] = (u, s)
            elif s.kind in ("ALTER", "CREATE", "COMMENT", "EXEC", "EXECUTE", "CALL", "SELECT"):
                late.append((u, s))
            if s.kind in ("GRANT", "DENY", "REVOKE"):
                self.read_grant(u, s, m)
        for u, s in late:
            self.read_change(u, s)
        for u in self.units():
            for m in u.modules:
                if m.kind == "TRIGGER":
                    self.read_trigger(u, m)
                else:
                    self.procedures.setdefault(bare(m.name), (u, m))

    def read_grant(self, u, s, m):
        g = re.match(r"(GRANT|DENY|REVOKE) (?:GRANT OPTION FOR )?(.*?)(?: ON (?:(?:TABLE|OBJECT ::|OBJECT::|SCHEMA|DATABASE|ALL TABLES IN SCHEMA|FUNCTION|PROCEDURE|SEQUENCE|SCHEMA ::) ?)?(\S+(?: \. ?\S+)?)(?: \(.*?\))?)? (TO|FROM) (.*)$", s.n)
        if not g:
            return
        k = next((i for i, x in enumerate(s.t) if x.up in ("TO", "FROM")), len(s.t))
        tail = []
        for x in s.t[k + 1:]:
            if x.up in ("WITH", "IDENTIFIED", "CASCADE", "RESTRICT", "AS", "GRANTED"):
                break
            if x.up not in ("USER", "GROUP", "ROLE"):
                tail.append(x)
        who = ["".join(x.text for x in p).upper() for p in split(tail)]
        self.grants.append({"do": g[1], "rights": g[2], "object": bare(g[3]) if g[3] else "", "full": g[3] or "", "who": who, "unit": u, "s": s, "line": s.line, "module": m})
        if not g[3]:
            self.members += [(w, g[2]) for w in who if g[1] == "GRANT"]

    def read_change(self, u, s):
        n = s.n
        if " OWNER TO " in n and (m := re.match(r"ALTER (?:FUNCTION|PROCEDURE|ROUTINE|VIEW|AGGREGATE) ([^\s(]+).* OWNER TO (\S+)", n)):
            self.owners[bare(m[1])] = m[2]
        if m := re.match(r"ALTER TABLE (?:IF EXISTS )?(?:ONLY )?([^\s(]+)", n):
            t = self.tables.get(bare(m[1]))
            cols = lambda k: [x.text.upper() for x in inner(s.t, next((i for i, y in enumerate(s.t) if y.text == "(" and s.starts[i] >= k), 0)) if x.kind in (WORD, QID) and x.up not in ("ASC", "DESC")]
            if t:
                for m2 in re.finditer(r"\b(PRIMARY KEY|UNIQUE|FOREIGN KEY|CHECK)\b", n):
                    if m2[1] == "PRIMARY KEY":
                        t.pk = cols(m2.start()) or t.pk
                    elif m2[1] == "UNIQUE":
                        t.unique.append(cols(m2.start()))
                    elif m2[1] == "FOREIGN KEY":
                        t.foreign.append((cols(m2.start()), bare((re.search(r"REFERENCES ([^\s(]+)", n[m2.start():]) or [0, ""])[1]), n, s.line))
                    else:
                        t.checks.append((n[m2.start():], s.line, u))
            if "ENABLE ROW LEVEL SECURITY" in n:
                self.row_rules.add(bare(m[1]))
            if "FORCE ROW LEVEL SECURITY" in n:
                self.forced.add(bare(m[1]))
            if "SYSTEM_VERSIONING = ON" in n:
                self.enabled.add(("versioned", bare(m[1])))
        elif m := re.match(r"CREATE (UNIQUE )?(?:CLUSTERED |NONCLUSTERED |BITMAP |FULLTEXT |SPATIAL |COLUMNSTORE |ASC |DESC |DESCENDING )*INDEX (?:CONCURRENTLY )?(?:IF NOT EXISTS )?(\S+ )?ON (?:ONLY )?([^\s(]+)", n):
            t = self.tables.get(bare(m[3]))
            if t:
                k = next((i for i, x in enumerate(s.t) if x.text == "("), None)
                c = [p[0].text.upper() for p in split(inner(s.t, k))] if k is not None else []
                (t.unique if m[1] else t.indexes).append(c)
        elif m := re.match(r"ALTER (?:SERVER )?ROLE (\S+) ADD MEMBER (\S+)", n):
            self.members.append((m[2], m[1]))
        elif re.match(r"EXEC(?:UTE)? (?:\S+\.)?SP_ADD(?:SRV)?ROLEMEMBER", n):
            x = [y.upper() for y in s.texts()]
            if len(x) >= 2:
                self.members.append((x[1], x[0]) if "SRV" not in n else (x[0], x[1]))
        elif m := re.match(r"CREATE (?:PUBLIC )?DATABASE LINK (\S+)|CREATE SERVER (\S+)", n):
            self.links.append((bare(m[1] or m[2]), u, s))
        elif re.match(r"EXEC(?:UTE)? (?:\S+\.)?SP_ADDLINKEDSERVER", n):
            self.links.append(((s.texts() or ["?"])[0].upper(), u, s))

    def read_trigger(self, u, m):
        n = m.head.n
        t = re.search(r"\b(?:ON|FOR) (?!EACH|EVERY|ALL)([^\s(]+)(?: |$)", n)
        ev = re.search(r"\b(?:AFTER|BEFORE|FOR|INSTEAD OF|ACTIVE)\b(.*)", n)
        self.triggers.append({"name": bare(m.name), "table": bare(t[1]) if t else "", "events": set(re.findall(r"INSERT|UPDATE|DELETE", ev[1] if ev else n)), "unit": u, "module": m})

    # ---- questions the checks ask
    def column(self, tables, col):
        """The column by name, in the tables of the statement, or in the only table that has it."""
        found = [(self.tables[t], self.tables[t].columns[col]) for t in tables if t in self.tables and col in self.tables[t].columns]
        if found:
            return found[0]
        if not any(t in self.tables for t in tables):
            every = [(t, t.columns[col]) for t in self.tables.values() if col in t.columns]
            if len(every) == 1:
                return every[0]
        return None, None


NAME = r"((?:[\w$#@]+\.)*[\w$#@]+)"
NOT_ALIAS = {"ON", "WHERE", "SET", "INNER", "LEFT", "RIGHT", "FULL", "JOIN", "CROSS", "ORDER", "GROUP", "USING", "HAVING", "UNION", "LIMIT", "VALUES", "SELECT", "NATURAL", "FOR", "WITH", "FETCH", "OFFSET", "AS", "INTO", "WHEN", "OPTION", "CONNECT", "START", "WINDOW", "LOOP", "THEN", "RETURNING", "EXCEPT", "INTERSECT", "MINUS", "FROM", "DEFAULT", "OUTPUT", "TABLESAMPLE", "EMIT", "PIVOT", "ALLOW", "PER", "OUTER", "DO", "SAMPLE", "LATEST"}


def sources(n):
    """[(table, alias)] in FROM, JOIN, INTO, UPDATE and MERGE of a normalized text."""
    out = []
    for m in re.finditer(rf"(?<![@:\w$])(?:FROM|JOIN|INTO|UPDATE|MERGE INTO|MERGE|USING|TABLE)(?: ONLY| LATERAL)? {NAME}(?: \)?(?:AS )?{NAME})?", n):
        a = m[2] if m[2] and m[2] not in NOT_ALIAS else None
        if m[1] not in ("SELECT", "SET", "TOP", "DUAL", "VALUES", "TABLE", "LATERAL"):
            out.append((bare(m[1]), bare(a) if a else bare(m[1])))
    for m in re.finditer(rf"(?<![@:\w$])FROM {NAME}(?: (?:AS )?{NAME})?((?: , {NAME}(?: (?:AS )?[\w$#@]+)?)+)", n):
        for p in m[3].split(" , ")[1:]:
            w = [x for x in p.split() if x != "AS"]
            if w and w[0] not in NOT_ALIAS:
                out.append((bare(w[0]), bare(w[-1]) if w[-1] not in NOT_ALIAS else bare(w[0])))
    return out


def clause(n, word):
    """The text of the outer WHERE, ON, ORDER BY ... up to the next clause on the same level."""
    d, k = 0, None
    stops = (" GROUP BY ", " ORDER BY ", " HAVING ", " LIMIT ", " UNION ", " FETCH ", " OPTION ", " FOR ", " RETURNING ", " WINDOW ", " WITH UR", " EXCEPT ", " INTERSECT ", " MINUS ", " QUALIFY ", " CONNECT BY ", " START WITH ")
    for i, c in enumerate(n):
        if c == "(":
            d += 1
        elif c == ")":
            d -= 1
            if k is not None and d < 0:
                return n[k:i]
        elif d == 0 and c == " ":
            if k is None and n.startswith(f" {word} ", i):
                k = i + len(word) + 2
            elif k is not None and i > k and any(n.startswith(x, i) for x in stops if x.strip() != word):
                return n[k:i]
    return n[k:] if k is not None else None


def outer_text(n):
    """The text with everything in brackets replaced by ()."""
    out, d = [], 0
    for c in n:
        if c == "(":
            if d == 0:
                out.append("(")
            d += 1
        elif c == ")":
            d -= 1
            if d == 0:
                out.append(")")
        elif d <= 0:
            out.append(c)
    return "".join(out)


def selects(n):
    """Every SELECT with its own level only: (start, text). What is in deeper brackets is replaced by ()."""
    for m in re.finditer(r"(?:^|(?<=[ (]))SELECT\b", n):
        d, k = 0, len(n)
        for i in range(m.start(), len(n)):
            if n[i] == "(":
                d += 1
            elif n[i] == ")":
                d -= 1
                if d < 0:
                    k = i
                    break
        part = outer_text(n[m.start():k])
        cut = re.search(r" (?:UNION|EXCEPT|INTERSECT|MINUS)\b", part)
        yield m.start(), part[:cut.start()] if cut else part, n[m.start():k]
