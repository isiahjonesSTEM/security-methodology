"""Checks of the result: types, missing values, logic, time, transactions, errors, triggers and load."""
import re

from project import AUDIT, CONTROL, HISTORY, MEASURED, NAME, TIMELIKE, bare, clause, outer_text, selects, sources
from sqlmodel import NUM, NUMERIC, OP, QID, STR, TEXTUAL, TSQLISH, VAR, WORD, close_of, inner, outer, split, text

NOW = r"(?:GETDATE|SYSDATETIME|CURRENT_TIMESTAMP|SYSDATE|NOW|LOCALTIMESTAMP|SYSTIMESTAMP|GETUTCDATE|SYSUTCDATETIME|CLOCK_TIMESTAMP)"
LOCALNOW = r"\b(?:GETDATE \(|SYSDATETIME \(|SYSDATE\b|LOCALTIMESTAMP\b|LOCALTIME\b)"
DML = ("INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE", "UPSERT")
TOO_FLOAT = r"(?:\w*(?:AMOUNT|PRICE|COST|ENERGY|KWH|WEIGHT|BATCH_?(?:SIZE|AMOUNT)|QTY|QUANTITY|TOTAL|LIMIT|MONEY|MASS|DOSE|VOLUME|TARE|CREDIT)\w*)"
INTEGER = re.compile(r"^(?:TINY|SMALL|MEDIUM|BIG)?INT(?:EGER|2|4|8)?\b|^BIT\b|^PLS_INTEGER|^(?:BIG)?SERIAL\b|^UNSIGNED", re.I)
FLOATING = re.compile(r"^(?:FLOAT\d?|REAL|DOUBLE|BINARY_(?:FLOAT|DOUBLE)|SINGLE)\b", re.I)
TIMES = re.compile(r"^(?:DATE|DATETIME2?|SMALLDATETIME|TIMESTAMP\w*|DATETIMEOFFSET|TIME)\b", re.I)


def is_time(t):
    return bool(TIMES.match(t or ""))


def text_type(t):
    return bool(TEXTUAL.match(t or ""))


def type_of(tok, m, tables, c):
    """Type of a parameter, variable or column."""
    up = tok.text.upper()
    if m and up in m.params:
        return m.params[up]
    if m and up in m.vars:
        return m.vars[up]
    if tok.kind == VAR:
        return ""
    col = c.column(tables, up)[1]
    return col["type"] if col else ""


# ---------- tables
def table(r, u, t, c):
    m = getattr(t, "module", None)
    if t.temp or t.name.startswith("@"):
        return
    names = set(t.columns)
    for name, k in t.columns.items():
        n, typ, line = k["n"], k["type"], k["line"]
        hit = lambda rule, note: r.hit("SQL-" + rule, line, m, note, [name])
        if FLOATING.match(typ) and re.fullmatch(TOO_FLOAT, name):
            hit("TYP-01", f"{name} is {typ.lower()}")
        if re.fullmatch(r"NUMBER|DECIMAL|NUMERIC", typ) and u.dialect != "sqlite" and "PRIMARY KEY" not in n:
            hit("TYP-02", f"{name} is {typ.lower()} without size")
        if re.match(r"(?:TINY|SMALL|MEDIUM)?INT(?:EGER|4|2)?$|SERIAL$|SMALLSERIAL$", typ) and re.search(r"\bIDENTITY\b|AUTO_INCREMENT|\bSERIAL\b", n) and re.fullmatch(HISTORY, t.name):
            hit("TYP-03", f"{t.name} gets many rows, and {name} is {typ.lower()}")
        if typ == "VARCHAR" and u.dialect in ("tsql", "sybase"):
            hit("TYP-05", "without a length it holds one character")
        if re.fullmatch(MEASURED, name) and (NUMERIC.match(typ) or not typ) and not re.search(r"_(?:C|F|K|BAR|MBAR|PSI|K?PA|PCT|PERCENT|RPM|HZ|KW|KG|M|MM|L|V|A|S|M3H|LMIN|GPM|DEG\w*)$", name) and not re.search(r"UNIT|UOM|EU\b", " ".join(names)) and not re.search(r"(?i)\b(?:bar|psi|kpa|°?[cf]\b|celsius|fahrenheit|kelvin|rpm|hz|m3/?h|l/min|percent|%|mm|kw|volt|amp|gpm|mbar|unit)", comment_at(u, line)):
            hit("TYP-09", f"{name} says no unit, and {t.name} has no column for it")
        if typ in ("SMALLDATETIME",) or re.fullmatch(r"\w*(?:EVENT|ALARM|TRIP|SOE|SEQUENCE)\w*", t.name) and (typ == "DATETIME" and u.dialect in ("tsql", "mysql", "sybase") or typ == "TIMESTAMP" and u.dialect == "mysql" or typ == "DATE" and u.dialect == "oracle"):
            hit("TIM-04", f"{name} is {typ.lower()}")
        elif typ == "TIMESTAMP" and u.dialect in ("postgres", "oracle", "timeseries") and "TIME ZONE" not in n:
            hit("TIM-01", f"{name} has no time zone")
        if re.search(rf"DEFAULT \(* ?{LOCALNOW}", n):
            hit("TIM-01", "the local clock is stored")
        if typ == "TIMESTAMP" and u.dialect == "mysql" and not re.fullmatch(r"\w*(?:EVENT|ALARM|TRIP|SOE|SEQUENCE)\w*", t.name) or INTEGER.match(typ) and not typ.startswith("BIG") and re.fullmatch(r"\w*(?:EPOCH|UNIX\w*|TS|TIMESTAMP)", name):
            hit("TIM-06", f"{name} ends in January 2038")
        if re.search(rf"DEFAULT \(* ?{NOW}\b", n) and re.fullmatch(TIMELIKE, name) and any(re.fullmatch(MEASURED, x) for x in names) and sum(1 for x in names if re.fullmatch(TIMELIKE, x)) == 1:
            hit("TIM-02", "the only time is the time of arrival")
        d = re.search(r"\bDEFAULT \(* ?(?:N?'~'|- 1\b|-?0(?:\.0*)?\b|TRUE\b|1\b)", n)
        if d and (re.fullmatch(MEASURED, name) or re.fullmatch(r"\w*(?:QUALITY|VALID|HEALTHY|_OK)\w*", name) or any(x.kind == STR and x.text.startswith("1900-01-01") for x in k["t"])):
            hit("SCH-06", f"{name} looks right when nothing was given")
        if g := re.search(r"\bCHECK \(", n):
            if not k["notnull"] and "IS NOT NULL" not in n:
                hit("NUL-06", f"{name} can be missing, and then the rule passes")
        if re.fullmatch(r"\w*(?:STATUS|STATE|MODE|PERCENT\w*|PRIORITY|SEVERITY|PHASE|SHIFT)", name) and not any(re.search(rf"\b{re.escape(name)}\b", x[0]) for x in t.checks) and not any(name in f[0] for f in t.foreign) and not re.match(r"BIT|BOOL|ENUM|SET", typ):
            hit("SCH-03", f"any value fits into {name}")
        if re.search(rf"{'(?:^|_)(?:PASSWORD|PASSWD|PWD|PIN)$'}", name) and (text_type(typ) or not typ) and not re.search(r"HASH|SALT|VERIFIER", " ".join(names)):
            hit("SEC-02", f"{name} is {typ.lower() or 'text'}")
        if k["quoted"] and name in RESERVED or re.search(r"_(?:INT|NUM|DATE)$", name) and text_type(typ):
            hit("QLT-06", f"{name} is a reserved word" if name in RESERVED else f"{name} is {typ.lower()}")
        if re.match(r"VECTOR|HALFVEC", typ) and not re.search(r"MODEL", " ".join(names)):
            hit("AIM-06", "which model made the vector is not stored")
        if g := re.fullmatch(r"(\w+)_(?:ID|NO|CODE)", name):
            other = next((x for x in (g[1], g[1] + "S", g[1] + "ES") if x in c.tables and x != t.name), None)
            if other and t.pk != [name] and not any(name in f[0] for f in t.foreign):
                hit("SCH-02", f"{name} means {other}, and only the program knows")
    for row, line, where in t.checks:
        for name in t.columns if where is u else ():
            if t.nullable(name) and re.search(rf"\b{re.escape(name)}\b", row) and "IS NOT NULL" not in row and "CHECK" not in t.columns[name]["n"]:
                r.hit("SQL-NUL-06", line, m, f"{name} can be missing, and then the rule passes")
                break
    keys = [x for x in [t.pk, *t.unique] if x]
    if not keys and t.columns and u.dialect not in ("stream", "historian", "timeseries") and "EXTERNAL" not in t.kind and "VIRTUAL" not in t.kind and not (u.dialect == "teradata" and "PRIMARY INDEX" in t.options):
        r.hit("SQL-SCH-01", t.line, m, "")
    if u.dialect in ("snowflake", "cloud") and (keys or t.foreign):
        r.hit("SQL-DIA-10", t.line, m, "the engine does not hold to the key")
    if u.dialect == "timeseries" and not keys:
        r.hit("SQL-DIA-16", t.line, m, "the same time and tag can come twice")
    if u.dialect == "sqlite" and not t.strict and not any("TYPEOF" in x[0] for x in t.checks) and any(k["type"] for k in t.columns.values()):
        r.hit("SQL-TYP-11", t.line, m, "without STRICT, text fits into a number column")
    generic = {"NAME", "KEY", "ATTRIBUTE", "ATTR", "PARAM", "PARAMETER", "PROPERTY", "FIELD", "ATTRIBUTE_NAME", "PARAM_NAME", "PROPERTY_NAME", "FIELD_NAME"}
    if names & generic and any(x in ("VALUE", "VAL", "ATTRIBUTE_VALUE", "PARAM_VALUE", "PROPERTY_VALUE", "FIELD_VALUE") and text_type(t.columns[x]["type"]) for x in names) and len(names) <= 6:
        r.hit("SQL-SCH-10", t.line, m, "every value is text")
    if len(t.indexes) + len(t.unique) > 6 or any(a and b and i != j and b[:len(a)] == a for i, a in enumerate(t.indexes) for j, b in enumerate(t.indexes)):
        r.hit("SQL-RES-04", t.line, m, f"{len(t.indexes)} indexes; look for those that begin with the same columns")
    for cols, other, row, line in t.foreign:
        o = c.tables.get(other)
        if o:
            same = [x for x in t.columns if x in o.columns and x not in cols and x not in t.pk and x not in o.pk and not re.fullmatch(r"ID|NAME|\w*(?:CREATED|CHANGED|UPDATE|MODIFIED)\w*|COMMENT|NOTE|DESCRIPTION|STATUS|VERSION|ACTIVE|UNIT|TS|\w*TIME\w*", x) and not x.endswith("_ID")]
            if same:
                r.hit("SQL-SCH-08", t.columns[same[0]]["line"], m, f"{same[0]} is in {o.name} too")
    if re.search(r"(?:_OLD|_BAK|_BACKUP|_COPY|_TMP|_OLD\d+|\d{6,8})$", t.name):
        r.hit("SQL-QLT-04", t.line, m, "name of a copy that stayed")


RESERVED = {"ORDER", "USER", "GROUP", "SELECT", "TABLE", "INDEX", "KEY", "DATE", "TIME", "LEVEL", "STATUS_", "FROM", "TO", "CHECK", "DEFAULT", "LIMIT", "OFFSET", "ROW", "ROWS", "COLUMN", "VALUES", "WHERE", "CASE", "END", "DESC", "ASC", "PRIMARY", "TRIGGER", "PLAN", "FUNCTION"}


def comment_at(u, line):
    return " ".join(x for n, x in u.comments if n == line)


# ---------- one statement
def statement(r, u, s, m, c, lang=None):
    n = s.n
    src = sources(n)
    tables = [t for t, _ in src]
    alias = {a: t for t, a in src}
    real = {t for t in tables if t in c.tables}
    where = clause(n, "WHERE") if s.kind in ("SELECT", "UPDATE", "DELETE", "WITH", "INSERT", "IF", "SET", "MERGE", "DECLARE") else None
    hit = lambda rule, k, note, names=(): r.hit("SQL-" + rule, s.line_at(max(0, k)), m, note, names)
    # ---- missing values
    cond = " ".join(x[0] for x in re.finditer(r"\b(?:WHERE|ON|HAVING|WHEN|IF|AND|OR|WHILE|UNTIL|CHECK|ELSIF|NOT)\b[^;]*", n)) if s.kind not in ("DECLARE",) else ""
    if g := re.search(r"(?:\b(?:WHERE|ON|HAVING|WHEN|IF|AND|OR|WHILE|UNTIL|ELSIF|NOT|\() )(?:(?! SET | VALUES |=).)*? (?:=|<>|!=) NULL\b(?! ::)", n):
        if not (s.kind == "UPDATE" and " WHERE " not in n[:g.start() + 6] and not g[0].startswith("WHERE")):
            hit("NUL-01", g.end() - 4, "")
    if u.dialect == "oracle" and (g := re.search(r"(?:=|<>|!=) '~'", n)) and s.kind not in ("SET", "INSERT") and " := " not in n:
        k = s.token_at(g.end() - 1)
        if s.t[k].text == "" and (where or s.kind in ("IF", "ELSIF")):
            hit("NUL-05", g.start(), "in Oracle, empty text is NULL, so this is never true")
    for g in re.finditer(r"\bNOT IN \(", n):
        k = s.token_at(g.end() - 1)
        body = " ".join(x.up if x.kind == WORD else x.text for x in inner(s.t, k))
        if re.match(r"SELECT ", body):
            col = re.match(r"SELECT (?:DISTINCT )?(?:\w+ \. )?([\w@$#]+)", body)
            inside = [bare(x[0]) for x in sources(re.sub(r" \. ", ".", body))]
            t, k2 = c.column(inside, col[1]) if col else (None, None)
            if not re.search(r"IS NOT NULL|\bCOALESCE\b|\bISNULL\b", body) and not (t is not None and not t.nullable(col[1])):
                hit("NUL-02", g.start(), "one NULL in the list, and no row comes back")
        elif re.search(r"\bNULL\b", body):
            hit("NUL-02", g.start(), "NULL stands in the list")
    for g in re.finditer(r"\b(AVG|SUM|COUNT) \( (?:\w+\.)?(\w+) \)", n):
        t, k = c.column(tables, g[2])
        if t is not None and not t.temp and t.nullable(g[2]) and not re.search(rf"\b{g[2]} IS (?:NOT )?NULL|COUNT \( \* \)", n):
            hit("NUL-03", g.start(), f"{g[2]} can be missing, and nobody counts how often")
    for g in re.finditer(r"\b(?:ISNULL|COALESCE|NVL|IFNULL|NZ|ZEROIFNULL) \( (?:MAX \( |AVG \( )?(?:\w+\.)?(@?\w+)(?: \))? ,? ?(-? ?[\d.]+|\w+)? ?\)?", n):
        if re.fullmatch(rf"@?(?:LAST_|OLD_|P_|V_)?{MEASURED}|@?\w*(?:SETPOINT|LIMIT)\w*", g[1]) and (g[2] is None or re.match(r"-? ?[\d.]", g[2]) or re.search(r"LAST|OLD|PREV", g[2])):
            hit("NUL-04", g.start(), f"a missing {g[1].lower()} goes on as {g[2] or 'a number'}")
    if u.dialect != "oracle" and re.search(r"\|\||\+", n) and s.kind in ("SELECT", "INSERT", "UPDATE", "SET", "WITH"):
        for i, x in enumerate(s.t[1:-1], 1):
            if x.kind == OP and x.text in ("||", "+") and not (i + 2 < len(s.t) and s.t[i + 2].text == "(") and (s.t[i - 1].kind == STR or s.t[i + 1].kind == STR):
                for y in (s.t[i - 1], s.t[i + 1]):
                    t, k = c.column(tables, y.text.upper()) if y.kind in (WORD, QID) else (None, None)
                    if t is not None and t.nullable(y.text.upper()) and text_type(k["type"]):
                        hit("NUL-05", s.starts[i], f"{y.text} can be missing, and then the whole text is", [y.text])
    values(r, u, s, m, c, n, tables, hit)
    if s.kind in ("SELECT", "WITH", "INSERT", "CREATE", "DECLARE", "UPDATE", "DELETE", "IF", "SET", "FOR", "RETURN", "MERGE", "OPEN", "ALTER") or " SELECT " in n:
        rows(r, u, s, m, c, n, src, alias, tables, real, where, hit, lang)
    if s.kind in ("UPDATE", "DELETE") and not lang == "text":
        tail = outer_text(n)
        w = clause(n, "WHERE")
        joined = re.search(r"\b(?:INNER |LEFT |RIGHT )?JOIN\b| FROM .* , ", tail)
        first = bare((re.match(rf"(?:UPDATE|DELETE FROM|DELETE)(?: TOP \(\))?(?: ONLY)? {NAME}", tail) or [0, ""])[1])
        if (w is None and not joined or w is not None and re.fullmatch(r"\s*(?:\(? ?(?:1 = 1|TRUE|1|0 = 0) ?\)?)\s*(?:OR .*)?", w)) and not first.startswith(("#", "@")) and not (first in c.tables and c.tables[first].temp) and not re.match(r"(?:UPDATE STATISTICS|DELETE STATISTICS|UPDATE OF)", n):
            hit("LOG-01", 0, f"every row of {first.lower() or 'the table'}")
        if s.kind == "DELETE" and re.fullmatch(HISTORY, first) and w and re.search(r"<|BETWEEN", w) and not re.search(r"\bTOP\b|\bLIMIT\b|ROWNUM|FETCH FIRST", n) and not re.search(r"ROWNUM|CTID", w):
            hit("RES-11", 0, f"all old rows of {first.lower()} in one statement")
    system = bool(tables) and all(x.startswith(("#", "@", "DM_", "SYS")) for x in tables)
    if re.search(r"\bWHERE\b", n):
        if g := not system and re.search(r"(?:\b(?:WHERE|AND|OR|ON)\b (?:NOT )?\(? ?)(CONVERT|CAST|YEAR|MONTH|DAY|UPPER|LOWER|SUBSTRING|SUBSTR|LEFT|TRUNC|TO_CHAR|DATE|DATEPART|DATEADD|ISNULL|COALESCE|NVL|LTRIM|RTRIM|TRIM|DATE_TRUNC|DATE_FORMAT|STRFTIME) \( [^@:?]*?\b[A-Z]\w*[^@:?]*?\) (?:=|<|>|<=|>=|LIKE|BETWEEN|IN)", n):
            hit("RES-03", g.start(1), f"{g[1]} around the column hides its index")
        for g in re.finditer(r"\bLIKE N?'~'", n):
            x = s.t[s.token_at(g.end() - 2)]
            left = s.t[max(0, s.token_at(g.start()) - 1)]
            if left.kind == VAR or left.up == "NOT" and s.t[max(0, s.token_at(g.start()) - 2)].kind == VAR or system:
                continue
            if x.kind == STR and x.text.startswith("%") and "\x01" not in x.text:
                hit("RES-03", g.start(), "a search that begins with % reads every row")
        w = clause(n, "WHERE") or ""
        for t in real:
            if re.fullmatch(HISTORY, t) and not c.tables[t].temp:
                used = [x for x in re.findall(r"(?:\w+\.)?(\w+)(?= (?:=|<|>|>=|<=|BETWEEN|IN)\b| (?:=|<|>|>=|<=) )", n[n.find(" FROM "):]) if x in c.tables[t].columns]
                if used and not any(c.tables[t].leading(x) for x in used):
                    hit("RES-03", 0, f"{t.lower()} has no index that begins with {' or '.join(x.lower() for x in dict.fromkeys(used))}")
    # ---- numbers of the project
    if g := re.search(r"\b(?:\w+\.)?(\w*(?:STATUS|STATE|AREA|TYPE|MODE|REASON|CATEGORY))(?:_ID|_NO)? (?:=|<>|!=|IN \() (\d+)\b", n):
        if int(g[2]) > 1 and s.kind in ("SELECT", "UPDATE", "DELETE", "IF", "WITH", "INSERT", "SET", "WHILE", "ELSIF") and not s.kind == "SET":
            hit("QLT-03", g.start(1), f"{g[1].lower()} {g[2]} says nothing")
    if s.kind == "INSERT" and re.match(rf"INSERT (?:INTO )?{NAME} (?:VALUES|SELECT)\b", n) and not re.match(r"INSERT (?:INTO )?[#@]", n):
        first = bare(target(s))
        if first not in u.no_names:
            u.no_names.add(first)
            hit("IFC-11" if lang else "QLT-01", 0, "no names of columns")
    if g := re.search(r"\bORDER BY \d+\b", n):
        hit("QLT-01", g.start(), "a column by its number")


def values(r, u, s, m, c, n, tables, hit):
    """Division, conversion, cut text and compared types."""
    t = s.t
    ty = lambda x: type_of(x, m, tables, c) if x.kind in (WORD, QID, VAR) else "INT" if x.kind == NUM and re.fullmatch(r"\d+", x.text) else ""
    for i in range(1, len(t) - 1):
        x = t[i]
        if x.kind != OP:
            continue
        a, b = t[i - 1], t[i + 1]
        if x.text == "/" and u.dialect not in ("mysql", "oracle", "access", "snowflake") and not (b.kind == NUM and (a.kind == NUM or b.text in ("0", "1", "2", "8", "24", "60", "1000", "1024", "3600", "86400"))):
            left = INTEGER.match(ty(a) or "") or a.text == ")" and re.search(r"\b(?:COUNT|DATEDIFF|LEN) \($", n[:s.starts[max(0, opening(t, i - 1) + 1)]].rstrip())
            right = INTEGER.match(ty(b) or "") or b.up == "COUNT"
            if left and right:
                hit("TYP-02", s.starts[i], "whole number divided by whole number")
        elif x.text in ("*", "/") and any((ty(y) or "").endswith("MONEY") for y in (a, b)):
            hit("TYP-02", s.starts[i], "MONEY rounds to four digits at every step")
        elif x.text in ("=", "<", ">", "<=", ">=", "<>", "!=") and s.kind in ("SELECT", "UPDATE", "DELETE", "IF", "WITH", "INSERT", "MERGE", "WHILE") and not (s.kind == "UPDATE" and " WHERE " not in n[:s.starts[i]]):
            if x.text == "=" and i > 1 and u.dialect in TSQLISH and (t[i - 2].text in (",",) or t[i - 2].up in ("SELECT", "SET")) and s.kind in ("SELECT", "UPDATE", "INSERT"):
                continue            # a name for a column, not a comparison
            ta, tb = ty(a), ty(b)
            column = [y for y, k in ((a, ta), (b, tb)) if text_type(k)]
            number = [y for y, k in ((a, ta), (b, tb)) if y.kind == NUM or k and NUMERIC.match(k)]
            if column and number and a.kind != STR and b.kind != STR and not (b.up in ("CONVERT", "CAST")):
                hit("TYP-04", s.starts[i], f"{column[0].text} is text and {number[0].text} is not")
            for p, k in ((a, b), (b, a)):
                size = lambda z: re.search(r"\((\d+)\)", z or "")
                if p.text.upper() in (m.params if m else {}) and k.kind in (WORD, QID):
                    col = c.column(tables, k.text.upper())[1]
                    if col and text_type(col["type"]) and text_type(ty(p)) and size(ty(p)) and size(col["type"]) and int(size(ty(p))[1]) < int(size(col["type"])[1]):
                        hit("TYP-05", s.starts[i], f"{p.text} holds {size(ty(p))[1]} characters, and {k.text} {size(col['type'])[1]}")
        if x.text in ("=",) and (g := re.search(r"\b(UPPER|LOWER) \( [\w.@]+ \) = ([\w.@:]+)(?! \()", n)) and i == 1 + s.token_at(g.start()) + 3:
            hit("TYP-07", g.start(), "only one side is changed to capitals or small letters")
    if g := re.search(r"\bSUM \( (?:\w+\.)?(\w+) \)", n):
        col = c.column(tables, g[1])[1]
        if col and re.match(r"(?:SMALL|TINY)?INT(?:EGER)?$", col["type"]) and u.dialect in ("tsql", "sybase"):
            hit("TYP-03", g.start(), f"the sum of {g[1].lower()} is INT, too, and stops at 2,147,483,647")
    for g in re.finditer(r"\bCAST \( (?:\w+\.)?(@?\w+) AS N?(?:VAR)?CHAR \)|\bCONVERT \( N?(?:VAR)?CHAR , (?:\w+\.)?(@?\w+)(?: ,| \))", n):
        x = s.t[s.token_at(g.start(1) if g[1] else g.start(2))]
        size = re.search(r"\((\d+|MAX)\)", ty(x) or "", re.I)
        if u.dialect in TSQLISH and text_type(ty(x)) and size and (size[1].upper() == "MAX" or int(size[1]) > 30):
            hit("TYP-05", g.start(), f"{x.text} can be longer than the 30 characters that are kept")
    if m and re.search(r"\bDECLARE @\w+ (?:AS )?N?(?:VAR)?CHAR(?: ,|$| =)", n):
        hit("TYP-05", 0, "without a length it holds one character")
    if g := re.search(r"\b(?:TRY_CAST|TRY_CONVERT|TRY_PARSE|SAFE_CAST|TRY_TO_NUMBER|TRY_TO_DECIMAL|TRY_TO_TIMESTAMP\w*|SAFE_CONVERT_\w+) \(", n):
        whole = " ".join(x.n for x in m.statements) if m else n
        if not re.search(r"(?:\)|@\w+) IS (?:NOT )?NULL", whole):
            hit("TYP-10", g.start(), "NULL comes back when the text does not fit, and nobody looks")
    elif u.dialect in ("mysql", "sqlite", "oracle") and (g := re.search(r"\bCAST \( (@?\w+) AS (?:SIGNED|UNSIGNED|REAL|INTEGER|DECIMAL|DOUBLE|NUMERIC)", n)) and u.dialect != "oracle":
        t0 = m.params.get(g[1], "") if m else ""
        col = c.column(tables, g[1])[1]
        if text_type(t0) or col and text_type(col["type"]):
            hit("TYP-10", g.start(), "text that is no number becomes 0")
    if (g := re.search(r"\bBETWEEN\b", n)):
        col = re.search(r"(?:\w+\.)?(\w+) BETWEEN\b", n)
        if col and re.fullmatch(TIMELIKE, col[1]):
            hit("LOG-07", col.start(), f"{col[1].lower()} at the border counts twice, or the last moment is lost")
    elif any(x.kind == STR and re.search(r"23:59(?::59)?(?:\.\d+)?$", x.text) for x in t):
        k = next(i for i, x in enumerate(t) if x.kind == STR and re.search(r"23:59", x.text))
        hit("LOG-07", s.starts[k], "the time after it is lost")
    if len(re.findall(rf"\b{NOW}\b", clause(n, "WHERE") or "")) > 1 and "CASE" not in n and s.kind in ("SELECT", "UPDATE", "INSERT", "DELETE", "MERGE") and u.dialect not in ("postgres", "oracle"):
        g = re.search(rf"\b{NOW}\b", n)
        hit("LOG-12", g.start(), "asked twice, and it can change in between")
    if any(x.kind == STR and re.fullmatch(r"(?i)[\sDMYRHIST24:./,%-]*(?<![YR])(?:RR|YY)(?![YR])[\sDMYRHIST24:./,%-]*", x.text) for x in t) and re.search(r"\b(?:TO_DATE|TO_CHAR|TO_TIMESTAMP|FORMAT|STR_TO_DATE) \(", n):
        hit("TIM-06", 0, "two digits for the year")


def opening(t, k):
    d = 0
    for i in range(k, -1, -1):
        if t[i].text == ")":
            d += 1
        elif t[i].text == "(":
            d -= 1
            if d == 0:
                return i
    return 0


def rows(r, u, s, m, c, n, src, alias, tables, real, where, hit, lang):
    """Which rows come back, and which are lost or doubled."""
    for level in {clause(part, w) for _, part, _ in selects(n) for w in ("WHERE", "HAVING")} | {clause(outer_text(n), "WHERE")}:
        if level and re.search(r"\bAND\b", re.sub(r"BETWEEN \S+(?: \(\))?(?: [-+] \S+)? AND", "", level)) and re.search(r"\bOR\b", level):
            k = n.find(" OR ")
            hit("LOG-02", k + 1, "AND binds before OR")
    for start, part, full in selects(n):
        body = sources(part)
        sel = part[6:part.find(" FROM ")] if " FROM " in part else part[6:]
        w = clause(part, "WHERE")
        exists = n[:start].rstrip().endswith(("EXISTS (", "EXISTS")) or n[max(0, start - 9):start].strip().startswith("EXISTS")
        limited = re.search(r"\bTOP \(? ?\S+|\bLIMIT \S+|\bFETCH (?:FIRST|NEXT)\b|\bROWNUM (?:<|<=|=) \S+|\bFIRST \d+", part)
        sorted_inside = limited and "ROWNUM" in limited[0] and re.search(r"FROM \( SELECT\b.*\bORDER BY\b", full)
        if limited and re.search(r"\bFROM [\w.]+ \(\)|\bFROM (?:SYS\.|#|INFORMATION_SCHEMA|PG_|V\$|DBA_|ALL_|USER_)", part):
            limited = None          # a function can sort by itself, and tables of the system are asked for one row
        if limited and re.search(r"TOP \(? ?0\b|TOP \(\)", limited[0]) and re.search(r"TOP \( 0 \)|TOP 0\b", full):
            limited = None
        if limited and not exists and not sorted_inside and not re.search(r"\bORDER BY\b", part) and not re.search(r"PERCENT|LIMIT 0\b|LIMIT NULL", part) and not re.search(r"(?:MAX|MIN|COUNT|SUM|AVG) \(\)", sel):
            hit("LOG-06", start + limited.start(), "without ORDER BY any row can come")
        elif limited and "ROWNUM" in limited[0] and re.search(r"\bORDER BY\b", part):
            hit("LOG-06", start + limited.start(), "ROWNUM counts before ORDER BY sorts")
        for j in re.finditer(r"\b(?:INNER |LEFT |RIGHT |FULL )?(?:OUTER )?JOIN (?:LATERAL )?(\S+|\(\))(?: (?:AS )?(\w+))?", part):
            rest = part[j.end():]
            nxt = re.search(r"\b(?:ON|USING|JOIN|WHERE|GROUP|ORDER)\b", part[j.start(2) if j[2] in ("ON", "USING", "WHERE") else j.end():])
            if not re.search(r"\b(?:CROSS|NATURAL)\s*$", part[:j.start()]) and not (nxt and nxt[0] in ("ON", "USING")) and "APPLY" not in part[:j.start()][-8:]:
                hit("LOG-03", start + j.start(), "JOIN without a condition")
            elif re.match(r" ?(?:ON )?\(? ?(?:1 = 1|TRUE)\b", rest if j[2] != "ON" else " ON" + rest):
                hit("LOG-03", start + j.start(), "a condition that is always true")
            if j[0].startswith("LEFT") and w:
                a = j[2] if j[2] and j[2] not in ("ON", "USING", "WITH") else bare(j[1])
                for g in re.finditer(rf"\b{re.escape(a)}\.(\w+) (IS NOT NULL|=|<>|!=|<|>|<=|>=|LIKE|IN|BETWEEN)", w):
                    if not re.search(rf"\b{re.escape(a)}\.{g[1]} IS NULL", w):
                        hit("LOG-04", start + part.find(" WHERE "), f"{a.lower()}.{g[1].lower()} in WHERE drops the rows that LEFT JOIN kept")
                        break
            t = c.tables.get(bare(j[1]))
            if t and len(t.pk) > 1:
                have = [k for k in t.pk if re.search(rf"\b{k}\b", part[part.find(" FROM "):])]
                near = [c.tables[x] for x, _ in body if x in c.tables and x != t.name]
                if 0 < len(have) < len(t.pk) and any(k in x.columns for x in near for k in t.pk if k not in have):
                    hit("LOG-03", start + j.start(), f"the key of {t.name.lower()} is {', '.join(t.pk).lower()}, and only {', '.join(have).lower()} is compared")
        if re.search(r"\bFROM [\w.]+(?: (?:AS )?\w+)? , [\w.]+", part) and not (w and re.search(r"[\w.]+\.\w+ (?:=|<|>|<=|>=|\*=|=\*) \w+\.\w+|\( \+ \)|\(\)", w)):
            hit("LOG-03", start + part.find(" , ", part.find(" FROM ")), "two tables without a condition between them")
        if re.match(r"SELECT DISTINCT\b", part) and re.search(r"\bJOIN\b|\bFROM \S+(?: \w+)? ,", part):
            hit("LOG-10", start, "look why rows are doubled")
        g = re.search(r"\bGROUP BY (.*?)(?= HAVING | ORDER BY | LIMIT |$)", part)
        if g and u.dialect in ("mysql", "sqlite") and "*" not in sel:
            keys = {bare(re.sub(r" (?:ASC|DESC)$", "", x.strip())) for x in g[1].split(",")}
            for item in sel.replace("DISTINCT", "").split(","):
                item = item.strip()
                name = re.fullmatch(r"((?:\w+\.)?[A-Z]\w*)(?: (?:AS )?(\w+))?", item)
                if name and bare(name[1]) not in keys and name[2] not in keys and not re.fullmatch(r"\d+|NULL", name[1]):
                    hit("LOG-09", start, f"{name[1].lower()} is neither grouped nor calculated")
                    break
        if re.search(rf"\bAVG \(\)|\bTIME_BUCKET\b", sel) and re.search(rf"\bAVG \( (?:\w+\.)?{MEASURED} \)", full) and g and not re.search(r"\b(?:MAX|MIN|STDDEV\w*|PERCENTILE\w*) \(", sel):
            hit("SAF-12", start, "the highest and lowest value are gone")
    for g in re.finditer(r"([\w.]+) (?:NOT )?IN \( SELECT (?:DISTINCT )?(?:(\w+)\.)?(\w+) FROM ([\w.]+)(?: (?:AS )?(\w+))?", n):
        t = c.tables.get(bare(g[4]))
        if t and t.columns and not g[2] and g[3] not in t.columns:
            if any(g[3] in c.tables[x].columns for x in real if x != t.name) or bare(g[1]) == g[3]:
                hit("LOG-05", g.start(), f"{t.name.lower()} has no column {g[3].lower()}, so the engine takes the outer one")
    if re.search(r"\) UNION SELECT|\bUNION SELECT\b", n) and re.search(rf"\b(?:SUM|COUNT|AVG) \(|\b(?:{MEASURED}|\w*AMOUNT|\w*QTY|QUANTITY|KWH|ENERGY)\b", n):
        hit("LOG-08", n.find("UNION"), "two equal readings become one")
    if g := re.match(r"(?:CREATE .* AS )?WITH (?:RECURSIVE )?(\w+)(?: \([^)]*\))? AS \(", n):
        k = s.token_at(g.end() - 1)
        body = " ".join(x.up if x.kind == WORD else x.text for x in inner(s.t, k))
        if re.search(rf"\b(?:FROM|JOIN) {g[1]}\b", body) and re.search(r"\bUNION\b", body):
            if not re.search(r"\b(?:LEVEL|DEPTH|LVL|N|I|COUNTER|DT|DAY|TS) ?(?:<|<=)|\bLIMIT\b", body) and not re.search(r"MAXRECURSION [1-9]|\bCYCLE\b", n) and "UNION ALL" in body:
                hit("LOG-11", g.start(1), "a loop in the data never ends or stops with an error")
    for g in re.finditer(r"\b(SUM|LAST_VALUE|AVG|COUNT|MAX|MIN|NTH_VALUE) \((?:[^()]|\([^()]*\))*\) OVER \((?:[^()]|\([^()]*\))*ORDER BY(?:[^()]|\([^()]*\))*\)", n):
        if not re.search(r"\b(?:ROWS|RANGE|GROUPS)\b", g[0]):
            hit("LOG-13", g.start(), "equal times are taken together, and LAST_VALUE ends at the row itself")


# ---------- a whole procedure, trigger or event
def module(r, u, m, c):
    st = m.statements
    ns = [s.n for s in st]
    whole = " ; ".join(ns)
    d = u.dialect
    dml = [(s, bare(target(s))) for s in st if s.kind in DML and target(s) and not bare(target(s)).startswith(("#", "@"))]
    begins = [i for i, s in enumerate(st) if re.match(r"BEGIN (?:TRAN|TRANSACTION|DISTRIBUTED|WORK)|START TRANSACTION|SAVE TRAN", s.n)]
    commits = [i for i, x in enumerate(ns) if x.startswith("COMMIT")]
    real = [t for t in dict.fromkeys(t for _, t in dml) if t]
    h = lambda rule, s, note, names=(): r.hit("SQL-" + rule, s.line, m, note, names)
    strong = re.search(r"SERIALIZABLE|UPDLOCK|FOR UPDATE|HOLDLOCK|WITH RS|APPLOCK|ADVISORY|GET_LOCK|LOCK TABLE", whole)
    # ---- together or not at all
    if d in ("tsql", "sybase", "mysql", "hana") and m.kind != "TRIGGER" and len(real) > 1 and not begins and not re.search(r"IMPLICIT_TRANSACTIONS ON|AUTOCOMMIT = 0|BEGIN ATOMIC|^EVENT", whole):
        h("TRN-01", dml[1][0], f"{dml[0][1].lower()} can be written without {next(t for _, t in dml if t != dml[0][1]).lower()}")
    if begins and d in ("tsql", "sybase") and not re.search(r"XACT_ABORT ON", whole) and not (re.search(r"BEGIN CATCH", whole) and re.search(r"\bROLLBACK\b", whole.split("BEGIN CATCH", 1)[1])):
        h("TRN-02", st[begins[0]], "an error leaves the transaction open")
    if begins and d == "mysql" and not (re.search(r"HANDLER FOR SQLEXCEPTION", whole) and "ROLLBACK" in whole):
        h("TRN-02", st[begins[0]], "no handler takes it back")
    if d in ("oracle", "postgres") and commits and re.search(r"WHEN OTHERS THEN", whole) and "ROLLBACK" not in whole and len(dml) > 1:
        h("TRN-02", next(s for s in st if "WHEN OTHERS" in s.n), "half of the work stays")
    if len(begins) > 1 and d in ("tsql", "sybase") and not re.search(r"@@TRANCOUNT|SAVE TRAN", whole):
        k = [i for i in range(len(begins) - 1) if not any(begins[i] < x < begins[i + 1] for x in commits) or not any(x.startswith("ROLLBACK") for x in ns)]
        if k:
            h("TRN-10", st[begins[k[0] + 1]], "the inner COMMIT saves nothing")
    # ---- somebody else was faster
    seen = {}
    for s in st:
        for g in re.finditer(r"SELECT (?:TOP \S+ )?.*?(@?\w+) = (?:\w+\.)?(\w+).*? FROM ([\w.]+)|SELECT (?:\w+\.)?(\w+) INTO (\w+) FROM ([\w.]+)|SELECT (?:\w+\.)?(\w+) FROM ([\w.]+).* INTO (\w+)", s.n):
            var, col, tab = (g[1], g[2], g[3]) if g[1] else (g[5], g[4], g[6]) if g[5] else (g[9], g[7], g[8])
            if s.kind == "SELECT" and not re.search(r"FOR UPDATE|UPDLOCK", s.n):
                seen[var] = (col, bare(tab))
        if s.kind == "UPDATE":
            for var, (col, tab) in seen.items():
                if tab == bare(target(s)) and re.search(rf"\b{re.escape(col)} = [^,]*(?<!\w){re.escape(var)}(?!\w)", s.n) and not strong:
                    h("TRN-03", s, f"{col.lower()} was read before, and can be another one now")
    for i, s in enumerate(st):
        g = re.search(r"\b(?:IF|WHEN) (?:NOT )?\(? ?(?:NOT )?EXISTS \( SELECT .*? FROM ([\w.]+)|SELECT (?:COUNT \( \* \)|1) INTO (\w+) FROM ([\w.]+)|SELECT @\w+ = COUNT \( \* \) FROM ([\w.]+)", s.n)
        if g and not strong and any(x.kind == "INSERT" and bare(target(x)) == bare(g[1] or g[3] or g[4]) for x in st[i + 1:i + 6]) and not re.search(r"ON CONFLICT|ON DUPLICATE KEY|DUP_VAL_ON_INDEX|UNIQUE_VIOLATION", whole):
            h("TRN-04", s, "two at the same time both find nothing")
    if (g := re.search(r"ISOLATION LEVEL (SNAPSHOT|SERIALIZABLE|REPEATABLE READ)", whole)) and not re.search(r"RETRY|ATTEMPT|3960|1205|40001|SERIALIZATION_FAILURE|DEADLOCK", whole + " " + " ".join(x.upper() for _, x in u.comments)):
        h("TRN-06", next(s for s in st if g[1] in s.n), f"{g[1].lower()} ends one of two writers with an error, and nobody tries again")
    inside = None
    for i, s in enumerate(st):
        if i in begins:
            inside = s
        elif s.kind in ("COMMIT", "ROLLBACK"):
            inside = None
        if inside and re.search(r"^WAITFOR DELAY|\b(?:PG_SLEEP|SLEEP|DBMS_LOCK\.SLEEP|DBMS_SESSION\.SLEEP|XP_CMDSHELL|SP_OAMETHOD|UTL_HTTP\.\w+|SP_SEND_DBMAIL|OPENQUERY|SP_INVOKE_EXTERNAL_REST_ENDPOINT)\b", s.n):
            h("TRN-08", s, "others wait as long as this waits")
    if d in ("oracle", "mysql") and dml:
        for i, s in enumerate(st):
            ddl = s.kind in ("TRUNCATE", "CREATE", "ALTER", "DROP", "RENAME", "GRANT", "ANALYZE") and "TEMPORARY" not in s.n or s.kind == "EXECUTE" and any(re.match(r"\s*(?:TRUNCATE|CREATE|ALTER|DROP)\b", x, re.I) for x in s.texts())
            if ddl and any(st.index(x) < i for x, _ in dml):
                h("TRN-09", s, "saves everything before it, and ROLLBACK comes too late")
                break
    if (g := re.search(r"\bWHILE\b.*?(?:RETRY|ATTEMPT|TRIES)", whole)) and re.search(r"\b(?:INSERT|EXEC|UPDATE \S+ SET (\w+) = \1 [+-])", whole) and not re.search(r"REQUEST_ID|MESSAGE_ID|IDEMPOTENC|ON CONFLICT|NOT EXISTS", whole):
        h("TRN-11", next(s for s in st if s.kind == "WHILE"), "the first try can have worked, although no answer came")
    for g in re.finditer(r"\b(SP_GETAPPLOCK|PG_ADVISORY_LOCK|GET_LOCK|DBMS_LOCK\.REQUEST)\b", whole):
        s = next(x for x in st if g[1] in x.n)
        free = {"SP_GETAPPLOCK": "SP_RELEASEAPPLOCK", "PG_ADVISORY_LOCK": "PG_ADVISORY_UNLOCK", "GET_LOCK": "RELEASE_LOCK", "DBMS_LOCK.REQUEST": "DBMS_LOCK.RELEASE"}[g[1]]
        tail = re.split(r"BEGIN CATCH|\bEXCEPTION\b|HANDLER FOR SQLEXCEPTION", whole, maxsplit=1)
        if len(tail) < 2 or free not in tail[1]:
            h("TRN-12", s, "after an error it stays locked")
    # ---- errors
    for i, s in enumerate(st):
        n = s.n
        nxt = ns[i + 1] if i + 1 < len(ns) else ""
        empty = lambda x: re.match(r"NULL$|END\b|RETURN$|$", x)
        if re.search(r"WHEN (?:OTHERS|ANY DO|ANY)\b.*(?: THEN| DO)?$|WHEN ANY DO BEGIN$", n) and (empty(nxt) or nxt == "BEGIN" and i + 2 < len(ns) and empty(ns[i + 2])) or n == "BEGIN CATCH" and re.match(r"END CATCH", nxt) or re.search(r"DECLARE (?:CONTINUE|EXIT) HANDLER FOR (?:SQLEXCEPTION|SQLSTATE '~'|SQLWARNING)", n) and re.search(r"HANDLER FOR .*(?:BEGIN END|BEGIN$)", n) and (n.endswith("BEGIN END") or nxt.startswith("END")) or re.search(r"WHEN OTHERS THEN NULL", n):
            h("ERR-01", s, "every error ends here, and nobody hears it")
        if re.search(r"HANDLER FOR SQLEXCEPTION SET \S+ = ", n) and "CONTINUE" in n and not re.search(r"IF \S*(?:ERR|FAIL)", whole):
            h("ERR-01", s, "the work goes on after an error")
        if re.match(r"(?:IF|SET|SELECT|WHILE)\b.*@@(?:ERROR|ROWCOUNT)\b", n) and i and st[i - 1].kind in ("PRINT", "SET", "IF", "DECLARE", "END", "BEGIN", "COMMIT", "RAISERROR") and not (st[i - 1].kind == "SET" and "@@" in ns[i - 1]) and any(x.kind in DML + ("EXEC",) for x in st[max(0, i - 4):i]):
            h("ERR-04", s, f"{st[i - 1].kind} set it anew")
        if re.search(r"\b(?:SELECT|PRINT|RETURN)\b.*\bERROR_MESSAGE \(|RAISE_APPLICATION_ERROR \(.*\bSQLERRM\b|RAISERROR \( ?@\w*(?:MSG|MESSAGE|ERR)\w*|DBMS_OUTPUT.*SQLERRM|\bRAISE EXCEPTION .*SQLERRM|GET DIAGNOSTICS.*MESSAGE_TEXT", n) and not re.search(r"INSERT INTO|LOG", n) and s.kind not in ("DECLARE",):
            h("ERR-05", s, "the text of the engine goes to the caller")
        if s.kind in ("UPDATE", "DELETE") and re.search(r"\bWHERE\b.*(?:=|IN) ?\(? ?(?:@\w+|P_\w+|IN_\w+|:\w+|_\w+)|\bWHERE\b.*= (?:%s)\b" % ("|".join(re.escape(p) for p in m.params) or "@@@"), n) and not re.search(r"@@ROWCOUNT|ROWCOUNT_BIG|SQL%ROWCOUNT|SQL % ROWCOUNT|ROW_COUNT|\bFOUND\b|NOTFOUND|NOT_FOUND|SQLCODE|CHANGES \(|RETURNING|OUTPUT (?:INSERTED|DELETED)", whole):
            h("ERR-02", s, "nobody looks whether a row was changed")
    # ---- status too early
    for i, s in enumerate(st):
        ok = re.search(r"\b(?:SET )?\S*(?:STATUS|RESULT|SUCCESS|DONE|OUTCOME) (?:=|:=) (?:N?'~'|0|1|TRUE)", s.n)
        if ok and s.kind in ("SET", "UPDATE", "SELECT") or ok and ":=" in s.n:
            good = [x.text.upper() for x in s.t if x.kind == STR]
            later = [x for x in st[i + 1:] if x.kind in DML + ("EXEC", "CALL", "PERFORM")]
            caught = any(re.match(r"BEGIN CATCH|EXCEPTION|WHEN OTHERS", x) for x in ns[:i]) and re.search(r"TRUE|'~'|= 1", ok[0])
            if (any(re.fullmatch(r"OK|DONE|SUCCESS|COMPLETED?|RELEASED|FINISHED", g) for g in good) or re.search(r"(?:SUCCESS|DONE)\S* (?:=|:=) (?:1|TRUE)", s.n)) and (later or caught):
                h("LOG-14", s, "the work is not done yet")
    # ---- rows one by one, things left open
    looped = False
    for i, s in enumerate(st):
        if re.search(r"^WHILE @@FETCH_STATUS|^FOR \w+ IN \(? ?(?:SELECT|EXECUTE|\w+)|^OPEN \w+$|^FOR SELECT|^WHILE \( ?@@FETCH", s.n) and not re.match(r"FOR \w+ IN \d", s.n) or s.kind == "FETCH":
            looped = True
        if looped and s.kind in DML and re.search(r"FETCH|LOOP|\bDO\b|CURSOR", whole):
            h("RES-02", s, "one statement for each row")
            break
    if (g := re.search(r"DECLARE (?:@?\w+ )?(\w+)? ?(?:INSENSITIVE |SCROLL )?CURSOR(?! VARIABLE)", whole)) and d in ("tsql", "sybase") and not (re.search(r"\bCLOSE\b", whole) and re.search(r"\bDEALLOCATE\b", whole)):
        h("RES-09", next(s for s in st if "CURSOR" in s.n), "the cursor stays open")
    if re.search(r"SP_XML_PREPAREDOCUMENT", whole) and "SP_XML_REMOVEDOCUMENT" not in whole:
        h("RES-09", next(s for s in st if "SP_XML_PREPAREDOCUMENT" in s.n), "the document stays in memory")
    if re.search(r"DBMS_SQL\.OPEN_CURSOR", whole) and "DBMS_SQL.CLOSE_CURSOR" not in whole:
        h("RES-09", next(s for s in st if "OPEN_CURSOR" in s.n), "the cursor stays open")
    # ---- time that nobody looks at
    for p, t in m.params.items():
        if is_time(t):
            use = [s for s in st if s.kind == "INSERT" and re.search(rf"(?<!\w){re.escape(p)}(?!\w)", s.n)]
            judged = any(re.search(rf"(?<!\w){re.escape(p)}(?!\w)", s.n) for s in st if s.kind in ("IF", "WHILE", "ELSIF")) or re.search(rf"WHERE [^;]*(?<!\w){re.escape(p)}(?!\w) (?:<|>|BETWEEN)", whole)
            if use and not judged:
                audit = re.fullmatch(AUDIT, bare(target(use[0])))
                h("AUD-05" if audit else "TIM-03", use[0], f"{p.lower()} is taken as it comes", [p])
    # ---- impersonation
    if d in ("tsql", "sybase") and re.search(r"(?:^| ; )EXECUTE AS (?:USER|LOGIN|CALLER)", whole) or re.search(r"(?:^| ; )SET ROLE (?!NONE)", whole) and d == "postgres":
        back = r"\bREVERT\b|RESET ROLE|SET ROLE NONE"
        parts = re.split(r"BEGIN CATCH|\bEXCEPTION\b", whole, maxsplit=1)
        if not re.search(back, whole) or len(parts) < 2 or not re.search(back, parts[1]):
            h("DEF-04", next(s for s in st if re.match(r"EXECUTE AS|SET ROLE", s.n)), "after an error the other rights stay")
    # ---- size
    deep, worst, branches = 0, 0, len(re.findall(r"(?:^| ; )(?:IF|ELSIF|WHILE|WHEN|LOOP|FOR)\b", whole))
    for s in st:
        deep += s.n.startswith(("BEGIN", "IF")) and not s.n.startswith(("BEGIN TRAN",)) or 0
        deep -= s.n.startswith("END") or 0
        worst = max(worst, deep)
    if m.end_line - m.line > 200 or branches > 15 or worst > 8:
        r.hit("SQL-QLT-02", m.line, m, f"{m.end_line - m.line + 1} lines, {branches} branches")
    for v in m.vars:
        if v not in m.params and len(re.findall(rf"(?<![\w@]){re.escape(v)}(?!\w)", " ".join(x.text.upper() for x in m.t[m.body_at:]) if m.language not in ("PLPGSQL",) or not st else whole)) == 1:
            line = next((x.line for s in st for x in s.t if x.text.upper() == v), next((x.line for x in m.t if x.text.upper() == v), m.line))
            r.hit("SQL-QLT-04", line, m, f"{v.lower()} is never used", [v])


def target(s):
    g = re.match(rf"(?:INSERT(?: (?:IGNORE|LOW_PRIORITY|DELAYED|OR \w+))?(?: INTO)?|UPDATE(?: TOP \( \S+ \))?(?: ONLY)?|DELETE(?: TOP \( \S+ \))?(?: FROM)?(?: ONLY)?|MERGE(?: INTO)?|REPLACE(?: INTO)?|UPSERT(?: INTO)?) {NAME}", s.n)
    if not g:
        return ""
    a = dict((x, t) for t, x in sources(s.n) if t not in ("SET",))
    return a.get(bare(g[1]), g[1])


def run(r, u, c, lang=None):
    seen = set()
    for t in c.tables.values():
        if t.unit is u and id(t) not in seen:
            table(r, u, t, c)
    for s in u.statements:
        statement(r, u, s, None, c, lang)
    for m in u.modules:
        for s in m.statements:
            statement(r, u, s, m, c, lang)
        module(r, u, m, c)
