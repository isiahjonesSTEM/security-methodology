"""Reads SQL of any dialect without a database: tokens, statements, procedures and triggers, tables, and which database it was written for.

It is not a full parser. It splits text into statements and knows where every word stands, so it also reads old dialects, half files
and dumps. What it cannot place is kept as a statement of its own, never dropped."""
import itertools
import re

WORD, QID, STR, NUM, OP, VAR, HOLE = "word", "qid", "str", "num", "op", "var", "hole"
DIALECTS = ("tsql", "oracle", "postgres", "mysql", "sqlite", "db2", "informix", "hana", "sybase", "firebird", "zen", "access", "embedded", "teradata", "snowflake", "cloud", "timeseries", "historian", "stream", "ansi")
MARK = {"tsql": "MS", "oracle": "OR", "postgres": "PG", "mysql": "MY", "sqlite": "LT", "db2": "DB", "informix": "IX", "hana": "HA", "sybase": "SY", "firebird": "FB", "zen": "ZE", "access": "AC", "embedded": "EM", "teradata": "TD", "snowflake": "SF",
        "cloud": "CL", "timeseries": "TS", "historian": "HI", "stream": "ST", "ansi": "all"}
NAMES = {"tsql": r"sql ?server|mssql|t-?sql|azure sql", "oracle": r"oracle|pl/?sql", "postgres": r"postgres\w*|pgsql|greenplum|edb", "mysql": r"mysql|maria ?db|percona|aurora mysql", "sqlite": r"sqlite", "db2": r"db2|ibm i", "informix": r"informix", "hana": r"hana|maxdb",
         "sybase": r"sybase|sap ase|\base\b|sql anywhere|sap iq", "firebird": r"firebird|interbase", "zen": r"zen|pervasive|btrieve|ingres|openedge|progress", "access": r"access|jet|\bace\b", "embedded": r"sql server compact|sqlce|localdb|dbase|foxpro|paradox|duckdb|h2|hsqldb|derby",
         "teradata": r"teradata", "snowflake": r"snowflake", "cloud": r"redshift|bigquery|databricks|synapse|spanner|cockroach\w*|cassandra|scylla|cosmos ?db|tidb|yugabyte|athena|presto|trino|spark|hive|impala|clickhouse|vertica|warehouse", "timeseries": r"influx\w*|timescale\w*|questdb|tdengine|iotdb",
         "historian": r"historian|wonderware|pi sql|\bpi\b|proficy|ihistorian|insql|canary", "stream": r"ksql\w*|flink|stream analytics|materialize", "ansi": r"ansi|standard"}

SIGNS = {   # what only one family writes: (weight, pattern)
    "tsql": ((3, r"^\s*GO\s*$"), (2, r"\bNVARCHAR\b"), (3, r"\bsp_executesql\b|\bxp_cmdshell\b|\bsp_configure\b"), (2, r"@@\w+"), (2, r"\bDECLARE\s+@"), (2, r"\bSELECT\s+TOP\b"), (2, r"\bISNULL\s*\("), (2, r"\bGETDATE\s*\("), (3, r"\bNOLOCK\b"), (2, r"\bCREATE\s+PROC\b"), (2, r"\bIDENTITY\s*\("), (3, r"\bRAISERROR\b|\bBEGIN\s+TRY\b|\bTRY_CONVERT\b"), (2, r"\bPRINT\s+N?'"), (2, r"\bdbo\."), (1, r"\[\w+\]"), (3, r"\bOPENROWSET\b|\bOPENQUERY\b"), (2, r"(?<!:)@\w+\s+(?:INT|N?VARCHAR|FLOAT|DATETIME2?|SYSNAME)\b"), (2, r"\bsys\.(?:databases|objects|server_principals)\b")),
    "oracle": ((3, r"\bVARCHAR2\b"), (3, r"\bNUMBER\s*\("), (2, r"\bSYSDATE\b"), (3, r"\bEXECUTE\s+IMMEDIATE\b.*\bUSING\b"), (3, r"\bDBMS_\w+|\bUTL_\w+"), (2, r"\bFROM\s+DUAL\b"), (3, r"\bWHEN\s+OTHERS\s+THEN\b"), (2, r"\bNVL2?\s*\("), (2, r"\bROWNUM\b"), (2, r"%ROWTYPE|%TYPE"), (2, r"^\s*/\s*$"), (3, r"\bPACKAGE\s+(?:BODY)?\b"), (2, r"\bRAISE_APPLICATION_ERROR\b|\bPRAGMA\s+(?:AUTONOMOUS|EXCEPTION)"), (3, r"\bCONNECT\s+BY\b"), (2, r"\bALTER\s+SYSTEM\s+SET\b.*\bSCOPE\b"), (2, r"\bIDENTIFIED\s+BY\b"), (2, r"\(\s*\+\s*\)")),
    "postgres": ((3, r"\bplpgsql\b"), (3, r"\$\w*\$"), (3, r"::\s*\w+"), (2, r"\bSERIAL\b|\bBIGSERIAL\b"), (3, r"\bpg_\w+"), (2, r"\bILIKE\b"), (2, r"\bRETURNING\b"), (3, r"\bSECURITY\s+DEFINER\b"), (2, r"\bTIMESTAMPTZ\b|\bJSONB\b|\bBYTEA\b"), (3, r"\bsearch_path\b"), (3, r"\bRAISE\s+(?:NOTICE|EXCEPTION|WARNING)\b"), (2, r"\bCREATE\s+EXTENSION\b"), (2, r"\bCREATE\s+ROLE\b"), (3, r"^\\\w+"), (2, r"\bON\s+CONFLICT\b"), (2, r"\bROW\s+LEVEL\s+SECURITY\b"), (2, r"\bPERFORM\b")),
    "mysql": ((3, r"\bENGINE\s*=\s*\w+"), (3, r"\bAUTO_INCREMENT\b"), (2, r"`\w+`"), (3, r"^\s*DELIMITER\b"), (3, r"\bSQL\s+SECURITY\b"), (3, r"\bsql_mode\b"), (2, r"\bIFNULL\s*\("), (3, r"\bDECLARE\s+(?:CONTINUE|EXIT)\s+HANDLER\b"), (2, r"\bINSERT\s+IGNORE\b|\bREPLACE\s+INTO\b"), (3, r"\bCHARSET\s*=|\butf8mb[34]\b"), (3, r"\bLOAD\s+DATA\b|\bINTO\s+OUTFILE\b"), (3, r"'%'|@'localhost'"), (2, r"\bUNSIGNED\b"), (2, r"\bSET\s+GLOBAL\b"), (2, r"\bmysql\.\w+"), (2, r"\bGROUP_CONCAT\b"), (2, r"\bCREATE\s+DEFINER\b")),
    "sqlite": ((3, r"\bAUTOINCREMENT\b"), (3, r"^\s*PRAGMA\b"), (3, r"\bsqlite_\w+"), (3, r"\bWITHOUT\s+ROWID\b"), (2, r"\bINSERT\s+OR\s+(?:IGNORE|REPLACE)\b"), (3, r"\bload_extension\b"), (2, r"\bstrftime\s*\("), (2, r"\bVACUUM\s+INTO\b|\bATTACH\s+DATABASE\b")),
    "db2": ((3, r"\bSYSIBM\.|\bSYSCAT\.|\bSYSPROC\."), (3, r"\bFETCH\s+FIRST\b.*\bROWS?\s+ONLY\b.*\bWITH\s+U[RS]\b|\bWITH\s+UR\b"), (3, r"\bDB2\w*\b"), (3, r"\bNOT\s+LOGGED\s+INITIALLY\b"), (3, r"\bSET\s+INTEGRITY\b"), (2, r"\bSECADM\b|\bDBADM\b"), (2, r"\bLANGUAGE\s+SQL\b")),
    "informix": ((3, r"\bEXTENT\s+SIZE\b"), (3, r"\bLVARCHAR\b"), (3, r"\bCREATE\s+(?:RAW|STANDARD)\s+TABLE\b"), (3, r"\bEND\s+PROCEDURE\s*;"), (2, r"\bDATETIME\s+YEAR\s+TO\b"), (3, r"\bSET\s+LOCK\s+MODE\b"), (3, r"\bonstat\b|\bsysmaster\b"), (2, r"\bLET\s+\w+\s*="), (3, r"\bDEFINE\s+\w+\s+\w+")),
    "hana": ((3, r"\bCREATE\s+COLUMN\s+TABLE\b"), (3, r"\bLANGUAGE\s+SQLSCRIPT\b"), (3, r"\bSQL\s+SECURITY\s+(?:INVOKER|DEFINER)\s+(?:READS|AS)\b"), (2, r"\bNCLOB\b"), (3, r"\bSYS_AFL\b|\bPUBLIC\.M_\w+|\bXSJS\b"), (3, r"\bEXEC\s*\(")),
    "sybase": ((3, r"\bsp_dboption\b|\bsp_addlogin\b"), (3, r"\bset\s+chained\b"), (3, r"\bsp_procxmode\b"), (2, r"\bat\s+isolation\b"), (3, r"\bdefault\s+autoincrement\b"), (3, r"\bcmdshell\b.*\bASE\b")),
    "firebird": ((3, r"^\s*SET\s+TERM\b"), (3, r"\bRDB\$\w+"), (3, r"\bEXECUTE\s+STATEMENT\b"), (3, r"\bSUSPEND\b"), (3, r"\bSYSDBA\b"), (3, r"\bCREATE\s+GENERATOR\b|\bGEN_ID\s*\("), (3, r"\bDECLARE\s+EXTERNAL\s+FUNCTION\b"), (3, r"\bSET\s+SQL\s+DIALECT\b"), (2, r"\bEXECUTE\s+BLOCK\b")),
    "access": ((3, r"\bIIF\s*\(.*\bNz\s*\(|\bNz\s*\("), (3, r"\bDLOOKUP\b"), (3, r"#\d+/\d+/\d+#"), (2, r"\bDISTINCTROW\b"), (3, r"\bTRANSFORM\b.*\bPIVOT\b"), (3, r"\bMSysObjects\b")),
    "teradata": ((3, r"\bMULTISET\s+TABLE\b|\bVOLATILE\s+TABLE\b"), (3, r"\bPRIMARY\s+INDEX\b"), (3, r"\bCALL\s+DBC\.|\bDBC\.\w+"), (3, r"\bCOLLECT\s+STATISTICS\b"), (3, r"\bREPLACE\s+PROCEDURE\b")),
    "snowflake": ((3, r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:STAGE|WAREHOUSE|TASK|STREAM|SHARE|PIPE)\b"), (3, r"\bVARIANT\b"), (3, r"\bEXECUTE\s+AS\s+(?:OWNER|CALLER)\b.*(?:JAVASCRIPT|\$\$)|\bsnowflake\.\w+"), (3, r"\bCOPY\s+INTO\b"), (3, r"\bWAREHOUSE_SIZE\b|\bCREDIT_QUOTA\b"), (2, r"\bACCOUNTADMIN\b")),
    "cloud": ((3, r"\bDISTKEY\b|\bSORTKEY\b"), (3, r"\bOPTIONS\s*\(\s*\w+\s*="), (3, r"\bUNLOAD\s*\("), (3, r"\bUSING\s+DELTA\b"), (3, r"\bREPLICATION\s*=\s*\{"), (3, r"\bWITH\s+CONSISTENCY\b|\bCONSISTENCY\s+(?:ONE|QUORUM|ALL|LOCAL_\w+)\b"), (3, r"\bAS\s+OF\s+SYSTEM\s+TIME\b"), (3, r"\bNOT\s+ENFORCED\b"), (3, r"\bCLUSTER\s+BY\b|\bPARTITION\s+BY\s+DATE\b"), (3, r"\bMERGETREE\b")),
    "timeseries": ((3, r"\bcreate_hypertable\b|\btime_bucket\b"), (3, r"\badd_(?:retention|compression|continuous_aggregate)_policy\b"), (3, r"\bRETENTION\s+POLICY\b"), (3, r"\bFROM\s+\"?\w+\"?\s*\(\s*bucket|\bGROUP\s+BY\s+time\s*\("), (3, r"\btimescaledb\b"), (3, r"\bLATEST\s+ON\b|\bSAMPLE\s+BY\b")),
    "historian": ((3, r"\bwwRetrievalMode\b|\bwwTagKey\b|\bwwResolution\b"), (3, r"\bINSQL\b|\bRuntime\.dbo\.(?:History|Live)\b"), (3, r"\bpiarchive\b|\bpicomp2?\b|\bpiinterp\b|\bpisnapshot\b|\bpiavg\b"), (3, r"\bihRawData\b|\bihTrend\b|\bihTags\b"), (3, r"\bSamplingMode\b|\bCalculationMode\b")),
    "stream": ((3, r"\bCREATE\s+STREAM\b.*\bKAFKA_TOPIC\b"), (3, r"\bEMIT\s+CHANGES\b"), (3, r"\bTIMESTAMP\s+BY\b"), (3, r"\bWINDOW\s+TUMBLING\b|\bTUMBLINGWINDOW\b"), (3, r"\bWATERMARK\s+FOR\b")),
}
SIGNS = {k: tuple((w, p.replace(r"^\s*", r"^[ \t]*").replace(r"\s*$", r"[ \t]*$").replace(".*", ".{0,400}")) for w, p in v) for k, v in SIGNS.items()}
SIGNS = {k: tuple((w, re.compile(p, re.I | re.M | re.S if k == "stream" else re.I | re.M)) for w, p in v) for k, v in SIGNS.items()}
SET_DIALECT = re.compile(r"(?:--|#|/\*|<!--|//|;)\s*(?:database|dialect|engine)\s*[:=]\s*([^\n*>]+)", re.I)


def dialect_named(text):
    """The dialect and the version in a text such as "SQL Server 2008 R2"."""
    t = str(text or "").strip()
    if t.lower() in DIALECTS:
        return t.lower(), ""
    for d in ("embedded", "timeseries", "historian", "stream", "snowflake", "firebird", "sybase", "hana", *DIALECTS):
        m = re.search(rf"(?<![a-z])(?:{NAMES[d]})(?![a-z])", t, re.I)
        if m:
            v = re.search(r"\d+(?:\.\d+)*(?:[a-z]+\d*|\s*R2)?", t[m.end():], re.I)
            return d, re.sub(r"\s+", " ", v[0]).strip() if v else ""
    return None, ""


def dialect_of(text, default=None):
    """(dialect, version, how it was found)"""
    m = SET_DIALECT.search(text[:4000])
    if m:
        d, v = dialect_named(m[1])
        if d:
            return d, v, "named in the file"
    if default and default[0]:
        return default[0], default[1], "given"
    head = text if len(text) < 60_000 else text[:40_000] + "\n" + text[-20_000:]
    head = re.sub(r"\n[ \t]*(?=\n)", "", head)          # what is empty says nothing, and costs time
    score = {k: sum(w * sum(1 for _ in itertools.islice(p.finditer(head), 3)) for w, p in v) for k, v in SIGNS.items()}
    best = max(score, key=score.get)
    return (best, "", "read from its words") if score[best] >= 2 else ("ansi", "", "not recognized")


class Token:
    __slots__ = ("kind", "text", "pos", "line", "up", "body")

    def __init__(self, kind, text, pos, line, body=None):
        self.kind, self.text, self.pos, self.line, self.body = kind, text, pos, line, body
        self.up = text.upper() if kind == WORD else text

    def __repr__(self):
        return f"{self.kind}:{self.text}@{self.line}"


BRACKETS = {"tsql", "sybase", "access", "embedded", "sqlite", "historian"}
BACKSLASH = {"mysql", "snowflake", "cloud"}
NESTED = {"tsql", "postgres", "db2", "sybase", "historian", "timeseries"}


def tokenize(text, dialect="ansi", line=1):
    """Tokens and comments. A comment is (line, text)."""
    out, comments, i, n = [], [], 0, len(text)
    word = re.compile(r"[A-Za-z_\u0080-\uffff][\w$#\u0080-\uffff]*")
    num = re.compile(r"0[xX][0-9A-Fa-f]+|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")
    var = re.compile(r"@@?[\w$#]+|:[A-Za-z_]\w*|\$\d+|%\(\w+\)s|&&?\w+|#[A-Za-z_]\w*#?|##?\w+")
    dollar = re.compile(r"\$(\w*)\$")
    plain = re.compile(r"[A-Za-z_\u0080-\uffff][\w$#\u0080-\uffff]*(?!['\w$#\u0080-\uffff])")
    while i < n:
        c = text[i]
        if (c.isalpha() or c == "_") and not (c in "Rr" and dialect == "oracle" and text[i:i + 4].lower() in ("rem ", "rema", "rem\t", "rem\n")) and (m := plain.match(text, i)):       # most of a text
            out.append(Token(WORD, m[0], i, line))
            i = m.end()
        elif c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif c in "Rr" and dialect == "oracle" and re.match(r"(?i)rem(?:ark)?\s", text[i:i + 7]) and not text[max(0, i - 40):i].rsplit("\n", 1)[-1].strip():
            j = text.find("\n", i)
            j = n if j < 0 else j
            comments.append((line, text[i + 3:j].strip()))
            i = j
        elif text.startswith("--", i) and not (dialect == "mysql" and i + 2 < n and not text[i + 2].isspace()) or c == "#" and dialect == "mysql" or text.startswith("//", i) and dialect in ("snowflake",):
            j = text.find("\n", i)
            j = n if j < 0 else j
            comments.append((line, text[i:j].lstrip("-#/ ").strip()))
            i = j
        elif text.startswith("/*", i):
            if text.startswith(("/*!", "/*M!"), i):         # MySQL runs what stands in here
                m = re.match(r"/\*M?!\d*", text[i:])
                j = text.find("*/", i)
                inner, more = tokenize(text[i + m.end():j if j > 0 else n], dialect, line)
                for t in inner:
                    t.pos += i + m.end()
                out += inner
                comments += more
                j = n if j < 0 else j + 2
            else:
                j, depth = i + 2, 1
                while j < n and depth:
                    if text.startswith("*/", j):
                        depth -= 1
                        j += 2
                    elif dialect in NESTED and text.startswith("/*", j):
                        depth += 1
                        j += 2
                    else:
                        j += 1
                body = text[i + 2:max(i + 2, j - 2)]
                comments += [(line + k, x.strip(" *\t\r")) for k, x in enumerate(body.split("\n")) if x.strip(" *\t\r")]
            line += text.count("\n", i, j)
            i = j
        elif c == "'" or c in "NnEeBbXxUu" and text[i + 1:i + 2] == "'" or c in "qQ" and dialect == "oracle" and text[i + 1:i + 2] == "'" or text[i:i + 3].lower() == "nq'":
            start, p = i, text.index("'", i)
            lead = text[i:p].lower()
            if "q" in lead and p + 1 < n:
                close = {"[": "]", "(": ")", "{": "}", "<": ">"}.get(text[p + 1], text[p + 1]) + "'"
                j = text.find(close, p + 2)
                j = n if j < 0 else j + 2
                value = text[p + 2:j - 2]
            else:
                j, esc = p + 1, dialect in BACKSLASH or lead == "e"
                while j < n:
                    if text[j] == "\\" and esc:
                        j += 2
                    elif text[j] == "'":
                        if text[j + 1:j + 2] == "'":
                            j += 2
                        else:
                            break
                    else:
                        j += 1
                value = text[p + 1:j].replace("''", "'")
                j = min(n, j + 1)
            out.append(Token(STR, value, start, line, lead))
            line += text.count("\n", start, j)
            i = j
        elif c in '"`' or c == "[" and dialect in BRACKETS:
            close = "]" if c == "[" else c
            j = i + 1
            while j < n:
                if text[j] == close:
                    if text[j + 1:j + 2] == close:
                        j += 2
                        continue
                    break
                j += 1
            value = text[i + 1:j].replace(close * 2, close)
            out.append(Token(STR if c == '"' and dialect in ("mysql", "access") else QID, value, i, line, c))
            line += text.count("\n", i, j)
            i = j + 1
        elif c == "$" and (m := dollar.match(text, i)) and dialect not in ("tsql", "oracle", "mysql"):
            j = text.find(m[0], m.end())
            j = n if j < 0 else j
            out.append(Token(STR, text[m.end():j], i, line, "$"))
            line += text.count("\n", i, j)
            i = min(n, j + len(m[0]))
        elif c == "\x01":           # a hole left by the program around the statement
            j = text.find("\x02", i)
            j = n - 1 if j < 0 else j
            out.append(Token(HOLE, text[i + 1:j], i, line))
            i = j + 1
        elif c == "#" and dialect == "access" and (m := re.match(r"#[^#\n]{4,24}#", text[i:])):
            out.append(Token(STR, m[0].strip("#"), i, line, "#"))
            i += m.end()
        elif (m := word.match(text, i)):
            out.append(Token(WORD, m[0], i, line))
            i = m.end()
        elif c in "@:$%&#" and (m := var.match(text, i)) and not (c == ":" and (text[i - 1:i] == ":" or dialect in ("snowflake",) and out and out[-1].pos + len(out[-1].text) == i)):
            out.append(Token(VAR, m[0], i, line))
            i = m.end()
        elif (m := num.match(text, i)):
            out.append(Token(NUM, m[0], i, line))
            i = m.end()
        else:
            two = text[i:i + 3] if text[i:i + 3] in ("!=<", "<=>", "->>", "||=", "**=") else text[i:i + 2]
            if len(two) < 3 and two not in ("<=", ">=", "<>", "!=", "||", "::", ":=", "->", "+=", "-=", "*=", "/=", "=*", "=>", "..", "!<", "!>", "~*", "!~", "@>", "<@", "&&", "^=", "%=", "<<", ">>"):
                two = c
            out.append(Token(OP, two, i, line))
            i += len(two)
    return out, comments


STARTS = {"SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "EXEC", "EXECUTE", "CREATE", "ALTER", "DROP", "TRUNCATE", "GRANT", "REVOKE", "DENY", "DECLARE", "SET", "IF", "WHILE", "BEGIN", "COMMIT", "ROLLBACK", "SAVE", "PRINT", "RAISERROR", "THROW", "RETURN", "OPEN", "CLOSE", "FETCH", "DEALLOCATE", "WITH", "USE",
          "BACKUP", "RESTORE", "BULK", "RECONFIGURE", "WAITFOR", "GOTO", "REVERT", "CALL", "COPY", "VACUUM", "ANALYZE", "PRAGMA", "ATTACH", "DETACH", "LOCK", "UNLOCK", "REPLACE", "LOAD", "EXCEPTION", "END", "ELSE", "ELSIF", "ELSEIF", "LOOP", "FOR", "PERFORM", "RAISE", "DBCC", "CHECKPOINT", "KILL", "START", "SIGNAL", "RESIGNAL", "LEAVE",
          "ITERATE", "REPEAT", "CASE", "SUSPEND", "POST_EVENT", "MOVE", "RESET", "PREPARE", "UPSERT", "COMMENT", "REFRESH", "NOTIFY", "LISTEN", "EXPLAIN", "TRY", "WHENEVER", "SPOOL", "PROMPT", "CONNECT", "HANDLER", "LET", "DEFINE", "RENAME", "PURGE", "FLASHBACK", "AUDIT", "NOAUDIT", "REINDEX", "CLUSTER", "SOURCE", "RECEIVE", "SEND", "GET"}
TSQLISH = {"tsql", "sybase", "historian"}
AFTER = {       # a word that starts a statement, and the word before it that shows that it does not
    "SELECT": {"UNION", "ALL", "EXCEPT", "INTERSECT", "MINUS", "AS", "DISTINCT", "INTO", "EXPLAIN", "PLAN", "FOR", "IN", "IS", "EXISTS", "ON", "GRANT", "REVOKE", "DENY", "ANY", "SOME", "THEN_"},
    "SET": {"UPDATE", "CHARACTER", "ON", "DELETE", "ALTER", "SYSTEM", "DATABASE", "FUNCTION", "ROLE", "USER", "DO", "COLUMN", "WAREHOUSE", "LOCAL"}, "UPDATE": {"FOR", "ON", "THEN", "OR", "AFTER", "BEFORE", "OF", "KEY", "NO", "DO", "CASCADE", "INSERT", "DELETE", "GRANT", "SKIP"}, "DELETE": {"ON", "THEN", "OR", "AFTER", "BEFORE", "OF", "INSERT", "UPDATE", "FOR", "GRANT", "INSTEAD"},
    "INSERT": {"THEN", "OR", "AFTER", "BEFORE", "OF", "FOR", "BULK", "GRANT", "UPDATE", "DELETE"}, "WITH": None, "FOR": None, "CASE": None, "REPLACE": {"OR", "INTO"}, "EXECUTE": {"GRANT", "REVOKE", "DENY", "WITH"}, "GRANT": {"WITH", "REVOKE"}, "CREATE": {"GRANT"}, "ALTER": {"GRANT", "OR"}, "DROP": {"GRANT", "COLUMN", "TABLE_"}, "FETCH": None, "START": {"WITH", "IDENTITY"}, "OPEN": {"DB"},
    "IF": {"TABLE", "DATABASE", "VIEW", "PROCEDURE", "PROC", "FUNCTION", "TRIGGER", "INDEX", "SCHEMA", "USER", "ROLE", "EVENT", "SEQUENCE", "EXTENSION", "TYPE", "END", "COLUMN", "POLICY", "CONSTRAINT", "LOGIN", "STAGE", "TASK"}, "LOOP": {"END"}, "COMMENT": {"SET"}, "END": None, "RETURN": None, "DECLARE": None, "GET": None}


class Statement:
    """A run of tokens. n is its text in one line: words in capitals, names bare, text as '~'. at[i] is the token of character i of n."""
    def __init__(self, tokens, unit, module=None):
        self.t, self.unit, self.module = tokens, unit, module
        self.line, self.end_line = tokens[0].line, max(x.line + (x.text.count("\n") if x.kind == STR else 0) for x in tokens[-3:])
        self.kind = tokens[0].up if tokens[0].kind == WORD else tokens[0].text
        parts, self.starts, k, glue = [], [], 0, True
        for x in tokens:
            s = "'~'" if x.kind == STR else "\x01" if x.kind == HOLE else x.text.upper()
            if not glue and x.text != "." and x.text != "::":
                parts.append(" ")
                k += 1
            self.starts.append(k)
            parts.append(s)
            k += len(s)
            glue = x.kind == OP and x.text in (".", "::")
        self.n = "".join(parts)

    def token_at(self, i):
        lo, hi = 0, len(self.starts)
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            lo, hi = (mid, hi) if self.starts[mid] <= i else (lo, mid)
        return lo

    def line_at(self, i):
        return self.t[self.token_at(i)].line

    def find(self, pattern):
        return re.search(pattern, self.n)

    def texts(self):
        return [x.text for x in self.t if x.kind == STR]

    def original(self):
        a = self.t[0].pos
        last = self.t[-1]
        return self.unit.source[a:last.pos + max(1, len(last.text))]


class Module:
    """A procedure, function, trigger, package, event or anonymous block."""
    def __init__(self, kind, name, tokens, unit, body_at):
        self.kind, self.name, self.t, self.unit, self.body_at = kind, name, tokens, unit, body_at
        self.line, self.end_line = tokens[0].line, max(x.line + (x.text.count("\n") if x.kind == STR else 0) for x in tokens)
        self.statements, self.params, self.vars, self.head = [], {}, {}, Statement(tokens[:body_at] or tokens[:1], unit)
        self.read_params()

    def read_params(self):
        t, d = self.t[:self.body_at], self.unit.dialect
        k = next((i for i, x in enumerate(t) if x.text == "("), None)
        if d in TSQLISH and (k is None or not any(x.kind == VAR for x in t[k:k + 3])):
            part = [x for x in t]
            for i, x in enumerate(part):
                if x.kind == VAR and x.text[0] == "@" and i + 1 < len(part) and part[i + 1].kind in (WORD, QID):
                    j = i + 1 + (part[i + 1].up == "AS")
                    self.params[x.text.upper()] = type_at(part, j)
            return
        if k is None:
            return
        for part in split(inner(t, k)):
            p = [x for x in part if not (x.kind == WORD and x.up in ("IN", "OUT", "INOUT", "VARIADIC", "NOCOPY"))]
            if len(p) >= 2:
                j = 1 + (p[1].up == "AS")
                while j < len(p) and p[j].up in ("IN", "OUT", "NOCOPY"):
                    j += 1
                self.params[p[0].text.upper()] = type_at(p, j)
            elif p and self.kind == "FUNCTION":
                self.params[f"${len(self.params) + 1}"] = type_at(p, 0)


def type_at(t, j):
    if j >= len(t):
        return ""
    out = t[j].text.upper()
    if j + 2 < len(t) and t[j + 1].text in (".", "%"):
        out = "".join(x.text.upper() for x in t[j:j + 3])
        j += 2
    if j + 1 < len(t) and t[j + 1].text == "(":
        out += "(" + ",".join(x.text for x in inner(t, j + 1) if x.text != ",") + ")"
    if out in ("DOUBLE", "CHARACTER", "TIMESTAMP", "TIME", "LONG", "NATIONAL") and j + 1 < len(t) and t[j + 1].kind == WORD and t[j + 1].up in ("PRECISION", "VARYING", "WITH", "WITHOUT", "RAW"):
        out += " " + t[j + 1].up
    return out


def creates(t, unit):
    """Does this statement hold the text of a procedure, function, trigger or package? An ALTER that only changes its owner or state does not."""
    m = CREATES.match(Statement(t[:40], unit).n)
    if m and t[0].up == "ALTER" and unit.dialect not in TSQLISH and unit.dialect not in ("firebird", "access"):
        return None
    return m


def close_of(t, k):
    """Position of the bracket that closes t[k]."""
    d = 0
    for i in range(k, len(t)):
        if t[i].text == "(" and t[i].kind == OP:
            d += 1
        elif t[i].text == ")" and t[i].kind == OP:
            d -= 1
            if not d:
                return i
    return len(t)


def inner(t, k):
    return t[k + 1:close_of(t, k)]


def split(t, at=","):
    out, cur, d = [], [], 0
    for x in t:
        if x.kind == OP and x.text == "(":
            d += 1
        elif x.kind == OP and x.text == ")":
            d -= 1
        if x.kind == OP and x.text == at and d == 0:
            out.append(cur)
            cur = []
        else:
            cur.append(x)
    return [x for x in out + [cur] if x]


def text(t):
    return " ".join("'" + x.text + "'" if x.kind == STR else x.text for x in t)


NUMERIC = re.compile(r"^(?:TINY|SMALL|MEDIUM|BIG|UNSIGNED )?INT(?:EGER|2|4|8)?\b|^(?:BIT|BOOL|BOOLEAN|NUMBER|NUMERIC|DECIMAL|DEC|FLOAT|REAL|DOUBLE|MONEY|SMALLMONEY|DATE|DATETIME|DATETIME2|TIME|TIMESTAMP|TIMESTAMPTZ|SMALLDATETIME|UNIQUEIDENTIFIER|UUID|PLS_INTEGER|BINARY_INTEGER|SERIAL|BIGSERIAL|INTERVAL|FLOAT\d)\b", re.I)
TEXTUAL = re.compile(r"^(?:N?VARCHAR2?|N?CHAR|CHARACTER|N?TEXT|N?CLOB|SYSNAME|STRING|LVARCHAR|XML|JSONB?|LONG|MEDIUMTEXT|LONGTEXT|TINYTEXT|NAME|REGCLASS)\b", re.I)
CREATES = re.compile(r"^(?:CREATE|ALTER|REPLACE|RECREATE)(?: OR (?:REPLACE|ALTER))?(?: (?:EDITIONABLE|NONEDITIONABLE|DBA|SECURE|TEMP|TEMPORARY|CONSTRAINT|AGGREGATE|DEFINER = (?:\S+(?: @ \S+)?|\S+ ?@\S+)|DEFINER = \S+ \S+))* (PROCEDURE|PROC|FUNCTION|TRIGGER|PACKAGE BODY|PACKAGE|EVENT|TYPE BODY|TASK)\b(?: IF NOT EXISTS)? ?([^\s(]+)?")


class Unit:
    """One source of SQL: a file, or the statements that a program holds."""
    def __init__(self, path, source, dialect=None, line=1, default=None):
        self.path, self.source, self.lines = path, source, source.split("\n")
        self.dialect, self.version, self.how = (dialect, "", "given") if isinstance(dialect, str) else dialect_of(source, default)
        self.first, self.created, self.no_names = line, set(), set()
        self.tokens, self.comments = tokenize(source, self.dialect, line)
        self.statements, self.modules, self.commands = [], [], []
        self.batches()

    @property
    def mark(self):
        return MARK[self.dialect]

    # ---- cutting the text
    def batches(self):
        """Cut at GO, / and changed delimiters, then into modules and statements."""
        t, rows, term, cur, i = self.tokens, {}, None, [], 0
        for x in t:
            rows.setdefault(x.line, []).append(x)
        out, k = [], 0
        while k < len(t):
            x = t[k]
            alone = rows[x.line][0] is x
            if alone and x.up == "GO" and self.dialect in TSQLISH and len(rows[x.line]) <= 2:
                out.append(cur)
                cur, k = [], k + len(rows[x.line])
                continue
            if alone and x.text == "/" and len(rows[x.line]) == 1:
                out.append(cur)
                cur, k = [], k + 1
                continue
            if alone and x.up == "DELIMITER":
                term = "".join(y.text for y in rows[x.line][1:]) or None
                term = None if term == ";" else term
                self.commands.append((x.line, self.lines[x.line - self.first].strip()))
                out.append(cur)
                cur, k = [], k + len(rows[x.line])
                continue
            if alone and x.up == "SET" and k + 1 < len(t) and t[k + 1].up == "TERM":
                term = t[k + 2].text if k + 2 < len(t) else None
                out.append(cur)
                cur, k = [], k + len(rows[x.line])
                if term == ";":
                    term = None
                continue
            if x.text == "\\" and not alone and self.dialect in ("postgres", "timeseries", "ansi") and k + 1 < len(t) and t[k + 1].up in ("GEXEC", "GSET", "G", "GX", "CROSSTABVIEW", "WATCH"):
                self.commands.append((x.line, "\\" + t[k + 1].text))
                out.append(cur)
                cur = []
                while k < len(t) and t[k].line == x.line:
                    k += 1
                continue
            if alone and x.text in ("\\", "!", "@", ".", ":") or alone and x.kind == VAR and x.text[0] in ":@" and self.dialect in ("tsql", "oracle") and re.match(r"\s*(?::(?:r|setvar|connect|on)\b|@@?[\w./\\-]+(?:\.sql)?\s*$)", self.lines[x.line - self.first], re.I):
                self.commands.append((x.line, self.lines[x.line - self.first].strip()))
                k += len(rows[x.line])
                continue
            if term and "".join(y.text for y in t[k:k + len(term)]).startswith(term) and x.kind == OP:
                out.append(cur)
                cur, n = [], 0
                while n < len(term) and k < len(t):
                    n += len(t[k].text)
                    k += 1
                continue
            cur.append(x)
            k += 1
        out.append(cur)
        for b in out:
            if b:
                self.cut(b)

    def cut(self, t):
        """One batch: modules reach to their END, the rest are statements."""
        i = 0
        for s in self.split_statements(t, top=True):
            m = creates(s, self)
            if m and not (m[1] in ("TASK", "EVENT") and False):
                self.module(s, m)
            elif s[0].up == "DO" and len(s) > 1 and any(x.kind == STR and x.body == "$" for x in s[:4]) or s[0].up in ("DECLARE", "BEGIN") and self.dialect not in TSQLISH and len(s) > 3 and not re.match(r"BEGIN (?:TRANSACTION|WORK|ISOLATION|READ|IMMEDIATE|EXCLUSIVE|DEFERRED|TRAN)\b", Statement(s[:3], self).n) or s[0].up == "EXECUTE" and len(s) > 1 and s[1].up == "BLOCK":
                self.module(s, None)
            else:
                self.statements.append(Statement(s, self))

    def module(self, t, m):
        kind = m[1].replace("PROC", "PROCEDURE") if m and m[1] == "PROC" else m[1] if m else "BLOCK"
        name = m[2].replace(" ", "") if m and m[2] else "<block>"
        k = 0
        body = next((i for i, x in enumerate(t) if x.kind == STR and (x.body == "$" or x.text.count("\n") and re.search(r"\b(BEGIN|SELECT|RETURN)\b", x.text, re.I)) and i and (t[i - 1].up in ("AS", "DO", ":", "SQL", "PLPGSQL") or t[0].up == "DO" or t[i - 1].text == "=>")), None)
        if body is not None:
            mod = Module(kind, name, t, self, body)
            lang = re.search(r"\bLANGUAGE '?(\w+|'~')", Statement(t, self).n)
            word = lang[1] if lang else "SQL" if self.dialect == "snowflake" else "PLPGSQL"
            if word == "'~'":
                word = next((t[i + 1].text.upper() for i, x in enumerate(t[:-1]) if x.up == "LANGUAGE"), "")
            mod.language = word
            if word in ("PLPGSQL", "SQL", "PLTSQL", "SQLSCRIPT"):
                x = t[body]
                lead = self.source[x.pos:x.pos + 80].find(x.text[:10]) if x.text else 0
                inside, more = tokenize(x.text, self.dialect, x.line)
                for y in inside:
                    y.pos += x.pos + max(0, lead)
                self.comments += more
                mod.statements = [Statement(s, self, mod) for s in self.split_statements(inside)]
            else:
                mod.foreign = t[body]
        else:
            stop = ("AS", "IS", "BEGIN", "DECLARE") if kind != "TRIGGER" or self.dialect in TSQLISH else ("BEGIN", "DECLARE", "AS", "IS", "CALL", "EXECUTE")
            if self.dialect == "mysql" or self.dialect in ("db2", "informix", "sqlite", "hana", "teradata"):
                stop = ("BEGIN", "RETURN", "LET", "DEFINE", "UPDATE", "INSERT", "SELECT", "CALL") if self.dialect != "hana" else ("AS", "BEGIN")
            d, k = 0, 3 if m else 0
            while m and k < len(t):
                x = t[k]
                d += (x.text == "(" and x.kind == OP) - (x.text == ")" and x.kind == OP)
                if d == 0 and x.kind == WORD and x.up in stop and t[k - 1].text not in (".",) and not (x.up in ("UPDATE", "INSERT", "SELECT") and t[k - 1].up in ("AFTER", "BEFORE", "OF", "OR", "FOR", ",", "DELETE", "INSERT", "UPDATE", "INSTEAD", "NO", "ON")) and not (x.up == "AS" and t[k - 1].kind == VAR) and not (x.up == "AS" and t[k - 1].up in ("EXECUTE", "OWNER") or k + 1 < len(t) and x.up == "AS" and t[k + 1].up in ("OWNER", "CALLER", "OBJECT") or x.up == "EXECUTE" and k + 1 < len(t) and t[k + 1].up == "AS"):
                    break
                k += 1
            k = min(k, len(t))
            mod = Module(kind, name, t, self, k)
            mod.language = "SQL"
            rest = t[k + 1:] if k < len(t) and t[k].up in ("AS", "IS") else t[k:]
            mod.statements = [Statement(s, self, mod) for s in self.split_statements(rest)]
        mod.read_vars()
        mod.read_package()
        self.modules.append(mod)

    def split_statements(self, t, top=False):
        """Lists of tokens. At the top level a module and a block stay whole."""
        out, cur, d, block, whole, case, k = [], [], 0, 0, False, 0, 0
        tsql, n = self.dialect in TSQLISH, len(t)
        flat = self.dialect in TSQLISH or self.dialect in ("access", "ansi")

        def close():
            nonlocal cur, block, whole
            if cur:
                out.append(cur)
            cur, block, whole = [], 0, False
        while k < n:
            x = t[k]
            prev = t[k - 1] if k else None
            if x.kind == OP and x.text == "(":
                d += 1
            elif x.kind == OP and x.text == ")":
                d = max(0, d - 1)
            up = x.up if x.kind == WORD else ""
            if top and not cur and x.kind == WORD:
                m = creates(t[k:k + 40], self)
                whole = bool(m) or up in ("DO", "DECLARE", "BEGIN") and not tsql and not (up == "BEGIN" and (k + 1 >= n or t[k + 1].text == ";" or t[k + 1].up in ("TRANSACTION", "TRAN", "WORK", "ISOLATION", "READ", "IMMEDIATE", "EXCLUSIVE", "DEFERRED"))) or up == "EXECUTE" and k + 1 < n and t[k + 1].up == "BLOCK"
                pack = bool(m and m[1].startswith(("PACKAGE", "TYPE")))
                if whole and tsql:          # a T-SQL module is always the rest of its batch
                    out.append(t[k:])
                    return out
                seen_begin = False
            if whole and top:
                if up == "CASE" and not (prev and prev.up == "END"):
                    case += 1
                elif up in ("BEGIN",) and not (k + 1 < n and t[k + 1].up in ("TRANSACTION", "WORK")) or up in ("LOOP", "IF", "REPEAT", "WHILE", "FOR") and seen_begin and prev and (prev.text in (";", ":") or prev.up in ("BEGIN", "THEN", "ELSE", "LOOP", "DO")) and self.dialect in ("mysql", "oracle", "db2", "hana", "teradata", "snowflake", "postgres"):
                    if up == "BEGIN" or up in ("LOOP", "IF", "REPEAT") or up in ("WHILE", "FOR"):
                        block += 1
                        seen_begin = True
                elif up == "END":
                    if case:
                        case -= 1
                    else:
                        block -= 1
                        if k + 1 < n and t[k + 1].up in ("IF", "LOOP", "WHILE", "FOR", "REPEAT", "CASE"):
                            cur.append(x)
                            k += 1
                            x = t[k]
                cur.append(x)
                done = x.kind == OP and x.text == ";" and d == 0 and block <= 0
                head = Statement(cur[:60], self).n if done and not seen_begin else ""
                if done and not seen_begin and not pack and re.search(r" (?:IS|AS|DECLARE)\b(?! ')", head) and self.dialect in ("oracle", "firebird") and any(y.up == "BEGIN" for y in t[k:k + 4000]):
                    done = False            # still among the declarations
                if done and not seen_begin and cur[0].up == "DECLARE":
                    done = False
                if done and self.dialect == "informix" and any(y.up == "PROCEDURE" for y in cur[:4]) and not (len(cur) > 3 and cur[-3].up == "END"):
                    done = False
                if done and pack:
                    done = len(cur) > 2 and (cur[-2].up == "END" or len(cur) > 3 and cur[-3].up == "END") and block < 0
                if done:
                    close()
                k += 1
                continue
            if x.kind == OP and x.text == ";" and d == 0:
                close()
                k += 1
                continue
            if d == 0 and up in STARTS and cur and self.starts_here(up, prev, cur, t, k, flat):
                close()
            cur.append(x)
            if not top or flat:
                if up in ("BEGIN", "ELSE", "LOOP", "THEN", "TRY", "EXCEPTION") and d == 0 and not (up == "THEN" and (cur[0].up in ("MERGE", "SELECT", "INSERT", "UPDATE", "SET", "RETURN", "WITH", "DELETE") or any(y.up == "CASE" for y in cur))) and not (up == "ELSE" and any(y.up == "CASE" for y in cur[:-1])):
                    follow = t[k + 1].up if k + 1 < n else ""
                    if not (up == "BEGIN" and follow in ("TRAN", "TRANSACTION", "TRY", "CATCH", "WORK", "NOT", "DISTRIBUTED", "DIALOG", "ATOMIC", "CONVERSATION")) and not (up == "ELSE" and follow == "IF" and False):
                        close()
            k += 1
        close()
        return out

    def starts_here(self, up, prev, cur, t, k, flat):
        first, p = cur[0].up, prev.up if prev.kind == WORD else prev.text
        if up in ("WITH",):
            return flat and p == ")" and first in ("END",) or first in ("BEGIN", "END", "ELSE", "GO")
        if up == "FOR" or up == "FETCH" and (first in ("SELECT", "WITH", "DECLARE") or p in ("OFFSET", "ROWS")) or up == "CASE" and first not in ("BEGIN",):
            return False
        if up == "END":
            opened = sum(1 for x in cur if x.up == "CASE") - sum(1 for x in cur if x.up == "END")
            return opened <= 0 and flat
        if any(x.up == "CASE" for x in cur) and sum(1 for x in cur if x.up == "CASE") > sum(1 for x in cur if x.up == "END"):
            return False
        if up == "GET" and not (k + 1 < len(t) and t[k + 1].up in ("DIAGNOSTICS", "STACKED", "CURRENT")):
            return False
        stop = AFTER.get(up)
        if stop and p in stop or p in (".", ",", "=", "(", "AS") and up not in ("SELECT",) or p == "AS" and first in ("CREATE", "ALTER"):
            return False
        if flat and first == "CREATE" and p == ")" and prev.line < t[k].line and len(cur) > 1 and cur[1].up in ("TABLE", "INDEX", "UNIQUE") and not any(x.up == "AS" for x in outer(cur)):
            return True
        if up == "SELECT" and first in ("INSERT", "CREATE", "WITH", "REPLACE", "UPSERT", "COPY", "MERGE", "EXPLAIN") and not (first == "WITH" and any(x.up in ("SELECT", "UPDATE", "DELETE", "INSERT") for x in outer(cur))) and not any(x.up in ("SELECT", "VALUES") for x in outer(cur)):
            return False
        if up in ("INSERT", "UPDATE", "DELETE", "MERGE") and first in ("WITH", "EXPLAIN") and not any(x.up in ("SELECT", "UPDATE", "DELETE", "INSERT") for x in outer(cur)):
            return False
        if first in ("MERGE",) and up in ("UPDATE", "INSERT", "DELETE", "SET") or first in ("UPDATE", "INSERT", "UPSERT") and up == "SET" and not any(x.up == "SET" for x in cur[1:]) or first == "UPDATE" and up == "SET" and self.dialect not in TSQLISH:
            return False
        if first in ("GRANT", "REVOKE", "DENY", "AUDIT", "NOAUDIT") and up in ("SELECT", "INSERT", "UPDATE", "DELETE", "EXECUTE", "EXEC", "CREATE", "ALTER", "DROP", "BACKUP", "CONNECT", "REVOKE") and not any(x.up in ("TO", "FROM") for x in cur):
            return False
        if first == "INSERT" and up in ("EXEC", "EXECUTE") and not any(x.up in ("VALUES", "SELECT") for x in cur):
            return False
        if first in ("CREATE", "ALTER") and any(x.up in ("USER", "LOGIN", "ROLE", "POLICY", "RULE", "TABLE", "SECURITY", "INDEX", "SEQUENCE", "TRIGGER", "EVENT", "DATABASE", "SYSTEM", "SESSION") for x in cur[1:4]) and up in ("ALTER", "DROP", "SELECT", "SET", "WITH", "IF", "PREPARE", "START", "REPLACE", "UPDATE", "INSERT", "DELETE", "COMMENT", "CLUSTER", "RESET", "CONNECT", "RENAME", "ANALYZE") and not (flat and prev.line < t[k].line and up in ("SELECT", "UPDATE", "INSERT", "DELETE", "DROP") and p == ")"):
            return flat and prev.line < t[k].line and up in ("SELECT", "UPDATE", "INSERT", "DELETE") and not p == "THEN"
        if first == "DECLARE" and up == "SELECT" and any(x.up in ("CURSOR", "FOR") for x in cur) or first == "OPEN" and up == "SELECT":
            return False
        if first in ("EXPLAIN", "PREPARE", "COMMENT", "COPY", "SPOOL", "PROMPT", "WHENEVER") and p != ";" and not flat:
            return False
        if not flat:        # these dialects end every statement, so only blocks open inside
            return p in ("BEGIN", "THEN", "ELSE", "LOOP", "DO", "EXCEPTION") or first in ("IF", "ELSIF", "ELSEIF", "WHILE", "FOR", "EXCEPTION") and p in ("THEN", "LOOP", "DO") or first == "DECLARE" and p in ("HANDLER",)
        if up in ("REPLACE", "OPEN", "CLOSE", "START", "CLUSTER", "COMMENT", "SOURCE", "CASE", "REPEAT", "LOAD", "MOVE", "RESET", "AUDIT", "CONNECT", "GET", "TRY", "CALL", "LOOP", "HANDLER", "DEFINE", "LET", "RENAME", "COPY", "LOCK", "ANALYZE", "SEND", "PURGE", "RAISE", "SIGNAL", "LEAVE", "ITERATE", "EXCEPTION", "CHECKPOINT") and prev.line == t[k].line:
            return False
        if up in ("BEGIN", "IF", "WHILE") and first in ("IF", "WHILE"):
            return up != "IF" or prev.line < t[k].line
        return True


def outer(t):
    """The tokens outside every bracket."""
    out, d = [], 0
    for x in t:
        if x.kind == OP and x.text in "()":
            d += 1 if x.text == "(" else -1
        elif d <= 0:
            out.append(x)
    return out


def read_vars(self):
    """Declared variables and their types."""
    known = lambda x: x.kind == WORD and (TEXTUAL.match(x.text) or NUMERIC.match(x.text) or x.up in ("VARCHAR", "REFCURSOR", "RECORD", "BYTEA", "BLOB", "RAW"))
    lists = [t for t in ([s.t for s in self.statements] or [self.t[self.body_at:]]) if t]
    if self.unit.dialect in TSQLISH:
        for t in lists:
            if t[0].up == "DECLARE":
                for part in split(t[1:]):
                    if len(part) > 1 and part[0].kind == VAR:
                        self.vars[part[0].text.upper()] = type_at(part, 1 + (part[1].up == "AS"))
        return
    for t in lists + [self.t[self.body_at:self.body_at + 600]]:
        for i in range(len(t) - 1):
            a, b, p = t[i], t[i + 1], t[i - 1].up if i else ""
            if a.kind in (WORD, QID) and known(b) and p in ("", "DECLARE", "VARIABLE", "DEFINE", "IS", "AS", ";", ",") and a.up not in ("RETURNS", "RETURN", "AS", "IS", "DECLARE", "VARIABLE") and a.up not in STARTS:
                self.vars.setdefault(a.text.upper(), type_at(t, i + 1))
                j = i
                while j > 1 and t[0].up in ("DECLARE", "DEFINE") and t[j - 1].text == "," and t[j - 2].kind == WORD:       # DECLARE a, b INT
                    j -= 2
                    self.vars.setdefault(t[j].text.upper(), type_at(t, i + 1))


def read_package(self):
    """Parameters of the procedures inside of a package or a block."""
    for s in self.statements:
        if s.kind in ("PROCEDURE", "FUNCTION") and len(s.t) > 2 and s.t[2].text == "(":
            for part in split(inner(s.t, 2)):
                p = [x for x in part if x.up not in ("IN", "OUT", "NOCOPY")]
                if len(p) > 1:
                    self.params[p[0].text.upper()] = type_at(p, 1)
                    self.vars.pop(p[0].text.upper(), None)


Module.read_vars, Module.read_package = read_vars, read_package
Module.language, Module.foreign = "SQL", None
