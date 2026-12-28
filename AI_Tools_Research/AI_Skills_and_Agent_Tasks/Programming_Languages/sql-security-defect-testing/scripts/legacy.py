"""Older versions: what is supported, which feature a version does not have, and what helps on the version in use.
scan.py calls this, so an old version gives findings with the same IDs, order and pull requests as any other."""
import datetime as dt
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
DATES = os.path.join(HERE, "..", "references", "support-dates.json")
SERVER = {8.0: "2000", 9.0: "2005", 10.0: "2008", 10.5: "2008 R2", 11.0: "2012", 12.0: "2014", 13.0: "2016", 14.0: "2017", 15.0: "2019", 16.0: "2022", 17.0: "2025"}
LEVEL = {65: "6.5", 70: "7.0", 80: "2000", 90: "2005", 100: "2008", 110: "2012", 120: "2014", 130: "2016", 140: "2017", 150: "2019", 160: "2022", 170: "2025"}

# feature | pattern in the normalized statement | since, by database | what to do on an older version
FEATURES = [x.split(" | ") for x in r"""
TRY and CATCH | \bBEGIN TRY\b | tsql 2005 | look at @@ERROR after every statement, and store it at once in a variable
THROW | (?:^|; )THROW\b | tsql 2012 | RAISERROR with the stored text, then RETURN
TRY_CONVERT, TRY_CAST and TRY_PARSE | \bTRY_(?:CONVERT|CAST|PARSE) \( | tsql 2012 | look at the text with PATINDEX and the length first, then CONVERT
FORMAT, CONCAT, IIF and EOMONTH | \b(?:FORMAT|CONCAT|IIF|EOMONTH|CHOOSE) \( | tsql 2012 | CONVERT with a style, + with ISNULL, CASE, DATEADD
OFFSET and FETCH | \bOFFSET \S+ ROWS? | tsql 2012, oracle 12, db2 11.1 | ROW_NUMBER in a derived table, with a clear ORDER BY
Sequence objects | \bCREATE SEQUENCE\b|\bNEXT VALUE FOR\b | tsql 2012, mariadb 10.3 | IDENTITY, or a key table that is locked while it is read
MERGE | ^MERGE\b | tsql 2008, postgres 15, firebird 2.1, db2 9 | UPDATE, look at the number of rows, then INSERT in the same transaction with a lock
MERGE for upsert | \bON CONFLICT\b | postgres 9.5, sqlite 3.24 | INSERT in a loop that catches the unique error and then does UPDATE
DATETIME2, DATE, TIME and DATETIMEOFFSET | \b(?:DATETIME2|DATETIMEOFFSET|SYSDATETIME|SYSUTCDATETIME)\b | tsql 2008 | DATETIME, and the milliseconds in a column of their own
Table-valued parameters | \bREADONLY\b | tsql 2008 | a temporary table, or XML
STRING_AGG and TRIM | \b(?:STRING_AGG|TRANSLATE) \( | tsql 2017, postgres 9.0 | FOR XML PATH with TYPE
STRING_SPLIT and JSON functions | \b(?:STRING_SPLIT|OPENJSON|JSON_VALUE|JSON_QUERY|ISJSON) \( | tsql 2016, oracle 12, mysql 5.7, mariadb 10.2 | a tested function that splits text, or a table for the values
Row rules | \bSECURITY POLICY\b|\bROW LEVEL SECURITY\b | tsql 2016, postgres 9.5 | a view for each role, and no right on the table
Temporal tables | \bSYSTEM_VERSIONING\b|\bFOR SYSTEM_TIME\b | tsql 2016, mariadb 10.3, db2 10 | a trigger that writes a history table, with a test
DROP IF EXISTS and CREATE OR ALTER | \bDROP (?:TABLE|PROCEDURE|VIEW|FUNCTION|TRIGGER|INDEX) IF EXISTS\b|\bCREATE OR ALTER\b | tsql 2016, firebird 2.5 | IF OBJECT_ID(...) IS NOT NULL before DROP
AT TIME ZONE | \bAT TIME ZONE\b | tsql 2016, oracle 9 | store UTC, and convert in the program
ONLINE index work | \bINDEX\b.*\bONLINE = ON\b | tsql 2005 | a window with the owner of the plant
Window functions with a frame | \bOVER \(.*\bROWS\b | tsql 2012, mysql 8.0, mariadb 10.2, sqlite 3.25, postgres 8.4, firebird 4.0 | a join of the table with itself, tested on equal times
Window functions | \bOVER \( | tsql 2005, mysql 8.0, mariadb 10.2, sqlite 3.25, postgres 8.4, firebird 3.0, oracle 8 | a join of the table with itself, tested on equal times
WITH queries | ^WITH \w+|\bAS \( WITH | tsql 2005, mysql 8.0, mariadb 10.2, sqlite 3.8, postgres 8.4, firebird 2.1, oracle 9 | a derived table, or a temporary table
CHECK rules that work | \bCHECK \( | mysql 8.0, mariadb 10.2 | a BEFORE trigger with SIGNAL; older MySQL reads CHECK and does nothing
SIGNAL | \bSIGNAL SQLSTATE\b | mysql 5.5, mariadb 5.5 | a call that fails on purpose, with a name that says why
Fractional seconds | \b(?:DATETIME|TIMESTAMP|TIME) \( [1-6] \) | mysql 5.6, mariadb 5.3 | a column with milliseconds beside the time
Roles | ^CREATE ROLE\b | mysql 8.0, mariadb 10.0, tsql 2005 | one GRANT script for each kind of account
Safe conversion with an error value | \bON CONVERSION ERROR\b|\bVALIDATE_CONVERSION\b | oracle 12.2 | a function that catches VALUE_ERROR
DBMS_ASSERT | \bDBMS_ASSERT\. | oracle 10.2 | compare the name with USER_TABLES, and use the name from there
Identity columns | \bGENERATED (?:ALWAYS|BY DEFAULT) AS IDENTITY\b | oracle 12, postgres 10, db2 8 | a sequence and a trigger, or SERIAL
FETCH FIRST | \bFETCH (?:FIRST|NEXT)\b.*\bROWS? ONLY\b | oracle 12, postgres 8.4, db2 7 | ROWNUM around a query that is sorted inside
EXECUTE with USING | \bEXECUTE [^;]*\bUSING\b | postgres 8.4 | quote_literal and quote_ident on every value
Names in FORMAT with %I | \bFORMAT \( '~' | postgres 9.1 | quote_ident
SET inside of a function | \bSET SEARCH_PATH\b.*\bAS '~'|\bSECURITY DEFINER SET\b | postgres 8.3 | write the schema before every name
View with the rights of the caller | \bSECURITY_INVOKER\b | postgres 15 | a function with the rights of the caller, or no row rules behind views
Index without a lock | \bINDEX CONCURRENTLY\b | postgres 8.2 | a window with the owner of the plant
RETURNING | \bRETURNING\b | postgres 8.2, sqlite 3.35, mariadb 10.5, firebird 2.0, oracle 8 | ask for the last key in the same session
STRICT tables | \) STRICT\b | sqlite 3.37 | CHECK (typeof(column) = 'real') on every column that counts
Foreign keys | \bREFERENCES\b|\bPRAGMA FOREIGN_KEYS\b | sqlite 3.6.19 | triggers that do the same
Generated columns | \bGENERATED ALWAYS AS \( | mysql 5.7, mariadb 10.2, sqlite 3.31, postgres 12, oracle 11 | a trigger that writes the column
SHA-2 in HASHBYTES | \bHASHBYTES \( 'SHA2 | tsql 2012 | hash in the program with a slow password function
Encrypted backup | \bBACKUP\b.*\bENCRYPTION \( | tsql 2014 | encrypt the disk or the file after the backup
XACT_STATE | \bXACT_STATE\b | tsql 2005 | @@TRANCOUNT
VECTOR type | \bVECTOR \( | tsql 2025, oracle 23, mariadb 11.7, mysql 9.0 | keep vectors in another store, with the name of the model
""".strip().splitlines()]
FEATURES = [(a, re.compile(p), dict(x.strip().rsplit(" ", 1) for x in since.split(",")), other) for a, p, since, other in FEATURES]

# removed or changed: what stops on the way to a newer version. pattern | database | gone in | instead
REMOVED = [x.split(" | ") for x in r"""
\*= |=\* | tsql | 2012 | LEFT JOIN, with the condition of the inner table in ON
\bSET ROWCOUNT\b.*(?:DELETE|INSERT|UPDATE) | tsql | announced | TOP
\bBACKUP LOG\b.*\b(?:NO_LOG|TRUNCATE_ONLY)\b | tsql | 2008 | the recovery model, and backups of the log
\bSP_DBOPTION\b|\bCOMPUTE BY\b|\bFASTFIRSTROW\b|\bRAISERROR \d+ | tsql | 2012 | ALTER DATABASE, GROUPING SETS, OPTION (FAST n), RAISERROR (...)
\bWITH OIDS\b | postgres | 12 | a key of your own
\b(?:ABSTIME|RELTIME|TINTERVAL)\b | postgres | 12 | timestamptz
\bPG_START_BACKUP\b|\bPG_STOP_BACKUP\b | postgres | 15 | pg_backup_start and pg_backup_stop
\bQUERY_CACHE\w*|\bSQL_CACHE\b | mysql | 8.0 | an index, or a cache in the program
^GRANT .*\bIDENTIFIED BY\b | mysql | 8.0 | CREATE USER first, then GRANT
\bPASSWORD \( | mysql | 8.0 | ALTER USER
\bGROUP BY [\w. ,]+ (?:ASC|DESC)\b | mysql | 8.0 | ORDER BY
\bTYPE = (?:MYISAM|INNODB) | mysql | 5.5 | ENGINE =
\bDBMS_JOB\. | oracle | announced | DBMS_SCHEDULER
\bCONNECT INTERNAL\b | oracle | 9 | CONNECT / AS SYSDBA
\bDBMS_OBFUSCATION_TOOLKIT\b | oracle | announced | DBMS_CRYPTO
\bUTL_FILE_DIR\b | oracle | 18 | directory objects
\bDECLARE EXTERNAL FUNCTION\b | firebird | 4.0, off by default | functions inside of the engine, or UDR
""".strip().splitlines()]
REMOVED = [(re.compile(p), d, v, x) for p, d, v, x in ([y.strip() for y in r[-3:]] and (" | ".join(r[:-3]).strip(), *[y.strip() for y in r[-3:]]) for r in REMOVED)]

# what protects around a database that stays old
AROUND = {
    "INJ": "Rights of the account down to the procedures that it needs, so that a changed statement reaches little", "PRV": "One account for each program, and no administrator over the network", "SEC": "Replace the secret, and let only the one computer that needs it reach the port",
    "CRY": "A tunnel or a proxy with current TLS in front, and no direct way to the port", "OLD": "Only the computers that need it reach the port; a copy of the data on a supported version for everybody else; backup, restored once; watch the logins", "OUT": "Switch the feature off, and stop the server from opening connections to the outside",
    "TIM": "Keep UTC beside the old column", "TRN": "One writer at a time, by a lock table or a queue", "SCH": "A job that looks for broken rows each day, and tells somebody", "DIA": "Rights on the folder and the share; one program that has the file open"}


def load_dates():
    with open(DATES, encoding="utf-8") as fh:
        return json.load(fh)


LABEL = {"tsql": "SQL Server", "postgres": "PostgreSQL", "mysql": "MySQL", "mariadb": "MariaDB", "oracle": "Oracle", "db2": "Db2", "firebird": "Firebird", "sybase": "Sybase ASE", "sqlanywhere": "SQL Anywhere", "sqlite": "SQLite"}


def number(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3])


def release(dialect, version, product=""):
    """The release line, as people name it."""
    v = str(version or "").strip()
    if not v:
        return ""
    if dialect == "tsql":
        n = number(v)
        if n and n[0] < 100:
            return SERVER.get(n[0] + (0.5 if len(n) > 1 and n[:1] == (10,) and n[1] >= 50 else 0.0), v if n[0] < 8 else str(n[0]))
        return "2008 R2" if re.search(r"2008\s*R2", v, re.I) else str(n[0]) if n else v
    return v


def line_of(dialect, version, dates, product=""):
    """(name of the release line, last day) from the longest name that fits"""
    key = "mariadb" if dialect == "mysql" and (re.search(r"maria", product, re.I) or number(version)[:1] in ((10,), (11,), (12,))) else "sqlanywhere" if re.search(r"(?i)sql anywhere", product) else dialect
    table = dates.get(key)
    v = release(dialect, version)
    if not isinstance(table, dict) or not v:
        return key, "", "unknown"
    for k in sorted(table, key=len, reverse=True):
        if v.lower() == k.lower() or number(v) and number(k) and number(v)[:len(number(k))] == number(k) and not (dialect == "tsql"):
            return key, k, table[k]
    return key, v, "unknown"


def older(dialect, have, since):
    """Is the version in use older than the version that brought the feature?"""
    a, b = number(release(dialect, have)), number(since)
    if not a or not b:
        return False
    if dialect == "tsql" and "R2" in str(have).upper():
        a = a + (1,)
    return a + (0,) * (3 - len(a)) < b + (0,) * (3 - len(b))


def key_of(dialect, version, since):
    if dialect == "mysql" and number(version)[:1] in ((10,), (11,), (12,)):
        return "mariadb"
    return dialect


def version_of(u, c):
    """The version for this unit: named in the file, else for the project."""
    return u.version or (c.engine[1] if c.engine[0] == u.dialect else "")


def source(r, u, c, dates, day):
    """Features that the version in use does not have, and versions without support."""
    v = version_of(u, c)
    if not v:
        return
    key = key_of(u.dialect, v, None)
    if u.version:
        name, line, end = line_of(u.dialect, v, dates)
        if end == "ended" or end[:1].isdigit() and end < day:
            n = next((i for i, x in enumerate(u.lines, 1) if re.search(r"(?i)(?:database|dialect|engine)\s*[:=]", x)), 1)
            r.hit("SQL-OLD-01", n, None, f"{LABEL.get(name, name)} {line} has no security updates since {end}" if end[:1].isdigit() else f"{LABEL.get(name, name)} {line} has no security updates any more")
    seen = set()
    for s, m in [(s, None) for s in u.statements] + [(x, m) for m in u.modules for x in [m.head, *m.statements]]:
        text = re.sub(r"'~'", "'SHA2", s.n, count=1) if "HASHBYTES ( '~'" in s.n and any(x.upper().startswith("SHA2") for x in s.texts()) else s.n
        for name, p, since, other in FEATURES:
            if key in since and older(u.dialect, v, since[key]) and (g := p.search(text)) and (name, s.line) not in seen:
                if name.startswith("Window functions") and ("Window functions with a frame", s.line) in seen:
                    continue
                seen.add((name, s.line))
                r.hit("SQL-MIG-08", s.line_at(min(g.start(), len(s.n) - 1)), m, f"{name} came with {since[key]}, and this runs on {release(u.dialect, v)}. Instead: {other}")


def level(r_hit, levels, c):
    """Compatibility levels: older than the server, or different between databases."""
    v = release("tsql", c.engine[1]) if c.engine[0] == "tsql" else ""
    seen = {}
    for n, u, s, m in levels:
        have = LEVEL.get(n, str(n))
        mine = v or release("tsql", u.version)
        if mine and number(have)[:1] < number(mine)[:1]:
            r_hit("OLD-07", u.path, s.line, f"level {n} is {have}, and the server is {mine}", m)
        if seen and n not in seen:
            r_hit("CFG-06", u.path, s.line, f"level {n} here, and {next(iter(seen))} in {seen[next(iter(seen))]}", m)
        seen.setdefault(n, u.path)


def advice(finding, dialect, version, dates, today=None):
    """For one finding on the version in use: what to do now, what protects around it, the way out, and who decides."""
    day = (today or dt.date.today()).isoformat()
    group = finding["rule"][4:7]
    key, line, end = line_of(dialect, version, dates)
    old = end == "ended" or end[:1].isdigit() and end < day
    lines = dates.get(key) if isinstance(dates.get(key), dict) else {}
    target = [k for k, e in lines.items() if e == "" or e[:1].isdigit() and e >= day]
    return {"version": f"{key} {line}".strip() if version else "not given", "supported_until": end or "still supported", "old": old,
            "now": finding.get("now") or "", "around": AROUND.get(group, "Nobody reaches the weak part who does not need it: rights, network, and somebody who looks") if old or not version else "",
            "way_out": f"To {' or '.join(target[-3:])}: list what was removed on the way (backlog.py shows it), run both beside each other, compare the results, keep the old one until a person says that both are equal" if old and target else "",
            "who_decides": "The owner of the plant and of the database, together with the maker of the system" if old else "The owner of the database"}


def page():
    out = ["# Features by version", "", "Which feature came with which version, and what helps on an older one. `scan.py` reports a feature that the version in use does not have (SQL-MIG-08), and `backlog.py` writes the way for each finding.", "",
           "Confirm a version with the manual of your exact release before you decide with it. This page is built from `scripts/legacy.py`: `python3 scripts/legacy.py --write`.", "", "| Feature | Since | On an older version |", "|---|---|---|"]
    out += [f"| {a} | {', '.join(f'{LABEL.get(k, k)} {v}' for k, v in since.items())} | {other.replace('|', '&#124;')} |" for a, _, since, other in FEATURES]
    out += ["", "## Removed or announced to go", "", "| Database | Gone in | Pattern that is looked for | Instead |", "|---|---|---|---|"]
    out += [f"| {LABEL.get(d, d)} | {v} | `{p.pattern.replace('|', '&#124;')}` | {x} |" for p, d, v, x in REMOVED]
    dates = load_dates()
    out += ["", "## Last day of security support", "", f"As of {dates['as_of']}. Empty means still supported on that day, without an announced end. \"ended\" means that the day was not collected.", "", "| Release line | Last day |", "|---|---|"]
    out += [f"| {LABEL[k]} {v} | {e or 'supported'} |" for k in LABEL if isinstance(dates.get(k), dict) for v, e in dates[k].items()]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    with open(os.path.join(HERE, "..", "references", "versions.md"), "w", encoding="utf-8") as fh:
        fh.write(page())
    print(f"{len(FEATURES)} features and {len(REMOVED)} removals written")
