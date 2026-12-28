"""Checks for the plant around the database: setpoints and commands, values with quality and time, records, backups, changes, interfaces, programs, reports and AI."""
import re

import extract
from checks_logic import NOW, target
from project import AUDIT, CONTROL, HISTORY, MEASURED, NAME, TIMELIKE, bare, clause, selects, sources
from sqlmodel import NUMERIC, STR, VAR, WORD, split, text

CMD = r"(?:\w*COMMANDS?|\w*COMMAND_QUEUE|\w*SETPOINT_QUEUE|\w*DOWNLOAD_QUEUE|\w*WRITE_QUEUE)"
SAFETY = r"(?:\w*TRIP\w*|\w*INTERLOCK\w*|\w*SIS_\w*|SIF\w*|ESD\w*|\w*SHUTDOWN\w*|\w*SAFETY_\w*|\w*PROTECTION_\w*)"
AUTHOR = r"\b(?:SYSTEM_USER|CURRENT_USER|SESSION_USER|SUSER_SNAME|SUSER_NAME|USER_NAME|ORIGINAL_LOGIN)\b"


# ---------- one statement
def statement(r, u, s, m, c, lang=None):
    n, k = s.n, s.kind
    hit = lambda rule, at, note, names=(): r.hit("SQL-" + rule, s.line_at(max(0, at)), m, note, names)
    to = bare(target(s))
    whole = " ; ".join(x.n for x in m.statements) if m else n
    src = [t for t, _ in sources(n)]
    params = [p for p in (m.params if m else {})]
    given = [p for p in params if re.search(rf"(?<!\w){re.escape(p)}(?!\w)", n)]
    if k in ("INSERT", "UPDATE", "MERGE", "REPLACE") and re.fullmatch(CONTROL, to):
        # what goes to a controller
        t = c.tables.get(to)
        limit = t and any(re.search(rf"\b(?:{MEASURED}|\w*SETPOINT|\w*LIMIT)\b.*(?:<|>|BETWEEN|IN \()", x[0]) for x in t.checks)
        number = [p for p in given if NUMERIC.match(m.params[p] or "INT") and not re.search(r"ID$|_NO$|TIME|DATE|USER", p)]
        judged = any(re.search(rf"\b(?:IF|WHEN|WHERE|CASE)\b[^;]*(?<!\w){re.escape(p)}(?!\w)[^;]*(?:<|>|BETWEEN)|\b(?:IF|WHERE)\b[^;]*(?:<|>) [^;]*(?<!\w){re.escape(p)}(?!\w)", whole) for p in number)
        bound = lang and re.search(r"\?|:\w+|@\w+|%\(\w+\)S|\$\d|\x01", n)
        if (number and not judged or bound and not re.search(r"(?i)\b(?:min|max|limit|range|clamp|low|high)\b.*[<>]|[<>].*\b(?:min|max|limit|low|high)\b", c.files.get(u.path, ""))) and not limit:
            hit("SAF-01", 0, f"{(number or ['the value'])[0].lower()} goes into {to.lower()} without a range")
        if k == "UPDATE" and not (re.search(rf"INSERT INTO {NAME}", whole) and any(re.fullmatch(AUDIT, bare(x)) for x in re.findall(rf"INSERT (?:INTO )?{NAME}", whole))) and not any(x["table"] == to for x in c.triggers) and ("versioned", to) not in c.enabled:
            hit("AUD-01", 0, f"nothing records who changed {to.lower()}, and what it was before")
    if k == "SELECT" or re.search(r"\bSELECT\b", n):
        for start, part, full in selects(n):
            body = [t for t, _ in sources(part)]
            sel = part[7:part.find(" FROM ")] if " FROM " in part else ""
            w = clause(part, "WHERE") or ""
            if any(re.fullmatch(CMD, t) for t in body) and re.search(r"\b(?:DONE|EXECUTED|SENT|PROCESSED|STATUS|STATE|PENDING)\b", w) and not re.search(rf"\b(?:{TIMELIKE}|EXPIRES?\w*|VALID_\w+)\b (?:<|>|BETWEEN)", w):
                hit("SAF-03", start, "an old command that was not done is done now")
            measured = re.search(rf"(?:^|[ ,(])(?:\w+\.)?({MEASURED})\b(?! \()", sel)
            holds = [t for t in body if re.fullmatch(HISTORY + r"|\w*(?:LIVE|CURRENT|ACTUAL|LATEST|TAG)\w*", t)]
            if measured and holds:
                t = c.tables.get(holds[0])
                quality = t and next((x for x in t.columns if re.fullmatch(r"\w*QUALITY\w*|QC|OPCQUALITY|IS_VALID|VALID|SIMULATED|STATUS_CODE", x)), None)
                if quality and quality not in part:
                    hit("SAF-05", start, f"{t.name.lower()} has {quality.lower()}, and nobody asks for it")
                if not re.search(rf"\b{TIMELIKE}\b", sel + " " + w) and "*" not in sel and not re.search(r"\b(?:AVG|SUM|COUNT|MAX|MIN)\b", sel):
                    hit("SAF-04", start, "how old the value is stays unknown")
            one = re.search(r"SELECT (?:TOP \S+ )?(@\w+) =|\bINTO ([\w@]+)", full)
            if one and any(re.fullmatch(CONTROL + "|" + HISTORY, t) for t in body) and re.search(rf"\b(?:{MEASURED}|\w*SETPOINT|\w*LIMIT)\b", sel) and m:
                v = (one[1] or one[2])
                if not re.search(rf"@@ROWCOUNT|NOT FOUND|NO_DATA_FOUND|\bFOUND\b|STRICT|(?<!\w){re.escape(v)}(?!\w) IS (?:NOT )?NULL|IFNULL", whole):
                    hit("SAF-06", start, f"without a row, {v.lower()} keeps its old value or is empty")
            if re.search(SAFETY, sel + " " + " ".join(body)) and (m or lang) and not re.search(r"HISTORY|LOG|EVENT|REPORT|AUDIT|COUNT", " ".join(body) + " " + sel):
                hit("SAF-09", start, "a protection must not wait for a database")
            if lang and re.match(r"SELECT (?:DISTINCT |TOP \S+ )?(?:\w+\.)?\*", part) and not re.search(r"INTO", part[:40]):
                hit("EXT-02", start, "every column, also those of tomorrow")
            elif not lang and re.match(r"SELECT (?:DISTINCT )?(?:\w+\.)?\*(?! FROM \()", part) and (k in ("CREATE", "ALTER", "INSERT") or m) and "EXISTS (" not in n[max(0, start - 10):start]:
                hit("QLT-01", start, "every column, also those of tomorrow")
    if k == "UPDATE" and re.fullmatch(HISTORY, to) and not re.fullmatch(AUDIT, to) and re.search(rf"\bSET (?:\w+\.)?{MEASURED} =", n):
        hit("AUD-07", 0, "the measured value is gone")
    if (k in ("DELETE",) and re.fullmatch(r"\w*ALARM\w*|\w*TRIP\w*", to)) or re.search(r"\bSET (?:\w+\.)?(?:SHELVED|SUPPRESSED|INHIBITED|DISABLED) = (?:1|TRUE|'~')", n) or k == "INSERT" and re.fullmatch(r"\w*ALARM\w*", to) and re.search(r"\bWHERE\b.*\b(?:PRIORITY|SEVERITY)\b", n):
        hit("SAF-08", 0, "an alarm can be gone before anybody saw it")
    if k in ("DELETE", "TRUNCATE") and (re.fullmatch(AUDIT, to) or k == "TRUNCATE" and re.fullmatch(AUDIT, bare(n.split()[2] if len(n.split()) > 2 else ""))):
        g = re.search(r"(?:DAY|DD)S? , - ?(\d+)|- (\d+)\b|INTERVAL (?:'~'|(\d+)) DAY", n)
        days = int(next((x for x in g.groups() if x), 0)) if g else 0
        if k == "TRUNCATE" or 0 < days < 365:
            hit("AUD-06", 0, f"records older than {days} days are deleted" if days else "every record is deleted")
    # ---- records of who did it
    if k == "INSERT" and (re.fullmatch(AUDIT, to) or re.fullmatch(r"\w*LOG\w*", to)):
        if re.search(AUTHOR, n) and not any(re.search(r"USER|PERSON|OPERATOR|BADGE|WHO|_BY$|ACTOR", p) for p in params) and not (m and m.kind == "TRIGGER" and re.search(r"CONTEXT_INFO|SESSION_CONTEXT|CLIENT_IDENTIFIER|CURRENT_SETTING", whole)):
            hit("AUD-03", 0, "it is the account of the program, for everybody")
        if re.search(r"'~' (?:\+|\|\|) (?:@\w+|P_\w+|:\w+)|(?:@\w+|P_\w+) (?:\+|\|\|) '~'|\bCONCAT \(.*(?:@\w+|P_\w+)", n) and not re.search(r"\bREPLACE \(|\bTRANSLATE \(|QUOTENAME|TO_JSON", n):
            hit("AUD-04", 0, "a line break in the value begins a new line")
    if re.search(r"\bXP_LOGEVENT\b|RAISERROR \(.*WITH LOG|\bRAISE LOG\b", n) and re.search(r"@\w+|P_\w+|%", n) and not re.search(r"\bREPLACE \(", whole):
        hit("AUD-04", 0, "a line break in the value begins a new line")
    # ---- changes of the database
    if is_change(u, c) and not m:
        change(r, u, s, n, k, c, hit)
    if k == "DISABLE" or re.search(r"\bDISABLE TRIGGER\b|\bDISABLE ALL TRIGGERS\b|\bALTER TRIGGER \S+ (?:DISABLE|INACTIVE)\b", n):
        later = " ; ".join(x.n for x in u.statements if x.line > s.line) + whole.split(n, 1)[-1]
        if not re.search(r"\bENABLE (?:ALWAYS )?(?:TRIGGER|ALL TRIGGERS)\b|\bALTER TRIGGER \S+ (?:ENABLE|ACTIVE)\b", later):
            hit("TRG-07", 0, "nothing in this script turns it on again")
    if re.search(r"^CREATE (?:OR REPLACE )?VIEW", n):
        view(r, u, s, n, c, hit)
    if (g := re.search(r"\bCREATE TABLE ##|\bINTO ##", n)):
        hit("RES-09", g.start(), "everybody shares it, and it stays")
    if k == "PREPARE" and u.dialect == "mysql" and "DEALLOCATE PREPARE" not in whole and "DROP PREPARE" not in whole:
        hit("RES-09", 0, "the prepared statement stays open")


def is_change(u, c):
    """Is this file a change of a database that exists?"""
    return bool(re.search(r"(?i)migrat|(?:^|/)[VUR]\d+[\w.]*__|(?:^|/)(?:upgrade|patch|change|alter|hotfix|update)[\w-]*[./]|(?:^|/)\d{3,14}[_-]\w+\.sql$", u.path)) or any(s.kind == "ALTER" and re.match(r"ALTER TABLE \S+ (?:ADD|DROP|ALTER|MODIFY|RENAME|WITH|CHANGE)", s.n) for s in u.statements)


def change(r, u, s, n, k, c, hit):
    g = re.match(rf"DROP TABLE (?:IF EXISTS )?{NAME}|TRUNCATE (?:TABLE )?{NAME}|ALTER TABLE {NAME} DROP (?:COLUMN )?(?!CONSTRAINT|PRIMARY|FOREIGN|CHECK|INDEX|KEY|PARTITION|DEFAULT)", n)
    if g:
        t = bare(next(x for x in g.groups() if x))
        before = " ; ".join(x.n for x in u.statements if x.line < s.line)
        kept = re.search(rf"(?:SELECT .* INTO \S+ FROM|CREATE TABLE \S+ (?:AS|LIKE).*|INSERT INTO \S+.* FROM|BACKUP DATABASE|RENAME.*) ?(?:\S+\.)?{re.escape(t)}\b|BACKUP DATABASE", before)
        if not kept and not t.startswith("#") and not re.search(rf"CREATE TABLE (?:IF NOT EXISTS )?(?:\S+\.)?{re.escape(t)}\b", before):
            hit("MIG-01", 0, f"what was in {t.lower()} is gone")
    if g := re.search(r"\bADD (?:CONSTRAINT \S+ )?(?:CHECK|FOREIGN KEY|UNIQUE|PRIMARY KEY)\b|\bALTER COLUMN \S+ (?:SET NOT NULL|\S+(?: \([^)]*\))? NOT NULL)|\bMODIFY \S+ .*NOT NULL", n):
        t = bare(re.match(rf"ALTER TABLE (?:ONLY )?{NAME}", n)[1]) if re.match(rf"ALTER TABLE (?:ONLY )?{NAME}", n) else ""
        before = " ; ".join(x.n for x in u.statements if x.line < s.line)
        if t and not re.search(rf"\b(?:SELECT|UPDATE|DELETE)\b[^;]*\b{re.escape(t)}\b|CREATE TABLE (?:\S+\.)?{re.escape(t)}\b", before):
            hit("MIG-06", g.start(), f"old rows of {t.lower()} can break it")


def view(r, u, s, n, c, hit):
    tables = [t for t, _ in sources(n)]
    ruled = [t for t in tables if t in c.row_rules]
    if u.dialect == "postgres" and ruled and "SECURITY_INVOKER" not in n:
        hit("DEF-06", 0, f"the row rules of {ruled[0].lower()} are asked for the owner of the view")
    if u.dialect == "mysql" and "SQL SECURITY INVOKER" not in n and "SQL SECURITY DEFINER" in n:
        hit("DEF-06", 0, "it shows what its owner may see")
    denied = [g for g in c.grants if g["do"] == "DENY" and g["object"] in tables]
    if u.mark in ("MS", "SY") and denied:
        hit("DEF-06", 0, f"DENY on {denied[0]['object'].lower()} does not hold for this view of the same owner")


# ---------- triggers, procedures and events
def module(r, u, m, c):
    st, whole = m.statements, " ; ".join(s.n for s in m.statements)
    head = m.head.n
    h = lambda rule, s, note, names=(): r.hit("SQL-" + rule, s.line if s else m.line, m, note, names)
    dml = [(s, bare(target(s))) for s in st if s.kind in ("INSERT", "UPDATE", "DELETE", "MERGE") and target(s)]
    me = next((x for x in c.triggers if x["module"] is m), None)
    if me:
        if u.dialect in ("tsql", "sybase"):
            for s in st:
                if re.search(r"SELECT (?:TOP \S+ )?@\w+ = .*\bFROM (?:INSERTED|DELETED)\b|(?:SET|DECLARE) @\w+[^=]*= \( SELECT .*\bFROM (?:INSERTED|DELETED)\b", s.n) and "COUNT (" not in s.n and "CURSOR" not in whole:
                    h("TRG-01", s, "only one of the changed rows is seen")
        for s, t in dml:
            back = [x for x in c.triggers if x["table"] == t and x is not me and any(bare(target(y)) == me["table"] for y in x["module"].statements if y.kind in ("INSERT", "UPDATE", "DELETE"))]
            if t == me["table"] and s.kind in me["events"] and u.dialect != "sqlite" and not re.search(r"TRIGGER_NESTLEVEL|PG_TRIGGER_DEPTH|IF NOT UPDATE|RECURSIVE_TRIGGERS OFF", whole + head) or back:
                h("TRG-02", s, f"it starts {back[0]['name'].lower() if back else 'itself'} again")
        outside = next((s for s in st if s.kind in ("EXEC", "CALL", "PERFORM", "ROLLBACK", "RAISERROR", "THROW", "SIGNAL", "RAISE") or s.kind in ("INSERT", "UPDATE", "MERGE") and bare(target(s)) not in ("", me["table"])), None)
        if outside and re.fullmatch(HISTORY + r"|\w*(?:LIVE|CURRENT|TAG|BATCH)\w*", me["table"]) and not re.search(r"BEGIN TRY|\bEXCEPTION\b|HANDLER FOR|WHEN ANY", whole):
            h("TRG-03", outside, f"an error here, and {me['table'].lower()} does not get its row")
        for s, t in dml:
            if re.fullmatch(CONTROL, t):
                h("TRG-04", s, f"a row in {me['table'].lower()} changes {t.lower()}, and nobody sees it in the program")
        for s in st:
            if re.search(r"\b(?:SP_SEND_DBMAIL|XP_CMDSHELL|SP_OAMETHOD|UTL_HTTP\S*|NET\.HTTP_\w+)\b", s.n):
                h("TRG-04", s, "something outside of the database happens")
    if m.kind == "EVENT" and re.search(r"EVERY (?:\d+|'~') (?:SECOND|MINUTE|HOUR)", head) and not re.search(r"GET_LOCK|FOR UPDATE", whole):
        h("TRG-06", None, "the next run does not wait for this one")
    if m.kind == "EVENT" and not re.search(r"HANDLER FOR|INSERT INTO \S*LOG", whole):
        h("ERR-07", None, "an error goes only to the log of the server")
    # ---- recipe half old, half new
    reads = [(s, t) for s in st if s.kind == "SELECT" for t, _ in sources(s.n) if re.fullmatch(r"\w*(?:RECIPE|PARAMETER_SET|PRODUCT_PARAM)\w*", t)]
    if len({id(s) for s, _ in reads}) > 1 and not re.search(r"BEGIN TRAN|START TRANSACTION|REPEATABLE READ|SERIALIZABLE|SNAPSHOT|\bVERSION\w*\b", whole):
        h("SAF-10", reads[1][0], "between the two, somebody can store a new recipe")
    for s in st:        # a loop to a device
        if s.kind == "WHILE" and re.search(r"WHILE (?:1 = 1|TRUE)|WAITFOR", s.n) and re.search(CMD, whole):
            h("SAF-07", s, "commands wait for the database")
    if u.dialect in ("postgres",) and "SECURITY DEFINER" in " ".join(x.text.upper() for x in m.t) and "SEARCH_PATH" not in " ".join(x.text.upper() for x in m.t if x.kind != STR):
        h("DEF-02", None, "without SET search_path, the caller decides where names are looked up")
    if u.dialect == "oracle" and "AUTHID DEFINER" in head and re.search(r"EXECUTE IMMEDIATE", whole):
        h("DEF-02", None, "names in the statement are not tied to a schema")


def owner_of(m, u, c):
    return c.owners.get(bare(m.name), "")


# ---------- programs around the database
AI = r"openai|anthropic|\bllm\b|\bLLM|chat\.completions|\.messages\.create|langchain|llama|ollama|gemini|bedrock|copilot|generate_content|\.invoke\(|completion\(|semantic_kernel|autogen"
DRIVER = r"\b(?:execute(?:many|script|Query|Update|Reader|Scalar|NonQuery|_query|Sql|Raw|_sql)?|query|exec|run_query|read_sql(?:_query)?|cursor|raw|prepare)\s*\("
PLANT = r"(?i)\b(?:opc|opcua|modbus|snap7|pycomm3|plc|dnp3|bacnet|mqtt|historian|tag_?value|read_holding_registers|readTag|read_tag|write_register|write_tag|writeTag)\b"


def program(r, path, source, lang, statements, c):
    """A program that talks to a database. statements: (unit, call, how) of this file."""
    if not statements and not re.search(DRIVER, source) or lang in ("report", "etl", "tool", "settings", "text"):
        return
    lines = source.split("\n")
    sql = " ; ".join(s.n for u, _, _ in statements for s in u.statements)
    at = lambda g: source.count("\n", 0, g.start()) + 1
    h = lambda rule, line, note, names=(): r.hit("SQL-" + rule, line, None, note, names)
    talks = bool(re.search(r"(?i)\b(?:connect|cursor|execute|SqlConnection|SqlCommand|PDO|mysqli?|jdbc|DriverManager|psycopg|pyodbc|sqlite3|knex|sequelize|prisma|createConnection|Pool\()", source))
    if not talks:
        return
    first = min((u.first for u, _, _ in statements), default=1)
    ai = re.search(AI, source)
    web = re.search(r"(?i)@app\.(?:route|get|post|put|delete)|\brequest\.(?:args|form|json|query|params|body)|\breq\.(?:query|params|body)|\$_(?:GET|POST|REQUEST)|\[Http(?:Get|Post|Put)|@(?:Get|Post|Request)Mapping|HttpServletRequest|express\(|flask|django|fastapi", source)
    plant = re.search(PLANT, source)
    # ---- values that come from the plant or go there
    if plant and re.search(r"\bINSERT INTO\b", sql):
        line = next((u.first for u, _, _ in statements if any(s.kind == "INSERT" for s in u.statements)), first)
        if not re.search(r"(?i)quality|isfinite|isnan|status_?code|good\b|\bmin\b.*\bmax\b|out_of_range|range_ok|low.*<=.*high|valid", source):
            h("IFC-01", line, "any value is stored, also a bad one")
        if re.search(r"(?:except|catch)[^\n]*(?:\n\s*[#/][^\n]*)*\n?\s*(?:\{\s*)?(?:pass|continue|\}|return;?)\s*(?:\n|$)", source) and not re.search(r"(?i)buffer|queue|spool|store_and_forward|backlog|retry", source):
            g = re.search(r"(?:except|catch)[^\n]*(?:\n\s*[#/][^\n]*)*\n?\s*(?:\{\s*)?(?:pass|continue|\}|return;?)\s*(?:\n|$)", source)
            h("IFC-03", at(g), "while the database is away, values are lost")
    if re.search(r"(?i)write_register|write_coil|write_tag|writeTag|WriteBlock|set_value\(|\.write\(\s*[\"'(]?\w*(?:tag|setpoint)", source) and re.search(r"\bSELECT\b", sql) and re.search(r"while\s*\(?\s*(?:True|true|1)\b", source):
        g = re.search(r"while\s*\(?\s*(?:True|true|1)\b", source)
        if not re.search(r"(?i)timeout|watchdog|last_good|fallback|safe_state", source):
            h("SAF-07", at(g), "without the database, the controller gets no values, and nothing says so")
    if re.search(r"(?i)ApplicationIntent\s*=\s*ReadOnly|replica|standby|secondary|read_host|target_session_attrs=(?:prefer-)?standby", source) and re.search(r"(?i)setpoint|limit|command|release|decide|interlock|stock", source + sql):
        g = re.search(r"(?i)ApplicationIntent\s*=\s*ReadOnly|replica|standby|secondary|read_host", source)
        h("BAK-04", at(g), "a copy can be behind, and something is decided with it")
    writes = re.search(r"\b(?:INSERT INTO|UPDATE|DELETE FROM|MERGE)\b", sql)
    if writes and lang in ("python",) and re.search(r"psycopg2?|pyodbc|sqlite3|pymysql|cx_Oracle|oracledb|MySQLdb|mysql\.connector", source) and not re.search(r"\.commit\(|autocommit\s*=\s*True|with\s+\w*conn\w*\s*:|with\s+\w*con\b|with\s+[\w.]*connect\(|\.begin\(", source):
        line = next((u.first for u, _, _ in statements if any(s.kind in ("INSERT", "UPDATE", "DELETE", "MERGE") for s in u.statements)), first)
        h("IFC-02", line, "nothing calls commit, so the row is gone after the program ends")
    # ---- files that are taken in
    if writes and (g := re.search(r"(?i)\b(?:glob|listdir|scandir|iterdir|GetFiles|readdirSync|opendir)\b", source)) and not re.search(r"(?i)processed|archive|imported|file_hash|checksum|ON CONFLICT|unlink|\bmove\b|\brename\b|os\.remove", source + sql):
        h("IFC-04", at(g), "the same file is taken in again at the next run")
    # ---- what a person or a web page gives
    if web:
        for u, call, how in statements:
            for s in u.statements:
                w = clause(s.n, "WHERE") or ""
                if s.kind in ("SELECT", "UPDATE", "DELETE") and re.fullmatch(r"\s*(?:\w+\.)?\w*_?(?:ID|NO|NUMBER) = (?:\?|:\w+|@\w+|\$\d+|%S|% S|%\(\w+\)S|\x01)\s*(?:LIMIT .*)?", w) and not re.search(r"(?i)check_owner|authorize|has_permission|require_role|can_access|is_owner|current_user\.id|PermissionRequired|\[Authorize\(", source):
                    h("EXT-03", s.line, "whoever changes the number sees or changes the row of somebody else")
        if g := re.search(r"(?i)\*\*\s*request\.(?:json|form|get_json\(\))|(?:create|update|insert|build|save)\s*\(\s*req\.body\s*[,)]|\.fill\(\s*\$request->all\(\)|(?:create|update)\(\s*\$request->all\(\)|Object\.assign\([^,]+,\s*req\.body|for\s+\w+,\s*\w+\s+in\s+request\.(?:json|form)\.items\(\)|params\.permit!", source):
            h("EXT-04", at(g), "fields that nobody meant to be changed are changed too")
    for u, call, how in statements:
        for s in u.statements:
            n, big = s.n, [t for t, _ in sources(s.n) if re.fullmatch(HISTORY, t)]
            if s.kind == "SELECT" and big and not re.search(r"\bTOP\b|\bLIMIT\b|\bFETCH\b|ROWNUM|\b(?:COUNT|MAX|MIN|AVG|SUM) \(", n) and not re.search(rf"\b{TIMELIKE} (?:<|>|>=|<=|BETWEEN)", clause(n, "WHERE") or ""):
                h("RES-01", s.line, f"{big[0].lower()} grows, and all of it can come back")
            line = lines[min(len(lines), max(1, u.first)) - 1]
            depth = len(line) - len(line.lstrip())
            loop = next((x for x in reversed(lines[max(0, u.first - 12):u.first - 1]) if x.strip() and len(x) - len(x.lstrip()) < depth and re.match(r"\s*(?:for|foreach|while|For Each|Do While|Do Until)\b", x)), None)
            if loop and s.kind in ("SELECT", "INSERT", "UPDATE", "DELETE") and not re.search(r"while\s*\(?\s*(?:True|true|1)\b|attempt|retry|range\(\d\)", loop) and "executemany" not in source[:0] + line:
                h("RES-02", s.line, "one statement for each round of the loop")
            if loop and re.search(r"(?i)attempt|retry|tries", loop) and s.kind in ("INSERT", "UPDATE") and (s.kind == "INSERT" or re.search(r"(\w+) = \1 [+-]", n)) and not re.search(r"(?i)message_id|request_id|idempot|ON CONFLICT|NOT EXISTS|ON DUPLICATE", source):
                h("TRN-11", s.line, "the first try can have worked, although no answer came")
    if g := re.search(r"(?m)^([ \t]*)(\w+)[ \t]*=[ \t]*(?:\w+\.)*(?:connect|Connection|createConnection|getConnection)\s*\(", source):
        if lang in ("python", "java", "php", "js", "cs") and not re.search(r"\.close\(|\bwith\b.*connect|closing\(|try\s*\(|using\s*\(|\.end\(|\.release\(|\.Dispose\(|createPool|g\.db|teardown", source):
            h("RES-08", at(g), "nothing closes it, also not after an error")
    # ---- what drivers change
    if g := re.search(r"(?m)\.(?:getDouble|getInt|getFloat|getLong|GetDouble|GetInt32|GetFloat)\s*\(", source):
        if not re.search(r"wasNull|IsDBNull|DBNull", source):
            h("IFC-08", at(g), "a missing value comes as 0, or as an error")
    elif g := re.search(r"float\(\s*(?:row|r|rec|result)\w*(?:\[|\.)|set_decimal_type|(?<![\w.])float\(\s*cur\w*\.fetchone", source):
        h("IFC-08", at(g), "digits are lost, or a missing value stops the program")
    if statements and (g := re.search(r"\b(?:row|rec|reader|rs|result)\w*\s*[\[(]\s*\d+\s*[\])]", source)) and re.search(r"SELECT (?:\w+\.)?\*", sql):
        h("IFC-11", at(g), "a new column moves the others")
    # ---- files for people
    if (g := re.search(r"(?i)csv\.writer|csv\.DictWriter|to_csv\(|fputcsv|CsvWriter|Export-Csv|\.csv[\"']", source)) and re.search(r"\bSELECT\b", sql) and not re.search(r"(?i)[\"']=\+?-?@|startswith\(\s*\(|sanitize|escape_formula|neutralize", source):
        h("EXT-05", at(g), "text that begins with = + - @ runs in a spreadsheet")
    # ---- AI
    if ai:
        for g in re.finditer(DRIVER + r"\s*([\w.]+)\s*[,)]", source):
            name = g[1].split(".")[-1]
            born = re.search(rf"(?m)^[ \t]*(?:const |let |var )?{re.escape(name)}\s*=\s*([^\n]*)", source)
            if born and re.search(rf"(?i){AI}|content|response|answer|choices|completion|generate|ask_|model", born[1]) and not re.match(r"\s*[rbf]?[\"']", born[1]):
                strong = not re.search(r"(?i)read_?only|SET TRANSACTION READ ONLY|allowlist|default_transaction_read_only|mode=ro", source)
                if strong:
                    h("AIM-01", at(g), f"{name} was written by an AI")
                if not re.search(rf"(?i)(?:log\w*[\w.]*|print|return|show|confirm|approve|review)\s*\(?[^\n]*\b{re.escape(name)}\b", source[g.end():] + source[born.end():g.start()]):
                    h("AIM-04", at(g), "nobody sees which question it really answers")
        fetched = re.search(r"(?i)(\w+)\s*=\s*[^\n]*(?:fetchall|fetchone|fetchmany|read_sql)\s*\(", source)
        if fetched:
            g = re.search(rf"(?i)(?:prompt|messages|content|input)[^\n]*\b{re.escape(fetched[1])}\b", source[fetched.end():])
            if g and not re.search(r"(?i)untrusted|as data|do not follow|<data>", source):
                h("AIM-02", source.count("\n", 0, fetched.end() + g.start()) + 1, "text in a row can give orders to the AI")
        if (g := re.search(r"while\s*\(?\s*(?:True|true|1|not\s+\w+)\b[^\n]*", source)) and not re.search(r"(?i)max_(?:steps|calls|queries|turns|iterations)|limit|budget|for\s+\w+\s+in\s+range", source):
            h("AIM-05", at(g), "nothing stops it")
    if (g := re.search(r"(?is)(?:@(?:mcp|server)\.tool\(?[^\n]*\n|\"?name\"?\s*[:=]\s*[\"'](?:query|run_sql|execute_sql|run_query)[\"']|server\.tool\(\s*[\"'](?:query|run_sql|execute_sql|run_query)[\"'])", source)) and re.search(DRIVER + r"\s*(?:sql|query|statement|params\.sql|args\.sql|arguments\[[\"']\w+[\"']\])\s*[,)]", source):
        if not re.search(r"(?i)read_?only|allowlist|SET TRANSACTION READ ONLY|mode=ro|named_queries", source):
            h("IFC-13", at(g), "the AI sends any statement")
    if g := re.search(r"(?i)\b(?:BTRV(?:ID)?|btrieve|w3btrv7|wbtrv32|PISDK|AFSDK|piapi|ihapi|HistorianAPI|influxdb_client|redis)\b", source):
        if re.search(r"(?i)btr|w3btrv7|pi(?:sdk|api)|afsdk|ihapi|historianapi", g[0]):
            h("DIA-14", at(g), "reads and writes without the rights of SQL")


SHELL = (("sqlcmd", r"\bsqlcmd\b", r"\s-b\b"), ("osql", r"\bosql\b", r"\s-b\b"), ("psql", r"\bpsql\b", r"ON_ERROR_STOP"), ("sqlplus", r"\bsqlplus\b", r"WHENEVER SQLERROR EXIT|whenever sqlerror exit"))


def shell(r, path, source, lang, c):
    """Scripts that start the tools of a database."""
    if lang not in ("sh", "bat", "ps", "settings", "python"):
        return
    for n, row in enumerate(source.split("\n"), 1):
        if re.match(r"\s*(?:#|REM\b|::|rem\b)", row) or lang == "python" and not re.search(r"subprocess|os\.system|popen", row):
            continue
        h = lambda rule, note: r.hit("SQL-" + rule, n, None, note)
        for tool, word, good in SHELL:
            if re.search(word, row) and re.search(r"\s-(?:i|f|Q|q|c)\b|<|\s@\w|<<", row) and not re.search(good, row) and not (tool in ("psql", "sqlplus") and re.search(good, source)):
                h("ERR-06", f"{tool} goes on after an error, and says all is well")
        if re.search(r"\bmysql\b.*(?:--force|\s-f\b)|\bmariadb\b.*--force", row):
            h("ERR-06", "--force goes on after an error")
        if re.search(r"\b(?:sqlcmd|osql|bcp)\b.*\s-P\s*[^\s$%<]|\b(?:mysql|mysqldump|mariadb|mariadb-dump)\b.*(?:\s-p[^\s$%<]+|--password=[^\s$%<]+)|\bPGPASSWORD=[^\s$%<\"']+|\bPGPASSWORD=[\"'][^$%<\"']+[\"']|\bsqlplus\s+(?:-\w+\s+)*\w+/[^\s@$%<]+@|\bisql(?:-fb)?\b.*\s-pas\w*\s+[^\s$%<]+", row):
            v = re.search(r"-P\s*(\S+)|-p(\S+)|password=(\S+)|PGPASSWORD=[\"']?([^\s\"']+)|/([^\s@]+)@|-pas\w*\s+(\S+)", row)
            word = next((x for x in v.groups() if x), "") if v else ""
            h("DIA-04" if word.lower().startswith("masterke") else "SEC-06" if word.lower() in ("sa", "root", "password", "changeme", "postgres", "admin") else "SEC-01", "the password stands in the script")
        if re.search(r"\b(?:sqlcmd|osql)\b.*\s-U\s*sa\b|\bpsql\b.*\s-U\s*postgres\b|\bmysql\b.*\s-u\s*root\b|postgres(?:ql)?://postgres[:@]", row) and not re.search(r"restore|initdb|backup|dump", row):
            h("PRV-01", "works as administrator")
        dump = re.search(r"\b(pg_dump|mysqldump|mariadb-dump|expdp|exp|bcp|sqlite3 .*\.dump|gbak -b)\b", row)
        if dump:
            if dump[1] == "pg_dump" and "pg_dumpall" not in source or dump[1] in ("mysqldump", "mariadb-dump") and not re.search(r"--routines|-R\b", row) or dump[1] == "expdp" and not re.search(r"(?i)full=y", row):
                h("BAK-02", {"pg_dump": "without pg_dumpall --globals-only, accounts and rights are missing"}.get(dump[1], "procedures, events, accounts or schemas are missing"))
            if not re.search(r"gpg|openssl|age\b|encryption|--encrypt|kms", row):
                h("CRY-06", "the file can be read by everybody who gets it")
        if re.search(r"bcp\b.*\bin\b(?!.*CHECK_CONSTRAINTS)|sqlldr\b.*direct\s*=\s*true", row, re.I):
            h("SCH-05", "rules and triggers do not run")


def run(r, u, c, lang=None):
    for s in u.statements:
        statement(r, u, s, None, c, lang)
    for m in u.modules:
        for s in m.statements:
            statement(r, u, s, m, c, lang)
        module(r, u, m, c)


# ---------- the whole project
def project(add, c):
    """add(rule, path, line, note, scope). Checks that need more than one file."""
    everything = list(c.every())
    alltext = " ; ".join(s.n for _, s, _, _ in everything)
    hosts = " ".join(t for p, t in c.files.items() if not any(u.path == p for u in c.sql))
    # ---- order of locks
    ways = {}
    for u in c.sql:
        for m in u.modules:
            order = list(dict.fromkeys(bare(target(s)) for s in m.statements if s.kind in ("INSERT", "UPDATE", "DELETE", "MERGE") and target(s) and not target(s).startswith(("#", "@"))))
            if len(order) > 1 and (any(re.match(r"BEGIN TRAN|START TRANSACTION", s.n) for s in m.statements) or u.dialect in ("oracle", "postgres", "firebird")):
                ways[(u, m)] = order
    done = set()
    for (u, m), a in ways.items():
        for (v, k), b in ways.items():
            both = [t for t in a if t in b]
            if m is not k and len(both) > 1 and [t for t in b if t in a] != both and frozenset((id(m), id(k))) not in done:
                done.add(frozenset((id(m), id(k))))
                add("TRN-07", v.path, k.line, f"{k.name.lower()} locks {both[-1].lower()} first, and {m.name.lower()} locks {both[0].lower()} first", k)
    # ---- rights that do not do what they say
    for g in c.grants:
        if g["do"] in ("DENY", "REVOKE"):
            for w in g["who"]:
                roles = [x for a, x in c.members if a == w]
                other = next((x for x in c.grants if x["do"] == "GRANT" and x is not g and (w in x["who"] and x["full"] != g["full"] and (x["full"].startswith("*") or x["full"].split(".")[0] == g["full"].split(".")[0] and x["full"].endswith("*") or not x["object"] and False) or set(x["who"]) & ({"PUBLIC"} | set(roles)) and x["object"] == g["object"])), None)
                strong = next((x for x in roles if re.search(r"SYSADMIN|DB_OWNER|DBA|SUPERUSER|OWNER", x)), None)
                if (other and not (g["do"] == "DENY" and not strong) or strong) and not (g["do"] == "REVOKE" and "PUBLIC" in g["who"]):
                    add("PRV-09", g["unit"].path, g["line"], f"{w.lower()} still gets it over {(strong or (other['who'][0] if other else '')).lower()}", g["module"])
    # ---- row rules for the owner
    for t in c.row_rules - c.forced:
        u = next((u for u, s, _, _ in everything if "ENABLE ROW LEVEL SECURITY" in s.n and bare(s.n.split()[2]) == t), None)
        if u:
            s = next(s for s in u.statements if "ENABLE ROW LEVEL SECURITY" in s.n and bare(s.n.split()[2]) == t)
            add("PRV-11", u.path, s.line, f"the owner of {t.lower()} goes past the rule: FORCE ROW LEVEL SECURITY is missing", None)
    # ---- code with the rights of an administrator
    from checks_build import STRONG, definer
    for u in c.sql:
        for m in u.modules:
            yes, who = definer(m, u)
            owner = who if who and who not in ("OWNER", "SELF") else owner_of(m, u, c)
            if yes and u.dialect not in ("snowflake", "hana", "teradata", "db2") and (not owner or re.search(STRONG, owner.upper())):
                add("DEF-01", u.path, m.line, f"owner {owner.lower()}" if owner else "nobody says here who owns it", m)
    # ---- tables that only grow
    clean = r"\b(?:DELETE(?: TOP \( \S+ \))? FROM|TRUNCATE TABLE|SWITCH|DROP PARTITION|ADD_RETENTION_POLICY|PARTITION BY)\b"
    for t in c.tables.values():
        if re.fullmatch(HISTORY, t.name) and not re.search(r"AUDIT|JOURNAL", t.name) and not t.temp and t.unit in c.sql:
            if not re.search(rf"(?:DELETE(?: TOP \( \S+ \))?(?: FROM)?|TRUNCATE TABLE|ALTER TABLE|MERGE INTO) (?:\w+\.)*{re.escape(t.name)}\b", alltext) and "PARTITION BY" not in t.options and "ADD_RETENTION_POLICY" not in alltext:
                add("RES-05", t.unit.path, t.line, f"nothing here takes old rows out of {t.name.lower()}", None)
    # ---- scaled twice
    for name, (u, s) in c.views.items():
        for g in re.finditer(r"\b(?:\w+\.)?(\w+) (?:\*|/) [\d.]+(?: [+-] [\d.]+)? AS (\w+)", s.n):
            for v, x, m, lang in everything:
                if x is not s and name in [t for t, _ in sources(x.n)] and re.search(rf"\b(?:\w+\.)?{g[2]} (?:\*|/) [\d.]+", x.n):
                    add("SAF-11", v.path, x.line, f"{name.lower()} has scaled {g[2].lower()} already", m)
    # ---- the same query again
    seen = {}
    for u, s, m, lang in everything:
        if s.kind in ("SELECT", "WITH") and len(s.t) > 14:
            seen.setdefault(re.sub(r"@\w+|:\w+|\?|\$\d+", "?", re.sub(r"\s+", " ", s.n)), []).append((u, s, m))
    for same in seen.values():
        places = {(u.path, s.line) for u, s, _ in same}
        if len(places) > 2:
            u, s, m = same[1]
            add("QLT-05", u.path, s.line, f"{len(places)} copies", m)
    # ---- old code in comments, comments that say something else
    for u in c.sql:
        run_, last = [], -9
        for n, x in u.comments + [(10 ** 9, "")]:
            if n <= last + 1 and extract.LOOKS.match(x) or run_ and n <= last + 1 and re.search(r"(?i)\b(?:from|where|set|values|and|join|end|begin)\b", x):
                run_.append(n)
            else:
                if len(run_) > 2:
                    add("QLT-04", u.path, run_[0], f"{len(run_)} lines of old code in a comment", None)
                run_ = [n] if extract.LOOKS.match(x) else []
            last = n
        for n, x in u.comments:
            g = re.search(r"(?i)(?<![\w.-])(\d+)\s*(days?|hours?|minutes?|seconds?|months?|years?|rows|percent|%)", x)
            row = [t for t in u.tokens if t.line in (n, n + 1) and t.kind == "num"]
            unit = next((t for t in u.tokens if t.line in (n, n + 1) and g and t.up.rstrip("S") == g[2].upper().rstrip("S")), None)
            if g and row and unit and not any(t.text == g[1] for t in row):
                add("QLT-07", u.path, n, f"the comment says {g[1]} {g[2]}, and the code does not", None)
    # ---- changes
    for u in c.sql:
        if is_change(u, c):
            steps = [s for s in u.statements if s.kind in ("ALTER", "CREATE", "DROP", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "RENAME", "MERGE") or s.kind in ("EXEC", "EXECUTE") and "SP_RENAME" in s.n]
            new = u.created
            steps = [s for s in steps if not any(bare(x) in new for x in re.findall(rf"\b(?:TABLE(?: IF (?:NOT )?EXISTS)?|ON|INTO|UPDATE|FROM) {NAME}", s.n)) or re.search(r"(?i)migrat|change|upgrade|patch|(?:^|/)V\d", u.path)]
            if len(steps) > 1 and not any(re.match(r"BEGIN(?: TRAN| TRANSACTION| WORK|$)|START TRANSACTION", s.n) for s in u.statements) and not all(re.search(r"\bIF (?:NOT )?EXISTS\b|\bIF\b", s.n) for s in steps) and not any(s.kind == "IF" for s in u.statements):
                add("MIG-02", u.path, steps[1].line, "when this step fails, the first ones are done already", None)
            if steps and not any(re.search(r"(?i)\b(?:why|reason|ticket|cr|jira|author|approved|reviewed|purpose)\b|#\d+|[A-Z]{2,}-\d+", x) for n, x in u.comments if n < 15):
                add("MIG-07", u.path, steps[0].line, "who asked for it, and why?", None)
    # ---- backups
    backup = next(((u.path, s.line) for u, s, _, _ in everything if s.kind == "BACKUP"), None) or next(((p, t[:g.start()].count("\n") + 1) for p, t in c.files.items() if (g := re.search(r"\b(?:pg_dump|mysqldump|mariadb-dump|expdp|gbak -b|pg_basebackup)\b", t)) and not p.endswith((".md",))), None)
    if c.whole and backup and not re.search(r"\bRESTORE DATABASE\b", alltext) and not re.search(r"(?i)restore_?test|pg_restore|impdp|gbak -c|mysql\b.*<.*\.sql", hosts) and not (c.facts.get("answers") or {}).get("restore_test"):
        add("BAK-01", backup[0], backup[1], "a backup is made, and nothing here restores one", None)
    names = [x.upper() for _, s, _, _ in everything if s.kind == "BACKUP" for x in [(re.match(r"BACKUP DATABASE (\S+)", s.n) or [0, ""])[1]]]
    if any(names) and not any(x.strip("[]") in ("MSDB", "MASTER") for x in names):
        u, s = next((u, s) for u, s, _, _ in everything if s.kind == "BACKUP" and s.n.startswith("BACKUP DATABASE"))
        add("BAK-02", u.path, s.line, "jobs, logins and links live in msdb and master", None)
    # ---- one database, several levels
    # ---- tests
    if c.whole and any(t.checks for t in c.tables.values()) | bool(c.triggers) and not any(re.search(r"(?i)(?:^|/)(?:tests?|t|spec)/|test_|_test\.|\.spec\.|tsqlt|pgtap", p) for p in c.files):
        t = next((t for t in c.tables.values() if t.checks), None)
        if t:
            add("QLT-08", t.unit.path, t.checks[0][1], "no test here tries what this rule must refuse", None)
    # ---- renamed, and still asked for: a program uses the old name
    # ---- database files
    for rel, kind, raw in c.databases:
        embedded = kind in ("Access", "SQLite", "SQL Server Compact", "Firebird", "InterBase", "dBase or FoxPro", "DuckDB")
        if rel.lower().endswith((".dll", ".c")):
            v = re.search(rb"SQLITE_VERSION\s+\"([\d.]+)\"|(3\.\d{1,2}\.\d{1,2})\x00", raw)
            add("OLD-10", rel, 0, f"{kind} {(v[1] or v[2]).decode() if v else 'of unknown version'} is a part of this product", None)
            continue
        if embedded and not (kind == "SQLite" and not raw.startswith(b"SQLite format 3")):
            add("DIA-01", rel, 0, f"{kind} file: whoever can copy it has all of it", None)
        if kind == "Access" and re.search(rb"_\x00?V\x00?B\x00?A\x00?_\x00?P\x00?R\x00?O\x00?J\x00?E\x00?C\x00?T|A\x00?u\x00?t\x00?o\x00?E\x00?x\x00?e\x00?c|_VBA_PROJECT|AutoExec", raw):
            add("DIA-02", rel, 0, "the file holds macros or code", None)
    for rel in c.files:
        if rel.lower().endswith((".mcr", ".fxp")):
            add("DIA-02", rel, 0, "a macro of the database", None)
