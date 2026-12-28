"""Checks that one statement settles: rights, code with other rights, ways out, secrets, settings, old features and what is special to one database.

A row is: check | databases | pattern | unless | note. The pattern reads the normalized statement: words in capitals, text as '~'."""
import re

from project import AUDIT, CONTROL, HISTORY, MEASURED, bare
from sqlmodel import NUM, STR, VAR, WORD, Statement

GRANT = r"^GRANT (?!.* ON TABLESPACE)"
ROWS = r"""
PRV-01 | all | ^ALTER SERVER ROLE (?:SYSADMIN|SECURITYADMIN|\[?SERVERADMIN\]?) ADD MEMBER|^ALTER ROLE DB_OWNER ADD MEMBER | | an administrator role
PRV-01 | all | ^GRANT (?:DBA|SYSADM|DBADM|SYSDBA|IMP_FULL_DATABASE|ACCOUNTADMIN|SYSADMIN|RDB\$ADMIN|SA_ROLE|RDS_SUPERUSER)\b.* TO |^GRANT ALL (?:PRIVILEGES )?ON \* ?\. ?\* TO | | everything on the whole server
PRV-01 | PG | ^(?:CREATE|ALTER) (?:ROLE|USER) .*(?<!NO)\bSUPERUSER\b | | a superuser
PRV-02 | all | ^GRANT .* TO (?:.*, )?(?:PUBLIC|GUEST|ANONYMOUS|EVERYONE|ALL USERS|\[PUBLIC\])\b | ^GRANT (?:CREATE|EXECUTE ON FUNCTION|USAGE) | everybody with an account gets it
PRV-03 | all | ^GRANT .*\b(?:CONTROL|IMPERSONATE|ALTER ANY|CREATE ANY|GRANT ANY|EXECUTE ANY|BECOME USER|TAKE OWNERSHIP|SUPER|SYSTEM_USER|ROLE_ADMIN|SET_USER_ID|CREATE USER|ALTER USER|SECURITYADMIN|MANAGE GRANTS|SETSESSIONUSER|CREATE_NOT_FENCED\w*|SELECT ANY DICTIONARY|PG_EXECUTE_SERVER_PROGRAM|PG_WRITE_SERVER_FILES|PG_READ_SERVER_FILES|USER ADMIN|ROLE ADMIN)\b.* TO | | a step to more rights
PRV-03 | PG | ^(?:CREATE|ALTER) (?:ROLE|USER) .*(?<!NO)\bCREATEROLE\b | | may create accounts and give rights
PRV-03 | all | ^ALTER SERVER ROLE (?:SECURITYADMIN|DBCREATOR|PROCESSADMIN) ADD | | a step to more rights
PRV-04 | all | ^GRANT .*WITH (?:GRANT|ADMIN|HIERARCHY) OPTION | | whoever has it can give it to others
PRV-05 | all | ^GRANT ALL\b.* ON (?!\* ?\. ?\*)|^GRANT .* ON (?:SCHEMA ?:: ?|DATABASE ?:: ?|ALL (?:TABLES|FUNCTIONS|PROCEDURES|SEQUENCES) IN|\w+ ?\. ?\* )|^GRANT (?:SELECT|INSERT|UPDATE|DELETE) ANY TABLE|^ALTER ROLE DB_DATA(?:WRITER|READER) ADD | ^GRANT (?:USAGE|CREATE) ON SCHEMA | more than the objects that are needed
PRV-07 | all | ^CREATE (?:LOGIN|USER|ROLE) "?\[?(?:SHIFT\w*|TEAM\w*|SHARED\w*|OPERATORS?|ENGINEERS?|EVERYBODY|EVERYONE|COMMON\w*|ALLUSERS|STATION\d*|CONTROLROOM|MAINTENANCE|TECHNICIANS?|GROUP\w*)\]?"?\b | NOLOGIN|CREATE ROLE \S+$|CREATE ROLE \S+ AUTHORIZATION | one account for several people
PRV-08 | MS PG OR | ^ALTER DEFAULT PRIVILEGES\b.*\bGRANT\b|^ALTER AUTHORIZATION ON SCHEMA | | also for objects that do not exist yet
PRV-10 | all | ^GRANT (?:CREATE|ALL)(?: ON SCHEMA)? .* TO (?:PUBLIC|\[PUBLIC\])\b|^GRANT CREATE TABLE TO|^ALTER ROLE DB_DDLADMIN ADD | | may place objects where others look first
PRV-11 | PG | ^(?:CREATE|ALTER) (?:ROLE|USER) .*(?<!NO)\bBYPASSRLS\b | | goes past every row rule
PRV-11 | MS | SECURITY POLICY .*STATE = OFF | | the row rule exists and is off
DEF-05 | MS | SET TRUSTWORTHY ON|SET DB_CHAINING ON | |
OUT-01 | all | \b(?:XP_CMDSHELL|SYS_EXEC|SYS_EVAL|XP_REGWRITE|XP_REGREAD)\b|\b(?:FROM|TO) PROGRAM '~'|\bJOB_TYPE => '~' , JOB_ACTION => '~'.*EXECUTABLE|^HOST \w|\bSYSTEM \$\$ | ^GRANT|^DENY|^REVOKE | a program of the operating system
OUT-03 | all | ^CREATE ASSEMBLY\b|^CREATE (?:OR REPLACE )?LIBRARY\b|\bLOAD_EXTENSION \(|\bSONAME '~'|\bEXTERNAL NAME\b|\bLANGUAGE '?(?:C|JAVA|PLPYTHON3?U|PLPERLU|PLR|PLSHU?)\b|SP_EXECUTE_EXTERNAL_SCRIPT|\bUSING JAR '~' | ^GRANT | own code in the server
DIA-06 | FB IX DB HA SY | ^DECLARE EXTERNAL FUNCTION\b|\bEXTERNAL NAME\b|\bLANGUAGE (?:C|JAVA|COBOL)\b|\bINSTALL JAVA\b|\bENGINE UDR\b | | own code in the server
OUT-04 | all | \b(?:UTL_HTTP\.\w+|HTTPURITYPE|SP_OACREATE|SP_INVOKE_EXTERNAL_REST_ENDPOINT|NET\.HTTP_\w+|HTTP_GET|HTTP_POST|UTL_TCP\.\w+|DBMS_LDAP\.\w+|SYSTEM\.HTTP\w*|URL \( ?'~') | ^GRANT|^REVOKE|SP_CONFIGURE | calls an address outside
OUT-07 | MS OR | \b(?:SP_SEND_DBMAIL|UTL_SMTP\.\w+|UTL_MAIL\.\w+|APEX_MAIL\.\w+)\b | ^GRANT | sends data out by mail
CRY-05 | all | \bALGORITHM = (?:DES|TRIPLE_DES\w*|DESX|RC2|RC4\w*)\b|\bDBMS_OBFUSCATION_TOOLKIT\b|\bDES_ENCRYPT \(|\bENCRYPT_(?:DES|3DES|RC4)\b|\bCHAIN_ECB\b|\bENCODE \( .* , PASSWORD\b | | old or weak function
CRY-06 | MS | ^BACKUP (?:DATABASE|LOG)\b | ENCRYPTION \(|TO URL | the backup can be read by everybody who gets the file
TYP-05 | MS SY | SET ANSI_WARNINGS OFF | | cut without a message
TYP-08 | all | ^SET (?:DATEFORMAT|LANGUAGE)\b|SET NLS_(?:DATE_FORMAT|DATE_LANGUAGE|TERRITORY)|\bTO_DATE \( [^,()]+ \) | | the session decides how a date is read
LOG-12 | all | \bWHERE\b.*\b(?:RAND|RANDOM|NEWID|DBMS_RANDOM\.VALUE) \(? ?(?!.*TABLESAMPLE) | ORDER BY (?:RAND|NEWID|RANDOM) | another value for each row or each run
LOG-11 | OR | \bCONNECT BY (?!NOCYCLE)(?!LEVEL|ROWNUM) | | a loop in the data never ends or stops with an error
TIM-05 | all | \bDATEDIFF \( (?:YEAR|YY|YYYY|QUARTER|QQ|MONTH|MM|WEEK|WK|DAY|DD|HOUR|HH|MINUTE|MI)\b|\bMONTHS_BETWEEN \(|\bYEAR \( [^()]+ \) - YEAR \(|\bDATEDIFF \( '~' | | counts borders of the calendar
TRN-05 | MS MY DB SY | \bNOLOCK\b|\bREADUNCOMMITTED\b|\bREAD UNCOMMITTED\b|\bWITH UR\b | | can show rows that never came to be
ERR-03 | all | \bINSERT (?:LOW_PRIORITY |DELAYED )?IGNORE\b|\bINSERT OR (?:IGNORE|REPLACE)\b|\bUPDATE (?:OR )?IGNORE\b|SET ARITHABORT OFF|\bIGNORE_DUP_KEY = ON\b|\bON CONFLICT DO NOTHING\b(?!.*MESSAGE) | | an error becomes silence
ERR-06 | OR | ^WHENEVER SQLERROR CONTINUE | | the script goes on after an error
SCH-04 | all | \bWITH NOCHECK\b|\bNOT VALID\b|\bNOCHECK CONSTRAINT\b|\bDISABLE (?:NOVALIDATE )?CONSTRAINT\b|\bENABLE NOVALIDATE\b|\bNOT ENFORCED\b | | the rule stands there, and the engine does not hold to it
SCH-05 | all | \bSESSION_REPLICATION_ROLE\b|\bFOREIGN_KEY_CHECKS = 0|\bUNIQUE_CHECKS = 0|^BULK INSERT (?!.*CHECK_CONSTRAINTS)|\bPRAGMA FOREIGN_KEYS = (?:OFF|0|FALSE)|\bPRAGMA IGNORE_CHECK_CONSTRAINTS = (?:ON|1) | | rules and triggers do not run
SCH-07 | all | \bON DELETE CASCADE\b | ^ALTER SYSTEM | deletes in other tables too
SCH-09 | all | \bMAX \( \w+ \) \+ 1\b|\bIDENTITY_INSERT \S+ ON\b|\bRESTART (?:WITH|IDENTITY)\b|\bDBCC CHECKIDENT\b|\bSETVAL \(|^ALTER TABLE \S+ AUTO_INCREMENT = |^SET GENERATOR\b | | a number can come twice
TRG-05 | MS MY | \bSP_ADD_JOB\b.*@OWNER_LOGIN_NAME = N?'~'|^CREATE DEFINER = \S+ ?(?:@ ?\S+)? EVENT | | look whose rights the job has
BAK-05 | all | \bFORCE_FAILOVER_ALLOW_DATA_LOSS\b|\bAVAILABILITY_MODE = ASYNCHRONOUS_COMMIT\b|\bSYNCHRONOUS_COMMIT (?:=|TO) (?:OFF|LOCAL|'~')|\bFAILOVER TO \S+ IMMEDIATE\b|\bPG_PROMOTE \( | | the last changes can be missing after the switch
BAK-03 | MS | \bPAGE_VERIFY (?:NONE|TORN_PAGE_DETECTION)\b|^BACKUP (?:DATABASE|LOG)\b(?!.*\bCHECKSUM\b)(?=.*NO_CHECKSUM) | | broken pages are not noticed
CFG-05 | all | \bSET (?:ANSI_NULLS|QUOTED_IDENTIFIER|CONCAT_NULL_YIELDS_NULL|ANSI_PADDING|ANSI_NULL_DFLT_ON) .*\bOFF\b|\bSTANDARD_CONFORMING_STRINGS (?:=|TO) OFF|\bNLS_(?:SORT|COMP|NUMERIC_CHARACTERS) = | | the same text means something else in another session
CFG-04 | all | \bCHECK_POLICY = OFF\b|\bFAILED_LOGIN_ATTEMPTS UNLIMITED\b|\bMAX_CONNECT_ERRORS = \d{4,} | | passwords can be tried without end
OLD-02 | MS OR SY | ^(?:SELECT|INSERT|WITH|DECLARE|CREATE)\b.* (?:\*=|=\*) |^SELECT.*\( \+ \).*\bJOIN\b|^SELECT.*\bJOIN\b.*\( \+ \) | | old outer join
OLD-08 | all | '0000-00-00|\bTOP \(? ?100 \)? PERCENT\b|^CREATE (?:OR REPLACE )?VIEW .*\bORDER BY [\w. ,]+$|\bGROUP BY [\w. ,]+ (?:DESC|ASC)\b | | was never promised
OLD-09 | MS OR | \bDBCC TRACEON\b|\bQUERYTRACEON\b|"?_FIX_CONTROL"?|\bUSE HINT \( ?'~'|"_\w+" = |\bOPTIMIZER_FEATURES_ENABLE\b | | made for a fault of one version
RES-06 | PG OR MY MS | \b(?:REGEXP_LIKE|REGEXP_REPLACE|REGEXP_SUBSTR|REGEXP_INSTR|REGEXP_MATCHES|REGEXP_COUNT) \( [^,]+ , (?:@\w+|:\w+|P_\w+|IN_\w+|V_\w+)|(?:\bRLIKE|\bREGEXP|\bSIMILAR TO| ~\*?) (?:@\w+|:\w+|P_\w+|IN_\w+|V_\w+) | | the pattern comes from outside
RES-10 | all | (?<!\w)(@\w+|:\w+|P_\w+) IS NULL OR [\w.]+ (?:=|>|<|>=|<=|LIKE) \1(?!\w)|\bWITH \( ?INDEX\b|\bFORCE ORDER\b|\bOPTIMIZE FOR\b|\bFORCE INDEX\b | OPTION \( RECOMPILE | one plan for very different values, or a plan nailed down
MIG-03 | all | ^CREATE (?:UNIQUE )?(?:NONCLUSTERED |CLUSTERED )?INDEX (?!CONCURRENTLY)(?!.*ONLINE)(?!.*ALGORITHM)|^ALTER TABLE .*\b(?:ALTER COLUMN \S+ (?:SET DATA )?TYPE|MODIFY(?: COLUMN)? \S+ \w+)(?!.*ALGORITHM = INPLACE)(?!.*ONLINE) | | writing waits until it is done
MIG-05 | all | \bRENAME (?:COLUMN|TO)\b|\bSP_RENAME\b|\bCHANGE COLUMN\b | | the old program looks for the old name
AIM-06 | PG MS OR MY | \bVECTOR_DISTANCE \((?!.*MODEL)|<(?:->|=>|#>)(?!.*MODEL) | \bMODEL\b | vectors of two models have no common meaning
DIA-07 | DB IX OR | \bIDENTIFIED EXTERNALLY\b|\bOPS\$|^GRANT (?:DBADM|SECADM|DBA|CONNECT|DATAACCESS)\b.* TO GROUP\b|\bREMOTE_OS_AUTHENT = TRUE | | who is somebody in the operating system is somebody here
DIA-08 | DB IX | \bNONRECOVERABLE\b|\bNOT LOGGED INITIALLY\b|\bSET INTEGRITY FOR \S+ OFF\b|^CREATE RAW TABLE\b|^LOAD (?:FROM|CLIENT)\b | | the table can be closed until somebody finishes it
DIA-09 | SY FB IX DB | ^SET CHAINED\b|^SET SQL DIALECT 1\b|\bSP_PROCXMODE\b|^SET AUTOCOMMIT\b|^SET AUTODDL\b | | begins and ends transactions in another way
DIA-11 | SF HA TD DB CL | \bEXECUTE AS OWNER\b|\bSQL SECURITY DEFINER\b|\bSQL SECURITY OWNER\b|\bDYNAMICRULES BIND\b | | with the rights of its owner
DIA-12 | SF CL | ^CREATE (?:OR REPLACE )?(?:TEMPORARY )?STAGE\b(?!.*STORAGE_INTEGRATION)(?=.*URL =)|\bADD ACCOUNTS? = \*|^GRANT .* TO (?:SHARE|DATASHARE) | | open to more than needed
DIA-13 | SF CL | ^CREATE (?:OR REPLACE )?WAREHOUSE\b(?!.*RESOURCE_MONITOR)(?!.*STATEMENT_TIMEOUT) | | no limit on cost or time
DIA-17 | TS HI | \b(?:ADD_RETENTION_POLICY|ADD_COMPRESSION_POLICY|ADD_CONTINUOUS_AGGREGATE_POLICY|ADD_COLUMNSTORE_POLICY) \(|\bRETENTION POLICY\b|\bTTL\b | | late values can be lost or left out
DIA-18 | CL TS | \bCONSISTENCY (?:ONE|ANY|LOCAL_ONE)\b|\bAS OF SYSTEM TIME\b|\bREAD_CONSISTENCY\b.*EVENTUAL|\bSTALENESS\b | | can be older than it looks
IFC-06 | OR MS PG DB | \bSP_XML_PREPAREDOCUMENT\b|\bXMLTYPE \( (?:P_\w+|:\w+|IN_\w+|V_\w+)|\bXMLPARSE \( (?:DOCUMENT|CONTENT) (?:P_\w+|:\w+|@\w+|IN_\w+)|\bDBMS_XMLPARSER\b|\bEXTRACTVALUE \( XMLTYPE | | text from outside becomes XML
IFC-07 | all | \bORDS\.(?:ENABLE_SCHEMA|ENABLE_OBJECT|DEFINE_MODULE|DEFINE_HANDLER)\b|\bDBMS_XDB\.SETHTTPPORT\b|^GRANT .* TO (?:ANON|WEB_ANON|ANONYMOUS|POSTGREST\w*)\b|\bCREATE ENDPOINT\b | | reachable over the web
IFC-10 | all | ^CREATE (?:PUBLICATION|SUBSCRIPTION)\b|\bSP_ADDARTICLE\b|\bSP_ADDMERGEARTICLE\b|\bSP_CDC_ENABLE_TABLE\b|\bCHANGE (?:MASTER|REPLICATION SOURCE) TO\b|\bDBMS_REPCAT\b | | nobody compares both sides
OLD-04 | all | ^SET ROWCOUNT [1-9]|\bSP_ADDEXTENDEDPROC\b|^CREATE (?:RULE|DEFAULT) \S+ AS\b|\bSP_BINDRULE\b|\bWITH OIDS\b|\bQUERY_CACHE\w*|\bSQL_CACHE\b|^GRANT .*\bIDENTIFIED BY\b|\bSP_ADDLOGIN\b|\bSP_ADDUSER\b|\bREADTEXT\b|\bWRITETEXT\b|\bUPDATETEXT\b|\bSP_DBOPTION\b|\bDUMP (?:DATABASE|TRANSACTION) \S+ WITH (?:NO_LOG|TRUNCATE_ONLY)|\bFASTFIRSTROW\b|\bCOMPUTE BY\b|\bDBMS_JOB\.|\bCONNECT INTERNAL\b|\bANALYZE TABLE \S+ (?:COMPUTE|ESTIMATE)|\bTYPE = MYISAM|\bUTL_FILE_DIR\b | ^BACKUP | gone or announced to go
OLD-06 | MS SY | \bSP_ADDREMOTELOGIN\b|\bPASSWORD = 0X01\w* HASHED\b|\bSP_ADDSERVER\b.*'~' , (?!LOCAL) | | from an old server
OLD-03 | MS OR PG SY | \b(?:NTEXT|IMAGE|LONG RAW|ABSTIME|RELTIME|TINTERVAL)\b(?! \()|\b(?:[A-Z]\w*) LONG(?: ,| \)|$| NOT) | ^(?:SELECT|INSERT|UPDATE|DELETE) | has no future
AUD-02 | all | ^GRANT .*\b(?:UPDATE|DELETE|ALL|TRUNCATE)\b.* ON (?:TABLE )?(?:\w+\.)*%AUDIT% (?:\(.*\) )?TO | | who is recorded can change the record
SAF-02 | all | ^GRANT .*\b(?:INSERT|UPDATE|DELETE|ALL)\b.* ON (?:TABLE )?(?:\w+\.)*%CONTROL% (?:\(.*\) )?TO (?!\w*(?:GATEWAY|CONTROLLER|WRITER_SVC)) | | who can write here can command the plant
EXT-07 | all | ^GRANT .*\b(?:INSERT|UPDATE|ALL)\b.* ON (?:TABLE )?(?:\w+\.)*\w*(?:REPORT_DEF\w*|TEMPLATES?|NAMED_QUER\w*|QUERY_TEXT\w*|STATEMENTS?|SQL_TEXT\w*)\b | | can change a statement that others run
AIM-03 | all | ^GRANT .* TO (?:.*, )?\w*(?:LLM|AI_|_AI|AGENT|COPILOT|ASSISTANT|CHATBOT|MCP|RAG)\w* | ^GRANT (?:SELECT|EXECUTE) ON (?:\w+\.)*(?:\w*_V|V_\w+|\w*VIEW\w*|AI_\w+)\b | the AI sees more than the person who asks
"""
ROWS = [[x.strip() for x in re.split(r"(?<=\s)\|(?=\s|$)", row)] for row in ROWS.replace("%AUDIT%", AUDIT).replace("%CONTROL%", CONTROL).strip().splitlines()]
ROWS = [("SQL-" + a, set(b.split()), re.compile(p), re.compile(u) if u else None, note) for a, b, p, u, note in ((r + ["", ""])[:5] for r in ROWS)]

DEFAULTS = {"", "sa", "admin", "administrator", "password", "passw0rd", "changeme", "change_me", "root", "oracle", "tiger", "manager", "masterkey", "masterke", "postgres", "123456", "12345678", "change_on_install", "sql", "dba", "system", "test", "guest", "user", "secret", "welcome1", "mysql", "sybase", "public", "scott"}
PLACE = re.compile(r"^(?:\$[({].*|%\w+%|<.*>|\*+|x{3,}|\?|:\w+|@\w+|\{\{?.*|&\w+|\.{3}|\x01.*|your[_-].*|\[.*\])$|\x01", re.I)
SECRET_WORDS = r"(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|PASSPHRASE)"


def secret(value):
    """default, real, or None for a placeholder"""
    v = (value or "").strip()
    return None if v and PLACE.search(v) else "default" if v.lower() in DEFAULTS else "real"


def statement(r, u, s, m, c):
    n = s.n if len(s.n) < 20_000 else s.n[:20_000]
    for rule, marks, pattern, unless, note in ROWS:
        if "all" not in marks and u.mark not in marks and u.mark != "all":
            continue
        g = pattern.search(n)
        if g and not (unless and unless.search(n)):
            if rule == "SQL-MIG-03" and (t := re.search(r"\bON (?:ONLY )?([^\s(]+)", n)) and s.kind == "CREATE" and (bare(t[1]) not in c.tables or bare(t[1]) in u.created) and not re.search(r"(?i)migrat|change|upgrade|patch|(?:^|/)V\d", u.path):
                continue
            r.hit(rule, s.line_at(g.start()) if s.kind not in ("GRANT",) else s.line, m, note)
    x = s.texts()
    special(r, u, s, m, c, n, x)


def special(r, u, s, m, c, n, x):
    ms = u.mark in ("MS", "SY", "all")
    up = [t.upper() for t in x]
    # ---- rights that stand in a text
    if re.search(r"SP_ADD(?:SRV)?ROLEMEMBER", n) and re.search(r"\b(?:SYSADMIN|SECURITYADMIN|DB_OWNER|SA_ROLE)\b", " ".join(up)):
        r.hit("SQL-PRV-01", s.line, m, "an administrator role")
    if s.kind == "GRANT" and ("%" in x and u.dialect == "mysql" or "" in x and u.dialect == "mysql" and "@" in n):
        r.hit("SQL-PRV-02", s.line, m, "from every computer")
    if s.kind in ("GRANT", "CREATE") and re.search(r"SP_GRANTDBACCESS|GRANT CONNECT TO GUEST", n):
        r.hit("SQL-CFG-03", s.line, m, "the guest account of the installation")
    # ---- secrets in a statement
    where = r"(?:IDENTIFIED (?:WITH '?~?\w*'? )?BY|PASSWORD ?=?|BY PASSWORD ?=|@RMTPASSWORD =|@PASSWORD =|SECRET ?=|AWS_SECRET_KEY =|CREDENTIALS =|@PASSWD =|PASSWORD \w+ ?=>|P_PASSWORD =>)"
    if s.kind not in ("SELECT", "PRINT", "INSERT", "UPDATE") or "OPENROWSET" in n or "OPENDATASOURCE" in n:
        for g in re.finditer(where + r" N?('~'|\w+)", n):
            k = s.token_at(g.start(1))
            t = s.t[k]
            if t.kind == STR or "IDENTIFIED" in g[0] and t.kind == WORD and t.up not in ("VALUES", "EXTERNALLY", "PASSWORD", "RANDOM", "GLOBALLY") and u.dialect == "oracle":
                what = secret(t.text)
                fb = u.dialect in ("firebird", "sybase") and t.text.lower() in ("masterkey", "masterke", "sql", "")
                rule = None if not what else "SQL-DIA-04" if fb else "SQL-SEC-06" if what == "default" else "SQL-OUT-05" if re.search(r"DATABASE LINK|LINKEDSRVLOGIN|USER MAPPING", n) else "SQL-SEC-01"
                if rule and not re.search(r"HASHED|0X", n):
                    r.hit(rule, t.line, m, "in a statement of the script")
        if g := re.search(r"CONNECTION = '~'", n):
            k = s.token_at(g.end() - 1)
            if re.search(r"//[^:/@]+:[^@]+@", s.t[k].text):
                r.hit("SQL-OUT-05", s.t[k].line, m, "account and password of the other server")
        if re.search(r"SP_ADDLINKEDSRVLOGIN|SP_ADDLOGIN", n):
            vals = [t for t in s.t if t.kind == STR]
            if vals and "=" not in n and len(vals) > (3 if "LINKED" in n else 1) and secret(vals[-1 if "LINKED" in n else 1].text):
                r.hit("SQL-OUT-05" if "LINKED" in n else "SQL-SEC-01", s.line, m, "password in the statement")
    if re.search(r"OPENROWSET|OPENDATASOURCE", n) and any(re.search(r"(?i)(?:pwd|password)\s*=\s*[^;'\x01]+|';'", t) for t in x):
        r.hit("SQL-SEC-01", s.line, m, "in the connection text")
    if g := re.search(rf"\b(?:PRINT|RAISERROR \(|RAISE (?:NOTICE|WARNING|INFO|LOG|EXCEPTION)|DBMS_OUTPUT\.PUT_LINE \(|SIGNAL|INSERT INTO \S*(?:LOG|TRACE|HISTORY|AUDIT)\S*).*(?:@|\b(?:P_|V_|IN_)?)(?:NEW)?{SECRET_WORDS}\b", n):
        r.hit("SQL-SEC-04", s.line, m, "a secret goes into a message or log")
    if g := re.search(r"\bHASHBYTES \( '~'|\b(?:MD5|SHA1|SHA|SHA2|PASSWORD|OLD_PASSWORD|DIGEST|ORA_HASH|STANDARD_HASH) \(", n):
        algo = next((t for t in up if re.fullmatch(r"MD2|MD4|MD5|SHA1?|SHA2?_?\d{3}|SHA-?\d+", t)), "")
        if re.search(rf"{SECRET_WORDS}|\bPASS\b", n[max(0, g.start() - 60):g.end() + 80].replace("PASSWORD (", "")) and not re.search(r"\bCRYPT \(", n) or n[g.start():].startswith(("OLD_PASSWORD", "PASSWORD (")) and u.dialect == "mysql" and s.kind in ("SELECT", "INSERT", "UPDATE", "SET"):
            r.hit("SQL-SEC-03", s.line_at(g.start()), m, f"{algo or 'a fast function'} for a password")
    if "GEN_SALT ( '~'" in n and any(t.lower() in ("md5", "des", "xdes") for t in x):
        r.hit("SQL-SEC-03", s.line, m, "old hash")
    if g := re.search(r"\b(?:ENCRYPTBYPASSPHRASE|DECRYPTBYPASSPHRASE) \( N?'~'|\b(?:AES_ENCRYPT|AES_DECRYPT|PGP_SYM_ENCRYPT|PGP_SYM_DECRYPT|ENCRYPT|DECRYPT) \( [^()]+ , '~'|DECRYPTION BY PASSWORD = N?'~'|\bCAST_TO_RAW \( '~' \)", n):
        if not (g[0].startswith(("ENCRYPT (", "DECRYPT (")) and u.dialect == "postgres" and False):
            r.hit("SQL-SEC-05", s.line_at(g.start()), m, "the key stands in the code")
    if (g := re.search(r"\bAES_ENCRYPT \(", n)) and u.dialect == "mysql" and "BLOCK_ENCRYPTION_MODE" not in " ".join(c.files.get(u.path, "").upper().split()):
        r.hit("SQL-CRY-05", s.line_at(g.start()), m, "without a mode it uses ECB")
    if re.search(r"SQL_ASCII|\bUTF8MB3\b|CHARSET = (?:UTF8|LATIN1)\b|CHARACTER SET (?:=)? ?(?:UTF8|LATIN1)\b", n) or "SQL_ASCII" in up:
        r.hit("SQL-TYP-06", s.line, m, "not every character fits")
    # ---- old names and settings
    if re.search(r"SQL_MODE\b.* ?= ?'~'", n) and s.kind == "SET" and not any("STRICT" in t or "TRADITIONAL" in t for t in up):
        r.hit("SQL-ERR-03", s.line, m, "sql_mode without STRICT")
    if u.dialect in ("mysql",) and any(re.fullmatch(r"0000-00-00.*", t) for t in x):
        r.hit("SQL-OLD-08", s.line, m, "a date that does not exist")
    formatted = re.search(r"\b(?:TO_DATE|TO_TIMESTAMP\w*|STR_TO_DATE|CONVERT|TRY_CONVERT|PARSE_DATE|STRPTIME) \([^()]*, (?:'~'|\d+)", n)
    for t in s.t:
        if t.kind == STR and not formatted and re.fullmatch(r"\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}(?: .*)?", t.text.strip()) and s.kind != "COMMENT":
            r.hit("SQL-TYP-08", t.line, m, f"{t.text} is read in two ways")
        if t.kind == STR and t.body == "" and u.dialect in ("tsql",) and re.search(r"[^\x00-\xff]", t.text) and s.kind in ("INSERT", "UPDATE", "SELECT", "SET", "EXEC"):
            r.hit("SQL-TYP-06", t.line, m, "without N in front, characters turn into ?")
    settings(r, u, s, m, c, n, up)
    # ---- backup
    if s.kind == "BACKUP" and re.search(r"TO DISK = N?'~'", n) and any(re.match(r"[A-Z]:\\", t) for t in up):
        r.hit("SQL-BAK-06", s.line, m, "on the same computer as the database")
    if s.kind == "BACKUP" and "CHECKSUM" not in n:
        r.hit("SQL-BAK-03", s.line, m, "backup without CHECKSUM")
    if s.kind == "GRANT" and re.search(r"^GRANT (?:BACKUP DATABASE|EXP_FULL_DATABASE|BACKUP_ADMIN|BACKUP)\b", n):
        r.hit("SQL-BAK-06", s.line, m, "the account of the program reaches the backup")
    # ---- jobs
    if "SP_ADD_JOB " in n + " " and "@NOTIFY_LEVEL" not in n:
        r.hit("SQL-ERR-07", s.line, m, "nobody is told when it fails")
    if "SP_ADD_JOBSTEP" in n and re.search(r"@ON_FAIL_ACTION = [13]\b", n):
        r.hit("SQL-ERR-07", s.line, m, "goes on, or ends with success, after a failure")
    if re.search(r"^CREATE EVENT|^CREATE DEFINER .* EVENT", n) and re.search(r"EVERY \d+ (?:SECOND|MINUTE)|EVERY '~'", n):
        pass        # the body is a module; see checks_work
    # ---- samples of the installation
    if re.search(r"\b(?:NORTHWIND|ADVENTUREWORKS\w*|PUBS|SCOTT|SAKILA|EMPLOYEES_SAMPLE)\b", n) and s.kind in ("USE", "CREATE", "RESTORE", "GRANT", "ALTER", "CONNECT"):
        r.hit("SQL-CFG-03", s.line, m, "sample of the installation")
    if re.search(r"ALTER USER (?:SCOTT|HR|DBSNMP|OUTLN) .*ACCOUNT UNLOCK", n):
        r.hit("SQL-CFG-03", s.line, m, "account of the installation opened")
    # ---- links and zones
    if re.search(r"DATABASE LINK|SP_ADDLINKEDSERVER|^CREATE SERVER|FEDERATED", n) and re.search(r"(?i)\b\w*(?:ERP|CORP|BUSINESS|OFFICE|INTERNET|CLOUD|DMZ|ENTERPRISE|HEADQUARTERS|MES|PLANT|SCADA|DCS|CONTROL)\w*\b", n + " " + " ".join(up)):
        r.hit("SQL-OUT-06", s.line, m, "between two zones, by its name")
    if u.mark in ("PG", "TS") and s.kind == "SELECT" and re.search(r"CRON\.SCHEDULE \(", n):
        r.hit("SQL-TRG-06", s.line, m, "the next run does not wait for this one")
    # ---- data that leaves
    if re.search(r"(?:SELECT .* INTO|INSERT INTO|CREATE TABLE) (?:\w+\.)*\w*(?:TEST|DEV|TRAINING|SANDBOX|_AI|DEMO|EXTERNAL)\w*\b.*\bFROM (?:\w+\.)*\w*(?:PERSON\w*|EMPLOYEE\w*|OPERATORS?|USERS?|RECIPES?|CUSTOMERS?|CONTACTS?)\b", n):
        r.hit("SQL-SEC-07", s.line, m, "persons or recipes go to another place")
    if re.search(r"^COPY .*(?:TO|FORMAT) .*CSV|INTO OUTFILE '~'|^\s*UNLOAD\b", n) and (re.search(r"CSV", n) or any(t.endswith(".CSV") for t in up)) and s.kind in ("COPY", "SELECT") and " FROM '~'" not in n:
        r.hit("SQL-EXT-05", s.line, m, "text that begins with = + - @ runs in a spreadsheet")
    # ---- imports
    if s.kind == "BULK" and not re.search(r"FORMATFILE|FORMAT_OPTIONS", n) or s.kind == "COPY" and re.match(r"COPY [\w.\"]+ FROM '~'", n) or s.kind == "LOAD" and "DATA" in n and not re.search(r"\) *(?:SET .*)?$", n):
        r.hit("SQL-IFC-05", s.line, m, "columns are taken as they come")
    if s.kind == "RECEIVE" or s.kind == "WAITFOR" and "RECEIVE" in n:
        if not (m and any(re.match(r"BEGIN TRAN", y.n) for y in m.statements)):
            r.hit("SQL-IFC-04", s.line, m, "the message is gone when the next step fails")
    if u.dialect == "historian" and s.kind == "SELECT" and re.search(r"\b(?:HISTORY|ANALOGHISTORY|PIARCHIVE\S*|PICOMP2?|IHRAWDATA|WIDEHISTORY)\b", n) and not re.search(r"WWRETRIEVALMODE|SAMPLINGMODE|PICOMP2?\b|WWRESOLUTION|WWVERSION", n):
        r.hit("SQL-DIA-15", s.line, m, "which kind of value it gives is not said")


def settings(r, u, s, m, c, n, up):
    """Settings that a script changes."""
    if g := re.search(r"SP_CONFIGURE N?'~' , (\d+)", n):
        name, on = (up or [""])[0], g[1]
        risky = {"XP_CMDSHELL": "XP_CMDSHELL", "OLE AUTOMATION PROCEDURES": "SP_OACREATE", "AD HOC DISTRIBUTED QUERIES": "OPENROWSET|OPENDATASOURCE", "CLR ENABLED": "ASSEMBLY", "EXTERNAL SCRIPTS ENABLED": "SP_EXECUTE_EXTERNAL_SCRIPT", "AGENT XPS": "SP_ADD_JOB", "DATABASE MAIL XPS": "SP_SEND_DBMAIL"}
        if name in risky and on != "0" and not re.search(risky[name], r.all_sql):
            r.hit("SQL-OUT-08", s.line, m, f"{name.lower()} is on, and nothing here uses it")
        if name in ("CLR STRICT SECURITY", "DEFAULT TRACE ENABLED", "C2 AUDIT MODE") and on == "0" or name in ("CROSS DB OWNERSHIP CHAINING", "ALLOW UPDATES", "REMOTE ADMIN CONNECTIONS") and on != "0":
            r.hit("SQL-DEF-05" if "CHAINING" in name else "SQL-CFG-01", s.line, m, name.lower())
    if g := re.match(r"CREATE EXTENSION (?:IF NOT EXISTS )?\"?(\w+)", n):
        use = {"DBLINK": r"DBLINK\w* \(", "FILE_FDW": "FILE_FDW_|SERVER .* FILE_FDW|FOREIGN DATA WRAPPER FILE_FDW", "ADMINPACK": "PG_FILE_", "PLPYTHON3U": "PLPYTHON3U", "PLPERLU": "PLPERLU"}
        if g[1] in use and not re.search(use[g[1]], r.all_sql.replace(n, "")):
            r.hit("SQL-OUT-08", s.line, m, f"{g[1].lower()} is installed, and nothing here uses it")
    off = r"(?:=|TO) (?:OFF|FALSE|0|NONE|'~')"
    if re.search(rf"^ALTER SYSTEM SET (?:SSL|FSYNC|LOG_CONNECTIONS|FULL_PAGE_WRITES|LOGGING_COLLECTOR|SEC_CASE_SENSITIVE_LOGON|AUDIT_TRAIL|AUDIT_SYS_OPERATIONS|ROW_SECURITY) {off}|^SET (?:GLOBAL|PERSIST) (?:LOCAL_INFILE = (?:1|ON)|REQUIRE_SECURE_TRANSPORT = (?:0|OFF)|VALIDATE_PASSWORD\S* = \S+|GENERAL_LOG = (?:0|OFF)|LOG_BIN_TRUST_FUNCTION_CREATORS = (?:1|ON))|^ALTER SYSTEM SET O7_DICTIONARY_ACCESSIBILITY = TRUE|^PRAGMA (?:SYNCHRONOUS|SECURE_DELETE) = (?:OFF|0)|\bNOAUDIT\b|^ALTER DATABASE .* SET (?:ENCRYPTION OFF|QUERY_STORE = OFF)", n) and not (re.search(r"'~'", n) and not any(t in ("OFF", "NONE", "FALSE", "0", "NO") for t in up)):
        r.hit("SQL-CFG-01", s.line, m, "a protection is switched off")
    if (g := re.search(r"COMPATIBILITY_LEVEL = (\d+)|SP_DBCMPTLEVEL .*?(\d+)", n)):
        r.levels.append((int(g[1] or g[2]), u, s, m))
    if s.kind in ("SET", "ALTER") and (g := re.search(r"PASSWORD_ENCRYPTION (?:=|TO) '?~?'?", n)) and "MD5" in up:
        r.hit("SQL-CRY-04", s.line, m, "md5")
    if re.search(r"MYSQL_NATIVE_PASSWORD|MYSQL_OLD_PASSWORD|IDENTIFIED BY VALUES|OLD_PASSWORDS = 1", n) or any(t in ("MYSQL_NATIVE_PASSWORD", "MYSQL_OLD_PASSWORD") for t in up):
        r.hit("SQL-CRY-04", s.line, m, "old login method")
    if s.kind in ("CREATE", "ALTER", "GRANT") and "REQUIRE NONE" in n:
        r.hit("SQL-CRY-01", s.line, m, "this account may connect in clear text")
    if s.kind == "ALTER" and re.search(r"LISTEN_ADDRESSES (?:=|TO) '~'", n) and "*" in up:
        r.hit("SQL-CFG-02", s.line, m, "on every address")


def run(r, u, c):
    for s in u.statements:
        statement(r, u, s, None, c)
    for m in u.modules:
        statement(r, u, m.head, m, c)
        if m.foreign is not None and re.fullmatch(r"C|JAVA|PLPYTHON3?U|PLPERLU|PLR|PLSHU?|PLTCLU", m.language or ""):
            r.hit("SQL-DIA-06" if u.mark in ("FB", "IX", "DB", "HA", "SY") else "SQL-OUT-03", m.line, m, f"{m.language.lower()} runs with the rights of the server")
        for s in m.statements:
            statement(r, u, s, m, c)
