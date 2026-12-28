"""Settings files, connection texts, and facts from a running server (a read-only query file that a person ran)."""
import datetime as dt
import re

import legacy
from checks_words import DEFAULTS, secret
from project import AUDIT, HISTORY, bare

# check | file or database | name | value | note
SETTINGS = r"""
CRY-01 | postgres | ssl | off|false|no|0 | clear text on the network
CRY-01 | mysql | require_secure_transport | off|0 | clear text is allowed
CRY-01 | mysql | (?:skip[-_]ssl|have_ssl) | (?:|1|on|disabled) | clear text on the network
CRY-01 | oracle | sqlnet\.encryption_(?:server|client) | rejected|accepted | clear text is allowed
CRY-01 | tsql | force ?encryption | 0|no | clear text is allowed
CRY-01 | firebird | wirecrypt | disabled|enabled | clear text is allowed
CRY-02 | oracle | ssl_server_dn_match | no|off|false | the certificate is not compared with the name
CRY-02 | mysql | ssl[-_]verify[-_]server[-_]cert | 0|off|false | the certificate is not looked at
CRY-03 | oracle | remote_os_authent | true | the other computer says who it is
CRY-03 | mysql | skip[-_]grant[-_]tables | .* | everybody is administrator
CRY-04 | postgres | password_encryption | md5|on | md5
CRY-04 | postgres | ssl_min_protocol_version | .*tlsv1(?:\.1)?'? | old TLS
CRY-04 | mysql | old_passwords | [12]|on | old login method
CRY-04 | mysql | (?:default_authentication_plugin|default[-_]authentication[-_]plugin|authentication_policy) | .*mysql_native_password.* | SHA-1
CRY-04 | mysql | tls_version | .*tlsv1(?:\.1)?(?:,.*)?$ | old TLS
CRY-04 | oracle | sqlnet\.allowed_logon_version(?:_server|_client)? | (?:8|9|10|11) | old password hashes are allowed
CRY-04 | oracle | sec_case_sensitive_logon | false | small and capital letters are the same
CRY-04 | firebird | authserver | .*legacy.* | old password hashes are allowed
CRY-05 | mysql | block_encryption_mode | .*ecb.* | ECB
CFG-01 | postgres | (?:fsync|full_page_writes|logging_collector|row_security|log_connections) | off|false|no|0 | a protection is off
CFG-01 | mysql | local[-_]infile | 1|on | the server can ask the client for files
CFG-01 | mysql | secure[-_]file[-_]priv | ''|"" | files anywhere
CFG-01 | mysql | (?:innodb_flush_log_at_trx_commit) | 0|2 | the last second can be lost
CFG-01 | oracle | audit_trail | none|false | nothing is recorded
CFG-01 | oracle | o7_dictionary_accessibility | true | rights reach the tables of the system
CFG-01 | tsql | (?:default trace enabled|clr strict security) | 0 | a protection is off
CFG-01 | sqlite | synchronous | off|0 | the last changes can be lost
CFG-02 | postgres | listen_addresses | '?\*'?|.*0\.0\.0\.0.*|.*::.* | on every address
CFG-02 | mysql | bind[-_]address | \*|0\.0\.0\.0|:: | on every address
CFG-02 | oracle | (?:local_)?listener.* | .*0\.0\.0\.0.* | on every address
CFG-02 | firebird | remotebindaddress | (?:|0\.0\.0\.0) | on every address
CFG-04 | mysql | max_connect_errors | \d{4,} | no limit for wrong passwords
CFG-05 | postgres | standard_conforming_strings | off|false | a backslash means something else
CFG-05 | tsql | user options | [1-9]\d* | the server changes the session
CFG-06 | mysql | sql[-_]mode | .*(?:ansi_quotes|no_backslash_escapes|pad_char).* | the same text means something else
ERR-03 | mysql | sql[-_]mode | (?!.*(?:strict|traditional)).* | values that do not fit become other values
SEC-04 | postgres | log_statement | all | passwords in statements land in the log
SEC-04 | mysql | general_log | 1|on | passwords in statements land in the log
BAK-03 | postgres | (?:data_checksums) | off | broken pages are not noticed
BAK-03 | mysql | innodb_checksum_algorithm | none | broken pages are not noticed
BAK-05 | postgres | synchronous_commit | off|local | the last changes can be missing after a switch
OUT-02 | oracle | utl_file_dir | \*|.*\* | files anywhere
OUT-08 | tsql | (?:xp_cmdshell|ole automation procedures|ad hoc distributed queries|external scripts enabled|clr enabled) | 1 | on, and nobody said who needs it
DEF-05 | tsql | (?:cross db ownership chaining|trustworthy|db_chaining) | 1|on|true | databases trust each other
OUT-03 | postgres | shared_preload_libraries | .*(?:plpython|plperlu|plr).* | own code in the server
DIA-07 | db2 | trust_allclnts | yes | the other computer says who it is
DIA-09 | sybase | (?:chained|allow_nulls_by_default) | .* | begins transactions in another way
OLD-04 | mysql | query_cache_(?:type|size) | [1-9].*|on | gone in MySQL 8.0
OLD-07 | oracle | compatible | '?(?:7|8|9|10|11|12)\b.* | acts like an older version
RES-08 | postgres | idle_in_transaction_session_timeout | 0 | a forgotten session keeps its locks
"""
SETTINGS = [[x.strip() for x in re.split(r"(?<=\s)\|(?=\s|$)", row)] for row in SETTINGS.strip().splitlines()]
SETTINGS = [("SQL-" + a, b, re.compile(rf"(?:{n})", re.I), re.compile(rf"(?:{v})", re.I), note) for a, b, n, v, note in SETTINGS]

CONNECT = re.compile(r"(?i)(?:(?:data source|server|host|dsn|driver|provider|address|dbq|initial catalog)\s*=[^\n\"'<]*;[^\n\"'<]*|\b(?:jdbc:\w+|postgres(?:ql)?|mysql(?:x)?|mariadb|mssql|sqlserver|oracle|db2|firebird|mongodb)(?:\+\w+)?:[^\s\"'<>]+|\b(?:host|hostaddr|dbname|service)=\S+ [^\n\"'<]*)")
BUSINESS = r"(?i)\b\w*(?:ERP|CORP|BUSINESS|OFFICE|INTERNET|CLOUD|DMZ|ENTERPRISE|HEADQUARTERS)\w*\b"
OLD_DRIVER = re.compile(r"(?i)\b(?:SQLOLEDB|SQLNCLI\d*|MSDAORA|Microsoft\.Jet\.OLEDB[\d.]*|ntwdblib|DB-?Library|dbopen\(|classes12|ojdbc14|mysql-connector-java-5[\w.]*|com\.mysql\.jdbc\.Driver|System\.Data\.OracleClient|php_mssql|mssql_connect|mysql_connect|MySQLdb|adodb\.connection\.2|SQL Server Native Client[\d. ]*)\b|\{SQL Server\}|Driver=SQL Server;|\{Microsoft Access Driver \(\*\.mdb\)\}")
ADMIN = re.compile(r"(?i)^(?:sa|root|postgres|system|sys|sysdba|dba|admin|administrator|db2inst1|db2admin|informix|accountadmin|dbo)$")


def connections(add, path, text, kind):
    """Connection texts in any file."""
    reports = path.lower().endswith((".rdl", ".rdlc", ".rds", ".odc", ".udl", ".dsn", ".rpt", ".dqy", ".iqy", ".bas", ".frm", ".mcr", ".reg"))
    for n, row in enumerate(text.split("\n"), 1):
        h = lambda rule, note, names=(): add(rule, path, n, note, None)
        if g := OLD_DRIVER.search(row):
            if not re.match(r"\s*(?:#|//|--|')", row):
                h("OLD-05", f"{g[0].strip('{}')} gets no new versions")
        if not re.search(r"[=:]", row):
            continue
        low = row.lower()
        for g in CONNECT.finditer(row):
            t = g[0]
            get = lambda *names: next((m[1].strip() for x in names if (m := re.search(rf"(?i)(?:^|[;?&\s])(?:{x})\s*=\s*([^;&\s]*)", t))), None)
            user, word = get("user id", "uid", "user", "username"), get("password", "pwd", "pass")
            if m := re.match(r"(?i)[\w+]+(?::\w+)*://([^:/@\s]+)(?::([^@\s]*))?@", t):
                user, word = m[1], m[2]
            if user and ADMIN.match(user):
                h("PRV-01", f"connects as {user}")
            what = secret(word) if word is not None else None
            if what:
                rule = "EXT-06" if reports else "DIA-04" if (user or "").lower() == "sysdba" and what == "default" or "firebird" in low and what == "default" else "SEC-06" if what == "default" else "IFC-12" if re.search(r"(?i)interface|gateway|bridge|opc|connector|historian|collector|plc", path) else "SEC-01"
                h(rule, "password in the connection text")
            if re.search(r"(?i)encrypt\s*=\s*(?:false|no|optional|0)|sslmode=(?:disable|allow|prefer)|usessl=false|ssl ?mode\s*=\s*(?:none|disabled|preferred)|tls=false|ssl=false", t):
                h("CRY-01", "clear text is allowed")
            if re.search(r"(?i)trust ?server ?certificate\s*=\s*(?:true|yes|1)|sslmode=require\b|verifyservercertificate=false|ssl ?mode\s*=\s*required\b|tls=skip-verify", t):
                h("CRY-02", "the certificate is not compared")
            if re.search(r"(?i)(?:data source|dbq|server|database)\s*=\s*(?:\\\\|//)[^;]*\.(?:mdb|accdb|db|db3|sqlite\w*|sdf|dbf|dbc)", t):
                h("DIA-03", "one file on the network for several programs")
        if re.search(r"(?i)rejectUnauthorized\s*:\s*false|ssl_verify_cert\s*=\s*False|check_hostname\s*=\s*False|ssl_ca\s*=\s*None", row):
            h("CRY-02", "the certificate is not looked at")
        if re.search(r"(?i)connect\(\s*[rf]?[\"'](?:\\\\|//)[^\"']*\.(?:db|sqlite\w*|mdb|accdb)|OpenDatabase\(\s*\"\\\\", row):
            h("DIA-03", "one file on the network for several programs")
        if kind not in ("sql", "text") and not CONNECT.search(row):
            g = re.search(r"(?i)[\"']?\b((?:db|database|sql|pg|mysql|ora\w*|mssql|jdbc|dsn|spring\.datasource)?[\w.]*?(?:password|passwd|pwd))[\"']?\s*(?:=>|=|:)\s*[\"']?([^\"'\s,;)}<]*)", row)
            if g and not re.search(r"(?i)getenv|environ|os\.|config\[|config\.|secret|vault|input\(|getpass|process\.env|prompt|read-host|self\.|args|params|\(\s*$|request|\bnone\b|null|hash", row[g.start(2) - 1:] + g[1]) and not re.match(r"\s*(?:#|//|--|')\s*(?!.*=)", row):
                v = g[2]
                what = secret(v) if v and (re.search(r"[\"']", row[g.start():g.end() + 1]) or kind in ("settings", "report") or path.endswith((".env", ".properties"))) else None
                if what:
                    rule = "EXT-06" if reports else "SEC-06" if what == "default" else "IFC-12" if re.search(r"(?i)interface|gateway|bridge|opc|connector|historian|collector|plc", path) else "SEC-01"
                    h(rule, "password in the file")
            if g := re.search(r"(?i)\b(?:db|database|sql|pg|mysql|mssql)?_?user(?:name| ?id)?[\"']?\s*(?:=>|=|:)\s*[\"']([\w]+)[\"']", row):
                if ADMIN.match(g[1]) and re.search(r"(?i)connect|database|dbname|host|db_|sql", row + " ".join(text.split("\n")[max(0, n - 4):n + 3])):
                    h("PRV-01", f"connects as {g[1]}")


def files(add, path, text):
    """Settings files of the servers themselves."""
    name = path.rsplit("/", 1)[-1].lower()
    if name == "pg_hba.conf" or re.search(r"(?m)^[ \t]*(?:host|hostssl|hostnossl|local)[ \t]+\S+[ \t]+\S+[ \t]+(?:\S+[ \t]+)?(?:trust|md5|scram-sha-256|password|peer|ident)\b", text):
        for n, row in enumerate(text.split("\n"), 1):
            p = row.split("#")[0].split()
            if len(p) < 4 or p[0] not in ("local", "host", "hostssl", "hostnossl"):
                continue
            method = next((x for x in p[3:] if re.fullmatch(r"trust|md5|password|ident|peer|scram-sha-256|cert|ldap|radius|gss|reject|pam|sspi", x)), "")
            where = "" if p[0] == "local" else p[3]
            near = p[0] == "local" or re.match(r"127\.|::1|localhost", where)
            if method in ("trust", "ident") and not (method == "ident" and near) and method != "reject":
                add("CRY-03", path, n, f"{method}: no password" + (f" from {where}" if where else ""), None)
            if method in ("md5", "password"):
                add("CRY-04", path, n, method, None)
            if p[0] in ("host", "hostnossl") and not near and method != "reject":
                add("CRY-01", path, n, f"clear text from {where} is allowed", None)
        return
    kind = "postgres" if re.search(r"postgresql.*\.conf$", name) else "mysql" if re.search(r"my.*\.(?:cnf|ini)$|mariadb.*\.cnf$|mysqld?.*\.cnf$|server\.cnf$", name) else "oracle" if re.search(r"^(?:init\w*|sqlnet|listener|tnsnames)\.ora$", name) else "firebird" if name.startswith("firebird") and name.endswith(".conf") else None
    if not kind:
        return
    for n, row in enumerate(text.split("\n"), 1):
        g = re.match(r"\s*([\w.\-]+)\s*(?:=\s*|\s+|$)(.*?)\s*$", re.sub(r"(?<![\w'\"])[#;].*$", "", row))
        if g and not row.lstrip().startswith("["):
            setting(add, kind, g[1], g[2].strip(), path, n)


def setting(add, kind, name, value, path, n):
    for rule, engine, p, v, note in SETTINGS:
        if engine == kind and p.fullmatch(name) and v.fullmatch(value.strip().strip("'\"") if rule not in ("SQL-CFG-01",) or value not in ("''", '""') else value):
            add(rule[4:], path, n, f"{name}: {note}", None)


# ---------- facts from a server
def facts(add, c, today):
    """rows: topic, name, value, extra. The line is the number of the row."""
    f = c.facts
    path, kind = f.get("file", "database-facts"), c.engine[0] or ""
    rows = f.get("rows") or []
    dates = legacy.load_dates()
    day = today.isoformat()
    server = f.get("server") or {}
    product = str(server.get("engine", ""))
    if server.get("version") and kind:
        key, line, end = legacy.line_of(kind, server["version"], dates, product)
        if end == "ended" or end[:1].isdigit() and end < day:
            add("OLD-01", path, 1, f"{product} {line} has no security updates since {end}" if end[:1].isdigit() else f"{product} {line} has no security updates any more", None)
    repo = set(c.tables) | set(c.views) | set(c.procedures) | {x["name"] for x in c.triggers}
    programs = set()
    for n, (topic, name, value, extra) in enumerate(rows, 1):
        h = lambda rule, note: add(rule, path, n, note, None)
        more = dict(x.split("=", 1) for x in str(extra or "").split(";") if "=" in x)
        low, val = name.lower(), str(value or "").strip()
        if topic == "setting":
            setting(add, kind, name, val, path, n)
        elif topic == "edition" and re.search(r"(?i)express|compact|embedded|localdb|runtime", name + val):
            h("OLD-10", f"{name} came with another product; ask its maker for updates")
        elif topic == "account":
            last = more.get("last", "")
            if more.get("disabled") in ("1", "true", "yes"):
                continue
            if val == "admin" and more.get("program"):
                h("PRV-01", f"{name} is administrator, and {more['program']} uses it")
            if last and last[:4].isdigit() and (today - dt.date.fromisoformat(last[:10])).days > 90 or last == "never" and more.get("created", "9") < (today - dt.timedelta(days=90)).isoformat():
                h("PRV-06", f"{name}: last login {last}")
            if more.get("password") in ("empty", "default"):
                h("DIA-04" if kind in ("firebird", "sybase", "informix", "db2") else "SEC-06", f"{name}: {more['password']} password")
            if re.search(r"(?i)old|legacy|0x0100|10g|short|mysql_old|native", more.get("hash", "")):
                h("OLD-06" if re.search(r"(?i)0x0100|short|legacy|old", more["hash"]) else "CRY-04", f"{name}: password hash {more['hash']}")
            if more.get("lock") in ("0", "none", "off"):
                h("CFG-04", f"{name}: no lock after wrong passwords")
        elif topic == "database" and re.search(r"(?i)^(?:test|sample|northwind|adventureworks\w*|pubs|sakila|world|scott|employees?)$", name):
            h("CFG-03", f"{name} came with the installation")
        elif topic == "level":
            v = legacy.release("tsql", server.get("version"))
            have = legacy.LEVEL.get(int(val) if val.isdigit() else 0, val)
            if v and legacy.number(have) < legacy.number(v):
                h("OLD-07", f"{name} acts like {have} on {v}")
        elif topic == "object" and repo and bare(name) not in repo and not re.match(r"(?i)sys|pg_|dt_|sp_ms", bare(name)):
            h("MIG-04", f"{val.lower() or 'object'} {name} is in the database, and not in these scripts")
        elif topic == "index" and val.isdigit() and int(val) == 0 and int(more.get("writes", "0") or 0) > 1000:
            h("RES-04", f"{name}: never read, {more['writes']} writes")
        elif topic == "size":
            limit = float(more.get("limit_mb", 0) or 0)
            if limit and float(val or 0) > 0.7 * limit:
                h("RES-05", f"{name}: {val} MB of {more['limit_mb']} MB")
        elif topic == "link":
            if re.search(BUSINESS, name + " " + val):
                h("OUT-06", f"{name} leads to {val}")
            if more.get("user") and ADMIN.match(more["user"]):
                h("OUT-05", f"{name} uses {more['user']}")
        elif topic == "session":
            programs.add(name)
        elif topic == "trigger" and val.lower() in ("disabled", "d", "0", "off"):
            h("TRG-07", f"{name} is off")
        elif topic == "rule" and val.lower() in ("not trusted", "disabled", "not valid"):
            h("SCH-04", f"{name}: {val}")
        elif topic == "job":
            if ADMIN.match(val):
                h("TRG-05", f"{name} runs as {val}")
            if more.get("notify") in ("0", "none"):
                h("ERR-07", f"{name}: nobody is told")
        elif topic == "backup":
            if not val or val == "never":
                h("BAK-01", f"{name}: no backup")
            if more.get("encrypted") == "0":
                h("CRY-06", f"{name}: the backup is not encrypted")
    ask = f.get("answers") or {}
    if f and rows and not ask.get("interfaces"):
        n = next((i for i, x in enumerate(rows, 1) if x[0] == "session"), 1)
        add("IFC-14", path, n, f"{len(programs)} programs are connected now ({', '.join(sorted(programs)[:5])}), and nobody gave a list of all" if programs else "nobody gave a list of all that reads and writes", None)
    elif programs and isinstance(ask.get("interfaces"), list):
        lost = sorted(p for p in programs if not any(str(x).lower() in p.lower() or p.lower() in str(x).lower() for x in ask["interfaces"]))
        if lost:
            n = next(i for i, x in enumerate(rows, 1) if x[0] == "session" and x[1] == lost[0])
            add("IFC-14", path, n, f"not on the list: {', '.join(lost[:5])}", None)


def run(add, c, today):
    for path, text in c.files.items():
        ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
        kind = "sql" if any(u.path == path for u in c.sql) else "settings" if ext in (".ini", ".conf", ".cnf", ".ora", ".env", ".properties", ".yml", ".yaml", ".toml", ".cfg", ".config", ".json") or path.endswith(".env") else "report" if ext in (".udl", ".dsn", ".rds", ".odc") else "code"
        files(add, path, text)
        connections(add, path, text, kind)
        if g := re.search(r"(?im)(?:--|#|/\*|//)[^\n]*\b(?:password|passwd|pwd|kennwort)\s*(?:is|=|:)\s*([^\s,;*]{4,})", text):
            if secret(g[1]) and not re.search(r"(?i)hash|policy|column|field|expect", g[0]):
                add("SEC-01", path, text.count("\n", 0, g.start()) + 1, "password in a comment", None)
    if c.facts:
        facts(add, c, today)
