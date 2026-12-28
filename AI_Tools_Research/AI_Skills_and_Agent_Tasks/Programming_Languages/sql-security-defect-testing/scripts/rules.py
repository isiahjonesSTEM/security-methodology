#!/usr/bin/env python3
"""Every check that scan.py makes: weakness, what kind it is, which databases it is for, how to prove it, how to repair it.

  python3 scripts/rules.py            list the checks
  python3 scripts/rules.py --write    rebuild references/checks.md

A line is: ID | CWE | kind | T = needs a test, I = reading settles it | databases | defect | how to prove it | repair direction
kind: run = runs or changes what somebody else decides; expose = opens rights or data; rely = the result or the operation is wrong
"""
import os
import sys

# key: (name, what it serves)
GROUPS = {
    "INJ": ("Statements built from text", "security, safety"),
    "PRV": ("Accounts and rights", "security, safety"),
    "DEF": ("Code that runs with the rights of somebody else", "security"),
    "OUT": ("Ways out of the database", "security, safety"),
    "SEC": ("Secrets", "security"),
    "CRY": ("Encryption and login", "security"),
    "TYP": ("Types, units and conversion", "safety, quality"),
    "NUL": ("Missing values", "safety, quality"),
    "LOG": ("Wrong result", "safety, quality"),
    "TIM": ("Time", "safety, quality"),
    "TRN": ("Transactions and several users", "safety, quality"),
    "ERR": ("Errors", "safety, quality"),
    "SCH": ("Tables, keys and rules", "safety, quality"),
    "TRG": ("Triggers, jobs and events", "safety, quality"),
    "MIG": ("Changes to the database", "quality, safety"),
    "RES": ("Load, size and speed", "safety, quality"),
    "SAF": ("Process and safety", "safety"),
    "AUD": ("History and proof", "traceability, security"),
    "BAK": ("Backup, copy and return", "safety, quality"),
    "CFG": ("Settings that the code depends on", "security, quality"),
    "EXT": ("SQL inside of other code and tools", "security, quality"),
    "AIM": ("AI and the database", "security, safety"),
    "QLT": ("Readable and testable", "quality"),
    "OLD": ("Backlog of older versions", "security, quality"),
    "IFC": ("Interfaces, inputs and outputs", "safety, quality, security"),
    "DIA": ("Special to one database", "safety, quality, security")}

ENGINES = {"all": "every database", "MS": "SQL Server", "OR": "Oracle", "PG": "PostgreSQL", "MY": "MySQL and MariaDB", "LT": "SQLite", "DB": "Db2", "IX": "Informix", "HA": "SAP HANA and MaxDB",
           "SY": "Sybase ASE, IQ and SQL Anywhere", "FB": "Firebird and InterBase", "ZE": "Actian Zen, Ingres, OpenEdge", "AC": "Access and Jet", "EM": "SQL Server Compact, LocalDB, dBase, FoxPro, Paradox, DuckDB, H2, HSQLDB, Derby",
           "TD": "Teradata", "SF": "Snowflake", "CL": "cloud warehouses and distributed databases", "TS": "time series databases", "HI": "historians", "ST": "streams"}

# Conditions that must never come up in use. They cross several checks, so a person or an agent asks for each one. T = can be tried on a copy, P = a person answers.
OWN = """
Statement is right on the test version, and wrong on the old one in the plant|T
Historian answers with values that it calculated, and the report calls them measured|T
Clock change in autumn doubles one hour of energy|T
Restore of yesterday sends yesterday's commands again|T
Express edition is full on a weekend, and alarms are not stored any more|T
Trigger of a report stops the values of the plant|T
Zero stands for a broken sensor, and the controller heats|T
NOLOCK shows a batch as released that was rolled back|T
Office report locks the table, and the interface loses values|T
Test script runs in the plant, because the name of the server stands only in the window|T
Setpoint in a table is changed by hand, past program, limit and record|T
Unit changes from bar to psi in the source, and only new rows are right|T
Maintenance job rebuilds an index during a batch|T
Main and reserve both write, and nobody knows which row counts|T
Trip is recorded in the database, and only there|P
Fix for security needs a new version, and the maker of the system allows only the old one|P
Archive can only be read with software that nobody has any more|P
AI repairs a query so that the test passes, and changes the test|P
"""
OWN = [tuple(x.rsplit("|", 1)) for x in OWN.strip().splitlines()]

TABLE = r"""
INJ-01|CWE-89|run|T|all|Statement built by joining text inside a procedure, trigger or job (EXEC, sp_executesql, EXECUTE, EXECUTE IMMEDIATE, DBMS_SQL, PREPARE)|Value with a quote and a harmless marker, on a copy|Bound values. Where the version cannot bind, a checked list of values
INJ-02|CWE-89|run|T|all|Statement built by joining text in a script, report, named query, ETL step or HMI|Same, over that way in|Parameter of the tool, or a view and procedure
INJ-03|CWE-89|run|T|all|Name of a table or column comes from outside|Name with a quote, and a name of another table|Fixed list of names, then QUOTENAME, format %I, quote_ident or DBMS_ASSERT
INJ-04|CWE-89|run|T|all|Sort order, direction, TOP or LIMIT comes from outside as text|Value that is no column and no number|Fixed list, or whole number with a limit
INJ-05|CWE-89|run|T|all|Stored value is used later to build a statement|Save the marker first, then run the job that uses it|Bind it there, too. Stored data is outside data
INJ-06|CWE-89|run|T|all|Quotes are doubled by hand instead of binding|Other character set, backslash, value cut at the end|Bound values
INJ-07|CWE-89|run|T|MS|Quoting function result is cut, because the variable is too short, or NULL, because the name is longer than 128|Name of 128 characters full of closing brackets, and one of 129|Variable for the longest result, and a check for NULL
INJ-08|CWE-89|run|T|all|List of values passed as one text and joined into IN|Value with a comma and a quote|Table parameter, array, JSON or split function
INJ-09|CWE-155|expose|T|all|Wildcards in LIKE come from outside|Percent sign alone|Escape them, and name ESCAPE
INJ-10|CWE-89|run|T|MS PG OR MY|Text for another server built by joining (OPENQUERY, linked server, dblink, FDW, FEDERATED)|Marker over the link|Bound call at the other side (EXEC ... AT, sp_executesql there)
INJ-11|CWE-643|run|T|all|XPath or JSON path built by joining|Path with a quote|Variable inside of the path (sql:variable, passing)
INJ-12|CWE-94|run|I|all|Text from a table or file is run as script (sqlcmd :r, \i, @file, SOURCE, psql \gexec)|Read who can write the source|Signed scripts from the repository only
PRV-01|CWE-250|expose|I|all|Application, service, historian or HMI connects as administrator (sa, sysadmin, db_owner, postgres, SYSTEM, root)|List what this account can do|Own account with the rights that its statements need
PRV-02|CWE-732|expose|I|all|Right given to everybody (PUBLIC, guest, anonymous, %)|Try it with a new account that has no rights|Take it back, and give it to a role
PRV-03|CWE-269|expose|I|all|Right that lets somebody get more rights (CONTROL, IMPERSONATE, ALTER ANY, CREATEROLE, GRANT ANY, SUPER, membership of file and program roles)|Follow it to the end on a copy|Take it back, or name who decided it
PRV-04|CWE-269|expose|I|all|Right can be passed on (WITH GRANT OPTION, WITH ADMIN OPTION)|Pass it on with a test account|Leave it out
PRV-05|CWE-732|expose|I|all|Right on a whole schema, database or ALL instead of the objects that are needed|Compare with the statements that really run|Name the objects and actions
PRV-06|CWE-284|expose|I|all|Right given to a person or an account that is not used any more|List accounts without owner or use|Roles only, and remove the rest
PRV-07|CWE-287|expose|I|all|Shared account for people|Two people, one name in the record|One account for each person and service
PRV-08|CWE-732|expose|T|MS PG OR|New objects get rights by default (default privileges, schema owner, ownership of the database)|Create a table, and read it with another account|Set defaults on purpose, and test them
PRV-09|CWE-863|expose|T|all|DENY, REVOKE or a role does not do what the script believes, for example because of an owner or a second role|Try with the real account|Test for each role in the script
PRV-10|CWE-732|expose|I|PG MS|Everybody may create objects in a shared schema (public before PostgreSQL 15, dbo)|Create one with a simple account|Take the right back
PRV-11|CWE-862|expose|T|PG MS OR|Row rules are missing or can be passed (owner, BYPASSRLS, view, error text, backup)|Same query as each role|FORCE for the owner, and a test for each role
DEF-01|CWE-250|expose|T|all|Procedure runs as its owner or a fixed user, and its owner is an administrator (SECURITY DEFINER, EXECUTE AS, AUTHID DEFINER, SQL SECURITY DEFINER)|Call it with a simple account, and list what it reaches|Owner with few rights, or rights of the caller
DEF-02|CWE-426|run|T|PG OR|Such code does not fix where names are looked up (search_path, unqualified names)|Object with the same name in a schema of the caller|Fix search_path, and name the schema everywhere
DEF-03|CWE-89|run|T|all|Such code builds a statement from its parameters|Marker, called with a simple account|Bind, and check names
DEF-04|CWE-266|expose|T|MS PG|Impersonation is not ended after an error (EXECUTE AS without REVERT, SET ROLE)|Make it fail, then ask who you are|End it on every way out, also in the error branch
DEF-05|CWE-250|expose|I|MS|Database is trusted by the server, or databases share an owner chain (TRUSTWORTHY, cross db ownership chaining)|Reach another database with a simple account|Switch off. Sign the module with a certificate
DEF-06|CWE-863|expose|T|PG MY MS|View shows more than the caller may see, because it runs as its owner|Read as a simple account|security_invoker (PostgreSQL 15 or later), or row rules inside of the view
OUT-01|CWE-78|run|T|all|Database starts programs of the operating system (xp_cmdshell, COPY ... PROGRAM, external procedures and jobs, sys_exec)|List what is on, and who can reach it|Switch off. A service outside does this work
OUT-02|CWE-22|run|T|all|Database reads or writes files, with a name that can come from outside (BULK INSERT, OPENROWSET, COPY, LOAD_FILE, INTO OUTFILE, UTL_FILE, ATTACH)|Name outside of the allowed folder|Fixed folder, fixed names, own account
OUT-03|CWE-94|run|I|all|Own compiled code runs inside of the server (CLR, C functions, Java, plpython3u, R, load_extension)|Who made it, which rights, is it signed|Signed, smallest rights, or outside of the server
OUT-04|CWE-918|expose|T|MS OR PG|Database calls web addresses or other servers (UTL_HTTP, sp_OACreate, sp_invoke_external_rest_endpoint, pg_net)|Address that is not on the list|Fixed list of targets, or switched off
OUT-05|CWE-522|expose|I|MS OR PG MY|Link to another database uses a stored or strong account|What can a simple account do over the link?|Own account for each caller, read only, no RPC
OUT-06|CWE-668|expose|I|all|Link crosses a zone, for example from the business network into control|Compare with the zone plan|Copy over the DMZ, from the more trusted side
OUT-07|CWE-200|expose|T|MS OR|Data sent out by mail, file or report without limits (Database Mail, UTL_SMTP, export jobs)|Who can start it, with which data?|Fixed receivers and content
OUT-08|CWE-749|expose|I|all|Dangerous surface switched on and not used (Ole Automation, ad hoc queries, agents, sample databases, extensions)|Compare with the statements that really run|Switch off, and keep it on the list
SEC-01|CWE-798|expose|I|all|Password in a script, job, link, report, connection text, comment or migration|Search the history of the repository, too|Change it, then take it from a store
SEC-02|CWE-256|expose|I|all|Passwords of the application stored readable or reversible|Look at the column on a copy|Slow hash with salt, made outside of the database
SEC-03|CWE-916|expose|I|all|Passwords hashed with a fast or old function (MD5, SHA1, HASHBYTES, PASSWORD)|Same password twice, same result?|Slow hash with salt. Change at next login
SEC-04|CWE-532|expose|T|all|Secret or key lands in log, plan, trace, error text or history|Run it, and search the logs|Bound values, and statements kept out of the history
SEC-05|CWE-321|expose|I|all|Key stands beside the data that it protects|Restore the backup alone. Is it readable?|Key outside of the database
SEC-06|CWE-1391|expose|I|all|Empty, default or never changed password|Compare with the list of defaults. No guessing|Change it, and lock what is not needed
SEC-07|CWE-359|expose|I|all|Personal data or recipes copied to test, reports or AI without need|Search columns by name and content|Leave out, mask, or make invented data
CRY-01|CWE-319|expose|T|MS PG OR MY|Connection without encryption allowed|Connect without it|Server refuses it (Force Encryption, hostssl, REQUIRE SSL, TCPS)
CRY-02|CWE-295|expose|T|MS PG OR MY|Client encrypts, and does not check the certificate (TrustServerCertificate, sslmode=require)|Certificate of somebody else in the lab|verify-full, or a trusted certificate. For old drivers, a gateway
CRY-03|CWE-287|expose|I|PG OR MY|Login without password from the network, or trust by address (trust in pg_hba, remote OS login)|Connect from an address that should not|Real login for each line
CRY-04|CWE-327|expose|I|all|Old login method or cipher (SQL login over TLS 1.0, md5, mysql_old_password, mysql_native_password, 10G verifier)|List accounts and their method|New method, account by account. Name clients that cannot
CRY-05|CWE-327|expose|I|all|Weak function for data (DES, RC4, ECB, DBMS_OBFUSCATION_TOOLKIT, AES_ENCRYPT with default mode)|Same text twice, same result?|AES with an authenticated mode, or in the application
CRY-06|CWE-311|expose|I|all|Backup, export or file of the database is not protected|Open the file with an editor|Encrypted, with the key stored elsewhere and a tested restore
TYP-01|CWE-1339|rely|T|all|Money, energy, batch amounts or limits kept in binary floating point and compared or summed|0.1 ten times, compared with 1|NUMERIC with fixed digits. For measured values, a range
TYP-02|CWE-197|rely|T|all|Number loses digits or gets rounded without notice (integer division, MONEY, division scale, unsized NUMBER)|1/3, and a value with all digits|Cast before the division, and name digits
TYP-03|CWE-190|rely|T|all|Counter, ID or SUM runs over its type|Largest value, plus one|Larger type before it is reached, and an alarm on the way
TYP-04|CWE-704|rely|T|all|Text compared with number or date, so that the engine converts silently|Value 10 and 9, 0010, and a word|Same type on both sides, checked at the entrance
TYP-05|CWE-221|rely|T|all|Text is cut without error (short variable, ANSI_WARNINGS OFF, old sql_mode, default length 1 or 30)|Value one longer than the column|Name the length, and make cutting an error
TYP-06|CWE-176|rely|T|all|Characters get lost (varchar instead of nvarchar, utf8mb3, other collation, database in SQL_ASCII)|Name with other letters, and a symbol of 4 bytes|Unicode from end to end
TYP-07|CWE-178|rely|T|all|Compare depends on case, accent or trailing blanks in another way than the program|TAG1, tag1, and with a blank|Name the collation, and one rule for tag names
TYP-08|CWE-704|rely|T|all|Date depends on language or format of the session (01/02, DATEFORMAT, NLS_DATE_FORMAT)|Same script with another language|ISO format, or date type as parameter
TYP-09|none|rely|I|all|Column for a measured value without unit, or with two units|Two sources, one column|Unit in the table, checked against the tag
TYP-10|CWE-754|rely|T|MS MY OR LT|TRY_CAST, TRY_CONVERT, SAFE or CAST gives NULL or 0, and nobody looks|Word instead of a number|Count and store what could not be read
TYP-11|CWE-843|rely|T|LT|Column takes any type, because the engine does not enforce it|Word into a number column|STRICT table (SQLite 3.37 or later), or CHECK with typeof
NUL-01|CWE-697|rely|T|all|Compare with NULL by = or <>, so that nothing is ever found|Row with NULL|IS NULL, IS DISTINCT FROM, or a clear rule
NUL-02|CWE-697|rely|T|all|NOT IN with a list that can hold NULL, so that nothing is found|One NULL in the list|NOT EXISTS
NUL-03|CWE-682|rely|T|all|Aggregate leaves NULL out, so that average, sum or count is wrong|Lost sensor in the time|Count missing values, and show them
NUL-04|CWE-221|rely|T|all|Missing value is replaced by 0 or by the last one, and goes on as measured (ISNULL, COALESCE, NVL)|Sensor lost for one hour|Keep NULL with quality, or mark the replacement
NUL-05|CWE-754|rely|T|all|Joined text or sum gets NULL, because one part is NULL, or the opposite: empty text is NULL (Oracle)|One empty part|CONCAT, COALESCE with a rule, and a test on each engine
NUL-06|CWE-754|rely|T|all|CHECK lets NULL pass|Insert NULL|NOT NULL as well
LOG-01|CWE-670|rely|T|all|UPDATE or DELETE without WHERE, or with one that is always true|Count the rows on a copy first|Condition, count of expected rows, and roll back if it differs
LOG-02|CWE-783|rely|T|all|AND and OR mixed without brackets|Each combination|Brackets
LOG-03|CWE-1023|rely|T|all|Join without its full condition: too many rows, doubled sums|Count rows before and after|Join on the whole key. Tested with two partners
LOG-04|CWE-670|rely|T|all|Outer join turned into an inner one, by a condition in WHERE|Row without a partner|Condition into ON
LOG-05|CWE-1025|rely|T|all|Inner query names a column that only the outer one has, so that the condition is always true|Misspell it on purpose. No error?|Table name before each column
LOG-06|CWE-758|rely|T|all|TOP, LIMIT, FIRST or ROWNUM without a clear order, so that any row comes back|Two rows with the same time|ORDER BY down to a unique column. For Oracle, order first, then ROWNUM
LOG-07|CWE-193|rely|T|all|Time range includes its end twice or loses it (BETWEEN with time)|Value exactly at midnight, and at 23:59:59.998|From inclusive, until exclusive
LOG-08|CWE-682|rely|T|all|UNION removes rows that are really equal, or UNION ALL counts them twice|Two equal alarms|Choose on purpose, and write why
LOG-09|CWE-758|rely|T|MY LT|Grouped query shows a column that is not grouped, so that its value is by chance|Two different values in a group|Group it, or name MIN, MAX. ONLY_FULL_GROUP_BY on
LOG-10|CWE-682|rely|T|all|DISTINCT hides doubled rows of a wrong join|Leave it out, and count|Correct the join
LOG-11|CWE-670|rely|T|all|Recursive query without limit or protection against a loop|Row that points to itself|Limit of depth, and a list of visited rows
LOG-12|CWE-682|rely|T|all|Condition uses a function whose result changes in the statement or between rows (GETDATE, RAND, SYSDATE, now)|Run over a change of day|Read it once into a variable
LOG-13|CWE-682|rely|T|all|Window function with the default frame gives another running value than expected|Two rows with the same time|ROWS BETWEEN, written out
LOG-14|CWE-393|rely|I|all|Status set to success before the work is done, or no matter what happened|Make the step fail|Set it at the end, from the count of rows
TIM-01|CWE-682|rely|T|all|Local time without zone, so that one hour a year comes twice and one is missing|Values over both clock changes|UTC, with the zone stored beside it
TIM-02|CWE-221|rely|T|all|Time of arrival taken for time of measurement|Store and forward after an hour|Both columns, and order by the measured one
TIM-03|CWE-20|rely|T|all|Time in the future or far in the past accepted|Clock of the source wrong by a year|Limit for age, and a quality mark
TIM-04|CWE-197|rely|T|MS OR MY|Time is rounded and changes order (DATETIME to 3.33 ms, SMALLDATETIME to a minute, seconds only)|Two events within 2 ms|Type with enough digits, plus a counter
TIM-05|CWE-682|rely|T|all|Difference counts borders, and not time (DATEDIFF, months, leap day)|23:59 to 00:01, 31 January plus one month|Calculate in the smallest unit
TIM-06|CWE-190|rely|T|MS MY LT|Time type ends (TIMESTAMP in 2038, SMALLDATETIME in 2079, two-digit years)|One second later|Larger type
TRN-01|CWE-662|rely|T|all|Steps that belong together are not in one transaction|Stop it between them|One transaction, or a way to repeat it safely
TRN-02|CWE-460|rely|T|MS OR MY PG|Error leaves the transaction open, or half of it done|Error in the second step|Roll back on each way out. XACT_ABORT ON, or error branch
TRN-03|CWE-367|rely|T|all|Reads first, writes later, and somebody else was faster|Two sessions at the same time|One statement with the condition, row version, or lock (UPDLOCK, FOR UPDATE)
TRN-04|CWE-362|rely|T|all|Look whether it exists, then insert|Two sessions at the same time|Unique key, and handle its error. ON CONFLICT (PostgreSQL 9.5, SQLite 3.24) where it exists
TRN-05|CWE-662|rely|T|MS MY|Reads data that is not committed (NOLOCK, READ UNCOMMITTED), for a decision or a report that counts|Roll back while it reads|Snapshot, or accept waiting
TRN-06|CWE-362|rely|T|all|Isolation level differs from what the program believes, for example the default of the engine|Same two sessions on each engine|Name it in the code, and test it
TRN-07|CWE-833|rely|T|all|Two ways lock in another order, and block each other|Both at the same time, many times|Same order everywhere, short transactions, repeat after a deadlock
TRN-08|CWE-404|rely|T|all|Transaction stays open while it waits for a person, device or network|Open it, and watch log and locks grow|Never wait inside. Time limit for idle ones
TRN-09|CWE-696|rely|T|OR MY|Statement ends the transaction silently (DDL in Oracle and MySQL)|DDL in the middle, then roll back|DDL alone, with an own way back
TRN-10|CWE-696|rely|T|MS|Nested transaction believed: inner COMMIT saves nothing, inner ROLLBACK takes all|Inner rollback, then look|Savepoints
TRN-11|CWE-675|rely|T|all|Command or booking repeated after a time limit, and done twice|Cut the connection after COMMIT|Own key for each order, unique in the table
TRN-12|CWE-667|rely|T|all|Own lock is never released after an error (applock, advisory lock, status row)|End the session|Lock that ends with session or transaction
ERR-01|CWE-390|rely|T|all|Error caught and dropped (WHEN OTHERS THEN NULL, empty CATCH, CONTINUE HANDLER)|Make each step fail|Write it down, and pass it on
ERR-02|CWE-252|rely|T|all|Result of a step is not looked at (no rows, @@ROWCOUNT, SQL%ROWCOUNT, return code)|Condition that finds nothing|Compare with the expected number
ERR-03|CWE-755|rely|T|MY LT MS|Errors made to warnings (INSERT IGNORE, sql_mode without STRICT, OR IGNORE, ARITHABORT OFF)|Wrong value|Strict mode, for the whole server
ERR-04|CWE-460|rely|T|MS|Some errors do not reach the error branch (@@ERROR overwritten, compile errors in TRY)|Missing table inside|Test each kind. For old versions, save @@ERROR at once
ERR-05|CWE-209|expose|T|all|Error text shows names, statements or data to the user|Wrong value from outside|Own text outside, details in the log
ERR-06|CWE-390|rely|T|all|Script goes on after an error (sqlcmd without -b, psql without ON_ERROR_STOP, GO batches, mysql --force)|Error in the first part|Stop at the first error, and say so with the exit code
ERR-07|CWE-755|rely|T|all|Job fails, and nobody hears it|Let it fail|Alarm, and a look for jobs that did not run at all
SCH-01|CWE-694|rely|T|all|Table without a primary key|Insert the same row twice|Key. For historians, tag and time
SCH-02|CWE-1250|rely|T|all|Reference between tables is only in the program|Row without its parent|Foreign key. In SQLite, switch it on for each connection
SCH-03|CWE-20|rely|T|all|Limits, choices and formats are only in the program|Write the wrong value past the program|CHECK, or a trigger where CHECK does nothing (MySQL before 8.0.16)
SCH-04|CWE-754|rely|T|MS PG OR MY|Rule exists, and is not enforced (NOCHECK, NOT VALID, DISABLE, not trusted, NOT ENFORCED)|Look for rows that break it|Repair the rows, then enforce it
SCH-05|CWE-754|rely|T|all|Load or replication goes past rules and triggers (bulk load, session_replication_role, FOREIGN_KEY_CHECKS=0)|Load a wrong row|Check after each load, and switch on again
SCH-06|CWE-1188|rely|T|all|Default value looks like a real one (0, 1900-01-01, TRUE)|Leave the column out|No default, or one that everybody sees
SCH-07|CWE-459|rely|I|all|Delete goes on into other tables, or leaves rows behind (CASCADE)|Count in each table|Choose on purpose, and never for history
SCH-08|CWE-1250|rely|I|all|Same fact in two places|Change one of them|One source, and a check that compares
SCH-09|CWE-694|rely|T|all|Key can come twice, after a restore, merge or restart (IDENTITY, sequence, AUTO_INCREMENT before MySQL 8.0)|Restore, then insert|Set it after each restore, and test it
SCH-10|CWE-1093|rely|I|all|Generic table for everything (name, value) hides types and limits|Word as a limit|Typed columns, or rules for each name
TRG-01|CWE-754|rely|T|MS|Trigger expects one row, and a statement changes many|Change three rows at once|Work with the whole set
TRG-02|CWE-674|rely|T|all|Triggers call each other without end|One change, and look at the depth|Condition that ends it
TRG-03|CWE-390|rely|T|all|Error in a trigger stops data from the plant|Make the trigger fail while data arrives|Take what comes in first, and work on it later
TRG-04|CWE-1059|rely|I|all|Important effect is hidden in a trigger, for example a command to a device|List what each trigger touches|Write it where people look, and name it in the program
TRG-05|CWE-250|expose|I|all|Job or event runs as administrator, or belongs to a person who left|List owner and rights|Own account with few rights
TRG-06|CWE-362|rely|T|all|Job starts again while the last one still runs|Let it take longer than its interval|Lock, and an alarm
TRG-07|CWE-754|rely|T|all|Trigger is off, and nobody notices|Compare with the approved list|Check in the health job
MIG-01|none|rely|T|all|Change deletes a table, column or data without a way back|Run it on a copy, and go back|Save it first. Delete in a later change
MIG-02|CWE-662|rely|T|all|Change stops halfway, and cannot start again|Stop it at each step|Steps that can be repeated, or one transaction where the engine can
MIG-03|CWE-667|rely|T|all|Change locks a table that the plant writes into|Run it with load on a copy with real size|Online where the version can. Otherwise a window and buffer
MIG-04|CWE-1068|rely|I|all|Database differs from the scripts in the repository|Compare both|Bring the difference in as a change
MIG-05|CWE-439|rely|T|all|Program and database do not fit while the change runs|Old program with the new schema, and the other way|First add, then switch, then remove
MIG-06|CWE-754|rely|T|all|New rule is not checked against old rows|Wrong old row|Look first, repair, then enforce
MIG-07|CWE-1059|rely|I|all|Script has no name, reason, reviewer or number|Who changed it, and why?|Header, number, and pull request
MIG-08|CWE-439|rely|T|all|Script uses a feature that the target version does not have|Run it on the oldest version in use|Other way for this version, from the table of versions
RES-01|CWE-400|expose|T|all|Query from outside without a limit on rows, time or range|Largest range|Limit, time limit, pages
RES-02|CWE-1050|rely|T|all|One query for each row, in a loop or cursor|Hundred times the rows|One statement for the set
RES-03|CWE-1067|rely|T|all|Column in search or join has no index, or a function around it hides the index|Plan on a copy with real size|Index, or leave the column alone
RES-04|CWE-1089|rely|I|all|Many indexes that nobody uses slow down writing|Use since the last start|Remove one by one, with a way back
RES-05|CWE-770|rely|T|all|Table, log or history grows until the disk or edition is full (SQL Server Express: 10 GB, and 50 GB since 2025)|Days until full, from the growth of the last weeks|Keep for a set time, archive, alarm long before
RES-06|CWE-407|rely|T|PG OR MY MS|Regular expression or pattern from outside takes very long|Long text that almost fits|Fixed pattern, time limit
RES-07|CWE-1049|rely|T|all|Report runs on the database that the plant writes into|Report at peak, and look for lost values|Copy for reading
RES-08|CWE-770|rely|T|all|Connections are not given back|Thousand calls|Close on each way out, limit for each account
RES-09|CWE-404|rely|T|all|Temporary tables, cursors or handles stay open|Thousand calls in one session|Close and remove, also after an error
RES-10|CWE-405|rely|T|all|Good plan turns bad when values, statistics or version change|Rare and common value|Current statistics, and compare plans after an upgrade
RES-11|CWE-770|rely|T|all|Delete or update of millions of rows at once blocks and fills the log|Real size on a copy|Small parts
SAF-01|CWE-20|run|T|all|Setpoint, recipe or limit goes from a table to a controller without a range check|Value out of range, NULL, old one|CHECK in the table, check in the interface, and limit in the controller
SAF-02|CWE-862|expose|T|all|Everybody who can write into the table can command the plant|Write it with an office or report account|Own table and account for commands, with name, reason and approval
SAF-03|CWE-672|run|T|all|Command in a table is done again after a restart, restore or failover|Restore yesterday, and start|Number, end time, and a mark that it is done
SAF-04|CWE-672|rely|T|all|Old value looks like a new one|Stop the source. What does the query show?|Time and quality in each query for people or controllers
SAF-05|CWE-221|rely|T|all|Quality of the value is dropped (BAD, uncertain, simulated)|Value with bad quality|Take the quality along to the end
SAF-06|CWE-252|rely|T|all|No row, and the reader takes zero or the last value|Empty result|No row is a fault with its own reaction
SAF-07|CWE-636|rely|T|all|Database is away, and control or alarm waits for it|Stop the database|Control goes on without it, and values are buffered
SAF-08|CWE-778|rely|T|all|Alarm, trip or operator action can get lost or be filtered out|Thousand alarms at once|Count at the source and here
SAF-09|CWE-693|rely|I|all|Protection, interlock or trip limit depends on a database|Follow the value to the output|Keep it in the safety system. The functional safety person decides
SAF-10|CWE-662|rely|T|all|Recipe or set of parameters is read half old and half new|Change it while it is read|Version for the whole set, and a check sum
SAF-11|CWE-682|rely|T|all|Scaling, unit or offset is applied twice or not at all|Known value from sensor to screen|One place for it, and written down
SAF-12|CWE-221|rely|T|all|Averages, minimum or compressed values hide a peak that matters|One short peak|Keep the raw values for limits, and name the kind of value
AUD-01|CWE-778|expose|T|all|Change of a setpoint, recipe, right or limit leaves no record|Change it, and look for who, what, when, where and why|Audit of the engine, or history table
AUD-02|CWE-471|expose|T|all|People who are recorded can change or delete the record|Try it with an operator and a DBA account|Other owner, append only, copy to another system
AUD-03|CWE-778|expose|I|all|Record shows the account of the application, and not the person|Two people, one name|Pass the name on (session context, application name)
AUD-04|CWE-117|expose|T|all|Text from outside can fake a line in the log|Value with a line break|Fields instead of joined text
AUD-05|CWE-345|expose|T|all|Clock of the record can be set by the client|Client with a wrong clock|Time of the server, and the measured time beside it
AUD-06|CWE-459|rely|I|all|History is deleted too early, or never|Compare with the required time|Rule for each kind, and a proof that it ran
AUD-07|CWE-345|rely|T|all|Corrected value replaces the measured one|Correct one|Keep both, with name and reason
BAK-01|none|rely|T|all|Backup was never restored|Restore on another machine, and count|Restore test with date and name
BAK-02|CWE-754|rely|T|all|Backup misses parts: jobs, logins, links, keys, settings, files|Start the application on the restored copy|List of all parts, and one test
BAK-03|CWE-754|rely|T|all|Broken pages are not noticed|CHECKDB, amcheck, RMAN VALIDATE, integrity_check|Regular check, with alarm
BAK-04|CWE-1250|rely|T|all|Copy is behind, and someone decides on it|Stop the copying, and read|Show the delay, limit it
BAK-05|CWE-662|rely|T|all|After a failover, data is missing or written on both sides|Fail over on a test system|One writer, and a rule for what is lost
BAK-06|CWE-668|expose|I|all|Backup can be reached and deleted with the same account|Try it|Other account and place
CFG-01|CWE-693|expose|I|all|Setting that switches protection off stands in a script (sp_configure, ALTER SYSTEM, SET GLOBAL)|Compare with the approved baseline|Remove it from the script
CFG-02|CWE-668|expose|I|all|Server listens on all addresses, or on a port that nobody needs|List from another zone|Only the needed address, and a firewall
CFG-03|CWE-1188|expose|I|all|Default database, account or schema of the installation is still there|List them|Remove or lock
CFG-04|CWE-307|expose|I|all|No lock or delay after wrong passwords, for people and services|Read the setting. No guessing|Policy, without locking the service of the plant
CFG-05|CWE-758|rely|T|all|Result depends on session settings (ANSI_NULLS, QUOTED_IDENTIFIER, sql_mode, NLS, standard_conforming_strings)|Same call with the other setting|Name them in the code
CFG-06|CWE-439|rely|T|MS OR MY PG|Program and database use another compatibility level or mode than the tests|Read it on both|Same level, and test before it changes
EXT-01|CWE-89|run|T|all|Raw text in an ORM or query builder|Marker over the program|Parameter of the ORM
EXT-02|CWE-200|expose|T|all|Program sends all columns to the client (SELECT *)|Look at the answer|Name the columns
EXT-03|CWE-639|expose|T|all|Row is chosen by its ID alone, and nobody asks whose it is|ID of somebody else|Owner or area in the condition
EXT-04|CWE-915|expose|T|all|Program writes every field that comes in|Field for role or approval|List of fields that may be written
EXT-05|CWE-1236|run|T|all|Export begins with a sign that a spreadsheet runs|Value with = at the start|Write it as text
EXT-06|CWE-522|expose|I|all|Report, ODBC source, Access file or spreadsheet holds account and password|Open it with an editor|Login of the person, read only
EXT-07|CWE-94|run|I|all|Statement or template of a report can be changed by many|Who can write the folder?|Rights, and review like code
AIM-01|CWE-89|run|T|all|AI writes statements, and they run with rights to change|Question that leads to a DELETE, on a copy|Read only account, views, limits, and a person for changes
AIM-02|CWE-1427|run|T|all|Text in a row gives orders to an AI that reads it|Row with a harmless order and a marker|Data is data. AI without right to act on it
AIM-03|CWE-863|expose|T|all|AI sees more than the person who asks|Same question as two roles|Rights of the person, and row rules
AIM-04|CWE-682|rely|T|all|Statement of an AI runs, and answers another question|Known answers, with NULL, doubled and missing rows|Tests with known results before anybody relies on it
AIM-05|CWE-400|expose|T|all|AI agent repeats queries without limit|Loop in the lab|Limits for each account in the database
AIM-06|CWE-697|rely|T|PG MS OR MY|Vectors of two models or versions are mixed in one search|Same text, both models|Model and version in the row
QLT-01|CWE-1078|rely|I|all|Order of columns believed (SELECT *, INSERT without columns, ORDER BY 2)|Add a column on a copy|Name the columns
QLT-02|CWE-1121|rely|I|all|Procedure too long or too deep to test|Paths that no test reaches|Parts with one task
QLT-03|CWE-1106|rely|I|all|Numbers without meaning in the code (status 7, area 3)|Ask two people|Table or named value
QLT-04|CWE-561|rely|I|all|Code, table or column that nobody uses|Use over a full cycle, also yearly jobs|Mark, wait, remove
QLT-05|CWE-1041|rely|I|all|Same query copied into many places|Search for equal shapes|One view or function
QLT-06|CWE-1099|rely|I|all|Names that are reserved words, or that lie about type and unit|New version of the engine|Clear names
QLT-07|CWE-1116|rely|I|all|Comment or document says something else than the code|Compare|Correct the wrong one
QLT-08|none|rely|I|all|No test for a rule that matters|Break the rule. Does a test fail?|Test with known rows
OLD-01|CWE-1104|expose|I|all|Engine or driver gets no security updates any more|Version, compared with the table of dates|Plan with an owner. Until then: separated, few rights, watched
OLD-02|CWE-477|rely|T|MS OR|Old join signs *= and =*, or (+) mixed with JOIN|Row without partner, old and new way|LEFT JOIN, compared row by row
OLD-03|CWE-477|rely|I|MS OR PG|Types without a future (TEXT, NTEXT, IMAGE, LONG, LONG RAW, abstime)|Largest value|New type, with a test of all programs
OLD-04|CWE-477|rely|I|all|Removed or announced features (SET ROWCOUNT for changes, sp_addextendedproc, rules and defaults as objects, OIDs, query cache, GRANT that creates accounts)|Run the script on the target version|Way that works on both versions
OLD-05|CWE-1104|expose|I|all|Old access (DB-Library, OLE DB from Windows, ODBC of 32 bit, Jet and Access driver, old JDBC and Oracle client)|List what connects, with driver and TLS|Driver that both sides can. Otherwise a gateway
OLD-06|CWE-327|expose|I|all|Old account table from an upgrade (short password hashes, remote logins, SQL login from version 6.5)|List the method for each account|New password, account by account
OLD-07|CWE-439|rely|T|MS OR MY|Database runs in the compatibility mode of an older version|Which statements act differently?|Raise it on a copy, compare results and plans
OLD-08|CWE-758|rely|T|all|Depends on something that was never promised: order without ORDER BY, GROUP BY that sorted, zero dates|Same query on the new version|Write it out
OLD-09|CWE-439|rely|T|all|Code works around a fault that newer versions do not have, or needs one|Same test on both|Keep it with version and reason, or remove it
OLD-10|CWE-1104|rely|I|all|Embedded or bundled database of a product cannot be updated alone|Version inside of the product|Ask the maker. Do not change it on your own
IFC-01|CWE-20|run|T|all|Driver or bridge between plant and database takes any value (OPC to SQL, PLC to SQL, gateway, HMI binding)|Out of range, wrong type, NULL, bad quality, old time|Check at the entrance, with a place for refused values
IFC-02|CWE-252|rely|T|all|Interface says success, and the row is not there, or the other way round|Refuse the row, and compare both sides|Answer only after COMMIT, and count both sides
IFC-03|CWE-636|rely|T|all|Database is away, and the interface loses values, stops the plant, or sends all at once later|Away for a minute and an hour, then back|Buffer with limit and alarm, order kept, no old commands
IFC-04|CWE-675|rely|T|all|Message or file is taken twice, or never (queue, Service Broker, AQ, NOTIFY, CDC, import folder)|Same one twice, broken in the middle, wrong order|Own number, unique in the table, and a place for bad ones
IFC-05|CWE-20|run|T|all|Import trusts file, separator, coding, columns and size (CSV, XML, JSON, BULK INSERT, COPY, LOAD DATA, external tables)|Missing and swapped column, line break in a value, very large file|Load into a table for checking first
IFC-06|CWE-611|run|T|OR MS PG DB|XML from outside opens files or addresses|Reference to a harmless file in the lab|External entities off, newest parser
IFC-07|CWE-862|expose|T|all|Web interface on the database shows tables and procedures without a check (ORDS, PostgREST, OData, Data API, GraphQL)|Each object as each role, and without login|Name what is open. Everything else is closed
IFC-08|CWE-704|rely|T|all|Driver changes type, digits, time zone, or NULL on the way (ODBC, JDBC, OLE DB, ADO.NET, DB-API)|Edge values there and back|Table of types for this driver, and a test for each version
IFC-09|CWE-89|run|T|all|Driver builds the statement itself from text, although the program binds (client side prepare, escapes, old PHP and ODBC drivers)|Look at what arrives at the server|Bind on the server, or newer driver
IFC-10|CWE-1250|rely|T|all|Copy to another database differs (replication, ETL, CDC, linked table, sync of devices)|Change, delete and conflict on both sides|Count and compare on a schedule, with one leading side
IFC-11|CWE-439|rely|T|all|Interface breaks or shifts when a table changes|New, renamed and longer column|Fixed view or procedure as contract, with a version
IFC-12|CWE-522|expose|I|all|Interface keeps account and password in its settings, and has more rights than its task|Read its settings, and list its rights|Own account, only its objects, secret from a store
IFC-13|CWE-1427|run|T|all|AI tool server for a database gives every statement to the engine|Harmless write with an account that should only read|Named queries, read only account, limits, and a person for writing
IFC-14|CWE-668|expose|I|all|Nobody knows all that reads or writes this database|List from connections, jobs, links, drivers and programs|Interface list with owner, direction, zone and purpose
DIA-01|CWE-862|expose|T|AC LT FB EM|Whoever has the file has all the data, and rights are not enforced (Access, SQLite, DuckDB, dBase, SQL Server Compact, embedded Firebird)|Open the file with another program|Rights and encryption of the file, or a server
DIA-02|CWE-94|run|I|AC EM|File holds macros or code that starts with it (Access, FoxPro)|Look without starting it|Signed, trusted places, or taken out
DIA-03|CWE-667|rely|T|AC LT EM|Shared file on a network breaks or blocks (Access, SQLite, dBase, Paradox)|Cut the network while two write|A server, or one writer
DIA-04|CWE-1188|expose|I|FB SY MS OR IX DB|Well known first account of the installation still works (SYSDBA, dba, sa without password)|Compare with the list. One try, only outside of production|Change or lock it
DIA-05|CWE-89|run|T|FB DB IX SY HA TD SF|EXECUTE STATEMENT, EXECUTE IMMEDIATE, PREPARE or EXEC in a procedure takes joined text|Marker on a copy|Bound values, in the way of this engine
DIA-06|CWE-94|run|I|FB IX DB HA SY|External function or library of the server comes from outside and was never checked (UDF, UDR, DataBlade, XSJS)|List with file, maker and rights|Remove it, or signed and limited
DIA-07|CWE-269|expose|T|DB IX OR|Rights of the operating system become rights in the database (Db2, Informix, IBM i, Oracle OS login)|Account in the group, without login in the database|Own groups, few people, and a list
DIA-08|CWE-754|rely|T|DB IX|Table cannot be used after a load or change, until somebody finishes it (load pending, check pending, not logged)|Stop the load|Check after each load, and alarm
DIA-09|CWE-696|rely|T|SY FB IX DB|Transactions act differently by mode (chained or not, autocommit, dialect 1 and 3)|Same script in both modes|Name the mode in the script
DIA-10|CWE-754|rely|T|SF CL|Keys and foreign keys are only information, and are not enforced (Snowflake, Redshift, BigQuery, Databricks and others)|Insert the same key twice|Test for it after each load
DIA-11|CWE-250|expose|T|SF HA TD DB|Procedure or share gives the rights of its owner by default (Snowflake, HANA, Teradata, Db2 packages)|Call it with a simple role|Rights of the caller, or a small owner
DIA-12|CWE-668|expose|I|SF CL|Cloud storage, stage or share is open to more than needed|List who can read and write it|Named accounts, private way, end date
DIA-13|CWE-770|expose|T|SF CL|Query costs money or takes all slots without a limit|Full scan in a test account|Limits for each account, and an alarm
DIA-14|CWE-284|expose|T|ZE HI TS EM|Other way in goes past the SQL rules and rights (Btrieve API of Zen, native historian API, files, key-value access)|Write over the other way|Close it, or check there, too
DIA-15|CWE-221|rely|T|HI|Historian gives interpolated, averaged or last value, because the mode of the query is not named|Gap, step and lost sensor|Name mode, limit, interval and quality in each query
DIA-16|CWE-367|rely|T|TS HI|Same time and tags write over the old point, or make a second one (InfluxDB, TimescaleDB, others)|Same point twice, with another value|Rule for it, and a mark for corrections
DIA-17|CWE-459|rely|T|TS HI|Compression, retention or prepared averages drop or hide late values|Late value after a week|Rule for late values, and raw data for what counts
DIA-18|CWE-1250|rely|T|CL TS|Read comes from a copy that is not yet complete (Cassandra, Cosmos DB, CockroachDB, TiDB, clusters)|Write, then read at once elsewhere|Level of consistency named for each query
DIA-19|CWE-94|run|T|SF CL HA PG|Built scripts inside of the SQL language, in JavaScript, Python, Lua or R, take joined text|Marker on a copy|Bind, and few rights
"""
RULES, KIND, PROOF, REPAIR, FOR, INSPECTION = {}, {}, {}, {}, {}, set()
for _row in TABLE.strip().splitlines():
    _id, _cwe, _kind, _how, _for, _title, _proof, _repair = _row.split("|")
    _id = "SQL-" + _id
    RULES[_id], KIND[_id], PROOF[_id], REPAIR[_id], FOR[_id] = (_cwe, _title), _kind, _proof, _repair, _for.split()
    if _how == "I":
        INSPECTION.add(_id)


def page():
    esc = lambda x: x.replace("|", "\\|")
    out = ["# Checks", "", f"The {len(RULES)} checks the tools make by themselves. They are the fast part of the skill, not its scope: the full scope is `language-surface.md`.", "",
           "\"Inspection\" means that the line, setting or fact settles the question, and no test is needed. The marks behind a check name the databases where it matters most. Without a mark it is for all.", "",
           ", ".join(f"{k} = {v}" for k, v in ENGINES.items() if k != "all") + ".", "",
           "This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.", ""]
    for g, (name, serves) in GROUPS.items():
        out += [f"## {name}", "", f"For {serves}.", "", "| Check | Defect | How to prove it | Repair direction |", "|---|---|---|---|"]
        out += [f"| {r} | {esc(v[1])} ({v[0] if v[0] != 'none' else 'no CWE fits'}){'' if FOR[r] == ['all'] else ' [' + ' '.join(FOR[r]) + ']'} | {'Inspection. ' if r in INSPECTION else ''}{esc(PROOF[r])} | {esc(REPAIR[r])} |" for r, v in RULES.items() if r[4:7] == g]
        out.append("")
    out += ["## Conditions that must never come up in use", "", "They cross several checks. Ask for each one, and try it on a copy where that is possible.", "", "| Condition | How |", "|---|---|"]
    out += [f"| {esc(t)} | {'Try it on a copy or a real test database' if k == 'T' else 'A person answers'} |" for t, k in OWN]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    if "--write" in sys.argv:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "references", "checks.md"), "w", encoding="utf-8") as fh:
            fh.write(page())
    else:
        for r, v in RULES.items():
            print(f"{r}  {v[0]:<9} {KIND[r]:<7} {v[1]}")
    print(f"{len(RULES)} checks, {len(INSPECTION)} settled by reading, {len(RULES) - len(INSPECTION)} need a test")
