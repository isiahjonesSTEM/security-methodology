# Checks

The 237 checks the tools make by themselves. They are the fast part of the skill, not its scope: the full scope is `language-surface.md`.

"Inspection" means that the line, setting or fact settles the question, and no test is needed. The marks behind a check name the databases where it matters most. Without a mark it is for all.

MS = SQL Server, OR = Oracle, PG = PostgreSQL, MY = MySQL and MariaDB, LT = SQLite, DB = Db2, IX = Informix, HA = SAP HANA and MaxDB, SY = Sybase ASE, IQ and SQL Anywhere, FB = Firebird and InterBase, ZE = Actian Zen, Ingres, OpenEdge, AC = Access and Jet, EM = SQL Server Compact, LocalDB, dBase, FoxPro, Paradox, DuckDB, H2, HSQLDB, Derby, TD = Teradata, SF = Snowflake, CL = cloud warehouses and distributed databases, TS = time series databases, HI = historians, ST = streams.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.

## Statements built from text

For security, safety.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-INJ-01 | Statement built by joining text inside a procedure, trigger or job (EXEC, sp_executesql, EXECUTE, EXECUTE IMMEDIATE, DBMS_SQL, PREPARE) (CWE-89) | Value with a quote and a harmless marker, on a copy | Bound values. Where the version cannot bind, a checked list of values |
| SQL-INJ-02 | Statement built by joining text in a script, report, named query, ETL step or HMI (CWE-89) | Same, over that way in | Parameter of the tool, or a view and procedure |
| SQL-INJ-03 | Name of a table or column comes from outside (CWE-89) | Name with a quote, and a name of another table | Fixed list of names, then QUOTENAME, format %I, quote_ident or DBMS_ASSERT |
| SQL-INJ-04 | Sort order, direction, TOP or LIMIT comes from outside as text (CWE-89) | Value that is no column and no number | Fixed list, or whole number with a limit |
| SQL-INJ-05 | Stored value is used later to build a statement (CWE-89) | Save the marker first, then run the job that uses it | Bind it there, too. Stored data is outside data |
| SQL-INJ-06 | Quotes are doubled by hand instead of binding (CWE-89) | Other character set, backslash, value cut at the end | Bound values |
| SQL-INJ-07 | Quoting function result is cut, because the variable is too short, or NULL, because the name is longer than 128 (CWE-89) [MS] | Name of 128 characters full of closing brackets, and one of 129 | Variable for the longest result, and a check for NULL |
| SQL-INJ-08 | List of values passed as one text and joined into IN (CWE-89) | Value with a comma and a quote | Table parameter, array, JSON or split function |
| SQL-INJ-09 | Wildcards in LIKE come from outside (CWE-155) | Percent sign alone | Escape them, and name ESCAPE |
| SQL-INJ-10 | Text for another server built by joining (OPENQUERY, linked server, dblink, FDW, FEDERATED) (CWE-89) [MS PG OR MY] | Marker over the link | Bound call at the other side (EXEC ... AT, sp_executesql there) |
| SQL-INJ-11 | XPath or JSON path built by joining (CWE-643) | Path with a quote | Variable inside of the path (sql:variable, passing) |
| SQL-INJ-12 | Text from a table or file is run as script (sqlcmd :r, \i, @file, SOURCE, psql \gexec) (CWE-94) | Inspection. Read who can write the source | Signed scripts from the repository only |

## Accounts and rights

For security, safety.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-PRV-01 | Application, service, historian or HMI connects as administrator (sa, sysadmin, db_owner, postgres, SYSTEM, root) (CWE-250) | Inspection. List what this account can do | Own account with the rights that its statements need |
| SQL-PRV-02 | Right given to everybody (PUBLIC, guest, anonymous, %) (CWE-732) | Inspection. Try it with a new account that has no rights | Take it back, and give it to a role |
| SQL-PRV-03 | Right that lets somebody get more rights (CONTROL, IMPERSONATE, ALTER ANY, CREATEROLE, GRANT ANY, SUPER, membership of file and program roles) (CWE-269) | Inspection. Follow it to the end on a copy | Take it back, or name who decided it |
| SQL-PRV-04 | Right can be passed on (WITH GRANT OPTION, WITH ADMIN OPTION) (CWE-269) | Inspection. Pass it on with a test account | Leave it out |
| SQL-PRV-05 | Right on a whole schema, database or ALL instead of the objects that are needed (CWE-732) | Inspection. Compare with the statements that really run | Name the objects and actions |
| SQL-PRV-06 | Right given to a person or an account that is not used any more (CWE-284) | Inspection. List accounts without owner or use | Roles only, and remove the rest |
| SQL-PRV-07 | Shared account for people (CWE-287) | Inspection. Two people, one name in the record | One account for each person and service |
| SQL-PRV-08 | New objects get rights by default (default privileges, schema owner, ownership of the database) (CWE-732) [MS PG OR] | Create a table, and read it with another account | Set defaults on purpose, and test them |
| SQL-PRV-09 | DENY, REVOKE or a role does not do what the script believes, for example because of an owner or a second role (CWE-863) | Try with the real account | Test for each role in the script |
| SQL-PRV-10 | Everybody may create objects in a shared schema (public before PostgreSQL 15, dbo) (CWE-732) [PG MS] | Inspection. Create one with a simple account | Take the right back |
| SQL-PRV-11 | Row rules are missing or can be passed (owner, BYPASSRLS, view, error text, backup) (CWE-862) [PG MS OR] | Same query as each role | FORCE for the owner, and a test for each role |

## Code that runs with the rights of somebody else

For security.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-DEF-01 | Procedure runs as its owner or a fixed user, and its owner is an administrator (SECURITY DEFINER, EXECUTE AS, AUTHID DEFINER, SQL SECURITY DEFINER) (CWE-250) | Call it with a simple account, and list what it reaches | Owner with few rights, or rights of the caller |
| SQL-DEF-02 | Such code does not fix where names are looked up (search_path, unqualified names) (CWE-426) [PG OR] | Object with the same name in a schema of the caller | Fix search_path, and name the schema everywhere |
| SQL-DEF-03 | Such code builds a statement from its parameters (CWE-89) | Marker, called with a simple account | Bind, and check names |
| SQL-DEF-04 | Impersonation is not ended after an error (EXECUTE AS without REVERT, SET ROLE) (CWE-266) [MS PG] | Make it fail, then ask who you are | End it on every way out, also in the error branch |
| SQL-DEF-05 | Database is trusted by the server, or databases share an owner chain (TRUSTWORTHY, cross db ownership chaining) (CWE-250) [MS] | Inspection. Reach another database with a simple account | Switch off. Sign the module with a certificate |
| SQL-DEF-06 | View shows more than the caller may see, because it runs as its owner (CWE-863) [PG MY MS] | Read as a simple account | security_invoker (PostgreSQL 15 or later), or row rules inside of the view |

## Ways out of the database

For security, safety.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-OUT-01 | Database starts programs of the operating system (xp_cmdshell, COPY ... PROGRAM, external procedures and jobs, sys_exec) (CWE-78) | List what is on, and who can reach it | Switch off. A service outside does this work |
| SQL-OUT-02 | Database reads or writes files, with a name that can come from outside (BULK INSERT, OPENROWSET, COPY, LOAD_FILE, INTO OUTFILE, UTL_FILE, ATTACH) (CWE-22) | Name outside of the allowed folder | Fixed folder, fixed names, own account |
| SQL-OUT-03 | Own compiled code runs inside of the server (CLR, C functions, Java, plpython3u, R, load_extension) (CWE-94) | Inspection. Who made it, which rights, is it signed | Signed, smallest rights, or outside of the server |
| SQL-OUT-04 | Database calls web addresses or other servers (UTL_HTTP, sp_OACreate, sp_invoke_external_rest_endpoint, pg_net) (CWE-918) [MS OR PG] | Address that is not on the list | Fixed list of targets, or switched off |
| SQL-OUT-05 | Link to another database uses a stored or strong account (CWE-522) [MS OR PG MY] | Inspection. What can a simple account do over the link? | Own account for each caller, read only, no RPC |
| SQL-OUT-06 | Link crosses a zone, for example from the business network into control (CWE-668) | Inspection. Compare with the zone plan | Copy over the DMZ, from the more trusted side |
| SQL-OUT-07 | Data sent out by mail, file or report without limits (Database Mail, UTL_SMTP, export jobs) (CWE-200) [MS OR] | Who can start it, with which data? | Fixed receivers and content |
| SQL-OUT-08 | Dangerous surface switched on and not used (Ole Automation, ad hoc queries, agents, sample databases, extensions) (CWE-749) | Inspection. Compare with the statements that really run | Switch off, and keep it on the list |

## Secrets

For security.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-SEC-01 | Password in a script, job, link, report, connection text, comment or migration (CWE-798) | Inspection. Search the history of the repository, too | Change it, then take it from a store |
| SQL-SEC-02 | Passwords of the application stored readable or reversible (CWE-256) | Inspection. Look at the column on a copy | Slow hash with salt, made outside of the database |
| SQL-SEC-03 | Passwords hashed with a fast or old function (MD5, SHA1, HASHBYTES, PASSWORD) (CWE-916) | Inspection. Same password twice, same result? | Slow hash with salt. Change at next login |
| SQL-SEC-04 | Secret or key lands in log, plan, trace, error text or history (CWE-532) | Run it, and search the logs | Bound values, and statements kept out of the history |
| SQL-SEC-05 | Key stands beside the data that it protects (CWE-321) | Inspection. Restore the backup alone. Is it readable? | Key outside of the database |
| SQL-SEC-06 | Empty, default or never changed password (CWE-1391) | Inspection. Compare with the list of defaults. No guessing | Change it, and lock what is not needed |
| SQL-SEC-07 | Personal data or recipes copied to test, reports or AI without need (CWE-359) | Inspection. Search columns by name and content | Leave out, mask, or make invented data |

## Encryption and login

For security.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-CRY-01 | Connection without encryption allowed (CWE-319) [MS PG OR MY] | Connect without it | Server refuses it (Force Encryption, hostssl, REQUIRE SSL, TCPS) |
| SQL-CRY-02 | Client encrypts, and does not check the certificate (TrustServerCertificate, sslmode=require) (CWE-295) [MS PG OR MY] | Certificate of somebody else in the lab | verify-full, or a trusted certificate. For old drivers, a gateway |
| SQL-CRY-03 | Login without password from the network, or trust by address (trust in pg_hba, remote OS login) (CWE-287) [PG OR MY] | Inspection. Connect from an address that should not | Real login for each line |
| SQL-CRY-04 | Old login method or cipher (SQL login over TLS 1.0, md5, mysql_old_password, mysql_native_password, 10G verifier) (CWE-327) | Inspection. List accounts and their method | New method, account by account. Name clients that cannot |
| SQL-CRY-05 | Weak function for data (DES, RC4, ECB, DBMS_OBFUSCATION_TOOLKIT, AES_ENCRYPT with default mode) (CWE-327) | Inspection. Same text twice, same result? | AES with an authenticated mode, or in the application |
| SQL-CRY-06 | Backup, export or file of the database is not protected (CWE-311) | Inspection. Open the file with an editor | Encrypted, with the key stored elsewhere and a tested restore |

## Types, units and conversion

For safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-TYP-01 | Money, energy, batch amounts or limits kept in binary floating point and compared or summed (CWE-1339) | 0.1 ten times, compared with 1 | NUMERIC with fixed digits. For measured values, a range |
| SQL-TYP-02 | Number loses digits or gets rounded without notice (integer division, MONEY, division scale, unsized NUMBER) (CWE-197) | 1/3, and a value with all digits | Cast before the division, and name digits |
| SQL-TYP-03 | Counter, ID or SUM runs over its type (CWE-190) | Largest value, plus one | Larger type before it is reached, and an alarm on the way |
| SQL-TYP-04 | Text compared with number or date, so that the engine converts silently (CWE-704) | Value 10 and 9, 0010, and a word | Same type on both sides, checked at the entrance |
| SQL-TYP-05 | Text is cut without error (short variable, ANSI_WARNINGS OFF, old sql_mode, default length 1 or 30) (CWE-221) | Value one longer than the column | Name the length, and make cutting an error |
| SQL-TYP-06 | Characters get lost (varchar instead of nvarchar, utf8mb3, other collation, database in SQL_ASCII) (CWE-176) | Name with other letters, and a symbol of 4 bytes | Unicode from end to end |
| SQL-TYP-07 | Compare depends on case, accent or trailing blanks in another way than the program (CWE-178) | TAG1, tag1, and with a blank | Name the collation, and one rule for tag names |
| SQL-TYP-08 | Date depends on language or format of the session (01/02, DATEFORMAT, NLS_DATE_FORMAT) (CWE-704) | Same script with another language | ISO format, or date type as parameter |
| SQL-TYP-09 | Column for a measured value without unit, or with two units (no CWE fits) | Inspection. Two sources, one column | Unit in the table, checked against the tag |
| SQL-TYP-10 | TRY_CAST, TRY_CONVERT, SAFE or CAST gives NULL or 0, and nobody looks (CWE-754) [MS MY OR LT] | Word instead of a number | Count and store what could not be read |
| SQL-TYP-11 | Column takes any type, because the engine does not enforce it (CWE-843) [LT] | Word into a number column | STRICT table (SQLite 3.37 or later), or CHECK with typeof |

## Missing values

For safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-NUL-01 | Compare with NULL by = or <>, so that nothing is ever found (CWE-697) | Row with NULL | IS NULL, IS DISTINCT FROM, or a clear rule |
| SQL-NUL-02 | NOT IN with a list that can hold NULL, so that nothing is found (CWE-697) | One NULL in the list | NOT EXISTS |
| SQL-NUL-03 | Aggregate leaves NULL out, so that average, sum or count is wrong (CWE-682) | Lost sensor in the time | Count missing values, and show them |
| SQL-NUL-04 | Missing value is replaced by 0 or by the last one, and goes on as measured (ISNULL, COALESCE, NVL) (CWE-221) | Sensor lost for one hour | Keep NULL with quality, or mark the replacement |
| SQL-NUL-05 | Joined text or sum gets NULL, because one part is NULL, or the opposite: empty text is NULL (Oracle) (CWE-754) | One empty part | CONCAT, COALESCE with a rule, and a test on each engine |
| SQL-NUL-06 | CHECK lets NULL pass (CWE-754) | Insert NULL | NOT NULL as well |

## Wrong result

For safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-LOG-01 | UPDATE or DELETE without WHERE, or with one that is always true (CWE-670) | Count the rows on a copy first | Condition, count of expected rows, and roll back if it differs |
| SQL-LOG-02 | AND and OR mixed without brackets (CWE-783) | Each combination | Brackets |
| SQL-LOG-03 | Join without its full condition: too many rows, doubled sums (CWE-1023) | Count rows before and after | Join on the whole key. Tested with two partners |
| SQL-LOG-04 | Outer join turned into an inner one, by a condition in WHERE (CWE-670) | Row without a partner | Condition into ON |
| SQL-LOG-05 | Inner query names a column that only the outer one has, so that the condition is always true (CWE-1025) | Misspell it on purpose. No error? | Table name before each column |
| SQL-LOG-06 | TOP, LIMIT, FIRST or ROWNUM without a clear order, so that any row comes back (CWE-758) | Two rows with the same time | ORDER BY down to a unique column. For Oracle, order first, then ROWNUM |
| SQL-LOG-07 | Time range includes its end twice or loses it (BETWEEN with time) (CWE-193) | Value exactly at midnight, and at 23:59:59.998 | From inclusive, until exclusive |
| SQL-LOG-08 | UNION removes rows that are really equal, or UNION ALL counts them twice (CWE-682) | Two equal alarms | Choose on purpose, and write why |
| SQL-LOG-09 | Grouped query shows a column that is not grouped, so that its value is by chance (CWE-758) [MY LT] | Two different values in a group | Group it, or name MIN, MAX. ONLY_FULL_GROUP_BY on |
| SQL-LOG-10 | DISTINCT hides doubled rows of a wrong join (CWE-682) | Leave it out, and count | Correct the join |
| SQL-LOG-11 | Recursive query without limit or protection against a loop (CWE-670) | Row that points to itself | Limit of depth, and a list of visited rows |
| SQL-LOG-12 | Condition uses a function whose result changes in the statement or between rows (GETDATE, RAND, SYSDATE, now) (CWE-682) | Run over a change of day | Read it once into a variable |
| SQL-LOG-13 | Window function with the default frame gives another running value than expected (CWE-682) | Two rows with the same time | ROWS BETWEEN, written out |
| SQL-LOG-14 | Status set to success before the work is done, or no matter what happened (CWE-393) | Inspection. Make the step fail | Set it at the end, from the count of rows |

## Time

For safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-TIM-01 | Local time without zone, so that one hour a year comes twice and one is missing (CWE-682) | Values over both clock changes | UTC, with the zone stored beside it |
| SQL-TIM-02 | Time of arrival taken for time of measurement (CWE-221) | Store and forward after an hour | Both columns, and order by the measured one |
| SQL-TIM-03 | Time in the future or far in the past accepted (CWE-20) | Clock of the source wrong by a year | Limit for age, and a quality mark |
| SQL-TIM-04 | Time is rounded and changes order (DATETIME to 3.33 ms, SMALLDATETIME to a minute, seconds only) (CWE-197) [MS OR MY] | Two events within 2 ms | Type with enough digits, plus a counter |
| SQL-TIM-05 | Difference counts borders, and not time (DATEDIFF, months, leap day) (CWE-682) | 23:59 to 00:01, 31 January plus one month | Calculate in the smallest unit |
| SQL-TIM-06 | Time type ends (TIMESTAMP in 2038, SMALLDATETIME in 2079, two-digit years) (CWE-190) [MS MY LT] | One second later | Larger type |

## Transactions and several users

For safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-TRN-01 | Steps that belong together are not in one transaction (CWE-662) | Stop it between them | One transaction, or a way to repeat it safely |
| SQL-TRN-02 | Error leaves the transaction open, or half of it done (CWE-460) [MS OR MY PG] | Error in the second step | Roll back on each way out. XACT_ABORT ON, or error branch |
| SQL-TRN-03 | Reads first, writes later, and somebody else was faster (CWE-367) | Two sessions at the same time | One statement with the condition, row version, or lock (UPDLOCK, FOR UPDATE) |
| SQL-TRN-04 | Look whether it exists, then insert (CWE-362) | Two sessions at the same time | Unique key, and handle its error. ON CONFLICT (PostgreSQL 9.5, SQLite 3.24) where it exists |
| SQL-TRN-05 | Reads data that is not committed (NOLOCK, READ UNCOMMITTED), for a decision or a report that counts (CWE-662) [MS MY] | Roll back while it reads | Snapshot, or accept waiting |
| SQL-TRN-06 | Isolation level differs from what the program believes, for example the default of the engine (CWE-362) | Same two sessions on each engine | Name it in the code, and test it |
| SQL-TRN-07 | Two ways lock in another order, and block each other (CWE-833) | Both at the same time, many times | Same order everywhere, short transactions, repeat after a deadlock |
| SQL-TRN-08 | Transaction stays open while it waits for a person, device or network (CWE-404) | Open it, and watch log and locks grow | Never wait inside. Time limit for idle ones |
| SQL-TRN-09 | Statement ends the transaction silently (DDL in Oracle and MySQL) (CWE-696) [OR MY] | DDL in the middle, then roll back | DDL alone, with an own way back |
| SQL-TRN-10 | Nested transaction believed: inner COMMIT saves nothing, inner ROLLBACK takes all (CWE-696) [MS] | Inner rollback, then look | Savepoints |
| SQL-TRN-11 | Command or booking repeated after a time limit, and done twice (CWE-675) | Cut the connection after COMMIT | Own key for each order, unique in the table |
| SQL-TRN-12 | Own lock is never released after an error (applock, advisory lock, status row) (CWE-667) | End the session | Lock that ends with session or transaction |

## Errors

For safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-ERR-01 | Error caught and dropped (WHEN OTHERS THEN NULL, empty CATCH, CONTINUE HANDLER) (CWE-390) | Make each step fail | Write it down, and pass it on |
| SQL-ERR-02 | Result of a step is not looked at (no rows, @@ROWCOUNT, SQL%ROWCOUNT, return code) (CWE-252) | Condition that finds nothing | Compare with the expected number |
| SQL-ERR-03 | Errors made to warnings (INSERT IGNORE, sql_mode without STRICT, OR IGNORE, ARITHABORT OFF) (CWE-755) [MY LT MS] | Wrong value | Strict mode, for the whole server |
| SQL-ERR-04 | Some errors do not reach the error branch (@@ERROR overwritten, compile errors in TRY) (CWE-460) [MS] | Missing table inside | Test each kind. For old versions, save @@ERROR at once |
| SQL-ERR-05 | Error text shows names, statements or data to the user (CWE-209) | Wrong value from outside | Own text outside, details in the log |
| SQL-ERR-06 | Script goes on after an error (sqlcmd without -b, psql without ON_ERROR_STOP, GO batches, mysql --force) (CWE-390) | Error in the first part | Stop at the first error, and say so with the exit code |
| SQL-ERR-07 | Job fails, and nobody hears it (CWE-755) | Let it fail | Alarm, and a look for jobs that did not run at all |

## Tables, keys and rules

For safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-SCH-01 | Table without a primary key (CWE-694) | Insert the same row twice | Key. For historians, tag and time |
| SQL-SCH-02 | Reference between tables is only in the program (CWE-1250) | Row without its parent | Foreign key. In SQLite, switch it on for each connection |
| SQL-SCH-03 | Limits, choices and formats are only in the program (CWE-20) | Write the wrong value past the program | CHECK, or a trigger where CHECK does nothing (MySQL before 8.0.16) |
| SQL-SCH-04 | Rule exists, and is not enforced (NOCHECK, NOT VALID, DISABLE, not trusted, NOT ENFORCED) (CWE-754) [MS PG OR MY] | Look for rows that break it | Repair the rows, then enforce it |
| SQL-SCH-05 | Load or replication goes past rules and triggers (bulk load, session_replication_role, FOREIGN_KEY_CHECKS=0) (CWE-754) | Load a wrong row | Check after each load, and switch on again |
| SQL-SCH-06 | Default value looks like a real one (0, 1900-01-01, TRUE) (CWE-1188) | Leave the column out | No default, or one that everybody sees |
| SQL-SCH-07 | Delete goes on into other tables, or leaves rows behind (CASCADE) (CWE-459) | Inspection. Count in each table | Choose on purpose, and never for history |
| SQL-SCH-08 | Same fact in two places (CWE-1250) | Inspection. Change one of them | One source, and a check that compares |
| SQL-SCH-09 | Key can come twice, after a restore, merge or restart (IDENTITY, sequence, AUTO_INCREMENT before MySQL 8.0) (CWE-694) | Restore, then insert | Set it after each restore, and test it |
| SQL-SCH-10 | Generic table for everything (name, value) hides types and limits (CWE-1093) | Inspection. Word as a limit | Typed columns, or rules for each name |

## Triggers, jobs and events

For safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-TRG-01 | Trigger expects one row, and a statement changes many (CWE-754) [MS] | Change three rows at once | Work with the whole set |
| SQL-TRG-02 | Triggers call each other without end (CWE-674) | One change, and look at the depth | Condition that ends it |
| SQL-TRG-03 | Error in a trigger stops data from the plant (CWE-390) | Make the trigger fail while data arrives | Take what comes in first, and work on it later |
| SQL-TRG-04 | Important effect is hidden in a trigger, for example a command to a device (CWE-1059) | Inspection. List what each trigger touches | Write it where people look, and name it in the program |
| SQL-TRG-05 | Job or event runs as administrator, or belongs to a person who left (CWE-250) | Inspection. List owner and rights | Own account with few rights |
| SQL-TRG-06 | Job starts again while the last one still runs (CWE-362) | Let it take longer than its interval | Lock, and an alarm |
| SQL-TRG-07 | Trigger is off, and nobody notices (CWE-754) | Compare with the approved list | Check in the health job |

## Changes to the database

For quality, safety.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-MIG-01 | Change deletes a table, column or data without a way back (no CWE fits) | Run it on a copy, and go back | Save it first. Delete in a later change |
| SQL-MIG-02 | Change stops halfway, and cannot start again (CWE-662) | Stop it at each step | Steps that can be repeated, or one transaction where the engine can |
| SQL-MIG-03 | Change locks a table that the plant writes into (CWE-667) | Run it with load on a copy with real size | Online where the version can. Otherwise a window and buffer |
| SQL-MIG-04 | Database differs from the scripts in the repository (CWE-1068) | Inspection. Compare both | Bring the difference in as a change |
| SQL-MIG-05 | Program and database do not fit while the change runs (CWE-439) | Old program with the new schema, and the other way | First add, then switch, then remove |
| SQL-MIG-06 | New rule is not checked against old rows (CWE-754) | Wrong old row | Look first, repair, then enforce |
| SQL-MIG-07 | Script has no name, reason, reviewer or number (CWE-1059) | Inspection. Who changed it, and why? | Header, number, and pull request |
| SQL-MIG-08 | Script uses a feature that the target version does not have (CWE-439) | Run it on the oldest version in use | Other way for this version, from the table of versions |

## Load, size and speed

For safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-RES-01 | Query from outside without a limit on rows, time or range (CWE-400) | Largest range | Limit, time limit, pages |
| SQL-RES-02 | One query for each row, in a loop or cursor (CWE-1050) | Hundred times the rows | One statement for the set |
| SQL-RES-03 | Column in search or join has no index, or a function around it hides the index (CWE-1067) | Plan on a copy with real size | Index, or leave the column alone |
| SQL-RES-04 | Many indexes that nobody uses slow down writing (CWE-1089) | Inspection. Use since the last start | Remove one by one, with a way back |
| SQL-RES-05 | Table, log or history grows until the disk or edition is full (SQL Server Express: 10 GB, and 50 GB since 2025) (CWE-770) | Days until full, from the growth of the last weeks | Keep for a set time, archive, alarm long before |
| SQL-RES-06 | Regular expression or pattern from outside takes very long (CWE-407) [PG OR MY MS] | Long text that almost fits | Fixed pattern, time limit |
| SQL-RES-07 | Report runs on the database that the plant writes into (CWE-1049) | Report at peak, and look for lost values | Copy for reading |
| SQL-RES-08 | Connections are not given back (CWE-770) | Thousand calls | Close on each way out, limit for each account |
| SQL-RES-09 | Temporary tables, cursors or handles stay open (CWE-404) | Thousand calls in one session | Close and remove, also after an error |
| SQL-RES-10 | Good plan turns bad when values, statistics or version change (CWE-405) | Rare and common value | Current statistics, and compare plans after an upgrade |
| SQL-RES-11 | Delete or update of millions of rows at once blocks and fills the log (CWE-770) | Real size on a copy | Small parts |

## Process and safety

For safety.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-SAF-01 | Setpoint, recipe or limit goes from a table to a controller without a range check (CWE-20) | Value out of range, NULL, old one | CHECK in the table, check in the interface, and limit in the controller |
| SQL-SAF-02 | Everybody who can write into the table can command the plant (CWE-862) | Write it with an office or report account | Own table and account for commands, with name, reason and approval |
| SQL-SAF-03 | Command in a table is done again after a restart, restore or failover (CWE-672) | Restore yesterday, and start | Number, end time, and a mark that it is done |
| SQL-SAF-04 | Old value looks like a new one (CWE-672) | Stop the source. What does the query show? | Time and quality in each query for people or controllers |
| SQL-SAF-05 | Quality of the value is dropped (BAD, uncertain, simulated) (CWE-221) | Value with bad quality | Take the quality along to the end |
| SQL-SAF-06 | No row, and the reader takes zero or the last value (CWE-252) | Empty result | No row is a fault with its own reaction |
| SQL-SAF-07 | Database is away, and control or alarm waits for it (CWE-636) | Stop the database | Control goes on without it, and values are buffered |
| SQL-SAF-08 | Alarm, trip or operator action can get lost or be filtered out (CWE-778) | Thousand alarms at once | Count at the source and here |
| SQL-SAF-09 | Protection, interlock or trip limit depends on a database (CWE-693) | Inspection. Follow the value to the output | Keep it in the safety system. The functional safety person decides |
| SQL-SAF-10 | Recipe or set of parameters is read half old and half new (CWE-662) | Change it while it is read | Version for the whole set, and a check sum |
| SQL-SAF-11 | Scaling, unit or offset is applied twice or not at all (CWE-682) | Known value from sensor to screen | One place for it, and written down |
| SQL-SAF-12 | Averages, minimum or compressed values hide a peak that matters (CWE-221) | One short peak | Keep the raw values for limits, and name the kind of value |

## History and proof

For traceability, security.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-AUD-01 | Change of a setpoint, recipe, right or limit leaves no record (CWE-778) | Change it, and look for who, what, when, where and why | Audit of the engine, or history table |
| SQL-AUD-02 | People who are recorded can change or delete the record (CWE-471) | Try it with an operator and a DBA account | Other owner, append only, copy to another system |
| SQL-AUD-03 | Record shows the account of the application, and not the person (CWE-778) | Inspection. Two people, one name | Pass the name on (session context, application name) |
| SQL-AUD-04 | Text from outside can fake a line in the log (CWE-117) | Value with a line break | Fields instead of joined text |
| SQL-AUD-05 | Clock of the record can be set by the client (CWE-345) | Client with a wrong clock | Time of the server, and the measured time beside it |
| SQL-AUD-06 | History is deleted too early, or never (CWE-459) | Inspection. Compare with the required time | Rule for each kind, and a proof that it ran |
| SQL-AUD-07 | Corrected value replaces the measured one (CWE-345) | Correct one | Keep both, with name and reason |

## Backup, copy and return

For safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-BAK-01 | Backup was never restored (no CWE fits) | Restore on another machine, and count | Restore test with date and name |
| SQL-BAK-02 | Backup misses parts: jobs, logins, links, keys, settings, files (CWE-754) | Start the application on the restored copy | List of all parts, and one test |
| SQL-BAK-03 | Broken pages are not noticed (CWE-754) | CHECKDB, amcheck, RMAN VALIDATE, integrity_check | Regular check, with alarm |
| SQL-BAK-04 | Copy is behind, and someone decides on it (CWE-1250) | Stop the copying, and read | Show the delay, limit it |
| SQL-BAK-05 | After a failover, data is missing or written on both sides (CWE-662) | Fail over on a test system | One writer, and a rule for what is lost |
| SQL-BAK-06 | Backup can be reached and deleted with the same account (CWE-668) | Inspection. Try it | Other account and place |

## Settings that the code depends on

For security, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-CFG-01 | Setting that switches protection off stands in a script (sp_configure, ALTER SYSTEM, SET GLOBAL) (CWE-693) | Inspection. Compare with the approved baseline | Remove it from the script |
| SQL-CFG-02 | Server listens on all addresses, or on a port that nobody needs (CWE-668) | Inspection. List from another zone | Only the needed address, and a firewall |
| SQL-CFG-03 | Default database, account or schema of the installation is still there (CWE-1188) | Inspection. List them | Remove or lock |
| SQL-CFG-04 | No lock or delay after wrong passwords, for people and services (CWE-307) | Inspection. Read the setting. No guessing | Policy, without locking the service of the plant |
| SQL-CFG-05 | Result depends on session settings (ANSI_NULLS, QUOTED_IDENTIFIER, sql_mode, NLS, standard_conforming_strings) (CWE-758) | Same call with the other setting | Name them in the code |
| SQL-CFG-06 | Program and database use another compatibility level or mode than the tests (CWE-439) [MS OR MY PG] | Read it on both | Same level, and test before it changes |

## SQL inside of other code and tools

For security, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-EXT-01 | Raw text in an ORM or query builder (CWE-89) | Marker over the program | Parameter of the ORM |
| SQL-EXT-02 | Program sends all columns to the client (SELECT *) (CWE-200) | Look at the answer | Name the columns |
| SQL-EXT-03 | Row is chosen by its ID alone, and nobody asks whose it is (CWE-639) | ID of somebody else | Owner or area in the condition |
| SQL-EXT-04 | Program writes every field that comes in (CWE-915) | Field for role or approval | List of fields that may be written |
| SQL-EXT-05 | Export begins with a sign that a spreadsheet runs (CWE-1236) | Value with = at the start | Write it as text |
| SQL-EXT-06 | Report, ODBC source, Access file or spreadsheet holds account and password (CWE-522) | Inspection. Open it with an editor | Login of the person, read only |
| SQL-EXT-07 | Statement or template of a report can be changed by many (CWE-94) | Inspection. Who can write the folder? | Rights, and review like code |

## AI and the database

For security, safety.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-AIM-01 | AI writes statements, and they run with rights to change (CWE-89) | Question that leads to a DELETE, on a copy | Read only account, views, limits, and a person for changes |
| SQL-AIM-02 | Text in a row gives orders to an AI that reads it (CWE-1427) | Row with a harmless order and a marker | Data is data. AI without right to act on it |
| SQL-AIM-03 | AI sees more than the person who asks (CWE-863) | Same question as two roles | Rights of the person, and row rules |
| SQL-AIM-04 | Statement of an AI runs, and answers another question (CWE-682) | Known answers, with NULL, doubled and missing rows | Tests with known results before anybody relies on it |
| SQL-AIM-05 | AI agent repeats queries without limit (CWE-400) | Loop in the lab | Limits for each account in the database |
| SQL-AIM-06 | Vectors of two models or versions are mixed in one search (CWE-697) [PG MS OR MY] | Same text, both models | Model and version in the row |

## Readable and testable

For quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-QLT-01 | Order of columns believed (SELECT *, INSERT without columns, ORDER BY 2) (CWE-1078) | Inspection. Add a column on a copy | Name the columns |
| SQL-QLT-02 | Procedure too long or too deep to test (CWE-1121) | Inspection. Paths that no test reaches | Parts with one task |
| SQL-QLT-03 | Numbers without meaning in the code (status 7, area 3) (CWE-1106) | Inspection. Ask two people | Table or named value |
| SQL-QLT-04 | Code, table or column that nobody uses (CWE-561) | Inspection. Use over a full cycle, also yearly jobs | Mark, wait, remove |
| SQL-QLT-05 | Same query copied into many places (CWE-1041) | Inspection. Search for equal shapes | One view or function |
| SQL-QLT-06 | Names that are reserved words, or that lie about type and unit (CWE-1099) | Inspection. New version of the engine | Clear names |
| SQL-QLT-07 | Comment or document says something else than the code (CWE-1116) | Inspection. Compare | Correct the wrong one |
| SQL-QLT-08 | No test for a rule that matters (no CWE fits) | Inspection. Break the rule. Does a test fail? | Test with known rows |

## Backlog of older versions

For security, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-OLD-01 | Engine or driver gets no security updates any more (CWE-1104) | Inspection. Version, compared with the table of dates | Plan with an owner. Until then: separated, few rights, watched |
| SQL-OLD-02 | Old join signs *= and =*, or (+) mixed with JOIN (CWE-477) [MS OR] | Row without partner, old and new way | LEFT JOIN, compared row by row |
| SQL-OLD-03 | Types without a future (TEXT, NTEXT, IMAGE, LONG, LONG RAW, abstime) (CWE-477) [MS OR PG] | Inspection. Largest value | New type, with a test of all programs |
| SQL-OLD-04 | Removed or announced features (SET ROWCOUNT for changes, sp_addextendedproc, rules and defaults as objects, OIDs, query cache, GRANT that creates accounts) (CWE-477) | Inspection. Run the script on the target version | Way that works on both versions |
| SQL-OLD-05 | Old access (DB-Library, OLE DB from Windows, ODBC of 32 bit, Jet and Access driver, old JDBC and Oracle client) (CWE-1104) | Inspection. List what connects, with driver and TLS | Driver that both sides can. Otherwise a gateway |
| SQL-OLD-06 | Old account table from an upgrade (short password hashes, remote logins, SQL login from version 6.5) (CWE-327) | Inspection. List the method for each account | New password, account by account |
| SQL-OLD-07 | Database runs in the compatibility mode of an older version (CWE-439) [MS OR MY] | Which statements act differently? | Raise it on a copy, compare results and plans |
| SQL-OLD-08 | Depends on something that was never promised: order without ORDER BY, GROUP BY that sorted, zero dates (CWE-758) | Same query on the new version | Write it out |
| SQL-OLD-09 | Code works around a fault that newer versions do not have, or needs one (CWE-439) | Same test on both | Keep it with version and reason, or remove it |
| SQL-OLD-10 | Embedded or bundled database of a product cannot be updated alone (CWE-1104) | Inspection. Version inside of the product | Ask the maker. Do not change it on your own |

## Interfaces, inputs and outputs

For security, safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-IFC-01 | Driver or bridge between plant and database takes any value (OPC to SQL, PLC to SQL, gateway, HMI binding) (CWE-20) | Out of range, wrong type, NULL, bad quality, old time | Check at the entrance, with a place for refused values |
| SQL-IFC-02 | Interface says success, and the row is not there, or the other way round (CWE-252) | Refuse the row, and compare both sides | Answer only after COMMIT, and count both sides |
| SQL-IFC-03 | Database is away, and the interface loses values, stops the plant, or sends all at once later (CWE-636) | Away for a minute and an hour, then back | Buffer with limit and alarm, order kept, no old commands |
| SQL-IFC-04 | Message or file is taken twice, or never (queue, Service Broker, AQ, NOTIFY, CDC, import folder) (CWE-675) | Same one twice, broken in the middle, wrong order | Own number, unique in the table, and a place for bad ones |
| SQL-IFC-05 | Import trusts file, separator, coding, columns and size (CSV, XML, JSON, BULK INSERT, COPY, LOAD DATA, external tables) (CWE-20) | Missing and swapped column, line break in a value, very large file | Load into a table for checking first |
| SQL-IFC-06 | XML from outside opens files or addresses (CWE-611) [OR MS PG DB] | Reference to a harmless file in the lab | External entities off, newest parser |
| SQL-IFC-07 | Web interface on the database shows tables and procedures without a check (ORDS, PostgREST, OData, Data API, GraphQL) (CWE-862) | Each object as each role, and without login | Name what is open. Everything else is closed |
| SQL-IFC-08 | Driver changes type, digits, time zone, or NULL on the way (ODBC, JDBC, OLE DB, ADO.NET, DB-API) (CWE-704) | Edge values there and back | Table of types for this driver, and a test for each version |
| SQL-IFC-09 | Driver builds the statement itself from text, although the program binds (client side prepare, escapes, old PHP and ODBC drivers) (CWE-89) | Look at what arrives at the server | Bind on the server, or newer driver |
| SQL-IFC-10 | Copy to another database differs (replication, ETL, CDC, linked table, sync of devices) (CWE-1250) | Change, delete and conflict on both sides | Count and compare on a schedule, with one leading side |
| SQL-IFC-11 | Interface breaks or shifts when a table changes (CWE-439) | New, renamed and longer column | Fixed view or procedure as contract, with a version |
| SQL-IFC-12 | Interface keeps account and password in its settings, and has more rights than its task (CWE-522) | Inspection. Read its settings, and list its rights | Own account, only its objects, secret from a store |
| SQL-IFC-13 | AI tool server for a database gives every statement to the engine (CWE-1427) | Harmless write with an account that should only read | Named queries, read only account, limits, and a person for writing |
| SQL-IFC-14 | Nobody knows all that reads or writes this database (CWE-668) | Inspection. List from connections, jobs, links, drivers and programs | Interface list with owner, direction, zone and purpose |

## Special to one database

For security, safety, quality.

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SQL-DIA-01 | Whoever has the file has all the data, and rights are not enforced (Access, SQLite, DuckDB, dBase, SQL Server Compact, embedded Firebird) (CWE-862) [AC LT FB EM] | Open the file with another program | Rights and encryption of the file, or a server |
| SQL-DIA-02 | File holds macros or code that starts with it (Access, FoxPro) (CWE-94) [AC EM] | Inspection. Look without starting it | Signed, trusted places, or taken out |
| SQL-DIA-03 | Shared file on a network breaks or blocks (Access, SQLite, dBase, Paradox) (CWE-667) [AC LT EM] | Cut the network while two write | A server, or one writer |
| SQL-DIA-04 | Well known first account of the installation still works (SYSDBA, dba, sa without password) (CWE-1188) [FB SY MS OR IX DB] | Inspection. Compare with the list. One try, only outside of production | Change or lock it |
| SQL-DIA-05 | EXECUTE STATEMENT, EXECUTE IMMEDIATE, PREPARE or EXEC in a procedure takes joined text (CWE-89) [FB DB IX SY HA TD SF] | Marker on a copy | Bound values, in the way of this engine |
| SQL-DIA-06 | External function or library of the server comes from outside and was never checked (UDF, UDR, DataBlade, XSJS) (CWE-94) [FB IX DB HA SY] | Inspection. List with file, maker and rights | Remove it, or signed and limited |
| SQL-DIA-07 | Rights of the operating system become rights in the database (Db2, Informix, IBM i, Oracle OS login) (CWE-269) [DB IX OR] | Account in the group, without login in the database | Own groups, few people, and a list |
| SQL-DIA-08 | Table cannot be used after a load or change, until somebody finishes it (load pending, check pending, not logged) (CWE-754) [DB IX] | Stop the load | Check after each load, and alarm |
| SQL-DIA-09 | Transactions act differently by mode (chained or not, autocommit, dialect 1 and 3) (CWE-696) [SY FB IX DB] | Same script in both modes | Name the mode in the script |
| SQL-DIA-10 | Keys and foreign keys are only information, and are not enforced (Snowflake, Redshift, BigQuery, Databricks and others) (CWE-754) [SF CL] | Insert the same key twice | Test for it after each load |
| SQL-DIA-11 | Procedure or share gives the rights of its owner by default (Snowflake, HANA, Teradata, Db2 packages) (CWE-250) [SF HA TD DB] | Call it with a simple role | Rights of the caller, or a small owner |
| SQL-DIA-12 | Cloud storage, stage or share is open to more than needed (CWE-668) [SF CL] | Inspection. List who can read and write it | Named accounts, private way, end date |
| SQL-DIA-13 | Query costs money or takes all slots without a limit (CWE-770) [SF CL] | Full scan in a test account | Limits for each account, and an alarm |
| SQL-DIA-14 | Other way in goes past the SQL rules and rights (Btrieve API of Zen, native historian API, files, key-value access) (CWE-284) [ZE HI TS EM] | Write over the other way | Close it, or check there, too |
| SQL-DIA-15 | Historian gives interpolated, averaged or last value, because the mode of the query is not named (CWE-221) [HI] | Gap, step and lost sensor | Name mode, limit, interval and quality in each query |
| SQL-DIA-16 | Same time and tags write over the old point, or make a second one (InfluxDB, TimescaleDB, others) (CWE-367) [TS HI] | Same point twice, with another value | Rule for it, and a mark for corrections |
| SQL-DIA-17 | Compression, retention or prepared averages drop or hide late values (CWE-459) [TS HI] | Late value after a week | Rule for late values, and raw data for what counts |
| SQL-DIA-18 | Read comes from a copy that is not yet complete (Cassandra, Cosmos DB, CockroachDB, TiDB, clusters) (CWE-1250) [CL TS] | Write, then read at once elsewhere | Level of consistency named for each query |
| SQL-DIA-19 | Built scripts inside of the SQL language, in JavaScript, Python, Lua or R, take joined text (CWE-94) [SF CL HA PG] | Marker on a copy | Bind, and few rights |

## Conditions that must never come up in use

They cross several checks. Ask for each one, and try it on a copy where that is possible.

| Condition | How |
|---|---|
| Statement is right on the test version, and wrong on the old one in the plant | Try it on a copy or a real test database |
| Historian answers with values that it calculated, and the report calls them measured | Try it on a copy or a real test database |
| Clock change in autumn doubles one hour of energy | Try it on a copy or a real test database |
| Restore of yesterday sends yesterday's commands again | Try it on a copy or a real test database |
| Express edition is full on a weekend, and alarms are not stored any more | Try it on a copy or a real test database |
| Trigger of a report stops the values of the plant | Try it on a copy or a real test database |
| Zero stands for a broken sensor, and the controller heats | Try it on a copy or a real test database |
| NOLOCK shows a batch as released that was rolled back | Try it on a copy or a real test database |
| Office report locks the table, and the interface loses values | Try it on a copy or a real test database |
| Test script runs in the plant, because the name of the server stands only in the window | Try it on a copy or a real test database |
| Setpoint in a table is changed by hand, past program, limit and record | Try it on a copy or a real test database |
| Unit changes from bar to psi in the source, and only new rows are right | Try it on a copy or a real test database |
| Maintenance job rebuilds an index during a batch | Try it on a copy or a real test database |
| Main and reserve both write, and nobody knows which row counts | Try it on a copy or a real test database |
| Trip is recorded in the database, and only there | A person answers |
| Fix for security needs a new version, and the maker of the system allows only the old one | A person answers |
| Archive can only be read with software that nobody has any more | A person answers |
| AI repairs a query so that the test passes, and changes the test | A person answers |
