# Features by version

Which feature came with which version, and what helps on an older one. `scan.py` reports a feature that the version in use does not have (SQL-MIG-08), and `backlog.py` writes the way for each finding.

Confirm a version with the manual of your exact release before you decide with it. This page is built from `scripts/legacy.py`: `python3 scripts/legacy.py --write`.

| Feature | Since | On an older version |
|---|---|---|
| TRY and CATCH | SQL Server 2005 | look at @@ERROR after every statement, and store it at once in a variable |
| THROW | SQL Server 2012 | RAISERROR with the stored text, then RETURN |
| TRY_CONVERT, TRY_CAST and TRY_PARSE | SQL Server 2012 | look at the text with PATINDEX and the length first, then CONVERT |
| FORMAT, CONCAT, IIF and EOMONTH | SQL Server 2012 | CONVERT with a style, + with ISNULL, CASE, DATEADD |
| OFFSET and FETCH | SQL Server 2012, Oracle 12, Db2 11.1 | ROW_NUMBER in a derived table, with a clear ORDER BY |
| Sequence objects | SQL Server 2012, MariaDB 10.3 | IDENTITY, or a key table that is locked while it is read |
| MERGE | SQL Server 2008, PostgreSQL 15, Firebird 2.1, Db2 9 | UPDATE, look at the number of rows, then INSERT in the same transaction with a lock |
| MERGE for upsert | PostgreSQL 9.5, SQLite 3.24 | INSERT in a loop that catches the unique error and then does UPDATE |
| DATETIME2, DATE, TIME and DATETIMEOFFSET | SQL Server 2008 | DATETIME, and the milliseconds in a column of their own |
| Table-valued parameters | SQL Server 2008 | a temporary table, or XML |
| STRING_AGG and TRIM | SQL Server 2017, PostgreSQL 9.0 | FOR XML PATH with TYPE |
| STRING_SPLIT and JSON functions | SQL Server 2016, Oracle 12, MySQL 5.7, MariaDB 10.2 | a tested function that splits text, or a table for the values |
| Row rules | SQL Server 2016, PostgreSQL 9.5 | a view for each role, and no right on the table |
| Temporal tables | SQL Server 2016, MariaDB 10.3, Db2 10 | a trigger that writes a history table, with a test |
| DROP IF EXISTS and CREATE OR ALTER | SQL Server 2016, Firebird 2.5 | IF OBJECT_ID(...) IS NOT NULL before DROP |
| AT TIME ZONE | SQL Server 2016, Oracle 9 | store UTC, and convert in the program |
| ONLINE index work | SQL Server 2005 | a window with the owner of the plant |
| Window functions with a frame | SQL Server 2012, MySQL 8.0, MariaDB 10.2, SQLite 3.25, PostgreSQL 8.4, Firebird 4.0 | a join of the table with itself, tested on equal times |
| Window functions | SQL Server 2005, MySQL 8.0, MariaDB 10.2, SQLite 3.25, PostgreSQL 8.4, Firebird 3.0, Oracle 8 | a join of the table with itself, tested on equal times |
| WITH queries | SQL Server 2005, MySQL 8.0, MariaDB 10.2, SQLite 3.8, PostgreSQL 8.4, Firebird 2.1, Oracle 9 | a derived table, or a temporary table |
| CHECK rules that work | MySQL 8.0, MariaDB 10.2 | a BEFORE trigger with SIGNAL; older MySQL reads CHECK and does nothing |
| SIGNAL | MySQL 5.5, MariaDB 5.5 | a call that fails on purpose, with a name that says why |
| Fractional seconds | MySQL 5.6, MariaDB 5.3 | a column with milliseconds beside the time |
| Roles | MySQL 8.0, MariaDB 10.0, SQL Server 2005 | one GRANT script for each kind of account |
| Safe conversion with an error value | Oracle 12.2 | a function that catches VALUE_ERROR |
| DBMS_ASSERT | Oracle 10.2 | compare the name with USER_TABLES, and use the name from there |
| Identity columns | Oracle 12, PostgreSQL 10, Db2 8 | a sequence and a trigger, or SERIAL |
| FETCH FIRST | Oracle 12, PostgreSQL 8.4, Db2 7 | ROWNUM around a query that is sorted inside |
| EXECUTE with USING | PostgreSQL 8.4 | quote_literal and quote_ident on every value |
| Names in FORMAT with %I | PostgreSQL 9.1 | quote_ident |
| SET inside of a function | PostgreSQL 8.3 | write the schema before every name |
| View with the rights of the caller | PostgreSQL 15 | a function with the rights of the caller, or no row rules behind views |
| Index without a lock | PostgreSQL 8.2 | a window with the owner of the plant |
| RETURNING | PostgreSQL 8.2, SQLite 3.35, MariaDB 10.5, Firebird 2.0, Oracle 8 | ask for the last key in the same session |
| STRICT tables | SQLite 3.37 | CHECK (typeof(column) = 'real') on every column that counts |
| Foreign keys | SQLite 3.6.19 | triggers that do the same |
| Generated columns | MySQL 5.7, MariaDB 10.2, SQLite 3.31, PostgreSQL 12, Oracle 11 | a trigger that writes the column |
| SHA-2 in HASHBYTES | SQL Server 2012 | hash in the program with a slow password function |
| Encrypted backup | SQL Server 2014 | encrypt the disk or the file after the backup |
| XACT_STATE | SQL Server 2005 | @@TRANCOUNT |
| VECTOR type | SQL Server 2025, Oracle 23, MariaDB 11.7, MySQL 9.0 | keep vectors in another store, with the name of the model |

## Removed or announced to go

| Database | Gone in | Pattern that is looked for | Instead |
|---|---|---|---|
| SQL Server | 2012 | `\*= &#124;=\*` | LEFT JOIN, with the condition of the inner table in ON |
| SQL Server | announced | `\bSET ROWCOUNT\b.*(?:DELETE&#124;INSERT&#124;UPDATE)` | TOP |
| SQL Server | 2008 | `\bBACKUP LOG\b.*\b(?:NO_LOG&#124;TRUNCATE_ONLY)\b` | the recovery model, and backups of the log |
| SQL Server | 2012 | `\bSP_DBOPTION\b&#124;\bCOMPUTE BY\b&#124;\bFASTFIRSTROW\b&#124;\bRAISERROR \d+` | ALTER DATABASE, GROUPING SETS, OPTION (FAST n), RAISERROR (...) |
| PostgreSQL | 12 | `\bWITH OIDS\b` | a key of your own |
| PostgreSQL | 12 | `\b(?:ABSTIME&#124;RELTIME&#124;TINTERVAL)\b` | timestamptz |
| PostgreSQL | 15 | `\bPG_START_BACKUP\b&#124;\bPG_STOP_BACKUP\b` | pg_backup_start and pg_backup_stop |
| MySQL | 8.0 | `\bQUERY_CACHE\w*&#124;\bSQL_CACHE\b` | an index, or a cache in the program |
| MySQL | 8.0 | `^GRANT .*\bIDENTIFIED BY\b` | CREATE USER first, then GRANT |
| MySQL | 8.0 | `\bPASSWORD \(` | ALTER USER |
| MySQL | 8.0 | `\bGROUP BY [\w. ,]+ (?:ASC&#124;DESC)\b` | ORDER BY |
| MySQL | 5.5 | `\bTYPE = (?:MYISAM&#124;INNODB)` | ENGINE = |
| Oracle | announced | `\bDBMS_JOB\.` | DBMS_SCHEDULER |
| Oracle | 9 | `\bCONNECT INTERNAL\b` | CONNECT / AS SYSDBA |
| Oracle | announced | `\bDBMS_OBFUSCATION_TOOLKIT\b` | DBMS_CRYPTO |
| Oracle | 18 | `\bUTL_FILE_DIR\b` | directory objects |
| Firebird | 4.0, off by default | `\bDECLARE EXTERNAL FUNCTION\b` | functions inside of the engine, or UDR |

## Last day of security support

As of 2026-12-27. Empty means still supported on that day, without an announced end. "ended" means that the day was not collected.

| Release line | Last day |
|---|---|
| SQL Server 6.5 | ended |
| SQL Server 7.0 | ended |
| SQL Server 2000 | 2013-04-09 |
| SQL Server 2005 | 2016-04-12 |
| SQL Server 2008 | 2019-07-09 |
| SQL Server 2008 R2 | 2019-07-09 |
| SQL Server 2012 | 2022-07-12 |
| SQL Server 2014 | 2024-07-09 |
| SQL Server 2016 | 2026-07-14 |
| SQL Server 2017 | 2027-10-12 |
| SQL Server 2019 | 2030-01-08 |
| SQL Server 2022 | 2033-01-11 |
| SQL Server 2025 | 2036-01-06 |
| PostgreSQL 6 | ended |
| PostgreSQL 7 | ended |
| PostgreSQL 8 | ended |
| PostgreSQL 9 | 2021-11-11 |
| PostgreSQL 10 | 2022-11-10 |
| PostgreSQL 11 | 2023-11-09 |
| PostgreSQL 12 | 2024-11-21 |
| PostgreSQL 13 | 2025-11-13 |
| PostgreSQL 14 | 2026-11-12 |
| PostgreSQL 15 | 2027-11-11 |
| PostgreSQL 16 | 2028-11-09 |
| PostgreSQL 17 | 2029-11-08 |
| PostgreSQL 18 | 2030-11-14 |
| MySQL 3 | ended |
| MySQL 4 | ended |
| MySQL 5.0 | ended |
| MySQL 5.1 | ended |
| MySQL 5.5 | 2018-12-31 |
| MySQL 5.6 | 2021-02-28 |
| MySQL 5.7 | 2023-10-31 |
| MySQL 8.0 | 2026-04-30 |
| MySQL 8.4 | 2032-04-30 |
| MySQL 9.7 | supported |
| MariaDB 5 | ended |
| MariaDB 10.0 | ended |
| MariaDB 10.1 | ended |
| MariaDB 10.2 | ended |
| MariaDB 10.3 | ended |
| MariaDB 10.4 | 2024-06-18 |
| MariaDB 10.5 | 2025-06-24 |
| MariaDB 10.6 | 2026-07-06 |
| MariaDB 10.11 | 2028-02-16 |
| MariaDB 11.4 | 2029-05-29 |
| MariaDB 11.8 | 2028-06-04 |
| MariaDB 12.3 | 2029-06-30 |
| Oracle 7 | ended |
| Oracle 8 | ended |
| Oracle 8i | ended |
| Oracle 9i | ended |
| Oracle 10g | ended |
| Oracle 11g | 2020-12-31 |
| Oracle 11.2 | 2020-12-31 |
| Oracle 12.1 | 2022-07-31 |
| Oracle 12c | 2022-07-31 |
| Oracle 12.2 | 2022-03-31 |
| Oracle 18c | 2021-06-30 |
| Oracle 18 | 2021-06-30 |
| Oracle 19c | 2032-12-31 |
| Oracle 19 | 2032-12-31 |
| Oracle 21c | 2027-07-31 |
| Oracle 21 | 2027-07-31 |
| Oracle 23ai | supported |
| Oracle 23 | supported |
| Oracle 26ai | supported |
| Oracle 26 | supported |
| Db2 8 | ended |
| Db2 9 | ended |
| Db2 10.1 | ended |
| Db2 10.5 | ended |
| Db2 11.1 | 2022-04-30 |
| Db2 11.5 | 2027-04-30 |
| Db2 12.1 | supported |
| Firebird 1 | ended |
| Firebird 1.5 | ended |
| Firebird 2.0 | ended |
| Firebird 2.1 | ended |
| Firebird 2.5 | ended |
| Firebird 3.0 | supported |
| Firebird 4.0 | supported |
| Firebird 5.0 | supported |
| Sybase ASE 11 | ended |
| Sybase ASE 12 | ended |
| Sybase ASE 15 | ended |
| Sybase ASE 15.7 | ended |
| Sybase ASE 16.0 | 2027-12-31 |
| Sybase ASE 16.1 | 2030-12-31 |
| SQL Anywhere 9 | ended |
| SQL Anywhere 10 | ended |
| SQL Anywhere 11 | ended |
| SQL Anywhere 12 | ended |
| SQL Anywhere 16 | 2018-12-31 |
| SQL Anywhere 17 | 2028-12-31 |
| SQLite 2 | ended |
