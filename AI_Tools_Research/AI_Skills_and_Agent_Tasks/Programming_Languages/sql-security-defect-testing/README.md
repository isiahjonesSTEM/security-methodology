# SQL security defect testing

Finds, proves and fixes defects in SQL, and in everything that reads or writes a database. In a plant, that is the historian, the HMI, recipes, setpoints, alarms, batch records, reports, and the tables between a controller and the business systems.

It tests your code wherever it lives: a folder, an archive, a dump, a dacpac, a repository on any host, or text pasted into a chat.

## What it covers

- **Databases:** SQL Server, Oracle, PostgreSQL, MySQL, MariaDB, SQLite, Db2, Informix, SAP HANA, Sybase, Firebird, Access, Snowflake and other cloud databases, time series databases and historians with SQL.
- **SQL inside of other code:** programs in nine languages, reports, HMI and gateway projects, ETL packages, scripts, settings and notebooks.
- **The whole language:** 1,477 names and patterns in 122 groups, each with its risk and what to test. A self-check compares the list with the databases on your computer.
- **237 checks in 26 groups:** statements built from text, rights, ways out of the database, secrets, types and units, missing values, wrong results, time, transactions, errors, tables, triggers and jobs, changes, load, setpoints and commands, history, backups, settings, interfaces, and AI that writes SQL.
- **Old versions:** the same code is judged for the version you run. For each finding it says what helps on that version, what protects around it, and the way out. 41 features by version, 17 removals, and support dates.
- **The server itself:** read-only query files that a person runs show accounts, rights, settings, jobs and backups. They read no rows of your tables and no passwords.
- **Real databases:** test, laboratory, factory, spare and pre-production servers, and production in a maintenance window, after a person approved the order.

## What you get

- Each finding with its own proof and exact fix. Proofs run on private copies with invented rows.
- A map of how findings connect, who reads and writes each table, and which way goes on into the plant.
- A fix order with reasons, and the next skill for deeper testing.
- One pull request per fix or shared cause, with a tried way back when the database changes, for a person to decide.
- A list of what is left for dynamic testing.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf) for step-by-step instructions. Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants). To try the tools yourself:

```
python3 scripts/intake.py YOUR_CODE --out work/code
python3 scripts/scan.py work/code --engine "SQL Server 2016"
python3 scripts/connect.py work/code --engine "SQL Server 2016" --out work/results
```

They need Python 3.9 or later. Proofs run on SQLite without anything else, and on PostgreSQL, MariaDB or MySQL, Firebird and DuckDB when they are installed.

## Measured results, version 1.0.0

**Its own samples:** all 379 planted defects found, and none of the correct look-alikes reported. These were written together with the checks, so they show that the checks work, not how much they find.

**Real projects**, read without running them. These are candidates to test, not confirmed defects:

| Project | Database | Files | Candidates |
|---|---|---|---|
| First Responder Kit | SQL Server | 71 | 2,253 |
| Chinook, for six databases | SQL Server, Oracle, PostgreSQL, MySQL, Db2, SQLite | 58 | 276 |
| Oracle sample schemas | Oracle | 250 | 290 |
| pg_partman, with 240 old and new versions of its scripts | PostgreSQL | 250 | 7,169 |
| Sakila | MySQL, PostgreSQL, SQL Server, Oracle, Db2 | 34 | 514 |
| tSQLt | SQL Server | 379 | 744 |

Many of them are quality findings, which come last in the fix order. pg_partman repeats the same procedures in each version of its scripts.

There is no independent test suite for SQL like NIST Juliet for C, so no share of defects found can be given for your code.

## Limits

- **Never run on SQL Server, Oracle, Db2, Sybase, HANA, Snowflake or a historian.** Their checks come from documentation and samples. Proofs and server tests ran on PostgreSQL 16, MariaDB 10.11, Firebird 3.0, SQLite and DuckDB. The test kit shows what works with yours.
- Versions without support could not be run either. Features and dates come from documentation.
- The scanner finds candidates. It misses statements that are only built while a program runs, and mistakes that need knowledge of the plant. The agent's own reading and your reviewers are still needed.
- A result from another database in place of yours is marked as a stand-in, and has to be repeated on the real one.
- Safety checks go by names. They do not show that a limit is right or that a protection may depend on a database.
- Load, failover, drivers and the way from the sensor to the controller go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing).
- Pull requests open on GitHub only, tested against a stand-in. For other hosts, or no repository, it writes a patch and a decision form.
- A clean result means nothing was found by these methods. It does not mean the database is free of defects.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your servers.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tools |
| [`references`](./references) | Language surface, checks, versions, facts of a server and standards |
| [`variants`](./variants) | Versions for language, multimodal and machine learning models |
| [`assets`](./assets) | Templates to copy, and the query files for each database |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your servers |
