# Gaps in sql-security-defect-testing

What this skill does not do yet, or was never tried on.

**10 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [SQL-GAP-01](#sql-gap-01) | SQL Server and Oracle | Not tested | A test server or container with the tool of its maker | `engine` |
| [SQL-GAP-02](#sql-gap-02) | MySQL, Db2, Sybase and other servers | Not tested | A test system and its driver | `engine` |
| [SQL-GAP-03](#sql-gap-03) | Old versions | Partly covered | An old server on a separate network, or its scripts | `project` |
| [SQL-GAP-04](#sql-gap-04) | Historians and plant tools | Partly covered | An export of your HMI, gateway, historian or ETL project | `tools` |
| [SQL-GAP-05](#sql-gap-05) | Dacpac and compiled files | Partly covered | A dacpac of your own project | `dacpac` |
| [SQL-GAP-06](#sql-gap-06) | Whole chain, load and failure | Not covered | A test zone, spare server or approved window | None |
| [SQL-GAP-07](#sql-gap-07) | Defects the scanner misses | Partly covered | Code of your own with known mistakes | `project` |
| [SQL-GAP-08](#sql-gap-08) | Functional safety | Partly covered | A functional safety person | `safety` |
| [SQL-GAP-09](#sql-gap-09) | Other AI models | Not tested | Access to your model | `model` |
| [SQL-GAP-10](#sql-gap-10) | Real pull requests | Not tested | A private test repository and a token | `github` |

## SQL-GAP-01

**SQL Server and Oracle.** Built, but never run in this setting.

- **What is missing:** Proofs, server tests and query files on a real SQL Server or Oracle. The checks for both were written from documentation and tested on samples only.
- **Why it is not in the skill:** Neither could be run on the build machine. Both need a license or a container of the maker.
- **Why it matters:** They stand behind most HMI, historian, MES and business systems in plants. A session setting or an error message can differ from what the tool expects.
- **What to add:** A passed run on each version that you use, and corrections for what it shows.
- **How:**
  1. Take a test server. Never the one in the plant.
  2. Run the query file with `sqlcmd` or `sqlplus`, then the test kit step `facts`.
  3. Fill in an order, let a person approve it, and run the step `engine` with one case for each kind.
  4. If an error is not seen as one, extend `error` in `sqlcmd()` or `sqlplus()`. If rows are cut in a wrong way, correct `bar_rows()`.
  5. For proofs on a container of your own, add a class beside `PostgresCopy`.
- **Where:** `scripts/engines.py`, `scripts/server.py`, `assets/server-facts/sqlserver.sql`, `assets/server-facts/oracle.sql`
- **Closed when:** `facts` and `engine` pass on the oldest and the newest version you use

## SQL-GAP-02

**MySQL, Db2, Sybase and other servers.** Built, but never run in this setting.

- **What is missing:** Runs on MySQL itself (only MariaDB was used), Db2, Informix, HANA, Sybase, SQL Anywhere, Teradata, Zen, Snowflake and the cloud and distributed databases.
- **Why it is not in the skill:** They were not available on the build machine, and most need a license or an account.
- **Why it matters:** The names of a feature can be the same, and its effect another one.
- **What to add:** One passed order for each database you use, over its own tool or an ODBC driver.
- **How:**
  1. For databases without a tool in `engines.py`, install their Python driver or `pyodbc`, and write `driver` and `connect` into the order.
  2. Run `facts`, with a query file or with lines written by hand; see `references/facts.md`.
  3. Run `engine`.
  4. Add the question for name and version to `WHO_AM_I`, and the signs of use to `SIGNS`.
- **Where:** `scripts/server.py`, `scripts/engines.py`, `assets/server-facts`
- **Closed when:** `engine` passes, and the identity and the signs of use of your database are asked

## SQL-GAP-03

**Old versions.** Some of it is checked.

- **What is missing:** Real runs on versions without support, such as SQL Server 2000, Oracle 9i or MySQL 5.0. Features, removals and dates come from documentation.
- **Why it is not in the skill:** No maker offers them for new installation, and none was at hand.
- **Why it matters:** These are the versions that stay in plants the longest, and where a fix has to use old ways.
- **What to add:** Corrections in the list of versions, and samples from real old code.
- **How:**
  1. Use a copy of the old server on a separate network.
  2. Run the step `project` on its scripts, with the version in `--engine`.
  3. Try each replacement of `references/versions.md` that you use, and correct what does not work.
  4. Add missing features to `FEATURES` and `REMOVED`, then run `legacy.py --write`.
- **Where:** `scripts/legacy.py`, `references/support-dates.json`, `evals/samples/server_2008.sql`
- **Closed when:** The findings and replacements are right on the oldest version you use

## SQL-GAP-04

**Historians and plant tools.** Some of it is checked.

- **What is missing:** The special query modes of AVEVA Historian, PI and Proficy, and exports of real HMI, gateway and ETL projects. They were tested on small invented files.
- **Why it is not in the skill:** The products need licenses, and real projects are confidential.
- **Why it matters:** A calculated value that is taken for a measured one is the most common mistake there, and it looks right.
- **What to add:** Samples in the form that your tool exports, and the words of your historian.
- **How:**
  1. Export a project without passwords.
  2. Run the steps `tools` and `project`.
  3. Add the form of the file to `markup()`, and the words to `SIGNS` in `sqlmodel.py`.
  4. Add a small invented file of the same form to the samples.
  5. Test the Java code of modules and gateways with `java-security-defect-testing`, and the scripts in their projects with the Python skill. The products run them as Jython.
- **Where:** `scripts/extract.py`, `scripts/sqlmodel.py`, `scripts/checks_words.py`, `evals/samples/historian.sql`
- **Closed when:** No statement of your export is missing, and the query modes are recognized

## SQL-GAP-05

**Dacpac and compiled files.** Some of it is checked.

- **What is missing:** Reading a real dacpac, and tables out of it. Procedures were taken out of an invented one. Wrapped or encrypted procedures and compiled Access files cannot be read.
- **Why it is not in the skill:** No real file was at hand, and wrapped code cannot be turned back.
- **Why it matters:** What is not read is not tested, and it is easy to forget.
- **What to add:** The tables of `model.xml`, and corrections for real files.
- **How:**
  1. Run the step `dacpac` with a file of yours.
  2. Extend `model()` in `intake.py` for tables.
  3. For encrypted code, ask its maker for the source or for a test report.
- **Where:** `scripts/intake.py`
- **Closed when:** The number of procedures and tables is the same as in the project

## SQL-GAP-06

**Whole chain, load and failure.** Nothing checks it yet.

- **What is missing:** Real load, a full disk, failover, a lost network, drivers and the way from the sensor to the table and back to a controller.
- **Why it is not in the skill:** A private copy has no driver, no partner and no plant behind it, and such tests can stop a system.
- **Why it matters:** Values are lost and doubled between the systems, not inside of one statement.
- **What to add:** Results from the skill for dynamic testing.
- **How:**
  1. Run `leftovers.py`.
  2. In `dynamic-testing`, take the file over with `collect`, and plan the orders with the people of the plant.
  3. Bring the results back to the finding, and close it only with them.
- **Where:** `scripts/leftovers.py`
- **Closed when:** Every open point has a result from there

## SQL-GAP-07

**Defects the scanner misses.** Some of it is checked.

- **What is missing:** Statements whose names are built while the program runs, code generated by an ORM, values that pass through several procedures or tables, and mistakes that need knowledge of the plant.
- **Why it is not in the skill:** It reads forms and names. It does not run the code, and it does not know what a tag means.
- **Why it matters:** A clean result can look like a safe database.
- **What to add:** More samples from real mistakes, and the reading of a person or agent.
- **How:**
  1. Run the step `project` on code with known mistakes.
  2. For each one that was missed, add a sample and a check in `rules.py` and the `checks_` files.
  3. Log the statements of a test server for a day, and scan the log as an SQL file. It shows what the ORM really sends.
  4. For Hibernate, JPA and MyBatis, scan the Java code and the mapper files with `java-security-defect-testing`. It finds statements that are built from text, and mappers that put text into them.
  5. For Knex, Sequelize, TypeORM, Prisma and the drivers of Node.js, scan the program with `javascript-security-defect-testing`. It finds raw statements built from text, and filters that take objects from outside.
  6. For ADO.NET, Dapper, NHibernate and Entity Framework, scan the program with `csharp-security-defect-testing`. It finds raw statements built from text, and connections without TLS or with an administrator account.
  7. For ADO, DAO and criteria of Access in macros, scripts and classic ASP pages, scan the program with `visual-basic-security-defect-testing`.
  8. For `sqlcmd`, `psql`, `mysql`, `sqlplus` and `Invoke-Sqlcmd` in scripts and scheduled jobs, scan the script with `shell-powershell-security-defect-testing`.
  9. For `database/sql`, sqlx, pgx, GORM and ent, scan the program with `go-security-defect-testing`. It finds statements built from text, transactions that never end, and errors that nobody reads.
  10. For Room, Exposed, SQLDelight and JDBC in Kotlin, scan the program with `kotlin-security-defect-testing`. It finds statements built from text, steps without a transaction, and work on the main thread.
- **Where:** `scripts/rules.py`, `scripts/checks_build.py`, `scripts/checks_logic.py`, `evals/samples`
- **Closed when:** The missed cases are samples, and the scanner finds them

## SQL-GAP-08

**Functional safety.** Some of it is checked.

- **What is missing:** A judgment whether a protection that depends on a database is acceptable, and whether limits and units are the right ones.
- **Why it is not in the skill:** The checks go by names such as trip, interlock and setpoint. Only the safety requirements say what is right.
- **Why it matters:** A wrong limit in a table can move a machine.
- **What to add:** The names that your plant uses, and a review by a functional safety person.
- **How:**
  1. Load the values that reach safety logic into `safety-systems-testing` as `writer` or `standard_signal`. A table that can change a trip value or bypass is always a finding there.
  2. Add your names to `CONTROL` in `project.py` and `SAFETY` in `checks_plant.py`.
  3. Show the list to your functional safety person with the step `safety`.
  4. Correct the list with what the person says.
- **Where:** `scripts/project.py`, `scripts/checks_plant.py`
- **Closed when:** The person agrees with the findings

## SQL-GAP-09

**Other AI models.** Built, but never run in this setting.

- **What is missing:** The prompts for chat and multimodal models, and the samples with a classifier.
- **Why it is not in the skill:** They were written and checked by one model only.
- **Why it matters:** Another model can miss defects or invent them.
- **What to add:** Your model, its version and its score.
- **How:**
  1. Run the step `model`. It writes the questions.
  2. Give them to your model with the single file, and save the answers.
  3. Run the step again with `--answers`, and add the score to `variants/README.md`.
- **Where:** `variants/README.md`, `variants/llm.md`
- **Closed when:** Your model finds 80% of the defects, and 80% of its reports are right

## SQL-GAP-10

**Real pull requests.** Built, but never run in this setting.

- **What is missing:** A pull request on GitHub itself. It was tested against a stand-in.
- **Why it is not in the skill:** The build must not send anything.
- **Why it matters:** Rights, branch rules and reviewers differ between organizations.
- **What to add:** One real pull request in a private repository.
- **How:**
  1. Run the step `github` in a private test repository.
  2. Correct `open_pr()` if GitHub refuses something.
- **Where:** `scripts/fix_pr.py`
- **Closed when:** The pull request opens, a reviewer is asked, and nothing merges by itself

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit sql-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close sql-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
