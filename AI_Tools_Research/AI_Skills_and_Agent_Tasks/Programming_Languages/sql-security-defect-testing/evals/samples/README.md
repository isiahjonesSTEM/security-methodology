# Samples

Small files used to measure `scan.py`. **They contain deliberate defects. Never run or copy them.** The passwords, names and addresses are invented.

| File | Contents |
|---|---|
| `server_2008.sql`, `server_values.sql`, `server_work.sql`, `tables.sql`, `plant.sql`, `long.sql` | SQL Server: old version, values, transactions, tables, setpoints and records |
| `postgres.sql`, `oracle.sql`, `mysql.sql`, `sqlite.sql`, `firebird.sql`, `db2.sql`, `sybase.sql`, `snowflake.sql`, `timeseries.sql`, `historian.sql`, `access.sql` | The other databases |
| `V7__change_batch.sql` | A change of a database |
| `gateway_opc.py`, `web_app.py`, `ask_ai.py`, `Decide.cs`, `page.php`, `Form1.frm`, `btrieve.c`, `night.sh`, `trend.rdl` | SQL inside of programs, scripts and reports |
| `pg_hba.conf`, `my.cnf` | Settings |
| `clean_*` | Correct code that looks similar and must not be reported |
| [`old_plant`](./old_plant) | A small old project. The test adds its database files |

Each defect line is labeled `EXPECT` with the check that must find it, or `EXPECT-AT` with the number of the line. To add a check, add at least one defect and one correct look-alike.
