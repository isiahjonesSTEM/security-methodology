# Read-only query files

One file for each kind of database. A person runs it on the real server and hands over the text that comes out.

| File | For | Really run while this skill was made |
|---|---|---|
| `postgresql.sql` | PostgreSQL 9.6 and later | Yes, on 16 |
| `mysql.sql` | MySQL and MariaDB | Yes, on MariaDB 10.11 |
| `firebird.sql` | Firebird 2.5 and later | Yes, on 3.0 |
| `sqlite.sql` | SQLite | Yes, on 3.55 |
| `sqlserver.sql` | SQL Server 2008 and later | No |
| `oracle.sql` | Oracle 10g and later | No |
| `db2.sql` | Db2 9.7 and later | No |
| `sybase-ase.sql` | Sybase ASE 12.5 and later | No |

They read accounts, rights, settings, names of tables and code, jobs, links and which programs are connected. They read no rows of your tables, no passwords and no hashes. The answers still help an attacker, so keep them private.

Every line has the form `topic|name|value|extra`. For another database, write the same lines by hand or with a query of your own. The topics are in `../../references/facts.md`.
