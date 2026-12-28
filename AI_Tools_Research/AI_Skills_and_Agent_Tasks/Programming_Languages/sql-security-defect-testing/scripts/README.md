# Scripts

Standard library only. None of them can approve or merge.

| Script | Does | Touches a database |
|---|---|---|
| `intake.py` | Copies code from a folder, archive, dump, dacpac, git host or paste into a work copy | No |
| `surface.py` | Maps the databases, statements, types, functions and procedures the code uses | Only with `--self-check`: private copies |
| `interfaces.py` | Lists all that reads or writes the database, and which tables go to control | No |
| `facts.py` | Names the read-only query file for a person, and reads what comes out | No |
| `scan.py` | Finds candidate defects | No |
| `prove.py` | Runs proofs on private copies and decides each result | Private copies that are removed |
| `server.py` | Tests on a real database that is not production, or in an approved window | Yes, after a person approved the order |
| `leftovers.py` | Collects what is left for dynamic testing | No |
| `connect.py` | Shared causes, ways in from outside and on into the plant, fix order, next skills | No |
| `backlog.py` | What helps on the version in use, and what changes on the way to a newer one | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Private copies |

These parts are used by the scripts above:

| Part | Holds |
|---|---|
| `rules.py` | The list of checks: weakness, how to prove it, how to repair it. `--write` rebuilds `../references/checks.md` |
| `sqlmodel.py` | Reads SQL of every dialect: words, statements, procedures, and which database it is for |
| `extract.py` | Finds SQL inside of programs, reports, HMI and ETL projects and settings |
| `project.py` | Tables, rights, triggers, links and programs of the whole project |
| `checks_build.py`, `checks_words.py` | Statements built from text; rights, ways out, secrets and settings |
| `checks_logic.py`, `checks_plant.py` | Types, NULL, logic, time and transactions; setpoints, records, backups, changes, programs and AI |
| `checks_facts.py`, `legacy.py` | Settings files, connection texts and facts of a server; versions, support dates and features |
| `engines.py` | Private copies, and the command line tools of the makers |

Proofs run on databases without a network and with invented rows only. This is not a sandbox, so use a container for code you do not trust.
