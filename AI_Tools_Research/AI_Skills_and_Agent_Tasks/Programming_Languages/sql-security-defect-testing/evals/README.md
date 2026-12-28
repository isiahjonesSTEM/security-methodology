# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
```

Needs git. Takes about a minute. Databases that are installed here (PostgreSQL, MariaDB or MySQL, Firebird, DuckDB) are started as private copies; what is missing is named as not tested. GitHub is replaced by a stand-in, so nothing is sent.

It checks detection against labeled samples of twelve kinds of databases and nine other kinds of files, that every check has a sample, that weak proofs are refused, that proofs are right on the old and the corrected code, that a real database is only touched after a person approved the order and that nothing stays there, that the same code is judged for the version in use, that bad fixes are blocked, that findings connect and order correctly, that dynamic testing takes over what is left, and that nothing is sent to a public repository.

| Folder | Contents |
|---|---|
| [`samples`](./samples) | Code with deliberate defects, and matching code that is correct |
| [`proofs`](./proofs) | Proofs with the old and the corrected code |
| [`facts`](./facts) | Invented facts of an old server |
