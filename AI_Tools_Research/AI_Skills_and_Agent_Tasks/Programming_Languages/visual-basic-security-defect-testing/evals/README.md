# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
python3 evals/run_evals.py detection proofs      only these parts
```

Needs git. The proofs need the .NET SDK, 6 or later, LibreOffice, and Windows or Wine; without one of them, its proofs count as failed. Every .NET version found is used for some of the proofs. Takes about five minutes. GitHub is replaced by a local stand-in, so nothing is sent.

It checks detection against labeled samples and against workbooks, Office files and programs made during the test, that every check has a test, that every dialect is read, that every word of the reader and of the .NET runtime library is classified, that proofs catch wrong numbers, hidden errors, endless loops, early ends and text that becomes a command, a query or a page, that weak proofs and proofs that leave the machine are refused, that the same proof can be exported for Office and its logs read back, that bad fixes are blocked, that findings connect and order correctly, that approved fixes reach the remediation skill, that tested findings of every kind of file become training data, and that nothing is sent to a public repository.

`proof_cases.py` holds the code and the proofs used to test the prover. `make_office.py` writes small Office files and a program head for the tests, so that no binary files are kept here. [`samples`](./samples) holds code with deliberate defects and matching code that is correct.
