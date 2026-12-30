# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
python3 evals/run_evals.py detection proofs      only these parts
```

Needs git and Linux. The proofs need Bash, dash, ksh93, Zsh, BusyBox, PowerShell 6 or 7, Wine, Tcl and Expect; without one of them, its proofs count as failed. Name programs that are not in the usual places in `PROOF_PROGRAMS`. Every shell and every PowerShell found is used for some of the proofs. Takes about three minutes. GitHub is replaced by a local stand-in, so nothing is sent.

It checks detection against labeled samples, that every check has a test, that the grammar of every language is read, that scripts inside of other files are read with their lines, that every command of the programs here is classified, that the scan reports each line a proof confirms, that proofs catch lost failures, waits without an end and text that becomes a command, that weak proofs are refused, that the private computer is closed, that nothing runs without it unless a person names a test computer, that bad fixes are blocked, that findings connect and order correctly, that approved fixes reach the remediation skill, that tested findings of every kind of file become training data without the passwords that were found, and that nothing is sent to a public repository.

`proof_cases.py` holds the scripts and the proofs used to test the prover. [`samples`](./samples) holds scripts with deliberate defects and matching scripts that are correct.
