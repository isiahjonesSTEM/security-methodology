# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
python3 evals/run_evals.py detection proofs      only these parts
```

Needs git and Go 1.18 or later. Every version of Go found in the usual places and in the folders of `GO_VERSIONS` is used for some of the proofs. Takes about five minutes with fifteen versions. The race detector needs a C compiler; without one, its proof counts as failed. GitHub and the module services are replaced by local stand-ins, so nothing is sent.

It checks detection against labeled samples, that every check has a test, that the correct sample is real Go without a warning of go vet, that the grammar of Go 1.0 to 1.27 is read, that every keyword, package, name and setting of the installed Go versions is classified, that versions, modules and settings are read from compiled programs without running them, that proofs catch panics, races, deadlocks, leaks, lost errors and wrong answers, that weak proofs and proofs that leave the private computer are refused, that bad fixes are blocked, that findings connect and order correctly, that approved fixes reach the remediation skill, that tested findings of every kind of file become training data without the passwords that were found, and that nothing is sent to a public repository.

`measure_fixes.py` measures the scanner on code that was not written for this skill: small repairs from the history of public Go projects that you download yourself. It reads the code before and after each repair, and builds or runs nothing. With 1,200 changes it takes about 30 minutes.

`labels.py` reads the labels, `proof_cases.py` holds the packages and proofs used to test the prover. [`samples`](./samples) holds code with deliberate defects and matching code that is correct.
