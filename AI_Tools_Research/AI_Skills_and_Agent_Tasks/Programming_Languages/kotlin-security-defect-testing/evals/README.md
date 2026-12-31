# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
python3 evals/run_evals.py detection proofs      only these parts
```

Needs git, a Java development kit and a Kotlin compiler. Every version of Kotlin found in the usual places and in the folders of `KOTLIN_VERSIONS` is used for some of the proofs, each with a version of Java that it can run on. Takes about 11 minutes with 17 versions. GitHub and the vulnerability service are replaced by local stand-ins, so nothing is sent.

It checks detection against labeled samples, that every check has a test, that the correct sample is real Kotlin without a warning of the compiler, that the grammar of Kotlin 1.0 to 2.5 is read, that every keyword and package of the installed Kotlin versions is classified, that versions, signatures, manifests and addresses are read from finished apps without running them, that proofs catch exceptions, races, deadlocks, loops without end and wrong answers, also inside of inline functions, that weak proofs and proofs that leave the machine are refused, that bad fixes are blocked, that findings connect and order correctly, that approved fixes reach the remediation skill, that tested findings of every kind of file become training data without the passwords that were found, and that nothing is sent to a public repository.

`measure_fixes.py` measures the scanner on code that was not written for this skill: small repairs from the history of public Kotlin projects that you download yourself. It reads the code before and after each repair, and builds or runs nothing. With 1,200 changes it takes about six minutes.

`labels.py` reads the labels, `proof_cases.py` holds the classes and proofs used to test the prover. [`samples`](./samples) holds code with deliberate defects and matching code that is correct.
