# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
python3 evals/run_evals.py detection proofs      only these parts
```

Needs git and the .NET SDK, 6 or later. Every .NET version found, and Mono, is used for some of the proofs. Takes about six minutes with ten versions. GitHub and the package services are replaced by local stand-ins, so nothing is sent.

It checks detection against labeled samples, that every check has a sample, that the correct sample compiles without a warning, that every public type of the installed .NET versions is classified, that versions, keys, dangerous parts and passwords are read from DLL and NuGet files, that proofs catch sixteen kinds of defect, that weak proofs and proofs that leave the machine are refused, that bad fixes are blocked, that findings connect and order correctly, that approved fixes reach the remediation skill, that tested findings of every kind of file become training data without the passwords that were found, and that nothing is sent to a public repository.

Two programs measure the scanner on data that was not written for this skill. You download the data yourself:

- `measure.py`: Juliet C# 1.3 of NIST, 28,940 cases. Takes about five minutes.
- `measure_fixes.py`: public security advisories for NuGet packages, and the changes that fixed them. Takes about ten minutes.

`proof_cases.py` holds the class and the proofs used to test the prover. [`samples`](./samples) holds code with deliberate defects and matching code that is correct.
