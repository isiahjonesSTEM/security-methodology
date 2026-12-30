# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
```

Needs git and g++ with its sanitizer libraries. Steps with clang++ run when it is installed. Takes about two minutes. GitHub and the vulnerability service are replaced by local stand-ins, so nothing is sent.

It checks detection against labeled samples, that every check has a sample, that the correct sample is real C++, that weak proofs are refused, that proofs catch five kinds of C++ defect with both compilers, that bad fixes are blocked, that results of other analyzers and sanitizers are read, that findings connect and order correctly, that approved fixes reach the remediation skill, that tested findings of every kind of file become training data without the passwords that were found, and that nothing is sent to a public repository.

`measure_juliet.py` measures the scanner on the C++ files of NIST's Juliet test suite, which you download yourself. It takes a few minutes.

[`samples`](./samples) holds code with deliberate defects and matching code that is correct.
