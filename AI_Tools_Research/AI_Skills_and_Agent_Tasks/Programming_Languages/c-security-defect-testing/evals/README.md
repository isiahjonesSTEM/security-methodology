# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
```

Needs git and gcc with its sanitizer libraries. Takes about half a minute. GitHub and the vulnerability service are replaced by local stand-ins, so nothing is sent.

It checks detection against labeled samples, that every check has a sample, that weak proofs are refused, that bad fixes are blocked, that findings connect and order correctly, that approved fixes reach the remediation skill, that tested findings of every kind of file become training data without the passwords that were found, and that nothing is sent to a public repository.

`measure_juliet.py` measures the scanner on NIST's Juliet C test suite, which you download yourself. It takes a few minutes.

[`samples`](./samples) holds code with deliberate defects and matching code that is correct.
