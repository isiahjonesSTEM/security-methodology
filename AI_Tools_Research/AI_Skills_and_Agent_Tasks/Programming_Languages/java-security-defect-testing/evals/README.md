# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
python3 evals/run_evals.py detection proofs      only these parts
```

Needs git and a Java development kit, 8 or later. Every version found is used for some of the proofs. Takes about four minutes with five versions. GitHub and the vulnerability service are replaced by local stand-ins, so nothing is sent.

It checks detection against labeled samples, that every check has a sample, that the correct sample is real Java, that every public class of the installed Java versions is classified, that signatures, versions and calls are read from archives, that proofs catch twelve kinds of defect, that weak proofs and proofs that leave the machine are refused, that bad fixes are blocked, that findings connect and order correctly, that approved fixes reach the remediation skill, that tested findings of every kind of file become training data without the passwords that were found, and that nothing is sent to a public repository.

`measure.py` measures the scanner on two public test sets that you download yourself: Juliet Java 1.3 of NIST and the OWASP Benchmark 1.2. It takes a few minutes.

`proof_cases.py` holds the class and the proofs used to test the prover. [`samples`](./samples) holds code with deliberate defects and matching code that is correct.
