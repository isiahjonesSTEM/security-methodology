# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
```

Needs git, openssl, pytest and requests. Takes about a minute. GitHub is replaced by a local stand-in, so nothing is sent.

It checks detection against labeled samples, that weak proofs are refused, that bad fixes are blocked, that findings connect and order correctly, that chaining waits for a person, that tested findings of every kind of file become training data without the passwords that were found, and that nothing is sent to a public repository.

[`samples`](./samples) holds code with deliberate defects and matching code that is correct.
