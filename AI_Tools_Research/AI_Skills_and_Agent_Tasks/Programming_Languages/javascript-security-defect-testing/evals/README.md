# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
python3 evals/run_evals.py detection proofs      only these parts
NODES=/folder/with/versions python3 evals/run_evals.py
```

Needs git and Node.js 18 or later. Every version found is used for the proofs, and `NODES` names folders that hold more, each with `bin/node` inside. Takes about a minute with two versions. GitHub and the vulnerability service are replaced by local stand-ins, so nothing is sent.

It checks detection against labeled samples, that every check has a sample, that new, old, typed and page syntax is read, that every public name of the installed Node.js versions is classified, that package versions are read from every kind of lock file, that proofs catch wrong values, errors, races, slow patterns and a blocked program, that weak proofs and proofs that leave the machine are refused, that bad fixes are blocked, that findings connect and order correctly, that approved fixes reach the remediation skill, that tested findings of every kind of file become training data without the passwords that were found, and that nothing is sent to a public repository.

`measure.py` measures the scanner on SecBench.js, a public list of 600 known weaknesses in packages of npm, that you download yourself. The packages are only read, never run.

`proof_cases.py` holds the code and the proofs used to test the prover. [`samples`](./samples) holds code with deliberate defects and matching code that is correct. Files of a sample project that other tools would take for real, such as `package.json`, end with `.sample`.
