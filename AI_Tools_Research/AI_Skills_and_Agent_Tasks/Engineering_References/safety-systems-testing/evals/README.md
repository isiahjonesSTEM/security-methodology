# Evals

Tests of the skill itself.

```
python3 evals/run_evals.py
```

Takes a few minutes, because the search tries every state. Every plant, person and number is invented, and nothing is connected.

It checks that each table problem is found and that complete tables give none, that votes and failure numbers agree with calculation by hand and with thrown dice, that planted mistakes in logic are found with a way that holds when it is played through, that the corrected logic is clean, that changes make earlier results old, that an AI cannot approve, decide or test without a signed order, and that dynamic testing, the PLC skill, acceptance testing, verification, validation, corrective action and the POA&M take over the files.

`safety-sample.L5X` is an invented export of a safety controller with deliberate mistakes.
