# Evals

```
python3 evals/run_evals.py
```

Takes about one minute. It compares IDs, names, levels and rows with the crosswalk of the catalog, and tests the types, targets, approvals, every rule for a result, the seven outcomes of the comparison, the roll-up from component to system to zone, all findings, and the exchange of real files with verification, controls, corrective action and the POA&M. It also tries to cheat: a bench result as SL-A, a test in the running plant, an AI that confirms itself or sets a target, a lower target after a failed test, a changed record. One plant in which everything is done has to come out without a finding. Nothing is sent.
