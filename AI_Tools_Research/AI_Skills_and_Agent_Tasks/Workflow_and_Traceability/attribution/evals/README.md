# Evals

```
python3 evals/run_evals.py
```

Takes about one minute. It starts the tool of every skill in the catalog, and checks that an AI without a reason is refused, that a report shows who, what, when, where, how and why for people and AIs, and that nobody can change the answers without `audit` noticing it. Then it follows one invented defect from the scan over the POA&M, quality control and a handoff, and looks for each step. Nothing is sent.
