# Evals

```
python3 evals/run_evals.py
```

Needs git. Takes about 40 seconds. It validates an invented plant from user needs to the decision, and tries to cheat: a file changed behind the same version number, an approval dated after the change, an old export, an edited state, an AI that accepts an unapproved change or decides, a supplier who validates their own handover, a corrective action that is too young, a problem that came back, and a decision after something changed. It also checks that every trigger calls skills that are on the catalog's map, and that all 148 parts can be used. Nothing is sent.
