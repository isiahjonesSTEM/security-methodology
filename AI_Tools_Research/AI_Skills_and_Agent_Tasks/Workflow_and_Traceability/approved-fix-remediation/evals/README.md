# Evals

```
python3 evals/run_evals.py
```

Needs git, openssl, and the Python packages requests and pytest. Two real defects are found, fixed, retested by the Python skill, tracked and closed. It also tries to skip approval, change a patch or its evidence after approval, fix manual items, touch production without permission, and send to a public repository. Takes about a minute. GitHub is replaced by a local stand-in, so nothing is sent.
