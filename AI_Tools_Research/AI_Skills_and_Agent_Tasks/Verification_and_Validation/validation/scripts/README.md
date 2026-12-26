# Scripts

| File | Does |
|---|---|
| `validate.py` | Collects user needs, parts, events and corrective actions, compares what is handed over and running with what was approved, sets the level of validation, keeps the roles apart, and records the decision of a user or the owner |

Standard library and git only. It uses `verify.py` of [`independent-verification`](../../independent-verification) for the locked plan, the roles, the checks and the reviews, so both skills keep the same record and rules. Run it with `--help`.

It never connects to a system, and it never writes to what it compares. Values that look like passwords or keys are not stored, only a mark that shows whether they changed.
