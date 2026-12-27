# Scripts

| File | Does |
|---|---|
| `qa.py` | Keeps the plan, roles, results of AIs, work, decisions and answers, compares them, and writes the report and the files for other skills |

Standard library only. It uses the record of [`quality-control`](../../quality-control) and [`independent-verification`](../../../Verification_and_Validation/independent-verification), with its protected history. Run it with `--help`. It reads reports of other skills and changes nothing in them. Only `push` writes to the POA&M.
