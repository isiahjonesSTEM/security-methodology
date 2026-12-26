# Scripts

| File | Does |
|---|---|
| `verify.py` | Collects claims, records and locks the plan, runs checks with their controls, keeps the person in the loop, reports, and updates the POA&M |

Standard library and git only. Run it with `--help`. It runs the commands of a plan that a person approved, in a clean copy, without tokens or passwords in its environment. This is not a sandbox, so use a container for code you do not trust. It cannot approve, review or close anything.
