# Scripts

| File | Does |
|---|---|
| `verify.py` | Collects claims, records and locks the plan, keeps the roles apart, runs checks with their controls, brings in the person, reports, and updates the POA&M |

Standard library and git only. Run it with `--help`. It runs the commands of an approved plan, in a clean copy, without tokens or passwords in its environment. This is not a sandbox, so use a container for code you do not trust. It never gives a role, signs or closes anything by itself.
