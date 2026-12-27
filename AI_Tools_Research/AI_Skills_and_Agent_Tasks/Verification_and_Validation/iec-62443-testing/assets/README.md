# Assets

| File | Use |
|---|---|
| `requirements.json` | All requirements and enhancements with ID, official name and level, the checks for each component type, the system types, and the 56 own conditions |
| `handoffs.json` | What this skill passes to others, and what it takes |
| `zones-example.csv`, `systems-example.csv`, `assets-example.csv` | A building automation system and a burner management system, with one border between them |
| `paths-example.csv` | One way that uses the approved conduit, and one that does not |
| `measures-example.csv` | A compensating countermeasure that nobody tested yet |
| `claims-example.csv` | A certificate for another version |
| `people-example.csv` | People with roles, for `approvals`. The table `roles.csv` of `quality-assurance` works, too |

Names and plants are invented. `iec.py plan --out FOLDER` writes the test sheets.
