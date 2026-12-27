# Assets

| File | Use |
|---|---|
| `library.json` | 110 checks, 6 test places with their proofs, 12 system types, 49 own conditions, and 35 public sources |
| `handoffs.json` | What this skill passes to others, and what it takes |
| `missions-example.csv`, `tasks-example.csv` | A data hall that has to stay cool, and the four tasks that decide about it |
| `issues-example.csv`, `measures-example.csv` | One question for each conclusion, and how each one is answered |
| `definitions-example.csv` | What a failure is |
| `systems-example.csv`, `people-example.csv` | Three systems, one of them a protection, and people with roles, companies and shifts |
| `places-example.csv`, `events-example.csv` | Six events in five places. The window has dates of 2027, so change them |

Names and plants are invented. Load them in this order: systems, missions, tasks, issues, measures, definitions, people, places, events. `ote.py plan --out FOLDER` writes empty tables for data, times, failures and bypasses.
