# Variant for machine learning models

A model can rank or forecast from the tracker's data. It cannot decide, approve or close.

| Use | Input | Output |
|---|---|---|
| Predict items likely to miss their due date | `items` and `history` in `POAM_punch_list.json` | A score for each item ID |
| Spot findings that tend to return | `reopened`, `rule`, `shared_cause` | A score for each rule or cause |
| Group similar items | `title`, `weakness`, `scope` | Group labels |

- Use only what was known at the time you predict from. `history` has a time on every entry, so cut it there. Fields such as `closed_on` and `status` give the answer away.
- One project has too few items to learn from. Say so, and compare any model with a simple rule such as "oldest first".
- Leave out the names of people. A model that scores people's performance is outside this skill.
- Show scores beside the item for a person to consider. Do not write them into severity, status or due date.
