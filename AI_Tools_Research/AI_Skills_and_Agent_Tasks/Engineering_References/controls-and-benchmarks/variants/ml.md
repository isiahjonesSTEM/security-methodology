# Variant for machine learning models

| Use | Input | Output |
|---|---|---|
| Suggest a design rule for an item | Title, control and CCI numbers | One or two rules, for a person or an AI to check |
| Suggest what can disturb control | Item texts, and earlier trials with their results | Items to try first |
| Unusual settings | Exports of many similar systems | Settings to ask about |
| Unusual changes | Changes over time, with approvals | Changes to look at first |
| Checks that often fail | Results of shared checks | What to test earlier next time |

- A suggestion is not a state. Only the rules in `SKILL.md` make a control `works`.
- What most systems have can still be wrong on all of them. Compare with the approved baseline, not with the crowd.
- Do not use a model to skip a check, call an item not applicable, or give a grade.
- Rare and dangerous changes are missing in the data.
- Remove names, addresses and secrets before training. Do not send exports to a model outside your control.
