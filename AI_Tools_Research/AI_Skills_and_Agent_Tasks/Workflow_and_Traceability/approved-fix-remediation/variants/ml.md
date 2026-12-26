# Variant for machine learning models

A model can rank and estimate. It cannot approve a fix, choose who makes it, or allow anything in production.

| Use | Input | Output |
|---|---|---|
| Estimate which fixes are likely to fail their retest | `rule`, `scope`, `shared_cause`, size of the change | A score for each item ID |
| Suggest items a person may want to keep manual | `weakness`, `file`, `title`, `found_in` | A score and the fields behind it |
| Estimate how long a fix takes to reach production | `history` entries that start with `applied in` | A range in days |

- The data is in `POAM_punch_list.json`, exported by `poam-and-traceability`.
- Labels for a failed retest are `test failed` entries in the history. Use only what was known before that entry.
- One project has too few items to learn from. Say so, and compare with a simple rule such as "same result as the last fix of this rule".
- Do not learn from who approved or fixed something. Scoring people is outside this skill.
- Show a score beside the question for the person. Do not fill in the plan with it.
