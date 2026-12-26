# Variant for machine learning models

A model can rank and flag. It cannot verify, approve, repeat a check as the human tester, or accept a result.

| Use | Input | Output |
|---|---|---|
| Suggest which claims need more independence | `kind`, `priority`, `rule`, earlier disagreements | A score for each claim ID |
| Flag results that look unusual | Results of the same check over time, run time, length of output | A score and the fields behind it |
| Suggest extra checks for a person to repeat | Share of disagreements by kind | Claim IDs, **in addition** to those the tool chose |
| Flag requirements that are hard to verify | Requirement text | A score, for the person to look at |

- The data is in `verification-report.json`.
- A label is only a claim that a person accepted as verified or failed. Disagreements and inconclusive checks have no label.
- Never lower what a person repeats because of a score. The unforeseeable share would then no longer protect anything.
- Do not score people.
- One project has too few claims to learn from. Say so.
