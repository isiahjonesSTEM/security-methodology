# Variant for machine learning models

A classifier, detector or anomaly model can take part at large scale, if its answer is treated as a measurement.

**As a tester for one question.** The plan can use a model as a check, such as "no missing bolt in the photo" or "no unusual message in this capture". Then:

- The plan names model, version, threshold, and the error rates measured on material of the same kind. Without them the result is inconclusive.
- `control` runs the model on a known bad example. It has to be found.
- A score near the threshold is inconclusive. Agree on the range before.
- The second tester uses another model, another method, or looks at the material.
- Record it with `run`, so that the command, version and output are the evidence.

**As early warning,** without deciding anything:

| Use | Input | Output |
|---|---|---|
| Suggest which claims need more independence | `kind`, `priority`, `rule`, earlier disagreements | A score for each claim ID |
| Flag results that look unusual | Results over time, run time, length of output | A score and the fields behind it |
| Suggest extra checks for the second tester | Share of disagreements by kind | Claim IDs, **in addition** to those the tool chose |
| Flag requirements that are hard to verify | Requirement text | A score for the planner |

It cannot be planner, approver or reviewer, because those have to give reasons.

- The data is in `verification-report.json`. A label is only a claim that was accepted as verified or failed in a signed run.
- Never lower the share of the second tester because of a score. The unforeseeable share would then no longer protect anything.
- Do not score people, although the names of whose work it was are in the data. Remove them first.
