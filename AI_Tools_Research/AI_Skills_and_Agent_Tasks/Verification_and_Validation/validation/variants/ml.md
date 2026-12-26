# Variant for machine learning models

A classifier, detector or anomaly model can help at large scale, if its answer is treated as a measurement.

**As a tester for one question,** such as "no unknown device in this cabinet photo" or "alarms per hour as before":

- The plan names model, version, threshold, and the error rates measured on material of the same site and season. Without them the result is inconclusive.
- `control` runs the model on a known bad example. It has to be found.
- A score near the threshold is inconclusive. Agree on the range before.
- The second tester uses another model, another method, or looks at the material.

**As early warning,** without deciding anything:

| Use | Input | Output |
|---|---|---|
| Notice that production moved away from the approved state | Exports or logs over time | A reason to take a new snapshot |
| Notice that a problem comes back | Alarms, stops, quality data after a corrective action | A reason to validate the action again |
| Suggest what else a change touches | Parts, connections, earlier events | Claim IDs, **in addition** to those the tool chose |
| Notice another way of use | Load, shift, product, operating data | A `use` event for a person to look at |

- It cannot be planner, approver or reviewer, and it cannot lower a level of validation.
- A model that watches the product is part of what has to be validated when it changes: record a `people` event.
- Do not score people. Remove names before training.
