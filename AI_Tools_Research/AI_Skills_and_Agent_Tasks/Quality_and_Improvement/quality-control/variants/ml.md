# Variant for machine learning models

A classifier, detector or forecasting model can inspect many units, or predict maintenance, if it is measured first.

**As an inspector for one check,** such as "no bent terminal in the photo":

- Measure it with planted or known mistakes from the same product, camera and light. It has to meet the `found` limit with enough of them, like any AI.
- Set the threshold before the lot is opened. Units near it go to a person or another model.
- Record its results with `results`, under its name and version. The picture or file is the evidence.
- The second inspector uses another method, not the same model again.

**For predictive maintenance:**

| Use | Input | Output |
|---|---|---|
| Time until a limit is reached | Values of a predictive task, with load and temperature | A date with a range. Record the value itself with `measure` |
| Unusual behavior | Vibration, current, response times, error counts | A reason for an extra measurement |
| Which tasks to do earlier | Failures, age, environment | Task IDs, **in addition** to the planned dates |

- A model may bring a task forward. It may not delay one, or drop it. Only a person changes an interval.
- Test the forecast against past failures that the model did not see. Count the missed ones and the false alarms.
- A model learns from what happened. For new equipment, use the maker's intervals.
- Watch for drift: another supplier, season or camera. Measure again after each.
- Do not predict or score people. Training and permits have dates; that is enough.
