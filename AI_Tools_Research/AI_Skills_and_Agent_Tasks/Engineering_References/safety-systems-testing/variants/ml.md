# Variant for machine learning models

| Use | Input | Output |
|---|---|---|
| Sensors that drift, stand still or move together with their neighbor | Long recordings | Questions for INP-04, INP-07 and INP-08 |
| Movement of a valve that gets slower | Times from tests and demands | Questions for OUT-01 and TIM-05 |
| Bypasses and resets that become usual | Event lists | Questions for BYP-09 and DIA-06 |
| Demands that nobody looked at | Event lists | Questions for REC-04 |
| Logic that looks like known mistakes | Networks with their answers | Places to read first |

- A score is a question. It never closes a check, delays a proof test, or replaces one.
- Dangerous states are rare in the data, because they did not happen. A model cannot learn from that that they are impossible.
- Never use a model as a safety function, vote, permissive or bypass.
- Keep recordings and logic inside of your control. They show where the protection is weak.
- Write model, version and training data into the record, with who, what, when, where, how and why.
