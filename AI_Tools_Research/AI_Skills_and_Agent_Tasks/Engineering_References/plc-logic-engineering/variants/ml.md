# Variant for machine learning models

| Use | Input | Output |
|---|---|---|
| Suggest conditions for an element | Tags, descriptions, drawings | Conditions of the library, for a person or an AI to check |
| Pairs that exclude each other | Long recordings of outputs | Outputs that were never on together, as questions |
| Values that belong together | Long recordings of sensors | Values to compare, for BACK-10 and VALUE-03 |
| States that were never seen | Recordings and the states of the logic | States that no test has reached |
| Logic that looks like known mistakes | Rungs and blocks with answers from `look` | Places to read first |

- What was never seen together is not forbidden, and what was seen often is not allowed. A person decides.
- The dangerous states are missing in the data, because they did not happen. A model cannot learn from their absence that they are impossible.
- Do not use a model as a protection, or to call a condition shown, not applicable or safe.
- Do not send recordings or logic to a model outside your control. They say how to hurt the plant.
