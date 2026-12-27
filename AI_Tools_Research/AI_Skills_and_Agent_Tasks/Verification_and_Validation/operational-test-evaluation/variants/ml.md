# Variant for machine learning models

| Use | Input | Output |
|---|---|---|
| Small stops and restarts that nobody recorded | Signals of the historian | Times for a person to look at, as candidates for `failures` |
| The same failure under different words | Texts of failures and shift books | Pairs for `same_as`, for a person to confirm |
| Early signs of wear | Temperatures, currents, vibration, times | Where to look before the next event |
| Shifts or conditions that differ | Values with shift, load and season | Groups for `group_by` |
| Times that look too regular | Hand-written times and values | Lines to talk about with the observer |

- A model does not score a failure, answer a question, or say that a system is reliable.
- A failure that never happened is not in the data. So no failure found is no proof.
- Do not fill gaps with predicted values. A gap stays a gap.
- Rare events, such as a failed protection, matter most. Use rules for them, not a score.
- If the model was trained on this plant, it learned the normal state, bypasses included. Look at those first.
- Do not rate operators. The model says where to look. The record says who did what.
- An AI function that is itself under test is never its own judge. Use another model or a person.
- Measure the model like every other AI in a role: planted events, kind of work, version and date.
