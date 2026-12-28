# Variant for machine learning models

| Use | Input | Output |
|---|---|---|
| Where to try more | Results so far, with values, order, load and version | Next values near a failure, inside of the limits of the order |
| Which cases first in a retest | Changes, touched parts, older failures | An order of cases. Every case of the retest still runs |
| Signals that are not normal | Recordings of normal behavior before the test | Times to look at: small restarts, slower cycles, drift, noise |
| Cases that say the same | Texts and values of cases | Pairs for a person to join |
| Failures with the same cause | Failed cases with time, state and version | Groups for corrective action |

- A model proposes values. The tool checks class, limits and order before anything is sent, and a person signed them.
- Random input finds a lot, and misses limits. Run the cases of `make` first. Keep the start value of random choices, so that each case can run again.
- A model that learned from this device learned its faults, too. Use the specification for what is right.
- Do not leave out cases because they always passed. After a change, that can be over.
- An AI that is itself tested here is never its own judge.
- Measure the model like every other AI in a role: planted faults, kind of work, version and date. The practice bench has thirteen faults to begin with.
