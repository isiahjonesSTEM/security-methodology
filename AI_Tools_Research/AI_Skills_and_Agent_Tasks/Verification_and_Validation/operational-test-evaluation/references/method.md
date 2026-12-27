# Method

## From the mission to a number

| Step | Example |
|---|---|
| Mission | Keep the data hall below 27 degrees through a summer month and a grid loss |
| Critical task | Ride through a grid loss |
| Critical operational issue, a question | Does the hall stay inside of its limit through a grid loss? |
| Conditions | Summer, full load, day and night |
| Measure | Warmest sensor in the hall, at most 27 degrees |
| Data | 26.4 degrees in event E3 |
| Answer | Satisfied, not satisfied, or not resolved |
| Conclusion | Operationally effective, with limits |

Requirements are only one source of a limit. `basis` says which one: `required` by a document, `derived` from the mission by a calculation, `own` choice with an owner, or `none`. With `none`, a person judges the numbers.

## Types of measures

| Type | Data | Satisfied when |
|---|---|---|
| `hours` | Operating hours, and scored failures of the named systems | The lower limit of the time between failures reaches `min` |
| `starts` | Good ones of all tries | The lower limit of the share reaches `min` |
| `value` | Single values | The wanted `share` lies inside of `min` and `max`, and `number` values are there |
| `availability` | Times up, standby and down | The share reaches `min`. Planned and excluded time is shown beside it |
| `person` | Yes or no, with what the person saw | Everybody says yes. One no is read, and not outvoted |

## Intervals

A test is a sample of a longer life. So the tool never uses the average alone.

- **Hours:** constant failure rate, test ended by time. The lower limit comes from the Poisson distribution, which is the same as the usual chi-square formula with 2 x (failures + 1) degrees of freedom.
- **Starts:** exact limits for a share (Clopper and Pearson).
- Each limit is one-sided, with the confidence of the measure. 80 percent is set when nobody says another one. For a protection, take more, and ask the functional safety person.

| Seen | Average | At least, with 80 % |
|---|---|---|
| 1000 h, no failure | not known | 621 h |
| 1000 h, 1 failure | 1000 h | 334 h |
| 3000 h, 1 failure | 3000 h | 1002 h |
| 3000 h, 3 failures | 1000 h | 544 h |

| To show, without a single failure | 80 % | 95 % |
|---|---|---|
| 90 % of starts work | 16 starts | 29 starts |
| 95 % of starts work | 32 starts | 59 starts |
| 99 % of starts work | 161 starts | 299 starts |

Three results are possible. If the lower limit reaches the wanted value, it is satisfied. If even the upper limit does not, it is not satisfied. Between them, the test was too short, and that is said.

A constant rate does not hold for young systems with early failures, for worn parts, or for software that fails at one certain input. Then the interval is only a first look.

## What counts

A line of data counts when its event has ended, two people of different roles looked at it, the maker did not help more than in real life, and nothing was changed after it. The tool says for each measure what was left out, and why. Nothing disappears: lines taken out stand in the report.

Hours of several units side by side can be added, with the number of units in `total`. The tool refuses more hours than fit into the event.

## Scoring

| Class | Means |
|---|---|
| `mission` | The mission or a critical task fails |
| `essential` | A needed function is lost, and the reserve takes over |
| `other` | Something is broken, and nobody has to work in another way |
| `not-counted` | It did not happen in the tested system, or was a part of the test |

The first class comes from whoever recorded it. It changes when two people of different roles say the same other class. Until then, the first one counts. For a protection, the functional safety person speaks first. A failure that counts as mission or essential becomes a deficiency at once.

## Changes

After a change, data of the touched systems does not count any more. Whoever leads the test can show with `comparable` why it still does, for example because only a display text was changed. After a change of a protection, it is tested again. Proofs of places and permissions end with a change, too.

## Limitations

| Severity | Means | Best conclusion |
|---|---|---|
| minor | Does not touch an answer | yes |
| major | Weakens an answer | limits |
| severe | A question cannot be answered | not resolved |

A condition of the plan that nobody saw needs an event or a limitation. Otherwise the question stays not resolved.

## Always a finding, and decisions

Nine rules cannot be passed over in silence. Six of them nobody can decide away, because that would make the result untrue. For the others, the owner or the functional safety person decides in writing, with reason, evidence and an end. A decision ends at once when the thing changes, and always stands in the report.

## Three phases

| Phase | When | Decides about use? |
|---|---|---|
| `early` | During design and acceptance: look along, collect questions and data | No. It gives early warnings |
| `first` | Before or at the start of full use | Yes |
| `later-1`, `later-2` ... | Next season, version, year, or when a limit ends | Yes, again |
