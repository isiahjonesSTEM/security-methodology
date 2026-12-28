# Formats

All tables are CSV or JSON. Several values in one cell are separated with `;`. Dates look like `2026-12-31`.

## The plan. Each change needs a new approval

| Table | Column | Meaning |
|---|---|---|
| `items` | `id`, `what`, `owner` | |
| | `kind` | change, document, ai-work, hardware, code, logic, device, service, verification, validation. An AI is measured for one of these |
| | `consequence` | The worst that can really happen: injury, environment, equipment, product, downtime, data, small |
| | `protection` | Does it touch a safety function, relay, interlock or alarm? yes or no. Everything else counts as not known, and as yes |
| | `parts` | Names from `INTERDEPENDENCIES.md`, such as `Python;Modbus TCP` |
| | `leads_to` | Items that it can reach or influence |
| | `last_look` | When somebody last thought about its effort |
| | `works` | IDs of work in other skills, such as `QC-GW-*` |
| `criteria` | `id`, `criterion`, `how`, `evidence` | One sentence that is true or false, how it is tested, and what shows it |
| | `item` | Items, or `*` for all |
| | `lens` | safety, quality, security |
| | `never` | yes, if it is something that must never happen |
| | `source` | Law, contract, user or risk |
| `roles` | `id`, `who`, `team`, `deputy`, `until` | |
| | `role` | maker, tester, approver, releaser, owner, process-owner, functional-safety, protection-engineer |
| | `for` | Items, or `*` |
| | `account` | person, script, shared or ai |
| | `skill`, `skill_until` | What shows that the person can do it, and until when it counts |
| `gates` | `id`, `what`, `evidence`, `released_by` | |
| | `for` | Items, kinds, or `*` |

## The work

| Table | Column | Meaning |
|---|---|---|
| `work` | `made_by`, `tested_by`, `approved_by`, `released_by` | Names. The matching `_on` is the date |
| | `made_with`, `tested_with`, `released_with` | The AI model, if it was an AI |
| | `version`, `tested_version`, `place`, `result` | result is pass, fail or not tested |
| | `evidence` | A file beside the table gets a checksum. Any other text is only a name |
| | `gate`, `gate_evidence` | What it had to pass, and what was there |
| | `open_point`, `owner`, `until`, `closed` | What was left out |
| | `because` | planned, schedule, security event, incident, failure |
| | `instructions`, `sessions` | Version of the instructions of the AI, and whether its session is on record |
| `models` | `model`, `maker`, `work`, `planted`, `found`, `critical_missed`, `on`, `measured_by`, `evidence`, `instructions` | One measurement. Only a person loads it, with a file |
| `misses` | `model`, `work`, `what`, `on`, `critical` | What an AI missed in real work |
| `owners` | `kind` | process, connections, maintenance, duty, source, interface, exceptions, records |
| | `what`, `owner`, `deputy`, `every_days`, `last` | |
| | `within` | For a duty: the time limit |
| | `system` | For a source: which system counts |
| `goals` | `measure`, `better`, `goal`, `value`, `on`, `owner`, `action` | better is more or less. action is what follows when it is missed |
| `mistakes` | `made_in`, `found_in`, `could_in` | plan, design, build, test, install, accept, operate |
| `pilots` | `what`, `goal`, `until`, `result`, `decision`, `decided_by` | decision is adopt, stop or extend |

## Limits

| Limit | Proposal | Meaning |
|---|---|---|
| `found` | 90 | Percent of planted mistakes an AI has to find |
| `planted` | 20 | Planted mistakes needed before that counts |
| `measured_months` | 6 | Months until an AI is measured again |
| `high_months`, `medium_months` | 12, 24 | Months until the effort of an item is looked at again |
| `exceptions_days` | 90 | Days until somebody looks at all exceptions again |
| `decision_months` | 13 | Longest time for a decision about an always-finding |
| `enough` | 20 | Cases needed before a number says something |
| `rush_days` | 5 | Fewer days than this count as rushed. Passed on to quality control |

None of them comes from a standard. Change them with `policy`. The plan then needs a new approval.

## States of a check

`found`, `open`, `prepared` (an AI answered), `look right` (the records show nothing against it), `met` and `not needed` (a person confirmed). When the records change, `met` becomes `open` again.
