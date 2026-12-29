# File formats

Lists are CSV or JSON. More than one value in a cell is separated by `;`. Dates are `2026-12-31`.

## Lots

| Column | Contents |
|---|---|
| `id`, `kind`, `what`, `made_by` | Required. `kind` is `change`, `document`, `ai-work` or `hardware` |
| `units` | How many, or their names. 1 if empty |
| `made_by_model` | The AI model, if an AI made it |
| `approved_by`, `approved_on` | Required before a change or hardware is released |
| `where` | Environment, such as `production: Line 1`. `unknown` counts as production |
| `parts` | Languages, logic, operating systems, virtualization, peripherals, protocols and conduits, as named on `INTERDEPENDENCIES.md` |
| `needed_by` | Date. Fewer than `rush_days` from now counts as rushed |
| `because` | `planned`, `schedule`, `security event`, `incident` or `failure`. Everything but `planned` counts as rushed |
| `safety` | `yes` or `no`. A safety part always counts |
| `item` | POA&M item |

## Checklists

`id`, `check`, `class` (`critical`, `major`, `minor`), `limit`, `how`, `evidence`, and if needed `when` (`production`, `safety`, `rushed`) and `auto` (`approval`, `scope`, `secrets`, `leftovers`, `unfinished`, `tests`), which lets `facts` fill it in.

## Results

`check`, `unit`, `result` (`pass`, `fail`, `na`), `observed`, `evidence`. A path is seen from the folder of the list.

## Maintenance

| Column | Contents |
|---|---|
| `id`, `subject`, `task`, `test`, `owner` | Required. `test` is the result that shows it was really done |
| `about` | `asset`, `person`, `data` or `operation` |
| `phase` | `design`, `build`, `install`, `operate` or `retire` |
| `type` | `preventive` with `every_days`, or `predictive` with a limit in `low` or `high` |
| `lead_days` | How long before the limit somebody has to act |
| `last_done` | Date, if known |
| `class` | `critical` tasks can hold a release |
| `parts`, `where` | What depends on it. If both are empty, a critical task holds every release |

## Events and planted mistakes

- Events: `id`, `what`, `when`, `lots`, `preventable` (`yes`, `no`, `unknown`), `prevented_by` (maintenance IDs), `found_by` (check IDs).
- Planted mistakes: `id`, `lot`, `unit`, `check`, `what`.

## Limits

Shown and set with `policy`. A change needs a new approval.

| Limit | Default | Meaning |
|---|---|---|
| `good`, `bad` | 1, 10 | Percent of defective units that is still good work, and that must be found |
| `reject_good`, `accept_bad` | 5, 10 | Percent risk for each mistake |
| `minor_bad` | 20 | The same as `bad`, for minor defects |
| `second` | 10 | Percent of ordinary results that a second inspector repeats |
| `rush_days` | 5 | Fewer days than this count as rushed |
| `after_days` | 14 | Days until the second look, and until prevention is named |
| `found`, `planted` | 90, 20 | Percent of planted mistakes an AI has to find, once this many were planted |
| `baseline` | 20 | Lots before a chart gives signals |

## For other skills

- `quality-findings.json`: defects, for the import of the POA&M tracker.
- `events-for-validation.csv`: for `validate.py collect --events`.
- `changes-to-complete.csv`: approved changes for `validate.py turnover` and `changes`. A person adds the item and its approved version, checksum or value.
