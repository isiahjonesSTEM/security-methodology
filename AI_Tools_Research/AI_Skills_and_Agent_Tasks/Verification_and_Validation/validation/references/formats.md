# File formats

All lists are CSV or JSON. Templates are in `assets`. More than one value in a cell is separated by `;`. Dates are `2026-12-31`, or `2026-12-31 14:30` with a time.

## Needs

| Column | Contents |
|---|---|
| `id`, `need` | Required. The need in the words of the user |
| `kind` | `need`, `scenario` (a way of working), `misuse` or `risk`, `safety`, `acceptance` |
| `user`, `situation` | Who needs it, and when |
| `covered_by` | IDs of the requirements that cover it |
| `parts` | Languages, logic, operating systems, virtualization, peripherals, protocols and conduits it uses, as named on `INTERDEPENDENCIES.md` |
| `stage` | For `acceptance`: `FAT`, `SAT` or `UAT` |

## Inputs and outputs

`id`, `from`, `to`, `carries`, `parts`, `priority`.

## Events

| Column | Contents |
|---|---|
| `id`, `what`, `when` | Required, with the time |
| `kind` | See step 1 of `SKILL.md`. Without one it is an `incident` |
| `affects` | Claims it touched, or `*` when nobody knows |
| `parts` | Parts it touched. The tool adds what is built on them |
| `where` | Environment, such as `production: Line 1` |
| `new` | `yes` if it was not there before |
| `restored_by` | Who got it working again. This person cannot validate it |
| `level`, `level_by`, `level_reason` | Another level: `targeted`, `extended` or `full`. Lowering it needs the name and the reason |

## Corrective actions

| Column | Contents |
|---|---|
| `id`, `problem`, `cause`, `action`, `who` | Required |
| `event` | The events it answers |
| `done_on` | When it was finished. Empty: nothing to validate yet |
| `check_on` | One or more dates after that |
| `items` | POA&M items it should prevent from coming back |

## States and approved changes

A state is a folder, a tag of a repository, a list from `sha256sum`, or a CSV with `place`, `item` and at least one of `version`, `sha256` and `value`. An approved item without a place belongs in every place.

| Column of the change list | Contents |
|---|---|
| `id`, `item`, `change` | Required. `item` can be a pattern such as `plc/*`. `change` is `added`, `removed` or `changed` |
| `place` | The place, or `*` for all |
| `to_version`, `to_sha256`, `to_value` | The approved result. One is needed, except for `removed` |
| `approved_by`, `approved_on` | Without both it is not approved. The date has to be before the state was taken |
| `done_by`, `reason` | Who made it, and what it is for |
| `kind`, `parts`, `affects` | As for events. In production, a change that names neither part nor claim counts as touching everything |

## Handover, work and conditions

- Handover: `id`, `what`, `who`, `result`, `priority`. The one in `who` cannot validate it.
- Work of people: `id`, `work`, `who`, `result`, `priority`, as in `independent-verification`.
- Conditions: `claim`, `condition`, `owner`, `until`, and `safety_person` for safety.

## Plan

The fields are those of [`independent-verification`](../../independent-verification/references/plan-format.md), with these additions for each check:

| Field | Contents |
|---|---|
| `case` | Also `degraded`, `emergency`, `maintenance`, `recovery` and `misuse` |
| `setting` | `real`, `representative`, `simulated` or `paper` |
| `differs_from_real_use` | What is not like the real use. Needed unless it is `real` |
| `users` | Who does it |
| `realism_reason` | Why no check can be real or representative |
| `would_show` | For corrective actions: how the problem would be seen if it were still there |

## Record and reports

`u.db` is one SQLite file with claims, checks, results, events and a history that cannot be edited. The report comes as a page, as JSON and as CSV. `validation-findings.json` can be imported by the POA&M tracker. The list of differences is a CSV in the folder you give to `turnover` and `changes`.
