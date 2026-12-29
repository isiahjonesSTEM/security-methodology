# File formats

Lists are CSV or JSON. More than one value in a cell is separated by `;`. Dates are `2026-12-31`, or with a time `2026-12-31 14:30`.

## Cases

| Column | Contents |
|---|---|
| `id`, `kind`, `what`, `when` | Required. `capa.py kinds` lists the kinds |
| `where`, `parts` | Environment, and languages, logic, operating systems, virtualization, peripherals, protocols and conduits as named on `INTERDEPENDENCIES.md` |
| `lens` | `safety`, `quality`, `security`, if you know already that it is more than one |
| `severity` | `critical`, `high`, `medium` or `low` |
| `count`, `period_days` | How often it happened, in how many days |
| `worked_on` | Who made or changed it. They cannot challenge the analysis |
| `items` | POA&M items |

## Containment

`id`, `what`, `owner`, `until`, `shown_by`, and `safety`, `quality`, `security` with `better`, `same`, `worse` or `unknown`.

## Timeline and barriers

- Timeline: `when`, `what`, `source`, `type` (`normal`, `different`, `warning`, `event`, `response`).
- Barriers: `barrier`, `lens`, `did` (`worked`, `failed`, `missing`, `bypassed`, `too weak`), `why`.

## Causes

| Column | Contents |
|---|---|
| `id`, `cause` | Your ID, and a whole sentence |
| `effect` | The ID of the cause it leads to, or `TOP` |
| `path` | `occur`, `escape` or `system` |
| `category` | `people`, `method`, `machine`, `material`, `measurement`, `environment`, `management`, `design`, `supplier`, `access` |
| `gate` | For a cause with several causes below it: `all` or `any`. For `TOP`, use `--gate` |
| `answers` | The questions that this cause answers |

## Actions

| Column | Contents |
|---|---|
| `id`, `action`, `owner`, `due` | Required |
| `type` | `eliminate`, `replace`, `engineer`, `detect`, `maintenance`, `check`, `procedure`, `training` |
| `causes` | The causes it removes or blocks |
| `safety`, `quality`, `security` | `better`, `same`, `worse` or `unknown` |
| `because` | Needed for `worse`: how it is made up for |
| `test`, `every_days`, `low`, `high`, `lead_days`, `about`, `subject`, `phase` | For `maintenance`, as in quality control |
| `limit`, `how`, `checklist` | For `check` |

## Other places

`place`, `same_cause` (`yes`, `no`, `not looked`), `observed`, `looked_by`, and `dealt_with` for `yes`.

## For other skills

| File | For |
|---|---|
| `events-for-validation.csv`, `actions-for-validation.csv` | `validate.py collect --events ... --actions ...` |
| `maintenance-for-quality-control.csv` | `qc.py maintenance` |
| `checks-for-quality-control.csv` | Rows to add to the checklist named in the first column |
