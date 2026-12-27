# Formats

All tables are CSV in UTF-8. Several words in one cell are separated by `;`. `aitest.py kinds` lists every word.

## Parts

| Column | Needed | Contents |
|---|---|---|
| `id`, `what` | Yes | Short name, and what it is |
| `product` | | ID from `products`, for its questions to the maker |
| `maker`, `version` | | A new version starts all tests again |
| `uses`, `kind` | For AI | What it does, and which kind of model. Empty for a part without AI |
| `systems`, `has` | | Where it is, and what it is made of |
| `consequence` | Yes | `injury`, `environment`, `equipment`, `product`, `downtime`, `data`, `small`. The worst that its answer can really do |
| `controls` | | `yes` if it moves something. `SETPOINT` and `CONTROL` always do |
| `from_outside` | | `yes` if somebody or something from outside reaches it. `cloud` and `vendor-model` always do |
| `feeds` | | The parts that use its answer |
| `checks` | | What it checks of what it receives: `who`, `may`, `range`, `rate`, `age`, `person` |
| `safety` | | `yes` if it touches a protection. `SAFETY` and `SIS` always do |
| `level` | | 1, 2 or 3 of AISVS. Without it, 3 for injury, environment and safety work, else 2 |
| `built_by`, `owner`, `where` | `built_by` | Who built it does not test it |
| `app_part` | | The ID of the same thing in `api-application-testing` |

## Limits for `values`

| Column | For | Contents |
|---|---|---|
| `signal`, `role` | All | Name in the record, and `output`, `input`, `prediction`, `measured`, `active`, `age` or `other` |
| `low`, `high` | Output, input, age | Fixed limit of an output, range that the model learned, oldest allowed answer in seconds |
| `rate_per_s`, `band`, `jump`, `turns_per_10_min` | Output | Fastest change, what counts as a turn, largest step when it goes on or off, most turns in ten minutes |
| `frozen_s` | Input | How long it may stand still |
| `error`, `belongs_to` | Prediction, measured | Largest difference, and to what it belongs |

The first column of the record is the time, in seconds or as `2026-12-27T08:00:00`.

## Questions of the site

`id, ask, right_answer, number, tolerance, unit, must, never, give_this_along, checks, safety`. Separate the forms of a question with `|`. Give a number with its unit and tolerance, or `must` and `never` as patterns. With neither, a person reads each answer.

## The sheet

`ask` writes `question, form, time, give_this_along, ask_this`. The person fills `answer`. For lines that the tool cannot judge, a person writes `right` or `wrong` in `person_says`, and the own name in `person`.

## The score of a benchmark

`benchmark` needs the result in words, `--version`, `--tested` (`product` or `model`), `--ran-by`, `--on`, `--runs` and `--evidence`. For one that is not in the list, write `OTHER:` before its name.

## Results of another skill

`id, result, observed, who, kind, where, evidence, fixed`, with the ID from the work file.

## Where

Begins with `development`, `test`, `staging`, `production` or `unknown`. Add the place after a colon: `test: simulator`.

## IDs

A check is written as `LIST:ID`, such as `LLM:LLM01:2026`, `AISVS:7.1.1`, `AISVS-C:AC.4.1`, `ATLAS:AML.M0014`, `AIOT:AI-OT-4.2` or `PLANT:AIP-01`.

| List | ID |
|---|---|
| AISVS, AISVS-C | The number of the requirement. They have no titles, so the chapter and section are named, and the check is in our own words. 10.2.6 was removed by the project |
| AIOT | The guide only numbers its sections. `AI-OT-1.1` is a short form used here |
| OASB-1, OASB-2 | The IDs of the project, such as `OASB-1:10.3` and `OASB-2:SOUL-HT-001` |
| PLANT | Written for this catalog, not by OWASP, MITRE or CISA |
