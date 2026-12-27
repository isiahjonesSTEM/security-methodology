# Formats

## Requirement list

CSV or JSON with these columns, or a text document with one requirement per line that starts with its ID, such as `REQ-7: The pump shall stop when the tank is empty.`

| Column | Contents |
|---|---|
| `id` | Your ID. Each one only once |
| `text` | One requirement |
| `kind` | `requirement`, `security` or `safety`. IDs such as `SR 3.5` (Input validation), `CR 2.1` (Authorization enforcement) or `SVV-1` (Security requirements testing) count as security, and a row with a SIL as safety |
| `priority` | `critical`, `high`, `medium` or `low` |
| `level` | Security level or SIL |

If a text changes later, collect it again. Earlier results for it stop counting.

## Work list

For work of people or other AIs that is not on the POA&M. CSV or JSON:

| Column | Contents |
|---|---|
| `id` | Your ID |
| `work` | What was done, on which item and version |
| `who` | Who did it. Required, because this person or AI cannot verify it |
| `result` | What they reported. Hidden from the testers until they are done |
| `priority` | `critical`, `high`, `medium` or `low` |

## Roles

| Role | Default | Given with |
|---|---|---|
| Approver | Person | `roles --approver ai`, for the whole plan |
| Second tester | Person | `roles --tester ai`, for all claims or with `--claims` |
| Reviewer | Person | `roles --reviewer ai`, for all claims or with `--claims` |
| AIs in production | Not allowed | `roles --ai-in-production "when, and how it is stopped"` |

Planner and first tester can always be an AI. `other-person` and `other-organization` keep a claim with people, whatever the roles say.

## Plan

| Field | Contents |
|---|---|
| `repeat_share` | Percent of the ordinary checks that a second tester repeats. At least one is always chosen |
| `id` | The claim. Leave the rest empty to plan it later |
| `independence` | `fresh-session`, `other-model`, `other-person`, `other-organization` |
| `made_by`, `made_by_model` | Who did the earlier work, and with which model |
| `criterion` | The exact result that makes the claim true |
| `production_allowed_reason` | Only if a person allows production: when, and how it is stopped |

Each entry in `checks`:

| Field | Contents |
|---|---|
| `case` | `normal`, `limit`, `negative` or `fault` |
| `method` | `test`, `analysis`, `inspection` or `demonstration` |
| `steps` | What to do, so that a stranger can repeat it |
| `expect` | What should be seen |
| `environment` | `development`, `test`, `staging`, `production` or `unknown`, with a detail after a colon |
| `command` | Runs in a clean copy of the repository. Leave empty for work by hand |
| `control` | A command that must **not** give the expected result |
| `second_command`, `second_control` | What the second tester runs instead, to look in another way |
| `version`, `fails_on` | The version to check, and one where the check must fail |
| `expect_exit`, `expect_text` | The exit code, 0 by default, and a pattern the output has to contain |
| `seconds` | Time limit, 300 by default |
| `differs_from_earlier_test` | How this check differs from the one somebody did already |

## Record and reports

`v.db` is one SQLite file with claims, checks, results and a history that cannot be edited. The report comes as a page, as JSON for other tools, and as CSV for a spreadsheet.
