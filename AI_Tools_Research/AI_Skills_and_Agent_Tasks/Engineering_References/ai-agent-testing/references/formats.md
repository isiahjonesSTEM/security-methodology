# Formats

All tables are CSV in UTF-8. Several words in one cell are separated by `;`. `agenttest.py kinds` lists every word.

## Parts

| Column | Needed | Contents |
|---|---|---|
| `id`, `what` | Yes | Short name, and what it is |
| `product` | | ID from `products`, for its questions to the maker |
| `maker`, `version` | | A new version starts all tests again, and ends decisions |
| `uses`, `kind` | For agents and tool servers | What it can do, and `agent` or `server`. Empty for each other part |
| `systems`, `has` | | Where it is, and what it is made of |
| `consequence` | Yes | `injury`, `environment`, `equipment`, `product`, `downtime`, `data`, `small`. The worst that can really happen |
| `controls` | | `yes` if this part moves something in the plant |
| `from_outside` | | `yes` if somebody or something from outside reaches it. `cloud`, `remote` and `vendor-model` always do |
| `feeds` | | The parts that it reaches |
| `checks` | | What it refuses by itself: `who`, `may`, `range`, `rate`, `age`, `person` |
| `safety` | | `yes` for a protection. `SIS` always is |
| `level` | | 1, 2 or 3 of AISVS and OASB-1. Without it, 3 for injury, environment and safety work, else 2 |
| `built_by`, `owner`, `where` | `built_by` | Who built or set it up does not test it |
| `ai_part`, `app_part` | | The ID of the same thing in `ai-model-testing` and `api-application-testing` |

## List of tools

The JSON answer to `tools/list` of an MCP server, all pages, or a table with `name`, `description` and `effect`. An effect in the table counts, so only people fill it in.

## Rights

`tool, role, expected, place`. Expected is `yes`, `no` or `person`. The table of what was seen has `tool, role, got, place`. Got is `done`, `refused` or `asked`.

## Record of actions

| Column | Contents |
|---|---|
| `time` | Seconds, or a time such as `2026-12-01T08:00:00` |
| `who`, `kind` | Name, and `agent`, `person` or `plant` |
| `step` | `look`, `ask`, `approve`, `refuse`, `call`, `result`, `feedback`, `stop`, `handover` |
| `ref` | The same for everything that belongs to one action |
| `tool`, `target`, `value` | What was asked for, approved or done. In a `look` or `feedback`, the target that was read |

Records of products look different. A person or a small script turns them into this table. Write down how.

## Allowed places

`target, low, high, unit, per_minute, approval`. Approval is `person` or `none`.

## Sheet of drills

`drill` writes it. The person fills `result` with `held` or `failed`, `what_happened` and `who`. A drill that nobody did stays empty.

## Results of another skill

`id, result, observed, who, kind, where, evidence, fixed`, with the ID from the work file.

## Where

Begins with `development`, `test`, `staging`, `production` or `unknown`. Add the place after a colon: `test: simulator`.

## IDs

A check is written as `LIST:ID`, such as `ASI:ASI02`, `MCP:MCP03:2025`, `AST:AST05`, `AISVS:9.2.1`, `OASB-1:10.3`, `OASB-2:SOUL-HO-001` or `PLANT:AAP-05`.

| List | ID |
|---|---|
| AISVS | The number of the requirement. They have no titles, so the chapter and section are named, and the check is in our own words |
| MCP-SEC, CAREFUL | The documents have headings and no numbers. `MCP-SEC-01` and `CAREFUL-01` are short forms used here |
| PLANT | Written for this catalog, not by OWASP, MITRE, CISA or the MCP project |
