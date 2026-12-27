# Attribution

`attribution.py` keeps the same six answers for every action and decision, by a person or an AI, in every skill: **who, what, when, where, how and why.**

| Answer | What is kept |
|---|---|
| Who | The name, and whether it is a human or an AI. For an AI also its model and session |
| What | The action or decision, and what it is about |
| When | Date and time |
| Where | Plant, environment, repository, device or record |
| How | The tool and step, the role, and the evidence |
| Why | The reason |

## Use

Every tool of the catalog takes `--by`, `--why` and `--where`, and for an AI `--agent`, `--model` and `--session`. An agent can say it once:

```
export ACTOR_BY="YOUR_NAME" ACTOR_MODEL="MODEL VERSION" ACTOR_SESSION="ID" ACTOR_WHY="why you do this task"
```

- **An AI that leaves out its name, model, session or reason is refused.**
- What a person leaves out is shown as `NOT GIVEN` or `NOT NAMED`, and counted at the top of the table.
- The answers are part of the protected history, so `audit` notices when somebody changes them.

## Where it goes

| Place | What it has |
|---|---|
| Every report | A part named *Traceability*, a JSON list `attribution`, and a CSV file with one line for each step |
| POA&M and punch list | A column with the whole way of each item, and a sheet with every step |
| Files for another skill | `attribution.csv` beside them |
| Handoffs | `handed_over`, with the steps before |
| Pull requests | The steps from the scan to the fix |

Follow a finding over several skills:

```
python3 attribution.py show results.json connections.json evidence.json handoffs/*.json
python3 attribution.py missing quality-report.json
```

## For a new skill

Call `attribution.parse(ap)` instead of `ap.parse_args()`. Put `@attribution.traced` before each function that writes a report or files for another skill. A tool without a record uses `stamp` and `section`. `build_interdependencies.py --check` stops when a skill does not do it.

## Limits

Names, models, sessions and reasons are what somebody typed. The tool cannot prove them. It does not know what was done outside the tools and never recorded. Records from an earlier version have no model, place or reason for old steps. They show `NOT GIVEN`.

Reports name people. Tell them first, follow the law and the agreements at your site, and keep reports private. Do not use them to rate people.

[`GAPS.md`](./GAPS.md) says why, and what a person adds, how and where, to close each limit. [`evals`](./evals) tests all skills together.
