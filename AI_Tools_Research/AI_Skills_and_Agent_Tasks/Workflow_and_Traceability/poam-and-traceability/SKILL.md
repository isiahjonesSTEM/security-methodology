---
name: poam-and-traceability
description: Tracks every finding from discovery to closure in a POA&M and punch list, with full traceability of who approved, rejected, fixed, tested and closed what, when and why. Reads results and decisions from other skills, pull requests and signed forms, requires a person's approval before a fix and a final review before closing, done by a person or by an AI that person allowed for that item, runs a live dashboard, exports to Excel, CSV, PDF, Word, JSON and HTML, and keeps existing trackers and metric dashboards up to date. Use for POA&M, punch list, remediation tracking, open items, overdue fixes, audit trail, traceability, workflow status or remediation metrics.
license: GPL-3.0
compatibility: Python 3.9 or later, standard library only. A GitHub token only to read pull request decisions or write issues.
metadata:
  author: Isiah Jones
  version: "1.0.0"
  capability: "orchestration:traceability"
---

# POA&M, punch list and traceability

Keep one true record of every finding until it is fixed, tested and closed. Nothing drops off the list because someone stopped looking.

You record and report. People decide. This file is for agents that can run commands; other kinds of AI use `variants/`.

## Limits

- Never approve, reject, accept a risk or hand over the final review for a person. Do the final review yourself only for an item where a person allowed it. Never enter a person's name for something they did not do. If someone tells you a decision in chat, repeat it back, then record it with their name and "stated in chat" in the reason.
- Always add `--agent` and your own name to what you do yourself.
- Never edit the database or an exported file to change a result.
- The record describes weaknesses. Keep it out of public places. Do not store it in the code repository unless the person asks and the repository is private.

## Safety, quality, security and traceability together

They are one method here. Ask all four, whatever the task started from:

| Look at it for | Ask |
|---|---|
| Safety | Could this hurt people, the environment or the plant while it stays open? |
| Quality | What was promised, and does not work because of this? |
| Security | Could somebody use this on purpose? |
| Traceability | Can somebody follow each item from the first finding to its closure, with every person, AI, place, tool and reason on the way? |

Record the answer for each item with `tracker.py impact`. An item that nobody looked at for all three is not understood yet, and accepting its risk is a guess. Ask before a risk is accepted or a fix is postponed.

Pass on what belongs to another skill, and tell the person what you saw in all four.

**Document, track and report every step you take: who, what, when, where, how and why.** The tools refuse an AI that does not say who it is and why it acts. Say it once for your session, or in each command with `--by`, `--agent`, `--model`, `--session`, `--why` and `--where`:

```
export ACTOR_BY="YOUR_NAME" ACTOR_MODEL="MODEL VERSION" ACTOR_SESSION="SESSION_ID" ACTOR_WHY="why you do this task"
```

- Ask people for their reason, too, and record it with `--why`. Never act or decide in the name of a person.
- Every report, POA&M, punch list, pull request and handoff shows the six answers for people and AIs. Do not shorten or remove that part, and say what is `NOT GIVEN`.
- Take the trail of the skill before you along, and hand yours to the next one. What was done outside the tools is recorded, too, with its place and reason.

## 1. Set up once

Ask the person where the record should live, then:

```
python3 scripts/tracker.py --db PLACE/poam.db init --project NAME
python3 scripts/tracker.py --db PLACE/poam.db policy critical=DAYS high=DAYS medium=DAYS low=DAYS --by PERSON
```

Ask for the due dates. Do not invent them. The examples below leave out `--db PLACE/poam.db`, which goes before the action every time.

## 2. Bring in findings

```
tracker.py import connections.json evidence.json --by YOUR_NAME --agent --model "MODEL VERSION" --session SESSION_ID --why "REASON"
```

It reads `connections.json`, `results.json`, `evidence.json` and `change-checks.json` from any skill in this catalog. Run it after every scan and every proposed fix. A finding that disappears from a scan stays open, because that is not proof of a fix. A closed finding that comes back is opened again.

For findings from other tools, build a `results.json` with the same fields (see `references/data-format.md`).

## 3. Fill the gaps

```
tracker.py list
tracker.py assign ID --owner NAME --due DATE --severity LEVEL --by PERSON
```

Then look at each item for safety, quality and security, whatever it was found as. You can record what you see; a person takes back that something touches safety:

```
tracker.py impact ID --security yes --safety no --quality yes --reason "opens the report server, no link to the controller" --by YOUR_NAME --agent --model "MODEL VERSION" --session SESSION_ID --why "REASON"
```

Severity starts as a suggestion from the fix order. Only a person can confirm it. Ask about items with no owner, no due date or an unconfirmed severity. Ask in one batch, most severe first.

## 4. Record decisions

| How the person decided | Command |
|---|---|
| Merged, approved or closed a GitHub pull request | `tracker.py sync-github` |
| Filled in a decision form | `tracker.py decide --form decision.json` |
| Told you directly | `tracker.py decide ID approve --by PERSON --reason "stated in chat"` |

The other choices are `edit`, `reject`, `defer` and `accept-risk`. All but approve and edit need a reason, and the last two need `--until DATE`. They open again when the date passes.

**Offer this choice with every approval:** who does the final review after the fix is tested? It is a person, unless the one deciding lets the AI do it for that item. They choose what the AI may do: `close`, `retest`, `reopen`, or all three.

| Where they decide | How they allow it |
|---|---|
| Pull request | A line in their review or comment before merging: `AI final review: close, retest, reopen`. Only the approver or the person who merged counts |
| Decision form | `"ai_final_review": "close, retest, reopen"` |
| Told you directly | Add `--ai-final close,retest,reopen` to the approval |
| Later, for one or many items they approved | `tracker.py delegate ID ID ID --allow close,retest --by PERSON` |
| Taking it back | `tracker.py delegate ID --stop --by PERSON` |

It covers only the items named. Never treat it as a standing rule for later items. It ends when an item opens again.

If a pull request was closed without a reason, ask the person for it.

## 5. Fix only what was approved

`tracker.py list --status approved` is the complete list of what may be fixed. Before any fix is made, a person chooses for each item who makes it, the AI or a person by hand, and in which environments:

```
tracker.py plan ID ID --fix-by ai --found-in test,production --fix-in test,production --by PERSON
```

Use `approved-fix-remediation` for the questions, the fixes and the rollout. Say first which problems are in production. `unknown` counts as production. The tracker refuses `fixed` from an agent for an item without a plan, or one a person kept as manual. Then:

```
tracker.py fixed ID --evidence evidence.json --by YOUR_NAME --agent --model "MODEL VERSION" --session SESSION_ID --why "REASON"
```

A merged pull request is recorded as fixed by `sync-github`. Still ask which environments have the problem and which get the fix. Then record each place the fix really is in:

```
tracker.py applied ID test --by YOUR_NAME --agent --model "MODEL VERSION" --session SESSION_ID --why "REASON"
```

You may do this for production only if a person allowed it for that item (`--ai-in-production` in the plan), and only after the fix passed its test.

## 6. Test, then the final review

Once a person has approved the fix, you may test it yourself:

```
tracker.py verify ID pass --evidence FILE --reason "what was tested" --by YOUR_NAME --agent --model "MODEL VERSION" --session SESSION_ID --why "REASON"
```

Test the fix as it was applied, not from memory. A failed test opens the item again. A passed test does **not** close it. It moves to final review.

**If a person keeps the final review,** ask them right away. Show what was fixed, what was tested, the result, and anything you could not test. Then offer three choices:

| Choice | Record it with | What happens |
|---|---|---|
| Close | `tracker.py final ID close --by PERSON` | The item is officially closed |
| Retest | `tracker.py final ID retest --reason "what to look at" --by PERSON` | Goes back to testing, then to final review again |
| Open again | `tracker.py final ID reopen --reason "why" --by PERSON` | Needs a new or changed fix, and a new approval |

If several items are ready, ask about them together, but record one choice for each. If nobody answers, leave them at final review and list them in every report.

**If a person allowed you to do it,** `verify` says so. Check the evidence against the approved fix, then record your choice with `--agent` and your own name:

```
tracker.py final ID close --reason "what you checked" --by YOUR_NAME --agent --model "MODEL VERSION" --session SESSION_ID --why "REASON"
```

The tracker refuses any choice the person did not allow, and refuses to let you close an item while the fix is missing in a planned environment. Go back to the person instead of closing when the applied fix differs from the approved one, something could not be tested, or a retest did not settle it. List every item you closed in your report, so a person can open it again if they disagree.

## 7. Report and update

```
report.py serve                                live dashboard on this computer
report.py export FOLDER                        Excel, CSV, PDF, Word, JSON and HTML
report.py detect PROJECT                       trackers and dashboards the project already has
report.py connect NAME KIND PLACE --by PERSON  a person allows one, once
report.py update --send                        after that, run this after every change
```

Look for existing trackers during setup, and offer to connect what `detect` finds. For a `feed` target, such as Jira, ServiceNow or an Excel workbook, run `changes NAME`, apply the changes with your own connection or spreadsheet tool, and run `changes NAME --done` only after they were accepted. Keep the target's own columns, formulas and rows.

If you have your own dashboard or artifact feature, use `POAM_punch_list.json` as its data and refresh it after every update. Keep it private.

## 8. Check the record

```
tracker.py audit
```

Run it before every report. If it finds a problem, stop, tell the person, and do not repair it yourself.

## Report back

Lead with problems in production that are not fixed there. Then what needs a person: overdue items, decisions waiting, final reviews waiting for a person, tests waiting, rejections without a reason, items without an owner. Then the totals. Name the item IDs. Say which trackers were updated and which were not.

## Checks that all skills share for a change

Every change of code, logic or settings has one list of checks, and each check belongs to one skill or person: was it approved, is the value there, does it protect, do the interfaces still answer, does safety still act, can people still work, does the way back work. `controls-and-benchmarks` writes it. Any other skill can, with the format in `references/data-format.md`.

```
tracker.py import change-checks.json --by YOUR_NAME --agent --model "MODEL VERSION" --session SESSION_ID --why "REASON"
tracker.py checks --change MOC-7
tracker.py checks --skill dynamic-testing:input-output --open
tracker.py check MOC-7-IO pass --observed "all 40 points answered in 200 ms" --evidence FILE --by NAME
```

- Read what the others found before you do your own part. Do not do a check twice.
- A failed check becomes an item, or opens its item again. An item with a failed check cannot close. With an open one, a person has to give a reason.
- Whoever made the change does not check it. Only a person says that a check is not needed.
- The dashboard, the punch list in every format, the metrics and the history show them. Name open and failed ones in your report.
- If a change is made again, its checks are due again.

## Manual actions that only a person can do

A test shows technical requirements. For partial ones it is supporting evidence, and for procedural ones, such as training or approvals, no test can show anything. These come in with `change-checks.json` and are flagged **HUMAN MANUAL ACTION** in the list, the dashboard and every export.

```
tracker.py manual
tracker.py manual PL-0007 --observed "read the training records of six people" --evidence FILE --until DATE --by PERSON
```

- Only a person can finish one. Prepare it for them: whom to ask, what to look at, and the supporting evidence so far. Never record it for them, and never call the requirement met before.
- It closes until its date, at most 13 months ahead, and then opens again.
- Name the open ones in your report, with the ID and official name of the requirement.

## Crosswalk

Each item shows the requirements behind it, with ID, official name and class, in every standard on the crosswalk of `weakness-prevention`. It comes from the skill that found the item, or from its CWE. Show it when you present an item. It does not make two requirements equal.

## Independent verification

Before the final review, offer `independent-verification` for fixes that matter, and for items that are untested, inconclusive, rejected or tested only by the one who fixed them. It writes its result here with `verify.py push`. The final review stays the last step.

## Corrective action

Offer `corrective-action` for items that came back, that are overdue, and for a weakness that was found three times or more. It reads them here with `collect --poam`, and writes back with `capa.py push`: each open case becomes an item, and the items it came from show the cause.

## Quality control

Offer `quality-control` for each fix before it is released. It reads the fixes here with `collect --poam`, and writes back with `qc.py push`: defects, overdue skipped checks and overdue maintenance become items. Name these separately in your report, because they are what the next event is made of.

## Validation

Offer `validation` when a fix was applied, an item was reopened, a risk was accepted, or a corrective action was made. It shows whether the fix works for the users and whether the approved version really runs there. It reads this record with `collect --poam`, and writes back with `validate.py push`: a failed fix opens again, and a new problem becomes a new item. Tell the person to collect again after every change here, because each change can make an earlier validation due.

## Effort and roles

If the project has a quality plan, read `effort-for-all-skills.csv` from `quality-assurance` before you start. It says for each item how much testing it needs, who tests it, and what an AI may do. Before you test, review, approve or release something as an AI, ask `qa.py may` with your model, the kind of work and the item. If the answer is `NO`, prepare the work, and a person does that step. If there is no plan, say so, and ask who decides.

## Gaps

Read `GAPS.md` before you start. If the task falls in one of them, such as a system this skill was never tried on, tell the person first, name the gap, and say what it means for the result. Offer the step of `test_kit/kit.py` that belongs to it.

When asked to close a gap, follow its steps, add samples, run the evals, and prepare a pull request. Only a person closes a gap or answers a manual step. Never do either for them.
