# Independent verification

Checks the work of other skills, other AIs and people: requirements, findings, fixes, tests, reviews and decisions.

AIs can hold every role, so that people can handle far more work: planner, approver, tester, second tester and reviewer. A person gives the roles, gets what the AIs cannot settle, and signs the run.

## What it verifies

- **Your requirements:** URS, FRS, SRS, SDS, HDS, contracts and user stories, from CSV, JSON or a text document.
- **ISA/IEC 62443 requirements,** from your own list with its security levels.
- **Safety requirements,** with a fault case and a functional safety review.
- **Fixes** from other skills, on the version before and after.
- **Everything on the POA&M and punch list:** proven, untested, inconclusive, not reproduced and vanished findings, and fixes made by AIs or by hand.
- **Work of people:** code reviews, checklists, test records, assessments, accepted risks, rejected fixes, and "it is in place on Line 2".
- **The gaps** other skills documented.
- **A second analysis:** results of another tool or person, compared with ours.

## What makes it rigorous

- The exact result is agreed and locked before anyone looks.
- Every automated check has to fail where it should fail. A check that passes on everything is thrown out.
- Nobody checks their own work, AI or person, and nobody holds two roles for one claim. Each AI role needs its own session.
- An AI approver has to say what it checked. An AI reviewer has to give a reason and quote the evidence.
- You choose the independence for each claim: a fresh AI session, another model, another person or another organization.
- Earlier results stay hidden until the new one is recorded.
- A second tester repeats every failed, safety and critical check, and a share of the rest that nobody can foresee.
- Two different results are never a pass. After two repeats by AIs, a person gets the claim.
- Safety claims are accepted by a functional safety person, and nothing runs in production without a person's permission.
- A person signs the run once, for any number of claims. A later change takes the signature away.
- A changed requirement, plan, result or evidence file is noticed.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/verify.py --db v.db init --project "My project"
python3 scripts/verify.py --db v.db collect --requirements assets/requirements-template.csv
python3 scripts/verify.py --db v.db questions --out work
```

It needs the [`Workflow_and_Traceability`](../../Workflow_and_Traceability) folder, so download the whole catalog. Every step is saved at once in one file. Keep it private.

## Limits

- It verifies what is on the list. It cannot know which requirement is missing.
- Names, models and sessions are stated, not proven. An AI that lies about itself, or that leaves out `--agent`, is not caught by the tool. Use separate accounts where that matters.
- The checks are only as good as the plan. The tool sees a check that cannot fail, but not every weak one.
- The words that make a requirement unmeasurable are a fixed English list.
- AIs of the same model share blind spots, also when each has its own session. Use another model or a person where it matters.
- A person who signs unread defeats the loop.
- It is verification, not validation, certification or a penetration test.
- Tested on Linux with invented projects. Not yet used in a real project.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The verification tool |
| [`references`](./references) | The method, the plan format and the standards |
| [`assets`](./assets) | Templates to copy: requirements, work to check, and a plan |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your documents |
