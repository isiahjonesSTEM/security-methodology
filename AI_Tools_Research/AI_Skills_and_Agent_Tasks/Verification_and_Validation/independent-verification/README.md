# Independent verification

Finds out whether requirements are met, fixes work, and open questions are settled, without relying on whoever did the work.

An AI does most of the checks. At least one named person approves the plan, repeats part of the checks, and accepts each result.

## What it verifies

- **Your requirements:** URS, FRS, SRS, SDS, HDS, contracts and user stories, from CSV, JSON or a text document.
- **ISA/IEC 62443 requirements,** from your own list with its security levels.
- **Safety requirements,** with a fault case and a functional safety review.
- **Fixes** from other skills, on the version before and after.
- **What other skills left open** on the POA&M and punch list: untested, inconclusive, not reproduced, gone from the scan, accepted risk, or tested only by the one who fixed it.
- **The gaps** other skills documented.
- **A second analysis:** results of another tool or person, compared with ours.

## What makes it rigorous

- The exact result is agreed and locked before anyone looks.
- Every automated check has to fail where it should fail. A check that passes on everything is thrown out.
- The one who found, fixed or tested an item cannot verify it.
- You choose the independence for each claim: a fresh AI session, another model, another person or another organization.
- Earlier results stay hidden until the new one is recorded.
- A person repeats every failed, safety and critical check, and a share of the rest that nobody can foresee.
- Two different results are a disagreement for a person, never a pass.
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
- A person who accepts everything unread defeats it.
- It is verification, not validation, certification or a penetration test.
- Tested on Linux with invented projects. Not yet used in a real project.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The verification tool |
| [`references`](./references) | The method, the plan format and the standards |
| [`assets`](./assets) | Templates to copy |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your documents |
