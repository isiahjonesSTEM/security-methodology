# Approved fix remediation

Makes the fixes a person approved, and nothing else. It asks first who makes each fix and where it goes.

## What you get

- **Your choice for every item:** the AI makes the fix, or it stays a manual fix for a person.
- **Environments:** where the problem is now, where the fix goes, and where it is really in place. Problems in production are flagged everywhere.
- **Production protected:** the AI does not apply anything there unless you allow it for that item, with a reason. The fix has to pass its test first.
- **Exactly what you approved:** the change is compared with the one you reviewed. If it differs, or the code moved on, it is not applied.
- **Easy to undo:** one commit per fix. A fix that fails its retest is taken back.
- **Nothing forgotten:** the POA&M is updated at each step, and an item cannot quietly close while production is still waiting.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/remediate.py --db poam.db questions --out work/remediation
```

It needs the [`poam-and-traceability`](../poam-and-traceability) and [`exposure-guard`](../exposure-guard) folders beside it, so download the whole catalog.

## Limits

- It prepares branches, patches and pull requests. It does not deploy. Rolling out uses your own process, and the record shows what people and agents report.
- It cannot know which environments you have. It relies on your answers, and treats unknown as production.
- The hints about risky items come from file names, titles and weakness types. They can miss things.
- Changing a password or key where it is used is always a manual step.
- Tested end to end with Python, C, C++, C#, Visual Basic, Java, JavaScript, shell, PowerShell, Go and Kotlin fixes. SQL has its own retest command, and other languages work through their own retest command. Opening pull requests was tested only against a stand-in for GitHub.
- For control systems, use your own change control. This skill does not download logic to controllers.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The remediation tool |
| [`references`](./references) | The plan form and output files |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your services |
