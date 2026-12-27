# POA&M, punch list and traceability

One record of every finding from discovery to closure: who found it, who decided, who fixed it, who tested it, when, why and with what evidence.

## What you get

- A POA&M and punch list that other skills fill in by themselves.
- A person approves every fix. After it is tested, a final review closes it, retests it or opens it again.
- With each approval, the person chooses who does that final review: a person, or the AI, limited to what they allow. The record shows who allowed it and who did each step.
- For each item, who makes the fix, which environments have the problem, and where the fix is in place. Problems in production are flagged.
- A history that shows if anyone changed it outside the tool.
- One list of checks for each change, shared by all skills: approved, in place, protects, interfaces, safety, users, way back. An item with a failed check cannot close.
- Manual actions that only a person can do, flagged as such. No test can show a procedural requirement.
- The crosswalk of each item: the requirements behind it in NIST SP 800-53, ISA/IEC 62443 and CWE, always with ID and official name.
- Exports to Excel, CSV, PDF, Word, JSON and HTML.
- A live dashboard on your computer.
- Updates to trackers and metric dashboards you already have.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/tracker.py --db poam.db init --project "My project"
python3 scripts/tracker.py --db poam.db import results.json --by "My name"
python3 scripts/report.py --db poam.db serve
```

## Where to keep it

Anywhere you choose: your computer, a shared drive, or a private repository. It is one SQLite file. Never keep it in a public place, because it lists weaknesses that are not fixed yet.

## Limits

- Names are what people or tools state. The tool does not check identity. Decisions read from GitHub are tied to a GitHub account, which is stronger. Give the file only to people you trust, and use your own login controls.
- The history shows that something was changed. Someone who can rewrite the whole file could also rebuild the history, so keep a copy of exports or backups somewhere they cannot reach.
- One person or automation writes at a time. On a shared network drive, let one computer do the updates.
- Existing CSV tables are updated directly. Excel workbooks, Jira, ServiceNow and others are updated by your AI with its own connection, from a list of changes this tool prepares. Those connections were not tested here.
- GitHub decisions were tested with real pull requests. Writing GitHub issues was tested only against a stand-in.
- The PDF shows characters outside the Latin alphabet as "?". Use Word or Excel for those.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tracker and the reports |
| [`assets`](./assets) | The dashboard page |
| [`references`](./references) | Data format and status rules |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your services |
