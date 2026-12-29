# Quality control

Keeps changes, documents, AI work and hardware on hold until they were inspected and released, and makes sure that a check skipped in a rush is not forgotten.

AIs can inspect, inspect a second time, and release. A person releases safety, production, and everything rushed.

## What it controls

- **Changes** before release: code, logic, settings, firmware, pull requests and fixes from the POA&M.
- **Documents:** reports, drawings, test records and guides.
- **Work of AIs and other skills,** also measured with planted mistakes.
- **Hardware and deliveries:** parts, builds and received goods.
- **Every part of the stack:** extra checks for languages, control logic, operating systems, virtualization, peripherals, protocols and conduits.

## How it decides

- **Checklists with hard limits,** approved and locked by a person. 72 checks to start with, or your own.
- **Calculated samples:** the smallest number of units that keeps both risks you chose, exact for the size of the lot.
- **Hold and release:** no result is not a pass, a second inspector for critical checks, and a person when two results differ.
- **Statistics:** control charts that tell a moved process from chance, once there are 20 lots.

## What it does about hurry and events

- A skipped check needs a person, a protection until then, an owner and a date. It stays a debt.
- An overdue debt holds back the next release in the same place or with the same parts.
- After a security event, incident or failure, a restore checklist applies, and a second look is planned within 14 days.
- Each event has to name the maintenance that would have prevented it and the check that would have found it.
- The report compares rushed with planned releases.

## Maintenance, before it fails

- Preventive tasks with an interval, and predictive ones with a value, a limit and a forecast.
- For assets, people, data and operations, from design to retirement. The template has 25 tasks.
- A task counts only with a test result. An overdue, failed or soon failing critical task holds the release that depends on it.
- The tool names the subjects and phases for which nothing is planned.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/qc.py --db q.db init --project "My project"
python3 scripts/qc.py --db q.db checklists --by "My name"
python3 scripts/qc.py --db q.db approve --by "Name of a person"
python3 scripts/qc.py --db q.db open assets/lots-template.csv --by "My name"
python3 scripts/qc.py --db q.db todo
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. Keep it private: it shows what is not done yet.

## Limits

- A sample shows a risk, not a certainty.
- It can hold a release in its record. It cannot stop someone who goes around it, unless your pipeline asks it first.
- The script finds text that looks like a secret, a leftover or unfinished. It does not understand the change.
- Forecasts are straight lines through past values. Sudden failures are not on them.
- The sampling rules are its own calculation, not a table of a standard. If a contract names one, use that.
- Names, models and sessions are stated, not proven.
- Tested on Linux with invented lots. Not yet used in a real project.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your lists.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The quality control tool |
| [`references`](./references) | The method, the file formats and the standards |
| [`assets`](./assets) | Checklists, and templates for lots, maintenance, events and planted mistakes |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your lists |
