# Corrective action

Finds why something went wrong, changes that everywhere, and shows that it holds. For safety, quality and security as one method.

AIs can collect, analyze and challenge. A person approves the actions.

## What can start a case

- **Security:** incidents, weaknesses and missing controls, changes without approval, wrong or leaked data.
- **Safety:** harm, near misses, hazards without protection, training, permits and staffing.
- **Quality:** defects, trends, escapes, failures, failed FAT, SAT, UAT or V&V, missed maintenance, audits, suppliers, AI errors, complaints, overdue items.
- **Corrective actions that did not hold.**

Many of them come by themselves from the reports of the other skills and from the POA&M.

## How deep it goes

| Depth | For | Needs |
|---|---|---|
| Correct | A single, small defect | A correction, and a look whether it is alone |
| Cause | Most cases | Tested root causes, actions, other places, and proof over time |
| Full | Incidents, near misses, safety, and whatever came back | Also a timeline, barriers, and an independent challenge |

## What makes it rigorous

- Every case is looked at for safety, quality and security, and every action has to say what it does to each.
- Ten questions are always asked, among them: was it rushed, what was skipped, what did an earlier event leave open, and which maintenance would have prevented or predicted it?
- "Human error" and other thin causes are refused as root causes.
- Three answers are needed: why it happened, why nobody noticed, and why it was possible.
- Each cause is tested, with evidence. The tool finds every combination of causes that is enough, and refuses a plan that leaves one.
- Actions that only rely on people need a person who says why nothing stronger is possible.
- A calculated waiting time shows when quiet means something.
- If it comes back, the case starts again, and the report keeps what was believed before.

## Methods

5 whys, fishbone areas, fault tree logic, barrier analysis, change and timeline analysis, and the steps of 8D with containment first. They work on one record, so nobody has to choose.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/capa.py kinds
python3 scripts/capa.py --db c.db init --project "My project"
python3 scripts/capa.py --db c.db open assets/cases-template.csv --by "My name"
python3 scripts/capa.py --db c.db todo
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. Keep it private: it describes weaknesses.

## Limits

- It is not an emergency response, a forensic investigation or a legal finding. It does not report to an authority.
- It can check that a cause was tested, not that the test was good. The challenge is there for that.
- The fault tree has no failure rates, and gives no safety integrity level.
- The waiting time assumes that a problem comes at random and at a steady rate.
- Names, models and sessions are stated, not proven.
- Tested on Linux with invented cases. Not yet used in a real one.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your cases.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The corrective action tool |
| [`references`](./references) | The method, the file formats and the standards |
| [`assets`](./assets) | Templates for each step, filled in with one example |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your cases |
