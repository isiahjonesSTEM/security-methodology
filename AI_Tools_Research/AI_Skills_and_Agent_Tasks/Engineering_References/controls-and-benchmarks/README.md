# Controls and benchmarks

Tests whether controls and settings are there and really protect, and makes sure that every change to them is checked by everybody it concerns. For security, safety and quality as one method.

AIs can read, compare, test and share. A person chooses what applies, and approves the baseline.

## What makes it different

| Often | Here |
|---|---|
| The setting is there, so the control is met | `set` is not `works`. Somebody else has to try what it has to stop |
| An office benchmark is applied to a plant | What can disturb control has to be tried first, and a person approves it |
| "Not applicable" and "inherited" end the question | Each needs a reason, a name, evidence and an end date |
| Each team checks a change in its own list | One list with one ID for each check, in every skill, on the POA&M and on the dashboard |
| A tool marks a whole requirement as met | Technical ones are tested. For partial ones, a test is supporting evidence. Procedural ones are a manual action for a person |
| 87 percent compliant | No percentage. What is open is named |

## What it does

- **Reads your benchmark:** your own list, a DISA STIG, or a checklist from STIG Viewer. Users add the benchmarks they need.
- **Shows the crosswalk, always with ID and official name:** CCI, NIST SP 800-53 Rev. 5, ISA/IEC 62443-2-1:2024, 3-3, 4-1 and 4-2, and the 29 design rules of [`weakness-prevention`](../weakness-prevention), with the owner and the test for each.
- **Sorts requirements** into technical, partial and procedural, and puts what only people can do on the punch list as a human manual action.
- **Compares exports** of real systems with the approved values, and with the last export.
- **Finds changes that nobody approved,** also when the approval came later.
- **Gives each change one list of checks:** approved, in place, protects, interfaces, safety, users, way back, similar systems, cause.
- **Shares them** with quality control, verification, validation, dynamic testing, functional safety and corrective action, and collects their results.
- **Updates the POA&M, punch list, dashboard, exports and history.** An item with a failed check cannot close.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/controls.py --refs refs fetch
python3 scripts/controls.py --refs refs map AC-7
python3 scripts/controls.py --db k.db init --project "My project"
python3 scripts/controls.py --db k.db --refs refs items assets/items-template.csv --source "Own list" --by "My name"
python3 scripts/controls.py --db k.db --refs refs require assets/requirements-template.csv --by "My name"
python3 scripts/controls.py --db k.db systems assets/systems-template.csv --by "My name"
python3 scripts/controls.py --db k.db todo
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. Keep it private: it describes your settings.

## Licenses of the sources

CCI, STIGs and NIST SP 800-53 are public. You download them from the official places, and nothing of them is copied into this catalog. The texts of ISA/IEC 62443 and CIS Benchmarks are not: load your own copy, and keep it on your computer. The skill shows the ID and official name of each requirement. Its descriptions are in our own words.

## Limits

- It reads files. It cannot see what an export leaves out, or what changed after it was taken.
- Most STIG items tell a person where to look. The tool does not read their text to decide.
- It names words that often mean a disturbance. It does not know your plant.
- The crosswalk and the classes were written for this catalog, and nobody outside has reviewed them yet.
- It runs no interface by itself. [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing) does these checks.
- Names, models and sessions are stated, not proven.
- Tested on Linux with invented systems, and with real CCI, NIST and STIG files of December 2026. Not yet used in a real project.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your systems.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The controls tool |
| [`references`](./references) | The method, the file formats and the standards |
| [`assets`](./assets) | The shared checks, and templates. The crosswalk is in [`weakness-prevention/assets`](../weakness-prevention/assets) |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your systems |
