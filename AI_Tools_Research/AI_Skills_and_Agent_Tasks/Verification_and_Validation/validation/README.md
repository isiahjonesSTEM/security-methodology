# Validation

Shows whether a product does what its users need in real use, whether what is handed over and running is what was approved, and whether corrective actions last.

AIs can plan, approve, test, repeat and review. A real user or the owner decides whether it is fit for its use.

## What it validates

- **User needs and ways of working,** on a normal day and a bad one, with misuse and safety.
- **What is handed over and what runs in production:** changed, missing and extra items, other content behind the same version number, settings, and approved changes that are not in place.
- **What really changed in production,** against what was approved to change.
- **Corrective actions:** is the cause gone, were other places covered, did anything get worse, and does it stay that way on later dates.
- **Everything the other skills and people left:** verification results, POA&M and punch list items, approvals, delegations, retests, closures, reviews and documented gaps.
- **Every part of the stack in use:** languages, control logic, operating systems, virtualization, peripherals, protocols, conduits, inputs and outputs.
- **Acceptance criteria,** with test sheets for FAT, SAT and UAT.

## When it runs, and how much

Anything new and any change triggers it: a design, release, production change, emergency change, rollback, incident, near miss, attack, failed test, restored system, interface, requirement, weakness, safety, use, or people. So do a corrective action, a reopened item, or a planned date.

| Level | Covers |
|---|---|
| Targeted | What was named, and the part that changed |
| Extended | Also everything in use that is built on that part |
| Full | Everything |

The level follows from what changed, what is new, where it is, safety, and what other skills left open. Only a person can lower it, and the report shows that.

## What makes it rigorous

- An approval dated after the change, for another version, or without a result does not count.
- An AI can find an unapproved change, but not accept it.
- Each check says how real it was: real, representative, simulated or on paper.
- A corrective action cannot be accepted before its first date, or because nobody complained.
- An event ends the earlier decision, and the next one needs a look at production from after the event.
- The rules of [`independent-verification`](../independent-verification) apply: a locked plan, separate roles and sessions, hidden earlier results, a second tester, and quotes from the evidence.
- A supplier cannot validate their own handover, and someone who made a fix cannot speak for the users.
- Any change, any new finding and any date that has come end the decision.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/validate.py --db u.db init --project "My project"
python3 scripts/validate.py --db u.db collect --needs assets/needs-template.csv --interfaces assets/interfaces-template.csv
python3 scripts/validate.py --db u.db questions --out work
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. Keep it private: it shows what is installed and what is open.

## Limits

- It compares exports. It does not connect to a device, and it cannot see what an export leaves out.
- It knows only the needs, parts and events that somebody lists.
- The map of parts shows what is commonly built on what. Your system can differ, so name your own cables and protocols.
- It shows one moment. It does not watch production.
- Names, models and sessions are stated, not proven.
- It is not a certificate, a safety assessment or a permission to operate.
- Tested on Linux with an invented plant. Not yet used in a real project.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your exports.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The validation tool |
| [`references`](./references) | The method, the interdependencies, the file formats and the standards |
| [`assets`](./assets) | Templates to copy: needs, inputs and outputs, handover, changes, events, corrective actions and more |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your documents |
