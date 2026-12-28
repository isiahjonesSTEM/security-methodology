# Acceptance testing: FAT, SAT and UAT

Tests every safety, quality and security function at the factory, on site and with the users, against **every requirement that you have**.

## The same steps for every source

| Source | For example |
|---|---|
| Laws and regulations | Food and medicines law, machinery, environment, critical infrastructure |
| Standards and lifecycles | GMP with IQ, OQ and PQ, FRCS and RMF, ISA/IEC 62443, IEC 61511, commissioning, NFPA 4 |
| Contracts and customers | Purchase order, technical annex, procurement language, insurer |
| **Your own rules** | Internal safety, quality and security requirements, site rules, lessons from the last project |
| Users | What everybody expects, and nobody wrote down |

Each requirement is loaded, tested, shown by evidence, put on the punch list when it fails, tested again and accepted in the same way. One test can count for several sources, and each source keeps its own result.

## What it does

- **As required, as expected, as designed, and what must never happen.** If they do not agree, that is a finding.
- **70 function checks** in 13 groups, from wiring and loops to protections, security, recovery, users and handover. Each one in the allowed way and in the forbidden or failure way.
- **12 system types** with their events, such as loss of flame in a burner management system, or cooling without the supervisor in building automation.
- **Gates that only people open,** a punch list with classes A, B and C, conditions with a limit and a date, and retests after each change.
- **SIT** as a part of SAT, or as a last stage of its own before production.
- **Your stage names,** such as IQ, OQ, PQ, PVT, L1 to L5, or your own words.

## Always a finding

| | |
|---|---|
| `NOTEST` | A requirement counts as accepted, and nobody tested it |
| `SCOPE` | A requirement set that law, contract or owner names is missing |
| `CHAIN` | A protection was accepted with simulated signals only |
| `CHANGED` | Changed after its test, and not tested again |
| `LEFT` | A force, bypass, simulation, account or connection of the test is still there |
| `OPENGATE` | Work went on with a point that can hurt somebody |
| `SELF` | Only the maker tested or saw it |
| `NOUSER` | User acceptance without users |

## Ready to start with

| `start` | Holds |
|---|---|
| `frcs-2016` | The 13 areas and 50 measures of the [FRCS FAT and SAT checklist](../../../../Testing_Assessment_Checklists_Templates), by number and name |
| `gmp-security` | 18 points that bring security and safety into URS, DQ, IQ, OQ and PQ, from the paper [Integrating ICS OT Security into GMP Quality Lifecycle](../../../../Papers_Guides_Reports) |

Everything else comes as a table, such as your specification, control list, trace matrix or handbook.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/accept.py library
python3 scripts/accept.py --db a.db init --project "My plant"
python3 scripts/accept.py --db a.db load sets assets/sets-example.csv --by "My name"
python3 scripts/accept.py --db a.db plan
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. Keep it private: it shows where your plant is weak.

## Limits

- It never operates or connects to equipment. People test, and it plans, compares and records.
- It is no certificate, authorization or legal approval, and no functional safety assessment.
- It never invents a requirement, and does not hold licensed texts. Editions come from you.
- Tested on Linux with invented plants. Not yet used in a real acceptance.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your plant.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The acceptance tool |
| [`references`](./references) | The method, the file formats, the lifecycles and the standards |
| [`assets`](./assets) | Library, handoffs, and example tables |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your plant |
