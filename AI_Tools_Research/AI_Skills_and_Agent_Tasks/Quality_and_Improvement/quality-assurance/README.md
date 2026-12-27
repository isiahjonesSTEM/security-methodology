# Quality assurance

Agrees on criteria, effort, roles, gates and evidence **before** work starts, and later compares what was really done with that plan.

| Skill | Asks |
|---|---|
| **Quality assurance** | Is the way of working right, was it agreed on before, and is it really followed? |
| [`quality-control`](../quality-control) | Is this change, document or delivery good enough to be released? |
| [`independent-verification`](../../Verification_and_Validation/independent-verification) | Is this claim true? |
| [`validation`](../../Verification_and_Validation/validation) | Does it do what people need, in real use? |
| [`corrective-action`](../corrective-action) | Why did it happen, and does the change hold? |

## What it does

- **Plan:** items, criteria, roles and gates, approved and locked by a person. It asks about words that cannot be measured, and about what must never happen.
- **Effort:** follows the worst that can happen: high for people, environment and protections, medium for equipment and product, low for data. What nobody knows counts as high.
- **AI roles:** an AI gets a role only with a measured result for the same model, kind of work and instructions, and loses it at once after a critical miss.
- **Compare:** reads the records of quality control, verification, validation, corrective action and the POA&M, and finds where the work left the plan.
- **Walk:** questions for the people who do the work, for everything that no record shows.
- **Measures:** where mistakes were made, found, and could have been found first.

## Always a finding

| | |
|---|---|
| `SELF` | Whoever made it also tested, approved or released it |
| `MOVED` | A criterion was changed after the result was seen, and not approved again |
| `UNMEASURED` | An AI tested, approved or released without a measured result |
| `GATE` | It went on without the evidence, and nobody owns the open point with a date |

## What it asks

141 checks, each with ID, official name, question, evidence and crosswalk:

| List | Checks |
|---|---|
| ISA/IEC 62443-4-1:2018 | 47 |
| ISA/IEC 62443-2-1:2024, part ORG | 11 |
| NIST SP 800-218, SSDF 1.1 | 19 |
| What must never happen in a process, written here | 64 |

52 are compared by the tool, 19 get supporting evidence, and 70 can only be seen by people. Crosswalk to NIST SP 800-53 Rev. 5, ISO 9001:2026 and CMMI 3.0.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/qa.py --db qa.db init --project "My project"
python3 scripts/qa.py --db qa.db questions --out work/plan
python3 scripts/qa.py --db qa.db load items assets/items-example.csv --by "My name"
python3 scripts/qa.py --db qa.db level
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. Keep it private: it shows where your process is weak, and it holds names.

## Limits

- It sees only what is recorded. The walk through the work is for the rest.
- It judges the process, and must not be used to rate people. Reports show the names of people and AIs, so that every step can be followed. Keep them private.
- Limits such as 90 percent, 20 mistakes and 12 months are proposals of this catalog, not of a standard. You can change them.
- It is no certificate for ISO 9001, CMMI, ISA/IEC 62443 or another standard. It prepares evidence.
- IEEE 730-2026 and the names of the subclauses of ISO 9001:2026 are not in it yet.
- Names, models and sessions are stated, not proven.
- Tested on Linux with invented projects. Not yet used in a real one.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your plan.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The quality assurance tool |
| [`references`](./references) | The method, the file formats and the standards |
| [`assets`](./assets) | The checks, the handoffs, and example tables |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your plan |
