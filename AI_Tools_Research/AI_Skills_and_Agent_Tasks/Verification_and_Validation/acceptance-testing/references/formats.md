# Formats

All tables are CSV or JSON. Several values in one cell are separated with `;`. Dates look like `2026-12-31`.

| Table | Column | Meaning |
|---|---|---|
| `sets` | `id`, `name` | One requirement set, such as a standard, a contract annex or your handbook |
| | `kind` | law, regulation, standard, contract, customer, insurer, internal, user, skill. All go through the same steps |
| | `edition`, `contract_edition` | The one that you use, and the one that the contract names |
| | `lifecycle` | One of `references/lifecycles.md`, or `own` |
| | `named_by` | Who asks for it. Then it counts without a further question |
| | `accept_role` | Who accepts it, such as `plant manager`. Empty: the role of the lifecycle, if there is one |
| `requirements` | `id`, `set`, `name` | The tool calls it `SET:ID` |
| | `kinds` | safety, quality, security |
| | `class` | tested, supporting, by-hand. Empty means tested |
| | `stages` | FAT, SAT, UAT, SIT, a word of the lifecycle, or `Your word=SAT` |
| | `checks` | Checks of the library that show it, such as `SEC-02;SEC-03` |
| | `systems` | Only in these systems. Empty means all |
| | `criterion`, `text` | In your own words, or as your license allows |
| | `same_as` | Requirements of other sets that the same test shows |
| | `measure`, `min`, `max`, `unit` | A limit |
| | `safety` | yes, if somebody can get hurt |
| | `crosswalk` | Your own mapping. It is passed on as it is |
| `systems` | `id`, `what`, `type`, `like` | SCADA, DCS, PCS, PLC control system, SIS, burner management system, fire and gas, building automation, EPMS, DCIM, access control, OT network, or an own name with the closest one in `like` |
| | `safety`, `built_by`, `owner`, `site` | `built_by` is the company that made it |
| `functions` | `id`, `what`, `system` | |
| | `required`, `expected`, `designed`, `never` | The four sides |
| | `differs` | Where they do not agree |
| | `safety`, `built_by`, `depends` | `depends` names functions that it is built on |
| `cases` | `id`, `what`, `stages`, `expected` | `expected` says exactly what is seen |
| | `function` or `system`, `requirements` | |
| | `allowed`, `forbidden` | The steps of both ways. `none: reason` when there is no second way |
| | `min`, `max`, `unit` | A limit of the case itself |
| | `chain`, `hold`, `partner` | yes for a complete protection, for a hold point with witness, for a test with the other side |
| `parts` | `id`, `what`, `system`, `maker`, `model`, `serial`, `ordered`, `delivered`, `spare` | Versions as ordered, as delivered, and of the spare |
| `people` | `who`, `role`, `company`, `stages`, `until` | Roles: owner, test-lead, tester, witness, functional-safety, security, quality, user, and your own |
| `leftovers` | `id`, `kind`, `where`, `what` | force, bypass, simulation, jumper, account, connection, port, debug, device, other |

## Test sheets

`plan --out` fills in everything up to `witness_needed`. A line without `result` is skipped.

| Column | Words |
|---|---|
| `result` | pass, fail, partial, na, deferred |
| `observed`, `refused` | What was seen in the allowed way, and in the forbidden or failure way |
| `value` | Needed when there is a limit |
| `signals` | real, simulated |
| `place` | FAT: factory, workshop, lab, bench, copy. SAT and SIT: installed, planned-stop. UAT: also trial-run and copy |
| `evidence` | A file, beside the sheet or with its path |
| `tested_by`, `witness`, `partner` | Names |
| `side` | What else was disturbed |
| `fixed` | What was changed after an earlier fail |
| `owner`, `until` | For deferred |

## Files for others

`share` writes `requirement-results.csv`, `results-for-quality-assurance.csv`, `results-for-iec-62443.csv`, `results-for-validation.csv`, `work-for-verification.csv`, `punch-list.csv`, `cases-for-corrective-action.csv`, `cases-for-dynamic-testing.csv`, `for-operation.csv` and `attribution.csv`.

`collect --cases` reads `test-cases-for-fat-and-sat.csv` of other skills. If it does not know the system of a part, load the part with its system first. `--sheets` reads the sheets of validation, and `--requirements` any list with `id` and `text`.
