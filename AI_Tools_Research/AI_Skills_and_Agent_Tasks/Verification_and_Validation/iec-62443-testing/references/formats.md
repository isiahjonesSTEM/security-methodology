# Formats

All tables are CSV or JSON. Several values in one cell are separated with `;`. Dates look like `2026-12-31`.

## The plant. A change needs a new approval

| Table | Column | Meaning |
|---|---|---|
| `zones` | `id`, `what`, `owner`, `drawing` | `drawing` is the approved drawing, with its revision |
| | `kind` | zone or conduit |
| | `trust` | A whole number. More is more trusted |
| | `safety` | yes, if a protection works here, or no. Empty is not known, and stops the approval |
| | `connects` | For a conduit: its zones |
| | `secret` | What has to stay confidential, or `nothing` |
| | `worst` | The worst that can happen, from the risk assessment |
| `systems` | `id`, `what`, `zones`, `owner`, `site` | |
| | `type` | SCADA, DCS, PCS, PLC, SIS, FGS, BAS, EPMS, DCIM, PACS, NET, or a common name such as `building control system` or `burner management system` |
| | `like` | For an own name: the type that is closest |
| `assets` | `id`, `what`, `asset_type`, `maker`, `model`, `process_area`, `subsystem`, `owner` | |
| | `types` | EDR, HDR, NDR, SAR. A proposal, until a person confirms it |
| | `systems`, `zones` | A border device names its conduit as zone |
| | `version` | Firmware or program version. Results belong to it |
| | `interfaces` | Each way in, by name: `web page;programming port` |
| | `runs_on` | For a program: the computer |
| | `runs_programs` | yes, if it can run programs of others |
| | `managed_from` | The zone from which it is managed |
| | `works` | IDs or patterns of other skills, such as `GW-*` |
| `paths` | `id`, `from`, `to`, `what`, `conduit` | From zones or assets. An empty conduit means that none is used |
| `measures` | `id`, `for`, `requirements`, `what`, `owner`, `until`, `depends_on` | `CR 1.7` covers its enhancements up to the target. `CR 1.7 RE 1` covers only that one |
| `claims` | `id`, `asset`, `document`, `version`, `conditions`, `conditions_met` | |
| | `says` | One level, or seven for FR 1 to FR 7: `2;2;2;1;2;2;3` |

## Test sheets

`plan --out` fills in everything up to `try`. People add the rest. A line without `result` is skipped.

| Column | Words |
|---|---|
| `result` | pass, fail, partial, na, deferred |
| `as` | can (SL-C), here (SL-A) |
| `how` | read, tried |
| `place` | copy, bench, factory, before-start, planned-stop, running |
| `where` | The exact place |
| `version`, `evidence`, `observed` | Always needed. `evidence` is a file, beside the sheet or with its path |
| `approved_by` | Needed for everything that was tried |
| `tested_by`, `on` | Who, and when |
| `harm` | control, alarm, view, protection, if the test showed harm |
| `fixed` | What was changed after an earlier fail |
| `owner`, `until` | For deferred |

## States

| State | Means |
|---|---|
| pass, na | Shown, or does not apply, and confirmed |
| fail, partial | Shown that it does not meet it |
| not tested | Nobody tested it |
| not tested on every interface | At least one is missing |
| read, not tried | The setting is there, and nobody tried whether it refuses |
| old version | The result belongs to another version |
| prepared | An AI says so, and a person has not confirmed it |
| deferred | With owner and date |
| held | A component below holds the system down |
| component not tested | A component below was not tested |
| measure | Closed by a tested measure outside |

## Files for others

`share` writes `levels.csv`, `results-for-quality-assurance.csv`, `requirements-for-verification.csv`, `work-for-verification.csv`, `zones-and-conduits.csv`, `requirements-for-controls.csv`, `settings-to-correct.csv`, `test-cases-for-fat-and-sat.csv`, `cases-for-dynamic-testing.csv`, `cases-for-corrective-action.csv`, `editions.csv` and `attribution.csv`.

`collect --checks` reads `checks.csv` of the application, model, agent and device skills, and `never-list.csv` of the logic skill: `part`, `check`, `state` and `crosswalk` are needed.
