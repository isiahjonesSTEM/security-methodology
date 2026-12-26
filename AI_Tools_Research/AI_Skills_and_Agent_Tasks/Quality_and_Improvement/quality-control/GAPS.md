# Gaps in quality-control

What this skill does not do yet, or was never tried on.

**8 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [QC-GAP-01](#qc-gap-01) | A gate that really stops | Not covered | Access to your pipeline or change process | `gate` |
| [QC-GAP-02](#qc-gap-02) | Checks with instruments and on site | Partly covered | Instruments and qualified people | `shop` |
| [QC-GAP-03](#qc-gap-03) | Maintenance systems | Partly covered | An export of your maintenance system | `own-plan` |
| [QC-GAP-04](#qc-gap-04) | Better forecasts | Partly covered | Values from before past failures | `forecast` |
| [QC-GAP-05](#qc-gap-05) | Whether hurry causes events here | Not tested | Records of releases and events | `hurry` |
| [QC-GAP-06](#qc-gap-06) | How good AIs are as inspectors | Not tested | Your AI models, and time to make realistic mistakes | `model` |
| [QC-GAP-07](#qc-gap-07) | Processes that a share of defective units does not describe | Partly covered | Measured values from production | None |
| [QC-GAP-08](#qc-gap-08) | Use in a real project, on Windows and macOS | Not tested | A pilot project | `shop` |

## QC-GAP-01

**A gate that really stops.** Nothing checks it yet.

- **What is missing:** The hold is in the record. Nothing prevents somebody from merging, shipping or loading without it.
- **Why it is not in the skill:** The gate belongs in your pipeline, store or change process, and needs your accounts.
- **Why it matters:** Under pressure, a gate that only exists on paper is the first thing that is skipped.
- **What to add:** A step in your own process that asks the record before it goes on.
- **How:**
  1. In a pipeline, run `qc.py status` or read `quality-report.json`, and stop unless the lot is `released`.
  2. Compare the checksum of what is shipped with the one in the evidence of the lot.
  3. Make the step required, so that only a named person can go around it, and record that as a debt.
  4. For hardware, lock the shelf or the order in your store system until the release.
- **Where:** `scripts/qc.py`, `SKILL.md`
- **Closed when:** An unreleased test change was stopped
- **What to add to planned skills:**
  - Functional acceptance testing (`functional-acceptance:test`): Ask for a released lot before FAT, SAT or UAT begins
  - Quality assurance (`quality-assurance:process`): Who may go around a gate, and how often this is reviewed

## QC-GAP-02

**Checks with instruments and on site.** Some of it is checked.

- **What is missing:** Measurements, wiring, torque, insulation and looks are done by people. The skill records them, and cannot measure.
- **Why it is not in the skill:** It has no hands, eyes or instruments of its own.
- **Why it matters:** Many hardware defects can only be found with a measurement.
- **What to add:** Readings of your instruments as results.
- **How:**
  1. Export the readings, or take a photo with the scale and the unit in it.
  2. Turn the export into the results list: `check`, `unit`, `result`, `observed`, `evidence`.
  3. Add the calibration date of the instrument to the observation.
  4. Put your real limits from the drawing into your own hardware checklist.
- **Where:** `assets/checklist-hardware.csv`, `references/formats.md`
- **Closed when:** One delivery was inspected with your own limits
- **What to add to planned skills:**
  - Remote I/O modules (`peripheral-testing:remote-io`): The function test of each channel, with limits, in the form of the results list
  - RS-485 (`conduit-testing:rs-485`): Limits for route, shield, termination and signal, measured on site

## QC-GAP-03

**Maintenance systems.** Some of it is checked.

- **What is missing:** Tasks and values are read from lists. Maintenance, ticket, training and monitoring systems are not read directly.
- **Why it is not in the skill:** Each has its own fields and accounts.
- **Why it matters:** Two plans that differ are worse than one.
- **What to add:** An export of your systems, as the one source.
- **How:**
  1. Decide which system is the source. Keep the list here as a copy of its critical tasks.
  2. Map its fields to the columns of the maintenance list.
  3. Export results with their date and evidence, and enter them with `done` or `measure`.
  4. Compare the number of critical tasks each month.
- **Where:** `assets/maintenance-template.csv`, `references/formats.md`
- **Closed when:** The number of critical tasks agrees in both
- **What to add to planned skills:**
  - Operational test and evaluation (`operational-test:evaluation`): Values from operation as input for predictive tasks
  - Quality assurance (`quality-assurance:process`): The owner of the plan for each subject, and when it is reviewed

## QC-GAP-04

**Better forecasts.** Some of it is checked.

- **What is missing:** A forecast is a straight line. Wear that speeds up, seasons, load and sudden failures are not covered.
- **Why it is not in the skill:** A better model needs failure data of your equipment, which nobody has at the start.
- **Why it matters:** A battery or bearing can fail long before a straight line says so.
- **What to add:** Limits with reserve, and a model that fits your equipment.
- **How:**
  1. Set the limit well before the failure, and measure more often near it.
  2. Collect dates and values of real failures and replacements.
  3. Compare forecasts with what happened. If it was too late once, use another method.
  4. Add the method beside `outlook()` in `qc.py`, with a test on past data.
- **Where:** `scripts/qc.py`, `variants/ml.md`
- **Closed when:** A past failure was forecast in time
- **What to add to planned skills:**
  - Operational test and evaluation (`operational-test:evaluation`): Failure rates and wear under real load, with their uncertainty

## QC-GAP-05

**Whether hurry causes events here.** Built, but never run in this setting.

- **What is missing:** The report compares rushed and planned releases. It was never used with real numbers.
- **Why it is not in the skill:** That needs months of lots and events in your organization.
- **Why it matters:** The numbers can show what a date really costs, and that is a strong reason to plan time.
- **What to add:** Your own history.
- **How:**
  1. Enter releases and events of the last year, also the uncomfortable ones.
  2. Mark which ones were rushed, before you look at the events.
  3. Wait for 20 in each group before you compare.
  4. Show the owner the result with the list of debts, not with names.
  5. Open a case in the `corrective-action` skill for each event. It always asks about hurry, skipped checks and missing maintenance, and its report counts them over all cases.
- **Where:** `references/method.md`
- **Closed when:** 20 rushed and 20 planned releases are on record
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): The least time for each kind of release, taken from these numbers

## QC-GAP-06

**How good AIs are as inspectors.** Built, but never run in this setting.

- **What is missing:** No model was measured with planted mistakes yet.
- **Why it is not in the skill:** It needs accounts for the models, and mistakes that are typical for you.
- **Why it matters:** An AI that passes everything makes the numbers look perfect.
- **What to add:** A measurement for each model and role.
- **How:**
  1. Plant at least 20 mistakes of the kinds that matter, in a copy.
  2. Let each model inspect. Look at the range, not only at the share.
  3. Measure again after each new version, and when the kind of work changes.
  4. Write the result in `variants/README.md`.
- **Where:** `variants/README.md`, `assets/seeds-template.csv`
- **Closed when:** Each model you use has a result for its role
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): Which result each role needs, and when a role goes back to a person

## QC-GAP-07

**Processes that a share of defective units does not describe.** Some of it is checked.

- **What is missing:** Charts count defective units. Measured values, such as dimensions or response times, have no chart or capability number, and rare events need another chart.
- **Why it is not in the skill:** These need your limits and enough values from a stable process.
- **Why it matters:** A dimension can drift for a long time before a unit is out of its limit.
- **What to add:** Charts of your measured values.
- **How:**
  1. Export the values with their limits.
  2. Use an individuals chart for single values, or an average and range chart for groups.
  3. Calculate capability only after the chart is stable, from 30 values or more.
  4. Hand a signal to corrective action, as for the other charts.
- **Where:** `scripts/qc.py`, `references/method.md`
- **Closed when:** One measured value has a chart with your limits
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): Goals for each process, and what is done when they are missed, as higher CMMI levels ask

## QC-GAP-08

**Use in a real project, on Windows and macOS.** Built, but never run in this setting.

- **What is missing:** The skill was tested on Linux with invented lots.
- **Why it is not in the skill:** No real project or other computer was available while it was built.
- **Why it matters:** Real work has exceptions that no test shows.
- **What to add:** One pilot, and a passed run on each system.
- **How:**
  1. Run the `own-tests` step on each system.
  2. Use it beside your usual inspection for five lots, one of them rushed.
  3. Compare what each of them found, and how long it took.
  4. Change the checklists before the tool.
- **Where:** `SKILL.md`, `assets/checklist-change.csv`
- **Closed when:** Five lots went through both ways
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): How a pilot becomes the normal way of working

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit quality-control`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close quality-control GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
