# Gaps in validation

What this skill does not do yet, or was never tried on.

**10 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [VAL-GAP-01](#val-gap-01) | Exports of controllers and devices | Partly covered | Your vendor's tool and a project file you may use | `exports` |
| [VAL-GAP-02](#val-gap-02) | What an export leaves out | Partly covered | Access to the site with its permits | `walkdown` |
| [VAL-GAP-03](#val-gap-03) | Watching production | Not covered | A system that already makes exports | `schedule` |
| [VAL-GAP-04](#val-gap-04) | Real users and real places | Partly covered | Users who are given the time | `users` |
| [VAL-GAP-05](#val-gap-05) | Running FAT, SAT and UAT | Partly covered | A planned FAT, SAT or UAT | `stages` |
| [VAL-GAP-06](#val-gap-06) | Behavior over time and under load | Not covered | Logs from before and after | `history` |
| [VAL-GAP-07](#val-gap-07) | Change systems and tickets | Partly covered | An export of your change system | `changes` |
| [VAL-GAP-08](#val-gap-08) | Which part touches which | Partly covered | Drawings, network plan and I/O list | `reach` |
| [VAL-GAP-09](#val-gap-09) | Proof of who decided | Partly covered | Your login system or signed commits | None |
| [VAL-GAP-10](#val-gap-10) | Use in a real project, on Windows and macOS, and with other AI models | Not tested | A pilot project and your AI models | `pilot` |

## VAL-GAP-01

**Exports of controllers and devices.** Some of it is checked.

- **What is missing:** CSV, JSON, checksum lists and folders are compared. Project files and backups of vendors are compared only as whole files, not by block, rung or setting.
- **Why it is not in the skill:** Every vendor has its own format, often closed, and it changes with each version.
- **Why it matters:** A different checksum shows that something changed, but not what. People then have to look by hand.
- **What to add:** A converter that turns one vendor's export into the list of states.
- **How:**
  1. Export the project or backup with the vendor's tool, twice without a change, and compare both. Note what differs by itself, such as a date.
  2. Write a converter to CSV with `place`, `item`, `version`, `sha256` and `value`, one row for each block and setting.
  3. Leave out what differs by itself, and write down what you left out.
  4. Add a sample with one known change to the evals.
- **Where:** `scripts/validate.py`, `references/formats.md`
- **Closed when:** One known change in a test project is found and named
- **What to add to planned skills:**
  - Vendor function blocks and libraries (`logic-testing:vendor-blocks`): How to export and compare blocks of each vendor, and which parts change by themselves
  - Ladder Diagram (LD) (`logic-testing:ladder`): A form of a rung that can be compared, so a changed contact is shown as such

## VAL-GAP-02

**What an export leaves out.** Some of it is checked.

- **What is missing:** That the export is complete is a claim that somebody has to check. The tool cannot see forced values, bypasses, sessions or programs that are not in the export.
- **Why it is not in the skill:** The tool never connects to a system, and it must not.
- **Why it matters:** The most dangerous leftovers of commissioning are often the ones that no export shows.
- **What to add:** A walk at the device beside every export.
- **How:**
  1. List for each device type what its export does not contain.
  2. Add these as rows to the handover list: forced values, switch positions, active users, remote access.
  3. Have a person look at the device, screen and cabinet, and record it with a photo.
  4. Compare the count of devices in the export with the network plan and with the cabinet.
- **Where:** `assets/handover-template.csv`, `references/method.md`
- **Closed when:** For one device of each type, the walk and the export agree
- **What to add to planned skills:**
  - Dynamic input and output testing (`dynamic-testing:input-output`): A list of live states that has to be recorded with each approved run, and how they are put back
  - Gateways and protocol converters (`peripheral-testing:gateways`): What a gateway or converter keeps that its export does not show

## VAL-GAP-03

**Watching production.** Nothing checks it yet.

- **What is missing:** The skill compares two moments. It does not notice a change on the day it happens.
- **Why it is not in the skill:** It runs when somebody starts it, and it has no connection to production.
- **Why it matters:** A change can stay unnoticed until the next comparison.
- **What to add:** A planned export and comparison.
- **How:**
  1. Let your own backup or inventory system make an export on fixed days.
  2. Run `snapshot` and `changes` on it, with the change list of that time.
  3. Send only the number of differences as a message, never the content.
  4. Record every unapproved difference as an event.
  5. For due dates, let your scheduler run `todo` each morning and send the number of claims that are due.
  6. Put the comparison on the maintenance plan of the `quality-control` skill as a critical task. If it is overdue or fails, it holds the next release.
- **Where:** `SKILL.md`, `scripts/validate.py`
- **Closed when:** A test change is reported on the next planned run

## VAL-GAP-04

**Real users and real places.** Some of it is checked.

- **What is missing:** The skill asks who the users are and how real each check is. It cannot bring them in, or see whether a stated user is one.
- **Why it is not in the skill:** Only your organization can give people the time, and observe work under its own rules.
- **Why it matters:** Results from developers and paper look better than real use.
- **What to add:** Real users in the plan, with time for it.
- **How:**
  1. Name at least two users for each need, from different shifts.
  2. Let them work without help, and write down where they stop, ask or work around.
  3. Agree on observation with the people and, where needed, with their representatives.
  4. Compare how many claims are `real` and how many are `paper` in each report.
- **Where:** `assets/needs-template.csv`, `references/method.md`
- **Closed when:** One need was tried by real users in the real place
- **What to add to planned skills:**
  - Functional acceptance testing (`functional-acceptance:test`): How users are chosen, briefed and observed in UAT
  - Operational test and evaluation (`operational-test:evaluation`): Use over weeks, with all shifts, seasons and loads

## VAL-GAP-05

**Running FAT, SAT and UAT.** Some of it is checked.

- **What is missing:** Criteria and sheets come from here. The tests themselves, punch lists on site and signatures do not.
- **Why it is not in the skill:** They need the equipment, the customer and the supplier. A skill of its own is planned.
- **Why it matters:** A sheet that nobody runs correctly gives a wrong pass.
- **What to add:** The runs, by people until the skill exists.
- **How:**
  1. Give out the sheet from `sheets`, and freeze the version before the first test.
  2. Record each result with `record`, under the name of the one who tested.
  3. Put every deviation on the punch list the same day.
  4. After a correction, repeat the check and what is built on it.
- **Where:** `SKILL.md`
- **Closed when:** One stage was run from the sheet, with its results recorded here
- **What to add to planned skills:**
  - Functional acceptance testing (`functional-acceptance:test`): Take the sheet, run each check with witnesses, and return results, deviations and punch list items in the form of this skill

## VAL-GAP-06

**Behavior over time and under load.** Nothing checks it yet.

- **What is missing:** A check shows a moment. Wear, rare events, peaks and slow drift are not shown.
- **Why it is not in the skill:** That needs weeks of operation or a planned load test.
- **Why it matters:** A corrective action or a new version can fail after a month.
- **What to add:** Limits and records over a longer time.
- **How:**
  1. Choose the number that would show the trouble, such as stops per week or response time.
  2. Agree on the limit before you look.
  3. Take it from the logs before and after the change, counted in the same way.
  4. Plan the next look with `revalidate CLAIM --on DATE`.
  5. Let the `corrective-action` skill calculate the first date to look, from how often the problem occurred. `capa.py pass-on` writes it into the list of actions.
- **Where:** `references/method.md`
- **Closed when:** One corrective action was judged with numbers from before and after
- **What to add to planned skills:**
  - Operational test and evaluation (`operational-test:evaluation`): Plans over time with limits, sample sizes and the point at which to stop

## VAL-GAP-07

**Change systems and tickets.** Some of it is checked.

- **What is missing:** Approved changes are read from CSV or JSON. Ticket systems and permit systems are not read directly.
- **Why it is not in the skill:** Each has its own fields and accounts.
- **Why it matters:** A change list copied by hand can miss the change that matters.
- **What to add:** An export or connection of your change system.
- **How:**
  1. Export the approved changes of the time between both states, not only those of the project.
  2. Map the fields to `id`, `item`, `change`, `to_version`, `approved_by` and `approved_on`.
  3. Compare the number of rows with the system.
  4. For a direct reader, add a function beside `allowed()` in `validate.py` that only reads.
  5. Use `qc.py pass-on` of the `quality-control` skill. It writes the released changes in the columns of the change list. Add the item and its approved version, checksum or value.
- **Where:** `scripts/validate.py`, `references/formats.md`
- **Closed when:** The changes of one month were read completely

## VAL-GAP-08

**Which part touches which.** Some of it is checked.

- **What is missing:** The map shows what is commonly built on what. It does not know your wiring, network or data flows.
- **Why it is not in the skill:** That is only in your drawings, configurations and heads.
- **Why it matters:** A level can miss something that is connected in an unusual way, or include too much.
- **What to add:** Your own connections in the list of inputs and outputs.
- **How:**
  1. Give every input and output that people rely on a row, with all parts that carry it.
  2. Name the exact cable or radio link, so other ones are left out.
  3. After an event, compare what the tool named with what was really touched.
  4. If the map itself is wrong, correct `interdependencies.json` in a pull request.
- **Where:** `assets/interfaces-template.csv`
- **Closed when:** For one past event, the tool names everything that was really touched
- **What to add to planned skills:**
  - Modbus RTU and ASCII (`protocol-testing:modbus-rtu`): The devices, addresses and registers behind each connection, as rows for the list of inputs and outputs
  - ISA/IEC 62443-3-3 and 4-2 technical testing (`requirement-testing:iec-62443`): Zones and conduits as groups of parts, so that an event in one shows the others
  - Quality assurance (`quality-assurance:process`): Who keeps the list of connections up to date, and when

## VAL-GAP-09

**Proof of who decided.** Some of it is checked.

- **What is missing:** Names, models, sessions, users and owners are what someone typed.
- **Why it is not in the skill:** Checking identity needs your login system.
- **Why it matters:** A decision under another name is not a decision.
- **What to add:** Separate accounts, and a signature that the tool can check.
- **How:**
  1. Give each AI role an account of its own, and never the account of a person.
  2. Let the user or owner confirm the report from their own account, such as a signed commit or a review.
  3. Read that account in `decide()` in `validate.py`, and refuse a decision without it.
- **Where:** `scripts/validate.py`
- **Closed when:** A decision without a checked account is refused
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): Who may decide for which users, and who takes over when they are away

## VAL-GAP-10

**Use in a real project, on Windows and macOS, and with other AI models.** Built, but never run in this setting.

- **What is missing:** The skill was tested on Linux with an invented plant and scripted AI names.
- **Why it is not in the skill:** No real project, other computer or other model was available while it was built.
- **Why it matters:** Real sites have exceptions, and models differ in how well they hold a role.
- **What to add:** One pilot, a passed run on each system, and a measurement of each model.
- **How:**
  1. Run the `own-tests` step on each system.
  2. Take one finished handover. Compare what was approved with what runs, and count the differences nobody knew.
  3. Give each model the `model` step, for every role.
  4. Write model, version, role, date and result in `variants/README.md`.
- **Where:** `SKILL.md`, `variants/README.md`
- **Closed when:** The pilot ended with a decision by a real user or owner
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): The lowest result a model needs for each role, and when a role goes back to a person

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit validation`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close validation GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
