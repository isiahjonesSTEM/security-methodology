# Gaps in engineering-practices

What this skill does not do yet, or was never tried on.

**9 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [EP-GAP-01](#ep-gap-01) | What must never happen in your plant | Partly covered | People from each group, and an hour with each | `own-unit` |
| [EP-GAP-02](#ep-gap-02) | Searching ladder, FBD and SFC | Partly covered | Somebody who knows the language and the controller | `own-logic` |
| [EP-GAP-03](#ep-gap-03) | The real controller and wiring | Not covered | A bench or factory test, and people who did not build it | `bench` |
| [EP-GAP-04](#ep-gap-04) | Functional safety | Not covered | A functional safety person, and the analysis | `safety-review` |
| [EP-GAP-05](#ep-gap-05) | PLC Security Top 20 version 2, and more lists | Partly covered | The published list | `review` |
| [EP-GAP-06](#ep-gap-06) | Outside review of the library | Not tested | Four people from different fields | `review` |
| [EP-GAP-07](#ep-gap-07) | Interfaces, APIs, applications and AI | Partly covered | A test system for each interface | `interface` |
| [EP-GAP-08](#ep-gap-08) | Large programs | Partly covered | Time, and somebody who knows the program | `own-logic` |
| [EP-GAP-09](#ep-gap-09) | Real projects, computers and AI models | Not tested | A unit, a test system, and people who know it | `model` |

## EP-GAP-01

**What must never happen in your plant.** Some of it is checked.

- **What is missing:** The library knows what is common. What is special in your process, product and plant is not in it.
- **Why it is not in the skill:** Only the people there know it.
- **Why it matters:** The state that hurts somebody may be the one that nobody wrote down.
- **What to add:** The conditions of your unit, in the words of the people.
- **How:**
  1. Sit down with operation, maintenance, process, safety, quality and security, one group at a time.
  2. Ask the five questions of step 2 in `SKILL.md`.
  3. Write each answer into `assets/own-conditions-template.csv` with a way to try it, and load it with `add`.
  4. Read near misses, permits, alarm lists and shift books of the last two years for more.
- **Where:** `assets/own-conditions-template.csv`
- **Closed when:** Each group was asked, and the list was approved

## EP-GAP-02

**Searching ladder, FBD and SFC.** Some of it is checked.

- **What is missing:** These languages are looked through for patterns. Only Structured Text is searched for a way to a condition. Instruction List, motion blocks and most blocks of a maker are not read at all.
- **Why it is not in the skill:** Each has its own file format and its own rules for the order of work.
- **Why it matters:** Most plants run on ladder. A way that no pattern shows stays unseen.
- **What to add:** A person or AI that writes the rungs that matter as Structured Text, and a second one that compares them.
- **How:**
  1. Take the outputs with the worst consequences first.
  2. Write every rung that writes them, and what these read, as Structured Text.
  3. Let somebody else compare both line by line.
  4. Run `prove`, and play each way through in the maker's own simulation.
- **Where:** `scripts/logic.py`, `references/languages.md`
- **Closed when:** The outputs that can hurt somebody were searched, and the ways were confirmed in the simulation
- **What to add to planned skills:**
  - Ladder Diagram (LD) (`logic-testing:ladder`): A reader for rungs
  - Function Block Diagram (FBD) (`logic-testing:fbd`): A reader for networks and their order
  - Sequential Function Chart (SFC) (`logic-testing:sfc`): A reader for steps, qualifiers and branches
  - Instruction List (IL) (`logic-testing:instruction-list`): A reader for old programs
  - Vendor function blocks and libraries (`logic-testing:vendor-blocks`): What the blocks of each maker do

## EP-GAP-03

**The real controller and wiring.** Nothing checks it yet.

- **What is missing:** A search and a recording say nothing about the device: update order of inputs and outputs, tasks, overflow, wiring, contacts, hydraulics, drives.
- **Why it is not in the skill:** That needs the hardware.
- **Why it matters:** The logic is right, and the contactor is welded.
- **What to add:** A test on a bench or with the real controller in simulation, for each condition with a bad consequence.
- **How:**
  1. Take `test-cases-for-fat-and-sat.csv` from `share`.
  2. Run each case at the factory or on a bench with the real controller and the real program version.
  3. Break wires, pull modules and networks, and cut the power, outside production.
  4. Record each with `test`.
- **Where:** `assets/elements-template.csv`
- **Closed when:** Every condition with injury or environment as consequence was tried on the real controller
- **What to add to planned skills:**
  - Dynamic input and output testing (`dynamic-testing:input-output`): Tries every input and output of a running device outside production
  - Valves, actuators and positioners (`peripheral-testing:actuators`): Valves, positioners and their feedback
  - Drives and motor starters (`peripheral-testing:drives`): Drives, contactors and their feedback

## EP-GAP-04

**Functional safety.** Nothing checks it yet.

- **What is missing:** The skill gives states, ways and questions. It does not judge risk, integrity level, proof test or independence of a safety function.
- **Why it is not in the skill:** Qualified people do this, with their own standards.
- **Why it matters:** A protection can hold in the logic and still not be good enough.
- **What to add:** The hazard analysis and the safety requirements of the unit, and the person who answers for them.
- **How:**
  1. Compare the never list with the HAZOP, LOPA or machine risk assessment. What is only in one of them?
  2. Load what is missing with `add`.
  3. Give `requests-for-safety.csv` and the result of `shared` to the functional safety person.
- **Where:** `references/standards.md`
- **Closed when:** The never list and the hazard analysis were compared, and each difference has an owner
- **What to add to planned skills:**
  - Safety logic (SIS and safety PLC) (`logic-testing:safety-logic`): The test of the safety program

## EP-GAP-05

**PLC Security Top 20 version 2, and more lists.** Some of it is checked.

- **What is missing:** Version 1.0 is linked. Version 2 is in review by its project and is not used. The rules of MISRA C, SEI CERT C and the maker's own guidelines are not in the library.
- **Why it is not in the skill:** Only published lists are used. Others are licensed or belong to a maker.
- **Why it matters:** New practices, for example for virtual controllers, are missing until then.
- **What to add:** The new version when it is approved, and the lists that your site follows.
- **How:**
  1. Wait for the published version.
  2. Compare each practice with `library`. Add what is missing to `assets/conditions.json`, with a test.
  3. Add its ID and official title to `sources`, and keep version 1.0 for older reports.
  4. Run the evals, and propose a pull request.
- **Where:** `assets/conditions.json`
- **Closed when:** The new version is linked, and every practice in it leads to a condition

## EP-GAP-06

**Outside review of the library.** Built, but never run in this setting.

- **What is missing:** The 123 conditions, their classes, tests and links were written for this catalog. No outside expert has reviewed them.
- **Why it is not in the skill:** It needs people from operation, safety, control and security.
- **Why it matters:** A wrong test shows something that is not true.
- **What to add:** A review by people who build and run plants.
- **How:**
  1. Give `library` to at least one person from each field.
  2. Ask: which one is wrong here, which one is missing, and which test would you not accept?
  3. Change `assets/conditions.json`, run the evals, and propose a pull request.
- **Where:** `assets/conditions.json`
- **Closed when:** People from operation, control, safety and security have reviewed it, and their changes are merged

## EP-GAP-07

**Interfaces, APIs, applications and AI.** Some of it is checked.

- **What is missing:** For these, the skill has conditions and tests, but no tool that tries them. It does not call an API, send a message or ask a model.
- **Why it is not in the skill:** That is dynamic testing, with its own rules and approvals.
- **Why it matters:** An interface that looks right on paper repeats a command.
- **What to add:** A tester with a copy of the interface outside production.
- **How:**
  1. Load each interface, API, screen and AI as an element.
  2. Take their cases from `requests-for-dynamic-testing.csv`.
  3. Try them on a copy, with invented data.
  4. Record each with `test`.
- **Where:** `references/languages.md`
- **Closed when:** Each interface that can move something was tried outside production
- **What to add to planned skills:**
  - Dynamic input and output testing (`dynamic-testing:input-output`): Tries wrong, late, missing, repeated and too many messages

## EP-GAP-08

**Large programs.** Some of it is checked.

- **What is missing:** A search can end before every state was tried. Then it says so. Several programs that write the same tags are not searched together.
- **Why it is not in the skill:** The number of states grows with every timer and number.
- **Why it matters:** The way that matters may be in the part that was not tried.
- **What to add:** A smaller piece with a clear border, better values, or more time.
- **How:**
  1. Search one element at a time with `--element`.
  2. Give the values that matter with `--values`, and a coarser time step with `--grid`.
  3. Give more time with `--seconds`.
  4. Cut out the part that writes the output, and treat what comes from the rest as inputs. Then more is tried than can happen, never less.
- **Where:** `scripts/logic.py`
- **Closed when:** The outputs that can hurt somebody have `no way in logic`, or a test on the device

## EP-GAP-09

**Real projects, computers and AI models.** Built, but never run in this setting.

- **What is missing:** It was run on Linux with invented plants. No real plant, no Windows or macOS, no real export of a maker, and no measured AI models.
- **Why it is not in the skill:** None of these were available.
- **Why it matters:** Exports differ, and a model may fall back to vulnerabilities and compliance.
- **What to add:** One real unit, on your computers, with your model.
- **How:**
  1. Run `python3 test_kit/kit.py` on each computer.
  2. Take one unit from the first question to the report.
  3. Run the `model` step, and add the result to `variants/README.md`.
- **Where:** `test_kit/kit.py`, `variants/README.md`
- **Closed when:** The kit passed on each system, and one unit went through all steps

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit engineering-practices`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close engineering-practices GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
