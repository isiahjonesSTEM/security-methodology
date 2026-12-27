# Gaps in plc-logic-engineering

What this skill does not do yet, or was never tried on.

**10 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [PLC-GAP-01](#plc-gap-01) | What must never happen in your plant | Partly covered | People from each group, and an hour with each | `own-unit` |
| [PLC-GAP-02](#plc-gap-02) | Parts of the languages that are not searched | Partly covered | Somebody who knows the language and the controller | `own-logic` |
| [PLC-GAP-03](#plc-gap-03) | The real controller and wiring | Not covered | A bench or factory test, and people who did not build it | `bench` |
| [PLC-GAP-04](#plc-gap-04) | Functional safety | Not covered | A functional safety person, and the analysis | `safety-review` |
| [PLC-GAP-05](#plc-gap-05) | PLC Security Top 20 version 2, and more lists | Partly covered | The published list | `review` |
| [PLC-GAP-06](#plc-gap-06) | Outside review of the library | Not tested | Four people from different fields | `review` |
| [PLC-GAP-07](#plc-gap-07) | The inside of AI and IoT devices | Partly covered | Copies of the parts outside production | `chain` |
| [PLC-GAP-08](#plc-gap-08) | Large programs | Partly covered | Time, and somebody who knows the program | `own-logic` |
| [PLC-GAP-09](#plc-gap-09) | Real projects, computers and AI models | Not tested | A unit, a test system, and people who know it | `model` |
| [PLC-GAP-10](#plc-gap-10) | Exports of each platform | Partly covered | The engineering software. Several makers give it away or have a trial | `own-logic` |

## PLC-GAP-01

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

## PLC-GAP-02

**Parts of the languages that are not searched.** Some of it is checked.

- **What is missing:** Ladder, FBD, SFC, Structured Text and Instruction List are searched. Not searched are jumps, motion and PID blocks, most blocks of a maker, functions that cut or format text, pointers and methods, STL and GRAPH of Siemens, and SFC of Rockwell.
- **Why it is not in the skill:** Each has rules that belong to its maker or are settings of the controller. No independent compiler for them was at hand.
- **Why it matters:** A condition that depends on such a part gets no answer. The person who reads the report has to look there.
- **What to add:** A person or AI that writes the rungs that matter as Structured Text, and a second one that compares them.
- **How:**
  1. Run `prove`, and collect the conditions that are `not looked at here`.
  2. Write the part that they depend on as Structured Text, or as ladder, FBD or SFC of the standard.
  3. Let somebody else compare both line by line.
  4. Run `prove` again, and play each way through in the maker's own simulation.
- **Where:** `scripts/drawings.py`, `scripts/makers.py`, `references/languages.md`
- **Closed when:** The outputs that can hurt somebody were searched, and the ways were confirmed in the simulation
- **What to add to planned skills:**
  - Ladder Diagram (LD) (`logic-testing:ladder`): Jumps, and the instructions of each maker
  - Function Block Diagram (FBD) (`logic-testing:fbd`): PID and motion blocks
  - Sequential Function Chart (SFC) (`logic-testing:sfc`): GRAPH of Siemens and SFC of Rockwell with their settings
  - Instruction List (IL) (`logic-testing:instruction-list`): STL and jumps
  - Vendor function blocks and libraries (`logic-testing:vendor-blocks`): What the blocks of each maker do

## PLC-GAP-03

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

## PLC-GAP-04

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

## PLC-GAP-05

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

## PLC-GAP-06

**Outside review of the library.** Built, but never run in this setting.

- **What is missing:** The 118 conditions, their classes, tests and links were written for this catalog. No outside expert has reviewed them.
- **Why it is not in the skill:** It needs people from operation, safety, control and security.
- **Why it matters:** A wrong test shows something that is not true.
- **What to add:** A review by people who build and run plants.
- **How:**
  1. Give `library` to at least one person from each field.
  2. Ask: which one is wrong here, which one is missing, and which test would you not accept?
  3. Change `assets/conditions.json`, run the evals, and propose a pull request.
- **Where:** `assets/conditions.json`
- **Closed when:** People from operation, control, safety and security have reviewed it, and their changes are merged

## PLC-GAP-07

**The inside of AI and IoT devices.** Some of it is checked.

- **What is missing:** This skill looks at the border: what reaches the controller, and what the controller checks. APIs and applications have their own skill, `api-application-testing`. A model, an agent or a device by itself is not tested yet.
- **Why it is not in the skill:** Each needs its own methods and lists, and gets its own skill.
- **Why it matters:** A chain holds only as far as its parts were tested.
- **What to add:** A test of each part by somebody who knows it: with `api-application-testing` for APIs and applications, and by a person for the others.
- **How:**
  1. List each part that reaches the controller, with `feeds` and `checks`.
  2. Run `chain`, and begin with the ways that are open and end at the worst consequence.
  3. Use `api-application-testing` for APIs, screens and applications. Let somebody test the other parts with the lists that belong to them: OWASP for models and agents, MITRE ATLAS for AI, and ETSI EN 303 645 or ISA/IEC 62443-4-2 for devices.
  4. Try the whole way outside production with a wrong value at its beginning.
- **Where:** `assets/elements-template.csv`, `references/languages.md`
- **Closed when:** Each way to a dangerous output was tried from its first sender
- **What to add to planned skills:**
  - AI model testing (LLM, multimodal, machine learning) (`ai-testing:models`): Wrong, unsure, changed and misled answers of a model
  - AI agent testing (`ai-testing:agents`): Tools, rights and memory of an agent
  - IoT and embedded device testing (`device-testing:iot`): The device, its firmware, radio and cloud

## PLC-GAP-08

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

## PLC-GAP-09

**Real projects, computers and AI models.** Built, but never run in this setting.

- **What is missing:** It was run on Linux with invented plants. No real plant, no Windows or macOS, few real exports of a maker (PLC-GAP-10), and no measured AI models.
- **Why it is not in the skill:** None of these were available.
- **Why it matters:** Exports differ, and a model may fall back to vulnerabilities and compliance.
- **What to add:** One real unit, on your computers, with your model.
- **How:**
  1. Run `python3 test_kit/kit.py` on each computer.
  2. Take one unit from the first question to the report.
  3. Run the `model` step, and add the result to `variants/README.md`.
- **Where:** `test_kit/kit.py`, `variants/README.md`
- **Closed when:** The kit passed on each system, and one unit went through all steps

## PLC-GAP-10

**Exports of each platform.** Some of it is checked.

- **What is missing:** Real public files were searched for OpenPLC, Beremiz, CODESYS, Arduino PLC IDE, TIA Portal, Rockwell and AutomationDirect CLICK, and one small file for GX Works3. For Do-more only a sample of the text form was at hand, and for DirectSOFT and Productivity Suite nothing. What the instructions of CLICK do was taken from an open source tool, and not tested on a controller. For Omron, PLCnext and Yaskawa, the reader for IEC 61131-10 was not compared with its schema. For other platforms, only Structured Text is checked. Platforms without any language that can be checked are not in the list.
- **Why it is not in the skill:** Their engineering software and real exports were not at hand, and a format that is guessed gives wrong answers.
- **Why it matters:** A part that is not read looks the same as a part without mistakes, if nobody says so.
- **What to add:** A real export from each platform that you use, and somebody who knows the program.
- **How:**
  1. Run `never_list.py platforms NAME`, and make the export that it names.
  2. Export a small program with a double coil, a latch without reset and a conditional call.
  3. Run `look`. Compare what it finds with what is in the program.
  4. If something is missing, add it to `scripts/platforms.py`, with the file as a sample in the evals.
  5. Change `tested` in `assets/platforms.json`.
- **Where:** `scripts/platforms.py`, `assets/platforms.json`
- **Closed when:** Each platform that you use has a real export in the evals
- **What to add to planned skills:**
  - Vendor function blocks and libraries (`logic-testing:vendor-blocks`): The blocks and export formats of each maker
  - Drives and motor starters (`peripheral-testing:drives`): Logic in the parameters of drives
  - Protective relays and meters (`peripheral-testing:relays-meters`): Settings and logic equations of relays, IEDs and meters
  - Safety logic (SIS and safety PLC) (`logic-testing:safety-logic`): Exports of safety controllers

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit plc-logic-engineering`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close plc-logic-engineering GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
