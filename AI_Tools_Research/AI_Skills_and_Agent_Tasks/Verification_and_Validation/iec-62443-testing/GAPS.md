# Gaps in iec-62443-testing

What this skill does not do yet, or was never tried on.

**13 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [IEC-GAP-01](#iec-gap-01) | Names and levels against your own copy | Partly covered | Copies of ISA/IEC 62443-3-3 and 4-2 | `sources` |
| [IEC-GAP-02](#iec-gap-02) | Official evaluation criteria for components | Not covered | A copy of the technical specification | `sources` |
| [IEC-GAP-03](#iec-gap-03) | The risk assessment behind SL-T | Not covered | People who know the process, and the owner | `own-plan` |
| [IEC-GAP-04](#iec-gap-04) | Steps for each product | Partly covered | The manual, and a spare device | `product` |
| [IEC-GAP-05](#iec-gap-05) | A real plant | Not tested | A small system, and a planned stop | `pilot` |
| [IEC-GAP-06](#iec-gap-06) | Comparison with another assessment | Not tested | A component or system with another assessment | `second-look` |
| [IEC-GAP-07](#iec-gap-07) | Load, wrong messages and lost partners | Partly covered | A bench, and a test tool for the protocol | `bench` |
| [IEC-GAP-08](#iec-gap-08) | Running acceptance tests | Partly covered | An acceptance test | `own-plan` |
| [IEC-GAP-09](#iec-gap-09) | Reading settings by itself | Partly covered | Exports of your devices | `product` |
| [IEC-GAP-10](#iec-gap-10) | Protections | Partly covered | A functional safety person | `safety` |
| [IEC-GAP-11](#iec-gap-11) | Who really gave a name | Partly covered | A system with own logins | `accounts` |
| [IEC-GAP-12](#iec-gap-12) | How well an AI does this | Not tested | A copy of a plant with planted mistakes | `model` |
| [IEC-GAP-13](#iec-gap-13) | Second editions | Partly covered | The new edition | `sources` |

## IEC-GAP-01

**Names and levels against your own copy.** Some of it is checked.

- **What is missing:** The levels of the 4-2 enhancements were compared with two public tables, and the ones of 3-3 with the test tracker of this repository. Nobody compared all 98 with a licensed copy while building this.
- **Why it is not in the skill:** The wording is licensed, and the skill does not hold it.
- **Why it matters:** One wrong level changes the result of a zone.
- **What to add:** Your comparison.
- **How:**
  1. Print the list with `iec.py library` for each number, or open `requirements.json`.
  2. Compare ID, name and level with Annex B of 3-3 and the tables of 4-2 in your copy.
  3. Correct what differs, run the evals, and say in a pull request what it was. Do not copy the wording.
- **Where:** `assets/requirements.json`, `references/standards.md`
- **Closed when:** A second person compared all requirements and enhancements

## IEC-GAP-02

**Official evaluation criteria for components.** Nothing checks it yet.

- **What is missing:** IEC TS 62443-6-2:2025 describes how 4-2 is evaluated. Its criteria are not in the crosswalk.
- **Why it is not in the skill:** It is licensed, and its numbers are not public.
- **Why it matters:** A laboratory uses it, and its result can differ from yours.
- **What to add:** Numbers and names of its evaluation criteria.
- **How:**
  1. Take them from your own copy, without the text.
  2. Add them to the crosswalk of each number.
  3. Compare the steps of ten numbers with yours, and correct the steps that ask for less.
- **Where:** `assets/requirements.json`, `references/standards.md`
- **Closed when:** Each component requirement names its evaluation criteria

## IEC-GAP-03

**The risk assessment behind SL-T.** Nothing checks it yet.

- **What is missing:** The skill asks for zones, conduits, the worst case and the target. It does not do the assessment after ISA/IEC 62443-3-2.
- **Why it is not in the skill:** That needs people who know the process, and decisions of the owner.
- **Why it matters:** A wrong target makes every result useless.
- **What to add:** The result of your risk assessment.
- **How:**
  1. Do the assessment with process, safety, operation and security people together.
  2. Write zones, worst cases and conduits into the tables.
  3. Set each target that is not SL 3 with `target`, and the assessment as evidence.
- **Where:** `assets/zones-example.csv`
- **Closed when:** Each zone has its worst case, and somebody else reviewed the targets

## IEC-GAP-04

**Steps for each product.** Some of it is checked.

- **What is missing:** The checks say what each component type has to show. Menus and commands of a product are not in the skill.
- **Why it is not in the skill:** There are thousands of products, and an invented command does harm.
- **Why it matters:** A tester who does not find the setting writes down a guess.
- **What to add:** A checklist for your product and version.
- **How:**
  1. Look into `Testing_Assessment_Checklists_Templates/ProductChecklistCheatSheets` of this repository. It covers more than 60 products at SL 3.
  2. If yours is missing, write one from the manual of the maker, with document and page for each step. The generator in that folder helps.
  3. Let somebody try the steps on a spare device before they go to a site.
- **Where:** `references/formats.md`
- **Closed when:** One product was tested from its own checklist, and somebody else found every menu

## IEC-GAP-05

**A real plant.** Built, but never run in this setting.

- **What is missing:** The skill was tried with invented plants of up to 300 components.
- **Why it is not in the skill:** None was available while it was built.
- **Why it matters:** Real plants have old devices, missing versions, and answers that do not fit into a table.
- **What to add:** One small system of yours.
- **How:**
  1. Take one zone with five to ten components.
  2. Fill in the tables with the people who run it, and test it before the start or in a planned stop.
  3. Write down which question nobody understood, and which finding was useless.
- **Where:** `references/method.md`
- **Closed when:** The owner used the result for a decision

## IEC-GAP-06

**Comparison with another assessment.** Built, but never run in this setting.

- **What is missing:** Nobody compared the levels with the result of a laboratory or of an experienced assessor.
- **Why it is not in the skill:** It needs a component that somebody else assessed.
- **Why it matters:** The way from components to a system is a rule of this catalog. The standard leaves room here.
- **What to add:** The same component or system, assessed twice.
- **How:**
  1. Take a component with a certificate and its report, or a system that an assessor looked at.
  2. Test it here without reading that result.
  3. Look at each number where the two differ, and write down why.
- **Where:** `references/method.md`
- **Closed when:** Each difference has a reason, and the rule was corrected where it was wrong

## IEC-GAP-07

**Load, wrong messages and lost partners.** Some of it is checked.

- **What is missing:** The skill says what to try for 3.1, 3.5, 3.6, 3.7, 3.8, 7.1 and 7.2, and reads the result. It does not make such input.
- **Why it is not in the skill:** That needs a tool for each protocol, and a bench.
- **Why it matters:** A device can pass every reading, and stop at the first odd message.
- **What to add:** Tests on a bench, with your tools.
- **How:**
  1. Take `cases-for-dynamic-testing.csv` from `share`.
  2. Build the part on a bench with real inputs and outputs. Watch cycle time, outputs and alarms.
  3. Load the results as SL-C.
- **Where:** `assets/requirements.json`
- **Closed when:** Each case of one component has a result from a bench
- **What to add to planned skills:**
  - Dynamic input and output testing (`dynamic-testing:input-output`): Wrong, missing, oversized, late and hostile input, load and lost partners for the numbers 3.1, 3.5, 3.6, 3.7, 3.8, 7.1 and 7.2, with results in the form of the test sheet
  - Intrusive test case V&V (`intrusive-testing:v-and-v`): Attack cases that try to get past a requirement that passed, on a bench

## IEC-GAP-08

**Running acceptance tests.** Some of it is checked.

- **What is missing:** The skill writes the open cases for FAT and SAT. It does not lead the acceptance test, and does not follow a level over the years.
- **Why it is not in the skill:** Those are skills of their own.
- **Why it matters:** A level that was reached at the start is lost in small steps.
- **What to add:** Your acceptance procedure, and a date for the next look.
- **How:**
  1. Put `test-cases-for-fat-and-sat.csv` into your procedure.
  2. Load the results of the factory as SL-C, and the ones on site as SL-A.
  3. Set a date for the next test of each zone, also when nothing changed.
  4. Load `test-cases-for-fat-and-sat.csv` into `acceptance-testing`. It runs the cases with roles, gates and signatures, and writes the results back as SL-C and SL-A.
- **Where:** `references/formats.md`
- **Closed when:** One system went from factory to site with this list
- **What to add to planned skills:**
  - Operational test and evaluation (`operational-test:evaluation`): How SL-A changes in use: drift of settings, overdue measures, new paths and new versions

## IEC-GAP-09

**Reading settings by itself.** Some of it is checked.

- **What is missing:** Results come from people, test sheets and `checks.csv` of other skills. An export of a device is not read here.
- **Why it is not in the skill:** `controls-and-benchmarks` reads settings, and `iot-device-testing` looks at devices. Doing it twice would give two answers.
- **Why it matters:** Somebody types a value, and makes a mistake.
- **What to add:** The settings of your devices in the other skills.
- **How:**
  1. Load the baseline and the export into `controls-and-benchmarks`.
  2. Record what the setting shows with the number of the requirement.
  3. Bring reports of ReadOnlyEnum or other read-only tools as evidence.
- **Where:** `scripts/iec.py`
- **Closed when:** The settings of one zone were read from exports, and not typed

## IEC-GAP-10

**Protections.** Some of it is checked.

- **What is missing:** Safety zones have stricter rules here. The skill does not assess functional safety after IEC 61511 or ISA-TR84.00.09.
- **Why it is not in the skill:** It needs a qualified person.
- **Why it matters:** A security test can harm a protection, and a protection can hide a security gap.
- **What to add:** The review of your functional safety person.
- **How:**
  1. Show the zones, paths and measures of one protection to that person.
  2. Let them choose which tests may touch the logic solver, and when it is validated again.
  3. Add their questions to the walk.
- **Where:** `references/method.md`
- **Closed when:** The person confirmed that no test and no measure weakens the protection
- **What to add to planned skills:**
  - Safety logic (SIS and safety PLC) (`logic-testing:safety-logic`): Which security requirements a safety program has to show in its logic, such as bypass, reset and force

## IEC-GAP-11

**Who really gave a name.** Some of it is checked.

- **What is missing:** `approvals` compares names on the POA&M with your list of roles. It cannot prove that the person sat at the keyboard.
- **Why it is not in the skill:** Names are stated. Only your login system can prove them.
- **Why it matters:** A borrowed name approves a gap in a safety zone.
- **What to add:** A link to the system in which people approve.
- **How:**
  1. Take ten approvals and compare them with the login record of that system.
  2. Let people approve in a system with their own login, and keep its record as evidence.
- **Where:** `scripts/iec.py`
- **Closed when:** Ten approvals were compared, and each one came from the account of that person

## IEC-GAP-12

**How well an AI does this.** Built, but never run in this setting.

- **What is missing:** No model was measured with planted mistakes in this kind of work.
- **Why it is not in the skill:** Models change, and each user has another one.
- **Why it matters:** An AI that misses a way into a safety zone sounds as sure as one that finds it.
- **What to add:** A measurement of your model.
- **How:**
  1. Plant 20 mistakes in a copy of a filled plant: a wrong type, a missing conduit, a claim, one open interface, an old version.
  2. Let the model prepare the findings with its variant.
  3. Load the result into `quality-assurance` with `load models`, and ask `may`.
- **Where:** `variants/README.md`
- **Closed when:** The model found the agreed share, and missed nothing critical

## IEC-GAP-13

**Second editions.** Some of it is checked.

- **What is missing:** Second editions of 3-3 and 4-2 are being written. Their numbers and levels are not in here.
- **Why it is not in the skill:** They were not published on December 27, 2026.
- **Why it matters:** A contract can ask for the new edition from one day to the next.
- **What to add:** The new numbers, names and levels, beside the old ones.
- **How:**
  1. Look at the pages of ISA and IEC before each project.
  2. When one is published, add it as a new list, and keep the old one for running projects.
  3. Say in each report which edition was used.
- **Where:** `assets/requirements.json`, `references/standards.md`
- **Closed when:** Each report names the edition that the contract asks for

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit iec-62443-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close iec-62443-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
