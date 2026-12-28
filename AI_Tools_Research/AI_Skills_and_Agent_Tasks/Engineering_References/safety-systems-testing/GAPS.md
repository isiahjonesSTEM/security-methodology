# Gaps in safety-systems-testing

What this skill does not do yet, or was never tried on.

**9 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [SIS-GAP-01](#sis-gap-01) | Your safety functions and hazards | Partly covered | The functional safety person, and the hazard analysis | `own-functions` |
| [SIS-GAP-02](#sis-gap-02) | Real safety controllers | Not tested | Bench or spare, the functional safety person, and a leader at the device | `bench` |
| [SIS-GAP-03](#sis-gap-03) | Exports of your maker | Partly covered | Somebody with the tool of the maker | `own-export` |
| [SIS-GAP-04](#sis-gap-04) | Certified blocks | Not covered | Manual of the maker, and a bench | `own-blocks` |
| [SIS-GAP-05](#sis-gap-05) | Failure numbers of your parts | Partly covered | Certificates or records, and the calculation of the project | `own-numbers` |
| [SIS-GAP-06](#sis-gap-06) | Areas that need a specialist | Partly covered | A specialist or the authorized inspector | `specialist` |
| [SIS-GAP-07](#sis-gap-07) | Networks of safety devices | Partly covered | Two safety devices on a bench | `bench` |
| [SIS-GAP-08](#sis-gap-08) | Review by functional safety people | Not covered | Two functional safety engineers | `review` |
| [SIS-GAP-09](#sis-gap-09) | Real projects and other AI models | Not tested | An AI model, and a unit in the project phase | `model` |

## SIS-GAP-01

**Your safety functions and hazards.** Some of it is checked.

- **What is missing:** The skill looks only at the functions that somebody gave it. It cannot know that one is missing.
- **Why it is not in the skill:** The hazard analysis belongs to people who know the plant.
- **Why it matters:** The function that nobody wrote down is the one that nobody tests.
- **What to add:** Your list of functions, compared with the hazard analysis.
- **How:**
  1. Take the HAZOP, LOPA or risk assessment, and mark each safety function in it.
  2. Walk through the unit, and write down everything that stops, blocks, relieves or detects, also without a program.
  3. Load both as `functions`, and let the functional safety person look at what is only in one of them.
  4. Run `check`, and then `approve`.
- **Where:** `assets/functions-template.csv`
- **Closed when:** Each function of the analysis is loaded, each difference has an owner, and the list is approved

## SIS-GAP-02

**Real safety controllers.** Built, but never run in this setting.

- **What is missing:** No safety controller, safety I/O or simulator of a maker was here. Diagnostics, passivation, watchdogs, switch over and signatures were never seen.
- **Why it is not in the skill:** It needs the hardware or a license.
- **Why it matters:** A search says nothing about a card that stays on.
- **What to add:** Bench tests with the real product, version and program.
- **How:**
  1. Build a bench or take a spare with the same order numbers and firmware.
  2. Take `cases-for-dynamic-testing.csv` from `share` into `dynamic-testing`, and let the functional safety person sign the order and the mode.
  3. Run each case. Break wires, pull modules, cut the power, disturb the network.
  4. Load the results with `collect --dynamic`, and note each one that was not as the skill said.
- **Where:** `scripts/safety.py`, `assets/makers.json`
- **Closed when:** The cases of two functions ran on one product, and every difference is explained

## SIS-GAP-03

**Exports of your maker.** Some of it is checked.

- **What is missing:** L5X was read only in invented files. Project formats of most process safety and machine safety tools are not read.
- **Why it is not in the skill:** Their formats are not published, or no file was at hand.
- **Why it matters:** The logic has to be written by hand first, and a mistake can come in.
- **What to add:** A reader for your export, or a way from its print to Structured Text that somebody else compares.
- **How:**
  1. Export a small, invented program from your tool in each form that it offers.
  2. Try `facts` and `prove` with it.
  3. If it is refused: write a reader in `scripts/exports.py`, or in the readers of the PLC skill, with tests from your invented file.
  4. Never put a file of a real plant in the catalog.
- **Where:** `scripts/exports.py`, `references/what-can-be-read.md`
- **Closed when:** A small program of your tool is read, and somebody compared the result line by line

## SIS-GAP-04

**Certified blocks.** Nothing checks it yet.

- **What is missing:** What the blocks of a maker do is not modeled: votes, muting, two-hand control, monitoring of contactors, burner sequences.
- **Why it is not in the skill:** Their inside is closed, and the behavior is in manuals under license.
- **Why it matters:** A condition that depends on a block is not looked at in the search.
- **What to add:** A model of each block that you use, tested against the real one.
- **How:**
  1. List each block with its version: `prove` names the ones that it does not know.
  2. Read the manual, and write the behavior as an own block in Structured Text, with every time and error.
  3. Compare the model with the real block on a bench, with at least each line of its truth table.
  4. Search the logic again with the model, and name it in the report.
- **Where:** `references/what-can-be-read.md`
- **Closed when:** Each block in your safety program is modeled and compared, or tested on the bench
- **What to add to planned skills:**
  - Vendor function blocks and libraries (`logic-testing:vendor-blocks`): What the certified blocks of each maker do

## SIS-GAP-05

**Failure numbers of your parts.** Some of it is checked.

- **What is missing:** The skill calculates with the numbers that it gets. It has none of its own, and does not judge them.
- **Why it is not in the skill:** Rates belong to a product, a certificate and a place of use.
- **Why it matters:** A wrong rate gives a right looking result.
- **What to add:** Rates with their source, and a comparison with a qualified tool.
- **How:**
  1. Write the source of each rate in `note`: certificate, handbook or own records.
  2. Compare `numbers` for two functions with a calculation of a qualified tool.
  3. Do your own failures of the last years fit the rate?
- **Where:** `assets/parts-template.csv`, `scripts/figures.py`
- **Closed when:** Two functions agree with the qualified calculation, or the difference is explained

## SIS-GAP-06

**Areas that need a specialist.** Some of it is checked.

- **What is missing:** Burner, fire and gas, elevators, cranes, protective relays, rail, tunnels, airfields and others have checks here, and no specialist of these areas has read them. Medical, nuclear and aviation have none.
- **Why it is not in the skill:** Each has standards and authorities of its own.
- **Why it matters:** A check may be missing, or may not fit the rule of your country.
- **What to add:** The view of a specialist for each area that you use.
- **How:**
  1. Print the groups of your area with `library`.
  2. Give them to the specialist. Ask: which one is wrong, which one is missing, and which rule counts here?
  3. Propose changes to `assets/checks.json` as a pull request, with the ID and name of the source.
- **Where:** `assets/checks.json`
- **Closed when:** Each area that you use was read by a specialist

## SIS-GAP-07

**Networks of safety devices.** Some of it is checked.

- **What is missing:** Safety protocols are asked about in the group COM. No telegram was recorded or disturbed.
- **Why it is not in the skill:** That needs the devices, and a skill for the protocol.
- **Why it matters:** A wrong timeout or address shows only when the network is disturbed.
- **What to add:** Tests of timeout, address, exchange of two devices, and loss, on a bench.
- **How:**
  1. Take the COM cases for a bench with two safety devices.
  2. Pull the cable, add delay, and exchange the two devices, under a signed order.
  3. Measure the time to the safe state, and compare it with the response time.
- **Where:** `assets/checks.json`
- **Closed when:** Each safety network of your unit was disturbed on a bench, and the time was measured
- **What to add to planned skills:**
  - CIP Safety (`protocol-testing:cip-safety`): CIP Safety
  - PROFIsafe (`protocol-testing:profisafe`): PROFIsafe
  - EtherCAT (`protocol-testing:ethercat`): Safety over EtherCAT

## SIS-GAP-08

**Review by functional safety people.** Nothing checks it yet.

- **What is missing:** The checks, the comparisons and the words of the reports were not reviewed by a functional safety engineer outside of this catalog.
- **Why it is not in the skill:** The skill is new.
- **Why it matters:** A rule may be too weak, too strong, or not fit your practice.
- **What to add:** Such a review.
- **How:**
  1. Give `references/checks.md` and one report of the example to two functional safety engineers.
  2. Ask what is wrong or missing, and what they would not accept as evidence. Propose the changes as a pull request.
- **Where:** `references/checks.md`
- **Closed when:** Two people reviewed it, and each remark has an answer

## SIS-GAP-09

**Real projects and other AI models.** Built, but never run in this setting.

- **What is missing:** It was used only on invented examples, on Linux, and by the AI that helped to write it.
- **Why it is not in the skill:** There was no plant and no other model.
- **Why it matters:** Another model may follow the rules less strictly.
- **What to add:** A trial with your model, and one with a unit that is not running yet.
- **How:**
  1. Run the step `model` of the kit, and write the result into `variants/README.md`.
  2. Take one function of a unit before start-up through all steps, with the people of safety, security and quality.
  3. Write down what took too long, what nobody understood, and what was found.
- **Where:** `variants/README.md`
- **Closed when:** Your model kept each rule, and one function went through all steps

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit safety-systems-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close safety-systems-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
