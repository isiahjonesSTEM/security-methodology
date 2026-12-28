# Gaps in controls-and-benchmarks

What this skill does not do yet, or was never tried on.

**9 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [KB-GAP-01](#kb-gap-01) | More benchmarks | Partly covered | The guides of your products | `own-benchmark` |
| [KB-GAP-02](#kb-gap-02) | Getting the settings | Partly covered | A person who may log in, and a test system | `own-export` |
| [KB-GAP-03](#kb-gap-03) | Dynamic testing of interfaces | Not covered | A test system, and a person who knows the interfaces | `round-trip` |
| [KB-GAP-04](#kb-gap-04) | Safety functions near a change | Not covered | A functional safety person, and the safety requirements | `trial` |
| [KB-GAP-05](#kb-gap-05) | Whole requirements and security levels | Partly covered | A copy of the standard, and somebody who knows it | `manual` |
| [KB-GAP-06](#kb-gap-06) | Outside review of the crosswalk and the classes | Not tested | Two people, and copies of the standards | `review` |
| [KB-GAP-07](#kb-gap-07) | What an export cannot show | Partly covered | Logs of the systems | `own-export` |
| [KB-GAP-08](#kb-gap-08) | Practices for applications, AI and PLC logic | Partly covered | The lists that you follow | `own-benchmark` |
| [KB-GAP-09](#kb-gap-09) | Real projects, computers and AI models | Not tested | A test system, and people who know it | `model` |

## KB-GAP-01

**More benchmarks.** Some of it is checked.

- **What is missing:** Only the way in is built: your own lists, STIGs and checklists. No benchmark comes with the skill.
- **Why it is not in the skill:** Benchmarks belong to their publishers, change often, and each site needs others.
- **Why it matters:** Without a benchmark for your product, nothing is compared.
- **What to add:** The benchmarks that you need.
- **How:**
  1. Download the STIG, hardening guide or benchmark for your product and version, under its own license.
  2. Load it with `controls.py items`. For a PDF or web page, fill in `assets/items-template.csv`.
  3. For each item that an export can answer, add `setting`, `op` and `expected`.
  4. Load it again under the same source name when a new version comes. Changed items are due again.
- **Where:** `assets/items-template.csv`, `references/formats.md`
- **Closed when:** Each system has a benchmark that fits its product and version
- **What to add to planned skills:**
  - Windows (desktop, server and IoT) (`os-testing:windows`): Settings of Windows with what each one does, protects and breaks near a plant
  - Linux (embedded and real-time versions, too) (`os-testing:linux`): Settings of Linux with what each one does, protects and breaks near a plant
  - macOS (`os-testing:macos`): Settings of macOS with what each one does, protects and breaks near a plant
  - FreeBSD (`os-testing:freebsd`): Settings of FreeBSD with what each one does, protects and breaks near a plant
  - Android (`os-testing:android`): Settings of Android with what each one does, protects and breaks near a plant
  - iOS and iPadOS (`os-testing:ios`): Settings of iOS and iPadOS with what each one does, protects and breaks near a plant

## KB-GAP-02

**Getting the settings.** Some of it is checked.

- **What is missing:** The skill reads exports. It does not fetch them from a system.
- **Why it is not in the skill:** How to read a device without disturbing it depends on the device, and needs an approval on site.
- **Why it matters:** An export that is old, or made in another way, hides changes.
- **What to add:** A way to export that reads only, for each kind of system.
- **How:**
  1. Use the export or backup function of the maker, or a tool that only reads, such as ReadOnlyEnum of this repository.
  2. Try it on a test system first, and look at load and logs.
  3. Write down the exact steps, and use them the same way each time.
  4. Put the date on the maintenance plan. `share` writes the row.
- **Where:** `references/formats.md`
- **Closed when:** Each system has written steps for its export, and two exports without a change show no difference

## KB-GAP-03

**Dynamic testing of interfaces.** Nothing checks it yet.

- **What is missing:** The check `IO` asks whether inputs and outputs still answer. No skill runs that test yet.
- **Why it is not in the skill:** That skill is planned, and has its own approvals.
- **Why it matters:** A setting can be right and protect, and still delay or stop a value that control needs.
- **What to add:** A tester with a test system.
- **How:**
  1. Give `requests-for-dynamic-testing.csv` to the tester.
  2. Test outside production first: normal, late, wrong and missing input, and the time of each answer.
  3. For production, get a written approval by a person for this test and time.
  4. Record it with `tracker.py check ID pass --observed ... --evidence FILE`.
  5. Take the open `IO` checks into `dynamic-testing` with `dyn.py collect --poam`, run them, and record the result with `tracker.py check`.
- **Where:** `scripts/controls.py`, `../../Workflow_and_Traceability/poam-and-traceability/SKILL.md`
- **Closed when:** The check `IO` of one change was done, with measured times

## KB-GAP-04

**Safety functions near a change.** Nothing checks it yet.

- **What is missing:** The check `SAFE` asks the functional safety person. The skill does not know which safety functions a setting can touch.
- **Why it is not in the skill:** That is in your safety documents, not in the settings.
- **Why it matters:** A longer cycle time or a blocked message can delay a trip.
- **What to add:** The list of safety functions for each system.
- **How:**
  1. Load the functions and their parts into `safety-systems-testing`, with the shared network, clock and supply in `needs`. `collect --requests requests-for-safety.csv --skill controls-and-benchmarks` brings the change there, and its cases measure the time.
  2. Take the safety functions and their allowed times from your safety requirements.
  3. For each system, note which of them share a network, controller, power supply or clock with it.
  4. Give this list with `requests-for-safety.csv` to the functional safety person.
  5. Attach the measured time as evidence.
- **Where:** `scripts/controls.py`
- **Closed when:** One change near a safety function has measured times

## KB-GAP-05

**Whole requirements and security levels.** Some of it is checked.

- **What is missing:** A requirement counts as shown when all controls linked to it work. Whether these are all that it needs, the skill cannot know. It does not say that a standard or a security level is met. Partial and procedural requirements wait for a person.
- **Why it is not in the skill:** A requirement also needs a process, people and other parts, and the text of the standard. No test can show these.
- **Why it matters:** A list of green settings can hide a requirement that nobody meets.
- **What to add:** The other parts of each requirement, from your own copy.
- **How:**
  1. Run `requirements`, and read each one in your own copy.
  2. List what else it needs beside the settings.
  3. Add these as items with their own `test`, or with `require` when only people can show them.
  4. Do the manual actions, and record them with `confirm` or `tracker.py manual`.
  5. Let somebody who knows the standard decide whether the parts together are enough.
  6. Run `iec-62443-testing` for the asset. It tests the whole requirement with each enhancement, and takes the settings from here as evidence.
- **Where:** `assets/items-template.csv`, `assets/requirements-template.csv`
- **Closed when:** One requirement has all of its parts, and its manual action was confirmed

## KB-GAP-06

**Outside review of the crosswalk and the classes.** Built, but never run in this setting.

- **What is missing:** The crosswalk between design rules, NIST SP 800-53 Rev. 5 and ISA/IEC 62443-2-1:2024, 3-3, 4-1 and 4-2, and the classes technical, partial and procedural, were written for this catalog. No outside expert has reviewed them. Controls that no 62443 requirement comes close to have no link, and ISA/IEC 62443-2-4 and 3-2 are not on it.
- **Why it is not in the skill:** It needs people who work with both.
- **Why it matters:** A wrong link leads to the wrong test. A wrong class calls something tested that only a person can show.
- **What to add:** A review by people who know the standards.
- **How:**
  1. Run `controls.py map` for the numbers that you use most.
  2. Compare with your own copies.
  3. Change `../weakness-prevention/assets/crosswalk.json`, add a check to the evals, and propose a pull request.
- **Where:** `../weakness-prevention/assets/crosswalk.json`
- **Closed when:** Two experts have reviewed the crosswalk, and their changes are merged

## KB-GAP-07

**What an export cannot show.** Some of it is checked.

- **What is missing:** A change and its reversal between two exports, values in memory only, and settings that the maker does not export are not seen.
- **Why it is not in the skill:** A file shows one moment.
- **Why it matters:** Somebody can open an access for an hour, and nobody sees it.
- **What to add:** Other traces of a change.
- **How:**
  1. Read systems with much access more often.
  2. Compare with the log of the system: does each configuration change there have a planned change here?
  3. Look at the running and the saved configuration, if the device has both.
  4. Record what you find with `change`, without an approval if there is none.
- **Where:** `references/method.md`
- **Closed when:** For one system, a month of its log was compared with the planned changes

## KB-GAP-08

**Practices for applications, AI and PLC logic.** Some of it is checked.

- **What is missing:** Lists such as OWASP, MITRE ATLAS, the PLC Security Top 20 or MISRA are not benchmarks of settings, so this skill does not test them. `plc-logic-engineering` does that for control logic, and `api-application-testing` for APIs and applications. AI models, AI agents and devices have `ai-model-testing`, `ai-agent-testing` and `iot-device-testing`.
- **Why it is not in the skill:** They ask what a program does, not how it is set.
- **Why it matters:** Good logic and application practices are not found by looking at settings.
- **What to add:** The never list of `plc-logic-engineering` and the checks of `api-application-testing`, beside your settings.
- **How:**
  1. List the elements of the unit in `plc-logic-engineering`, and search the logic for what must never happen.
  2. Load the settings that a practice needs here, such as key switch, open ports and program protection, as items with their own test.
- **Where:** `assets/items-template.csv`
- **Closed when:** One practice list is loaded, and each item has a test

## KB-GAP-09

**Real projects, computers and AI models.** Built, but never run in this setting.

- **What is missing:** It was run on Linux with invented systems, and with real CCI, NIST and Cisco STIG files. No real plant, no Windows or macOS, and no measured AI models.
- **Why it is not in the skill:** None of these were available.
- **Why it matters:** Exports differ more than any test can show, and a model may fall back to percentages.
- **What to add:** One real system, on your computers, with your model.
- **How:**
  1. Run `python3 test_kit/kit.py` on each computer.
  2. Take one test system through baseline, change and shared checks.
  3. Run the `model` step, and add the result to `variants/README.md`.
- **Where:** `test_kit/kit.py`, `variants/README.md`
- **Closed when:** The kit passed on each system, and one change went through all skills

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit controls-and-benchmarks`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close controls-and-benchmarks GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
