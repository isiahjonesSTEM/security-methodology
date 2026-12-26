# Gaps in corrective-action

What this skill does not do yet, or was never tried on.

**7 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [CA-GAP-01](#ca-gap-01) | Failure rates and integrity levels | Not covered | A qualified functional safety person and device data | `three` |
| [CA-GAP-02](#ca-gap-02) | Response and forensics during an incident | Not covered | An emergency plan and trained people | `duties` |
| [CA-GAP-03](#ca-gap-03) | Reporting duties | Not covered | Legal and safety people | `duties` |
| [CA-GAP-04](#ca-gap-04) | Systems that already hold cases | Partly covered | An export of your system | `own-cases` |
| [CA-GAP-05](#ca-gap-05) | Whether the test of a cause was good | Partly covered | People who know the system | `replay` |
| [CA-GAP-06](#ca-gap-06) | Problems that do not come at random | Partly covered | Counts from before and after | `count` |
| [CA-GAP-07](#ca-gap-07) | Use in real cases, on Windows and macOS, and with other AI models | Not tested | Closed cases and your AI models | `model` |

## CA-GAP-01

**Failure rates and integrity levels.** Nothing checks it yet.

- **What is missing:** The fault tree shows which combinations are enough. It has no failure rates, no common causes and no safety integrity level.
- **Why it is not in the skill:** These need data of your devices, and a qualified person.
- **Why it matters:** A plan can break every combination, and the remaining risk can still be too high.
- **What to add:** Your safety calculation beside the case.
- **How:**
  1. Give the combinations from `capa.py tree` to the functional safety person.
  2. Add devices and failure rates in your own safety tool, with common causes.
  3. Attach the result as evidence of the test of the cause or of the action.
  4. If the calculation says that the risk is too high, add an action of type `engineer` or stronger.
- **Where:** `references/method.md`, `scripts/capa.py`
- **Closed when:** One safety case has a calculation attached
- **What to add to planned skills:**
  - Safety logic (SIS and safety PLC) (`logic-testing:safety-logic`): Which safety function each combination passes, and the result of its proof test

## CA-GAP-02

**Response and forensics during an incident.** Nothing checks it yet.

- **What is missing:** The skill begins when it is contained. It does not stop an attack, save evidence for a court or restore a system.
- **Why it is not in the skill:** That is urgent work for trained people, under your emergency plan and the law.
- **Why it matters:** Evidence that is lost in the first hour can make the cause impossible to find.
- **What to add:** Your emergency plan, with a step that keeps facts for this skill.
- **How:**
  1. In the plan, name who copies logs, settings and memory before a restart, and where to.
  2. Note times, and the difference between clocks.
  3. Start the timeline from these copies, and leave the originals untouched.
  4. Open the case as soon as people and plant are safe.
- **Where:** `SKILL.md`, `assets/timeline-template.csv`
- **Closed when:** A drill ended with a usable timeline
- **What to add to planned skills:**
  - Operational test and evaluation (`operational-test:evaluation`): Drills that check whether enough facts are left to find a cause

## CA-GAP-03

**Reporting duties.** Nothing checks it yet.

- **What is missing:** The skill does not know which event you have to report to whom, and in which time.
- **Why it is not in the skill:** It depends on country, sector and contract, and it changes.
- **Why it matters:** Some times are only hours long.
- **What to add:** Your own list of duties.
- **How:**
  1. Write the list with your legal and safety people: event, receiver, time, who sends it.
  2. Add it as `duties.csv` in your private folder.
  3. Tell the AI in your request to show it on the first day of each case.
  4. Review it once a year. Put that on the maintenance plan of quality control.
- **Where:** `SKILL.md`
- **Closed when:** The list exists and was reviewed this year
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): Who keeps the list, and how a new duty gets onto it

## CA-GAP-04

**Systems that already hold cases.** Some of it is checked.

- **What is missing:** Cases come from lists, the POA&M and the reports of this catalog. Safety, quality, ticket and audit systems are not read directly.
- **Why it is not in the skill:** Each has its own fields and accounts.
- **Why it matters:** Two systems with different states hide what is still open.
- **What to add:** An export of your system.
- **How:**
  1. Map its fields to the columns of `cases-template.csv`.
  2. Give the kinds: which of your types is which kind here?
  3. Compare the number of open cases each month.
  4. For a direct reader, add a function beside `collect()` in `capa.py` that only reads.
- **Where:** `scripts/capa.py`, `references/formats.md`
- **Closed when:** The number of open cases agrees
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): Which system is the source for which kind of case

## CA-GAP-05

**Whether the test of a cause was good.** Some of it is checked.

- **What is missing:** The tool sees that a test and evidence exist, and has somebody else challenge full cases. It cannot tell a good experiment from a weak one.
- **Why it is not in the skill:** That needs knowledge of the subject.
- **Why it matters:** A wrong cause with evidence looks as convincing as a right one.
- **What to add:** Someone who knows the subject in the challenge.
- **How:**
  1. For important cases, let a person who knows the system challenge it, not only an AI.
  2. Ask for one place or time where the cause was there and nothing happened.
  3. Change one thing at a time in a test.
  4. Look at cases that came back: which test had misled you? Add that to `references/method.md`.
- **Where:** `SKILL.md`, `references/method.md`
- **Closed when:** A past case was replayed, and its true cause was found
- **What to add to planned skills:**
  - Dynamic input and output testing (`dynamic-testing:input-output`): An approved way to repeat a problem on a test system, with the result as evidence
  - Modbus TCP (`protocol-testing:modbus-tcp`): How to show on a test bench that a message caused an effect

## CA-GAP-06

**Problems that do not come at random.** Some of it is checked.

- **What is missing:** The waiting time assumes a steady, random rate. Seasons, load, wear and groups of events do not follow that.
- **Why it is not in the skill:** Better methods need more events than most sites have.
- **Why it matters:** A problem of the summer looks solved in winter.
- **What to add:** The same conditions in both times.
- **How:**
  1. Compare the same season, load and shifts before and after.
  2. Count warnings and near misses, too. They come more often, and tell you earlier.
  3. For wear, count running hours instead of days.
  4. If events come in groups, count the groups.
- **Where:** `references/method.md`, `scripts/capa.py`
- **Closed when:** One case was judged with your own numbers, and people on site agree
- **What to add to planned skills:**
  - Operational test and evaluation (`operational-test:evaluation`): Rates under different load and seasons, with their uncertainty

## CA-GAP-07

**Use in real cases, on Windows and macOS, and with other AI models.** Built, but never run in this setting.

- **What is missing:** The skill was tested on Linux with invented cases and scripted AI names.
- **Why it is not in the skill:** No real case, other computer or other model was available while it was built.
- **Why it matters:** Real cases have missing facts and different opinions, and models like quick answers.
- **What to add:** Past cases, and a measurement of each model.
- **How:**
  1. Run the `own-tests` step on each system.
  2. Replay three closed cases, one each from security, safety and quality.
  3. Give each model the `model` step.
  4. Write model, version, role, date and result in `variants/README.md`.
- **Where:** `variants/README.md`
- **Closed when:** Three past cases were replayed
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): The lowest result a model needs for each role, and when a role goes back to a person

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit corrective-action`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close corrective-action GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
