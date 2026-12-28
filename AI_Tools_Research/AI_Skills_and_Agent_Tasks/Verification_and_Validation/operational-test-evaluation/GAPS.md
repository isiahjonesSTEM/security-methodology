# Gaps in operational-test-evaluation

What this skill does not do yet, or was never tried on.

**13 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [OTE-GAP-01](#ote-gap-01) | Your mission and limits | Partly covered | Owner and operators | `own-plan` |
| [OTE-GAP-02](#ote-gap-02) | Sources that could not be read | Partly covered | A person with a browser | `sources` |
| [OTE-GAP-03](#ote-gap-03) | Test organizations with own manuals | Partly covered | Your authority or test organization | `sources` |
| [OTE-GAP-04](#ote-gap-04) | Real plants | Not tested | A small system, its shift, and two months | `pilot` |
| [OTE-GAP-05](#ote-gap-05) | Failure model | Partly covered | A reliability engineer | `reliability` |
| [OTE-GAP-06](#ote-gap-06) | Probability of failure of a protection | Partly covered | A functional safety person | `safety` |
| [OTE-GAP-07](#ote-gap-07) | Load, failure and attack events | Partly covered | Experienced testers, and a lab or window | `drill` |
| [OTE-GAP-08](#ote-gap-08) | Data from historians and maintenance systems | Partly covered | Exports of your systems | `data` |
| [OTE-GAP-09](#ote-gap-09) | People and workload | Partly covered | Users, and a human factors specialist | `people` |
| [OTE-GAP-10](#ote-gap-10) | Names are stated, not proven | Partly covered | Your signature system | `accounts` |
| [OTE-GAP-11](#ote-gap-11) | AI as observer, scorer and judge | Not tested | A filled project, and your models | `model` |
| [OTE-GAP-12](#ote-gap-12) | Review from outside | Not tested | Two people from outside | `second-look` |
| [OTE-GAP-13](#ote-gap-13) | Windows and macOS | Not tested | Ten minutes on your computer | `own-tests` |

## OTE-GAP-01

**Your mission and limits.** Some of it is checked.

- **What is missing:** The skill asks for mission, tasks, questions and limits. It cannot know them, and only one invented example is in here.
- **Why it is not in the skill:** Each site is different, and limits often live in the heads of a few people.
- **Why it matters:** With the wrong question, a perfect test answers nothing.
- **What to add:** Your tables, looked at by operators and the owner.
- **How:**
  1. Talk with operators of each shift, maintenance, and the people who depend on the site.
  2. Write `missions.csv`, `tasks.csv`, `issues.csv` and `measures.csv`.
  3. For each limit without a source, calculate it from the mission, or write `none`.
- **Where:** `assets/missions-example.csv`, `assets/measures-example.csv`, `references/formats.md`
- **Closed when:** The owner and one operator of each shift agreed with the questions

## OTE-GAP-02

**Sources that could not be read.** Some of it is checked.

- **What is missing:** The Cyber OT&E Guidebook, the T&E Enterprise Guidebook, the Space Test Enterprise Vision, the full text of FAA AMS 4.5, and DHS Directive 026-06 could not be opened. Others were read only in part. `references/sources.md` says which.
- **Why it is not in the skill:** Some sites refuse automatic readers, and one document is not public.
- **Why it matters:** A step of these documents may be missing here.
- **What to add:** A comparison by a person.
- **How:**
  1. Open the documents in a browser.
  2. Compare their steps with `ote.py library`.
  3. Add what is missing as a check, in own words, with ID and title.
- **Where:** `references/sources.md`, `assets/library.json`
- **Closed when:** Each of them was compared, or a person decided that it is not needed

## OTE-GAP-03

**Test organizations with own manuals.** Some of it is checked.

- **What is missing:** No public OT&E manual of the intelligence community was found, and the Army source was an old copy. Your company or agency may have an own manual.
- **Why it is not in the skill:** Many of them are internal.
- **Why it matters:** Your authority can ask for steps and words that are not in here.
- **What to add:** The rules of your organization.
- **How:**
  1. Ask your authority which test manual counts.
  2. Put its words beside those of this skill.
  3. Load its limits into `measures.csv`, with the ID as `source`.
- **Where:** `references/method.md`
- **Closed when:** The authority accepted plan and words

## OTE-GAP-04

**Real plants.** Built, but never run in this setting.

- **What is missing:** Everything was tried with invented plants only. No real operational test was run with this skill.
- **Why it is not in the skill:** It is new.
- **Why it matters:** Real shifts, logs and politics are harder than examples.
- **What to add:** One pilot.
- **How:**
  1. Take a small system that was accepted a short time ago.
  2. Run one watching event of a month and one drill.
  3. Compare the report with what the shift says.
- **Where:** `scripts/ote.py`
- **Closed when:** One plant used the report for its decision

## OTE-GAP-05

**Failure model.** Some of it is checked.

- **What is missing:** The intervals assume a constant failure rate, and starts that do not depend on each other. Early failures, wear, growth during the test, common causes and software that fails at one input are not calculated.
- **Why it is not in the skill:** These need more data, or a specialist.
- **Why it matters:** A good number can be wrong for exactly these systems.
- **What to add:** A specialist for reliability, and later more models.
- **How:**
  1. Plot failures over the hours. Do they come closer together, or farther apart?
  2. Give the raw data to a reliability engineer.
  3. Add a model as its own type of measure, with tests against known values.
- **Where:** `scripts/ote.py`, `references/method.md`
- **Closed when:** A specialist confirmed one calculation, or replaced it

## OTE-GAP-06

**Probability of failure of a protection.** Some of it is checked.

- **What is missing:** The skill does not calculate the probability of failure on demand, proof test intervals or the safety integrity level that was reached.
- **Why it is not in the skill:** That belongs to functional safety, with its own methods and responsibility.
- **Why it matters:** A few good trips show very little about a protection that is needed once in years.
- **What to add:** The calculation of the functional safety person.
- **How:**
  1. Give trips, tests, bypass times and defects to the functional safety person.
  2. Compare them with the assumptions of the safety calculation.
  3. Load the result as a measure with its `source`.
- **Where:** `references/method.md`
- **Closed when:** The functional safety person compared assumptions with real use

## OTE-GAP-07

**Load, failure and attack events.** Some of it is checked.

- **What is missing:** They are planned, placed, allowed and recorded here. How they are carried out safely is not in this skill.
- **Why it is not in the skill:** That belongs to skills for dynamic and intrusive testing, which do not exist yet.
- **Why it matters:** People without experience can damage a plant.
- **What to add:** The two skills, and until then experienced people.
- **How:**
  1. Take `cases-for-dynamic-testing.csv` and `cases-for-intrusive-testing.csv` from `share`.
  2. Give them to people who do this work, with place, permission and stop word.
  3. Record begin, end, data and the way back here.
  4. Load `cases-for-dynamic-testing.csv` into `dynamic-testing`. It carries out load and failures in the approved place, and gives data and end of each event back.
  5. Run the intrusive cases with `dynamic-testing`, under an order that lists the intrusive class: Attack events on a copy, bench or approved place
- **Where:** `references/places.md`
- **Closed when:** The skills exist, and one event of each kind was run with them

## OTE-GAP-08

**Data from historians and maintenance systems.** Some of it is checked.

- **What is missing:** Hours, times and failures come as tables. The tool does not read historians, alarm systems or maintenance systems, and does not see what nobody exported.
- **Why it is not in the skill:** Each system has its own export.
- **Why it matters:** Typed tables take time, and small stops are forgotten.
- **What to add:** Export lists for your systems.
- **How:**
  1. Export one month of alarms, times and work orders.
  2. Bring the columns into the form of `references/formats.md`.
  3. Compare the number of stops in each source. Which one is missing somewhere?
- **Where:** `references/formats.md`
- **Closed when:** One month was compared from three sources

## OTE-GAP-09

**People and workload.** Some of it is checked.

- **What is missing:** There are questions and a simple scale for workload. Validated methods, and fatigue over weeks, are not included.
- **Why it is not in the skill:** They need training, and often a specialist.
- **Why it matters:** People can hide an overload for weeks, and then fail.
- **What to add:** A person who knows human factors.
- **How:**
  1. Use the questions for users after each event.
  2. Ask a human factors specialist whether a validated method is needed.
  3. Load its results as `person` or `value` measures.
- **Where:** `references/method.md`
- **Closed when:** A specialist looked at the questions of one test

## OTE-GAP-10

**Names are stated, not proven.** Some of it is checked.

- **What is missing:** The tool records names and roles as they are given. It does not check a login, and gives no electronic signature.
- **Why it is not in the skill:** It is a file, and no identity system.
- **Why it matters:** Somebody could sign for another person.
- **What to add:** Signatures of your own system.
- **How:**
  1. Sign plan, readiness, conclusions and decision in your own system.
  2. Give the signed file as `--evidence`.
  3. Compare names with the login record now and then.
- **Where:** `references/formats.md`
- **Closed when:** Ten names were compared with the login record

## OTE-GAP-11

**AI as observer, scorer and judge.** Built, but never run in this setting.

- **What is missing:** Nobody measured how well an AI finds uncounted failures, weak claims or hidden deficiencies. It may prepare, and never score or conclude.
- **Why it is not in the skill:** This needs planted mistakes and several models.
- **Why it matters:** An AI can miss exactly the failure that matters, or believe a nice text.
- **What to add:** A measurement for each model.
- **How:**
  1. Plant 20 mistakes in a copy of a filled project.
  2. Let each model prepare its findings.
  3. Write the result into `variants/README.md`, and load it into `quality-assurance`.
- **Where:** `variants/README.md`
- **Closed when:** Two models were measured, with date and version

## OTE-GAP-12

**Review from outside.** Built, but never run in this setting.

- **What is missing:** Checks, places and conditions were written for this catalog. No test organization, operator or authority has reviewed them.
- **Why it is not in the skill:** It is new.
- **Why it matters:** Something that everybody in the field knows may be missing.
- **What to add:** A review.
- **How:**
  1. Give the library to somebody who has run operational tests.
  2. Give it to an operator, too.
  3. Compare it with what failed in the first year of your last three projects.
- **Where:** `assets/library.json`
- **Closed when:** Two people from outside reviewed it

## OTE-GAP-13

**Windows and macOS.** Built, but never run in this setting.

- **What is missing:** The tests ran on Linux, with Python 3.9 and 3.13.
- **Why it is not in the skill:** No other computers were there.
- **Why it matters:** Paths and characters can behave differently.
- **What to add:** A run on your computer.
- **How:**
  1. Run `test_kit/kit.py` there.
  2. Send what failed as an issue, without private data.
- **Where:** `test_kit/kit.py`
- **Closed when:** The own tests passed there

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit operational-test-evaluation`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close operational-test-evaluation GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
