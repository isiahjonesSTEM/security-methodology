# Gaps in acceptance-testing

What this skill does not do yet, or was never tried on.

**11 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [ACC-GAP-01](#acc-gap-01) | Your requirements | Partly covered | The owners of your requirements | `own-plan` |
| [ACC-GAP-02](#acc-gap-02) | Internal rules that nobody wrote down | Partly covered | One hour with each shift | `users` |
| [ACC-GAP-03](#acc-gap-03) | Editions and local codes | Partly covered | Contract and authority | `sources` |
| [ACC-GAP-04](#acc-gap-04) | A real acceptance | Not tested | A small delivery | `pilot` |
| [ACC-GAP-05](#acc-gap-05) | Tests at the device | Not covered | Trained people and calibrated tools | `bench` |
| [ACC-GAP-06](#acc-gap-06) | Load, wrong input and attack | Partly covered | A bench, and test tools | `bench` |
| [ACC-GAP-07](#acc-gap-07) | Protections | Partly covered | A functional safety person | `safety` |
| [ACC-GAP-08](#acc-gap-08) | Life after the handover | Partly covered | Operation and maintenance | `own-plan` |
| [ACC-GAP-09](#acc-gap-09) | Names and signatures | Partly covered | A system with own logins | `accounts` |
| [ACC-GAP-10](#acc-gap-10) | Checks and conditions | Not tested | Three old punch lists | `second-look` |
| [ACC-GAP-11](#acc-gap-11) | How well an AI does this | Not tested | A copy of a project with planted mistakes | `model` |

## ACC-GAP-01

**Your requirements.** Some of it is checked.

- **What is missing:** The skill knows stages and names of 15 lifecycles. Only two requirement sets are ready to load. All others, and your internal rules, are not in here.
- **Why it is not in the skill:** Texts are licensed, private, or different in each contract.
- **Why it matters:** A set that nobody loads is not tested, however good the rest is.
- **What to add:** Your sets, with ID, name, criterion and stage.
- **How:**
  1. Ask legal, quality, safety, security, purchasing and the plant for the rules that they use.
  2. Write each set into `sets.csv`, and its requirements into `requirements.csv`. Take texts only as your license allows.
  3. Let the owner of each set look at the list and at `plan`.
- **Where:** `assets/sets-example.csv`, `assets/requirements-example.csv`, `references/formats.md`
- **Closed when:** Each owner confirmed that the set is complete

## ACC-GAP-02

**Internal rules that nobody wrote down.** Some of it is checked.

- **What is missing:** The tool asks for own rules and has questions for users. It cannot find a rule that only lives in the heads of people.
- **Why it is not in the skill:** That needs a talk at the place of work.
- **Why it matters:** Exactly these rules are missed after the start.
- **What to add:** Talks before the plan is approved.
- **How:**
  1. Take `questions-for-users.md` to each shift, one person at a time.
  2. Ask maintenance and safety what went wrong at the last project.
  3. Load the answers as a set of kind `internal` or `user`.
- **Where:** `references/method.md`
- **Closed when:** At least one answer became a requirement with a test

## ACC-GAP-03

**Editions and local codes.** Some of it is checked.

- **What is missing:** Editions of the main sources were looked up on December 27, 2026. Local codes for fire, electricity, pressure, buildings and environment are not named.
- **Why it is not in the skill:** They differ by country, state and city, and they change.
- **Why it matters:** A test after the wrong edition is done twice.
- **What to add:** The editions and codes for your site.
- **How:**
  1. Ask the authority, and look at the contract.
  2. Write `edition` and `contract_edition` for each set.
  3. Look again before each stage of a long project.
- **Where:** `references/lifecycles.md`, `references/standards.md`
- **Closed when:** Somebody else confirmed each edition

## ACC-GAP-04

**A real acceptance.** Built, but never run in this setting.

- **What is missing:** The skill was tried with invented plants of up to ten systems.
- **Why it is not in the skill:** None was available while it was built.
- **Why it matters:** Real projects have late parts, missing papers and three suppliers in one room.
- **What to add:** One small delivery of yours.
- **How:**
  1. Take one panel or skid, with FAT and SAT within a few weeks.
  2. Run it beside your usual procedure, and compare the punch lists.
  3. Write down which question was useless, and what was found only by one of the two.
- **Where:** `references/method.md`
- **Closed when:** The owner used the record for the signature

## ACC-GAP-05

**Tests at the device.** Nothing checks it yet.

- **What is missing:** The skill never touches equipment. It cannot measure, simulate a signal or watch a valve.
- **Why it is not in the skill:** A person has to be there who can stop it.
- **Why it matters:** A record is only as good as the person at the device.
- **What to add:** Tester, witness and measuring tools.
- **How:**
  1. Load people with roles, and train them with one sheet.
  2. Check that instruments are calibrated, with number and date.
  3. Let a second person see each hold point.
- **Where:** `references/formats.md`
- **Closed when:** One sheet was carried out as written, and a second person got the same

## ACC-GAP-06

**Load, wrong input and attack.** Some of it is checked.

- **What is missing:** CAP-02, COM-02 and SEC-08 say what to try. The skill does not make load, damaged messages or attacks.
- **Why it is not in the skill:** That needs tools for each protocol, and a bench.
- **Why it matters:** Many systems pass every normal test, and stop at the first odd message.
- **What to add:** Tests on a bench, with your tools.
- **How:**
  1. Take `cases-for-dynamic-testing.csv` from `share`.
  2. Run them on a copy or bench, never on a part that is shipped without a full retest.
  3. Record the results in FAT.
- **Where:** `assets/library.json`
- **Closed when:** Each case has a result from a bench
- **What to add to planned skills:**
  - Dynamic input and output testing (`dynamic-testing:input-output`): Load, wrong, missing and late input for CAP-02 and COM-02, with results in the form of the test sheet
  - Intrusive test case V&V (`intrusive-testing:v-and-v`): Attack cases for SEC-08, on a bench, with a list of what has to be tested again afterwards

## ACC-GAP-07

**Protections.** Some of it is checked.

- **What is missing:** Protections have stricter rules here. The skill does not assess functional safety, and does not calculate proof test intervals.
- **Why it is not in the skill:** It needs a qualified person.
- **Why it matters:** A trip that works once in SAT can still be wrong for its purpose.
- **What to add:** The review of your functional safety person.
- **How:**
  1. Let that person look at the cases of group SIF and at each `chain`.
  2. Compare the measured times with the safety requirements.
  3. Take the values into the proof test plan.
- **Where:** `assets/library.json`
- **Closed when:** The person confirmed cases, times and the return to normal
- **What to add to planned skills:**
  - Safety logic (SIS and safety PLC) (`logic-testing:safety-logic`): Cases for votes, bypasses, resets and first-out in a safety program, in the form of `cases.csv`

## ACC-GAP-08

**Life after the handover.** Some of it is checked.

- **What is missing:** `for-operation.csv` passes on baseline, limits, conditions and values. Nobody here looks whether they are followed.
- **Why it is not in the skill:** That is the next skill.
- **Why it matters:** Conditions are forgotten when the project team leaves.
- **What to add:** An owner in operation, and a date.
- **How:**
  1. Hand over the file in a meeting with operation and maintenance.
  2. Put each condition and its date into their system.
  3. Look after 30 and 90 days.
- **Where:** `references/method.md`
- **Closed when:** Each condition was closed or renewed on its date
- **What to add to planned skills:**
  - Operational test and evaluation (`operational-test:evaluation`): Take baseline, conditions and measured values, and see over weeks with all shifts, seasons and loads whether they stay

## ACC-GAP-09

**Names and signatures.** Some of it is checked.

- **What is missing:** Names and roles are stated. The record shows changes, and cannot prove who sat at the keyboard. It is no electronic signature in the sense of 21 CFR Part 11 or EU GMP Annex 11.
- **Why it is not in the skill:** Only a system with own logins can do that.
- **Why it matters:** An authority can refuse the record.
- **What to add:** Your signature system.
- **How:**
  1. Let people sign the exported report or sheet in your validated system.
  2. Take that file as evidence for the gate and for `accept`.
  3. Compare ten names with the login record.
- **Where:** `scripts/accept.py`
- **Closed when:** The authority or quality unit accepted the way of signing

## ACC-GAP-10

**Checks and conditions.** Built, but never run in this setting.

- **What is missing:** The 70 checks, the events and the 46 conditions were written for this catalog. No outside expert has reviewed them.
- **Why it is not in the skill:** It is new.
- **Why it matters:** A missing check is not noticed.
- **What to add:** A review by somebody who runs acceptances.
- **How:**
  1. Compare the checks with your last three punch lists.
  2. Say which finding no check would have caught.
  3. Add it to `assets/library.json`, add a test to the evals, and propose a pull request.
- **Where:** `assets/library.json`
- **Closed when:** Each old finding belongs to a check

## ACC-GAP-11

**How well an AI does this.** Built, but never run in this setting.

- **What is missing:** No model was measured with planted mistakes in this kind of work.
- **Why it is not in the skill:** Models change, and each user has another one.
- **Why it matters:** An AI that misses a left bypass sounds as sure as one that finds it.
- **What to add:** A measurement of your model.
- **How:**
  1. Plant 20 mistakes in a copy of a filled project: a missing own rule, a wrong edition, only the good way, a left bypass, a changed version.
  2. Let the model prepare the findings with its variant.
  3. Load the result into `quality-assurance` with `load models`, and ask `may`.
- **Where:** `variants/README.md`
- **Closed when:** The model found the agreed share, and missed nothing critical

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit acceptance-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close acceptance-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
