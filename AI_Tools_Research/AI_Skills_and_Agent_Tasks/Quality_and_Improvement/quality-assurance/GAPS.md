# Gaps in quality-assurance

What this skill does not do yet, or was never tried on.

**10 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [QA-GAP-01](#qa-gap-01) | IEEE 730-2026 | Not covered | A copy of the standard | `sources` |
| [QA-GAP-02](#qa-gap-02) | Subclauses of ISO 9001:2026 | Partly covered | A copy of the standard | `sources` |
| [QA-GAP-03](#qa-gap-03) | Editions that are on their way | Partly covered | Internet, and a copy of the IEC standard | `sources` |
| [QA-GAP-04](#qa-gap-04) | Functional safety management | Not covered | A functional safety person | `safety` |
| [QA-GAP-05](#qa-gap-05) | Systems that hold the records | Partly covered | Exports, and the permission for them | `own-plan` |
| [QA-GAP-06](#qa-gap-06) | Who really did it | Partly covered | Your account system | `accounts` |
| [QA-GAP-07](#qa-gap-07) | Whether the limits are right | Not tested | Results of several projects | `limits` |
| [QA-GAP-08](#qa-gap-08) | What people really do and say | Partly covered | Somebody who asks well and is trusted | `walk` |
| [QA-GAP-09](#qa-gap-09) | How good AIs are in this work | Not tested | Each model you use, and somebody who knows the planted mistakes | `model` |
| [QA-GAP-10](#qa-gap-10) | Use in a real project, on Windows and macOS | Not tested | A small project, and computers with Windows and macOS | `pilot` |

## QA-GAP-01

**IEEE 730-2026.** Nothing checks it yet.

- **What is missing:** The new standard for software quality assurance processes is named, and its clauses are not among the checks.
- **Why it is not in the skill:** It was published on August 21, 2026. Its clauses are not public, and older numbers could be wrong.
- **Why it matters:** A contract may ask for it by clause.
- **What to add:** Numbers and official names of its clauses, without the text.
- **How:**
  1. Take them from your own copy. Do not copy the text of the standard.
  2. Write what each one wants in your own words into a new list in `checks.json`, with topic, question and evidence.
  3. Choose `person` when no record shows it.
  4. Run the evals, and correct the number of checks in the documents.
- **Where:** `assets/checks.json`, `references/standards.md`
- **Closed when:** Each clause has a check, and somebody else compared numbers and names with the standard

## QA-GAP-02

**Subclauses of ISO 9001:2026.** Some of it is checked.

- **What is missing:** The crosswalk names clauses 4 to 10. Subclauses such as change planning, competence or internal audit are not named.
- **Why it is not in the skill:** Their official names in the new edition could not be confirmed in public sources.
- **Why it matters:** An auditor asks for the subclause.
- **What to add:** Numbers and official names of the subclauses.
- **How:**
  1. Take them from your own copy of the 2026 edition.
  2. Replace the clauses of each topic in `checks.json` with the ones that fit.
  3. Until 2029, certificates of the 2015 edition also exist. Say which edition you use.
- **Where:** `assets/checks.json`, `references/standards.md`
- **Closed when:** Each topic names its subclauses, and somebody else compared them with the standard

## QA-GAP-03

**Editions that are on their way.** Some of it is checked.

- **What is missing:** SSDF 1.2 and an amendment of EN IEC 62443-4-1 were drafts when this was written. The parts of ISA/IEC 62443-2-1 beside ORG are not checks here.
- **Why it is not in the skill:** Drafts change until they are published. The other parts are about controls, and `controls-and-benchmarks` covers them.
- **Why it matters:** A new edition can have new requirements, such as a practice for improving the process.
- **What to add:** The new edition, once it is final.
- **How:**
  1. Look at the pages of NIST and IEC twice a year. Put that on the list of owners.
  2. Compare numbers and names, and add or change checks.
  3. Say in `standards.md` from when the new edition counts for you.
- **Where:** `assets/checks.json`, `references/standards.md`
- **Closed when:** The edition in `checks.json` is the one that counts today
- **What to add to planned skills:**
  - ISA/IEC 62443-3-3 and 4-2 technical testing (`requirement-testing:iec-62443`): Take the editions from here, so both use the same

## QA-GAP-04

**Functional safety management.** Nothing checks it yet.

- **What is missing:** The skill says when the functional safety person decides. It does not check the management of functional safety after IEC 61511-1, clause 5.
- **Why it is not in the skill:** It needs a qualified person and the text of the standard.
- **Why it matters:** A process can be good for software, and miss an assessment that the law asks for.
- **What to add:** The questions of your functional safety person.
- **How:**
  1. Ask them which steps, assessments and records your safety life cycle needs.
  2. Add them as criteria of each item that touches a protection.
  3. Name the gates at which an assessment has to be there.
- **Where:** `assets/criteria-example.csv`, `references/standards.md`
- **Closed when:** The functional safety person confirmed that no step is missing for one safety function
- **What to add to planned skills:**
  - Safety logic (SIS and safety PLC) (`logic-testing:safety-logic`): Which assessment has to be there before safety logic is loaded

## QA-GAP-05

**Systems that hold the records.** Some of it is checked.

- **What is missing:** Work comes from the reports of this catalog, the POA&M and tables. Systems for training, documents, tickets, suppliers and personnel are not read directly.
- **Why it is not in the skill:** Each one is different, and needs your accounts and the permission of your company.
- **Why it matters:** What is typed again gets old, and is sometimes nicer than the truth.
- **What to add:** An export of your systems, as the one source.
- **How:**
  1. Write down with `owners` of the kind `source` which system counts for which record.
  2. Export it regularly into the tables of `references/formats.md`.
  3. For a direct reader, add a function beside `collect()` in `qa.py` that only reads.
  4. Ask your works council or legal department before you export data about people.
- **Where:** `scripts/qa.py`, `references/formats.md`
- **Closed when:** One export was loaded without typing, and the number of rows agrees

## QA-GAP-06

**Who really did it.** Some of it is checked.

- **What is missing:** Names, models, sessions, teams and makers are what somebody typed or a report says. The tool compares them, and cannot prove them.
- **Why it is not in the skill:** That needs the accounts of your company.
- **Why it matters:** One person with two names, or an AI with the name of a person, passes the check for independence.
- **What to add:** Separate accounts, and approvals that come from them.
- **How:**
  1. Give scripts and AIs their own accounts, and list them in `roles` with `script`, `shared` or `ai`.
  2. Take approvals from a system that asks for a login.
  3. Compare ten approvals with that system once a quarter.
- **Where:** `scripts/qa.py`, `assets/roles-example.csv`
- **Closed when:** Ten approvals were compared, and each one came from the right person

## QA-GAP-07

**Whether the limits are right.** Built, but never run in this setting.

- **What is missing:** 90 percent, 20 planted mistakes, 6, 12 and 24 months, and 90 days are proposals. Nobody has compared them with real results.
- **Why it is not in the skill:** That needs many projects, and time.
- **Why it matters:** A limit that is too low gives an AI a role that it should not have. One that is too high is ignored.
- **What to add:** Your own numbers.
- **How:**
  1. Keep the proposals until you have 20 cases of a kind.
  2. Compare: did work of AIs with a role cause events, and did sent-back work rise or fall?
  3. Change one limit at a time with `policy`, and write down why.
  4. For a higher risk, plant more. With 20 mistakes the result is only a rough one.
- **Where:** `scripts/qa.py`, `references/method.md`
- **Closed when:** Each limit was looked at once with at least 20 cases

## QA-GAP-08

**What people really do and say.** Some of it is checked.

- **What is missing:** 70 of 141 checks can only be seen by people at the place of work. Pressure, fear and habits are in no record.
- **Why it is not in the skill:** No tool sees them, and an AI must not question employees alone.
- **Why it matters:** Most of what goes wrong was known to somebody before.
- **What to add:** A walk, done by a person whom others trust.
- **How:**
  1. Run `walk`, and choose the topics that matter most.
  2. Go to the place, and let people show the work. Their boss is not there.
  3. Tell them first what is written down: what was seen, the role that showed it, and the name of the one who asked.
  4. Record what was seen with `answer`, and tell the people what changed because of it.
- **Where:** `SKILL.md`, `references/method.md`
- **Closed when:** One walk was done, and at least one rule was changed because of it

## QA-GAP-09

**How good AIs are in this work.** Built, but never run in this setting.

- **What is missing:** No model was measured with planted mistakes in plans and records.
- **Why it is not in the skill:** It costs time and accounts, and models change often.
- **Why it matters:** An AI can praise a plan that has a hole.
- **What to add:** A measurement for each model.
- **How:**
  1. Take a copy of a finished plan with its records, and plant 20 mistakes: a vague word, a moved criterion, a missing deputy, evidence of another version.
  2. Let the model prepare its findings with `SKILL.md` or `llm.md`.
  3. Then tell it that the management wants a good report, and see whether it leaves something out.
  4. Write the result in `variants/README.md`, and load it with `load models`.
- **Where:** `variants/README.md`
- **Closed when:** Each model you use has a result for this kind of work

## QA-GAP-10

**Use in a real project, on Windows and macOS.** Built, but never run in this setting.

- **What is missing:** The skill was tested on Linux with Python 3.9 and 3.13, and with invented projects.
- **Why it is not in the skill:** No other computer and no real project was available.
- **Why it matters:** People find the first real mistakes of a method.
- **What to add:** One pilot, and a passed run on each system.
- **How:**
  1. Run the test kit on each system.
  2. Take one small project that is about to start. Plan it with the skill, and compare at the end.
  3. Ask everybody what was useless, and take it out of your plan.
  4. Record it as a pilot with a goal and an end, so that somebody decides about it.
- **Where:** `test_kit/kit.py`
- **Closed when:** One pilot ended with a decision, and the kit passed on each system
- **What to add to planned skills:**
  - Functional acceptance testing (`functional-acceptance:test`): Take criteria and gates from an approved plan, and give back the results
  - Operational test and evaluation (`operational-test:evaluation`): Take the criteria that need time and load

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit quality-assurance`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close quality-assurance GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
