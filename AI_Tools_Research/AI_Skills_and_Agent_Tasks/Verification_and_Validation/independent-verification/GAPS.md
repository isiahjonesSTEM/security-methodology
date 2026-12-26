# Gaps in independent-verification

What this skill does not do yet, or was never tried on.

**9 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [VER-GAP-01](#ver-gap-01) | ISA/IEC 62443 requirement list | Not covered | Your licensed copy of the standard | `documents` |
| [VER-GAP-02](#ver-gap-02) | Proof of who verified | Partly covered | Your login system or signed commits | None |
| [VER-GAP-03](#ver-gap-03) | Requirements that are missing or wrong | Not covered | Your risk assessment and user needs | None |
| [VER-GAP-04](#ver-gap-04) | Functional safety | Partly covered | A safety plan and a qualified functional safety person | `safety` |
| [VER-GAP-05](#ver-gap-05) | Checks on real equipment and running interfaces | Partly covered | A test bench that controls nothing in use | `bench` |
| [VER-GAP-06](#ver-gap-06) | Weak checks and unmeasurable wording | Partly covered | Time, and knowledge of the subject | `documents` |
| [VER-GAP-07](#ver-gap-07) | Requirement tools and document formats | Partly covered | Your tool or document | `documents` |
| [VER-GAP-08](#ver-gap-08) | Use in a real project, and on Windows and macOS | Not tested | A pilot project, and a Windows or macOS computer | `pilot` |
| [VER-GAP-09](#ver-gap-09) | How good AIs are in each role | Not tested | Access to the model | `model` |

## VER-GAP-01

**ISA/IEC 62443 requirement list.** Nothing checks it yet.

- **What is missing:** The list of requirements for each security level, and technical tests for them. The skill reads your list.
- **Why it is not in the skill:** The standard is a licensed document, so its text is not included. The technical tests belong to a skill of their own.
- **Why it matters:** Without a complete list, a requirement nobody entered is never verified.
- **What to add:** Your list from your own copy, and later the technical test of each requirement.
- **How:**
  1. Enter ID, your own wording and security level in `requirements-template.csv`, one row for each requirement and enhancement at your target level.
  2. Have a second person compare the list with the standard, and count both.
  3. Plan each one here. Use the result of a technical test as evidence.
  4. Keep the list private if your license asks for it.
- **Where:** `assets/requirements-template.csv`, `references/plan-format.md`
- **Closed when:** Every requirement at your target level is a claim, and a second person confirmed the count
- **What to add to planned skills:**
  - ISA/IEC 62443-3-3 and 4-2 technical testing (`requirement-testing:iec-62443`): A repeatable technical test for each requirement and enhancement, with its result in a form this skill can take as evidence

## VER-GAP-02

**Proof of who verified.** Some of it is checked.

- **What is missing:** Names, models and sessions are what someone typed. The tool compares them, but cannot prove them.
- **Why it is not in the skill:** Checking identity needs your login system, and no AI service gives a proof of model and session that this tool could check.
- **Why it matters:** A verification by the same AI or person under another name is not independent, and an AI that leaves out `--agent` looks like a person.
- **What to add:** Separate accounts, and a signature that the tool can check.
- **How:**
  1. Give each AI role an account of its own, without write access to the code, and never the account of a person.
  2. Let each person sign from their own account, such as a signed commit or a review on a pull request.
  3. To check it, read that account in `independent()` and `signoff()` in `verify.py`, and refuse a result or a signature without it.
  4. Add a test that uses one AI or person with two names.
- **Where:** `scripts/verify.py`
- **Closed when:** A result without a checked account is refused
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): Who may verify what, how accounts are kept apart, and how often this is checked

## VER-GAP-03

**Requirements that are missing or wrong.** Nothing checks it yet.

- **What is missing:** Whether the list is complete, and whether each requirement is the right one.
- **Why it is not in the skill:** Completeness comes from the hazard analysis, the risk assessment and the people who use the system. It cannot be read from the list.
- **Why it matters:** A perfect verification of the wrong requirement still ends in a wrong product.
- **What to add:** A comparison with the risk assessment, and validation.
- **How:**
  1. List every risk, threat, hazard and user need with its ID.
  2. Name the requirement that covers each one. A row without a requirement is a missing one.
  3. Add the result to `collect()` in `verify.py` as claims of the form "R-12 is covered by a requirement".
  4. Hand verified requirements to validation.
- **Where:** `scripts/verify.py`, `references/method.md`
- **Closed when:** Every risk and user need points to at least one verified requirement
- **What to add to planned skills:**
  - Validation (`validation:intended-use`): The user needs and risks as its starting list, with the requirement that covers each one, and the way real users and conditions are brought in

## VER-GAP-04

**Functional safety.** Some of it is checked.

- **What is missing:** Safety claims need a fault case and a review by a named functional safety person. The skill does not calculate failure rates, check the integrity level or assess independence as a safety standard asks.
- **Why it is not in the skill:** That needs qualified people, the safety requirements and data about the hardware.
- **Why it matters:** A verified safety function with the wrong integrity level can still hurt people.
- **What to add:** Your safety plan's own steps as claims.
- **How:**
  1. Take the verification activities from your safety plan, and enter each one as a safety claim.
  2. Use `other-person` or `other-organization`, as the plan says.
  3. Attach the calculation as evidence of an `analysis` check, with its inputs.
  4. Let the functional safety person approve the plan and accept each result.
- **Where:** `references/plan-format.md`, `scripts/verify.py`
- **Closed when:** Every verification activity of the safety plan is a claim with an accepted result
- **What to add to planned skills:**
  - Safety logic (SIS and safety PLC) (`logic-testing:safety-logic`): Tests of each safety function whose output this skill can take as evidence: trip point, voting, response time, bypass and restart
  - Functional acceptance testing (`functional-acceptance:test`): The proof on the real equipment that each safety function reaches its safe state in time

## VER-GAP-05

**Checks on real equipment and running interfaces.** Some of it is checked.

- **What is missing:** Commands run on this computer. A check on a device, a network or a whole interface is done by a person and recorded by hand.
- **Why it is not in the skill:** A skill has no access to your equipment and must not get any by itself.
- **Why it matters:** Many requirements for control systems can only be shown on the equipment.
- **What to add:** Results of your test bench as evidence, with their origin.
- **How:**
  1. Write the steps for the person at the test bench as an `inspection` or `demonstration` check.
  2. Attach the export of the test equipment, with item, version, date and who did it.
  3. To automate it, write a command that only reads such an export and compares it with the criterion.
- **Where:** `references/plan-format.md`, `assets/plan-example.json`
- **Closed when:** One requirement was verified with an export of your test equipment
- **What to add to planned skills:**
  - Dynamic input and output testing (`dynamic-testing:input-output`): Results per interface in the evidence form of this skill, with the approval and environment of each run
  - Operational test and evaluation (`operational-test:evaluation`): Results under real load and over time, for requirements about capacity, speed and availability

## VER-GAP-06

**Weak checks and unmeasurable wording.** Some of it is checked.

- **What is missing:** A check that cannot fail is found. One that is only weak, such as a limit that is never reached, is not. Vague words are found from a fixed English list.
- **Why it is not in the skill:** Whether a check is strong depends on the subject. Other languages need their own words.
- **Why it matters:** A weak check gives a clean report.
- **What to add:** Mutations of the product, and the words of your documents.
- **How:**
  1. For an important claim, make a small wrong change in a copy, such as 32 to 33, and give that version as `fails_on`.
  2. Add your words, or another language, to `VAGUE` in `verify.py`, with a test.
  3. Let the reviewer ask for each check: which mistake would it not see?
- **Where:** `scripts/verify.py`, `references/method.md`
- **Closed when:** Critical claims have a check that catches a deliberate small mistake
- **What to add to planned skills:**
  - Quality control (`quality-control:change`): A review of the verification plans themselves, with a sample of deliberate mistakes

## VER-GAP-07

**Requirement tools and document formats.** Some of it is checked.

- **What is missing:** CSV, JSON and simple text are read. Word, PDF, Excel, ReqIF, DOORS, Polarion, Jama and Jira are not read directly.
- **Why it is not in the skill:** Each has its own format or needs an account.
- **Why it matters:** Copying by hand loses requirements and changes.
- **What to add:** An export, or a reader for your tool.
- **How:**
  1. Export to CSV with ID and text. Most tools and spreadsheets can.
  2. For Word or PDF, let your AI make the CSV, and have a person compare the count and ten random rows.
  3. For a direct reader, add a function beside `read_requirements()` in `verify.py` that returns the same fields.
- **Where:** `scripts/verify.py`, `references/plan-format.md`
- **Closed when:** Your real document gives the same number of requirements as a count by hand

## VER-GAP-08

**Use in a real project, and on Windows and macOS.** Built, but never run in this setting.

- **What is missing:** The skill was tested on Linux with invented projects.
- **Why it is not in the skill:** No real project or other computer was available while it was built.
- **Why it matters:** Habits, sizes and exceptions of a real project show what a small test does not.
- **What to add:** One pilot, and a passed run on each system.
- **How:**
  1. Run the `own-tests` step on each system.
  2. Run a pilot with about ten claims of different kinds, among them work of people, with AIs in some roles and people in others.
  3. Write down every step that was skipped or worked around, and why.
  4. Change the skill or the process for each of them. Paths and shell commands in plans differ on Windows.
- **Where:** `scripts/verify.py`, `SKILL.md`
- **Closed when:** The pilot ended with a report that its people accepted

## VER-GAP-09

**How good AIs are in each role.** Built, but never run in this setting.

- **What is missing:** Whether other models keep the rules, how well they plan, approve and review, and how often AIs of one model make the same mistake together.
- **Why it is not in the skill:** It needs accounts and models of others, labeled cases for each role, and time. Results change with each version.
- **Why it matters:** AIs in every role can agree with each other and still be wrong. Then a large number looks verified.
- **What to add:** A measurement for each model and role, with work whose mistakes you know.
- **How:**
  1. Run the `model` step with every model you use, and again after each new version.
  2. Put known mistakes in: a plan with a weak check, evidence of the wrong version, a human review with a wrong result. Count how many each role finds.
  3. Use two models from different makers for tester and second tester, and compare how often they differ.
  4. Set the share for people from these numbers. Write model, version, role, date and result in `variants/README.md`.
- **Where:** `variants/README.md`, `variants/llm.md`, `variants/lmm.md`
- **Closed when:** Each model you use has a measured result for each role it holds
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): The lowest result a model needs for each role, when it is measured again, and when a role goes back to a person
  - Quality control (`quality-control:change`): Known mistakes planted in running work, to measure approvers and reviewers

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit independent-verification`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close independent-verification GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
