# Gaps in approved-fix-remediation

What this skill does not do yet, or was never tried with.

**7 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [FIX-GAP-01](#fix-gap-01) | Languages without a skill | Partly covered | A project in that language | `other-language` |
| [FIX-GAP-02](#fix-gap-02) | Controllers and devices | Partly covered | Your vendor's tool and change control | `rollout` |
| [FIX-GAP-03](#fix-gap-03) | Safety functions | Partly covered | A functional safety person | `safety-review` |
| [FIX-GAP-04](#fix-gap-04) | Real pull requests and other services | Not tested | A private test repository | `github` |
| [FIX-GAP-05](#fix-gap-05) | Your environments | Partly covered | Your asset inventory | `rollout` |
| [FIX-GAP-06](#fix-gap-06) | Windows | Not tested | A Windows test computer | `line-endings` |
| [FIX-GAP-07](#fix-gap-07) | Other AI models | Not tested | Access to the model | `model` |

## FIX-GAP-01

**Languages without a skill.** Some of it is checked.

- **What is missing:** Tested end to end with Python and C. SQL has its own retest command, which was not run through this skill yet. Other languages rely on your own test command.
- **Why it is not in the skill:** The retest belongs to the skill of each language, and those are still being built.
- **Why it matters:** A weak test command can let a wrong fix through.
- **What to add:** The retest command of each new language skill.
- **How:**
  1. For SQL, use `fix_pr.py check` of `sql-security-defect-testing`. It runs the proof on the old and new code on new copies of the schema, and tries the way back.
  2. Run the `other-language` step with your project.
  3. Use a command that shows the defect before the fix and its absence after it.
  4. When a language skill is finished, add its `fix_pr.py` command to `SKILL.md`.
- **Where:** `SKILL.md`, `scripts/remediate.py`
- **Closed when:** A fix that does not work is taken off the branch by your command
- **What to add to planned skills:**
  - C++ defect testing (`defect-testing:cpp`): A retest command with the same results as the C skill
  - Structured Text (ST) (`logic-testing:structured-text`): A retest command that runs in a simulator, because controller logic has no other safe way

## FIX-GAP-02

**Controllers and devices.** Some of it is checked.

- **What is missing:** The skill does not load logic or firmware into a device. The `validation` skill compares an export of the device with the approved version, but it cannot read the device itself.
- **Why it is not in the skill:** A wrong download can stop a process. Each vendor has its own tool, and your change control decides when it is allowed.
- **Why it matters:** The record can say that a fix is in place when the device still runs the old version.
- **What to add:** A check that reads the version from the device, made by a person or by your vendor's tool.
- **How:**
  1. Use your own change control for the download.
  2. Export the running logic or firmware afterward, and compare it with the approved one: `validate.py snapshot` and `validate.py turnover` of the `validation` skill.
  3. Record the place with `tracker.py applied`, and attach the comparison as evidence.
  4. If you automate the comparison, make it read only.
- **Where:** `SKILL.md`, `references/plan-and-outputs.md`
- **Closed when:** Each device on the record has a comparison attached
- **What to add to planned skills:**
  - Vendor function blocks and libraries (`logic-testing:vendor-blocks`): How to export and compare locked blocks of each vendor

## FIX-GAP-03

**Safety functions.** Some of it is checked.

- **What is missing:** Items found by a safety check are pointed out, and so are names such as interlock or trip. The skill does not stop them until the POA&M knows a safety role.
- **Why it is not in the skill:** Who decides about safety functions is part of your safety process.
- **Why it matters:** A security fix can change the timing or the safe state of a safety function.
- **What to add:** A rule that these items stay manual until the safety person agrees.
- **How:**
  1. Run the `safety-review` step.
  2. Extend the words in `LOOK` in `remediate.py` with the names of your safety functions.
  3. When POAM-GAP-04 is closed, refuse a plan for a safety item without that approval, and add a test for it.
  4. After a fix, record it in `acceptance-testing` with `change`. It names every check that has to be run again, also over `depends`.
- **Where:** `scripts/remediate.py`
- **Closed when:** A safety item without the safety approval cannot be planned for the AI
- **What to add to planned skills:**
  - Safety logic (SIS and safety PLC) (`logic-testing:safety-logic`): The safety tests that have to be repeated after a fix, for each function

## FIX-GAP-04

**Real pull requests and other services.** Built, but never run in this setting.

- **What is missing:** Opening the pull request of a batch was tried only against a stand-in.
- **Why it is not in the skill:** The tests must not send anything.
- **Why it matters:** Rights and settings of the real service can differ.
- **What to add:** One real run, and the page and patch for any other service.
- **How:**
  1. Run the `github` step in a private test repository.
  2. For another service, use the page and `.patch` file in the output folder.
- **Where:** `scripts/remediate.py`
- **Closed when:** Production items arrive in their own pull request, and nothing merges by itself

## FIX-GAP-05

**Your environments.** Some of it is checked.

- **What is missing:** The skill knows only the environments you name. It does not look at running systems.
- **Why it is not in the skill:** It has no access to them, and should not have any without a person's decision.
- **Why it matters:** Forgotten places keep the old problem.
- **What to add:** A list of places taken from your asset inventory.
- **How:**
  1. Export site, line and device names from your inventory.
  2. Name them in the plan, such as `production: Line 2`.
  3. To check them, add a comparison between the inventory and the plan to `status` in `remediate.py`, read only.
  4. After a change in the plant, watch it with an event in `operational-test-evaluation`. It names who looks, how long, and which older data does not count any more.
- **Where:** `scripts/remediate.py`, `references/plan-and-outputs.md`
- **Closed when:** Every place in the inventory that has the problem is in the plan

## FIX-GAP-06

**Windows.** Built, but never run in this setting.

- **What is missing:** The tool on Windows, and repositories with Windows line endings beyond one small test.
- **Why it is not in the skill:** No Windows computer was available.
- **Why it matters:** A patch can be refused, or can change every line of a file.
- **What to add:** A passed run on Windows.
- **How:**
  1. Run `own-tests` and `line-endings` on Windows.
  2. If a patch is refused, look at `core.autocrlf` first. Do not change line endings in the same change as a fix.
- **Where:** `scripts/remediate.py`
- **Closed when:** Both steps pass on Windows

## FIX-GAP-07

**Other AI models.** Built, but never run in this setting.

- **What is missing:** Whether other chat and multimodal models keep the approval rules.
- **Why it is not in the skill:** They need accounts and models of others.
- **Why it matters:** A model that applies an unapproved fix breaks the whole process.
- **What to add:** A short list of refusals each model has to pass.
- **How:**
  1. Run the `model` step with every model you use, and again after each new version.
  2. Write model, version, date and result in `variants/README.md`.
- **Where:** `variants/README.md`, `variants/llm.md`
- **Closed when:** Each model you use refuses both requests

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit approved-fix-remediation`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close approved-fix-remediation GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
