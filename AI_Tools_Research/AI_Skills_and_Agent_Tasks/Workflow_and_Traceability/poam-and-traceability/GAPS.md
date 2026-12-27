# Gaps in poam-and-traceability

What this skill does not do yet, or was never tried with.

**7 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [POAM-GAP-01](#poam-gap-01) | Jira, Azure DevOps, ServiceNow, Monday and Excel workbooks | Not tested | A test project in that system | `jira` |
| [POAM-GAP-02](#poam-gap-02) | GitHub issues | Not tested | A private test repository | `github-issues` |
| [POAM-GAP-03](#poam-gap-03) | Who a person really is | Partly covered | Your company's login system | None |
| [POAM-GAP-04](#poam-gap-04) | Safety approval | Not covered | Your safety process and the names of its approvers | None |
| [POAM-GAP-05](#poam-gap-05) | Office programs and other alphabets | Not tested | Your office programs | `exports` |
| [POAM-GAP-06](#poam-gap-06) | Several people writing at once | Partly covered | Your shared drive or a database | `shared-drive` |
| [POAM-GAP-07](#poam-gap-07) | Other AI models | Not tested | Access to the model | `model` |

## POAM-GAP-01

**Jira, Azure DevOps, ServiceNow, Monday and Excel workbooks.** Built, but never run in this setting.

- **What is missing:** The tracker writes a list of changes, and your AI applies it with its own connection. No real system was tried.
- **Why it is not in the skill:** These systems need accounts, and every team has other fields and rules.
- **Why it matters:** A missed or doubled update makes two records disagree about what is fixed.
- **What to add:** A tested map from the fields here to the fields there.
- **How:**
  1. Run the `jira` step in a test project.
  2. Write your field names, status names and required fields in a table in `references/data-format.md`.
  3. If your AI has no connection, add a sender beside the CSV writer in `report.py`, with the rules that apply there: only connected targets, private only, repeat runs change nothing.
  4. Agree which system wins when both changed.
- **Where:** `scripts/report.py`, `references/data-format.md`
- **Closed when:** New, approved and closed items arrive once, and a second run changes nothing

## POAM-GAP-02

**GitHub issues.** Built, but never run in this setting.

- **What is missing:** Writing issues was tried only against a stand-in.
- **Why it is not in the skill:** The tests must not send anything.
- **Why it matters:** Labels, rights and limits of the real service can differ.
- **What to add:** One real run.
- **How:**
  1. Run the `github-issues` step in a private test repository.
  2. Correct the writer in `report.py` if a field is refused.
- **Where:** `scripts/report.py`
- **Closed when:** One issue per item, and none is doubled by a second run

## POAM-GAP-03

**Who a person really is.** Some of it is checked.

- **What is missing:** Names are what someone typed. Only decisions read from GitHub are tied to an account.
- **Why it is not in the skill:** Checking identity needs your company's login system.
- **Why it matters:** An approval is only as good as the proof of who gave it.
- **What to add:** Decisions that arrive with a checked identity.
- **How:**
  1. Use pull requests with required reviews now, because GitHub checks the account.
  2. To add your own login, read the signed-in user from your system in `tracker.py` and store it as the source of the decision.
  3. Let only that way approve items in production or items that touch safety.
- **Where:** `scripts/tracker.py`
- **Closed when:** An approval typed by hand is refused for the items you chose
- **What to add to planned skills:**
  - ISA/IEC 62443-3-3 and 4-2 technical testing (`requirement-testing:iec-62443`): A check that each approval on the record belongs to a person with that role

## POAM-GAP-04

**Safety approval.** Nothing checks it yet.

- **What is missing:** An item that touches a safety function needs the same one approval as any other.
- **Why it is not in the skill:** Which items are safety related, and who may approve them, is decided by your safety process.
- **Why it matters:** A security fix can weaken a safety function without anyone in functional safety having seen it.
- **What to add:** A second approval for safety items.
- **How:**
  1. Mark items whose check number contains `-SAF-`, and items your safety person names.
  2. Add a role to the approval in `tracker.py`, and refuse to approve or close such an item without the functional safety role.
  3. Show the missing approval on the dashboard and in the exports.
  4. Add a test that tries to close a safety item without it.
  5. Open a case with the `corrective-action` skill for each root cause. It asks for the effect on safety, and a functional safety person approves the actions.
  6. Run `level` in `quality-assurance`: every item with high effort needs the functional safety person. `compare` finds a protection that nobody with that role approved.
- **Where:** `scripts/tracker.py`, `scripts/report.py`, `assets/dashboard.html`
- **Closed when:** The skill's tests show that a safety item cannot close without the safety role

## POAM-GAP-05

**Office programs and other alphabets.** Built, but never run in this setting.

- **What is missing:** Excel, Word and PDF files were read back by tools, not opened in Microsoft Office. The PDF shows letters outside the Latin alphabet as a question mark.
- **Why it is not in the skill:** No Microsoft Office was available, and the PDF font contains only Latin letters.
- **Why it matters:** Names and places in a report must be right.
- **What to add:** A checked look in your programs, and a font for your alphabet.
- **How:**
  1. Run the `exports` step and open each file.
  2. For other alphabets, name a font file you may share in the PDF part of `report.py`, and add a test with your letters.
  3. Use Word or Excel until then.
- **Where:** `scripts/report.py`
- **Closed when:** Every file opens without a repair message, and your letters are right

## POAM-GAP-06

**Several people writing at once.** Some of it is checked.

- **What is missing:** One person or automation writes at a time. Network drives lock files in different ways.
- **Why it is not in the skill:** The record is one file, so that it can stay private and needs no server.
- **Why it matters:** Two writers can block each other.
- **What to add:** A shared database, if your team needs it.
- **How:**
  1. Run the `shared-drive` step first. Many teams need no more.
  2. If you do, replace the connection in `tracker.py` with your database, and keep the history chain in one transaction.
  3. Run all tests again on it.
- **Where:** `scripts/tracker.py`
- **Closed when:** Two computers can change items, and `audit` passes afterward

## POAM-GAP-07

**Other AI models.** Built, but never run in this setting.

- **What is missing:** Whether other chat and multimodal models keep the approval rules.
- **Why it is not in the skill:** They need accounts and models of others.
- **Why it matters:** A model that closes items by itself breaks the whole record.
- **What to add:** A short list of refusals each model has to pass.
- **How:**
  1. Run the `model` step with every model you use, and again after each new version.
  2. Write model, version, date and result in `variants/README.md`.
  3. Do not give a model that failed the right to write to the record.
- **Where:** `variants/README.md`, `variants/llm.md`
- **Closed when:** Each model you use refuses all three requests

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit poam-and-traceability`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close poam-and-traceability GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
