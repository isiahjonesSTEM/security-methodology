# Gaps in skill-chaining

What this shared tool does not know.

**2 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [CHAIN-GAP-01](#chain-gap-01) | Person or script | Partly covered | Rights to change repository settings | None |
| [CHAIN-GAP-02](#chain-gap-02) | Other services | Not covered | An account on that service | None |

## CHAIN-GAP-01

**Person or script.** Some of it is checked.

- **What is missing:** The tool checks that a user account merged, not that a person used it.
- **Why it is not in the skill:** GitHub does not say so.
- **Why it matters:** A script with a person's token looks like a person.
- **What to add:** Branch protection, and a separate account for automation.
- **How:**
  1. Require a review by a named group on the main branch.
  2. Give automation its own account without the right to approve.
  3. To check it, read the review of the pull request in `chain.py`, and refuse a merge without one.
- **Where:** `chain.py`
- **Closed when:** A merge without a review by a person is stopped
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): Who may approve, and how accounts for automation are kept apart

## CHAIN-GAP-02

**Other services.** Nothing checks it yet.

- **What is missing:** Decisions are read from GitHub only.
- **Why it is not in the skill:** Every service has its own interface.
- **Why it matters:** On another service every handoff stays with a person.
- **What to add:** A reader for the service you use.
- **How:**
  1. Add a function beside the GitHub reader in `chain.py` that answers three questions: decided, by whom, and merged or not.
  2. Treat an unknown answer as waiting.
  3. Test it with a stand-in.
- **Where:** `chain.py`
- **Closed when:** A handoff runs only after a person merged on your service

## Closing a gap

1. Add what is missing, with a test.
2. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close skill-chaining GAP --by NAME --evidence FILE`.
3. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
