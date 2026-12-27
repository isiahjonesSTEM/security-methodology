# Gaps in attribution

What this shared tool cannot show.

**3 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [ATT-GAP-01](#att-gap-01) | Proof of who it was | Partly covered | Your account system | None |
| [ATT-GAP-02](#att-gap-02) | Steps outside the tools | Not covered | An agreement in the team | None |
| [ATT-GAP-03](#att-gap-03) | Reasons of people | Partly covered | A decision of the owner of the process | None |

## ATT-GAP-01

**Proof of who it was.** Some of it is checked.

- **What is missing:** Names, models, sessions and reasons are what somebody typed.
- **Why it is not in the skill:** That needs the accounts of your company.
- **Why it matters:** An AI with the name of a person, or one person with two names, is not noticed.
- **What to add:** Accounts for people, AIs and scripts, and a signature that the tool can check.
- **How:**
  1. Give each AI and script its own account.
  2. Take the name from the login instead of `--by`, in `parse()`.
  3. List the accounts in `quality-assurance` with `load roles`.
  4. Compare ten steps with your own system once a quarter.
- **Where:** `attribution.py`
- **Closed when:** A step with a name that does not match the login is refused

## ATT-GAP-02

**Steps outside the tools.** Nothing checks it yet.

- **What is missing:** What people or AIs do without a tool of this catalog is not seen: a call, a meeting, a hand on a switch.
- **Why it is not in the skill:** No tool sees it.
- **Why it matters:** The most important decision is often made in the corridor.
- **What to add:** A record of it, by the person who was there.
- **How:**
  1. Record it with the tool of that skill, with `--where`, `--why` and the evidence, such as minutes or a photo.
  2. Agree in the quality plan which decisions count only in writing.
  3. For acceptance, load `people` into `acceptance-testing`, and name tester and witness for each result, and the signer of each gate.
- **Where:** `attribution.py`
- **Closed when:** One decision of a meeting is in the record, with its six answers
- **What to add to planned skills:**
  - Operational test and evaluation (`operational-test:evaluation`): Who watched the plant, on which shift, and what they decided

## ATT-GAP-03

**Reasons of people.** Some of it is checked.

- **What is missing:** A person without `--why` is not refused. The report shows NOT GIVEN.
- **Why it is not in the skill:** A tool that stops people in an emergency is not used.
- **Why it matters:** Later nobody knows why.
- **What to add:** A rule for which decisions a reason is required.
- **How:**
  1. Look at the line *Not answered* of each report.
  2. Ask the person, and record the answer.
  3. To make it strict, refuse a missing reason in `parse()` for people, too.
- **Where:** `attribution.py`
- **Closed when:** The last report shows no decision without a reason

## Closing a gap

1. Add what is missing, with a test.
2. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close attribution GAP --by NAME --evidence FILE`.
3. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
