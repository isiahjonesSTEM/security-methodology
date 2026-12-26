# Gaps in exposure-guard

What this shared tool does not look at.

**3 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [EXP-GAP-01](#exp-gap-01) | Outside GitHub | Not covered | A list of your services and accounts | None |
| [EXP-GAP-02](#exp-gap-02) | Settings in force | Not covered | A read-only cloud account | None |
| [EXP-GAP-03](#exp-gap-03) | Credentials without a known format | Partly covered | The formats you use | None |

## EXP-GAP-01

**Outside GitHub.** Nothing checks it yet.

- **What is missing:** Other git services, the open web, package indexes, container registries, cloud accounts and paste sites are not searched.
- **Why it is not in the skill:** Each needs its own account or service, and searching them can itself tell others what you look for.
- **Why it matters:** What was exposed is often in a place nobody thinks of.
- **What to add:** A search by a person, and a reader for the services you use.
- **How:**
  1. List every service your team can publish to.
  2. Search each one for your company and product names, file names and known test strings. Never search for a real password.
  3. To add a service, write a command beside `account` in `exposure.py` that reads only your own accounts and reports file names.
  4. Add a test with a stand-in for it.
- **Where:** `exposure.py`
- **Closed when:** Every service on the list has a check or a dated manual search
- **What to add to planned skills:**
  - ISA/IEC 62443-3-3 and 4-2 technical testing (`requirement-testing:iec-62443`): The information that must stay confidential, for each zone and conduit

## EXP-GAP-02

**Settings in force.** Nothing checks it yet.

- **What is missing:** Configuration files are read. The real settings of a cloud account are not.
- **Why it is not in the skill:** That needs a login to the account.
- **Why it matters:** A person can open something by hand that the files do not show.
- **What to add:** The export of your cloud provider's own check.
- **How:**
  1. Run your provider's security check with a read-only account.
  2. Save the result as a file, and import the open points into the POA&M.
- **Where:** `exposure.py`
- **Closed when:** The provider's result is on the POA&M

## EXP-GAP-03

**Credentials without a known format.** Some of it is checked.

- **What is missing:** Known formats, private keys and credential files are found. A plain word used as a password is not.
- **Why it is not in the skill:** A plain word looks like any other text.
- **Why it matters:** Such passwords are common in old equipment.
- **What to add:** The formats your company and vendors use.
- **How:**
  1. Collect the pattern of internal tokens and vendor default accounts, without the real values.
  2. Add them to the patterns in `exposure.py`, with an invented example in the tests.
- **Where:** `exposure.py`
- **Closed when:** An invented example of each format is found

## Closing a gap

1. Add what is missing, with a test.
2. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close exposure-guard GAP --by NAME --evidence FILE`.
3. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
