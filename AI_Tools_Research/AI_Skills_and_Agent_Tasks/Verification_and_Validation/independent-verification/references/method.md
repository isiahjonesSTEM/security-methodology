# Method

| Step | Why it is there | What happens without it |
|---|---|---|
| New session | A model that remembers the reasoning tends to repeat it | The same mistake is confirmed twice |
| One claim per row | Only one true or false statement can be settled | A requirement with three parts passes on one of them |
| Measurable criterion first | The result cannot bend the criterion | "Works as intended" fits every result |
| Control or earlier version | Shows that the check can fail | A broken test script passes everything |
| Another way than before | Finds what the first way could not see | The verification copies the blind spot |
| Hidden earlier result | Nobody is pulled toward the known answer | The verifier explains why the first result is right |
| Independence by claim | Effort goes where a mistake costs most | Either nothing is independent, or nothing gets finished |
| A second tester repeats a share | Shows whether the first results can be trusted | Nobody notices that the evidence is wrong |
| One role per claim | Every step is seen by somebody new | The planner approves its own blind spot |
| Reason and quote from an AI reviewer | Shows that the evidence was opened | "Looks good" on a thousand claims |
| Repeats are limited | AIs that cannot settle something stop trying | Claims go around in circles |
| A person gives the roles and signs | Somebody answers for the whole | "The system approved it" |
| A share nobody can foresee | The work is the same for every check | Only the checks known to be repeated are done well |
| No voting on a disagreement | Two results are a fact about the test, too | The convenient one wins |

## Independence

| Level | Who | Good for |
|---|---|---|
| `fresh-session` | The same model in a new session | Large numbers of ordinary fixes, findings and requirements |
| `other-model` | A model from another maker | Items a model judged by reading, items it disputed, and larger risks |
| `other-person` | A person who had no part in it | Critical items, production, safety |
| `other-organization` | Another department or company | Where a contract, a law or a safety standard asks for it |

A fresh session is the weakest level, because the same model has the same blind spots. Use it for reach, not for the items that matter most.

## Roles at scale

| Setup | Good for | The person does |
|---|---|---|
| AIs in every role | Hundreds of ordinary claims | Gives the roles, settles what is left, signs once |
| AIs, with a person as second tester | New subjects, or a new AI model | Also repeats the chosen checks |
| AIs prepare, people decide | Critical, production, contract or law | Also approves and accepts |
| Safety claims | Always | A functional safety person approves the plan and accepts the result |

Start with a person as second tester. Give that role to an AI when the results agreed for a while, and take it back when they do not. The report shows how often.

## Checking the work of people

- Take the claim from what they reported, word for word, and the evidence they gave.
- Look in another way: run what they read, read what they ran, count what they estimated.
- A missing record is a missing record. It does not show that the work was not done.
- Describe the work and what was seen, never the person. This is not a tool to rate anyone.
- Tell the people whose work is checked that it is, and give them the result.

## Methods

| Method | Use it when | Evidence |
|---|---|---|
| Test | It can be run and measured | Full output, version and environment |
| Analysis | Running it is impossible or unsafe | The calculation, its inputs and its assumptions |
| Inspection | It can be seen: a setting, a label, a line of code | A photo, a listing or the lines |
| Demonstration | It has to be watched, live or in a recording | Who saw what, when, and the recording if allowed |

## States

| State | Meaning |
|---|---|
| Not planned | No criterion yet |
| Not finished | A result, a repeat or an approval is missing, or a check was inconclusive |
| Disagreement | Two results differ |
| Needs review | Everything is there; the reviewer has to accept it |
| Verified | The claim is true, shown and accepted |
| Failed | The claim is false, shown and accepted |
| Rejected | The reviewer does not accept the verification itself |

## A chain across skills

1. A defect testing skill or a person finds and proves a defect, and the fix is approved.
2. `approved-fix-remediation` applies it and retests it with the same proof.
3. This skill, with new AIs, plans, approves, tests and reviews the version before and after in another way.
4. A person settles what is left and signs the run.
5. `poam-and-traceability` gets the result and asks for its final review.
6. Verified requirements go on to validation. Failed ones go back to step 1.
