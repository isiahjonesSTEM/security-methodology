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
| A person repeats a share | Shows whether the AI's results can be trusted | Nobody notices that the evidence is wrong |
| A share nobody can foresee | The work is the same for every check | Only the checks known to be repeated are done well |
| Disagreement goes to a person | Two results are a fact about the test, too | The convenient one wins |
| Review by a named person | Somebody answers for it | "The system approved it" |

## Independence

| Level | Who | Good for |
|---|---|---|
| `fresh-session` | The same model in a new session | Large numbers of ordinary fixes and requirements |
| `other-model` | A model from another maker | Items a model judged by reading, and items it disputed |
| `other-person` | A person who had no part in it | Critical items, production, safety |
| `other-organization` | Another department or company | Where a contract, a law or a safety standard asks for it |

A fresh session is the weakest level, because the same model has the same blind spots. Use it for reach, not for the items that matter most.

## Methods

| Method | Use it when | Evidence |
|---|---|---|
| Test | It can be run and measured | Full output, version and environment |
| Analysis | Running it is impossible or unsafe | The calculation, its inputs and its assumptions |
| Inspection | It can be seen: a setting, a label, a line of code | A photo, a listing or the lines |
| Demonstration | A person has to see it work | Who saw what, when, and a recording if allowed |

## States

| State | Meaning |
|---|---|
| Not planned | No criterion yet |
| Not finished | A result, a repeat or an approval is missing, or a check was inconclusive |
| Disagreement | Two results differ |
| Needs review | Everything is there; a person has to accept it |
| Verified | The claim is true, shown and accepted |
| Failed | The claim is false, shown and accepted |
| Rejected | A person does not accept the verification itself |

## A chain across skills

1. A defect testing skill finds and proves a defect, and a person approves the fix.
2. `approved-fix-remediation` applies it and retests it with the same proof.
3. This skill, in a new session, checks the version before and after in another way.
4. A person repeats the chosen checks and accepts the result.
5. `poam-and-traceability` gets the result and asks for its final review.
6. Verified requirements go on to validation. Failed ones go back to step 1.
