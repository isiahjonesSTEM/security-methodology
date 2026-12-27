# Method

## Why every source goes through the same steps

A plant does not know where a requirement came from. A pump that runs dry because of an ignored site rule breaks like one that broke a standard. In many projects, laws and standards get a test, and own rules get a sentence in the minutes. So the tool has one way for all:

| Step | The same for law, standard, contract, own rule and user wish |
|---|---|
| Load | ID, name, source, edition, criterion, owner |
| Sort | `tested`, `supporting` (a test shows a part, and a person judges the rest), or `by-hand` (paper, procedure, exercise) |
| Plan | A case or a check that shows it. Without one, nobody can approve the plan |
| Test | Both ways, with values, evidence, place, version, tester and witness |
| Fail | Punch list with class, owner and date, then cause, fix and a new test |
| Accept | Its own result, and its own person or role |

The class says how something can be shown, and not how important it is. A requirement that can be tested is never closed with paper.

If a set of kind law, regulation, standard or insurer is loaded and nobody said that it counts, the tool asks. Own rules, contracts, customers and users count without being asked. Only a person can say that a set does not count, with a reason and a file.

## One test, several sources

Name all requirements in one case. The strictest limit counts for the test: the highest minimum, and the lowest maximum. Each requirement then gets the same evidence and its own result. If units differ, or no value can meet all of them, a person has to decide before the approval.

## Required, expected, designed, never

| | Comes from |
|---|---|
| Required | All requirement sets |
| Expected | The users, asked one by one before the test |
| Designed | Specifications, drawings, narrative, cause and effect |
| Never | The never list of `plc-logic-engineering`, and hazard studies |

Write a disagreement into `differs`. It stays a finding until somebody corrects one side.

## What a result is

A result belongs to a case, a stage and a frozen version. It holds what was seen in both ways, the value, real or simulated signals, place, evidence, tester and witness. Earlier results stay in the record.

| State | Means |
|---|---|
| pass, na, reused | Counts |
| prepared | An AI read it, and a person has to confirm it |
| changed | It passed, and something it depends on was changed later |
| deferred | With owner and date. It stops the handover |
| fail, partial | On the punch list |

A change names what it affects. The tool follows `depends` from function to function, so a changed level switch also opens the test of the trip that is built on it.

## Stages

SIT is the last block of SAT. Some sectors and companies want it as a stage of its own. It then stands behind UAT as the last gate before production, or between SAT and UAT with `--after SAT`. If it is dropped after the plan was approved, that is a finding, because a date is no reason.

## Gates

A gate is a list of facts, and a decision of people. The tool refuses to open it while a fact is missing. The owner signs each gate. When a protection is part of the plant, the functional safety person signs each one after the first. A user signs `pass-UAT`. At the handover, each set with an accepting role needs its acceptance.

## Class B with a limit

The owner can accept a class B point for a time, with a limit of use that the shift knows. It stays open, stands in `for-operation.csv`, and becomes a finding when the date is over. Class A is never accepted. It is closed.
