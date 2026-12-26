# How validation works with the other skills

Validation depends on more skills than any other, because everything ends in real use. `INTERDEPENDENCIES.md` in the main folder shows which of these skills exist. Until one does, a person takes its part.

## The stack

| Layer | Its skill gives | Validation shows | If it fails or changes |
|---|---|---|---|
| Programming languages | Proven defects and fixes | The program does its job with real data and load, also after a restart | Back to the skill of that language |
| Control logic | The same, for logic and safety logic | The logic does what operators and process need in every mode | Back to the logic skill; safety always means full |
| Protocols | How a protocol can go wrong | The right value, unit, time and quality arrive, and users see it when they do not | Back to the protocol skill, and up to everything that uses it |
| Conduits, wired and radio | What a cable or radio link lets in or loses | It works in the real place | Up to every protocol and device on it |
| Peripherals | Defects at the edge | What is shown or done is what really happens | Back to the peripheral skill |
| Inputs and outputs | Results of dynamic testing, with its approval and environment | What is sent arrives right, from end to end | Dynamic input and output testing |

## Test and quality skills

| Skill | Gives to validation | Gets back |
|---|---|---|
| Quality assurance | The process and the criteria | Events about use and people, and levels that were lowered |
| Verification | Results for requirements, fixes and work of people | Needs without a requirement, fixes and changes to verify first |
| Remediation | Approved fixes, and where they were applied | Fixes that do not work for the users |
| Quality control | The controlled change | Changes, rollbacks and emergency changes found in production |
| Corrective action | Cause, action and dates | Whether it worked, came back or made something worse |
| Functional acceptance | Results of FAT, SAT and UAT | Test sheets with locked criteria |
| Operational test and evaluation | Results over time and under load | What worked once, and has to last |
| ISA/IEC 62443 technical testing | Results at the security level | Interface changes and attacks |
| Intrusive test cases | Results from an isolated environment | Which ways in have to be shown closed |
| CWE, CPE and CCI references | Whether a weakness concerns you | What really runs, with versions |

## Workflow, orchestration and traceability

1. Findings, decisions, retests, closures and reopened items come from the POA&M and punch list with `collect --poam`. Collect again after every change there.
2. Findings that share a cause come from `connections.json` with `collect --connections`.
3. Handoffs of any skill come in with `collect --handoffs`, and go out with `next --handoffs`. The chain stays traceable.
4. `push` puts results on the POA&M. A failed fix opens again. A failed claim or unapproved difference becomes a new item.
5. From there the usual way applies: a person approves, a fix is made in a pull request, verification checks it, and it comes back here.
6. The report as CSV and JSON has, for each claim, its requirements, parts, events, checks, people, AIs and state.
