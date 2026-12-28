# Verification and Validation

Skills that check the work of other skills, other AIs and people. AIs can hold every role, with a person in the loop.

| Skill | Asks |
|---|---|
| [`independent-verification`](./independent-verification) | Was it built right? Requirements, findings, fixes, reviews, decisions and gaps are checked again, by an AI or person who did not do the work |
| [`validation`](./validation) | Is it the right thing, and is it what really runs? User needs, turnover, production changes and corrective actions are shown in real use, and a real user or the owner decides |
| [`iec-62443-testing`](./iec-62443-testing) | Does each component and system reach its target security level? ISA/IEC 62443-4-2 by component type, 62443-3-3 by system type, and SL-T, SL-C and SL-A side by side |
| [`acceptance-testing`](./acceptance-testing) | May it be accepted? FAT, SAT, UAT and SIT of every quality, safety and security function, against each requirement source of the user, own internal rules included |
| [`operational-test-evaluation`](./operational-test-evaluation) | Does it hold in real use? OT&E with real users, over time, in real conditions: effective, suitable, survivable and safe |
| [`dynamic-testing`](./dynamic-testing) | What does the running thing do with wrong, late, missing or too much input? Runs it on labs, backups, spares and copies, and retests each fix |

Requirement tests come before verification, so that somebody else can repeat a part of them. Then comes validation. A new design, a change, an incident or a corrective action starts both again, as far as it reaches.
