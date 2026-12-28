# Workflow and Traceability

Tools and skills that connect the other skills for safety, quality and security testing, and keep people in control of each step.

| Folder | What it is |
|---|---|
| [`poam-and-traceability`](./poam-and-traceability) | The POA&M and punch list: every finding, decision, test and closure, with a dashboard and exports |
| [`approved-fix-remediation`](./approved-fix-remediation) | Makes only the fixes a person approved and gave to the AI, and tracks each environment to production |
| [`attribution`](./attribution) | Who, what, when, where, how and why for every action and decision, by people and AIs, in every record, report and handoff |
| [`exposure-guard`](./exposure-guard) | Keeps findings out of public places, and finds what is already public |
| [`gap-closure`](./gap-closure) | Lists the gaps of every skill, runs its test kit, and records which person closed a gap |
| [`skill-chaining`](./skill-chaining) | Passes a finding from one skill to the next and waits for a human decision between them |

`build_interdependencies.py` checks `../interdependencies.json`, builds `../INTERDEPENDENCIES.md` from it, and traces how one language, protocol, conduit or peripheral connects to the rest. With `--check` it names every page that is out of date after a skill was added or finished.
