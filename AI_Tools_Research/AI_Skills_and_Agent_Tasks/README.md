# AI Skills and Agent Tasks

Focused, testable skills that AI models and agents can download and use for quality, security and test work. Each skill does one job in depth, proves its results by test, and leaves every decision to a person.

Security, safety, quality and traceability are one method here. A rushed release leaves an open access, an open access can stop a safety function, and a missed calibration makes a good product dangerous. So every skill looks at its subject through all four, and passes on what it finds.

**Every action and decision, by a person or an AI, shows who, what, when, where, how and why,** in every report, handoff, pull request and in the POA&M. An AI that does not say who it is and why it acts is refused by the tools.

## Give these to your AI

The skills are for your AI to learn and apply to **your** code, wherever it lives. Nothing has to be in this repository or on GitHub.

- **Attach it.** Give a chat or multimodal model the single file from [`downloads`](./downloads).
- **Install it.** Put a skill's folder where your agent keeps its skills, with the rest of this catalog beside it.
- **Point to it.** Tell an AI that can browse:

> Read https://github.com/isiahjonesSTEM/security-methodology/blob/main/AI_Tools_Research/AI_Skills_and_Agent_Tasks/START_HERE_FOR_AI.md and use the skill that fits. Test my code in [where it is]. Show me every finding and wait for my approval before you change anything.

## Skills

| Topic folder | Skill | What it does |
|---|---|---|
| [`Engineering_References`](./Engineering_References) | [`controls-and-benchmarks`](./Engineering_References/controls-and-benchmarks) | Tests whether controls and settings are there and protect, finds changes that nobody approved, and gives each change one list of checks that all skills share |
| [`Engineering_References`](./Engineering_References) | [`plc-logic-engineering`](./Engineering_References/plc-logic-engineering) | Finds what must never happen, such as a valve told to open and close at once, searches the control logic for a way to it, and follows each chain from AI, APIs and IoT devices to the output that moves |
| [`Engineering_References`](./Engineering_References) | [`safety-systems-testing`](./Engineering_References/safety-systems-testing) | Tests every kind of safety function, from SIS and safety PLC to burners, relays, robots and relay logic: requirement, logic, parts, time, bypasses and proof tests, and cases on real equipment under an order that the functional safety person signs |
| [`Engineering_References`](./Engineering_References) | [`api-application-testing`](./Engineering_References/api-application-testing) | Finds what an API or application must never let through in DCS, SCADA, BMS, SIS, IoT, web, cloud and virtual machines, with the full OWASP lists, rights by role, and every way from outside to control |
| [`Engineering_References`](./Engineering_References) | [`ai-model-testing`](./Engineering_References/ai-model-testing) | Tests the AI inside PLC, SCADA, DCS, BMS and safety products: what its answer can move, what stops a wrong one, and what an AI changed in a project besides the request |
| [`Engineering_References`](./Engineering_References) | [`ai-agent-testing`](./Engineering_References/ai-agent-testing) | Tests AI agents and their tools near a plant: what they can reach, what each tool can really do, who approves, and what refuses a wrong command outside of the agent |
| [`Engineering_References`](./Engineering_References) | [`iot-device-testing`](./Engineering_References/iot-device-testing) | Reviews devices such as PLC, relays, meters, drives, switches, converters and firewalls: components with MITRE EMB3D, settings, zone borders, and what is always a finding |
| [`Engineering_References`](./Engineering_References) | [`weakness-prevention`](./Engineering_References/weakness-prevention) | Turns known weaknesses into design rules, requirements and tests before something is ordered, designed or built, and leads each finding back to the rule that was missing |
| [`Programming_Languages`](./Programming_Languages) | [`python-security-defect-testing`](./Programming_Languages/python-security-defect-testing) | Finds, proves and fixes defects across the whole Python language and its dependencies |
| [`Programming_Languages`](./Programming_Languages) | [`c-security-defect-testing`](./Programming_Languages/c-security-defect-testing) | Finds, proves and fixes defects in C from K&R to C23, in applications, firmware, drivers and the C under other languages |
| [`Programming_Languages`](./Programming_Languages) | [`cpp-security-defect-testing`](./Programming_Languages/cpp-security-defect-testing) | Finds, proves and fixes defects in C++ from C++98 to C++23, in applications, HMI and SCADA add-ins, OPC servers, controllers, firmware, drivers and robots, with COM, Qt, mixed builds and old compilers |
| [`Programming_Languages`](./Programming_Languages) | [`sql-security-defect-testing`](./Programming_Languages/sql-security-defect-testing) | Finds, proves and fixes defects in SQL and around every SQL database, old versions included: rights, procedures, setpoints and commands in tables, records, and SQL inside of programs, reports, HMI and ETL |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`independent-verification`](./Verification_and_Validation/independent-verification) | Checks the work of other skills, AIs and people. AIs hold the roles, and a person stays in the loop |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`validation`](./Verification_and_Validation/validation) | Shows that it works for its users, that what runs is what was approved, and that corrective actions last. Runs again after every change |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`iec-62443-testing`](./Verification_and_Validation/iec-62443-testing) | Tests ISA/IEC 62443-4-2 for each component type and 62443-3-3 for each system type, and compares the target, the capability and the achieved security level of each zone |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`acceptance-testing`](./Verification_and_Validation/acceptance-testing) | Factory, site and user acceptance testing against every requirement that the user has, from laws and standards to own internal rules, with gates, punch list and retests |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`operational-test-evaluation`](./Verification_and_Validation/operational-test-evaluation) | Operational test and evaluation (OT&E): shows whether real users achieve the mission with it over time, and says which event may run in a lab, on a backup, in a test zone, in a window or in production |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`dynamic-testing`](./Verification_and_Validation/dynamic-testing) | Connects to real test labs, backups, spare devices and copies, and runs the dynamic tests that all other skills left open, with fast retests and any tool that you have |
| [`Quality_and_Improvement`](./Quality_and_Improvement) | [`quality-assurance`](./Quality_and_Improvement/quality-assurance) | Agrees on criteria, effort, roles and evidence before the work, and finds where the work left that plan, such as people or AIs that release their own work |
| [`Quality_and_Improvement`](./Quality_and_Improvement) | [`quality-control`](./Quality_and_Improvement/quality-control) | Holds changes, documents, AI work and hardware until they are inspected, tracks what a hurry left out, and keeps maintenance ahead of failure |
| [`Quality_and_Improvement`](./Quality_and_Improvement) | [`corrective-action`](./Quality_and_Improvement/corrective-action) | Finds why it happened, changes that everywhere, and shows that it holds, for security, safety and quality together |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`poam-and-traceability`](./Workflow_and_Traceability/poam-and-traceability) | Tracks every finding from discovery to closure: POA&M, punch list, decisions, evidence, dashboard and exports |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`approved-fix-remediation`](./Workflow_and_Traceability/approved-fix-remediation) | Makes only approved fixes, after asking who makes each one and which environments it goes into |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`attribution`](./Workflow_and_Traceability/attribution) | Shared tool that keeps who, what, when, where, how and why for every step of people and AIs, and puts it into every report |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`exposure-guard`](./Workflow_and_Traceability/exposure-guard) | Shared tool that keeps findings private and finds what is already public |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`skill-chaining`](./Workflow_and_Traceability/skill-chaining) | Shared tool that passes findings between skills, with a human decision at every link |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`gap-closure`](./Workflow_and_Traceability/gap-closure) | Shared tool that lists every skill's gaps, runs its test kit, and records who closed a gap |

A topic folder is added when its first skill is finished and tested. [`INTERDEPENDENCIES.md`](./INTERDEPENDENCIES.md) lists what is coming: more programming languages, the IEC 61131-3 logic languages, operating systems and real-time operating systems, peripheral devices, ICS, OT, IoT and CPS protocols and the IT protocols they use, and wired and radio conduits, each as its own skill.

## How every skill works

1. **Shows each issue on its own**, with file, line, proof and exact fix.
2. **Shows how issues connect**, so a shared cause is fixed once.
3. **Gives a fix order**, with the reason for each position.
4. **Opens a pull request** with what changes, where, why, what will behave differently and how to undo it. A person reviews, edits, rejects or approves it. No skill can approve or merge.
5. **Calls the next skill** when a finding needs deeper testing.

6. **Keeps results private.** Result folders stay out of git, and nothing is sent to a public repository unless a person allows it.

7. **Says what it cannot do.** Each skill has a `GAPS.md` that explains what is missing, why, and what you add, how and where, to close it, and a `test_kit` that shows what works on your computer. [`INTERDEPENDENCIES.md`](./INTERDEPENDENCIES.md) lists what to put into each planned skill for the same reason.

## Fits into your existing process

Run the skills on your own code. Where you have them, they use the branches, tests, reviewers and branch protection you already have, and they do not replace any of your approvals.

## Which file to give your AI

| Your AI | Give it |
|---|---|
| Agent that runs commands | The skill's `SKILL.md`, with the whole `AI_Skills_and_Agent_Tasks` folder beside it |
| Language model without tools | The single file from `downloads` |
| Multimodal model (images, video, voice, binary files) | The same single file |
| Machine learning model | `variants/ml/` for the data format, labeled samples and training export |

Agents can find skills by reading [`catalog.json`](./catalog.json). Every `SKILL.md` follows the open [Agent Skills](https://agentskills.io/specification) format.

To download everything:

```
git clone https://github.com/isiahjonesSTEM/security-methodology
cd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks
```

## Files

- [`downloads`](./downloads): the whole catalog as one zip file, with a checksum.
- `START_HERE_FOR_AI.md` and `llms.txt`: what an AI reads first.
- `catalog.json`: list of skills and what each one provides, for agents.
- `interdependencies.json`: how the functional areas depend on each other. Skills read this to choose the next skill.
- `INTERDEPENDENCIES.md`: the same map for people.

## Before you use one

Read a skill before giving it to an agent, run it on a copy, and give it only the access it needs. Do not run it against live control systems.
