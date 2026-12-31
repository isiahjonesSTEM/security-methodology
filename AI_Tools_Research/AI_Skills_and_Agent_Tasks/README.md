# AI Skills and Agent Tasks

Focused skills that AI models and agents can download and use for **safety, quality and security testing**. They cover code, control logic, databases, APIs, applications, AI features, devices, interfaces and whole systems, from design to use. Each skill does one job in depth, backs its results with evidence, and works together with the people who approve, test and review.

Safety, quality, security and traceability are one method here. A rushed release leaves access open, open access can stop a safety function, and a missed calibration makes a good product dangerous. So every skill looks at its subject through all four, and passes on what it finds.

**Every action and decision, by a person or an AI, shows who, what, when, where, how and why,** in every report, handoff, pull request and in the POA&M. An AI that does not say who it is and why it acts is refused by the tools.

## What the skills do

| Kind of work | What happens | Skills |
|---|---|---|
| Read and review | The AI reads code, logic, settings, exports, designs and records, and finds what is wrong, missing or never tested | All |
| Prove in a work copy | The AI runs small tests on a private copy of your code or on a private database, before and after each fix | Programming languages |
| Connect to the real thing | The AI connects to approved devices, applications, inputs, outputs, interfaces and data, and runs real test cases, intrusive ones included | [`dynamic-testing`](./Verification_and_Validation/dynamic-testing), which also runs the open cases of the other skills. [`safety-systems-testing`](./Engineering_References/safety-systems-testing) uses it for safety functions, and [`sql-security-defect-testing`](./Programming_Languages/sql-security-defect-testing) connects to real databases |
| Guide people who test | People test and operate. The AI plans the cases, records the results and evidence, and says what is still missing | Such as [`acceptance-testing`](./Verification_and_Validation/acceptance-testing), [`operational-test-evaluation`](./Verification_and_Validation/operational-test-evaluation) and [`iec-62443-testing`](./Verification_and_Validation/iec-62443-testing) |
| Fix, retest and close | Only approved fixes are made. Each one is tested again and tracked until it is closed | [`approved-fix-remediation`](./Workflow_and_Traceability/approved-fix-remediation) and [`poam-and-traceability`](./Workflow_and_Traceability/poam-and-traceability) |

### When an AI may connect to real equipment

- **Where:** a test lab, a backup system that is out of duty, an approved spare device, a copy, a separated test zone, pre-production, or an approved production maintenance window while the process is down. **Never running production.**
- **Under what:** an order that named people sign first. It lists the devices, cases, limits, time, how to stop and the way back. The AI connects only to what is on the order.
- **With whom:** the order says whether a person starts each step, stands at the device while the AI runs the approved cases, or lets it run approved series and retests alone within the signed limits.
- **Safety functions:** the functional safety person signs the order and every case.

## Give these to your AI

The skills are for your AI to learn and apply to **your** code, devices and systems, wherever they are. Nothing has to be in this repository or on GitHub.

- **Attach it.** Give a chat or multimodal model the file made for it. See [Which file to give your AI](#which-file-to-give-your-ai).
- **Install it.** Put a skill's folder where your agent keeps its skills, with the rest of this catalog beside it.
- **Point to it.** Tell an AI that can browse:

> Read https://github.com/isiahjonesSTEM/security-methodology/blob/main/AI_Tools_Research/AI_Skills_and_Agent_Tasks/START_HERE_FOR_AI.md and use the skill that fits. Test my [code, control logic, database, application, device or system], which is [where it is]. Show me every finding, and wait for my approval before you change anything or connect to anything.

## Skills

| Topic folder | Skill | What it does |
|---|---|---|
| [`Engineering_References`](./Engineering_References) | [`controls-and-benchmarks`](./Engineering_References/controls-and-benchmarks) | Tests whether controls and settings are there and protect, finds changes that nobody approved, and gives each change one list of checks that all skills share |
| [`Engineering_References`](./Engineering_References) | [`plc-logic-engineering`](./Engineering_References/plc-logic-engineering) | Finds what must never happen, such as a valve told to open and close at once, searches the control logic for a way to it, and follows each chain from AI, APIs and IoT devices to the output that moves |
| [`Engineering_References`](./Engineering_References) | [`safety-systems-testing`](./Engineering_References/safety-systems-testing) | Tests every kind of safety function, from SIS and safety PLC to burners, relays, robots and relay logic: requirement, logic, parts, time, bypasses and proof tests, and cases on real equipment under an order that the functional safety person signs |
| [`Engineering_References`](./Engineering_References) | [`api-application-testing`](./Engineering_References/api-application-testing) | Finds what an API or application must never let through in DCS, SCADA, building automation, SIS, IoT, web, cloud and virtual machines, with the full OWASP lists, rights by role, and every way from outside to control |
| [`Engineering_References`](./Engineering_References) | [`ai-model-testing`](./Engineering_References/ai-model-testing) | Tests the AI inside PLC, SCADA, DCS, building automation and safety products: what its answer can move, what stops a wrong one, and what an AI changed in a project besides the request |
| [`Engineering_References`](./Engineering_References) | [`ai-agent-testing`](./Engineering_References/ai-agent-testing) | Tests AI agents and their tools near a plant: what they can reach, what each tool can really do, who approves, and what refuses a wrong command outside the agent |
| [`Engineering_References`](./Engineering_References) | [`iot-device-testing`](./Engineering_References/iot-device-testing) | Reviews devices such as PLCs, relays, meters, drives, switches, converters and firewalls: components with MITRE EMB3D, settings, zone borders, and what is always a finding |
| [`Engineering_References`](./Engineering_References) | [`weakness-prevention`](./Engineering_References/weakness-prevention) | Turns known weaknesses into design rules, requirements and tests before something is ordered, designed or built, and leads each finding back to the rule that was missing |
| [`Programming_Languages`](./Programming_Languages) | [`python-security-defect-testing`](./Programming_Languages/python-security-defect-testing) | Finds, proves and fixes defects across the whole Python language and its dependencies |
| [`Programming_Languages`](./Programming_Languages) | [`c-security-defect-testing`](./Programming_Languages/c-security-defect-testing) | Finds, proves and fixes defects in C from K&R to C23, in applications, firmware, drivers and the C under other languages |
| [`Programming_Languages`](./Programming_Languages) | [`cpp-security-defect-testing`](./Programming_Languages/cpp-security-defect-testing) | Finds, proves and fixes defects in C++ from C++98 to C++23, in applications, HMI and SCADA add-ins, OPC servers, controllers, firmware, drivers and robots, with COM, Qt, mixed builds and old compilers |
| [`Programming_Languages`](./Programming_Languages) | [`java-security-defect-testing`](./Programming_Languages/java-security-defect-testing) | Finds, proves and fixes defects in Java from Java 1.0 to Java 25, in SCADA and building automation modules, gateways, protocol libraries, services, web applications, operator screens and Android apps, with frameworks, start commands, archives without source and old versions |
| [`Programming_Languages`](./Programming_Languages) | [`javascript-security-defect-testing`](./Programming_Languages/javascript-security-defect-testing) | Finds, proves and fixes defects in JavaScript, TypeScript and Node.js from the first versions to ES2026, in web HMI pages, Node-RED flows, gateways, protocol libraries, servers, web applications, Electron operator screens, phone apps, cloud functions and tool servers of AI agents, with packages, builds and old versions |
| [`Programming_Languages`](./Programming_Languages) | [`csharp-security-defect-testing`](./Programming_Languages/csharp-security-defect-testing) | Finds, proves and fixes defects in C# and .NET from .NET Framework 1.0 to .NET 11, in operator screens, SCADA and historian programs, OPC and protocol clients, engineering add-ins, Windows services, web applications, controllers and small devices, with NuGet packages, builds, settings, compiled files without source and old versions |
| [`Programming_Languages`](./Programming_Languages) | [`visual-basic-security-defect-testing`](./Programming_Languages/visual-basic-security-defect-testing) | Finds, proves and fixes defects in Visual Basic 1 to 6, VBA, VBScript, classic ASP and Visual Basic .NET, in Office macros, engineering workbooks, HMI and SCADA scripts, OPC and serial programs, scheduled scripts and old operator programs, with project and setup files, compiled programs without source and old versions |
| [`Programming_Languages`](./Programming_Languages) | [`shell-powershell-security-defect-testing`](./Programming_Languages/shell-powershell-security-defect-testing) | Finds, proves and fixes defects in shell scripts, PowerShell, batch files, Tcl and Expect, in maintenance jobs, backups, start and install scripts, firmware loads and commands to a plant, with the timers, services, images, pipelines and rules that start them, and old shells and versions |
| [`Programming_Languages`](./Programming_Languages) | [`go-security-defect-testing`](./Programming_Languages/go-security-defect-testing) | Finds, proves and fixes defects in Go from Go 1.0 to 1.27, TinyGo and Go that calls C, in protocol gateways, brokers, edge and cloud agents, SCADA servers, historians, drivers, tools and small devices, with modules, builds, compiled programs without source and old versions |
| [`Programming_Languages`](./Programming_Languages) | [`kotlin-security-defect-testing`](./Programming_Languages/kotlin-security-defect-testing) | Finds, proves and fixes defects in Kotlin from Kotlin 1.0 to 2.5, in Android and multiplatform apps, operator, commissioning and maintenance apps, services, gateways and scripts, with manifests, builds, finished apps without source and old versions |
| [`Programming_Languages`](./Programming_Languages) | [`sql-security-defect-testing`](./Programming_Languages/sql-security-defect-testing) | Finds, proves and fixes defects in SQL and around every SQL database, old versions included: rights, procedures, setpoints and commands in tables, records, and SQL inside programs, reports, HMI and ETL. Also runs approved tests on real databases that are not in running production |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`independent-verification`](./Verification_and_Validation/independent-verification) | Checks the work of other skills, AIs and people. AIs can hold the tester, reviewer and approver roles, and a person stays in the loop |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`validation`](./Verification_and_Validation/validation) | Shows that the finished system works for its users, that what runs is what was approved, and that corrective actions last. Runs again after every change |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`iec-62443-testing`](./Verification_and_Validation/iec-62443-testing) | Tests ISA/IEC 62443-4-2 for each component type and 62443-3-3 for each system type, and compares the target, the capability and the achieved security level of each zone |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`acceptance-testing`](./Verification_and_Validation/acceptance-testing) | Factory, site and user acceptance testing against every requirement you have, from laws and standards to your own internal rules, with gates, punch list and retests |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`operational-test-evaluation`](./Verification_and_Validation/operational-test-evaluation) | Operational test and evaluation (OT&E): shows whether real users can do their mission with the system over time, and says which event may run in a lab, on a backup, in a test zone, in a maintenance window or in production |
| [`Verification_and_Validation`](./Verification_and_Validation) | [`dynamic-testing`](./Verification_and_Validation/dynamic-testing) | Connects to real devices, applications, interfaces and data in labs, on backups, spares and copies, in test zones, pre-production and approved maintenance windows, and runs the dynamic and intrusive tests that the other skills left open, with fast retests and any tool you have |
| [`Quality_and_Improvement`](./Quality_and_Improvement) | [`quality-assurance`](./Quality_and_Improvement/quality-assurance) | Agrees on criteria, effort, roles and evidence before the work, and finds where the work strayed from that plan, such as people or AIs that release their own work |
| [`Quality_and_Improvement`](./Quality_and_Improvement) | [`quality-control`](./Quality_and_Improvement/quality-control) | Holds changes, documents, AI work and hardware until they are inspected, tracks checks that were skipped in a rush, and keeps maintenance ahead of failure |
| [`Quality_and_Improvement`](./Quality_and_Improvement) | [`corrective-action`](./Quality_and_Improvement/corrective-action) | Finds why something went wrong, fixes the cause everywhere, and shows that the fix holds, for safety, quality and security together |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`poam-and-traceability`](./Workflow_and_Traceability/poam-and-traceability) | Tracks every finding from discovery to closure: POA&M, punch list, decisions, evidence, dashboard and exports |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`approved-fix-remediation`](./Workflow_and_Traceability/approved-fix-remediation) | Makes only approved fixes, after asking who makes each one and which environments it goes into |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`attribution`](./Workflow_and_Traceability/attribution) | Shared tool that keeps who, what, when, where, how and why for every step of people and AIs, and puts it into every report |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`exposure-guard`](./Workflow_and_Traceability/exposure-guard) | Shared tool that keeps findings private and finds what is already public |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`skill-chaining`](./Workflow_and_Traceability/skill-chaining) | Shared tool that passes findings between skills, with a human decision at every link |
| [`Workflow_and_Traceability`](./Workflow_and_Traceability) | [`gap-closure`](./Workflow_and_Traceability/gap-closure) | Shared tool that lists every skill's gaps, runs its test kit, and records who closed a gap |

A topic folder is added when its first skill is finished and tested. [`INTERDEPENDENCIES.md`](./INTERDEPENDENCIES.md) lists what is coming: more programming languages, the IEC 61131-3 logic languages, operating systems and real-time operating systems, hypervisors, containers, virtual PLCs and emulators, peripheral devices, ICS, OT, IoT and CPS protocols and the IT protocols they use, and wired and radio conduits, each as its own skill.

## How every skill works

1. **Shows each issue on its own**, with where it is, the evidence, what it can lead to, and the exact fix.
2. **Shows how issues connect**, so a shared cause is fixed once.
3. **Gives a fix order**, with the reason for each position.
4. **Puts each fix in front of a person** as a pull request, a patch or a decision form, with what changes, where, why, what will behave differently and how to undo it. A person reviews, edits, rejects or approves it. No skill gives the first approval or merges.
5. **Tests again after the fix.** A person does the final review before an item is closed, or lets the AI do it for the items they choose.
6. **Calls the next skill** when a finding needs deeper testing, up to tests on real equipment under a signed order.
7. **Keeps results private.** Result folders stay out of git, and nothing is sent to a public repository unless a person allows it.
8. **Says what it cannot do.** Each skill has a `GAPS.md` that explains what is missing, why, and what you add, how and where, to close it, and a `test_kit` that shows what works on your computer. [`INTERDEPENDENCIES.md`](./INTERDEPENDENCIES.md) lists what to put into each planned skill for the same reason.

## Fits into your existing process

Run the skills on your own code, devices and systems. They use the branches, tests, reviewers, test labs, work permits and maintenance windows you already have, and they do not replace any of your approvals.

## Which file to give your AI

| Your AI | Give it |
|---|---|
| Agent that runs commands | The skill's `SKILL.md`, with the whole `AI_Skills_and_Agent_Tasks` folder beside it |
| Language model without tools | For a programming language, its single file from [`downloads`](./downloads). For every other skill, its `variants/llm.md` |
| Multimodal model (images, video, voice, binary files) | The same file, and the skill's `variants/lmm.md` |
| Machine learning model | `variants/ml/` with the data format, labeled samples and training export for a programming language, or `variants/ml.md` for every other skill |

Only an agent that runs commands can run tests or connect to anything. The others read, plan and give candidates for people to check.

Agents can find skills by reading [`catalog.json`](./catalog.json). Every `SKILL.md` follows the open [Agent Skills](https://agentskills.io/specification) format.

To download everything:

```
git clone https://github.com/isiahjonesSTEM/security-methodology
cd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks
```

## Files

- [`downloads`](./downloads): the whole catalog as one zip file with a checksum, and the single files for programming languages.
- `START_HERE_FOR_AI.md` and `llms.txt`: what an AI reads first.
- `catalog.json`: list of skills and what each one provides, for agents.
- `interdependencies.json`: how the functional areas depend on each other. Skills read this to choose the next skill.
- `INTERDEPENDENCIES.md`: the same map for people.

## Before you use one

Read a skill before giving it to an agent, start on a copy, and give it only the access it needs. Never run it against a control system in running production. Connect it to real equipment only in the places above, under a signed order, with the right people at hand.
