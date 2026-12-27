# PLC and control logic engineering

Asks what must never happen in PLC and control logic and the plant behind it, and tries to make it happen before the plant does. For safety, quality and security as one method.

## What makes it different

| Often | Here |
|---|---|
| Work begins with zero days, patches, networks and compliance | It begins with what the plant does, and the worst that can really happen |
| The basics are taken for granted | They are the list: opposite commands, broken wires, restarts, units, latches, shared supplies |
| Tests show that it works | Tests try to make the forbidden thing happen |
| "We never saw it" | `not seen` is not proof. Only a full search or a test that tries it says more |
| Each finding stands alone | It shows what one failure takes with it, also a machine with its protection |
| Practices are a document | Each has a test, a design rule, an owner, and a place on the POA&M |

## What it does

- **Brings 118 conditions** for valves, drives, pumps, heaters, tanks, electrical sources, protections, modes, sequences, sensors, setpoints, control loops, controllers, logic, signals, screens, alarms, the unit from idea to operation, and the points where AI, APIs, IoT devices and edge computers reach the controller. Each says what it does, how it comes by mistake or on purpose, what prevents it, and how to try it.
- **Asks people for theirs.** The list cannot be approved before that.
- **Searches Structured Text** for a way to each one: every input in every state, scan by scan, with timers and power loss. It prints the way.
- **Looks through** Structured Text, ladder, FBD, SFC, Instruction List and STL for double writes, latches without a way off, steps without an end, test switches, and pairs that nobody put on the list.
- **Follows chains.** An IoT value goes into an AI, its advice through an API into a tag, and the tag moves a valve. It shows each such way, what is checked on it, and what is not.
- **Reads recordings** of simulations, tests and historians.
- **Shares** requirements, FAT and SAT cases, work and needs with verification, validation, dynamic testing, functional safety, corrective action and the POA&M, and collects their results.
- **Shows the crosswalk** of each condition, always with ID and official name: PLC Security Top 20 V1.0, PLCopen Coding Guidelines, MITRE ATT&CK for ICS, NIST SP 800-53, ISA/IEC 62443, CWE and the safety standards.

## Platforms

`never_list.py platforms` lists each one, what to export, and how far it was tested.

| Platform | `look`, patterns | `prove`, full search |
|---|---|---|
| CODESYS and platforms built on it, OpenPLC, others with PLCopen XML | Yes | Structured Text |
| Omron, Phoenix Contact, Yaskawa and others with IEC 61131-10 XML | Structured Text, Instruction List, coils of ladder | Copy it into an `.st` file |
| Beckhoff TwinCAT 3 | Structured Text | Structured Text, without methods |
| Siemens TIA Portal and STEP 7 | SCL, STL, and ladder and FBD as XML | SCL without timers of STEP 7 |
| Rockwell Studio 5000 | L5X, L5K | Copy it into an `.st` file |
| AutomationDirect Do-more and DirectSOFT | Program exported as text | Write it as Structured Text |
| Arduino PLC IDE, CLICK, Productivity, Control Expert, Micro800, RSLogix | Copy or write it as Structured Text | The same |
| Other controllers from Japan, Korea, Taiwan, China, India, Europe and the Americas, safety controllers, DCS | Copy or write it as Structured Text | The same |
| RTUs, relays, IEDs, drives, meters | Write the logic as Structured Text | The same |

Project files of the makers are closed or not documented, so they are refused, with the export to use.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/never_list.py library valve
python3 scripts/never_list.py --db p.db init --project "My unit"
python3 scripts/never_list.py --db p.db elements assets/elements-template.csv --by "My name"
python3 scripts/never_list.py --db p.db add assets/own-conditions-template.csv --by "My name"
python3 scripts/never_list.py --db p.db prove assets/example-tank.st --by "My name"
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. **Keep it private: it says how to hurt your plant.**

## PLC Security Top 20

All 20 practices of version 1.0 are linked to conditions, with their official titles. Version 2 is not published yet and is not used here. It will be added when the project has approved it. Many conditions go beyond the list. *Top 20 Secure PLC Coding Practices*, copyright (c) admeritia GmbH, is used under its [license](./references/standards.md#license-of-the-top-20).

## One of five

PLCs, IoT devices, APIs and AI grow together, so five skills test them, each one in depth, on one shared list:

| Skill | Tests |
|---|---|
| **This one** | Control logic, functions and the plant behind them |
| API and application testing, planned | What an interface or application lets through. OWASP API Security Top 10 and OWASP Top 10 |
| AI model testing, planned | Language, multimodal and machine learning models. OWASP Top 10 for LLM Applications, OWASP AI Testing Guide, MITRE ATLAS |
| AI agent testing, planned | Tools, rights, memory, and agents among each other. OWASP Top 10 for Agentic Applications, MITRE ATLAS |
| IoT and embedded device testing, planned | Devices, firmware, radio and their cloud. OWASP IoT, ETSI EN 303 645, ISA/IEC 62443-4-2 |

Until they exist, this skill looks only at the border: what arrives at the controller, and what the controller checks.

## Limits

- The list is as good as the people who were asked.
- The search knows a part of Structured Text, and refuses the rest. It has no wiring, no device and no other program that writes the same tags. Numbers are tried around their limits, not all of them.
- Ladder, FBD and SFC are looked through for patterns, not searched.
- Controllers differ, for example in how they treat an overflow in the middle of a calculation.
- It is not a hazard analysis such as a HAZOP or LOPA, and not a safety validation. It gives them questions and evidence.
- The conditions and the crosswalk were written for this catalog, and nobody outside has reviewed them yet.
- Tested on Linux with invented plants. The reader of logic was compared with the open-source compiler matiec. Not yet used in a real project.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your logic.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tool, and the reader of logic |
| [`references`](./references) | The method, what goes wrong in each language and interface, the formats and the standards |
| [`assets`](./assets) | The library of conditions, an example, and templates |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your logic |
