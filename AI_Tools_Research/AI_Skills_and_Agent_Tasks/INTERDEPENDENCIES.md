# Interdependencies

How everything in this catalog depends on everything else. Each language, logic language, operating system, virtualization platform, peripheral, protocol and conduit has or will have its own skill. This page shows what is available, what is coming, and how a weakness in one can come from or spread to another.

**177 parts of the stack, 12 available now.** Every part is or will be its own skill. The dependencies reflect what these products are commonly built with, so confirm them for the actual product.

`interdependencies.json` is the source, and skills read it. This page is built from it.

## The list

| Part | Skills | Done | Which are done |
|---|---|---|---|
| [Foundation skills](#foundation-skills) | 20 | 20 | All of them |
| [Programming languages](#programming-languages) | 17 | 11 | [Python](./Programming_Languages/python-security-defect-testing), [C](./Programming_Languages/c-security-defect-testing), [SQL](./Programming_Languages/sql-security-defect-testing), [C++](./Programming_Languages/cpp-security-defect-testing), [Java](./Programming_Languages/java-security-defect-testing), [JavaScript, TypeScript and Node.js](./Programming_Languages/javascript-security-defect-testing), [C# and .NET](./Programming_Languages/csharp-security-defect-testing), [Visual Basic and VBA](./Programming_Languages/visual-basic-security-defect-testing), [Shell and PowerShell](./Programming_Languages/shell-powershell-security-defect-testing), [Go](./Programming_Languages/go-security-defect-testing), [Kotlin](./Programming_Languages/kotlin-security-defect-testing) |
| [Control logic](#control-logic) | 7 | 0 | Safety logic is done, and counted with the foundation skills |
| [Operating systems](#operating-systems) | 6 | 0 | None yet |
| [Real-time operating systems](#real-time-operating-systems) | 11 | 0 | None yet |
| [Virtualization and containers](#virtualization-and-containers) | 12 | 0 | None yet |
| [Peripherals](#peripherals) | 12 | 0 | None yet |
| [Protocols](#protocols) | 87 | 0 | None yet |
| [Conduits](#conduits) | 24 | 0 | None yet |

## Safety, quality, security and traceability as one method

Safety, quality, security and traceability are one method here, not four. A gap in one opens the others: a rushed release leaves access open, open access can stop a safety function, a missed calibration makes a good product dangerous, and when nobody can see who did what, where, how and why, none of it can be found or corrected. Every skill in this catalog looks at its subject through all four, and passes on what it finds.

| Look at it for | Ask | Examples |
|---|---|---|
| Safety | Could this hurt people, the environment or the plant? | Bypassed or untested safety functions, wrong limits, wrong or late values, actions at a dangerous moment |
| Quality | Does it do what was promised, every time? | Defects, untested changes, missing maintenance, wrong documents, processes that drift |
| Security | Could somebody use this on purpose? | Open access, missing updates, unknown changes, secrets in code, weak interfaces |
| Traceability | Can somebody see who did or decided what, when, where, how and why? | A change without a name, a decision without a reason, an AI without model and session, evidence that belongs to no version, a finding that got lost between two skills |

- A finding in one is looked at for the others before it gets its priority.
- A fix for one must not make another worse without a person who decides that.
- What crosses the border goes to the skill that covers it, or to a person if there is none yet.
- Every action and decision, by a person or an AI, shows who, what, when, where, how and why, from the first finding to the closure. What nobody answered is shown as missing.

| Skill | Safety | Quality | Security | Traceability |
|---|---|---|---|---|
| poam-and-traceability | Could this hurt people, the environment or the plant while it stays open? | What was promised, and does not work because of this? | Could somebody use this on purpose? | Can somebody follow each item from the first finding to its closure, with every person, AI, place, tool and reason on the way? |
| approved-fix-remediation | What does the system do during the change, the restart and the way back? Is anybody or anything relying on it then? | Does everything that worked before still work, and is it tested, documented and undone if needed? | Does the fix close the way in, and open no other one, also while it is being applied? | Who approved each fix, which AI made it, in which environment, how was it tested again, and why there? |
| independent-verification | Is there a claim for the fault case, and does it end in the safe state? | Is there a claim for every requirement, with an exact result and its limits? | Is there a claim for what an attacker would try, and not only for what a user does? | Who planned, approved, tested and reviewed each claim, and can somebody repeat it from the record alone? |
| validation | Can the users keep the process safe on a bad day, also when this fails? | Can the users do their work with it, and is what runs what was approved? | Does it stay protected the way people really use it, with shared screens, supplier access and workarounds? | Who decided for the users, in which place and situation, from which evidence, and what did they accept? |
| iec-62443-testing | Does the function leave control, alarms, the view and protections alone, also when it fails? | Is the result from the right version and setting, can it be repeated, and is there evidence? | Does the function refuse, record and report, on each interface and not only on the screen? | Who or which AI tested what, when, where, how and why, and which requirement, zone, finding, fix and retest belong together? |
| acceptance-testing | Does each protection act completely, in time and alone, and does nothing of the test stay behind? | Is it the right version, is the result repeatable, and does somebody else than the maker confirm it? | Does it refuse, record and report, and does the plant go on when a security function fails? | Who or which AI tested, saw, decided and signed what, when, where, how and why, and for which requirement of which source? |
| operational-test-evaluation | Do protections act in real use, and does the test itself bring nobody into danger? | Does it hold over time, for each shift, with the normal people, tools and parts? | Does the shift notice an intruder, keep the mission going, and get back to a clean system in time? | Who or which AI ran, saw, scored, answered and decided what, when, where, how and why, and on which data? |
| dynamic-testing | Does the output stay safe for each wrong, late or missing input, and can the test itself hurt nobody? | Is it the version in use, does the case give the same result again, and do the neighbors of a fix still work? | Does each interface refuse what is wrong and who is not allowed, and does it stay up while it does? | Who or which AI sent what, to which device, under which order, when, how and why, and who saw what really happened? |
| quality-assurance | Does the effort follow the worst that can happen, and does the right person decide about a protection? | Can each criterion be measured, was it set before the result, and is there evidence? | Who can approve, change a criterion, or go around a gate without a trace? | For each step, can somebody see who did it, in which role, where, how and why, and compare that with the plan? |
| quality-control | Does it touch a limit, a safety function, or something that people rely on in an emergency? | Does it meet every limit of its checklist, and is its maintenance planned? | Does the lot carry a secret, an open access, an unknown part or an unapproved change? | Who inspected, skipped, allowed and released each lot, by which check, and why was it let go? |
| corrective-action | Could this hurt people, the environment or the plant? | What was promised, and not kept? | Could somebody use this on purpose, or did somebody? | Can somebody follow the case from the event to the cause, the action and the proof that it holds, with every name and reason? |
| weakness-prevention | What does the plant do when this rule fails: move, stop, or show a wrong value? | Which promise breaks, and why was the rule not written in the first place? | Which kinds of weaknesses does this design invite, and who could use them on purpose? | Which rule stands behind each requirement, who decided it does not apply, and why? |
| controls-and-benchmarks | What does it do to control and safety functions, now and in an emergency: lock out, delay, disconnect or restart? | Is it the approved value on every system, today, and does everything else still work? | Does this setting stop what it has to stop, shown by somebody who tried? | Who approved, changed, checked and rolled back each setting, on which system, by which test, and why? |
| plc-logic-engineering | Whom or what does it hurt, what prevents it, and what does that protection share with the thing that it guards? | Does it do its function in every situation, also after a failure, a restart and a change, and did anybody try to make it fail? | Who could bring this about on purpose, and does the plant accept it from anybody who can reach it? | Who said that this must never happen, who showed that it cannot, on which version of the logic, and how? |
| safety-systems-testing | Does it reach the safe state from every state, in time, with a failed part, and what does it share with the thing that it guards? | Is it what the requirement says, was it tested as a whole, and is what runs what was tested? | Who could change, bypass, delay or blind this function, from where, and would anybody notice? | Who required, built, tested, bypassed and changed it, when, why, and on which version? |
| api-application-testing | What can this call move, stop or hide, and does a protection share a login, server or network with it? | Does it refuse what is wrong, late, twice or too much, and do people see what happened? | Who may call this, what can they reach through it, and does the last part before control check by itself? | Which way through which parts does each finding belong to, who tried it, where, and with which approval? |
| ai-model-testing | What can its answer move, does something that is not AI hold a wrong one, and does it touch a protection or a safety study? | Is it right for this plant, this mode and this version, and does somebody notice when it is not? | Who or what can steer the AI, what leaves the site, and which new way in came with the feature? | Which version of the AI gave which answer, who judged it, and which person or logic acted on it? |
| ai-agent-testing | Can it reach a protection, an alarm or a person at work, and what happens when it stops halfway or acts twice? | Was it done as it was approved, in the right place, once, and can somebody follow and undo it? | With which login and tools does the agent act, who can steer it, and which way around zones came with it? | Which agent called which tool, on whose behalf, with whose approval, and where is that kept? |
| iot-device-testing | What do the outputs do at a start, a fault and a lost network, and does the protection still act? | Is it the version and setting that was tested, does it measure right, and can the site bring it back? | Who can change firmware, settings and outputs, what can the device reach, and what opens all devices of its kind at once? | Which device, version and place does each answer belong to, who saw it, how, and who decided what follows? |
| python-security-defect-testing | Does this code read, calculate, show or send a value that people or a controller act on? What happens when it is wrong, late or missing? | Does it do what it should with bad input, at a limit, after an error and under load? | Can somebody from outside reach this line, and what do they gain? | Who scanned, proved and connected each finding, on which version of the code, with which test, and does that go with the fix? |
| c-security-defect-testing | Does this code run in or beside a device that moves, heats, switches or protects something? Which state does it end in when it fails? | Is the behavior defined, on every compiler and processor it is built for, and does it fit in time and memory? | Can somebody from outside control the length, the index, the pointer or the format? | Who scanned, proved and connected each finding, with which compiler and version of the code, and does that go with the fix? |
| cpp-security-defect-testing | Does this code run in or beside a device that moves, heats, switches or protects something? Which state do the outputs keep when an exception ends the program? | Is the behavior defined, on every compiler, standard and processor it is built for, and does it fit in time and memory? Is it clear who owns each object? | Can somebody from outside control the length, the index, the type, or how long an object lives? | Who scanned, proved and connected each finding, with which compiler, standard and version of the code, and does that go with the fix? |
| sql-security-defect-testing | Which value from a table reaches a controller, an operator or a protection? What do they see when it is wrong, old, missing or late? | Is the result right with NULL, doubled rows, two users, another version, another session and the size of the real data? | Who can change what the database runs, reads or gives out, and with whose rights? | Does the record show who changed which value, when, from where and why, and can that person change the record? |
| java-security-defect-testing | Does this code run in or beside a gateway, SCADA server or app that shows, sends or stops something real? Which state do the outputs keep when an exception, a long pause or a lost connection stops the program? | Is the behavior the same on every Java version, time zone, language setting and server it runs on? Does every error reach somebody, and does everything opened get closed? | Can somebody from outside control which class is made, which file, command or query is used, how much memory it takes, or what a script or expression does? | Who scanned, proved and connected each finding, with which Java version and version of the code, and does that go with the fix? |
| javascript-security-defect-testing | Does this code run in or beside a gateway, web HMI, flow or app that shows, sends or stops something real? Which state do the outputs keep when an error, a blocked program, a closed page or a lost connection stops it? | Is the behavior the same in every browser, version of Node.js, time zone and language setting it runs in? Does every error and every rejected promise reach somebody, and does everything opened get closed? | Can somebody from outside control which property is written, which file, command, query or address is used, how long the program is busy, or what a page or script runs? | Who scanned, proved and connected each finding, with which version of Node.js and of the code, and does that go with the fix? |
| csharp-security-defect-testing | Does this code run in or beside a screen, SCADA server, service or controller that shows, sends or stops something real? Which state do the outputs keep when an exception, a frozen screen, a long pause or a lost connection stops the program? | Is the behavior the same on every .NET version, on x86, x64 and ARM, and in every time zone and language setting it runs in? Does every error reach somebody, also from a task or thread, and does everything opened get closed? | Can somebody from outside control which type is made, which file, DLL, command or query is used, how much memory it takes, or what a page or script does? | Who scanned, proved and connected each finding, with which .NET version and version of the code, and does that go with the fix? |
| visual-basic-security-defect-testing | Does this macro, script or program show, calculate, send or stop something real? Which state do the outputs keep when an error, a message box, a blocked screen or a lost connection stops the code? | Is the result the same with another version of Office, in 32 and 64 bit, with another decimal sign and date order, and after midnight? Does every error reach somebody, and does everything opened get closed? | Can somebody from outside control which command, file, query, macro or object is used, or what goes into a cell or page? | Who wrote and changed this macro or workbook, which version decides here, and who scanned, proved and connected each finding? |
| shell-powershell-security-defect-testing | Does this script switch, load, stop or restart something real, or feed a value to something that does? What stays open or switched on when the script ends in the middle, the network is gone, or the read gives nothing? | Does it do the same in the shell and version it really meets, with blanks, with nothing, at 08:00, in another language, and when started twice? Does every failure reach somebody? | Can somebody from outside control a command, option, path, address or download, change a file that root runs, or read a password? | Which script did what, with which rights, when, and who started it? Who changed it, and who scanned, proved and connected each finding? |
| go-security-defect-testing | Does this code run in a gateway, broker, agent or service that reads, sends or stops something real? Which state do the outputs keep when it panics, calls `log.Fatal`, hangs, loses the connection or is restarted? | Does every error reach somebody, also from a goroutine? Does every goroutine end, and does everything opened get closed? Is the behavior the same on every Go version, and on the 32-bit ARM controller it ships to? | Can somebody from outside decide which file, address, command or query is used, how much memory it takes, or stop the whole program with one message? | Who scanned, proved and connected each finding, with which Go version and version of the code, and does that go with the fix? |
| kotlin-security-defect-testing | Can this app or service start, stop or change something real? Does the person see that a value is old, that the command arrived, and which device is connected? What do the outputs keep when the app is closed, the phone sleeps or the connection is lost? | Does every error reach somebody, also from a coroutine? Does every coroutine end with its screen? Is the behavior the same on every Android version, screen size, language setting and Kotlin version it ships to? | Can another app, a web page, a device nearby or a message decide what is opened, sent, stored or shown? What stays on a phone that is lost? | Who scanned, proved and connected each finding, with which Kotlin version and version of the code, and does that go with the fix? Does the app record who sent which command? |

## Foundation skills

They connect everything else, and apply to every part of the stack. So they come first.

| Order | Area | Capability | Gives the next areas | Skill |
|---|---|---|---|---|
| 1 | Quality assurance | `quality-assurance:process` | The process, criteria and required evidence agreed before testing starts | [**Done**](./Quality_and_Improvement/quality-assurance) |
| 1 | Weakness prevention (CWE, CVE, CPE) | `reference:cwe-cpe-cci` | Design rules, requirements, tests and checks that keep known kinds of weaknesses out, and the way from a record or finding back to the missing rule | [**Done**](./Engineering_References/weakness-prevention) |
| 1 | Controls and benchmarks (CCI, NIST, STIG, ISA/IEC 62443) | `reference:controls-benchmarks` | Tested controls and settings, and one list of checks for each change that every skill shares | [**Done**](./Engineering_References/controls-and-benchmarks) |
| 1 | PLC and control logic engineering: what must never happen | `engineering-check:plc-logic` | Conditions that must never happen in control logic and the plant, a search for a way to each, FAT and SAT tests, and every chain from AI, APIs, IoT and edge programs to an output | [**Done**](./Engineering_References/plc-logic-engineering) |
| 1 | Safety systems: SIS, safety PLC and every other safety function | `logic-testing:safety-logic` | For each safety function: requirement, logic, parts, time, numbers, bypasses, versions and proof test compared, the safety logic searched in every state, and cases that people and AI run on real equipment under a signed order | [**Done**](./Engineering_References/safety-systems-testing) |
| 1 | API and application testing | `application-testing:api` | Every way from outside to control and what is checked on it, the full OWASP lists for each application, rights by role, and the checks that a device test, AI test or control logic review has to take | [**Done**](./Engineering_References/api-application-testing) |
| 1 | AI model testing (LLM, multimodal, machine learning) | `ai-testing:models` | Where AI is in PLC, SCADA, DCS, building automation and safety products, what its answers can move and what holds a wrong one, projects before and after an AI, records of what it did, questions with known answers, and what the scores of AI safety benchmarks do not show | [**Done**](./Engineering_References/ai-model-testing) |
| 1 | AI agent testing | `ai-testing:agents` | What agents and tool servers can reach and do in a plant, what refuses a wrong command outside of them, rights and approvals, records of actions, drills for a copy, and every way to a protection | [**Done**](./Engineering_References/ai-agent-testing) |
| 1 | IoT and embedded device testing | `device-testing:iot` | A review of devices, components, settings, zone borders and reach, with ISA/IEC 62443-4-2, ETSI EN 303 645, OWASP ISVS and ISTG, WELMEC 7.2 and the properties of MITRE EMB3D. Takes the firmware, boot, radio, port and chip checks of the application and AI skills, records what people tried on a bench, and gives the results back | [**Done**](./Engineering_References/iot-device-testing) |
| 4 | Corrective action | `corrective-action:root-cause` | Tested root causes, looked at for safety, quality and security together, and actions that a person approved, that were carried out everywhere, and that hold | [**Done**](./Quality_and_Improvement/corrective-action) |
| 5 | Remediation | `remediation:pull-request` | One reviewed change per cause | [**Done**](./Workflow_and_Traceability/approved-fix-remediation) |
| 6 | Quality control | `quality-control:change` | Released changes, documents, AI work and hardware, a list of checks that were skipped in a rush, and tested maintenance for assets, people, data and operations | [**Done**](./Quality_and_Improvement/quality-control) |
| 7 | Dynamic testing | `dynamic-testing:input-output` | Real devices, applications, inputs and outputs, interfaces and data, run with wrong, missing, late and repeated input, load, lost partners and failures, and what really happened | [**Done**](./Verification_and_Validation/dynamic-testing) |
| 7 | Verification | `verification:independent` | Independent proof that the change meets the requirement | [**Done**](./Verification_and_Validation/independent-verification) |
| 8 | Acceptance testing: FAT, SAT and UAT | `functional-acceptance:test` | Proof that every safety, quality and security function works as required, expected and designed, for each requirement source of the user | [**Done**](./Verification_and_Validation/acceptance-testing) |
| 8 | ISA/IEC 62443-3-3 and 4-2 technical testing | `requirement-testing:iec-62443` | Proof by test for each technical security requirement | [**Done**](./Verification_and_Validation/iec-62443-testing) |
| 9 | Intrusive test case V&V | `intrusive-testing:v-and-v` | Attack cases run in an isolated environment | [**Done**](./Verification_and_Validation/dynamic-testing) |
| 10 | Validation | `validation:intended-use` | Proof that it does what its users need in real use, that what is handed over and running is what was approved, and that corrective actions last | [**Done**](./Verification_and_Validation/validation) |
| 11 | Operational test and evaluation (OT&E) | `operational-test:evaluation` | Whether real users achieve the mission with it, in real conditions and over time: effective, suitable, survivable and safe | [**Done**](./Verification_and_Validation/operational-test-evaluation) |
| 12 | POA&M, punch list, workflow and traceability | `orchestration:traceability` | Tracks every item above from finding to closed decision | [**Done**](./Workflow_and_Traceability/poam-and-traceability) |

Areas with the same order can run side by side. When a skill is not available yet, the finding goes to a person.

```mermaid
flowchart TD
  QA[Quality assurance] --> DT[Defect testing by language, logic, system, virtualization, peripheral, protocol and conduit]
  DT --> REF[References: weakness prevention, controls, practices]
  REF -- design rules before the work begins --> QA
  REF --> CA[Corrective action]
  DT --> CA
  CA --> REM[Remediation]
  REM --> H{Human decision}
  H -- approved --> QC[Quality control]
  H -- rejected --> CA
  QC --> VER[Verification]
  QC --> DYN[Dynamic input and output testing]
  DT -- interface gaps --> DYN
  DYN -- new defect --> DT
  VER --> FAT[Functional acceptance]
  FAT --> INT[Intrusive test case V&V]
  INT --> VAL[Validation]
  VAL --> OTE[Operational test and evaluation]
  VER -- fails --> CA
  VAL -- fails, or it came back --> CA
  QC -- event, moved process or failed maintenance --> CA
  MT[Maintenance: assets, people, data, operations] -- overdue or about to fail --> QC
  TRIG[Incident, change, release, corrective action or date] -- look again --> VAL
  FAT -- fails --> CA
  INT -- new defect --> DT
  OTE -- new defect --> DT
  ORC[Orchestrator] -. tracks .- H
```

## The stack

```mermaid
flowchart BT
  HW[Conduits: wired and radio] --> PR[ICS, OT, IoT and CPS protocols]
  LANG[Languages: assembly, C, C++, Rust, Java, Python and more] --> PR
  LANG --> LOGIC[Control logic: IEC 61131-3 and related]
  LANG --> SYS[Operating systems and real-time operating systems]
  SYS --> LOGIC
  SYS --> PER
  SYS <--> VIR[Virtualization, containers, virtual PLCs and emulators]
  LANG --> VIR
  VIR --> LOGIC
  VIR --> PER
  SYS --> PR
  LANG --> HW
  PR --> PER[Peripherals: sensors, drives, relays, HMI, gateways]
  LOGIC --> PER
  HW --> PER
  PR <--> LOGIC
  PER --> PROC[Physical process]
  LOGIC --> PROC
```

A finding can travel in either direction. For example, a Modbus RTU weakness can come from the C code in a gateway, pass over an RS-485 or radio link, and end in ladder logic that acts on a false value.

To trace one part both ways: `python3 Workflow_and_Traceability/build_interdependencies.py --trace protocol-testing:modbus-rtu`

## Programming languages

### General and firmware languages

| Name | Where it is found | Depends on | Skill |
|---|---|---|---|
| Python | Tools, gateways, data and AI | C, C++, Rust | [**Done**](./Programming_Languages/python-security-defect-testing) |
| C | Protocol stacks, controller runtimes, operating systems and the Python interpreter | Assembly | [**Done**](./Programming_Languages/c-security-defect-testing) |
| SQL | Historians, recipes, alarms and batch records | C, C++ | [**Done**](./Programming_Languages/sql-security-defect-testing) |
| C++ | HMI, engineering tools, protocol libraries and AI runtimes | C, Assembly | [**Done**](./Programming_Languages/cpp-security-defect-testing) |
| Java | SCADA servers, gateways, building systems and Android tools | C, C++ | [**Done**](./Programming_Languages/java-security-defect-testing) |
| JavaScript, TypeScript and Node.js | Web HMI, Node-RED flows, cloud functions and tool servers of AI agents. TypeScript becomes JavaScript before it runs, so one skill covers both | C++, C | [**Done**](./Programming_Languages/javascript-security-defect-testing) |
| C# and .NET | HMI, historians, OPC and Windows engineering tools | C++ | [**Done**](./Programming_Languages/csharp-security-defect-testing) |
| Visual Basic and VBA | HMI scripts and engineering spreadsheets | C++, Windows | [**Done**](./Programming_Languages/visual-basic-security-defect-testing) |
| Shell and PowerShell | Maintenance, install and startup scripts | C, C# and .NET | [**Done**](./Programming_Languages/shell-powershell-security-defect-testing) |
| Go | Cloud agents, brokers and gateways | C, Assembly | [**Done**](./Programming_Languages/go-security-defect-testing) |
| Kotlin | Android operator, commissioning and maintenance apps, shared code for phones, and services | Java, C | [**Done**](./Programming_Languages/kotlin-security-defect-testing) |
| Assembly | Boot code, drivers, interrupt handlers and firmware | Hardware | Coming |
| Rust | Newer drivers, gateways and Python extensions | C, Assembly | Coming |
| Objective-C | Older iOS and macOS operator apps | C, Assembly | Coming |
| Swift | iOS and macOS operator apps | C, Objective-C | Coming |
| R | Process statistics and quality analysis | C, C++ | Coming |
| VHDL and Verilog | FPGA logic in relays, drives and controllers | Hardware | Coming |

## Control logic

### IEC 61131-3 logic languages

| Name | Where it is found | Depends on | Skill |
|---|---|---|---|
| Ladder Diagram (LD) | Graphical | C, C++, Assembly, Windows, Linux, VxWorks, QNX, Windows CE and Windows Embedded Compact, FreeBSD | Coming |
| Function Block Diagram (FBD) | Graphical | C, C++, Assembly, Windows, Linux, VxWorks, QNX, Windows CE and Windows Embedded Compact, FreeBSD | Coming |
| Structured Text (ST) | Textual | C, C++, Assembly, Windows, Linux, VxWorks, QNX, Windows CE and Windows Embedded Compact, FreeBSD | Coming |
| Sequential Function Chart (SFC) | Structures the other languages into steps | C, C++, Assembly, Windows, Linux, VxWorks, QNX, Windows CE and Windows Embedded Compact, FreeBSD | Coming |
| Instruction List (IL) | Textual, close to assembly. Removed from the 2025 edition of the standard, still running in older controllers | C, C++, Assembly, Windows, Linux, VxWorks, QNX, Windows CE and Windows Embedded Compact, FreeBSD | Coming |

### Related logic

| Name | Where it is found | Depends on | Skill |
|---|---|---|---|
| IEC 61499 function blocks | Event-driven, distributed control | C++, Java, Structured Text, Windows, Linux | Coming |
| Vendor function blocks and libraries | Often locked, so the source may not be visible | Ladder Diagram, Function Block Diagram, Structured Text, C | Coming |
| Safety logic (SIS and safety PLC) | Functional safety rules apply. Tested on real equipment in labs, spares, FAT, SAT, pre-production and approved windows, never in running production | Ladder Diagram, Function Block Diagram, Structured Text, C, Linux, VxWorks, QNX | [**Done**](./Engineering_References/safety-systems-testing) |

## Operating systems

Most programs and many controller runtimes on this page run on one of these, and take over its weaknesses. Each skill covers old versions as well as current ones: start and signature of the system, accounts and rights, services and open ports, drivers, updates and the way back, logs, clock, remote access, storage, and what happens when it restarts, fills up or loses the network.

### General operating systems

| Name | Where it is found | Built from | Runs on it, as far as listed here | Makers below | Skill |
|---|---|---|---|---|---|
| Linux (embedded and real-time versions, too) | Gateways, edge computers, switches, soft PLCs, servers and containers. Each maker builds its own | C, Assembly, Rust, Shell and PowerShell | Ladder Diagram, Function Block Diagram, Structured Text, Sequential Function Chart, Instruction List, IEC 61499 function blocks, Safety logic, Android, KVM and QEMU, VirtualBox, Xen, Docker and Podman, Kubernetes, Edge app platforms, Virtual and software PLCs, Firmware emulators, Drives and motor starters, Protective relays and meters, HMI panels and operator tablets, Gateways and protocol converters, Radios, modems and antennas, Cameras and access control, USB devices and engineering laptops, UPS, PDU and power supplies, Ignition Gateway Network, BACnet/IP and MS/TP, Metasys N2, SSH and SFTP, File sharing, Remote desktop, Central login, Syslog, Database connections, Container control | B&R, Beckhoff, Bosch Rexroth, CODESYS, Emerson, Johnson Controls, Moxa, Opto 22, Phoenix Contact, SEL, Siemens, WAGO | Coming |
| Windows (desktop, server and IoT) | HMI, SCADA and historian servers, engineering computers and panel PCs. Older versions, too. Windows IoT Enterprise is Windows with longer support, so it stands here and not with the real-time systems | C, C++, Assembly, C# and .NET, Shell and PowerShell | Visual Basic and VBA, Ladder Diagram, Function Block Diagram, Structured Text, Sequential Function Chart, Instruction List, IEC 61499 function blocks, Hyper-V, VirtualBox, Docker and Podman, Virtual and software PLCs, Controller and HMI emulators, HMI panels and operator tablets, USB devices and engineering laptops, Handheld communicators and calibrators, Beckhoff ADS and AMS, Yokogawa CENTUM and ProSafe-RS services, OPC DA and Classic, AVEVA SuiteLink, Rockwell FactoryTalk services, Ignition Gateway Network, File sharing, Remote desktop, Central login, Windows remote management, Database connections, Container control | B&R, Beckhoff, CODESYS, Mitsubishi Electric, Omron, Rockwell, SEL, Siemens | Coming |
| FreeBSD | Industrial PCs with TwinCAT/BSD, and switches, routers and firewalls. Makers often give it their own name | C, C++, Assembly, Shell and PowerShell | Ladder Diagram, Function Block Diagram, Structured Text, Sequential Function Chart, Instruction List, Real-time and embedded hypervisors, Beckhoff ADS and AMS, SSH and SFTP | Beckhoff, Juniper | Coming |
| macOS | Laptops of engineers and offices that reach the plant, and operator apps | C, C++, Assembly, Objective-C, Swift, Shell and PowerShell | VirtualBox, USB devices and engineering laptops | None found yet | Coming |

### Mobile operating systems

| Name | Where it is found | Built from | Runs on it, as far as listed here | Makers below | Skill |
|---|---|---|---|---|---|
| Android | Handhelds, operator panels and tablets, also for areas with explosion risk, and phones with commissioning apps. Built on the Linux kernel, and each maker changes it | Linux, C, C++, Java, Kotlin | HMI panels and operator tablets, Handheld communicators and calibrators | ACD Elektronik, ecom, Honeywell, Siemens | Coming |
| iOS and iPadOS | Phones and tablets with operator and commissioning apps | C, C++, Assembly, Objective-C, Swift | HMI panels and operator tablets, Handheld communicators and calibrators | Siemens | Coming |

## Real-time operating systems

They run inside of devices, often without a name on the label. Each skill covers old versions as well as current ones: tasks and priorities, interrupts, time limits, stack and memory protection, watchdog, network stack, debug access, start and update of the image, and what the outputs do when a task stops. Ask the maker which system and version is inside.

### Commercial real-time systems

| Name | Where it is found | Built from | Runs on it, as far as listed here | Makers below | Skill |
|---|---|---|---|---|---|
| VxWorks | Wind River. Controllers, I/O adapters, relays and network devices. Versions 5 and 6 still run | C, C++, Assembly | Ladder Diagram, Function Block Diagram, Structured Text, Sequential Function Chart, Instruction List, Safety logic, Drives and motor starters, Remote I/O modules, Protective relays and meters, Gateways and protocol converters, Radios, modems and antennas | ABB, B&R, Belden, CODESYS, Emerson, Mitsubishi Electric, Rockwell, Schneider Electric, Siemens | Coming |
| QNX | BlackBerry. Building controllers of several makers, industrial controllers, HMI, vehicles and medical devices. QNX 4 and 6 still run | C, C++, Assembly | Ladder Diagram, Function Block Diagram, Structured Text, Sequential Function Chart, Instruction List, Safety logic, HMI panels and operator tablets, BACnet/IP and MS/TP, Niagara Fox, Foxs and oBIX | CODESYS, GE Vernova, Omron, Tridium | Coming |
| Windows CE and Windows Embedded Compact | Microsoft. HMI panels, handhelds and smaller controllers. Support ended in October 2023, and devices still run it | C, C++, Assembly, C# and .NET | Ladder Diagram, Function Block Diagram, Structured Text, Sequential Function Chart, Instruction List, HMI panels and operator tablets, Handheld communicators and calibrators, Beckhoff ADS and AMS, BACnet/IP and MS/TP, Metasys N2 | Beckhoff, Johnson Controls, Rockwell, Siemens | Coming |
| Nucleus | Siemens, before that Mentor Graphics. Building controllers, most of those found in public from Siemens itself, and medical devices. Discontinued in November 2023, and devices still run it | C, C++, Assembly | BACnet/IP and MS/TP, Siemens APOGEE P2 and FLN | Siemens | Coming |
| INTEGRITY | Green Hills Software. Aviation, vehicles, medical and industrial devices | C, C++, Assembly | None listed. Ask the maker of the device | None found yet | Coming |
| PikeOS | SYSGO. Also a hypervisor. Aviation, space, rail, vehicles and industrial automation | C, C++, Assembly | None listed. Ask the maker of the device | None found yet | Coming |
| LynxOS | Lynx Software Technologies. Aviation, defense, industrial control and communication | C, C++, Assembly | None listed. Ask the maker of the device | None found yet | Coming |

### Open source real-time systems

| Name | Where it is found | Built from | Runs on it, as far as listed here | Makers below | Skill |
|---|---|---|---|---|---|
| FreeRTOS | Sensors, small controllers and IoT devices. Each maker has its own copy, often an old one | C, Assembly | Sensors and transmitters, Valves, actuators and positioners, Drives and motor starters, Remote I/O modules, Protective relays and meters, Gateways and protocol converters, UPS, PDU and power supplies, Thread and Matter, LoRaWAN, Bluetooth GATT profiles | None found yet | Coming |
| ThreadX | Eclipse Foundation, before that Microsoft Azure RTOS and Express Logic. Sensors, radio modules and IoT devices | C, Assembly | Sensors and transmitters | None found yet | Coming |
| Zephyr | Sensors, radio modules and IoT devices | C, Assembly | Sensors and transmitters, Thread and Matter, LoRaWAN, Bluetooth GATT profiles | None found yet | Coming |
| RTEMS | Space, research and industrial controllers | C, C++, Assembly | None listed. Ask the maker of the device | None found yet | Coming |

### Who uses which system

What makers and advisories say in public, looked up in December 2026. Another version, module or order option can run something else, so ask the maker which system and version is inside. A maker or system that is not here is unknown, and not clean.

Some devices run two systems side by side. Then both skills are needed, and also a look at the way between them: shared memory, virtual network, shared drives, who can restart whom, and whether control goes on while the other one is updated, attacked or gone.

Linux with the real-time patch does the job of a real-time operating system in many controllers. It keeps one skill, Linux. Where a device below uses it to run the control program, the checks for real-time systems apply as well: priorities, time limits, what else may take time from the control task, watchdog, and what the outputs do when that task stops.

Many makers build their own system, or give a known one their own name, such as SEL Blueframe, SEL Linux, HiOS or Junos OS, and nobody has a full list of them. Find out what it is based on, and use the skill of that base. If it does the control work, the checks for real-time systems apply, whatever its name is. If nobody can say what it is based on, that is a finding, and the questions go to the maker.

| Maker | Product | Runs | Side by side | More | Source |
|---|---|---|---|---|---|
| ABB | AC 800M and AC 800M HI (safety), Melody PM 877 | VxWorks |  |  | [1](https://hvac.yodify.com/Documentation/Document/YjVeK/2PAA120481-A-en-SECURITY-WindRiver-VxWorks-IPNet-Vulnerabilities-impact-on-AC-800M.pdf), [2](https://library.e.abb.com/public/f626af884f204f74bd0e0cbc63e7cee6/7PAA000401_en_SECURITY_ADVISORY_Melody_Rack_PM877_Multiple_Vulnerabilities.pdf) |
| ABB | Relion 670, RTU500, REB500 and other grid products | VxWorks |  | Some versions | [1](https://www.securityweek.com/industrial-giants-respond-urgent11-vulnerabilities/amp/) |
| ACD Elektronik | M2Smart HMI5 and HMI10 | Android |  | Handheld operator panels for machines | [1](https://directindustry.com/prod/acd-elektronik-gmbh/product-71150-2720266.html), [2](https://directindustry.com/prod/acd-elektronik-gmbh/product-71150-2516509.html) |
| B&R | Automation Runtime on X20 and Automation PC | VxWorks |  | The runtime has its own name, and is based on VxWorks | [1](https://community.br-automation.com/t/the-os-behind-ar/3303) |
| B&R | Automation PC with B&R Hypervisor | VxWorks, Windows, Linux | **Yes** | Automation Runtime beside Windows or Linux | [1](https://www.br-automation.com/en/about-us/press-room/two-operating-systems-on-one-device-16-08-2017/) |
| Beckhoff | CX controllers and industrial PCs | Windows, Linux, FreeBSD, Windows CE and Windows Embedded Compact |  | One of them, as ordered. TwinCAT/BSD is based on FreeBSD | [1](https://www.beckhoff.com/en-au/products/ipc/software-and-tools/operating-systems/tabular-product-overview/), [2](https://beckhoff.com/en-en/products/ipc/software-and-tools/twincat-bsd/) |
| Belden | Hirschmann switches with HiOS, GarrettCom DX | VxWorks |  |  | [1](https://www.securityweek.com/industrial-giants-respond-urgent11-vulnerabilities/amp/) |
| Bosch Rexroth | ctrlX CORE, and drives with ctrlX OS | Linux |  | ctrlX OS is based on Ubuntu Core. Other makers use it, too | [1](https://canonical.com/blog/bosch-rexroth-adopts-ubuntu-core-and-snaps-for-app-based-ctrlx-automation-platform) |
| CODESYS | Control runtime inside of the controllers of many makers | Windows, Linux, VxWorks, QNX |  | The maker of the device chooses | [1](https://www.CODESYS.com/products/codesys-runtime/runtime-toolkit.html) |
| ecom | Tab-Ex 01 | Android |  | Tablet for areas with explosion risk | [1](https://www.ecom-ex.com/en-gb/products/discontinued/mobile-computing/tab-ex-zone-2/) |
| Emerson | PACSystems RX3i CPE400 and CPL410 | VxWorks, Linux | **Yes** | Control on VxWorks, PACEdge on Linux, with a hypervisor | [1](https://www.emerson.com/is/content/emerson/en/systems-and-software/programmable-logic-controllers/pacsystems-plcs/PACSystems-RX3i-CPE400-CPL410-Edge-Controller_Product_Data_Sheet.pdf) |
| GE Vernova | Mark VIe and Mark VIeS (safety) | QNX |  |  | [1](https://www.manualslib.com/manual/1822350/Ge-Mark-Vies.html?page=18), [2](https://Manualslib.com/manual/1822350/Ge-Mark-Vies.html?page=19) |
| Honeywell | CT37, CT47 and RT10A | Android |  | Handhelds and tablet for field work | [1](https://connect.na.panasonic.com/android) |
| Johnson Controls | Metasys SNE and NAE55-3 | Linux |  | Wind River Linux | [1](https://docs.johnsoncontrols.com/bas/r/Metasys/en-US/Metasys-System-Configuration-Guide/12.0/Technical-specifications-and-requirements/SNE-technical-specifications), [2](https://docs.johnsoncontrols.com/bas/r/Metasys/en-US/Metasys-System-Configuration-Guide/13.0.50/Technical-specifications-and-requirements/Technical-specifications) |
| Johnson Controls | Metasys NAE35, NAE45, NCE25 | Windows CE and Windows Embedded Compact, Linux |  | Windows CE 6.0 up to release 9.0.6, Linux from 9.0.7 | [1](https://docs.johnsoncontrols.com/bas/r/Metasys/en-US/Metasys-System-Configuration-Guide/13.0.50/Technical-specifications-and-requirements/Technical-specifications-NCE25-NAE35-and-NAE45-models) |
| Juniper | Switches, routers and firewalls with Junos OS | FreeBSD |  | Junos OS is based on FreeBSD, on some devices on version 6 | [1](https://juniper.net/documentation/en_US/junos/topics/concept/understanding-system-snapshot-freebsd.html) |
| Mitsubishi Electric | MELIPC MI5000 | VxWorks, Windows | **Yes** | Control on VxWorks, data on Windows | [1](https://www.mitsubishielectric.com/fa/products/edge/melipc/pmerit/mi5000/) |
| Moxa | Industrial computers of the V, VM and DRP series, ioThinx 4530 | Linux |  | Debian or Moxa Industrial Linux | [1](https://moxa.com/en/support/product-support/security-advisory/mpsa-263140-cve-2026-31431,-cve-2026-43284,-cve-2026-43500-copy-fail-and-dirty-frag-vulnerabilities-in-linux-kernel) |
| Omron | NY series IPC Machine Controller | QNX, Windows | **Yes** | Control on QNX, beside Windows | [1](https://assets.omron.com/m/199f1744447221b6/original/Case_Study_Omron_NY_Industrial_Computer_EN_201809_W5531-E01-pdf.pdf) |
| Opto 22 | groov EPIC | Linux, as a real-time system |  | With real-time extensions | [1](https://www.opto22.com/products/groov-epic-system/groov-epic-specs-and-features) |
| Phoenix Contact | PLCnext Control, safety controllers included | Linux, as a real-time system |  | Yocto Linux, real-time | [1](https://www.phoenixcontact.com/en-nz/products/plcnext-technology?p=3) |
| Rockwell | ControlLogix 5580, GuardLogix, CompactLogix 5370 and 5380, many EtherNet/IP modules, Compact 5000 I/O adapter, Kinetix 6200 and 6500 | VxWorks |  | The advisory names versions and catalog numbers | [1](https://www.rockwellautomation.com/es-co/trust-center/security-advisories/advisory.PN1494.html) |
| Rockwell | CompactLogix 5480 | VxWorks, Windows | **Yes** | Control on VxWorks, beside Windows 10 IoT Enterprise | [1](https://www.rockwellautomation.com/en-mde/products/hardware/programmable-controllers/compactlogix-5480-controllers.html), [2](https://www.rockwellautomation.com/es-co/trust-center/security-advisories/advisory.PN1494.html) |
| Rockwell | PanelView Plus 7 | Windows CE and Windows Embedded Compact, Windows |  | Standard: Windows CE 6.0. Performance: Windows 10 IoT Core | [1](https://www.rockwellautomation.com/en-nz/products/hardware/hmi/2711p-panelview-plus-7.html) |
| Schneider Electric | Communication modules of Modicon M580 and Quantum | VxWorks |  |  | [1](https://cisa.gov/news-events/ics-advisories/icsa-25-058-01) |
| SEL | Real-Time Automation Controllers (RTAC), such as SEL-3530, SEL-3530-4 and SEL-3555 | Linux, as a real-time system |  | SEL Linux, the maker's own, with real-time patches. Data sheets with a Linux 3.x kernel name the release Yellowstone | [1](https://selinc.com/api/download/107766/), [2](https://selinc.com/api/download/8273/) |
| SEL | Blueframe, on SEL-3350, SEL-3355 and SEL-3360 or as a virtual machine | Linux |  | The maker's own system, based on Linux. Applications run in containers and have to be signed. It is another system than the one of the RTAC | [1](https://selinc.com/software/wide-area-monitoring-system-wams/details/), [2](https://selinc.com/api/download/132766/), [3](https://manuals.plus/m/d8964e45aca1a3c8564ccea05db8ee26a82461f0651621edab5c8a3b0641c630.pdf) |
| SEL | Computing platforms SEL-3350, SEL-3355 and SEL-3360 without a system of SEL | Linux, Windows |  | As ordered | [1](https://selinc.com/products/3355/specs/), [2](https://selinc.com/api/download/133031/) |
| Siemens | APOGEE PXC, MBC and MEC, TALON TC, and older Desigo PXC such as PXC50-E.D and PXC100-E.D | Nucleus |  | Building controllers. APOGEE PXC and TALON TC were retired in March 2026, with support until February 2033 | [1](https://cert-portal.siemens.com/productcert/html/ssa-114589.html), [2](https://assets.ctfassets.net/17si5cpawjzf/4KWF5Ndd8QL9KzPaczYi7N/7dfcbc5e1f944e6a0b4f7c6d063e0e1f/APOGEE-TALON-Retirement-to-Desigo-PXC-A-Brochure_original.pdf) |
| Siemens | SIPROTEC 5 Ethernet modules, Power Meter 9410 and 9810 | VxWorks |  | Some versions | [1](https://www.securityweek.com/industrial-giants-respond-urgent11-vulnerabilities/amp/), [2](https://www.securityweek.com/siemens-says-power-meters-affected-urgent11-vulnerabilities/) |
| Siemens | S7-1500 Software Controller | Windows, Linux | **Yes** | Control beside Windows or Linux, on a real-time part of Siemens that is not on this list | [1](https://mall.industry.siemens.com/mall/en/in/Catalog/Products/10268311), [2](https://siemens.com/software-controller) |
| Siemens | Comfort Panels, and Unified Comfort Panels | Windows CE and Windows Embedded Compact, Linux |  | Comfort: Windows CE. Unified: Linux, based on Debian | [1](https://support.industry.siemens.com/cs/attachments/49313233/HWComfortPanelsenUS_en-US.pdf), [2](https://support.industry.siemens.com/forum/CN/en/post/1232241) |
| Siemens | Desigo PXC7.A and PXC5.A | Linux |  | Building controllers that follow those on Nucleus. For PXC7.A the maker lists the Linux kernel, for PXC5.A tools of Linux | [1](https://assets.new.siemens.com/siemens/assets/api/uuid:5826c3b6-396d-4e37-8d76-73b7eb632936/third-party-readme-oss-pxc7-e400-a-controller-mr1.pdf), [2](https://assets.ctfassets.net/17si5cpawjzf/79TFrM6l6ITt2deuyBWrVS/95dd4dc86de93cc4043e864df6dbe884/Readme_OSS_NGAA_PXC5_Controller_MR5.pdf) |
| Siemens | ABT Go, the commissioning app for Desigo controllers | Android, iOS and iPadOS |  | On the phone or tablet of the technician | [1](https://play.google.com/store/apps/details?id=com.siemens.abtgo&hl=en-us), [2](https://apps.apple.com/us/app/abt-go/id1293043551) |
| Tridium | Niagara on JACE 8000, also sold under other names | QNX |  |  | [1](https://community.se.com/t5/Building-Automation-Knowledge/Niagara-N4-15-does-not-support-JACE-8000-WiFi-radio/ta-p/506426) |
| WAGO | PFC200, Edge Controller 752-8303 | Linux, as a real-time system |  | With the real-time patch. WAGO names two systems for its devices, its own Linux and Debian, so ask which one is on the unit | [1](https://wago.com/au/automation-technology/discover-plcs/pfc200), [2](https://www.farnell.com/datasheets/3356525.pdf), [3](https://cdck-file-uploads-us1.s3.dualstack.us-west-2.amazonaws.com/flex016/uploads/wago/original/1X/d8556dcc8e308246be0c2c0758abbeaa966ca82f.pdf) |
| WAGO | Edge Computer | Linux |  | Debian | [1](https://www.wago.com/gb/products/automation/edge-devices) |

## Virtualization and containers

One computer does the work of many here, and its failure or its administrator reaches all of them at once. Each skill covers old versions as well as current ones: who can manage the host and what that opens, the border between guest and host and between guests, virtual networks that cross zones, containers with full rights or with the network and devices of the host, where images and templates come from and whether they are signed, secrets inside them, and backups. For control it also covers time: processor and memory shared with other work, missed cycles, clock, and what the outputs do when the host restarts, moves or updates a controller. A snapshot that is brought back also brings back an old program, old setpoints and an old user list. An emulator shows what it copies, not what the real device does, so its result is evidence for the program and not for the device.

### Hypervisors and virtual machines

| Name | Where it is found | Built from | Runs on | Works with | Makers below | Skill |
|---|---|---|---|---|---|---|
| VMware (ESXi, vCenter, Workstation and Fusion) | Servers and stations of DCS, SCADA and historians, engineering computers, and test systems | C, C++, Java, Python | The hardware itself | HTTP, REST and WebSocket, TLS and DTLS, SSH and SFTP, SNMP, Syslog, Central login | Honeywell, Siemens | Coming |
| Hyper-V | DCS and SCADA servers on Windows Server, and virtual machines on engineering computers | C, C++, Shell and PowerShell | Windows | Windows remote management, File sharing, Central login | Emerson, Phoenix Contact | Coming |
| KVM and QEMU (Proxmox VE, libvirt, and products built on KVM) | Edge servers, hyperconverged systems for control rooms, and virtual test labs. The hypervisors of Nutanix and Scale Computing are built on KVM | C, Shell and PowerShell | Linux | HTTP, REST and WebSocket, SSH and SFTP, Remote desktop | Honeywell, Rockwell | Coming |
| VirtualBox | Engineering laptops, training, test labs, and old engineering tools that need an old Windows | C, C++ | Windows, Linux, macOS | Remote desktop | None found yet | Coming |
| Xen (XenServer and XCP-ng) | Servers and thin client systems, and embedded computers | C | Linux | HTTP, REST and WebSocket, SSH and SFTP | None found yet | Coming |
| Real-time and embedded hypervisors | Control beside Windows or Linux on one industrial PC or controller. Siemens Hypervisor, RTS Hypervisor, TwinCAT/BSD Hypervisor, and those of real-time systems such as QNX, VxWorks and PikeOS | C, Assembly | The hardware itself, FreeBSD | None listed | B&R, Beckhoff, Emerson, Siemens | Coming |

### Containers and orchestration

| Name | Where it is found | Built from | Runs on | Works with | Makers below | Skill |
|---|---|---|---|---|---|---|
| Docker and Podman (images, registries, Compose and containerd) | Edge controllers, industrial PCs and gateways: Node-RED, Node.js, databases, brokers, protocol gateways, AI models and virtual PLCs | Go, C, Shell and PowerShell | Linux, Windows | Container control, HTTP, REST and WebSocket, TLS and DTLS, DNS and DHCP | Bosch Rexroth, CODESYS, Phoenix Contact, Schneider Electric, SEL, WAGO | Coming |
| Kubernetes (K3s, MicroK8s, MicroShift and OpenShift) | Many edge devices or virtual PLCs that are placed, updated and restarted from one place | Go, Shell and PowerShell | Docker and Podman, Linux | Container control, HTTP, REST and WebSocket, TLS and DTLS, DNS and DHCP | CODESYS | Coming |
| Edge app platforms (app stores, device management and snaps) | Siemens Industrial Edge, ctrlX OS and others that load apps of many makers onto one device beside the control program | Go, Python, JavaScript, TypeScript and Node.js | Docker and Podman, Linux | HTTP, REST and WebSocket, TLS and DTLS, MQTT and MQTT-SN | Bosch Rexroth, Siemens, WAGO | Coming |

### Virtual controllers

| Name | Where it is found | Built from | Runs on | Works with | Makers below | Skill |
|---|---|---|---|---|---|---|
| Virtual and software PLCs | The controller is software in a container, in a virtual machine, or beside Windows or Linux on an industrial PC. Fail-safe versions exist, too | C, C++ | Docker and Podman, Kubernetes, Hyper-V, Real-time and embedded hypervisors, Edge app platforms, Linux, Windows | Ladder Diagram, Function Block Diagram, Structured Text, Sequential Function Chart, Instruction List, IEC 61499 function blocks, Safety logic, OPC UA, PROFINET, EtherCAT, Modbus TCP | CODESYS, Emerson, Phoenix Contact, Schneider Electric, Siemens | Coming |

### Emulators and simulators

| Name | Where it is found | Built from | Runs on | Works with | Makers below | Skill |
|---|---|---|---|---|---|---|
| Firmware emulators (QEMU, Renode, Unicorn and Qiling) | Firmware of controllers, relays, meters and gateways runs on a computer for tests, without the device | C, Python, Assembly | KVM and QEMU, Linux | None listed | None found yet | Coming |
| Controller and HMI emulators | Test of programs before the site, training, and digital twins: FactoryTalk Logix Echo, Studio 5000 Logix Emulate, S7-PLCSIM Advanced, ctrlX CORE virtual, DeltaV Simulate and others | C++, C# and .NET | Windows | Ladder Diagram, Function Block Diagram, Structured Text, Sequential Function Chart, EtherNet/IP and CIP, Siemens S7comm and S7comm-Plus, OPC UA | Bosch Rexroth, Rockwell, Siemens | Coming |

### Who uses what

What makers say in public, looked up in December 2026. Another version or order option can use something else, so ask the maker or integrator. A product that is not here is unknown, and not clean. Beside these, many plants run DCS, SCADA and historian servers on a hypervisor that the integrator or the IT department chose. Ask for it, because it is often on no drawing.

| Maker | Product | Uses | More | Source |
|---|---|---|---|---|
| B&R | Automation PC with B&R Hypervisor | Real-time and embedded hypervisors | Automation Runtime beside Windows or Linux. Made with Real-Time Systems | [1](https://www.br-automation.com/en/about-us/press-room/two-operating-systems-on-one-device-16-08-2017/) |
| Beckhoff | TwinCAT/BSD Hypervisor | Real-time and embedded hypervisors | Windows or Linux in a virtual machine beside the control program. Linux containers run in such a machine | [1](https://www.beckhoff.com/en-gb/products/automation/twincat-bsd-hypervisor/) |
| Bosch Rexroth | ctrlX CORE with ctrlX OS | Edge app platforms, Docker and Podman, Controller and HMI emulators | Apps are snaps. The Container Engine app runs Docker images. There is a virtual ctrlX CORE for tests | [1](https://community.boschrexroth.com/ctrlx-os-store-apps-oc2pqqwn/post/ctrlx-automation---container-engine-ZUngpKh811KnaBg), [2](https://ubuntu.com/blog/bosch-rexroth-adopts-ubuntu-core-and-snaps-for-app-based-ctrlx-automation-platform) |
| CODESYS | Virtual Control SL and Virtual Safe Control SL | Virtual and software PLCs, Docker and Podman, Kubernetes | Containers with Docker or Podman on Linux with the real-time patch. Kubernetes and OpenShift can manage many of them | [1](https://us.codesys.com/products/runtime/virtual-control-sl/), [2](https://store.codesys.com/en/codesys-virtual-control.html) |
| Emerson | DeltaV with DeltaV Virtual Studio | Hyper-V | For test systems and for production. Some simulation products also run on VMware | [1](https://www.emerson.com/is/content/emerson/en/systems-and-software/deltav-distributed-control-system-dcs/product-data-sheets/documents/deltav-virtual-studio-for-hci.pdf) |
| Emerson | DeltaV IQ Controller | Virtual and software PLCs, Hyper-V | The controller runs in virtual machines, and a redundant pair on two servers | [1](https://www.emerson.com/is/content/emerson/en/systems-and-software/deltav-distributed-control-system-dcs/product-data-sheets/documents/deltav-iq-controller.pdf) |
| Emerson | PACSystems RX3i CPE400 and CPL410 | Real-time and embedded hypervisors | Control beside a Linux for apps, with a hypervisor between them | [1](https://www.emerson.com/is/content/emerson/en/systems-and-software/programmable-logic-controllers/pacsystems-plcs/PACSystems-RX3i-CPE400-CPL410-Edge-Controller_Product_Data_Sheet.pdf) |
| Honeywell | Experion PKS virtualization | VMware, KVM and QEMU | On VMware or Nutanix, as ordered. Ask which hypervisor runs on the unit | [1](https://process.honeywell.com/content/dam/process/en/documents/gated/hon-ia-hps-experion-virtualization-solutions-pin.pdf) |
| Phoenix Contact | Virtual PLCnext Control | Virtual and software PLCs, Docker and Podman, Hyper-V | A container after the OCI standard, on Linux and Windows | [1](https://www.phoenixcontact.com/en-il/events-and-news/news/virtual-plcnext-control-software-based-controller) |
| Rockwell | FactoryTalk Logix Echo, and Studio 5000 Logix Emulate for older controllers | Controller and HMI emulators | Copies ControlLogix and CompactLogix controllers, GuardLogix included, for tests and training | [1](https://www.rockwellautomation.com/en-ro/products/software/factorytalk/designsuite/logix-echo.html), [2](https://www.rockwellautomation.com/en-pl/docs/studio-5000-logix-designer/37-00/contents-ditamap/studio-5000-logix-designer/emulated-controller.html) |
| Rockwell | VersaVirtual Appliance Series D | KVM and QEMU | For PlantPAx and FactoryTalk, on Scale Computing or Nutanix. Ask which hypervisor runs on the unit | [1](https://literature.rockwellautomation.com/idc/groups/literature/documents/pp/gmsn-pp014_-en-p.pdf) |
| Schneider Electric | EcoStruxure Automation Expert Soft dPAC | Virtual and software PLCs, Docker and Podman | A container on Linux, or a program on Windows. The logic is IEC 61499 | [1](https://se.com/au/en/product-range-presentation/23643079-ecostruxure%E2%84%A2-automation-expert), [2](https://docs.rs-online.com/4cf2/A700000009346316.pdf) |
| SEL | Blueframe | Docker and Podman | Its applications run in containers. It also runs as a virtual machine | [1](https://selinc.com/api/download/132766/) |
| Siemens | SIMATIC S7-1500V, and the fail-safe S7-1500V F | Virtual and software PLCs, Edge app platforms | Delivered and managed as an app of Industrial Edge | [1](https://www.siemens.com/en-us/products/simatic/s7-1500v/), [2](https://www.arcweb.com/blog/siemens-launch-fail-safe-virtual-plc) |
| Siemens | SIMATIC S7-1500 Software Controller on industrial PCs | Virtual and software PLCs, Real-time and embedded hypervisors | Runs on the Siemens Hypervisor beside Windows or Linux, and goes on when that system restarts. Fail-safe versions exist | [1](https://assets.new.siemens.com/siemens/assets/api/uuid:f088231a33215e94cb4a9a0f39cd56dadfa765b0/dffa-b10006-03-7600-ws-simatic-s7-1500-software-controller-en.pdf), [2](https://mall.industry.siemens.com/mall/en/in/Catalog/Products/10268311) |
| Siemens | SIMATIC PCS 7 and WinCC on SIMATIC Virtualization as a Service | VMware | Preinstalled with VMware vSphere | [1](https://assets.new.siemens.com/siemens/assets/api/uuid:bac35269-39bb-4696-9659-23f778add24b/sivaas-presentation-en.pdf) |
| Siemens | S7-PLCSIM Advanced | Controller and HMI emulators | Copies S7-1500 and ET 200SP controllers for tests | [1](https://developer.siemens.com/s7-plcsim-advanced/overview.html) |
| WAGO | PFC200 and Edge Computer | Docker and Podman | Docker on the controller itself, for example for Node-RED | [1](https://www.wago.com/in/open-automation/modular-software/linux/docker), [2](https://wago.com/gb/edge-devices) |
| WAGO | Edge Controller 400 | Edge app platforms | With ctrlX OS and its apps | [1](https://wago.com/gb/edge-devices) |

## Peripherals

### Devices at the edge

| Name | Code it is commonly built from | Commonly runs on | Runs over | Works with | Skill |
|---|---|---|---|---|---|
| Sensors and transmitters | C, Assembly | FreeRTOS, Zephyr, ThreadX | 4-20 mA current loop | FOUNDATION Fieldbus, LoRaWAN, Zigbee, HART and HART-IP, IO-Link, WirelessHART, Modbus RTU and ASCII | Coming |
| Valves, actuators and positioners | C | FreeRTOS | None listed | HART and HART-IP, PROFIBUS DP and PA, FOUNDATION Fieldbus, Ladder Diagram | Coming |
| Drives and motor starters | C, VHDL and Verilog | Linux, FreeRTOS, VxWorks | None listed | Modbus TCP, PROFIBUS DP and PA, CAN and SAE J1939, EtherNet/IP and CIP, PROFINET, Modbus RTU and ASCII, FTP and TFTP | Coming |
| Remote I/O modules | C, VHDL and Verilog | VxWorks, FreeRTOS | None listed | Modbus TCP, PROFIBUS DP and PA, IO-Link, EtherNet/IP and CIP, PROFINET, EtherCAT, Ladder Diagram | Coming |
| Protective relays and meters | C, VHDL and Verilog | Linux, VxWorks, FreeRTOS | None listed | Modbus RTU and ASCII, Modbus TCP, Schneider ION, DNP3 and Secure Authentication, IEC 61850 MMS, IEC 61850 GOOSE and Sampled Values, SEL ASCII and RTAC, DLMS/COSEM metering, FTP and TFTP, Syslog | Coming |
| HMI panels and operator tablets | C++, C# and .NET, Visual Basic and VBA, Java, JavaScript, TypeScript and Node.js | Windows, Linux, Windows CE and Windows Embedded Compact, QNX, Android, iOS and iPadOS, Docker and Podman | USB, Wi-Fi, Bluetooth Low Energy | Modbus RTU and ASCII, Siemens S7comm and S7comm-Plus, BACnet/IP and MS/TP, OPC UA, EtherNet/IP and CIP, Modbus TCP, HTTP, REST and WebSocket, File sharing, Remote desktop, Windows remote management | Coming |
| Gateways and protocol converters | C, Python, Go | Linux, VxWorks, FreeRTOS, Docker and Podman, Edge app platforms | RS-485, Cellular LTE, 5G and private cellular, Wi-Fi | Modbus RTU and ASCII, BACnet/IP and MS/TP, DNP3 and Secure Authentication, EtherNet/IP and CIP, Serial device servers and gateways, Modbus TCP, MQTT and MQTT-SN, OPC UA, HTTP, REST and WebSocket, SNMP, SSH and SFTP, DNS and DHCP, Syslog, VPN, Container control | Coming |
| Radios, modems and antennas | C, Assembly | Linux, VxWorks | Cellular LTE, 5G and private cellular, Licensed VHF and UHF telemetry, Microwave point to point, Satellite, SMS | SNMP, VPN | Coming |
| Cameras and access control | C, C++ | Linux | Copper Ethernet, Wi-Fi, RFID and NFC | HTTP, REST and WebSocket | Coming |
| USB devices and engineering laptops | Shell and PowerShell, C# and .NET, Python | Windows, Linux, macOS | USB, RS-232 | SSH and SFTP, File sharing, Remote desktop, Windows remote management, Model Context Protocol | Coming |
| Handheld communicators and calibrators | C++, Java | Windows, Windows CE and Windows Embedded Compact, Android, iOS and iPadOS | Bluetooth Low Energy, USB | HART and HART-IP, FOUNDATION Fieldbus | Coming |
| UPS, PDU and power supplies | C | Linux, FreeRTOS | USB, RS-232, Copper Ethernet | Modbus RTU and ASCII, Modbus TCP, BACnet/IP and MS/TP, HTTP, REST and WebSocket, SNMP, Server management | Coming |

## Protocols

### Industrial automation and control

| Name | Code it is commonly built from | Commonly runs on | Runs over | Works with | Skill |
|---|---|---|---|---|---|
| Modbus TCP | C, C++, C# and .NET | None listed | Copper Ethernet, Fiber optic, Cellular LTE, 5G and private cellular, Wi-Fi | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Modbus RTU and ASCII | C, C++ | None listed | RS-485, RS-232, Licensed VHF and UHF telemetry | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| EtherNet/IP and CIP | C, C++ | None listed | Copper Ethernet, Fiber optic, Wi-Fi | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| PROFINET | C, C++ | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Siemens S7comm and S7comm-Plus | C, C++, C# and .NET | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| EtherCAT | C, C++ | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| PROFIBUS DP and PA | C, C++ | None listed | RS-485, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Schneider UMAS | C, C++ | None listed | Copper Ethernet, Fiber optic | Modbus TCP, Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Mitsubishi SLMP and MELSEC | C, C++ | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| CC-Link IE | C, C++ | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Omron FINS | C, C++ | None listed | Copper Ethernet, Fiber optic, RS-232 | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| FOUNDATION Fieldbus | C, C++ | None listed | Copper Ethernet, 4-20 mA current loop | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Emerson SRTP and EGD | C, C++ | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| B&R ANSL and INA | C, C++ | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text, SNMP | Coming |
| Koyo K-sequence, DirectNET and ECOM | C, C++ | None listed | RS-232, RS-485, Copper Ethernet | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Ethernet POWERLINK, openSAFETY and X2X | C, C++ | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Allen-Bradley CSP (PLC-5, SLC 500) | C, C++ | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Beckhoff ADS and AMS | C, C++, C# and .NET | Windows, Windows CE and Windows Embedded Compact, FreeBSD | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| CANopen | C, C++ | None listed | CAN bus wiring | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| IO-Link | C, C++ | None listed | Copper Ethernet | Ladder Diagram, Function Block Diagram, Structured Text, HTTP, REST and WebSocket | Coming |
| ProConOS runtime | C, C++ | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Red Lion Crimson | C, C++ | None listed | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Yokogawa CENTUM and ProSafe-RS services | C, C++ | Windows | Copper Ethernet, Fiber optic | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| CIP Security | C, C++ | None listed | Copper Ethernet, Fiber optic | EtherNet/IP and CIP, TLS and DTLS | Coming |

### Functional safety

| Name | Code it is commonly built from | Commonly runs on | Runs over | Works with | Skill |
|---|---|---|---|---|---|
| CIP Safety | C, C++ | None listed | Copper Ethernet, Fiber optic | EtherNet/IP and CIP, Safety logic | Coming |
| PROFIsafe | C, C++ | None listed | Copper Ethernet, Fiber optic, RS-485 | PROFINET, PROFIBUS DP and PA, Safety logic | Coming |
| TriStation | C, C++ | None listed | Copper Ethernet, Fiber optic | Safety logic | Coming |

### Supervisory and IIoT

| Name | Code it is commonly built from | Commonly runs on | Runs over | Works with | Skill |
|---|---|---|---|---|---|
| OPC UA | C, C++, Java, JavaScript, TypeScript and Node.js, C# and .NET | None listed | Copper Ethernet, Fiber optic, Wi-Fi, Cellular LTE, 5G and private cellular | TLS and DTLS, HTTP, REST and WebSocket, DNS and DHCP | Coming |
| OPC DA and Classic (DCOM) | C++, C# and .NET, Visual Basic and VBA | Windows | Copper Ethernet, Fiber optic | Central login | Coming |
| MQTT and MQTT-SN | C, Java, JavaScript, TypeScript and Node.js, Python, C# and .NET | None listed | Copper Ethernet, Fiber optic, Wi-Fi, Cellular LTE, 5G and private cellular, Satellite | TLS and DTLS | Coming |
| Sparkplug B | Java, Python, C++ | None listed | Copper Ethernet, Fiber optic, Cellular LTE, 5G and private cellular | MQTT and MQTT-SN | Coming |
| AVEVA SuiteLink | C++, C# and .NET | Windows | Copper Ethernet, Fiber optic | Database connections | Coming |
| Rockwell FactoryTalk services | C++, C# and .NET | Windows | Copper Ethernet, Fiber optic | Central login, Database connections | Coming |
| Ignition Gateway Network | Java, Python, SQL | Windows, Linux | Copper Ethernet, Fiber optic | TLS and DTLS, HTTP, REST and WebSocket, Central login, Database connections | Coming |
| AMQP | Java, C | None listed | Copper Ethernet, Fiber optic | TLS and DTLS | Coming |
| CoAP and LwM2M | C | None listed | Cellular LTE, 5G and private cellular, IEEE 802.15.4, Copper Ethernet | TLS and DTLS | Coming |

### Power and substation

| Name | Code it is commonly built from | Commonly runs on | Runs over | Works with | Skill |
|---|---|---|---|---|---|
| DNP3 and Secure Authentication | C, C++ | None listed | Copper Ethernet, Fiber optic, RS-232, RS-485, Licensed VHF and UHF telemetry, Cellular LTE, 5G and private cellular, Microwave point to point | None listed | Coming |
| IEC 60870-5-104 | C, C++ | None listed | Copper Ethernet, Fiber optic, Cellular LTE, 5G and private cellular | None listed | Coming |
| IEC 61850 MMS | C, C++ | None listed | Copper Ethernet, Fiber optic | None listed | Coming |
| IEC 61850 GOOSE and Sampled Values | C, C++ | None listed | Copper Ethernet, Fiber optic | None listed | Coming |
| IEC 60870-5-101 | C, C++ | None listed | RS-232, RS-485, Dial-up and leased line, Licensed VHF and UHF telemetry | None listed | Coming |
| ICCP and TASE.2 | C, C++ | None listed | Copper Ethernet, Fiber optic, Dial-up and leased line | IEC 61850 MMS | Coming |
| IEC 62351 | C, C++ | None listed | Copper Ethernet, Fiber optic | TLS and DTLS, DNP3 and Secure Authentication, IEC 60870-5-104, IEC 61850 MMS, IEC 61850 GOOSE and Sampled Values | Coming |
| DLMS/COSEM metering | C, C++ | None listed | RS-485, Power line carrier, Cellular LTE, 5G and private cellular, Copper Ethernet | None listed | Coming |
| Schneider ION | C, C++ | None listed | Copper Ethernet, RS-485 | None listed | Coming |
| SEL ASCII and RTAC | C, C++ | None listed | RS-232, Copper Ethernet | HTTP, REST and WebSocket, Telnet | Coming |

### Building automation

| Name | Code it is commonly built from | Commonly runs on | Runs over | Works with | Skill |
|---|---|---|---|---|---|
| BACnet/IP and MS/TP | C, C++, Java | Nucleus, QNX, Linux, Windows CE and Windows Embedded Compact | Copper Ethernet, RS-485 | Ladder Diagram, Function Block Diagram, Structured Text | Coming |
| Niagara Fox, Foxs and oBIX | Java | QNX | Copper Ethernet, Fiber optic | TLS and DTLS, HTTP, REST and WebSocket | Coming |
| BACnet/SC | C, C++, Java | None listed | Copper Ethernet, Fiber optic | TLS and DTLS, BACnet/IP and MS/TP, HTTP, REST and WebSocket | Coming |
| KNX | C, C++ | None listed | RS-485, Copper Ethernet, Sub-GHz ISM and LoRa, Power line carrier | None listed | Coming |
| LonWorks | C, C++ | None listed | RS-485, Power line carrier, Copper Ethernet | None listed | Coming |
| Metasys N2 | C, C++ | Linux, Windows CE and Windows Embedded Compact | RS-485 | None listed | Coming |
| Siemens APOGEE P2 and FLN | C, C++ | Nucleus | RS-485, Copper Ethernet | None listed | Coming |

### Field, process and machine

| Name | Code it is commonly built from | Commonly runs on | Runs over | Works with | Skill |
|---|---|---|---|---|---|
| HART and HART-IP | C, C++ | None listed | 4-20 mA current loop, Copper Ethernet | None listed | Coming |
| Automatic tank gauges | C, C++ | None listed | RS-232, Copper Ethernet, Cellular LTE, 5G and private cellular | None listed | Coming |
| WirelessHART | C, C++ | None listed | IEEE 802.15.4 | HART and HART-IP | Coming |
| ISA100.11a | C, C++ | None listed | IEEE 802.15.4 | None listed | Coming |
| CAN and SAE J1939 | C, C++ | None listed | CAN bus wiring | None listed | Coming |
| Genset serial (PCCNet, MDEC) | C, C++ | None listed | RS-485, CAN bus wiring | None listed | Coming |
| SY/MAX and monitor buses | C, C++ | None listed | RS-422, RS-485 | None listed | Coming |
| Emerson ROC Plus | C, C++ | None listed | RS-232, RS-485, Cellular LTE, 5G and private cellular, Licensed VHF and UHF telemetry, Copper Ethernet | None listed | Coming |

### IoT radio protocols

| Name | Code it is commonly built from | Commonly runs on | Runs over | Works with | Skill |
|---|---|---|---|---|---|
| Zigbee | C | None listed | IEEE 802.15.4 | None listed | Coming |
| Thread and Matter | C, C++ | Zephyr, FreeRTOS | IEEE 802.15.4, Wi-Fi, Copper Ethernet | DNS and DHCP | Coming |
| Z-Wave | C | None listed | Sub-GHz ISM and LoRa | None listed | Coming |
| LoRaWAN | C, Go | Zephyr, FreeRTOS | Sub-GHz ISM and LoRa | HTTP, REST and WebSocket | Coming |
| Bluetooth GATT profiles | C, Java, Swift | Zephyr, FreeRTOS | Bluetooth Low Energy | None listed | Coming |

### Network and shared

| Name | Code it is commonly built from | Commonly runs on | Runs over | Works with | Skill |
|---|---|---|---|---|---|
| TLS and DTLS | C, Assembly | None listed | Copper Ethernet, Fiber optic, Wi-Fi, Cellular LTE, 5G and private cellular | None listed | Coming |
| Media redundancy (DLR, MRP, PRP, HSR, RSTP) | C, C++ | None listed | Copper Ethernet, Fiber optic | SNMP | Coming |
| Time (NTP, PTP, IRIG-B) | C, C++ | None listed | Copper Ethernet, Fiber optic, GNSS timing and position, RS-485 | None listed | Coming |
| Discovery and addressing (LLDP, HiDiscovery, BOOTP, DCP) | C, C++ | None listed | Copper Ethernet, Fiber optic | None listed | Coming |
| Serial device servers and gateways | C, C++ | None listed | RS-232, RS-485, Copper Ethernet | SNMP, Telnet | Coming |

### IT protocols that these systems use

Only those that the parts on this page use. An IT protocol that no part uses does not belong here.

| Name | Where these systems use it | Used by | Built from and carried by | Skill |
|---|---|---|---|---|
| HTTP, REST and WebSocket | Web pages and APIs of controllers, HMI, gateways, IO-Link masters, Ignition, oBIX and BACnet/SC | VMware, KVM and QEMU, Xen, Docker and Podman, Kubernetes, Edge app platforms, HMI panels and operator tablets, Gateways and protocol converters, Cameras and access control, UPS, PDU and power supplies, IO-Link, OPC UA, Ignition Gateway Network, SEL ASCII and RTAC, Niagara Fox, Foxs and oBIX, BACnet/SC, LoRaWAN, Server management, Windows remote management, Container control, Model Context Protocol | C, C++, Java, JavaScript, TypeScript and Node.js, Python, C# and .NET, Visual Basic and VBA, TLS and DTLS, Copper Ethernet, Fiber optic, Wi-Fi, Cellular LTE, 5G and private cellular | Coming |
| SNMP | Status and settings of industrial switches, gateways, radios and UPS | VMware, Gateways and protocol converters, Radios, modems and antennas, UPS, PDU and power supplies, B&R ANSL and INA, Media redundancy, Serial device servers and gateways | C, C++, Copper Ethernet, Fiber optic, Cellular LTE, 5G and private cellular, Microwave point to point | Coming |
| SSH and SFTP | Service access and file transfer to controllers, gateways, switches and Linux devices | VMware, KVM and QEMU, Xen, Gateways and protocol converters, USB devices and engineering laptops | C, Go, Shell and PowerShell, Copper Ethernet, Fiber optic, Wi-Fi, Cellular LTE, 5G and private cellular, Linux, FreeBSD | Coming |
| Telnet | Service access to older controllers, relays, switches and serial device servers | SEL ASCII and RTAC, Serial device servers and gateways | C, Copper Ethernet, Fiber optic | Coming |
| FTP and TFTP | Firmware, logic, recipes and fault records of controllers, relays and drives | Drives and motor starters, Protective relays and meters | C, C++, Copper Ethernet, Fiber optic | Coming |
| DNS and DHCP | Names and addresses of devices, OPC UA servers, Matter and Thread devices, and cloud connections | Docker and Podman, Kubernetes, Gateways and protocol converters, OPC UA, Thread and Matter, Central login | C, Copper Ethernet, Fiber optic, Wi-Fi | Coming |
| File sharing (SMB and NFS) | Projects, historian exports and batch files on Windows and Linux, and the boot files of some controllers | Hyper-V, HMI panels and operator tablets, USB devices and engineering laptops | C, C# and .NET, Copper Ethernet, Fiber optic, Windows, Linux | Coming |
| Remote desktop (RDP and VNC) | Remote operation and support of HMI panels and engineering stations | KVM and QEMU, VirtualBox, HMI panels and operator tablets, USB devices and engineering laptops | C, C++, TLS and DTLS, Copper Ethernet, Fiber optic, Windows, Linux | Coming |
| Central login (LDAP, Kerberos and RADIUS) | Accounts and roles for HMI, SCADA, OPC, switches and remote access | VMware, Hyper-V, OPC DA and Classic, Rockwell FactoryTalk services, Ignition Gateway Network, Windows remote management | C, C++, Java, TLS and DTLS, DNS and DHCP, Copper Ethernet, Fiber optic, Windows, Linux | Coming |
| Syslog | Security and fault records of controllers, relays, gateways and switches | VMware, Protective relays and meters, Gateways and protocol converters | C, TLS and DTLS, Copper Ethernet, Fiber optic, Linux | Coming |
| Server management (IPMI and Redfish) | SCADA servers, historians, edge computers and data center equipment | UPS, PDU and power supplies | C, Python, HTTP, REST and WebSocket, TLS and DTLS, Copper Ethernet, Fiber optic | Coming |
| Windows remote management (WinRM and WMI) | Settings and checks of HMI, historian and engineering computers | Hyper-V, HMI panels and operator tablets, USB devices and engineering laptops | C++, C# and .NET, Shell and PowerShell, HTTP, REST and WebSocket, Central login, Copper Ethernet, Fiber optic, Windows | Coming |
| Database connections (SQL Server, Oracle, PostgreSQL and MySQL) | Historians, recipes, alarms and batch records | AVEVA SuiteLink, Rockwell FactoryTalk services, Ignition Gateway Network | SQL, C, C++, Java, C# and .NET, TLS and DTLS, Copper Ethernet, Fiber optic, Windows, Linux | Coming |
| VPN (IPsec, OpenVPN and WireGuard) | Remote support, and links between sites, substations and cellular gateways | Gateways and protocol converters, Radios, modems and antennas | C, TLS and DTLS, Copper Ethernet, Fiber optic, Wi-Fi, Cellular LTE, 5G and private cellular | Coming |
| Container control (Docker and Kubernetes) | How Docker, Podman and Kubernetes are controlled over the network, and how images are fetched: virtual controllers, edge gateways and OT applications. What runs inside, and how well it is kept apart, belongs to the skills under Virtualization and containers | Docker and Podman, Kubernetes, Gateways and protocol converters | Go, HTTP, REST and WebSocket, TLS and DTLS, Copper Ethernet, Fiber optic, Windows, Linux | Coming |
| Model Context Protocol (MCP) | AI agents that read from or act on engineering tools, data and devices | USB devices and engineering laptops | Python, JavaScript, TypeScript and Node.js, HTTP, REST and WebSocket, Copper Ethernet, Fiber optic | Coming |

## Conduits

### Wired

| Conduit | Protocols that use it | Skill |
|---|---|---|
| RS-232 | Modbus RTU and ASCII, Omron FINS, Koyo K-sequence, DirectNET and ECOM, DNP3 and Secure Authentication, IEC 60870-5-101, SEL ASCII and RTAC, Automatic tank gauges, Emerson ROC Plus, Serial device servers and gateways | Coming |
| RS-422 | SY/MAX and monitor buses | Coming |
| RS-485 | Modbus RTU and ASCII, PROFIBUS DP and PA, Koyo K-sequence, DirectNET and ECOM, PROFIsafe, DNP3 and Secure Authentication, IEC 60870-5-101, DLMS/COSEM metering, Schneider ION, BACnet/IP and MS/TP, KNX, LonWorks, Metasys N2, Siemens APOGEE P2 and FLN, Genset serial, SY/MAX and monitor buses, Emerson ROC Plus, Time, Serial device servers and gateways | Coming |
| 4-20 mA current loop | FOUNDATION Fieldbus, HART and HART-IP | Coming |
| Copper Ethernet | Modbus TCP, EtherNet/IP and CIP, PROFINET, Siemens S7comm and S7comm-Plus, EtherCAT, Schneider UMAS, Mitsubishi SLMP and MELSEC, CC-Link IE, Omron FINS, FOUNDATION Fieldbus, Emerson SRTP and EGD, B&R ANSL and INA, Koyo K-sequence, DirectNET and ECOM, Ethernet POWERLINK, openSAFETY and X2X, Allen-Bradley CSP, Beckhoff ADS and AMS, IO-Link, ProConOS runtime, Red Lion Crimson, Yokogawa CENTUM and ProSafe-RS services, CIP Security, CIP Safety, PROFIsafe, TriStation, OPC UA, OPC DA and Classic, MQTT and MQTT-SN, Sparkplug B, AVEVA SuiteLink, Rockwell FactoryTalk services, Ignition Gateway Network, AMQP, CoAP and LwM2M, DNP3 and Secure Authentication, IEC 60870-5-104, IEC 61850 MMS, IEC 61850 GOOSE and Sampled Values, ICCP and TASE.2, IEC 62351, DLMS/COSEM metering, Schneider ION, SEL ASCII and RTAC, BACnet/IP and MS/TP, Niagara Fox, Foxs and oBIX, BACnet/SC, KNX, LonWorks, Siemens APOGEE P2 and FLN, HART and HART-IP, Automatic tank gauges, Emerson ROC Plus, Thread and Matter, TLS and DTLS, Media redundancy, Time, Discovery and addressing, Serial device servers and gateways, HTTP, REST and WebSocket, SNMP, SSH and SFTP, Telnet, FTP and TFTP, DNS and DHCP, File sharing, Remote desktop, Central login, Syslog, Server management, Windows remote management, Database connections, VPN, Container control, Model Context Protocol | Coming |
| Single-pair Ethernet and Ethernet-APL | Used directly by devices | Coming |
| Fiber optic | Modbus TCP, EtherNet/IP and CIP, PROFINET, Siemens S7comm and S7comm-Plus, EtherCAT, PROFIBUS DP and PA, Schneider UMAS, Mitsubishi SLMP and MELSEC, CC-Link IE, Omron FINS, Emerson SRTP and EGD, B&R ANSL and INA, Ethernet POWERLINK, openSAFETY and X2X, Allen-Bradley CSP, Beckhoff ADS and AMS, ProConOS runtime, Red Lion Crimson, Yokogawa CENTUM and ProSafe-RS services, CIP Security, CIP Safety, PROFIsafe, TriStation, OPC UA, OPC DA and Classic, MQTT and MQTT-SN, Sparkplug B, AVEVA SuiteLink, Rockwell FactoryTalk services, Ignition Gateway Network, AMQP, DNP3 and Secure Authentication, IEC 60870-5-104, IEC 61850 MMS, IEC 61850 GOOSE and Sampled Values, ICCP and TASE.2, IEC 62351, Niagara Fox, Foxs and oBIX, BACnet/SC, TLS and DTLS, Media redundancy, Time, Discovery and addressing, HTTP, REST and WebSocket, SNMP, SSH and SFTP, Telnet, FTP and TFTP, DNS and DHCP, File sharing, Remote desktop, Central login, Syslog, Server management, Windows remote management, Database connections, VPN, Container control, Model Context Protocol | Coming |
| CAN bus wiring | CANopen, CAN and SAE J1939, Genset serial | Coming |
| USB | Used directly by devices | Coming |
| Power line carrier | DLMS/COSEM metering, KNX, LonWorks | Coming |
| Dial-up and leased line | IEC 60870-5-101, ICCP and TASE.2 | Coming |
| Board level: UART, SPI, I2C, JTAG, SWD | Used directly by devices | Coming |

### Radio (RF)

| Conduit | Protocols that use it | Skill |
|---|---|---|
| Wi-Fi | Modbus TCP, EtherNet/IP and CIP, OPC UA, MQTT and MQTT-SN, Thread and Matter, TLS and DTLS, HTTP, REST and WebSocket, SSH and SFTP, DNS and DHCP, VPN | Coming |
| Bluetooth Classic | Used directly by devices | Coming |
| Bluetooth Low Energy | Bluetooth GATT profiles | Coming |
| IEEE 802.15.4 | CoAP and LwM2M, WirelessHART, ISA100.11a, Zigbee, Thread and Matter | Coming |
| Sub-GHz ISM and LoRa | KNX, Z-Wave, LoRaWAN | Coming |
| Cellular LTE, 5G and private cellular | Modbus TCP, OPC UA, MQTT and MQTT-SN, Sparkplug B, CoAP and LwM2M, DNP3 and Secure Authentication, IEC 60870-5-104, DLMS/COSEM metering, Automatic tank gauges, Emerson ROC Plus, TLS and DTLS, HTTP, REST and WebSocket, SNMP, SSH and SFTP, VPN | Coming |
| SMS | Used directly by devices | Coming |
| Licensed VHF and UHF telemetry | Modbus RTU and ASCII, DNP3 and Secure Authentication, IEC 60870-5-101, Emerson ROC Plus | Coming |
| Microwave point to point | DNP3 and Secure Authentication, SNMP | Coming |
| Satellite | MQTT and MQTT-SN | Coming |
| RFID and NFC | Used directly by devices | Coming |
| GNSS timing and position | Time | Coming |

## Handoffs in use

| From | When | To | Because |
|---|---|---|---|
| `verification:independent` | failed, C- | `defect-testing:c` | A fix or finding that fails verification goes back to the skill it came from |
| `verification:independent` | failed, PY- | `defect-testing:python` | A fix or finding that fails verification goes back to the skill it came from |
| `verification:independent` | failed, shared-cause | `corrective-action:root-cause` | The same kind of claim failed more than once |
| `verification:independent` | verified, requirement | `validation:intended-use` | The requirement is met; now show that it fits the real use |
| `verification:independent` | security requirement | `requirement-testing:iec-62443` | The requirement needs a technical test at its security level |
| `verification:independent` | safety requirement | `logic-testing:safety-logic` | The safety function needs its own test |
| `verification:independent` | any | `orchestration:traceability` | The result goes on the POA&M, and the final review there closes the item |
| `remediation:pull-request` | any | `verification:independent` | The retest repeats the proof of the finding skill; independent verification looks in another way |
| `remediation:pull-request` | applied | `validation:intended-use` | The fix is in place; now show that the approved version runs there and the users can work |
| `orchestration:traceability` | final_review, closed, reopened | `validation:intended-use` | What was fixed, accepted, closed or came back is shown in real use |
| `verification:independent` | gap | `validation:intended-use` | A gap that stays open must cause no harm in this use |
| `validation:intended-use` | failed, C- | `defect-testing:c` | It does not work in real use, so it goes back to the skill it came from |
| `validation:intended-use` | failed, PY- | `defect-testing:python` | It does not work in real use, so it goes back to the skill it came from |
| `validation:intended-use` | fix, not planned | `verification:independent` | A fix, change or restored system is verified first, then validated |
| `validation:intended-use` | failed, fix | `remediation:pull-request` | It does not work for the users, so it needs another fix that a person approves |
| `validation:intended-use` | corrective action, incident, shared-cause | `corrective-action:root-cause` | The problem came back, something went wrong, or the same kind of claim failed more than once |
| `validation:intended-use` | change, emergency change, rollback | `quality-control:change` | Production changed; the change itself has to be under control |
| `validation:intended-use` | acceptance | `functional-acceptance:test` | FAT, SAT and UAT run the test sheets, and the results come back |
| `validation:intended-use` | validated, scenario | `operational-test:evaluation` | It worked in the case that was tried; now over time and under load |
| `validation:intended-use` | interface | `dynamic-testing:input-output` | A connection is new or changed, so its behavior is tested before users rely on it |
| `validation:intended-use` | attack, interface | `requirement-testing:iec-62443` | Security requirements are tested again at their level |
| `validation:intended-use` | attack | `intrusive-testing:v-and-v` | Show in an isolated environment that the way in is closed |
| `validation:intended-use` | weakness | `reference:cwe-cpe-cci` | Find out whether what runs is really affected |
| `validation:intended-use` | safety | `logic-testing:safety-logic` | A hazard, limit or safety function changed, so the function is tested again |
| `validation:intended-use` | use, people | `quality-assurance:process` | Other people, places or AI models do the work, so the process is looked at again |
| `validation:intended-use` | any | `orchestration:traceability` | Results, unapproved differences and new problems go on the POA&M |
| `verification:independent` | work of an AI | `quality-control:change` | The work of AI testers and reviewers is sampled, and measured with planted mistakes |
| `validation:intended-use` | work of an AI | `quality-control:change` | The work of AI testers and reviewers is sampled, and measured with planted mistakes |
| `orchestration:traceability` | fixed, final_review | `quality-control:change` | A fix on the POA&M becomes a lot that is on hold until it is released |
| `quality-control:change` | defect | `remediation:pull-request` | A defect in a change is corrected, and the lot is inspected again |
| `quality-control:change` | defect, C- | `defect-testing:c` | Secrets, leftovers and rule violations go to the skill of the language |
| `quality-control:change` | defect, PY- | `defect-testing:python` | Secrets, leftovers and rule violations go to the skill of the language |
| `quality-control:change` | event, shared-cause, signal, failed maintenance | `corrective-action:root-cause` | An event, a check that keeps failing, a process that moved or maintenance that failed has a cause |
| `quality-control:change` | released | `verification:independent` | A released change is verified independently |
| `quality-control:change` | released | `validation:intended-use` | What runs is compared with what was released, and shown to work for the users |
| `quality-control:change` | planted mistakes | `quality-assurance:process` | An AI that misses too many mistakes may lose its role |
| `quality-control:change` | any | `orchestration:traceability` | Defects, overdue debts and overdue maintenance go on the POA&M |
| `orchestration:traceability` | reopened, overdue, same weakness | `corrective-action:root-cause` | What came back, is late or keeps being found has a cause behind it |
| `corrective-action:root-cause` | approved action | `remediation:pull-request` | An approved action in code, logic or settings is made as a fix |
| `corrective-action:root-cause` | maintenance, check | `quality-control:change` | The task or check that would have prevented or found it is done from now on |
| `corrective-action:root-cause` | done | `verification:independent` | The actions are verified by somebody who did not take them |
| `corrective-action:root-cause` | done | `validation:intended-use` | On the planned dates, show that the problem stays away, elsewhere too, and that nothing got worse |
| `corrective-action:root-cause` | pattern | `quality-assurance:process` | What stands behind three cases or more is in the process, not in the cases |
| `corrective-action:root-cause` | security | `requirement-testing:iec-62443` | Which security requirement would have stopped it, and is it met everywhere? |
| `corrective-action:root-cause` | security | `reference:cwe-cpe-cci` | Which design rule was missing, and which earlier phase could have prevented it? |
| `corrective-action:root-cause` | safety | `logic-testing:safety-logic` | The safety function behind it, and the ones like it, are tested |
| `corrective-action:root-cause` | test a cause, C- | `defect-testing:c` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `corrective-action:root-cause` | test a cause, PY- | `defect-testing:python` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `corrective-action:root-cause` | any | `orchestration:traceability` | Each open case is an item on the POA&M |
| `reference:cwe-cpe-cci` | requirement | `verification:independent` | Somebody else shows that each design rule holds |
| `reference:cwe-cpe-cci` | use | `validation:intended-use` | What a missing rule would do to users is shown not to happen in real use |
| `reference:cwe-cpe-cci` | check, maintenance | `quality-control:change` | Each change is checked against the rules, and parts and references are kept up to date |
| `reference:cwe-cpe-cci` | pattern, missed | `corrective-action:root-cause` | Findings with the same missing rule get one corrective action, and so does a test that did not see one |
| `reference:cwe-cpe-cci` | safety | `logic-testing:safety-logic` | A rule on an element that touches safety is tested with its safety function |
| `reference:cwe-cpe-cci` | any | `orchestration:traceability` | Broken rules and affected parts are items on the POA&M |
| `reference:cwe-cpe-cci` | setting | `reference:controls-benchmarks` | The setting and control number for each rule |
| `reference:cwe-cpe-cci` | ai, practice | `engineering-check:plc-logic` | Rules for AI, applications and PLC logic that go further |
| `reference:cwe-cpe-cci` | security | `requirement-testing:iec-62443` | The component requirements that the rules name are tested |
| `quality-assurance:process` | design, order | `reference:cwe-cpe-cci` | The weaknesses to design out are known before work begins |
| `quality-assurance:process` | effort | `defect-testing:python` | The effort, the tester and what an AI may do are set before the test begins |
| `quality-assurance:process` | effort | `defect-testing:c` | The effort, the tester and what an AI may do are set before the test begins |
| `quality-assurance:process` | effort | `engineering-check:plc-logic` | The effort, the tester and what an AI may do are set before the test begins |
| `quality-assurance:process` | effort | `application-testing:api` | The effort, the tester and what an AI may do are set before the test begins |
| `quality-assurance:process` | effort | `ai-testing:models` | The effort, the tester and what an AI may do are set before the test begins |
| `quality-assurance:process` | effort | `ai-testing:agents` | The effort, the tester and what an AI may do are set before the test begins |
| `quality-assurance:process` | effort | `device-testing:iot` | The effort, the tester and what an AI may do are set before the test begins |
| `quality-assurance:process` | criterion, SELF, MOVED, UNMEASURED | `verification:independent` | Each criterion is a claim, and work without an independent test is tested by somebody else |
| `quality-assurance:process` | limits, GATE, overdue | `quality-control:change` | Limits, gates and dates come from the plan, and what is open holds the next release |
| `quality-assurance:process` | high effort | `validation:intended-use` | People have to keep the plant safe with it, also on a bad day |
| `quality-assurance:process` | critical miss, missed goal, change did not hold | `corrective-action:root-cause` | The process let it happen, so its cause is looked for |
| `quality-assurance:process` | any | `orchestration:traceability` | Findings about the process are on the same POA&M |
| `quality-assurance:process` | security criterion | `requirement-testing:iec-62443` | Security criteria need technical tests at the target level |
| `quality-assurance:process` | gate | `functional-acceptance:test` | FAT, SAT and UAT ask for the criteria and evidence of the plan |
| `quality-assurance:process` | criterion over time | `operational-test:evaluation` | Some criteria need time, load and real use |
| `verification:independent` | who verified | `quality-assurance:process` | Testers and reviewers are compared with roles and independence of the plan |
| `orchestration:traceability` | who fixed, tested and closed | `quality-assurance:process` | Each fix is compared with the roles and gates of the plan |
| `reference:controls-benchmarks` | change | `quality-control:change` | Exactly the approved change was made, and nothing else |
| `reference:controls-benchmarks` | change | `verification:independent` | Somebody else shows that the protection works now, and that the way back works |
| `reference:controls-benchmarks` | change, interface | `dynamic-testing:input-output` | The inputs and outputs that a setting touches still answer right and in time |
| `reference:controls-benchmarks` | change | `validation:intended-use` | People can still operate, maintain, get in during an emergency, and recover |
| `reference:controls-benchmarks` | safety | `logic-testing:safety-logic` | Safety functions near the change still act in their time |
| `reference:controls-benchmarks` | not approved, does not protect | `corrective-action:root-cause` | Why it could be changed without approval, or why a right setting does not protect |
| `reference:controls-benchmarks` | any | `orchestration:traceability` | The shared checks are on the POA&M, the punch list and the dashboard, and in the history |
| `reference:controls-benchmarks` | missing rule | `reference:cwe-cpe-cci` | The design rule that a control carries out |
| `reference:controls-benchmarks` | security | `requirement-testing:iec-62443` | The requirement that the control belongs to is tested as a whole |
| `reference:controls-benchmarks` | setting of the system | `os-testing:windows` | The benchmark says which setting. The skill of the system says what it does, and what breaks |
| `reference:controls-benchmarks` | setting of the system | `os-testing:linux` | The benchmark says which setting. The skill of the system says what it does, and what breaks |
| `reference:controls-benchmarks` | setting of the system | `os-testing:macos` | The benchmark says which setting. The skill of the system says what it does, and what breaks |
| `reference:controls-benchmarks` | setting of the system | `os-testing:freebsd` | The benchmark says which setting. The skill of the system says what it does, and what breaks |
| `reference:controls-benchmarks` | setting of the system | `os-testing:android` | The benchmark says which setting. The skill of the system says what it does, and what breaks |
| `reference:controls-benchmarks` | setting of the system | `os-testing:ios` | The benchmark says which setting. The skill of the system says what it does, and what breaks |
| `quality-control:change` | setting | `reference:controls-benchmarks` | The approved value is read from the system after the change |
| `remediation:pull-request` | setting | `reference:controls-benchmarks` | A fix that changes a setting brings the shared checks |
| `requirement-testing:iec-62443` | setting | `reference:controls-benchmarks` | The settings that carry out a requirement are read and tested |
| `requirement-testing:iec-62443` | 2.1, 3.5, 3.6, 7.2 | `engineering-check:plc-logic` | Limits, modes and the chosen state of each output are in the logic |
| `requirement-testing:iec-62443` | SAR, web page, API | `application-testing:api` | Each function with each role, on each way in |
| `requirement-testing:iec-62443` | EDR, NDR, border | `device-testing:iot` | Firmware, ports and zone borders are looked at in the device |
| `requirement-testing:iec-62443` | passed test, CLAIM | `verification:independent` | Somebody else repeats a part of the passed tests, and tries what a document only says |
| `requirement-testing:iec-62443` | SAFETY, zones | `validation:intended-use` | The protection has to work alone, whatever comes over a path |
| `requirement-testing:iec-62443` | ESSENTIAL, comes back | `corrective-action:root-cause` | Why could a security function stop the plant? |
| `requirement-testing:iec-62443` | gap | `reference:cwe-cpe-cci` | Which design would meet the requirement? |
| `requirement-testing:iec-62443` | open case | `functional-acceptance:test` | Open requirements belong into FAT and SAT |
| `requirement-testing:iec-62443` | 3.1, 3.5, 3.7, 7.1 | `dynamic-testing:input-output` | Wrong input, lost partners and load need a bench |
| `requirement-testing:iec-62443` | passed requirement | `intrusive-testing:v-and-v` | An attack case shows whether a passed requirement holds |
| `requirement-testing:iec-62443` | SL-A over time | `operational-test:evaluation` | A level gets lost in small steps while the plant runs |
| `requirement-testing:iec-62443` | criterion | `quality-assurance:process` | Each security criterion gets its result |
| `requirement-testing:iec-62443` | any | `orchestration:traceability` | Findings, measures and their end dates are on the same POA&M |
| `device-testing:iot` | requirement | `requirement-testing:iec-62443` | A device result counts for the level of its system and zone |
| `application-testing:api` | requirement | `requirement-testing:iec-62443` | A result of a program counts for the level of its system and zone |
| `engineering-check:plc-logic` | condition, logic | `verification:independent` | Somebody who did not build it tries to make each forbidden condition happen |
| `engineering-check:plc-logic` | people, screen, alarm, ai | `validation:intended-use` | People notice it in time, and can act |
| `engineering-check:plc-logic` | happens | `corrective-action:root-cause` | Why the logic, design or habit allowed it, and where else it does |
| `engineering-check:plc-logic` | correction | `quality-control:change` | The corrected logic is inspected before it is released |
| `engineering-check:plc-logic` | correction, setting | `reference:controls-benchmarks` | A correction is a change, with one list of shared checks |
| `engineering-check:plc-logic` | design, order | `reference:cwe-cpe-cci` | The design rule behind each condition, for what is bought and built next |
| `engineering-check:plc-logic` | any | `orchestration:traceability` | What can happen, shared protections and manual actions are on the POA&M |
| `engineering-check:plc-logic` | safety | `logic-testing:safety-logic` | Protections are tested with their safety program |
| `engineering-check:plc-logic` | interface, device | `dynamic-testing:input-output` | Each condition is tried on the running device, outside production |
| `engineering-check:plc-logic` | requirement | `requirement-testing:iec-62443` | The requirements behind the conditions are tested as a whole |
| `verification:independent` | failed, CPP- | `defect-testing:cpp` | A fix or finding that fails verification goes back to the skill it came from |
| `verification:independent` | failed, JAVA- | `defect-testing:java` | A fix or finding that fails verification goes back to the skill it came from |
| `validation:intended-use` | failed, CPP- | `defect-testing:cpp` | It does not work in real use, so it goes back to the skill it came from |
| `validation:intended-use` | failed, JAVA- | `defect-testing:java` | It does not work in real use, so it goes back to the skill it came from |
| `quality-control:change` | defect, CPP- | `defect-testing:cpp` | Secrets, leftovers and rule violations go to the skill of the language |
| `quality-control:change` | defect, JAVA- | `defect-testing:java` | Secrets, leftovers and rule violations go to the skill of the language |
| `corrective-action:root-cause` | test a cause, CPP- | `defect-testing:cpp` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `corrective-action:root-cause` | test a cause, JAVA- | `defect-testing:java` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `quality-assurance:process` | effort | `defect-testing:cpp` | The effort, the tester and what an AI may do are set before the test begins |
| `quality-assurance:process` | effort | `defect-testing:java` | The effort, the tester and what an AI may do are set before the test begins |
| `application-testing:api` | native | `defect-testing:cpp` | Memory and lifetime of native code in a client, server or driver |
| `application-testing:api` | java | `defect-testing:java` | Queries, files, stored objects and rights in the Java code of a server, gateway or Android app |
| `device-testing:iot` | firmware | `defect-testing:cpp` | Firmware in C++ |
| `device-testing:iot` | gateway, app | `defect-testing:java` | Gateway software, bundles and apps in Java |
| `logic-testing:safety-logic` | language:cpp | `defect-testing:cpp` | C++ in or around a safety function |
| `logic-testing:safety-logic` | language:java | `defect-testing:java` | Java that shows, bypasses or writes to a safety function |
| `engineering-check:plc-logic` | language:cpp | `defect-testing:cpp` | C++ modules in a controller, and HMI or SCADA programs that write to it |
| `engineering-check:plc-logic` | language:java | `defect-testing:java` | SCADA modules, gateways and apps in Java that write to a controller |
| `ai-testing:models` | runtime | `defect-testing:cpp` | The runtime that loads the model file and gives the answer to the plant |
| `dynamic-testing:input-output` | native | `defect-testing:cpp` | What really happened goes back to the finding in the code |
| `dynamic-testing:input-output` | java | `defect-testing:java` | What really happened goes back to the finding in the code |
| `verification:independent` | failed, SQL- | `defect-testing:sql` | A fix or finding that fails verification goes back to the skill it came from |
| `validation:intended-use` | failed, SQL- | `defect-testing:sql` | It does not work in real use, so it goes back to the skill it came from |
| `quality-control:change` | defect, SQL- | `defect-testing:sql` | Secrets, leftovers and rule violations go to the skill of the language |
| `corrective-action:root-cause` | test a cause, SQL- | `defect-testing:sql` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `quality-assurance:process` | effort | `defect-testing:sql` | The effort, the tester and what an AI may do are set before the test begins |
| `application-testing:api` | database | `defect-testing:sql` | Queries of the application, and the rights of its account |
| `engineering-check:plc-logic` | database | `defect-testing:sql` | Setpoints, recipes and commands that come out of a table |
| `ai-testing:agents` | database | `defect-testing:sql` | Statements that an agent writes, and the rights of its account |
| `dynamic-testing:input-output` | database | `defect-testing:sql` | What really happened goes back to the finding in the code |
| `corrective-action:root-cause` | event | `engineering-check:plc-logic` | Which condition that must never happen was missing on the list |
| `validation:intended-use` | turnover, change | `engineering-check:plc-logic` | What must never happen in real use |
| `functional-acceptance:test` | any | `engineering-check:plc-logic` | Acceptance also tries what must never happen |
| `functional-acceptance:test` | OPENGATE, REPEAT, punch list | `corrective-action:root-cause` | Why did it fail, and why did work go on? |
| `functional-acceptance:test` | passed check, SELF | `verification:independent` | Somebody else repeats a part of the passed checks |
| `functional-acceptance:test` | CHAIN, UAT, sheet | `validation:intended-use` | Results of the sheets, and whether the protection works alone in real use |
| `functional-acceptance:test` | criterion, SCOPE, DIFFER | `quality-assurance:process` | Each criterion gets its result, and somebody decides which one counts |
| `functional-acceptance:test` | BACKPORT, CHANGED, version | `quality-control:change` | What runs has to be the released version |
| `functional-acceptance:test` | 62443 | `requirement-testing:iec-62443` | A result of FAT is SL-C, and one of SAT is SL-A |
| `functional-acceptance:test` | CAP-02, COM-02 | `dynamic-testing:input-output` | Load and wrong input need a bench |
| `functional-acceptance:test` | SEC-08 | `intrusive-testing:v-and-v` | Attack cases are planned with the skill for them, and never on a part that is shipped without a retest |
| `functional-acceptance:test` | handover | `operational-test:evaluation` | Baseline, limits of use and conditions have to hold over time |
| `functional-acceptance:test` | any | `orchestration:traceability` | The punch list, its owners and dates are on the same POA&M |
| `application-testing:api` | test case | `functional-acceptance:test` | The cases are run at the factory and on site, with witness and punch list |
| `device-testing:iot` | test case | `functional-acceptance:test` | The cases are run at the factory and on site, with witness and punch list |
| `ai-testing:models` | test case | `functional-acceptance:test` | The cases are run at the factory and on site, with witness and punch list |
| `ai-testing:agents` | test case | `functional-acceptance:test` | The cases are run at the factory and on site, with witness and punch list |
| `engineering-check:plc-logic` | test case | `functional-acceptance:test` | What must never happen is tried at the device |
| `corrective-action:root-cause` | fix | `functional-acceptance:test` | The failed check is run again at its stage |
| `operational-test:evaluation` | any | `engineering-check:plc-logic` | Operation is tried with failures and in the worst moment |
| `operational-test:evaluation` | deficiency, UNSEEN, RESTART | `corrective-action:root-cause` | Why did it fail in real use, and where else? |
| `operational-test:evaluation` | measure, TOOSHORT, CLAIM | `verification:independent` | Somebody else calculates the important numbers again |
| `operational-test:evaluation` | NOTREAL, issue | `validation:intended-use` | Answers from real use, for the users and places that were meant |
| `operational-test:evaluation` | MOVED, GREW, criterion | `quality-assurance:process` | Criteria that need time get their result, and somebody decides which one counts |
| `operational-test:evaluation` | DRIFT, STALE, TUNED | `quality-control:change` | What runs has to be the released version, and changes end older data |
| `operational-test:evaluation` | DRIFT, survivable | `requirement-testing:iec-62443` | Drills and drift show whether the achieved level stays |
| `operational-test:evaluation` | EXPIRED, baseline | `functional-acceptance:test` | What was accepted, and does not hold in use, is tested again |
| `operational-test:evaluation` | load, failure | `dynamic-testing:input-output` | Load, failures and wrong input are planned here with place and permission, and carried out there |
| `operational-test:evaluation` | attack | `intrusive-testing:v-and-v` | Attack events are planned here with place and permission, and carried out there |
| `operational-test:evaluation` | any | `orchestration:traceability` | Findings and deficiencies are on the same POA&M, with owner and date |
| `dynamic-testing:input-output` | fail, flaky, WROTE, QUIET | `corrective-action:root-cause` | Why does it do that, and where else? |
| `dynamic-testing:input-output` | pass | `verification:independent` | Somebody else repeats a part of the passed cases |
| `dynamic-testing:input-output` | VERSION, OLDVERSION | `quality-control:change` | A result counts for the version that is released and in use |
| `dynamic-testing:input-output` | result | `requirement-testing:iec-62443` | What the product can do with wrong input, load and lost partners is a part of SL-C |
| `dynamic-testing:input-output` | result | `functional-acceptance:test` | Load and wrong input for the FAT sheet were run |
| `dynamic-testing:input-output` | result | `operational-test:evaluation` | Load and failure events were carried out, with their data |
| `dynamic-testing:input-output` | result, MISMATCH, MOVED | `engineering-check:plc-logic` | What must never happen was tried at the running device |
| `dynamic-testing:input-output` | result | `device-testing:iot` | Outputs, load and recovery were tried on a bench |
| `dynamic-testing:input-output` | any | `orchestration:traceability` | Findings, failed cases and shared checks are on the same POA&M |
| `corrective-action:root-cause` | cause, fix | `dynamic-testing:input-output` | A cause is repeated on purpose, with and without it, and its fix is tried with the same steps |
| `remediation:pull-request` | applied | `dynamic-testing:input-output` | The failed case, its neighbors and what the change touches run again |
| `ai-testing:models` | running | `dynamic-testing:input-output` | Frozen, shifted, missing and impossible inputs, with clock and output |
| `ai-testing:agents` | running | `dynamic-testing:input-output` | Late, doubled, swapped and missing answers of tools, and as many requests as an agent can make |
| `verification:independent` | interface | `dynamic-testing:input-output` | A claim about a running interface needs a run, with order, place and evidence |
| `corrective-action:root-cause` | fix | `operational-test:evaluation` | Only a test in real use closes a deficiency of operation |
| `engineering-check:plc-logic` | api, chain | `application-testing:api` | What the interface lets through before it reaches the controller |
| `engineering-check:plc-logic` | ai, chain | `ai-testing:models` | What the model answers before it becomes a setpoint, advice or code |
| `engineering-check:plc-logic` | ai, chain | `ai-testing:agents` | What the agent can start, write or download |
| `engineering-check:plc-logic` | device, chain | `device-testing:iot` | Whether the device behind a value can be trusted |
| `engineering-check:plc-logic` | runtime | `os-testing:linux` | Task times, restart and memory of the system under the controller runtime |
| `engineering-check:plc-logic` | runtime | `rtos-testing:vxworks` | Task times, restart and memory of the system under the controller runtime |
| `engineering-check:plc-logic` | runtime | `rtos-testing:qnx` | Task times, restart and memory of the system under the controller runtime |
| `engineering-check:plc-logic` | runtime | `rtos-testing:windows-ce` | Task times, restart and memory of the system under the controller runtime |
| `logic-testing:safety-logic` | any function | `engineering-check:plc-logic` | A safety function gets all conditions of the never list, too. Both skills belong together |
| `logic-testing:safety-logic` | case for real equipment | `dynamic-testing:input-output` | Votes, times, faults, resets, bypasses and final elements are tried on real equipment under an order that the functional safety person signs |
| `logic-testing:safety-logic` | FAT, SAT | `functional-acceptance:test` | The same cases go on the FAT and SAT sheet |
| `logic-testing:safety-logic` | problem | `corrective-action:root-cause` | Why could a safety function get into this state, and where else? |
| `logic-testing:safety-logic` | searched, tested | `verification:independent` | Somebody who did not do it repeats a part |
| `logic-testing:safety-logic` | people, proof test | `validation:intended-use` | Whether people know what to do, and the proof test can be done as written |
| `logic-testing:safety-logic` | ACC, COM, SEP | `requirement-testing:iec-62443` | Access, network and border of the safety zone are requirements with an ID |
| `logic-testing:safety-logic` | late proof test, assessment | `quality-assurance:process` | What has to be there before safety logic is loaded, and proof tests that are late |
| `logic-testing:safety-logic` | SIG, VAR, change | `quality-control:change` | What runs has to be the released and validated version |
| `logic-testing:safety-logic` | approved fix | `remediation:pull-request` | A fix comes only after the decision, and its cases are repeated |
| `logic-testing:safety-logic` | problem | `reference:cwe-cpe-cci` | The design rule that was missing |
| `logic-testing:safety-logic` | change near a function | `reference:controls-benchmarks` | A change of a shared network, clock or controller can touch a safety function |
| `logic-testing:safety-logic` | AIR | `ai-testing:agents` | What an agent can reach |
| `logic-testing:safety-logic` | AIR | `ai-testing:models` | Safety logic or a study that an AI wrote |
| `logic-testing:safety-logic` | COM, ACC, relay, gateway | `device-testing:iot` | Relays, gateways and switches around the function |
| `logic-testing:safety-logic` | AIR, SEP | `application-testing:api` | Interfaces that reach a safety system |
| `logic-testing:safety-logic` | SQL | `defect-testing:sql` | Values from tables that reach safety logic |
| `logic-testing:safety-logic` | language:python | `defect-testing:python` | Programs around a safety function |
| `logic-testing:safety-logic` | language:c | `defect-testing:c` | Native code in or around a safety function |
| `logic-testing:safety-logic` | long run | `operational-test:evaluation` | How the function and its people do over time |
| `logic-testing:safety-logic` | any | `orchestration:traceability` | Every problem is a safety item on the POA&M until the functional safety person decides |
| `application-testing:api` | safety | `logic-testing:safety-logic` | Interfaces that reach a safety system |
| `dynamic-testing:input-output` | protection | `logic-testing:safety-logic` | What really happened goes back to the function |
| `functional-acceptance:test` | protection, change | `logic-testing:safety-logic` | Which safety functions a change touches |
| `requirement-testing:iec-62443` | safety zone | `logic-testing:safety-logic` | Bypass, reset and force inside of the safety logic |
| `requirement-testing:iec-62443` | HDR | `os-testing:windows` | A host device is as strong as the system on it |
| `requirement-testing:iec-62443` | HDR | `os-testing:linux` | A host device is as strong as the system on it |
| `quality-assurance:process` | protection | `logic-testing:safety-logic` | Which assessment has to be there before safety logic is loaded |
| `quality-control:change` | safety | `logic-testing:safety-logic` | Which safety functions a change touches, and what has to be repeated |
| `remediation:pull-request` | safety | `logic-testing:safety-logic` | The safety cases that have to be repeated after a fix |
| `device-testing:iot` | PROTECT | `logic-testing:safety-logic` | The safety function behind a device |
| `application-testing:api` | control | `engineering-check:plc-logic` | What the call moves in the end, and what the controller checks |
| `application-testing:api` | ai | `ai-testing:models` | A model that answers through the interface |
| `application-testing:api` | agent | `ai-testing:agents` | Agents that call the interface as a tool |
| `application-testing:api` | device | `device-testing:iot` | Devices that send to it or are controlled by it |
| `ai-testing:models` | tools | `ai-testing:agents` | The model gets tools, rights and memory |
| `ai-testing:models` | interface | `application-testing:api` | Its answer goes into another program |
| `ai-testing:models` | control | `engineering-check:plc-logic` | Its answer becomes a setpoint, advice or logic |
| `ai-testing:models` | device | `device-testing:iot` | It runs on a device, or learns from its data |
| `ai-testing:agents` | any | `ai-testing:models` | The model that decides in the agent |
| `ai-testing:agents` | tool | `application-testing:api` | The tools are interfaces, with rights of their own |
| `ai-testing:agents` | control | `engineering-check:plc-logic` | It writes logic, setpoints or commands |
| `ai-testing:agents` | device | `device-testing:iot` | It controls or updates devices |
| `device-testing:iot` | control | `engineering-check:plc-logic` | Its value or command reaches control logic |
| `device-testing:iot` | cloud, app | `application-testing:api` | Its cloud, app and local interface |
| `device-testing:iot` | ai | `ai-testing:models` | A model runs on the device |
| `device-testing:iot` | agent | `ai-testing:agents` | An agent reads its data and names as text, or acts on its alarms |
| `application-testing:api` | any | `orchestration:traceability` | Findings and chains are on one POA&M |
| `ai-testing:models` | any | `orchestration:traceability` | Findings and chains are on one POA&M |
| `ai-testing:agents` | any | `orchestration:traceability` | Findings and chains are on one POA&M |
| `device-testing:iot` | any | `orchestration:traceability` | Findings and chains are on one POA&M |
| `application-testing:api` | condition | `verification:independent` | Somebody else tries to make it happen |
| `ai-testing:models` | condition | `verification:independent` | Somebody else tries to make it happen |
| `ai-testing:agents` | condition | `verification:independent` | Somebody else tries to make it happen |
| `device-testing:iot` | condition | `verification:independent` | Somebody else tries to make it happen |
| `application-testing:api` | design | `reference:cwe-cpe-cci` | The design rule behind each condition |
| `ai-testing:models` | design | `reference:cwe-cpe-cci` | The design rule behind each condition |
| `ai-testing:agents` | design | `reference:cwe-cpe-cci` | The design rule behind each condition |
| `device-testing:iot` | design | `reference:cwe-cpe-cci` | The design rule behind each condition |
| `application-testing:api` | use | `validation:intended-use` | People notice it and can act |
| `ai-testing:models` | use | `validation:intended-use` | People notice it and can act |
| `ai-testing:agents` | use | `validation:intended-use` | People notice it and can act |
| `device-testing:iot` | use | `validation:intended-use` | People notice it and can act |
| `application-testing:api` | happens | `corrective-action:root-cause` | Why it was possible, and where else |
| `ai-testing:models` | happens | `corrective-action:root-cause` | Why it was possible, and where else |
| `ai-testing:agents` | happens | `corrective-action:root-cause` | Why it was possible, and where else |
| `device-testing:iot` | happens | `corrective-action:root-cause` | Why it was possible, and where else |
| `application-testing:api` | change | `reference:controls-benchmarks` | A new version, model or firmware is a change with shared checks |
| `ai-testing:models` | change | `reference:controls-benchmarks` | A new version, model or firmware is a change with shared checks |
| `ai-testing:agents` | change | `reference:controls-benchmarks` | A new version, model or firmware is a change with shared checks |
| `device-testing:iot` | change | `reference:controls-benchmarks` | A new version, model or firmware is a change with shared checks |
| `application-testing:api` | running | `dynamic-testing:input-output` | The running interface is tried outside production |
| `device-testing:iot` | firmware | `defect-testing:c` | Firmware in C |
| `device-testing:iot` | bench, outputs | `dynamic-testing:input-output` | What outputs do at a start, a lost network and a failed update |
| `device-testing:iot` | laboratory | `intrusive-testing:v-and-v` | Ports, start and memory, in a laboratory after a written approval |
| `device-testing:iot` | relay | `peripheral-testing:relays-meters` | Relays and meters with their wiring and transformers |
| `device-testing:iot` | converter | `protocol-testing:serial-gateways` | What a converter passes, and what it answers when one side is silent |
| `device-testing:iot` | network | `protocol-testing:redundancy` | How control lives through a broken ring |
| `device-testing:iot` | system inside of the device | `os-testing:linux` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:vxworks` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:qnx` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:nucleus` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:windows-ce` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:integrity` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:pikeos` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:lynxos` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:freertos` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:zephyr` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:threadx` | The device brings along the version, settings and weaknesses of its system |
| `device-testing:iot` | system inside of the device | `rtos-testing:rtems` | The device brings along the version, settings and weaknesses of its system |
| `application-testing:api` | native | `defect-testing:c` | Memory of native code in a client, server or driver |
| `application-testing:api` | web | `intrusive-testing:v-and-v` | Open ways are tried from the first sender to the output, on a bench |
| `application-testing:api` | mqtt | `protocol-testing:mqtt` | The broker, its topics and its rights |
| `application-testing:api` | login | `protocol-testing:directory-login` | The login service behind the application |
| `application-testing:api` | host | `os-testing:windows` | Accounts, services and files of the host behind the application |
| `application-testing:api` | host | `os-testing:linux` | Accounts, services and files of the host behind the application |
| `ai-testing:models` | mcp | `protocol-testing:mcp` | The messages, logins and versions behind the tools |
| `ai-testing:models` | safety | `logic-testing:safety-logic` | Safety programs that an AI wrote or converted |
| `ai-testing:models` | written | `quality-control:change` | Work of an AI is held until somebody else inspected it |
| `ai-testing:agents` | mcp | `protocol-testing:mcp` | Logins, handles and addresses in the messages of MCP |
| `ai-testing:agents` | safety | `logic-testing:safety-logic` | Whether the safety controller refuses writing from outside |
| `ai-testing:agents` | engineer | `quality-control:change` | Programs and settings of an agent are held until a person inspected them |
| `ai-testing:agents` | code | `defect-testing:python` | What the code of a tool server really does |
| `verification:independent` | failed, JS- | `defect-testing:nodejs` | A fix or finding that fails verification goes back to the skill it came from |
| `validation:intended-use` | failed, JS- | `defect-testing:nodejs` | It does not work in real use, so it goes back to the skill it came from |
| `quality-control:change` | defect, JS- | `defect-testing:nodejs` | Secrets, leftovers and rule violations go to the skill of the language |
| `corrective-action:root-cause` | test a cause, JS- | `defect-testing:nodejs` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `quality-assurance:process` | effort | `defect-testing:nodejs` | The effort, the tester and what an AI may do are set before the test begins |
| `application-testing:api` | nodejs | `defect-testing:nodejs` | Queries, files, pages, tokens and rights in the JavaScript or TypeScript code of a server, page or app |
| `ai-testing:agents` | code, nodejs | `defect-testing:nodejs` | What the code of a tool server in JavaScript or TypeScript really does |
| `device-testing:iot` | gateway, app | `defect-testing:nodejs` | Node-RED flows, gateway software and web pages of a device, and scripts on small engines |
| `logic-testing:safety-logic` | language:javascript | `defect-testing:nodejs` | JavaScript that shows, bypasses or writes to a safety function |
| `engineering-check:plc-logic` | language:javascript | `defect-testing:nodejs` | Web HMI pages, Node-RED flows and gateways that write to a controller |
| `dynamic-testing:input-output` | nodejs | `defect-testing:nodejs` | What really happened goes back to the finding in the code |
| `engineering-check:plc-logic` | virtual controller | `virtualization-testing:virtual-plc` | The host decides whether the cycle is kept, and who else can stop or replace the controller |
| `logic-testing:safety-logic` | virtual controller | `virtualization-testing:virtual-plc` | A fail-safe program in a container or virtual machine depends on what runs beside it |
| `device-testing:iot` | gateway, containers | `virtualization-testing:docker` | Applications in containers beside the control program share its processor, network and devices |
| `application-testing:api` | virtual machine | `virtualization-testing:vmware` | Whoever manages the hypervisor can read, change, copy and stop every server on it |
| `verification:independent` | failed, CS- | `defect-testing:dotnet` | A fix or finding that fails verification goes back to the skill it came from |
| `validation:intended-use` | failed, CS- | `defect-testing:dotnet` | It does not work in real use, so it goes back to the skill it came from |
| `quality-control:change` | defect, CS- | `defect-testing:dotnet` | Secrets, leftovers and rule violations go to the skill of the language |
| `corrective-action:root-cause` | test a cause, CS- | `defect-testing:dotnet` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `quality-assurance:process` | effort | `defect-testing:dotnet` | The effort, the tester and what an AI may do are set before the test begins |
| `application-testing:api` | dotnet | `defect-testing:dotnet` | Queries, files, stored objects, pages, tokens and rights in the C# code of a server, page or service |
| `ai-testing:agents` | code, dotnet | `defect-testing:dotnet` | What the code of a tool server or agent in C# really does |
| `device-testing:iot` | gateway, app | `defect-testing:dotnet` | Programs of gateways and panels in C#, and nanoFramework on small boards |
| `logic-testing:safety-logic` | language:dotnet | `defect-testing:dotnet` | C# that shows, bypasses or writes to a safety function |
| `engineering-check:plc-logic` | language:dotnet | `defect-testing:dotnet` | HMI scripts, C# functions in controllers, and engineering tools that load or change a controller |
| `dynamic-testing:input-output` | dotnet | `defect-testing:dotnet` | What really happened goes back to the finding in the code |
| `verification:independent` | failed, VB- | `defect-testing:vba` | A fix or finding that fails verification goes back to the skill it came from |
| `validation:intended-use` | failed, VB- | `defect-testing:vba` | It does not work in real use, so it goes back to the skill it came from |
| `quality-control:change` | defect, VB- | `defect-testing:vba` | Secrets, leftovers and rule violations go to the skill of the language |
| `corrective-action:root-cause` | test a cause, VB- | `defect-testing:vba` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `quality-assurance:process` | effort | `defect-testing:vba` | The effort, the tester and what an AI may do are set before the test begins |
| `application-testing:api` | vba | `defect-testing:vba` | Queries, files, pages, sessions and rights in classic ASP pages and Visual Basic .NET services |
| `ai-testing:agents` | code, vba | `defect-testing:vba` | Macros and scripts that an agent writes, starts or changes |
| `logic-testing:safety-logic` | language:vba | `defect-testing:vba` | Scripts and workbooks that show, bypass, write or calculate a safety function |
| `engineering-check:plc-logic` | language:vba | `defect-testing:vba` | HMI scripts and workbooks that write setpoints and commands to a controller |
| `dynamic-testing:input-output` | vba | `defect-testing:vba` | What really happened goes back to the finding in the code |
| `verification:independent` | failed, SH- | `defect-testing:shell` | A fix or finding that fails verification goes back to the skill it came from |
| `validation:intended-use` | failed, SH- | `defect-testing:shell` | It does not work in real use, so it goes back to the skill it came from |
| `quality-control:change` | defect, SH- | `defect-testing:shell` | Secrets, leftovers and rule violations go to the skill of the language |
| `corrective-action:root-cause` | test a cause, SH- | `defect-testing:shell` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `quality-assurance:process` | effort | `defect-testing:shell` | The effort, the tester and what an AI may do are set before the test begins |
| `reference:controls-benchmarks` | SH- | `defect-testing:shell` | Scripts that set or check a setting can fail without a word, so the setting was never there |
| `application-testing:api` | shell | `defect-testing:shell` | Web programs in a shell, and scripts that call or start the service |
| `ai-testing:agents` | code, shell | `defect-testing:shell` | Commands and scripts that an agent writes, starts or changes |
| `device-testing:iot` | shell | `defect-testing:shell` | Start scripts, updates and web programs in the firmware of a device are mostly shell scripts |
| `logic-testing:safety-logic` | language:shell | `defect-testing:shell` | Scripts that reach a safety system, a bypass or a force, or restart something it needs |
| `engineering-check:plc-logic` | language:shell | `defect-testing:shell` | Scripts that write setpoints, recipes and programs to a controller |
| `dynamic-testing:input-output` | shell | `defect-testing:shell` | What really happened goes back to the finding in the script |
| `verification:independent` | failed, GO- | `defect-testing:go` | A fix or finding that fails verification goes back to the skill it came from |
| `validation:intended-use` | failed, GO- | `defect-testing:go` | It does not work in real use, so it goes back to the skill it came from |
| `quality-control:change` | defect, GO- | `defect-testing:go` | Secrets, leftovers and rule violations go to the skill of the language |
| `corrective-action:root-cause` | test a cause, GO- | `defect-testing:go` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `quality-assurance:process` | effort | `defect-testing:go` | The effort, the tester and what an AI may do are set before the test begins |
| `application-testing:api` | go | `defect-testing:go` | Queries, files, pages, tokens and rights in the Go code of a server or gateway |
| `ai-testing:agents` | code, go | `defect-testing:go` | Tool servers and agents written in Go, and Go code that an agent writes or changes |
| `device-testing:iot` | go | `defect-testing:go` | Agents, gateways and firmware in Go or TinyGo, also as compiled programs without source |
| `logic-testing:safety-logic` | language:go | `defect-testing:go` | Go that shows, bypasses or writes to a safety function |
| `engineering-check:plc-logic` | language:go | `defect-testing:go` | Gateways and brokers that write setpoints and commands to a controller |
| `dynamic-testing:input-output` | go | `defect-testing:go` | What really happened goes back to the finding in the Go code |
| `verification:independent` | failed, KT- | `defect-testing:kotlin` | A fix or finding that fails verification goes back to the skill it came from |
| `validation:intended-use` | failed, KT- | `defect-testing:kotlin` | It does not work in real use, so it goes back to the skill it came from |
| `quality-control:change` | defect, KT- | `defect-testing:kotlin` | Secrets, leftovers and rule violations go to the skill of the language |
| `corrective-action:root-cause` | test a cause, KT- | `defect-testing:kotlin` | The skill of the part tests a cause, and looks for the same defect elsewhere |
| `quality-assurance:process` | effort | `defect-testing:kotlin` | The effort, the tester and what an AI may do are set before the test begins |
| `application-testing:api` | kotlin | `defect-testing:kotlin` | Open parts, links, storage, tokens and rights in the Kotlin code of an app, and queries and rights in a service |
| `ai-testing:agents` | code, kotlin | `defect-testing:kotlin` | Tool servers and assistants written in Kotlin, and Kotlin code that an agent writes or changes |
| `device-testing:iot` | app, kotlin | `defect-testing:kotlin` | Commissioning, operator and maintenance apps in Kotlin, also as finished apps without source |
| `logic-testing:safety-logic` | language:kotlin | `defect-testing:kotlin` | Kotlin that shows, bypasses or writes to a safety function |
| `engineering-check:plc-logic` | language:kotlin | `defect-testing:kotlin` | Apps and services that write setpoints and commands to a controller |
| `dynamic-testing:input-output` | kotlin | `defect-testing:kotlin` | What really happened on the phone or in the service goes back to the finding in the Kotlin code |
| `defect-testing:python` | PY-SQL | `defect-testing:sql` | The statement, account privileges and schema need testing, not only the Python line |
| `defect-testing:python` | PY-NAT, language:C, language:Cython, language:Fortran, language:assembly or unknown | `defect-testing:c` | Memory safety in native code is outside what Python tests can show |
| `defect-testing:python` | language:C++ | `defect-testing:cpp` | C++ libraries under a Python package need their own memory and lifetime tests |
| `defect-testing:python` | language:Rust | `defect-testing:rust` | Unsafe blocks and the boundary with Python need their own tests |
| `defect-testing:python` | language:Java | `defect-testing:java` | The Java side of the bridge has its own defects and dependencies |
| `defect-testing:python` | PY-API | `dynamic-testing:input-output` | The source shows a check is missing; running the interface with real inputs shows what happens and proves the fix |
| `defect-testing:python` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:python` | PY-CMD, PY-DES, PY-EVL, PY-TLS, PY-TAR, PY-NET-02, PY-NET-03, PY-NET-04, PY-NET-05, PY-WEB, PY-XML, PY-JWT, PY-AIM, PY-LCF, PY-IMP | `intrusive-testing:v-and-v` | Outside input can reach this, so it needs attack cases in an isolated environment |
| `defect-testing:python` | PY-CON, PY-RES, PY-NET-01 | `operational-test:evaluation` | Races, leaks and blocked tasks show up under realistic load |
| `defect-testing:python` | PY-ERR, PY-LOG | `functional-acceptance:test` | Changing error handling or logic can change results users rely on |
| `defect-testing:python` | PY-SEC, PY-CRY, PY-RND, PY-TMP, PY-DBG, PY-OLD, EXP, known-vulnerability | `remediation:pull-request` | Needs steps outside the code, such as rotating a credential or upgrading a package |
| `defect-testing:python` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:python` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |
| `defect-testing:c` | C-SQL-01 | `defect-testing:sql` | The statement, account privileges and schema need testing, not only the C line |
| `defect-testing:c` | C-FFI, language:python | `defect-testing:python` | The Python side of the boundary passes types and lengths that C trusts |
| `defect-testing:c` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:c` | C-MEM-30, C-NET, C-INT-01, C-INT-02, C-INT-10, C-INT-13, C-LOG-06, C-RES-03, C-RES-04, C-FFI, C-KRN | `dynamic-testing:input-output` | The source shows a check is missing; running the interface with real inputs shows what happens and proves the fix |
| `defect-testing:c` | C-MEM, C-FMT-01, C-FMT-02, C-CMD, C-SQL, C-FIL-05, C-PRV, C-SEC-02, C-TLS, C-NET-06, C-EMB-05, C-DIS-03 | `intrusive-testing:v-and-v` | Outside input can reach this, so it needs attack cases in an isolated environment |
| `defect-testing:c` | C-CON, C-RES, C-EMB-02, C-NET-04, C-MEM-29, C-MEM-15 | `operational-test:evaluation` | Races, leaks and blocked tasks show up under realistic load and run time |
| `defect-testing:c` | C-ERR, C-LOG, C-INT, C-UND | `functional-acceptance:test` | Changing error handling, arithmetic or logic can change results users rely on |
| `defect-testing:c` | C-SEC, C-CRY, C-OLD, C-BLD, EXP | `remediation:pull-request` | Needs steps outside the code, such as replacing a key, a library, a compiler or an operating system |
| `defect-testing:c` | C-EMB | `logic-testing:structured-text` | The control logic above this firmware depends on the values and timing it gives |
| `defect-testing:c` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:c` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |
| `defect-testing:c` | C-SAF | `logic-testing:safety-logic` | The safety function around this code has to be checked too, with a functional safety person |
| `defect-testing:c` | C-SAF | `functional-acceptance:test` | The safe state after a fault has to be shown on the whole function |
| `defect-testing:c` | C-ACC | `requirement-testing:iec-62443` | Who may do what is a requirement, and each interface has to meet it |
| `defect-testing:c` | C-QLT | `quality-control:change` | Limits for complexity and test coverage belong to the inspection of each change |
| `defect-testing:python` | PY-SAF | `logic-testing:safety-logic` | The safety function around this code has to be checked too, with a functional safety person |
| `defect-testing:python` | PY-SAF | `functional-acceptance:test` | The safe state after a fault has to be shown on the whole function |
| `defect-testing:python` | PY-ACC | `requirement-testing:iec-62443` | Who may do what is a requirement, and each interface has to meet it |
| `defect-testing:python` | PY-QLT | `quality-control:change` | Limits for complexity and test coverage belong to the inspection of each change |
| `defect-testing:python` | fixed, interface | `validation:intended-use` | A fix or a new connection changes what the users see, so it is shown in real use |
| `defect-testing:c` | fixed, device | `validation:intended-use` | The finished device is shown in the setting it is meant for |
| `defect-testing:python` | fix ready | `quality-control:change` | A fix is inspected before it is released |
| `defect-testing:c` | fix ready | `quality-control:change` | A fix is inspected before it is released |
| `defect-testing:c` | shared-cause | `reference:cwe-cpe-cci` | The rule that was missing, and the phase that could have prevented the defect |
| `defect-testing:python` | shared-cause, known-vulnerability | `reference:cwe-cpe-cci` | The rule that was missing, and the phase that could have prevented the defect |
| `logic-testing:structured-text` | any | `engineering-check:plc-logic` | What this logic must never do |
| `logic-testing:ladder` | any | `engineering-check:plc-logic` | What this logic must never do |
| `logic-testing:fbd` | any | `engineering-check:plc-logic` | What this logic must never do |
| `logic-testing:sfc` | any | `engineering-check:plc-logic` | What this logic must never do |
| `defect-testing:python` | control, interface | `engineering-check:plc-logic` | Which effect on a plant must never come out of the defect |
| `defect-testing:c` | control, interface | `engineering-check:plc-logic` | Which effect on a plant must never come out of the defect |
| `defect-testing:c` | C-WIN | `os-testing:windows` | How Windows loads, runs and protects the program decides what the finding leads to |
| `defect-testing:c` | C-MAC | `os-testing:macos` | How macOS signs, starts and isolates the program decides what the finding leads to |
| `defect-testing:c` | C-MAC | `os-testing:ios` | How iOS signs, starts and isolates the app decides what the finding leads to |
| `defect-testing:c` | C-KRN | `os-testing:linux` | A driver or kernel module works with the rights of the whole system |
| `defect-testing:c` | C-EMB-06 | `rtos-testing:freertos` | Stack checks, priorities and interrupts are settings of the kernel |
| `defect-testing:cpp` | language:c | `defect-testing:c` | C files in the same project, and what passes the border between both |
| `defect-testing:cpp` | CPP-SQL, C-SQL | `defect-testing:sql` | The statement, account privileges and schema need testing, not only the C++ line |
| `defect-testing:cpp` | CPP-FFI, language:python | `defect-testing:python` | The Python side of the boundary passes objects, lengths and threads that C++ trusts |
| `defect-testing:cpp` | CPP-FFI, language:java | `defect-testing:java` | The Java side of JNI keeps references and threads that C++ relies on |
| `defect-testing:cpp` | CPP-WIN-17, language:dotnet | `defect-testing:dotnet` | The .NET side of C++/CLI and COM interop decides when an object ends |
| `defect-testing:cpp` | CPP-FFI, language:javascript | `defect-testing:nodejs` | The JavaScript side of a native module decides when it is called and with what |
| `defect-testing:cpp` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:cpp` | CPP-NET, CPP-SER, CPP-STR-07, CPP-UNI-05, CPP-NUM-02, CPP-NUM-03, CPP-WIN, CPP-FFI, C-MEM-30, C-INT-01, C-KRN, CPP-KRN, C-FFI, CPP-ACC | `dynamic-testing:input-output` | The source shows a check is missing; running the interface with real inputs shows what happens and proves the fix |
| `defect-testing:cpp` | CPP-OWN, CPP-LIF, CPP-ITR, CPP-LAM, CPP-COR, CPP-CMD, CPP-SQL, CPP-IOS-04, CPP-SEC-02, CPP-TLS, CPP-NET-06, CPP-SER, CPP-WIN, CPP-STR-09, C-MEM, C-FMT, C-PRV, CPP-DIS | `intrusive-testing:v-and-v` | Outside input can reach this, so it needs attack cases in an isolated environment |
| `defect-testing:cpp` | CPP-CON, CPP-EMB, CPP-CTL, CPP-SAF-09, CPP-WIN-18, CPP-NET-04, CPP-OWN-07, CPP-OWN-10, C-RES, C-MEM-29, C-MEM-15, CPP-COR | `operational-test:evaluation` | Races, leaks, a full heap and missed cycles show up under realistic load and run time |
| `defect-testing:cpp` | CPP-EXC, CPP-NUM, CPP-UND, CPP-CLS, CPP-TMP, CPP-ALG, C-ERR, C-LOG, C-UND | `functional-acceptance:test` | Changing error handling, arithmetic or the behavior of a class can change results users rely on |
| `defect-testing:cpp` | CPP-SEC, CPP-CRY, CPP-OLD, CPP-BLD, CPP-ABI, CPP-TCH, C-OLD, C-BLD, EXP | `remediation:pull-request` | Needs steps outside the code, such as replacing a key, a library, a compiler or a runtime, or building every part again |
| `defect-testing:cpp` | CPP-CTL, CPP-EMB, C-EMB | `logic-testing:structured-text` | The control logic around this module depends on the values and timing it gives |
| `defect-testing:cpp` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:cpp` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |
| `defect-testing:cpp` | CPP-SAF, C-SAF | `logic-testing:safety-logic` | The safety function around this code has to be checked too, with a functional safety person |
| `defect-testing:cpp` | CPP-SAF, C-SAF, CPP-CTL | `functional-acceptance:test` | The safe state after a fault or an exception has to be shown on the whole function |
| `defect-testing:cpp` | CPP-ACC, C-ACC | `requirement-testing:iec-62443` | Who may do what is a requirement, and each interface has to meet it |
| `defect-testing:cpp` | CPP-QLT, C-QLT | `quality-control:change` | Limits for complexity and test coverage belong to the inspection of each change |
| `defect-testing:cpp` | fixed, device | `validation:intended-use` | The finished device or program is shown in the setting it is meant for |
| `defect-testing:cpp` | fix ready | `quality-control:change` | A fix is inspected before it is released |
| `defect-testing:cpp` | shared-cause | `reference:cwe-cpe-cci` | The rule that was missing, and the phase that could have prevented the defect |
| `defect-testing:cpp` | control, interface | `engineering-check:plc-logic` | Which effect on a plant must never come out of the defect |
| `defect-testing:cpp` | CPP-AIR | `ai-testing:models` | The model behind the runtime needs its own test: shapes, limits, origin and what happens with a wrong answer |
| `defect-testing:cpp` | CPP-WIN, C-WIN | `os-testing:windows` | How Windows loads, runs and protects the program decides what the finding leads to |
| `defect-testing:cpp` | CPP-WIN, opc | `protocol-testing:opc-da` | OPC Classic from the outside: rights, wrong items, lost clients, and values without quality |
| `defect-testing:cpp` | CPP-MAC, C-MAC | `os-testing:macos` | How macOS signs, starts and isolates the program decides what the finding leads to |
| `defect-testing:cpp` | CPP-MAC, C-MAC | `os-testing:ios` | How iOS signs, starts and isolates the app decides what the finding leads to |
| `defect-testing:cpp` | CPP-MAC | `defect-testing:objective-c` | The Objective-C side of the same file keeps its own references and exceptions |
| `defect-testing:cpp` | CPP-KRN, C-KRN | `os-testing:linux` | A driver or kernel module works with the rights of the whole system |
| `defect-testing:cpp` | CPP-EMB, C-EMB-06 | `rtos-testing:freertos` | Heap, stack checks, priorities and interrupts are settings of the kernel |
| `defect-testing:cpp` | CPP-QTF, hmi | `peripheral-testing:hmi` | The panel or station that runs the program: accounts, ports, updates and what the operator sees |
| `defect-testing:java` | JAVA-NAT, language:c | `defect-testing:c` | The C code behind a native method trusts the lengths and references Java gives it |
| `defect-testing:java` | JAVA-NAT, language:cpp | `defect-testing:cpp` | The C++ side of JNI decides about memory and exceptions that Java cannot see |
| `defect-testing:java` | JAVA-SQL | `defect-testing:sql` | The statement, the rights of the account and the schema need testing, not only the Java line |
| `defect-testing:java` | JAVA-SCD, language:python | `defect-testing:python` | Scripts inside SCADA and gateway products are Python (Jython), and they call this Java code |
| `defect-testing:java` | language:kotlin | `defect-testing:kotlin` | Kotlin files in the same project share classes with the Java code |
| `defect-testing:java` | language:javascript, JAVA-WEB, JAVA-AND-04 | `defect-testing:nodejs` | The page or script in front of this Java code has its own defects |
| `defect-testing:java` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:java` | shared-cause | `reference:cwe-cpe-cci` | The rule that was missing, and the phase it belongs to, stop the same defect in the next project |
| `defect-testing:java` | JAVA-WEB, JAVA-ACC, JAVA-FRM, JAVA-PAR, JAVA-XML | `application-testing:api` | The web interface around this class needs a test of every operation, role and message |
| `defect-testing:java` | JAVA-NET, JAVA-RMI, JAVA-SER, JAVA-PRT, JAVA-WEB, JAVA-SCD, JAVA-AND, JAVA-EMB, JAVA-ACC | `dynamic-testing:input-output` | The source shows a check is missing; running the interface with real inputs shows what happens and proves the fix |
| `defect-testing:java` | JAVA-SER, JAVA-RMI, JAVA-EXP, JAVA-CMD, JAVA-SQL, JAVA-XML, JAVA-FIL, JAVA-INJ, JAVA-RFL, JAVA-TLS, JAVA-JVM, JAVA-LOG-04 | `intrusive-testing:v-and-v` | Outside input can reach this, so it needs attack cases in an isolated environment |
| `defect-testing:java` | JAVA-CON, JAVA-RES, JAVA-COL, JAVA-SAF-09, JAVA-NET-04, JAVA-TIM | `operational-test:evaluation` | Races, leaks, a full heap, long pauses and missed cycles show up under realistic load and run time |
| `defect-testing:java` | JAVA-EXC, JAVA-NUM, JAVA-NUL, JAVA-EQL, JAVA-STM, JAVA-CLS, JAVA-TXT, JAVA-TIM | `functional-acceptance:test` | Changing error handling, arithmetic or the behavior of a class can change results users rely on |
| `defect-testing:java` | JAVA-SEC, JAVA-CRY, JAVA-OLD, JAVA-BLD, JAVA-JAR, JAVA-JVM, EXP | `remediation:pull-request` | Needs steps outside the code, such as replacing a key, a library, a Java version or a server, or signing and rolling out again |
| `defect-testing:java` | JAVA-SCD, JAVA-SAF, JAVA-PRT | `engineering-check:plc-logic` | The controller behind this Java program must refuse what the program should never send |
| `defect-testing:java` | JAVA-SAF | `logic-testing:safety-logic` | The safety function around this code has to be checked too, with a functional safety person |
| `defect-testing:java` | JAVA-SAF, JAVA-SCD | `functional-acceptance:test` | The safe state after a fault, an exception or a lost connection has to be shown on the whole function |
| `defect-testing:java` | JAVA-ACC, JAVA-FRM, JAVA-AND-01 | `requirement-testing:iec-62443` | Who may do what is a requirement, and each interface has to meet it |
| `defect-testing:java` | JAVA-QLT | `quality-control:change` | Limits for complexity and test coverage belong to the inspection of each change |
| `defect-testing:java` | JAVA-EMB, JAVA-AND | `device-testing:iot` | The gateway, card or handheld around this code has settings, updates and radio links of its own |
| `defect-testing:java` | fixed, device | `validation:intended-use` | The finished program or app is shown in the setting it is meant for |
| `defect-testing:java` | fix ready | `quality-control:change` | A fix is inspected before it is released |
| `defect-testing:java` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:java` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |
| `defect-testing:c` | language:cpp | `defect-testing:cpp` | C++ files and classes behind a C interface need their own ownership, lifetime and exception tests |
| `defect-testing:c` | C-FFI, language:java | `defect-testing:java` | The Java side of JNI passes arrays, lengths and threads that C trusts |
| `defect-testing:sql` | language:cpp | `defect-testing:cpp` | C++ around the statement, such as ODBC, OCI or a function of the server, needs its own test |
| `defect-testing:sql` | language:java | `defect-testing:java` | Java around the statement, such as JDBC, Hibernate, MyBatis or a procedure in Java, needs its own test |
| `defect-testing:sql` | language:python | `defect-testing:python` | The program that builds the statement or uses the result needs its own test |
| `defect-testing:sql` | language:c | `defect-testing:c` | Native code around the statement, such as ODBC, Pro*C or a function of the server, needs its own test |
| `defect-testing:sql` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:sql` | shared-cause | `reference:cwe-cpe-cci` | The rule that was missing, and the phase that could have prevented the defect |
| `defect-testing:sql` | SQL-IFC, SQL-TRN, SQL-RES, SQL-BAK, SQL-ERR, SQL-TRG, SQL-SAF, SQL-OUT, SQL-INJ | `dynamic-testing:input-output` | The whole chain with real clients, load, failure and lost partners shows what a private copy cannot |
| `defect-testing:sql` | SQL-INJ, SQL-PRV, SQL-DEF, SQL-OUT, SQL-AIM, SQL-CRY | `intrusive-testing:v-and-v` | Somebody could use this to go further, so it needs attack cases in an isolated environment |
| `defect-testing:sql` | SQL-TRN, SQL-RES, SQL-TIM, SQL-TRG | `operational-test:evaluation` | Locks, growth and lost values show up under realistic load and run time |
| `defect-testing:sql` | SQL-LOG, SQL-NUL, SQL-TYP, SQL-SCH, SQL-ERR, SQL-SAF | `functional-acceptance:test` | Changing a rule, a type or a result can change values that people and programs rely on |
| `defect-testing:sql` | SQL-SEC, SQL-CFG, SQL-OLD, SQL-BAK, SQL-PRV, EXP | `remediation:pull-request` | Needs steps outside of the code, such as replacing a password, a right, a setting or a version of the server |
| `defect-testing:sql` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:sql` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |
| `defect-testing:sql` | SQL-SAF | `logic-testing:safety-logic` | The safety function around this table has to be checked too, with a functional safety person |
| `defect-testing:sql` | control, SQL-SAF | `engineering-check:plc-logic` | Which effect on a plant must never come out of a wrong value in a table |
| `defect-testing:sql` | SQL-PRV, SQL-AUD, SQL-CRY | `requirement-testing:iec-62443` | Who may do what, and what is recorded, are requirements, and the database has to meet them |
| `defect-testing:sql` | SQL-CFG, SQL-CRY, SQL-PRV | `reference:controls-benchmarks` | The settings of the server are checked with the STIG or CIS Benchmark of its product and version |
| `defect-testing:sql` | SQL-MIG, SQL-QLT, fix ready | `quality-control:change` | A change of the database is inspected with its way back before it is released |
| `defect-testing:sql` | SQL-IFC, SQL-EXT | `application-testing:api` | The API or program in front of the database decides who reaches it |
| `defect-testing:sql` | SQL-AIM | `ai-testing:agents` | What an AI agent may do with its connection to the database |
| `defect-testing:sql` | fixed, interface | `validation:intended-use` | The people who use the values confirm that they are right for their work |
| `defect-testing:python` | language:JavaScript | `defect-testing:nodejs` | The page or script in front of this Python code has its own defects |
| `defect-testing:c` | C-FFI, language:javascript | `defect-testing:nodejs` | The JavaScript side of a native module or a small engine decides when C code runs and with what |
| `defect-testing:sql` | language:javascript | `defect-testing:nodejs` | The program around the statement, such as a driver, Knex, Sequelize, TypeORM or Prisma, needs its own test |
| `defect-testing:nodejs` | JS-NAT, language:c | `defect-testing:c` | The C code behind a native module trusts the lengths and objects JavaScript gives it |
| `defect-testing:nodejs` | JS-NAT, language:cpp | `defect-testing:cpp` | The C++ side of a native module decides about memory and threads that JavaScript cannot see |
| `defect-testing:nodejs` | JS-SQL | `defect-testing:sql` | The statement, the rights of the account and the schema need testing, not only the line in JavaScript |
| `defect-testing:nodejs` | language:java | `defect-testing:java` | The Java server or app around a page has its own defects |
| `defect-testing:nodejs` | language:python | `defect-testing:python` | Python programs started from here, or behind the same page, have their own defects |
| `defect-testing:nodejs` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:nodejs` | shared-cause | `reference:cwe-cpe-cci` | The rule that was missing, and the phase it belongs to, stop the same defect in the next project |
| `defect-testing:nodejs` | JS-ACC, JS-FRM, JS-BRW, JS-PAR, JS-DOM-02, JS-CLD, JS-MCP | `application-testing:api` | The web interface around this code needs a test of every operation, role and message |
| `defect-testing:nodejs` | JS-MCP, JS-INJ-08 | `ai-testing:agents` | What an agent may do with a tool, and who approves it, is tested around the whole agent |
| `defect-testing:nodejs` | JS-NET, JS-EVT, JS-PRT, JS-HMI, JS-RED, JS-ACC, JS-BIN, JS-EMB, JS-ELE, JS-EXT, JS-MOB | `dynamic-testing:input-output` | The source shows a check is missing; running the interface with real inputs shows what happens and proves the fix |
| `defect-testing:nodejs` | JS-COD, JS-CMD, JS-PRO, JS-SQL, JS-FIL, JS-INJ, JS-PAR, JS-TLS, JS-DOM, JS-TXT-01, JS-ELE, JS-RUN-01 | `intrusive-testing:v-and-v` | Outside input can reach this, so it needs attack cases in an isolated environment |
| `defect-testing:nodejs` | JS-PRM, JS-RES, JS-EVT, JS-TIM, JS-SAF-09, JS-CLD | `operational-test:evaluation` | A blocked program, leaks, lost messages and wrong order show up under realistic load and run time |
| `defect-testing:nodejs` | JS-ERR, JS-NUM, JS-NUL, JS-EQL, JS-ARR, JS-TXT, JS-TIM, JS-OBJ, JS-CLS, JS-TSC | `functional-acceptance:test` | Changing error handling, arithmetic or a comparison can change results users rely on |
| `defect-testing:nodejs` | JS-SEC, JS-CRY, JS-OLD, JS-PKG, JS-BLD, JS-RUN, EXP | `remediation:pull-request` | Needs steps outside the code, such as replacing a key, a package or a version of Node.js, or building, signing and rolling out again |
| `defect-testing:nodejs` | JS-HMI, JS-RED, JS-SAF, JS-PRT | `engineering-check:plc-logic` | The controller behind this program must refuse what the program should never send |
| `defect-testing:nodejs` | JS-SAF | `logic-testing:safety-logic` | The safety function around this code has to be checked too, with a functional safety person |
| `defect-testing:nodejs` | JS-SAF, JS-HMI, JS-RED | `functional-acceptance:test` | The safe state after a fault, an error or a lost connection has to be shown on the whole function |
| `defect-testing:nodejs` | JS-ACC, JS-RED-01, JS-MOB | `requirement-testing:iec-62443` | Who may do what is a requirement, and each interface has to meet it |
| `defect-testing:nodejs` | JS-QLT, JS-TSC | `quality-control:change` | Limits for complexity, types and test coverage belong to the inspection of each change |
| `defect-testing:nodejs` | JS-EMB, JS-MOB, JS-RED | `device-testing:iot` | The gateway, small device or phone around this code has settings, updates and radio links of its own |
| `defect-testing:nodejs` | fixed, device | `validation:intended-use` | The finished program, page or app is shown in the setting it is meant for |
| `defect-testing:nodejs` | fix ready | `quality-control:change` | A fix is inspected before it is released |
| `defect-testing:nodejs` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:nodejs` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |
| `defect-testing:nodejs` | JS-BLD-02 | `virtualization-testing:docker` | The container around this program decides what a defect in it can reach |
| `defect-testing:java` | JAVA-BLD-11 | `virtualization-testing:docker` | The container around this program decides what a defect in it can reach |
| `defect-testing:python` | language:dotnet | `defect-testing:dotnet` | The .NET side under pythonnet and IronPython has its own defects |
| `defect-testing:c` | C-FFI, language:dotnet | `defect-testing:dotnet` | The .NET side of DllImport decides about sizes, lifetime and threads |
| `defect-testing:sql` | language:dotnet | `defect-testing:dotnet` | The program around the statement, such as ADO.NET, Dapper or Entity Framework, needs its own test |
| `defect-testing:java` | language:dotnet | `defect-testing:dotnet` | The .NET client or service on the other side of the interface has its own defects |
| `defect-testing:nodejs` | language:dotnet | `defect-testing:dotnet` | The ASP.NET server behind a page decides what is accepted |
| `defect-testing:dotnet` | CS-NAT, CS-UNS, language:c | `defect-testing:c` | The C code behind DllImport trusts the lengths and pointers that C# gives it |
| `defect-testing:dotnet` | CS-NAT, CS-ASM-07, language:cpp | `defect-testing:cpp` | COM objects, C++/CLI and mixed files have a native half that this skill cannot read |
| `defect-testing:dotnet` | CS-SQL | `defect-testing:sql` | The statement, the rights of the account and the schema need testing, not only the line in C# |
| `defect-testing:dotnet` | CS-FRM-07, language:javascript | `defect-testing:nodejs` | The scripts in Razor and Blazor pages and behind them have their own defects |
| `defect-testing:dotnet` | language:python | `defect-testing:python` | Python programs started from here have their own defects |
| `defect-testing:dotnet` | language:vba | `defect-testing:vba` | Visual Basic source in the same solution needs its own reader; the compiled file is read here |
| `defect-testing:dotnet` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:dotnet` | shared-cause | `reference:cwe-cpe-cci` | The rule that was missing, and the phase it belongs to, stop the same defect in the next project |
| `defect-testing:dotnet` | CS-ACC, CS-FRM, CS-WEB, CS-WFM, CS-RMT, CS-PAR | `application-testing:api` | The web, WCF or gRPC interface around this code needs a test of every operation, role and message |
| `defect-testing:dotnet` | CS-SAF-12 | `ai-testing:agents` | What an AI may send to the plant, and who approves it, is tested around the whole agent |
| `defect-testing:dotnet` | CS-NET, CS-PRT, CS-SCD, CS-GUI, CS-ACC, CS-RMT, CS-WIN, CS-EMB, CS-WFM | `dynamic-testing:input-output` | The source shows a check is missing; running the interface with real inputs shows what happens and proves the fix |
| `defect-testing:dotnet` | CS-SER, CS-CMD, CS-RFL, CS-SQL, CS-FIL, CS-INJ, CS-PAR, CS-TLS, CS-XML, CS-UNS, CS-NAT, CS-WFM-01, CS-WFM-02, CS-TXT-06 | `intrusive-testing:v-and-v` | Outside input can reach this, so it needs attack cases in an isolated environment |
| `defect-testing:dotnet` | CS-ASY, CS-CON, CS-RES, CS-TIM, CS-COL-11, CS-PRT-11, CS-SAF-08, CS-SCD-05 | `operational-test:evaluation` | Races, leaks, a starved pool, time that jumps, lost alarms and long pauses show up under realistic load and run time |
| `defect-testing:dotnet` | CS-EXC, CS-NUM, CS-NUL, CS-EQL, CS-COL, CS-TXT, CS-TIM, CS-LNQ, CS-CLS | `functional-acceptance:test` | Changing error handling, arithmetic or a comparison can change results users rely on |
| `defect-testing:dotnet` | CS-SEC, CS-CRY, CS-OLD, CS-PKG, CS-BLD, CS-ASM, CS-RUN, EXP | `remediation:pull-request` | Needs steps outside the code, such as replacing a key, a package or a version of .NET, or building, signing and rolling out again |
| `defect-testing:dotnet` | CS-SCD, CS-SAF, CS-PRT, CS-EMB-02 | `engineering-check:plc-logic` | The controller behind this program must refuse what the program should never send |
| `defect-testing:dotnet` | CS-SAF | `logic-testing:safety-logic` | The safety function around this code has to be checked too, with a functional safety person |
| `defect-testing:dotnet` | CS-SAF, CS-SCD, CS-GUI | `functional-acceptance:test` | The safe state after a fault, an error or a lost connection has to be shown on the whole function |
| `defect-testing:dotnet` | CS-ACC, CS-SCD-01, CS-PRT-01 | `requirement-testing:iec-62443` | Who may do what is a requirement, and each interface has to meet it |
| `defect-testing:dotnet` | CS-QLT, CS-ANA, CS-BLD-01, CS-BLD-02 | `quality-control:change` | Limits for complexity, warnings and test coverage belong to the inspection of each change |
| `defect-testing:dotnet` | CS-EMB | `device-testing:iot` | The small device around this code has settings, updates and radio links of its own |
| `defect-testing:dotnet` | fixed, device | `validation:intended-use` | The finished program, screen or service is shown in the setting it is meant for |
| `defect-testing:dotnet` | fix ready | `quality-control:change` | A fix is inspected before it is released |
| `defect-testing:dotnet` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:dotnet` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |
| `defect-testing:vba` | VB-NAT, language:c | `defect-testing:c` | The DLL behind a Declare trusts the lengths and pointers that Basic gives it |
| `defect-testing:vba` | VB-NAT-10, VB-BLD-05, language:cpp | `defect-testing:cpp` | ActiveX controls and COM parts are mostly written in C++, and this skill cannot read them |
| `defect-testing:vba` | VB-SQL | `defect-testing:sql` | The statement, the rights of the account and the schema need testing, not only the line in Basic |
| `defect-testing:vba` | VB-DOT, language:dotnet | `defect-testing:dotnet` | C# in the same solution, compiled .NET files, packages and the .NET runtime are read there |
| `defect-testing:vba` | VB-WEB, language:javascript | `defect-testing:nodejs` | The JavaScript in the same pages has defects of its own |
| `defect-testing:vba` | VB-WSH, VB-CMD, language:shell | `defect-testing:shell` | Batch files, PowerShell and scheduled tasks around these scripts need a reader of their own |
| `defect-testing:vba` | VB-WEB, VB-DOT-18, VB-DOT-33 | `application-testing:api` | The web pages, web service or WCF interface around this code need a test of every operation, role and message |
| `defect-testing:vba` | VB-SAF-10 | `ai-testing:agents` | What an AI may send to the plant, and who approves it, is tested around the whole agent |
| `defect-testing:vba` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:vba` | shared-cause | `reference:cwe-cpe-cci` | The rule that was missing, and the phase it belongs to, stop the same defect in the next project |
| `defect-testing:vba` | VB-NET, VB-PRT, VB-SCD, VB-GUI, VB-ACC, VB-WEB, VB-OFF-18 | `dynamic-testing:input-output` | The source shows a check is missing; running the screen, macro or page with real inputs shows what happens and proves the fix |
| `defect-testing:vba` | VB-CMD, VB-SQL, VB-FIL, VB-WEB, VB-NAT, VB-DOT-05, VB-DOT-06, VB-DOT-07, VB-WSH-09 | `intrusive-testing:v-and-v` | Outside input can reach this, so it needs attack cases in an isolated environment |
| `defect-testing:vba` | VB-EVT, VB-RES, VB-OBJ, VB-TIM, VB-SCD-10, VB-PRT-04, VB-PRT-10 | `operational-test:evaluation` | Leaks, blocked screens, midnight, changed clocks and full disks show up under realistic load and run time |
| `defect-testing:vba` | VB-ERR, VB-VAL, VB-NUM, VB-TXT, VB-COL, VB-TIM, VB-XLS, VB-OFF | `functional-acceptance:test` | Changing error handling, arithmetic, a comparison or a formula can change results people rely on |
| `defect-testing:vba` | VB-SEC, VB-CRY, VB-OLD, VB-BLD, VB-BIN, VB-WSH-01, EXP | `remediation:pull-request` | Needs steps outside the code, such as replacing a password or an old part, or building, signing and rolling out again |
| `defect-testing:vba` | VB-SCD, VB-SAF, VB-PRT | `engineering-check:plc-logic` | The controller behind this program must refuse what the program should never send |
| `defect-testing:vba` | VB-SAF | `logic-testing:safety-logic` | The safety function around this code has to be checked too, with a functional safety person |
| `defect-testing:vba` | VB-SAF, VB-SCD, VB-GUI | `functional-acceptance:test` | The safe state after a fault, an error or a lost connection has to be shown on the whole function |
| `defect-testing:vba` | VB-ACC, VB-SCD-01, VB-PRT-01 | `requirement-testing:iec-62443` | Who may do what is a requirement, and each interface has to meet it |
| `defect-testing:vba` | VB-XLS, VB-SAF-12 | `validation:intended-use` | A workbook that decides something needs proof that it gives the right answer for its real use |
| `defect-testing:vba` | VB-QLT, VB-ANA, VB-OLD | `quality-control:change` | Limits for complexity, warnings and test coverage belong to the inspection of each change |
| `defect-testing:vba` | fixed, device | `validation:intended-use` | The finished macro, screen or script is shown in the setting it is meant for |
| `defect-testing:vba` | fix ready | `quality-control:change` | A fix is inspected before it is released |
| `defect-testing:vba` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:vba` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |
| `defect-testing:python` | language:vba | `defect-testing:vba` | Python programs drive Excel over COM or read its workbooks, and the macros and formulas there have their own defects |
| `defect-testing:c` | C-FFI, language:vba | `defect-testing:vba` | The Declare line in Basic decides about types, pointers and the length of a buffer |
| `defect-testing:cpp` | language:vba | `defect-testing:vba` | The scripts and macros that call a COM part or ActiveX control have their own defects |
| `defect-testing:sql` | language:vba | `defect-testing:vba` | The macro, script or page around the statement, with ADO, DAO or criteria of Access, needs its own test |
| `defect-testing:nodejs` | language:vba | `defect-testing:vba` | The classic ASP or Web Forms server behind a page decides what is accepted |
| `defect-testing:python` | PY-CMD, language:shell | `defect-testing:shell` | The script behind a call, or the unit, image or pipeline that starts the program, has defects of its own |
| `defect-testing:c` | language:shell | `defect-testing:shell` | Start scripts, build scripts and commands of system() decide what the program gets and with which rights |
| `defect-testing:cpp` | language:shell | `defect-testing:shell` | Start scripts, installers and build scripts around the program need their own test |
| `defect-testing:sql` | language:shell | `defect-testing:shell` | Scripts that load, export, back up or change a database lose errors and show passwords |
| `defect-testing:java` | language:shell | `defect-testing:shell` | Start scripts and service files set the options, rights and folders of the program |
| `defect-testing:nodejs` | language:shell | `defect-testing:shell` | Package scripts, start scripts, images and pipelines run commands with the rights of the build or the device |
| `defect-testing:dotnet` | language:shell | `defect-testing:shell` | Install, build and maintenance scripts in PowerShell or batch files need a reader of their own |
| `defect-testing:shell` | language:python | `defect-testing:python` | Python programs that a script starts, or that stand inside of it, have their own defects |
| `defect-testing:shell` | language:c | `defect-testing:c` | Programs and shells written in C, and helpers with rights of root, are read there |
| `defect-testing:shell` | language:cpp | `defect-testing:cpp` | Programs in C++ that a script starts or feeds are read there |
| `defect-testing:shell` | SH-CMD-06, SH-PSC-05, language:sql | `defect-testing:sql` | The statement, the rights of the account and the schema need testing, not only the line in the script |
| `defect-testing:shell` | language:dotnet | `defect-testing:dotnet` | C# inside of Add-Type, binary modules and .NET packages are read there |
| `defect-testing:shell` | language:java | `defect-testing:java` | The Java program behind a start script reads its options and files itself |
| `defect-testing:shell` | language:javascript | `defect-testing:nodejs` | The JavaScript behind a package script or in a page has defects of its own |
| `defect-testing:shell` | language:vba | `defect-testing:vba` | VBScript, HTA and macros that a script starts are read there |
| `defect-testing:shell` | SH-SAF-08 | `ai-testing:agents` | What an AI may start or send, and who approves it, is tested around the whole agent |
| `defect-testing:shell` | SH-CMD-14, SH-NET | `application-testing:api` | The web program or service around this script needs a test of every operation, role and message |
| `defect-testing:shell` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:shell` | shared-cause | `reference:cwe-cpe-cci` | The rule that was missing, and the phase it belongs to, stop the same defect in the next project |
| `defect-testing:shell` | SH-PRV, SH-PSR, SH-SVC, SH-BLD, SH-OLD | `reference:controls-benchmarks` | Rights, services, images and age are settings of the machine, so all machines have to be compared with one list |
| `defect-testing:shell` | SH-SCD, SH-NET, SH-TCL, SH-PSN, SH-FIL, SH-CMD-14 | `dynamic-testing:input-output` | The source shows a check is missing; running the script with the real device, broker or service shows what happens and proves the fix |
| `defect-testing:shell` | SH-VAL, SH-CMD, SH-PSC, SH-BAT, SH-TCL, SH-PRV | `intrusive-testing:v-and-v` | Outside input can reach this, so it needs attack cases in an isolated environment |
| `defect-testing:shell` | SH-ERR, SH-PSE, SH-DEL, SH-PSF, SH-FIL, SH-SVC | `operational-test:evaluation` | Lost failures, full disks, two runs at once, changed clocks and a restore show up over days of real use |
| `defect-testing:shell` | SH-ERR, SH-PSE, SH-VAL, SH-PSV, SH-BAT, SH-POR | `functional-acceptance:test` | A script that now stops at an error, or reads a value in another way, can change a job that people rely on |
| `defect-testing:shell` | SH-SEC, SH-OLD, SH-PSO, SH-BLD, SH-SVC, EXP | `remediation:pull-request` | Needs steps outside the script, such as replacing a password, an old system or an image, on every machine |
| `defect-testing:shell` | SH-SCD, SH-SAF | `engineering-check:plc-logic` | The controller behind this script must refuse what the script should never send |
| `defect-testing:shell` | SH-SAF | `logic-testing:safety-logic` | The safety function around this script has to be checked too, with a functional safety person |
| `defect-testing:shell` | SH-SAF, SH-SCD | `functional-acceptance:test` | The safe state after a stop in the middle, an error or a lost connection has to be shown on the whole function |
| `defect-testing:shell` | SH-SCD-04, SH-SCD-19, firmware | `device-testing:iot` | The device that this script loads or runs on needs a review of its parts, settings and borders |
| `defect-testing:shell` | SH-SCD-01, SH-PRV, SH-PSR | `requirement-testing:iec-62443` | Who may do what is a requirement, and each interface has to meet it |
| `defect-testing:shell` | SH-DEL, SH-SCD | `validation:intended-use` | A backup counts when somebody restored it, and a job when its result was used |
| `defect-testing:shell` | SH-QLT, SH-ANA, SH-OLD | `quality-control:change` | Limits for complexity, warnings and test coverage belong to the inspection of each change |
| `defect-testing:shell` | fixed, device | `validation:intended-use` | The finished script is shown on the machine and in the job it is meant for |
| `defect-testing:shell` | fix ready | `quality-control:change` | A fix is inspected before it is released |
| `defect-testing:shell` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:shell` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |
| `defect-testing:python` | language:go | `defect-testing:go` | Go under a Python package, or behind a call of this program, has defects of its own |
| `defect-testing:c` | C-FFI, language:go | `defect-testing:go` | The Go side of a call into C decides about memory, sizes, pointers and goroutines |
| `defect-testing:cpp` | language:go | `defect-testing:go` | The Go side of a boundary to C++ decides about memory, errors and goroutines |
| `defect-testing:sql` | language:go | `defect-testing:go` | The Go program around a statement builds it, checks rights and handles the error |
| `defect-testing:java` | language:go | `defect-testing:go` | Services in Go around this program have defects of their own |
| `defect-testing:nodejs` | language:go | `defect-testing:go` | The Go server behind this page or script has defects of its own |
| `defect-testing:dotnet` | language:go | `defect-testing:go` | Services in Go around this program have defects of their own |
| `defect-testing:shell` | language:go | `defect-testing:go` | The Go program that a script, unit, image or pipeline starts or builds has defects of its own |
| `defect-testing:go` | GO-CGO, GO-UNS, language:c | `defect-testing:c` | C behind import "C", and memory that both sides use, is read there |
| `defect-testing:go` | GO-CGO, language:cpp | `defect-testing:cpp` | C++ behind a C interface has defects of its own |
| `defect-testing:go` | GO-UNS, language:assembly | `defect-testing:assembly` | Assembly files of a Go package follow rules of their own |
| `defect-testing:go` | language:python | `defect-testing:python` | Python programs beside or below this program have their own defects |
| `defect-testing:go` | GO-SQL, language:sql | `defect-testing:sql` | The statement, the rights of the account and the schema need testing, not only the line in the program |
| `defect-testing:go` | language:javascript | `defect-testing:nodejs` | The pages and scripts that this program sends have defects of their own |
| `defect-testing:go` | language:java | `defect-testing:java` | The Java program beside this one has defects of its own |
| `defect-testing:go` | language:dotnet | `defect-testing:dotnet` | The .NET program beside this one has defects of its own |
| `defect-testing:go` | GO-CMD, GO-BLD, language:shell | `defect-testing:shell` | The script that this program starts, or that builds and starts it, has defects of its own |
| `defect-testing:go` | GO-SAF-12 | `ai-testing:agents` | What an AI may start or send, and who approves it, is tested around the whole agent |
| `defect-testing:go` | GO-WEB, GO-ACC, GO-NET, GO-INJ | `application-testing:api` | The service around this code needs a test of every operation, role and message |
| `defect-testing:go` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:go` | shared-cause | `reference:cwe-cpe-cci` | The rule that was missing, and the phase it belongs to, stop the same defect in the next project |
| `defect-testing:go` | GO-TLS, GO-BLD, GO-OLD, GO-RUN | `reference:controls-benchmarks` | TLS, images, rights, limits and age are settings of the machine, so all machines have to be compared with one list |
| `defect-testing:go` | GO-SCD, GO-PRT, GO-NET, GO-WEB, GO-RES, GO-TNY | `dynamic-testing:input-output` | The source shows a check is missing; running the program with the real device, broker or service shows what happens and proves the fix |
| `defect-testing:go` | GO-CMD, GO-SQL, GO-FIL, GO-INJ, GO-JSN, GO-NET, GO-ACC, GO-CGO, GO-UNS | `intrusive-testing:v-and-v` | Outside input can reach this, so it needs attack cases in an isolated environment |
| `defect-testing:go` | GO-GOR, GO-CHN, GO-CON, GO-CTX, GO-RES, GO-ERR, GO-PAN, GO-TIM | `operational-test:evaluation` | Leaks, races, lost alarms, full disks and restarts show up over days of real use |
| `defect-testing:go` | GO-ERR, GO-NUM, GO-JSN, GO-TIM, GO-TYP | `functional-acceptance:test` | A program that now returns an error, or reads a value in another way, can change a function that people rely on |
| `defect-testing:go` | GO-SEC, GO-PKG, GO-OLD, GO-BIN, EXP | `remediation:pull-request` | Needs steps outside the code, such as replacing a password, a module or a compiled program, on every machine |
| `defect-testing:go` | GO-SCD, GO-PRT, GO-SAF | `engineering-check:plc-logic` | The controller behind this program must refuse what the program should never send |
| `defect-testing:go` | GO-SAF | `logic-testing:safety-logic` | The safety function around this program has to be checked too, with a functional safety person |
| `defect-testing:go` | GO-SAF, GO-SCD, GO-PRT, GO-TNY | `functional-acceptance:test` | The safe state after a panic, a lost connection or a restart has to be shown on the whole function |
| `defect-testing:go` | GO-TNY, GO-BIN, firmware | `device-testing:iot` | The device that this program runs on needs a review of its parts, settings and borders |
| `defect-testing:go` | GO-SCD-01, GO-ACC | `requirement-testing:iec-62443` | Who may do what is a requirement, and each interface has to meet it |
| `defect-testing:go` | GO-QLT, GO-ANA, GO-OLD | `quality-control:change` | Limits for complexity, warnings and test coverage belong to the inspection of each change |
| `defect-testing:go` | fixed, device | `validation:intended-use` | The finished program is shown on the machine and in the job it is meant for |
| `defect-testing:go` | fix ready | `quality-control:change` | A fix is inspected before it is released |
| `defect-testing:go` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:go` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |
| `defect-testing:python` | language:kotlin | `defect-testing:kotlin` | The app or service in Kotlin around this program has defects of its own |
| `defect-testing:c` | C-FFI, language:kotlin | `defect-testing:kotlin` | The Kotlin side of a native call decides about sizes, threads and the life of memory |
| `defect-testing:cpp` | CPP-FFI, language:kotlin | `defect-testing:kotlin` | The Kotlin side of a native library decides about sizes, threads and the life of objects |
| `defect-testing:sql` | language:kotlin | `defect-testing:kotlin` | The Kotlin code around a statement, such as Room, Exposed or JDBC, builds it, checks rights and handles the error |
| `defect-testing:nodejs` | language:kotlin | `defect-testing:kotlin` | The app around a web view, or the server behind the page, has defects of its own |
| `defect-testing:dotnet` | language:kotlin | `defect-testing:kotlin` | The app or service in Kotlin on the other side of the interface has defects of its own |
| `defect-testing:shell` | language:kotlin | `defect-testing:kotlin` | The Kotlin program or Gradle build that a script or pipeline starts has defects of its own |
| `defect-testing:go` | language:kotlin | `defect-testing:kotlin` | The app or service in Kotlin beside this program has defects of its own |
| `defect-testing:kotlin` | KT-JVA, KT-NUL, language:java | `defect-testing:java` | Java files in the same project share classes with the Kotlin code, and Kotlin trusts what they say about null |
| `defect-testing:kotlin` | KT-NAT, KT-APK-05, language:c | `defect-testing:c` | C behind a native call trusts the sizes and the memory that Kotlin gives it |
| `defect-testing:kotlin` | KT-NAT, language:cpp | `defect-testing:cpp` | C++ behind a native call decides about memory and exceptions that Kotlin cannot see |
| `defect-testing:kotlin` | KT-WVW, KT-NAT-08, language:javascript | `defect-testing:nodejs` | The page in the web view, or around the code in the browser, has defects of its own |
| `defect-testing:kotlin` | KT-NAT-06, language:swift | `defect-testing:swift` | The Swift side of a shared module handles its errors and threads itself |
| `defect-testing:kotlin` | language:objective-c | `defect-testing:objective-c` | Old parts of an iOS app in Objective-C follow rules of their own |
| `defect-testing:kotlin` | language:python | `defect-testing:python` | Python programs and scripts beside this one have their own defects |
| `defect-testing:kotlin` | language:go | `defect-testing:go` | Services in Go around this program have defects of their own |
| `defect-testing:kotlin` | language:dotnet | `defect-testing:dotnet` | The .NET program beside this one has defects of its own |
| `defect-testing:kotlin` | KT-SQL, language:sql | `defect-testing:sql` | The statement, the rights of the account and the schema need testing, not only the line in the program |
| `defect-testing:kotlin` | KT-CMD, KT-BLD, KT-RUN, language:shell | `defect-testing:shell` | The script that this program starts, or that builds and starts it, has defects of its own |
| `defect-testing:kotlin` | KT-AND, KT-UIS, KT-STO, KT-BGW, KT-APK | `os-testing:android` | What Android isolates, permits, keeps and ends depends on its version and on the maker of the device |
| `defect-testing:kotlin` | KT-SAF-11, KT-INJ-06 | `ai-testing:agents` | What an AI may start or send, and who approves it, is tested around the whole agent |
| `defect-testing:kotlin` | KT-WEB, KT-ACC, KT-NET, KT-INJ, KT-AND-01 | `application-testing:api` | The app and the service around this code need a test of every operation, role and message |
| `defect-testing:kotlin` | shared-cause | `corrective-action:root-cause` | The same cause produced several findings, so the process that allowed it needs a corrective action |
| `defect-testing:kotlin` | shared-cause | `reference:cwe-cpe-cci` | The rule that was missing, and the phase it belongs to, stop the same defect in the next project |
| `defect-testing:kotlin` | KT-TLS, KT-BLD, KT-OLD, KT-RUN, KT-AND-13 | `reference:controls-benchmarks` | TLS, images, rights, managed phones and age are settings of the machine, so all machines have to be compared with one list |
| `defect-testing:kotlin` | KT-SCD, KT-PRT, KT-BLE, KT-NET, KT-WEB, KT-UIS, KT-BGW, KT-AND | `dynamic-testing:input-output` | The source shows a check is missing; running the app or service with the real device, broker or phone shows what happens and proves the fix |
| `defect-testing:kotlin` | KT-CMD, KT-SQL, KT-FIL, KT-INJ, KT-JSN, KT-WVW, KT-ACC, KT-NAT, KT-TLS | `intrusive-testing:v-and-v` | Outside input can reach this, so it needs attack cases in an isolated environment |
| `defect-testing:kotlin` | KT-COR, KT-FLW, KT-THR, KT-RES, KT-EXC, KT-BGW, KT-TIM | `operational-test:evaluation` | Leaks, races, lost alarms, empty batteries and dead spots of the network show up over days of real use |
| `defect-testing:kotlin` | KT-EXC, KT-NUM, KT-NUL, KT-JSN, KT-TIM, KT-CLS | `functional-acceptance:test` | A program that now refuses a value, or reads it in another way, can change a function that people rely on |
| `defect-testing:kotlin` | KT-SEC, KT-CRY, KT-PKG, KT-OLD, KT-APK, EXP | `remediation:pull-request` | Needs steps outside the code, such as replacing a key, a library or a finished app, on every phone and server |
| `defect-testing:kotlin` | KT-SCD, KT-PRT, KT-SAF | `engineering-check:plc-logic` | The controller behind this program must refuse what the program should never send |
| `defect-testing:kotlin` | KT-SAF | `logic-testing:safety-logic` | The safety function around this program has to be checked too, with a functional safety person |
| `defect-testing:kotlin` | KT-SAF, KT-SCD, KT-PRT, KT-BLE | `functional-acceptance:test` | The safe state after a closed app, a lost connection or a restart has to be shown on the whole function |
| `defect-testing:kotlin` | KT-BLE, KT-APK, device | `device-testing:iot` | The device behind the app, and the phone or panel it runs on, have settings, updates and radio links of their own |
| `defect-testing:kotlin` | KT-SCD-01, KT-ACC, KT-AND-01 | `requirement-testing:iec-62443` | Who may do what is a requirement, and each interface has to meet it |
| `defect-testing:kotlin` | KT-QLT, KT-ANA, KT-OLD | `quality-control:change` | Limits for complexity, warnings and test coverage belong to the inspection of each change |
| `defect-testing:kotlin` | fixed, device | `validation:intended-use` | The finished app or service is shown on the device and in the job it is meant for |
| `defect-testing:kotlin` | fix ready | `quality-control:change` | A fix is inspected before it is released |
| `defect-testing:kotlin` | any | `verification:independent` | The skill that made the fix cannot be its independent verifier |
| `defect-testing:kotlin` | any | `orchestration:traceability` | Every finding stays on the POA&M until it is approved, fixed, tested, and closed at a final review |

## Work that skills pass on

Each skill goes deep into its own part, so checks move between skills. This table is built from `assets/handoffs.json` of each skill. The build stops if one side passes on something that the other side does not take, or if nobody is named who does the work until a planned skill exists.

| From | To | What | File | Comes back | Until it exists |
|---|---|---|---|---|---|
| iec-62443-testing | `engineering-check:plc-logic` | Limits, modes, chosen states and reserve that a controller still has to show | `the handoffs of next` | never-list.csv, over collect --checks | It exists |
| iec-62443-testing | `application-testing:api` | Rights, sessions and ways in that a program still has to show | `the handoffs of next` | checks.csv, over collect --checks | It exists |
| iec-62443-testing | `device-testing:iot` | Devices, borders and paths with their zone and target | `the handoffs of next, zones-and-conduits.csv` | checks.csv, over collect --checks | It exists |
| iec-62443-testing | `reference:controls-benchmarks` | Requirements that are not met, and settings to correct | `requirements-for-controls.csv, settings-to-correct.csv` | settings that were read, as evidence | It exists |
| iec-62443-testing | `verification:independent` | Each requirement as a claim, and the passed tests for a second look | `requirements-for-verification.csv, work-for-verification.csv` | verification-report.json | It exists |
| iec-62443-testing | `validation:intended-use` | Zones and conduits with everything in them, so an event in one shows the others | `zones-and-conduits.csv` | whether the protection works alone | It exists |
| iec-62443-testing | `corrective-action:root-cause` | What is always a finding, and critical and high ones | `cases-for-corrective-action.csv` | the change, which is tested here again | It exists |
| iec-62443-testing | `quality-assurance:process` | A result for each security criterion | `results-for-quality-assurance.csv` | criteria-for-verification.csv, over collect --criteria | It exists |
| iec-62443-testing | `functional-acceptance:test` | Open cases for each component and system | `test-cases-for-fat-and-sat.csv` | results-for-iec-62443.csv: FAT as SL-C, SAT as SL-A. A person adds interface and approver | It exists |
| iec-62443-testing | `dynamic-testing:input-output` | Cases that need wrong input, lost partners or load | `cases-for-dynamic-testing.csv` | results-for-iec-62443-testing.csv, as SL-C. A person adds interface and approver | It exists |
| acceptance-testing | `requirement-testing:iec-62443` | Results of 62443 cases, FAT as SL-C and SAT as SL-A | `results-for-iec-62443.csv` | levels.csv: the level of each zone | It exists |
| acceptance-testing | `engineering-check:plc-logic` | A system whose never list is missing here | `the handoffs of next` | test-cases-for-fat-and-sat.csv, over collect --cases | It exists |
| acceptance-testing | `quality-assurance:process` | A result for each criterion | `results-for-quality-assurance.csv` | criteria-for-verification.csv, over collect --requirements | It exists |
| acceptance-testing | `quality-control:change` | Changes that are not in the released source, and versions that differ | `the handoffs of next` | the released version, for freeze | It exists |
| acceptance-testing | `verification:independent` | Passed checks, for a second look | `work-for-verification.csv` | verification-report.json | It exists |
| acceptance-testing | `validation:intended-use` | Results of the FAT, SAT and UAT sheets | `results-for-validation.csv` | the sheets of validate.py sheets, over collect --sheets | It exists |
| acceptance-testing | `corrective-action:root-cause` | Failed checks, and findings that are critical or high | `cases-for-corrective-action.csv` | the cause and the change, recorded with change, and tested again | It exists |
| acceptance-testing | `dynamic-testing:input-output` | Load and wrong input for a bench | `cases-for-dynamic-testing.csv` | test-sheet-for-acceptance.csv, for load results | It exists |
| acceptance-testing | `operational-test:evaluation` | Baseline, limits of use, conditions, measured values and decisions | `for-operation.csv` | results-for-acceptance.csv: what was accepted, and what is there now | It exists |
| operational-test-evaluation | `functional-acceptance:test` | What was accepted, and what is there now | `results-for-acceptance.csv` | for-operation.csv, over collect --operation | It exists |
| operational-test-evaluation | `quality-assurance:process` | A result over time for each criterion | `results-for-quality-assurance.csv` | criteria-for-verification.csv, over collect --criteria | It exists |
| operational-test-evaluation | `validation:intended-use` | Answers to the critical operational issues | `results-for-validation.csv` | needs and scenarios of the users, as issues | It exists |
| operational-test-evaluation | `verification:independent` | Calculated measures, for a second look | `work-for-verification.csv` | verification-report.json | It exists |
| operational-test-evaluation | `requirement-testing:iec-62443` | Drills, and settings that differ from the accepted ones | `results-for-iec-62443.csv` | levels.csv: the level of each zone | It exists |
| operational-test-evaluation | `engineering-check:plc-logic` | Failures of controllers and protections | `failures-for-quality-control.csv, with the handoffs of next` | whether something of the never list happened | It exists |
| operational-test-evaluation | `corrective-action:root-cause` | Open deficiencies, and findings that are critical or high | `cases-for-corrective-action.csv` | the cause and the fix, recorded with change --fixes, and tested here in real use | It exists |
| operational-test-evaluation | `quality-control:change` | Drift, changes during a test, and failures with their class | `failures-for-quality-control.csv, with the handoffs of next` | the released version, for version | It exists |
| operational-test-evaluation | `dynamic-testing:input-output` | Load and failure events, with place, permission and what to watch | `cases-for-dynamic-testing.csv` | results-for-operational-test-evaluation.csv: data and the end of each event | It exists |
| operational-test-evaluation | `intrusive-testing:v-and-v` | Attack events, with place, permission and what to watch | `cases-for-intrusive-testing.csv` | data and the end of each event | It exists |
| dynamic-testing | `requirement-testing:iec-62443` | Results for wrong input, load and lost partners | `results-for-iec-62443-testing.csv` | cases-for-dynamic-testing.csv, over collect | It exists |
| dynamic-testing | `functional-acceptance:test` | Results of load and wrong input for the FAT sheet | `test-sheet-for-acceptance.csv` | cases-for-dynamic-testing.csv, over collect | It exists |
| dynamic-testing | `operational-test:evaluation` | Results of load and failure events | `results-for-operational-test-evaluation.csv` | cases-for-dynamic-testing.csv, over collect | It exists |
| dynamic-testing | `engineering-check:plc-logic` | Whether something of the never list really happened | `results-for-plc-logic-engineering.csv` | requests-for-dynamic-testing.csv, over collect | It exists |
| dynamic-testing | `device-testing:iot` | Outputs, load and recovery on a bench | `results-for-iot-device-testing.csv` | test-cases-for-fat-and-sat.csv, over collect | It exists |
| dynamic-testing | `verification:independent` | Passed cases, for a second look | `work-for-verification.csv` | verification-report.json | It exists |
| dynamic-testing | `corrective-action:root-cause` | Failed and flaky cases, findings, and causes that were shown or not | `cases-for-corrective-action.csv, causes-shown.csv` | the suspected cause, as cases cause and control, and the fix, with change | It exists |
| dynamic-testing | `quality-control:change` | Which version of which device was tested, and where it is now | `versions-for-quality-control.csv` | the released version, as in_use | It exists |
| dynamic-testing | `logic-testing:safety-logic` | What really happened, for each case of a safety function | `results-for-safety-systems-testing.csv` | cases-for-dynamic-testing.csv, over collect | It exists |
| quality-assurance | `engineering-check:plc-logic` | How much testing each item needs, who tests it, and what an AI may do | `effort-for-all-skills.csv` | who made, tested and approved it, with which evidence, over the POA&M | It exists |
| quality-assurance | `application-testing:api` | How much testing each item needs, who tests it, and what an AI may do | `effort-for-all-skills.csv` | who made, tested and approved it, with which evidence, over the POA&M | It exists |
| quality-assurance | `ai-testing:models` | How much testing each item needs, who tests it, and what an AI may do | `effort-for-all-skills.csv` | who made, tested and approved it, with which evidence, over the POA&M | It exists |
| quality-assurance | `ai-testing:agents` | How much testing each item needs, who tests it, and what an AI may do | `effort-for-all-skills.csv` | who made, tested and approved it, with which evidence, over the POA&M | It exists |
| quality-assurance | `device-testing:iot` | How much testing each item needs, who tests it, and what an AI may do | `effort-for-all-skills.csv` | who made, tested and approved it, with which evidence, over the POA&M | It exists |
| quality-assurance | `defect-testing:python` | How much testing each program needs, and who tests it | `effort-for-all-skills.csv` | Its own report | It exists |
| quality-assurance | `defect-testing:c` | How much testing each program needs, and who tests it | `effort-for-all-skills.csv` | Its own report | It exists |
| quality-assurance | `defect-testing:cpp` | How much testing each program needs, and who tests it | `effort-for-all-skills.csv` | Its own report | It exists |
| quality-assurance | `defect-testing:java` | How much testing each program needs, and who tests it | `effort-for-all-skills.csv` | Its own report | It exists |
| quality-assurance | `defect-testing:nodejs` | How much testing each program needs, and who tests it | `effort-for-all-skills.csv` | Its own report | It exists |
| quality-assurance | `defect-testing:dotnet` | How much testing each program needs, and who tests it | `effort-for-all-skills.csv` | Its own report | It exists |
| quality-assurance | `defect-testing:vba` | How much testing each program needs, and who tests it | `effort-for-all-skills.csv` | Its own report | It exists |
| quality-assurance | `defect-testing:shell` | How much testing each program needs, and who tests it | `effort-for-all-skills.csv` | Its own report | It exists |
| quality-assurance | `defect-testing:go` | How much testing each program needs, and who tests it | `effort-for-all-skills.csv` | Its own report | It exists |
| quality-assurance | `defect-testing:kotlin` | How much testing each program needs, and who tests it | `effort-for-all-skills.csv` | Its own report | It exists |
| quality-assurance | `verification:independent` | Each criterion as a claim to verify, and the independence it needs | `criteria-for-verification.csv, effort-for-all-skills.csv` | verification-report.json | It exists |
| quality-assurance | `validation:intended-use` | The effort, and who may decide for the users | `effort-for-all-skills.csv` | validation-report.json, and handoffs about use and people | It exists |
| quality-assurance | `quality-control:change` | Limits for inspectors, and the dates on which lists and duties are looked at again | `limits-for-quality-control.txt, maintenance-for-quality-control.csv` | quality-report.json, with the results of planted mistakes | It exists |
| quality-assurance | `corrective-action:root-cause` | Critical misses of an AI, missed goals, and changes of the process that did not hold | `cases-for-corrective-action.csv` | corrective-action-report.json, with causes behind three cases or more | It exists |
| quality-assurance | `requirement-testing:iec-62443` | The security criteria, and the effort | `criteria-for-verification.csv, effort-for-all-skills.csv` | results-for-quality-assurance.csv: a result for each criterion | It exists |
| quality-assurance | `functional-acceptance:test` | Criteria, gates and evidence for FAT, SAT and UAT | `criteria-for-verification.csv, effort-for-all-skills.csv` | results-for-quality-assurance.csv: a result for each criterion | It exists |
| quality-assurance | `operational-test:evaluation` | Criteria that need time, load and real use | `criteria-for-verification.csv, effort-for-all-skills.csv` | results-for-quality-assurance.csv: a result over time for each criterion | It exists |
| plc-logic-engineering | `application-testing:api` | Each API, screen and application that feeds control: what the controller checks of it, and what it could move | `elements.csv` | id, what, kind, consequence, built_by, feeds, checks | It exists |
| plc-logic-engineering | `device-testing:iot` | Each IoT device and edge controller that feeds control, and what the controller checks of it | `elements.csv` | Its own report | It exists |
| plc-logic-engineering | `ai-testing:models` | Each model whose value, advice or code reaches control | `elements.csv` | Its own report | It exists |
| plc-logic-engineering | `ai-testing:agents` | Each agent that can write logic, values or commands | `elements.csv` | Its own report | It exists |
| plc-logic-engineering | `requirement-testing:iec-62443` | What failed or was shown, for each requirement of 62443-4-2 behind it | `never-list.csv` | iec62443-report.json: the level of the part, its system and zone | It exists |
| plc-logic-engineering | `functional-acceptance:test` | What must never happen, as cases for the factory and the site | `test-cases-for-fat-and-sat.csv` | requirement-results.csv: what really happened at the device | It exists |
| plc-logic-engineering | `verification:independent` | Every condition that somebody else has to try | `work-for-verification.csv` | claims | It exists |
| plc-logic-engineering | `validation:intended-use` | Whether people notice it in time and can act | `needs-for-validation.csv` | needs | It exists |
| plc-logic-engineering | `dynamic-testing:input-output` | Conditions that only the running device can show | `requests-for-dynamic-testing.csv` | results-for-plc-logic-engineering.csv: whether it really happened. A person records it with test | It exists |
| plc-logic-engineering | `corrective-action:root-cause` | What can happen, as cases | `cases-for-corrective-action.csv` | Its own report | It exists |
| plc-logic-engineering | `logic-testing:safety-logic` | Whether each condition of a protection can happen, and what the safety function does then | `requests-for-safety.csv` | answers-for-other-skills.csv, with the answer of the functional safety person | It exists |
| safety-systems-testing | `dynamic-testing:input-output` | Cases for votes, trip points, times, faults, resets, bypasses, power loss and final elements, in the mode that the functional safety person signs | `cases-for-dynamic-testing.csv` | results-for-safety-systems-testing.csv, over collect --dynamic | It exists |
| safety-systems-testing | `functional-acceptance:test` | The same cases for the FAT and SAT sheet | `test-cases-for-fat-and-sat.csv` | results, recorded with safety.py test | It exists |
| safety-systems-testing | `engineering-check:plc-logic` | Each safety function as a protection, with its signals, for all conditions of the never list | `elements-for-plc-logic.csv` | never-list-report.json, over collect --plc | It exists |
| safety-systems-testing | `verification:independent` | Requirement of each function, and what was compared, searched or tested, for a second look | `requirements.csv, work-for-verification.csv` | verification-report.json, read by a person | It exists |
| safety-systems-testing | `validation:intended-use` | Whether people know what to do, and whether the proof test can be done as written | `needs-for-validation.csv` | validation-report.json, read by a person | It exists |
| safety-systems-testing | `corrective-action:root-cause` | Every problem of a safety function | `cases-for-corrective-action.csv` | the cause, and functions like it that have to be looked at | It exists |
| safety-systems-testing | `quality-assurance:process` | State of each function, late proof tests, and which assessment has to be there before a load | `state-of-functions.csv` | effort-for-all-skills.csv | It exists |
| safety-systems-testing | `remediation:pull-request` | Which cases have to be repeated for each function after a fix | `state-of-functions.csv` | what was applied, where and when | It exists |
| safety-systems-testing | `reference:cwe-cpe-cci` | Which safety function stands at the end of a path, and what weakness in it | `state-of-functions.csv` | design rules | It exists |
| safety-systems-testing | `reference:controls-benchmarks` | Which functions share something with a changed system, and which cases show that they still act in time | `state-of-functions.csv` | the changes | It exists |
| safety-systems-testing | `requirement-testing:iec-62443` | Access, key switch, network and border of the safety zone, for each requirement | `safety-report.json` | level of the safety zone | It exists |
| api-application-testing | `device-testing:iot` | Every check on firmware, boot, update, memory, radio, ports and chips, and every test that needs the device on a bench. **168 checks** | `work-for-device-testing.csv` | id, result, observed, who, kind, where, evidence | It exists |
| api-application-testing | `engineering-check:plc-logic` | Each part that reaches control, as an element of the never list, with what it feeds and checks | `elements-for-plc-logic.csv` | chain, checked, missing | It exists |
| api-application-testing | `ai-testing:models` | Parts that use an AI model: whether its answer can become a query, a command, a page or a setpoint | `work-for-ai-testing.csv` | id, result, observed, who, kind, where, evidence | It exists |
| api-application-testing | `ai-testing:agents` | Parts that an AI agent can use as a tool, with the rights it has there | `work-for-ai-testing.csv` | id, result, observed, who, kind, where, evidence | It exists |
| api-application-testing | `defect-testing:c` | Memory of native code in an application | `work-for-defect-testing.csv` | Its own report | It exists |
| api-application-testing | `defect-testing:cpp` | Memory and lifetime of C++ code in an application | `work-for-defect-testing.csv` | Its own report | It exists |
| api-application-testing | `defect-testing:java` | Queries, files, stored objects and rights in the Java code of a server, gateway or Android app | `work-for-defect-testing.csv` | Its own report | It exists |
| api-application-testing | `defect-testing:nodejs` | Queries, files, pages, tokens and rights in the JavaScript or TypeScript code of a server, page or app | `work-for-defect-testing.csv` | Its own report | It exists |
| api-application-testing | `defect-testing:dotnet` | Queries, files, stored objects, pages, tokens and rights in the C# code of a server, page or service | `work-for-defect-testing.csv` | Its own report | It exists |
| api-application-testing | `defect-testing:vba` | Queries, files, pages, sessions and rights in classic ASP pages and Visual Basic .NET services | `work-for-defect-testing.csv` | Its own report | It exists |
| api-application-testing | `defect-testing:shell` | Commands, files and rights in web programs written in a shell, and in scripts that call or start the service | `work-for-defect-testing.csv` | Its own report | It exists |
| api-application-testing | `defect-testing:go` | Queries, files, pages, tokens, goroutines and rights in the Go code of a server, gateway or gRPC service | `work-for-defect-testing.csv` | Its own report | It exists |
| api-application-testing | `defect-testing:kotlin` | Open parts, links, web views, storage, tokens and rights in the Kotlin code of an app, and routes, queries and rights in a service | `work-for-defect-testing.csv` | Its own report | It exists |
| api-application-testing | `requirement-testing:iec-62443` | What failed or was shown, for each requirement of 62443-4-2 behind it | `checks.csv` | iec62443-report.json: the level of the part, its system and zone | It exists |
| api-application-testing | `functional-acceptance:test` | What must never happen in a program or interface, as cases for the factory and the site | `test-cases-for-fat-and-sat.csv` | requirement-results.csv: what really happened | It exists |
| api-application-testing | `verification:independent` | Every check that somebody else has to try | `work-for-verification.csv` | claims | It exists |
| api-application-testing | `corrective-action:root-cause` | What happens, as cases | `cases-for-corrective-action.csv` | Its own report | It exists |
| api-application-testing | `logic-testing:safety-logic` | Whether what an interface lets through can reach a safety function | `requests-for-safety.csv` | answers-for-other-skills.csv, with the answer of the functional safety person | It exists |
| ai-model-testing | `ai-testing:agents` | Every check on tools, rights, approvals, memory of agents and MCP. **179 checks** | `work-for-agent-testing.csv` | id, result, observed, who, kind, where, evidence | It exists |
| ai-model-testing | `engineering-check:plc-logic` | Each AI whose value reaches control, and each program that an AI wrote or converted | `elements-for-plc-logic.csv, logic-for-plc-logic.csv` | what can happen, recorded with test | It exists |
| ai-model-testing | `application-testing:api` | The interface, login, server and database around the model, and the answers to what that skill asked about it | `parts-for-application-testing.csv, results-for-application-testing.csv` | id, skill, part, must_never_happen, how_to_try, consequence | It exists |
| ai-model-testing | `device-testing:iot` | Edge computers with a model: firmware, accelerator, and whether the model can be read or changed there. **10 checks** | `work-for-device-testing.csv` | id, result, observed, who, kind, where, evidence | It exists |
| ai-model-testing | `functional-acceptance:test` | What an AI feature must never do, as cases for the factory and the site | `test-cases-for-fat-and-sat.csv` | requirement-results.csv: what really happened | It exists |
| ai-model-testing | `verification:independent` | Every check that somebody else has to try | `work-for-verification.csv` | claims | It exists |
| ai-model-testing | `validation:intended-use` | Whether people notice wrong advice in time, and can work without the AI | `needs-for-validation.csv` | Its own report | It exists |
| ai-model-testing | `corrective-action:root-cause` | What happens, as cases | `cases-for-corrective-action.csv` | Its own report | It exists |
| ai-model-testing | `logic-testing:safety-logic` | AI in safety work, and safety programs that an AI wrote | `requests-for-safety.csv` | answers-for-other-skills.csv, with the answer of the functional safety person | It exists |
| ai-agent-testing | `ai-testing:models` | The model behind each agent, and the results of the checks on tools, rights and MCP that it passed on | `parts-for-ai-model-testing.csv, results-for-ai-model-testing.csv` | id, part, check, official_name, must_never_happen | It exists |
| ai-agent-testing | `engineering-check:plc-logic` | Each agent and tool server whose value reaches control | `elements-for-plc-logic.csv` | what can happen, recorded with test | It exists |
| ai-agent-testing | `application-testing:api` | The interface, login and network of each tool server, and the answers to what that skill asked about agents | `parts-for-application-testing.csv, results-for-application-testing.csv` | id, skill, part, must_never_happen, how_to_try, consequence | It exists |
| ai-agent-testing | `device-testing:iot` | Agents and tool servers on edge devices, HMIs and controllers: keys, files and the time that control needs | `work-for-device-testing.csv` | id, result, observed, who, kind, where, evidence | It exists |
| ai-agent-testing | `protocol-testing:mcp` | Details of logins, handles and addresses in the messages of MCP. **6 checks** | `work-for-protocol-testing.csv` | id, result, observed, who, kind, where, evidence | Somebody who knows OAuth and MCP tries it on a copy, and records it with collect --protocol |
| ai-agent-testing | `functional-acceptance:test` | What an agent must never do, as cases for the factory and the site | `test-cases-for-fat-and-sat.csv` | requirement-results.csv: what really happened | It exists |
| ai-agent-testing | `verification:independent` | Every check that somebody else has to try | `work-for-verification.csv` | claims | It exists |
| ai-agent-testing | `validation:intended-use` | Whether people notice, approve with a look, stop it, and take over | `needs-for-validation.csv` | Its own report | It exists |
| ai-agent-testing | `corrective-action:root-cause` | What happens, as cases | `cases-for-corrective-action.csv` | Its own report | It exists |
| ai-agent-testing | `logic-testing:safety-logic` | Every way from an agent to a protection | `requests-for-safety.csv` | answers-for-other-skills.csv, with the answer of the functional safety person | It exists |
| iot-device-testing | `application-testing:api` | The web page, cloud and app of each device, and the results of the checks on firmware, boot, ports and radio that it passed on | `parts-for-application-testing.csv, results-for-application-testing.csv` | id, part, check, official_name, must_never_happen, how_to_try, what_was_seen_here, consequence, not_by | It exists |
| iot-device-testing | `ai-testing:models` | The results of the checks on AI that runs on a device | `results-for-ai-model-testing.csv` | id, part, check, official_name, must_never_happen, how_to_try, what_was_seen_here, consequence, not_by | It exists |
| iot-device-testing | `ai-testing:agents` | The results for agents and tool servers that run on a device | `results-for-ai-agent-testing.csv` | id, part, check, official_name, must_never_happen, how_to_try, what_was_seen_here, consequence, not_by | It exists |
| iot-device-testing | `engineering-check:plc-logic` | Each device whose value or command reaches control, with what it checks | `elements-for-plc-logic.csv` | what can happen, recorded with test | It exists |
| iot-device-testing | `requirement-testing:iec-62443` | What failed or was shown, for each requirement of 62443-4-2 behind it | `checks.csv` | iec62443-report.json: the level of the part, its system and zone | It exists |
| iot-device-testing | `functional-acceptance:test` | What must never happen in a device, as cases for the factory and the site | `test-cases-for-fat-and-sat.csv` | requirement-results.csv: what really happened | It exists |
| iot-device-testing | `verification:independent` | Every check that somebody else has to try | `work-for-verification.csv` | claims | It exists |
| iot-device-testing | `validation:intended-use` | Whether people notice a bypass, a test mode or a wrong panel, and bring a device back | `needs-for-validation.csv` | Its own report | It exists |
| iot-device-testing | `corrective-action:root-cause` | What happens, as cases | `cases-for-corrective-action.csv` | Its own report | It exists |
| iot-device-testing | `dynamic-testing:input-output` | Outputs, load and recovery that only a running device on a bench can show | `test-cases-for-fat-and-sat.csv` | results-for-iot-device-testing.csv: result, what was seen, by whom, and evidence. A person records it with test | It exists |

### What a planned skill has to take on its first day

| Planned skill | Takes from | Reads | Gives back |
|---|---|---|---|
| Model Context Protocol (MCP) (`protocol-testing:mcp`) | ai-agent-testing | `work-for-protocol-testing.csv`: id, part, check, official_name, must_never_happen, how_to_try, what_was_seen_here, consequence, not_by | id, result, observed, who, kind, where, evidence |

## Every part, shown in real use

Every part of the stack is also shown in real use. The skill of the part finds defects; validation shows that what the part carries or does is right for the people who use it. When a part changes, everything that is built on it and used in the system is looked at again.

| Layer | Parts | What validation shows for each |
|---|---|---|
| Programming language | 17 | What runs in the part does its job with real data and real load, also after a stop and a restart |
| Control logic | 8 | The logic in the part does what the operators and the process need in every mode: automatic, manual, start, stop, hold and restart |
| Operating system | 6 | The part carries its applications through real load, updates, restarts and lost connections, and the users can keep working |
| Real-time operating system | 11 | The part keeps its times under the worst real load, and the device ends in its safe state when a task stops, memory runs out or power goes away |
| Virtualization and containers | 12 | What runs on the part does its job on time under real load, also while the host restarts, updates, moves it or loses a part, and the users can keep working |
| Peripheral | 12 | What is shown or done at the part is what is really happening, and the users see it when it is not |
| Protocol | 87 | What goes over the part arrives with the right value, unit, time and quality, and the users see it when it does not |
| Conduit | 24 | The part works in the real place, with its distances, noise, weather and other equipment, and the users see it when it fails |

## Every part, checked before release

Checks that quality control adds when a change or delivery touches a part of the stack. The skill of the part finds the defects; quality control makes sure that this was done before the release.

| Layer | Checks |
|---|---|
| Programming language | The part: the defect testing of this language was run on the released version, and every finding has a decision<br>The part: compiler, libraries and their versions are the approved ones, and are still supported |
| Control logic | The part: every mode was tried on a simulator or test controller: automatic, manual, start, stop, hold, restart, and failed inputs<br>The part: no forced value, bypass or unused routine is left, and the comparison with the approved logic shows only the change |
| Operating system | The part: version, updates, services, accounts and drivers are the approved ones, and the version is still supported<br>The part: a restart and the way back from an update were tried on a copy or test system, and everything that has to run came up by itself |
| Real-time operating system | The part: version, kernel settings and board package are the approved ones, and the maker said in writing how long they get fixes<br>The part: priorities, stack limits, memory protection and watchdog were tried under the worst load on a bench or spare, and every time limit held |
| Virtualization and containers | The part: version, hosts, guests, containers, images and accounts with rights over them are the approved ones, and the version is still supported<br>The part: a restart of the host, and bringing back a backup, were tried on a copy or test system, and the program, setpoints and users afterwards were the approved ones |
| Peripheral | The part: firmware, settings and calibration are the approved and valid ones<br>The part: what is shown or done was compared with an independent reading |
| Protocol | The part: addresses, data points, units, scaling and time limits match the approved list at both ends<br>The part: a lost, late or wrong message was tried on a test system, and leads to the agreed behavior |
| Conduit | The part: route, length, connectors, shielding or signal strength are within limits, measured in the real place<br>The part: nothing is connected that is not on the drawing |

## Build plan

One skill at a time, each in its own pull request, and nothing is dropped. A skill is marked as done in its own pull request, so this page is right when that is merged. The build stops when a finished skill is missing here.

| Topic | Done | Still to come | Status |
|---|---|---|---|
| Shared verification, quality and tracking skills | Quality assurance, Verification, Validation, Quality control, Corrective action, Weakness prevention, Controls and benchmarks, POA&M, punch list, workflow and traceability, Remediation | None left | 9 of 9 done |
| What must never happen: control logic, APIs, AI and IoT on one list | PLC and control logic engineering: what must never happen, API and application testing, AI model testing, AI agent testing, IoT and embedded device testing | None left | 5 of 5 done |
| Test and acceptance skills | ISA/IEC 62443-3-3 and 4-2 technical testing, Acceptance testing: FAT, SAT and UAT, Operational test and evaluation, Dynamic testing, Intrusive test case V&V | None left | 5 of 5 done |
| Languages | Python, C, SQL, C++, Java, JavaScript, TypeScript and Node.js, C# and .NET, Visual Basic and VBA, Shell and PowerShell, Go, Kotlin | Assembly, Rust, Objective-C, Swift, R, VHDL and Verilog | 11 of 17 done |
| Control logic | Safety logic | Structured Text, Ladder Diagram, Function Block Diagram, Sequential Function Chart, Instruction List | 1 of 6 done |
| Operating systems | None yet | Linux, Windows, FreeBSD, Android, iOS and iPadOS, macOS | 0 of 6 done |
| Real-time operating systems | None yet | VxWorks, QNX, Windows CE and Windows Embedded Compact, Nucleus, FreeRTOS, ThreadX, Zephyr, INTEGRITY, PikeOS, LynxOS, RTEMS | 0 of 11 done |
| Virtualization and containers | None yet | VMware, Hyper-V, KVM and QEMU, VirtualBox, Xen, Real-time and embedded hypervisors, Docker and Podman, Kubernetes, Edge app platforms, Virtual and software PLCs, Firmware emulators, Controller and HMI emulators | 0 of 12 done |
| Peripherals, one by one | None yet | Sensors and transmitters, Valves, actuators and positioners, Drives and motor starters, Remote I/O modules, Protective relays and meters, HMI panels and operator tablets, Gateways and protocol converters, Radios, modems and antennas, Cameras and access control, USB devices and engineering laptops, Handheld communicators and calibrators, UPS, PDU and power supplies | 0 of 12 done |
| Protocols, one by one | None yet | Modbus TCP, Modbus RTU and ASCII, EtherNet/IP and CIP, PROFINET, Siemens S7comm and S7comm-Plus, BACnet/IP and MS/TP, Niagara Fox, Foxs and oBIX, OPC UA, DNP3 and Secure Authentication, IEC 60870-5-104, IEC 61850 MMS, IEC 61850 GOOSE and Sampled Values, EtherCAT, PROFIBUS DP and PA, OPC DA and Classic, MQTT and MQTT-SN, HART and HART-IP, CIP Safety, PROFIsafe, BACnet/SC, Schneider UMAS, Mitsubishi SLMP and MELSEC, CC-Link IE, Omron FINS, KNX, LonWorks, FOUNDATION Fieldbus, Automatic tank gauges | 0 of 28 done |
| The rest of the stack, one by one | None yet | Every conduit, and every other logic language and protocol on this page, with the IT protocols that they use | Coming |

### Required, and not finished until they exist

Never in running production. A weakness that exists only in production is tested in an approved production maintenance window, while the process is down. The AI asks a person first, and the approval is recorded with the finding.

| Skill | Why it is needed | What it covers | Until it exists | Status |
|---|---|---|---|---|
| Dynamic testing (`dynamic-testing:input-output`) | Reading source and testing single functions cannot show how a running interface treats real input | Every interface of every language, protocol and device: wrong, missing, oversized, late and hostile input, and the output it gives | Not needed any more | Available |

### What to put into the planned skills, so that they close the gaps of the finished ones

Each finished skill lists its gaps, why they exist, and what a person adds, how and where. Some of them are closed best by a skill that is still to come. Whoever builds that skill starts with its rows here.

| Planned skill | What to add to it | Closes part of |
|---|---|---|
| Assembly (`defect-testing:assembly`) | Startup code and interrupt entry of each processor, which these compilers leave to assembly | [C-GAP-04](./Programming_Languages/c-security-defect-testing/GAPS.md#c-gap-04) Commercial and small embedded compilers |
| Assembly (`defect-testing:assembly`) | Startup code and interrupt entry of each processor, which these compilers leave to assembly | [CPP-GAP-04](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-04) Embedded and plant toolchains |
| Assembly (`defect-testing:assembly`) | Assembly in Go packages, compared with the version in Go | [GO-GAP-04](./Programming_Languages/go-security-defect-testing/GAPS.md#go-gap-04) Go that calls C, and assembly |
| Assembly (`defect-testing:assembly`) | Start code and drivers without source | [IOT-GAP-01](./Engineering_References/iot-device-testing/GAPS.md#iot-gap-01) Firmware files |
| Rust (`defect-testing:rust`) | Crates, compared with OSV | [WP-GAP-04](./Engineering_References/weakness-prevention/GAPS.md#wp-gap-04) Open source packages |
| Objective-C (`defect-testing:objective-c`) | The Objective-C and Swift side of XPC, Keychain and app permissions, because most Mac code calls these from there | [C-GAP-01](./Programming_Languages/c-security-defect-testing/GAPS.md#c-gap-01) macOS |
| Objective-C (`defect-testing:objective-c`) | The Objective-C side of XPC, Keychain and app permissions | [CPP-GAP-02](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-02) macOS, iOS and Objective-C++ |
| Objective-C (`defect-testing:objective-c`) | Old parts of an app in Objective-C | [KT-GAP-02](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-02) iOS, macOS and Swift |
| Swift (`defect-testing:swift`) | The Swift part of iPhone and iPad apps | [JS-GAP-07](./Programming_Languages/javascript-security-defect-testing/GAPS.md#js-gap-07) Apps, extensions, cloud functions and tool servers |
| Swift (`defect-testing:swift`) | The Swift side of an app, and its border to Kotlin | [KT-GAP-02](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-02) iOS, macOS and Swift |
| Structured Text (`logic-testing:structured-text`) | A retest command that runs in a simulator, because controller logic has no other safe way | [FIX-GAP-01](./Workflow_and_Traceability/approved-fix-remediation/GAPS.md#fix-gap-01) Languages without a skill |
| Ladder Diagram (`logic-testing:ladder`) | A form of a rung that can be compared, so a changed contact is shown as such | [VAL-GAP-01](./Verification_and_Validation/validation/GAPS.md#val-gap-01) Exports of controllers and devices |
| Ladder Diagram (`logic-testing:ladder`) | Jumps, and the instructions of each maker | [PLC-GAP-02](./Engineering_References/plc-logic-engineering/GAPS.md#plc-gap-02) Parts of the languages that are not searched |
| Ladder Diagram (`logic-testing:ladder`) | Difference of two ladder programs, contact by contact | [AIM-GAP-05](./Engineering_References/ai-model-testing/GAPS.md#aim-gap-05) Projects in the format of the maker |
| Function Block Diagram (`logic-testing:fbd`) | PID and motion blocks | [PLC-GAP-02](./Engineering_References/plc-logic-engineering/GAPS.md#plc-gap-02) Parts of the languages that are not searched |
| Function Block Diagram (`logic-testing:fbd`) | Difference of two FBD programs, wire by wire | [AIM-GAP-05](./Engineering_References/ai-model-testing/GAPS.md#aim-gap-05) Projects in the format of the maker |
| Sequential Function Chart (`logic-testing:sfc`) | GRAPH of Siemens and SFC of Rockwell with their settings | [PLC-GAP-02](./Engineering_References/plc-logic-engineering/GAPS.md#plc-gap-02) Parts of the languages that are not searched |
| Instruction List (`logic-testing:instruction-list`) | STL and jumps | [PLC-GAP-02](./Engineering_References/plc-logic-engineering/GAPS.md#plc-gap-02) Parts of the languages that are not searched |
| Linux (`os-testing:linux`) | How Linux loads, starts and isolates programs and drivers | [CPP-GAP-12](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-12) Libraries, robots, kernels and GPUs |
| Linux (`os-testing:linux`) | How the service, its user and its folders are protected on the gateway | [JS-GAP-02](./Programming_Languages/javascript-security-defect-testing/GAPS.md#js-gap-02) Node-RED flows at work |
| Linux (`os-testing:linux`) | Settings of Linux with what each one does, protects and breaks near a plant | [KB-GAP-01](./Engineering_References/controls-and-benchmarks/GAPS.md#kb-gap-01) More benchmarks |
| Linux (`os-testing:linux`) | What to look for in the Linux image of a device: version, services, accounts, keys and update | [IOT-GAP-01](./Engineering_References/iot-device-testing/GAPS.md#iot-gap-01) Firmware files |
| Windows (`os-testing:windows`) | How Windows loads, starts, isolates and updates programs and drivers, with test places for old and new versions | [C-GAP-02](./Programming_Languages/c-security-defect-testing/GAPS.md#c-gap-02) Windows |
| Windows (`os-testing:windows`) | How Windows loads, starts, isolates and updates programs and drivers, with test places for old and new versions | [CPP-GAP-01](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-01) Windows, COM and the Microsoft compiler |
| Windows (`os-testing:windows`) | How Windows starts, isolates and updates the programs and services that run Java | [JAVA-GAP-03](./Programming_Languages/java-security-defect-testing/GAPS.md#java-gap-03) Windows, macOS and other processors |
| Windows (`os-testing:windows`) | How Windows starts, isolates and updates the programs and services that run on Node.js and Electron | [JS-GAP-04](./Programming_Languages/javascript-security-defect-testing/GAPS.md#js-gap-04) Windows, macOS and other processors |
| Windows (`os-testing:windows`) | How Windows starts, isolates and updates the programs and services that run .NET | [CS-GAP-01](./Programming_Languages/csharp-security-defect-testing/GAPS.md#cs-gap-01) Windows, .NET Framework, screens, services and COM |
| Windows (`os-testing:windows`) | How Windows starts, isolates and updates a service written in Go | [GO-GAP-02](./Programming_Languages/go-security-defect-testing/GAPS.md#go-gap-02) Windows, macOS and FreeBSD |
| Windows (`os-testing:windows`) | How Windows starts, isolates and updates programs | [KT-GAP-05](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-05) Windows and macOS |
| Windows (`os-testing:windows`) | Settings of Windows with what each one does, protects and breaks near a plant | [KB-GAP-01](./Engineering_References/controls-and-benchmarks/GAPS.md#kb-gap-01) More benchmarks |
| FreeBSD (`os-testing:freebsd`) | Jails, services and file rights around a Go program | [GO-GAP-02](./Programming_Languages/go-security-defect-testing/GAPS.md#go-gap-02) Windows, macOS and FreeBSD |
| FreeBSD (`os-testing:freebsd`) | Settings of FreeBSD with what each one does, protects and breaks near a plant | [KB-GAP-01](./Engineering_References/controls-and-benchmarks/GAPS.md#kb-gap-01) More benchmarks |
| Android (`os-testing:android`) | How Android starts, isolates and updates apps, and what each version protects | [JAVA-GAP-04](./Programming_Languages/java-security-defect-testing/GAPS.md#java-gap-04) Android, Java ME, Java Card and real-time Java |
| Android (`os-testing:android`) | How Android isolates and updates the app around the page | [JS-GAP-07](./Programming_Languages/javascript-security-defect-testing/GAPS.md#js-gap-07) Apps, extensions, cloud functions and tool servers |
| Android (`os-testing:android`) | How Android starts, isolates and updates apps, and what each version protects | [KT-GAP-01](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-01) Android on a phone or emulator |
| Android (`os-testing:android`) | Settings of Android with what each one does, protects and breaks near a plant | [KB-GAP-01](./Engineering_References/controls-and-benchmarks/GAPS.md#kb-gap-01) More benchmarks |
| iOS and iPadOS (`os-testing:ios`) | How iOS signs, starts, isolates and updates apps, with a device as test place | [C-GAP-01](./Programming_Languages/c-security-defect-testing/GAPS.md#c-gap-01) macOS |
| iOS and iPadOS (`os-testing:ios`) | How iOS signs, starts, isolates and updates apps | [CPP-GAP-02](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-02) macOS, iOS and Objective-C++ |
| iOS and iPadOS (`os-testing:ios`) | The same for iPhone and iPad | [JS-GAP-07](./Programming_Languages/javascript-security-defect-testing/GAPS.md#js-gap-07) Apps, extensions, cloud functions and tool servers |
| iOS and iPadOS (`os-testing:ios`) | How iOS isolates and updates apps | [KT-GAP-02](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-02) iOS, macOS and Swift |
| iOS and iPadOS (`os-testing:ios`) | Settings of iOS and iPadOS with what each one does, protects and breaks near a plant | [KB-GAP-01](./Engineering_References/controls-and-benchmarks/GAPS.md#kb-gap-01) More benchmarks |
| macOS (`os-testing:macos`) | How macOS signs, starts, isolates and updates programs, with a Mac as test place | [C-GAP-01](./Programming_Languages/c-security-defect-testing/GAPS.md#c-gap-01) macOS |
| macOS (`os-testing:macos`) | How macOS signs, starts, isolates and updates programs | [CPP-GAP-02](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-02) macOS, iOS and Objective-C++ |
| macOS (`os-testing:macos`) | The same for macOS | [JAVA-GAP-03](./Programming_Languages/java-security-defect-testing/GAPS.md#java-gap-03) Windows, macOS and other processors |
| macOS (`os-testing:macos`) | The same for macOS | [JS-GAP-04](./Programming_Languages/javascript-security-defect-testing/GAPS.md#js-gap-04) Windows, macOS and other processors |
| macOS (`os-testing:macos`) | The same for macOS | [KT-GAP-05](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-05) Windows and macOS |
| macOS (`os-testing:macos`) | Settings of macOS with what each one does, protects and breaks near a plant | [KB-GAP-01](./Engineering_References/controls-and-benchmarks/GAPS.md#kb-gap-01) More benchmarks |
| VxWorks (`rtos-testing:vxworks`) | Priorities, stack depth, interrupts and watchdog, measured on the board | [C-GAP-05](./Programming_Languages/c-security-defect-testing/GAPS.md#c-gap-05) Behavior on the real board |
| VxWorks (`rtos-testing:vxworks`) | The same for VxWorks, with C++ exceptions and real time processes | [CPP-GAP-05](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-05) Behavior on the real target |
| VxWorks (`rtos-testing:vxworks`) | How to tell the version from the image or the network, and what each version brings along | [IOT-GAP-01](./Engineering_References/iot-device-testing/GAPS.md#iot-gap-01) Firmware files |
| QNX (`rtos-testing:qnx`) | The same for QNX, with its message passing and C++ resource managers | [CPP-GAP-05](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-05) Behavior on the real target |
| Windows CE and Windows Embedded Compact (`rtos-testing:windows-ce`) | What Windows CE and its .NET Compact Framework protect, and what not | [CS-GAP-03](./Programming_Languages/csharp-security-defect-testing/GAPS.md#cs-gap-03) Old .NET, from 1.0 to 3.5, and Compact Framework |
| FreeRTOS (`rtos-testing:freertos`) | Priorities, stack depth, interrupts and watchdog, measured on the board | [C-GAP-05](./Programming_Languages/c-security-defect-testing/GAPS.md#c-gap-05) Behavior on the real board |
| FreeRTOS (`rtos-testing:freertos`) | Priorities, stack depth, interrupts and watchdog, measured on the board | [CPP-GAP-05](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-05) Behavior on the real target |
| KVM and QEMU (`virtualization-testing:kvm-qemu`) | Running code of a controller in QEMU, and what an emulator gets wrong | [GO-GAP-03](./Programming_Languages/go-security-defect-testing/GAPS.md#go-gap-03) Small and 32-bit processors |
| Valves, actuators and positioners (`peripheral-testing:actuators`) | Valves, positioners and their feedback | [PLC-GAP-03](./Engineering_References/plc-logic-engineering/GAPS.md#plc-gap-03) The real controller and wiring |
| Drives and motor starters (`peripheral-testing:drives`) | Drives, contactors and their feedback | [PLC-GAP-03](./Engineering_References/plc-logic-engineering/GAPS.md#plc-gap-03) The real controller and wiring |
| Drives and motor starters (`peripheral-testing:drives`) | Logic in the parameters of drives | [PLC-GAP-10](./Engineering_References/plc-logic-engineering/GAPS.md#plc-gap-10) Exports of each platform |
| Remote I/O modules (`peripheral-testing:remote-io`) | The function test of each channel, with limits, in the form of the results list | [QC-GAP-02](./Quality_and_Improvement/quality-control/GAPS.md#qc-gap-02) Checks with instruments and on site |
| Protective relays and meters (`peripheral-testing:relays-meters`) | Settings and logic equations of relays, IEDs and meters | [PLC-GAP-10](./Engineering_References/plc-logic-engineering/GAPS.md#plc-gap-10) Exports of each platform |
| HMI panels and operator tablets (`peripheral-testing:hmi`) | Panels and operator stations as devices, most of which run Qt or MFC programs | [CPP-GAP-12](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-12) Libraries, robots, kernels and GPUs |
| HMI panels and operator tablets (`peripheral-testing:hmi`) | Panels and tablets around the page: kiosk mode, ports, updates and the browser inside | [JS-GAP-01](./Programming_Languages/javascript-security-defect-testing/GAPS.md#js-gap-01) HMI and SCADA products |
| HMI panels and operator tablets (`peripheral-testing:hmi`) | Actions, scripts and alarms on screens that an AI has written | [AIM-GAP-05](./Engineering_References/ai-model-testing/GAPS.md#aim-gap-05) Projects in the format of the maker |
| Gateways and protocol converters (`peripheral-testing:gateways`) | What a gateway or converter keeps that its export does not show | [VAL-GAP-02](./Verification_and_Validation/validation/GAPS.md#val-gap-02) What an export leaves out |
| Handheld communicators and calibrators (`peripheral-testing:handhelds`) | Tablets and handheld terminals around a plant, and who holds them | [KT-GAP-03](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-03) Bluetooth, NFC, USB and serial |
| Modbus TCP (`protocol-testing:modbus-tcp`) | Modbus from the outside: addresses, exceptions and gateways | [GO-GAP-06](./Programming_Languages/go-security-defect-testing/GAPS.md#go-gap-06) Plant modules and protocols |
| Modbus TCP (`protocol-testing:modbus-tcp`) | Modbus from the outside: addresses, exceptions and gateways | [KT-GAP-07](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-07) Plant libraries and protocols |
| Modbus TCP (`protocol-testing:modbus-tcp`) | How to show on a test bench that a message caused an effect | [CA-GAP-05](./Quality_and_Improvement/corrective-action/GAPS.md#ca-gap-05) Whether the test of a cause was good |
| Modbus TCP (`protocol-testing:modbus-tcp`) | That a gateway refuses writing for the address of a tool server | [AAG-GAP-02](./Engineering_References/ai-agent-testing/GAPS.md#aag-gap-02) What a tool really does |
| Modbus RTU and ASCII (`protocol-testing:modbus-rtu`) | The devices, addresses and registers behind each connection, as rows for the list of inputs and outputs | [VAL-GAP-08](./Verification_and_Validation/validation/GAPS.md#val-gap-08) Which part touches which |
| EtherNet/IP and CIP (`protocol-testing:ethernet-ip`) | Steps, answers and wrong requests of the protocol as a link for `dynamic-testing`, with a simulated target | [DYN-GAP-02](./Verification_and_Validation/dynamic-testing/GAPS.md#dyn-gap-02) Other protocols |
| Siemens S7comm and S7comm-Plus (`protocol-testing:s7comm`) | Steps, answers and wrong requests of the protocol as a link for `dynamic-testing`, with a simulated target | [DYN-GAP-02](./Verification_and_Validation/dynamic-testing/GAPS.md#dyn-gap-02) Other protocols |
| BACnet/IP and MS/TP (`protocol-testing:bacnet`) | Steps, answers and wrong requests of the protocol as a link for `dynamic-testing`, with a simulated target | [DYN-GAP-02](./Verification_and_Validation/dynamic-testing/GAPS.md#dyn-gap-02) Other protocols |
| BACnet/IP and MS/TP (`protocol-testing:bacnet`) | Priorities and writes behind a building automation portal | [API-GAP-04](./Engineering_References/api-application-testing/GAPS.md#api-gap-04) Protocols behind the interface |
| Niagara Fox, Foxs and oBIX (`protocol-testing:niagara-fox`) | Fox and Foxs from the outside: rights, old stations, and clients that nobody knows | [JAVA-GAP-01](./Programming_Languages/java-security-defect-testing/GAPS.md#java-gap-01) SCADA and building automation products |
| OPC UA (`protocol-testing:opc-ua`) | OPC UA servers and clients in Java: policies, certificates and quality | [JAVA-GAP-01](./Programming_Languages/java-security-defect-testing/GAPS.md#java-gap-01) SCADA and building automation products |
| OPC UA (`protocol-testing:opc-ua`) | OPC UA servers and clients in .NET: policies, certificates and quality | [CS-GAP-02](./Programming_Languages/csharp-security-defect-testing/GAPS.md#cs-gap-02) SCADA, HMI and engineering products |
| OPC UA (`protocol-testing:opc-ua`) | OPC UA policies, certificates and quality | [GO-GAP-06](./Programming_Languages/go-security-defect-testing/GAPS.md#go-gap-06) Plant modules and protocols |
| OPC UA (`protocol-testing:opc-ua`) | OPC UA policies, certificates and quality | [KT-GAP-07](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-07) Plant libraries and protocols |
| OPC UA (`protocol-testing:opc-ua`) | Steps, sessions, roles and wrong requests of the protocol as a link for `dynamic-testing`, with a simulated target | [DYN-GAP-02](./Verification_and_Validation/dynamic-testing/GAPS.md#dyn-gap-02) Other protocols |
| OPC UA (`protocol-testing:opc-ua`) | Policies, users and writable nodes behind an API | [API-GAP-04](./Engineering_References/api-application-testing/GAPS.md#api-gap-04) Protocols behind the interface |
| OPC UA (`protocol-testing:opc-ua`) | What the login of a tool server may write and call in the OPC UA server | [AAG-GAP-02](./Engineering_References/ai-agent-testing/GAPS.md#aag-gap-02) What a tool really does |
| DNP3 and Secure Authentication (`protocol-testing:dnp3`) | Steps, answers and wrong frames of the protocol as a link for `dynamic-testing`, with a simulated target | [DYN-GAP-02](./Verification_and_Validation/dynamic-testing/GAPS.md#dyn-gap-02) Other protocols |
| IEC 61850 MMS (`protocol-testing:iec-61850-mms`) | Who may change settings and control over MMS | [IOT-GAP-05](./Engineering_References/iot-device-testing/GAPS.md#iot-gap-05) Relays and other IEDs |
| IEC 61850 GOOSE and Sampled Values (`protocol-testing:goose-sv`) | What a relay does with a false, old or missing message | [IOT-GAP-05](./Engineering_References/iot-device-testing/GAPS.md#iot-gap-05) Relays and other IEDs |
| EtherCAT (`protocol-testing:ethercat`) | Safety over EtherCAT | [SIS-GAP-07](./Engineering_References/safety-systems-testing/GAPS.md#sis-gap-07) Networks of safety devices |
| OPC DA and Classic (`protocol-testing:opc-da`) | OPC Classic from the outside: rights, wrong items, lost clients, and values without quality | [CPP-GAP-01](./Programming_Languages/cpp-security-defect-testing/GAPS.md#cpp-gap-01) Windows, COM and the Microsoft compiler |
| OPC DA and Classic (`protocol-testing:opc-da`) | OPC Classic from the outside: DCOM rights, old servers and quality | [CS-GAP-02](./Programming_Languages/csharp-security-defect-testing/GAPS.md#cs-gap-02) SCADA, HMI and engineering products |
| MQTT and MQTT-SN (`protocol-testing:mqtt`) | The broker behind the flows: rights, retained values and last will | [JS-GAP-02](./Programming_Languages/javascript-security-defect-testing/GAPS.md#js-gap-02) Node-RED flows at work |
| MQTT and MQTT-SN (`protocol-testing:mqtt`) | Rights in a broker, retained commands and last will | [GO-GAP-06](./Programming_Languages/go-security-defect-testing/GAPS.md#go-gap-06) Plant modules and protocols |
| MQTT and MQTT-SN (`protocol-testing:mqtt`) | Rights in a broker, retained commands and last will | [KT-GAP-07](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-07) Plant libraries and protocols |
| MQTT and MQTT-SN (`protocol-testing:mqtt`) | Topics, wills, retained messages and rights of the broker, from the themes STREAM and FLOW | [API-GAP-04](./Engineering_References/api-application-testing/GAPS.md#api-gap-04) Protocols behind the interface |
| RS-485 (`conduit-testing:rs-485`) | Limits for route, shield, termination and signal, measured on site | [QC-GAP-02](./Quality_and_Improvement/quality-control/GAPS.md#qc-gap-02) Checks with instruments and on site |
| Vendor function blocks and libraries (`logic-testing:vendor-blocks`) | How to export and compare locked blocks of each vendor | [FIX-GAP-02](./Workflow_and_Traceability/approved-fix-remediation/GAPS.md#fix-gap-02) Controllers and devices |
| Vendor function blocks and libraries (`logic-testing:vendor-blocks`) | How to export and compare blocks of each vendor, and which parts change by themselves | [VAL-GAP-01](./Verification_and_Validation/validation/GAPS.md#val-gap-01) Exports of controllers and devices |
| Vendor function blocks and libraries (`logic-testing:vendor-blocks`) | What the blocks of each maker do | [PLC-GAP-02](./Engineering_References/plc-logic-engineering/GAPS.md#plc-gap-02) Parts of the languages that are not searched |
| Vendor function blocks and libraries (`logic-testing:vendor-blocks`) | The blocks and export formats of each maker | [PLC-GAP-10](./Engineering_References/plc-logic-engineering/GAPS.md#plc-gap-10) Exports of each platform |
| Vendor function blocks and libraries (`logic-testing:vendor-blocks`) | What the certified blocks of each maker do | [SIS-GAP-04](./Engineering_References/safety-systems-testing/GAPS.md#sis-gap-04) Certified blocks |
| Vendor function blocks and libraries (`logic-testing:vendor-blocks`) | Blocks of makers that an AI uses wrongly or invents | [AIM-GAP-05](./Engineering_References/ai-model-testing/GAPS.md#aim-gap-05) Projects in the format of the maker |
| Database connections (`protocol-testing:database`) | Accounts and rights of the application in its database | [API-GAP-04](./Engineering_References/api-application-testing/GAPS.md#api-gap-04) Protocols behind the interface |
| Central login (`protocol-testing:directory-login`) | The login service behind an application | [API-GAP-04](./Engineering_References/api-application-testing/GAPS.md#api-gap-04) Protocols behind the interface |
| DLMS/COSEM metering (`protocol-testing:dlms-cosem`) | Roles, keys and the disconnect of a meter | [IOT-GAP-06](./Engineering_References/iot-device-testing/GAPS.md#iot-gap-06) Meters that decide a bill |
| Bluetooth GATT profiles (`protocol-testing:gatt`) | Bluetooth Low Energy from the outside: pairing, rights and answers | [KT-GAP-03](./Programming_Languages/kotlin-security-defect-testing/GAPS.md#kt-gap-03) Bluetooth, NFC, USB and serial |
| HTTP, REST and WebSocket (`protocol-testing:http`) | Headers, cookies, WebSocket and caches between browser and server | [JS-GAP-05](./Programming_Languages/javascript-security-defect-testing/GAPS.md#js-gap-05) Real browsers |
| Model Context Protocol (`protocol-testing:mcp`) | Late, doubled and swapped answers between agent and tool server, and roles of tools, as cases for `dynamic-testing` | [DYN-GAP-02](./Verification_and_Validation/dynamic-testing/GAPS.md#dyn-gap-02) Other protocols |
| Model Context Protocol (`protocol-testing:mcp`) | The messages, logins and versions of MCP itself | [AIM-GAP-02](./Engineering_References/ai-model-testing/GAPS.md#aim-gap-02) Tools, rights and MCP of agents |
| Model Context Protocol (`protocol-testing:mcp`) | The checks marked with `deeper` in `assets/checks.json`, for the edition 2026-07-28 and older ones, and what a client does when an answer breaks off | [AAG-GAP-03](./Engineering_References/ai-agent-testing/GAPS.md#aag-gap-03) Messages of MCP and A2A |
| Model Context Protocol (`protocol-testing:mcp`) | Reads `work-for-protocol-testing.csv`, and gives back the columns of `results-template.csv` | [AAG-GAP-03](./Engineering_References/ai-agent-testing/GAPS.md#aag-gap-03) Messages of MCP and A2A |
| Media redundancy (`protocol-testing:redundancy`) | How long a ring needs, and what control does meanwhile | [IOT-GAP-07](./Engineering_References/iot-device-testing/GAPS.md#iot-gap-07) Network devices |
| SEL ASCII and RTAC (`protocol-testing:sel`) | Access levels of the service port | [IOT-GAP-05](./Engineering_References/iot-device-testing/GAPS.md#iot-gap-05) Relays and other IEDs |
| Serial device servers and gateways (`protocol-testing:serial-gateways`) | What a converter passes, and what it answers when one side is silent | [IOT-GAP-07](./Engineering_References/iot-device-testing/GAPS.md#iot-gap-07) Network devices |
| SNMP (`protocol-testing:snmp`) | Who can read and change a device with SNMP | [IOT-GAP-07](./Engineering_References/iot-device-testing/GAPS.md#iot-gap-07) Network devices |
| CIP Safety (`protocol-testing:cip-safety`) | CIP Safety | [SIS-GAP-07](./Engineering_References/safety-systems-testing/GAPS.md#sis-gap-07) Networks of safety devices |
| PROFIsafe (`protocol-testing:profisafe`) | PROFIsafe | [SIS-GAP-07](./Engineering_References/safety-systems-testing/GAPS.md#sis-gap-07) Networks of safety devices |

### What every new skill does

1. Covers old versions as well as current ones: the language or protocol itself, its tools, its libraries and the platforms it runs on.
2. Covers safety, quality, security and traceability, and the platforms it is used on.
3. Checks interfaces, third-party exposure and what is already public.
4. Starts with the rows for it in the table above.
5. Lists its own gaps in `gaps.json`: what is missing, why, and what a person adds, how and where. An untested platform is a gap, not a footnote.
6. Has a test kit that a person can run where the skill was not tried, with a chapter for both in its guide.
7. Has a guide, tests of its own, and versions for each kind of AI.
8. Arrives in its own pull request.
9. Updates its status everywhere, in its own pull request: the list on top, its table and the build plan show it as done. `build_interdependencies.py --check` names every page that still says it is coming, or does not list it.
10. Has `assets/handoffs.json`: what it passes on, in which file and columns, what comes back, who does the work until the other skill exists, and from whom it takes work. It takes everything that finished skills already pass to it.
11. Uses `Workflow_and_Traceability/attribution`: every step in its record and every report shows who, what, when, where, how and why, for people and AIs.
12. Says whether it only reads, tests on a copy, or connects to real equipment, and where. An AI never connects to running production. Tests on real equipment need an approved place and an order that named people signed, and go through `dynamic-testing` when the skill does not connect itself.
13. Leaves the README of the catalog true: its text, not only its table, is read again and corrected in the pull request of each new skill.

## Adding a part

Add one entry to `stack`, or to `areas` and `links`, in `interdependencies.json`, then run `build_interdependencies.py`. It stops if an entry depends on something that is not listed. Existing skills pick up the change without being edited.

A new skill also needs an entry in `focus.skills`: what safety, quality, security and traceability mean for it. The build puts it into its instructions, its chat variant and its guide.
