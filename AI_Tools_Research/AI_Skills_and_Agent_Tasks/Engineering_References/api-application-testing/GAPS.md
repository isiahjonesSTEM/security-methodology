# Gaps in api-application-testing

What this skill does not do yet, or was never tried on.

**9 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [API-GAP-01](#api-gap-01) | Firmware, boot, memory, radio, ports and chips | Not covered | A device that may break, a bench, and a tester who did not build it | `device` |
| [API-GAP-02](#api-gap-02) | The running interface | Partly covered | A copy outside production, and a named person who approves | `rights` |
| [API-GAP-03](#api-gap-03) | Exports of HMI, SCADA, DCS, building automation and historian products | Not covered | An export without secrets of others, and the permission to use it | `files` |
| [API-GAP-04](#api-gap-04) | Protocols behind the interface | Partly covered | A copy, and the list of open ports from the owner | `way` |
| [API-GAP-05](#api-gap-05) | AI behind or in front of the interface | Partly covered | A copy of the model and the interface | `way` |
| [API-GAP-06](#api-gap-06) | New editions of the lists | Partly covered | The released list and its license | `lists` |
| [API-GAP-07](#api-gap-07) | Outside review | Not tested | People from application security, control, buildings and safety | `review` |
| [API-GAP-08](#api-gap-08) | Real projects, computers and AI models | Not tested | A test system, and people who know it | `model` |
| [API-GAP-09](#api-gap-09) | Programs and apps as built files | Not covered | The maker, or the source code | `files` |

## API-GAP-01

**Firmware, boot, memory, radio, ports and chips.** Nothing checks it yet.

- **What is missing:** 168 checks of ISVS, ISTG, the embedded best practices and the IoT Top 10 need the device. This skill finds which of them apply, and passes them on to `iot-device-testing`. That skill keeps them and records results, but people still do the bench tests.
- **Why it is not in the skill:** They need other tools, other people and the hardware.
- **Why it matters:** A gateway can refuse every wrong call and still start any firmware from its serial port.
- **What to add:** The results of somebody with the device on a bench.
- **How:**
  1. Run `share`, and load `work-for-device-testing.csv` in `iot-device-testing` with `collect --application`.
  2. The tester writes one row for each check into `assets/results-template.csv`, with what was seen and where.
  3. Run `collect --device`. What failed comes onto the list of what happens.
  4. What the tester could not do stays `with another skill`. Say so in the report.
  5. Test native parts of clients and servers with the C and C++ skills. `work-for-defect-testing.csv` lists them.
- **Where:** `assets/results-template.csv`, `references/handoffs.md`
- **Closed when:** Every row of the work file has a result, or a person who explains why not

## API-GAP-02

**The running interface.** Some of it is checked.

- **What is missing:** The tool reads files and compares what a person saw. It sends nothing, so it does not find by itself what only shows when the system runs.
- **Why it is not in the skill:** Sending something unexpected can stop control equipment. That needs its own rules, tools and approvals.
- **Why it matters:** A description can say that a call is refused, and the program does not do it.
- **What to add:** Tests by a person on a copy.
- **How:**
  1. Build a copy, or use the factory test.
  2. Take the themes of the worst way from `plan`, and do what `library THEME` says under how to try it.
  3. Let the owner approve what sends or loads.
  4. Record each with `test`, and the roles with `rights`.
  5. Load each operation as an interface with its fields and roles into `dynamic-testing`. `dyn.py make` writes wrong, repeated, missing and oversized input, and `run` sends it to a lab copy.
  6. Run the intrusive cases with `dynamic-testing`, under an order that lists the intrusive class: Tries the ways that `ways` shows as open, from the first sender to the output, on a bench
- **Where:** `assets/rights-expected-template.csv`
- **Closed when:** Every way to injury or environment was tried from its beginning, on a copy

## API-GAP-03

**Exports of HMI, SCADA, DCS, building automation and historian products.** Nothing checks it yet.

- **What is missing:** Projects of these products are not read: screens, scripts, tags, users, roles, alarms and reports. Neither are SOAP descriptions, Postman collections, Helm templates, Terraform and other brokers and web servers.
- **Why it is not in the skill:** Each maker has its own format, and real files were not at hand. A guessed format gives wrong answers.
- **Why it matters:** The script behind a button, or a user with every right, may only stand in the project.
- **What to add:** The export of your product as text, and somebody who knows it.
- **How:**
  1. Export users, roles, scripts and tags as text, CSV or XML from a copy.
  2. Run `look` on them. It finds secrets in most text files.
  3. Write the functions and roles into `assets/rights-expected-template.csv`.
  4. To add a format, add a reader to `scripts/readers.py` that gives questions with check IDs, and planted mistakes to the evals.
- **Where:** `scripts/readers.py`, `evals/run_evals.py`
- **Closed when:** The products that you use have a reader and an invented sample in the evals

## API-GAP-04

**Protocols behind the interface.** Some of it is checked.

- **What is missing:** OPC UA, MQTT, BACnet, Modbus, database and remote access protocols are only looked at through settings and themes. Their own messages are not tested.
- **Why it is not in the skill:** Each protocol gets its own skill.
- **Why it matters:** A web page can be right while the port beside it takes every write.
- **What to add:** A test of each protocol by somebody who knows it.
- **How:**
  1. Add each port that answers as a part or in `has`.
  2. Write down who may write through it, and what the receiver checks.
  3. Try it on a copy, and record it with the theme ZONE or RIGHT.
- **Where:** `assets/parts-template.csv`
- **Closed when:** Each port that answers has an owner, a reason and a test
- **What to add to planned skills:**
  - MQTT and MQTT-SN (`protocol-testing:mqtt`): Topics, wills, retained messages and rights of the broker, from the themes STREAM and FLOW
  - OPC UA (`protocol-testing:opc-ua`): Policies, users and writable nodes behind an API
  - BACnet/IP and MS/TP (`protocol-testing:bacnet`): Priorities and writes behind a building automation portal
  - Central login (LDAP, Kerberos and RADIUS) (`protocol-testing:directory-login`): The login service behind an application
  - Database connections (SQL Server, Oracle, PostgreSQL and MySQL) (`protocol-testing:database`): Accounts and rights of the application in its database

## API-GAP-05

**AI behind or in front of the interface.** Some of it is checked.

- **What is missing:** Parts with a model or agent get the checks of the interface. Answers of the model are tested with `ai-model-testing`, and the tools and rights of an agent with `ai-agent-testing`. Both have to be done, too.
- **Why it is not in the skill:** AI models and AI agents get their own skills.
- **Why it matters:** The interface can be right, and the model asks for the wrong setpoint through it.
- **What to add:** The test of the model with `ai-model-testing`, and of the agent with `ai-agent-testing`.
- **How:**
  1. Mark the part with `ai` or `agent`.
  2. Treat each answer of the model as text from a stranger. Try the themes INPUT, INJECT and RIGHT with it.
  3. Give `work-for-ai-testing.csv` to `aitest.py collect --application` and to `agenttest.py collect --application`.
  4. List each function that an agent may call, and add it to the rights table as a role.
  5. Bring results back with `collect --ai`.
- **Where:** `assets/handoffs.json`
- **Closed when:** Every answer that can reach control was checked by something that is not AI

## API-GAP-06

**New editions of the lists.** Some of it is checked.

- **What is missing:** The newest released editions of December 2026 are used. The next Web Security Testing Guide is in work and marked. Client-side, Docker and embedded lists are drafts or old. The LLM, agentic and MCP lists belong to the AI skills.
- **Why it is not in the skill:** Projects change their lists at different times.
- **Why it matters:** An ID can mean something else in the next edition.
- **What to add:** The new edition beside the old one.
- **How:**
  1. Look at the source of each list in `references/standards.md` twice a year.
  2. Add a new edition as its own list in `assets/checks.json`, with theme and class for each check.
  3. Write a check without a title in your own words.
  4. Run the evals. They count each list.
- **Where:** `assets/checks.json`, `references/standards.md`
- **Closed when:** Each list was compared with its source in the last six months

## API-GAP-07

**Outside review.** Built, but never run in this setting.

- **What is missing:** The 34 themes, the sorting of 1,149 checks, our own words for 663 of them, the 38 conditions for plants and the crosswalk were made for this catalog. No outside expert has reviewed them.
- **Why it is not in the skill:** It needs people from application security and from control, building and safety systems.
- **Why it matters:** A check in the wrong theme may be called shown by a test that never tried it.
- **What to add:** A review by people who test and run such systems.
- **How:**
  1. Give each reviewer the themes that they know, with `library THEME`.
  2. Ask: what is in the wrong theme, which class is wrong, which test would you not accept, what is missing for your system?
  3. Change `assets/checks.json` or `assets/scope.json`, run the evals, and propose a pull request.
- **Where:** `assets/checks.json`, `assets/scope.json`
- **Closed when:** Each theme was read by one person from application security and one from a plant

## API-GAP-08

**Real projects, computers and AI models.** Built, but never run in this setting.

- **What is missing:** It was run on Linux with invented systems. The readers were tried on about 550 public files, without knowing what is wrong in each. No real project, no Windows or macOS, and no measured AI models.
- **Why it is not in the skill:** None of these were available.
- **Why it matters:** A model may fall back to scans and vulnerability lists, or say that a clean file is safe.
- **What to add:** One real system, on your computers, with your model.
- **How:**
  1. Run `python3 test_kit/kit.py` on each computer.
  2. Take one system from `parts` to the report.
  3. Run the `model` step, and add the result to `variants/README.md`.
- **Where:** `test_kit/kit.py`, `variants/README.md`
- **Closed when:** The kit passed on each system, and one project went through all steps

## API-GAP-09

**Programs and apps as built files.** Nothing checks it yet.

- **What is missing:** Installed programs, app packages and program code are not opened. The Android manifest is read only as text. Swift and some other languages have no skill yet.
- **Why it is not in the skill:** Taking apart a program needs other tools, and may need the permission of its maker.
- **Why it matters:** The secret or the missing check may only stand inside the program.
- **What to add:** The source, or an analysis by the maker.
- **How:**
  1. Ask the maker for the parts list, the manifest and the result of their own code test.
  2. Give code in C, Python and SQL to its skill. The SQL skill also reads the statements inside of Java, C# and JavaScript code, and checks the rights in the database.
  3. Test the behavior on a copy with the themes SECRET, DATA and MEMORY.
  4. Give Java code, and JAR, WAR and Android app files, to `java-security-defect-testing`. `work-for-defect-testing.csv` lists what to look for.
  5. Give JavaScript and TypeScript code, bundles and Node-RED flows to `javascript-security-defect-testing`. It also reads the scripts inside pages and the settings of Node-RED.
  6. Give C# code, web.config files and .NET programs, also DLL and EXE files without their source, to `csharp-security-defect-testing`.
  7. Give classic ASP pages, VBScript and Visual Basic .NET code to `visual-basic-security-defect-testing`.
  8. Give web programs written in a shell, and the scripts that start the application, to `shell-powershell-security-defect-testing`.
  9. Give Go code, `go.mod` files and compiled Go programs to `go-security-defect-testing`.
  10. Give Kotlin code, Android projects and finished APK, AAB and AAR files to `kotlin-security-defect-testing`.
- **Where:** `assets/parts-template.csv`
- **Closed when:** Each program that reaches control has a parts list and a code test by its maker or a skill

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit api-application-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close api-application-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
