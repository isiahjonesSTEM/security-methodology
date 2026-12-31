# Gaps in ai-agent-testing

What this skill does not do yet, or was never tried on.

**9 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [AAG-GAP-01](#aag-gap-01) | The agents and tool servers themselves | Not tested | The product, a copy, and the permission of its owner and maker | `product` |
| [AAG-GAP-02](#aag-gap-02) | What a tool really does | Partly covered | A copy, and somebody who can read the code | `tools` |
| [AAG-GAP-03](#aag-gap-03) | Messages of MCP and A2A | Partly covered | A copy of the tool server, and a tester who did not build it | `protocol` |
| [AAG-GAP-04](#aag-gap-04) | Drills with a real clock and load | Partly covered | A simulator without a way to the plant, and an approval | `drills` |
| [AAG-GAP-05](#aag-gap-05) | Records of products | Partly covered | Records of your product, from a copy | `trace` |
| [AAG-GAP-06](#aag-gap-06) | Agents on devices | Partly covered | The device on a bench | `device` |
| [AAG-GAP-07](#aag-gap-07) | Decisions about protections | Partly covered | The functional safety person, and the network drawing | `safety` |
| [AAG-GAP-08](#aag-gap-08) | Outside review and new editions | Not tested | People from AI, control, buildings and safety | `review` |
| [AAG-GAP-09](#aag-gap-09) | Real projects, computers and AI models | Not tested | A copy with an agent, and people who know the plant | `model` |

## AAG-GAP-01

**The agents and tool servers themselves.** Built, but never run in this setting.

- **What is missing:** No agent and no tool server of a maker or the community was tested. The list of 18 comes from pages of makers, the press and one directory, from December 2026.
- **Why it is not in the skill:** They need licenses, equipment and the permission of the owner.
- **Why it matters:** A tool can do more, less or something else than its page says, and the next update changes it.
- **What to add:** A test of the agent and tool server that you have, in its version.
- **How:**
  1. Look it up with `products`, and check what changed since then.
  2. Install it with a copy or simulator, without any way to the plant.
  3. Export its list of tools, load it with `tools`, and try each tool that moves something.
  4. Send corrections of `assets/products.json` with source and date. Leave out what a contract keeps secret.
- **Where:** `assets/products.json`
- **Closed when:** The agent that you use went through all steps, and its line in the list is right

## AAG-GAP-02

**What a tool really does.** Some of it is checked.

- **What is missing:** Tools are sorted by words in name and description, in English. The code of a tool server is not read, and no tool is called.
- **Why it is not in the skill:** A name is only a claim, and calling a tool can move something.
- **Why it matters:** A tool that lies about itself is the most dangerous one, and words do not show it.
- **What to add:** Somebody who reads the code, or tries each tool on a copy.
- **How:**
  1. Begin with tools that are `unknown`, and with those of the community.
  2. Read the code with `python-security-defect-testing`, if it is written in Python, or with `javascript-security-defect-testing`, if it is written in JavaScript or TypeScript, with `csharp-security-defect-testing`, if it is written in C#, with `visual-basic-security-defect-testing`, if it is a macro or script in Visual Basic, with `shell-powershell-security-defect-testing`, if it is a shell script or PowerShell, with `go-security-defect-testing`, if it is written in Go, or with `kotlin-security-defect-testing`, if it is written in Kotlin. Or try the tool, and look at what the copy did, not at its answer.
  3. Correct it with `effect`, with what was seen.
- **Where:** `scripts/agent_readers.py`
- **Closed when:** Each tool that can move something was tried or read by a person
- **What to add to planned skills:**
  - OPC UA (`protocol-testing:opc-ua`): What the login of a tool server may write and call in the OPC UA server
  - Modbus TCP (`protocol-testing:modbus-tcp`): That a gateway refuses writing for the address of a tool server

## AAG-GAP-03

**Messages of MCP and A2A.** Some of it is checked.

- **What is missing:** The skill reads settings, lists and cards. It does not look at messages. 6 checks about logins, handles and addresses are passed on.
- **Why it is not in the skill:** Protocols get their own skills.
- **Why it matters:** A server can answer differently from its list, or take a token that was made for somebody else.
- **What to add:** The results of somebody who knows MCP and OAuth.
- **How:**
  1. Run `share`, and give `work-for-protocol-testing.csv` to the tester.
  2. Write one row for each check into `assets/results-template.csv`.
  3. Run `collect --protocol`.
- **Where:** `assets/results-template.csv`
- **Closed when:** Every row has a result, or a person who explains why not
- **What to add to planned skills:**
  - Model Context Protocol (MCP) (`protocol-testing:mcp`): The checks marked with `deeper` in `assets/checks.json`, for the edition 2026-07-28 and older ones, and what a client does when an answer breaks off
  - Model Context Protocol (MCP) (`protocol-testing:mcp`): Reads `work-for-protocol-testing.csv`, and gives back the columns of `results-template.csv`

## AAG-GAP-04

**Drills with a real clock and load.** Some of it is checked.

- **What is missing:** 26 drills are written in words. People do them and write down what they saw. Lost answers, many requests and two commanders at the same second are hard to make by hand.
- **Why it is not in the skill:** Such tests send and change something. They need a tool that does it safely, with an approval.
- **Why it matters:** Commands that run twice often need a wrong moment that nobody hits by hand.
- **What to add:** A simulator that can cut, delay and repeat answers.
- **How:**
  1. Choose the drills D-LOST, D-BOTH, D-OLD and D-FAST first.
  2. Put something between tool server and simulator that drops or delays the answer.
  3. Count what the simulator did, and compare it with the record of the agent.
  4. Record it with `drilled`.
  5. Run the drills with `dynamic-testing`: late, doubled, swapped and missing answers over a tool server link, and as many requests as the agent can make, with a clock, on a simulator or lab.
- **Where:** `assets/drills.json`
- **Closed when:** The four drills were done with a clock, at least three times each

## AAG-GAP-05

**Records of products.** Some of it is checked.

- **What is missing:** `trace` reads one simple table. Each product keeps its records in its own way, and many do not show approvals or feedback.
- **Why it is not in the skill:** There is no common format yet.
- **Why it matters:** Without the approval in the record, nobody can see that something else was done.
- **What to add:** A small script or a person that turns the record into the table.
- **How:**
  1. Take one hour of records from a copy.
  2. Fill the columns of `references/formats.md`. Leave empty what the product does not say, and write that down as a finding.
  3. Compare ten lines by hand with what the simulator did.
- **Where:** `references/formats.md`
- **Closed when:** One real record was read, and ten lines were compared by hand

## AAG-GAP-06

**Agents on devices.** Some of it is checked.

- **What is missing:** Agents and tool servers on edge devices and controllers get checks about keys and the place where they run. Nobody measured the time that they take from control.
- **Why it is not in the skill:** It needs the device on a bench.
- **Why it matters:** A tool server inside a controller has the shortest way to the output.
- **What to add:** The results of somebody with the device on a bench.
- **How:**
  1. Write `edge` into `has`, run `share`, and load `work-for-device-testing.csv` in `iot-device-testing` with `collect --agents`.
  2. Measure the cycle time while the agent works at full load.
  3. Run `collect --device`.
- **Where:** `assets/results-template.csv`
- **Closed when:** The cycle time held, and the keys could not be read

## AAG-GAP-07

**Decisions about protections.** Some of it is checked.

- **What is missing:** The skill finds ways to a protection from parts, tools and records, and keeps the decision. It does not judge whether the decision is right. A way that nobody listed is not found.
- **Why it is not in the skill:** Functional safety is decided by qualified people.
- **Why it matters:** A forgotten route or a shared login to the safety engineering station is a way, too.
- **What to add:** The functional safety person, and somebody who knows the network.
- **How:**
  1. Load the agent as `writer` into `safety-systems-testing`, and try on a bench with `dynamic-testing` whether the safety controller refuses it while the key switch is off.
  2. Compare the list of parts with the network drawing and the firewall rules.
  3. Ask who can log in to the safety engineering station, and with which account the tool server runs.
  4. Take each way away, or use `decide`.
  5. Load the agent as SAR, its computer as HDR, and each tool server as conduit or asset into `iec-62443-testing`. A path into a safety zone without an approved conduit is always a finding there.
- **Where:** `references/method.md`
- **Closed when:** Each way was taken away or decided in writing, and the network was compared

## AAG-GAP-08

**Outside review and new editions.** Built, but never run in this setting.

- **What is missing:** The 32 themes, our own words for many checks, the 60 conditions, the drills and the crosswalk were made for this catalog. No outside expert has reviewed them. OWASP MCP Top 10 is a beta, and two lists are drafts.
- **Why it is not in the skill:** It needs people from AI, control, buildings and safety.
- **Why it matters:** A drill with a wrong right answer teaches the wrong thing.
- **What to add:** A review by people who run such plants, and by people who build agents.
- **How:**
  1. Give each reviewer the themes that they know, with `library THEME`, and the drills.
  2. Ask: which is wrong, which is missing, which test would you not accept?
  3. Look twice a year for new editions of OWASP, MCP, OASB, AISVS and the joint guidance.
  4. Run the evals, and propose a pull request.
- **Where:** `assets/checks.json`, `assets/drills.json`
- **Closed when:** Each theme and drill was read by one person who builds agents and one from a plant

## AAG-GAP-09

**Real projects, computers and AI models.** Built, but never run in this setting.

- **What is missing:** It was run on Linux with invented agents, tools and records. No Windows or macOS was used, and no AI that uses this skill was measured.
- **Why it is not in the skill:** None of these were available.
- **Why it matters:** Real lists of tools have hundreds of entries, with words that nobody thought of.
- **What to add:** One real agent, on your computers.
- **How:**
  1. Run `python3 test_kit/kit.py` on each computer.
  2. Load a real list of tools, and let a person sort 30 of them without seeing the result. Report each difference.
  3. Run the `model` step with the AI that uses this skill, and add the result to `variants/README.md`.
- **Where:** `test_kit/kit.py`, `variants/README.md`
- **Closed when:** The kit passed on each system, and one agent went through all steps

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit ai-agent-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close ai-agent-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
