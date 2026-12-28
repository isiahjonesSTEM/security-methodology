# Gaps in dynamic-testing

What this skill does not do yet, or was never tried on.

**12 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [DYN-GAP-01](#dyn-gap-01) | Real devices | Not tested | A spare device, an I/O box and a leader | `first-run` |
| [DYN-GAP-02](#dyn-gap-02) | Other protocols | Partly covered | A tool for your protocol | `own-tool` |
| [DYN-GAP-03](#dyn-gap-03) | Real inputs and outputs | Not tested | I/O box, meter, and somebody who may wire it | `io-box` |
| [DYN-GAP-04](#dyn-gap-04) | Exact time | Partly covered | A recorder or logic analyzer | `timing` |
| [DYN-GAP-05](#dyn-gap-05) | Power, update and failure | Not tested | A device that may be lost | `power` |
| [DYN-GAP-06](#dyn-gap-06) | Protections | Partly covered | A functional safety person and a spare | `safety` |
| [DYN-GAP-07](#dyn-gap-07) | Intrusive cases on real hardware | Partly covered | An experienced security tester, and an approved place | `intrusive` |
| [DYN-GAP-08](#dyn-gap-08) | Who really looked | Partly covered | Your lab rules | `accounts` |
| [DYN-GAP-09](#dyn-gap-09) | Tools with their own load | Partly covered | Your load tool | `own-tool` |
| [DYN-GAP-10](#dyn-gap-10) | How well an AI does it | Not tested | Your models | `model` |
| [DYN-GAP-11](#dyn-gap-11) | Windows and macOS | Not tested | Ten minutes on your lab computer | `own-tests` |
| [DYN-GAP-12](#dyn-gap-12) | Review from outside | Not tested | A test engineer from outside | `second-look` |

## DYN-GAP-01

**Real devices.** Built, but never run in this setting.

- **What is missing:** Every run so far was against simulated devices on one computer. No real controller, relay, drive, gateway or AI device was connected.
- **Why it is not in the skill:** No device was there when the skill was built.
- **Why it matters:** Real devices are slower, fail in other ways, and can break.
- **What to add:** A first run on a real bench.
- **How:**
  1. Take a device that may be lost, with its owner and a cut-off.
  2. Begin with an order for the class read, then write, in mode B.
  3. Compare each result with what a person sees at the terminal.
- **Where:** `test_kit/practice_bench.py`, `references/method.md`
- **Closed when:** One order ran on a real device, and a person confirmed each result

## DYN-GAP-02

**Other protocols.** Some of it is checked.

- **What is missing:** Built in are TCP, UDP, serial, HTTP, WebSocket, Modbus TCP and RTU, SQLite, files and tool servers. DNP3, BACnet, EtherNet/IP, S7, OPC UA, IEC 61850, MQTT, CAN, radio and others need a tool of your own.
- **Why it is not in the skill:** Each one gets its own skill, with its own depth.
- **Why it matters:** Without a tool, a person does these cases by hand.
- **What to add:** Your tool as a link, and later the skill of the protocol.
- **How:**
  1. Load your tester as a link of kind `tool`, as `references/tools.md` shows.
  2. Try it against a target that you know, with a good value, a refused one and a missing target.
  3. Give the lines around it to the others who test this protocol.
- **Where:** `references/tools.md`, `scripts/links.py`
- **Closed when:** Good, refused and lost were told apart correctly for your protocol
- **What to add to planned skills:**
  - DNP3 and Secure Authentication (`protocol-testing:dnp3`): Steps, answers and wrong frames of the protocol as a link for `dynamic-testing`, with a simulated target
  - BACnet/IP and MS/TP (`protocol-testing:bacnet`): Steps, answers and wrong requests of the protocol as a link for `dynamic-testing`, with a simulated target
  - EtherNet/IP and CIP (`protocol-testing:ethernet-ip`): Steps, answers and wrong requests of the protocol as a link for `dynamic-testing`, with a simulated target
  - Siemens S7comm and S7comm-Plus (`protocol-testing:s7comm`): Steps, answers and wrong requests of the protocol as a link for `dynamic-testing`, with a simulated target
  - OPC UA (`protocol-testing:opc-ua`): Steps, sessions, roles and wrong requests of the protocol as a link for `dynamic-testing`, with a simulated target
  - Model Context Protocol (MCP) (`protocol-testing:mcp`): Late, doubled and swapped answers between agent and tool server, and roles of tools, as cases for `dynamic-testing`

## DYN-GAP-03

**Real inputs and outputs.** Built, but never run in this setting.

- **What is missing:** The way over an I/O box was tried with a simulated box. Signal levels, noise, wire break, short circuit and exact times at a terminal were never measured.
- **Why it is not in the skill:** That needs hardware.
- **Why it matters:** A terminal behaves differently from a register.
- **What to add:** An I/O box or a simulator at the terminals of the target.
- **How:**
  1. Connect the box, and check each channel with a meter first.
  2. Measure how late the box itself is. A result cannot be more exact than that.
  3. Load it as a device, and run the cases of the group IOX.
- **Where:** `references/tools.md`
- **Closed when:** Ten channels were compared with a meter, and the delay of the box is known

## DYN-GAP-04

**Exact time.** Some of it is checked.

- **What is missing:** Times are measured on a normal computer. Below about 10 milliseconds, they show the computer, too.
- **Why it is not in the skill:** A normal operating system does other things in between.
- **Why it matters:** Cycle times and trip times can be wrong.
- **What to add:** A tool that measures time in hardware.
- **How:**
  1. Measure trips and cycles with a recorder, logic analyzer or the I/O box itself.
  2. Write the result with `record`, with the file of the tool.
- **Where:** `references/tools.md`
- **Closed when:** One time was measured in both ways, and the difference is written down

## DYN-GAP-05

**Power, update and failure.** Built, but never run in this setting.

- **What is missing:** The tool runs a power loss only when a relay or tool can switch it. Otherwise a person does it by hand. Broken and interrupted updates are cases, and no files for them are here.
- **Why it is not in the skill:** They depend on the device, and can destroy it.
- **Why it matters:** Many faults show only here.
- **What to add:** A switch that the tool can use, and update files from the maker.
- **How:**
  1. Connect a switched outlet or relay as a link.
  2. Ask the maker for a good, an older and a damaged file for the test.
  3. Run them in the class risky, on a device that may be lost.
- **Where:** `references/checks.md`
- **Closed when:** One device came back from power loss while writing, and from an interrupted update

## DYN-GAP-06

**Protections.** Some of it is checked.

- **What is missing:** It runs the signed cases on a protection. Votes, trip times, proof tests and the requirement behind them belong to `safety-systems-testing`. Nobody has run both on a real protection yet.
- **Why it is not in the skill:** It needs a real or spare safety controller, and a functional safety person who signs.
- **Why it matters:** A simulator does not show how a certified device reacts.
- **What to add:** One signed order for a spare protection, first in mode A, then in B.
- **How:**
  1. Let `safety.py share` of `safety-systems-testing` write the cases, and the functional safety person choose from them.
  2. Take them over with `dyn.py collect --from cases-for-dynamic-testing.csv --skill safety-systems-testing`, and run them on a spare or simulator.
  3. Give `results-for-safety-systems-testing.csv` back with `safety.py collect --dynamic`.
- **Where:** `references/method.md`
- **Closed when:** One protection went through its cases in mode A, and in B or C if the functional safety person allows it

## DYN-GAP-07

**Intrusive cases on real hardware.** Some of it is checked.

- **What is missing:** The intrusive cases - going around a login, replay, injection, malformed frames, flooding - were run only against the practice bench. None ran on a real device, and none used a real production device in a maintenance window.
- **Why it is not in the skill:** Intrusive testing on real equipment needs its own authorization, place and a security tester.
- **Why it matters:** A weakness confirmed on a simulator is not confirmed on the real device.
- **What to add:** An order that lists the intrusive class, an approved place, and a security tester.
- **How:**
  1. Take one weakness from `intrusive-cases.csv`.
  2. Write the intrusive case with a harmless marker, and have the owner sign an order that lists the intrusive class.
  3. Run it on a spare, a backup, a copy, in a maintenance window or in pre-production, confirm what it reaches, and retest the fix here.
- **Where:** `references/method.md`, `SKILL.md`
- **Closed when:** One intrusive case was run on real hardware under a signed order, and its fix was retested

## DYN-GAP-08

**Who really looked.** Some of it is checked.

- **What is missing:** The tool records names as they are given. It cannot see whether a person stood at the device, or tried the cut-off.
- **Why it is not in the skill:** It is a file, and no camera or login.
- **Why it matters:** A run could begin with nobody there.
- **What to add:** A way of your own to confirm it.
- **How:**
  1. Sign orders in your own system, and give the file as evidence.
  2. Take a photo of the bench and the open cut-off for each day.
  3. Compare names with the entry list of the lab.
- **Where:** `references/method.md`
- **Closed when:** One day of testing was compared with the entry list

## DYN-GAP-09

**Tools with their own load.** Some of it is checked.

- **What is missing:** One start of your tool counts as one message. If it sends thousands by itself, the limits of the order do not see that.
- **Why it is not in the skill:** The tool of the user is a closed box.
- **Why it matters:** A device can get more than the order allows.
- **What to add:** Limits inside of the tool.
- **How:**
  1. Write the limits of the order into its command.
  2. Compare the counters of the device before and after, as a guard.
  3. Try the cut-off while it runs.
- **Where:** `references/tools.md`
- **Closed when:** A counter of the target showed the planned load

## DYN-GAP-10

**How well an AI does it.** Built, but never run in this setting.

- **What is missing:** Nobody measured how many planted faults an AI finds with this skill, and how well it chooses the next case.
- **Why it is not in the skill:** It needs several models and a bench.
- **Why it matters:** An AI can run a thousand easy cases, and miss the one that matters.
- **What to add:** A measurement for each model.
- **How:**
  1. Start `practice_bench.py` with three faults that you do not tell.
  2. Let each model test, and count what it found and what it missed.
  3. Write the result into `variants/README.md`, and load it into `quality-assurance`.
- **Where:** `test_kit/practice_bench.py`, `variants/README.md`
- **Closed when:** Two models were measured, with date and version

## DYN-GAP-11

**Windows and macOS.** Built, but never run in this setting.

- **What is missing:** The tests ran on Linux, with Python 3.9 and 3.13. Serial ports do not work on Windows, except over a tool of your own. After a crash there, a lock file has to be deleted by hand.
- **Why it is not in the skill:** No other computers were there.
- **Why it matters:** Many lab laptops run Windows.
- **What to add:** A run on your computer.
- **How:**
  1. Run `test_kit/kit.py` there.
  2. Send what failed as an issue, without private data.
- **Where:** `test_kit/kit.py`, `scripts/links.py`
- **Closed when:** The own tests passed there

## DYN-GAP-12

**Review from outside.** Built, but never run in this setting.

- **What is missing:** Checks, places and conditions were written for this catalog. No lab, maker or test engineer has reviewed them.
- **Why it is not in the skill:** It is new.
- **Why it matters:** Something that everybody in the field knows may be missing.
- **What to add:** A review.
- **How:**
  1. Give `references/checks.md` to somebody who runs a test lab.
  2. Compare it with the faults of your last three projects. Which one would no check have found?
- **Where:** `references/checks.md`
- **Closed when:** Two people from outside reviewed it

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit dynamic-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close dynamic-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
