# Dynamic testing

The AI and a person **connect to real devices, applications, inputs and outputs, interfaces and data**, and run what the other skills could only describe.

The other skills read, compare and plan. This one sends, watches and compares: on a test lab, a backup system that is out of duty, an approved spare device, a copy, a separated test zone, a production maintenance window, or pre-production. It is **intrusive by nature** — when a case shows a weakness, it goes deeper to confirm what the weakness really reaches. **Never on running production.**

## What it does

- **Collects every open dynamic gap of the whole catalog.** New languages, protocols and devices show up in its list by themselves, as soon as their skill names a gap.
- **Makes cases from the features of the target:** limits, wrong types and lengths, two faults at once, repeated commands, and each role.
- **Runs them in volume,** on several devices side by side, inside of one signed order.
- **Looks at three things:** what was sent, what was answered, and what really happened at the terminal, in the data or in the process.
- **Retests fast.** A fix starts its own retest: the failed case, its neighbors, and all that the change touches. A person can close many points at once.
- **Puts everything back,** compared by somebody else.

## Works with any tool

The skill starts with the target, and not with a tool. Everything that the AI or the person has can do the sending:

| Tool | How |
|---|---|
| Your own testers, simulators, scripts and load tools | As a link of kind `tool`, with their command |
| Engineering tools, meters, signal sources, hands | As a link of kind `person`, written down with `record` |
| Nothing at hand | Built in: TCP, UDP, serial, HTTP, WebSocket, Modbus TCP and RTU, SQLite, files, and tool servers for AI agents (MCP) |

## Who starts what

| Mode | |
|---|---|
| **A** | A person starts each step. The AI proposes, watches and writes. For protections, unless the functional safety person signed for B or C |
| **B** | The AI runs all approved cases, with a person at the device |
| **C** | The AI runs series and retests. A person can be reached, and can cut it off |

## Always a finding

| | |
|---|---|
| `LIVE` | The target can reach running control, a protection, or a plant address |
| `REAL` | An output can move something real (a named person authorizes it in an approved place, never running production) |
| `WRONG` | Another device than the approved one was reached |
| `ORDER` | Something ran without a signed order, or outside of it |
| `STOP` | No person could cut it off |
| `SAFETY` | A protection without the signature of the functional safety person, or started by an AI in mode A |
| `NOBACK` | A change without a way back that was tried |
| `ONLYSENT` | A pass, and nobody looked at what really happened |
| `MOVED` | An output did something that nobody ordered |
| `QUIET` | It stopped, and there was no alarm |
| `NOTBACK` | Back in stock, reserve or plant, and nobody compared it |

## Try it now, without a device

```
python3 test_kit/practice_bench.py --faults wrote,speaks
```

This starts a simulated controller, an I/O box at its terminals and an application on this computer, with planted mistakes. The [`User_Guide.pdf`](./User_Guide.pdf) walks you through. Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/dyn.py waiting
python3 scripts/dyn.py library
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. Keep it private: it shows where your system is weak.

## Limits

- **It was run against simulated devices only.** The first run on a real device is yours, and stays an open gap until then.
- It connects only to private addresses of a signed order, and finds no devices by itself.
- Intrusive cases run only when the order lists the `intrusive` class, with a harmless marker and never a real payload. The confirmed weakness is written down, not kept as a working exploit.
- A bench shows no reliability and no real users. That is [`operational-test-evaluation`](../operational-test-evaluation). It is no proof for a protection.
- A device can break. The order says so, before anybody signs.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your bench.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tool, and its connections |
| [`references`](./references) | Method, checks, tools and file formats |
| [`assets`](./assets) | Library, handoffs, and example tables for the practice bench |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Practice bench, and steps for your own bench |
