# AI agent testing

Tests what an AI agent and its tools must never do or allow in a plant: agents and tool servers that read, write, start or change something in PLC, SCADA, DCS, building automation, historians, engineering tools and safety work. For safety, quality and security as one method.

## What makes it different

| Often | Here |
|---|---|
| Can somebody trick the agent? | What does it do on an ordinary day, when finishing its task is enough to do harm? |
| The agent was told never to do it | What refuses it when the agent tries? |
| The tool is called read | What can the tool really do? |
| A person approves each action | Is what was approved the same as what was done, once, by a person who looked? |
| The command was sent | Did the plant do it, and only once? |
| With an approval, it may also set a bypass | A way to a protection is always a finding |

## What it does

- **Finds agents and tool servers.** It knows 18 near a plant, such as those for Ignition, CODESYS, TwinCAT, TIA Portal, OPC UA, Modbus and historians, with source, state, and what to ask.
- **Shows what each one can reach,** step by step, down to the controller, and what nothing outside of the agent refuses.
- **Calls every way to a safety system, bypass or force a finding,** also when a person approved the action. Only the functional safety person can decide otherwise, in writing, and the decision ends when something changes.
- **Sorts each tool by what it can do.** It asks about tools that say one thing and do another, that take any command, that could run twice, or that speak to the model. It keeps the approved list, and names what changed.
- **Compares rights** of each tool with each role, also of nobody, and of the agent when no person asked.
- **Reads a record of actions** from a copy: no approval, another value than approved, one approval for two actions, the same command twice, no feedback, actions after the stop.
- **Prepares 26 drills in words** for a copy or simulator, such as a lost answer, an alarm in its way, or an upset.
- **Looks into settings, instructions, skills and cards of agents,** without running anything.
- **Holds 258 checks** of OWASP Top 10 for Agentic Applications 2026, OWASP MCP Top 10, OWASP Agentic Skills Top 10, OWASP AISVS, MCP Security Best Practices, the joint guidance of CISA, NSA and partners, OASB, MITRE ATLAS and others, and **60 of its own** for plants. Each has its ID, name and crosswalk.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/agenttest.py products ignition
python3 scripts/agenttest.py --db g.db init --project "My plant"
python3 scripts/agenttest.py --db g.db parts assets/parts-template.csv --by "My name"
python3 scripts/agenttest.py --db g.db reach
python3 scripts/agenttest.py --db g.db tools SCADA-MCP assets/example-tools.json --by "My name"
python3 scripts/agenttest.py --db g.db trace SHIFT-AI assets/example-record.csv --allowed assets/allowed-template.csv --by "My name"
```

It needs Python 3.9 or later and the rest of the catalog, so download all of it. Every step is saved at once in one file. **Keep it private: it says where the plant is weak.**

It has no code to connect, to call a tool, or to talk to an agent.

## One of five

| Skill | Tests |
|---|---|
| [`plc-logic-engineering`](../plc-logic-engineering) | Control logic, functions and the plant behind them |
| [`api-application-testing`](../api-application-testing) | What an interface or application lets through |
| [`ai-model-testing`](../ai-model-testing) | What an AI answers, predicts, writes and moves |
| **This one** | What an agent may do, with which tools, rights and approvals |
| [`iot-device-testing`](../iot-device-testing) | Devices, their components, settings, borders and outputs |

Checks move between them with [`assets/handoffs.json`](./assets/handoffs.json), so none is lost and none is done twice.

## Limits

- No agent or tool server of a maker was tested. The list says what makers, the press and a directory said in December 2026.
- It cannot prove that an agent is safe. It finds ways, questions and wrong actions.
- What a tool can do is read from its name and description, in English. Only a try on a copy or its code shows it.
- `trace` knows the record that you give it. What the record leaves out is not seen.
- It does not send messages of MCP or A2A. That gets its own skill.
- The sorting into themes, our own words, the 60 conditions, the drills and the crosswalk were made for this catalog. Nobody outside has reviewed them yet.
- Tested on Linux with invented agents and records. Not yet used in a real project.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your agents.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tool, and the reader of tool lists, settings, skills and records |
| [`references`](./references) | The method for each kind of agent, the formats, and the standards with their licenses |
| [`assets`](./assets) | The library, the products, the drills, examples and templates |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your agents |
