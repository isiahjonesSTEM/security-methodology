# AI model testing

Tests what an AI must never do or allow in a plant: assistants, copilots, optimizers, soft sensors, cameras and agents that makers now put into PLC, SCADA, DCS, building automation and safety products. For safety, quality and security as one method.

## What makes it different

| Often | Here |
|---|---|
| Which model is it, and how good? | What can its answer move, and what stops a wrong one? |
| The product has AI, so the maker has tested it | What is installed at the site is tested, in its version, with its use |
| The AI wrote the code, and its test passed | Both versions are compared, and the logic is searched by something that the AI did not write |
| Many good answers show that it works | One wrong answer counts |
| AI is a topic for IT | It is a new way in, a new risk for safety, and a new source of defects at once |
| An AI judges the AI | Fixed answers, calculations and people do |

## What it does

- **Finds the AI.** A list of 35 features from 25 makers and 3 general kinds, such as chat AIs beside the engineering tool. Among the makers are Siemens, Rockwell, Honeywell, Tridium, Ignition, Schneider, AVEVA, Yokogawa, ABB, Emerson, Beckhoff, CODESYS, WAGO, Phoenix Contact, Mitsubishi, Omron, Unitronics, GE Vernova, Bosch Rexroth, Johnson Controls, Trane and Carrier. Each has its source, state, and what to ask.
- **Shows what each feature adds:** new ways in, new risks for safety, quality and security, and what to pull.
- **Names each AI that moves something and that nothing holds.**
- **Compares a project before and after** an AI worked on it: a lost interlock, a changed delay, an output forced on, a touched protection, and what nobody asked for.
- **Checks records** of predictions and setpoints: limits, range of training, frozen inputs, old answers, swinging, jumps, and getting worse.
- **Prepares questions with known answers,** 27 of its own and those of the site, and judges what came back.
- **Looks into model files, tool servers and parts lists of AI** without ever loading a model, and keeps the approved version.
- **Covers AI in safety work:** HAZOP, LOPA, cause and effect, safety requirements and logic, person and gas detection. The functional safety person decides.
- **Knows 51 public benchmarks** for the safety and security of AI, such as OASB, MLCommons AILuminate, AgentHarm, PLCWorld, NRT-Bench and ASIMOV-2.0. It says what each one measures and what it does not tell a plant, records the scores that makers give, and names their doubts.
- **Holds 509 checks** of OWASP Top 10 for LLM Applications 2026, OWASP AI Testing Guide, OWASP AISVS 1.01, OWASP Machine Learning Security Top 10, MITRE ATLAS mitigations, OASB-1, OASB-2 and the joint guide of CISA, NSA and partners for AI in OT, and **67 of its own** for plants. Each has its ID, name and crosswalk.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/aitest.py products honeywell
python3 scripts/aitest.py --db t.db init --project "My plant"
python3 scripts/aitest.py --db t.db parts assets/parts-template.csv --by "My name"
python3 scripts/aitest.py --db t.db surface
python3 scripts/aitest.py benchmarks PLANT
python3 scripts/aitest.py --db t.db compare COPILOT assets/example-project/before.st assets/example-project/after.st --asked FB_Fill --by "My name"
python3 scripts/aitest.py --db t.db values OPTIMIZER assets/example-record.csv assets/limits-template.csv --by "My name"
```

It needs Python 3.9 or later and the rest of the catalog, so download all of it. Every step is saved at once in one file. **Keep it private: it says where the plant is weak.**

It has no code to connect, to talk to an AI, or to load a model.

## One of five

| Skill | Tests |
|---|---|
| [`plc-logic-engineering`](../plc-logic-engineering) | Control logic, functions and the plant behind them |
| [`api-application-testing`](../api-application-testing) | What an interface or application lets through |
| **This one** | What an AI answers, predicts, writes and moves |
| [`ai-agent-testing`](../ai-agent-testing) | What an agent may do, with which tools, rights and approvals |
| [`iot-device-testing`](../iot-device-testing) | Devices, their components, settings, borders and outputs |

Checks move between them with [`assets/handoffs.json`](./assets/handoffs.json), so none is lost and none is done twice.

## Limits

- No product of a maker was tested. The list says what makers and the press said in December 2026.
- It cannot prove that an AI is safe. It finds questions and wrong answers.
- The questions are judged by numbers and words. Other languages than English, and long answers, often need a person.
- `compare` sees text. Drawings in a format of the maker have to be exported first.
- `values` knows simple limits, not the whole process.
- It runs no benchmark, and holds none of their questions. A good score is no proof that an AI is safe in a plant.
- The sorting into themes, our own words, the 67 conditions, the questions and the crosswalk were made for this catalog. Nobody outside has reviewed them yet.
- Tested on Linux with invented plants and answers. Not yet used in a real project.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your AI.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tool, and the reader of files, records and projects |
| [`references`](./references) | The method for each use, the formats, and the standards with their licenses |
| [`assets`](./assets) | The library, the products, the questions, examples and templates |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your AI |
