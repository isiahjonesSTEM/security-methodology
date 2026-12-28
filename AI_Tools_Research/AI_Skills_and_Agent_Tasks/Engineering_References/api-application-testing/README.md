# API and application testing

Asks what an API or application must never let through, and tries it before somebody else does. For DCS, SCADA, building automation, SIS, historians, engineering stations, IoT, web, cloud, containers and virtual machines.

## What makes it different

| Often | Here |
|---|---|
| The application is tested by itself | Each way is followed from outside to the part that moves something |
| Ten risks from one list | The full lists: 974 checks from 21 OWASP lists, with edition, ID and official name |
| One device type, one checklist | A product that is device, software, network and host in one gets all four, and the way between them is tested, too |
| The screen hides the button, so it is fine | The interface itself has to refuse. Each function is tried with each role |
| A scan finds nothing, so it is safe | No pattern is no proof |
| Firmware and radio are left out in silence | They are passed on to device testing, with everything it needs, and the result comes back |

## What it does

- **Holds every check** of the OWASP Top 10, API Security, IoT, OT, Mobile, Desktop, Kubernetes, Docker, cloud native, CI/CD, non-human identities, low-code, client-side, embedded and Proactive Controls lists, and of ASVS, WSTG, MASVS, ISVS, SCVS and ISTG. `apptest.py lists` shows them.
- **Adds 38 conditions** that OWASP does not have: what must never happen in SIS, DCS, SCADA, building automation, historians, engineering access, IoT, virtual controllers, and between the functions of one product.
- **Finds what applies** from what each part is and is made of, and sorts it into 34 themes, so one good test answers many checks.
- **Shows each way** from outside to control, what is checked on it, and what nobody checks.
- **Looks into files:** API descriptions (OpenAPI, Swagger, GraphQL, gRPC, AsyncAPI), browser recordings, Dockerfile, Compose, Kubernetes, GitHub Actions, Mosquitto, nginx, SBOMs, Android manifests, settings and scripts. With a description and a recording, it names the calls that nobody described.
- **Tests rights:** each function, each role, also without a login and on something that belongs to somebody else.
- **Shows the crosswalk** of each check, always with ID and official name: ISA/IEC 62443, NIST SP 800-53 and CWE.
- **Works with the other skills:** device testing, control logic, AI testing, verification, corrective action and the POA&M.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/apptest.py library API1:2023
python3 scripts/apptest.py --db a.db init --project "My system"
python3 scripts/apptest.py --db a.db parts assets/parts-template.csv --by "My name"
python3 scripts/apptest.py --db a.db ways
python3 scripts/apptest.py --db a.db look SCADA-SRV assets/example-api.yaml --by "My name"
```

It needs Python 3.9 or later and the rest of the catalog, so download all of it. Every step is saved at once in one file. **Keep it private: it says how to reach your plant.**

It reads files. It has no code to connect, scan, send or log in.

## With IoT and embedded device testing

| Tested here | Passed on |
|---|---|
| Cloud, app, local web page and API of a device. Broker and gateway settings. What a device may send and to whom | Firmware, boot, update, memory, radio, serial and debug ports, chips, and every intrusive test on a bench |

168 of the checks are marked for it. They stay on the list as `with another skill` until the result is back, so none is lost and none is done twice. `iot-device-testing` takes them and records what people saw at the device. See [`references/handoffs.md`](./references/handoffs.md).

## One of five

| Skill | Tests |
|---|---|
| [`plc-logic-engineering`](../plc-logic-engineering) | Control logic, functions and the plant behind them |
| **This one** | What an interface or application lets through |
| [`ai-model-testing`](../ai-model-testing) | What an AI answers, predicts, writes and moves |
| [`ai-agent-testing`](../ai-agent-testing) | What an agent may do, with which tools, rights and approvals |
| [`iot-device-testing`](../iot-device-testing) | Devices, their components, settings, borders and outputs |

## Limits

- It finds questions in files. Whether something can be done is shown by a person or an approved test on a copy.
- It reads patterns, not the whole program code. Code in C and Python has its own skills.
- Exports of HMI, SCADA, DCS and building automation products are not read yet. Ask for the web interface, API description and settings instead.
- What applies is as good as the words in `has`.
- The sorting into themes, our own words for checks and the crosswalk were made for this catalog. Nobody outside has reviewed them yet.
- Tested on Linux with invented systems, and its readers with about 550 public files. Not yet used in a real project.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your files.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tool, the readers of files, and a small reader of YAML |
| [`references`](./references) | The method, the formats, the handoffs, and the standards with their licenses |
| [`assets`](./assets) | The library, an example, and templates |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your files |
