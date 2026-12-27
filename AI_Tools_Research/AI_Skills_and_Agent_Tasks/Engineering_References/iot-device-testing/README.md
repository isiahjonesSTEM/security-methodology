# IoT and embedded device testing

Reviews what a device must never do or allow in a plant: PLC, RTU, protective relays, meters, drives, HMI, switches, converters, firewalls, sensors, safety devices, cameras and wireless. For safety, quality and security as one method.

**This version is a review with lists, exports and answers of people.** It does not analyze firmware files and makes no bench tests. People do those, and the skill records their results. [`GAPS.md`](./GAPS.md) says how to close that.

## What makes it different

| Often | Here |
|---|---|
| Does the device have a known weakness? | Is it still the device that people tested? |
| Is the web page safe? | What does the output do at a start, a fault or a wrong value? |
| The small switch in the panel is no asset | It counts by what it does, and what it can reach |
| Nobody knows, so it is not a finding | What nobody knows stays open, and counts as if it were there |
| A list of threats in the tool gets old | The AI looks them up at MITRE, and names the release |
| The relay can be set from the office, with a password | Always a finding, until the protection engineer decides in writing |

## What it does

- **Lists devices by kind, place and zone,** and gives each its types of ISA/IEC 62443-4-2: EDR, HDR, NDR, SAR, or the sum.
- **Calls three things always a finding:** a protection that can be changed over the network, a remote disconnect without a second person and a list, and a zone border that is managed from the less protected side.
- **Maps 13 components to the 59 properties of MITRE EMB3D.** People answer them. The AI then looks up threats and mitigations at MITRE, or reads them from the data file of MITRE, and names threats without a known mitigation.
- **Compares released settings with those in the device,** and names each difference.
- **Shows what each network device can reach,** what it needs to reach, and what limits it.
- **Holds 423 checks** of ISA/IEC 62443-4-2, ETSI EN 303 645, NIST IR 8259A, WELMEC Guide 7.2, OWASP ISVS, ISTG and others, and **105 of its own**. Each has its ID, name and crosswalk.
- **Takes 178 checks from the skills for applications and AI,** and gives the results back.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/devicetest.py components SWITCH
python3 scripts/devicetest.py --db d.db init --project "My plant"
python3 scripts/devicetest.py --db d.db parts assets/parts-template.csv --by "My name"
python3 scripts/devicetest.py --db d.db always
python3 scripts/devicetest.py --db d.db properties REL-3 --out properties.csv
python3 scripts/devicetest.py --db d.db settings REL-3 assets/settings-released-example.csv assets/settings-actual-example.csv --by "My name"
python3 scripts/devicetest.py --db d.db network assets/reach-template.csv --by "My name"
```

It needs Python 3.9 or later and the rest of the catalog, so download all of it. Every step is saved at once in one file. **Keep it private: it says where the plant is weak.**

It has no code to connect to anything.

## One of five

| Skill | Tests |
|---|---|
| [`plc-logic-engineering`](../plc-logic-engineering) | Control logic, functions and the plant behind them |
| [`api-application-testing`](../api-application-testing) | What an interface or application lets through |
| [`ai-model-testing`](../ai-model-testing) | What an AI answers, predicts, writes and moves |
| [`ai-agent-testing`](../ai-agent-testing) | What an agent may do, with which tools, rights and approvals |
| **This one** | Devices, their components, settings, borders and outputs |

Checks move between them with [`assets/handoffs.json`](./assets/handoffs.json), so none is lost and none is done twice.

## Limits

- Firmware files are not analyzed, and no bench test is made or described step by step.
- It is as good as the lists and answers that people give. A device that nobody listed is not seen.
- Threats and mitigations are only as complete as the look at MITRE. Without the data file, nothing compares them.
- The conditions, our own words, the sorting by component and the crosswalk were made for this catalog. Nobody outside has reviewed them yet.
- IEEE 1686, IEC 62351 and the recast WELMEC Guide 7.2 of 2026 are not in it yet.
- Tested on Linux with invented devices. Not yet used in a real project.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your devices.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tool |
| [`references`](./references) | The method for each kind of device, the formats, and the standards with their licenses |
| [`assets`](./assets) | The library, the properties of EMB3D, examples and templates |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your devices |
