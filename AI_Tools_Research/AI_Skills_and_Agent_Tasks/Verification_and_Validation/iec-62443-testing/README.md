# ISA/IEC 62443-3-3 and 4-2 technical testing

Tests each component for its 4-2 type and each system for its 3-3 type, then compares what is needed (SL-T), what the products can do (SL-C) and what is really there (SL-A).

## What it does

- **By component type:** EDR, HDR and NDR have 58 rows each, and SAR has 52. Each row says what that type has to show.
- **By system type:** SCADA, DCS, PCS, PLC control system, SIS with burner management, fire and gas, building automation (BAS), EPMS, DCIM, access control and video, and the shared OT network. Your own names work, too.
- **Put together:** a system requirement passes only when its own test passes, and each component below it passes or a tested measure closes the gap.
- **Three levels:** for each of the seven foundational requirements of each zone, system and component. The result says whether a setting, the product or a missing test is the problem.
- **SL 3 is the minimum baseline** until a named person sets another level, with reason and evidence.
- **Order of correction:** the component that holds down most requirements comes first, and safety zones before all others.

## Always a finding

| | |
|---|---|
| `ESSENTIAL` | A security function can stop, block or delay control, an alarm, the view or a protection |
| `CLAIM` | A level stands only on a certificate, a brochure or an answer |
| `MEASURE` | A compensating countermeasure without its own test, owner and end date |
| `SAFETY` | A way into a safety zone that stands in no approved drawing |
| `TYPE` | A component without a confirmed 4-2 type, system or zone |
| `INTERFACE` | It passes on one interface, and another one of the same device does not meet it |

## What it holds

| | Requirements | Enhancements |
|---|---|---|
| ISA/IEC 62443-3-3:2013 | 51 | 49 |
| ISA/IEC 62443-4-2:2018 | 73 | 49 |

Each with ID, official name, level, what must never happen, what to read, what to try, and a crosswalk to the other part and to NIST SP 800-53 Rev. 5. Then 56 conditions of our own that can go wrong while every requirement passes. The wording of the standards is licensed, and is not in here.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/iec.py library 1.1
python3 scripts/iec.py --db i.db init --project "My plant"
python3 scripts/iec.py --db i.db load zones assets/zones-example.csv --by "My name"
python3 scripts/iec.py --db i.db plan
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. Keep it private: it shows where your plant is weak.

For the steps of a single product, see the [product checklists](../../../../Testing_Assessment_Checklists_Templates/ProductChecklistCheatSheets) in the same repository.

## Limits

- It never connects to a device. It reads what people and their tools recorded.
- In a running plant, things are only read. Tests that send something run elsewhere, after a person approved them.
- It asks for zones, conduits and targets from your risk assessment after ISA/IEC 62443-3-2, and does not do that assessment.
- It is no certificate, and no assessment by ISASecure, IECEE or another body.
- Tested on Linux with invented plants. Not yet used in a real one.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your plant.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The test tool |
| [`references`](./references) | The method, the file formats and the standards |
| [`assets`](./assets) | Requirements, handoffs, and example tables |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your plant |
