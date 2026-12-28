# Safety systems testing

Does each safety function bring the unit to its safe state, every time, in time, and also when a part fails, somebody bypassed something, or the control system is wrong or taken over? For SIS, safety PLC and every other safety function, as one method for safety, security and quality.

## What makes it different

| Often | Here |
|---|---|
| The safety PLC is tested, and the rest is trusted | Sensor, input, logic, output, final element, wiring and people are one function |
| Functional safety and security are two projects | One list. A forgotten bypass and an intruder have the same effect |
| "It has a certificate" | The certificate is for the product. This asks about your vote, time, settings, bypasses and proof test |
| The proof test is a date in a list | It counts only if it went from the process to the end of the movement |
| A clean check closes the function | Compared, searched, tested and shown are four different things, and the report keeps them apart |
| Tests need many people for many days | An AI prepares, connects, runs, measures, compares and repeats, with the people who sign and decide |

## What it covers

| Area | For example |
|---|---|
| Process and shutdown | SIS, ESD, process and unit shutdown |
| Machines | Guards, light curtains, two-hand control, emergency stop, muting, safe drives |
| Burners, boilers, furnaces | Burner management: purge, ignition, flame, fuel valves |
| Fire and gas | Detectors, votes, suppression, alarms |
| Rotating machines | Overspeed, vibration, surge |
| Electrical | Protective relays, trip units, batteries, UPS, interlocks |
| Buildings | Elevators, smoke control, life safety |
| Moving machines | Robots, mobile robots, cranes, hoists, conveyors |
| Water, pipelines, storage, laboratories | Overfill, leak, pressure, ventilation |
| Transport | Rail, tunnels, airfields. Questions only: the authorized specialist decides |
| Without a program | Relief devices, relays, pneumatic logic, mechanical interlocks |

## What it does

- **Brings its own library of checks** in groups from requirement, sensors, votes, trips, resets and bypasses to signature, proof test, numbers, people and old systems. Each says what must never be so, how it is tried, what prevents it, and which requirement it belongs to. [See all](./references/checks.md).
- **Compares** requirement, parts, set values, versions, times, tests and state, and finds what does not fit or is missing.
- **Searches the safety logic** in every state for a demand without a trip, a reset that is too strong, a bypass without an end, and compares the cause and effect chart cell by cell.
- **Calculates** response time and failure numbers by two ways, from your numbers. It never decides an integrity level.
- **Writes the cases** for bench, FAT, SAT, window and proof test. With [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), the AI runs them on real equipment under a signed order.
- **Shows what a change touches,** and which cases must be repeated.
- **Names eleven things that are always a finding.** Only the functional safety person can accept one, in writing and for a limited time.
- **Works with the other skills** in both directions, above all with [`plc-logic-engineering`](../plc-logic-engineering), whose search and conditions it uses.

## Who decides

The **functional safety person** approves the list, signs each order for real equipment with its mode, and decides about every safety finding. The security and the quality person have their own part. An AI prepares, tests and repeats. The tool refuses everything else.

Tests happen in test zones, labs, on spares and backups, in the factory, in pre-production, and in approved maintenance windows. **Never on running production.**

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/safety.py library BYP
python3 scripts/safety.py --db s.db init --project "My unit" --areas process
python3 scripts/safety.py --db s.db load parts assets/parts-template.csv --by "My name"
python3 scripts/safety.py --db s.db load functions assets/functions-template.csv --by "My name"
python3 scripts/safety.py --db s.db check
python3 scripts/safety.py --db s.db prove assets/example-overpressure.st --by "My name"
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. **Keep it private: it says where the protection of your plant is weak.**

## Limits

- It is no hazard analysis, no functional safety assessment, no validation, no certificate, and it proves no integrity level. It gives them questions, tests and evidence.
- The search sees only the logic. Certified blocks of a maker, diagnostics of the hardware and networks need a bench.
- Of the safety controllers, exports of Rockwell are read, in files that were invented for the tests. Others need PLCopen XML, Structured Text, or a print that somebody writes down and somebody else compares. [What can be read](./references/what-can-be-read.md).
- No safety controller or tool of a maker was available. No functional safety engineer outside of this catalog has reviewed it. It was not used in a real project yet.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and how a person closes it. [`test_kit`](./test_kit) shows what works on your computer and with your functions.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tool |
| [`references`](./references) | Method, checks, formats, what can be read, older systems, standards |
| [`assets`](./assets) | The library, makers, templates and the example |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your functions |
