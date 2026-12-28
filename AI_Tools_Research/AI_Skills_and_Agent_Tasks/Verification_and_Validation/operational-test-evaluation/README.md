# Operational test and evaluation (OT&E)

Finds out whether **real people can do the real work with the accepted system, in real conditions, for long enough**.

| | Asks |
|---|---|
| Acceptance (FAT, SAT, UAT) | Does it do what was required, expected and designed? |
| **Operational test** | Is that enough, day and night, over months, with the normal people, under stress and attack? |

## Four conclusions, and no average

| Conclusion | Asks |
|---|---|
| **Effective** | Do the users achieve the mission with it? |
| **Suitable** | Does it run long enough, is it repaired fast enough, and can people live with it? |
| **Survivable** | Does the mission go on during an attack, outage or storm, and does it come back? |
| **Safe** | Do protections act in real use, and does nobody get hurt? |

## Where events can run

| Place | |
|---|---|
| Lab or test bench | Failures, wrong input, attack and overload. Shows how this configuration behaves |
| Backup system at full capacity | Nearly everything, while somebody else covers the mission |
| Separated test zone in production | With a border that was tried, and not read from a drawing |
| Maintenance window | With a last point to turn back |
| Load test phase | Capacity and long runs, with real load or load banks |
| Running production | Watching, and drills that a person allowed. Never load, failure or attack |

Each place has proofs that come first, and each event has a permission that ends.

## What it does

- **110 checks** in 15 groups. A small change needs 25 of them.
- **Reliability with honest numbers:** hours, starts, availability, and the interval behind each one. It says how long is enough, before the date is fixed.
- **Failures are scored by two roles.** The maker explains, and has no voice. A restart that helps is a failure.
- **Limitations and deficiencies** stand on the first page. Only a test in real use closes a deficiency.
- **12 system types,** such as DCS, SCADA, safety systems, building automation, burner management systems, relays, and AI functions.
- **Follow-on tests** for the next season, version or year.

## Always a finding

| | |
|---|---|
| `BUILDER` | The maker operated or helped more than in real life |
| `NOTREAL` | Version, place or users differ from real use, and nobody wrote it down |
| `SCORED` | One person or an AI made a failure smaller |
| `TOOSHORT` | A claim without enough hours, starts or cases |
| `MOVED` | A limit was changed after the results were seen |
| `PLACE` | Attack, load, wrong input or change outside of its approved place |
| `COVER` | The backup is under test, and nobody covers |
| `UNSEEN` | A protection was off during the test, and nobody recorded it |
| `HIDDEN` | A serious deficiency was made smaller without whoever found it |

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/ote.py library
python3 scripts/ote.py enough --want-hours 1000
python3 scripts/ote.py --db o.db init --project "My plant"
python3 scripts/ote.py --db o.db load systems assets/systems-example.csv --by "My name"
python3 scripts/ote.py --db o.db plan
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. Keep it private: it shows where your plant is weak.

## Where the method comes from

From public documents of US test organizations, translated for plants: Department of Defense policy, the test commands of Navy, Marine Corps and Air Force, JITC, FAA, TSA, NASA, FTA, NIST and GAO. [`references/sources.md`](./references/sources.md) lists all 35, and says how far each one was read. Weapon effects are left out.

## Limits

- It never operates or connects to equipment. People run events, and it plans, calculates, compares and records.
- It is no test by an official test agency, no authorization, no certificate, and no functional safety assessment.
- It describes no attack technique. Load, failure and attack cases are planned here, and carried out with [`dynamic-testing`](../dynamic-testing), which runs attack cases under an order that lists the intrusive class.
- Tested on Linux with invented plants. Not yet used in a real operational test.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your plant.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The OT&E tool |
| [`references`](./references) | The method, the places, the file formats and the sources |
| [`assets`](./assets) | Library, handoffs, and example tables |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your plant |
