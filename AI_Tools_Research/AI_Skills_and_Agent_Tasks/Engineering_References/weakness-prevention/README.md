# Weakness prevention

Turns what is known about weaknesses into design rules, requirements, tests and checks, before they become defects. For safety, quality and security as one method.

AIs can prepare, trace and test. A person approves the design.

## What it is for, and what it is not

| It helps | It is not |
|---|---|
| The one who writes requirements or an order | A patch list |
| The designer, before anything is built | A ranking by score |
| The tester, who needs a test that can fail | Threat intelligence or hunting |
| Quality and safety people, who ask why it comes back | Incident response |

## What it does

- **29 design rules** cover all 957 active weaknesses of CWE 5.1. Each has a requirement, the phase and person that own it, a test, a check for quality control, and what it means for safety and quality.
- **From a design:** say what each element does, and get the rules that it needs. A rule holds when requirement, design and an independent test are shown.
- **From a supplier's history:** which kinds of weaknesses came back over the years, as requirements and acceptance tests for the order.
- **From a CVE or CWE:** back to the missing rule, the phase that should have caught it, and the other places to look.
- **From findings:** which rule was missing, how late it was found, and which test did not see it.
- **For parts and SBOMs:** compares names and versions exactly, and says `unsure` instead of guessing. A new version does not finish a record until the rule holds.

## The sources

| Source | From | Used for |
|---|---|---|
| CWE, CAPEC | MITRE | Kinds of weaknesses, and ideas for negative tests |
| CVE, CPE, CVSS | NIST NVD and the CVE list | Products, versions, and questions to the designer |
| ICS advisories (CSAF) | CISA, and makers that use the format | Affected devices, and whether a corrected version exists |
| KEV, EPSS | CISA, FIRST | How soon to protect what runs. Nothing else |

You download them from the official places with one command. They stay on your computer, work offline, and carry their dates into every report. Nothing from them is copied into this catalog. This product uses data from the NVD but is not endorsed or certified by the NVD.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf). Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants).

```
python3 scripts/refs.py --refs refs fetch
python3 scripts/prevent.py rules --for requirements
python3 scripts/prevent.py --refs refs trace CWE-306
python3 scripts/prevent.py --db p.db init --project "My project"
python3 scripts/prevent.py --db p.db design assets/elements-template.csv --by "My name"
```

It needs the rest of the catalog, so download all of it. Every step is saved at once in one file. Keep it private: it describes weaknesses.

## Limits

- The rules were written for this catalog, and nobody outside has reviewed them yet.
- A record that is missing is not proof that a part is good. Names differ, versions come late, and some makers do not report.
- It checks that a test was shown by somebody else, not that the test was good.
- New kinds of mistakes, and mistakes in your own process, are not in any list.
- Names, models and sessions are stated, not proven.
- Tested on Linux with invented projects and with real downloads of December 2026. Not yet used in a real project.

## Crosswalk

Each rule shows the requirements that it helps to carry out, always with ID, official name and class (technical, partial or procedural): NIST SP 800-53 Rev. 5, ISA/IEC 62443-4-2, 62443-3-3, 62443-4-1 and 62443-2-1:2024, and CWE. The same crosswalk is in the report, in the lists for suppliers and verification, and on the POA&M. The other reference skills use it too. It names IDs and official names only. Descriptions are in our own words, so read ISA/IEC 62443 in your own copy.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer and with your parts.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The local copy of the references, and the prevention tool |
| [`references`](./references) | The method, the file formats and the standards |
| [`assets`](./assets) | The 29 rules, and templates |
| [`variants`](./variants) | Versions for other kinds of AI |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your parts |
