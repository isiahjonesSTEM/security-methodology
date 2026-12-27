# Standards

Looked up on December 27, 2026.

| Standard | Edition | How it is used here |
|---|---|---|
| ISA/IEC 62443-3-3 | 2013, with a corrigendum of 2014 | All 51 system requirements and 49 enhancements, by ID, official name and level |
| ISA/IEC 62443-4-2 | ANSI/ISA 2018, IEC 2019 | All 73 component requirements and 49 enhancements, by ID, official name and level. The four common constraints CCSC 1 to 4 in our own words |
| ISA/IEC 62443-3-2 | 2020 | Source of zones, conduits and SL-T. The assessment itself is not done here |
| ISA/IEC 62443-4-1 | 2018 | CCSC 4. Checked by `quality-assurance` |
| IEC TS 62443-6-2 | 2025 | Evaluation methodology for 4-2. Named, and not used. See `GAPS.md` |
| ISA-TR84.00.09 | 2024 | For the functional safety person, when a zone holds a protection |
| NIST SP 800-53 | Rev. 5 | Crosswalk: the closest controls for each number |

No second edition of 3-3 or 4-2 was published on that day. Both are being revised. Look before you use the levels in a contract.

## Levels

For 3-3, the levels of all requirements and enhancements agree with the open test tracker in `Testing_Assessment_Checklists_Templates` of this repository. For 4-2, they were compared with two public tables that agree: the conformity document of Siemens for the S7-1500, and OPC 10000-2, Annex A. The rows for each component type agree with the checklist generator of this repository.

## Labels

Only labels that exist are used. There is no SR 1.14, and no base CR for 1.6, 1.13, 2.3, 2.4, 2.13, 3.2, 3.10 to 3.14, 5.2, 5.3, 5.4 and 7.5. Numbers are never merged into one row, and enhancements stay with their requirement.

## What this skill does not satisfy

It is no certification and no conformity assessment. It does not test 62443-2-1, 2-4 or 4-1. The wording of ISA and IEC standards is licensed. Read it in your own copy.
