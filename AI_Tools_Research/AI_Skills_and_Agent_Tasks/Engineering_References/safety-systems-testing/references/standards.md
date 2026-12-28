# Standards this skill supports

This skill produces evidence that supports these practices. Using it does not make a function, product, project or organization compliant, safe or certified.

| Step | Functional safety | ISA/IEC 62443: ID and official name | NIST SP 800-53 Rev. 5: ID and official name | NIST SP 800-160 Vol. 1 Rev. 1 | CMMI practice area: ID and name |
|---|---|---|---|---|---|
| Functions, areas and requirement | IEC 61511-1:2016 clause 8 Process hazard and risk assessment, clause 9 Allocation of safety functions to protection layers, clause 10 SIS safety requirements specification, as input | 62443-3-2: ZCR 3.3 Separate safety-related assets; ZCR 5.3 Determine consequence and impact | RA-3 Risk Assessment | System requirements definition | RDM Requirements Development and Management |
| Compare: parts, time, numbers, independence | IEC 61511-1:2016 clause 11 SIS design and engineering. ISO 13849-1:2023 and IEC 62061:2021 for machines | 62443-4-1: SD-2 Defense in depth design | SA-8 Security and Privacy Engineering Principles; PL-8 Security and Privacy Architectures | Architecture definition; Design definition | TS Technical Solution |
| Read and search the logic | IEC 61511-1:2016 clause 12 SIS application program development | 62443-4-1: SI-1 Security implementation review | SA-11 Developer Testing and Evaluation | Verification | PR Peer Reviews; VV Verification and Validation |
| Test on real equipment | IEC 61511-1:2016 clause 13 Factory acceptance test, clause 14 SIS installation and commissioning, clause 15 SIS safety validation | 62443-4-1: SVV-1 Security requirements testing; SVV-2 Threat mitigation testing | CA-2 Control Assessments; SA-11 Developer Testing and Evaluation | Verification; Validation | VV Verification and Validation |
| Bypasses, proof tests, state | IEC 61511-1:2016 clause 16 SIS operation and maintenance | 62443-3-3: SR 3.3 Security functionality verification | CM-6 Configuration Settings; MA-2 Controlled Maintenance | Operation; Maintenance | MC Monitor and Control |
| Changes | IEC 61511-1:2016 clause 17 SIS modification | 62443-2-1: CM 1.4 Change control | CM-3 Configuration Change Control; CM-4 Impact Analyses | Configuration management | CM Configuration Management |
| Record and report | IEC 61511-1:2016 clause 5 Management of functional safety, clause 19 Information and documentation requirements | 62443-4-1: SM-1 Development process | AU-10 Non-repudiation; CM-9 Configuration Management Plan | Information management | PQA Process Quality Assurance |

ISA-TR84.00.09-2024, Cybersecurity Related to the Functional Safety Lifecycle, describes how both sides belong together. That is the idea of this skill: one list for both.

The crosswalk of each check, with ID and official name, comes with `safety.py library ID`.

## Which one counts for you

The functional safety person says which standard and edition the function was built by, and which one counts now. This skill never decides that. Each area has standards of its own. They are named where a check comes from one of them.

Editions change. Ask for the state in your country before you rely on one of these:

| Topic | What we saw in December 2026 |
|---|---|
| IEC 61508 | The final vote on edition 3 closed on November 13, 2026, and it was not published yet. Edition 2 of 2010 counts until then. Look it up again |
| IEC 62061 | A consolidated edition 2.2 was published in 2026 |
| Regulation (EU) 2023/1230 on machinery | Applies from January 20, 2027. It also looks at corruption of safety functions and at software |

## Where the checks come from

The checks are written in our own words, from known kinds of failure. IDs and official names lead to the source. Standards of IEC, ISO, NFPA and ISA are licensed: read the wording in your own copy. MITRE ATT&CK for ICS is copyright The MITRE Corporation. PLC Security Top 20 V1.0 is copyright admeritia GmbH, used under its [license](../../plc-logic-engineering/references/standards.md#license-of-the-top-20). Version 2 is not published yet and is not used. PLCopen and OWASP sources are the same as in the PLC skill.

## What it does not satisfy

- **A hazard and risk analysis** such as a HAZOP or LOPA. The hazard, the target and the set value come from people.
- **An integrity or performance level.** The numbers are one part of it, and are only repeated here.
- **A functional safety assessment.** That needs a competent and independent person.
- **A certificate** of a product, or a check that a certificate is genuine.
- **The validation of a safety function.** The skill writes cases, helps to run them and records them. The functional safety person validates.
- **The authority.** Rail, tunnels, airfields, elevators, medical devices, nuclear and aviation have rules and specialists of their own. Here, the skill only prepares questions for them.
- **A complete list.** Nobody has one.
