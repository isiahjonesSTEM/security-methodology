# Standards and licenses

This skill produces evidence that supports these practices. Using it does not make a device, product, project or organization compliant, safe or certified.

## The lists

| List | Edition | Checks | License | Source |
|---|---|---|---|---|
| ISA/IEC 62443-4-2 | 2019 | 73 | Copyright ISA and IEC. Only number and title are here, with our own words | https://www.isa.org |
| ETSI EN 303 645 | V3.1.3, 2024-09 | 78 | Copyright ETSI. Only numbers and clause titles are here, with our own words | https://www.etsi.org/deliver/etsi_en/303600_303699/303645/03.01.03_60/en_303645v030103p.pdf |
| NIST IR 8259A | 2020 | 6 | Public domain in the United States | https://doi.org/10.6028/NIST.IR.8259A |
| WELMEC Guide 7.2, Software Guide | 2025 | 88 | Copyright WELMEC e.V. Only numbers and titles are here, with our own words. Titles of I1 to I4 are shortened | https://www.welmec.org |
| OWASP IoT Security Verification Standard | 1.0 | 85 | CC BY-SA 4.0 | https://owasp.org/IoT-Security-Verification-Standard-ISVS/ |
| OWASP IoT Security Testing Guide | 1.0.1 and later | 77 | CC BY-SA 4.0 | https://owasp.org/owasp-istg/ |
| OWASP Embedded Application Security: Top 10 Best Practices | undated | 4 | CC BY-SA 4.0 | https://owasp.org/www-project-embedded-application-security/ |
| OWASP IoT Top 10 | 2018, the newest | 2 | CC BY-SA 4.0 | https://owasp.org/www-project-internet-of-things/ |
| OWASP Artificial Intelligence Security Verification Standard | 1.01 | 10 | CC BY-SA 4.0 | https://github.com/OWASP/AISVS |

From the OWASP lists, only the checks are here that `api-application-testing` and `ai-model-testing` pass on.

**License of `assets/checks.json`.** Because the OWASP lists are under CC BY-SA 4.0, this file is under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), too. None of the publishers endorses this catalog.

## MITRE EMB3D

`assets/emb3d-properties.json` has the numbers, names and categories of the 59 properties of release 2.1, December 7, 2026. **It stays under the terms of MITRE, not under the license of the catalog.** The terms are in the file, and at https://emb3d.mitre.org/subtabs/terms-of-use.html.

©2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

Threats and mitigations are not copied. The skill opens the properties mapper of MITRE with the properties of your device, or reads the data file that you downloaded. EMB3D is a trademark of The MITRE Corporation.

The names of techniques of MITRE ATT&CK for ICS come from version 20.2. ©2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

## Not here, and why

| What | Why |
|---|---|
| IEEE 1686-2022 with Corrigendum 1 of 2025, for relays and other IEDs | The names of its clauses could not be checked against the standard. See `GAPS.md` |
| WELMEC Guide 7.2, 2026 | A recast with other requirements. WELMEC allows the edition of 2025 for a transition of 18 months. Ask which edition your certificate names |
| IEC 62351, NERC CIP and PRC, national rules for meters | Look them up for your site. See `GAPS.md` |
| MITRE Embedded Systems Threat Matrix | No terms for its reuse were found |
| Ways to attack a device | They are not needed for a review |

## What each step supports

| Step | ISA/IEC 62443: ID and official name | NIST SP 800-53 Rev. 5: ID and official name | CMMI practice area: ID and name |
|---|---|---|---|
| List devices, zones and reach | 62443-3-2: ZCR 5.3 Determine consequence and impact | CM-8 System Component Inventory; RA-3 Risk Assessment | RSK Risk and Opportunity Management |
| Properties, threats, mitigations | 62443-4-1: SR-2 Threat model; SD-2 Defense in depth design | SA-11 Developer Testing and Evaluation; SR-3 Supply Chain Controls and Processes | TS Technical Solution; SAM Supplier Agreement Management |
| Compare settings | 62443-4-2: CR 7.6 Network and security configuration settings | CM-6 Configuration Settings; CM-3 Configuration Change Control | CM Configuration Management |
| What people try | 62443-4-1: SVV-1 Security requirements testing | CA-8 Penetration Testing, only if people do one | VV Verification and Validation |
| Decisions | 62443-3-3: SR 2.1 Authorization enforcement, SR 5.2 Zone boundary protection | SC-7 Boundary Protection; AC-6 Least Privilege | GOV Governance |

The crosswalk of each check, `devicetest.py library CHECK`, goes through the 29 shared design rules to NIST SP 800-53, ISA/IEC 62443 and CWE. A requirement in the same row does not make two requirements equal. Read the wording of licensed standards in your own copy.

## Three classes

| Class | What the skill does | Who finishes it |
|---|---|---|
| Technical | Records what somebody tried | A tester who did not build it |
| Partial | The test is **supporting evidence only** | A person confirms the rest, with evidence and an end date |
| Procedural | Tests nothing. It is a **human manual action** on the POA&M | A person, with evidence and an end date |

## What it does not satisfy

- It is no functional safety assessment, and no protection study.
- It is no conformity assessment under the EU Cyber Resilience Act, the Radio Equipment Directive or the Measuring Instruments Directive.
- It is no firmware analysis and no penetration test.
