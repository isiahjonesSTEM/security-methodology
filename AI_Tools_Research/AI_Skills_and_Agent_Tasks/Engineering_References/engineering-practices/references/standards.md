# Standards this skill supports

This skill produces evidence that supports these practices. Using it does not make a product, project or organization compliant, safe or certified.

| Step | Safety | ISA/IEC 62443: ID and official name | NIST SP 800-53 Rev. 5: ID and official name | NIST SP 800-160 Vol. 1 Rev. 1 | CMMI practice area: ID and name |
|---|---|---|---|---|---|
| Consequences and never list | IEC 61511-1:2016 clause 8, Process hazard and risk assessment; clause 10, SIS safety requirements specification, as input | 62443-3-2: ZCR 5.3 Determine consequence and impact. 62443-4-1: SR-2 Threat model; SR-3 Product security requirements | RA-3 Risk Assessment; SA-8 Security and Privacy Engineering Principles | Stakeholder needs and requirements definition; System requirements definition | RDM Requirements Development and Management; RSK Risk and Opportunity Management |
| Shared failures | IEC 61511-1:2016 clause 9, Allocation of safety functions to protection layers | 62443-3-2: ZCR 3.3 Separate safety-related assets. 62443-4-1: SD-2 Defense in depth design | PL-8 Security and Privacy Architectures | Architecture definition | TS Technical Solution |
| Look into the logic | IEC 61511-1:2016 clause 12, SIS application program development | 62443-4-1: SI-1 Security implementation review; SI-2 Secure coding standards | SA-11 Developer Testing and Evaluation; SA-15 Development Process, Standards, and Tools | Verification | PR Peer Reviews; VV Verification and Validation |
| Search and test | IEC 61511-1:2016 clause 13, Factory acceptance test; clause 15, SIS safety validation, as input | 62443-4-1: SVV-1 Security requirements testing; SVV-2 Threat mitigation testing | SA-11 Developer Testing and Evaluation; CA-2 Control Assessments | Verification; Validation | VV Verification and Validation |
| After a correction | IEC 61511-1:2016 clause 17, SIS modification | 62443-2-1: CM 1.4 Change control. 62443-4-1: DM-4 Addressing security-related issues | CM-3 Configuration Change Control; CM-4 Impact Analyses | Configuration management | CM Configuration Management; CAR Causal Analysis and Resolution |

ISA-TR84.00.09-2024 (Cybersecurity Related to the Functional Safety Lifecycle) describes how both sides belong together. The never list is one list for both.

## Sources of the conditions

The conditions are written in our own words. IDs and official names lead to the source.

| Source | Edition |
|---|---|
| PLC Security Top 20 V1.0 | June 15, 2021. Copyright admeritia GmbH, free to use with its notice. https://plc-security.com |
| MITRE ATT&CK for ICS | Version 20.2. Copyright The MITRE Corporation. https://attack.mitre.org |
| MITRE ATLAS | Version 5.6.0. Copyright The MITRE Corporation. https://atlas.mitre.org |
| PLCopen Coding Guidelines | Version 1.0, April 2016. https://plcopen.org |
| OWASP Top 10 | 2025. CC BY-SA 4.0. https://owasp.org |
| OWASP API Security Top 10 | 2023. CC BY-SA 4.0. https://owasp.org |
| OWASP Top 10 for LLM Applications | 2026, August 4, 2026. CC BY-SA 4.0. https://genai.owasp.org |
| OWASP Top 10 for Agentic Applications | 2026, December 9, 2025. CC BY-SA 4.0. https://genai.owasp.org |
| Other standards | Licensed. The number and title are named here. Read the wording in your own copy |

PLC Security Top 20 version 2 is in review by its project and is not used. Practice names of MITRE are the current ones, so they can differ from those printed in the Top 20 of 2021. Rules of MISRA C and SEI CERT C are linked in the C skill.

## Three classes

| Class | What the skill does | Who finishes it |
|---|---|---|
| Technical | Somebody tries to make it happen | A tester who did not build it |
| Partial | The test is **supporting evidence only** | A person confirms the rest, with evidence and an end date |
| Procedural | Tests nothing. It is a **human manual action** on the POA&M | A person, with evidence and an end date |

## What it does not satisfy

- **A hazard analysis** such as a HAZOP, LOPA or cyber PHA. It gives them states and questions, and takes theirs with `add`.
- **The validation of a safety function,** its integrity level or its failure rates. Qualified people do this.
- **A safe machine.** The machine needs its own risk assessment and its own standards.
- **A complete list.** Nobody has one.

IDs and official names are given so that you can find each requirement in your own copy. The descriptions are in our own words. The standards themselves are the authority.

## License of the Top 20

Copyright (c) admeritia GmbH, Langenfeld/Rheinland, Germany

Permission is hereby granted, free of charge, to any person obtaining a copy of “Top 20 Secure PLC Coding Practices” and associated documentation files, to deal in the “Top 20 Secure PLC Coding Practices” without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the “Top 20 Secure PLC Coding Practices”, and to permit persons to whom the “Top 20 Secure PLC Coding Practices” is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the “Top 20 Secure PLC Coding Practices”.

THE “Top 20 Secure PLC Coding Practices” IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE “Top 20 Secure PLC Coding Practices” OR THE USE OR OTHER DEALINGS IN THE “Top 20 Secure PLC Coding Practices”.
