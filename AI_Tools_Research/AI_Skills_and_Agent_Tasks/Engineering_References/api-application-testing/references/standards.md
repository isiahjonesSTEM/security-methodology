# Standards and licenses

This skill produces evidence that supports these practices. Using it does not make a product, project or organization compliant, safe or certified.

## The OWASP lists

| List | Edition | Status | Checks | License | Source |
|---|---|---|---|---|---|
| OWASP Top 10 | 2025 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/Top10/2025/ |
| OWASP API Security Top 10 | 2023 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/API-Security/editions/2023/en/0x11-t10/ |
| OWASP IoT Top 10 | 2018 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-internet-of-things/ |
| OWASP Operational Technology (OT) Top 10 | 2025 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://ot.owasp.org/v/2025/ |
| OWASP Mobile Top 10 | 2024 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-mobile-top-10/ |
| OWASP Desktop App Security Top 10 | 2021 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-desktop-app-security-top-10/ |
| OWASP Kubernetes Top Ten | 2025 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-kubernetes-top-ten/ |
| OWASP Docker Top 10 | undated | draft of the project | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-docker-top-10/ |
| OWASP Cloud-Native Application Security Top 10 | 2022 | incubator | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-cloud-native-application-security-top-10/ |
| OWASP Top 10 CI/CD Security Risks | 2022 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-top-10-ci-cd-security-risks/ |
| OWASP Non-Human Identities Top 10 | 2025 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-non-human-identities-top-10/2025/ |
| OWASP Citizen Development Top 10 Security Risks | 2022 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-citizen-development-top10-security-risks/ |
| OWASP Top 10 Client-Side Security Risks | candidate list | draft of the project | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-top-10-client-side-security-risks/ |
| OWASP Embedded Application Security: Top 10 Best Practices | undated | older, kept by the project | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-embedded-application-security/ |
| OWASP Top 10 Proactive Controls | 2024 | released | 10 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-proactive-controls/ |
| OWASP Application Security Verification Standard | 5.0.0 | released | 345 | CC BY-SA 4.0, OWASP Foundation | https://github.com/OWASP/ASVS/tree/v5.0.0/5.0 |
| OWASP Web Security Testing Guide | 4.2 | released | 98 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/www-project-web-security-testing-guide/v42/ |
| OWASP Web Security Testing Guide, next edition | in work, 21d822e 2026-12-26 | not released | 137 | CC BY-SA 4.0, OWASP Foundation | https://github.com/OWASP/wstg |
| OWASP IoT Security Verification Standard | 1.0 | released | 169 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/IoT-Security-Verification-Standard-ISVS/ |
| OWASP Software Component Verification Standard | 1.0 | released | 87 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/scvs/ |
| OWASP IoT Security Testing Guide | 1.0.1 and later, c760246 2026-08-02 | released, still growing | 101 | CC BY-SA 4.0, OWASP Foundation | https://owasp.org/owasp-istg/ |
| OWASP Mobile Application Security Verification Standard | 2.1.0 | released | 24 | CC BY-SA 4.0, OWASP Foundation | https://mas.owasp.org/MASVS/ |

Lists of OWASP are copyright the OWASP Foundation and the contributors of each project. OWASP does not endorse this catalog.

**License of `assets/checks.json`.** IDs, titles, section names and the order come from the lists above. Where a list has no title for a check, its text was changed: the check is written in our own words. Because these lists are under CC BY-SA 4.0, `assets/checks.json` is under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), too. Everything else here has the license of the catalog.

## Lists that are not here, and why

| List | Why |
|---|---|
| OWASP Top 10 for LLM Applications, OWASP AI Testing Guide | They belong to `ai-testing:models` |
| OWASP Top 10 for Agentic Applications, OWASP MCP Top 10 | They belong to `ai-testing:agents` |
| OWASP Serverless Top 10 | It has no numbered list of its own. It explains the Top 10 of 2017 |
| OWASP Thick Client Top 10 | Not published. The Desktop App Security Top 10 is used |
| OWASP Mobile Application Security Testing Guide | Its steps show how to test the MASVS checks, which are here |

## What each step supports

| Step | ISA/IEC 62443: ID and official name | NIST SP 800-53 Rev. 5: ID and official name | NIST SP 800-160 Vol. 1 Rev. 1 | CMMI practice area: ID and name |
|---|---|---|---|---|
| Parts, ways and consequences | 62443-3-2: ZCR 5.3 Determine consequence and impact. 62443-4-1: SR-2 Threat model; SR-3 Product security requirements | RA-3 Risk Assessment; SA-8 Security and Privacy Engineering Principles | Stakeholder needs and requirements definition; System requirements definition | RDM Requirements Development and Management; RSK Risk and Opportunity Management |
| Look into files | 62443-4-1: SI-1 Security implementation review; SI-2 Secure coding standards | SA-11 Developer Testing and Evaluation; SA-15 Development Process, Standards, and Tools | Verification | PR Peer Reviews; VV Verification and Validation |
| Rights and tests | 62443-4-1: SVV-1 Security requirements testing; SVV-2 Threat mitigation testing | SA-11 Developer Testing and Evaluation; CA-2 Control Assessments | Verification; Validation | VV Verification and Validation |
| After a correction | 62443-2-1: CM 1.4 Change control. 62443-4-1: DM-4 Addressing security-related issues | CM-3 Configuration Change Control; CM-4 Impact Analyses | Configuration management | CM Configuration Management; CAR Causal Analysis and Resolution |

The crosswalk of each check, `apptest.py library CHECK`, goes through 29 shared design rules to NIST SP 800-53, ISA/IEC 62443 and CWE. A requirement in the same row does not make two requirements equal. Licensed standards are named with number and title only. Read the wording in your own copy.

## Three classes

| Class | What the skill does | Who finishes it |
|---|---|---|
| Technical | Somebody tries to make it happen | A tester who did not build it |
| Partial | The test is **supporting evidence only** | A person confirms the rest, with evidence and an end date |
| Procedural | Tests nothing. It is a **human manual action** on the POA&M | A person, with evidence and an end date |

## What it does not satisfy

- It is not an assessment against ISASecure, IEC 62443 certification or an ASVS certificate. OWASP does not certify.
- It is not a penetration test. Nothing is sent, and no way in is tried by the tool.
- It is not a functional safety assessment under IEC 61508 or IEC 61511.
