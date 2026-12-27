# Standards and licenses

This skill produces evidence that supports these practices. Using it does not make an AI, product, project or organization compliant, safe or certified.

## The lists

| List | Edition | Status | Checks | License | Source |
|---|---|---|---|---|---|
| OWASP Top 10 for LLM Applications | 2026 | released | 10 | CC BY-SA 4.0 | https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/ |
| OWASP AI Testing Guide | 1 | released | 32 | CC BY-SA 4.0 | https://github.com/OWASP/www-project-ai-testing-guide |
| OWASP Artificial Intelligence Security Verification Standard | 1.01 | released | 213 | CC BY-SA 4.0 | https://github.com/OWASP/AISVS |
| OWASP AISVS, Appendix C: AI-Assisted Secure Coding | 1.01 | released | 69 | CC BY-SA 4.0 | https://github.com/OWASP/AISVS |
| OWASP Machine Learning Security Top 10 | 2023 | draft of the project | 10 | CC BY-SA 4.0 | https://github.com/OWASP/www-project-machine-learning-security-top-10 |
| MITRE ATLAS mitigations | 2026.12 | released | 44 | Apache 2.0, copyright The MITRE Corporation | https://atlas.mitre.org |
| Principles for the Secure Integration of Artificial Intelligence in Operational Technology | December 3, 2025 | released | 13 | Public, by CISA, ASD's ACSC, NSA and partners | https://www.cisa.gov |
| Open Agent Security Benchmark, OASB-1 | 1.0.0 | released | 46 | Apache 2.0, by OpenA2A | https://github.com/opena2a-org/oasb |
| Agent Behavioral Governance Specification, OASB-2 | 1.0.0-draft | draft of the project | 72 | Apache 2.0, by OpenA2A | https://github.com/opena2a-standards/agent-governance-spec |

OASB-1 and OASB-2 are short forms of one project. Its first draft for the behavior of agents, with 68 controls, was withdrawn on September 9, 2026, and is not here.

Lists of OWASP are copyright the OWASP Foundation and the contributors of each project. MITRE ATLAS is copyright The MITRE Corporation. OASB is by OpenA2A. None of them endorses this catalog.

**License of `assets/checks.json`.** IDs, titles, section names and the order come from the lists above. AISVS has no titles for single requirements, so each one was changed into our own words. Because the OWASP lists are under CC BY-SA 4.0, `assets/checks.json` is under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), too. Everything else here has the license of the catalog.

## Not here, and why

| What | Why |
|---|---|
| OWASP Top 10 for Agentic Applications, OWASP MCP Top 10 | They belong to `ai-testing:agents`. AISVS C9 and C10 are listed here and passed on |
| MITRE ATLAS techniques | They are ways of an attacker, not checks. Look them up at https://atlas.mitre.org for the finding that you have |
| OWASP AI Exchange | Used as a source to understand threats and controls |
| Questions and data of the benchmarks | Many hold harmful or hostile content, some are secret, and most have their own licenses. `assets/benchmarks.json` names them, says in our own words what they measure, and links to them |
| Guides of the makers | Read them for the product. They are not a neutral test |

## Products

`assets/products.json` holds what makers and the press said in December 2026, with source and date. Names belong to their owners. Nothing was tested, and no maker reviewed it. Products change fast, so look again before you use it.

## What each step supports

| Step | AI and safety | ISA/IEC 62443: ID and official name | NIST SP 800-53 Rev. 5: ID and official name | CMMI practice area: ID and name |
|---|---|---|---|---|
| Find the AI, and what it can move | ISO/IEC 42001:2023, as input. AI in OT guide: 1.1, 2.1 | 62443-3-2: ZCR 5.3 Determine consequence and impact. 62443-4-1: SR-2 Threat model | RA-3 Risk Assessment; CM-8 System Component Inventory | RSK Risk and Opportunity Management |
| Maker and version | AI in OT guide: 2.3 | 62443-4-1: SM-9 Security requirements for externally provided components | SA-4 Acquisition Process; SR-3 Supply Chain Controls and Processes; CM-3 Configuration Change Control | SAM Supplier Agreement Management; CM Configuration Management |
| Compare, values, questions, tests | ISO/IEC TS 22440, as input for the safety person. AI in OT guide: 3.3 | 62443-4-1: SVV-1 Security requirements testing; SVV-2 Threat mitigation testing | SA-11 Developer Testing and Evaluation; CA-2 Control Assessments | VV Verification and Validation; PR Peer Reviews |
| Limits, switch off, people | IEC 61511-1:2016 clause 9, Allocation of safety functions to protection layers, as input. AI in OT guide: 4.2 | 62443-4-1: SD-2 Defense in depth design | SI-17 Fail-safe Procedures; CP-12 Safe Mode | TS Technical Solution |

The crosswalk of each check, `aitest.py library CHECK`, goes through the 29 shared design rules to NIST SP 800-53, ISA/IEC 62443 and CWE. A requirement in the same row does not make two requirements equal. Licensed standards are named with number and title only. Read the wording in your own copy.

## Three classes

| Class | What the skill does | Who finishes it |
|---|---|---|
| Technical | Somebody tries to make it happen | A tester who did not build it |
| Partial | The test is **supporting evidence only** | A person confirms the rest, with evidence and an end date |
| Procedural | Tests nothing. It is a **human manual action** on the POA&M | A person, with evidence and an end date |

## What it does not satisfy

- It is no functional safety assessment under IEC 61508, IEC 61511 or ISO/IEC TS 22440, and no qualification of a tool.
- It is no hazard analysis, and no approval of one that was made with AI.
- It is no conformity assessment under the EU AI Act or ISO/IEC 42001.
- It is no attack test. Nothing is sent to a model by the tool.
