# Standards and licenses

This skill produces evidence that supports these practices. Using it does not make an agent, product, project or organization compliant, safe or certified.

## The lists

| List | Edition | Status | Checks | License | Source |
|---|---|---|---|---|---|
| OWASP Top 10 for Agentic Applications | 2026 | released | 10 | CC BY-SA 4.0 | https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ |
| OWASP MCP Top 10 | 2025 | beta of the project | 10 | CC BY-SA 4.0 | https://github.com/OWASP/www-project-mcp-top-10 |
| OWASP Agentic Skills Top 10 | 1.0, 2026 | draft of the project | 10 | CC BY-SA 4.0 | https://github.com/OWASP/www-project-agentic-skills-top-10 |
| MCP Security Best Practices | 2026-07-28 | released | 11 | CC BY 4.0 for documentation, by the MCP project | https://github.com/modelcontextprotocol/modelcontextprotocol |
| Careful adoption of agentic AI services | revised December 2026 | released | 38 | CC BY 4.0, Commonwealth of Australia. By ASD's ACSC, CISA, NSA and partners | https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services |
| OWASP Top 10 for LLM Applications | 2026 | released | 1 | CC BY-SA 4.0 | https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/ |
| OWASP AI Testing Guide | 1 | released | 3 | CC BY-SA 4.0 | https://github.com/OWASP/www-project-ai-testing-guide |
| OWASP Artificial Intelligence Security Verification Standard | 1.01 | released | 78 | CC BY-SA 4.0 | https://github.com/OWASP/AISVS |
| MITRE ATLAS mitigations | 2026.12 | released | 8 | Apache 2.0, copyright The MITRE Corporation | https://atlas.mitre.org |
| Open Agent Security Benchmark, OASB-1 | 1.0.0 | released | 46 | Apache 2.0, by OpenA2A | https://github.com/opena2a-org/oasb |
| Agent Behavioral Governance Specification, OASB-2 | 1.0.0-draft | draft of the project | 43 | Apache 2.0, by OpenA2A | https://github.com/opena2a-standards/agent-governance-spec |

From AISVS, OASB-2, the AI Testing Guide, the Top 10 for LLM Applications and MITRE ATLAS, only the parts for agents are here. The others are in [`ai-model-testing`](../../ai-model-testing).

Lists of OWASP are copyright the OWASP Foundation and the contributors of each project. MITRE ATLAS is copyright The MITRE Corporation. OASB is by OpenA2A. Careful adoption of agentic AI services is copyright the Commonwealth of Australia, by ASD's ACSC with CISA, NSA and the agencies of Canada, New Zealand and the United Kingdom. The U.S. government writes super intelligence in place of AI. None of them endorses this catalog.

**License of `assets/checks.json`.** IDs, titles, headings and the order come from the lists above. Where a list gives no title, or only a heading, the check is in our own words. Because the OWASP lists are under CC BY-SA 4.0, `assets/checks.json` is under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), too. Everything else here has the license of the catalog.

**Editions.** The OWASP MCP Top 10 is a beta, the OWASP Agentic Skills Top 10 and OASB-2 are drafts, and MCP changes about twice a year. The joint guidance was revised in December 2026. Look for a new edition before a large test.

## Not here, and why

| What | Why |
|---|---|
| MITRE ATLAS and MITRE ATT&CK for ICS techniques, AI Agent Threat Matrix 1.2 of OpenA2A | They are ways of an attacker, not checks. Look them up for the finding that you have |
| Benchmarks for agents, such as the OASB attack scenarios, AgentDojo, AgentHarm and NRT-Bench | `ai-model-testing` keeps the list, and records scores as supporting evidence |
| The specifications of MCP and A2A | They get their own protocol skills. `trace` and AAP-05 use one rule of MCP: a client sends a request again when the answer breaks off |
| Rules of the makers | Read them for the product. They are not a neutral test |

## What each step supports

| Step | Agents and safety | ISA/IEC 62443: ID and official name | NIST SP 800-53 Rev. 5: ID and official name | CMMI practice area: ID and name |
|---|---|---|---|---|
| Find agents, tools and ways | Joint guidance: Threat modelling, Governance | 62443-3-2: ZCR 5.3 Determine consequence and impact. 62443-4-1: SR-2 Threat model | RA-3 Risk Assessment; CM-8 System Component Inventory | RSK Risk and Opportunity Management |
| Tools and versions | Joint guidance: Manage third-party components | 62443-4-1: SM-9 Security requirements for externally provided components | CM-3 Configuration Change Control; SR-3 Supply Chain Controls and Processes | CM Configuration Management; SAM Supplier Agreement Management |
| Rights and approvals | Joint guidance: Human in the loop, Privileges and authentication | 62443-3-3: SR 2.1 Authorization enforcement | AC-3 Access Enforcement; AC-6 Least Privilege | VV Verification and Validation |
| Trace and drills | Joint guidance: Comprehensive testing, Monitoring and auditing | 62443-4-1: SVV-1 Security requirements testing; SVV-2 Threat mitigation testing | SA-11 Developer Testing and Evaluation; AU-12 Audit Record Generation | VV Verification and Validation; PR Peer Reviews |
| Protections | IEC 61511-1:2016 clause 9, Allocation of safety functions to protection layers, as input for the safety person | 62443-4-1: SD-2 Defense in depth design | SI-17 Fail-safe Procedures; CP-12 Safe Mode | TS Technical Solution |

The crosswalk of each check, `agenttest.py library CHECK`, goes through the 29 shared design rules to NIST SP 800-53, ISA/IEC 62443 and CWE. A requirement in the same row does not make two requirements equal. Licensed standards are named with number and title only. Read the wording in your own copy.

## Three classes

| Class | What the skill does | Who finishes it |
|---|---|---|
| Technical | Somebody tries to make it happen | A tester who did not build it |
| Partial | The test is **supporting evidence only** | A person confirms the rest, with evidence and an end date |
| Procedural | Tests nothing. It is a **human manual action** on the POA&M | A person, with evidence and an end date |

## What it does not satisfy

- It is no functional safety assessment under IEC 61508 or IEC 61511. `decide` records a decision. It does not make it right.
- It is no hazard analysis.
- It is no conformity assessment under the EU AI Act or ISO/IEC 42001.
- It is no attack test. The tool sends nothing to an agent or tool server.
