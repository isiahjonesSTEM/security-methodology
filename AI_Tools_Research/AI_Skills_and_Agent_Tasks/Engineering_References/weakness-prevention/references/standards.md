# Standards this skill supports

This skill produces evidence that supports these practices. Using it does not make a product, project or organization compliant or certified.

| Step | ISA/IEC 62443-4-1: ID and official name | NIST SP 800-160 Vol. 1 Rev. 1 | NIST SP 800-53 Rev. 5: ID and official name | CMMI practice area: ID and name |
|---|---|---|---|---|
| Requirements from rules | SR-3 Product security requirements; SR-4 Product security requirements content | System requirements definition | SA-4 Acquisition Process; SA-8 Security and Privacy Engineering Principles | RDM Requirements Development and Management |
| Design and approval | SD-1 Secure design principles; SD-3 Security design review; SD-4 Secure design best practices | Architecture and design definition | SA-8 Security and Privacy Engineering Principles; SA-17 Developer Security and Privacy Architecture and Design | TS Technical Solution |
| Independent test | SVV-1 Security requirements testing; SVV-2 Threat mitigation testing; SVV-5 Independence of testers | Verification | SA-11 Developer Testing and Evaluation | VV Verification and Validation |
| Parts and suppliers | SM-9 Security requirements for externally provided components; SM-10 Custom developed components from third-party suppliers | Acquisition process | SR-3 Supply Chain Controls and Processes; SR-5 Acquisition Strategies, Tools, and Methods; SA-4 Acquisition Process | SAM Supplier Agreement Management |
| Records and decisions | DM-2 Reviewing security-related issues; DM-3 Assessing security-related issues; DM-4 Addressing security-related issues | Risk management | RA-5 Vulnerability Monitoring and Scanning; SI-2 Flaw Remediation | RSK Risk and Opportunity Management |
| Learning from findings | DM-6 Periodic review of security defect management practice; SM-13 Continuous improvement | Quality assurance; Knowledge management | SA-15 Development Process, Standards, and Tools; CA-5 Plan of Action and Milestones | CAR Causal Analysis and Resolution |

Each rule shows its crosswalk: the ID, official name and class of its requirements in NIST SP 800-53 Rev. 5, ISA/IEC 62443-4-2, 62443-3-3, 62443-4-1 and 62443-2-1:2024, and its CWE. For safety, ISA-TR84.00.09-2024 (Cybersecurity Related to the Functional Safety Lifecycle) and IEC 61511-1:2016 (clause 8, process hazard and risk assessment) describe where cybersecurity belongs in the safety lifecycle. The rules `FAIL`, `GUARD` and `FLOW` are the ones where both meet most often.

## What it does not satisfy

- **A threat model or a risk assessment** of your system, such as the zone and conduit assessment of ISA/IEC 62443-3-2 (ZCR 5, Detailed cybersecurity risk assessment) or a cyber PHA. The rules are an input to it.
- **A duty to update or report within a set time.** Laws, contracts and directives set these times. This skill does not track them.
- **A complete inventory.** It works with the parts that you give it.

IDs and official names are given so that you can find each requirement in your own copy. The descriptions are in our own words. The standards themselves are the authority.
