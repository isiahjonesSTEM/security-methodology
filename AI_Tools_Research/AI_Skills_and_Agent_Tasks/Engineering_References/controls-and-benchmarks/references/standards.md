# Standards this skill supports

This skill produces evidence that supports these practices. Using it does not make a product, project or organization compliant, authorized or certified.

| Step | NIST SP 800-53 Rev. 5: ID and official name | ISA/IEC 62443: ID and official name | NIST SP 800-160 Vol. 1 Rev. 1 | CMMI practice area: ID and name |
|---|---|---|---|---|
| Benchmark and baseline | CM-2 Baseline Configuration; CM-6 Configuration Settings; CM-7 Least Functionality | 62443-2-1: CM 1.3 Configuration settings; COMP 1.1 Component hardening. 62443-2-4: SP.03.05 BR Devices, least functionality. 62443-4-1: SG-3 Security hardening guidelines | Configuration management | CM Configuration Management |
| Choose, tailor, inherit | PL-10 Baseline Selection; PL-11 Baseline Tailoring; CA-9 Internal System Connections | 62443-3-2: ZCR 5.8 Identify and evaluate existing countermeasures; ZCR 5.12 Identify additional cybersecurity countermeasures; ZCR 7.1 Attain asset owner approval | Decision management | RSK Risk and Opportunity Management |
| Trial and impact | CM-4 Impact Analyses | 62443-2-1: CM 1.4 Change control. 62443-4-1: SVV-1 Security requirements testing, as input | Risk management | TS Technical Solution |
| Read and test | CA-2 Control Assessments; CA-7 Continuous Monitoring; CM-6 Configuration Settings | Each requirement of 62443-3-3 and 62443-4-2 that an item names. The report lists them with ID, official name and class | Verification | VV Verification and Validation |
| Changes and shared checks | CM-3 Configuration Change Control; CM-4(2) Verification of Controls; CM-5 Access Restrictions for Change | 62443-2-1: CM 1.4 Change control | Configuration management; Verification; Validation | CM Configuration Management |
| Unapproved changes | CM-6 Configuration Settings; SI-2 Flaw Remediation; CA-5 Plan of Action and Milestones | 62443-2-1: ORG 2.2 Processes for discovery of security anomalies. 62443-4-1: DM-1 Receiving notifications of security-related issues; DM-4 Addressing security-related issues, as input | Quality assurance | CAR Causal Analysis and Resolution |

For safety, ISA-TR84.00.09-2024 (Cybersecurity Related to the Functional Safety Lifecycle) and IEC 61511-1:2016 (clause 17, SIS modification) ask that security measures do not weaken a safety function, and that changes are managed. The check `SAFE` is the place for that evidence.

## Three classes of requirements

| Class | What the skill does | Who finishes it |
|---|---|---|
| Technical | Reads the setting, and somebody tests whether it protects | A tester who did not set it |
| Partial | Tests the technical part. The result is **supporting evidence only** | A person confirms the rest, with evidence and an end date |
| Procedural | Tests nothing, and never calls it met. It is a **human manual action** on the POA&M | A person, with evidence and an end date |

All requirements of ISA/IEC 62443-3-3 and 62443-4-2 count as technical. The classes for NIST SP 800-53 and ISA/IEC 62443-4-1 are in `../weakness-prevention/assets/crosswalk.json`. You can set another class for your own item or requirement.

## What it does not satisfy

- **An assessment by an authority,** such as an authorization, an audit or a certification.
- **The full test of a requirement** of ISA/IEC 62443-3-3 or 4-2 at a security level. One setting is one part of it.
- **Your process for change control.** It checks approvals; it does not give them.

IDs and official names are given so that you can find each requirement in your own copy. The descriptions are in our own words. The standards themselves are the authority.
