# Standards this skill supports

This skill produces evidence that supports these practices. Using it does not make a product, project or organization compliant or certified.

| Step | ISA/IEC 62443-4-1: ID and official name | NIST SP 800-160 Vol. 1 Rev. 1 | CMMI practice area: ID and name |
|---|---|---|---|
| Collect claims | SR-5 Security requirements review | VE-1.1 scope of verification | RDM Requirements Development and Management |
| Plan with criteria | SVV-1 Security requirements testing | VE-2.1 define procedures | VV Verification and Validation |
| Checks with controls | SVV-1 Security requirements testing; SVV-2 Threat mitigation testing | VE-2.2 perform procedures | VV Verification and Validation |
| Independence | SVV-5 Independence of testers | VE-2 perform verification | PQA Process Quality Assurance |
| Separate approver, second tester and reviewer | SVV-5 Independence of testers; DM-4 Addressing security-related issues | VE-3.2 agreement of the approval authority | PR Peer Reviews |
| Fix verified before and after | SUM-1 Security update qualification | VE-3.1 record results and anomalies | CAR Causal Analysis and Resolution |
| Traceability report | SVV-1 Security requirements testing | VE-3.3 traceability | MPM Managing Performance and Measurement |

## What it does not satisfy

- **SVV-5 Independence of testers, by itself.** The standard says which test types need a tester outside the development team, and how far outside. An AI session is not a person or an organization, so AIs in every role do not meet it by themselves. Choose `other-person` or `other-organization` there, and check the table in the standard.
- **SVV-3 Vulnerability testing and SVV-4 Penetration testing.** Not performed here.
- **Independent assessment of functional safety.** Safety standards ask for qualified, independent people. That is why a named functional safety person approves and accepts safety claims here. The name on a record is not a qualification.
- **Validation.** Whether the requirement is the right one is not asked here.
- **CMMI maturity levels 4 and 5.** These need statistical control of a process over time. This skill records data that would feed it.

IDs and official names are given so that you can find each requirement in your own copy. The descriptions are in our own words. The standards themselves are the authority.
