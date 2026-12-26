# Standards this skill supports

This skill produces evidence that supports these practices. Using it does not make a product, project or organization compliant or certified.

| Step | ISA/IEC 62443-4-1 | NIST SP 800-160 Vol. 1 Rev. 1 | CMMI practice area |
|---|---|---|---|
| Collect claims | SR-5 security requirements review | VE-1.1 scope of verification | Requirements Development and Management |
| Plan with criteria | SVV-1 security requirements testing | VE-2.1 define procedures | Verification and Validation |
| Checks with controls | SVV-1, SVV-2 threat mitigation testing | VE-2.2 perform procedures | Verification and Validation |
| Independence | SVV-5 independence of testers | VE-2 | Process Quality Assurance |
| Separate approver, second tester and reviewer | SVV-5, DM-4 addressing security-related issues | VE-3.2 agreement of the approval authority | Peer Reviews |
| Fix verified before and after | SUM-1 security update qualification | VE-3.1 record results and anomalies | Causal Analysis and Resolution |
| Traceability report | SVV-1 | VE-3.3 traceability | Managing Performance and Measurement |

## What it does not satisfy

- **SVV-5 by itself.** The standard says which test types need a tester outside the development team, and how far outside. An AI session is not a person or an organization, so AIs in every role do not meet it by themselves. Choose `other-person` or `other-organization` there, and check the table in the standard.
- **SVV-3 and SVV-4,** vulnerability and penetration testing. Not performed here.
- **Independent assessment of functional safety.** Safety standards ask for qualified, independent people. That is why a named functional safety person approves and accepts safety claims here. The name on a record is not a qualification.
- **Validation.** Whether the requirement is the right one is not asked here.
- **CMMI maturity levels 4 and 5.** These need statistical control of a process over time. This skill records data that would feed it.

Requirement names are given for lookup. The standards themselves are the authority.
