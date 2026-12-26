# Standards this skill supports

This skill produces evidence that supports these practices. Using it does not make a product, project or organization compliant or certified.

| Step | ISA/IEC 62443-4-1 | NIST SP 800-160 Vol. 1 Rev. 1 | CMMI practice area |
|---|---|---|---|
| Map the surface | SVV-3 vulnerability testing, SM-9 externally provided components | VE-1.1 scope of verification | Verification and Validation |
| Find and prove | SVV-1 security requirements testing, SVV-2 threat mitigation testing, SVV-3 | VE-2.1 define procedures, VE-2.2 perform procedures | Verification and Validation |
| Record results | DM-2 reviewing, DM-3 assessing security-related issues | VE-3.1 record results and anomalies | Managing Performance and Measurement |
| Connect and order | DM-3 assessing, DM-4 addressing security-related issues | VE-3.3 traceability | Causal Analysis and Resolution |
| Retest a fix | SUM-1 security update qualification | VE-2.2, VE-3.1 | Verification and Validation, Process Quality Assurance |
| Human decision | DM-4 | VE-3.2 agreement of the approval authority | Peer Reviews |

## Coding standards

The checks look for defects, not for style. They overlap with the SEI CERT C Coding Standard and MISRA C in memory, integers, strings, input and output, concurrency and undefined behavior. They do not measure compliance with either: many of those rules forbid a construct even where it is harmless, and MISRA C also requires a compliance plan and recorded deviations. Use a tool made for that where a contract or safety standard asks for it. [`coding-standards.md`](./coding-standards.md) lists the closest rule of each for every check.

## What it does not satisfy

- **SVV-5, independence of testers.** The automation that writes a fix also tests it. Independent verification needs different people, and for some test types a different department or organization. Check the table in the standard.
- **SVV-4, penetration testing.** Not performed here.
- **Functional safety.** A safety function in C needs the tools, tests and independence that its safety standard asks for. This skill does not replace them.
- **CMMI maturity levels 4 and 5.** These need statistical control of a process over time. This skill records the data that would feed it.
- **Validation in the intended environment.** Not performed here.

Requirement names are given for lookup. The standards themselves are the authority.
