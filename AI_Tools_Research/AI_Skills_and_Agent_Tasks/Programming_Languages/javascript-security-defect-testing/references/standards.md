# Standards this skill supports

This skill produces evidence that supports these practices. Using it does not make a product, project or organization compliant or certified.

| Step | ISA/IEC 62443-4-1: ID and official name | NIST SP 800-160 Vol. 1 Rev. 1 | CMMI practice area: ID and name |
|---|---|---|---|
| Map the surface | SVV-3 Vulnerability testing; SM-9 Security requirements for externally provided components | VE-1.1 scope of verification | VV Verification and Validation |
| Find and prove | SVV-1 Security requirements testing; SVV-2 Threat mitigation testing; SVV-3 Vulnerability testing | VE-2.1 define procedures, VE-2.2 perform procedures | VV Verification and Validation |
| Record results | DM-2 Reviewing security-related issues; DM-3 Assessing security-related issues | VE-3.1 record results and anomalies | MPM Managing Performance and Measurement |
| Connect and order | DM-3 Assessing security-related issues; DM-4 Addressing security-related issues | VE-3.3 traceability | CAR Causal Analysis and Resolution |
| Retest a fix | SUM-1 Security update qualification | VE-2.2 perform procedures, VE-3.1 record results and anomalies | VV Verification and Validation; PQA Process Quality Assurance |
| Human decision | DM-4 Addressing security-related issues | VE-3.2 agreement of the approval authority | PR Peer Reviews |

## Coding standards

The checks look for defects, not for style. No body publishes a safety coding standard for JavaScript like MISRA C, so [`coding-standards.md`](./coding-standards.md) names the closest rule of ESLint, its Node.js, security, React and import plugins, or typescript-eslint for each check that has one. They also overlap with the OWASP Top 10:2025 and OWASP ASVS 5.0 where a program has a web interface, with the OWASP API Security Top 10:2023, with the OWASP Mobile Top 10:2024 for apps, and with the OWASP Top 10 for LLM Applications:2025 for tool servers. They do not measure compliance with any of them: many of those rules forbid a construct even where it is harmless, and several can only be judged in the running system. Which rules of an HMI, SCADA or gateway product apply is decided by its maker: compare pages, controls and flows with the current guide of the product.

## What it does not satisfy

- **SVV-5 Independence of testers.** The automation that writes a fix also tests it. Independent verification needs different people, and for some test types a different department or organization. Check the table in the standard.
- **SVV-4 Penetration testing.** Not performed here.
- **Functional safety.** JavaScript is not made for safety functions, and a safety function next to it needs the tools, tests and independence that its safety standard asks for. This skill does not replace them.
- **CMMI maturity levels 4 and 5.** These need statistical control of a process over time. This skill records the data that would feed it.
- **Validation in the intended environment.** Not performed here.

IDs and official names are given so that you can find each requirement in your own copy. The descriptions are in our own words. The standards themselves are the authority.
