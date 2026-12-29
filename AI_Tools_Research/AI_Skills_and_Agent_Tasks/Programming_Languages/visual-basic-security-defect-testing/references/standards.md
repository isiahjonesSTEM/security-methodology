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

The checks look for defects, not for style. For VBA and Visual Basic 6 they overlap with the inspections of Rubberduck, and for Visual Basic .NET with the messages of the compiler (`BC`) and the rules of the .NET analyzers (`CA`), and with the OWASP Top 10:2025 and OWASP ASVS 5.0 where a page or service is involved. They do not measure compliance with any of them: many rules forbid a construct even where it is harmless, and several can only be judged in the running system. [`coding-standards.md`](./coding-standards.md) lists the closest rule for each check that has one. MISRA and SEI CERT have no edition for Visual Basic, and for VBA and VBScript we know of no published standard of this kind. Which rules apply to a script in an HMI product is decided by its maker: compare the code with the current programming guide of the product.

## Dates that matter for old code

| What | State, as its maker says | Source |
|---|---|---|
| Editor of Visual Basic 6 | No support since April 8, 2008. The runtime files are supported as long as the version of Windows that contains them | [Microsoft: Visual Basic 6 support policy](https://learn.microsoft.com/en-us/previous-versions/visualstudio/visual-basic-6/visual-basic-6-support-policy) |
| VBScript | A feature on demand since phase 1 began on October 1, 2024. Planned to be off by default in the feature update of Windows 11 in 2027 and in Windows Server 2028, and removed later | [Microsoft: VBScript deprecation, frequently asked questions](https://techcommunity.microsoft.com/blog/windows-itpro-blog/vbscript-deprecation-frequently-asked-questions/4581478) |
| VBA code that uses VBScript | Calls of `.vbs` files and the reference to the regular expressions of VBScript stop working when VBScript is gone. Office has its own `RegExp` classes since Version 2508 | [Microsoft: How to prepare VBA projects for VBScript deprecation](https://devblogs.microsoft.com/microsoft365dev/how-to-prepare-vba-projects-for-vbscript-deprecation/) |

Read on 2026-12-29. Plans change, so look again before you decide.

## What it does not satisfy

- **SVV-5 Independence of testers.** The automation that writes a fix also tests it. Independent verification needs different people, and for some test types a different department or organization. Check the table in the standard.
- **SVV-4 Penetration testing.** Not performed here.
- **Functional safety.** Visual Basic is not made for safety functions, and a safety function next to it needs the tools, tests and independence that its safety standard asks for. This skill does not replace them.
- **CMMI maturity levels 4 and 5.** These need statistical control of a process over time. This skill records the data that would feed it.
- **Validation in the intended environment.** Not performed here.

IDs and official names are given so that you can find each requirement in your own copy. The descriptions are in our own words. The standards themselves are the authority.
