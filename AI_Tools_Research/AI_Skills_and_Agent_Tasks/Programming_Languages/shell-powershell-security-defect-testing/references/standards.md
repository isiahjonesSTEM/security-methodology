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

The checks look for defects, not for style. They overlap with the rules of ShellCheck for shell scripts, hadolint for Dockerfiles and PSScriptAnalyzer for PowerShell, and with the OWASP Top 10:2025 where a web program or a pipeline is involved. They do not measure compliance with any of them. [`coding-standards.md`](./coding-standards.md) lists the closest rule for each check that has one. MISRA and SEI CERT have no edition for these languages that we know of. POSIX.1-2024 (IEEE Std 1003.1-2024) describes the shell and its programs; the checks for portability follow what the shells do, not every word of it.

## Dates that matter for old scripts

| What | State, as its maker says | Source |
|---|---|---|
| PowerShell 7.6 (LTS) | Released March 18, 2026. Support until November 14, 2028 | [Microsoft: PowerShell support lifecycle](https://learn.microsoft.com/powershell/scripting/install/powershell-support-lifecycle) |
| PowerShell 7.7 | Released November 10, 2026, on .NET 11. The page of support dates had no end date for it yet | [Microsoft: Announcing PowerShell 7.7](https://devblogs.microsoft.com/powershell/announcing-powershell-7-7/) |
| PowerShell 7.4 (LTS) and 7.5 | Support ended November 10, 2026 | [Microsoft: PowerShell support lifecycle](https://learn.microsoft.com/powershell/scripting/install/powershell-support-lifecycle) |
| PowerShell 7.0 to 7.3 and 6.0 to 6.2 | Support ended between February 13, 2019 and November 8, 2024 | The same page |
| Windows PowerShell 5.1 | A part of Windows, supported with the Windows that contains it. Versions below 5.1 are not supported | The same page |
| Windows PowerShell 2.0 | Taken out of Windows 11 version 24H2 and Windows Server 2025 with updates of August and September 2025 | [Microsoft: PowerShell 2.0 removal](https://support.microsoft.com/help/5065506) |
| `wmic` | Taken out of supported versions of Windows 11 with updates of August and September 2026, and no longer offered as an optional part | [Microsoft: WMIC removal](https://support.microsoft.com/help/5067470) |

Read on 2026-12-29. Plans change, so look again before you decide. For the shell of a system or device, ask for the version of the package and look at the support page of the maker of that system.

## What it does not satisfy

- **SVV-5 Independence of testers.** The automation that writes a fix also tests it. Independent verification needs different people, and for some test types a different department or organization. Check the table in the standard.
- **SVV-4 Penetration testing.** Not performed here.
- **Functional safety.** Shells, PowerShell, batch files and Tcl are not made for safety functions, and a safety function next to them needs the tools, tests and independence that its safety standard asks for. This skill does not replace them.
- **CMMI maturity levels 4 and 5.** These need statistical control of a process over time. This skill records the data that would feed it.
- **Validation in the intended environment.** Not performed here.

IDs and official names are given so that you can find each requirement in your own copy. The descriptions are in our own words. The standards themselves are the authority.
