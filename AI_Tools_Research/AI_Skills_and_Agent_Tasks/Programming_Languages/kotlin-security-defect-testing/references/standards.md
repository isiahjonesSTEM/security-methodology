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

The checks look for defects, not for style. They overlap with the rules of detekt, Android lint and the warnings of the Kotlin compiler, with the OWASP Mobile Top 10:2024, OWASP MASVS 2.1, MASWE 1.0 and MASTG 2.0 for apps, and with the OWASP Top 10:2025, OWASP API Security Top 10:2023 and OWASP ASVS 5.0 where a program has a web interface. They do not measure compliance with any of them: many rules forbid a construct even where it is harmless, and several can only be judged in the running app. [`coding-standards.md`](./coding-standards.md) lists the closest rule for each check that has one. MISRA and SEI CERT have no edition for Kotlin; the SEI CERT rules for Java apply in part to the calls that Kotlin makes into Java. The "Kotlin Coding Conventions" and the "Android Kotlin Style Guide" describe good style; this skill reports a breach only when it leads to a defect.

## Groups of OWASP MASVS 2.1 and the checks that touch them

This shows where to look. It is not a statement that a group is fulfilled.

| Group and name | Checks | What is left for a person |
|---|---|---|
| MASVS-STORAGE Storage | KT-STO, KT-SEC, KT-LOG | What is really on a used phone, and in its backup |
| MASVS-CRYPTO Cryptography | KT-CRY, KT-SEC | Whether the strength fits the life of the data |
| MASVS-AUTH Authentication and Authorization | KT-ACC, KT-WEB | Whether the right person has the right, and what the server repeats |
| MASVS-NETWORK Network Communication | KT-NET, KT-TLS | The settings of the server |
| MASVS-PLATFORM Platform Interaction | KT-AND, KT-WVW, KT-UIS | Behavior with other apps on a test phone |
| MASVS-CODE Code Quality | KT-NUL, KT-EXC, KT-JSN, KT-PKG, KT-OLD, KT-BLD | How updates reach devices without a network |
| MASVS-RESILIENCE Resilience Against Reverse Engineering and Tampering | KT-APK, KT-BLD | Whether the product needs it. This skill asks for a signature, for shrinking and for no debug switch only |
| MASVS-PRIVACY Privacy | KT-LOG, KT-STO, KT-AND | Which personal data is needed at all, and what the person agreed to |

## Where facts about versions come from

| Fact | Source |
|---|---|
| Names of packages and words of the language | The standard library and the compiler of each version that is on the computer |
| Release dates and support | [kotlinlang.org/docs/releases.html](https://kotlinlang.org/docs/releases.html), endoflife.date and the release notes of the Android Gradle plugin |
| Known weaknesses | osv.dev, only when you ask for it with `--osv` |

## What it does not satisfy

- **SVV-5 Independence of testers.** The automation that writes a fix also tests it. Independent verification needs different people, and for some test types a different department or organization. Check the table in the standard.
- **SVV-4 Penetration testing.** Not performed here.
- **Functional safety.** Kotlin is not made for safety functions, and a phone or tablet is not a safety device: the system can stop an app at any moment. A safety function next to it needs the tools, tests and independence that its safety standard asks for. This skill does not replace them.
- **CMMI maturity levels 4 and 5.** These need statistical control of a process over time. This skill records the data that would feed it.
- **Validation in the intended environment.** Not performed here.

IDs and official names are given so that you can find each requirement in your own copy. The descriptions are in our own words. The standards themselves are the authority.
