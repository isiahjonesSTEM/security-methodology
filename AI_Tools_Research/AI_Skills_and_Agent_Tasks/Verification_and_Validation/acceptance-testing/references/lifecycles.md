# Lifecycles

A map to start with. It puts the words of a lifecycle beside FAT, SAT, UAT and SIT. You can change each line, and `own` takes everything that is not here, such as rail, nuclear, maritime, aviation, water and mining.

**Sources and editions change.** Look them up, and ask which edition the contract names. Requirement texts are not in this skill.

## Process automation (`process-automation`)

| | |
|---|---|
| Stages | FAT, FIT, SAT, SIT |
| Beside FAT, SAT and UAT | FAT and FIT at the factory. SAT and SIT on site |
| Asks for on top | Checklists, supplier shows its own tests first |
| Source | IEC 62381:2024 |
| Accepted by | Whoever you name in `accept_role` |
| Stage words that the tool knows | `FAT` = FAT, `FIT` = FAT, `SAT` = SAT, `SIT` = SIT |

## GMP: food, medicines, life sciences (`gmp`)

| | |
|---|---|
| Stages | Quality risk management, URS, DQ, FAT, SAT, IQ, OQ, PQ, process validation, re-qualification |
| Beside FAT, SAT and UAT | IQ: installed as drawn and specified. OQ: limits and worst case, procedures, training. PQ: real product, last stage before production, can include SAT and start-up. UAT goes with OQ and PQ |
| Asks for on top | Approved protocol, deviations, data integrity, release by quality, justified reuse of FAT results |
| Source | The paper on ICS OT security in the GMP quality lifecycle in this repository. EudraLex Volume 4 with Annex 15 and 11, both in revision. 21 CFR 210, 211, 11. GAMP 5 |
| Accepted by | quality unit |
| Stage words that the tool knows | `URS` = FAT, `DQ` = FAT, `FAT` = FAT, `SAT` = SAT, `IQ` = SAT, `OQ` = SAT, `PQ` = UAT, `PV` = UAT |

## Medical devices, production software (`medical-device-software`)

| | |
|---|---|
| Stages | Risk, assurance activity, record. Often IQ, OQ, PQ |
| Beside FAT, SAT and UAT | By risk: scripted tests where a failure can hurt, free tests elsewhere |
| Asks for on top | Intended use, risk, record that fits the risk |
| Source | FDA guidance Computer Software Assurance of February 2026, 21 CFR 820 with ISO 13485 |
| Accepted by | process owner of the device maker |
| Stage words that the tool knows | `IQ` = SAT, `OQ` = SAT, `PQ` = UAT |

## US defense facilities (FRCS) (`frcs`)

| | |
|---|---|
| Stages | Test and development environment, FAT at 50 to 75 percent of construction, SAT at 95 to 100 percent. In the UFGS: factory test, PVT phase I and II |
| Beside FAT, SAT and UAT | FAT and SAT as named. PVT I = SAT, PVT II = long run before acceptance |
| Asks for on top | 13 areas with 50 measures, each with a FAT and SAT submittal. Control list with CCI, POA&M |
| Source | FRCS FAT and SAT checklist of 2016 in this repository. UFC 4-010-06 of July 2, 2026. UFGS 25 05 11, 25 08 10. Navy: 25 08 11.00 20 |
| Accepted by | government representative |
| Stage words that the tool knows | `TDE` = FAT, `FACTORY TEST` = FAT, `FAT` = FAT, `PVT I` = SAT, `SAT` = SAT, `PVT II` = UAT |

## US federal and defense authorization (`rmf`)

| | |
|---|---|
| Stages | RMF: prepare, categorize, select, implement, assess, authorize, monitor |
| Beside FAT, SAT and UAT | Assess uses FAT and SAT evidence. Authorize stands before production |
| Asks for on top | Methods examine, interview, test. Assessor, package, POA&M |
| Source | NIST SP 800-37 Rev. 2, 800-53A Rev. 5, DoDI 8510.01. Defense is changing from RMF to CSRMC: ask which one counts |
| Accepted by | assessor and authorizing official |
| Stage words that the tool knows | `IMPLEMENT` = FAT, `ASSESS` = SAT, `AUTHORIZE` = UAT |

## Security of automation (`iec-62443`)

| | |
|---|---|
| Stages | Verification and validation, from zone to component |
| Beside FAT, SAT and UAT | SL-C at FAT, SL-A at SAT |
| Asks for on top | Target level for each zone and foundational requirement |
| Source | ISA/IEC 62443-3-3, 4-2, 2-4, 3-2 |
| Accepted by | Whoever you name in `accept_role` |
| Stage words that the tool knows | `SL-C` = FAT, `SL-A` = SAT |

## Functional safety, process (`functional-safety`)

| | |
|---|---|
| Stages | FAT, installation and commissioning, safety validation |
| Beside FAT, SAT and UAT | FAT, then SAT with the complete chain. Validation before hazards are present |
| Asks for on top | Independent assessment, proof test values |
| Source | IEC 61511-1, clauses 13 to 15. IEC 61508. ISA-TR84.00.09-2024 |
| Accepted by | functional safety person |
| Stage words that the tool knows | `FAT` = FAT, `INSTALLATION` = SAT, `COMMISSIONING` = SAT, `VALIDATION` = SAT |

## Machinery (`machinery`)

| | |
|---|---|
| Stages | Verification and validation of safety functions |
| Beside FAT, SAT and UAT | At the maker, then again installed |
| Asks for on top | Fault list, measured stop times, papers of the maker |
| Source | ISO 12100, ISO 13849-1 and -2, IEC 62061. Regulation (EU) 2023/1230 from January 20, 2027 |
| Accepted by | maker of the machine |
| Stage words that the tool knows | `MAKER` = FAT, `INSTALLED` = SAT |

## Building commissioning (`building-commissioning`)

| | |
|---|---|
| Stages | Checklists, start-up, functional performance test, seasonal test |
| Beside FAT, SAT and UAT | Functional performance test = SAT. Owner and operators = UAT |
| Asks for on top | Owner requirements first, commissioning authority, tests in other seasons |
| Source | ASHRAE Standard 202-2024, Guideline 0-2019 |
| Accepted by | commissioning authority |
| Stage words that the tool knows | `PRE-FUNCTIONAL` = SAT, `START-UP` = SAT, `FPT` = SAT, `SEASONAL` = UAT, `IST` = SIT |

## Fire and life safety (`fire-life-safety`)

| | |
|---|---|
| Stages | Each system alone, then integrated test |
| Beside FAT, SAT and UAT | After SAT of each system. End to end |
| Asks for on top | Test plan approved by the authority, retest after changes |
| Source | NFPA 4-2027, or the edition that the local code names. NFPA 3 |
| Accepted by | fire authority |
| Stage words that the tool knows | `SYSTEM` = SAT, `INTEGRATED` = SIT |

## Data centers (`data-center`)

| | |
|---|---|
| Stages | L1 factory, L2 delivery, L3 start-up, L4 functional, L5 integrated |
| Beside FAT, SAT and UAT | L1 = FAT. L2 to L4 = SAT. L5 = SIT as a stage of its own |
| Asks for on top | Heat load, loss of power and cooling together |
| Source | Common practice, numbered differently by some owners: ask for the list |
| Accepted by | owner |
| Stage words that the tool knows | `L1` = FAT, `L2` = SAT, `L3` = SAT, `L4` = SAT, `L5` = SIT |

## Power system automation (`power-automation`)

| | |
|---|---|
| Stages | Type test, FAT, SAT, trial run |
| Beside FAT, SAT and UAT | As named |
| Asks for on top | Protection settings, interlocking, change test before production |
| Source | IEC 61850-4 and -10. NERC CIP-010 where it counts |
| Accepted by | Whoever you name in `accept_role` |
| Stage words that the tool knows | `TYPE TEST` = FAT, `FAT` = FAT, `SAT` = SAT, `TRIAL RUN` = UAT |

## Software and IT (`software`)

| | |
|---|---|
| Stages | System test, integration test, UAT, release |
| Beside FAT, SAT and UAT | UAT = UAT. Release gate = handover |
| Asks for on top | Test design, regression, way back |
| Source | ISO/IEC/IEEE 29119, IEEE 1012 |
| Accepted by | product owner |
| Stage words that the tool knows | `SYSTEM TEST` = FAT, `INTEGRATION TEST` = SAT, `UAT` = UAT, `RELEASE` = UAT |

## Quality system (`quality-system`)

| | |
|---|---|
| Stages | Inspection and test plan, release |
| Beside FAT, SAT and UAT | Hold and witness points in all stages |
| Asks for on top | Who released it, and on which evidence |
| Source | ISO 9001, clause 8.6. Contract, purchase order |
| Accepted by | Whoever you name in `accept_role` |
| Stage words that the tool knows | `RECEIVING` = SAT, `IN-PROCESS` = FAT, `FINAL` = UAT |

## Your own rules: security, quality, safety (`own`)

| | |
|---|---|
| Stages | Whatever you call them |
| Beside FAT, SAT and UAT | You say what stands where |
| Asks for on top | Your forms, classes, signatures |
| Source | Company standard, insurer, customer, site rules |
| Accepted by | Whoever you name in `accept_role` |

## Your own words

In `requirements`, write the stage as `Cold test=FAT`. The tool then knows `Cold test` for the whole project.

## Things that people mix up

- **FAT and IQ, OQ.** Results of FAT and SAT can support IQ and OQ. A person shows that transport and installation changed nothing, with `reuse`.
- **PQ and UAT.** PQ uses the real process and product. UAT asks whether people can work with it. Do both, and use one run for both when it fits.
- **RMF and acceptance.** Results feed the assessment. The authorizing official decides about operation. The US Department of Defense announced a new construct, CSRMC, in September 2025 to replace RMF. Ask which one counts for this system.
- **UFC 4-010-06.** The FRCS checklist is based on the edition of 2016. The UFC was published again on July 2, 2026.
- **Levels in data centers.** L1 to L5 are common practice. Some owners number them in another way.
