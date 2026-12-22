# OTRiskGRC

OTRiskGRC is a wizard-based governance, risk and compliance (GRC) risk assessment application for ICS/OT/IoT cyber-physical systems. It works top down: governance, the security program and mission and business functions at the organization level first, then regions, sites, system types, each system under consideration (SuC) and its zones and conduits. Everything rolls up the hierarchy to a real-time dashboard, a POA&M tracker, system security plans and reports.

**OTRiskGRC is an assessment tool only. It never connects to, scans or reads from any system or network.** Everything in it comes from what assessors record. Its only network use is its own web page on 127.0.0.1 (this computer), which is its interface.

Everything for the tool is in this folder. Keep `OTRiskGRC.py`, the launchers and the OTRiskGRC database together in one folder on your computer, the OTRiskGRC application folder.

## Files

| File | Description |
|---|---|
| `OTRiskGRC.py` | OTRiskGRC v1.0.0: one native Python file, standard library only. Opens as a local web interface and keeps every project in one SQLite database, `OTRiskGRC.db`, created next to it on first start. Copyright (c) 2026 Isiah Jones. Licensed under the GNU General Public License v3.0 (GPL-3.0). |
| `OTRiskGRC_User_Guide.pdf` | OTRiskGRC v1.0.0 user guide (PDF): quick start, installation, projects, autosave and database protection, every page and wizard step with screenshots, scoring, zones and security levels, the TR84 lifecycle, POA&M, governance and the security program, regulatory overlays, reports, system security plans, exports and keys, help and walkthroughs, troubleshooting, and appendices (frameworks and catalogs, the overlay catalog with official sources, library sources, the repository files OTRiskGRC replaces, and the license). |
| `OTRiskGRC_Windows.bat` | Double-click launcher for Windows: checks for Python 3.8 or later and opens the web interface. Keep it in the same folder as `OTRiskGRC.py`. |
| `OTRiskGRC_macOS.command` | Double-click launcher for macOS: checks for Python 3.8 or later and opens the web interface. Keep it in the same folder as `OTRiskGRC.py`. |
| `OTRiskGRC_Linux.sh` | Launcher for Linux: checks for Python 3.8 or later and opens the web interface. Keep it in the same folder as `OTRiskGRC.py`. |

## Requirements

- Python 3.8 or later on Windows, macOS or Linux (3.11 or later only if you choose to protect the database with a password). **Install the latest Python** from [python.org](https://www.python.org/downloads/) (Windows and macOS) or your package manager (Linux). Standard library only: there is nothing else to install.
- The launchers never install Python or anything else, and need no administrator or root rights.
- A current web browser.

## Quick start

1. Download `OTRiskGRC.py` and the launcher for your computer into the same folder (or download the repository ZIP and use this folder).
2. Double-click the launcher. It checks for Python 3.8 or later (and says how to install it if it is missing), then opens OTRiskGRC in your browser. Keep its window open while you work; closing it stops OTRiskGRC.
3. Create a project, build the hierarchy on the Hierarchy page, then follow the Help page: every topic has a **Show me** walkthrough that opens the page and highlights each part.

| Computer | Launcher | If it does not start on double-click |
|---|---|---|
| Windows | `OTRiskGRC_Windows.bat` | If Windows SmartScreen asks, choose More info, then Run anyway. |
| macOS | `OTRiskGRC_macOS.command` | The first time, right-click it and choose Open. If macOS says you do not have permission, run `chmod +x OTRiskGRC_macOS.command` once. |
| Linux | `OTRiskGRC_Linux.sh` | Run `chmod +x OTRiskGRC_Linux.sh` once, then run it (or choose Run as a Program). |

From a terminal:

```
python3 OTRiskGRC.py                  # opens the web interface (Windows: py -3 OTRiskGRC.py)
python3 OTRiskGRC.py --no-browser     # print the link instead of opening the browser
python3 OTRiskGRC.py --port 8790      # first local port to try (default 8780)
python3 OTRiskGRC.py --folder <path>  # folder holding the OTRiskGRC database (default: the application folder)
python3 OTRiskGRC.py --version
```

## What it does

| Area | In OTRiskGRC |
|---|---|
| Hierarchy | Organization → region → site → system type → system under consideration (SuC) → zones and conduits, with mission, business, process and essential functions, dependency resources and dependencies. Everything rolls up. |
| Risk assessment wizard | Ten steps per SuC on the PHA and CyberPHA method, ISA/IEC 62443-3-2 and ISA-TR84.00.09-2024: risk criteria, functions, major hazards, consequences, impacts and high-consequence events (HCE), cyber causes, safeguards, unmitigated risk, security measures and residual risk, risk resolution and approval, and bowties. Scores 1 to 5; risk = worst severity × likelihood. Every calculated score can be changed by hand. |
| Threat impacts | The 12 MITRE ATT&CK for ICS v20.1 Impact techniques. |
| Zones and security levels | 62443-3-2 zones and conduits with SL-T per foundational requirement and SPR-T; 62443-3-3 SRs assessed per zone for SL-A; the SPR from SL-A and maturity (ISA-TR84.00.09-2024); the ZCR 1 to 7 workflow. |
| TR84 lifecycle | The 18 ISA-TR84.00.09-2024 lifecycle stages per SuC, including CSSA 1 to 5. |
| Security program | ISA/IEC 62443-2-1:2024 (87 requirements, ML 1 to 4), CMMI (15 domains), the 10 universal best practices, NIST CSF 2.0 (106 subcategories, current and target profiles) and the 54 Annex L KPIs over time. |
| Governance | Model and charter, committees and councils, roles, risk approval authority, policies and reporting duties. |
| Questionnaires | Built-in questionnaires and data requests (mapped to 62443 and CSF 2.0) plus your own. |
| POA&M | One tracker for every framework, safeguard, mitigation and standalone remediation task, linked to requirements in any framework. |
| Costs (optional) | Values and costs in any of 49 currencies on the hierarchy, hazards, consequences, impacts, mitigations and POA&M tasks. Never converted. |
| Regulatory overlays (optional) | 26 overlays on six continents (426 obligations): answer the core requirement once and every overlay that is turned on shows Met, Partially met or Not met. |
| System security plans | One plan per SuC from requirements in any framework, including every overlay. |
| Reports and diagrams | Nine report types and five diagram packs in HTML, PDF, Word, Excel, Visio and draw.io, with templates per project or shared. |
| Autosave | Always on. Every change on every page and in every window saves itself to the database a moment after the user stops typing or makes a choice, and anything still waiting is saved before moving to another page, closing a window or leaving the browser. New items are created once and then updated; refused changes are explained and block leaving until fixed or discarded. |
| Help | In-app help for every page and wizard, with **Show me** walkthroughs, and the PDF user guide. |

### Report types

| Report type | Default sections |
|---|---|
| Risk assessment report | Executive summary, Scope, assumptions and method, Risk criteria and risk matrix, Mission and business functions and dependencies, Risk overview (heat maps and distributions), Risk by function, region and site, High-consequence events and bowties, Hazards, consequences, causes and safeguards, Risk mind map, Risk treatment and approvals, Zones, conduits and security levels, Risk register, Plan of action and milestones (POA&M), Sources and references |
| Risk assessment scope | Scope, assumptions and method, Organization, regions, sites and systems, Mission and business functions and dependencies, Zones, conduits and security levels, Risk criteria and risk matrix |
| Observations and recommendations | Executive summary, Observations and recommendations, Risk overview (heat maps and distributions), Plan of action and milestones (POA&M) |
| Security roadmap and POA&M | Executive summary, Security roadmap, Plan of action and milestones (POA&M), Costs and value |
| Governance committee and council charter | Governance charter, Governance |
| Security program and maturity | Executive summary, Security program (62443-2-1), CMMI maturity, 10 universal best practices, NIST CSF 2.0 profile, ISA-TR84.00.09-2024 lifecycle, Key performance indicators (Annex L) |
| System security plan | System security plan |
| Regulatory compliance | Executive summary, Regulatory compliance (overlays), Plan of action and milestones (POA&M), Sources and references |
| Custom report | Executive summary, Risk overview (heat maps and distributions), Risk register |

Diagram packs: Risk mind map, dependency diagram, bowtie for each hce, hazard spread for each hazard, risk treatment flow.

### System security plan frameworks

| Framework | Requirements |
|---|---|
| NIST SP 800-53 Rev. 5 moderate baseline (SP 800-82 Rev. 3 OT overlay) | 304 |
| NIST SP 800-171 Rev. 3 (CUI) | 97 |
| ISA/IEC 62443-2-1:2024 security program requirements | 87 |
| ISA/IEC 62443-3-2:2020 zone and conduit requirements (ZCR) | 32 |
| ISA/IEC 62443-3-3 system security requirements (SR) | 51 |
| NIST Cybersecurity Framework (CSF) 2.0 | 106 |
| ISA-TR84.00.09-2024 cybersecurity lifecycle | 18 |
| 10 universal best practices | 10 |
| CMMI security program domains | 15 |
| 26 regulatory overlays | 426 |

### Regulatory overlays

Off by default; turn an overlay on for the organization, a region, a site or a system type. 357 obligations take their status from the core requirements they map to; 69 have no core equivalent and are answered on the overlay. Each overlay records its version, the date its sources were checked and its official public source (see the user guide, Appendix B). Summaries are OTRiskGRC's own words and are not legal advice: confirm every obligation against the official text.

| Region | Overlays |
|---|---|
| North America | NERC CIP (US and Canada); TSA SD (US); API 1164 (US); USCG 33 CFR 101 F (US); AWIA RRA/ERP (US); 10 CFR 73.54 (US); C2M2 (US); CCSPA (Canada) |
| South America | ANEEL 964 / ONS RO-CB (Brazil); Ley 21.663 (Chile); CNO 1960 (Colombia) |
| Europe | NIS2 (EU); CER (EU); EU NCCS (EU); UK CAF (UK); ANSSI ICS classes (France) |
| Global | IMO / IACS E26-E27 (Maritime) |
| Africa | Kenya CII Regs (Kenya); Ghana CII Directive (Ghana); Nigeria CNII Order (Nigeria) |
| Asia | NCA OTCC (Saudi Arabia); SG CCoP 2026 (Singapore); METI factory guidelines (Japan); CEA 2026 (India) |
| Oceania | SOCI CIRMP (Australia); AESCSF (Australia) |

## Data and protection

- **Autosave.** Work saves itself as you go; there is no save step to forget. A protected database is encrypted to disk a moment after each pause and always when OTRiskGRC stops, including when the launcher window is closed.
- **One database.** Every project and all of its data (hierarchy, risk, program records, templates, recipients' public keys and exported files) are in `OTRiskGRC.db` in the application folder. No other data files. Back it up by copying it while OTRiskGRC is stopped.
- **Database protection (optional).** One password or passphrase and one recovery key protect the whole database (AES-256-GCM, key from scrypt). It is then `OTRiskGRC.db.enc`, decrypted in memory only. Needs Python 3.11 or later.
- **Classification labels** on every screen and exported page: Public / Internal / Confidential / Restricted, Traffic Light Protocol (TLP), or your own labels.
- **Protected exports** with a password and/or recipients' post-quantum public keys (ML-KEM-768, NIST FIPS 203, combined with X25519), plus a decrypt tool. OTRiskGRC never keeps a private key.
- **Local only.** The web interface listens only on 127.0.0.1 with a per-start secret token. Nothing is sent anywhere.

## Standards text

OTRiskGRC cites requirement IDs and titles. It does not reproduce the text of copyrighted standards (ISA/IEC 62443, ISA-TR84.00.09 and others): requirement summaries are OTRiskGRC's own words. NIST and other public-domain text is quoted where used. Built-in hazards, consequences and examples cite their published sources.

## What OTRiskGRC replaces

OTRiskGRC replaces 19 templates, spreadsheets, Word documents, HTML tools and one slide deck that used to be in this repository. They are kept, unchanged, in the [Archive](../../Archive) folder, which lists each file and what replaced it.

## License

Copyright (c) 2026 Isiah Jones. Licensed under the GNU General Public License v3.0 (GPL-3.0). ISA/IEC 62443, ISA-TR84.00.09 and other standards are cited by ID and title only; their text belongs to their publishers. MITRE ATT&CK is a registered trademark of The MITRE Corporation.
