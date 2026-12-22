# Testing, Assessment, Checklists and Templates

Templates, checklists, workbooks and tools for ICS/OT/IoT cyber-physical security assessments, acceptance testing (FAT/SAT), threat modeling, risk assessment, governance and system security plans. Most are open source; the ICSOTpentest tool in its subfolder is a commercial product.

Risk assessments, governance, the security program, maturity, KPIs, questionnaires, POA&M, system security plans and their reports are done in [`OTRiskGRC`](./OTRiskGRC), which replaces the templates that used to be here for that work. Those templates are kept, unchanged, in the [Archive](../Archive/Testing_Assessment_Checklists_Templates) folder.

## Scoping, statements of work and request lists

| File | Description |
|---|---|
| `Security FAT SAT Scope of Work Template_Oct2025.pdf` | Security FAT/SAT scope of work template. |
| `ICS OT IoT Threat Modeling Attack Mapping SOW Template.pdf` | Threat modeling and attack mapping statement of work template. |
| `Reverse Engineering ICS ATTACK ISA IEC 62443 part 4-2 mapping Scope of Work Template.pdf` | Reverse engineering with MITRE ATT&CK for ICS and ISA/IEC 62443-4-2 mapping — scope of work template. |
| `ICS OT IoT Securt Test Lab Equipment Cost Estimate List Template.xlsx` | Test lab equipment cost estimate template. |

## Acceptance testing (FAT / SAT) and test plans

| File | Description |
|---|---|
| `Security Factory Site Acceptance Test (FAT SAT) template_Sept2025.pdf` | Security FAT/SAT template. |
| `ISAIEC62443-3-3_OTSecurityAssuranceTestTracker.xlsx` | OT Security Assurance Test Tracker — ISA/IEC 62443-3-3 requirement test tracking workbook (open source). |
| `FRCS FAT SAT CHECKLIST 12-07-2016 copy.xlsx` | Facility-related control systems (FRCS) FAT/SAT checklist. |
| `FRCS PENTEST CHECKLIST 12-07-2016 copy.xlsx` | FRCS penetration test checklist. |
| `test plan template_ICS security product evaluation 2.pdf` | Test plan template for evaluating ICS security products. |

## Inventory

| File | Description |
|---|---|
| `Inventory_Spreadsheet_2017-12-07_ICS template.xlsx` | ICS asset inventory template. |

## Threat modeling, attack mapping and hazards

| File | Description |
|---|---|
| `ICS OT IoT Threat Model Attack Map Temaplate_Oct2025.xlsx` | Threat model and attack map template. |
| `ICS OT Attack Mapping Template.xlsx` | Attack mapping template. |
| `Attify IoT Device Attack Surface Mapping.xlsx` | IoT device attack surface mapping (Attify method). |
| `Offensive Security Tool Checklist` | Offensive security tool list by phase (OSINT and recon, and more). |

## Folders

- [`OTRiskGRC`](./OTRiskGRC) — OTRiskGRC, a wizard-based ICS/OT/IoT cyber-physical risk assessment and governance, risk and compliance (GRC) application (Python, local web interface, one SQLite database): hierarchy and mission functions, the PHA and CyberPHA risk assessment wizard, ISA/IEC 62443-2-1, 3-2 and 3-3, ISA-TR84.00.09-2024, CMMI, NIST CSF 2.0, KPIs, questionnaires, POA&M, regulatory overlays, system security plans and reports. It never connects to or scans any system. Includes launchers for Windows, macOS and Linux, the PDF user guide and a README. Open source (GPL-3.0).
- [`ProductChecklistCheatSheets`](./ProductChecklistCheatSheets) — per-product ISA/IEC 62443-3-3 / 4-2 SL-3 testing checklists (PDF) and the checklist generator tool.
- [`ICS OT IoT Pentest Tool`](./ICS%20OT%20IoT%20Pentest%20Tool) — ICSOTpentest product sheet, user guide and example outputs.
