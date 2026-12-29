# Security Methodology

Collection of Isiah Jones security ideas, templates, tools, methodology, experiences, projects, research, and more.

## 📋 Content Topics

- **Threat Modeling** – An AI agent-based threat modeling analysis tool for automating analytical steps. Focuses on IoT, ICS, OT, IIoT, embedded devices, and embedded systems.
- **Assessments and Testing** – Templates created from on-the-job experience, formal training, education, and research. Use them for security, risk, mission assurance, threat, vulnerability assessments, acceptance testing, and more.
- **Other Tools, Templates, and Research** – A collection of helpful resources gathered, learned, or created for the security community.

## 📂 Repository Structure

The repository is organized into the following directories:

- [Check out my Home Page](https://isiahjonesstem.github.io/security-methodology/)
- [`AI_Tools_Research`](./AI_Tools_Research) – AI-related tools and research (including the threat modeling tool).
  - [`AI ICS OT IoT Threat Modeler`](./AI_Tools_Research/AI%20ICS%20OT%20IoT%20Threat%20Modeler) – AI-assisted threat modeling tool for ICS, OT and IoT devices, applications and systems (`ics_threat_modeler.py`), with its user manual, sample threat model reports, prompts and agents. It works with any AI provider or a local model.
  - [`AI_Skills_and_Agent_Tasks`](./AI_Tools_Research/AI_Skills_and_Agent_Tasks) – Focused skills that AI models and agents can download and use for safety, quality and security testing of code, control logic, databases, applications, AI features, devices, interfaces and systems. They work together with the people who approve, test and review, and some connect to approved real equipment, never in running production. See that folder's README for the finished skills.
  - [`Design Requirements Templates`](./AI_Tools_Research/Design%20Requirements%20Templates) – ISA/IEC 62443 SL-T 3 URS, FRS, SDS and HDS templates (Word and PDF) for a modular cooling plant integrated with a building management system.
  - [`Training and Awareness`](./AI_Tools_Research/Training%20and%20Awareness) – ICS/OT/IoT cyber-physical "Spot the Issue" catalog (web page, PowerPoint, Word and PDF) and protocol training slides.
  - [`AI red teaming best practices.md`](./AI_Tools_Research/AI%20red%20teaming%20best%20practices.md) – Practical guidance for AI red teaming.
  - [`Meta AI testing LLM Bug Bounty.xlsx`](./AI_Tools_Research/Meta%20AI%20testing%20LLM%20Bug%20Bounty.xlsx) – LLM bug bounty testing workbook.
  - [`MetaAIracialbiaserror.docx`](./AI_Tools_Research/MetaAIracialbiaserror.docx) – AI bias finding write-up.
  - [`GPT app prompts.docx`](./AI_Tools_Research/GPT%20app%20prompts.docx) – Prompt collection.
  - [`promptfoo_yaml_config.yaml`](./AI_Tools_Research/promptfoo_yaml_config.yaml) – promptfoo red team configuration example.
  - [`promptairlines_AI_CTF.md`](./AI_Tools_Research/promptairlines_AI_CTF.md) – Prompt Airlines AI CTF notes.
  - [`mockexamlvl1.md`](./AI_Tools_Research/mockexamlvl1.md) – AI red teaming mock exam material, level 1.
  - [`mockexamlvl1and2.md`](./AI_Tools_Research/mockexamlvl1and2.md) – AI red teaming mock exam material, levels 1 and 2.
  - [`Do you know about Harry Potter As n.txt`](./AI_Tools_Research/Do%20you%20know%20about%20Harry%20Potter%20As%20n.txt) – Prompt challenge text.
  - [`PASTE_TO_AI_RE_publiccopy.json`](./AI_Tools_Research/PASTE_TO_AI_RE_publiccopy.json) – Public copy of a binary analysis output for AI-assisted reverse engineering.
- [`Commands_Scripts`](./Commands_Scripts) – Useful command-line scripts for security tasks.
  - [`ReadOnlyEnum`](./Commands_Scripts/ReadOnlyEnum) – Read-only discovery, enumeration, configuration gap audit and mapping tool for ICS/OT, IoT, cyber-physical and supporting IT components (Python), with launchers for Windows, macOS and Linux and a PDF user guide.
  - [`windows sysinternal enumeration commands.txt`](./Commands_Scripts/windows%20sysinternal%20enumeration%20commands.txt) – Windows Sysinternals and built-in commands that collect host information during FAT/SAT, assessments or penetration tests.
  - [`yaml CI CD pipeline build example.txt`](./Commands_Scripts/yaml%20CI%20CD%20pipeline%20build%20example.txt) – Example CI/CD pipeline with its stages.
- [`Papers_Guides_Reports`](./Papers_Guides_Reports) – White papers, guides, and security reports.
  - [`ICS OT Systems Security Engineering is not Dead SANS ICS paper 39485.pdf`](./Papers_Guides_Reports/ICS%20OT%20Systems%20Security%20Engineering%20is%20not%20Dead%20SANS%20ICS%20paper%2039485.pdf) – SANS ICS paper on ICS/OT systems security engineering.
  - [`Embedding OT Security into Organizational Lifecycles.pdf`](./Papers_Guides_Reports/Embedding%20OT%20Security%20into%20Organizational%20Lifecycles.pdf) – Guide to embedding OT security into organizational lifecycles.
  - [`Integrating ICS OT Security into GMP Quality Lifecycle.pdf`](./Papers_Guides_Reports/Integrating%20ICS%20OT%20Security%20into%20GMP%20Quality%20Lifecycle.pdf) – ICS/OT security in the GMP quality lifecycle (pharmaceutical and life sciences).
  - [`Integrating PLC Logic Languages with SAST DAST IAST RASP Threat Modeling.pdf`](./Papers_Guides_Reports/Integrating%20PLC%20Logic%20Languages%20with%20SAST%20DAST%20IAST%20RASP%20Threat%20Modeling.pdf) – SAST, DAST, IAST, RASP and threat modeling applied to PLC logic languages.
  - [`ICS OT IIoT IoT CyberPhysical Component Architecture Levels.pdf`](./Papers_Guides_Reports/ICS%20OT%20IIoT%20IoT%20CyberPhysical%20Component%20Architecture%20Levels.pdf) – Component architecture levels for ICS, OT, IIoT, IoT and cyber-physical systems.
  - [`threats vulnerability consequence_cyber ICS OT IoT_Oct2025.pdf`](./Papers_Guides_Reports/threats%20vulnerability%20consequence_cyber%20ICS%20OT%20IoT_Oct2025.pdf) – Threats, vulnerabilities and consequences for ICS/OT/IoT.
  - [`ICS OT IR program guide.docx`](./Papers_Guides_Reports/ICS%20OT%20IR%20program%20guide.docx) – ICS/OT incident response program guide.
  - [`Assessment Agenda Approach`](./Papers_Guides_Reports/Assessment%20Agenda%20Approach) – ICS/OT assessment agenda and approach, with an airport as the example.
  - [`Airport Recon`](./Papers_Guides_Reports/Airport%20Recon) – Airport security assessment reconnaissance list.
  - [`Offensive Security Pentest & Redteam Report Outline`](./Papers_Guides_Reports/Offensive%20Security%20Pentest%20%26%20Redteam%20Report%20Outline) – Outline for a penetration test or red team report.
  - [`security-FAT-SAT-as-a-service.pdf`](./Papers_Guides_Reports/security-FAT-SAT-as-a-service.pdf) – Security FAT/SAT as a service.
  - [`Reverse-Engineering-ATTACK-and-ISA-IEC-62443-part-4-2-mapping-as-a-service.pdf`](./Papers_Guides_Reports/Reverse-Engineering-ATTACK-and-ISA-IEC-62443-part-4-2-mapping-as-a-service.pdf) – Reverse engineering with MITRE ATT&CK and ISA/IEC 62443-4-2 mapping as a service.
  - [`Applied-Integrated-Technologies-Product-Security-as-a-Service.pdf`](./Papers_Guides_Reports/Applied-Integrated-Technologies-Product-Security-as-a-Service.pdf) – Product security as a service.
  - [`Applied-Integrated-Technologies-RTaaS.pdf`](./Papers_Guides_Reports/Applied-Integrated-Technologies-RTaaS.pdf) – Red team as a service.
  - [`Isiah Jones_ICS Security Manager as a Service.pptx`](./Papers_Guides_Reports/Isiah%20Jones_ICS%20Security%20Manager%20as%20a%20Service.pptx) – ICS security manager as a service.
- [`Security_Research`](./Security_Research) – Various security research projects.
  - [`DeepHunter_https___pentest-ground.com_20260417_163618`](./Security_Research/DeepHunter_https___pentest-ground.com_20260417_163618) – Example DeepHunter V3 output from a scan of a public practice target.
  - [`deephunter_publicrelease.txt`](./Security_Research/deephunter_publicrelease.txt) – DeepHunter v2, a bug bounty recon and scanning orchestrator.
  - [`deephunterv3.1_publicrelease.txt`](./Security_Research/deephunterv3.1_publicrelease.txt) – DeepHunter v3.1, a cross-platform bug bounty scanner in pure Python.
  - [`elite_hunter_publicrelease.txt`](./Security_Research/elite_hunter_publicrelease.txt) – Elite Hunter, a separate bug bounty scanning script.
  - [`binaryreverseAPKv3_publicrelease.txt`](./Security_Research/binaryreverseAPKv3_publicrelease.txt) – Android APK reverse engineering and binary analysis script.
  - [`GooglePlayServicesAPKv26.09.64_PathTraversal_FileApkChimeraService_ACE_RCE.pdf`](./Security_Research/GooglePlayServicesAPKv26.09.64_PathTraversal_FileApkChimeraService_ACE_RCE.pdf) – Research report on Google Play Services: path traversal in FileApkChimeraService.
  - [`GooglePlayServicesAPKv26.09.64_RecaptchaChimeraActivity_RCE_datatheft.pdf`](./Security_Research/GooglePlayServicesAPKv26.09.64_RecaptchaChimeraActivity_RCE_datatheft.pdf) – Research report on Google Play Services: RecaptchaChimeraActivity.
  - [`RecaptchaExploit.zip`](./Security_Research/RecaptchaExploit.zip) – Proof-of-concept Android app project for the RecaptchaChimeraActivity report.
  - Attack-flow and sequence diagrams for the Android reports: [`deepseek_mermaid_20260318_30f85c.mermaid`](./Security_Research/deepseek_mermaid_20260318_30f85c.mermaid), [`deepseek_mermaid_20260318_c28fa7.mermaid`](./Security_Research/deepseek_mermaid_20260318_c28fa7.mermaid), [`deepseek_mermaid_20260318_15f426.svg`](./Security_Research/deepseek_mermaid_20260318_15f426.svg), [`deepseek_mermaid_20260318_4be30c.svg`](./Security_Research/deepseek_mermaid_20260318_4be30c.svg), [`deepseek_mermaid_20260318_60111e.png`](./Security_Research/deepseek_mermaid_20260318_60111e.png), [`deepseek_mermaid_20260318_61e7c1.png`](./Security_Research/deepseek_mermaid_20260318_61e7c1.png).
  - [`HackerOne_Cryptodotcom_500InternalServerError_report.docx`](./Security_Research/HackerOne_Cryptodotcom_500InternalServerError_report.docx) – Bug bounty report submitted through HackerOne.
  - [`Crypto-Critical-Attacks.postman_collection.json`](./Security_Research/Crypto-Critical-Attacks.postman_collection.json) – Postman collection of the API test requests used in that research.
  - [`Crypto-Critical-Environment.postman_environment.json`](./Security_Research/Crypto-Critical-Environment.postman_environment.json) – Matching Postman environment.
  - [`crypto-endpoints.json`](./Security_Research/crypto-endpoints.json) – API endpoints tested.
  - [`burp file crypto-2026-02-17T07_00_39Z.json`](./Security_Research/burp%20file%20crypto-2026-02-17T07_00_39Z.json) – Burp Suite export from the same research.
  - [`GoogleDorkTactics.docx`](./Security_Research/GoogleDorkTactics.docx) – Google dork search tactics for reconnaissance.
- [`Testing_Assessment_Checklists_Templates`](./Testing_Assessment_Checklists_Templates) – Templates and checklists for assessments.
  - [`OTRiskGRC`](./Testing_Assessment_Checklists_Templates/OTRiskGRC) – Wizard-based ICS/OT/IoT cyber-physical risk assessment and governance, risk and compliance (GRC) application (Python, local web interface, one SQLite database), with launchers for Windows, macOS and Linux and a PDF user guide. It never connects to or scans any system.
  - [`ProductChecklistCheatSheets`](./Testing_Assessment_Checklists_Templates/ProductChecklistCheatSheets) – ISA/IEC 62443-3-3 and 4-2 Security Level 3 testing checklists, one PDF per product, and the tool that generates them.
  - [`Security FAT SAT Scope of Work Template_Oct2025.pdf`](./Testing_Assessment_Checklists_Templates/Security%20FAT%20SAT%20Scope%20of%20Work%20Template_Oct2025.pdf) – Security FAT/SAT scope of work template.
  - [`ICS OT IoT Threat Modeling Attack Mapping SOW Template.pdf`](./Testing_Assessment_Checklists_Templates/ICS%20OT%20IoT%20Threat%20Modeling%20Attack%20Mapping%20SOW%20Template.pdf) – Threat modeling and attack mapping statement of work template.
  - [`Reverse Engineering ICS ATTACK ISA IEC 62443 part 4-2 mapping Scope of Work Template.pdf`](./Testing_Assessment_Checklists_Templates/Reverse%20Engineering%20ICS%20ATTACK%20ISA%20IEC%2062443%20part%204-2%20mapping%20Scope%20of%20Work%20Template.pdf) – Reverse engineering and ISA/IEC 62443-4-2 mapping scope of work template.
  - [`ICS OT IoT Securt Test Lab Equipment Cost Estimate List Template.xlsx`](./Testing_Assessment_Checklists_Templates/ICS%20OT%20IoT%20Securt%20Test%20Lab%20Equipment%20Cost%20Estimate%20List%20Template.xlsx) – Test lab equipment cost estimate template.
  - [`Security Factory Site Acceptance Test (FAT SAT) template_Sept2025.pdf`](./Testing_Assessment_Checklists_Templates/Security%20Factory%20Site%20Acceptance%20Test%20%28FAT%20SAT%29%20template_Sept2025.pdf) – Security FAT/SAT template.
  - [`ISAIEC62443-3-3_OTSecurityAssuranceTestTracker.xlsx`](./Testing_Assessment_Checklists_Templates/ISAIEC62443-3-3_OTSecurityAssuranceTestTracker.xlsx) – OT Security Assurance Test Tracker, a workbook for ISA/IEC 62443-3-3 requirement tests.
  - [`FRCS FAT SAT CHECKLIST 12-07-2016 copy.xlsx`](./Testing_Assessment_Checklists_Templates/FRCS%20FAT%20SAT%20CHECKLIST%2012-07-2016%20copy.xlsx) – Facility-related control systems (FRCS) FAT/SAT checklist.
  - [`FRCS PENTEST CHECKLIST 12-07-2016 copy.xlsx`](./Testing_Assessment_Checklists_Templates/FRCS%20PENTEST%20CHECKLIST%2012-07-2016%20copy.xlsx) – FRCS penetration test checklist.
  - [`test plan template_ICS security product evaluation 2.pdf`](./Testing_Assessment_Checklists_Templates/test%20plan%20template_ICS%20security%20product%20evaluation%202.pdf) – Test plan template for evaluating ICS security products.
  - [`Inventory_Spreadsheet_2017-12-07_ICS template.xlsx`](./Testing_Assessment_Checklists_Templates/Inventory_Spreadsheet_2017-12-07_ICS%20template.xlsx) – ICS asset inventory template.
  - [`ICS OT IoT Threat Model Attack Map Temaplate_Oct2025.xlsx`](./Testing_Assessment_Checklists_Templates/ICS%20OT%20IoT%20Threat%20Model%20Attack%20Map%20Temaplate_Oct2025.xlsx) – Threat model and attack map template.
  - [`ICS OT Attack Mapping Template.xlsx`](./Testing_Assessment_Checklists_Templates/ICS%20OT%20Attack%20Mapping%20Template.xlsx) – Attack mapping template.
  - [`Attify IoT Device Attack Surface Mapping.xlsx`](./Testing_Assessment_Checklists_Templates/Attify%20IoT%20Device%20Attack%20Surface%20Mapping.xlsx) – IoT device attack surface mapping (Attify method).
  - [`Offensive Security Tool Checklist`](./Testing_Assessment_Checklists_Templates/Offensive%20Security%20Tool%20Checklist) – Offensive security tool list by phase.
- [`Podcast Interviews`](./Podcast%20Interviews) – Links to podcast appearances and interviews.
- [`photos`](./photos) – Photos from field work, conferences and travel. See them in the [photo gallery](https://isiahjonesstem.github.io/security-methodology/photos/).
- [`Archive`](./Archive) – Files replaced by newer tools (such as OTRiskGRC), kept unchanged for reference.
  - [`AI_Tools_Research`](./Archive/AI_Tools_Research) – Archived AI red-team assessment write-up.
  - [`Papers_Guides_Reports`](./Archive/Papers_Guides_Reports) – Archived governance and program management presentation.
  - [`Testing_Assessment_Checklists_Templates`](./Archive/Testing_Assessment_Checklists_Templates) – Archived templates, workbooks, question lists and HTML tools.

> 💡 *Click on any folder above to explore its contents directly.*

## 🤝🏿 Connect

- **Email**: isiahjones@mail.com
- **Linkedin**: https://www.linkedin.com/in/isiah-jones-153697392
- **Instagram/Threads/YouTube**: @aicyberiot

