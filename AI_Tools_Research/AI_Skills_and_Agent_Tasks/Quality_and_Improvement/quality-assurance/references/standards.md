# Standards this skill supports

This skill produces evidence that supports these requirements. Using it does not make a product, project or organization compliant or certified.

| Standard | Edition | How it is used |
|---|---|---|
| ISA/IEC 62443-4-1 | 2018. In November 2026 there was no second edition. A European amendment was a draft | All 47 requirements are checks, with ID and official name |
| ISA/IEC 62443-2-1 | 2024 | The 11 requirements of ORG are checks. The other parts belong to `controls-and-benchmarks` |
| NIST SP 800-218, SSDF | 1.1, February 2022. In November 2026, version 1.2 was a draft | All 19 practices are checks. PW.3 was moved to PW.4 in version 1.1 |
| NIST SP 800-53 | Rev. 5 | Crosswalk, with ID and official name |
| ISO 9001 | 2026, published September 16, 2026 | Crosswalk to clauses 4 to 10. The names of the subclauses are a gap |
| CMMI | 3.0 | Crosswalk to practice areas |
| ISO/IEC 25010 | 2023 | Its nine characteristics are questions, so that no quality is forgotten |

## Crosswalk by topic

| Topic | NIST SP 800-53 Rev. 5 | ISO 9001:2026 | CMMI 3.0 |
|---|---|---|---|
| Plan and criteria | PL-2 System Security and Privacy Plans; SA-15 Development Process, Standards, and Tools; SA-3 System Development Life Cycle | 6 Planning; 8 Operation | PLAN Planning; RDM Requirements Development and Management; PQA Process Quality Assurance |
| Consequence decides the effort | RA-2 Security Categorization; RA-9 Criticality Analysis; SA-11 Developer Testing and Evaluation | 6 Planning; 8 Operation | RSK Risk and Opportunity Management; PLAN Planning |
| Roles and independence | AC-5 Separation of Duties; PS-7 External Personnel Security; PM-2 Information Security Program Leadership Role; AC-2 Account Management | 5 Leadership; 7 Support | GOV Governance; PQA Process Quality Assurance |
| AI in a role | SA-11 Developer Testing and Evaluation; CA-2 Control Assessments; SA-15 Development Process, Standards, and Tools | 7 Support; 8 Operation | PQA Process Quality Assurance; VV Verification and Validation |
| Evidence and records | AU-9 Protection of Audit Information; AU-10 Non-repudiation; AU-11 Audit Record Retention; SI-12 Information Management and Retention | 7 Support | PQA Process Quality Assurance; CM Configuration Management |
| Gates and hurry | CM-3 Configuration Change Control; CM-4 Impact Analyses; CA-6 Authorization | 8 Operation | PQA Process Quality Assurance; MC Monitor and Control; CM Configuration Management |
| Between phases and trades | CM-8 System Component Inventory; CM-9 Configuration Management Plan; SA-5 System Documentation | 4 Context of the organization; 7 Support; 8 Operation | PI Product Integration; CM Configuration Management; II Implementation Infrastructure |
| Suppliers and integrators | SA-4 Acquisition Process; SA-9 External System Services; SR-3 Supply Chain Controls and Processes; SR-6 Supplier Assessments and Reviews | 8 Operation | SAM Supplier Agreement Management |
| People and tools | AT-3 Role-based Training; SA-15 Development Process, Standards, and Tools | 7 Support | OT Organizational Training; II Implementation Infrastructure |
| Operation and maintenance | MA-2 Controlled Maintenance; CA-7 Continuous Monitoring; IR-6 Incident Reporting | 8 Operation; 9 Performance evaluation | CONT Continuity; MC Monitor and Control |
| Measures and goals | PM-6 Measures of Performance; CA-7 Continuous Monitoring | 9 Performance evaluation | MPM Managing Performance and Measurement |
| Audits and improvement | CA-2 Control Assessments; CA-5 Plan of Action and Milestones; PM-4 Plan of Action and Milestones Process | 9 Performance evaluation; 10 Improvement | PCM Process Management; CAR Causal Analysis and Resolution; PQA Process Quality Assurance |

Each of the 64 own conditions also names the closest requirements of ISA/IEC 62443-4-1, 62443-2-1 and SSDF. Show them with `qa.py checks`. A crosswalk shows which requirements are close. It does not say that they are equal, and it was written for this catalog.

## Beside them

- **IEC 61511-1:2016, clause 5,** and **ISA-TR84.00.09-2024:** the management of functional safety, and security in its life cycle. This skill says when the functional safety person decides. It does not assess functional safety.
- **IEEE 730-2026,** software quality assurance processes, was published on August 21, 2026. It is a gap, because its clauses are not public.

## What it does not satisfy

- A certificate of a management system or a development process. Only an accredited body gives it.
- An appraisal for CMMI.
- An assessment of functional safety.
- Tests that a requirement asks for, such as SVV-3 Vulnerability testing and SVV-4 Penetration testing. This skill asks whether they were done, by whom, and what was left out.

IDs and official names are given so that you can find each requirement in your own copy. The descriptions are in our own words. The standards themselves are the authority.
