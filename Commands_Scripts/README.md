# Commands and Scripts

Command references and scripts for security testing, assessment and acceptance testing.

## Files

| File | Description |
|---|---|
| `ReadOnlyEnumv4.py` | ReadOnlyEnum v4.0.0 — native Python, read-only discovery, enumeration, configuration gap audit and visual mapping tool for ICS/OT, IoT, cyber-physical and supporting IT components. Runs in the terminal and as a local web interface, stores results in SQLite, ingests captures, device files, configurations, logs and SCAP benchmarks, and needs no administrator rights or external dependencies. Replaces ReadOnlyEnum v3. Copyright (c) 2026 Isiah Jones. Licensed under the GNU General Public License v3.0 (GPL-3.0). |
| `windows sysinternal enumeration commands.txt` | Batch script commands that run Windows Sysinternals and built-in tools to collect host information during FAT/SAT, assessments or penetration tests. Run with administrator privileges. |
| `yaml CI CD pipeline build example.txt` | Example CI/CD pipeline YAML showing stages (build, test, release, preprod, integration, prod). |

## ReadOnlyEnum v4

ReadOnlyEnum is a one-stop, read-only tool to discover, enumerate, audit and map ICS/OT, IoT, cyber-physical and supporting IT components, so you can understand your current footprint, find gaps, drift and blind spots, validate assumptions and check that requirements were met. It is meant to be a quieter, safer companion to tools such as nmap, STIG checkers and CHAPS, and to help people new to OT security learn as they go: every finding says why it matters and how to fix it.

### Requirements

- Python 3.8 or later (3.11 or later for the optional encrypted project database). Standard library only.
- No administrator or root rights on Windows, macOS or Linux. Checks that would need elevation are listed as "Not evaluated" instead of being skipped silently.
- Optional: the `cryptography` package, if installed, speeds up encryption. Everything works without it.

### Quick start

```
python ReadOnlyEnumv4.py                 # interactive console (type 'help' or 'howto')
python ReadOnlyEnumv4.py --web           # web interface on http://127.0.0.1:8765 (session link printed)
python ReadOnlyEnumv4.py --menu          # guided numbered menu
python ReadOnlyEnumv4.py --list          # every module and exactly what it sends
python ReadOnlyEnumv4.py --version
python ReadOnlyEnumv4.py --decrypt report.html.roe4   # open a protected export (password, passphrase, PIN or recovery key)

# audit imported network configurations against the DISA STIGs for their platform (no scanning)
python ReadOnlyEnumv4.py --import configs/ --report html,csv --output results

# write reports with your own sections, order, executive summary and notes (JSON), or a profile saved from the web Reports page
python ReadOnlyEnumv4.py --db plant.db --import configs/ --report pdf,docx,xlsx --report-config my_report.json --output results

# non-interactive: import a capture, scan one host safely, save to a project database, write all reports
python ReadOnlyEnumv4.py --db plant.db --import site.pcapng -t 192.168.10.5 \
    --authorize "I AM AUTHORIZED" --report all --output results
```

### What is new in v4

- **Port-agnostic identification.** Every open port is identified by its reply (banner, then each protocol's single read-only identification request), and captures are decoded by payload, so protocols on non-default ports are found and flagged ("Protocol running on a non-default port"). Open ports nothing recognizes are flagged as blind spots.
- **Spec-grounded protocol readers** for 50+ ICS/OT and building protocols (Modbus/TCP and RTU, UMAS, S7comm, EtherNet/IP and CIP Security, DNP3, OPC UA, BACnet/IP and BACnet/SC, PROFINET, IEC 60870-5-104/-101, IEC 61850 MMS, ICCP, HART-IP, WirelessHART, FINS, SLMP, SRTP, Niagara Fox, DLMS/COSEM, KNXnet/IP, NTP, Ignition, IO-Link, Sparkplug B and more). Each module lists exactly what it sends and never sends.
- **Native configuration reads**: where a published read request exists, modules read the device's own configuration and state, not just its identity: S7 protection level, mode switch and operating state; FINS controller status and mode; HART range, damping and write protection; BACnet system status, database revision and services supported; DLMS/COSEM clock, firmware, security setup and authentication mechanism; Beckhoff ADS device info and state; ROC Plus system configuration and clock; Redfish manager network protocols, account policy and session timeout; SNMP firmware, serial numbers, listening ports and installed software; and OPC UA server settings (build, state, auditing, diagnostics, redundancy, namespaces) through an anonymous session where the server offers one. These reads run by default, and configurations, logs and captures you import feed the same analysis, audit, mapping and remediation. All reads; nothing is written or changed.
- **Safety systems**: captures, configuration files and logs from safety controllers are always analyzed: TriStation commands (downloads, halt/run, point writes, OVD overrides), key switch position, run state and project identity; CIP Safety object requests; GuardLogix safety lock, safety signature and run-mode protection from L5X; and bypass, override, force and key-switch events in logs. Assets classified as safety systems get the same read-only identification and configuration reads as other devices by default; turn "safety reads" off (`--no-safety-reads`, `set safety_reads false` or the Scan page) to leave them out of active reads. TriStation is decoded from captures only; it has no published request format to send.
- **Passive analysis of PCAP/PCAPNG** (in the spirit of GRASSMARLIN, Wireshark and NetworkMiner): assets, names (DNS, DHCP, LLDP, CDP, PROFINET), conversations, files seen in transfers, and flags for industrial writes, control commands, program downloads, restarts, cleartext credentials (never stored) and safety-system traffic.
- **Offline imports**: GSDML, GSD, EDS, IODD, ESI, FDI/EDD, IEC 61850 SCL, AutomationML, Rockwell L5X, PLCopen XML, OPC UA NodeSet, BACnet EDE, network configurations (Cisco IOS/IOS-XE, IOS XR, NX-OS, ASA, Arista EOS, Junos, FortiOS, Dell OS10, RUCKUS ICX, HPE Comware, Nokia SR OS, HPE Aruba AOS, F5 BIG-IP), server configurations (PostgreSQL, MySQL, MongoDB, NGINX, Apache), nmap XML, logs, and expected-state inventories.
- **DISA STIG map**: 101 STIGs and SRGs from the DISA October 2026 public library (8,288 rules) for products ReadOnlyEnum can read: network devices, operating systems, ESXi hosts, and web, database and DNS servers. When you import a Cisco IOS/IOS-XE, IOS XR, NX-OS, ASA, Arista EOS, Junos (EX, SRX, router), FortiOS, Dell OS10, RUCKUS ICX, HPE Comware, Nokia SR OS, HPE Aruba AOS or F5 BIG-IP configuration, or a PostgreSQL, MySQL, MongoDB, NGINX or Apache server configuration file, every rule of the matching STIGs is listed for that device: built-in checks give Pass or Fail with the configuration lines, line numbers, blocks and values as evidence, other technical rules are Manual (with the related configuration lines for review), and procedural rules are listed and never flagged. Each rule lists the NIST SP 800-53 Rev. 5 controls it maps to through DISA CCIs. On the computer running the tool, the OS STIG rules are linked to the built-in host checks as evidence. Rule IDs, STIG IDs, severities and titles only.
- **Laws, regulations, standards and guidance**: every clause of 61 sources (2,304 clauses: NIST SP 800-53, SP 800-82, CSF 2.0, NERC CIP, TSA, USCG, EU CRA, NIS2, ETSI EN 303 645, EN 18031, IEC 62443 parts, IACS E26/E27, medical, automotive, rail, aviation and other sector rules) is classed Technical (Pass or Fail from technical data), Partial (Pass or Fail of the technical part only) or Procedural (not evaluated), and gets a Pass, Fail or Not tested result per asset. NIST SP 800-53 and SP 800-82 controls also take the DISA STIG rules mapped to them through DISA Control Correlation Identifiers (CCIs). Clause IDs and official names only; no normative text is reproduced. The classification is ReadOnlyEnum's evidence mapping, not an official interpretation.
- **Configuration benchmarks**: imports SCAP 1.2/1.3 data streams, XCCDF and OVAL (DISA STIG SCAP benchmarks, SCAP Security Guide, or CIS content you are licensed to use) and evaluates the automated configuration rules against real data. Procedural rules are listed as Manual and never flagged. CIS content is not bundled (its license is not compatible with GPL-3.0). Host checks carry related DISA STIG rule IDs where verified.
- **Official requirement references**: findings map to ISA/IEC 62443-3-3 SRs, ISA/IEC 62443-4-2 CRs and EDR/HDR/NDR/SAR requirements (only where 4-2 defines them), and the published Top 20 Secure PLC Coding Practices, each with ID and name. Severity is CRITICAL, HIGH, MEDIUM, LOW or NONE.
- **Asset classification**: every asset carries an asset kind and a 62443-4-2 component type (EDR, HDR, NDR, SAR) with the source of that classification, and you can filter by and override both.
- **Product knowledge base** of 392 ICS/OT and IT products (component types, protocols, ports, configuration file types, advisories) used to correlate identities. Matches are always labeled "confirm on the device".
- **Pass / Fail for every technical requirement**: each technical check runs per asset from scans, configuration reads, imported configuration files, logs and captures. Fail = the check observed the condition; Pass = the check ran there and did not, with what it read; Not tested = no check for it ran there. Every 62443-3-3 SR, 62443-4-2 CR and EDR/HDR/NDR/SAR requirement, PLC Top 20 practice, law, regulation and standard clause, DISA STIG rule and benchmark rule gets a result per asset built from those checks.
- **Technical evidence behind every result**: source (scan, configuration read, configuration file, capture, log, device file, host check), file and SHA-256, configuration lines with line numbers and the block they sit in, observed and expected values, what was searched, which access ports have a per-port setting, capture frames (number, time, addresses, ports) and a link to the full raw result. Secrets are masked.
- **Combined requirements cross-mapping**: each technical check and every requirement it maps to in every source side by side (62443-3-3, 62443-4-2, PLC Top 20, NIST SP 800-53 directly and through DISA CCIs, every other law, regulation and standard, and the DISA STIG and benchmark rules evaluated), with its Pass / Fail per asset; each requirement lists its equivalents in the other sources.
- **Analysis**: blind spots, drift against a baseline run, expected-state checks, and remediation tracking (Open, In progress, Remediated, Verified, Risk accepted, False positive) with owner, due date, notes and a full update history, where a later run verifies a fix only when the issue is no longer observed. Analyst comments can be added to any finding or requirement.
- **Real-time dashboard**: watch configuration reads, scan results, findings, traffic flags and file-import analysis as they happen. Live operations shows each host's progress and the module running, and every queued import; pause, resume or stop the job, skip a host, drop a module for the rest of the run, or drop a queued import. Pass / Fail across all requirement sources and metrics charts (findings by severity, checks by evidence source, requirement results by source, findings by asset, STIG and benchmark rules by asset, remediation status, assets by kind, kill chain steps, traffic flags, open findings across runs). Every number, row and bar drills through; panels can be hidden or shown (saved in the project).
- **Web interface** on 127.0.0.1 with the live dashboard and drill-through, asset, finding, requirement and check pages with their evidence, the cross-map, network map, asset and protocol mind map, SANS ICS Cyber Kill Chain view, attack tree per asset, benchmarks, drift, imports, the report builder with previews, settings and "Show me how" walkthroughs.
- **SQLite project database**: with a database open, scan results, configuration reads, imported files and their configuration text, findings with their evidence, Pass evidence, STIG and benchmark results, requirement results per asset, the cross-map, analyst comments, remediation history, report profiles and dashboard layout are saved as they arrive (every 15 seconds and when a job ends) into the working run. Optionally encrypted at rest and opened in memory only.
- **Reports**: HTML, Markdown, text, JSON, CSV, XLSX, PDF and DOCX. A report builder lets you choose the sections and their order, write your own executive summary and analysis per section, add comments and remediation updates, choose evidence detail, grouping, charts, page layout, requirement sources, CSV/Excel tables and JSON content, save the choices as a profile, and preview exactly what each format will look like before generating. Sections include metrics and charts, findings with technical evidence, technical check results per asset, remediation history, requirement results for every source, DISA STIG results, the cross-mapping, a traceability matrix, safety systems, device configuration, observations and the full technical appendix. Charts are native in Word and Excel. A SHA-256 manifest is written; nothing is truncated.
- **Optional data protection**: password, passphrase or PIN protection of exports with a recovery key; post-quantum recipient keys (ML-KEM-768, NIST FIPS 203, with X25519); export destinations (local, network or cloud-synced folders); classification labels (default scheme, TLP 2.0 or custom). Protected files open with `--decrypt` or the console `decrypt` command. All off by default.
- **Integrations**: outbound webhook (JSON with optional HMAC-SHA256 signature), syslog (RFC 5424 over UDP, TCP or TLS), a local REST API, and CSV/JSON/XLSX exports; nmap and Metasploit plan files (for review, never run by the tool), engagement packages, an operator payload library (import/export only) and optional AI advisory analysis with a model you choose.
- **Data leakage protections**: credentials, keys, tokens, community strings and password hashes are masked before anything is printed, stored, reported or sent; files are written readable only by you on Linux and macOS; the web interface needs a session token and accepts only local Host headers.

### Modules

| Category | Count | Modules |
|---|---|---|
| ICS/OT Protocols | 56 | `ab_eth`, `ads`, `bacnet`, `bacnet_sc`, `br_ansl`, `can_j1939`, `canopen`, `cclink`, `cip_security`, `crimson_v3`, `dlms_cosem`, `dnp3`, `egd`, `ethercat`, `ethernet_ip`, `factorytalk`, `fins`, `foundation_fieldbus`, `fox`, `ge_srtp`, `hart_ip`, `iccp`, `iec101`, `iec104`, `iec61850`, `iec61850_goose`, `iec61850_sv`, `iec62351_tls`, `ignition`, `io_link`, `knx`, `koyo_ecom`, `lonworks`, `melsec`, `modbus_rtu`, `modbus_tcp`, `moxa_nport`, `niagara_fox`, `ntp`, `opc_da`, `opc_ua`, `powerlink`, `proconos`, `profibus`, `profinet`, `redundancy`, `roc`, `s7comm`, `schneider_ion`, `sel_rtac`, `siemens_p2`, `suitelink`, `tristation`, `umas`, `wireless_hart`, `yokogawa` |
| IT/Network Protocols | 15 | `dhcp`, `dns`, `ftp`, `http`, `ipmi`, `ldap`, `nfs`, `rdp`, `redfish`, `smb`, `snmp`, `ssh`, `telnet`, `tftp`, `vnc` |
| Wireless/IoT | 11 | `amqp`, `ble`, `coap`, `lorawan`, `lwm2m`, `mqtt`, `mqtt_sn`, `sparkplug_b`, `wifi`, `zigbee`, `zwave` |
| Cloud/AI/Container | 8 | `api`, `aws`, `azure`, `docker`, `gcp`, `kubernetes`, `mcp`, `oci` |
| Operating Systems | 4 | `linux_config`, `macos_config`, `unix_config`, `windows_config` |
| Real-Time OS (RTOS) | 6 | `freertos_config`, `integrity_config`, `nucleus_config`, `qnx_config`, `vxworks_config`, `windows_iot_config` |
| Device Types | 7 | `config_files`, `device_logs`, `device_profile`, `fingerprint`, `it_config_files`, `linux_logs`, `windows_logs` |
| Attack Surface | 2 | `attack_surface`, `service_id` |
| Interfaces | 1 | `interfaces` |

### User guide

#### What ReadOnlyEnum does
ReadOnlyEnum discovers, identifies and audits ICS/OT, IoT, cyber-physical and supporting IT components using read-only requests, and it ingests captures, configuration files, logs, nmap results, inventories and configuration benchmarks. It maps what it finds and gives every technical requirement a Pass, Fail or Not tested result per asset across every source it carries: ISA/IEC 62443-3-3 and 62443-4-2 (including the EDR, HDR, NDR and SAR requirements), the Top 20 Secure PLC Coding Practices, 61 laws, regulations, standards and guidance documents, the DISA STIGs and any SCAP/XCCDF/OVAL benchmark you import. Every result shows the technical evidence behind it, and the tool tracks drift and remediation over time.

Every protocol reader sends only identification, status and configuration read requests: ReadOnlyEnum never writes, edits or changes a device. Each module lists exactly what it sends ('Sends:' in the module list). Where a published read request exists, modules also read the device's own configuration (for example S7 protection level and operating state, FINS controller status, HART write protection, BACnet services supported, DLMS security setup, Redfish network protocols and account policy, SNMP listening ports and firmware, Beckhoff ADS state, ROC Plus system configuration, and OPC UA server settings through an anonymous session where the server offers one). These reads run by default; imported configuration files, logs and captures feed the same analysis, audit, mapping and remediation.

Safety systems: captures, configuration files and logs from safety controllers are always analyzed (TriStation commands, key switch and project, CIP Safety requests, GuardLogix safety lock and signature, bypass and override events). Assets classified as safety systems get the same read-only identification and configuration reads as other devices; turn 'safety reads' off (--no-safety-reads) to leave them out of active reads. TriStation is decoded from captures only; it has no published request format to send.

Evidence: every finding and every Pass or Fail carries the technical detail behind it so it can be analyzed, accepted or remediated: the source (scan, configuration read, configuration file, capture, log, device file, host check), the file and its SHA-256, the configuration lines with line numbers and the block they sit in, observed and expected values, what was searched, capture frames (number, time, addresses and ports), and a link to the full raw result. Secrets are masked.

No administrator or root rights are needed on Windows, macOS or Linux. Checks that would need elevation are listed as 'Not evaluated' so they are visible gaps rather than silent ones.

#### Before you start (safety)
Get written authorization and agree a window with operations. The tool asks you to type I AM AUTHORIZED before it scans.

Start small: one host and a narrow module set, the safe profile (paced, one request at a time), and longer timeouts for serial gateways. Use the standard profile only on systems you know tolerate it.

For production OT, prefer passive sources first: import a PCAP, device configuration exports and the asset inventory, then scan selectively.

#### Step 1 - Start the tool
Web interface: python ReadOnlyEnumv4.py --web (opens http://127.0.0.1:8765 with a one-time session link). Console: python ReadOnlyEnumv4.py (or --console). Guided menu: --menu.

Optional: --db <file> stores everything in a SQLite project database; --encrypt-db keeps that database encrypted (opened in memory only, Python 3.11 or later).

#### Step 2 - Bring in what you already have
Import page (web) or 'import <file or folder>' (console): PCAP/PCAPNG, GSDML, GSD, EDS, IODD, ESI, FDI/EDD, SCL (.icd/.cid/.scd), AutomationML, L5X, PLCopen XML, OPC UA NodeSet, BACnet EDE, network configurations (Cisco IOS/IOS-XE, IOS XR, NX-OS, ASA, Arista EOS, Junos, FortiOS, Dell OS10, RUCKUS ICX, HPE Comware, Nokia SR OS, HPE Aruba AOS, F5 BIG-IP), server configurations (postgresql.conf, my.cnf, mongod.conf, nginx.conf, httpd.conf), nmap XML, logs, and expected-state inventories (CSV or JSON with ip, name, mac, kind, component_type, zone, expected_ports, firmware). A ZIP of many files works too.

Captures add assets, names (DNS, DHCP, LLDP, CDP, PROFINET), conversations, files seen in transfers, and flags for writes, control commands, program downloads, restarts, cleartext credentials (never stored) and safety-system traffic. Protocols are identified from the payload, so Modbus on 5020 or S7 on 1102 is still decoded and flagged as a non-default port.

#### Step 3 - Scan
Scan page or console 'target', 'use', 'scan'. Discovery checks a curated list of industrial, building, IT and product-documented ports ('set ports all' checks every port). Each open port is then identified by its reply, not its number.

Presets: ICS/OT discovery, IT services, this computer's hardening, everything. Results appear live on the Dashboard.

Live dashboard: Live operations shows each host's progress and module, and every queued file import. Pause all, Resume, or Stop and drop the rest of the job, skip a host, drop a module for the rest of the run, or drop a queued import; the activity feed shows configuration reads, scan results, findings, traffic flags and import progress as they happen (filter it, or tick hold to read it). Customize hides or shows panels and is saved in the project. With a project database open, everything is saved to it as it arrives (every 15 seconds and when a job ends).

#### Step 4 - Review and classify
Dashboard: key numbers, Pass / Fail across all requirement sources, live operations, the activity feed and metrics charts (findings by severity, technical checks by evidence source, requirement results by source, findings by asset, STIG and benchmark rules by asset, remediation status, assets by kind, kill chain steps, traffic flags, and open findings across saved runs). Click any number, row or bar to drill into what is behind it. Assets: filter by kind, 62443-4-2 component type (EDR, HDR, NDR, SAR), zone, label, protocol or source; open an asset to see identity, services, likely products (confirm on the device), every technical check on it with Pass or Fail and its evidence, findings with why-it-matters and fix text, its attack tree and every raw result.

Set or correct an asset's kind, component type, zone and label. Your classification always wins over automatic inference.

Maps: network map, asset and protocol mind map, SANS ICS Cyber Kill Chain view, and an attack tree per asset.

#### Step 5 - Gap analysis
How Pass and Fail work: each technical check runs on an asset from a scan, a configuration read, an imported configuration file, a log or a capture. Fail = the check observed the condition (it becomes a finding, with its evidence). Pass = the check ran on that asset and did not observe it, with what it read (for example the configuration line that is present, or the file and lines it searched). A check passes only when the read that tests it actually ran; analyzers that infer from other data never create a Pass on their own. A requirement is Fail on an asset if any of its checks failed there, Pass if its checks ran there and none failed, and Not tested if none ran.

Requirements page (console 'coverage'): every 62443-3-3 SR, 62443-4-2 CR and EDR/HDR/NDR/SAR requirement and PLC Top 20 practice with Pass, Fail or Not tested and the assets it failed or passed on. Click a requirement to see its result on each asset, the checks behind it with their evidence, the assets not tested, the equivalent requirements in every other source, and your comments (console: requirement <source> <id>).

Laws, regulations, standards and guidance (Requirements page, laws tab; console 'coverage laws'): every clause of 61 sources (NIST, NERC CIP, TSA, USCG, CRA, EN 303 645, EN 18031, NIS2, IEC 62443 parts, IACS, sector rules and others) is classed Technical (Pass or Fail from technical data), Partial (Pass or Fail of the technical part only; the rest needs documents, interviews or observation) or Procedural (not evaluated), with clause IDs and official names only. NIST SP 800-53 and SP 800-82 controls also take the DISA STIG rules mapped to them through DISA Control Correlation Identifiers (CCIs).

Cross-map page (console 'crossmap'): the combined requirements cross-mapping. Each technical check, its Pass / Fail per asset, and every requirement it maps to in every source side by side: 62443-3-3, 62443-4-2, PLC Top 20, NIST SP 800-53 (directly and through DISA CCIs), every other law, regulation and standard, and the DISA STIG and benchmark rules evaluated. Choose which sources show as columns; click an asset to open that check's evidence. Requirements that share a check are equivalent for technical evidence.

Technical checks per asset (console 'checks [host] [fail|pass]'): every check that ran, with its result and evidence; the same list is in each asset's page and in the reports.

DISA STIGs: when you import a Cisco IOS/IOS-XE, IOS XR, NX-OS, ASA, Arista EOS, Junos (EX, SRX, router), FortiOS, Dell OS10, RUCKUS ICX, HPE Comware, Nokia SR OS, HPE Aruba AOS or F5 BIG-IP configuration, or a PostgreSQL, MySQL, MongoDB, NGINX or Apache server configuration file, every rule of the matching DISA STIGs is listed for that device. Built-in checks give Pass or Fail with the configuration lines and line numbers, the block they are in, the values found (for example the syslog servers counted) and, for per-port settings, which access ports have the setting and which do not; server configuration checks show each setting's value and line, or say the setting is not in the file and the server default applies. Other technical rules are Manual, shown with the related configuration lines for review; procedural rules are listed and never flagged. Each rule lists the NIST SP 800-53 controls it maps to through DISA CCIs (Requirements page, DISA STIG tab; console 'coverage stig'). On this computer, the OS STIG rules are linked to the built-in host checks with the values they measured.

Benchmarks: import DISA STIG SCAP benchmarks, SCAP Security Guide content or CIS content you are licensed to use. Automated configuration rules are evaluated (Pass/Fail); procedural rules are listed as Manual and never flagged; rules needing data the tool cannot read are Not evaluated.

Blind spots lists assets seen only passively, unclassified assets, protocols assumed from a port number, unidentified open ports, expected assets not seen and checks not evaluated.

#### Step 6 - Drift, assumptions and remediation
Save each run to the project database. Mark one run as the baseline; later runs are compared automatically (new or missing assets and services, firmware or identity changes, findings opened and closed).

Import an expected-state inventory to validate assumptions: every difference (unexpected ports, wrong firmware, assets not in the inventory) is flagged.

Findings: click a finding for its full technical evidence (lines, values, frames, raw result), the requirements it maps to in every source, remediation updates and comments. Set status In progress, Remediated, Risk accepted or False positive with owner, due date and a note; every update is kept in the remediation history (console: remediate <key> <status> [owner] [due] [note], evidence <key>). A later run moves Remediated to Verified only when the issue is no longer observed; if it is still there, it is reopened. A false positive is left out of Fail results.

#### Step 7 - Report and share
Reports page or 'report <formats>': HTML, Markdown, text, JSON, CSV and XLSX (metrics, punch list, findings and evidence, remediation history, 62443 and PLC Top 20 results, laws and standards results, STIG and benchmark rules, cross-mapping, traceability matrix, check results, assets, device configuration, traffic flags, analyst comments, raw results), PDF and DOCX, with a SHA-256 manifest. Nothing is truncated.

Report builder (Reports page): choose which sections go in and their order; set the title, subtitle, author and organization; write your own executive summary (before, after or instead of the generated one) and your analysis for any section; add remediation updates and comments in place; choose full or one-line evidence, whether Pass evidence is shown, how findings are grouped (severity, asset or evidence source), charts, page size and orientation, which laws and standards to include, which CSV files and Excel sheets to write and what the JSON holds; and limit by minimum severity, asset kinds or assets. Save the choices as a named report profile in the project.

Preview: before you generate, see exactly what each format will look like with your choices: PDF pages, the Word document (read back from the generated file), the Excel workbook with its sheets and charts, HTML, Markdown, CSV, JSON and text.

Report sections: executive summary, metrics and charts, scope and purpose, punch list, findings with technical evidence, technical check results per asset, remediation status and history, requirement results (62443 and PLC Top 20), laws, regulations, standards and guidance, DISA STIG and benchmark results, the combined cross-mapping, a traceability matrix (requirement, asset, result, evidence), safety systems, device configuration, observations (inventory, maps, kill chain, attack trees), traffic flags, blind spots, drift and the detailed technical appendix. Charts are native in Word and Excel and drawn in PDF and HTML.

Console and command line: 'comment finding <key> <text>' or 'comment requirement "<source>|<id>" <text>'; 'report all --profile <name>' or '--config <file.json>'; on the command line --report-profile <name> or --report-config <file.json>.

Optional protection: encrypt exports with a password, generated passphrase or PIN (8+ digits), and/or post-quantum recipient keys (ML-KEM-768 + X25519). A recovery key is shown once for the whole export set. Encrypted exports are built in memory, so no plaintext copy is written.

#### Integrations
Outbound webhook (JSON, optional HMAC-SHA256 signature in X-ROE-Signature), syslog (RFC 5424 over UDP, TCP or TLS), the local REST API (/api/v1/... with the X-ROE-Token header) and file exports (CSV, JSON, XLSX).

#### Data protection and privacy
Credentials, keys, tokens, community strings and password hashes are masked before anything is printed, stored, reported or sent; a finding records that a secret was present. Files are written readable only by you (Linux and macOS).

The web interface listens on 127.0.0.1 only and needs the session token. Classification labels, encryption and export destinations are all optional and off by default.

### Safety

ReadOnlyEnum sends only identification, status and configuration read requests and never writes, sends control commands, logs in with guessed passwords or exploits. Even read-only traffic can affect fragile devices: get written authorization, coordinate with operations, start with one host and the safe profile, prefer passive sources for production OT, and follow your rules of engagement. Findings are decision support from read-only observation; confirm them on the devices before acting.

### License

Copyright (c) 2026 Isiah Jones. Licensed under the GNU General Public License v3.0 (GPL-3.0). The CIP vendor and device-type names are the ODVA assigned numbers as published in the Wireshark CIP dissector (GPL-2.0-or-later). DISA STIG rule IDs, STIG IDs, severities and titles come from the DISA STIG Library public release (U.S. Government work); the CCI to NIST SP 800-53 Rev. 5 references come from the DISA CCI List (U.S. Government work) as distributed in MITRE heimdall2 (Apache-2.0). The TriStation field layout and command numbers follow the public TriStation Wireshark dissector by Nozomi Networks (BSD-3-Clause); ReadOnlyEnum's decoder is its own code.
