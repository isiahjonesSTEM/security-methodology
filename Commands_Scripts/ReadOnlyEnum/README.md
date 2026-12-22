# ReadOnlyEnum v4

ReadOnlyEnum is a one-stop, read-only tool to discover, enumerate, audit and map ICS/OT, IoT, cyber-physical and supporting IT components, so you can understand your current footprint, find gaps, drift and blind spots, validate assumptions and check that requirements were met. It is meant to be a quieter, safer companion to tools such as nmap, STIG checkers and CHAPS, and to help people new to OT security learn as they go: every finding says why it matters and how to fix it.

Everything for the tool is in this folder. Keep `ReadOnlyEnumv4.py` and the launchers together in one folder on your computer.

## Files

| File | Description |
|---|---|
| `ReadOnlyEnumv4.py` | ReadOnlyEnum v4.0.0 — native Python, read-only discovery, enumeration, configuration gap audit and visual mapping tool for ICS/OT, IoT, cyber-physical and supporting IT components. Opens as a local web interface (with OS launchers for Windows, macOS and Linux) and also runs as a terminal console, side by side if you like, saves results in its SQLite project database as they arrive, ingests captures, device files, configurations, logs and SCAP benchmarks, and needs no administrator rights or external dependencies. Replaces ReadOnlyEnum v3. Copyright (c) 2026 Isiah Jones. Licensed under the GNU General Public License v3.0 (GPL-3.0). |
| `ReadOnlyEnum_v4_User_Guide.pdf` | ReadOnlyEnum v4.0.0 user guide (PDF): getting started, safety, installation, every web page with screenshots, step-by-step tasks, read-only accounts, module options, custom reads and external devices, how Pass, Fail and Not tested work, imports, reports, console and command-line references, data and privacy, troubleshooting, and appendices listing every module (with its read basis and request source), finding check, requirement source and DISA STIG. |
| `ReadOnlyEnum_Windows.bat` | Double-click launcher for ReadOnlyEnum v4 on Windows: checks for Python 3.8 or later and opens the web interface. Keep it in the same folder as `ReadOnlyEnumv4.py`. |
| `ReadOnlyEnum_macOS.command` | Double-click launcher for ReadOnlyEnum v4 on macOS: checks for Python 3.8 or later and opens the web interface. Keep it in the same folder as `ReadOnlyEnumv4.py`. |
| `ReadOnlyEnum_Linux.sh` | Launcher for ReadOnlyEnum v4 on Linux: checks for Python 3.8 or later and opens the web interface. Keep it in the same folder as `ReadOnlyEnumv4.py`. |

## Requirements

- Python 3.8 or later (3.11 or later only if you choose to encrypt the project database). Standard library only. The SQLite project database (with real-time autosave) is built in and always used.
- No administrator or root rights on Windows, macOS or Linux. Checks that would need elevation are listed as "Not evaluated" instead of being skipped silently.
- Optional: the `cryptography` package, if installed, speeds up encryption. Everything works without it.

## Quick start

**Easiest:** download `ReadOnlyEnumv4.py` and the launcher for your computer into the same folder, then double-click the launcher. It checks for Python 3.8 or later (and says how to install it if it is missing), then opens the web interface in your browser. Keep its window open while you work; closing it stops the tool. Your work is saved automatically in `ReadOnlyEnum_Results/` next to the launcher.

| Computer | Launcher | If it does not start on double-click |
|---|---|---|
| Windows | `ReadOnlyEnum_Windows.bat` | If Windows SmartScreen asks, choose More info, then Run anyway. |
| macOS | `ReadOnlyEnum_macOS.command` | The first time, right-click it and choose Open. If macOS says you do not have permission, download the repository ZIP (Code, Download ZIP) instead of the single file, or run `chmod +x ReadOnlyEnum_macOS.command` once. |
| Linux | `ReadOnlyEnum_Linux.sh` | Allow it to run as a program (file Properties, Permissions), or run `bash ReadOnlyEnum_Linux.sh`. |

When it opens, the Getting started window walks you through a first result; the full PDF user guide is [`ReadOnlyEnum_v4_User_Guide.pdf`](ReadOnlyEnum_v4_User_Guide.pdf).

From a terminal:

```
python ReadOnlyEnumv4.py                 # web interface on http://127.0.0.1:8765 (the default; session link printed)
python ReadOnlyEnumv4.py --console       # interactive console instead (type 'quickstart', 'help' or 'howto')
python ReadOnlyEnumv4.py --web --console # web interface and console side by side, same session and project database
python ReadOnlyEnumv4.py --menu          # guided numbered menu instead of the web interface
python ReadOnlyEnumv4.py --list          # every module, its read basis, exactly what it sends and the source of its requests
python ReadOnlyEnumv4.py --list-devices  # serial ports, CAN and network interfaces, USB adapters and capture tools this computer reports
python ReadOnlyEnumv4.py --version
python ReadOnlyEnumv4.py --decrypt report.html.roe4   # open a protected export (password, passphrase, PIN or recovery key)

# audit imported network configurations against the DISA STIGs for their platform (no scanning)
python ReadOnlyEnumv4.py --import configs/ --report html,csv --output results

# name the project database (default: ReadOnlyEnum_Results/<project>.db); it is always used and saved automatically
python ReadOnlyEnumv4.py --db plant.db

# write reports with your own sections, order, executive summary and notes (JSON), or a profile saved from the web Reports page
python ReadOnlyEnumv4.py --db plant.db --import configs/ --report pdf,docx,xlsx --report-config my_report.json --output results

# non-interactive: import a capture, scan one host safely, save to the project database plant.db, write all reports
python ReadOnlyEnumv4.py --db plant.db --import site.pcapng -t 192.168.10.5 \
    --authorize "I AM AUTHORIZED" --report all --output results

# credentialed configuration audit with read-only accounts (memory only; "env:NAME" values come from environment variables)
python ReadOnlyEnumv4.py --db plant.db --cred-file creds.json -t 10.10.1.0/28 -m ssh_config,snmp \
    --authorize "I AM AUTHORIZED" --report html

# opt-in reads, your own checked read requests, and a linked serial adapter
python ReadOnlyEnumv4.py --db plant.db -t 10.10.2.20 -m iec104,custom_reads --module-option iec104.interrogation=true \
    --custom-reads reads.json --device-link "device=/dev/ttyUSB0,type=serial,role=modbus_rtu,baud=19200,parity=E" \
    --authorize "I AM AUTHORIZED"
```

## What is new in v4

- **Port-agnostic identification.** Every open port is identified by its reply (banner, then each protocol's single read-only identification request), and captures are decoded by payload, so protocols on non-default ports are found and flagged ("Protocol running on a non-default port"). Open ports nothing recognizes are flagged as blind spots.
- **Spec-grounded protocol readers** for 50+ ICS/OT and building protocols (Modbus/TCP and RTU, UMAS, S7comm, EtherNet/IP and CIP Security, DNP3, OPC UA, BACnet/IP and BACnet/SC, PROFINET, IEC 60870-5-104/-101, IEC 61850 MMS, ICCP, HART-IP, WirelessHART, FINS, SLMP, SRTP, Niagara Fox, DLMS/COSEM, KNXnet/IP, NTP, Ignition, IO-Link, Sparkplug B and more). Each module lists exactly what it sends and never sends.
- **Native configuration reads**: where a published read request exists, modules read the device's own configuration and state, not just its identity: S7 protection level, mode switch and operating state; FINS controller status and mode; HART range, damping and write protection; BACnet system status, database revision and services supported; DLMS/COSEM clock, firmware, security setup and authentication mechanism; Beckhoff ADS device info and state; ROC Plus system configuration and clock; Redfish manager network protocols, account policy and session timeout; SNMP firmware, serial numbers, listening ports and installed software; OPC UA server settings (build, state, auditing, diagnostics, redundancy, namespaces) through an anonymous session where the server offers one or with your OPC UA account; Mitsubishi SLMP special registers (SD0 error code, SD200-SD203 switch and CPU status, or the registers you choose); Allen-Bradley PLC-5 and SLC 500 PCCC Diagnostic Status; the PROFINET I&M0 record (order ID, serial number, revisions); automatic tank gauge In-Tank Inventory; GE SRTP controller type and ID, short status, time and program names; FOUNDATION Fieldbus HSE SM Identify; CANopen gateway (CiA 309-3) identity objects; Allen-Bradley CSP identity; and, on safety systems with safety reads on, Triconex TriStation Get CP status (key switch, program state, project) and the CIP Safety Safety Supervisor object (status, configuration lock, SCID). Vendor protocols with no public request (SuiteLink, FactoryTalk, Yokogawa Vnet/IP, Siemens P2, Schneider ION, B&R ANSL) are read through the interfaces those devices document publicly (endpoint mapper, CIP ListIdentity, OPC UA, BACnet, Modbus device identification, SNMP). These reads run by default, and configurations, logs and captures you import feed the same analysis, audit, mapping and remediation. All reads; nothing is written or changed.
- **Safety systems**: captures, configuration files and logs from safety controllers are always analyzed: TriStation commands (downloads, halt/run, point writes, OVD overrides), key switch position, run state and project identity; CIP Safety object requests; GuardLogix safety lock, safety signature and run-mode protection from L5X; and bypass, override, force and key-switch events in logs. Assets classified as safety systems get the same read-only identification and configuration reads as other devices by default; turn "safety reads" off (`--no-safety-reads`, `set safety_reads false` or the Scan page) to leave them out of active reads. TriStation is decoded from captures only; it has no published request format to send.
- **Passive analysis of PCAP/PCAPNG** (in the spirit of GRASSMARLIN, Wireshark and NetworkMiner): assets, names (DNS, DHCP, LLDP, CDP, PROFINET), conversations, files seen in transfers, and flags for industrial writes, control commands, program downloads, restarts, cleartext credentials (never stored) and safety-system traffic.
- **Offline imports**: GSDML, GSD, EDS, IODD, ESI, FDI/EDD, IEC 61850 SCL, AutomationML, Rockwell L5X, PLCopen XML, OPC UA NodeSet, BACnet EDE, network configurations (Cisco IOS/IOS-XE, IOS XR, NX-OS, ASA, Arista EOS, Junos, FortiOS, Dell OS10, RUCKUS ICX, HPE Comware, Nokia SR OS, HPE Aruba AOS, F5 BIG-IP), server configurations (PostgreSQL, MySQL, MongoDB, NGINX, Apache), nmap XML, logs, and expected-state inventories.
- **DISA STIG map**: 101 STIGs and SRGs from the DISA October 2026 public library (8,288 rules) for products ReadOnlyEnum can read: network devices, operating systems, ESXi hosts, and web, database and DNS servers. When you import a Cisco IOS/IOS-XE, IOS XR, NX-OS, ASA, Arista EOS, Junos (EX, SRX, router), FortiOS, Dell OS10, RUCKUS ICX, HPE Comware, Nokia SR OS, HPE Aruba AOS or F5 BIG-IP configuration, or a PostgreSQL, MySQL, MongoDB, NGINX or Apache server configuration file, every rule of the matching STIGs is listed for that device: built-in checks give Pass or Fail with the configuration lines, line numbers, blocks and values as evidence, other technical rules are Manual (with the related configuration lines for review), and procedural rules are listed and never flagged. Each rule lists the NIST SP 800-53 Rev. 5 controls it maps to through DISA CCIs. On the computer running the tool, the OS STIG rules are linked to the built-in host checks as evidence. Rule IDs, STIG IDs, severities and titles only.
- **Laws, regulations, standards and guidance**: every clause of 60 sources (2,304 clauses: NIST SP 800-53, SP 800-82, CSF 2.0, NERC CIP, TSA, USCG, EU CRA, NIS2, ETSI EN 303 645, EN 18031, IEC 62443 parts, IACS E26/E27, medical, automotive, rail, aviation and other sector rules) is classed Technical (Pass or Fail from technical data), Partial (Pass or Fail of the technical part only) or Procedural (not evaluated), and gets a Pass, Fail or Not tested result per asset. NIST SP 800-53 and SP 800-82 controls also take the DISA STIG rules mapped to them through DISA Control Correlation Identifiers (CCIs). Clause IDs and official names only; no normative text is reproduced. The classification is ReadOnlyEnum's evidence mapping, not an official interpretation.
- **Configuration benchmarks**: imports SCAP 1.2/1.3 data streams, XCCDF and OVAL (DISA STIG SCAP benchmarks, SCAP Security Guide, or CIS content you are licensed to use) and evaluates the automated configuration rules against real data. Procedural rules are listed as Manual and never flagged. CIS content is not bundled (its license is not compatible with GPL-3.0). Host checks carry related DISA STIG rule IDs where verified.
- **Official requirement references**: findings map to ISA/IEC 62443-3-3 SRs, ISA/IEC 62443-4-2 CRs and EDR/HDR/NDR/SAR requirements (only where 4-2 defines them), and the published Top 20 Secure PLC Coding Practices, each with ID and name. Severity is CRITICAL, HIGH, MEDIUM, LOW or NONE.
- **Read basis for every module**: the Scan page, `--list` and the user guide say why each module reads what it reads (native configuration and state reads, native identification, tool-derived identification, community-documented reads, opt-in reads, credentialed reads, handshake only, unpublished protocol presence only, receive-only, or analysis) and cite the published specification, vendor manual or open-source tool its requests come from.
- **Read-only accounts (optional)**: SSH and Telnet configuration audits (read-only command guard; platform detection for Cisco, Juniper, Arista, Fortinet, HPE, Huawei, Dell, RUCKUS, Aruba, Nokia, F5, MikroTik, Hirschmann and Linux; the configuration read is audited like an imported file, including DISA STIG rules), SNMPv3 (USM with MD5, SHA, SHA-256, SHA-512 and AES), OPC UA user login (password encrypted per the server's user token policy), HTTP Basic or Bearer (Redfish, Niagara oBIX, custom reads), MQTT and SEL Access Level 1. Accounts stay in memory for the session only and are masked everywhere. Pure-Python SSH 2.0 client with host key signature verification; no third-party packages.
- **Module options**: ports, timeout, pacing and read level for every module, and module-specific options (for example IEC 104 station interrogation, SLMP registers to read, Modbus RTU register reads, SNMP communities, SSH commands and expected host key), from the Scan page, the console or `--module-option`. Opt-in reads are off by default; community-documented reads (from public research, dissectors and open-source tools) are on by default and can be turned off with `--no-community-reads`.
- **Custom read commands (advanced)**: add your own requests (TCP, UDP, HTTP GET, SSH or Telnet commands, serial, CAN) from your protocol analysis, captures, dissectors or open-source tools, with expect and fail patterns. Each request is checked against the protocol's write and control functions (Modbus, UMAS, S7, DNP3, IEC 104, EtherNet/IP, CIP, PCCC, BACnet, FINS, J1939, CANopen) before it is sent; unrecognized protocols need an explicit "I am responsible" tick.
- **External devices**: the Devices page lists serial ports, CAN interfaces, network interfaces, known USB adapters (USB-to-serial, RTL-SDR, HackRF, Ubertooth, CC2531, PEAK, Kvaser, candleLight) and capture tools the operating system reports. Link one with a role and configure it: serial passive monitor, Modbus RTU, HART modem, SEL ASCII and IEC 101 reads, a serial line scan across the baud rates, parities and addresses you list, and SEL relay settings collection (SHO commands at Access Level 1) as configuration evidence; CAN passive listen with opt-in J1939 requests (configurable PGNs) and CANopen SDO uploads; a scan interface that makes every scan leave from a second network card on an OT VLAN, tap or SPAN host port; receive-only live capture with capture filter and snap length; rtl_433 started by the tool with your frequency and gain; allow-listed receive-only capture tools (dumpcap, tshark, whsniff, zbdump); and watched capture folders for Zigbee, BLE and other sniffers.
- **OS evidence catalog per 62443 requirement (os_audit)**: with an SSH, WinRM or Telnet account, runs the per-requirement command catalog for ISA/IEC 62443-3-3 / 4-2 SL-3 (58 requirements) on the asset's operating system: Windows (287 PowerShell and cmd commands), Linux (266), macOS (161), QNX, VxWorks and Zephyr shells. Every command passes a read-only guard for its platform first (Windows: read cmdlets and the read subcommands of native tools only; Unix: read tools, text filters, no sudo; RTOS: exact catalog commands only). Outputs are evidence under their requirement and are evaluated by built-in rules (findings and Pass evidence) and linked to the OS DISA STIG rules. Platforms, requirements and single commands can be selected or deselected, for live sessions and for imported output files named `<HOST>_<requirement>_<name>.<ext>` (with SHA-256 manifest check). Additive: the existing host modules are unchanged.
- **Certificates and keys on accounts**: SSH private keys (OpenSSH, PEM, PKCS#8; RSA, ECDSA, Ed25519; encrypted keys with their passphrase), WinRM accounts (NTLM with message encryption on 5985 and channel binding on 5986, Basic or client certificate on 5986), TLS client certificates for industrial protocols over TLS (Modbus/TCP Security, CIP Security, DNP3, IEC 104 and MMS over TLS, BACnet/SC: mutual-TLS handshake, device certificate checked against your CA, then the identification read over the secured connection), HTTPS and MQTT over TLS client certificates, TLS pre-shared keys (Python 3.13+) and OpenSSH user certificates. OPC UA: Sign and SignAndEncrypt secure channels with your application instance certificate (Aes256_Sha256_RsaPss, Basic256Sha256, Aes128_Sha256_RsaOaep, Basic256, Basic128Rsa15) and sessions as an X.509 user, a UserName user or Anonymous. CIP Security: with your certificate or pre-shared key, the Identity, CIP Security, EtherNet/IP Security and Certificate Management object attributes over TLS (never the pre-shared keys attribute). BACnet/SC: hub Connect-Request / Disconnect with your certificate. Memory only, masked everywhere.
- **Accounts for any protocol or device**: every account can be bound to ports and modules, and a generic `any` account (user name, password, token, PIN, TLS pre-shared key, client certificate and key, CA) stands in for any module's own account type where it is bound. Its certificate or pre-shared key is presented on every TLS connection to the bound ports (HTTPS APIs, MQTT, AMQP, Fox, LDAPS, industrial TLS ports).
- **Targets without an IP address**: `mac:`, `pn:` (PROFINET station name), `modbus-rtu:`, `dnp3-serial:`, `hart:`, `sel:`, `iec101:`, `canopen:`, `j1939:`, `ble:`, `zwave:` and `zigbee:` targets are scanned through the linked adapters with line settings after `?`; results are keyed like captures (MAC address, bus address) so live reads and imported captures of the same device are one asset.
- **Wireless and field networks**: Bluetooth LE GATT read-all (Linux kernel Bluetooth, Windows Bluetooth GATT API for paired devices, macOS CoreBluetooth, and on any OS a USB BLE adapter speaking HCI over its serial port), Z-Wave controller Serial API Get commands, Zigbee ZNP coordinator ZDO and ZCL Basic reads, LoRaWAN network server inventories (ChirpStack v3 / v4, The Things Stack), more HART read commands (7, 8, 12, 14, 16; deep 1, 2, 3), and built-in receive-only capture on Linux, macOS / BSD and Windows without Wireshark.
- **Radio protocols in depth**: Bluetooth LE GATT read-all with every assigned UUID named and the standard values and descriptors decoded, passive advertising scans (iBeacon, Eddystone, company data, Bluetooth Mesh beacons), Bluetooth BR/EDR name, version, features and SDP records; Zigbee neighbor, routing and binding tables and the Power Configuration, Identify, Time, Diagnostics and OTA Upgrade clusters; Z-Wave node information frames, command class versions, associations, firmware metadata, wake-up, naming, protection and listed configuration parameters; WirelessHART sub-devices through Command 77 (opt-in); Thread (OpenThread CLI and Border Router REST), Matter and Thread DNS-SD discovery; EnOcean (ESP3), Wireless M-Bus (Metis sticks), LoRa receive (LoRa-E5), cellular modules (3GPP AT reads) and NFC / RFID cards (PC/SC); Wi-Fi connection security details. Reads and receive-only listening only.
- **Radio captures**: 802.15.4 (Zigbee, Thread beacons, 6LoWPAN), Bluetooth LE link layer, Bluetooth HCI and btsnoop logs, 802.11 radiotap (WPA / WPA2 / WPA3, PMF, WPS, client probes), LoRaTap and the Semtech UDP packet forwarder, and Z-Wave Zniffer captures are decoded on import.
- **The same features on Linux, macOS and Windows**: raw Ethernet (PROFINET DCP, `mac:` and `pn:` targets, GOOSE, SV and the other Layer 2 reads) through Linux packet sockets, macOS / BSD `/dev/bpf` and Windows Npcap (`wpcap.dll` through ctypes; Windows has no other way for a program to send or receive whole Ethernet frames), CAN through SocketCAN, SLCAN serial adapters on any OS and PEAK PCAN-Basic channels, and a macOS log reader (`macos_logs`) beside the Windows and Linux ones.
- **MITRE ATT&CK for ICS attack paths and MITRE EMB3D**: findings map to MITRE ATT&CK for ICS v20.1 techniques (ID and full name), drawn per asset as an attack path diagram in tactic order (web, HTML, PDF and console); the mind map shows each asset's MITRE EMB3D property IDs by type (Hardware, System Software, Application Software, Networking) with the basis for each.
- **Full inventory (optional)**: an Inventory page and an optional Inventory details panel per asset with every field of the ICS inventory spreadsheet in `Testing_Assessment_Checklists_Templates` (location, control system, hardware, OS, platform, upstream and downstream connectivity, hardening, comments), plus architecture, conduit and connection fields (component type, interfaces, conduit types, all protocols, downstream and connected components). Empty fields show what the scan read (host name, MAC, address, vendor, model, serial, firmware, protocols, interfaces, conduit types, typical L0-L5 level, connected, upstream and downstream components from the traffic), marked as from scan to confirm. Import existing inventory spreadsheets (XLSX or CSV in the template layout; unmatched rows become documented-only assets), export XLSX and CSV in the template's column order, and add the Full asset inventory section, table and JSON part to reports (off by default). Console: `inventory`.
- **Data flow maps with component icons and fingerprints**: the network map and a new Data flow (L0-L5) map show flow direction (sender to receiver, both ways, or documented by the analyst), an icon per component type (PLC, SIS, DCS, RTU, relay / IED, VFD / drive, meter, I/O module, sensor / transmitter, HMI, workstation, server, application, gateway, switch, router, firewall, wireless, IoT, UPS, generator, building controller, cloud), and each component's fingerprint (vendor, model, firmware; the full fingerprint on hover). In the web interface you can pan, zoom, move components, turn detail layers on and off, hide component types from the legend, click a component to open it, and save the layout in the project.
- **Asset classification**: every asset carries an asset kind and a 62443-4-2 component type (EDR, HDR, NDR, SAR) with the source of that classification, and you can filter by and override both.
- **Product knowledge base** of 392 ICS/OT and IT products (component types, protocols, ports, configuration file types, advisories) used to correlate identities. Matches are always labeled "confirm on the device".
- **Pass / Fail for every technical requirement**: each technical check runs per asset from scans, configuration reads, imported configuration files, logs and captures. Fail = the check observed the condition; Pass = the check ran there and did not, with what it read; Not tested = no check for it ran there. Every 62443-3-3 SR, 62443-4-2 CR and EDR/HDR/NDR/SAR requirement, PLC Top 20 practice, law, regulation and standard clause, DISA STIG rule and benchmark rule gets a result per asset built from those checks.
- **Technical evidence behind every result**: source (scan, configuration read, configuration file, capture, log, device file, host check), file and SHA-256, configuration lines with line numbers and the block they sit in, observed and expected values, what was searched, which access ports have a per-port setting, capture frames (number, time, addresses, ports) and a link to the full raw result. Secrets are masked.
- **Combined requirements cross-mapping**: each technical check and every requirement it maps to in every source side by side (62443-3-3, 62443-4-2, PLC Top 20, NIST SP 800-53 directly and through DISA CCIs, every other law, regulation and standard, and the DISA STIG and benchmark rules evaluated), with its Pass / Fail per asset; each requirement lists its equivalents in the other sources.
- **Analysis**: blind spots, drift against a baseline run, expected-state checks, and remediation tracking (Open, In progress, Remediated, Verified, Risk accepted, False positive) with owner, due date, notes and a full update history, where a later run verifies a fix only when the issue is no longer observed. Analyst comments can be added to any finding or requirement.
- **Real-time dashboard**: watch configuration reads, scan results, findings, traffic flags and file-import analysis as they happen. Live operations shows each host's progress and the module running, and every queued import; pause, resume or stop the job, skip a host, drop a module for the rest of the run, or drop a queued import. Pass / Fail across all requirement sources and metrics charts (findings by severity, checks by evidence source, requirement results by source, findings by asset, STIG and benchmark rules by asset, remediation status, assets by kind, kill chain steps, traffic flags, open findings across runs). Every number, row and bar drills through; panels can be hidden or shown (saved in the project).
- **Web interface** on 127.0.0.1 with the live dashboard and drill-through, asset, finding, requirement and check pages with their evidence, the cross-map, network map, asset and protocol mind map, SANS ICS Cyber Kill Chain view, an attack path diagram per asset with MITRE ATT&CK for ICS techniques, an asset, protocol and MITRE EMB3D mind map, benchmarks, drift, imports, read-only accounts, module options, custom reads, a Devices page for external devices, the report builder with previews, settings, a Getting started window on first launch and "Show me how" walkthroughs that open each page and highlight what to use.
- **SQLite project database with real-time autosave** (core, always on): every session saves into a project database (default `ReadOnlyEnum_Results/<project>.db`, or `--db <file>`): scan results, configuration reads, imported files and their configuration text, findings with their evidence, Pass evidence, STIG and benchmark results, requirement results per asset, the cross-map, analyst comments, remediation history, report profiles and dashboard layout are saved as they arrive (every 15 seconds and when a job ends) into the working run. Optionally encrypted at rest and opened in memory only.
- **Reports**: HTML, Markdown, text, JSON, CSV, XLSX, PDF and DOCX. A report builder lets you choose the sections and their order, write your own executive summary and analysis per section, add comments and remediation updates, choose evidence detail, grouping, charts, page layout, requirement sources, CSV/Excel tables and JSON content, save the choices as a profile, and preview exactly what each format will look like before generating. Sections include metrics and charts, findings with technical evidence, technical check results per asset, remediation history, requirement results for every source, DISA STIG results, the cross-mapping, a traceability matrix, safety systems, device configuration, observations and the full technical appendix. Charts are native in Word and Excel. A SHA-256 manifest is written; nothing is truncated.
- **Optional data protection**: password, passphrase or PIN protection of exports with a recovery key; post-quantum recipient keys (ML-KEM-768, NIST FIPS 203, with X25519); export destinations (local, network or cloud-synced folders); classification labels (default scheme, TLP 2.0 or custom). Protected files open with `--decrypt` or the console `decrypt` command. All off by default.
- **Integrations**: outbound webhook (JSON with optional HMAC-SHA256 signature), syslog (RFC 5424 over UDP, TCP or TLS), a local REST API, and CSV/JSON/XLSX exports; nmap and Metasploit plan files (for review, never run by the tool), engagement packages, an operator payload library (import/export only) and optional AI advisory analysis with a model you choose.
- **Data leakage protections**: credentials, keys, tokens, community strings and password hashes are masked before anything is printed, stored, reported or sent; files are written readable only by you on Linux and macOS; the web interface needs a session token and accepts only local Host headers.

## Modules

| Category | Count | Modules |
|---|---|---|
| ICS/OT Protocols | 60 | `ab_eth`, `ads`, `atg`, `bacnet`, `bacnet_sc`, `br_ansl`, `can_j1939`, `canopen`, `cclink`, `cip_safety`, `cip_security`, `crimson_v3`, `dlms_cosem`, `dnp3`, `egd`, `ethercat`, `ethernet_ip`, `factorytalk`, `fins`, `foundation_fieldbus`, `fox`, `ge_srtp`, `hart_ip`, `iccp`, `iec101`, `iec104`, `iec61850`, `iec61850_goose`, `iec61850_sv`, `iec62351_tls`, `ignition`, `io_link`, `knx`, `koyo_ecom`, `lonworks`, `melsec`, `modbus_rtu`, `modbus_tcp`, `moxa_nport`, `niagara_fox`, `niagara_obix`, `ntp`, `opc_da`, `opc_ua`, `powerlink`, `proconos`, `profibus`, `profinet`, `redundancy`, `roc`, `s7comm`, `schneider_ion`, `sel_ascii`, `sel_rtac`, `siemens_p2`, `suitelink`, `tristation`, `umas`, `wireless_hart`, `yokogawa` |
| IT/Network Protocols | 18 | `dhcp`, `dns`, `ftp`, `http`, `ipmi`, `ldap`, `nfs`, `os_audit`, `rdp`, `redfish`, `smb`, `snmp`, `ssh`, `ssh_config`, `telnet`, `telnet_config`, `tftp`, `vnc` |
| Wireless/IoT | 14 | `amqp`, `ble`, `coap`, `lorawan`, `lorawan_ns`, `lwm2m`, `matter_thread`, `mqtt`, `mqtt_sn`, `sparkplug_b`, `thread_br`, `wifi`, `zigbee`, `zwave` |
| Cloud/AI/Container | 8 | `api`, `aws`, `azure`, `docker`, `gcp`, `kubernetes`, `mcp`, `oci` |
| Operating Systems | 4 | `linux_config`, `macos_config`, `unix_config`, `windows_config` |
| Real-Time OS (RTOS) | 6 | `freertos_config`, `integrity_config`, `nucleus_config`, `qnx_config`, `vxworks_config`, `windows_iot_config` |
| Device Types | 9 | `config_files`, `custom_reads`, `device_logs`, `device_profile`, `fingerprint`, `it_config_files`, `linux_logs`, `macos_logs`, `windows_logs` |
| Attack Surface | 2 | `attack_surface`, `service_id` |
| Interfaces | 2 | `device_links`, `interfaces` |

### Read basis

Why each module reads what it reads (`--list` shows each module's basis and the source of its requests):

| Read basis | What it means | Modules (each module counted once per basis it can use) |
|---|---|---|
| Native configuration and state reads | The protocol's own published read services, used to read configuration, state and identity. | 33 |
| Native identification and status reads | The protocol's own published identification or status request; the protocol has no wider read that is safe on a live system, or only identity is needed. | 29 |
| Tool-derived identification reads | Requests taken from the vendor's own configuration tool or a widely used open-source tool (Nmap, Wireshark dissectors, python libraries), sent by default because they only identify. | 6 |
| Community-documented reads | Reads documented by public research, dissectors and open-source tools rather than the vendor. On by default; turn off with --no-community-reads, 'set community_reads off' or the Scan page checkbox. | 2 |
| Opt-in reads | Published read services that can load a busy device or reach field devices behind a gateway. Off until you turn on the module option. | 2 |
| Credentialed reads | Read-only commands and queries that need an account you supply. Without one, the module does nothing. | 12 |
| Handshake only without credentials | Secure or authenticated protocols: the tool reads what the server offers before login (versions, algorithms, certificates) and stops. | 18 |
| Unpublished protocol: presence only | No public specification of a read request exists. The tool connects and closes. Add a custom read if you have a verified request. | 6 |
| Receive-only | Transmitting would act on live I/O or needs special hardware: the tool only decodes traffic from captures, mirror ports or linked receivers. | 19 |
| Analysis, files or this computer | Sends nothing on the network: reads files you supply, this computer's own settings, or analyzes results already collected. | 18 |
| Your custom reads and linked devices | Requests you define or devices you link; each request is checked before it is sent. | 2 |

## User guide

The full user guide with screenshots, task walkthroughs, result definitions and command references is [`ReadOnlyEnum_v4_User_Guide.pdf`](ReadOnlyEnum_v4_User_Guide.pdf). The same guide text below is built into the tool: the Help page and the Getting started window of the web interface, and the console commands `quickstart`, `guide` and `howto`.

### Getting started (quick start)
1. Safety first: Get written authorization and agree a window with operations. ReadOnlyEnum only reads, but even read requests can affect fragile devices: start with passive sources, then one host, the Safe profile and modest threads (2-5). Console: set profile safe  /  set threads 2  /  set timeout 10

2. Start the tool: Double-click the launcher for your computer, kept in the same folder as ReadOnlyEnumv4.py: ReadOnlyEnum_Windows.bat (Windows), ReadOnlyEnum_macOS.command (macOS) or ReadOnlyEnum_Linux.sh (Linux). Or run python ReadOnlyEnumv4.py. The web interface opens in your browser; keep the launcher window open while you work. Your work is saved automatically in the project database (ReadOnlyEnum_Results/&lt;project>.db, or the file you name with --db). Console: python ReadOnlyEnumv4.py --console (console instead)  /  --web --console (both side by side)

3. Bring in what you already have (no traffic sent): Import captures (PCAP/PCAPNG), device and server configuration exports, engineering files, logs, nmap XML or an expected-state inventory. A ZIP or a folder works too. Console: import &lt;file or folder>

4. Scan one host safely: Enter one target, choose the ICS/OT discovery preset, keep the Safe profile, type I AM AUTHORIZED and Start scan. Watch it live on the Dashboard, where you can pause, skip a host or drop a module. Console: target &lt;host>  ->  use ICS/OT Protocols  ->  scan

5. Review results and evidence: Findings lists each failed check with its evidence; click one for the configuration lines, values, capture frames and raw result. Requirements shows Pass, Fail or Not tested for every requirement per asset, and Cross-map lines up each check with every requirement it supports. Console: findings  /  evidence &lt;key>  /  coverage  /  crossmap

6. Record your decisions: In a finding's drawer (or the Reports page) set its status, owner, due date and note, and add comments. Everything is kept in the remediation history and appears in reports. Console: remediate &lt;key> &lt;status> [owner] [due] [note]  /  comment finding &lt;key> &lt;text>

7. Report: On Reports choose the sections and their order, add your executive summary and analysis, preview each format, then Generate. Console: report all

8. Save a baseline: Save current results and set the run as the baseline; later runs show drift and verify fixes automatically. Console: save baseline  ->  (next run)  ->  drift

More help: the Help page (full user guide and "Show me how" walkthroughs), the console commands help, howto and guide, and the PDF user guide (ReadOnlyEnum_v4_User_Guide.pdf) published with the tool.

### What ReadOnlyEnum does
ReadOnlyEnum discovers, identifies and audits ICS/OT, IoT, cyber-physical and supporting IT components using read-only requests, and it ingests captures, configuration files, logs, nmap results, inventories and configuration benchmarks. It maps what it finds and gives every technical requirement a Pass, Fail or Not tested result per asset across every source it carries: ISA/IEC 62443-3-3 and 62443-4-2 (including the EDR, HDR, NDR and SAR requirements), the Top 20 Secure PLC Coding Practices, 60 laws, regulations, standards and guidance documents, the DISA STIGs and any SCAP/XCCDF/OVAL benchmark you import. Every result shows the technical evidence behind it, and the tool tracks drift and remediation over time.

Every protocol reader sends only identification, status and configuration read requests: ReadOnlyEnum never writes, edits or changes a device. Each module lists exactly what it sends ('Sends:' in the module list). Where a published read request exists, modules also read the device's own configuration (for example S7 protection level and operating state, FINS controller status, HART write protection, BACnet services supported, DLMS security setup, Redfish network protocols and account policy, SNMP listening ports and firmware, Beckhoff ADS state, ROC Plus system configuration, and OPC UA server settings through an anonymous session where the server offers one). These reads run by default; imported configuration files, logs and captures feed the same analysis, audit, mapping and remediation.

Safety systems: captures, configuration files and logs from safety controllers are always analyzed (TriStation commands, key switch and project, CIP Safety requests, GuardLogix safety lock and signature, bypass and override events). Assets classified as safety systems get the same read-only identification and configuration reads as other devices; turn 'safety reads' off (--no-safety-reads) to leave them out of active reads. With safety reads on, the tool also reads safety controllers directly: Triconex TriStation Get CP status (key switch, program state, project name, version and download time; the request layout comes from the public tricotools dissector and matches a real controller exchange byte for byte) and the CIP Safety Safety Supervisor object (device status, configuration lock, safety configuration identifier SCID, CFUNID, TUNID, revisions). A key switch in PROGRAM or REMOTE, an unlocked safety configuration or an all-zero SCID raises a finding.

Evidence: every finding and every Pass or Fail carries the technical detail behind it so it can be analyzed, accepted or remediated: the source (scan, configuration read, configuration file, capture, log, device file, host check), the file and its SHA-256, the configuration lines with line numbers and the block they sit in, observed and expected values, what was searched, capture frames (number, time, addresses and ports), and a link to the full raw result. Secrets are masked.

No administrator or root rights are needed on Windows, macOS or Linux. Checks that would need elevation are listed as 'Not evaluated' so they are visible gaps rather than silent ones.

### Key terms
Asset: a device, host or application found by a scan, capture, import or inventory. Each asset has a kind, a 62443-4-2 component type, a zone and a label.

Component type: the ISA/IEC 62443-4-2 type, EDR (embedded device), HDR (host device), NDR (network device) or SAR (software application). Set automatically; your classification always wins.

Module: a reader or analyzer. Each module lists exactly what it sends ('Sends:' in the module list).

Configuration read: a module reading the device's own configuration or state with a published read request.

Read basis: why a module sends what it sends (native configuration reads, native identification, tool-derived, community-documented, opt-in, credentialed, handshake only, presence only, receive-only, or analysis) and the specification or tool the request comes from.

Read-only account: a login you supply for the session (SSH, Telnet, SNMPv3, OPC UA, HTTP, MQTT) so a module can read more. Kept in memory only and masked everywhere.

Custom read: a read request you define; it is checked against the protocol's write and control functions before it is sent.

Linked device: a serial adapter, CAN interface, network tap or mirror port, or RF receiver connected to this computer and given a role.

MITRE ATT&CK for ICS technique / MITRE EMB3D property: the adversary technique a finding enables (shown on attack paths), and the device property the evidence shows (shown in the mind map).

Technical check: one test of one condition on one asset, run from a scan, a configuration read, an imported file, a log or a capture.

Finding: a check that observed the condition (a Fail), with severity, why it matters, how to fix it, its evidence and the requirements it maps to.

Evidence: the technical detail behind a result: source, file and SHA-256, configuration lines and block, observed and expected values, what was searched, capture frames and the raw result.

Pass / Fail / Not tested: Fail = observed; Pass = the check ran and did not observe it; Not tested = no check for it ran on that asset.

Technical / Partial / Procedural: how a law, regulation or standard clause is classed: fully testable from technical data, partly testable (the result covers the technical part only), or not testable (not evaluated).

Manual (STIG and benchmark rules): a technical rule without a built-in check, shown with the related configuration lines for review.

Cross-map: each technical check side by side with every requirement it supports in every source. Traceability matrix: one row per requirement and asset with the result and the evidence.

Run, baseline, drift: a saved set of results; the run you compare against; the differences between runs.

Blind spot: something that still needs evidence (passive-only asset, unidentified port, check not evaluated and similar).

Report profile: a named, saved set of report builder choices (sections, order, your text, options).

### Before you start (safety)
Get written authorization and agree a window with operations. The tool asks you to type I AM AUTHORIZED before it scans.

Start small: one host and a narrow module set, the safe profile (paced, one request at a time), and longer timeouts for serial gateways. Use the standard profile only on systems you know tolerate it.

For production OT, prefer passive sources first: import a PCAP, device configuration exports and the asset inventory, then scan selectively.

### Step 1 - Start the tool
Double-click the launcher for your computer (ReadOnlyEnum_Windows.bat, ReadOnlyEnum_macOS.command or ReadOnlyEnum_Linux.sh, kept in the same folder as ReadOnlyEnumv4.py), or run python ReadOnlyEnumv4.py. The tool opens the web interface (http://127.0.0.1:8765 with a one-time session link; the next free port is used if 8765 is taken). Keep the launcher or terminal window open while you work; closing it stops the tool. The launchers check for Python 3.8 or later and say how to install it if it is missing.

Console instead of the web interface: python ReadOnlyEnumv4.py --console (or --menu for the guided numbered menu). Both side by side in the same session and project database: python ReadOnlyEnumv4.py --web --console, or type web in the console. Unattended: give --import, --target, --benchmark or --report on the command line.

Project database: every session uses a SQLite project database with real-time autosave; it is a core part of the tool, not an option. By default it is &lt;output folder>/&lt;project>.db (ReadOnlyEnum_Results/ReadOnlyEnum_Scan.db); --db &lt;file> chooses another file, and reopening it loads the latest run. Scan results, configuration reads, imports, findings with their evidence, Pass / Fail results, comments, remediation updates, report profiles and the dashboard layout are saved as they arrive (every 15 seconds while a scan, import or benchmark runs, and when it ends). Optional: --encrypt-db keeps the database encrypted (opened in memory only, Python 3.11 or later).

### Step 2 - Bring in what you already have
Import page (web) or 'import &lt;file or folder>' (console): PCAP/PCAPNG, GSDML, GSD, EDS, IODD, ESI, FDI/EDD, SCL (.icd/.cid/.scd), AutomationML, L5X, PLCopen XML, OPC UA NodeSet, BACnet EDE, network configurations (Cisco IOS/IOS-XE, IOS XR, NX-OS, ASA, Arista EOS, Junos, FortiOS, Dell OS10, RUCKUS ICX, HPE Comware, Nokia SR OS, HPE Aruba AOS, F5 BIG-IP), server configurations (postgresql.conf, my.cnf, mongod.conf, nginx.conf, httpd.conf), nmap XML, logs, and expected-state inventories (CSV or JSON with ip, name, mac, kind, component_type, zone, expected_ports, firmware). A ZIP of many files works too.

Captures add assets, names (DNS, DHCP, LLDP, CDP, PROFINET), conversations, files seen in transfers, and flags for writes, control commands, program downloads, restarts, cleartext credentials (never stored) and safety-system traffic. Protocols are identified from the payload, so Modbus on 5020 or S7 on 1102 is still decoded and flagged as a non-default port.

### Step 3 - Scan
Scan page or console 'target', 'use', 'scan'. Discovery checks a curated list of industrial, building, IT and product-documented ports ('set ports all' checks every port). Each open port is then identified by its reply, not its number.

Presets: ICS/OT discovery, IT services, this computer's hardening, everything. Results appear live on the Dashboard.

Before you start the scan you can add read-only accounts, set module options, choose whether to send community-documented reads and add custom read commands on the same page (see the sections on each below).

Live dashboard: Live operations shows each host's progress and module, and every queued file import. Pause all, Resume, or Stop and drop the rest of the job, skip a host, drop a module for the rest of the run, or drop a queued import; the activity feed shows configuration reads, scan results, findings, traffic flags and import progress as they happen (filter it, or tick hold to read it). Customize hides or shows panels and is saved in the project. Everything is saved to the project database as it arrives (every 15 seconds and when a job ends).

### Why each module reads what it reads (read basis)
Every module carries a read basis, shown as a label beside it on the Scan page, under 'Read basis' in the console 'modules' list and --list, and in the module table of this guide. The basis says why the module sends what it sends and where the request comes from (the published specification, vendor manual or open-source tool).

Native configuration and state reads: The protocol's own published read services, used to read configuration, state and identity.

Native identification and status reads: The protocol's own published identification or status request; the protocol has no wider read that is safe on a live system, or only identity is needed.

Tool-derived identification reads: Requests taken from the vendor's own configuration tool or a widely used open-source tool (Nmap, Wireshark dissectors, python libraries), sent by default because they only identify.

Community-documented reads: Reads documented by public research, dissectors and open-source tools rather than the vendor. On by default; turn off with --no-community-reads, 'set community_reads off' or the Scan page checkbox.

Opt-in reads: Published read services that can load a busy device or reach field devices behind a gateway. Off until you turn on the module option.

Credentialed reads: Read-only commands and queries that need an account you supply. Without one, the module does nothing.

Handshake only without credentials: Secure or authenticated protocols: the tool reads what the server offers before login (versions, algorithms, certificates) and stops.

Unpublished protocol: presence only: No public specification of a read request exists. The tool connects and closes. Add a custom read if you have a verified request.

Receive-only: Transmitting would act on live I/O or needs special hardware: the tool only decodes traffic from captures, mirror ports or linked receivers.

Analysis, files or this computer: Sends nothing on the network: reads files you supply, this computer's own settings, or analyzes results already collected.

Your custom reads and linked devices: Requests you define or devices you link; each request is checked before it is sent.

A module can have more than one basis: for example opc_ua reads configuration anonymously where the server allows it, reads more with your OPC UA account, and otherwise stops after the handshake; iec104 sends only TESTFR unless you turn on its opt-in station interrogation.

Protocols marked 'presence only' have no public specification of a read request (for example FOUNDATION Fieldbus HSE, Yokogawa Vnet/IP, AVEVA SuiteLink). Rather than guess a request that could be misread by a live controller, the tool connects and closes. If you have a verified read request for one of them (from the vendor, your own captures or a dissector), add it as a custom read.

### Reads for vendor and safety protocols
Protocols that used to be presence only now get read requests taken from public dissectors, open-source tools and specifications: Triconex TriStation (Get CP status, deep: Get chassis status; tricotools dissector), GE SRTP (Return Controller Type and ID, PLC Short Status, Return PLC Time/Date, Return Control Program Names; packet-ge-srtp dissector and uGESRTP), FOUNDATION Fieldbus HSE (System Management Identify; Wireshark packet-ff.c), CIP Safety (Safety Supervisor object; Wireshark packet-cipsafety.c), Allen-Bradley CSP (Req Identity; Redpoint cspv4-info) and CANopen gateways (CiA 309-3 SDO uploads of the identity objects of the nodes you list).

Where a vendor protocol has no public request at all, the module reads the same device through the interfaces the vendor does document and says so in the result: AVEVA SuiteLink and Yokogawa hosts (DCE/RPC endpoint mapper filtered to the vendor's services, and OPC UA endpoints), FactoryTalk hosts (CIP ListIdentity of RSLinx / FactoryTalk Linx and the endpoint mapper), Siemens APOGEE P2 panels (BACnet/IP), Schneider ION meters (Modbus device identification and the ION over TLS certificate) and B&R controllers (the controller's SNMP agent, used by Automation Studio target browsing, and the ANSL over TLS certificate).

Each module's read basis and the source of its requests are listed on the Scan page, by --list and in Appendix A of the PDF user guide.

### Read-only accounts (credentials)
Some protocols read much more with a login. Add a read-only or audit account on the Scan page (Read-only accounts), in the console ('cred add &lt;type> [scope]', 'creds', 'cred remove &lt;id>', 'cred load &lt;file.json>') or on the command line (--cred-file &lt;file.json>). Types: ssh, telnet, snmpv3, opcua, http, mqtt, winrm, tls and any (see Certificates and keys on accounts, and Accounts for any protocol or device). Scope limits an account to *, one address, a CIDR or a range.

What each account is used for: SSH (ssh_config) verifies the host key signature, logs in and runs only commands that pass the read-only command guard (show, display, get, cat and similar; configuration, write, delete, reload and shell escapes are refused), detects the platform (Cisco IOS/IOS-XE, IOS XR, Junos, Arista EOS, FortiOS, HPE Comware, Huawei VRP, Dell OS10, RUCKUS ICX, HPE Aruba AOS, Nokia SR OS, F5 BIG-IP, MikroTik RouterOS, Hirschmann HiOS, Linux), reads the running configuration and audits it like an imported file (configuration checks and DISA STIG rules); on Linux hosts it also runs the Linux hardening checks remotely. Telnet (telnet_config, sel_ascii) does the same over Telnet, where SSH is not available. SNMPv3 (snmp) reads the same system, interface, LLDP and other tables as v1/v2c with USM authentication (MD5, SHA, SHA-256, SHA-512) and AES privacy. OPC UA (opc_ua) logs in with a UserName token, encrypting the password with the server's certificate as its user token policy requires, and refuses to send a password in cleartext unless you turn on the module's allow_cleartext_password option. HTTP (redfish, niagara_obix, custom reads) adds Basic or Bearer authentication to GET requests. MQTT (mqtt, sparkplug_b) connects with the account and only subscribes.

SEL relays: give a Telnet account with the user name ACC and the Access Level 1 password to add STATUS after ID. Higher access levels are never used.

Accounts are kept in memory for the session only. They are never written to the project database, reports, exports or logs, and every password, key and token is masked wherever results are shown or saved. In a credentials file, write "env:NAME" instead of a password to read it from an environment variable.

### Certificates and keys on accounts
Accounts can also carry the keys and certificates that secure protocols need, so v4 can log in to assets that use key- or certificate-based authentication and encrypted sessions and audit them in depth. They are optional fields: an account keeps working with only a user name and password.

ssh: private_key (OpenSSH, PEM PKCS#1 / SEC1 or PKCS#8; RSA, ECDSA P-256 / P-384 or Ed25519) and key_passphrase. Encrypted OpenSSH keys (bcrypt) take about 10 seconds to open, once per session. The key never leaves this computer: only a signature over the session is sent. If the key is refused and the account also has a password, the password is tried.

winrm (new type): user name and password with auth ntlm (works on 5985 with WinRM message encryption and on 5986 with channel binding), basic (5986 only) or certificate (5986 only, a client certificate mapped to a Windows account), plus ca_cert to verify the server. Domain accounts: DOMAIN\user or user@domain.

tls (new type): client_cert, client_key, key_passphrase, ca_cert and check_name. Used by every TLS check: Modbus/TCP Security (802), CIP Security (2221), DNP3 over TLS (19999), IEC 104 over TLS (19998), MMS over TLS (3782), BACnet/SC and other TLS ports. The record shows whether the device accepted your certificate, whether its own certificate verifies against your CA (finding: Device certificate does not verify against the site CA) and whether it also accepts connections without a client certificate (finding: TLS service accepts connections without a client certificate; in TLS 1.3 this is tested with a protocol read, because the server refuses a missing certificate only after the handshake). Then the protocol's identification read goes over the secured connection: Modbus Read Device Identification, EtherNet/IP ListIdentity, DNP3 Request Link Status, IEC 104 TESTFR. psk_identity and psk (hexadecimal) give a TLS pre-shared key instead of a certificate (Python 3.13 or later). The tls account is also presented on every other TLS connection a module opens to the host (HTTPS APIs such as Docker, Kubernetes, kubelet, etcd, Redfish and Niagara, MQTT, AMQP, Fox, LDAPS); checks that test whether a service accepts connections without a client certificate still use none.

opcua: client_cert and client_key (the RSA application instance certificate and key; its subjectAltName URI is used as the application URI), key_passphrase, ca_cert (verifies the server's application certificate), user_cert, user_key and user_key_passphrase (an X.509 user identity). With a client certificate opc_ua opens a Sign or SignAndEncrypt secure channel (Aes256_Sha256_RsaPss, Basic256Sha256, Aes128_Sha256_RsaOaep, and the deprecated Basic256 and Basic128Rsa15), creates and activates a session as the X.509 user, your UserName user (password encrypted for the server) or Anonymous where offered, reads the Server object and closes. Options security_policy and security_mode choose the endpoint (auto: the most secure one). Servers usually reject an unknown client certificate at first: the record says so, and the server owner moves it to the trusted list. ECC policies are not supported.

CIP Security with a certificate or pre-shared key: besides the handshake, cip_security registers a session over TLS on 2221 and reads the Identity object, the CIP Security object (State, Security Profiles), the EtherNet/IP Security object (State, capability flags, available and allowed cipher suites, active device certificates, trusted authorities, CRL, Verify Client Certificate, Send Certificate Chain, Check Expiration, trusted identities, pull model, DTLS timeout, Check Subject Alternative Name) and the Certificate Management object, with Get_Attribute_Single only. Attribute 5 of the EtherNet/IP Security object (the pre-shared keys) is never read. Findings: CIP Security is in its factory default or an unfinished configuration; TLS service accepts connections without a client certificate (Verify Client Certificate false); NULL-encryption suites are reported.

BACnet/SC with a certificate: a WebSocket with your certificate, a BVLC-SC Connect-Request and a Disconnect-Request: the hub's VMAC, device UUID and maximum lengths (no BACnet messages).

ssh: certificate is an OpenSSH user certificate (the *-cert.pub line, or @path) signed by the site CA; with private_key it logs in by certificate (Ed25519, ECDSA and RSA certificates).

http and mqtt: client_cert, client_key, key_passphrase and ca_cert for HTTPS with mutual TLS (Redfish, Niagara, web APIs) and MQTT over TLS on 8883 (CONNECT with your user name, password and certificate, SUBSCRIBE $SYS only).

Enter keys and certificates as PEM text, or choose the file (web page), or give @path (console prompts, credentials file, command line). They are read into memory once. Private keys, passphrases and pasted key text are secrets: never stored in the project database, reports, exports or logs and masked wherever they would appear. Certificates are public: the account list shows their subject, issuer and expiry. Python loads a client certificate for TLS only from a file name: on Linux an anonymous in-memory file is used; on Windows and macOS a temporary file readable only by you is written, loaded and overwritten and removed at once.

### Accounts for any protocol or device
Every account type has two optional fields: ports (for example 2221, 4840 or 8000-8100) and modules (module names such as opc_ua or cip_security). With them the account is used only on those ports or by those modules, on the hosts in its scope. Without them it is used as before.

The any type is a generic account for whatever a device needs: username, password, token, pin, psk_identity and psk (TLS pre-shared key, hexadecimal), client_cert, client_key, key_passphrase, ca_cert and check_name. It must be bound to modules or ports, so its secrets are offered only where you intend. A module that finds no account of its own type uses a matching any account (snmpv3 needs its own type), and its certificate or pre-shared key is presented on TLS connections to those ports.

Example: an any account with scope 10.10.3.20, ports 4911 and a client certificate makes the Niagara Fox TLS read present that certificate; an any account with modules mqtt and a user name and password logs in to the broker on 10.10.3.0/24.

### OS evidence catalog (os_audit)
os_audit runs the per-requirement command catalog for ISA/IEC 62443-3-3 and 62443-4-2 SL-3 (58 requirements) on the operating system of an asset you have an account for, records every output as evidence under its requirement and evaluates it. It is an addition: windows_config, linux_config, macos_config, ssh_config and the other host modules are unchanged and still run when selected.

Catalogs: Windows (the 287 commands of the Windows per-requirement list: PowerShell cmdlets and cmd tools), Linux (266), macOS (161), QNX Neutrino (21, Utilities Reference), VxWorks kernel shell (20, Reference Manual show routines) and Zephyr shell (13). FreeRTOS, INTEGRITY and Nucleus have no standard command shell: audit them from files and captures.

Transports: SSH with an ssh account (password or private key; Windows OpenSSH runs each command as powershell.exe -EncodedCommand), WinRM with a winrm account (5985 or 5986), Telnet with a telnet account (VxWorks, Zephyr, QNX and older Unix shells). Kerberos is not implemented: use NTLM, a certificate or SSH.

Read-only guards: every command must pass the guard for its platform before it is sent. Windows: only read cmdlets (Get-, Select-, Where-, Format-, ConvertTo-, Sort-, Group-, Measure-, ForEach-Object, Test-Path, Confirm-SecureBootUEFI) and native tools with their read subcommands (reg query, netsh ... show, auditpol /get, wevtutil gl / qe, w32tm /query, bcdedit /enum, manage-bde -status, certutil -store, CiTool --list-policies, DISM /Get-*, winrm get, sc.exe query and similar); redirection, the call operator, subexpressions, state-changing methods and any other verb (Set-, New-, Remove-, Enable-, Disable-, Start-, Stop-, Invoke-, Export-, Out-File) are refused. Linux, macOS and QNX: read tools with read-only arguments, pipes only into text filters, no shell metacharacters outside single quotes, never sudo. VxWorks and Zephyr: only the exact catalog commands (the VxWorks shell would run any routine name).

Never collected: BitLocker recovery passwords, Wi-Fi keys, the Winlogon DefaultPassword value (only whether one exists), password hashes (the Linux shadow rules print account names and hash type only), private keys, SAM and SECURITY hives, Kubernetes secrets. Never used: Win32_Product, cipher /w, sfc /scannow.

Selection (module options, the 'options' link of os_audit): platform and transport (auto detects them), platforms (catalogs allowed to run), requirements (for example SR-CR-1.1, 1.7, HDR-3.12 or FR2), exclude (evidence names or requirements to deselect), only (run just these evidence names), include_ad (the Active Directory commands, on a domain controller only), temp_files (secedit /export and msinfo32 /report, which can only write a file: a temporary file is written, read and removed), custom_commands (your own read commands, each through the guard), analyze, analyze_imports, command_timeout, max_output_kb, the ports and tls_verify.

Analysis: built-in rules turn the outputs into findings or Pass evidence: password length and lockout, Guest account, automatic logon, UAC, LSA protection, WDigest, NTLM level, LLMNR and NetBIOS, legacy Schannel protocols, PowerShell 2.0, AutoRun, USB storage, logon banner, inactivity lock, audit policy, log size, event forwarding, firewall profiles, SMBv1 and SMB signing, RDP NLA, Secure Boot and the PKfail test key, BitLocker, Defender, time source, IP forwarding, DEP, empty or duplicate accounts, sshd settings and algorithms, firewall state, auditd, time sync, LUKS, ASLR, core dumps, shell timeout, remote syslog, usb-storage, world-writable directories, macOS FileVault, Gatekeeper, application firewall and pwpolicy, QNX inetd. The OS DISA STIG rules are then linked to these results. Settings the account could not read are listed as not evaluated, never as Pass.

Import: files named &lt;HOST>_&lt;requirement>_&lt;evidence name>.&lt;ext> (how the Windows list names its output, for example WS01_SR-CR-1.1_Local-User-Accounts.csv) are recognized on the Import page, with the console 'import' or --import, recorded under that host and requirement and evaluated with the same rules and the same selection. &lt;HOST>_00_Manifest_SHA256.csv is checked against the files beside it (changed or missing files are listed), the collection-info file and transcript are recorded, .evtx logs are hashed and listed (export them as text to analyze), Secure Boot .bin variables are checked for the PKfail test key.

### Targets without an IP address
Many ICS, OT and IoT devices have no IP address. Give them as targets wherever you give hosts (Scan page, console 'target', command line -t), next to IP addresses: mac:&lt;MAC>[@interface] (Layer 2: PROFINET DCP Identify, LLDP and the EtherTypes the device sends; Linux with root or CAP_NET_RAW, macOS with administrator rights or Wireshark's ChmodBPF, Windows with Npcap), pn:&lt;name of station>[@interface] (PROFINET DCP Identify with a NameOfStation filter), modbus-rtu:&lt;port>:&lt;unit>, dnp3-serial:&lt;port>:&lt;address>, hart:&lt;port>:&lt;polling address>, sel:&lt;port>, iec101:&lt;port>:&lt;link address>, canopen:&lt;interface>:&lt;node> and j1939:&lt;interface>[:&lt;address>] (both opt-in: add ?opt_in=true; the interface is a SocketCAN name, an SLCAN adapter's serial port or a PEAK channel such as PCAN_USBBUS1), ble:&lt;address>[@adapter] (adapter: hci0, an HCI adapter's serial port, windows or macos; on macOS also ble:&lt;identifier> or ble:name=&lt;advertised name>), bt:&lt;address>[@adapter] (Bluetooth BR/EDR: name, version, SDP records), zwave:&lt;port>:&lt;node>, zigbee:&lt;port>:&lt;network address>.

Line settings follow a question mark: modbus-rtu:/dev/ttyUSB0:2?baud=19200&parity=E&stopbits=1. Without them the settings of a device you linked on the same port are used, else 9600 8N1. Targets on the same port, CAN interface or network interface run one after the other (a bus has one master).

Results are keyed the way captures and the Devices page key them: a bare MAC address, serial:&lt;port>:unit&lt;n>, dnp3:&lt;port>:&lt;address>, hart:&lt;port>:poll&lt;n>, iec101:&lt;port>:&lt;address>, can:&lt;interface>:node&lt;n>, ble:&lt;address>, zwave:&lt;home id>:node&lt;n>, zigbee:&lt;coordinator>:&lt;network address>. A device read live and the same device in an imported capture appear as one asset. On the console, 'target mac:&lt;MAC>' uses the IP address when one is known for that MAC, else keeps the Layer 2 target.

### Wireless and field networks through adapters
Bluetooth LE (role ble_gatt on a bluetooth device, or a ble: target; Linux, macOS and Windows): GATT read-all of each address in ble_devices: every primary service, characteristic and descriptor, and the value of every characteristic whose properties allow Read, with the names of every Bluetooth SIG assigned service, characteristic and descriptor and of well-known vendor UUIDs (Bluetooth assigned numbers from the Nordic Semiconductor Bluetooth Numbers Database), decoded values for the GATT Specification Supplement characteristics an audit reads (appearance, battery level, Tx power, PnP ID with the vendor name, System ID, connection parameters, time, temperature, humidity, pressure, client / server supported features, database hash), the values of the standard descriptors (extended properties, user description, client and server configuration, presentation format, valid range), secondary and included services, and a list of the characteristics whose properties allow writing (not tested: the tool never writes). Never pairs. Characteristics readable without pairing raise 'Bluetooth LE device exposes readable characteristics without pairing'; reads refused for authentication or encryption are listed as protected.

Bluetooth adapters: hci0 (Linux kernel Bluetooth); the serial port of a USB BLE adapter that speaks standard HCI (H4) on any operating system, for example an nRF52840 dongle with Zephyr hci_uart or hci_usb_cdc firmware, an ESP32 HCI UART controller or a TI CC26x2 HCI image (setting ble_hci_baud; the tool is the Bluetooth host, answers pairing requests with 'pairing not supported' and rejects connection parameter changes); windows (the Windows Bluetooth GATT API, for BLE devices paired in Settings; Windows gives programs GATT access only to paired devices, so these reads run encrypted and raise no 'readable without pairing' finding; use an HCI adapter to read a device unpaired); macos (CoreBluetooth: devices are named by the identifier macOS assigns or by advertised name, because macOS does not show Bluetooth addresses; allow Bluetooth for the terminal in System Settings > Privacy & Security; ble_macos_values public reads the values of Generic Access, Device Information and Battery characteristics, all reads every readable one, and macOS may then start pairing by itself when a device protects a characteristic).

Bluetooth LE advertising (role ble_scan): every advertiser heard during a passive scan (seconds): address, PDU type, RSSI, flags, names, 16 / 32 / 128-bit services, service data, manufacturer data with the company name, iBeacon and Eddystone, Tx power, appearance, Bluetooth Mesh unprovisioned and secure network beacons and the Mesh Provisioning / Proxy service data. On the HCI adapter and Linux paths the scan is passive: no scan requests are sent. Linux needs root or CAP_NET_RAW and CAP_NET_ADMIN for the kernel HCI socket; macOS uses CoreBluetooth; Windows reports advertisements to programs only through WinRT, which the Python standard library cannot reach, so on Windows use an HCI adapter. A device advertising as an unprovisioned Mesh node raises 'Bluetooth Mesh device is waiting to be provisioned'.

Bluetooth BR/EDR (Classic) (role bt_classic, or a bt:&lt;address> target): with bt_devices, each device's name, class of device, Bluetooth version, controller manufacturer, LMP subversion and features, and its SDP service records (service classes, names, protocols and RFCOMM channels, profiles and versions, PnP Information vendor / product / version); without addresses, an inquiry (Windows: the devices the Bluetooth stack knows, with their installed services). Paths: an HCI adapter with a dual-mode controller (any OS; PIN, link key, IO capability and confirmation requests get negative replies, so nothing is bonded), Linux (SDP over an L2CAP socket, name and inquiry with the kernel HCI socket), Windows (Win32 Bluetooth API), macOS (IOBluetooth). Findings: 'Bluetooth BR/EDR device is discoverable' and 'Bluetooth Serial Port Profile offered'.

Z-Wave (role zwave_controller on the controller stick's serial port, or a zwave: target): controller version, home ID, manufacturer and node list; per node protocol info and VERSION_GET, MANUFACTURER_SPECIFIC_GET, ZWAVEPLUS_INFO_GET and BATTERY_GET. Never Set commands, inclusion or exclusion. A node that answers these Gets without S2 encapsulation raises 'Z-Wave node answers without S2 security'; nodes using S0 / S2 answer only inside their security session and are recorded as such. Also: controller capabilities and SUC node; per node the node information frame (every supported command class and whether S0 or S2 is listed; S0 without S2 raises 'Z-Wave node supports S0 security only'), the neighbor list, and Gets for each listed class that has a read-only report: the version of every command class, association groups and members, firmware update metadata (manufacturer, firmware ID, checksum, upgradable), wake-up interval, node name and location, protection state, and the CONFIGURATION parameters you list in zw_config_params (from the device manual). USER_CODE (PIN codes) is never read.

Zigbee (role zigbee_znp on a TI Z-Stack ZNP coordinator stick that is the coordinator of the network to audit, or a zigbee: target): ZNP version, coordinator IEEE and network address, associated devices; per node the ZDO node, active endpoint and simple descriptors and a ZCL Read Attributes of the Basic cluster (manufacturer, model, versions, date code, power source, software build). It registers one probe endpoint (200) on the stick itself, which lasts until the stick restarts. Never permit-join, ZCL writes or commands. Also: each endpoint's output clusters, the ZDO power descriptor, the neighbor tables of the coordinator and routers (Mgmt_Lqi, including each neighbor's permit-joining state; a device accepting joins raises 'Zigbee network accepts new devices'), routing tables (Mgmt_Rtg), binding tables (Mgmt_Bind), and ZCL Read Attributes of every Basic identification attribute and of the Power Configuration, Identify, Time and Diagnostics clusters an endpoint has, plus the OTA Upgrade client (current firmware version, image type, upgrade status, upgrade server). Never Mgmt_Leave.

LoRaWAN network servers (module lorawan_ns): with an http account token, GET of gateways, applications, devices and device profiles from ChirpStack v3, ChirpStack v4 (REST API) or The Things Stack; never the key or activation endpoints. Devices with ABP activation or frame-counter checks off raise 'LoRaWAN device uses ABP or has frame-counter checks off'.

HART and WirelessHART over HART-IP: after Command 0 the standard read level adds Commands 7 (loop configuration), 8 (variable classifications), 12 (message), 14 (transducer information) and 16 (final assembly number); deep adds 1, 2, 3 and 9 (process values; device variables with status), with the field layouts Wireshark decodes. WirelessHART gateways (wireless_hart) list their sub-devices with Commands 74 and 84; with the option sub_device_reads on, each sub-device is also read through Command 77 (Commands 13, 48 and 9) - off by default because it adds traffic on the battery-powered mesh. ISA100 has no public read interface of its own: read its gateway with the Modbus, OPC UA or HART-IP modules, and an 802.15.4 capture of its radio shows its PANs, addresses and security (the upper layer is counted, not decoded).

Thread: the role thread_ot_cli reads an OpenThread CLI device (ot-cli-ftd / -mtd firmware, for example on an nRF52840 dongle) with read commands only: version, state, network name, extended PAN ID, PAN ID, channel, addresses, leader data, router, child and neighbor tables, network data, commissioner state, and an MLE Discovery scan of nearby Thread networks (thread_discover; a joinable network raises 'Thread network accepts joiners'). networkkey, pskc, dataset, commissioner / joiner start and every setting command are refused. The module thread_br reads an OpenThread Border Router REST API (GET /node and /diagnostics; never the dataset endpoints, which hold the network key).

Matter and Thread service discovery (module matter_thread, run on target local): one DNS-SD query on the local link for commissionable Matter devices (vendor / product IDs, device type and name, commissioning mode, pairing hint; an open commissioning window raises 'Matter device is open for commissioning'), Matter operational nodes and commissioners, and Thread border agents (network name, extended PAN ID, state bitmap, Thread version, vendor / model).

EnOcean (role enocean_esp3 on a USB 300 / TCM 310 stick, EnOcean Serial Protocol 3): the stick's app and API versions, chip ID and base ID, then every transmitter heard for 'seconds': sender ID, telegram types (RPS, 1BS, 4BS, VLD, secure types), repeater level, signal and destination. A transmitter that sends only unsecured telegrams raises 'EnOcean device sends unsecured telegrams'. The tool never sends radio telegrams.

Wireless M-Bus (role wmbus_receiver on a Wurth Elektronik / Amber Metis stick such as the AMB8465-M): the stick's firmware, then every meter heard: manufacturer, meter ID, version, device type, access number, status and the security mode from the configuration word (EN 13757-4 / -7, OMS). Mode 0 raises 'Wireless M-Bus meter sends unencrypted data'. wmbus_mode can set a temporary receive mode on the stick (command mode only). rtl_433 also receives wM-Bus (rf roles).

LoRa radio (role lora_rx on a Seeed LoRa-E5 / Wio-E5 or RisingHF module): AT test receive mode on lora_freq, lora_sf and lora_bw (LoRaWAN public sync word), then every LoRaWAN frame heard: message type, DevAddr, FCnt, FPort, ADR, and Join Request JoinEUI / DevEUI / DevNonce; the module's previous mode is restored. A frame counter that drops back, or a repeated DevNonce, raises 'LoRaWAN device uses ABP or has frame-counter checks off'. One receiver hears one channel and spreading factor at a time.

Cellular modules and routers (role cellular_at on the AT port): 3GPP TS 27.007 read commands only: identification (ATI, manufacturer, model, firmware, IMEI), ICCID, IMSI (masked), SIM status and SIM PIN lock state (AT+CLCK="SC",2 is a query), registration, operator, signal quality, PDP contexts and addresses. A SIM without a PIN lock raises 'Cellular SIM has no PIN lock'.

NFC / RFID (role nfc_pcsc on any PC/SC reader: Windows winscard, macOS PCSC framework, Linux pcsc-lite): reader name, card ATR, card type (MIFARE Classic / Ultralight / Plus, FeliCa, PicoPass ...), UID, and for NFC Type 2 cards (Ultralight / NTAG) the public pages, capability container and lock bytes (nfc_read_pages). No keys are tried and nothing is written. Card types without modern mutual authentication raise 'NFC / RFID card type without modern cryptography'.

Wi-Fi (module wifi): besides the networks in range, the connected network's authentication, cipher, BSSID, channel and radio type, and each network's WPA / RSN flags where the OS shows them. Networks offering WPA (TKIP) raise 'Wi-Fi network uses WPA (TKIP)'.

Built-in capture: the live_capture role works without Wireshark on Linux (raw socket), macOS and BSD (/dev/bpf) and Windows (Npcap when installed, whole Ethernet frames; otherwise a raw IP socket with SIO_RCVALL: IP packets only, administrator rights). The capture filter applies only when dumpcap is used.

Raw Ethernet (PROFINET DCP, mac: and pn: targets, GOOSE, SV and the other passive Layer 2 modules): Linux uses a packet socket (root or CAP_NET_RAW), macOS and BSD the kernel packet filter /dev/bpf (administrator, or the access_bpf group that Wireshark's ChmodBPF creates), Windows Npcap's wpcap.dll through ctypes (Windows has no other way for a program to send or receive whole Ethernet frames; Wireshark installs Npcap). scapy is used as a last resort when installed. Give the interface by name, Windows friendly name (Ethernet 2) or IPv4 address.

Scan page: tick 'Also run my linked devices with this scan' to run every linked device after the targets.

### Radio captures
Captures from radio sniffers are analyzed like network captures (Import page, console 'import', --import, a watch_folder link or the live_capture role). Link types decoded: IEEE 802.15.4 (195, 230, 215, 283), Bluetooth LE link layer (251, 256), Bluetooth HCI (187, 201) and btsnoop HCI logs (Android, BlueZ), IEEE 802.11 (105, radiotap 127), LoRaTap (270) and Z-Wave Zniffer captures (261, 262). In IP captures the Semtech UDP packet forwarder (UDP 1700) is decoded.

IEEE 802.15.4: per PAN the frame counts, MAC security, devices, Zigbee network-layer frames with and without NWK security ('IEEE 802.15.4 network carries frames without security'), Zigbee beacons (association permit raises 'Zigbee network accepts new devices'), Thread beacons (network name, extended PAN ID; joining permitted raises 'Thread network accepts joiners') and 6LoWPAN traffic. WirelessHART, ISA100 and proprietary upper layers are counted, not decoded.

Bluetooth: advertisers and their advertising data (as ble_scan shows them), connections, LL encryption starts, remote names, encryption changes and SMP pairing features; pairing without MITM protection or LE Secure Connections raises 'Bluetooth LE pairing without man-in-the-middle protection or LE Secure Connections'.

Wi-Fi: networks from beacons and probe responses (SSID, BSSID, channel, Open / WEP / WPA / WPA2 / WPA3, group and pairwise ciphers, AKM, PMF required / capable, WPS), and the SSIDs client devices probe for. Findings: open or WEP networks, WPA (TKIP), WPS enabled, PMF not required.

LoRa: LoRaWAN frames from LoRaTap captures and from packet-forwarder traffic, devices by DevEUI or DevAddr with their frame counters; gateways seen on UDP 1700 with their statistics raise 'LoRaWAN gateway uses the Semtech UDP packet forwarder' (no authentication or encryption). Z-Wave: per home ID and node the frames with and without S0 / S2; application commands sent without security raise 'Z-Wave node answers without S2 security'.

### Module options and community reads
Every module has options: ports (read only these ports), timeout, delay_ms (pacing between requests to the same host) and read_level (identify, standard or deep). Many modules have their own, for example iec104 interrogation, common_address and max_seconds; melsec read_devices (special registers to read, default SD0:1 and SD200:4); modbus_rtu read_registers, registers and units; snmp communities and skip_v1v2c; opc_ua allow_cleartext_password; ssh_config platform, commands, host_key, use_shell and audit_linux.

Set them from the 'options' link beside each module on the Scan page, with the console ('options &lt;module>' lists them, 'option &lt;module>.&lt;name> &lt;value>' sets one, 'option reset &lt;module>.&lt;name>' restores the default) or on the command line (--module-option iec104.interrogation=true, repeatable). Options are saved in the project database.

Community-documented reads are on by default. Turn them off with the Scan page checkbox, 'set community_reads off' or --no-community-reads. They are read requests documented by public research, dissectors and open-source tools rather than the vendor (the Crimson v3 requests from the public cr3-fingerprint script, UMAS 0x04 read PLC information).

Opt-in reads are published read services that can load a busy device or reach field devices behind a gateway: iec104 station interrogation (STARTDT, C_IC_NA_1, STOPDT; can take data transfer over from a redundant master), modbus_rtu holding register reads, and on linked devices J1939 requests and CANopen SDO uploads. Turn each on only for the devices and window agreed with operations.

### Custom read commands (advanced)
Add your own read requests, for example one from your protocol analysis, a capture, a dissector or an open-source tool: Scan page, Custom read commands; console 'custom add', 'custom load &lt;file.json>', 'custom save &lt;file.json>', 'custom remove &lt;name>'; command line --custom-reads &lt;file.json>. Fields: name, transport (tcp, udp, http, ssh, telnet, serial, can), port, hosts (scope), protocol label, payload_hex (or command, or path), expect and fail patterns, description and source.

Every request is checked when you add it and again before it is sent: Modbus (TCP and RTU), UMAS, S7, DNP3, IEC 104, EtherNet/IP, CIP, PCCC, BACnet and FINS requests must be read functions; SSH and Telnet commands must pass the read-only command guard; HTTP is GET only; on CAN only J1939 requests (PGN 59904) and CANopen SDO upload requests are allowed. A request for a protocol the tool does not recognize is refused unless you tick 'unknown protocol: I am responsible'. Requests are not sent to assets classified as safety systems unless you tick 'allow on safety systems' and safety reads are on.

Select the custom_reads module to send TCP, UDP, HTTP, SSH and Telnet reads to targets; serial and CAN reads run from a linked device (role custom). A fail pattern that matches, or an expect pattern that does not, raises the finding 'Custom read condition observed' with the reply as evidence; otherwise the check is recorded as a Pass. Custom reads are saved in the project database; export them to share with your team.

Example (Modbus TCP, read holding registers 0-1 of unit 1): {"name": "Unit 1 registers 0-1", "transport": "tcp", "port": 502, "hosts": "10.10.1.0/24", "protocol": "modbus", "payload_hex": "000100000006010300000002"}.

### External devices (serial, CAN, taps, RF)
Connect the adapter to this computer and let the operating system detect it, then open the Devices page (console 'devices'; command line --list-devices). It lists serial ports (USB-to-serial adapters, built-in ports), CAN adapters (SocketCAN interfaces, SLCAN serial adapters, PEAK PCAN-Basic channels), Bluetooth adapters (hci0, windows, macos, HCI serial adapters), network interfaces (for a tap, SPAN or mirror port), known USB adapters (FTDI, Prolific, Silicon Labs, WCH, RTL-SDR, HackRF, Ubertooth, CC2531, PEAK, Kvaser, candleLight) and capture tools on the PATH (dumpcap, tshark, rtl_433).

Link a device with a role (Link button; console 'link &lt;device> &lt;type> &lt;role> [k=v,...]'; command line --device-link "device=/dev/ttyUSB0,type=serial,role=modbus_rtu,baud=19200,parity=E"). Serial roles: passive_monitor (listen only, decodes Modbus RTU frames), modbus_rtu (FC 43/14 and FC 17; holding registers only with read_registers on), hart_modem (HART Command 0), sel_ascii (ID), iec101 (Request Status of Link), custom. serial_scan sweeps the baud rates, parities and unit addresses you list (listening first at each setting) and runs the Modbus RTU, DNP3 link status, IEC 101 and SEL identification reads, recording which line settings answered; sel_settings collects SEL relay settings with the SHO (show) commands you list at Access Level 1, using a Telnet account named ACC, and keeps them as configuration evidence. CAN roles: passive_listen (CAN IDs, J1939 PGNs and source addresses, CANopen heartbeats), j1939_request and canopen_sdo (both need opt_in=true). CAN adapters on every operating system: a SocketCAN interface (can0, Linux), the serial port of an SLCAN / Lawicel adapter (CANable, USBtin, CANUSB: COM5, /dev/tty.usbmodem..., /dev/ttyACM0) or a PEAK channel (PCAN_USBBUS1 ... 16, with PEAK's PCAN-Basic library: PCANBasic.dll on Windows, MacCAN PCBUSB on macOS). Setting can_bitrate (10000 to 1000000) applies to SLCAN and PCAN; passive_listen opens them in listen-only mode, so the adapter does not even acknowledge frames. Network roles: scan_interface makes every scan and read leave from that interface or the source_ip you set (a second card on an OT VLAN, a tap or SPAN host port); live_capture (receive-only capture for 'seconds', then analyzed like an imported capture; needs capture permission, for example Wireshark's dumpcap) with an optional capture filter and snap length, tool_capture and watch_folder. RF roles: rtl_433_run (the tool starts rtl_433, receive only, with your frequency, gain, sample rate and protocol settings), tool_capture (the tool starts an allow-listed receive-only capture tool, dumpcap, tshark, whsniff for CC2531 Zigbee sniffers or zbdump, with your arguments and analyzes the capture), rtl_433_udp (run rtl_433 -F syslog:127.0.0.1:1433 and every decoded RF device is recorded) and watch_folder.

Settings: baud, bytesize, parity (N, E, O), stopbits, timeout, seconds (listen time), units (Modbus unit addresses, for example 1-3), read_registers and registers, address (HART polling address), link_address and addr_size (IEC 101), udp_port (rtl_433), folder and pattern (watch_folder), nodes (CANopen), opt_in, pgns (J1939 PGNs to request), bauds, parities, unit_range, protocols and listen_seconds (serial_scan), sel_commands, source_ip, capture_filter, snaplen, frequency, gain, sample_rate, rtl_protocols, tool and args. The Devices page shows the settings each role uses with their defaults; Settings on a linked device (console: link set &lt;id> k=v,...) changes them.

Run linked devices from the Devices page (type I AM AUTHORIZED), with 'runlink' in the console, or with --device-link and --authorize in a batch run. Results, identities and findings appear on the Dashboard, Assets and in reports like any scan. Links (never credentials) are saved in the project database.

Permissions: on Linux add your user to the dialout group for serial ports (sudo usermod -aG dialout $USER, then sign in again); live capture needs dumpcap with capture permission. On macOS use the /dev/cu.* device. On Windows use the COM port name (COM3). Raw Ethernet: macOS needs administrator rights or Wireshark's ChmodBPF; Windows needs Npcap.

### Step 4 - Review and classify
Dashboard: key numbers, Pass / Fail across all requirement sources, live operations, the activity feed and metrics charts (findings by severity, technical checks by evidence source, requirement results by source, findings by asset, STIG and benchmark rules by asset, remediation status, assets by kind, kill chain steps, traffic flags, and open findings across saved runs). Click any number, row or bar to drill into what is behind it. Assets: filter by kind, 62443-4-2 component type (EDR, HDR, NDR, SAR), zone, label, protocol or source; open an asset to see identity, services, likely products (confirm on the device), every technical check on it with Pass or Fail and its evidence, findings with why-it-matters and fix text, its attack tree and every raw result.

Set or correct an asset's kind, component type, zone and label. Your classification always wins over automatic inference.

Maps: network map; data flow map (L0-L5); the asset, protocol and MITRE EMB3D mind map; the SANS ICS Cyber Kill Chain view; and an attack path diagram per asset.

Attack path diagrams (Maps page, Attack paths tab; reports; console 'asset &lt;host>'): for each asset, a left-to-right diagram from the entry point (the exposed service) through each finding to the MITRE ATT&CK for ICS techniques it enables, laid out in ATT&CK for ICS tactic order (Initial Access, Execution, Persistence, Privilege Escalation, Evasion, Discovery, Lateral Movement, Collection, Command and Control, Inhibit Response Function, Impair Process Control, Impact). Techniques are shown as ID and full name, from MITRE ATT&CK for ICS v20.1. The PDF report draws the same diagram top to bottom so it fits the page.

MITRE EMB3D in the mind map: each embedded or network asset branches to its protocols and to the MITRE EMB3D device property IDs (PIDs), grouped by type (Hardware, System Software, Application Software, Networking), that the collected evidence shows; a table under the mind map gives each PID's name, type and basis, with the basis for each (for example a Modbus or S7 service, a web server, firmware identified, a debug or engineering service). Properties are listed in a table under the mind map in reports and in the console 'asset &lt;host>' view. Confirm each property on the device: they come from what was observed, not from the product's full design.

### Full inventory (optional inventory details)
The Inventory page lists every scanned asset plus assets known only from your own inventory documents (documented only). Recording inventory details is optional: nothing else in the tool needs them.

The fields follow the ICS inventory spreadsheet in the repository's Testing_Assessment_Checklists_Templates folder, in its column order: device location (identifier, site, facility, floor, room, location in room, enclosure, UPS power), control system (architecture level, control system type, system or loop, equipment controlled), hardware, operating system, platform, sole or upstream connectivity, second or downstream connectivity, other connectivity (upstream device, hostname, LAN type), device hardening and comments.

ReadOnlyEnum adds an Architecture, conduits and connections group after the spreadsheet's own columns: component type (EDR, HDR, NDR or SAR), interfaces, conduit types, all protocols, downstream components and connected components.

Where you have not typed a value, the field shows what ReadOnlyEnum read from the device or the traffic, marked (from scan) and shown in italics: host name, MAC, network address, manufacturer, model, serial, firmware or OS version, device type, protocols, interfaces (Ethernet / IP with the open ports; serial, CAN, Bluetooth, IEEE 802.15.4, Z-Wave and other radios from the target type), conduit types (routable IP, non-routable Layer 2 Ethernet, serial, fieldbus, wireless, remote access), component type from the classification, connected components from the traffic, and upstream and downstream components from the traffic and the architecture levels.

Architecture levels from the scan are the typical level for the asset kind (for example L0 field devices, L1 controllers, drives, meters and relays, L2 HMIs and engineering workstations); conduit types and upstream or downstream components are suggestions too. Confirm them and type the real values: a typed value always wins.

Edit details in an asset's drawer (Inventory details panel; empty fields show the scan's value) or click a row on the Inventory page. Add a documented asset with Add a documented asset (by network address, MAC, host name or identifier). Setting the component type of a scanned asset also sets its classification.

Import an existing inventory spreadsheet (XLSX or CSV laid out like the template, including files exported by ReadOnlyEnum) on the Import page. Each row is matched to a scanned asset by the ReadOnlyEnum asset column, then network address, MAC address, host name or identifier; rows that match nothing become documented-only assets. Only non-empty cells are imported, values identical to what the scan already reads stay marked from scan, and every change is in the audit log. Expected-state inventory CSV and JSON files (ip and host columns) still import as before.

Export: Export inventory on the Inventory page writes XLSX and CSV with every field in the spreadsheet's column order, then ReadOnlyEnum's own columns (asset, seen by, asset kind, zone, label, findings). On the Reports page the Full asset inventory section, the Full inventory data table and the inventory JSON part are options, off by default; the section adds a summary table, the data flow map with its flow table, and each asset's recorded fields.

Inventory details are saved in the project database (inventory_details table), not in a run, so they stay across runs; open a project database first.

Console: inventory [filter], inventory &lt;asset> (all fields and the fingerprint), inventory set &lt;asset> field=value ..., inventory fields, inventory flows.

### Maps: data flow, component icons, fingerprints and interaction
Network map and Data flow (L0-L5) show direction: arrows point from sender to receiver, and two arrowheads mean traffic was seen both ways (traffic is recorded per direction from captures and scans).

Data flow (L0-L5) places each component in its architecture level row (L5 enterprise, L4 business, L3.5 industrial DMZ, L3 site operations, L2 supervisory, L1 basic control, L0 process / field, and Level not set). Lines are labeled with protocols; dashed lines are upstream or downstream links you documented that were not seen in traffic, and a dashed ring is a documented-only component. A Flows table under the map lists each flow with levels, direction, protocols, ports, interfaces, conduit types and basis.

Component icons: each node shows an icon for its component type - PLC / controller, safety controller (SIS), DCS controller, RTU, protective relay / IED, VFD / drive, meter, I/O module / adapter, sensor / transmitter / actuator, HMI, engineering workstation, host, SCADA / historian server, software application, protocol gateway, switch, router, firewall, wireless access point, IoT device, UPS, generator, building controller, cloud service, or not yet classified. The icon comes from the asset's classification when it is specific, otherwise from the inventory text (device type, sub-type, function, control system type, product line, model, platform, equipment controlled) and the device's fingerprint (identity read from it and the best product match), otherwise from the component type. Correct the classification or the device type to change it.

Fingerprints: under each identified component is a short fingerprint (vendor, model and firmware or version); hover a component for the full fingerprint - vendor, model, firmware, OS, serial, MAC, device type, the protocol that identified it, the sources that saw it, the best product match with its score and reasons, the classification and its source, the identity fields read from the device, and its protocols. Product matches come from port and response matching: confirm identity from the device itself.

Interaction (web interface): drag the background to pan, scroll or use + and - to zoom, drag a component to move it (its flows follow), and click a component to open it (documented-only components open the inventory editor). Show: turns detail layers on and off - names, type and interface, fingerprints, protocol labels, documented flows, level bands, legend and notes. Click a legend entry to hide or show that component type and its flows. Save layout keeps positions, zoom, layers and hidden types in the project database; Reset layout returns to the automatic layout.

Reports carry the same maps without the interactive controls; DOCX and PDF reports use the tables under each map.

### Step 5 - Gap analysis
How Pass and Fail work: each technical check runs on an asset from a scan, a configuration read, an imported configuration file, a log or a capture. Fail = the check observed the condition (it becomes a finding, with its evidence). Pass = the check ran on that asset and did not observe it, with what it read (for example the configuration line that is present, or the file and lines it searched). A check passes only when the read that tests it actually ran; analyzers that infer from other data never create a Pass on their own. A requirement is Fail on an asset if any of its checks failed there, Pass if its checks ran there and none failed, and Not tested if none ran.

Requirements page (console 'coverage'): every 62443-3-3 SR, 62443-4-2 CR and EDR/HDR/NDR/SAR requirement and PLC Top 20 practice with Pass, Fail or Not tested and the assets it failed or passed on. Click a requirement to see its result on each asset, the checks behind it with their evidence, the assets not tested, the equivalent requirements in every other source, and your comments (console: requirement &lt;source> &lt;id>).

Laws, regulations, standards and guidance (Requirements page, laws tab; console 'coverage laws'): every clause of 60 sources (2,304 clauses: NIST, NERC CIP, TSA, USCG, CRA, EN 303 645, EN 18031, NIS2, IEC 62443 parts, IACS, sector rules and others) is classed Technical (Pass or Fail from technical data), Partial (Pass or Fail of the technical part only; the rest needs documents, interviews or observation) or Procedural (not evaluated), with clause IDs and official names only. NIST SP 800-53 and SP 800-82 controls also take the DISA STIG rules mapped to them through DISA Control Correlation Identifiers (CCIs).

Cross-map page (console 'crossmap'): the combined requirements cross-mapping. Each technical check, its Pass / Fail per asset, and every requirement it maps to in every source side by side: 62443-3-3, 62443-4-2, PLC Top 20, NIST SP 800-53 (directly and through DISA CCIs), every other law, regulation and standard, and the DISA STIG and benchmark rules evaluated. Choose which sources show as columns; click an asset to open that check's evidence. Requirements that share a check are equivalent for technical evidence.

Technical checks per asset (console 'checks [host] [fail|pass]'): every check that ran, with its result and evidence; the same list is in each asset's page and in the reports.

DISA STIGs: when you import a Cisco IOS/IOS-XE, IOS XR, NX-OS, ASA, Arista EOS, Junos (EX, SRX, router), FortiOS, Dell OS10, RUCKUS ICX, HPE Comware, Nokia SR OS, HPE Aruba AOS or F5 BIG-IP configuration, or a PostgreSQL, MySQL, MongoDB, NGINX or Apache server configuration file, every rule of the matching DISA STIGs is listed for that device. Built-in checks give Pass or Fail with the configuration lines and line numbers, the block they are in, the values found (for example the syslog servers counted) and, for per-port settings, which access ports have the setting and which do not; server configuration checks show each setting's value and line, or say the setting is not in the file and the server default applies. Other technical rules are Manual, shown with the related configuration lines for review; procedural rules are listed and never flagged. Each rule lists the NIST SP 800-53 controls it maps to through DISA CCIs (Requirements page, DISA STIG tab; console 'coverage stig'). On this computer, the OS STIG rules are linked to the built-in host checks with the values they measured.

Benchmarks: import DISA STIG SCAP benchmarks, SCAP Security Guide content or CIS content you are licensed to use. Automated configuration rules are evaluated (Pass/Fail); procedural rules are listed as Manual and never flagged; rules needing data the tool cannot read are Not evaluated.

Blind spots lists assets seen only passively, unclassified assets, protocols assumed from a port number, unidentified open ports, expected assets not seen and checks not evaluated.

### Step 6 - Drift, assumptions and remediation
Save each run to the project database. Mark one run as the baseline; later runs are compared automatically (new or missing assets and services, firmware or identity changes, findings opened and closed).

Import an expected-state inventory to validate assumptions: every difference (unexpected ports, wrong firmware, assets not in the inventory) is flagged.

Findings: click a finding for its full technical evidence (lines, values, frames, raw result), the requirements it maps to in every source, remediation updates and comments. Set status In progress, Remediated, Risk accepted or False positive with owner, due date and a note; every update is kept in the remediation history (console: remediate &lt;key> &lt;status> [owner] [due] [note], evidence &lt;key>). A later run moves Remediated to Verified only when the issue is no longer observed; if it is still there, it is reopened. A false positive is left out of Fail results.

### Step 7 - Report and share
Reports page or 'report &lt;formats>': HTML, Markdown, text, JSON, CSV and XLSX (metrics, punch list, findings and evidence, remediation history, 62443 and PLC Top 20 results, laws and standards results, STIG and benchmark rules, cross-mapping, traceability matrix, check results, assets, device configuration, traffic flags, analyst comments, raw results), PDF and DOCX, with a SHA-256 manifest. Nothing is truncated.

Report builder (Reports page): choose which sections go in and their order; set the title, subtitle, author and organization; write your own executive summary (before, after or instead of the generated one) and your analysis for any section; add remediation updates and comments in place; choose full or one-line evidence, whether Pass evidence is shown, how findings are grouped (severity, asset or evidence source), charts, page size and orientation, which laws and standards to include, which CSV files and Excel sheets to write and what the JSON holds; and limit by minimum severity, asset kinds or assets. Save the choices as a named report profile in the project.

Preview: before you generate, see exactly what each format will look like with your choices: PDF pages, the Word document (read back from the generated file), the Excel workbook with its sheets and charts, HTML, Markdown, CSV, JSON and text.

Report sections: executive summary, metrics and charts, scope and purpose, punch list, findings with technical evidence, technical check results per asset, remediation status and history, requirement results (62443 and PLC Top 20), laws, regulations, standards and guidance, DISA STIG and benchmark results, the combined cross-mapping, a traceability matrix (requirement, asset, result, evidence), safety systems, device configuration, observations (inventory, maps, kill chain, attack trees), traffic flags, blind spots, drift and the detailed technical appendix. Charts are native in Word and Excel and drawn in PDF and HTML.

Console and command line: 'comment finding &lt;key> &lt;text>' or 'comment requirement "&lt;source>|&lt;id>" &lt;text>'; 'report all --profile &lt;name>' or '--config &lt;file.json>'; on the command line --report-profile &lt;name> or --report-config &lt;file.json>.

Optional protection: encrypt exports with a password, generated passphrase or PIN (8+ digits), and/or post-quantum recipient keys (ML-KEM-768 + X25519). A recovery key is shown once for the whole export set. Encrypted exports are built in memory, so no plaintext copy is written.

### Integrations
Outbound webhook (JSON, optional HMAC-SHA256 signature in X-ROE-Signature), syslog (RFC 5424 over UDP, TCP or TLS), the local REST API (/api/v1/... with the X-ROE-Token header) and file exports (CSV, JSON, XLSX).

### Data protection and privacy
Credentials, keys, tokens, community strings and password hashes are masked before anything is printed, stored, reported or sent; a finding records that a secret was present. Files are written readable only by you (Linux and macOS).

The web interface listens on 127.0.0.1 only and needs the session token. The project database is always used; encrypting it, encrypting exports, classification labels and export destinations are optional and off by default.

### Troubleshooting and FAQ
A requirement shows Not tested: no check for it ran on that asset. Run the module that reads it, or import the device's configuration, capture or logs. A check passes only when the read that tests it ran (for example the OPC UA logging check needs the server configuration read). Blind spots lists checks not evaluated.

A finding is wrong: set it to False positive with a note (finding drawer, Reports page or 'remediate &lt;key> false_positive'). It is left out of Fail results and the history is kept.

I fixed something but it is open again: a later run still observed the issue, so it was reopened. Check the evidence in the new run. Verified is set only by a later run that no longer observes the issue.

Serial gateways or slow devices time out: use a timeout of 10 seconds or more (--timeout 10 or 'set timeout 10'), fewer threads and a longer delay.

A safety controller was not read: check that safety reads are on (the default) and the asset is classified correctly. TriStation uses UDP 1502 (select the tristation module); CIP Safety devices answer on TCP 44818 (select the cip_safety module).

Some host checks say Not evaluated: they would need administrator or root rights. They are listed so they are visible gaps.

The launcher says Python was not found: install Python 3.8 or later from python.org (on Windows tick 'Add python.exe to PATH'; on Linux use your package manager), then double-click the launcher again.

Double-clicking the launcher does nothing: keep it in the same folder as ReadOnlyEnumv4.py. Windows: if SmartScreen asks, choose More info, then Run anyway. macOS: the first time, right-click it and choose Open; if macOS says you do not have permission, download the repository ZIP instead of the single file, or run chmod +x ReadOnlyEnum_macOS.command once. Linux: allow it to run as a program (file Properties, Permissions) or run bash ReadOnlyEnum_Linux.sh.

The browser did not open: open the session link printed in the launcher or terminal window. If port 8765 is taken, the tool uses the next free port and prints it; --port &lt;n> chooses one.

The web interface stopped: the launcher or terminal window was closed. Start it again; your work is in the project database and the latest run loads automatically.

The encrypted database will not open: --encrypt-db needs Python 3.11 or later.

Reports are very large: use one-line evidence, turn off Pass evidence, limit by minimum severity, kinds or assets, and leave out the traceability matrix and raw results tables.

Where are my reports: in the output folder (default ReadOnlyEnum_Results/). The Reports page lists the files written.

SNMPv3 says No answer: SNMP agents drop requests they cannot authenticate or decrypt without replying. Check the user name, both passwords, the authentication and privacy protocols and, if the agent uses one, the context name (cred field context).

A custom read was refused: the reason names the function that was refused (for example 'Modbus function 6 writes, diagnoses or controls'). Only read functions are sent. For a protocol the tool does not recognize, tick 'unknown protocol: I am responsible' only if you have verified the request is a read.

A serial device does not answer: check the port name, baud rate, parity and stop bits against the device settings, use a longer timeout, and on Linux check that your user is in the dialout group. RS-485 adapters may need the correct termination and A/B wiring.

My accounts are gone after a restart: by design. Accounts are kept in memory for the session only. Use --cred-file with env:NAME values to load them again without writing passwords to disk.

Is anything sent outside my computer: only what you configure (export destinations, webhook, syslog, optional AI analysis). All are off by default, and secrets are masked first.

Does a product match mean the device is that product: no. Product matches are labeled 'confirm on the device'.

## Safety

ReadOnlyEnum sends only identification, status and configuration read requests and never writes, sends control commands, logs in with guessed passwords or exploits. Even read-only traffic can affect fragile devices: get written authorization, coordinate with operations, start with one host and the safe profile, prefer passive sources for production OT, and follow your rules of engagement. Findings are decision support from read-only observation; confirm them on the devices before acting.

## License

Copyright (c) 2026 Isiah Jones. Licensed under the GNU General Public License v3.0 (GPL-3.0). The CIP vendor and device-type names are the ODVA assigned numbers as published in the Wireshark CIP dissector (GPL-2.0-or-later). DISA STIG rule IDs, STIG IDs, severities and titles come from the DISA STIG Library public release (U.S. Government work); the CCI to NIST SP 800-53 Rev. 5 references come from the DISA CCI List (U.S. Government work) as distributed in MITRE heimdall2 (Apache-2.0). The TriStation field layout and command numbers follow the public TriStation Wireshark dissector by Nozomi Networks (BSD-3-Clause); ReadOnlyEnum's decoder is its own code. The Bluetooth service, characteristic and descriptor names, company identifiers and appearance values come from the Nordic Semiconductor Bluetooth Numbers Database (github.com/NordicSemiconductor/bluetooth-numbers-database), Copyright (c) 2019 - 2020, Nordic Semiconductor ASA, BSD-3-Clause; its license text is reproduced in ReadOnlyEnumv4.py, section 16b-9.
