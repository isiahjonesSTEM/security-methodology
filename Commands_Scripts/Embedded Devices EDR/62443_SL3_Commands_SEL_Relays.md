# SEL Protection Relays (ASCII command interface) - 62443-3-3 / 4-2 SL-3 read-only command reference (EDR)

Read-only command reference mapping each applicable ISA/IEC 62443-3-3 SR and 62443-4-2 CR / EDR requirement to the **SEL relay** read-only commands/evidence that support it, at SL-3. Nothing on the device is changed.

> **Platform notes.** Applies across the SEL relay line (e.g. SEL-300/400/700/751/2440 families) - the ASCII command set is largely common, with family/model differences in which `SHO` groups and `MET`/report variants exist (confirm against the specific relay's command summary). **Read-only means Access Level 1 only:** `ACC` reaches Level 1 (viewing and reports). Do NOT enter `2AC`/`2ACCESS` (Level 2 = settings), `BREAKER`/`B` (control), or run `SET`, `CON`, `OPEN`, `CLOSE`, `PULSE`, `GROUP n`, `TRIGGER`, or any clear/reset. First-three-letters abbreviation works (`EVENT` = `EVE`). Classic firmware uses shared per-access-level passwords; cyber/ICS firmware adds named users, LDAP/RADIUS, Syslog and SSH - the full account/security config is confirmed from the AcSELerator QuickSet settings file and the front panel.

## Connect and start the session record

Work from a logged terminal session. Capture everything to one transcript; the transcript plus the settings/project export is the evidence for this device.

**Access:** Front EIA-232 serial port (per the relay's port settings - SEL serial ports are commonly 2400 or 9600 bps, 8 data bits, no parity, 1 stop bit; confirm with `SHO P`). Ethernet models add Telnet/SSH; use SSH where available.
- PuTTY Serial: set the COM port and the relay's bps, 8 data bits, None parity, 1 stop bit, Flow control None. PuTTY SSH/Telnet: Host = the management IP. Prefer SSH; avoid Telnet where SSH exists.
- Turn on logging first: PuTTY - Session - Logging - "All session output" with the file name from the convention below.

**At the prompt (read-only):** Connect, start the session log, then enter Access Level 1 and capture identity, self-test, settings and time in this order. `ACC` prompts for the Level 1 password (viewing only) - this does not change the relay:

```text
ACC
ID
STA
SHO
TIME
```

## Read-only and evidence handling

- Every step here only reads identity, status, settings or logs; nothing on the device is changed.
- **Read-only = Access Level 1 (`ACC`) only.** Never enter `2AC`/`2ACCESS`, `BREAKER`, or run `SET`, `CON`, `OPEN`, `CLOSE`, `PULSE`, `GROUP n`, `TRIGGER`, or any clear/reset - those change settings or operate the relay.
- The main-board access jumper can grant Level 1 without a password; record its state by inspection, do not move it.
- Settings/reports/logs contain operational and, on cyber firmware, user data. Treat the transcript and any export as sensitive: store only on the encrypted evidence share, follow the project retention/classification policy, and never email in cleartext.
- Do not save device/relay passwords in PuTTY/SecureCRT/tool profiles.
- SHA-256 every saved file at collection (the session transcript, the settings/project export, and any event/SER reports).

**Evidence naming**
- Session transcript: `<site>_<zone>_<assetTag>_SEL_<model>_<port-or-IP>_<YYYYMMDD-HHMM>_<testerInitials>.log`
- Settings/project export (read-only): the AcSELerator QuickSet settings file (relay) or AcSELerator RTAC project (RTAC).

## FR 1 - Identification & Authentication Control (IAC)

### SR/CR 1.1 - Human user identification & authentication

```text
ACC
ID
```

Enter Access Level 1 with `ACC`; the relay prompts for a password (observe the challenge). **Classic SEL firmware uses shared per-access-level passwords (Level 1/2/B/P/A/O/C), not named users - record that as a key SL-3 finding.** Cyber-firmware/ICS relays support named users with central account management (LDAP/RADIUS) - confirm which model is in use; full account config comes from the AcSELerator QuickSet / SEL Grid Configurator settings file and the front panel.

### SR/CR 1.2 - Software process & device identification & authentication

```text
SHO P
SHO G
```

Device/peer identity for protocols and inter-device links (DNP3/Modbus/MIRRORED BITS/IEC 61850) from the port (`SHO P`) and global (`SHO G`) settings.

### SR/CR 1.3 - Account management

```text
SHO P
SHO G
```

Account/access configuration. On classic firmware this is the per-level password model; on cyber firmware it is users/roles and LDAP/RADIUS - captured in the settings (`SHO`) and confirmed from the QuickSet settings file / front panel.

### SR/CR 1.4 - Identifier management

```text
SHO P
ID
```

Unique identifiers: relay ID/port users (`SHO P`) and `ID` (FID, part number). Classic firmware has no per-user identifiers - note.

### SR/CR 1.5 - Authenticator management

```text
SHO P
SHO G
```

Authenticator management: password/credential rules in the port/global settings (cyber firmware). Classic firmware has per-level passwords with no policy - note.

### SR 1.6 - Wireless access management

```text
SHO P
```

Wireless access management - N/A on a relay (no wireless); confirm no wireless option in `SHO P`.

### SR/CR 1.7 - Strength of password-based authentication

```text
SHO P
SHO G
```

Password strength rules (length/complexity/expiry) exist only on cyber firmware - read from `SHO P`/`SHO G`; classic firmware has none (compensating: physical/port access control). Confirm against the relay manual.

### SR/CR 1.8 - Public key infrastructure (PKI) certificates

```text
SHO P
```

PKI certificates apply only on relays with TLS/HTTPS/SSH (Ethernet cyber models) - read the relevant port settings; cert management is via AcSELerator. N/A on serial-only relays.

### SR/CR 1.9 - Strength of public key authentication

```text
SHO P
```

SSH public-key settings on Ethernet cyber models (`SHO P`); N/A on serial-only relays.

### SR/CR 1.10 - Authenticator feedback

```text
ACC
```

Authenticator feedback is fixed (password entry is not echoed) - note; nothing to configure.

### SR/CR 1.11 - Unsuccessful login attempts

```text
ACC
SHO G
```

`ACC` with a wrong password: **three unsuccessful Access attempts pulse the ALARM contact closed for one second** (documented) - observe. Cyber firmware adds lockout settings (`SHO G`).

### SR/CR 1.12 - System use notification

```text
SHO T
SHO G
```

System-use/login banner text exists on cyber firmware (`SHO T`/`SHO G`); classic firmware has none - note.

### SR 1.13 - Access via untrusted networks

```text
SHO P
```

Management services reachable over the network: Telnet/web/SSH state in `SHO P`. **Older Ethernet relays default to Telnet and an integrated web server** - record; SL-3 wants SSH only, web/Telnet off, and access restricted by IP where supported.

### CR 1.14 - Strength of symmetric key authentication

```text
SHO P
```

Symmetric-key authentication = keyed protocols (e.g., MIRRORED BITS/keyed messaging) from `SHO P`; N/A where no keyed protocol is used.

## FR 2 - Use Control (UC)

### SR/CR 2.1 - Authorization enforcement

```text
ACC
SHO P
```

Authorization = the access-level model. `ACC` reaches Level 1 (read/reports); Levels 2/B/P/A/O/C gate settings and control. Record the levels and (cyber firmware) role-permission mapping. Do not enter `2AC`/`BREAKER` during V&V.

### SR/CR 2.2 - Wireless use control

```text
SHO P
```

Wireless use control - N/A.

### SR 2.3 - Use control for portable & mobile devices

```text
FIL DIR
```

Portable/mobile media: relays have no removable config media; `FIL DIR` lists the on-relay file store (reports/settings) where supported. Record N/A for removable media.

### SR/EDR 2.4 - Mobile code

```text
ID
```

Mobile code - N/A; the relay runs fixed signed firmware (`ID` gives the FID).

### SR/CR 2.5 - Session lock

```text
SHO P
```

Session lock: serial/Telnet port inactivity timeout in `SHO P`.

### SR/CR 2.6 - Remote session termination

```text
SHO P
```

Remote session termination: port timeout (`SHO P`); `QUIT` drops back to Access Level 0.

### SR/CR 2.7 - Concurrent session control

```text
SHO P
```

Concurrent-session limits: max user/Telnet connections (cyber firmware) from `SHO P`.

### SR/CR 2.8 - Auditable events

```text
SER
HIS
```

Auditable events: the Sequential Events Recorder (`SER`) and event history (`HIS`). Cyber firmware adds a security-event log - confirm.

### SR/CR 2.9 - Audit storage capacity

```text
SER
HIS
```

Audit capacity: SER/`HIS` depth (fixed-size buffers) - record the depth; off-box Syslog (cyber firmware) preserves records.

### SR/CR 2.10 - Response to audit processing failures

```text
STA
SHO P
```

Behavior on logging/self-test failure: `STA` self-test state and the port alarm/Syslog settings (`SHO P`).

### SR/CR 2.11 - Timestamps

```text
TIME
DAT
IRIG
SHO G
```

Time source: `TIME`, `DAT`, `IRIG` (IRIG-B/PTP sync status) and the time settings in `SHO G`.

### SR/CR 2.12 - Non-repudiation

```text
SER
```

Non-repudiation: `SER` records relay events/state changes; on cyber firmware the security-event log records user actions. Classic SER does not tie events to a named user - note.

### EDR 2.13 - Use of physical diagnostic & test interfaces

```text
ID
STA
```

Physical diagnostic/test interfaces: the front EIA-232 port and **the main-board access jumper - with the jumper in place the relay grants Access Level 1 without the password** (a key finding; record the jumper state by inspection/photo). `ID`/`STA` identify the unit; the calibration access level is control-only (do not enter).

## FR 3 - System Integrity (SI)

### SR/CR 3.1 - Communication integrity

```text
SHO P
```

Communication integrity: SSH/TLS vs cleartext Telnet/serial, from `SHO P`.

### SR/EDR 3.2 - Malicious code protection

```text
ID
STA
```

Malicious-code protection - N/A; the relay runs fixed, SEL-signed firmware (`ID` FID, `STA` self-tests are the compensating integrity control).

### SR/CR 3.3 - Security functionality verification

```text
STA
ID
```

Security-functionality verification: the relay runs **continuous self-tests** - `STA` reports the self-test status; `ID` gives the firmware FID/checksum.

### SR/CR 3.4 - Software & information integrity

```text
STA
ID
```

Software integrity: `STA` self-test and the firmware FID (`ID`); SEL firmware is signed - record the FID and verify against SEL's published value.

### SR/CR 3.5 - Input validation

```text
SHO P
```

Input validation of protocol/settings values; relay settings are range-checked. Read protocol config from `SHO P`.

### SR/CR 3.6 - Deterministic output

```text
SHO L
```

Deterministic output: the protection/SELOGIC control scheme (`SHO L`) is deterministic by design - note.

### SR/CR 3.7 - Error handling

```text
STA
SER
```

Error handling: `STA` self-test diagnostics and `SER` events.

### SR/CR 3.8 - Session integrity

```text
SHO P
```

Session integrity on networked management: SSH (`SHO P`).

### SR/CR 3.9 - Protection of audit information

```text
SER
SHO P
```

Protect audit data: `SER` is read-only at Level 1; clearing events needs Level 2 (note). Off-box Syslog (cyber firmware) protects records; port/Syslog settings in `SHO P`.

### EDR 3.10 - Support for updates

```text
ID
STA
```

Supported, authenticated updates: firmware FID/part number (`ID`); SEL firmware updates are signed and applied via AcSELerator/bootloader - note (do not update during V&V).

### EDR 3.11 - Physical tamper resistance & detection

```text
STA
ID
```

Tamper resistance/detection is physical: enclosure seals, the access jumper position, and the front panel - inspect and photograph; `STA`/`ID` record the unit.

### EDR 3.12 - Provisioning product supplier roots of trust

```text
ID
```

Supplier root of trust: SEL-signed firmware (`ID` FID) - vendor-provided; confirm against SEL's published checksum.

### EDR 3.13 - Provisioning asset owner roots of trust

```text
SHO P
```

Asset-owner root of trust: owner-provisioned TLS/SSH certificates on cyber/Ethernet models (`SHO P`); N/A on serial-only relays.

### EDR 3.14 - Integrity of the boot process

```text
STA
ID
```

Boot integrity: SEL signed firmware/bootloader verified at load; `STA` reports self-test/boot health. Secure boot is a vendor claim - confirm with SEL.

## FR 4 - Data Confidentiality (DC)

### SR/CR 4.1 - Information confidentiality

```text
SHO P
```

Confidentiality: encrypted management (SSH/TLS) vs cleartext Telnet/serial, from `SHO P`.

### SR/CR 4.2 - Information persistence

```text
FIL DIR
SHO P
```

Information persistence: settings/reports in NVM (`FIL DIR`, `SHO P`); clearing/erase at decommission is a Level 2 action - note, do not perform.

### SR/CR 4.3 - Use of cryptography

```text
SHO P
```

Cryptography in use: SSH/TLS ciphers on cyber/Ethernet models (`SHO P`); none on serial-only relays - note.

## FR 5 - Restricted Data Flow (RDF)

### SR/CR 5.1 - Network segmentation

```text
SHO P
```

The relay is a single-zone endpoint; capture its port/comms assignment (`SHO P`). Segmentation is enforced by the upstream switch/firewall (NDR).

### SR 5.2 - Zone boundary protection

```text
SHO P
```

Zone boundary protection - N/A at the relay (endpoint); the boundary is the upstream NDR. Record the relay's network settings (`SHO P`) for context.

### SR 5.3 - General-purpose person-to-person communication restrictions

```text
SHO P
```

General-purpose person-to-person comms - none on a relay; N/A.

### SR 5.4 - Application partitioning

```text
ID
```

Application partitioning - N/A; the relay is single-purpose fixed firmware (`ID`).

## FR 6 - Timely Response to Events (TRE)

### SR/CR 6.1 - Audit log accessibility

```text
SER
HIS
EVE
```

Audit records accessible read-only: `SER`, `HIS`, `EVE` (use `EVE n`/`EVE R` for a specific report); compressed `CSTATUS`/`CHISTORY` give checksum-validated machine-readable copies.

### SR/CR 6.2 - Continuous monitoring

```text
STA
SER
```

Continuous monitoring: `STA` self-tests and `SER`; cyber firmware forwards events to Syslog/SNMP (`SHO P`).

## FR 7 - Resource Availability (RA)

### SR/CR 7.1 - Denial of service protection

```text
SHO P
STA
```

DoS considerations: the relay prioritizes protection over comms; capture comms/port settings (`SHO P`) and self-test health (`STA`). Limited device-side controls - note.

### SR/CR 7.2 - Resource management

```text
STA
```

Resource management/health from `STA` (self-test includes power-supply, memory and processing health).

### SR/CR 7.3 - Control system backup

```text
SHO
SHO G
SHO P
SHO L
SHO R
```

Backup: the settings are the backup - capture all groups with `SHO`/`SHO G`/`SHO P`/`SHO L`/`SHO R`; the authoritative backup is the AcSELerator QuickSet settings file (note).

### SR/CR 7.4 - Control system recovery & reconstitution

```text
STA
SHO
```

Recovery/reconstitution: settings restore from the QuickSet file; `STA` confirms healthy operation. Note - restore is a Level 2 action, not performed during V&V.

### SR 7.5 - Emergency power

```text
STA
```

Emergency power: dual/redundant power-supply option - `STA` reports power-supply status; the rest is a facility control (N/A at the device).

### SR/CR 7.6 - Network & security configuration settings

```text
SHO
SHO G
SHO P
SHO L
SHO R
CST
```

Network & security configuration: capture every settings group (`SHO`, `SHO G`, `SHO P`, `SHO L`, `SHO R`) and the compressed configuration (`CST` = `CSTATUS`) against a known-good baseline / the QuickSet settings file.

### SR/CR 7.7 - Least functionality

```text
SHO P
```

Least functionality: enabled protocols and services (Telnet, web, FTP, DNP3, Modbus, IEC 61850, MIRRORED BITS) in `SHO P` - disable what is unused.

### SR/CR 7.8 - Control system component inventory

```text
ID
STA
```

Inventory: `ID` (FID, part/model, serial, config) and `STA` (hardware/self-test).
