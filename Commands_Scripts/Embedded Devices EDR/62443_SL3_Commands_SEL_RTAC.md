# SEL RTAC (Real-Time Automation Controller) - 62443-3-3 / 4-2 SL-3 read-only command reference (EDR)

Read-only command reference mapping each applicable ISA/IEC 62443-3-3 SR and 62443-4-2 CR / EDR requirement to the **SEL RTAC** read-only commands/evidence that support it, at SL-3. Nothing on the device is changed.

> **Platform notes.** The SEL RTAC is a hardened Linux automation controller. **Its command line is a Linux shell (over SSH, where enabled), so the OS layer is covered by the Linux (HDR) reference - this sheet does not duplicate those commands.** The RTAC-specific security configuration (users, roles, access points, protocol gateways, SER, Syslog, certificates) lives in the RTAC project and is captured read-only with AcSELerator RTAC (SEL-5033) and the web HMI. Lines beginning with `#` are capture instructions, not shell commands. Do not download, change settings, or restart during V&V.

## Connect and start the session record

Work from a logged terminal session. Capture everything to one transcript; the transcript plus the settings/project export is the evidence for this device.

**Access:** SSH to the RTAC management IP where the SSH shell is enabled; otherwise the web HMI and AcSELerator RTAC (SEL-5033). Covers SEL-3505/3530/3555/3350/3355.
- PuTTY Serial: set the COM port and the relay's bps, 8 data bits, None parity, 1 stop bit, Flow control None. PuTTY SSH/Telnet: Host = the management IP. Prefer SSH; avoid Telnet where SSH exists.
- Turn on logging first: PuTTY - Session - Logging - "All session output" with the file name from the convention below.

**At the prompt (read-only):** Connect over SSH (where the shell is enabled), start the session log, and capture identity and OS up front; use the Linux (HDR) reference for the full OS-layer reads:

```text
# SSH to the RTAC (if the shell is enabled):
id
cat /etc/os-release
# then use the Linux (HDR) reference for the OS-layer read-only commands
```

## Read-only and evidence handling

- Every step here only reads identity, status, settings or logs; nothing on the device is changed.
- Capture read-only only: open the RTAC project as a copy, view the web HMI, and run read-only Linux commands over SSH. Do not download to the device, change settings, or restart.
- Lines starting with `#` are capture instructions (what to collect from AcSELerator/web HMI), not shell commands.
- Settings/reports/logs contain operational and, on cyber firmware, user data. Treat the transcript and any export as sensitive: store only on the encrypted evidence share, follow the project retention/classification policy, and never email in cleartext.
- Do not save device/relay passwords in PuTTY/SecureCRT/tool profiles.
- SHA-256 every saved file at collection (the session transcript, the settings/project export, and any event/SER reports).

**Evidence naming**
- Session transcript: `<site>_<zone>_<assetTag>_SEL_<model>_<port-or-IP>_<YYYYMMDD-HHMM>_<testerInitials>.log`
- Settings/project export (read-only): the AcSELerator QuickSet settings file (relay) or AcSELerator RTAC project (RTAC).

## FR 1 - Identification & Authentication Control (IAC)

### SR/CR 1.1 - Human user identification & authentication

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the user accounts and the authentication source (local / LDAP / RADIUS)
# SSH shell (if enabled): getent passwd
```

The RTAC's own CLI is a Linux shell reached over SSH (where enabled). For the OS layer, use the Linux (HDR) reference; the RTAC-specific user/role and LDAP/RADIUS configuration lives in the RTAC project and is captured read-only with AcSELerator RTAC (SEL-5033).

### SR/CR 1.2 - Software process & device identification & authentication

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the device/client connections and protocol-peer identity (certificates / keys)
```

### SR/CR 1.3 - Account management

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the account list, roles and LDAP/RADIUS server configuration
```

### SR/CR 1.4 - Identifier management

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the unique user names / identifiers
```

### SR/CR 1.5 - Authenticator management

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the password policy and authenticator settings
# SSH shell (if enabled): sudo sshd -T
```

### SR 1.6 - Wireless access management

```text
# N/A - the RTAC has no wireless interface
```

N/A - no wireless interface.

### SR/CR 1.7 - Strength of password-based authentication

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the password-strength policy (length, complexity, history, expiry)
```

### SR/CR 1.8 - Public key infrastructure (PKI) certificates

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the TLS/SSH certificates and trust configuration
```

### SR/CR 1.9 - Strength of public key authentication

```text
# SSH shell (if enabled): sudo sshd -T
# SSH shell (if enabled): ls -l /etc/ssh/ssh_host_*_key.pub
```

### SR/CR 1.10 - Authenticator feedback

```text
# Authenticator feedback is fixed (masked entry) - note
```

### SR/CR 1.11 - Unsuccessful login attempts

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the account-lockout / failed-attempt settings
```

### SR/CR 1.12 - System use notification

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture / RTAC web HMI (view only): capture the login banner (system-use notification)
```

### SR 1.13 - Access via untrusted networks

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the enabled access points/services (SSH vs Telnet/HTTP, allowed source IPs)
# SSH shell (if enabled): ss -tulpn
```

SL-3 wants SSH only with restricted source IPs and Telnet/HTTP off; capture the enabled access points from the project and confirm listeners over SSH.

### CR 1.14 - Strength of symmetric key authentication

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture any keyed/pre-shared-key protocol configuration
```

## FR 2 - Use Control (UC)

### SR/CR 2.1 - Authorization enforcement

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the role-to-permission mapping and per-access-point authorization
```

### SR/CR 2.2 - Wireless use control

```text
# N/A - no wireless
```

### SR 2.3 - Use control for portable & mobile devices

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture USB/SD and removable-media settings
# SSH shell (if enabled): lsblk
```

### SR/EDR 2.4 - Mobile code

```text
# N/A - the RTAC runs SEL-signed firmware; no general-purpose mobile code
```

### SR/CR 2.5 - Session lock

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture / RTAC web HMI (view only): capture the session idle-timeout
```

### SR/CR 2.6 - Remote session termination

```text
# RTAC web HMI (view only): capture active sessions and the session-timeout
# SSH shell (if enabled): who
```

### SR/CR 2.7 - Concurrent session control

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the maximum concurrent connections
```

### SR/CR 2.8 - Auditable events

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the SER / security-event logging configuration
# SSH shell (if enabled): see the Linux (HDR) reference for journald/syslog
```

### SR/CR 2.9 - Audit storage capacity

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the log/SER storage capacity and retention
```

### SR/CR 2.10 - Response to audit processing failures

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the behavior on logging failure and the Syslog targets
```

### SR/CR 2.11 - Timestamps

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture / RTAC web HMI (view only): capture the time source (IRIG-B / NTP / PTP)
# SSH shell (if enabled): timedatectl
```

### SR/CR 2.12 - Non-repudiation

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the SER / audit configuration that records user actions
```

### EDR 2.13 - Use of physical diagnostic & test interfaces

```text
# RTAC web HMI (view only): capture the enabled physical ports/console; inspect and photograph the front panel/ports
```

Physical/diagnostic interfaces are inspected and photographed; the RTAC's console/USB state is in the project/web HMI.

## FR 3 - System Integrity (SI)

### SR/CR 3.1 - Communication integrity

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture encrypted-protocol and management settings (TLS/SSH vs cleartext)
```

### SR/EDR 3.2 - Malicious code protection

```text
# N/A - SEL-signed firmware; integrity via signed updates and self-tests
```

### SR/CR 3.3 - Security functionality verification

```text
# RTAC web HMI (view only): capture the device diagnostics / self-test status
# SSH shell (if enabled): see the Linux (HDR) reference
```

The RTAC runs SEL-signed firmware with device self-tests; record the firmware version and self-test/diagnostic state.

### SR/CR 3.4 - Software & information integrity

```text
# RTAC web HMI (view only): capture the firmware version and signed-image state
```

### SR/CR 3.5 - Input validation

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture protocol input/mapping validation settings
```

### SR/CR 3.6 - Deterministic output

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the automation logic (deterministic by design) - note
```

### SR/CR 3.7 - Error handling

```text
# RTAC web HMI (view only): capture diagnostics / error state
# SSH shell (if enabled): see the Linux (HDR) reference for logs
```

### SR/CR 3.8 - Session integrity

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture management-session protection (SSH/TLS)
```

### SR/CR 3.9 - Protection of audit information

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture who can clear logs (role-gated) and off-box Syslog
```

### EDR 3.10 - Support for updates

```text
# RTAC web HMI (view only): capture the firmware version; SEL-signed updates via AcSELerator (do not update during V&V)
```

### EDR 3.11 - Physical tamper resistance & detection

```text
# Tamper evidence is physical: enclosure seals, ports, front panel - inspect and photograph
```

### EDR 3.12 - Provisioning product supplier roots of trust

```text
# RTAC web HMI (view only): capture the firmware/signature state (SEL supplier root of trust - vendor-provided)
```

### EDR 3.13 - Provisioning asset owner roots of trust

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture owner-provisioned TLS/SSH certificates
```

### EDR 3.14 - Integrity of the boot process

```text
# RTAC web HMI (view only): capture secure/trusted boot state (vendor claim - confirm with SEL)
```

## FR 4 - Data Confidentiality (DC)

### SR/CR 4.1 - Information confidentiality

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture encrypted management/protocols (TLS/SSH)
```

### SR/CR 4.2 - Information persistence

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture what is stored on the device; secure-erase at decommission (do not perform)
```

### SR/CR 4.3 - Use of cryptography

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the cryptography in use (TLS/SSH ciphers, certificates)
```

## FR 5 - Restricted Data Flow (RDF)

### SR/CR 5.1 - Network segmentation

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the network interfaces/zones and per-interface access points
# SSH shell (if enabled): ip -br addr
```

### SR 5.2 - Zone boundary protection

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture any firewall/access-point source restrictions; the primary boundary is the upstream NDR
```

The RTAC is an endpoint/gateway; zone-boundary enforcement is the upstream NDR. Capture any device access-point restrictions for context.

### SR 5.3 - General-purpose person-to-person communication restrictions

```text
# N/A - no general-purpose person-to-person communication
```

### SR 5.4 - Application partitioning

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the running tasks/containers (RTAC hosts automation logic, not general apps)
```

## FR 6 - Timely Response to Events (TRE)

### SR/CR 6.1 - Audit log accessibility

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture / RTAC web HMI (view only): capture SER and the security-event log; export for review
```

### SR/CR 6.2 - Continuous monitoring

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture Syslog/SNMP forwarding and monitoring
# SSH shell (if enabled): see the Linux (HDR) reference
```

## FR 7 - Resource Availability (RA)

### SR/CR 7.1 - Denial of service protection

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture connection limits / rate controls on the access points
```

### SR/CR 7.2 - Resource management

```text
# RTAC web HMI (view only): capture CPU/memory/health diagnostics
# SSH shell (if enabled): see the Linux (HDR) reference
```

### SR/CR 7.3 - Control system backup

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture export the RTAC project (the configuration backup)
```

The exported RTAC project is the configuration backup and the authoritative source for the account/role/access-point/protocol settings referenced throughout this sheet.

### SR/CR 7.4 - Control system recovery & reconstitution

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture the project/firmware recovery state (restore not performed during V&V)
```

### SR 7.5 - Emergency power

```text
# RTAC web HMI (view only): capture power-supply (dual-supply option) status; emergency power is a facility control
```

### SR/CR 7.6 - Network & security configuration settings

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture export the full RTAC project and diff against a known-good baseline
```

Capture the full project and diff against a known-good baseline; the Linux (HDR) reference covers the OS-layer settings over SSH.

### SR/CR 7.7 - Least functionality

```text
# AcSELerator RTAC (SEL-5033): open a copy of the device project (read-only) and capture enabled protocols/services/access points - disable unused
# SSH shell (if enabled): ss -tulpn
```

### SR/CR 7.8 - Control system component inventory

```text
# RTAC web HMI (view only): capture model, serial, firmware and installed protocol/driver inventory
```
