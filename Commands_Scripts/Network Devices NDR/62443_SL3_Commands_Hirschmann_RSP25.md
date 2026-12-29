# Hirschmann RSP25 (HiOS) - 62443-3-3 / 4-2 SL-3 read-only command reference (NDR)

Read-only CLI command reference mapping each applicable ISA/IEC 62443-3-3 SR and 62443-4-2 CR / NDR requirement to the **Hirschmann RSP25** (HiOS) commands that collect evidence for it, at SL-3. Every command only reads configuration, state or logs; nothing on the device is changed.

- **Platform / OS:** HiOS
- **Management:** SSH and local/AAA console; HTTPS/web where enabled

> **Platform notes.** HiOS industrial switch. Read-only `show` commands only; `cli numlines 0` disables paging. HiOS has no Cisco-style `| include` filter - rows that read a specific setting use `show running-config` and name the section to inspect. Confirm MACsec support for the specific RSP model/firmware; `show security-status all` is HiOS's own security self-assessment and is a fast way to flag Telnet/HTTP/SNMPv1 and default/weak credentials.

## Connect and start the session record

Work from a logged terminal session. Capture everything to one transcript; the transcript plus a configuration export is the evidence for this device.

**Physical console (preferred for first contact and out-of-band access):** V.24 serial console (9600 8-N-1) via the supplied cable; SSH for in-band management.
- PuTTY: Session - Serial, set the COM port, Speed 9600, Data bits 8, Parity None, Stop bits 1, Flow control None.

**SSH (in-band management):**
- PuTTY: Session - SSH, Host = the management IP, Port 22. SSH only; do not use Telnet.
- Turn on logging first: PuTTY - Session - Logging - "All session output" with the file name from the convention below. SecureCRT: File - Log Session.

**At the prompt (read-only session setup):** disable paging, then capture identity, configuration and time in this order: Everything here is a read-only `show`; do not enter `configure`. `cli numlines 0` only disables output paging.

```text
enable
cli numlines 0
show system info
show running-config
show ntp client-status
show security-status all
```

This ordered baseline establishes the model, software/firmware, hardware inventory, full configuration and time source up front. The requirement sections below drill into the specific settings.

## Read-only and evidence handling

- Every command here only reads configuration, state or logs. **Verification uses `show` / `show configuration` commands - never configuration commands.** Do not enter configuration mode, commit, request, copy, delete, clear, restart, or zeroize during V&V.
- The full configuration and some logs contain community strings, keys and user data. Treat the transcript as sensitive: store it only on the encrypted evidence share, follow the project retention / classification policy, and never email it in cleartext.
- Do **not** save device/admin passwords in PuTTY / SecureCRT / tool profiles.
- SHA-256 every saved file at collection (the session transcript and any configuration export).
- A command that returns an error ("unknown command", "syntax error", "Invalid input") is itself evidence that a feature/command is absent on this model/OS - record it; do not retype it as a different command.

**Evidence naming**
- Session transcript: `<site>_<zone>_<assetTag>_<vendor>_<model>_<mgmtIP>_<YYYYMMDD-HHMM>_<testerInitials>.log`
- Configuration export only with site approval and a read-only path.

## FR 1 - Identification & Authentication Control (IAC)

### SR/CR 1.1 - Human user identification & authentication

```text
show users
show authlists
show running-config
```

HiOS: `show users` local accounts and `show authlists` the login authentication lists bound to each access method; the full config confirms `login local`/RADIUS/LDAP rather than a device-wide password.

### SR/CR 1.2 - Software process & device identification & authentication

```text
show dot1x
show port-security
show running-config
```

802.1X supplicant/authenticator and MAC port security for device identity. MACsec availability varies by RSP model/firmware - confirm against the RSP25 HiOS manual; if absent, record N/A.

### SR/CR 1.3 - Account management

```text
show users
show authlists
show radius global
show radius auth servers
show ldap global
```

Accounts plus the RADIUS and LDAP back ends for centralized account management.

### SR/CR 1.4 - Identifier management

```text
show users
```

### SR/CR 1.5 - Authenticator management

```text
show users
show security-status all
show running-config
```

Password storage/policy: `show security-status all` surfaces weak-password and default-credential warnings; the full config holds the password rules.

### SR/NDR 1.6 - Wireless access management

```text
show running-config
```

Wireless access management. Wired RSP switch - expect none; record N/A.

### SR/CR 1.7 - Strength of password-based authentication

```text
show security-status all
show running-config
```

`show security-status all` flags password-strength/default-password status; confirm the minimum-length/policy in the running config.

### SR/CR 1.8 - Public key infrastructure (PKI) certificates

```text
show https
show running-config
```

HTTPS server certificate (`show https`).

### SR/CR 1.9 - Strength of public key authentication

```text
show ssh
show running-config
```

SSH server and host-key settings.

### SR/CR 1.10 - Authenticator feedback

```text
show running-config
```

Authenticator feedback is fixed OS behavior (masked entry) - note; confirm no cleartext echo in the config.

### SR/CR 1.11 - Unsuccessful login attempts

```text
show security-status all
show running-config
```

Login attempt limiting / lockout - `show security-status all` and the login section of the config.

### SR/CR 1.12 - System use notification

```text
show running-config
```

Login banner / system-use notification text in the config.

### SR/NDR 1.13 - Access via untrusted networks

```text
show ssh
show https
show snmp access
show snmp community
show security-status all
show running-config
```

Restrict management to SSH/HTTPS from allowed sources: `show ssh`, `show https`, SNMP access, the restricted-management-access list in the config, and `show security-status all` (which flags Telnet/HTTP/SNMPv1-v2 if enabled).

### CR 1.14 - Strength of symmetric key authentication

```text
show running-config
```

Symmetric-key (MACsec/MKA) auth. Confirm MACsec support on this RSP model; if not supported, record N/A.

## FR 2 - Use Control (UC)

### SR/CR 2.1 - Authorization enforcement

```text
show users
show authlists
show running-config
```

Role/authorization via authlists and per-user access roles in the config.

### SR/CR 2.2 - Wireless use control

```text
show running-config
```

Wireless use control - N/A on a wired switch.

### SR 2.3 - Use control for portable & mobile devices

```text
show running-config
```

Removable media: the Hirschmann AutoConfiguration Adapter (ACA) / USB and whether external-memory auto-load is enabled - read from the config.

### SR/NDR 2.4 - Mobile code

```text
show running-config
```

Mobile code - N/A on a switch.

### SR/CR 2.5 - Session lock

```text
show running-config
```

CLI/web idle timeout (session lock) from the config.

### SR/CR 2.6 - Remote session termination

```text
show users
show running-config
```

Active sessions (`show users`) and timeout settings.

### SR/CR 2.7 - Concurrent session control

```text
show running-config
```

Concurrent-session limits from the config.

### SR/CR 2.8 - Auditable events

```text
show logging syslog
show logging persistent
show logging cli-command
```

HiOS logging: syslog destinations, the persistent (on-box) log, and the CLI-command audit log.

### SR/CR 2.9 - Audit storage capacity

```text
show logging persistent
show running-config
```

Persistent-log capacity/retention from `show logging persistent` and the config.

### SR/CR 2.10 - Response to audit processing failures

```text
show logging persistent
show running-config
```

Behavior when logging fails / persistent-log and syslog targets.

### SR/CR 2.11 - Timestamps

```text
show ntp client-status
show system info
show running-config
```

NTP client status, device clock (`show system info`) and the NTP config.

### SR/CR 2.12 - Non-repudiation

```text
show logging cli-command
show logging syslog
```

Command logging (`show logging cli-command`) and syslog support non-repudiation.

### NDR 2.13 - Use of physical diagnostic & test interfaces

```text
show running-config
show system info
```

Physical diagnostic/test interfaces: V.24 serial console and the ACA/USB slot - confirm state in the config.

## FR 3 - System Integrity (SI)

### SR/CR 3.1 - Communication integrity

```text
show ssh
show https
show snmp access
show running-config
```

Management-plane integrity: SSH/HTTPS/SNMPv3 enabled, Telnet/HTTP/SNMPv1-v2 disabled.

### SR/NDR 3.2 - Malicious code protection

```text
show system info
```

No host AV on a switch - signed firmware is the compensating control; `show system info` gives the firmware version/signing state.

### SR/CR 3.3 - Security functionality verification

```text
show security-status all
show system info
```

`show security-status all` is the device self-assessment of security posture; `show system info` gives the firmware level.

### SR/CR 3.4 - Software & information integrity

```text
show system info
```

Signed-firmware state and version from `show system info`.

### SR/CR 3.5 - Input validation

```text
show running-config
```

Data-plane input validation (DHCP Snooping, Dynamic ARP Inspection, IP Source Guard) - confirm in the config.

### SR/CR 3.6 - Deterministic output

```text
show running-config
```

Deterministic output / auto-disable behavior - read from the config; largely fixed.

### SR/CR 3.7 - Error handling

```text
show logging syslog
```

Error handling via syslog.

### SR/CR 3.8 - Session integrity

```text
show ssh
show https
```

Management-session integrity (SSH/HTTPS).

### SR/CR 3.9 - Protection of audit information

```text
show logging persistent
show logging syslog
show running-config
```

Protect audit data: persistent log plus off-box syslog so records survive; who can clear is role-gated in the config.

### NDR 3.10 - Support for updates

```text
show system info
show running-config
```

Firmware version and the update/backup settings in the config.

### NDR 3.11 - Physical tamper resistance & detection

```text
show system info
```

`show system info` records hardware; tamper evidence is physical (seals, locked enclosure, photos).

### NDR 3.12 - Provisioning product supplier roots of trust

```text
show system info
```

Supplier root of trust: signed firmware (vendor claim - confirm against the Hirschmann security manual).

### NDR 3.13 - Provisioning asset owner roots of trust

```text
show https
show running-config
```

Asset-owner root of trust: owner-provisioned HTTPS/server certificate.

### NDR 3.14 - Integrity of the boot process

```text
show system info
```

Boot integrity / signed firmware at load (`show system info`); secure boot is a vendor claim to confirm.

## FR 4 - Data Confidentiality (DC)

### SR/CR 4.1 - Information confidentiality

```text
show ssh
show https
show snmp access
```

Confidentiality of management traffic: SSH, HTTPS, SNMPv3.

### SR/CR 4.2 - Information persistence

```text
show running-config
```

What is stored in NVM/ACA; secure-erase/zeroize at decommission (physical destroy if none).

### SR/CR 4.3 - Use of cryptography

```text
show ssh
show https
show snmp access
```

Cryptography in use: SSH/TLS and SNMPv3 privacy.

## FR 5 - Restricted Data Flow (RDF)

### SR/CR 5.1 - Network segmentation

```text
show vlan
show running-config
```

VLAN segmentation (`show vlan`) and trunk/port assignment in the config.

### SR/NDR 5.2 - Zone boundary protection

```text
show access-list global
show access-list ip
show access-list mac
```

Boundary enforcement via global/IP/MAC ACLs.

### SR/NDR 5.3 - General-purpose person-to-person communication restrictions

```text
show running-config
```

General-purpose person-to-person comms - none on a switch; N/A.

### SR 5.4 - Application partitioning

```text
show running-config
```

Application partitioning - no hosted apps; N/A.

## FR 6 - Timely Response to Events (TRE)

### SR/CR 6.1 - Audit log accessibility

```text
show logging syslog
show logging persistent
```

Audit records exported to syslog and the persistent log for review.

### SR/CR 6.2 - Continuous monitoring

```text
show logging syslog
show snmp access
show snmp community
show running-config
```

Continuous monitoring: syslog/SNMP targets (and port mirroring, in the config) feeding sensors.

## FR 7 - Resource Availability (RA)

### SR/CR 7.1 - Denial of service protection

```text
show security-status all
show running-config
```

DoS protection: HiOS rate limiter / DoS-protection settings; `show security-status all` flags some. Confirm in the config.

### SR/CR 7.2 - Resource management

```text
show system info
show running-config
```

CPU/memory and resource state from `show system info`.

### SR/CR 7.3 - Control system backup

```text
show running-config
show config
```

The running/stored configuration is the backup; HiOS supports config export to the ACA/external memory - confirm in the config.

### SR/CR 7.4 - Control system recovery & reconstitution

```text
show mrp
show hsr
show prp
show running-config
```

Recovery/redundancy: MRP, HSR and PRP ring state.

### SR 7.5 - Emergency power

```text
show system info
```

Redundant power-supply status from `show system info`; the rest of emergency power is a facility control - N/A at the device.

### SR/CR 7.6 - Network & security configuration settings

```text
show running-config
show config
```

Full effective configuration against a known-good baseline (`show running-config` / `show config`).

### SR/CR 7.7 - Least functionality

```text
show ssh
show https
show snmp access
show running-config
```

Least functionality: which management services are enabled (disable Telnet/HTTP/SNMPv1-v2, unused protocols).

### SR/CR 7.8 - Control system component inventory

```text
show system info
show running-config
```

Inventory: model, serial, firmware (`show system info`) and port/module roster in the config.
