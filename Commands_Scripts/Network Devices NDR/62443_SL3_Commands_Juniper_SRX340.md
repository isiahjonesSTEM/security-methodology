# Juniper Networks SRX340 (Junos firewall) - 62443-3-3 / 4-2 SL-3 read-only command reference (NDR)

Read-only CLI command reference mapping each applicable ISA/IEC 62443-3-3 SR and 62443-4-2 CR / NDR requirement to the **Juniper SRX340** (Junos) commands that collect evidence for it, at SL-3. Every command only reads configuration, state or logs; nothing on the device is changed.

- **Platform / OS:** Junos
- **Management:** SSH and local/AAA console; HTTPS/web where enabled

> **Platform notes.** Junos services gateway / firewall (operational mode). Read-only only - do NOT enter configuration mode. Segmentation is the security-zone model and boundary enforcement is security policies + NAT + screens, so this sheet uses SRX security verbs where the EX would use switching verbs. J-Web is the lead remote attack surface (CVE-2023-36844/45/46/47; SRX also CVE-2025-6549).

## Connect and start the session record

Work from a logged terminal session. Capture everything to one transcript; the transcript plus a configuration export is the evidence for this device.

**Physical console (preferred for first contact and out-of-band access):** RJ-45 console port and a USB mini-Type-B console port (9600 8-N-1); SSH for in-band management.
- PuTTY: Session - Serial, set the COM port, Speed 9600, Data bits 8, Parity None, Stop bits 1, Flow control None.

**SSH (in-band management):**
- PuTTY: Session - SSH, Host = the management IP, Port 22. SSH only; do not use Telnet.
- Turn on logging first: PuTTY - Session - Logging - "All session output" with the file name from the convention below. SecureCRT: File - Log Session.

**At the prompt (read-only session setup):** disable paging, then capture identity, configuration and time in this order: Everything here runs in Junos **operational mode**; do not type `configure`. `set cli screen-length 0` / `set cli screen-width 0` are operational-mode display settings and change no device configuration.

```text
set cli screen-length 0
set cli screen-width 0
show version
show chassis hardware
show configuration | display set
show system uptime
show chassis cluster status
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
show system users
show configuration system login
show configuration system authentication-order
```

Junos EX: local users and classes (`show configuration system login`) and the authentication order (local/RADIUS/TACACS+).

### SR/CR 1.2 - Software process & device identification & authentication

```text
show configuration system services
show configuration security ike
```

Device/peer identity on an SRX is primarily the IKE/IPsec peer (pre-shared key or certificate) - capture the IKE config; 802.1X is not the SRX's role.

### SR/CR 1.3 - Account management

```text
show configuration system login
show configuration system authentication-order
show configuration access
```

Login users/classes, the authentication order, and any `access profile` RADIUS/TACACS+.

### SR/CR 1.4 - Identifier management

```text
show configuration system login
```

### SR/CR 1.5 - Authenticator management

```text
show configuration system login
```

Password format (hashing) and policy under `system login`.

### SR/NDR 1.6 - Wireless access management

```text
show configuration | display set | match wlan
```

Wireless access management - N/A on a wired EX; the filter returns nothing.

### SR/CR 1.7 - Strength of password-based authentication

```text
show configuration system login password
```

Password policy: `minimum-length`, `change-type`, character sets under `system login password`.

### SR/CR 1.8 - Public key infrastructure (PKI) certificates

```text
show security pki local-certificate
show security pki ca-certificate
```

Local and CA certificates in the PKI (two separate show commands - do not merge).

### SR/CR 1.9 - Strength of public key authentication

```text
show configuration system services ssh
show configuration system login user
```

SSH service settings and per-user SSH public keys.

### SR/CR 1.10 - Authenticator feedback

```text
show configuration system login
```

### SR/CR 1.11 - Unsuccessful login attempts

```text
show system login lockout
show configuration system login retry-options
```

Account lockout state and `retry-options` (tries, lockout period, backoff).

### SR/CR 1.12 - System use notification

```text
show configuration system login message
show configuration system login announcement
```

Login banner (`message`) and pre-login `announcement`.

### SR/NDR 1.13 - Access via untrusted networks

```text
show configuration system services
show configuration firewall
```

Management services (SSH on, Telnet/J-Web HTTP off) and a loopback firewall filter restricting management by source. **J-Web is the lead remote attack surface (CVE-2023-36844/45/46/47) - disable it or restrict it by host.**

### CR 1.14 - Strength of symmetric key authentication

```text
show security ike security-associations
show configuration security ike
```

Symmetric-key auth = IKE pre-shared keys; capture the IKE SAs and config.

## FR 2 - Use Control (UC)

### SR/CR 2.1 - Authorization enforcement

```text
show configuration system login class
show configuration system login user
```

Login classes and per-user permissions/allow-/deny-commands enforce authorization.

### SR/CR 2.2 - Wireless use control

```text
show configuration | display set | match wlan
```

Wireless use control - N/A.

### SR 2.3 - Use control for portable & mobile devices

```text
show system storage
show configuration system ports
```

Removable media / USB: storage and whether any USB autoinstall path is enabled.

### SR/NDR 2.4 - Mobile code

```text
show configuration | display set | match rest
```

Mobile code / REST API presence - N/A on a switch unless the REST service is enabled.

### SR/CR 2.5 - Session lock

```text
show configuration system login idle-timeout
show configuration cli
```

Idle timeout (session lock) under `system login` / `cli`.

### SR/CR 2.6 - Remote session termination

```text
show system users
show configuration system login idle-timeout
```

Active sessions and idle-timeout for remote termination.

### SR/CR 2.7 - Concurrent session control

```text
show configuration system services
```

Per-service connection limits.

### SR/CR 2.8 - Auditable events

```text
show configuration system syslog
show log messages
```

Syslog configuration (facilities/severities/files) and the message log.

### SR/CR 2.9 - Audit storage capacity

```text
show system storage
show configuration system syslog
```

Storage for logs and the syslog archive/rotation settings.

### SR/CR 2.10 - Response to audit processing failures

```text
show configuration system syslog
```

### SR/CR 2.11 - Timestamps

```text
show ntp status
show ntp associations
show configuration system ntp
```

NTP status/associations (authenticated where configured) and the NTP config.

### SR/CR 2.12 - Non-repudiation

```text
show configuration system syslog
show log interactive-commands
```

Interactive-commands syslog records who ran what (non-repudiation).

### NDR 2.13 - Use of physical diagnostic & test interfaces

```text
show configuration system ports console
show chassis hardware
```

Console port settings and chassis hardware (ports present).

## FR 3 - System Integrity (SI)

### SR/CR 3.1 - Communication integrity

```text
show security ike security-associations
show security ipsec security-associations
show configuration system services
```

Communication integrity: IKE/IPsec security associations and encrypted management (SSH). **J-Web is the lead remote attack surface (CVE-2023-36844/45/46/47; SRX also CVE-2025-6549) - disable or restrict it.**

### SR/NDR 3.2 - Malicious code protection

```text
show version
show system software
```

No host AV; signed Junos images are the compensating control - capture version/package state.

### SR/CR 3.3 - Security functionality verification

```text
show version
show system software
```

Running version and installed package set; Junos images are signed - record the version and validate off-box.

### SR/CR 3.4 - Software & information integrity

```text
show version
show system software
```

Software/package integrity from the installed version set.

### SR/CR 3.5 - Input validation

```text
show security screen statistics zone trust
show configuration security screen
```

Input validation at the boundary: screen (anti-spoofing/anomaly) statistics and config per zone (repeat per zone name).

### SR/CR 3.6 - Deterministic output

```text
show configuration protocols
```

### SR/CR 3.7 - Error handling

```text
show log messages
```

### SR/CR 3.8 - Session integrity

```text
show security flow session summary
show configuration system services ssh
```

Session integrity: flow session table and SSH.

### SR/CR 3.9 - Protection of audit information

```text
show configuration system syslog
show configuration system login class
```

Off-box syslog and the login class permissions that gate clearing logs.

### NDR 3.10 - Support for updates

```text
show version
show system software
```

Supported, authenticated updates: version and installed software.

### NDR 3.11 - Physical tamper resistance & detection

```text
show chassis hardware
show chassis cluster status
```

Chassis hardware and cluster state; tamper evidence is physical.

### NDR 3.12 - Provisioning product supplier roots of trust

```text
show system firmware
show version
```

Supplier root of trust: `show system firmware` (and secure boot where present) - vendor-signed.

### NDR 3.13 - Provisioning asset owner roots of trust

```text
show security pki ca-certificate
show security pki local-certificate
```

Asset-owner root of trust: owner-provisioned CA/local certificates.

### NDR 3.14 - Integrity of the boot process

```text
show system firmware
```

Boot integrity: `show system firmware` / secure boot state (vendor claim to confirm on EX3400).

## FR 4 - Data Confidentiality (DC)

### SR/CR 4.1 - Information confidentiality

```text
show security ipsec security-associations
show configuration system services
```

Confidentiality: IPsec SAs for protected flows; encrypted management.

### SR/CR 4.2 - Information persistence

```text
show system storage
```

Stored information; `request system zeroize` at decommission (do not run during V&V).

### SR/CR 4.3 - Use of cryptography

```text
show security ike security-associations
show security ipsec security-associations
show security pki local-certificate
```

Cryptography: IKE/IPsec proposals and PKI certificates.

## FR 5 - Restricted Data Flow (RDF)

### SR/CR 5.1 - Network segmentation

```text
show security zones
show interfaces terse
show configuration security zones
```

Segmentation on a firewall is the security-zone model; capture zones and interface-to-zone bindings.

### SR/NDR 5.2 - Zone boundary protection

```text
show security policies
show security policies hit-count
show configuration security policies
show security nat source rule-set all
show security nat destination rule-set all
show security nat static rule-set all
```

Zone boundary enforcement: security policies (with hit-count) and all three NAT rule-sets - each on its own line, never slash-merged.

### SR/NDR 5.3 - General-purpose person-to-person communication restrictions

```text
show configuration | display set | match "smtp|xmpp|sip"
```

General-purpose person-to-person comms - none; the filter returns nothing (N/A).

### SR 5.4 - Application partitioning

```text
show configuration system processes
```

Application partitioning - the EX hosts no general-purpose apps; N/A.

## FR 6 - Timely Response to Events (TRE)

### SR/CR 6.1 - Audit log accessibility

```text
show configuration system syslog
show log messages
```

Audit records to syslog host(s) and the local message log.

### SR/CR 6.2 - Continuous monitoring

```text
show configuration system syslog
show security idp status
show configuration snmp
```

Monitoring: syslog, IDP status and SNMP.

## FR 7 - Resource Availability (RA)

### SR/CR 7.1 - Denial of service protection

```text
show security screen statistics zone trust
show configuration security screen
```

DoS protection: IDS/screen statistics and screen config per zone.

### SR/CR 7.2 - Resource management

```text
show chassis routing-engine
show system processes extensive
```

Routing-engine CPU/memory and process state.

### SR/CR 7.3 - Control system backup

```text
show system configuration rescue
show configuration
```

The committed configuration plus the rescue configuration are the backup.

### SR/CR 7.4 - Control system recovery & reconstitution

```text
show chassis cluster status
show system snapshot
```

Recovery/redundancy: chassis-cluster (HA) status and the Junos snapshot.

### SR 7.5 - Emergency power

```text
show chassis environment
```

Chassis environment (power-supply redundancy); emergency power is otherwise a facility control - N/A at the device.

### SR/CR 7.6 - Network & security configuration settings

```text
show configuration | display set
```

Full effective configuration as set commands against a known-good baseline.

### SR/CR 7.7 - Least functionality

```text
show configuration system services
show configuration protocols lldp
```

Least functionality: disable Telnet/J-Web and unused services; review LLDP.

### SR/CR 7.8 - Control system component inventory

```text
show version
show chassis hardware
show interfaces terse
```

Inventory: version, chassis hardware and interface roster.
