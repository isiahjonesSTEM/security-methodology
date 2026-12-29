# Cisco Catalyst IE3100 Rugged Series - 62443-3-3 / 4-2 SL-3 read-only command reference (NDR)

Read-only CLI command reference mapping each applicable ISA/IEC 62443-3-3 SR and 62443-4-2 CR / NDR requirement to the **IE3100** commands that collect evidence for it, at SL-3. Every command only reads configuration, state or logs; nothing on the switch is changed.

- **Platform / OS family:** IOS-XE
- **Typical image:** `ie31xx-universalk9` (confirm with `show version`)
- **Management:** SSH and local/AAA console; HTTPS where enabled

> **Platform notes.** IOS-XE, **Network Essentials only - no MACsec, no NetFlow, and control-plane policing is not listed**. REP and MRP rings only (no DLR/PRP/HSR). Several platform-trust show commands are not in the IE31xx guides (see the per-row notes) - use the documented fallbacks. `show system insecure configuration` is available from 17.18.2.

## Connect and start the session record

Work from a logged terminal session. Capture everything to one transcript; the transcript plus a configuration export is the evidence for this device.

**Physical console (preferred for first contact and for out-of-band access):**
- Cable: RJ-45 console port and a USB mini-Type-B console port (9600 8-N-1).
- PuTTY: Session - Serial, set the COM port to the USB/serial adapter, Speed 9600, Data bits 8, Parity None, Stop bits 1, Flow control None.

**SSH (in-band management):**
- PuTTY: Session - SSH, Host = the management IP, Port 22. Use SSH only; do not use Telnet.
- Before connecting, turn on logging: PuTTY - Session - Logging - "All session output", and set a file name using the convention below. SecureCRT: File - Log Session.

**At the prompt (read-only session setup):**
- Enter `enable` (privileged EXEC) so the `show` commands return full output. This is read-only; do **not** enter `configure terminal`.
- Disable paging and timestamp the session, then capture identity, configuration and time in this order:

```text
terminal length 0
terminal exec prompt timestamp
show clock detail
show version
show inventory
show running-config
show startup-config
show ntp status
show ntp associations
```

This ordered baseline establishes the model, software image, hardware inventory, full configuration and time source up front. The requirement sections below drill into the specific settings; where a row needs only part of the configuration it uses a filtered `show running-config | ...` view. Re-run `show version` first if you are unsure which platform/OS you are on - it decides which command variants apply (see the platform notes).

## Read-only and evidence handling

- Every command here only reads configuration, state or logs. **Verification uses `show` commands - never configuration commands.** Do not enter `configure terminal`, `write`, `copy`, `reload`, `delete`, `clear`, `debug`, `test`, or `erase` during V&V.
- `show running-config all` and some logs contain community strings, usernames and hashes. Treat the transcript as sensitive: store it only on the encrypted evidence share, follow the project retention / classification policy, and never email it in cleartext.
- Do **not** save device or enable passwords in PuTTY / SecureCRT / TFTP tool profiles.
- SHA-256 every saved file at collection (the session transcript and any configuration export).
- A command that returns "Invalid input" or "% Incomplete command" is itself evidence that a feature or command is absent on this model/OS - record it; do not retype it as a different command.

**Evidence naming**
- Session transcript: `<site>_<zone>_<assetTag>_<vendor>_<model>_<mgmtIP>_<YYYYMMDD-HHMM>_<testerInitials>.log`
- Configuration export (only with site approval, read path): `copy running-config scp://<user>@<laptop-ip>/<file>.cfg` - capturing the running-config in the transcript is usually enough and needs no file transfer.

## FR 1 - Identification & Authentication Control (IAC)

### SR/CR 1.1 - Human user identification & authentication

```text
show users
show running-config | include ^username
show running-config | section line con 0
show running-config | section line vty
show running-config | section aaa
```

Local accounts, the console and VTY login methods, and the AAA method lists. Confirm named accounts map to individuals and that `login local` or AAA (not a line password) guards every access line.

### SR/CR 1.2 - Software process & device identification & authentication

```text
show access-session
show authentication sessions
```

IE3100 is Network Essentials - **no MACsec/MKA**. 802.1X only; both `show access-session` and `show authentication sessions` are documented. Record the MACsec rows N/A (compensating: physical port security + 802.1X).

### SR/CR 1.3 - Account management

```text
show running-config | include ^username
show running-config | section aaa
show running-config | include tacacs|radius server
```

Full account list and the TACACS+/RADIUS servers that back centralized account management.

### SR/CR 1.4 - Identifier management

```text
show running-config | include ^username
show running-config | include aaa authentication login
```

Unique user identifiers; no shared/generic names.

### SR/CR 1.5 - Authenticator management

```text
show running-config | include service password-encryption
show running-config | include ^enable (secret|password)
show running-config | section aaa
show key chain
```

Password storage (encryption/secret), the enable secret type, and AAA-backed authenticator rules.

### SR/NDR 1.6 - Wireless access management

```text
show running-config | include dot11|wlan|wireless|ap 
```

Wireless access management. Wired-only switch: expect no output - record N/A. If a model carries a wireless/AP feature set, capture its controls here instead.

### SR/CR 1.7 - Strength of password-based authentication

```text
show running-config | include security passwords
show running-config | section aaa
show aaa common-criteria policy all
```

Minimum password length (`security passwords min-length`) and any `aaa common-criteria policy` strength rules.

### SR/CR 1.8 - Public key infrastructure (PKI) certificates

```text
show crypto pki trustpoints
show crypto pki certificates
```

Installed trustpoints and certificates used for management-plane PKI.

### SR/CR 1.9 - Strength of public key authentication

```text
show ip ssh
show running-config | section ip ssh
show crypto key mypubkey rsa
```

SSH public-key configuration and the device key pair.

### SR/CR 1.10 - Authenticator feedback

```text
show running-config | include service password-encryption
show running-config | include login
```

Authenticator feedback: password masking/encryption; most feedback behavior is fixed in the OS - note as such.

### SR/CR 1.11 - Unsuccessful login attempts

```text
show login
show running-config | include login (block-for|quiet-mode|on-failure|delay)
show running-config | section aaa
```

Login lockout / backoff (`login block-for`, `login delay`, AAA lockout) and current failure state.

### SR/CR 1.12 - System use notification

```text
show running-config | include banner
show running-config | begin banner
```

Login/MOTD banner text (system-use notification).

### SR/NDR 1.13 - Access via untrusted networks

```text
show running-config | section line vty
show running-config | include transport input
show ip ssh
show running-config | include access-class|ip access-class
```

Management reachable only over SSH from restricted sources: VTY `transport input ssh`, an access-class, and no Telnet/HTTP.

### CR 1.14 - Strength of symmetric key authentication

```text
show running-config | include macsec|key chain
```

**N/A - no MACsec on the IE3100 (Network Essentials).** The config check will show none. Compensating: physical control of trunk/inter-switch links + 802.1X.

## FR 2 - Use Control (UC)

### SR/CR 2.1 - Authorization enforcement

```text
show privilege
show users
show running-config | include privilege
show running-config | section aaa
```

Privilege levels / command authorization, who is logged in at what privilege, and AAA authorization.

### SR/CR 2.2 - Wireless use control

```text
show running-config | include dot11|wlan|wireless
```

Wireless use control. Wired-only switch: expect no output - record N/A.

### SR 2.3 - Use control for portable & mobile devices

```text
show file systems
show running-config | include usb|secure-media|platform usb
dir usbflash0:
```

Portable-media control: file systems present and whether the USB console/host ports or media are enabled.

### SR/NDR 2.4 - Mobile code

```text
show running-config | include boot host|archive download|ip http active-session-modules
```

Mobile code. A managed switch runs no general-purpose mobile code - record N/A with the config check shown; app-hosting (IOx), where present, is covered at SR 5.4.

### SR/CR 2.5 - Session lock

```text
show running-config | include exec-timeout
show running-config | section line vty
show running-config | section line con 0
```

Session lock via idle `exec-timeout` on console and VTY.

### SR/CR 2.6 - Remote session termination

```text
show users
show running-config | include exec-timeout|absolute-timeout|session-timeout
```

Remote session termination: timeouts and the ability to view/clear sessions.

### SR/CR 2.7 - Concurrent session control

```text
show users
show running-config | include session-limit
```

Concurrent session limits and current sessions.

### SR/CR 2.8 - Auditable events

```text
show logging
show archive log config all
```

Logged event categories, buffer, and the configuration-change audit log.

### SR/CR 2.9 - Audit storage capacity

```text
show logging
show file systems
show running-config | include logging buffered|logging file
```

Log buffer size and available storage for audit records.

### SR/CR 2.10 - Response to audit processing failures

```text
show running-config | include logging (host|trap|persistent)
show logging
```

Behavior on logging failure and remote/persistent logging targets.

### SR/CR 2.11 - Timestamps

```text
show clock detail
show ntp status
show ntp associations
show running-config | include service timestamps|ntp 
```

Clock source and NTP (authenticated where supported); timestamp service on logs.

### SR/CR 2.12 - Non-repudiation

```text
show running-config | section aaa
show running-config | include aaa accounting
show archive log config all
```

Command accounting to AAA and the config-change audit log support non-repudiation.

### NDR 2.13 - Use of physical diagnostic & test interfaces

```text
show running-config | section line con 0
show running-config | section line aux 0
show running-config | include usb|platform usb
show inventory
```

Physical diagnostic/test interfaces: console, aux and USB - whether present and disabled where unused.

## FR 3 - System Integrity (SI)

### SR/CR 3.1 - Communication integrity

```text
show ip ssh
show running-config | include ip http (secure-)?server|no ip http server
```

SSH/HTTPS for the management plane. **No MACsec** on the IE3100 for link-layer integrity - record that part N/A (compensating: trusted/physically protected inter-switch links).

### SR/NDR 3.2 - Malicious code protection

```text
show version | include System image|ROM
```

No host AV (switch). Image integrity is the compensating control; `show software authenticity running` is not documented on IE31xx, so record image/ROMMON from `show version`.

### SR/CR 3.3 - Security functionality verification

```text
show version | include image|ROM|System
show system insecure configuration
```

`show software authenticity running`, `show platform integrity` and `show platform sudi certificate` are **not in the IE31xx command guides** - record the rejection and use `show version` (image/ROMMON) plus `show system insecure configuration` (17.18.2+).

### SR/CR 3.4 - Software & information integrity

```text
show version | include image|ROM|System
show system insecure configuration
```

Same fallback as SR/CR 3.3 - `show software authenticity` is not documented on the IE31xx; use `show version` and `show system insecure configuration`.

### SR/CR 3.5 - Input validation

```text
show ip arp inspection
show ip dhcp snooping
show running-config | include ip verify source|ip arp inspection|ip dhcp snooping
```

Input validation at the data plane: DHCP snooping, Dynamic ARP Inspection and IP Source Guard.

### SR/CR 3.6 - Deterministic output

```text
show running-config | include errdisable|fallback
```

Deterministic output / fail-safe: err-disable behavior. Largely fixed OS behavior - note.

### SR/CR 3.7 - Error handling

```text
show logging
show running-config | include logging
```

Error handling via logging; no debug info exposed to users.

### SR/CR 3.8 - Session integrity

```text
show ip ssh
show tcp brief
```

Session integrity of management sessions (SSH; TCP state).

### SR/CR 3.9 - Protection of audit information

```text
show archive log config all
show running-config | include logging (host|trap)
show running-config | section line vty
```

Protection of audit info: who can clear logs, and off-box syslog so records survive.

### NDR 3.10 - Support for updates

```text
show version
show boot
dir flash:
```

Supported, authenticated update path: running/ROMMON versions, boot variable and image inventory.

### NDR 3.11 - Physical tamper resistance & detection

```text
show inventory
show environment all
```

Tamper evidence is physical (seals, locked enclosure, photos); `show inventory`/`show environment` record the hardware and any intrusion sensing.

### NDR 3.12 - Provisioning product supplier roots of trust

```text
show version | include image|ROM
```

`show platform sudi certificate` / `show software authenticity running` are **not documented on the IE31xx** - record the rejection; the supplier trust anchor is a vendor claim (confirm with Cisco for this platform).

### NDR 3.13 - Provisioning asset owner roots of trust

```text
show crypto pki trustpoints
show crypto pki certificates
```

Asset-owner root of trust: owner-provisioned trustpoints/certificates.

### NDR 3.14 - Integrity of the boot process

```text
show system insecure configuration
```

`show platform integrity` is **not documented on the IE31xx**. Use `show system insecure configuration` (17.18.2+) and record secure boot as a vendor claim to confirm with Cisco.

## FR 4 - Data Confidentiality (DC)

### SR/CR 4.1 - Information confidentiality

```text
show ip ssh
show running-config | include ip http (secure-)?server|no ip http server
```

Management confidentiality via SSH/HTTPS. **No MACsec** on the IE3100 - that part N/A.

### SR/CR 4.2 - Information persistence

```text
show file systems
dir flash:
dir nvram:
```

Information persistence: what is stored in flash/NVRAM; secure-erase at decommission (physical destroy if no secure erase).

### SR/CR 4.3 - Use of cryptography

```text
show ip ssh
show crypto pki certificates
```

SSH cipher/KEX and any PKI certs. No MACsec cipher suite on this platform.

## FR 5 - Restricted Data Flow (RDF)

### SR/CR 5.1 - Network segmentation

```text
show vlan brief
show interfaces trunk
show interfaces status
show spanning-tree summary
show rep topology
show mrp ring
```

IE3100 supports REP and MRP rings only (no DLR/PRP/HSR).

### SR/NDR 5.2 - Zone boundary protection

```text
show access-lists
show ip access-lists
show running-config | include access-group|access-map
show vlan access-map
```

Zone boundary enforcement: ACLs and VLAN access-maps applied at the boundary.

### SR/NDR 5.3 - General-purpose person-to-person communication restrictions

```text
show running-config | include smtp|sip|xmpp|im 
```

General-purpose person-to-person comms (email/IM). A switch provides none - record N/A.

### SR 5.4 - Application partitioning

```text
show running-config | include app-hosting|iox
```

App-hosting (IOx) list commands are not documented on the IE31xx - record N/A unless the site confirms IOx.

## FR 6 - Timely Response to Events (TRE)

### SR/CR 6.1 - Audit log accessibility

```text
show logging
show archive log config all
show running-config | include logging host
```

Audit records are accessible and exported to syslog for review.

### SR/CR 6.2 - Continuous monitoring

```text
show logging
show running-config | include logging host|snmp-server host
show snmp
show monitor session all
```

Continuous monitoring: syslog/SNMP targets and any SPAN/monitor sessions feeding sensors.

## FR 7 - Resource Availability (RA)

### SR/CR 7.1 - Denial of service protection

```text
show storm-control
show running-config | include storm-control
```

**Control-plane policing is not listed for the IE3100** - storm control is the DoS control here. Record CoPP N/A.

### SR/CR 7.2 - Resource management

```text
show processes cpu sorted
show processes memory sorted
show platform resource
```

IE3100 uses `show platform resource` (not `show platform hardware fed ...`).

### SR/CR 7.3 - Control system backup

```text
show running-config
show startup-config
show archive
```

The running and startup configuration is the switch backup; `show archive` shows config archiving.

### SR/CR 7.4 - Control system recovery & reconstitution

```text
show boot
show redundancy
```

Recovery: boot variable and (where stacked) redundancy/stack state.

### SR 7.5 - Emergency power

```text
show environment power
show environment all
```

Emergency power is a facility control; capture power-supply redundancy as the device-visible evidence and record the rest N/A.

### SR/CR 7.6 - Network & security configuration settings

```text
show running-config all
show startup-config
show system insecure configuration
show archive log config all
```

`show system insecure configuration` (17.18.2+) flags insecure defaults; `system mode insecure` may be auto-added on upgrade to 26.1.1 - check for it.

### SR/CR 7.7 - Least functionality

```text
show ip interface brief
show ip sockets
show running-config | include ^(no )?(ip http|cdp run|lldp run|service )
show cdp
show lldp
```

IOS-XE: `show control-plane host open-ports` lists listening services.

### SR/CR 7.8 - Control system component inventory

```text
show version
show inventory
show interfaces status
```

Component inventory: software version, hardware/SFP inventory and port roster.
