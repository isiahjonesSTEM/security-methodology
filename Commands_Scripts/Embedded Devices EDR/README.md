# Embedded Devices EDR

ISA/IEC 62443-3-3 / 4-2 SL-3 **read-only** command references for embedded devices (EDR): special-purpose devices running an embedded OS or firmware - PLCs, IEDs, RTUs, meters and relays that happen to expose a command-line interface.

Each file maps read-only commands to every applicable 3-3 SR and 4-2 CR / EDR requirement. Only devices with a usable CLI are covered here; embedded devices without one are assessed through their native engineering tools, configuration exports and photos instead.

Across the embedded-device space, **SEL is effectively the only vendor with a device-specific CLI that produces real 62443 evidence** - the SEL ASCII command set on relays and the Linux/SSH shell on the RTAC. Other relay/IED/PLC/RTU vendors (GE, ABB, Siemens, Rockwell, Schneider, etc.) are engineering-tool / GUI / export-based with no security CLI, and Linux-based controllers (Wago PFC, Phoenix PLCnext, Opto 22 EPIC) have their CLI covered by the [Hosts HDR Linux reference](../Hosts%20HDR/62443_SL3_Commands_Linux.md) plus the control-runtime export.

## SEL

| File | Device | Interface | Notes |
|---|---|---|---|
| [`62443_SL3_Commands_SEL_Relays.md`](62443_SL3_Commands_SEL_Relays.md) | SEL protection relays (SEL-300/400/700/751/2440 families) | ASCII command set (serial / Telnet / SSH) | Read-only Access Level 1 (`ACC`) only - `ID`/`STA`/`SHO`/`SER`/`HIS`/`EVE`/`MET`/`TAR`/`FIL`/compressed-ASCII; never `2AC`/`BREAKER`/`SET`/`CON`. Classic per-access-level shared passwords vs cyber-firmware named users + LDAP/RADIUS + Syslog + SSH; access jumper can bypass the Level 1 password; full account/security config confirmed from the AcSELerator QuickSet settings file. |
| [`62443_SL3_Commands_SEL_RTAC.md`](62443_SL3_Commands_SEL_RTAC.md) | SEL RTAC (SEL-3505/3530/3555/3350/3355) | Linux SSH shell + AcSELerator RTAC (SEL-5033) project | OS layer = the Linux (HDR) reference over SSH (not duplicated here); RTAC users/roles/access points/protocol gateways/SER/Syslog/certificates captured read-only from the RTAC project and web HMI. |

**Scope:** CLI-capable embedded devices only. Devices assessed via engineering tools / exports / photos (most PLCs, drives, meters, and GE/ABB/Siemens relays) are not covered here - they belong to the product-checklist library, not a command-line reference.
