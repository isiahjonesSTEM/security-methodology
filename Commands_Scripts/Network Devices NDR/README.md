# Network Devices NDR

ISA/IEC 62443-3-3 / 4-2 SL-3 **read-only** command references for network devices (NDR): managed switches, routers and firewalls.

Each file maps commands to every applicable 3-3 SR and 4-2 CR / NDR requirement across FR 1-7 for one specific make/model/OS, at SL-3. Every command only reads configuration, state or logs - **verification uses `show` commands, never configuration commands.** Evidence is one logged terminal session (PuTTY / SecureCRT full-session log) plus, where the site approves it, a configuration export; naming and handling are in each file.

Each file is laid out the same way: connect and start the session record, an ordered baseline capture (`show version` -> `show inventory` -> `show running-config` -> `show startup-config` -> `show ntp ...`), read-only and evidence handling, then every requirement with the exact commands for that model and a note on what the evidence shows.

## Cisco and Allen-Bradley Stratix family

| File | Model | OS family | Key nuances |
|---|---|---|---|
| [`62443_SL3_Commands_Catalyst_9300.md`](62443_SL3_Commands_Catalyst_9300.md) | Cisco Catalyst 9300 | IOS-XE | Stackable (`show switch` / `show redundancy`); TCAM via `show platform hardware fed switch active ...`; MACsec; app-hosting (Network Advantage). |
| [`62443_SL3_Commands_IE4010.md`](62443_SL3_Commands_IE4010.md) | Cisco Catalyst IE4010 | Classic IOS | `show authentication sessions` (no `show access-session`); `show sdm prefer`; `show software authenticity running` / `... keys`; REP rings. |
| [`62443_SL3_Commands_IE3300.md`](62443_SL3_Commands_IE3300.md) | Cisco Catalyst IE3300 Rugged | IOS-XE | `show access-session`; TCAM via `show platform hardware fed active ...`; MACsec + IOx (Network Advantage); REP/DLR/MRP. |
| [`62443_SL3_Commands_IE3100.md`](62443_SL3_Commands_IE3100.md) | Cisco Catalyst IE3100 Rugged | IOS-XE | **Network Essentials: no MACsec, no CoPP;** TCAM via `show platform resource`; platform-trust show commands not documented - use `show version` + `show system insecure configuration` (17.18.2+); REP/MRP only. |
| [`62443_SL3_Commands_Stratix_5200.md`](62443_SL3_Commands_Stratix_5200.md) | Allen-Bradley Stratix 5200 | IOS-XE | IE3100/IE3x00 lineage; `show access-session`; **MACsec is license-dependent - confirm with `show license summary`.** |
| [`62443_SL3_Commands_Stratix_5400.md`](62443_SL3_Commands_Stratix_5400.md) | Allen-Bradley Stratix 5400 | Classic IOS | IE4000 lineage; `show authentication sessions`; `show sdm prefer`; REP/DLR/PRP (`show prp channel`). |
| [`62443_SL3_Commands_Stratix_5700.md`](62443_SL3_Commands_Stratix_5700.md) | Allen-Bradley Stratix 5700 | Classic IOS | IE2000 lineage; `show authentication sessions`; `show sdm prefer`; REP/DLR/PRP. |
| [`62443_SL3_Commands_Stratix_5800.md`](62443_SL3_Commands_Stratix_5800.md) | Allen-Bradley Stratix 5800 | IOS-XE | IE3400/IE9300 lineage; `show access-session`; TCAM via `show platform hardware fed active ...`; MACsec + IOx; REP/DLR/MRP. |

**Confirm the platform first.** Run `show version` before relying on any model-specific command - the classic-IOS vs IOS-XE split (and the Stratix lineage) decides which variants apply. A command that returns "Invalid input" is evidence the feature/command is absent on that model, not an error to work around.

## Hirschmann and Juniper

| File | Model | OS | Key nuances |
|---|---|---|---|
| [`62443_SL3_Commands_Hirschmann_RSP25.md`](62443_SL3_Commands_Hirschmann_RSP25.md) | Hirschmann RSP25 | HiOS | `cli numlines 0` for paging; no Cisco-style `\| include` (rows read `show running-config` and name the section); `show security-status all` is HiOS's own posture self-assessment; MRP/HSR/PRP redundancy; confirm MACsec support per model. |
| [`62443_SL3_Commands_Juniper_EX3400.md`](62443_SL3_Commands_Juniper_EX3400.md) | Juniper EX3400 | Junos (switch) | Operational mode only (`set cli screen-length 0`); **EX switching verbs only - never SRX security verbs**; MACsec, 802.1X, virtual-chassis; J-Web is the lead attack surface. |
| [`62443_SL3_Commands_Juniper_SRX340.md`](62443_SL3_Commands_Juniper_SRX340.md) | Juniper SRX340 | Junos (firewall) | Security-zone model; boundary = security policies + NAT rule-sets + screens; IKE/IPsec for integrity/confidentiality; chassis-cluster HA; J-Web attack surface (incl. CVE-2025-6549). |

**Scope:** CLI-managed switches and firewalls. Web-first devices (for example Moxa EDS/MDS and N-Tron) are assessed through their web UI / SNMP rather than a command-line reference and are not covered here.
