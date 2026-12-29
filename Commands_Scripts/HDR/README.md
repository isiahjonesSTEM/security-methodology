# HDR - Host Devices

ISA/IEC 62443-3-3 / 4-2 SL-3 **read-only** command references for host devices (HDR): general-purpose operating systems (and RTOS) that can host applications from one or more suppliers.

Each file maps commands to every applicable 3-3 SR and 4-2 CR / HDR requirement across FR 1-7. Every command only reads configuration, state and logs - nothing on the host is changed. Copy a command, paste it into an elevated shell, and it writes one evidence file named for the host, the requirement and what the file holds (for example `web01_SR-CR-1.1_Local-Accounts.txt`). Each file's "Read-only and evidence handling" section lists what is never collected (password hashes, private keys, Wi-Fi/IPsec secrets).

## Files

| File | Covers |
|---|---|
| [`62443_SL3_Commands_Windows.md`](62443_SL3_Commands_Windows.md) | Windows 11 and Windows Server 2026 - PowerShell; 58 requirements |
| [`62443_SL3_Commands_Linux.md`](62443_SL3_Commands_Linux.md) | Linux host, Debian/Ubuntu and RHEL/Fedora families - bash; 58 requirements |
