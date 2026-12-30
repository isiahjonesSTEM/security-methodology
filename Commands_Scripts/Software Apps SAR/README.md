# Software Apps SAR

ISA/IEC 62443-3-3 / 4-2 SL-3 **read-only** command references for software applications (SAR): SCADA, historian, engineering and other host-based software with a command line or query interface.

Each file maps read-only queries to every applicable 3-3 SR and 4-2 CR / SAR requirement. Only reads - no changes to the application or its data. SAR has two device requirements (SAR 2.4, SAR 3.2), so a SAR reference is 52 rows.

Most SCADA/historian/engineering software is configured through a GUI and assessed from its native backup/export plus the host operating system - and **the host OS layer (service account, listening ports, TLS files, log-file permissions, patching) is already covered by the [Hosts HDR](../Hosts%20HDR) Windows/Linux references.** So a SAR *command-line* reference is only worth having where the application itself has a genuine read-only security interface that stands on its own. In practice that means the **database engines** behind these applications (Power Monitoring Expert, AVEVA System Platform, WinCC, Desigo CC, Citect, FactoryTalk Historian/AssetCentre, etc.), whose catalog/settings queries produce real 62443 evidence.

## Database engines

| File | Engine | Client | Covers (at the DB layer) |
|---|---|---|---|
| [`62443_SL3_Commands_SQL_Server.md`](62443_SL3_Commands_SQL_Server.md) | Microsoft SQL Server | `sqlcmd` (or SSMS / Azure Data Studio) | Logins/roles & auth mode, password policy, TLS/TDE/Always Encrypted, SQL Server Audit, mobile-code surface (xp_cmdshell/CLR/OLE/external scripts), backups/AG, full configuration. |
| [`62443_SL3_Commands_PostgreSQL.md`](62443_SL3_Commands_PostgreSQL.md) | PostgreSQL | `psql` | Roles & `pg_hba` auth rules, `scram-sha-256`/password policy, TLS/`ssl_*`, logging/`pgaudit`, untrusted languages & extensions, WAL archiving/replication, all non-default settings. |

**Read-only, least privilege.** Use a dedicated read-only login/role (SQL Server: `VIEW SERVER STATE` + `VIEW ANY DEFINITION`; PostgreSQL: `pg_monitor`). Queries use catalog views / `SHOW` only - no `ALTER`/`CREATE`/`DROP`/`RECONFIGURE`/`ALTER SYSTEM`.

**Scope:** GUI/export-only applications (Ignition, Control Expert, Studio 5000, DIGSI 5, WinCC, AVEVA System Platform, FactoryTalk, etc.) are assessed via their native backup/export plus the HDR host reference - they do not have a standalone security CLI and so are not command-line references here.
