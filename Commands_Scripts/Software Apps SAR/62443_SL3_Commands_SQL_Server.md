# Microsoft SQL Server (sqlcmd) - 62443-3-3 / 4-2 SL-3 read-only security-query reference (SAR)

Read-only query reference mapping each applicable ISA/IEC 62443-3-3 SR and 62443-4-2 CR / SAR requirement to the **SQL Server** catalog/settings queries that collect evidence for it, at SL-3. Every statement only reads configuration, state or metadata; nothing in the database or its configuration is changed.

> **Scope.** This is the database-engine *application* layer (SAR). The host operating system underneath it - the service account, listening ports, TLS key/certificate files, log-file permissions and OS patching - is covered by the Hosts HDR Windows/Linux references, not repeated here. SAR has two device requirements (SAR 2.4, SAR 3.2), so this reference is 52 rows.

## Connect and start the session record

Connect with `sqlcmd` from a management host using a **least-privilege, read-only login** (grant `VIEW SERVER STATE` and `VIEW ANY DEFINITION`; add `db_datareader` in the databases you inspect). Windows authentication is preferred:

```text
sqlcmd -S <server>\<instance> -E -N -C -o evidence_sqlserver.txt
```

(`-E` Windows auth, or `-U <login> -P` for a SQL login; `-N` encrypts the connection, `-C` trusts the server cert for the read; `-o` writes the transcript.) You can also run the queries from SSMS / Azure Data Studio and save the results grid. Capture identity, version and the database list first:

```sql
SELECT @@VERSION;
SELECT SERVERPROPERTY('MachineName') AS machine, SERVERPROPERTY('InstanceName') AS instance,
       SERVERPROPERTY('ProductVersion') AS version, SERVERPROPERTY('ProductLevel') AS level,
       SERVERPROPERTY('Edition') AS edition,
       SERVERPROPERTY('IsIntegratedSecurityOnly') AS windows_auth_only;
SELECT name, database_id, recovery_model_desc, is_encrypted FROM sys.databases ORDER BY name;
```

## Read-only and evidence handling

- Every statement is read-only - `SELECT` against catalog views and DMVs only. **Do not run `ALTER`, `CREATE`, `DROP`, `RECONFIGURE`, `sp_configure` with a value, `EXEC xp_cmdshell`, or any `UPDATE`/`DELETE`.** (This sheet reads `sys.configurations` directly instead of `sp_configure` so nothing is changed.)
- Some database-scoped checks (`sys.database_principals`, `sys.database_permissions`, `sys.database_role_members`, `sys.dm_database_encryption_keys`) are run per database - switch context read-only with `USE <db>;` or reconnect with `-d <db>`.
- Reading DMVs needs `VIEW SERVER STATE`; reading all metadata needs `VIEW ANY DEFINITION`. Use a dedicated read-only login, not `sa`.
- The host OS layer (service account, listening ports, TLS certificate files, log-file ACLs, Windows patching) is covered by the **Windows (HDR) reference** - this sheet is the engine layer.

- Query output and configuration contain account names, roles and security settings. Treat the saved transcript as sensitive: store it only on the encrypted evidence share, follow the project retention / classification policy, and never email it in cleartext.
- SHA-256 the saved transcript(s) at collection. Name them `<site>_<zone>_<assetTag>_<engine>_<instance-or-db>_<YYYYMMDD-HHMM>_<testerInitials>.txt`.

## FR 1 - Identification & Authentication Control (IAC)

### SR/CR 1.1 - Human user identification & authentication

```sql
SELECT name, type_desc, is_disabled FROM sys.server_principals WHERE type IN ('S','U','G') ORDER BY type_desc, name;
SELECT SERVERPROPERTY('IsIntegratedSecurityOnly') AS windows_auth_only;
```

Server principals (SQL logins, Windows logins/groups) and whether the instance is Windows-authentication-only. **Mixed mode with enabled SQL logins is the common SL-3 finding** - Windows/AD integrated auth is stronger.

### SR/CR 1.2 - Software process & device identification & authentication

```sql
SELECT name, is_disabled FROM sys.server_principals WHERE type = 'C';
SELECT name, product, provider, is_linked, is_remote_login_enabled FROM sys.servers;
SELECT name, type_desc, state_desc FROM sys.endpoints;
```

Non-human identities: certificate-mapped logins, linked servers (service-to-service trust) and endpoints.

### SR/CR 1.3 - Account management

```sql
SELECT sp.name, sp.type_desc, sp.is_disabled, sp.create_date, sp.modify_date FROM sys.server_principals sp WHERE sp.type IN ('S','U','G');
SELECT name, is_disabled, is_policy_checked, is_expiration_checked, LOGINPROPERTY(name,'PasswordLastSetTime') AS pwd_last_set FROM sys.sql_logins;
```

Full login inventory with disabled state and create/modify dates; `sys.sql_logins` adds policy/expiration flags and last password-set time.

### SR/CR 1.4 - Identifier management

```sql
SELECT name, type_desc, sid FROM sys.server_principals WHERE type IN ('S','U','G');
```

### SR/CR 1.5 - Authenticator management

```sql
SELECT name, is_policy_checked, is_expiration_checked FROM sys.sql_logins;
```

Whether each SQL login enforces Windows password policy and expiration (`is_policy_checked` / `is_expiration_checked`).

### SR 1.6 - Wireless access management

```sql
-- N/A: wireless access management does not apply to a database engine
```

N/A - wireless does not apply to the engine.

### SR/CR 1.7 - Strength of password-based authentication

```sql
SELECT name, is_policy_checked, is_expiration_checked FROM sys.sql_logins;
SELECT SERVERPROPERTY('IsIntegratedSecurityOnly') AS windows_auth_only;
```

Password strength for SQL logins comes from the Windows policy via `is_policy_checked`; Windows-auth-only removes SQL-login weakness entirely.

### SR/CR 1.8 - Public key infrastructure (PKI) certificates

```sql
SELECT name, pvt_key_encryption_type_desc, expiry_date, start_date FROM sys.certificates;
SELECT name, algorithm_desc FROM sys.asymmetric_keys;
```

Certificates and asymmetric keys installed in the instance (TLS/management PKI).

### SR/CR 1.9 - Strength of public key authentication

```sql
SELECT name FROM sys.asymmetric_keys;
SELECT name, type_desc FROM sys.server_principals WHERE type = 'C';
```

### SR/CR 1.10 - Authenticator feedback

```sql
-- Authenticator feedback (masked entry) is fixed client behavior - record as not configurable
```

### SR/CR 1.11 - Unsuccessful login attempts

```sql
SELECT name, is_policy_checked FROM sys.sql_logins;
SELECT value_in_use FROM sys.configurations WHERE name = 'common criteria compliance enabled';
```

SQL Server has no native login lockout beyond the Windows policy (`is_policy_checked`); common-criteria compliance adds login-related auditing.

### SR/CR 1.12 - System use notification

```sql
-- No native pre-login banner; record N/A (handle at the application/host logon tier)
```

No native pre-login banner - handle at the app/host logon tier; record N/A.

### SR 1.13 - Access via untrusted networks

```sql
SELECT value_in_use FROM sys.configurations WHERE name = 'remote access';
SELECT session_id, net_transport, encrypt_option, auth_scheme, client_net_address FROM sys.dm_exec_connections;
SELECT name, type_desc, state_desc FROM sys.tcp_endpoints;
```

### CR 1.14 - Strength of symmetric key authentication

```sql
SELECT name, algorithm_desc, key_length FROM sys.symmetric_keys;
```

Symmetric keys defined in the instance (algorithm/length).

## FR 2 - Use Control (UC)

### SR/CR 2.1 - Authorization enforcement

```sql
SELECT rm.role_principal_id, r.name AS role, m.name AS member FROM sys.server_role_members rm JOIN sys.server_principals r ON rm.role_principal_id=r.principal_id JOIN sys.server_principals m ON rm.member_principal_id=m.principal_id;
SELECT class_desc, permission_name, state_desc, pr.name AS grantee FROM sys.server_permissions p JOIN sys.server_principals pr ON p.grantee_principal_id=pr.principal_id;
```

Server-role membership and explicit server-level permission grants (authorization). Run the database-level equivalents (`sys.database_role_members`, `sys.database_permissions`) per database as needed.

### SR/CR 2.2 - Wireless use control

```sql
-- N/A: wireless use control does not apply to a database engine
```

### SR 2.3 - Use control for portable & mobile devices

```sql
-- N/A: no portable/removable media control at the engine; backup-media handling is a host (HDR) and process control
```

### SR/SAR 2.4 - Mobile code

```sql
SELECT name, value_in_use FROM sys.configurations WHERE name IN ('clr enabled','clr strict security','Ole Automation Procedures','xp_cmdshell','external scripts enabled','Ad Hoc Distributed Queries');
```

**Mobile-code surface:** CLR, OLE Automation, xp_cmdshell, external scripts and ad hoc distributed queries - all should read 0 at SL-3 unless justified.

### SR/CR 2.5 - Session lock

```sql
-- Session lock is not a database-engine control; enforce idle lock at the application/host tier - record N/A
```

### SR/CR 2.6 - Remote session termination

```sql
SELECT session_id, login_name, login_time, last_request_end_time, status FROM sys.dm_exec_sessions WHERE is_user_process = 1;
SELECT value_in_use FROM sys.configurations WHERE name = 'remote login timeout (s)';
```

Active user sessions and the remote-login timeout.

### SR/CR 2.7 - Concurrent session control

```sql
SELECT value_in_use FROM sys.configurations WHERE name = 'user connections';
SELECT COUNT(*) AS active_sessions FROM sys.dm_exec_sessions WHERE is_user_process = 1;
```

Configured connection cap and current session count.

### SR/CR 2.8 - Auditable events

```sql
SELECT name, is_state_enabled, on_failure_desc, type_desc FROM sys.server_audits;
SELECT sas.name, sas.is_state_enabled, sasd.audit_action_name, sasd.audited_result FROM sys.server_audit_specifications sas JOIN sys.server_audit_specification_details sasd ON sas.server_specification_id = sasd.server_specification_id;
```

SQL Server Audit: audits present, enabled state, on-failure action, and the audited action groups.

### SR/CR 2.9 - Audit storage capacity

```sql
SELECT name, max_file_size, max_rollover_files, log_file_path FROM sys.server_file_audits;
```

Audit file size/rollover limits and path (storage capacity).

### SR/CR 2.10 - Response to audit processing failures

```sql
SELECT name, on_failure_desc FROM sys.server_audits;
```

On-failure behavior of each audit (continue / shut down / fail operation).

### SR/CR 2.11 - Timestamps

```sql
SELECT SYSDATETIMEOFFSET() AS server_time;
SELECT name, setting FROM sys.configurations WHERE name = 'default trace enabled';
```

Server time and whether the default trace is on; the OS clock/NTP is a host (HDR) control.

### SR/CR 2.12 - Non-repudiation

```sql
SELECT sas.name, sasd.audit_action_name FROM sys.server_audit_specifications sas JOIN sys.server_audit_specification_details sasd ON sas.server_specification_id = sasd.server_specification_id WHERE sasd.audit_action_name LIKE '%LOGIN%' OR sasd.audit_action_name LIKE '%AUDIT%';
```

Audit specifications that capture login and audit-change actions tie actions to a principal (non-repudiation).

## FR 3 - System Integrity (SI)

### SR/CR 3.1 - Communication integrity

```sql
SELECT session_id, encrypt_option FROM sys.dm_exec_connections;
SELECT value_in_use FROM sys.configurations WHERE name = 'remote access';
```

Per-connection encryption (`encrypt_option`) confirms TLS in transit; remote-access state.

### SR/SAR 3.2 - Malicious code protection

```sql
SELECT name, value_in_use FROM sys.configurations WHERE name IN ('xp_cmdshell','clr enabled','clr strict security','Ole Automation Procedures','external scripts enabled');
```

No host AV in the engine; the integrity-relevant surface is the extensibility features (xp_cmdshell/CLR/OLE/external scripts) - confirm they are off. Host AV is an HDR control.

### SR/CR 3.3 - Security functionality verification

```sql
SELECT @@VERSION;
SELECT SERVERPROPERTY('ProductVersion') AS version, SERVERPROPERTY('ProductLevel') AS level, SERVERPROPERTY('ProductUpdateLevel') AS cu;
```

Version and patch/CU level for security-functionality verification.

### SR/CR 3.4 - Software & information integrity

```sql
SELECT SERVERPROPERTY('ProductVersion') AS version, SERVERPROPERTY('ProductUpdateLevel') AS cu, SERVERPROPERTY('Edition') AS edition;
```

Build/CU/edition; binary signing is a host (HDR) control.

### SR/CR 3.5 - Input validation

```sql
-- Input validation is an application responsibility (parameterized queries); record as app-tier, not an engine setting
```

Input validation is the application's responsibility (parameterized queries) - not an engine setting.

### SR/CR 3.6 - Deterministic output

```sql
-- Deterministic output / fail-safe is not a database-engine control; record N/A
```

### SR/CR 3.7 - Error handling

```sql
SELECT value_in_use FROM sys.configurations WHERE name = 'default trace enabled';
```

### SR/CR 3.8 - Session integrity

```sql
SELECT session_id, net_transport, encrypt_option FROM sys.dm_exec_connections;
```

### SR/CR 3.9 - Protection of audit information

```sql
SELECT class_desc, permission_name, state_desc, pr.name AS grantee FROM sys.server_permissions p JOIN sys.server_principals pr ON p.grantee_principal_id = pr.principal_id WHERE permission_name IN ('CONTROL SERVER','ALTER ANY SERVER AUDIT');
```

Who holds CONTROL SERVER / ALTER ANY SERVER AUDIT (can tamper with the audit). Audit-file ACLs are a host (HDR) control.

## FR 4 - Data Confidentiality (DC)

### SR/CR 4.1 - Information confidentiality

```sql
SELECT db.name, dek.encryption_state, dek.key_algorithm, dek.key_length FROM sys.dm_database_encryption_keys dek JOIN sys.databases db ON dek.database_id = db.database_id;
SELECT name FROM sys.column_master_keys;
```

Transparent Data Encryption (per database) and Always Encrypted column master keys (confidentiality at rest).

### SR/CR 4.2 - Information persistence

```sql
SELECT name, is_encrypted FROM sys.databases;
SELECT DISTINCT encryptor_type FROM sys.dm_database_encryption_keys;
```

Which databases are encrypted at rest and the TDE encryptor type; secure media disposal at decommission is a host/process control.

### SR/CR 4.3 - Use of cryptography

```sql
SELECT db.name, dek.key_algorithm, dek.key_length, dek.encryption_state_desc FROM sys.dm_database_encryption_keys dek JOIN sys.databases db ON dek.database_id = db.database_id;
SELECT name, algorithm_desc, key_length FROM sys.symmetric_keys;
```

TDE algorithm/length and encryption state, plus symmetric keys - the cryptography in use.

## FR 5 - Restricted Data Flow (RDF)

### SR/CR 5.1 - Network segmentation

```sql
SELECT name, type_desc, state_desc FROM sys.tcp_endpoints;
SELECT DISTINCT local_net_address, local_tcp_port FROM sys.dm_exec_connections WHERE local_net_address IS NOT NULL;
```

Listener endpoints and bound addresses/ports; host firewall (HDR) and the upstream NDR enforce the zone boundary.

### SR 5.2 - Zone boundary protection

```sql
SELECT value_in_use FROM sys.configurations WHERE name = 'remote access';
-- Zone boundary enforcement is the host firewall (HDR) / upstream NDR; the engine listener/endpoints are shown for context
```

Zone boundary enforcement is the host firewall (HDR) / NDR; the engine listener is shown for context only.

### SR 5.3 - General-purpose person-to-person communication restrictions

```sql
-- N/A: a database engine provides no person-to-person communication
```

### SR 5.4 - Application partitioning

```sql
SELECT name, containment_desc FROM sys.databases;
```

Database containment (contained databases isolate auth) supports application partitioning.

## FR 6 - Timely Response to Events (TRE)

### SR/CR 6.1 - Audit log accessibility

```sql
SELECT name, is_state_enabled, type_desc, log_file_path FROM sys.server_audits sa LEFT JOIN sys.server_file_audits fa ON sa.audit_id = fa.audit_id;
```

Audits and their file paths - records are accessible read-only via `sys.fn_get_audit_file` for review.

### SR/CR 6.2 - Continuous monitoring

```sql
SELECT name, is_state_enabled FROM sys.server_audits;
SELECT name FROM sys.dm_xe_sessions;
```

Enabled audits plus any Extended Events sessions feeding monitoring.

## FR 7 - Resource Availability (RA)

### SR/CR 7.1 - Denial of service protection

```sql
SELECT name, value_in_use FROM sys.configurations WHERE name IN ('user connections','max worker threads');
SELECT is_enabled FROM sys.resource_governor_configuration;
```

Connection/thread limits and whether Resource Governor is on (DoS protection).

### SR/CR 7.2 - Resource management

```sql
SELECT name, value_in_use FROM sys.configurations WHERE name IN ('max server memory (MB)','min server memory (MB)','max degree of parallelism');
SELECT cpu_count, physical_memory_kb FROM sys.dm_os_sys_info;
```

Memory and parallelism limits against the host's CPU/memory.

### SR/CR 7.3 - Control system backup

```sql
SELECT name, recovery_model_desc FROM sys.databases;
SELECT TOP 20 database_name, type, backup_finish_date, is_copy_only, is_password_protected FROM msdb.dbo.backupset ORDER BY backup_finish_date DESC;
```

Recovery model per database and recent backup history (with copy-only / password-protected flags).

### SR/CR 7.4 - Control system recovery & reconstitution

```sql
SELECT name, recovery_model_desc, state_desc FROM sys.databases;
SELECT ar.replica_server_name, ars.role_desc, ars.synchronization_health_desc FROM sys.dm_hadr_availability_replica_states ars JOIN sys.availability_replicas ar ON ars.replica_id = ar.replica_id;
```

Recovery model/state and Availability Group replica health (reconstitution).

### SR 7.5 - Emergency power

```sql
-- N/A: emergency power is a facility/host control, not a database-engine setting
```

### SR/CR 7.6 - Network & security configuration settings

```sql
SELECT name, value_in_use, value AS configured_value FROM sys.configurations ORDER BY name;
```

Every instance configuration (`value_in_use` vs configured) against a known-good baseline.

### SR/CR 7.7 - Least functionality

```sql
SELECT name, value_in_use FROM sys.configurations WHERE name IN ('xp_cmdshell','clr enabled','Ole Automation Procedures','external scripts enabled','Ad Hoc Distributed Queries','remote access','Database Mail XPs','SQL Mail XPs');
```

Least functionality: the optional/extensibility features that should be disabled unless justified.

### SR/CR 7.8 - Control system component inventory

```sql
SELECT @@VERSION;
SELECT SERVERPROPERTY('Edition') AS edition, SERVERPROPERTY('InstanceName') AS instance;
SELECT name, database_id, create_date, compatibility_level FROM sys.databases;
```

Inventory: version, edition, instance and the database roster with compatibility levels.
