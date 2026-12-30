# PostgreSQL (psql) - 62443-3-3 / 4-2 SL-3 read-only security-query reference (SAR)

Read-only query reference mapping each applicable ISA/IEC 62443-3-3 SR and 62443-4-2 CR / SAR requirement to the **PostgreSQL** catalog/settings queries that collect evidence for it, at SL-3. Every statement only reads configuration, state or metadata; nothing in the database or its configuration is changed.

> **Scope.** This is the database-engine *application* layer (SAR). The host operating system underneath it - the service account, listening ports, TLS key/certificate files, log-file permissions and OS patching - is covered by the Hosts HDR Windows/Linux references, not repeated here. SAR has two device requirements (SAR 2.4, SAR 3.2), so this reference is 52 rows.

## Connect and start the session record

Connect with `psql` using a role that can read settings and the HBA rules - `pg_monitor` (which includes `pg_read_all_settings` and `pg_read_all_stats`) is the least-privilege choice; `pg_hba_file_rules` needs superuser or `pg_read_all_settings`. Require TLS:

```text
psql "host=<host> port=5432 dbname=<db> user=<ro_role> sslmode=require" -o evidence_postgresql.txt
```

(`-o` writes the transcript; or use `\o evidence_postgresql.txt` inside the session.) Capture identity, version, database list and config locations first:

```sql
SELECT version();
SHOW server_version;
SELECT datname FROM pg_database WHERE datistemplate = false;
SHOW data_directory;
SHOW config_file;
SHOW hba_file;
```

## Read-only and evidence handling

- Every statement is read-only - `SELECT`, `SHOW`, and `\d`-style meta-commands only. **Do not run `ALTER SYSTEM`, `ALTER ROLE/DATABASE`, `CREATE`/`DROP`, `SET` that persists, or `SELECT pg_reload_conf()`.**
- Use `pg_roles` (no password material) rather than `pg_authid`; avoid reading password hashes.
- Several checks read `pg_hba_file_rules` (PostgreSQL 10+) so you see the effective client-auth rules without opening the file on the host.
- The host OS layer (service account, listening sockets, TLS key/cert files, `log_file_mode` on disk, OS patching) is covered by the **Linux (HDR) reference** - this sheet is the engine layer.

- Query output and configuration contain account names, roles and security settings. Treat the saved transcript as sensitive: store it only on the encrypted evidence share, follow the project retention / classification policy, and never email it in cleartext.
- SHA-256 the saved transcript(s) at collection. Name them `<site>_<zone>_<assetTag>_<engine>_<instance-or-db>_<YYYYMMDD-HHMM>_<testerInitials>.txt`.

## FR 1 - Identification & Authentication Control (IAC)

### SR/CR 1.1 - Human user identification & authentication

```sql
SELECT rolname, rolcanlogin, rolsuper, rolvaliduntil FROM pg_roles ORDER BY rolname;
SELECT type, database, user_name, auth_method, address FROM pg_hba_file_rules;
```

Login roles (and which are superusers) plus the client authentication rules in `pg_hba.conf` (`pg_hba_file_rules`). **`trust` or `md5` auth methods are the common SL-3 findings** - SL-3 wants `scram-sha-256` (or cert/LDAP/GSS) and no `trust`.

### SR/CR 1.2 - Software process & device identification & authentication

```sql
SELECT type, database, user_name, auth_method, address, options FROM pg_hba_file_rules WHERE auth_method IN ('cert','scram-sha-256','gss','ldap','radius');
```

Non-password authentication for services/devices: cert, SCRAM, GSSAPI, LDAP or RADIUS entries in `pg_hba`.

### SR/CR 1.3 - Account management

```sql
SELECT rolname, rolcanlogin, rolconnlimit, rolvaliduntil FROM pg_roles ORDER BY rolname;
```

Role inventory with login capability, connection limit and validity (expiry).

### SR/CR 1.4 - Identifier management

```sql
SELECT oid, rolname FROM pg_roles ORDER BY rolname;
```

### SR/CR 1.5 - Authenticator management

```sql
SHOW password_encryption;
SELECT rolname, rolvaliduntil FROM pg_roles WHERE rolcanlogin;
```

`password_encryption` should be `scram-sha-256` (not `md5`); role expiry via `rolvaliduntil`.

### SR 1.6 - Wireless access management

```sql
-- N/A: wireless access management does not apply to a database engine
```

N/A - wireless does not apply to the engine.

### SR/CR 1.7 - Strength of password-based authentication

```sql
SHOW password_encryption;
SHOW shared_preload_libraries;  -- look for passwordcheck
```

PostgreSQL has no built-in password-complexity policy; it requires the `passwordcheck` module - check `shared_preload_libraries`. `scram-sha-256` is the storage baseline.

### SR/CR 1.8 - Public key infrastructure (PKI) certificates

```sql
SHOW ssl;
SHOW ssl_cert_file;
SHOW ssl_ca_file;
```

TLS enablement and the server certificate / CA files.

### SR/CR 1.9 - Strength of public key authentication

```sql
SELECT type, database, user_name, auth_method, options FROM pg_hba_file_rules WHERE auth_method = 'cert';
```

Certificate-based client authentication (`cert`, ideally `clientcert=verify-full`) in `pg_hba`.

### SR/CR 1.10 - Authenticator feedback

```sql
-- Authenticator feedback (masked entry) is fixed client behavior - record as not configurable
```

### SR/CR 1.11 - Unsuccessful login attempts

```sql
SHOW shared_preload_libraries;  -- auth_delay / passwordcheck provide failed-attempt backoff/policy
```

No native lockout; `auth_delay` (login backoff) and `passwordcheck` are optional modules - check `shared_preload_libraries`.

### SR/CR 1.12 - System use notification

```sql
-- No native pre-login banner; record N/A (handle at the application/host logon tier)
```

No native pre-login banner - handle at the app/host logon tier; record N/A.

### SR 1.13 - Access via untrusted networks

```sql
SHOW listen_addresses;
SHOW ssl;
SELECT type, database, user_name, address, auth_method FROM pg_hba_file_rules ORDER BY line_number;
```

`listen_addresses` (bind scope), TLS enablement, and the ordered `pg_hba` rules that decide who may connect from where.

### CR 1.14 - Strength of symmetric key authentication

```sql
-- N/A for most deployments; symmetric keys are used only via the pgcrypto extension (see installed extensions)
```

Symmetric keys apply only via the `pgcrypto` extension - otherwise N/A.

## FR 2 - Use Control (UC)

### SR/CR 2.1 - Authorization enforcement

```sql
SELECT r.rolname AS role, m.rolname AS member FROM pg_auth_members am JOIN pg_roles r ON am.roleid=r.oid JOIN pg_roles m ON am.member=m.oid ORDER BY r.rolname;
SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls FROM pg_roles;
```

Role membership (inherited privileges) and the role attributes that confer authority (superuser, createrole, createdb, bypassrls). Run `\dp` for per-object grants.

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
SELECT lanname, lanpltrusted FROM pg_language;
SELECT extname, extversion FROM pg_extension ORDER BY extname;
SHOW shared_preload_libraries;
```

**Mobile-code surface:** untrusted procedural languages (`lanpltrusted = false`, e.g. plpythonu/plperlu), installed extensions and preloaded libraries - each should be justified at SL-3.

### SR/CR 2.5 - Session lock

```sql
SHOW idle_in_transaction_session_timeout;
```

`idle_in_transaction_session_timeout` is the closest engine control; session lock itself is an app/host concern.

### SR/CR 2.6 - Remote session termination

```sql
SHOW idle_in_transaction_session_timeout;
SHOW statement_timeout;
SELECT pid, usename, client_addr, state, backend_start FROM pg_stat_activity WHERE backend_type = 'client backend';
```

Idle-transaction and statement timeouts, and current client sessions.

### SR/CR 2.7 - Concurrent session control

```sql
SHOW max_connections;
SHOW superuser_reserved_connections;
SELECT rolname, rolconnlimit FROM pg_roles WHERE rolconnlimit <> -1;
```

Connection cap, reserved connections, and per-role connection limits.

### SR/CR 2.8 - Auditable events

```sql
SHOW log_connections;
SHOW log_disconnections;
SHOW log_statement;
SHOW shared_preload_libraries;  -- pgaudit for detailed auditing
```

Connection/disconnection/statement logging and whether `pgaudit` is loaded for detailed auditing.

### SR/CR 2.9 - Audit storage capacity

```sql
SHOW log_directory;
SHOW log_rotation_age;
SHOW log_rotation_size;
SHOW log_destination;
```

Log directory, rotation age/size and destination (storage capacity).

### SR/CR 2.10 - Response to audit processing failures

```sql
SHOW logging_collector;
SHOW log_destination;
```

Whether the logging collector is on and where logs go on failure.

### SR/CR 2.11 - Timestamps

```sql
SHOW log_line_prefix;
SHOW timezone;
SELECT now();
```

`log_line_prefix` should include a timestamp (`%m`/`%t`); server timezone; the OS clock/NTP is a host (HDR) control.

### SR/CR 2.12 - Non-repudiation

```sql
SHOW log_line_prefix;  -- include %u (user) %m (timestamp) for non-repudiation
SHOW log_connections;
```

`log_line_prefix` with `%u` (user) plus connection logging ties actions to a principal (non-repudiation); `pgaudit` strengthens it.

## FR 3 - System Integrity (SI)

### SR/CR 3.1 - Communication integrity

```sql
SHOW ssl;
SHOW ssl_min_protocol_version;
SELECT type, address, auth_method FROM pg_hba_file_rules WHERE type IN ('hostssl','hostnossl');
```

TLS on, minimum TLS version, and whether `pg_hba` uses `hostssl` (vs `hostnossl`/`host`).

### SR/SAR 3.2 - Malicious code protection

```sql
SELECT lanname, lanpltrusted FROM pg_language WHERE lanpltrusted = false;
SELECT extname FROM pg_extension;
SHOW shared_preload_libraries;
```

Integrity-relevant extensibility: untrusted languages, extensions and preloaded libraries (no host AV in the engine - that is an HDR control).

### SR/CR 3.3 - Security functionality verification

```sql
SELECT version();
SHOW server_version;
```

Server version for security-functionality verification.

### SR/CR 3.4 - Software & information integrity

```sql
SELECT version();
```

Version string; binary signing/patching is a host (HDR) control.

### SR/CR 3.5 - Input validation

```sql
-- Input validation is an application responsibility (parameterized queries); record as app-tier, not an engine setting
```

Input validation is the application's responsibility (parameterized queries).

### SR/CR 3.6 - Deterministic output

```sql
-- Deterministic output / fail-safe is not a database-engine control; record N/A
```

### SR/CR 3.7 - Error handling

```sql
SHOW log_min_messages;
SHOW client_min_messages;
```

Server and client message verbosity (avoid leaking internals to clients).

### SR/CR 3.8 - Session integrity

```sql
SHOW ssl;
SHOW ssl_min_protocol_version;
```

### SR/CR 3.9 - Protection of audit information

```sql
SHOW log_file_mode;
SELECT rolname, rolsuper FROM pg_roles WHERE rolsuper;
```

`log_file_mode` (log permissions) and which roles are superusers (can alter logging). File ACLs are a host (HDR) control.

## FR 4 - Data Confidentiality (DC)

### SR/CR 4.1 - Information confidentiality

```sql
SHOW ssl;
SELECT extname FROM pg_extension WHERE extname = 'pgcrypto';
```

TLS for data in transit; `pgcrypto` for column-level encryption. Full at-rest encryption is filesystem/volume (HDR).

### SR/CR 4.2 - Information persistence

```sql
SHOW data_directory;
-- Encryption at rest is via the filesystem/volume (HDR) or a TDE extension; confirm with the host reference
```

Data directory location; encryption at rest is via the filesystem/volume (HDR) or a TDE build/extension.

### SR/CR 4.3 - Use of cryptography

```sql
SHOW ssl_ciphers;
SHOW ssl_min_protocol_version;
SHOW password_encryption;
```

TLS ciphers and minimum protocol version; password hashing algorithm.

## FR 5 - Restricted Data Flow (RDF)

### SR/CR 5.1 - Network segmentation

```sql
SHOW listen_addresses;
SELECT type, database, user_name, address, auth_method FROM pg_hba_file_rules ORDER BY line_number;
```

Bind scope (`listen_addresses`) and the `pg_hba` access list; host firewall (HDR)/NDR enforce the zone boundary.

### SR 5.2 - Zone boundary protection

```sql
SELECT type, database, user_name, address, auth_method FROM pg_hba_file_rules;
-- The host firewall (HDR) / upstream NDR enforces the zone boundary; pg_hba is the engine's own client access list
```

`pg_hba` is the engine's client access list; the zone boundary itself is the host firewall (HDR)/NDR.

### SR 5.3 - General-purpose person-to-person communication restrictions

```sql
-- N/A: a database engine provides no person-to-person communication
```

### SR 5.4 - Application partitioning

```sql
SELECT datname FROM pg_database WHERE datistemplate = false;
SELECT nspname FROM pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname <> 'information_schema';
```

Databases and schemas provide application partitioning.

## FR 6 - Timely Response to Events (TRE)

### SR/CR 6.1 - Audit log accessibility

```sql
SHOW log_destination;
SHOW log_directory;
SHOW shared_preload_libraries;  -- pgaudit
```

Log destination/directory and `pgaudit` - records accessible for review.

### SR/CR 6.2 - Continuous monitoring

```sql
SHOW log_connections;
SELECT pid, usename, client_addr, state FROM pg_stat_activity;
SHOW shared_preload_libraries;  -- pg_stat_statements
```

Connection logging, live sessions, and `pg_stat_statements` for monitoring.

## FR 7 - Resource Availability (RA)

### SR/CR 7.1 - Denial of service protection

```sql
SHOW max_connections;
SHOW superuser_reserved_connections;
SHOW statement_timeout;
```

Connection caps, reserved connections and statement timeout (DoS protection).

### SR/CR 7.2 - Resource management

```sql
SHOW shared_buffers;
SHOW work_mem;
SHOW max_connections;
```

Memory settings against the connection cap.

### SR/CR 7.3 - Control system backup

```sql
SHOW archive_mode;
SHOW archive_command;
-- base backups / pg_dump schedules are a host/process control (HDR)
```

WAL archiving settings; base backups / `pg_dump` schedules are a host/process control.

### SR/CR 7.4 - Control system recovery & reconstitution

```sql
SHOW archive_mode;
SHOW restore_command;
SELECT client_addr, state, sync_state FROM pg_stat_replication;
```

Archiving/restore settings and replication state (reconstitution).

### SR 7.5 - Emergency power

```sql
-- N/A: emergency power is a facility/host control, not a database-engine setting
```

### SR/CR 7.6 - Network & security configuration settings

```sql
SELECT name, setting, source FROM pg_settings WHERE source NOT IN ('default','override') ORDER BY name;
SELECT line_number, type, database, user_name, address, auth_method FROM pg_hba_file_rules ORDER BY line_number;
```

All non-default settings (with their source) plus the `pg_hba` rules against a known-good baseline.

### SR/CR 7.7 - Least functionality

```sql
SELECT extname FROM pg_extension ORDER BY extname;
SELECT lanname, lanpltrusted FROM pg_language;
SHOW shared_preload_libraries;
SELECT rolname FROM pg_roles WHERE rolsuper;
```

Least functionality: installed extensions, untrusted languages, preloaded libraries and superuser roles - prune what is unused.

### SR/CR 7.8 - Control system component inventory

```sql
SELECT version();
SELECT datname FROM pg_database WHERE datistemplate = false;
SELECT extname, extversion FROM pg_extension ORDER BY extname;
```

Inventory: version, database roster and installed extensions.
