-- Facts about a SQL Server, from 2008 on. For 2000 and 2005, see the end. It only reads the catalog: no rows of your tables, no passwords, no hashes.
-- A person runs it, with an account that has VIEW SERVER STATE and VIEW ANY DEFINITION, and may read msdb:
--   sqlcmd -S SERVER -d DATABASE -E -h -1 -W -i sqlserver.sql -o facts.txt
SET NOCOUNT ON;
SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
SELECT 'server|engine|SQL Server|';
SELECT 'server|version|' + CAST(SERVERPROPERTY('ProductVersion') AS VARCHAR(40)) + '|';
SELECT 'edition|' + CAST(SERVERPROPERTY('Edition') AS VARCHAR(80)) + '||';
SELECT 'setting|' + LOWER(name) + '|' + CAST(value_in_use AS VARCHAR(40)) + '|' FROM sys.configurations WHERE name IN ('xp_cmdshell', 'Ole Automation Procedures', 'Ad Hoc Distributed Queries', 'clr enabled', 'clr strict security', 'external scripts enabled', 'cross db ownership chaining', 'default trace enabled', 'user options');
SELECT 'setting|trustworthy|1|database=' + name FROM sys.databases WHERE is_trustworthy_on = 1 AND name <> 'msdb';
SELECT 'level|' + name + '|' + CAST(compatibility_level AS VARCHAR(10)) + '|' FROM sys.databases WHERE database_id > 4;
SELECT 'database|' + name + '||' FROM sys.databases WHERE database_id > 4;
SELECT 'account|' + p.name + '|' + CASE WHEN IS_SRVROLEMEMBER('sysadmin', p.name) = 1 THEN 'admin' ELSE 'normal' END + '|' + CASE WHEN p.is_disabled = 1 THEN 'disabled=1;' ELSE '' END + CASE WHEN l.is_policy_checked = 0 THEN 'lock=0;' ELSE '' END
    + CASE WHEN PWDCOMPARE('', l.password_hash) = 1 THEN 'password=empty;' WHEN PWDCOMPARE(l.name, l.password_hash) = 1 THEN 'password=default;' ELSE '' END + ISNULL('last=' + CONVERT(VARCHAR(10), (SELECT MAX(s.login_time) FROM sys.dm_exec_sessions s WHERE s.login_name = p.name), 120) + ';', '')
    + ISNULL('program=' + (SELECT TOP (1) REPLACE(s.program_name, '|', ' ') FROM sys.dm_exec_sessions s WHERE s.login_name = p.name AND s.program_name <> '' ORDER BY s.session_id), '')
FROM sys.server_principals p LEFT JOIN sys.sql_logins l ON l.principal_id = p.principal_id WHERE p.type IN ('S', 'U', 'G') AND p.name NOT LIKE '##%' AND p.name NOT LIKE 'NT %';
SELECT 'object|' + s.name + '.' + o.name + '|' + o.type_desc + '|' FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id WHERE o.type IN ('U', 'V', 'P', 'FN', 'IF', 'TF', 'TR') AND o.is_ms_shipped = 0 ORDER BY 1;
SELECT 'index|' + OBJECT_NAME(i.object_id) + '.' + i.name + '|' + CAST(ISNULL(u.user_seeks + u.user_scans + u.user_lookups, 0) AS VARCHAR(20)) + '|writes=' + CAST(ISNULL(u.user_updates, 0) AS VARCHAR(20)) FROM sys.indexes i LEFT JOIN sys.dm_db_index_usage_stats u ON u.object_id = i.object_id AND u.index_id = i.index_id AND u.database_id = DB_ID() WHERE i.name IS NOT NULL AND i.is_primary_key = 0 AND i.is_unique = 0 AND OBJECTPROPERTY(i.object_id, 'IsUserTable') = 1;
SELECT 'size|' + DB_NAME() + '|' + CAST(SUM(CASE WHEN type = 0 THEN size ELSE 0 END) / 128 AS VARCHAR(20)) + '|' + CASE WHEN CAST(SERVERPROPERTY('EngineEdition') AS INT) = 4 THEN 'limit_mb=' + CASE WHEN CAST(PARSENAME(CAST(SERVERPROPERTY('ProductVersion') AS VARCHAR(40)), 4) AS INT) >= 17 THEN '51200' WHEN CAST(PARSENAME(CAST(SERVERPROPERTY('ProductVersion') AS VARCHAR(40)), 4) AS INT) < 10 OR CAST(SERVERPROPERTY('ProductVersion') AS VARCHAR(40)) LIKE '10.0%' THEN '4096' ELSE '10240' END ELSE '' END FROM sys.database_files;
SELECT 'link|' + s.name + '|' + ISNULL(s.data_source, '') + '|' + ISNULL('user=' + (SELECT TOP (1) l.remote_name FROM sys.linked_logins l WHERE l.server_id = s.server_id AND l.remote_name IS NOT NULL ORDER BY l.remote_name), '') FROM sys.servers s WHERE s.is_linked = 1;
SELECT 'trigger|' + OBJECT_NAME(parent_id) + '.' + name + '|' + CASE WHEN is_disabled = 1 THEN 'disabled' ELSE 'on' END + '|' FROM sys.triggers WHERE parent_class = 1;
SELECT 'rule|' + OBJECT_NAME(parent_object_id) + '.' + name + '|' + CASE WHEN is_disabled = 1 THEN 'disabled' WHEN is_not_trusted = 1 THEN 'not trusted' ELSE 'ok' END + '|' FROM sys.check_constraints;
SELECT 'rule|' + OBJECT_NAME(parent_object_id) + '.' + name + '|' + CASE WHEN is_disabled = 1 THEN 'disabled' WHEN is_not_trusted = 1 THEN 'not trusted' ELSE 'ok' END + '|' FROM sys.foreign_keys;
SELECT 'job|' + name + '|' + ISNULL(SUSER_SNAME(owner_sid), 'unknown') + '|notify=' + CAST(notify_level_email + notify_level_eventlog AS VARCHAR(4)) FROM msdb.dbo.sysjobs WHERE enabled = 1;
SELECT 'backup|' + d.name + '|' + ISNULL(CONVERT(VARCHAR(10), MAX(b.backup_finish_date), 120), 'never') + '|' FROM sys.databases d LEFT JOIN msdb.dbo.backupset b ON b.database_name = d.name AND b.type = 'D' WHERE d.database_id <> 2 GROUP BY d.name;
SELECT DISTINCT 'session|' + ISNULL(NULLIF(REPLACE(s.program_name, '|', ' '), ''), 'unnamed') + '|' + ISNULL(c.client_net_address, '') + '|user=' + s.login_name FROM sys.dm_exec_sessions s LEFT JOIN sys.dm_exec_connections c ON c.session_id = s.session_id WHERE s.is_user_process = 1 AND s.session_id <> @@SPID;
-- For SQL Server 2000: SELECT 'server|version|' + CAST(SERVERPROPERTY('ProductVersion') AS VARCHAR(40)) + '|';
--   SELECT 'account|' + name + '|' + CASE WHEN sysadmin = 1 THEN 'admin' ELSE 'normal' END + '|' FROM master.dbo.syslogins; SELECT 'object|' + name + '|' + xtype + '|' FROM sysobjects WHERE xtype IN ('U','V','P','TR');
