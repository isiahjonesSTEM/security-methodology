-- Facts about an Oracle database, from 10g on. It only reads the dictionary: no rows of your tables, no passwords, no hashes.
-- A person runs it, with an account that has SELECT ANY DICTIONARY or SELECT_CATALOG_ROLE. What a version does not know gives one error and goes on:
--   sqlplus -S USER@SERVICE @oracle.sql > facts.txt
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 1000 TRIMSPOOL ON
SET TRANSACTION READ ONLY;
SELECT 'server|engine|Oracle|' FROM dual;
SELECT 'server|version|' || version || '|' FROM v$instance;
SELECT 'setting|' || name || '|' || REPLACE(value, '|', ' ') || '|' FROM v$parameter WHERE name IN ('remote_os_authent', 'sec_case_sensitive_logon', 'audit_trail', 'o7_dictionary_accessibility', 'utl_file_dir', 'compatible');
SELECT 'account|' || u.username || '|' || CASE WHEN EXISTS (SELECT 1 FROM dba_role_privs p WHERE p.grantee = u.username AND p.granted_role = 'DBA') THEN 'admin' ELSE 'normal' END || '|' || CASE WHEN u.account_status LIKE '%LOCKED%' THEN 'disabled=1;' END || CASE WHEN u.password_versions LIKE '%10G %' THEN 'hash=10g;' END || CASE WHEN EXISTS (SELECT 1 FROM dba_users_with_defpwd d WHERE d.username = u.username) THEN 'password=default;' END FROM dba_users u;
SELECT 'account|' || username || '|normal|last=' || TO_CHAR(last_login, 'YYYY-MM-DD') FROM dba_users WHERE last_login IS NOT NULL AND account_status = 'OPEN';
SELECT 'object|' || owner || '.' || object_name || '|' || object_type || '|' FROM dba_objects WHERE owner = USER AND object_type IN ('TABLE', 'VIEW', 'PROCEDURE', 'FUNCTION', 'PACKAGE', 'TRIGGER');
SELECT 'link|' || db_link || '|' || host || '|user=' || username FROM dba_db_links;
SELECT 'trigger|' || table_name || '.' || trigger_name || '|' || status || '|' FROM user_triggers;
SELECT 'rule|' || table_name || '.' || constraint_name || '|' || CASE WHEN status = 'DISABLED' THEN 'disabled' WHEN validated = 'NOT VALIDATED' THEN 'not valid' ELSE 'ok' END || '|' FROM user_constraints WHERE constraint_type IN ('C', 'R', 'P', 'U');
SELECT 'job|' || job_name || '|' || owner || '|' FROM dba_scheduler_jobs WHERE enabled = 'TRUE' AND owner NOT IN ('SYS', 'ORACLE_OCM', 'EXFSYS');
SELECT 'size|' || 'database' || '|' || ROUND(SUM(bytes) / 1048576) || '|' FROM dba_data_files;
SELECT DISTINCT 'session|' || NVL(REPLACE(program, '|', ' '), 'unnamed') || '|' || machine || '|user=' || username FROM v$session WHERE type = 'USER' AND sid <> SYS_CONTEXT('USERENV', 'SID');
EXIT
