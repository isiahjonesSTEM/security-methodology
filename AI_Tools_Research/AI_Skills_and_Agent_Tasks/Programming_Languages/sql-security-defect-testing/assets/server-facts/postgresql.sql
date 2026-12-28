-- Facts about a PostgreSQL server, from version 9.6 on. It only reads the catalog: no rows of your tables, no passwords, no hashes.
-- A person runs it, with an account that may see the settings (pg_monitor or pg_read_all_settings is enough for most of it):
--   psql -X -A -t -d DATABASE -f postgresql.sql -o facts.txt
SET default_transaction_read_only = on;
SELECT 'server|engine|PostgreSQL|';
SELECT 'server|version|' || current_setting('server_version') || '|';
SELECT 'setting|' || name || '|' || replace(setting, '|', ' ') || '|' FROM pg_settings WHERE name IN ('ssl', 'password_encryption', 'listen_addresses', 'fsync', 'full_page_writes', 'log_connections', 'log_statement', 'logging_collector', 'row_security', 'standard_conforming_strings', 'synchronous_commit', 'data_checksums', 'shared_preload_libraries', 'idle_in_transaction_session_timeout', 'ssl_min_protocol_version');
SELECT 'account|' || rolname || '|' || CASE WHEN rolsuper THEN 'admin' ELSE 'normal' END || '|' || CASE WHEN rolcanlogin THEN '' ELSE 'disabled=1;' END || CASE WHEN rolbypassrls THEN 'bypassrls=1;' ELSE '' END || coalesce('program=' || (SELECT min(a.application_name) FROM pg_stat_activity a WHERE a.usename = r.rolname AND a.client_addr IS NOT NULL AND a.application_name <> ''), '') FROM pg_roles r WHERE rolname NOT LIKE 'pg\_%';
SELECT 'database|' || datname || '||' FROM pg_database WHERE NOT datistemplate;
SELECT 'object|' || n.nspname || '.' || c.relname || '|' || CASE c.relkind WHEN 'v' THEN 'VIEW' ELSE 'TABLE' END || '|' FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'v', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\_%' ORDER BY 1;
SELECT 'object|' || n.nspname || '.' || p.proname || '|FUNCTION|' || CASE WHEN p.prosecdef THEN 'definer=' || pg_get_userbyid(p.proowner) ELSE '' END FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e') ORDER BY 1;
SELECT 'index|' || relname || '.' || indexrelname || '|' || idx_scan || '|writes=' || (SELECT n_tup_ins + n_tup_upd + n_tup_del FROM pg_stat_user_tables t WHERE t.relid = i.relid) FROM pg_stat_user_indexes i;
SELECT 'size|' || current_database() || '|' || pg_database_size(current_database()) / 1048576 || '|';
SELECT 'link|' || srvname || '|' || coalesce((SELECT option_value FROM pg_options_to_table(srvoptions) WHERE option_name = 'host'), '') || '|' FROM pg_foreign_server;
SELECT 'trigger|' || c.relname || '.' || t.tgname || '|' || CASE t.tgenabled WHEN 'D' THEN 'disabled' ELSE 'on' END || '|' FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid WHERE NOT t.tgisinternal;
SELECT 'rule|' || conrelid::regclass || '.' || conname || '|' || CASE WHEN convalidated THEN 'ok' ELSE 'not valid' END || '|' FROM pg_constraint WHERE conrelid <> 0;
SELECT DISTINCT 'session|' || coalesce(nullif(replace(application_name, '|', ' '), ''), 'unnamed') || '|' || host(client_addr) || '|user=' || usename FROM pg_stat_activity WHERE client_addr IS NOT NULL AND pid <> pg_backend_pid();
