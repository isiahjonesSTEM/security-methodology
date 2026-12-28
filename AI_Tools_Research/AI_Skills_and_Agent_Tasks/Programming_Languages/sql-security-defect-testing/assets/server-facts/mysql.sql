-- Facts about a MySQL or MariaDB server. It only reads the catalog: no rows of your tables, no passwords, no hashes.
-- A person runs it, with an account that may read mysql.user and the process list:
--   mysql --batch --raw --skip-column-names DATABASE < mysql.sql > facts.txt
SET SESSION TRANSACTION READ ONLY;
SELECT CONCAT('server|engine|', IF(VERSION() LIKE '%Maria%', 'MariaDB', 'MySQL'), '|');
SELECT CONCAT('server|version|', VERSION(), '|');
SHOW GLOBAL VARIABLES WHERE Variable_name IN ('require_secure_transport', 'have_ssl', 'local_infile', 'secure_file_priv', 'sql_mode', 'bind_address', 'max_connect_errors', 'general_log', 'old_passwords', 'default_authentication_plugin', 'authentication_policy', 'tls_version', 'block_encryption_mode', 'innodb_flush_log_at_trx_commit', 'innodb_checksum_algorithm', 'query_cache_size', 'query_cache_type');
SELECT CONCAT('account|', User, '@', Host, '|', IF(Super_priv = 'Y' OR Grant_priv = 'Y', 'admin', 'normal'), '|', IF(plugin LIKE '%native%', 'hash=mysql_native;', IF(plugin LIKE '%old%', 'hash=mysql_old;', ''))) FROM mysql.user WHERE User NOT IN ('mysql.sys', 'mysql.session', 'mysql.infoschema', 'mariadb.sys');
SELECT CONCAT('database|', schema_name, '||') FROM information_schema.schemata WHERE schema_name NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys');
SELECT CONCAT('object|', table_schema, '.', table_name, '|', IF(table_type = 'VIEW', 'VIEW', 'TABLE'), '|') FROM information_schema.tables WHERE table_schema NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys');
SELECT CONCAT('object|', routine_schema, '.', routine_name, '|', routine_type, '|definer=', definer) FROM information_schema.routines WHERE routine_schema NOT IN ('mysql', 'sys');
SELECT CONCAT('job|', event_schema, '.', event_name, '|', SUBSTRING_INDEX(definer, '@', 1), '|') FROM information_schema.events;
SELECT CONCAT('size|', table_schema, '|', ROUND(SUM(data_length + index_length) / 1048576), '|') FROM information_schema.tables WHERE table_schema NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') GROUP BY table_schema;
SELECT CONCAT('session|', user, '|', SUBSTRING_INDEX(host, ':', 1), '|') FROM information_schema.processlist WHERE id <> CONNECTION_ID() AND command <> 'Daemon' AND user <> 'event_scheduler' GROUP BY user, SUBSTRING_INDEX(host, ':', 1);
