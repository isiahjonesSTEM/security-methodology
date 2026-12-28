-- Facts about a Firebird database, from 2.5 on. It only reads the system tables: no rows of your tables, no passwords.
-- A person runs it as the owner of the database:
--   isql-fb -q -user NAME SERVER:DATABASE -i firebird.sql -o facts.txt
SET HEADING OFF;
SELECT 'server|engine|Firebird|' FROM RDB$DATABASE;
SELECT 'server|version|' || RDB$GET_CONTEXT('SYSTEM', 'ENGINE_VERSION') || '|' FROM RDB$DATABASE;
SELECT 'object|' || TRIM(RDB$RELATION_NAME) || '|' || IIF(RDB$VIEW_BLR IS NULL, 'TABLE', 'VIEW') || '|' FROM RDB$RELATIONS WHERE COALESCE(RDB$SYSTEM_FLAG, 0) = 0;
SELECT 'object|' || TRIM(RDB$PROCEDURE_NAME) || '|PROCEDURE|' FROM RDB$PROCEDURES WHERE COALESCE(RDB$SYSTEM_FLAG, 0) = 0;
SELECT 'trigger|' || TRIM(RDB$TRIGGER_NAME) || '|' || IIF(RDB$TRIGGER_INACTIVE = 1, 'disabled', 'on') || '|' FROM RDB$TRIGGERS WHERE COALESCE(RDB$SYSTEM_FLAG, 0) = 0;
SELECT DISTINCT 'session|' || COALESCE(MON$REMOTE_PROCESS, 'unnamed') || '|' || COALESCE(MON$REMOTE_ADDRESS, '') || '|user=' || TRIM(MON$USER) FROM MON$ATTACHMENTS WHERE MON$ATTACHMENT_ID <> CURRENT_CONNECTION AND MON$USER NOT IN ('Cache Writer', 'Garbage Collector');
