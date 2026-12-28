-- database: SQL Server 2019
-- Samples with deliberate defects around setpoints, commands, values, records and backups. Do not use any of this.
CREATE TABLE dbo.setpoint (tag VARCHAR(40) NOT NULL PRIMARY KEY, setpoint DECIMAL(9, 3) NOT NULL, changed_at DATETIME2 NOT NULL);
CREATE TABLE dbo.plant_command (command_id BIGINT NOT NULL PRIMARY KEY, tag VARCHAR(40) NOT NULL, done BIT NOT NULL, created_at DATETIME2 NOT NULL);
CREATE TABLE dbo.current_value (tag VARCHAR(40) NOT NULL PRIMARY KEY, value DECIMAL(9, 3) NOT NULL, unit VARCHAR(8) NOT NULL, quality INT NOT NULL, ts DATETIME2 NOT NULL);
CREATE TABLE dbo.operator_audit (audit_id BIGINT NOT NULL PRIMARY KEY, tag VARCHAR(40) NOT NULL, who VARCHAR(80) NOT NULL, at_time DATETIME2 NOT NULL, note VARCHAR(400) NOT NULL);
CREATE TABLE dbo.alarm (alarm_id BIGINT NOT NULL PRIMARY KEY, tag VARCHAR(40) NOT NULL, raised_at DATETIME2 NOT NULL, shelved BIT NOT NULL);
GO
CREATE PROCEDURE dbo.write_setpoint @tag VARCHAR(40), @value DECIMAL(9, 3)
AS
BEGIN
    UPDATE dbo.setpoint SET setpoint = @value, changed_at = SYSUTCDATETIME() WHERE tag = @tag; -- EXPECT SQL-SAF-01 SQL-AUD-01
    IF @@ROWCOUNT <> 1 RAISERROR ('unknown tag', 16, 1);
END
GO
GRANT INSERT ON dbo.plant_command TO reporting; -- EXPECT SQL-SAF-02
GO
CREATE PROCEDURE dbo.next_commands
AS
    SELECT command_id, tag FROM dbo.plant_command WHERE done = 0 ORDER BY command_id; -- EXPECT SQL-SAF-03
GO
CREATE PROCEDURE dbo.show_value @tag VARCHAR(40)
AS
BEGIN
    DECLARE @v DECIMAL(9, 3);
    SELECT value FROM dbo.current_value WHERE tag = @tag; -- EXPECT SQL-SAF-04 SQL-SAF-05
    SELECT @v = setpoint FROM dbo.setpoint WHERE tag = @tag; -- EXPECT SQL-SAF-06
    SELECT @v AS setpoint;
END
GO
CREATE PROCEDURE dbo.serve_device
AS
BEGIN
    WHILE 1 = 1 -- EXPECT SQL-SAF-07
    BEGIN
        WAITFOR DELAY '00:00:01';
        SELECT command_id FROM dbo.plant_command WHERE done = 0 AND created_at > DATEADD(SECOND, -10, SYSUTCDATETIME()) ORDER BY command_id;
    END
END
GO
UPDATE dbo.alarm SET shelved = 1 WHERE tag = 'P-101'; -- EXPECT SQL-SAF-08
DELETE FROM dbo.alarm WHERE tag = 'P-101'; -- EXPECT SQL-SAF-08 SQL-RES-03
GO
CREATE PROCEDURE dbo.check_trip @tag VARCHAR(40)
AS
    SELECT trip_limit FROM dbo.interlock WHERE tag = @tag; -- EXPECT SQL-SAF-09
GO
CREATE PROCEDURE dbo.load_recipe @id INT
AS
BEGIN
    SELECT step_no, amount FROM dbo.recipe_step WHERE recipe_id = @id ORDER BY step_no;
    SELECT name FROM dbo.recipe WHERE recipe_id = @id; -- EXPECT SQL-SAF-10
END
GO
CREATE VIEW dbo.v_level AS SELECT tag, value * 0.1 AS level_m, quality, ts FROM dbo.current_value;
GO
SELECT tag, level_m * 0.1 AS shown, quality, ts FROM dbo.v_level; -- EXPECT SQL-SAF-11
SELECT tag, AVG(value) AS mean_value FROM dbo.current_value WHERE quality = 192 GROUP BY tag; -- EXPECT SQL-SAF-12
GRANT UPDATE, DELETE ON dbo.operator_audit TO app_role; -- EXPECT SQL-AUD-02
GO
CREATE PROCEDURE dbo.record_note @tag VARCHAR(40), @note VARCHAR(200), @when DATETIME2
AS
BEGIN
    INSERT INTO dbo.operator_audit (audit_id, tag, who, at_time, note) VALUES (NEXT VALUE FOR dbo.s, @tag, SUSER_SNAME(), SYSUTCDATETIME(), 'changed'); -- EXPECT SQL-AUD-03
    INSERT INTO dbo.operator_audit (audit_id, tag, who, at_time, note) VALUES (NEXT VALUE FOR dbo.s, @tag, 'x', SYSUTCDATETIME(), 'note: ' + @note); -- EXPECT SQL-AUD-04
    INSERT INTO dbo.operator_audit (audit_id, tag, who, at_time, note) VALUES (NEXT VALUE FOR dbo.s, @tag, 'x', @when, 'changed'); -- EXPECT SQL-AUD-05
END
GO
DELETE FROM dbo.operator_audit WHERE at_time < DATEADD(DAY, -30, SYSUTCDATETIME()); -- EXPECT SQL-AUD-06 SQL-RES-03
UPDATE dbo.measurement SET value = 21.5 WHERE tag = 'T-7'; -- EXPECT SQL-AUD-07
BACKUP DATABASE plant TO DISK = 'D:\backup\plant.bak' WITH CHECKSUM; -- EXPECT SQL-BAK-02 SQL-BAK-06 SQL-CRY-06
BACKUP DATABASE plant TO DISK = '\\backup1\plant\plant.bak' WITH ENCRYPTION (ALGORITHM = AES_256, SERVER CERTIFICATE = c); -- EXPECT SQL-BAK-03
ALTER AVAILABILITY GROUP ag FORCE_FAILOVER_ALLOW_DATA_LOSS; -- EXPECT SQL-BAK-05
GRANT UPDATE ON dbo.report_template TO viewers; -- EXPECT SQL-EXT-07
GRANT SELECT ON dbo.persons TO ai_assistant; -- EXPECT SQL-AIM-03
GRANT CONTROL ON DATABASE::plant TO deployer; -- EXPECT SQL-PRV-03 SQL-PRV-05
ALTER SERVER ROLE sysadmin ADD MEMBER historian; -- EXPECT SQL-PRV-01
GRANT SELECT ON dbo.batch TO public; -- EXPECT SQL-PRV-02
GRANT SELECT ON dbo.batch TO lead WITH GRANT OPTION; -- EXPECT SQL-PRV-04
ALTER AUTHORIZATION ON SCHEMA::stage TO loader; -- EXPECT SQL-PRV-08
DENY SELECT ON dbo.batch TO historian; -- EXPECT SQL-PRV-09
GRANT CREATE TABLE TO loader; -- EXPECT SQL-PRV-10
CREATE SECURITY POLICY dbo.by_plant ADD FILTER PREDICATE dbo.f(plant_id) ON dbo.batch WITH (STATE = OFF); -- EXPECT SQL-PRV-11
GO
CREATE VIEW dbo.v_batch AS SELECT batch_id, name FROM dbo.batch; -- EXPECT SQL-DEF-06
