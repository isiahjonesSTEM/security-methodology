-- database: SQL Server 2022
-- Correct look-alikes. Nothing here may be reported.
CREATE TABLE dbo.vessel (
    vessel_id INT NOT NULL CONSTRAINT pk_vessel PRIMARY KEY,
    vessel_code NVARCHAR(20) NOT NULL UNIQUE,
    remark NVARCHAR(200) NULL,
    fill_kg DECIMAL(12, 3) NOT NULL CHECK (fill_kg BETWEEN 0 AND 50000)
);
CREATE TABLE dbo.vessel_state (
    vessel_id INT NOT NULL REFERENCES dbo.vessel (vessel_id),
    measured_at DATETIMEOFFSET(3) NOT NULL,
    stored_at DATETIME2(3) NOT NULL DEFAULT SYSUTCDATETIME(),
    temperature_c DECIMAL(6, 2) NULL,
    quality_code SMALLINT NOT NULL,
    PRIMARY KEY (vessel_id, measured_at)
);
CREATE TABLE dbo.setpoint (
    tag NVARCHAR(40) NOT NULL PRIMARY KEY,
    setpoint_c DECIMAL(6, 2) NOT NULL CHECK (setpoint_c BETWEEN 10 AND 80)
);
CREATE TABLE dbo.setpoint_audit (
    audit_id BIGINT IDENTITY(1, 1) NOT NULL PRIMARY KEY,
    tag NVARCHAR(40) NOT NULL,
    old_c DECIMAL(6, 2) NOT NULL,
    new_c DECIMAL(6, 2) NOT NULL,
    person_name NVARCHAR(80) NOT NULL,
    changed_at DATETIME2(3) NOT NULL
);
GO
CREATE PROCEDURE dbo.find_vessel @code NVARCHAR(20), @sort SYSNAME
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @s NVARCHAR(MAX);
    IF @sort NOT IN (N'vessel_code', N'fill_kg') THROW 50001, 'unknown column', 1;
    SET @s = N'SELECT vessel_id, vessel_code FROM dbo.vessel WHERE vessel_code = @c ORDER BY ' + QUOTENAME(@sort);
    EXEC sp_executesql @s, N'@c NVARCHAR(20)', @c = @code;
END
GO
CREATE PROCEDURE dbo.change_setpoint @tag NVARCHAR(40), @new_c DECIMAL(6, 2), @person NVARCHAR(80)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    DECLARE @old_c DECIMAL(6, 2);
    IF @new_c IS NULL OR @new_c < 10 OR @new_c > 80 THROW 50002, 'outside of the range', 1;
    BEGIN TRY
        BEGIN TRANSACTION;
        SELECT @old_c = setpoint_c FROM dbo.setpoint WITH (UPDLOCK, HOLDLOCK) WHERE tag = @tag;
        IF @old_c IS NULL THROW 50003, 'unknown tag', 1;
        UPDATE dbo.setpoint SET setpoint_c = @new_c WHERE tag = @tag;
        IF @@ROWCOUNT <> 1 THROW 50004, 'not changed', 1;
        INSERT INTO dbo.setpoint_audit (tag, old_c, new_c, person_name, changed_at) VALUES (@tag, @old_c, @new_c, @person, SYSUTCDATETIME());
        COMMIT;
    END TRY
    BEGIN CATCH
        IF XACT_STATE() <> 0 ROLLBACK;
        THROW;
    END CATCH
END
GO
CREATE PROCEDURE dbo.purge_state
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @n INT = 1;
    WHILE @n > 0
    BEGIN
        DELETE TOP (5000) FROM dbo.vessel_state WHERE vessel_id = 1 AND measured_at < DATEADD(YEAR, -5, SYSDATETIMEOFFSET());
        SET @n = @@ROWCOUNT;
    END
END
GO
CREATE TRIGGER dbo.tr_vessel ON dbo.vessel AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    INSERT INTO dbo.vessel_change (vessel_id, old_kg, new_kg) SELECT d.vessel_id, d.fill_kg, i.fill_kg FROM deleted d JOIN inserted i ON i.vessel_id = d.vessel_id;
END
GO
SELECT vessel_id FROM dbo.vessel WHERE remark IS NULL OR (fill_kg > 5 AND vessel_code = N'A');
SELECT v.vessel_code, COUNT(*) AS n, COUNT(s.temperature_c) AS measured, AVG(s.temperature_c) AS mean_c, MAX(s.temperature_c) AS highest_c FROM dbo.vessel v JOIN dbo.vessel_state s ON s.vessel_id = v.vessel_id AND s.quality_code = 192 WHERE s.vessel_id = 7 AND s.measured_at >= '2026-01-01T00:00:00Z' AND s.measured_at < '2026-02-01T00:00:00Z' GROUP BY v.vessel_code;
SELECT TOP (1) vessel_id, measured_at, temperature_c, quality_code FROM dbo.vessel_state WHERE vessel_id = 7 ORDER BY measured_at DESC;
SELECT v.vessel_id FROM dbo.vessel v LEFT JOIN dbo.vessel_state s ON s.vessel_id = v.vessel_id WHERE s.vessel_id IS NULL;
SELECT vessel_id FROM dbo.vessel v WHERE NOT EXISTS (SELECT 1 FROM dbo.vessel_state s WHERE s.vessel_id = v.vessel_id);
SELECT vessel_id FROM dbo.vessel WHERE fill_kg BETWEEN 5 AND 10;
SELECT vessel_id, SUM(fill_kg) OVER (ORDER BY vessel_id ROWS UNBOUNDED PRECEDING) AS running_kg FROM dbo.vessel;
SELECT 100.0 * fill_kg / NULLIF(5, 0) AS share FROM dbo.vessel;
UPDATE dbo.vessel SET remark = NULL WHERE vessel_id = 7;
CREATE LOGIN gate WITH PASSWORD = '$(GatePassword)', CHECK_POLICY = ON;
CREATE ROLE setpoint_writer;
GRANT EXECUTE ON dbo.change_setpoint TO setpoint_writer;
GRANT SELECT ON dbo.vessel TO reporting;
