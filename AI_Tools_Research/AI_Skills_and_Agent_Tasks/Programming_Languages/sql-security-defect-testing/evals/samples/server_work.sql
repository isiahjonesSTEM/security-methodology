-- database: SQL Server 2019
-- Samples with deliberate defects in transactions, errors, triggers and load. Do not use any of this.
CREATE TABLE dbo.stock (item_id INT NOT NULL PRIMARY KEY, amount_kg DECIMAL(9, 3) NOT NULL);
CREATE TABLE dbo.booking (booking_id INT NOT NULL PRIMARY KEY, item_id INT NOT NULL, taken_at DATETIME2 NOT NULL);
CREATE TABLE dbo.measurement (tag VARCHAR(40) NOT NULL, ts DATETIME2 NOT NULL, value DECIMAL(9, 3) NOT NULL, unit VARCHAR(8) NOT NULL, quality INT NOT NULL, PRIMARY KEY (tag, ts)); -- EXPECT SQL-RES-05
GO
CREATE PROCEDURE dbo.book_a @id INT, @kg DECIMAL(9, 3)
AS
BEGIN
    UPDATE dbo.stock SET amount_kg = amount_kg - @kg WHERE item_id = @id; -- EXPECT SQL-ERR-02
    INSERT INTO dbo.booking (booking_id, item_id, taken_at) VALUES (NEXT VALUE FOR dbo.s, @id, SYSUTCDATETIME()); -- EXPECT SQL-TRN-01
END
GO
CREATE PROCEDURE dbo.book_b @id INT, @kg DECIMAL(9, 3)
AS
BEGIN
    BEGIN TRANSACTION; -- EXPECT SQL-TRN-02
    INSERT INTO dbo.booking (booking_id, item_id, taken_at) VALUES (NEXT VALUE FOR dbo.s, @id, SYSUTCDATETIME());
    WAITFOR DELAY '00:00:10'; -- EXPECT SQL-TRN-08
    UPDATE dbo.stock SET amount_kg = amount_kg - @kg WHERE item_id = @id;
    IF @@ROWCOUNT = 0 PRINT 'nothing';
    COMMIT;
END
GO
CREATE PROCEDURE dbo.book_c @id INT, @kg DECIMAL(9, 3) -- EXPECT SQL-TRN-07
AS
BEGIN
    SET XACT_ABORT ON;
    DECLARE @have DECIMAL(9, 3);
    BEGIN TRANSACTION;
    SELECT @have = amount_kg FROM dbo.stock WHERE item_id = @id;
    UPDATE dbo.stock SET amount_kg = @have - @kg WHERE item_id = @id; -- EXPECT SQL-TRN-03
    IF @@ROWCOUNT = 0 RAISERROR ('no item', 16, 1);
    BEGIN TRANSACTION; -- EXPECT SQL-TRN-10
    IF NOT EXISTS (SELECT 1 FROM dbo.booking WHERE item_id = @id) -- EXPECT SQL-TRN-04
        INSERT INTO dbo.booking (booking_id, item_id, taken_at) VALUES (NEXT VALUE FOR dbo.s, @id, SYSUTCDATETIME());
    COMMIT;
    COMMIT;
END
GO
CREATE PROCEDURE dbo.release_all
AS
BEGIN
    SET TRANSACTION ISOLATION LEVEL SNAPSHOT; -- EXPECT SQL-TRN-06
    DECLARE @done BIT, @item INT;
    EXEC sp_getapplock @Resource = 'release', @LockMode = 'Exclusive', @LockOwner = 'Session'; -- EXPECT SQL-TRN-12
    SET @done = 1; -- EXPECT SQL-LOG-14
    DECLARE c CURSOR FOR SELECT item_id FROM dbo.stock; -- EXPECT SQL-RES-09
    OPEN c;
    FETCH NEXT FROM c INTO @item;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        UPDATE dbo.stock SET amount_kg = 0 WHERE item_id = @item; -- EXPECT SQL-RES-02 SQL-ERR-02
        PRINT 'one';
        IF @@ERROR <> 0 RETURN; -- EXPECT SQL-ERR-04
        FETCH NEXT FROM c INTO @item;
    END
    SELECT @done;
END
GO
CREATE PROCEDURE dbo.send_again @id INT
AS
BEGIN
    DECLARE @retry INT = 0;
    WHILE @retry < 3 -- EXPECT SQL-TRN-11
    BEGIN
        INSERT INTO dbo.booking (booking_id, item_id, taken_at) VALUES (NEXT VALUE FOR dbo.s, @id, SYSUTCDATETIME());
        SET @retry = @retry + 1;
    END
END
GO
CREATE PROCEDURE dbo.quiet @id INT, @when DATETIME2, @msg VARCHAR(200)
AS
BEGIN
    BEGIN TRY
        INSERT INTO dbo.booking (booking_id, item_id, taken_at) VALUES (1, @id, @when); -- EXPECT SQL-TIM-03
    END TRY
    BEGIN CATCH -- EXPECT SQL-ERR-01
    END CATCH
    BEGIN TRY
        DELETE FROM dbo.booking WHERE booking_id = 1;
    END TRY
    BEGIN CATCH
        SELECT ERROR_MESSAGE(); -- EXPECT SQL-ERR-05
    END CATCH
    SELECT item_id FROM dbo.stock WHERE @id IS NULL OR item_id = @id; -- EXPECT SQL-RES-10
END
GO
CREATE TRIGGER dbo.on_measurement ON dbo.measurement AFTER INSERT
AS
BEGIN
    DECLARE @tag VARCHAR(40);
    SELECT @tag = tag FROM inserted; -- EXPECT SQL-TRG-01
    INSERT INTO dbo.last_seen (tag) VALUES (@tag); -- EXPECT SQL-TRG-03
END
GO
CREATE TRIGGER dbo.on_stock ON dbo.stock AFTER UPDATE
AS
BEGIN
    UPDATE dbo.stock SET amount_kg = 0 FROM dbo.stock s JOIN inserted i ON i.item_id = s.item_id WHERE i.amount_kg < 0; -- EXPECT SQL-TRG-02
    INSERT INTO dbo.valve_command (item_id) SELECT item_id FROM inserted WHERE amount_kg = 0; -- EXPECT SQL-TRG-04
END
GO
DISABLE TRIGGER dbo.on_stock ON dbo.stock; -- EXPECT SQL-TRG-07
EXEC msdb.dbo.sp_add_job @job_name = 'clean', @owner_login_name = 'sa'; -- EXPECT SQL-TRG-05 SQL-ERR-07
INSERT INTO dbo.stock VALUES (1, 2.5); -- EXPECT SQL-QLT-01
SELECT item_id INTO ##shared FROM dbo.stock; -- EXPECT SQL-RES-09
