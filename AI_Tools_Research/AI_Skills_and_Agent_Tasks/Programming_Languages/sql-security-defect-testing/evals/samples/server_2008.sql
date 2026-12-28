-- database: SQL Server 2008 R2                                     EXPECT SQL-OLD-01
-- Samples with deliberate defects. Do not use any of this.
CREATE PROCEDURE dbo.find_batch @name NVARCHAR(200), @sort NVARCHAR(40), @table SYSNAME, @ids VARCHAR(200), @top VARCHAR(10)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @s NVARCHAR(MAX), @t NVARCHAR(40), @word NVARCHAR(400);
    SET @s = N'SELECT name FROM batch WHERE name = ''' + @name + N'''';
    EXEC (@s); -- EXPECT SQL-INJ-01
    SET @s = N'SELECT name FROM batch ORDER BY ' + @sort;
    EXEC sp_executesql @s; -- EXPECT SQL-INJ-04
    SET @s = N'SELECT name FROM ' + @table;
    EXEC (@s); -- EXPECT SQL-INJ-03
    SET @s = N'SELECT name FROM batch WHERE id IN (' + @ids + N')';
    EXEC (@s); -- EXPECT SQL-INJ-08
    SET @s = N'SELECT name FROM batch WHERE name = ''' + REPLACE(@name, '''', '''''') + N'''';
    EXEC (@s); -- EXPECT SQL-INJ-06
    SELECT @word = filter_text FROM report_filter WHERE id = 4;
    SET @s = N'SELECT name FROM batch WHERE ' + @word;
    EXEC (@s); -- EXPECT SQL-INJ-05
    SET @t = QUOTENAME(@name); -- EXPECT SQL-INJ-07
    SET @s = N'SELECT * FROM OPENQUERY(erp, ''SELECT a FROM b WHERE c = ' + @name + N''')';
    EXEC (@s); -- EXPECT SQL-INJ-10
    SELECT name FROM batch WHERE name LIKE '%' + @name + '%'; -- EXPECT SQL-INJ-09 SQL-RES-03
    SELECT @word = doc.value('(/a/b[@id="' + @name + '"])[1]', 'NVARCHAR(40)') FROM batch_doc; -- EXPECT SQL-INJ-11
END
GO
CREATE PROCEDURE dbo.admin_task @what NVARCHAR(200) -- EXPECT SQL-DEF-01
WITH EXECUTE AS 'dbo'
AS
BEGIN
    DECLARE @s NVARCHAR(MAX);
    SET @s = N'DELETE FROM batch WHERE name = ''' + @what + N'''';
    EXEC (@s); -- EXPECT SQL-DEF-03
END
GO
CREATE PROCEDURE dbo.as_other @id INT
AS
BEGIN
    BEGIN TRY
        EXECUTE AS USER = 'plant_writer'; -- EXPECT SQL-DEF-04
        INSERT INTO batch_note (batch_id) VALUES (@id);
        REVERT;
    END TRY
    BEGIN CATCH
        RAISERROR ('failed', 16, 1);
    END CATCH
END
GO
ALTER DATABASE plant SET TRUSTWORTHY ON; -- EXPECT SQL-DEF-05
EXEC master..xp_cmdshell 'copy a.txt b.txt'; -- EXPECT SQL-OUT-01
CREATE ASSEMBLY helper FROM 'c:\helper.dll'; -- EXPECT SQL-OUT-03
GO
CREATE PROCEDURE dbo.take_file @file NVARCHAR(200), @url VARCHAR(200)
AS
BEGIN
    DECLARE @o INT;
    BULK INSERT batch_in FROM @file WITH (FORMATFILE = 'c:\f.fmt', CHECK_CONSTRAINTS); -- EXPECT SQL-OUT-02
    EXEC sp_OACreate 'MSXML2.XMLHTTP', @o OUT; -- EXPECT SQL-OUT-04
    EXEC msdb.dbo.sp_send_dbmail @recipients = 'a@b.example', @query = 'SELECT name FROM batch'; -- EXPECT SQL-OUT-07
END
GO
EXEC sp_addlinkedserver 'ERP_LINK'; -- EXPECT SQL-OUT-06
EXEC sp_addlinkedsrvlogin 'L2', 'false', NULL, 'reader', 'Summer-Rain-77'; -- EXPECT SQL-OUT-05
EXEC sp_configure 'Ad Hoc Distributed Queries', 1; -- EXPECT SQL-OUT-08
EXEC sp_configure 'default trace enabled', 0; -- EXPECT SQL-CFG-01
CREATE LOGIN gateway WITH PASSWORD = 'Winter-Fog-93', CHECK_POLICY = ON; -- EXPECT SQL-SEC-01
CREATE LOGIN panel WITH PASSWORD = 'changeme', CHECK_POLICY = ON; -- EXPECT SQL-SEC-06
CREATE LOGIN shift_a WITH PASSWORD = '$(ShiftPassword)', CHECK_POLICY = OFF; -- EXPECT SQL-CFG-04 SQL-PRV-07
SELECT HASHBYTES('SHA1', @password); -- EXPECT SQL-SEC-03
CREATE SYMMETRIC KEY k WITH ALGORITHM = TRIPLE_DES ENCRYPTION BY CERTIFICATE c; -- EXPECT SQL-CRY-05
SELECT ENCRYPTBYPASSPHRASE('blue-lamp', badge) FROM person_badge; -- EXPECT SQL-SEC-05
SELECT name, badge INTO person_test FROM persons; -- EXPECT SQL-SEC-07
SET ANSI_WARNINGS OFF; -- EXPECT SQL-TYP-05
SET ARITHABORT OFF; -- EXPECT SQL-ERR-03
SET ANSI_NULLS OFF; -- EXPECT SQL-CFG-05
SET ROWCOUNT 500; -- EXPECT SQL-OLD-04
SELECT a.name FROM batch a, batch_note b WHERE a.id *= b.batch_id; -- EXPECT SQL-OLD-02
DBCC TRACEON (4199, -1); -- EXPECT SQL-OLD-09
EXEC sp_addremotelogin 'OLDSRV'; -- EXPECT SQL-OLD-06
ALTER DATABASE plant SET COMPATIBILITY_LEVEL = 80; -- EXPECT SQL-OLD-07
ALTER DATABASE archive SET COMPATIBILITY_LEVEL = 100; -- EXPECT SQL-CFG-06
SELECT TRY_CONVERT(INT, code) FROM batch WHERE code IS NOT NULL; -- EXPECT SQL-MIG-08 SQL-TYP-10
USE Northwind; -- EXPECT SQL-CFG-03
INSERT INTO batch (name) VALUES ('Rate 4 Ω'); -- EXPECT SQL-TYP-06
