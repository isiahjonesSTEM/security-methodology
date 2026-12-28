-- database: SQL Server 2019
-- Samples with deliberate defects in tables, and in what stands around them. Do not use any of this.
CREATE TABLE dbo.product (product_id INT NOT NULL PRIMARY KEY, product_code VARCHAR(20) NOT NULL, density_class VARCHAR(10) NOT NULL);
CREATE TABLE dbo.batch_plan ( -- EXPECT SQL-SCH-01
    batch_no INT NOT NULL,
    product_id INT NOT NULL, -- EXPECT SQL-SCH-02
    status INT NOT NULL, -- EXPECT SQL-SCH-03
    planned_kg DECIMAL NOT NULL -- EXPECT SQL-TYP-02
);
CREATE TABLE dbo.batch_line ( -- EXPECT SQL-RES-04
    line_id INT NOT NULL PRIMARY KEY,
    product_id INT NOT NULL REFERENCES dbo.product (product_id) ON DELETE CASCADE, -- EXPECT SQL-SCH-07
    density_class VARCHAR(10) NOT NULL, -- EXPECT SQL-SCH-08
    note VARCHAR NOT NULL, -- EXPECT SQL-TYP-05
    [order] INT NOT NULL -- EXPECT SQL-QLT-06
);
CREATE TABLE dbo.batch_attribute ( -- EXPECT SQL-SCH-10
    batch_no INT NOT NULL,
    name VARCHAR(40) NOT NULL,
    value VARCHAR(400) NOT NULL,
    PRIMARY KEY (batch_no, name)
);
CREATE TABLE dbo.app_user (user_id INT NOT NULL PRIMARY KEY, login_name VARCHAR(40) NOT NULL, password VARCHAR(40) NOT NULL); -- EXPECT SQL-SEC-02
CREATE TABLE dbo.product_old (product_id INT NOT NULL PRIMARY KEY); -- EXPECT SQL-QLT-04
CREATE TABLE dbo.manual_note (note_id INT NOT NULL PRIMARY KEY, body NTEXT NOT NULL); -- EXPECT SQL-OLD-03
CREATE TABLE dbo.manual_vector (doc_id INT NOT NULL PRIMARY KEY, v VECTOR(768) NOT NULL); -- EXPECT SQL-AIM-06 SQL-MIG-08
CREATE INDEX ix1 ON dbo.batch_line (product_id);
CREATE INDEX ix2 ON dbo.batch_line (product_id, density_class);
ALTER TABLE dbo.batch_line WITH NOCHECK ADD CONSTRAINT ck1 CHECK (line_id > 0); -- EXPECT SQL-SCH-04
BULK INSERT dbo.batch_line FROM '\\files\in\line.csv' WITH (FIELDTERMINATOR = ';'); -- EXPECT SQL-SCH-05 SQL-IFC-05
SELECT MAX(line_id) + 1 FROM dbo.batch_line; -- EXPECT SQL-SCH-09
GO
-- SELECT line_id, note
-- FROM dbo.batch_line
-- WHERE product_id = 4
GO
CREATE PROCEDURE dbo.old_rows
AS
BEGIN
    -- keeps 30 days -- EXPECT SQL-QLT-07
    DELETE TOP (500) FROM dbo.batch_line WHERE line_id IN (SELECT line_id FROM dbo.line_age WHERE seen < DATEADD(DAY, -90, SYSUTCDATETIME()));
END
GO
SELECT b.line_id, b.note, p.product_code FROM dbo.batch_line b JOIN dbo.product p ON p.product_id = b.product_id WHERE b.note <> 'x' ORDER BY b.line_id;
GO
SELECT b.line_id, b.note, p.product_code FROM dbo.batch_line b JOIN dbo.product p ON p.product_id = b.product_id WHERE b.note <> 'x' ORDER BY b.line_id; -- EXPECT SQL-QLT-05
GO
SELECT b.line_id, b.note, p.product_code FROM dbo.batch_line b JOIN dbo.product p ON p.product_id = b.product_id WHERE b.note <> 'x' ORDER BY b.line_id;
GO
RECEIVE TOP (1) message_body FROM dbo.inbox; -- EXPECT SQL-IFC-04
GO
CREATE PROCEDURE dbo.read_xml @doc NVARCHAR(MAX)
AS
BEGIN
    DECLARE @h INT;
    EXEC sp_xml_preparedocument @h OUTPUT, @doc; -- EXPECT SQL-IFC-06 SQL-RES-09
    PRINT @password; -- EXPECT SQL-SEC-04
END
