-- Samples with deliberate defects. Do not use any of this.
CREATE TABLE dbo.valve (valve_id INT NOT NULL PRIMARY KEY, position_pct DECIMAL(5, 2) NOT NULL CHECK (position_pct BETWEEN 0 AND 100));
GO
BACKUP DATABASE plant TO DISK = '\\backup1\plant\plant.bak' WITH CHECKSUM, ENCRYPTION (ALGORITHM = AES_256, SERVER CERTIFICATE = c);
