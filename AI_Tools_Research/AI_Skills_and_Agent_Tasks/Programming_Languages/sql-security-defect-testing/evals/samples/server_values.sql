-- database: SQL Server 2019
-- Samples with deliberate defects in values, logic and time. Do not use any of this.
CREATE TABLE dbo.tank (
    tank_id INT NOT NULL PRIMARY KEY,
    tank_code VARCHAR(20) NOT NULL,
    remark VARCHAR(200) NULL,
    volume_l FLOAT NOT NULL, -- EXPECT SQL-TYP-01
    fills INT NOT NULL,
    drains INT NOT NULL,
    price MONEY NOT NULL
);
CREATE TABLE dbo.reading ( -- EXPECT SQL-RES-05
    reading_id INT IDENTITY(1, 1) NOT NULL PRIMARY KEY, -- EXPECT SQL-TYP-03
    tank_id INT NULL REFERENCES dbo.tank (tank_id),
    temp_unit CHAR(1) NOT NULL,
    temperature DECIMAL(9, 3) NULL CHECK (temperature > -50), -- EXPECT SQL-NUL-06
    pressure DECIMAL(9, 3) NOT NULL DEFAULT 0, -- EXPECT SQL-SCH-06
    quality INT NOT NULL,
    taken_at DATETIME2 NOT NULL
);
CREATE INDEX ix_reading ON dbo.reading (tank_id, taken_at);
CREATE TABLE dbo.flow_sample (
    sample_id BIGINT NOT NULL PRIMARY KEY,
    flow DECIMAL(9, 3) NOT NULL, -- EXPECT SQL-TYP-09
    stored_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME() -- EXPECT SQL-TIM-02
);
CREATE TABLE dbo.trip_event ( -- EXPECT SQL-RES-05
    event_id INT IDENTITY(1, 1) NOT NULL PRIMARY KEY, -- EXPECT SQL-TYP-03
    happened DATETIME NOT NULL, -- EXPECT SQL-TIM-04
    seen DATETIME2 NOT NULL DEFAULT GETDATE(), -- EXPECT SQL-TIM-01
    unix_ts INT NOT NULL -- EXPECT SQL-TIM-06
);
CREATE TABLE dbo.event_log (
    log_id INT IDENTITY(1, 1) NOT NULL PRIMARY KEY, -- EXPECT SQL-TYP-03
    message VARCHAR(400) NOT NULL
);
GO
DELETE FROM dbo.event_log WHERE log_id < 5000 AND log_id > 0; -- EXPECT SQL-RES-11
GO
SELECT fills / drains FROM dbo.tank; -- EXPECT SQL-TYP-02
SELECT tank_id FROM dbo.tank WHERE tank_code = 4711; -- EXPECT SQL-TYP-04
SELECT tank_id FROM dbo.tank WHERE UPPER(tank_code) = remark; -- EXPECT SQL-TYP-07 SQL-RES-03
SELECT reading_id FROM dbo.reading WHERE tank_id = 1 AND taken_at > '01/02/2026'; -- EXPECT SQL-TYP-08
SELECT tank_id FROM dbo.tank WHERE remark = NULL; -- EXPECT SQL-NUL-01
SELECT tank_id FROM dbo.tank WHERE tank_id NOT IN (SELECT tank_id FROM dbo.reading); -- EXPECT SQL-NUL-02
SELECT AVG(temperature) FROM dbo.reading WHERE tank_id = 1; -- EXPECT SQL-NUL-03
SELECT tank_id, ISNULL(temperature, 0) AS t, quality, taken_at FROM dbo.reading; -- EXPECT SQL-NUL-04
SELECT 'Tank ' + remark FROM dbo.tank; -- EXPECT SQL-NUL-05
UPDATE dbo.tank SET fills = 0; -- EXPECT SQL-LOG-01
DELETE FROM dbo.tank WHERE 1 = 1; -- EXPECT SQL-LOG-01
SELECT tank_id FROM dbo.tank WHERE fills = 0 OR drains = 0 AND price > 5; -- EXPECT SQL-LOG-02
SELECT t.tank_id FROM dbo.tank t, dbo.trip_event e; -- EXPECT SQL-LOG-03
SELECT t.tank_id FROM dbo.tank t LEFT JOIN dbo.reading r ON r.tank_id = t.tank_id WHERE r.quality = 192; -- EXPECT SQL-LOG-04
DELETE FROM dbo.tank WHERE tank_code IN (SELECT tank_code FROM dbo.reading); -- EXPECT SQL-LOG-05
SELECT TOP 1 tank_code FROM dbo.tank; -- EXPECT SQL-LOG-06
SELECT reading_id FROM dbo.reading WHERE tank_id = 1 AND taken_at BETWEEN '2026-01-01' AND '2026-02-01'; -- EXPECT SQL-LOG-07
SELECT SUM(x.pressure) FROM (SELECT pressure FROM dbo.reading WHERE tank_id = 1 UNION SELECT pressure FROM dbo.reading WHERE tank_id = 2) x; -- EXPECT SQL-LOG-08 SQL-SAF-04 SQL-SAF-05
SELECT DISTINCT t.tank_code FROM dbo.tank t JOIN dbo.reading r ON r.tank_id = t.tank_id; -- EXPECT SQL-LOG-10
WITH tree AS (SELECT tank_id, 1 AS up FROM dbo.tank UNION ALL SELECT p.tank_id, 1 FROM dbo.reading p JOIN tree ON tree.up = p.tank_id) SELECT tank_id FROM tree; -- EXPECT SQL-LOG-11
SELECT reading_id FROM dbo.reading WHERE tank_id = 1 AND taken_at > DATEADD(HOUR, -1, SYSUTCDATETIME()) AND taken_at < SYSUTCDATETIME(); -- EXPECT SQL-LOG-12
SELECT tank_id, SUM(pressure) OVER (ORDER BY taken_at) AS running, quality FROM dbo.reading; -- EXPECT SQL-LOG-13
SELECT DATEDIFF(HOUR, happened, seen) FROM dbo.trip_event; -- EXPECT SQL-TIM-05
SELECT reading_id FROM dbo.reading WITH (NOLOCK) WHERE tank_id = 1; -- EXPECT SQL-TRN-05
SELECT tank_id FROM dbo.tank WHERE state = 7; -- EXPECT SQL-QLT-03
SELECT tank_code, fills FROM dbo.tank ORDER BY 2; -- EXPECT SQL-QLT-01
SELECT reading_id FROM dbo.reading WHERE quality = 1; -- EXPECT SQL-RES-03
