-- database: Sybase ASE 15.7                                        EXPECT SQL-OLD-01
-- Samples with deliberate defects. Do not use any of this.
SET CHAINED ON -- EXPECT SQL-DIA-09
GO
CREATE PROCEDURE find_valve @name VARCHAR(40)
AS
BEGIN
    DECLARE @s VARCHAR(400)
    SELECT @s = 'DELETE FROM valve WHERE name = ''' + @name + ''''
    EXEC (@s) -- EXPECT SQL-DIA-05
END
GO
SELECT valve_id FROM valve HOLDLOCK WHERE name = 'V-1'
GO
