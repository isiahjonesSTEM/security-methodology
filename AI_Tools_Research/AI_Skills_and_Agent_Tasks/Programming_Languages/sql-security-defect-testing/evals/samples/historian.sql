-- database: AVEVA Historian
-- Samples with deliberate defects. Do not use any of this.
SELECT TagName, DateTime, Value, OPCQuality FROM Runtime.dbo.History WHERE TagName = 'T7.PV' AND DateTime >= '2026-01-01' AND DateTime < '2026-01-02'; -- EXPECT SQL-DIA-15
