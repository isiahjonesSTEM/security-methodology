-- database: TimescaleDB
-- Samples with deliberate defects. Do not use any of this.
CREATE TABLE vibration_raw (ts TIMESTAMPTZ NOT NULL, tag TEXT NOT NULL, vibration DOUBLE PRECISION NOT NULL, unit TEXT NOT NULL); -- EXPECT SQL-DIA-16
SELECT create_hypertable('vibration_raw', 'ts');
SELECT add_retention_policy('vibration_raw', INTERVAL '30 days'); -- EXPECT SQL-DIA-17
SELECT tag, vibration, ts FROM vibration_raw AS OF SYSTEM TIME '-10s' WHERE ts > now(); -- EXPECT SQL-DIA-18
