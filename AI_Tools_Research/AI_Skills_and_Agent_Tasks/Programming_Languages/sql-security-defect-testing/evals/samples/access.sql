-- database: Access
-- Samples with deliberate defects. Do not use any of this.
SELECT First(Nz(level, 0)) AS shown FROM tank WHERE seen > #01/02/2026#; -- EXPECT SQL-NUL-04 SQL-TYP-08
