-- database: PostgreSQL 16
ALTER TABLE batch DROP COLUMN note;
CREATE INDEX ix_batch_name ON batch (name);
ALTER TABLE batch RENAME COLUMN name TO title;
ALTER TABLE batch ADD CONSTRAINT ck_size CHECK (size_kg > 0);












-- EXPECT-AT 2 SQL-MIG-01 SQL-MIG-07
-- EXPECT-AT 3 SQL-MIG-02 SQL-MIG-03
-- EXPECT-AT 4 SQL-MIG-05
-- EXPECT-AT 5 SQL-MIG-06
