-- database: PostgreSQL 13                                          EXPECT SQL-OLD-01
-- Samples with deliberate defects. Do not use any of this.
CREATE TABLE plant.batch (batch_id bigint PRIMARY KEY, name text NOT NULL, owner_id int NOT NULL);
CREATE TABLE plant.measurement ( -- EXPECT SQL-RES-05
    tag text NOT NULL,
    ts timestamp NOT NULL, -- EXPECT SQL-TIM-01
    value double precision NOT NULL, -- in bar
    quality int NOT NULL,
    PRIMARY KEY (tag, ts)
);
CREATE FUNCTION plant.find(p_name text) RETURNS SETOF plant.batch AS $$ -- EXPECT SQL-DEF-01 SQL-DEF-02
BEGIN
    RETURN QUERY EXECUTE 'SELECT * FROM plant.batch WHERE name = ''' || p_name || ''''; -- EXPECT SQL-DEF-03
END
$$ LANGUAGE plpgsql SECURITY DEFINER;
CREATE FUNCTION plant.find_as_caller(p_name text, p_table text) RETURNS void AS $$
DECLARE
    q text;
BEGIN
    q := format('SELECT * FROM %s', p_table);
    EXECUTE q; -- EXPECT SQL-INJ-03
    EXECUTE 'UPDATE plant.batch SET name = $1' USING p_name;
    EXECUTE 'DELETE FROM plant.batch WHERE name = ''' || p_name || ''''; -- EXPECT SQL-INJ-01
    PERFORM dblink('erp', 'SELECT a FROM b WHERE c = ' || p_name); -- EXPECT SQL-INJ-10
EXCEPTION WHEN OTHERS THEN -- EXPECT SQL-ERR-01
    NULL;
END
$$ LANGUAGE plpgsql;
CREATE FUNCTION plant.score(p text) RETURNS text AS $$ -- EXPECT SQL-OUT-03
    rows = plpy.execute("SELECT a FROM b WHERE c = '%s'" % p) # EXPECT SQL-DIA-19
    return rows[0]["a"]
$$ LANGUAGE plpython3u;
ALTER ROLE historian SUPERUSER; -- EXPECT SQL-PRV-01
ALTER ROLE builder CREATEROLE; -- EXPECT SQL-PRV-03
ALTER ROLE backup_job BYPASSRLS; -- EXPECT SQL-PRV-11
ALTER TABLE plant.batch ENABLE ROW LEVEL SECURITY; -- EXPECT SQL-PRV-11
CREATE VIEW plant.v_batch AS SELECT batch_id, name FROM plant.batch; -- EXPECT SQL-DEF-06
ALTER DEFAULT PRIVILEGES IN SCHEMA plant GRANT SELECT ON TABLES TO reporting; -- EXPECT SQL-PRV-08
GRANT CREATE ON SCHEMA public TO PUBLIC; -- EXPECT SQL-PRV-10
GRANT SELECT ON ALL TABLES IN SCHEMA plant TO reporting; -- EXPECT SQL-PRV-05
GRANT SELECT ON plant.batch TO web_anon; -- EXPECT SQL-IFC-07
COPY plant.batch FROM PROGRAM 'curl https://files.example/batch.csv'; -- EXPECT SQL-OUT-01
SELECT net.http_post('https://hooks.example/a', '{}'); -- EXPECT SQL-OUT-04
CREATE EXTENSION file_fdw; -- EXPECT SQL-OUT-08
CREATE USER MAPPING FOR reporting SERVER erp OPTIONS (user 'reader', password 'Autumn-Leaf-51'); -- EXPECT SQL-OUT-05
ALTER SYSTEM SET password_encryption = 'md5'; -- EXPECT SQL-CRY-04
ALTER SYSTEM SET listen_addresses = '*'; -- EXPECT SQL-CFG-02
ALTER SYSTEM SET fsync = off; -- EXPECT SQL-CFG-01
SET standard_conforming_strings = off; -- EXPECT SQL-CFG-05
SET session_replication_role = replica; -- EXPECT SQL-SCH-05
SELECT cron.schedule('*/1 * * * *', 'CALL plant.roll_up()'); -- EXPECT SQL-TRG-06
\copy plant.batch TO 'batch.csv' CSV
COPY (SELECT name FROM plant.batch) TO '/srv/out/batch.csv' WITH (FORMAT csv); -- EXPECT SQL-EXT-05
SELECT 'DROP TABLE ' || tablename FROM pg_tables \gexec -- EXPECT SQL-INJ-12
CREATE PUBLICATION p FOR TABLE plant.batch; -- EXPECT SQL-IFC-10
CREATE FUNCTION plant.search(p_pattern text) RETURNS SETOF text AS $$
    SELECT name FROM plant.batch WHERE name ~ p_pattern; -- EXPECT SQL-RES-06
$$ LANGUAGE sql;
CREATE FUNCTION plant.fill(p_id int) RETURNS void AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM plant.batch WHERE batch_id = p_id) THEN
        PERFORM pg_advisory_lock(p_id); -- EXPECT SQL-TRN-12
    END IF;
END
$$ LANGUAGE plpgsql;
MERGE INTO plant.batch b USING plant.batch_in i ON b.batch_id = i.batch_id WHEN MATCHED THEN UPDATE SET name = i.name; -- EXPECT SQL-MIG-08
