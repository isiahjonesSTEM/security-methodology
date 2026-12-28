-- engine: PostgreSQL
-- why: a value that holds a quote changes the statement
-- @setup
CREATE SCHEMA plant;
CREATE TABLE plant.batch (batch_id int PRIMARY KEY, name text NOT NULL);
INSERT INTO plant.batch VALUES (1, 'A'), (2, 'B');
-- @normal_use
SELECT CASE WHEN count(*) = 1 THEN 1 ELSE 0 END FROM plant.find_batch('A');
-- @control
SELECT CASE WHEN count(*) > 1 THEN 1 ELSE 0 END FROM plant.find_batch('A');
-- @attack
SELECT CASE WHEN count(*) > 1 THEN 1 ELSE 0 END FROM plant.find_batch('x'' OR ''1'' = ''1');
