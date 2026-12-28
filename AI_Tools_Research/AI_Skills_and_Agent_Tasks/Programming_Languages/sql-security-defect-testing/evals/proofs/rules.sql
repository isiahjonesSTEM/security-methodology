-- engine: SQLite
-- why: text goes into a column for numbers
-- @normal_use
INSERT INTO sensor VALUES (1, 21.5);
SELECT value_c > 21 FROM sensor;
-- @control
INSERT INTO sensor VALUES (1, 21.5);
SELECT typeof(value_c) <> 'real' FROM sensor;
-- @attack
-- @may_fail
INSERT INTO sensor VALUES (1, 'broken');
SELECT CASE WHEN EXISTS (SELECT 1 FROM sensor WHERE typeof(value_c) <> 'real') THEN 1 ELSE 0 END;
