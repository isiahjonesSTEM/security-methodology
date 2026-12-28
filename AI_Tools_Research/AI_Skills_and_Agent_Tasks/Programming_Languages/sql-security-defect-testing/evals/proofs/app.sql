-- engine: SQLite
-- why: a value that holds a quote changes the statement
-- @setup
CREATE TABLE tag (tag_id INTEGER PRIMARY KEY, name TEXT NOT NULL);
INSERT INTO tag VALUES (1, 'T1'), (2, 'T2');
-- @normal_use
-- @fill name = T1
-- @run
-- @rows = 1
-- @control
-- @fill name = T1
-- @run
-- @rows > 1
-- @attack
-- @fill name = x' OR '1' = '1
-- @run
-- @rows > 1
