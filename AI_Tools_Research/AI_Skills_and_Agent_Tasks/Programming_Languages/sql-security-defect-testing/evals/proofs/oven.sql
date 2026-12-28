-- engine: Firebird
-- why: a value that holds a quote changes the statement
-- @setup
CREATE TABLE OVEN (OVEN_ID INTEGER NOT NULL PRIMARY KEY, NAME VARCHAR(80) NOT NULL);
INSERT INTO OVEN VALUES (1, 'O1');
INSERT INTO OVEN VALUES (2, 'O2');
-- @normal_use
SELECT IIF(N = 1, 1, 0) FROM COUNT_OVEN('O1');
-- @control
SELECT IIF(N > 1, 1, 0) FROM COUNT_OVEN('O1');
-- @attack
SELECT IIF(N > 1, 1, 0) FROM COUNT_OVEN('x'' OR ''1'' = ''1');
