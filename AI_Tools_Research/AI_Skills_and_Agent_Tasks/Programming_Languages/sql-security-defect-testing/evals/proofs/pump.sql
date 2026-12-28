-- engine: MySQL
-- why: a value that holds a quote changes the statement
-- @setup
CREATE TABLE pump (pump_id INT PRIMARY KEY, name VARCHAR(80) NOT NULL);
INSERT INTO pump VALUES (1, 'P1'), (2, 'P2');
-- @normal_use
CALL find_pump('P1');
SELECT @n = 1;
-- @control
CALL find_pump('P1');
SELECT @n > 1;
-- @attack
CALL find_pump('x'' OR ''1'' = ''1');
SELECT @n > 1;
