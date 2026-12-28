-- engine: PostgreSQL
-- why: two people take from the same item at the same time, and one booking is lost
-- @seconds 8
-- @setup
CREATE TABLE stock (item_id int PRIMARY KEY, kg numeric NOT NULL);
INSERT INTO stock VALUES (1, 100);
-- @normal_use
SELECT take(1, 10);
SELECT CASE WHEN kg = 90 THEN 1 ELSE 0 END FROM stock;
-- @control
SELECT take(1, 10);
SELECT take(1, 10);
SELECT CASE WHEN kg <> 80 THEN 1 ELSE 0 END FROM stock;
-- @attack
-- @send SELECT take(1, 10)
-- @session B
SELECT take(1, 10);
-- @session A
-- @answer
SELECT CASE WHEN kg <> 80 THEN 1 ELSE 0 END FROM stock;
