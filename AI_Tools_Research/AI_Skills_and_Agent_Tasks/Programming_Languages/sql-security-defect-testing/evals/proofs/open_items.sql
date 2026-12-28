-- engine: PostgreSQL
-- why: one booking without an item, and the list of open items is empty
-- @setup
CREATE SCHEMA dbo;
CREATE TABLE dbo.item (item_id int PRIMARY KEY);
CREATE TABLE dbo.booking (item_id int);
INSERT INTO dbo.item VALUES (1), (2);
INSERT INTO dbo.booking VALUES (1);
-- @normal_use
-- @run
-- @rows = 1
-- @control
-- @run
-- @rows = 0
-- @attack
INSERT INTO dbo.booking VALUES (NULL);
-- @run
-- @rows = 0
