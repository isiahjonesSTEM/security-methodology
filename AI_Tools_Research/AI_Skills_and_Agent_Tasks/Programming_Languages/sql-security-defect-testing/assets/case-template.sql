-- One case for a real database that is not production, or for an approved window. It has the sections of a proof.
-- kind: wrong-input
--   read, write, wrong-input, roles, two-sessions, load or interface
-- why: in one line, what this shows
-- keeps: no
--   yes only if the order allows it (may_keep). Then a section cleanup is needed

-- @setup
--   Marked rows of the test, only in tables that stand in may_write
INSERT INTO batch (batch_id, name) VALUES (900001, 'TEST-SQL-1');

-- @normal_use
-- @fill name = TEST-SQL-1
-- @run
-- @rows = 1

-- @control
-- @fill name = TEST-SQL-1
-- @run
-- @rows > 1

-- @attack
-- @fill name = x' OR '1' = '1
-- @run
-- @rows > 1
