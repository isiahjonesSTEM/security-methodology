-- Proof for one finding. Copy this file, and keep only what you need.
-- engine: PostgreSQL
-- why: in one line, what goes wrong and for whom
--   Lines before the first section, all optional:
-- @use db/tables.sql stock
--       takes a table or a procedure of the real code from that file
-- @replace NVARCHAR => TEXT
--       only for a stand-in: another database takes the place of the real one, and words are changed for it
-- @seconds 5

-- @setup
--   Invented rows only. The code under test is loaded after this by itself: its procedure, trigger, view or table.
CREATE TABLE stock (item_id int PRIMARY KEY, kg numeric NOT NULL);
INSERT INTO stock VALUES (1, 100);

-- @normal_use
--   Ordinary use works. The last answer is 1 for yes and 0 for no.
SELECT take(1, 10);
SELECT CASE WHEN kg = 90 THEN 1 ELSE 0 END FROM stock;

-- @control
--   Harmless input, asked with the question of the attack. The answer has to be 0.
SELECT take(1, 10);
SELECT CASE WHEN kg <> 90 THEN 1 ELSE 0 END FROM stock;

-- @attack
--   The input, order, load or second user that shows the defect. 1 when the mistake takes effect.
--
--   Words for the sections, each on a line of its own:
--   @run                 runs the one statement of the code in which the finding stands
--   @fill name = value   first says what the program puts there. What it joins gets the raw text, what it binds gets one value
--   @rows > 1            1 when the last answer had more than one row, else 0
--   @value = 5           1 when the first field of the last answer is that
--   @session B           goes on as a second user; @session A goes back
--   @send SELECT ...     sends without waiting; @answer takes the answer later
--   @may_fail            the next statement may be refused
--   @must_fail           1 when the next statement is refused, 0 when it works
--   @repeat 100 SELECT ...    the same statement many times
--   @sleep 1             waits up to 5 seconds
-- @send SELECT take(1, 10)
-- @session B
SELECT take(1, 10);
-- @session A
-- @answer
SELECT CASE WHEN kg <> 80 THEN 1 ELSE 0 END FROM stock;
