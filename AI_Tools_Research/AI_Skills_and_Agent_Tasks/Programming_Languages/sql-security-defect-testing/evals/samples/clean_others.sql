-- database: Oracle 19c
-- Correct look-alikes. Nothing here may be reported.
CREATE TABLE spool (spool_id NUMBER(12) PRIMARY KEY, title VARCHAR2(40) NOT NULL, mass_kg NUMBER(9, 3) NOT NULL);
CREATE OR REPLACE PROCEDURE rename_spool(p_id NUMBER, p_title VARCHAR2) AS
    v_seen NUMBER(12);
BEGIN
    SELECT spool_id INTO v_seen FROM spool WHERE spool_id = p_id FOR UPDATE;
    EXECUTE IMMEDIATE 'UPDATE spool SET title = :1 WHERE spool_id = :2' USING p_title, v_seen;
    UPDATE spool SET title = TRIM(p_title) WHERE spool_id = p_id;
    IF SQL%ROWCOUNT <> 1 THEN
        RAISE_APPLICATION_ERROR(-20001, 'not found');
    END IF;
    COMMIT;
EXCEPTION
    WHEN OTHERS THEN
        ROLLBACK;
        RAISE;
END;
/
SELECT spool_id FROM (SELECT spool_id FROM spool ORDER BY mass_kg DESC) WHERE ROWNUM <= 10;
SELECT title FROM spool WHERE title IS NOT NULL AND mass_kg > 4;
WHENEVER SQLERROR EXIT FAILURE ROLLBACK
