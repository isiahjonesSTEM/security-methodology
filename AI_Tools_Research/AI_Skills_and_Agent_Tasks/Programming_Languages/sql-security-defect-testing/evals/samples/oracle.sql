-- database: Oracle 11g                                             EXPECT SQL-OLD-01
-- Samples with deliberate defects. Do not use any of this.
CREATE TABLE lot (
    lot_id NUMBER(12) PRIMARY KEY,
    lot_name VARCHAR2(40) NOT NULL,
    weight_kg NUMBER NOT NULL, -- EXPECT SQL-TYP-02
    papers LONG, -- EXPECT SQL-OLD-03
    made DATE NOT NULL
);
CREATE OR REPLACE PACKAGE BODY lot_tools AS
    PROCEDURE find(p_name VARCHAR2, p_sort VARCHAR2) IS
        c SYS_REFCURSOR;
    BEGIN
        OPEN c FOR 'SELECT lot_id FROM lot WHERE lot_name = ''' || p_name || ''''; -- EXPECT SQL-INJ-01
        EXECUTE IMMEDIATE 'SELECT lot_id FROM lot WHERE lot_name = :1' USING p_name;
        EXECUTE IMMEDIATE 'TRUNCATE TABLE ' || p_sort; -- EXPECT SQL-INJ-03
    END find;
    PROCEDURE store(p_id NUMBER, p_name VARCHAR2) IS
    BEGIN
        INSERT INTO lot (lot_id, lot_name, weight_kg, made) VALUES (p_id, p_name, 1, SYSDATE);
        EXECUTE IMMEDIATE 'CREATE INDEX i1 ON lot (made)'; -- EXPECT SQL-TRN-09
        UPDATE lot SET lot_name = p_name WHERE lot_id = p_id; -- EXPECT SQL-ERR-02
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN NULL; -- EXPECT SQL-ERR-01 SQL-TRN-02
    END store;
END lot_tools;
/
CREATE OR REPLACE PROCEDURE run_any(p_what VARCHAR2) AUTHID DEFINER IS -- EXPECT SQL-DEF-01 SQL-DEF-02
BEGIN
    EXECUTE IMMEDIATE 'BEGIN ' || p_what || '; END;'; -- EXPECT SQL-DEF-03
END;
/
CREATE OR REPLACE PROCEDURE read_xml(p_doc CLOB) IS
    x XMLTYPE;
    f UTL_FILE.FILE_TYPE;
BEGIN
    x := XMLTYPE(p_doc); -- EXPECT SQL-IFC-06
    f := UTL_FILE.FOPEN('IN_DIR', p_doc, 'r'); -- EXPECT SQL-OUT-02
END;
/
CREATE DATABASE LINK office_erp CONNECT TO reader IDENTIFIED BY Spring_Hill_42 USING 'ERP'; -- EXPECT SQL-OUT-05 SQL-OUT-06
CREATE USER gate IDENTIFIED BY Harbor_Mist_8; -- EXPECT SQL-SEC-01
CREATE USER ops$scada IDENTIFIED EXTERNALLY; -- EXPECT SQL-DIA-07
ALTER PROFILE default LIMIT FAILED_LOGIN_ATTEMPTS UNLIMITED; -- EXPECT SQL-CFG-04
ALTER USER scott ACCOUNT UNLOCK; -- EXPECT SQL-CFG-03
ALTER SYSTEM SET sec_case_sensitive_logon = FALSE; -- EXPECT SQL-CFG-01
SELECT lot_id FROM lot WHERE lot_name = ''; -- EXPECT SQL-NUL-05
SELECT lot_id FROM lot WHERE ROWNUM <= 1 ORDER BY made; -- EXPECT SQL-LOG-06
SELECT lot_id FROM lot WHERE made > TO_DATE('2026-01-01'); -- EXPECT SQL-TYP-08
SELECT TO_CHAR(made, 'DD.MM.YY') FROM lot; -- EXPECT SQL-TIM-06
SELECT lot_id FROM lot START WITH lot_id = 1 CONNECT BY PRIOR lot_id = lot_id + 1; -- EXPECT SQL-LOG-11
SELECT a.lot_id FROM lot a, lot_note b JOIN lot_kind k ON k.id = b.kind_id WHERE a.lot_id = b.lot_id (+); -- EXPECT SQL-OLD-02
SELECT lot_id FROM lot WHERE lot_id = 4 FETCH FIRST 1 ROWS ONLY; -- EXPECT SQL-LOG-06 SQL-MIG-08
WHENEVER SQLERROR CONTINUE -- EXPECT SQL-ERR-06
BEGIN
    ORDS.ENABLE_SCHEMA(p_enabled => TRUE, p_auto_rest_auth => FALSE); -- EXPECT SQL-IFC-07
END;
/
