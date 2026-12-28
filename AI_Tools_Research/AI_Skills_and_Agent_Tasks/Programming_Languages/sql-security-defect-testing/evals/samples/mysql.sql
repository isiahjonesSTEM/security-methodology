-- database: MySQL 5.7                                              EXPECT SQL-OLD-01
-- Samples with deliberate defects. Do not use any of this.
CREATE TABLE pump (
    pump_id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(40) NOT NULL,
    area_code INT NOT NULL,
    created TIMESTAMP NOT NULL, -- EXPECT SQL-TIM-06
    hours INT NOT NULL CHECK (hours >= 0) -- EXPECT SQL-MIG-08
) ENGINE=InnoDB DEFAULT CHARSET=latin1; -- EXPECT-AT 3 SQL-TYP-06
DELIMITER //
CREATE DEFINER=`root`@`localhost` PROCEDURE find_pump(IN p_name VARCHAR(80)) -- EXPECT SQL-DEF-01
SQL SECURITY DEFINER
BEGIN
    SET @s = CONCAT('SELECT pump_id FROM pump WHERE name = ''', p_name, '''');
    PREPARE st FROM @s; -- EXPECT SQL-DEF-03 SQL-RES-09
    EXECUTE st;
END //
CREATE PROCEDURE move_pump(IN p_id INT, IN p_area INT)
BEGIN
    DECLARE CONTINUE HANDLER FOR SQLEXCEPTION BEGIN END; -- EXPECT SQL-ERR-01
    START TRANSACTION; -- EXPECT SQL-TRN-02
    UPDATE pump SET area_code = p_area WHERE pump_id = p_id; -- EXPECT SQL-ERR-02
    INSERT IGNORE INTO pump_move (pump_id, area_code) VALUES (p_id, p_area); -- EXPECT SQL-ERR-03
    COMMIT;
END //
CREATE EVENT roll_up ON SCHEDULE EVERY 1 MINUTE DO -- EXPECT SQL-TRG-06 SQL-ERR-07
BEGIN
    DELETE FROM pump_move WHERE area_code = 0;
END //
DELIMITER ;
GRANT ALL PRIVILEGES ON *.* TO 'hmi'@'%'; -- EXPECT SQL-PRV-01 SQL-PRV-02
CREATE USER 'gate'@'10.0.0.5' IDENTIFIED WITH mysql_native_password BY 'Valley-Stone-3' REQUIRE NONE; -- EXPECT SQL-SEC-01 SQL-CRY-04 SQL-CRY-01
SELECT name, COUNT(*) FROM pump GROUP BY area_code; -- EXPECT SQL-LOG-09
SELECT area_code, COUNT(*) FROM pump GROUP BY area_code DESC; -- EXPECT SQL-OLD-08
SELECT pump_id FROM pump WHERE created = '0000-00-00'; -- EXPECT SQL-OLD-08
SELECT CAST(name AS SIGNED) FROM pump; -- EXPECT SQL-TYP-10
SET SESSION sql_mode = ''; -- EXPECT SQL-ERR-03
SET GLOBAL local_infile = 1; -- EXPECT SQL-CFG-01
SELECT AES_ENCRYPT(name, @k) FROM pump; -- EXPECT SQL-CRY-05
SELECT name INTO OUTFILE '/tmp/pump.csv' FROM pump; -- EXPECT SQL-EXT-05
CREATE FUNCTION sys_exec RETURNS INT SONAME 'lib_mysqludf_sys.so'; -- EXPECT SQL-OUT-01 SQL-OUT-03
ALTER TABLE pump AUTO_INCREMENT = 1; -- EXPECT SQL-SCH-09
