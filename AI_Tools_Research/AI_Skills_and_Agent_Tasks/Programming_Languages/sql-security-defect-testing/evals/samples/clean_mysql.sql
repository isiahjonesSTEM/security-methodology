-- database: MySQL 8.4
-- Correct look-alikes. Nothing here may be reported.
CREATE TABLE motor (motor_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, title VARCHAR(40) NOT NULL, hours INT NOT NULL CHECK (hours >= 0)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
DELIMITER //
CREATE PROCEDURE add_hours(IN p_id BIGINT, IN p_hours INT)
SQL SECURITY INVOKER
BEGIN
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;
    START TRANSACTION;
    UPDATE motor SET hours = hours + p_hours WHERE motor_id = p_id;
    IF ROW_COUNT() <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unknown motor';
    END IF;
    INSERT INTO motor_note (motor_id, added) VALUES (p_id, p_hours);
    COMMIT;
END //
DELIMITER ;
SELECT title, SUM(hours) AS total FROM motor GROUP BY title ORDER BY title;
SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_DATE';
