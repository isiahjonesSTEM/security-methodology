-- database: Snowflake
-- Samples with deliberate defects. Do not use any of this.
CREATE TABLE energy.meter (meter_id INT PRIMARY KEY, name VARCHAR(40) NOT NULL); -- EXPECT SQL-DIA-10
CREATE WAREHOUSE reports WAREHOUSE_SIZE = 'LARGE'; -- EXPECT SQL-DIA-13
CREATE STAGE landing URL = 's3://plant-files/in/' CREDENTIALS = (AWS_KEY_ID = 'x'); -- EXPECT SQL-DIA-12
CREATE PROCEDURE energy.remove(P_NAME VARCHAR) RETURNS VARCHAR LANGUAGE JAVASCRIPT EXECUTE AS OWNER AS $$ -- EXPECT SQL-DIA-11
    var q = "DELETE FROM energy.meter WHERE name = '" + P_NAME + "'"; // EXPECT SQL-DIA-19
    snowflake.execute({sqlText: q});
$$;
CREATE PROCEDURE energy.rename_it(P_NAME VARCHAR) RETURNS VARCHAR LANGUAGE SQL EXECUTE AS CALLER AS $$
BEGIN
    EXECUTE IMMEDIATE 'UPDATE energy.meter SET name = ''' || P_NAME || ''' WHERE meter_id = 1'; -- EXPECT SQL-DIA-05
END
$$;
