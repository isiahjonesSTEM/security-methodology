-- database: SQL Server 2019
-- A procedure that is too long to test. EXPECT-AT 3 SQL-QLT-02
CREATE PROCEDURE dbo.long_one @code INT
AS
BEGIN
    DECLARE @r INT = 0;
    IF @code = 0
        SET @r = @r + 0;
    IF @code = 1
        SET @r = @r + 1;
    IF @code = 2
        SET @r = @r + 2;
    IF @code = 3
        SET @r = @r + 3;
    IF @code = 4
        SET @r = @r + 4;
    IF @code = 5
        SET @r = @r + 5;
    IF @code = 6
        SET @r = @r + 6;
    IF @code = 7
        SET @r = @r + 7;
    IF @code = 8
        SET @r = @r + 8;
    IF @code = 9
        SET @r = @r + 9;
    IF @code = 10
        SET @r = @r + 10;
    IF @code = 11
        SET @r = @r + 11;
    IF @code = 12
        SET @r = @r + 12;
    IF @code = 13
        SET @r = @r + 13;
    IF @code = 14
        SET @r = @r + 14;
    IF @code = 15
        SET @r = @r + 15;
    IF @code = 16
        SET @r = @r + 16;
    IF @code = 17
        SET @r = @r + 17;
    SELECT @r AS result;
END
