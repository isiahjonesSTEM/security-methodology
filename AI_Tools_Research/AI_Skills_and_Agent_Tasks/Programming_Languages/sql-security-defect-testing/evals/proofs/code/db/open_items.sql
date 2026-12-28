-- database: SQL Server 2008
SELECT item_id FROM dbo.item WHERE item_id NOT IN (SELECT item_id FROM dbo.booking);
