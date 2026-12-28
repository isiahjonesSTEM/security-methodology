-- database: SQL Server 2008
SELECT i.item_id FROM dbo.item i WHERE NOT EXISTS (SELECT 1 FROM dbo.booking b WHERE b.item_id = i.item_id);
