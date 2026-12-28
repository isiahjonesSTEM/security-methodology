-- Facts about a SQLite file. Use a copy of the file. It only reads the schema:
--   sqlite3 -readonly COPY.db < sqlite.sql > facts.txt
SELECT 'server|engine|SQLite|';
SELECT 'server|version|' || sqlite_version() || '|';
SELECT 'object|' || name || '|' || upper(type) || '|' FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND type IN ('table', 'view', 'trigger');
SELECT 'setting|synchronous|' || synchronous || '|' FROM pragma_synchronous;
SELECT 'size|main|' || (SELECT page_count FROM pragma_page_count) * (SELECT page_size FROM pragma_page_size) / 1048576 || '|';
