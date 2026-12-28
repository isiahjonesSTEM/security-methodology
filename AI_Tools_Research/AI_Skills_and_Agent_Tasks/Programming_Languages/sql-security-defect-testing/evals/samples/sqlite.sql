-- database: SQLite 3.20
-- Samples with deliberate defects. Do not use any of this.
CREATE TABLE tag ( -- EXPECT SQL-TYP-11
    tag_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL
);
CREATE TABLE tag_value ( -- EXPECT SQL-TYP-11
    tag_id INTEGER NOT NULL REFERENCES tag (tag_id),
    ts INTEGER NOT NULL, -- EXPECT SQL-TIM-06
    value REAL NOT NULL, -- in percent
    PRIMARY KEY (tag_id, ts)
);
PRAGMA foreign_keys = OFF; -- EXPECT SQL-SCH-05
PRAGMA synchronous = OFF; -- EXPECT SQL-CFG-01
INSERT OR IGNORE INTO tag (tag_id, name) VALUES (1, 'a'); -- EXPECT SQL-ERR-03
SELECT load_extension('./helper'); -- EXPECT SQL-OUT-03
SELECT tag_id, name, COUNT(*) FROM tag GROUP BY name; -- EXPECT SQL-LOG-09
INSERT INTO tag (tag_id, name) VALUES (2, 'b') ON CONFLICT (tag_id) DO UPDATE SET name = 'b'; -- EXPECT SQL-MIG-08
SELECT CAST(name AS REAL) FROM tag; -- EXPECT SQL-TYP-10
