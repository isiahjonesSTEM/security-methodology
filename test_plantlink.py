import sqlite3

from plantlink.store import tag_rows


def test_tag_rows():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE tags (name TEXT, value INT)")
    db.execute("INSERT INTO tags VALUES ('pump1', 7), ('valve1', 1)")
    assert tag_rows(db, "pump1") == [(7,)]
