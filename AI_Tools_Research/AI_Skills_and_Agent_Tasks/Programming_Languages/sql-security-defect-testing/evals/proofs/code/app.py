import sqlite3


def find(name):
    with sqlite3.connect("plant.db") as conn:
        return conn.execute("SELECT tag_id FROM tag WHERE name = '" + name + "' ORDER BY tag_id").fetchall()
