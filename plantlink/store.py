import pickle
import sqlite3


def tag_rows(db, name):
    return db.execute("SELECT value FROM tags WHERE name = ?", (name,)).fetchall()


def load_state(path):
    with open(path, "rb") as fh:
        return pickle.load(fh)


def connect(path):
    return sqlite3.connect(path)
