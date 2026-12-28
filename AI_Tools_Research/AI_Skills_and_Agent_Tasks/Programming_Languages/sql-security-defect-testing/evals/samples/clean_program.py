"""Correct look-alikes. Nothing here may be reported."""
import os
import psycopg2

COLUMNS = "title, mass_kg"


def rows(title, ids):
    with psycopg2.connect(host="db1", dbname="plant", sslmode="verify-full", user="spool_reader", password=os.environ["DB_PASSWORD"]) as conn:
        cur = conn.cursor()
        cur.execute(f"SELECT {COLUMNS} FROM spool WHERE title = %s ORDER BY spool_id LIMIT 100", (title,))
        first = cur.fetchall()
        marks = ", ".join(["%s"] * len(ids))
        cur.execute("SELECT title FROM spool WHERE spool_id IN (" + marks + ") ORDER BY spool_id LIMIT 100", ids)
        cur.execute("UPDATE spool SET title = %s WHERE spool_id = %s", (title, ids[0]))
        if cur.rowcount != 1:
            raise RuntimeError("not changed")
        return first
