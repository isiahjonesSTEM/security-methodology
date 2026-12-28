"""Samples with deliberate defects: a web page on a database. Do not use any of this."""
import csv
import psycopg2
from flask import Flask, request
from sqlalchemy import text

app = Flask(__name__)


def get():
    with psycopg2.connect("host=db1 dbname=plant sslmode=require") as conn:  # EXPECT SQL-CRY-02
        return conn.cursor()


@app.route("/batch/<int:batch>")
def batch(batch):
    cur = get()
    cur.execute("SELECT name, size_kg FROM batch WHERE batch_id = %s", (batch,))  # EXPECT SQL-EXT-03
    session.execute(text(f"SELECT name FROM batch WHERE name = '{request.args['n']}'"))  # EXPECT SQL-EXT-01
    Batch.create(**request.json)  # EXPECT SQL-EXT-04
    return str(cur.fetchall())


def export(path):
    cur = get()
    cur.execute("SELECT name, size_kg FROM batch ORDER BY batch_id")
    csv.writer(open(path, "w")).writerows(cur)  # EXPECT SQL-EXT-05
