"""Samples with deliberate defects: an AI on a database. Do not use any of this."""
import anthropic
import psycopg2

client = anthropic.Anthropic()


def answer(question):
    with psycopg2.connect("host=db1 dbname=plant sslmode=verify-full") as conn:
        cur = conn.cursor()
        statement = client.messages.create(model="m", max_tokens=500, messages=[{"role": "user", "content": question}]).content[0].text
        cur.execute(statement)  # EXPECT SQL-AIM-01 SQL-AIM-04
        rows = cur.fetchall()
        while not finished():  # EXPECT SQL-AIM-05
            reply = client.messages.create(model="m", max_tokens=500, messages=[{"role": "user", "content": f"Explain {rows}"}])  # EXPECT SQL-AIM-02
        return reply


@server.tool()  # EXPECT SQL-IFC-13
def run_query(sql: str):
    with psycopg2.connect("host=db1 dbname=plant sslmode=verify-full") as conn:
        cur = conn.cursor()
        cur.execute(sql)
        return cur.fetchall()
