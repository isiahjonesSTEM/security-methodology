"""Samples with deliberate defects: a bridge from OPC to SQL. Do not use any of this."""
import pyodbc
from opcua import Client

conn = pyodbc.connect("Driver={SQL Server Native Client 11.0};Server=hist1;Database=plant;Uid=sa;Pwd=River-Song-64;Encrypt=no")  # EXPECT SQL-OLD-05 SQL-PRV-01 SQL-IFC-12 SQL-CRY-01 SQL-RES-08


def store(tag, value):
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO measurement (tag, value, ts) VALUES (?, ?, SYSUTCDATETIME())", tag, value)  # EXPECT SQL-IFC-01 SQL-IFC-02
    except pyodbc.Error:  # EXPECT SQL-IFC-03
        pass


def find(name, order):
    cur = conn.cursor()
    cur.execute("SELECT tag FROM tag_list WHERE name = '" + name + "'")  # EXPECT SQL-INJ-02
    cur.execute(f"SELECT tag FROM tag_list ORDER BY {order}")  # EXPECT SQL-INJ-04
    cur.execute("SELECT * FROM measurement WHERE tag = ?", name)  # EXPECT SQL-EXT-02 SQL-RES-01
    row = cur.fetchone()
    return row[3], float(row[2])  # EXPECT SQL-IFC-11 SQL-IFC-08
