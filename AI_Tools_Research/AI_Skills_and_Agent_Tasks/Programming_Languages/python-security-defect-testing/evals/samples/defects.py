"""Sample code with deliberate defects, used only to measure scan.py. Never run or import it."""
import asyncio
import os
import pickle
import random
import sqlite3
import ssl
import subprocess
import tarfile
import tempfile

import aiohttp
import httpx
import requests
import urllib3
import yaml
from flask import Flask
from requests import get as fetch

app = Flask(__name__)
VERIFY = False
DB_PASSWORD = "Tr0ub4dor-sample"              # EXPECT PY-SEC-01


def tls_call(url):
    return requests.get(url, timeout=5, verify=False)  # EXPECT PY-TLS-01


def tls_call_alias(url):
    return fetch(url, timeout=5, verify=VERIFY)   # EXPECT PY-TLS-01


def tls_httpx(url):
    with httpx.Client(verify=False) as c:      # EXPECT PY-TLS-01
        return c.get(url)


def tls_session(url):
    s = requests.Session()
    s.verify = False                           # EXPECT PY-TLS-02
    return s.get(url)


def tls_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE            # EXPECT PY-TLS-03
    return ctx


def tls_unverified():
    return ssl._create_unverified_context()    # EXPECT PY-TLS-04


def tls_process_wide():
    ssl._create_default_https_context = ssl._create_unverified_context  # EXPECT PY-TLS-04


def tls_pool():
    return urllib3.PoolManager(cert_reqs="CERT_NONE")   # EXPECT PY-TLS-05


async def tls_aiohttp(url):
    async with aiohttp.ClientSession() as s:
        async with s.get(url, ssl=False) as r:  # EXPECT PY-TLS-06
            return await r.text()


def tls_legacy(sock):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)  # EXPECT PY-TLS-07
    return ctx.wrap_socket(sock)


def tls_hostname():
    ctx = ssl.create_default_context(cafile="plant-ca.pem")
    ctx.check_hostname = False                  # EXPECT PY-TLS-08
    return ctx


def command_fstring(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True)   # EXPECT PY-CMD-01


def command_variable(cmd):
    return os.popen(cmd).read()                 # EXPECT PY-CMD-01


def command_system(name):
    os.system("tar czf backup.tgz " + name)     # EXPECT PY-CMD-01


def sql_fstring(db, tag):
    return db.execute(f"SELECT * FROM tags WHERE name = '{tag}'")   # EXPECT PY-SQL-01


def sql_variable(db, tag):
    q = "SELECT * FROM tags WHERE name = '%s'" % tag
    return db.execute(q)                        # EXPECT PY-SQL-01


def sql_format(db, table):
    return db.executescript("DELETE FROM {}".format(table))   # EXPECT PY-SQL-01


def sql_append(db, where):
    q = "SELECT * FROM alarms"
    q += " WHERE " + where
    return db.execute(q)                        # EXPECT PY-SQL-01


def load_pickle(path):
    with open(path, "rb") as fh:
        return pickle.load(fh)                  # EXPECT PY-DES-01


def load_yaml(text):
    return yaml.load(text, Loader=yaml.Loader)  # EXPECT PY-DES-01


def calculate(expr):
    return eval(expr)                           # EXPECT PY-EVL-01


def connect():
    return sqlite3.connect("x"), dict(api_key="AKsample-93jfk2")   # EXPECT PY-SEC-01


def unpack(path, dest):
    with tarfile.open(path) as tar:
        tar.extractall(dest)                    # EXPECT PY-TAR-01


def temp_name():
    return tempfile.mktemp(suffix=".cfg")       # EXPECT PY-TMP-01


def make_token():
    token = "".join(random.choice("abcdef0123456789") for _ in range(32))   # EXPECT PY-RND-01
    return token


def serve():
    app.run(host="0.0.0.0", debug=True)         # EXPECT PY-DBG-01 PY-NET-04
    asyncio.run(tls_aiohttp("https://localhost"))


def sql_loop_over_input(db, tables):
    for t in tables:
        db.execute(f"DELETE FROM {t}")          # EXPECT PY-SQL-01


def command_half_fixed(name):
    os.system("clear" if not name else "rm " + name)    # EXPECT PY-CMD-01


# ---- Known misses: real defects this scanner does not find. They count against recall. ----

def missed_config(url, settings):
    return requests.get(url, timeout=5, verify=settings["verify"])  # KNOWN MISS EXPECT PY-TLS-01


def missed_kwargs(url):
    options = {"verify": False}
    return requests.get(url, **options)                       # KNOWN MISS EXPECT PY-TLS-01


def _query(tag):
    return "SELECT * FROM tags WHERE name = '" + tag + "'"


def missed_cross_function(db, tag):
    return db.execute(_query(tag))                            # KNOWN MISS EXPECT PY-SQL-01


def missed_getattr(cmd):
    return getattr(os, "system")(cmd)                         # KNOWN MISS EXPECT PY-CMD-01
