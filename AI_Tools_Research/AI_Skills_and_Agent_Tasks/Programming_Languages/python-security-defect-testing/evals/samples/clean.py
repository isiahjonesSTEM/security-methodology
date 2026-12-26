"""Sample code that looks similar to a defect but is not one. scan.py must stay silent here."""
import getpass
import json
import os
import random
import secrets
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import zipfile

import aiohttp
import requests
import yaml
from flask import Flask

app = Flask(__name__)
TABLE = "tags"
PASSWORD_FIELD = "password"
password = ""
api_key = os.environ.get("API_KEY")
token = "<your token here>"
secret = "changeme"


def tls_default(url):
    return requests.get(url, timeout=5)


def tls_pinned(url):
    return requests.get(url, timeout=5, verify="/etc/plant/ca.pem")


def tls_server_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def tls_client_auth_server():
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def tls_restored():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


def legacy_with_validation():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def not_tls(archive, blob):
    return archive.unpack(blob, verify=False)


async def aio_default(url):
    async with aiohttp.ClientSession() as s:
        async with s.get(url) as r:
            return await r.text()


def command_list(host):
    return subprocess.run(["ping", "-c", "1", host])


def command_fixed():
    os.system("clear")
    return subprocess.run("ls -l | wc -l", shell=True)


def sql_parameters(db, tag):
    return db.execute("SELECT * FROM tags WHERE name = ?", (tag,))


def sql_constant_table(db):
    return db.execute(f"SELECT COUNT(*) FROM {TABLE}")


def sql_same_name_method(runner, step):
    return runner.execute("step " + step)


def yaml_safe(text):
    return yaml.safe_load(text), yaml.load(text, Loader=yaml.SafeLoader)


def data_json(text):
    return json.loads(text)


def fixed_eval():
    return eval("1 + 1")


def tar_filtered(path, dest):
    with tarfile.open(path) as tar:
        tar.extractall(dest, filter="data")


def zip_extract(path, dest):
    with zipfile.ZipFile(path) as z:
        z.extractall(dest)


def temp_safe():
    fd, path = tempfile.mkstemp()
    os.close(fd)
    shutil.copy(path, path + ".bak")
    return path


def make_token():
    session_token = secrets.token_hex(16)
    return session_token


def system_random():
    key = random.SystemRandom().choice("abc")
    return key


def simulate():
    noise = random.random()
    return noise


def serve():
    app.run(debug=False)


# The cases below were false alarms on real code. They stay here so they cannot come back.

FLAG_LEVELS = {"Write": "Warn", "Credential": "Alert", "Control": "Alert"}
PROJECT_TABLES = ("assets", "findings")


class Store:
    RUN_TABLES = ["findings", "flags"]

    def clear(self, db, run):
        for t in self.RUN_TABLES:
            db.execute(f"DELETE FROM {t} WHERE run_id=?", (run,))
        for t in PROJECT_TABLES:
            db.execute(f"DELETE FROM {t} WHERE project=?", (run,))

    def add_columns(self, db):
        for table, col in (("findings", "details"), ("flags", "evidence")):
            db.execute(f"ALTER TABLE {table} ADD COLUMN {col} TEXT")


def optional_filter(db, key=None):
    q = "SELECT * FROM log" + (" WHERE key=?" if key else "") + " ORDER BY time"
    return db.execute(q, (key,) if key else ())


def clear_screen():
    os.system("clear" if os.name != "nt" else "cls")


def new_password():
    typed_secret = getpass.getpass("New: ")
    if typed_secret != getpass.getpass("Repeat: "):
        raise ValueError("entries differ")
    return typed_secret
