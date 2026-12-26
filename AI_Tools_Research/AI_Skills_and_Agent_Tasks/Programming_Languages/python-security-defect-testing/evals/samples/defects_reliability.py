"""Sample code with deliberate error handling, concurrency, resource and network defects. Never run it."""
import asyncio
import ctypes
import ftplib
import hashlib
import importlib
import json
import logging.config
import os
import socket
import struct
import threading
import time
import xml.etree.ElementTree as ET

import jinja2
import jwt
import paramiko
import requests
from flask import render_template_string
from transformers import AutoModel

lock = threading.Lock()


def swallow(step):
    try:
        step()
    except Exception:       # EXPECT PY-ERR-01
        pass


def lost_error(step):
    try:
        step()
    finally:
        return True         # EXPECT PY-ERR-02


def set_speed(rpm):
    assert 0 <= rpm <= 1800     # EXPECT PY-ERR-03
    return rpm


def is_code(value):
    return value is 5           # EXPECT PY-LOG-01


def add_alarm(name, alarms=[]):
    alarms.append(name)         # EXPECT PY-LOG-02
    return alarms


def check_token(given, expected_token):
    return given == expected_token      # EXPECT PY-CRY-01


def store_password(password):
    return hashlib.md5(password.encode()).hexdigest()   # EXPECT PY-CRY-02


def read_if_there(path):
    if os.path.exists(path):
        with open(path) as fh:          # EXPECT PY-CON-01
            return fh.read()


def update(shared, key, value):
    lock.acquire()                      # EXPECT PY-CON-02
    shared[key] = value
    lock.release()


async def poll():
    time.sleep(5)                       # EXPECT PY-CON-03


async def start(job):
    asyncio.create_task(job())          # EXPECT PY-CON-04


def load_config(path):
    return json.load(open(path))        # EXPECT PY-RES-01


def status(url):
    return requests.get(url)            # EXPECT PY-NET-01


def send_report(data):
    return requests.post("http://reports.vendor-cloud.io/in", json=data, timeout=5)     # EXPECT PY-NET-06


def read_register(conn):
    return struct.unpack(">HH", conn.recv(4))   # EXPECT PY-NET-02


def upload(host):
    return ftplib.FTP(host, timeout=5)  # EXPECT PY-NET-03


def listen(port):
    s = socket.socket()
    s.bind(("0.0.0.0", port))           # EXPECT PY-NET-04
    return s


def ssh(host):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())     # EXPECT PY-NET-05
    return c


def parse(text):
    return ET.fromstring(text)          # EXPECT PY-XML-01


def plugin(name):
    return importlib.import_module(name)    # EXPECT PY-IMP-01


def driver(name):
    return ctypes.CDLL(name)            # EXPECT PY-NAT-01


def remote_logging():
    return logging.config.listen(9999)  # EXPECT PY-LCF-01


def model(name):
    return AutoModel.from_pretrained(name, trust_remote_code=True)  # EXPECT PY-AIM-01


def page_engine():
    return jinja2.Environment()         # EXPECT PY-WEB-01


def page(text):
    return render_template_string(text)     # EXPECT PY-WEB-02


def claims(blob):
    return jwt.decode(blob, options={"verify_signature": False})    # EXPECT PY-JWT-01


def missed_timeout_in_session(url):
    s = requests.Session()
    return s.get(url)                   # KNOWN MISS PY-NET-01


def missed_race(path):
    found = os.path.exists(path)
    if found:
        os.remove(path)                 # KNOWN MISS PY-CON-01


def missed_short_read(conn):
    data = conn.recv(4)
    return struct.unpack(">HH", data)   # KNOWN MISS PY-NET-02
