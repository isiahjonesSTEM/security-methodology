"""Look-alikes of the reliability defects that are correct. scan.py must stay silent here."""
import asyncio
import ctypes
import hashlib
import hmac
import importlib
import json
import logging
import os
import socket
import struct
import threading

import jinja2
import jwt
import paramiko
import requests
from flask import render_template
from transformers import AutoModel

lock = threading.Lock()
log = logging.getLogger(__name__)


def logged(step):
    try:
        step()
    except Exception:
        log.exception("step failed")


def narrow(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def cleanup(step, done):
    try:
        return step()
    finally:
        for item in done:
            if item:
                break


def set_speed(rpm):
    if not 0 <= rpm <= 1800:
        raise ValueError("speed out of range")
    return rpm


def is_none(value):
    return value is None or value is True


def add_alarm(name, alarms=None):
    alarms = alarms or []
    alarms.append(name)
    return alarms


def read_only_default(names=()):
    return len(names)


def check_token(given, expected_token):
    return hmac.compare_digest(given, expected_token)


def token_kind(token_type, other):
    return token_type == other


def file_checksum(data):
    return hashlib.md5(data).hexdigest()


def store_password(password, salt):
    return hashlib.scrypt(password, salt=salt, n=2 ** 15, r=8, p=1)


def read_if_there(path):
    try:
        with open(path) as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def update(shared, key, value):
    with lock:
        shared[key] = value


def update_by_hand(shared, key, value):
    lock.acquire()
    try:
        shared[key] = value
    finally:
        lock.release()


async def poll():
    await asyncio.sleep(5)


async def start(job, tasks):
    task = asyncio.create_task(job())
    tasks.add(task)
    task.add_done_callback(tasks.discard)


def load_config(path):
    with open(path) as fh:
        return json.load(fh)


def status(url):
    return requests.get(url, timeout=5)


def send_report(data):
    requests.post("https://reports.vendor-cloud.io/in", json=data, timeout=5)
    return requests.get("http://192.168.1.20/status", timeout=5)


def read_register(conn):
    data = b""
    while len(data) < 4:
        part = conn.recv(4 - len(data))
        if not part:
            raise ConnectionError("closed early")
        data += part
    return struct.unpack(">HH", data)


def listen(port):
    s = socket.socket()
    s.bind(("127.0.0.1", port))
    return s


def ssh(known):
    c = paramiko.SSHClient()
    c.load_host_keys(known)
    c.set_missing_host_key_policy(paramiko.RejectPolicy())
    return c


def plugin():
    return importlib.import_module("plantlink.plugins")


def driver():
    return ctypes.CDLL("/usr/lib/libmodbus.so.5")


def model(name):
    return AutoModel.from_pretrained(name, trust_remote_code=False)


def page_engine():
    return jinja2.Environment(autoescape=True)


def page(name):
    return render_template("page.html", name=name)


def claims(blob, key):
    return jwt.decode(blob, key, algorithms=["RS256"])
