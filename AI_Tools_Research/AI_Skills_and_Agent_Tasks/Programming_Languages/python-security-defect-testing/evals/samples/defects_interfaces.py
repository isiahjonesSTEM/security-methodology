"""Sample interfaces and old Python features with deliberate gaps. Never run it."""
import collections
import datetime
import inspect
import telnetlib            # EXPECT PY-OLD-01

from flask import Flask, request

app = Flask(__name__)


@app.route("/setpoint", methods=["POST"])
def write_setpoint():       # EXPECT PY-API-01
    return store(request.form["value"])     # EXPECT PY-API-02


@app.get("/tag/<name>")
def read_tag(name):
    return lookup(name)     # EXPECT PY-API-02


@app.get("/health")
def health():
    try:
        return probe()
    except Exception as exc:
        return str(exc)     # EXPECT PY-API-03


@app.route("/upload", methods=["PUT"])
def upload():               # EXPECT PY-API-01
    return save(request.get_data())     # EXPECT PY-API-04


def old_calls(f):
    inspect.getargspec(f)           # EXPECT PY-OLD-02
    return datetime.datetime.utcnow()       # EXPECT PY-OLD-02


def old_types(x):
    return isinstance(x, collections.Mapping)       # EXPECT PY-OLD-02


def remote(host):
    return telnetlib.Telnet(host, timeout=5)        # EXPECT PY-NET-03
