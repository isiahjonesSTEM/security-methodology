"""Interfaces with their checks in place and current Python features. scan.py must stay silent here."""
import collections.abc
import datetime
import logging

from fastapi import Depends, FastAPI, HTTPException
from flask import Flask, request
from flask_login import login_required
from pydantic import BaseModel
from unittest import mock

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1_000_000
api = FastAPI()
log = logging.getLogger(__name__)


class Setpoint(BaseModel):
    value: float


@app.route("/setpoint", methods=["POST"])
@login_required
def write_setpoint():
    value = float(request.form["value"])
    if not 0 <= value <= 100:
        return "out of range", 400
    return store(value)


@api.post("/setpoint")
def api_setpoint(body: Setpoint, user=Depends(current_user)):
    return store(body.value)


@app.get("/tag/<int:number>")
def read_tag(number):
    return lookup(number)


@app.get("/mode")
def read_mode():
    mode = request.args.get("mode")
    if mode not in ("auto", "manual"):
        raise HTTPException(400)
    return lookup(mode)


@app.get("/health")
def health():
    try:
        return probe()
    except Exception:
        log.exception("probe failed")
        return "unavailable", 503


@app.route("/upload", methods=["PUT"])
@login_required
def upload():
    return save(request.get_data())


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def is_mapping(x):
    return isinstance(x, collections.abc.Mapping)


@mock.patch("plantlink.transport.read_json")
def patched_test(fake):
    fake.side_effect = ValueError()
