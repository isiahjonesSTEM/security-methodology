from flask import Flask, request

from plantlink.report import export
from plantlink.store import connect
from plantlink.transport import read_json

app = Flask(__name__)


@app.route("/export")
def export_view():
    return str(export(connect("tags.db"), request.args["tag"], "/tmp"))


@app.route("/status")
def status_view():
    try:
        return read_json("https://plc-gateway.local/status")
    except Exception:
        pass
