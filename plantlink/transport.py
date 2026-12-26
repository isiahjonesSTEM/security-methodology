import os

import requests

CA_FILE = os.environ.get("PLANT_CA_FILE") or True
TIMEOUT = 10


def read_json(url):
    return requests.get(url, timeout=TIMEOUT, verify=CA_FILE).json()


def send_json(url, data):
    return requests.post(url, json=data, timeout=TIMEOUT, verify=CA_FILE).json()
