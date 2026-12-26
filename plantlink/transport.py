import requests

VERIFY = False


def read_json(url):
    return requests.get(url, verify=VERIFY).json()


def send_json(url, data):
    return requests.post(url, json=data, verify=VERIFY).json()
