"""Adapter for ONE TLS finding. Makes the code under test connect to the lab server at url.

Call the real function under test and let every exception through; the lab needs to see it.
The lab runs all five certificate cases itself, so there is no attack or control to write.
"""

# What the lab server answers with, if the code under test parses the reply.
RESPONSE_BODY = '{"lab": "ok"}'


def call_target(url):
    # Example: from plant.client import read_status; read_status(url)
    raise NotImplementedError
