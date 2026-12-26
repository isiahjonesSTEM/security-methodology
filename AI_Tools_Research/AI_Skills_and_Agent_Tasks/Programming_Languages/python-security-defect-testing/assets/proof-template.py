"""Proof test for ONE finding. Copy, rename, and fill in the three functions.

Each function runs in its own process, with the code under test on the import path and an empty
work folder that is deleted afterwards. Return True or False, nothing else.

Rules: call the real code under test, never a copy of it. Use only a harmless effect, such as
creating a marker file in the work folder. Stay on this machine. The three functions must observe
the result the same way, or control proves nothing.
"""


def normal_use(target, work):
    """Ordinary input. Return True when the code does its normal job."""
    raise NotImplementedError


def control(target, work):
    """Harmless input checked the same way as attack. Must return False."""
    raise NotImplementedError


def attack(target, work):
    """Hostile input. Return True only when the harmful effect was observed."""
    raise NotImplementedError
