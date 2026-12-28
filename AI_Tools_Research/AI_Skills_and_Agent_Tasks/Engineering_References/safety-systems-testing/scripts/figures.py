"""The arithmetic of a safety function: votes, failure numbers by two ways, bands and response time. Used by safety.py.

It checks numbers that people give. It never decides an integrity level. Simplified equations for low demand and for high demand,
as widely published for IEC 61508-6 and ISO 13849-1, and a second way that follows the failures over the years.
"""
import itertools
import math
import re

LOW = {1: (1e-2, 1e-1), 2: (1e-3, 1e-2), 3: (1e-4, 1e-3), 4: (1e-5, 1e-4)}      # average probability of failure on demand
HIGH = {1: (1e-6, 1e-5), 2: (1e-7, 1e-6), 3: (1e-8, 1e-7), 4: (1e-9, 1e-8)}     # dangerous failures per hour
PL = {"a": (1e-5, 1e-4), "b": (3e-6, 1e-5), "c": (1e-6, 3e-6), "d": (1e-7, 1e-6), "e": (1e-8, 1e-7)}
MONTH, YEAR = 730.0, 8760.0


class Wrong(ValueError):
    """A number or vote that cannot be right."""


def vote(text, n=None):
    m = re.fullmatch(r"\s*(\d+)\s*oo\s*(\d+)\s*d?\s*", str(text or ""), re.I)
    if not m or not 1 <= int(m[1]) <= int(m[2]) <= 8:
        raise Wrong(f"{text!r} is not a vote such as 2oo3")
    if n is not None and int(m[2]) != n:
        raise Wrong(f"the vote {text.strip()} needs {m[2]} channels, and {n} are given")
    return int(m[1]), int(m[2])


def expression(channels, m):
    """A vote as text for the search: at least m of these channels."""
    return " OR ".join("(" + " AND ".join(f"({c})" for c in combo) + ")" for combo in itertools.combinations(channels, m))


def target(text):
    m = re.fullmatch(r"\s*(SIL|PL)\s*[- ]?\s*([1-4a-e])\s*", str(text or ""), re.I)
    if not m or m[1].upper() == "SIL" and not m[2].isdigit() or m[1].upper() == "PL" and m[2].isdigit():
        return None
    return m[1].upper(), int(m[2]) if m[2].isdigit() else m[2].lower()


def band(kind, value, mode):
    """The level whose band holds this value, or None when it is worse than all. A better value than the best band counts as the best."""
    table = PL if kind == "PL" else LOW if mode == "low" else HIGH
    order = list(table)
    if value >= max(hi for _, hi in table.values()):
        return None
    return next((k for k in order if table[k][0] <= value < table[k][1]), order[-1])


def reaches(want, got):
    if want is None or got is None:
        return False
    return got >= want


def stage(m, n, rate, beta, test_h, repair_h=0.0, coverage=1.0, life_h=None, mode="low"):
    """One group of equal channels, where m of n have to work. Gives the value by the equation and by the way over time."""
    if not (0 <= rate < 1 and 0 <= beta <= 1 and 0 < coverage <= 1 and test_h > 0 and repair_h >= 0):
        raise Wrong("failure rate per hour, beta and coverage between 0 and 1, and a test interval are needed")
    r = n - m + 1       # so many dangerous failures take the vote away
    life_h = max(life_h or test_h, test_h)
    own = (1 - beta) * rate if n > 1 else rate
    both = beta * rate if n > 1 else 0.0
    if mode == "low":
        def part(x, share, span):
            return math.comb(n, r) * (x * share * span) ** r / (r + 1)
        value = part(own, coverage, test_h) + both * coverage * test_h / 2 + rate * repair_h * (1 if r == 1 else 0) * math.comb(n, r) + both * repair_h * (1 if r > 1 else 0)
        if coverage < 1:        # what the test does not see stays until the end of its life
            value += part(own, 1 - coverage, life_h) + both * (1 - coverage) * life_h / 2
    else:
        value = math.comb(n, r) * own ** r * test_h ** (r - 1) + both
    # the second way: follow it over its life in small steps
    steps, total = 4000, 0.0
    span = life_h if coverage < 1 else test_h
    for i in range(steps):
        t = (i + 0.5) * span / steps
        def gone(x):
            return 1 - math.exp(-x * (coverage * (t % test_h) + (1 - coverage) * t + (repair_h if r == 1 or x == both else 0)))
        q, c = gone(own), gone(both)
        lost = sum(math.comb(n, k) * q ** k * (1 - q) ** (n - k) for k in range(r, n + 1))
        total += c + (1 - c) * lost
    second = total / steps
    if mode != "low":       # failures per hour: how much is lost within one test interval
        q = 1 - math.exp(-own * test_h)
        second = (sum(math.comb(n, k) * q ** k * (1 - q) ** (n - k) for k in range(r, n + 1)) + (1 - math.exp(-both * test_h))) / test_h
    return value, second


def tolerance(level, mode):
    """Smallest number of faults that the hardware has to stand, in the table of IEC 61511-1:2016 clause 11."""
    return {1: 0, 2: 0 if mode == "low" else 1, 3: 1, 4: 2}[level]
