"""Labels in the samples: a comment EXPECT KT-XXX-00 at the end of a line says what the scan has to find there. The scan gets the sample without the labels."""
import os
import re

ID = r"(?:KT-[A-Z]{3}|EXP)-\d\d"
LABEL = re.compile(rf"[ \t]*(?://|#|;|<!--)[ \t]*EXPECT ({ID}(?: {ID})*)(?:[ \t]*-->)?")


def labels(path):
    out = set()
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            m = LABEL.search(line)
            if m:
                out |= {(n, r) for r in re.findall(ID, m[1])}
    return out


def without(path, target):
    """The same file without its labels."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(re.sub(LABEL.pattern, "", text))


def project(source, target):
    """A copy of a sample project without labels, under the real file names. In the catalog, build files end with .sample, so that no service reads them as ours.
    Returns the labels as (file, line, check)."""
    want = set()
    for b, _, fs in os.walk(source):
        for n in fs:
            path = os.path.join(b, n)
            rel = os.path.relpath(path, source)
            rel = rel[:-7] if rel.endswith(".sample") else rel
            without(path, os.path.join(target, rel))
            want |= {(rel.replace(os.sep, "/"), n, r) for n, r in labels(path)}
    return want
