import subprocess

from plantlink.store import tag_rows


def export(db, name, folder):
    rows = tag_rows(db, name)
    subprocess.run(f"tar czf {folder}/{name}.tgz {folder}", shell=True)
    return rows
