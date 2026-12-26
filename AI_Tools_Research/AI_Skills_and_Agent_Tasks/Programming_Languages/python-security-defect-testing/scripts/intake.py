#!/usr/bin/env python3
"""Bring Python code from wherever it lives into a private work copy. The original is never changed.

  python3 intake.py SOURCE --out work/code          SOURCE is any of these:
      a folder or a single file                     on this computer, a mounted drive or a share
      a .zip, .whl, .pyz, .egg or .tar archive      extracted safely, never run
      a Jupyter notebook (.ipynb)                   code cells become one .py file
      a git address on any host                     GitHub, GitLab, Bitbucket, Azure DevOps, your own server
      -                                             code pasted on standard input
  python3 intake.py --where work/code FILE:LINE     the original place of a line, such as a notebook cell

The copy is its own local git repository, so fixes can be tested and compared even when the original
has no version control. Exit codes: 0 = done, 2 = error.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile

MAX_FILES, MAX_BYTES = 200_000, 4 * 1024 ** 3
ARCHIVES = (".zip", ".whl", ".pyz", ".egg", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")
SKIP = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
GIT = re.compile(r"^(https?://|ssh://|git@[\w.-]+:)[^\s]+$")


def git(folder, *args):
    p = subprocess.run(["git", "-C", folder, "-c", "user.name=intake", "-c", "user.email=intake@localhost", *args],
                       capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"git {args[0]}: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


def inside(base, name):
    path = os.path.realpath(os.path.join(base, name))
    if os.path.isabs(name) or path != base and not path.startswith(base + os.sep):
        raise RuntimeError(f"archive member {name!r} points outside the work folder; not extracted")
    return path


def extract(source, out):
    """Regular files only: no links, no devices, no absolute or parent paths, and a size limit."""
    base, total, count = os.path.realpath(out), 0, 0

    def save(name, stream):
        nonlocal total, count
        path = inside(base, name.replace("\\", "/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        count += 1
        with open(path, "wb") as fh:
            while True:
                part = stream.read(1 << 20)
                if not part:
                    break
                total += len(part)
                if total > MAX_BYTES or count > MAX_FILES:
                    raise RuntimeError("archive is larger than the limit; stopped")
                fh.write(part)
    if zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as z:
            for m in z.infolist():
                if not m.is_dir() and not stat.S_ISLNK(m.external_attr >> 16):
                    with z.open(m) as s:
                        save(m.filename, s)
    elif tarfile.is_tarfile(source):
        with tarfile.open(source) as t:
            for m in t:
                if m.isreg():
                    save(m.name, t.extractfile(m))
    else:
        raise RuntimeError("not a readable zip or tar archive")


def notebook(path, rel, places):
    """Code cells as one .py file. Notebook commands are kept as comments so the file still parses."""
    with open(path, encoding="utf-8") as fh:
        cells = json.load(fh).get("cells", [])
    lines, where = [], {}
    for n, cell in enumerate(cells, 1):
        if cell.get("cell_type") != "code":
            continue
        source = cell.get("source", "")
        lines.append(f"# ---- cell {n} ----")
        for k, line in enumerate(("".join(source) if isinstance(source, list) else source).splitlines(), 1):
            lines.append(re.sub(r"^(\s*)([%!?].*)$", r"\1pass  # notebook command: \2", line))
            where[len(lines)] = f"{rel}, cell {n}, line {k}"
    with open(path + ".py", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    places[rel + ".py"] = where


def take(source, out, ref=None):
    if os.path.exists(out) and os.listdir(out):
        raise RuntimeError(f"{out} is not empty; choose a new folder")
    os.makedirs(out, exist_ok=True)
    if source == "-":
        kind = "pasted code"
        with open(os.path.join(out, "pasted.py"), "w", encoding="utf-8") as fh:
            fh.write(sys.stdin.read())
    elif GIT.match(source):
        kind = "git"
        if re.match(r"https?://[^/@\s]+:[^/@\s]+@", source):
            raise RuntimeError("the address contains a password or token; use a git credential helper")
        p = subprocess.run(["git", "clone", "--quiet", *(["--branch", ref] if ref else []), "--", source, out],
                           capture_output=True, text=True, env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
        if p.returncode:
            raise RuntimeError(f"git clone: {p.stderr.strip()[-300:]}")
    elif os.path.isdir(source):
        kind = "folder"
        real = os.path.realpath(source)
        if os.path.realpath(out).startswith(real + os.sep):
            raise RuntimeError("put the work copy outside the source folder")
        shutil.copytree(real, out, dirs_exist_ok=True, symlinks=True, ignore=lambda d, names: [n for n in names if n in SKIP])
    elif os.path.isfile(source):
        kind = "archive" if source.lower().endswith(ARCHIVES) else "file"
        extract(source, out) if kind == "archive" else shutil.copy(source, out)
    else:
        raise RuntimeError(f"cannot find {source}")
    places, hashes = {}, {}
    for folder, dirs, files in os.walk(out):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for name in files:
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, out).replace(os.sep, "/")
            if os.path.islink(path):
                continue
            if name.endswith(".ipynb"):
                try:
                    notebook(path, rel, places)
                except (ValueError, OSError) as exc:
                    print(f"NOT READ  {rel}: {exc}")
            with open(path, "rb") as fh:
                hashes[rel] = hashlib.sha256(fh.read()).hexdigest()
    record = {"source": source if source != "-" else "pasted code", "kind": kind, "files": len(hashes), "places": places, "sha256": hashes}
    if kind != "git":
        git(out, "init", "-q", "-b", "main")
    else:
        record["commit"] = git(out, "rev-parse", "HEAD")
    with open(os.path.join(out, ".git", "intake.json"), "w", encoding="utf-8") as fh:
        json.dump(record, fh)       # kept inside .git, so it is never part of the code
    if git(out, "status", "--porcelain"):
        git(out, "add", "-A", "-f")
        git(out, "commit", "-q", "-m", "As received")
    return record


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source")
    ap.add_argument("line", nargs="?")
    ap.add_argument("--out")
    ap.add_argument("--ref", help="branch or tag of a git source")
    ap.add_argument("--where", action="store_true")
    a = ap.parse_args()
    try:
        if a.where:
            with open(os.path.join(a.source, ".git", "intake.json"), encoding="utf-8") as fh:
                r = json.load(fh)
            name, _, n = (a.line or "").rpartition(":")
            print(r["places"].get(name, {}).get(n) or f"{r['source']}: {name}, line {n}")
            return 0
        if not a.out:
            ap.error("--out is needed")
        r = take(a.source, a.out, a.ref)
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(f"{r['files']} files from {r['kind']} copied to {a.out}. The original was not changed." +
          (f" {len(r['places'])} notebooks converted." if r["places"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
