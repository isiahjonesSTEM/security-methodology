#!/usr/bin/env python3
"""Map everything the SQL of a project uses against the full surface of the language.

  python3 surface.py TARGET [--engine "..."] [--out surface.json]     databases, statements, types, functions, procedures and settings in use
  python3 surface.py --self-check                                    every name that the databases on this computer know is classified

The surface is references/language-surface.md. The self-check starts private copies of the databases that are installed here, and asks them for
all their functions, words, types and settings. Exit codes: 0 = done, 1 = something is not classified, 2 = error.
"""
import argparse
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engines              # noqa: E402
import scan                 # noqa: E402
import sqlmodel as M        # noqa: E402
from project import Context     # noqa: E402

PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "references", "language-surface.md")
# What PostgreSQL offers to people: without the functions behind operators, types, indexes, casts and aggregates.
OPEN_TO_ALL = """SELECT DISTINCT p.proname FROM pg_proc p WHERE p.pronamespace = 'pg_catalog'::regnamespace AND p.oid NOT IN (SELECT oprcode FROM pg_operator) AND p.oid NOT IN (SELECT oprrest FROM pg_operator) AND p.oid NOT IN (SELECT oprjoin FROM pg_operator)
 AND p.oid NOT IN (SELECT unnest(ARRAY[typinput, typoutput, typreceive, typsend, typmodin, typmodout, typanalyze, typsubscript]::oid[]) FROM pg_type) AND p.oid NOT IN (SELECT amproc FROM pg_amproc) AND p.oid NOT IN (SELECT castfunc FROM pg_cast) AND p.oid NOT IN (SELECT conproc FROM pg_conversion)
 AND p.oid NOT IN (SELECT unnest(ARRAY[aggtransfn, aggfinalfn, aggcombinefn, aggserialfn, aggdeserialfn, aggmtransfn, aggminvtransfn, aggmfinalfn]::oid[]) FROM pg_aggregate) AND p.oid NOT IN (SELECT unnest(ARRAY[prsstart, prstoken, prsend, prsheadline, prslextype]::oid[]) FROM pg_ts_parser) AND p.oid NOT IN (SELECT unnest(ARRAY[tmplinit, tmpllexize]::oid[]) FROM pg_ts_template)"""


def load():
    """{section: [(pattern, names, risk, test)]}"""
    out, section = collections.defaultdict(list), ""
    with open(PAGE, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                section = line[3:].strip()
            cells = [c.strip() for c in re.split(r"\|(?=\s)", line.rstrip()[1:].rstrip("|") + " ")] if line.startswith("| `") else []
            if len(cells) >= 3:
                names = re.findall(r"`([^`]+)`", cells[0])
                out[section].append((re.compile("|".join(re.escape(n.lower()).replace(r"\*", r"[\w$.]*") for n in names)), names, cells[1], cells[2]))
    return dict(out)


def find(page, section, name):
    """The row that names it exactly, else the first with a pattern that fits."""
    rows = page.get(section, [])
    name = name.lower()
    return next((r for r in rows if name in (n.lower() for n in r[1])), None) or next((r for r in rows if r[0].fullmatch(name)), None)


def self_check():
    page = load()
    bad, seen = [], collections.Counter()

    def look(where, section, names):
        for n in names:
            if n is None:
                continue
            seen[where] += 1
            if not find(page, section, str(n)):
                bad.append(f"{where}: {n}")
    look("statement words", "Statements", sorted(w for w in M.STARTS if w not in ("REMARK", "MSG")))
    for family in M.DIALECTS:
        if family not in ("ansi", "embedded", "zen", "cloud", "timeseries", "historian", "stream", "tsql", "hana", "sybase", "mysql") and not any(re.search(M.NAMES[family], n, re.I) for r in page["Databases"] for n in r[1]):
            bad.append(f"database {family}")
    asked = []
    for dialect, questions in (("sqlite", (("Functions", "SELECT DISTINCT name FROM pragma_function_list WHERE name NOT LIKE '%>%'"), ("Settings", "SELECT name FROM pragma_pragma_list"))),
                               ("postgres", (("Functions", OPEN_TO_ALL), ("Settings", "SELECT name FROM pg_settings"), ("Types", "SELECT typname FROM pg_type WHERE typtype = 'b' AND typname !~ '^_' AND typnamespace = 'pg_catalog'::regnamespace"))),
                               ("mysql", (("Functions", "SELECT LOWER(function) FROM information_schema.sql_functions"), ("Settings", "SELECT LOWER(variable_name) FROM information_schema.global_variables")))):
        try:
            with engines.copy_for(dialect) as c:
                s = c.session()
                for section, q in questions:
                    look(f"{c.label} {section.lower()}", section, [r[0] for r in s.run(q, 30)])
                asked.append(f"{c.label} {c.version()}")
        except engines.Missing as exc:
            print(f"NOT ASKED {dialect}: {exc}")
        except engines.DatabaseError as exc:
            print(f"NOT ASKED {dialect}, a part of it: {exc}")
    total = sum(len(r[1]) for rows in page.values() for r in rows)
    print(f"{sum(len(x) for x in page.values())} groups with {total} names and patterns; {sum(seen.values())} names checked with {', '.join(asked) or 'no database'}")
    for b in sorted(set(bad)):
        print(f"NOT CLASSIFIED {b}")
    return 1 if bad else 0


def survey(root, engine=None, facts=None):
    c, page = Context(root, engine, facts), load()
    used = {k: collections.defaultdict(collections.Counter) for k in ("Statements", "Types", "Functions", "System procedures and packages")}
    unknown = collections.Counter()
    mine = set(c.procedures) | set(c.tables) | set(c.views)

    def count(section, name):
        row = find(page, section, name)
        if row:
            used[section][" ".join(row[1][:3])][name.lower()] += 1
        return row
    for u, s, m, lang in c.every():
        count("Statements", s.kind)
        for i, x in enumerate(s.t[:-1]):
            if x.kind != M.WORD:
                continue
            nxt = s.t[i + 1].text
            full = x.text + ("." + s.t[i + 2].text if nxt == "." and i + 2 < len(s.t) else "")
            if re.match(r"(?i)(?:sp_|xp_|dbms_|utl_|ords|rdb\$|mon\$|sysproc|cron|httpuritype)", x.text):
                if not (count("System procedures and packages", x.text) or count("System procedures and packages", full)):
                    unknown[x.text.lower()] += 1
            elif nxt == "(" and x.up not in M.STARTS and x.up not in mine and x.up not in ("IN", "AND", "OR", "NOT", "ON", "EXISTS", "OVER", "KEY", "CHECK", "AS", "BY", "INTO", "TOP", "ANY", "ALL", "SOME", "UNION", "WHERE", "THEN", "WHEN", "USING", "UNIQUE", "FROM", "INDEX", "INCLUDE", "PARTITION", "OF", "PRIMARY", "REFERENCES", "VALUES", "LIKE", "BETWEEN", "IS", "IDENTITY") and (i == 0 or s.t[i - 1].up not in ("TABLE", "INTO", "INDEX", ".", "VIEW", "CONSTRAINT", "REFERENCES", "ON", "EXISTS")) and not M.TEXTUAL.match(x.text) and not M.NUMERIC.match(x.text):
                if not count("Functions", x.text):
                    unknown[x.text.lower()] += 1
    for t in c.tables.values():
        for k in t.columns.values():
            name = re.split(r"[( ]", k["type"])[0]
            if name and not count("Types", name):
                unknown["type " + name.lower()] += 1
    versions = collections.Counter(f"{u.dialect} {u.version}".strip() for u in c.units())
    rows = {k: [{"names": dict(n.most_common(12)), "risk": next(r[2] for r in page[k] if " ".join(r[1][:3]) == key), "test": next(r[3] for r in page[k] if " ".join(r[1][:3]) == key)} for key, n in sorted(v.items(), key=lambda x: -sum(x[1].values()))] for k, v in used.items()}
    return {"files": len(c.files), "databases": dict(versions.most_common()), "not_scanned": c.problems, "procedures": len(c.procedures), "tables": len(c.tables), "used": rows, "not_in_the_map": dict(unknown.most_common(200))}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--engine")
    ap.add_argument("--facts")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        if a.self_check:
            return self_check()
        if not a.target:
            ap.error("give a target or --self-check")
        r = survey(a.target, a.engine, scan.load(a.facts))
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    print(f"{r['files']} files, {r['procedures']} procedures, {r['tables']} tables; written for: {', '.join(f'{k} ({v})' for k, v in r['databases'].items())}")
    for section, rows in r["used"].items():
        for x in rows:
            print(f"  {section[:10]:<11}{sum(x['names'].values()):>5}  {', '.join(list(x['names'])[:8])}\n{'':<20}test: {x['test']}")
    if r["not_in_the_map"]:
        print("  Not in the map, so look at them yourself: " + ", ".join(list(r["not_in_the_map"])[:30]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
