#!/usr/bin/env python3
"""Show how findings connect, which share a cause, what to fix first and which skill comes next.

  python3 connect.py TARGET [--results results.json] [--facts facts.json] [--dispositions FILE] --out DIR

Every finding stays listed on its own. On top of that this groups findings that share a cause, traces how
outside input can reach each one, and gives one fix order with a reason for every position.
Writes connections.json and connections.md. Exit codes: 0 = done, 2 = error.
"""
import argparse
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan as scanner      # noqa: E402
import interfaces           # noqa: E402
from checks_logic import target     # noqa: E402
from checks_plant import PLANT      # noqa: E402
from project import CONTROL, Context, bare, sources     # noqa: E402
from rules import KIND      # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SHARED = os.path.join(HERE, "..", "..", "..", "interdependencies.json")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")


def graph(c):
    """Programs, procedures, triggers and tables, who uses whom, and what takes data from outside."""
    info, calls = {}, collections.defaultdict(set)
    procs = {n: (u.path, m.name) for n, (u, m) in c.procedures.items() if n != "<BLOCK>"}
    table = lambda t: ("table", t.lower())
    for u, s, m, lang in c.every():
        key = (u.path, m.name if m else "<file>" if lang else f"line {s.line}")      # one statement of a script says nothing about the next one
        text = c.files.get(u.path, "")
        entry = info.setdefault(key, {"outside": False, "kind": "program" if lang else "code"})
        if lang and (re.search(PLANT, text) or "\x01" in u.source or re.search(r"\?|:\w+|%s|@\w+|\$\d", u.source)):
            entry["outside"] = True
        if m and m.params and m.kind != "TRIGGER":
            entry["outside"] = True             # whoever may call it gives the values
        if s.kind in ("BULK", "COPY", "LOAD", "RECEIVE") or re.search(r"\bOPENROWSET\b|\bOPENQUERY\b|\bRECEIVE\b", s.n):
            entry["outside"] = True
        for w in set(re.findall(r"[\w$]+(?:\.[\w$]+)*", s.n)):
            p = procs.get(bare(w))
            if p and p != key:
                calls[key].add(p)
        to = bare(target(s))
        for t, _ in sources(s.n):
            if t in c.tables or t in c.views or t == to:
                info.setdefault(table(t), {"outside": False, "kind": "table"})
                if t == to:
                    calls[key].add(table(t))
                else:
                    calls[table(t)].add(key)    # what stands in the table goes on into this code
    for t in c.triggers:
        key = (t["unit"].path, t["module"].name)
        info.setdefault(key, {"outside": False, "kind": "code"})
        info.setdefault(table(t["table"]), {"outside": False, "kind": "table"})
        calls[table(t["table"])].add(key)
    for path, text in c.files.items():
        if re.search(r"(?i)write_register|write_coil|write_tag|writeTag|WriteBlock|set_value\(", text):
            info.setdefault((path, "<file>"), {"outside": False, "kind": "program"})["device"] = True
    return info, calls


def route_in(key, info, callers):
    """Shortest call path from a function that takes outside data to this one."""
    seen, queue = {key: None}, collections.deque([key])
    while queue:
        k = queue.popleft()
        if info.get(k, {}).get("outside"):
            path = [k]
            while seen[path[-1]] is not None:
                path.append(seen[path[-1]])
            return [f"{f}:{n}" for f, n in path]
        for c in sorted(callers[k]):
            if c not in seen:
                seen[c] = k
                queue.append(c)
    return None


def groups_of(findings, info, calls):
    """Findings that share a cause: same function, same shared setting, or the same pattern repeated."""
    out, by_scope, by_name, by_rule = [], collections.defaultdict(list), collections.defaultdict(list), collections.defaultdict(list)
    for f in findings:
        if f["scope"] != "<file>":
            by_scope[(f["file"], f["scope"])].append(f)
        for n in f["names"]:
            if len(n) > 2:
                by_name[(f["file"], n.lower())].append(f)
        by_rule[f["rule"]].append(f)
    for (file, name), fs in by_name.items():
        if len(fs) > 1:
            out.append(("same value", f"`{name}` in {file}", "Bind or check the value once, where it comes in", fs))
    for (file, scope), fs in by_scope.items():
        if len(fs) > 1:
            out.append(("same procedure", f"`{scope}` in {file}", "Repair the procedure in one change so it is retested once", fs))
    for rule, fs in by_rule.items():
        if len({(f["file"], f["scope"]) for f in fs}) > 1:
            out.append(("repeated pattern", f"{rule} {fs[0]['title']}",
                        "Write one safe procedure or view, move every use to it, and add a check that stops new copies", fs))
    ids = {}
    result = []
    rank = ("same value", "same procedure", "repeated pattern")     # the most exact cause names the group
    for kind, where, action, fs in sorted(out, key=lambda x: (-len(x[3]), rank.index(x[0]), x[1])):
        key = tuple(sorted(f["fingerprint"] for f in fs))
        if key in ids:
            continue
        ids[key] = True
        result.append({"id": f"G{len(result) + 1}", "kind": kind, "where": where, "systemic_fix": action, "findings": list(key)})
    return result


def next_skills(tags, links, available):
    out = []
    for link in links:
        if any(w == "any" or t.startswith(w) for w in link["when"] for t in tags):
            out.append({"capability": link["needs"], "because": link["because"],
                        "skill": available.get(link["needs"])})
    return out


def to_plant(key, calls, info):
    """Shortest way from here to a device, or to a table that goes to control."""
    seen, queue = {key: None}, collections.deque([key])
    while queue:
        k = queue.popleft()
        if info.get(k, {}).get("device") or k[0] == "table" and re.fullmatch(CONTROL, k[1].upper()):
            path = [k]
            while seen[path[-1]] is not None:
                path.append(seen[path[-1]])
            return [f"{f}:{n}" for f, n in reversed(path)]
        for n in sorted(calls.get(k, ())):
            if n not in seen:
                seen[n] = k
                queue.append(n)
    return None


TIERS = {   # by check or group: (position, why)
    "SQL-SEC-01": (1, "A secret in a script is in every copy of it; replace the secret itself first, the script second"), "SQL-SEC-06": (1, "Anybody can guess it; replace it now"), "SQL-DIA-04": (1, "Everybody knows this account; replace the password now"),
    "SQL-EXT-06": (1, "Whoever has the file has the account; replace the secret first"), "SQL-IFC-12": (1, "Whoever has the file has the account; replace the secret first"), "SQL-OUT-05": (1, "It opens another server, too; replace the secret first"),
    "SQL-CRY-03": (2, "No password is needed, so nothing else protects"), "SQL-CFG-01": (3, "A protection is switched off for everybody"), "SQL-OLD-01": (4, "No security fixes come any more; what protects around it comes first, and a new version changes every later test"),
    "SQL-OLD": (5, "Stops or changes on the way to a newer version"), "SQL-SAF": (3, "Equipment or people can be harmed; a functional safety person must look at it"), "SQL-PRV": (4, "Every other defect reaches as far as these rights"), "SQL-QLT": (7, "Makes other defects harder to find and to test")}


def key_of(f, c, starts):
    """The part of the map in which a finding stands."""
    if f["scope"] != "<file>" or f["file"] not in starts:
        return (f["file"], f["scope"])
    before = [n for n in starts[f["file"]] if n <= f["line"]]
    return (f["file"], f"line {before[-1]}" if before else "<file>")


def tier_of(f, kind, path, plant):
    rule = f["rule"]
    if rule in ("EXP-01", "EXP-02"):
        return 1, "Treat it as already exposed if this repository is or was public; replace credentials first"
    if rule.startswith("EXP-"):
        return 3, "An outside party can reach or influence this"
    for k in (rule, rule[:7]):
        if k in TIERS:
            return TIERS[k]
    if kind == "run" and plant:
        return 2, "A changed statement can reach a table that goes to control"
    if kind == "run" and path:
        return 2, "Outside input can change what the database runs"
    if plant and rule[4:7] in ("TYP", "NUL", "LOG", "TIM", "TRN", "IFC", "ERR", "TRG", "SCH"):
        return 3, "A wrong value from here goes on into control"
    if kind == "expose" and path:
        return 3, "Outside input can reach rights or data"
    if kind == "run":
        return 4, "Can run or change something, but no way from outside was found"
    if kind == "expose":
        return 5, "Weak protection, but no way from outside was found"
    if rule[4:7] in ("TRN", "ERR", "IFC", "BAK", "MIG", "TRG"):
        return 5, "Data can be lost or wrong without anybody seeing it"
    return 6, "The result or the operation can be wrong"


def analyze(root, results=None, dispositions=None, facts=None, engine=None):
    c = Context(root, engine, facts)
    found = scanner.scan(root, dispositions, context=c)
    findings = [f for f in found["findings"] if f["status"] == "open"]
    tested = {r["finding"]["fingerprint"]: r["result"] for r in (results or {}).get("results", [])}
    info, calls = graph(c)
    callers = collections.defaultdict(set)
    for a, bs in calls.items():
        for b in bs:
            callers[b].add(a)
    groups = groups_of(findings, info, calls)
    with open(SHARED, encoding="utf-8") as fh:
        links = [x for x in json.load(fh)["links"] if x["from"] == "defect-testing:sql"]
    with open(CATALOG, encoding="utf-8") as fh:
        available = {x: s["name"] for s in json.load(fh)["skills"] for x in s["capabilities"]}
    starts = {u.path: sorted(s.line for s in u.statements) for u in c.sql}
    sites = collections.defaultdict(list)
    for f in findings:
        sites[key_of(f, c, starts)].append(f["fingerprint"])

    def closure(key, edges):
        seen, queue = set(), [key]
        while queue:
            for x in edges.get(queue.pop(), ()):
                if x not in seen:
                    seen.add(x)
                    queue.append(x)
        return seen
    rows = []
    for f in findings:
        key = key_of(f, c, starts)
        path, plant = route_in(key, info, callers), to_plant(key, calls, info)
        reach, down = closure(key, callers), closure(key, calls)
        mine = [g["id"] for g in groups if f["fingerprint"] in g["findings"]]
        rule, result = f["rule"], tested.get(f["fingerprint"], "not tested yet")
        tier, why = tier_of(f, KIND.get(rule, "expose"), path, plant)
        if tier > 1 and re.search(r"(^|/)(tests?|testing|unit_?tests?|examples?|samples?|demos?|bench(marks?)?)/", f["file"], re.I):
            tier, why = 7, "Test or example code, not part of the plant; fix it so that nobody copies it"
        if result == "not_reproduced":
            tier, why = 8, "The test did not reproduce it; decide before changing code"
        rows.append({"finding": f, "result": result, "path_from_outside": path, "path_to_plant": plant, "tier": tier, "why": why, "used_by": len(reach), "groups": mine,
                     "depends_on": sorted({x for d in down if d != key for x in sites.get(d, ())})[:20],
                     "next_skills": next_skills([rule] + (["shared-cause"] if mine else []) + (["control"] if plant else []), links, available)})
    # Within a position: what ends in the plant first, then shared causes, then code that the most other code depends on.
    where = interfaces.survey(root, context=c)
    size = {g["id"]: len(g["findings"]) for g in groups}
    rows.sort(key=lambda r: (r["tier"], not r["path_to_plant"], -max([size[g] for g in r["groups"]] or [1]), -r["used_by"], r["finding"]["file"], r["finding"]["line"]))
    for i, r in enumerate(rows, 1):
        r["order"] = i
    place = {r["finding"]["fingerprint"]: r["order"] for r in rows}
    for g in groups:
        g["first_position"] = min(place[x] for x in g["findings"])
    return {"target": os.path.basename(os.path.abspath(root)), "engine": found["engine"], "functions": sum(1 for x in info.values() if x["kind"] != "table"), "tables": sum(1 for x in info.values() if x["kind"] == "table"), "calls": sum(map(len, calls.values())),
            "not_scanned": found["not_scanned"], "fix_order": rows, "groups": groups, "protocols": sorted(where["protocols"]), "interfaces": where["interfaces"], "to_control": {t: x for t, x in where["tables"].items() if x["control"]}}


def skills_text(items):
    return "; ".join(f"`{n['capability']}`" + (f" ({n['skill']})" if n["skill"] else " (no skill yet, a person decides)")
                     for n in items)


def report(r):
    place = {x["finding"]["fingerprint"]: x["order"] for x in r["fix_order"]}
    out = [f"# How the findings connect: {r['target']}", "",
           f"{len(r['fix_order'])} findings, {len(r['groups'])} shared causes, {r['functions']} programs and procedures, {r['tables']} tables and {r['calls']} "
           "ways between them mapped.", "", "## Fix order", "",
           "| Order | Finding | Where | Test result | Why this position | Shared cause |", "|---|---|---|---|---|---|"]
    for x in r["fix_order"]:
        f = x["finding"]
        out.append(f"| {x['order']} | {f['title']} | `{f['file']}:{f['line']}` | {x['result'].replace('_', ' ')} | {x['why']} | "
                   f"{', '.join(x['groups']) or 'none'} |")
    out += ["", "## Shared causes: fix once, clear several", ""]
    for g in r["groups"]:
        nums = ", ".join(str(n) for n in sorted(place[p] for p in g["findings"]))
        out += [f"- **{g['id']}, {g['kind']}:** {g['where']}. Findings {nums}. {g['systemic_fix']}."]
    if not r["groups"]:
        out.append("None found.")
    out += ["", "## Map", "", "```mermaid", "flowchart LR"]
    drawn, names = set(), {}

    def node(label, kind="fn"):
        if label not in names:
            names[label] = f"n{len(names)}"
            text = label.replace('"', "'").replace("<file>", "file level")
            out.append(f'  {names[label]}' + (f'(["{text}"])' if kind == "group" else f'[["{text}"]]' if kind == "finding"
                                              else f'["{text}"]'))
        return names[label]

    def edge(a, b, style="-->"):
        if (a, b) not in drawn:
            drawn.add((a, b))
            out.append(f"  {a} {style} {b}")
    for x in r["fix_order"][:25]:
        f = x["finding"]
        me = node(f"{x['order']}. {f['title'][:44]}", "finding")
        steps = x["path_from_outside"] or [f"{f['file']}:{f['scope']}"]
        for a, b in zip(steps, steps[1:]):
            edge(node(a), node(b))
        if x["path_from_outside"]:
            edge(node("outside input"), node(steps[0]))
        edge(node(steps[-1]), me)
        for g in x["groups"]:
            edge(me, node(f"{g} shared cause", "group"), "-.-")
    out += ["```", "", "## Each finding", ""]
    for x in r["fix_order"]:
        f = x["finding"]
        out += [f"### {x['order']}. `{f['file']}:{f['line']}` {f['cwe']} {f['title']}", "",
                f"- In `{f['scope']}`, used by {x['used_by']} other parts. ID `{f['fingerprint']}`.",
                "- Path from outside input: " + (" → ".join(f"`{p}`" for p in x["path_from_outside"])
                                                 if x["path_from_outside"] else "none found in this code")]
        if x["path_to_plant"]:
            out.append("- **Way into the plant:** " + " → ".join(f"`{p}`" for p in x["path_to_plant"]))
        if x["depends_on"]:
            out.append("- Goes on into parts that also have findings: " + ", ".join(str(place[d]) for d in x["depends_on"] if d in place))
        out += [f"- Deeper testing: {skills_text(x['next_skills'])}", ""]
    out += ["## Tables that go to control", ""]
    out += [f"- **{t.lower()}**: written by {', '.join(x['written_by'][:6]) or 'nobody in this code'}; read by {', '.join(x['read_by'][:6]) or 'nobody in this code'}" for t, x in r["to_control"].items()] or ["None was recognized by its name. Ask a person."]
    out += ["", "## What is connected", ""]
    out += [f"- {x['kind']}: `{x.get('name') or x['file']}`" for x in r["interfaces"][:40]] or ["Nothing was seen."]
    out += [f"- Speaks **{x}**" for x in r["protocols"]]
    out += ["", "Paths are read from the text. Names that a program builds while it runs are not followed, and what is connected but not in this code is not seen, so \"none found\" does not prove that a finding is out of reach."]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--results")
    ap.add_argument("--dispositions")
    ap.add_argument("--facts", help="facts from the server, written by facts.py read")
    ap.add_argument("--engine")
    ap.add_argument("--out", required=True)
    a = scanner.parse(ap)
    if not os.path.isdir(a.target):
        ap.error("target must be a folder")
    try:
        read = lambda p: json.load(open(p, encoding="utf-8")) if p else None
        r = analyze(a.target, read(a.results), scanner.load_dispositions(a.dispositions), read(a.facts), a.engine)
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    scanner.exposure.keep_private(a.out) if scanner.exposure else os.makedirs(a.out, exist_ok=True)
    past = json.load(open(a.results, encoding="utf-8")).get("attribution") if a.results else ()
    r["attribution"] = scanner.trail("findings connected and put in order", f"{len(r['fix_order'])} findings", os.path.basename(os.path.abspath(a.target)), past or ())
    with open(os.path.join(a.out, "connections.json"), "w", encoding="utf-8") as fh:
        json.dump(r, fh, indent=2)
    with open(os.path.join(a.out, "connections.md"), "w", encoding="utf-8") as fh:
        fh.write(report(r) + scanner.trail_text(r["attribution"]))
    print(f"{len(r['fix_order'])} findings in fix order, {len(r['groups'])} shared causes: {os.path.join(a.out, 'connections.md')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
