#!/usr/bin/env python3
"""Show how findings connect, which share a cause, what to fix first and which skill comes next.

  python3 connect.py TARGET [--results results.json] [--dispositions FILE] --out DIR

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
from look import nodes       # noqa: E402
from rules import KIND      # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SHARED = os.path.join(HERE, "..", "..", "..", "interdependencies.json")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")
CAP = {"ethernet-ip-cip": "ethernet-ip", "iec-60870-5-104": "iec-104", "tls-dtls": "tls", "omron-fins": "fins", "mitsubishi-slmp": "slmp", "beckhoff-ads": "ads", "opc-classic": "opc-da"}


ENTERS = {"web address", "message", "network", "network server", "serial or bus", "plant value", "web page in an app", "COM", "command line", "stored object", "keyboard", "operator input", "clipboard", "cell", "file", "mail", "database"}


def graph(ready, where):
    """Procedures, who calls whom, and which procedures take data from outside."""
    _, units = ready
    info, calls, home = {}, collections.defaultdict(set), {id(p): u for u in units for p in u.procs}
    for x in where["interfaces"]:
        if x["kind"] in ENTERS:
            info[(x["file"], x["function"])] = {"outside": True}
    for u in units:
        for p in u.procs:
            key = (u.path, p.scope)
            info.setdefault(key, {"outside": False})
            if p.body is None:
                continue
            for e in nodes(p, "Call", "Name", "Field", "AddressOf"):
                to = getattr(e, "goes", None)
                if to is None and e.k in ("Name", "Call") and getattr(e, "target", None) is None:
                    to = next((q for q in u.procs if q.low == e.low and q is not p), None)
                if to is not None and to is not p and id(to) in home:
                    calls[key].add((home[id(to)].path, to.scope))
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
            if re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", n):
                by_name[(f["file"], n)].append(f)
        by_rule[f["rule"]].append(f)
    for (file, name), fs in by_name.items():
        if len(fs) > 1:
            out.append(("shared setting", f"`{name}` in {file}", "Correct the setting once, where it is defined", fs))
    for (file, scope), fs in by_scope.items():
        if len(fs) > 1:
            out.append(("same function", f"`{scope}` in {file}", "Repair the function in one change so it is retested once", fs))
    for rule, fs in by_rule.items():
        if len({(f["file"], f["scope"]) for f in fs}) > 1:
            out.append(("repeated pattern", f"{rule} {fs[0]['title']}",
                        "Add one safe helper, move every use to it, and add a check that stops new copies", fs))
    ids = {}
    result = []
    rank = ("shared setting", "same function", "repeated pattern")     # the most exact cause names the group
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


def analyze(root, results=None, dispositions=None, look=False):
    found = scanner.scan(root, dispositions, analyze=look)
    findings = [f for f in found["findings"] if f["status"] == "open"]
    tested = {r["finding"]["fingerprint"]: r["result"] for r in (results or {}).get("results", [])}
    ready = interfaces.read(root)
    where = interfaces.survey(root, ready)
    info, calls = graph(ready, where)
    callers = collections.defaultdict(set)
    for a, bs in calls.items():
        for b in bs:
            callers[b].add(a)
    groups = groups_of(findings, info, calls)
    with open(SHARED, encoding="utf-8") as fh:
        links = [x for x in json.load(fh)["links"] if x["from"] == "defect-testing:vba"]
    with open(CATALOG, encoding="utf-8") as fh:
        available = {c: s["name"] for s in json.load(fh)["skills"] for c in s["capabilities"]}
    sites = {(f["file"], f["scope"]): f for f in findings}
    rows = []
    for f in findings:
        key = (f["file"], f["scope"])
        path = route_in(key, info, callers)
        reach, queue = set(), [key]
        while queue:
            for c in callers[queue.pop()]:
                if c not in reach:
                    reach.add(c)
                    queue.append(c)
        down, queue = set(), [key]
        while queue:
            for c in calls[queue.pop()]:
                if c not in down:
                    down.add(c)
                    queue.append(c)
        mine = [g["id"] for g in groups if f["fingerprint"] in g["findings"]]
        rule, result = f["rule"], tested.get(f["fingerprint"], "not tested yet")
        kind = KIND.get(rule, "expose")
        if rule in ("VB-SEC-01", "VB-SEC-02", "VB-SEC-03", "VB-SEC-04", "VB-WSH-04", "VB-OFF-20", "VB-XLS-15", "VB-CRY-02", "VB-ACC-01", "VB-BIN-03", "VB-BLD-03", "VB-WEB-08", "VB-DOT-10"):
            tier, why = 1, "A secret in code, a workbook, a settings file or a compiled file can be read by everybody who gets a copy; replace the secret itself first, code second"
        elif rule in ("VB-OFF-02", "VB-OFF-03", "VB-OFF-04", "VB-OFF-09", "VB-WSH-02", "VB-NAT-09", "VB-CMD-10"):
            tier, why = 1, "Looks like hidden code; find out who made it before anything else, keep the file as evidence, and do not open it on a computer of the plant"
        elif rule in ("EXP-01", "EXP-02"):
            tier, why = 1, "Treat it as already exposed if this repository is or was public; replace credentials first"
        elif rule in ("EXP-04", "EXP-05", "VB-OFF-07", "VB-WSH-05", "VB-DOT-16", "VB-DOT-18", "VB-PRT-02", "VB-NET-02", "VB-WEB-07", "VB-WEB-16"):
            tier, why = 2, "Open by configuration, so no path through the code is needed"
        elif rule.startswith("EXP-"):
            tier, why = 3, "An outside party can reach or influence this"
        elif rule.startswith("VB-SAF") or rule in ("VB-SCD-01", "VB-SCD-02", "VB-SCD-03", "VB-SCD-04", "VB-SCD-08", "VB-SCD-15", "VB-SCD-16", "VB-SCD-18"):
            tier, why = 3, "Equipment or people can be harmed if this fails" + ("; a functional safety person must look at it" if rule.startswith("VB-SAF") else "")
        elif rule in ("VB-XLS-01", "VB-XLS-02", "VB-XLS-03", "VB-XLS-12", "VB-XLS-13", "VB-XLS-17", "VB-XLS-19"):
            tier, why = 3, "The workbook gives a wrong number now, and somebody may already have used it"
        elif rule in ("VB-OLD-01", "VB-OLD-02", "VB-BIN-02", "VB-BIN-04", "VB-WSH-01", "VB-NAT-01"):
            tier, why = 4, "No security fixes are made for this part, or a later version of Windows or Office stops it; changing it can change every later test"
        elif rule.startswith(("VB-BLD", "VB-BIN", "VB-XLS", "VB-OFF")) and kind != "run":
            tier, why = 4, "Decides what goes into the product and how it runs, for every procedure at once"
        elif rule.startswith(("VB-QLT", "VB-OLD")):
            tier, why = 6, "Makes other defects harder to find and to test"
        elif kind == "run" and path:
            tier, why = 2, "Outside input can reach a place where it can take over the program or change what it does"
        elif kind == "expose" and path:
            tier, why = 3, "Outside input can reach a security control or data"
        elif kind == "run":
            tier, why = 4, "Can run code or change what the program does, but no path from outside input was found"
        elif kind == "expose":
            tier, why = 5, "Weak security control, but no path from outside input was found"
        elif path and rule.startswith(("VB-NUM", "VB-COL", "VB-VAL", "VB-TXT", "VB-GUI", "VB-FIL", "VB-NET", "VB-SQL", "VB-SCD", "VB-PRT", "VB-DOT")):
            tier, why = 4, "Outside input can stop the program or give it a wrong value"
        else:
            tier, why = 6, "Reliability defect"
        if tier > 1 and re.search(r"(^|/)(tests?|testing|unittests|examples?|samples?|demos?|bench(marks?)?)/", f["file"], re.I):
            tier, why = 6, "Test or example code, not part of the product; fix it so that nobody copies it"
        if result == "not_reproduced":
            tier, why = 7, "The test did not reproduce it; decide before changing code"
        rows.append({"finding": f, "result": result, "path_from_outside": path, "tier": tier, "why": why,
                     "used_by": len(reach), "groups": mine,
                     "depends_on": sorted({sites[d]["fingerprint"] for d in down if d in sites and d != key}),
                     "next_skills": next_skills([rule] + (["shared-cause"] if mine else []), links, available)})
    # Within a tier: shared causes first, then code that the most other code depends on, callees before callers.
    spoken = {f: f"protocol:{CAP.get(k, k)}" for k, files in where["protocols"].items() for f in files}
    for r in rows:
        if r["finding"]["file"] in spoken and r["path_from_outside"]:
            cap = "protocol-testing:" + spoken[r["finding"]["file"]].split(":")[1]
            r["next_skills"].append({"capability": cap, "because": "This file speaks the protocol, so the message rules need testing too", "skill": available.get(cap)})
    size = {g["id"]: len(g["findings"]) for g in groups}
    rows.sort(key=lambda r: (r["tier"], -max([size[g] for g in r["groups"]] or [1]), len(r["depends_on"]),
                             -r["used_by"], r["finding"]["file"], r["finding"]["line"]))
    for i, r in enumerate(rows, 1):
        r["order"] = i
    place = {r["finding"]["fingerprint"]: r["order"] for r in rows}
    for g in groups:
        g["first_position"] = min(place[x] for x in g["findings"])
    return {"target": os.path.basename(os.path.abspath(root)), "functions": len(info), "calls": sum(map(len, calls.values())),
            "not_scanned": found["not_scanned"], "fix_order": rows, "groups": groups,
            "protocols": sorted(where["protocols"]), "other_languages": where["other_languages"]}


def skills_text(items):
    return "; ".join(f"`{n['capability']}`" + (f" ({n['skill']})" if n["skill"] else " (no skill yet, a person decides)")
                     for n in items)


def report(r):
    place = {x["finding"]["fingerprint"]: x["order"] for x in r["fix_order"]}
    out = [f"# How the findings connect: {r['target']}", "",
           f"{len(r['fix_order'])} findings, {len(r['groups'])} shared causes, {r['functions']} procedures and {r['calls']} "
           "calls between them mapped.", "", "## Fix order", "",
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
                f"- In `{f['scope']}`, used by {x['used_by']} other procedures. ID `{f['fingerprint']}`.",
                "- Path from outside input: " + (" → ".join(f"`{p}`" for p in x["path_from_outside"])
                                                 if x["path_from_outside"] else "none found in this code")]
        if x["depends_on"]:
            out.append("- Calls code that also has findings: " + ", ".join(str(place[d]) for d in x["depends_on"]))
        out += [f"- Deeper testing: {skills_text(x['next_skills'])}", ""]
    out += ["## Where this Visual Basic code reaches further", ""]
    out += [f"- Speaks **{x}**. Next: `protocol-testing:{CAP.get(x, x)}`" for x in r["protocols"]]
    out += [f"- `{x['function']}` in `{x['file']}` " + (f"is called from {x['called_from']}. It can pass anything." if "called_from" in x else f"calls into {x['calls_into']}. Test that code with `defect-testing:c` or `defect-testing:cpp`.") for x in r["other_languages"]]
    if not r["protocols"] and not r["other_languages"]:
        out.append("No protocol and no link to another language was recognized.")
    out += ["", "Paths are read from the source. Calls that Windows, Office or an HMI makes by itself, such as events, buttons and formulas, are not "
            "followed, so \"none found\" does not prove a finding is unreachable."]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--results")
    ap.add_argument("--dispositions")
    ap.add_argument("--analyze", action="store_true")
    ap.add_argument("--out", required=True)
    a = scanner.parse(ap)
    if not os.path.isdir(a.target):
        ap.error("target must be a folder")
    try:
        read = lambda p: json.load(open(p, encoding="utf-8")) if p else None
        r = analyze(a.target, read(a.results), scanner.load_dispositions(a.dispositions), a.analyze)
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
