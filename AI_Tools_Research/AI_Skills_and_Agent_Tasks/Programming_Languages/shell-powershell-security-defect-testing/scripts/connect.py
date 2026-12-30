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
import look as reader       # noqa: E402
from rules import KIND      # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SHARED = os.path.join(HERE, "..", "..", "..", "interdependencies.json")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")
CAP = {"ethernet-ip-cip": "ethernet-ip", "iec-60870-5-104": "iec-104", "tls-dtls": "tls", "omron-fins": "fins", "mitsubishi-slmp": "slmp", "beckhoff-ads": "ads", "opc-classic": "opc-da"}


ENTERS = {"network client", "message", "network", "network server", "remote login", "serial or bus", "plant value", "web address", "command line", "operator input", "file", "database", "build pipeline", "plugged-in device", "timer", "scheduled task", "service"}


def graph(ready, where):
    """Functions and scripts, who calls whom, and which of them take data from outside."""
    project, units = ready
    info, calls, paths = {}, collections.defaultdict(set), collections.defaultdict(list)
    for x in where["interfaces"]:
        if x["kind"] in ENTERS:
            info[(x["file"], x["function"])] = {"outside": True}
    for u in units:
        paths[u.path.rsplit("/", 1)[-1].lower()].append(u.path)
        info.setdefault((u.path, "<file>"), {"outside": False})
    defined = collections.defaultdict(set)              # functions of files that others load
    for u in units:
        for f in (u.funcs or {}).values():
            m = reader.scope(u, f)
            if m is not None:
                defined[m.scope.lower().lstrip(":")].add((u.path, m.scope))
                info.setdefault((u.path, m.scope), {"outside": False})
    for u in units:
        for c in getattr(u, "calls", ()):
            m = reader.scope(u, c.node)
            me = (u.path, m.scope if m is not None else "<file>")
            name = c.name if isinstance(c.name, str) else ""
            if u.lang == "batch" and name == "call":
                name = c.tail.strip().split(" ")[0].lstrip(":").lower()
            there = defined.get(name.lower(), ())
            mine = [k for k in there if k[0] == u.path]
            for k in mine or (list(there) if len(there) == 1 else []):
                if k != me:
                    calls[me].add(k)
            for w in [c.full] + [reader.pat(a) for a in c.args[:4]]:
                if isinstance(w, str) and re.search(r"(?i)\.(sh|bash|ksh|ps1|psm1|bat|cmd|tcl|exp)$", w):
                    for p in paths.get(re.split(r"[/\\]", w)[-1].lower(), ()):
                        if p != u.path:
                            calls[me].add((p, "<file>"))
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
        links = [x for x in json.load(fh)["links"] if x["from"] == "defect-testing:shell"]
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
        if rule in ("SH-SEC-01", "SH-SEC-07", "SH-PSR-02", "SH-PSR-04", "SH-PSR-14", "SH-BAT-16", "SH-TCL-07", "SH-NET-10", "SH-BLD-04", "SH-SCD-19"):
            tier, why = 1, "A secret in a script, unit or image can be read by everybody who gets a copy; replace the secret itself first, the script second"
        elif rule in ("SH-PSC-10",):
            tier, why = 1, "Looks like hidden code; find out who made it before anything else, keep the file as evidence, and do not run it on a computer of the plant"
        elif rule in ("EXP-01", "EXP-02"):
            tier, why = 1, "Treat it as already exposed if this repository is or was public; replace credentials first"
        elif rule.startswith("SH-SAF"):
            tier, why = 2, "Equipment or people can be harmed if this fails; a functional safety person must look at it"
        elif rule in ("EXP-04", "EXP-05", "SH-PRV-01", "SH-PRV-03", "SH-PRV-06", "SH-PRV-12", "SH-PRV-13", "SH-PRV-16", "SH-NET-01", "SH-NET-02", "SH-NET-08", "SH-NET-09", "SH-SVC-16", "SH-BLD-03", "SH-BLD-09", "SH-PSC-06", "SH-PSR-05", "SH-PSR-06", "SH-PSR-08", "SH-PSN-01", "SH-PSN-08", "SH-BAT-19", "SH-BAT-30", "SH-SCD-13"):
            tier, why = 2, "Open by itself, so no path through the script is needed"
        elif rule in ("SH-DEL-01", "SH-DEL-07", "SH-DEL-10", "SH-DEL-11", "SH-DEL-15", "SH-PSF-01", "SH-BAT-02", "SH-BAT-28", "SH-BLD-13"):
            tier, why = 2, "One empty or wrong value deletes a machine or a share, and nobody has to attack for that"
        elif rule.startswith("EXP-"):
            tier, why = 3, "An outside party can reach or influence this"
        elif rule in ("SH-SCD-01", "SH-SCD-02", "SH-SCD-03", "SH-SCD-04", "SH-SCD-05", "SH-SCD-06", "SH-SCD-08", "SH-SCD-09", "SH-SCD-17", "SH-ERR-10"):
            tier, why = 3, "Equipment or people can be harmed if this fails"
        elif rule in ("SH-FIL-17", "SH-SCD-16", "SH-DEL-12", "SH-DEL-13", "SH-PSF-10", "SH-FIL-19", "SH-ERR-03") and kind == "rely":
            tier, why = 3, "The backup may not exist when it is needed, and the script says that all is well"
        elif rule in ("SH-OLD-01", "SH-OLD-05", "SH-PSO-01", "SH-PSO-02", "SH-PSO-05", "SH-BAT-21"):
            tier, why = 4, "No repairs are made for this part, or a later version of the system stops it; changing it can change every later test"
        elif rule.startswith(("SH-SVC", "SH-BLD")) and kind != "run":
            tier, why = 4, "Decides how the script is started and with which rights, for every line of it at once"
        elif rule.startswith(("SH-QLT", "SH-OLD", "SH-POR", "SH-PSO")) and kind != "run":
            tier, why = 6, "Makes other defects harder to find and to test, or stops the script on another system"
        elif kind == "run" and path:
            tier, why = 2, "Outside input can reach a place where it can take over the script or change what it does"
        elif kind == "expose" and path:
            tier, why = 3, "Outside input can reach a security control or data"
        elif kind == "run":
            tier, why = 4, "Can run code or change what the script does, but no path from outside input was found"
        elif kind == "expose":
            tier, why = 5, "Weak security control, but no path from outside input was found"
        elif rule.startswith(("SH-ERR", "SH-PSE")) or path and rule.startswith(("SH-VAL", "SH-PSV", "SH-BAT", "SH-TCL", "SH-FIL", "SH-NET", "SH-SCD")):
            tier, why = 4, "The script can go on with a wrong value or after a failure, and report success"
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
            "protocols": sorted(where["protocols"]), "other_languages": where["other_languages"], "started_by": where["started_by"]}


def skills_text(items):
    return "; ".join(f"`{n['capability']}`" + (f" ({n['skill']})" if n["skill"] else " (no skill yet, a person decides)")
                     for n in items)


def report(r):
    place = {x["finding"]["fingerprint"]: x["order"] for x in r["fix_order"]}
    out = [f"# How the findings connect: {r['target']}", "",
           f"{len(r['fix_order'])} findings, {len(r['groups'])} shared causes, {r['functions']} functions and scripts and {r['calls']} "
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
                f"- In `{f['scope']}`, used by {x['used_by']} other functions or scripts. ID `{f['fingerprint']}`.",
                "- Path from outside input: " + (" → ".join(f"`{p}`" for p in x["path_from_outside"])
                                                 if x["path_from_outside"] else "none found in this code")]
        if x["depends_on"]:
            out.append("- Calls code that also has findings: " + ", ".join(str(place[d]) for d in x["depends_on"]))
        out += [f"- Deeper testing: {skills_text(x['next_skills'])}", ""]
    out += ["## Where these scripts reach further", ""]
    out += [f"- Speaks **{x}**. Next: `protocol-testing:{CAP.get(x, x)}`" for x in r["protocols"]]
    out += [f"- `{x['function']}` in `{x['file']}` " + (f"is called from {x['called_from']}." if "called_from" in x else f"starts {x['calls_into']}. Test that code with the skill for its language.") for x in r["other_languages"]]
    if not r["protocols"] and not r["other_languages"]:
        out.append("No protocol and no link to another language was recognized.")
    out += ["", "Paths are read from the source. Names of commands that are put together while a script runs, and programs outside of this folder that start a script, are not "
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
