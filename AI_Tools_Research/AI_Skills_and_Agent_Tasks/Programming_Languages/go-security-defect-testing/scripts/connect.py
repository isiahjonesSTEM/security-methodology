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
import gomodel              # noqa: E402
import interfaces           # noqa: E402
from golook import nodes     # noqa: E402
from rules import KIND      # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SHARED = os.path.join(HERE, "..", "..", "..", "interdependencies.json")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")
CAP = {"ethernet-ip-cip": "ethernet-ip", "iec-60870-5-104": "iec-104", "bluetooth-gatt": "gatt", "tls-dtls": "tls", "ntp": "time-sync", "omron-fins": "fins", "mitsubishi-slmp": "slmp", "beckhoff-ads": "ads", "opc-classic": "opc-da", "dns": "dns-dhcp", "ldap": "directory-login"}


ENTERS = {"web address", "message", "network", "network server", "remote call", "serial or bus", "plant value", "command line", "stored data", "keyboard", "shared memory", "interrupt", "called from C", "called from WebAssembly"}


def goals(n, project):
    """Functions of this project that a node can start: a call, or a function that is handed over by its name."""
    if n.k == "Call":
        out = [n.to] if isinstance(n.to, gomodel.Func) else []
        if n.recv is not None and (not out or out[0].body is None):
            t = getattr(n.recv, "t", None)
            t = project.under(t) if t is not None and t.k == "named" else t
            if t is not None and t.k == "iface":
                out += project.bodies(n.fn.name)
        return out
    v = getattr(n, "var", None)
    member = getattr(n, "member", None)
    to = member[1] if member and member[0] == "method" else getattr(n, "to", None) if n.k == "Sel" else v.to if v is not None and v.kind == "func" else None
    return [to] if isinstance(to, gomodel.Func) else []


def graph(ready, where):
    """Functions, who calls whom, and which functions take data from outside."""
    project, units = ready
    info, calls = {}, collections.defaultdict(set)
    for x in where["interfaces"]:
        if x["kind"] in ENTERS:
            info[(x["file"], x["function"])] = {"outside": True}
    for u in units:
        for f in u.funcs:
            key = (u.path, f.scope)
            info.setdefault(key, {"outside": False})
            if f.body is not None:
                for n in nodes(f, "Call", "Name", "Sel"):
                    calls[key] |= {(t.unit.path, t.scope) for t in goals(n, project) if t is not f}
            if f.outer is not None:                     # a function inside another one runs because of it
                calls[(u.path, f.outer.scope)].add(key)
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
            if re.fullmatch(r"[A-Z][A-Z0-9_]{2,}|(default|max|min|allowed|global)[A-Z]\w*", n):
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


def analyze(root, results=None, dispositions=None, facts=None, look=False):
    found = scanner.scan(root, dispositions, facts=facts, analyze=look)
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
        links = [x for x in json.load(fh)["links"] if x["from"] == "defect-testing:go"]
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
        if rule in ("GO-SEC-01", "GO-SEC-04", "GO-SEC-05", "GO-ACC-03", "GO-PRT-10", "GO-TNY-04", "GO-CRY-05"):
            tier, why = 1, "A secret in source or in a built program can be read by everybody who gets a copy; replace the secret itself first, code second"
        elif rule in ("EXP-01", "EXP-02"):
            tier, why = 1, "Treat it as already exposed if this repository is or was public; replace credentials first"
        elif rule == "GO-PKG-02":
            tier, why = 1, "Sabotage or a hidden way in, or taken back by its maker; stop using it before anything else, and keep the evidence"
        elif rule in ("GO-SAF-01", "GO-SAF-02", "GO-SAF-12"):
            tier, why = 2, "Equipment or people can be harmed if this fails; a functional safety person must look at it"
        elif rule in ("EXP-04", "EXP-05", "GO-ACC-01", "GO-SCD-01", "GO-PRT-01", "GO-PRT-03", "GO-PRT-06", "GO-WEB-09", "GO-WEB-14", "GO-NET-13", "GO-TLS-01", "GO-TLS-03", "GO-TLS-05"):
            tier, why = 2, "Open by itself, so no path through the code is needed"
        elif rule.startswith("EXP-"):
            tier, why = 3, "An outside party can reach or influence this"
        elif rule.startswith("GO-SAF") or rule in ("GO-SCD-02", "GO-SCD-03", "GO-SCD-06", "GO-SCD-07", "GO-SCD-09", "GO-PRT-04", "GO-PRT-12", "GO-TNY-03", "GO-TNY-05"):
            tier, why = 3, "Equipment or people can be harmed if this fails; a person who knows the plant must look at it"
        elif rule in ("GO-PKG-01", "GO-BIN-02"):
            tier, why = 3, "Publicly known vulnerability in a module that this program contains"
        elif rule in ("GO-CON-02", "GO-GOR-07", "GO-PAN-05") and path:
            tier, why = 3, "One message or request can stop the whole program, and recover does not help"
        elif rule in ("GO-OLD-01", "GO-OLD-03", "GO-OLD-07", "GO-PKG-07", "GO-PKG-09", "GO-BLD-04", "GO-BIN-01"):
            tier, why = 4, "No security fixes are made for this version; changing it can change every later test"
        elif rule.startswith(("GO-BLD", "GO-RUN", "GO-PKG", "GO-BIN")):
            tier, why = 4, "Decides what goes into the program and how it runs, for every package at once"
        elif rule.startswith(("GO-QLT", "GO-OLD")):
            tier, why = 6, "Makes other defects harder to find and to test"
        elif kind == "run" and path:
            tier, why = 2, "Outside input can reach a place where it can take over the program or change what it does"
        elif kind == "expose" and path:
            tier, why = 3, "Outside input can reach a security control or data"
        elif kind == "run":
            tier, why = 4, "Can run code or change what the program does, but no path from outside input was found"
        elif kind == "expose":
            tier, why = 5, "Weak security control, but no path from outside input was found"
        elif path and (f.get("outside") or rule.startswith(("GO-ERR", "GO-PAN", "GO-NIL", "GO-CON", "GO-GOR", "GO-NET", "GO-RES"))):
            tier, why = 4, "Outside input can stop the program or give it a wrong value"
        else:
            tier, why = 6, "Reliability defect"
        if tier > 1 and re.search(r"(^|/)(tests?|testdata|testing|_?examples?|samples?|demos?|bench(marks?)?)/|_test\.go$", f["file"], re.I):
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
    libs = [{"name": x["name"], "version": x["version"], "file": x["file"], "known_vulnerabilities": x.get("vulnerabilities", []), "support_ended": x.get("support_ended"), "lookup": x.get("lookup", "not looked up")}
            for x in (facts or {}).get("libraries", [])]
    libs.sort(key=lambda x: (-len(x["known_vulnerabilities"]), not x["support_ended"], x["name"]))
    return {"target": os.path.basename(os.path.abspath(root)), "functions": len(info), "calls": sum(map(len, calls.values())),
            "not_scanned": found["not_scanned"], "fix_order": rows, "groups": groups, "dependencies": libs, "dependencies_checked": bool(facts),
            "protocols": sorted(where["protocols"]), "other_languages": where["other_languages"]}


def skills_text(items):
    return "; ".join(f"`{n['capability']}`" + (f" ({n['skill']})" if n["skill"] else " (no skill yet, a person decides)")
                     for n in items)


def report(r):
    place = {x["finding"]["fingerprint"]: x["order"] for x in r["fix_order"]}
    out = [f"# How the findings connect: {r['target']}", "",
           f"{len(r['fix_order'])} findings, {len(r['groups'])} shared causes, {r['functions']} functions and {r['calls']} "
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
                f"- In `{f['scope']}`, used by {x['used_by']} other functions. ID `{f['fingerprint']}`.",
                "- Path from outside input: " + (" → ".join(f"`{p}`" for p in x["path_from_outside"])
                                                 if x["path_from_outside"] else "none found in this code")]
        if x["depends_on"]:
            out.append("- Calls code that also has findings: " + ", ".join(str(place[d]) for d in x["depends_on"]))
        out += [f"- Deeper testing: {skills_text(x['next_skills'])}", ""]
    out += ["## Third-party libraries, old and new", ""]
    if not r["dependencies_checked"]:
        out.append("Not checked. Run deps.py and pass its result with --facts.")
    for d in r["dependencies"]:
        ids = d["known_vulnerabilities"]
        out.append(f"- **{d['name']} {d['version']}** in `{d['file']}`" + (f". Support ended: {d['support_ended']}" if d["support_ended"] else "") + (f". {len(ids)} known: {', '.join(ids[:12])}{' ...' if len(ids) > 12 else ''}" if ids else f". Vulnerabilities: {d['lookup']}"))
    out += ["", "## Where this Go code reaches further", ""]
    out += [f"- Speaks **{x}**. Next: `protocol-testing:{CAP.get(x, x)}`" for x in r["protocols"]]
    out += [f"- `{x['function']}` in `{x['file']}` " + (f"is called from {x['called_from']}. They can pass anything." if "called_from" in x else f"calls into {x['calls_into']}. Test that code with `defect-testing:{'assembly' if x['calls_into'] == 'assembly' else 'c'}`.") for x in r["other_languages"]]
    if not r["protocols"] and not r["other_languages"]:
        out.append("No protocol and no link to another language was recognized.")
    out += ["", "Paths are read from the source. Calls that a framework makes by itself, through reflection, or through "
            "a function that is stored and used elsewhere, are not all followed, so \"none found\" does not prove a finding is unreachable."]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--results")
    ap.add_argument("--dispositions")
    ap.add_argument("--facts", help="library facts from deps.py")
    ap.add_argument("--analyze", action="store_true")
    ap.add_argument("--out", required=True)
    a = scanner.parse(ap)
    if not os.path.isdir(a.target):
        ap.error("target must be a folder")
    try:
        read = lambda p: json.load(open(p, encoding="utf-8")) if p else None
        r = analyze(a.target, read(a.results), scanner.load_dispositions(a.dispositions), read(a.facts), a.analyze)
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
