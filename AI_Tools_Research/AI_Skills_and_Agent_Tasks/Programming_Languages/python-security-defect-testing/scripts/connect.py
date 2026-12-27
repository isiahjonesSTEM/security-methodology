#!/usr/bin/env python3
"""Show how findings connect, which share a cause, what to fix first and which skill comes next.

  python3 connect.py TARGET [--results results.json] [--deps deps.json] [--dispositions FILE] --out DIR

Every finding stays listed on its own. On top of that this groups findings that share a cause, traces how
outside input can reach each one, and gives one fix order with a reason for every position.
Writes connections.json and connections.md. Exit codes: 0 = done, 2 = error.
"""
import argparse
import ast
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan as scanner      # noqa: E402
import surface              # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SHARED = os.path.join(HERE, "..", "..", "..", "interdependencies.json")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")
RUNS_CODE = ("PY-CMD", "PY-DES", "PY-EVL", "PY-LCF", "PY-AIM", "PY-IMP", "PY-NAT", "PY-WEB-02", "PY-ACC-01", "PY-PLT-04", "PY-PLT-06")
EXPOSES = ("PY-API", "PY-OLD-05", "PY-SQL", "PY-TLS", "PY-TAR", "PY-JWT", "PY-WEB", "PY-CRY", "PY-RND", "PY-DBG", "PY-XML", "PY-NET-02", "PY-NET-03",
           "PY-NET-04", "PY-NET-05", "PY-NET-06", "PY-TMP", "PY-ACC-02", "PY-PLT-03", "PY-PLT-05", "PY-PLT-07")
INPUT_CALLS = ("input", "socket.", "http.", "socketserver.", "argparse.", "urllib.", "requests.", "httpx.", "aiohttp.",
               "flask.", "fastapi.", "django.", "sys.stdin", "email.", "xmlrpc.", "paramiko.", "serial.", "scapy.", "paho.")


def module_name(rel):
    name = rel[:-3].replace("/", ".")
    return name[:-9] if name.endswith(".__init__") else name


def graph(root):
    """Functions, who calls whom, and which functions take data from outside."""
    base, info = os.path.abspath(root), {}
    for path in scanner.python_files(base):
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        try:
            tree = ast.parse(open(path, "rb").read())
        except (SyntaxError, ValueError, OSError):
            continue
        s, mod = scanner.Scanner(rel, ""), module_name(rel)
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                s.visit_Import(n)
                for a in n.names:       # import a.b keeps the full name so a.b.f resolves
                    s.alias.setdefault(a.asname or a.name.split(".")[0], a.name)
            elif isinstance(n, ast.ImportFrom):
                parts = mod.split(".") if rel.endswith("__init__.py") else mod.split(".")[:-1]
                prefix = ".".join(parts[:len(parts) - n.level + 1]) if n.level else ""
                source = ".".join(x for x in (prefix, n.module) if x)
                for a in n.names:
                    s.alias[a.asname or a.name] = f"{source}.{a.name}" if source else a.name

        def walk(node, scope, cls):
            for c in ast.iter_child_nodes(node):
                if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    name = c.name if scope == "<module>" else f"{scope}.{c.name}"
                    info[(rel, name)] = {"calls": set(), "outside": bool(getattr(c, "decorator_list", []) and any(
                        k in ast.unparse(d) for d in c.decorator_list for k in (".route(", ".get(", ".post(", ".put(",
                                                                              ".websocket(", ".command(", "task"))),
                        "id": f"{mod}.{name}", "class": isinstance(c, ast.ClassDef)}
                    walk(c, name, name if isinstance(c, ast.ClassDef) else cls)
                    continue
                if isinstance(c, ast.Call):
                    name = s.dotted(c.func) or ""
                    if name.startswith(("self.", "cls.")) and cls:
                        name = f"{mod}.{cls}.{name.split('.', 1)[1]}"
                    elif name and "." not in name:
                        name = f"{mod}.{name}" if name not in s.alias else name
                    info[(rel, scope)]["calls"].add(name)
                    plain = s.dotted(c.func) or ""
                    if plain == "input" or any(plain.startswith(k) for k in INPUT_CALLS if k.endswith(".")) or \
                            isinstance(c.func, ast.Attribute) and c.func.attr in ("recv", "recvfrom", "recv_into"):
                        info[(rel, scope)]["outside"] = True
                if isinstance(c, (ast.Attribute, ast.Name)) and s.dotted(c) in ("sys.argv", "sys.stdin", "os.environ", "flask.request"):
                    info[(rel, scope)]["outside"] = True
                walk(c, scope, cls)
        info[(rel, "<module>")] = {"calls": set(), "outside": False, "id": mod, "class": False}
        walk(tree, "<module>", None)
    ids = {}
    for key, v in info.items():
        ids[v["id"]] = key
        parts = v["id"].split(".")      # allow a target folder that is itself inside the import path
        for i in range(1, len(parts) - 1):
            ids.setdefault(".".join(parts[i:]), key)
    calls = collections.defaultdict(set)
    for key, v in info.items():
        for name in v["calls"]:
            to = ids.get(name)
            if to and info[to]["class"]:
                to = ids.get(name + ".__init__", to)
            if to and to != key:
                calls[key].add(to)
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
        if f["scope"] != "<module>":
            by_scope[(f["file"], f["scope"])].append(f)
        for n in f["names"]:
            if n.isupper():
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


def analyze(root, results=None, deps=None, dispositions=None, facts=None):
    found = scanner.scan(root, dispositions, facts=facts)
    findings = [f for f in found["findings"] if f["status"] == "open"]
    tested = {r["finding"]["fingerprint"]: r["result"] for r in (results or {}).get("results", [])}
    info, calls = graph(root)
    callers = collections.defaultdict(set)
    for a, bs in calls.items():
        for b in bs:
            callers[b].add(a)
    groups = groups_of(findings, info, calls)
    with open(SHARED, encoding="utf-8") as fh:
        links = [x for x in json.load(fh)["links"] if x["from"] == "defect-testing:python"]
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
        if rule == "PY-SEC-01":
            tier, why = 1, "A secret in source is already exposed; replace the secret itself first, code second"
        elif rule in ("EXP-01", "EXP-02"):
            tier, why = 1, "Treat it as already exposed if this repository is or was public; replace credentials first"
        elif rule in ("EXP-04", "EXP-05"):
            tier, why = 2, "Open to the internet by configuration, so no path through the code is needed"
        elif rule.startswith("EXP-"):
            tier, why = 3, "An outside party can reach or influence this"
        elif rule == "PY-OLD-05":
            tier, why = 3, "Publicly known vulnerability in a package this project installs"
        elif rule in ("PY-OLD-03", "PY-OLD-04"):
            tier, why = 4, "No security fixes are made for this Python version; fixing it can change every later test"
        elif rule.startswith("PY-SAF"):
            tier, why = 3, "Equipment or people can be harmed if this fails; a functional safety person must look at it"
        elif rule.startswith("PY-QLT"):
            tier, why = 6, "Makes other defects harder to find and to test"
        elif rule.startswith(RUNS_CODE) and path:
            tier, why = 2, "Outside input can reach a place that runs code or moves equipment"
        elif rule.startswith(EXPOSES) and path:
            tier, why = 3, "Outside input can reach a security control or data"
        elif rule.startswith(RUNS_CODE):
            tier, why = 4, "Can run code, but no path from outside input was found"
        elif rule.startswith(EXPOSES):
            tier, why = 5, "Weak security control, but no path from outside input was found"
        else:
            tier, why = 6, "Reliability defect"
        if result == "not_reproduced":
            tier, why = 7, "The test did not reproduce it; decide before changing code"
        rows.append({"finding": f, "result": result, "path_from_outside": path, "tier": tier, "why": why,
                     "used_by": len(reach), "groups": mine,
                     "depends_on": sorted({sites[d]["fingerprint"] for d in down if d in sites and d != key}),
                     "next_skills": next_skills([rule] + (["shared-cause"] if mine else []), links, available)})
    # Within a tier: shared causes first, then code that the most other code depends on, callees before callers.
    size = {g["id"]: len(g["findings"]) for g in groups}
    rows.sort(key=lambda r: (r["tier"], -max([size[g] for g in r["groups"]] or [1]), len(r["depends_on"]),
                             -r["used_by"], r["finding"]["file"], r["finding"]["line"]))
    for i, r in enumerate(rows, 1):
        r["order"] = i
    place = {r["finding"]["fingerprint"]: r["order"] for r in rows}
    for g in groups:
        g["first_position"] = min(place[x] for x in g["findings"])
    libs = []
    if deps:
        used = surface.survey(root)["third_party"]
        packages = {p["name"]: p for p in deps["packages"]}
        for p in deps["packages"]:
            direct = p["name"].replace("-", "_") in used or p["name"] in used
            chain, queue = {p["name"]}, [p["name"]]
            while queue:
                for up in packages[queue.pop()]["needed_by"]:
                    if up not in chain:
                        chain.add(up)
                        queue.append(up)
            via = sorted(c for c in chain if c.replace("-", "_") in used or c in used)
            if not via:
                continue
            tags = [f"language:{k}" for k in p["languages"]] + (["known-vulnerability"] if p.get("known_vulnerabilities") else [])
            if tags:
                libs.append({"name": p["name"], "version": p["version"], "languages": list(p["languages"]),
                             "known_vulnerabilities": p.get("known_vulnerabilities", []), "used_directly": direct, "reached_through": via,
                             "next_skills": [n for n in next_skills(tags, links, available) if n["capability"] != "verification:independent"]})
        libs.sort(key=lambda x: (-len(x["known_vulnerabilities"]), not x["used_directly"], x["name"]))
    return {"target": os.path.basename(os.path.abspath(root)), "functions": len(info), "calls": sum(map(len, calls.values())),
            "not_scanned": found["not_scanned"], "fix_order": rows, "groups": groups, "dependencies": libs,
            "dependencies_checked": bool(deps)}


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
            text = label.replace('"', "'").replace("<module>", "module level")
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
    out += ["## Dependencies that carry other languages or known vulnerabilities", ""]
    if not r["dependencies_checked"]:
        out.append("Not checked. Run deps.py and pass its result with --deps.")
    for d in r["dependencies"]:
        out.append(f"- **{d['name']} {d['version']}** ({', '.join(d['languages']) or 'Python only'}), "
                   + ("used directly" if d["used_directly"] else f"reached through {', '.join(d['reached_through'])}")
                   + (f". Known: {', '.join(d['known_vulnerabilities'])}" if d["known_vulnerabilities"] else "")
                   + f". Next: {skills_text(d['next_skills'])}")
    out += ["", "Paths are read from the source. Calls made through variables, callbacks, frameworks or getattr are not "
            "followed, so \"none found\" does not prove a finding is unreachable."]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--results")
    ap.add_argument("--deps")
    ap.add_argument("--dispositions")
    ap.add_argument("--facts", help="package facts from legacy.py --collect")
    ap.add_argument("--out", required=True)
    a = scanner.parse(ap)
    if not os.path.isdir(a.target):
        ap.error("target must be a folder")
    try:
        read = lambda p: json.load(open(p, encoding="utf-8")) if p else None
        r = analyze(a.target, read(a.results), read(a.deps), scanner.load_dispositions(a.dispositions), read(a.facts))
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
