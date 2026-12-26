#!/usr/bin/env python3
"""Build INTERDEPENDENCIES.md from interdependencies.json and catalog.json, after checking both.

  python3 build_interdependencies.py            write the page
  python3 build_interdependencies.py --trace CAPABILITY   everything it depends on and everything that depends on it
"""
import json
import os
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
read = lambda n: json.load(open(os.path.join(ROOT, n), encoding="utf-8"))
data, catalog = read("interdependencies.json"), read("catalog.json")
have = {c for s in catalog["skills"] for c in s["capabilities"]}
stack = {x["capability"]: x for x in data["stack"]}
known = set(stack) | {a["capability"] for a in data["areas"]}
problems = [f"{x['name']} depends on unknown {d}" for x in data["stack"] for d in x["depends_on"] if d not in stack]
problems += [f"handoff to unknown {k['needs']}" for k in data["links"] if k["needs"] not in known]
if problems:
    sys.exit("\n".join(problems))


def spread(start, step):
    seen, queue = {start: 0}, [start]
    while queue:
        k = queue.pop(0)
        for n in step(k):
            if n not in seen:
                seen[n] = seen[k] + 1
                queue.append(n)
    del seen[start]
    return seen


used_by = {k: [x["capability"] for x in data["stack"] if k in x["depends_on"]] for k in stack}
if len(sys.argv) == 3 and sys.argv[1] == "--trace":
    if sys.argv[2] not in stack:
        sys.exit(f"unknown capability {sys.argv[2]}")
    for title, step in (("Depends on", lambda k: stack[k]["depends_on"]), ("Can spread to", lambda k: used_by[k])):
        print(title)
        for k, n in spread(sys.argv[2], step).items():
            print(f"  {'direct  ' if n == 1 else f'{n} steps '} {stack[k]['layer']}: {stack[k]['name']}")
    sys.exit()

name = lambda k: stack[k]["name"].split(" (")[0]
state = lambda k: "Yes" if k in have else "Coming"
out = ["# Interdependencies", "", "How everything in this catalog depends on everything else. Each language, logic language, protocol, conduit and "
       "peripheral has or will have its own skill. This page shows what is available, what is coming, and how a weakness in one can come from or "
       "spread to another.", "", f"**{len(stack)} parts of the stack, {sum(k in have for k in stack)} available now.** " + data["stack_note"], "",
       "`interdependencies.json` is the source, and skills read it. This page is built from it.", "", "## The stack", "", "```mermaid", "flowchart BT",
       "  HW[Conduits: wired and radio] --> PR[ICS, OT, IoT and CPS protocols]", "  LANG[Languages: assembly, C, C++, Rust, Java, Python and more] --> PR",
       "  LANG --> LOGIC[Control logic: IEC 61131-3 and related]", "  LANG --> HW", "  PR --> PER[Peripherals: sensors, drives, relays, HMI, gateways]",
       "  LOGIC --> PER", "  HW --> PER", "  PR <--> LOGIC", "  PER --> PROC[Physical process]", "  LOGIC --> PROC", "```", "",
       "A finding can travel in either direction. For example, a Modbus RTU weakness can come from the C code in a gateway, pass over an RS-485 or radio "
       "link, and end in ladder logic that acts on a false value.", "",
       "To trace one part both ways: `python3 Workflow_and_Traceability/build_interdependencies.py --trace protocol-testing:modbus-rtu`"]
groups = {}
for x in data["stack"]:
    groups.setdefault((x["layer"], x["group"]), []).append(x)
layer = None
for (lay, group), rows in groups.items():
    if lay != layer:
        out += ["", f"## {lay}s" if lay != "Control logic" else "## Control logic"]
        layer = lay
    out += ["", f"### {group}", ""]
    if lay == "Conduit":
        out += ["| Conduit | Protocols that use it | Skill |", "|---|---|---|"]
        for x in rows:
            up = [name(k) for k in used_by[x["capability"]] if stack[k]["layer"] == "Protocol"]
            out.append(f"| {x['name']} | {', '.join(up) or 'Used directly by devices'} | {state(x['capability'])} |")
    elif lay in ("Programming language", "Control logic"):
        out += ["| Name | Where it is found | Depends on | Skill |", "|---|---|---|---|"]
        out += [f"| {x['name']} | {x.get('note', '')} | {', '.join(map(name, x['depends_on'])) or 'Hardware'} | {state(x['capability'])} |" for x in rows]
    else:
        out += ["| Name | Code it is commonly built from | Runs over | Works with | Skill |", "|---|---|---|---|---|"]
        for x in rows:
            part = lambda *k: ", ".join(name(d) for d in x["depends_on"] if stack[d]["layer"] in k) or "None listed"
            out.append(f"| {x['name']} | {part('Programming language')} | {part('Conduit')} | {part('Protocol', 'Control logic')} | {state(x['capability'])} |")
out += ["", "## Test and quality areas, in order", "", "These apply to every part of the stack.", "", "| Order | Area | Capability | Gives the next areas | Skill |", "|---|---|---|---|---|"]
out += [f"| {a['order']} | {a['name']} | `{a['capability']}` | {a['gives']} | {state(a['capability'])} |" for a in sorted(data["areas"], key=lambda a: a["order"])
        if a["capability"] not in stack]
out += ["", "Areas with the same order can run side by side. When a skill is not available yet, the finding goes to a person.", "", "```mermaid", "flowchart TD",
        "  QA[Quality assurance] --> DT[Defect testing by language, logic, protocol, conduit and peripheral]", "  DT --> REF[CWE, CPE and CCI references]",
        "  REF --> CA[Corrective action]", "  DT --> CA", "  CA --> REM[Remediation]", "  REM --> H{Human decision}", "  H -- approved --> QC[Quality control]",
        "  H -- rejected --> CA", "  QC --> VER[Verification]", "  QC --> DYN[Dynamic input and output testing]", "  DT -- interface gaps --> DYN",
        "  DYN -- new defect --> DT", "  VER --> FAT[Functional acceptance]", "  FAT --> INT[Intrusive test case V&V]", "  INT --> VAL[Validation]",
        "  VAL --> OTE[Operational test and evaluation]", "  VER -- fails --> CA", "  FAT -- fails --> CA", "  INT -- new defect --> DT", "  OTE -- new defect --> DT",
        "  ORC[Orchestrator] -. tracks .- H", "```", "", "## Handoffs in use", "", "| From | When | To | Because |", "|---|---|---|---|"]
out += [f"| `{k['from']}` | {', '.join(k['when'])} | `{k['needs']}` | {k['because']} |" for k in data["links"]]
out += ["", "## Adding a part", "", "Add one entry to `stack`, or to `areas` and `links`, in `interdependencies.json`, then run `build_interdependencies.py`. "
        "It stops if an entry depends on something that is not listed. Existing skills pick up the change without being edited."]
with open(os.path.join(ROOT, "INTERDEPENDENCIES.md"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(out) + "\n")
print(f"{len(stack)} parts, {len(data['areas'])} areas, {len(data['links'])} handoffs")
