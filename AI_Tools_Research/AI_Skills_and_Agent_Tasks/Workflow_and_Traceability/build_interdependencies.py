#!/usr/bin/env python3
"""Build INTERDEPENDENCIES.md from interdependencies.json and catalog.json, after checking both.

  python3 build_interdependencies.py            write the page
  python3 build_interdependencies.py --check    find every place that is out of date after a skill was added or finished
  python3 build_interdependencies.py --trace CAPABILITY   everything it depends on and everything that depends on it
"""
import json
import os
import re
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gap-closure"))
import gaps     # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
read = lambda n: json.load(open(os.path.join(ROOT, n), encoding="utf-8"))
data, catalog = read("interdependencies.json"), read("catalog.json")
have = {c for s in catalog["skills"] for c in s["capabilities"]}
stack = {x["capability"]: x for x in data["stack"]}
known = set(stack) | {a["capability"] for a in data["areas"]}
problems = [f"{x['name']} depends on unknown {d}" for x in data["stack"] for d in x["depends_on"] if d not in stack]
problems += [f"handoff to unknown {k['needs']}" for k in data["links"] if k["needs"] not in known]
plan = data["build_plan"]
problems += [f"validation or quality control says nothing about the layer {x}" for x in sorted({x["layer"] for x in data["stack"]} - set(data["validation"]["by_layer"]) | {x["layer"] for x in data["stack"]} - set(data["quality_control"]["by_layer"]))]
planned = [c for s in plan["steps"] for c in s["needs"]] + [x["capability"] for x in plan["required"]]
problems += [f"the build plan names unknown {c}" for c in planned if c not in known]
problems += [f"{x['name']} is finished, and no step of the build plan shows {c} as done" for x in catalog["skills"] for c in x["capabilities"] if c not in planned]
listed = {os.path.normpath(os.path.dirname(x["path"])) for x in catalog["skills"]}
problems += [f"{os.path.relpath(p, ROOT)} has a SKILL.md, and catalog.json does not list it" for p, _, files in os.walk(ROOT) if "SKILL.md" in files and not any((os.path.normpath(os.path.relpath(p, ROOT)) + os.sep).startswith(x + os.sep) for x in listed)]
IT = "IT protocols that these systems use"
SYSTEMS = ("Operating system", "Real-time operating system")
problems += [f"{x['name']} is an IT protocol, and nothing on the map says where it is used" for x in stack.values() if x["group"] == IT and not (x.get("note") and any(x["capability"] in y["depends_on"] for y in stack.values() if y["group"] != IT))]
used = data["systems_in_use"]
problems += [f"{x['maker']} {x['product']}: " + why for x in used["rows"] for why, bad in (("runs something that is no system on this list", not x["runs"] or any(k not in stack or stack[k]["layer"] not in SYSTEMS for k in x["runs"])), ("has no source", not x["sources"] or any(not u.startswith("https://") for u in x["sources"])), ("two systems side by side need two names", x["together"] and len(x["runs"]) < 2), ("is marked as real-time Linux and does not run Linux", x.get("real_time_linux") and "os-testing:linux" not in x["runs"])) if bad]
VIRTUAL = "Virtualization and containers"
hosts = data["virtualization_in_use"]
problems += [f"{x['maker']} {x['product']}: " + why for x in hosts["rows"] for why, bad in (("uses something that is not on this list", not x["uses"] or any(k not in stack or stack[k]["layer"] != VIRTUAL for k in x["uses"])), ("has no source", not x["sources"] or any(not u.startswith("https://") for u in x["sources"]))) if bad]
if problems:
    sys.exit("\n".join(problems))


def contracts():
    """What each finished skill passes on and takes back, from its assets/handoffs.json, and everything that does not fit together."""
    found, bad = {}, []
    for s in catalog["skills"]:
        folder = os.path.join(ROOT, os.path.dirname(s["path"]), "assets")
        if os.path.exists(os.path.join(folder, "handoffs.json")):
            with open(os.path.join(folder, "handoffs.json"), encoding="utf-8") as fh:
                h = json.load(fh)
            wait, checks = {}, os.path.join(folder, "checks.json")
            if os.path.exists(checks):
                with open(checks, encoding="utf-8") as fh:
                    for c in (c for x in json.load(fh).get("lists", []) for c in x["items"] if c.get("deeper")):
                        wait[c["deeper"]] = wait.get(c["deeper"], 0) + 1
            found[s["name"]] = {"capability": s["capabilities"][0], "wait": wait, **h}
    by, linked = {x["capability"]: (n, x) for n, x in found.items()}, {(k["from"], k["needs"]) for k in data["links"]}
    for n, x in found.items():
        me, gives = x["capability"], {g["to"] for g in x["gives"]}
        for g in x["gives"]:
            to = g["to"]
            if to not in known:
                bad.append(f"{n}: passes work to unknown {to}")
                continue
            if (me, to) not in linked:
                bad.append(f"{n}: passes work to {to}, and links does not have it")
            if not g["file"] or not g["sends"]:
                bad.append(f"{n}: does not say which file and columns go to {to}")
            if to not in have and not g["until_then"]:
                bad.append(f"{n}: {to} is not built, and nobody is named who does the work until then")
            if to in by and me not in {a["from"] for a in by[to][1]["accepts"]}:
                bad.append(f"{by[to][0]}: does not say how it takes the work of {me}")
        for a in x["accepts"]:
            if a["from"] not in known:
                bad.append(f"{n}: takes work from unknown {a['from']}")
            elif a["from"] in by and me not in {g["to"] for g in by[a["from"]][1]["gives"]}:
                bad.append(f"{by[a['from']][0]}: passes nothing to {me}, which waits for it")
        bad += [f"{n}: {k} checks go deeper in {c}, and its handoffs do not pass them on" for c, k in x["wait"].items() if c not in gives]
    return found, bad


passed, unfit = contracts()
if unfit:
    sys.exit("\n".join(unfit))
HEAD = "Safety, quality, security and traceability together"
OLD = r"(?:Security, safety(?: and quality|, quality and traceability)|Safety, quality, security and traceability) together"


def theme(name):
    """The section for SKILL.md and the paragraph for the chat variant, from the one source in interdependencies.json."""
    x = data["focus"]["skills"].get(name)
    if not x:
        return None, None
    rows = [f"| {k.capitalize()} | {x[k]} |" for k in ("safety", "quality", "security", "traceability")]
    return ("\n".join([f"## {HEAD}", "", "They are one method here. Ask all four, whatever the task started from:", "", "| Look at it for | Ask |", "|---|---|", *rows, "", x["together"], "", "Pass on what belongs to another skill, and tell the person what you saw in all four.", "",
                       "**Document, track and report every step you take: who, what, when, where, how and why.** The tools refuse an AI that does not say who it is and why it acts. Say it once for your session, or in each command with `--by`, `--agent`, `--model`, `--session`, `--why` and `--where`:", "",
                       "```", "export ACTOR_BY=\"YOUR_NAME\" ACTOR_MODEL=\"MODEL VERSION\" ACTOR_SESSION=\"SESSION_ID\" ACTOR_WHY=\"why you do this task\"", "```", "",
                       "- Ask people for their reason, too, and record it with `--why`. Never act or decide in the name of a person.",
                       "- Every report, POA&M, punch list, pull request and handoff shows the six answers for people and AIs. Do not shorten or remove that part, and say what is `NOT GIVEN`.",
                       "- Take the trail of the skill before you along, and hand yours to the next one. What was done outside the tools is recorded, too, with its place and reason.", "", ""]),
            f"**{HEAD}.** Whatever the task started from, ask all four. Safety: {x['safety']} Quality: {x['quality']} Security: {x['security']} Traceability: {x['traceability']} {x['together']} Tell the person what you saw in all four. For every finding, action and decision, yours and those of people, write who (for an AI also model and session), what, when, where, how and why. Ask for what is missing, and mark it as NOT GIVEN. Never invent it.\n\n")


def themed(path, piece, chat):
    """The text of the file with its theme in place."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if chat:
        text = re.sub(rf"\*\*{OLD}\.\*\*[^\n]*\n\n", "", text)
        at = re.search(r"^\*\*", text[text.index("\n---\n"):], re.M).start() + text.index("\n---\n")
    else:
        text = re.sub(rf"## {OLD}\n.*?(?=^## )", "", text, flags=re.S | re.M)
        at = [m.start() for m in re.finditer(r"^## ", text, re.M)][1]       # after the rules or limits
    return text[:at] + piece + text[at:]


def themes(write):
    """Put the theme into every skill, or name the skills where it is missing or old."""
    bad = []
    for s in catalog["skills"]:
        folder = os.path.join(ROOT, os.path.dirname(s["path"]))
        if len(re.search(r"^description: (.*)$", open(os.path.join(folder, "SKILL.md"), encoding="utf-8").read(), re.M)[1]) > 1024:
            bad.append(f"{s['name']}: the description in SKILL.md is longer than 1,024 characters, and some AI tools refuse it")
        for path, piece, chat in zip((os.path.join(folder, "SKILL.md"), os.path.join(folder, "variants", "llm.md")), theme(s["name"]), (False, True)):
            if not piece:
                bad.append(f"{s['name']}: interdependencies.json does not say what safety, quality, security and traceability mean for it")
                break
            new = themed(path, piece, chat)
            if new != open(path, encoding="utf-8").read():
                if write:
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(new)
                else:
                    bad.append(f"{s['name']}: {os.path.basename(path)} does not carry the theme; run build_interdependencies.py")
    return bad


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
folder_of = {c: os.path.dirname(x["path"]) for x in catalog["skills"] for c in x["capabilities"]}
state = lambda k: f"[**Done**](./{folder_of[k]})" if k in have else "Coming"
foundation = {a["capability"] for a in data["areas"] if a["capability"] not in stack or stack[a["capability"]]["layer"] != "Programming language"}
finished = lambda keys: ", ".join(f"[{name(k)}](./{folder_of[k]})" for k in keys if k in have)
count = lambda keys: f"{len(keys)} | {sum(k in have for k in keys)}"
elsewhere = lambda keys: ", ".join(f"{name(k)} is done, and counted with the foundation skills" for k in keys if k in foundation and k in have)
in_layer = lambda lay: [k for k, x in stack.items() if x["layer"] == lay]
layers = list(dict.fromkeys(x["layer"] for x in data["stack"]))
plural = lambda lay: lay if lay in ("Control logic", VIRTUAL) else lay + "s"
first = lambda c: 0 if c in foundation else 1       # foundation skills before the languages
capability = {x["name"]: x["capabilities"][0] for x in catalog["skills"]}
out = ["# Interdependencies", "", "How everything in this catalog depends on everything else. Each language, logic language, operating "
       "system, virtualization platform, peripheral, protocol and conduit has or will have its own skill. This page shows what is available, what is coming, and how a weakness in one can come from or "
       "spread to another.", "", f"**{len(stack)} parts of the stack, {sum(k in have for k in stack)} available now.** " + data["stack_note"], "",
       "`interdependencies.json` is the source, and skills read it. This page is built from it.", ""]
out += ["## The list", "", "| Part | Skills | Done | Which are done |", "|---|---|---|---|", f"| [Foundation skills](#foundation-skills) | {count(foundation)} | {'All of them' if foundation <= have else 'See the table'} |",
        *[f"| [{plural(lay)}](#{plural(lay).lower().replace(' ', '-')}) | {count([k for k in in_layer(lay) if k not in foundation])} | {finished([k for k in in_layer(lay) if k not in foundation]) or elsewhere(in_layer(lay)) or 'None yet'} |" for lay in layers]]
out += ["", "## Safety, quality, security and traceability as one method", "", data["focus"]["note"], "", "| Look at it for | Ask | Examples |", "|---|---|---|",
       *[f"| {x['name']} | {x['asks']} | {x['examples']} |" for x in data["focus"]["lenses"]], "", *[f"- {x}" for x in data["focus"]["rules"]], "", "| Skill | Safety | Quality | Security | Traceability |", "|---|---|---|---|---|", *[f"| {k} | {x['safety']} | {x['quality']} | {x['security']} | {x['traceability']} |" for k, x in sorted(data["focus"]["skills"].items(), key=lambda kx: first(capability[kx[0]]))]]
out += ["", "## Foundation skills", "", "They connect everything else, and apply to every part of the stack. So they come first.", "", "| Order | Area | Capability | Gives the next areas | Skill |", "|---|---|---|---|---|"]
out += [f"| {a['order']} | {a['name']} | `{a['capability']}` | {a['gives']} | {state(a['capability'])} |" for a in sorted(data["areas"], key=lambda a: a["order"])
        if a["capability"] in foundation]
out += ["", "Areas with the same order can run side by side. When a skill is not available yet, the finding goes to a person.", "", "```mermaid", "flowchart TD",
        "  QA[Quality assurance] --> DT[Defect testing by language, logic, system, virtualization, peripheral, protocol and conduit]", "  DT --> REF[References: weakness prevention, controls, practices]",
        "  REF -- design rules before the work begins --> QA", "  REF --> CA[Corrective action]", "  DT --> CA", "  CA --> REM[Remediation]", "  REM --> H{Human decision}", "  H -- approved --> QC[Quality control]",
        "  H -- rejected --> CA", "  QC --> VER[Verification]", "  QC --> DYN[Dynamic input and output testing]", "  DT -- interface gaps --> DYN",
        "  DYN -- new defect --> DT", "  VER --> FAT[Functional acceptance]", "  FAT --> INT[Intrusive test case V&V]", "  INT --> VAL[Validation]",
        "  VAL --> OTE[Operational test and evaluation]", "  VER -- fails --> CA", "  VAL -- fails, or it came back --> CA", "  QC -- event, moved process or failed maintenance --> CA", "  MT[Maintenance: assets, people, data, operations] -- overdue or about to fail --> QC", "  TRIG[Incident, change, release, corrective action or date] -- look again --> VAL", "  FAT -- fails --> CA", "  INT -- new defect --> DT", "  OTE -- new defect --> DT",
        "  ORC[Orchestrator] -. tracks .- H", "```"]
out += ["", "## The stack", "", "```mermaid", "flowchart BT",
       "  HW[Conduits: wired and radio] --> PR[ICS, OT, IoT and CPS protocols]", "  LANG[Languages: assembly, C, C++, Rust, Java, Python and more] --> PR",
       "  LANG --> LOGIC[Control logic: IEC 61131-3 and related]", "  LANG --> SYS[Operating systems and real-time operating systems]", "  SYS --> LOGIC", "  SYS --> PER", "  SYS <--> VIR[Virtualization, containers, virtual PLCs and emulators]", "  LANG --> VIR", "  VIR --> LOGIC", "  VIR --> PER", "  SYS --> PR", "  LANG --> HW", "  PR --> PER[Peripherals: sensors, drives, relays, HMI, gateways]",
       "  LOGIC --> PER", "  HW --> PER", "  PR <--> LOGIC", "  PER --> PROC[Physical process]", "  LOGIC --> PROC", "```", "",
       "A finding can travel in either direction. For example, a Modbus RTU weakness can come from the C code in a gateway, pass over an RS-485 or radio "
       "link, and end in ladder logic that acts on a false value.", "",
       "To trace one part both ways: `python3 Workflow_and_Traceability/build_interdependencies.py --trace protocol-testing:modbus-rtu`"]
groups = {}
for x in data["stack"]:
    groups.setdefault((x["layer"], x["group"]), []).append(x)
layer = None
for (lay, group), rows in groups.items():
    if layer == SYSTEMS[-1] and lay != layer:
        out += ["", "### Who uses which system", "", used["note"], "", used["together_note"], "", used["real_time_note"], "", used["own_note"], "", "| Maker | Product | Runs | Side by side | More | Source |", "|---|---|---|---|---|---|"]
        out += [f"| {x['maker']} | {x['product']} | {', '.join('Linux, as a real-time system' if x.get('real_time_linux') and k == 'os-testing:linux' else name(k) for k in x['runs'])} | {'**Yes**' if x['together'] else ''} | {x['detail']} | {', '.join(f'[{i}]({u})' for i, u in enumerate(x['sources'], 1))} |" for x in used["rows"]]
    if layer == VIRTUAL and lay != layer:
        out += ["", "### Who uses what", "", hosts["note"], "", "| Maker | Product | Uses | More | Source |", "|---|---|---|---|---|"]
        out += [f"| {x['maker']} | {x['product']} | {', '.join(name(k) for k in x['uses'])} | {x['detail']} | {', '.join(f'[{i}]({u})' for i, u in enumerate(x['sources'], 1))} |" for x in hosts["rows"]]
    if lay != layer:
        out += ["", f"## {plural(lay)}"] + (["", data["layer_notes"][lay]] if lay in data["layer_notes"] else [])
        layer = lay
    out += ["", f"### {group}", ""]
    if lay == "Conduit":
        out += ["| Conduit | Protocols that use it | Skill |", "|---|---|---|"]
        for x in rows:
            up = [name(k) for k in used_by[x["capability"]] if stack[k]["layer"] == "Protocol"]
            out.append(f"| {x['name']} | {', '.join(up) or 'Used directly by devices'} | {state(x['capability'])} |")
    elif group == IT:
        out += ["Only those that the parts on this page use. An IT protocol that no part uses does not belong here.", "", "| Name | Where these systems use it | Used by | Built from and carried by | Skill |", "|---|---|---|---|---|"]
        out += [f"| {x['name']} | {x['note']} | {', '.join(name(k) for k in used_by[x['capability']])} | {', '.join(map(name, x['depends_on']))} | {state(x['capability'])} |" for x in rows]
    elif lay in ("Programming language", "Control logic"):
        out += ["| Name | Where it is found | Depends on | Skill |", "|---|---|---|---|"]
        out += [f"| {x['name']} | {x.get('note', '')} | {', '.join(map(name, x['depends_on'])) or 'Hardware'} | {state(x['capability'])} |" for x in rows]
    elif lay == VIRTUAL:
        out += ["| Name | Where it is found | Built from | Runs on | Works with | Makers below | Skill |", "|---|---|---|---|---|---|---|"]
        for x in rows:
            part = lambda *k: ", ".join(name(d) for d in x["depends_on"] if stack[d]["layer"] in k)
            out.append(f"| {x['name']} | {x['note']} | {part('Programming language')} | {', '.join((['The hardware itself'] if x['capability'].split(':')[1] in ('vmware', 'real-time') else []) + [part(*SYSTEMS, VIRTUAL)] * bool(part(*SYSTEMS, VIRTUAL)))} | {part('Protocol', 'Control logic') or 'None listed'} | {', '.join(dict.fromkeys(u['maker'] for u in hosts['rows'] if x['capability'] in u['uses'])) or 'None found yet'} | {state(x['capability'])} |")
    elif lay in SYSTEMS:
        out += ["| Name | Where it is found | Built from | Runs on it, as far as listed here | Makers below | Skill |", "|---|---|---|---|---|---|"]
        out += [f"| {x['name']} | {x['note']} | {', '.join(map(name, x['depends_on']))} | {', '.join(map(name, used_by[x['capability']])) or 'None listed. Ask the maker of the device'} | {', '.join(dict.fromkeys(u['maker'] for u in used['rows'] if x['capability'] in u['runs'])) or 'None found yet'} | {state(x['capability'])} |" for x in rows]
    else:
        out += ["| Name | Code it is commonly built from | Commonly runs on | Runs over | Works with | Skill |", "|---|---|---|---|---|---|"]
        for x in rows:
            part = lambda *k: ", ".join(name(d) for d in x["depends_on"] if stack[d]["layer"] in k) or "None listed"
            out.append(f"| {x['name']} | {part('Programming language')} | {part(*SYSTEMS, VIRTUAL)} | {part('Conduit')} | {part('Protocol', 'Control logic')} | {state(x['capability'])} |")
out += ["", "## Handoffs in use", "", "| From | When | To | Because |", "|---|---|---|---|"]
out += [f"| `{k['from']}` | {', '.join(k['when'])} | `{k['needs']}` | {k['because']} |" for k in sorted(data["links"], key=lambda k: first(k["from"]))]
out += ["", "## Work that skills pass on", "", "Each skill goes deep into its own part, so checks move between skills. This table is built from `assets/handoffs.json` of each skill. The build stops if one side passes on something that the other side does not take, or if nobody is named who does the work until a planned skill exists.", "",
        "| From | To | What | File | Comes back | Until it exists |", "|---|---|---|---|---|---|"]
for n, x in sorted(passed.items(), key=lambda nx: first(nx[1]["capability"])):
    for g in x["gives"]:
        k = x["wait"].get(g["to"])
        out.append(f"| {n} | `{g['to']}` | {g['what']}{f'. **{k} checks**' if k else ''} | `{g['file']}` | {', '.join(g['takes_back']) or 'Its own report'} | {'It exists' if g['to'] in have else g['until_then']} |")
due = {}
for n, x in passed.items():
    for g in x["gives"]:
        if g["to"] not in have:
            due.setdefault(g["to"], []).append((n, g))
if due:
    out += ["", "### What a planned skill has to take on its first day", "", "| Planned skill | Takes from | Reads | Gives back |", "|---|---|---|---|"]
    names_ = {a["capability"]: a["name"] for a in data["areas"] + data["stack"]}
    out += [f"| {names_[c]} (`{c}`) | {n} | `{g['file']}`: {', '.join(g['sends'])} | {', '.join(g['takes_back']) or 'Its own report'} |" for c, rows in due.items() for n, g in rows]
show = data["validation"]
out += ["", "## Every part, shown in real use", "", show["note"], "", "| Layer | Parts | What validation shows for each |", "|---|---|---|"]
out += [f"| {lay} | {sum(x['layer'] == lay for x in data['stack'])} | {say.format(name='the part')[0].upper() + say.format(name='the part')[1:]} |" for lay, say in show["by_layer"].items()]
rules = data["quality_control"]
out += ["", "## Every part, checked before release", "", rules["note"], "", "| Layer | Checks |", "|---|---|"]
out += [f"| {lay} | {'<br>'.join(c['check'].format(name='the part')[0].upper() + c['check'].format(name='the part')[1:] for c in rows)} |" for lay, rows in rules["by_layer"].items()]
out += ["", "## Build plan", "", plan["note"], "", "| Topic | Done | Still to come | Status |", "|---|---|---|---|"]
names = {x["capability"]: x["name"].split(" (")[0] for x in data["areas"] + data["stack"]}
for x in plan["steps"]:
    left = [c for c in x["needs"] if c not in have]
    done = len(x["needs"]) - len(left)
    out.append(f"| {x['what']} | {', '.join(names[c] for c in x['needs'] if c in have) or 'None yet'} | {', '.join(names[c] for c in left) or ('None left' if x['needs'] else x['note'])} | {f'{done} of ' + str(len(x['needs'])) + ' done' if x['needs'] else 'Coming'} |")
out += ["", "### Required, and not finished until they exist", "", plan["required_rules"], "", "| Skill | Why it is needed | What it covers | Until it exists | Status |", "|---|---|---|---|---|"]
out += [f"| {names[x['capability']]} (`{x['capability']}`) | {x['why']} | {x['scope']} | {'Not needed any more' if x['capability'] in have else x['until_then']} | {'Available' if x['capability'] in have else 'Not built yet'} |" for x in plan["required"]]
asked = gaps.roadmap()
out += ["", "### What to put into the planned skills, so that they close the gaps of the finished ones", "",
        "Each finished skill lists its gaps, why they exist, and what a person adds, how and where. Some of them are closed best by a skill that is still to come. Whoever builds that skill starts with its rows here.", "",
        "| Planned skill | What to add to it | Closes part of |", "|---|---|---|"]
rank = {c: n for n, c in enumerate(planned)}
for c in sorted(asked, key=lambda c: (rank.get(c, 99), c)):
    for skill, gap, topic, add in asked[c]:
        folder = os.path.relpath(gaps.folders()[skill], ROOT).replace(os.sep, "/")
        out.append(f"| {names[c]} (`{c}`) | {add} | [{gap}](./{folder}/GAPS.md#{gap.lower()}) {topic} |")
out += ["", "### What every new skill does", "", "1. Covers old versions as well as current ones: the language or protocol itself, its tools, its libraries and the platforms it runs on.",
        "2. Covers safety, quality, security and traceability, and the platforms it is used on.", "3. Checks interfaces, third-party exposure and what is already public.",
        "4. Starts with the rows for it in the table above.", "5. Lists its own gaps in `gaps.json`: what is missing, why, and what a person adds, how and where. An untested platform is a gap, not a footnote.",
        "6. Has a test kit that a person can run where the skill was not tried, with a chapter for both in its guide.", "7. Has a guide, tests of its own, and versions for each kind of AI.", "8. Arrives in its own pull request.",
        "9. Updates its status everywhere, in its own pull request: the list on top, its table and the build plan show it as done. `build_interdependencies.py --check` names every page that still says it is coming, or does not list it.",
        "10. Has `assets/handoffs.json`: what it passes on, in which file and columns, what comes back, who does the work until the other skill exists, and from whom it takes work. It takes everything that finished skills already pass to it.",
        "11. Uses `Workflow_and_Traceability/attribution`: every step in its record and every report shows who, what, when, where, how and why, for people and AIs.",
        "12. Says whether it only reads, tests on a copy, or connects to real equipment, and where. An AI never connects to running production. Tests on real equipment need an approved place and an order that named people signed, and go through `dynamic-testing` when the skill does not connect itself.",
        "13. Leaves the README of the catalog true: its text, not only its table, is read again and corrected in the pull request of each new skill."]
out += ["", "## Adding a part", "", "Add one entry to `stack`, or to `areas` and `links`, in `interdependencies.json`, then run `build_interdependencies.py`. "
        "It stops if an entry depends on something that is not listed. Existing skills pick up the change without being edited.", "", "A new skill also needs an entry in `focus.skills`: what safety, quality, security and traceability mean for it. The build puts it into its instructions, its chat variant and its guide."]
page = "\n".join(out) + "\n"


def check():
    """Everything that must agree after a skill is added or finished."""
    text = lambda *p: open(os.path.join(ROOT, *p), encoding="utf-8").read()
    bad, links = gaps.check() + themes(False), {k["from"] for k in data["links"]}
    for s in catalog["skills"]:
        if not any(s["name"] in b and "gap_chapters(" in b for b in [text("downloads", f) for f in os.listdir(os.path.join(ROOT, "downloads")) if f.startswith("build_user_guide")]):
            bad.append(f"{s['name']}: its guide has no chapters for gaps and the test kit")
    if text("INTERDEPENDENCIES.md") != page:
        bad.append("INTERDEPENDENCIES.md is not rebuilt")
    for s in catalog["skills"]:
        n, folder = s["name"], os.path.dirname(s["path"])
        for p in (s["path"], s["single_file"], s["download"], s["user_guide"], os.path.join(folder, "README.md")):
            if not os.path.exists(os.path.join(ROOT, p)):
                bad.append(f"{n}: {p} is missing")
        for p in ("README.md", "llms.txt", os.path.join(s["topic"], "README.md")):
            if n not in text(p):
                bad.append(f"{n}: not listed in {p}")
        if s["single_file"].startswith("downloads/") and os.path.basename(s["single_file"]) not in text("downloads", "README.md"):
            bad.append(f"{n}: its single file is not listed in downloads/README.md")
        if not any(c in links or c not in stack for c in s["capabilities"]):
            bad.append(f"{n}: has no handoffs in interdependencies.json")
        bad += [f"{n}: {c} is not on the map" for c in s["capabilities"] if c not in known]
    for s in catalog["skills"]:
        folder = os.path.join(ROOT, os.path.dirname(s["path"]), "scripts")
        code = "".join(open(os.path.join(folder, f), encoding="utf-8").read() for f in sorted(os.listdir(folder)) if f.endswith(".py"))
        if "attribution" not in code or "attribution.traced" not in code and "attribution.section" not in code and "attribution.poam" not in code:
            bad.append(f"{s['name']}: its reports do not show who, what, when, where, how and why; see Workflow_and_Traceability/attribution")
    waiting = re.compile(r"(?i)until (that|this) skill exists|does not exist yet|not built yet|\bcoming\b|not available yet")
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for f in files:
            if f.endswith((".md", ".txt", ".py")) and f not in ("INTERDEPENDENCIES.md", "GAPS.md", "run_evals.py", "build_interdependencies.py", "gaps.py"):
                path = os.path.join(folder, f)
                for block in re.split(r"\n\s*\n", open(path, encoding="utf-8").read()):
                    if waiting.search(block):
                        bad += [f"{os.path.relpath(path, ROOT)} still says {c} is not there" for c in have if re.search(re.escape(c) + r"(?![\w-])", block)]
        for d in dirs:
            if not os.path.exists(os.path.join(folder, d, "README.md")) and not re.search(r"[/\\]samples[/\\]", os.path.join(folder, d)):
                bad.append(f"{os.path.relpath(os.path.join(folder, d), ROOT)} has no README")
    for z in {s["download"] for s in catalog["skills"]}:
        if os.path.exists(os.path.join(ROOT, z)):
            with zipfile.ZipFile(os.path.join(ROOT, z)) as zf:
                inside, old = {i: zf.read(i) for i in zf.namelist()}, 0
            for folder, dirs, files in os.walk(ROOT):
                dirs[:] = [d for d in dirs if d != "__pycache__"]
                for f in files:
                    path = os.path.join(folder, f)
                    if not f.endswith((".zip", ".sha256")) and inside.get("AI_Skills_and_Agent_Tasks/" + os.path.relpath(path, ROOT).replace(os.sep, "/")) != open(path, "rb").read():
                        old += 1
            if old:
                bad.append(f"{z} is out of date for {old} files; run downloads/build_zip.py")
    return bad


if sys.argv[1:] == ["--check"]:
    found = check()
    print("\n".join(found) or f"Everything agrees: {len(catalog['skills'])} skills, {sum(k in have for k in known)} capabilities available")
    sys.exit(bool(found))
left = themes(True)
if left:
    sys.exit("\n".join(left))
with open(os.path.join(ROOT, "INTERDEPENDENCIES.md"), "w", encoding="utf-8") as fh:
    fh.write(page)
print(f"{len(stack)} parts, {len(data['areas'])} areas, {len(data['links'])} handoffs")
