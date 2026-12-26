#!/usr/bin/env python3
"""Every skill's open gaps: what is missing, why, and what a person adds, how and where, to close them.

  python3 gaps.py list [SKILL]                 open gaps of one skill, or of all
  python3 gaps.py kit SKILL [--out DIR] [...]  run that skill's test kit on this computer
  python3 gaps.py close SKILL GAP --by NAME --evidence kit-results.json [--note TEXT]
  python3 gaps.py build                        rebuild every GAPS.md from gaps.json
  python3 gaps.py check                        what is missing or out of date

gaps.json in a skill's folder is the source. Only a person closes a gap. Exit codes: 0 = done, 1 = something to look at, 2 = error.
"""
import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
FIELDS = ("id", "topic", "state", "missing", "why", "matters", "add", "how", "where", "needs", "kit", "done_when", "roadmap")
STATES = {"not tested": "Built, but never run in this setting", "partly covered": "Some of it is checked", "not covered": "Nothing checks it yet"}


def catalog():
    with open(os.path.join(ROOT, "catalog.json"), encoding="utf-8") as fh:
        return json.load(fh)


def folders():
    """name -> folder, for every skill and shared tool that has a list of gaps."""
    c = catalog()
    out = {s["name"]: os.path.join(ROOT, os.path.dirname(s["path"])) for s in c["skills"]}
    for t in c["shared_tools"]:
        f = os.path.join(ROOT, os.path.dirname(t["path"]))
        if os.path.exists(os.path.join(f, "gaps.json")):
            out[t["name"]] = f
    return out


def load(folder):
    with open(os.path.join(folder, "gaps.json"), encoding="utf-8") as fh:
        return json.load(fh)


def names():
    with open(os.path.join(ROOT, "interdependencies.json"), encoding="utf-8") as fh:
        d = json.load(fh)
    return {x["capability"]: x["name"] for x in d["stack"] + d["areas"]}


def page(name, data):
    known, open_ones = names(), [g for g in data["gaps"] if not g.get("closed")]
    out = [f"# Gaps in {name}", "", data["about"], "", f"**{len(open_ones)} open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.", "",
           "| Gap | Topic | State | What it needs | Test kit step |", "|---|---|---|---|---|"]
    out += [f"| [{g['id']}](#{g['id'].lower()}) | {g['topic']} | {g['state'].capitalize()} | {g['needs']} | {'`' + g['kit'] + '`' if g['kit'] else 'None'} |" for g in open_ones]
    for g in open_ones:
        out += ["", f"## {g['id']}", "", f"**{g['topic']}.** {STATES[g['state']]}.", "", f"- **What is missing:** {g['missing']}", f"- **Why it is not in the skill:** {g['why']}", f"- **Why it matters:** {g['matters']}",
                f"- **What to add:** {g['add']}", "- **How:**"]
        out += [f"  {i}. {x}" for i, x in enumerate(g["how"], 1)]
        out += [f"- **Where:** {', '.join('`' + w + '`' for w in g['where'])}", f"- **Closed when:** {g['done_when']}"]
        if g["roadmap"]:
            out += ["- **What to add to planned skills:**"] + [f"  - {known[r['skill']]} (`{r['skill']}`): {r['add']}" for r in g["roadmap"]]
    shut = [g for g in data["gaps"] if g.get("closed")]
    if shut:
        out += ["", "## Closed", "", "| Gap | Topic | Closed by | Date | Evidence |", "|---|---|---|---|---|"] + [f"| {g['id']} | {g['topic']} | {g['closed']['by']} | {g['closed']['on']} | {g['closed']['evidence']}{'. ' + g['closed']['note'] if g['closed'].get('note') else ''} |" for g in shut]
    kit = os.path.exists(os.path.join(folders().get(name, ""), "test_kit", "kit.py"))
    here = "../../Workflow_and_Traceability/gap-closure/gaps.py"
    out += ["", "## Closing a gap", ""] + ([f"1. Run the test kit where the gap says it is needed: `python3 {here} kit {name}`. [`test_kit`](./test_kit) explains each step.", "2. Add what is missing, with a sample that has the defect and one that is correct.",
            "3. Run the skill's own tests in `evals`.", f"4. A person closes it: `python3 {here} close {name} GAP --by NAME --evidence kit-results.json`.", "5. Send the change in its own pull request."] if kit else
            ["1. Add what is missing, with a test.", f"2. A person closes it: `python3 {here} close {name} GAP --by NAME --evidence FILE`.", "3. Send the change in its own pull request."])
    out += ["", "This page is built from `gaps.json`. Change it there, then run `gaps.py build`."]
    return "\n".join(out) + "\n"


def steps_of(folder):
    path = os.path.join(folder, "test_kit", "kit.py")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        body = fh.read()
    return [(n, t, "raise Manual" in part) for n, t, part in re.findall(r'^@step\("([\w-]+)", "([^"]+)"\)\n(.*?)(?=^@step|^if __name__)', body, re.M | re.S)]


def kit_page(name, folder, data):
    by = {}
    for g in data["gaps"]:
        if g["kit"] and not g.get("closed"):
            by.setdefault(g["kit"], []).append(g["id"])
    out = [f"# Test kit of {name}", "", "Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.", "",
           "```", "python3 test_kit/kit.py --list", "python3 test_kit/kit.py", "```", "",
           "| Step | What it shows | Who does it | Gap |", "|---|---|---|---|"]
    out += [f"| `{n}` | {t[0].upper() + t[1:]} | {'A person, with the kit' if manual else 'The kit'} | {', '.join(by.get(n, [])) or 'None'} |" for n, t, manual in steps_of(folder)]
    out += ["", "## Results", "", "| Result | Meaning |", "|---|---|", "| pass | It works here |", "| fail | Look at the text below it, then at the gap |", "| waiting | A person has to look. The text says at what |", "| skipped | Something is missing here. The text says what |", "",
            "Only `pass` counts. After a person looked, record it:", "", "```", "python3 test_kit/kit.py STEP --answer STEP=pass --by \"Dana Lee\"", "```", "",
            "Results go to `kit-results` as JSON and as a page. They name the system and versions, not the computer or its owner. Use test computers, test repositories and test boards. No step belongs on equipment in use.", "",
            "This page is built by `gaps.py build`."]
    return "\n".join(out) + "\n"


def roadmap():
    """planned capability -> what the gaps ask of it."""
    out = {}
    for name, folder in folders().items():
        if os.path.exists(os.path.join(folder, "gaps.json")):
            for g in load(folder)["gaps"]:
                for r in g["roadmap"] if not g.get("closed") else []:
                    out.setdefault(r["skill"], []).append((name, g["id"], g["topic"], r["add"]))
    return out


def check():
    bad, known, have = [], names(), {c for s in catalog()["skills"] for c in s["capabilities"]}
    for name, folder in folders().items():
        rel = os.path.relpath(folder, ROOT)
        if not os.path.exists(os.path.join(folder, "gaps.json")):
            bad.append(f"{name}: has no gaps.json")
            continue
        data, seen = load(folder), set()
        steps = []
        kit = os.path.join(folder, "test_kit", "kit.py")
        if os.path.exists(kit):
            with open(kit, encoding="utf-8") as fh:
                steps = re.findall(r'^@step\("([\w-]+)"', fh.read(), re.M)
        elif name in {s["name"] for s in catalog()["skills"]}:
            bad.append(f"{name}: has no test_kit/kit.py")
        for g in data["gaps"]:
            lack = [k for k in FIELDS if k not in g or g[k] in ("", []) and k not in ("kit", "roadmap")]
            if lack:
                bad.append(f"{name} {g.get('id')}: {', '.join(lack)} missing")
                continue
            if g["id"] in seen:
                bad.append(f"{name}: {g['id']} is used twice")
            seen.add(g["id"])
            if g["state"] not in STATES:
                bad.append(f"{name} {g['id']}: unknown state {g['state']}")
            if g["kit"] and g["kit"] not in steps:
                bad.append(f"{name} {g['id']}: the kit has no step {g['kit']}")
            for r in g["roadmap"] if not g.get("closed") else []:
                if r["skill"] not in known:
                    bad.append(f"{name} {g['id']}: unknown skill {r['skill']}")
                elif r["skill"] in have:
                    bad.append(f"{name} {g['id']}: {r['skill']} exists now. Add this there, or close the gap: {r['add']}")
        for w in {w for g in data["gaps"] for w in g.get("where", []) if not g.get("closed")}:
            if not os.path.exists(os.path.join(folder, w)):
                bad.append(f"{name}: {w} does not exist")
        md = os.path.join(folder, "GAPS.md")
        if not os.path.exists(md) or open(md, encoding="utf-8").read() != page(name, data):
            bad.append(f"{rel}/GAPS.md is not rebuilt")
        readme = os.path.join(folder, "test_kit", "README.md")
        if steps_of(folder) and (not os.path.exists(readme) or open(readme, encoding="utf-8").read() != kit_page(name, folder, data)):
            bad.append(f"{rel}/test_kit/README.md is not rebuilt")
        for doc in ("SKILL.md", "README.md"):
            p = os.path.join(folder, doc)
            if os.path.exists(p) and "GAPS.md" not in open(p, encoding="utf-8").read():
                bad.append(f"{rel}/{doc} does not mention GAPS.md")
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("list", "kit", "close", "build", "check"))
    ap.add_argument("skill", nargs="?")
    ap.add_argument("gap", nargs="?")
    ap.add_argument("--by")
    ap.add_argument("--evidence")
    ap.add_argument("--note", default="")
    a, more = ap.parse_known_args()
    every = folders()
    if a.skill and a.skill not in every:
        ap.error(f"unknown skill; choose from {', '.join(every)}")
    if a.action == "check":
        bad = check()
        print("\n".join(bad) or "Every gap is described, and every page is current")
        return int(bool(bad))
    if a.action == "build":
        for name, folder in every.items():
            if os.path.exists(os.path.join(folder, "gaps.json")):
                with open(os.path.join(folder, "GAPS.md"), "w", encoding="utf-8") as fh:
                    fh.write(page(name, load(folder)))
                if steps_of(folder):
                    with open(os.path.join(folder, "test_kit", "README.md"), "w", encoding="utf-8") as fh:
                        fh.write(kit_page(name, folder, load(folder)))
        return 0
    if a.action == "list":
        for name, folder in every.items():
            if a.skill in (None, name):
                for g in load(folder)["gaps"]:
                    if not g.get("closed"):
                        print(f"{name}  {g['id']}  {g['state']:<14}  {g['topic']}")
        return 0
    if not a.skill:
        ap.error("name the skill")
    folder = every[a.skill]
    if a.action == "kit":
        return subprocess.call([sys.executable, os.path.join(folder, "test_kit", "kit.py"), *([a.gap] if a.gap else []), *more])
    data = load(folder)
    gap = next((g for g in data["gaps"] if g["id"] == a.gap), None)
    if not gap or gap.get("closed"):
        ap.error("no open gap with that ID")
    if not a.by or not a.evidence:
        ap.error("closing needs --by with a person's name and --evidence with a file")
    if re.search(r"(?i)\b(ai|bot|agent|automation|claude|gpt|copilot|gemini)\b", a.by):
        print("Only a person closes a gap. Give that person's name.", file=sys.stderr)
        return 1
    if not os.path.isfile(a.evidence):
        ap.error("the evidence file does not exist")
    if gap["kit"] and a.evidence.endswith(".json"):
        with open(a.evidence, encoding="utf-8") as fh:
            result = next((s for s in json.load(fh).get("steps", []) if s["step"] == gap["kit"]), None)
        if not result or result["result"] != "pass":
            print(f"The evidence does not show a passed {gap['kit']} step.", file=sys.stderr)
            return 1
    gap["closed"] = {"by": a.by, "on": dt.date.today().isoformat(), "evidence": os.path.basename(a.evidence), "note": a.note}
    with open(os.path.join(folder, "gaps.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    with open(os.path.join(folder, "GAPS.md"), "w", encoding="utf-8") as fh:
        fh.write(page(a.skill, data))
    print(f"{a.gap} is closed. Run build_interdependencies.py, and send the change in its own pull request.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
