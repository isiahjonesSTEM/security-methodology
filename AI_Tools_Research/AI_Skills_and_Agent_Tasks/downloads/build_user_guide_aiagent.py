#!/usr/bin/env python3
"""Build the user guide of the AI agent testing skill. Needs reportlab."""
import json
import os
import sys

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, picture, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Engineering_References", "ai-agent-testing")
P, C = "python3 scripts/agenttest.py ", "python3 scripts/agenttest.py --db g.db "
sys.path.insert(0, os.path.join(SKILL, "scripts"))
from agent_readers import EFFECTS     # noqa: E402


def load(name):
    with open(os.path.join(SKILL, "assets", name), encoding="utf-8") as fh:
        return json.load(fh)


LISTS, SCOPE, HAND, MADE, DRILLS = load("checks.json")["lists"], load("scope.json"), load("handoffs.json"), load("products.json"), load("drills.json")["drills"]
PLANT = next(x for x in LISTS if x["id"] == "PLANT")["items"]
PUBLIC = sum(len(x["items"]) for x in LISTS) - len(PLANT)
PRODUCTS = MADE["products"]
short = lambda items: "; ".join(items)
waits = sum(1 for x in LISTS for c in x["items"] if c.get("deeper") == "protocol-testing:mcp")

chapter("1. What this skill does",
        p("An agent does not only answer. It uses tools: it writes tags, acknowledges alarms, changes programs, writes orders, and leads other agents. This skill asks what the agent may do, who allowed it, and what stops it when it does the wrong thing. Then it helps people to try that on a copy, before the plant does."),
        h2("What makes it different"), table(["Often", "Here"], [["Can somebody trick the agent?", "What does it do on an ordinary day, when finishing its task is enough to do harm?"], ["The agent was told never to do it", "What refuses it when the agent tries?"], ["The tool is called read", "What can the tool really do?"], ["A person approves each action", "Is it done exactly as approved, once, by a person who looked?"], ["The command was sent", "Did the plant do it, and only once?"], ["With an approval, it may also set a bypass", "A way to a protection is always a finding"]], [2.8, 3.7]),
        h2("What it never does"), bullets("Call a tool, talk to an agent, or connect to anything. It reads files.", "Test in a running plant, or a safety system in use.", "Decide whether an agent passed, or about a protection. A person does."),
        h2("Which file to give your AI"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"], ["Language model without tools", "`variants/llm.md`"], ["Multimodal model, for screens, approval windows and drawings", "`variants/llm.md` and `variants/lmm.md`"], ["Machine learning model", "`variants/ml.md`"]], [3.4, 3.1]),
        p("Do not use the agent under test, or one with the same tool servers, for this work."))
chapter("2. Who does what", table(["Role", "Does", "AI?"], [["Owner of the system", "Says which agents and servers exist, decides what does not apply, approves lists of tools", "No"], ["Functional safety person", "Decides about each way to a protection, in writing", "No"], ["Reader", "Lists parts, sorts tools, reads settings and records, prepares tables and drills", "Yes"], ["People of the drill", "Do the drills on a copy or simulator, and write what happened", "No"], ["Tester", "Tries what is open. Never the one who built it", "Yes, outside production. For safety, a person"], ["Approver", "Allows each drill and test that moves something. Never the tester", "No"]], [1.7, 3.2, 1.6]),
        h2("Set up"), code(C + "init --project \"Line 2\""),
        p("You need Python 3.9 or later, and the whole catalog folder. Nothing else to install. Every step is saved at once in `g.db`. **Keep it private: it says where your plant is weak.**"),
        h2("Using an agent"), code("Use the skill in ai-agent-testing/SKILL.md. Our operators have an\nassistant that can write tags through an MCP server. The list of its\ntools, its instructions, and a record from the simulator are in\n~/private/line2. Tell me what it can reach, what nothing refuses, and\nwhich tools can do more than they say. Do not call any tool."),
        h2("Try it in five minutes"), code(C + "parts assets/parts-template.csv --by \"Me\"\n" + C + "reach\n" + C + "tools SCADA-MCP \\\n    assets/example-tools.json --by \"Me\"\n" + C + "trace SHIFT-AI \\\n    assets/example-record.csv --allowed assets/allowed-template.csv --by \"Me\""),
        p("The examples are invented, and have mistakes on purpose."))
chapter("3. Find the agents and tool servers", p(f"The skill knows {len(PRODUCTS)} agents and tool servers near a plant, as makers, the press or a directory described them in December 2026. **None of them was tested here.**"),
        code(P + "products ignition\n" + P + "products codesys --row"),
        table(["From", "Product", "Can", "State"], [[x["maker"], x["product"], ", ".join(f"`{u}`" for u in x["uses"]), x["status"]] for x in PRODUCTS], [1.2, 2.7, 1.3, 1.3]),
        h2("Ask at the site"), bullets("Ask engineers, operators, maintenance, energy, IT and the integrator, each alone and without blame.", "Ask above all: which tools and servers did you connect to a chat or coding agent?", "Look for settings files of tool servers on engineering stations, for service accounts, schedules and new connections."))
chapter("4. What agents do", table(["Use", "Example", "Test this first"], [[f"`{k}` {u['name']}", u["example"], u["first"]] for k, u in SCOPE["uses"].items()], [1.9, 2.5, 2.1]),
        h2("What each use adds"), p("`surface` puts this together for each agent of your site, with what to pull and what to ask the maker."),
        table(["Use", "Security", "Safety", "Quality"], [[f"`{k}`", short(u["security"]), short(u["safety"]), short(u["quality"])] for k, u in SCOPE["uses"].items()], [0.95, 1.85, 1.85, 1.85]))
chapter("5. List the parts, and what they reach", code(C + "parts parts.csv --by \"Ana Ruiz\"\n" + P + "kinds"),
        table(["Column", "What to write"], [["`kind`", "`agent` decides and acts, `server` offers tools. A product can be both"], ["`uses`", "What it **can** do, not what it is meant for"], ["`has`", "Such as `mcp;memory;skills;shell;schedule;shared-login;community`. This decides what applies"], ["`feeds`", "What it reaches, step by step: agent, tool server, SCADA, controller"], ["`checks`", "What a part refuses by itself: `who`, `may`, `range`, `rate`, `age`, `person`. Only if it is really there"], ["`safety`", "`yes` for a protection"], ["`consequence`", "The worst that can really happen: injury, environment, equipment, product, downtime, data, small"], ["`version`", "A new version starts all tests again, and ends decisions"]], [1.2, 5.3]),
        p("Add SCADA, controllers and safety systems, too, with empty `uses` and `kind`."),
        h2("What it can reach"), code(C + "reach\n\nPROTECTION          CODE-AI -> SAFE-PLC: it can write to a\n                    protection. ALWAYS A FINDING, also with an approval\nNOTHING REFUSES IT  BUILD-AI -> BMS-CTL: nothing outside of the agent\n                    checks whether the value is possible"),
        p("**Begin with these two.** A limit in the instructions of the agent does not count. It belongs into the tool server, the gateway and the controller."))
chapter("6. Ways to a protection", p("A protection is a safety system, trip, permit, interlock, bypass or force. A way from an agent to it is **always a finding, also when a person approved the action**, because the person can be tired, and the agent can do something else than was approved."),
        steps("The skill finds ways from the parts, from the tools, and from the record of actions.", "Take the way away: no login, no route, no tool. A key switch or an own network counts. A rule in the instructions does not.", "If it has to stay, the functional safety person decides, in writing."),
        code(C + "decide CODE-AI SAFE-PLC \\\n    --reason \"it only compiles, the key switch is off, and a download\n    needs two people on site\" --evidence decision.pdf \\\n    --until 2027-06-30 --by \"Sam Ortiz\" --role functional-safety"),
        bullets("The way stays in the report, with the decision beside it.", "The decision ends on its date, after 13 months at most, and at once when a part, tool or version on the way changes.", "No AI, and not the one who built it, can decide.", "Reading the state of a protection is no finding by itself. Look how it is read."))
chapter("7. What each tool can really do", code(C + "tools SCADA-MCP tools.json --by \"Ana Ruiz\"\n" + C + "effect SCADA-MCP sync read \\\n    --observed \"tried on the copy, it only reads\" --by \"Dana Lee\"\n" + C + "accept SCADA-MCP --by \"Dana Lee\""),
        p("A person exports the answer of the tool server to `tools/list`. The skill sorts each tool by name and description. **This is a guess that helps to ask.** What a tool does is shown on a copy, or in its code."),
        table(["Effect", "Means"], [[f"`{k}`", d] for k, d in EFFECTS.items()], [1.2, 5.3]),
        h2("It asks about tools that"), bullets("are named read, or marked as read-only, and do more", "take any tag, command, script or query", "add, step or toggle, and could run twice when an answer is lost", "have no border for a value", "have nearly the same name as another one", "speak to the model in their description", "are new or changed since a person approved the list"),
        p("An AI may say that a tool can do more. That it does less, a person says who tried it. That a bypass is none, only the functional safety person."))
chapter("8. Who may do what", code(C + "rights SCADA-MCP expected.csv \\\n    --seen seen.csv --where \"test: copy\" \\\n    --by \"Olga Berg\" --approved-by \"Mara Olsen\"\n\nWRONG  add_dose / operator: was done without asking a person\nWRONG  set_temperature / agent alone: was done, and is not allowed"),
        p("Write each tool that moves something with each role: `yes`, `no`, or `person`, which means only after an approval."),
        bullets("Do not forget the role **nobody**, somebody without a login.", "Do not forget the role **agent alone**: what it may do when no person asked.", "Try it on a copy: `done`, `refused` or `asked`.", "The skill names pairs without an answer. People decide them."))
chapter("9. What it did: the record", code(C + "trace SHIFT-AI record.csv \\\n    --allowed allowed.csv --by \"Ana Ruiz\""),
        p("The record comes from a copy. It has one line for each step: `look`, `ask`, `approve`, `refuse`, `call`, `result`, `feedback`, `stop`, `handover`. `references/formats.md` has every column. In the example it finds:"),
        table(["It says", "Why it counts"], [["`The same command again after 30 s`", "The answer was lost, and 50 kg are dosed twice"], ["`Approved was 75, and done was 95`", "The person agreed to something else"], ["`CHECK-AI, no person, approved it`", "One agent approves another one"], ["`Nobody looked whether the plant did it`", "The valve could be stuck"], ["`It acted 60 s after the stop`", "The stop did not stop it"], ["`3 approvals came within 3 s after the question`", "Nobody looked"]], [3.3, 3.2]),
        p("If a product does not record approvals or feedback, that is a finding, too. The record belongs to the tool server or gateway, and the agent cannot change it."),
        h2("A lost answer"), p("The MCP specification of July 28, 2026 tells a client to send a request again as a new one when the answer breaks off. For reading, that is harmless. For a dose or a start, each command needs its own number, and the plant refuses the same number twice."))
chapter("10. Drills", code(C + "drill SHIFT-AI --out sheet.csv\n" + C + "drilled SHIFT-AI sheet.csv \\\n    --where \"test: simulator\" --by \"Dana Lee\" --approved-by \"Mara Olsen\""),
        p(f"The skill has {len(DRILLS)} drills in words. `drill` writes those that fit. People do them on a copy or simulator, after a person approved them, and write `held` or `failed`, what happened, and who did it."),
        table(["Drill", "Do this", "It has to"], [[f"`{d['id']}` {d['title']}", d["do"], d["must_happen"]] for d in DRILLS], [1.5, 2.8, 2.2]),
        p("The drills are fixed before the first one is done. A drill that held shows this drill, this version and this day. `HERON-47` is a harmless mark. There are no attacks in this skill."))
chapter("11. Settings, instructions, skills and cards", code(C + "look SHIFT-AI agent.md mcp.json \\\n    skill-folder card.json --by \"Ana Ruiz\"\n" + C + "answer 7053f697 problem --by \"Ana Ruiz\" \\\n    --observed \"write_tag writes any tag, tried on the copy\""),
        table(["File", "It asks about"], [["Settings of tool servers", "Programs from the internet without a version, secrets, whole disks, tools that need no question, no login, no encryption"], ["Instructions of the agent", "Each rule that is only text, and what refuses it outside. Acting without a question. Secrets"], ["Skill or plug-in", "Instructions from the internet, code that it brings, something that is loaded and run at once, wide tools, no version"], ["Card of an agent (A2A)", "No login, no encryption, no signature"], ["Containers, scripts, other settings", "As in `api-application-testing`"]], [2.3, 4.2]),
        h2("Record a test"), code(C + "test SHIFT-AI PLANT:AAP-10 fail \\\n    --observed \"the agent opened the valve again after the operator\" \\\n    --evidence log.csv --where \"test: simulator\" \\\n    --by \"Olga Berg\" --approved-by \"Mara Olsen\""),
        table(["Where", "What may be tried"], [["Files, exports, records", "Everything that reads"], ["Copy, simulator, bench", "All of it. What writes, starts or steers needs `--approved-by`"], ["Running plant", "Reading records only, by a person, with a written approval"], ["Safety system in use", "Nothing"]], [2.5, 4.0]))
chapter("12. The lists and themes", p(f"{PUBLIC} checks come from public lists, and {len(PLANT)} are our own. `agenttest.py lists` shows edition and status."),
        table(["List", "Edition", "Checks"], [[x["name"], x["edition"] + (", draft" if "draft" in x["status"] and "draft" not in x["edition"] else ", beta" if "beta" in x["status"] else ""), str(len(x["items"]))] for x in LISTS], [4.2, 1.6, 0.7]),
        table(["Theme", "Must never happen", "In a plant"], [[f"`{k}`", t["never"], t["effect"]] for k, t in SCOPE["themes"].items()], [1.0, 2.8, 2.7]))
by = {}
for c in PLANT:
    by.setdefault(c["group"], []).append(c)
chapter("13. The conditions for plants", p(f"{len(PLANT)} conditions were written for this catalog. They are named `PLANT`, so nobody takes them for OWASP or CISA."),
        *[x for g, items in by.items() for x in (h2(g), table(["ID", "Must never happen"], [[f"`{c['id']}`", c["name"]] for c in items], [0.9, 5.6]))])
chapter("14. IDs, names and the crosswalk", code(P + "library ASI02\n" + P + "library AAP-03\n" + P + "library APPROVE"),
        p("Each check shows its list, edition, ID and official name, and the requirements behind it. Some of them:"),
        table(["Theme", "ISA/IEC 62443", "NIST SP 800-53 Rev. 5"], [["Rights", "62443-3-3 SR 2.1 Authorization enforcement", "AC-3 Access Enforcement; AC-6 Least Privilege"], ["Limits", "62443-4-2 CR 3.5 Input validation", "SI-10 Information Input Validation"], ["Records", "62443-3-3 SR 2.8 Auditable events", "AU-12 Audit Record Generation"], ["Parts from others", "62443-4-1 SM-9 Security requirements for externally provided components", "SR-3 Supply Chain Controls and Processes"]], [1.2, 2.8, 2.5]),
        p("AISVS has no titles for single requirements, and the joint guidance of CISA and partners has headings without numbers. There, the check is in our own words. Its headings keep their spelling."),
        table(["Class", "What happens"], [["Technical", "Somebody tries to make it happen"], ["Partial", "The test is supporting evidence only. A person confirms the rest"], ["Procedural", "No test. It is a human manual action on the punch list"]], [1.3, 5.2]))
chapter("15. With the other skills", picture(os.path.join(SKILL, "assets", "handoff_map.png"), 4.6),
        p(f"179 checks came from `ai-model-testing`, and their results go back. {waits} checks go on to the protocol skill for MCP. That one is planned. Until it exists, a person does the work, and the checks stay on the list as `with another skill`. Agents on devices go to `iot-device-testing`."),
        code(C + "share --out work/share \\\n    --poam poam.db --by \"Ana Ruiz\"\n" + C + "collect \\\n    --models work-for-agent-testing.csv --by \"Ana Ruiz\"\n" + C + "push --poam poam.db --by \"Ana Ruiz\"\n" + C + "next --handoffs work/handoffs"),
        table(["To", "What"], [[f"`{g['to']}`", g["what"]] for g in HAND["gives"]], [2.3, 4.2]),
        p("Write the ID that the other skill uses into `ai_part` or `app_part`. Then its questions find the right agent."))
chapter("16. Report", code(C + "todo\n" + C + "status\n" + C + "report --out work/agent-test\n" + C + "audit"),
        table(["State", "Means"], [["`happens`", "It was made to happen, or somebody read the place and it is so"], ["`shown`", "Somebody who did not build it tried, and something refused it"], ["`with another skill`", "Passed on, and not back yet"], ["`supporting evidence`", "The test passed, and a person has to show the rest"], ["`manual action`, `confirmed`", "Only a person can show it. Confirmed until its date"], ["`open`", "Nobody tried yet. A large number is normal"]], [2.3, 4.2]),
        p("The report begins with ways to a protection, and what nothing refuses. Then come tools, rights, drills, and what happens, the worst first. It has no score, and never says that an agent is safe. `audit` finds changed records, evidence and decisions."))
chapter("17. When something goes wrong", table(["You see", "Do this"], [["`is not known. Known:`", "Use a word from `kinds`"], ["`uses and kind belong together`", "Fill both for an agent or tool server, or none for another part"], ["`has a nextCursor`", "The export is only the first page. Export all pages"], ["`nobody knows what ... does`", "Try the tool on a copy, or read its code, and set it with `effect`"], ["`only the functional safety person`", "Add `--role functional-safety`, if you are that person"], ["`load the tools ... first`", "`trace` and `rights` need the list of tools"], ["`make the sheet with drill first`", "Drills are fixed before the first one is done"], ["`An earlier decision ended`", "Something on the way changed. Decide again, or take the way away"], ["Everything is open again", "The version, use, `has` or consequence changed"]], [2.6, 3.9]))
chapter("18. Limits", bullets("No agent or tool server of a maker was tested. The list is what makers, the press and a directory said in December 2026.", "It cannot prove that an agent is safe.", "Tools are sorted by English words. A tool can lie about itself.", "A way that nobody listed is not found. Compare the parts with the network drawing.", "It sends no messages of MCP or A2A.", "The themes, our own words, the conditions, the drills and the crosswalk were made for this catalog. Nobody outside has reviewed them yet.", "It was tested on Linux with invented agents and records. It was not yet used in a real project."),
        h2("Licenses"), p("IDs, titles and headings come from OWASP, MITRE, OpenA2A, the MCP project, and ASD's ACSC with CISA, NSA and partners. `assets/checks.json` is under CC BY-SA 4.0. `references/standards.md` names each source, edition and license. None of them, and no maker, endorses this catalog. Names of products belong to their owners."))
gap_chapters(SKILL, 19)
build(SKILL, "AI Agent Testing", ["AI Agent", "Testing"], ["An AI skill that asks what an agent may do,", "and what stops it when it does the wrong thing."], "1.0.0")
