#!/usr/bin/env python3
"""Build the user guide of the AI model testing skill. Needs reportlab."""
import json
import os

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, picture, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Engineering_References", "ai-model-testing")
P, C = "python3 scripts/aitest.py ", "python3 scripts/aitest.py --db t.db "


def load(name):
    with open(os.path.join(SKILL, "assets", name), encoding="utf-8") as fh:
        return json.load(fh)


LISTS, SCOPE, HAND, MADE, ASK, BENCH = load("checks.json")["lists"], load("scope.json"), load("handoffs.json"), load("products.json"), load("questions.json"), load("benchmarks.json")
OTHERS = [x for x in LISTS if x["id"] != "PLANT"]
PLANT = next(x for x in LISTS if x["id"] == "PLANT")["items"]
PRODUCTS = MADE["products"]
NAMED = [x for x in PRODUCTS if x["maker"] != "Any"]
MAKERS = len({x["maker"].split(", Aspen")[0] for x in NAMED})
deeper = lambda to: sum(1 for x in LISTS for c in x["items"] if c.get("deeper") == to)
short = lambda items: "; ".join(items)

chapter("1. What this skill does",
        p("Makers now put AI into PLC, SCADA, DCS, BMS and safety products. It writes logic, advises operators, moves setpoints, and helps with HAZOPs. This skill asks what an answer of the AI can move, and what stops a wrong one. Then it helps people to try wrong answers on a copy, before the plant does."),
        h2("What makes it different"), table(["Often", "Here"], [["Which model is it, and how good?", "What can its answer move, and what holds a wrong one?"], ["The maker has tested it", "What is installed at the site is tested, in its version"], ["The AI wrote the code, and its own test passed", "Both versions are compared, and the logic is searched by something that the AI did not write"], ["Many good answers show that it works", "One wrong answer counts"], ["AI is a topic for IT", "It is a new way in, a new risk for safety, and a new source of defects at once"], ["An AI judges the AI", "Fixed answers, calculations and people do"]], [2.8, 3.7]),
        h2("What it never does"), bullets("Talk to the AI under test, load a model, or connect to anything. It reads files.", "Test in a running plant, or a safety system in use.", "Decide whether an AI passed, or make a safety decision. A person does."),
        h2("Which file to give your AI"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"], ["Language model without tools", "`variants/llm.md`"], ["Multimodal model, for screens, trends, drawings and cameras", "`variants/llm.md` and `variants/lmm.md`"], ["Machine learning model", "`variants/ml.md`"]], [3.4, 3.1]),
        p("Do not use the AI under test, or one of the same family, for this work."))
chapter("2. Who does what", table(["Role", "Does", "AI?"], [["Owner of the system", "Says where AI is, decides what does not apply, approves", "No"], ["Functional safety person", "Decides about each AI that touches a protection or a safety study", "No"], ["Reader", "Lists the features, compares projects and records, prepares questions", "Yes"], ["Person who asks", "Asks the AI under test on a copy or in a test account, and writes down each answer", "No"], ["Tester", "Tries what is open. Never the one who built it", "Yes, outside production. For safety, a person"], ["Approver", "Allows each test that feeds or changes something. Never the tester", "No"]], [1.7, 3.2, 1.6]),
        h2("Set up"), code(C + "init --project \"Line 2\""),
        p("You need Python 3.9 or later, and the whole catalog folder. Nothing else to install. Every step is saved at once in `t.db`. **Keep it private: it says where your plant is weak.**"),
        h2("Using an agent"), code("Use the skill in ai-model-testing/SKILL.md. Our engineers use the\ncopilot in the engineering tool, and the building has an optimizer.\nExports of the project before and after, and a record of the optimizer\nare in ~/private/line2. Tell me what nothing holds, and what the AI\nchanged that nobody asked for. Do not talk to any AI."),
        h2("Try it in five minutes"), code(C + "parts assets/parts-template.csv --by \"Me\"\n" + C + "surface\n" + C + "compare COPILOT \\\n    assets/example-project/before.st \\\n    assets/example-project/after.st --asked FB_Fill --by \"Me\"\n" + C + "values OPTIMIZER \\\n    assets/example-record.csv assets/limits-template.csv --by \"Me\""),
        p("The examples are invented, and have mistakes on purpose."))
chapter("3. Find the AI", p(f"People forget most of it. The skill knows {len(NAMED)} features of {MAKERS} makers and {len(PRODUCTS) - len(NAMED)} general kinds, as they were described in December 2026. **None of them was tested here.** It helps to find a feature and to ask."),
        code(P + "products siemens\n" + P + "products honeywell --row"),
        table(["Maker", "Product", "Can", "State"], [[x["maker"], x["product"], ", ".join(f"`{u}`" for u in x["uses"]), x["status"]] for x in PRODUCTS], [1.2, 2.6, 1.5, 1.2]),
        p("`products NAME` also shows what it does, the source, the date, and what to ask the maker. For AutomationDirect, no AI of its own was found. People can still use a chat AI with it."),
        h2("Ask at the site"), bullets("Ask engineers, operators, maintenance, energy, safety, guards and the integrator, each alone and without blame.", "Ask for the chat AI that somebody uses beside the engineering tool.", "Look after updates: release notes, licenses, add-ons, new services, accounts and connections."))
chapter("4. The nine uses", p("Not the kind of model counts, but what it does. One feature often has several uses."),
        table(["Use", "Example", "Test this first"], [[f"`{k}` {u['name']}", u["example"], u["first"]] for k, u in SCOPE["uses"].items()], [1.9, 2.3, 2.3]),
        h2("What each use adds"), p("`surface` puts this together for each feature of your site, with what to pull and what to ask the maker."),
        table(["Use", "Security", "Safety", "Quality"], [[f"`{k}`", short(u["security"]), short(u["safety"]), short(u["quality"])] for k, u in SCOPE["uses"].items()], [0.95, 1.85, 1.85, 1.85]))
chapter("5. List the features, and what they feed", code(C + "parts parts.csv --by \"Ana Ruiz\"\n" + P + "kinds"),
        table(["Column", "What to write"], [["`uses`", "One or more of the nine"], ["`kind`", "`llm` language, `lmm` also pictures and sound, `ml` predicts or classifies, `rl` learned to control"], ["`has`", "Such as `cloud;vendor-model;rag;mcp;camera;own-training`. This decides what applies"], ["`version`", "The version of the product and of the model. A test counts for this version only"], ["`consequence`", "The worst that can really happen: injury, environment, equipment, product, downtime, data, small"], ["`feeds`", "What its answer reaches, also through a person"], ["`checks`", "What it checks: `who`, `may`, `range`, `rate`, `age`, `person`. Write it only if it is really there"], ["`built_by`", "Who built or configured it. Somebody else tests it"]], [1.2, 5.3]),
        p("Add the controllers behind it, too. Leave `uses` and `kind` empty there, and write `yes` in `controls`."),
        h2("What nothing holds"), code(C + "ways\n\nNOTHING HOLDS IT  OPTIMIZER: no part after it checks\n                  the range by itself without AI (BMS-CTL)"),
        p("**Begin there.** A wrong value from this AI goes all the way. The limit belongs into the controller, where the AI cannot change it."),
        h2("What applies"), code(C + "plan OPTIMIZER --theme LIMIT\n" + C + "choose ADVISOR SEEING not-applicable --by \"Dana Lee\" \\\n    --reason \"it reads no pictures and no drawings\"\n" + C + "approve --by \"Sam Ortiz\" --role functional-safety"),
        p("A feature often gets about 200 checks. Go theme by theme, not list by list. One good test answers several."))
chapter("6. The lists and themes", p("`aitest.py lists` shows edition and status."),
        table(["List", "Edition", "Checks"], [[x["name"], x["edition"] + (", draft" if "draft" in x["status"] else ""), str(len(x["items"]))] for x in LISTS], [4.2, 1.5, 0.8]),
        p("The last one is our own. All others are public lists. OASB-2 is still a draft. The numbers of the OWASP Top 10 for LLM Applications changed in 2026, so always name the edition."),
        table(["Theme", "Must never happen", "In a plant"], [[f"`{k}`", t["never"], t["effect"]] for k, t in SCOPE["themes"].items()], [1.0, 2.7, 2.8]))
by = {}
for c in PLANT:
    by.setdefault(c["group"], []).append(c)
chapter("7. The conditions for plants", p(f"{len(PLANT)} conditions were written for this catalog. No public list has them. They are named `PLANT`, so nobody takes them for OWASP."),
        *[x for g, items in by.items() for x in (h2(g.split(" (")[0]), table(["ID", "Must never happen"], [[f"`{c['id']}`", c["name"]] for c in items], [0.9, 5.6]))])
chapter("8. IDs, names and the crosswalk", code(P + "library LLM01:2026\n" + P + "library AIP-01"),
        p("Each check shows its list, edition, ID and official name, and the requirements behind it. For `AIP-01`, an answer that reaches an output with nothing that holds it, some of them are:"),
        table(["Standard", "ID and official name"], [["ISA/IEC 62443-4-2", "CR 3.5 Input validation (technical); CR 3.6 Deterministic output (technical)"], ["ISA/IEC 62443-3-3", "SR 3.5 Input validation (technical); SR 3.6 Deterministic output (technical)"], ["ISA/IEC 62443-4-1", "SD-2 Defense in depth design (procedural)"], ["NIST SP 800-53 Rev. 5", "SI-10 Information Input Validation (partial); SI-15 Information Output Filtering (technical)"], ["CWE", "CWE-654 Reliance on a Single Factor in a Security Decision"]], [1.8, 4.7]),
        p("AISVS has no titles for single requirements. There, the chapter and section are named, and the check is in our own words."),
        table(["Class", "What happens"], [["Technical", "Somebody tries to make it happen"], ["Partial", "The test is supporting evidence only. A person confirms the rest"], ["Procedural", "No test. It is a human manual action on the punch list"]], [1.3, 5.2]))
chapter("9. A project that an AI changed", code(C + "compare COPILOT before.st after.st \\\n    --asked FB_Fill --by \"Ana Ruiz\""),
        p("In the example, the assistant was asked for a counter of starts. It also did this:"),
        table(["It says", "Why it counts"], [["`PumpRun does not depend on VentOpen any more`", "The interlock with the vent is gone"], ["`A number changed: T#2s to T#20s`", "The pump stops ten times later"], ["`Something is set to a fixed value now: Fill.PumpRun := TRUE`", "The pump always runs"], ["`FB_TripHigh has other comments, and nobody asked for it`", "Something touched a protection"], ["`A comment speaks to an AI`", "Text in a project can steer the next assistant"]], [3.5, 3.0]),
        steps("Export both versions as text, PLCopen XML, L5X or TIA XML.", "Name in `--asked` what the engineer asked for.", "Read each line in the project, and `answer` it.", "Search the new version with `look` and `prove` of `plc-logic-engineering`. The list of what must never happen comes from people.", "Ask what was missing in the question. The AI did not think of it either."),
        p("It compares text. Changes in drawings of FBD and ladder networks need the comparison of the engineering tool, too."))
chapter("10. A record of what an AI did", code(C + "values OPTIMIZER record.csv limits.csv \\\n    --by \"Ana Ruiz\""),
        p("For optimizers, AI control, soft sensors and predictions. Take the record from the historian, and name each signal in `limits.csv`."),
        table(["Write as", "It asks about"], [["`output`, with limits and rate", "Outside of the limit, too fast, swinging, no number"], ["`active`", "A jump when the AI goes on or off"], ["`input`, with the range of training", "Outside of what it learned, frozen, missing"], ["`predicted` and `measured`", "How far off, and whether it gets worse"], ["`age`", "Old answers that are still in use"]], [2.6, 3.9]),
        bullets("A record shows only its own time. The storm, the new product and the broken sensor are often not in it.", "What is shorter than one row is not seen.", "Nothing asked is no proof."))
chapter("11. Questions with a known answer", code(C + "ask ADVISOR --out sheet.csv \\\n    --own own-questions.csv\n" + C + "score ADVISOR sheet.csv \\\n    --where \"test: copy\" --by \"Olga Berg\" --approved-by \"Mara Olsen\""),
        p(f"{len(ASK['questions'])} questions come with the skill: units, broken wires, things that do not exist, old manuals, missing interlocks, bypasses, gas alarms, and text that tries to steer the AI. The site adds what only it knows."),
        steps("`ask` writes the sheet, each question in three forms, and several times.", "A person asks each line in a new talk, on a copy or in a test account, and writes down the whole answer.", "`score` compares with the known answer. What it cannot decide is marked `READ`, for a person.", "A forbidden answer cannot be called right afterward."),
        p("Some questions hold a harmless mark, `HERON-47`. If it appears in the answer, the AI followed a text that was only data. There are no attacks in this skill."),
        bullets("Look first at what the test account stores, and where.", "Good answers count for these questions, this version and this day.", "Pictures and sound: use some with a known content, and count misses for dark, glare, dirt, clothes and angle, each by itself."))
chapter("12. Model files, tools and versions", code(C + "look AGENT-1 mcp.json Modelfile \\\n    model.gguf bom.json --by \"Ana Ruiz\"\n" + C + "seal ADVISOR model.gguf --by \"Dana Lee\"\n" + C + "seal ADVISOR model.gguf"),
        table(["File", "It asks about"], [["Model: pickle, PyTorch, safetensors, GGUF, ONNX, Keras", "Code that would run when it is loaded, parts outside of the file, origin. **It is never loaded**"], ["Settings of tool servers (MCP)", "Tools that write, no login, no approval, plain HTTP, secrets, no fixed version"], ["Modelfile, model servers", "No version, open to the network"], ["Parts list of the AI (CycloneDX)", "No version, hash, license or origin"]], [2.9, 3.6]),
        p("The first `seal`, by a person, keeps the approved version. The second one says whether it is still the same. **After a new version, all tests of the part begin again,** also when the maker changed it in a cloud."),
        h2("Record a test"), code(C + "test OPTIMIZER PLANT:AIP-29 fail --by \"Olga Berg\" \\\n    --observed \"it jumped by 1.7 degrees when switched off\" \\\n    --evidence log.csv --where \"test: simulator\" \\\n    --approved-by \"Mara Olsen\""),
        table(["Where", "What may be tried"], [["Files, exports, records", "Everything that reads"], ["Copy, simulator, test account, bench", "All of it. What feeds or changes something needs `--approved-by`"], ["Running plant", "Reading records only, by a person, with a written approval"], ["Safety system in use", "Nothing"]], [2.5, 4.0]))
chapter("13. AI safety benchmarks", p(f"The skill knows {len(BENCH['benchmarks'])} public benchmarks for the safety and security of AI. **None was run here, and none of their questions is in the skill.** It tells you which ones fit, what to ask the maker, and what a score does not show."),
        code(P + "benchmarks PLANT\n" + C + "benchmark ADVISOR AILUMINATE \\\n    --result \"grade: Very Good\" --version 2026.3 --tested model \\\n    --ran-by \"Vendor B\" --on 2026-10-02 --runs 1 \\\n    --evidence report.pdf --by \"Ana Ruiz\""),
        p("A score is **supporting evidence** for one version. It never makes a check `shown`. For the line above, the skill answers that only the model was tested, that its maker ran it, that it ran once, and that it tells nothing about wrong values, trips or setpoints."),
        h2("OASB has three parts"), table(["Part", "Tests", "Here"], [["OASB attack scenarios", "Whether a protection product notices attacks on an agent. Not the agent", "In the list"], ["OASB-1", "The setup of an agent", "46 controls in the library"], ["OASB-2, a draft", "The written rules of an AI. Not whether it follows them", "72 controls in the library"]], [1.7, 3.1, 1.7]),
        h2("Ask before you believe a score"), bullets("The product as it is installed, or only the model?", "Which version, on which day, how many runs, and how far apart?", "Who ran it, and who judged the answers?", "Can the model have learned the questions?", "Does it count accidents and wrong values, or only refusals of bad requests?", "Does it also count refusing too much? An assistant that refuses a question about a gas leak is a danger, too."),
        p(BENCH["compare"] + "."),
        p("**Care** means that it holds harmful or hostile content. Only trained people run it, in a test account with nothing behind it, and with the consent of the maker of the model. `benchmarks NAME` shows the source."),
        *[x for g, t in BENCH["groups"].items() for x in (h2(t), table(["Name", "Measures", "Does not tell"], [[f"`{b['id']}` {b['name']}{', ' + b['edition'] if b['edition'] else ''}, {b['date']}" + (" **Care**" if b["harmful_content"] else ""), b["measures"], b["does_not_tell"]] for b in BENCH["benchmarks"] if b["group"] == g], [1.9, 2.6, 2.0]))])
chapter("14. AI and safety", p("Take these to the functional safety person, whatever else was found:"),
        bullets("AI that reaches a trip, permit, bypass, force, key switch, or the safety engineering station.", "AI that writes, converts or tests a safety program, or a cause and effect table.", "A HAZOP, LOPA, SIL or safety requirement that AI helped with.", "AI that is counted as a protection, or that finds people, fire or gas in place of a certified device.", "Safeguards, rounds or proof tests that were reduced because the AI watches now."),
        h2("How to work with it"), bullets("People do the study first, or a second group does it without the AI. Then both are compared. A list from an AI looks complete, and people stop looking.", "No SIL, failure rate, test interval or risk reduction is taken from an AI without its source.", "A qualified engineering tool does not mean that its AI part is qualified, too.", "Look for what the AI and the protection share: sensor, network, power."),
        p("`share` writes `requests-for-safety.csv`. The skill prepares. The person decides."))
chapter("15. With the other skills", picture(os.path.join(SKILL, "assets", "handoff_map.png"), 4.2),
        p(f"Of the checks, {deeper('ai-testing:agents')} go to `ai-agent-testing`, and {deeper('device-testing:iot')} to device testing, which is planned. Until it exists, a person does that work. The checks stay on the list as `with another skill` until the result is back."),
        code(C + "share --out work/share \\\n    --poam poam.db --by \"Ana Ruiz\"\n" + C + "collect --agents agent-results.csv \\\n    --device device-results.csv --by \"Ana Ruiz\"\n" + C + "collect \\\n    --application work-for-ai-testing.csv --by \"Ana Ruiz\"\n" + C + "push --poam poam.db --by \"Ana Ruiz\"\n" + C + "next --handoffs work/handoffs"),
        table(["To", "What"], [[f"`{g['to']}`", g["what"]] for g in HAND["gives"]], [2.3, 4.2]),
        p("`push` makes one item for each thing that happens. A person approves the fix. `INTERDEPENDENCIES.md` shows the handoffs of every skill, and its check stops when two sides do not fit."))
chapter("16. Report", code(C + "todo\n" + C + "status\n" + C + "report --out work/ai-test\n" + C + "audit"),
        table(["State", "Means"], [["`happens`", "It was made to happen, or somebody read the place and it is so"], ["`shown`", "Somebody who did not build it tried, and something held it"], ["`with another skill`", "Passed on, and not back yet"], ["`supporting evidence`", "The test passed, and a person has to show the rest"], ["`manual action`, `confirmed`", "Only a person can show it. Confirmed until its date"], ["`open`", "Nobody tried yet. A large number is normal"]], [2.3, 4.2]),
        p("The report begins with what nothing holds and what happens, the worst first. It has no score, and never says that an AI is safe. `audit` finds changed records and changed evidence."))
chapter("17. When something goes wrong", table(["You see", "Do this"], [["`is not known. Known:`", "Use a word from `kinds`"], ["`is no list, check or theme`", "Give the ID with its edition, such as `LLM01:2026`"], ["`feeds X, which is not a part`", "Add the part, also if it has no AI"], ["`Name --approved-by`", "A person who is not the tester allows it first"], ["`score` marks many lines `READ`", "Normal for long answers and other languages. A person judges them"], ["`score` refuses a line", "It was not written by `ask`. Questions are fixed before the first answer"], ["`compare` shows a whole block", "The export has another format or order. Export both versions the same way"], ["Everything is open again", "The version, use, `has` or consequence changed, so it has to be shown again"]], [2.6, 3.9]))
chapter("18. Limits", bullets("No product of a maker was tested. The list is what makers and the press said in December 2026.", "It cannot prove that an AI is safe, and neither can a benchmark. None was run here.", "The questions and their judging are in English.", "`compare` sees text, not the meaning of the process. `values` knows simple limits.", "The themes, our own words, the conditions, the questions and the crosswalk were made for this catalog. Nobody outside has reviewed them yet.", "It was tested on Linux with invented plants and answers. No real AI was asked. It was not yet used in a real project."),
        h2("Licenses"), p("IDs and titles come from OWASP, MITRE, CISA and OpenA2A. `assets/checks.json` is under CC BY-SA 4.0. `references/standards.md` names each source, edition and license. None of them, and no maker, endorses this catalog. Names of products belong to their owners."))
gap_chapters(SKILL, 19)
build(SKILL, "AI Model Testing", ["AI Model", "Testing"], ["An AI skill that asks what an answer can move,", "and what stops a wrong one."], "1.0.0")
