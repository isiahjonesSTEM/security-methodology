#!/usr/bin/env python3
"""Build the user guide of the IoT and embedded device testing skill. Needs reportlab."""
import json
import os

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, picture, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Engineering_References", "iot-device-testing")
P, C = "python3 scripts/devicetest.py ", "python3 scripts/devicetest.py --db d.db "


def load(name):
    with open(os.path.join(SKILL, "assets", name), encoding="utf-8") as fh:
        return json.load(fh)


LISTS, SCOPE, HAND, EMB = load("checks.json")["lists"], load("scope.json"), load("handoffs.json"), load("emb3d-properties.json")
PLANT = next(x for x in LISTS if x["id"] == "PLANT")["items"]
PUBLIC = sum(len(x["items"]) for x in LISTS) - len(PLANT)
C42 = [x for x in next(x for x in LISTS if x["id"] == "4-2")["items"] if x["id"].startswith("NDR")]
NAME = {x["id"]: x["name"] for x in EMB["properties"]}

chapter("1. What this skill does",
        p("It asks whether this is still the device that people tested, who can change it, what it can reach, and what its outputs do when something goes wrong. It is for PLC, RTU, protective relays, meters, drives, HMI, switches, converters, firewalls, sensors, safety devices, cameras and wireless."),
        p("**This version is a review.** It works with lists, exports and answers of people. It does not analyze firmware files, and it makes no bench tests. People do those, and the skill records what they saw."),
        h2("What makes it different"), table(["Often", "Here"], [["Does the device have a known weakness?", "Is it still the device that people tested?"], ["The small switch in the panel is no asset", "It counts by what it does, and what it can reach"], ["Nobody knows, so it is no finding", "It stays open, and counts as if the weakness were there"], ["The tool has an old list of threats", "The AI looks them up at MITRE, and names the release"], ["The relay can be set from the office, with a password", "Always a finding, until the protection engineer decides in writing"]], [2.8, 3.7]),
        h2("What it never does"), bullets("Connect to a device, scan, log in, load or restart anything. It reads tables.", "Describe how to attack or open a device.", "Say that a device passed, or that a mitigation is there. A person or a document does."),
        h2("Which file to give your AI"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"], ["Language model without tools", "`variants/llm.md`"], ["Multimodal model, for photos of panels, nameplates and drawings", "`variants/llm.md` and `variants/lmm.md`"], ["Machine learning model", "`variants/ml.md`"]], [3.4, 3.1]))
chapter("2. Who does what", table(["Role", "Does", "AI?"], [["Owner of the device", "Says which devices exist, approves tests on a spare device", "No"], ["Responsible person", "Decides about what is always a finding: protection engineer, functional safety, supply, zone", "No"], ["Reader", "Prepares lists and sheets, looks up threats at MITRE, compares settings", "Yes"], ["Tester", "Tries things on a spare device, in a stop or at the factory. Never the one who built it", "No"], ["Maker", "Answers questions in writing", "No"]], [1.6, 4.1, 0.8]),
        h2("Set up"), code(C + "init --project \"Line 2\""),
        p("You need Python 3.9 or later, and the whole catalog folder. Nothing else to install. Every step is saved at once in `d.db`. **Keep it private: it says where your plant is weak.**"),
        h2("Using an agent"), code("Use the skill in iot-device-testing/SKILL.md. In the panel of\nline 2 there are a PLC, a relay, a switch and a serial converter.\nThe list and two exports of the relay are in ~/private/line2.\nTell me what is always a finding, what nobody knows, and which\nthreats of MITRE EMB3D belong to the relay. Do not connect to\nanything."),
        h2("Try it in five minutes"), code(C + "parts assets/parts-template.csv --by \"Me\"\n" + C + "always\n" + C + "settings REL-3 \\\n    assets/settings-released-example.csv \\\n    assets/settings-actual-example.csv --by \"Me\"\n" + C + "network \\\n    assets/reach-template.csv --by \"Me\""),
        p("The examples are invented, and have mistakes on purpose."))
chapter("3. Devices, and where they are", table(["Word", "Device", "Evaluate as", "The worst"], [[f"`{k}`", d["name"], " + ".join(d["types"]), d["worst"]] for k, d in SCOPE["devices"].items()], [1.0, 2.5, 0.9, 2.1]),
        p("EDR is an embedded device, HDR a host device, NDR a network device, and SAR a software application, as in ISA/IEC 62443-4-2. **A device with several functions gets the sum.** A PLC with a web page and a built-in switch is EDR, SAR and NDR."),
        h2("Where it is mounted"), table(["Word", "Place", "Ask"], [[f"`{k}`", a, b] for k, (a, b) in SCOPE["mounted"].items()], [0.9, 2.4, 3.2]),
        p("Walk with the drawing through cabinets, racks, field panels and machines. Ask what is there and not on it."))
chapter("4. List the devices", code(C + "parts parts.csv --by \"Ana Ruiz\"\n" + P + "kinds"),
        table(["Column", "What to write"], [["`device`", "One or several words of chapter 4. Empty for another part that a device reaches"], ["`has`", "What it is made of or can do, such as `outputs;web;cellular;remote-disconnect;builtin-switch`"], ["`version`", "The version that runs. A new one starts all tests again, and ends decisions"], ["`consequence`", "The worst that can really happen: injury, environment, equipment, product, downtime, data, small"], ["`zones`", "All zones that a network device touches, **the most protected one first**"], ["`managed_from`", "The zones from which it can be managed"], ["`network_change`", "What can be changed over the network without a person at the device: `firmware;settings;outputs`, or `none`"], ["`second_release`, `never_cut_list`", "`yes` or `no`, for everything that can cut a supply"], ["`feeds`, `checks`", "What it reaches or gives values to, and what it refuses by itself"], ["`support_until`", "End of support, as a date"]], [1.9, 4.6]),
        p("If nobody knows, write `?`. Then it is shown as `NOT KNOWN`, and not as fine."))
chapter("5. What is always a finding", code(C + "always\n\nALWAYS A FINDING  MTR-7 CUTOFF: it can cut or return a supply\n   from far away, and no second person releases it\nALWAYS A FINDING  REL-3 PROTECT: settings or logic can be changed\n   over the network, without a person at the device\nALWAYS A FINDING  SW-2 BORDER: it joins CONTROL and CAMERAS, and\n   can be managed from CAMERAS"),
        table(["Rule", "Always a finding", "Who can decide otherwise"], [["`PROTECT`", "A protective relay or safety device can be changed over the network, without a person at the device", "Protection engineer for a relay. Functional safety person for a safety device"], ["`CUTOFF`", "A supply can be cut from far away without a second person, or without a list of supplies that must never be cut", "The person responsible for the supply"], ["`BORDER`", "A network device joins two zones, and can be managed from the less protected one", "The owner of the more protected zone"]], [0.9, 3.4, 2.2]),
        code(C + "decide REL-3 PROTECT \\\n    --reason \"the port is closed by a hardware switch, and the key\n    is in the control room\" --evidence decision.pdf \\\n    --until 2027-06-30 --by \"Sam Ortiz\" --role protection-engineer"),
        bullets("The finding stays in the report, with the decision beside it.", "The decision ends on its date, after 13 months at most, and at once when the version or something about it changes.", "No AI decides, and not the one who built or set up the device.", "While it is open, the checks that belong to it cannot pass."))
chapter("6. Components, with MITRE EMB3D", p("MITRE EMB3D describes a device by its properties, and links them to threats and mitigations. **The skill holds the 59 properties, under 13 components. Threats and mitigations are looked up at MITRE,** so that the current release counts."),
        steps("`properties REL-3 --out properties.csv` writes the questions. The important components for this kind of device stand on top.", "People answer `yes`, `no` or `unknown`, and say how they know: datasheet, maker, or seen at the device.", "`properties REL-3 --sheet properties.csv` loads it, and prints a link to the properties mapper of MITRE, with exactly these properties.", "The AI opens it, or a person does, and fills in `threats.csv`: each threat with its mitigations, ID and official name.", "For each mitigation, people write whether it is there, and who says so."),
        code(C + "threats REL-3 --out threats.csv\n" + C + "threats REL-3 --sheet threats.csv \\\n    --release \"2.1\" --by \"Ana Ruiz\""),
        h2("Without internet"), p("Download the data file from https://emb3d.mitre.org/subtabs/data.html on another computer. Then the skill fills in the sheet from it, and compares what somebody looked up."),
        code(C + "threats REL-3 \\\n    --stix emb3d-stix-2.1.json --out threats.csv"),
        bullets("What nobody knows counts as if it were there.", "`NO KNOWN MITIGATION` is a question for the maker, not a proof.", "An AI does not say that a mitigation is there.", "EMB3D has nothing about measured values, outputs, power, clock, protection settings and bills. The conditions of chapter 12 do."))
chapter("7. The components and their properties", *[x for c in EMB["components"] for x in (h2(f"{c['name']} ({c['id']})"), table(["Property", "Official name"], [[f"`{q}`", NAME[q]] for q in c["properties"]], [1.1, 5.4]))],
        p(EMB["copyright"] + " The sorting by component is ours."))
chapter("8. Compare the settings", code(C + "settings REL-3 \\\n    released.csv actual.csv --by \"Ana Ruiz\"\n\nCT ratio: released 200:5, in the device 100:5\nTrip time: another unit. Released 0.30 s, in the device 300 ms\nTest mode: released off, and the device does not name it\nFTP service: the device has on, and nobody released it"),
        p("Export the settings of the device, and take the file that the responsible person released. Each one is a table with `setting`, `value` and `unit`. The skill names each difference, with the condition that it belongs to. Values of passwords are not shown."),
        bullets("A difference is a question. A person who knows the device answers it with `answer`.", "No difference means that both files are the same. It does not mean that the released one is right.", "Do it again after each update, repair and exchange."))
chapter("9. What network devices can reach", p("Switches, converters, modems and firewalls stand between all others. Somebody who takes over one of them can go on from there. So three columns stand side by side: what it can reach, what it needs to reach, and what limits it."),
        code(C + "network reach.csv --by \"Ana Ruiz\""),
        table(["`from`", "`to`", "`service`", "`needed`", "`limited_by`"], [["SW-2", "PLC-10", "all ports", "yes", "Port list of the switch"], ["SW-2", "REL-3", "all ports", "no", ""], ["FW-1", "SW-2", "web page", "?", ""]], [0.9, 0.9, 1.3, 1.0, 2.4]),
        p("People fill it in from exported configurations, rules and drawings. Nothing is scanned. The skill asks about each way without a need, above all to a controller, relay or safety device, and names network devices that nobody looked at."),
        h2("Requirements for network devices"), table(["ID", "ISA/IEC 62443-4-2: official name", "In our words"], [[f"`{x['id']}`", x["name"], x["check"]] for x in C42], [0.9, 2.5, 3.1]))
chapter("10. What people try", code(C + "plan PLC-10\n" + P + "library DVC-38\n" + C + "test PLC-10 ISVS:3.4.3 pass \\\n    --observed \"a file with one changed byte was refused\" \\\n    --evidence photo.jpg --where \"test: bench 4\" \\\n    --by \"Dana Lee\" --approved-by \"Mara Olsen\""),
        table(["Where", "What"], [["Exports, drawings, manuals", "Anybody, also an AI"], ["Spare device on a bench, factory, laboratory", "People, after a named person approved it, who is not the tester"], ["Stop of the plant", "The responsible person, with isolation as the site rules say"], ["Relay, safety device, or anything else in use", "Reading only, by its responsible person"]], [3.0, 3.5]),
        p("A pass for start, memory, ports or radio needs the device on a bench, in a laboratory or at the factory. **Meters, relays and drives are near dangerous voltage and stored energy. The isolation rules of the site come first.**"),
        table(["Class", "What happens"], [["Technical", "Somebody tries it"], ["Partial", "The test is supporting evidence only. A person confirms the rest"], ["Procedural", "No test. It is a human manual action on the punch list"]], [1.3, 5.2]))
by = {}
for c in PLANT:
    by.setdefault(c["group"], []).append(c)
chapter("11. The conditions for devices", p(f"{len(PLANT)} conditions were written for this catalog. They are named `PLANT`, so nobody takes them for MITRE, ISA or OWASP."),
        *[x for g, items in by.items() for x in (h2(g), table(["ID", "Must never happen"], [[f"`{c['id']}`", c["name"]] for c in items], [0.9, 5.6]))])
chapter("12. The lists and themes", p(f"{PUBLIC} checks come from public lists, and {len(PLANT)} are our own. Each has its ID, official name where there is one, and a crosswalk to ISA/IEC 62443, NIST SP 800-53 and CWE."),
        table(["List", "Edition", "Checks"], [[x["name"], x["edition"], str(len(x["items"]))] for x in LISTS], [4.1, 1.7, 0.7]),
        p("The requirements of WELMEC are only for meters that decide a bill. Read in the certificate which edition counts. The edition of 2026 is a recast, and not in the skill yet."),
        table(["Theme", "Must never happen"], [[f"`{k}`", t["never"]] for k, t in SCOPE["themes"].items()], [1.2, 5.3]))
chapter("13. With the other skills", picture(os.path.join(SKILL, "assets", "handoff_map.png"), 4.6),
        code(C + "collect \\\n    --application work-for-device-testing.csv --by \"Ana Ruiz\"\n" + C + "work\n" + C + "share --out work/share \\\n    --poam poam.db --by \"Ana Ruiz\"\n" + C + "push --poam poam.db --by \"Ana Ruiz\"\n" + C + "next --handoffs work/handoffs"),
        table(["To", "What"], [[f"`{g['to']}`", g["what"]] for g in HAND["gives"]], [2.3, 4.2]),
        p("Write the ID that the other skill uses into `app_part`, `ai_part` or `agent_part`. Then its checks find the right device, and the results go back."))
chapter("14. Report", code(C + "todo\n" + C + "status\n" + C + "report --out work/device-test\n" + C + "audit"),
        bullets("First what is always a finding, and what nobody knows.", "Then what each network device can reach.", "Then devices with version, place, end of support, and whether settings were compared.", "Then threats of EMB3D without a known mitigation, with release and date.", "Then what happens, the worst first, and what is open."),
        p("It has no score, and never says that a device is secure. It says what nobody did: a look into the firmware, and bench tests. `audit` finds changed records, evidence and decisions."))
chapter("15. When something goes wrong", table(["You see", "Do this"], [["`is not known. Known:`", "Use a word from `kinds`"], ["`managed_from names ..., which is not in zones`", "Write all zones that it touches into `zones`"], ["`NOT KNOWN`", "Ask the person who knows, and fill in the column"], ["`This is always a finding, so ... cannot pass`", "Change the device, or let the responsible person decide"], ["`say the opposite`", "Two properties exclude each other. One is `no`"], ["`the properties ... were answered for version`", "The version changed. Answer them again"], ["`is not the data file of MITRE EMB3D`", "Download the STIX file from the page of MITRE"], ["`stands there twice`", "One setting has two rows. Keep the right one"], ["`needs the device on a bench`", "A person tries it there, and writes the place into `--where`"]], [2.9, 3.6]))
chapter("16. Limits", bullets("Firmware files are not analyzed, and bench tests are not described step by step.", "It is as good as the lists and answers of people.", "Without the data file of MITRE, nothing compares what somebody looked up.", "The conditions, our own words, the sorting by component and the crosswalk were made for this catalog. Nobody outside has reviewed them yet.", "IEEE 1686, IEC 62351, NERC CIP and the WELMEC edition of 2026 are not in it yet.", "It was tested on Linux with invented devices. It was not yet used in a real project."),
        h2("Licenses"), p("The properties of EMB3D stay under the terms of MITRE, which are in `assets/emb3d-properties.json`. " + EMB["copyright"]), p("`assets/checks.json` is under CC BY-SA 4.0. Of ISA/IEC 62443, ETSI and WELMEC, only numbers and titles are there. `references/standards.md` names each source, edition and license. None of the publishers endorses this catalog."))
gap_chapters(SKILL, 17)
build(SKILL, "IoT and Embedded Device Testing", ["IoT and Embedded", "Device Testing"], ["An AI skill that asks whether this is still the device", "that people tested, and who can change it."], "1.0.0")
