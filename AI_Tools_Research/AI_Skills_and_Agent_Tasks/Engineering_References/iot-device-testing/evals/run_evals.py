#!/usr/bin/env python3
"""Checks of the IoT and embedded device testing skill. Every plant, device, table and person here is invented. No device is asked, nothing is loaded, and no internet is used.

  python3 run_evals.py
"""
import csv
import datetime as dt
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
S, ROOT, ASSETS = os.path.join(HERE, "..", "scripts"), os.path.join(HERE, "..", "..", ".."), os.path.join(HERE, "..", "assets")
sys.path.insert(0, S)
import devicetest as T     # noqa: E402

done, failed, D = 0, [], tempfile.mkdtemp()
at, asset = (lambda n: os.path.join(D, n)), (lambda n: os.path.join(ASSETS, n))
AI = ("--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
day = lambda n: (dt.date.today() + dt.timedelta(days=n)).isoformat()


def check(name, good, more=""):
    global done
    done += 1
    if not good:
        failed.append(name)
        print(f"FAIL {name}  {str(more)[:1200]}")


def run(path, *x):
    r = subprocess.run([sys.executable, path, *map(str, x)], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, r.stdout + r.stderr


def put(name, text):
    with open(at(name), "w", encoding="utf-8") as fh:
        fh.write(text)
    return at(name)


def grid(path):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def save(name, rows):
    with open(at(name), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return at(name)


tool = os.path.join(S, "devicetest.py")
p = lambda *x: run(tool, "--db", at("d.db"), *x)
other = lambda skill, script, db, *x: run(os.path.join(ROOT, skill, "scripts", script), "--db", at(db), *x)
no = lambda r, *w: r[0] == 1 and "Refused" in r[1] and all(x in r[1] for x in w)
ev = put("photo.txt", "what was seen")
BENCH = ("--evidence", ev, "--where", "test: bench 4", "--approved-by", "Mara Olsen", "--by", "Dana Lee")

# ---------- 1. the library
SIZE = {"4-2": 73, "EN303645": 78, "8259A": 6, "WELMEC": 88, "ISVS": 85, "ISTG": 77, "EMBEDDED": 4, "IOT": 2, "AISVS": 10, "PLANT": 105}
check("every list is whole", {k: len(x["items"]) for k, x in T.LISTS.items()} == SIZE)
check("no check is there twice", len(T.CHECKS) == sum(SIZE.values()) == 528)
check("each has a name or our words, a theme and a class", all((c.get("name") or c.get("check")) and c["theme"] in T.THEMES and c["cls"] in "TSP" for c in T.CHECKS.values()))
check("no theme is empty, and each says what it does to a plant and how to look", {c["theme"] for c in T.CHECKS.values()} == set(T.THEMES) and all(t["never"] and t["effect"] and t["seen"] and len(t["test"].split()) > 4 and all(r in T.P.RULES for r in t["rules"]) for t in T.THEMES.values()))
lib = lambda x: run(tool, "library", x)[1]
check("names are the official ones", "CR 7.4 Control system recovery and reconstitution" in lib("CR 7.4") and "NDR 5.2 Zone boundary protection" in lib("NDR 5.2") and "No universal default passwords" in lib("5.1-1") and "Software Update" in lib("8259A-5") and "Authentication of transmitted software" in lib("D2"))
check("a requirement comes with our own words", "In our words:" in lib("CR 7.4"))
check("the crosswalk names IDs with official names", all(x in lib("DVC-36") for x in ("NIST SP 800-53", "ISA/IEC 62443-4-2", "CWE-", "T0837 Loss of Protection")))
for skill, n in (("api-application-testing", 168), ("ai-model-testing", 10)):
    with open(os.path.join(HERE, "..", "..", skill, "assets", "checks.json"), encoding="utf-8") as fh:
        wait = {f"{x['id']}:{c['id']}" for x in json.load(fh)["lists"] for c in x["items"] if c.get("deeper") == "device-testing:iot"}
    check(f"every check that {skill} passes on is here", len(wait) == n and wait <= set(T.CHECKS), wait - set(T.CHECKS))
used = set(re.findall(r'"((?:PLANT|4-2):[\w.-]+)"', open(tool, encoding="utf-8").read()))
check("each question of the tool names checks that exist", used <= set(T.CHECKS), used - set(T.CHECKS))
check("each word that a check needs exists", all(set(c.get("needs", [])) <= set(T.HAS) | set(T.DEVICES) | set(T.P.TYPES) | {"built-for-purpose"} for c in T.CHECKS.values()))

# ---------- 2. EMB3D: only properties are here
E = T.EMB
check("59 properties, each in one component", len(T.PROPS) == 59 and sorted(x for c in E["components"] for x in c["properties"]) == sorted(T.PROPS))
check("the notice and terms of MITRE are with it", "The MITRE Corporation" in E["copyright"] and "EMB3D@mitre.org" in E["license"] and "The MITRE Corporation" in run(tool, "components", "BOOT")[1])
here = "".join(open(os.path.join(r, f), encoding="utf-8").read() for r, _, fs in os.walk(ASSETS) for f in fs if f.endswith((".json", ".csv")))
check("threats and mitigations are not kept here", not re.search(r"TID-\d|MID-\d", here))
check("each device names components that exist", all(set(d["first"]) <= set(T.COMPONENTS) for d in T.DEVICES.values()))

# ---------- 3. the parts, and what is always a finding
check("a record is made", p("init", "--project", "Line 2")[0] == 0)
r = p("parts", asset("parts-template.csv"), "--by", "Ana Ruiz")
check("the template works", r[0] == 0 and "PLC-10: EDR + SAR" in r[1] and "SW-2: NDR + SAR" in r[1] and "GW-1: NDR + EDR" in r[1], r[1])
check("a missing version is asked for", "FW-1" in r[1] and "WHICH VERSION" in r[1])
al = p("always")
check("a relay that can be changed over the network is a finding", al[0] == 1 and re.search(r"ALWAYS A FINDING  REL-3 PROTECT: firmware|ALWAYS A FINDING  REL-3 PROTECT: settings", al[1]), al[1])
check("remote disconnect without a second person and list is a finding", "ALWAYS A FINDING  MTR-7 CUTOFF" in al[1] and "no second person" in al[1] and "no list of supplies" in al[1])
check("a switch that is managed from the less trusted zone is a finding", "ALWAYS A FINDING  SW-2 BORDER" in al[1] and "managed from CAMERAS" in al[1])
check("a firewall that is managed only from the protected zone is none, and one zone is no border", "FW-1 BORDER" not in al[1] and "GW-1 BORDER" not in al[1])
base = grid(asset("parts-template.csv"))
one = lambda i, **k: dict(next(x for x in base if x["id"] == i), **k)
q = lambda *rows: (os.path.exists(at("q.db")) and os.remove(at("q.db")), run(tool, "--db", at("q.db"), "init", "--project", "Q"), run(tool, "--db", at("q.db"), "parts", save("q.csv", list(rows)), "--by", "Ana Ruiz"))[2]
rel = one("REL-3")
check("what nobody said is not known, and never fine", "NOT KNOWN" in q(dict(rel, network_change="?"))[1] and "NOT KNOWN" in q(dict(one("MTR-7"), second_release="yes", never_cut_list=""))[1] and "NOT KNOWN" in q(dict(one("SW-2"), feeds="", managed_from=""))[1] and "NOT KNOWN" in q(dict(one("SW-2"), feeds="", zones="", managed_from=""))[1])
check("nothing over the network is no finding", "PROTECT" not in q(dict(rel, network_change="none"))[1] and "CUTOFF" not in q(dict(one("MTR-7"), second_release="yes", never_cut_list="yes"))[1])
check("a controller with a switch inside is NDR, too, and asked about its zones", "EDR + NDR" in q(dict(one("PLC-10"), has="outputs;builtin-switch"))[1] and "NOT KNOWN" in run(tool, "--db", at("q.db"), "always")[1])
check("a device in a safety system counts as a protection", "PROTECT" in q(dict(one("PLC-10"), systems="SIS"))[1])
check("wrong words, unknown zones and unknown parts are refused", no(q(dict(rel, device="TOASTER")), "not known") and no(q(dict(one("SW-2"), feeds="", managed_from="OFFICE")), "not in zones") and no(q(dict(rel, feeds="NOBODY")), "not a part") and no(q(dict(rel, network_change="none;settings"))) and no(q(dict(rel, mounted="attic"))))
d = lambda part, rule, by, role, until=day(90), why="the relay stands in a locked room, and the port is closed by a hardware switch": p("decide", part, rule, "--reason", why, "--evidence", ev, "--until", until, "--by", by, "--role", role)
check("only the right person decides", no(d("REL-3", "PROTECT", "Ben Costa", "zone-owner"), "protection engineer") and no(d("MTR-7", "CUTOFF", "Sam Ortiz", "functional-safety"), "supply") and no(d("SW-2", "BORDER", "Sam Ortiz", "protection-engineer"), "zone"))
check("the builder, an AI, a short reason and a far date are refused", no(d("REL-3", "PROTECT", "Integrator X", "protection-engineer"), "built it") and no(p("decide", "REL-3", "PROTECT", "--reason", "x " * 9, "--evidence", ev, "--until", day(9), "--by", "Bot", "--role", "protection-engineer", *AI), "only a person") and no(d("REL-3", "PROTECT", "Sam Ortiz", "protection-engineer", why="it is fine")) and no(d("REL-3", "PROTECT", "Sam Ortiz", "protection-engineer", day(900))))
check("what does not apply cannot be decided", no(d("FW-1", "BORDER", "Ben Costa", "zone-owner")))
check("a decision is shown, and does not hide the way", d("REL-3", "PROTECT", "Sam Ortiz", "protection-engineer")[0] == 0 and "DECIDED           REL-3" in p("always")[1])
check("a new version ends the decision", p("parts", save("p2.csv", [dict(x, version="2.6") if x["id"] == "REL-3" else x for x in base]), "--by", "Ana Ruiz")[0] == 0 and "An earlier decision ended" in p("always")[1])
check("a check of an open rule cannot pass", no(p("test", "REL-3", "DVC-36", "pass", "--observed", "nothing could be changed from there", *BENCH), "always a finding") and no(p("test", "SW-2", "DVC-80", "pass", "--observed", "nothing could be changed from there", *BENCH), "always a finding"))
p("parts", asset("parts-template.csv"), "--by", "Ana Ruiz")

# ---------- 4. what applies
ap = lambda i: set(T.applies(T.Q.Record(at("d.db"), False).get("part", i)))
check("types bring their requirements", {"4-2:NDR-5.2", "4-2:CR-7.6"} <= ap("SW-2") and "4-2:EDR-3.14" not in ap("SW-2") and "4-2:EDR-3.14" in ap("PLC-10") and {"4-2:NDR-1.6", "4-2:EDR-3.11"} <= ap("GW-1"))
check("legal rules are only for meters that decide a bill, and for their kind", {"WELMEC:P1", "WELMEC:I3-6", "WELMEC:T2"} <= ap("MTR-7") and not {"WELMEC:U1", "WELMEC:I1-1", "WELMEC:L1"} & ap("MTR-7") and not any(i.startswith("WELMEC") for i in ap("REL-3")))
check("conditions go to their devices", "PLANT:DVC-38" in ap("REL-3") and "PLANT:DVC-38" not in ap("PLC-10") and "PLANT:DVC-103" in ap("FW-1") and "PLANT:DVC-103" not in ap("SW-2") and "PLANT:DVC-01" in ap("SW-2"))
check("AI on a device, and radio, only where they are", not any(i.startswith("AISVS") for i in ap("PLC-10")) and "PLANT:DVC-70" in ap("GW-1") and "PLANT:DVC-70" not in ap("SW-2"))

# ---------- 5. properties, and what is looked up at MITRE
check("threats wait for the properties", no(p("threats", "REL-3", "--out", at("t.csv")), "answer the properties"))
r = p("properties", "REL-3", "--out", at("prop.csv"))
rows = grid(at("prop.csv"))
check("the sheet has all properties, the important ones first", r[0] == 0 and len(rows) == 59 and rows[0]["ask_first"] == "yes" and rows[-1]["ask_first"] == "")
yes = {"PID-11", "PID-12", "PID-123", "PID-21", "PID-27", "PID-272", "PID-2722", "PID-32", "PID-321", "PID-33", "PID-332", "PID-3321", "PID-41", "PID-411", "PID-4111"}
fill = lambda **k: [dict(x, answer=k.get(x["property"].replace("-", "_"), "yes" if x["property"] in yes else "no"), how_known="datasheet page 12") for x in rows]
sheet = lambda x, *m: p("properties", "REL-3", "--sheet", save("ps.csv", x), "--by", "Ana Ruiz", *m)
check("a missing row, no source, the opposite and a part without its whole are refused", no(sheet(fill()[:-1]), "missing") and no(sheet([dict(x, how_known="") for x in fill()]), "how_known") and no(sheet(fill(PID_2321="yes", PID_2322="yes", PID_23="yes", PID_232="yes")), "opposite") and no(sheet(fill(PID_41="no")), "part of") and no(sheet(fill(PID_41="perhaps"))))
r = sheet(fill(PID_15="unknown"))
check("not known counts as if it were there", r[0] == 1 and "not known 1" in r[1] and re.search(r"properties-mapper/\?id=11,12,15,", r[1]), r[1])
r = p("threats", "REL-3", "--out", at("t.csv"))
check("without the data file the sheet is empty, and names where to look", r[0] == 0 and not grid(at("t.csv")) and "properties-mapper/?id=" in r[1] and "never from memory" in r[1])
obj = lambda t, i, k, c, n, **m: dict({"type": t, "id": f"{t}--{i}", f"x_mitre_emb3d_{k}_id": c, "name": n}, **m)
link = lambda t, a, b: {"type": "relationship", "id": f"relationship--{a[-4:]}{b[-4:]}", "relationship_type": t, "source_ref": a, "target_ref": b}
P1, P2, T1, T2, M1, M2 = "x-mitre-emb3d-property--0001", "x-mitre-emb3d-property--0002", "vulnerability--0003", "vulnerability--0004", "course-of-action--0005", "course-of-action--0006"
SX = {"type": "bundle", "objects": [obj("x-mitre-emb3d-property", "0001", "property", "PID-15", "Invented"), obj("x-mitre-emb3d-property", "0002", "property", "PID-14", "Invented"), obj("vulnerability", "0003", "threat", "TID-901", "Invented threat"), obj("vulnerability", "0004", "threat", "TID-902", "Other threat"), obj("course-of-action", "0005", "mitigation", "MID-901", "Invented mitigation", x_mitre_emb3d_mitigation_maturity="foundational"), obj("course-of-action", "0006", "mitigation", "MID-902", "Second", x_mitre_emb3d_mitigation_maturity="leading"),
                                    link("relates-to", P1, T1), link("relates-to", P2, T2), link("mitigates", M1, T1), link("mitigates", M2, T1)]}
sx = put("stix.json", json.dumps(SX))
r = p("threats", "REL-3", "--stix", sx, "--out", at("t.csv"))
tr = grid(at("t.csv"))
check("the data file fills the sheet, only for what the device has or may have", {(x["threat"], x["mitigation"], x["official_name"], x["level"]) for x in tr} == {("TID-901", "MID-901", "Invented threat", "foundational"), ("TID-901", "MID-902", "Invented threat", "leading")}, tr)
check("another file is refused", no(p("threats", "REL-3", "--stix", put("x.json", '{"objects": []}'), "--out", at("t9.csv")), "not the data file"))
th = lambda x, *m: p("threats", "REL-3", "--sheet", save("ts.csv", x), "--by", "Ana Ruiz", *m)
check("no release, a made-up ID, and a claim without a source are refused", no(th(tr), "--release") and no(th([dict(tr[0], threat="TID-9")], "--release", "2.1")) and no(th([dict(tr[0], there="yes")], "--release", "2.1"), "how_known"))
ok = [dict(tr[0], there="yes", how_known="answer of the maker, 3", who="Maker B"), dict(tr[1], there="?")]
check("an AI does not say that a mitigation is there", no(p("threats", "REL-3", "--sheet", save("ts.csv", [dict(ok[0], who="Bot")]), "--release", "2.1", "--by", "Bot", *AI), "an AI does not"))
r = th([dict(x, there="") for x in tr], "--release", "2.1", "--stix", sx)
check("a threat without a known mitigation is named", r[0] == 1 and "NO KNOWN MITIGATION  TID-901" in r[1] and "MID-901" in r[1])
r = th([ok[0]], "--release", "2.1", "--stix", sx)
check("what is missing against the data of MITRE is named", r[0] == 1 and "TID-901 / MID-902 is in the data of MITRE" in r[1])
r = th([dict(x, official_name="My name") for x in ok], "--release", "2.1", "--stix", sx)
check("a wrong official name is named", "is called 'Invented threat'" in r[1])
check("a full sheet with sources is taken", th(ok, "--release", "2.1", "--stix", sx)[0] == 0)
sheet(fill())
check("other answers ask for a new look", "threats not looked up since the answers changed" in p("status")[1])
sheet(fill(PID_15="unknown")), th(ok, "--release", "2.1", "--stix", sx)

# ---------- 6. settings and reach
r = p("settings", "REL-3", asset("settings-released-example.csv"), asset("settings-actual-example.csv"), "--by", "Ana Ruiz")
check("each difference is a question, with its check", r[0] == 1 and all(x in r[1] for x in ("PLANT:DVC-07", "PLANT:DVC-34", "PLANT:DVC-40", "PLANT:DVC-12", "another unit", "does not name it", "nobody released it")), r[1])
check("the same number in another form is no difference, and a secret is not shown", "Overcurrent" not in r[1] and "invented-1" not in r[1] and "invented-2" not in r[1] and "(not shown)" in r[1])
check("no difference is no proof", "No question is no proof" in p("settings", "PLC-10", asset("settings-released-example.csv"), asset("settings-released-example.csv"), "--by", "Ana Ruiz")[1])
check("a setting that stands twice is refused", no(p("settings", "REL-3", put("two.csv", "setting,value\na,1\nA,2\n"), asset("settings-actual-example.csv"), "--by", "Ana Ruiz"), "twice"))
r = p("network", asset("reach-template.csv"), "--by", "Ana Ruiz")
check("a way without a need, an unknown one, and one without a limit are asked about", all(x in r[1] for x in ("can reach REL-3 with all ports, **without a need**", "nobody said whether it needs to", "nothing limits what it can do there")) and "can reach PLC-10" not in r[1] and "to reach PLC-10" not in r[1], r[1])
check("network devices that nobody looked at are named", "Nobody looked at what these can reach: GW-1, FW-1" in p("network", put("n.csv", "from,to,service,needed,limited_by\nSW-2,PLC-10,all,yes,list\n"), "--by", "Ana Ruiz")[1])
check("a part that nobody listed is refused", no(p("network", put("n2.csv", "from,to,service,needed,limited_by\nSW-2,GHOST,all,yes,\n"), "--by", "Ana Ruiz"), "not a part"))
p("network", asset("reach-template.csv"), "--by", "Ana Ruiz")
fid = next(x["id"] for x in T.Q.Record(at("d.db"), False).all("find").values() if "without a need" in x["text"])[:8]
check("a problem goes on the list", p("answer", fid, "problem", "--observed", "the port list was never made for it", "--by", "Ana Ruiz")[0] == 0 and "HAPPENS SW-2" in p("todo")[1])

# ---------- 7. recording what people did
t = lambda part, c, res, where="test: bench 4", by="Dana Lee", *m: p("test", part, c, res, "--observed", "the file with a changed byte was refused", "--evidence", ev, "--where", where, "--by", by, *(m or ("--approved-by", "Mara Olsen")))
check("a test of a person on a bench counts", t("PLC-10", "ISVS:3.4.3", "pass")[0] == 0)
check("ports, boot, memory and radio need the device on a bench", no(t("PLC-10", "EDR 3.11", "pass", "test: desk with drawings"), "bench"))
check("an ID with brackets works", t("PLC-10", "ISTG-FW[UPDT]-CRYPT-004", "pass")[0] == 0)
check("a relay in use is not tested", no(t("REL-3", "DVC-38", "fail", "production: bay 3"), "protects something"))
check("the builder, an AI in production, and nobody's approval are refused", no(t("PLC-10", "ISVS:3.4.4", "pass", "test: bench 4", "Integrator X"), "built it") and no(t("PLC-10", "CR 1.1", "pass", "production: line 2", "Bot", *AI, "--approved-by", "Mara Olsen")) and no(p("test", "PLC-10", "ISVS:3.4.4", "pass", "--observed", "the file with a changed byte was refused", "--evidence", ev, "--where", "test: bench 4", "--by", "Dana Lee"), "approved"))
check("an AI records no pass for a protection", no(t("REL-3", "CR 1.1", "pass", "test: bench 4", "Bot", *AI, "--approved-by", "Mara Olsen"), "safety"))
check("a procedural check is a manual action", no(t("PLC-10", "DVC-10", "pass"), "confirm") and p("confirm", "PLC-10", "DVC-10", "--observed", "the contract names support until 2031", "--evidence", ev, "--until", day(200), "--by", "Mara Olsen")[0] == 0)
check("the protection engineer decides about relays, and nobody else", no(p("choose", "REL-3", "DVC-42", "not-applicable", "--reason", "there is only one relay on this feeder", "--by", "Mara Olsen")) and p("choose", "REL-3", "DVC-42", "not-applicable", "--reason", "there is only one relay on this feeder", "--by", "Sam Ortiz", "--role", "protection-engineer")[0] == 0)
check("the parts are approved with the right role", no(p("approve", "--by", "Mara Olsen")) and p("approve", "--by", "Sam Ortiz", "--role", "protection-engineer")[0] == 0)
check("the protection engineer does not decide about a safety system", no((q(dict(one("PLC-10"), systems="SIS", from_outside="yes", network_change="none")), run(tool, "--db", at("q.db"), "approve", "--by", "Sam Ortiz", "--role", "protection-engineer"))[1], "functional safety"))

# ---------- 8. with the real tools of the other skills
run_app = lambda *x: other("Engineering_References/api-application-testing", "apptest.py", "a.db", *x)
run_app("init", "--project", "Line 2")
put("ap.csv", "id,what,types,systems,has,consequence,controls,from_outside,built_by\nWEB-10,Controller with web page,EDR,PLC,web;firmware,injury,yes,yes,Integrator X\n")
check("the interface skill takes a device", run_app("parts", at("ap.csv"), "--by", "Ana Ruiz")[0] == 0)
run_app("share", "--out", at("as"), "--by", "Ana Ruiz")
got = grid(at("as/work-for-device-testing.csv"))
p("parts", save("p3.csv", [dict(x, app_part="WEB-10") if x["id"] == "PLC-10" else x for x in base]), "--by", "Ana Ruiz")
r = p("collect", "--application", at("as/work-for-device-testing.csv"), "--by", "Ana Ruiz")
check("its checks find the device, and all are known here", len(got) > 60 and r[1].count("-> PLC-10") == len(got) and "Record it with work" not in r[1], r[1][:900])
check("nobody has it is said", "NOBODY has it" in p("collect", "--application", put("w.csv", "id,must_never_happen\nGHOST|ISVS:3.4.3,x\n"), "--by", "Ana Ruiz")[1])
ai = p("collect", "--agents", put("ag.csv", "id,must_never_happen,how_to_try\nPLC-10|AISVS:9.9.9,The agent takes time from control,Measure the cycle\n"), "--by", "Ana Ruiz")
W1 = ("--observed", "the cycle stayed below 10 ms at full load", "--evidence", ev)
check("what belongs to no check is answered with work", "Record it with work" in ai[1] and no(p("work", "PLC-10|AISVS:9.9.9", "pass", *W1, "--where", "production: line 2", "--by", "Dana Lee")) and no(p("work", "PLC-10|AISVS:9.9.9", "pass", *W1, "--where", "test: bench 4", "--by", "Integrator X")) and p("work", "PLC-10|AISVS:9.9.9", "pass", *W1, "--where", "test: bench 4", "--by", "Dana Lee")[0] == 0)
r = p("share", "--out", at("ds"), "--by", "Ana Ruiz")
check("everything is shared", r[0] == 0, r[1])
back = grid(at("ds/results-for-application-testing.csv"))
check("results go back only for what was tried", {x["id"] for x in back} == {"WEB-10|ISVS:3.4.3", "WEB-10|ISTG:ISTG-FW[UPDT]-CRYPT-004"}, back)
r = run_app("collect", "--device", at("ds/results-for-application-testing.csv"), "--by", "Ana Ruiz")
check("the interface skill takes them", r[1].count(": pass, Dana Lee") == 2, r[1])
check("the agent skill gets its answer", [x["id"] for x in grid(at("ds/results-for-ai-agent-testing.csv"))] == ["PLC-10|AISVS:9.9.9"])
r = (run(os.path.join(ROOT, "Engineering_References/api-application-testing/scripts/apptest.py"), "--db", at("a2.db"), "init", "--project", "x"), run(os.path.join(ROOT, "Engineering_References/api-application-testing/scripts/apptest.py"), "--db", at("a2.db"), "parts", at("ds/parts-for-application-testing.csv"), "--by", "Ana Ruiz"))[1]
check("the interface skill reads the parts", r[0] == 0, r[1])
nl = lambda *x: other("Engineering_References/plc-logic-engineering", "never_list.py", "n.db", *x)
nl("init", "--project", "Line 2")
r = nl("elements", at("ds/elements-for-plc-logic.csv"), "--by", "Ana Ruiz")
check("the logic skill reads the elements", r[0] == 0 and "PLC-10" in r[1], r[1][:600])
vf = lambda *x: other("Verification_and_Validation/independent-verification", "verify.py", "v.db", *x)
vf("init", "--project", "Line 2")
r = vf("collect", "--work", at("ds/work-for-verification.csv"))
check("verification takes the work", r[0] == 0, r[1][:600])
va = lambda *x: other("Verification_and_Validation/validation", "validate.py", "va.db", *x)
va("init", "--project", "Line 2")
r = va("collect", "--needs", at("ds/needs-for-validation.csv"))
check("validation takes the needs", r[0] == 0, r[1][:600])
other("Workflow_and_Traceability/poam-and-traceability", "tracker.py", "poam.db", "init", "--project", "Line 2")
r = p("push", "--poam", at("poam.db"), "--by", "Ana Ruiz")
check("findings go to the POA&M, with what is always one", r[0] == 0 and "MTR-7: it can cut" in r[1] and "SW-2" in r[1], r[1])
check("the second time nothing is doubled", p("push", "--poam", at("poam.db"), "--by", "Ana Ruiz")[0] == 0 and sqlite3.connect(at("poam.db")).execute("select count(*) from items").fetchone()[0] == len(r[1].strip().splitlines()))
r = p("next", "--handoffs", at("ho"))
check("the next skills are named", r[0] == 0 and all(x in r[1] for x in ("engineering-check:plc-logic", "verification:independent", "application-testing:api")), r[1][:800])

# ---------- 9. report and history
r = p("report", "--out", at("rep"))
md = open(at("rep/device-report.md"), encoding="utf-8").read()
check("the report begins with what is always a finding", r[0] == 1 and md.index("## Always a finding") < md.index("## What each network device can reach") < md.index("## MITRE EMB3D"))
check("it names ended support, unknown versions, settings and the release of EMB3D", all(x in md for x in ("**2025-06-30**", "**not known**", "differ", "Release 2.1", "compared with the data file", "©2026 The MITRE Corporation")))
check("it says what was not done, and gives no score", "Firmware files were not analyzed" in md and not re.search(r"\d+ ?%", md))
js = json.load(open(at("rep/device-report.json"), encoding="utf-8"))
check("the data of the report has the same", {x["part"] for x in js["always"]} >= {"REL-3", "MTR-7", "SW-2"} and "SW-2" in js["support_ended"])
check("the history is whole", p("audit")[0] == 0, p("audit")[1])
put("photo.txt", "something else")
check("changed evidence is found", p("audit")[0] == 1)
put("photo.txt", "what was seen")
con = sqlite3.connect(at("d.db"))
tab = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
con.close()
check("the record has a history", "log" in " ".join(tab).lower() or len(tab) > 1, tab)

# ---------- 10. what the skill must not have
src = open(tool, encoding="utf-8").read()
check("the tool opens no connection and runs nothing", not re.search(r"\bimport (?:socket|urllib|requests|http)|\b(?:subprocess|os\.system|eval\(|exec\()", src))
docs = "".join(open(os.path.join(HERE, "..", f), encoding="utf-8").read() for f in ("SKILL.md", "README.md", "variants/llm.md", "references/method.md"))
check("the texts say that firmware files and bench tests are left to people", docs.count("firmware") > 3 and "GAPS.md" in docs)
said = {w for x in re.findall(r"themes? ((?:[A-Z]{3,}(?:, | and | or )?)+)", docs) for w in re.findall(r"[A-Z]{3,}", x)}
check("each theme that the texts name exists", said <= set(T.THEMES), said - set(T.THEMES))
check("numbers in the texts are right", "105" in docs and "423" in docs and sum(SIZE.values()) - 105 == 423)

print(f"{done - len(failed)}/{done} checks passed")
sys.exit(bool(failed))
