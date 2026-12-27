#!/usr/bin/env python3
"""Checks of the controls and benchmarks skill. All data here is invented, in the format of the real sources. No internet is used.

  python3 run_evals.py
"""
import csv
import datetime as dt
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
S = os.path.join(HERE, "..", "scripts")
ROOT = os.path.join(HERE, "..", "..", "..")
sys.path.insert(0, S)
import controls as K     # noqa: E402

done, failed = 0, []
D = tempfile.mkdtemp()
at = lambda n: os.path.join(D, n)
AI = ("--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session")
TODAY = dt.date.today()
day = lambda n: (TODAY + dt.timedelta(days=n)).isoformat()


def check(name, good, more=""):
    global done
    done += 1
    if not good:
        failed.append(name)
        print(f"FAIL {name}  {str(more)[:900]}")


def run(path, *x):
    p = subprocess.run([sys.executable, path, *map(str, x)], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def put(name, text):
    with open(at(name), "wb" if isinstance(text, bytes) else "w", **({} if isinstance(text, bytes) else {"encoding": "utf-8"})) as fh:
        fh.write(text)
    return at(name)


T = os.path.join(S, "controls.py")
k = lambda *x: run(T, "--db", at("k.db"), "--refs", at("refs"), *x)
other = lambda topic, script, db, *x: run(os.path.join(ROOT, topic, "scripts", script), "--db", at(db), *x)
poam = lambda *x: other("Workflow_and_Traceability/poam-and-traceability", "tracker.py", "poam.db", *x)
rep = lambda *x: other("Workflow_and_Traceability/poam-and-traceability", "report.py", "poam.db", *x)
ver = lambda *x: other("Verification_and_Validation/independent-verification", "verify.py", "v.db", *x)
val = lambda *x: other("Verification_and_Validation/validation", "validate.py", "u.db", *x)
qc = lambda *x: other("Quality_and_Improvement/quality-control", "qc.py", "q.db", *x)
ca = lambda *x: other("Quality_and_Improvement/corrective-action", "capa.py", "c.db", *x)

# ---------- 1. the references
cci = lambda i, idx, rev="Revision 5": f'<cci_item id="CCI-{i:06}"><status>draft</status><definition>Invented {i}.</definition><type>technical</type><references><reference title="NIST SP 800-53 {rev}" index="{idx}" /></references></cci_item>'
LIST = '<?xml version="1.0"?><cci_list xmlns="http://iase.disa.mil/cci"><metadata><version>2099-01-01</version></metadata><cci_items>' + cci(44, "AC-7 a") + cci(366, "CM-6 b") + cci(382, "CM-7 b") + cci(9999, "AC-7", "Revision 4") + cci(1, "PS-3 a") + "</cci_items></cci_list>"
with zipfile.ZipFile(at("cci.zip"), "w") as z:
    z.writestr("U_CCI_List.xml", LIST); z.writestr("other.xsl", "x"); z.writestr("U_CCI List.html", "x")
CAT = {"catalog": {"metadata": {"last-modified": "2099-01-01T00:00:00", "version": "5.9"}, "groups": [{"controls": [{"id": "ac-7", "title": "Attempts", "controls": [{"id": "ac-7.2", "title": "Wipe"}]}, {"id": "cm-7", "title": "Least"}, {"id": "ac-13", "title": "Gone", "props": [{"name": "status", "value": "withdrawn"}]}]}]}}
check("no copy yet is said", k("sources")[0] == 1)
check("the CCI list is found beside other files", "5 records, dated 2099-01-01" in k("load", "cci", at("cci.zip"))[1], k("load", "cci", at("cci.zip")))
check("the NIST catalog", "4 records, dated 2099-01-01" in k("load", "nist", put("n.json", json.dumps(CAT)))[1])
check("dates are shown", "dated 2099-01-01" in k("sources")[1] and "sha256" in k("sources")[1])
check("XML with entities is refused", k("load", "cci", put("bad.xml", '<!DOCTYPE a [<!ENTITY b "c">]><cci_list/>'))[0] == 2 and "5 records" in k("sources")[1])
c, o = k("map", "CCI-000044")
check("from a CCI to the rule, its owner and its test", c == 0 and "Rule WHO" in o and "Owned in: requirements" in o and "The test that shows it" in o and "Data: " in o, o)
check("the catch-all number gives no rule", "Rule" not in k("map", "CCI-000366")[1].replace("Rule that", "") and "Used in STIGs for any setting" in k("map", "CCI-000366")[1], k("map", "CCI-000366"))
check("a number that ended says so", "ended with an earlier revision" in k("map", "CCI-009999")[1])
check("control, enhancement and its CCI", "CCI-000044" in k("map", "AC-7")[1] and "Wipe" in k("map", "AC-7(2)")[1])
check("a withdrawn control is refused", k("map", "AC-13")[0] == 1 and k("map", "ZZ-9")[0] == 1)
check("a 62443 number leads to the rule, with its official name", "Rule WHO" in k("map", "CR 1.11")[1] and "CR 1.11 Unsuccessful login attempts" in k("map", "CR 1.11")[1], k("map", "CR 1.11"))
check("never called equal", all("not make them equal" in k("map", x)[1] for x in ("AC-7", "WHO", "CR 1.11")))
check("system and lifecycle requirements of 62443 are found too", "| ISA/IEC 62443-4-2 | CR 1.11 Unsuccessful login attempts (technical) |" in k("map", "SR 1.11")[1] and "| NIST SP 800-53 Rev. 5 | SA-11 Developer Testing and Evaluation (procedural) |" in k("map", "SVV-2")[1] and k("map", "SVV-9")[0] == 1 and "Product security requirements" in k("map", "62443-4-1 SR-3")[1], k("map", "SVV-2")[1][:900])
x = K.CROSS
check("every design rule is on the crosswalk", set(x["rules"]) == set(K.RULES))
flow = json.load(open(os.path.join(ROOT, "interdependencies.json"), encoding="utf-8"))
caps = {y["capability"] for y in flow["stack"] + flow["areas"]}
check("every shared check belongs to a skill on the map", {y["skill"] for y in x["checks"]} <= caps)
linked = {y["needs"] for y in flow["links"] if y["from"] == "reference:controls-benchmarks"}
check("and the map shows the handoff", {y["skill"] for y in x["checks"]} - {"reference:controls-benchmarks"} | {"orchestration:traceability"} <= linked, linked)

# ---------- 2. benchmarks
k("init", "--project", "Invented plant")
CSV = put("items.csv", """id,title,setting,op,expected,class,nist,cci,iec,rule,test,may_disrupt
A1,Root cannot log in from the network,PermitRootLogin,equals,no,high,AC-6,,,,,no
A2,Accounts lock after a number of failed logons,MaxAuthTries,at-most,4,medium,,CCI-000044,,,,
A3,Only known ciphers,Ciphers,not-contains,3des-cbc;arcfour,medium,SC-8,,,,,
A4,The old web page is off,ip http server,absent,,high,,CCI-000382,,,,no
A5,Forwarding is off,net.ipv4.ip_forward,one-of,0;off,low,,CCI-000366,,TRUST,,no
A6,The cabinet is locked,,,,medium,PE-3,,,,Pull each door,no
""")
c, o = k("items", CSV, "--source", "Own", "--by", "Ana")
check("a list is read", c == 0 and "6 items" in o and "5 can be compared" in o, o)
items = {i["id"]: i for i in K.Q.Record(at("k.db")).all("item").values()}
check("rules follow from control, CCI or the list", items["Own/A1"]["rules"] == ["MAY"] and items["Own/A2"]["rules"] == ["WHO"] and items["Own/A5"]["rules"] == ["TRUST"], items["Own/A2"])
check("what can disturb control is seen", items["Own/A2"]["risk"] and items["Own/A3"]["risk"] and not items["Own/A1"]["risk"])
bad = lambda row, head="id,title,setting,op,expected": k("items", put("b.csv", f"{head}\n{row}\n"), "--source", "Bad", "--by", "Ana")
check("wrong comparisons are refused", all(bad(r)[0] == 1 for r in ("B,t,x,near,5", "B,t,x,at-least,many", "B,t,x,between,5", "B,t,,equals,5", "B,t,x,equals,")) and "Bad" not in str(K.Q.Record(at("k.db")).all("item")))
RULE = lambda g, sev, c, title: f'<Group id="{g}"><title>t</title><Rule id="SV-{g}" severity="{sev}"><version>X-{g}</version><title>{title}</title><ident system="http://cyber.mil/cci">{c}</ident><fixtext>do it</fixtext><check system="c"><check-content>Open the page and look.</check-content></check></Rule></Group>'
XC = '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.1">' + RULE("V-1", "high", "CCI-000044", "Lock after three failed logon attempts") + RULE("V-2", "low", "CCI-000366", "Weekly copies of the configuration") + "{}</Benchmark>"
with zipfile.ZipFile(at("stig.zip"), "w") as z:
    z.writestr("a/U_X_Manual-xccdf.xml", XC.format("")); z.writestr("a/readme.pdf", "x")
c, o = k("items", at("stig.zip"), "--source", "STIG X", "--by", "Ana")
check("a STIG in a ZIP", c == 0 and "2 items" in o and "STIG-X/V-2 (Used in STIGs" in o, o)
check("a 62443 number only helps when there is nothing closer", K.rules_for(None, ["AC-6"], [], ["CR 2.1"])[0] == ["MAY"] and "MAY" in K.rules_for(None, [], [], ["CR 2.1"])[0])
check("words inside words do not count as a risk", not K.disrupts("Weekly copies of the configuration") and K.disrupts("Limit three invalid logon attempts"))
CKL = "<CHECKLIST><STIGS><iSTIG>" + '<VULN><STIG_DATA><VULN_ATTRIBUTE>Vuln_Num</VULN_ATTRIBUTE><ATTRIBUTE_DATA>V-1</ATTRIBUTE_DATA></STIG_DATA><STIG_DATA><VULN_ATTRIBUTE>Severity</VULN_ATTRIBUTE><ATTRIBUTE_DATA>high</ATTRIBUTE_DATA></STIG_DATA><STIG_DATA><VULN_ATTRIBUTE>Rule_Title</VULN_ATTRIBUTE><ATTRIBUTE_DATA>T</ATTRIBUTE_DATA></STIG_DATA><STIG_DATA><VULN_ATTRIBUTE>CCI_REF</VULN_ATTRIBUTE><ATTRIBUTE_DATA>CCI-000382</ATTRIBUTE_DATA></STIG_DATA><STATUS>NotAFinding</STATUS></VULN>' + "</iSTIG></STIGS></CHECKLIST>"
c, o = k("items", put("c.ckl", CKL), "--source", "CKL", "--by", "Ana")
check("a checklist is read, and its verdicts are not believed", c == 0 and "not taken as a test" in o, o)
c, o = k("items", put("c.cklb", json.dumps({"stigs": [{"rules": [{"group_id": "V-9", "rule_title": "T", "severity": "medium", "ccis": ["CCI-000044"], "status": "not_a_finding"}]}]})), "--source", "CKLB", "--by", "Ana")
check("a newer checklist", c == 0 and "not taken as a test" in o, o)

# ---------- 3. exports
R = lambda name, text: K.settings(put(name, text))
check("sshd_config", R("s1", "# c\nPermitRootLogin no\nPort 22\n") == {"PermitRootLogin": "no", "Port": "22"})
check("sysctl and INI", R("s2", "net.ipv4.ip_forward = 0\n[System Access]\nMinimumPasswordLength = 14\n") == {"net.ipv4.ip_forward": "0", "System Access/MinimumPasswordLength": "14"})
check("registry export, with its numbers", R("s3.reg", 'Windows Registry Editor Version 5.00\n[HKLM\\X]\n"SMB1"=dword:0000000a\n').get("HKLM\\X/SMB1") == "10")
check("a registry export in UTF-16", K.settings(put("s4.reg", '[HKLM\\X]\n"A"=dword:00000001\n'.encode("utf-16"))).get("HKLM\\X/A") == "1")
check("a switch configuration", R("s5", "no ip http server\n logging host 10.0.0.1\n") == {"no ip http server": "configured", "logging host 10.0.0.1": "configured"}, R("s5", "no ip http server\n logging host 10.0.0.1\n"))
check("JSON", R("s6.json", '{"a": {"b": true, "c": [1, 2]}}') == {"a/b": "true", "a/c": "1; 2"})
check("an empty export is refused", (lambda: k("read", "X", put("e.txt", "# nothing\n"), "--by", "A")[0])() == 1)
z_ = R("s7", "db_password = Sommer2026xy\nPasswordAuthentication no\napi: token=abcdefgh1234\n")
check("secrets are not kept", "Sommer2026xy" not in str(z_) and "abcdefgh1234" not in str(z_) and z_["db_password"].startswith("hidden:") and z_["PasswordAuthentication"] == "no", z_)
check("a secret in the name of a line is not kept", "PUBLIC7" not in K.clean_name("snmp-server community PUBLIC7 ro"))
m = lambda op, want, have: K.meets({"op": op}, want, have)
check("comparisons", [m("equals", "no", "No"), m("at-most", "4", "5"), m("at-least", "14", "14"), m("between", "2;4", "3"), m("one-of", "a;b", "b"), m("contains", "x;y", "x y"), m("not-contains", "3des", "aes,3des"), m("absent", "", None), m("present", "", None)] == [True, False, True, True, True, True, False, True, False])
check("what is not in the export is not judged", m("equals", "no", None) is None and m("at-most", "4", "many") is None)

# ---------- 4. systems and the baseline
SYS = put("sys.csv", """id,what,sources,set_by,where,control,safety,parts,owner
GW,Gateway of line 1,Own,Ben,production: Line 1,yes,no,Modbus TCP,Ana
SIS,Server of the safety system,Own,Ben,production: Line 1,yes,yes,Safety logic,Ana
OFF,Office print server,Own,Ben,test,no,no,,Ana
""")
c, o = k("systems", SYS, "--by", "Ana")
check("systems", c == 0 and "GW: 6 items, 2 to try first" in o and "OFF: 6 items, 0 to try first" in o and "touches safety" in o, o)
ev = put("log.txt", "what was seen")
check("nobody approves what was not tried", "nobody tried them first" in k("approve", "GW", "--by", "Dana")[1])
for i in ("A2", "A3"):
    k("trial", "GW", i, "--observed", "ran for three days on the test gateway without an alarm", "--evidence", ev, "--by", "Ben")
check("an AI does not approve", k("approve", "GW", "--by", "bot", *AI, "s")[0] == 1)
check("a person approves", k("approve", "GW", "--by", "Dana")[0] == 0)
check("an AI does not choose", k("choose", "GW", "A6", "not-applicable", "--reason", "there is no cabinet at this place", "--by", "bot", *AI, "s")[0] == 1)
check("not applicable needs a reason", k("choose", "GW", "A6", "not-applicable", "--reason", "not needed", "--by", "Dana")[0] == 1)
check("for safety, the qualified person", k("choose", "SIS", "A6", "not-applicable", "--reason", "there is no cabinet at this place", "--by", "Dana")[0] == 1)
check("inherited needs evidence from there", k("choose", "GW", "A6", "inherited", "--reason", "the building owner locks the whole room", "--from", "Building", "--by", "Dana")[0] == 1)
check("and an end", k("choose", "GW", "A6", "inherited", "--reason", "the building owner locks the whole room", "--from", "Building", "--until", day(900), "--evidence", ev, "--by", "Dana")[0] == 1 and k("choose", "GW", "A6", "inherited", "--reason", "the building owner locks the whole room", "--from", "Building", "--until", day(200), "--evidence", ev, "--by", "Dana")[0] == 0)
check("a choice ends the approval", "not approved" in k("status")[1].split("\n")[0])
k("approve", "GW", "--by", "Dana")

# ---------- 5. reading and testing
EXP = "PermitRootLogin no\nMaxAuthTries 6\nCiphers aes256-ctr\nnet.ipv4.ip_forward = 0\n"
c, o = k("read", "GW", put("gw1.conf", EXP), "--taken", day(-5), "--by", "bot", *AI, "s1")
check("a difference is shown", c == 1 and "DIFFERS Own/A2: MaxAuthTries is 6" in o and "1 differs" in o, o)
check("set is not works", "4 set" in o and "works" not in o, o)
TEST = ("--observed", "tried as root from the network, refused three times", "--evidence", ev)
check("who set it does not test it", k("test", "GW", "A1", "pass", *TEST, "--by", "Ben")[0] == 1)
check("a wrong setting cannot pass a test", "Read the setting first" in k("test", "GW", "A2", "pass", *TEST, "--by", "Olga")[1])
check("compliant shows nothing", k("test", "GW", "A1", "pass", "--observed", "Compliant", "--evidence", ev, "--by", "Olga")[0] == 1)
c, o = k("test", "GW", "A1", "pass", *TEST, "--by", "Olga")
check("a test by somebody else shows that it works", c == 0 and "Own/A1: works" in o, o)
c, o = k("test", "GW", "A3", "fail", "--observed", "an old client still connected with 3des", "--evidence", ev, "--by", "Olga")
check("right on paper, and it does not protect", c == 1 and "broken" in o)
check("an older export is refused", k("read", "GW", at("gw1.conf"), "--taken", day(-9), "--by", "Ana")[0] == 1)

# ---------- 6. changes
CH = lambda n, **x: put("ch.csv", "id,systems,setting,what,from,to,made_by,approved_by,approved_on,reason,item\n" + ",".join(str({**{"id": n, "systems": "GW", "setting": "MaxAuthTries", "what": "Fewer tries before a lock", "from": 6, "to": 4, "made_by": "Ben", "approved_by": "Dana", "approved_on": day(-4), "reason": "benchmark", "item": ""}, **x}[h]) for h in ("id", "systems", "setting", "what", "from", "to", "made_by", "approved_by", "approved_on", "reason", "item")) + "\n")
c, o = k("change", CH("MOC-1", approved_by="", approved_on=""), "--by", "Ana")
check("a change brings one list of shared checks", c == 0 and "shared checks" in o and "NOT APPROVED" in o, o)
c, o = k("change", CH("MOC-1"), "--by", "Ana")
check("an approval updates it, and starts nothing again", "updated" in o, o)
c, o = k("checks", "MOC-1")
ids = [ln.split()[0] for ln in o.strip().split("\n")]
check("each check has its skill", ids == [f"MOC-1-{x}" for x in ("APPROVED", "VALUE", "EFFECT", "IO", "USE", "BACK")] and all(s in o for s in ("quality-control:change", "verification:independent", "dynamic-testing:input-output", "validation:intended-use")), o)
check("the test in it is the one of the design rule", "after many wrong tries" in o)
c, o = k("read", "GW", put("gw2.conf", EXP.replace("6", "4", 1)), "--taken", day(-3), "--by", "bot", *AI, "s1")
check("an approved change is recognized", c == 0 and "CHANGED as approved MOC-1" in o, o)
check("and its value check passes by itself", "MOC-1-VALUE  pass" in k("checks", "MOC-1")[1])
c, o = k("read", "GW", put("gw3.conf", EXP.replace("6", "4", 1).replace("PermitRootLogin no", "PermitRootLogin yes")), "--taken", day(-2), "--by", "Ana")
un = re.search(r"UNAPPROVED-\w+", o)
check("a change without an approval is caught", c == 1 and un and "CHANGED WITHOUT APPROVAL" in o, o)
un = un[0]
c, o = k("checks", un)
check("it fails its first check, and asks for the cause", f"{un}-APPROVED  fail" in o and "corrective-action:root-cause" in o, o)
check("what was tested before is open again", "differs 1" in k("status")[1] and "works" not in k("status")[1].split("\n")[0], k("status"))
k("change", CH("MOC-2", setting="PermitRootLogin", what="Back to no root login", **{"from": "yes"}, to="no", approved_on=day(0)), "--by", "Ana")
c, o = k("read", "GW", put("gw4.conf", EXP.replace("6", "4", 1)), "--taken", day(-1), "--by", "Ana")
check("an approval after the change does not count", "was approved on" in o and "after it was already in place" in o, o)
SAFE = put("sis.csv", f"id,systems,setting,what,from,to,made_by,approved_by,approved_on\nMOC-3,SIS,PermitRootLogin,No root login on the safety server,yes,no,Ben,Dana,{day(-1)}\n")
k("read", "SIS", put("sis1.conf", "PermitRootLogin yes\n"), "--taken", day(-3), "--by", "Ana")
c, o = k("change", SAFE, "--by", "Ana")
o = k("checks", "MOC-3")[1]
check("safety brings its own check, and other systems are named", "MOC-3-SAFE" in o and "MOC-3-ALIKE" in o and "GW" in o, o)
YES = ("--observed", "tried it for one hour on the bench", "--evidence", ev)
check("only the functional safety person confirms safety", k("check", "MOC-3-SAFE", "pass", *YES, "--by", "Olga")[0] == 1 and k("check", "MOC-3-SAFE", "pass", *YES, "--by", "Sam", "--role", "functional-safety")[0] == 0)
check("who made it does not check it", k("check", "MOC-3-BACK", "pass", *YES, "--by", "Ben")[0] == 1)
check("an AI does not decide that a check is not needed", k("check", "MOC-3-ALIKE", "not-needed", "--observed", "the others were already compared", "--by", "bot", *AI, "s")[0] == 1)
check("an AI does not confirm interfaces in production", k("check", "MOC-3-IO", "pass", *YES, "--by", "bot", *AI, "s")[0] == 1)

# ---------- 7. one list for all skills
poam("init", "--project", "Invented plant")
c, o = k("share", "--out", at("share"), "--poam", at("poam.db"), "--by", "Ana")
check("shared with every skill and the POA&M", c == 0 and all(f in o for f in ("work-for-verification.csv", "needs-for-validation.csv", "lots-for-quality-control.csv", "requests-for-dynamic-testing.csv", "requests-for-safety.csv", "cases-for-corrective-action.csv", "maintenance-for-quality-control.csv", "change-checks.json")) and "new check" in o, o)
c, o = poam("checks", "--change", "MOC-1")
check("the tracker holds the same checks", "MOC-1-EFFECT" in o and "MOC-1-VALUE  pass" in o, o)
c, o = poam("list")
check("a failed check is on the punch list", un in o, o)
sis = poam("checks", "--change", "MOC-3")[1]
check("the tracker refuses a check by the one who made the change", poam("check", "MOC-3-USE", "pass", *YES, "--by", "Ben")[0] == 1)
check("and an AI that calls a check not needed", poam("check", "MOC-3-USE", "not-needed", "--observed", "nobody uses it at the moment", "--by", "bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")[0] == 1)
c, o = poam("check", "MOC-1-IO", "pass", "--observed", "all 40 points answered in 200 ms on the test gateway", "--evidence", ev, "--by", "Tess")
check("a tester records it once, in the tracker", c == 0, o)
c, o = k("collect", "--poam", at("poam.db"), "--by", "Ana")
check("and the result comes back", "MOC-1-IO: pass, Tess" in o, o)
check("collecting again changes nothing", "nothing new" in k("collect", "--poam", at("poam.db"), "--by", "Ana")[1])

ver("init", "--project", "x")
c, o = ver("collect", "--work", at("share/work-for-verification.csv"))
check("verification reads its part", c == 0 and "MOC-1-EFFECT" in ver("status")[1] + ver("todo")[1] + o, o)
val("init", "--project", "x")
c, o = val("collect", "--needs", at("share/needs-for-validation.csv"))
check("validation reads its part", c == 0, o)
qc("init", "--project", "x"), qc("checklists", "--by", "P"), qc("approve", "--by", "Dana")
c, o = qc("open", at("share/lots-for-quality-control.csv"), "--by", "P")
check("quality control holds the change", c == 0 and "MOC-1-APPROVED" in o, o)
c, o = qc("maintenance", at("share/maintenance-for-quality-control.csv"), "--by", "P")
check("and plans the next reading", c == 0, o)
ca("init", "--project", "x")
c, o = ca("open", at("share/cases-for-corrective-action.csv"), "--by", "P")
check("corrective action opens a case for the change nobody approved", c == 0 and f"{un}-APPROVED" in o, o)


def claims(tool, id_, state, who, res, kind="agent"):
    return put(f"{tool}.json", json.dumps({"tool": tool, "history_problems": [], "claims": [{"id": id_, "state": state, "reviewed_by": who, "checks": [{"id": "1", "results": [{"who": who, "kind": kind, "result": res, "observed": "20 tries, all refused after the fourth"}]}]}]}))


c, o = k("collect", "--verification", claims("independent-verification", "MOC-1-EFFECT", "verified", "Vera", "pass"), "--by", "Ana")
check("the result of verification comes back, and answers for the control", "MOC-1-EFFECT: pass, Vera" in o and "works 1" in k("status")[1], o + k("status")[1])
c, o = k("collect", "--validation", claims("validation", "MOC-1-USE", "failed", "Uma", "fail", "person"), "--by", "Ana")
check("a failure in real use comes back too", "MOC-1-USE: fail, Uma" in o, o)
check("the one who made it cannot pass it through another report", "NOT taken" in k("collect", "--verification", claims("independent-verification", "MOC-1-BACK", "verified", "Ben", "pass"), "--by", "Ana")[1])
check("nor an AI for safety", "NOT taken" in (k("change", put("s2.csv", open(SAFE, encoding="utf-8").read().replace("MOC-3", "MOC-4")), "--by", "Ana"), k("collect", "--verification", claims("independent-verification", "MOC-4-SAFE", "verified", "bot", "pass"), "--by", "Ana"))[1][1])
j = json.load(open(claims("validation", "MOC-1-USE", "failed", "Uma", "fail"), encoding="utf-8")); j["history_problems"] = ["x"]
check("a report with a broken history is refused", k("collect", "--validation", put("bad.json", json.dumps(j)), "--by", "Ana")[0] == 1)
check("a report of another tool is refused", k("collect", "--validation", at("independent-verification.json"), "--by", "Ana")[0] == 1)
qj = put("q.json", json.dumps({"tool": "quality-control", "history_problems": [], "lots": [{"id": "MOC-1-APPROVED", "state": "released", "released": {"by": "Quinn"}}]}))
check("a release by quality control comes back", "MOC-1-APPROVED: pass, Quinn" in k("collect", "--quality", qj, "--by", "Ana")[1])
cj = put("ca.json", json.dumps({"tool": "corrective-action", "history_problems": [], "cases": [{"id": f"{un}-APPROVED", "state": "closed", "closed": {"by": "Cleo"}, "roots": ["R1"], "causes": {"R1": {"cause": "The service account could change it alone"}}}]}))
check("a closed case answers the question for the cause", f"{un}-CAUSE: pass, Cleo" in k("collect", "--corrective", cj, "--by", "Ana")[1])

# ---------- 8. punch list, dashboard, traceability
c, o = k("share", "--out", at("share"), "--poam", at("poam.db"), "--by", "Ana")
check("the new results reach the tracker", "check fail" in o or "fail" in poam("checks", "--change", "MOC-1")[1], o)
c, o = poam("list")
check("MOC-1 is an item since its check failed", "Change MOC-1" in o, o)
pl = re.search(r"(PL-\d+).*Change MOC-1", o)[1]
c, o = poam("show", pl)
check("the item shows the checks of its change", "MOC-1-EFFECT" in o and "FAIL" in o, o)
sys.path.insert(0, os.path.join(ROOT, "Workflow_and_Traceability", "poam-and-traceability", "scripts"))
import tracker     # noqa: E402
db = sqlite3.connect(at("poam.db"))
n = int(pl[3:])
t = tracker.Tracker(at("poam.db"))
t.change(t.item(pl), "Dana", "person", "stated", "approved", status="approved", approver="Dana")
t.change(t.item(pl), "Tess", "person", "stated", "test passed", status="final_review", tester="Tess")
c, o = poam("final", pl, "close", "--by", "Dana", "--reason", "looks good to me now")
check("an item with a failed check cannot close", c == 1 and "MOC-1-USE failed" in o, o)
poam("check", "MOC-1-USE", "pass", "--observed", "two shifts worked with it without trouble", "--evidence", ev, "--by", "Uma")
c, o = poam("final", pl, "close", "--by", "Dana")
check("with an open check, a reason is needed", c == 1 and "nobody has done MOC-1-BACK" in o, o)
poam("check", "MOC-1-BACK", "pass", "--observed", "went back to six tries within one minute", "--evidence", ev, "--by", "Uma")
check("then it closes", poam("final", pl, "close", "--by", "Dana", "--reason", "the new value is in place on line 1")[0] == 0)
check("the history holds every check", "check MOC-1-USE: fail" in poam("history", pl)[1] and "check MOC-1-USE: pass" in poam("history", pl)[1])
check("the tracker's history is whole", poam("audit")[0] == 0, poam("audit")[1])
poam("check", "MOC-1-IO", "fail", "--observed", "two points were late after the restart", "--evidence", ev, "--by", "Tess")
check("a check that fails later opens the item again", re.search(rf"{pl}.*open", poam("list")[1]), poam("list")[1])
check("and the audit still agrees", poam("audit")[0] == 0, poam("audit")[1])
c, o = rep("export", at("exp"))
check("every export is written", c == 0, o)
names = os.listdir(at("exp"))
xl = zipfile.ZipFile(at("exp/" + next(n for n in names if n.endswith(".xlsx"))))
check("Excel has a sheet with the shared checks", "Change checks" in xl.read("xl/workbook.xml").decode() and "MOC-1-EFFECT" in xl.read("xl/worksheets/sheet4.xml").decode())
page = open(at("exp/" + next(n for n in names if n.endswith(".html"))), encoding="utf-8").read()
check("the dashboard shows them", "Checks shared for each change" in page and "MOC-1-EFFECT" in page and '"checks_failed"' in page)
word = zipfile.ZipFile(at("exp/" + next(n for n in names if n.endswith(".docx")))).read("word/document.xml").decode()
check("the punch list in Word names what is open", "Change checks that are open or failed" in word and "MOC-1-IO FAILED" in word)
js = json.load(open(at("exp/" + next(n for n in names if n.endswith(".json"))), encoding="utf-8"))
check("and the data file", any(c["id"] == "MOC-1-EFFECT" for c in js["change_checks"]) and js["metrics"]["checks_failed"] >= 1)
db.execute("UPDATE checks SET state='pass' WHERE id='MOC-1-IO'"); db.commit()
check("a check changed outside the tracker is seen", poam("audit")[0] == 1 and "check MOC-1-IO" in poam("audit")[1])
db.execute("UPDATE checks SET state='fail' WHERE id='MOC-1-IO'"); db.commit(); db.close()

# ---------- 9. the same change again
k("collect", "--poam", at("poam.db"), "--by", "Ana")
c, o = k("change", CH("MOC-1", to=3), "--by", "Ana")
check("another value starts the checks again", "round 2" in o and "MOC-1-EFFECT  open" in k("checks", "MOC-1")[1], o)
k("share", "--out", at("share"), "--poam", at("poam.db"), "--by", "Ana")
check("also in the tracker", "MOC-1-EFFECT  open" in poam("checks", "--change", "MOC-1")[1])
check("old results do not come back", "nothing new" in k("collect", "--poam", at("poam.db"), "--by", "Ana")[1], k("collect", "--poam", at("poam.db"), "--by", "Ana"))

# ---------- 10. report, next, record
c, o = k("report", "--out", at("out"))
page = open(at("out/controls-report.md"), encoding="utf-8").read()
check("open work is said by the exit code", c == 1)
check("report: systems, changes, shared checks, limits", all(x in page for x in ("## The systems", "MOC-1-EFFECT", "**nobody**", "Not tried first", "## Limits", "complete, nothing was changed")), page[:1500])
check("no percentage and no grade", not re.search(r"\d\s?%|\bscore\b|compliance rate", page, re.I))
c, o = k("next", "--handoffs", at("hand"))
check("next skills are named", "MOC-1-EFFECT  ->  verification:independent" in o and "dynamic-testing:input-output (no skill yet, a person takes it)" in o and os.listdir(at("hand")), o)
c, o = k("push", "--poam", at("poam.db"), "--by", "Ana")
check("settings that differ and controls that do not protect are items", "GW" in o and "SIS" in o, o)
k("read", "GW", put("gw9.conf", EXP.replace("6", "4", 1).replace("PermitRootLogin no", "PermitRootLogin yes")), "--by", "Ana")
o = k("push", "--poam", at("poam.db"), "--by", "Ana")[1]
check("a problem is not listed twice", "GW Own/A1: is on the punch list already" in o, o)
check("safety is marked there", any(x["safety"] == "yes" and x["rule"].startswith("KB-") for x in tracker.Tracker(at("poam.db")).items()))
check("the history is whole", k("audit")[0] == 0, k("audit"))
check("no secret is in the record", (k("read", "OFF", put("off.conf", "db_password = Winter2026zz\nPermitRootLogin no\n"), "--by", "Ana"), b"Winter2026zz" not in open(at("k.db"), "rb").read())[1])
put("log.txt", "another result")
check("changed evidence is seen", k("audit")[0] == 1)
db = sqlite3.connect(at("k.db")); db.execute("UPDATE docs SET data=replace(data, 'Dana', 'Dora') WHERE kind='system'"); db.commit(); db.close()
check("a changed record is seen, and nothing is shared from it", "does not match the history" in k("audit")[1] and k("share", "--out", at("s3"), "--by", "Ana")[0] == 1)

# ---------- 11. requirements: technical is tested, partial is supporting evidence, procedural is for people
m_ = lambda *x: run(T, "--db", at("m.db"), "--refs", at("refs"), *x)
mp = lambda *x: other("Workflow_and_Traceability/poam-and-traceability", "tracker.py", "mp.db", *x)
m_("init", "--project", "Invented line")
c, o = m_("items", put("mi.csv", """id,title,setting,op,expected,class,nist,cci,iec,rule,test
B1,Accounts lock after failed logons,MaxAuthTries,at-most,4,medium,AC-7,,CR 1.11,,
B2,Each role has only the rights it needs,AllowGroups,equals,operators,medium,AC-6,,,,
B3,Rules for people who break the policy,,,,low,PS-8,,,,
"""), "--source", "L", "--by", "Ana")
check("an item that no setting can show is said at once", "1 are procedural" in o, o)
check("a procedural item with a setting is refused", m_("items", put("mb.csv", "id,title,setting,op,expected,kind\nB,t,x,equals,1,procedural\n"), "--source", "Bad", "--by", "Ana")[0] == 1)
m_("systems", put("ms.csv", "id,what,sources,set_by,where,control,safety,parts,owner\nT1,Test gateway,L,Ben,test,no,no,,Ana\n"), "--by", "Ana")
for i in ("B1", "B2"):
    m_("trial", "T1", i, "--observed", "ran for three days without an alarm", "--evidence", ev, "--by", "Ben")
c, o = m_("require", put("mr.csv", "standard,requirement,name,class,action,owner,items\nISA/IEC 62443-4-1,SM-4,,,Show who was trained and when,Olga,\nOwn rules,R-7,Two people at the safety key,procedural,Watch one key change,Ana,\n"), "--by", "Ana")
check("a requirement by its ID gets its official name and class", "SM-4 Security expertise: procedural" in o and "R-7 Two people at the safety key: procedural" in o, o)
check("an ID that does not exist is refused", m_("require", put("mr2.csv", "standard,requirement\nISA/IEC 62443-4-2,CR 9.9\n"), "--by", "Ana")[0] == 1 and m_("require", put("mr3.csv", "standard,requirement\nNIST SP 800-53,AC-13\n"), "--by", "Ana")[0] == 1)
check("another standard needs its own official name", m_("require", put("mr4.csv", "standard,requirement,class\nOwn rules,R-8,technical\n"), "--by", "Ana")[0] == 1)
CONF = lambda n, until=200, by=("--by", "Olga"), *more: m_("confirm", n, "--observed", "read the records of all six people", "--evidence", ev, "--until", day(until), *by, *more)
req = lambda: m_("requirements")[1]
line_ = lambda n: next((x for x in req().split("\n") if n in x and "[" in x), "")
check("nothing is shown before a test", "not tested" in line_("AC-7 Attempts") and "MANUAL ACTION" in line_("SM-4"), req())
check("each requirement shows its crosswalk, one by one", all(all(x in o for x in ("crosswalk: ISA/IEC 62443-4-2: CR 1.11 Unsuccessful login attempts", "ISA/IEC 62443-3-3: SR 1.11 Unsuccessful login attempts", "NIST SP 800-53 Rev. 5: AT-3 Role-based Training (procedural)")) for o in [req()]), req())
check("every requirement of 62443 has a closest control, and every name on the crosswalk exists", all(K.W.closest(i, s) for s in (K.W.COMPONENT, K.W.SYSTEM, K.W.LIFECYCLE, K.W.PROGRAM) for i in K.CROSS["names"][s]) and all(i in K.CROSS["names"][K.W.NIST] for d in (K.CROSS["closest"]["numbers"], K.CROSS["closest"][K.W.LIFECYCLE], K.CROSS["closest"][K.W.PROGRAM], K.CROSS["rules"]) for ids in d.values() for i in ids))
check("a partial requirement cannot be confirmed before its test", "the technical part comes first" in CONF("AC-6")[1], CONF("AC-6"))
check("a technical requirement cannot be confirmed at all", "A test shows it" in CONF("CR 1.11")[1])
check("an AI cannot do a manual action", CONF("SM-4", 200, ("--by", "bot", *AI, "s"))[0] == 1)
check("nor without a near end date", CONF("SM-4", 900)[0] == 1 and CONF("SM-4", -1)[0] == 1)
check("nobody tests a procedural item", "no test can show it" in m_("test", "T1", "B3", "pass", "--observed", "asked two people about the rules", "--evidence", ev, "--by", "Olga")[1])
m_("approve", "T1", "--by", "Dana")
m_("read", "T1", put("m1.conf", "MaxAuthTries 4\nAllowGroups operators\n"), "--taken", day(-1), "--by", "Ana")
for i in ("B1", "B2"):
    m_("test", "T1", i, "pass", "--observed", "tried it five times and it was refused", "--evidence", ev, "--by", "Olga")
check("a tested technical requirement is shown", "shown" in line_("CR 1.11") and "shown" in line_("SR 1.11"), req())
check("a tested partial one has only supporting evidence", "supporting evidence" in line_("AC-6"), req())
mp("init", "--project", "Invented line")
c, o = m_("share", "--out", at("ms"), "--poam", at("mp.db"), "--by", "Ana")
rows = list(csv.DictReader(open(at("ms/manual-actions-for-people.csv"), encoding="utf-8-sig")))
check("people get a list, with class, official name and crosswalk", {r["class"] for r in rows} == {"partial", "procedural"} and all(r["requirement"] and r["crosswalk"] for r in rows) and not any("AC-7" in r["requirement"] for r in rows), rows)
c, o = mp("manual")
check("the punch list flags them", f"{len(rows)} manual actions for people" in o and "HUMAN MANUAL ACTION" in o and "SM-4 Security expertise" in o, o)
sm = re.search(r"(PL-\d+).*SM-4", o)[1]
done_ = ("--observed", "read the training records of six people", "--evidence", ev, "--until", day(100))
check("an AI cannot finish one there", mp("manual", sm, *done_, "--by", "bot", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")[0] == 1)
check("a person needs evidence and a date", mp("manual", sm, "--observed", "read the training records of six people", "--by", "Olga")[0] == 1)
check("then it is done", mp("manual", sm, *done_, "--by", "Olga")[0] == 0 and mp("audit")[0] == 0, mp("audit"))
c, o = m_("collect", "--poam", at("mp.db"), "--by", "Ana")
check("the result comes back", "SM-4 Security expertise: confirmed, Olga" in o and "confirmed" in line_("SM-4"), o + req())
check("collected once", "nothing new" in m_("collect", "--poam", at("mp.db"), "--by", "Ana")[1])
m_("share", "--out", at("ms"), "--poam", at("mp.db"), "--by", "Ana")
check("sharing again does not open it", re.search(rf"{sm}.*closed", mp("list", "--status", "closed")[1]), mp("list", "--status", "closed"))
c, o = other("Workflow_and_Traceability/poam-and-traceability", "report.py", "mp.db", "export", at("mexp"))
pg = open(at("mexp/" + next(n for n in os.listdir(at("mexp")) if n.endswith(".html"))), encoding="utf-8").read()
check("the dashboard has them, with the crosswalk", c == 0 and "Human manual actions" in pg and '"manual_actions"' in pg and "Closest in ISA/IEC 62443-4-2: CR 2.1 Authorization enforcement" in pg)
c, o = m_("report", "--out", at("mout"))
page = open(at("mout/controls-report.md"), encoding="utf-8").read()
check("the report keeps the three classes apart", c == 1 and all(x in page for x in ("## Requirements", "### Human manual actions", "| technical | shown |", "| partial | **supporting evidence** |", "| procedural | **manual action** |", "## Crosswalk of the design rules", "CR 1.11 Unsuccessful login attempts")), page[:3000])
for x in json.load(open(at("mout/controls-report.json"), encoding="utf-8"))["requirements"]:
    if x["state"] in ("supporting evidence", "manual action"):
        CONF(x["id"])
CONF("B3", 200, ("--by", "Olga"), "--system", "T1"), CONF("L/B3", 200, ("--by", "Olga"), "--system", "T1")
c, o = m_("requirements")
check("with every test and every manual action, all is shown", c == 0, o)
check("and the report ends without open work", m_("report", "--out", at("mout"))[0] == 0, open(at("mout/controls-report.md"), encoding="utf-8").read()[:2500])
m_("test", "T1", "B2", "fail", "--observed", "a guest could open the menu of operators", "--evidence", ev, "--by", "Olga")
check("a failed test outweighs a confirmation", "FAILS" in line_("AC-6"), req())
old_ = sqlite3.connect(at("mp.db")); old_.execute("UPDATE items SET until='2020-01-01' WHERE id=?", (int(sm[3:]),)); old_.commit(); old_.close()
check("a manual action is due again after its date", re.search(rf"{sm}.*open", mp("list")[1]), mp("list")[1])

print(f"{done - len(failed)}/{done} checks passed")
sys.exit(int(bool(failed)))
