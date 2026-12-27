#!/usr/bin/env python3
"""Checks of the API and application testing skill. Every system, signal and person here is invented. No internet is used, and nothing is connected.

  python3 run_evals.py
"""
import base64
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
S, ROOT = os.path.join(HERE, "..", "scripts"), os.path.join(HERE, "..", "..", "..")
ASSETS = os.path.join(HERE, "..", "assets")
sys.path.insert(0, S)
import apptest as P     # noqa: E402
import plain_yaml as Y     # noqa: E402
import readers as R     # noqa: E402

done, failed, D = 0, [], tempfile.mkdtemp()
at = lambda n: os.path.join(D, n)
AI = ("--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
day = lambda n: (dt.date.today() + dt.timedelta(days=n)).isoformat()


def check(name, good, more=""):
    global done
    done += 1
    if not good:
        failed.append(name)
        print(f"FAIL {name}  {str(more)[:1200]}")


def run(path, *x):
    p_ = subprocess.run([sys.executable, path, *map(str, x)], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p_.returncode, p_.stdout + p_.stderr


def put(name, text):
    os.makedirs(os.path.dirname(at(name)), exist_ok=True)
    with open(at(name), "w", encoding="utf-8") as fh:
        fh.write(text)
    return at(name)


T = os.path.join(S, "apptest.py")
p = lambda *x: run(T, "--db", at("a.db"), *x)
other = lambda topic, script, db, *x: run(os.path.join(ROOT, topic, "scripts", script), "--db", at(db), *x)
found = lambda *f: {(i, t) for ids, _, t in R.look(list(f)).rows for i in ids}
asked = lambda i, word, *f: any(a == i and word in t for a, t in found(*f))

# ---------- 1. the library
L = P.LISTS
SIZE = {"TOP10": 10, "API": 10, "IOT": 10, "OT": 10, "MOBILE": 10, "DESKTOP": 10, "K8S": 10, "DOCKER": 10, "CNAS": 10, "CICD": 10, "NHI": 10, "LOWCODE": 10, "CLIENT": 10, "EMBEDDED": 10, "PROACTIVE": 10, "ASVS": 345, "WSTG": 98, "ISVS": 169, "SCVS": 87, "ISTG": 101, "MASVS": 24}
check("every OWASP list is there, whole", all(len(L[k]["items"]) == n for k, n in SIZE.items()), {k: len(L[k]["items"]) for k in SIZE if len(L[k]["items"]) != SIZE[k]})
check("974 checks of OWASP, and none twice", sum(SIZE.values()) == 974 and len(P.CHECKS) == sum(len(x["items"]) for x in L.values()))
check("each check has an official name, or its section and our words, and a theme and class", all((c.get("name") or c.get("check")) and c["theme"] in P.THEMES and c["cls"] in "TSP" for c in P.CHECKS.values()))
check("known names are the official ones", "API1:2023 Broken Object Level Authorization" in P.library("API1:2023") and "A01:2025 Broken Access Control" in P.library("A01:2025") and "I3 Insecure Ecosystem Interfaces" in P.library("IOT:I3") and "Test HTTP Methods" in P.library("WSTG-CONF-06"))
check("the edition that is not released is marked", L["WSTG-NEXT"]["status"] == "not released" and "not released" in run(T, "lists")[1])
check("each theme says what it does to a plant, where to look, how to try it, and has design rules", all(t["never"] and t["effect"] and t["seen"] and len(t["test"].split()) > 4 and all(r in P.RULES for r in t["rules"]) for t in P.THEMES.values()))
check("no theme is empty", {c["theme"] for c in P.CHECKS.values()} == set(P.THEMES))
check("the crosswalk names IDs with official names", all(x in P.library("ASVS:8.2.1") for x in ("AC-3 Access Enforcement", "CR 2.1 Authorization enforcement", "CWE-862 Missing Authorization")))
check("an ID of both editions of the testing guide means the released one", "Search Engine Discovery" in P.library("WSTG-INFO-01") and "Reconnaissance" in P.library("WSTG-NEXT:WSTG-INFO-01"))
check("each check that goes deeper names a skill of the map", {c["deeper"] for c in P.CHECKS.values() if c.get("deeper")} == {P.DEVICE})
check("firmware, boot, radio and ports go to device testing, and web checks stay", all(P.CHECKS[i].get("deeper") for i in ("ISVS:3.1.1", "ISVS:4.5.4", "ISVS:5.1.1", "ISTG:ISTG-FW[UPDT]-CRYPT-001", "IOT:I10", "EMBEDDED:E1")) and not any(P.CHECKS[i].get("deeper") for i in ("ISTG:ISTG-UI-INPV-002", "ISTG:ISTG-DES-AUTHZ-001", "ISVS:2.1.9", "API:API1:2023", "ASVS:5.2.2")))
known = {a["capability"] for a in json.load(open(os.path.join(ROOT, "interdependencies.json"), encoding="utf-8"))["areas"]} | {x["capability"] for x in json.load(open(os.path.join(ROOT, "interdependencies.json"), encoding="utf-8"))["stack"]}
check("every handoff goes to a skill of the map, and says what comes back or what holds until then", all(h["to"] in known and h["sends"] and (h["takes_back"] or h["file"]) for h in P.HAND["gives"]) and all(h["from"] in known for h in P.HAND["accepts"]))
used = set(re.findall(r"\b((?:ASVS|API|ISVS|K8S|DOCKER|SCVS|CICD|CNAS|NHI|PLANT|OT|WSTG|MASVS|MOBILE):[\w.:-]+)", open(os.path.join(S, "readers.py"), encoding="utf-8").read()))
check("each question of the readers names checks that exist", used <= set(P.CHECKS), used - set(P.CHECKS))

texts = "".join(open(os.path.join(HERE, "..", f), encoding="utf-8").read() for f in ("gaps.json", "SKILL.md", "references/method.md", "references/handoffs.md"))
named = {w for x in re.findall(r"themes? ((?:[A-Z]{3,}(?:, | and | or )?)+)", texts) for w in re.findall(r"[A-Z]{3,}", x)}
check("each theme that the texts name exists", len(named) > 6 and named <= set(P.THEMES), named - set(P.THEMES))

# ---------- 2. what applies
PARTS = "id,what,types,systems,has,consequence,controls,from_outside,feeds,checks,safety,level,built_by,owner\n"
part = lambda **k: dict({"types": ["SAR"], "systems": [], "has": [], "level": 2}, **k)
ids = lambda **k: set(P.applies(part(**k)))
check("only what it has applies", not any(i.startswith(("MOBILE", "K8S", "ISVS", "CICD")) for i in ids(has=["web"])) and any(i.startswith("K8S") for i in ids(has=["kubernetes"])) and "ASVS:4.3.1" in ids(has=["graphql"]) and "ASVS:4.3.1" not in ids(has=["api"]))
check("the level decides", "ASVS:3.7.3" not in ids(has=["web"]) and "ASVS:3.7.3" in ids(has=["web"], level=3) and "ASVS:3.4.3" not in ids(has=["web"], level=1))
one, two = ids(types=["EDR"], systems=["PLC"], has=["firmware"]), ids(types=["NDR"], systems=["PLC"], has=["firmware"])
both = ids(types=["EDR", "NDR"], systems=["PLC"], has=["firmware"])
check("a product with several functions gets the sum, and the way between them", one | two <= both and {f"PLANT:MULTI-{n}" for n in range(1, 7)} <= both - one - two)
check("each system brings its own", all(f"PLANT:{s}-1" in ids(systems=[s]) and f"PLANT:{s}-1" not in ids(systems=["WEB"]) for s in ("SIS", "DCS", "SCADA", "BMS", "HIST", "ENG", "IOT", "PLC", "VIRT")))
check("Wi-Fi brings Wi-Fi, not Zigbee", "ISVS:4.4.2" in ids(types=["EDR"], has=["wifi"]) and "ISVS:4.5.1" not in ids(types=["EDR"], has=["wifi"]))

# ---------- 3. a project
p("init", "--project", "Line 2")
c, o = p("parts", os.path.join(ASSETS, "parts-template.csv"), "--by", "Ana")
check("the template works", c == 0 and "Several functions in one" in o, o)
for bad, why in (("X,x,ABC,,,injury,,,,,,,B,\n", "types"), ("X,x,SAR,XYZ,,injury,,,,,,,B,\n", "systems"), ("X,x,SAR,,teapot,injury,,,,,,,B,\n", "has"), ("X,x,SAR,,,awful,,,,,,,B,\n", "consequence"), ("X,x,SAR,,web,injury,,,NOPE,,,,B,\n", "feeds")):
    c, o = p("parts", put("bad.csv", PARTS + bad), "--by", "Ana")
    check(f"a wrong word in {why} is refused, and nothing is half saved", c == 1 and "X:" not in p("status")[1] and "\nX " not in p("status")[1], o)
c, o = p("ways")
check("ways from outside to control are found, and what the last part does not check", c == 1 and "ADVISOR -> SCADA-SRV -> PLC-10" in o and "The last part does not check: who sent it" in o, o)
run(T, "--db", at("w.db"), "init", "--project", "w"), run(T, "--db", at("w.db"), "parts", put("w.csv", PARTS + "A,web,SAR,,web,small,no,yes,B,,,,Ben,\nB,plc,EDR,PLC,api,injury,yes,no,,,,,Ben,\n"), "--by", "Ana")
check("a way on which nothing is checked is open", "OPEN  A -> B" in run(T, "--db", at("w.db"), "ways")[1])

# ---------- 4. looking into files
BAD, GOOD = os.path.join(ASSETS, "example-api.yaml"), os.path.join(ASSETS, "example-api-corrected.yaml")
f = {(i, t) for ids_, _, t in R.look([BAD]).rows for i in ids_}
for name, i, word in (("plain HTTP", "ASVS:12.2.1", "plain HTTP"), ("a key in the URL", "ASVS:14.2.1", "stands in the URL"), ("a command without a login", "API:API2:2023", "anybody may call it"), ("a command as GET", "ASVS:3.5.3", "sounds like a command"), ("a number without limits", "ASVS:2.2.1", "value has no smallest"), ("a role that the caller sets", "API:API3:2023", "field role"), ("a list without a limit", "API:API4:2023", "no largest value"), ("an object chosen by ID", "API:API1:2023", "unitId chooses"), ("files", "ASVS:5.2.2", "takes files")):
    check(f"API description: {name}", any(a == i and word in t for a, t in f), f)
g = R.look([GOOD]).rows
check("the corrected description leaves only what no description can answer", len(g) == 1 and "chooses an object" in g[0][2], g)
sw = put("s.json", json.dumps({"swagger": "2.0", "host": "a.example", "schemes": ["http"], "basePath": "/v1", "paths": {"/x": {"post": {"parameters": [{"in": "body", "schema": {"type": "object", "properties": {"n": {"type": "integer"}}}}]}}}}))
check("Swagger 2", asked("ASVS:12.2.1", "http://a.example", sw) and asked("ASVS:2.2.1", "number n", sw) and "POST /v1/x" in R.look([sw]).routes)

b64 = lambda x: base64.urlsafe_b64encode(json.dumps(x).encode()).decode().rstrip("=")
OLD = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64({'sub': 'op', 'password': 'x'})}."
FINE = f"{b64({'alg': 'ES256'})}.{b64({'sub': 'op', 'iat': 1, 'exp': 900, 'aud': 'scada'})}.c2lnbmF0dXJl"


def har(url, verb="GET", status=200, req=(), res=(), text="", kind="text/html"):
    return {"request": {"method": verb, "url": url, "headers": [{"name": k, "value": v} for k, v in req]}, "response": {"status": status, "headers": [{"name": k, "value": v} for k, v in [*res, ("Content-Type", kind)]], "content": {"mimeType": kind, "text": text}}}


H = put("bad.har", json.dumps({"log": {"entries": [
    har("https://hmi.example/", res=[("Set-Cookie", "SESSIONID=1"), ("Server", "Apache/2.2.3")]),
    har("http://hmi.example/login?token=abc123456"),
    har("https://hmi.example/api/pump/start", req=[("Authorization", "Bearer " + OLD)], kind="application/json", text='{"password":"abcd1234"}'),
    har("https://hmi.example/api/setpoint", "POST", 500, req=[("Cookie", "SESSIONID=1")], text="Traceback (most recent call last):"),
    har("https://hmi.example/api/x", req=[("Origin", "https://evil.example")], res=[("Access-Control-Allow-Origin", "https://evil.example"), ("Access-Control-Allow-Credentials", "true")])]}}))
f = found(H)
for name, i, word in (("no TLS", "ASVS:12.2.1", "without TLS"), ("a secret in the URL", "ASVS:14.2.1", "token"), ("a cookie for scripts", "ASVS:3.3.4", "SESSIONID"), ("a cookie without Secure", "ASVS:3.3.1", "SESSIONID"), ("the version", "ASVS:13.4.6", "server"), ("no TLS for a year", "ASVS:3.4.1", "Strict-Transport"), ("no content policy, frames", "ASVS:3.4.6", "frame"), ("a token without signature", "ASVS:9.1.2", "without a signature"), ("a token without an end", "ASVS:9.2.1", "no end"), ("a token for anybody", "ASVS:9.2.3", "for whom"), ("a password in an answer", "API:API3:2023", "password"), ("an error that shows the inside", "ASVS:16.5.1", "inside"), ("a change with only a cookie", "ASVS:3.5.1", "foreign page"), ("another origin", "ASVS:3.4.2", "Another origin"), ("a command as GET", "ASVS:3.5.3", "command")):
    check(f"recording: {name}", any(a == i and word in t for a, t in f), f)
check("no token or password is ever printed", not re.search(r"abc123456|abcd1234|eyJ", str(f)))
good = put("good.har", json.dumps({"log": {"entries": [har("https://hmi.example/", res=[("Set-Cookie", "__Host-SESSIONID=1; Secure; HttpOnly; SameSite=Strict; Path=/"), ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"), ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")]),
    har("https://hmi.example/api/tags", req=[("Authorization", "Bearer " + FINE)], res=[("Cache-Control", "no-store")], kind="application/json", text="{}")]}}))
check("a good recording has no questions", not R.look([good]).rows, R.look([good]).rows)
got = R.look([GOOD, put("two.har", json.dumps({"log": {"entries": [har("https://scada.example/api/units/U01/setpoint", "PUT"), har("https://scada.example/api/debug/dump")]}}))]).rows
check("what answers and is not described is named, and what is described is not", [r[1] for r in got if "API:API9:2023" in r[0]] == ["two.har: GET /api/debug/dump"], got)

DOCK = put("Dockerfile", "FROM python\nENV DB_PASSWORD=hunter22\nADD https://x.example/a.tgz /a\nRUN curl https://x.example/i.sh | sh\nCMD [\"a\"]\n")
f = found(DOCK)
check("Dockerfile: root, version, secret, downloads", all(any(i == a and w in t for i, t in f) for a, w in (("DOCKER:D01", "root"), ("DOCKER:D08", "no fixed version"), ("DOCKER:D06", "secret"), ("DOCKER:D08", "without a check"), ("DOCKER:D08", "into a shell"))) and "hunter22" not in str(f), f)
check("Dockerfile: a good one has no questions", not R.look([put("ok/Dockerfile", "FROM python:3.13.1 AS b\nRUN pip install x\nFROM b\nUSER app\nCMD [\"a\"]\n")]).rows)
f = found(put("compose.yml", "services:\n  hmi:\n    image: hmi\n    privileged: true\n    network_mode: host\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n    ports: [\"502:502\"]\n    environment:\n      API_KEY: abcdef123\n"))
check("Compose: host access, ports, secret, limits", all(any(i == a and w in t for i, t in f) for a, w in (("PLANT:VIRT-2", "privileged"), ("DOCKER:D03", "network"), ("DOCKER:D05", "docker.sock"), ("DOCKER:D03", "Port 502"), ("DOCKER:D06", "API_KEY"), ("PLANT:VIRT-1", "No limit"))), f)
KUBE = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: vplc}\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n        - name: c\n          image: vplc:1.2\n          securityContext:\n            privileged: true\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: all}\nrules:\n  - apiGroups: ['*']\n    resources: ['*']\n    verbs: ['*']\n"
f = found(put("k.yaml", KUBE))
check("Kubernetes: host, rights, network, limits", all(any(i == a and w in t for i, t in f) for a, w in (("PLANT:VIRT-2", "privileged"), ("K8S:K01:2025", "hostNetwork"), ("K8S:K02:2025", "*"), ("K8S:K05:2025", "NetworkPolicy"), ("CNAS:CNAS-9", "No limit"))), f)
f = found(put("ci.yml", "on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: x/y@v1\n      - run: echo ${{ github.event.pull_request.title }}\n"))
check("pipeline: strangers, versions, text into a command, rights", {i for i, _ in f} >= {"CICD:CICD-SEC-4", "CICD:CICD-SEC-3", "ASVS:1.2.5", "CICD:CICD-SEC-5"}, f)
f = found(put("mosquitto.conf", "listener 1883\nallow_anonymous true\n"))
check("broker: anybody, no topics, no TLS", {i for i, _ in f} >= {"ISVS:4.2.2", "ISVS:4.1.1"} and len(f) >= 3, f)
f = found(put("site.conf", "server {\n  ssl_protocols TLSv1 TLSv1.2;\n  autoindex on;\n  location / { proxy_pass http://b; }\n}\n"))
check("web server: old TLS, listing, version, rate", {i for i, _ in f} >= {"ASVS:12.1.1", "ASVS:13.4.3", "ASVS:13.4.6", "ASVS:2.4.1"}, f)
f = found(put("bom.json", json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "openssl"}, {"name": "zlib", "version": "1.3", "purl": "pkg:generic/zlib@1.3", "hashes": [1], "licenses": [1]}]})))
check("parts list: version, name, hash, license, ID, time", {i for i, _ in f} >= {"SCVS:5.6", "SCVS:1.7", "SCVS:2.18", "SCVS:2.14", "SCVS:2.3", "SCVS:2.7"}, f)
f = found(put("AndroidManifest.xml", '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:debuggable="true" android:usesCleartextTraffic="true"><activity android:name=".Cmd" android:exported="true"/></application></manifest>'))
check("Android: debug, plain text, open parts", {i for i, _ in f} >= {"MOBILE:M8", "MASVS:MASVS-NETWORK-1", "MASVS:MASVS-PLATFORM-1"}, f)
f = found(put("s.graphql", "type Query {\n  tags: [Tag]\n}\ntype Mutation {\n  setPoint(id: ID!, v: Float): Boolean\n  stop: Boolean @auth(role: OPERATOR)\n}\n"))
check("GraphQL: rules, IDs, lists", any("names no rule" in t and i == "API:API5:2023" for i, t in f) and any(i == "ASVS:4.3.1" for i, _ in f) and not any("stop" in r[1] and "no rule" in r[2] for r in R.look([at("s.graphql")]).rows), f)
f = found(put("a.proto", 'syntax = "proto3";\nservice Pump {\n  rpc StartPump (Req) returns (Res);\n  rpc GetState (Req) returns (Res);\n}\n'))
check("gRPC: calls that sound like commands", any("command" in t for _, t in f) and not any("GetState" in r[1] for r in R.look([at("a.proto")]).rows), f)
f = found(put("m.yaml", "asyncapi: 2.6.0\nservers:\n  b: {url: x, protocol: mqtt}\nchannels:\n  plant/pump/command: {}\n"))
check("messages: no TLS, no login, command channel", {i for i, _ in f} >= {"ISVS:4.1.1", "ISVS:4.2.2", "PLANT:SCADA-4"}, f)
check("a secret in settings is seen and not shown", asked("ASVS:13.3.1", "secret", put("a.env", "DB_PASSWORD=Zx81kkpl9\n")) and "Zx81" not in str(found(at("a.env"))) and not found(put("b.env", "DB_PASSWORD=${DB_PASSWORD}\nTOKEN=<your-token>\n")))
for name, text in (("x.xml", "<!DOCTYPE a [<!ENTITY b SYSTEM 'file:///etc/passwd'>]><a>&b;</a>"), ("x.bin", "\0\1\2"), ("x.yaml", "a: &b 1\nc: *b\n"), ("x.zip.txt2", "?"), ("x.json", "{")):
    try:
        R.look([put(name, text)])
        check(f"{name} is refused", False)
    except R.NotRead:
        check(f"{name} is refused", True)
check("the reader of YAML", Y.load_all("a: 1\nb:\n- x: [1, {c: 'd # e'}]\n  y: |\n    l1\n     l2\n- 'it''s'\nc: \"q: r\"  # no\nd: 08\n---\ne: ~\n") == [{"a": 1, "b": [{"x": [1, {"c": "d # e"}], "y": "l1\n l2"}, "it's"], "c": "q: r", "d": "08"}, {"e": None}])

# ---------- 5. questions, tests and people
c, o = p("look", "OP-WEB", BAD, H, "--by", "Bot", *AI)
check("look keeps its questions", c == 1 and "A pattern is not a defect" in o, o)
fid = re.search(r"^(\w{8})  .*anybody may call it", o, re.M)[1]
check("a question alone makes nothing happen", "happens" not in p("status")[1])
check("who built it does not say that it is fine", p("answer", fid, "fine", "--observed", "looked at it and all good", "--by", "Ben Costa")[0] == 1)
check("yes is not an answer", p("answer", fid, "problem", "--observed", "yes", "--by", "Ana")[0] == 1)
c, o = p("answer", fid, "problem", "--observed", "the call starts the pump without any login on the copy", "--by", "Ana")
check("an answer that says problem counts", c == 0 and "happens" in p("plan", "OP-WEB", "--theme", "LOGIN")[1], o)
c, o = p("look", "OP-WEB", GOOD, "--by", "Ana")
c, o = p("look", "OP-WEB", BAD, "--by", "Ana")
check("the same question is not asked twice", "[problem]" in o, o)
ev = put("ev.txt", "what was seen")
tst = lambda part_, checks, res="pass", *x, by="Olga", where="test: copy", seen="tried it five ways and it was refused": p("test", part_, checks, res, "--observed", seen, "--evidence", ev, "--where", where, "--by", by, *x)
check("a test counts for the checks that it names, and for no others", tst("OP-WEB", "ASVS:3.4.1")[0] == 0 and re.findall(r"^(\S+) +shown  ", p("plan", "OP-WEB", "--theme", "BROWSER")[1], re.M) == ["ASVS:3.4.1"])
check("nobody tests a whole list at once", "at most 25" in tst("OP-WEB", "ASVS:*")[1])
check("who built it does not test it", tst("OP-WEB", "ASVS:3.4.2", by="Ben Costa")[0] == 1)
check("a check that does not apply is refused", "does not apply" in tst("OP-WEB", "K8S:K01:2025")[1])
check("a procedural check cannot be tested", "uses confirm" in tst("OP-WEB", "ASVS:8.1.1")[1])
check("what sends or loads needs an approval, also on a copy", "--approved-by" in tst("OP-WEB", "ASVS:1.2.4")[1] and tst("OP-WEB", "ASVS:1.2.4", "pass", "--approved-by", "Mara Olsen")[0] == 0)
check("nobody approves the own test", "nobody approves" in tst("OP-WEB", "ASVS:1.2.5", "pass", "--approved-by", "Olga")[1])
check("an AI does not test in production", "does not test in production" in tst("OP-WEB", "ASVS:3.4.2", "pass", *AI, by="Bot", where="production")[1])
check("in a running plant nothing is sent, also with an approval", "not done" in tst("OP-WEB", "ASVS:1.2.5", "pass", "--approved-by", "Mara Olsen", where="production")[1])
check("reading in production needs a written approval", tst("OP-WEB", "ASVS:3.4.2", where="production")[0] == 1 and tst("OP-WEB", "ASVS:3.4.2", "pass", "--approved-by", "Mara Olsen", where="production")[0] == 0)
check("a safety system in use is not tested by anybody", "safety system" in tst("SIS-ENG", "ASVS:13.4.3" if "ASVS:13.4.3" in P.applies(dict(part(), systems=["SIS", "ENG"], has=["desktop", "upload"], types=["HDR", "SAR"], level=3)) else "PLANT:SIS-6", "pass", "--approved-by", "Mara Olsen", where="production")[1])
check("an AI does not pass a safety test", "A person records" in tst("SIS-ENG", "PLANT:SIS-6", "pass", *AI, by="Bot")[1] and tst("SIS-ENG", "PLANT:SIS-6", "pass")[0] == 0)
check("a firmware check needs a bench", "device on a bench" in tst("PLC-10", "ISVS:3.4.3", "pass", "--approved-by", "Mara Olsen")[1] and tst("PLC-10", "ISVS:3.4.3", "pass", "--approved-by", "Mara Olsen", where="test: bench 4")[0] == 0)
tst("OP-WEB", "ASVS:3.4.1", "fail", seen="the header was gone after the restart of it")
check("after a failure somebody says what changed", "--fixed" in tst("OP-WEB", "ASVS:3.4.1")[1] and tst("OP-WEB", "ASVS:3.4.1", "pass", "--fixed", "header set in the proxy")[0] == 0)
conf = lambda checks, *x, until=day(90): p("confirm", "OP-WEB", checks, "--observed", "read the list of roles with the owner", "--evidence", ev, "--until", until, "--by", "Ana", *x)
check("a person confirms what no test shows, with an end", conf("ASVS:8.1.1")[0] == 0 and conf("ASVS:8.1.1", until=day(900))[0] == 1 and "technical" in conf("ASVS:3.4.4")[1])
check("an AI does not confirm, choose or approve", conf("ASVS:8.1.1", *AI)[0] == 1 and p("approve", "--by", "Bot", *AI)[0] == 1)
check("a partial check needs its test first", "comes first" in p("confirm", "OP-WEB", "ASVS:6.4.4", "--observed", "asked the team about both parsers", "--evidence", ev, "--until", day(90), "--by", "Ana")[1])
check("not applicable needs a reason, and for safety the right person", p("choose", "OP-WEB", "FILE", "not-applicable", "--reason", "no", "--by", "Ana")[0] == 1 and p("choose", "OP-WEB", "FILE", "not-applicable", "--reason", "the screen takes no files at all", "--by", "Ana")[0] in (0, 1) and p("choose", "SIS-ENG", "FILE", "not-applicable", "--reason", "it takes no files from anybody", "--by", "Ana")[0] == 1)
check("the functional safety person approves", p("approve", "--by", "Ana")[0] == 1 and p("approve", "--by", "Sena", "--role", "functional-safety")[0] == 0)

# ---------- 6. rights
EXP, SEEN = os.path.join(ASSETS, "rights-expected-template.csv"), os.path.join(ASSETS, "rights-seen-template.csv")
c, o = p("rights", "SCADA-SRV", EXP, "--by", "Ana")
check("a table alone tries nothing", c == 1 and "0 tried" in o, o)
c, o = p("rights", "SCADA-SRV", EXP, "--seen", SEEN, "--where", "test: copy", "--by", "Olga", "--approved-by", "Mara Olsen")
check("each function with each role, as it should be", c == 0 and "12 tried, 0 wrong" in o and "API:API1:2023" in p("plan", "SCADA-SRV", "--theme", "OBJECT")[1] and "shown" in p("plan", "SCADA-SRV", "--theme", "OBJECT")[1], o)
wrong = open(SEEN, encoding="utf-8").read().replace("Start pump,viewer,refused", "Start pump,viewer,allowed").replace("another area,operator,refused", "another area,operator,allowed")
c, o = p("rights", "SCADA-SRV", EXP, "--seen", put("seen.csv", wrong), "--where", "test: copy", "--by", "Olga")
check("a viewer who may start a pump, and an operator in a foreign area", c == 1 and "WRONG  viewer may do it, and should not: Start pump" in o and "another area" in o, o)
check("and both are on the list of what happens", "HAPPENS SCADA-SRV [equipment] RIGHT" in p("todo")[1] and "HAPPENS SCADA-SRV [equipment] OBJECT" in p("todo")[1])
c, o = p("rights", "SCADA-SRV", EXP, "--seen", SEEN, "--where", "test: copy", "--by", "Olga")
check("a good result after it needs to say what changed", "--fixed" in o, o)
c, o = p("rights", "BMS-CTL", put("few.csv", "function,role,expected\nOpen damper,operator,yes\nOpen damper,viewer,no\nReset,operator,yes\n"), "--by", "Ana")
check("a table with holes, and without nobody, is not complete", "Nobody asks what a caller without a login may do" in o and "1 pairs have no answer" in o, o)

# ---------- 7. with the other skills
c, o = p("share", "--out", at("share"), "--by", "Ana", "--poam", at("poam.db"))
other("Workflow_and_Traceability/poam-and-traceability", "tracker.py", "poam.db", "init", "--project", "Line 2")
c, o = p("share", "--out", at("share"), "--by", "Ana", "--poam", at("poam.db"))
rd = lambda n: list(csv.DictReader(open(at("share/" + n), encoding="utf-8")))
check("share writes a file for each skill", c == 0 and all(os.path.exists(at("share/" + h["file"])) for h in P.HAND["gives"]) and "POA&M" in o, o)
W_ = rd("work-for-device-testing.csv")
check("work for device testing: firmware, radio and ports, with names, and not what was done on a bench", W_ and all(P.CHECKS[r["check"]]["deeper"] == P.DEVICE for r in W_) and "PLC-10|ISVS:3.4.3" not in {r["id"] for r in W_} and {"PLC-10|ISVS:3.1.1", "PLC-10|ISVS:4.4.2", "CLOUD-GW|IOT:I10"} <= {r["id"] for r in W_})
check("the columns are the ones that the handoff promises", all(set(h["sends"]) <= set(csv.DictReader(open(at("share/" + h["file"]), encoding="utf-8")).fieldnames) for h in P.HAND["gives"]))
c, o = p("collect", "--device", os.path.join(ASSETS, "results-template.csv"), "--by", "Ana")
check("a result of device testing comes back", "PLC-10|ISVS:3.4.3: fail" in o and "HAPPENS PLC-10 [injury] UPDATE: test: bench 4: device-testing:iot" in p("todo")[1], o)
back = "id,result,observed,who,kind,where,evidence,fixed\n"
c, o = p("collect", "--device", put("d.csv", back + "PLC-10|ISVS:3.1.1,pass,tried to boot from a stick and it refused,Vendor A,person,test: bench,x,\nPLC-10|ISVS:3.1.2,pass,ok,Ana,person,test: bench,x,\nPLC-10|NOPE,pass,tried a lot of things here,Ana,person,test: bench,x,\nPLC-10|ISVS:3.4.3,pass,loaded an unsigned image and it was refused,Ana,person,test: bench,x,\nPLC-10|ISVS:4.4.2,pass,a foreign client could not join it,Ana,person,test: shielded room,x,\n"), "--by", "Ana")
check("a result by its builder, without words, unknown, or after a failure without a change is not taken", o.count("NOT taken") == 4 and "ISVS:4.4.2: pass" in o, o)
check("and the same result is not taken twice", "4.4.2" not in p("collect", "--device", at("d.csv"), "--by", "Ana")[1])
run(os.path.join(ROOT, "Engineering_References/plc-logic-engineering/scripts/never_list.py"), "--db", at("n.db"), "init", "--project", "Line 2")
c, o = run(os.path.join(ROOT, "Engineering_References/plc-logic-engineering/scripts/never_list.py"), "--db", at("n.db"), "elements", at("share/elements-for-plc-logic.csv"), "--by", "Ana")
check("the never list of the PLC skill reads the parts on a way to control", c == 0 and "PLC-10:" in o and "ADVISOR:" in o, o)
c, o = run(os.path.join(ROOT, "Engineering_References/plc-logic-engineering/scripts/never_list.py"), "--db", at("n.db"), "chain")
check("and follows the same ways", "ADVISOR -> SCADA-SRV -> PLC-10" in o, o)
check("an assistant goes to both AI skills", {r["skill"] for r in rd("work-for-ai-testing.csv")} == {"ai-testing:models", "ai-testing:agents"})
other("Verification_and_Validation/independent-verification", "verify.py", "v.db", "init", "--project", "Line 2")
c, o = other("Verification_and_Validation/independent-verification", "verify.py", "v.db", "collect", "--work", at("share/work-for-verification.csv"))
check("the verification skill reads the work", c == 0, o[-600:])
claims = lambda i, st, who, res, kind="person": put("vr.json", json.dumps({"tool": "independent-verification", "history_problems": [], "claims": [{"id": i, "state": st, "reviewed_by": who, "checks": [{"id": "1", "results": [{"who": who, "kind": kind, "result": res, "observed": "tried it ten times, it never came"}]}]}]}))
back_ = lambda *x: p("collect", "--verification", claims(*x), "--by", "Ana")[1]
check("a result of verification comes back, and not from the builder, an AI for safety, or over a failure", "ASVS:3.5.4: pass, Vera" in back_("OP-WEB|ASVS:3.5.4", "verified", "Vera", "pass") and "NOT taken" in back_("OP-WEB|ASVS:3.5.5", "verified", "Ben Costa", "pass") and "NOT taken" in back_("SIS-ENG|PLANT:SIS-5", "verified", "bot", "pass", "agent") and "made to happen before" in back_("PLC-10|ISVS:3.4.3", "verified", "Vera", "pass"))
check("results of AI testing come back to the part that the model uses", "ADVISOR" in p("collect", "--ai", put("ai.csv", back + "ADVISOR|AI-1,fail,the answer went into the query as it was,Ana,person,test: copy,x,\n"), "--by", "Ana")[1] and "HAPPENS ADVISOR" in p("todo")[1])
check("a result without a proper place is not taken", "NOT taken. where begins" in p("collect", "--device", put("d2.csv", back + "PLC-10|ISVS:3.1.3,pass,tried to boot from a stick there,Ana,person,somewhere,x,\n"), "--by", "Ana")[1])
check("what happened cannot be called not applicable", p("choose", "PLC-10", "ISVS:3.4.3", "not-applicable", "--reason", "nobody would ever do this here", "--by", "Dana")[0] == 1)
pl = re.search(r"(PL-\d+).*OP-WEB: v5\.0\.0-6\.1\.1", other("Workflow_and_Traceability/poam-and-traceability", "tracker.py", "poam.db", "manual")[1])
check("manual actions are on the POA&M", bool(pl))
other("Workflow_and_Traceability/poam-and-traceability", "tracker.py", "poam.db", "manual", pl[1] if pl else "x", "--observed", "went through the login rules with the owner", "--evidence", ev, "--until", day(100), "--by", "Olga")
check("and a manual action from the punch list comes back", "ASVS:6.1.1: confirmed, Olga" in p("collect", "--poam", at("poam.db"), "--by", "Ana")[1])
other("Quality_and_Improvement/corrective-action", "capa.py", "c.db", "init", "--project", "Line 2")
check("cases for corrective action name the crosswalk", rd("cases-for-corrective-action.csv") and all(r["crosswalk"] and r["severity"] for r in rd("cases-for-corrective-action.csv")))
check("manual actions are flagged for people, with ID and name", all(r["class"] in ("procedural", "partial") and len(r["requirement"].split()) > 1 for r in rd("manual-actions-for-people.csv")))
c, o = p("push", "--poam", at("poam.db"), "--by", "Ana")
check("what happens goes to the POA&M, once for each problem and not for each standard", c == 0 and "PLC-10" in o and "Start pump" in o and o.count("Start pump") == 1, o)
check("again, nothing is doubled", len(p("push", "--poam", at("poam.db"), "--by", "Ana")[1].splitlines()) == len(o.splitlines()))
run(T, "--db", at("w.db"), "push", "--poam", at("poam.db"), "--by", "Ana")
c, o = p("next", "--handoffs", at("hand"))
check("next names each skill, also those that do not exist", "device-testing:iot" in o and "engineering-check:plc-logic (plc-logic-engineering)" in o and "ai-testing:agents" in o and "corrective-action:root-cause" in o and os.listdir(at("hand")), o)

# ---------- 8. the report, and a record that cannot be bent
c, o = p("report", "--out", at("rep"))
page = open(at("rep/application-report.md"), encoding="utf-8").read()
check("the report begins with what happens, and gives no percentage", c == 1 and page.index("## It happens") < page.index("## Ways from outside to control") < page.index("## Every part") and "%" not in page and "but may" in page, page[:900])
check("it names lists with edition and license, and what other skills do", "OWASP Application Security Verification Standard | 5.0.0" in page and "CC BY-SA 4.0" in page and "device-testing:iot" in page)
js = json.load(open(at("rep/application-report.json"), encoding="utf-8"))
check("the same for machines", js["tool"] == P.TOOL and js["count"]["happens"] > 0 and js["ways"] and not js["history_problems"])
p("parts", put("chg.csv", open(os.path.join(ASSETS, "parts-template.csv"), encoding="utf-8").read().replace("web;api;websocket;token,", "web;api;websocket;token;graphql,")), "--by", "Ana")
check("a changed part starts again, and the approval ends", not re.search(r"^\S+ +shown  ", p("plan", "OP-WEB", "--theme", "BROWSER")[1], re.M) and "approved: no" in p("status")[1])
check("the history is whole", p("audit")[0] == 0, p("audit")[1])
put("ev.txt", "something else")
check("changed evidence is seen", "changed after it was recorded" in p("audit")[1])
db = sqlite3.connect(at("a.db")); db.execute("UPDATE docs SET data=replace(data, 'fail', 'pass') WHERE kind='cell'"); db.commit(); db.close()
check("a changed record is seen, and nothing is shared from it", "does not match the history" in p("audit")[1] and p("share", "--out", at("s2"), "--by", "Ana")[0] == 1)
check("nothing here opens a connection", not re.search(r"^\s*(import|from)\s+(socket|http|urllib|requests|ssl|ftplib|telnetlib|asyncio|paramiko)\b", "".join(open(os.path.join(S, f), encoding="utf-8").read() for f in os.listdir(S) if f.endswith(".py")), re.M))

print(f"{done - len(failed)}/{done} checks passed")
sys.exit(int(bool(failed)))
