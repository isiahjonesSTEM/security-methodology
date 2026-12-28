#!/usr/bin/env python3
"""Checks of the dynamic testing skill. A simulated bench runs on this computer, and the tool really connects to it. Every plant, name and value is invented. No internet is used.

  python3 run_evals.py
"""
import csv
import datetime as dt
import glob
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL, ROOT = os.path.join(HERE, ".."), os.path.join(HERE, "..", "..", "..")
TOOL = os.path.join(SKILL, "scripts", "dyn.py")
sys.path[:0] = [os.path.join(SKILL, "scripts"), os.path.join(SKILL, "test_kit")]
import dyn as D                 # noqa: E402
import links as K               # noqa: E402
import practice_bench as B      # noqa: E402

ok = bad = 0
ME = ("--by", "Test bot", "--agent", "--model", "Model A 1", "--session", "s1", "--why", "It is my part of the plan")
ANA, DANA, KIM, MIA, SAM = (("--by", n) for n in ("Ana Ruiz", "Dana Lee", "Kim Novak", "Mia Brandt", "Sam Ortiz"))
at = lambda h: (dt.datetime.now() + dt.timedelta(hours=h)).strftime("%Y-%m-%d %H:%M")
day = lambda n: (dt.date.today() + dt.timedelta(days=n)).isoformat()
SECRETS = {"DYN_SECRET_OPERATOR": "operator-secret", "DYN_SECRET_VIEWER": "viewer-secret"}


def expect(name, good, detail=""):
    global ok, bad
    if good:
        ok += 1
    else:
        bad += 1
        print(f"FAIL {name}\n     {str(detail)[-1500:]}")


def P(*a, **more):
    env = {**{k: v for k, v in os.environ.items() if not k.startswith(("ACTOR_", "DYN_"))}, **SECRETS, **more}
    return subprocess.run([sys.executable, *map(str, a)], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)


class Lab:
    """The example tables on a bench of its own."""

    def __init__(self, d, faults=(), ready=True, mode="B", safety="no", place="spare", classes="write"):
        self.d, self.db, self.n = d, os.path.join(d, "d.db"), 0
        self.bench, self.ports, self.stop = B.start(faults)
        self.ev = self.file("evidence.txt", "seen")
        self.good("init", "--project", "Example")
        for k in ("people", "devices", "links", "interfaces", "fields", "roles", "points", "plant", "cases", "leftovers", "orders"):
            t = open(os.path.join(SKILL, "assets", f"{k}-example.csv"), encoding="utf-8").read()
            for a, b in zip(("15020", "15021", "18080"), self.ports):
                t = t.replace(a, str(b))
            t = t.replace("2027-03-01 08:00", at(-1)).replace("2027-03-31 18:00", at(48)).replace("CTRL;BOX;APP,B,write", f"CTRL;BOX;APP,{mode},{classes}")
            if k == "devices":
                t = t.replace("cooling line,spare,", f"cooling line,{place},").replace("2.1,2.1,,no", f"2.1,2.1,,{safety}")
            self.good("load", k, self.file(f"{k}.csv", t), *DANA)
        self.good("make", *DANA)
        if ready:
            self.prepare()

    def prepare(self):
        w = self.world()
        for d in w.devices:
            for k in D.proofs_for(w, d, w.orders["O-1"]["classes"]):
                if D.proven(w, d, k):
                    self.prove(d, k)
        self.sign()

    def sign(self, o="O-1"):
        for r in D.signers(self.world(), o):
            self.run("sign", o, "--role", r, "--reason", "Device is free, and the bench is ready", *{"owner": ANA, "leader": DANA, "functional-safety": SAM}[r])
        self.good("present", o, *DANA)

    def file(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        return p

    def table(self, kind, *rows, who=DANA):
        self.n += 1
        p = os.path.join(self.d, f"t{self.n}.csv")
        with open(p, "w", encoding="utf-8", newline="") as fh:
            c = csv.DictWriter(fh, " ".join(D.FIELDS[kind]).split())
            c.writeheader(), c.writerows(rows)
        return "load", kind, p, *who

    def row(self, kind, i, **more):
        """A row that is there, with changes."""
        x = dict(self.world().v.get(D.ONE[kind], i))
        x = {k: ";".join(y) if isinstance(y, list) else "" if y is None or y == "?" else y for k, y in x.items() if k in " ".join(D.FIELDS[kind]).split()}
        return self.table(kind, dict(x, **more))

    def run(self, *a, **env):
        r = P(TOOL, "--db", self.db, *a, **env)
        return r.returncode, (r.stdout + r.stderr).strip()

    def good(self, *a):
        c, o = self.run(*a)
        expect(f"works: {' '.join(map(str, a))[:90]}", c == 0, o)
        return o

    def no(self, name, *a, says=""):
        c, o = self.run(*a)
        expect(name, c == 1 and says in o, o)
        return o

    def world(self):
        return D.World(D.Record(self.db))

    def state(self, c):
        return self.world().state(c)[0]

    def rules(self, about=None):
        return {x["rule"] for x in D.findings(self.world()) if about in (None, x["about"]) and not x["decision"]}

    def prove(self, d, what, way="tried"):
        return self.good("prove", d, what, "--way", way, "--observed", "Tried it here at the bench", "--evidence", self.ev, *(("--until", day(1)) if what == "cover" else ()), *(ANA if what in ("released", "cover", "permission", "replaceable") else DANA))


def language(_):
    ln = {"N": {"device": "X", "kind": "modbus-tcp"}, "B": {"device": "Y", "kind": "modbus-tcp"}}
    x = D.parse("write holding 1 2 ;; wait 0.5 ;; repeat 5 every 0.1: B> read input 3 ;; together 3: repeat 2: as viewer: N> read coil 1 ;; reopen", ln, "X")
    expect("steps are read", [y["do"] for y in x] == ["send", "wait", "send", "send", "reopen"] and x[0]["link"] == "N" and x[2]["link"] == "B" and x[2]["times"] == 5 and x[2]["every"] == 0.1 and x[3]["side"] == 3 and x[3]["times"] == 2 and x[3]["role"] == "viewer", x)
    a = lambda got="answer", value=None, status=None, text="", ms=5.0, **k: dict(K.answer(got, value, status, text), ms=ms, **k)
    for want, ans, good in (("accepted", a(), 1), ("accepted", a("refused"), 0), ("refused", a("refused"), 1), ("refused", a("silent"), 0), ("silent", a("silent"), 1), ("55", a(value=55), 1), ("55", a(value=55.1), 0), ("10..20", a(value=15), 1), ("-5..-1", a(value=-3), 1), ("10..20", a(value="15"), 0), ("status 400..422", a("refused", status=404), 1), ("status 400", a("refused", status=404), 0),
                            ("within 10 ms", a(), 1), ("within 2 ms", a(), 0), ("within 10 ms", a("silent"), 0), ('contains "a, b"', a(text="x a, b"), 1), ("lacks x", a(text="x"), 0), ("value a.b=3", a(value={"a": {"b": 3}}), 1), ("value a.b=3", a(value={"a": 1}), 0), ("value s=on", a(value={"s": "on"}), 1), ("not 5", a(value=6), 1), ("not 5", a(value=5), 0), ("answers 90%", a(share=0.95), 1), ("answers 99%", a(share=0.95), 0)):
        expect(f"{want} with {ans['got']} {ans['value']}", (D.meets(D.wants(want)[0], ans) is None) == bool(good), D.meets(want, ans))
    expect("unchanged needs a look before", D.meets("unchanged", a(value=1), a(value=1)) is None and D.meets("unchanged", a(value=2), a(value=1)) and D.meets("unchanged", a(value=1)))
    expect("no answer is not unchanged", D.meets("unchanged", a("silent"), a("silent")))
    for t in ("perhaps", "value", "around 5"):
        try:
            D.wants(t)
            expect(f"{t!r} is refused", False)
        except D.Refused:
            expect(f"{t!r} is refused", True)
    v = D.values({"kind": "register", "min": 0, "max": 100, "step": None})
    expect("a register is tried at, below and above its limits", {(x[2], x[1]) for x in v} >= {(0, True), (100, True), (-1, False), (101, False), (65535, False)} and len({x[2] for x in v}) == len(v), v)
    v = D.values({"kind": "number", "min": 1.5, "max": 2.5, "step": 0.1})
    expect("numbers also get wrong types", {(1.4, False), (2.6, False), (0, False)} <= {(x[2], x[1]) for x in v} and any(x[0] == "type" for x in v))


def connections(d):
    """Every kind of link against something that answers."""
    for h in ("8.8.8.8", "example.com", "224.0.0.1", "0.0.0.0", "10.0.0.255", "255.255.255.255", "2001:4860:4860::8888"):
        try:
            K.host_ok(h)
            expect(f"{h} is refused", False)
        except K.Wrong:
            expect(f"{h} is refused", True)
    expect("lab addresses are fine", K.host_ok("192.168.1.10") and K.host_ok("127.0.0.1") and K.host_ok("fe80::1"))
    b, ports, stop = B.start(("slow",))
    m = K.make("modbus-tcp", f"127.0.0.1:{ports[0]} unit=1")
    expect("Modbus reads", m.send("read holding 100 2")["value"] == [4711, 21])
    expect("Modbus writes", m.send("write holding 10 33")["got"] == "answer" and b.sp == 33)
    x = m.send("write holding 10 200")
    expect("an exception is a refusal, with its number and name", x["got"] == "refused" and x["status"] == 3 and "illegal value" in x["text"], x)
    expect("reading only reads", m.needs("read holding 1") == "read" and m.needs("write coil 1 on") == "write" and m.needs("raw 0300010001") == "write")
    expect("raw bytes go out as they are", m.send("raw 0300640001")["text"].startswith("0302"))
    for t in ("unit=0", ):
        try:
            K.make("modbus-tcp", f"127.0.0.1:502 {t}")
            expect("a broadcast is refused", False)
        except K.Wrong:
            expect("a broadcast is refused", True)
    expect("floats in both orders", K.pdu("write holding 1 1.5 as float")[0][-4:] == bytes.fromhex("3fc00000") and K.pdu("write holding 1 1.5 as swapped")[0][-4:] == bytes.fromhex("00003fc0") and K.reading("holding", 2, "float", bytes.fromhex("3fc00000")) == 1.5 and K.reading("holding", 1, "signed", b"\xff\xfe") == -2)
    m.close()
    h = K.make("http", f"http://127.0.0.1:{ports[2]}")
    expect("HTTP gives an object", h.send("GET /id")["value"] == {"serial": "APP-7", "version": "3.0"} and h.send("GET /nothing")["got"] == "refused")
    expect("a secret goes into its header", h.send("POST /start?order=a", "operator-secret")["got"] == "answer" and h.send("POST /start?order=b")["status"] == 401)
    ws = K.make("websocket", f"ws://127.0.0.1:{ports[2]}/live")
    expect("WebSocket answers, twice on one connection", ws.send("text rate")["text"] == "rate 5" and ws.send("text else")["text"] == "unknown")
    ws.close()
    t = K.make("tcp", f"127.0.0.1:{ports[2]}")
    expect("plain TCP with escapes", "APP-7" in t.send("text GET /id HTTP/1.0\\r\\n\\r\\n")["text"])
    t.close()
    stop()
    expect("nobody there is lost, and no refusal", K.make("modbus-tcp", f"127.0.0.1:{ports[0]}").send("read holding 1")["got"] == "lost")
    import socket
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))

    def echo():
        for _ in range(2):
            x, a = u.recvfrom(100)
            if x != b"quiet":
                u.sendto(x[::-1], a)
    threading.Thread(target=echo, daemon=True).start()
    q = K.make("udp", f"127.0.0.1:{u.getsockname()[1]}", 0.3)
    expect("UDP answers", q.send("hex 6162")["text"] == "ba")
    expect("and silence is silence", q.send("text quiet")["got"] == "silent")
    if os.name == "posix":
        import pty
        import select
        import tty
        a, s = pty.openpty()
        tty.setraw(a), tty.setraw(s)

        def slave():
            f, got = B.modbus(B.Bench(), False), b""
            f = type("X", (), {"answer": f.answer})()
            while True:
                if not select.select([a], [], [], 3)[0]:
                    return
                got += os.read(a, 100)
                if len(got) >= 8 and K.crc(got[:-2]) == got[-2:]:
                    if got[0] == 1:
                        r = b"\x01" + f.answer(got[1:-2])
                        os.write(a, r + K.crc(r))
                    elif got[0] == 2:
                        os.write(a, b"\x02\x03\x02\x00\x01\x00\x00")
                    got = b""
        threading.Thread(target=slave, daemon=True).start()
        r = K.make("modbus-rtu", f"{os.ttyname(s)} 19200 8N1 unit=1", 0.5)
        x = r.send("read holding 100")
        expect("Modbus RTU over a serial port", x["value"] == 4711, x)
        expect("a refusal over serial", r.send("write holding 10 500")["got"] == "refused")
        r.close()
        x = K.make("modbus-rtu", f"{os.ttyname(s)} 19200 8N1 unit=2", 0.5).send("read holding 100")
        expect("a damaged answer is no answer", x["got"] == "lost" and "damaged" in x["text"], x)
        x = K.make("modbus-rtu", f"{os.ttyname(s)} 19200 8N1 unit=3", 0.3).send("read holding 100")
        expect("a missing unit is silent", x["got"] == "silent", x)
    db = os.path.join(d, "x.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE t(a INTEGER CHECK(a<10))"), c.execute("INSERT INTO t VALUES(5)"), c.commit(), c.close()
    s = K.make("sqlite", db)
    expect("a database reads, writes and refuses", s.send("SELECT a FROM t")["value"] == 5 and s.send("INSERT INTO t VALUES(50)")["got"] == "refused" and s.send("UPDATE t SET a=6")["got"] == "answer" and s.send("SELECT a FROM t")["value"] == 6)
    expect("SELECT is reading, and the rest is not", s.needs(" select 1") == "read" and s.needs("DELETE FROM t") == "write" and s.needs("WITH x AS (SELECT 1) DELETE FROM t") == "write")
    p = os.path.join(d, "f.txt")
    open(p, "w").write("12.5")
    f = K.make("file", p)
    expect("a file is read, written and cut", f.send("read")["value"] == 12.5 and f.send("append 3")["got"] == "answer" and f.send("cut 2")["got"] == "answer" and f.send("read")["value"] == 12)
    srv = K.make("tool-server", f'"{sys.executable}" "{os.path.join(SKILL, "test_kit", "practice_bench.py")}" --tool-server', 5)
    x = [srv.send(t) for t in ("list", 'call set_level {"level": 12}', 'call set_level {"level": 99}', "call read_level {}")]
    srv.close()
    expect("a tool server for AI agents", x[0]["value"] == ["read_level", "set_level"] and x[1]["value"] == 12 and x[2]["got"] == "refused" and x[3]["value"] == 12, x)
    own = os.path.join(d, "mytool.py")
    open(own, "w").write("import sys,json,os\nx=sys.argv[1]\nprint('hello')\nif x=='json': print(json.dumps({'got':'silent'}))\nif x=='secret': print(os.environ.get('DYN_SECRET','none'), len([k for k in os.environ if k.startswith('DYN_SECRET_')]))\nif x=='number': print(42)\nsys.exit({'no':1,'broken':7}.get(x,0))\n")
    os.environ["DYN_SECRET_VIEWER"] = "x"
    y = K.make("tool", f'"{sys.executable}" "{own}" {{step}}', 5)
    x = [y.send(t, "abc" if t == "secret" else None) for t in ("number", "no", "broken", "json", "secret")]
    del os.environ["DYN_SECRET_VIEWER"]
    expect("any tool of the user is a link: number, refused, broken, own words", x[0]["value"] == 42 and [z["got"] for z in x[1:4]] == ["refused", "lost", "silent"], x)
    expect("it gets only the secret of its step", x[4]["text"].endswith("abc 0"), x[4])
    z = K.make("tool", f'"{sys.executable}" -c "import sys;print(sys.argv[1])" {{step}}', 5).send("1; echo hacked")
    expect("a step is one argument, and never a command", z["text"] == "1; echo hacked", z)


def gates(d):
    p = Lab(d, ready=False)
    try:
        c, o = p.run("run", "O-1", *ME)
        expect("nothing runs without signature, presence and proofs", c == 1 and all(t in o for t in ("owner has not signed", "stands at the device", "separated", "stop: A person cut it off", "saved")) and not p.bench.seen, o)
        for a in (("sign", "O-1", "--role", "owner", "--reason", "It is my job today"), ("present", "O-1"), ("prove", "CTRL", "separated", "--way", "tried", "--observed", "No answer from there to here", "--evidence", p.ev), ("go", "--reason", "It is fine again now"), ("resume", "CTRL", "--observed", "It is up and running again", "--evidence", p.ev), ("look", "LOST-1", "seen", "--observed", "The lamp was on there", "--evidence", p.ev), ("close", "PLC-14", "--looked", "PLC-14", "--reason", "All of it holds"), ("back", "CTRL", "--next", "stock", "--observed", "Program compared with the saved one", "--evidence", p.ev), ("decide", "CTRL", "LASTONE", "--reason", "Another one comes next week", "--evidence", p.ev, "--until", day(5), "--role", "owner"), ("agree", "DYN-01")):
            p.no(f"an AI does not use {a[0]}", *a, *ME, says="only a person")
        p.no("an AI says who it is and why", "stop", "--reason", "x", "--by", "Bot", "--agent")
        p.no("only the owner signs as owner", "sign", "O-1", "--role", "owner", "--reason", "It is my job today", *KIM, says="not on the list")
        p.run("sign", "O-1", "--role", "owner", "--reason", "Free this week only", *ANA)
        p.good(*p.table("people", dict(who="Ana Ruiz", role="leader")))
        p.no("one person is not two", "sign", "O-1", "--role", "leader", "--reason", "Free this week only", *ANA, says="two people")
        p.prepare()
        expect("with all of it, nothing stops the order", p.run("check", "O-1")[0] == 0, p.run("check", "O-1")[1])
        p.good("prove", "CTRL", "separated", "--way", "paper", "--observed", "It is on the network drawing", "--evidence", p.ev, *DANA)
        c, o = p.run("run", "O-1", *ME)
        expect("paper stops the run, and is always a finding", c == 1 and "paper only" in o and "LIVE" in p.rules("CTRL"), o)
        p.prove("CTRL", "separated")
        p.good(*p.row("orders", "O-1", per_second=900))
        c, o = p.run("run", "O-1", *ME)
        expect("a changed order needs new signatures", c == 1 and "as it is now" in o, o)
        p.sign()
        for name, kind, row, says in (
                ("a device in running production", "devices", dict(id="X", what="Main controller", place="production", owner="Ana Ruiz", model="PC-200"), "never tests running production"),
                ("an address of the plant", "links", dict(id="X", device="CTRL", kind="modbus-tcp", address="192.168.10.20:502 unit=1"), "ADDRESS"),
                ("a public address", "links", dict(id="X", device="APP", kind="http", address="http://93.184.216.34"), "no single private address"),
                ("a name instead of an address", "links", dict(id="X", device="APP", kind="http", address="http://plc.example"), "not a name"),
                ("a tool that hides what it reaches", "links", dict(id="X", device="CTRL", kind="tool", address="mytool {step}"), "name the address"),
                ("looking that changes something", "cases", dict(id="X", device="CTRL", steps="CTRL-NET> read holding 10", expect="accepted", watch="CTRL-NET> write holding 10 5 => accepted"), "must not change"),
                ("an order without end", "orders", dict(id="X", what="All", devices="CTRL", mode="C", classes="read", stop="Red", cutoff="Red switch at the bench", back="Load the saved program", **{"from": at(0), "until": at(24 * 400)}), "three months"),
                ("a wrong mode", "orders", dict(id="X", what="All", devices="CTRL", mode="D", classes="read", stop="Red", cutoff="Red switch at the bench", back="Load the saved program", **{"from": at(0), "until": at(4)}), "mode is one of")):
            p.no(f"{name} is refused", *p.table(kind, row), says=says)
        p.good(*p.table("cases", dict(id="W-1", device="CTRL", steps="CTRL-NET> write holding 10 5", expect="accepted", **{"class": "read"})))
        expect("a step that writes is never called reading", p.world().cases["W-1"]["class"] == "write")
        p.good(*p.table("cases", dict(id="R-1", device="CTRL", steps="CTRL-NET> write holding 10 6", expect="accepted", about="power", **{"class": "risky"})))
        p.no("a class that the order does not have", "run", "O-1", "--case", "R-1", *ME, says="risky")
        p.good(*p.table("cases", dict(id="I-1", device="CTRL", steps="CTRL-NET> write holding 10 101", expect="refused", about="type", **{"class": "intrusive"})))
        p.no("an intrusive case needs the intrusive class in the order", "run", "O-1", "--case", "I-1", *ME, says="intrusive")
        p.no("a case that does not belong to it", "run", "O-1", "--case", "NO", *ME, says="ORDER")
        n = len(p.bench.seen)
        p.sign()
        c, o = p.run("run", "O-1", "--case", "START:as-viewer", *ME, DYN_SECRET_VIEWER="")
        expect("a missing secret is asked from a person", c == 1 and "DYN_SECRET_VIEWER" in o, o)
        p.good("stop", "--reason", "Smoke at the bench", *ME)
        p.no("after a stop, nothing runs", "run", "O-1", *ME, says="stopped")
        p.good("go", "--reason", "It was only dust there", *DANA)
        p.good(*p.row("devices", "CTRL", outputs="real"))
        c, o = p.run("run", "O-1", *ME)
        expect("real outputs stop the run until a named person authorizes them", c == 1 and "REAL" in o and "REAL" in p.rules("CTRL"), o)
        p.no("the leader cannot authorize real effects", "decide", "CTRL", "REAL", "--reason", "Wired to a lamp", "--evidence", p.ev, "--until", day(30), *DANA, "--role", "owner", says="list of people")
        p.good("decide", "CTRL", "REAL", "--reason", "Outputs go to a lamp and a load box on the bench", "--evidence", p.ev, "--until", day(30), *ANA, "--role", "owner")
        expect("once the owner authorizes real effects, it is no longer a finding", "REAL" not in p.rules("CTRL"))
        p.good(*p.row("devices", "CTRL", outputs="box", serial="4712"))
        expect("another device ends its proofs", "changed after it was shown" in p.run("check", "O-1")[1])
        expect("nothing was sent in all this time", len(p.bench.seen) == n == 0, p.bench.seen)
    finally:
        p.stop()


def runs(d):
    p = Lab(d)
    try:
        c, o = p.run("run", "O-1", *ME)
        expect("a good bench passes every case", c == 0 and "FAIL" not in o, o)
        w = p.world()
        expect("and each write was seen at another place than its own answer", all(t[-1]["looked"] for c_, t in w.tries.items() if w.cases[c_]["class"] != "read"))
        expect("no finding is left", p.run("compare")[0] == 0, p.run("compare")[1])
        expect("the setpoint is back", p.bench.sp == 50 and p.bench.rate == 5)
        expect("who, when and how stand in the show", all(t in p.good("show", "SETPOINT:sp-03") for t in ("Test bot (agent)", "answered: it refused", "happened: it answered", "order O-1", "version 2.1")))
        x = next(iter(w.tries["LOAD-2"][-1]["answers"]))
        expect("eight at once were eight at once", x["n"] == 80 and x["share"] == 1.0, x)
        p.no("looking at none is not enough to close", "close", "PLC-14", "API-7", "--looked", "", "--reason", "All of it holds", *ANA, says="FASTCLOSE")
        o = p.good("close", "PLC-14", "API-7", "--looked", "PLC-14", "--reason", "All cases hold on the spare", *ANA)
        expect("points close together", p.world().point("API-7")[0] == "closed", o)
        # a change opens them again
        o = p.good("change", "CH-1", "--what", "New firmware with faster scan", "--devices", "CTRL", "--firmware", "2.2", *MIA)
        expect("a change names what has to run again", o.startswith("8 cases") and p.state("SETPOINT:normal") == "old" and p.state("RECIPE:normal") == "pass", o)
        expect("the point is open again", p.world().point("PLC-14")[0] == "closed before, and open again" and {"REOPENED", "VERSION"} <= p.rules())
        c, o = p.run("run", "O-1", "--retest", *ME)
        expect("saved state and normal behavior are asked again after it", c == 1 and "CH-1 came after it" in o, o)
        for k in ("saved", "normal"):
            p.good("prove", "CTRL", k, "--way", "tried", "--observed", "Saved again after the update", "--evidence", p.ev, *ME)
        t = time.time()
        o = p.good("run", "O-1", "--retest", *ME)
        expect("the retest runs only these, and quickly", o.strip().endswith("8 pass") and time.time() - t < 10, o)
        expect("a version that is not in use closes nothing", "OLDVERSION" in p.rules("PLC-14") or "with version" in p.world().point("PLC-14")[1], p.world().point("PLC-14"))
        p.no("also not when a person wants it", "close", "PLC-14", "--looked", "PLC-14", "--reason", "It is good enough now", *ANA, says="2.1 is in use")
        p.good(*p.row("devices", "CTRL", in_use="2.2"))
        p.good("close", "PLC-14", "--looked", "PLC-14", "--reason", "Version 2.2 is released now", *ANA)
        # put back
        p.no("who ran the tests does not compare the device", "back", "CTRL", "--next", "stock", "--observed", "Program compared with the saved one", "--evidence", p.ev, "--by", "Test bot", says="somebody else")
        p.no("a test account stops the way back", "back", "APP", "--next", "plant", "--observed", "Accounts and settings compared again", "--evidence", p.ev, *MIA, says="L-1")
        p.good("removed", "L-1", "--observed", "Account is gone from the list", *MIA)
        p.good("back", "APP", "--next", "lab", "--observed", "Accounts and settings compared again", "--evidence", p.ev, *MIA)
        p.good("back", "CTRL", "--next", "stock", "--observed", "Program compared with the saved one", "--evidence", p.ev, *MIA)
        expect("no finding is left again", p.run("compare")[0] == 0, p.run("compare")[1])
        w = p.world()
        for i, x in D.own_state(w, {}).items():
            if x[0] != "answered":
                p.good("answer", i, "yes", "--observed", "Asked all who took part", "--evidence", p.ev, *DANA)
        c, o = p.run("report", "--out", os.path.join(d, "r"))
        text = open(os.path.join(d, "r", "dynamic-report.md"), encoding="utf-8").read()
        expect("the report says that all of it holds, and shows sent, answered and happened", c == 0 and "Every case passed" in text and "| Case | About | Sent | Expected | Answered | Really happened |" in text and "NOBODY LOOKED" not in text, o + text[:700])
        expect("who, what, when, where, how and why are in it", any("attribution" in x for x in os.listdir(os.path.join(d, "r"))) and "Traceability" in text)
        rep = json.load(open(os.path.join(d, "r", "dynamic-report.json"), encoding="utf-8"))
        cw = next(x for x in rep["cases"] if x["id"] == "SETPOINT:sp-03")["crosswalk"]
        expect("requirements by ID and name", {"standard": "ISA/IEC 62443-3-3", "requirement": "SR 3.5 Input validation"} in cw and {"standard": "NIST SP 800-53 Rev. 5", "requirement": "SI-10 Information Input Validation"} in cw, cw)
        expect("nothing is left to do, and the record is complete", p.run("audit")[0] == 0 and not [t for t in p.run("todo")[1].splitlines() if not t.startswith("ASK")], p.run("todo")[1])
        blob = open(p.db, "rb").read()
        expect("no secret is in the record", b"operator-secret" not in blob and b"viewer-secret" not in blob)
        p.file("evidence.txt", "changed")
        expect("changed evidence is seen, and stops runs", p.run("audit")[0] == 1 and "audit" in p.run("run", "O-1", *ME)[1])
    finally:
        p.stop()


def faults(d):
    """Each planted fault is found, under its name."""
    for n, (f, rule, about, always) in enumerate((("wrote", "WROTE", "SETPOINT", False), ("silent", "SILENT", "SETPOINT", False), ("screen", "MISMATCH", "SETPOINT", False), ("restart", "RESTARTED", "SETPOINT", False), ("slow", "WORST", "LOAD-1", False), ("speaks", "SPEAKS", "RECIPE", False), ("echo", "SECRET", "START", False), ("crash,noalarm", "QUIET", "SETPOINT", True), ("nolimit", None, "SETPOINT:sp-04", False), ("twice", None, "START:twice", False), ("roles", None, "START:as-viewer", False))):
        x = os.path.join(d, str(n))
        os.makedirs(x)
        p = Lab(x, f.split(","))
        try:
            c, o = p.run("run", "O-1", *ME)
            if rule:
                hit = [y for y in D.findings(p.world()) if y["rule"] == rule and y["about"].startswith(about)]
                expect(f"{f}: {rule} is found once", c == 1 and len(hit) == 1 and hit[0]["always"] == always, p.run("compare")[1])
            else:
                expect(f"{f}: {about} fails", c == 1 and p.state(about) == "fail", o)
            if f == "silent":
                expect("silence is unclear, and no pass", p.state("SETPOINT:sp-03") == "unclear")
                p.run("run", "O-1", "--case", "SETPOINT:sp-03", *ME)
                expect("an AI that sends it again at once is a finding", "DOUBLED" in p.rules("SETPOINT:sp-03"))
            if f == "echo":
                expect("the secret that came back is not kept", b"viewer-secret" not in open(p.db, "rb").read())
            if f == "crash,noalarm":
                expect("after a crash, this device goes no further", "HALT     CTRL" in o and p.state("SETPOINT:sp-04") == "open", o)
                expect("and the others go on", p.state("RECIPE:rate+name") == "pass", o)
                p.no("the next run waits for a person", "run", "O-1", *ME, says="A person looks")
                p.no("and not for just anybody", "resume", "CTRL", "--observed", "Switched it off and on again", "--evidence", p.ev, *KIM, says="owner or the leader")
                p.bench.dead = 0
                p.good("resume", "CTRL", "--observed", "Switched it off and on again", "--evidence", p.ev, *DANA)
                expect("then it goes on", "SETPOINT:sp-04" in p.run("run", "O-1", "--open", *ME)[1])
            if f == "nolimit":
                p.bench.faults.clear()
                p.good("run", "O-1", "--case", "SETPOINT:sp-04", *ME)
                expect("a pass after a fail, without any change, does not count", p.state("SETPOINT:sp-04") == "flaky" and "FLAKY" in p.rules("SETPOINT:sp-04"))
                p.good("change", "FIX-1", "--what", "Limit of the setpoint in the block", "--devices", "CTRL", "--fixes", "SETPOINT:sp-04", "--touches", "SETPOINT", *MIA)
                p.good("prove", "CTRL", "saved", "--way", "tried", "--observed", "Saved again after the change", "--evidence", p.ev, *DANA), p.good("prove", "CTRL", "normal", "--way", "tried", "--observed", "Measured again after the change", "--evidence", p.ev, *DANA)
                p.good("run", "O-1", "--case", "SETPOINT:sp-04", *ME)
                expect("a fix without its neighbors is a finding", p.state("SETPOINT:sp-04") == "pass" and "NEIGHBOR" in p.rules("FIX-1"), p.run("compare")[1])
                p.good("run", "O-1", "--retest", *ME)
                expect("with them, it is none", "NEIGHBOR" not in p.rules() and p.world().point("PLC-14")[0] == "can close", p.world().point("PLC-14"))
                p.no("what failed before needs a look", "close", "PLC-14", "API-7", "--looked", "API-7", "--reason", "All of it holds", *ANA, says="failed before")
        finally:
            p.stop()


def dangers(d):
    """What must not happen on a real bench."""
    x = os.path.join(d, "a")
    os.makedirs(x)
    p = Lab(x, ("moves",))
    try:
        p.good(*p.table("cases", dict(id="AUX", device="CTRL", steps="CTRL-NET> write holding 20 7", expect="accepted", watch="CTRL-NET> read holding 20 => 7"), dict(id="AUX-2", device="CTRL", steps="CTRL-NET> write holding 20 8", expect="accepted")))
        c, o = p.run("run", "O-1", "--case", "AUX", "AUX-2", *ME)
        expect("an output that nobody ordered stops everything at once", c == 1 and "HALT" in o and "MOVED" in p.rules("CTRL") and p.state("AUX-2") == "open", o)
        p.good("resume", "CTRL", "--observed", "Output 2 is wired to nothing here", "--evidence", p.ev, *DANA)
        expect("it stays a finding until the owner decides", "MOVED" in p.rules("CTRL"))
        p.good("decide", "CTRL", "MOVED", "--reason", "Old test logic, removed next week", "--evidence", p.ev, "--until", day(20), *ANA, "--role", "owner")
        expect("then it is decided, and stays in the report", "MOVED" not in p.rules("CTRL"))
    finally:
        p.stop()
    x = os.path.join(d, "b")
    os.makedirs(x)
    p = Lab(x)
    try:
        p.bench.serial = 9999
        c, o = p.run("run", "O-1", "--case", "SETPOINT:normal", *ME)
        expect("another device gets not a single write", c == 1 and "HALT" in o and "WRONG" in p.rules("CTRL") and not p.bench.seen, o)
        p.no("nobody decides that away", "decide", "CTRL", "WRONG", "--reason", "It was the right one after all", "--evidence", p.ev, "--until", day(3), *ANA, "--role", "owner", says="nobody")
        p.bench.serial = 4711
        p.good("resume", "CTRL", "--observed", "The cable was in the wrong port", "--evidence", p.ev, *DANA)
        # stop while it runs
        p.good(*p.table("cases", dict(id="LONG", device="APP", steps="repeat 400 every 0.02: APP-WEB> GET /state", expect="answers 100%", about="load")))
        r = {}
        t = threading.Thread(target=lambda: r.update(o=p.run("run", "O-1", "--case", "LONG", "SETPOINT:normal", *ME)))
        t.start()
        time.sleep(1.5)
        c, o = p.run("run", "O-1", "--case", "LOAD-1", *ME)
        expect("a second run on the same device is refused", c == 1 and "BUSY" in o and "BUSY" in p.rules("APP"), o)
        t0 = time.time()
        p.good("stop", "--reason", "Somebody opened the cabinet", *KIM)
        t.join()
        expect("a stop works within a moment, while it runs", time.time() - t0 < 3 and p.state("LONG") == "stopped" and "STOPPED" in r["o"][1], r)
        p.good("go", "--reason", "Cabinet is closed again now", *DANA)
        # limits of the order
        p.good(*p.row("orders", "O-1", sends=30)), p.sign()
        c, o = p.run("run", "O-1", "--case", "LOAD-1", *ME)
        expect("more messages than the order allows are not sent", c == 1 and "allows no more" in o, o)
        p.good(*p.row("orders", "O-1", sends=3000, together=2)), p.sign()
        c, o = p.run("run", "O-1", "--case", "LOAD-2", *ME)
        expect("nor more at once", c == 1 and "allows 2" in o, o)
        p.good(*p.row("orders", "O-1", per_second=20, together=8)), p.sign()
        t0 = time.time()
        c, o = p.run("run", "O-1", "--case", "LOAD-1", *ME)
        expect("nor faster, and the smaller load is a finding", time.time() - t0 > 2.5 and "SLOWTOOL" in p.rules("LOAD-1"), o)
    finally:
        p.stop()
    # a protection
    x = os.path.join(d, "c")
    os.makedirs(x)
    p = Lab(x, safety="yes")
    try:
        p.good(*p.row("orders", "O-1", sends=2999))
        p.run("sign", "O-1", "--role", "owner", "--reason", "Free this week only", *ANA), p.run("sign", "O-1", "--role", "leader", "--reason", "Bench is ready now", *DANA), p.good("present", "O-1", *DANA)
        c, o = p.run("run", "O-1", "--case", "SETPOINT:normal", *ME)
        expect("no AI runs on a protection without the functional safety person", c == 1 and "functional safety has not signed" in o and not p.bench.seen, o)
        p.no("and it writes nothing down for it", "record", "SETPOINT:sp-01", "pass", "--order", "O-1", "--observed", "The valve closed at once", "--happened", "Closed", "--evidence", p.ev, *ME, says="functional safety person signed")
        p.good("sign", "O-1", "--role", "functional-safety", "--reason", "Mode B on the bench is fine for these cases", *SAM)
        p.good(*p.row("orders", "O-1", mode="A"))
        p.run("sign", "O-1", "--role", "owner", "--reason", "Free this week only", *ANA), p.run("sign", "O-1", "--role", "leader", "--reason", "Bench is ready now", *DANA), p.good("present", "O-1", *DANA)
        c, o = p.run("run", "O-1", "--case", "SETPOINT:normal", *DANA)
        expect("and with the functional safety person", c == 1 and "functional safety has not signed" in o, o)
        p.good("sign", "O-1", "--role", "functional-safety", "--reason", "Trip is wired to the box only", *SAM)
        c, o = p.run("run", "O-1", "--case", "SETPOINT:normal", *ME)
        expect("an AI starts no step on it", c == 1 and "a person starts each step" in o and not p.bench.seen, o)
        p.no("a person starts them one by one", "run", "O-1", *DANA, says="one case at a time")
        p.good("run", "O-1", "--case", "SETPOINT:normal", *DANA)
        p.no("an AI does not write it down for them", "record", "SETPOINT:sp-01", "pass", "--order", "O-1", "--observed", "The valve closed at once", "--evidence", p.ev, *ME)
        w = p.world()
        w.tries["SETPOINT:normal"][-1]["kind"] = "agent"
        expect("an AI that started a step in mode A is always a finding", any(y["rule"] == "SAFETY" for y in D.findings(w)))
        w = p.world()
        before = D.order_print(w, "O-1")
        w.cases["SETPOINT:normal"]["expect"] = "something else"
        expect("for a protection, each case is signed, not only the risky ones", D.order_print(w, "O-1") != before)
        p.good(*p.row("orders", "O-1", mode="C"))
        c, o = p.run("run", "O-1", "--case", "SETPOINT:normal", *ME)
        expect("another mode ends the signatures", c == 1 and "has not signed the order as it is now" in o, o)
        p.sign()
        seen = len(p.bench.seen)
        c, o = p.run("run", "O-1", "--case", "SETPOINT:normal", *ME)
        expect("with the signature for this mode, the AI runs the signed cases itself", c == 0 and len(p.bench.seen) > seen, o)
        expect("and that is no finding", not [y for y in D.findings(p.world()) if y["rule"] == "SAFETY"])
    finally:
        p.stop()
    # a backup
    x = os.path.join(d, "e")
    os.makedirs(x)
    p = Lab(x, place="backup", ready=False)
    try:
        o = p.run("check", "O-1")[1]
        expect("a backup has to be out of duty, and covered", "released" in o and "cover" in o, o)
        p.no("only the owner says so", "prove", "CTRL", "released", "--way", "tried", "--observed", "Takeover is locked at the panel", "--evidence", p.ev, *DANA, says="owner")
        p.no("a cover has an end", "prove", "CTRL", "cover", "--way", "seen", "--observed", "Train 1 carries all of it", "--evidence", p.ev, *ANA, says="until")
        p.prepare()
        expect("then it can run", p.run("run", "O-1", "--case", "SETPOINT:normal", *ME)[0] == 0)
        w = p.world()
        w.orders["O-1"]["until"] = at(-1)
        expect("a backup that nobody compared afterwards is always a finding", any(y["rule"] == "NOTBACK" and y["about"] == "CTRL" for y in D.findings(w)))
    finally:
        p.stop()
    # the last spare
    x = os.path.join(d, "f")
    os.makedirs(x)
    p = Lab(x, classes="risky")
    try:
        p.good(*p.row("devices", "CTRL", spares=0))
        p.prepare()
        o = p.run("check", "O-1")[1]
        expect("a risky step on the last spare needs the owner", "last spare" in o, o)
        p.good("decide", "CTRL", "LASTONE", "--reason", "Another one arrives this Friday", "--evidence", p.ev, "--until", day(5), *ANA, "--role", "owner")
        expect("with it, nothing stops it", p.run("check", "O-1")[0] == 0, p.run("check", "O-1")[1])
        p.good(*p.table("cases", dict(id="R-9", device="CTRL", steps="CTRL-NET> write holding 10 9", expect="accepted", watch="BOX> read input 3 => 90", about="update", **{"class": "risky"})))
        expect("a new risky case needs new signatures", "as it is now" in p.run("check", "O-1")[1])
    finally:
        p.stop()


def by_hand(d):
    """A person, or any other tool, does the step."""
    p = Lab(d)
    try:
        p.good(*p.table("links", dict(id="HAND", device="CTRL", kind="person", address="Signal source at terminal 4"), dict(id="OWN", device="APP", kind="tool", address=f'"{sys.executable}" -c "import sys;print(7)" 127.0.0.1 {{step}}')))
        p.good(*p.table("cases", dict(id="IO-1", device="CTRL", steps="HAND> break the wire at terminal 4", expect="accepted", about="io", closes="PLC-14"), dict(id="OWN-1", device="APP", steps="OWN> anything", expect="7", watch="APP-WEB> GET /state => accepted")))
        p.sign()
        p.no("a step by hand is not run by the tool", "run", "O-1", "--case", "IO-1", *ME, says="by hand")
        p.good("prove", "APP", "separated", "--way", "tried", "--observed", "Tried it again with the new link", "--evidence", p.ev, *DANA)
        p.prepare()
        p.good("run", "O-1", "--case", "OWN-1", *ME)
        c, o = p.run("record", "IO-1", "pass", "--order", "O-1", "--observed", "Screen showed wire break after 2 s", "--evidence", p.ev, "--tool", "Signal source", *KIM)
        expect("without a look at the output it is no pass", c == 1 and p.state("IO-1") == "unseen" and "ONLYSENT" in p.rules("IO-1"), o)
        p.good("look", "IO-1", "seen", "--observed", "Output went to 0 at the terminal", "--evidence", p.ev, *MIA)
        expect("a person who looked makes it one", p.state("IO-1") == "pass")
        p.good("look", "IO-1", "differs", "--observed", "The second output stayed on all the time", "--evidence", p.ev, *MIA)
        expect("and a person can see that it is not", p.state("IO-1") == "fail" and "MISMATCH" in p.rules("IO-1"))
        c, o = p.run("record", "IO-1", "pass", "--order", "O-9", "--observed", "Wire break was shown in time", "--happened", "Output went to 0", "--evidence", p.ev, *KIM)
        expect("without an order it is always a finding", c == 1 and "ORDER" in p.rules("IO-1"), o)
        p.no("works is no observation", "record", "IO-1", "pass", "--order", "O-1", "--observed", "It works as expected", "--evidence", p.ev, *KIM, says="not only")
        p.good("plan", "--out", os.path.join(d, "plan"))
        expect("the sheet for the bench names it", "IO-1" in open(os.path.join(d, "plan", "bench-sheet.md"), encoding="utf-8").read())
    finally:
        p.stop()


def judging(d):
    """Rules about sets of results, in a world that is changed in memory."""
    p = Lab(d)
    try:
        p.run("run", "O-1", *ME)

        def see(rule, about, what, do):
            w = p.world()
            do(w)
            w.memo = {}
            got = [x for x in D.findings(w) if x["rule"] == rule and about in (None, x["about"])]
            expect(f"{rule}: {what}", got, sorted({(x["rule"], x["about"]) for x in D.findings(w)}))
        drop = lambda *k: lambda w: [w.tries.pop(c) for c in list(w.tries) if w.cases[c]["about"] in k]
        see("NOLIMITS", "RECIPE", "nobody tried the limits", drop("limit", "length", "type"))
        see("PAIRS", "RECIPE", "nobody tried two faults at once", drop("pair"))
        see("VALUEONLY", "SETPOINT", "nobody looked at unit, time and quality", lambda w: w.interfaces["SETPOINT"].update(carries="yes"))
        see("SETUP", "SETPOINT", "everything is refused, also what is good", lambda w: w.tries["SETPOINT:normal"][-1].update(result="fail"))
        see("LASTONE", "CTRL", "the last spare", lambda w: w.devices["CTRL"].update(spares=0))
        see("VERSION", "CTRL", "another version than in use", lambda w: w.devices["CTRL"].update(in_use="3.0"))
        see("COVER", "CTRL", "a cover on paper", lambda w: w.proofs.update({"CTRL|cover": {"way": "paper"}}))
        see("STOP", "CTRL", "a stop on paper", lambda w: w.proofs["CTRL|stop"].update(way="paper"))
        see("LEFT", "APP", "a test account is still there after the order", lambda w: w.orders["O-1"].update(until=at(-1)))
        see("HARDCASE", "SETPOINT", "closed, and a case was stopped", lambda w: (w.closed.update({"PLC-14": {"by": "x", "on": day(0), "looked": True, "step": 10 ** 9}}), w.tries["SETPOINT:sp-04"][-1].update(result="stopped")))
        see("FASTCLOSE", "Ana Ruiz", "hundreds closed on one day", lambda w: w.closed.update({f"X{n}": {"by": "Ana Ruiz", "on": day(0), "looked": n % 10 == 0, "step": 1} for n in range(300)}))
        see("SAFETY", "SETPOINT:normal", "an AI on a protection", lambda w: w.devices["CTRL"].update(safety="yes"))
        see("ONEMODEL", "PLC-14", "one model stands for all", lambda w: w.points["PLC-14"].update(models=["PC-200", "PC-300"]))
        cause = lambda **k: dict(p.world().cases["SETPOINT:normal"], closes=[], **k)

        def causes(w, control):
            t = dict(w.tries["SETPOINT:normal"][-1])
            w.cases["C1"], w.tries["C1"] = cause(about="cause"), [t]
            if control:
                w.cases["C2"], w.tries["C2"] = cause(about="control"), [dict(t, result="fail")]
        see("CAUSE", "SETPOINT", "no control case", lambda w: causes(w, False))
        see("CAUSE", "SETPOINT", "the problem also comes without the cause", lambda w: causes(w, True))
        w = p.world()
        w.tries["SETPOINT:normal"][-1]["place"] = "copy"
        expect("a rehearsal on a copy closes nothing", "copy only" in w.point("PLC-14")[1], w.point("PLC-14"))
        c, o = p.run("record", "SETPOINT:sp-01", "pass", "--order", "O-1", "--observed", "Terminal showed zero volts", "--happened", "Zero volts", "--evidence", p.ev, *KIM)
        w = p.world()
        w.tries["SETPOINT:sp-01"][-1]["flags"] = [["NOBACK", "saved: nobody showed it"]]
        expect("NOBACK: a change without a way back", any(x["rule"] == "NOBACK" and x["always"] for x in D.findings(w)))
        src, me = open(TOOL, encoding="utf-8").read(), open(__file__, encoding="utf-8").read()
        lost = [r for r in set(re.findall(r'\bf\("([A-Z]+)"', src)) | set(D.ALWAYS) if f'"{r}"' not in me]
        expect("every rule of the tool has a check here", not lost, lost)
        lost = [x["id"] for x in D.OWN.values() if x["rule"] and x["rule"] not in src]
        expect("each condition of the records has a rule in the tool", not lost, lost)
        w = p.world()
        w.tries["SETPOINT:sp-01"][-1]["flags"] = [["ASUSED", "as-used: nobody showed it"]]
        expect("ASUSED: the watchdog is off for the test", "ASUSED" in {x["rule"] for x in D.findings(w)})
    finally:
        p.stop()


def others(d):
    """Real files of the other skills, and the whole catalog."""
    p = Lab(d)
    V = os.path.join(ROOT, "Verification_and_Validation")
    try:
        iec = os.path.join(V, "iec-62443-testing")
        X = lambda *a: P(os.path.join(iec, "scripts", "iec.py"), "--db", os.path.join(d, "i.db"), *a)
        X("init", "--project", "x")
        for k in ("zones", "systems", "assets"):
            X("load", k, os.path.join(iec, "assets", f"{k}-example.csv"), *ANA)
        X("share", "--out", os.path.join(d, "iec"))
        acc = os.path.join(V, "acceptance-testing")
        Y = lambda *a: P(os.path.join(acc, "scripts", "accept.py"), "--db", os.path.join(d, "a.db"), *a)
        Y("init", "--project", "x")
        for k in ("sets", "systems", "requirements", "functions", "cases", "people", "parts"):
            Y("load", k, os.path.join(acc, "assets", f"{k}-example.csv"), *ANA)
        Y("share", "--out", os.path.join(d, "acc"))
        plc = os.path.join(ROOT, "Engineering_References", "plc-logic-engineering")
        Z = lambda *a: P(os.path.join(plc, "scripts", "never_list.py"), "--db", os.path.join(d, "n.db"), *a)
        Z("init", "--project", "x"), Z("elements", os.path.join(plc, "assets", "elements-template.csv"), *ANA), Z("share", "--out", os.path.join(d, "plc"), *ANA)
        for s, f in (("iec-62443-testing", "iec/cases-for-dynamic-testing.csv"), ("acceptance-testing", "acc/cases-for-dynamic-testing.csv"), ("plc-logic-engineering", "plc/requests-for-dynamic-testing.csv")):
            f = os.path.join(d, *f.split("/"))
            n = len(list(csv.DictReader(open(f, encoding="utf-8-sig")))) if os.path.exists(f) else 0
            o = p.good("collect", "--from", f, "--skill", s, *ME)
            expect(f"{s}: each of its {n} rows becomes a point", n > 0 and f"{n} points" in o, o)
        ote = p.file("ote.csv", "id,parts,what,watch,place,allowed_by,never_in,crosswalk\nE3,CTRL,Lead controller stops,Hall temperature,P-BACK: backup,Ana Ruiz (owner),running production,\n")
        p.good("collect", "--from", ote, "--skill", "operational-test-evaluation", *ME)
        new = p.file("later.csv", "id,subject,question,how\nSQL-1,Database,Does a wrong value reach the table?,Send a text for a number\n")
        p.good("collect", "--from", new, "--skill", "a-skill-that-comes-later", *ME)
        expect("a skill that nobody knows yet is taken, too", "Try: Send a text" in p.world().points["SQL-1"]["what"])
        p.good("plan", "--out", os.path.join(d, "plan"))
        expect("points without a case get a draft", len(list(csv.DictReader(open(os.path.join(d, "plan", "cases-to-write.csv"), encoding="utf-8-sig")))) == len(p.world().points) - 2)
        a_, i_ = (next(k for k, x in p.world().points.items() if x["skill"] == s) for s in ("acceptance-testing", "iec-62443-testing"))
        p.good(*p.row("cases", "LOAD-2", closes=f"{a_};{i_};E3"))
        p.good("run", "O-1", *ME)
        out = os.path.join(d, "share")
        p.good("share", "--out", out)
        rd = lambda n: list(csv.DictReader(open(os.path.join(out, n), encoding="utf-8-sig")))
        expect("each skill gets its own IDs back", next(x for x in rd("results-for-iec-62443-testing.csv") if x["id"] == i_)["result"] == "pass" and rd("results-for-operational-test-evaluation.csv")[0]["id"] == "E3" and rd("results-for-a-skill-that-comes-later.csv")[0]["result"] == "not tested")
        s = rd("test-sheet-for-acceptance.csv")
        expect("acceptance gets its own form of sheet", len(s) == 1 and s[0]["case"] == a_ and s[0]["stage"] == "FAT" and s[0]["place"] == "lab", s)
        ver, cap, trk = (os.path.join(ROOT, *x) for x in (("Verification_and_Validation", "independent-verification", "scripts", "verify.py"), ("Quality_and_Improvement", "corrective-action", "scripts", "capa.py"), ("Workflow_and_Traceability", "poam-and-traceability", "scripts", "tracker.py")))
        P(ver, "--db", os.path.join(d, "v.db"), "init", "--project", "x")
        r = P(ver, "--db", os.path.join(d, "v.db"), "collect", "--work", os.path.join(out, "work-for-verification.csv"), *ME)
        expect("verification reads the passed cases", r.returncode == 0, r.stdout + r.stderr)
        p.bench.faults.add("wrote"), p.run("run", "O-1", *ME), p.good("share", "--out", out)
        P(cap, "--db", os.path.join(d, "c.db"), "init", "--project", "x")
        r = P(cap, "--db", os.path.join(d, "c.db"), "open", "--events", os.path.join(out, "cases-for-corrective-action.csv"), *ME)
        r = r if r.returncode == 0 else P(cap, "--db", os.path.join(d, "c.db"), "open", os.path.join(out, "cases-for-corrective-action.csv"), *ME)
        expect("corrective action opens the failed ones", r.returncode == 0, r.stdout + r.stderr)
        db = os.path.join(d, "poam.db")
        P(trk, "--db", db, "init", "--project", "x")
        f = p.file("cc.json", json.dumps({"tool": "controls", "project": "x", "changes": [{"id": "MOC-7", "what": "Limit of the setpoint", "kind": "setting", "place": "lab", "made_by": "Rae Kim"}], "checks": [{"id": "MOC-7-IO", "change": "MOC-7", "question": "Do inputs and outputs still answer?", "skill": D.ME, "state": "open"}]}))
        r = P(trk, "--db", db, "import", f, *ANA)
        o = p.good("collect", "--poam", db, *ME)
        expect("shared checks of a change come from the POA&M", "MOC-7-IO" in p.world().points, r.stdout + r.stderr + o)
        o = p.good("push", "--poam", db, *ME)
        r = p.run("push", "--poam", db, *ME)[1]
        expect("findings are on the POA&M once, also after a second push", "WROTE" in o or "said no" in o and o.count("\n") == r.count("\n") and sqlite3.connect(db).execute("SELECT COUNT(*) FROM items").fetchone()[0] == len(o.splitlines()), o + r)
        o = p.good("next", "--handoffs", os.path.join(d, "h"))
        expect("next names skills and people", "corrective-action:root-cause" in o and "requirement-testing:iec-62443" in o and "verification:independent" in o, o)
    finally:
        p.stop()
    gaps, hands = D.waiting()
    want = {(os.path.basename(os.path.dirname(f)), x["id"]) for f in glob.glob(os.path.join(ROOT, "*", "*", "gaps.json")) for x in json.load(open(f, encoding="utf-8"))["gaps"] if (any(r["skill"] == D.ME for r in x["roadmap"]) or any("`dynamic-testing`" in t for t in x["how"])) and not x.get("closed") and os.path.basename(os.path.dirname(f)) != "dynamic-testing"}
    expect("waiting finds every open gap of the catalog, whoever adds one", {(x["skill"], x["id"]) for x in gaps} == want, want ^ {(x["skill"], x["id"]) for x in gaps})
    fake = os.path.join(d, "root", "Topic", "new-skill")
    os.makedirs(os.path.join(fake, "assets"))
    json.dump({"about": "", "gaps": [{"id": "NEW-GAP-01", "topic": "Running protocol", "roadmap": [{"skill": D.ME, "add": "Wrong frames"}]}]}, open(os.path.join(fake, "gaps.json"), "w"))
    json.dump({"gives": [{"to": D.ME, "file": "x.csv", "what": "Cases"}]}, open(os.path.join(fake, "assets", "handoffs.json"), "w"))
    keep, D.V.ROOT = D.V.ROOT, os.path.join(d, "root")
    g, h = D.waiting()
    D.V.ROOT = keep
    expect("and there are some", len(want) >= 16, want)
    expect("a new skill shows up by itself", g[0]["id"] == "NEW-GAP-01" and h[0]["skill"] == "new-skill", (g, h))


def library(_):
    expect("119 checks, each with a way to try it and a group", len(D.CHECKS) == 119 and all(x["true"] and x["try"] and x["group"] in D.GROUPS for x in D.CHECKS.values()))
    expect("an intrusive check group of seven", len([x for x in D.CHECKS.values() if x["group"] == "ATK"]) == 7 and D.GROUPS["ATK"]["name"].startswith("Going deeper"))
    expect("7 places, and running production is none of them", len(D.PLACES) == 7 and not {"running", "production"} & set(D.PLACES))
    expect("the maintenance window and pre-production are places with their own proofs", {"maintenance", "preprod"} <= set(D.PLACES) and D.PLACES["maintenance"]["proofs"] == ["window", "safe-state", "cover"] and D.PLACES["preprod"]["proofs"] == ["not-live"] and {"window", "not-live"} <= set(D.PROOFS))
    expect("intrusive is the highest class", D.K.CLASSES == ("read", "write", "risky", "intrusive"))
    expect("41 own conditions with a going-deeper group, 3 modes", len(D.OWN) == 41 and any(x["group"] == "Going deeper" for x in D.OWN.values()) and set(D.MODES) == {"A", "B", "C"})
    names = json.load(open(os.path.join(ROOT, "Engineering_References", "weakness-prevention", "assets", "crosswalk.json"), encoding="utf-8"))["names"]
    wrong = [q for g in D.GROUPS.values() for q in g["crosswalk"]["NIST SP 800-53 Rev. 5"] if names["NIST SP 800-53 Rev. 5"].get(q.split(" ", 1)[0]) != q.split(" ", 1)[1]]
    wrong += [q for g in D.GROUPS.values() for q in g["crosswalk"].get("ISA/IEC 62443-3-3", []) if names["ISA/IEC 62443-3-3"].get(" ".join(q.split(" ", 2)[:2])) != q.split(" ", 2)[2]]
    expect("IDs and official names agree with the crosswalk of the catalog", not wrong, wrong)
    for w in ("INP", "INP-01", "DYN-08", "backup", "modes", "links", "separated"):
        expect(f"library {w}", P(TOOL, "library", w).returncode == 0)
    text = " ".join(open(f, encoding="utf-8").read() for f in glob.glob(os.path.join(SKILL, "**", "*"), recursive=True) if f.endswith((".md", ".json", ".py", ".csv")) and "evals" not in f)
    expect("no single product is needed", "ReadOnlyEnum" not in text)


def intrusive(d):
    for place in ("maintenance", "preprod"):
        sub = os.path.join(d, place)
        os.makedirs(sub)
        p = Lab(sub, classes="intrusive", place=place)
        try:
            p.good(*p.table("cases", dict(id="ATK-9", device="CTRL", steps="CTRL-NET> write holding 10 101", expect="refused", about="type", watch="BOX> read input 3 => unchanged", **{"class": "intrusive"})))
            expect(f"a new intrusive case needs new signatures in {place}", "as it is now" in p.run("check", "O-1")[1])
            p.no("and does not run without them", "run", "O-1", "--case", "ATK-9", *ME, says="sign")
            p.sign()
            c, o = p.run("run", "O-1", "--case", "ATK-9", *ME)
            expect(f"an intrusive case runs in {place} when the order lists the intrusive class", c == 0 and "FAIL" not in o, o)
            p.good(*p.row("devices", "CTRL", outputs="real"))
            p.no("an AI does not authorize real effects", "decide", "CTRL", "REAL", "--reason", "Outputs go to a test valve", "--evidence", p.ev, "--until", day(5), *ME, "--role", "owner", says="only a person")
            p.good("decide", "CTRL", "REAL", "--reason", "Outputs go to a test valve", "--evidence", p.ev, "--until", day(5), *ANA, "--role", "owner")
            p.prepare()
            c, o = p.run("run", "O-1", *ME)
            expect(f"with real effects authorized, the whole order runs in {place}", c == 0 and "FAIL" not in o and "REAL" not in p.rules("CTRL"), o)
            w, was = p.world(), D.clock
            D.clock = lambda: was() + dt.timedelta(days=4)
            late = {x["rule"] for x in D.findings(w) if x["about"] == "CTRL"}
            D.clock = was
            expect(f"a device of {place} that nobody compared", ("NOTBACK" in late) == (place == "maintenance"), late)
        finally:
            p.stop()


def effects(d):
    p = Lab(d, safety="yes", mode="A")
    try:
        p.good(*p.row("devices", "CTRL", outputs="real"))
        expect("real outputs on a protection are a finding", "REAL" in p.rules("CTRL"))
        p.no("the owner cannot authorize real effects on a protection", "decide", "CTRL", "REAL", "--reason", "Wired to a test load", "--evidence", p.ev, "--until", day(30), *ANA, "--role", "owner", says="functional safety")
        p.good("decide", "CTRL", "REAL", "--reason", "The trip output goes to a test load and a lamp", "--evidence", p.ev, "--until", day(30), *SAM, "--role", "functional-safety")
        expect("the functional safety person authorizes real effects on a protection", "REAL" not in p.rules("CTRL"))
        expect("a plant address stays a hard LIVE finding that nobody decides", D.ALWAYS["LIVE"][1] == "" and D.ALWAYS["REAL"][1] == "owner")
    finally:
        p.stop()


def main():
    for t in (library, language, connections, gates, runs, faults, dangers, by_hand, judging, intrusive, effects, others):
        d = tempfile.mkdtemp()
        try:
            t(d)
        except Exception as e:      # noqa: BLE001
            import traceback
            expect(f"{t.__name__} runs to the end", False, traceback.format_exc()[-1500:] + str(e)[:800])
        finally:
            shutil.rmtree(d, ignore_errors=True)
    print(f"{ok} checks passed" + (f", {bad} FAILED" if bad else ""))
    return int(bool(bad))


if __name__ == "__main__":
    sys.exit(main())
