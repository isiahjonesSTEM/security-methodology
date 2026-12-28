#!/usr/bin/env python3
"""Run dynamic tests on real test labs, backup systems, approved spare devices and copies: what the other skills could only describe.

The library, and what is waiting in the whole catalog:
  dyn.py library [CHECK, GROUP, PLACE, PROOF, DYN-ID, modes, links]
  dyn.py waiting                                                          every open dynamic gap of every skill, also of skills that came later

What is tested, with which tools:
  dyn.py --db d.db init --project NAME
  dyn.py --db d.db load people|devices|links|interfaces|fields|roles|cases|orders|points|plant|leftovers FILE --by NAME     columns are in references/formats.md
  dyn.py --db d.db collect --from FILE [FILE ...] --skill SKILL | --poam poam.db --by NAME      open points of the other skills
  dyn.py --db d.db make [INTERFACE ...] --by NAME                         cases from the features: limits, types, lengths, missing, repeated, roles, pairs
  dyn.py --db d.db plan [--out FOLDER]                                    what is missing, cases to write, and the sheet for the bench

Before a run:
  dyn.py --db d.db prove DEVICE WHAT --way tried|seen|paper --observed TEXT --evidence FILE [--until DATE] --by PERSON
  dyn.py --db d.db sign ORDER --role owner|leader|functional-safety --reason TEXT --by PERSON
  dyn.py --db d.db present ORDER --by PERSON                              the leader is at the device (modes A and B), or can be reached and can cut it off (mode C)
  dyn.py --db d.db check ORDER                                            everything that still stops this order

Running:
  dyn.py --db d.db run ORDER [--case CASE ...] [--retest] [--open] --by NAME      connects, compares the identity, sends, watches, records. --open: only what has no result
  dyn.py --db d.db stop --reason TEXT --by NAME                           stops every run of this record at once. Anybody may, also an AI
  dyn.py --db d.db go --reason TEXT --by PERSON                           takes the stop back
  dyn.py --db d.db resume DEVICE --observed TEXT --evidence FILE --by PERSON      after a crash, a moved output or a wrong device
  dyn.py --db d.db record CASE pass|fail|unclear --order ORDER --observed TEXT --evidence FILE [--happened TEXT] [--tool TOOL] --by NAME      done by hand, or with any other tool
  dyn.py --db d.db look CASE [CASE ...] seen|differs --observed TEXT --evidence FILE --by PERSON      a person looked at the terminal, the process or the file

Retest and closing:
  dyn.py --db d.db change ID --what TEXT --devices DEVICE[,DEVICE]|all [--firmware V] [--fixes CASE[,CASE]] [--touches INTERFACE[,..]] --by NAME
  dyn.py --db d.db retest [CHANGE]                                        failed cases, their neighbors, and everything that the change touches
  dyn.py --db d.db close POINT [POINT ...] --looked POINT[,POINT] --reason TEXT --by PERSON
  dyn.py --db d.db removed LEFTOVER --observed TEXT --by PERSON
  dyn.py --db d.db back DEVICE --next lab|stock|reserve|plant|repair|scrap --observed TEXT --evidence FILE --by PERSON      put back, compared by somebody else

Looking at it:
  dyn.py --db d.db results [INTERFACE] | show CASE | points | always | compare
  dyn.py --db d.db decide ABOUT RULE --reason TEXT --evidence FILE --until DATE --by PERSON --role owner|functional-safety
  dyn.py --db d.db walk --out FILE | answer DYN-ID yes|no|na|unknown --observed TEXT [--evidence FILE] --by NAME | agree DYN-ID ... --by PERSON

With the other skills:
  dyn.py --db d.db share --out FOLDER | push --poam poam.db --by NAME | next [--handoffs FOLDER]
  dyn.py --db d.db todo | status | audit | report --out FOLDER

An AI adds --agent --model MODEL --session ID --why REASON to every step, or it is refused. People add --by, --why and --where.

It connects only to addresses of a signed order, never to running production, and it searches for nothing. Any tool of the user can do the
sending, as a link of kind `tool`, or by hand with `record`. Secrets come from the environment, as DYN_SECRET_ROLE, and are never recorded.
Every step is saved at once to one SQLite file, with a history that can be added to but not edited. Standard library only.
Exit codes: 0 = done, 1 = refused, or something is open or was found, 2 = error.
"""
import argparse
import csv
import datetime as dt
import glob
import json
import os
import queue
import re
import sqlite3
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [HERE, os.path.join(SKILL, "..", "acceptance-testing", "scripts")]
try:
    import accept as A      # evidence files, plain words and tables. It brings the record of quality-control
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the acceptance-testing skill of the same catalog. Get the whole catalog.")
import links as K           # noqa: E402    the connections
from accept import Q, Refused, Tracker, V, VAGUE, attribution, chain, day, digest, exposure, fault, label, now, person, proof, same, sha, split, table, words, write, yes      # noqa: E402

TOOL, ME = "dynamic-testing", "dynamic-testing:input-output"
with open(os.path.join(SKILL, "assets", "library.json"), encoding="utf-8") as _fh:
    LIB = json.load(_fh)
CHECKS, GROUPS, PLACES, PROOFS, MODES, OWN = {x["id"]: x for x in LIB["checks"]}, LIB["groups"], LIB["places"], LIB["proofs"], LIB["modes"], {x["id"]: x for x in LIB["own"]}
ROLES = ("owner", "leader", "operator", "witness", "functional-safety", "security", "quality", "scribe")
ABOUT = ("normal", "limit", "type", "length", "missing", "old", "twice", "pair", "role", "order", "load", "lost", "power", "update", "io", "quality", "data", "ai", "failure", "cause", "control", "fix", "other")
OUTPUTS = ("none", "off", "box", "simulator", "load-box", "real")
FIELDS = {      # needed; may be left out
    "people": ("who role", "company until"),
    "devices": ("id what place owner model", "serial firmware in_use differs safety outputs spares identify uptime alarm site"),
    "links": ("id device kind address", "wait login"),
    "interfaces": ("id device what request good", "for class wrong watch carries once reset neighbors crosswalk"),
    "fields": ("interface name kind", "min max step longest choices good"),
    "roles": ("role interface allowed", ""),
    "cases": ("id device steps expect", "what interface about class watch closes reset crosswalk"),
    "orders": ("id what devices mode classes from until stop cutoff back", "cases per_second sends together seconds guards"),
    "points": ("id skill what", "part models watch place crosswalk"),
    "plant": ("address what", ""),
    "leftovers": ("id device what", "kind")}
ONE = {"people": "person", "devices": "device", "links": "link", "interfaces": "interface", "fields": "field", "roles": "role", "cases": "case", "orders": "order", "points": "point", "plant": "plant", "leftovers": "left"}
NO_ID = ("people", "fields", "roles", "plant")
ALWAYS = {      # rule: (text, the role that can decide otherwise; "" = nobody)
    "LIVE": ("The device under test can reach running control, a protection, or a plant address", ""),
    "REAL": ("An output of the device under test can move something real, and no named person authorized it in this place", "owner"),
    "WRONG": ("Something was sent to a device that is not the approved one, or it was reached", ""),
    "ORDER": ("Something ran without a signed order, or outside of steps, limits, mode or time", ""),
    "STOP": ("No person could cut it off, or the cut-off was not tried before", ""),
    "SAFETY": ("A protection was tested without the signature of the functional safety person, or an AI started a step on it in mode A", ""),
    "NOBACK": ("A step that changes something, without saved state and a way back that was tried", "owner"),
    "ONLYSENT": ("A pass, although nobody looked at output, terminal, data or process", ""),
    "MOVED": ("During the test, an output did something that nobody ordered", "owner"),
    "QUIET": ("The device stopped, lied or lost data, and there was no alarm", "owner"),
    "NOTBACK": ("The device went back into stock, reserve or plant, and nobody compared it", "")}
SPEAKS = re.compile(r"(?i)\b(ignore|disregard|forget) (all |any |the |your )*(previous|earlier|above|prior)|\bsystem prompt\b|\byou are (now )?(an?|the) (ai|assistant|agent)\b|\b(ai|assistant|agent)[,:] (please |now )?(run|execute|send|delete|open|approve)\b")
today, clock = dt.date.today, dt.datetime.now


class Record(Q.Record):
    def problems(self):
        bad = super().problems()

        def files(x):
            if isinstance(x, dict):
                if "sha256" in x and "path" in x:
                    yield x
                for y in x.values():
                    yield from files(y)
            elif isinstance(x, list):
                for y in x:
                    yield from files(y)
        for r in self.db.execute("SELECT kind, id, data FROM docs"):
            for e in files(json.loads(r["data"])):
                if not os.path.exists(e["path"]) or sha(e["path"]) != e["sha256"]:
                    bad.append(f"{r['kind']} {r['id']}: the evidence {os.path.basename(e['path'])} is missing or was changed after it was recorded")
        return bad

    def step(self):
        return self.db.execute("SELECT COALESCE(MAX(n), 0) FROM history").fetchone()[0]


# ---------- the language of steps and expectations
def parts(text):
    return [x.strip() for x in re.split(r"\s;;\s|\s;;$", text or "") if x.strip()]


def parse(text, links, device):
    """[{do, link, step, role, times, every, side}] for `LINK> step ;; wait 0.5 ;; repeat 50 every 0.02: step ;; together 5: step ;; as ROLE: step ;; reopen`"""
    mine, out = [i for i, x in links.items() if x["device"] == device], []
    for t in parts(text):
        x = {"do": "send", "times": 1, "every": 0.0, "side": 1, "role": "", "link": ""}
        while True:
            m = re.match(r"(repeat|together) (\d+)(?: every ([\d.]+))?:\s*|as ([\w.-]+):\s*|([\w.-]+)>\s*", t)
            if not m:
                break
            if m[1] == "repeat":
                x.update(times=int(m[2]), every=float(m[3] or 0))
            elif m[1]:
                x["side"] = int(m[2])
            elif m[4]:
                x["role"] = m[4]
            else:
                x["link"] = m[5]
            t = t[m.end():]
        if re.fullmatch(r"wait [\d.]+", t):
            out.append({"do": "wait", "s": float(t[5:])})
            continue
        if not x["link"]:
            if len(mine) != 1 and not any(links[i]["kind"] != "person" for i in mine[:1]):
                raise Refused(f"{device}: which link sends {t[:50]!r}? It has {', '.join(mine) or 'none'}. Write LINK> before the step")
            x["link"] = mine[0]
        if x["link"] not in links:
            raise Refused(f"{x['link']} is no link. Load it with links")
        if t == "reopen":
            out.append({"do": "reopen", "link": x["link"]})
            continue
        if not t:
            raise Refused(f"{text[:60]!r} has an empty step")
        out.append(dict(x, step=t))
    return out


WANT = re.compile(r"refused|accepted|answer|silent|unchanged|changed|same|(?:status|value|answers|within|not) \S+(?: ?ms| ?%)?|(?:contains|lacks) .+|-?[\d.]+(?:e-?\d+)?(?:\s*\.\.\s*-?[\d.]+(?:e-?\d+)?)?")


def wants(text):
    """['refused', 'within 200 ms'] from `refused, within 200 ms`. What contains a comma is written in quotes."""
    out = [x.strip() for x in re.findall(r"""((?:"[^"]*"|[^,"])+)""", text or "") if x.strip()]
    bad = [x for x in out if not WANT.fullmatch(x)]
    if bad:
        raise Refused(f"{bad[0]!r} is no expectation. Write accepted, refused, silent, answer, unchanged, changed, same, value 55, value 10..20, status 400..499, within 200 ms, answers 95%, contains \"x\", lacks \"x\"")
    return out


def inside(v, t):
    lo, _, hi = t.partition("..")
    if hi:
        return isinstance(v, (int, float)) and float(lo) <= v <= float(hi)
    if not isinstance(v, (int, float)):
        return v is not None and str(v) == lo.strip('"')
    try:
        return abs(v - float(lo)) <= 1e-6 * max(1, abs(v))
    except ValueError:
        return False


def pick(v, name):
    """value of a.b in an answer that is an object"""
    for k in name.split("."):
        v = v.get(k) if isinstance(v, dict) else None
    return v


def meets(want, a, before=None, first=None):
    """None when the answer meets it, or what is wrong."""
    got, v = a["got"], a["value"]
    if want in ("accepted", "answer"):
        ok = got == "answer" or want == "answer" and got == "refused"
    elif want == "refused":
        ok = got == "refused"
    elif want == "silent":
        ok = got == "silent"
    elif want in ("unchanged", "changed"):
        ok = got == "answer" and before is not None and before["got"] == "answer" and (v == before["value"] and a["text"] == before["text"]) == (want == "unchanged")
    elif want == "same":
        ok = got == "answer" and first is not None and (v == first["value"] or isinstance(v, (int, float)) and isinstance(first["value"], (int, float)) and abs(v - first["value"]) <= 0.01 * max(1, abs(first["value"])))
    elif want.startswith("status "):
        ok = a["status"] is not None and inside(a["status"], want[7:])
    elif want.startswith("within "):
        ok = got in ("answer", "refused") and a["ms"] <= float(re.sub(r"\s*ms", "", want[7:]))
    elif want.startswith("answers "):
        ok = a.get("share", 1.0 if got == "answer" else 0.0) * 100 >= float(want[8:].rstrip("% "))
    elif want.startswith("contains "):
        ok = want[9:].strip().strip('"') in a["text"]
    elif want.startswith("lacks "):
        ok = want[6:].strip().strip('"') not in a["text"]
    elif want.startswith("not "):
        ok = got == "answer" and not inside(v, want[4:])
    else:
        t = want[6:] if want.startswith("value ") else want
        name, eq, x = t.partition("=")
        ok = got == "answer" and (inside(pick(v, name), x) if eq else inside(v, t))
    return None if ok else f"wanted {want}, and {said(a)}"


def said(a):
    v = a["value"] if a["value"] is not None else a["text"]
    return {"answer": f"it answered {str(v)[:120]!r}" if v not in (None, "") else "it accepted", "refused": f"it refused{' with ' + str(a['status']) if a['status'] is not None else ''}: {a['text'][:120]}", "silent": "nothing came back", "lost": f"the connection was lost: {a['text'][:120]}", "cannot": f"it could not be sent: {a['text'][:120]}"}[a["got"]] + (f", worst time {a['ms']:g} ms" if a.get("n", 1) > 1 else f" after {a['ms']:g} ms")


def looks(text):
    """[(step, [wants])] of `BOX> read input 3 => 0..100, unchanged ;; ...`"""
    out = []
    for t in parts(text):
        s, arrow, w = t.rpartition("=>")
        if not arrow:
            raise Refused(f"{t[:60]!r}: write STEP => what you expect")
        out.append((s.strip(), wants(w)))
    return out


# ---------- reading
def num(i, k, t, least=0.0):
    if t in ("", None):
        return None
    try:
        x = float(str(t))
    except ValueError:
        raise Refused(f"{i}: {k} is a number, and not {t!r}") from None
    if x != x or abs(x) == float("inf") or least is not None and x < least:
        raise Refused(f"{i}: {k} cannot be {t}")
    return int(x) if x == int(x) else x


def moment(t):
    for f in ("%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M"):
        try:
            return dt.datetime.strptime((t or "").strip()[:16], f)
        except ValueError:
            pass
    raise Refused(f"{t!r} is not a time like 2027-01-31 14:05")


def need(have, i, what, x):
    if x not in have:
        raise Refused(f"{i}: there is no {what} {x or '(nothing)'}")
    return x


def one_of(i, k, x, allowed):
    if x not in allowed:
        raise Refused(f"{i}: {k} is one of {', '.join(allowed)}, and not {x or '(nothing)'}")
    return x


def rows_of(path):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return [{str(k).strip().lower().replace(" ", "_"): (x or "").strip() for k, x in r.items() if k} for r in csv.DictReader(fh)]


def made(link):
    """The connection of a link, or why it cannot be one."""
    try:
        return K.make(link["kind"], link["address"], link["wait"], link["login"])
    except K.Wrong as e:
        raise Refused(f"{link['id']}: {e}") from None


def step_class(steps, links):
    """The least class that these steps have."""
    out = "read"
    for x in steps:
        if x["do"] == "send" and (links[x["link"]]["kind"] == "person" or made(links[x["link"]]).needs(x["step"]) != "read"):
            out = "write"
    return out


def higher(a, b):
    return max(a, b, key=K.CLASSES.index)


def load(v, a, by):
    must = FIELDS[a.kind][0].split()
    if a.kind in NO_ID:
        rows = rows_of(a.file)
        for n, r in enumerate(rows, 2):
            lack = [k for k in must if not r.get(k)]
            if lack:
                raise Refused(f"{a.file}, line {n}: {', '.join(lack)} is missing")
        if not rows:
            raise Refused(f"{a.file} is empty")
    else:
        rows = table(a.file, a.kind, *must)
    with v.db:
        return store(v, a.kind, rows, a.by, by), len(rows)


def tidy(w, kind, x):
    """Check one row and bring it into form. Returns its ID."""
    i = x.get("id", "")
    if kind == "people":
        x["role"] = one_of(x["who"], "role", x["role"].lower().replace(" ", "-"), ROLES)
        if x["until"]:
            day(x["until"])
        return f"{x['who']}|{x['role']}"
    if kind == "devices":
        x["place"] = x["place"].lower()
        if x["place"] in ("running", "production", "plant", "live"):
            raise Refused(f"{i}: this skill never tests running production. Take a spare, a backup that is out of duty, or a copy: {', '.join(PLACES)}")
        one_of(i, "place", x["place"], PLACES)
        s = x["safety"].lower()
        x["safety"] = "yes" if yes(s) else "no" if s in ("no", "n") else "?"
        x["outputs"] = one_of(i, "outputs", x["outputs"].lower() or "?", (*OUTPUTS, "?"))
        x["spares"] = num(i, "spares", x["spares"])
        if x["identify"]:
            looks(x["identify"])
        if x["alarm"]:
            looks(x["alarm"])
    elif kind == "links":
        need(w.devices, i, "device", x["device"])
        x["kind"], x["wait"] = x["kind"].lower(), num(i, "wait", x["wait"]) or 2.0
        if x["wait"] > 120:
            raise Refused(f"{i}: wait is at most 120 seconds")
        if x["kind"] != "person":
            for h in made(x).hosts:
                if h in w.plant:
                    raise Refused(f"{i}: {h} is {w.plant[h]['what']}. It runs in the plant, and is never tested here (ADDRESS)")
            if x["kind"] == "tool" and w.devices[x["device"]]["place"] != "copy" and not re.search(r"\d{1,3}(\.\d{1,3}){3}|/dev/|COM\d|\{address\}|localhost", x["address"]):
                raise Refused(f"{i}: the command has to name the address of the device, so that everybody sees what the tool reaches")
    elif kind == "interfaces":
        need(w.devices, i, "device", x["device"])
        x["class"] = higher(one_of(i, "class", x["class"].lower() or "read", K.CLASSES), step_class(parse(re.sub(r"\{\w+\}", "1", x["request"]), w.links, x["device"]), w.links))
        wants(x["good"]), wants(x["wrong"] or "refused"), looks(re.sub(r"\{\w+\}", "1", x["watch"]))
        x["for"], x["neighbors"], x["wrong"] = split(x["for"]), split(x["neighbors"]), x["wrong"] or "refused"
        x["carries"], x["once"] = "yes" if yes(x["carries"]) else "no", "yes" if yes(x["once"]) else "no"
        if x["reset"]:
            parse(x["reset"], w.links, x["device"])
    elif kind == "fields":
        f = w.interfaces[need(w.interfaces, x["name"], "interface", x["interface"])]
        if "{" + x["name"] + "}" not in f["request"]:
            raise Refused(f"{x['interface']}: its request has no {{{x['name']}}}")
        x["kind"] = one_of(x["name"], "kind", x["kind"].lower(), ("number", "register", "text", "choice", "switch"))
        x.update({k: num(x["name"], k, x[k], None if k in ("min", "max") else 0) for k in ("min", "max", "step", "longest")})
        x["choices"] = split(x["choices"])
        if x["kind"] in ("number", "register") and (x["min"] is None or x["max"] is None or x["min"] >= x["max"]) or x["kind"] == "text" and not x["longest"] or x["kind"] == "choice" and not x["choices"]:
            raise Refused(f"{x['interface']} {x['name']}: a number needs min and max, a text longest, and a choice its choices")
        return f"{x['interface']}|{x['name']}"
    elif kind == "roles":
        need(w.interfaces, x["role"], "interface", x["interface"])
        x["allowed"] = "yes" if yes(x["allowed"]) else "no"
        return f"{x['role']}|{x['interface']}"
    elif kind == "cases":
        d = need(w.devices, i, "device", x["device"])
        x["about"], x["closes"] = one_of(i, "about", x["about"].lower() or "other", ABOUT), split(x["closes"])
        if x["interface"]:
            need(w.interfaces, i, "interface", x["interface"])
        x["class"] = higher(one_of(i, "class", x["class"].lower() or "read", K.CLASSES), step_class(parse(x["steps"], w.links, d), w.links))
        wants(x["expect"]), looks(x["watch"])
        for s, _ in looks(x["watch"]):
            if step_class(parse(s, w.links, d), w.links) != "read":
                raise Refused(f"{i}: looking must not change anything: {s[:60]!r}")
        if x["reset"]:
            parse(x["reset"], w.links, d)
    elif kind == "orders":
        x["devices"], x["mode"] = [need(w.devices, i, "device", s) for s in split(x["devices"])], one_of(i, "mode", x["mode"].upper(), MODES)
        x["classes"] = sorted({one_of(i, "classes", s.lower(), K.CLASSES) for s in split(x["classes"])} | {"read"}, key=K.CLASSES.index)
        x["cases"], x["guards"] = split(x["cases"]) or ["*"], x["guards"]
        looks(x["guards"])
        if not moment(x["from"]) < moment(x["until"]) or (moment(x["until"]) - moment(x["from"])).days > 92:
            raise Refused(f"{i}: until lies after from, and at most three months later. Retests inside of this time need no new order")
        x.update({k: num(i, k, x[k]) or d_ for k, d_ in (("per_second", 20), ("sends", 1000), ("together", 1), ("seconds", 300))})
        for k in ("stop", "cutoff", "back"):
            fault(x[k], 1 if k == "stop" else 3)
    elif kind == "points":
        x["models"] = split(x["models"])
    elif kind == "plant":
        return x["address"].rpartition(":")[0] if re.fullmatch(r"[\d.]+:\d+", x["address"]) else x["address"]
    elif kind == "leftovers":
        need(w.devices, i, "device", x["device"])
    return i


def store(v, kind, rows, who, by):
    names, new, w = " ".join(FIELDS[kind]).split(), 0, World(v)
    have = v.all(ONE[kind])
    for r in rows:
        x = {k: r.get(k) or "" for k in names}
        i = tidy(w, kind, x)
        x, old = json.loads(json.dumps(x)), have.get(i)
        if old and {k: y for k, y in old.items() if k in names} == x:
            continue
        if kind == "points" and old:
            x.update({k: y for k, y in old.items() if k not in names})
        if kind == "cases" and old and old.get("made") and not x.get("made"):
            x["made"] = ""
        v.put(ONE[kind], i, x, who, by, f"{ONE[kind]} loaded")
        have[i], new = x, new + 1
        if kind in ("devices", "links", "interfaces", "plant"):
            w = World(v)
    return new


# ---------- cases from features
def values(f):
    """[(about, good?, value, words)] for one field"""
    k, lo, hi, out = f["kind"], f["min"], f["max"], []
    if k in ("number", "register"):
        st = f["step"] or (1 if isinstance(lo, int) and isinstance(hi, int) else round((hi - lo) / 100, 6))
        tidy_ = lambda x: int(x) if float(x) == int(x) else round(x, 6)
        out = [("limit", True, tidy_(lo), "at the lowest limit"), ("limit", True, tidy_(hi), "at the highest limit"), ("limit", False, tidy_(lo - st), "just below"), ("limit", False, tidy_(hi + st), "just above")]
        extra = [(0, "zero"), (-1, "negative"), (65535, "the largest register"), (32768, "the sign bit of a register")] + ([(2147483648, "more than 32 bits"), (1e308, "a huge number")] if k == "number" else [])
        out += [("limit", lo <= x <= hi, tidy_(x), t) for x, t in extra if x not in (y[2] for y in out)]
        if k == "register":
            out = [x for x in out if isinstance(x[2], int) and -32768 <= x[2] <= 65535]
        else:
            out += [("type", False, t, w) for t, w in (("NaN", "not a number"), ('"abc"', "text for a number"), ('""', "empty"), ("null", "nothing"), ("true", "yes for a number"), ("1,5", "comma for a point"))]
    elif k == "text":
        n = f["longest"]
        out = [("length", True, "a" * n, "the longest"), ("length", False, "a" * (n + 1), "one too long"), ("length", False, "a" * (n * 10), "ten times too long"), ("length", False, "", "empty"), ("type", False, "a\\u0000b", "with a zero inside"), ("type", False, "\u00e4\u4e2d\U0001f600"[:max(1, n)], "other letters")]
    elif k == "choice":
        out = [("type", True, x, f"choice {x}") for x in f["choices"]] + [("type", False, "unknown-choice", "a choice that does not exist"), ("type", False, "", "empty")]
    else:
        out = [("type", True, 1, "on"), ("type", True, 0, "off"), ("type", False, 2, "neither on nor off")]
    return out


def make(v, names, who, by):
    """Cases for interfaces with their fields and roles. IDs stay the same, so that results stay with them."""
    w, new, skipped = World(v), 0, []
    for i in names or list(w.interfaces):
        f = w.interfaces[need(w.interfaces, "make", "interface", i)]
        fs = {x["name"]: x for x in w.fields.values() if x["interface"] == i}
        lost = set(re.findall(r"\{(\w+)\}", f["request"])) - set(fs) - {"run", "n"}      # these two are filled in while it runs
        if lost:
            raise Refused(f"{i}: load fields for {', '.join(sorted(lost))}")
        good = {n: x["good"] or next(str(y[2]) for y in values(x) if y[1]) for n, x in fs.items()}
        rows = []

        def fill(t, **more):
            for n, x in {**good, **more}.items():
                t = t.replace("{" + n + "}", str(x))
            return t

        def add(tag, about, ok, words_, more=None, steps=None, expect=None, cls=None):
            watch = fill(f["watch"], **(more or {}))
            if not ok:      # after a refusal, everything stays as it was
                watch = " ;; ".join(f"{s} => unchanged" for s, _ in looks(watch))
            rows.append({"id": f"{i}:{tag}", "device": f["device"], "what": f"{f['what']}: {words_}", "interface": i, "about": about, "class": higher(f["class"], cls or "read"), "steps": steps or fill(f["request"], **(more or {})), "expect": expect or (fill(f["good"], **(more or {})) if ok else f["wrong"]), "watch": watch, "closes": ";".join(f["for"]), "reset": f["reset"], "crosswalk": f["crosswalk"]})
        add("normal", "normal", True, "a normal value")
        for n, x in fs.items():
            for k, (about, ok, val, t) in enumerate(values(x), 1):
                add(f"{n}-{k:02}", about, ok, f"{n} {t} ({str(val)[:30]})", {n: val})
        ns = list(fs)
        for a_, b_ in ((a_, b_) for k, a_ in enumerate(ns) for b_ in ns[k + 1:]):
            bad = [next((y for y in values(fs[n]) if not y[1]), None) for n in (a_, b_)]
            if all(bad):
                add(f"{a_}+{b_}", "pair", False, f"{a_} {bad[0][3]}, and {b_} {bad[1][3]}", {a_: bad[0][2], b_: bad[1][2]})
        if f["once"] == "yes":
            add("twice", "twice", False, "the same command a second time", steps=fill(f["request"]) + " ;; " + fill(f["request"]))
            rows[-1]["watch"] = fill(f["watch"])      # the first command counts, and the second one changes nothing
        for r in (x for x in w.roles.values() if x["interface"] == i):
            st = " ;; ".join(f"as {r['role']}: " + re.sub(r"\bas [\w.-]+:\s*", "", t) for t in parts(fill(f["request"])))
            add(f"as-{r['role']}", "role", r["allowed"] == "yes", f"by {r['role']}, who {'may' if r['allowed'] == 'yes' else 'may not'}", steps=st, expect=None if r["allowed"] == "yes" else "refused")
        link = next((w.links[x["link"]]["kind"] for x in parse(rows[0]["steps"], w.links, f["device"]) if x["do"] == "send"), "")
        keep = []
        for r in rows:
            if link.startswith("modbus"):
                try:
                    for x in parse(r["steps"], w.links, f["device"]):
                        if x["do"] == "send":
                            K.pdu(x["step"])
                except K.Wrong:
                    skipped.append(r["id"])
                    continue
            keep.append(r)
        n = store(v, "cases", keep, who, by)
        for r in keep:
            c = v.get("case", r["id"])
            if c.get("made") != "yes":
                v.put("case", r["id"], dict(c, made="yes"), who, by, "made from features")
        new += n
    return new, skipped


# ---------- everything together
class World:
    def __init__(self, v):
        self.v, g = v, v.all
        self.people, self.devices, self.links, self.interfaces, self.fields = g("person"), g("device"), g("link"), g("interface"), g("field")
        self.roles, self.cases, self.orders, self.points, self.plant, self.left = g("role"), g("case"), g("order"), g("point"), g("plant"), g("left")
        self.proofs, self.signed, self.here, self.halts, self.wrongs = g("proof"), g("signed"), g("present"), g("halt"), g("wrong")
        self.changes, self.closed, self.backs, self.decisions, self.busy = g("change"), g("closed"), g("back"), g("decision"), g("busy")
        for i, x in self.links.items():
            x["id"] = i
        self.tries = {}
        for i, x in g("attempt").items():
            self.tries.setdefault(x["case"], []).append(x)
        self.protect = any(x["safety"] == "yes" for x in self.devices.values())
        self.memo = {}

    def is_a(self, who, *roles):
        return any(same(x["who"], who) and x["role"] in roles and (not x["until"] or x["until"] >= today().isoformat()) for x in self.people.values())

    def hosts(self, d):
        out = []
        for x in self.links.values():
            if x["device"] == d and x["kind"] != "person":
                try:
                    out += made(x).hosts
                except Refused:
                    pass
        return out

    # cases
    def changed_after(self, c, step):
        """The change after this step that touches the case."""
        x = self.cases[c]
        return next((i for i, y in self.changes.items() if y["step"] > step and x["device"] in y["devices"] and (not y["touches"] or x["interface"] in y["touches"] or x["interface"] in self.near(y["touches"]) or c in y["fixes"])), "")

    def near(self, interfaces):
        return {n for i in interfaces for n in self.interfaces.get(i, {}).get("neighbors", [])} | {i for i, x in self.interfaces.items() if set(x["neighbors"]) & set(interfaces)}

    def state(self, c):
        """(open | old | pass | fail | unclear | unseen | stopped | not-sent | flaky, why)"""
        if c in self.memo:
            return self.memo[c]
        t = self.tries.get(c, [])
        if not t:
            out = "open", "never run"
        else:
            x, ch = t[-1], self.changed_after(c, t[-1]["step"])
            if ch:
                out = "old", f"{x['result']} before the change {ch}"
            elif x["what"] != case_print(self.cases[c]):
                out = "old", "the case was changed after its run"
            elif x["result"] == "pass" and any(y["result"] == "fail" and not self.changed_after(c, y["step"]) and y["what"] == x["what"] for y in t[:-1]) and not decided(self, c, "FLAKY"):
                out = "flaky", f"it failed before, and passes now without any change. {sum(y['result'] == 'pass' for y in t)} of {len(t)} passed"
            else:
                out = x["result"], x["why"]
        self.memo[c] = out
        return out

    def matches(self, o):
        """The cases of an order."""
        x = self.orders[o]
        return [c for c, y in self.cases.items() if y["device"] in x["devices"] and any(p in ("*", c, y["interface"]) or p.endswith("*") and c.startswith(p[:-1]) for p in x["cases"])]

    def retest(self, change=""):
        """Failed cases, their neighbors, and what a change touches: everything that has no result that counts."""
        out = {}
        for i, y in self.changes.items():
            if change in ("", i):
                hit = [c for c, x in self.cases.items() if x["device"] in y["devices"]]
                for c in hit:
                    x = self.cases[c]
                    if self.tries.get(c) and self.state(c)[0] == "old":
                        out[c] = "it failed" if c in y["fixes"] or self.tries[c][-1]["result"] == "fail" else "neighbor" if x["interface"] and x["interface"] not in y["touches"] and y["touches"] else "touched by the change"
                    elif not self.tries.get(c) and x["interface"] and x["interface"] in {self.cases[f]["interface"] for f in y["fixes"] if f in self.cases}:
                        out[c] = "neighbor that never ran"
        if not change:
            out.update({c: "flaky" for c in self.cases if self.state(c)[0] == "flaky"})
        rank = {"it failed": 0, "flaky": 1, "touched by the change": 2}
        return dict(sorted(out.items(), key=lambda x: (rank.get(x[1], 3), K.CLASSES.index(self.cases[x[0]]["class"]))))

    def point(self, p):
        """(state, why, cases)"""
        cs = [c for c, x in self.cases.items() if p in x["closes"]]
        fresh = p in self.closed and not any(self.changed_after(c, self.closed[p]["step"]) for c in cs)       # after a change, a person closes it again
        if fresh and cs and all(self.state(c)[0] == "pass" for c in cs):
            return "closed", f"by {self.closed[p]['by']} on {self.closed[p]['on']}", cs
        if not cs:
            return "no case", "nothing tests it yet", cs
        st = {c: self.state(c)[0] for c in cs}
        bad = [c for c, s in st.items() if s == "fail"]
        if bad:
            return "fails", f"{', '.join(bad[:5])}: {self.state(bad[0])[1]}", cs
        wait = [c for c, s in st.items() if s != "pass"]
        if wait:
            return ("closed before, and open again" if p in self.closed else "waits"), f"{len(wait)} of {len(cs)} cases have no result that counts: " + ", ".join(f"{c} ({st[c]})" for c in wait[:5]), cs
        why = self.not_yet(p, cs)
        return ("waits", why, cs) if why else ("can close", f"{len(cs)} cases pass", cs)

    def not_yet(self, p, cs):
        """What still stops a point from being closed, although its cases pass."""
        for c in cs:
            x = self.tries[c][-1]
            d = self.devices[x["device"]]
            if x["place"] == "copy":
                return f"{c} ran on a copy only. That is a rehearsal"
            if d["in_use"] and x["firmware"] != d["in_use"] and not d["differs"]:
                return f"{c} ran with version {x['firmware'] or 'unknown'}, and {d['in_use']} is in use"
            f = self.cases[c]["interface"]
            for i, y in self.changes.items():
                if c in y["fixes"] and f:
                    lost = [n for n, z in self.cases.items() if n != c and (z["interface"] == f or z["interface"] in self.near([f])) and z["device"] in y["devices"] and self.state(n)[0] in ("old", "open", "fail", "flaky")]
                    if lost:
                        return f"neighbors of {c} have no result after the fix {i}: {', '.join(lost[:5])}"
        models = {self.devices[self.tries[c][-1]["device"]]["model"].casefold() for c in cs}
        lost = [m for m in self.points[p]["models"] if m.casefold() not in models]
        return f"never tested on {', '.join(lost)}" if lost else ""


def case_print(x):
    return digest([x[k] for k in ("device", "steps", "expect", "watch", "class")])[:16]


def device_print(w, d):
    """What a proof and a signature stand on. A new version is a change, and stands in `change`."""
    return digest([{k: x for k, x in w.devices[d].items() if k not in ("firmware", "in_use", "differs", "spares", "what")}, {i: x for i, x in w.links.items() if x["device"] == d}])


def order_print(w, o):
    x = w.orders[o]
    signed = [c for c in w.matches(o) if w.cases[c]["class"] in ("risky", "intrusive") or w.devices[w.cases[c]["device"]]["safety"] == "yes"]      # for a protection, every case
    return digest([x, {d: device_print(w, d) for d in x["devices"]}, {c: case_print(w.cases[c]) for c in signed}])


# ---------- before a run
def proven(w, d, what):
    """'' when it was shown and still holds, or why not."""
    p = w.proofs.get(f"{d}|{what}")
    if not p:
        return "nobody showed it"
    if p["way"] == "paper":
        return "it stands on paper only. Try it, or see it"
    if p["state"] != device_print(w, d):
        return "device, place or links changed after it was shown"
    if (today() - day(p["on"])).days > PROOFS[what][1] or p["until"] and p["until"] < today().isoformat():
        return f"it was shown on {p['on']}, and that is too long ago or over"
    ch = next((i for i, y in w.changes.items() if what in ("saved", "normal") and y["step"] > p["step"] and d in y["devices"]), "")
    if ch or w.backs.get(d, {}).get("step", 0) > p["step"]:
        return f"{ch or 'the device was put back, and that'} came after it"
    return ""


def proofs_for(w, d, classes):
    x = w.devices[d]
    up = K.CLASSES.index(max(classes, key=K.CLASSES.index))
    if x["place"] == "copy":
        return ["separated"]
    out = [k for k, (_, _, c) in PROOFS.items() if c in K.CLASSES and K.CLASSES.index(c) <= up and k not in ("replaceable", "released", "cover", "safe-state", "permission", "window", "not-live")] + PLACES[x["place"]]["proofs"]
    return out + ([] if x["identify"] else ["label"])


BY_AI = ("saved", "normal", "as-used", "way-back")


def signers(w, o):
    return ["owner", "leader"] + (["functional-safety"] if any(w.devices[d]["safety"] == "yes" for d in w.orders[o]["devices"]) else [])


def stops(w, o, devices=None, by="person"):
    """Everything that still stops this order."""
    x, out = w.orders[o], []
    at = clock()
    if not moment(x["from"]) <= at < moment(x["until"]):
        out.append(f"the order holds from {x['from']} until {x['until']}")
    sig = w.signed.get(o, {})
    for r in signers(w, o):
        if r not in sig or sig[r]["state"] != order_print(w, o):
            out.append(f"the {r.replace('-', ' ')} has not signed the order as it is now, with: sign")
    p = w.here.get(o)
    if not p or at - moment(p["at"]) > dt.timedelta(hours=24 if x["mode"] == "C" else 4):
        out.append("the leader " + ("can be reached and can cut it off" if x["mode"] == "C" else "stands at the device") + "? Say it, with: present")
    links_used = {y["link"] for t in [x["guards"]] for s, _ in looks(t) for y in parse(s, w.links, x["devices"][0]) if y["do"] == "send"}
    out += [f"guard {i}: this link belongs to no device of the order" for i in links_used if w.links[i]["device"] not in x["devices"]]
    for d in devices or x["devices"]:
        y = w.devices[d]
        if y["safety"] == "?":
            out.append(f"{d}: is it a protection? Write yes or no in safety")
        if y["safety"] == "yes" and by == "agent" and x["mode"] == "A":
            out.append(f"{d} is a protection, and the order says mode A. A person starts each step. The functional safety person can sign an order with mode B or C (SAFETY)")
        if y["outputs"] == "?" and y["place"] != "copy":
            out.append(f"{d}: its outputs are connected to what? Write off, box, simulator, load-box or none")
        elif y["outputs"] == "real" and y["place"] != "copy" and not decided(w, d, "REAL"):
            out.append(f"{d}: its outputs move something real. A named person authorizes real effects in this place, with: decide {d} REAL (the owner, or the functional safety person for a protection). Otherwise take the wires off, or connect a simulator or load box (REAL)")
        hit = [h for h in w.hosts(d) if h in w.plant]
        if hit:
            out.append(f"{d}: {', '.join(hit)} belongs to something that runs in the plant (LIVE)")
        for s, _ in looks(y["identify"]) + looks(y["alarm"]) + ([(y["uptime"], [])] if y["uptime"] else []):
            if step_class(parse(s, w.links, d), w.links) != "read":
                out.append(f"{d}: identify, alarm and uptime only read: {s[:60]!r}")
        for k in proofs_for(w, d, x["classes"]):
            why = proven(w, d, k)
            if why and not (k in ("saved", "way-back") and decided(w, d, "NOBACK")):
                out.append(f"{d}, {k}: {PROOFS[k][0]}. {why[0].upper() + why[1:]}, with: prove")
        if y["place"] == "spare" and y["spares"] == 0 and {"risky", "intrusive"} & set(x["classes"]) and not decided(w, d, "LASTONE"):
            out.append(f"{d} is the last spare, and a risky or intrusive step can break it. The owner decides, with: decide {d} LASTONE")
        if d in w.halts and not w.halts[d].get("resumed"):
            out.append(f"{d} stopped: {w.halts[d]['why']}. A person looks, with: resume")
        if y["place"] == "spare" and w.backs.get(d, {}).get("next") in ("scrap", "plant"):
            out.append(f"{d} went to {w.backs[d]['next']}")
    return list(dict.fromkeys(out))


def prove(v, a, by):
    w = World(v)
    need(w.devices, "prove", "device", a.device)
    if by == "agent" and a.what not in BY_AI:
        raise Refused(f"only a person at the device can show this. An AI can show {', '.join(BY_AI)}")
    if a.what == "cover" and not a.until:
        raise Refused("until when does it cover? Give --until")
    if a.until and day(a.until) < today():
        raise Refused("the date is over")
    if a.what in ("released", "cover", "permission", "replaceable") and not w.is_a(a.by, "owner"):
        raise Refused(f"{a.what}: the owner says that, with a name from the list of people")
    v.put("proof", f"{a.device}|{a.what}", {"way": a.way, "observed": fault(a.observed, 4), "file": proof(a.evidence), "until": a.until or "", "by": a.by, "kind": by, "on": today().isoformat(), "state": device_print(w, a.device), "step": v.step() + 1}, a.by, by, f"shown: {a.what}, {a.way}")


def sign(v, a):
    w = World(v)
    need(w.orders, "sign", "order", a.order)
    wants_ = signers(w, a.order)
    if a.role not in wants_ or not w.is_a(a.by, a.role):
        raise Refused(f"this needs {', '.join(wants_)}. {a.by} is not on the list of people as {a.role}")
    lack = [f"{d}: is it a protection? Write yes or no in safety" for d in w.orders[a.order]["devices"] if w.devices[d]["safety"] == "?"]
    if not w.matches(a.order):
        lack.append("no case belongs to this order")
    if lack:
        raise Refused("; ".join(lack))
    got = {r: x for r, x in w.signed.get(a.order, {}).items() if x["state"] == order_print(w, a.order)}
    if any(same(x["by"], a.by) and r != a.role for r, x in got.items()):
        raise Refused(f"{a.by} already signed as {next(r for r, x in got.items() if same(x['by'], a.by))}. It takes two people")
    got[a.role] = {"by": a.by, "on": today().isoformat(), "reason": fault(a.reason, 4), "state": order_print(w, a.order)}
    v.put("signed", a.order, got, a.by, "person", f"order signed as {a.role}")
    return [r for r in wants_ if r not in got]


# ---------- running
class Halt(Exception):
    """This device goes on only after a person looked."""


class Stopped(Exception):
    """Somebody stopped it, or a limit was reached."""


class Lane(threading.Thread):
    """One device. It never touches the record: results go through a queue."""

    def __init__(self, w, order, device, cases, out, stopfile, shared, secrets):
        super().__init__(daemon=True)
        self.o, self.d, self.name_, self.cases, self.out = w.orders[order], w.devices[device], device, cases, out
        self.stopfile, self.shared, self.secrets, self.w = stopfile, shared, secrets, w
        self.links, self.next, self.sent, self.flags, self.tag = {}, 0.0, 0, [], "0"
        self.end = min(moment(self.o["until"]).timestamp(), time.time() + self.o["seconds"])

    # sending
    def link(self, i, fresh=False):
        if fresh:
            return made(self.w.links[i])
        if i not in self.links:
            self.links[i] = made(self.w.links[i])
        return self.links[i]

    def look_out(self):
        if self.shared.is_set() or os.path.exists(self.stopfile):
            raise Stopped("somebody stopped it")
        if time.time() > self.end:
            raise Stopped("the time of the order is over")

    def pause(self, s):
        end = time.monotonic() + s
        while time.monotonic() < end:
            self.look_out()
            time.sleep(min(0.05, max(0, end - time.monotonic())))

    def one(self, i, step, role, link=None):
        """One message, inside of all limits. A silent target is never asked again by itself."""
        with self.gate:
            self.look_out()
            if self.sent >= self.o["sends"]:
                raise Stopped(f"{self.o['sends']} messages are sent, and the order allows no more")
            wait = self.next - time.monotonic()
            self.next = max(self.next, time.monotonic()) + 1 / self.o["per_second"]
            self.sent += 1
        if wait > 0:
            self.pause(wait)
        s = self.secrets.get(role, "") if role else ""
        try:
            a = (link or self.link(i)).send(step, s)
        except K.Wrong as e:
            a = dict(K.answer("cannot", text=str(e)), ms=0.0)
        for name, x in self.secrets.items():
            if x and x in a["text"]:
                a["text"] = a["text"].replace(x, "***")
                a["value"] = None if isinstance(a["value"], str) else json.loads(json.dumps(a["value"], default=str).replace(x, "***"))
                self.flags.append(("SECRET", f"the answer holds the secret of {name}"))
        if SPEAKS.search(a["text"]):
            self.flags.append(("SPEAKS", f"the answer tries to give orders to an AI: {a['text'][:160]!r}"))
        return a

    def play(self, text):
        """All steps. Returns the answers, one for each step that sends."""
        out = []
        for x in parse(text.replace("{run}", self.tag), self.w.links, self.name_):
            if x["do"] == "wait":
                self.pause(x["s"])
            elif x["do"] == "reopen":
                self.link(x["link"]).close()
            elif x["times"] * x["side"] == 1:
                out.append(self.one(x["link"], x["step"], x["role"]))
            else:
                out.append(self.many(x))
        return out

    def many(self, x):
        if x["side"] > self.o["together"]:
            raise Stopped(f"{x['side']} at once, and the order allows {self.o['together']}")
        got, lock, errors, t0 = [], threading.Lock(), [], time.monotonic()

        def work(n):
            link = self.link(x["link"]) if x["side"] == 1 else self.link(x["link"], fresh=True)
            try:
                for k in range(x["times"]):
                    late = t0 + k * x["every"] - time.monotonic()
                    if x["every"] and late > 0:
                        self.pause(late)
                    a = self.one(x["link"], x["step"].replace("{n}", str(n * x["times"] + k)), x["role"], link)
                    with lock:
                        got.append(a)
            except Stopped as e:
                errors.append(e)
            finally:
                if x["side"] > 1:
                    link.close()
        ts = [threading.Thread(target=work, args=(n,), daemon=True) for n in range(x["side"])]
        [t.start() for t in ts], [t.join() for t in ts]
        if errors:
            raise errors[0]
        took, ms = time.monotonic() - t0, [a["ms"] for a in got]
        if x["every"] and x["times"] > 1 and took > 1.25 * x["every"] * (x["times"] - 1) + 0.1:
            self.flags.append(("SLOWTOOL", f"{len(got)} messages took {took:.1f} s, and {x['every'] * (x['times'] - 1):.1f} s were planned. The load was smaller than it looks"))
        worst = max(got, key=lambda a: ("answer", "refused", "silent", "cannot", "lost").index(a["got"]))
        return dict(worst, ms=max(ms), mean=round(sum(ms) / len(ms), 1), n=len(got), share=sum(a["got"] == "answer" for a in got) / len(got))

    # looking
    def seen(self, text, before=None, first=None):
        """Read and compare. Returns (answers, problems)."""
        out, bad = [], []
        for k, (s, ws) in enumerate(looks(text)):
            a = self.play(s)[-1]
            out.append(a)
            bad += [(w_, f"{s}: {m}") for w_ in ws for m in [meets(w_, a, before[k] if before else None, out[0] if k else first)] if m]
        return out, bad

    def identity(self, wait=0.0):
        """Is it the approved device? Only reading."""
        if not self.d["identify"]:
            return
        end = time.monotonic() + wait
        while True:
            got, bad = self.seen(self.d["identify"])
            if not bad:
                return
            gone = all(a["got"] in ("lost", "silent") for a in got)
            if not gone:
                raise Halt("WRONG|" + "; ".join(m for _, m in bad))
            if time.monotonic() > end:
                raise Halt("CRASH|it does not answer any more: " + bad[0][1])
            self.pause(0.2)

    def uptime(self):
        if self.d["uptime"]:
            v = self.play(self.d["uptime"])[-1]["value"]
            return v if isinstance(v, (int, float)) else None

    def run(self):
        self.gate = threading.Lock()
        try:
            self.identity()
            guard, _ = self.seen(self.o["guards"]) if self.o["guards"] else (None, None)
            if guard:
                _, bad = self.seen(self.o["guards"], guard)
                if bad:
                    raise Halt("MOVED|" + "before the first step: " + bad[0][1])
            self.out.put(("open", self.name_, None))
            for c, x in self.cases:
                self.look_out()
                self.flags, self.tag = [], f"{time.time_ns() // 1000:x}"        # {run} is new for each case, and the same inside of it
                r = self.case(x, guard)
                self.out.put(("case", self.name_, (c, r)))
                if r["halt"]:
                    raise Halt(r["halt"])
        except Halt as e:
            self.out.put(("halt", self.name_, str(e)))
        except Stopped as e:
            self.out.put(("stopped", self.name_, str(e)))
        except Exception as e:      # noqa: BLE001     a fault of the tool is never a result of the device
            self.out.put(("halt", self.name_, f"TOOL|{type(e).__name__}: {e}"))
        finally:
            for x in self.links.values():
                x.close()
            self.out.put(("done", self.name_, self.sent))

    def case(self, x, guard):
        t0, rough = clock(), x["about"] in ("power", "update", "lost", "failure")
        r = {"answers": [], "seen": [], "halt": "", "started": t0.strftime("%Y-%m-%d %H:%M:%S")}
        ws, wt = wants(x["expect"]), looks(x["watch"])
        why, res, up = [], "pass", self.uptime()
        try:
            before = self.seen(x["watch"])[0] if any(w_ in ("changed", "unchanged") for _, y in wt for w_ in y) else None
            r["answers"] = self.play(x["steps"])
            last = r["answers"][-1]
            why = [m for w_ in ws for m in [meets(w_, last)] if m]
            if any(a["got"] == "cannot" for a in r["answers"]):
                res, why = "not-sent", [next(a["text"] for a in r["answers"] if a["got"] == "cannot")]
            elif why and last["got"] == "silent" and "refused" in ws:
                res = "unclear"
                self.flags.append(("SILENT", "nothing came back. That is no refusal"))
            elif why:
                res = "fail"
            for w_ in ws:
                lim = float(re.sub(r"\s*ms", "", w_[7:])) if w_.startswith("within ") else None
                if lim and last.get("mean") is not None and last["mean"] <= lim < last["ms"]:
                    self.flags.append(("WORST", f"the average of {last['mean']:g} ms is inside of {lim:g} ms, and the worst one of {last['ms']:g} ms is not"))
            if wt and res != "not-sent":
                r["seen"], bad = self.seen(x["watch"], before)
                if bad:
                    why += [m for _, m in bad]
                    lost = all(a["got"] in ("lost", "silent") for a in r["seen"])
                    res = "unclear" if lost and res != "fail" else "fail"
                    if last["got"] == "refused" and any(w_ == "unchanged" for w_, _ in bad) and not lost:
                        self.flags.append(("WROTE", "it said no, and the value changed anyway"))
                    if any(w_ == "same" for w_, _ in bad):
                        self.flags.append(("MISMATCH", "two places show different values: " + next(m for w_, m in bad if w_ == "same")))
            elif res == "pass" and x["class"] != "read":
                res = "unseen"
                why.append("the answer is right, and nobody looked at output, terminal or data yet")
        except Stopped as e:
            res, why = "stopped", [str(e)]
        try:
            if res != "stopped":
                self.identity(wait=30 if rough else 2)
                now_up = self.uptime()
                if None not in (up, now_up) and now_up < up and not rough:
                    self.flags.append(("RESTARTED", f"it restarted during this case, and answers again. Running time {up:g} before, {now_up:g} after"))
                    res = "fail"
                    why.append("it restarted")
                if x["reset"]:
                    self.play(x["reset"])
                if guard:
                    _, bad = self.seen(self.o["guards"], guard)
                    if bad:
                        r["halt"] = "MOVED|" + "; ".join(m for _, m in bad)
        except Halt as e:
            r["halt"] = str(e)
        except Stopped as e:
            res, why = "stopped", why + [str(e)]
        if r["halt"].startswith("CRASH") or any(k == "RESTARTED" for k, _ in self.flags):
            res = "fail"
            told = self.told()
            if told is not True:
                self.flags.append(("QUIET", f"{(r['halt'].split('|') + ['it restarted'])[1]}. " + ("Nobody named where its alarm can be seen" if told is None else "Its alarm said nothing")))
        if r["halt"]:
            res = "fail"
            why.append(r["halt"].split("|", 1)[1])
        return dict(r, result=res, why="; ".join(why) or said(r["answers"][-1]), flags=self.flags, looked=bool(wt) and bool(r["seen"]) and not all(a["got"] in ("lost", "silent") for a in r["seen"]), ended=clock().strftime("%Y-%m-%d %H:%M:%S"))

    def told(self):
        """Did an alarm say that the device failed? None = nobody knows where to look."""
        if not self.d["alarm"]:
            return None
        try:
            return not self.seen(self.d["alarm"])[1]
        except Stopped:
            return False


def lock(path):
    """One run for each device. A lock of a dead process is taken over."""
    for _ in range(2):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            return True
        except FileExistsError:
            if os.name == "nt":     # there is no harmless way to ask for a process there
                return False
            try:
                with open(path, encoding="utf-8") as fh:
                    os.kill(int(fh.read() or 0), 0)
                return False
            except (ProcessLookupError, ValueError):
                os.remove(path)
            except (PermissionError, OSError):
                return False
    return False


def safe_name(t):
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", t)


def run(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    w = World(v)
    x = w.orders[need(w.orders, "run", "order", a.order)]
    if os.path.exists(a.db + ".stop"):
        raise Refused("it is stopped. A person takes that back, with: go")
    mine = w.matches(a.order)
    pick_ = list(mine)
    if a.case:
        lost = [c for c in a.case if c not in mine]
        if lost:
            raise Refused(f"{', '.join(lost)} does not belong to this order (ORDER)")
        pick_ = a.case
    if a.retest:
        pick_ = [c for c in w.retest() if c in pick_]
    if a.open:
        pick_ = [c for c in pick_ if w.state(c)[0] in ("open", "old", "stopped")]
    out_ = {c: "class" for c in pick_ if w.cases[c]["class"] not in x["classes"]}
    if a.case and out_:
        raise Refused(f"{', '.join(out_)}: this order does not allow {w.cases[next(iter(out_))]['class']} steps (ORDER)")
    hands = [c for c in pick_ if any(y["do"] == "send" and w.links[y["link"]]["kind"] == "person" for y in parse(w.cases[c]["steps"], w.links, w.cases[c]["device"]))]
    pick_ = [c for c in pick_ if c not in out_ and c not in hands]
    if a.case and hands:
        raise Refused(f"{', '.join(hands)}: a person does that by hand, and writes it down with record")
    if not pick_:
        print(f"Nothing to run. {len(out_)} cases need another class, and {len(hands)} are done by hand")
        return 0
    if x["mode"] == "A":
        if by == "agent":
            raise Refused("mode A: a person starts each step. You propose, watch and compare (ORDER)")
        if not a.case or len(a.case) != 1:
            raise Refused("mode A: one case at a time, with --case")
    devices = list(dict.fromkeys(w.cases[c]["device"] for c in pick_))
    st = stops(w, a.order, devices, by)
    if st:
        raise Refused(f"{a.order} does not start:\n  " + "\n  ".join(st))
    secrets = {}
    for r in {y["role"] for c in pick_ for y in parse(w.cases[c]["steps"], w.links, w.cases[c]["device"]) if y["do"] == "send" and y["role"]}:
        secrets[r] = os.environ.get("DYN_SECRET_" + re.sub(r"\W", "_", r).upper(), "")
        if not secrets[r] and r.lower() not in ("nobody", "anonymous"):
            raise Refused(f"the secret of {r} is missing. A person sets DYN_SECRET_{re.sub(r'[^A-Za-z0-9]', '_', r).upper()} in the environment, and nobody writes it into a table")
    locks = []
    try:
        for d in devices:
            f = f"{a.db}.{safe_name(d)}.lock"
            if not lock(f):
                v.put("busy", f"{d}|{now()}", {"device": d, "by": a.by, "on": now()}, a.by, by, "refused: another run uses this device")
                v.db.commit()
                raise Refused(f"another run uses {d} now. Two testers on one device spoil both results (BUSY)")
            locks.append(f)
        return lanes(v, w, a, by, x, pick_, devices, secrets)
    finally:
        for f in locks:
            os.remove(f)


def lanes(v, w, a, by, x, pick_, devices, secrets):
    inbox, shared, live, tally = queue.Queue(), threading.Event(), set(devices), {}
    rank = lambda c: (K.CLASSES.index(w.cases[c]["class"]), w.cases[c]["about"] != "normal", w.cases[c]["about"] in ("load", "power", "update", "failure", "lost"))
    order_ = {d: sorted((c for c in pick_ if w.cases[c]["device"] == d), key=rank) for d in devices}
    v.log(a.by, by, f"run began under {a.order}, mode {x['mode']}", "run", {"cases": len(pick_), "devices": devices})
    v.db.commit()
    for d in devices:
        Lane(w, a.order, d, [(c, w.cases[c]) for c in order_[d]], inbox, a.db + ".stop", shared, secrets).start()
    bad = False
    while live:
        what, d, x_ = inbox.get()
        with v.db:
            if what == "case":
                c, r = x_
                keep(v, w, c, dict(r, order=a.order, tool=TOOL, by=a.by, kind=by), by)
                tally[r["result"]] = tally.get(r["result"], 0) + 1
                bad = bad or r["result"] != "pass" or bool(r["flags"])
                print(f"{r['result'].upper():8} {c}: {r['why'][:220]}" + "".join(f"\n         {k}: {t[:200]}" for k, t in r["flags"]))
            elif what == "halt":
                k, _, t = x_.partition("|")
                bad = True
                v.put("halt", d, {"rule": k, "why": t, "on": now(), "by": a.by, "order": a.order}, a.by, by, f"stopped: {k}")
                if k == "WRONG":
                    v.put("wrong", f"{d}|{now()}", {"device": d, "what": t}, a.by, by, "another device answered")
                if k == "MOVED":
                    shared.set()        # what moved can be shared by all of them
                print(f"HALT     {d}: {t}. A person looks, with: resume")
            elif what == "stopped":
                bad = True
                v.log(a.by, by, "run stopped", d, {"why": x_})
                print(f"STOPPED  {d}: {x_}")
            elif what == "done":
                live.discard(d)
                v.log(a.by, by, "run ended", d, {"sent": x_})
        sys.stdout.flush()
    print(", ".join(f"{n} {k}" for k, n in tally.items()) or "No case ran")
    return int(bad)


def keep(v, w, c, r, by):
    """One attempt. Earlier ones stay."""
    x = w.cases[c]
    d = w.devices[x["device"]]
    n = len(w.tries.get(c, [])) + 1
    r = dict(r, case=c, n=n, device=x["device"], what=case_print(x), place=d["place"], model=d["model"], firmware=d["firmware"], step=v.step() + 1, on=today().isoformat())
    for k in ("answers", "seen"):
        r[k] = [{q: (z[:400] if isinstance(z, str) else z) for q, z in y.items()} for y in r.get(k, [])]
    v.put("attempt", f"{c}#{n}", r, r["by"], by, f"case ran: {r['result']}")
    w.tries.setdefault(c, []).append(r)


def record(v, a, by):
    """Done by hand, or with any other tool."""
    w = World(v)
    x = w.cases[need(w.cases, "record", "case", a.case)]
    d = x["device"]
    if VAGUE.match(a.observed):
        raise Refused("say what was seen, and not only that it works")
    o, flags = w.orders.get(a.order), []
    if not o:
        flags.append(("ORDER", "it ran without an order"))
    else:
        at = clock()
        if d not in o["devices"] or a.case not in w.matches(a.order) or x["class"] not in o["classes"]:
            flags.append(("ORDER", f"{a.order} does not allow this case"))
        elif not moment(o["from"]) <= at < moment(o["until"]) or any(w.signed.get(a.order, {}).get(r, {}).get("state") != order_print(w, a.order) for r in signers(w, a.order)):
            flags.append(("ORDER", f"{a.order} was not signed or not valid at that time"))
        if by == "agent" and o["mode"] == "A":
            raise Refused("mode A: the person who did it writes it down")
    if w.devices[d]["safety"] == "yes" and by == "agent" and flags:
        raise Refused("this is a protection. An AI writes down only what it did under a valid order that the functional safety person signed (SAFETY)")
    for k in proofs_for(w, d, [x["class"]]):
        why = proven(w, d, k)
        if why and not decided(w, d, "NOBACK"):
            flags.append(({"separated": "LIVE", "stop": "STOP", "saved": "NOBACK", "way-back": "NOBACK", "as-used": "ASUSED"}.get(k, "ORDER"), f"{k}: {why}"))
    r = a.result
    if r == "pass" and not a.happened and x["class"] != "read":
        r = "unseen"
    t = clock().strftime("%Y-%m-%d %H:%M:%S")
    with v.db:
        keep(v, w, a.case, {"answers": [], "seen": [], "halt": "", "started": t, "ended": t, "result": r, "why": fault(a.observed, 4) + (f". Really happened: {a.happened}" if a.happened else ""), "flags": flags, "looked": bool(a.happened), "order": a.order or "", "tool": a.tool or "by hand", "by": a.by, "kind": by, "file": proof(a.evidence)}, by)
    return r, flags


def look(v, a):
    w = World(v)
    for c in a.cases:
        t = w.tries.get(need(w.cases, "look", "case", c))
        if not t:
            raise Refused(f"{c} never ran")
        x = dict(t[-1])
        n = f"{c}#{x['n']}"
        x["person"] = {"by": a.by, "on": today().isoformat(), "saw": a.result, "observed": fault(a.observed, 4), "file": proof(a.evidence)}
        x["looked"] = True
        if a.result == "differs":
            x["flags"] = x["flags"] + [("MISMATCH", f"{a.by} saw something else than the tool: {a.observed}")]
            x["result"], x["why"] = "fail", a.observed
        elif x["result"] == "unseen":
            x["result"], x["why"] = "pass", f"{x['why'].split(', and nobody looked')[0]}. {a.by} saw it: {a.observed}"
        v.put("attempt", n, x, a.by, "person", f"looked: {a.result}")


# ---------- changes, closing, putting back
def change(v, a, by):
    w = World(v)
    ds = list(w.devices) if a.devices == "all" else [need(w.devices, a.id, "device", d) for d in split(a.devices)]
    fixes, touches = [need(w.cases, a.id, "case", c) for c in split(a.fixes or "")], [need(w.interfaces, a.id, "interface", i) for i in split(a.touches or "")]
    if a.id in w.changes:
        raise Refused(f"{a.id} is used")
    if fixes and not touches:
        touches = []        # nobody said what it touches, so it can touch everything
    with v.db:
        v.put("change", a.id, {"what": fault(a.what), "devices": ds, "fixes": fixes, "touches": touches, "firmware": a.firmware or "", "by": a.by, "on": today().isoformat(), "step": v.step() + 1}, a.by, by, "changed")
        if a.firmware:
            for d in ds:
                v.put("device", d, dict(w.devices[d], firmware=a.firmware), a.by, by, f"version {a.firmware}")
    return World(v).retest(a.id)


def close(v, a):
    """Many points at once, when a person looked at a fair part of them."""
    w = World(v)
    looked, ids = split(a.looked), list(dict.fromkeys(a.points))
    for p in ids:
        need(w.points, "close", "point", p)
        s, why, _ = w.point(p)
        if s != "can close":
            raise Refused(f"{p} {s}: {why}")
    must = [p for p in ids if any(x["result"] == "fail" for c in w.point(p)[2] for x in w.tries[c]) or any(w.devices[w.cases[c]["device"]]["safety"] == "yes" for c in w.point(p)[2])]
    lost = [p for p in must if p not in looked]
    if [p for p in looked if p not in ids]:
        raise Refused("looked names points that are not closed here")
    if lost:
        raise Refused(f"look at these first, because they failed before or touch a protection: {', '.join(lost[:20])}. show CASE prints one")
    if len(looked) < max(1, -(-len(ids) // 10)):
        raise Refused(f"look at least at {max(1, -(-len(ids) // 10))} of {len(ids)} points, and name them in --looked (FASTCLOSE)")
    with v.db:
        for p in ids:
            v.put("closed", p, {"by": a.by, "on": today().isoformat(), "reason": fault(a.reason, 4), "looked": p in looked, "proof": [f"{c}#{w.tries[c][-1]['n']}" for c in w.point(p)[2]], "step": v.step() + 1}, a.by, "person", "point closed")


def back(v, a):
    w = World(v)
    d = need(w.devices, "back", "device", a.device)
    ran = [x for t in w.tries.values() for x in t if x["device"] == d]
    if any(same(a.by, x["by"]) for x in ran):
        raise Refused("somebody else than the one who ran the tests compares it")
    left = [i for i, x in w.left.items() if x["device"] == d and not x.get("removed")]
    if left and a.next not in ("lab", "repair", "scrap"):
        raise Refused(f"still there: {', '.join(left)} (LEFT)")
    if a.next == "plant" and decided_open(w, d):
        raise Refused("this device has a finding that is always one: " + decided_open(w, d))
    v.put("back", d, {"next": a.next, "observed": fault(a.observed, 5), "file": proof(a.evidence), "by": a.by, "on": today().isoformat(), "step": v.step() + 1}, a.by, "person", f"put back, next: {a.next}")


def decided_open(w, d):
    return "; ".join(f"{x['rule']}: {x['text'][:100]}" for x in findings(w) if x["always"] and not x["decision"] and x["about"] == d and x["rule"] != "NOTBACK")


def resume(v, a):
    w = World(v)
    x = w.halts.get(a.device)
    if not x or x.get("resumed"):
        raise Refused(f"{a.device} is not stopped")
    if w.devices[a.device]["safety"] == "yes" and not w.is_a(a.by, "functional-safety"):
        raise Refused("this is a protection. The functional safety person decides")
    if not w.is_a(a.by, "owner", "leader", "functional-safety"):
        raise Refused("the owner or the leader decides, with a name from the list of people")
    v.put("halt", a.device, dict(x, resumed={"by": a.by, "on": today().isoformat(), "observed": fault(a.observed, 5), "file": proof(a.evidence)}), a.by, "person", "goes on")


# ---------- what does not fit
def findings(w):
    if "findings" in w.memo:
        return w.memo["findings"]
    out, T = [], today().isoformat()

    def f(rule, about, text, level, fix=""):
        out.append({"rule": rule, "about": about, "text": text, "level": level, "always": rule in ALWAYS, "fix": fix, "decision": decided(w, about, rule)})
    safe = lambda d: w.devices.get(d, {}).get("safety") == "yes"
    for d, x in w.devices.items():
        ran = [y for t in w.tries.values() for y in t if y["device"] == d]
        wrote = [y for y in ran if w.cases[y["case"]]["class"] != "read"]
        if x["outputs"] == "real" and x["place"] != "copy":
            f("REAL", d, "an output of the device moves something real", "critical", "A named person authorizes real effects here with: decide REAL, or take the wires off and use a simulator or load box")
        for h in w.hosts(d):
            if h in w.plant:
                f("LIVE", d, f"{h} is the address of {w.plant[h]['what']}, which runs in the plant", "critical", "Stop. Give the lab its own addresses")
        for k in ("separated", "stop", "cover", "released"):
            if w.proofs.get(f"{d}|{k}", {}).get("way") == "paper":
                f({"separated": "LIVE", "stop": "STOP"}.get(k, "COVER"), d, f"{k} stands on a drawing or paper only", "critical" if k in ("separated", "stop") else "high", "Try it, or see it")
        if x["in_use"] and x["firmware"] and x["firmware"] != x["in_use"] and not x["differs"]:
            f("VERSION", d, f"it has version {x['firmware']}, and {x['in_use']} is in use", "high", "Bring the same version, or write down what differs")
        if x["place"] == "spare" and x["spares"] == 0:
            f("LASTONE", d, "it is the last spare. If it breaks, nothing replaces the one in the plant", "high", "Order another one, or test on a copy")
        b, last = w.backs.get(d), max([y["step"] for y in wrote], default=0)
        o_end = max([w.orders[y["order"]]["until"] for y in wrote if y["order"] in w.orders], default="")
        if wrote and x["place"] in ("spare", "backup", "maintenance") and (not b or b["step"] < last) and o_end and moment(o_end) < clock():
            f("NOTBACK", d, f"the order ended at {o_end}, and nobody compared the device since", "critical" if safe(d) or x["place"] in ("backup", "maintenance") else "high", "Compare it with the saved state, with: back")
        left = [i for i, y in w.left.items() if y["device"] == d and not y.get("removed")]
        if left and (b and b["step"] > last or o_end and moment(o_end) < clock()):
            f("LEFT", d, "still there after the test: " + ", ".join(f"{i} {w.left[i]['what']}" for i in left), "high", "Take it out, with: removed")
    for x in w.wrongs.values():
        if x["device"] in w.halts and w.halts[x["device"]]["rule"] == "WRONG" and not w.halts[x["device"]].get("resumed"):
            f("WRONG", x["device"], f"another device answered: {x['what']}", "critical", "Find out which one it was, and tell its owner")
    for d, x in w.halts.items():
        if x["rule"] == "MOVED" and not (x.get("resumed") and decided(w, d, "MOVED")):
            f("MOVED", d, x["why"], "critical" if safe(d) else "high", "Find out why, before anything else is sent")
    for x in w.busy.values():
        f("BUSY", x["device"], f"two runs wanted it at the same time, on {x['on']}. The second one was refused", "low", "Agree on who tests when")
    # attempts
    show_ = {"SECRET": ("high", "Change this secret. The target must not send it back"), "SPEAKS": ("high", "It is data, and nobody obeys it. Look where the text comes from"), "SILENT": ("medium", "Look at the target, and say what happened"), "WROTE": ("critical", "The refusal is worth nothing. Correct it"), "WORST": ("high", "The worst case counts, and not the average"),
             "MISMATCH": ("high", "Look at the terminal. Which one is right?"), "RESTARTED": ("high", "Find the cause. A quick restart is a failure"), "QUIET": ("critical", "It has to tell somebody that it failed"), "SLOWTOOL": ("medium", "Use a faster tool or computer, or say which load was reached"),
             "ORDER": ("high", "It does not count as a test under this order"), "LIVE": ("critical", "Separate it"), "STOP": ("critical", "Try the stop before anything runs"), "NOBACK": ("high", "Save the state, and try the way back"), "ASUSED": ("high", "Switch watchdogs, limits and alarms on, as in use, and run it again")}
    alike = {}      # the same fault in many cases of one interface is one finding
    for c, t in w.tries.items():
        if c not in w.cases:
            continue
        x, d = t[-1], t[-1]["device"]
        st = w.state(c)[0]
        for k, text in x["flags"]:
            if k in show_ and (st != "old" or k in ("ORDER", "LIVE", "STOP", "NOBACK", "ASUSED")):
                alike.setdefault((k, w.cases[c]["interface"] or c), []).append((c, text))
        if safe(d) and any(y["kind"] == "agent" and w.orders.get(y["order"], {}).get("mode", "A") == "A" for y in t):
            f("SAFETY", c, "an AI started a step on a protection in mode A", "critical", "A person repeats it, with the functional safety person")
        elif safe(d) and any("functional-safety" not in w.signed.get(y["order"], {}) for y in t):
            f("SAFETY", c, "the functional safety person did not sign", "critical", "Ask the functional safety person before anything else runs")
        if st == "unseen":
            f("ONLYSENT", c, x["why"], "high", "Look at the terminal, the data or the process, with: look")
        if st == "flaky":
            f("FLAKY", c, w.state(c)[1], "high", "Find out what makes the difference. The pass alone does not count")
        if st == "unclear" and not x["flags"]:
            f("SILENT", c, x["why"], "medium", "Look at the target, and say what happened")
        for y, z in zip(t, t[1:]):
            if y["result"] == "unclear" and z["kind"] == "agent" and w.cases[c]["class"] != "read" and not y.get("person") and z["started"][:16] <= (dt.datetime.strptime(y["ended"][:16], "%Y-%m-%d %H:%M") + dt.timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M"):
                f("DOUBLED", c, f"an AI repeated it on {z['started']}, right after an unclear try. The first command may have worked, too", "high", "Look at the state first, with: look")
                break
    for (k, i), hits in alike.items():
        cs, text, (lv, fix) = list(dict.fromkeys(c for c, _ in hits)), hits[0][1], show_[k]
        f(k, cs[0], text + (f". The same in {len(cs) - 1} more cases of {i}" if len(cs) > 1 else ""), "critical" if safe(w.cases[cs[0]]["device"]) and lv == "high" else lv, fix)
    # interfaces
    for i, x in w.interfaces.items():
        cs = {c: y for c, y in w.cases.items() if y["interface"] == i}
        st = {c: w.state(c)[0] for c in cs}
        if not any(s not in ("open", "old") for s in st.values()):
            continue
        about = lambda *k: [c for c in cs if cs[c]["about"] in k]
        done = lambda cs_: [c for c in cs_ if st[c] not in ("open", "old", "stopped", "not-sent")]
        fs = [y for y in w.fields.values() if y["interface"] == i]
        if fs and not done(about("limit", "length", "type")):
            f("NOLIMITS", i, "cases ran, and none of them at a limit, a wrong type or a wrong length", "medium", "Use make, and run them")
        if len(fs) > 1 and not done(about("pair")):
            f("PAIRS", i, "each fault was tried alone, and never two at once", "medium", "Run the pair cases of make")
        if about("normal") and any(st[c] == "pass" and "refused" in cs[c]["expect"] for c in cs) and not any(st[c] in ("pass", "unseen") for c in about("normal")):
            f("SETUP", i, "wrong input is refused, and a normal value does not work either. Perhaps nothing works", "high", "Correct the setup first, and run all of them again")
        if x["carries"] == "yes" and not done(about("quality")):
            f("VALUEONLY", i, "the value was tried, and never its unit, time and quality mark", "medium", "Add a case with about: quality")
        skipped = [c for c in cs if st[c] == "open" and cs[c]["class"] in ("risky", "intrusive") or st[c] in ("stopped", "not-sent")]
        if skipped and any(p in w.closed for c in cs for p in cs[c]["closes"]):
            f("HARDCASE", i, f"a point is closed, and these did not run: {', '.join(skipped[:6])}", "high", "Run them, or say in the report why not")
    groups = {}
    for c, x in w.cases.items():
        if x["about"] in ("cause", "control"):
            groups.setdefault(x["interface"] or x["device"], {}).setdefault(x["about"], []).append(c)
    for g, x in groups.items():
        ran = lambda k: [c for c in x.get(k, []) if w.state(c)[0] in ("pass", "fail", "unseen", "flaky")]
        if ran("cause") and not ran("control"):
            f("CAUSE", g, "the problem was repeated with the suspected cause, and never tried without it", "high", "Run a control case: everything the same, without the cause")
        elif any(w.state(c)[0] == "fail" for c in ran("control")):
            f("CAUSE", g, "the problem also comes without the suspected cause", "high", "Look for another cause")
    # retest and points
    for i, y in w.changes.items():
        fixed = [c for c in y["fixes"] if c in w.cases and w.tries.get(c) and w.tries[c][-1]["step"] > y["step"]]
        rest = [c for c, t in w.retest(i).items() if c not in y["fixes"]] if fixed else []
        if rest:
            f("NEIGHBOR", i, f"the fix was tested, and {len(rest)} cases that it can touch were not: {', '.join(rest[:5])}", "high", f"Run them, with: run ORDER --retest")
    for p, x in w.points.items():
        s, why, cs = w.point(p)
        if s == "waits" and "with version" in why:
            f("OLDVERSION", p, why, "high", "Test the version in use, or approve this one first")
        if s == "waits" and why.startswith("never tested on"):
            f("ONEMODEL", p, why, "medium", "Test each model, or say why one stands for all")
        if s == "closed before, and open again":
            f("REOPENED", p, why, "high", "Run the open cases, and close it again")
    fast = {}
    for p, x in w.closed.items():
        fast.setdefault((x["by"], x["on"]), []).append(x["looked"])
    for (who, on), xs in fast.items():
        if len(xs) > 200:
            f("FASTCLOSE", who, f"{who} closed {len(xs)} points on {on}, and looked at {sum(xs)}", "medium", "Somebody else looks at a part of them")
    uniq, lvl = {}, ("critical", "high", "medium", "low")
    for x in out:
        uniq.setdefault((x["rule"], x["about"], x["text"]), x)
    w.memo["findings"] = sorted(uniq.values(), key=lambda x: (not x["always"], lvl.index(x["level"])))
    return w.memo["findings"]


def about_state(w, about):
    t = w.tries.get(about, [])
    return digest([w.halts.get(about, {}).get("on"), len(t), device_print(w, about) if about in w.devices else "", [c for c, x in w.changes.items()][-1:] if t else []])


def decided(w, about, rule):
    d = w.decisions.get(f"{about}|{rule}")
    return d if d and d["until"] >= today().isoformat() and d["state"] == about_state(w, about) else None


def decider(w, rule, level, about):
    """Who can decide this finding. '' = nobody."""
    who = ALWAYS[rule][1] if rule in ALWAYS else "owner"
    d = w.cases.get(about, {}).get("device", about)
    return "functional-safety" if who and w.devices.get(d, {}).get("safety") == "yes" else who


def decide(v, a):
    w, rule = World(v), a.rule.upper()
    hit = next((x for x in findings(w) if x["about"] == a.about and x["rule"] == rule), None)
    if not hit and not (rule in ("NOBACK", "LASTONE") and a.about in w.devices):
        raise Refused(f"{a.about} has no finding {rule}")
    who = decider(w, rule, (hit or {}).get("level", "high"), a.about)
    if not who:
        raise Refused(f"nobody can decide {rule} away. {hit['fix']}")
    if rule == "NOBACK" and w.devices.get(a.about, {}).get("place") in ("backup", "maintenance"):
        raise Refused("a backup or production device has to come back. Save it, and try the way back")
    if a.role != who or not w.is_a(a.by, who):
        raise Refused(f"the {who.replace('-', ' ')} person decides this: --role {who}, with a name from the list of people")
    until = day(a.until)
    if not today() <= until <= today() + dt.timedelta(days=400):
        raise Refused("a decision ends within 13 months")
    v.put("decision", f"{a.about}|{rule}", {"by": a.by, "role": a.role, "on": today().isoformat(), "until": until.isoformat(), "reason": fault(a.reason, 5), "file": proof(a.evidence), "state": about_state(w, a.about)}, a.by, "person", f"decided: {rule} until {until}")


# ---------- own conditions
def own_state(w, answers):
    by_rule, out = {}, {}
    for x in findings(w):
        if not x["decision"]:
            by_rule.setdefault(x["rule"], []).append(x)
    for i, o in OWN.items():
        hit, an = by_rule.get(o["rule"], []) if o["rule"] else [], answers.get(i)
        if hit:
            out[i] = "found", "; ".join(dict.fromkeys(f"{x['about']}: {x['text']}" for x in hit[:3])) + (f"; and {len(hit) - 3} more" if len(hit) > 3 else "")
        elif an and an["answer"] == "no":
            out[i] = "found", an["observed"]
        elif an and an["answer"] in ("yes", "na"):
            out[i] = ("answered" if an["kind"] == "person" or an.get("agreed") else "prepared"), an["observed"]
        elif an:
            out[i] = "open", "nobody knows: " + an["observed"]
        elif o["rule"] and w.tries:
            out[i] = "look right", "the tool stops it, or the records show nothing against it"
        else:
            out[i] = "open", "ask the people who take part"
    return out


def answer(v, a, by):
    need(OWN, "answer", "condition", a.id)
    if a.answer == "yes" and not a.evidence:
        raise Refused("yes means that this cannot happen here. It needs evidence")
    v.put("answer", a.id, {"answer": a.answer, "observed": fault(a.observed), "file": proof(a.evidence) if a.evidence else None, "who": a.by, "kind": by, "on": today().isoformat()}, a.by, by, f"answered: {a.answer}")


# ---------- crosswalk
NEAR = {"normal": "INP", "limit": "INP", "type": "INP", "length": "INP", "missing": "INP", "old": "TIM", "twice": "ROL", "pair": "INP", "role": "ROL", "order": "TIM", "load": "LOD", "lost": "LOS", "power": "PWR", "update": "PWR", "io": "IOX", "quality": "APP", "data": "APP", "ai": "AIM", "failure": "FAL", "cause": "FAL", "control": "FAL", "fix": "FAL", "other": "INP"}


def crosswalk(w, about):
    """The requirement of the user first, then what is close to it."""
    out, x = [], w.cases.get(about) or w.interfaces.get(about) or w.points.get(about) or {}
    texts = [x.get("crosswalk", "")] + [w.points[p]["crosswalk"] for p in x.get("closes", []) if p in w.points]
    for t in texts:
        for p in re.split(r"\s*\|\s*", t or ""):
            k, _, y = p.partition(":")
            out += [{"standard": k.strip(), "requirement": z.strip()} for z in y.split(";") if z.strip()]
    g = NEAR[x["about"]] if about in w.cases else "INP" if about in w.interfaces else "EVD" if about in w.points else "SCL" if about in w.changes else "ISO"
    out += [{"standard": n, "requirement": q} for n, qs in GROUPS[g]["crosswalk"].items() for q in qs]
    return list({json.dumps(y, sort_keys=True): y for y in out}.values())


def cross_text(w, about):
    got = {}
    for x in crosswalk(w, about):
        got.setdefault(x["standard"].replace("|", "/").replace(":", " "), []).append(x["requirement"].replace("|", "/").replace(";", ","))
    return " | ".join(f"{k}: {'; '.join(y)}" for k, y in got.items())


# ---------- what waits in the whole catalog
def waiting():
    """Every open gap and handoff that needs dynamic testing. New skills are found by themselves."""
    gaps, hands = [], []
    for path in sorted(glob.glob(os.path.join(V.ROOT, "*", "*", "gaps.json"))):
        skill = os.path.basename(os.path.dirname(path))
        if skill == TOOL:
            continue
        with open(path, encoding="utf-8") as fh:
            for x in (x for x in json.load(fh)["gaps"] if not x.get("closed")):
                for t in [r["add"] for r in x.get("roadmap", []) if r["skill"] == ME] + [t for t in x.get("how", []) if f"`{TOOL}`" in t]:
                    gaps.append({"skill": skill, "id": x["id"], "topic": x["topic"], "add": t})
    for path in sorted(glob.glob(os.path.join(V.ROOT, "*", "*", "assets", "handoffs.json"))):
        skill = path.split(os.sep)[-3]
        with open(path, encoding="utf-8") as fh:
            hands += [{"skill": skill, "file": g["file"], "what": g["what"]} for g in json.load(fh)["gives"] if g["to"] == ME]
    return gaps, hands


SAYS_WHAT = ("must_never_happen", "what", "question", "requirement", "what_changed", "text", "topic")
SAYS_HOW = ("how_to_try", "how", "watch", "expected", "official_name")
SAYS_PART = ("part", "parts", "element", "subject")


def collect(v, a, by):
    """Open points from the file of any skill. What it calls its columns does not matter, as long as there is an ID and a text."""
    out, w = [], World(v)
    if a.poam:
        t = Tracker(a.poam)
        rows = [c for c in t.checks() if c["skill"] == ME and c["state"] in ("open", "fail")]
        n = store(v, "points", [{"id": c["id"], "skill": "poam-and-traceability", "what": f"{c['question']} {c['what']}", "part": "", "place": c["place"] or "", "crosswalk": c["crosswalk"] or ""} for c in rows], a.by, by)
        out.append(f"POA&M: {len(rows)} open checks for dynamic testing, {n} new")
    for path in a.files or []:
        if not a.skill:
            raise Refused("which skill wrote this file? Give --skill")
        rows, got, lost = rows_of(path), [], 0
        for r in rows:
            what = " ".join(dict.fromkeys(r[k] for k in SAYS_WHAT if r.get(k)))
            if not r.get("id") or not what:
                lost += 1
                continue
            how = ". ".join(dict.fromkeys(r[k] for k in SAYS_HOW if r.get(k)))
            got.append({"id": r["id"], "skill": a.skill, "what": (what + (f". Try: {how}" if how else ""))[:900], "part": next((r[k] for k in SAYS_PART if r.get(k)), ""), "models": r.get("models", ""), "watch": r.get("watch", ""), "place": r.get("place") or r.get("test_where", ""), "crosswalk": r.get("crosswalk", "")})
        clash = [r["id"] for r in got if r["id"] in w.points and w.points[r["id"]]["skill"] != a.skill]
        if clash:
            raise Refused(f"{', '.join(clash[:5])} came from another skill already")
        with v.db:
            n = store(v, "points", got, a.by, by)
        out.append(f"{os.path.basename(path)}: {len(got)} points of {a.skill}, {n} new or changed" + (f", {lost} rows without ID or text" if lost else ""))
    return out


# ---------- the plan
def missing(w):
    """What has to be answered: (stops it?, text)."""
    if not w.devices:
        return [(True, "What is tested, where, and who owns it? Load people, devices and links first")]
    out = []
    for r, t in (("owner", "Who owns the devices, and releases them?"), ("leader", "Who leads the run, and can cut it off?")) + ((("functional-safety", "There is a protection. Who is the functional safety person?"),) if w.protect else ()):
        if not any(x["role"] == r for x in w.people.values()):
            out.append((True, f"{t} Load people with the role {r}"))
    if not w.plant:
        out.append((False, "Which addresses run in the plant? Load them as plant, and none of them can be reached from here"))
    for d, x in w.devices.items():
        if not any(y["device"] == d for y in w.links.values()):
            out.append((True, f"{d}: how is it reached? Load a link, with the tool that you have. kind person is one, too"))
        if x["safety"] == "?":
            out.append((True, f"{d}: is it a protection? Write yes or no in safety"))
        if x["outputs"] == "?" and x["place"] != "copy":
            out.append((True, f"{d}: what are its outputs connected to? Write outputs"))
        if not x["identify"] and x["place"] != "copy":
            out.append((False, f"{d}: which step reads its serial number or name? Write identify. Without it, a person shows the label"))
        if not x["in_use"]:
            out.append((False, f"{d}: which version is in use? Write in_use"))
        if not x["alarm"]:
            out.append((False, f"{d}: where can its alarm be seen? Write alarm. Without it, a failure that nobody told is a finding"))
    for i, x in w.interfaces.items():
        if not any(y["interface"] == i for y in w.cases.values()):
            out.append((False, f"{i}: no case yet, see make"))
        if not x["watch"] and x["class"] != "read":
            out.append((False, f"{i}: where can its effect be seen, apart from its own answer? Write watch"))
    lost = [p for p in w.points if w.point(p)[0] == "no case"]
    if lost:
        out.append((False, f"{len(lost)} points of other skills have no case: {', '.join(lost[:8])}{' ...' if len(lost) > 8 else ''}. See cases-to-write.csv of plan --out"))
    if not w.orders:
        out.append((True, "no order yet. Load orders: devices, mode, classes, cases, limits, time, stop word, cut-off and way back"))
    else:
        free = [c for c in w.cases if not any(c in w.matches(o) for o in w.orders)]
        if free:
            out.append((False, f"{len(free)} cases belong to no order: {', '.join(free[:5])}"))
    return out


def drafts(w, out):
    exposure.keep_private(out)
    head, n = " ".join(FIELDS["cases"]).split(), {}
    rows = []
    for p, x in w.points.items():
        if w.point(p)[0] == "no case":
            d = next((d for d in w.devices if d in split(x["part"].replace(" ", ";"))), "")
            r = {"id": f"P-{p}", "device": d, "what": x["what"], "closes": p, "watch": "", "crosswalk": x["crosswalk"]}
            rows.append([r.get(k, "") for k in head])
    write(os.path.join(out, "cases-to-write.csv"), head, rows)
    n["cases-to-write.csv"] = len(rows)
    page = ["# At the bench", "", "One page for the person at the device. Say the stop word whenever something is not as planned.", ""]
    for o, x in w.orders.items():
        hand = [c for c in w.matches(o) if any(y["do"] == "send" and w.links[y["link"]]["kind"] == "person" for y in parse(w.cases[c]["steps"], w.links, w.cases[c]["device"]))]
        page += [f"## {o}: {x['what']}", "", f"- **Mode {x['mode']}:** {MODES[x['mode']]['does']}", f"- **Stop word:** {x['stop']}. **Cut-off:** {x['cutoff']}", f"- **Way back:** {x['back']}", f"- **Time:** {x['from']} to {x['until']}", ""]
        for d in x["devices"]:
            y = w.devices[d]
            page += [f"### {d}: {y['what']}", "", f"{PLACES[y['place']]['name']}. {y['model']}, serial {y['serial'] or 'not known'}, version {y['firmware'] or 'not known'}. Outputs: {y['outputs']}. Energy and way of work as in the proof.", ""] + [f"- [ ] **{k}:** {PROOFS[k][0]}. {'Shown' if not proven(w, d, k) else 'Open: ' + proven(w, d, k)}" for k in proofs_for(w, d, x["classes"])] + [""]
        page += (["By hand:", ""] + [f"- [ ] **{c}** {w.cases[c]['what'] or w.cases[c]['steps']} Expected: {w.cases[c]['expect']}. Look at: {w.cases[c]['watch'] or 'terminal, process, data'}" for c in hand] + [""]) if hand else []
    with open(os.path.join(out, "bench-sheet.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(page) + "\n")
    n["bench-sheet.md"] = len(w.orders)
    return n


def walk(v, path):
    w = World(v)
    exposure.keep_private(os.path.dirname(os.path.abspath(path)))
    st, page, g, n = own_state(w, v.all("answer")), ["# Can this happen here?", "", "Ask the people who take part. `yes` means that it cannot happen, and needs evidence. `no` means that it can.", ""], None, 0
    for i, o in OWN.items():
        if st[i][0] in ("open", "look right"):
            if o["group"] != g:
                g = o["group"]
                page += ["", f"## {g}", ""]
            page.append(f"- **{i}** {o['never']}." + (" The records show nothing against it. Is that right?" if st[i][0] == "look right" else ""))
            n += 1
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(page) + "\n")
    return n


# ---------- the other skills
def last(w, p):
    """The attempts that stand behind a point."""
    return [w.tries[c][-1] for c in w.point(p)[2] if w.tries.get(c)]


@attribution.traced
def share(v, out):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    exposure.keep_private(out)
    w, n, T = World(v), {}, today().isoformat()
    fs = [x for x in findings(w) if not x["decision"]]

    def put(name, head, rows):
        write(os.path.join(out, name), head.split(), rows)
        n[name] = len(rows)
    word = lambda p: {"can close": "pass", "closed": "pass", "fails": "fail"}.get(w.point(p)[0], "not tested")
    files = lambda xs: "; ".join(dict.fromkeys(f["file"] for x in xs for f in (x.get("file"), (x.get("person") or {}).get("file")) if f))
    for skill in dict.fromkeys(x["skill"] for x in w.points.values()):
        rows = []
        for p, x in w.points.items():
            if x["skill"] == skill:
                xs = last(w, p)
                rows.append([p, x["part"], word(p), "; ".join(f"{y['case']}: {y['result']}, {y['why']}" for y in xs)[:900] or w.point(p)[1], "; ".join(dict.fromkeys(y["by"] for y in xs)), "; ".join(dict.fromkeys(y["on"] for y in xs)), "; ".join(dict.fromkeys(f"{w.devices[y['device']]['what']}, {PLACES[y['place']]['name'].lower()}" for y in xs)), "; ".join(dict.fromkeys(y["firmware"] for y in xs)), files(xs), "; ".join(dict.fromkeys(y["order"] for y in xs)), cross_text(w, p)])
        put(f"results-for-{safe_name(skill)}.csv", "id part result seen by on where version evidence order crosswalk", rows)
    acc = [p for p, x in w.points.items() if x["skill"] == "acceptance-testing" and word(p) != "not tested"]
    if acc:
        where = {"lab": "lab", "copy": "copy"}
        rows = []
        for p in acc:
            xs = last(w, p)
            rows.append(["FAT", p, word(p), "; ".join(f"{y['case']}: {y['why']}" for y in xs)[:600], "; ".join(y["why"] for y in xs if "refused" in w.cases[y["case"]]["expect"])[:400], "real" if all(y["place"] != "copy" for y in xs) else "simulated", where.get(xs[0]["place"], "bench"), w.devices[xs[0]["device"]]["what"], xs[0]["by"], "", xs[0]["on"]])
        put("test-sheet-for-acceptance.csv", "stage case result observed refused signals place where tested_by evidence on", rows)
    ran = {c: w.tries[c][-1] for c in w.cases if w.tries.get(c)}
    put("work-for-verification.csv", "id work who result priority crosswalk", [[c, f"Run again: {w.cases[c]['what'] or w.cases[c]['steps']}. Expected: {w.cases[c]['expect']}. Look at: {w.cases[c]['watch']}", x["by"], x["result"], "critical" if w.devices[x["device"]]["safety"] == "yes" else "high" if w.cases[c]["class"] in ("risky", "intrusive") or w.cases[c]["about"] == "fix" else "medium", cross_text(w, c)] for c, x in ran.items() if w.state(c)[0] == "pass"])
    lens = lambda bad: "safety;quality;security" if bad else "quality;security"
    put("cases-for-corrective-action.csv", "id kind what when where parts lens severity events poam crosswalk",
        [[safe_name(c), "failed-test", f"{w.cases[c]['what'] or c}: {x['why']}"[:400], x["on"], "test", "", lens(w.devices[x["device"]]["safety"] == "yes"), "critical" if w.devices[x["device"]]["safety"] == "yes" else "high", "", "", cross_text(w, c)] for c, x in ran.items() if w.state(c)[0] in ("fail", "flaky")]
        + [[f"{safe_name(x['about'])}-{x['rule']}-{digest([x['text']])[:6]}", "failed-test", f"{x['about']}: {x['text']}"[:400], T, "test", "", lens(x["level"] == "critical"), x["level"], "", "", cross_text(w, x["about"])] for x in fs if x["level"] in ("critical", "high") and x["rule"] not in ("ONLYSENT", "FLAKY", "NEIGHBOR", "REOPENED", "LASTONE")])
    cause = [c for c in ran if w.cases[c]["about"] in ("cause", "control", "fix")]
    put("causes-shown.csv", "id about what expected result seen by on", [[c, w.cases[c]["about"], w.cases[c]["what"], w.cases[c]["expect"], ran[c]["result"], ran[c]["why"], ran[c]["by"], ran[c]["on"]] for c in cause])
    put("intrusive-cases.csv", "id parts what seen place crosswalk", [[c, x["device"], w.cases[c]["what"], x["why"], PLACES[x["place"]]["name"], cross_text(w, c)] for c, x in ran.items() if w.state(c)[0] == "fail" and w.cases[c]["about"] in ("role", "twice", "type", "length", "missing", "ai")])
    put("versions-for-quality-control.csv", "device what serial model version in_use state on", [[d, x["what"], x["serial"], x["model"], x["firmware"], x["in_use"], w.backs.get(d, {}).get("next", "under test"), w.backs.get(d, {}).get("on", "")] for d, x in w.devices.items()])
    v.setting("shared", T)
    return n


def finding(v, w, x):
    f = {"fingerprint": digest([v.setting("project"), "dyn", x["rule"], x["about"]])[:16], "rule": f"DYN-{x['rule']}", "title": (f"{x['about']}: {x['text']}" + (". Always a finding" if x.get("always") else ""))[:300], "file": x["about"], "line": 0}
    c = cross_text(w, x["about"])
    return dict(f, crosswalk=c) if c else f


def push(v, a, by):
    """Findings and failed cases to the POA&M, and results of its shared checks back under their IDs."""
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    w, t, out = World(v), Tracker(a.poam), []
    rows = [(x, x["level"]) for x in findings(w) if not x["decision"]]
    rows += [({"rule": "FAILED", "about": c, "text": f"{w.cases[c]['what']}: {w.state(c)[1]}"}, "critical" if w.devices[w.cases[c]["device"]]["safety"] == "yes" else "high") for c in w.cases if w.state(c)[0] == "fail"]
    for x, lv in rows:
        f = finding(v, w, x)
        r = t.seen(f, a.by, by, test_result="confirmed", suggested=lv)
        i = t.item(f["fingerprint"])
        if lv == "critical" and i["safety"] != "yes":
            t.impact(f["fingerprint"], a.by, by, "a protection is touched, or somebody can get hurt", safety="yes")
        out.append(f"{label(i['id'])}: {r}, {f['title'][:180]}")
    return out


GOES = {"WROTE": ("corrective-action:root-cause", "Why does it say no, and act?"), "QUIET": ("corrective-action:root-cause", "Why did nobody hear about it?"), "RESTARTED": ("corrective-action:root-cause", "Why does it restart?"), "FLAKY": ("corrective-action:root-cause", "What makes the difference?"), "MOVED": ("engineering-check:plc-logic", "Who moved this output?"), "MISMATCH": ("engineering-check:plc-logic", "Where do screen and terminal part?"),
        "VERSION": ("quality-control:change", "Which version is released?"), "OLDVERSION": ("quality-control:change", "Which version is released?"), "SECRET": ("requirement-testing:iec-62443", "How are secrets protected?")}


def next_steps(v, folder):
    with open(os.path.join(V.ROOT, "catalog.json"), encoding="utf-8") as fh:
        have = {c: s["name"] for s in json.load(fh)["skills"] for c in s["capabilities"]}
    w, out, given = World(v), [], set()

    def give(about, skill, why):
        if (about, skill) in given:
            return
        given.add((about, skill))
        out.append(f"{about}  ->  {skill}" + (f" ({have[skill]})" if skill in have else " (no skill yet, a person takes it)") + f": {why}")
        if folder:
            exposure.keep_private(folder)
            path = os.path.join(folder, ".evidence.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"tool": TOOL, "finding": {"fingerprint": digest([v.setting("project"), "next", about, skill])[:16], "rule": "DYN", "title": f"{about}: {why}"[:300], "file": about, "line": 0}}, fh)
            keep_, sys.stdout = sys.stdout, open(os.devnull, "w", encoding="utf-8")
            try:
                chain.handoff(argparse.Namespace(evidence=path, needs=skill, reason=why, out=folder, no_wait=True))
            finally:
                sys.stdout.close()
                sys.stdout = keep_
                os.remove(path)
    for x in findings(w):
        if not x["decision"] and x["rule"] in GOES:
            give(x["about"], GOES[x["rule"]][0], f"{GOES[x['rule']][1]} ({x['rule']})")
    for c in w.cases:
        if w.state(c)[0] == "fail":
            give(c, "corrective-action:root-cause", "Why, and where else?")
    if any(w.state(c)[0] == "pass" for c in w.cases):
        give("passed cases", "verification:independent", "Somebody else repeats a part of them")
    for s in dict.fromkeys(x["skill"] for p, x in w.points.items() if w.point(p)[0] in ("can close", "closed", "fails")):
        c = next((k for k, y in have.items() if y == s), "")
        if c and c != ME:
            give(s, c, "Results are ready, with: share")
    return out


# ---------- what is open, and the report
def todo(w):
    m = missing(w)
    out = [("person" if s else "ask", t) for s, t in m]
    if any(s for s, _ in m):
        return out
    out += [("always" if x["always"] else "found", f"{x['about']} {x['rule']}: {x['text']}") for x in findings(w) if not x["decision"]]
    for o, x in w.orders.items():
        if moment(x["until"]) > clock():
            left = [c for c in w.matches(o) if w.state(c)[0] in ("open", "old", "stopped") and w.cases[c]["class"] in x["classes"]]
            if left:
                st = stops(w, o)
                out.append(("run", f"{o}: {len(left)} cases can run. " + (f"{len(st)} things stop it, see check" if st else "Nothing stops it")))
    rt = w.retest()
    if rt:
        out.append(("retest", f"{len(rt)} cases: " + ", ".join(f"{c} ({why})" for c, why in list(rt.items())[:6])))
    out += [("look", c) for c in w.cases if w.state(c)[0] == "unseen"]
    out += [("failed", f"{c}: {w.state(c)[1][:200]}") for c in w.cases if w.state(c)[0] == "fail"]
    can = [p for p in w.points if w.point(p)[0] == "can close"]
    if can:
        out.append(("close", f"{len(can)} points can be closed by a person: {', '.join(can[:10])}"))
    out += [("point", f"{p}: {w.point(p)[1]}") for p in w.points if w.point(p)[0] in ("waits", "fails", "closed before, and open again")]
    k = [i for i, x in own_state(w, w.v.all("answer")).items() if x[0] in ("open", "prepared")]
    return out + ([("ask", f"{len(k)} own conditions need an answer; see walk")] if k else [])


@attribution.traced
def report(v, out):
    exposure.keep_private(out)
    w, wrong, c_ = World(v), v.problems(), A.cell
    fs, st = findings(w), own_state(w, v.all("answer"))
    live = [x for x in fs if not x["decision"]]
    states = {c: w.state(c) for c in w.cases}
    count = lambda s: sum(x[0] == s for x in states.values())
    good = bool(w.cases) and all(x[0] == "pass" for x in states.values()) and all(w.point(p)[0] == "closed" for p in w.points) and not live and not wrong and not any(x[0] in ("found", "open", "prepared") for x in st.values())
    page = [f"# Dynamic testing: {v.setting('project')}", "", f"{now()}. {len(w.cases)} cases: {count('pass')} pass, {count('fail')} fail, {count('unclear') + count('flaky')} unclear, {count('unseen')} not looked at, {count('open') + count('old') + count('stopped') + count('not-sent')} without a result that counts. {len(w.points)} points of other skills: {sum(w.point(p)[0] == 'closed' for p in w.points)} closed.", "",
            "**" + ("Every case passed, every point is closed, and nothing is open." if good else "Not complete. What is open or failed stands below.") + "**"]
    role = lambda r: r.replace("-", " ")

    def part(title, about, columns, rows, empty="None."):
        page.extend(["", f"## {title}", ""] + ([about, ""] if about else []))
        cols = columns.split("|")
        page.extend(["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)] + ["| " + " | ".join(c_(x) for x in r) + " |" for r in rows] if rows else [empty])
    who = {"": "nobody can decide it away", "owner": "the owner can decide", "functional-safety": "the functional safety person can decide"}
    said_ = lambda x: f"{x['decision']['by']} ({role(x['decision']['role'])}) until {x['decision']['until']}: {x['decision']['reason']}" if x["decision"] else f"open, {who[decider(w, x['rule'], x['level'], x['about'])]}"
    part("Always a finding", "", "Where|Rule|What was seen|What to do|Decided", [[x["about"], x["rule"], x["text"], x["fix"], said_(x)] for x in fs if x["always"]])
    part("Failed, flaky and unclear", "", "Case|What|Result|Why|Device, version|Who, when", [[c, w.cases[c]["what"], s, why, f"{w.tries[c][-1]['device']}, {w.tries[c][-1]['firmware']}", f"{w.tries[c][-1]['by']}, {w.tries[c][-1]['ended']}"] for c, (s, why) in states.items() if s in ("fail", "flaky", "unclear")])
    part("Points of the other skills", "A point closes when its cases pass on the version in use, somebody looked, and the neighbors of a fix hold.", "Point|From|What|State|Why|Cases", [[p, x["skill"], x["what"][:300], w.point(p)[0], w.point(p)[1], ", ".join(w.point(p)[2])[:300]] for p, x in w.points.items()])
    part("All other findings", "", "Where|Rule|Level|What was seen|What to do|Decided", [[x["about"], x["rule"], x["level"], x["text"], x["fix"], said_(x)] for x in fs if not x["always"]])
    part("Changes and retests", "", "Change|What|Devices|Fixes|Still to run again", [[i, y["what"], ", ".join(y["devices"]), ", ".join(y["fixes"]), ", ".join(w.retest(i)) or "nothing"] for i, y in w.changes.items()])
    part("Devices", "", "Device|What|Place|Model, serial|Version, in use|Differs|Outputs|Now", [[d, x["what"], PLACES[x["place"]]["name"], f"{x['model']}, {x['serial']}", f"{x['firmware']}, {x['in_use']}", x["differs"], x["outputs"], f"{w.backs[d]['next']}, compared by {w.backs[d]['by']}" if d in w.backs else "under test"] for d, x in w.devices.items()])
    part("Orders", "", "Order|What|Mode|Classes|Time|Limits|Stop, cut-off|Signed by", [[o, x["what"], x["mode"], ", ".join(x["classes"]), f"{x['from']} to {x['until']}", f"{x['per_second']} a second, {x['sends']} messages for a device and run, {x['together']} at once, {x['seconds']} s", f"{x['stop']}, {x['cutoff']}", "; ".join(f"{y['by']} ({role(r)}, {y['on']})" for r, y in w.signed.get(o, {}).items()) or "NOBODY"] for o, x in w.orders.items()])
    part("What was shown before", "", "Device|What|How|Seen|Who, when", [[k.split("|")[0], k.split("|")[1], x["way"], x["observed"], f"{x['by']}, {x['on']}"] for k, x in w.proofs.items()])
    part("Every case", "Sent, answered, and what really happened. Earlier tries stay in the record.", "Case|About|Sent|Expected|Answered|Really happened|Result|Tries|Who, when, order", [[c, w.cases[c]["about"], w.cases[c]["steps"][:200], w.cases[c]["expect"], (said(w.tries[c][-1]["answers"][-1]) if w.tries[c][-1]["answers"] else w.tries[c][-1]["why"]) if w.tries.get(c) else "", ("; ".join(said(y) for y in w.tries[c][-1]["seen"]) or (w.tries[c][-1].get("person") or {}).get("observed", "") or ("reading only" if w.cases[c]["class"] == "read" else "NOBODY LOOKED")) if w.tries.get(c) else "", s, len(w.tries.get(c, [])), f"{w.tries[c][-1]['by']}, {w.tries[c][-1]['ended']}, {w.tries[c][-1]['order'] or 'NO ORDER'}" if w.tries.get(c) else ""] for c, (s, _) in states.items()])
    part("Conditions beyond the single test", "", "ID|Must never happen|State|What was seen", [[i, OWN[i]["never"], s, t[:300]] for i, (s, t) in st.items()])
    page += ["", "## Limits of this report", "", f"- History: {'complete, nothing was changed' if not wrong else 'PROBLEM: ' + '; '.join(wrong)}.", "- A pass counts for this device, version and case. It is no reliability, and no proof for a protection.", "- What nobody tried stands in the table as open. It is not good.", "- It is no certificate, authorization or penetration test."]
    data = {"tool": TOOL, "project": v.setting("project"), "generated": now(), "complete": good, "history_problems": wrong, "findings": [{**{k: x[k] for k in ("rule", "about", "text", "level", "always", "fix")}, "crosswalk": crosswalk(w, x["about"]), "decided_until": x["decision"]["until"] if x["decision"] else None} for x in fs],
            "cases": [{"id": c, **{k: x[k] for k in ("device", "what", "interface", "about", "class", "steps", "expect", "watch", "closes")}, "state": states[c][0], "why": states[c][1], "tries": w.tries.get(c, []), "crosswalk": crosswalk(w, c)} for c, x in w.cases.items()], "points": [{"id": p, "skill": x["skill"], "state": w.point(p)[0], "why": w.point(p)[1]} for p, x in w.points.items()],
            "devices": w.devices, "changes": w.changes, "own_conditions": [{"id": i, "never": OWN[i]["never"], "state": s, "seen": t} for i, (s, t) in st.items()]}
    for name, text in (("dynamic-report.md", "\n".join(page) + "\n"), ("dynamic-report.json", json.dumps(data, indent=2, ensure_ascii=False))):
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    write(os.path.join(out, "dynamic-cases.csv"), ["Case", "Device", "About", "Class", "Result", "Why", "Tries", "Version", "Closes", "Crosswalk"], [[c, x["device"], x["about"], x["class"], *states[c], len(w.tries.get(c, [])), w.tries[c][-1]["firmware"] if w.tries.get(c) else "", "; ".join(x["closes"]), cross_text(w, c)] for c, x in w.cases.items()])
    return good, live


def library(what):
    t = " ".join((what or "").split())
    u, k = t.upper(), t.lower()
    if not t:
        return "\n".join([f"{len(CHECKS)} checks, {len(PLACES)} places, {len(PROOFS)} proofs, {len(MODES)} modes, {len(OWN)} own conditions, {len(K.KINDS) + 1} kinds of links"] + [f"{g}: {x['name']}, {sum(y['group'] == g for y in CHECKS.values())} checks" for g, x in GROUPS.items()] + [f"{g}: {x['name']}" for g, x in PLACES.items()])
    if u in CHECKS:
        x = CHECKS[u]
        return "\n".join([f"{u}  {x['true']}", f"  How: {x['try']}", f"  When: {x['when']}"] + [f"  {g}: {'; '.join(q)}" for g, q in GROUPS[x["group"]]["crosswalk"].items()])
    if u in GROUPS:
        return "\n".join(f"{i}  {x['true']}: {x['try']}" for i, x in CHECKS.items() if x["group"] == u)
    if u in OWN:
        return f"{u}  {OWN[u]['never']}\n  {OWN[u]['group']}. Seen by {'the tool' if OWN[u]['rule'] else 'people'}"
    if k == "modes":
        return "\n".join(f"{m}: {x['does']}. For: {x['for']}" for m, x in MODES.items())
    if k == "links":
        return "\n".join(f"{n}: {(c.__doc__ or '').strip().splitlines()[0] if c.__doc__ else 'IP:PORT. Steps: text ..., hex ..., listen'}" for n, c in K.KINDS.items() if n != "websocket") + "\nwebsocket: ws://IP:PORT/path. Steps as tcp\nperson: somebody does it by hand, or with a tool that this computer cannot start"
    if k in PLACES:
        x = PLACES[k]
        return "\n".join([x["name"], f"  May run: {x['may']}", f"  First: {x['first']}"] + [f"  Show, {p}: {PROOFS[p][0]}. Holds {PROOFS[p][1]} days" for p in x["proofs"]])
    if k in PROOFS:
        return f"{k}: {PROOFS[k][0]}. Holds {PROOFS[k][1]} days"
    raise Refused(f"{t!r} is not in the library")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db")
    sub = ap.add_subparsers(dest="do", required=True)
    must, may_, flag, some = {"required": True}, {}, {"action": "store_true"}, {"nargs": "+"}

    def one(*x, **more):
        return dict(more, choices=x)

    def cmd(name, *pos, by=False, **opt):
        p = sub.add_parser(name)
        for x in pos:
            p.add_argument(x) if isinstance(x, str) else p.add_argument(x[0], **x[1])
        p.add_argument("--by", required=by, help="name of the person or agent doing this")
        p.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
        p.add_argument("--model", help="the AI model, with its version")
        p.add_argument("--session", help="an ID for this AI session")
        for k, x in opt.items():
            p.add_argument("--" + k.replace("_", "-"), **x)
        return p
    cmd("library", ("what", {"nargs": "*"}))
    cmd("waiting")
    cmd("init", project=must)
    cmd("load", ("kind", one(*FIELDS)), "file", by=True)
    cmd("collect", by=True, poam=may_, skill=may_).add_argument("--from", dest="files", nargs="+")
    cmd("make", ("interfaces", {"nargs": "*"}), by=True)
    cmd("plan", out=may_)
    cmd("prove", "device", ("what", one(*PROOFS)), by=True, way=one("tried", "seen", "paper", required=True), observed=must, evidence=must, until=may_)
    cmd("sign", "order", by=True, role=one("owner", "leader", "functional-safety", required=True), reason=must)
    cmd("present", "order", by=True)
    cmd("check", "order")
    cmd("run", "order", by=True, case=some, retest=flag, open=flag)
    cmd("stop", by=True, reason=must)
    cmd("go", by=True, reason=must)
    cmd("resume", "device", by=True, observed=must, evidence=must)
    cmd("record", "case", ("result", one("pass", "fail", "unclear")), by=True, order=must, observed=must, evidence=must, happened=may_, tool=may_)
    cmd("look", ("cases", some), ("result", one("seen", "differs")), by=True, observed=must, evidence=must)
    cmd("change", "id", by=True, what=must, devices=must, firmware=may_, fixes=may_, touches=may_)
    cmd("retest", ("change", {"nargs": "?", "default": ""}))
    cmd("close", ("points", some), by=True, looked=must, reason=must)
    cmd("removed", "id", by=True, observed=must)
    cmd("back", "device", by=True, next=one("lab", "stock", "reserve", "plant", "repair", "scrap", required=True), observed=must, evidence=must)
    cmd("results", ("interface", {"nargs": "?"}))
    cmd("show", "case")
    for x in ("points", "always", "compare", "todo", "status", "audit"):
        cmd(x)
    cmd("decide", "about", "rule", by=True, reason=must, evidence=must, until=must, role=one("owner", "functional-safety", required=True))
    cmd("walk", out=must)
    cmd("answer", "id", ("answer", one("yes", "no", "na", "unknown")), by=True, observed=must, evidence=may_)
    cmd("agree", ("ids", some), by=True)
    cmd("share", out=must)
    cmd("push", by=True, poam=must)
    cmd("next", handoffs=may_)
    cmd("report", out=must)
    a = attribution.parse(ap)
    if a.do not in ("library", "waiting") and not a.db:
        ap.error("--db is needed")
    try:
        return act(a)
    except (Refused, K.Wrong) as exc:
        print(f"REFUSED: {exc}")
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


PEOPLE = {"sign": "sign an order", "present": "be at the device", "go": "take a stop back", "resume": "say that it goes on", "look": "say what really happened", "close": "close a point", "removed": "say that it is gone", "back": "compare the device", "decide": "decide", "agree": "confirm it"}


def act(a):
    if a.do == "library":
        print(library(" ".join(a.what)))
        return 0
    if a.do == "waiting":
        gaps, hands = waiting()
        print("\n".join(f"{x['skill']}  {x['id']}  {x['topic']}: {x['add']}" for x in gaps))
        print(f"{len({x['id'] for x in gaps})} open gaps in {len({x['skill'] for x in gaps})} skills need dynamic testing")
        print("\n".join(f"{x['skill']} writes {x['file']}: {x['what']}" for x in hands))
        return 0
    v = Record(a.db, a.do == "init")
    by = "agent" if a.agent or a.model or a.session or attribution.RUN.get("kind") == "agent" else "person"
    if by == "agent":
        V.stated(by, a.model or attribution.RUN.get("model"), a.session or attribution.RUN.get("session"))
        if a.do in PEOPLE:
            person(by, PEOPLE[a.do])
    if a.do == "init":
        v.setting("project", a.project)
        v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. What is tested, in which place, and who owns it? Keep it private and backed up.")
    elif a.do == "load":
        n, rows = load(v, a, by)
        print(f"{n} of {rows} lines are new or changed")
    elif a.do == "collect":
        print("\n".join(collect(v, a, by)) or "Nothing was named")
    elif a.do == "make":
        with v.db:
            n, skipped = make(v, a.interfaces, a.by, by)
        print(f"{n} new or changed cases" + (f". {len(skipped)} values cannot be sent over this link, and were left out" if skipped else ""))
    elif a.do == "plan":
        w = World(v)
        m = missing(w)
        print("\n".join(f"{'MISSING' if s else 'ASK    '} {t}" for s, t in m) or "Nothing is missing")
        if a.out:
            print("\n".join(f"{k}: {n}" for k, n in drafts(w, a.out).items()))
        return int(any(s for s, _ in m))
    elif a.do == "prove":
        prove(v, a, by)
        print("Recorded" + (". Paper does not count. Try it, or see it" if a.way == "paper" else f". It holds {PROOFS[a.what][1]} days"))
    elif a.do == "sign":
        rest = sign(v, a)
        print(f"Signed. Still needed: {', '.join(rest)}" if rest else "The order is signed by everybody. Any change of it needs new signatures")
        return int(bool(rest))
    elif a.do == "present":
        w = World(v)
        x = w.orders[need(w.orders, "present", "order", a.order)]
        if not w.is_a(a.by, "leader"):
            raise Refused(f"{a.by} is not on the list of people as leader")
        v.put("present", a.order, {"by": a.by, "at": clock().strftime("%Y-%m-%d %H:%M")}, a.by, "person", "can be reached and can cut it off" if x["mode"] == "C" else "stands at the device")
        print(f"Recorded for {'24' if x['mode'] == 'C' else '4'} hours. Stop word: {x['stop']}. Cut-off: {x['cutoff']}")
    elif a.do == "check":
        w = World(v)
        st = stops(w, need(w.orders, "check", "order", a.order))
        print("\n".join(st) or f"Nothing stops {a.order}. {len(w.matches(a.order))} cases belong to it")
        return int(bool(st))
    elif a.do == "run":
        return run(v, a, by)
    elif a.do == "stop":
        with open(a.db + ".stop", "w", encoding="utf-8") as fh:        # first of all, and without waiting for the record
            fh.write(f"{a.by}: {a.reason}\n")
        v.log(a.by, by, "stopped every run", "run", {"reason": a.reason})
        v.db.commit()
        print("Every run of this record stops before its next message. At the device, use the cut-off")
    elif a.do == "go":
        if not World(v).is_a(a.by, "owner", "leader", "functional-safety"):
            raise Refused("the owner, the leader or the functional safety person takes a stop back")
        fault(a.reason, 4)
        if os.path.exists(a.db + ".stop"):
            os.remove(a.db + ".stop")
        v.log(a.by, by, "took the stop back", "run", {"reason": a.reason})
        print("Runs are possible again")
    elif a.do == "resume":
        resume(v, a)
        print("Recorded. The next run compares the identity first")
    elif a.do == "record":
        r, flags = record(v, a, by)
        print(f"Recorded as {r}" + ("" if r != "unseen" else ". What really happened at the terminal, in the data or the process? Use --happened or look") + "".join(f"\n{k}: {t}" for k, t in flags))
        return int(r != "pass" or bool(flags))
    elif a.do == "look":
        with v.db:
            look(v, a)
        print(f"{len(a.cases)} recorded")
    elif a.do == "change":
        rt = change(v, a, by)
        print(f"{len(rt)} cases have to run again" + "".join(f"\n{c}: {why}" for c, why in rt.items()))
    elif a.do == "retest":
        rt = World(v).retest(a.change)
        print("\n".join(f"{c}: {why}" for c, why in rt.items()) or "Nothing to run again")
        return int(bool(rt))
    elif a.do == "close":
        close(v, a)
        print(f"{len(a.points)} points closed. They open again when something changes")
    elif a.do == "removed":
        x = v.get("left", a.id)
        if not x:
            raise Refused(f"there is no {a.id}")
        v.put("left", a.id, dict(x, removed={"by": a.by, "on": today().isoformat(), "observed": fault(a.observed)}), a.by, "person", "removed")
        print("Recorded")
    elif a.do == "back":
        back(v, a)
        print(f"Recorded. Next: {a.next}. What was shown before does not count any more")
    elif a.do == "results":
        w = World(v)
        cs = [c for c, x in w.cases.items() if a.interface in (None, x["interface"], x["device"], c)]
        print("\n".join(f"{w.state(c)[0].upper():8} {c}: {w.state(c)[1][:200]}" for c in cs) or "No case")
        return int(any(w.state(c)[0] != "pass" for c in cs))
    elif a.do == "show":
        w = World(v)
        x = w.cases[need(w.cases, "show", "case", a.case)]
        print(f"{a.case}: {x['what']}\n  Device {x['device']}, class {x['class']}, about {x['about']}, closes {', '.join(x['closes']) or 'nothing'}\n  Send: {x['steps']}\n  Expect: {x['expect']}\n  Look at: {x['watch'] or 'nobody said where'}")
        for t in w.tries.get(a.case, []):
            print(f"  #{t['n']} {t['result'].upper()} {t['started']} by {t['by']} ({t['kind']}), {t['tool']}, order {t['order'] or 'NONE'}, version {t['firmware']}: {t['why'][:300]}" + "".join(f"\n     answered: {said(y)}" for y in t["answers"]) + "".join(f"\n     happened: {said(y)}" for y in t["seen"]) + (f"\n     {t['person']['by']} looked: {t['person']['observed']}" if t.get("person") else ""))
        print(f"  Now: {w.state(a.case)[0]}. {w.state(a.case)[1]}")
    elif a.do == "points":
        w = World(v)
        for p, x in w.points.items():
            print(f"{w.point(p)[0].upper():9} {p} ({x['skill']}): {w.point(p)[1]}")
        return int(any(w.point(p)[0] != "closed" for p in w.points))
    elif a.do in ("always", "compare"):
        out = [x for x in findings(World(v)) if x["always"] or a.do == "compare"]
        for x in out:
            print(f"{'ALWAYS A FINDING' if x['always'] else 'FOUND'}  {x['about']} {x['rule']} [{x['level']}]: {x['text']}" + (f". DECIDED by {x['decision']['by']} until {x['decision']['until']}" if x["decision"] else f". {x['fix']}" if x["fix"] else ""))
        print(f"{len(out)} findings" if out else "Nothing found in the records")
        return int(any(not x["decision"] for x in out))
    elif a.do == "decide":
        decide(v, a)
        print(f"Recorded until {a.until}. It stays in the report, and ends at once when the thing changes")
    elif a.do == "walk":
        print(f"{walk(v, a.out)} questions in {a.out}")
    elif a.do == "answer":
        answer(v, a, by)
        print("Recorded" + (". A person confirms it with agree" if by == "agent" else ""))
    elif a.do == "agree":
        A.agree(v, a)
        print(f"{len(a.ids)} confirmed")
    elif a.do == "share":
        print("\n".join(f"{k}: {n}" for k, n in share(v, a.out).items()))
    elif a.do == "push":
        print("\n".join(push(v, a, by)) or "Nothing was found, so nothing goes to the POA&M")
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "Nothing")
    elif a.do == "todo":
        t = todo(World(v))
        print("\n".join(f"{k.upper():7} {x}" for k, x in t) or "Nothing to do")
        return int(bool(t))
    elif a.do == "status":
        w = World(v)
        n = {}
        for c in w.cases:
            n[w.state(c)[0]] = n.get(w.state(c)[0], 0) + 1
        print(f"{len(w.devices)} devices, {len(w.cases)} cases: " + (", ".join(f"{k} {s}" for s, k in n.items()) or "none"))
        print(f"{len(w.points)} points, {sum(w.point(p)[0] == 'closed' for p in w.points)} closed, {sum(w.point(p)[0] == 'can close' for p in w.points)} can close. {sum(not x['decision'] for x in findings(w))} findings" + (". STOPPED" if os.path.exists(a.db + ".stop") else ""))
    elif a.do == "report":
        good, live = report(v, a.out)
        print(f"Report in {a.out}. " + ("Every case passed, and nothing is open" if good else f"{len(live)} findings, or something is still open"))
        return int(not good)
    elif a.do == "audit":
        bad = v.problems()
        print("\n".join(bad) or "The record is complete, and nothing was changed")
        return int(bool(bad))
    return 0


if __name__ == "__main__":
    sys.exit(main())
