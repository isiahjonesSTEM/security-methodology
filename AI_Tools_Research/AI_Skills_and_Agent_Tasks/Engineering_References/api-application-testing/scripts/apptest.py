#!/usr/bin/env python3
"""Tests what an API or application must never let through, in DCS, SCADA, building automation, SIS and every other system, on the web, in the cloud and in virtual machines.

It begins with what the call or click can move, and who gets hurt. It reads files. It never connects to anything, and sends nothing.

The library:
  apptest.py lists                                        every OWASP list, its edition, and how many checks it has
  apptest.py library [LIST, CHECK or THEME]               the checks, with ID, official name, crosswalk, and which skill goes deeper
  apptest.py kinds                                        the files that look can read, and the words for the column has

A system:
  apptest.py --db a.db init --project NAME
  apptest.py --db a.db parts FILE --by NAME               each server, client, device, API and service: type EDR, SAR, NDR, HDR or several
  apptest.py --db a.db plan [PART] [--theme THEME]        what applies to it, and what is still to do
  apptest.py --db a.db ways                               every way from outside to a part that controls something, and what is checked on it
  apptest.py --db a.db choose PART THEME|CHECK not-applicable --reason TEXT --by PERSON
  apptest.py --db a.db approve --by PERSON

Looking and testing:
  apptest.py --db a.db look PART FILE... --by NAME        API descriptions, recordings, containers, clusters, pipelines, brokers, parts lists, and more
  apptest.py --db a.db answer FINDING fine|problem --observed TEXT --by NAME
  apptest.py --db a.db rights PART EXPECTED.csv [--seen SEEN.csv] --where TEXT --by NAME      each function with each role: allowed or refused
  apptest.py --db a.db test PART CHECK[,CHECK] pass|fail --observed TEXT --evidence FILE --where TEXT --by NAME [--approved-by PERSON] [--fixed TEXT]
  apptest.py --db a.db confirm PART CHECK[,CHECK] --observed TEXT --evidence FILE --until DATE --by PERSON

With the other skills:
  apptest.py --db a.db share --out FOLDER [--poam poam.db] --by NAME
  apptest.py --db a.db collect [--device FILE] [--ai FILE] [--poam FILE] [--verification FILE] --by NAME
  apptest.py --db a.db push --poam poam.db --by NAME
  apptest.py --db a.db todo | status | next [--handoffs FOLDER] | report --out FOLDER | audit

An agent adds --agent --model NAME --session ID --why REASON to every command, or it is refused. People add --by, --why and --where. Everything is saved at once.
"""
import argparse
import csv
import fnmatch
import io
import json
import os
import re
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "controls-and-benchmarks", "scripts")]
import readers as R      # noqa: E402
try:
    import controls as K    # the record, evidence, crosswalk and rules of the other reference skills
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the other reference skills of the same catalog. Get the whole catalog.")
from qc import Refused, Tracker, chain, digest, exposure, label, now, places, production, same, sha, split, table, today, yes      # noqa: E402
import attribution      # noqa: E402    who, what, when, where, how and why

Q, W, RULES, cell = K.Q, K.W, K.RULES, K.cell
TOOL = "api-application-testing"


def load(name):
    with open(os.path.join(HERE, "..", "assets", name), encoding="utf-8") as fh:
        return json.load(fh)


BOOK, SCOPE, HAND = load("checks.json"), load("scope.json"), load("handoffs.json")
LISTS, THEMES, SYSTEMS, TYPES, HAS = {x["id"]: x for x in BOOK["lists"]}, SCOPE["themes"], SCOPE["systems"], SCOPE["types"], SCOPE["has"]
CHECKS = {f"{li['id']}:{x['id'].removeprefix('v5.0.0-')}": dict(x, list=li["id"], cls=x["cls"]) for li in LISTS.values() for x in li["items"]}
CLASS = {"T": "technical", "S": "partial", "P": "procedural"}
HARM = {"injury": 0, "environment": 1, "equipment": 2, "product": 3, "downtime": 4, "data": 5, "small": 6}
LEVEL = {"injury": "critical", "environment": "critical", "equipment": "high", "product": "high", "downtime": "medium", "data": "medium", "small": "low"}
PLANT, DEVICE = set(SYSTEMS) - {"WEB"}, "device-testing:iot"
STATES = {"happens": "It was made to happen, or somebody read the place and it is so", "shown": "Somebody who did not build it tried, and could not", "supporting evidence": "The part that can be tested passed. A person has to show the rest",
          "with another skill": "Firmware, boot, radio, ports and chips. It is tried on a bench with the device", "open": "Nobody tried yet. A file without a pattern is not a test", "manual action": "No test can show it. A person does it", "confirmed": "A person did it, with evidence and an end date", "not applicable": "A person said why"}
GOOD = ("shown", "confirmed", "not applicable")
GUARDS = {"who": "who sent it", "may": "may this caller do it", "range": "is the value possible", "rate": "how much and how fast", "age": "is it fresh", "person": "a person releases it"}
ID = re.compile(r"[A-Za-z0-9][\w.-]{0,40}$")
TESTED_AT_ONCE = 25


# ---------- the library
def title(c):
    """ID with the official name. Where OWASP gives no name, the section and what we check."""
    return f"{c['id']} {c['name']}" if c.get("name") else f"{c['id']} ({c['group']}): {c['check']}" if c.get("group") else f"{c['id']}: {c['check']}"


def source(c):
    x = LISTS[c["list"]]
    return (f"{x['name']} {x['edition']}" if c["list"] != "PLANT" else "This catalog"), title(c)


def crosswalk(theme, checks=()):
    out = [source(CHECKS[i]) for i in checks]
    for r in THEMES[theme]["rules"]:
        out += W.crosswalk(r)
    return W.joined(out)


def near(theme, checks=()):
    return W.joined([source(CHECKS[i]) for i in checks] + W.crosswalk(THEMES[theme]["rules"][0]))


def library(what=None):
    key = (what or "").strip()
    up = key.upper().replace("V5.0.0-", "")
    hit = [i for i in CHECKS if i.upper() == up or i.split(":", 1)[1].upper() == up]
    if len(hit) > 1:
        hit = [i for i in hit if not i.startswith("WSTG-NEXT:")]      # the released edition counts
    if len(hit) == 1:
        c = CHECKS[hit[0]]
        t = THEMES[c["theme"]]
        return "\n".join([f"# {title(c)}", "", f"List: {LISTS[c['list']]['name']}, {LISTS[c['list']]['edition']}, {LISTS[c['list']]['status']}. Class: {CLASS[c['cls']]}." + (f" Level: {c['level']}." if c.get("level") else ""), "", f"- Must never happen: {t['never']}", f"- What it can do to a plant: {t['effect']}", f"- Look at: {t['seen']}", f"- How to try it, on a copy: {t['test']}"] + ([f"- Goes deeper: `{c['deeper']}`"] if c.get("deeper") else []) + [f"- Design rule {r}: {RULES[r]['rule']}" for r in t["rules"]]
                         + ["", "| Standard | Requirement: ID and official name |", "|---|---|"] + [f"| {s} | {cell(x)} |" for s, _, x in (y.partition(": ") for y in crosswalk(c["theme"]).split(" | "))] + ["", "A requirement in the same row does not make two requirements equal."])
    if len(hit) > 1:
        raise Refused(f"{key} is in several lists: {', '.join(hit)}")
    if up in LISTS:
        rows = [(i, c) for i, c in CHECKS.items() if c["list"] == up]
    elif up in THEMES:
        t = THEMES[up]
        rows = [(i, c) for i, c in CHECKS.items() if c["theme"] == up]
        return "\n".join([f"{up}: {t['never']}", f"In a plant: {t['effect']}", f"Try it, on a copy: {t['test']}", ""] + [f"{i:<28} {CLASS[c['cls']]:<11} {title(c).partition(' ')[2]}" for i, c in rows])
    elif not key:
        return "\n".join(f"{k:<11} {sum(c['theme'] == k and c['list'] != 'WSTG-NEXT' for c in CHECKS.values()):>4}  {t['never']}" for k, t in THEMES.items())
    else:
        raise Refused(f"{key} is no list, check or theme. Lists: {', '.join(LISTS)}. Themes: {', '.join(THEMES)}")
    return "\n".join(f"{i:<28} {CLASS[c['cls']]:<11} {c.get('level', ''):<7} {c['theme']:<10} {title(c).partition(' ')[2]}" + (f"  -> {c['deeper']}" if c.get("deeper") else "") for i, c in rows)


# ---------- the parts
def parts(v, a, by):
    done = []
    for r in table(a.file, "parts", "id", "what", "types", "consequence", "built_by"):
        types, systems, has, harm = [x.upper() for x in split(r["types"])], [x.upper() for x in split(r.get("systems"))], [x.lower() for x in split(r.get("has"))], r["consequence"].lower()
        for bad, known, w in ((set(types) - set(TYPES), TYPES, "types"), (set(systems) - set(SYSTEMS), SYSTEMS, "systems"), (set(has) - set(HAS), HAS, "has"), (set(split(r.get("checks", "").lower())) - set(GUARDS), GUARDS, "checks"), ({harm} - set(HARM), HARM, "consequence")):
            if w == "systems" and "BMS" in bad:
                raise Refused(f"{r['id']}: BMS has two meanings. Which one is it? For the building, write BAS (building automation). For burner management, which is a protection, write SIS")
            if bad:
                raise Refused(f"{r['id']}: {', '.join(sorted(bad))} in {w} is not known. Known: {', '.join(known)}")
        if not ID.match(r["id"]):
            raise Refused(f"{r['id']!r} is not an ID")
        lvl = r.get("level") or ("3" if harm in ("injury", "environment") else "2")
        if lvl not in ("1", "2", "3"):
            raise Refused(f"{r['id']}: level is 1, 2 or 3")
        old = v.get("part", r["id"])
        e = {"id": r["id"], "what": r["what"], "types": types, "systems": systems, "has": has, "harm": harm, "level": int(lvl), "safety": yes(r.get("safety")) or "SIS" in systems, "controls": yes(r.get("controls")), "from_outside": yes(r.get("from_outside")), "feeds": split(r.get("feeds")), "checks": split(r.get("checks", "").lower()),
             "built_by": r["built_by"], "owner": r.get("owner", ""), "where": r.get("where", "")}
        if old and {k: old[k] for k in ("types", "systems", "has", "level", "harm", "built_by", "controls")} != {k: e[k] for k in ("types", "systems", "has", "level", "harm", "built_by", "controls")}:
            for c in v.all("cell").values():       # another thing: what was shown for the old one does not count
                if c["part"] == r["id"] and c["results"]:
                    c["old"], c["results"], c["manual"] = c["old"] + c["results"], [], {}
                    v.put("cell", c["id"], c, a.by, by, "starts again, because the part changed")
        if old != e:
            v.put("part", r["id"], e, a.by, by, "part")
            v.setting("approved", "")
        done.append(e)
    es = v.all("part")
    for e in es.values():
        for f in e["feeds"]:
            if f not in es:
                raise Refused(f"{e['id']} feeds {f}, which is not a part. Add it, also if it only controls")
    return done


def words(e):
    """Everything that can make a list or check apply."""
    w = set(e["has"]) | set(e["systems"]) | {"always"}
    if PLANT & set(e["systems"]):
        w.add("plant")
    if {"EDR", "NDR"} & set(e["types"]) or "IOT" in e["systems"] or "firmware" in e["has"]:
        w.add("device")
    if len(e["types"]) > 1:
        w.add("multifunctional")
    for a, b in (("graphql", "api"), ("websocket", "api"), ("kubernetes", "container"), ("kubernetes", "cloud"), ("webrtc", "web"), ("mqtt", "api")):
        if a in w:
            w.add(b)
    return w


def applies(e):
    """{check: why it is there} for one part. Several types get the sum."""
    w, th = words(e), {t for x in e["types"] for t in TYPES[x]["themes"]}
    out = {}
    for i, c in CHECKS.items():
        li = LISTS[c["list"]]
        if not w & set(li["when"]) or c.get("needs") and not w & set(c["needs"]) or c["theme"] not in th and c["list"] != "PLANT":
            continue
        need = re.match(r"L(\d)", c.get("level", ""))
        if need and int(need[1]) > e["level"]:
            continue
        out[i] = c
    return out


def pick(e, text):
    """Checks by ID, with * for a group: ASVS:3.4.*, API:*, or the ID alone if only one list has it."""
    mine, out = applies(e), []
    for x in split(text):
        y = x.upper().replace("V5.0.0-", "")
        hit = [i for i in mine if fnmatch.fnmatchcase(i.upper(), y) or fnmatch.fnmatchcase(i.split(":", 1)[1].upper(), y)]
        if not hit:
            raise Refused(f"{x} does not apply to {e['id']}, or is not known. See: plan {e['id']}")
        if "*" not in x and len(hit) > 1:
            hit = [i for i in hit if not i.startswith("WSTG-NEXT:")]
        if "*" not in x and len(hit) > 1:
            raise Refused(f"{x} is in several lists: {', '.join(hit)}")
        out += hit
    return list(dict.fromkeys(out))


def part(v, id_):
    e = v.get("part", id_)
    if not e:
        raise Refused(f"{id_} is not a part. Known: {', '.join(v.all('part')) or 'none yet'}")
    return e


def box(v, e, theme):
    k = f"{e['id']}-{theme}"
    return v.get("cell", k) or {"id": k, "part": e["id"], "theme": theme, "results": [], "manual": {}, "choice": {}, "old": []}


def state(e, i, c):
    """(state, why) of one check."""
    x = CHECKS[i]
    if i in c["choice"] or "*" in c["choice"]:
        r = c["choice"].get(i) or c["choice"]["*"]
        return "not applicable", f"{r['reason']} ({r['who']})"
    got = [r for r in c["results"] if i in r["checks"]]
    m = c["manual"].get(i)
    if m and m["until"] >= today().isoformat() and (x["cls"] == "P" or got and got[-1]["result"] == "pass"):
        return "confirmed", f"until {m['until']}, {m['who']}: {m['observed']}"
    if got and got[-1]["result"] == "fail":
        return "happens", f"{got[-1]['where']}: {got[-1]['observed']}"
    if x["cls"] == "P":
        return "manual action", ("the confirmation ran out. " if m else "") + "a person does it and uses confirm"
    if got:
        r = got[-1]
        return ("supporting evidence" if x["cls"] == "S" else "shown"), f"{r['who']}, {r['where']}: {r['observed']}"
    if x.get("deeper"):
        return "with another skill", f"waits for {x['deeper']}"
    return "open", "nobody tried yet"


def rows(v, only=None, theme=None):
    """[(part, check, state, why)], worst consequence first."""
    out = []
    for e in sorted(v.all("part").values(), key=lambda e: (HARM[e["harm"]], not e["safety"], e["id"])):
        if only and e["id"] != only:
            continue
        cells = {}
        for i, c in applies(e).items():
            if theme and c["theme"] != theme:
                continue
            b = cells.setdefault(c["theme"], box(v, e, c["theme"]))
            out.append((e, i, *state(e, i, b)))
    return out


# ---------- ways from outside to control
def ways(v):
    es, out = v.all("part"), []

    def go(path):
        e = es[path[-1]]
        if e["controls"] and len(path) > 1:
            out.append(path)
        for f in e["feeds"]:
            if f not in path:
                go([*path, f])
    for e in es.values():
        if e["from_outside"]:
            go([e["id"]])
    res = []
    for p in out:
        have = {}
        for k in p[1:]:
            for c in es[k]["checks"]:
                have.setdefault(c, []).append(k)
        last = es[p[-1]]
        res.append({"path": p, "harm": last["harm"], "safety": last["safety"], "checks": have, "missing": [c for c in GUARDS if c not in have], "open": not have, "last": [c for c in GUARDS if c not in last["checks"]]})
    return sorted(res, key=lambda r: (HARM[r["harm"]], -len(r["missing"]), len(r["path"])))


# ---------- looking
def look(v, a, by):
    if by == "agent":
        K.stated(by, a.model, a.session)
    e = part(v, a.part)
    try:
        got = R.look(a.files)
    except R.NotRead as exc:
        raise Refused(str(exc)) from exc
    mine, old = applies(e), {k: q for k, q in v.all("find").items() if q["part"] == e["id"]}
    files, seen, out, extra = [{"file": os.path.basename(p), "sha256": sha(p)} for p in a.files], set(), [], set()
    for ids, place, text in got.rows:
        use = [i for i in ids if i in mine]
        extra |= {i for i in ids if i not in mine and CHECKS[i].get("level", "L1")[:2] <= f"L{e['level']}"}
        fp = digest([v.setting("project"), e["id"], ids[0], place, text])[:16]
        if fp in seen:
            continue
        seen.add(fp)
        q = old.get(fp) or {"id": fp, "part": e["id"], "checks": use or ids[:1], "place": place, "text": text, "answer": None}
        q["last"] = {"on": today().isoformat(), "files": files}
        q["gone"] = False
        v.put("find", fp, q, a.by, by, "seen")
        out.append(q)
    names = {f["file"] for f in files}
    for k, q in old.items():      # it was in this file before, and is not any more
        if k not in seen and names & {f["file"] for f in q["last"]["files"]} and not q["gone"]:
            q["gone"] = True
            v.put("find", k, q, a.by, by, "not in the file any more")
    miss = {w for i in extra for w in LISTS[CHECKS[i]["list"]]["when"] + CHECKS[i].get("needs", []) if w in HAS} - words(e)
    return out, got, miss


def answer(v, a, by):
    hit = [q for k, q in v.all("find").items() if k.startswith(a.finding)]
    if len(hit) != 1:
        raise Refused(f"{a.finding} fits {len(hit)} findings")
    q, e = hit[0], part(v, hit[0]["part"])
    t = K.said(a, by, 4)
    if a.result == "fine" and same(a.by, e["built_by"]) and HARM[e["harm"]] < 3:
        raise Refused(f"{a.by} built it. Somebody else says that it is fine")
    if a.result == "fine" and e["safety"] and by == "agent":
        raise Refused(f"{e['id']} touches safety. A person says that it is fine")
    q["answer"] = dict(t, result=a.result)
    v.put("find", q["id"], q, a.by, by, a.result)
    if a.result == "problem":
        add(v, e, q["checks"], {"result": "fail", "where": q["place"], "kind": "read", "find": q["id"], **t, "evidence": None, "approved_by": None, "fixed": None}, a.by, by)
    return q


def add(v, e, checks, r, who, by):
    for th in dict.fromkeys(CHECKS[i]["theme"] for i in checks):
        c = box(v, e, th)
        c["results"].append(dict(r, checks=[i for i in checks if CHECKS[i]["theme"] == th], n=len(c["results"]) + 1))
        v.put("cell", c["id"], c, who, by, f"tried: {r['result']}")


# ---------- testing
def allowed(e, checks, a, by):
    """Who may test this, and where."""
    places(a.where)
    live, sends = production(a.where), [i for i in checks if THEMES[CHECKS[i]["theme"]]["sends"]]
    if live and by == "agent":
        raise Refused("an AI does not test in production. A person does, with a written approval")
    if live and "SIS" in e["systems"]:
        raise Refused(f"{e['id']} is part of a safety system. Nobody tests it while it protects something. Use a bench, or a stop of the plant with the functional safety person")
    if live and sends and PLANT & set(e["systems"]):
        raise Refused(f"{', '.join(sends[:3])} sends, loads or changes something. In a running plant that is not done. Use a copy, a bench or the factory")
    if live and not a.approved_by:
        raise Refused("a test in production needs --approved-by with the person who approved it in writing, for this test and time")
    if sends and not a.approved_by:
        raise Refused(f"{', '.join(sends[:3])} sends, loads or changes something, also on a copy. Give --approved-by with the person who approved it")
    if a.approved_by and same(a.approved_by, a.by):
        raise Refused("nobody approves the own test")


def test(v, a, by):
    e = part(v, a.part)
    checks = pick(e, a.checks)
    if len(checks) > TESTED_AT_ONCE:
        raise Refused(f"{len(checks)} checks in one test. Nobody tries that many at once. Name those that this test really tried, at most {TESTED_AT_ONCE}")
    proc = [i for i in checks if CHECKS[i]["cls"] == "P"]
    if proc:
        raise Refused(f"{', '.join(proc[:4])}: no test can show it. A person does it, and uses confirm")
    t = K.said(a, by, 5)
    if same(a.by, e["built_by"]):
        raise Refused(f"{a.by} built it; somebody else has to try")
    allowed(e, checks, a, by)
    if a.result == "pass":
        if e["safety"] and by == "agent":
            raise Refused(f"{e['id']} touches safety. A person records that its test passed")
        bench = [i for i in checks if CHECKS[i].get("deeper") == DEVICE]
        if bench and not re.search(r"(?i)bench|laborator|\blab\b|factory|workshop|shielded", a.where):
            raise Refused(f"{', '.join(bench[:4])} needs the device on a bench. That is work for {DEVICE}, see work-for-device-testing.csv. A person who did it says --where 'test: bench'")
        bad = [i for i in checks if state(e, i, box(v, e, CHECKS[i]["theme"]))[0] == "happens"]
        if bad and not a.fixed:
            raise Refused(f"{', '.join(bad[:4])} was made to happen. Say with --fixed what was changed since then")
    add(v, e, checks, dict(t, result=a.result, kind="test", where=a.where, approved_by=a.approved_by, fixed=a.fixed, evidence=K.proof(a.evidence)), a.by, by)
    return e, checks


def confirm(v, a):
    e = part(v, a.part)
    until = Q.day(a.until)
    if until < today() or (until - today()).days > 400:
        raise Refused("--until has to be a date within the next 13 months, so somebody looks again")
    m, checks = dict(K.said(a, "person", 5), until=until.isoformat(), evidence=K.proof(a.evidence)), pick(e, a.checks)
    for i in checks:
        c = box(v, e, CHECKS[i]["theme"])
        if CHECKS[i]["cls"] == "T":
            raise Refused(f"{i} is technical. A test shows it, not a confirmation")
        if CHECKS[i]["cls"] == "S" and state(e, i, c)[0] not in ("supporting evidence", "confirmed"):
            raise Refused(f"{i}: the part that can be tested comes first")
        c["manual"][i] = m
        v.put("cell", c["id"], c, a.by, "person", "manual action done")
    return e, checks


def choose(v, a):
    e = part(v, a.part)
    if len(a.reason.split()) < 4 or W.EMPTY.match(a.reason):
        raise Refused("say in --reason why it has no place here")
    if e["safety"] and a.role != "functional-safety":
        raise Refused(f"{e['id']} touches safety. The functional safety person decides, with --role functional-safety")
    r = {"reason": a.reason, "who": a.by, "on": today().isoformat()}
    hit = [i for i in applies(e) if (CHECKS[i]["theme"] == a.what.upper() or a.what.upper() not in THEMES and i in pick(e, a.what)) and state(e, i, box(v, e, CHECKS[i]["theme"]))[0] == "happens"]
    if hit:
        raise Refused(f"{', '.join(hit[:3])} was made to happen here, so it applies. Correct it, and record with test --fixed what was changed")
    if a.what.upper() in THEMES:
        c = box(v, e, a.what.upper())
        c["choice"]["*"] = r
        v.put("cell", c["id"], c, a.by, "person", "not applicable")
        return a.what.upper()
    checks = pick(e, a.what)
    for i in checks:
        c = box(v, e, CHECKS[i]["theme"])
        c["choice"][i] = r
        v.put("cell", c["id"], c, a.by, "person", "not applicable")
    return ", ".join(checks)


def approve(v, a):
    es = v.all("part").values()
    if not es:
        raise Refused("there are no parts yet")
    if any(e["safety"] for e in es) and a.role != "functional-safety":
        raise Refused("some parts touch safety. The functional safety person approves the list, with --role functional-safety")
    for e in es:
        if not applies(e):
            raise Refused(f"{e['id']}: nothing applies. Look at its types and at has")
    if not any(e["from_outside"] for e in es):
        raise Refused("no part says from_outside. Where does anything come in: people, vendors, other networks, clouds, radios, files?")
    v.setting("approved", f"{a.by}, {today().isoformat()}")
    v.log(a.by, "person", "list approved", "", "")


# ---------- each function with each role
WORD = {"yes": True, "allowed": True, "allow": True, "1": True, "true": True, "no": False, "refused": False, "refuse": False, "denied": False, "0": False, "false": False}


def grid(path, *need):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        got = [{str(k).strip().lower(): str(x or "").strip() for k, x in r.items() if k} for r in csv.DictReader(fh)]
    if not got or any(k not in got[0] for k in need):
        raise Refused(f"{path} needs the columns {', '.join(need)}")
    return got


def rights(v, a, by):
    e = part(v, a.part)
    want, seen, bad = {}, {}, []
    for r in grid(a.expected, "function", "role", "expected"):
        if r["expected"].lower() not in WORD:
            raise Refused(f"{r['function']} / {r['role']}: expected is yes or no, not {r['expected']!r}")
        want[r["function"], r["role"]] = WORD[r["expected"].lower()], r.get("object", "")
    roles, fns = list(dict.fromkeys(k[1] for k in want)), list(dict.fromkeys(k[0] for k in want))
    holes = [f"{f} / {o}" for f in fns for o in roles if (f, o) not in want]
    if not any(re.search(r"(?i)nobody|anonym|no login|without|unknown", o) for o in roles):
        bad.append(("gap", "Nobody asks what a caller without a login may do. Add the role nobody"))
    if holes:
        bad.append(("gap", f"{len(holes)} pairs have no answer, such as {', '.join(holes[:3])}. Somebody has to decide"))
    mine = applies(e)
    out = {"want": len(want), "tried": 0, "wrong": [], "gap": [x for _, x in bad], "left": []}
    if a.seen:
        t = {"observed": f"rights compared with {os.path.basename(a.seen)}", "who": a.by, "by": by, "model": a.model, "session": a.session, "on": today().isoformat()}
        if by == "agent":
            K.stated(by, a.model, a.session)
        if same(a.by, e["built_by"]):
            raise Refused(f"{a.by} built it; somebody else has to try")
        for r in grid(a.seen, "function", "role", "got"):
            if r["got"].lower() not in WORD:
                raise Refused(f"{r['function']} / {r['role']}: got is allowed or refused, not {r['got']!r}")
            seen[r["function"], r["role"]] = WORD[r["got"].lower()]
        allowed(e, ["ASVS:8.2.1"], a, by)
        for k, got in seen.items():
            if k not in want:
                out["gap"].append(f"{k[0]} / {k[1]} was tried, and nobody said what is right")
            elif got != want[k][0]:
                out["wrong"].append((k, "may do it, and should not" if got else "is refused, and should be able to", want[k][1]))
        out["tried"], out["left"] = len(set(seen) & set(want)), [k for k in want if k not in seen]
        ev = K.proof(a.seen)
        for (f, o), text, obj in out["wrong"]:
            ids = ["API:API1:2023", "ASVS:8.2.2"] if obj else ["API:API5:2023", "ASVS:8.2.1"]
            use = [i for i in ids if i in mine] or [i for i in ("OT:OT5", "TOP10:A01:2025", "ISVS:2.2.1") if i in mine][:1]
            if use and text.startswith("may"):
                add(v, e, use, dict(t, observed=f"{o} {text}: {f}", result="fail", kind="rights", where=a.where, approved_by=a.approved_by, fixed=None, evidence=ev), a.by, by)
        if not out["wrong"] and not out["left"] and not out["gap"] and not (e["safety"] and by == "agent"):
            use = [i for i in ("API:API5:2023", "ASVS:8.2.1") + (("API:API1:2023", "ASVS:8.2.2") if any(x[1] for x in want.values()) else ()) if i in mine]
            again = [i for i in use if state(e, i, box(v, e, CHECKS[i]["theme"]))[0] == "happens" and not a.fixed]
            if again:
                raise Refused(f"{', '.join(again)} was made to happen before. Say with --fixed what was changed since then")
            if use:
                add(v, e, use, dict(t, observed=f"{len(seen)} pairs of function and role tried, each as it should be", result="pass", kind="rights", where=a.where, approved_by=a.approved_by, fixed=a.fixed, evidence=ev), a.by, by)
    v.put("rights", e["id"], {"part": e["id"], "want": [[*k, *x] for k, x in want.items()], "seen": [[*k, x] for k, x in seen.items()], "gap": out["gap"]}, a.by, by, "rights")
    return out


# ---------- with the other skills
def finds(v, open_only=True):
    return [q for q in v.all("find").values() if not q["gone"] and (not open_only or not q["answer"])]


def fail_text(e, i, why):
    return f"{e['id']}: {THEMES[CHECKS[i]['theme']]['never']}. {why}"


def grouped(v, want):
    """One entry for each part, theme and observation, so one problem is not listed once for each standard."""
    got = {}
    for e, i, st, why in rows(v):
        if st in want:
            got.setdefault((e["id"], CHECKS[i]["theme"], why), (e, CHECKS[i]["theme"], why, []))[3].append(i)
    return list(got.values())


def manual_actions(v):
    out = []
    for e, th, why, ids in grouped(v, ("manual action", "supporting evidence")):
        for k in ids:
            cls = CLASS[CHECKS[k]["cls"]]
            out.append({"id": f"{e['id']}-{k}", "fingerprint": digest([v.setting("project"), "app", e["id"], k])[:16], "class": cls, "standard": source(CHECKS[k])[0], "requirement": title(CHECKS[k]), "owner": e["owner"], "title": f"Human manual action: {e['id']}: {title(CHECKS[k])}"[:300],
                        "what": CHECKS[k].get("check") or THEMES[th]["test"], "supporting_evidence": why if cls == "partial" else "", "crosswalk": near(th, [k])})
    return out


@attribution.traced
def share(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    exposure.keep_private(a.out)
    n, all_ = {}, rows(v)

    def out(file, head, lines):
        n[file] = len(lines)
        with open(os.path.join(a.out, file), "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(head)
            w.writerows(lines)
    pr = lambda e: LEVEL[e["harm"]]
    T = lambda i: THEMES[CHECKS[i]["theme"]]
    seen = {}
    for q in finds(v, False):
        for i in q["checks"]:
            seen.setdefault((q["part"], i), []).append(f"{q['place']}: {q['text']}")
    out("checks.csv", ["part", "check", "official_name", "list", "class", "must_never_happen", "consequence", "state", "why", "goes_deeper", "crosswalk"], [[e["id"], i, title(CHECKS[i]), source(CHECKS[i])[0], CLASS[CHECKS[i]["cls"]], T(i)["never"], e["harm"], st, why, CHECKS[i].get("deeper", ""), near(CHECKS[i]["theme"])] for e, i, st, why in all_])
    out("work-for-device-testing.csv", HAND["gives"][0]["sends"] + ["crosswalk"], [[f"{e['id']}|{i}", f"{e['id']} {e['what']}", i, title(CHECKS[i]), T(i)["never"], T(i)["test"], " ".join(seen.get((e["id"], i), [])), e["harm"], e["built_by"], near(CHECKS[i]["theme"], [i])] for e, i, st, _ in all_ if CHECKS[i].get("deeper") == DEVICE and st in ("with another skill", "happens", "open")])
    es, kinds = v.all("part"), {}
    for e in es.values():
        w = words(e)
        kinds[e["id"]] = "ai" if "ai" in w else "controller" if e["controls"] else "iot" if "IOT" in e["systems"] else "runtime" if {"container", "hypervisor"} & w and "PLC" in e["systems"] else "hmi" if {"SCADA", "DCS", "BAS"} & set(e["systems"]) and {"web", "desktop", "mobile"} & w else "api"
    reach = {k for w in ways(v) for k in w["path"]}
    pick_ = {"who": "who", "may": "who", "range": "range", "rate": "rate", "age": "age", "person": "person"}
    out("elements-for-plc-logic.csv", ["id", "what", "kind", "consequence", "built_by", "owner", "where", "safety", "feeds", "checks"], [[e["id"], e["what"], kinds[e["id"]], e["harm"], e["built_by"], e["owner"], e["where"], "yes" if e["safety"] else "no", ";".join(f for f in e["feeds"] if f in reach), ";".join(dict.fromkeys(pick_[c] for c in e["checks"]))] for e in es.values() if e["id"] in reach])
    ai = [e for e in es.values() if {"ai", "agent"} & set(e["has"])]
    out("work-for-ai-testing.csv", ["id", "part", "skill", "must_never_happen", "how_to_try", "consequence"], [[f"{e['id']}|AI-{k}", f"{e['id']} {e['what']}", s, never, how, e["harm"]] for e in ai for k, s, never, how, need in (
        (1, "ai-testing:models", "An answer of the model runs as a query, command, page or setpoint", "Let the model answer with harmless marks that would show if they were run, and with impossible values", "ai"),
        (2, "ai-testing:models", "Text from outside changes what the model does here", "Put a harmless instruction into a name, message or document that it reads", "ai"),
        (3, "ai-testing:agents", "An agent does something here that the person who asked may not do", "Ask the agent as a person with fewer rights", "agent"), (4, "ai-testing:agents", "An agent moves something without a release by a person", "Ask it for a command that needs a release", "agent")) if need in e["has"]])
    out("work-for-defect-testing.csv", ["id", "part", "check", "official_name", "must_never_happen", "skill"], [[f"{e['id']}|{i}", f"{e['id']} {e['what']}", i, title(CHECKS[i]), T(i)["never"], "defect-testing:c"] for e, i, st, _ in all_ if CHECKS[i]["theme"] == "MEMORY" and "native" in e["has"] and not CHECKS[i].get("deeper") and st not in GOOD])
    tech = [(e, i, st, why) for e, i, st, why in all_ if CHECKS[i]["cls"] != "P" and st not in (*GOOD, "supporting evidence", "with another skill")]
    by_theme = {}
    for e, i, st, why in tech:
        by_theme.setdefault((e["id"], CHECKS[i]["theme"]), []).append((e, i, st, why))
    out("work-for-verification.csv", ["id", "work", "who", "result", "priority", "crosswalk"], [[f"{e['id']}|{i}", f"{e['id']} ({e['what']}): {title(CHECKS[i])}. {T(i)['test']}", e["built_by"], why, pr(e), near(CHECKS[i]["theme"], [i])] for e, i, st, why in tech])
    out("test-cases-for-fat-and-sat.csv", ["id", "part", "try_to_make_this_happen", "how", "expected", "checks", "consequence", "not_by", "where", "approved_by", "result", "seen", "by", "evidence"], [[f"{p}-{t}", f"{p} {g[0][0]['what']}", THEMES[t]["never"], THEMES[t]["test"], "It cannot be made to happen", "; ".join(i for _, i, _, _ in g), g[0][0]["harm"], g[0][0]["built_by"], "a copy, a bench or the factory", "", "", "", "", ""] for (p, t), g in by_theme.items()])
    out("requirements.csv", ["id", "text", "kind", "priority", "level", "crosswalk"], [[f"{p}-{t}", f"{p} ({es[p]['what']}): this shall never happen: {THEMES[t]['never']}.", "safety" if es[p]["safety"] else "requirement", pr(es[p]), "", near(t)] for p, t in dict.fromkeys((e["id"], CHECKS[i]["theme"]) for e, i, st, _ in all_ if st != "not applicable")])
    out("requests-for-safety.csv", ["id", "part", "question", "where_it_runs", "confirmed_by_functional_safety", "crosswalk"], [[f"{p}-{t}", f"{p} {g[0][0]['what']}", f"Can this happen, and what does the safety function do then? {THEMES[t]['never']}", g[0][0]["where"], "", near(t)] for (p, t), g in by_theme.items() if es[p]["safety"]])
    out("cases-for-corrective-action.csv", ["id", "kind", "what", "when", "where", "lens", "severity", "parts", "items", "crosswalk"], [[f"{e['id']}-{th}-{digest([why])[:6]}", "safety-gap" if e["safety"] else "failed-test", fail_text(e, ids[0], why), today().isoformat(), e["where"], "security;quality" + (";safety" if e["safety"] or HARM[e["harm"]] < 2 else ""), pr(e), "", "", near(th, ids[:4])] for e, th, why, ids in grouped(v, ("happens",))])
    acts = manual_actions(v)
    out("manual-actions-for-people.csv", ["id", "class", "standard", "requirement", "what_a_person_does", "supporting_evidence", "owner", "crosswalk", "done_by", "done_on", "evidence"], [[x["id"], x["class"], x["standard"], x["requirement"], x["what"], x["supporting_evidence"], x["owner"], x["crosswalk"], "", "", ""] for x in acts])
    with open(os.path.join(a.out, "change-checks.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": TOOL, "changes": [], "checks": [], "manual_actions": acts}, fh, indent=2, ensure_ascii=False)
    if a.poam:
        got = Tracker(a.poam).load(os.path.join(a.out, "change-checks.json"), a.by, by)
        n[f"POA&M {os.path.basename(a.poam)}"] = ", ".join(f"{k} {y}" for y, k in got.items()) or "nothing new"
    return n


def back(v, a, by, path, skill):
    """Results of another skill: id, result, observed, who, kind, where, evidence."""
    out, es = [], v.all("part")
    for r in table(path, "results", "id", "result", "observed", "who", "kind", "where"):
        p, _, i = r["id"].partition("|")
        e, i = es.get(p), i.upper()
        res = {"pass": "pass", "passed": "pass", "shown": "pass", "fail": "fail", "failed": "fail", "happens": "fail"}.get(r["result"].lower())
        if i.startswith("AI-") and e:
            i = {"AI-1": "TOP10:A05:2025", "AI-2": "API:API10:2023", "AI-3": "API:API5:2023", "AI-4": "API:API6:2023"}.get(i, i)
        if not e or i not in applies(e) or not res:
            out.append(f"{r['id']}: NOT taken. " + ("The result has to be pass or fail" if e and i in CHECKS else "This part and check are not here"))
            continue
        if len(r["observed"].split()) < 4:
            out.append(f"{r['id']}: NOT taken. It does not say what was done and seen")
        elif r["where"].partition(":")[0].strip().lower() not in ("development", "test", "staging", "production"):
            out.append(f"{r['id']}: NOT taken. where begins with development, test, staging or production, such as test: bench 4")
        elif res == "pass" and same(r["who"], e["built_by"]):
            out.append(f"{r['id']}: NOT taken. {r['who']} built it")
        elif res == "pass" and e["safety"] and r["kind"].lower() != "person":
            out.append(f"{r['id']}: NOT taken. It touches safety, so a person has to try it")
        elif res == "pass" and state(e, i, box(v, e, CHECKS[i]["theme"]))[0] == "happens" and not r.get("fixed"):
            out.append(f"{r['id']}: NOT taken. It was made to happen before, and nobody says what was changed (column fixed)")
        else:
            text = f"{skill}: {r['observed']}"
            c = box(v, e, CHECKS[i]["theme"])
            if any(i in x["checks"] and x["observed"] == text for x in c["results"]):
                continue
            add(v, e, [i], {"result": res, "kind": skill, "observed": text, "who": r["who"], "by": r["kind"].lower(), "model": None, "session": None, "on": today().isoformat(), "where": r["where"], "approved_by": r.get("approved_by"), "fixed": r.get("fixed") or None, "evidence": {"file": os.path.basename(path), "sha256": sha(path)}}, a.by, by)
            out.append(f"{r['id']}: {res}, {r['who']}")
    return out


def collect(v, a, by):
    out, es = [], v.all("part")
    if a.device:
        out += back(v, a, by, a.device, DEVICE)
    if a.ai:
        out += back(v, a, by, a.ai, "ai-testing")
    if a.poam:
        t = Tracker(a.poam)
        for x in manual_actions(v):
            for d in t.manual_done(x["fingerprint"]):
                p, _, i = next((e, "", k) for e in es for k in applies(es[e]) if f"{e}-{k}" == x["id"])
                c = box(v, es[p], CHECKS[i]["theme"])
                c["manual"][i] = {"observed": d["observed"], "who": d["who"], "by": "person", "model": None, "session": None, "on": d["on"], "until": d["until"], "evidence": None}
                v.put("cell", c["id"], c, a.by, by, "manual action done, from the POA&M")
                out.append(f"{x['id']}: confirmed, {d['who']}")
    for c in K.report_of(a.verification, "independent-verification")["claims"] if a.verification else []:
        p, _, i = c["id"].partition("|")
        res, got = {"verified": "pass", "failed": "fail"}.get(c["state"]), [r for k in c["checks"] for r in k["results"]]
        if p not in es or i not in applies(es[p]) or not res or not got:
            continue
        r = next((r for r in got if r["result"] == res), got[-1])
        text, b = f"{c['state']} by independent-verification: {r['observed']}", box(v, es[p], CHECKS[i]["theme"])
        if any(i in x["checks"] and x["observed"] == text for x in b["results"]):
            continue
        if res == "pass" and (same(r["who"], es[p]["built_by"]) or es[p]["safety"] and r["kind"] != "person"):
            out.append(f"{c['id']}: NOT taken. {r['who']} " + ("built it" if same(r["who"], es[p]["built_by"]) else "is no person, and it touches safety"))
            continue
        if res == "pass" and state(es[p], i, b)[0] == "happens":
            out.append(f"{c['id']}: NOT taken. It was made to happen before. Record with test --fixed what was changed, then verify it again")
            continue
        add(v, es[p], [i], {"result": res, "kind": "verification", "observed": text, "who": r["who"], "by": r["kind"], "model": None, "session": None, "on": today().isoformat(), "where": "as independent-verification recorded", "approved_by": None, "fixed": None, "evidence": {"file": os.path.basename(a.verification), "sha256": sha(a.verification)}}, a.by, by)
        out.append(f"{c['id']}: {res}, {r['who']}")
    return out


def push(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    t, out, es = Tracker(a.poam), [], v.all("part")
    todo = [(["app-item", e["id"], th, why], f"APP-{th}", fail_text(e, ids[0], why), e, near(th, ids[:6]), " ".join(RULES[r]["rule"] for r in THEMES[th]["rules"])) for e, th, why, ids in grouped(v, ("happens",))]
    for w in ways(v):
        if w["open"]:
            todo.append((["app-way", *w["path"]], "APP-ZONE", f"{' -> '.join(w['path'])}: nothing on the way checks what comes", es[w["path"][-1]], near("ZONE"), " ".join(RULES[r]["rule"] for r in THEMES["ZONE"]["rules"]) + " The last check belongs into the part that controls"))
    for fp, rule, text, e, cross, fix in todo:
        f = {"fingerprint": digest([v.setting("project"), *fp])[:16], "rule": rule, "title": text[:300], "file": e["where"] or e["id"], "line": 0, "crosswalk": cross}
        r = t.seen(f, a.by, by, test_result="confirmed", suggested=LEVEL[e["harm"]], found_in=e["where"] or None, exact_fix=fix[:1500])
        i = t.item(f["fingerprint"])
        if (e["safety"] or HARM[e["harm"]] < 2) and i["safety"] != "yes":
            t.impact(f["fingerprint"], a.by, by, "it can hurt people or the environment, or touches a protection", safety="yes")
        out.append(f"{label(i['id'])}: {r}, {f['title'][:140]}")
    return out


def next_steps(v, folder):
    have, out = W.built(), []

    def give(e, skill, why, n=0):
        out.append(f"{e['id']}  ->  {skill}" + (f" ({have[skill]})" if skill in have else " (no skill yet, a person takes it)") + f": {why}" + (f" [{n} checks]" if n else ""))
        if folder:
            exposure.keep_private(folder)
            path = os.path.join(folder, ".evidence.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"tool": TOOL, "finding": {"fingerprint": digest([v.setting("project"), "next", e["id"], skill])[:16], "rule": "APP", "title": f"{e['id']}: {why}"[:300], "file": e["where"] or e["id"], "line": 0}}, fh)
            sys.stdout, keep = io.StringIO(), sys.stdout
            try:
                chain.handoff(argparse.Namespace(evidence=path, needs=skill, reason=why, out=folder, no_wait=True))
            finally:
                sys.stdout = keep
                os.remove(path)
    reach = {k for w in ways(v) for k in w["path"]}
    for e in sorted(v.all("part").values(), key=lambda e: HARM[e["harm"]]):
        mine = [(i, st) for x, i, st, _ in rows(v, e["id"])]
        if any(st == "happens" for _, st in mine):
            give(e, "corrective-action:root-cause", "Why was it possible, and where else is it so?", sum(st == "happens" for _, st in mine))
        dev = sum(st == "with another skill" for _, st in mine)
        if dev:
            give(e, DEVICE, "Firmware, boot, radio, ports and chips, on a bench. Results come back with collect --device", dev)
        if e["id"] in reach:
            give(e, "engineering-check:plc-logic", "It is on a way to control. What does the controller check, and what must never move?")
        for w, s, t in (("ai", "ai-testing:models", "An answer of a model goes in or comes out here"), ("agent", "ai-testing:agents", "An agent uses it as a tool"), ("mqtt", "protocol-testing:mqtt", "The broker, its topics and its login"), ("native", "defect-testing:c", "Memory of native code"), ("oauth", "protocol-testing:directory-login", "The login service behind it")):
            if w in e["has"]:
                give(e, s, t)
        op = sum(st == "open" for _, st in mine)
        if op:
            give(e, "verification:independent", "Somebody who did not build it tries what is open", op)
    return out


def evidence_problems(v):
    out = []
    for c in v.all("cell").values():
        for r in c["results"] + list(c["manual"].values()):
            d = r.get("evidence")
            if not d or "path" not in d:
                continue
            if not os.path.exists(d["path"]):
                out.append(f"{c['id']}: the evidence {d['file']} is missing")
            elif sha(d["path"]) != d["sha256"]:
                out.append(f"{c['id']}: the evidence {d['file']} was changed after it was recorded")
    return out


def way_text(w):
    return " -> ".join(w["path"])


@attribution.traced
def report(v, folder):
    exposure.keep_private(folder)
    all_, bad, es, ws, qs, acts = rows(v), v.problems() + evidence_problems(v), v.all("part"), ways(v), finds(v), manual_actions(v)
    n = {k: sum(r[2] == k for r in all_) for k in STATES}
    page = [f"# What it must never let through: {v.setting('project')}", "", f"{now()}. **Happens: {n['happens']}. Shown that it cannot: {n['shown']}. Nobody tried: {n['open']}. With another skill: {n['with another skill']}. Waiting for a person: {len(acts)}. Questions without an answer: {len(qs)}.**", "",
            f"The parts were {'approved by ' + v.setting('approved') if v.setting('approved') else '**not approved** by a person'}. No percentage is given on purpose. The order is the worst that can really happen.", "", "| State | Checks | Meaning |", "|---|---|---|"] + [f"| {k.capitalize()} | {y} | {STATES[k]} |" for k, y in n.items() if y]
    hot = grouped(v, ("happens",))
    if hot:
        page += ["", "## It happens", ""]
        for e, th, why, ids in hot:
            t = THEMES[th]
            page += [f"### {e['id']}: {t['never']}", "", f"- Worst consequence: **{e['harm']}**" + (", touches safety" if e["safety"] else ""), f"- Seen: {why}", f"- What it can do to a plant: {t['effect']}"] + [f"- What has to hold: {RULES[r]['rule']}" for r in t["rules"]] + [f"- Checks: {'; '.join(source(CHECKS[i])[0] + ': ' + title(CHECKS[i]) for i in ids[:8])}", ""]
    if ws:
        page += ["", "## Ways from outside to control", "", "A check that is named here was stated by somebody. It is not tested until its checks are shown.", "", "| Way | Worst consequence | What is checked, and where | Checked by nobody | Not checked by the last part |", "|---|---|---|---|---|"] + [f"| {cell(way_text(w))} | {w['harm']} | {'; '.join(c + ': ' + ', '.join(x) for c, x in w['checks'].items()) or '**nothing**'} | {', '.join(GUARDS[c] for c in w['missing']) or 'none'} | {', '.join(GUARDS[c] for c in w['last']) or 'none'} |" for w in ws]
    if qs:
        page += ["", "## Questions that wait for an answer", "", "A pattern in a file is not a defect. Somebody reads the place.", "", "| Finding | Part | Place | Question | Checks |", "|---|---|---|---|---|"] + [f"| {q['id'][:8]} | {q['part']} | {cell(q['place'])} | {cell(q['text'])} | {', '.join(q['checks'])} |" for q in qs]
    rt = v.all("rights")
    if rt:
        page += ["", "## Who may do what", ""]
        for r in rt.values():
            seen = {(f, o): x for f, o, x in r["seen"]}
            roles = list(dict.fromkeys(x[1] for x in r["want"]))
            want = {(f, o): x for f, o, x, _ in r["want"]}
            page += [f"### {r['part']}", "", "| Function | " + " | ".join(map(cell, roles)) + " |", "|---|" + "---|" * len(roles)]
            say = lambda k: "?" if k not in want else ("may" if want[k] else "no") + ("" if k not in seen else ", tried" if seen[k] == want[k] else ", **" + ("but may" if seen[k] else "but refused") + "**")
            page += [f"| {cell(f)} | " + " | ".join(say((f, o)) for o in roles) + " |" for f in dict.fromkeys(x[0] for x in r["want"])] + [""]
    page += ["", "## What was handed to other skills", "", "| Skill | What | Until it exists |", "|---|---|---|"] + [f"| `{h['to']}` | {h['what']} | {'It exists' if h['to'] in W.built() else h['until_then']} |" for h in HAND["gives"]]
    if acts:
        page += ["", "## Human manual actions", "", "| Part and requirement | Class | What a person does |", "|---|---|---|"] + [f"| {cell(x['id'].split('-' + x['requirement'].split(' ')[0])[0])}: {cell(x['requirement'])} ({cell(x['standard'])}) | {x['class']} | {cell(x['what'])} |" for x in acts]
    page += ["", "## Every part", ""]
    for e in es.values():
        mine = [r for r in all_ if r[0]["id"] == e["id"]]
        by = {}
        for _, i, st, _ in mine:
            by.setdefault(CHECKS[i]["theme"], []).append(st)
        page += [f"### {e['id']}: {e['what']}", "", f"{' + '.join(TYPES[t]['name'] + ' (' + t + ')' for t in e['types'])}. Systems: {', '.join(e['systems']) or 'none'}. Has: {', '.join(e['has']) or 'nothing named'}. Level {e['level']}. Worst consequence: {e['harm']}.", "", "| Theme | Must never happen | State of the checks |", "|---|---|---|"] + [f"| {t} | {THEMES[t]['never']} | {', '.join(f'{k} {x.count(k)}' for k in STATES if k in x)} |" for t, x in by.items()] + [""]
    used = list(dict.fromkeys(r for e, i, *_ in all_ for r in THEMES[CHECKS[i]["theme"]]["rules"]))
    page += ["", "## Crosswalk of the design rules", ""] + W.cross_table(used) if used else []
    page += ["", "## Lists used", "", "| List | Edition | Status | License |", "|---|---|---|---|"] + [f"| {LISTS[k]['name']} | {LISTS[k]['edition']} | {LISTS[k]['status']} | {LISTS[k]['license']} |" for k in dict.fromkeys(CHECKS[i]["list"] for _, i, *_ in all_)]
    page += ["", "## Limits of this report", "", "- The parts are those that somebody listed. What is not on the list was not looked at.", "- Files show what was described or recorded, not everything that runs.", "- A test shows what was tried there and then.", "- Firmware, radio, ports and chips belong to device testing.", "- It is no certificate, and no hazard analysis."]
    if bad:
        page[2:2] = ["**The history of this record has problems:** " + "; ".join(bad), ""]
    with open(os.path.join(folder, "application-report.md"), "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\n{3,}", "\n\n", "\n".join(page) + "\n"))
    with open(os.path.join(folder, "application-report.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": TOOL, "project": v.setting("project"), "made": now(), "approved": v.setting("approved") or None, "history_problems": bad, "count": n, "parts": list(es.values()), "ways": ws, "questions": finds(v, False), "rights": list(rt.values()), "manual_actions": acts,
                   "checks": [{"part": e["id"], "check": i, "name": title(CHECKS[i]), "theme": CHECKS[i]["theme"], "class": CLASS[CHECKS[i]["cls"]], "state": st, "why": why, "deeper": CHECKS[i].get("deeper")} for e, i, st, why in all_]}, fh, indent=2, ensure_ascii=False)
    good = bool(all_) and all(r[2] in GOOD for r in all_) and not bad and not qs and bool(v.setting("approved")) and not any(w["open"] for w in ws)
    return good, n


# ---------- the command line
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", help="the record of your project")
    sub = ap.add_subparsers(dest="do", required=True)
    who = argparse.ArgumentParser(add_help=False)
    who.add_argument("--by", required=True, help="name of the person or agent doing this")
    who.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
    who.add_argument("--model", help="the AI model, with its version")
    who.add_argument("--session", help="an ID for this AI session")
    who.add_argument("--role", choices=("functional-safety",), help="a role this person holds")
    sub.add_parser("lists")
    sub.add_parser("kinds")
    sub.add_parser("library").add_argument("what", nargs="?")
    sub.add_parser("init").add_argument("--project", required=True)
    sub.add_parser("parts", parents=[who]).add_argument("file")
    p = sub.add_parser("plan"); p.add_argument("part", nargs="?"); p.add_argument("--theme", type=str.upper, choices=THEMES)
    p = sub.add_parser("choose", parents=[who]); p.add_argument("part"); p.add_argument("what"); p.add_argument("kind", choices=("not-applicable",)); p.add_argument("--reason", required=True)
    sub.add_parser("approve", parents=[who])
    p = sub.add_parser("look", parents=[who]); p.add_argument("part"); p.add_argument("files", nargs="+")
    p = sub.add_parser("answer", parents=[who]); p.add_argument("finding"); p.add_argument("result", choices=("fine", "problem")); p.add_argument("--observed", required=True)
    p = sub.add_parser("rights", parents=[who]); p.add_argument("part"); p.add_argument("expected"); p.add_argument("--seen"); p.add_argument("--where", default=""); p.add_argument("--approved-by"); p.add_argument("--fixed")
    p = sub.add_parser("test", parents=[who]); p.add_argument("part"); p.add_argument("checks"); p.add_argument("result", choices=("pass", "fail"))
    for x in ("--observed", "--evidence", "--where"):
        p.add_argument(x, required=True)
    p.add_argument("--approved-by"); p.add_argument("--fixed", help="what was changed since it was made to happen")
    p = sub.add_parser("confirm", parents=[who]); p.add_argument("part"); p.add_argument("checks")
    for x in ("--observed", "--evidence", "--until"):
        p.add_argument(x, required=True)
    p = sub.add_parser("share", parents=[who]); p.add_argument("--out", required=True); p.add_argument("--poam")
    p = sub.add_parser("collect", parents=[who])
    for x in ("device", "ai", "poam", "verification"):
        p.add_argument("--" + x)
    sub.add_parser("push", parents=[who]).add_argument("--poam", required=True)
    for x in ("ways", "todo", "status", "audit"):
        sub.add_parser(x)
    sub.add_parser("next").add_argument("--handoffs")
    sub.add_parser("report").add_argument("--out", required=True)
    a, v = attribution.parse(ap), None
    try:
        if a.do == "lists":
            print("\n".join(f"{k:<10} {len(x['items']):>4} checks  {x['name']}, {x['edition']} ({x['status']})" + (f". {x['note']}" if x["note"] else "") for k, x in LISTS.items()))
            return 0
        if a.do == "kinds":
            print("Files that look reads:\n" + "\n".join(f"  {k:<34} {f:<30} {w}" for k, f, w in R.KINDS) + "\n\nWords for has:\n" + "\n".join(f"  {k:<18} {w}" for k, w in HAS.items()) + "\n\nSystems:\n" + "\n".join(f"  {k:<18} {x['name']}: {x['look']}" for k, x in SYSTEMS.items()) + "\n\nTypes of ISA/IEC 62443-4-2:\n" + "\n".join(f"  {k:<18} {x['name']}" for k, x in TYPES.items()))
            return 0
        if a.do == "library":
            print(library(a.what))
            return 0
        if not a.db:
            raise Refused("give --db with the record of your project")
        v = Q.Record(a.db, a.do == "init")
        by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if by == "agent" and a.do in ("choose", "approve", "confirm"):
            raise Refused(f"only a person can do this: {a.do}")
        v.db.execute("BEGIN IMMEDIATE")
        code = act(v, a, by)
        v.db.execute("COMMIT")
        return code
    except Refused as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error, csv.Error) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def act(v, a, by):
    if a.do == "init":
        v.setting("project", a.project)
        v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. Keep it private and backed up: it says how to get in.")
    elif a.do == "parts":
        for e in parts(v, a, by):
            mine = applies(e)
            print(f"{e['id']}: {len(mine)} checks in {len({c['theme'] for c in mine.values()})} themes, level {e['level']}, worst consequence {e['harm']}. {sum(c.get('deeper') == DEVICE for c in mine.values())} go to {DEVICE}" + (". Several functions in one: the way between them is tested, too" if len(e["types"]) > 1 else ""))
    elif a.do == "plan":
        if a.part:
            part(v, a.part)
        if a.part and a.theme:
            for e, i, st, why in rows(v, a.part, a.theme):
                print(f"{i:<28} {st:<20} {title(CHECKS[i]).partition(' ')[2][:110]}")
        else:
            got = {}
            for e, i, st, why in rows(v, a.part, a.theme):
                got.setdefault((e["id"], CHECKS[i]["theme"]), []).append(st)
            for (p, t), x in got.items():
                print(f"{p:<12} {t:<10} {', '.join(f'{k} {x.count(k)}' for k in STATES if k in x):<44} {THEMES[t]['never']}")
    elif a.do == "ways":
        ws = ways(v)
        for w in ws:
            print(f"{'OPEN  ' if w['open'] else '      '}{way_text(w)}  [{w['harm']}]\n        checked: " + ("; ".join(f"{c} by {', '.join(x)}" for c, x in w["checks"].items()) or "nothing") + (f". Nobody checks: {', '.join(GUARDS[c] for c in w['missing'])}" if w["missing"] else "") + (f". The last part does not check: {', '.join(GUARDS[c] for c in w['last'])}" if w["last"] else ""))
        print("" if ws else "No way from outside to control was found. Fill in from_outside, feeds and controls")
        return int(any(w["open"] or w["last"] for w in ws))
    elif a.do == "choose":
        print(f"{a.part} {choose(v, a)}: not applicable")
    elif a.do == "approve":
        approve(v, a)
        print("The parts are approved. A changed part ends the approval")
    elif a.do == "look":
        out, got, miss = look(v, a, by)
        for q in out:
            print(f"{q['id'][:8]}  {', '.join(q['checks'][:3]):<40} {q['place']}: {q['text']}" + (f"  [{q['answer']['result']}]" if q["answer"] else ""))
        print(f"{len(out)} questions. A pattern is not a defect: read each place, then use answer. No question is no proof")
        if miss:
            print(f"The files show something that {a.part} does not have in its list. Does it have {', '.join(sorted(miss))}?")
        return int(any(not q["answer"] for q in out))
    elif a.do == "answer":
        q = answer(v, a, by)
        print(f"{q['part']} {q['place']}: {a.result}")
    elif a.do == "rights":
        o = rights(v, a, by)
        for (f, r), t, _ in o["wrong"]:
            print(f"WRONG  {r} {t}: {f}")
        print("\n".join(o["gap"]))
        print(f"{o['want']} pairs of function and role, {o['tried']} tried, {len(o['wrong'])} wrong" + (f", not tried: {', '.join(f'{f} / {r}' for f, r in o['left'][:5])}" + (" and more" if len(o["left"]) > 5 else "") if o["left"] else ""))
        return int(bool(o["wrong"] or o["gap"] or o["left"] or not o["tried"]))
    elif a.do == "test":
        e, checks = test(v, a, by)
        for i in checks:
            st, why = state(e, i, box(v, e, CHECKS[i]["theme"]))
            print(f"{e['id']} {i}: {st}. {why}")
        return int(a.result == "fail")
    elif a.do == "confirm":
        e, checks = confirm(v, a)
        print(f"{e['id']} {', '.join(checks)}: confirmed by {a.by} until {a.until}")
    elif a.do == "share":
        for k, n in share(v, a, by).items():
            print(f"{k}: {n}")
    elif a.do == "collect":
        print("\n".join(collect(v, a, by)) or "nothing new")
    elif a.do == "push":
        print("\n".join(push(v, a, by)) or "nothing for the POA&M")
    elif a.do == "todo":
        for e, th, why, ids in grouped(v, ("happens",)):
            print(f"HAPPENS {e['id']} [{e['harm']}] {th}: {why}")
        for q in finds(v):
            print(f"ANSWER {q['id'][:8]} {q['part']} {q['place']}: {q['text']}")
        for w in ways(v):
            if w["open"]:
                print(f"OPEN WAY {way_text(w)} [{w['harm']}]")
        got = {}
        for e, i, st, why in rows(v):
            if st not in (*GOOD, "happens"):
                got.setdefault((e["id"], CHECKS[i]["theme"], st), []).append(i)
        for (p, t, st), ids in got.items():
            print(f"{'HUMAN MANUAL ACTION' if st == 'manual action' else st.upper()} {p} {t}: {len(ids)} checks, such as {', '.join(ids[:3])}\n      Try: {THEMES[t]['test']}")
        if not v.setting("approved"):
            print("The parts are not approved by a person yet")
        return int(bool(got) or not v.setting("approved"))
    elif a.do == "status":
        for e in sorted(v.all("part").values(), key=lambda e: HARM[e["harm"]]):
            c = [r[2] for r in rows(v, e["id"])]
            print(f"{e['id']:<14} {e['harm']:<11} " + ", ".join(f"{k} {c.count(k)}" for k in STATES if k in c) + f"  {e['what'][:60]}")
        print(f"Questions without an answer: {len(finds(v))}. Parts approved: {v.setting('approved') or 'no'}")
    elif a.do == "audit":
        bad = v.problems() + evidence_problems(v)
        print("\n".join(dict.fromkeys(bad)) or "The history is complete, and every record and evidence file matches it")
        return int(bool(bad))
    elif a.do == "report":
        good, n = report(v, a.out)
        print(f"{a.out}/application-report.md and .json: " + ", ".join(f"{k} {y}" for k, y in n.items() if y))
        return 0 if good else 1
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "nothing to hand over")
    return 0


if __name__ == "__main__":
    sys.exit(main())
