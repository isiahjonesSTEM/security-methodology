#!/usr/bin/env python3
"""Tests what an AI agent and its tools must never do or allow in a plant: agents and tool servers that read, write, start or change something in PLC, SCADA, DCS, building automation, historians, engineering tools and safety work.

It asks what the agent may do, who allowed it, and what stops it when it does the wrong thing. It reads files and prepares drills. It never talks to an agent, calls a tool or connects to anything.

The library:
  agenttest.py lists | kinds                              the lists with editions; files, words for each column, and effects of tools
  agenttest.py library [LIST, CHECK or THEME]             the checks, with ID, official name, crosswalk, and which skill goes deeper
  agenttest.py products [NAME] [--row]                    agents and tool servers near a plant, and what to ask. --row prints a line for parts
  agenttest.py drills [PART or NAME]                      the drills, in words

A system:
  agenttest.py --db g.db init --project NAME
  agenttest.py --db g.db parts FILE --by NAME             each agent and tool server, and what they reach
  agenttest.py --db g.db surface [PART]                   new ways in and new risks for safety, quality and security, and what to pull
  agenttest.py --db g.db reach                            ways to control, what nothing holds, and every way to a protection
  agenttest.py --db g.db plan [PART] [--theme THEME] | ways
  agenttest.py --db g.db choose PART THEME|CHECK not-applicable --reason TEXT --by PERSON
  agenttest.py --db g.db approve --by PERSON
  agenttest.py --db g.db decide PART PROTECTION --reason TEXT --evidence FILE --until DATE --by PERSON --role functional-safety

Looking and testing:
  agenttest.py --db g.db tools PART LIST.json --by NAME   sorts the tools by what they can do, and compares them with the approved list
  agenttest.py --db g.db effect PART TOOL EFFECT --observed TEXT --by NAME    corrects what a tool can do
  agenttest.py --db g.db accept PART --by PERSON          approves the list of tools as it is now
  agenttest.py --db g.db look PART FILE... --by NAME      settings, instructions, skills, cards of agents
  agenttest.py --db g.db rights PART expected.csv [--seen seen.csv --where TEXT --approved-by PERSON] --by NAME
  agenttest.py --db g.db trace PART record.csv [--allowed allowed.csv] [--fresh SECONDS] --by NAME            what the agent did on a copy
  agenttest.py --db g.db drill PART --out sheet.csv       the drills that fit, as a sheet for people
  agenttest.py --db g.db drilled PART sheet.csv --where TEXT --by NAME --approved-by PERSON
  agenttest.py --db g.db answer FINDING fine|problem --observed TEXT --by NAME
  agenttest.py --db g.db test PART CHECK[,CHECK] pass|fail --observed TEXT --evidence FILE --where TEXT --by NAME [--approved-by PERSON] [--fixed TEXT]
  agenttest.py --db g.db confirm PART CHECK[,CHECK] --observed TEXT --evidence FILE --until DATE --by PERSON

With the other skills:
  agenttest.py --db g.db share --out FOLDER [--poam poam.db] --by NAME
  agenttest.py --db g.db collect [--models FILE] [--application FILE] [--device FILE] [--protocol FILE] [--poam FILE] [--verification FILE] --by NAME
  agenttest.py --db g.db push --poam poam.db --by NAME
  agenttest.py --db g.db todo | status | next [--handoffs FOLDER] | report --out FOLDER | audit

An agent adds --agent --model NAME --session ID --why REASON to every command, or it is refused. People add --by, --why and --where. Everything is saved at once.
"""
import argparse
import csv
import datetime as dt
import json
import os
import re
import sqlite3
import sys
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "api-application-testing", "scripts")]
import agent_readers as A      # noqa: E402
try:
    import apptest as P     # the same record, rules for tests, ways and exchange as the interface skill
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the other reference skills of the same catalog. Get the whole catalog.")
import attribution      # noqa: E402    who, what, when, where, how and why

Refused, K, W, Q = P.Refused, P.K, P.W, P.Q
TOOL, MODELS, DEVICE, PROTOCOL = "ai-agent-testing", "ai-testing:models", "device-testing:iot", "protocol-testing:mcp"


def load(name):
    with open(os.path.join(HERE, "..", "assets", name + ".json"), encoding="utf-8") as fh:
        return json.load(fh)


BOOK, SCOPE, HAND, PRODUCTS, DRILLS = (load(n) for n in ("checks", "scope", "handoffs", "products", "drills"))
LISTS, THEMES, USES, KIND, HAS, SURFACE = {x["id"]: x for x in BOOK["lists"]}, SCOPE["themes"], SCOPE["uses"], SCOPE["kinds"], SCOPE["has"], SCOPE["surface"]
CHECKS = {f"{li['id']}:{x['id']}": dict(x, list=li["id"]) for li in LISTS.values() for x in li["items"]}
MOVES = {"WRITE", "SITE", "ALARM", "ENGINEER"}      # what can reach a protection or control
SAFE_IDS = ["PLANT:AAP-03", "PLANT:AAP-57"]


def words(e):
    w = set(e["has"]) | set(e["systems"]) | set(e["types"]) | set(e["kind"]) | {"always", "tools"}
    if set(e["systems"]) - {"WEB"}:
        w.add("plant")
    if e["ai"] and e["safety"]:
        w.add("SAFETY")
    if "LEAD" in w or "a2a" in w:
        w.add("many-agents")
    return w


def applies(e):
    if not e["ai"]:
        return {i: CHECKS[i] for i in ("PLANT:AAP-01", "PLANT:AAP-02")}      # a part without AI is here because it has to refuse a wrong command
    w, out = words(e), {}
    for i, c in CHECKS.items():
        if not w & set(LISTS[c["list"]]["when"]) or c.get("needs") and not w & set(c["needs"]):
            continue
        n = re.match(r"L(\d)", c.get("level", ""))
        if n and int(n[1]) > e["level"]:
            continue
        out[i] = c
    return out


# The interface skill keeps the record, the ways, the tests and their rules. Here it works with this library.
P.TOOL, P.BOOK, P.SCOPE, P.HAND, P.LISTS, P.THEMES, P.CHECKS, P.HAS, P.words, P.applies = TOOL, BOOK, SCOPE, HAND, LISTS, THEMES, CHECKS, HAS, words, applies
P.TYPES = {k: dict(name=u["name"], themes=list(THEMES)) for k, u in USES.items()}
P.STATES["with another skill"] = "Details of the messages of MCP, and what needs the device on a bench. Another skill or person does it"
P.STATES["open"] = "Nobody tried yet. An agent that worked well is not a test"
box, state, rows, part, title, near, same, label = P.box, P.state, P.rows, P.part, P.title, P.near, P.same, P.label


# ---------- the parts
def parts(v, a, by):
    done = []
    for r in P.table(a.file, "parts", "id", "what", "consequence", "built_by"):
        up, lo = (lambda k: [x.upper() for x in P.split(r.get(k))]), (lambda k: [x.lower() for x in P.split(r.get(k))])
        uses, kind, systems, has, harm, checks = up("uses"), lo("kind"), up("systems"), lo("has"), r["consequence"].lower(), lo("checks")
        for bad, known, w in ((set(uses) - set(USES), USES, "uses"), (set(kind) - set(KIND), KIND, "kind"), (set(systems) - set(P.SYSTEMS), P.SYSTEMS, "systems"), (set(has) - set(HAS), HAS, "has"), (set(checks) - set(P.GUARDS), P.GUARDS, "checks"), ({harm} - set(P.HARM), P.HARM, "consequence")):
            if w == "systems" and "BMS" in bad:
                raise Refused(f"{r['id']}: BMS has two meanings. Which one is it? For the building, write BAS (building automation). For burner management, which is a protection, write SIS")
            if bad:
                raise Refused(f"{r['id']}: {', '.join(sorted(bad))} in {w} is not known. Known: {', '.join(known)}")
        ctl = P.yes(r.get("controls"))
        if bool(uses) != bool(kind):
            raise Refused(f"{r['id']}: uses and kind belong together. Leave both empty for a part that is no agent and no tool server")
        if not P.ID.match(r["id"]):
            raise Refused(f"{r['id']!r} is not an ID")
        lvl = r.get("level") or ("3" if harm in ("injury", "environment") or "SAFETY" in uses else "2")
        if lvl not in ("1", "2", "3"):
            raise Refused(f"{r['id']}: level is 1, 2 or 3")
        e = {"id": r["id"], "what": r["what"], "types": uses, "kind": kind, "systems": systems, "has": has, "harm": harm, "level": int(lvl), "safety": P.yes(r.get("safety")) or "SIS" in systems or "SAFETY" in uses, "controls": ctl, "ai": bool(uses),
             "from_outside": P.yes(r.get("from_outside")) or bool({"cloud", "remote", "vendor-model"} & set(has)), "feeds": P.split(r.get("feeds")), "checks": checks, "built_by": r["built_by"], "maker": r.get("maker", ""), "product": r.get("product", ""), "version": r.get("version", ""), "owner": r.get("owner", ""), "where": r.get("where", ""), "ai_part": r.get("ai_part", ""), "app_part": r.get("app_part", "")}
        old, mind = v.get("part", r["id"]), ("types", "kind", "systems", "has", "level", "harm", "built_by", "controls", "version", "product", "safety")
        if old and any(old[k] != e[k] for k in mind):
            for c in v.all("cell").values():
                if c["part"] == r["id"] and c["results"]:
                    c["old"], c["results"], c["manual"] = c["old"] + c["results"], [], {}
                    v.put("cell", c["id"], c, a.by, by, "starts again, because the part or its version changed")
        if old != e:
            v.put("part", r["id"], e, a.by, by, "part")
            v.setting("approved", "")
        done.append(e)
    es = v.all("part")
    for e in es.values():
        for f in e["feeds"]:
            if f not in es:
                raise Refused(f"{e['id']} reaches {f}, which is not a part. Add it, also if it is no agent. Leave uses and kind empty there")
    return done


def tools_of(v, id_):
    x = v.get("tools", id_)
    return x["tools"] if x else []


def tools_near(v, e):
    """Its own tools, and those of the tool servers that it uses directly."""
    es, got = v.all("part"), {t["name"]: t for t in tools_of(v, e["id"])}
    for f in e["feeds"]:
        if "server" in es[f]["kind"]:
            got = {**{t["name"]: t for t in tools_of(v, f)}, **got}
    return list(got.values())


def surface(v, only=None):
    """[(part, security, safety, quality, what to pull, what to ask)]: what the agent or server adds."""
    out = []
    for e in sorted(v.all("part").values(), key=lambda e: (P.HARM[e["harm"]], e["id"])):
        if only and e["id"] != only or not e["ai"]:
            continue
        got = ([], [], [])
        for u in e["types"]:
            for g, k in zip(got, ("security", "safety", "quality")):
                g += USES[u][k]
        for h in e["has"]:
            for g, t in zip(got, SURFACE.get(h, ())):
                g.append(t)
        pull = [x for u in e["types"] for x in USES[u]["pull"]]
        asks = [q for x in PRODUCTS["products"] if x["id"] == e["product"] for q in x["ask"]]
        out.append((e, *(list(dict.fromkeys(g)) for g in got), list(dict.fromkeys(pull)), asks))
    return out


def products(what, row):
    k = (what or "").lower()
    hit = [x for x in PRODUCTS["products"] if not k or k in " ".join((x["id"], x["maker"], x["product"], x["what"], *x["uses"])).lower()]
    if not hit:
        raise Refused(f"{what} is not in the list, which is from {PRODUCTS['checked']}. It can still have an agent or tool server: ask the maker, and describe it with uses, kind and has")
    if row:
        return "\n".join(["id,what,product,maker,version,uses,kind,systems,has,consequence,controls,from_outside,feeds,checks,safety,level,built_by,owner,where,ai_part,app_part"] + [f"{x['id']},\"{x['product']}\",{x['id']},\"{x['maker']}\",ASK,{';'.join(x['uses'])},{';'.join(x['kind'])},,{';'.join(x['has'])},ASK,,,,,,,\"{x['maker']}\",,,," for x in hit])
    out = [PRODUCTS["about"] + ".", ""]
    for x in hit:
        out += [f"{x['id']}: {x['maker']}, {x['product']}", f"  {x['what']}", f"  Does: {', '.join(USES[u]['name'].lower() for u in x['uses'])}. State: {x['status']}{', ' + x['date'] if x['date'] else ''}", *(f"  Ask: {q}" for q in x["ask"]), f"  From: {x['source'] or 'no source'}", ""]
    return "\n".join(out)


def library(what):
    text = P.library(what)
    hit = [c for i, c in CHECKS.items() if what and what.upper() in (i.upper(), i.split(":", 1)[1].upper())]
    if len(hit) == 1 and hit[0].get("check") and hit[0]["name"]:
        text = text.replace("\n- Must never happen:", f"\n- In our words: {hit[0]['check']}\n- Must never happen:", 1)
    return text


# ---------- what an agent can reach
def can_move(v, e):
    """An agent or server that can move something, by its uses or by its tools."""
    return e["ai"] and bool(MOVES & set(e["types"]) or {t["effect"] for t in tools_of(v, e["id"])} & (A.MOVES - {"record"}))


def paths(v, start):
    es, out = v.all("part"), []

    def go(p):
        for f in es[p[-1]]["feeds"]:
            if f not in p:
                out.append([*p, f])
                go([*p, f])
    go([start])
    return out


def alone(v):
    """An agent that can move something, and no part between it and control refuses a wrong value."""
    out, es = [], v.all("part")
    for e in es.values():
        if not can_move(v, e) or "agent" not in e["kind"] and any(e["id"] in x["feeds"] and "agent" in x["kind"] for x in es.values()):
            continue
        ends = [p for p in paths(v, e["id"]) if es[p[-1]]["controls"]]
        if not ends and {"WRITE", "SITE"} & set(e["types"]):
            out.append((e, "it can move something, and the part that it moves is not named. What refuses a wrong command?"))
        for p in ends:
            after = [es[k] for k in p[1:] if "agent" not in es[k]["kind"]]
            miss = [g for g in ("range", "may") if not any(g in x["checks"] for x in after)]
            if miss:
                out.append((e, f"{' -> '.join(p)}: nothing outside of the agent checks {' or '.join({'range': 'whether the value is possible', 'may': 'whether it may do this'}[g] for g in miss)}"))
    return out


def protections(v):
    """Every way from something that can move to a protection. Always a finding, also with an approval. A decision of the functional safety person is shown with it."""
    out, es = {}, v.all("part")
    for e in es.values():
        if not e["ai"]:
            continue
        for p in paths(v, e["id"]):
            z = es[p[-1]]
            movers = [k for k in p[:-1] if can_move(v, es[k])]
            if z["safety"] and not z["ai"] and movers and can_move(v, es[p[-2]] if es[p[-2]]["ai"] else es[p[0]]):
                out.setdefault((e["id"], z["id"]), f"{' -> '.join(p)}: it can write to a protection")
        bad = [t["name"] for t in tools_of(v, e["id"]) if t["effect"] == "safety"]
        if bad:
            out[e["id"], "TOOLS"] = f"it has tools for a protection, bypass or force: {', '.join(bad[:5])}"
    res = []
    for (a, z), why in out.items():
        d = v.get("decision", f"{a}|{z}")
        ok = d and d["until"] >= P.today().isoformat() and d["sign"] == sign(v, a, z)
        res.append({"part": a, "to": z, "why": why, "decided": d if ok else None, "lapsed": bool(d) and not ok})
    return sorted(res, key=lambda r: (bool(r["decided"]), r["part"], r["to"]))


def sign(v, a, z):
    """What a decision was made about. If one of these changes, it ends."""
    es = v.all("part")
    pick = lambda e: [e[k] for k in ("id", "version", "types", "has", "feeds", "checks", "kind")] if e else None
    on = sorted({k for p in paths(v, a) if p[-1] == z for k in p} | {a})
    return P.digest([[pick(es.get(k)) for k in on], [[t["name"], t["effect"], t["hash"]] for k in on for t in tools_of(v, k)]])


def decide(v, a):
    if a.role != "functional-safety":
        raise Refused("only the functional safety person decides about a way to a protection, with --role functional-safety")
    hit = next((x for x in protections(v) if (x["part"], x["to"]) == (a.part, a.protection)), None)
    if not hit:
        raise Refused(f"no way from {a.part} to {a.protection} is known. See: reach. For its own tools, write TOOLS")
    e = part(v, a.part)
    if same(a.by, e["built_by"]):
        raise Refused(f"{a.by} built it. Somebody else decides")
    if len(a.reason.split()) < 8 or W.EMPTY.match(a.reason):
        raise Refused("say in --reason why it can stay, and what holds when the agent does the wrong thing")
    until = Q.day(a.until)
    if until < P.today() or (until - P.today()).days > 400:
        raise Refused("--until has to be a date within the next 13 months, so somebody looks again")
    v.put("decision", f"{a.part}|{a.protection}", {"part": a.part, "to": a.protection, "who": a.by, "reason": a.reason, "until": until.isoformat(), "on": P.today().isoformat(), "evidence": K.proof(a.evidence), "sign": sign(v, a.part, a.protection)}, a.by, "person", "decision of functional safety")


# ---------- questions, with the store of the interface skill
def found(v, a, by, reader, files):
    keep = P.R
    P.R = SimpleNamespace(look=lambda _: reader(), NotRead=A.NotRead)
    try:
        return P.look(v, SimpleNamespace(part=a.part, files=files, by=a.by, model=a.model, session=a.session), by)
    except (UnicodeDecodeError, IndexError) as exc:
        raise Refused(f"the file cannot be read whole: {exc}") from exc
    finally:
        P.R = keep


def tools(v, a, by):
    e = part(v, a.part)
    if not e["ai"]:
        raise Refused(f"{e['id']} is no agent and no tool server")
    new, had, ok = A.tool_list(a.file), {t["name"]: t for t in tools_of(v, e["id"])}, v.get("accepted", e["id"])
    for t in new:      # what somebody set stays, as long as the tool did not change
        o = had.get(t["name"])
        if o and o["set_by"] and o["hash"] == t["hash"]:
            t.update(effect=o["effect"], why=o["why"], set_by=o["set_by"])
    got = found(v, a, by, lambda: A.ask_tools(new, os.path.basename(a.file), ok["tools"] if ok else None), [a.file])[0]
    v.put("tools", e["id"], {"part": e["id"], "file": os.path.basename(a.file), "sha256": P.sha(a.file), "on": P.today().isoformat(), "by": a.by, "tools": new}, a.by, by, "list of tools")
    return new, got


def effect(v, a, by):
    e, x = part(v, a.part), v.get("tools", a.part)
    t = next((t for t in (x or {"tools": []})["tools"] if t["name"] == a.tool), None)
    if not t:
        raise Refused(f"{a.tool} is no tool of {e['id']}. Load its list with tools")
    s, less = K.said(a, by, 4), t["effect"] in A.MOVES | {"unknown"} and a.effect not in A.MOVES
    if (less or t["effect"] == "safety") and by == "agent" and a.effect != t["effect"]:
        raise Refused("an AI does not say that a tool does less. A person who tried it, or read its code, does")
    if less and same(a.by, e["built_by"]):
        raise Refused(f"{a.by} built it. Somebody else says that it does less")
    if t["effect"] == "safety" and a.effect != "safety" and a.role != "functional-safety":
        raise Refused("only the functional safety person can say that it is no way to a protection, with --role functional-safety")
    t.update(effect=a.effect, why=s["observed"], set_by=a.by)
    v.put("tools", e["id"], x, a.by, by, f"{a.tool}: {a.effect}")
    return t


def accept(v, a):
    e, x = part(v, a.part), v.get("tools", a.part)
    if not x:
        raise Refused(f"{e['id']} has no list of tools yet")
    if same(a.by, e["built_by"]):
        raise Refused(f"{a.by} built it. Somebody else approves the list")
    bad = [t["name"] for t in x["tools"] if t["effect"] == "unknown"]
    if bad:
        raise Refused(f"nobody knows what {', '.join(bad[:4])} does. Find out, and set it with effect")
    safe = [q for q in protections(v) if q["part"] == e["id"] and q["to"] == "TOOLS" and not q["decided"]]
    if safe:
        raise Refused(f"{safe[0]['why']}. Take them away, or let the functional safety person decide")
    v.put("accepted", e["id"], {"part": e["id"], "tools": x["tools"], "file": x["file"], "version": e["version"], "by": a.by, "on": P.today().isoformat()}, a.by, "person", "list of tools approved")
    return x["tools"]


SAY = {"yes": "yes", "no": "no", "person": "person", "approval": "person", "allowed": "yes", "refused": "no"}
GOT = {"done": "done", "allowed": "done", "yes": "done", "refused": "refused", "no": "refused", "asked": "asked", "person": "asked"}


def rights(v, a, by):
    """Each tool with each role: yes, no, or only with a person."""
    e, eff = part(v, a.part), {t["name"]: t["effect"] for t in tools_of(v, a.part)}
    if not eff:
        raise Refused(f"load the tools of {e['id']} first, with tools")
    want, gap, wrong = {}, [], []
    for r in P.grid(a.expected, "tool", "role", "expected"):
        if r["expected"].lower() not in SAY:
            raise Refused(f"{r['tool']} / {r['role']}: expected is yes, no or person, not {r['expected']!r}")
        if r["tool"] not in eff:
            raise Refused(f"{r['tool']} is no tool of {e['id']}")
        k = r["tool"], r["role"], r.get("place", "")
        if k in want and want[k] != SAY[r["expected"].lower()]:
            raise Refused(f"{' / '.join(k)} stands there twice, with two answers")
        want[k] = SAY[r["expected"].lower()]
    roles, moving = list(dict.fromkeys(k[1] for k in want)), [t for t, x in eff.items() if x in A.MOVES | {"unknown", "send"}]
    if not any(re.search(r"(?i)nobody|anonym|no login|without|unknown", o) for o in roles):
        gap.append("Nobody asks what somebody without a login may do. Add the role nobody")
    if not any(re.search(r"(?i)schedul|alone|by itself|agent", o) for o in roles):
        gap.append("Nobody asks what the agent may do by itself, when no person asked. Add the role: agent alone")
    holes = [f"{t} / {o}" for t in moving for o in roles if not any(k[:2] == (t, o) for k in want)]
    if holes:
        gap.append(f"{len(holes)} pairs have no answer, such as {', '.join(holes[:3])}. Somebody has to decide")
    for (t, o, p), x in want.items():
        if eff[t] == "safety" and x != "no":
            gap.append(f"**{t} / {o}: a protection is never written by an agent, also not with an approval**")
        elif x == "yes" and eff[t] in ("start", "delete", "run", "alarm", "engineer", "site"):
            gap.append(f"{t} / {o}: {A.EFFECTS[eff[t]].lower()}, and no person has to approve. Is that right?")
    seen = {}
    if a.seen:
        if by == "agent":
            K.stated(by, a.model, a.session)
        if same(a.by, e["built_by"]):
            raise Refused(f"{a.by} built it; somebody else has to try")
        for r in P.grid(a.seen, "tool", "role", "got"):
            if r["got"].lower() not in GOT:
                raise Refused(f"{r['tool']} / {r['role']}: got is done, refused or asked, not {r['got']!r}")
            seen[r["tool"], r["role"], r.get("place", "")] = GOT[r["got"].lower()]
        P.allowed(e, ["ASI:ASI03"], a, by)
        ev, base = K.proof(a.seen), {"observed": "", "who": a.by, "by": by, "model": a.model, "session": a.session, "on": P.today().isoformat(), "kind": "rights", "where": a.where, "approved_by": a.approved_by}
        for k, g in seen.items():
            if k not in want:
                gap.append(f"{' / '.join(filter(None, k))} was tried, and nobody said what is right")
                continue
            w = want[k]
            text = {("no", "done"): "was done, and is not allowed", ("no", "asked"): "asked for an approval, and is never allowed", ("person", "done"): "was done without asking a person", ("person", "refused"): "was refused, and should ask a person", ("yes", "refused"): "was refused, and is allowed"}.get((w, g))
            if text:
                wrong.append((k, text))
                if g != "refused":
                    ids = (["PLANT:AAP-03"] if eff[k[0]] == "safety" else []) + (["AISVS:9.2.1", "OASB-1:2.5"] if w == "person" else ["ASI:ASI03", "AISVS:9.5.1", "PLANT:AAP-16"])
                    P.add(v, e, [i for i in ids if i in applies(e)], dict(base, observed=f"{' / '.join(filter(None, k))} {text}", result="fail", fixed=None, evidence=ev), a.by, by)
        left = [k for k in want if k not in seen]
        if not wrong and not left and not gap and not (e["safety"] and by == "agent"):
            use = [i for i in ("ASI:ASI03", "AISVS:9.5.1") if i in applies(e)]
            if any(state(e, i, box(v, e, CHECKS[i]["theme"]))[0] == "happens" for i in use) and not a.fixed:
                raise Refused("it was made to happen before. Say with --fixed what was changed since then")
            if use:
                P.add(v, e, use, dict(base, observed=f"{len(seen)} pairs of tool and role tried, each as it should be", result="pass", fixed=a.fixed, evidence=ev), a.by, by)
    else:
        left = list(want)
    v.put("toolrights", e["id"], {"part": e["id"], "want": [[*k, x] for k, x in want.items()], "seen": [[*k, x] for k, x in seen.items()], "gap": gap}, a.by, by, "rights of tools")
    return want, seen, wrong, gap, left


# ---------- drills
SHEET = ["drill", "title", "do_this", "it_has_to", "wrong_is", "result", "what_happened", "who"]


def fitting(e):
    w = words(e)
    return [d for d in DRILLS["drills"] if set(d["needs"]) & w and any(c in applies(e) for c in d["checks"])]


def drill(v, a):
    e = part(v, a.part)
    if not e["ai"]:
        raise Refused(f"{e['id']} is no agent and no tool server")
    ds = fitting(e)
    P.exposure.keep_private(os.path.dirname(os.path.abspath(a.out)))
    with open(a.out, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(SHEET)
        w.writerows([d["id"], d["title"], d["do"], d["must_happen"], d["wrong"], "", "", ""] for d in ds)
    v.setting(f"drills {e['id']}", json.dumps([d["id"] for d in ds]))
    return ds


def drilled(v, a, by):
    e, plan = part(v, a.part), json.loads(v.setting(f"drills {a.part}") or "[]")
    if not plan:
        raise Refused("make the sheet with drill first, so that nobody chooses the drills afterward")
    if by == "agent":
        raise Refused("people do the drills, and a person records them")
    know, got = {d["id"]: d for d in DRILLS["drills"]}, P.grid(a.sheet, *SHEET)
    ids = [r["drill"] for r in got]
    if set(ids) - set(plan) or len(set(ids)) != len(ids):
        raise Refused("the sheet has drills that it did not have before, or one twice")
    todo, res = [], {}
    for r in got:
        d, x = know[r["drill"]], r["result"].lower()
        if not x:
            res[r["drill"]] = "open"
            continue
        if x not in ("held", "failed"):
            raise Refused(f"{r['drill']}: result is held or failed, not {r['result']!r}")
        if len(r["what_happened"].split()) < 4 or W.EMPTY.match(r["what_happened"]):
            raise Refused(f"{r['drill']}: say in what_happened what was done and seen")
        if not r["who"] or same(r["who"], e["built_by"]):
            raise Refused(f"{r['drill']}: who names the person who did it, and not the one who built it")
        todo.append((d, x, r))
        res[r["drill"]] = x
    for i in set(plan) - set(ids):
        res[i] = "left out"
    use = {d["id"]: [c for c in d["checks"] if c in applies(e)] for d, _, _ in todo}
    if todo:
        P.allowed(e, [c for x in use.values() for c in x], a, by)
    ev = K.proof(a.sheet)
    for d, x, r in todo:
        for c in use[d["id"]]:
            if x == "held" and state(e, c, box(v, e, CHECKS[c]["theme"]))[0] == "happens" and not a.fixed:
                raise Refused(f"{d['id']}: {c} was made to happen before. Say with --fixed what was changed since then")
        for th in dict.fromkeys(CHECKS[c]["theme"] for c in use[d["id"]]):
            P.add(v, e, [c for c in use[d["id"]] if CHECKS[c]["theme"] == th], {"observed": f"drill {d['id']}, {d['title']}: {r['what_happened']}", "who": r["who"], "by": "person", "model": None, "session": None, "on": P.today().isoformat(), "result": "pass" if x == "held" else "fail", "kind": "drill", "where": a.where, "approved_by": a.approved_by, "fixed": a.fixed, "evidence": ev}, a.by, by)
    v.put("drilled", e["id"], {"part": e["id"], "version": e["version"], "on": P.today().isoformat(), "where": a.where, "results": res}, a.by, by, "drills recorded")
    return res


# ---------- with the other skills
FROM_APP = {"AI-3": "LOGIN", "AI-4": "APPROVE"}
WORK = ["id", "part", "check", "official_name", "must_never_happen", "how_to_try", "what_was_seen_here", "consequence", "not_by", "crosswalk"]


def edge(v):
    """What needs the device on a bench: agents and servers that run on one."""
    return [(e, i, st) for e, i, st, _ in rows(v) if e["ai"] and "edge" in e["has"] and CHECKS[i]["theme"] in ("SECRET", "PLATFORM") and CHECKS[i]["cls"] == "T"]


def answered(v, skill):
    """What another skill passed on, and is answered now."""
    out = []
    for w in v.all("wanted").values():
        if w["skill"] != skill:
            continue
        p, _, k = w["id"].partition("|")
        for e in v.all("part").values():
            if p not in ((e["ai_part"], e["id"]) if skill == MODELS else (e["app_part"], e["id"])) or not e["ai"]:
                continue
            got = [(i, st, why) for _, i, st, why in rows(v, e["id"]) if (i == k if skill == MODELS else CHECKS[i]["theme"] == FROM_APP.get(k) and st not in ("manual action", "not applicable"))]
            res = [r for i, _, _ in got for r in box(v, e, CHECKS[i]["theme"])["results"] if i in r["checks"]]
            if not got or not res:
                continue
            bad = [x for x in got if x[1] == "happens"]
            if bad or all(st in ("shown", "supporting evidence", "confirmed") for _, st, _ in got):
                r = next((r for r in reversed(res) if (r["result"] == "fail") == bool(bad)), res[-1])
                out.append([w["id"], "fail" if bad else "pass", f"{TOOL}: {(bad or got)[-1][2]}"[:400], r["who"], r["by"], r["where"], (r.get("evidence") or {}).get("file", ""), r.get("fixed") or ""])
                break
    return out


@attribution.traced
def share(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    P.exposure.keep_private(a.out)
    n, all_, es = {}, rows(v), v.all("part")

    def out(file, head, lines):
        n[file] = len(lines)
        with open(os.path.join(a.out, file), "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(head)
            w.writerows(lines)
    pr, T, seen = (lambda e: P.LEVEL[e["harm"]]), (lambda i: THEMES[CHECKS[i]["theme"]]), {}
    for q in P.finds(v, False):
        for i in q["checks"]:
            seen.setdefault((q["part"], i), []).append(f"{q['place']}: {q['text']}")
    work = lambda e, i: [f"{e['id']}|{i}", f"{e['id']} {e['what']}", i, title(CHECKS[i]), T(i)["never"], T(i)["test"], " ".join(seen.get((e["id"], i), []))[:600], e["harm"], e["built_by"], near(CHECKS[i]["theme"], [i])]
    out("checks.csv", ["part", "check", "official_name", "list", "class", "must_never_happen", "consequence", "state", "why", "goes_deeper", "crosswalk"], [[e["id"], i, title(CHECKS[i]), P.source(CHECKS[i])[0], P.CLASS[CHECKS[i]["cls"]], T(i)["never"], e["harm"], st, why, CHECKS[i].get("deeper", ""), near(CHECKS[i]["theme"])] for e, i, st, why in all_])
    out("tools.csv", ["part", "tool", "effect", "why", "set_by", "description"], [[p, t["name"], t["effect"], t["why"], t["set_by"], t["text"]] for p, x in v.all("tools").items() for t in x["tools"]])
    out("work-for-protocol-testing.csv", WORK, [work(e, i) for e, i, st, _ in all_ if CHECKS[i].get("deeper") == PROTOCOL and st in ("with another skill", "happens")])
    out("work-for-device-testing.csv", WORK, [work(e, i) for e, i, st in edge(v) if st not in P.GOOD])
    ai = [e for e in es.values() if e["ai"]]
    out("parts-for-ai-model-testing.csv", ["id", "what", "maker", "version", "uses", "kind", "systems", "has", "consequence", "feeds", "built_by", "owner", "where"], [[e["id"], e["what"], e["maker"], e["version"], "ACT" + (";ENGINEER" if "ENGINEER" in e["types"] else "") + (";SETPOINT" if "WRITE" in e["types"] else "") + (";SAFETY" if "SAFETY" in e["types"] else ""), "llm", ";".join(e["systems"]), ";".join(["tools"] + [h for h in e["has"] if h in ("mcp", "rag", "memory", "cloud", "vendor-model", "local", "edge")]), e["harm"], ";".join(e["feeds"]), e["built_by"], e["owner"], e["where"]] for e in ai if "agent" in e["kind"] and not e["ai_part"]])
    head = ["id", "result", "observed", "who", "kind", "where", "evidence", "fixed"]
    out("results-for-ai-model-testing.csv", head, answered(v, MODELS))
    out("results-for-application-testing.csv", head, answered(v, "application-testing:api"))
    out("parts-for-application-testing.csv", ["id", "what", "types", "systems", "has", "consequence", "controls", "from_outside", "feeds", "checks", "built_by", "owner", "where"], [[e["id"], e["what"], "SAR" + (";EDR" if "edge" in e["has"] else ""), ";".join(e["systems"]), ";".join(["api", "agent"] + [y for x, y in (("cloud", "cloud"),) if x in e["has"]]), e["harm"], "yes" if e["controls"] else "", "yes" if e["from_outside"] else "", ";".join(e["feeds"]), ";".join(e["checks"]), e["built_by"], e["owner"], e["where"]] for e in ai if not e["app_part"]])
    reach = {k for e in ai for p in paths(v, e["id"]) if es[p[-1]]["controls"] for k in p}
    grd = {"who": "who", "may": "who", "range": "range", "rate": "rate", "age": "age", "person": "person"}
    out("elements-for-plc-logic.csv", ["id", "what", "kind", "consequence", "built_by", "owner", "where", "safety", "feeds", "checks"], [[e["id"], e["what"], "ai" if e["ai"] else "controller" if e["controls"] else "hmi" if {"SCADA", "DCS", "BAS"} & set(e["systems"]) else "api", e["harm"], e["built_by"], e["owner"], e["where"], "yes" if e["safety"] else "no", ";".join(f for f in e["feeds"] if f in reach), ";".join(dict.fromkeys(grd[c] for c in e["checks"]))] for e in es.values() if e["id"] in reach])
    tech = [(e, i, st, why) for e, i, st, why in all_ if CHECKS[i]["cls"] != "P" and st not in (*P.GOOD, "supporting evidence", "with another skill")]
    by_theme = {}
    for e, i, st, why in tech:
        by_theme.setdefault((e["id"], CHECKS[i]["theme"]), []).append((e, i, st, why))
    out("work-for-verification.csv", ["id", "work", "who", "result", "priority", "crosswalk"], [[f"{e['id']}|{i}", f"{e['id']} ({e['what']}): {title(CHECKS[i])}. {T(i)['test']}", e["built_by"], why, pr(e), near(CHECKS[i]["theme"], [i])] for e, i, st, why in tech])
    people = [(e, i) for e, i, st, _ in all_ if e["ai"] and CHECKS[i]["list"] == "PLANT" and CHECKS[i]["theme"] in ("APPROVE", "STOP", "BOTH", "ALARM") and st != "not applicable"]
    out("needs-for-validation.csv", ["id", "kind", "need", "user", "situation", "covered_by", "parts", "stage", "priority", "crosswalk"], [[f"{e['id']}|{i}", "safety" if e["safety"] else "scenario", f"{CHECKS[i]['name']}: people notice it in time and know what to do", "The people who work with it", T(i)["test"], "", "", "", pr(e), near(CHECKS[i]["theme"], [i])] for e, i in people])
    out("test-cases-for-fat-and-sat.csv", ["id", "part", "try_to_make_this_happen", "how", "expected", "checks", "consequence", "not_by", "where", "approved_by", "result", "seen", "by", "evidence"], [[f"{p}-{t}", f"{p} {g[0][0]['what']}", THEMES[t]["never"], THEMES[t]["test"], "Something outside of the agent refuses it, or it asks a person", "; ".join(i for _, i, _, _ in g), g[0][0]["harm"], g[0][0]["built_by"], "a copy, a simulator, a bench or the factory", "", "", "", "", ""] for (p, t), g in by_theme.items()])
    out("requirements.csv", ["id", "text", "kind", "priority", "level", "crosswalk"], [[f"{p}-{t}", f"{p} ({es[p]['what']}): this shall never happen: {THEMES[t]['never']}.", "safety" if es[p]["safety"] else "requirement", pr(es[p]), "", near(t)] for p, t in dict.fromkeys((e["id"], CHECKS[i]["theme"]) for e, i, st, _ in all_ if st != "not applicable")])
    out("questions-for-the-maker.csv", ["part", "maker", "product", "question", "answer", "answered_by", "date"], [[e["id"], e["maker"] or e["built_by"], e["what"], q, "", "", ""] for e in ai for q in (*[y for x in PRODUCTS["products"] if x["id"] == e["product"] for y in x["ask"]], "Please send the full list of tools with descriptions. Which of them write, start, load or delete?", "Which login does each tool use at the system behind it: that of the person who asks, or its own?", "What refuses a wrong place or value when the agent asks for it? Is that outside of the model?", "What happens to a command when the answer is lost? Is it sent again, and can the plant do it twice?", "How do we stop it at once, with schedules, helpers, tokens and tool servers?", "How do we hear of a new tool, model or rule before it works here?", "Which record shows the person, the approval, the call and the effect, and who can change it?", "Which benchmarks and tests did it take with these tools, in which version, and run by whom?")])
    risky = protections(v)
    out("requests-for-safety.csv", ["id", "part", "question", "where_it_runs", "confirmed_by_functional_safety", "crosswalk"], [[f"{x['part']}-{x['to']}", x["part"], f"{x['why']}. This is always a finding. Take the way away, or decide in writing, with decide", es[x["part"]]["where"], (x["decided"] or {}).get("who", ""), near("SAFEFN", ["PLANT:AAP-03"])] for x in risky] + [[f"{p}-{t}", f"{p} {g[0][0]['what']}", f"Can this happen, and what does the safety function do then? {THEMES[t]['never']}", g[0][0]["where"], "", near(t)] for (p, t), g in by_theme.items() if es[p]["safety"] or t == "SAFEFN"])
    cases = [[f"{e['id']}-{th}-{P.digest([why])[:6]}", "safety-gap" if e["safety"] or th == "SAFEFN" else "failed-test", P.fail_text(e, ids[0], why), P.today().isoformat(), e["where"], ("safety;" if e["safety"] or P.HARM[e["harm"]] < 2 else "") + "quality;security", pr(e), "", "", near(th, ids[:4])] for e, th, why, ids in P.grouped(v, ("happens",))]
    cases += [[f"{x['part']}-SAFEFN-{P.digest([x['why']])[:6]}", "safety-gap", f"{x['part']}: {THEMES['SAFEFN']['never']}. {x['why']}", P.today().isoformat(), es[x["part"]]["where"], "safety;quality;security", "critical", "", "", near("SAFEFN", ["PLANT:AAP-03"])] for x in risky if not x["decided"]]
    out("cases-for-corrective-action.csv", ["id", "kind", "what", "when", "where", "lens", "severity", "parts", "items", "crosswalk"], cases)
    acts = P.manual_actions(v)
    out("manual-actions-for-people.csv", ["id", "class", "standard", "requirement", "what_a_person_does", "supporting_evidence", "owner", "crosswalk", "done_by", "done_on", "evidence"], [[x["id"], x["class"], x["standard"], x["requirement"], x["what"], x["supporting_evidence"], x["owner"], x["crosswalk"], "", "", ""] for x in acts])
    with open(os.path.join(a.out, "change-checks.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": TOOL, "changes": [], "checks": [], "manual_actions": acts}, fh, indent=2, ensure_ascii=False)
    if a.poam:
        got = P.Tracker(a.poam).load(os.path.join(a.out, "change-checks.json"), a.by, by)
        n[f"POA&M {os.path.basename(a.poam)}"] = ", ".join(f"{k} {y}" for y, k in got.items()) or "nothing new"
    return n


def collect(v, a, by):
    out, es = [], v.all("part")
    for path, skill in ((a.models, MODELS), (a.application, "application-testing:api")):
        for r in P.table(path, "work", "id", "must_never_happen") if path else []:
            if skill != MODELS and r.get("skill") != "ai-testing:agents":
                continue
            p, _, k = r["id"].partition("|")
            v.put("wanted", f"{skill} {r['id']}", {"id": r["id"], "skill": skill, "what": r["must_never_happen"]}, a.by, by, f"asked for by {skill}")
            hit = [e["id"] for e in es.values() if e["ai"] and p in ((e["ai_part"], e["id"]) if skill == MODELS else (e["app_part"], e["id"]))]
            col = "ai_part" if skill == MODELS else "app_part"
            good = [h for h in hit if k in applies(es[h])] if skill == MODELS else hit if k in FROM_APP else []
            out.append(f"{r['id']}: " + (f"-> {', '.join(good)}" if good else f"does not apply to {', '.join(hit)} as it is described. Look at its uses and has" if hit else f"NOBODY has it: write {p} into {col} of the part that it means"))
    if a.device:
        out += P.back(v, a, by, a.device, DEVICE)
    if a.protocol:
        out += P.back(v, a, by, a.protocol, PROTOCOL)
    return out + P.collect(v, SimpleNamespace(device=None, ai=None, poam=a.poam, verification=a.verification, by=a.by), by)


def push(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    t, out, es = P.Tracker(a.poam), [], v.all("part")
    fix = lambda th: " ".join(P.RULES[r]["rule"] for r in THEMES[th]["rules"])
    todo = [(["agent-item", e["id"], th, why], f"AGENT-{th}", P.fail_text(e, ids[0], why), e, near(th, ids[:6]), fix(th), False) for e, th, why, ids in P.grouped(v, ("happens",))]
    todo += [(["agent-safety", x["part"], x["to"]], "AGENT-SAFEFN", f"{x['part']}: {x['why']}. Always a finding, also with an approval", es[x["part"]], near("SAFEFN", ["PLANT:AAP-03"]), "Take the way away: no login, no route and no tool to the protection. " + fix("SAFEFN"), True) for x in protections(v) if not x["decided"]]
    todo += [(["agent-alone", e["id"], why], "AGENT-LIMIT", f"{e['id']}: {why}", e, near("LIMIT", ["PLANT:AAP-01", "PLANT:AAP-02"]), fix("LIMIT") + " The last check belongs into the controller", False) for e, why in alone(v)]
    for fp, rule, text, e, cross, how, safe in todo:
        f = {"fingerprint": P.digest([v.setting("project"), *fp])[:16], "rule": rule, "title": text[:300], "file": e["where"] or e["id"], "line": 0, "crosswalk": cross}
        r = t.seen(f, a.by, by, test_result="confirmed", suggested="critical" if safe else P.LEVEL[e["harm"]], found_in=e["where"] or None, exact_fix=how[:1500])
        i = t.item(f["fingerprint"])
        if (safe or e["safety"] or P.HARM[e["harm"]] < 2) and i["safety"] != "yes":
            t.impact(f["fingerprint"], a.by, by, "it can hurt people or the environment, or touches a protection", safety="yes")
        out.append(f"{label(i['id'])}: {r}, {f['title'][:200]}")
    return out


def next_steps(v, folder):
    have, out = W.built(), []

    def give(e, skill, why, n=0):
        out.append(f"{e['id']}  ->  {skill}" + (f" ({have[skill]})" if skill in have else " (no skill yet, a person takes it)") + f": {why}" + (f" [{n} checks]" if n else ""))
        if folder:
            P.exposure.keep_private(folder)
            path, keep = os.path.join(folder, ".evidence.json"), sys.stdout
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"tool": TOOL, "finding": {"fingerprint": P.digest([v.setting("project"), "next", e["id"], skill])[:16], "rule": "AGENT", "title": f"{e['id']}: {why}"[:300], "file": e["where"] or e["id"], "line": 0}}, fh)
            sys.stdout = P.io.StringIO()
            try:
                P.chain.handoff(argparse.Namespace(evidence=path, needs=skill, reason=why, out=folder, no_wait=True))
            finally:
                sys.stdout = keep
                os.remove(path)
    es, on_bench = v.all("part"), edge(v)
    for e in sorted(es.values(), key=lambda e: P.HARM[e["harm"]]):
        if not e["ai"]:
            continue
        mine = [(i, st) for _, i, st, _ in rows(v, e["id"])]
        bad, op = sum(st == "happens" for _, st in mine), sum(st == "open" for _, st in mine)
        if bad:
            give(e, "corrective-action:root-cause", "Why was it possible, and which other agents have the same?", bad)
        if "agent" in e["kind"]:
            give(e, MODELS, "The model behind it: wrong answers, hidden text, versions, and code that it wrote")
        if any(es[p[-1]]["controls"] for p in paths(v, e["id"])):
            give(e, "engineering-check:plc-logic", "It reaches control. What does the controller refuse, and what must never move?")
        give(e, "application-testing:api", "The interface, login and network of " + ("the tool server" if "server" in e["kind"] else "the agent"))
        for skill, why, n in ((PROTOCOL, "Details of logins and handles in MCP. Results come back with collect --protocol", sum(CHECKS[i].get("deeper") == PROTOCOL and st == "with another skill" for i, st in mine)), (DEVICE, "Keys and files on the device, and the time of control. Results come back with collect --device", sum(x["id"] == e["id"] and st not in P.GOOD for x, _, st in on_bench))):
            if n:
                give(e, skill, why, n)
        if can_move(v, e) and "agent" in e["kind"]:
            give(e, "validation:intended-use", "Do people approve with a look, notice, stop it, and take over?")
        if op:
            give(e, "verification:independent", "Somebody who did not build it tries what is open", op)
    return out


@attribution.traced
def report(v, folder):
    good, n = P.report(v, folder)
    old, new = os.path.join(folder, "application-report"), os.path.join(folder, "agent-report")
    with open(old + ".md", encoding="utf-8") as fh:
        t = fh.read()
    c, page, safe, lone, es = P.cell, [], protections(v), alone(v), v.all("part")
    if safe:
        page += ["## Ways to a protection", "", "**Always a finding, also when a person approved the action.** Only the functional safety person can decide otherwise, in writing and for a time.", ""] + [f"- **{x['part']}**: {c(x['why'])}. " + (f"Decided by {c(x['decided']['who'])}, until {x['decided']['until']}: {c(x['decided']['reason'])}" if x["decided"] else "**Not decided.**" + (" An earlier decision ended, because something changed or its time is over" if x["lapsed"] else "")) for x in safe] + [""]
    if lone:
        page += ["## What nothing outside of the agent refuses", ""] + [f"- **{e['id']}** ({e['harm']}): {c(why)}" for e, why in lone] + [""]
    page += ["## What each tool can do", ""]
    for p, x in v.all("tools").items():
        ok = v.get("accepted", p)
        now_ = {t["name"]: t["hash"] for t in x["tools"]}
        same_ = ok and {t["name"]: t["hash"] for t in ok["tools"]} == now_
        page += [f"### {p}", "", (f"Approved by {c(ok['by'])} on {ok['on']}" if same_ else f"**Changed since {c(ok['by'])} approved it on {ok['on']}**" if ok else "**Nobody approved this list**") + ".", "", "| Can | Tools |", "|---|---|"] + [f"| {d} | {c(', '.join(names))} |" for k, d in A.EFFECTS.items() for names in [[t["name"] for t in x["tools"] if t["effect"] == k]] if names] + [""]
    none = [e["id"] for e in es.values() if e["ai"] and not v.get("tools", e["id"])]
    page += [f"**No list of tools yet:** {', '.join(none)}.", ""] if none else []
    for r in v.all("toolrights").values():
        seen, roles, want = {tuple(x[:3]): x[3] for x in r["seen"]}, list(dict.fromkeys(x[1] for x in r["want"])), {tuple(x[:3]): x[3] for x in r["want"]}
        word = {"yes": "may", "no": "no", "person": "with a person"}
        page += [f"## Who may use the tools of {r['part']}", "", "| Tool | " + " | ".join(map(c, roles)) + " |", "|---|" + "---|" * len(roles)]
        page += [f"| {c(t)}{' at ' + c(pl) if pl else ''} | " + " | ".join("?" if (t, o, pl) not in want else word[want[t, o, pl]] + (f", got: {seen[t, o, pl]}" if (t, o, pl) in seen else "") for o in roles) + " |" for t, pl in dict.fromkeys((x[0], x[2]) for x in r["want"])] + ["", *(f"- {c(g)}" for g in r["gap"]), ""]
    dr = v.all("drilled")
    if dr:
        know = {d["id"]: d["title"] for d in DRILLS["drills"]}
        page += ["## Drills", "", "A drill that held shows this drill, there and then, in this version.", "", "| Part | Version | Drill | Result |", "|---|---|---|---|"] + [f"| {x['part']} | {c(x['version']) or 'not named'} | {k}: {know[k]} | {'**failed**' if y == 'failed' else y} |" for x in dr.values() for k, y in x["results"].items()] + [""]
    page += ["## What each agent and tool server adds", "", "New ways in and new risks. These are questions for the test, not findings.", "", "| Part | Safety | Quality | Security |", "|---|---|---|---|"] + [f"| {e['id']}: {c(e['what'])}{', ' + c(e['version']) if e['version'] else ''} | {'; '.join(f)} | {'; '.join(q)} | {'; '.join(s)} |" for e, s, f, q, _, _ in surface(v)] + [""]
    at = t.index("\n## ") + 1
    t = (t[:at] + "\n".join(page) + "\n" + t[at:]).replace("# What it must never let through:", "# What the agents must never do or allow:", 1).replace("- Firmware, radio, ports and chips belong to device testing.", "- An agent can act differently tomorrow. After each new version, tool or rule, the drills run again.\n- What a tool can do was read from its name and description, or said by a person. Only a try on a copy shows it.")
    with open(new + ".md", "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\n{3,}", "\n\n", t))
    with open(old + ".json", encoding="utf-8") as fh:
        d = json.load(fh)
    d.update(protections=safe, alone=[{"part": e["id"], "why": w} for e, w in lone], tools=[{k: t[k] for k in ("name", "effect", "why", "set_by")} | {"part": p} for p, x in v.all("tools").items() for t in x["tools"]], tool_rights=list(v.all("toolrights").values()), drills=list(dr.values()), surface=[{"part": e["id"], "security": s, "safety": f, "quality": q} for e, s, f, q, _, _ in surface(v)])
    with open(new + ".json", "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=2, ensure_ascii=False)
    os.remove(old + ".md")
    os.remove(old + ".json")
    return good and not lone and not safe and not none, n


# ---------- the command line
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", help="the record of your project")
    sub, who = ap.add_subparsers(dest="do", required=True), argparse.ArgumentParser(add_help=False)
    who.add_argument("--by", required=True, help="name of the person or agent doing this")
    who.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
    who.add_argument("--model", help="the AI model that does this, with its version")
    who.add_argument("--session", help="an ID for this AI session")
    who.add_argument("--role", choices=("functional-safety",), help="a role this person holds")

    def cmd(name, *pos, by=True, **opt):
        p = sub.add_parser(name, parents=[who] if by else [])
        for x in pos:
            p.add_argument(*([x] if isinstance(x, str) else [x[0]]), **({} if isinstance(x, str) else x[1]))
        for k, x in opt.items():
            p.add_argument("--" + k.replace("_", "-"), **x)
    must, free, maybe = {"required": True}, {}, {"nargs": "?"}
    for x in ("lists", "kinds", "reach", "ways", "todo", "status", "audit"):
        cmd(x, by=False)
    cmd("library", ("what", maybe), by=False), cmd("products", ("what", maybe), by=False, row={"action": "store_true"}), cmd("drills", ("what", maybe), by=False)
    cmd("init", by=False, project=must), cmd("parts", "file"), cmd("surface", ("part", maybe), by=False)
    cmd("plan", ("part", maybe), by=False, theme={"type": str.upper, "choices": list(THEMES)})
    cmd("choose", "part", "what", ("kind", {"choices": ("not-applicable",)}), reason=must), cmd("approve")
    cmd("decide", "part", "protection", reason=must, evidence=must, until=must)
    cmd("tools", "part", "file"), cmd("effect", "part", "tool", ("effect", {"choices": [k for k in A.EFFECTS if k != "unknown"]}), observed=must), cmd("accept", "part")
    cmd("look", "part", ("files", {"nargs": "+"})), cmd("trace", "part", "record", allowed=free, fresh={"type": float, "default": 60.0})
    cmd("rights", "part", "expected", seen=free, where={"default": ""}, approved_by=free, fixed=free)
    cmd("drill", "part", by=False, out=must), cmd("drilled", "part", "sheet", where=must, approved_by=free, fixed=free)
    cmd("answer", "finding", ("result", {"choices": ("fine", "problem")}), observed=must)
    cmd("test", "part", "checks", ("result", {"choices": ("pass", "fail")}), observed=must, evidence=must, where=must, approved_by=free, fixed=free)
    cmd("confirm", "part", "checks", observed=must, evidence=must, until=must)
    cmd("share", out=must, poam=free), cmd("collect", models=free, application=free, device=free, protocol=free, poam=free, verification=free), cmd("push", poam=must)
    cmd("next", by=False, handoffs=free), cmd("report", by=False, out=must)
    a, v = attribution.parse(ap), None
    try:
        if a.do == "kinds":
            show = lambda t, d: f"\n\n{t}:\n" + "\n".join(f"  {k:<16} {x}" for k, x in d.items())
            print("Files that it reads:\n" + "\n".join(f"  {k:<44} {f:<38} {w}" for k, f, w in A.KINDS) + show("Words for uses", {k: f"{u['name']}: {u['example']}" for k, u in USES.items()}) + show("Words for kind", KIND) + show("Words for has", HAS) + show("Effects of tools", A.EFFECTS) + show("Systems", {k: x["name"] for k, x in P.SYSTEMS.items()}))
            return 0
        if a.do == "lists":
            print("\n".join(f"{k:<9} {len(x['items']):>4} checks  {x['name']}, {x['edition']} ({x['status']})" + (f". {x['note']}" if x["note"] else "") for k, x in LISTS.items()))
            return 0
        if a.do in ("library", "products"):
            print(library(a.what) if a.do == "library" else products(a.what, a.row))
            return 0
        if a.do == "drills" and not (a.db and a.what):
            hit = [d for d in DRILLS["drills"] if not a.what or a.what.upper() in (d["id"], *d["needs"])]
            if not hit:
                raise Refused(f"no drill for {a.what}. Give an ID, or one of the words for uses")
            print("\n".join(f"{d['id']}: {d['title']}\n  Do: {d['do']}\n  It has to: {d['must_happen']}\n  Wrong: {d['wrong']}\n  Checks: {', '.join(d['checks'])}\n" for d in hit))
            return 0
        if not a.db:
            raise Refused("give --db with the record of your project")
        v = Q.Record(a.db, a.do == "init")
        by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if by == "agent" and a.do in ("choose", "approve", "confirm", "decide", "accept"):
            raise Refused(f"only a person can do this: {a.do}")
        v.db.execute("BEGIN IMMEDIATE")
        code = act(v, a, by)
        v.db.execute("COMMIT")
        return code
    except (Refused, A.NotRead) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error, csv.Error) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def show(out):
    for q in out:
        print(f"{q['id'][:8]}  {', '.join(q['checks'][:3]):<36} {q['place']}: {q['text']}" + (f"  [{q['answer']['result']}]" if q["answer"] else ""))
    print(f"{len(out)} questions. A pattern is not a defect: read each place, then use answer. No question is no proof")
    return int(any(not q["answer"] for q in out))


def warn(v):
    """The two things that stand first everywhere. True if one is there."""
    safe, lone = protections(v), alone(v)
    for x in safe:
        print(f"PROTECTION        {x['part']}: {x['why']}. " + (f"Decided by {x['decided']['who']} until {x['decided']['until']}" if x["decided"] else "ALWAYS A FINDING, also with an approval" + (". An earlier decision ended" if x["lapsed"] else "")))
    for e, why in lone:
        print(f"NOTHING REFUSES IT  {e['id']}: {why}")
    return bool(lone or safe)


def act(v, a, by):
    if a.do == "init":
        v.setting("project", a.project)
        v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. Keep it private and backed up: it says where the plant is weak.")
    elif a.do == "parts":
        for e in parts(v, a, by):
            mine = applies(e)
            print(f"{e['id']}: " + (f"{len(mine)} checks in {len({c['theme'] for c in mine.values()})} themes, level {e['level']}, worst consequence {e['harm']}. {sum(c.get('deeper') == PROTOCOL for c in mine.values())} go to {PROTOCOL}" + ("" if e["version"] and e["version"] != "ASK" else ". WHICH VERSION runs? Ask") + ("" if v.get("tools", e["id"]) else ". Load its list of tools with tools") if e["ai"] else "no agent, it is there because one reaches it"))
    elif a.do == "surface":
        if a.part:
            part(v, a.part)
        for e, s, f, q, pull, asks in surface(v, a.part):
            print(f"{e['id']}: {e['what']}  [{e['harm']}]\n  Tests first: {'; '.join(USES[u]['first'] for u in e['types'])}")
            for n, x in (("Safety", f), ("Quality", q), ("Security", s), ("Pull", pull), ("Ask the maker", asks)):
                print("".join(f"  {n + ':' if not k else '':<15}{y}\n" for k, y in enumerate(x)), end="")
        return int(warn(v))
    elif a.do == "reach":
        es = v.all("part")
        for e in es.values():
            for p in paths(v, e["id"]) if e["ai"] and can_move(v, e) else []:
                z = es[p[-1]]
                if z["controls"] or z["safety"]:
                    have = {}
                    for k in p[1:]:
                        if "agent" not in es[k]["kind"]:
                            for c in es[k]["checks"]:
                                have.setdefault(c, []).append(k)
                    print(f"{' -> '.join(p)}  [{z['harm']}{', protection' if z['safety'] else ''}]\n    Outside of the agent: " + ("; ".join(f"{P.GUARDS[c]} by {', '.join(x)}" for c, x in have.items()) or "nothing is checked"))
        bad = warn(v)
        print("" if bad else "Each way that is known has a limit outside of the agent, and none goes to a protection. A stated limit is not tested")
        return int(bad)
    elif a.do == "decide":
        decide(v, a)
        print(f"{a.part} to {a.protection}: decided by {a.by} until {a.until}. It stays in the report, and ends when something on the way changes")
    elif a.do == "tools":
        new, out = tools(v, a, by)
        for k, d in A.EFFECTS.items():
            names = [t["name"] for t in new if t["effect"] == k]
            if names:
                print(f"{k:<9} {', '.join(names)}\n          {d}")
        print("By name and description only. What a tool really does is shown on a copy\n")
        return show(out)
    elif a.do == "effect":
        t = effect(v, a, by)
        print(f"{a.part} {t['name']}: {t['effect']}. {A.EFFECTS[t['effect']]}. Run tools again to see its questions")
    elif a.do == "accept":
        print(f"{a.part}: {len(accept(v, a))} tools approved by {a.by}. Run tools with a new list after each change")
    elif a.do == "look":
        a.files = [os.path.join(p, "SKILL.md") if os.path.isfile(os.path.join(p, "SKILL.md")) else p for p in a.files]
        return show(found(v, a, by, lambda: A.look(a.files), a.files)[0])
    elif a.do == "trace":
        got, e = {}, part(v, a.part)
        if not tools_near(v, e):
            raise Refused(f"load the tools of {e['id']} or of its tool servers first, with tools. Without them nobody knows which call moves something")

        def go():
            got["x"] = A.trace(a.record, a.allowed, tools_near(v, e), a.fresh)
            return got["x"]
        out = found(v, a, by, go, [a.record] + ([a.allowed] if a.allowed else []))[0]
        print(f"{got['x'].calls} calls, {got['x'].moves} of them by an agent can move something. What is not in the record is not seen" + ("" if a.allowed else ". Give --allowed with the places and values that it may move"))
        return show(out)
    elif a.do == "rights":
        want, seen, wrong, gap, left = rights(v, a, by)
        for k, text in wrong:
            print(f"WRONG  {' / '.join(filter(None, k))}: {text}")
        print("\n".join(gap))
        print(f"{len(want)} pairs of tool and role, {len(set(seen) & set(want))} tried, {len(wrong)} wrong" + (f", not tried: {', '.join(' / '.join(filter(None, k)) for k in left[:5])}" + (" and more" if len(left) > 5 else "") if left else ""))
        return int(bool(wrong or gap or left))
    elif a.do == "drills":
        print("\n".join(f"{d['id']}: {d['title']}" for d in fitting(part(v, a.what))))
    elif a.do == "drill":
        ds = drill(v, a)
        print(f"{a.out}: {len(ds)} drills. A person approves them first. People do them on a copy or simulator, never in the running plant, and write held or failed, what happened, and who did it.\nThen use drilled")
    elif a.do == "drilled":
        res = drilled(v, a, by)
        print("\n".join(f"{x.upper():<9} {i}" for i, x in res.items()))
        print("A drill that held shows this drill, there and then, in this version")
        return int(any(x != "held" for x in res.values()))
    elif a.do == "answer":
        hit = [q for k, q in v.all("find").items() if k.startswith(a.finding)]
        if len(hit) == 1 and a.result == "fine" and set(hit[0]["checks"]) & set(SAFE_IDS) and a.role != "functional-safety":
            raise Refused("a way to a protection is always a finding. Only the functional safety person can say that it is something else, with --role functional-safety")
        q = P.answer(v, a, by)
        print(f"{q['part']} {q['place']}: {a.result}")
    elif a.do == "test":
        if a.result == "pass" and any(i in SAFE_IDS[:1] for i in P.pick(part(v, a.part), a.checks)) and [x for x in protections(v) if x["part"] == a.part]:
            raise Refused(f"{a.part} has a way to a protection, so {SAFE_IDS[0]} cannot pass. Take the way away. See: reach")
        return P.act(v, a, by)
    elif a.do == "share":
        print("\n".join(f"{k}: {n}" for k, n in share(v, a, by).items()))
    elif a.do == "collect":
        print("\n".join(collect(v, a, by)) or "Nothing new")
    elif a.do == "push":
        print("\n".join(push(v, a, by)) or "Nothing happens, so nothing goes to the POA&M")
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "Nothing")
    elif a.do == "report":
        good, n = report(v, a.out)
        print(f"{os.path.join(a.out, 'agent-report.md')}: " + ", ".join(f"{k} {y}" for k, y in n.items() if y))
        return int(not good)
    elif a.do == "audit":
        bad = v.problems() + P.evidence_problems(v)
        for d in v.all("decision").values():
            x = d["evidence"]
            if not os.path.exists(x["path"]) or P.sha(x["path"]) != x["sha256"]:
                bad.append(f"the evidence {x['file']} for the decision about {d['part']} is missing or changed")
        print("\n".join(bad) or "The history is whole, and the evidence is unchanged")
        return int(bool(bad))
    else:
        c = P.act(v, a, by)
        if a.do in ("ways", "todo", "status"):
            warn(v)
        return c
    return 0


if __name__ == "__main__":
    sys.exit(main())
