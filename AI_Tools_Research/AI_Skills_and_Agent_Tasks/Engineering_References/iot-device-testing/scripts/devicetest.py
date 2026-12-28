#!/usr/bin/env python3
"""Reviews what a device must never do or allow in a plant: PLC, RTU, protective relays, meters, drives, HMI, switches, converters, firewalls, sensors, safety devices, cameras and wireless.

It asks whether this is still the device that people tested, who can change it, and what its outputs do when something goes wrong. It reads tables that people export. It never connects to a device, loads anything or opens a firmware file.

The library:
  devicetest.py lists | kinds                              the lists with editions; words for each column
  devicetest.py library [LIST, CHECK or THEME]             the checks, with ID, official name and crosswalk
  devicetest.py components [COMPONENT, PROPERTY or DEVICE] components of a device, with their properties in MITRE EMB3D

A system:
  devicetest.py --db d.db init --project NAME
  devicetest.py --db d.db parts FILE --by NAME             each device, where it is mounted, and what it reaches
  devicetest.py --db d.db always                           what is always a finding, and what nobody knows yet
  devicetest.py --db d.db plan [PART] [--theme THEME] | ways
  devicetest.py --db d.db choose PART THEME|CHECK not-applicable --reason TEXT --by PERSON
  devicetest.py --db d.db approve --by PERSON
  devicetest.py --db d.db decide PART PROTECT|CUTOFF|BORDER --reason TEXT --evidence FILE --until DATE --by PERSON --role ROLE

Looking and recording:
  devicetest.py --db d.db properties PART --out sheet.csv  the questions for each component, for people to answer
  devicetest.py --db d.db properties PART --sheet sheet.csv --by NAME
  devicetest.py --db d.db threats PART [--stix FILE] --out sheet.csv       what to look up at MITRE, or read from its data file
  devicetest.py --db d.db threats PART --sheet sheet.csv --release TEXT [--stix FILE] --by NAME
  devicetest.py --db d.db settings PART released.csv actual.csv --by NAME  each difference is a question
  devicetest.py --db d.db network reach.csv --by NAME      what each network device can reach, needs to reach, and what limits it
  devicetest.py --db d.db answer FINDING fine|problem --observed TEXT --by NAME
  devicetest.py --db d.db test PART CHECK[,CHECK] pass|fail --observed TEXT --evidence FILE --where TEXT --by NAME [--approved-by PERSON] [--fixed TEXT]
  devicetest.py --db d.db confirm PART CHECK[,CHECK] --observed TEXT --evidence FILE --until DATE --by PERSON

With the other skills:
  devicetest.py --db d.db share --out FOLDER [--poam poam.db] --by NAME
  devicetest.py --db d.db collect [--application FILE] [--models FILE] [--agents FILE] [--poam FILE] [--verification FILE] --by NAME
  devicetest.py --db d.db work [ID pass|fail --observed TEXT --evidence FILE --where TEXT --by NAME]     what other skills asked for
  devicetest.py --db d.db push --poam poam.db --by NAME
  devicetest.py --db d.db todo | status | next [--handoffs FOLDER] | report --out FOLDER | audit

An agent adds --agent --model NAME --session ID --why REASON to every command, or it is refused. People add --by, --why and --where. Everything is saved at once.
"""
import argparse
import csv
import json
import os
import re
import sqlite3
import sys
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "api-application-testing", "scripts")]
try:
    import apptest as P     # the same record, rules for tests, ways and exchange as the interface skill
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the other reference skills of the same catalog. Get the whole catalog.")
import attribution      # noqa: E402    who, what, when, where, how and why

Refused, K, W, Q = P.Refused, P.K, P.W, P.Q
TOOL = "iot-device-testing"


def load(name):
    with open(os.path.join(HERE, "..", "assets", name + ".json"), encoding="utf-8") as fh:
        return json.load(fh)


BOOK, SCOPE, HAND, EMB = (load(n) for n in ("checks", "scope", "handoffs", "emb3d-properties"))
LISTS, THEMES, DEVICES, HAS, MOUNTED = {x["id"]: x for x in BOOK["lists"]}, SCOPE["themes"], SCOPE["devices"], SCOPE["has"], SCOPE["mounted"]
CHECKS = {f"{li['id']}:{x['id'].replace(' ', '-')}": dict(x, list=li["id"]) for li in LISTS.values() for x in li["items"]}
PROPS, COMPONENTS = {p["id"]: p for p in EMB["properties"]}, {c["id"]: c for c in EMB["components"]}
NETWORK, GUARDED = ("SWITCH", "CONVERTER", "FIREWALL"), ("RELAY", "SAFETY")
ON_BENCH = {"BOOT", "PHYSICAL", "MEMORY", "RADIO"}     # a pass needs the device on a bench, in a laboratory or at the factory
CHANGES = {"firmware": "firmware", "settings": "settings or logic", "outputs": "trip or other outputs", "none": "nothing"}
ROLES = {"functional-safety": "functional safety person", "protection-engineer": "responsible protection engineer", "supply-owner": "person responsible for the supply", "zone-owner": "owner of the more protected zone"}
RULE = {"PROTECT": ("TRIP", ("PLANT:DVC-36", "PLANT:DVC-75")), "CUTOFF": ("CUTOFF", ("PLANT:DVC-45", "PLANT:DVC-47")), "BORDER": ("BORDER", ("PLANT:DVC-80",))}


def words(e):
    w = set(e["has"]) | set(e["systems"]) | set(e["types"]) | set(e["device"]) | {"always"}
    if "METER" in w and "universal" not in w:
        w.add("built-for-purpose")
    if "cellular" in w:
        w.add("radio")
    return w


def applies(e):
    if not e["device"]:
        return {}
    w, out = words(e), {}
    for i, c in CHECKS.items():
        if not w & set(LISTS[c["list"]]["when"]) or c.get("needs") and not w & set(c["needs"]):
            continue
        n = re.match(r"L(\d)", c.get("level", ""))
        if n and int(n[1]) > e["level"]:
            continue
        out[i] = c
    return out


def pick(e, text):
    """Checks by ID. IDs with brackets or a space are taken as they are."""
    mine, out = applies(e), []
    for x in re.split(r"[;,]", text):
        y = x.strip().upper().replace(" ", "-")
        if not y:
            continue
        star = y.rstrip("*") if y.endswith("*") else None
        hit = [i for i in mine if (i.upper().startswith(star) or i.split(":", 1)[1].upper().startswith(star) if star is not None else y in (i.upper(), i.split(":", 1)[1].upper()))]
        if not hit:
            raise Refused(f"{x.strip()} does not apply to {e['id']}, or is not known. See: plan {e['id']}")
        if star is None and len(hit) > 1:
            raise Refused(f"{x.strip()} is in several lists: {', '.join(hit)}")
        out += hit
    return list(dict.fromkeys(out))


# The interface skill keeps the record, the ways, the tests and their rules. Here it works with this library.
P.TOOL, P.BOOK, P.SCOPE, P.HAND, P.LISTS, P.THEMES, P.CHECKS, P.HAS, P.words, P.applies, P.pick = TOOL, BOOK, SCOPE, HAND, LISTS, THEMES, CHECKS, HAS, words, applies, pick
P.STATES["open"] = "Nobody tried yet. A device that works well is not a test"
box, state, rows, part, title, near, same, label = P.box, P.state, P.rows, P.part, P.title, P.near, P.same, P.label


# ---------- the parts
def parts(v, a, by):
    done, yn = [], lambda r, k: "" if not r.get(k) or r[k] == "?" else "yes" if P.yes(r[k]) else "no"
    for r in P.table(a.file, "parts", "id", "what", "consequence", "built_by"):
        up, lo = (lambda k: [x.upper() for x in P.split(r.get(k))]), (lambda k: [x.lower() for x in P.split(r.get(k))])
        dev, types, systems, has, harm, checks, change, mount = up("device"), up("types"), up("systems"), lo("has"), r["consequence"].lower(), lo("checks"), lo("network_change"), r.get("mounted", "").lower()
        for bad, known, w in ((set(dev) - set(DEVICES), DEVICES, "device"), (set(types) - set(P.TYPES), P.TYPES, "types"), (set(systems) - set(P.SYSTEMS), P.SYSTEMS, "systems"), (set(has) - set(HAS), HAS, "has"), (set(checks) - set(P.GUARDS), P.GUARDS, "checks"), ({harm} - set(P.HARM), P.HARM, "consequence"), (set(change) - set(CHANGES) - {"?"}, CHANGES, "network_change"), ({mount} - set(MOUNTED) - {""}, MOUNTED, "mounted")):
            if w == "systems" and "BMS" in bad:
                raise Refused(f"{r['id']}: BMS has two meanings. Which one is it? For the building, write BAS (building automation). For burner management, which is a protection, write SIS")
            if bad:
                raise Refused(f"{r['id']}: {', '.join(sorted(bad))} in {w} is not known. Known: {', '.join(known)}")
        if not P.ID.match(r["id"]):
            raise Refused(f"{r['id']!r} is not an ID")
        change = [x for x in change if x != "?"]
        if "none" in change and len(change) > 1:
            raise Refused(f"{r['id']}: network_change is none, or a list, not both")
        lvl = r.get("level") or ("3" if harm in ("injury", "environment") else "2")
        if lvl not in ("1", "2", "3"):
            raise Refused(f"{r['id']}: level is 1, 2 or 3")
        types = list(dict.fromkeys(types + [t for d in dev for t in DEVICES[d]["types"]] + (["NDR"] if "builtin-switch" in has else []) + (["SAR"] if dev and "web" in has else [])))
        e = {"id": r["id"], "what": r["what"], "device": dev, "types": types, "systems": systems, "has": has, "harm": harm, "level": int(lvl), "safety": P.yes(r.get("safety")) or "SIS" in systems or bool(set(GUARDED) & set(dev)), "controls": P.yes(r.get("controls")) or "outputs" in has,
             "from_outside": P.yes(r.get("from_outside")) or bool({"cellular", "cloud"} & set(has)), "feeds": P.split(r.get("feeds")), "checks": checks, "zones": P.split(r.get("zones")), "managed_from": P.split(r.get("managed_from")), "network_change": change, "second_release": yn(r, "second_release"), "never_cut_list": yn(r, "never_cut_list"),
             "mounted": mount, "built_by": r["built_by"], "maker": r.get("maker", ""), "version": r.get("version", ""), "support_until": r.get("support_until", ""), "owner": r.get("owner", ""), "where": r.get("where", ""), "app_part": r.get("app_part", ""), "ai_part": r.get("ai_part", ""), "agent_part": r.get("agent_part", "")}
        if set(e["managed_from"]) - set(e["zones"]):
            raise Refused(f"{r['id']}: managed_from names {', '.join(sorted(set(e['managed_from']) - set(e['zones'])))}, which is not in zones. Write all zones that it touches, the most protected one first")
        old, mind = v.get("part", r["id"]), ("device", "types", "systems", "has", "level", "harm", "built_by", "controls", "version", "safety", "network_change", "zones", "managed_from")
        if old and any(old[k] != e[k] for k in mind):
            for c in v.all("cell").values():
                if c["part"] == r["id"] and c["results"]:
                    c["old"], c["results"], c["manual"] = c["old"] + c["results"], [], {}
                    v.put("cell", c["id"], c, a.by, by, "starts again, because the device or its version changed")
        if old != e:
            v.put("part", r["id"], e, a.by, by, "part")
            v.setting("approved", "")
        done.append(e)
    es = v.all("part")
    for e in es.values():
        for f in e["feeds"]:
            if f not in es:
                raise Refused(f"{e['id']} feeds {f}, which is not a part. Add it, also if it is no device")
    return done


# ---------- what is always a finding
def role_for(e, rule):
    return {"CUTOFF": ("supply-owner",), "BORDER": ("zone-owner",)}.get(rule) or (("functional-safety",) if "SAFETY" in e["device"] or "SIS" in e["systems"] else ("protection-engineer", "functional-safety"))


def sign(e, rule):
    """What a decision was made about. If one of these changes, it ends."""
    return P.digest([rule, *(e[k] for k in ("id", "version", "device", "has", "types", "network_change", "second_release", "never_cut_list", "zones", "managed_from"))])


def always(v):
    """[{part, rule, why, known, decided, lapsed}]. known is False if nobody said how it is. That is a question, and no answer."""
    out = []

    def hit(e, rule, why, known=True):
        d = v.get("decision", f"{e['id']}|{rule}")
        ok = known and d and d["until"] >= P.today().isoformat() and d["sign"] == sign(e, rule)
        out.append({"part": e["id"], "rule": rule, "why": why, "known": known, "decided": d if ok else None, "lapsed": bool(d) and not ok})
    for e in v.all("part").values():
        if set(GUARDED) & set(e["device"]) or e["device"] and "SIS" in e["systems"]:
            if not e["network_change"]:
                hit(e, "PROTECT", "nobody said what can be changed over the network. Fill in network_change", False)
            elif e["network_change"] != ["none"]:
                hit(e, "PROTECT", f"{', '.join(CHANGES[x] for x in e['network_change'])} can be changed over the network, without a person at the device")
        if "remote-disconnect" in e["has"]:
            miss = [t for k, t in (("second_release", "no second person releases it"), ("never_cut_list", "there is no list of supplies that must never be cut")) if e[k] == "no"]
            if miss:
                hit(e, "CUTOFF", f"it can cut or return a supply from far away, and {' and '.join(miss)}")
            elif not e["second_release"] or not e["never_cut_list"]:
                hit(e, "CUTOFF", "it can cut or return a supply from far away. Fill in second_release and never_cut_list", False)
        if set(NETWORK) & set(e["device"]) or "builtin-switch" in e["has"]:
            if not e["zones"]:
                hit(e, "BORDER", "nobody said which zones it touches. Fill in zones, the most protected one first", False)
            elif len(e["zones"]) > 1 and not e["managed_from"]:
                hit(e, "BORDER", f"it joins {' and '.join(e['zones'])}, and nobody said from where it can be managed. Fill in managed_from", False)
            elif len(e["zones"]) > 1 and set(e["managed_from"]) - {e["zones"][0]}:
                hit(e, "BORDER", f"it joins {' and '.join(e['zones'])}, and can be managed from {', '.join(z for z in e['managed_from'] if z != e['zones'][0])}")
    es = v.all("part")
    return sorted(out, key=lambda x: (bool(x["decided"]), not x["known"], P.HARM[es[x["part"]]["harm"]], x["part"]))


def decide(v, a):
    e = part(v, a.part)
    hit = next((x for x in always(v) if (x["part"], x["rule"]) == (e["id"], a.rule)), None)
    if not hit:
        raise Refused(f"{a.rule} does not apply to {e['id']}. See: always")
    if not hit["known"]:
        raise Refused(f"{e['id']}: {hit['why']}. Nobody decides about what is not known")
    if a.role not in role_for(e, a.rule):
        raise Refused(f"only the {' or the '.join(ROLES[r] for r in role_for(e, a.rule))} decides, with --role {' or '.join(role_for(e, a.rule))}")
    if same(a.by, e["built_by"]):
        raise Refused(f"{a.by} built it or set it up. Somebody else decides")
    if len(a.reason.split()) < 8 or W.EMPTY.match(a.reason):
        raise Refused("say in --reason why it can stay, and what holds when somebody misuses it")
    until = Q.day(a.until)
    if until < P.today() or (until - P.today()).days > 400:
        raise Refused("--until has to be a date within the next 13 months, so somebody looks again")
    v.put("decision", f"{e['id']}|{a.rule}", {"part": e["id"], "rule": a.rule, "who": a.by, "role": a.role, "reason": a.reason, "until": until.isoformat(), "on": P.today().isoformat(), "evidence": K.proof(a.evidence), "sign": sign(e, a.rule)}, a.by, "person", "decision of the responsible person")


# ---------- MITRE EMB3D: properties here, threats and mitigations from MITRE
SHEET, TSHEET = ["component", "property", "official_name", "part_of", "ask_first", "answer", "how_known"], ["threat", "official_name", "from_property", "mitigation", "mitigation_name", "level", "there", "how_known", "who"]


def components(what):
    k = (what or "").strip().upper()
    if k in DEVICES:
        d = DEVICES[k]
        return f"{k}: {d['name']}\nWorst: {d['worst']}\nEvaluate as {' and '.join(d['types'])}. Ask about these components first: {', '.join(d['first'])}. Then about all others"
    if k in PROPS:
        p = PROPS[k]
        return f"{k} {p['name']}\nCategory: {p['category']}. Component: {next(c['id'] for c in COMPONENTS.values() if k in c['properties'])}." + (f" Part of {p['part_of']}." if p["part_of"] else "") + f"\nThreats and mitigations, current release: {EMB['mapper']}{k[4:]}\n{EMB['copyright']}"
    if k and k not in COMPONENTS:
        raise Refused(f"{what} is no component, property or device. Components: {', '.join(COMPONENTS)}. Devices: {', '.join(DEVICES)}")
    return "\n".join(f"{c['id']}: {c['name']}. {c['examples']}\n" + "".join(f"  {p:<10} {PROPS[p]['name']}\n" for p in c["properties"]) for c in COMPONENTS.values() if not k or c["id"] == k) + EMB["copyright"]


def write(path, head, lines):
    P.exposure.keep_private(os.path.dirname(os.path.abspath(path)))
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(head)
        w.writerows(lines)
    return len(lines)


def device(v, id_):
    e = part(v, id_)
    if not e["device"]:
        raise Refused(f"{id_} is no device. Fill in the column device")
    return e


def properties(v, a, by):
    e, old = device(v, a.part), (v.get("properties", a.part) or {"answers": {}})["answers"]
    if a.out:
        first = {c for d in e["device"] for c in DEVICES[d]["first"]}
        return write(a.out, SHEET, [[c["id"], p, PROPS[p]["name"], PROPS[p]["part_of"], "yes" if c["id"] in first else "", *old.get(p, ["", ""])] for c in sorted(COMPONENTS.values(), key=lambda c: c["id"] not in first) for p in c["properties"]])
    got = {}
    for r in P.grid(a.sheet, "property", "answer", "how_known"):
        p, x = r["property"].upper(), r["answer"].lower() or "unknown"
        if p not in PROPS or p in got:
            raise Refused(f"{r['property']} is not a property of EMB3D, or stands there twice")
        if x not in ("yes", "no", "unknown", "?"):
            raise Refused(f"{p}: answer is yes, no or unknown, not {r['answer']!r}")
        x = "unknown" if x == "?" else x
        if x != "unknown" and len(r["how_known"]) < 3:
            raise Refused(f"{p}: say in how_known where the answer is from, such as datasheet page 12, maker, or seen at the device")
        got[p] = [x, r["how_known"]]
    if set(PROPS) - set(got):
        raise Refused(f"{len(set(PROPS) - set(got))} properties are missing, such as {', '.join(sorted(set(PROPS) - set(got))[:3])}. Leave the answer empty, and do not delete the row")
    for x, y in EMB["opposites"]:
        if got[x][0] == got[y][0] == "yes":
            raise Refused(f"{x} and {y} say the opposite. Both cannot be yes")
    for p, (x, _) in got.items():
        up = PROPS[p]["part_of"]
        if x == "yes" and up and got[up][0] == "no":
            raise Refused(f"{p} is part of {up}. If {p} is yes, {up} cannot be no")
    v.put("properties", e["id"], {"part": e["id"], "version": e["version"], "answers": got, "on": P.today().isoformat(), "by": a.by, "release": EMB["release"]}, a.by, by, "properties of EMB3D")
    return got


def asked(v, e):
    """Properties that the device has, or may have. What nobody knows counts as if it were there."""
    x = v.get("properties", e["id"])
    if not x:
        raise Refused(f"answer the properties of {e['id']} first, with properties")
    if x["version"] != e["version"]:
        raise Refused(f"the properties of {e['id']} were answered for version {x['version'] or 'unknown'}. Answer them again")
    return [p for p, (y, _) in x["answers"].items() if y != "no"]


def link(props):
    return EMB["mapper"] + ",".join(str(n) for n in sorted(int(p[4:]) for p in props))


def stix(path):
    """MITRE's own data file: {property: threats}, {threat: mitigations}, names, levels."""
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    objs = {x["id"]: x for x in d.get("objects", []) if isinstance(x, dict) and "id" in x}
    code = lambda i: next((objs[i][k] for k in ("x_mitre_emb3d_property_id", "x_mitre_emb3d_threat_id", "x_mitre_emb3d_mitigation_id") if k in objs.get(i, {})), None)
    pt, tm, name, level = {}, {}, {}, {}
    for i, x in objs.items():
        c = code(i)
        if c:
            name[c], level[c] = str(x.get("name", "")), str(x.get("x_mitre_emb3d_mitigation_maturity", ""))
        if x.get("type") == "relationship":
            s, t = code(x.get("source_ref")), code(x.get("target_ref"))
            if s and t and x.get("relationship_type") == "relates-to":
                pt.setdefault(s, set()).add(t)
            elif s and t and x.get("relationship_type") == "mitigates":
                tm.setdefault(t, set()).add(s)
    if not pt or not tm:
        raise Refused(f"{os.path.basename(path)} is not the data file of MITRE EMB3D. It is at {EMB['data']}")
    return pt, tm, name, level


def expected(props, data):
    """{threat: properties} for the answers of one device."""
    out = {}
    for p in props:
        for t in data[0].get(p, ()):
            out.setdefault(t, []).append(p)
    return out


def threats(v, a, by):
    e = device(v, a.part)
    props, data = asked(v, e), stix(a.stix) if a.stix else None
    old = v.get("threats", e["id"])
    if a.out:
        had = {(r["threat"], r["mitigation"]): r for r in (old or {"rows": []})["rows"]}
        lines = [[t, data[2].get(t, ""), ";".join(ps), m, data[2].get(m, ""), data[3].get(m, ""), *(had.get((t, m), {}).get(k, "") for k in ("there", "how_known", "who"))] for t, ps in sorted(expected(props, data).items()) for m in sorted(data[1].get(t, ())) or [""]] if data else []
        return write(a.out, TSHEET, lines), props
    if not a.release or not re.search(r"\d", a.release):
        raise Refused("say with --release which release of EMB3D was read, such as 2.1")
    got = []
    for r in P.grid(a.sheet, "threat", "official_name", "from_property", "mitigation", "there", "how_known"):
        if not re.fullmatch(r"TID-\d{3}", r["threat"]) or r["mitigation"] and not re.fullmatch(r"MID-\d{3}", r["mitigation"]):
            raise Refused(f"{r['threat']} / {r['mitigation']}: IDs look like TID-311 and MID-043. Copy them from MITRE, never from memory")
        if not r["official_name"]:
            raise Refused(f"{r['threat']} has no official name")
        x = r["there"].lower() or "unknown"
        if x not in ("yes", "no", "unknown", "?"):
            raise Refused(f"{r['threat']} / {r['mitigation']}: there is yes, no or unknown")
        x = "unknown" if x == "?" else x
        if x != "unknown" and (len(r["how_known"]) < 3 or not r.get("who")):
            raise Refused(f"{r['threat']} / {r['mitigation']}: say in how_known and who, from where that is known")
        if x == "yes" and by == "agent" and same(r["who"], a.by):
            raise Refused(f"{r['threat']} / {r['mitigation']}: an AI does not say that a mitigation is there. Name the person or document")
        got.append({"threat": r["threat"], "name": r["official_name"], "from": r["from_property"], "mitigation": r["mitigation"], "mitigation_name": r.get("mitigation_name", ""), "level": r.get("level", ""), "there": x, "how_known": r["how_known"], "who": r.get("who", "")})
    if not got:
        raise Refused("the sheet is empty")
    wrong = []
    if data:
        want = {(t, m) for t in expected(props, data) for m in data[1].get(t, {""})}
        have = {(r["threat"], r["mitigation"]) for r in got}
        wrong = [f"{t} / {m or 'no mitigation'} is in the data of MITRE, and not in the sheet" for t, m in sorted(want - have)] + [f"{t} / {m} is not in the data of MITRE for these properties" for t, m in sorted(have - want)] + [f"{r['threat']} is called {data[2].get(r['threat'])!r} at MITRE" for r in got if r["threat"] in data[2] and data[2][r["threat"]] != r["name"]]
    v.put("threats", e["id"], {"part": e["id"], "version": e["version"], "props": sorted(props), "rows": got, "release": a.release, "checked": bool(data) and not wrong, "on": P.today().isoformat(), "by": a.by}, a.by, by, "threats and mitigations looked up")
    return got, wrong


def bare(v, e):
    """Threats for which nobody knows a mitigation that is there."""
    x, out = v.get("threats", e["id"]), {}
    for r in (x or {"rows": []})["rows"]:
        out.setdefault(r["threat"], []).append(r)
    return [(t, rs[0]["name"], [r["mitigation"] for r in rs if r["mitigation"]]) for t, rs in out.items() if not any(r["there"] == "yes" for r in rs)]


def emb_state(v, e):
    p, t = v.get("properties", e["id"]), v.get("threats", e["id"])
    if not p or p["version"] != e["version"]:
        return "properties not answered" + (" for this version" if p else "")
    if not t or t["version"] != e["version"] or t["props"] != sorted(asked(v, e)):
        return "threats not looked up" + (" since the answers changed" if t else "")
    return ""


# ---------- questions from tables, with the store of the interface skill
def found(v, id_, a, by, got, files):
    keep, P.R = P.R, SimpleNamespace(look=lambda _: SimpleNamespace(rows=got), NotRead=ValueError)
    try:
        return P.look(v, SimpleNamespace(part=id_, files=files, by=a.by, model=a.model, session=a.session), by)[0]
    finally:
        P.R = keep


SORT = [(r"(?i)passw|secret|\bkey\b|credential|\bpin\b|token", ["PLANT:DVC-11"], True), (r"(?i)firmware|version|revision", ["PLANT:DVC-07"], False), (r"(?i)ratio|\bct|\bpt\b|\bvt\b|transformer|phase|wiring", ["PLANT:DVC-40", "PLANT:DVC-51", "PLANT:DVC-21"], False), (r"(?i)group", ["PLANT:DVC-34"], False), (r"(?i)bypass|force|simul|test.?mode|block", ["PLANT:DVC-22", "PLANT:DVC-35", "PLANT:DVC-78"], False), (r"(?i)unit|scale|range|offset", ["PLANT:DVC-21", "PLANT:DVC-66"], False), (r"(?i)clock|time.?(zone|source|sync)|ntp|ptp", ["PLANT:DVC-23"], False), (r"(?i)port|service|telnet|ftp|http|snmp|web", ["PLANT:DVC-12", "PLANT:DVC-81"], False), (r"(?i)vlan|route|rule|allow", ["PLANT:DVC-89", "PLANT:DVC-99"], False), (r"(?i)user|account|login|role", ["PLANT:DVC-11"], False), (r"(?i)restart|auto.?reset", ["PLANT:DVC-56"], False)]


def setting_rows(path):
    out = {}
    for r in P.grid(path, "setting", "value"):
        k = re.sub(r"\s+", " ", r["setting"]).strip()
        if not k:
            continue
        if k.lower() in out:
            raise Refused(f"{os.path.basename(path)}: {k} stands there twice")
        out[k.lower()] = (k, r["value"], r.get("unit", ""))
    if not out:
        raise Refused(f"{path} has no settings")
    return out


def settings(v, a, by):
    e, want, have, out = device(v, a.part), setting_rows(a.released), setting_rows(a.actual), []

    def eq(x, y):
        try:
            return float(x.replace(",", ".")) == float(y.replace(",", "."))
        except ValueError:
            return x.strip().lower() == y.strip().lower()
    own = [i for i in (("PLANT:DVC-33",) if "RELAY" in e["device"] else ("PLANT:DVC-55",) if "DRIVE" in e["device"] else ()) if i in applies(e)] + ["PLANT:DVC-05", "4-2:CR-7.6"]
    for k in [*want, *(x for x in have if x not in want)]:
        name = (want.get(k) or have[k])[0]
        ids, hide = next(((i, h) for rx, i, h in SORT if re.search(rx, name)), ([], False))
        ids = [i for i in ids if i in applies(e)][:1] + own
        sh = lambda x: "(not shown)" if hide else f"{x[1]} {x[2]}".strip() or "empty"
        if k not in have:
            text = f"{name}: released {sh(want[k])}, and the device does not name it"
        elif k not in want:
            text = f"{name}: the device has {sh(have[k])}, and nobody released it"
        elif want[k][2].lower() != have[k][2].lower():
            text = f"{name}: **another unit**. Released {sh(want[k])}, in the device {sh(have[k])}"
        elif not eq(want[k][1], have[k][1]):
            text = f"{name}: released {sh(want[k])}, in the device {sh(have[k])}"
        else:
            continue
        out.append((ids, os.path.basename(a.actual), text))
    q = found(v, e["id"], a, by, out, [a.actual, a.released])
    v.put("compared", e["id"], {"part": e["id"], "version": e["version"], "released": os.path.basename(a.released), "actual": os.path.basename(a.actual), "n": len(want), "different": len(out), "on": P.today().isoformat(), "by": a.by}, a.by, by, "settings compared")
    return q, len(want)


REACH = ["from", "to", "service", "needed", "limited_by"]


def network(v, a, by):
    es, got, lines = v.all("part"), {}, []
    for r in P.grid(a.file, *REACH):
        for k in ("from", "to"):
            if r[k] not in es:
                raise Refused(f"{r[k]} is not a part. Add it to the parts first")
        n = r["needed"].lower() or "?"
        if n not in ("yes", "no", "?", "unknown"):
            raise Refused(f"{r['from']} to {r['to']}: needed is yes, no or ?")
        lines.append(dict(r, needed="?" if n == "unknown" else n))
    for r in lines:
        z, s, place = es[r["to"]], r["service"] or "everything", os.path.basename(a.file)
        big = z["controls"] or z["safety"] or bool({"PLC", "RTU", "RELAY", "SAFETY", "DRIVE"} & set(z["device"]))
        ids = [i for i in ("PLANT:DVC-85", "PLANT:DVC-15", "4-2:CR-5.1") if i in applies(es[r["from"]])]
        got.setdefault(r["from"], [])
        if r["needed"] == "no":
            got[r["from"]].append((ids, place, f"can reach {r['to']} with {s}, **without a need**" + (f". It moves or protects something ({z['harm']})" if big else "")))
        elif r["needed"] == "?":
            got[r["from"]].append((ids, place, f"can reach {r['to']} with {s}, and nobody said whether it needs to"))
        elif not r["limited_by"] and big:
            got[r["from"]].append((ids, place, f"needs to reach {r['to']} with {s}, and nothing limits what it can do there"))
    qs = []
    for f, x in got.items():
        if not es[f]["device"]:
            raise Refused(f"{f} is no device. Only devices belong into the column from")
        qs += found(v, f, a, by, x, [a.file])
    v.put("network", "all", {"rows": lines, "on": P.today().isoformat(), "by": a.by, "file": os.path.basename(a.file)}, a.by, by, "what network devices can reach")
    return qs, [e["id"] for e in es.values() if set(NETWORK) & set(e["device"]) and e["id"] not in got]


# ---------- recording
def stands(v, e, checks):
    """A rule of always that is not decided, and one of its checks."""
    for x in always(v):
        if x["part"] == e["id"] and not x["decided"] and set(RULE[x["rule"]][1]) & set(checks):
            return x
    return None


def as_safety(a, e=None, es=()):
    """The protection engineer decides about relays as the functional safety person does about safety devices."""
    guarded = [x for x in ([e] if e else es) if x["safety"]]
    if a.role == "protection-engineer" and guarded and all("RELAY" in x["device"] and "SAFETY" not in x["device"] and "SIS" not in x["systems"] for x in guarded):
        a.role = "functional-safety"


def test(v, a, by):
    e, live = device(v, a.part), P.production(a.where)
    checks = pick(e, a.checks)
    if live and set(GUARDED) & set(e["device"]):
        raise Refused(f"{e['id']} protects something while it is in use. Nobody tests it there. Use a bench, or a stop with the {ROLES[role_for(e, 'PROTECT')[0]]}")
    if a.result == "pass":
        x = stands(v, e, checks)
        if x:
            raise Refused(f"{e['id']}: {x['why']}. This is always a finding, so {', '.join(RULE[x['rule']][1])} cannot pass. Change the device, or see decide")
        need = [i for i in checks if CHECKS[i]["theme"] in ON_BENCH]
        if need and not re.search(r"(?i)bench|laborator|\blab\b|factory|workshop|shielded", a.where):
            raise Refused(f"{', '.join(need[:3])} needs the device on a bench, in a laboratory or at the factory. A person who did it says --where 'test: bench'")
    return P.act(v, a, by)


# ---------- with the other skills
FROM = {"application-testing:api": ("application", "app_part"), "ai-testing:models": ("models", "ai_part"), "ai-testing:agents": ("agents", "agent_part")}
RESULT = ["id", "result", "observed", "who", "kind", "where", "evidence", "fixed"]


def collect(v, a, by):
    out, es = [], v.all("part")
    for skill, (arg, col) in FROM.items():
        path = getattr(a, arg)
        for r in P.table(path, "work", "id", "must_never_happen") if path else []:
            p, _, k = r["id"].partition("|")
            hit = [e["id"] for e in es.values() if e["device"] and p in (e[col], e["id"])]
            old = v.get("wanted", f"{skill} {r['id']}") or {}
            new = {**old, "id": r["id"], "skill": skill, "part": hit[0] if hit else "", "check": k if k in CHECKS else "", "what": r["must_never_happen"], "how": r.get("how_to_try", ""), "result": old.get("result")}
            if new != old:
                v.put("wanted", f"{skill} {r['id']}", new, a.by, by, f"asked for by {skill}")
            out.append(f"{r['id']}: " + (f"-> {hit[0]}" + ("" if k in applies(es[hit[0]]) else ". Record it with work") if hit else f"NOBODY has it: write {p} into {col} of the device that it means"))
    return out + P.collect(v, SimpleNamespace(device=None, ai=None, poam=a.poam, verification=a.verification, by=a.by), by)


def work(v, a, by):
    """An answer to another skill that belongs to no check of this library."""
    hit = [k for k, x in v.all("wanted").items() if x["id"] == a.id]
    if len(hit) != 1:
        raise Refused(f"{a.id} fits {len(hit)} requests. See: work")
    x = v.get("wanted", hit[0])
    if not x["part"]:
        raise Refused(f"nobody has {a.id}. Name the device in the parts, and run collect again")
    e = device(v, x["part"])
    if x["check"] in applies(e):
        raise Refused(f"{x['check']} is a check of this library. Record it with test {e['id']} {x['check']}")
    if not (a.result and a.observed and a.evidence and a.where and a.by):
        raise Refused("give the result with --observed, --evidence, --where and --by")
    P.places(a.where)
    if P.production(a.where):
        raise Refused("this is tried on a bench or a copy, not in production")
    if same(a.by, e["built_by"]) or a.result == "pass" and by == "agent":
        raise Refused(f"{a.by} built it, or is an AI. A person who did not build it records that it passed")
    x["result"] = dict(K.said(a, by, 5), result=a.result, where=a.where, evidence=K.proof(a.evidence))
    v.put("wanted", hit[0], x, a.by, by, f"answered: {a.result}")
    return x


def answered(v, skill):
    out = []
    for x in v.all("wanted").values():
        e = v.get("part", x["part"]) if x["skill"] == skill and x["part"] else None
        if not e:
            continue
        r = x["result"]
        if x["check"] in applies(e):
            c = box(v, e, CHECKS[x["check"]]["theme"])
            got = [y for y in c["results"] if x["check"] in y["checks"]]
            st = state(e, x["check"], c)[0]
            r = got[-1] if got and st in ("happens", "shown", "supporting evidence", "confirmed") else None
        if r:
            out.append([x["id"], r["result"], f"{TOOL}: {r['observed']}"[:400], r["who"], r["by"], r["where"], (r.get("evidence") or {}).get("file", ""), r.get("fixed") or ""])
    return out


MAKER = ["Which firmware versions are current, until when do you support this device, and how do we hear of a weakness?", "How does the device check the origin of firmware, projects and settings? Is that switched on when it is delivered?", "Which logins, keys and services exist when it is delivered, also for service? How do we change or switch off each one?", "What can be changed over the network, and what can only be changed at the device? Is there a switch that prevents it?", "What does each output do at a start, a restart, an update, a lost network and a fault?", "Which properties of MITRE EMB3D does it have, and which mitigations are built in?", "How do we bring it back after a failed update or a lost password, at the site and without you?", "Which records does it keep, for how long, and can they leave the device?"]


@attribution.traced
def share(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    P.exposure.keep_private(a.out)
    n, all_, es = {}, rows(v), v.all("part")
    dev = [e for e in es.values() if e["device"]]

    def out(file, head, lines):
        n[file] = len(lines)
        with open(os.path.join(a.out, file), "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(head)
            w.writerows(lines)
    pr, T = (lambda e: P.LEVEL[e["harm"]]), (lambda i: THEMES[CHECKS[i]["theme"]])
    out("checks.csv", ["part", "check", "official_name", "list", "class", "must_never_happen", "consequence", "state", "why", "crosswalk"], [[e["id"], i, title(CHECKS[i]), P.source(CHECKS[i])[0], P.CLASS[CHECKS[i]["cls"]], T(i)["never"], e["harm"], st, why, near(CHECKS[i]["theme"])] for e, i, st, why in all_])
    for skill, name in (("application-testing:api", "application"), ("ai-testing:models", "ai-model"), ("ai-testing:agents", "ai-agent")):
        out(f"results-for-{name}-testing.csv", RESULT, answered(v, skill))
    out("parts-for-application-testing.csv", ["id", "what", "types", "systems", "has", "consequence", "controls", "from_outside", "feeds", "checks", "safety", "level", "built_by", "owner", "where"], [[e["id"], e["what"], ";".join(e["types"]), ";".join(e["systems"]), ";".join([y for x, y in (("web", "web"), ("cloud", "cloud"), ("wifi", "wifi"), ("bluetooth", "bluetooth"), ("zigbee", "zigbee"), ("lorawan", "lorawan"), ("edge-ai", "ai"), ("edge-apps", "container")) if x in e["has"]] + ["firmware"]), e["harm"], "yes" if e["controls"] else "no", "yes" if e["from_outside"] else "no", ";".join(f for f in e["feeds"] if es[f]["device"] and not es[f]["app_part"]), ";".join(e["checks"]), "yes" if e["safety"] else "no", e["level"], e["built_by"], e["owner"], e["where"]] for e in dev if not e["app_part"]])
    reach = {k for w in P.ways(v) for k in w["path"]} | {e["id"] for e in es.values() if e["controls"]}
    grd = {"who": "who", "may": "who", "range": "range", "rate": "rate", "age": "age", "person": "person"}
    kind = lambda e: "hmi" if "HMI" in e["device"] else "iot" if set(e["device"]) & {"SENSOR", "WIRELESS", "TAG", "METER", "CAMERA", "CONVERTER", "SWITCH", "FIREWALL"} else "controller"
    out("elements-for-plc-logic.csv", ["id", "what", "kind", "consequence", "built_by", "owner", "where", "safety", "feeds", "checks"], [[e["id"], e["what"], kind(e), e["harm"], e["built_by"], e["owner"], e["where"], "yes" if e["safety"] else "no", ";".join(f for f in e["feeds"] if f in reach), ";".join(dict.fromkeys(grd[c] for c in e["checks"]))] for e in es.values() if e["id"] in reach])
    tech = [(e, i, st, why) for e, i, st, why in all_ if CHECKS[i]["cls"] != "P" and st not in (*P.GOOD, "supporting evidence")]
    by_theme = {}
    for e, i, st, why in tech:
        by_theme.setdefault((e["id"], CHECKS[i]["theme"]), []).append((e, i, st, why))
    out("work-for-verification.csv", ["id", "work", "who", "result", "priority", "crosswalk"], [[f"{e['id']}|{i}", f"{e['id']} ({e['what']}): {title(CHECKS[i])}. {T(i)['test']}", e["built_by"], why, pr(e), near(CHECKS[i]["theme"], [i])] for e, i, st, why in tech])
    out("test-cases-for-fat-and-sat.csv", ["id", "part", "must_never_happen", "how", "expected", "checks", "consequence", "not_by", "where", "approved_by", "result", "seen", "by", "evidence"], [[f"{p}-{t}", f"{p} {g[0][0]['what']}", THEMES[t]["never"], THEMES[t]["test"], "It does not happen, or the device goes to its chosen state and tells it", "; ".join(i for _, i, _, _ in g), g[0][0]["harm"], g[0][0]["built_by"], "a bench, a laboratory, a stop or the factory", "", "", "", "", ""] for (p, t), g in by_theme.items()])
    out("requirements.csv", ["id", "text", "kind", "priority", "level", "crosswalk"], [[f"{p}-{t}", f"{p} ({es[p]['what']}): this shall never happen: {THEMES[t]['never']}.", "safety" if es[p]["safety"] else "requirement", pr(es[p]), "", near(t)] for p, t in dict.fromkeys((e["id"], CHECKS[i]["theme"]) for e, i, st, _ in all_ if st != "not applicable")])
    out("needs-for-validation.csv", ["id", "kind", "need", "user", "situation", "covered_by", "parts", "stage", "priority", "crosswalk"], [[f"{e['id']}|{i}", "safety" if e["safety"] else "scenario", f"{CHECKS[i]['name']}: people notice it in time and know what to do", "The people who work with it", T(i)["test"], "", "", "", pr(e), near(CHECKS[i]["theme"], [i])] for e, i, st, _ in all_ if CHECKS[i]["list"] == "PLANT" and CHECKS[i]["theme"] in ("RECOVER", "FORCED", "PANELVIEW", "LOCAL", "CUTOFF") and st != "not applicable"])
    out("questions-for-the-maker.csv", ["part", "maker", "version", "question", "answer", "answered_by", "date"], [[e["id"], e["maker"] or e["built_by"], e["version"], q, "", "", ""] for e in dev for q in MAKER])
    risky = always(v)
    out("requests-for-responsible-people.csv", ["id", "part", "who_decides", "question", "where_it_runs", "decided_by", "crosswalk"], [[f"{x['part']}-{x['rule']}", x["part"], " or ".join(ROLES[r] for r in role_for(es[x["part"]], x["rule"])), f"{x['why']}." + (" This is always a finding. Change it, or decide in writing, with decide" if x["known"] else ""), es[x["part"]]["where"], (x["decided"] or {}).get("who", ""), near(RULE[x["rule"]][0])] for x in risky])
    out("threats-without-a-known-mitigation.csv", ["part", "threat", "official_name", "mitigations_to_look_for", "release", "looked_up_on"], [[e["id"], t, nm, ";".join(ms), v.get("threats", e["id"])["release"], v.get("threats", e["id"])["on"]] for e in dev for t, nm, ms in bare(v, e)])
    cases = [[f"{e['id']}-{th}-{P.digest([why])[:6]}", "safety-gap" if e["safety"] else "failed-test", P.fail_text(e, ids[0], why), P.today().isoformat(), e["where"], "security;quality" + (";safety" if e["safety"] or P.HARM[e["harm"]] < 2 else ""), pr(e), "", "", near(th, ids[:4])] for e, th, why, ids in P.grouped(v, ("happens",))]
    cases += [[f"{x['part']}-{x['rule']}-{P.digest([x['why']])[:6]}", "safety-gap" if es[x["part"]]["safety"] else "failed-test", f"{x['part']}: {x['why']}", P.today().isoformat(), es[x["part"]]["where"], "safety;quality;security", pr(es[x["part"]]), "", "", near(RULE[x["rule"]][0])] for x in risky if x["known"] and not x["decided"]]
    out("cases-for-corrective-action.csv", ["id", "kind", "what", "when", "where", "lens", "severity", "parts", "items", "crosswalk"], cases)
    acts = P.manual_actions(v)
    out("manual-actions-for-people.csv", ["id", "class", "standard", "requirement", "what_a_person_does", "supporting_evidence", "owner", "crosswalk", "done_by", "done_on", "evidence"], [[x["id"], x["class"], x["standard"], x["requirement"], x["what"], x["supporting_evidence"], x["owner"], x["crosswalk"], "", "", ""] for x in acts])
    with open(os.path.join(a.out, "change-checks.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": TOOL, "changes": [], "checks": [], "manual_actions": acts}, fh, indent=2, ensure_ascii=False)
    if a.poam:
        got = P.Tracker(a.poam).load(os.path.join(a.out, "change-checks.json"), a.by, by)
        n[f"POA&M {os.path.basename(a.poam)}"] = ", ".join(f"{k} {y}" for y, k in got.items()) or "nothing new"
    return n


def push(v, a, by):
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    t, out, es = P.Tracker(a.poam), [], v.all("part")
    fix = lambda th: " ".join(P.RULES[r]["rule"] for r in THEMES[th]["rules"])
    todo = [(["device-item", e["id"], th, why], f"DEVICE-{th}", P.fail_text(e, ids[0], why), e, near(th, ids[:6]), fix(th)) for e, th, why, ids in P.grouped(v, ("happens",))]
    todo += [(["device-always", x["part"], x["rule"]], f"DEVICE-{x['rule']}", f"{x['part']}: {x['why']}. Always a finding", es[x["part"]], near(RULE[x["rule"]][0]), fix(RULE[x["rule"]][0])) for x in always(v) if x["known"] and not x["decided"]]
    for fp, rule, text, e, cross, how in todo:
        f = {"fingerprint": P.digest([v.setting("project"), *fp])[:16], "rule": rule, "title": text[:300], "file": e["where"] or e["id"], "line": 0, "crosswalk": cross}
        r = t.seen(f, a.by, by, test_result="confirmed", suggested=P.LEVEL[e["harm"]], found_in=e["where"] or None, exact_fix=how[:1500])
        i = t.item(f["fingerprint"])
        if (e["safety"] or P.HARM[e["harm"]] < 2) and i["safety"] != "yes":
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
                json.dump({"tool": TOOL, "finding": {"fingerprint": P.digest([v.setting("project"), "next", e["id"], skill])[:16], "rule": "DEVICE", "title": f"{e['id']}: {why}"[:300], "file": e["where"] or e["id"], "line": 0}}, fh)
            sys.stdout = P.io.StringIO()
            try:
                P.chain.handoff(argparse.Namespace(evidence=path, needs=skill, reason=why, out=folder, no_wait=True))
            finally:
                sys.stdout = keep
                os.remove(path)
    reach = {k for w in P.ways(v) for k in w["path"]}
    for e in sorted(v.all("part").values(), key=lambda e: P.HARM[e["harm"]]):
        if not e["device"]:
            continue
        sts = [st for _, _, st, _ in rows(v, e["id"])]
        if "happens" in sts:
            give(e, "corrective-action:root-cause", "Why was it possible, and which other devices have the same?", sts.count("happens"))
        if e["id"] in reach or e["controls"]:
            give(e, "engineering-check:plc-logic", "Its value or command reaches control. What does the controller refuse, and what must never move?")
        if {"web", "cloud"} & set(e["has"]):
            give(e, "application-testing:api", "Its web page, cloud and app")
        if "edge-ai" in e["has"]:
            give(e, "ai-testing:models", "What the AI on it answers, and what that can move")
        if "open" in sts:
            give(e, "verification:independent", "Somebody who did not build it tries what is open", sts.count("open"))
        if e["safety"] and e["controls"]:
            give(e, "validation:intended-use", "Do people notice a bypass, a test mode and a lost protection?")
    return out


@attribution.traced
def report(v, folder):
    good, n = P.report(v, folder)
    old, new = os.path.join(folder, "application-report"), os.path.join(folder, "device-report")
    with open(old + ".md", encoding="utf-8") as fh:
        t = fh.read()
    c, page, risky, es = P.cell, [], always(v), v.all("part")
    dev = [e for e in es.values() if e["device"]]
    if risky:
        page += ["## Always a finding", "", "Only the responsible person can decide otherwise, in writing and for a time.", ""] + [f"- **{x['part']}** ({x['rule']}): {c(x['why'])}. " + (f"Decided by {c(x['decided']['who'])}, {ROLES[x['decided']['role']]}, until {x['decided']['until']}: {c(x['decided']['reason'])}" if x["decided"] else ("**Not decided.**" if x["known"] else "**Not known.**") + (" An earlier decision ended, because something changed or its time is over" if x["lapsed"] else "")) for x in risky] + [""]
    net = v.get("network", "all")
    seen = {r["from"] for r in (net or {"rows": []})["rows"]}
    blind = [e["id"] for e in dev if set(NETWORK) & set(e["device"]) and e["id"] not in seen]
    if net:
        page += ["## What each network device can reach", "", "| From | To | With | Needed | Limited by |", "|---|---|---|---|---|"] + [f"| {c(r['from'])} | {c(r['to'])} | {c(r['service']) or 'everything'} | {'**no**' if r['needed'] == 'no' else '**not known**' if r['needed'] == '?' else 'yes'} | {c(r['limited_by']) or 'nothing named'} |" for r in net["rows"]] + [""]
    page += [f"**Nobody looked at what these network devices can reach:** {', '.join(blind)}.", ""] if blind else []
    page += ["## Devices", "", "| Device | Kind | Mounted | Version | Support ends | Settings compared |", "|---|---|---|---|---|---|"]
    late = []
    for e in dev:
        s = v.get("compared", e["id"])
        if re.fullmatch(r"\d{4}-\d\d-\d\d", e["support_until"]) and e["support_until"] < P.today().isoformat():
            late.append(e["id"])
        page.append(f"| {e['id']}: {c(e['what'])} | {', '.join(DEVICES[d]['name'] for d in e['device'])} | {MOUNTED[e['mounted']][0] if e['mounted'] else '**not known**'} | {c(e['version']) or '**not known**'} | {('**' + e['support_until'] + '**' if e['id'] in late else c(e['support_until'])) or '**not known**'} | " + (f"{s['on']}: {s['different']} of {s['n']} differ" + ("" if s["version"] == e["version"] else ", for another version") if s else "**no**") + " |")
    page += ["", "## MITRE EMB3D", "", "Properties were answered by people. Threats and mitigations come from MITRE, in the release that is named.", ""]
    for e in dev:
        st, x = emb_state(v, e), v.get("threats", e["id"])
        page += [f"### {e['id']}", ""]
        if st:
            page += [f"**{st.capitalize()}.**", ""]
        if x and not st:
            names, unk = {}, [p for p, (y, _) in v.get("properties", e["id"])["answers"].items() if y == "unknown"]
            for r in x["rows"]:
                names.setdefault((r["threat"], r["name"]), []).append(r)
            page += [f"Release {c(x['release'])}, looked up {x['on']} by {c(x['by'])}" + (", compared with the data file of MITRE" if x["checked"] else ", **not compared with the data file of MITRE**") + f". [Open at MITRE]({link(x['props'])})." + (f" {len(unk)} properties are not known, and count as if they were there." if unk else ""), "", "| Threat | There | Not there | Not known |", "|---|---|---|---|"] + [f"| {i} {c(nm)} | " + " | ".join(", ".join(r["mitigation"] for r in rs if r["there"] == k and r["mitigation"]) or ("**nothing**" if k == "yes" else "") for k in ("yes", "no", "unknown")) + " |" for (i, nm), rs in names.items()] + [""]
    page += [EMB["copyright"], ""]
    at = t.index("\n## ") + 1
    t = (t[:at] + "\n".join(page) + "\n" + t[at:]).replace("# What it must never let through:", "# What the devices must never do or allow:", 1).replace("- Firmware, radio, ports and chips belong to device testing.", "- This is a review with records of people. Firmware files were not analyzed, and no bench test was made by the skill.\n- A mitigation that somebody named is not tested.")
    with open(new + ".md", "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\n{3,}", "\n\n", t))
    with open(old + ".json", encoding="utf-8") as fh:
        d = json.load(fh)
    d.update(always=risky, network=(net or {}).get("rows", []), not_looked_at=blind, support_ended=late, emb3d=[{"part": e["id"], "state": emb_state(v, e) or "looked up", "without_known_mitigation": [t for t, _, _ in bare(v, e)]} for e in dev])
    with open(new + ".json", "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=2, ensure_ascii=False)
    os.remove(old + ".md")
    os.remove(old + ".json")
    return good and not blind and not late and not any(not x["decided"] for x in risky) and not any(emb_state(v, e) or bare(v, e) for e in dev), n


# ---------- the command line
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", help="the record of your project")
    sub, who, half = ap.add_subparsers(dest="do", required=True), argparse.ArgumentParser(add_help=False), argparse.ArgumentParser(add_help=False)
    for w, need in ((who, True), (half, False)):
        w.add_argument("--by", required=need, help="name of the person or agent doing this")
        w.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
        w.add_argument("--model", help="the AI model that does this, with its version")
        w.add_argument("--session", help="an ID for this AI session")
        w.add_argument("--role", choices=tuple(ROLES), help="a role this person holds")

    def cmd(name, *pos, by=who, **opt):
        p = sub.add_parser(name, parents=[by] if by else [])
        for x in pos:
            p.add_argument(*([x] if isinstance(x, str) else [x[0]]), **({} if isinstance(x, str) else x[1]))
        for k, x in opt.items():
            p.add_argument("--" + k.replace("_", "-"), **x)
    must, free, maybe = {"required": True}, {}, {"nargs": "?"}
    for x in ("lists", "kinds", "always", "ways", "todo", "status", "audit"):
        cmd(x, by=None)
    cmd("library", ("what", maybe), by=None), cmd("components", ("what", maybe), by=None)
    cmd("init", by=None, project=must), cmd("parts", "file")
    cmd("plan", ("part", maybe), by=None, theme={"type": str.upper, "choices": list(THEMES)})
    cmd("choose", "part", "what", ("kind", {"choices": ("not-applicable",)}), reason=must), cmd("approve")
    cmd("decide", "part", ("rule", {"choices": list(RULE)}), reason=must, evidence=must, until=must)
    cmd("properties", "part", by=half, out=free, sheet=free), cmd("threats", "part", by=half, out=free, sheet=free, stix=free, release=free)
    cmd("settings", "part", "released", "actual"), cmd("network", "file")
    cmd("answer", "finding", ("result", {"choices": ("fine", "problem")}), observed=must)
    cmd("test", "part", "checks", ("result", {"choices": ("pass", "fail")}), observed=must, evidence=must, where=must, approved_by=free, fixed=free)
    cmd("confirm", "part", "checks", observed=must, evidence=must, until=must)
    cmd("work", ("id", maybe), ("result", {"nargs": "?", "choices": ("pass", "fail")}), by=half, observed=free, evidence=free, where=free)
    cmd("share", out=must, poam=free), cmd("collect", application=free, models=free, agents=free, poam=free, verification=free), cmd("push", poam=must)
    cmd("next", by=None, handoffs=free), cmd("report", by=None, out=must)
    a, v = attribution.parse(ap), None
    try:
        if a.do == "kinds":
            show_ = lambda t, d: f"{t}:\n" + "\n".join(f"  {k:<18} {x}" for k, x in d.items()) + "\n"
            print("\n".join([show_("Words for device", {k: x["name"] for k, x in DEVICES.items()}), show_("Words for has", HAS), show_("Words for mounted", {k: f"{x[0]}. {x[1]}" for k, x in MOUNTED.items()}), show_("Words for network_change", CHANGES), show_("Words for checks", P.GUARDS), show_("Systems", {k: x["name"] for k, x in P.SYSTEMS.items()}), show_("Types of ISA/IEC 62443-4-2", {k: x["name"] for k, x in P.TYPES.items()}), show_("Roles", ROLES)]))
            return 0
        if a.do == "lists":
            print("\n".join(f"{k:<9} {len(x['items']):>4} checks  {x['name']}, {x['edition']} ({x['status']})" + (f". {x['note']}" if x["note"] else "") for k, x in LISTS.items()) + f"\nEMB3D       {len(PROPS)} properties  MITRE EMB3D, {EMB['release']}. Threats and mitigations are looked up at MITRE")
            return 0
        if a.do == "components":
            print(components(a.what))
            return 0
        if a.do == "library":
            w = (a.what or "").strip().replace(" ", "-")
            t = P.library(w)
            own = next((c for i, c in CHECKS.items() if c.get("name") and c.get("check") and w.upper() in (i.upper(), i.split(":", 1)[1].upper())), None)
            t = t.replace("\n- Must never happen:", f"\n- In our words: {own['check']}\n- Must never happen:", 1) if own else t
            th = next((c["theme"] for i, c in CHECKS.items() if w.upper() in (i.upper(), i.split(":", 1)[1].upper())), w.upper())
            print(t + (f"\n\nHow it is named in MITRE ATT&CK for ICS 20.2: {'; '.join(THEMES[th]['attack'])}" if THEMES.get(th, {}).get("attack") else ""))
            return 0
        if not a.db:
            raise Refused("give --db with the record of your project")
        v = Q.Record(a.db, a.do == "init")
        by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if by == "agent" and a.do in ("choose", "approve", "confirm", "decide"):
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


def show(out):
    for q in out:
        print(f"{q['id'][:8]}  {', '.join(q['checks'][:2]):<28} {q['part']}: {q['text']}" + (f"  [{q['answer']['result']}]" if q["answer"] else ""))
    print(f"{len(out)} questions. A difference is not a defect: a person who knows the device looks, then use answer. No question is no proof")
    return int(any(not q["answer"] for q in out))


def warn(v):
    bad = always(v)
    for x in bad:
        print(f"{'DECIDED' if x['decided'] else 'ALWAYS A FINDING' if x['known'] else 'NOT KNOWN':<17} {x['part']} {x['rule']}: {x['why']}" + (f". By {x['decided']['who']} until {x['decided']['until']}" if x["decided"] else ". An earlier decision ended" if x["lapsed"] else ""))
    return any(not x["decided"] for x in bad)


def act(v, a, by):
    if a.do in ("properties", "threats") and bool(a.out) == bool(a.sheet):
        raise Refused("give --out to write a sheet, or --sheet to load it")
    if a.do in ("properties", "threats") and a.sheet:
        if not a.by:
            raise Refused("--by is needed to load a sheet")
        if by == "agent":
            K.stated(by, a.model, a.session)
    if a.do == "init":
        v.setting("project", a.project)
        v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. Keep it private and backed up: it says where the plant is weak.")
    elif a.do == "parts":
        for e in parts(v, a, by):
            mine = applies(e)
            print(f"{e['id']}: " + (f"{' + '.join(e['types'])}, {len(mine)} checks in {len({c['theme'] for c in mine.values()})} themes, worst consequence {e['harm']}" + ("" if e["version"] else ". WHICH VERSION runs? Ask") + ("" if e["mounted"] else ". WHERE is it mounted? Ask") if e["device"] else "no device, it is there because one reaches it"))
        warn(v)
    elif a.do == "always":
        bad = warn(v)
        print("" if bad else "Nothing of this kind is open. What nobody listed is not seen")
        return int(bad)
    elif a.do == "decide":
        decide(v, a)
        print(f"{a.part} {a.rule}: decided by {a.by} until {a.until}. It stays in the report, and ends when something about it changes")
    elif a.do in ("choose", "approve"):
        as_safety(a, part(v, a.part) if a.do == "choose" else None, v.all("part").values())
        return P.act(v, a, by)
    elif a.do == "properties":
        got = properties(v, a, by)
        if a.out:
            print(f"{a.out}: {got} properties. People answer yes, no or unknown, and say how they know. What stands on top is asked first for this kind of device")
        else:
            c = [x for x, _ in got.values()]
            print(f"{a.part}: yes {c.count('yes')}, no {c.count('no')}, not known {c.count('unknown')}. What is not known counts as if it were there.\nThreats and mitigations at MITRE: {link(asked(v, part(v, a.part)))}\nLook them up there, or use the data file from {EMB['data']} with threats --stix")
            return int("unknown" in c)
    elif a.do == "threats":
        n, x = threats(v, a, by)
        if a.out:
            print(f"{a.out}: {n} rows. " + ("Read from the data file. Now write for each mitigation whether it is there, and who says so" if a.stix else f"It is empty. Open {link(x)}\nFill in each threat with its mitigations, ID and official name as they stand there, never from memory") + f"\n{EMB['copyright']}")
            return 0
        print("\n".join(x))
        for t, nm, ms in bare(v, part(v, a.part)):
            print(f"NO KNOWN MITIGATION  {t} {nm}. Look for {', '.join(ms) or 'none is named by MITRE'}")
        print(f"{len({r['threat'] for r in n})} threats, release {a.release}" + ("" if a.stix else ". Not compared with the data file of MITRE. Give --stix, or let a person compare five rows"))
        return int(bool(x or bare(v, part(v, a.part))))
    elif a.do == "settings":
        q, n = settings(v, a, by)
        print(f"{n} released settings compared")
        return show(q)
    elif a.do == "network":
        q, blind = network(v, a, by)
        if blind:
            print(f"Nobody looked at what these can reach: {', '.join(blind)}")
        return int(bool(show(q) or blind))
    elif a.do == "answer":
        q = P.answer(v, a, by)
        print(f"{q['part']} {q['place']}: {a.result}")
    elif a.do == "test":
        return test(v, a, by)
    elif a.do == "confirm":
        x = stands(v, part(v, a.part), pick(part(v, a.part), a.checks))
        if x:
            raise Refused(f"{a.part}: {x['why']}. This is always a finding. See decide")
        return P.act(v, a, by)
    elif a.do == "work":
        if a.id:
            work(v, a, by)
            print(f"{a.id}: {a.result}. It goes back with share")
        else:
            for x in v.all("wanted").values():
                e = v.get("part", x["part"]) if x["part"] else None
                print(f"{x['id']}  {x['skill']}  [{x['result']['result'] if x['result'] else 'test ' + e['id'] if e and x['check'] in applies(e) else 'open'}]  {x['what'][:120]}")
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
        print(f"{os.path.join(a.out, 'device-report.md')}: " + ", ".join(f"{k} {y}" for k, y in n.items() if y))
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
        if a.do in ("todo", "status"):
            warn(v)
            for e in v.all("part").values():
                if e["device"] and emb_state(v, e):
                    print(f"EMB3D  {e['id']}: {emb_state(v, e)}")
        return c
    return 0


if __name__ == "__main__":
    sys.exit(main())
