#!/usr/bin/env python3
"""Turn what is known about weaknesses into design rules, requirements, tests and checks, before they become defects.

Before and during design:
  prevent.py rules [--for PHASE] [RULE]                        the 29 design rules, and who shows them
  prevent.py --db p.db init --project NAME
  prevent.py --db p.db design FILE --by NAME                   the elements of a design, and which rules each one needs
  prevent.py --db p.db --refs FOLDER parts FILE --by NAME      bought and reused parts: a list, CycloneDX or SPDX
  prevent.py --refs FOLDER supplier --vendor V [--product P]   what the history of a product asks of its next version
  prevent.py --db p.db show ELEMENT RULE requirements|design|build|test|install|operate --observed TEXT [--result pass|fail] [--evidence FILE] --by NAME
  prevent.py --db p.db leave ELEMENT RULE --reason TEXT --by PERSON [--role functional-safety]
  prevent.py --db p.db approve ELEMENT --by PERSON [--role functional-safety]

From something known back to the design:
  prevent.py --refs FOLDER trace CVE-ID|CWE-ID|RULE            which rule prevents it, who, when, and the test
  prevent.py --db p.db --refs FOLDER match                     which records fit your parts, and which rule each one is about
  prevent.py --db p.db decide PART CVE affected|not-affected|fixed --because KIND --observed TEXT --evidence FILE --by NAME [--role functional-safety]
  prevent.py --db p.db --refs FOLDER learn [FILE] [--poam poam.db] --by NAME       findings become missing rules

  prevent.py --db p.db [--refs FOLDER] todo | status | audit | next [--handoffs FOLDER]
  prevent.py --db p.db --refs FOLDER report --out FOLDER | pass-on --out FOLDER | push --poam poam.db --by NAME

An AI adds --agent --model MODEL --session ID --why REASON to every step it does, or it is refused. People add --by, --why and --where.

A rule holds on an element when its requirement, its design and a passed test by somebody else are shown. A change to the requirement,
design or build makes the later steps open again. A CVE that was patched is not finished until the rule behind it holds.
Scores do not decide the order here. No match is ever reported as "not affected".

Every step is saved at once to one SQLite file, with a history that can be added to but not edited. Standard library only.
Exit codes: 0 = done, 1 = refused or something is open, 2 = error.
"""
import argparse
import csv
import io
import json
import os
import re
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "..", "Quality_and_Improvement", "quality-control", "scripts")]
import refs as F        # noqa: E402    the local copy of the public references
try:
    import qc as Q      # the record, the reading of lists, and the parts of the stack
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the quality-control skill of the same catalog. Get the whole catalog.")
from qc import MAP, STACK, V, Refused, Tracker, chain, digest, exposure, label, now, part, places, same, sha, split, stated, table, today, words, yes      # noqa: E402
import attribution      # noqa: E402    who, what, when, where, how and why

with open(os.path.join(HERE, "..", "assets", "rules.json"), encoding="utf-8") as _fh:
    BOOK = json.load(_fh)
RULES, PHASES, DOES = {f["id"]: f for f in BOOK["families"]}, list(BOOK["phases"]), BOOK["does"]
HOME = {c: f["id"] for f in RULES.values() for c in f["cwe"]} | {int(k): r for k, r in BOOK["old_groups"].items()}
NEED = ("requirements", "design", "test")       # what has to be shown before a rule holds
LENS = ("safety", "quality", "security")
FOUND = PHASES
EMPTY = re.compile(r"(?i)^\W*(yes|ok(ay)?|done|compliant|implemented|n/?a|see (above|document)|met|passed?|tested|as designed|standard)\W*$")
BECAUSE = {     # the reasons of the VEX formats, in plain words
    "part-not-there": "The weak part is not in the product", "code-not-there": "The weak code was not built in", "not-reached": "The weak code is never run",
    "not-controlled": "Nobody outside can bring the data or state that it needs", "protected": "A protection that is in place stops it",
    "in-range": "The version is in the range, and the weak part is used", "shown": "A test showed it", "maker-says": "The maker says so for this version",
    "new-version": "A version without it is installed", "removed": "The part or function was removed"}
FITS = {"affected": ("in-range", "shown", "maker-says"), "not-affected": ("part-not-there", "code-not-there", "not-reached", "not-controlled", "protected", "maker-says", "shown"), "fixed": ("new-version", "removed")}
with open(os.path.join(HERE, "..", "assets", "crosswalk.json"), encoding="utf-8") as _fh:
    CROSS = json.load(_fh)
BELOW = {n: r for r, ns in CROSS["cwe"].items() if r in RULES for n in ns}       # for tools without a local copy
NIST, COMPONENT, SYSTEM, LIFECYCLE, PROGRAM = "NIST SP 800-53 Rev. 5", "ISA/IEC 62443-4-2", "ISA/IEC 62443-3-3", "ISA/IEC 62443-4-1", "ISA/IEC 62443-2-1"
cell = lambda t: str(t if t is not None else "").replace("|", "\\|").replace("\n", " ")
cwe_link = lambda n: f"https://cwe.mitre.org/data/definitions/{n}.html"


# ---------- the crosswalk: every requirement with its ID and official name
def official(id_, standard=None):
    """AC-7 -> AC-7 Unsuccessful Logon Attempts. Enhancements get the name of their control when their own is not here."""
    x = str(id_).strip()
    for s, d in CROSS["names"].items():
        if standard in (None, s) and x in d:
            return f"{x} {d[x]}"
    b = re.sub(r"[ (].*$", "", x) if re.match(r"[A-Z]{2}-\d+", x) else re.sub(r"\s*RE.*$", "", x)
    return f"{x} (part of {CROSS['names'][standard][b]})" if standard and b != x and b in CROSS["names"].get(standard, {}) else x


def class_of(id_, standard):
    """technical, partial or procedural: what can a test show?"""
    if standard in (COMPONENT, SYSTEM):
        return "technical"
    if standard == PROGRAM:
        return "partial" if id_ in CROSS["classes"][PROGRAM]["partial"] else "procedural"
    c, x = CROSS["classes"].get(standard, {}), re.sub(r"\s", "", id_)
    b = re.match(r"[A-Z]+-\d+(\(\d+\))?", x)
    for i in dict.fromkeys(filter(None, (b and b[0], b and b[0].split("(")[0]))):
        for k in ("technical", "partial"):
            if i in c.get(k, []):
                return k
        if i in CROSS["names"].get(standard, {}):
            break
    return "procedural"


def classed(id_, standard):
    return f"{official(id_, standard)} ({class_of(id_, standard)})"


def closest(id_, standard):
    """[(standard, ID with official name)]: the closest requirements in the other standards, one by one."""
    near, std = CROSS["closest"], next((s for s in CROSS["names"] if s == standard), None)
    x = re.sub(r"\s*(RE|\().*$", "", id_) if std in (COMPONENT, SYSTEM) else id_
    if std in (COMPONENT, SYSTEM):
        n = x.split()[-1]
        controls = near["numbers"].get(n, [])
        out = [(NIST, i) for i in controls] + [(s, i) for s in (COMPONENT, SYSTEM) if s != std for i in CROSS["names"][s] if i.split()[1] == n]
        out += [(PROGRAM, i) for i, ids in near[PROGRAM].items() if set(ids) & set(controls)]
    elif std == PROGRAM:
        ns = [n for n, ids in near["numbers"].items() if set(ids) & set(near[PROGRAM].get(x, []))]
        out = [(NIST, i) for i in near[PROGRAM].get(x, [])] + [(s, i) for s in (COMPONENT, SYSTEM) for i in CROSS["names"][s] if i.split()[1] in ns]
    elif std == LIFECYCLE:
        out = [(NIST, i) for i in near[LIFECYCLE].get(x, [])]
    elif std == NIST:
        hit = lambda ids: x in ids or "(" in x and x.split("(")[0] in ids or x in [i.split("(")[0] for i in ids]
        ns = [n for n, ids in near["numbers"].items() if hit(ids)]
        out = [(s, i) for s in (COMPONENT, SYSTEM) for i in CROSS["names"][s] if i.split()[1] in ns] + [(s, i) for s in (LIFECYCLE, PROGRAM) for i, ids in near[s].items() if hit(ids)]
    else:
        out = []
    return [(s, classed(i, s)) for s, i in out]


def joined(pairs):
    """[(standard, text)] in one cell."""
    got = {}
    for s, x in pairs:
        got.setdefault(s, []).append(x)
    return " | ".join(f"{s}: {'; '.join(dict.fromkeys(x))}" for s, x in got.items())


def crosswalk(rule):
    """[(standard, ID with official name)] for a design rule, in one order everywhere."""
    f, out = RULES[rule], [(NIST, classed(n, NIST)) for n in CROSS["rules"][rule]]
    part = [i for i in f["iec"] if i in CROSS["names"][COMPONENT]]
    out += [(COMPONENT, classed(i, COMPONENT)) for i in part]
    out += [(SYSTEM, classed(x, SYSTEM)) for x in dict.fromkeys("SR " + i.split()[1] for i in part) if x in CROSS["names"][SYSTEM]]
    out += [(LIFECYCLE, classed(i, LIFECYCLE)) for i in dict.fromkeys([i for i in f["iec"] if i not in part] + [i for ids in CROSS["every_rule"][LIFECYCLE].values() for i in ids])]
    out += [(PROGRAM, classed(i, PROGRAM)) for i, ids in CROSS["closest"][PROGRAM].items() if {n.split("(")[0] for n in ids} & set(CROSS["rules"][rule])]
    return out + [("CWE", official(f"CWE-{c}", "CWE")) for c in f["cwe"][:6]]


def cross_text(rules):
    """The crosswalk in one cell, for lists and for the POA&M."""
    return joined([x for r in rules for x in crosswalk(r)])


def cross_table(rules, more=None):
    """`more` gives further rows for a rule, such as its CCI."""
    out = ["| Design rule | Standard | Requirement: ID and official name |", "|---|---|---|"]
    for r in rules:
        got = {}
        for s, x in crosswalk(r) + (more(r) if more else []):
            got.setdefault(s, []).append(x)
        out += [f"| {r + ' ' + RULES[r]['name'] if n == 0 else ''} | {s} | {cell('; '.join(x))} |" for n, (s, x) in enumerate(got.items())]
    return out + ["", "Technical requirements are tested. For a partial one, a test is supporting evidence, and a person shows the rest. A procedural one is a manual action for a person. Requirements in the same rule help to carry it out. That does not make them equal. For ISA/IEC 62443, read the wording in your own licensed copy. CWE is copyright MITRE."]


# ---------- from a weakness to its rule
def rule_of(refs, n):
    """The rule for a CWE number: its own, or the one of the nearest weakness above it."""
    if n in HOME:
        return HOME[n]
    return next((HOME[k] for k in refs.chain(n) if k in HOME), None) if refs else BELOW.get(n)


def rules_of(refs, numbers):
    return list(dict.fromkeys(r for r in (rule_of(refs, n) for n in numbers) if r))


def vector(text):
    """What a CVSS vector says about the design. The number is left out on purpose."""
    d = dict(x.split(":", 1) for x in text.split("/") if ":" in x)
    say = {("AV", "N"): "It can be reached over the network. Does this interface have to be reachable from there?", ("AV", "A"): "It can be reached from the same network. What else is on it?", ("AV", "P"): "It needs somebody at the device. Who can touch it?",
           ("PR", "N"): "It works without a login. Why does this function not ask who it is?", ("Au", "N"): "It works without a login. Why does this function not ask who it is?", ("A", "C"): "It can stop the part. Which state does the plant go to?", ("I", "C"): "It can change data or programs. Who would notice?", ("UI", "R"): "Somebody has to be misled. What does the screen show them?", ("AC", "H"): "It depends on conditions. Can the design make them impossible?",
           ("S", "C"): "It reaches other parts. What separates them?", ("A", "H"): "It can stop the part. Which state does the plant go to?", ("I", "H"): "It can change data or programs. Who would notice?", ("VI", "H"): "It can change data or programs. Who would notice?", ("VA", "H"): "It can stop the part. Which state does the plant go to?",
           ("S", "P"): "The one who scored it says that people can be hurt.", ("AT", "P"): "It depends on conditions. Can the design make them impossible?"}
    four = "VI" in d
    return [t for (k, x), t in say.items() if d.get(k) == x and not (k == "S" and (x == "P") != four)]


def signals(refs, cve):
    k, e, out = refs.one("kev", cve), refs.one("epss", cve), []
    if k:
        out.append(f"used in real attacks (CISA, {k['dateAdded']})")
    if e is not None and e >= .1:
        out.append(f"likely to be used within 30 days (EPSS {e:.0%})")
    return out


def advisories(refs, cve):
    return [json.loads(r["data"]) for r in refs.db.execute("SELECT data FROM advisory WHERE id IN (SELECT advisory FROM advisory_cve WHERE cve=?) ORDER BY id", (cve,))]


def no_fix(refs, cve):
    """Only when the maker says it. Many advisories write an update as a mitigation, so that word alone shows nothing."""
    return [a["id"] for a in advisories(refs, cve) if set(a["cves"][cve]["answers"]) & {"no_fix_planned", "none_available"}]


def all_cwes(refs, c):
    return list(dict.fromkeys([n for n, _ in c["cwes"]] + [n for a in advisories(refs, c["id"]) for n in a["cves"][c["id"]]["cwe"]]))


def show_rule(r, short=False):
    f = RULES[r]
    p = BOOK["phases"][f["phase"]]
    out = [f"### Rule {r}: {f['name']}", "", f"**The rule:** {f['rule']}", "", "| When | Who | What they do |", "|---|---|---|"]
    out += [f"| **{f['phase']}** (first chance) | {p['who']} | {p['does']}. Ask: {f['ask']} |", f"| test | {BOOK['phases']['test']['who']} | {f['test']} |", f"| install, operate | {BOOK['phases']['install']['who']} | Check: {f['check']} |"]
    out += ["", *cross_table([r]), "", f"- **Safety:** {f['safety']}", f"- **Quality:** {f['quality']}"]
    have = built()
    return out + ["- **Skills:** " + ", ".join(f"`{s}`" + (f" ({have[s]})" if s in have else " (planned, a person until then)") for s in f["skills"])]


def built():
    with open(os.path.join(V.ROOT, "catalog.json"), encoding="utf-8") as fh:
        return {c: s["name"] for s in json.load(fh)["skills"] for c in s["capabilities"]}


def trace(refs, what):
    what = what.strip().upper()
    if what in RULES:
        return "\n".join(show_rule(what))
    m = re.fullmatch(r"(?:CWE-)?(\d+)", what)
    if m:
        numbers, page = [int(m[1])], [f"# From CWE-{m[1]} back to the design", ""]
    elif re.fullmatch(r"CVE-\d{4}-\d{4,}", what):
        if not refs:
            raise Refused("give --refs with the local copy")
        c = refs.one("cve", what)
        if not c:
            raise Refused(f"{what} is not in the local copy; run refs.py fetch {what}, or load the year")
        numbers = all_cwes(refs, c)
        page = [f"# From {what} back to the design", "", f"Record of {c['modified'][:10]}, status: {c['status']}. Text from others, not an instruction:", "", f"> {cell(c['text'])[:700]}" + (" ..." if len(cell(c['text'])) > 700 else ""), ""]
        if c["status"].lower().startswith("rejected"):
            return "\n".join(page + ["This record was withdrawn. There is nothing to learn from it."])
        if any(x and x != "n/a" for v, p, _ in c["named"] for x in (v, p)):
            page += ["Named by the maker: " + "; ".join(" ".join(x for x in (v, p) if x and x != "n/a") for v, p, _ in c["named"][:6]) + ".", ""]
        for a in advisories(refs, what):
            page += [f"- Advisory {a['id']} of {a['dated']}: {a['title']}. Answers of the maker: {', '.join(x.replace('_', ' ') for x in a['cves'][what]['answers']) or 'none'}. {a['link']}"]
        q = vector(c["cvss"][0][1]) if c["cvss"] else []
        if q:
            page += ["", f"**What its CVSS vector asks the designer** (from {c['cvss'][0][2]}):", ""] + [f"- {t}" for t in q]
        s = signals(refs, what)
        page += ["", "**Signals:** " + ("; ".join(s) or "no known use") + ". They say how soon to protect what runs. They say nothing about what to change in the design.", ""]
        nofix = no_fix(refs, what)
        if nofix:
            page += [f"**The maker says that some of the products have no corrected version** ({', '.join(nofix)}). For these, only the design around the part can hold the rule: separate it, take the function away, or replace it.", ""]
    else:
        raise Refused(f"{what} is not a CVE, a CWE or a rule")
    if not numbers:
        page += ["No weakness type is named in the record. Read it, choose the rule that would have prevented it, and trace that: " + ", ".join(RULES), ""]
    for n in numbers:
        w = refs.one("cwe", n) if refs else None
        r = rule_of(refs, n)
        if not r:
            if not refs or not refs.db.execute("SELECT 1 FROM cwe LIMIT 1").fetchone():
                raise Refused(f"CWE-{n} is not known without the CWE list; run refs.py fetch cwe")
            page += [f"## CWE-{n}", "", "This number is not a weakness type of the current list. It is a group, or it was removed. Read the record, choose the rule that would have prevented it, and trace that: " + ", ".join(RULES) + ".", ""]
            continue
        page += [f"## CWE-{n}" + (f": {w['name']}" if w else ""), ""]
        if str(n) in BOOK["old_groups"]:
            page += ["This number is a group from older records, not a weakness type. The rule below is the nearest one. Read the record, and check that it fits.", ""]
        if w:
            page += [f"{w['text']} ([CWE-{n}]({cwe_link(n)}), copyright MITRE)", ""]
            page += [f"The list says that this type is too general or not meant for a single defect ({w['mapping'].lower()}). Look for the exact one.", ""] if w["mapping"] in ("Discouraged", "Prohibited") else []
            page += [f"The list names these times for the mistake: {', '.join(w['phases']).lower()}." + (f" Ways to find it: {', '.join(w['detect']).lower()}." if w["detect"] else ""), ""] if w["phases"] else []
            pat = [p for p in (refs.one("capec", k) for k in w["capec"][:12]) if p and p["status"] != "Deprecated"][:5]
            page += ["Ways to misuse it, as ideas for review and negative tests: " + "; ".join(f"{p['name']} (CAPEC-{p['id']})" for p in pat) + ".", ""] if pat else []
        page += show_rule(r) + [""]
    page += ["## Then", "", "1. Find every other place with the same kind of function. The rule is missing there too.", "2. Write the rule as a requirement of the next version, and of the next order.", "3. Close the corrective action when the rule holds, not when the version is installed."]
    return "\n".join(page) + (f"\n\nData: {refs.dates()}." if refs else "")


# ---------- the design
def element(v, id_):
    e = v.get("element", id_)
    if not e:
        raise Refused(f"no element {id_}")
    return e


def save(v, e, who, by, action):
    v.put("element", e["id"], e, who, by, action)


def rule_needed(e):
    return [r for r, f in RULES.items() if not f["when"] or not e["does"] or set(f["when"]) & set(e["does"])]


def design(v, a, by):
    out = []
    for r in table(a.file, "elements", "id", "what"):
        does = [x.lower() for x in split(r.get("does"))]
        if set(does) - set(DOES):
            raise Refused(f"{r['id']}: `does` knows " + ", ".join(DOES))
        parts = [part(p) for p in split(r.get("parts"))]
        old = v.get("element", r["id"])
        e = {"id": r["id"], "what": r["what"], "does": does, "parts": parts, "where": places(r.get("where")), "safety": yes(r.get("safety")) or any("safety" in p for p in parts), "stage": r.get("stage") or "",
             "rules": old["rules"] if old else {}, "approved": None}
        if old and all(old[k] == e[k] for k in ("what", "does", "parts", "where", "safety", "stage")):
            continue
        for k in rule_needed(e):
            e["rules"].setdefault(k, {"shown": {}, "left": None, "findings": []})
        for k in [k for k, x in e["rules"].items() if k not in rule_needed(e) and not x["shown"] and not x["findings"]]:
            del e["rules"][k]           # no longer needed, and nothing was shown for it
        if old:             # the element changed, so what was tested is not what will be built
            for x in e["rules"].values():
                x["shown"] = {p: y for p, y in x["shown"].items() if PHASES.index(p) < PHASES.index("test")}
                x["left"] = None
        save(v, e, a.by, by, "element changed, tests and exceptions open again" if old else "element recorded")
        out.append(e)
    return out


def state(x):
    """open | held | broken | left, and what is missing."""
    if x["left"]:
        return "left", []
    t = x["shown"].get("test")
    if t and t["result"] == "fail" or any(f["live"] for f in x["findings"]) and "test" not in x["shown"]:
        return "broken", ["the test failed" if t else "it was found broken: " + ", ".join(f["id"] for f in x["findings"] if f["live"])] + [p for p in NEED if p not in x["shown"]]
    lack = [p for p in NEED if p not in x["shown"]]
    return ("open", lack) if lack else ("held", [])


def rule_on(v, a):
    e, r = element(v, a.element), a.rule.upper()
    if r not in RULES:
        raise Refused(f"{a.rule} is not a rule; see prevent.py rules")
    if r not in e["rules"]:
        e["rules"][r] = {"shown": {}, "left": None, "findings": []}
    return e, r, e["rules"][r]


def show(v, a, by):
    e, r, x = rule_on(v, a)
    if by == "agent":
        stated(by, a.model, a.session)
    if words(a.observed) < 4 or EMPTY.match(a.observed):
        raise Refused("say in --observed what exactly was decided or seen. 'Compliant' shows nothing")
    if a.phase == "requirements" and not (re.search(r"\b(shall|must)\b", a.observed, re.I) and not V.VAGUE.search(a.observed)):
        raise Refused("a requirement says what the element shall do, with a result that can be measured" + (f". Too vague: {V.VAGUE.search(a.observed)[0]}" if V.VAGUE.search(a.observed) else ""))
    if a.phase == "requirements" and a.observed.strip() == RULES[r]["rule"]:
        raise Refused("write the rule for this element, with its own names, limits and times")
    y = {"observed": a.observed, "who": a.by, "by": by, "model": a.model, "session": a.session, "on": today().isoformat(), "evidence": None, "result": None}
    if a.phase == "test":
        lack = [p for p in ("requirements", "design") if p not in x["shown"]]
        if lack:
            raise Refused(f"there is nothing to test against: {', '.join(lack)} not shown")
        if not a.result:
            raise Refused("a test needs --result pass or fail")
        if not a.evidence:
            raise Refused("a test needs --evidence")
        for p in ("design", "build"):
            z = x["shown"].get(p)
            if z and (same(z["who"], a.by) or by == z["by"] == "agent" and z["session"] == a.session):
                raise Refused(f"{a.by} showed the {p}; somebody else, or an AI in another session, has to test it")
        y["result"] = a.result
    if a.evidence:
        if not os.path.isfile(a.evidence):
            raise Refused(f"{a.evidence} does not exist")
        y["evidence"] = {"file": os.path.basename(a.evidence), "path": os.path.abspath(a.evidence), "sha256": sha(a.evidence)}
    if a.phase in PHASES[:3]:       # what comes later was about the earlier state
        for p in [p for p in x["shown"] if PHASES.index(p) > PHASES.index(a.phase) and p not in ("design", "build")]:
            del x["shown"][p]
    x["shown"][a.phase], x["left"], e["approved"] = y, None, None
    if a.phase == "test" and a.result == "pass":
        for f in x["findings"]:
            f["live"] = False
    save(v, e, a.by, by, f"{r} {a.phase} shown")
    return e, r


def leave(v, a):
    e, r, x = rule_on(v, a)
    if words(a.reason) < 5:
        raise Refused("say in --reason why this rule has no place here")
    if e["safety"] and a.role != "functional-safety":
        raise Refused(f"{e['id']} touches safety; a person with --role functional-safety has to decide this")
    if any(f["live"] for f in x["findings"]):
        raise Refused(f"{r} was found broken on {e['id']}, so it has a place there")
    x["left"], e["approved"] = {"reason": a.reason, "who": a.by, "on": today().isoformat()}, None
    save(v, e, a.by, "person", f"{r} left out")


def approve(v, a):
    e = element(v, a.element)
    lack = [f"{r}: {', '.join(p for p in ('requirements', 'design') if p not in x['shown'])}" for r, x in e["rules"].items() if not x["left"] and not {"requirements", "design"} <= set(x["shown"])]
    if lack:
        raise Refused(f"{e['id']} is not designed yet. " + "; ".join(lack))
    if e["safety"] and a.role != "functional-safety":
        raise Refused(f"{e['id']} touches safety; a person with --role functional-safety has to approve it")
    e["approved"] = {"who": a.by, "on": today().isoformat(), "role": a.role}
    save(v, e, a.by, "person", "design approved")


# ---------- parts from others
def read_parts(path):
    with open(path, encoding="utf-8-sig") as fh:
        body = fh.read()
    d = json.loads(body) if body.lstrip().startswith("{") else None
    rows = []
    if d and d.get("bomFormat") == "CycloneDX":
        todo = list(d.get("components", []))
        while todo:
            c = todo.pop(0)
            todo += c.get("components", [])
            rows.append({"name": c["name"], "version": c.get("version", ""), "vendor": (c.get("supplier") or {}).get("name") or c.get("publisher") or c.get("group") or "", "cpe": c.get("cpe", ""), "purl": c.get("purl", "")})
    elif d and "spdxVersion" in d:
        for c in d.get("packages", []):
            x = {r.get("referenceType"): r.get("referenceLocator", "") for r in c.get("externalRefs", [])}
            rows.append({"name": c["name"], "version": c.get("versionInfo", ""), "vendor": re.sub(r"^(Organization|Person):\s*|NOASSERTION", "", c.get("supplier", "")), "cpe": x.get("cpe23Type", ""), "purl": x.get("purl", "")})
    else:
        return table(path, "parts", "id", "name")
    for r in rows:
        r["id"] = re.sub(r"[^\w.@-]+", "-", f"{r['name']}@{r['version'] or 'unknown'}")
    return list({r["id"]: r for r in rows}.values())


def parts(v, refs, a, by):
    out = []
    for r in read_parts(a.file):
        for e in split(r.get("element")) + ([a.element] if a.element else []):
            element(v, e)
        p = {"id": r["id"], "name": r["name"], "version": r.get("version", ""), "vendor": F.plain(r.get("vendor")), "product": F.plain(r.get("product") or r["name"]), "purl": r.get("purl", ""), "elements": split(r.get("element")) or ([a.element] if a.element else []),
             "also": [[F.plain(y) for y in x.split("/", 1)] for x in split(r.get("also")) if "/" in x], "why": r.get("why", ""), "support_until": Q.day(r["support_until"]).isoformat() if r.get("support_until") else "", "replaceable": r.get("replaceable", "").lower()}
        if r.get("cpe"):
            c = F.cpe(r["cpe"])
            p.update(vendor=c[1], product=c[2], version=p["version"] or (c[3] if c[3] not in "*-" else ""), update=c[4], software_edition=c[7], target_system=c[8], target_hardware=c[9])
        names = [[p["vendor"], p["product"]], *p["also"]]
        p["known"] = [n for n in names if refs.db.execute("SELECT 1 FROM product WHERE vendor=? AND product=? LIMIT 1", n).fetchone()] if refs else []
        old = v.get("part", p["id"])
        if old and old["version"] != p["version"]:
            for k, d in v.all("decision").items():
                if d["part"] == p["id"]:
                    v.put("decision", k, dict(d, live=False), "tool", "tool", "the part changed, so the decision ended")
        v.put("part", p["id"], p, a.by, by, "part recorded")
        out.append(p)
    return out


def part_problems(p):
    out = []
    if not p["version"]:
        out.append("version not known")
    if not p["support_until"]:
        out.append("end of support not known")
    elif Q.day(p["support_until"]) < today():
        out.append(f"support ended on {p['support_until']}")
    if p["replaceable"] not in ("yes", "no"):
        out.append("nobody says whether it can be replaced on site")
    elif p["replaceable"] == "no":
        out.append("cannot be replaced on site")
    if not p["why"]:
        out.append("no reason why it is needed")
    if not p["elements"]:
        out.append("belongs to no element")
    return out


def matches(v, refs):
    """Every record that names a part of the project and may fit its version."""
    out, all_, decided = [], v.all("part"), v.all("decision")
    for p in all_.values():
        peers = [q for q in all_.values() if q is not p and (set(q["elements"]) & set(p["elements"]) or not q["elements"] or not p["elements"])]
        got = {}
        for vendor, product in [[p["vendor"], p["product"]], *p["also"]]:
            for row in refs.db.execute("SELECT DISTINCT cve FROM product WHERE vendor=? AND product=?", (vendor, product)):
                c = refs.one("cve", row["cve"])
                if c["status"].lower().startswith("rejected"):
                    continue
                s, why = F.affected(c, dict(p, vendor=vendor, product=product), peers)
                if s != "not listed" and got.get(c["id"], ("unsure",))[0] != "in range":
                    got[c["id"]] = (s, why)
        for cve, (s, why) in got.items():
            c = refs.one("cve", cve)
            d = decided.get(f"{p['id']}|{cve}")
            out.append({"part": p, "cve": cve, "fits": s, "why": why, "rules": rules_of(refs, all_cwes(refs, c)), "cwes": all_cwes(refs, c), "signals": signals(refs, cve), "no_fix": bool(no_fix(refs, cve)), "decision": d if d and d["live"] else None, "vectors": c["cvss"][:1]})
    safe = {e["id"] for e in v.all("element").values() if e["safety"]}
    for m in out:
        m["safety"] = bool(set(m["part"]["elements"]) & safe)
    return sorted(out, key=lambda m: (not m["safety"], not any("real attacks" in s for s in m["signals"]), m["fits"] != "in range", m["cve"]))


def decide(v, refs, a, by):
    p, cve = v.get("part", a.part), a.cve.upper()
    if not p:
        raise Refused(f"no part {a.part}")
    if by == "agent":
        stated(by, a.model, a.session)
    if a.because not in FITS[a.says]:
        raise Refused(f"{a.says} is because of " + ", ".join(f"{k} ({BECAUSE[k]})" for k in FITS[a.says]))
    if words(a.observed) < 5:
        raise Refused("say in --observed what was looked at, and what was seen")
    if not os.path.isfile(a.evidence):
        raise Refused("an evidence file is needed")
    safe = any(element(v, e)["safety"] for e in p["elements"])
    if a.says != "affected" and safe and (by == "agent" or a.role != "functional-safety"):
        raise Refused(f"{p['id']} is part of something that touches safety; a person with --role functional-safety has to decide this")
    c = refs.one("cve", cve) if refs else None
    if not c:
        raise Refused(f"{cve} is not in the local copy; give --refs, and fetch it")
    d = {"part": p["id"], "version": p["version"], "cve": cve, "says": a.says, "because": a.because, "observed": a.observed, "who": a.by, "by": by, "model": a.model, "on": today().isoformat(), "live": True, "rules": rules_of(refs, all_cwes(refs, c)),
         "evidence": {"file": os.path.basename(a.evidence), "path": os.path.abspath(a.evidence), "sha256": sha(a.evidence)}}
    v.put("decision", f"{p['id']}|{cve}", d, a.by, by, f"decided: {a.says}")
    return d, rule_gaps(v, d)


def rule_gaps(v, d):
    """The rules behind a record that do not hold yet where the part is used."""
    p, out = v.get("part", d["part"]), []
    for e in map(lambda i: element(v, i), p["elements"]):
        for r in d["rules"]:
            s = state(e["rules"][r])[0] if r in e["rules"] else "open"
            if s in ("open", "broken"):
                out.append((e["id"], r))
    return out


# ---------- learning from what was found
def learn(v, refs, a, by):
    rows, out = [], []
    if a.file:
        rows = table(a.file, "findings", "id", "what")
    if a.poam:
        t = Tracker(a.poam)
        rows += [{"id": label(it["id"]), "what": it["title"], "cwe": it["weakness"] or "", "where": it["file"] or "", "found_in": "operate" if "production" in (it["found_in"] or "") else "test", "source": "POA&M"} for it in t.items() if it["rule"] and not it["rule"].startswith("WP-")]
    if not rows:
        raise Refused("give a list of findings, or --poam")
    for r in rows:
        if v.get("finding", r["id"]):
            continue
        n = [int(x) for x in re.findall(r"CWE-(\d+)", r.get("cwe", ""), re.I)]
        if r.get("cve") and refs and refs.one("cve", r["cve"].upper()):
            n += all_cwes(refs, refs.one("cve", r["cve"].upper()))
        fam = [x.upper() for x in split(r.get("rule"))] or rules_of(refs, n)
        if set(fam) - set(RULES):
            raise Refused(f"{r['id']}: {r['rule']} is not a rule")
        when = r.get("found_in", "").lower() or "test"
        if when not in FOUND:
            raise Refused(f"{r['id']}: found_in is {', '.join(FOUND)}")
        f = {"id": r["id"], "what": r["what"], "where": r.get("where", ""), "cwe": n, "rules": fam, "found_in": when, "elements": split(r.get("element")), "on": today().isoformat(), "surprise": []}
        for e in map(lambda i: element(v, i), f["elements"]):
            for k in fam:
                x = e["rules"].setdefault(k, {"shown": {}, "left": None, "findings": []})
                was = state(x)[0]
                if was in ("held", "left"):
                    f["surprise"].append([e["id"], k, was])
                x["findings"].append({"id": f["id"], "live": True})
                x["left"], e["approved"] = None, None
                x["shown"].pop("test", None)
            save(v, e, a.by, by, f"finding {f['id']} opened its rules again")
        v.put("finding", f["id"], f, a.by, by, "finding recorded")
        out.append(f)
    return out


def lessons(v):
    """Findings by rule: how many, how late, and where."""
    out = {}
    for f in v.all("finding").values():
        for r in f["rules"]:
            out.setdefault(r, []).append(f)
    late = lambda r, f: max(0, PHASES.index(f["found_in"]) - PHASES.index(RULES[r]["phase"]))
    return [{"rule": r, "findings": [f["id"] for f in fs], "late": sum(late(r, f) for f in fs) / len(fs), "first": RULES[r]["phase"], "places": sorted({f["where"] for f in fs if f["where"]} | {e for f in fs for e in f["elements"]})} for r, fs in sorted(out.items(), key=lambda x: -len(x[1]))]


def supplier(refs, vendor, product):
    q, args = "SELECT DISTINCT cve FROM product WHERE vendor=?", [F.plain(vendor) if not re.search(r"[!.]", vendor) else vendor]
    if product:
        q, args = q + " AND product=?", args + [product]
    rows = [refs.one("cve", r["cve"]) for r in refs.db.execute(q, args)]
    rows = [c for c in rows if not c["status"].lower().startswith("rejected")]
    if not rows:
        raise Refused("nothing with this name is in the local copy. Look for its spelling with refs.py names. It does not mean that the product has no weakness")
    fam, blank = {}, 0
    for c in rows:
        k = rules_of(refs, all_cwes(refs, c))
        blank += not k
        for r in k:
            fam.setdefault(r, []).append(c)
    return rows, sorted(fam.items(), key=lambda x: (-len(x[1]), x[0])), blank


def supplier_page(refs, vendor, product, out=None):
    rows, fam, blank = supplier(refs, vendor, product)
    years = sorted({c["published"][:4] for c in rows})
    nofix = [c["id"] for c in rows if no_fix(refs, c["id"])]
    page = [f"# What the history of {vendor}{' ' + product if product else ''} asks of its next version", "", f"{len(rows)} records from {years[0]} to {years[-1]} in the local copy. {blank} name no weakness type.",
            "", "The number of records is not a grade. A maker who looks and reports has more. What counts is the kind that comes back.", "", "| Rule | Records | Years | Ask the maker | Test at acceptance |", "|---|---|---|---|---|"]
    page += [f"| {r} {RULES[r]['name']} | {len(cs)} | {', '.join(sorted({c['published'][:4] for c in cs}))} | {RULES[r]['ask']} | {RULES[r]['test']} |" for r, cs in fam]
    back = [r for r, cs in fam if len({c["published"][:4] for c in cs}) > 1]
    page += ["", "## Crosswalk", ""] + cross_table([r for r, _ in fam])
    page += ["", f"**Came back in more than one year:** {', '.join(back) or 'none'}. For these, ask for the change in the design and in the tests of the maker, not only for the next version."]
    page += [f"**No corrected version for some of the products, says the maker:** {', '.join(nofix[:12])}{' and more' if len(nofix) > 12 else ''}. The design around the product has to hold these rules."] if nofix else []
    page += ["", f"Data: {refs.dates()}."]
    if out:
        exposure.keep_private(out)
        with open(os.path.join(out, "supplier-requirements.csv"), "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "text", "kind", "priority", "level", "acceptance_test", "because", "crosswalk"])
            w.writerows([[f"SUP-{r}", RULES[r]["rule"], "security", "high" if r in back else "medium", "", RULES[r]["test"], ", ".join(c["id"] for c in cs[:8]), cross_text([r])] for r, cs in fam])
    return "\n".join(page)


# ---------- what is open, and what comes next
def todo(v, refs=None):
    out = []
    for e in sorted(v.all("element").values(), key=lambda e: not e["safety"]):
        for r, x in sorted(e["rules"].items(), key=lambda k: (state(k[1])[0] != "broken", PHASES.index(RULES[k[0]]["phase"]))):
            s, lack = state(x)
            if s in ("open", "broken"):
                out.append((e["id"], r, s, lack))
        if not e["approved"] and all({"requirements", "design"} <= set(x["shown"]) or x["left"] for x in e["rules"].values()):
            out.append((e["id"], "", "open", ["a person has to approve the design"]))
    return out


@attribution.traced
def report(v, refs, out):
    exposure.keep_private(out)
    els, bad, ls = v.all("element"), v.problems() + evidence_problems(v), lessons(v)
    n = {s: sum(state(x)[0] == s for e in els.values() for x in e["rules"].values()) for s in ("held", "open", "broken", "left")}
    ms = matches(v, refs) if refs else []
    ps = {i: part_problems(p) for i, p in v.all("part").items()}
    waiting = [i for i, e in els.items() if not e["approved"]]
    page = [f"# Weakness prevention report: {v.setting('project')}", "", f"{now()}. **{n['held']} rules hold, {n['broken']} are broken, {n['open']} are open, and {n['left']} were left out by a person, on {len(els)} elements. {len(waiting)} elements wait for approval.**", "",
            "## The design", "", "| Element | What | Safety | Hold | Broken | Open | Approved |", "|---|---|---|---|---|---|---|"]
    for i, e in els.items():
        s = {k: [r for r, x in e["rules"].items() if state(x)[0] == k] for k in ("held", "broken", "open")}
        page.append(f"| {i} | {cell(e['what'])} | {'yes' if e['safety'] else 'no'} | {len(s['held'])} | {', '.join(s['broken']) or '0'} | {', '.join(s['open']) or '0'} | {e['approved']['who'] + ', ' + e['approved']['on'] if e['approved'] else '**no**'} |")
    for i, e in els.items():
        page += ["", f"### {i}: {e['what']}", "", "| Rule | State | Requirement | Design | Test | Safety and quality |", "|---|---|---|---|---|---|"]
        for r, x in e["rules"].items():
            s, lack = state(x)
            g = lambda p: f"{cell(x['shown'][p]['observed'])} ({x['shown'][p]['who']})" if p in x["shown"] else ""
            page.append(f"| {r} {RULES[r]['name']} | {'**' + s + '**' if s in ('open', 'broken') else s}{': ' + '; '.join(lack) if s == 'broken' else ''} | {g('requirements') or ('left out: ' + cell(x['left']['reason']) + ' (' + x['left']['who'] + ')' if x['left'] else '')} | {g('design')} | {(x['shown']['test']['result'] + ': ' if 'test' in x['shown'] else '') + g('test')} | {RULES[r]['safety']} {RULES[r]['quality']} |")
    if ls:
        page += ["", "## What the findings teach", "", "| Rule | Findings | First chance | Found later by | Places |", "|---|---|---|---|---|"] + [f"| {x['rule']} {RULES[x['rule']]['name']} | {len(x['findings'])}: {', '.join(x['findings'][:8])} | {x['first']} | {x['late']:.1f} phases | {cell(', '.join(x['places'][:6]))} |" for x in ls]
        early = sum(any(PHASES.index(f["found_in"]) > PHASES.index(RULES[r]["phase"]) for r in f["rules"]) for f in v.all("finding").values())
        page += ["", f"**{early} of {len(v.all('finding'))} findings could have been prevented in an earlier phase than the one where they were found.** This number should fall from one release to the next. The number of findings alone says little."]
        odd = [(f["id"], *s) for f in v.all("finding").values() for s in f["surprise"]]
        page += [""] + [f"- **{f}** was found on {e}, where {r} was {'shown to hold. The test has to be changed too' if was == 'held' else 'left out. That decision was wrong'}." for f, e, r, was in odd] if odd else []
    if ps:
        page += ["", "## Parts from others", "", "| Part | Version | Used in | Open questions | Known in the data |", "|---|---|---|---|---|"] + [f"| {i} | {v.get('part', i)['version'] or '**?**'} | {', '.join(v.get('part', i)['elements'])} | {'; '.join(x) or 'none'} | {'yes' if v.get('part', i)['known'] else '**no, so nothing can be said**'} |" for i, x in ps.items()]
    if ms:
        shown = [m for m in ms if not (m["decision"] and m["decision"]["says"] == "not-affected")]
        page += ["", "### Records that fit, and the rule behind each", "", "Sorted by safety and known use, not by a score.", "", "| Part | Record | Fits | Rules | Signals | Decision | Rule holds where it is used |", "|---|---|---|---|---|---|---|"]
        for m in shown[:200]:
            g = rule_gaps(v, {"part": m["part"]["id"], "rules": m["rules"]})
            page.append(f"| {m['part']['id']} | {m['cve']} | {m['fits']}{': ' + cell(m['why']) if m['why'] else ''} | {', '.join(m['rules']) or 'not named'} | {'; '.join(m['signals']) or 'none'}{'; no corrected version for some products' if m['no_fix'] else ''} | {m['decision']['says'] + ', ' + BECAUSE[m['decision']['because']].lower() + ' (' + m['decision']['who'] + ')' if m['decision'] else '**open**'} | {'**no:** ' + ', '.join(f'{r} on {e}' for e, r in g) if g else 'yes' if m['rules'] and m['part']['elements'] else 'not known'} |")
        page += ["", f"{len(shown) - 200} more are in the JSON file."] if len(shown) > 200 else []
    used = [r for r in RULES if any(r in e["rules"] for e in els.values()) or any(r in f["rules"] for f in v.all("finding").values())]
    if used:
        page += ["", "## Crosswalk", ""] + cross_table(used)
    page += ["", "## Limits of this report", "", "- The rules cover known kinds of weaknesses. A new idea of a designer can fail in a new way.", "- A record that is missing here is not proof that a part is good. Names differ, versions are entered late, and some makers do not report.", "- Rules and phases were written for this catalog. The CWE list and the standards have the last word.",
             f"- Data: {refs.dates() if refs else 'no local copy was used, so no records were compared'}.", f"- History: {'complete, nothing was changed' if not bad else 'PROBLEM: ' + '; '.join(bad)}"]
    with open(os.path.join(out, "weakness-prevention-report.md"), "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\n{3,}", "\n\n", "\n".join(page) + "\n"))
    with open(os.path.join(out, "weakness-prevention-report.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "weakness-prevention", "project": v.setting("project"), "generated": now(), "history_problems": bad, "data": refs.sources() if refs else [], "count": n, "crosswalk": {r: [{"standard": s, "requirement": x} for s, x in crosswalk(r)] for r in used}, "elements": [dict(e, states={r: state(x)[0] for r, x in e["rules"].items()}) for e in els.values()], "lessons": ls,
                   "findings": list(v.all("finding").values()), "parts": [dict(v.get("part", i), open_questions=x) for i, x in ps.items()], "records": [dict(m, part=m["part"]["id"]) for m in ms]}, fh, indent=2, ensure_ascii=False)
    open_ = [m for m in ms if not m["decision"]]
    return not (n["open"] or n["broken"] or waiting or open_ or bad) and bool(els), n, len(open_)


def evidence_problems(v):
    every = [(f"{e['id']} {r}", y["evidence"]) for e in v.all("element").values() for r, x in e["rules"].items() for y in x["shown"].values() if y["evidence"]] + [(k, d["evidence"]) for k, d in v.all("decision").items() if d["live"]]
    return [f"{k}: evidence {e['file']} is missing or was changed" for k, e in every if not os.path.exists(e["path"]) or sha(e["path"]) != e["sha256"]]


def after(v):
    out, els = [], v.all("element")
    for i, e in els.items():
        s = {r: state(x)[0] for r, x in e["rules"].items()}
        for cap in dict.fromkeys(e["parts"]):
            mine = [r for r in s if s[r] in ("open", "broken") and cap in RULES[r]["skills"]]
            out.append((i, cap, "Test the rules in this part" + (f", first {', '.join(mine)}" if mine else "")))
        ready = [r for r, x in e["rules"].items() if s[r] == "open" and {"requirements", "design"} <= set(x["shown"])]
        if ready:
            out.append((i, "verification:independent", f"Requirement and design are there, a test by somebody else is not: {', '.join(ready)}"))
        if e["safety"] and any(x in ("open", "broken") for x in s.values()):
            out.append((i, "logic-testing:safety-logic", "The element touches safety, and rules are open"))
        if e["approved"] and s and all(x in ("held", "left") for x in s.values()):
            out.append((i, "validation:intended-use", "All rules hold. Show that it also does what its users need"))
    for f in v.all("finding").values():
        for e, r, was in f["surprise"]:
            out.append((e, "corrective-action:root-cause", f"{f['id']} was found although {r} was {'tested' if was == 'held' else 'left out by a person'}. Find out why nobody saw it"))
    for x in lessons(v):
        if len(x["findings"]) > 2:
            out.append((", ".join(x["findings"][:6]), "corrective-action:root-cause", f"{len(x['findings'])} findings come from the same missing rule, {x['rule']}: {RULES[x['rule']]['name']}. One corrective action for the rule, not one for each"))
    for k, d in v.all("decision").items():
        if d["live"] and d["says"] == "affected":
            out.append((k.replace("|", " "), "orchestration:traceability", "It runs, and it is weak. Track it until it is protected, and until the rule holds. Use push"))
    return out


def next_steps(v, folder):
    have, lines, els = built(), [], v.all("element")
    for ids, cap, why in after(v):
        lines.append(f"{ids}  ->  {cap}" + (f" ({have[cap]})" if cap in have else " (no skill yet, a person takes it)") + f": {why}")
        if folder and ids in els:
            exposure.keep_private(folder)
            path = os.path.join(folder, ".evidence.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"tool": "weakness-prevention", "finding": finding(v, ids, "DESIGN", els[ids]["what"])}, fh)
            sys.stdout, keep = io.StringIO(), sys.stdout
            try:
                chain.handoff(argparse.Namespace(evidence=path, needs=cap, reason=why, out=folder, no_wait=True))
            finally:
                sys.stdout = keep
                os.remove(path)
    return lines


def finding(v, where, rule, text, cwe=None, rules=None):
    return {"fingerprint": digest([v.setting("project"), "prevention", where, rule])[:16], "rule": f"WP-{rule}", "title": f"{where}: {text}"[:300], "file": where, "line": 0, "cwe": cwe, "crosswalk": cross_text([x for x in (rules or [rule]) if x in RULES]) or None}


@attribution.traced
def pass_on(v, refs, out):
    """Lists that verification, validation, quality control and corrective action read."""
    exposure.keep_private(out)
    n = {}

    def write(name, head, rows):
        n[name] = len(rows)
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(head)
            w.writerows(rows)
    els = v.all("element")
    pr = lambda e: "critical" if e["safety"] else "high"
    live = [(e, r, x) for e in els.values() for r, x in e["rules"].items() if not x["left"]]
    write("requirements-for-verification.csv", ["id", "text", "kind", "priority", "level", "crosswalk"], [[f"WP-{e['id']}-{r}", x["shown"]["requirements"]["observed"], "safety" if e["safety"] else "security", pr(e), "", cross_text([r])] for e, r, x in live if "requirements" in x["shown"]])
    write("needs-for-validation.csv", ["id", "kind", "need", "user", "situation", "covered_by", "parts", "stage", "priority"],
          [[f"WP-{e['id']}-{r}", "safety" if e["safety"] else "risk", f"{e['what']}: this does not happen in real use: {RULES[r]['safety'][0].lower() + RULES[r]['safety'][1:]}", "The people who work with it", RULES[r]["ask"], f"WP-{e['id']}-{r}" if "requirements" in x["shown"] else "", ";".join(STACK[p]["name"].split(" (")[0] for p in e["parts"]), e["stage"], pr(e)] for e, r, x in live if r in ("FAIL", "SHOW", "WHO", "FLOW", "GUARD")])
    write("checks-for-quality-control.csv", ["checklist", "id", "check", "class", "limit", "how", "evidence", "auto", "when"], [["change", f"WP-{r}", f"{RULES[r]['name']}: the rule still holds after the change", "critical" if any(e["safety"] for e, k, _ in live if k == r) else "major", RULES[r]["check"], RULES[r]["test"], "What was seen", "", ""] for r in dict.fromkeys(r for _, r, _ in live)])
    late = [(i, p) for i, p in v.all("part").items() if part_problems(p)]
    write("maintenance-for-quality-control.csv", ["id", "about", "subject", "phase", "type", "task", "test", "every_days", "low", "high", "lead_days", "last_done", "owner", "class", "parts", "where"],
          [["WP-DATA", "data", "Weakness references", "design", "preventive", "Fetch the references again, and run match", "Every source is newer than its limit, and every new record has a decision", 30, "", "", 7, "", "Owner of the design", "major", "", ""]]
          + [[f"WP-{re.sub(r'[^A-Za-z0-9.-]+', '-', i)}", "asset", p["name"], "design", "preventive", f"Plan what replaces {p['name']}: {'; '.join(part_problems(p))}", "A replacement is chosen and was tested once", 180, "", "", 30, "", "Owner of the design", "major", "", ""] for i, p in late])
    cases = [[f"WP-{x['rule']}", "escape", f"{len(x['findings'])} findings share one missing design rule: {RULES[x['rule']]['name']}", today().isoformat(), "", ";".join(LENS[:1] + LENS[2:]), "high", len(x["findings"]), "", ""] for x in lessons(v) if len(x["findings"]) > 1]
    cases += [[f"WP-{f['id']}-{r}", "escape", f"{f['id']} was found on {e} although rule {r} was {'tested' if was == 'held' else 'left out'}", today().isoformat(), "", ("safety;" if els[e]["safety"] else "") + "quality;security", "high", 1, "", f["id"] if f["id"].startswith("PL-") else ""] for f in v.all("finding").values() for e, r, was in f["surprise"]]
    write("cases-for-corrective-action.csv", ["id", "kind", "what", "when", "where", "lens", "severity", "count", "period_days", "items"], cases)
    return n


def push(v, refs, a, by):
    """Broken rules, and affected parts whose rule does not hold, are items. Nothing is closed there."""
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    t, out = Tracker(a.poam), []

    def add(f, safe, why, level):
        r = t.seen(f, a.by, by, suggested=level)
        it = t.item(f["fingerprint"])
        if safe and it["safety"] != "yes":
            t.impact(f["fingerprint"], a.by, by, why, safety="yes")
        out.append(f"{label(it['id'])}: {r}, {f['title'][:110]}")
    for i, e in v.all("element").items():
        for r, x in e["rules"].items():
            if state(x)[0] == "broken":
                add(finding(v, i, r, f"rule {r} is broken: {RULES[r]['name']}", f"CWE-{RULES[r]['cwe'][0]}"), e["safety"], RULES[r]["safety"], "critical" if e["safety"] else "high")
    for k, d in v.all("decision").items():
        if d["live"] and d["says"] == "affected":
            p = v.get("part", d["part"])
            safe = any(element(v, e)["safety"] for e in p["elements"])
            add(finding(v, d["part"], d["cve"], f"{d['cve']} affects it. Protect it now, and make the rule hold: {', '.join(d['rules']) or 'not named'}", rules=d["rules"]), safe, "the part is used in something that touches safety", "critical" if safe else "high")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", help="the record of your project")
    ap.add_argument("--refs", help="folder of the local copy, made with refs.py")
    sub = ap.add_subparsers(dest="do", required=True)
    who = argparse.ArgumentParser(add_help=False)
    who.add_argument("--by", required=True, help="name of the person or agent doing this")
    who.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
    who.add_argument("--model", help="the AI model, with its version")
    who.add_argument("--session", help="an ID for this AI session")
    who.add_argument("--role", choices=("functional-safety",), help="a role this person holds")
    p = sub.add_parser("rules"); p.add_argument("rule", nargs="?"); p.add_argument("--for", dest="phase", choices=PHASES)
    sub.add_parser("init").add_argument("--project", required=True)
    sub.add_parser("design", parents=[who]).add_argument("file")
    p = sub.add_parser("parts", parents=[who]); p.add_argument("file"); p.add_argument("--element", help="the element that all of them belong to")
    p = sub.add_parser("supplier"); p.add_argument("--vendor", required=True); p.add_argument("--product"); p.add_argument("--out")
    p = sub.add_parser("show", parents=[who]); p.add_argument("element"); p.add_argument("rule"); p.add_argument("phase", choices=PHASES); p.add_argument("--observed", required=True); p.add_argument("--result", choices=("pass", "fail")); p.add_argument("--evidence")
    p = sub.add_parser("leave", parents=[who]); p.add_argument("element"); p.add_argument("rule"); p.add_argument("--reason", required=True)
    sub.add_parser("approve", parents=[who]).add_argument("element")
    sub.add_parser("trace").add_argument("what")
    p = sub.add_parser("decide", parents=[who]); p.add_argument("part"); p.add_argument("cve"); p.add_argument("says", choices=tuple(FITS)); p.add_argument("--because", required=True, choices=tuple(BECAUSE)); p.add_argument("--observed", required=True); p.add_argument("--evidence", required=True)
    p = sub.add_parser("learn", parents=[who]); p.add_argument("file", nargs="?"); p.add_argument("--poam")
    for x in ("match", "todo", "status", "audit"):
        sub.add_parser(x)
    sub.add_parser("next").add_argument("--handoffs")
    for x in ("report", "pass-on"):
        sub.add_parser(x).add_argument("--out", required=True)
    sub.add_parser("push", parents=[who]).add_argument("--poam", required=True)
    a, v = attribution.parse(ap), None
    try:
        refs = F.Store(a.refs) if a.refs else None
        if a.do == "rules":
            pick = [a.rule.upper()] if a.rule else [r for r, f in RULES.items() if a.phase in (None, f["phase"])]
            if set(pick) - set(RULES):
                raise Refused(f"{a.rule} is not a rule")
            print("\n".join(show_rule(pick[0])) if a.rule else "\n".join(f"{r:<6} {RULES[r]['phase']:<13} {RULES[r]['name']}: {RULES[r]['rule']}" for r in pick))
            return 0
        if a.do in ("trace", "supplier"):
            if a.do == "supplier" and not refs:
                raise Refused("give --refs with the local copy")
            print(trace(refs, a.what) if a.do == "trace" else supplier_page(refs, a.vendor, a.product, a.out))
            return 0
        if not a.db:
            raise Refused("give --db with the record of your project")
        if a.do == "match" and not refs:
            raise Refused("give --refs with the local copy")
        v = Q.Record(a.db, a.do == "init")
        by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if by == "agent" and a.do in ("leave", "approve"):
            raise Refused(f"only a person can do this: {a.do}")
        v.db.execute("BEGIN IMMEDIATE")         # all of a step is recorded, or nothing
        code = act(v, refs, a, by)
        v.db.execute("COMMIT")
        return code
    except (Refused, F.Missing) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def act(v, refs, a, by):
    if a.do == "init":
        v.setting("project", a.project)
        if not v.setting("salt"):
            v.setting("salt", os.urandom(16).hex())
            v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. Keep it private and backed up.")
    elif a.do == "design":
        for e in design(v, a, by):
            print(f"{e['id']}: {len(e['rules'])} rules" + (" (all, because nobody said what it does)" if not e["does"] else "") + (", touches safety" if e["safety"] else "") + f": {', '.join(e['rules'])}")
    elif a.do == "parts":
        for p in parts(v, refs, a, by):
            x = part_problems(p)
            print(f"{p['id']}: " + ("; ".join(x) or "complete") + ("" if not refs else "" if p["known"] else ". NOT KNOWN in the data under this name, so nothing can be said. Use refs.py names"))
    elif a.do == "show":
        e, r = show(v, a, by)
        s, lack = state(e["rules"][r])
        print(f"{e['id']} {r}: {s}" + (f", missing: {', '.join(lack)}" if lack else ""))
        return int(s == "broken")
    elif a.do == "leave":
        leave(v, a)
        print(f"{a.element} {a.rule.upper()}: left out by {a.by}")
    elif a.do == "approve":
        approve(v, a)
        print(f"The design of {a.element} is approved")
    elif a.do == "match":
        if not v.all("part"):
            raise Refused("no parts are recorded, so nothing was compared; use parts first")
        ms = matches(v, refs)
        for m in ms:
            print(f"{m['part']['id']}  {m['cve']}  {m['fits']}{' (' + m['why'] + ')' if m['why'] else ''}  rules: {', '.join(m['rules']) or 'not named'}" + (f"  {'; '.join(m['signals'])}" if m["signals"] else "") + ("  no corrected version for some products" if m["no_fix"] else "") + (f"  decided: {m['decision']['says']}" if m["decision"] else ""))
        dark = [i for i, p in v.all("part").items() if not any(refs.db.execute("SELECT 1 FROM product WHERE vendor=? AND product=? LIMIT 1", n).fetchone() for n in [[p["vendor"], p["product"]], *p["also"]])]
        print(f"\n{len(ms)} records fit or may fit. Data: {refs.dates()}")
        print((f"Nothing can be said about {', '.join(dark)}: not known under this name. " if dark else "") + "What is not listed here is not proven to be free of weaknesses.")
        return int(any(not m["decision"] for m in ms) or bool(dark))
    elif a.do == "decide":
        d, gaps = decide(v, refs, a, by)
        print(f"{d['part']} {d['cve']}: {d['says']}, {BECAUSE[d['because']].lower()}")
        if gaps and d["says"] != "not-affected":
            print("NOT finished. The rule behind it does not hold yet: " + ", ".join(f"{r} on {e}" for e, r in gaps))
            return 1
    elif a.do == "learn":
        got = learn(v, refs, a, by)
        for f in got:
            print(f"{f['id']}: " + (", ".join(f"{r}, first chance in {RULES[r]['phase']}, found in {f['found_in']}" for r in f["rules"]) or "no rule known; add a CWE or a rule") + "".join(f". {r} on {e} was {'shown to hold' if w == 'held' else 'left out'}" for e, r, w in f["surprise"]))
        for x in lessons(v)[:5]:
            print(f"{x['rule']}: {len(x['findings'])} findings, on average {x['late']:.1f} phases late. {RULES[x['rule']]['rule']}")
    elif a.do == "todo":
        rows = todo(v)
        for e, r, s, lack in rows:
            print(f"{e} {r or '-'}: {s}, missing: {', '.join(lack)}" + (f"\n      {RULES[r]['rule']}\n      Ask: {RULES[r]['ask']}" if r else ""))
        return int(bool(rows))
    elif a.do == "status":
        for i, e in v.all("element").items():
            c = [state(x)[0] for x in e["rules"].values()]
            print(f"{i:<16} held {c.count('held')}, open {c.count('open')}, broken {c.count('broken')}, left out {c.count('left')}  {'approved by ' + e['approved']['who'] if e['approved'] else 'not approved'}  {e['what'][:70]}")
    elif a.do == "audit":
        bad = v.problems() + evidence_problems(v)
        print("\n".join(dict.fromkeys(bad)) or "The history is complete, and every record and evidence file matches it")
        return int(bool(bad))
    elif a.do == "report":
        good, n, m = report(v, refs, a.out)
        print(f"{a.out}/weakness-prevention-report.md and .json: {n['held']} rules hold, {n['open']} open, {n['broken']} broken, {m} records without a decision")
        return 0 if good else 1
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "nothing to hand over")
    elif a.do == "pass-on":
        for k, n in pass_on(v, refs, a.out).items():
            print(f"{a.out}/{k}: {n}")
    elif a.do == "push":
        print("\n".join(push(v, refs, a, by)) or "nothing for the POA&M")
    return 0


if __name__ == "__main__":
    sys.exit(main())
