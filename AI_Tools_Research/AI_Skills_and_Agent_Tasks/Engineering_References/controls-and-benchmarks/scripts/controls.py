#!/usr/bin/env python3
"""Test whether controls and benchmark settings are there and work, and share the checks of every change with the other skills.

The references:
  controls.py --refs FOLDER fetch [cci nist]                   CCI list of DISA, NIST SP 800-53 Rev. 5. Dated, and used offline
  controls.py --refs FOLDER load cci|nist FILE  |  sources
  controls.py --refs FOLDER map RULE|CONTROL|CCI|62443-ID      from any of them to the design rule, the other numbers and the test

What has to be true, and what is:
  controls.py --db k.db init --project NAME
  controls.py --db k.db [--refs FOLDER] items FILE --source NAME --by NAME      your benchmark: CSV, JSON, a STIG (XCCDF, also in a ZIP), CKL or CKLB
  controls.py --db k.db systems FILE --by NAME                 the systems, and which sources belong to each
  controls.py --db k.db choose SYSTEM ITEM not-applicable|inherited|value --reason TEXT --by PERSON [--from WHO --until DATE --evidence FILE] [--value V]
  controls.py --db k.db trial SYSTEM ITEM --observed TEXT --evidence FILE --by NAME       tried first where it cannot do harm
  controls.py --db k.db approve SYSTEM --by PERSON [--role functional-safety]
  controls.py --db k.db read SYSTEM FILE [--taken DATE] --by NAME                compare an export with the baseline and with the last one
  controls.py --db k.db look SYSTEM ITEM right|wrong --observed TEXT --evidence FILE --by NAME      for items that a file cannot answer
  controls.py --db k.db test SYSTEM ITEM pass|fail --observed TEXT --evidence FILE --by NAME        does the protection work?

Requirements, each with its ID, official name and crosswalk:
  controls.py --db k.db --refs FOLDER require FILE --by NAME       more requirements that count here, also those that no setting can show
  controls.py --db k.db --refs FOLDER requirements                 technical: tested. partial: supporting evidence. procedural: manual action
  controls.py --db k.db --refs FOLDER confirm REQUIREMENT --observed TEXT --evidence FILE --until DATE --by PERSON    the manual action was done

Changes, and the checks that all skills share:
  controls.py --db k.db change FILE --by NAME                  planned changes, before they are made
  controls.py --db k.db checks [CHANGE]
  controls.py --db k.db check CHECK pass|fail|not-needed --observed TEXT [--evidence FILE] --by NAME
  controls.py --db k.db share --out FOLDER [--poam poam.db] --by NAME            to the other skills, the punch list and the dashboard
  controls.py --db k.db collect [--poam poam.db] [--verification F] [--validation F] [--quality F] [--corrective F] --by NAME

  controls.py --db k.db todo | status | audit | next [--handoffs FOLDER]
  controls.py --db k.db [--refs FOLDER] report --out FOLDER | push --poam poam.db --by NAME

An AI adds --agent --model MODEL --session ID --why REASON to every step it does, or it is refused. People add --by, --why and --where.

A setting that was read is not a control that works. It works when somebody who did not set it tried what it has to stop.
This tool reads files. It never connects to a system, and never changes a setting. It gives no percentage and no grade.

Every step is saved at once to one SQLite file, with a history that can be added to but not edited. Standard library only.
Exit codes: 0 = done, 1 = refused or something is open, 2 = error.
"""
import argparse
import csv
import html
import io
import json
import os
import re
import sqlite3
import sys
import xml.etree.ElementTree as ET
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "weakness-prevention", "scripts")]
try:
    import prevent as W     # the design rules, and through it the record, the parts of the stack and the reading of lists
    import refs as F        # downloads, unpacking and XML with limits
except ImportError as exc:
    sys.exit(f"Error: {exc}. This skill needs the weakness-prevention skill of the same catalog. Get the whole catalog.")
from qc import SECRETS, STACK, Refused, Tracker, chain, digest, exposure, label, now, part, places, production, same, sha, split, stated, table, today, words, yes      # noqa: E402
import qc as Q      # noqa: E402
import attribution      # noqa: E402    who, what, when, where, how and why

RULES = W.RULES
with open(os.path.join(HERE, "..", "assets", "change-checks.json"), encoding="utf-8") as _fh:
    CROSS = {**W.CROSS, **json.load(_fh)}
NIST = {}
for _r, _ids in CROSS["rules"].items():
    for _n in _ids:
        NIST.setdefault(_n, []).append(_r)
CHECKS = {c["key"]: c for c in CROSS["checks"]}
SOURCES = {"cci": ("https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/CCI_List.zip", 180, "Control Correlation Identifiers", "DISA, public"),
           "nist": ("https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog-min.json", 365, "NIST SP 800-53 Rev. 5", "NIST, public domain")}
OPS = {"equals": "", "one-of": "one of ", "at-least": "at least ", "at-most": "at most ", "between": "between ", "contains": "with ", "not-contains": "without ", "present": "there", "absent": "not there"}
CLASSES = {"high": "critical", "critical": "critical", "medium": "major", "major": "major", "low": "minor", "minor": "minor"}
OLD = 90        # days until a reading is too old
SECRET_NAME = re.compile(r"(?i)pass(word|wd|phrase)?s?$|secret|communit(y|ies)|private|\bkey$|psk|token|credential")
PLAIN = re.compile(r"(?i)^(yes|no|on|off|true|false|enabled?|disabled?|none|\d{1,9})$")
SHOWN = {"shown": "Technical, and every control that carries it out was shown to work", "fails": "A control that carries it out differs or does not protect", "not tested": "Technical or partial, and nobody showed it yet",
         "supporting evidence": "Partial. The technical part was tested, and that is only supporting evidence. A person has to show the rest", "manual action": "Procedural. No test can show it. A person has to do it", "confirmed": "A person did the manual part, with evidence and an end date"}
STATES = {"manual action": "Procedural. No setting and no test can show it. A person has to do it, and confirm it", "works": "The value is right, and a test after the last change showed that it protects", "set": "The value is right. Nobody showed yet that it protects", "differs": "The value is not the approved one",
          "broken": "A test showed that it does not protect", "not read": "Nobody looked yet", "old": f"Last looked at more than {OLD} days ago", "inherited": "Another system or supplier carries it, with evidence",
          "not applicable": "A person said why it has no place here"}
GOOD = ("works", "inherited", "not applicable", "confirmed")
STATES["confirmed"] = "A person did the manual action, with evidence and an end date"
BASE = re.compile(r"[A-Z]{2}-\d+")
cell = W.cell


# ---------- the references
class Refs:
    def __init__(self, folder, create=False):
        path = os.path.join(folder, "controls.db")
        if not create and not os.path.exists(path):
            raise Refused(f"there is no local copy in {folder}; run fetch, or load files")
        os.makedirs(folder, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=60, isolation_level=None)
        self.db.executescript("CREATE TABLE IF NOT EXISTS sources(name TEXT PRIMARY KEY, origin TEXT, fetched TEXT, dated TEXT, version TEXT, sha256 TEXT, records INTEGER);"
                              "CREATE TABLE IF NOT EXISTS cci(id TEXT PRIMARY KEY, data TEXT); CREATE TABLE IF NOT EXISTS nist(id TEXT PRIMARY KEY, data TEXT);")

    def add(self, name, raw, origin):
        sum_ = Q.hashlib.sha256(raw).hexdigest()
        if name == "cci":
            root = F.xml(pick_xml(raw))
            ns = root.tag[:root.tag.index("}") + 1]
            rows = [(c.get("id"), {"text": c.findtext(ns + "definition") or "", "type": c.findtext(ns + "type") or "", "status": c.findtext(ns + "status") or "",
                                   "nist": list(dict.fromkeys(r.get("index") for r in c.iter(ns + "reference") if r.get("title", "").endswith("Revision 5")))}) for c in root.iter(ns + "cci_item")]
            dated = version = root.findtext(f"{ns}metadata/{ns}version")
        else:
            d, rows = json.loads(F.unpack(raw))["catalog"], []

            def walk(c):
                prop = lambda n: next((p["value"] for p in c.get("props", []) if p["name"] == n), "")
                rows.append((nice_id(c["id"]), {"title": c["title"], "withdrawn": prop("status") == "withdrawn", "level": sorted(p["value"] for p in c.get("props", []) if p["name"] == "implementation-level")}))
                for x in c.get("controls", []):
                    walk(x)
            for g in d["groups"]:
                for c in g["controls"]:
                    walk(c)
            dated, version = d["metadata"]["last-modified"][:10], d["metadata"]["version"]
        if not rows:
            raise ValueError("no records found")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute(f"DELETE FROM {name}")
            self.db.executemany(f"INSERT INTO {name} VALUES(?,?)", [(i, json.dumps(x)) for i, x in rows])
            self.db.execute("INSERT OR REPLACE INTO sources VALUES(?,?,?,?,?,?,?)", (name, origin, F.now(), dated, version, sum_, len(rows)))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return f"{name}: {len(rows)} records, dated {dated}"

    def get(self, name, id_):
        r = self.db.execute(f"SELECT data FROM {name} WHERE id=?", (id_,)).fetchone()
        return json.loads(r[0]) if r else None

    def sources(self):
        out = []
        for n, origin, fetched, dated, version, sum_, k in self.db.execute("SELECT * FROM sources ORDER BY name"):
            age = (today() - Q.day(fetched[:10])).days
            out.append({"name": n, "origin": origin, "fetched": fetched[:10], "dated": dated, "version": version, "sha256": sum_, "records": k, "old": age > SOURCES[n][1], "about": SOURCES[n][2], "terms": SOURCES[n][3]})
        return out

    def dates(self):
        return "; ".join(f"{s['name']} of {s['dated']}" + (" (OLD, fetch it again)" if s["old"] else "") for s in self.sources())


def pick_xml(raw, name="CCI_List"):
    """The one XML file that is meant, when the archive holds others."""
    if raw[:4] != b"PK\x03\x04":
        return F.unpack(raw)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        hit = [i for i in z.infolist() if i.filename.lower().endswith(".xml") and name.lower() in i.filename.lower()]
        if len(hit) != 1 or hit[0].file_size > F.LIMIT:
            raise ValueError("the archive does not hold exactly one list")
        with z.open(hit[0]) as fh:
            return fh.read(F.LIMIT)


def nice_id(x):
    """ac-2.1 -> AC-2(1)"""
    a, _, b = x.upper().partition(".")
    return f"{a}({b})" if b else a


def base(x):
    m = BASE.match(str(x or "").upper().replace(" ", ""))
    return m[0] if m else None


def rules_for(refs, nist=(), cci=(), iec=()):
    """(design rules, why there is none or only a general one)."""
    n = [base(x) for x in nist]
    for c in cci:
        if c in CROSS["catch_all"]:
            continue
        x = refs.get("cci", c) if refs else None
        n += [base(i) for i in (x or {}).get("nist", [])]
    out = list(dict.fromkeys(r for i in n if i != "CM-6" or len(set(n)) == 1 and not set(cci) & set(CROSS["catch_all"]) for r in NIST.get(i, [])))
    out = out or [r for r, f in RULES.items() if {norm(i) for i in iec} & {norm(i) for i in f["iec"]}]
    if out:
        return out, ""
    return [], next((t for c, t in CROSS["catch_all"].items() if c in cci), "") or ("the CCI list is not here; use --refs" if cci and not refs else "no design rule is linked to it")


norm = lambda i: re.sub(r"[^A-Z0-9.]", "", re.sub(r"^(EDR|HDR|NDR|SAR|SR|CR)", "CR", str(i).upper().strip()))


def class_of(id_, standard, refs=None):
    """technical, partial or procedural. For a control that the crosswalk does not name, NIST says who carries it out."""
    if standard == "CCI":
        x = refs.get("cci", id_) if refs else None
        return "technical" if x and x["type"] == "technical" else max((class_of(n, W.NIST, refs) for n in x["nist"]), key=("procedural", "partial", "technical").index) if x and x["nist"] else "procedural" if x else "partial"
    k = W.class_of(id_, standard)
    if standard == W.NIST and k == "procedural" and base(id_) not in CROSS["names"][W.NIST] and refs:
        level = (refs.get("nist", control(id_)) or refs.get("nist", base(id_)) or {}).get("level")
        return {"system": "technical", "organization system": "partial"}.get(" ".join(level or []), "procedural")
    return k


def control(text):
    """`AC-7 a` -> AC-7, `AC-2 (1) (a)` -> AC-2(1)"""
    m = re.match(r"([A-Z]{2}-\d+)\s*(\(\d+\))?", str(text).upper().strip())
    return m[1] + (m[2] or "") if m else str(text)


def name_of(id_, standard, refs=None):
    x = refs.get({"CCI": "cci", W.NIST: "nist"}.get(standard, "nist"), control(id_) if standard == W.NIST else id_) if refs and standard in ("CCI", W.NIST) else None
    if standard == "CCI":       # it has no name, so its public definition is given
        return f"{id_} {x['text']}" if x else f"{id_} (load the CCI list for its definition)"
    return f"{control(id_)} {x['title']}" if x else W.official(id_, standard)


def named(it, refs=None):
    """{standard: [(ID with official name, class)]} of one item, with what follows from its CCI and its 62443-4-2 numbers."""
    own = [control(n) for c in it["cci"] for n in ((refs.get("cci", c) or {}).get("nist", []) if refs else [])]
    prog = [i for i in it["iec"] if i in CROSS["names"][W.PROGRAM]]
    comp = [i for i in it["iec"] if not i.startswith("SR") and "-" not in i and i not in prog]
    out = {W.NIST: [control(n) for n in it["nist"]] + own, "CCI": it["cci"], W.COMPONENT: comp, W.SYSTEM: [i for i in it["iec"] if re.match(r"SR \d", i)] + [x for x in (f"SR {i.split()[-1]}" for i in comp) if x in CROSS["names"][W.SYSTEM]], W.LIFECYCLE: [i for i in it["iec"] if "-" in i], W.PROGRAM: prog}
    return {s: [(i, name_of(i, s, refs), class_of(i, s, refs)) for i in dict.fromkeys(x)] for s, x in out.items() if x}


def cci_of(refs, rule, most=6):
    """The CCI below the controls of a rule, from the local copy."""
    if not refs:
        return [("CCI", "load the list with fetch cci")]
    got = [(i, d) for i, d in ((i, json.loads(d)) for i, d in refs.db.execute("SELECT id, data FROM cci ORDER BY id")) if d["status"] != "deprecated" and any(base(n) in CROSS["rules"][rule] for n in d["nist"])]
    return [("CCI", f"{i} {d['text']} ({class_of(i, 'CCI', refs)})") for i, d in got[:most]] + ([("CCI", f"and {len(got) - most} more, all in the JSON report")] if len(got) > most else [])


def show_map(refs, what):
    w, asked = re.sub(r"^(ISA/IEC )?62443-[34]-[1-3]\s+|^NIST( SP 800-53)?( REV\. 5)?\s+", "", what.strip().upper()), None
    twin = CROSS["names"][W.LIFECYCLE].get(w) if base(w) else None        # SI-2 is a control and a requirement of 4-1
    if w in RULES:
        rules, page = [w], [f"# {w}: {RULES[w]['name']}", ""]
    elif re.fullmatch(r"CCI-\d{6}", w):
        x = refs.get("cci", w) if refs else None
        if not x:
            raise Refused(f"{w} is not in the local copy; use --refs, and fetch cci")
        rules, why = rules_for(refs, cci=[w])
        asked = {"id": w, "standard": "CCI"}
        of = "; ".join(f"{name_of(n, W.NIST, refs)} ({class_of(control(n), W.NIST, refs)}), part {n}" if n != control(n) else name_of(n, W.NIST, refs) for n in x["nist"]) or "none, this number ended with an earlier revision"
        page = [f"# {w}", "", f"> {cell(x['text'])}", "", f"Type: {x['type']}. Status: {x['status']}. NIST SP 800-53 Rev. 5: {of}.", ""] + ([f"**{why[0].upper() + why[1:]}**", ""] if why else [])
    elif base(w) and not ("62443-4-1" in what):
        asked = {"id": control(w), "standard": W.NIST}
        x = refs.get("nist", w.replace(" ", "")) or refs.get("nist", base(w)) if refs else None
        if refs and not x or x and x["withdrawn"]:
            raise Refused(f"{w} is " + ("withdrawn from Rev. 5" if x else "not in the catalog"))
        rules, why = rules_for(refs, nist=[w])
        ccis = [i for i, d in refs.db.execute("SELECT id, data FROM cci") if any(re.sub(r"\s", "", n).startswith(w.replace(" ", "")) for n in json.loads(d)["nist"])] if refs else []
        page = [f"# {w}" + (f" {x['title']}" if x else "") + f" ({class_of(w, W.NIST, refs)})", ""] + (["It belongs to every rule, so it says little about one setting.", ""] if base(w) in CROSS["general"] else []) + ([f"CCI below it: {len(ccis)}", ""] + [f"- {name_of(i, 'CCI', refs)} ({class_of(i, 'CCI', refs)})" for i in ccis[:15]] + [""] if ccis else []) + ([f"**{why[0].upper() + why[1:]}.** Choose one with `prevent.py rules`.", ""] if why else [])
    else:
        same = lambda i: re.sub(r"\s", "", i) == re.sub(r"\s", "", w)
        std, id_ = next(((s, i) for s in (W.COMPONENT, W.SYSTEM, W.LIFECYCLE, W.PROGRAM) for i in CROSS["names"][s] if same(i)), (None, None))
        if not std:
            raise Refused(f"{what} is not a rule, a control, a CCI, or a requirement of ISA/IEC 62443-2-1, 3-3, 4-1 or 4-2")
        rules = [r for r, f in RULES.items() if (id_ in f["iec"] if std == W.LIFECYCLE else norm(id_) in {norm(i) for i in f["iec"] if "-" not in i})]
        if std == W.PROGRAM:
            rules = [r for r in RULES if any(s == std and x.startswith(id_ + " ") for s, x in W.crosswalk(r))]
        asked, page = {"id": id_, "standard": std}, [f"# {std} {W.classed(id_, std)}", ""]
        if std == W.LIFECYCLE and any(id_ in x for x in CROSS["every_rule"][std].values()):
            page += ["It belongs to every design rule.", ""]
    if twin and asked["standard"] == W.NIST:
        page += [f"**{w} is also {W.LIFECYCLE} {w} {twin}. For that one: map '62443-4-1 {w}'.**", ""]
    if asked:
        page += ["## Closest requirements in the other standards", "", "| Standard | Requirement: ID and official name |", "|---|---|"] + ["| " + cell(x.replace(": ", "\0", 1)).replace("\0", " | ") + " |" for x in near(asked, refs).split(" | ") if ": " in x] + ["", "Closest does not make them equal. Read both texts.", ""]
    for r in rules:
        f = RULES[r]
        page += [f"## Rule {r}: {f['name']}", "", f"**{f['rule']}**", "", f"- Owned in: {f['phase']}, by: {W.BOOK['phases'][f['phase']]['who']}", f"- **The test that shows it:** {f['test']}", f"- Safety: {f['safety']}", f"- Quality: {f['quality']}", "", *W.cross_table([r], lambda x: cci_of(refs, x)), ""]
    return "\n".join(page + ([f"Data: {refs.dates()}."] if refs else []))


# ---------- the benchmark of the user
def read_items(path):
    """Rows of a list, a STIG in XCCDF, or a checklist of STIG Viewer. Second value: results that are in the file."""
    with open(path, "rb") as fh:
        raw = fh.read(F.LIMIT)
    low = path.lower()
    if raw[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            hit = [i for i in z.infolist() if i.filename.lower().endswith("xccdf.xml")]
            if not hit or sum(i.file_size for i in hit) > F.LIMIT:
                raise Refused(f"{path} holds no STIG in XCCDF")
            got = [xccdf(z.read(i)) for i in hit]
        return [r for g, _ in got for r in g], {k: x for _, y in got for k, x in y.items()}
    if low.endswith(".cklb"):
        rows, res = [], {}
        for s in json.loads(raw)["stigs"]:
            for r in s["rules"]:
                rows.append(stig_row(r.get("group_id"), r.get("rule_version"), r.get("rule_title"), r.get("severity"), r.get("ccis") or [], r.get("check_content"), r.get("fix_text")))
                res[r["group_id"]] = (r.get("status", ""), r.get("finding_details") or r.get("comments") or "")
        return rows, res
    if low.endswith(".ckl"):
        rows, res = [], {}
        for v in F.xml(raw).iter("VULN"):
            d = {}
            for s in v.iter("STIG_DATA"):
                d.setdefault(s.findtext("VULN_ATTRIBUTE"), []).append(s.findtext("ATTRIBUTE_DATA") or "")
            g = lambda k: (d.get(k) or [""])[0]
            rows.append(stig_row(g("Vuln_Num"), g("Rule_Ver"), g("Rule_Title"), g("Severity"), d.get("CCI_REF", []), g("Check_Content"), g("Fix_Text")))
            res[g("Vuln_Num")] = (v.findtext("STATUS") or "", v.findtext("FINDING_DETAILS") or v.findtext("COMMENTS") or "")
        return rows, res
    if low.endswith(".xml"):
        return xccdf(raw)
    return table(path, "items", "id", "title"), {}


def stig_row(group, version, title, severity, ccis, check, fix):
    return {"id": group, "title": f"{title} ({version})" if version else title, "class": severity or "medium", "cci": ";".join(ccis), "how": (check or "").strip(), "fix": (fix or "").strip()}


def xccdf(raw):
    root = F.xml(raw)
    ns = root.tag[:root.tag.index("}") + 1] if "}" in root.tag else ""
    rows, by_rule = [], {}
    for g in root.iter(ns + "Group"):
        for r in g.findall(ns + "Rule"):
            rows.append(stig_row(g.get("id"), r.findtext(ns + "version"), r.findtext(ns + "title"), r.get("severity"), [i.text for i in r.findall(ns + "ident") if (i.text or "").startswith("CCI-")], r.findtext(f"{ns}check/{ns}check-content"), r.findtext(ns + "fixtext")))
            by_rule[r.get("id")] = g.get("id")
    res = {by_rule.get(x.get("idref"), x.get("idref")): (x.findtext(ns + "result") or "", "result of a scan") for x in root.iter(ns + "rule-result")}
    return rows, res


def disrupts(text):
    return [why for pat, why in CROSS["may_disrupt"] if re.search(pat, text)]


def items(v, refs, a, by):
    rows, res = read_items(a.file)
    if len({r["id"] for r in rows}) != len(rows):
        raise Refused(f"{a.file}: an ID is used twice")
    name, out = re.sub(r"[^\w.-]+", "-", a.source), []
    for r in rows:
        op, want, cls = r.get("op", "").lower() or ("equals" if r.get("expected") else ""), r.get("expected", ""), CLASSES.get(r.get("class", "").lower() or "medium")
        if op and op not in OPS or not cls:
            raise Refused(f"{r['id']}: " + (f"op is {', '.join(OPS)}" if cls else f"class is {', '.join(CLASSES)}"))
        if op and op not in ("present", "absent") and not want or op and not r.get("setting"):
            raise Refused(f"{r['id']}: a comparison needs `setting` and `expected`")
        if op in ("at-least", "at-most", "between"):
            [number(x, r["id"]) for x in split(want)]
            if len(split(want)) != 1 + (op == "between"):
                raise Refused(f"{r['id']}: {op} needs {1 + (op == 'between')} numbers")
        rules, why = rules_for(refs, split(r.get("nist")), split(r.get("cci")), split(r.get("iec")))
        rules = [x.upper() for x in split(r.get("rule"))] or rules
        if set(rules) - set(RULES):
            raise Refused(f"{r['id']}: {r['rule']} is not a design rule")
        risk, kind = r.get("may_disrupt", "").lower(), r.get("kind", "").lower()
        if kind not in ("", "technical", "partial", "procedural"):
            raise Refused(f"{r['id']}: kind is technical, partial or procedural")
        if not kind:        # what a file or a page can answer is technical, whatever stands above it
            above = {k for x_ in named({"nist": split(r.get("nist")), "cci": split(r.get("cci")), "iec": split(r.get("iec"))}, refs).values() for *_, k in x_}
            kind = "technical" if op or r.get("how") or r.get("test") or not above or "technical" in above else "partial" if "partial" in above else "procedural"
        if kind == "procedural" and op:
            raise Refused(f"{r['id']}: a procedural item has no setting to compare")
        x = {"id": f"{name}/{r['id']}", "source": name, "title": html.unescape(r["title"]), "kind": kind, "setting": r.get("setting", ""), "op": op, "expected": want, "class": cls, "rules": rules, "no_rule": "" if rules else why, "nist": split(r.get("nist")), "cci": split(r.get("cci")), "iec": split(r.get("iec")),
             "how": r.get("how", ""), "fix": r.get("fix", ""), "test": r.get("test", ""), "interface": yes(r.get("interface")) if r.get("interface") else None, "risk": [] if risk == "no" else disrupts(r["title"] + " " + r.get("setting", "")) or (["Your list says so"] if yes(risk) else [])}
        old = v.get("item", x["id"])
        if old == x:
            continue
        v.put("item", x["id"], x, a.by, by, "item recorded")
        for s in v.all("system").values():
            if name in s["sources"]:
                s["approved"] = None
                c = cellof(s, x["id"])
                c["test"] = None
                if old and (old["setting"], old["op"], old["expected"]) != (x["setting"], x["op"], x["expected"]):
                    c["value"] = None
                    if s["reading"]:
                        judge_value(v, s, x, s["reading"])
                v.put("system", s["id"], s, a.by, by, "its benchmark changed; approve it again")
        out.append(x)
    return out, res


def number(x, who):
    m = re.fullmatch(r"\s*(-?\d+(\.\d+)?)\s*", str(x))
    if not m:
        raise Refused(f"{who}: {x!r} is not a number")
    return float(m[1])


def meets(it, want, have):
    """True or False, or None when it cannot be compared. `have` is None when the setting is not in the export."""
    op = it["op"]
    if op in ("present", "absent"):
        return (have is not None) == (op == "present")
    if have is None:
        return None
    if str(have).startswith("hidden:"):
        return None
    low, w = str(have).strip().casefold(), [x.casefold() for x in split(want)] or [str(want).casefold()]
    if op in ("at-least", "at-most", "between"):
        try:
            n = number(have, "value")
        except Refused:
            return None
        lim = [float(x) for x in w]
        return n >= lim[0] if op == "at-least" else n <= lim[0] if op == "at-most" else lim[0] <= n <= lim[1]
    return {"equals": low == str(want).strip().casefold(), "one-of": low in w, "contains": all(x in low for x in w), "not-contains": not any(x in low for x in w)}[op]


# ---------- the systems
def systems(v, a, by):
    out, have = [], {i["source"] for i in v.all("item").values()}
    for r in table(a.file, "systems", "id", "what", "sources", "set_by"):
        src = split(r["sources"])
        if set(src) - have:
            raise Refused(f"{r['id']}: no items from {', '.join(set(src) - have)}")
        ps, old = [part(p) for p in split(r.get("parts"))], v.get("system", r["id"])
        s = {"id": r["id"], "what": r["what"], "where": places(r.get("where")), "control": yes(r.get("control") or "yes"), "safety": yes(r.get("safety")) or any("safety" in p for p in ps), "parts": ps, "sources": src, "set_by": r["set_by"], "owner": r.get("owner", ""), "cells": old["cells"] if old else {}, "reading": old["reading"] if old else None, "approved": None}
        if old and all(old[k] == s[k] for k in ("what", "where", "control", "safety", "parts", "sources", "set_by", "owner")):
            continue
        v.put("system", s["id"], s, a.by, by, "system recorded")
        out.append(s)
    return out


def system(v, id_):
    s = v.get("system", id_)
    if not s:
        raise Refused(f"no system {id_}")
    return s


def mine(v, s):
    return [i for i in v.all("item").values() if i["source"] in s["sources"]]


def cellof(s, item):
    return s["cells"].setdefault(item, {"choice": None, "trial": None, "value": None, "test": None})


def pair(v, a):
    s, it = system(v, a.system), v.get("item", a.item)
    if not it:
        hit = [i for i in mine(v, s) if i["id"].split("/", 1)[1] == a.item]
        if len(hit) != 1:
            raise Refused(f"no item {a.item} for {a.system}" if not hit else f"{a.item} is in several sources; name the source too")
        it = hit[0]
    if it["source"] not in s["sources"]:
        raise Refused(f"{it['id']} does not belong to {a.system}")
    return s, it, cellof(s, it["id"])


def proof(path):
    if not path or not os.path.isfile(path):
        raise Refused("an evidence file is needed")
    return {"file": os.path.basename(path), "path": os.path.abspath(path), "sha256": sha(path)}


def said(a, by, n=4):
    if by == "agent":
        stated(by, a.model, a.session)
    if words(a.observed) < n or W.EMPTY.match(a.observed):
        raise Refused("say in --observed what was done and seen. 'Compliant' shows nothing")
    return {"observed": a.observed, "who": a.by, "by": by, "model": a.model, "session": a.session, "on": today().isoformat()}


def careful(it, s):
    """Does somebody have to try it first?"""
    return bool(it["risk"]) and (s["control"] or s["safety"])


def state(it, s):
    c = s["cells"].get(it["id"]) or {"choice": None, "trial": None, "value": None, "test": None}
    ch = c["choice"]
    if ch and ch["kind"] == "not-applicable":
        return "not applicable", ch["reason"]
    if ch and ch["kind"] == "inherited":
        return ("inherited", f"from {ch['from']} until {ch['until']}") if Q.day(ch["until"]) >= today() else ("not read", f"the evidence of {ch['from']} ended on {ch['until']}")
    if it.get("kind", "technical") == "procedural":
        return done_by(c.get("manual"), "manual action", "a person has to do it")
    if c["test"] and c["test"]["result"] == "fail":
        return "broken", c["test"]["observed"]
    x = c["value"]
    if not x or x["right"] is None:
        return "not read", x["why"] if x else "nobody looked yet"
    if not x["right"]:
        return "differs", x["why"]
    if (today() - Q.day(x["on"])).days > OLD:
        return "old", f"looked at on {x['on']}"
    return ("works", c["test"]["observed"]) if c["test"] else ("set", "no test yet")


def done_by(m, open_, why):
    """The state of a manual action."""
    if not m:
        return open_, why
    if Q.day(m["until"]) < today():
        return open_, f"what {m['who']} confirmed ended on {m['until']}"
    return "confirmed", f"{m['observed']} ({m['who']}, until {m['until']})"


def choose(v, a):
    s, it, c = pair(v, a)
    if words(a.reason) < 5:
        raise Refused("say in --reason why")
    if s["safety"] and a.role != "functional-safety":
        raise Refused(f"{s['id']} touches safety; a person with --role functional-safety has to decide this")
    ch = {"kind": a.kind, "reason": a.reason, "who": a.by, "on": today().isoformat()}
    if a.kind == "inherited":
        if not a.source_ or not a.until or not a.evidence:
            raise Refused("inherited needs --from WHO, --until DATE and --evidence from there. A sentence in a contract is not evidence that it works")
        if Q.day(a.until) < today() or (Q.day(a.until) - today()).days > 400:
            raise Refused("--until has to be a date within the next 13 months, so somebody looks again")
        ch.update({"from": a.source_, "until": Q.day(a.until).isoformat(), "evidence": proof(a.evidence)})
    if a.kind == "value":
        if not a.value or not it["op"]:
            raise Refused("give --value, for an item with a comparison")
        if it["op"] in ("at-least", "at-most", "between"):
            [number(x, it["id"]) for x in split(a.value)]
        ch["value"] = a.value
    c.update(choice=ch, test=None, value=None if a.kind == "value" else c["value"])
    s["approved"] = None
    if a.kind == "value" and s["reading"]:
        judge_value(v, s, it, s["reading"])
    v.put("system", s["id"], s, a.by, "person", f"{it['id']}: {a.kind}")
    return s, it


def trial(v, a, by):
    s, it, c = pair(v, a)
    c["trial"], s["approved"] = dict(said(a, by), evidence=proof(a.evidence)), None
    v.put("system", s["id"], s, a.by, by, f"{it['id']}: tried first")
    return s, it


def approve(v, a):
    s = system(v, a.system)
    lack = [i["id"] for i in mine(v, s) if i.get("kind", "technical") != "procedural" and careful(i, s) and not cellof(s, i["id"])["trial"] and (cellof(s, i["id"])["choice"] or {}).get("kind") not in ("not-applicable", "inherited")]
    if lack:
        raise Refused(f"{len(lack)} items can disturb control, and nobody tried them first: {', '.join(lack[:12])}{' and more' if len(lack) > 12 else ''}. Use trial on a test system, or choose")
    bare = [i["id"] for i in mine(v, s) if i.get("kind", "technical") != "procedural" and not i["rules"] and (cellof(s, i["id"])["choice"] or {}).get("kind") != "not-applicable" and not i["test"]]
    if bare:
        raise Refused(f"{len(bare)} items have neither a design rule nor a test, so nobody can show that they work: {', '.join(bare[:12])}. Fill in `rule` or `test`")
    if s["safety"] and a.role != "functional-safety":
        raise Refused(f"{s['id']} touches safety; a person with --role functional-safety has to approve it")
    s["approved"] = {"who": a.by, "on": today().isoformat(), "role": a.role}
    v.put("system", s["id"], s, a.by, "person", "baseline approved")


# ---------- reading exports
def flat(d, pre=""):
    if isinstance(d, dict):
        return {k: x for a, b in d.items() for k, x in flat(b, f"{pre}/{a}" if pre else str(a)).items()}
    if isinstance(d, list):
        if all(not isinstance(x, (dict, list)) for x in d):
            return {pre: "; ".join(map(text_of, d))}
        return {k: x for n, b in enumerate(d) for k, x in flat(b, f"{pre}/{n}").items()}
    return {pre: text_of(d)}


text_of = lambda x: "" if x is None else {True: "true", False: "false"}[x] if isinstance(x, bool) else str(x)


def settings(path):
    """An export of settings as {name: value}: CSV, JSON, INI, .reg, `name = value`, `name: value`, or lines such as a switch configuration."""
    with open(path, "rb") as fh:
        raw = fh.read(F.LIMIT)
    body = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    out, low = {}, path.lower()

    def add(k, x):
        k, x = " ".join(k.split()), x.strip()
        if k:
            out[k] = f"{out[k]}; {x}" if k in out and x not in split(out[k]) else x
    if low.endswith(".json"):
        for k, x in flat(json.loads(body)).items():
            add(k, x)
    elif low.endswith(".csv"):
        for r in table(path, "settings", "setting"):
            add(r["setting"], r.get("value", ""))
    else:
        head = ""
        for ln in body.splitlines():
            t = ln.strip()
            if not t or t[0] in "#;!" or t.startswith("//"):
                continue
            if re.fullmatch(r"\[.+\]", t):
                head = t[1:-1] + "/"
                continue
            m = re.match(r'"((?:[^"\\]|\\.)*)"\s*=\s*(.*)$', t) or re.match(r"([^=:\s][^=:]*?)\s*(?:=|:\s)\s*(.*)$", t)
            if m:
                x = m[2].strip().strip('"')
                add(head + m[1], str(int(x[6:], 16)) if re.fullmatch(r"dword:[0-9a-fA-F]{8}", x) else x)
            else:       # `PermitRootLogin no`, `ip http secure-server`, `no ip http server`
                w = t.split(None, 1)
                if ln[:1].isspace() is False and re.fullmatch(r"[A-Z][A-Za-z0-9]+", w[0]) and len(w) == 2:
                    add(w[0], w[1])
                else:
                    add("no " + t[3:] if t.startswith("no ") else t, "configured")
    if not out:
        raise Refused(f"{path}: no settings were found")
    return {k: hide(k, x) for k, x in out.items()}


def hide(name, x):
    """Passwords and keys are never kept, only whether they changed."""
    if PLAIN.match(x) or not x:
        return x
    line = f"{name}={x}"
    if SECRET_NAME.search(name.split("/")[-1]) or SECRETS.search(line) or re.search(r"(?i)-----BEGIN|\b(password|secret|community|key)\b\s+\S*\s*\S{4,}", x):
        return "hidden:" + digest([name, x])[:12]
    return x


def clean_name(k):
    """A line such as `snmp-server community PUBLIC ro` holds the secret in its name."""
    m = re.match(r"(?i)(.*?\b(?:password|secret|community|key-string|pre-shared-key|psk)\b)\s+(\S.*)$", k)
    return f"{m[1]} (hidden:{digest([m[2]])[:12]})" if m else k


def judge_value(v, s, it, reading):
    if not it["op"]:
        return
    c, have = cellof(s, it["id"]), {k.casefold(): x for k, x in reading["values"].items()}.get(it["setting"].casefold())
    want = c["choice"]["value"] if c["choice"] and c["choice"]["kind"] == "value" else it["expected"]
    ok = meets(it, want, have)
    text = f"{it['setting']} is {have if have is not None else 'not in the export'}. Wanted: {OPS[it['op']]}{want}"
    old = c["value"]
    c["value"] = {"right": ok, "have": have, "why": text, "on": reading["taken"], "who": reading["by"], "from": reading["file"]}
    if not old or old.get("have") != have:
        c["test"] = None        # what was tested is not what is there now


def read(v, a, by):
    if by == "agent":
        stated(by, a.model, a.session)
    s, taken = system(v, a.system), Q.day(a.taken).isoformat() if a.taken else today().isoformat()
    if Q.day(taken) > today() or s["reading"] and taken < s["reading"]["taken"]:
        raise Refused("the export is from the future, or older than the last one")
    values = {clean_name(k): x for k, x in settings(a.file).items()}
    old = s["reading"]
    s["reading"] = {"file": os.path.basename(a.file), "sha256": sha(a.file), "taken": taken, "by": a.by, "values": values}
    for it in mine(v, s):
        judge_value(v, s, it, s["reading"])
    diff = [(k, old["values"].get(k), values.get(k)) for k in sorted(set(old["values"]) | set(values)) if old["values"].get(k) != values.get(k)] if old else []
    v.put("system", s["id"], s, a.by, by, "settings read")
    return s, [settle(v, s, d, a, by) for d in diff]


def settle(v, s, d, a, by):
    """Each difference to the last reading belongs to an approved change, or becomes one that nobody approved."""
    k, was, is_ = d
    text = f"{k}: {was if was is not None else 'not there'} -> {is_ if is_ is not None else 'not there'}"
    why = "nobody approved it"
    for c in v.all("change").values():
        if s["id"] not in c["systems"] or c["setting"].casefold() != k.casefold():
            continue
        if s["id"] in c["seen"] and c["seen"][s["id"]] == is_:
            continue
        if not c["approved_by"] or not c["approved_on"]:
            why = f"{c['id']} names it, but nobody approved it"
        elif Q.day(c["approved_on"]) > Q.day(s["reading"]["taken"]):
            why = f"{c['id']} was approved on {c['approved_on']}, after it was already in place"
        elif (c["to"] or "").casefold() != (is_ or "").casefold():
            why = f"{c['id']} approved {c['to'] or 'its removal'}, not this"
        else:
            c["seen"][s["id"]] = is_
            v.put("change", c["id"], c, a.by, by, f"seen on {s['id']}")
            if set(c["seen"]) >= set(c["systems"]):
                result(v, f"{c['id']}-VALUE", "pass", f"read on {s['reading']['taken']}: {text}", a.by, by, s["reading"]["sha256"], a.file)
            return c["id"], text, True
    id_ = f"UNAPPROVED-{digest([s['id'], k, was, is_, s['reading']['taken']])[:6].upper()}"
    c = {"id": id_, "what": f"{s['id']}: {text}", "setting": k, "systems": [s["id"]], "from": was, "to": is_, "made_by": "", "approved_by": "", "approved_on": "", "reason": why, "item": "", "where": s["where"], "seen": {s["id"]: is_}, "round": 1}
    make_checks(v, c, a.by, by, unapproved=True)
    return id_, text + f". {why[0].upper() + why[1:]}", False


def testable(it):
    if it.get("kind", "technical") == "procedural":
        raise Refused(f"{it['id']} is procedural. No setting and no test can show it. A person does it, and uses confirm")


def look(v, a, by, right, evidence):
    s, it, c = pair(v, a)
    testable(it)
    old = c["value"]
    c["value"] = {"right": right, "have": None, "why": a.observed, "on": today().isoformat(), "who": a.by, "from": evidence["file"], "evidence": evidence}
    if not right or not old or not old["right"]:
        c["test"] = None
    v.put("system", s["id"], s, a.by, by, f"{it['id']}: looked at")
    return s, it


def test(v, a, by):
    s, it, c = pair(v, a)
    x = said(a, by)
    testable(it)
    if not (c["value"] or {}).get("right") and a.result == "pass":
        raise Refused(f"{it['id']} is {state(it, s)[0]}. Read the setting first; a test without it does not show that this setting protects")
    makers = [s["set_by"]] + [ch["made_by"] for ch in v.all("change").values() if s["id"] in ch["systems"] and ch["setting"].casefold() == it["setting"].casefold() and it["setting"]]
    if any(same(m, a.by) for m in makers):
        raise Refused(f"{a.by} set it; somebody else has to test it")
    c["test"] = dict(x, result=a.result, evidence=proof(a.evidence))
    v.put("system", s["id"], s, a.by, by, f"{it['id']}: test {a.result}")
    return s, it


# ---------- requirements: what a test can show, and what only a person can
def require(v, refs, a, by):
    """Requirements that count here, whatever the benchmarks name. Other standards bring their own official names."""
    out = []
    for r in table(a.file, "requirements", "standard", "requirement"):
        std = next((s for s in (W.NIST, W.COMPONENT, W.SYSTEM, W.LIFECYCLE, W.PROGRAM, "CCI") if re.sub(r"[^a-z0-9]", "", r["standard"].lower()) in re.sub(r"[^a-z0-9]", "", s.lower())), r["standard"])
        known = std in (W.NIST, W.COMPONENT, W.SYSTEM, W.LIFECYCLE, W.PROGRAM, "CCI")
        id_ = control(r["requirement"]) if std == W.NIST else r["requirement"]
        if known and std != "CCI" and name_of(id_, std, refs) == id_ or std == W.NIST and refs and (refs.get("nist", id_) or {"withdrawn": True})["withdrawn"]:
            raise Refused(f"{id_} is not a requirement of {std}, or it was withdrawn")
        if not known and not r.get("name"):
            raise Refused(f"{r['requirement']}: give the official name in `name`, because {std} is not known here")
        kind = r.get("class", "").lower() or (class_of(id_, std, refs) if known else "")
        if kind not in ("technical", "partial", "procedural"):
            raise Refused(f"{r['requirement']}: class is technical, partial or procedural")
        x = {"id": id_, "standard": std, "name": name_of(id_, std, refs) if known else f"{id_} {r['name']}", "class": kind, "action": r.get("action", ""), "owner": r.get("owner", ""), "items": split(r.get("items"))}
        lost = [i for i in x["items"] if not v.get("item", i)]
        if lost:
            raise Refused(f"{id_}: no item {', '.join(lost)}")
        v.put("requirement", f"{std}|{id_}", x, a.by, by, "requirement recorded")
        out.append(x)
    return out


def register(v, refs):
    """Every requirement in use: {key: requirement with its class, the controls that carry it out, and what is shown}."""
    out = {k: dict(x, given=True) for k, x in v.all("requirement").items()}
    every, manual = v.all("item"), v.all("manual")
    used = {i["id"]: [s for s in v.all("system").values() if i["source"] in s["sources"]] for i in every.values()}
    for i in every.values():
        if not used[i["id"]]:
            continue
        for std, rows in named(i, refs).items():
            for id_, name, kind in rows:
                x = out.setdefault(f"{std}|{id_}", {"id": id_, "standard": std, "name": name, "class": kind, "action": "", "owner": "", "items": [], "given": False})
                if i["id"] not in x["items"]:
                    x["items"].append(i["id"])
    for k, x in out.items():
        st = [(s["id"], i, state(every[i], s)[0]) for i in x["items"] for s in used.get(i, [])]
        x["seen"] = [f"{i} on {s}: {y}" for s, i, y in st]
        st = [y for *_, y in st if y != "not applicable"]
        if x["class"] == "procedural":
            x["state"], x["why"] = done_by(manual.get(k), "manual action", "a person has to do it")
            mine_ = [y for y in x["seen"] if every[y.split(" on ")[0]].get("kind") == "procedural" and not y.endswith("not applicable")]
            x["by_item"] = bool(mine_) and x["state"] != "confirmed"       # its items are the manual actions, so it is not listed twice
            if x["by_item"]:
                left = [y for y in mine_ if not y.endswith("confirmed")]
                x["state"], x["why"] = ("manual action", "; ".join(left)) if left else ("confirmed", "a person did it for every system")
        elif any(y in ("differs", "broken") for y in st):
            x["state"], x["why"] = "fails", "; ".join(y for y in x["seen"] if y.endswith(("differs", "broken")))
        elif not st or any(y not in GOOD for y in st):
            x["state"], x["why"] = "not tested", "no control is linked to it" if not st else "; ".join(y for y in x["seen"] if not y.endswith(GOOD))
        elif x["class"] == "partial":
            x["state"], x["why"] = done_by(manual.get(k), "supporting evidence", "the technical part works; a person has to show the rest")
        else:
            x["state"], x["why"] = "shown", "; ".join(x["seen"])
    return dict(sorted(out.items(), key=lambda x: (x[1]["standard"], [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", x[1]["id"])])))


def near(x, refs=None):
    """The crosswalk of one requirement: the closest requirements in the other standards."""
    got = [(W.NIST, f"{name_of(n, W.NIST, refs)} ({class_of(control(n), W.NIST, refs)})") for n in (refs.get("cci", x["id"]) or {}).get("nist", [])] if x["standard"] == "CCI" and refs else W.closest(x["id"], x["standard"])
    if x["standard"] == "CCI" and refs:
        got += [y for n in (refs.get("cci", x["id"]) or {}).get("nist", []) for y in W.closest(control(n), W.NIST)]
    return W.joined(got) or "nothing close to it is on this crosswalk; look in its own standard"


def confirm(v, refs, a):
    """A person says that the manual part of a requirement, or a procedural item on a system, was done."""
    until = Q.day(a.until)
    if until < today() or (until - today()).days > 400:
        raise Refused("--until has to be a date within the next 13 months, so somebody looks again")
    m = dict(said(a, "person", 5), until=until.isoformat(), evidence=proof(a.evidence))
    if a.system:
        s, it, c = pair(v, argparse.Namespace(system=a.system, item=a.requirement))
        if it.get("kind", "technical") != "procedural":
            raise Refused(f"{it['id']} is technical; use read, look and test")
        c["manual"] = m
        v.put("system", s["id"], s, a.by, "person", f"{it['id']}: manual action done")
        return f"{it['id']} on {s['id']}"
    reg = register(v, refs)
    hit = [k for k, x in reg.items() if a.requirement in (k, x["id"])]
    if len(hit) != 1:
        raise Refused(f"no requirement {a.requirement}" if not hit else f"{a.requirement} is in several standards: " + "; ".join(hit))
    x = reg[hit[0]]
    if x["class"] == "technical":
        raise Refused(f"{x['name']} is technical. A test shows it, not a confirmation")
    if x["class"] == "partial" and x["state"] in ("fails", "not tested"):
        raise Refused(f"{x['name']}: the technical part comes first. {x['state']}: {x['why']}")
    v.put("manual", hit[0], m, a.by, "person", "manual action done")
    return x["name"]


def manual_actions(v, refs):
    """What only people can do, in the form that the POA&M takes."""
    reg, out = register(v, refs), []
    for k, x in reg.items():
        if x["state"] in ("manual action", "supporting evidence") and not x.get("by_item"):
            out.append({"id": k, "fingerprint": digest([v.setting("project"), "manual", k])[:16], "class": x["class"], "requirement": x["name"], "standard": x["standard"], "owner": x["owner"],
                        "title": f"Human manual action: {x['standard']} {x['name']}"[:300], "what": x["action"] or ("Show with documents, interviews or observation what no test can show: who decided, who does it, how often, and that it is done" if x["class"] == "procedural" else "The technical part was tested. Show the rest with documents, interviews or observation"),
                        "supporting_evidence": "; ".join(x["seen"]), "crosswalk": f"{x['standard']}: {x['name']} ({x['class']}) | " + (f"Closest in {near(x, refs)}" if ": " in near(x, refs) else f"Closest: {near(x, refs)}")})
    for s in v.all("system").values():
        for i in mine(v, s):
            if state(i, s)[0] == "manual action":
                out.append({"id": f"{s['id']}|{i['id']}", "fingerprint": digest([v.setting("project"), "manual", s["id"], i["id"]])[:16], "class": "procedural", "requirement": f"{s['id']}: {i['title']}", "standard": i["source"], "owner": s["owner"], "title": f"Human manual action: {s['id']}: {i['title']}"[:300], "what": i["test"] or i["how"][:300] or "Do it, and keep evidence", "supporting_evidence": "", "crosswalk": cross_item(i, refs)})
    return out


def cross_item(it, refs):
    got = named(it, refs)
    own = [(s, f"{n} ({k})") for s, x in got.items() for _, n, k in x]
    return W.joined(own + [y for s, x in got.items() for i, *_ in x for y in W.closest(i, s) if y[0] not in got]) or W.cross_text(it["rules"])


def cross_change(v, c, refs):
    """The requirements of the benchmark items for this setting. Without one, those of its design rules."""
    hit = [i for i in v.all("item").values() if i["setting"] and i["setting"].lower() == c["setting"].lower()]
    return " | ".join(dict.fromkeys(cross_item(i, refs) for i in hit[:3])) if hit else W.cross_text(c["rules"])


# ---------- changes, and the checks that all skills share
def item_of(v, c):
    return next((i for i in v.all("item").values() if i["setting"] and i["setting"].casefold() == c["setting"].casefold() and any(i["source"] in s["sources"] for s in map(lambda x: system(v, x), c["systems"]))), None)


def make_checks(v, c, who, by, unapproved=False):
    ss, it = [system(v, i) for i in c["systems"]], item_of(v, c)
    alike = [s["id"] for s in v.all("system").values() if s["id"] not in c["systems"] and s["reading"] and c["setting"].casefold() in {k.casefold() for k in s["reading"]["values"]}]
    proto = any(p.startswith(("protocol", "conduit", "peripheral", "logic")) for s in ss for p in s["parts"])
    on = {"always": True, "interface": bool(not it or it["risk"] or it["interface"] or unapproved or it["interface"] is None and (proto or any(s["control"] for s in ss))), "safety": any(s["safety"] for s in ss), "alike": bool(alike), "unapproved": unapproved}
    c.update(safety=on["safety"], rules=it["rules"] if it else [], benchmark=it["id"] if it else "", parts=sorted({p for s in ss for p in s["parts"]}))
    v.put("change", c["id"], c, who, by, "change recorded" if c["round"] == 1 else "change made again, every check is due again")
    f = [RULES[r]["test"] for r in c["rules"][:2]]
    tell = (it or {}).get("test") or " ".join(f) or "Try what the setting has to stop or allow."
    for k in CHECKS.values():
        if on[k["when"]]:
            x = {"id": f"{c['id']}-{k['key']}", "change": c["id"], "key": k["key"], "skill": k["skill"], "question": k["ask"].format(test=tell, alike=", ".join(alike)), "round": c["round"], "state": "open", "observed": None, "who": None, "kind": None, "on": None, "evidence": None, "evidence_sha256": None}
            v.put("check", x["id"], x, who, by, "check is due")
    if unapproved:
        result(v, f"{c['id']}-APPROVED", "fail", f"no approval was found: {c['reason']}", "controls.py", "tool", None, None)


def change(v, a, by):
    out = []
    for r in table(a.file, "changes", "id", "systems", "setting", "what"):
        ss = split(r["systems"])
        for i in ss:
            system(v, i)
        if not re.fullmatch(r"[\w.]+(-[\w.]+)*", r["id"]):
            raise Refused(f"{r['id']}: use letters, digits, dots and dashes for the ID")
        old = v.get("change", r["id"])
        c = {"id": r["id"], "what": r["what"], "setting": r["setting"], "systems": ss, "from": r.get("from") or None, "to": r.get("to") or None, "made_by": r.get("made_by", ""), "approved_by": r.get("approved_by", ""), "approved_on": Q.day(r["approved_on"]).isoformat() if r.get("approved_on") else "",
             "reason": r.get("reason", ""), "item": r.get("item", ""), "where": sorted({w for i in ss for w in split(system(v, i)["where"])}), "seen": {}, "round": 1}
        c["where"] = ", ".join(c["where"])
        c["to"] = c["to"] and hide(c["setting"], c["to"])
        c["from"] = c["from"] and hide(c["setting"], c["from"])
        if old:
            keys = ("what", "setting", "systems", "from", "to", "made_by", "approved_by", "approved_on", "reason", "item")
            if all(old[k] == c[k] for k in keys):
                continue
            if all(old[k] == c[k] for k in ("setting", "systems", "to")):      # only the papers changed
                v.put("change", c["id"], dict(old, **{k: c[k] for k in keys}), a.by, by, "change updated")
                out.append((c, False))
                continue
            c["round"] = old["round"] + 1
        make_checks(v, c, a.by, by)
        out.append((c, True))
    return out


def result(v, id_, res, observed, who, by, sum_=None, path=None, on=None):
    x = v.get("check", id_)
    if not x:
        return None
    x.update(state=res, observed=observed, who=who, kind="person" if by == "person" else "agent", on=on or today().isoformat(), evidence=os.path.basename(path) if path else None, evidence_sha256=sum_ or (sha(path) if path else None))
    v.put("check", id_, x, who, by, f"check: {res}")
    if x["key"] == "EFFECT" and res in ("pass", "fail"):        # the same test also answers for the benchmark item
        c = v.get("change", x["change"])
        for i in c["systems"] if c["benchmark"] else []:
            s = system(v, i)
            k = cellof(s, c["benchmark"])
            if res == "fail" or (k["value"] or {}).get("right"):
                k["test"] = {"observed": observed, "who": who, "by": by, "model": None, "session": None, "on": x["on"], "result": res, "evidence": None, "check": id_}
                v.put("system", i, s, who, by, f"{c['benchmark']}: test {res}, from {id_}")
    return x


def check(v, a, by):
    x = v.get("check", a.check)
    if not x:
        raise Refused(f"no check {a.check}; see checks")
    said(a, by)
    c = v.get("change", x["change"])
    if a.result == "not-needed":
        if by == "agent":
            raise Refused("only a person can say that a check is not needed")
        if x["key"] == "SAFE" and a.role != "functional-safety":
            raise Refused("a person with --role functional-safety has to decide this")
    else:
        proof(a.evidence)
        if same(a.by, c["made_by"]):
            raise Refused(f"{a.by} made the change; somebody else has to check it")
        if x["key"] == "SAFE" and a.result == "pass" and (by == "agent" or a.role != "functional-safety"):
            raise Refused("a person with --role functional-safety has to confirm this")
        if x["key"] == "IO" and a.result == "pass" and production(c["where"]) and by == "agent":
            raise Refused("the change is in production; a person confirms this check, and says where it was tested")
    return result(v, x["id"], a.result, a.observed, a.by, by, None, a.evidence)


def share_data(v, refs=None):
    keep = ("id", "change", "question", "skill", "round", "state", "observed", "evidence", "evidence_sha256", "who", "kind", "on")
    return {"tool": "controls-and-benchmarks", "project": v.setting("project"), "generated": now(),
            "changes": [{"id": c["id"], "what": c["what"], "where": c["where"], "made_by": c["made_by"], "approved_by": c["approved_by"], "approved_on": c["approved_on"], "safety": "yes" if c["safety"] else "", "item": c["item"], "crosswalk": cross_change(v, c, refs)} for c in v.all("change").values()],
            "manual_actions": manual_actions(v, refs),
            "checks": [{k: x[k] for k in keep} for x in v.all("check").values()]}


@attribution.traced
def share(v, refs, a, by):
    """One list, in the form that each skill reads. The ID of a check is the same everywhere, so its result finds the way back."""
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    exposure.keep_private(a.out)
    n, cs, live = {}, v.all("change"), [x for x in v.all("check").values() if x["state"] == "open"]
    failed = [x for x in v.all("check").values() if x["state"] == "fail"]
    name = lambda c: ";".join(STACK[p]["name"].split(" (")[0] for p in c["parts"])
    pr = lambda c: "critical" if c["safety"] else "high"

    def write(file, head, rows):
        n[file] = len(rows)
        with open(os.path.join(a.out, file), "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(head)
            w.writerows(rows)
    with open(os.path.join(a.out, "change-checks.json"), "w", encoding="utf-8") as fh:
        json.dump(share_data(v, refs), fh, indent=2, ensure_ascii=False)
    n["change-checks.json"] = len(v.all("check"))
    acts = manual_actions(v, refs)
    write("manual-actions-for-people.csv", ["id", "class", "standard", "requirement", "what_a_person_does", "supporting_evidence", "owner", "crosswalk", "done_by", "done_on", "evidence"], [[x["id"], x["class"], x["standard"], x["requirement"], x["what"], x["supporting_evidence"], x["owner"], x["crosswalk"], "", "", ""] for x in acts])
    of = lambda *k: [(x, cs[x["change"]]) for x in live if x["key"] in k]
    write("work-for-verification.csv", ["id", "work", "who", "result", "priority", "crosswalk"], [[x["id"], f"{c['what']} ({c['setting']}: {c['from'] or 'not there'} -> {c['to'] or 'removed'}). {x['question']}", c["made_by"] or "not recorded", "not checked yet", pr(c), cross_change(v, c, refs)] for x, c in of("EFFECT", "BACK")])
    write("needs-for-validation.csv", ["id", "kind", "need", "user", "situation", "covered_by", "parts", "stage", "priority", "crosswalk"], [[x["id"], "safety" if c["safety"] else "scenario", f"After {c['what']}: people can still operate, maintain, get in during an emergency, and recover", "The people who work with it", c["where"] or "where it is used", "", name(c), "", pr(c), cross_change(v, c, refs)] for x, c in of("USE")])
    write("lots-for-quality-control.csv", ["id", "kind", "what", "made_by", "approved_by", "approved_on", "where", "parts", "because", "safety", "item", "crosswalk"], [[x["id"], "change", f"{c['what']} ({c['setting']}: {c['from'] or 'not there'} -> {c['to'] or 'removed'})", c["made_by"] or "not recorded", c["approved_by"], c["approved_on"], c["where"], name(c), "planned", "yes" if c["safety"] else "no", c["item"], cross_change(v, c, refs)] for x, c in of("APPROVED")])
    write("requests-for-dynamic-testing.csv", ["id", "change", "what_changed", "question", "parts", "where_it_runs", "test_where", "production_needs", "approved_by_person", "crosswalk"], [[x["id"], c["id"], f"{c['setting']}: {c['from'] or 'not there'} -> {c['to'] or 'removed'}", x["question"], name(c), c["where"], "development or test", "a written approval by a person, for this test and time", "", cross_change(v, c, refs)] for x, c in of("IO")])
    write("requests-for-safety.csv", ["id", "change", "what_changed", "question", "where_it_runs", "confirmed_by_functional_safety", "crosswalk"], [[x["id"], c["id"], f"{c['setting']}: {c['from'] or 'not there'} -> {c['to'] or 'removed'}", x["question"], c["where"], "", cross_change(v, c, refs)] for x, c in of("SAFE")])
    write("cases-for-corrective-action.csv", ["id", "kind", "what", "when", "where", "lens", "severity", "parts", "items", "crosswalk"], [[x["id"], "change-violation" if x["key"] == "APPROVED" else "failed-test", f"{c['what']}. {x['observed']}", x["on"], c["where"], ("safety;" if c["safety"] else "") + "quality;security", pr(c), name(c), c["item"] if c["item"].startswith("PL-") else "", cross_change(v, c, refs)] for x, c in [(x, cs[x["change"]]) for x in failed]])
    late = [(s, i) for s in v.all("system").values() for i in mine(v, s) if state(i, s)[0] in ("works", "set", "old") and i["op"]]
    write("maintenance-for-quality-control.csv", ["id", "about", "subject", "phase", "type", "task", "test", "every_days", "low", "high", "lead_days", "last_done", "owner", "class", "parts", "where"],
          [[f"KB-{s}", "asset", s, "operate", "preventive", f"Export the settings of {s}, and run read", "0 differences without an approved change", OLD - 14, "", "", 14, system(v, s)["reading"]["taken"] if system(v, s)["reading"] else "", system(v, s)["owner"] or "Owner of the system", "critical" if system(v, s)["safety"] else "major", ";".join(system(v, s)["parts"]), system(v, s)["where"]] for s in dict.fromkeys(s["id"] for s, _ in late)])
    if a.poam:
        t = Tracker(a.poam)
        got = t.load(os.path.join(a.out, "change-checks.json"), a.by, by)
        n[f"POA&M {os.path.basename(a.poam)}"] = ", ".join(f"{k} {x}" for x, k in got.items()) or "nothing new"
    return n


def collect(v, refs, a, by):
    """Results that other skills found for the shared checks."""
    out, all_ = [], v.all("check")

    def take(id_, res, observed, who, kind, src, on=None):
        x = all_.get(id_)
        if not x or res not in ("pass", "fail", "not-needed") or x["state"] == res and x["observed"] == observed:
            return
        if same(who, v.get("change", x["change"])["made_by"]) and res == "pass":
            out.append(f"{id_}: NOT taken. {who} made the change")
            return
        if x["key"] == "SAFE" and res == "pass" and kind != "person":
            out.append(f"{id_}: NOT taken. A functional safety person has to confirm it")
            return
        result(v, id_, res, observed, who, "person" if kind == "person" else "agent", sha(src) if src else None, src, on)
        out.append(f"{id_}: {res}, {who}")
    if a.poam:
        for c in Tracker(a.poam).checks():
            x = all_.get(c["id"])
            if x and c["round"] == x["round"]:
                take(c["id"], c["state"], c["observed"], c["who"] or "", c["kind"], None, (c["at"] or "")[:10])
        for x in manual_actions(v, refs):       # what a person did, and recorded on the punch list
            for d in Tracker(a.poam).manual_done(x["fingerprint"]):
                m = {"observed": d["observed"], "who": d["who"], "by": "person", "model": None, "session": None, "on": d["on"], "until": d["until"], "evidence": None}
                sid, _, iid = x["id"].partition("|")
                if v.get("system", sid):
                    s = system(v, sid)
                    cellof(s, iid)["manual"] = m
                    v.put("system", sid, s, a.by, by, f"{iid}: manual action done, from the POA&M")
                else:
                    v.put("manual", x["id"], m, a.by, by, "manual action done, from the POA&M")
                out.append(f"{x['requirement'][:80]}: confirmed, {d['who']}")
    for path, tool, good, bad in ((a.verification, "independent-verification", "verified", "failed"), (a.validation, "validation", "validated", "failed")):
        if path:
            for c in report_of(path, tool)["claims"]:
                res = {good: "pass", bad: "fail"}.get(c["state"])
                got = [r for k in c["checks"] for r in k["results"]]
                if res and got:
                    r = next((r for r in got if r["result"] == res), got[-1])
                    take(c["id"], res, f"{c['state']} by {tool}: {r['observed']}", c["reviewed_by"] or r["who"], r["kind"], path)
    if a.quality:
        for lot in report_of(a.quality, "quality-control")["lots"]:
            res = {"released": "pass", "rejected": "fail"}.get(lot["state"])
            if res:
                who = (lot.get("released") or {}).get("by") if isinstance(lot.get("released"), dict) else lot.get("released_by")
                take(lot["id"], res, f"{lot['state']} by quality-control", who or "quality-control", "person" if who else "agent", a.quality)
    if a.corrective:
        for c in report_of(a.corrective, "corrective-action")["cases"]:
            hit = [x for x in all_.values() if x["key"] == "CAUSE" and f"{x['change']}-APPROVED" == c["id"]]
            if hit and c["state"] == "closed":
                take(hit[0]["id"], "pass", f"case {c['id']} is closed: " + ("; ".join(c["causes"][r]["cause"] for r in c["roots"]) or "corrected"), c["closed"]["by"], "person", a.corrective)
    return out


def report_of(path, tool):
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    if d.get("tool") != tool:
        raise Refused(f"{path} is not a report of {tool}")
    if d.get("history_problems"):
        raise Refused(f"{path}: its history has a problem, so nothing is taken from it")
    return d


# ---------- what is open, and the report
def open_things(v):
    out = []
    for s in sorted(v.all("system").values(), key=lambda s: (not s["safety"], not s["control"])):
        for it in sorted(mine(v, s), key=lambda i: ("critical", "major", "minor").index(i["class"])):
            st, why = state(it, s)
            if st not in GOOD:
                out.append((s["id"], it, st, why))
        if not s["approved"]:
            out.append((s["id"], None, "not approved", "a person has to approve the baseline"))
    return out


def evidence_problems(v):
    every = [(f"{s['id']} {i}", (c[k] or {}).get("evidence")) for s in v.all("system").values() for i, c in s["cells"].items() for k in ("choice", "trial", "value", "test", "manual") if k in c] + [(k, m.get("evidence")) for k, m in v.all("manual").items()]
    return [f"{k}: evidence {e['file']} is missing or was changed" for k, e in every if e and (not os.path.exists(e["path"]) or sha(e["path"]) != e["sha256"])]


@attribution.traced
def report(v, refs, out):
    exposure.keep_private(out)
    ss, cs, ks, bad = v.all("system"), v.all("change"), v.all("check"), v.problems() + evidence_problems(v)
    rows = [(s, i, *state(i, s)) for s in ss.values() for i in mine(v, s)]
    n = {k: sum(r[2] == k for r in rows) for k in STATES}
    page = [f"# Controls report: {v.setting('project')}", "", f"{now()}. **Shown to work: {n['works']}. Set, but not shown to protect: {n['set']}. Not the approved value: {n['differs']}. Do not protect: {n['broken']}. Not looked at, or too long ago: {n['not read'] + n['old']}. Waiting for a manual action of a person: {len(manual_actions(v, refs))}.**", "", "No percentage is given on purpose: one open control can matter more than all the others.", "",
            "| State | Controls | Meaning |", "|---|---|---|"] + [f"| {k.capitalize()} | {x} | {STATES[k]} |" for k, x in n.items() if x]
    page += ["", "## The systems", "", "| System | What | Where | Control, safety | Settings read | Baseline approved |", "|---|---|---|---|---|---|"]
    page += [f"| {s['id']} | {cell(s['what'])} | {cell(s['where'])} | {'control' if s['control'] else 'office'}{', safety' if s['safety'] else ''} | {s['reading']['taken'] + ', ' + cell(s['reading']['file']) + ', sha256 ' + s['reading']['sha256'][:12] if s['reading'] else '**never**'} | {s['approved']['who'] + ', ' + s['approved']['on'] if s['approved'] else '**no**'} |" for s in ss.values()]
    reg = register(v, refs)
    if reg:
        people = manual_actions(v, refs)
        page += ["", "## Requirements", "", "Technical requirements are tested. For partial ones, the test is only supporting evidence. Procedural ones cannot be tested, and are a manual action for a person.", "", "| State | Requirements | Meaning |", "|---|---|---|"] + [f"| {k.capitalize()} | {sum(x['state'] == k for x in reg.values())} | {t} |" for k, t in SHOWN.items() if any(x["state"] == k for x in reg.values())]
        page += ["", "| Standard | Requirement: ID and official name | Class | State | Controls that carry it out | Crosswalk: closest in the other standards |", "|---|---|---|---|---|---|"] + [f"| {x['standard']} | {cell(x['name'])} | {x['class']} | {x['state'] if x['state'] in ('shown', 'confirmed') else '**' + x['state'] + '**'} | {cell(x['why'] if x['state'] in ('confirmed', 'manual action') else '; '.join(x['seen']) or x['why'])} | {cell(near(x, refs).replace(' | ', '<br>'))} |" for x in reg.values()]
        if people:
            page += ["", "### Human manual actions", "", "They are on the POA&M too. Only a person can finish them, with evidence and an end date.", "", "| Requirement | Class | What a person does | Supporting evidence |", "|---|---|---|---|"] + [f"| {cell(x['standard'] + ' ' + x['requirement'])} | {x['class']} | {cell(x['what'])} | {cell(x['supporting_evidence']) or 'none'} |" for x in people]
    if cs:
        page += ["", "## Changes, and the checks that all skills share", "", "Each check has the same ID in every skill, on the POA&M and on the dashboard.", ""]
        for c in cs.values():
            mine_ = [x for x in ks.values() if x["change"] == c["id"]]
            page += [f"### {c['id']}: {cell(c['what'])}", "", f"{cell(c['setting'])}: {cell(c['from'] or 'not there')} -> {cell(c['to'] or 'removed')}. On: {', '.join(c['systems'])}. Made by {c['made_by'] or '**nobody knows**'}. Approved by {c['approved_by'] + ', ' + c['approved_on'] if c['approved_by'] else '**nobody**'}." + (f" Design rule: {', '.join(c['rules'])}." if c["rules"] else "") + (" **Touches safety.**" if c["safety"] else ""), "",
                     "| Check | Skill or person | State | What was seen |", "|---|---|---|---|"] + [f"| {x['id']}: {cell(x['question'])} | `{x['skill']}` | {'**' + x['state'] + '**' if x['state'] in ('open', 'fail') else x['state']} | {cell(x['observed'])}{' (' + x['who'] + ')' if x['who'] else ''} |" for x in mine_] + [""]
    for s in ss.values():
        page += ["", f"## {s['id']}: {s['what']}", "", "| Control | Kind | Weight | State | Seen | Design rule | Crosswalk: ID and official name | Can it disturb? |", "|---|---|---|---|---|---|---|---|"]
        for x, it, st, why in sorted([r for r in rows if r[0] is s], key=lambda r: (r[2] in GOOD, ("critical", "major", "minor").index(r[1]["class"]))):
            t = s["cells"].get(it["id"], {})
            close = "<br>".join(f"**{y.partition(': ')[0]}:** {cell(y.partition(': ')[2])}" for y in cross_item(it, refs).split(" | "))
            page.append(f"| {it['id']}: {cell(it['title'])[:220]} | {it['kind']} | {it['class']} | {st if st in GOOD else '**' + st + '**'} | {cell(why)[:260]} | {', '.join(it['rules']) or cell(it['no_rule'])} | {close} | {'; '.join(it['risk']) + ('. Tried first: ' + cell(t['trial']['observed']) if t.get('trial') else '. **Not tried first**' if careful(it, s) else '') if it['risk'] else 'not known to'} |")
    used = [r for r in RULES if any(r in i["rules"] for _, i, _, _ in rows) or any(r in c["rules"] for c in cs.values())]
    if used:
        page += ["", "## Crosswalk of the design rules", ""] + W.cross_table(used, lambda r: cci_of(refs, r))
    page += ["", "## Limits of this report", "", "- It shows what was in the exports on the day they were taken. An export can leave something out.", "- A setting can be right and still not protect, and a protection can be missing from the benchmark.", "- The crosswalk and the classes were written for this catalog, and are not an official mapping. A shown requirement means that its controls here work, not that the whole standard is met.", "- It supports your decision. It is not an authorization, an audit or a certificate.",
             f"- References: {refs.dates() if refs else 'none were used'}.", f"- History: {'complete, nothing was changed' if not bad else 'PROBLEM: ' + '; '.join(bad)}"]
    with open(os.path.join(out, "controls-report.md"), "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\n{3,}", "\n\n", "\n".join(page) + "\n"))
    with open(os.path.join(out, "controls-report.json"), "w", encoding="utf-8") as fh:
        json.dump(dict(share_data(v, refs), requirements=[dict(x, crosswalk=near(x, refs)) for x in reg.values()], crosswalk={r: [{"standard": s, "requirement": x} for s, x in W.crosswalk(r) + cci_of(refs, r, 10 ** 6)] for r in used}, count=n, history_problems=bad, references=refs.sources() if refs else [], controls=[{"system": s["id"], "item": i["id"], "title": i["title"], "kind": i.get("kind", "technical"), "class": i["class"], "state": st, "seen": why, "rules": i["rules"], "nist": i["nist"], "cci": i["cci"], "iec": i["iec"], "crosswalk": [{"standard": s_, "id": i_, "requirement": n_, "class": k_} for s_, x_ in named(i, refs).items() for i_, n_, k_ in x_], "may_disturb": i["risk"]} for s, i, st, why in rows]), fh, indent=2, ensure_ascii=False)
    left = [x for x in ks.values() if x["state"] in ("open", "fail")]
    return bool(rows) and all(r[2] in GOOD for r in rows) and all(x["state"] in ("shown", "confirmed") for x in reg.values()) and all(s["approved"] for s in ss.values()) and not left and not bad, n, len(left)


def finding(v, s, it, text, refs=None):
    return {"fingerprint": digest([v.setting("project"), "control", s, it["id"]])[:16], "rule": f"KB-{(it['rules'] or ['ITEM'])[0]}", "title": f"{s}: {text}"[:300], "file": s, "line": 0, "crosswalk": cross_item(it, refs) or None}


def push(v, refs, a, by):
    """Settings that differ and controls that do not protect are items. Nothing is closed there."""
    if v.problems():
        raise Refused("the record has a problem; run audit first")
    t, out = Tracker(a.poam), []
    have = {(i, c["setting"].casefold()) for x in v.all("check").values() if x["state"] == "fail" for c in [v.get("change", x["change"])] for i in c["systems"]}
    for sid, it, st, why in open_things(v):
        if it and st == "differs" and (sid, it["setting"].casefold()) in have:
            out.append(f"{sid} {it['id']}: is on the punch list already, with the change that caused it")
        elif it and st in ("differs", "broken"):
            s, f = system(v, sid), finding(v, sid, it, f"{it['title'][:160]}. {why}", refs)
            r = t.seen(f, a.by, by, test_result="confirmed", suggested="critical" if s["safety"] else {"critical": "high", "major": "medium", "minor": "low"}[it["class"]], found_in=s["where"] or None)
            i = t.item(f["fingerprint"])
            if s["safety"] and i["safety"] != "yes":
                t.impact(f["fingerprint"], a.by, by, "the system touches safety", safety="yes")
            out.append(f"{label(i['id'])}: {r}, {f['title'][:110]}")
    return out


def next_steps(v, folder):
    have, lines, done = W.built(), [], set()
    cs = v.all("change")
    for x in v.all("check").values():
        if x["state"] == "open" and x["skill"] != "reference:controls-benchmarks":
            c = cs[x["change"]]
            lines.append(f"{x['id']}  ->  {x['skill']}" + (f" ({have[x['skill']]})" if x["skill"] in have else " (no skill yet, a person takes it)") + f": {x['question']}")
            if folder and (c["id"], x["skill"]) not in done:
                done.add((c["id"], x["skill"]))
                exposure.keep_private(folder)
                path = os.path.join(folder, ".evidence.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"tool": "controls-and-benchmarks", "finding": {"fingerprint": digest([v.setting("project"), "change", c["id"]])[:16], "rule": "KB-CHANGE", "title": f"{x['id']}: {c['what']}"[:300], "file": c["where"], "line": 0}}, fh)
                sys.stdout, keep = io.StringIO(), sys.stdout
                try:
                    chain.handoff(argparse.Namespace(evidence=path, needs=x["skill"], reason=x["question"], out=folder, no_wait=True))
                finally:
                    sys.stdout = keep
                    os.remove(path)
    for sid, it, st, why in open_things(v):
        if it and st == "broken":
            lines.append(f"{sid} {it['id']}  ->  corrective-action:root-cause (corrective-action): The setting is right and does not protect. Find out why")
        elif it and st == "differs":
            lines.append(f"{sid} {it['id']}  ->  orchestration:traceability (poam-and-traceability): {why}. Use push, and plan it as a change")
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", help="the record of your project")
    ap.add_argument("--refs", help="folder of the local copy of the references")
    sub = ap.add_subparsers(dest="do", required=True)
    who = argparse.ArgumentParser(add_help=False)
    who.add_argument("--by", required=True, help="name of the person or agent doing this")
    who.add_argument("--agent", action="store_true", help="the one doing this is an AI agent or a script")
    who.add_argument("--model", help="the AI model, with its version")
    who.add_argument("--session", help="an ID for this AI session")
    who.add_argument("--role", choices=("functional-safety",), help="a role this person holds")
    sub.add_parser("fetch").add_argument("names", nargs="*", choices=[*SOURCES, []])
    p = sub.add_parser("load"); p.add_argument("name", choices=tuple(SOURCES)); p.add_argument("file")
    sub.add_parser("map").add_argument("what")
    sub.add_parser("init").add_argument("--project", required=True)
    p = sub.add_parser("items", parents=[who]); p.add_argument("file"); p.add_argument("--source", required=True)
    sub.add_parser("systems", parents=[who]).add_argument("file")
    p = sub.add_parser("choose", parents=[who]); p.add_argument("system"); p.add_argument("item"); p.add_argument("kind", choices=("not-applicable", "inherited", "value")); p.add_argument("--reason", required=True); p.add_argument("--from", dest="source_"); p.add_argument("--until"); p.add_argument("--evidence"); p.add_argument("--value")
    for n in ("trial", "look", "test"):
        p = sub.add_parser(n, parents=[who]); p.add_argument("system"); p.add_argument("item")
        if n != "trial":
            p.add_argument("result", choices=("right", "wrong") if n == "look" else ("pass", "fail"))
        p.add_argument("--observed", required=True); p.add_argument("--evidence", required=True)
    sub.add_parser("approve", parents=[who]).add_argument("system")
    sub.add_parser("require", parents=[who]).add_argument("file")
    p = sub.add_parser("confirm", parents=[who]); p.add_argument("requirement"); p.add_argument("--system", help="for a procedural item of a benchmark: the system"); p.add_argument("--observed", required=True); p.add_argument("--evidence", required=True); p.add_argument("--until", required=True)
    p = sub.add_parser("read", parents=[who]); p.add_argument("system"); p.add_argument("file"); p.add_argument("--taken")
    sub.add_parser("change", parents=[who]).add_argument("file")
    sub.add_parser("checks").add_argument("change", nargs="?")
    p = sub.add_parser("check", parents=[who]); p.add_argument("check"); p.add_argument("result", choices=("pass", "fail", "not-needed")); p.add_argument("--observed", required=True); p.add_argument("--evidence")
    p = sub.add_parser("share", parents=[who]); p.add_argument("--out", required=True); p.add_argument("--poam")
    p = sub.add_parser("collect", parents=[who])
    for n in ("poam", "verification", "validation", "quality", "corrective"):
        p.add_argument("--" + n)
    for n in ("sources", "todo", "status", "audit", "requirements"):
        sub.add_parser(n)
    sub.add_parser("next").add_argument("--handoffs")
    sub.add_parser("report").add_argument("--out", required=True)
    sub.add_parser("push", parents=[who]).add_argument("--poam", required=True)
    a, v = attribution.parse(ap), None
    try:
        if a.do in ("fetch", "load", "sources") and not a.refs:
            raise Refused("give --refs with a folder for the local copy")
        refs = Refs(a.refs, a.do in ("fetch", "load")) if a.refs else None
        if a.do == "fetch":
            for n in a.names or SOURCES:
                print(refs.add(n, F.get(SOURCES[n][0]), SOURCES[n][0]))
            return 0
        if a.do == "load":
            with open(a.file, "rb") as fh:
                print(refs.add(a.name, fh.read(F.LIMIT), os.path.basename(a.file)))
            return 0
        if a.do == "sources":
            for s in refs.sources():
                print(f"{s['name']:<6} dated {s['dated']}  fetched {s['fetched']}{'  OLD' if s['old'] else ''}  {s['records']} records  {s['version']}\n    {s['about']}. {s['origin']}\n    {s['terms']}  sha256 {s['sha256'][:16]}")
            return int(any(s["old"] for s in refs.sources()))
        if a.do == "map":
            print(show_map(refs, a.what))
            return 0
        if not a.db:
            raise Refused("give --db with the record of your project")
        v = Q.Record(a.db, a.do == "init")
        by = "agent" if getattr(a, "agent", False) or getattr(a, "model", None) or getattr(a, "session", None) else "person"
        if by == "agent" and a.do in ("choose", "approve", "confirm"):
            raise Refused(f"only a person can do this: {a.do}")
        v.db.execute("BEGIN IMMEDIATE")         # all of a step is recorded, or nothing
        code = act(v, refs, a, by)
        v.db.execute("COMMIT")
        return code
    except Refused as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error, ET.ParseError, zipfile.BadZipFile) as exc:
        if v and v.db.in_transaction:
            v.db.execute("ROLLBACK")
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def tell(s, it):
    st, why = state(it, s)
    print(f"{s['id']} {it['id']}: {st}. {why}")
    return int(st in ("differs", "broken"))


def act(v, refs, a, by):
    if a.do == "init":
        v.setting("project", a.project)
        if not v.setting("salt"):
            v.setting("salt", os.urandom(16).hex())
            v.log("tool", "tool", "record made", "", a.project)
        print(f"{a.db} is ready for {a.project}. Keep it private and backed up.")
    elif a.do == "items":
        rows, res = items(v, refs, a, by)
        print(f"{len(rows)} items from {a.source} are new or changed. {sum(bool(i['op']) for i in rows)} can be compared with an export; for the others, somebody has to look")
        if any(i.get("kind", "technical") == "procedural" for i in rows):
            print(f"{sum(i['kind'] == 'procedural' for i in rows)} are procedural: no test can show them, so a person has to do them")
        none = [i for i in rows if not i["rules"] and i.get("kind", "technical") != "procedural"]
        if none:
            print(f"{len(none)} have no design rule yet: " + "; ".join(f"{i['id']} ({i['no_rule']})" for i in none[:8]) + (" and more" if len(none) > 8 else ""))
        print(f"{sum(bool(i['risk']) for i in rows)} can disturb control, and have to be tried first")
        if res:
            print("The file also holds results. They are what somebody or a scanner noted, so they are not taken as a test. Record what counts with look")
    elif a.do == "systems":
        for s in systems(v, a, by):
            print(f"{s['id']}: {len(mine(v, s))} items, {sum(careful(i, s) for i in mine(v, s))} to try first" + (", touches safety" if s["safety"] else ""))
    elif a.do == "choose":
        return tell(*choose(v, a))
    elif a.do == "trial":
        s, it = trial(v, a, by)
        print(f"{s['id']} {it['id']}: tried first")
    elif a.do == "approve":
        approve(v, a)
        print(f"The baseline of {a.system} is approved")
    elif a.do == "read":
        s, diff = read(v, a, by)
        c = [state(i, s)[0] for i in mine(v, s)]
        print(f"{s['id']}: {len(s['reading']['values'])} settings read. " + ", ".join(f"{c.count(k)} {k}" for k in STATES if k in c))
        for it in mine(v, s):
            if state(it, s)[0] == "differs":
                print(f"  DIFFERS {it['id']}: {state(it, s)[1]}")
        for id_, text, good in diff:
            print(f"  {'CHANGED as approved' if good else 'CHANGED WITHOUT APPROVAL'} {id_}: {text}")
        return int("differs" in c or any(not g for *_, g in diff))
    elif a.do == "look":
        said(a, by)
        return tell(*look(v, a, by, a.result == "right", proof(a.evidence)))
    elif a.do == "test":
        return tell(*test(v, a, by))
    elif a.do == "require":
        for x in require(v, refs, a, by):
            print(f"{x['standard']} {x['name']}: {x['class']}" + {"technical": ", needs a test", "partial": ", a test is supporting evidence, and a person shows the rest", "procedural": ", human manual action"}[x["class"]])
    elif a.do == "requirements":
        reg = register(v, refs)
        for x in reg.values():
            print(f"{x['standard']} {x['name']}  [{x['class']}]  {x['state'].upper() if x['state'] in ('manual action', 'fails') else x['state']}: {x['why']}" + f"\n      crosswalk: {near(x, refs)}")
        return int(any(x["state"] not in ("shown", "confirmed") for x in reg.values()))
    elif a.do == "confirm":
        print(f"{confirm(v, refs, a)}: confirmed by {a.by} until {a.until}")
    elif a.do == "change":
        for c, new in change(v, a, by):
            print(f"{c['id']}: " + (f"{sum(x['change'] == c['id'] for x in v.all('check').values())} shared checks" + (f", round {c['round']}" if c["round"] > 1 else "") if new else "updated") + ("" if c["approved_by"] and c["approved_on"] else ". NOT APPROVED yet; do not make it"))
    elif a.do == "checks":
        rows = [x for x in v.all("check").values() if a.change in (None, x["change"])]
        for x in rows:
            print(f"{x['id']}  {x['state']:<10} {x['skill']}: {x['question']}" + (f"  [{x['who']}: {x['observed']}]" if x["who"] else ""))
        return int(any(x["state"] in ("open", "fail") for x in rows))
    elif a.do == "check":
        x = check(v, a, by)
        print(f"{x['id']}: {x['state']}")
        return int(x["state"] == "fail")
    elif a.do == "share":
        for k, n in share(v, refs, a, by).items():
            print(f"{k}: {n}")
    elif a.do == "collect":
        print("\n".join(collect(v, refs, a, by)) or "nothing new")
    elif a.do == "todo":
        rows, left = open_things(v), [x for x in v.all("check").values() if x["state"] in ("open", "fail")]
        for sid, it, st, why in rows:
            print(f"{sid} {it['id'] if it else '-'}: {st}. {why}" + (f"\n      Test: {it['test'] or ' '.join(RULES[r]['test'] for r in it['rules'][:1])}" if it and st in ("set", "broken") else f"\n      Look: {it['how'][:300]}" if it and st == "not read" and it["how"] else ""))
        for x in left:
            print(f"{x['id']}: {x['state']}, {x['skill']}. {x['question']}")
        acts = manual_actions(v, refs)
        for x in acts:
            print(f"HUMAN MANUAL ACTION ({x['class']}) {x['standard']} {x['requirement'][:140]}\n      {x['what']}")
        return int(bool(rows or left or acts))
    elif a.do == "status":
        for s in v.all("system").values():
            c = [state(i, s)[0] for i in mine(v, s)]
            print(f"{s['id']:<16} " + ", ".join(f"{k} {c.count(k)}" for k in STATES if k in c) + f"  {'approved by ' + s['approved']['who'] if s['approved'] else 'not approved'}  {s['what'][:70]}")
    elif a.do == "audit":
        bad = v.problems() + evidence_problems(v)
        print("\n".join(dict.fromkeys(bad)) or "The history is complete, and every record and evidence file matches it")
        return int(bool(bad))
    elif a.do == "report":
        good, n, left = report(v, refs, a.out)
        print(f"{a.out}/controls-report.md and .json: {n['works']} work, {n['set']} only set, {n['differs']} differ, {n['broken']} broken, {left} shared checks open or failed")
        return 0 if good else 1
    elif a.do == "next":
        print("\n".join(next_steps(v, a.handoffs)) or "nothing to hand over")
    elif a.do == "push":
        print("\n".join(push(v, refs, a, by)) or "nothing for the POA&M")
    return 0


if __name__ == "__main__":
    sys.exit(main())
