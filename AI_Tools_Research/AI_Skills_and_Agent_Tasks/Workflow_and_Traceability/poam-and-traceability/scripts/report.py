#!/usr/bin/env python3
"""Exports, live dashboard, and updates to trackers and dashboards that already exist.

  report.py --db poam.db export FOLDER [--formats xlsx,csv,pdf,docx,json,html]
  report.py --db poam.db serve [--port 8770]            live dashboard on this computer, refreshes itself
  report.py --db poam.db detect PROJECT                 which trackers and dashboards does this project already have?
  report.py --db poam.db connect NAME KIND PLACE --by PERSON     allow one to be kept up to date
  report.py --db poam.db update [--send]                bring every connected one up to date
  report.py --db poam.db changes NAME [--done]          changes since the last update, as JSON for an AI or connector

KIND is csv (an existing table; its own columns are matched and kept), metrics (JSON and Prometheus text for
Grafana, Power BI and similar), github-issues (private repositories only), or feed (anything else, such as
Jira, Azure DevOps, ServiceNow or Monday: the AI applies `changes` with its own connection to that tool).

A person connects each target once. After that it updates without asking. Standard library only.
"""
import argparse
import csv
import html
import http.server
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "exposure-guard")]
import tracker      # noqa: E402
from tracker import Refused, Tracker, attribution, label     # noqa: E402

COLUMNS = [("ID", lambda r: label(r["id"])), ("Finding", lambda r: r["title"]), ("Weakness", lambda r: r["weakness"]),
           ("Location", lambda r: f"{r['file']}:{r['line']}" if r["line"] else r["file"]), ("Severity", lambda r: r["severity"]), ("Status", lambda r: r["status"].replace("_", " ")),
           ("Owner", lambda r: r["owner"]), ("Due date", lambda r: r["due"]), ("Fix order", lambda r: r["fix_order"]),
           ("Shared cause", lambda r: r["shared_cause"]), ("Planned fix", lambda r: r["exact_fix"]), ("Decision and reason", lambda r: r["decision"]),
           ("Approved by", lambda r: r["approver"]), ("Tested by", lambda r: r["tester"]), ("Final review by", lambda r: r["final_review"]),
           ("Fix by", lambda r: {"ai": "AI", "person": "A person"}.get(r["fix_by"])), ("Problem is in", lambda r: r["found_in"]), ("Fix goes to", lambda r: r["fix_in"]), ("Fix is in place in", lambda r: r["applied_in"]), ("Evidence", lambda r: r["evidence"]),
           ("Pull request", lambda r: r["pull_request"]), ("Deeper testing", lambda r: r["next_skills"]), ("Found", lambda r: (r["found_on"] or "")[:10]),
           ("Closed", lambda r: (r["closed_on"] or "")[:10]), ("Times reopened", lambda r: r["reopened"]), ("Security, safety, quality", lambda r: ", ".join(f"{k}: {r[k] or 'not looked at'}" for k in tracker.LENS)), ("Change checks", lambda r: r["change_checks"]), ("Needs a person", lambda r: f"Human manual action ({r['manual']} requirement)" if r["manual"] else ""), ("Crosswalk: requirement IDs and official names", lambda r: r["crosswalk"]), ("Finding ID", lambda r: r["fingerprint"]),
           ("Traceability: who, what, when, where, how and why", lambda r: r["trail"])]
MATCH = {"ID": ("id", "poam id", "poa&m id", "item", "item id", "item #", "#"), "Finding": ("finding", "weakness name", "title", "issue", "description", "weakness", "weakness description"),
         "Location": ("location", "file", "asset", "asset identifier", "where"), "Severity": ("severity", "risk", "priority", "risk rating", "original risk rating", "criticality"),
         "Status": ("status", "state"), "Owner": ("owner", "responsible", "assigned to", "assignee", "point of contact", "poc", "responsible party"),
         "Due date": ("due date", "due", "scheduled completion date", "target date", "scheduled completion"), "Planned fix": ("planned fix", "remediation", "remediation plan", "overall remediation plan", "corrective action", "action", "mitigation"),
         "Decision and reason": ("decision", "decision and reason", "comments", "notes"), "Approved by": ("approved by", "approver"), "Tested by": ("tested by", "verified by", "tester"), "Final review by": ("final review by", "final reviewer"),
         "Evidence": ("evidence", "supporting documents", "artifacts"), "Pull request": ("pull request", "pr", "link", "url"), "Found": ("found", "date found", "original detection date", "identified", "date identified"),
         "Closed": ("closed", "date closed", "actual completion date", "completion date"), "Finding ID": ("finding id", "fingerprint", "weakness source identifier", "source id")}


def rows_of(t):
    out, steps = [], {}
    for x in attribution.poam(t):
        steps.setdefault(x["about"], []).append(x)
    for it in t.items():
        r = dict(it)
        d = t.db.execute("SELECT * FROM history WHERE item=? AND (kind='person' OR action='closed' OR action LIKE 'final review:%') AND (action LIKE 'approved%' OR action LIKE 'fix rejected%' OR action IN ('deferred','risk accepted','closed') OR action LIKE 'final review%') "
                         "ORDER BY n DESC LIMIT 1", (it["id"],)).fetchone()
        r["decision"] = f"{d['action'].capitalize()} by {d['who']}{' (AI)' if d['kind'] == 'agent' else ''} on {d['at'][:10]}" + (f": {d['reason']}" if d["reason"] else "") if d else ""
        r["final_review"] = d["who"] + (" (AI)" if d["kind"] == "agent" else "") if r["status"] == "closed" and d else f"AI may {r['ai_final']}" if r["ai_final"] else "A person" if r["status"] in ("approved", "fixed", "final_review") else ""
        r["evidence"] = "; ".join(f"{e['evidence']} ({e['evidence_sha256'][:12]})" for e in
                                  t.db.execute("SELECT DISTINCT evidence, evidence_sha256 FROM history WHERE item=? AND evidence IS NOT NULL", (it["id"],)))
        mine = t.checks("h.item=?", (it["id"],))
        r["change_checks"] = f"{sum(c['state'] in ('pass', 'not-needed') for c in mine)} of {len(mine)} done" + "".join(f"; {c['id']} {'FAILED' if c['state'] == 'fail' else 'open'}" for c in mine if c["state"] in ("fail", "open")) if mine else ""
        r["trail"] = "\n".join(f"{x['when'][:16].replace('T', ' ')} {attribution.person(x)}: {x['what']}. Where: {x['where']}. How: {x['how'] or 'not given'}. Why: {x['why'].lower() if x['why'] == 'NOT GIVEN' else x['why']}" for x in steps.get(label(it["id"]), []))
        out.append(r)
    return out


CHECKS = ("Check", "Change", "What changed", "Where", "Question", "Skill or person", "State", "What was seen", "By", "When", "Evidence", "Evidence SHA-256", "Item", "Crosswalk: requirement IDs and official names")


def checks_table(t):
    return [[c["id"], c["change"], c["what"], c["place"] or "", c["question"], c["skill"], c["state"], c["observed"] or "", (c["who"] or "") + (" (AI)" if c["kind"] == "agent" else ""), c["at"] or "", c["evidence"] or "", c["evidence_sha256"] or "", label(c["item"]) if c["item"] else "", c["crosswalk"] or ""] for c in t.checks()]


def checks_open(t):
    """Lines for the punch list: what is not done yet, for each change."""
    rows = t.checks("c.state IN ('open','fail')")
    return [f"{c['id']} {'FAILED' if c['state'] == 'fail' else 'is open'}, {c['skill']}: {c['question']}" + (f" Seen: {c['observed']}" if c["state"] == "fail" else "") for c in rows]


def table(rows):
    return [[("" if f(r) is None else f(r)) for _, f in COLUMNS] for r in rows]


def safe(v):
    """Text a spreadsheet would run as a formula is kept as text."""
    return "'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v


def private(folder):
    try:
        import exposure
        exposure.keep_private(folder)
    except ImportError:
        os.makedirs(folder, exist_ok=True)
        print("exposure-guard is missing, so this folder was not protected from git", file=sys.stderr)


# ---------------------------------------------------------------- file formats
def write_csv(path, rows, _):
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow([c for c, _ in COLUMNS])
        w.writerows([[safe(v) for v in r] for r in table(rows)])


def write_json(path, rows, t):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"metrics": t.metrics(), "items": rows, "change_checks": [dict(c) for c in t.checks()], "history": [dict(h) for h in t.db.execute("SELECT * FROM history ORDER BY n")], "attribution": attribution.poam(t), "not_answered": attribution.missing(attribution.poam(t))}, fh, indent=2)


def write_xlsx(path, rows, t):
    clean = lambda v: escape(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(v)))
    m = t.metrics()

    def sheet(data, widths, head=True):
        def cell(c, r, v, bold):
            ref = (chr(65 + c) if c < 26 else "A" + chr(39 + c)) + str(r)
            if isinstance(v, (int, float)):
                return f'<c r="{ref}" s="{int(bold)}"><v>{v}</v></c>'
            return f'<c r="{ref}" t="inlineStr" s="{1 if bold else 2}"><is><t xml:space="preserve">{clean(v)}</t></is></c>'
        cols = "".join(f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths, 1))
        body = "".join(f'<row r="{r}">' + "".join(cell(c, r, v, head and r == 1) for c, v in enumerate(row)) + "</row>" for r, row in enumerate(data, 1))
        last = (chr(64 + len(widths)) if len(widths) <= 26 else "A" + chr(38 + len(widths)))
        pane = '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>' if head else ""
        return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                f'{pane}<cols>{cols}</cols><sheetData>{body}</sheetData>' + (f'<autoFilter ref="A1:{last}{len(data)}"/>' if head else "") + "</worksheet>")
    hist = [["When", "ID", "Who", "Human or AI", "Model", "Session", "What", "Where", "How", "Why", "Evidence", "Evidence SHA-256", "Decision"]] + [
        [x["when"], x["about"], x["who"], x["human_or_ai"], x["model"], x["session"], x["what"], x["where"], x["how"], x["why"], x["evidence"], h["evidence_sha256"] or "", "yes" if x["decision"] else ""]
        for x, h in zip(attribution.poam(t), t.db.execute("SELECT * FROM history ORDER BY n"))]
    flat = [["Measure", "Value"]] + [[k.replace("_", " ").capitalize(), "not enough data" if v is None else v] for k, v in m.items() if not isinstance(v, (dict, list))] + \
        [[f"Open, {k}", v] for k, v in m["open_by_severity"].items()] + [[f"Open, touches {k}", v] for k, v in m["open_by_subject"].items()] + [[f"Status, {k.replace('_', ' ')}", v] for k, v in m["by_status"].items()]
    sheets = [("POA&M", sheet([[c for c, _ in COLUMNS]] + table(rows), [10, 44, 11, 32, 10, 17, 18, 12, 9, 34, 44, 44, 18, 18, 18, 10, 24, 24, 24, 30, 34, 34, 11, 11, 9, 34, 40, 24, 70, 20, 90])),
              ("Metrics", sheet(flat, [34, 26])), ("Traceability", sheet(hist, [26, 10, 22, 12, 18, 16, 30, 26, 26, 50, 22, 66, 10])), ("Change checks", sheet([list(CHECKS)] + checks_table(t), [22, 16, 40, 24, 60, 28, 12, 44, 22, 24, 24, 66, 10, 70]))]
    ns = "http://schemas.openxmlformats.org"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", f'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="{ns}/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' + "".join(
                       f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(1, len(sheets) + 1)) + "</Types>")
        z.writestr("_rels/.rels", f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{ns}/package/2006/relationships"><Relationship Id="r1" Type="{ns}/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml", f'<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="{ns}/spreadsheetml/2006/main" xmlns:r="{ns}/officeDocument/2006/relationships"><sheets>' + "".join(
            f'<sheet name="{escape(n)}" sheetId="{i}" r:id="r{i}"/>' for i, (n, _) in enumerate(sheets, 1)) + "</sheets></workbook>")
        z.writestr("xl/_rels/workbook.xml.rels", f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{ns}/package/2006/relationships">' + "".join(
            f'<Relationship Id="r{i}" Type="{ns}/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1, len(sheets) + 1)) +
            f'<Relationship Id="r9" Type="{ns}/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
        z.writestr("xl/styles.xml", f'<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="{ns}/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts>'
                   '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF14365C"/></patternFill></fill></fills>'
                   '<borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs><cellXfs count="3"><xf/><xf fontId="1" fillId="2" applyFont="1" applyFill="1"/><xf applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')
        for i, (_, x) in enumerate(sheets, 1):
            z.writestr(f"xl/worksheets/sheet{i}.xml", x)


SHORT = ["ID", "Finding", "Location", "Severity", "Status", "Owner", "Due date", "Decision and reason"]


def summary(m):
    out = [f"{m['open']} open, {m['closed']} closed, {m['overdue']} overdue, {m['by_status']['awaiting_decision']} waiting for a decision, "
           f"{m['by_status']['fixed']} waiting for a test, "
           f"{m['by_status']['final_review']} waiting for the final review."]
    gaps = [f"{m[k]} {text}" for k, text in (("manual_actions", "manual actions that only a person can do"), ("no_owner", "without an owner"), ("no_due_date", "without a due date"), ("severity_not_confirmed", "with a severity no person has confirmed"),
                                             ("rejected_without_reason", "rejected without a reason"), ("checks_failed", "failed change checks"), ("checks_open", "change checks that nobody has done yet"), ("not_looked_at", "not looked at for security, safety and quality together")) if m[k]]
    return out + ([f"Needs attention: {', '.join(gaps)}."] if gaps else [])


def write_docx(path, rows, t):
    m, w = t.metrics(), "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    names = [c for c, _ in COLUMNS]
    pick = [names.index(c) for c in SHORT]
    wide = [900, 3000, 2300, 950, 1400, 1300, 1150, 3400]

    def para(text, size=21, bold=False, color=None):
        return (f'<w:p><w:pPr><w:spacing w:after="100"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/>{"<w:b/>" if bold else ""}'
                f'{f"<w:color w:val={chr(34)}{color}{chr(34)}/>" if color else ""}<w:sz w:val="{size}"/></w:rPr><w:t xml:space="preserve">{escape(str(text))}</w:t></w:r></w:p>')

    def row(cells, head=False):
        shade = '<w:shd w:val="clear" w:fill="14365C"/>' if head else ""
        return f'<w:tr><w:trPr><w:cantSplit/>{"<w:tblHeader/>" if head else ""}</w:trPr>' + "".join(
            f'<w:tc><w:tcPr><w:tcW w:w="{x}" w:type="dxa"/>{shade}</w:tcPr>{para(c, 18, head, "FFFFFF" if head else None)}</w:tc>' for c, x in zip(cells, wide)) + "</w:tr>"
    edge = "".join(f'<w:{s} w:val="single" w:sz="4" w:color="C5CED9"/>' for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
    body = para(f"POA&M and punch list: {m['project']}", 36, True, "14365C") + para(f"As of {m['generated'][:10]}") + "".join(map(para, summary(m))) + \
        f'<w:tbl><w:tblPr><w:tblW w:w="{sum(wide)}" w:type="dxa"/><w:tblBorders>{edge}</w:tblBorders><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>{"".join(f"<w:gridCol w:w={chr(34)}{x}{chr(34)}/>" for x in wide)}</w:tblGrid>' + \
        row(SHORT, True) + "".join(row([r[i] for i in pick]) for r in table(rows)) + "</w:tbl>" + para("") + (para("Change checks that are open or failed", 28, True, "14365C") + "".join(map(para, checks_open(t))) if checks_open(t) else "")
    ns = "http://schemas.openxmlformats.org"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", f'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="{ns}/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels", f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{ns}/package/2006/relationships"><Relationship Id="r1" Type="{ns}/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{w}"><w:body>{body}<w:sectPr><w:pgSz w:w="15840" w:h="12240" w:orient="landscape"/>'
                   '<w:pgMar w:top="900" w:right="720" w:bottom="900" w:left="720"/></w:sectPr></w:body></w:document>')


WIDTH = dict(zip(map(chr, range(32, 127)), [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500,
             667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556,
             500, 722, 500, 500, 500, 334, 260, 334, 584]))


def write_pdf(path, rows, t):
    """A plain landscape table. Text outside the Latin alphabet is shown as '?'; use Word or Excel for it."""
    m, size, wide = t.metrics(), 8.5, [44, 142, 118, 46, 76, 70, 56, 168]
    names = [c for c, _ in COLUMNS]
    pick, pages, y = [names.index(c) for c in SHORT], [[]], 0
    length = lambda s, z: sum(WIDTH.get(c, 556) for c in s) * z / 1000

    def wrap(text, width, z):
        out, line = [], ""
        for word in re.split(r"( )", str(text)):
            while length(word, z) > width:
                k = next(i for i in range(len(word), 0, -1) if length(word[:i], z) <= width or i == 1)
                out, line, word = out + ([line] if line.strip() else []) + [word[:k]], "", word[k:]
            if length(line + word, z) > width:
                out, line = out + [line.rstrip()], word.lstrip()
            else:
                line += word
        return out + [line] if line.strip() or not out else out

    def put(x, yy, text, z=size, bold=False, color="0 0 0"):
        raw = text.encode("cp1252", "replace").replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
        pages[-1].append(f"BT {color} rg /F{2 if bold else 1} {z} Tf {x:.1f} {yy:.1f} Td (".encode() + raw + b") Tj ET")

    def header(yy):
        pages[-1].append(f"0.08 0.21 0.36 rg 36 {yy - 5:.1f} 720 16 re f".encode())
        x = 39
        for c, w in zip(SHORT, wide):
            put(x, yy, "Decision" if c.startswith("Decision") else c, size, True, "1 1 1")
            x += w
        return yy - 18
    put(36, 565, f"POA&M and punch list: {m['project']}", 17, True, "0.08 0.21 0.36")
    put(36, 548, f"As of {m['generated'][:10]}", 10)
    y = 530
    for s in summary(m):
        for part in wrap(s, 715, 10):
            put(36, y, part, 10)
            y -= 14
    y = header(y - 8)
    for n, r in enumerate(table(rows)):
        cells = [wrap(r[i], w - 7, size) for i, w in zip(pick, wide)]
        high = max(map(len, cells)) * 11 + 5
        if y - high < 40:
            pages.append([])
            y = header(565)
        if n % 2:
            pages[-1].append(f"0.94 0.96 0.98 rg 36 {y - high + 10:.1f} 720 {high} re f".encode())
        x = 39
        for c, w in zip(cells, wide):
            for k, text in enumerate(c):
                put(x, y - k * 11, text)
            x += w
        y -= high
    if checks_open(t):
        y -= 14
        for text, z, bold in [("Change checks that are open or failed", 12, True)] + [(x, 9, False) for x in checks_open(t)]:
            lines = wrap(text, 715, z)
            if y - 12 * len(lines) < 40:
                pages.append([])
                y = 565
            for part in lines:
                put(36, y, part, z, bold)
                y -= 12
            y -= 4
    for n, p in enumerate(pages, 1):
        p.append(f"BT 0.35 0.4 0.46 rg /F1 8 Tf 36 22 Td (Page {n} of {len(pages)}) Tj ET".encode())
    objs = [b"<</Type/Catalog/Pages 2 0 R>>", f"<</Type/Pages/Count {len(pages)}/Kids[{' '.join(f'{5 + 2 * i} 0 R' for i in range(len(pages)))}]>>".encode()] + \
        [f"<</Type/Font/Subtype/Type1/BaseFont/{f}/Encoding/WinAnsiEncoding>>".encode() for f in ("Helvetica", "Helvetica-Bold")]
    for i, p in enumerate(pages):
        s = b"\n".join(p)
        objs += [f"<</Type/Page/Parent 2 0 R/MediaBox[0 0 792 612]/Resources<</Font<</F1 3 0 R/F2 4 0 R>>>>/Contents {6 + 2 * i} 0 R>>".encode(), f"<</Length {len(s)}>>stream\n".encode() + s + b"\nendstream\n"]
    out, at = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        at.append(len(out))
        out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    start = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode() + b"".join(f"{a:010d} 00000 n \n".encode() for a in at) + f"trailer<</Size {len(objs) + 1}/Root 1 0 R>>\nstartxref\n{start}\n%%EOF".encode()
    with open(path, "wb") as fh:
        fh.write(out)


PAGE = open(os.path.join(HERE, "..", "assets", "dashboard.html"), encoding="utf-8").read() if os.path.exists(os.path.join(HERE, "..", "assets", "dashboard.html")) else ""


def state(t):
    keep = ("id", "title", "weakness", "file", "line", "severity", "severity_basis", "status", "owner", "due", "until", "fix_order", "shared_cause", "exact_fix", "decision", "approver", "fixer", "tester", "final_review", "fix_by", "found_in", "fix_in", "applied_in", "production_ok",
            "evidence", "pull_request", "next_skills", "change_checks", "crosswalk", "manual", "trail", "found_on", "closed_on", "reopened", "seen", *tracker.LENS)
    rows = [dict({k: r[k] for k in keep}, label=label(r["id"])) for r in rows_of(t)]
    hist = [dict(h, label=label(h["item"]) if h["item"] else "", **{k: x[k] for k in ("model", "session", "where", "how", "why", "human_or_ai")}) for h, x in zip(t.db.execute("SELECT item, at, who, kind, source, action, reason, evidence FROM history ORDER BY n"), attribution.poam(t))][-500:][::-1]
    return {"metrics": t.metrics(), "items": rows, "checks": [dict(c, item=label(c["item"]) if c["item"] else "") for c in t.checks()], "history": hist, "status": tracker.STATUS, "history_ok": not t.audit()}


def write_html(path, rows, t):
    data = json.dumps(state(t)).replace("<", "\\u003c")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(PAGE.replace("/*DATA*/null", data))


FORMATS = {"xlsx": write_xlsx, "csv": write_csv, "pdf": write_pdf, "docx": write_docx, "json": write_json, "html": write_html}


def serve(path, port):
    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get("Host", "").rsplit(":", 1)[0] not in ("127.0.0.1", "localhost"):
                return self.send_error(403)
            if self.path == "/":
                body, kind = PAGE.encode(), "text/html; charset=utf-8"
            elif self.path == "/state":
                t = Tracker(path)
                t.expire()
                body, kind = json.dumps(state(t)).encode(), "application/json"
                t.db.close()
            else:
                return self.send_error(404)
            self.send_response(200)
            for k, v in (("Content-Type", kind), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                         ("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Page)
    print(f"Dashboard: http://127.0.0.1:{server.server_port}/  Read only, this computer only. Press Ctrl+C to stop.", flush=True)
    server.serve_forever()


# ---------------------------------------------------------------- existing trackers and dashboards
def heads(row):
    found = {}
    for n, h in enumerate(row):
        key = re.sub(r"\s+", " ", h.strip().lower())
        for ours, names in MATCH.items():
            if key in names and ours not in found:
                found[ours] = n
                break
    return found


def detect(root):
    out = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".venv", "venv", "site-packages", "__pycache__") and (not d.startswith(".") or d in (".github", ".azuredevops", ".gitlab"))]
        for f in files:
            path = os.path.join(folder, f)
            rel, name = os.path.relpath(path, root), f.lower()
            if name.endswith(".csv"):
                try:
                    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
                        got = heads(next(csv.reader(fh), []))
                except (OSError, csv.Error):
                    continue
                if "Status" in got and len(got) >= 4:
                    out.append(("csv", rel, f"table with matching columns: {', '.join(got)}"))
            elif name.endswith((".xlsx", ".xlsm")) and re.search(r"poa.?m|punch|remediation|tracker|action.?plan", name):
                out.append(("feed", rel, "spreadsheet; the AI updates it with its spreadsheet tool so formatting and formulas survive"))
            elif name.endswith(".json") and "grafana" in rel.lower() or name.endswith((".pbix", ".pbip", ".twb", ".twbx")) or name in ("prometheus.yml", "prometheus.yaml"):
                out.append(("metrics", rel, "dashboard; point it at the metrics files"))
            elif re.search(r"(^|/)(\.azuredevops|azure-pipelines\.ya?ml|\.jira|jira[^/]*\.(ya?ml|json|properties)|sonar-project\.properties|servicenow[^/]*)", rel.replace(os.sep, "/").lower()):
                out.append(("feed", rel, "sign of another tracking tool; the AI uses its own connection"))
    config = os.path.join(root, ".git", "config")
    if os.path.exists(config):
        with open(config, encoding="utf-8", errors="replace") as fh:
            m = re.search(r"github\.com[:/]([\w.-]+/[\w.-]+?)(\.git)?\s", fh.read())
        if m:
            out.append(("github-issues", m.group(1), "GitHub repository; one issue per item, private repositories only"))
    return out


def merge_csv(path, t):
    """Update our rows in someone's table. Their columns, order, extra columns and other rows stay as they are."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        raw = fh.read()
    data = list(csv.reader(raw.splitlines(keepends=True)))
    if not data:
        raise Refused(f"{path} is empty")
    got = heads(data[0])
    key = "Finding ID" if "Finding ID" in got else "ID" if "ID" in got else None
    if not key:
        raise Refused(f"{path} has no ID column, so rows cannot be matched safely")
    get = dict(COLUMNS)
    index = {r[got[key]].strip(): r for r in data[1:] if len(r) > got[key]}
    added = changed = 0
    for r in rows_of(t):
        ref = str(get[key](r))
        line = index.get(ref)
        if line is None:
            line = [""] * len(data[0])
            data.append(line)
            added += 1
        line += [""] * (len(data[0]) - len(line))
        before = list(line)
        for ours, n in got.items():
            v = get[ours](r)
            if v not in (None, "") or ours in ("Closed", "Approved by", "Tested by", "Decision and reason"):
                line[n] = str(safe("" if v is None else v))
        changed += line != before and before != [""] * len(before)
    tmp = path + ".new"
    with open(tmp, "w", newline="", encoding="utf-8-sig" if raw[:1] == "\ufeff" else "utf-8") as fh:
        csv.writer(fh, lineterminator="\r\n" if "\r\n" in raw else "\n").writerows(data)
    os.replace(tmp, path)
    return f"{added} rows added, {changed} updated"


def write_metrics(folder, t):
    private(folder)
    m = t.metrics()
    with open(os.path.join(folder, "poam_metrics.json"), "w", encoding="utf-8") as fh:
        json.dump(m, fh, indent=2)
    p = json.dumps(m["project"] or "")
    lines = []
    for k, v in m.items():
        if isinstance(v, (int, float)):
            lines += [f"# TYPE poam_{k} gauge", f"poam_{k}{{project={p}}} {v}"]
    for name, group, tag in (("poam_open_by_severity", m["open_by_severity"], "severity"), ("poam_items_by_status", m["by_status"], "status")):
        lines += [f"# TYPE {name} gauge"] + [f'{name}{{project={p},{tag}="{k}"}} {v}' for k, v in group.items()]
    tmp = os.path.join(folder, "poam_metrics.prom.new")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(tmp, tmp[:-4])
    return "poam_metrics.json and poam_metrics.prom written"


def changes(t, since):
    ids = [r["item"] for r in t.db.execute("SELECT DISTINCT item FROM history WHERE n>? AND item IS NOT NULL", (since,))]
    rows = [{c: f(r) for c, f in COLUMNS} for r in rows_of(t) if r["id"] in ids]
    return rows, (t.db.execute("SELECT MAX(n) m FROM history").fetchone()["m"] or 0)


def call(method, path, data=None):
    base, token = os.environ.get("GITHUB_API_URL", "https://api.github.com"), os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    req = urllib.request.Request(base + path, method=method, data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Accept": "application/vnd.github+json", "Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def issues(repo, t, since, send):
    import exposure
    ok, why = exposure.target(repo)
    if not ok:
        raise Refused("; ".join(why))
    rows, last = changes(t, since)
    if not send:
        return f"would create or update {len(rows)} issues; add --send", since
    have, page = {}, 1
    while True:
        batch = call("GET", f"/repos/{repo}/issues?state=all&labels=poam&per_page=100&page={page}")
        have.update({m.group(1): i for i in batch for m in [re.search(r"Finding ID: `(\w+)`", i.get("body") or "")] if m})
        if len(batch) < 100:
            break
        page += 1
    for r in rows:
        body = "\n".join(["| | |", "|---|---|"] + [f"| {k} | {str(v).replace('|', chr(92) + '|')} |" for k, v in r.items() if v not in (None, "", 0) and k != "Finding ID"] + ["", f"Finding ID: `{r['Finding ID']}`", "", "Kept up to date by the tracker. Decide in the pull request or the tracker, not by editing this text."])
        data = {"title": f"{r['ID']} [{r['Severity']}] {r['Finding']}", "body": body, "labels": ["poam", f"severity:{r['Severity']}"]}
        old = have.get(r["Finding ID"])
        if old:
            call("PATCH", f"/repos/{repo}/issues/{old['number']}", dict(data, state="closed" if r["Status"] == "closed" else "open"))
        elif r["Status"] != "closed":
            call("POST", f"/repos/{repo}/issues", data)
    return f"{len(rows)} issues created or updated", last


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True)
    sub = ap.add_subparsers(dest="do", required=True)
    p = sub.add_parser("export"); p.add_argument("folder"); p.add_argument("--formats", default=",".join(FORMATS))
    p = sub.add_parser("serve"); p.add_argument("--port", type=int, default=8770)
    p = sub.add_parser("detect"); p.add_argument("project")
    p = sub.add_parser("connect"); p.add_argument("name"); p.add_argument("kind", choices=("csv", "metrics", "github-issues", "feed")); p.add_argument("place"); p.add_argument("--by", required=True); p.add_argument("--agent", action="store_true")
    p = sub.add_parser("update"); p.add_argument("--send", action="store_true", help="also write to online services")
    p = sub.add_parser("changes"); p.add_argument("name"); p.add_argument("--done", action="store_true", help="the changes were applied")
    a = attribution.parse(ap)
    try:
        t = Tracker(a.db)
        t.expire()
        if a.do == "export":
            want = [f.strip() for f in a.formats.split(",")]
            if set(want) - set(FORMATS):
                raise Refused(f"formats are {', '.join(FORMATS)}")
            private(a.folder)
            rows = rows_of(t)
            for f in want:
                FORMATS[f](os.path.join(a.folder, f"POAM_punch_list.{f}"), rows, t)
            print(f"{len(rows)} items written to {a.folder}: {', '.join(want)}. These files describe weaknesses, so share them with care.")
        elif a.do == "serve":
            serve(a.db, a.port)
        elif a.do == "detect":
            found = detect(a.project)
            for kind, place, why in found:
                print(f"{kind:<14} {place}\n               {why}")
            print(f"{len(found)} found. A person connects each one once with: connect NAME KIND PLACE --by PERSON")
        elif a.do == "connect":
            if a.agent:
                raise Refused("a person has to connect a target, because updates run without asking after that")
            place = os.path.abspath(a.place) if a.kind in ("csv", "metrics") else a.place
            t.db.execute("INSERT OR REPLACE INTO targets VALUES(?,?,?,?,?,0)", (a.name, a.kind, place, a.by, tracker.now()))
            t.log(None, a.by, "person", "stated", "tracker connected", None, json.dumps([a.name, a.kind, place]))
            print(f"{a.name} is connected and will be updated")
        elif a.do == "changes":
            row = t.db.execute("SELECT * FROM targets WHERE name=?", (a.name,)).fetchone()
            if not row:
                raise Refused(f"{a.name} is not connected")
            rows, last = changes(t, row["last_history"])
            if a.done:
                t.db.execute("UPDATE targets SET last_history=? WHERE name=?", (last, a.name))
                print(f"{a.name} marked up to date")
            else:
                print(json.dumps({"target": a.name, "place": row["place"], "items": rows}, indent=2))
        else:
            bad = 0
            for row in t.db.execute("SELECT * FROM targets ORDER BY name").fetchall():
                last = t.db.execute("SELECT MAX(n) m FROM history").fetchone()["m"]
                try:
                    if row["kind"] == "csv":
                        text = merge_csv(row["place"], t)
                    elif row["kind"] == "metrics":
                        text = write_metrics(row["place"], t)
                    elif row["kind"] == "github-issues":
                        text, last = issues(row["place"], t, row["last_history"], a.send)
                    else:
                        n, last = len(changes(t, row["last_history"])[0]), row["last_history"]
                        text = f"{n} changes ready: report.py changes {row['name']}, then changes {row['name']} --done"
                    t.db.execute("UPDATE targets SET last_history=? WHERE name=?", (last, row["name"]))
                    print(f"{row['name']}: {text}")
                except (Refused, OSError, ValueError, KeyError) as exc:
                    bad += 1
                    print(f"{row['name']}: NOT UPDATED. {exc}")
            return 1 if bad else 0
        return 0
    except Refused as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
