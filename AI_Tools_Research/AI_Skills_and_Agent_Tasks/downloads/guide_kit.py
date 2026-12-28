"""Shared layout for every skill's PDF user guide, so they all look and read the same. Needs reportlab."""
import json
import os
import re

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (BaseDocTemplate, Frame, PageBreak, PageTemplate, Paragraph, Preformatted,
                                Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

NAVY, LINE, FILL = colors.HexColor("#14365c"), colors.HexColor("#c5ced9"), colors.HexColor("#f1f4f8")
INFO = {}
S = {"b": ParagraphStyle("b", fontName="Helvetica", fontSize=11, leading=15.5, spaceAfter=8),
     "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=NAVY, spaceAfter=10),
     "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=NAVY, spaceBefore=10, spaceAfter=5, keepWithNext=1),
     "c": ParagraphStyle("c", fontName="Helvetica", fontSize=9.5, leading=12.5), "ch": ParagraphStyle("ch", fontName="Helvetica-Bold", fontSize=9.5, leading=12.5, textColor=colors.white),
     "code": ParagraphStyle("code", fontName="Courier", fontSize=8.6, leading=11.8, backColor=FILL, borderPadding=6, leftIndent=6, rightIndent=6, spaceBefore=6, spaceAfter=13),
     "l": ParagraphStyle("l", fontName="Helvetica", fontSize=11, leading=15, leftIndent=16, bulletIndent=3, spaceAfter=4)}


def fmt(t):
    t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
    return re.sub(r"`(.+?)`", r'<font face="Courier" size="9">\1</font>', t)


p = lambda t: Paragraph(fmt(t), S["b"])
h2 = lambda t: Paragraph(fmt(t), S["h2"])
code = lambda t: Preformatted(t.strip("\n"), S["code"])
bullets = lambda *x: [Paragraph(fmt(t), S["l"], bulletText="\u2022") for t in x] + [Spacer(1, 6)]
steps = lambda *x: [Paragraph(fmt(t), S["l"], bulletText=f"{n}.") for n, t in enumerate(x, 1)] + [Spacer(1, 6)]


def table(head, rows, widths):
    t = Table([[Paragraph(fmt(c), S["ch"]) for c in head]] + [[Paragraph(fmt(c), S["c"]) for c in r] for r in rows],
              colWidths=[w * inch for w in widths], repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.5, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, FILL]), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    return [t, Spacer(1, 12)]


class Doc(BaseDocTemplate):
    def afterFlowable(self, f):
        if isinstance(f, Paragraph) and f.style.name == "h1" and f.getPlainText() != "Contents":
            key = f"s{self.seq.nextf('s')}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(f.getPlainText(), key)
            self.notify("TOCEntry", (0, f.getPlainText(), self.page, key))


def footer(c, d):
    c.setFont("Helvetica", 9)
    c.setFillColor(colors.HexColor("#5a6675"))
    c.drawString(inch, 0.6 * inch, f"{INFO['title']}: User Guide")
    c.drawRightString(7.5 * inch, 0.6 * inch, f"Page {d.page}")


def cover(c, d):
    c.setFillColor(NAVY)
    c.rect(0, 0, *letter, stroke=0, fill=1)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 32)
    y = 7.4
    for line in INFO["cover"]:
        c.drawString(inch, y * inch, line)
        y -= 0.5
    c.setFont("Helvetica", 17)
    c.drawString(inch, y * inch, "User Guide")
    c.setFont("Helvetica", 12)
    for n, t in enumerate([f"Version {INFO['version']}"] + INFO["about"]):
        c.drawString(inch, (y - 0.8 - n * 0.27) * inch, t)
    c.drawString(inch, 1.25 * inch, "Isiah Jones")
    c.drawString(inch, 1.0 * inch, "Licensed under GPL-3.0")


toc = TableOfContents(levelStyles=[ParagraphStyle("t", fontName="Helvetica", fontSize=11.5, leading=21)])
story = [Spacer(1, 1), PageBreak(), Paragraph("Contents", S["h1"]), toc]


def chapter(title, *parts):
    n = sum(isinstance(x, Paragraph) and x.style.name == S["h1"].name for x in story)
    if re.match(r"\d+\. ", title):
        title = f"{n + (n > 1)}. " + title.split(". ", 1)[1]    # chapter 2 is the theme that every guide shares; build() puts it there
    if n == 2:
        INFO["second"] = len(story)
    story.extend([PageBreak(), Paragraph(fmt(title), S["h1"])])
    for x in parts:
        story.extend(x if isinstance(x, list) else [x])


def gap_chapters(folder, number):
    """Two chapters that every guide has: the open gaps with how to close them, and the test kit. Built from the skill's own files."""
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Workflow_and_Traceability", "gap-closure"))
    import gaps
    data, known = gaps.load(folder), gaps.names()
    name = next(k for k, v in gaps.folders().items() if os.path.realpath(v) == os.path.realpath(folder))
    rows = [g for g in data["gaps"] if not g.get("closed")]
    parts = [p("No skill covers everything. These are the open gaps of this one, why they exist, and what **you** add to close each: what, how and where. The same list is in `GAPS.md`."),
             table(["Gap", "Topic", "State", "What it needs"], [[g["id"], g["topic"], g["state"].capitalize(), g["needs"]] for g in rows], [1.15, 2.1, 1.05, 2.2]),
             h2("How to close one"), steps("Run the test kit where the gap says it is needed.", "Add what is missing in the files named here, with one sample that has the defect and one that is correct.", "Run the skill's own tests.", "Close it with your name. An AI may prepare the work, but only a person closes a gap.", "Send the change in its own pull request."),
             code(f"cd ../../Workflow_and_Traceability/gap-closure\npython3 gaps.py close {name} \\\n    {rows[0]['id'] if rows else 'GAP'} --by \"Dana Lee\" --evidence kit-results.json")]
    label = lambda t: Paragraph(fmt(t), ParagraphStyle("label", parent=S["b"], keepWithNext=1))      # never alone at the foot of a page
    for g in rows:
        parts += [h2(f"{g['id']}: {g['topic']}"), p(f"**Missing:** {g['missing']}"), p(f"**Why it is not in the skill:** {g['why']}"), p(f"**Why it matters:** {g['matters']}"), p(f"**Add:** {g['add']}"), label("**How:**"), steps(*g["how"]),
                  p("**Where:** " + ", ".join(f"`{w}`" for w in g["where"]) + f". **Closed when:** {g['done_when']}")]
        if g["roadmap"]:
            parts += [label("**Add to planned skills:**"), bullets(*[f"{known[r['skill']]}: {r['add']}" for r in g["roadmap"]])]
    chapter(f"{number}. Gaps, and how to close them", *parts)
    kit = gaps.steps_of(folder)
    chapter(f"{number + 1}. The test kit", p("The kit is in the `test_kit` folder of the skill. It shows what works on **your** computer, with your tools and services. Run it wherever the skill was not tried yet."),
            code("python3 test_kit/kit.py --list\npython3 test_kit/kit.py"), table(["Step", "What it shows", "Who does it"], [[f"`{n}`", t[0].upper() + t[1:], "A person" if m else "The kit"] for n, t, m in kit], [1.25, 4.05, 1.2]),
            h2("What the results mean"), table(["Result", "Meaning"], [["pass", "It works here"], ["fail", "Look at the text below it, then at the gap"], ["waiting", "A person has to look. The text says at what"], ["skipped", "Something is missing here. The text says what"]], [1.25, 5.25]),
            p("Only `pass` counts. After you looked at a step, record it with your name:"), code("python3 test_kit/kit.py STEP --answer STEP=pass --by \"Dana Lee\""),
            p("Results go to `kit-results`. Use test computers, repositories and boards. No step belongs on equipment in use."))


def picture(path, width=6.5, crop=None):
    from reportlab.platypus import Image
    from reportlab.lib.utils import ImageReader
    w, h = ImageReader(path).getSize()
    return [Image(path, width=width * inch, height=width * inch * h / w), Spacer(1, 10)]


def build(folder, title, cover_lines, about, version):
    INFO.update(title=title, cover=cover_lines, about=about, version=version)
    out = os.path.join(folder, "User_Guide.pdf")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "interdependencies.json"), encoding="utf-8") as fh:
        focus = json.load(fh)["focus"]
    mine = focus["skills"][os.path.basename(os.path.realpath(folder))]
    text = [p("Safety, quality, security and traceability are one method in this catalog. A gap in one opens the others, so every skill looks at its subject through all four, whatever the task started from."),
            h2("What this skill asks"), table(["For", "It asks"], [[x["name"], mine[x["name"].lower()]] for x in focus["lenses"]], [1.1, 5.4]), p(mine["together"]),
            h2("In every skill"), bullets(*focus["rules"]), h2("What belongs where"), table(["Subject", "Examples"], [[x["name"], x["examples"]] for x in focus["lenses"]], [1.1, 5.4]),
            h2("Six answers for every step"), p("Every action and decision, by a person or an AI, is kept in the record and shown in every report, handoff, pull request and export of the POA&M:"),
            table(["Question", "What is kept"], [["Who", "The name, and whether it is a human or an AI. For an AI also its model and session"], ["What", "The action or decision, and what it is about"], ["When", "Date and time"], ["Where", "Plant, environment, repository, device or record"], ["How", "The tool and step, the role, and the evidence"], ["Why", "The reason"]], [1.1, 5.4]),
            h2("How it looks in a report"), table(["When", "Who", "What", "Where", "How", "Why"], [["2026-12-27 10:17", "Dana Lee (human)", "approved: PL-0004", "Plant North, line 2", "tracker.py decide. Evidence: test.pdf", "The new limit was tried on the bench"], ["2026-12-27 10:42", "Fix bot (AI, NAME 1.0, session A17)", "fix applied: PL-0004", "test", "tracker.py fixed. Evidence: evidence.json", "Dana Lee approved it for the test environment"]], [0.85, 1.2, 1.0, 1.0, 1.3, 1.15]),
            p("Add `--by`, `--why` and `--where` to any command. **An AI that does not give its name, model, session and reason is refused.** What a person leaves out is shown as `NOT GIVEN`, so you can ask. The record cannot be changed without `audit` noticing it."),
            p("Reports show the names of people. Tell them before you start, and follow the law and the agreements at your site. Keep reports private.")]
    flat = [PageBreak(), Paragraph(fmt("2. Safety, quality, security and traceability"), S["h1"])]
    for x in text:
        flat.extend(x if isinstance(x, list) else [x])
    story[INFO["second"]:INFO["second"]] = flat
    doc = Doc(out, pagesize=letter, title=f"{title}: User Guide", author="Isiah Jones", leftMargin=inch, rightMargin=inch, topMargin=0.9 * inch, bottomMargin=0.95 * inch)
    frame = Frame(inch, 0.95 * inch, 6.5 * inch, 9.15 * inch, leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate("cover", [frame], onPage=cover, autoNextPageTemplate="body"), PageTemplate("body", [frame], onPage=footer)])
    # space at the end of a chapter can run over the edge of a page and leave an empty one
    story[1:] = [x for x, after in zip(story[1:], story[2:] + [None]) if not (isinstance(x, Spacer) and (after is None or isinstance(after, PageBreak)))]
    doc.multiBuild(story)
    print(os.path.relpath(out))
