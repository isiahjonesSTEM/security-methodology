"""Shared layout for every skill's PDF user guide, so they all look and read the same. Needs reportlab."""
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
    story.extend([PageBreak(), Paragraph(fmt(title), S["h1"])])
    for x in parts:
        story.extend(x if isinstance(x, list) else [x])


def picture(path, width=6.5, crop=None):
    from reportlab.platypus import Image
    from reportlab.lib.utils import ImageReader
    w, h = ImageReader(path).getSize()
    return [Image(path, width=width * inch, height=width * inch * h / w), Spacer(1, 10)]


def build(folder, title, cover_lines, about, version):
    INFO.update(title=title, cover=cover_lines, about=about, version=version)
    out = os.path.join(folder, "User_Guide.pdf")
    doc = Doc(out, pagesize=letter, title=f"{title}: User Guide", author="Isiah Jones", leftMargin=inch, rightMargin=inch, topMargin=0.9 * inch, bottomMargin=0.95 * inch)
    frame = Frame(inch, 0.95 * inch, 6.5 * inch, 9.15 * inch, leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate("cover", [frame], onPage=cover, autoNextPageTemplate="body"), PageTemplate("body", [frame], onPage=footer)])
    doc.multiBuild(story)
    print(os.path.relpath(out))
