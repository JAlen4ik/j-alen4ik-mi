from io import BytesIO
import html
from pathlib import Path
import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import SimpleDocTemplate, Paragraph

from .report import markdown


def make_pdf(report):
    for weight, fname in (("DQS","DejaVuSans.ttf"),("DQB","DejaVuSans-Bold.ttf")):
        if weight not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(weight,str(Path("/usr/share/fonts/truetype/dejavu")/fname)))
    regular = ParagraphStyle("body",fontName="DQS",fontSize=8.2,leading=11.7,spaceAfter=3,textColor=colors.HexColor("#203348"))
    heading = ParagraphStyle("heading",fontName="DQB",fontSize=12,leading=16,spaceBefore=8,spaceAfter=3,textColor=colors.HexColor("#126c75"),keepWithNext=True)
    title = ParagraphStyle("title",fontName="DQB",fontSize=21,leading=24,spaceAfter=10)
    buf = BytesIO()
    doc = SimpleDocTemplate(buf,pagesize=A4,leftMargin=44,rightMargin=44,topMargin=45,bottomMargin=43,
                            title="ATW | "+report["analysis_id"])
    story = []
    for row in markdown(report).splitlines():
        if not row:
            continue
        style = title if row.startswith("# ") else (heading if row.startswith("## ") else regular)
        clean = row.removeprefix("## ").removeprefix("# ").removeprefix("- ").replace("**","")
        clean = re.sub(r"\\(.)",r"\1",clean)
        clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]","",clean)
        story.append(Paragraph(escape(html.unescape(clean)),style))
    def footer(canvas, doc):
        canvas.setFont("DQS",8)
        canvas.setFillColor(colors.HexColor("#52677a"))
        canvas.drawString(44,24,"ATW   /   "+report["analysis_id"])
        canvas.drawRightString(A4[0]-44,24,str(doc.page))
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    return buf.getvalue()
