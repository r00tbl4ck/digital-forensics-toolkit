"""PDF rendering with ReportLab (platypus)."""
from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import HorizontalBarChart, VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

from dft.core.timeutil import now_iso

SEV = {"critical": colors.HexColor("#b91c1c"), "high": colors.HexColor("#ea580c"), "medium": colors.HexColor("#ca8a04"),
       "low": colors.HexColor("#2563eb"), "info": colors.HexColor("#64748b")}
ACCENT = colors.HexColor("#1e3a8a")


def _p(text, style):
    return Paragraph(escape(str(text if text is not None else "")).replace("\n", "<br/>"), style)


def _table(rows, widths, styles, header=True, font=7.5):
    st = ParagraphStyle("cell", parent=styles["BodyText"], fontSize=font, leading=font + 2, alignment=TA_LEFT)
    data = [[_p(c, st) for c in row] for row in rows]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0") if header else colors.white),
                           ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]))
    return t


def _bar(items, title, w=170 * mm, h=60 * mm, horizontal=True):
    d = Drawing(w, h)
    if not items:
        return d
    c = HorizontalBarChart() if horizontal else VerticalBarChart()
    c.x, c.y, c.width, c.height = (45 * mm, 8, w - 55 * mm, h - 28) if horizontal else (30, 20, w - 40, h - 40)
    c.data = [[v for _, v in items]]
    c.categoryAxis.categoryNames = [str(k)[:28] for k, _ in items]
    c.categoryAxis.labels.fontSize = 7
    c.valueAxis.labels.fontSize = 7
    c.valueAxis.valueMin = 0
    c.bars[0].fillColor = ACCENT
    if not horizontal:
        c.categoryAxis.labels.angle = 45
        c.categoryAxis.labels.boxAnchor = "ne"
        if len(items) > 20:
            step = len(items) // 10
            c.categoryAxis.categoryNames = [n if i % step == 0 else "" for i, n in enumerate(c.categoryAxis.categoryNames)]
    d.add(c)
    d.add(String(0, h - 10, title, fontSize=9, fontName="Helvetica-Bold"))
    return d


def render_pdf(r: dict, out: Path, layer_notes: dict):
    styles = getSampleStyleSheet()
    H1 = ParagraphStyle("h1", parent=styles["Heading1"], textColor=ACCENT, fontSize=18)
    H2 = ParagraphStyle("h2", parent=styles["Heading2"], textColor=ACCENT, fontSize=13, spaceBefore=12)
    H3 = ParagraphStyle("h3", parent=styles["Heading3"], fontSize=10.5)
    B = ParagraphStyle("b", parent=styles["BodyText"], fontSize=9, leading=12)
    I = ParagraphStyle("i", parent=B, textColor=colors.HexColor("#475569"), fontName="Helvetica-Oblique")
    W = A4[0] - 30 * mm
    gen = now_iso()
    s = []
    s.append(_p(r["title"], H1))
    meta = [["Case ID", r["case"]["id"]], ["Case name", r["case"]["name"]], ["Investigator", r["author"] or "-"],
            ["Organization", r["case"].get("organization") or "-"], ["Status", r["case"]["status"]], ["Opened", r["case"]["created_at"]],
            ["Report generated (UTC)", gen], ["Tool", f"Digital Forensics Toolkit {r['tools']['DFT']}"],
            ["Filters", f"min severity {r['filters']['min_severity']}; display tz {r['filters']['display_zone']}"
                        + ("; bookmarked only" if r["filters"]["bookmarked_only"] else "")]]
    s.append(_table(meta, [45 * mm, W - 45 * mm], styles, header=False, font=8.5))
    s.append(_p("Executive summary", H2))
    s.append(_p(r["case"].get("description") or "No case description recorded.", B))
    counts = ", ".join(f"{len(r['layers'][k])} {t.split('. ', 1)[1].lower()}" for k, t in r["layer_titles"])
    s.append(_p(f"{len(r['evidence'])} evidence item(s); {len(r['analyses'])} analysis run(s); {counts}; {len(r['iocs'])} IOCs; "
                f"{r['timeline_total']} timeline events.", B))
    sev = [(k, r["severity_counts"].get(k, 0)) for k in ("critical", "high", "medium", "low", "info") if r["severity_counts"].get(k)]
    if sev:
        s.append(_bar(sev, "Findings by severity", h=max(30 * mm, 10 * mm + 8 * mm * len(sev))))

    s.append(_p("Evidence inventory", H2))
    rows = [["ID", "Name", "Type", "Acquisition", "Size", "Storage", "Status"]]
    for e in r["evidence"]:
        rows.append([e["id"], e["name"], e["evidence_type"], f"{e['acquisition_type']} {e.get('acquisition_method') or ''} {e.get('acquired_by') or ''}",
                     f"{e.get('size') or 0:,}", e["storage_mode"], f"{e['status']} {e.get('last_verify_result') or ''}"])
    s.append(_table(rows, [28 * mm, 35 * mm, 20 * mm, 35 * mm, 20 * mm, 15 * mm, W - 153 * mm], styles))
    rows = [["ID", "Algorithm", "Value"]]
    for e in r["evidence"]:
        for alg in ("md5", "sha1", "sha256", "sha512", "blake2b", "manifest_sha256"):
            if e.get(alg):
                rows.append([e["id"], alg.upper(), e[alg]])
    s.append(_p("Hash values", H3))
    s.append(_table(rows, [28 * mm, 25 * mm, W - 53 * mm], styles, font=6.5))
    if any(e["custody"] for e in r["evidence"]):
        s.append(_p("Chain of custody", H2))
        for e in r["evidence"]:
            ok = "verified" if e["custody_verification"]["ok"] else "BROKEN"
            s.append(_p(f"{e['id']} - {e['name']} (chain {ok}, {len(e['custody'])} entries)", H3))
            rows = [["Timestamp (UTC)", "Action", "Actor", "Details"]] + [[c["timestamp"], c["action"], c["actor"], (c["details"] or "")[:300]]
                                                                          for c in e["custody"]]
            s.append(_table(rows, [38 * mm, 28 * mm, 22 * mm, W - 88 * mm], styles, font=6.5))
    s.append(_p("Methodology", H2))
    for i, m in enumerate(r["methodology"], 1):
        s.append(_p(f"{i}. {m}", B))
    rows = [["#", "Module", "Ver.", "Evidence", "Status", "Started / finished", "Options"]]
    for a in r["analyses"]:
        rows.append([a["id"], a["module"], a["module_version"], a["evidence_id"] or "-", a["status"] + (f" - {a['error'][:150]}" if a["error"] else ""),
                     f"{a['started_at']}\n{a['finished_at']}", json.dumps(a["options"])[:200]])
    s.append(_p("Analysis log", H3))
    s.append(_table(rows, [8 * mm, 30 * mm, 11 * mm, 25 * mm, 28 * mm, 36 * mm, W - 138 * mm], styles, font=6.5))
    s.append(_p("Tools and versions", H3))
    s.append(_table([["Component", "Version"]] + [[k, v] for k, v in r["tools"].items()], [60 * mm, W - 60 * mm], styles, font=7))

    s.append(PageBreak())
    s.append(_p("Findings", H2))
    for k, t in r["layer_titles"]:
        s.append(_p(t, H3))
        s.append(_p(layer_notes[k], I))
        if k == "conclusion":
            s.append(_p(r["case"].get("conclusions") or "No investigator conclusions have been recorded for this case.", B))
        if not r["layers"][k] and k != "conclusion":
            s.append(_p("None at the selected severity threshold.", B))
        for f in r["layers"][k]:
            col = SEV.get(f["severity"], SEV["info"])
            hdr = ParagraphStyle("fh", parent=B, textColor=col, fontName="Helvetica-Bold")
            s.append(KeepTogether([_p(f"[{f['severity'].upper()}] {f['title']}", hdr), _p(f["description"], B),
                                   _p(f"module {f['module']} {f.get('module_version') or ''} - evidence {f['evidence_id'] or '-'} - analysis #{f['analysis_id']}", I),
                                   Spacer(1, 4)]))
    if r["timeline"]:
        s.append(PageBreak())
        s.append(_p("Timeline", H2))
        if r["histogram"]:
            hist = r["histogram"][-60:]
            s.append(_bar([(b["bucket"], b["total"]) for b in hist], "Event density", h=60 * mm, horizontal=False))
        s.append(_p(f"Showing {len(r['timeline'])} of {r['timeline_total']} events; display timezone {r['filters']['display_zone']}. "
                    "Original timestamps and precision preserved.", I))
        rows = [["Time", "Original", "Prec.", "Source", "Event", "Description"]]
        for e in r["timeline"]:
            rows.append([e["ts_display"], e["ts_original"], e["ts_precision"], f"{e['source']} / {e['artifact']}", e["event_type"], (e["description"] or "")[:200]])
        s.append(_table(rows, [34 * mm, 28 * mm, 10 * mm, 30 * mm, 22 * mm, W - 124 * mm], styles, font=6))
    if r["iocs"]:
        s.append(_p("Indicators of compromise", H2))
        from dft.reporting.generator import defang
        rows = [["Type", "Value (defanged)", "Sightings", "Evidence", "First seen"]] + [
            [i["ioc_type"], defang(i["ioc_type"], i["value"]), i["sightings"], i["evidence_count"], i["first_seen"]] for i in r["iocs"]]
        s.append(_table(rows, [18 * mm, W - 88 * mm, 16 * mm, 16 * mm, 38 * mm], styles, font=6.5))
    if r["screenshots"]:
        s.append(_p("Screenshots and visualizations", H2))
        for sh in r["screenshots"]:
            try:
                raw = base64.b64decode(sh["data"].split(",", 1)[1])
                img = Image(io.BytesIO(raw))
                ratio = min(W / img.imageWidth, 120 * mm / img.imageHeight, 1)
                img.drawWidth, img.drawHeight = img.imageWidth * ratio, img.imageHeight * ratio
                s += [img, _p(sh["name"], I)]
            except Exception:
                s.append(_p(f"(could not embed {sh['name']})", I))
    if r["notes"]:
        s.append(_p("Investigator notes", H2))
        for n in r["notes"]:
            s.append(_p(f"{n['created_at']} - {n['author']}: {n['content']}", B))
    s.append(_p("Limitations", H2))
    for l in r["limitations"]:
        s.append(_p("- " + l, B))
    s.append(_p("Integrity", H2))
    v = r["audit"]["verification"]
    s.append(_p(f"Case audit log: {r['audit']['entries']} entries, chain {'verified' if v['ok'] else 'BROKEN at entry ' + str(v.get('broken_at'))}. "
                f"Chain head at generation: {r['audit']['head']}", B))

    def page(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(15 * mm, 10 * mm, f"{r['case']['id']} - {r['title'][:90]}")
        canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Page {doc.page} - generated {gen}")
        canvas.restoreState()

    doc = SimpleDocTemplate(str(out), pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=18 * mm,
                            title=r["title"], author=r["author"], subject=f"Case {r['case']['id']}", creator="Digital Forensics Toolkit")
    doc.build(s, onFirstPage=page, onLaterPages=page)
