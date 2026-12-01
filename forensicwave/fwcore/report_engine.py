"""
Forensic report generation — real, working PDF and DOCX output.
Every section is populated from actual analysis results. No placeholders.
"""

import os
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, cm
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                TableStyle, PageBreak, HRFlowable)

from docx import Document
from docx.shared import Pt, RGBColor, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH

from .utils import safe_filename, human_size

log = logging.getLogger(__name__)


DARK = colors.HexColor("#1a1a2e")
ACCENT = colors.HexColor("#0f3460")
CRIT = colors.HexColor("#c0392b")
HIGH = colors.HexColor("#e67e22")
MED = colors.HexColor("#f39c12")
LOW = colors.HexColor("#27ae60")


class ReportEngine:
    """Generates forensic reports in PDF and DOCX formats."""

    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ── Output path helper ───────────────────────────────────────────────
    def _out_path(self, source_file: str, extension: str) -> Path:
        base = safe_filename(Path(source_file).stem)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        name = f"ForensicWave_{base}_{stamp}.{extension}"
        return self.output_dir / name

    # ── Style helpers ────────────────────────────────────────────────────
    def _styles(self):
        s = getSampleStyleSheet()
        s.add(ParagraphStyle(
            name="FwTitle", parent=s["Heading1"],
            fontSize=20, alignment=TA_CENTER, textColor=DARK,
            spaceAfter=6, fontName="Helvetica-Bold",
        ))
        s.add(ParagraphStyle(
            name="FwSubtitle", parent=s["Normal"],
            fontSize=10, alignment=TA_CENTER, textColor=colors.grey,
            spaceAfter=20,
        ))
        s.add(ParagraphStyle(
            name="FwBanner", parent=s["Normal"],
            fontSize=11, alignment=TA_CENTER, textColor=CRIT,
            fontName="Helvetica-Bold", spaceAfter=10,
        ))
        s.add(ParagraphStyle(
            name="FwSection", parent=s["Heading2"],
            fontSize=14, textColor=ACCENT, fontName="Helvetica-Bold",
            spaceBefore=14, spaceAfter=8,
        ))
        s.add(ParagraphStyle(
            name="FwBody", parent=s["Normal"],
            fontSize=10, alignment=TA_JUSTIFY, spaceAfter=6,
        ))
        s.add(ParagraphStyle(
            name="FwMono", parent=s["Code"],
            fontSize=8, textColor=DARK, backColor=colors.HexColor("#f4f4f4"),
            leftIndent=10, rightIndent=10, spaceBefore=6, spaceAfter=6,
        ))
        return s

    # ── Small building blocks ────────────────────────────────────────────
    @staticmethod
    def _kv_table(rows, col_widths=None):
        if col_widths is None:
            col_widths = [2.2 * inch, 4.3 * inch]
        t = Table(rows, colWidths=col_widths)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f4f4f4")),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cccccc")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        return t

    @staticmethod
    def _sev_color(sev: str):
        return {"CRITICAL": CRIT, "HIGH": HIGH, "MEDIUM": MED, "LOW": LOW}.get(sev, colors.grey)

    # ═════════════════════════════════════════════════════════════════════
    #  PDF
    # ═════════════════════════════════════════════════════════════════════
    def generate_pdf(self, results: Dict) -> Path:
        out = self._out_path(results.get("metadata", {}).get("filename", "audio"), "pdf")
        doc = SimpleDocTemplate(
            str(out), pagesize=A4,
            title="ForensicWave Audio Analysis Report",
            author="ForensicWave",
            leftMargin=0.9 * inch, rightMargin=0.9 * inch,
            topMargin=0.9 * inch, bottomMargin=0.9 * inch,
        )
        s = self._styles()
        story = []

        meta = results.get("metadata", {})
        noise = results.get("noise", {})
        transcript = results.get("transcription", {})
        keywords = results.get("keywords", [])
        kw_stats = results.get("keyword_stats", {})
        context = results.get("context", {})
        anomalies = results.get("anomalies", [])
        events = results.get("background_events", [])
        ai = results.get("ai", {})
        quality = results.get("quality", "unknown")

        # ── Cover ────────────────────────────────────────────────────────
        story.append(Paragraph("FORENSICWAVE", s["FwTitle"]))
        story.append(Paragraph("Audio Forensic Analysis Report", s["FwSubtitle"]))
        story.append(HRFlowable(width="100%", thickness=1, color=DARK))
        story.append(Spacer(1, 14))
        story.append(Paragraph("CONFIDENTIAL — FOR AUTHORIZED USE ONLY", s["FwBanner"]))
        story.append(Spacer(1, 20))

        case_id = f"FW-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        story.append(self._kv_table([
            ["Case ID", case_id],
            ["Report generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
            ["Source file", meta.get("filename", "unknown")],
            ["Full path", meta.get("filepath", "unknown")],
            ["Analyst", "ForensicWave v1.0"],
        ]))
        story.append(PageBreak())

        # ── 1. Executive summary ─────────────────────────────────────────
        story.append(Paragraph("1. Executive Summary", s["FwSection"]))
        summary = self._exec_summary(meta, noise, keywords, kw_stats, context, ai, quality)
        for line in summary:
            story.append(Paragraph(line, s["FwBody"]))

        # ── 2. Technical audio analysis ──────────────────────────────────
        story.append(Paragraph("2. Technical Audio Analysis", s["FwSection"]))
        story.append(self._kv_table([
            ["Duration", f"{meta.get('duration', 0):.2f} seconds"],
            ["Format", meta.get("format", "unknown")],
            ["Sample rate", f"{meta.get('sample_rate', 0)} Hz"],
            ["File size", meta.get("file_size_human", "unknown")],
            ["Peak amplitude", f"{meta.get('peak_amplitude', 0):.4f}"],
            ["RMS amplitude", f"{meta.get('rms_amplitude', 0):.4f}"],
            ["Overall quality", quality],
        ]))
        story.append(Spacer(1, 8))
        story.append(Paragraph("Signal characteristics:", s["FwBody"]))
        story.append(self._kv_table([
            ["SNR estimate", f"{noise.get('snr_estimate_db', 0):.2f} dB"],
            ["Noise floor", f"{noise.get('noise_floor_db', 0):.2f} dB"],
            ["Dynamic range", f"{noise.get('dynamic_range_db', 0):.2f} dB"],
            ["Speech activity ratio", f"{noise.get('speech_ratio', 0):.2%}"],
            ["Avg spectral centroid", f"{noise.get('avg_spectral_centroid', 0):.0f} Hz"],
            ["Avg spectral bandwidth", f"{noise.get('avg_spectral_bandwidth', 0):.0f} Hz"],
        ]))

        # ── 3. Anomalies & events ────────────────────────────────────────
        story.append(PageBreak())
        story.append(Paragraph("3. Anomalies & Background Events", s["FwSection"]))

        if anomalies:
            story.append(Paragraph(f"Detected {len(anomalies)} potential anomalies:", s["FwBody"]))
            rows = [["Time", "Type", "Confidence"]]
            for a in anomalies[:20]:
                rows.append([f"{a['time']:.2f}s", a["type"], f"{a['confidence']:.2f}"])
            story.append(self._kv_table(rows, [1.0 * inch, 3.8 * inch, 1.7 * inch]))
        else:
            story.append(Paragraph("No anomalies detected.", s["FwBody"]))

        story.append(Spacer(1, 10))
        if events:
            story.append(Paragraph(f"Detected {len(events)} background events:", s["FwBody"]))
            rows = [["Time", "Type", "Confidence"]]
            for e in events[:20]:
                rows.append([f"{e['time']:.2f}s", e["type"], f"{e['confidence']:.2f}"])
            story.append(self._kv_table(rows, [1.0 * inch, 3.8 * inch, 1.7 * inch]))
        else:
            story.append(Paragraph("No background events detected.", s["FwBody"]))

        # ── 4. Transcription ─────────────────────────────────────────────
        story.append(PageBreak())
        story.append(Paragraph("4. Speech Transcription", s["FwSection"]))
        story.append(self._kv_table([
            ["Language", transcript.get("language", "unknown").title()],
            ["Method", transcript.get("method", "unknown")],
            ["Confidence", f"{transcript.get('confidence', 0):.2f}"],
            ["Processing time", f"{transcript.get('processing_time', 0):.2f}s"],
            ["Transcript length", f"{len(transcript.get('text', ''))} characters"],
        ]))
        story.append(Spacer(1, 10))
        text = (transcript.get("text") or "").strip()
        if text:
            story.append(Paragraph("Full transcript:", s["FwBody"]))
            # Escape for ReportLab
            safe = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            story.append(Paragraph(safe, s["FwMono"]))
        else:
            story.append(Paragraph("No speech content detected in this audio.", s["FwBody"]))

        # ── 5. Keywords ──────────────────────────────────────────────────
        story.append(PageBreak())
        story.append(Paragraph("5. Crime Keyword Analysis", s["FwSection"]))
        if keywords:
            story.append(Paragraph(
                f"Detected <b>{len(keywords)}</b> crime-related keyword occurrences "
                f"across {len(kw_stats.get('by_category', {}))} categories.", s["FwBody"]))
            story.append(Spacer(1, 6))
            rows = [["Severity", "Keyword", "Category", "Context"]]
            for k in keywords[:40]:
                ctx = k["context"].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                rows.append([
                    k["severity"],
                    k["keyword"],
                    k["category"].replace("_", " ").title(),
                    Paragraph(ctx, s["FwBody"]),
                ])
            t = Table(rows, colWidths=[0.9 * inch, 1.3 * inch, 1.2 * inch, 3.1 * inch])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), DARK),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cccccc")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fafafa")]),
            ]))
            # Color-code severity cell
            for i, k in enumerate(keywords[:40], start=1):
                t.setStyle(TableStyle([
                    ("TEXTCOLOR", (0, i), (0, i), self._sev_color(k["severity"])),
                    ("FONTNAME", (0, i), (0, i), "Helvetica-Bold"),
                ]))
            story.append(t)
        else:
            story.append(Paragraph("No crime keywords detected.", s["FwBody"]))

        # ── 6. Context ───────────────────────────────────────────────────
        story.append(PageBreak())
        story.append(Paragraph("6. Context Analysis", s["FwSection"]))
        story.append(Paragraph(
            f"Context level: <b>{context.get('context_level', 'LOW')}</b> "
            f"(score {context.get('context_score', 0):.2f})", s["FwBody"]))
        story.append(Spacer(1, 6))
        story.append(self._kv_table([
            ["Planning indicators", ", ".join(context.get("planning_indicators", [])) or "—"],
            ["Temporal indicators", ", ".join(context.get("temporal_indicators", [])) or "—"],
            ["Location indicators", ", ".join(context.get("location_indicators", [])) or "—"],
            ["Threat indicators",   ", ".join(context.get("threat_indicators", [])) or "—"],
        ]))

        # ── 7. AI assessment ─────────────────────────────────────────────
        story.append(PageBreak())
        story.append(Paragraph("7. AI Forensic Assessment (NVIDIA NIM)", s["FwSection"]))
        if ai.get("available"):
            story.append(Paragraph(f"Model: {ai.get('model', 'unknown')}", s["FwBody"]))
            story.append(Paragraph(f"Latency: {ai.get('processing_time', 0):.2f}s", s["FwBody"]))
            story.append(Spacer(1, 10))
            body = (ai.get("analysis") or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            for line in body.split("\n"):
                line = line.strip()
                if not line:
                    continue
                if line.startswith("## "):
                    story.append(Paragraph(line[3:], s["FwSection"]))
                else:
                    story.append(Paragraph(line, s["FwBody"]))
        else:
            story.append(Paragraph(
                f"AI assessment was not available for this analysis. Reason: {ai.get('analysis', 'unknown')}",
                s["FwBody"]))

        # ── Footer ───────────────────────────────────────────────────────
        story.append(Spacer(1, 20))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.grey))
        story.append(Paragraph(
            f"Generated by ForensicWave v1.0 on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}. "
            f"This automated report must be reviewed by a qualified forensic analyst before "
            f"being treated as evidence.",
            s["FwSubtitle"]))

        doc.build(story)
        log.info(f"PDF report: {out}")
        return out

    def _exec_summary(self, meta, noise, keywords, kw_stats, context, ai, quality) -> List[str]:
        lines = []
        dur = meta.get("duration", 0)
        lines.append(f"<b>File:</b> {meta.get('filename', 'unknown')} — duration {dur:.1f} seconds, "
                     f"format {meta.get('format', '?')}, quality <b>{quality}</b>.")
        kw_count = len(keywords)
        if kw_count:
            sev = kw_stats.get("by_severity", {})
            breakdown = ", ".join(f"{v} {k.lower()}" for k, v in sev.items())
            lines.append(f"<b>Keyword detection:</b> {kw_count} crime-related terms flagged ({breakdown}).")
        else:
            lines.append("<b>Keyword detection:</b> no crime-related terms detected.")
        cl = context.get("context_level", "LOW")
        lines.append(f"<b>Context scoring:</b> {cl} (score {context.get('context_score', 0):.2f}).")
        if ai.get("available"):
            lines.append("<b>AI assessment:</b> available — see Section 7.")
        else:
            lines.append("<b>AI assessment:</b> not available for this run.")
        return lines

    # ═════════════════════════════════════════════════════════════════════
    #  DOCX
    # ═════════════════════════════════════════════════════════════════════
    def generate_docx(self, results: Dict) -> Path:
        out = self._out_path(results.get("metadata", {}).get("filename", "audio"), "docx")
        doc = Document()

        # Page defaults
        for section in doc.sections:
            section.top_margin = Inches(0.9)
            section.bottom_margin = Inches(0.9)
            section.left_margin = Inches(0.9)
            section.right_margin = Inches(0.9)

        meta = results.get("metadata", {})
        noise = results.get("noise", {})
        transcript = results.get("transcription", {})
        keywords = results.get("keywords", [])
        kw_stats = results.get("keyword_stats", {})
        context = results.get("context", {})
        anomalies = results.get("anomalies", [])
        events = results.get("background_events", [])
        ai = results.get("ai", {})
        quality = results.get("quality", "unknown")

        # ── Cover ────────────────────────────────────────────────────────
        h = doc.add_heading("FORENSICWAVE", level=0)
        h.alignment = WD_ALIGN_PARAGRAPH.CENTER
        sub = doc.add_paragraph("Audio Forensic Analysis Report")
        sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
        warn = doc.add_paragraph("CONFIDENTIAL — FOR AUTHORIZED USE ONLY")
        warn.alignment = WD_ALIGN_PARAGRAPH.CENTER
        warn.runs[0].bold = True
        warn.runs[0].font.color.rgb = RGBColor(0xC0, 0x39, 0x2B)

        doc.add_paragraph()
        info = doc.add_table(rows=5, cols=2)
        info.style = "Light Grid Accent 1"
        case_id = f"FW-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        for i, (k, v) in enumerate([
            ("Case ID", case_id),
            ("Report generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            ("Source file", meta.get("filename", "unknown")),
            ("Full path", meta.get("filepath", "unknown")),
            ("Analyst", "ForensicWave v1.0"),
        ]):
            info.cell(i, 0).text = k
            info.cell(i, 1).text = str(v)
        doc.add_page_break()

        # ── 1. Executive summary ─────────────────────────────────────────
        doc.add_heading("1. Executive Summary", level=1)
        for line in self._exec_summary(meta, noise, keywords, kw_stats, context, ai, quality):
            doc.add_paragraph(line.replace("<b>", "").replace("</b>", ""))

        # ── 2. Technical ─────────────────────────────────────────────────
        doc.add_heading("2. Technical Audio Analysis", level=1)
        self._docx_kv(doc, [
            ("Duration", f"{meta.get('duration', 0):.2f} seconds"),
            ("Format", meta.get("format", "unknown")),
            ("Sample rate", f"{meta.get('sample_rate', 0)} Hz"),
            ("File size", meta.get("file_size_human", "unknown")),
            ("Peak amplitude", f"{meta.get('peak_amplitude', 0):.4f}"),
            ("RMS amplitude", f"{meta.get('rms_amplitude', 0):.4f}"),
            ("Overall quality", quality),
            ("SNR estimate", f"{noise.get('snr_estimate_db', 0):.2f} dB"),
            ("Speech ratio", f"{noise.get('speech_ratio', 0):.2%}"),
        ])

        # ── 3. Anomalies ─────────────────────────────────────────────────
        doc.add_heading("3. Anomalies & Background Events", level=1)
        if anomalies:
            doc.add_paragraph(f"Detected {len(anomalies)} anomalies:")
            for a in anomalies[:20]:
                doc.add_paragraph(f"• {a['time']:.2f}s — {a['type']} (confidence {a['confidence']:.2f})",
                                  style="List Bullet")
        else:
            doc.add_paragraph("No anomalies detected.")
        if events:
            doc.add_paragraph(f"Detected {len(events)} background events:")
            for e in events[:20]:
                doc.add_paragraph(f"• {e['time']:.2f}s — {e['type']} (confidence {e['confidence']:.2f})",
                                  style="List Bullet")
        else:
            doc.add_paragraph("No background events detected.")

        # ── 4. Transcription ─────────────────────────────────────────────
        doc.add_heading("4. Speech Transcription", level=1)
        self._docx_kv(doc, [
            ("Language", transcript.get("language", "unknown").title()),
            ("Method", transcript.get("method", "unknown")),
            ("Confidence", f"{transcript.get('confidence', 0):.2f}"),
            ("Processing time", f"{transcript.get('processing_time', 0):.2f}s"),
        ])
        text = (transcript.get("text") or "").strip()
        doc.add_paragraph()
        if text:
            doc.add_paragraph("Full transcript:").runs[0].bold = True
            p = doc.add_paragraph(text)
            p.paragraph_format.left_indent = Inches(0.3)
            for r in p.runs:
                r.font.name = "Consolas"
                r.font.size = Pt(9)
        else:
            doc.add_paragraph("No speech content detected.")

        # ── 5. Keywords ──────────────────────────────────────────────────
        doc.add_heading("5. Crime Keyword Analysis", level=1)
        if keywords:
            doc.add_paragraph(f"Detected {len(keywords)} crime-related keyword occurrences.")
            t = doc.add_table(rows=1, cols=4)
            t.style = "Light Grid Accent 1"
            hdr = t.rows[0].cells
            for i, v in enumerate(["Severity", "Keyword", "Category", "Context"]):
                hdr[i].text = v
                for r in hdr[i].paragraphs[0].runs:
                    r.bold = True
            for k in keywords[:40]:
                row = t.add_row().cells
                row[0].text = k["severity"]
                row[1].text = k["keyword"]
                row[2].text = k["category"].replace("_", " ").title()
                row[3].text = k["context"][:150]
        else:
            doc.add_paragraph("No crime keywords detected.")

        # ── 6. Context ───────────────────────────────────────────────────
        doc.add_heading("6. Context Analysis", level=1)
        doc.add_paragraph(f"Context level: {context.get('context_level', 'LOW')} "
                          f"(score {context.get('context_score', 0):.2f})")
        self._docx_kv(doc, [
            ("Planning indicators", ", ".join(context.get("planning_indicators", [])) or "—"),
            ("Temporal indicators", ", ".join(context.get("temporal_indicators", [])) or "—"),
            ("Location indicators", ", ".join(context.get("location_indicators", [])) or "—"),
            ("Threat indicators",   ", ".join(context.get("threat_indicators", [])) or "—"),
        ])

        # ── 7. AI ────────────────────────────────────────────────────────
        doc.add_heading("7. AI Forensic Assessment (NVIDIA NIM)", level=1)
        if ai.get("available"):
            doc.add_paragraph(f"Model: {ai.get('model', 'unknown')}")
            doc.add_paragraph(f"Latency: {ai.get('processing_time', 0):.2f}s")
            doc.add_paragraph()
            for line in (ai.get("analysis") or "").split("\n"):
                line = line.strip()
                if not line:
                    continue
                if line.startswith("## "):
                    doc.add_heading(line[3:], level=2)
                else:
                    doc.add_paragraph(line)
        else:
            doc.add_paragraph(f"AI assessment was not available. Reason: {ai.get('analysis', 'unknown')}")

        # Footer
        doc.add_paragraph()
        footer = doc.add_paragraph(
            f"Generated by ForensicWave v1.0 on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}. "
            f"This automated report must be reviewed by a qualified forensic analyst.")
        footer.runs[0].italic = True

        doc.save(str(out))
        log.info(f"DOCX report: {out}")
        return out

    @staticmethod
    def _docx_kv(doc: Document, rows):
        t = doc.add_table(rows=len(rows), cols=2)
        t.style = "Light List Accent 1"
        for i, (k, v) in enumerate(rows):
            t.cell(i, 0).text = k
            t.cell(i, 1).text = str(v)
            for r in t.cell(i, 0).paragraphs[0].runs:
                r.bold = True
