"""Generate professional PDF security assessment reports using ReportLab."""

from io import BytesIO
from typing import List
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models import ScanResult


def _risk_color(classification: str) -> colors.Color:
    return {
        "Low Risk": colors.HexColor("#10b981"),
        "Moderate Risk": colors.HexColor("#eab308"),
        "High Risk": colors.HexColor("#f97316"),
        "Critical Risk": colors.HexColor("#ef4444"),
    }.get(classification, colors.HexColor("#38bdf8"))


def generate_scan_pdf(scan: ScanResult) -> bytes:
    """Build a portfolio-grade PDF security assessment report for a completed scan."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"PhishLens Security Assessment - {scan.normalized_domain}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "PhishTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "PhishSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "PhishH2",
        parent=styles["Heading2"],
        fontSize=12.5,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "PhishBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1e293b"),
    )
    small_style = ParagraphStyle(
        "PhishSmall",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#475569"),
    )

    elements: List = []

    # Header
    elements.append(Paragraph("PhishLens — Phishing URL Security Assessment Report", title_style))
    elements.append(
        Paragraph(
            f"Scan ID: {escape(scan.scan_id)} &nbsp;|&nbsp; Scan Date (UTC): {escape(scan.scan_timestamp)}",
            subtitle_style,
        )
    )

    # Executive Summary Table
    risk_col = _risk_color(scan.risk_classification)
    summary_data = [
        ["Analyzed URL (Redacted)", Paragraph(escape(scan.submitted_url_redacted), body_style)],
        ["Normalized Domain", escape(scan.normalized_domain)],
        ["Overall Risk Score", f"{scan.risk_score} / 100 ({scan.risk_classification})"],
        ["Analysis Confidence", f"{scan.confidence_score}% ({scan.confidence_level})"],
        ["Indicators Detected", str(len(scan.indicators))],
    ]
    summary_table = Table(summary_data, colWidths=[1.9 * inch, 5.2 * inch])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (1, 2), (1, 2), risk_col),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 2), (1, 2), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 10))

    # Executive Summary Narrative
    elements.append(Paragraph("Executive Summary", h2_style))
    exec_text = (
        f"The submitted URL targeting domain <b>{escape(scan.normalized_domain)}</b> received a deterministic "
        f"risk score of <b>{scan.risk_score}/100 ({escape(scan.risk_classification)})</b> with "
        f"<b>{escape(scan.confidence_level)} ({scan.confidence_score}%)</b> analysis confidence. "
        f"A total of {len(scan.indicators)} security indicator(s) were identified across lexical structure, "
        f"domain registration, TLS metadata, and external threat intelligence."
    )
    elements.append(Paragraph(exec_text, body_style))

    # Detailed Findings
    elements.append(Paragraph("Detailed Security Findings & Evidence", h2_style))
    if scan.indicators:
        ind_rows = [["Indicator", "Severity", "Points", "Observed Evidence"]]
        for ind in scan.indicators:
            ind_rows.append(
                [
                    Paragraph(escape(ind.name), small_style),
                    ind.severity.upper(),
                    f"+{ind.contribution}",
                    Paragraph(escape(ind.observed_evidence), small_style),
                ]
            )
        ind_table = Table(ind_rows, colWidths=[1.8 * inch, 0.85 * inch, 0.6 * inch, 3.85 * inch])
        ind_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(ind_table)
    else:
        elements.append(Paragraph("No suspicious indicators were triggered during this scan.", body_style))

    # Domain & SSL/TLS Intelligence
    elements.append(Paragraph("Domain & SSL/TLS Intelligence", h2_style))
    dom = scan.domain_intel
    ssl_info = scan.ssl_tls
    intel_rows = [
        ["RDAP Status", escape(dom.status)],
        ["Registrar", escape(dom.registrar or "Unavailable")],
        ["Domain Age", f"{dom.domain_age_days} days" if dom.domain_age_days is not None else "Unavailable"],
        ["DNS Resolved", "Yes" if dom.dns_resolved else "No"],
        ["Resolved Public IPs", escape(", ".join(dom.resolved_ips) or "None")],
        ["HTTPS / TLS Status", f"{'HTTPS' if ssl_info.uses_https else 'HTTP'} ({escape(ssl_info.status)})"],
        ["Certificate Issuer", escape(ssl_info.issuer or "N/A")],
    ]
    intel_table = Table(intel_rows, colWidths=[1.9 * inch, 5.2 * inch])
    intel_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    elements.append(intel_table)

    # Threat Intelligence
    elements.append(Paragraph("External Threat Intelligence Results", h2_style))
    ti_rows = [["Provider", "Configured", "Status", "Details"]]
    for p in scan.threat_intel.providers:
        ti_rows.append(
            [
                escape(p.provider),
                "Yes" if p.configured else "No",
                p.status.upper(),
                Paragraph(escape(p.details), small_style),
            ]
        )
    ti_table = Table(ti_rows, colWidths=[1.5 * inch, 0.85 * inch, 1.0 * inch, 3.75 * inch])
    ti_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    elements.append(ti_table)

    # Recommendations
    elements.append(Paragraph("Recommended Precautions", h2_style))
    for rec in scan.recommendations:
        elements.append(Paragraph(f"• {escape(rec)}", body_style))

    # Methodology & Disclaimer
    elements.append(Paragraph("Analysis Methodology & Disclaimer", h2_style))
    elements.append(
        Paragraph(
            "PhishLens evaluates URLs using passive lexical inspection, SSRF-protected DNS and RDAP lookups, "
            "TLS certificate metadata inspection (without fetching or rendering web page content), and optional "
            "external threat intelligence feeds. " + escape(scan.score_disclaimer),
            small_style,
        )
    )

    doc.build(elements)
    return buffer.getvalue()
