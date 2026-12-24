"""MODULE 15 - professional PDF incident report (ReportLab).

The report is built from the canonical payload in ``json_report`` so that the
PDF, JSON and CSV outputs can never disagree. Verified, suspected and
AI-generated content are visually distinguished throughout.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.config import get_settings
from app.utils.logging import get_logger
from app.utils.security import is_within_directory, safe_filename
from app.utils.timestamps import utc_now

logger = get_logger("reporting.pdf")

NAVY = colors.HexColor("#0B2545")
ACCENT = colors.HexColor("#1D7874")
GREY = colors.HexColor("#5A6B7B")
LIGHT = colors.HexColor("#EEF2F6")

SEVERITY_COLOURS = {
    "Critical": colors.HexColor("#8B0000"),
    "High": colors.HexColor("#C1440E"),
    "Medium": colors.HexColor("#B8860B"),
    "Low": colors.HexColor("#2E6F40"),
    "Informational": GREY,
    "Not assessed": GREY,
}
STATUS_COLOURS = {
    "confirmed": colors.HexColor("#2E6F40"),
    "suspicious": colors.HexColor("#B8860B"),
    "unverified": GREY,
}


def _styles() -> Dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("PGTitle", parent=base["Title"], fontSize=19, textColor=NAVY, spaceAfter=4),
        "subtitle": ParagraphStyle("PGSubtitle", parent=base["Normal"], fontSize=10, textColor=GREY, spaceAfter=12),
        "h1": ParagraphStyle("PGH1", parent=base["Heading1"], fontSize=13, textColor=NAVY, spaceBefore=12,
                             spaceAfter=6),
        "h2": ParagraphStyle("PGH2", parent=base["Heading2"], fontSize=11, textColor=ACCENT, spaceBefore=8,
                             spaceAfter=4),
        "body": ParagraphStyle("PGBody", parent=base["BodyText"], fontSize=8.8, leading=12.5, alignment=TA_LEFT),
        "small": ParagraphStyle("PGSmall", parent=base["BodyText"], fontSize=7.6, leading=10.5, textColor=GREY),
        "cell": ParagraphStyle("PGCell", parent=base["BodyText"], fontSize=7.6, leading=10),
        "cellhead": ParagraphStyle("PGCellHead", parent=base["BodyText"], fontSize=7.8, leading=10,
                                   textColor=colors.white),
    }


def _esc(value: Any, limit: int = 900) -> str:
    text = "" if value is None else str(value)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text[:limit] + ("..." if len(text) > limit else "")


def _table(data: List[List[Any]], widths: List[float], styles: Dict[str, ParagraphStyle],
           header: bool = True) -> Table:
    rows: List[List[Any]] = []
    for index, row in enumerate(data):
        style = styles["cellhead"] if (header and index == 0) else styles["cell"]
        rows.append([cell if isinstance(cell, Paragraph) else Paragraph(_esc(cell, 600), style) for cell in row])
    table = Table(rows, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    commands = [
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C8D2DC")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        commands += [("BACKGROUND", (0, 0), (-1, 0), NAVY),
                     ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT])]
    table.setStyle(TableStyle(commands))
    return table


def _kv_table(pairs: List[tuple], styles: Dict[str, ParagraphStyle], width: float) -> Table:
    data = [[Paragraph(f"<b>{_esc(k, 120)}</b>", styles["cell"]), Paragraph(_esc(v, 700), styles["cell"])]
            for k, v in pairs]
    table = Table(data, colWidths=[width * 0.28, width * 0.72], hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C8D2DC")),
                ("BACKGROUND", (0, 0), (0, -1), LIGHT),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return table


def _header_footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFillColor(NAVY)
    canvas.rect(0, A4[1] - 14 * mm, A4[0], 14 * mm, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 9)
    canvas.drawString(15 * mm, A4[1] - 9.5 * mm, "PhishGuard AI - Phishing Email Investigation Report")
    canvas.setFont("Helvetica", 7.5)
    canvas.drawRightString(A4[0] - 15 * mm, A4[1] - 9.5 * mm, "Internal use")
    canvas.setFillColor(GREY)
    canvas.setFont("Helvetica", 7)
    canvas.drawString(15 * mm, 9 * mm, "Generated by PhishGuard AI - analysis tool output; the incident decision rests with the analyst.")
    canvas.drawRightString(A4[0] - 15 * mm, 9 * mm, f"Page {canvas.getPageNumber()}")
    canvas.restoreState()


def build_pdf(payload: Dict[str, Any], output_path: Path) -> Path:
    """Render the report payload to *output_path*."""
    styles = _styles()
    doc = SimpleDocTemplate(
        str(output_path), pagesize=A4,
        leftMargin=15 * mm, rightMargin=15 * mm, topMargin=20 * mm, bottomMargin=15 * mm,
        title="PhishGuard AI Investigation Report", author="PhishGuard AI",
    )
    width = doc.width
    story: List[Any] = []

    report = payload.get("report", {})
    email = payload.get("email", {})
    risk = payload.get("risk_assessment", {})
    detection = payload.get("detection", {})
    case = payload.get("case") or {}

    # 1-3. Title block
    story.append(Paragraph("Phishing Email Investigation Report", styles["title"]))
    story.append(
        Paragraph(
            f"Case ID: <b>{_esc(report.get('case_id') or 'not assigned')}</b> &nbsp;|&nbsp; "
            f"Investigation date: {_esc(report.get('investigation_date'))} &nbsp;|&nbsp; "
            f"Generated: {_esc(report.get('generated_at'))}",
            styles["subtitle"],
        )
    )

    severity = risk.get("severity", "Not assessed")
    verdict_table = Table(
        [
            [
                Paragraph("<b>RISK SCORE</b>", styles["cellhead"]),
                Paragraph("<b>SEVERITY</b>", styles["cellhead"]),
                Paragraph("<b>CONFIDENCE</b>", styles["cellhead"]),
                Paragraph("<b>WORKING VERDICT</b>", styles["cellhead"]),
            ],
            [
                Paragraph(f"<b>{_esc(risk.get('risk_score'))}/100</b>", styles["cell"]),
                Paragraph(f"<b>{_esc(severity)}</b>", styles["cell"]),
                Paragraph(_esc(risk.get("confidence")), styles["cell"]),
                Paragraph(_esc(risk.get("verdict")), styles["cell"]),
            ],
        ],
        colWidths=[width * 0.22, width * 0.22, width * 0.22, width * 0.34],
        hAlign="LEFT",
    )
    verdict_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("BACKGROUND", (1, 1), (1, 1), SEVERITY_COLOURS.get(severity, GREY)),
                ("TEXTCOLOR", (1, 1), (1, 1), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C8D2DC")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(verdict_table)
    story.append(Spacer(1, 8))

    # 8. Executive summary
    story.append(Paragraph("1. Executive summary", styles["h1"]))
    story.append(Paragraph(_esc(payload.get("conclusion", {}).get("statement"), 2000), styles["body"]))
    by_status = detection.get("by_status", {})
    story.append(
        Paragraph(
            f"Evidence quality: <b>{by_status.get('confirmed', 0)}</b> confirmed, "
            f"<b>{by_status.get('suspicious', 0)}</b> suspicious, "
            f"<b>{by_status.get('unverified', 0)}</b> unverified indicator(s). "
            "Confirmed findings are directly observable; suspicious findings are pattern-based and need "
            "corroboration; unverified entries record missing information, not proof.",
            styles["body"],
        )
    )
    if case:
        story.append(Spacer(1, 4))
        story.append(
            _kv_table(
                [
                    ("Case title", case.get("title")),
                    ("Status / priority", f"{case.get('status')} / {case.get('priority')}"),
                    ("Analyst", case.get("analyst") or "unassigned"),
                    ("Analyst verdict", case.get("analyst_verdict") or "not recorded"),
                ],
                styles, width,
            )
        )

    # 4-7. Email identification
    story.append(Paragraph("2. Email under investigation", styles["h1"]))
    story.append(
        _kv_table(
            [
                ("Subject", email.get("subject") or "(no subject)"),
                ("Sender", f"{email.get('sender_display_name') or ''} <{email.get('sender') or 'unknown'}>"),
                ("Recipient(s)", ", ".join(email.get("recipients") or []) or "(none recorded)"),
                ("Reply-To", email.get("reply_to") or "(none)"),
                ("Return-Path", email.get("return_path") or "(none)"),
                ("Date header", email.get("date") or "(none)"),
                ("Message-ID", email.get("message_id") or "(none)"),
                ("MIME type", email.get("mime_type")),
                ("Email file SHA-256", email.get("sha256")),
                ("Email file MD5", email.get("md5")),
                ("File size", f"{email.get('file_size_bytes', 0)} bytes ({email.get('original_filename')})"),
                ("Uploaded at", email.get("uploaded_at")),
            ],
            styles, width,
        )
    )
    if email.get("parse_warnings"):
        story.append(Spacer(1, 3))
        story.append(Paragraph("Parser warnings: " + _esc("; ".join(email["parse_warnings"])), styles["small"]))

    # 9. Header analysis
    header_section = payload.get("header_analysis", {})
    story.append(Paragraph("3. Email header analysis", styles["h1"]))
    key_headers = header_section.get("key_headers", {})
    if key_headers:
        story.append(_kv_table(list(key_headers.items())[:12], styles, width))
    hops = header_section.get("received_hops", [])
    story.append(Spacer(1, 3))
    story.append(Paragraph(f"Received chain: {len(hops)} hop(s) recorded.", styles["small"]))
    _append_findings(story, header_section.get("findings", []), styles, width,
                     "No header or sender anomalies were raised.")

    # 10. SPF/DKIM/DMARC
    auth = payload.get("authentication_analysis", {})
    story.append(Paragraph("4. SPF / DKIM / DMARC findings", styles["h1"]))
    story.append(Paragraph(_esc(auth.get("note"), 600), styles["small"]))
    _append_findings(story, auth.get("findings", []), styles, width,
                     "No authentication findings were raised (results may simply be unavailable).")

    # 11. URL analysis
    url_section = payload.get("url_analysis", {})
    story.append(PageBreak())
    story.append(Paragraph("5. URL analysis", styles["h1"]))
    urls = url_section.get("urls", [])
    if urls:
        rows = [["Defanged URL", "Registered domain", "Source", "Pts", "Indicators"]]
        for item in sorted(urls, key=lambda u: u.get("risk_points", 0), reverse=True)[:25]:
            rows.append(
                [
                    item.get("defanged_url"),
                    item.get("registered_domain") or "-",
                    item.get("source_location") or "-",
                    str(item.get("risk_points", 0)),
                    ", ".join(filter(None, item.get("indicators") or [])) or "none",
                ]
            )
        story.append(_table(rows, [width * 0.31, width * 0.17, width * 0.14, width * 0.06, width * 0.32], styles))
    else:
        story.append(Paragraph("No URLs were extracted from this message.", styles["body"]))
    _append_findings(story, url_section.get("findings", []), styles, width, "No URL-level findings were raised.")

    # 12. Attachment analysis
    att_section = payload.get("attachment_analysis", {})
    story.append(Paragraph("6. Attachment analysis", styles["h1"]))
    story.append(Paragraph(_esc(att_section.get("note")), styles["small"]))
    attachments = att_section.get("attachments", [])
    if attachments:
        rows = [["Filename", "Ext", "Declared MIME", "Signature", "Bytes", "SHA-256", "Flags"]]
        for item in attachments:
            rows.append(
                [
                    item.get("filename"), item.get("extension") or "-", item.get("declared_mime") or "-",
                    item.get("detected_signature") or "-", str(item.get("size_bytes", 0)),
                    (item.get("sha256") or "-")[:32] + "...", ", ".join(item.get("risk_flags") or []) or "none",
                ]
            )
        story.append(
            _table(rows, [width * 0.19, width * 0.06, width * 0.17, width * 0.14, width * 0.08, width * 0.19,
                          width * 0.17], styles)
        )
    else:
        story.append(Paragraph("No attachments were present.", styles["body"]))
    _append_findings(story, att_section.get("findings", []), styles, width, "No attachment findings were raised.")

    # 13. IOCs
    story.append(PageBreak())
    story.append(Paragraph("7. Extracted indicators of compromise", styles["h1"]))
    iocs = payload.get("iocs", [])
    if iocs:
        rows = [["Type", "Indicator (defanged)", "Source", "Confidence", "Routable", "Related"]]
        for item in iocs[:60]:
            rows.append(
                [
                    item.get("type"), item.get("defanged_value") or item.get("value"),
                    item.get("source_location") or "-", item.get("confidence"),
                    "yes" if item.get("public_routable") else "no",
                    ", ".join(item.get("related_findings") or []) or "-",
                ]
            )
        story.append(_table(rows, [width * 0.11, width * 0.34, width * 0.17, width * 0.12, width * 0.1,
                                   width * 0.16], styles))
        if len(iocs) > 60:
            story.append(Paragraph(f"({len(iocs) - 60} further indicator(s) in the JSON/CSV export.)",
                                   styles["small"]))
    else:
        story.append(Paragraph("No indicators were extracted.", styles["body"]))

    # 14. Threat intelligence
    ti = payload.get("threat_intelligence", {})
    story.append(Paragraph("8. Threat intelligence results", styles["h1"]))
    story.append(Paragraph(_esc(ti.get("note"), 600), styles["small"]))
    results = ti.get("results", [])
    if results:
        rows = [["Source", "Indicator", "Type", "Status", "Verdict", "Score", "Looked up"]]
        for item in results[:30]:
            rows.append(
                [
                    item.get("source"), str(item.get("indicator"))[:60], item.get("indicator_type"),
                    item.get("status"), item.get("verdict") or "-", str(item.get("score") or "-"),
                    str(item.get("looked_up_at") or "-")[:19],
                ]
            )
        story.append(_table(rows, [width * 0.12, width * 0.28, width * 0.09, width * 0.1, width * 0.11,
                                   width * 0.08, width * 0.22], styles))
        sources = sorted({str(r.get("attribution")) for r in results if r.get("attribution")})
        if sources:
            story.append(Spacer(1, 3))
            story.append(Paragraph("Attribution: " + _esc("; ".join(sources), 600), styles["small"]))
    else:
        story.append(
            Paragraph(
                "No external lookups were performed. The reputation of these indicators is therefore "
                "<b>unknown</b> - this is not the same as clean.",
                styles["body"],
            )
        )

    # 15-18. Detection + risk
    story.append(PageBreak())
    story.append(Paragraph("9. Phishing detection results", styles["h1"]))
    _append_findings(story, detection.get("findings", []), styles, width, "No findings were raised.", limit=60)

    ml = detection.get("machine_learning", {})
    story.append(Paragraph("10. Machine-learning assessment", styles["h2"]))
    if ml.get("probability") is not None:
        metrics = ml.get("model_metrics") or {}
        story.append(
            _kv_table(
                [
                    ("Phishing probability", f"{ml.get('probability'):.3f} ({ml.get('label')})"),
                    ("Model version / status", f"{ml.get('model_version')} / {ml.get('model_status')}"),
                    ("Measured F1 (held-out synthetic split)", metrics.get("f1")),
                    ("Measured precision / recall", f"{metrics.get('precision')} / {metrics.get('recall')}"),
                ],
                styles, width,
            )
        )
        story.append(Spacer(1, 3))
        story.append(Paragraph(_esc(ml.get("model_disclaimer"), 900), styles["small"]))
    else:
        story.append(Paragraph("No ML score was available for this email.", styles["body"]))

    story.append(Paragraph("11. Risk score breakdown", styles["h1"]))
    breakdown = risk.get("breakdown", [])
    if breakdown:
        rows = [["Category", "Findings", "Weight", "Points", "Contributing finding refs"]]
        for item in breakdown:
            refs = ", ".join(
                str(c.get("finding_ref")) for c in item.get("contributions", []) if c.get("finding_ref")
            )
            rows.append([item.get("category"), str(item.get("finding_count")), str(item.get("category_weight")),
                         str(item.get("points")), refs or "-"])
        story.append(_table(rows, [width * 0.2, width * 0.1, width * 0.1, width * 0.1, width * 0.5], styles))
    story.append(Spacer(1, 4))
    story.append(
        Paragraph(
            f"<b>Severity:</b> {_esc(risk.get('severity'))} &nbsp;|&nbsp; "
            f"<b>Confidence:</b> {_esc(risk.get('confidence'))} ({_esc(risk.get('confidence_value'))}) "
            "- confidence describes evidence quality and is tracked separately from severity.",
            styles["body"],
        )
    )

    # 19. MITRE
    story.append(Paragraph("12. MITRE ATT&amp;CK mapping", styles["h1"]))
    mappings = payload.get("mitre_attack", [])
    if mappings:
        rows = [["Technique", "Name", "Tactic", "Conf.", "Supporting findings", "Why it applies"]]
        for item in mappings:
            rows.append(
                [
                    item.get("technique_id"), item.get("technique_name"), item.get("tactic"),
                    item.get("confidence"), ", ".join(item.get("supporting_findings") or []) or "-",
                    item.get("explanation"),
                ]
            )
        story.append(_table(rows, [width * 0.1, width * 0.2, width * 0.12, width * 0.07, width * 0.16,
                                   width * 0.35], styles))
        story.append(Spacer(1, 3))
        story.append(Paragraph(f"ATT&amp;CK dataset: {_esc(mappings[0].get('dataset_version'))}", styles["small"]))
    else:
        story.append(
            Paragraph(
                "No technique was mapped. A technique is only mapped when a specific finding supports it.",
                styles["body"],
            )
        )

    # 20. AI investigation
    ai = payload.get("ai_investigation", {})
    story.append(PageBreak())
    story.append(Paragraph("13. AI investigation summary", styles["h1"]))
    story.append(
        Paragraph(
            f"Engine: <b>{_esc(ai.get('engine') or 'not run')}</b>"
            + (f" (model {_esc(ai.get('model_name'))})" if ai.get("model_name") else "")
            + f" &nbsp;|&nbsp; analyst consent to use an external AI provider: "
              f"<b>{'granted' if ai.get('consent_granted') else 'not granted'}</b>",
            styles["small"],
        )
    )
    if ai.get("summary"):
        story.append(Paragraph(_esc(ai.get("summary"), 2500), styles["body"]))
    if ai.get("prompt_injection_detected"):
        story.append(Spacer(1, 3))
        story.append(
            Paragraph(
                "<b>Prompt-injection attempt detected in the email content.</b> The content was handled as "
                "untrusted data and no instruction in it was followed.",
                styles["body"],
            )
        )
    hypotheses = ai.get("hypotheses") or []
    if hypotheses:
        story.append(Paragraph("AI-generated hypotheses (not evidence)", styles["h2"]))
        rows = [["Hypothesis", "Stated basis"]]
        for item in hypotheses[:12]:
            rows.append([item.get("hypothesis"), item.get("basis")])
        table = _table(rows, [width * 0.46, width * 0.54], styles)
        table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4B3F72"))]))
        story.append(table)
    agent_outputs = ai.get("agent_outputs") or []
    if agent_outputs:
        story.append(Paragraph("Agent outputs", styles["h2"]))
        rows = [["Agent", "Confidence", "Cited findings", "Summary"]]
        for item in agent_outputs:
            rows.append(
                [
                    item.get("agent"), item.get("confidence"),
                    ", ".join(item.get("cited_findings") or []) or "-",
                    item.get("summary"),
                ]
            )
        story.append(_table(rows, [width * 0.17, width * 0.09, width * 0.2, width * 0.54], styles))

    # 21. Analyst findings
    analyst = payload.get("analyst_findings", {})
    story.append(Paragraph("14. Analyst findings", styles["h1"]))
    story.append(
        _kv_table(
            [
                ("Analyst verdict", analyst.get("verdict") or "not recorded"),
                ("Reason", analyst.get("reason") or "-"),
            ],
            styles, width,
        )
    )
    notes = analyst.get("notes") or []
    if notes:
        rows = [["When", "Author", "Type", "Note"]]
        for note in notes[:20]:
            rows.append([str(note.get("at"))[:19], note.get("author"), note.get("type"), note.get("note")])
        story.append(Spacer(1, 4))
        story.append(_table(rows, [width * 0.17, width * 0.13, width * 0.12, width * 0.58], styles))

    # 22. Recommended response
    response = payload.get("recommended_response", {})
    story.append(PageBreak())
    story.append(Paragraph("15. Recommended response", styles["h1"]))
    story.append(Paragraph(_esc(response.get("human_approval_notice"), 600), styles["small"]))
    recommendations = response.get("recommendations", [])
    if recommendations:
        rows = [["Priority", "Recommended action", "Rationale", "Approval"]]
        for item in recommendations:
            rows.append([item.get("priority"), item.get("action"), item.get("rationale"), item.get("approval")])
        story.append(_table(rows, [width * 0.1, width * 0.34, width * 0.38, width * 0.18], styles))
    story.append(Spacer(1, 4))
    story.append(
        Paragraph(
            "<b>Not performed automatically by this platform:</b> "
            + _esc("; ".join(response.get("prohibited_automation", []))),
            styles["small"],
        )
    )

    # 23. Limitations
    story.append(Paragraph("16. Limitations", styles["h1"]))
    for item in payload.get("limitations", []):
        story.append(Paragraph(f"&bull; {_esc(item, 500)}", styles["body"]))

    # 24. Conclusion
    conclusion = payload.get("conclusion", {})
    story.append(Paragraph("17. Conclusion", styles["h1"]))
    story.append(Paragraph(_esc(conclusion.get("statement"), 2000), styles["body"]))
    story.append(Spacer(1, 4))
    story.append(
        _kv_table(
            [
                ("Decision owner", conclusion.get("decision_owner")),
                ("Automated actions taken", conclusion.get("automated_actions_taken")),
            ],
            styles, width,
        )
    )
    story.append(Spacer(1, 6))
    legend = payload.get("evidence_legend", {})
    story.append(Paragraph("Evidence legend", styles["h2"]))
    story.append(_kv_table(list(legend.items()), styles, width))

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    logger.info("wrote PDF report %s", output_path)
    return output_path


def write_pdf_report(payload: Dict[str, Any], filename_hint: str = "report") -> Path:
    settings = get_settings()
    settings.report_dir.mkdir(parents=True, exist_ok=True)
    name = safe_filename(f"{filename_hint}_{utc_now().strftime('%Y%m%dT%H%M%S')}.pdf")
    target = settings.report_dir / name
    if not is_within_directory(settings.report_dir, target):
        raise ValueError("Refused to write a report outside the report directory.")
    return build_pdf(payload, target)


def _append_findings(story: List[Any], findings: List[Dict[str, Any]], styles: Dict[str, ParagraphStyle],
                     width: float, empty_message: str, limit: int = 25) -> None:
    if not findings:
        story.append(Spacer(1, 3))
        story.append(Paragraph(empty_message, styles["body"]))
        return
    rows: List[List[Any]] = [["Ref", "Rule", "Finding", "Status", "Sev", "Wt", "Evidence"]]
    for finding in findings[:limit]:
        status = str(finding.get("evidence_status", ""))
        rows.append(
            [
                finding.get("finding_ref"), finding.get("rule_id"), finding.get("title"),
                Paragraph(
                    '<font color="#' + STATUS_COLOURS.get(status, GREY).hexval()[2:] + '">'
                    + f"<b>{_esc(status)}</b></font>",
                    styles["cell"],
                ),
                finding.get("severity_hint"), str(finding.get("weight")), finding.get("evidence"),
            ]
        )
    story.append(Spacer(1, 4))
    story.append(
        _table(rows, [width * 0.06, width * 0.08, width * 0.25, width * 0.11, width * 0.08, width * 0.05,
                      width * 0.37], styles)
    )
    if len(findings) > limit:
        story.append(Paragraph(f"({len(findings) - limit} further finding(s) in the JSON export.)",
                               styles["small"]))
