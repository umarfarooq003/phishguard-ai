"""Rule engine, HTML analysis and attachment detection (MODULES 6 and 8)."""
from __future__ import annotations

from app.detection.phishing_rules import analyze_content, assign_finding_refs
from app.email_analysis.attachment_analyzer import (
    analyze_attachments,
    detect_signature,
    inspect_archive,
)
from app.email_analysis.html_analyzer import analyze_html, html_to_text, sanitize_html
from app.email_analysis.parser import parse_email_bytes


def _rules(result):
    return {f["rule_id"] for f in result["findings"]}


def test_urgency_and_credential_language_detected(phishing_sample):
    parsed = parse_email_bytes(phishing_sample)
    result = analyze_content(parsed, html_to_text(parsed.body_html))
    rules = _rules(result)
    assert "CNT-001" in rules  # urgency
    assert "CNT-002" in rules  # threat
    assert "CNT-003" in rules  # credential harvesting


def test_legitimate_email_raises_no_content_findings(legitimate_sample):
    parsed = parse_email_bytes(legitimate_sample)
    result = analyze_content(parsed, html_to_text(parsed.body_html))
    assert _rules(result) == set()


def test_bec_secrecy_language_detected(make_email):
    raw = make_email(
        body="I am currently travelling. Please process this wire transfer today and do not tell anyone."
    )
    result = analyze_content(parse_email_bytes(raw))
    assert "CNT-005" in _rules(result)
    assert "CNT-004" in _rules(result)


def test_urgency_alone_carries_low_weight(make_email):
    result = analyze_content(parse_email_bytes(make_email(body="Please respond immediately, this is urgent.")))
    urgency = next(f for f in result["findings"] if f["rule_id"] == "CNT-001")
    assert urgency["weight"] <= 8
    assert urgency["severity_hint"] == "Low"


def test_html_form_and_password_field_detected(credential_sample):
    parsed = parse_email_bytes(credential_sample)
    result = analyze_html(parsed.body_html, parsed.body_text)
    rules = _rules(result)
    assert "HTML-002" in rules  # form
    assert "HTML-003" in rules  # password input
    password_finding = next(f for f in result["findings"] if f["rule_id"] == "HTML-003")
    assert password_finding["severity_hint"] == "Critical"


def test_hidden_content_and_tracking_pixel_detected(phishing_sample):
    parsed = parse_email_bytes(phishing_sample)
    result = analyze_html(parsed.body_html, parsed.body_text)
    rules = _rules(result)
    assert "HTML-005" in rules  # hidden element
    assert "HTML-006" in rules  # tracking pixel


def test_sanitizer_strips_active_content():
    html = (
        '<div onclick="steal()">x</div><script>alert(1)</script>'
        '<iframe src="http://evil.example"></iframe>'
        '<a href="javascript:alert(1)">click</a>'
    )
    cleaned = sanitize_html(html)
    assert "<script" not in cleaned.lower()
    assert "<iframe" not in cleaned.lower()
    assert "onclick" not in cleaned.lower()
    assert "javascript:" not in cleaned.lower()


def test_double_extension_attachment_flagged(invoice_sample):
    parsed = parse_email_bytes(invoice_sample)
    result = analyze_attachments(parsed.attachments)
    rules = _rules(result)
    assert "ATT-001" in rules  # double extension
    assert "ATT-004" in rules  # macro-capable document
    double = next(f for f in result["findings"] if f["rule_id"] == "ATT-001")
    assert double["severity_hint"] == "Critical"


def test_file_signature_detection():
    assert detect_signature(b"MZ\x90\x00rest") == "dos/pe-executable"
    assert detect_signature(b"%PDF-1.7 ...") == "pdf-document"
    assert detect_signature(b"PK\x03\x04rest").startswith("zip-container")
    assert detect_signature(b"") is None


def test_signature_mismatch_is_flagged(make_email):
    raw = make_email(
        attachments=[{"filename": "report.pdf", "mime": "application/pdf", "content": b"MZ\x90\x00payload"}]
    )
    parsed = parse_email_bytes(raw)
    result = analyze_attachments(parsed.attachments)
    assert "ATT-008" in _rules(result)


def test_benign_attachment_raises_no_findings(make_email):
    raw = make_email(
        attachments=[{"filename": "notes.pdf", "mime": "application/pdf", "content": b"%PDF-1.4 content"}]
    )
    result = analyze_attachments(parse_email_bytes(raw).attachments)
    assert result["findings"] == []


def test_archive_inspection_is_in_memory_only():
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("invoice.pdf.exe", "payload")
        archive.writestr("readme.txt", "hello")
    summary = inspect_archive(buffer.getvalue())
    assert summary["readable"] is True
    assert summary["entry_count"] == 2
    names = {entry["name"] for entry in summary["suspicious_entries"]}
    assert "invoice.pdf.exe" in names


def test_archive_path_traversal_is_flagged():
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("../../etc/passwd", "x")
    summary = inspect_archive(buffer.getvalue())
    reasons = [r for entry in summary["suspicious_entries"] for r in entry["reasons"]]
    assert any("traversal" in reason for reason in reasons)


def test_corrupt_archive_is_handled():
    summary = inspect_archive(b"PK\x03\x04 not really a zip")
    assert summary["readable"] is False
    assert summary["error"]


def test_finding_refs_are_sequential_and_unique():
    findings = assign_finding_refs([{"title": f"f{i}"} for i in range(5)])
    refs = [f["finding_ref"] for f in findings]
    assert refs == ["F-001", "F-002", "F-003", "F-004", "F-005"]
    assert len(set(refs)) == len(refs)
