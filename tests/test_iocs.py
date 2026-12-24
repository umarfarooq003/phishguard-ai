"""IOC extraction, validation and correlation (MODULE 7)."""
from __future__ import annotations

from app.email_analysis.parser import parse_email_bytes
from app.ioc.correlator import build_campaign_findings, correlate_within_email
from app.ioc.extractor import extract_iocs
from app.ioc.validator import (
    is_documentation_ip,
    is_enrichable,
    is_reserved_domain,
    partition_iocs,
    validate_ioc,
)
from app.url_analysis.url_analyzer import analyze_urls
from app.url_analysis.url_extractor import extract_all_urls


def _extract(raw: bytes):
    parsed = parse_email_bytes(raw)
    url_result = analyze_urls(extract_all_urls(parsed.body_text, parsed.body_html))
    return parsed, extract_iocs(parsed, url_analyses=url_result["analyses"])


def test_extracts_each_ioc_type(credential_sample):
    parsed, iocs = _extract(credential_sample)
    types = {i["ioc_type"] for i in iocs}
    assert {"url", "domain", "email", "ipv4", "sha256"} <= types


def test_email_file_hash_is_always_an_ioc(legitimate_sample):
    parsed, iocs = _extract(legitimate_sample)
    assert any(i["value"] == parsed.raw_sha256 and i["ioc_type"] == "sha256" for i in iocs)


def test_attachment_hashes_become_iocs(invoice_sample):
    parsed = parse_email_bytes(invoice_sample)
    records = [
        {"filename": a.filename, "sha256": a.sha256, "md5": a.md5, "risk_flags": ["executable"]}
        for a in parsed.attachments
    ]
    iocs = extract_iocs(parsed, attachment_records=records)
    assert any(i["ioc_type"] == "filename" and i["value"] == "Invoice_204418.pdf.exe" for i in iocs)
    assert any(i["ioc_type"] == "sha256" and i["source_location"].startswith("attachment") for i in iocs)


def test_iocs_are_defanged(credential_sample):
    _, iocs = _extract(credential_sample)
    for ioc in iocs:
        if ioc["ioc_type"] in ("url", "domain", "ipv4"):
            assert "[.]" in ioc["defanged_value"] or "hxxp" in ioc["defanged_value"]


def test_duplicate_iocs_are_merged(make_email):
    raw = make_email(body="go to http://evil.example/a and http://evil.example/a again")
    _, iocs = _extract(raw)
    urls = [i for i in iocs if i["ioc_type"] == "url" and i["value"] == "http://evil.example/a"]
    assert len(urls) == 1


def test_private_addresses_are_marked_non_routable(make_email):
    raw = make_email(body="internal host 192.168.1.50 and public 203.0.113.9")
    _, iocs = _extract(raw)
    private = next(i for i in iocs if i["value"] == "192.168.1.50")
    assert private["is_public_routable"] is False


def test_validation_rejects_malformed_values():
    assert validate_ioc({"ioc_type": "ipv4", "value": "999.1.1.1"})[0] is False
    assert validate_ioc({"ioc_type": "sha256", "value": "abc"})[0] is False
    assert validate_ioc({"ioc_type": "email", "value": "not-an-email"})[0] is False
    assert validate_ioc({"ioc_type": "domain", "value": "example.com"})[0] is True


def test_documentation_and_reserved_values_are_not_enrichable():
    assert is_documentation_ip("203.0.113.5") is True
    assert is_documentation_ip("8.8.8.8") is False
    assert is_reserved_domain("micros0ft-verify.example") is True
    assert is_reserved_domain("example.com") is True

    ok, reason = is_enrichable({"ioc_type": "ipv4", "value": "203.0.113.5"})
    assert ok is False and "documentation" in reason

    ok, reason = is_enrichable({"ioc_type": "ipv4", "value": "192.168.0.1"})
    assert ok is False and "private" in reason

    ok, _ = is_enrichable({"ioc_type": "ipv4", "value": "8.8.8.8"})
    assert ok is True


def test_filenames_are_never_sent_to_reputation_services():
    ok, reason = is_enrichable({"ioc_type": "filename", "value": "invoice.pdf.exe"})
    assert ok is False and "filenames" in reason


def test_partition_separates_the_three_buckets():
    buckets = partition_iocs(
        [
            {"ioc_type": "ipv4", "value": "8.8.8.8"},
            {"ioc_type": "ipv4", "value": "10.0.0.1"},
            {"ioc_type": "sha256", "value": "nope"},
        ]
    )
    assert len(buckets["enrichable"]) == 1
    assert len(buckets["local_only"]) == 1
    assert len(buckets["invalid"]) == 1


def test_correlation_attaches_finding_refs(credential_sample):
    _, iocs = _extract(credential_sample)
    findings = [{"finding_ref": "F-001", "category": "url"}, {"finding_ref": "F-002", "category": "sender"}]
    summary = correlate_within_email(iocs, findings)
    assert summary["total"] == len(iocs)
    assert "url" in summary["counts"]
    url_ioc = next(i for i in iocs if i["ioc_type"] == "url")
    assert "F-001" in url_ioc["related_findings"]


def test_campaign_finding_is_only_raised_on_overlap():
    assert build_campaign_findings([]) == []
    findings = build_campaign_findings(
        [{"ioc_type": "domain", "value": "evil.example", "defanged_value": "evil[.]example",
          "previously_seen_in_emails": ["a"], "occurrence_count": 1}]
    )
    assert findings[0]["rule_id"] == "IOC-001"
