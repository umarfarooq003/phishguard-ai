"""Header, sender and SPF/DKIM/DMARC analysis (MODULES 2 and 3)."""
from __future__ import annotations

from app.email_analysis.authentication_analyzer import (
    analyze_authentication,
    evaluate_alignment,
    parse_authentication_results,
)
from app.email_analysis.header_analyzer import analyze_headers, extract_received_chain
from app.email_analysis.parser import parse_email_bytes
from app.email_analysis.sender_analyzer import analyze_sender


def _rules(result):
    return {f["rule_id"] for f in result["findings"]}


def test_received_chain_is_parsed(phishing_sample):
    parsed = parse_email_bytes(phishing_sample)
    chain = extract_received_chain(parsed)
    assert len(chain) == 1
    assert chain[0]["ip_addresses"] == ["203.0.113.47"]
    assert chain[0]["from_host"] == "mailer-bulk.example.net"


def test_return_path_mismatch_is_flagged(phishing_sample):
    result = analyze_headers(parse_email_bytes(phishing_sample))
    assert "HDR-005" in _rules(result)


def test_reply_to_mismatch_is_flagged(phishing_sample):
    result = analyze_sender(parse_email_bytes(phishing_sample))
    assert "SND-002" in _rules(result)
    finding = next(f for f in result["findings"] if f["rule_id"] == "SND-002")
    assert finding["evidence_status"] == "confirmed"
    assert finding["severity_hint"] == "High"


def test_display_name_impersonation_is_flagged(phishing_sample):
    result = analyze_sender(parse_email_bytes(phishing_sample))
    assert "SND-003" in _rules(result)


def test_lookalike_sender_domain_is_flagged(phishing_sample):
    result = analyze_sender(parse_email_bytes(phishing_sample))
    assert "SND-008" in _rules(result)


def test_legitimate_email_raises_no_sender_findings(legitimate_sample):
    result = analyze_sender(parse_email_bytes(legitimate_sample))
    assert result["findings"] == []


def test_authentication_results_are_parsed(phishing_sample):
    parsed = parse_email_bytes(phishing_sample)
    results = parse_authentication_results(parsed)
    assert results["spf"] == "fail"
    assert results["dkim"] == "none"
    assert results["dmarc"] == "fail"
    assert results["cryptographic_verification_performed"] is False
    assert results["verification_method"] == "header-parsing-only"


def test_passing_authentication_is_read_correctly(legitimate_sample):
    results = parse_authentication_results(parse_email_bytes(legitimate_sample))
    assert (results["spf"], results["dkim"], results["dmarc"]) == ("pass", "pass", "pass")


def test_missing_authentication_is_unknown_not_fail(make_email):
    parsed = parse_email_bytes(make_email())
    results = parse_authentication_results(parsed)
    assert results["spf"] == results["dkim"] == results["dmarc"] == "unknown"

    result = analyze_authentication(parsed)
    rules = _rules(result)
    assert "AUTH-003" in rules and "AUTH-007" in rules
    for finding in result["findings"]:
        if finding["rule_id"] in ("AUTH-003", "AUTH-007"):
            assert finding["evidence_status"] == "unverified"
            assert finding["weight"] <= 5


def test_dmarc_failure_is_the_heaviest_authentication_finding(phishing_sample):
    result = analyze_authentication(parse_email_bytes(phishing_sample))
    dmarc = next(f for f in result["findings"] if f["rule_id"] == "AUTH-006")
    assert dmarc["severity_hint"] == "Critical"
    assert dmarc["weight"] >= 20


def test_alignment_detects_mismatched_dkim_domain(make_email):
    raw = make_email(
        sender="ceo@corp.example.com",
        headers={
            "Authentication-Results": "mx; spf=pass smtp.mailfrom=bulk.example.net; "
                                      "dkim=pass header.d=bulk.example.net; dmarc=fail header.from=corp.example.com",
        },
    )
    parsed = parse_email_bytes(raw)
    results = parse_authentication_results(parsed)
    alignment = evaluate_alignment(parsed, results)
    assert alignment["dkim_aligned"] is False
    assert "AUTH-008" in _rules(analyze_authentication(parsed))


def test_missing_expected_headers_are_unverified_not_proof():
    parsed = parse_email_bytes(b"From: a@example.com\r\n\r\nbody\r\n")
    result = analyze_headers(parsed)
    finding = next(f for f in result["findings"] if f["rule_id"] == "HDR-001")
    assert finding["evidence_status"] == "unverified"
    assert finding["severity_hint"] == "Low"
