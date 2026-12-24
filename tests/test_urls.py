"""URL extraction, static analysis and domain handling (MODULES 4 and 5)."""
from __future__ import annotations

import pytest

from app.email_analysis.parser import parse_email_bytes
from app.url_analysis.domain_analyzer import analyze_domain, normalize_domain
from app.url_analysis.redirect_analyzer import follow_redirects
from app.url_analysis.typosquatting import (
    contains_mixed_scripts,
    contains_punycode,
    levenshtein,
    lookalike_report,
    registrable_domain,
    subdomain_brand_abuse,
)
from app.url_analysis.url_analyzer import analyze_url, analyze_urls
from app.url_analysis.url_extractor import decode_nested_url, extract_all_urls, extract_urls_from_html


def _codes(analysis):
    return {i["code"] for i in analysis["risk_indicators"]}


def test_extracts_urls_from_text_and_html(credential_sample):
    parsed = parse_email_bytes(credential_sample)
    urls = extract_all_urls(parsed.body_text, parsed.body_html)
    found = {u["url"] for u in urls}
    assert any("198.51.100.77" in u for u in found)
    assert any("bit.ly" in u for u in found)


def test_anchor_text_is_captured():
    html = '<a href="http://evil.example/login">https://www.example.com/account</a>'
    urls = extract_urls_from_html(html)
    assert urls[0]["url"] == "http://evil.example/login"
    assert urls[0]["anchor_text"] == "https://www.example.com/account"


def test_defanged_urls_are_refanged():
    urls = extract_all_urls("visit hxxp://bad[.]example/login now", None)
    assert any("bad.example" in u["url"] for u in urls)


def test_ip_url_is_flagged():
    analysis = analyze_url("http://198.51.100.77/secure/login.php")
    assert "URL-003" in _codes(analysis)
    assert analysis["is_ip_url"] is True


def test_at_sign_trick_is_flagged():
    analysis = analyze_url("http://www.example.com@evil.example/login")
    assert "URL-005" in _codes(analysis)
    assert analysis["domain"] == "evil.example"


def test_shortener_is_flagged():
    assert "URL-006" in _codes(analyze_url("http://bit.ly/3xKqL9z"))


def test_link_text_mismatch_is_flagged():
    analysis = analyze_url("http://evil.example/login", anchor_text="https://www.paypal.com/signin")
    assert "URL-020" in _codes(analysis)
    assert analysis["anchor_mismatch"]["actual"] == "evil.example"


def test_nested_open_redirect_is_flagged():
    url = "https://redirect.example/go?url=https%3A%2F%2Fevil.example%2Fsteal"
    assert decode_nested_url(url) == "https://evil.example/steal"
    assert "URL-019" in _codes(analyze_url(url))


def test_executable_download_link_is_flagged():
    assert "URL-018" in _codes(analyze_url("http://files.example/update/setup.exe"))


def test_non_standard_port_is_flagged():
    assert "URL-012" in _codes(analyze_url("http://files.example:8081/update"))


def test_credential_keywords_are_flagged():
    assert "URL-015" in _codes(analyze_url("https://portal.example/account/verify/password-reset"))


def test_benign_url_scores_low():
    analysis = analyze_url("https://corp.example.com/pmo/notes")
    assert analysis["risk_points"] <= 6


def test_url_is_never_requested(monkeypatch):
    """Static analysis must not open a socket."""
    import socket

    def _fail(*args, **kwargs):  # pragma: no cover - only runs on regression
        raise AssertionError("analyze_url attempted a network connection")

    monkeypatch.setattr(socket.socket, "connect", _fail)
    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    analysis = analyze_url("http://micros0ft-verify.example/login/verify")
    assert analysis["registered_domain"] == "micros0ft-verify.example"


def test_analyze_urls_deduplicates_findings():
    records = [
        {"url": "http://198.51.100.1/a", "source_location": "body_text", "anchor_text": None},
        {"url": "http://198.51.100.2/b", "source_location": "body_text", "anchor_text": None},
    ]
    result = analyze_urls(records)
    ip_findings = [f for f in result["findings"] if f["rule_id"] == "URL-003"]
    assert len(ip_findings) == 1  # one finding covering both URLs
    assert "+" not in ip_findings[0]["evidence"] or "more" in ip_findings[0]["evidence"]


@pytest.mark.parametrize(
    "domain,expected",
    [("login.micros0ft-verify.example", "micros0ft-verify.example"),
     ("a.b.co.uk", "b.co.uk"),
     ("example.com", "example.com")],
)
def test_registrable_domain(domain, expected):
    assert registrable_domain(domain) == expected


def test_lookalike_detection():
    assert lookalike_report("micros0ft-verify.example")["is_lookalike"] is True
    assert lookalike_report("paypa1-billing.example")["is_lookalike"] is True
    assert lookalike_report("microsoft.com")["is_lookalike"] is False
    assert lookalike_report("corp.example.com")["is_lookalike"] is False


def test_punycode_and_mixed_scripts():
    assert contains_punycode("xn--80ak6aa92e.com") is True
    assert contains_punycode("example.com") is False
    assert contains_mixed_scripts("micrоsoft.com") is True  # Cyrillic 'о'


def test_subdomain_brand_abuse():
    report = subdomain_brand_abuse("microsoft.login.evil.example")
    assert report and report["brand"] == "microsoft"
    assert subdomain_brand_abuse("mail.corp.example.com") is None


def test_levenshtein_is_correct():
    assert levenshtein("microsoft", "microsoft") == 0
    assert levenshtein("micr0soft", "microsoft") == 1
    assert levenshtein("abc", "xyz", max_distance=2) > 2


def test_domain_analysis_without_consent_makes_no_lookup():
    report = analyze_domain("micros0ft-verify.example", consent=False)
    assert report["network_lookups_performed"] is False
    assert report["whois"] is None
    assert any("Domain age is unknown" in note for note in report["notes"])


def test_redirect_analysis_requires_consent():
    result = follow_redirects("http://example.com/", consent=False)
    assert result["performed"] is False
    assert "consent" in result["blocked_reason"].lower()
    assert result["hops"] == []


def test_normalize_domain():
    assert normalize_domain("  Example.COM. ") == "example.com"
