"""Email parsing, attachment metadata and hashing (MODULE 1 / 6)."""
from __future__ import annotations

import hashlib

import pytest

from app.email_analysis.parser import address_domain, decode_mime_words, parse_email_bytes
from app.utils.security import md5_bytes, sha256_bytes
from app.utils.validators import validate_upload


def test_parses_core_fields(phishing_sample):
    parsed = parse_email_bytes(phishing_sample, "sample.eml")
    assert parsed.subject == "URGENT: Your password expires in 24 hours"
    assert parsed.from_address == "security@micros0ft-verify.example"
    assert parsed.from_display_name == "Microsoft Account Team"
    assert parsed.from_domain == "micros0ft-verify.example"
    assert parsed.reply_to == "account-recovery@secure-mailbox.example.org"
    assert parsed.return_path == "bounce@mailer-bulk.example.net"
    assert parsed.to_addresses == ["sarah.khan@example.com"]
    assert parsed.message_id == "<9f2c1a77-reset@mailer-bulk.example.net>"
    assert parsed.date_parsed is not None and parsed.date_parsed.year == 2026


def test_hashes_match_the_original_bytes(phishing_sample):
    parsed = parse_email_bytes(phishing_sample)
    assert parsed.raw_sha256 == hashlib.sha256(phishing_sample).hexdigest()
    assert parsed.raw_sha256 == sha256_bytes(phishing_sample)
    assert parsed.raw_md5 == md5_bytes(phishing_sample)
    assert parsed.raw_size == len(phishing_sample)


def test_extracts_both_bodies(phishing_sample):
    parsed = parse_email_bytes(phishing_sample)
    assert "password expires" in parsed.body_text.lower()
    assert parsed.has_html_body
    assert "<a href" in parsed.body_html.lower()


def test_attachment_metadata_is_extracted_without_execution(invoice_sample):
    parsed = parse_email_bytes(invoice_sample)
    names = {a.filename for a in parsed.attachments}
    assert "Invoice_204418.pdf.exe" in names
    assert "payment_advice.docm" in names
    for attachment in parsed.attachments:
        assert attachment.sha256 and len(attachment.sha256) == 64
        assert attachment.md5 and len(attachment.md5) == 32
        assert attachment.size_bytes > 0
        # The safe name must never allow traversal or shell metacharacters.
        assert "/" not in attachment.safe_filename and ".." not in attachment.safe_filename


def test_cc_and_bcc_are_collected(make_email):
    raw = make_email(headers={"Cc": "a@example.com, b@example.com", "Bcc": "c@example.com"})
    parsed = parse_email_bytes(raw)
    assert parsed.cc_addresses == ["a@example.com", "b@example.com"]
    assert parsed.bcc_addresses == ["c@example.com"]


def test_malformed_email_does_not_raise():
    parsed = parse_email_bytes(b"this is not an email at all\x00\xff\xfe")
    assert parsed.raw_sha256
    assert parsed.warnings  # the problem is recorded rather than raised


def test_missing_from_header_is_recorded_not_assumed():
    raw = b"Subject: no sender\r\nTo: a@example.com\r\n\r\nbody\r\n"
    parsed = parse_email_bytes(raw)
    assert parsed.from_address is None
    assert any("From header is missing" in w for w in parsed.warnings)


def test_encoded_headers_are_decoded():
    assert decode_mime_words("=?utf-8?B?SGVsbG8gV29ybGQ=?=") == "Hello World"
    assert decode_mime_words(None) is None


@pytest.mark.parametrize(
    "address,expected",
    [
        ("user@Example.COM", "example.com"),
        ("user@sub.example.org.", "sub.example.org"),
        ("not-an-address", None),
        (None, None),
    ],
)
def test_address_domain(address, expected):
    assert address_domain(address) == expected


def test_upload_validation_rejects_wrong_type_and_size():
    ok, error = validate_upload("x.exe", b"Received: a\r\n", 1000, (".eml", ".txt"))
    assert not ok and "Unsupported file type" in error

    ok, error = validate_upload("x.eml", b"A" * 2000, 1000, (".eml",))
    assert not ok and "exceeds" in error

    ok, error = validate_upload("x.eml", b"", 1000, (".eml",))
    assert not ok and "empty" in error

    ok, error = validate_upload("x.eml", b"this file has no email headers at all", 1000, (".eml",))
    assert not ok and "RFC 822" in error


def test_upload_validation_accepts_a_real_eml(phishing_sample):
    ok, error = validate_upload("sample.eml", phishing_sample, 10_000_000, (".eml", ".txt", ".msg"))
    assert ok and error is None


def test_msg_without_optional_dependency_is_reported_not_crashed():
    from app.email_analysis.parser import parse_msg_bytes

    parsed = parse_msg_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 fake ole content")
    assert parsed.raw_sha256
    assert parsed.warnings  # either "install extract-msg" or a parse note
