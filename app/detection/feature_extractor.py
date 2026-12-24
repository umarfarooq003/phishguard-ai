"""MODULE 8 (part 2) - feature engineering for the ML classifier.

Features are deliberately simple, inspectable and computed only from the email
itself, so the same code path is used in training and at inference time.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from app.email_analysis.parser import ParsedEmail
from app.url_analysis.url_analyzer import URL_SHORTENERS, SUSPICIOUS_KEYWORDS, analyze_url
from app.url_analysis.url_extractor import extract_all_urls

FEATURE_NAMES: List[str] = [
    "subject_length",
    "subject_exclamations",
    "subject_uppercase_ratio",
    "body_length",
    "body_word_count",
    "url_count",
    "unique_domain_count",
    "has_ip_url",
    "has_shortener",
    "has_punycode_url",
    "max_url_length",
    "suspicious_keyword_count",
    "urgency_word_count",
    "credential_word_count",
    "threat_word_count",
    "attachment_count",
    "has_executable_attachment",
    "has_archive_attachment",
    "has_macro_attachment",
    "reply_to_mismatch",
    "return_path_mismatch",
    "display_name_has_email",
    "has_html_body",
    "html_form_count",
    "generic_greeting",
    "exclamation_count",
    "link_text_mismatch",
]

URGENCY_WORDS = ("urgent", "immediately", "asap", "now", "expire", "expires", "expired", "deadline",
                 "final notice", "last warning", "today", "within 24")
CREDENTIAL_WORDS = ("password", "verify", "confirm", "login", "log in", "sign in", "credential",
                    "account", "authenticate", "validate", "otp", "mfa")
THREAT_WORDS = ("suspend", "suspended", "disabled", "terminate", "terminated", "locked", "blocked",
                "closed", "legal action", "unauthorized", "unauthorised", "compromised", "breach")

EXECUTABLE_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".vbs", ".jar", ".hta", ".ps1", ".msi"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz", ".tar", ".iso", ".img", ".cab"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xls", ".doc"}


def _count_occurrences(text: str, words) -> int:
    lowered = text.lower()
    return sum(lowered.count(word) for word in words)


def _uppercase_ratio(text: str) -> float:
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return 0.0
    return sum(1 for c in letters if c.isupper()) / len(letters)


def extract_features(parsed: ParsedEmail, url_analyses: Optional[List[Dict[str, Any]]] = None,
                     html_form_count: int = 0, html_text: Optional[str] = None) -> Dict[str, float]:
    """Build the numeric feature dictionary for one email."""
    subject = parsed.subject or ""
    body = "\n".join(filter(None, [parsed.body_text or "", html_text or ""]))

    if url_analyses is None:
        records = extract_all_urls(parsed.body_text, parsed.body_html)
        url_analyses = [analyze_url(r["url"], r.get("anchor_text"), r.get("source_location", "body")) for r in records]

    domains = {a.get("registered_domain") for a in url_analyses if a.get("registered_domain")}
    extensions = {(a.extension or "").lower() for a in parsed.attachments}

    features: Dict[str, float] = {
        "subject_length": float(len(subject)),
        "subject_exclamations": float(subject.count("!")),
        "subject_uppercase_ratio": round(_uppercase_ratio(subject), 4),
        "body_length": float(len(body)),
        "body_word_count": float(len(body.split())),
        "url_count": float(len(url_analyses)),
        "unique_domain_count": float(len(domains)),
        "has_ip_url": float(any(a.get("is_ip_url") for a in url_analyses)),
        "has_shortener": float(any((a.get("registered_domain") or "") in URL_SHORTENERS for a in url_analyses)),
        "has_punycode_url": float(any(a.get("has_punycode") for a in url_analyses)),
        "max_url_length": float(max([a.get("url_length", 0) for a in url_analyses], default=0)),
        "suspicious_keyword_count": float(
            sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in (subject + " " + body).lower())
        ),
        "urgency_word_count": float(_count_occurrences(subject + " " + body, URGENCY_WORDS)),
        "credential_word_count": float(_count_occurrences(subject + " " + body, CREDENTIAL_WORDS)),
        "threat_word_count": float(_count_occurrences(subject + " " + body, THREAT_WORDS)),
        "attachment_count": float(len(parsed.attachments)),
        "has_executable_attachment": float(bool(extensions & EXECUTABLE_EXT)),
        "has_archive_attachment": float(bool(extensions & ARCHIVE_EXT)),
        "has_macro_attachment": float(bool(extensions & MACRO_EXT)),
        "reply_to_mismatch": float(
            bool(parsed.reply_to_domain and parsed.from_domain and parsed.reply_to_domain != parsed.from_domain)
        ),
        "return_path_mismatch": float(
            bool(
                parsed.return_path
                and parsed.from_domain
                and parsed.return_path.rsplit("@", 1)[-1].lower() != parsed.from_domain
            )
        ),
        "display_name_has_email": float(bool(re.search(r"@", parsed.from_display_name or ""))),
        "has_html_body": float(parsed.has_html_body),
        "html_form_count": float(html_form_count),
        "generic_greeting": float(
            bool(re.search(r"dear (customer|user|client|member|account holder|sir)", body, re.IGNORECASE))
        ),
        "exclamation_count": float(body.count("!")),
        "link_text_mismatch": float(any(a.get("anchor_mismatch") for a in url_analyses)),
    }
    return {name: features.get(name, 0.0) for name in FEATURE_NAMES}


def features_to_vector(features: Dict[str, float]) -> List[float]:
    return [float(features.get(name, 0.0)) for name in FEATURE_NAMES]


def text_for_tfidf(parsed: ParsedEmail, html_text: Optional[str] = None) -> str:
    """The text channel used by the TF-IDF branch of the model."""
    parts = [parsed.subject or "", parsed.body_text or "", html_text or ""]
    text = " ".join(p for p in parts if p)
    text = re.sub(r"https?://\S+", " URLTOKEN ", text)
    text = re.sub(r"\b[\w.%+'-]+@[\w.-]+\.\w{2,}\b", " EMAILTOKEN ", text)
    text = re.sub(r"\b\d{4,}\b", " NUMTOKEN ", text)
    return re.sub(r"\s+", " ", text).strip().lower()
