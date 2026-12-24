"""MODULE 2 - sender / display-name investigation."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from app.email_analysis.parser import ParsedEmail, address_domain
from app.url_analysis.typosquatting import lookalike_report
from app.utils.logging import get_logger
from app.utils.validators import is_valid_email_address

logger = get_logger("email.sender")

# Free webmail providers: not malicious, but notable when a message claims to be
# corporate or transactional.
FREEMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "hotmail.com", "outlook.com",
    "live.com", "aol.com", "mail.com", "gmx.com", "gmx.net", "proton.me", "protonmail.com",
    "zoho.com", "yandex.com", "inbox.lv", "126.com", "163.com", "qq.com",
}

# Brands commonly impersonated in credential-harvesting campaigns.
IMPERSONATED_BRANDS = {
    "microsoft": ["microsoft.com", "office.com", "office365.com", "live.com", "outlook.com", "microsoftonline.com"],
    "office 365": ["microsoft.com", "office.com", "office365.com", "microsoftonline.com"],
    "google": ["google.com", "gmail.com", "googlemail.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazonses.com"],
    "paypal": ["paypal.com", "paypal.co.uk"],
    "netflix": ["netflix.com"],
    "dhl": ["dhl.com", "dhl.de"],
    "fedex": ["fedex.com"],
    "dropbox": ["dropbox.com", "dropboxmail.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "linkedin": ["linkedin.com"],
    "meta": ["meta.com", "facebook.com", "facebookmail.com"],
    "whatsapp": ["whatsapp.com"],
    "it helpdesk": [],
    "it support": [],
    "helpdesk": [],
    "service desk": [],
    "hr department": [],
    "payroll": [],
}

_EMAIL_IN_NAME = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "gq", "cf", "tk", "ml", "work", "fit",
    "country", "kim", "loan", "men", "review", "stream", "download", "racing", "win",
}


def _finding(rule_id: str, title: str, description: str, evidence: str, severity: str,
             weight: int, status: str = "suspicious") -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "category": "sender",
        "title": title,
        "description": description,
        "evidence": evidence,
        "severity_hint": severity,
        "weight": weight,
        "evidence_status": status,
        "source_engine": "rules",
    }


def analyze_sender(parsed: ParsedEmail, known_good_domains: Optional[List[str]] = None) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    from_address = parsed.from_address
    from_domain = parsed.from_domain
    reply_to = parsed.reply_to
    reply_domain = parsed.reply_to_domain
    display_name = parsed.from_display_name or ""

    # 1. Syntax of the From address
    if from_address and not is_valid_email_address(from_address):
        findings.append(
            _finding(
                "SND-001",
                "From address fails syntax validation",
                "The From address is not a syntactically valid RFC 5322 address, which points to a "
                "hand-crafted or malformed message.",
                f"From: {from_address}",
                "Medium",
                8,
                status="confirmed",
            )
        )

    # 2. From vs Reply-To mismatch
    if reply_domain and from_domain and reply_domain != from_domain:
        findings.append(
            _finding(
                "SND-002",
                "Reply-To domain differs from the From domain",
                "Replies would go to a different organisation than the apparent sender. This is one of "
                "the strongest single indicators of a reply-chain or BEC-style phishing attempt, "
                "though some legitimate services route replies to a support desk.",
                f"From '{from_address}' but Reply-To '{reply_to}'",
                "High",
                16,
                status="confirmed",
            )
        )

    # 3. Display-name impersonation
    lowered_name = display_name.lower()
    if lowered_name and from_domain:
        for brand, legitimate_domains in IMPERSONATED_BRANDS.items():
            if brand in lowered_name:
                registrable = from_domain
                if legitimate_domains and not any(
                    registrable == d or registrable.endswith("." + d) for d in legitimate_domains
                ):
                    findings.append(
                        _finding(
                            "SND-003",
                            f"Display name claims '{brand}' but the sending domain does not belong to it",
                            "The display name is what a recipient sees first. When it names a brand or "
                            "internal team that the sending domain does not belong to, the message is "
                            "impersonating that identity.",
                            f"Display name '{display_name}' sent from '{from_domain}'",
                            "High",
                            15,
                            status="confirmed",
                        )
                    )
                elif not legitimate_domains and from_domain not in (known_good_domains or []):
                    findings.append(
                        _finding(
                            "SND-004",
                            f"Display name impersonates an internal function ('{brand}')",
                            "The display name claims an internal team. Verify through the organisation's "
                            "own directory whether this domain is an approved sender for that function.",
                            f"Display name '{display_name}' sent from '{from_domain}'",
                            "Medium",
                            10,
                        )
                    )
                break

    # 4. Display name containing a different email address
    embedded = _EMAIL_IN_NAME.search(display_name)
    if embedded and from_address and embedded.group(0).lower() != from_address:
        findings.append(
            _finding(
                "SND-005",
                "Display name contains an email address different from the real sender",
                "Embedding an address in the display name hides the real sender in mail clients that "
                "show only the friendly name.",
                f"Display name shows '{embedded.group(0)}' but the envelope sender is '{from_address}'",
                "High",
                14,
                status="confirmed",
            )
        )

    # 5. Freemail sender with a corporate-sounding display name
    if from_domain in FREEMAIL_DOMAINS and display_name:
        if re.search(r"(support|security|admin|billing|invoice|hr|payroll|it|helpdesk|service)", lowered_name):
            findings.append(
                _finding(
                    "SND-006",
                    "Free webmail account presenting as a corporate function",
                    "Organisations rarely send official notifications from free webmail accounts.",
                    f"'{display_name}' <{from_address}>",
                    "Medium",
                    10,
                )
            )

    # 6. Suspicious TLD on the sender domain
    if from_domain:
        tld = from_domain.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            findings.append(
                _finding(
                    "SND-007",
                    f"Sender domain uses a high-abuse TLD (.{tld})",
                    "This TLD has a high ratio of abuse registrations. It is a weak signal by itself and "
                    "must be corroborated with other indicators.",
                    f"From domain: {from_domain}",
                    "Low",
                    6,
                )
            )

    # 7. Lookalike sender domain
    lookalike: Dict[str, Any] = {}
    if from_domain:
        lookalike = lookalike_report(from_domain)
        if lookalike.get("is_lookalike"):
            findings.append(
                _finding(
                    "SND-008",
                    "Sender domain resembles a well-known domain",
                    "The sending domain is a near-match for a popular domain, which is how typosquatting "
                    "and homoglyph attacks evade a quick visual check.",
                    f"'{from_domain}' resembles '{lookalike.get('closest_match')}' "
                    f"({lookalike.get('technique')})",
                    "High",
                    14,
                )
            )

    observations = {
        "from_address": from_address,
        "from_display_name": display_name or None,
        "from_domain": from_domain,
        "reply_to": reply_to,
        "reply_to_domain": reply_domain,
        "return_path": parsed.return_path,
        "return_path_domain": address_domain(parsed.return_path),
        "is_freemail_sender": from_domain in FREEMAIL_DOMAINS if from_domain else None,
        "recipient_count": len(parsed.to_addresses) + len(parsed.cc_addresses),
        "lookalike_analysis": lookalike,
    }
    return {"observations": observations, "findings": findings}
