"""MODULE 2 - email header investigation.

Every observation is returned as a finding dict with an explicit
``evidence_status`` so that the report can separate confirmed facts from
suspicions. A missing header is never by itself treated as proof of phishing.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional

from app.email_analysis.parser import ParsedEmail, address_domain
from app.utils.logging import get_logger

logger = get_logger("email.headers")

KEY_HEADERS = (
    "From",
    "Reply-To",
    "Return-Path",
    "Received",
    "Message-ID",
    "Authentication-Results",
    "Received-SPF",
    "X-Originating-IP",
    "MIME-Version",
    "Content-Type",
    "To",
    "Subject",
    "Date",
    "X-Mailer",
    "X-Sender-IP",
)

# Headers whose absence is worth noting but is not evidence of phishing on its own.
EXPECTED_HEADERS = ("From", "To", "Date", "Message-ID", "MIME-Version")

_IP_IN_BRACKETS = re.compile(r"\[([0-9A-Fa-f:.]+)\]")
_RECEIVED_FROM = re.compile(r"\bfrom\s+([A-Za-z0-9._-]+)", re.IGNORECASE)
_RECEIVED_BY = re.compile(r"\bby\s+([A-Za-z0-9._-]+)", re.IGNORECASE)


def _finding(rule_id: str, title: str, description: str, evidence: str,
             severity: str, weight: int, status: str = "suspicious") -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "category": "header",
        "title": title,
        "description": description,
        "evidence": evidence,
        "severity_hint": severity,
        "weight": weight,
        "evidence_status": status,
        "source_engine": "rules",
    }


def extract_received_chain(parsed: ParsedEmail) -> List[Dict[str, Any]]:
    """Return the Received chain, oldest hop last (as it appears in the message)."""
    hops: List[Dict[str, Any]] = []
    for index, raw in enumerate(parsed.header_values("Received")):
        collapsed = " ".join(raw.split())
        from_match = _RECEIVED_FROM.search(collapsed)
        by_match = _RECEIVED_BY.search(collapsed)
        ips: List[str] = []
        for candidate in _IP_IN_BRACKETS.findall(collapsed):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if candidate not in ips:
                ips.append(candidate)
        hops.append(
            {
                "index": index,
                "raw": collapsed[:1000],
                "from_host": from_match.group(1) if from_match else None,
                "by_host": by_match.group(1) if by_match else None,
                "ip_addresses": ips,
            }
        )
    return hops


def analyze_headers(parsed: ParsedEmail) -> Dict[str, Any]:
    """Analyse the header block and return observations + findings."""
    findings: List[Dict[str, Any]] = []
    key_headers: Dict[str, Optional[str]] = {}
    for name in KEY_HEADERS:
        values = parsed.header_values(name)
        key_headers[name] = values[0] if values else None

    received_chain = extract_received_chain(parsed)
    missing = [name for name in EXPECTED_HEADERS if not parsed.header_values(name)]

    if missing:
        findings.append(
            _finding(
                "HDR-001",
                "Expected headers are absent",
                "One or more headers normally added by mail infrastructure are missing. This often "
                "happens with exported, forwarded or hand-crafted messages, so on its own it is not "
                "proof of phishing - it only means less evidence is available.",
                f"Missing: {', '.join(missing)}",
                "Low",
                4,
                status="unverified",
            )
        )

    if not received_chain:
        findings.append(
            _finding(
                "HDR-002",
                "No Received chain present",
                "Without Received headers the delivery path cannot be reconstructed, so the sending "
                "infrastructure cannot be verified. Common in exported samples.",
                "0 Received headers found",
                "Low",
                4,
                status="unverified",
            )
        )
    elif len(received_chain) == 1:
        findings.append(
            _finding(
                "HDR-003",
                "Unusually short Received chain",
                "A single relay hop is unusual for mail crossing organisational boundaries and can "
                "indicate direct injection into the mail server.",
                f"1 hop: {received_chain[0]['raw'][:180]}",
                "Low",
                5,
            )
        )

    # Message-ID domain vs From domain
    message_id = key_headers.get("Message-ID")
    from_domain = parsed.from_domain
    if message_id and from_domain:
        mid_domain = None
        if "@" in message_id:
            mid_domain = message_id.rsplit("@", 1)[1].strip(" <>").rstrip(".").lower()
        if mid_domain and from_domain not in mid_domain and mid_domain not in from_domain:
            findings.append(
                _finding(
                    "HDR-004",
                    "Message-ID domain does not match the sender domain",
                    "The Message-ID is normally stamped by the sending mail system. A different domain "
                    "can indicate the message was generated elsewhere, although legitimate relays, "
                    "marketing platforms and ticketing systems also do this.",
                    f"Message-ID domain '{mid_domain}' vs From domain '{from_domain}'",
                    "Medium",
                    8,
                )
            )

    # Return-Path vs From (envelope mismatch)
    return_domain = address_domain(parsed.return_path)
    if return_domain and from_domain and return_domain != from_domain:
        findings.append(
            _finding(
                "HDR-005",
                "Return-Path domain differs from the From domain",
                "The envelope sender (Return-Path) is where bounces go and is what SPF is evaluated "
                "against. A mismatch with the visible From domain is the classic shape of a spoofed "
                "display address, though mailing lists and bulk senders also relay this way.",
                f"Return-Path '{parsed.return_path}' vs From '{parsed.from_address}'",
                "Medium",
                10,
            )
        )

    # X-Originating-IP sanity
    originating = key_headers.get("X-Originating-IP")
    if originating:
        candidates = _IP_IN_BRACKETS.findall(originating) or [originating.strip()]
        for candidate in candidates:
            try:
                ip = ipaddress.ip_address(candidate.strip())
            except ValueError:
                continue
            if ip.is_private:
                findings.append(
                    _finding(
                        "HDR-006",
                        "X-Originating-IP is a private address",
                        "The originating IP recorded by the sending system is in private space, so it "
                        "cannot be attributed externally.",
                        f"X-Originating-IP: {ip}",
                        "Informational",
                        2,
                        status="confirmed",
                    )
                )

    # Suspicious X-Mailer values seen in bulk phishing kits
    x_mailer = key_headers.get("X-Mailer") or ""
    if x_mailer and re.search(r"(phpmailer|mass ?mailer|bulk|sendblaster|turbo-?smtp)", x_mailer, re.IGNORECASE):
        findings.append(
            _finding(
                "HDR-007",
                "Bulk-mailer software identified in X-Mailer",
                "The sending software is a bulk mailer frequently used by phishing kits. Legitimate "
                "newsletters also use such tools, so corroboration is required.",
                f"X-Mailer: {x_mailer[:120]}",
                "Low",
                5,
            )
        )

    observations = {
        "key_headers": key_headers,
        "received_chain": received_chain,
        "received_hop_count": len(received_chain),
        "missing_expected_headers": missing,
        "total_headers": len(parsed.headers),
        "all_header_names": sorted({name for name, _ in parsed.headers}),
    }
    logger.debug("header analysis produced %d findings", len(findings))
    return {"observations": observations, "findings": findings}
