"""MODULE 7 - IOC extraction from parsed email content."""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional

from app.email_analysis.parser import ParsedEmail
from app.url_analysis.typosquatting import registrable_domain
from app.utils.logging import get_logger
from app.utils.security import defang, is_public_ip_string
from app.utils.timestamps import utc_now
from app.utils.validators import is_valid_domain, is_valid_email_address

logger = get_logger("ioc.extractor")

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}\b")
SHA256_RE = re.compile(r"\b[A-Fa-f0-9]{64}\b")
MD5_RE = re.compile(r"\b[A-Fa-f0-9]{32}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b")

# Documentation / reserved values that must never be published as live IOCs.
NON_ROUTABLE_NOTE = "Private, reserved or documentation address - excluded from public threat-intel queries."

IGNORED_DOMAIN_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".css", ".js", ".svg", ".webp", ".ico")


def _ioc(ioc_type: str, value: str, source_location: str, confidence: str = "Medium",
         is_public: bool = True, related: Optional[List[str]] = None) -> Dict[str, Any]:
    return {
        "ioc_type": ioc_type,
        "value": value,
        "defanged_value": defang(value) if ioc_type in ("ipv4", "domain", "url") else value,
        "source_location": source_location,
        "confidence": confidence,
        "is_public_routable": is_public,
        "related_findings": related or [],
        "first_observed": utc_now(),
    }


def extract_iocs(parsed: ParsedEmail, url_analyses: Optional[List[Dict[str, Any]]] = None,
                 attachment_records: Optional[List[Dict[str, Any]]] = None,
                 header_observations: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Collect every observable from the email into a de-duplicated IOC list."""
    iocs: Dict[tuple, Dict[str, Any]] = {}

    def add(record: Dict[str, Any]) -> None:
        key = (record["ioc_type"], record["value"])
        if key not in iocs:
            iocs[key] = record

    haystacks = [
        (parsed.body_text or "", "body_text"),
        (parsed.body_html or "", "body_html"),
        (parsed.subject or "", "subject"),
    ]
    for name, value in parsed.headers:
        if name.lower() in ("received", "x-originating-ip", "x-sender-ip", "authentication-results", "return-path"):
            haystacks.append((value, f"header:{name}"))

    # --- URLs (from the URL analysis stage, already deduplicated) ---
    for analysis in url_analyses or []:
        add(
            _ioc(
                "url",
                analysis["url"],
                analysis.get("source_location", "body"),
                confidence="High" if analysis.get("risk_points", 0) >= 20 else "Medium",
            )
        )
        domain = analysis.get("domain")
        if domain and is_valid_domain(domain):
            add(_ioc("domain", domain, "url", confidence="Medium"))
        registrable = analysis.get("registered_domain")
        if registrable and registrable != domain and is_valid_domain(registrable):
            add(_ioc("domain", registrable, "url", confidence="Medium"))

    # --- sender / reply-to addresses ---
    for address, location in (
        (parsed.from_address, "header:From"),
        (parsed.reply_to, "header:Reply-To"),
        (parsed.return_path, "header:Return-Path"),
    ):
        if address and is_valid_email_address(address):
            add(_ioc("email", address.lower(), location, confidence="High"))
            domain = address.rsplit("@", 1)[1].lower()
            if is_valid_domain(domain):
                add(_ioc("domain", domain, location, confidence="High"))

    # --- scan free text ---
    for text, location in haystacks:
        if not text:
            continue
        for match in IPV4_RE.findall(text):
            public = is_public_ip_string(match)
            add(_ioc("ipv4", match, location, confidence="Medium" if public else "Low", is_public=public))
        for match in EMAIL_RE.findall(text):
            lowered = match.lower()
            if is_valid_email_address(lowered):
                add(_ioc("email", lowered, location, confidence="Low"))
        for match in SHA256_RE.findall(text):
            add(_ioc("sha256", match.lower(), location, confidence="Medium"))
        for match in MD5_RE.findall(text):
            add(_ioc("md5", match.lower(), location, confidence="Low"))
        if location in ("body_text", "subject"):
            for match in DOMAIN_RE.findall(text):
                lowered = match.lower().rstrip(".")
                if lowered.endswith(IGNORED_DOMAIN_SUFFIXES):
                    continue
                if is_valid_domain(lowered) and registrable_domain(lowered):
                    add(_ioc("domain", lowered, location, confidence="Low"))

    # --- attachments ---
    for record in attachment_records or []:
        if record.get("sha256"):
            add(
                _ioc(
                    "sha256",
                    record["sha256"],
                    f"attachment:{record.get('filename')}",
                    confidence="High" if record.get("risk_flags") else "Medium",
                )
            )
        if record.get("md5"):
            add(_ioc("md5", record["md5"], f"attachment:{record.get('filename')}", confidence="Medium"))
        if record.get("filename"):
            add(
                _ioc(
                    "filename",
                    record["filename"],
                    "attachment",
                    confidence="High" if record.get("risk_flags") else "Low",
                )
            )

    # --- the email file itself ---
    add(_ioc("sha256", parsed.raw_sha256, "email_file", confidence="High"))

    # --- Received-chain IPs ---
    for hop in (header_observations or {}).get("received_chain", []):
        for ip_value in hop.get("ip_addresses", []):
            try:
                ipaddress.ip_address(ip_value)
            except ValueError:
                continue
            public = is_public_ip_string(ip_value)
            add(_ioc("ipv4", ip_value, f"received_hop_{hop['index']}", confidence="Medium" if public else "Low",
                     is_public=public))

    result = list(iocs.values())
    logger.info("extracted %d IOCs", len(result))
    return result
