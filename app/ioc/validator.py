"""MODULE 7 - IOC validation and filtering before external enrichment."""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Tuple

from app.url_analysis.typosquatting import registrable_domain
from app.utils.validators import (
    is_valid_domain,
    is_valid_email_address,
    is_valid_ipv4,
    is_valid_md5,
    is_valid_sha256,
)

# RFC 5737 / RFC 3849 documentation ranges and RFC 2606 example names:
# useful in training data, never valid live IOCs.
DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("233.252.0.0/24"),
)
RESERVED_DOMAIN_SUFFIXES = (".example", ".invalid", ".test", ".localhost")
RESERVED_DOMAINS = {"example.com", "example.net", "example.org", "example.edu"}


def is_documentation_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip in network for network in DOCUMENTATION_NETWORKS)


def is_reserved_domain(value: str) -> bool:
    lowered = (value or "").strip(".").lower()
    if not lowered:
        return False
    if lowered.endswith(RESERVED_DOMAIN_SUFFIXES):
        return True
    return registrable_domain(lowered) in RESERVED_DOMAINS


def validate_ioc(ioc: Dict[str, Any]) -> Tuple[bool, str]:
    """Return ``(is_syntactically_valid, reason)`` for one IOC."""
    ioc_type = ioc.get("ioc_type")
    value = (ioc.get("value") or "").strip()
    if not value:
        return False, "empty value"
    if ioc_type == "ipv4":
        if not is_valid_ipv4(value):
            return False, "not a valid IPv4 address"
    elif ioc_type == "domain":
        if not is_valid_domain(value):
            return False, "not a valid domain name"
    elif ioc_type == "email":
        if not is_valid_email_address(value):
            return False, "not a valid email address"
    elif ioc_type == "sha256":
        if not is_valid_sha256(value):
            return False, "not a valid SHA-256 digest"
    elif ioc_type == "md5":
        if not is_valid_md5(value):
            return False, "not a valid MD5 digest"
    elif ioc_type in ("url", "filename"):
        if len(value) < 3:
            return False, "value too short"
    return True, "valid"


def is_enrichable(ioc: Dict[str, Any]) -> Tuple[bool, str]:
    """Decide whether an IOC may be sent to a public threat-intel service."""
    valid, reason = validate_ioc(ioc)
    if not valid:
        return False, reason
    ioc_type = ioc.get("ioc_type")
    value = (ioc.get("value") or "").strip()

    if ioc_type == "ipv4":
        ip = ipaddress.ip_address(value)
        # Documentation ranges are checked first: they are also "reserved", and
        # naming the specific reason is more useful to the analyst.
        if is_documentation_ip(value):
            return False, "RFC 5737 documentation address - excluded from public lookups"
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, "private/reserved address - excluded from public lookups"
    if ioc_type in ("domain", "url", "email"):
        host = value
        if ioc_type == "url":
            from urllib.parse import urlsplit

            host = urlsplit(value).hostname or value
        if ioc_type == "email" and "@" in value:
            host = value.rsplit("@", 1)[1]
        if is_reserved_domain(host):
            return False, "RFC 2606 reserved/example domain - excluded from public lookups"
    if ioc_type == "filename":
        return False, "filenames are not queried against reputation services"
    return True, "enrichable"


def partition_iocs(iocs: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Split IOCs into enrichable / local-only / invalid buckets."""
    buckets: Dict[str, List[Dict[str, Any]]] = {"enrichable": [], "local_only": [], "invalid": []}
    for ioc in iocs:
        valid, reason = validate_ioc(ioc)
        if not valid:
            buckets["invalid"].append({**ioc, "exclusion_reason": reason})
            continue
        enrichable, reason = is_enrichable(ioc)
        if enrichable:
            buckets["enrichable"].append(ioc)
        else:
            buckets["local_only"].append({**ioc, "exclusion_reason": reason})
    return buckets
