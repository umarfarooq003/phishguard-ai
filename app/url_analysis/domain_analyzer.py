"""MODULE 5 - domain analysis (WHOIS / DNS / age).

All lookups here touch the network and are therefore **opt-in**: callers must
pass ``consent=True``. Nothing is invented: when registration data is not
available the age is reported as unknown.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.config import get_settings
from app.url_analysis.typosquatting import (
    contains_punycode,
    decode_punycode,
    lookalike_report,
    registrable_domain,
)
from app.utils.logging import get_logger
from app.utils.security import resolve_public_ips
from app.utils.timestamps import utc_now

logger = get_logger("url.domain")

YOUNG_DOMAIN_DAYS = 30
RECENT_DOMAIN_DAYS = 180


def normalize_domain(domain: str) -> str:
    return (domain or "").strip().strip(".").lower()


def dns_records(domain: str, record_types: Optional[List[str]] = None,
                timeout: float = 5.0) -> Dict[str, Any]:
    """Resolve DNS records for *domain*. Requires dnspython."""
    out: Dict[str, Any] = {"domain": domain, "records": {}, "errors": []}
    try:
        import dns.resolver  # type: ignore
    except ImportError:
        out["errors"].append("dnspython is not installed.")
        return out

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    for record_type in record_types or ["A", "AAAA", "MX", "NS", "TXT"]:
        try:
            answers = resolver.resolve(domain, record_type)
            values = []
            for rdata in answers:
                if record_type == "TXT" and hasattr(rdata, "strings"):
                    values.append(b" ".join(rdata.strings).decode("utf-8", errors="replace"))
                else:
                    values.append(str(rdata).rstrip("."))
            out["records"][record_type] = sorted(values)
        except Exception as exc:
            out["errors"].append(f"{record_type}: {exc}")
    return out


def whois_lookup(domain: str) -> Dict[str, Any]:
    """WHOIS lookup via the optional python-whois package.

    Returns ``available: False`` rather than fabricating registration data.
    """
    result: Dict[str, Any] = {
        "domain": domain,
        "available": False,
        "registrar": None,
        "creation_date": None,
        "expiration_date": None,
        "updated_date": None,
        "name_servers": [],
        "registrant_country": None,
        "age_days": None,
        "age_status": "unknown",
        "error": None,
        "source": None,
    }
    try:
        import whois  # type: ignore
    except ImportError:
        result["error"] = (
            "python-whois is not installed. Domain age is unknown - install the optional dependency "
            "or check the registrar's WHOIS service manually."
        )
        return result

    try:
        data = whois.whois(domain)
    except Exception as exc:
        result["error"] = f"WHOIS lookup failed: {exc}"
        return result

    if not data or not getattr(data, "domain_name", None):
        result["error"] = "WHOIS returned no registration record for this domain."
        return result

    def _first_date(value: Any) -> Optional[datetime]:
        if isinstance(value, list):
            value = next((v for v in value if isinstance(v, datetime)), None)
        if isinstance(value, datetime):
            return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return None

    created = _first_date(getattr(data, "creation_date", None))
    expires = _first_date(getattr(data, "expiration_date", None))
    updated = _first_date(getattr(data, "updated_date", None))

    result.update(
        {
            "available": True,
            "source": "python-whois",
            "registrar": getattr(data, "registrar", None),
            "creation_date": created.isoformat() if created else None,
            "expiration_date": expires.isoformat() if expires else None,
            "updated_date": updated.isoformat() if updated else None,
            "registrant_country": getattr(data, "country", None),
        }
    )
    name_servers = getattr(data, "name_servers", None) or []
    if isinstance(name_servers, str):
        name_servers = [name_servers]
    result["name_servers"] = sorted({str(ns).lower().rstrip(".") for ns in name_servers if ns})

    if created:
        age_days = (utc_now() - created).days
        result["age_days"] = age_days
        if age_days < YOUNG_DOMAIN_DAYS:
            result["age_status"] = "very_new"
        elif age_days < RECENT_DOMAIN_DAYS:
            result["age_status"] = "recent"
        else:
            result["age_status"] = "established"
    else:
        result["age_status"] = "unknown"
        result["error"] = result["error"] or "WHOIS record contained no creation date; domain age is unknown."
    return result


def analyze_domain(domain: str, consent: bool = False, include_whois: bool = True,
                   include_dns: bool = True) -> Dict[str, Any]:
    """Analyse a domain. Network lookups only happen when ``consent`` is True."""
    normalized = normalize_domain(domain)
    registrable = registrable_domain(normalized)
    report: Dict[str, Any] = {
        "domain": normalized,
        "registrable_domain": registrable,
        "subdomain": normalized[: -len(registrable)].strip(".") if registrable and normalized.endswith(registrable) else None,
        "tld": registrable.rsplit(".", 1)[-1] if "." in registrable else None,
        "punycode": contains_punycode(normalized),
        "punycode_decoded": decode_punycode(normalized),
        "lookalike_analysis": lookalike_report(normalized),
        "network_lookups_performed": False,
        "whois": None,
        "dns": None,
        "resolved_ips": [],
        "findings": [],
        "notes": [],
    }

    if not consent:
        report["notes"].append(
            "Offline analysis only. WHOIS/DNS lookups were not performed because the analyst did not "
            "request external lookups. Domain age is unknown."
        )
        return report

    settings = get_settings()
    if not settings.enable_external_lookups:
        report["notes"].append(
            "External lookups are disabled in configuration (PHISHGUARD_ENABLE_EXTERNAL_LOOKUPS=false)."
        )
        return report

    report["network_lookups_performed"] = True
    lookup_target = registrable or normalized

    if include_dns:
        report["dns"] = dns_records(normalized, timeout=float(settings.http_timeout_seconds))
        ips, error = resolve_public_ips(normalized)
        report["resolved_ips"] = ips
        if error:
            report["notes"].append(error)

    if include_whois:
        whois_data = whois_lookup(lookup_target)
        report["whois"] = whois_data
        if whois_data.get("age_status") == "very_new":
            report["findings"].append(
                {
                    "rule_id": "DOM-001",
                    "category": "domain",
                    "title": "Sender/link domain registered very recently",
                    "description": (
                        "Domains registered within the last month are heavily over-represented in phishing "
                        "campaigns because attackers burn infrastructure quickly."
                    ),
                    "evidence": f"{lookup_target} created {whois_data['creation_date']} "
                               f"({whois_data['age_days']} days ago)",
                    "severity_hint": "High",
                    "weight": 16,
                    "evidence_status": "confirmed",
                    "source_engine": "rules",
                }
            )
        elif whois_data.get("age_status") == "recent":
            report["findings"].append(
                {
                    "rule_id": "DOM-002",
                    "category": "domain",
                    "title": "Domain registered within the last six months",
                    "description": "A young domain is a supporting indicator, not proof on its own.",
                    "evidence": f"{lookup_target} created {whois_data['creation_date']} "
                               f"({whois_data['age_days']} days ago)",
                    "severity_hint": "Medium",
                    "weight": 8,
                    "evidence_status": "confirmed",
                    "source_engine": "rules",
                }
            )
        elif whois_data.get("age_status") == "unknown":
            report["notes"].append(
                f"Domain age for {lookup_target} is UNKNOWN - no reliable registration date was returned."
            )
    return report
