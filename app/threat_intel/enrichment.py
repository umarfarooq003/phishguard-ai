"""MODULE 10 - threat-intelligence orchestration.

Enrichment is strictly opt-in. The caller must pass ``consent=True``, which the
API only sets when the analyst asked for enrichment on that specific email.
Email bodies and attachment files are never transmitted - only indicator values.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from app.config import get_settings
from app.ioc.validator import partition_iocs
from app.threat_intel import abuseipdb, phishtank, urlhaus, virustotal
from app.threat_intel.base import TIResult
from app.utils.logging import get_logger

logger = get_logger("threat_intel.enrichment")

MAX_PER_TYPE = 10


def available_sources() -> Dict[str, Dict[str, Any]]:
    settings = get_settings()
    return {
        "virustotal": {
            "enabled": settings.virustotal_enabled,
            "requires_key": True,
            "reason": None if settings.virustotal_enabled else "VIRUSTOTAL_API_KEY not set",
            "attribution": virustotal.ATTRIBUTION,
        },
        "abuseipdb": {
            "enabled": settings.abuseipdb_enabled,
            "requires_key": True,
            "reason": None if settings.abuseipdb_enabled else "ABUSEIPDB_API_KEY not set",
            "attribution": abuseipdb.ATTRIBUTION,
        },
        "urlhaus": {"enabled": True, "requires_key": False, "reason": None, "attribution": urlhaus.ATTRIBUTION},
        "phishtank": {"enabled": True, "requires_key": False, "reason": None, "attribution": phishtank.ATTRIBUTION},
        "_global": {
            "external_lookups_enabled": settings.enable_external_lookups,
            "rate_limit_per_minute": settings.external_rate_limit_per_minute,
            "cache_ttl_seconds": settings.ti_cache_ttl_seconds,
        },
    }


def enrich_iocs(iocs: List[Dict[str, Any]], *, consent: bool = False,
                sources: Optional[List[str]] = None,
                max_per_type: int = MAX_PER_TYPE) -> Dict[str, Any]:
    """Query the selected sources for the enrichable subset of *iocs*."""
    selected = set(sources or ["virustotal", "abuseipdb", "urlhaus", "phishtank"])
    buckets = partition_iocs(iocs)
    results: List[TIResult] = []

    report: Dict[str, Any] = {
        "consent_granted": consent,
        "sources_requested": sorted(selected),
        "source_availability": available_sources(),
        "excluded_indicators": [
            {"ioc_type": i["ioc_type"], "value": i["value"], "reason": i.get("exclusion_reason")}
            for i in buckets["local_only"] + buckets["invalid"]
        ],
        "results": [],
        "findings": [],
        "summary": {"queried": 0, "malicious": 0, "suspicious": 0, "clean": 0, "unknown": 0, "errors": 0},
    }

    if not consent:
        report["note"] = (
            "No external query was made. Threat-intelligence enrichment requires explicit analyst consent."
        )
        return report

    enrichable = buckets["enrichable"]
    by_type: Dict[str, List[Dict[str, Any]]] = {}
    for ioc in enrichable:
        by_type.setdefault(ioc["ioc_type"], []).append(ioc)

    for ioc in by_type.get("ipv4", [])[:max_per_type]:
        value = ioc["value"]
        if "abuseipdb" in selected:
            results.append(abuseipdb.lookup_ip(value, consent=consent))
        if "virustotal" in selected:
            results.append(virustotal.lookup_ip(value, consent=consent))

    for ioc in by_type.get("domain", [])[:max_per_type]:
        value = ioc["value"]
        if "virustotal" in selected:
            results.append(virustotal.lookup_domain(value, consent=consent))
        if "urlhaus" in selected:
            results.append(urlhaus.lookup_host(value, consent=consent))

    for ioc in by_type.get("url", [])[:max_per_type]:
        value = ioc["value"]
        if "urlhaus" in selected:
            results.append(urlhaus.lookup_url(value, consent=consent))
        if "phishtank" in selected:
            results.append(phishtank.lookup_url(value, consent=consent))
        if "virustotal" in selected:
            results.append(virustotal.lookup_url(value, consent=consent))

    hashes = by_type.get("sha256", [])[:max_per_type]
    for ioc in hashes:
        if "virustotal" in selected:
            results.append(virustotal.lookup_file_hash(ioc["value"], consent=consent))

    report["results"] = [r.to_dict() for r in results]
    for result in results:
        report["summary"]["queried"] += 1
        if result.status in ("error", "rate_limited"):
            report["summary"]["errors"] += 1
        elif result.verdict in ("malicious", "suspicious", "clean"):
            report["summary"][result.verdict] += 1
        else:
            report["summary"]["unknown"] += 1

    report["findings"] = build_findings(results)
    logger.info("enrichment complete: %s", report["summary"])
    return report


def build_findings(results: List[TIResult]) -> List[Dict[str, Any]]:
    """Convert threat-intel verdicts into detection findings with attribution."""
    findings: List[Dict[str, Any]] = []
    malicious = [r for r in results if r.verdict == "malicious" and r.status == "ok"]
    suspicious = [r for r in results if r.verdict == "suspicious" and r.status == "ok"]

    if malicious:
        evidence = "; ".join(
            f"{r.source}: {r.indicator_type}={r.indicator[:80]} (score={r.score})" for r in malicious[:3]
        )
        findings.append(
            {
                "rule_id": "TI-001",
                "category": "threat_intel",
                "title": "Indicator flagged as malicious by threat intelligence",
                "description": "One or more indicators from this email are reported as malicious by an "
                               "external intelligence source. Source and lookup time are recorded with the "
                               "result.",
                "evidence": evidence[:500],
                "severity_hint": "Critical",
                "weight": 25,
                "evidence_status": "confirmed",
                "source_engine": "threat_intel",
            }
        )
    if suspicious:
        evidence = "; ".join(
            f"{r.source}: {r.indicator_type}={r.indicator[:80]} (score={r.score})" for r in suspicious[:3]
        )
        findings.append(
            {
                "rule_id": "TI-002",
                "category": "threat_intel",
                "title": "Indicator reported as suspicious by threat intelligence",
                "description": "An external source reports limited negative reputation for this indicator. "
                               "This is weaker than a malicious verdict and needs corroboration.",
                "evidence": evidence[:500],
                "severity_hint": "Medium",
                "weight": 12,
                "evidence_status": "confirmed",
                "source_engine": "threat_intel",
            }
        )
    return findings
