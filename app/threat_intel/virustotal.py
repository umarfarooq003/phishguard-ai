"""VirusTotal v3 client (optional).

Only indicator lookups are performed - files are never uploaded.
"""
from __future__ import annotations

import base64
from typing import Any, Dict, Optional

from app.config import get_settings
from app.threat_intel.base import TIResult, guarded_lookup, http_get
from app.utils.logging import get_logger

logger = get_logger("threat_intel.virustotal")

SOURCE = "virustotal"
ATTRIBUTION = "VirusTotal (https://www.virustotal.com) - community and vendor verdicts"
BASE = "https://www.virustotal.com/api/v3"


def _headers() -> Dict[str, str]:
    return {"x-apikey": get_settings().virustotal_api_key or "", "Accept": "application/json"}


def _verdict_from_stats(stats: Dict[str, Any]) -> tuple:
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    total = malicious + suspicious + harmless + undetected
    if malicious >= 3:
        verdict = "malicious"
    elif malicious >= 1 or suspicious >= 2:
        verdict = "suspicious"
    elif total > 0:
        verdict = "clean"
    else:
        verdict = "unknown"
    score = round((malicious + suspicious) / total, 4) if total else None
    return verdict, score, total


def _lookup(path: str, indicator: str, indicator_type: str) -> TIResult:
    settings = get_settings()
    if not settings.virustotal_api_key:
        return TIResult(source=SOURCE, indicator=indicator, indicator_type=indicator_type,
                        status="unavailable", error="VIRUSTOTAL_API_KEY is not configured.",
                        attribution=ATTRIBUTION)
    response = http_get(f"{BASE}/{path}", headers=_headers())
    if response.status_code == 404:
        return TIResult(source=SOURCE, indicator=indicator, indicator_type=indicator_type, status="ok",
                        verdict="unknown", raw_summary={"note": "Indicator not present in VirusTotal."},
                        attribution=ATTRIBUTION)
    if response.status_code == 401:
        return TIResult(source=SOURCE, indicator=indicator, indicator_type=indicator_type,
                        status="error", error="VirusTotal rejected the API key (HTTP 401).",
                        attribution=ATTRIBUTION)
    if response.status_code == 429:
        return TIResult(source=SOURCE, indicator=indicator, indicator_type=indicator_type,
                        status="rate_limited", error="VirusTotal rate limit reached (HTTP 429).",
                        attribution=ATTRIBUTION)
    if response.status_code >= 400:
        return TIResult(source=SOURCE, indicator=indicator, indicator_type=indicator_type,
                        status="error", error=f"VirusTotal returned HTTP {response.status_code}.",
                        attribution=ATTRIBUTION)

    payload = response.json().get("data", {})
    attributes = payload.get("attributes", {})
    stats = attributes.get("last_analysis_stats", {}) or {}
    verdict, score, total = _verdict_from_stats(stats)
    summary = {
        "last_analysis_stats": stats,
        "engines_total": total,
        "reputation": attributes.get("reputation"),
        "categories_sample": list((attributes.get("categories") or {}).items())[:5],
        "creation_date": attributes.get("creation_date"),
        "last_analysis_date": attributes.get("last_analysis_date"),
        "meaningful_name": attributes.get("meaningful_name"),
    }
    return TIResult(source=SOURCE, indicator=indicator, indicator_type=indicator_type, status="ok",
                    verdict=verdict, score=score, raw_summary=summary, attribution=ATTRIBUTION)


def lookup_domain(domain: str, consent: bool = False) -> TIResult:
    return guarded_lookup(SOURCE, domain, "domain", ATTRIBUTION,
                          lambda: _lookup(f"domains/{domain}", domain, "domain"), consent)


def lookup_ip(ip: str, consent: bool = False) -> TIResult:
    return guarded_lookup(SOURCE, ip, "ipv4", ATTRIBUTION,
                          lambda: _lookup(f"ip_addresses/{ip}", ip, "ipv4"), consent)


def lookup_url(url: str, consent: bool = False) -> TIResult:
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    return guarded_lookup(SOURCE, url, "url", ATTRIBUTION,
                          lambda: _lookup(f"urls/{encoded}", url, "url"), consent)


def lookup_file_hash(file_hash: str, consent: bool = False) -> TIResult:
    """Look up a hash only. The file itself is never submitted."""
    return guarded_lookup(SOURCE, file_hash, "hash", ATTRIBUTION,
                          lambda: _lookup(f"files/{file_hash}", file_hash, "hash"), consent)
