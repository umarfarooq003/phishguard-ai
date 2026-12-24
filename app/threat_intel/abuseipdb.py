"""AbuseIPDB client (optional) - public IP reputation only."""
from __future__ import annotations

from app.config import get_settings
from app.threat_intel.base import TIResult, guarded_lookup, http_get
from app.utils.logging import get_logger
from app.utils.security import is_public_ip_string

logger = get_logger("threat_intel.abuseipdb")

SOURCE = "abuseipdb"
ATTRIBUTION = "AbuseIPDB (https://www.abuseipdb.com) - community abuse reports"
ENDPOINT = "https://api.abuseipdb.com/api/v2/check"


def _lookup(ip: str) -> TIResult:
    settings = get_settings()
    if not settings.abuseipdb_api_key:
        return TIResult(source=SOURCE, indicator=ip, indicator_type="ipv4", status="unavailable",
                        error="ABUSEIPDB_API_KEY is not configured.", attribution=ATTRIBUTION)
    if not is_public_ip_string(ip):
        return TIResult(source=SOURCE, indicator=ip, indicator_type="ipv4", status="skipped",
                        error="Address is private, reserved or non-routable - not submitted.",
                        attribution=ATTRIBUTION)

    response = http_get(
        ENDPOINT,
        headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
    )
    if response.status_code == 401:
        return TIResult(source=SOURCE, indicator=ip, indicator_type="ipv4", status="error",
                        error="AbuseIPDB rejected the API key (HTTP 401).", attribution=ATTRIBUTION)
    if response.status_code == 429:
        return TIResult(source=SOURCE, indicator=ip, indicator_type="ipv4", status="rate_limited",
                        error="AbuseIPDB rate limit reached (HTTP 429).", attribution=ATTRIBUTION)
    if response.status_code >= 400:
        return TIResult(source=SOURCE, indicator=ip, indicator_type="ipv4", status="error",
                        error=f"AbuseIPDB returned HTTP {response.status_code}.", attribution=ATTRIBUTION)

    data = response.json().get("data", {})
    confidence = data.get("abuseConfidenceScore")
    try:
        confidence_value = float(confidence) if confidence is not None else None
    except (TypeError, ValueError):
        confidence_value = None

    if confidence_value is None:
        verdict = "unknown"
    elif confidence_value >= 75:
        verdict = "malicious"
    elif confidence_value >= 25:
        verdict = "suspicious"
    else:
        verdict = "clean"

    summary = {
        "abuse_confidence_score": confidence_value,
        "total_reports": data.get("totalReports"),
        "distinct_reporters": data.get("numDistinctUsers"),
        "country_code": data.get("countryCode"),
        "isp": data.get("isp"),
        "usage_type": data.get("usageType"),
        "domain": data.get("domain"),
        "is_tor": data.get("isTor"),
        "last_reported_at": data.get("lastReportedAt"),
    }
    return TIResult(source=SOURCE, indicator=ip, indicator_type="ipv4", status="ok", verdict=verdict,
                    score=confidence_value, raw_summary=summary, attribution=ATTRIBUTION)


def lookup_ip(ip: str, consent: bool = False) -> TIResult:
    return guarded_lookup(SOURCE, ip, "ipv4", ATTRIBUTION, lambda: _lookup(ip), consent)
