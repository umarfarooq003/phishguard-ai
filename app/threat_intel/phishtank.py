"""PhishTank client (optional) - verified phishing URL check."""
from __future__ import annotations

from app.config import get_settings
from app.threat_intel.base import TIResult, guarded_lookup, http_post
from app.utils.logging import get_logger

logger = get_logger("threat_intel.phishtank")

SOURCE = "phishtank"
ATTRIBUTION = "PhishTank (https://phishtank.org) - community-verified phishing URLs"
ENDPOINT = "https://checkurl.phishtank.com/checkurl/"


def _lookup(url: str) -> TIResult:
    settings = get_settings()
    data = {"url": url, "format": "json"}
    if settings.phishtank_api_key:
        data["app_key"] = settings.phishtank_api_key
    headers = {"User-Agent": "phishtank/PhishGuardAI", "Accept": "application/json"}

    response = http_post(ENDPOINT, data=data, headers=headers)
    if response.status_code == 429:
        return TIResult(source=SOURCE, indicator=url, indicator_type="url", status="rate_limited",
                        error="PhishTank rate limit reached (HTTP 429). An application key raises the limit.",
                        attribution=ATTRIBUTION)
    if response.status_code >= 400:
        return TIResult(source=SOURCE, indicator=url, indicator_type="url", status="error",
                        error=f"PhishTank returned HTTP {response.status_code}.", attribution=ATTRIBUTION)
    try:
        payload = response.json()
    except ValueError:
        return TIResult(source=SOURCE, indicator=url, indicator_type="url", status="error",
                        error="PhishTank returned a non-JSON response.", attribution=ATTRIBUTION)

    results = (payload.get("results") or {})
    in_database = bool(results.get("in_database"))
    verified = bool(results.get("verified"))
    valid = results.get("valid")

    if in_database and verified and valid:
        verdict, score = "malicious", 1.0
    elif in_database:
        verdict, score = "suspicious", 0.5
    else:
        verdict, score = "unknown", None

    summary = {
        "in_database": in_database,
        "verified": verified,
        "valid": valid,
        "phish_id": results.get("phish_id"),
        "phish_detail_page": results.get("phish_detail_page"),
        "verified_at": results.get("verified_at"),
    }
    return TIResult(source=SOURCE, indicator=url, indicator_type="url", status="ok", verdict=verdict,
                    score=score, raw_summary=summary, attribution=ATTRIBUTION)


def lookup_url(url: str, consent: bool = False) -> TIResult:
    return guarded_lookup(SOURCE, url, "url", ATTRIBUTION, lambda: _lookup(url), consent)
