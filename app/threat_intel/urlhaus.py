"""URLhaus (abuse.ch) client (optional) - URL and host intelligence.

The public URLhaus API does not require a key; an Auth-Key is honoured when the
deployment has one configured.
"""
from __future__ import annotations

from typing import Any, Dict

from app.config import get_settings
from app.threat_intel.base import TIResult, guarded_lookup, http_post
from app.utils.logging import get_logger

logger = get_logger("threat_intel.urlhaus")

SOURCE = "urlhaus"
ATTRIBUTION = "URLhaus by abuse.ch (https://urlhaus.abuse.ch) - malware distribution URLs"
URL_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
HOST_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/host/"


def _headers() -> Dict[str, str]:
    key = get_settings().urlhaus_auth_key
    headers = {"Accept": "application/json"}
    if key:
        headers["Auth-Key"] = key
    return headers


def _interpret(payload: Dict[str, Any], indicator: str, indicator_type: str) -> TIResult:
    query_status = payload.get("query_status")
    if query_status == "no_results":
        return TIResult(source=SOURCE, indicator=indicator, indicator_type=indicator_type, status="ok",
                        verdict="unknown", raw_summary={"note": "Not listed in URLhaus."},
                        attribution=ATTRIBUTION)
    if query_status != "ok":
        return TIResult(source=SOURCE, indicator=indicator, indicator_type=indicator_type, status="error",
                        error=f"URLhaus query_status={query_status}", attribution=ATTRIBUTION)

    threat_status = (payload.get("url_status") or payload.get("blacklists", {}).get("spamhaus_dbl") or "").lower()
    urls = payload.get("urls") or []
    online_count = sum(1 for u in urls if (u.get("url_status") or "").lower() == "online")
    verdict = "malicious" if (threat_status == "online" or online_count or payload.get("threat")) else "suspicious"

    summary = {
        "threat": payload.get("threat"),
        "url_status": payload.get("url_status"),
        "date_added": payload.get("date_added"),
        "reporter": payload.get("reporter"),
        "tags": payload.get("tags"),
        "blacklists": payload.get("blacklists"),
        "listed_url_count": len(urls),
        "online_url_count": online_count,
        "firstseen": payload.get("firstseen"),
    }
    return TIResult(source=SOURCE, indicator=indicator, indicator_type=indicator_type, status="ok",
                    verdict=verdict, score=1.0 if verdict == "malicious" else 0.5,
                    raw_summary=summary, attribution=ATTRIBUTION)


def _lookup_url(url: str) -> TIResult:
    response = http_post(URL_ENDPOINT, data={"url": url}, headers=_headers())
    if response.status_code >= 400:
        return TIResult(source=SOURCE, indicator=url, indicator_type="url", status="error",
                        error=f"URLhaus returned HTTP {response.status_code}.", attribution=ATTRIBUTION)
    return _interpret(response.json(), url, "url")


def _lookup_host(host: str) -> TIResult:
    response = http_post(HOST_ENDPOINT, data={"host": host}, headers=_headers())
    if response.status_code >= 400:
        return TIResult(source=SOURCE, indicator=host, indicator_type="domain", status="error",
                        error=f"URLhaus returned HTTP {response.status_code}.", attribution=ATTRIBUTION)
    return _interpret(response.json(), host, "domain")


def lookup_url(url: str, consent: bool = False) -> TIResult:
    return guarded_lookup(SOURCE, url, "url", ATTRIBUTION, lambda: _lookup_url(url), consent)


def lookup_host(host: str, consent: bool = False) -> TIResult:
    return guarded_lookup(SOURCE, host, "domain", ATTRIBUTION, lambda: _lookup_host(host), consent)
