"""MODULE 4 - optional, isolated redirect investigation.

Safety model
------------
* Never called automatically - the analyst must request it per URL.
* Every hop is re-validated against the SSRF allow-list before it is requested,
  which is what stops a redirect from pivoting into private space or a cloud
  metadata endpoint (and re-resolution per hop limits DNS rebinding).
* Redirects are followed manually with ``allow_redirects=False`` and a hard hop
  limit; TLS verification is never disabled.
* HEAD is tried first, and only a small, capped slice of a response body is read.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from app.config import get_settings
from app.utils.logging import get_logger
from app.utils.security import defang, validate_outbound_url

logger = get_logger("url.redirect")

MAX_HOPS = 5
MAX_BODY_BYTES = 65_536
USER_AGENT = "PhishGuardAI-Investigation/1.0 (+defensive SOC analysis; no content execution)"


def follow_redirects(url: str, consent: bool = False, max_hops: int = MAX_HOPS,
                     read_body: bool = False) -> Dict[str, Any]:
    """Follow redirects for *url* one hop at a time, validating every hop."""
    result: Dict[str, Any] = {
        "start_url": url,
        "defanged_start_url": defang(url),
        "performed": False,
        "hops": [],
        "final_url": None,
        "final_status": None,
        "blocked_reason": None,
        "error": None,
        "notes": [
            "Content is never rendered or executed. Only HTTP status codes, headers and an optional "
            "capped text slice are recorded."
        ],
    }

    if not consent:
        result["blocked_reason"] = (
            "Redirect analysis requires explicit analyst consent. No request was made."
        )
        return result

    settings = get_settings()
    if not settings.enable_external_lookups:
        result["blocked_reason"] = (
            "External lookups are disabled (PHISHGUARD_ENABLE_EXTERNAL_LOOKUPS=false). No request was made."
        )
        return result

    try:
        import requests
    except ImportError:
        result["error"] = "The 'requests' package is not installed; redirect analysis is unavailable."
        return result

    allowed, reason, ips = validate_outbound_url(url)
    if not allowed:
        result["blocked_reason"] = f"Refused to fetch start URL: {reason}"
        return result

    session = requests.Session()
    session.max_redirects = 0
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    current = url
    result["performed"] = True

    for hop_index in range(max_hops):
        allowed, reason, ips = validate_outbound_url(current)
        if not allowed:
            result["hops"].append({"index": hop_index, "url": defang(current), "blocked": reason})
            result["blocked_reason"] = reason
            break
        try:
            response = session.request(
                "HEAD", current, allow_redirects=False, timeout=settings.http_timeout_seconds,
                headers=headers, verify=True, stream=True,
            )
            if response.status_code in (400, 403, 405, 501):
                response.close()
                response = session.request(
                    "GET", current, allow_redirects=False, timeout=settings.http_timeout_seconds,
                    headers=headers, verify=True, stream=True,
                )
        except Exception as exc:
            result["hops"].append({"index": hop_index, "url": defang(current), "error": str(exc)[:300]})
            result["error"] = f"Request failed at hop {hop_index}: {exc}"
            break

        hop: Dict[str, Any] = {
            "index": hop_index,
            "url": defang(current),
            "resolved_ips": ips,
            "status_code": response.status_code,
            "server": response.headers.get("Server"),
            "content_type": response.headers.get("Content-Type"),
            "content_length": response.headers.get("Content-Length"),
            "location": None,
        }

        if read_body and response.status_code == 200 and hop_index == max_hops - 1:
            try:
                body = next(response.iter_content(MAX_BODY_BYTES), b"") or b""
                hop["body_sample_chars"] = len(body)
                hop["body_sample"] = body.decode("utf-8", errors="replace")[:2000]
            except Exception as exc:
                hop["body_error"] = str(exc)[:200]

        location = response.headers.get("Location")
        response.close()

        if response.status_code in (301, 302, 303, 307, 308) and location:
            next_url = urljoin(current, location)
            hop["location"] = defang(next_url)
            result["hops"].append(hop)
            current = next_url
            continue

        result["hops"].append(hop)
        result["final_url"] = defang(current)
        result["final_status"] = response.status_code
        break
    else:
        result["blocked_reason"] = f"Redirect chain exceeded {max_hops} hops; investigation stopped."

    session.close()
    return result


def summarise_chain(chain: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Convert a redirect chain into findings for the detection engine."""
    findings: List[Dict[str, Any]] = []
    hops = chain.get("hops") or []
    if len(hops) > 2:
        findings.append(
            {
                "rule_id": "RED-001",
                "category": "url",
                "title": "Long redirect chain observed",
                "description": "Multiple redirect hops are used to evade URL reputation systems and to "
                               "fingerprint the visitor before serving the phishing page.",
                "evidence": f"{len(hops)} hops starting at {chain.get('defanged_start_url')}",
                "severity_hint": "Medium",
                "weight": 10,
                "evidence_status": "confirmed",
                "source_engine": "rules",
            }
        )
    if chain.get("blocked_reason") and "non-public" in str(chain.get("blocked_reason")):
        findings.append(
            {
                "rule_id": "RED-002",
                "category": "url",
                "title": "Redirect attempted to reach an internal address",
                "description": "A hop in the chain resolved to private or reserved address space. The "
                               "request was refused by the SSRF guard.",
                "evidence": str(chain.get("blocked_reason"))[:300],
                "severity_hint": "High",
                "weight": 16,
                "evidence_status": "confirmed",
                "source_engine": "rules",
            }
        )
    return findings
