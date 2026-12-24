"""Shared plumbing for threat-intelligence clients: rate limiting and caching.

No client ever uploads an email, an attachment or any file content. Only
indicator *values* (hashes, domains, URLs, IPs) are submitted, and only after
the analyst has explicitly consented.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional, Tuple

from app.config import get_settings
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now_iso

logger = get_logger("threat_intel.base")


@dataclass
class TIResult:
    source: str
    indicator: str
    indicator_type: str
    status: str = "unknown"          # ok | unavailable | error | skipped | rate_limited
    verdict: Optional[str] = None     # malicious | suspicious | clean | unknown
    score: Optional[float] = None
    raw_summary: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    looked_up_at: str = field(default_factory=utc_now_iso)
    attribution: str = ""
    cached: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "indicator": self.indicator,
            "indicator_type": self.indicator_type,
            "status": self.status,
            "verdict": self.verdict,
            "score": self.score,
            "raw_summary": self.raw_summary,
            "error": self.error,
            "looked_up_at": self.looked_up_at,
            "attribution": self.attribution,
            "cached": self.cached,
        }

    def to_db_payload(self, email_id: Optional[str] = None) -> Dict[str, Any]:
        return {
            "email_id": email_id,
            "source": self.source,
            "indicator": self.indicator,
            "indicator_type": self.indicator_type,
            "status": self.status,
            "verdict": self.verdict,
            "score": self.score,
            "raw_summary": {**self.raw_summary, "attribution": self.attribution},
            "error": self.error,
        }


class RateLimiter:
    """Simple sliding-window limiter shared per source."""

    def __init__(self, max_calls_per_minute: int) -> None:
        self.max_calls = max(1, max_calls_per_minute)
        self._calls: list[float] = []
        self._lock = threading.Lock()

    def acquire(self, block: bool = False, timeout: float = 15.0) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                now = time.monotonic()
                self._calls = [t for t in self._calls if now - t < 60.0]
                if len(self._calls) < self.max_calls:
                    self._calls.append(now)
                    return True
                wait_for = 60.0 - (now - self._calls[0])
            if not block or time.monotonic() + wait_for > deadline:
                return False
            time.sleep(min(wait_for + 0.05, 2.0))


class TTLCache:
    def __init__(self, ttl_seconds: int) -> None:
        self.ttl = ttl_seconds
        self._store: Dict[Tuple[str, str], Tuple[float, TIResult]] = {}
        self._lock = threading.Lock()

    def get(self, source: str, indicator: str) -> Optional[TIResult]:
        with self._lock:
            entry = self._store.get((source, indicator))
            if not entry:
                return None
            stored_at, result = entry
            if time.monotonic() - stored_at > self.ttl:
                self._store.pop((source, indicator), None)
                return None
            cached = TIResult(**{**result.to_dict(), "cached": True})
            return cached

    def set(self, source: str, indicator: str, result: TIResult) -> None:
        with self._lock:
            self._store[(source, indicator)] = (time.monotonic(), result)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


_LIMITERS: Dict[str, RateLimiter] = {}
_CACHE: Optional[TTLCache] = None


def limiter_for(source: str) -> RateLimiter:
    settings = get_settings()
    if source not in _LIMITERS:
        _LIMITERS[source] = RateLimiter(settings.external_rate_limit_per_minute)
    return _LIMITERS[source]


def cache() -> TTLCache:
    global _CACHE
    if _CACHE is None:
        _CACHE = TTLCache(get_settings().ti_cache_ttl_seconds)
    return _CACHE


def guarded_lookup(source: str, indicator: str, indicator_type: str, attribution: str,
                   fn: Callable[[], TIResult], consent: bool) -> TIResult:
    """Wrap a client call with consent, cache and rate-limit checks."""
    if not consent:
        return TIResult(
            source=source, indicator=indicator, indicator_type=indicator_type, status="skipped",
            error="Analyst consent for external lookups was not granted.", attribution=attribution,
        )
    settings = get_settings()
    if not settings.enable_external_lookups:
        return TIResult(
            source=source, indicator=indicator, indicator_type=indicator_type, status="skipped",
            error="External lookups are disabled in configuration.", attribution=attribution,
        )

    cached = cache().get(source, indicator)
    if cached is not None:
        return cached

    if not limiter_for(source).acquire(block=True, timeout=10.0):
        return TIResult(
            source=source, indicator=indicator, indicator_type=indicator_type, status="rate_limited",
            error=f"Local rate limit of {settings.external_rate_limit_per_minute}/min reached for {source}.",
            attribution=attribution,
        )
    try:
        result = fn()
    except Exception as exc:  # pragma: no cover - network failure paths
        logger.error("%s lookup failed for %s: %s", source, indicator, exc)
        result = TIResult(
            source=source, indicator=indicator, indicator_type=indicator_type, status="error",
            error=str(exc)[:300], attribution=attribution,
        )
    if result.status == "ok":
        cache().set(source, indicator, result)
    return result


def http_get(url: str, headers: Optional[Dict[str, str]] = None,
             params: Optional[Dict[str, Any]] = None) -> Any:
    """SSRF-guarded GET used by every client."""
    import requests

    from app.utils.security import validate_outbound_url

    allowed, reason, _ = validate_outbound_url(url)
    if not allowed:
        raise ValueError(f"Outbound request refused: {reason}")
    settings = get_settings()
    return requests.get(
        url, headers=headers or {}, params=params or {}, timeout=settings.http_timeout_seconds,
        allow_redirects=False, verify=True,
    )


def http_post(url: str, data: Optional[Dict[str, Any]] = None,
              headers: Optional[Dict[str, str]] = None) -> Any:
    import requests

    from app.utils.security import validate_outbound_url

    allowed, reason, _ = validate_outbound_url(url)
    if not allowed:
        raise ValueError(f"Outbound request refused: {reason}")
    settings = get_settings()
    return requests.post(
        url, data=data or {}, headers=headers or {}, timeout=settings.http_timeout_seconds,
        allow_redirects=False, verify=True,
    )
