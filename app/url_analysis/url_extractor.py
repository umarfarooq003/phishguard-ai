"""MODULE 4 - URL extraction from plain text and HTML bodies.

Extraction is purely textual: no URL is ever requested.
"""
from __future__ import annotations

import html as html_lib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urlsplit

from app.utils.logging import get_logger

logger = get_logger("url.extractor")

try:
    from bs4 import BeautifulSoup

    _HAS_BS4 = True
except ImportError:  # pragma: no cover
    _HAS_BS4 = False

URL_RE = re.compile(
    r"""(?xi)
    \b
    (?:https?://|ftp://|www\.)
    [^\s<>"'`\]\)\},]{2,}
    """
)
DEFANGED_RE = re.compile(r"(?i)\bh(?:xx|\[?t\]?)p(s)?(?:\[:\]|:)//([^\s<>\"']+)")
LINK_ATTRIBUTES = ("href", "src", "action", "background", "data-url", "data-href", "formaction")

TRAILING_PUNCTUATION = ".,;:!?)]}>\"'"


def _clean(url: str) -> str:
    url = html_lib.unescape(url.strip())
    while url and url[-1] in TRAILING_PUNCTUATION:
        url = url[:-1]
    if url.lower().startswith("www."):
        url = "http://" + url
    return url


def _refang(value: str) -> str:
    out = value.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("{.}", ".")
    out = out.replace("[:]", ":").replace("hxxp", "http").replace("hXXp", "http")
    return out


def extract_urls_from_text(text: Optional[str], source_location: str = "body_text") -> List[Dict[str, Any]]:
    if not text:
        return []
    found: List[Dict[str, Any]] = []
    seen = set()
    for match in URL_RE.finditer(text):
        url = _clean(match.group(0))
        if url and url not in seen:
            seen.add(url)
            found.append({"url": url, "source_location": source_location, "anchor_text": None})
    for match in DEFANGED_RE.finditer(text):
        url = _clean(_refang(match.group(0)))
        if url and url not in seen:
            seen.add(url)
            found.append({"url": url, "source_location": f"{source_location}:defanged", "anchor_text": None})
    return found


def extract_urls_from_html(html: Optional[str]) -> List[Dict[str, Any]]:
    """Extract URLs from anchors, link attributes and visible HTML text."""
    if not html:
        return []
    results: List[Dict[str, Any]] = []
    seen = set()

    def _add(url: str, location: str, anchor: Optional[str] = None) -> None:
        cleaned = _clean(url)
        if not cleaned:
            return
        scheme = urlsplit(cleaned).scheme.lower()
        if scheme and scheme not in ("http", "https", "ftp", "mailto", "tel"):
            return
        key = (cleaned, anchor or "")
        if key in seen:
            return
        seen.add(key)
        results.append({"url": cleaned, "source_location": location, "anchor_text": anchor})

    if _HAS_BS4:
        soup = BeautifulSoup(html, "html.parser")
        for anchor in soup.find_all("a"):
            href = anchor.get("href")
            if href:
                _add(str(href), "html_anchor", anchor.get_text(strip=True)[:300] or None)
        for tag in soup.find_all(True):
            for attribute in LINK_ATTRIBUTES:
                if tag.name == "a" and attribute == "href":
                    continue
                value = tag.get(attribute)
                if value and str(value).strip().startswith(("http://", "https://", "//", "www.")):
                    _add(str(value), f"html_attribute:{tag.name}@{attribute}")
        text = soup.get_text(separator=" ", strip=True)
        for item in extract_urls_from_text(text, "html_text"):
            _add(item["url"], item["source_location"])
    else:  # pragma: no cover - fallback when bs4 is absent
        for match in re.finditer(r"""(?i)\b(?:href|src|action)\s*=\s*["']([^"']+)["']""", html):
            _add(match.group(1), "html_attribute")
        for item in extract_urls_from_text(re.sub(r"<[^>]+>", " ", html), "html_text"):
            _add(item["url"], item["source_location"])
    return results


def extract_all_urls(body_text: Optional[str], body_html: Optional[str]) -> List[Dict[str, Any]]:
    """Merge URLs from both bodies, keeping the richest source record per URL."""
    merged: Dict[str, Dict[str, Any]] = {}
    for item in extract_urls_from_text(body_text, "body_text") + extract_urls_from_html(body_html):
        url = item["url"]
        existing = merged.get(url)
        if existing is None:
            merged[url] = item
            continue
        if item.get("anchor_text") and not existing.get("anchor_text"):
            existing["anchor_text"] = item["anchor_text"]
            existing["source_location"] = item["source_location"]
    logger.debug("extracted %d unique URLs", len(merged))
    return list(merged.values())


def decode_nested_url(url: str) -> Optional[str]:
    """Return an embedded target URL from a redirector, e.g. ?url=https://evil.example."""
    try:
        query = urlsplit(url).query
    except ValueError:
        return None
    if not query:
        return None
    for match in re.finditer(r"(?:^|&)(?:url|u|redirect|redirect_uri|target|dest|destination|next|continue|r)=([^&]+)", query, re.IGNORECASE):
        candidate = unquote(match.group(1))
        if candidate.lower().startswith(("http://", "https://")):
            return candidate
    return None
