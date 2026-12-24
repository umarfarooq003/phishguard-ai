"""MODULE 4 - static URL risk analysis.

Everything here is computed from the URL string itself. No network request is
made by this module.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urlsplit

from app.url_analysis.typosquatting import (
    contains_punycode,
    decode_punycode,
    lookalike_report,
    registrable_domain,
    subdomain_brand_abuse,
)
from app.url_analysis.url_extractor import decode_nested_url
from app.utils.logging import get_logger
from app.utils.security import defang

logger = get_logger("url.analyzer")

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "bl.ink", "lnkd.in", "t.ly",
    "shorte.st", "adf.ly", "tr.im", "qr.ae", "soo.gd", "s.id", "v.gd", "clck.ru",
}

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "validate", "secure", "security",
    "account", "update", "confirm", "password", "passwd", "credential", "authenticate", "auth",
    "unlock", "suspend", "suspended", "reactivate", "billing", "invoice", "payment", "refund",
    "wallet", "recovery", "reset", "webmail", "owa", "mfa", "otp", "2fa",
)

HIGH_ABUSE_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "gq", "cf", "tk", "ml", "work", "fit",
    "country", "kim", "loan", "men", "review", "stream", "download", "racing", "win", "rest",
    "quest", "cam", "sbs", "cfd", "bond",
}

RISKY_FILE_EXTENSIONS = (".exe", ".scr", ".js", ".vbs", ".hta", ".ps1", ".jar", ".apk", ".zip", ".rar", ".iso", ".img")

FREE_HOSTING = {
    "000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com", "glitch.me", "repl.co",
    "netlify.app", "vercel.app", "pages.dev", "web.app", "firebaseapp.com", "herokuapp.com",
    "github.io", "surge.sh", "r2.dev", "workers.dev", "sharepoint.com", "storage.googleapis.com",
}

_HEX_ENCODED_RE = re.compile(r"(%[0-9A-Fa-f]{2}){4,}")
_AT_SIGN_RE = re.compile(r"^[a-z]+://[^/@]*@")


def _indicator(code: str, label: str, detail: str, weight: int, severity: str) -> Dict[str, Any]:
    return {"code": code, "label": label, "detail": detail, "weight": weight, "severity": severity}


def analyze_url(url: str, anchor_text: Optional[str] = None,
                source_location: str = "body_text") -> Dict[str, Any]:
    """Return a structured static analysis of a single URL."""
    indicators: List[Dict[str, Any]] = []
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        return {
            "url": url,
            "defanged_url": defang(url),
            "parse_error": str(exc),
            "risk_indicators": [{"code": "URL-000", "label": "Unparseable URL", "detail": str(exc),
                                 "weight": 5, "severity": "Low"}],
            "risk_points": 5,
            "source_location": source_location,
            "anchor_text": anchor_text,
        }

    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower().strip(".")
    path = parts.path or ""
    query = parts.query or ""
    port = parts.port
    reg_domain = registrable_domain(host) if host else ""
    subdomain = host[: -len(reg_domain)].strip(".") if reg_domain and host.endswith(reg_domain) else ""
    tld = reg_domain.rsplit(".", 1)[-1] if "." in reg_domain else ""
    full_url_lower = url.lower()
    decoded_path = unquote(path + ("?" + query if query else "")).lower()

    # --- scheme ---
    if scheme == "http":
        indicators.append(_indicator("URL-001", "Plaintext HTTP link",
                                     "Credentials submitted over HTTP travel unencrypted; legitimate login "
                                     "pages use HTTPS.", 6, "Low"))
    elif scheme not in ("http", "https", "mailto", "tel", "ftp"):
        indicators.append(_indicator("URL-002", f"Unusual URL scheme '{scheme}'",
                                     "Non-web schemes in email bodies are unusual.", 8, "Medium"))

    # --- IP literal host ---
    ip_literal = None
    if host:
        try:
            ip_literal = ipaddress.ip_address(host)
        except ValueError:
            ip_literal = None
    if ip_literal is not None:
        indicators.append(_indicator("URL-003", "URL points at a bare IP address",
                                     f"Legitimate services publish hostnames; a raw IP ({ip_literal}) avoids "
                                     "domain registration and reputation.", 18, "High"))
        if ip_literal.is_private or ip_literal.is_loopback:
            indicators.append(_indicator("URL-004", "URL targets a private/loopback address",
                                         "This address is not routable on the internet; it may be probing the "
                                         "recipient's internal network.", 10, "Medium"))

    # --- @ trick ---
    if _AT_SIGN_RE.match(full_url_lower):
        indicators.append(_indicator("URL-005", "Userinfo '@' present before the host",
                                     "Everything before the @ is ignored by the browser, so the real "
                                     "destination is hidden after it.", 20, "High"))

    # --- shorteners ---
    if reg_domain in URL_SHORTENERS or host in URL_SHORTENERS:
        indicators.append(_indicator("URL-006", "URL shortener",
                                     f"'{host}' hides the real destination until the link is followed.",
                                     12, "Medium"))

    # --- punycode / homograph ---
    if host and contains_punycode(host):
        indicators.append(_indicator("URL-007", "Punycode (internationalised) domain",
                                     f"Decodes to '{decode_punycode(host)}'. Used to build visually identical "
                                     "lookalike domains.", 18, "High"))

    # --- lookalike ---
    lookalike: Dict[str, Any] = {}
    if host:
        lookalike = lookalike_report(host)
        if lookalike.get("is_lookalike"):
            indicators.append(_indicator("URL-008", "Lookalike domain",
                                         f"'{reg_domain or host}' resembles '{lookalike.get('closest_match')}' "
                                         f"({lookalike.get('technique')}).", 20, "High"))

    brand_abuse = subdomain_brand_abuse(host) if host else None
    if brand_abuse:
        indicators.append(_indicator("URL-009", "Brand name in subdomain of an unrelated domain",
                                     f"'{brand_abuse['brand']}' appears in the subdomain while the registrable "
                                     f"domain is '{brand_abuse['registrable_domain']}'.", 18, "High"))

    # --- length and structure ---
    if len(url) > 150:
        indicators.append(_indicator("URL-010", "Unusually long URL",
                                     f"{len(url)} characters; long URLs hide the real destination in a mail "
                                     "client's status bar.", 6, "Low"))
    label_count = host.count(".") + 1 if host else 0
    if label_count >= 5:
        indicators.append(_indicator("URL-011", "Deeply nested subdomains",
                                     f"{label_count} DNS labels - used to make a hostile domain look like a "
                                     "path under a trusted brand.", 10, "Medium"))

    # --- port ---
    if port is not None and port not in (80, 443):
        indicators.append(_indicator("URL-012", f"Non-standard port {port}",
                                     "Web services on unusual ports are typical of attacker infrastructure.",
                                     12, "Medium"))

    # --- encoding ---
    if _HEX_ENCODED_RE.search(url):
        indicators.append(_indicator("URL-013", "Heavily percent-encoded URL",
                                     "Extensive encoding obfuscates the destination from filters and readers.",
                                     10, "Medium"))
    if re.search(r"(?i)[?&](?:[a-z0-9_]+)=[A-Za-z0-9+/]{40,}={0,2}(?:&|$)", url):
        indicators.append(_indicator("URL-014", "Long encoded parameter",
                                     "Large base64-like parameters often carry the victim's email address for "
                                     "pre-filled credential-harvesting pages.", 8, "Medium"))

    # --- keywords ---
    matched_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in decoded_path or kw in (subdomain or "")})
    if matched_keywords:
        weight = 12 if len(matched_keywords) > 1 else 8
        indicators.append(_indicator("URL-015", "Credential-related keywords in the URL",
                                     f"Keywords found: {', '.join(matched_keywords[:6])}.", weight, "Medium"))

    # --- TLD ---
    if tld in HIGH_ABUSE_TLDS:
        indicators.append(_indicator("URL-016", f"High-abuse TLD (.{tld})",
                                     "This TLD is disproportionately used for abuse.", 8, "Medium"))

    # --- free hosting ---
    if reg_domain in FREE_HOSTING or any(host.endswith(h) for h in FREE_HOSTING):
        indicators.append(_indicator("URL-017", "Free hosting / cloud-storage domain",
                                     f"'{host}' allows anyone to publish content under a trusted-looking "
                                     "hostname.", 10, "Medium"))

    # --- direct file download ---
    if any(decoded_path.split("?")[0].endswith(ext) for ext in RISKY_FILE_EXTENSIONS):
        indicators.append(_indicator("URL-018", "Link points directly at an executable or archive",
                                     "Direct download links of this kind are a common malware-delivery step.",
                                     18, "High"))

    # --- nested redirect target ---
    nested = decode_nested_url(url)
    if nested:
        nested_host = (urlsplit(nested).hostname or "").lower()
        if nested_host and registrable_domain(nested_host) != reg_domain:
            indicators.append(_indicator("URL-019", "Open-redirect style nested URL",
                                         f"The query string embeds a second destination: {defang(nested)}.",
                                         14, "High"))

    # --- anchor text mismatch ---
    anchor_mismatch = None
    if anchor_text:
        anchor_clean = anchor_text.strip()
        anchor_urls = re.findall(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+", anchor_clean)
        if anchor_urls:
            anchor_host = (urlsplit(anchor_urls[0] if "://" in anchor_urls[0] else "http://" + anchor_urls[0]).hostname or "").lower()
            if anchor_host and registrable_domain(anchor_host) != reg_domain:
                anchor_mismatch = {"displayed": anchor_host, "actual": reg_domain or host}
                indicators.append(_indicator("URL-020", "Link text shows a different domain than the destination",
                                             f"The text displays '{anchor_host}' but the link resolves to "
                                             f"'{reg_domain or host}'.", 22, "High"))
        else:
            bare_domain = re.search(r"\b([a-z0-9-]+\.[a-z]{2,}(?:\.[a-z]{2,})?)\b", anchor_clean.lower())
            if bare_domain:
                displayed = registrable_domain(bare_domain.group(1))
                if displayed and reg_domain and displayed != reg_domain:
                    anchor_mismatch = {"displayed": displayed, "actual": reg_domain}
                    indicators.append(_indicator("URL-020", "Link text shows a different domain than the destination",
                                                 f"The text mentions '{displayed}' but the link resolves to "
                                                 f"'{reg_domain}'.", 22, "High"))

    risk_points = min(100, sum(i["weight"] for i in indicators))
    return {
        "url": url,
        "defanged_url": defang(url),
        "scheme": scheme or None,
        "domain": host or None,
        "registered_domain": reg_domain or None,
        "subdomain": subdomain or None,
        "path": path or None,
        "query": query or None,
        "port": port,
        "tld": tld or None,
        "url_length": len(url),
        "is_ip_url": ip_literal is not None,
        "is_shortener": reg_domain in URL_SHORTENERS,
        "has_punycode": contains_punycode(host) if host else False,
        "lookalike_analysis": lookalike,
        "brand_abuse": brand_abuse,
        "nested_url": nested,
        "anchor_text": anchor_text,
        "anchor_mismatch": anchor_mismatch,
        "matched_keywords": matched_keywords,
        "source_location": source_location,
        "risk_indicators": indicators,
        "risk_points": risk_points,
    }


def analyze_urls(url_records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Analyse every extracted URL and convert high-signal results to findings."""
    analyses: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    for record in url_records:
        analysis = analyze_url(
            record["url"], anchor_text=record.get("anchor_text"),
            source_location=record.get("source_location", "body_text"),
        )
        analyses.append(analysis)

    # Findings are raised per indicator code, deduplicated across URLs.
    seen_codes: Dict[str, Dict[str, Any]] = {}
    for analysis in analyses:
        for indicator in analysis["risk_indicators"]:
            code = indicator["code"]
            if indicator["weight"] < 8:
                continue
            entry = seen_codes.setdefault(
                code,
                {
                    "rule_id": code,
                    "category": "url",
                    "title": indicator["label"],
                    "description": indicator["detail"],
                    "evidence": "",
                    "severity_hint": indicator["severity"],
                    "weight": indicator["weight"],
                    "evidence_status": "confirmed",
                    "source_engine": "rules",
                    "_urls": [],
                },
            )
            entry["_urls"].append(analysis["defanged_url"])

    for entry in seen_codes.values():
        urls = entry.pop("_urls")
        shown = urls[:3]
        entry["evidence"] = "; ".join(shown) + (f" (+{len(urls) - 3} more)" if len(urls) > 3 else "")
        findings.append(entry)

    observations = {
        "url_count": len(analyses),
        "unique_domains": sorted({a["registered_domain"] for a in analyses if a.get("registered_domain")}),
        "max_url_risk_points": max([a["risk_points"] for a in analyses], default=0),
        "shortener_count": sum(1 for a in analyses if a.get("is_shortener")),
        "ip_url_count": sum(1 for a in analyses if a.get("is_ip_url")),
    }
    return {"analyses": analyses, "findings": findings, "observations": observations}
