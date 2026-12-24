"""HTML body analysis and sanitisation (MODULE 4 support / MODULE 10 security).

The HTML is parsed, never rendered. Scripts, iframes, forms and event handlers
are reported and stripped before anything is displayed in the dashboard.
"""
from __future__ import annotations

import html as html_lib
import re
from typing import Any, Dict, List, Optional

from app.utils.logging import get_logger

logger = get_logger("email.html")

try:
    from bs4 import BeautifulSoup

    _HAS_BS4 = True
except ImportError:  # pragma: no cover
    _HAS_BS4 = False

DANGEROUS_TAGS = ("script", "iframe", "frame", "object", "embed", "applet", "form", "meta", "link", "base", "svg")
_EVENT_ATTR_RE = re.compile(r"\son[a-z]+\s*=", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")


def _finding(rule_id: str, title: str, description: str, evidence: str, severity: str,
             weight: int, status: str = "confirmed") -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "category": "html",
        "title": title,
        "description": description,
        "evidence": evidence,
        "severity_hint": severity,
        "weight": weight,
        "evidence_status": status,
        "source_engine": "rules",
    }


def html_to_text(html: Optional[str]) -> str:
    if not html:
        return ""
    if _HAS_BS4:
        try:
            soup = BeautifulSoup(html, "html.parser")
            for tag in soup(["script", "style"]):
                tag.decompose()
            return soup.get_text(separator=" ", strip=True)
        except Exception as exc:  # pragma: no cover
            logger.warning("BeautifulSoup text extraction failed: %s", exc)
    text = _TAG_RE.sub(" ", html)
    return html_lib.unescape(re.sub(r"\s+", " ", text)).strip()


def sanitize_html(html: Optional[str], max_chars: int = 200_000) -> str:
    """Remove active content so the body can be shown safely in the dashboard."""
    if not html:
        return ""
    source = html[:max_chars]
    if _HAS_BS4:
        try:
            soup = BeautifulSoup(source, "html.parser")
            for tag_name in DANGEROUS_TAGS:
                for tag in soup.find_all(tag_name):
                    tag.decompose()
            for tag in soup.find_all(True):
                for attr in list(tag.attrs):
                    low = attr.lower()
                    if low.startswith("on") or low in ("srcdoc", "formaction"):
                        del tag.attrs[attr]
                    elif low in ("href", "src", "action"):
                        value = str(tag.attrs[attr])
                        if value.strip().lower().startswith(("javascript:", "vbscript:", "data:text/html")):
                            tag.attrs[attr] = "#removed-active-content"
            return str(soup)
        except Exception as exc:  # pragma: no cover
            logger.warning("HTML sanitisation fell back to escaping: %s", exc)
    return html_lib.escape(source)


def analyze_html(html: Optional[str], plain_text: Optional[str] = None) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    observations: Dict[str, Any] = {
        "has_html": bool(html and html.strip()),
        "length": len(html or ""),
        "anchor_count": 0,
        "image_count": 0,
        "form_count": 0,
        "script_count": 0,
        "iframe_count": 0,
        "hidden_elements": 0,
        "tracking_pixels": 0,
        "extracted_text_length": 0,
    }
    if not html or not html.strip():
        return {"observations": observations, "findings": findings, "text": plain_text or ""}

    text = html_to_text(html)
    observations["extracted_text_length"] = len(text)

    if not _HAS_BS4:
        observations["note"] = "beautifulsoup4 not installed; only regex-level HTML analysis was performed."
        if re.search(r"<script", html, re.IGNORECASE):
            observations["script_count"] = len(re.findall(r"<script", html, re.IGNORECASE))
        return {"observations": observations, "findings": findings, "text": text}

    soup = BeautifulSoup(html, "html.parser")
    anchors = soup.find_all("a")
    images = soup.find_all("img")
    forms = soup.find_all("form")
    scripts = soup.find_all("script")
    iframes = soup.find_all(["iframe", "frame"])

    observations.update(
        {
            "anchor_count": len(anchors),
            "image_count": len(images),
            "form_count": len(forms),
            "script_count": len(scripts),
            "iframe_count": len(iframes),
        }
    )

    if scripts:
        findings.append(
            _finding(
                "HTML-001",
                "Email body contains <script> elements",
                "Script elements in email are stripped by modern clients but indicate the body was built "
                "from a web page or phishing kit template.",
                f"{len(scripts)} script element(s) present",
                "Medium",
                10,
            )
        )

    if forms:
        actions = [str(f.get("action") or "(no action)") for f in forms][:3]
        findings.append(
            _finding(
                "HTML-002",
                "Email body contains an HTML form",
                "Forms embedded in email are used to capture credentials directly in the message body "
                "without the victim ever leaving their mail client.",
                f"{len(forms)} form(s); action(s): {', '.join(actions)}",
                "High",
                18,
            )
        )
        for form in forms:
            if form.find("input", attrs={"type": re.compile("password", re.IGNORECASE)}):
                findings.append(
                    _finding(
                        "HTML-003",
                        "Password input field found in the email body",
                        "A password field inside an email is a direct credential-harvesting attempt.",
                        "input[type=password] present inside a form element",
                        "Critical",
                        24,
                    )
                )
                break

    if iframes:
        findings.append(
            _finding(
                "HTML-004",
                "Email body contains an iframe",
                "Iframes can silently load remote content, including exploit or phishing pages.",
                f"{len(iframes)} iframe/frame element(s)",
                "Medium",
                12,
            )
        )

    hidden = 0
    for tag in soup.find_all(True):
        style = str(tag.get("style") or "").replace(" ", "").lower()
        if "display:none" in style or "visibility:hidden" in style or "font-size:0" in style:
            hidden += 1
    observations["hidden_elements"] = hidden
    if hidden:
        findings.append(
            _finding(
                "HTML-005",
                "Hidden content in the email body",
                "Hidden text is used to dilute spam-filter keyword scoring or to conceal content from the "
                "reader while keeping it in the message.",
                f"{hidden} element(s) hidden via inline CSS",
                "Medium",
                9,
            )
        )

    pixels = 0
    for img in images:
        try:
            width = int(str(img.get("width", "")).strip() or 0)
            height = int(str(img.get("height", "")).strip() or 0)
        except ValueError:
            width = height = 0
        if 0 < width <= 2 and 0 < height <= 2:
            pixels += 1
    observations["tracking_pixels"] = pixels
    if pixels:
        findings.append(
            _finding(
                "HTML-006",
                "Tracking pixel detected",
                "A 1x1 remote image confirms to the sender that the message was opened. Common in "
                "marketing mail and in reconnaissance before a targeted attack.",
                f"{pixels} tracking pixel(s)",
                "Low",
                5,
            )
        )

    if _EVENT_ATTR_RE.search(html):
        findings.append(
            _finding(
                "HTML-007",
                "Inline event handlers present in the HTML body",
                "Attributes such as onclick/onload run JavaScript. They are stripped before display here.",
                "Inline on* event handler attribute(s) found",
                "Medium",
                8,
            )
        )

    return {"observations": observations, "findings": findings, "text": text}
