"""Input validation shared by the API, dashboard and analysis modules."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Optional, Tuple

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$")
SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")
MD5_RE = re.compile(r"^[A-Fa-f0-9]{32}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)

EML_MAGIC_HINTS = (
    "received:",
    "from:",
    "to:",
    "subject:",
    "date:",
    "message-id:",
    "mime-version:",
    "return-path:",
    "delivered-to:",
    "content-type:",
    "x-",
)


def is_valid_email_address(value: str) -> bool:
    if not value or len(value) > 254:
        return False
    return bool(EMAIL_RE.match(value.strip()))


def is_valid_domain(value: str) -> bool:
    if not value:
        return False
    return bool(DOMAIN_RE.match(value.strip().rstrip(".").lower()))


def is_valid_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_valid_sha256(value: str) -> bool:
    return bool(SHA256_RE.match(value.strip())) if value else False


def is_valid_md5(value: str) -> bool:
    return bool(MD5_RE.match(value.strip())) if value else False


def validate_upload(filename: str, content: bytes, max_bytes: int,
                    allowed_suffixes: Tuple[str, ...]) -> Tuple[bool, Optional[str]]:
    """Validate an uploaded email file by name, size and content shape."""
    if not content:
        return False, "Uploaded file is empty."
    if len(content) > max_bytes:
        return False, f"File exceeds the {max_bytes // 1024 // 1024} MB upload limit."
    suffix = Path(filename or "").suffix.lower()
    if suffix not in allowed_suffixes:
        return False, f"Unsupported file type '{suffix or 'none'}'. Allowed: {', '.join(allowed_suffixes)}."
    if suffix == ".msg":
        # OLE compound-file signature
        if not content.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            return False, "File claims to be .msg but lacks an Outlook/OLE signature."
        return True, None
    head = content[:4096].decode("utf-8", errors="replace").lower()
    if not any(hint in head for hint in EML_MAGIC_HINTS):
        return False, "File does not look like an RFC 822 email (no recognisable headers found)."
    return True, None


def clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))
