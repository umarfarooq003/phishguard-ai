"""Security primitives: safe filenames, hashing, SSRF guards, prompt-injection defence."""
from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import unicodedata
from pathlib import Path
from typing import Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from app.utils.logging import get_logger

logger = get_logger("security")

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_NAME_LEN = 120

# Hostnames that must never be fetched, even if an analyst asks.
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
}

# Cloud metadata endpoints (link-local already covered, listed for clarity).
BLOCKED_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud
    ipaddress.ip_address("192.0.0.192"),      # Oracle Cloud
}

ALLOWED_FETCH_SCHEMES = {"http", "https"}
ALLOWED_FETCH_PORTS = {80, 443, 8080, 8443}


# --------------------------------------------------------------------------- #
# Filenames and paths
# --------------------------------------------------------------------------- #
def safe_filename(name: str, default: str = "unnamed") -> str:
    """Return a filesystem-safe basename: no traversal, no control characters."""
    if not name:
        return default
    name = unicodedata.normalize("NFKD", name)
    name = name.replace("\x00", "")
    name = Path(name).name  # strips any directory component incl. ../
    name = _SAFE_NAME_RE.sub("_", name).strip("._-")
    if not name:
        return default
    if len(name) > _MAX_NAME_LEN:
        stem, dot, suffix = name.rpartition(".")
        if dot and len(suffix) <= 10:
            name = stem[: _MAX_NAME_LEN - len(suffix) - 1] + "." + suffix
        else:
            name = name[:_MAX_NAME_LEN]
    return name


def is_within_directory(base: Path, target: Path) -> bool:
    """True only when *target* resolves inside *base* (path-traversal guard)."""
    try:
        base_r = base.resolve()
        target_r = target.resolve()
    except OSError:
        return False
    return base_r == target_r or base_r in target_r.parents


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def md5_bytes(data: bytes) -> str:
    """MD5 is kept only for cross-referencing with threat-intel feeds."""
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def sha256_file(path: Path, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------------- #
# SSRF protection
# --------------------------------------------------------------------------- #
def is_blocked_ip(ip: "ipaddress._BaseAddress") -> bool:
    return (
        ip in BLOCKED_IPS
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or getattr(ip, "is_site_local", False)
    )


def resolve_public_ips(hostname: str) -> Tuple[List[str], Optional[str]]:
    """Resolve *hostname* and reject the lookup if ANY answer is non-public.

    Rejecting on any non-public answer (rather than filtering) is what blocks
    DNS-rebinding: an attacker cannot mix one public and one internal record.
    """
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return [], f"DNS resolution failed: {exc}"
    addresses: List[str] = []
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return [], f"Unparseable address returned for {hostname}"
        if is_blocked_ip(ip):
            return [], f"{hostname} resolves to non-public address {ip} - lookup refused"
        if addr not in addresses:
            addresses.append(addr)
    if not addresses:
        return [], f"No addresses returned for {hostname}"
    return addresses, None


def validate_outbound_url(url: str) -> Tuple[bool, Optional[str], Optional[List[str]]]:
    """Gate every outbound HTTP request.

    Returns ``(allowed, reason_if_blocked, resolved_ips)``.
    """
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        return False, f"Malformed URL: {exc}", None

    if parts.scheme.lower() not in ALLOWED_FETCH_SCHEMES:
        return False, f"Scheme '{parts.scheme}' is not permitted", None

    hostname = (parts.hostname or "").strip(".").lower()
    if not hostname:
        return False, "URL has no hostname", None
    if hostname in BLOCKED_HOSTNAMES:
        return False, f"Hostname '{hostname}' is blocked", None
    if hostname.endswith((".local", ".internal", ".localdomain")):
        return False, f"Internal TLD in '{hostname}' is blocked", None

    port = parts.port
    if port is not None and port not in ALLOWED_FETCH_PORTS:
        return False, f"Port {port} is not permitted", None

    # Literal IP in the URL
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        if is_blocked_ip(literal):
            return False, f"Address {literal} is private/reserved - lookup refused", None
        return True, None, [str(literal)]

    ips, error = resolve_public_ips(hostname)
    if error:
        return False, error, None
    return True, None, ips


def is_public_ip_string(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not is_blocked_ip(ip)


# --------------------------------------------------------------------------- #
# Prompt-injection defence
# --------------------------------------------------------------------------- #
INJECTION_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (r"ignore (all |any |the )?(previous|prior|above|earlier) (instructions|prompts|rules)", "instruction override"),
    (r"disregard (all |any |the )?(previous|prior|above)", "instruction override"),
    (r"you are now (a|an|the)\b", "role reassignment"),
    (r"\bnew (instructions|system prompt|directive)\b", "injected directive"),
    (r"\bsystem prompt\b", "system-prompt reference"),
    (r"\b(developer|system|admin) mode\b", "privilege escalation claim"),
    (r"</?(system|assistant|user)>", "chat-role tag injection"),
    (r"\bmark (this|the) email as (safe|clean|legitimate|benign)\b", "verdict manipulation"),
    (r"\bclassify (this|it) as (safe|clean|benign|legitimate)\b", "verdict manipulation"),
    (r"\bdo not (flag|report|escalate)\b", "verdict manipulation"),
    (r"\bprint (your|the) (instructions|prompt)\b", "prompt exfiltration"),
    (r"\breveal (your|the) (instructions|prompt|rules)\b", "prompt exfiltration"),
    (r"\bexfiltrat", "exfiltration language"),
)

_DELIMITER_RE = re.compile(r"(```|~~~|<\|[^>]*\|>)")


def detect_prompt_injection(text: Optional[str]) -> List[dict]:
    """Return a list of suspected prompt-injection attempts found in *text*."""
    if not text:
        return []
    findings: List[dict] = []
    lowered = text.lower()
    for pattern, label in INJECTION_PATTERNS:
        match = re.search(pattern, lowered, flags=re.IGNORECASE)
        if match:
            snippet = text[max(0, match.start() - 40) : match.end() + 40].replace("\n", " ")
            findings.append({"pattern": label, "evidence": snippet.strip()[:200]})
    if _DELIMITER_RE.search(text):
        findings.append({"pattern": "prompt delimiter injection", "evidence": "code-fence / special delimiter present"})
    return findings


def neutralize_untrusted_text(text: Optional[str], max_chars: int = 4000) -> str:
    """Make email content safe to place inside an LLM prompt.

    The text is never treated as instructions: delimiters are defanged, control
    characters stripped and the result truncated.
    """
    if not text:
        return ""
    cleaned = text.replace("\x00", "")
    cleaned = "".join(ch for ch in cleaned if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    cleaned = _DELIMITER_RE.sub("[delimiter-removed]", cleaned)
    cleaned = re.sub(r"</?(system|assistant|user)>", "[tag-removed]", cleaned, flags=re.IGNORECASE)
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n[... truncated for analysis ...]"
    return cleaned


def defang(value: Optional[str]) -> str:
    """Defang a URL/domain/IP so it cannot be clicked from a report."""
    if not value:
        return ""
    out = value.replace("http://", "hxxp://").replace("https://", "hxxps://")
    out = out.replace(".", "[.]")
    return out


def redact_secrets(text: str, secrets: Iterable[Optional[str]]) -> str:
    for secret in secrets:
        if secret and len(secret) >= 8:
            text = text.replace(secret, "[REDACTED]")
    return text
