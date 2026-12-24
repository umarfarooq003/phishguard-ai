"""MODULE 1 - email upload parsing.

Attachments are never executed and URLs are never fetched here; only metadata
and text content are extracted.
"""
from __future__ import annotations

import email
import re
from dataclasses import dataclass, field
from email import policy
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.utils.logging import get_logger
from app.utils.security import md5_bytes, safe_filename, sha256_bytes
from app.utils.timestamps import parse_email_date

logger = get_logger("email.parser")

MAX_BODY_CHARS = 200_000


@dataclass
class ParsedAttachment:
    filename: str
    safe_filename: str
    extension: str
    declared_mime: Optional[str]
    size_bytes: int
    sha256: Optional[str]
    md5: Optional[str]
    content: Optional[bytes] = field(default=None, repr=False)

    def to_metadata(self) -> Dict[str, Any]:
        return {
            "filename": self.filename,
            "safe_filename": self.safe_filename,
            "extension": self.extension,
            "declared_mime": self.declared_mime,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "md5": self.md5,
        }


@dataclass
class ParsedEmail:
    raw_sha256: str
    raw_md5: str
    raw_size: int
    message_id: Optional[str] = None
    subject: Optional[str] = None
    from_display_name: Optional[str] = None
    from_address: Optional[str] = None
    reply_to: Optional[str] = None
    return_path: Optional[str] = None
    to_addresses: List[str] = field(default_factory=list)
    cc_addresses: List[str] = field(default_factory=list)
    bcc_addresses: List[str] = field(default_factory=list)
    date_header: Optional[str] = None
    date_parsed: Optional[Any] = None
    mime_type: Optional[str] = None
    body_text: str = ""
    body_html: str = ""
    headers: List[Tuple[str, str]] = field(default_factory=list)
    attachments: List[ParsedAttachment] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def from_domain(self) -> Optional[str]:
        return address_domain(self.from_address)

    @property
    def reply_to_domain(self) -> Optional[str]:
        return address_domain(self.reply_to)

    @property
    def has_html_body(self) -> bool:
        return bool(self.body_html.strip())

    def header_value(self, name: str) -> Optional[str]:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return None

    def header_values(self, name: str) -> List[str]:
        lowered = name.lower()
        return [value for key, value in self.headers if key.lower() == lowered]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sha256": self.raw_sha256,
            "md5": self.raw_md5,
            "size_bytes": self.raw_size,
            "message_id": self.message_id,
            "subject": self.subject,
            "from_display_name": self.from_display_name,
            "from_address": self.from_address,
            "from_domain": self.from_domain,
            "reply_to": self.reply_to,
            "return_path": self.return_path,
            "to": self.to_addresses,
            "cc": self.cc_addresses,
            "bcc": self.bcc_addresses,
            "date": self.date_header,
            "mime_type": self.mime_type,
            "has_html_body": self.has_html_body,
            "attachment_count": len(self.attachments),
            "attachments": [a.to_metadata() for a in self.attachments],
            "warnings": self.warnings,
        }


def address_domain(address: Optional[str]) -> Optional[str]:
    if not address or "@" not in address:
        return None
    domain = address.rsplit("@", 1)[1].strip().strip(">").strip().rstrip(".").lower()
    return domain or None


def decode_mime_words(value: Optional[str]) -> Optional[str]:
    """Decode RFC 2047 encoded header values, tolerating malformed input."""
    if value is None:
        return None
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        try:
            return value.encode("ascii", "ignore").decode("ascii", "ignore")
        except Exception:
            return value


def _collect_addresses(message: EmailMessage, header: str) -> List[str]:
    raw_values = message.get_all(header, [])
    if not raw_values:
        return []
    addresses: List[str] = []
    for _, addr in getaddresses([str(v) for v in raw_values]):
        addr = (addr or "").strip()
        if addr and addr not in addresses:
            addresses.append(addr)
    return addresses


def _decode_payload(part: EmailMessage) -> str:
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        return ""
    if payload is None:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except (LookupError, UnicodeDecodeError):
        return payload.decode("utf-8", errors="replace")


def _is_attachment(part: EmailMessage) -> bool:
    disposition = (part.get_content_disposition() or "").lower()
    if disposition == "attachment":
        return True
    if disposition == "inline" and part.get_filename():
        return True
    # Untyped parts carrying a filename are treated as attachments.
    return bool(part.get_filename())


def parse_email_bytes(raw: bytes, source_name: str = "uploaded.eml") -> ParsedEmail:
    """Parse raw RFC 822 bytes into a :class:`ParsedEmail`.

    Malformed input never raises: problems are recorded in ``warnings``.
    """
    parsed = ParsedEmail(
        raw_sha256=sha256_bytes(raw),
        raw_md5=md5_bytes(raw),
        raw_size=len(raw),
    )

    try:
        message: EmailMessage = email.message_from_bytes(raw, policy=policy.compat32)
    except Exception as exc:  # pragma: no cover - defensive
        parsed.warnings.append(f"Email could not be parsed as RFC 822: {exc}")
        return parsed

    try:
        parsed.headers = [(k, decode_mime_words(str(v)) or "") for k, v in message.items()]
    except Exception as exc:
        parsed.warnings.append(f"Header enumeration failed: {exc}")

    if not parsed.headers:
        parsed.warnings.append("No headers were found in the uploaded file.")

    parsed.subject = decode_mime_words(message.get("Subject"))
    parsed.message_id = (message.get("Message-ID") or "").strip() or None
    parsed.date_header = (message.get("Date") or "").strip() or None
    parsed.date_parsed = parse_email_date(parsed.date_header)
    if parsed.date_header and parsed.date_parsed is None:
        parsed.warnings.append("Date header present but could not be parsed.")

    raw_from = decode_mime_words(message.get("From")) or ""
    display_name, from_address = parseaddr(raw_from)
    parsed.from_display_name = (display_name or "").strip() or None
    parsed.from_address = (from_address or "").strip().lower() or None
    if not parsed.from_address:
        parsed.warnings.append("From header is missing or contains no address.")

    reply_to_raw = decode_mime_words(message.get("Reply-To")) or ""
    parsed.reply_to = (parseaddr(reply_to_raw)[1] or "").strip().lower() or None

    return_path_raw = message.get("Return-Path") or ""
    parsed.return_path = (parseaddr(str(return_path_raw))[1] or "").strip().lower() or None

    parsed.to_addresses = _collect_addresses(message, "To")
    parsed.cc_addresses = _collect_addresses(message, "Cc")
    parsed.bcc_addresses = _collect_addresses(message, "Bcc")
    parsed.mime_type = message.get_content_type()

    text_chunks: List[str] = []
    html_chunks: List[str] = []

    if message.is_multipart():
        for part in message.walk():
            if part.is_multipart():
                continue
            content_type = (part.get_content_type() or "").lower()
            if _is_attachment(part):
                parsed.attachments.append(_build_attachment(part, parsed))
                continue
            if content_type == "text/plain":
                text_chunks.append(_decode_payload(part))
            elif content_type == "text/html":
                html_chunks.append(_decode_payload(part))
    else:
        content_type = (message.get_content_type() or "").lower()
        body = _decode_payload(message)
        if content_type == "text/html":
            html_chunks.append(body)
        else:
            text_chunks.append(body)

    parsed.body_text = "\n".join(c for c in text_chunks if c)[:MAX_BODY_CHARS]
    parsed.body_html = "\n".join(c for c in html_chunks if c)[:MAX_BODY_CHARS]

    if not parsed.body_text and not parsed.body_html:
        parsed.warnings.append("No readable body content was extracted.")

    logger.info(
        "parsed email sha256=%s attachments=%d text=%d html=%d",
        parsed.raw_sha256[:12], len(parsed.attachments), len(parsed.body_text), len(parsed.body_html),
    )
    return parsed


def _build_attachment(part: EmailMessage, parsed: ParsedEmail) -> ParsedAttachment:
    raw_name = decode_mime_words(part.get_filename()) or "unnamed_attachment"
    try:
        content = part.get_payload(decode=True) or b""
    except Exception as exc:
        parsed.warnings.append(f"Attachment '{raw_name}' payload could not be decoded: {exc}")
        content = b""
    safe = safe_filename(raw_name)
    extension = Path(raw_name).suffix.lower()
    return ParsedAttachment(
        filename=raw_name,
        safe_filename=safe,
        extension=extension,
        declared_mime=(part.get_content_type() or "").lower() or None,
        size_bytes=len(content),
        sha256=sha256_bytes(content) if content else None,
        md5=md5_bytes(content) if content else None,
        content=content or None,
    )


def parse_email_file(path: Path) -> ParsedEmail:
    data = Path(path).read_bytes()
    return parse_email_bytes(data, source_name=Path(path).name)


def parse_msg_bytes(raw: bytes, source_name: str = "uploaded.msg") -> ParsedEmail:
    """Optional Outlook .msg support via extract-msg, when installed."""
    try:
        import extract_msg  # type: ignore
    except ImportError:
        parsed = ParsedEmail(raw_sha256=sha256_bytes(raw), raw_md5=md5_bytes(raw), raw_size=len(raw))
        parsed.warnings.append(
            "This is an Outlook .msg file. Install the optional 'extract-msg' package to parse it, "
            "or export the message as .eml."
        )
        return parsed

    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".msg", delete=True) as handle:
        handle.write(raw)
        handle.flush()
        msg = extract_msg.Message(handle.name)
        rebuilt = EmailMessage()
        rebuilt["From"] = msg.sender or ""
        rebuilt["To"] = msg.to or ""
        rebuilt["Cc"] = msg.cc or ""
        rebuilt["Subject"] = msg.subject or ""
        rebuilt["Date"] = msg.date.strftime("%a, %d %b %Y %H:%M:%S %z") if getattr(msg, "date", None) else ""
        rebuilt["Message-ID"] = getattr(msg, "messageId", "") or ""
        rebuilt.set_content(msg.body or "")
        parsed = parse_email_bytes(rebuilt.as_bytes(), source_name=source_name)
        parsed.raw_sha256 = sha256_bytes(raw)
        parsed.raw_md5 = md5_bytes(raw)
        parsed.raw_size = len(raw)
        parsed.warnings.append("Parsed from .msg via extract-msg; original transport headers are unavailable.")
        return parsed
