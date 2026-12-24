"""MODULE 6 - attachment analysis.

Attachments are never executed and never extracted to disk. Archives are only
*inspected* in memory under strict entry-count, size, depth and path limits.
"""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import get_settings
from app.email_analysis.parser import ParsedAttachment
from app.utils.logging import get_logger
from app.utils.security import is_within_directory, safe_filename

logger = get_logger("email.attachments")

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".msi", ".msp", ".jar", ".app",
    ".bat", ".cmd", ".sys", ".drv", ".ocx", ".apk", ".elf", ".bin",
}
SCRIPT_EXTENSIONS = {
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".ps1", ".psm1", ".py", ".rb", ".pl",
    ".sh", ".hta", ".lnk", ".reg", ".chm", ".scf", ".inf", ".url",
}
MACRO_EXTENSIONS = {".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppam", ".xls", ".doc", ".ppt"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar", ".bz2", ".xz", ".iso", ".img", ".cab", ".ace"}
DOCUMENT_EXTENSIONS = {".pdf", ".docx", ".xlsx", ".pptx", ".rtf", ".odt", ".ods"}

# Magic-byte signatures checked without libmagic.
FILE_SIGNATURES: Tuple[Tuple[bytes, str], ...] = (
    (b"MZ", "dos/pe-executable"),
    (b"\x7fELF", "elf-executable"),
    (b"%PDF-", "pdf-document"),
    (b"PK\x03\x04", "zip-container (office/openxml/jar/apk)"),
    (b"PK\x05\x06", "zip-container (empty)"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2-compound (legacy office/msg)"),
    (b"Rar!\x1a\x07", "rar-archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z-archive"),
    (b"\x1f\x8b", "gzip-archive"),
    (b"BZh", "bzip2-archive"),
    (b"\xfd7zXZ\x00", "xz-archive"),
    (b"{\\rtf", "rtf-document"),
    (b"\x89PNG\r\n\x1a\n", "png-image"),
    (b"\xff\xd8\xff", "jpeg-image"),
    (b"GIF8", "gif-image"),
    (b"<!DOCTYPE html", "html-document"),
    (b"<html", "html-document"),
)

SIGNATURE_TO_EXPECTED_EXT = {
    "dos/pe-executable": EXECUTABLE_EXTENSIONS,
    "elf-executable": EXECUTABLE_EXTENSIONS,
    "pdf-document": {".pdf"},
    "rtf-document": {".rtf", ".doc"},
    "png-image": {".png"},
    "jpeg-image": {".jpg", ".jpeg"},
    "gif-image": {".gif"},
}

DOUBLE_EXT_HINTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".png", ".csv", ".htm", ".html"}


def _finding(rule_id: str, title: str, description: str, evidence: str, severity: str,
             weight: int, status: str = "confirmed") -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "category": "attachment",
        "title": title,
        "description": description,
        "evidence": evidence,
        "severity_hint": severity,
        "weight": weight,
        "evidence_status": status,
        "source_engine": "rules",
    }


def detect_signature(content: Optional[bytes]) -> Optional[str]:
    if not content:
        return None
    for magic, label in FILE_SIGNATURES:
        if content.startswith(magic):
            return label
    # libmagic, when the optional dependency is installed
    try:
        import magic  # type: ignore

        return f"libmagic:{magic.from_buffer(content[:2048], mime=True)}"
    except Exception:
        return None


def _detect_double_extension(filename: str) -> Optional[str]:
    parts = filename.lower().split(".")
    if len(parts) < 3:
        return None
    inner = "." + parts[-2]
    outer = "." + parts[-1]
    if inner in DOUBLE_EXT_HINTS and outer in (EXECUTABLE_EXTENSIONS | SCRIPT_EXTENSIONS | ARCHIVE_EXTENSIONS):
        return f"{inner}{outer}"
    return None


def inspect_archive(content: bytes, depth: int = 0) -> Dict[str, Any]:
    """Inspect a ZIP container in memory. Nothing is written to disk."""
    settings = get_settings()
    summary: Dict[str, Any] = {
        "readable": False,
        "entry_count": 0,
        "total_uncompressed_bytes": 0,
        "encrypted_entries": 0,
        "suspicious_entries": [],
        "entries": [],
        "limits_hit": [],
        "nested_archives": 0,
        "error": None,
    }
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            summary["readable"] = True
            infos = archive.infolist()
            summary["entry_count"] = len(infos)
            if len(infos) > settings.archive_max_entries:
                summary["limits_hit"].append(f"entry count {len(infos)} exceeds limit {settings.archive_max_entries}")
                infos = infos[: settings.archive_max_entries]
            for info in infos:
                name = info.filename
                uncompressed = info.file_size
                summary["total_uncompressed_bytes"] += uncompressed
                encrypted = bool(info.flag_bits & 0x1)
                if encrypted:
                    summary["encrypted_entries"] += 1
                entry_ext = Path(name).suffix.lower()
                reasons: List[str] = []
                if name.startswith("/") or ".." in Path(name).parts:
                    reasons.append("path traversal in entry name")
                if entry_ext in EXECUTABLE_EXTENSIONS:
                    reasons.append("executable entry")
                if entry_ext in SCRIPT_EXTENSIONS:
                    reasons.append("script entry")
                if entry_ext in MACRO_EXTENSIONS:
                    reasons.append("macro-capable document entry")
                if _detect_double_extension(name):
                    reasons.append("double extension")
                if entry_ext in ARCHIVE_EXTENSIONS:
                    summary["nested_archives"] += 1
                    if depth + 1 > settings.archive_max_depth:
                        reasons.append("nesting depth limit reached - not inspected further")
                ratio = (uncompressed / info.compress_size) if info.compress_size else 0
                if ratio > 200 and uncompressed > 1_000_000:
                    reasons.append(f"high compression ratio {ratio:.0f}:1 (possible zip bomb)")
                entry = {
                    "name": name[:255],
                    "size": uncompressed,
                    "compressed_size": info.compress_size,
                    "encrypted": encrypted,
                    "extension": entry_ext,
                    "reasons": reasons,
                }
                summary["entries"].append(entry)
                if reasons:
                    summary["suspicious_entries"].append(entry)
                if summary["total_uncompressed_bytes"] > settings.archive_max_uncompressed_bytes:
                    summary["limits_hit"].append("uncompressed size limit reached - inspection stopped")
                    break
    except zipfile.BadZipFile as exc:
        summary["error"] = f"Not a readable ZIP container: {exc}"
    except Exception as exc:  # pragma: no cover - defensive
        summary["error"] = f"Archive inspection failed: {exc}"
    return summary


def scan_with_yara(content: bytes, rules_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """OPTIONAL YARA scanning, enabled only when yara-python and rules exist."""
    try:
        import yara  # type: ignore
    except ImportError:
        return []
    rules_path = rules_dir or (get_settings().base_dir / "datasets" / "yara_rules")
    if not rules_path.exists():
        return []
    matches: List[Dict[str, Any]] = []
    for rule_file in sorted(rules_path.glob("*.yar")) + sorted(rules_path.glob("*.yara")):
        try:
            compiled = yara.compile(filepath=str(rule_file))
            for match in compiled.match(data=content, timeout=10):
                matches.append({"rule": match.rule, "namespace": match.namespace, "rule_file": rule_file.name})
        except Exception as exc:
            logger.warning("YARA scan failed for %s: %s", rule_file.name, exc)
    return matches


def analyze_attachment(attachment: ParsedAttachment, enable_yara: bool = False) -> Dict[str, Any]:
    """Analyse one attachment's metadata. The payload is never executed."""
    flags: List[str] = []
    findings: List[Dict[str, Any]] = []
    extension = attachment.extension or ""
    name = attachment.filename

    signature = detect_signature(attachment.content)

    double_ext = _detect_double_extension(name)
    if double_ext:
        flags.append("double_extension")
        findings.append(
            _finding(
                "ATT-001",
                "Attachment uses a double extension",
                "A double extension such as 'invoice.pdf.exe' hides the real file type from users whose "
                "mail client or file manager hides known extensions.",
                f"Filename: {name} (ends with {double_ext})",
                "Critical",
                22,
            )
        )

    if extension in EXECUTABLE_EXTENSIONS:
        flags.append("executable")
        findings.append(
            _finding(
                "ATT-002",
                "Executable file attached",
                "Executables delivered by email are a direct malware-delivery vector and are blocked by "
                "most mail gateways.",
                f"{name} ({extension})",
                "Critical",
                22,
            )
        )

    if extension in SCRIPT_EXTENSIONS:
        flags.append("script")
        findings.append(
            _finding(
                "ATT-003",
                "Script file attached",
                "Script attachments execute code through the Windows Script Host, PowerShell or a shell "
                "and are commonly used as malware droppers.",
                f"{name} ({extension})",
                "High",
                18,
            )
        )

    if extension in MACRO_EXTENSIONS:
        flags.append("macro_capable")
        findings.append(
            _finding(
                "ATT-004",
                "Macro-capable Office document attached",
                "This Office format can carry VBA macros. Whether macros are present has not been "
                "checked - the document was not opened.",
                f"{name} ({extension})",
                "High",
                14,
                status="suspicious",
            )
        )

    archive_summary: Optional[Dict[str, Any]] = None
    if extension in ARCHIVE_EXTENSIONS:
        flags.append("archive")
        if extension == ".zip" and attachment.content:
            archive_summary = inspect_archive(attachment.content)
            if archive_summary.get("encrypted_entries"):
                flags.append("password_protected_archive")
                findings.append(
                    _finding(
                        "ATT-005",
                        "Password-protected archive attached",
                        "Encrypted archives defeat gateway scanning. When the password is supplied in the "
                        "email body this is a well-known malware-delivery pattern.",
                        f"{archive_summary['encrypted_entries']} encrypted entries in {name}",
                        "High",
                        18,
                    )
                )
            for entry in archive_summary.get("suspicious_entries", [])[:5]:
                findings.append(
                    _finding(
                        "ATT-006",
                        "Suspicious file inside archive",
                        "A file inside the archive has characteristics associated with malware delivery. "
                        "The archive was inspected in memory only; nothing was extracted.",
                        f"{entry['name']} - {', '.join(entry['reasons'])}",
                        "High",
                        16,
                    )
                )
        else:
            findings.append(
                _finding(
                    "ATT-007",
                    f"Archive attachment ({extension}) not inspected",
                    "Only ZIP containers are inspected in memory. Other archive formats are recorded by "
                    "metadata only and should be detonated in a sandbox if required.",
                    f"{name} ({extension})",
                    "Medium",
                    8,
                    status="unverified",
                )
            )

    # Extension vs signature mismatch
    if signature and extension:
        expected = SIGNATURE_TO_EXPECTED_EXT.get(signature)
        if expected and extension not in expected:
            flags.append("signature_mismatch")
            findings.append(
                _finding(
                    "ATT-008",
                    "File signature does not match the file extension",
                    "The magic bytes identify a different file type than the extension claims, which is a "
                    "deliberate attempt to disguise the attachment.",
                    f"{name}: extension '{extension}' but signature indicates {signature}",
                    "Critical",
                    20,
                )
            )

    # Declared MIME vs signature
    declared = (attachment.declared_mime or "").lower()
    if signature == "dos/pe-executable" and declared.startswith(("image/", "text/", "application/pdf")):
        flags.append("mime_mismatch")
        findings.append(
            _finding(
                "ATT-009",
                "Declared MIME type conflicts with the real file type",
                "The MIME type advertised in the email does not match the actual content, a technique used "
                "to slip executables past simple filters.",
                f"{name}: Content-Type '{declared}' but signature indicates {signature}",
                "Critical",
                20,
            )
        )

    if attachment.size_bytes == 0:
        flags.append("empty")

    yara_matches: List[Dict[str, Any]] = []
    if enable_yara and attachment.content:
        yara_matches = scan_with_yara(attachment.content)
        for match in yara_matches:
            findings.append(
                _finding(
                    "ATT-010",
                    f"YARA rule matched: {match['rule']}",
                    "A local YARA rule matched the attachment content.",
                    f"{name} matched rule '{match['rule']}' from {match['rule_file']}",
                    "High",
                    18,
                )
            )

    record = {
        "filename": name,
        "safe_filename": attachment.safe_filename,
        "extension": extension,
        "declared_mime": attachment.declared_mime,
        "detected_signature": signature,
        "size_bytes": attachment.size_bytes,
        "sha256": attachment.sha256,
        "md5": attachment.md5,
        "risk_flags": flags,
        "archive_summary": archive_summary,
        "yara_matches": yara_matches,
    }
    return {"record": record, "findings": findings}


def analyze_attachments(attachments: List[ParsedAttachment], enable_yara: bool = False) -> Dict[str, Any]:
    records: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    for attachment in attachments:
        result = analyze_attachment(attachment, enable_yara=enable_yara)
        records.append(result["record"])
        findings.extend(result["findings"])
    return {
        "records": records,
        "findings": findings,
        "observations": {
            "attachment_count": len(attachments),
            "total_bytes": sum(a.size_bytes for a in attachments),
            "flagged_count": sum(1 for r in records if r["risk_flags"]),
        },
    }


def persist_attachment_metadata(email_id: str, records: List[Dict[str, Any]]) -> Optional[str]:
    """Write attachment *metadata* (never the payload) to the metadata store."""
    settings = get_settings()
    settings.attachment_meta_dir.mkdir(parents=True, exist_ok=True)
    target = settings.attachment_meta_dir / f"{safe_filename(email_id)}.json"
    if not is_within_directory(settings.attachment_meta_dir, target):
        logger.error("Refusing to write attachment metadata outside the storage directory")
        return None
    payload = {"email_id": email_id, "attachments": records}
    target.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return str(target)
