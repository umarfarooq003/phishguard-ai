"""MODULE 15 - CSV exports (IOCs, findings, ATT&CK mappings)."""
from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any, Dict, List

from app.config import get_settings
from app.utils.logging import get_logger
from app.utils.security import is_within_directory, safe_filename
from app.utils.timestamps import utc_now

logger = get_logger("reporting.csv")

IOC_COLUMNS = ["type", "value", "defanged_value", "source_location", "confidence",
               "public_routable", "related_findings", "first_observed"]
FINDING_COLUMNS = ["finding_ref", "rule_id", "category", "title", "severity_hint", "weight",
                   "evidence_status", "source_engine", "evidence"]
MITRE_COLUMNS = ["technique_id", "technique_name", "tactic", "confidence", "supporting_findings", "explanation"]


def _rows_to_csv(columns: List[str], rows: List[Dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for row in rows:
        flattened = {
            key: (", ".join(str(v) for v in value) if isinstance(value, (list, tuple)) else value)
            for key, value in row.items()
        }
        writer.writerow(flattened)
    return buffer.getvalue()


def iocs_to_csv(payload: Dict[str, Any]) -> str:
    return _rows_to_csv(IOC_COLUMNS, payload.get("iocs", []))


def findings_to_csv(payload: Dict[str, Any]) -> str:
    return _rows_to_csv(FINDING_COLUMNS, payload.get("detection", {}).get("findings", []))


def mitre_to_csv(payload: Dict[str, Any]) -> str:
    return _rows_to_csv(MITRE_COLUMNS, payload.get("mitre_attack", []))


def build_combined_csv(payload: Dict[str, Any]) -> str:
    """A single CSV with each section introduced by a header row."""
    sections = [
        ("INDICATORS OF COMPROMISE", iocs_to_csv(payload)),
        ("FINDINGS", findings_to_csv(payload)),
        ("MITRE ATT&CK MAPPINGS", mitre_to_csv(payload)),
    ]
    email = payload.get("email", {})
    quote = '"'
    subject = str(email.get("subject") or "").replace(quote, quote * 2)
    case_id = payload.get("report", {}).get("case_id")
    generated_at = payload.get("report", {}).get("generated_at")
    header = "\n".join(
        [
            "# PhishGuard AI export",
            f"# case_id,{case_id}",
            f"# email_sha256,{email.get('sha256')}",
            f"# subject,{quote}{subject}{quote}",
            f"# generated_at,{generated_at}",
            "# note,URLs and domains are defanged. Re-fang only inside an isolated analysis environment.",
            "",
            "",
        ]
    )
    body = "\n".join(f"## {title}\n{content}" for title, content in sections)
    return header + body


def write_csv_report(payload: Dict[str, Any], filename_hint: str = "report") -> Path:
    settings = get_settings()
    settings.report_dir.mkdir(parents=True, exist_ok=True)
    name = safe_filename(f"{filename_hint}_{utc_now().strftime('%Y%m%dT%H%M%S')}.csv")
    target = settings.report_dir / name
    if not is_within_directory(settings.report_dir, target):
        raise ValueError("Refused to write a report outside the report directory.")
    target.write_text(build_combined_csv(payload), encoding="utf-8")
    logger.info("wrote CSV report %s", target)
    return target
