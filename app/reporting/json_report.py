"""MODULE 15 - the canonical report payload, shared by the PDF/JSON/CSV writers."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import repository as repo
from app.database.models import Email, Investigation
from app.detection import ml_classifier
from app.reporting.recommendations import build_recommendations
from app.utils.logging import get_logger
from app.utils.security import is_within_directory, safe_filename, sha256_file
from app.utils.timestamps import iso, utc_now, utc_now_iso

logger = get_logger("reporting.json")

REPORT_SCHEMA_VERSION = "1.0"

EVIDENCE_LEGEND = {
    "confirmed": "Directly observable in the message or its headers.",
    "suspicious": "Pattern-based indicator that needs corroboration.",
    "unverified": "Information was missing; recorded as a gap, not as proof.",
    "ai_generated": "Produced by an AI/rule-based agent as a hypothesis, not as evidence.",
}


def build_report_payload(session: Session, email: Email,
                         investigation: Optional[Investigation] = None) -> Dict[str, Any]:
    """Assemble every section the incident report requires."""
    record = repo.get_email(session, email.id)
    assessment = repo.latest_risk_assessment(session, record.id)
    ai_record = repo.latest_ai_investigation(session, record.id)
    ti_rows = repo.list_threat_intel(session, email_id=record.id)
    metadata = ml_classifier.load_metadata()

    findings = sorted(record.findings, key=lambda f: f.finding_ref)
    finding_rows = [
        {
            "finding_ref": f.finding_ref,
            "rule_id": f.rule_id,
            "category": f.category,
            "title": f.title,
            "description": f.description,
            "evidence": f.evidence,
            "severity_hint": f.severity_hint,
            "weight": f.weight,
            "evidence_status": f.evidence_status,
            "source_engine": f.source_engine,
        }
        for f in findings
    ]
    risk_section = (
        {
            "risk_score": assessment.risk_score,
            "severity": assessment.severity,
            "confidence": assessment.confidence,
            "confidence_value": assessment.confidence_value,
            "verdict": assessment.verdict,
            "breakdown": assessment.breakdown or [],
            "limitations": assessment.limitations or [],
            "assessed_at": iso(assessment.created_at),
        }
        if assessment
        else {"risk_score": None, "severity": "Not assessed", "confidence": "Very Low",
              "verdict": "Undetermined", "breakdown": [], "limitations": ["The email has not been analysed."]}
    )

    recommendations = build_recommendations(
        {"severity": risk_section["severity"], "confidence": risk_section["confidence"]},
        finding_rows,
        analyst_verdict=investigation.analyst_verdict if investigation else None,
    )

    payload: Dict[str, Any] = {
        "report": {
            "title": "PhishGuard AI - Phishing Email Investigation Report",
            "schema_version": REPORT_SCHEMA_VERSION,
            "generated_at": utc_now_iso(),
            "generated_by": "PhishGuard AI",
            "case_id": investigation.case_id if investigation else None,
            "investigation_date": iso(investigation.created_at) if investigation else iso(record.created_at),
            "classification": "Internal use - contains indicators from a suspicious email",
        },
        "case": (
            {
                "case_id": investigation.case_id,
                "title": investigation.title,
                "description": investigation.description,
                "priority": investigation.priority,
                "status": investigation.status,
                "analyst": investigation.analyst,
                "analyst_verdict": investigation.analyst_verdict,
                "analyst_verdict_reason": investigation.analyst_verdict_reason,
                "opened_at": iso(investigation.created_at),
                "closed_at": iso(investigation.closed_at),
                "notes": [
                    {"author": n.author, "type": n.note_type, "note": n.note, "at": iso(n.created_at)}
                    for n in investigation.notes
                ],
            }
            if investigation
            else None
        ),
        "email": {
            "email_id": record.id,
            "subject": record.subject,
            "sender": record.from_address,
            "sender_display_name": record.from_display_name,
            "sender_domain": record.from_domain,
            "recipients": record.to_addresses or [],
            "cc": record.cc_addresses or [],
            "reply_to": record.reply_to,
            "return_path": record.return_path,
            "date": record.date_header,
            "message_id": record.message_id,
            "mime_type": record.mime_type,
            "sha256": record.sha256,
            "md5": record.md5,
            "file_size_bytes": record.file_size,
            "original_filename": record.original_filename,
            "uploaded_at": iso(record.created_at),
            "analysis_status": record.analysis_status,
            "parse_warnings": record.parse_warnings or [],
        },
        "header_analysis": {
            "headers_captured": len(record.headers),
            "key_headers": {
                h.name: h.value[:500]
                for h in record.headers
                if h.name.lower() in (
                    "from", "reply-to", "return-path", "message-id", "authentication-results",
                    "received-spf", "x-originating-ip", "mime-version", "content-type", "date", "x-mailer",
                )
            },
            "received_hops": [h.value[:400] for h in record.headers if h.name.lower() == "received"],
            "findings": [f for f in finding_rows if f["category"] in ("header", "sender")],
        },
        "authentication_analysis": {
            "method": "Parsed from Authentication-Results / Received-SPF headers",
            "cryptographic_verification_performed": False,
            "findings": [f for f in finding_rows if f["category"] == "authentication"],
            "note": (
                "SPF/DKIM/DMARC verdicts were recorded by the receiving mail infrastructure. PhishGuard AI "
                "did not perform cryptographic DKIM verification or re-evaluate SPF for the connecting IP."
            ),
        },
        "url_analysis": {
            "url_count": len(record.urls),
            "urls": [
                {
                    "defanged_url": u.defanged_url,
                    "registered_domain": u.registered_domain,
                    "source_location": u.source_location,
                    "anchor_text": u.anchor_text,
                    "risk_points": u.risk_points,
                    "indicators": [i.get("label") for i in (u.risk_indicators or [])],
                }
                for u in record.urls
            ],
            "findings": [f for f in finding_rows if f["category"] in ("url", "domain")],
        },
        "attachment_analysis": {
            "attachment_count": len(record.attachments),
            "attachments": [
                {
                    "filename": a.filename,
                    "extension": a.extension,
                    "declared_mime": a.declared_mime,
                    "detected_signature": a.detected_signature,
                    "size_bytes": a.size_bytes,
                    "sha256": a.sha256,
                    "md5": a.md5,
                    "risk_flags": a.risk_flags or [],
                    "archive_summary": a.archive_summary,
                    "yara_matches": a.yara_matches or [],
                }
                for a in record.attachments
            ],
            "note": "Attachments were analysed by metadata only. Nothing was executed or extracted to disk.",
            "findings": [f for f in finding_rows if f["category"] == "attachment"],
        },
        "iocs": [
            {
                "type": i.ioc_type,
                "value": i.value,
                "defanged_value": i.defanged_value,
                "source_location": i.source_location,
                "confidence": i.confidence,
                "public_routable": i.is_public_routable,
                "related_findings": i.related_findings or [],
                "first_observed": iso(i.first_observed),
            }
            for i in record.iocs
        ],
        "threat_intelligence": {
            "lookups_performed": len(ti_rows),
            "results": [
                {
                    "source": r.source,
                    "indicator": r.indicator,
                    "indicator_type": r.indicator_type,
                    "status": r.status,
                    "verdict": r.verdict,
                    "score": r.score,
                    "looked_up_at": iso(r.looked_up_at),
                    "attribution": (r.raw_summary or {}).get("attribution"),
                    "error": r.error,
                }
                for r in ti_rows
            ],
            "note": (
                "No external lookup is performed without explicit analyst consent, and neither email bodies "
                "nor attachment files are ever submitted to third parties."
                if not ti_rows
                else "Indicator values only were submitted; no email content or attachment file was uploaded."
            ),
        },
        "detection": {
            "findings": finding_rows,
            "finding_count": len(finding_rows),
            "by_status": {
                status: sum(1 for f in finding_rows if f["evidence_status"] == status)
                for status in ("confirmed", "suspicious", "unverified")
            },
            "machine_learning": {
                "probability": assessment.ml_probability if assessment else None,
                "label": assessment.ml_label if assessment else None,
                "model_version": assessment.ml_model_version if assessment else None,
                "model_status": (metadata or {}).get("status"),
                "model_metrics": (metadata or {}).get("metrics"),
                "model_disclaimer": (metadata or {}).get("disclaimer"),
            },
        },
        "risk_assessment": risk_section,
        "mitre_attack": [
            {
                "technique_id": m.technique_id,
                "technique_name": m.technique_name,
                "tactic": m.tactic,
                "explanation": m.explanation,
                "supporting_findings": m.supporting_findings or [],
                "confidence": m.confidence,
                "dataset_version": m.dataset_version,
            }
            for m in record.mitre_mappings
        ],
        "ai_investigation": (
            {
                "engine": ai_record.engine,
                "model_name": ai_record.model_name,
                "consent_granted": ai_record.consent_granted,
                "summary": ai_record.summary,
                "hypotheses": ai_record.hypotheses or [],
                "recommendations": ai_record.recommendations or [],
                "suggested_severity": ai_record.suggested_severity,
                "prompt_injection_detected": ai_record.prompt_injection_detected,
                "prompt_injection_details": ai_record.prompt_injection_details or [],
                "agent_outputs": ai_record.agent_outputs or [],
                "generated_at": iso(ai_record.created_at),
                "note": "AI output is interpretation of locally-produced evidence, labelled as hypotheses.",
            }
            if ai_record
            else {"engine": None, "note": "No AI investigation has been run for this email."}
        ),
        "analyst_findings": (
            {
                "verdict": investigation.analyst_verdict,
                "reason": investigation.analyst_verdict_reason,
                "notes": [
                    {"author": n.author, "type": n.note_type, "note": n.note, "at": iso(n.created_at)}
                    for n in investigation.notes
                ],
            }
            if investigation
            else {"verdict": None, "reason": None, "notes": []}
        ),
        "recommended_response": recommendations,
        "evidence_legend": EVIDENCE_LEGEND,
        "limitations": sorted(
            set(
                (risk_section.get("limitations") or [])
                + [
                    "Authentication results were parsed from headers, not cryptographically verified.",
                    "Attachments were not executed or detonated; behaviour is unknown.",
                    "URLs were not visited unless an analyst explicitly requested redirect analysis.",
                    "The ML component is a demonstration model trained on synthetic data.",
                    "Absence of an indicator is not evidence that the email is safe.",
                ]
            )
        ),
        "conclusion": _build_conclusion(risk_section, finding_rows, investigation),
    }
    return payload


def _build_conclusion(risk: Dict[str, Any], findings: List[Dict[str, Any]],
                      investigation: Optional[Investigation]) -> Dict[str, Any]:
    confirmed = sum(1 for f in findings if f["evidence_status"] == "confirmed")
    statement = (
        f"The automated assessment returned a risk score of {risk.get('risk_score')}/100 "
        f"({risk.get('severity')}) with {risk.get('confidence')} confidence, based on {len(findings)} "
        f"indicator(s) of which {confirmed} rest on directly observable evidence. "
        f"The working verdict is '{risk.get('verdict')}'."
    )
    if investigation and investigation.analyst_verdict:
        statement += (
            f" The analyst recorded a final verdict of '{investigation.analyst_verdict}'"
            + (f": {investigation.analyst_verdict_reason}" if investigation.analyst_verdict_reason else ".")
        )
    else:
        statement += " No analyst verdict has been recorded yet; the incident decision remains open."
    return {
        "statement": statement,
        "decision_owner": "SOC analyst (human)",
        "automated_actions_taken": "None. PhishGuard AI performs analysis only.",
    }


def write_json_report(payload: Dict[str, Any], filename_hint: str = "report") -> Path:
    settings = get_settings()
    settings.report_dir.mkdir(parents=True, exist_ok=True)
    name = safe_filename(f"{filename_hint}_{utc_now().strftime('%Y%m%dT%H%M%S')}.json")
    target = settings.report_dir / name
    if not is_within_directory(settings.report_dir, target):
        raise ValueError("Refused to write a report outside the report directory.")
    target.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    logger.info("wrote JSON report %s", target)
    return target


def file_digest(path: Path) -> str:
    return sha256_file(path)
