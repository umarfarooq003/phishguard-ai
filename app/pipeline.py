"""Investigation pipeline: upload -> parse -> analyse -> score -> map -> persist.

This module is the single orchestration point used by the API, the dashboard and
the tests, so every entry point behaves identically.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.ai import graph as ai_graph
from app.config import get_settings
from app.database import repository as repo
from app.database.models import Email
from app.detection import ml_classifier
from app.detection.phishing_rules import analyze_content, assign_finding_refs
from app.detection.risk_scoring import score_findings
from app.email_analysis.attachment_analyzer import analyze_attachments, persist_attachment_metadata
from app.email_analysis.authentication_analyzer import analyze_authentication
from app.email_analysis.header_analyzer import analyze_headers
from app.email_analysis.html_analyzer import analyze_html
from app.email_analysis.parser import ParsedEmail, parse_email_bytes, parse_msg_bytes
from app.email_analysis.sender_analyzer import analyze_sender
from app.ioc.correlator import build_campaign_findings, correlate_with_history, correlate_within_email
from app.ioc.extractor import extract_iocs
from app.mitre.attack_mapping import map_findings_to_attack
from app.reporting.recommendations import build_recommendations
from app.threat_intel.enrichment import enrich_iocs
from app.url_analysis.url_analyzer import analyze_urls
from app.url_analysis.url_extractor import extract_all_urls
from app.utils.logging import get_logger
from app.utils.security import is_within_directory, safe_filename, sha256_bytes
from app.utils.timestamps import utc_now
from app.utils.validators import validate_upload

logger = get_logger("pipeline")


class UploadRejected(Exception):
    """Raised when an uploaded file fails validation."""


# --------------------------------------------------------------------------- #
# Upload
# --------------------------------------------------------------------------- #
def store_upload(session: Session, filename: str, content: bytes, actor: str = "analyst") -> Dict[str, Any]:
    """Validate, store and parse an uploaded email. Returns the created record."""
    settings = get_settings()
    ok, error = validate_upload(filename, content, settings.max_upload_bytes, settings.allowed_upload_suffixes)
    if not ok:
        repo.write_audit(session, "email.upload", actor=actor, entity_type="email", outcome="rejected",
                         detail={"filename": filename, "reason": error, "size": len(content)})
        raise UploadRejected(error or "Upload rejected.")

    digest = sha256_bytes(content)
    existing = repo.find_email_by_sha256(session, digest)
    if existing is not None:
        repo.write_audit(session, "email.upload", actor=actor, entity_type="email", entity_id=existing.id,
                         outcome="duplicate", detail={"filename": filename, "sha256": digest})
        return {"email": existing, "duplicate": True, "parsed": None}

    suffix = Path(filename).suffix.lower()
    if suffix == ".msg":
        parsed = parse_msg_bytes(content, filename)
    else:
        parsed = parse_email_bytes(content, filename)

    stored_name = f"{digest[:16]}_{safe_filename(filename)}"
    target = settings.upload_dir / stored_name
    if not is_within_directory(settings.upload_dir, target):
        raise UploadRejected("Refused to write the upload outside the storage directory.")
    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)  # original preserved verbatim for evidence

    email = repo.create_email(
        session,
        original_filename=filename,
        stored_filename=stored_name,
        stored_path=str(target),
        file_size=len(content),
        sha256=digest,
        md5=parsed.raw_md5,
        message_id=parsed.message_id,
        subject=parsed.subject,
        from_display_name=parsed.from_display_name,
        from_address=parsed.from_address,
        from_domain=parsed.from_domain,
        reply_to=parsed.reply_to,
        return_path=parsed.return_path,
        to_addresses=parsed.to_addresses,
        cc_addresses=parsed.cc_addresses,
        bcc_addresses=parsed.bcc_addresses,
        date_header=parsed.date_header,
        date_parsed=parsed.date_parsed,
        mime_type=parsed.mime_type,
        has_html_body=parsed.has_html_body,
        body_text=parsed.body_text,
        body_html=parsed.body_html,
        parse_warnings=parsed.warnings,
        analysis_status="Pending",
    )
    repo.store_headers(session, email, parsed.headers)
    repo.write_audit(session, "email.upload", actor=actor, entity_type="email", entity_id=email.id,
                     detail={"filename": filename, "sha256": digest, "size": len(content),
                             "attachments": len(parsed.attachments)})
    logger.info("stored upload %s as %s", filename, email.id)
    return {"email": email, "duplicate": False, "parsed": parsed}


def load_parsed(email: Email) -> ParsedEmail:
    """Re-parse the preserved original file for analysis."""
    path = Path(email.stored_path)
    if path.exists():
        return parse_email_bytes(path.read_bytes(), email.original_filename)
    # Fall back to the stored body if the original file is gone.
    parsed = ParsedEmail(raw_sha256=email.sha256, raw_md5=email.md5 or "", raw_size=email.file_size or 0)
    parsed.subject = email.subject
    parsed.from_address = email.from_address
    parsed.from_display_name = email.from_display_name
    parsed.reply_to = email.reply_to
    parsed.return_path = email.return_path
    parsed.body_text = email.body_text or ""
    parsed.body_html = email.body_html or ""
    parsed.headers = [(h.name, h.value) for h in email.headers]
    parsed.warnings.append("Original file was unavailable; analysis used the stored parsed content.")
    return parsed


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #
def analyze_email(session: Session, email: Email, *, enable_yara: bool = False,
                  actor: str = "analyst") -> Dict[str, Any]:
    """Run the full offline analysis chain for one email and persist the results."""
    parsed = load_parsed(email)
    repo.replace_analysis_artifacts(session, email.id)

    html_result = analyze_html(parsed.body_html, parsed.body_text)
    header_result = analyze_headers(parsed)
    sender_result = analyze_sender(parsed)
    auth_result = analyze_authentication(parsed)
    attachment_result = analyze_attachments(parsed.attachments, enable_yara=enable_yara)
    url_records = extract_all_urls(parsed.body_text, parsed.body_html)
    url_result = analyze_urls(url_records)
    content_result = analyze_content(parsed, html_result.get("text"))

    findings: List[Dict[str, Any]] = []
    for result in (header_result, sender_result, auth_result, attachment_result, url_result,
                   content_result, html_result):
        findings.extend(result.get("findings", []))
    findings = assign_finding_refs(findings)

    # --- persistence of artefacts ---
    repo.add_urls(
        session, email.id,
        [
            {
                "url": a["url"][:2000],
                "defanged_url": a.get("defanged_url"),
                "scheme": a.get("scheme"),
                "domain": a.get("domain"),
                "registered_domain": a.get("registered_domain"),
                "subdomain": a.get("subdomain"),
                "path": a.get("path"),
                "port": a.get("port"),
                "source_location": a.get("source_location", "body_text"),
                "anchor_text": (a.get("anchor_text") or None),
                "risk_indicators": a.get("risk_indicators", []),
                "risk_points": a.get("risk_points", 0),
            }
            for a in url_result["analyses"]
        ],
    )
    metadata_path = persist_attachment_metadata(email.id, attachment_result["records"])
    repo.add_attachments(
        session, email.id,
        [{**record, "metadata_path": metadata_path} for record in attachment_result["records"]],
    )

    iocs = extract_iocs(
        parsed,
        url_analyses=url_result["analyses"],
        attachment_records=attachment_result["records"],
        header_observations=header_result["observations"],
    )
    correlation = correlate_within_email(iocs, findings)
    history_matches = correlate_with_history(session, iocs, current_email_id=email.id)
    campaign_findings = assign_finding_refs(findings + build_campaign_findings(history_matches))[len(findings):]
    findings.extend(campaign_findings)
    repo.add_iocs(session, email.id, iocs)

    # --- ML ---
    prediction = ml_classifier.predict(
        parsed,
        url_analyses=url_result["analyses"],
        html_form_count=int(html_result["observations"].get("form_count", 0)),
        html_text=html_result.get("text"),
    )

    auth_summary = auth_result["observations"]["summary"]
    authentication_available = not (
        auth_summary["spf"] == "unknown" and auth_summary["dkim"] == "unknown" and auth_summary["dmarc"] == "unknown"
    )

    risk = score_findings(
        findings,
        ml_probability=prediction.probability,
        ml_label=prediction.label,
        ml_model_version=prediction.model_version,
        authentication_available=authentication_available,
        threat_intel_available=False,
        data_gaps=parsed.warnings,
    )

    repo.add_findings(
        session, email.id,
        [
            {
                "finding_ref": f["finding_ref"],
                "category": f.get("category", "other"),
                "rule_id": f.get("rule_id"),
                "title": f.get("title", "")[:255],
                "description": f.get("description"),
                "evidence": str(f.get("evidence"))[:4000],
                "severity_hint": f.get("severity_hint", "Low"),
                "weight": int(f.get("weight", 0)),
                "evidence_status": f.get("evidence_status", "suspicious"),
                "source_engine": f.get("source_engine", "rules"),
            }
            for f in findings
        ],
    )
    mappings = map_findings_to_attack(findings)
    repo.add_mitre_mappings(
        session, email.id,
        [
            {
                "technique_id": m["technique_id"],
                "technique_name": m["technique_name"],
                "tactic": m["tactic"],
                "explanation": m["explanation"],
                "supporting_findings": m["supporting_findings"],
                "confidence": m["confidence"],
                "dataset_version": m.get("dataset_version"),
            }
            for m in mappings
        ],
    )
    assessment = repo.add_risk_assessment(
        session, email.id,
        {
            "risk_score": risk["risk_score"],
            "severity": risk["severity"],
            "confidence": risk["confidence"],
            "confidence_value": risk["confidence_value"],
            "verdict": risk["verdict"],
            "breakdown": risk["breakdown"],
            "ml_probability": risk["ml_probability"],
            "ml_label": risk["ml_label"],
            "ml_model_version": risk["ml_model_version"],
            "limitations": risk["limitations"],
        },
    )

    email.analysis_status = "Analyzed"
    email.analyzed_at = utc_now()
    session.flush()

    repo.write_audit(
        session, "email.analyze", actor=actor, entity_type="email", entity_id=email.id,
        detail={"findings": len(findings), "risk_score": risk["risk_score"], "severity": risk["severity"],
                "iocs": len(iocs), "techniques": len(mappings)},
    )

    return {
        "email_id": email.id,
        "parsed": parsed,
        "header_analysis": header_result["observations"],
        "sender_analysis": sender_result["observations"],
        "authentication": auth_result["observations"],
        "html_analysis": html_result["observations"],
        "attachments": attachment_result["records"],
        "urls": url_result["analyses"],
        "url_observations": url_result["observations"],
        "content_analysis": content_result["observations"],
        "findings": findings,
        "iocs": iocs,
        "ioc_correlation": correlation,
        "history_matches": history_matches,
        "ml_prediction": prediction.to_dict(),
        "risk": risk,
        "mitre_mappings": mappings,
        "recommendations": build_recommendations(risk, findings, iocs),
        "assessment_id": assessment.id,
    }


# --------------------------------------------------------------------------- #
# Enrichment (opt-in)
# --------------------------------------------------------------------------- #
def enrich_email(session: Session, email: Email, *, consent: bool, sources: Optional[List[str]] = None,
                 actor: str = "analyst") -> Dict[str, Any]:
    """Run threat-intel enrichment and re-score with the new evidence."""
    stored = repo.list_iocs(session, email_id=email.id, limit=500)
    iocs = [
        {"ioc_type": i.ioc_type, "value": i.value, "defanged_value": i.defanged_value,
         "source_location": i.source_location, "confidence": i.confidence,
         "is_public_routable": i.is_public_routable}
        for i in stored
    ]
    enrichment = enrich_iocs(iocs, consent=consent, sources=sources)

    if enrichment.get("results"):
        payloads = []
        from app.threat_intel.base import TIResult

        for item in enrichment["results"]:
            result = TIResult(**{k: v for k, v in item.items() if k in TIResult.__dataclass_fields__})
            payloads.append(result.to_db_payload(email_id=email.id))
        repo.add_threat_intel_results(session, payloads)

    existing_findings = [
        {
            "finding_ref": f.finding_ref, "rule_id": f.rule_id, "category": f.category, "title": f.title,
            "description": f.description, "evidence": f.evidence, "severity_hint": f.severity_hint,
            "weight": f.weight, "evidence_status": f.evidence_status, "source_engine": f.source_engine,
        }
        for f in repo.get_email(session, email.id).findings
    ]
    new_findings = enrichment.get("findings", [])
    if new_findings:
        start = len(existing_findings)
        combined = assign_finding_refs(existing_findings + new_findings)
        added = combined[start:]
        repo.add_findings(
            session, email.id,
            [
                {
                    "finding_ref": f["finding_ref"], "category": f["category"], "rule_id": f.get("rule_id"),
                    "title": f["title"][:255], "description": f.get("description"),
                    "evidence": str(f.get("evidence"))[:4000], "severity_hint": f.get("severity_hint", "Low"),
                    "weight": int(f.get("weight", 0)), "evidence_status": f.get("evidence_status", "confirmed"),
                    "source_engine": "threat_intel",
                }
                for f in added
            ],
        )
        all_findings = combined
    else:
        all_findings = existing_findings

    previous = repo.latest_risk_assessment(session, email.id)
    risk = score_findings(
        all_findings,
        ml_probability=previous.ml_probability if previous else None,
        ml_label=previous.ml_label if previous else None,
        ml_model_version=previous.ml_model_version if previous else None,
        authentication_available=True,
        threat_intel_available=bool(enrichment.get("results")),
    )
    repo.add_risk_assessment(
        session, email.id,
        {
            "risk_score": risk["risk_score"], "severity": risk["severity"], "confidence": risk["confidence"],
            "confidence_value": risk["confidence_value"], "verdict": risk["verdict"],
            "breakdown": risk["breakdown"], "ml_probability": risk["ml_probability"],
            "ml_label": risk["ml_label"], "ml_model_version": risk["ml_model_version"],
            "limitations": risk["limitations"],
        },
    )
    repo.write_audit(session, "email.enrich", actor=actor, entity_type="email", entity_id=email.id,
                     detail={"consent": consent, "summary": enrichment.get("summary"),
                             "sources": enrichment.get("sources_requested")})
    return {"enrichment": enrichment, "risk": risk, "findings": all_findings}


# --------------------------------------------------------------------------- #
# Evidence pack + AI investigation
# --------------------------------------------------------------------------- #
def build_case_evidence(session: Session, email: Email) -> Dict[str, Any]:
    """Assemble the evidence pack for the AI engines and the report writer."""
    record = repo.get_email(session, email.id)
    parsed = load_parsed(record)
    assessment = repo.latest_risk_assessment(session, record.id)
    ti_rows = repo.list_threat_intel(session, email_id=record.id)

    findings = [
        {
            "finding_ref": f.finding_ref, "rule_id": f.rule_id, "category": f.category, "title": f.title,
            "description": f.description, "evidence": f.evidence, "severity_hint": f.severity_hint,
            "weight": f.weight, "evidence_status": f.evidence_status, "source_engine": f.source_engine,
        }
        for f in sorted(record.findings, key=lambda f: f.finding_ref)
    ]
    urls = [
        {
            "url": u.url, "defanged_url": u.defanged_url, "registered_domain": u.registered_domain,
            "domain": u.domain, "risk_points": u.risk_points, "risk_indicators": u.risk_indicators or [],
            "anchor_text": u.anchor_text, "source_location": u.source_location,
        }
        for u in record.urls
    ]
    iocs = [
        {"ioc_type": i.ioc_type, "value": i.value, "defanged_value": i.defanged_value,
         "source_location": i.source_location, "confidence": i.confidence,
         "related_findings": i.related_findings or []}
        for i in record.iocs
    ]
    mappings = [
        {
            "technique_id": m.technique_id, "technique_name": m.technique_name, "tactic": m.tactic,
            "explanation": m.explanation, "supporting_findings": m.supporting_findings or [],
            "confidence": m.confidence, "dataset_version": m.dataset_version,
        }
        for m in record.mitre_mappings
    ]
    risk = (
        {
            "risk_score": assessment.risk_score, "severity": assessment.severity, "verdict": assessment.verdict,
            "confidence": assessment.confidence, "confidence_value": assessment.confidence_value,
            "breakdown": assessment.breakdown or [], "ml_probability": assessment.ml_probability,
            "ml_label": assessment.ml_label, "ml_model_version": assessment.ml_model_version,
            "limitations": assessment.limitations or [], "confidence_reasons": [],
        }
        if assessment
        else {"risk_score": None, "severity": "Unknown", "verdict": "Undetermined", "confidence": "Very Low",
              "confidence_reasons": ["The email has not been analysed yet."], "limitations": []}
    )
    auth = analyze_authentication(parsed)["observations"]["summary"]

    threat_intel = {
        "consent_granted": bool(ti_rows),
        "results": [
            {"source": r.source, "indicator": r.indicator, "indicator_type": r.indicator_type,
             "status": r.status, "verdict": r.verdict, "score": r.score,
             "looked_up_at": r.looked_up_at.isoformat() if r.looked_up_at else None}
            for r in ti_rows
        ],
        "summary": {
            "queried": len(ti_rows),
            "malicious": sum(1 for r in ti_rows if r.verdict == "malicious"),
            "suspicious": sum(1 for r in ti_rows if r.verdict == "suspicious"),
            "clean": sum(1 for r in ti_rows if r.verdict == "clean"),
            "unknown": sum(1 for r in ti_rows if r.verdict in (None, "unknown")),
            "errors": sum(1 for r in ti_rows if r.status in ("error", "rate_limited")),
        },
    }

    email_summary = {
        "email_id": record.id,
        "subject": record.subject,
        "from_address": record.from_address,
        "from_display_name": record.from_display_name,
        "from_domain": record.from_domain,
        "reply_to": record.reply_to,
        "return_path": record.return_path,
        "to": record.to_addresses or [],
        "date": record.date_header,
        "sha256": record.sha256,
        "attachment_count": len(record.attachments),
        "analysis_status": record.analysis_status,
    }

    return ai_graph.build_evidence_pack(
        email=email_summary,
        findings=findings,
        urls=urls,
        authentication=auth,
        risk=risk,
        mitre_mappings=mappings,
        iocs=iocs,
        threat_intel=threat_intel,
        history_matches=correlate_with_history(session, iocs, current_email_id=record.id),
        body_text="\n".join(filter(None, [record.subject, record.body_text, record.body_html])),
    )


def run_ai_investigation(session: Session, email: Email, *, consent: bool = False,
                         investigation_id: Optional[str] = None, actor: str = "analyst") -> Dict[str, Any]:
    """Run the agent workflow and persist the result."""
    evidence = build_case_evidence(session, email)
    result = ai_graph.investigate(evidence, consent_to_send_to_ai=consent)
    record = repo.add_ai_investigation(
        session,
        {
            "investigation_id": investigation_id,
            "email_id": email.id,
            "engine": result["engine"],
            "model_name": result.get("model_name"),
            "consent_granted": consent,
            "agent_outputs": result["agent_outputs"],
            "summary": result["summary"],
            "hypotheses": result["hypotheses"],
            "recommendations": result["recommendations"],
            "suggested_severity": result.get("suggested_severity"),
            "prompt_injection_detected": result.get("prompt_injection_detected", False),
            "prompt_injection_details": result.get("prompt_injection_details", []),
            "error": result.get("error"),
        },
    )
    repo.write_audit(session, "ai.investigate", actor=actor, entity_type="email", entity_id=email.id,
                     detail={"engine": result["engine"], "consent": consent,
                             "prompt_injection": result.get("prompt_injection_detected")})
    return {**result, "record_id": record.id, "evidence_summary": {
        "finding_count": len(evidence.get("findings", [])),
        "url_count": evidence.get("url_count"),
        "ioc_count": len(evidence.get("iocs", [])),
    }}
