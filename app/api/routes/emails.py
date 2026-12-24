"""Email upload and retrieval endpoints."""
from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.api.schemas import EmailSummary, FindingOut, IOCOut, UploadResponse
from app.config import get_settings
from app.database import repository as repo
from app.database.session import get_db
from app.pipeline import UploadRejected, store_upload
from app.utils.logging import get_logger

router = APIRouter(prefix="/emails", tags=["emails"])
logger = get_logger("api.emails")


def _summarise(session: Session, email) -> EmailSummary:
    assessment = repo.latest_risk_assessment(session, email.id)
    return EmailSummary(
        email_id=email.id,
        original_filename=email.original_filename,
        subject=email.subject,
        from_address=email.from_address,
        from_display_name=email.from_display_name,
        from_domain=email.from_domain,
        reply_to=email.reply_to,
        date_header=email.date_header,
        sha256=email.sha256,
        file_size=email.file_size or 0,
        attachment_count=len(email.attachments),
        url_count=len(email.urls),
        analysis_status=email.analysis_status,
        risk_score=assessment.risk_score if assessment else None,
        severity=assessment.severity if assessment else None,
        verdict=assessment.verdict if assessment else None,
        uploaded_at=email.created_at,
    )


@router.post("/upload", response_model=UploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_email(file: UploadFile = File(...), session: Session = Depends(get_db)) -> UploadResponse:
    """Upload an .eml/.txt/.msg file. The original is preserved and hashed."""
    settings = get_settings()
    content = await file.read()
    if len(content) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds the {settings.max_upload_bytes // 1024 // 1024} MB limit.",
        )
    try:
        result = store_upload(session, file.filename or "uploaded.eml", content)
    except UploadRejected as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    email = result["email"]
    session.flush()
    stored = repo.get_email(session, email.id)
    return UploadResponse(
        email=_summarise(session, stored),
        duplicate=result["duplicate"],
        parse_warnings=(stored.parse_warnings or []),
        message=(
            "This email was already uploaded; the existing record was returned."
            if result["duplicate"]
            else "Upload accepted. Call POST /emails/{email_id}/analyze to run the investigation."
        ),
    )


@router.get("", response_model=List[EmailSummary])
def list_emails(limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
                session: Session = Depends(get_db)) -> List[EmailSummary]:
    rows = repo.list_emails(session, limit=limit, offset=offset)
    return [_summarise(session, repo.get_email(session, row.id)) for row in rows]


@router.get("/{email_id}")
def get_email(email_id: str, session: Session = Depends(get_db)) -> dict:
    email = repo.get_email(session, email_id)
    if email is None:
        raise HTTPException(status_code=404, detail="Email not found.")
    from app.email_analysis.html_analyzer import sanitize_html

    return {
        "email": _summarise(session, email).model_dump(),
        "headers": [{"name": h.name, "value": h.value} for h in sorted(email.headers, key=lambda x: x.ordinal)],
        "body_text": email.body_text,
        "body_html_sanitized": sanitize_html(email.body_html),
        "attachments": [
            {
                "filename": a.filename, "extension": a.extension, "declared_mime": a.declared_mime,
                "detected_signature": a.detected_signature, "size_bytes": a.size_bytes,
                "sha256": a.sha256, "md5": a.md5, "risk_flags": a.risk_flags or [],
            }
            for a in email.attachments
        ],
        "urls": [
            {
                "url": u.url, "defanged_url": u.defanged_url, "registered_domain": u.registered_domain,
                "source_location": u.source_location, "anchor_text": u.anchor_text,
                "risk_points": u.risk_points, "risk_indicators": u.risk_indicators or [],
            }
            for u in email.urls
        ],
        "parse_warnings": email.parse_warnings or [],
        "notice": "HTML is returned sanitised: scripts, iframes, forms and event handlers are removed.",
    }


@router.get("/{email_id}/findings", response_model=List[FindingOut])
def get_findings(email_id: str, category: Optional[str] = None,
                 session: Session = Depends(get_db)) -> List[FindingOut]:
    email = repo.get_email(session, email_id)
    if email is None:
        raise HTTPException(status_code=404, detail="Email not found.")
    findings = sorted(email.findings, key=lambda f: f.finding_ref)
    if category:
        findings = [f for f in findings if f.category == category]
    return [
        FindingOut(
            finding_ref=f.finding_ref, rule_id=f.rule_id, category=f.category, title=f.title,
            description=f.description, evidence=f.evidence, severity_hint=f.severity_hint,
            weight=f.weight, evidence_status=f.evidence_status, source_engine=f.source_engine,
        )
        for f in findings
    ]


@router.get("/{email_id}/iocs", response_model=List[IOCOut])
def get_iocs(email_id: str, ioc_type: Optional[str] = None,
             session: Session = Depends(get_db)) -> List[IOCOut]:
    if repo.get_email(session, email_id) is None:
        raise HTTPException(status_code=404, detail="Email not found.")
    rows = repo.list_iocs(session, email_id=email_id, ioc_type=ioc_type)
    return [
        IOCOut(
            ioc_type=i.ioc_type, value=i.value, defanged_value=i.defanged_value,
            source_location=i.source_location, confidence=i.confidence,
            is_public_routable=i.is_public_routable, related_findings=i.related_findings or [],
            first_observed=i.first_observed,
        )
        for i in rows
    ]


@router.get("/{email_id}/mitre")
def get_mitre_mappings(email_id: str, session: Session = Depends(get_db)) -> dict:
    """ATT&CK techniques mapped for this email, with their supporting findings."""
    email = repo.get_email(session, email_id)
    if email is None:
        raise HTTPException(status_code=404, detail="Email not found.")
    from app.mitre.attack_mapping import load_techniques

    mappings = [
        {
            "technique_id": m.technique_id,
            "technique_name": m.technique_name,
            "tactic": m.tactic,
            "explanation": m.explanation,
            "supporting_findings": m.supporting_findings or [],
            "confidence": m.confidence,
            "url": (load_techniques().get("techniques", {}).get(m.technique_id) or {}).get("url"),
        }
        for m in email.mitre_mappings
    ]
    order = {"High": 0, "Medium": 1, "Low": 2}
    mappings.sort(key=lambda m: (order.get(m["confidence"], 3), m["technique_id"]))
    return {
        "email_id": email_id,
        "count": len(mappings),
        "mappings": mappings,
        "dataset_version": load_techniques().get("dataset_version"),
        "note": "Techniques are mapped only where a specific finding supports them.",
    }


@router.get("/{email_id}/risk")
def get_risk(email_id: str, session: Session = Depends(get_db)) -> dict:
    """The most recent risk assessment with its full breakdown."""
    if repo.get_email(session, email_id) is None:
        raise HTTPException(status_code=404, detail="Email not found.")
    assessment = repo.latest_risk_assessment(session, email_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="This email has not been analysed yet.")
    return {
        "email_id": email_id,
        "risk_score": assessment.risk_score,
        "severity": assessment.severity,
        "confidence": assessment.confidence,
        "confidence_value": assessment.confidence_value,
        "verdict": assessment.verdict,
        "breakdown": assessment.breakdown or [],
        "ml_probability": assessment.ml_probability,
        "ml_label": assessment.ml_label,
        "ml_model_version": assessment.ml_model_version,
        "limitations": assessment.limitations or [],
        "assessed_at": assessment.created_at.isoformat() if assessment.created_at else None,
    }
