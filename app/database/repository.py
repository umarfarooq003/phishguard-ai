"""Repository layer: all database reads/writes go through these helpers."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.database.models import (
    AIInvestigation,
    AnalystNote,
    Attachment,
    AuditLog,
    Email,
    EmailHeader,
    ExtractedURL,
    GeneratedReport,
    Investigation,
    IOCIndicator,
    MITREMapping,
    PhishingFinding,
    RiskAssessment,
    ThreatIntelResult,
)
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now

logger = get_logger("repository")

VALID_STATUSES = ("New", "Under Investigation", "Escalated", "Resolved", "Closed")
VALID_PRIORITIES = ("Low", "Medium", "High", "Critical")


# --------------------------------------------------------------------------- #
# Audit
# --------------------------------------------------------------------------- #
def write_audit(
    session: Session,
    action: str,
    *,
    actor: str = "analyst",
    entity_type: Optional[str] = None,
    entity_id: Optional[str] = None,
    detail: Optional[Dict[str, Any]] = None,
    outcome: str = "success",
) -> AuditLog:
    entry = AuditLog(
        action=action,
        actor=actor,
        entity_type=entity_type,
        entity_id=entity_id,
        detail=detail or {},
        outcome=outcome,
    )
    session.add(entry)
    session.flush()
    logger.info("audit action=%s entity=%s:%s outcome=%s", action, entity_type, entity_id, outcome)
    return entry


def list_audit_logs(session: Session, limit: int = 200) -> List[AuditLog]:
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)
    return list(session.scalars(stmt))


# --------------------------------------------------------------------------- #
# Emails
# --------------------------------------------------------------------------- #
def find_email_by_sha256(session: Session, sha256: str) -> Optional[Email]:
    return session.scalars(select(Email).where(Email.sha256 == sha256)).first()


def get_email(session: Session, email_id: str) -> Optional[Email]:
    stmt = (
        select(Email)
        .where(Email.id == email_id)
        .options(
            selectinload(Email.headers),
            selectinload(Email.attachments),
            selectinload(Email.urls),
            selectinload(Email.iocs),
            selectinload(Email.findings),
            selectinload(Email.risk_assessments),
            selectinload(Email.mitre_mappings),
        )
        # populate_existing refreshes collections on an object already in the
        # identity map; without it a re-read after an insert in the same session
        # returns the stale (already-loaded) collection.
        .execution_options(populate_existing=True)
    )
    return session.scalars(stmt).first()


def list_emails(session: Session, limit: int = 100, offset: int = 0) -> List[Email]:
    stmt = select(Email).order_by(Email.created_at.desc()).limit(limit).offset(offset)
    return list(session.scalars(stmt))


def create_email(session: Session, **fields: Any) -> Email:
    email = Email(**fields)
    session.add(email)
    session.flush()
    return email


def store_headers(session: Session, email: Email, headers: Sequence[tuple]) -> None:
    session.query(EmailHeader).filter(EmailHeader.email_id == email.id).delete()
    for ordinal, (name, value) in enumerate(headers):
        session.add(EmailHeader(email_id=email.id, name=name, value=str(value)[:8000], ordinal=ordinal))
    session.flush()


def latest_risk_assessment(session: Session, email_id: str) -> Optional[RiskAssessment]:
    stmt = (
        select(RiskAssessment)
        .where(RiskAssessment.email_id == email_id)
        .order_by(RiskAssessment.created_at.desc())
        .limit(1)
    )
    return session.scalars(stmt).first()


def latest_ai_investigation(session: Session, email_id: str) -> Optional[AIInvestigation]:
    stmt = (
        select(AIInvestigation)
        .where(AIInvestigation.email_id == email_id)
        .order_by(AIInvestigation.created_at.desc())
        .limit(1)
    )
    return session.scalars(stmt).first()


def replace_analysis_artifacts(session: Session, email_id: str) -> None:
    """Clear derived artefacts before a re-analysis (the raw email is untouched)."""
    for model in (ExtractedURL, IOCIndicator, PhishingFinding, MITREMapping, Attachment):
        session.query(model).filter(model.email_id == email_id).delete()
    session.flush()


def add_findings(session: Session, email_id: str, findings: Sequence[Dict[str, Any]]) -> List[PhishingFinding]:
    created: List[PhishingFinding] = []
    for payload in findings:
        finding = PhishingFinding(email_id=email_id, **payload)
        session.add(finding)
        created.append(finding)
    session.flush()
    return created


def add_urls(session: Session, email_id: str, urls: Sequence[Dict[str, Any]]) -> List[ExtractedURL]:
    created = [ExtractedURL(email_id=email_id, **payload) for payload in urls]
    session.add_all(created)
    session.flush()
    return created


def add_attachments(session: Session, email_id: str, attachments: Sequence[Dict[str, Any]]) -> List[Attachment]:
    created = [Attachment(email_id=email_id, **payload) for payload in attachments]
    session.add_all(created)
    session.flush()
    return created


def add_iocs(session: Session, email_id: str, iocs: Sequence[Dict[str, Any]]) -> List[IOCIndicator]:
    """Insert IOCs, skipping duplicates for the same email."""
    existing = {
        (row.ioc_type, row.value)
        for row in session.scalars(select(IOCIndicator).where(IOCIndicator.email_id == email_id))
    }
    created: List[IOCIndicator] = []
    for payload in iocs:
        key = (payload.get("ioc_type"), payload.get("value"))
        if key in existing:
            continue
        existing.add(key)
        indicator = IOCIndicator(email_id=email_id, **payload)
        session.add(indicator)
        created.append(indicator)
    session.flush()
    return created


def add_mitre_mappings(session: Session, email_id: str, mappings: Sequence[Dict[str, Any]]) -> List[MITREMapping]:
    seen = set()
    created: List[MITREMapping] = []
    for payload in mappings:
        tid = payload.get("technique_id")
        if tid in seen:
            continue
        seen.add(tid)
        created.append(MITREMapping(email_id=email_id, **payload))
    session.add_all(created)
    session.flush()
    return created


def add_risk_assessment(session: Session, email_id: str, payload: Dict[str, Any]) -> RiskAssessment:
    assessment = RiskAssessment(email_id=email_id, **payload)
    session.add(assessment)
    session.flush()
    return assessment


def list_iocs(session: Session, email_id: Optional[str] = None, ioc_type: Optional[str] = None,
              limit: int = 500) -> List[IOCIndicator]:
    stmt = select(IOCIndicator)
    if email_id:
        stmt = stmt.where(IOCIndicator.email_id == email_id)
    if ioc_type:
        stmt = stmt.where(IOCIndicator.ioc_type == ioc_type)
    stmt = stmt.order_by(IOCIndicator.first_observed.desc()).limit(limit)
    return list(session.scalars(stmt))


# --------------------------------------------------------------------------- #
# Threat intel
# --------------------------------------------------------------------------- #
def add_threat_intel_results(session: Session, results: Sequence[Dict[str, Any]]) -> List[ThreatIntelResult]:
    created = [ThreatIntelResult(**payload) for payload in results]
    session.add_all(created)
    session.flush()
    return created


def list_threat_intel(session: Session, email_id: Optional[str] = None, limit: int = 300) -> List[ThreatIntelResult]:
    stmt = select(ThreatIntelResult)
    if email_id:
        stmt = stmt.where(ThreatIntelResult.email_id == email_id)
    stmt = stmt.order_by(ThreatIntelResult.looked_up_at.desc()).limit(limit)
    return list(session.scalars(stmt))


# --------------------------------------------------------------------------- #
# Investigations (case management)
# --------------------------------------------------------------------------- #
def next_case_id(session: Session) -> str:
    year = utc_now().year
    prefix = f"PG-{year}-"
    count = session.scalar(
        select(func.count(Investigation.id)).where(Investigation.case_id.like(f"{prefix}%"))
    ) or 0
    # Guard against gaps / manual inserts by probing upward.
    sequence = count + 1
    while session.scalars(
        select(Investigation).where(Investigation.case_id == f"{prefix}{sequence:04d}")
    ).first():
        sequence += 1
    return f"{prefix}{sequence:04d}"


def create_investigation(session: Session, **fields: Any) -> Investigation:
    if "case_id" not in fields or not fields["case_id"]:
        fields["case_id"] = next_case_id(session)
    priority = fields.get("priority", "Medium")
    if priority not in VALID_PRIORITIES:
        raise ValueError(f"Invalid priority '{priority}'. Expected one of {VALID_PRIORITIES}.")
    investigation = Investigation(**fields)
    session.add(investigation)
    session.flush()
    return investigation


def get_investigation(session: Session, case_id: str) -> Optional[Investigation]:
    stmt = (
        select(Investigation)
        .where(Investigation.case_id == case_id)
        .options(selectinload(Investigation.notes), selectinload(Investigation.reports))
        .execution_options(populate_existing=True)
    )
    return session.scalars(stmt).first()


def list_investigations(session: Session, status: Optional[str] = None, limit: int = 100) -> List[Investigation]:
    stmt = select(Investigation)
    if status:
        stmt = stmt.where(Investigation.status == status)
    stmt = stmt.order_by(Investigation.created_at.desc()).limit(limit)
    return list(session.scalars(stmt))


def update_investigation(session: Session, case_id: str, **changes: Any) -> Optional[Investigation]:
    investigation = get_investigation(session, case_id)
    if investigation is None:
        return None
    status = changes.get("status")
    if status is not None and status not in VALID_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Expected one of {VALID_STATUSES}.")
    priority = changes.get("priority")
    if priority is not None and priority not in VALID_PRIORITIES:
        raise ValueError(f"Invalid priority '{priority}'. Expected one of {VALID_PRIORITIES}.")
    for key, value in changes.items():
        if value is not None and hasattr(investigation, key):
            setattr(investigation, key, value)
    if status in ("Closed", "Resolved"):
        investigation.closed_at = utc_now()
    elif status is not None:
        investigation.closed_at = None
    session.flush()
    return investigation


def add_note(session: Session, investigation_id: str, note: str, author: str = "analyst",
             note_type: str = "observation") -> AnalystNote:
    entry = AnalystNote(investigation_id=investigation_id, note=note, author=author, note_type=note_type)
    session.add(entry)
    session.flush()
    return entry


def add_ai_investigation(session: Session, payload: Dict[str, Any]) -> AIInvestigation:
    record = AIInvestigation(**payload)
    session.add(record)
    session.flush()
    return record


# --------------------------------------------------------------------------- #
# Reports
# --------------------------------------------------------------------------- #
def add_report(session: Session, payload: Dict[str, Any]) -> GeneratedReport:
    report = GeneratedReport(**payload)
    session.add(report)
    session.flush()
    return report


def get_report(session: Session, report_id: str) -> Optional[GeneratedReport]:
    return session.get(GeneratedReport, report_id)


def list_reports(session: Session, limit: int = 100) -> List[GeneratedReport]:
    stmt = select(GeneratedReport).order_by(GeneratedReport.created_at.desc()).limit(limit)
    return list(session.scalars(stmt))


# --------------------------------------------------------------------------- #
# Dashboard statistics
# --------------------------------------------------------------------------- #
def dashboard_stats(session: Session) -> Dict[str, Any]:
    total_emails = session.scalar(select(func.count(Email.id))) or 0
    analyzed = session.scalar(
        select(func.count(Email.id)).where(Email.analysis_status == "Analyzed")
    ) or 0
    pending = session.scalar(
        select(func.count(Email.id)).where(Email.analysis_status != "Analyzed")
    ) or 0

    severity_rows = session.execute(
        select(RiskAssessment.severity, func.count(RiskAssessment.id))
        .group_by(RiskAssessment.severity)
    ).all()
    severity_counts = {severity: count for severity, count in severity_rows}

    verdict_rows = session.execute(
        select(RiskAssessment.verdict, func.count(RiskAssessment.id)).group_by(RiskAssessment.verdict)
    ).all()
    verdict_counts = {verdict: count for verdict, count in verdict_rows}

    open_cases = session.scalar(
        select(func.count(Investigation.id)).where(Investigation.status.in_(("New", "Under Investigation", "Escalated")))
    ) or 0

    return {
        "total_emails": total_emails,
        "analyzed_emails": analyzed,
        "pending_investigations": pending,
        "phishing_detections": verdict_counts.get("Likely Phishing", 0) + verdict_counts.get("Phishing", 0),
        "likely_legitimate": verdict_counts.get("Likely Legitimate", 0),
        "critical_incidents": severity_counts.get("Critical", 0),
        "high_risk_emails": severity_counts.get("High", 0),
        "open_cases": open_cases,
        "severity_breakdown": severity_counts,
        "verdict_breakdown": verdict_counts,
        "total_iocs": session.scalar(select(func.count(IOCIndicator.id))) or 0,
        "total_reports": session.scalar(select(func.count(GeneratedReport.id))) or 0,
    }


def recent_investigations(session: Session, limit: int = 10) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for email in list_emails(session, limit=limit):
        assessment = latest_risk_assessment(session, email.id)
        rows.append(
            {
                "email_id": email.id,
                "subject": email.subject or "(no subject)",
                "from_address": email.from_address or "(unknown)",
                "received": email.date_parsed.isoformat() if email.date_parsed else None,
                "uploaded": email.created_at.isoformat() if email.created_at else None,
                "status": email.analysis_status,
                "risk_score": assessment.risk_score if assessment else None,
                "severity": assessment.severity if assessment else None,
                "verdict": assessment.verdict if assessment else None,
            }
        )
    return rows
