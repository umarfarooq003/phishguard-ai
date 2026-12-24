"""Report generation, listing and download endpoints."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.schemas import ReportOut, ReportRequest
from app.config import get_settings
from app.database import repository as repo
from app.reporting.csv_report import write_csv_report
from app.reporting.json_report import build_report_payload, file_digest, write_json_report
from app.database.session import get_db
from app.reporting.pdf_report import write_pdf_report
from app.utils.logging import get_logger
from app.utils.security import is_within_directory

router = APIRouter(prefix="/reports", tags=["reports"])
logger = get_logger("api.reports")

WRITERS = {"pdf": write_pdf_report, "json": write_json_report, "csv": write_csv_report}


def _to_out(report) -> ReportOut:
    return ReportOut(
        report_id=report.id,
        report_format=report.report_format,
        filename=report.filename,
        size_bytes=report.size_bytes,
        sha256=report.sha256,
        case_id=report.investigation.case_id if report.investigation else None,
        email_id=report.email_id,
        created_at=report.created_at,
        download_url=f"/reports/{report.id}/download",
    )


@router.post("/generate", response_model=List[ReportOut], status_code=status.HTTP_201_CREATED)
def generate_report(payload: ReportRequest, session: Session = Depends(get_db)) -> List[ReportOut]:
    """Generate one or more report formats for an email and/or a case."""
    investigation = None
    email = None

    if payload.case_id:
        investigation = repo.get_investigation(session, payload.case_id)
        if investigation is None:
            raise HTTPException(status_code=404, detail="Case not found.")
        if investigation.email_id:
            email = repo.get_email(session, investigation.email_id)
    if payload.email_id:
        email = repo.get_email(session, payload.email_id)
    if email is None:
        raise HTTPException(
            status_code=400,
            detail="Supply an email_id, or a case_id whose case has an email associated with it.",
        )
    if email.analysis_status != "Analyzed":
        raise HTTPException(
            status_code=409,
            detail="Analyse the email before generating a report (POST /emails/{email_id}/analyze).",
        )

    report_payload = build_report_payload(session, email, investigation)
    hint = (investigation.case_id if investigation else f"email_{email.id[:8]}")
    created: List[ReportOut] = []

    for fmt in payload.formats:
        writer = WRITERS.get(fmt)
        if writer is None:
            raise HTTPException(status_code=400, detail=f"Unsupported report format '{fmt}'.")
        path = writer(report_payload, filename_hint=f"phishguard_{hint}")
        record = repo.add_report(
            session,
            {
                "investigation_id": investigation.id if investigation else None,
                "email_id": email.id,
                "report_format": fmt,
                "filename": path.name,
                "file_path": str(path),
                "size_bytes": path.stat().st_size,
                "sha256": file_digest(path),
                "generated_by": payload.generated_by,
            },
        )
        created.append(_to_out(record))

    repo.write_audit(
        session, "report.generate", actor=payload.generated_by, entity_type="email", entity_id=email.id,
        detail={"formats": payload.formats, "case_id": payload.case_id, "files": [r.filename for r in created]},
    )
    return created


@router.get("", response_model=List[ReportOut])
def list_reports(limit: int = Query(100, ge=1, le=500), session: Session = Depends(get_db)) -> List[ReportOut]:
    return [_to_out(report) for report in repo.list_reports(session, limit=limit)]


@router.get("/{report_id}/download")
def download_report(report_id: str, session: Session = Depends(get_db)) -> FileResponse:
    report = repo.get_report(session, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    path = Path(report.file_path)
    settings = get_settings()
    if not is_within_directory(settings.report_dir, path):
        raise HTTPException(status_code=403, detail="Refused to serve a file outside the report directory.")
    if not path.exists():
        raise HTTPException(status_code=410, detail="The report file is no longer present on disk.")
    media_types = {"pdf": "application/pdf", "json": "application/json", "csv": "text/csv"}
    repo.write_audit(session, "report.download", entity_type="report", entity_id=report.id,
                     detail={"filename": report.filename})
    return FileResponse(
        path=str(path), filename=report.filename,
        media_type=media_types.get(report.report_format, "application/octet-stream"),
    )
