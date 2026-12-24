"""Case-management and AI-investigation endpoints."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.ai import graph as ai_graph
from app.api.schemas import (
    AIInvestigationRequest,
    AIQuestionRequest,
    InvestigationCreate,
    InvestigationOut,
    InvestigationUpdate,
    NoteCreate,
)
from app.database import repository as repo
from app.database.session import get_db
from app.pipeline import build_case_evidence, run_ai_investigation
from app.utils.logging import get_logger

router = APIRouter(prefix="/investigations", tags=["investigations"])
logger = get_logger("api.investigations")


def _to_out(investigation) -> InvestigationOut:
    return InvestigationOut(
        case_id=investigation.case_id,
        title=investigation.title,
        description=investigation.description,
        priority=investigation.priority,
        status=investigation.status,
        analyst=investigation.analyst,
        analyst_verdict=investigation.analyst_verdict,
        analyst_verdict_reason=investigation.analyst_verdict_reason,
        email_id=investigation.email_id,
        created_at=investigation.created_at,
        closed_at=investigation.closed_at,
        notes=[
            {"author": n.author, "note": n.note, "type": n.note_type,
             "at": n.created_at.isoformat() if n.created_at else None}
            for n in investigation.notes
        ],
    )


@router.post("", response_model=InvestigationOut, status_code=status.HTTP_201_CREATED)
def create_investigation(payload: InvestigationCreate, session: Session = Depends(get_db)) -> InvestigationOut:
    if payload.email_id and repo.get_email(session, payload.email_id) is None:
        raise HTTPException(status_code=404, detail="Referenced email was not found.")
    investigation = repo.create_investigation(
        session,
        title=payload.title, description=payload.description, priority=payload.priority,
        analyst=payload.analyst, email_id=payload.email_id, status="New",
    )
    repo.write_audit(session, "case.create", entity_type="investigation", entity_id=investigation.case_id,
                     detail={"title": payload.title, "priority": payload.priority, "email_id": payload.email_id})
    return _to_out(repo.get_investigation(session, investigation.case_id))


@router.get("", response_model=List[InvestigationOut])
def list_investigations(status_filter: Optional[str] = Query(None, alias="status"),
                        limit: int = Query(100, ge=1, le=500),
                        session: Session = Depends(get_db)) -> List[InvestigationOut]:
    rows = repo.list_investigations(session, status=status_filter, limit=limit)
    return [_to_out(repo.get_investigation(session, row.case_id)) for row in rows]


@router.get("/{case_id}", response_model=InvestigationOut)
def get_investigation(case_id: str, session: Session = Depends(get_db)) -> InvestigationOut:
    investigation = repo.get_investigation(session, case_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return _to_out(investigation)


@router.patch("/{case_id}", response_model=InvestigationOut)
def update_investigation(case_id: str, payload: InvestigationUpdate,
                         session: Session = Depends(get_db)) -> InvestigationOut:
    """Update a case. Status transitions allow reopening a closed case."""
    changes = payload.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(status_code=400, detail="No fields to update were supplied.")
    try:
        investigation = repo.update_investigation(session, case_id, **changes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if investigation is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    repo.write_audit(session, "case.update", entity_type="investigation", entity_id=case_id, detail=changes)
    if changes.get("analyst_verdict"):
        repo.add_note(
            session, investigation.id,
            note=f"Analyst verdict set to '{changes['analyst_verdict']}'. "
                 f"Reason: {changes.get('analyst_verdict_reason') or 'not supplied'}",
            author=changes.get("analyst") or investigation.analyst or "analyst",
            note_type="decision",
        )
    return _to_out(repo.get_investigation(session, case_id))


@router.post("/{case_id}/notes", response_model=InvestigationOut, status_code=status.HTTP_201_CREATED)
def add_note(case_id: str, payload: NoteCreate, session: Session = Depends(get_db)) -> InvestigationOut:
    investigation = repo.get_investigation(session, case_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    repo.add_note(session, investigation.id, note=payload.note, author=payload.author,
                  note_type=payload.note_type)
    repo.write_audit(session, "case.note", actor=payload.author, entity_type="investigation",
                     entity_id=case_id, detail={"note_type": payload.note_type})
    return _to_out(repo.get_investigation(session, case_id))


@router.post("/{case_id}/ai-investigation")
def ai_investigation(case_id: str, payload: AIInvestigationRequest,
                     session: Session = Depends(get_db)) -> Dict[str, Any]:
    """Run the agent workflow for the case's email.

    Without consent (or without an API key) the local rule-based engine runs and
    no content leaves the host.
    """
    investigation = repo.get_investigation(session, case_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    email_id = payload.email_id or investigation.email_id
    if not email_id:
        raise HTTPException(status_code=400, detail="This case has no email associated with it.")
    email = repo.get_email(session, email_id)
    if email is None:
        raise HTTPException(status_code=404, detail="Email not found.")
    if email.analysis_status != "Analyzed":
        raise HTTPException(
            status_code=409,
            detail="Run POST /emails/{email_id}/analyze before the AI investigation so that there is "
                   "evidence to reason over.",
        )
    result = run_ai_investigation(
        session, email, consent=payload.consent_to_send_to_ai, investigation_id=investigation.id,
    )
    return {"case_id": case_id, "email_id": email_id, **result}


@router.post("/{case_id}/ai-question")
def ai_question(case_id: str, payload: AIQuestionRequest, session: Session = Depends(get_db)) -> Dict[str, Any]:
    """Ask a question about this investigation, answered from the evidence pack."""
    investigation = repo.get_investigation(session, case_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    if not investigation.email_id:
        raise HTTPException(status_code=400, detail="This case has no email associated with it.")
    email = repo.get_email(session, investigation.email_id)
    if email is None:
        raise HTTPException(status_code=404, detail="Email not found.")
    evidence = build_case_evidence(session, email)
    answer = ai_graph.answer_question(
        evidence, payload.question, consent_to_send_to_ai=payload.consent_to_send_to_ai
    )
    repo.write_audit(session, "ai.question", entity_type="investigation", entity_id=case_id,
                     detail={"engine": answer.get("engine"), "consent": payload.consent_to_send_to_ai})
    return {"case_id": case_id, "question": payload.question, **answer}


@router.get("/{case_id}/evidence")
def case_evidence(case_id: str, session: Session = Depends(get_db)) -> Dict[str, Any]:
    """Return the evidence pack the AI agents receive (for transparency)."""
    investigation = repo.get_investigation(session, case_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    if not investigation.email_id:
        raise HTTPException(status_code=400, detail="This case has no email associated with it.")
    email = repo.get_email(session, investigation.email_id)
    evidence = build_case_evidence(session, email)
    evidence.pop("neutralized_body", None)
    return evidence
