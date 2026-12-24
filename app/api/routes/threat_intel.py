"""Threat-intelligence endpoints (all opt-in)."""
from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.schemas import EnrichRequest
from app.database import repository as repo
from app.database.session import get_db
from app.pipeline import enrich_email
from app.threat_intel.enrichment import available_sources
from app.utils.logging import get_logger

router = APIRouter(tags=["threat-intel"])
logger = get_logger("api.threat_intel")


@router.get("/threat-intel/sources")
def list_sources() -> Dict[str, Any]:
    """Which intelligence sources are configured and usable."""
    return {
        "sources": available_sources(),
        "notice": "Sources without an API key are disabled rather than silently skipped. Enrichment never "
                  "runs without explicit analyst consent, and email bodies/attachments are never uploaded.",
    }


@router.post("/emails/{email_id}/enrich")
def enrich(email_id: str, request: EnrichRequest, session: Session = Depends(get_db)) -> Dict[str, Any]:
    """Query external sources for this email's indicators, then re-score."""
    email = repo.get_email(session, email_id)
    if email is None:
        raise HTTPException(status_code=404, detail="Email not found.")
    if not request.consent:
        raise HTTPException(
            status_code=400,
            detail="Threat-intelligence enrichment requires explicit analyst consent (set consent=true). "
                   "No external request was made.",
        )
    result = enrich_email(session, email, consent=True, sources=request.sources)
    return {
        "email_id": email_id,
        "enrichment": result["enrichment"],
        "updated_risk": {
            "risk_score": result["risk"]["risk_score"],
            "severity": result["risk"]["severity"],
            "verdict": result["risk"]["verdict"],
            "confidence": result["risk"]["confidence"],
        },
    }


@router.get("/threat-intel/results")
def list_results(email_id: Optional[str] = None, session: Session = Depends(get_db)) -> Dict[str, Any]:
    rows = repo.list_threat_intel(session, email_id=email_id)
    return {
        "count": len(rows),
        "results": [
            {
                "source": r.source, "indicator": r.indicator, "indicator_type": r.indicator_type,
                "status": r.status, "verdict": r.verdict, "score": r.score,
                "looked_up_at": r.looked_up_at.isoformat() if r.looked_up_at else None,
                "attribution": (r.raw_summary or {}).get("attribution"), "error": r.error,
                "email_id": r.email_id,
            }
            for r in rows
        ],
    }
