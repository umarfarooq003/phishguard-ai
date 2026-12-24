"""IOC listing and export endpoints."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.database import repository as repo
from app.database.session import get_db
from app.ioc.validator import partition_iocs
from app.reporting.csv_report import IOC_COLUMNS, _rows_to_csv

router = APIRouter(prefix="/iocs", tags=["iocs"])


def _rows(session: Session, email_id: Optional[str], ioc_type: Optional[str], limit: int) -> List[Dict[str, Any]]:
    return [
        {
            "type": i.ioc_type,
            "value": i.value,
            "defanged_value": i.defanged_value,
            "source_location": i.source_location,
            "confidence": i.confidence,
            "public_routable": i.is_public_routable,
            "related_findings": i.related_findings or [],
            "first_observed": i.first_observed.isoformat() if i.first_observed else None,
            "email_id": i.email_id,
        }
        for i in repo.list_iocs(session, email_id=email_id, ioc_type=ioc_type, limit=limit)
    ]


@router.get("")
def list_all_iocs(email_id: Optional[str] = None, ioc_type: Optional[str] = None,
                  limit: int = Query(500, ge=1, le=5000),
                  session: Session = Depends(get_db)) -> Dict[str, Any]:
    rows = _rows(session, email_id, ioc_type, limit)
    buckets = partition_iocs([{"ioc_type": r["type"], "value": r["value"]} for r in rows])
    return {
        "count": len(rows),
        "iocs": rows,
        "enrichable_count": len(buckets["enrichable"]),
        "excluded_count": len(buckets["local_only"]) + len(buckets["invalid"]),
        "notice": "Values are defanged for safe display. Private, reserved and documentation values are "
                  "excluded from external lookups.",
    }


@router.get("/export")
def export_iocs(fmt: str = Query("csv", pattern="^(csv|json)$"), email_id: Optional[str] = None,
                ioc_type: Optional[str] = None, limit: int = Query(5000, ge=1, le=20000),
                session: Session = Depends(get_db)) -> Response:
    rows = _rows(session, email_id, ioc_type, limit)
    if fmt == "json":
        return Response(
            content=json.dumps({"count": len(rows), "iocs": rows}, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="phishguard_iocs.json"'},
        )
    return Response(
        content=_rows_to_csv(IOC_COLUMNS, rows),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="phishguard_iocs.csv"'},
    )
