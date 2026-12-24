"""PhishGuard AI - FastAPI application entry point.

The service binds to 127.0.0.1 by default and is not intended to be exposed
publicly. CORS is restricted to the local dashboard origin.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, Dict

from fastapi import Depends, FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.ai.graph import engine_status
from app.api.routes import analysis, emails, investigations, iocs, reports, threat_intel
from app.api.schemas import HealthResponse
from app.config import get_settings
from app.database import repository as repo
from app.database.session import get_db, init_db
from app.detection import ml_classifier
from app.mitre.attack_mapping import technique_catalogue
from app.utils.logging import configure_logging, get_logger
from app.utils.timestamps import utc_now

VERSION = "1.0.0"
logger = get_logger("main")

DESCRIPTION = """
AI-assisted phishing email investigation platform for L1 SOC analysts.

**Design principles**

* Nothing is fabricated. Missing data is reported as *unknown*, never as a negative finding.
* Every risk point traces back to a named finding reference (`F-001`, ...).
* External lookups (threat intel, WHOIS/DNS, redirect following) are opt-in per request.
* Attachments are never executed and URLs are never fetched automatically.
* The platform performs analysis only - it never blocks, deletes or quarantines anything.
* The full investigation runs with no AI API key, using the local rule-based engine.
"""


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    settings = get_settings()
    settings.ensure_directories()
    init_db()
    logger.info("PhishGuard AI %s started (api %s:%s)", VERSION, settings.api_host, settings.api_port)
    yield
    logger.info("PhishGuard AI shutting down")


app = FastAPI(
    title="PhishGuard AI",
    description=DESCRIPTION,
    version=VERSION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

_settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        f"http://127.0.0.1:{_settings.dashboard_port}",
        f"http://localhost:{_settings.dashboard_port}",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["*"],
)

app.include_router(emails.router)
app.include_router(analysis.router)
app.include_router(iocs.router)
app.include_router(threat_intel.router)
app.include_router(investigations.router)
app.include_router(reports.router)


@app.exception_handler(ValueError)
async def value_error_handler(_request: Request, exc: ValueError) -> JSONResponse:
    """Return a safe message; internal details stay in the log."""
    logger.warning("ValueError: %s", exc)
    return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content={"detail": str(exc)[:300]})


@app.exception_handler(Exception)
async def unhandled_handler(_request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled error: %s", exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal error occurred. See the server log for details."},
    )


@app.get("/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    """Liveness plus a capability report, so the dashboard can adapt."""
    settings = get_settings()
    metadata = ml_classifier.load_metadata()
    database_state = "ok"
    try:
        from sqlalchemy import text

        from app.database.session import get_engine

        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception as exc:  # pragma: no cover
        database_state = f"error: {exc}"[:120]

    return HealthResponse(
        status="ok",
        version=VERSION,
        database=database_state,
        capabilities=settings.capability_report(),
        ai_engine=engine_status(),
        ml_model={
            "trained": metadata is not None,
            "model_type": (metadata or {}).get("model_type"),
            "status": (metadata or {}).get("status"),
            "f1": ((metadata or {}).get("metrics") or {}).get("f1"),
        },
        timestamp=utc_now(),
    )


@app.get("/stats", tags=["system"])
def stats(session: Session = Depends(get_db)) -> Dict[str, Any]:
    """Dashboard counters and the most recent investigations."""
    return {
        "counters": repo.dashboard_stats(session),
        "recent": repo.recent_investigations(session, limit=10),
    }


@app.get("/mitre/techniques", tags=["system"])
def mitre_techniques() -> Dict[str, Any]:
    """The bundled ATT&CK technique subset used for mapping."""
    return technique_catalogue()


@app.get("/audit", tags=["system"])
def audit(limit: int = 100, session: Session = Depends(get_db)) -> Dict[str, Any]:
    rows = repo.list_audit_logs(session, limit=limit)
    return {
        "count": len(rows),
        "entries": [
            {
                "action": r.action, "actor": r.actor, "entity_type": r.entity_type,
                "entity_id": r.entity_id, "outcome": r.outcome, "detail": r.detail,
                "at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
    }


@app.get("/", tags=["system"])
def root() -> Dict[str, Any]:
    return {
        "name": "PhishGuard AI",
        "version": VERSION,
        "docs": "/docs",
        "health": "/health",
        "notice": "Defensive SOC tooling. Analysis only - no containment actions are performed.",
    }


def run() -> None:  # pragma: no cover - CLI helper
    import uvicorn

    settings = get_settings()
    uvicorn.run("app.main:app", host=settings.api_host, port=settings.api_port, reload=False)


if __name__ == "__main__":  # pragma: no cover
    run()
