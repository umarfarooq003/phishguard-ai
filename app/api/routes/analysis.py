"""Analysis endpoints: run the investigation, on-demand header/URL/domain checks."""
from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.schemas import AnalysisResponse, DomainRequest, FindingOut, RedirectRequest, RiskOut
from app.database import repository as repo
from app.database.session import get_db
from app.detection import ml_classifier
from app.email_analysis.authentication_analyzer import check_domain_authentication_dns
from app.pipeline import analyze_email
from app.url_analysis.domain_analyzer import analyze_domain
from app.url_analysis.redirect_analyzer import follow_redirects
from app.url_analysis.url_analyzer import analyze_url
from app.utils.logging import get_logger

router = APIRouter(tags=["analysis"])
logger = get_logger("api.analysis")


@router.post("/emails/{email_id}/analyze", response_model=AnalysisResponse)
def run_analysis(email_id: str, enable_yara: bool = False, session: Session = Depends(get_db)) -> AnalysisResponse:
    """Run the full offline analysis chain. No external network calls are made."""
    email = repo.get_email(session, email_id)
    if email is None:
        raise HTTPException(status_code=404, detail="Email not found.")
    result = analyze_email(session, email, enable_yara=enable_yara)
    risk = result["risk"]
    return AnalysisResponse(
        email_id=email_id,
        risk=RiskOut(
            risk_score=risk["risk_score"], severity=risk["severity"], confidence=risk["confidence"],
            confidence_value=risk["confidence_value"], verdict=risk["verdict"], breakdown=risk["breakdown"],
            ml_probability=risk["ml_probability"], ml_label=risk["ml_label"],
            ml_model_version=risk["ml_model_version"], limitations=risk["limitations"],
        ),
        finding_count=len(result["findings"]),
        findings=[
            FindingOut(
                finding_ref=f["finding_ref"], rule_id=f.get("rule_id"), category=f.get("category", "other"),
                title=f.get("title", ""), description=f.get("description"), evidence=str(f.get("evidence")),
                severity_hint=f.get("severity_hint", "Low"), weight=int(f.get("weight", 0)),
                evidence_status=f.get("evidence_status", "suspicious"),
                source_engine=f.get("source_engine", "rules"),
            )
            for f in result["findings"]
        ],
        ioc_count=len(result["iocs"]),
        url_count=len(result["urls"]),
        attachment_count=len(result["attachments"]),
        mitre_mappings=result["mitre_mappings"],
        authentication=result["authentication"],
        ml_prediction=result["ml_prediction"],
        recommendations=result["recommendations"],
    )


@router.get("/analysis/url")
def analyse_single_url(url: str, anchor_text: str | None = None) -> Dict[str, Any]:
    """Static analysis of one URL. The URL is never requested."""
    return analyze_url(url, anchor_text=anchor_text, source_location="manual")


@router.post("/analysis/redirects")
def analyse_redirects(request: RedirectRequest) -> Dict[str, Any]:
    """Opt-in redirect investigation. Blocked unless the analyst consents."""
    if not request.consent:
        raise HTTPException(
            status_code=400,
            detail="Redirect analysis requires explicit consent (set consent=true). No request was made.",
        )
    return follow_redirects(request.url, consent=True, max_hops=request.max_hops)


@router.post("/analysis/domain")
def analyse_domain(request: DomainRequest) -> Dict[str, Any]:
    """Domain analysis. WHOIS/DNS lookups only run when consent is granted."""
    report = analyze_domain(
        request.domain, consent=request.consent, include_whois=request.include_whois,
        include_dns=request.include_dns,
    )
    if request.consent:
        report["authentication_dns"] = check_domain_authentication_dns(request.domain)
    return report


@router.get("/analysis/model")
def model_info() -> Dict[str, Any]:
    """Report the ML model's measured metrics and its limitations."""
    metadata = ml_classifier.load_metadata()
    if metadata is None:
        return {
            "trained": False,
            "message": "No model has been trained yet. Run: python -m app.detection.ml_classifier --train",
        }
    return {"trained": True, **metadata}


@router.post("/analysis/model/train")
def train_model(model_type: str = "random_forest") -> Dict[str, Any]:
    """Retrain the demonstration model on the labelled synthetic corpus."""
    if model_type not in ml_classifier.SUPPORTED_MODELS:
        raise HTTPException(status_code=400, detail=f"Unsupported model type '{model_type}'.")
    metrics = ml_classifier.train_model(model_type=model_type)
    ml_classifier.clear_cache()
    return metrics
