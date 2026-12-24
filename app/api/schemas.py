"""Pydantic request/response models for the PhishGuard AI API."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator

Priority = Literal["Low", "Medium", "High", "Critical"]
Status = Literal["New", "Under Investigation", "Escalated", "Resolved", "Closed"]
ReportFormat = Literal["pdf", "json", "csv"]


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str
    database: str
    capabilities: Dict[str, Any]
    ai_engine: Dict[str, Any]
    ml_model: Dict[str, Any]
    timestamp: datetime


class EmailSummary(BaseModel):
    email_id: str
    original_filename: str
    subject: Optional[str] = None
    from_address: Optional[str] = None
    from_display_name: Optional[str] = None
    from_domain: Optional[str] = None
    reply_to: Optional[str] = None
    date_header: Optional[str] = None
    sha256: str
    file_size: int
    attachment_count: int = 0
    url_count: int = 0
    analysis_status: str
    risk_score: Optional[int] = None
    severity: Optional[str] = None
    verdict: Optional[str] = None
    uploaded_at: Optional[datetime] = None


class UploadResponse(BaseModel):
    email: EmailSummary
    duplicate: bool = False
    parse_warnings: List[str] = Field(default_factory=list)
    message: str


class FindingOut(BaseModel):
    finding_ref: str
    rule_id: Optional[str] = None
    category: str
    title: str
    description: Optional[str] = None
    evidence: Optional[str] = None
    severity_hint: str
    weight: int
    evidence_status: str
    source_engine: str


class IOCOut(BaseModel):
    ioc_type: str
    value: str
    defanged_value: Optional[str] = None
    source_location: Optional[str] = None
    confidence: str
    is_public_routable: bool
    related_findings: List[str] = Field(default_factory=list)
    first_observed: Optional[datetime] = None


class RiskOut(BaseModel):
    risk_score: int
    severity: str
    confidence: str
    confidence_value: float
    verdict: str
    breakdown: List[Dict[str, Any]] = Field(default_factory=list)
    ml_probability: Optional[float] = None
    ml_label: Optional[str] = None
    ml_model_version: Optional[str] = None
    limitations: List[str] = Field(default_factory=list)


class AnalysisResponse(BaseModel):
    email_id: str
    risk: RiskOut
    finding_count: int
    findings: List[FindingOut]
    ioc_count: int
    url_count: int
    attachment_count: int
    mitre_mappings: List[Dict[str, Any]] = Field(default_factory=list)
    authentication: Dict[str, Any] = Field(default_factory=dict)
    ml_prediction: Dict[str, Any] = Field(default_factory=dict)
    recommendations: Dict[str, Any] = Field(default_factory=dict)
    notice: str = (
        "Automated assessment only. Confirmed, suspected and AI-generated content are labelled separately; "
        "the incident decision rests with the analyst."
    )


class EnrichRequest(BaseModel):
    consent: bool = Field(
        default=False,
        description="Must be true. Confirms the analyst authorises sending indicator values to external "
                    "threat-intelligence services. Email bodies and attachments are never sent.",
    )
    sources: Optional[List[Literal["virustotal", "abuseipdb", "urlhaus", "phishtank"]]] = None
    max_per_type: int = Field(default=10, ge=1, le=50)


class RedirectRequest(BaseModel):
    url: str
    consent: bool = False
    max_hops: int = Field(default=5, ge=1, le=10)


class DomainRequest(BaseModel):
    domain: str
    consent: bool = False
    include_whois: bool = True
    include_dns: bool = True


class InvestigationCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: Optional[str] = None
    priority: Priority = "Medium"
    analyst: Optional[str] = None
    email_id: Optional[str] = None

    @field_validator("title")
    @classmethod
    def _strip_title(cls, value: str) -> str:
        return value.strip()


class InvestigationUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    priority: Optional[Priority] = None
    status: Optional[Status] = None
    analyst: Optional[str] = None
    analyst_verdict: Optional[str] = None
    analyst_verdict_reason: Optional[str] = None


class NoteCreate(BaseModel):
    note: str = Field(min_length=1, max_length=8000)
    author: str = "analyst"
    note_type: Literal["observation", "decision", "override", "escalation"] = "observation"


class InvestigationOut(BaseModel):
    case_id: str
    title: str
    description: Optional[str] = None
    priority: str
    status: str
    analyst: Optional[str] = None
    analyst_verdict: Optional[str] = None
    analyst_verdict_reason: Optional[str] = None
    email_id: Optional[str] = None
    created_at: Optional[datetime] = None
    closed_at: Optional[datetime] = None
    notes: List[Dict[str, Any]] = Field(default_factory=list)


class AIInvestigationRequest(BaseModel):
    consent_to_send_to_ai: bool = Field(
        default=False,
        description="Must be true to use an external AI provider. The rule-based engine runs either way.",
    )
    email_id: Optional[str] = None


class AIQuestionRequest(BaseModel):
    question: str = Field(min_length=3, max_length=1000)
    consent_to_send_to_ai: bool = False


class ReportRequest(BaseModel):
    email_id: Optional[str] = None
    case_id: Optional[str] = None
    formats: List[ReportFormat] = Field(default_factory=lambda: ["pdf"])
    generated_by: str = "analyst"


class ReportOut(BaseModel):
    report_id: str
    report_format: str
    filename: str
    size_bytes: int
    sha256: Optional[str] = None
    case_id: Optional[str] = None
    email_id: Optional[str] = None
    created_at: Optional[datetime] = None
    download_url: str


class ErrorResponse(BaseModel):
    detail: str
