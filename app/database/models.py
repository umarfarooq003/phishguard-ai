"""SQLAlchemy ORM models for PhishGuard AI (SQLite).

No secrets or API keys are ever persisted here - they live in the environment.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from app.utils.timestamps import utc_now


def _uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )


# --------------------------------------------------------------------------- #
# Case management
# --------------------------------------------------------------------------- #
class Investigation(TimestampMixin, Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    case_id: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    priority: Mapped[str] = mapped_column(String(16), default="Medium", index=True)
    status: Mapped[str] = mapped_column(String(32), default="New", index=True)
    analyst: Mapped[Optional[str]] = mapped_column(String(128))
    analyst_verdict: Mapped[Optional[str]] = mapped_column(String(64))
    analyst_verdict_reason: Mapped[Optional[str]] = mapped_column(Text)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    email_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("emails.id", ondelete="SET NULL"))
    email: Mapped[Optional["Email"]] = relationship(back_populates="investigations")
    notes: Mapped[List["AnalystNote"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", order_by="AnalystNote.created_at"
    )
    ai_investigations: Mapped[List["AIInvestigation"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan"
    )
    reports: Mapped[List["GeneratedReport"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan"
    )


# --------------------------------------------------------------------------- #
# Email + parsed artefacts
# --------------------------------------------------------------------------- #
class Email(TimestampMixin, Base):
    __tablename__ = "emails"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_path: Mapped[str] = mapped_column(Text, nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    md5: Mapped[Optional[str]] = mapped_column(String(32), index=True)

    message_id: Mapped[Optional[str]] = mapped_column(String(512), index=True)
    subject: Mapped[Optional[str]] = mapped_column(Text)
    from_display_name: Mapped[Optional[str]] = mapped_column(String(255))
    from_address: Mapped[Optional[str]] = mapped_column(String(320), index=True)
    from_domain: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    reply_to: Mapped[Optional[str]] = mapped_column(String(320))
    return_path: Mapped[Optional[str]] = mapped_column(String(320))
    to_addresses: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    cc_addresses: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    bcc_addresses: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    date_header: Mapped[Optional[str]] = mapped_column(String(128))
    date_parsed: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    mime_type: Mapped[Optional[str]] = mapped_column(String(128))
    has_html_body: Mapped[bool] = mapped_column(Boolean, default=False)
    body_text: Mapped[Optional[str]] = mapped_column(Text)
    body_html: Mapped[Optional[str]] = mapped_column(Text)
    parse_warnings: Mapped[Optional[list]] = mapped_column(JSON, default=list)

    analysis_status: Mapped[str] = mapped_column(String(32), default="Pending", index=True)
    analyzed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    headers: Mapped[List["EmailHeader"]] = relationship(back_populates="email", cascade="all, delete-orphan")
    attachments: Mapped[List["Attachment"]] = relationship(back_populates="email", cascade="all, delete-orphan")
    urls: Mapped[List["ExtractedURL"]] = relationship(back_populates="email", cascade="all, delete-orphan")
    iocs: Mapped[List["IOCIndicator"]] = relationship(back_populates="email", cascade="all, delete-orphan")
    findings: Mapped[List["PhishingFinding"]] = relationship(back_populates="email", cascade="all, delete-orphan")
    risk_assessments: Mapped[List["RiskAssessment"]] = relationship(back_populates="email", cascade="all, delete-orphan")
    mitre_mappings: Mapped[List["MITREMapping"]] = relationship(back_populates="email", cascade="all, delete-orphan")
    investigations: Mapped[List["Investigation"]] = relationship(back_populates="email")

    __table_args__ = (Index("ix_emails_status_created", "analysis_status", "created_at"),)


class EmailHeader(Base):
    __tablename__ = "email_headers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email_id: Mapped[str] = mapped_column(String(36), ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128), index=True)
    value: Mapped[str] = mapped_column(Text)
    ordinal: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    email: Mapped["Email"] = relationship(back_populates="headers")


class Attachment(Base):
    __tablename__ = "attachments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email_id: Mapped[str] = mapped_column(String(36), ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    safe_filename: Mapped[str] = mapped_column(String(255))
    extension: Mapped[Optional[str]] = mapped_column(String(32), index=True)
    declared_mime: Mapped[Optional[str]] = mapped_column(String(128))
    detected_signature: Mapped[Optional[str]] = mapped_column(String(128))
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    md5: Mapped[Optional[str]] = mapped_column(String(32), index=True)
    risk_flags: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    archive_summary: Mapped[Optional[dict]] = mapped_column(JSON)
    yara_matches: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    metadata_path: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    email: Mapped["Email"] = relationship(back_populates="attachments")


class ExtractedURL(Base):
    __tablename__ = "extracted_urls"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email_id: Mapped[str] = mapped_column(String(36), ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(Text)
    defanged_url: Mapped[Optional[str]] = mapped_column(Text)
    scheme: Mapped[Optional[str]] = mapped_column(String(16))
    domain: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    registered_domain: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    subdomain: Mapped[Optional[str]] = mapped_column(String(255))
    path: Mapped[Optional[str]] = mapped_column(Text)
    port: Mapped[Optional[int]] = mapped_column(Integer)
    source_location: Mapped[str] = mapped_column(String(64), default="body_text")
    anchor_text: Mapped[Optional[str]] = mapped_column(Text)
    risk_indicators: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    risk_points: Mapped[int] = mapped_column(Integer, default=0)
    redirect_chain: Mapped[Optional[list]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    email: Mapped["Email"] = relationship(back_populates="urls")


class IOCIndicator(Base):
    __tablename__ = "ioc_indicators"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email_id: Mapped[str] = mapped_column(String(36), ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    ioc_type: Mapped[str] = mapped_column(String(32), index=True)
    value: Mapped[str] = mapped_column(Text, index=True)
    defanged_value: Mapped[Optional[str]] = mapped_column(Text)
    source_location: Mapped[Optional[str]] = mapped_column(String(64))
    confidence: Mapped[str] = mapped_column(String(16), default="Medium")
    is_public_routable: Mapped[bool] = mapped_column(Boolean, default=True)
    related_findings: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    first_observed: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    email: Mapped["Email"] = relationship(back_populates="iocs")

    __table_args__ = (
        UniqueConstraint("email_id", "ioc_type", "value", name="uq_ioc_per_email"),
        Index("ix_ioc_type_value", "ioc_type", "value"),
    )


class ThreatIntelResult(Base):
    __tablename__ = "threat_intel_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(32), index=True)
    indicator: Mapped[str] = mapped_column(Text, index=True)
    indicator_type: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32), default="unknown")
    verdict: Mapped[Optional[str]] = mapped_column(String(64))
    score: Mapped[Optional[float]] = mapped_column(Float)
    raw_summary: Mapped[Optional[dict]] = mapped_column(JSON)
    error: Mapped[Optional[str]] = mapped_column(Text)
    looked_up_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class PhishingFinding(Base):
    __tablename__ = "phishing_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email_id: Mapped[str] = mapped_column(String(36), ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    finding_ref: Mapped[str] = mapped_column(String(16), index=True)  # e.g. F-001, cited by AI agents
    category: Mapped[str] = mapped_column(String(64), index=True)
    rule_id: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[Optional[str]] = mapped_column(Text)
    evidence: Mapped[Optional[str]] = mapped_column(Text)
    severity_hint: Mapped[str] = mapped_column(String(16), default="Low")
    weight: Mapped[int] = mapped_column(Integer, default=0)
    evidence_status: Mapped[str] = mapped_column(String(24), default="confirmed")  # confirmed|suspicious|unverified
    source_engine: Mapped[str] = mapped_column(String(32), default="rules")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    email: Mapped["Email"] = relationship(back_populates="findings")

    __table_args__ = (UniqueConstraint("email_id", "finding_ref", name="uq_finding_ref_per_email"),)


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email_id: Mapped[str] = mapped_column(String(36), ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    severity: Mapped[str] = mapped_column(String(16), default="Informational", index=True)
    confidence: Mapped[str] = mapped_column(String(16), default="Low")
    confidence_value: Mapped[float] = mapped_column(Float, default=0.0)
    verdict: Mapped[str] = mapped_column(String(32), default="Undetermined")
    breakdown: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    ml_probability: Mapped[Optional[float]] = mapped_column(Float)
    ml_label: Mapped[Optional[str]] = mapped_column(String(32))
    ml_model_version: Mapped[Optional[str]] = mapped_column(String(64))
    limitations: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    email: Mapped["Email"] = relationship(back_populates="risk_assessments")


class MITREMapping(Base):
    __tablename__ = "mitre_mappings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email_id: Mapped[str] = mapped_column(String(36), ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    technique_id: Mapped[str] = mapped_column(String(32), index=True)
    technique_name: Mapped[str] = mapped_column(String(255))
    tactic: Mapped[str] = mapped_column(String(128))
    explanation: Mapped[Optional[str]] = mapped_column(Text)
    supporting_findings: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    confidence: Mapped[str] = mapped_column(String(16), default="Low")
    dataset_version: Mapped[Optional[str]] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    email: Mapped["Email"] = relationship(back_populates="mitre_mappings")

    __table_args__ = (UniqueConstraint("email_id", "technique_id", name="uq_technique_per_email"),)


class AIInvestigation(Base):
    __tablename__ = "ai_investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    email_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    engine: Mapped[str] = mapped_column(String(32), default="rule_based_fallback")
    model_name: Mapped[Optional[str]] = mapped_column(String(64))
    consent_granted: Mapped[bool] = mapped_column(Boolean, default=False)
    agent_outputs: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    summary: Mapped[Optional[str]] = mapped_column(Text)
    hypotheses: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    recommendations: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    suggested_severity: Mapped[Optional[str]] = mapped_column(String(16))
    prompt_injection_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    prompt_injection_details: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    error: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    investigation: Mapped[Optional["Investigation"]] = relationship(back_populates="ai_investigations")


class AnalystNote(Base):
    __tablename__ = "analyst_notes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    author: Mapped[str] = mapped_column(String(128), default="analyst")
    note: Mapped[str] = mapped_column(Text)
    note_type: Mapped[str] = mapped_column(String(32), default="observation")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    investigation: Mapped["Investigation"] = relationship(back_populates="notes")


class GeneratedReport(Base):
    __tablename__ = "generated_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    email_id: Mapped[Optional[str]] = mapped_column(String(36), index=True)
    report_format: Mapped[str] = mapped_column(String(16), default="pdf", index=True)
    filename: Mapped[str] = mapped_column(String(255))
    file_path: Mapped[str] = mapped_column(Text)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[Optional[str]] = mapped_column(String(64))
    generated_by: Mapped[str] = mapped_column(String(128), default="analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)

    investigation: Mapped[Optional["Investigation"]] = relationship(back_populates="reports")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    actor: Mapped[str] = mapped_column(String(128), default="analyst")
    entity_type: Mapped[Optional[str]] = mapped_column(String(64))
    entity_id: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    detail: Mapped[Optional[dict]] = mapped_column(JSON)
    outcome: Mapped[str] = mapped_column(String(32), default="success")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)
