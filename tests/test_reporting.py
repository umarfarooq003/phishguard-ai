"""Report payload, PDF/JSON/CSV writers and response recommendations (MODULES 14, 15)."""
from __future__ import annotations

import json

import pytest

from app.database import repository as repo
from app.pipeline import analyze_email, run_ai_investigation, store_upload
from app.reporting.csv_report import build_combined_csv, findings_to_csv, iocs_to_csv, mitre_to_csv
from app.reporting.json_report import build_report_payload, write_json_report
from app.reporting.pdf_report import write_pdf_report
from app.reporting.recommendations import build_recommendations

REQUIRED_SECTIONS = [
    "report", "email", "header_analysis", "authentication_analysis", "url_analysis",
    "attachment_analysis", "iocs", "threat_intelligence", "detection", "risk_assessment",
    "mitre_attack", "ai_investigation", "analyst_findings", "recommended_response",
    "limitations", "conclusion",
]


@pytest.fixture
def analysed_case(session, phishing_sample):
    """An uploaded, analysed email with a case and an AI investigation."""
    result = store_upload(session, "sample_1.eml", phishing_sample)
    email = result["email"]
    analyze_email(session, email)
    investigation = repo.create_investigation(
        session, title="Suspected credential phishing", description="Reported by a user",
        priority="High", analyst="tester", email_id=email.id,
    )
    repo.add_note(session, investigation.id, "Verified with the user by phone.", author="tester")
    run_ai_investigation(session, email, consent=False, investigation_id=investigation.id)
    session.commit()
    return repo.get_email(session, email.id), repo.get_investigation(session, investigation.case_id)


def test_payload_contains_every_required_section(session, analysed_case):
    email, investigation = analysed_case
    payload = build_report_payload(session, email, investigation)
    for section in REQUIRED_SECTIONS:
        assert section in payload, f"missing report section: {section}"


def test_payload_identifies_the_email(session, analysed_case):
    email, investigation = analysed_case
    payload = build_report_payload(session, email, investigation)
    assert payload["report"]["case_id"] == investigation.case_id
    assert payload["email"]["sha256"] == email.sha256
    assert payload["email"]["subject"] == email.subject
    assert payload["email"]["sender"] == email.from_address
    assert payload["email"]["recipients"]


def test_payload_separates_evidence_classes(session, analysed_case):
    email, investigation = analysed_case
    payload = build_report_payload(session, email, investigation)
    by_status = payload["detection"]["by_status"]
    assert set(by_status) == {"confirmed", "suspicious", "unverified"}
    assert sum(by_status.values()) == payload["detection"]["finding_count"]
    assert set(payload["evidence_legend"]) >= {"confirmed", "suspicious", "unverified", "ai_generated"}
    ai_section = payload["ai_investigation"]
    assert ai_section["engine"] == "rule_based_fallback"
    assert "hypotheses" in ai_section


def test_payload_states_its_limitations(session, analysed_case):
    email, investigation = analysed_case
    payload = build_report_payload(session, email, investigation)
    text = " ".join(payload["limitations"]).lower()
    assert "cryptographic" in text
    assert "not executed" in text or "detonate" in text
    assert payload["conclusion"]["decision_owner"].lower().startswith("soc analyst")
    assert "none" in payload["conclusion"]["automated_actions_taken"].lower()


def test_threat_intel_absence_is_reported_as_unknown(session, analysed_case):
    email, investigation = analysed_case
    payload = build_report_payload(session, email, investigation)
    assert payload["threat_intelligence"]["lookups_performed"] == 0
    assert "consent" in payload["threat_intelligence"]["note"].lower()


def test_pdf_is_written_and_well_formed(session, analysed_case, settings):
    email, investigation = analysed_case
    payload = build_report_payload(session, email, investigation)
    path = write_pdf_report(payload, "test_report")
    assert path.exists()
    assert path.parent == settings.report_dir
    data = path.read_bytes()
    assert data.startswith(b"%PDF")
    assert data.rstrip().endswith(b"%%EOF")
    assert len(data) > 5000


def test_json_report_round_trips(session, analysed_case):
    email, investigation = analysed_case
    payload = build_report_payload(session, email, investigation)
    path = write_json_report(payload, "test_report")
    reloaded = json.loads(path.read_text(encoding="utf-8"))
    assert reloaded["email"]["sha256"] == email.sha256
    assert reloaded["detection"]["finding_count"] == payload["detection"]["finding_count"]


def test_csv_sections_have_headers(session, analysed_case):
    email, investigation = analysed_case
    payload = build_report_payload(session, email, investigation)
    assert iocs_to_csv(payload).splitlines()[0].startswith("type,value")
    assert findings_to_csv(payload).splitlines()[0].startswith("finding_ref,rule_id")
    assert mitre_to_csv(payload).splitlines()[0].startswith("technique_id,technique_name")

    combined = build_combined_csv(payload)
    assert "## INDICATORS OF COMPROMISE" in combined
    assert "## FINDINGS" in combined
    assert "## MITRE ATT&CK MAPPINGS" in combined
    assert "defanged" in combined.lower()


def test_csv_handles_quotes_in_the_subject(session, analysed_case):
    email, investigation = analysed_case
    payload = build_report_payload(session, email, investigation)
    payload["email"]["subject"] = 'He said "urgent" today'
    combined = build_combined_csv(payload)
    assert '""urgent""' in combined


def test_recommendations_always_require_human_approval():
    result = build_recommendations(
        {"severity": "Critical", "confidence": "High"},
        [{"category": "attachment", "rule_id": "ATT-001"}, {"category": "url", "rule_id": "URL-008"}],
    )
    assert "human approval" in result["human_approval_notice"].lower()
    assert result["recommendations"]
    actions = " ".join(item["action"].lower() for item in result["recommendations"])
    assert "sandbox" in actions
    assert "escalate" in actions
    for forbidden in ("automatic deletion", "automatic ip", "automatic firewall", "automatic account"):
        assert any(forbidden in item.lower() for item in result["prohibited_automation"])


def test_recommendations_for_a_clean_email():
    result = build_recommendations({"severity": "Informational", "confidence": "Medium"}, [])
    assert result["recommendations"]
    assert any("no containment action" in item["action"].lower() for item in result["recommendations"])


def test_credential_harvesting_triggers_identity_response():
    result = build_recommendations(
        {"severity": "High", "confidence": "High"}, [{"category": "html", "rule_id": "HTML-003"}]
    )
    actions = " ".join(item["action"].lower() for item in result["recommendations"])
    assert "reset those credentials" in actions or "revoke active sessions" in actions


def test_report_records_are_persisted(client, phishing_sample):
    upload = client.post("/emails/upload",
                         files={"file": ("s.eml", phishing_sample, "message/rfc822")}).json()
    email_id = upload["email"]["email_id"]
    client.post(f"/emails/{email_id}/analyze")
    created = client.post("/reports/generate", json={"email_id": email_id, "formats": ["json"]}).json()
    listing = client.get("/reports").json()
    assert any(item["report_id"] == created[0]["report_id"] for item in listing)
    assert created[0]["sha256"]
