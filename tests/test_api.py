"""FastAPI endpoint tests, including the full upload -> analyse -> report flow."""
from __future__ import annotations

import pytest


def _upload(client, name, content):
    return client.post("/emails/upload", files={"file": (name, content, "message/rfc822")})


def test_health_reports_capabilities(client):
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["database"] == "ok"
    assert payload["capabilities"]["rule_based_fallback"] is True
    assert payload["ai_engine"]["fallback_engine_available"] is True


def test_root_and_docs_are_served(client):
    assert client.get("/").status_code == 200
    assert client.get("/openapi.json").status_code == 200


def test_upload_analyse_and_report_flow(client, phishing_sample):
    response = _upload(client, "sample_1.eml", phishing_sample)
    assert response.status_code == 201
    email = response.json()["email"]
    email_id = email["email_id"]
    assert email["analysis_status"] == "Pending"
    assert email["sha256"]

    analysis = client.post(f"/emails/{email_id}/analyze")
    assert analysis.status_code == 200
    data = analysis.json()
    assert data["risk"]["risk_score"] > 60
    assert data["risk"]["severity"] in ("High", "Critical")
    assert data["finding_count"] > 0
    assert data["ioc_count"] > 0
    assert data["mitre_mappings"]

    findings = client.get(f"/emails/{email_id}/findings").json()
    assert all(f["finding_ref"].startswith("F-") for f in findings)
    refs = [f["finding_ref"] for f in findings]
    assert len(refs) == len(set(refs))

    iocs = client.get(f"/emails/{email_id}/iocs").json()
    assert any(i["ioc_type"] == "url" for i in iocs)

    mitre = client.get(f"/emails/{email_id}/mitre").json()
    assert mitre["count"] >= 1
    assert all(m["supporting_findings"] for m in mitre["mappings"])

    risk = client.get(f"/emails/{email_id}/risk").json()
    assert risk["risk_score"] == data["risk"]["risk_score"]
    assert risk["breakdown"]

    case = client.post(
        "/investigations",
        json={"title": "Phishing triage", "priority": "High", "analyst": "tester", "email_id": email_id},
    )
    assert case.status_code == 201
    case_id = case.json()["case_id"]
    assert case_id.startswith("PG-")

    ai = client.post(f"/investigations/{case_id}/ai-investigation",
                     json={"consent_to_send_to_ai": False})
    assert ai.status_code == 200
    ai_payload = ai.json()
    assert ai_payload["engine"] == "rule_based_fallback"
    assert len(ai_payload["agent_outputs"]) == 6
    for output in ai_payload["agent_outputs"]:
        assert output["invalid_citations"] == []

    report = client.post("/reports/generate",
                         json={"email_id": email_id, "case_id": case_id, "formats": ["pdf", "json", "csv"]})
    assert report.status_code == 201
    files = report.json()
    assert {f["report_format"] for f in files} == {"pdf", "json", "csv"}
    for item in files:
        download = client.get(f"/reports/{item['report_id']}/download")
        assert download.status_code == 200
        assert len(download.content) > 100

    stats = client.get("/stats").json()
    assert stats["counters"]["total_emails"] == 1
    assert stats["counters"]["analyzed_emails"] == 1


def test_duplicate_upload_is_detected(client, legitimate_sample):
    first = _upload(client, "legit.eml", legitimate_sample).json()
    second = _upload(client, "legit.eml", legitimate_sample).json()
    assert second["duplicate"] is True
    assert second["email"]["email_id"] == first["email"]["email_id"]


def test_invalid_upload_is_rejected(client):
    response = _upload(client, "evil.exe", b"MZ\x90\x00binary")
    assert response.status_code == 400
    assert "Unsupported file type" in response.json()["detail"]

    response = _upload(client, "empty.eml", b"")
    assert response.status_code == 400

    response = _upload(client, "notmail.eml", b"just some random text with no headers")
    assert response.status_code == 400
    assert "RFC 822" in response.json()["detail"]


def test_unknown_ids_return_404(client):
    assert client.get("/emails/does-not-exist").status_code == 404
    assert client.post("/emails/does-not-exist/analyze").status_code == 404
    assert client.get("/investigations/PG-9999-9999").status_code == 404
    assert client.get("/reports/does-not-exist/download").status_code == 404


def test_enrichment_requires_consent(client, phishing_sample):
    email_id = _upload(client, "s.eml", phishing_sample).json()["email"]["email_id"]
    client.post(f"/emails/{email_id}/analyze")
    response = client.post(f"/emails/{email_id}/enrich", json={"consent": False})
    assert response.status_code == 400
    assert "consent" in response.json()["detail"].lower()


def test_redirect_analysis_requires_consent(client):
    response = client.post("/analysis/redirects", json={"url": "http://example.com/", "consent": False})
    assert response.status_code == 400
    assert "consent" in response.json()["detail"].lower()


def test_url_analysis_endpoint_is_offline(client):
    payload = client.get("/analysis/url", params={"url": "http://198.51.100.5/login/verify"}).json()
    assert payload["is_ip_url"] is True
    assert any(i["code"] == "URL-003" for i in payload["risk_indicators"])


def test_ai_investigation_requires_prior_analysis(client, phishing_sample):
    email_id = _upload(client, "s.eml", phishing_sample).json()["email"]["email_id"]
    case_id = client.post("/investigations",
                          json={"title": "Pending analysis case", "email_id": email_id}).json()["case_id"]
    response = client.post(f"/investigations/{case_id}/ai-investigation",
                           json={"consent_to_send_to_ai": False})
    assert response.status_code == 409


def test_case_lifecycle_and_analyst_override(client, legitimate_sample):
    email_id = _upload(client, "legit.eml", legitimate_sample).json()["email"]["email_id"]
    client.post(f"/emails/{email_id}/analyze")
    case_id = client.post("/investigations",
                          json={"title": "Review", "priority": "Low", "email_id": email_id}).json()["case_id"]

    updated = client.patch(f"/investigations/{case_id}", json={"status": "Under Investigation"}).json()
    assert updated["status"] == "Under Investigation"

    noted = client.post(f"/investigations/{case_id}/notes",
                        json={"note": "Confirmed with the sender by phone.", "note_type": "observation"}).json()
    assert len(noted["notes"]) == 1

    closed = client.patch(
        f"/investigations/{case_id}",
        json={"status": "Closed", "analyst_verdict": "Legitimate",
              "analyst_verdict_reason": "Verified out of band; tool score was low."},
    ).json()
    assert closed["status"] == "Closed"
    assert closed["analyst_verdict"] == "Legitimate"
    assert closed["closed_at"] is not None
    assert any(n["type"] == "decision" for n in closed["notes"])

    reopened = client.patch(f"/investigations/{case_id}", json={"status": "Under Investigation"}).json()
    assert reopened["status"] == "Under Investigation"
    assert reopened["closed_at"] is None


def test_invalid_status_is_rejected(client):
    case_id = client.post("/investigations", json={"title": "Status validation case"}).json()["case_id"]
    response = client.patch(f"/investigations/{case_id}", json={"status": "Nonsense"})
    assert response.status_code == 422  # pydantic literal validation


def test_report_requires_analysis_first(client, phishing_sample):
    email_id = _upload(client, "s.eml", phishing_sample).json()["email"]["email_id"]
    response = client.post("/reports/generate", json={"email_id": email_id, "formats": ["json"]})
    assert response.status_code == 409


def test_ioc_export_formats(client, credential_sample):
    email_id = _upload(client, "c.eml", credential_sample).json()["email"]["email_id"]
    client.post(f"/emails/{email_id}/analyze")

    csv_response = client.get("/iocs/export", params={"fmt": "csv", "email_id": email_id})
    assert csv_response.status_code == 200
    assert csv_response.text.splitlines()[0].startswith("type,value")

    json_response = client.get("/iocs/export", params={"fmt": "json", "email_id": email_id})
    assert json_response.status_code == 200
    assert json_response.json()["count"] > 0


def test_threat_intel_sources_endpoint(client):
    payload = client.get("/threat-intel/sources").json()
    assert payload["sources"]["virustotal"]["enabled"] is False  # no key in tests
    assert "consent" in payload["notice"].lower()


def test_audit_log_records_actions(client, legitimate_sample):
    email_id = _upload(client, "legit.eml", legitimate_sample).json()["email"]["email_id"]
    client.post(f"/emails/{email_id}/analyze")
    entries = client.get("/audit").json()["entries"]
    actions = {entry["action"] for entry in entries}
    assert {"email.upload", "email.analyze"} <= actions


def test_ai_question_is_answered_from_evidence(client, phishing_sample):
    email_id = _upload(client, "s.eml", phishing_sample).json()["email"]["email_id"]
    client.post(f"/emails/{email_id}/analyze")
    case_id = client.post("/investigations",
                          json={"title": "Question case", "email_id": email_id}).json()["case_id"]
    response = client.post(f"/investigations/{case_id}/ai-question",
                           json={"question": "What were the SPF and DMARC results?"})
    assert response.status_code == 200
    payload = response.json()
    assert "spf" in payload["answer"].lower()
    assert payload["engine"] == "rule_based_fallback"


def test_mitre_catalogue_endpoint(client):
    payload = client.get("/mitre/techniques").json()
    assert payload["count"] >= 15
    assert "T1566.001" in payload["techniques"]
