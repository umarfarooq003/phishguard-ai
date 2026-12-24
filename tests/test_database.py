"""Database schema, repository operations and case management (MODULE 13)."""
from __future__ import annotations

import pytest
from sqlalchemy import inspect

from app.database import repository as repo
from app.database.models import Base
from app.database.session import get_engine
from app.pipeline import UploadRejected, analyze_email, store_upload

EXPECTED_TABLES = {
    "investigations", "emails", "email_headers", "attachments", "extracted_urls",
    "ioc_indicators", "threat_intel_results", "phishing_findings", "risk_assessments",
    "mitre_mappings", "ai_investigations", "analyst_notes", "generated_reports", "audit_logs",
}


def test_every_required_table_exists(db):
    tables = set(inspect(get_engine()).get_table_names())
    assert EXPECTED_TABLES <= tables, EXPECTED_TABLES - tables


def test_searchable_columns_are_indexed(db):
    inspector = inspect(get_engine())
    indexed = {
        (table, column)
        for table in EXPECTED_TABLES
        for index in inspector.get_indexes(table)
        for column in index["column_names"]
    }
    for pair in [("emails", "sha256"), ("emails", "from_address"), ("ioc_indicators", "value"),
                 ("ioc_indicators", "ioc_type"), ("investigations", "case_id"),
                 ("phishing_findings", "finding_ref"), ("audit_logs", "action")]:
        assert pair in indexed, f"{pair[1]} on {pair[0]} is not indexed"


def test_upload_is_stored_with_headers(session, phishing_sample):
    result = store_upload(session, "sample.eml", phishing_sample)
    email = result["email"]
    assert result["duplicate"] is False
    assert email.sha256 and email.analysis_status == "Pending"
    assert len(email.headers) > 5
    stored = repo.get_email(session, email.id)
    assert stored.subject == "URGENT: Your password expires in 24 hours"


def test_original_file_is_preserved(session, phishing_sample, settings):
    from pathlib import Path

    email = store_upload(session, "sample.eml", phishing_sample)["email"]
    stored_path = Path(email.stored_path)
    assert stored_path.exists()
    assert stored_path.read_bytes() == phishing_sample
    assert stored_path.parent == settings.upload_dir


def test_duplicate_detection_by_hash(session, phishing_sample):
    first = store_upload(session, "a.eml", phishing_sample)
    second = store_upload(session, "b.eml", phishing_sample)
    assert second["duplicate"] is True
    assert second["email"].id == first["email"].id


def test_invalid_upload_raises(session):
    with pytest.raises(UploadRejected):
        store_upload(session, "bad.exe", b"MZ binary")


def test_reanalysis_replaces_artifacts_without_duplicating(session, phishing_sample):
    email = store_upload(session, "sample.eml", phishing_sample)["email"]
    first = analyze_email(session, email)
    second = analyze_email(session, email)
    stored = repo.get_email(session, email.id)
    assert len(stored.findings) == len(second["findings"])
    assert len(first["findings"]) == len(second["findings"])
    refs = [f.finding_ref for f in stored.findings]
    assert len(refs) == len(set(refs))


def test_case_ids_are_sequential_and_unique(session):
    ids = [repo.create_investigation(session, title=f"Case number {i}").case_id for i in range(3)]
    assert len(set(ids)) == 3
    assert all(case_id.startswith("PG-") for case_id in ids)
    assert ids == sorted(ids)


def test_invalid_priority_and_status_are_rejected(session):
    with pytest.raises(ValueError):
        repo.create_investigation(session, title="Bad priority case", priority="Urgent")
    investigation = repo.create_investigation(session, title="Valid case")
    with pytest.raises(ValueError):
        repo.update_investigation(session, investigation.case_id, status="Nonsense")


def test_case_can_be_closed_and_reopened(session):
    investigation = repo.create_investigation(session, title="Lifecycle case")
    closed = repo.update_investigation(session, investigation.case_id, status="Closed")
    assert closed.closed_at is not None
    reopened = repo.update_investigation(session, investigation.case_id, status="Under Investigation")
    assert reopened.closed_at is None


def test_notes_are_ordered_and_attributed(session):
    investigation = repo.create_investigation(session, title="Note taking case")
    repo.add_note(session, investigation.id, "first", author="alice")
    repo.add_note(session, investigation.id, "second", author="bob", note_type="decision")
    stored = repo.get_investigation(session, investigation.case_id)
    assert [n.note for n in stored.notes] == ["first", "second"]
    assert stored.notes[1].note_type == "decision"


def test_audit_log_is_written_for_every_action(session, phishing_sample):
    email = store_upload(session, "sample.eml", phishing_sample)["email"]
    analyze_email(session, email)
    actions = {entry.action for entry in repo.list_audit_logs(session)}
    assert {"email.upload", "email.analyze"} <= actions


def test_rejected_upload_is_audited(session):
    with pytest.raises(UploadRejected):
        store_upload(session, "bad.exe", b"MZ")
    entries = repo.list_audit_logs(session)
    assert any(entry.outcome == "rejected" for entry in entries)


def test_dashboard_stats_reflect_the_data(session, phishing_sample, legitimate_sample):
    for name, content in (("p.eml", phishing_sample), ("l.eml", legitimate_sample)):
        email = store_upload(session, name, content)["email"]
        analyze_email(session, email)
    session.commit()
    stats = repo.dashboard_stats(session)
    assert stats["total_emails"] == 2
    assert stats["analyzed_emails"] == 2
    assert stats["pending_investigations"] == 0
    assert stats["phishing_detections"] >= 1
    assert stats["total_iocs"] > 0


def test_iocs_are_not_duplicated_for_one_email(session, phishing_sample):
    email = store_upload(session, "s.eml", phishing_sample)["email"]
    analyze_email(session, email)
    rows = repo.list_iocs(session, email_id=email.id)
    keys = [(row.ioc_type, row.value) for row in rows]
    assert len(keys) == len(set(keys))


def test_models_metadata_matches_expected_tables():
    assert EXPECTED_TABLES <= set(Base.metadata.tables)
