"""Shared pytest fixtures.

Every test runs against a throwaway SQLite database and storage tree, so no
test can touch real evidence or the analyst's working data.
"""
from __future__ import annotations

import os
import sys
from email.message import EmailMessage
from pathlib import Path
from typing import Callable

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Make sure no test can accidentally reach the network through a real key.
os.environ.pop("VIRUSTOTAL_API_KEY", None)
os.environ.pop("ABUSEIPDB_API_KEY", None)
os.environ.pop("OPENAI_API_KEY", None)
os.environ["PHISHGUARD_ENABLE_EXTERNAL_LOOKUPS"] = "false"


@pytest.fixture(scope="function")
def settings(tmp_path, monkeypatch):
    """Point every storage path at a temporary directory."""
    from app import config

    config.reset_settings_cache()
    current = config.get_settings()
    monkeypatch.setattr(current, "storage_dir", tmp_path / "storage", raising=False)
    monkeypatch.setattr(current, "upload_dir", tmp_path / "storage" / "uploaded_emails", raising=False)
    monkeypatch.setattr(current, "attachment_meta_dir", tmp_path / "storage" / "attachments", raising=False)
    monkeypatch.setattr(current, "report_dir", tmp_path / "storage" / "reports", raising=False)
    monkeypatch.setattr(current, "log_dir", tmp_path / "storage" / "logs", raising=False)
    monkeypatch.setattr(current, "database_url", f"sqlite:///{tmp_path / 'test.db'}", raising=False)
    current.ensure_directories()
    yield current
    config.reset_settings_cache()


@pytest.fixture(scope="function")
def db(settings):
    """A database bound to the temporary path, torn down afterwards."""
    from app.database.session import init_db, reset_engine

    reset_engine()
    init_db(settings.database_url)
    yield
    reset_engine()


@pytest.fixture(scope="function")
def session(db):
    from app.database.session import get_session_factory

    session = get_session_factory()()
    try:
        yield session
        session.commit()
    finally:
        session.close()


@pytest.fixture(scope="function")
def client(db, settings):
    """FastAPI test client bound to the temporary database."""
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="session")
def sample_dir() -> Path:
    directory = ROOT / "datasets"
    if not list(directory.glob("**/*.eml")):
        sys.path.insert(0, str(ROOT / "scripts"))
        import generate_samples  # type: ignore

        generate_samples.generate(verbose=False)
    return directory


@pytest.fixture(scope="session")
def phishing_sample(sample_dir) -> bytes:
    return (sample_dir / "phishing_emails" / "sample_1_suspicious_password_reset.eml").read_bytes()


@pytest.fixture(scope="session")
def invoice_sample(sample_dir) -> bytes:
    return (sample_dir / "phishing_emails" / "sample_2_fake_invoice.eml").read_bytes()


@pytest.fixture(scope="session")
def credential_sample(sample_dir) -> bytes:
    return (sample_dir / "phishing_emails" / "sample_3_account_verification.eml").read_bytes()


@pytest.fixture(scope="session")
def legitimate_sample(sample_dir) -> bytes:
    return (sample_dir / "legitimate_emails" / "sample_4_legitimate_business.eml").read_bytes()


@pytest.fixture
def make_email() -> Callable[..., bytes]:
    """Build a small RFC 822 message for focused tests."""

    def _build(subject: str = "Test", sender: str = "sender@example.com", to: str = "user@example.com",
               body: str = "Hello", html: str = "", headers: dict | None = None,
               attachments: list | None = None) -> bytes:
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = sender
        message["To"] = to
        message["Date"] = "Mon, 15 Dec 2026 10:00:00 +0000"
        message["Message-ID"] = "<test@example.com>"
        message["MIME-Version"] = "1.0"
        for name, value in (headers or {}).items():
            message[name] = value
        message.set_content(body)
        if html:
            message.add_alternative(html, subtype="html")
        for attachment in attachments or []:
            mime = attachment.get("mime", "application/octet-stream")
            maintype, _, subtype = mime.partition("/")
            message.add_attachment(
                attachment.get("content", b"SAMPLE"),
                maintype=maintype or "application",
                subtype=subtype or "octet-stream",
                filename=attachment["filename"],
            )
        return message.as_bytes()

    return _build
