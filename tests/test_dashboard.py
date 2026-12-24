"""Dashboard smoke tests.

Streamlit's headless AppTest harness runs each page as a script and reports any
uncaught exception, so these tests catch duplicate widget IDs, bad imports and
template errors without needing a browser. They pass whether or not the API is
running: with the API down, each page is expected to show its connection banner
and stop cleanly rather than raise.
"""
from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "dashboard"

pytest.importorskip("streamlit.testing.v1", reason="streamlit testing harness unavailable")

PAGES = [DASHBOARD / "Home.py"] + sorted((DASHBOARD / "pages").glob("*.py"))


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_page_renders_without_exceptions(page):
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file(str(page), default_timeout=90)
    app.run()
    assert not app.exception, [str(e.value) for e in app.exception]


def test_every_required_page_exists():
    names = {page.name for page in PAGES}
    expected = {
        "Home.py",
        "01_Email_Investigation.py",
        "02_Header_Analysis.py",
        "03_URL_Investigation.py",
        "04_IOC_Analysis.py",
        "05_Threat_Intelligence.py",
        "06_AI_Investigator.py",
        "07_MITRE_ATT&CK.py",
        "08_Incident_Reports.py",
    }
    assert expected <= names


def test_api_client_reports_a_helpful_error_when_the_backend_is_down(monkeypatch):
    import sys

    sys.path.insert(0, str(DASHBOARD))
    from components import api

    import requests

    def boom(*args, **kwargs):
        raise requests.exceptions.ConnectionError("refused")

    monkeypatch.setattr(requests, "request", boom)
    with pytest.raises(api.ApiError) as excinfo:
        api.get("/health")
    assert "scripts/start.sh" in str(excinfo.value)
