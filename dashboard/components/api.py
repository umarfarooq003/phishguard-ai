"""Thin HTTP client the dashboard uses to talk to the PhishGuard AI API."""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

import requests
import streamlit as st

API_BASE = os.getenv("PHISHGUARD_API_URL", "http://127.0.0.1:8000")
TIMEOUT = int(os.getenv("PHISHGUARD_DASHBOARD_TIMEOUT", "120"))


class ApiError(Exception):
    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _request(method: str, path: str, **kwargs: Any) -> Any:
    url = f"{API_BASE}{path}"
    try:
        response = requests.request(method, url, timeout=TIMEOUT, **kwargs)
    except requests.exceptions.ConnectionError as exc:
        raise ApiError(
            f"Cannot reach the PhishGuard API at {API_BASE}. Start it with scripts/start.sh "
            f"(or: uvicorn app.main:app --host 127.0.0.1 --port 8000)."
        ) from exc
    except requests.exceptions.Timeout as exc:
        raise ApiError(f"The API did not respond within {TIMEOUT}s.") from exc
    if response.status_code >= 400:
        detail = response.text
        try:
            detail = response.json().get("detail", detail)
        except Exception:
            pass
        raise ApiError(str(detail), response.status_code)
    if response.headers.get("content-type", "").startswith("application/json"):
        return response.json()
    return response.content


def get(path: str, params: Optional[Dict[str, Any]] = None) -> Any:
    return _request("GET", path, params=params)


def post(path: str, json_body: Optional[Dict[str, Any]] = None, files: Any = None,
         params: Optional[Dict[str, Any]] = None) -> Any:
    return _request("POST", path, json=json_body, files=files, params=params)


def patch(path: str, json_body: Dict[str, Any]) -> Any:
    return _request("PATCH", path, json=json_body)


def download(path: str) -> bytes:
    return _request("GET", path)


@st.cache_data(ttl=20, show_spinner=False)
def health() -> Dict[str, Any]:
    return get("/health")


@st.cache_data(ttl=10, show_spinner=False)
def stats() -> Dict[str, Any]:
    return get("/stats")


@st.cache_data(ttl=10, show_spinner=False)
def list_emails(limit: int = 100) -> List[Dict[str, Any]]:
    return get("/emails", {"limit": limit})


def refresh() -> None:
    """Drop cached API responses after a state-changing action."""
    for fn in (health, stats, list_emails):
        try:
            fn.clear()
        except Exception:
            pass


def email_options() -> Tuple[List[str], Dict[str, Dict[str, Any]]]:
    """Return selectbox labels plus a lookup of label -> email record."""
    emails = list_emails()
    lookup: Dict[str, Dict[str, Any]] = {}
    labels: List[str] = []
    for item in emails:
        subject = (item.get("subject") or "(no subject)")[:60]
        label = f"{subject} - {item.get('from_address') or 'unknown'} [{item.get('analysis_status')}]"
        labels.append(label)
        lookup[label] = item
    return labels, lookup
