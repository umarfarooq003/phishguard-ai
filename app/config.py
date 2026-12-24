"""Central configuration for PhishGuard AI.

All secrets come from environment variables / .env and are never written to the
database or to generated reports.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

try:  # optional dependency, degrade silently
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # pragma: no cover - only when python-dotenv missing
    pass

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "").strip() or default)
    except ValueError:
        return default


@dataclass
class Settings:
    """Runtime settings. Instantiate once via :func:`get_settings`."""

    # --- paths ---
    base_dir: Path = BASE_DIR
    storage_dir: Path = BASE_DIR / "storage"
    upload_dir: Path = BASE_DIR / "storage" / "uploaded_emails"
    attachment_meta_dir: Path = BASE_DIR / "storage" / "attachments_metadata"
    report_dir: Path = BASE_DIR / "storage" / "reports"
    log_dir: Path = BASE_DIR / "storage" / "logs"
    model_dir: Path = BASE_DIR / "models"
    dataset_dir: Path = BASE_DIR / "datasets"

    # --- database ---
    database_url: str = os.getenv("PHISHGUARD_DB_URL", f"sqlite:///{BASE_DIR / 'storage' / 'phishguard.db'}")

    # --- service binding (localhost only by default) ---
    api_host: str = os.getenv("PHISHGUARD_API_HOST", "127.0.0.1")
    api_port: int = _env_int("PHISHGUARD_API_PORT", 8000)
    api_base_url: str = os.getenv("PHISHGUARD_API_URL", "http://127.0.0.1:8000")
    dashboard_port: int = _env_int("PHISHGUARD_DASHBOARD_PORT", 8501)

    # --- upload limits ---
    max_upload_bytes: int = _env_int("PHISHGUARD_MAX_UPLOAD_BYTES", 10 * 1024 * 1024)
    allowed_upload_suffixes: tuple = (".eml", ".txt", ".msg")

    # --- archive inspection limits (never extracted to disk) ---
    archive_max_entries: int = 500
    archive_max_uncompressed_bytes: int = 50 * 1024 * 1024
    archive_max_depth: int = 2

    # --- external lookups: all opt-in ---
    enable_external_lookups: bool = _env_bool("PHISHGUARD_ENABLE_EXTERNAL_LOOKUPS", False)
    http_timeout_seconds: int = _env_int("PHISHGUARD_HTTP_TIMEOUT", 10)
    external_rate_limit_per_minute: int = _env_int("PHISHGUARD_RATE_LIMIT_PER_MINUTE", 20)
    ti_cache_ttl_seconds: int = _env_int("PHISHGUARD_TI_CACHE_TTL", 3600)

    # --- threat intel API keys (optional) ---
    virustotal_api_key: Optional[str] = os.getenv("VIRUSTOTAL_API_KEY") or None
    abuseipdb_api_key: Optional[str] = os.getenv("ABUSEIPDB_API_KEY") or None
    urlhaus_auth_key: Optional[str] = os.getenv("URLHAUS_AUTH_KEY") or None
    phishtank_api_key: Optional[str] = os.getenv("PHISHTANK_API_KEY") or None

    # --- AI (optional) ---
    openai_api_key: Optional[str] = os.getenv("OPENAI_API_KEY") or None
    openai_model: str = os.getenv("PHISHGUARD_OPENAI_MODEL", "gpt-4o-mini")
    ai_send_consent_required: bool = True

    # --- logging ---
    log_level: str = os.getenv("PHISHGUARD_LOG_LEVEL", "INFO")

    # --- risk scoring thresholds ---
    severity_bands: List[tuple] = field(
        default_factory=lambda: [
            (0, 19, "Informational"),
            (20, 39, "Low"),
            (40, 59, "Medium"),
            (60, 79, "High"),
            (80, 100, "Critical"),
        ]
    )

    def ensure_directories(self) -> None:
        for path in (
            self.storage_dir,
            self.upload_dir,
            self.attachment_meta_dir,
            self.report_dir,
            self.log_dir,
            self.model_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)

    # --- capability flags used by the UI / API ---
    @property
    def virustotal_enabled(self) -> bool:
        return bool(self.virustotal_api_key)

    @property
    def abuseipdb_enabled(self) -> bool:
        return bool(self.abuseipdb_api_key)

    @property
    def urlhaus_enabled(self) -> bool:
        return True  # public endpoint, no key required

    @property
    def phishtank_enabled(self) -> bool:
        return True  # public endpoint; key only raises rate limits

    @property
    def ai_llm_enabled(self) -> bool:
        return bool(self.openai_api_key)

    def capability_report(self) -> dict:
        return {
            "virustotal": self.virustotal_enabled,
            "abuseipdb": self.abuseipdb_enabled,
            "urlhaus": self.urlhaus_enabled,
            "phishtank": self.phishtank_enabled,
            "external_lookups_enabled": self.enable_external_lookups,
            "llm_agents": self.ai_llm_enabled,
            "rule_based_fallback": True,
        }


_settings: Optional[Settings] = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
        _settings.ensure_directories()
    return _settings


def reset_settings_cache() -> None:
    """Used by tests that patch environment variables."""
    global _settings
    _settings = None
