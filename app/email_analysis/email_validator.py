"""Email-address validation helpers (MODULE 1/2 support).

Uses the optional `email-validator` package when available and falls back to a
regex check otherwise.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from app.utils.validators import is_valid_email_address

try:  # optional dependency
    from email_validator import EmailNotValidError, validate_email as _ext_validate

    _HAS_EXT = True
except Exception:  # pragma: no cover
    _HAS_EXT = False


def validate_address(address: Optional[str], check_deliverability: bool = False) -> Dict[str, Any]:
    """Validate a single address.

    ``check_deliverability`` performs a DNS MX lookup and is therefore opt-in;
    it is never enabled during automatic parsing.
    """
    result: Dict[str, Any] = {
        "address": address,
        "syntax_valid": False,
        "normalized": None,
        "domain": None,
        "deliverability_checked": bool(check_deliverability),
        "error": None,
        "validator": "email-validator" if _HAS_EXT else "regex-fallback",
    }
    if not address:
        result["error"] = "No address supplied."
        return result

    if _HAS_EXT:
        try:
            info = _ext_validate(address, check_deliverability=check_deliverability)
            result["syntax_valid"] = True
            result["normalized"] = info.normalized
            result["domain"] = info.domain
            return result
        except EmailNotValidError as exc:
            result["error"] = str(exc)
            return result
        except Exception as exc:  # DNS failures during deliverability checks
            result["error"] = f"Validation could not complete: {exc}"
            return result

    result["syntax_valid"] = is_valid_email_address(address)
    if result["syntax_valid"]:
        result["normalized"] = address.strip().lower()
        result["domain"] = result["normalized"].rsplit("@", 1)[1]
    else:
        result["error"] = "Address failed the regex syntax check."
    return result
